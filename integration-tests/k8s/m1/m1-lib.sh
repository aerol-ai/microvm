# m1-lib.sh: helpers for m1-eks.sh (the M1 EKS drill). Source it; it needs
# name, sd, dry, sha and K8S (integration-tests/k8s) set first. The M4 kit
# (m4/m4-eks.sh) sources it too, with M1LIB_KIT=m4 (its log and result
# files, its script's name in the keeper check) and M1LIB_GW_PORT set, and
# so does the M2-on-EKS kit (m2-eks/m2-eks.sh, M1LIB_KIT=m2), which also
# sets M1LIB_PROBE_RUNTIMES: verify's probe runtimes (gvisor by default),
# and M1LIB_PREBUILT_ONLY=1: verify then never builds the aerolvm CLI (its
# preflight did); the M1 and M4 kits leave it unset, and verify builds it.
# ready_instance_ids and record_ids, at the end, are the M4 and M2 kits'.
# shellcheck shell=bash
#
# Every call that reaches AWS or the cluster goes through x (or k, hm), so a
# dry run (DRY_RUN=1) prints it and runs nothing. kr is a kubectl read whose
# answer the script uses: empty in a dry run. Every kubectl and Helm call
# names the run's own kubeconfig ($sd/kubeconfig, written by cluster.sh);
# KUBECONFIG and ~/.kube/config are never read or changed.

HELM="${HELM:-helm}"
ns=aerolvm-system
workers=aerolvm-workers
cname=aerolvm
release=aerolvm
gw_lport="${M1LIB_GW_PORT:-${M1_GW_PORT:-21410}}"
DEBUG_IMAGE=public.ecr.aws/amazonlinux/amazonlinux:2023
ALPINE=public.ecr.aws/docker/library/alpine:3.20
# Not the warm pool's image: a gVisor sandbox that must move with its memory
# must not come from the pool, which moves only by recreate (its spec
# carries the pool's park socket; live run m1d-2).
BUSYBOX=public.ecr.aws/docker/library/busybox:1.36

say() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$sd/${M1LIB_KIT:-m1}.log" >&2; }
# result PASS|FAIL|SKIP|INFO <item> <detail>: one line in $sd/m1.txt (m4.txt).
result() {
  if [[ "$dry" == 1 ]]; then echo "dry-run: (a result line for $2; no verdict in a dry run)" >&2; return 0; fi
  echo "$1 $2 $3" | tee -a "$sd/${M1LIB_KIT:-m1}.txt" "$sd/${M1LIB_KIT:-m1}.log"
}
now() { date +%s; }

x() {
  if [[ "$dry" == 1 ]]; then
    printf 'dry-run:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2
    # A manifest on stdin (-f -) is shown too.
    local a
    for a in "$@"; do
      if [[ "$a" == - && ! -t 0 ]]; then sed 's/^/dry-run:   | /' >&2; break; fi
    done
    return 0
  fi
  "$@"
}
# cluster_up <name> <flags...>: cluster.sh up, through x. A dry run also
# says what up does when terraform apply meets a network error that may
# not come again (cluster.sh tf_apply; TestKitsSayTheApplyRetry keeps the
# two in step).
cluster_up() {
  [[ "$dry" != 1 ]] || echo "dry-run: (cluster.sh up runs terraform apply once more, ${CLUSTER_APPLY_RETRY_WAIT:-30}s later, if an AWS request got no answer for a network error: no such host, i/o timeout, connection reset, TLS handshake timeout)" >&2
  x "$K8S/cluster.sh" up "$@"
}
k() { x kubectl --kubeconfig "$sd/kubeconfig" "$@"; }
hm() { x "$HELM" --kubeconfig "$sd/kubeconfig" "$@"; }
kr() { [[ "$dry" == 1 ]] && return 0; kubectl --kubeconfig "$sd/kubeconfig" "$@"; }

tfout() {
  if [[ "$dry" == 1 ]]; then
    case "$1" in
      zones) echo '["us-east-1a","us-east-1b"]' ;;
      region) echo us-east-1 ;;
      ecr_registry) echo "111122223333.dkr.ecr.us-east-1.amazonaws.com/$name" ;;
      subnet_ids) echo '["subnet-dry-a","subnet-dry-b"]' ;;
      *) echo "dry-$1" ;;
    esac
    return 0
  fi
  TF_DATA_DIR="$sd/.terraform" terraform -chdir="$K8S/terraform" output -state="$sd/terraform.tfstate" -json "$1" |
    jq -r 'if type == "string" then . else tojson end'
}

# gate: every step after up talks only to the cluster cluster.sh made for
# $name, with this machine's AWS credentials in that cluster's account. A
# refusal changes nothing (eks-bank.sh's gate, without the bank flag).
# A refusal tears nothing down unless this process made the cluster
# (on_exit reads refused and made_here): it may be the wrong credentials
# or another cluster's kubeconfig. gated says a gate passed in this run.
refused=0
gated=0
refuse() { echo "${M1LIB_KIT:-m1}-eks.sh: refusing to run: $*" >&2; refused=1; exit 2; }
# bounded <seconds> <command...>: command with a time limit; its own exit
# status (128 + n when signal n ended it), or 124 (timeout(1)'s) when the
# limit ended it. macOS has no GNU timeout, and GNU timeout would put the
# command in a process group of its own, away from the terminal (an MFA
# prompt in refresh_credentials must reach it). The command is perl's
# child, polled until the deadline. Out of time, the command's whole tree
# goes, found while the command still lives (its children would go to init
# once it is gone): frozen first (STOP), then walked again until a walk
# finds no new process, so one forked between a walk and the kill cannot
# get away; then all of it at once with KILL, which no program can catch.
# Not an alarm that survives exec: kubectl is a Go program, and Go's
# runtime catches SIGALRM and ignores it, so `alarm; exec kubectl` limited
# nothing (review of #1490). An alarm also ended only the command itself,
# and a credential_process helper of aws's prompted on.
bounded() {
  perl -MTime::HiRes=time -e '
    my $secs = shift @ARGV;
    my $pid = fork;
    exit 127 unless defined $pid;
    if ($pid == 0) { exec @ARGV; exit 127 }
    my $end = time + $secs;
    while (time < $end) {
      if (waitpid($pid, 1) == $pid) { exit($? & 127 ? 128 + ($? & 127) : $? >> 8) }
      select(undef, undef, undef, 0.1);
    }
    my %tree = ($pid => 1);
    for (my $grew = 1; $grew;) {
      kill "STOP", keys %tree;
      $grew = 0;
      for (`ps -A -o pid=,ppid=`) {
        my ($c, $pp) = split;
        if ($tree{$pp} && !$tree{$c}) { $tree{$c} = 1; $grew = 1 }
      }
    }
    kill "KILL", keys %tree;
    waitpid($pid, 0);
    exit 124' "$@"
}
# refresh_credentials: one STS call in the foreground, at most
# CRED_REFRESH_SECONDS (120) long, just before the teardown starts with no
# terminal (detach). With an MFA assume-role profile whose cached
# credentials have expired, the AWS CLI prompts on the terminal: here the
# user can answer, and the teardown's own calls (aws eks get-token under
# kubectl and Helm, cluster.sh down) then find fresh credentials in the
# CLI's cache. Best effort: the teardown runs either way. The limit is
# bounded's, with aws its child in this (the terminal's) process group. Out
# of time, aws's whole tree goes, a credential_process helper that prompts
# included. The terminal's settings are saved before and put back after: a
# prompt killed half way left echo off.
refresh_credentials() {
  [[ "$dry" == 1 ]] && return 0
  local saved="" rc=0
  [[ -t 0 ]] && saved="$(stty -g 2>/dev/null || true)"
  bounded "${CRED_REFRESH_SECONDS:-120}" aws sts get-caller-identity --query Account --output text >/dev/null || rc=$?
  # A prompt that was killed leaves the terminal as it set it (echo off).
  [[ -z "$saved" ]] || stty "$saved" 2>/dev/null || true
  [[ "$rc" == 0 ]] || say "could not refresh the AWS credentials (exit $rc); the teardown tries anyway" || true
  return 0
}
# teardown_detached <cmd...>: cmd run by detach (no terminal), writing
# straight to $sd/teardown.log, with no pipe in between: nothing that dies
# on this side (the terminal closing, a killed viewer) can send it SIGPIPE
# half way. A tee on this side did: when the terminal closed, it died and
# the teardown with it (review of #1445). A viewer shows the log's new
# lines on this terminal while cmd runs, and stops after cmd ends (KILL if
# it is stuck: it inherits INT and TERM ignored), or as soon as this shell
# is gone (a SIGKILL of the run left it polling forever). Returns cmd's own
# exit status, so "down did not finish" means the teardown failed, not the
# viewer.
teardown_detached() {
  local log="$sd/teardown.log" mark="$sd/.teardown-done.$$" from viewer rc=0 _
  touch "$log"
  from="$(wc -c < "$log" | tr -d ' ')"
  rm -f "$mark"
  perl -e '
    my ($f, $from, $mark, $parent) = @ARGV;
    open(my $fh, "<", $f) or exit 0;
    seek($fh, $from, 0);
    $| = 1;
    my $buf;
    while (1) {
      my $done = -e $mark || getppid() != $parent;
      while (read($fh, $buf, 65536)) { print $buf }
      last if $done;
      select(undef, undef, undef, 0.2);
      seek($fh, 0, 1);
    }' "$log" "$from" "$mark" "$$" &
  viewer=$!
  detach "$@" < /dev/null >> "$log" 2>&1 || rc=$?
  : > "$mark"
  for _ in $(seq 1 30); do kill -0 "$viewer" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$viewer" 2>/dev/null || true
  wait "$viewer" 2>/dev/null || true
  rm -f "$mark"
  return "$rc"
}
# detach <cmd...>: cmd in a session of its own, with no controlling
# terminal, waited for; its exit status (128 + n when signal n ended it).
# Anything in it that opens /dev/tty (an MFA prompt in aws eks get-token, a
# helper that resets SIGTTIN, ssh's readpassphrase) fails at once instead of
# stopping or spinning. Not a process group of the terminal's either, so a
# Ctrl-C there reaches no part of it. The fork first: setsid fails for a
# process group leader.
detach() {
  perl -MPOSIX -e '
    my $pid = fork;
    die "detach: fork: $!\n" unless defined $pid;
    if ($pid) { waitpid($pid, 0); exit($? & 127 ? 128 + ($? & 127) : $? >> 8) }
    POSIX::setsid() or die "detach: setsid: $!\n";
    exec @ARGV or die "detach: $ARGV[0]: $!\n"' "$@"
}
# caller_account: this machine's AWS account, or "" when STS does not
# answer. Asked up to three times: one STS blip right after up must not
# read as other credentials.
caller_account() {
  local a="" try
  for try in 1 2 3; do
    a="$(aws sts get-caller-identity --query Account --output text 2>/dev/null || true)"
    [[ "$a" =~ ^[0-9]{12}$ ]] && { echo "$a"; return 0; }
    [[ "$try" == 3 ]] || sleep 2
  done
  echo ""
}
# ctx_ok: the run's kubeconfig names the run's own EKS cluster.
ctx_ok() {
  local ctx
  [[ -f "$sd/kubeconfig" ]] || return 1
  ctx="$(KUBECONFIG="$sd/kubeconfig" kubectl config current-context 2>/dev/null || true)"
  [[ "$ctx" =~ ^arn:aws:eks:us-east-1:[0-9]{12}:cluster/${name}$ ]]
}
gate() {
  [[ "$dry" == 1 ]] && return 0
  [[ -f "$sd/kubeconfig" && -f "$sd/run.tfvars.json" ]] || refuse "no cluster.sh state for $name in $sd"
  [[ "$(jq -r .name "$sd/run.tfvars.json")" == "$name" ]] || refuse "$sd/run.tfvars.json is not $name's"
  local ctx acct
  ctx="$(KUBECONFIG="$sd/kubeconfig" kubectl config current-context 2>/dev/null || true)"
  [[ "$ctx" =~ ^arn:aws:eks:us-east-1:[0-9]{12}:cluster/${name}$ ]] || refuse "the run's kubeconfig names context \"$ctx\", not EKS cluster $name"
  acct="$(caller_account)"
  [[ -n "$acct" ]] || refuse "STS did not answer three times: this machine's AWS account is unknown"
  [[ "$(cut -d: -f5 <<<"$ctx")" == "$acct" ]] || refuse "this machine's AWS credentials are not the cluster's account"
  gated=1
}
same_account() {
  [[ "$dry" == 1 ]] && return 0
  local want got
  want="$(jq -r '.aws_account // ""' "$sd/run.tfvars.json" 2>/dev/null || true)"
  [[ -n "$want" ]] || return 0
  got="$(caller_account)"
  [[ "$got" == "$want" ]] || refuse "this machine's AWS credentials (\"$got\") are not the account $name was made in"
}

# masked: stdin to stdout, with each 12-digit number (the form of an AWS
# account ID) written as <account>. For command output that goes into the
# run's log: a log is quoted in reports, and the account ID must not be.
# Each line is written as it comes ($| = 1): into a file, perl would hold
# up to about 8 KB, lost if the run is stopped (M4's proof.txt).
masked() {
  perl -pe 'BEGIN { $| = 1 } s/(?<![0-9])[0-9]{12}(?![0-9])/<account>/g'
}

# run_leak_check <leak-check.sh> <args...>: runs the leak check (with x).
# What it finds goes to stdout and $sd/leaks.txt; the check masks that
# itself. What it says on stderr (why it could not run) goes to
# $sd/leaks.err and to stderr, masked here: no such message carries AWS
# text today, but a later one might. If the mask does not work (no perl, a
# broken one, or nothing out of something), that text is never shown
# unmasked: only the check's own line about perl, which holds no AWS text,
# and a line that says the rest is held back. Returns the check's exit
# code: 1, something is left; 2, it could not run.
run_leak_check() {
  local rc=0 raw="$sd/leaks.err.raw" out
  x "$@" 2> "$raw" | tee "$sd/leaks.txt" || rc=$?
  if out="$(masked < "$raw" 2>/dev/null)" && [[ -n "$out" || ! -s "$raw" ]]; then
    { [[ -z "$out" ]] || printf '%s\n' "$out"; } > "$sd/leaks.err"
  else
    { grep -E '^leak-check: needs a working perl' "$raw" || true
      echo "leak-check: what it said is held back: it could not be masked (perl does not work here)"; } > "$sd/leaks.err"
  fi
  rm -f "$raw"
  cat "$sd/leaks.err" >&2
  return "$rc"
}
# leak_not_run: the FAIL text for a leak check that could not run (exit
# 2), with the first reason it gave in $sd/leaks.err (masked already).
leak_not_run() {
  local why
  why="$(grep -m 1 '^leak-check: ' "$sd/leaks.err" | cut -c1-200)" || true
  why="${why#leak-check: }"
  why="${why%; nothing was checked}"
  echo "the leak check could not run: ${why:-it gave no reason}; nothing was checked"
}

# wait_until <seconds> <what> <cmd...>: polls every 5 s. A dry run waits not.
# Each try's output and errors go to a file, not to /dev/null. On a time-out
# the log gets the last try's exit status and last lines, masked: a check
# that failed with no word for 8 minutes left nothing that said why (live
# run m4p-1205a). The command still runs in this shell, as before. Each
# line is masked before it is cut to 300 characters: an account ID cut in
# two is too short for the mask, and its first digits would show.
wait_until() {
  local limit="$1" what="$2" end out rc=""
  shift 2
  [[ "$dry" == 1 ]] && { echo "dry-run: (wait up to ${limit}s) $what" >&2; return 0; }
  out="$(mktemp "$sd/.wait.XXXXXX")" || return 1
  end=$(( $(now) + limit ))
  while (( $(now) < end )); do
    "$@" >"$out" 2>&1 && { rm -f "$out"; return 0; }
    rc=$?
    sleep 5
  done
  say "timed out after ${limit}s: $what"
  if [[ -n "$rc" ]]; then
    say "  last try: exit status $rc"
    tail -n 10 "$out" | masked | cut -c1-300 | while IFS= read -r l; do say "  last try: $l"; done || true
  fi
  rm -f "$out"
  return 1
}

# --- the API, through one gateway port-forward ----------------------------------
# One keeper, started once from the main shell (gw_keeper_start), owns the
# forward for the whole run and starts it again when kubectl quits. Every
# check step runs in a subshell, and api() is often called inside $(...):
# a forward started there outlived its subshell and held the port, so the
# next step's api() refused to start one ("no port-forward"; live run m1d-1,
# 2026-11-24). Callers now only wait for the port to answer.
gwkeeper=""
gw_keeper_start() {
  [[ "$dry" == 1 ]] && { echo "dry-run: gateway port-forward keeper on 127.0.0.1:$gw_lport" >&2; return 0; }
  [[ -n "$gwkeeper" ]] && kill -0 "$gwkeeper" 2>/dev/null && return 0
  (
    trap '[[ -s "$sd/gw-kubectl.pid" ]] && kill "$(cat "$sd/gw-kubectl.pid")" 2>/dev/null; exit 0' TERM
    while :; do
      command kubectl --kubeconfig "$sd/kubeconfig" -n "$ns" port-forward svc/aerolvm-gateway "$gw_lport:21212" >/dev/null 2>&1 &
      echo $! > "$sd/gw-kubectl.pid"
      # m1-eks.sh runs with errexit, and this subshell inherits it: a bare
      # `wait` on kubectl's exit status 1 (a lost stream) ended the keeper
      # instead of starting a new forward (live run m1d-2, switch3).
      wait $! || true
      sleep 1
    done
  ) &
  gwkeeper=$!
  echo "$gwkeeper" > "$sd/gw-keeper.pid"
}
# child_pids <pid>: the PIDs whose parent is <pid>, one a line, from ps
# (macOS and Linux both have it), for kill_tree in m1-eks.sh, m2-eks.sh and
# m4-eks.sh. pgrep -P was used before; a Linux host without pgrep found no
# child that way, so only the top process was stopped. When ps fails too,
# it says so on stderr and returns 1: the processes under <pid> may still
# run. The same as helm-fetch.sh's (a guard test keeps them the same): this
# file is copied into the run's state folder, so it cannot source that one.
child_pids() {
  local all pid ppid
  if ! all="$(ps -A -o pid=,ppid= 2>/dev/null)"; then
    echo "${0##*/}: cannot list processes (ps failed), so what runs under PID $1 is not stopped" >&2
    return 1
  fi
  while read -r pid ppid; do
    [[ "$ppid" != "$1" ]] || echo "$pid"
  done <<<"$all"
}
# pid_runs <pid> <text>: that process is alive and its command line holds
# text.
pid_runs() {
  [[ "$1" =~ ^[0-9]+$ && "$1" != "$$" ]] || return 1
  local c
  c="$(ps -o command= -p "$1" 2>/dev/null || true)"
  [[ -n "$c" && "$c" == *"$2"* ]]
}
gw_keeper_stop() {
  local k f
  k="$(cat "$sd/gw-keeper.pid" 2>/dev/null || true)"
  f="$(cat "$sd/gw-kubectl.pid" 2>/dev/null || true)"
  # A keeper already gone makes kill fail; under errexit that failure (the
  # last command of an && list) ended step_down and on_exit before the
  # teardown (live run m1d-2). A pid is signalled only while it is still
  # what this run wrote down: the keeper (a subshell of this script, so its
  # command line is this run's m1-eks.sh <name> ...) or kubectl
  # port-forward on this run's port with this run's kubeconfig. A pid the
  # system has given to another process since is left alone. The files are
  # emptied once read.
  if [[ -n "$k" ]] && pid_runs "$k" "${M1LIB_KIT:-m1}-eks.sh $name "; then kill "$k" 2>/dev/null || true; fi
  if [[ -n "$f" ]] && pid_runs "$f" "port-forward svc/aerolvm-gateway $gw_lport:21212" && pid_runs "$f" "$sd/kubeconfig"; then
    kill "$f" 2>/dev/null || true
  fi
  : > "$sd/gw-keeper.pid" 2>/dev/null || true
  : > "$sd/gw-kubectl.pid" 2>/dev/null || true
  gwkeeper=""
  return 0
}
gw_up() { # the keeper's forward answers (up to 30 s)
  [[ "$dry" == 1 ]] && return 0
  local _
  for _ in $(seq 1 30); do
    curl -s -o /dev/null -m 2 "http://127.0.0.1:$gw_lport/health" && return 0
    sleep 1
  done
  return 1
}
gw_down() { :; }
# token_file: the admin token's file (0600), read once from the cluster.
# The token itself never goes on a command line: curl reads its header
# from auth_header (0600) and the bench pod's Secret is made from the file.
token_file() {
  if [[ ! -s "$sd/admin-token" && "$dry" != 1 ]]; then
    ( umask 077; kr -n "$ns" get secret "$cname-admin" -o jsonpath='{.data.token}' | base64 -d | tr -d '\n' > "$sd/admin-token" )
  fi
  echo "$sd/admin-token"
}
auth_header() {
  local f="$sd/admin-auth-header"
  if [[ ! -s "$f" ]]; then
    ( umask 077; printf 'Authorization: Bearer %s\n' "$(cat "$(token_file)")" > "$f" )
  fi
  echo "$f"
}
# api <method> <path> [json]: prints the HTTP code, then the body. A broken
# forward (a gateway's agent restarts in the rollout) is made again once.
api() {
  if [[ "$dry" == 1 ]]; then echo "dry-run: API $1 $2 ${3:-}" >&2; echo 200; echo '{}'; return 0; fi
  local out try
  for try in 1 2; do
    gw_up || { echo 000; echo '{"error":"no port-forward"}'; return 0; }
    out="$(curl -sS -m 300 -w '\n%{http_code}' -X "$1" -H "@$(auth_header)" \
      -H 'Content-Type: application/json' ${3:+-d "$3"} "http://127.0.0.1:$gw_lport$2" 2>/dev/null || true)"
    [[ "$(tail -1 <<<"$out")" != 000 ]] && break
    gw_down
  done
  tail -1 <<<"$out"; sed '$d' <<<"$out"
}
code_of() { head -1 <<<"$1"; }
body_of() { sed 1d <<<"$1"; }

# create <json>: the new sandbox's id, or nothing (the answer goes to the
# evidence log either way).
create() {
  local out id
  out="$(api POST /v1/sandboxes "$1")"
  echo "$(date -u +%T) create $1 -> $(code_of "$out") $(body_of "$out" | masked | head -c 300)" | masked >> "$sd/evidence/creates.log"
  [[ "$dry" == 1 ]] && { echo "dry-sb-$RANDOM"; return 0; }
  id="$(body_of "$out" | jq -r '.id // ""' 2>/dev/null || true)"
  echo "$id"
}
# body <runtime> <image> [placement mode single|split] [extra json fields]
# The mode argument says which worker the caller pinned; it adds nothing to
# the request. Placement never matches the gVisor-moves label (live run
# m1d-2: "placement_unsatisfiable" while every worker reported it), so
# callers pin a worker with AerolVM's cordon on the others (only_on).
body() {
  echo "{\"runtime\":\"$1\",\"image\":\"$2\",\"cpu\":0.25,\"memory_mb\":256${4:+,$4}}"
}
# sh_in <id> <command>: the command's stdout ("" on any failure).
sh_in() {
  local out
  out="$(api POST "/v1/sandboxes/$1/toolbox/process/execute" "$(jq -cn --arg c "$2" '{command: $c}')")"
  [[ "$(code_of "$out")" == 200 ]] || return 1
  body_of "$out" | jq -r '.stdout // ""'
}
answers() { [[ "$(sh_in "$1" 'echo ok' 2>/dev/null | tr -d '\n')" == ok ]]; }
# owner <id>: the worker pod that runs it (the placement record's owner; on
# Kubernetes a node's id is its worker pod's name).
owner() {
  [[ "$dry" == 1 ]] && { echo dry-worker; return 0; }
  [[ -n "${1:-}" ]] || return 0
  body_of "$(api GET "/v1/cluster/placements/$1")" | jq -r '.owner.node_id // ""'
}
# A live counter, one a second, written by a process in the sandbox's memory
# to a file on a memory filesystem: /dev/shm where the sandbox has one (a
# container, gVisor, and a Firecracker guest from #1661 and #1664 on), else
# /tmp (an older Firecracker guest has no /dev/shm, and its init puts a
# tmpfs on /tmp). A move that keeps memory keeps counting; a recreate or a
# cold boot loses the file and starts again. Each count goes to a new file
# that is then renamed over the last, so a read never catches it half
# written. start_counter waits up to 10 s for the first count. When no
# counter starts, it fails and says why in counter_why, so a check can say
# NOT-PROVEN instead of judging an empty count.
counter_why=""
# shellcheck disable=SC2034 # counter_why is read by the checks that call it
start_counter() {
  local out
  counter_why=""
  out="$(sh_in "$1" 'for d in /dev/shm /tmp; do if grep -qs "^[^ ]* $d tmpfs " /proc/mounts && [ -w "$d" ]; then setsid nohup sh -c "i=0; while :; do i=\$((i+1)); echo \$i > $d/count.new && mv -f $d/count.new $d/count; sleep 1; done" </dev/null >/dev/null 2>&1 & n=0; c=""; while [ "$n" -lt 10 ]; do sleep 1; c=$(cat "$d/count" 2>/dev/null); [ -n "$c" ] && break; n=$((n+1)); done; if [ -n "$c" ]; then echo "started $d $c"; else echo "the counter in $d wrote nothing in 10 s"; fi; exit 0; fi; done; echo "no tmpfs on /dev/shm or /tmp: $(grep -s -e " /dev/shm " -e " /tmp " /proc/mounts | tr "\n" ";")"')" || { counter_why="the exec into $1 failed"; return 1; }
  [[ "$dry" == 1 || "$out" =~ ^started\ /[^\ ]+\ [0-9]+ ]] && return 0
  counter_why="${out:-the exec into $1 printed nothing}"
  return 1
}
# count_of <id>: the count now. An empty read is read once more a second
# later: a check takes an empty count after a stop as memory lost.
count_of() {
  local c
  c="$(sh_in "$1" 'cat /dev/shm/count 2>/dev/null || cat /tmp/count 2>/dev/null' | tr -d '\n' || true)"
  if [[ -z "$c" && "$dry" != 1 ]]; then
    sleep 1
    c="$(sh_in "$1" 'cat /dev/shm/count 2>/dev/null || cat /tmp/count 2>/dev/null' | tr -d '\n' || true)"
  fi
  echo "$c"
}

# --- workers ----------------------------------------------------------------------
worker_pods() {
  [[ "$dry" == 1 ]] && { echo "aerolvm-worker-a aerolvm-worker-b aerolvm-worker-c"; return 0; }
  kr -n "$workers" get pods -l app.kubernetes.io/component=worker -o jsonpath='{.items[*].metadata.name}'
}
machine_of() { [[ "$dry" == 1 ]] && { echo "dry-machine-1"; return 0; }; kr -n "$workers" get pod "$1" -o jsonpath='{.spec.nodeName}'; }
worker_on() { # worker_on <machine>: the worker pod on that machine
  [[ "$dry" == 1 ]] && { echo dry-worker; return 0; }
  kr -n "$workers" get pods -l app.kubernetes.io/component=worker --field-selector "spec.nodeName=$1" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true
}
mode_of() { # split or single, from the agent's SB_PRIVILEGE_MODE
  if [[ "$dry" == 1 ]]; then case "$1" in *-a|dry-worker) echo split ;; *) echo single ;; esac; return 0; fi
  local m
  m="$(kr -n "$workers" get pod "$1" -o jsonpath='{.spec.containers[?(@.name=="agent")].env[?(@.name=="SB_PRIVILEGE_MODE")].value}')"
  echo "${m:-single}"
}
workers_in() { local p; for p in $(worker_pods); do [[ "$(mode_of "$p")" == "$1" ]] && echo "$p"; done; true; }
serving() { [[ "$(kr -n "$ns" get aerolnode "$1" -o jsonpath='{.status.state}' 2>/dev/null)" == Serving ]]; }
serving_workers() { local p n=0; for p in $(worker_pods); do serving "$p" && n=$((n + 1)); done; echo "$n"; }

# --- a machine switch: cordon, the worker decommissioned, uncordon ----------------
# After a switch the new worker usually comes up on the same machine. But
# Karpenter may remove the machine once it is empty (run m2e-1207b's KVM
# drain: the node was shut down and removed after the uncordon, and the
# new worker came up on a new machine), and then waiting for a worker on
# it waits the whole limit for nothing.
# machine_leaving <machine>: its Node is gone (the API server answers
# "Error from server (NotFound)") or being deleted, or its Karpenter
# NodeClaim is being deleted. Any other failed read is not known yet, and
# the wait goes on: a passing API error, or kubectl's own "not found"
# (a kubeconfig whose context is missing), must not end it early.
machine_leaving() {
  local ts err="$sd/.machine-leaving.err"
  if ! ts="$(kr get node "$1" -o jsonpath='{.metadata.deletionTimestamp}' 2>"$err")"; then
    grep -qF '(NotFound)' "$err" 2>/dev/null
    return
  fi
  [[ -n "$ts" ]] && return 0
  [[ -n "$(kr get nodeclaims.karpenter.sh -o jsonpath="{.items[?(@.status.nodeName==\"$1\")].metadata.deletionTimestamp}" 2>/dev/null || true)" ]]
}
# switch_back <machine> <old worker> <workers before> <Serving before>: the
# worker that replaced <old> is Serving: on <machine>; or, when <machine>
# is leaving, on any machine (a worker not among <workers before>), with
# the pool back to as many Serving workers as before the switch. With no
# <workers before> or no <Serving before> (their reads failed), only the
# first: a new worker elsewhere cannot be told from an old one.
switch_back() {
  local m="$1" old="$2" before="$3" need="$4" p n=0 new=""
  p="$(worker_on "$m")"
  [[ -n "$p" && "$p" != "$old" ]] && serving "$p" && return 0
  [[ -n "${before// /}" && "${need:-0}" -gt 0 ]] || return 1
  machine_leaving "$m" || return 1
  for p in $(worker_pods); do
    serving "$p" || continue
    n=$((n + 1))
    [[ " $before " == *" $p "* ]] || new="$p"
  done
  [[ -n "$new" && "$n" -ge "$need" ]]
}
# switched_to <machine> <old worker> <workers before>: "<worker> <machine>"
# of the worker that replaced <old>, once switch_back says it is there.
switched_to() {
  [[ "$dry" == 1 ]] && { echo "dry-worker $1"; return 0; }
  local p
  p="$(worker_on "$1")"
  if [[ -n "$p" && "$p" != "$2" ]]; then echo "$p $1"; return 0; fi
  for p in $(worker_pods); do
    [[ " $3 " == *" $p "* ]] && continue
    serving "$p" && { echo "$p $(machine_of "$p")"; return 0; }
  done
  echo "none none"
}
restarts() { kr -n "$workers" get pod "$1" -o jsonpath='{range .status.containerStatuses[*]}{.name}={.restartCount} {end}'; }
uid_of() { [[ "$dry" == 1 ]] && { echo 00000000-0000-0000-0000-00000000d0d0; return 0; }; kr -n "$workers" get pod "$1" -o jsonpath='{.metadata.uid}'; }
rt() { k -n "$workers" exec "$1" -c runtime -- "${@:2}"; }
# helper <pod>: "<pid> <program>" of the running root helper: the process
# whose program is a verified copy in the supervisor's folder (split.sh).
helper() {
  [[ "$dry" == 1 ]] && { echo "1234 /var/lib/aerolvm-supervisor/rootd/aerolvm-rootd-dry"; return 0; }
  local out
  out="$(kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec "$1" -c runtime -- sh -c \
    'for d in /proc/[0-9]*; do e="$(readlink "$d/exe" 2>/dev/null)"; case "$e" in /var/lib/aerolvm-supervisor/rootd/aerolvm-rootd-*) echo "${d#/proc/} $e";; esac; done' 2>/dev/null || true)"
  head -1 <<<"$out"
}
# AerolVM's own cordon: admission only (placement skips the node, moves
# never target it). The operator never lifts it, so each cordon a check
# places is written down ($sd/check-cordons) until it lifts it, and the
# check's exit handler (m1-eks.sh check_exit) lifts what is left: a check
# that fails or is stopped part way leaves no worker closed. Written down
# before the call, so a check stopped during it still lifts it.
api_cordon() { echo "$1" >> "$sd/check-cordons"; api POST "/v1/cluster/nodes/$1/cordon" >/dev/null; }
api_uncordon() {
  api POST "/v1/cluster/nodes/$1/uncordon" >/dev/null
  forget "$sd/check-cordons" "$1"
}
# node_cordon / node_uncordon <machine>: a machine's Kubernetes cordon (a
# switch's: the operator then decommissions its worker), written down the
# same way ($sd/check-node-cordons). In a run that is not `all`, a switch
# stopped while it waited used to leave the machine cordoned.
node_cordon() { echo "$1" >> "$sd/check-node-cordons"; k cordon "$1" >/dev/null; }
node_uncordon() {
  k uncordon "$1" >/dev/null
  forget "$sd/check-node-cordons" "$1"
}
# forget <file> <line>: that line out of the file.
forget() {
  [[ -f "$1" ]] || return 0
  grep -vxF -- "$2" "$1" > "$1.new" || true
  mv "$1.new" "$1"
}
lift_cordons() {
  local n
  if [[ -s "$sd/check-cordons" ]]; then
    for n in $(sort -u "$sd/check-cordons"); do api_uncordon "$n"; done
  fi
  if [[ -s "$sd/check-node-cordons" ]]; then
    for n in $(sort -u "$sd/check-node-cordons"); do node_uncordon "$n" || true; done
  fi
  return 0
}

# node_sh <machine> <shell>: runs the shell as root on the machine (a node
# debug pod, chroot /host; AL2023 has a shell) and prints its output.
node_sh() {
  [[ "$dry" == 1 ]] && { echo "dry-run: on machine $1: $2" >&2; return 0; }
  local before after p
  before="$(kr get pods -o name 2>/dev/null | grep node-debugger || true)"
  kubectl --kubeconfig "$sd/kubeconfig" debug "node/$1" --profile=sysadmin --image="$DEBUG_IMAGE" -- chroot /host sh -c "$2" >/dev/null 2>&1 || true
  after=""
  for _ in $(seq 1 60); do
    p="$(kr get pods -o name 2>/dev/null | grep node-debugger | grep -vxF "$before" || true)"
    after="$(head -1 <<<"$p")"
    if [[ -n "$after" ]] && [[ "$(kr get "$after" -o jsonpath='{.status.phase}')" =~ ^(Succeeded|Failed)$ ]]; then break; fi
    sleep 2
  done
  [[ -n "$after" ]] || { echo "(the debug pod did not finish)"; return 0; }
  kr logs "$after" 2>&1 || true
  kubectl --kubeconfig "$sd/kubeconfig" delete "$after" --wait=false >/dev/null 2>&1 || true
}

# verify <label>: aerolvm k8s verify, built from the build commit's tree.
verify() {
  local out="$sd/evidence/verify-$1.txt" rc=0
  [[ "$dry" == 1 ]] && { echo "dry-run: aerolvm k8s verify ($1), --skip-signatures (dev images), --probe-runtimes ${M1LIB_PROBE_RUNTIMES:-gvisor}" >&2; return 0; }
  if [[ ! -x "$sd/aerolvm" ]]; then
    # M1LIB_PREBUILT_ONLY=1 (the M2-on-EKS kit): its local preflight built
    # the CLI before anything was paid for, and nothing builds mid-run.
    if [[ "${M1LIB_PREBUILT_ONLY:-0}" == 1 ]]; then
      result FAIL "verify-$1" "no aerolvm CLI in the run's folder: the preflight builds it before anything is paid for"
      return 0
    fi
    (cd "$(src_tree)" && go build -o "$sd/aerolvm" ./cmd/aerolvm)
  fi
  gw_up || true
  KUBECONFIG="$sd/kubeconfig" SB_API_URL="http://127.0.0.1:$gw_lport" SB_PAT_TOKEN="$(cat "$(token_file)")" "$sd/aerolvm" k8s verify \
    --namespace "$ns" --worker-namespace "$workers" --release "$release" --cluster "$cname" \
    --skip-signatures --probe-runtimes "${M1LIB_PROBE_RUNTIMES:-gvisor}" --probe-image "$ALPINE" 2>&1 | masked > "$out" || rc=$?
  local modes; modes="$(grep -i 'privilege mode' "$out" | sed -n 1,3p | tr '\n' ' ')"
  if [[ "$rc" == 0 ]]; then result PASS "verify-$1" "aerolvm k8s verify passed; $modes"
  else result FAIL "verify-$1" "aerolvm k8s verify exited $rc: $(grep -iE 'fail|error' "$out" | sed -n 1,4p | tr '\n' ' ')"; fi
}
src_tree() { (cd "$K8S" && sd="$sd" bash -c 'source ./lib.sh; source_tree "$0"' "$sha"); }

# diag <label>: what to read when a step fails, saved before anything goes.
diag() {
  [[ "$dry" == 1 ]] && return 0
  [[ -f "$sd/run.tfvars.json" ]] && ctx_ok || { say "diag: not the run's cluster; nothing read"; return 0; }
  local d="$sd/evidence/diag-$1-$(date +%H%M%S)" p c
  mkdir -p "$d"
  kr -n "$ns" get aerolcluster,aerolnodes -o wide > "$d/nodes.txt" 2>&1 || true
  kr get events -A --sort-by=.lastTimestamp > "$d/events.txt" 2>&1 || true
  kr -n "$ns" logs deploy/aerolvm-operator --tail=400 > "$d/operator.txt" 2>&1 || true
  for p in $(worker_pods); do
    for c in agent runtime egress; do
      kr -n "$workers" logs "$p" -c "$c" --tail=300 > "$d/$p-$c.txt" 2>&1 || true
    done
  done
  for p in $(kr -n "$ns" get pods -l app.kubernetes.io/component=server -o jsonpath='{.items[*].metadata.name}'); do
    kr -n "$ns" logs "$p" --all-containers --tail=400 > "$d/$p.txt" 2>&1 || true
  done
  say "diagnostics in $d"
}

# --- shared by the M4 and M2-on-EKS kits (m4/m4-eks.sh, m2-eks/m2-eks.sh) ----------
# ready_instance_ids: a node list (kubectl get nodes -o json) on stdin; out,
# the EC2 instance ID of each Ready node, from its spec.providerID
# (aws:///<zone>/i-...). With none, it says why on stderr and fails.
ready_instance_ids() {
  python3 -I -c '
import json, re, sys
raw = sys.stdin.read().strip()
if not raw:
    sys.exit("kubectl gave no node list")
ids, why = [], []
for n in json.loads(raw).get("items") or []:
    node = (n.get("metadata") or {}).get("name", "?")
    conds = (n.get("status") or {}).get("conditions") or []
    if not any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
        why.append("node %s is not Ready" % node)
        continue
    pid = (n.get("spec") or {}).get("providerID") or ""
    m = re.fullmatch(r"aws:///[^/]+/(i-[0-9a-f]+)", pid)
    if not m:
        why.append("node %s has no EC2 instance in spec.providerID (%r)" % (node, pid))
        continue
    ids.append(m.group(1))
if not ids:
    sys.exit("no Ready node of the NodePool with an EC2 instance: " + ("; ".join(why) or "no node yet"))
print("\n".join(ids))
'
}
# The run's IDs, for the leak check.
# record_ids: adds to $sd/aws-ids.txt the ID of each machine the cluster
# names (its nodes' and NodeClaims' providerID), of each volume behind its
# PersistentVolumes (spec.csi.volumeHandle), and of each such machine's own
# volumes and network interfaces, read from EC2 while the machine runs (EC2
# no longer lists them for a terminated one). down's leak check asks EC2
# for each by ID (leak-check.sh --ids). EC2 answers an ask by ID whatever
# its managed-resource visibility; Auto Mode's machines are managed
# instances, which a filtered list leaves out by default. Called after
# every step and twice in down. Best effort: what one call cannot read, a
# later one adds.
record_ids() {
  [[ "$dry" == 1 ]] && { echo "dry-run: (record the run's machine, volume and network interface IDs in $sd/aws-ids.txt)" >&2; return 0; }
  local f="$sd/aws-ids.txt" kube aws_ids="" id before after
  touch "$f"
  ctx_ok || return 0
  # A cluster that does not answer must not hold up a step or down: the
  # read gives up after 60 s, and a later call adds what this one missed.
  if ! kube="$(kr get nodes,nodeclaims.karpenter.sh,pv --request-timeout=60s -o json 2>/dev/null |
      jq -r '.items[]? | (.spec.providerID?, .status.providerID?, .spec.csi.volumeHandle?) | strings' |
      sed -nE 's#^(aws:///[^/]+/)?((i|vol)-[0-9a-f]{8,17})$#\2#p')"; then
    say "ids: could not read all of the cluster's nodes, NodeClaims and volumes; the leak check has what was recorded before"
  fi
  while read -r id; do
    aws_ids+=" $(aws ec2 describe-instances --region us-east-1 --instance-ids "$id" \
      --query 'Reservations[].Instances[].[NetworkInterfaces[].NetworkInterfaceId, BlockDeviceMappings[].Ebs.VolumeId]' \
      --output text 2>/dev/null || true)"
  done < <(grep -E '^i-' <<<"$kube" | sort -u)
  before="$(($(wc -l < "$f")))"
  { cat "$f"; printf '%s\n' "$kube"; grep -oE '(eni|vol)-[0-9a-f]{8,17}' <<<"$aws_ids"; } |
    { grep -E '^(i|vol|eni)-[0-9a-f]{8,17}$' || true; } | sort -u > "$f.new"
  mv -f "$f.new" "$f"
  after="$(($(wc -l < "$f")))"
  [[ "$after" == "$before" ]] || say "ids: $((after - before)) more machine, volume or network interface IDs recorded for the leak check ($after in all)"
}
