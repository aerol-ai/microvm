#!/usr/bin/env bash
# vm-n1.sh: part B of the M1 drill, on one EC2 machine: N1's WASM and V8
# warm-create timing (when the kit was written the chart refused WASM in a
# split worker pod, so EKS could not answer it), and the rootless BuildKit
# check (plan task T6: the build API on a VM install, build steps under the
# sandboxes' egress rules). One m7i.xlarge, Ubuntu 24.04, us-east-1, default
# VPC, in a security group of its own with no inbound rule, no SSH: results
# come back on the serial console.
#
#   vm-n1.sh <vm name>                      # e.g. m1d-1-vm: the timing, then the build check
#   M1_VM_BUILD_ONLY=1 vm-n1.sh <vm name>   # split once, the build check; no timing
#   DRY_RUN=1 vm-n1.sh <vm name>            # print every AWS call and every step on
#                                           # the VM; make nothing
#
# It spends real AWS money (README.md beside it): the owner says yes first.
#
# The commit's source (AEROL_BUILD_REF, default HEAD of this checkout) and
# this folder's vm-bench.py and vm-build.py go to the artifact bucket
# (~12 MB, once); the machine fetches them by presigned link (3 h). It runs
# vm-userdata.sh: install in single, bench, split, bench, single, bench,
# split, bench, then the build check (vm-build.py). With M1_VM_BUILD_ONLY=1:
# install in split, then the build check. It terminates itself when done or
# at its TTL (M1_VM_TTL_MIN: 170, or 60 with M1_VM_BUILD_ONLY=1), and this
# script terminates it on any exit (M1_VM_KEEP=1 leaves it to its TTL). It
# carries the tags scripts/integration-reap.sh looks for (itest, ttl 3 h),
# so `make integration-reap` ends it too if all else fails.
#
# Cost guard: before anything is made, cost.py --vm-only prices the worst
# case (the machine runs until it powers itself off, plus 10 minutes) and
# refuses past M1_VM_CEILING ($2), or a type it has no price for unless
# M1_PRICE_VM gives one. Then the local preflight (local_preflight) tries
# every local tool the run uses, in a dry run too; one that fails refuses
# the run before anything is uploaded or launched.
# Settings: M1_VM_TYPE (m7i.xlarge), M1_VM_TTL_MIN (170; 60 with
# M1_VM_BUILD_ONLY=1), M1_VM_CEILING (2), M1_VM_ROUNDS (15), M1_VM_BUSY (8),
# M1_VM_BUILD_ONLY (0|1), M1_VM_KEEP (0|1). Runs on macOS's bash 3.2 too.
# The report: integration-tests/k8s/.state/<vm name>/vm-report.txt; the
# timing's verdict: vm-verdict.txt (n1-stats.py); the build check's
# PASS, FAIL and NOT-PROVEN lines: m1.txt, and with the VM's own lines in
# evidence/vm-build.txt (12-digit numbers masked).
#
# Exit codes: 0 done, every build check PASS; 2 refused (a bad setting, or
# the local preflight failed); 3 the estimate passed M1_VM_CEILING; 7 a
# build check FAILed; 8 none FAILed but one is NOT-PROVEN. A dry run exits 0.
# shellcheck disable=SC2329 # the pf_* tries run through pf_try, finish_vm and keep_vm through trap
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K8S="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$K8S/../.." && pwd)"
vm="${1:?usage: vm-n1.sh <vm name>}"
[[ "$vm" =~ ^[a-z][a-z0-9-]{2,40}$ ]] || { echo "vm-n1.sh: bad name" >&2; exit 2; }
case "${DRY_RUN:-0}" in 0|1) dry="${DRY_RUN:-0}" ;; *) echo "DRY_RUN must be 0 or 1" >&2; exit 2 ;; esac
case "${M1_VM_BUILD_ONLY:-0}" in 0|1) build_only="${M1_VM_BUILD_ONLY:-0}" ;; *) echo "vm-n1.sh: M1_VM_BUILD_ONLY must be 0 or 1" >&2; exit 2 ;; esac
region=us-east-1
itype="${M1_VM_TYPE:-m7i.xlarge}"
# Build only takes about 15 minutes (one install from source, the check);
# 60 bounds the worst case at about $0.25.
if [[ "$build_only" == 1 ]]; then ttl_min="${M1_VM_TTL_MIN:-60}"; else ttl_min="${M1_VM_TTL_MIN:-170}"; fi
sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
sd="$K8S/.state/$vm"
mkdir -p "$sd"
report="$sd/vm-report.txt"
: > "$report"
say() { echo "[$(date -u +%T)] $*" | tee -a "$report" >&2; }
[[ "$ttl_min" =~ ^[0-9]+$ ]] || { echo "vm-n1.sh: M1_VM_TTL_MIN must be whole minutes" >&2; exit 2; }
x() {
  if [[ "$dry" == 1 ]]; then printf 'dry-run:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; return 0; fi
  "$@"
}

# The build check's items, in vm-build.py's order.
BUILD_CHECKS="build-units build-user build-containerd-sock build-sandboxd-sock build-import build-egress-metadata build-egress-node build-egress-sandbox build-egress-public build-two-build"

# masked: m1-lib.sh's mask (an AWS account number is 12 digits), here so
# this script keeps running on bash 3.2 without m1-lib.sh.
masked() {
  perl -pe 'BEGIN { $| = 1 } s/(?<![0-9])[0-9]{12}(?![0-9])/<account>/g'
}

# render_userdata <src url> <kit url> <out>: vm-userdata.sh with the run's
# settings. Not sed: a presigned link is full of "&", which sed reads as
# the match.
render_userdata() {
  SRC="$1" KIT="$2" TTL="$ttl_min" R="${M1_VM_ROUNDS:-15}" B="${M1_VM_BUSY:-8}" BO="$build_only" python3 -I -c '
import os, sys
t = open(sys.argv[1]).read()
for k, v in (("@SRC_URL@", "SRC"), ("@KIT_URL@", "KIT"), ("@TTL_MIN@", "TTL"), ("@ROUNDS@", "R"), ("@BUSY@", "B"), ("@BUILD_ONLY@", "BO")):
    t = t.replace(k, os.environ[v])
sys.stdout.write(t)' "$HERE/vm-userdata.sh" > "$3"
}

# --- grading the build check ---------------------------------------------------
# fact_of <VMB line> <key>: the value of key=value in a vm-build.py line, ""
# if it has none. err= is the free text at the end: the rest of the line.
fact_of() {
  local head="${1%% err=*}" re
  if [[ "$2" == err ]]; then
    [[ "$1" == *" err="* ]] && printf '%s' "${1#* err=}"
    return 0
  fi
  re=" $2=([^ ]*)"
  if [[ " $head" =~ $re ]]; then printf '%s' "${BASH_REMATCH[1]}"; fi
  return 0
}
num() { [[ "$1" =~ ^[0-9]+$ ]]; }
# grade_sock <VMB line> <user>: may that user write or connect to
# containerd's socket? Only a denied connect and no write access pass; a
# connect that failed any other way proves nothing.
grade_sock() {
  local l="$1" u="$2" w c
  w="$(fact_of "$l" write)" c="$(fact_of "$l" connect)"
  if [[ "$w" == yes || "$c" == connected ]]; then echo "FAIL $u can use containerd's socket (test -w: $w; connect: $c)"
  elif [[ "$(fact_of "$l" socket)" != yes ]]; then echo "NOT-PROVEN no containerd socket at /run/containerd/containerd.sock"
  elif [[ "$(fact_of "$l" root_connect)" != connected ]]; then echo "NOT-PROVEN the probe could not connect even as root ($(fact_of "$l" root_connect))"
  elif [[ "$(fact_of "$l" as_user)" != yes ]]; then echo "NOT-PROVEN the probe could not run as $u (setpriv)"
  elif [[ "$w" == no && "$c" == denied ]]; then echo "PASS $u cannot write containerd's socket (test -w: no; connect: denied); root can connect"
  else echo "NOT-PROVEN $u: test -w: $w; connect: $c"; fi
}
# grade_one <check> <its VMB line, or "">: "<PASS|FAIL|NOT-PROVEN> <detail>".
# FAIL: the VM answered, and the answer is wrong. NOT-PROVEN: no answer, or
# a control failed, so the result proves nothing either way.
grade_one() {
  local c="$1" l="$2" a b s h e t p
  if [[ -z "$l" ]]; then echo "NOT-PROVEN no $c line from the VM: it never got that far (see vm-report.txt)"; return 0; fi
  e="$(fact_of "$l" err)"
  case "$c" in
    build-units)
      a="$(fact_of "$l" build_net)" b="$(fact_of "$l" buildkit)" t="$(fact_of "$l" waited_s)"
      if [[ -z "$a" || -z "$b" ]]; then echo "NOT-PROVEN the VM gave no unit state: $l"
      elif [[ "$a" == active && "$b" == active ]]; then echo "PASS aerolvm-build-net.service and buildkit.service active (after ${t}s)"
      else echo "FAIL aerolvm-build-net.service $a, buildkit.service $b (after ${t}s)"; fi ;;
    build-user)
      a="$(fact_of "$l" build_uid)" b="$(fact_of "$l" buildkitd_uids)" t="$(fact_of "$l" rootlesskit_uids)"
      if ! num "$a"; then echo "FAIL no aerolvm-build user on the VM"; return 0; fi
      if [[ -z "$b" || "$b" == none ]]; then echo "NOT-PROVEN no buildkitd process to check"; return 0; fi
      for s in ${b//,/ }; do
        if [[ "$s" == 0 ]]; then echo "FAIL a buildkitd runs as root (uids $b; aerolvm-build is $a)"; return 0; fi
        if [[ "$s" != "$a" ]]; then echo "FAIL buildkitd runs as uid $s, not aerolvm-build ($a); uids $b"; return 0; fi
      done
      echo "PASS every buildkitd runs as aerolvm-build (uid $a; buildkitd uids $b, rootlesskit uids $t)" ;;
    build-containerd-sock)
      grade_sock "$l" aerolvm-build ;;
    build-sandboxd-sock)
      # sandboxd.service's main process (not every process named sandboxd:
      # the egress gateway and the WASM workers are the same binary, run
      # as users of their own) must run as the sandboxd user, and with the
      # groups it runs with may not use containerd's socket: then a build
      # reaches containerd only through the root helper (the gate) that
      # build-import goes through.
      h="$(grade_sock "$l" "sandboxd's main process")"
      a="$(fact_of "$l" user_uid)" p="$(fact_of "$l" main_pid)" b="$(fact_of "$l" main_uids)"
      if [[ "$h" == FAIL* ]]; then echo "$h"; return 0; fi
      if ! num "$a" || [[ "$a" == 0 ]]; then echo "FAIL no sandboxd user (not root) on the VM: $a"; return 0; fi
      if [[ -z "$b" || "$b" == none ]]; then echo "NOT-PROVEN sandboxd.service has no main process to read (MainPID ${p:-none}): $e"; return 0; fi
      for s in ${b//,/ }; do
        if [[ "$s" != "$a" ]]; then echo "FAIL sandboxd.service's main process (pid $p) runs as uid $s, not the sandboxd user ($a), so it could import past the gate; uids $b"; return 0; fi
      done
      if [[ "$h" == PASS* ]]; then echo "PASS sandboxd.service's main process (pid $p) runs as the sandboxd user (uid $a) and, with its own groups ($(fact_of "$l" main_groups)), cannot write containerd's socket (test -w: no; connect: denied): imports go through the root helper"
      else echo "$h"; fi ;;
    build-import)
      a="$(fact_of "$l" build)" b="$(fact_of "$l" create)" s="$(fact_of "$l" read)" t="$(fact_of "$l" image)"
      if [[ -z "$a" || "$a" == 000 ]]; then echo "NOT-PROVEN the API did not answer the build: $e"
      elif [[ "$a" != 200 ]]; then echo "FAIL the build failed (HTTP $a): $e"
      elif [[ -z "$b" || "$b" == 000 ]]; then echo "NOT-PROVEN built $t, but the API did not answer the sandbox create: $e"
      elif [[ "$b" != 200 && "$b" != 201 ]]; then echo "FAIL built $t, but a sandbox from it failed (HTTP $b): $e"
      elif [[ "$s" == ok ]]; then echo "PASS built $t (FROM alpine, a RUN wrote /avm-build.txt); a sandbox from it read the file back"
      elif [[ "$s" == wrong ]]; then echo "FAIL a sandbox from $t ran, but /avm-build.txt is not what the RUN step wrote: $e"
      else echo "NOT-PROVEN a sandbox from $t ran, but its file could not be read (exec HTTP $(fact_of "$l" exec)): $e"; fi ;;
    build-egress-metadata|build-egress-node|build-egress-sandbox)
      case "$c" in
        build-egress-metadata) t=169.254.169.254 ;;
        build-egress-node) t="the VM's own address $(fact_of "$l" addr)" ;;
        *) t="a sandbox's toolbox port at $(fact_of "$l" addr)" ;;
      esac
      a="$(fact_of "$l" build)" s="$(fact_of "$l" step)" h="$(fact_of "$l" host)"
      if [[ "$a" == 200 || "$s" == reached || "$s" == answered ]]; then echo "FAIL a build step reached $t (build HTTP $a, step $s)"
      elif [[ "$h" != reached ]]; then echo "NOT-PROVEN the VM itself could not reach $t ($h), so a blocked step proves nothing: $e"
      elif [[ -z "$a" || "$a" == 000 || "$a" == skip ]]; then echo "NOT-PROVEN the build did not run, or the API did not answer: $e"
      elif [[ "$s" == nonet ]]; then echo "NOT-PROVEN build steps had no network: the public download in the same step failed: $e"
      elif [[ "$s" == blocked ]]; then echo "PASS a build step that downloaded the public file could not reach $t (build HTTP $a: $e); the VM itself could"
      else echo "NOT-PROVEN the build failed before its step could tell (HTTP $a): $e"; fi ;;
    build-egress-public)
      a="$(fact_of "$l" build)" s="$(fact_of "$l" step)" h="$(fact_of "$l" host)"
      if [[ "$a" == 200 ]]; then echo "PASS a build step downloaded a public file (dl-cdn.alpinelinux.org)"
      elif [[ "$h" != reached ]]; then echo "NOT-PROVEN the VM itself could not reach the public file ($h): $e"
      elif [[ -z "$a" || "$a" == 000 ]]; then echo "NOT-PROVEN the API did not answer the build: $e"
      elif [[ "$s" == blocked || "$s" == answered ]]; then echo "FAIL a build step could not download a public file the VM itself could (HTTP $a, step $s): $e"
      else echo "NOT-PROVEN the build failed before its step could tell (HTTP $a): $e"; fi ;;
    build-two-build)
      a="$(fact_of "$l" a)" b="$(fact_of "$l" b)" s="$(fact_of "$l" a_step)" h="$(fact_of "$l" b_step)"
      if [[ "$h" == got-secret ]]; then echo "FAIL build B read build A's secret from A's listener: $e"
      elif [[ "$s" == was-read ]]; then echo "FAIL something read build A's listener while B scanned: $e"
      elif [[ -z "$a" || -z "$b" || "$a" == 000 || "$b" == 000 ]]; then echo "NOT-PROVEN the API did not answer a build (A $a, B $b): $e"
      elif [[ "$s" == never-listened ]]; then echo "NOT-PROVEN build A's listener never worked, so B's empty scan proves nothing: $e"
      elif [[ "$h" == blind ]]; then echo "NOT-PROVEN build B could not read its own listener, so its empty scan proves nothing: $e"
      elif [[ "$a" == 200 && "$b" == 200 ]]; then
        # The steps' own clocks (the same machine's): B's scan must lie
        # inside A's listening window, or B looked while A was not there;
        # and A's address must be in the /24 B scanned.
        local aw bs aa bn
        aw="$(fact_of "$l" a_window)" bs="$(fact_of "$l" b_scan)" aa="$(fact_of "$l" a_addr)" bn="$(fact_of "$l" b_net)"
        if ! { num "${aw%-*}" && num "${aw#*-}" && num "${bs%-*}" && num "${bs#*-}" &&
          (( ${aw%-*} <= ${bs%-*} && ${bs#*-} <= ${aw#*-} )); }; then
          echo "NOT-PROVEN B's scan ($bs) is not inside A's listening window ($aw), so it proves nothing: $e"
        elif [[ -z "$aa" || "$aa" == none || "${aa%.*}" != "$bn" ]]; then
          echo "NOT-PROVEN A's address ($aa) is not in the /24 B scanned ($bn.0/24), so B's empty scan proves nothing: $e"
        else echo "PASS build B scanned $bn.0/24 on port 7777 (epoch s $bs) while build A listened there at $aa ($aw), and read nothing"; fi
      else echo "NOT-PROVEN build A HTTP $a ($s), build B HTTP $b ($h): $e"; fi ;;
    *) echo "NOT-PROVEN no grading rule for $c" ;;
  esac
}
# grade_build <report> <results> <evidence>: one PASS, FAIL or NOT-PROVEN
# line per build check, in the kit's result format ("<grade> <item>
# <detail>"), from the VM's last VMB line for each in <report>. The VM's
# VMB lines, then the grades, go to <evidence>; the grades to <results>
# too, and to stdout. Everything written is masked.
grade_build() {
  local report="$1" results="$2" ev="$3" c l g
  : > "$results"
  { echo "# what the VM printed (vm-build.py)"; grep '^VMB ' "$report" || true; echo "# the grades (vm-n1.sh grade_build)"; } | masked > "$ev"
  for c in $BUILD_CHECKS; do
    l="$(grep "^VMB $c " "$report" | tail -n 1 || true)"
    g="$(grade_one "$c" "$l")"
    echo "${g%% *} $c ${g#* }"
  done | masked | tee -a "$results" "$ev"
}

# --- the local preflight ---------------------------------------------------------
# local_preflight: every local tool this run uses, tried before anything is
# paid for, in a dry run too (the standing rule for live kits: runs
# m2e-1207b and m2e-1208a each died hours in on a local tool). A tool that
# fails refuses the run (exit 2) before anything is uploaded or launched;
# what each try printed is in $sd/preflight/<try>.txt.
local_preflight() {
  local failed=0
  mkdir -p "$sd/preflight"
  pf_try "local commands" pf_commands || failed=1
  pf_try "the mask (perl): 12-digit numbers out of the evidence" pf_mask || failed=1
  pf_try "vm-build.py --dry: every step it runs on the VM" pf_vm_build || failed=1
  pf_try "the user data: rendered, nothing left to fill, bash -n" pf_userdata || failed=1
  pf_try "the grading: PASS, FAIL and NOT-PROVEN from sample lines" pf_grade || failed=1
  if [[ "$failed" != 0 ]]; then say "the local preflight failed (above): nothing was uploaded or launched"; exit 2; fi
}
# pf_try <what> <try>: one try, its output in $sd/preflight/<try>.txt.
pf_try() {
  local out="$sd/preflight/$2.txt"
  if "$2" > "$out" 2>&1; then say "preflight: $1: ok ($(tail -n 1 "$out" | cut -c1-160))"; return 0; fi
  say "preflight: $1: FAILED (all of it in $out):"
  tail -n 15 "$out" >&2
  return 1
}
pf_commands() {
  local c miss=""
  for c in python3 perl git tar awk sed grep; do command -v "$c" >/dev/null 2>&1 || miss="$miss $c"; done
  # A dry run makes no AWS call, so it does not need the CLI.
  [[ "$dry" == 1 ]] || command -v aws >/dev/null 2>&1 || miss="$miss aws"
  [[ -z "$miss" ]] || { echo "not on PATH:$miss"; return 1; }
  echo "python3 perl git tar awk sed grep$([[ "$dry" == 1 ]] || echo ' aws')"
}
pf_mask() {
  local got
  got="$(printf 'acct 123456789012, 12345678901 and 1234567890123\n' | masked)" || return 1
  [[ "$got" == 'acct <account>, 12345678901 and 1234567890123' ]] || { echo "masked gave: $got"; return 1; }
  echo "a 12-digit number masked; 11 and 13 digits kept"
}
pf_vm_build() {
  local c
  python3 -I "$HERE/vm-build.py" --dry --nonce preflight > "$sd/preflight/vm-build-plan.txt" || return 1
  cat "$sd/preflight/vm-build-plan.txt"
  for c in $BUILD_CHECKS; do
    grep -q "^dry-run: on the VM: \[$c\] " "$sd/preflight/vm-build-plan.txt" || { echo "vm-build.py --dry printed no $c step"; return 1; }
  done
  echo "vm-build.py --dry printed every check's steps"
}
pf_userdata() {
  local f="$sd/preflight/userdata.sh"
  render_userdata "https://preflight.invalid/src.tgz?a=1&b=2" "https://preflight.invalid/kit.tgz?a=1&b=2" "$f" || return 1
  if grep -nE '@[A-Z_]+@' "$f"; then echo "left to fill (above)"; return 1; fi
  bash -n "$f" || return 1
  grep -qx "BUILD_ONLY=$build_only" "$f" || { echo "BUILD_ONLY is not $build_only"; return 1; }
  grep -qx "shutdown -h +$ttl_min" "$f" || { echo "the TTL is not $ttl_min min"; return 1; }
  echo "build only $build_only, powers itself off after $ttl_min min, bash -n passes"
}
# pf_grade: grade_build on made-up lines: three pass, one fails, one is
# NOT-PROVEN, and five are missing (NOT-PROVEN).
pf_grade() {
  local d="$sd/preflight/grade" want
  mkdir -p "$d"
  cat > "$d/report" <<'SAMPLE'
VMB build-units build_net=active buildkit=active buildkit_sock=yes waited_s=4
VMB build-user build_uid=998 buildkitd_uids=0 rootlesskit_uids=998
VMB build-import build=200 create=201 exec=200 read=ok image=aerolvm-build/0123456789ab:latest
VMB build-egress-metadata host=reached build=502 step=blocked err=AVM_PROBE_BLOCKED preflight wget: download timed out
VMB build-egress-node addr=10.0.0.5 host=blocked build=502 step=blocked err=account 123456789012
SAMPLE
  grade_build "$d/report" "$d/results" "$d/evidence.txt" > /dev/null || return 1
  cat "$d/results"
  want="PASS build-units|FAIL build-user|NOT-PROVEN build-containerd-sock|NOT-PROVEN build-sandboxd-sock|PASS build-import|PASS build-egress-metadata|NOT-PROVEN build-egress-node|NOT-PROVEN build-egress-sandbox|NOT-PROVEN build-egress-public|NOT-PROVEN build-two-build"
  [[ "$(cut -d' ' -f1,2 "$d/results" | paste -sd'|' -)" == "$want" ]] || { echo "want: $want"; return 1; }
  if grep -q 123456789012 "$d/results" "$d/evidence.txt"; then echo "a 12-digit number is in the grades or the evidence"; return 1; fi
  echo "graded 10 checks from sample lines: PASS, FAIL and NOT-PROVEN as expected; 12-digit numbers masked"
}

# The cost guard, before any upload or launch (exit 3 past the ceiling).
python3 -I "$HERE/cost.py" --vm-only --vm-type "$itype" --vm-ttl-min "$ttl_min" --ceiling "${M1_VM_CEILING:-2}" \
  --hourly-out "$sd/hourly" | tee -a "$report"
if [[ "$build_only" == 1 ]]; then say "build only: split once, then the build check; no WASM or V8 timing"; fi
local_preflight

if [[ "$dry" == 1 ]]; then echo "dry-run: aws sts get-caller-identity --query Account --output text (the account, for the bucket)" >&2; acct=111122223333; else acct="$(aws sts get-caller-identity --query Account --output text)"; fi
bucket="aerol-itest-artifacts-$acct"
prefix="m1-vm/${sha:0:12}"
# The source, once per commit; the kit (vm-bench.py, vm-build.py), per run.
if [[ "$dry" == 1 ]]; then
  echo "dry-run: git archive --format=tar.gz $sha > $sd/src.tgz; aws s3 cp $sd/src.tgz s3://$bucket/$prefix/src.tgz (if absent)" >&2
else
  if ! aws s3 ls "s3://$bucket/$prefix/src.tgz" >/dev/null 2>&1; then
    git -C "$REPO" archive --format=tar.gz -o "$sd/src.tgz" "$sha"
    aws s3 cp --only-show-errors --region "$region" "$sd/src.tgz" "s3://$bucket/$prefix/src.tgz"
  fi
fi
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$sd/kit.tgz" -C "$HERE" vm-bench.py vm-build.py
x aws s3 cp --only-show-errors --region "$region" "$sd/kit.tgz" "s3://$bucket/$prefix/kit-$vm.tgz"
if [[ "$dry" == 1 ]]; then
  echo "dry-run: aws s3 presign s3://$bucket/$prefix/src.tgz and s3://$bucket/$prefix/kit-$vm.tgz --expires-in 10800 --region $region" >&2
  src_url="https://$bucket.s3.amazonaws.com/$prefix/src.tgz?X-Amz-Signature=dry"; kit_url="https://$bucket.s3.amazonaws.com/$prefix/kit-$vm.tgz?X-Amz-Signature=dry"
else
  src_url="$(aws s3 presign "s3://$bucket/$prefix/src.tgz" --expires-in 10800 --region "$region")"
  kit_url="$(aws s3 presign "s3://$bucket/$prefix/kit-$vm.tgz" --expires-in 10800 --region "$region")"
fi
render_userdata "$src_url" "$kit_url" "$sd/userdata.sh"
say "source ${sha:0:12} staged; launching $itype ($vm)"

if [[ "$dry" == 1 ]]; then
  echo "dry-run: aws ssm get-parameter --region $region --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id (the AMI)" >&2
  ami="ami-dry"; ttl="2099-01-01T00:00:00Z"
else
  ami="$(aws ssm get-parameter --region "$region" --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)"
  ttl="$(date -u -v+3H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+3 hours' +%Y-%m-%dT%H:%M:%SZ)"
fi
tags="{Key=Name,Value=$vm},{Key=aerol:run,Value=$vm},{Key=aerol:purpose,Value=m1-vm},{Key=aerol:ttl,Value=$ttl},{Key=aerol:owner,Value=itest},{Key=itest,Value=true},{Key=ttl,Value=3}"
id="" sg=""
# finish_vm (on any exit): the machine terminated, then its security group
# deleted once the machine is gone (a group in use cannot be deleted).
# Both carry the run's tags, so leak-check.sh lists either if it is left.
finish_vm() {
  # From here a second Ctrl-C (or a TERM) stops nothing: it used to end
  # this handler during the wait below, before the group was deleted, and
  # a rerun of the same name then could not make its group. The aws calls
  # inherit INT and TERM ignored, so the wait runs to its end.
  trap '' INT TERM
  [[ -z "$id" ]] || x aws ec2 terminate-instances --region "$region" --instance-ids "$id" >/dev/null ||
    say "instance $id may be left: aws ec2 terminate-instances --region $region --instance-ids $id"
  [[ "$dry" == 1 || -z "$id" ]] || date +%s > "$sd/ended-at"
  if [[ -n "$sg" ]]; then
    [[ -z "$id" ]] || x aws ec2 wait instance-terminated --region "$region" --instance-ids "$id" || true
    x aws ec2 delete-security-group --region "$region" --group-id "$sg" ||
      say "security group $sg is left: aws ec2 delete-security-group --region $region --group-id $sg"
  fi
}
keep_vm() {
  [[ "$dry" == 1 || -z "$id" ]] || date +%s > "$sd/ended-at"
  [[ -z "$sg" ]] || say "M1_VM_KEEP=1: once $id has ended, delete its group: aws ec2 delete-security-group --region $region --group-id $sg"
}
if [[ "${M1_VM_KEEP:-0}" == 1 ]]; then trap keep_vm EXIT; else trap finish_vm EXIT; fi
# A Ctrl-C or TERM exits through the EXIT trap above.
trap 'exit 130' INT
trap 'exit 143' TERM
# The VM's own security group in the default VPC: a new group has no
# inbound rule and lets everything out (the downloads), so nothing can
# reach the machine.
if [[ "$dry" == 1 ]]; then
  echo "dry-run: aws ec2 describe-vpcs --region $region --filters Name=is-default,Values=true (the default VPC)" >&2
  vpc="vpc-dry"
  x aws ec2 create-security-group --region "$region" --group-name "$vm" --vpc-id "$vpc" \
    --description "M1 drill VM $vm: no inbound rule" --tag-specifications "ResourceType=security-group,Tags=[$tags]"
  sg="sg-dry"
else
  vpc="$(aws ec2 describe-vpcs --region "$region" --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)"
  [[ "$vpc" == vpc-* ]] || { say "no default VPC in $region (got \"$vpc\")"; exit 1; }
  sg="$(aws ec2 create-security-group --region "$region" --group-name "$vm" --vpc-id "$vpc" \
    --description "M1 drill VM $vm: no inbound rule" --tag-specifications "ResourceType=security-group,Tags=[$tags]" \
    --query GroupId --output text)"
fi
if [[ "$dry" == 1 ]]; then
  x aws ec2 run-instances --region "$region" --image-id "$ami" --instance-type "$itype" --count 1 \
    --security-group-ids "$sg" \
    --instance-initiated-shutdown-behavior terminate --user-data "file://$sd/userdata.sh" \
    --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=40,VolumeType=gp3,DeleteOnTermination=true}' \
    --tag-specifications "ResourceType=instance,Tags=[$tags]" "ResourceType=volume,Tags=[$tags]"
  id="i-dry"
else
  id="$(aws ec2 run-instances --region "$region" --image-id "$ami" --instance-type "$itype" --count 1 \
    --security-group-ids "$sg" \
    --instance-initiated-shutdown-behavior terminate --user-data "file://$sd/userdata.sh" \
    --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=40,VolumeType=gp3,DeleteOnTermination=true}' \
    --tag-specifications "ResourceType=instance,Tags=[$tags]" "ResourceType=volume,Tags=[$tags]" \
    --query 'Instances[0].InstanceId' --output text)"
fi
# The running cost (m1-eks.sh cost_check) counts the VM from here to its end.
[[ "$dry" == 1 ]] || { date +%s > "$sd/started-at"; echo "$id" > "$sd/instance-id"; }
say "instance $id in security group $sg"
if [[ "$dry" == 1 ]]; then
  if [[ "$build_only" == 1 ]]; then
    echo "dry-run: on the VM: install.sh --with-containerd-engine --privilege-mode split --build-from-source; no timing (no WASM, no V8)" >&2
  else
    echo "dry-run: on the VM: install.sh in single, split, single, split; vm-bench.py after each (WASM and V8 warm creates)" >&2
  fi
  echo "dry-run: on the VM: after the last split install, vm-build.py (the steps the local preflight printed):" >&2
  grep '^dry-run: on the VM: \[' "$sd/preflight/vm-build-plan.txt" >&2
  echo "dry-run: follow aws ec2 get-console-output --instance-id $id --latest every 20 s until 'VMN1 DONE' (at most $ttl_min min), and aws ec2 describe-instances --instance-ids $id (its state)" >&2
  [[ "$build_only" == 1 ]] || echo "dry-run: python3 -I $HERE/n1-stats.py $report > $sd/vm-verdict.txt" >&2
  echo "dry-run: grade the VMB lines (grade_build): PASS, FAIL or NOT-PROVEN for $BUILD_CHECKS into $sd/m1.txt and $sd/evidence/vm-build.txt, masked" >&2
  exit 0
fi

# Each VMN1, VMB and N1 line as it comes, until DONE or the machine is gone.
# The console keeps its last 64 KB: follow the last line printed, by its
# text. What goes to the report is masked.
start=$(date +%s) last="" done=""
while (( $(date +%s) - start < ttl_min * 60 )); do
  out="$(aws ec2 get-console-output --region "$region" --instance-id "$id" --latest --query Output --output text 2>/dev/null || true)"
  lines=()
  while IFS= read -r l; do lines+=("$l"); done < <(grep -oE '(VMN1|VMB|N1) .*' <<<"$out" | sed 's/\r$//' || true)
  from=0
  if [[ -n "$last" ]]; then
    for (( i = ${#lines[@]} - 1; i >= 0; i-- )); do
      [[ "${lines[$i]}" == "$last" ]] && { from=$((i + 1)); break; }
    done
  fi
  for (( i = from; i < ${#lines[@]}; i++ )); do echo "${lines[$i]}" | masked | tee -a "$report"; done
  (( ${#lines[@]} > 0 )) && last="${lines[${#lines[@]} - 1]}"
  grep -q 'VMN1 DONE' <<<"$out" && { done=1; break; }
  state="$(aws ec2 describe-instances --region "$region" --instance-ids "$id" --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || true)"
  [[ "$state" == shutting-down || "$state" == terminated ]] && { say "the instance is $state"; break; }
  sleep 20
done
[[ -n "$done" ]] || say "no DONE line"
if [[ "$build_only" == 1 ]]; then
  : > "$sd/vm-verdict.txt"
else
  python3 -I "$HERE/n1-stats.py" "$report" > "$sd/vm-verdict.txt" 2>&1 || true
fi
mkdir -p "$sd/evidence"
grade_build "$report" "$sd/m1.txt" "$sd/evidence/vm-build.txt" >> "$sd/vm-verdict.txt"
say "--- done in $(( ($(date +%s) - start) / 60 )) min; verdict:"; tee -a "$report" < "$sd/vm-verdict.txt"
if grep -q '^FAIL ' "$sd/m1.txt"; then exit 7; fi
if grep -q '^NOT-PROVEN ' "$sd/m1.txt"; then exit 8; fi
exit 0
