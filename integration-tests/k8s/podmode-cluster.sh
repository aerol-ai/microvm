#!/usr/bin/env bash
# podmode-cluster.sh: pod mode in a cluster (install.mode: pod with mode:
# cluster; plans/security-gaps-m1-m4.md M4 PR 10) on a local kind cluster.
# The operator makes the pod-mode workers; this checks what a cluster of
# them must do that one worker alone never had to.
#
#   export KUBECONFIG=/path/to/kubeconfig   # its own file: never ~/.kube/config
#   AEROL_K8S_MODE=cluster AEROL_K8S_INSTALL_MODE=pod AEROL_KIND_CLUSTER=aerolvm-podcluster \
#     AEROL_K8S_VERSION=v0.0.0-podcluster.1 HELM=<helm 3.8 or later> scripts/k8s-dev.sh
#   AEROL_KIND_CLUSTER=aerolvm-podcluster integration-tests/k8s/podmode-cluster.sh
#
# The steps (each prints PASS or FAIL):
#   - the install: at least two workers Serving, in two zones (waited for,
#     up to 5 minutes; every worker's state, reason, conditions and pod
#     are printed either way), each a pod-mode worker (no runtime
#     container) in a namespace that enforces Pod Security restricted,
#     reporting its pool's quota as its capacity with the machine floors
#     off, and the cell's CA in the sandbox namespace;
#   - a gateway per worker: a sandbox on each worker resolves names and
#     goes out through that worker's own egress gateway, at the worker
#     pod's address (its pod's DNS server and proxy), and its pod stays in
#     its worker's zone; an allowed host answers, another is refused (403);
#     no other worker's gateway answers it at all, on any of its ports: as
#     a proxy, straight to the proxy port, and DNS over TCP and UDP (its
#     gateway policy, made by the operator). A timeout there counts only
#     while the other worker runs a sandbox pod too: with none, its policy
#     had nothing to select, and the check is NOT PROVEN (isolation_checks);
#   - failover behind the fence (plan D17): a failover.policy=recreate
#     sandbox on worker A and an unfenced one beside it; A's pod is deleted
#     (lost); the fenced sandbox's old pod ends by its lease, and its new
#     pod on another worker is made only after the old one is gone; its
#     egress rules hold there, through that worker's gateway, and no other
#     worker's gateway answers it;
#   - a lost worker's leftovers: once A has left the cluster, its unfenced
#     sandbox's pod is deleted by the operator;
#   - drain: the worker that now holds the fenced sandbox is decommissioned
#     (aerolvm.io/decommission); the sandbox moves to another worker, its
#     new pod made only after the old one is gone, and its rules hold;
#   - a cut-off worker is not swept: a worker whose pod is still there but
#     cut off from the network (on kind a deny-all NetworkPolicy on its
#     pod, on EKS a ClusterNetworkPolicy Deny) keeps its sandbox pods; the
#     operator sweeps only a worker gone for good. A fenced sandbox
#     (failover.policy=recreate) beside its kept one ends by its lease,
#     within the lease and 30 s of the cut, as nothing else may end it
#     there; if it is made again, that is on another worker, never beside
#     its old pod. The cut is lifted at the step's end and again on exit,
#     and read back each time: one being deleted is waited for, about 60 s
#     at most; one still there after that is a FAIL.
# AEROL_PODCLUSTER_KEEP=1 keeps the sandboxes for a look afterwards. Exits 0
# only when no step FAILed; a step that cannot run is a FAIL, and the
# script stopping early is one too.
#
# A create that gives no sandbox is one FAIL that says why: the HTTP status,
# curl's exit, how long it took and the answer (masked, cut), then what the
# sandbox namespace was waiting for (pods not running, the latest events,
# and on EKS the machines being made). The checks that needed that sandbox
# are SKIP lines, not FAILs of their own. A SKIP is only ever behind a
# FAIL: one with no FAIL before it is a FAIL. AEROL_PODCLUSTER_CREATE_TIMEOUT
# (240) is how many seconds a create may take: keep it past the workers'
# start timeout (podMode.startTimeout), so a create that waits for a
# machine ends with the worker's own answer, which names what its pod
# waited for, not with curl giving up first.
#
# A NOT PROVEN line is a check that ran but could not show what it is for
# (no PASS, and no FAIL: the exit stays 0 for it):
#   - the lease steps (the failover's and the cut-off worker's), when the
#     old pod was deleted, or removed at once, before its lease could end
#     it (the line says when, and which worker or the operator asked for
#     the delete, from their logs). After the failover's delete that is
#     the usual end on EKS (run m4p-1205c: the operator swept it 4 s on),
#     which is why the cut-off worker's step checks the lease too. There
#     only, a worker taking the sandbox over that had to stop a pod still
#     running is a FAIL: the leader waits out the lease first;
#   - on an EKS cluster without ClusterNetworkPolicy, the cut-off worker
#     step, when the worker never looked cut off (below), and the checks
#     after it;
#   - a check that no other worker's gateway answers a sandbox, when that
#     worker ran no sandbox pod (by its gateway policy's labels, any name)
#     before and after it (isolation_checks says why);
#   - on EKS, "the cut reached worker W alone", when another worker pod
#     named like W's was seen not serving during the cut (cut_mates).
# AEROL_PODCLUSTER_POLICY_FILE, a file (m4-eks.sh sets one in its
# evidence): the sandbox namespace's PolicyEndpoints (EKS's resource: the
# pods each network policy applies to, and its rules) are added to it,
# masked, at each gateway check. A cluster without them adds nothing.
#
# It refuses any cluster but a local kind one, unless asked for EKS by
# name:
#
#   AEROL_PODCLUSTER_EKS=1 AEROL_PODCLUSTER_EKS_CLUSTER=<name> KUBECONFIG=<file> \
#     integration-tests/k8s/podmode-cluster.sh
#
# (m4/m4-eks.sh proof does this). Then KUBECONFIG must be one file whose
# current context is that EKS cluster's (arn:aws:eks:...:cluster/<name>),
# and only that context is used. Two kind-only parts are skipped: loading
# the image into kind (EKS's machines pull it), and dropping the cut-off
# worker's tracked flows on kind's nodes. On EKS a deny-all NetworkPolicy
# does not cut a worker off (the open gossip flows go on, and the chart's
# worker-ingress policy lets its peers in), so the cut is an Admin-tier
# Deny in EKS's ClusterNetworkPolicy, which ends the open flows too (cut_on
# says how). On an EKS cluster without that resource the NetworkPolicy is
# used, and a worker still Serving at the end of the wait is then NOT
# PROVEN, not a FAIL, and the "not swept" check after it is NOT PROVEN too:
# it was never cut off. A failed read of whether the resource is there is
# a FAIL, not "no resource". Any other pod the cut reaches is named in a
# NOTE line, which m4-eks.sh keeps in its results.
# AEROL_PODCLUSTER_RUNTIME (docker), AEROL_PODCLUSTER_CPU (0.25) and
# AEROL_PODCLUSTER_MEMORY_MB (128) size each sandbox the steps make: on EKS
# Auto Mode the runtime is gvisor, which the m4 kit maps to the
# isolated-sandbox RuntimeClass.
# shellcheck disable=SC2319
# No errexit: each check is "[[ test ]]; step $? name", and under bash 5 a
# failed [[ ]] would end the script before step could print FAIL.
set -uo pipefail
cluster="${AEROL_KIND_CLUSTER:-aerolvm-podcluster}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
ns="${AEROL_NAMESPACE:-aerolvm-system}"
wns=aerolvm-workers
sns=aerolvm-sandboxes
image="${AEROL_PODCLUSTER_IMAGE:-mirror.gcr.io/curlimages/curl:8.11.1}"
allowed_host="${AEROL_PODCLUSTER_ALLOWED_HOST:-example.com}"
blocked_host="${AEROL_PODCLUSTER_BLOCKED_HOST:-example.org}"
port="${AEROL_PODCLUSTER_PORT:-31221}"
# What each worker reports as its capacity: its pool's quota
# (scripts/k8s-dev.sh: cpu 2, memoryGiB 4).
quota="${AEROL_PODCLUSTER_QUOTA:-quota=true cpu_cores=2 memory_mb=4096 memory_floor=off disk_floor=off}"
partition=podcluster-partition
# What cut the worker off (cut_on), for the verdict; cut_tried is the kind
# of policy cut_on began to make, set before its apply, for the lift
# (cut_off_end), which empties it once the policy is gone.
cut_by="" cut_err="" cut_tried=""
runtime="${AEROL_PODCLUSTER_RUNTIME:-docker}"
cpu="${AEROL_PODCLUSTER_CPU:-0.25}"
memory_mb="${AEROL_PODCLUSTER_MEMORY_MB:-128}"
create_max="${AEROL_PODCLUSTER_CREATE_TIMEOUT:-240}"
if [[ ! "$create_max" =~ ^[1-9][0-9]*$ ]]; then
  echo "podmode-cluster.sh: AEROL_PODCLUSTER_CREATE_TIMEOUT is a whole number of seconds; nothing ran" >&2
  exit 2
fi
eks="${AEROL_PODCLUSTER_EKS:-0}"
case "$eks" in
  0|1) ;;
  *) echo "podmode-cluster.sh: AEROL_PODCLUSTER_EKS must be 0 or 1, not \"$eks\"; nothing ran" >&2; exit 2 ;;
esac
# They go into each create's JSON as they are.
if [[ ! "$runtime" =~ ^(docker|gvisor)$ || ! "$cpu" =~ ^[0-9]+(\.[0-9]+)?$ || ! "$memory_mb" =~ ^[0-9]+$ ]]; then
  echo "podmode-cluster.sh: AEROL_PODCLUSTER_RUNTIME is docker or gvisor, AEROL_PODCLUSTER_CPU a number and AEROL_PODCLUSTER_MEMORY_MB a whole number; nothing ran" >&2
  exit 2
fi

if [[ "$eks" == 1 ]]; then
  # Only the EKS cluster asked for by name, through its own kubeconfig file.
  cluster="${AEROL_PODCLUSTER_EKS_CLUSTER:-}"
  if [[ ! "$cluster" =~ ^[a-z][a-z0-9-]{2,30}$ ]]; then
    echo "podmode-cluster.sh: AEROL_PODCLUSTER_EKS=1 needs AEROL_PODCLUSTER_EKS_CLUSTER, the EKS cluster's name; nothing ran" >&2
    exit 2
  fi
  if [[ "$kc" == *:* || ! -f "$kc" ]]; then
    echo "podmode-cluster.sh: on EKS, KUBECONFIG must be one kubeconfig file; nothing ran" >&2
    exit 2
  fi
  ctx="$(kubectl --kubeconfig "$kc" config current-context 2>/dev/null || true)"
  if [[ ! "$ctx" =~ ^arn:aws:eks:[a-z0-9-]+:[0-9]{12}:cluster/${cluster}$ ]]; then
    echo "podmode-cluster.sh: the kubeconfig's current context is \"$ctx\", not EKS cluster $cluster's; nothing ran" >&2
    exit 2
  fi
else
  if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
    echo "podmode-cluster.sh: no kind cluster named $cluster; it runs only on a local kind cluster (or on EKS with AEROL_PODCLUSTER_EKS=1)" >&2
    exit 2
  fi
  ctx="kind-$cluster"
fi
k() { kubectl --kubeconfig "$kc" --context "$ctx" "$@"; }
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }
failed=0
# step <exit code> <name> [why]: as podmode.sh's. The exit code comes
# first, and each check is "<check>; step $? <name> <why>" on one line:
# $? is read before a $(...) in the name or the reason runs, and nothing
# else runs between the check and the read (TestStepReadsItsChecksStatus).
step() { if [[ "$1" == 0 ]]; then echo "PASS $2"; else echo "FAIL $2: ${3:-}"; failed=1; fi; }
# skip <check> <why>: a check that needed what an earlier FAIL did not give.
# A SKIP with no FAIL before it is a FAIL itself: a check that could not
# run must never leave the run green (review of #1612: one empty read made
# drain a SKIP, and the run passed).
skip() { if [[ "$failed" == 0 ]]; then step 1 "$1" "it could not run ($2), and no step before it failed"; else echo "SKIP $1: $2"; fi; }
# not_proven <check> <why>: it ran, and could not show what it is for here.
not_proven() { echo "NOT PROVEN $1: $2"; }
# mask: stdin to stdout, each 12-digit number (the form of an AWS account
# ID: EKS names it in ARNs and errors) written as <account>.
mask() { python3 -c 'import re, sys; sys.stdout.write(re.sub(r"(?<![0-9])[0-9]{12}(?![0-9])", "<account>", sys.stdin.read()))'; }
# trimpath: stdin to stdout, the leading absolute path of a bash error cut
# down to its file name: "/Users/.../podmode-cluster.sh: line 161: ctx:
# unbound variable" becomes "podmode-cluster.sh: line 161: ...". Bash
# starts its own errors with the script's path, and a 100-character cut
# once kept only that path (run m4p-1205f). Only that shape, a path then
# ": line N: ": a path in another message ("/v1/sandboxes/sb-1: not
# found") is the message, and stays. Used after mask and before a cut, on
# the errors kept from kubectl's stderr.
trimpath() { sed -E 's#^/([^ :/]*/)+([^ :/]+: line [0-9]+: )#\2#'; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pf=""
made=()
# auth: a file (0600, mktemp's mode) holding the API's Authorization header,
# which curl reads with -H @file, so the admin token is on no command line
# (ps shows every process's arguments to every user). Removed on exit.
auth=""
# shellcheck disable=SC2329 # called from the EXIT trap below
cleanup() {
  local rc=$?
  if [[ "$rc" != 0 && "$failed" == 0 ]]; then
    echo "FAIL the script stopped early (exit $rc)"
    failed=1
  fi
  # The cut, if this run made one (or began to: cut_tried is set before the
  # apply) and it is still on. A worker left cut off would read as lost to
  # what runs next (m4-eks.sh's final check). It is read back, and one
  # still there is a FAIL (lift_cut). cut_tried is empty until cut_on runs,
  # which is after cut_off_end is defined below.
  [[ -z "$cut_tried" ]] || cut_off_end "on exit"
  if [[ "${AEROL_PODCLUSTER_KEEP:-}" != 1 && -n "$pf" && -n "$auth" ]]; then
    for id in "${made[@]+"${made[@]}"}"; do
      curl -s --max-time 60 -o /dev/null -H "@$auth" -X DELETE "$api/sandboxes/$id" || true
    done
  fi
  [[ -n "$auth" ]] && rm -f "$auth"
  [[ -n "$pf" ]] && kill "$pf" 2>/dev/null || true
  echo "== podmode-cluster.sh: $([[ "$failed" == 0 ]] && echo 'no step FAILed' || echo 'some steps FAILED')"
  exit "$failed"
}
trap cleanup EXIT

echo "== the install"
if [[ "$eks" == 1 ]]; then
  echo "   EKS cluster $cluster: its machines pull $image themselves"
else
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
  kind load docker-image --name "$cluster" "$image" >/dev/null 2>&1 || echo "podmode-cluster.sh: kind could not load $image; the nodes pull it"
fi
phase=""
for _ in $(seq 1 60); do
  phase="$(k -n "$ns" get aerolcluster aerolvm -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  [[ "$phase" == Ready ]] && break
  sleep 5
done
[[ "$phase" == Ready ]]; step $? "the AerolCluster is Ready" "$phase"
# serving_workers prints "name zone pod-ip" for each Serving worker.
serving_workers() {
  k -n "$ns" get aerolnodes -o json | python3 -c '
import json, sys
for n in json.load(sys.stdin)["items"]:
    if n["spec"]["role"] == "worker" and n.get("status", {}).get("state") == "Serving":
        print(n["metadata"]["name"], n["spec"]["zone"])' | while read -r name zone; do
    echo "$name $zone $(k -n "$wns" get pod "$name" -o jsonpath='{.status.podIP}')"
  done
}
# workers_read <now ms>: one read of the worker AerolNodes and of the pods
# in the worker namespace, each kubectl call bounded by --request-timeout.
# Sets workers_all, one line per worker AerolNode:
#   <name> <zone> <state> <pod IP or -><TAB><what it was, for the record>
# The record is its zone and state, the state's reason, how long ago its
# status was written (the status has no time for the state itself), its
# true conditions and for how long, and its pod's phase, ready containers,
# restarts, waiting reasons, how long it has been ready or not, and its
# machine. Returns 1, with kubectl's words in workers_err (masked, then
# cut: cut first, an account ID across the cut would keep too few of its
# digits for the mask to see), when a read failed or its answer was not
# JSON: that is no answer, never "no worker". stderr is kept apart from
# the JSON, as in pod_state. The state's reason is cut to 100 characters
# too, and so it is masked first, in the python: the operator can write
# an issuer's error there (externalca.go), and an error can name an ARN.
workers_read() {
  local e n="" p="" rc=0
  workers_all="" workers_err=""
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-workers.XXXXXX")" || { workers_err="no temporary file"; return 1; }
  n="$(k -n "$ns" get aerolnodes -o json --request-timeout=10s 2>"$e")" &&
    p="$(k -n "$wns" get pods -o json --request-timeout=10s 2>>"$e")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    workers_err="$(mask < "$e" | trimpath | tr -s '\n' ' ' | cut -c1-200)"
    workers_err="${workers_err% }"
    rm -f "$e"
    return 1
  fi
  rm -f "$e"
  # The two answers go in one stream, split at a record separator: JSON
  # never holds that byte unescaped.
  if ! workers_all="$(printf '%s\036%s' "$n" "$p" | python3 -c '
import calendar, json, re, sys, time
now = int(sys.argv[1]) / 1000
def mask(s):  # as mask() does, for a field cut here
    return re.sub(r"(?<![0-9])[0-9]{12}(?![0-9])", "<account>", s)
nodes, pods = sys.stdin.read().split("\x1e")
nodes = json.loads(nodes).get("items") or []
pods = {(q.get("metadata") or {}).get("name"): q for q in json.loads(pods).get("items") or []}
def ago(t):
    try:
        return "%d s" % (now - calendar.timegm(time.strptime(t, "%Y-%m-%dT%H:%M:%SZ")))
    except (TypeError, ValueError):
        return "? s"
for n in nodes:
    sp, st = n.get("spec") or {}, n.get("status") or {}
    if sp.get("role") != "worker":
        continue
    name, zone, state = n["metadata"]["name"], sp.get("zone") or "-", st.get("state") or "-"
    d = "%s (%s): %s" % (name, zone, state)
    if st.get("reason"):
        d += " (%s)" % mask(st["reason"])[:100]
    if st.get("lastUpdated"):
        d += ", status written %s ago" % ago(st["lastUpdated"])
    for c in st.get("conditions") or []:
        if c.get("status") == "True":
            d += ", %s for %s" % (c.get("type"), ago(c.get("lastTransitionTime")))
    q = pods.get(st.get("podName") or name)
    ip = "-"
    if q is None:
        d += "; no pod"
    else:
        qs = q.get("status") or {}
        ip = qs.get("podIP") or "-"
        cs = qs.get("containerStatuses") or []
        d += "; pod %s, %d/%d ready, %d restarts" % (qs.get("phase") or "-", sum(1 for c in cs if c.get("ready")),
                                                     len(cs), sum(c.get("restartCount") or 0 for c in cs))
        for c in cs:
            w = (c.get("state") or {}).get("waiting") or {}
            if w.get("reason"):
                d += ", %s %s" % (c.get("name"), w["reason"])
        for c in qs.get("conditions") or []:
            if c.get("type") == "Ready":
                d += ", %s for %s" % ("ready" if c.get("status") == "True" else "not ready", ago(c.get("lastTransitionTime")))
        if (q.get("metadata") or {}).get("deletionTimestamp"):
            d += ", being deleted"
        if (q.get("spec") or {}).get("nodeName"):
            d += ", on " + q["spec"]["nodeName"]
    print("%s %s %s %s\t%s" % (name, zone, state, ip, d))' "$1" 2>/dev/null)"; then
    workers_all="" workers_err="the answer was not JSON"
    return 1
  fi
  return 0
}
# wait_workers: reads the workers (workers_read) every 5 s, for up to 5
# minutes, until two or more are Serving in two or more zones. Run
# m4p-1205c read them once, with no wait, at the end of N1's load: one
# Serving worker, so a FAIL, and the next steps had no second worker,
# though the other worker was Serving later. A read that fails is counted
# and the wait goes on. Sets workers (each Serving worker as "name zone
# pod-IP", from the last read that worked), worker_dump (every worker's
# record, from that read), worker_ok and worker_tries (reads that worked,
# and all), and worker_waited (seconds).
wait_workers() {
  local t0 t
  workers="" worker_dump="" worker_ok=0 worker_tries=0
  t0=$(now_ms)
  t=$t0
  while :; do
    worker_tries=$((worker_tries + 1))
    if workers_read "$t"; then
      worker_ok=$((worker_ok + 1))
      workers="$(cut -f1 <<<"$workers_all" | awk '$3 == "Serving" {print $1, $2, ($4 == "-" ? "" : $4)}')"
      worker_dump="$(awk -F'\t' '{printf "%s%s", (NR > 1 ? "; " : ""), $2}' <<<"$workers_all")"
      # Two zones of Serving workers are two workers at least.
      [[ "$(awk '{print $2}' <<<"$workers" | sort -u | grep -c .)" -ge 2 ]] && break
    fi
    t=$(now_ms)
    (( t - t0 < 300000 )) || break
    sleep 5
  done
  worker_waited=$(( (t - t0) / 1000 ))
}
# workers_step: the install's first check on the workers, after
# wait_workers. A PASS keeps every worker's record as an evidence line; a
# FAIL says how many reads worked, what the last failed one said, and
# every worker's record, so the next run shows why one was not Serving.
workers_step() {
  local n z why
  wait_workers
  n="$(grep -c . <<<"$workers")"
  z="$(awk '{print $2}' <<<"$workers" | sort -u | grep -c .)"
  if [[ "$z" -ge 2 ]]; then
    step 0 "two or more workers Serving, in $z zones, after $worker_waited s"
    echo "   workers: $(mask <<<"$worker_dump" | cut -c1-1500)"
    return 0
  fi
  why="$n Serving"
  [[ -z "$workers" ]] || why="$why ($(tr '\n' ';' <<<"$workers" | sed 's/;$//; s/;/; /g'))"
  why="$why, $worker_ok of $worker_tries reads worked"
  [[ -z "$workers_err" ]] || why="$why; the last read failed: $workers_err"
  why="$why; every worker: ${worker_dump:-none read}"
  step 1 "two or more workers Serving, in $z zones, after $worker_waited s" "$(mask <<<"$why" | cut -c1-1500)"
}
workers_step
bad=""
while read -r name _ _; do
  cs="$(k -n "$wns" get pod "$name" -o jsonpath='{.spec.containers[*].name}')"
  [[ "$cs" == "agent egress" ]] || bad="$bad $name:[$cs]"
done <<<"$workers"
[[ -z "$bad" ]]; step $? "each worker pod is a pod-mode worker: sandboxd and its egress gateway, no runtime container" "$bad"
bad=""
while read -r name _ _; do
  line="$(k -n "$wns" logs "$name" -c agent 2>/dev/null | grep -m1 'pod mode: capacity is what the worker may place')"
  [[ "$line" == *"$quota"* ]] || bad="$bad $name:[${line:-no capacity line}]"
done <<<"$workers"
[[ -z "$bad" ]]; step $? "each worker reports its pool's quota as its capacity, machine floors off ($quota)" "$bad"
enforce="$(k get namespace "$wns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')"
[[ "$enforce" == restricted ]]; step $? "the worker namespace enforces Pod Security restricted" "$enforce"
ca="$(k -n "$sns" get configmap aerolvm-worker-ca -o jsonpath='{.data.ca\.crt}' 2>/dev/null)"
grep -q "BEGIN CERTIFICATE" <<<"$ca"; step $? "the operator published the cell's CA in the sandbox namespace" "no aerolvm-worker-ca"

echo "== the API"
k -n "$ns" port-forward svc/aerolvm-gateway "$port:21212" >/dev/null 2>&1 &
pf=$!
for _ in $(seq 1 30); do curl -sf --max-time 5 -o /dev/null "http://127.0.0.1:$port/ready" && break; sleep 1; done
api="http://127.0.0.1:$port/v1"
auth="$(mktemp "${TMPDIR:-/tmp}/podmode-auth.XXXXXX")"
# printf is a shell builtin: the token reaches the file through no
# process's arguments.
printf 'Authorization: Bearer %s\n' "$(k -n "$ns" get secret aerolvm-admin -o jsonpath='{.data.token}' | base64 -d)" > "$auth"
# create sets out (the answer) and id (the new sandbox's), and keeps the
# id for the clean-up. A create that gives no id returns 1 with why set to
# what came back: the HTTP status (000: no answer), curl's exit (28: it
# gave up at create_max), the time it took and the answer, masked and cut.
# It also prints what the sandbox namespace was waiting for (waiting_for).
create() {
  local t0 rc=0 code
  t0=$(now_ms)
  out="$(curl -s --max-time "$create_max" -w '\n%{http_code}' -H "@$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes" -d "$1")" || rc=$?
  code="${out##*$'\n'}"
  out="${out%$'\n'*}"
  [[ "$code" =~ ^[0-9]{3}$ ]] || code=000
  id="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
  if [[ -n "$id" ]]; then made+=("$id"); return 0; fi
  why="HTTP $code, curl exit $rc, after $(( ($(now_ms) - t0) / 1000 )) s: $(printf '%s' "${out:-no answer}" | tr '\n' ' ' | mask | cut -c1-300)"
  waiting_for
  return 1
}
# waiting_for: what a create that gave no sandbox may have waited on, as
# "   | " lines: the sandbox namespace's pods that are not running, its
# latest events, and on EKS the NodeClaims (the machines Auto Mode is
# making, or not making past the NodePool's limit). Masked and cut.
waiting_for() {
  {
    echo "pods not running in $sns:"
    k -n "$sns" get pods --field-selector=status.phase!=Running -o wide 2>&1 | tail -n 10
    echo "latest events in $sns:"
    k -n "$sns" get events --sort-by=.lastTimestamp 2>&1 | tail -n 15
    if [[ "$eks" == 1 ]]; then
      echo "NodeClaims:"
      k get nodeclaims.karpenter.sh -o wide 2>&1 | tail -n 10
    fi
  } | mask | cut -c1-240 | sed 's/^/   | /'
}
# run <sandbox> <shell command>: prints what the command printed. An API
# error ({"error": ...}) is printed as "error: <it>", so a check that did
# not run can say why (probe_line); no answer at all prints nothing.
run() {
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  curl -s --max-time 90 -H "@$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes/$1/toolbox/process/execute" -d "$body" |
    j "d.get('result','')+d.get('stdout','')+d.get('stderr','')+('error: '+str(d['error']) if d.get('error') else '')" 2>/dev/null
}
# pod_of prints "pod-name worker uid" of sandbox id's pod. Each read here
# of the sandbox pods is bounded by --request-timeout, so a hung API call
# cannot hold a timed wait.
pod_of() {
  k -n "$sns" get pods -o json --request-timeout=10s | python3 -c '
import json, sys
id = sys.argv[1]
for p in json.load(sys.stdin)["items"]:
    m = p["metadata"]
    if m.get("annotations", {}).get("aerolvm.io/sandbox-id") == id or m["name"] == id:
        print(m["name"], m.get("labels", {}).get("aerolvm.io/node", ""), m["uid"], m.get("deletionTimestamp", ""))' "$1"
}
# pod_of_wait: pod_of, read again (5 reads, 2 s apart) while it prints
# nothing. A failed kubectl call prints nothing, as a missing pod does, so
# one failed read must not decide a step (run m4p-1205b).
pod_of_wait() {
  local o="" _
  for _ in 1 2 3 4 5; do
    o="$(pod_of "$1")"
    [[ -n "$o" ]] && break
    sleep 2
  done
  printf '%s\n' "$o"
}
# lease_ms_of <pod>: the lease its spec gives it (SB_POD_LEASE_MS, in ms),
# or nothing: a fenced sandbox's pod holds one, an unfenced one none.
lease_ms_of() {
  k -n "$sns" get pod "$1" -o json --request-timeout=10s | python3 -c '
import json, sys
s = json.load(sys.stdin)["spec"]
print({e["name"]: e.get("value") for c in s["containers"] for e in c.get("env", [])}.get("SB_POD_LEASE_MS", ""))'
}
# egress_check sandbox, worker pod IP, label: the pod's DNS server and
# proxy are the worker's own gateway; an allowed host answers and another
# is refused.
egress_check() {
  local id="$1" wip="$2" what="$3" pod out
  read -r pod _ _ _ <<<"$(pod_of "$id")"
  out="$(k -n "$sns" get pod "$pod" -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)["spec"]
env = {e["name"]: e.get("value") for c in s["containers"] for e in c.get("env", [])}
print(s.get("dnsConfig", {}).get("nameservers"), env.get("SB_POD_EGRESS_PROXY"))')"
  [[ "$out" == "['$wip'] http://$wip:15080" ]]; step $? "$what: the pod's DNS server and proxy are its own worker's gateway ($wip)" "$out"
  out="$(run "$id" "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
  grep -q 'code=200' <<<"$out"; step $? "$what: an allowed host answers through the gateway" "$out"
  out="$(run "$id" "curl -sS -m 20 -o /dev/null https://$blocked_host/ 2>&1; echo rc=\$?")"
  grep -q '403' <<<"$out"; step $? "$what: a host the rules do not allow is refused (403)" "$out"
}
rules='"network_allow_out":["'"$allowed_host"'"]'
body() { echo '{"image":"'"$image"'","runtime":"'"$runtime"'","cpu":'"$cpu"',"memory_mb":'"$memory_mb"',"container_command":["sleep","36000"],'"$rules$1"'}'; }

# gateway_step <worker> <zone> <worker pod IP>: a sandbox placed in the
# worker's zone runs on it, its pod is pinned to that zone, and its
# gateway is the worker's own. A create that gives no sandbox, or a
# sandbox with no pod, is one FAIL, and the checks that needed it a SKIP
# behind it. The first sandbox made is kept (first_id, first_ip) for the
# checks after.
gateway_step() {
  local name="$1" zone="$2" wip="$3" pod owner aff node_zone
  if ! create "$(body ',"placement":{"zone":"'"$zone"'"}')"; then
    step 1 "a sandbox placed in $zone runs on worker $name" "the create gave no sandbox: $why"
    skip "worker $name: its pod's zone and its gateway" "no sandbox on it"
    return 0
  fi
  read -r pod owner _ _ <<<"$(pod_of_wait "$id")"
  if [[ -z "$pod" ]]; then
    step 1 "a sandbox placed in $zone runs on worker $name ($id)" "no pod of the sandbox in $sns"
    skip "worker $name: its pod's zone and its gateway" "no pod to check"
    return 0
  fi
  if [[ -z "$first_id" ]]; then first_id="$id" first_ip="$wip"; fi
  [[ "$owner" == "$name" ]]; step $? "a sandbox placed in $zone runs on worker $name ($id)" "$out / owner $owner"
  aff="$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values[0]}')"
  node_zone="$(k get node "$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.nodeName}')" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}')"
  [[ "$aff" == "$zone" && "$node_zone" == "$zone" ]]; step $? "its pod is pinned to and runs in its worker's zone ($aff, on a $node_zone machine)" "$aff $node_zone"
  egress_check "$id" "$wip" "worker $name"
}

echo "== a gateway per worker"
first_id="" first_ip=""
while read -r name zone wip; do gateway_step "$name" "$zone" "$wip"; done <<<"$workers"
curl_rc() { local r="${1##*rc=}"; echo "${r%%[^0-9]*}"; }
# sandbox_pods_on <worker> <pod>: the sandbox pods running on worker, as
# "<all> <by name prefix>", or "error <why>" (masked before it is cut).
# all: the pods worker's gateway policy selects, by its labels
# (aerolvm.io/node=<worker>, app.kubernetes.io/component=sandbox; the
# operator's workerGatewayPolicy), whatever their names: Running, and not
# being deleted. With one, the policy selects something real, so a leak
# would show. by name prefix: those of them with the same name before the
# last "-" as pod (sb for sb-624d2bf6e4310c62; "?" with no pod). EKS's
# network policy agent groups pods by that part of the name (AWS's "Limit
# Pod traffic with Kubernetes network policies", Considerations), so on
# old pod names it shows why a leak happened. It is evidence only: it
# decides nothing, as unique pod names would make it 0 for good.
# Warm-pool pods (aerolvm.io/warm-pool=true, kubepod's LabelWarmPool) are
# left out, by the selector and again here: a parked pod is no sandbox. A
# claim writes nothing to Kubernetes, so a claimed pod keeps the label and
# is left out too; that can only make a timeout NOT PROVEN, never a false
# PASS, and the proof's own sandboxes (with a command) never come from the
# pool.
sandbox_pods_on() {
  local o e rc=0
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-peers.XXXXXX")" || { echo "error no temporary file"; return 0; }
  o="$(k -n "$sns" get pods -l "aerolvm.io/node=$1,app.kubernetes.io/component=sandbox,aerolvm.io/warm-pool!=true" -o json --request-timeout=10s 2>"$e")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    echo "error $(head -1 "$e" | mask | trimpath | tr -s ' ' | cut -c1-100)"
    rm -f "$e"
    return 0
  fi
  rm -f "$e"
  python3 -c '
import json, sys
group, n, same = sys.argv[1].rsplit("-", 1)[0], 0, 0
for p in json.load(sys.stdin).get("items") or []:
    m, st = p.get("metadata") or {}, p.get("status") or {}
    parked = (m.get("labels") or {}).get("aerolvm.io/warm-pool") == "true"
    if st.get("phase") == "Running" and not m.get("deletionTimestamp") and not parked:
        n += 1
        same += m.get("name", "").rsplit("-", 1)[0] == group
print(n, same if sys.argv[1] else "?")' "$2" <<<"$o" 2>/dev/null || echo "error the answer was not the pods' JSON"
}
# policy_evidence <when>: with AEROL_PODCLUSTER_POLICY_FILE set, adds the
# sandbox namespace's PolicyEndpoints (EKS's networking.k8s.aws resource:
# the pods each network policy applies to, and its rules) to that file,
# masked, under a line that says when. A cluster without the resource adds
# nothing; another failed read adds a line that says so, masked, then cut.
policy_evidence() {
  local f="${AEROL_PODCLUSTER_POLICY_FILE:-}" o e rc=0
  [[ -n "$f" ]] || return 0
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-pe.XXXXXX")" || return 0
  o="$(k -n "$sns" get policyendpoints.networking.k8s.aws -o yaml --request-timeout=20s 2>"$e")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    grep -q "have a resource type" "$e" ||
      echo "== $1: the PolicyEndpoints could not be read: $(head -1 "$e" | mask | trimpath | tr -s ' ' | cut -c1-200)" >> "$f"
  else
    { echo "== $1, $(date -u +%Y-%m-%dT%H:%M:%SZ)"; mask <<<"$o"; } >> "$f"
  fi
  rm -f "$e"
  return 0
}
# iso <exit code> <name> <why>: one line of isolation_checks. An answer
# (exit code not 0) is a FAIL, whatever else holds; a timeout is a PASS
# only when np (set by isolation_checks) is empty, else NOT PROVEN with np.
iso() { if [[ "$1" != 0 ]]; then step 1 "$2" "$3"; elif [[ -z "$np" ]]; then step 0 "$2"; else not_proven "$2" "$np"; fi; }
# probe_line <tcp|udp> <output> <what> <address>: the line of one probe
# of isolation_checks (who, counts and np are its). Output with no exit code
# (rc=), or a curl probe with no connect time, is a probe that did not run
# (the exec failed): NOT PROVEN, with what came back, never a FAIL that
# reads like a leak. A curl probe passes only on exit 28 with no
# connection made (connect=0.000000: the connect itself timed out). A
# port that took the connection and then said nothing also ends in 28,
# but with a connect time: that is a reach, so a FAIL. busybox's nslookup
# passes only on "connection timed out"; with no nslookup, NOT PROVEN.
probe_line() {
  local kind="$1" raw="$2" what="$3" addr="$4" c shown u=answered
  shown="$(printf '%s' "$raw" | tr '\n' ' ' | mask | cut -c1-200)"
  if [[ "$kind" == udp && "$raw" == *no-nslookup* ]]; then
    not_proven "$who $what ($addr; $counts)" "the sandbox's image has no nslookup, so it was not tried"
  elif [[ ! "$raw" =~ rc=[0-9] || ( "$kind" == tcp && "$raw" != *connect=* ) ]]; then
    not_proven "$who $what ($addr; $counts)" "the check did not run: ${shown:-no answer from the sandbox}"
  elif [[ "$kind" == udp ]]; then
    [[ "$raw" == *"connection timed out"* ]] && u="timed out"
    [[ "$u" == "timed out" ]]; iso $? "$who $what ($addr; nslookup $u; $counts)" "$shown"
  else
    c="$(curl_rc "$raw")"
    [[ "$c" == 28 && "$raw" == *"connect=0.000000"* && "$raw" != *"code=200"* ]]; iso $? "$who $what ($addr; curl $c; $counts)" "$shown"
  fi
  return 0
}
# isolation_checks <sandbox> <its pod> <who> <worker> <its address>: the
# sandbox's pod reaches only its own worker's gateway (the operator's
# <worker>-gateway policy), so worker's gateway must not answer it at all,
# on any of its ports: used as the proxy (15080), straight to the proxy
# port with no proxy, and its DNS port (53) over TCP and over UDP. The
# policy drops the packets, so each connect times out (curl exit 28 with
# no connection made, nslookup's "connection timed out"; probe_line). Any
# answer, a refusal or a connection that then says nothing too, means the
# packets reached the other worker's pod: in run m4p-1205e its proxy
# answered 403 (curl exit 56) and its DNS port took a TCP connection.
#
# A timeout counts only when worker ran a sandbox pod, by any name, both
# before and after the checks (sandbox_pods_on): with none, its policy had
# nothing to select, and the run proves nothing. Runs m4p-1205b and
# m4p-1205d passed this way, as the other worker's create had failed. So
# then each timeout is NOT PROVEN, and an answer is a FAIL all the same.
# Each line ends with both counts, the by-name-prefix one as evidence
# only. A sandbox image with no nslookup makes the UDP check NOT PROVEN.
#
# Its locals must not share a name with a global the functions it calls
# read. Bash looks a name up through its callers, so a local "ctx" here
# once hid the kubectl context k() reads, and under set -u every kubectl
# call inside failed with "ctx: unbound variable" (run m4p-1205f: each
# check NOT PROVEN, though the other worker ran a sandbox).
isolation_checks() {
  local id="$1" pod="$2" who="$3" o="$4" oip="$5" before after o1 o2 o3 o4 np="" counts
  local re='^[0-9]+ [0-9?]+$' bn="" bp="" an="" ap=""
  before="$(sandbox_pods_on "$o" "$pod")"
  o1="$(run "$id" "curl -sS --connect-timeout 8 -m 12 -x http://$oip:15080 -o /dev/null -w 'code=%{http_code} connect=%{time_connect}\n' https://$allowed_host/ 2>&1; echo rc=\$?")"
  o2="$(run "$id" "curl -sS --noproxy '*' --connect-timeout 8 -m 12 -o /dev/null -w 'code=%{http_code} connect=%{time_connect}\n' http://$oip:15080/ 2>&1; echo rc=\$?")"
  o3="$(run "$id" "curl -sS --noproxy '*' --connect-timeout 8 -m 12 -w 'connect=%{time_connect}\n' telnet://$oip:53 </dev/null 2>&1; echo rc=\$?")"
  # busybox's nslookup (the curl image's) gives up by itself after about
  # 5 s with "connection timed out".
  o4="$(run "$id" "command -v nslookup >/dev/null || { echo no-nslookup; exit 0; }; nslookup $allowed_host $oip 2>&1; echo rc=\$?")"
  after="$(sandbox_pods_on "$o" "$pod")"
  [[ "$before" =~ $re ]] && read -r bn bp <<<"$before"
  [[ "$after" =~ $re ]] && read -r an ap <<<"$after"
  counts="sandbox pods on $o: ${bn:-$before}, then ${an:-$after}; peers by name prefix: ${bp:--}, then ${ap:--}"
  if [[ ! "$bn" =~ ^[1-9] || ! "$an" =~ ^[1-9] ]]; then
    np="worker $o did not run a sandbox pod both before and after the check, so its gateway policy selected nothing, and a timeout proves nothing"
  fi
  probe_line tcp "$o1" "cannot use worker $o's gateway as its proxy" "$oip:15080"
  probe_line tcp "$o2" "cannot reach worker $o's proxy port straight, with no proxy" "$oip:15080"
  probe_line tcp "$o3" "cannot reach worker $o's DNS port over TCP" "$oip:53"
  probe_line udp "$o4" "cannot reach worker $o's DNS port over UDP" "$oip:53"
  return 0
}
# cross_worker_step: from the first sandbox made above (first_id, on
# first_ip), its own worker's proxy, named by hand, answers; then
# isolation_checks to every other worker in workers. A SKIP only for a
# cause that already FAILed above: no sandbox made (each gateway step
# failed), or fewer than two workers. No other worker with an address is a
# FAIL here: nothing above failed for it.
cross_worker_step() {
  local others pod o oip
  others="$(awk -v f="$first_ip" '$3 != "" && $3 != f {print $1, $3}' <<<"$workers")"
  if [[ -z "$first_id" ]]; then
    skip "a sandbox reaches its own worker's proxy, and no other worker's" "no sandbox was made above"
  elif [[ "$(grep -c . <<<"$workers")" -lt 2 ]]; then
    skip "a sandbox reaches its own worker's proxy, and no other worker's" "no second worker (above)"
  elif [[ -z "$others" ]]; then
    step 1 "a sandbox reaches its own worker's proxy, and no other worker's" "no other worker has a pod address: $(tr '\n' ';' <<<"$workers")"
  else
    out="$(run "$first_id" "curl -sS -m 20 -x http://$first_ip:15080 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
    grep -q 'code=200' <<<"$out"; step $? "a sandbox reaches its own worker's proxy by address ($first_ip)" "$out"
    read -r pod _ <<<"$(pod_of_wait "$first_id")"
    policy_evidence "the first sandbox's check ($first_id on $first_ip)"
    while read -r o oip <&3; do isolation_checks "$first_id" "$pod" "sandbox $first_id" "$o" "$oip"; done 3<<<"$others"
  fi
  return 0
}
cross_worker_step

# pod_state <pod> <uid>: one read of the pod, by UID, as
#   there <phase> <deletionTimestamp or -> <owners> <exit or -> <message>
# (owners: how many ownerReferences it has; exit and message: its
# container's own record of its end, the message's first line), or "gone"
# (the API says NotFound, or the name is a new pod's now), or "error
# <why>" (the read failed some other way: that proves nothing). Its stderr
# is kept apart from the JSON: a warning there (an exec plugin's, say)
# must not turn a good read into an error. The error and the message are
# masked before they are cut, as in workers_read.
pod_state() {
  local o e rc=0
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-state.XXXXXX")" || { echo "error no temporary file"; return 0; }
  o="$(k -n "$sns" get pod "$1" -o json --request-timeout=10s 2>"$e")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    if grep -q '(NotFound)' "$e"; then echo gone; else echo "error $(head -1 "$e" | mask | trimpath | tr -s ' ' | cut -c1-100)"; fi
    rm -f "$e"
    return 0
  fi
  rm -f "$e"
  python3 -c '
import json, re, sys
p = json.load(sys.stdin)
m = p["metadata"]
if m["uid"] != sys.argv[1]:
    print("gone")
    sys.exit()
end = "- -"
for c in p.get("status", {}).get("containerStatuses", []):
    t = c.get("state", {}).get("terminated")
    if t:
        msg = (t.get("message") or "").splitlines()
        if msg:  # masked as mask() does, then cut
            msg[0] = re.sub(r"(?<![0-9])[0-9]{12}(?![0-9])", "<account>", msg[0])
        end = "%s %s" % (t.get("exitCode"), msg[0][:80] if msg else "-")
        break
print("there", p.get("status", {}).get("phase") or "-", m.get("deletionTimestamp") or "-", len(m.get("ownerReferences") or []), end)' "$2" <<<"$o" 2>/dev/null ||
    echo "error the answer was not a pod's JSON"
}
# pod_answer <pod> <uid>: pod_state's first word (there, gone or error),
# read again (10 reads, 1 s apart) while it is error: a failed read is not
# "gone" (m4p-1205b), so only the API's answer decides.
pod_answer() {
  local st=error _
  for _ in $(seq 1 10); do
    read -r st _ <<<"$(pod_state "$1" "$2")"
    [[ "$st" == error ]] || break
    sleep 1
  done
  echo "$st"
}
# old_pod_gone_step <pod> <uid>: the old pod (by UID) is gone before the
# new one runs. Only gone passes: there fails, and so does error (reads
# that kept failing prove nothing).
old_pod_gone_step() {
  local old_state
  old_state="$(pod_answer "$1" "$2")"
  [[ "$old_state" == gone ]]; step $? "the old pod (by UID) is gone before the new one runs" "the old pod: $old_state"
}
# sweep_step: once worker wa has left the cluster (its AerolNode is gone),
# its unfenced sandbox's pod (upod, by UID uuid) is deleted. Only the
# API's NotFound (or a new pod of the name) is deleted: a failed read
# proves nothing (m4p-1205b), so it never passes this.
sweep_step() {
  local swept=1 ust=""
  for _ in $(seq 1 180); do
    k -n "$ns" get aerolnode "$wa" >/dev/null 2>&1 && { sleep 2; continue; }
    read -r ust _ <<<"$(pod_state "$upod" "$uuid")"
    if [[ "$ust" == gone ]]; then swept=0; break; fi
    sleep 2
  done
  step "$swept" "once worker $wa has left the cluster, its unfenced sandbox's pod is deleted" "the pod: ${ust:-not read}; $(k -n "$sns" get pod "$upod" -o wide 2>&1 | mask | tail -1)"
}
# who_deleted <pod> <lost worker>: who asked for the old pod's delete, from
# the logs of the last 15 minutes: a worker taking the sandbox over (kubepod
# retire), or the operator sweeping the pods of a worker gone for good.
# The last grep reads all it is given (no -q): one that stops at its first
# match can end the pipe with SIGPIPE (141 under pipefail), a false "no".
who_deleted() {
  local p by=""
  for p in $(k -n "$wns" get pods -o name 2>/dev/null); do
    if k -n "$wns" logs "$p" -c agent --since=15m 2>/dev/null | grep -F 'asked Kubernetes to stop its earlier pod' | grep -F "$1" >/dev/null; then
      by="$by, worker ${p#pod/} taking the sandbox over"
    fi
  done
  if k -n "$ns" logs deploy/aerolvm-operator --since=15m 2>/dev/null | grep -F 'removed the sandbox pods of a worker that left the cluster' | grep -F "$2" >/dev/null; then
    by="$by, the operator sweeping $2's pods"
  fi
  echo "${by#, }"
}
# lease_end <ended> <alive at> <deleted at> <gone at> <who>: how a fenced
# sandbox's old pod ended, as one word. Both lease checks read the end
# with this one function, so they read it the same way: the failover's
# (lease_verdict) and the cut-off worker's (cut_lease_verdict). They judge
# a takeover differently (see each). The arguments are watch_old_pod's
# (ended "<exit> <message>"; the "at"s are seconds, or empty) and
# who_deleted's answer, asked whenever a delete or a removal was seen
# (watch_lease).
#   takeover  a worker taking the sandbox over asked for the delete while
#             the pod was still seen running (alive at >= deleted at), or
#             it was deleted or removed with no lease end, and a takeover
#             is named. kubepod's retire logs its line only when it asks
#             for the first delete (a pod with no deletionTimestamp yet),
#             so a takeover named beside a delete seen is the one that
#             asked;
#   lease     exit 75 with an "aerolvm:" message (toolboxd's, when the
#             lease runs out), with no such takeover: the lease ended it,
#             whoever else asked for a delete;
#   deleted   a deletionTimestamp seen, by anyone else, and no lease end;
#   removed   gone with no delete and no end seen (a delete with no grace);
#   other     another end (exit 75 with no "aerolvm:" message too);
#   running   no end, and seen running;
#   none      no read of it worked.
lease_end() {
  local ended="$1" alive="$2" del="$3" gone="$4" who="$5"
  if [[ "$who" == *"taking the sandbox over"* ]] &&
    { [[ -n "$del" && -n "$alive" && "$alive" -ge "$del" ]] || [[ -n "$del$gone" && "$ended" != "75 aerolvm:"* ]]; }; then
    echo takeover
  elif [[ "$ended" == "75 aerolvm:"* ]]; then
    echo lease
  elif [[ -n "$del" ]]; then
    echo deleted
  elif [[ -n "$gone" ]]; then
    echo removed
  elif [[ -n "$ended" ]]; then
    echo other
  elif [[ -n "$alive" ]]; then
    echo running
  else
    echo none
  fi
}
# lease_verdict <s> <ended> <alive at> <deleted at> <gone at> <errors>
# <owners> <who>: how the fenced sandbox's old pod ended, s seconds after
# its worker went (the "at"s count from then too; errors counts the reads
# that failed and proved nothing), read by lease_end: lease is a PASS,
# naming who asked for a delete, if one was seen; deleted and removed are
# NOT PROVEN, with who asked (the lease never got its turn); a takeover is
# never a FAIL here (see below), so it counts as lease if the lease ended
# the pod, else as deleted or removed; any other end, or none, is a FAIL.
# A sandbox pod has no ownerReferences (the driver sets none, and its
# worker is in another namespace), so garbage collection never removes it:
# owners other than 0 is a FAIL of its own.
lease_verdict() {
  local s="$1" ended="$2" alive="$3" del="$4" gone="$5" errs="$6" owners="$7" who="$8" seen name end after="still there"
  seen="last seen running at ${alive:-none}, delete asked at ${del:-none seen}, gone at ${gone:-not seen}, ${errs} failed reads, ${owners:-?} owners"
  name="the fenced sandbox's old pod ends by its lease"
  [[ -n "$gone" ]] && after="gone"
  [[ -n "$ended" ]] && after="exit $ended"
  if [[ -n "$owners" && "$owners" != 0 ]]; then
    step 1 "the fenced sandbox's old pod has no owner, so no garbage collector removes it" "$owners ownerReferences"
  fi
  end="$(lease_end "$ended" "$alive" "$del" "$gone" "$who")"
  # Why a takeover is no FAIL here, but is in cut_lease_verdict: do not
  # make the two the same. Here the proof deletes the worker's pod. The
  # operator's lost() (operator/internal/controller/node_controller.go)
  # then deletes the node from the cluster, and Cluster.deleteNodeLocal
  # (internal/cluster/node_lifecycle.go) moves its sandboxes to new owners
  # at once (evictOwnerPlacements), with no SB_DEAD_OWNER_GRACE wait: pod
  # mode has no ownership lease file (internal/config/kubepod.go refuses
  # SB_OWNERSHIP_LEASE_FILE). So the operator's sweep and the new owner's
  # retire (internal/runtime/kubepod/lease.go) race to delete the old pod,
  # often while its lease still runs (run m4p-1205c: the sweep won, 4 s
  # after). Either way nothing is broken, and the lease never got its
  # turn: NOT PROVEN, or a PASS if the lease still ended it. On a cut-off
  # worker its pod stays, so only the 30 s grace hands the sandbox on, and
  # a takeover's delete while the pod still ran is a FAIL there.
  if [[ "$end" == takeover ]]; then
    if [[ "$ended" == "75 aerolvm:"* ]]; then
      end=lease
    elif [[ -n "$del" ]]; then
      end=deleted
    else
      end=removed
    fi
  fi
  case "$end" in
    lease) step 0 "$name, $s s after its worker went (exit $ended; $seen${del:+; the delete asked by ${who:-no log line names it}})" ;;
    deleted) not_proven "$name" "it was deleted first, $del s after its worker went (asked by ${who:-no log line names it}), then $after; $seen" ;;
    removed) not_proven "$name" "it was removed at once, gone $gone s after its worker went, never seen being deleted or ending (asked by ${who:-no log line names it}); $seen" ;;
    other) step 1 "$name, $s s after its worker went" "it ended another way: exit $ended; $seen" ;;
    *) step 1 "$name, $s s after its worker went" "it did not end; $seen" ;;
  esac
}

# watch_old_pod <pod> <uid> <t_lost> [<bound s>]: the old pod ends by its
# own lease once nobody renews it: toolboxd exits 75 with an "aerolvm:
# ..." termination message (the pod never restarts: restartPolicy Never).
# Reads it every half second (pod_state), for up to 2 minutes, or until a
# read more than bound seconds after t_lost, until its container's own
# record shows an end, or it is gone. Sets ended ("<exit> <message>"),
# del_at, gone_at, seen_at and alive_at (seconds after t_lost: when a
# delete was first seen, when it went, the last read, the last read that
# found it there with no end), errs (reads that failed and proved
# nothing) and owners. Only gone (the API's NotFound, or a new UID) ends
# the wait as gone: run m4p-1205b read one failed kubectl call as gone
# while the pod was still Running. The kubelet records the container's
# end a moment before the pod's phase, so the check is on the container's
# own record.
watch_old_pod() {
  local st dts own ex msg at _
  ended="" del_at="" gone_at="" seen_at="" alive_at="" errs=0 owners=""
  for _ in $(seq 1 240); do
    read -r st _ dts own ex msg <<<"$(pod_state "$1" "$2")"
    at=$(( ($(now_ms) - $3) / 1000 ))
    seen_at="$at"
    case "$st" in
      gone) gone_at="$at"; break ;;
      there)
        owners="$own"
        [[ -z "$del_at" && "$dts" != - ]] && del_at="$at"
        if [[ "$ex" != - ]]; then ended="$ex $msg"; break; fi
        alive_at="$at" ;;
      *) errs=$((errs + 1)) ;;
    esac
    [[ -n "${4:-}" && "$at" -gt "${4:-0}" ]] && break
    sleep 0.5
  done
  return 0
}
# watch_lease <pod> <uid> <its worker> <t0> [<bound s>]: watch_old_pod,
# then who_deleted whenever a delete or a removal was seen, a lease end
# after it too (sets who; else empty). Both lease checks read the old
# pod's end this way, then name it with lease_end (review of #1623: asked
# only with no lease end, a takeover's delete before the lease's end went
# unseen).
watch_lease() {
  who=""
  watch_old_pod "$1" "$2" "$4" "${5:-}"
  if [[ -n "$del_at" || -n "$gone_at" ]]; then who="$(who_deleted "$1" "$3")"; fi
  return 0
}
# failover_lease_step <t_lost>: how the fenced sandbox's old pod (fpod, by
# UID fuid) ended after its worker wa went at t_lost: watch_lease, with no
# bound; its phase, read again (up to 20 reads, half a second apart) while
# it is still Running or Pending, for the record; then lease_verdict.
failover_lease_step() {
  local t_ended phase who _
  watch_lease "$fpod" "$fuid" "$wa" "$1"
  t_ended=$(now_ms)
  phase="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.status.phase}' 2>/dev/null)"
  for _ in $(seq 1 20); do
    [[ "$phase" == Running || "$phase" == Pending ]] || break
    sleep 0.5
    phase="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.status.phase}' 2>/dev/null)"
  done
  echo "   the old pod: then ${phase:-gone}"
  lease_verdict "$(( (t_ended - $1) / 1000 ))" "$ended" "$alive_at" "$del_at" "$gone_at" "$errs" "$owners" "$who"
}
# watch_recreate <sandbox> <old uid> <reads> [<deadline ms>]: reads the
# sandbox's pod every 2 s, at most reads times, until one with another UID
# is there: the sandbox made again. With a deadline (a now_ms time), it
# also stops at the first read that ends at or past it, but it always
# reads once. The deadline is on the clock, not a count of reads: a read
# takes its own time (two kubectl calls), and counting reads as 2 s each
# would stretch the cut-off worker's 90 s to about 110 s at 300 ms a
# call, and to about 160 s at 1 s (review of #1623). Sets new_owner and
# new_uid (or nothing), and overlap to 1 when a read found two pods of the
# sandbox at once: the new one beside the old. While the old pod exists,
# no second pod of the sandbox may.
watch_recreate() {
  local owner uid n _
  new_owner="" new_uid="" overlap=0
  for _ in $(seq 1 "$3"); do
    read -r _ owner uid _ <<<"$(pod_of "$1")"
    if [[ -n "$uid" && "$uid" != "$2" ]]; then
      new_owner="$owner" new_uid="$uid"
      break
    fi
    n="$(k -n "$sns" get pods -o json --request-timeout=10s | python3 -c '
import json, sys
id = sys.argv[1]
print(sum(1 for p in json.load(sys.stdin)["items"] if p["metadata"]["name"] == id or p["metadata"].get("annotations", {}).get("aerolvm.io/sandbox-id") == id))' "$1")"
    [[ "$n" -gt 1 ]] && overlap=1
    [[ -n "${4:-}" ]] && (( $(now_ms) >= $4 )) && break
    sleep 2
  done
  return 0
}
# failover_isolation_step: the recreated sandbox (fid, on new_owner) reaches
# no gateway but its own: isolation_checks to every other worker Serving
# now. With none, it is NOT PROVEN: nothing was there to check against.
failover_isolation_step() {
  local others pod o oip
  others="$(serving_workers | awk -v me="$new_owner" '$1 != me && $3 != "" {print $1, $3}')"
  if [[ -z "$others" ]]; then
    not_proven "after the failover: the recreated sandbox reaches no other worker's gateway" "no other worker with a pod address was Serving"
    return 0
  fi
  read -r pod _ <<<"$(pod_of_wait "$fid")"
  policy_evidence "after the failover ($fid on $new_owner)"
  while read -r o oip <&3; do isolation_checks "$fid" "$pod" "after the failover, sandbox $fid" "$o" "$oip"; done 3<<<"$others"
  return 0
}
# drain_step: the worker that holds the fenced sandbox after the failover
# is decommissioned; the sandbox moves to another worker, never beside its
# old pod, and its rules hold. With no recreated pod (new_uid) the
# failover step has the FAIL, and this is a SKIP behind it. Otherwise the
# sandbox's pod is read until a read gives it (pod_of_wait); if none does
# (failed reads, or a pod that went away), that is a FAIL: a SKIP here
# once left a run green with drain never tried (review of #1612).
drain_step() {
  local owner uid n t_moved _
  if [[ -z "$new_uid" ]]; then
    skip "drain: the fenced sandbox moves, and its rules hold" "no recreated pod (the failover above)"
    return 0
  fi
  # The cluster keeps its workers: a replacement for $wa joins.
  for _ in $(seq 1 90); do
    [[ "$(serving_workers | grep -v "^$new_owner " | grep -vc "^$wa ")" -ge 1 ]] && break
    sleep 5
  done
  read -r fpod fowner fuid _ <<<"$(pod_of_wait "$fid")"
  if [[ -z "$fowner" ]]; then
    step 1 "drain: the fenced sandbox moves, and its rules hold" "no pod of it on a worker after the failover (pod ${fpod:-none}): reads failed, or the pod went away"
    return 0
  fi
  k -n "$ns" annotate aerolnode "$fowner" aerolvm.io/decommission=true --overwrite >/dev/null
  t_drain=$(now_ms)
  moved_owner="" moved_uid="" overlap=0
  for _ in $(seq 1 240); do
    read -r _ owner uid _ <<<"$(pod_of "$fid")"
    if [[ -n "$uid" && "$uid" != "$fuid" ]]; then
      moved_owner="$owner" moved_uid="$uid"
      break
    fi
    n="$(k -n "$sns" get pods -o json --request-timeout=10s | python3 -c '
import json, sys
id = sys.argv[1]
print(sum(1 for p in json.load(sys.stdin)["items"] if p["metadata"]["name"] == id or p["metadata"].get("annotations", {}).get("aerolvm.io/sandbox-id") == id))' "$fid")"
    [[ "$n" -gt 1 ]] && overlap=1
    sleep 2
  done
  # The time, for the step's text, read once before the check.
  t_moved=$(( ($(now_ms) - t_drain) / 1000 ))
  [[ -n "$moved_uid" && "$moved_owner" != "$fowner" && "$overlap" == 0 ]]; step $? "drain: worker $fowner's fenced sandbox moves to $moved_owner, $t_moved s after the decommission, never beside its old pod" "owner $moved_owner overlap $overlap"
  if [[ -n "$moved_uid" ]]; then
    mip="$(k -n "$wns" get pod "$moved_owner" -o jsonpath='{.status.podIP}')"
    for _ in $(seq 1 60); do [[ "$(run "$fid" 'echo up')" == *up* ]] && break; sleep 2; done
    egress_check "$fid" "$mip" "after the drain, on $moved_owner"
  fi
  return 0
}

echo "== failover behind the fence (plan D17)"
read -r wa za _ <<<"$(head -1 <<<"$workers")"
fid="" fpod="" new_owner="" new_uid="" upod="" uuid="" moved_owner=""
cfid="" cfpod="" cfuid="" cflease="" pw=""
if ! create "$(body ',"placement":{"zone":"'"$za"'"},"failover":{"policy":"recreate"}')"; then
  step 1 "a failover.policy=recreate sandbox on worker $wa" "the create gave no sandbox: $why"
else
  fid="$id"
  read -r fpod fowner fuid _ <<<"$(pod_of_wait "$fid")"
  [[ -n "$fpod" && "$fowner" == "$wa" ]]; step $? "a failover.policy=recreate sandbox on worker $wa ($fid)" "$out / owner $fowner"
fi
if [[ -z "$fpod" ]]; then
  skip "failover behind the fence, a lost worker's leftovers, drain" "no fenced sandbox pod"
else
  lease="$(lease_ms_of "$fpod")"
  [[ -n "$lease" ]]; step $? "its pod holds a lease (SB_POD_LEASE_MS=$lease)" "no lease"
  # The fence's placement rule says only where it was made: a recreate goes
  # wherever there is room. An unfenced sandbox beside it stays with A.
  if ! create "$(body ',"placement":{"zone":"'"$za"'"}')"; then
    step 1 "an unfenced sandbox beside it on $wa" "the create gave no sandbox: $why"
  else
    uid_sb="$id"
    read -r upod uowner uuid _ <<<"$(pod_of_wait "$uid_sb")"
    [[ "$uowner" == "$wa" ]]; step $? "an unfenced sandbox beside it on $wa ($uid_sb)" "$out / owner $uowner"
  fi
  run "$fid" 'echo before > /tmp/marker' >/dev/null

  echo "   losing worker $wa (its pod deleted past the delete guard)"
  k -n "$wns" annotate pod "$wa" aerolvm.io/force-delete=true --overwrite >/dev/null
  t_lost=$(now_ms)
  k -n "$wns" delete pod "$wa" --wait=false >/dev/null
  failover_lease_step "$t_lost"
  # The new pod: same name, another worker, made only once the old one (by
  # UID) is gone. That holds however the old pod went: the new worker's
  # driver makes no pod while one of the sandbox's name is there (kubepod
  # retire answers ErrOldPodPresent until it is gone), and this checks it.
  watch_recreate "$fid" "$fuid" 240
  t_new=$(now_ms)
  [[ -n "$new_uid" && "$new_owner" != "$wa" && "$overlap" == 0 ]]; step $? "the sandbox is recreated on worker $new_owner, $(( (t_new - t_lost) / 1000 )) s after $wa went, never beside its old pod" "owner $new_owner uid $new_uid overlap $overlap"
  old_pod_gone_step "$fpod" "$fuid"
  if [[ -z "$new_uid" ]]; then
    skip "after the failover: the recreated sandbox's gateway and files" "no new pod"
  else
    nip="$(k -n "$wns" get pod "$new_owner" -o jsonpath='{.status.podIP}')"
    for _ in $(seq 1 60); do [[ "$(run "$fid" 'echo up')" == *up* ]] && break; sleep 2; done
    egress_check "$fid" "$nip" "after the failover, on $new_owner"
    failover_isolation_step
    out="$(run "$fid" 'cat /tmp/marker 2>&1 || echo NOFILE')"
    grep -q NOFILE <<<"$out"; step $? "the recreated sandbox is a new copy (a pod's files do not move)" "$out"
  fi

  echo "== a lost worker's leftovers"
  if [[ -z "$upod" ]]; then
    skip "once worker $wa has left the cluster, its unfenced sandbox's pod is deleted" "no unfenced sandbox pod"
  else
    sweep_step
  fi

  echo "== drain"
  drain_step
fi

echo "== a cut-off worker is not swept"
# A worker whose pod is still there, cut off from the network: gossip sees
# it gone, but it has not left the cluster for good, so the operator must
# keep its sandbox pods.
# cut_on: cuts worker $pw off from every pod and address, both ways, and
# sets cut_by to the kind of policy that does it (cut_err to kubectl's
# words, masked, when it fails). On kind: a deny-all NetworkPolicy on the
# worker's pod, and forget_flows drops the flows open before it.
#
# On EKS that NetworkPolicy cuts nothing (run m4p-1205b: Serving for 196 s
# and 90 s more). The chart's worker-ingress policy lets the servers,
# gateways and other workers in, and NetworkPolicies add up. And EKS's
# network policy agent keeps an open flow's verdict until the pod's policy
# state changes. Its NetworkPolicy state is one value, written to both
# directions. The worker-ingress policy had set it already ("policies
# applied", with an allow-all on egress, as that policy has no egress
# rules), so the deny-all changed the rules but neither direction's state,
# and gossip went on. Nothing here may change EKS's machines to drop those
# flows. Where the cluster has EKS's ClusterNetworkPolicy
# (networking.k8s.aws), the cut is a Deny rule each way in its Admin tier
# instead. An Admin Deny is checked before any NetworkPolicy and nothing
# overrides it (AWS's "Use Network Policies with EKS Auto Mode"). It is
# the worker's first cluster-tier rule, which changes its policy state,
# and the agent checks an open flow again when that state changed, at its
# next packet in the direction that opened it (aws-network-policy-agent,
# tc.v4ingress.bpf.c and tc.v4egress.bpf.c), so the Deny ends them too.
# Gossip sends both ways (memberlist's UDP probe and ack, and TCP), so
# each flow is cut within about one round trip. Kubelet's probes come from
# the node, not a pod, and still reach it, as on kind.
#
# Whether the cluster has the resource is read with --ignore-not-found: no
# resource is an empty answer. A read that fails (no answer, a lost login)
# is not "no resource": it returns 1 with the error in cut_err, a FAIL. It
# used to fall back to the NetworkPolicy, and then to NOT PROVEN lines
# saying the cluster had no ClusterNetworkPolicy (review of #1618).
cut_on() {
  local out crd=""
  cut_by="" cut_err=""
  if [[ "$eks" == 1 ]] && ! crd="$(k get crd clusternetworkpolicies.networking.k8s.aws --ignore-not-found -o name 2>&1)"; then
    cut_err="could not read whether this cluster has ClusterNetworkPolicy: $(mask <<<"$crd" | trimpath | tr '\n' ' ' | cut -c1-300)"
    return 1
  fi
  # The name, not just any output: a warning on stderr is not the resource.
  if [[ "$eks" == 1 && "$crd" == */clusternetworkpolicies.networking.k8s.aws* ]]; then
    cut_tried=ClusterNetworkPolicy
    if ! out="$(k apply -f - 2>&1 <<EOF
apiVersion: networking.k8s.aws/v1alpha1
kind: ClusterNetworkPolicy
metadata: {name: $partition}
spec:
  tier: Admin
  priority: 0
  subject:
    pods:
      namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $wns}}
      podSelector: {matchLabels: {aerolvm.io/node: "$pw"}}
  ingress:
    - name: cut-off
      action: Deny
      from: [{namespaces: {matchLabels: {}}}]
  egress:
    - name: cut-off
      action: Deny
      to: [{namespaces: {matchLabels: {}}}, {networks: ["0.0.0.0/0"]}]
EOF
)"; then
      cut_err="$(mask <<<"$out" | trimpath | tr '\n' ' ' | cut -c1-300)"
      return 1
    fi
    cut_by=ClusterNetworkPolicy
    return 0
  fi
  cut_tried=NetworkPolicy
  if ! out="$(k -n "$wns" apply -f - 2>&1 <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $partition, namespace: $wns}
spec:
  podSelector: {matchLabels: {aerolvm.io/node: "$pw"}}
  policyTypes: [Ingress, Egress]
EOF
)"; then
    cut_err="$(mask <<<"$out" | trimpath | tr '\n' ' ' | cut -c1-300)"
    return 1
  fi
  cut_by=NetworkPolicy
}
# lift_cut <when> <kind> [-n <namespace>]: deletes the cut's policy of that
# kind, then reads it back, 2 s apart, until the API says it is gone (an
# empty answer to --ignore-not-found). A FAIL line (failed=1) when it does
# not go, with kubectl's last words, masked: a worker left cut off reads
# as lost to what runs next (m4-eks.sh's final check). Before, a delete
# that failed ("You must be logged in to the server") went unseen and the
# run passed (review of #1618).
#
# A policy being deleted (it has a deletionTimestamp) is waited for, up to
# 30 reads (about 60 s). EKS's controller keeps a finalizer on it
# (networking.k8s.aws/cnp-resources on a ClusterNetworkPolicy) until it
# has taken the rules away, so it can be read for a while after the
# delete. With 5 reads it gave a FAIL that stuck, though the policy went a
# moment later (second review of #1618). A policy still there with no
# deletionTimestamp (the delete did not take), or a read that fails, is a
# bad try: the delete is sent again, and 5 bad tries of one kind end the
# wait. --wait=false and --request-timeout keep each call short.
lift_cut() {
  local when="$1" kind="$2" del="" got="" rc i state="" there=0 unread=0 why
  shift 2
  for i in $(seq 1 30); do
    # Once it is being deleted, another delete changes nothing.
    [[ "$state" == deleting ]] || del="$(k "$@" delete "$kind" "$partition" --ignore-not-found --wait=false --request-timeout=10s 2>&1)"
    rc=0
    got="$(k "$@" get "$kind" "$partition" --ignore-not-found --request-timeout=10s -o jsonpath='{"policy="}{.metadata.name}{" deleting="}{.metadata.deletionTimestamp}{" end"}' 2>&1)" || rc=$?
    # The policy's own line, not just any output: a warning on stderr is
    # not the policy.
    if [[ "$rc" != 0 ]]; then
      state=unread unread=$((unread + 1))
    elif [[ "$got" == *"policy=$partition deleting= end"* ]]; then
      state=there there=$((there + 1))
    elif [[ "$got" == *"policy=$partition deleting="*" end"* ]]; then
      state=deleting
    else
      return 0
    fi
    [[ "$there" -lt 5 && "$unread" -lt 5 && "$i" -lt 30 ]] || break
    sleep 2
  done
  if [[ "$there" -ge 5 ]]; then
    why="it is still there, and not being deleted, after 5 deletes, 2 s apart"
  elif [[ "$unread" -ge 5 ]]; then
    why="5 reads of it failed"
  elif [[ "$state" == deleting ]]; then
    why="it was still being deleted after 30 reads, 2 s apart (a finalizer holds it)"
  else
    why="it did not go in 30 reads, 2 s apart"
  fi
  echo "FAIL the cut is lifted $when: $kind $partition: $why. The last delete said: $(printf '%s' "${del:-nothing}" | mask | trimpath | tr '\n' ' ' | cut -c1-200); the last read: $(printf '%s' "${got:-nothing}" | mask | trimpath | tr '\n' ' ' | cut -c1-200)"
  failed=1
  return 1
}
# cut_off_end <when>: lifts what cut_on made or began to make (cut_tried)
# and reads it back (lift_cut). At the step's end, and again on exit
# (cleanup), where it does nothing once the cut is gone.
cut_off_end() {
  case "$cut_tried" in
    ClusterNetworkPolicy) lift_cut "$1" clusternetworkpolicy || return 1 ;;
    NetworkPolicy) lift_cut "$1" networkpolicy -n "$wns" || return 1 ;;
  esac
  cut_tried=""
}
# cut_mates: before the cut, the other worker pods it may reach on EKS,
# that serve now. Its network policy agent applies a policy by a pod's
# namespace and its name before the last "-" (aerolvm-general for
# aerolvm-general-zlpf2; AWS's "Limit Pod traffic with Kubernetes network
# policies", Considerations), and keeps that by name for pods on any node
# (run m4p-1205e: a policy for one worker's sandbox pods reached another
# worker's). So every worker pod of the pool is a mate, not only those on
# the cut worker's node, as this used to read. Sets mates (comma-separated,
# or nothing), only those whose AerolNode is Serving now, so a worker
# already leaving is not counted as cut; or mates_err (masked, then cut)
# when a read failed: then nothing is known about them.
cut_mates() {
  local pods states e rc=0 p
  mates="" mates_err=""
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-mates.XXXXXX")" || { mates_err="no temporary file"; return 0; }
  pods="$(k -n "$wns" get pods -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' --request-timeout=10s 2>"$e")" || rc=$?
  [[ "$rc" == 0 ]] && { states="$(k -n "$ns" get aerolnodes -o jsonpath='{range .items[*]}{.metadata.name}{"="}{.status.state}{"\n"}{end}' --request-timeout=10s 2>"$e")" || rc=$?; }
  if [[ "$rc" != 0 ]]; then
    mates_err="$(head -1 "$e" | mask | trimpath | tr -s ' ' | cut -c1-100)"
    rm -f "$e"
    return 0
  fi
  rm -f "$e"
  mates="$(while read -r p; do
    [[ -n "$p" && "$p" != "$pw" && "${p%-*}" == "${pw%-*}" ]] && grep -qx "$p=Serving" <<<"$states" && echo "$p"
  done <<<"$pods" | paste -sd, -)"
  return 0
}
# mates_read <cut at, ms>: one read of the mates' states during the cut.
# mates_reads counts the reads that worked, and mates_last is when the
# last of them was (seconds after the cut); mates_off keeps each mate seen
# not Serving (or with no AerolNode: gone), once, with when.
mates_read() {
  local st m s at
  [[ -n "${mates:-}" ]] || return 0
  st="$(k -n "$ns" get aerolnodes -o jsonpath='{range .items[*]}{.metadata.name}{"="}{.status.state}{"\n"}{end}' --request-timeout=10s 2>/dev/null)" || return 0
  [[ -n "$st" ]] || return 0
  at=$(( ($(now_ms) - $1) / 1000 ))
  mates_reads=$((mates_reads + 1)) mates_last="$at"
  for m in ${mates//,/ }; do
    s="$(grep "^$m=" <<<"$st" | head -1)"
    s="${s#*=}"
    if [[ "$s" != Serving && "$mates_off" != *"$m "* ]]; then
      mates_off="${mates_off:+$mates_off, }$m ${s:-gone} $at s after the cut"
    fi
  done
  return 0
}
# mates_verdict: whether the cut reached worker pw alone, from the mates'
# reads during it. A mate seen not serving is NOT PROVEN, not a FAIL: the
# cut is the kit's own tool, and the checks on pw still stand, but they
# did not test one cut-off worker beside serving ones. A PASS needs the
# mates Serving at every read that worked, and the last of them at least
# late (60) seconds after the cut; else NOT PROVEN. No mates to watch
# says nothing.
#
# Why 60: the cut worker itself took 1 to 20 s to look cut off in the EKS
# runs (m4p-1205c to m4p-1205f), and 33 s on kind; a mate the cut reached
# would take about as long, and 60 s is about twice the slowest. A count
# of reads is not used instead: reads can all come early (run m4p-1205f:
# one read, 20 s after the cut, then the lease check used up the rest of
# the window), and a count says nothing about when.
mates_verdict() {
  local what="the cut reached worker $pw alone" late=60
  if [[ -n "$mates_err" ]]; then
    not_proven "$what" "the other worker pods could not be read before the cut: $mates_err"
  elif [[ -z "$mates" ]]; then
    return 0
  elif [[ -n "$mates_off" ]]; then
    not_proven "$what" "$mates_off. EKS's network policy agent can apply the cut to every worker pod named ${pw%-*}-..., on any node, so it reached more workers than $pw; the checks on $pw stand, but not as one cut-off worker beside serving ones"
  elif [[ "$mates_reads" == 0 ]]; then
    not_proven "$what" "no read of the states of $mates worked during the cut"
  elif [[ ! "${mates_last:-}" =~ ^[0-9]+$ || "$mates_last" -lt "$late" ]]; then
    not_proven "$what" "$mates stayed Serving at each of $mates_reads reads, but the last was ${mates_last:-?} s after the cut, before $late s: a cut that reached them more slowly would not have shown yet"
  else
    step 0 "$what: $mates stayed Serving at each of $mates_reads reads during it, the last $mates_last s after the cut"
  fi
  return 0
}
# policies_in_force: the policies on the worker as read back: on EKS every
# ClusterNetworkPolicy, with its tier and its rules' actions (the cut, and
# any other: one that already selected the worker would leave its policy
# state as it was, and the open flows with it), and every network policy
# in its namespace (they add up). Masked and cut: an error here (a
# Forbidden one names the IAM role, and with it the account) goes into the
# output.
policies_in_force() {
  if [[ "$cut_by" == ClusterNetworkPolicy ]]; then
    k get clusternetworkpolicy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.tier}{" in:"}{.spec.ingress[*].action}{" out:"}{.spec.egress[*].action}{"; "}{end}' 2>&1 | mask | tr -s ' ' | tr -d '\n' | head -c 200
  fi
  k -n "$wns" get networkpolicy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.policyTypes}{"; "}{end}' 2>&1 | mask | trimpath | tr -s ' ' | cut -c1-200
}
# cut_endpoints: for the FAIL line of a ClusterNetworkPolicy cut, what
# EKS's controller made of it: each ClusterPolicyEndpoint whose
# policyRef.name is the cut's, with the pods it applies to and how many
# ingress and egress entries it has. None, the wrong pods or no entries
# point at the controller; the worker's pod with entries both ways points
# at the agent on its node. A failed read says so. Only a note: it is
# never read for the verdict. Its stderr is kept apart from the JSON, as
# in pod_state; the answer is masked and cut.
cut_endpoints() {
  local o e rc=0
  e="$(mktemp "${TMPDIR:-/tmp}/podmode-cpe.XXXXXX")" || { echo "endpoints: no temporary file to read them"; return 0; }
  o="$(k get clusterpolicyendpoints.networking.k8s.aws -o json --request-timeout=20s 2>"$e")" || rc=$?
  if [[ "$rc" != 0 ]]; then
    echo "endpoints: the read failed: $(mask < "$e" | trimpath | tr '\n' ' ' | cut -c1-200)"
    rm -f "$e"
    return 0
  fi
  rm -f "$e"
  python3 -c '
import json, sys
name, out = sys.argv[1], []
for i in json.load(sys.stdin).get("items") or []:
    s = i.get("spec") or {}
    if (s.get("policyRef") or {}).get("name") != name:
        continue
    pods = ",".join(p.get("name", "?") for p in s.get("podSelectorEndpoints") or []) or "no pods"
    out.append("%s: pods %s, %d ingress, %d egress" % ((i.get("metadata") or {}).get("name", "?"), pods, len(s.get("ingress") or []), len(s.get("egress") or [])))
print("endpoints: " + ("; ".join(out) or "none for " + name))' "$partition" <<<"$o" 2>/dev/null | mask | cut -c1-300 ||
    echo "endpoints: the answer was not JSON"
}
# cut_verdict <state seen> <seconds> <policy> <reads>: whether the worker
# was seen cut off. Returns 0 when it was (the "not swept" check follows);
# else it says why not, with how many reads of its state worked (reads,
# from watch_cut: a worker read once, then never again, was not seen
# Serving for the whole wait), and returns 1. A worker still Serving is a
# FAIL, but NOT PROVEN on an EKS cluster without ClusterNetworkPolicy,
# where only the NetworkPolicy could be used, which does not cut it off
# there (cut_on says why). The FAIL of a ClusterNetworkPolicy cut also
# says what the controller made of it (cut_endpoints), read before the
# step, so it cannot change the step's result.
cut_verdict() {
  local seen="$1" s="$2" policy="$3" reads="$4" what="the cut-off worker $pw is seen as not serving" cpe=""
  if [[ -n "$seen" && "$seen" != Serving ]]; then
    step 0 "$what ($seen), $s s after the cut"
    return 0
  fi
  if [[ "$eks" == 1 && "$cut_by" == NetworkPolicy && "$seen" == Serving ]]; then
    not_proven "$what" "on EKS it was Serving at every read that worked ($reads), over $s s after the deny-all policy ($policy): this cluster has no ClusterNetworkPolicy, and a NetworkPolicy does not end the gossip flows open before it, nor take away the chart's worker-ingress policy, which lets its peers in, so it was never cut off"
    [[ -z "$cfuid" ]] || not_proven "$(cut_lease_name)" "the worker was never seen cut off, so whether a cut-off worker's fenced pod ends by its lease was not tested"
    not_proven "90 s cut off: its sandbox pod is still there" "the worker was never seen cut off, so whether a cut-off worker's pods are kept was not tested"
  else
    if [[ "$cut_by" == ClusterNetworkPolicy ]]; then cpe="; $(cut_endpoints)"; fi
    step 1 "$what, $s s after the cut" "${seen:-no state read}; $reads; policy: $policy$cpe"
    [[ -z "$cfuid" ]] || skip "$(cut_lease_name)" "the worker was never seen cut off"
    skip "90 s cut off: its sandbox pod is still there" "the worker was never seen cut off"
  fi
  return 1
}
# cut_lease_name: the name of the lease check on the cut-off worker.
cut_lease_name() { echo "the fenced sandbox's pod on cut-off worker $pw ends by its lease"; }
# cut_lease_verdict <ended> <seen at> <alive at> <deleted at> <gone at>
# <errors> <who> <cut seen at> <bound>: how the fenced sandbox's pod on
# the cut-off worker ended, from watch_old_pod (the "at"s are seconds
# after the cut, or empty; who is who_deleted's answer, asked whenever a
# delete or a removal was seen). Cut off, the worker can renew the pod's
# lease no more, and the operator keeps a cut-off worker's pods, so the
# lease alone should end it. A cut may work only some time after it is
# made, and it works at the latest when the worker is seen cut off (cut
# seen at, seconds after the cut). So the lease must end the pod within
# bound seconds (the lease and a margin) of that time, not of the cut:
# counted from the cut, a cut seen late was a false FAIL. The line gives
# both times. The end is read by lease_end, as the failover's
# lease_verdict reads it. A takeover is a FAIL, here only: the worker's
# pod stays, so the leader hands the sandbox on only once it has seen the
# worker dead for SB_DEAD_OWNER_GRACE (30 s), twice the ownership lease,
# and a pod's lease never runs past that (Service.PodLeaseEnd), so the
# lease should have ended the pod first (the failover differs: see
# lease_verdict). lease is a PASS, naming who asked for a delete, if one
# was seen, unless the pod was seen running past the bound (a FAIL);
# deleted and removed are NOT PROVEN, with who asked (the operator
# sweeping it, which the "not swept" check then FAILs, or no log line);
# another end, still running past the bound, or no read that worked is a
# FAIL.
cut_lease_verdict() {
  local ended="$1" at="$2" alive="$3" del="$4" gone="$5" errs="$6" who="$7" cs="$8" bound="$9" name rec last when after="still there"
  name="$(cut_lease_name)"
  last=$(( cs + bound ))
  when="within $bound s of being seen cut off"
  rec="cut at 0 s, seen cut off at $cs s, so the lease must end it by $last s; last read ${at:-none} s after the cut, last seen running at ${alive:-none}, delete asked at ${del:-none seen}, gone at ${gone:-not seen}, $errs failed reads"
  [[ -n "$gone" ]] && after="gone"
  [[ -n "$ended" ]] && after="exit $ended"
  case "$(lease_end "$ended" "$alive" "$del" "$gone" "$who")" in
    takeover) step 1 "$name, $when" "${who} asked to delete it while it still ran (delete asked at ${del:-none seen}, then $after): its lease should have ended it first; $rec" ;;
    lease)
      if [[ -z "$alive" || "$alive" -le "$last" ]]; then
        step 0 "$name, $when (exit $ended; $rec${del:+; the delete asked by ${who:-no log line names it}})"
      else
        step 1 "$name, $when" "it ended by its lease, but ran past $last s: exit $ended; $rec"
      fi ;;
    deleted) not_proven "$name" "it was deleted first, $del s after the cut (asked by ${who:-no log line names it}), then $after; $rec" ;;
    removed) not_proven "$name" "it was removed at once, gone $gone s after the cut, never seen being deleted or ending (asked by ${who:-no log line names it}); $rec" ;;
    other) step 1 "$name, $when" "it ended another way: exit $ended; $rec" ;;
    running) step 1 "$name, $when" "no end seen: it was running $alive s after the cut; $rec" ;;
    *) step 1 "$name, $when" "no read of it worked; $rec" ;;
  esac
}
# cut_lease_step <t_cut> <t_seen>: the fenced sandbox beside the unfenced
# one on the cut-off worker (cut_sandboxes: cfid, its pod cfpod by UID
# cfuid, with a lease of cflease ms). Run m4p-1205c could not prove the
# lease end where the worker pod is deleted: the operator rightly swept
# the old pod 4 s later, before its lease could end it. A cut-off worker
# is not gone for good, so the operator keeps its pods, and only the lease
# can end this one. watch_lease reads it until it ends, is gone, or was
# read past the lease and 30 s more after the worker was seen cut off
# (t_seen), and asks who_deleted whenever a delete or a removal was seen;
# cut_lease_verdict judges the end. Then, until 90 s after t_seen (a
# deadline on the clock), it waits for the sandbox to be made again
# (failover.policy=recreate): if it is, that is on another worker, never
# beside its old pod.
cut_lease_step() {
  local cs bound who="" s
  cs=$(( ($2 - $1) / 1000 ))
  bound=$(( ${cflease:-15000} / 1000 + 30 ))
  watch_lease "$cfpod" "$cfuid" "$pw" "$1" "$(( cs + bound ))"
  cut_lease_verdict "$ended" "$seen_at" "$alive_at" "$del_at" "$gone_at" "$errs" "$who" "$cs" "$bound"
  # The other workers, read while the cut goes on: this step takes most of
  # the 90 s (run m4p-1205f: one read of them in all, 20 s after the cut).
  mates_read "$1"
  watch_recreate "$cfid" "$cfuid" 240 "$(( $2 + 90000 ))"
  mates_read "$1"
  s=$(( ($(now_ms) - $1) / 1000 ))
  if [[ -n "$new_uid" ]]; then
    [[ "$new_owner" != "$pw" && "$overlap" == 0 ]]; step $? "the fenced sandbox is made again on worker $new_owner, $s s after the cut, never beside its old pod" "owner $new_owner uid $new_uid overlap $overlap"
  else
    echo "   the fenced sandbox was not made again within $s s of the cut"
  fi
  return 0
}
# kindnet checks a NetworkPolicy on new connections only, and gossip keeps
# its flows open: forget_flows drops the worker pod's tracked connections
# on every node of this kind cluster, so its next packets are checked and
# refused. Not on EKS: its nodes are no containers here, and nothing is
# changed on them.
forget_flows() {
  [[ "$eks" == 1 ]] && return 0
  local node
  for node in $(kind get nodes --name "$cluster"); do
    docker exec "$node" conntrack -D -s "$pw_ip" >/dev/null 2>&1
    docker exec "$node" conntrack -D -d "$pw_ip" >/dev/null 2>&1
  done
  return 0
}
# watch_cut: reads the cut-off worker's state every 2 s, for up to 2
# minutes, until it is not Serving. Sets seen (the last state read, or
# nothing), cut_reads (reads that worked) and cut_errs. A read that fails,
# or gives no state, is not a state: it is counted and the wait goes on.
# One failed read used to end the wait with no state, as one ended the
# old pod's wait in m4p-1205b.
watch_cut() {
  local i st
  seen="" cut_reads=0 cut_errs=0
  for i in $(seq 1 60); do
    [[ "$i" == 2 || "$i" == 6 ]] && forget_flows
    if st="$(k -n "$ns" get aerolnode "$pw" -o jsonpath='{.status.state}' 2>/dev/null)" && [[ -n "$st" ]]; then
      seen="$st" cut_reads=$((cut_reads + 1))
      [[ "$st" != Serving ]] && return 0
    else
      cut_errs=$((cut_errs + 1))
    fi
    sleep 2
  done
  return 0
}
# cut_off_step: with a sandbox pod (puid, of sandbox pid) on worker pw, on
# EKS reads the other worker pods the cut may reach (cut_mates, before the
# cut), cuts the worker off (cut_on), names those mates (a NOTE line),
# waits to see it not serving (watch_cut, cut_verdict), checks that the
# fenced sandbox's pod beside it ends by its lease, when there is one
# (cfuid: cut_lease_step), checks its sandbox pod is kept 90 s on while
# reading the mates' states (mates_read), says whether the cut reached pw
# alone (mates_verdict), and lifts the cut (cut_off_end). A policy that was
# not made is a FAIL of its own, and the checks after it SKIPs; cleanup
# lifts whatever cut_on began to make.
cut_off_step() {
  local policy t_cut t_seen state uid_now
  mates="" mates_err="" mates_reads=0 mates_off="" mates_last=""
  if [[ -z "$puid" ]]; then
    skip "a cut-off worker is not swept" "no sandbox pod on a worker to cut off"
    return 0
  fi
  [[ "$eks" == 1 ]] && cut_mates
  if ! cut_on; then
    step 1 "worker $pw is cut off" "the policy was not made: $cut_err"
    [[ -z "$cfuid" ]] || skip "$(cut_lease_name)" "the worker was not cut off"
    skip "90 s cut off: its sandbox pod is still there" "the worker was not cut off"
    return 0
  fi
  policy="$(policies_in_force)"
  [[ -z "$mates" ]] || echo "NOTE the cut ($cut_by) may also reach $mates: worker pods named like $pw (the same name before the last \"-\"), on any node, Serving before the cut"
  pw_ip="$(k -n "$wns" get pod "$pw" -o jsonpath='{.status.podIP}')"
  t_cut=$(now_ms)
  watch_cut
  t_seen=$(now_ms)
  if cut_verdict "$seen" "$(( (t_seen - t_cut) / 1000 ))" "$policy" "$cut_reads of $((cut_reads + cut_errs)) reads of its state worked"; then
    mates_read "$t_cut"
    [[ -z "$cfuid" ]] || cut_lease_step "$t_cut" "$t_seen"
    # Five leases and more after that: long past the point a lost
    # worker's sweep runs.
    while (( $(now_ms) - t_seen < 90000 )); do mates_read "$t_cut"; sleep 5; done
    # Once more after the 90 s, the cut still on: a read well past the
    # time a cut takes to show (mates_verdict's 60 s).
    mates_read "$t_cut"
    state="$(k -n "$ns" get aerolnode "$pw" -o jsonpath='{.status.state}' 2>/dev/null || echo gone)"
    read -r _ _ uid_now _ <<<"$(pod_of_wait "$pid")"
    [[ "$uid_now" == "$puid" && "$state" != gone && "$state" != Removed ]]; step $? "90 s cut off: worker $pw is $state, and its sandbox pod is still there (same UID)" "state $state uid ${uid_now:-gone}"
    mates_verdict
  fi
  cut_off_end "at the step's end"
  return 0
}
# cut_target prints "name zone" of the Serving worker to cut off: not the
# one the drain moved the fenced sandbox to (moved_owner), and one alone in
# its zone when there is one. The sandboxes below are placed by zone (a
# placement names a zone or labels, never one worker), so in a zone with
# two workers they could land on the other one.
cut_target() {
  serving_workers | awk -v not="$moved_owner" '
    { name[NR] = $1; zone[NR] = $2; n[$2]++ }
    END {
      for (i = 1; i <= NR; i++) if (name[i] != not && n[zone[i]] == 1) { print name[i], zone[i]; exit }
      for (i = 1; i <= NR; i++) if (name[i] != not) { print name[i], zone[i]; exit }
    }'
}
# cut_sandboxes: the sandboxes on the worker to cut off (cut_target: pw, in
# zone pz). An unfenced one (pid, its pod's UID puid), which must be kept;
# beside it a fenced one, failover.policy=recreate (cfid, its pod cfpod by
# UID cfuid, holding a lease of cflease ms), which its lease must end
# (cut_lease_step). With no fenced pod on pw holding a lease, that is a
# FAIL, and cfuid is empty: the lease check does not run.
cut_sandboxes() {
  local _
  puid="" cfid="" cfpod="" cfuid="" cflease=""
  read -r pw pz _ <<<"$(cut_target)"
  if [[ -z "$pw" ]]; then
    step 1 "an unfenced sandbox on a worker to cut off" "no Serving worker but ${moved_owner:-none}"
    return 0
  fi
  if ! create "$(body ',"placement":{"zone":"'"$pz"'"}')"; then
    step 1 "an unfenced sandbox on worker $pw" "the create gave no sandbox: $why"
    return 0
  fi
  pid="$id"
  read -r _ powner puid _ <<<"$(pod_of_wait "$pid")"
  [[ -n "$puid" && "$powner" == "$pw" ]]; step $? "an unfenced sandbox on worker $pw ($pid)" "$out / owner $powner"
  if ! create "$(body ',"placement":{"zone":"'"$pz"'"},"failover":{"policy":"recreate"}')"; then
    step 1 "a failover.policy=recreate sandbox beside it on worker $pw" "the create gave no sandbox: $why"
    return 0
  fi
  cfid="$id"
  read -r cfpod cfowner cfuid _ <<<"$(pod_of_wait "$cfid")"
  # One failed read is no lease: read it again, as pod_of_wait does.
  for _ in 1 2 3; do
    [[ -n "$cfpod" ]] && cflease="$(lease_ms_of "$cfpod" 2>/dev/null)"
    [[ -n "$cflease" ]] && break
    sleep 2
  done
  if [[ -n "$cfuid" && "$cfowner" == "$pw" && -n "$cflease" ]]; then
    step 0 "a failover.policy=recreate sandbox beside it on worker $pw ($cfid), its pod holding a lease (SB_POD_LEASE_MS=$cflease)"
  else
    step 1 "a failover.policy=recreate sandbox beside it on worker $pw ($cfid), its pod holding a lease" "$out / owner ${cfowner:-none}, lease ${cflease:-none}"
    cfuid=""
  fi
  return 0
}
cut_sandboxes
cut_off_step

[[ "$failed" == 0 ]]
