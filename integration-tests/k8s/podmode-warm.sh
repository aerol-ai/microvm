#!/usr/bin/env bash
# podmode-warm.sh: pod mode's warm pool (podMode.warmPool;
# plans/security-gaps-m1-m4.md §6.2 "Warm pool", M4 PR 9) on a local kind
# cluster.
#
#   kind create cluster --name aerolvm-podmode --kubeconfig /path/to/kubeconfig
#   AEROL_KIND_CLUSTER=aerolvm-podmode KUBECONFIG=/path/to/kubeconfig \
#     integration-tests/k8s/podmode-warm.sh
#
# The image is podmode.sh's (podmode-image.sh). It installs the chart in pod
# mode with the warm pool on, one image pinned, and checks:
#   - the pool parks pods of the pinned image: labelled as the pool's, with
#     no sandbox in them;
#   - a parked pod's address is held SHUT at the egress gateway: through
#     the proxy it is "blocked", never "not a sandbox this gateway serves";
#   - a create of that image is served from a parked pod (its container_id
#     is the parked pod's name, its Server-Timing says kubepod_pool hit),
#     and the claim wrote nothing to Kubernetes: the pod's UID, labels,
#     annotations and generation are as the pool made them;
#   - the claiming sandbox's own env and egress: its env canary and
#     SB_SANDBOX_ID, an allowed host through the proxy (200), a host its
#     rules do not allow (403), and its refusal in its audit log;
#   - a stop and a start of the warm sandbox (the pod again, under its
#     name), and its destroy;
#   - a size the pool has not parked is a miss, and the pool learns it: the
#     next create of that size is served warm;
#   - warm create latency against cold (a create with a command, which the
#     pool never serves): AEROL_PODMODE_WARM_N creates of each (default 8),
#     p50 and p90;
#   - a worker restart: the parked pods the old worker held are removed,
#     the new one parks its own, and the warm sandbox still answers;
#   - a gateway restart (a full Sync with the parked pods in it): the warm
#     sandbox's rules hold again;
#   - a parked pod deleted by hand: the next create never gets it (served
#     from another parked pod, or its own at depth 1), and the pool parks
#     again;
#   - helm uninstall, and no sandbox pod left.
# AEROL_PODMODE_KEEP=1 keeps the install. Exits 0 when every step passed.
# It refuses any cluster but a local kind one.
# shellcheck disable=SC2319
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cluster="${AEROL_KIND_CLUSTER:-aerolvm-podmode}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
helm="${HELM:-helm}"
release=podwarm
ns=aerolvm-podwarm
sns=aerolvm-podwarm-sandboxes
# The pinned image: it has curl, for the egress steps.
image="${AEROL_PODMODE_CURL_IMAGE:-mirror.gcr.io/curlimages/curl:8.11.1}"
allowed_host="${AEROL_PODMODE_ALLOWED_HOST:-example.com}"
blocked_host="${AEROL_PODMODE_BLOCKED_HOST:-example.org}"
depth="${AEROL_PODMODE_WARM_DEPTH:-2}"
n="${AEROL_PODMODE_WARM_N:-8}"

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "podmode-warm.sh: no kind cluster named $cluster; it runs only on a local kind cluster" >&2
  exit 2
fi
k() { kubectl --kubeconfig "$kc" --context "kind-$cluster" "$@"; }
h() { "$helm" --kubeconfig "$kc" --kube-context "kind-$cluster" "$@"; }
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }

# shellcheck source=integration-tests/k8s/podmode-image.sh
source "$HERE/podmode-image.sh"
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
if ! kind load docker-image --name "$cluster" "$image" >/dev/null 2>&1; then
  echo "podmode-warm.sh: kind could not load $image; the node pulls it"
fi

failed=0
# step <exit code> <name> [why]: as podmode.sh's. The exit code comes
# first, and each check is "<check>; step $? <name> <why>" on one line:
# $? is read before a $(...) in the name or the reason runs, and nothing
# else runs between the check and the read (TestStepReadsItsChecksStatus).
step() { if [[ "$1" == 0 ]]; then echo "PASS $2"; else echo "FAIL $2: ${3:-}"; failed=1; fi; }

made_runtimeclass=0
if ! k get runtimeclass runc >/dev/null 2>&1; then
  printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: runc}\nhandler: runc\n' | k apply -f - >/dev/null
  made_runtimeclass=1
fi
pf=""
# The worker's log, once, when a step failed: before the uninstall at the
# end takes the worker pod away, or from the EXIT trap when the script
# stops sooner.
logged=0
worker_log() {
  [[ "$failed" != 0 && "$logged" == 0 ]] || return 0
  logged=1
  echo "== the worker's log"
  # wait_parked reads /v1/metrics once a second, and each read logs a
  # request line: left in, they push a failed park's lines out of the
  # last 80.
  k -n "$ns" logs "$release-0" -c agent --tail=400 2>&1 | grep -v 'path=/v1/metrics' | tail -80 || true
}
# shellcheck disable=SC2329 # called from the EXIT trap below
cleanup() {
  [[ -n "$pf" ]] && kill "$pf" 2>/dev/null || true
  worker_log
  [[ "${AEROL_PODMODE_KEEP:-}" == 1 ]] && return 0
  h uninstall "$release" -n "$ns" --wait >/dev/null 2>&1 || true
  k delete namespace "$ns" "$sns" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  if [[ "$made_runtimeclass" == 1 ]]; then
    k delete runtimeclass runc --ignore-not-found >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# A kind cluster answers DNS some seconds after `kind create cluster`
# returns (podmode.sh says why the worker needs it). Wait for CoreDNS.
if ! k -n kube-system rollout status deployment/coredns --timeout=3m >/dev/null; then
  echo "podmode-warm.sh: the cluster's DNS (CoreDNS) is not ready" >&2
  exit 1
fi

echo "== install (pod mode, warm pool on: $image, depth $depth)"
k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
flags=(--set install.mode=pod --set podMode.sandboxNamespace="$sns"
  --set podMode.runtimeClasses.docker=runc --set podMode.runtimeClasses.gvisor=null --set podMode.allowRunc=true
  --set podMode.networkPolicyEnforced=true
  --set podMode.warmPool.enabled=true --set podMode.warmPool.depth="$depth" --set "podMode.warmPool.images={$image}"
  --set podMode.warmPool.refillInterval=1s
  --set image.registry="$registry" --set image.tag="$tag" --set image.pullPolicy=Never
  --set worker.agent.resources.requests.cpu=250m --set worker.agent.resources.limits.cpu=250m
  --set worker.agent.resources.requests.memory=512Mi --set worker.agent.resources.limits.memory=512Mi)
h upgrade --install "$release" "$ROOT/charts/aerolvm" -n "$ns" "${flags[@]}" >/dev/null
for _ in $(seq 1 30); do k -n "$ns" get pod "$release-0" >/dev/null 2>&1 && break; sleep 1; done
if ! k -n "$ns" wait --for=condition=Ready "pod/$release-0" --timeout=3m >/dev/null; then
  k -n "$ns" logs "$release-0" -c agent --tail=40 || true
  step 1 "the worker starts" "not ready"
  exit 1
fi
step 0 "the worker starts with the warm pool on"
set +e

port="${AEROL_PODMODE_PORT:-31229}"
start_pf() {
  kubectl --kubeconfig "$kc" --context "kind-$cluster" -n "$ns" port-forward "pod/$release-0" "$port:21212" >/dev/null 2>&1 &
  pf=$!
  for _ in $(seq 1 30); do
    kill -0 "$pf" 2>/dev/null || return 1
    curl -sf --max-time 5 -o /dev/null "http://127.0.0.1:$port/ready" && return 0
    sleep 1
  done
  return 1
}
start_pf || { step 1 "port-forward to the worker on $port" "is the port in use?"; exit 1; }
api="http://127.0.0.1:$port/v1"
token="$(k -n "$ns" get secret "$release-api-token" -o jsonpath='{.data.SB_PAT_TOKEN}' | base64 -d)"
auth="Authorization: Bearer $token"
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
hdrs="$(mktemp)"
# create prints the body; the response headers go to $hdrs.
create() {
  curl -s --max-time 180 -D "$hdrs" -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes" -d "$1"
}
run() { # sandbox, shell command
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  curl -s --max-time 60 -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes/$1/toolbox/process/execute" -d "$body"
}
destroy() { curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X DELETE "$api/sandboxes/$1"; }
# parked lists the pool's pods that Kubernetes runs and that serve no
# sandbox. A claimed pod keeps the pool's label (a claim writes nothing to
# Kubernetes), so the pods this script's warm sandboxes hold ($claimed) are
# left out by name. It only names pods: a running pod is not yet one the
# pool can hand out, so wait_parked counts with ready_parked instead.
claimed=""
parked() {
  k -n "$sns" get pods -l aerolvm.io/warm-pool=true -o json 2>/dev/null | python3 -c '
import json, sys
held = set(sys.argv[1].split())
for p in json.load(sys.stdin)["items"]:
    m = p["metadata"]
    if m["name"] in held or m.get("deletionTimestamp") or p.get("status", {}).get("phase") != "Running":
        continue
    print(m["name"])' "$claimed"
}
# ready_parked is how many parked pods the pool holds ready for a create:
# its own gauge, aerolvm_kubepod_pool_parked, on the worker's /v1/metrics.
# The pool parks a pod in steps: the pod runs, then the pool shuts its
# address at the gateway, proves the pod, and only then queues it
# (kubepod poolSpawner.Park). A create in between misses. CI run
# 48459318616 counted a refill pod that ran but was not queued yet, and
# its next warm create made its own pod. The gauge counts every size the
# pool parks; the worker restart below forgets a size it learned. With no
# answer from /v1/metrics it prints nothing and fails, so a dead
# port-forward never reads as an empty pool.
ready_parked() {
  local m
  m="$(curl -sf --max-time 10 -H "$auth" "$api/metrics")" || return 1
  awk '$1 == "aerolvm_kubepod_pool_parked" { n = $2 } END { print n + 0 }' <<<"$m"
}
wait_parked() { # count, timeout seconds: the pool holds count parked pods ready
  for _ in $(seq 1 "$2"); do
    [[ "$(ready_parked)" -ge "$1" ]] && return 0
    sleep 1
  done
  return 1
}
# parked_why is a failed wait's reason: the pool's count (or that the
# worker did not answer), and the pods Kubernetes runs.
parked_why() {
  local n
  if n="$(ready_parked)"; then
    echo "the pool holds $n ready; running: $(parked | tr '\n' ' ')"
  else
    echo "no answer from /v1/metrics; running: $(parked | tr '\n' ' ')"
  fi
}

echo "== the pool parks the pinned image"
wait_parked "$depth" 180; step $? "the pool holds $depth parked pods of $image ready" "$(parked_why)"
p1="$(parked | head -1)"
meta() { k -n "$sns" get pod "$1" -o json | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["uid"], m.get("generation"), json.dumps(m.get("labels",{}), sort_keys=True), json.dumps(m.get("annotations",{}), sort_keys=True))'; }
spec="$(k -n "$sns" get pod "$p1" -o json)"
python3 -c '
import json, sys
p = json.loads(sys.argv[1])
env = {e["name"]: e.get("value") for c in p["spec"]["containers"] for e in c.get("env", [])}
ann = p["metadata"].get("annotations", {})
ok = "SB_SANDBOX_ID" not in env and "aerolvm.io/sandbox-id" not in ann and p["metadata"]["labels"].get("aerolvm.io/warm-pool") == "true"
sys.exit(0 if ok else 1)' "$spec"; step $? "a parked pod names no sandbox: no SB_SANDBOX_ID, no sandbox annotation, the pool's label ($p1)"

echo "== a parked pod's address is held shut at the gateway"
# kubectl exec runs beside the parked toolboxd, with the pod spec's env:
# the gateway's proxy. A shut entry answers "blocked for this sandbox"; an
# address the gateway does not know would answer "not a sandbox".
# shellcheck disable=SC2016 # the pod's shell expands it
out="$(k -n "$sns" exec "$p1" -c sandbox -- sh -c 'curl -s --max-time 10 -x "$SB_POD_EGRESS_PROXY" http://'"$allowed_host"'/' 2>&1)"
grep -q 'blocked for this sandbox' <<<"$out"; step $? "the parked pod's address is shut at the gateway, not unknown" "$out"

echo "== a create served from a parked pod"
# Every parked pod's metadata as the pool made it, to compare with the one
# the create claims.
declare -A before=()
for p in $(parked); do before[$p]="$(meta "$p")"; done
canary="env-canary-warm-$RANDOM"
t0=$(now_ms)
out="$(create '{"image":"'"$image"'","env":{"WARM_CANARY":"'"$canary"'"},"network_allow_out":["'"$allowed_host"'"]}')"
warm_ms=$(($(now_ms) - t0))
wid="$(j "d['id']" <<<"$out" 2>/dev/null)"
wpod="$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)"
claimed="$wpod"
timing="$(grep -i '^server-timing' "$hdrs" | tr -d '\r')"
[[ -n "$wid" && "$wpod" == aerolvm-park-* ]] && grep -q 'kubepod_pool;[^,]*desc=hit' <<<"$timing"; step $? "create $wid is served from parked pod $wpod ($warm_ms ms; $(grep -o 'kubepod_pool;[^,]*' <<<"$timing"))" "$out $timing"
after="$(meta "$wpod")"
[[ -n "${before[$wpod]:-}" && "${before[$wpod]}" == "$after" ]]; step $? "the claim wrote nothing to Kubernetes: UID, generation, labels and annotations unchanged" "${before[$wpod]:-not parked before} | $after"
# shellcheck disable=SC2016 # the sandbox's shell expands it
out="$(run "$wid" 'echo "$WARM_CANARY $SB_SANDBOX_ID"')"
grep -q "$canary $wid" <<<"$out"; step $? "the claiming sandbox's env and ID are in it" "$out"
rc=0
k -n "$sns" get pod "$wpod" -o json | grep -q "$canary" && rc=1
step "$rc" "its pod spec holds no env"
out="$(run "$wid" "curl -s -o /dev/null -w code=%{http_code} --max-time 20 https://$allowed_host")"
grep -q 'code=200' <<<"$out"; step $? "its rules hold: https://$allowed_host answers through the gateway" "$out"
out="$(run "$wid" "curl -s -o /dev/null -w code=%{http_code} --max-time 20 http://$blocked_host/")"
grep -q 'code=403' <<<"$out"; step $? "its rules hold: $blocked_host is refused (403)" "$out"
audit=""
for _ in $(seq 1 20); do
  audit="$(curl -s --max-time 10 -H "$auth" "$api/sandboxes/$wid/audit")"
  grep -q "$blocked_host" <<<"$audit" && break
  sleep 1
done
python3 -c '
import json, sys
host, sid = sys.argv[1], sys.argv[2]
evs = json.load(sys.stdin).get("events") or []
sys.exit(0 if any(host in (e.get("destination") or "") and e.get("sandbox_id") == sid for e in evs) else 1)' "$blocked_host" "$wid" <<<"$audit"; step $? "the refusal is in its audit log, under its ID" "$(head -c 400 <<<"$audit")"

code="$(curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X POST "$api/sandboxes/$wid/stop")"
gone="$(k -n "$sns" get pod "$wpod" -o name 2>&1)"
[[ "$code" == 200 && "$gone" == *NotFound* ]]; step $? "stop: the warm sandbox's pod is deleted" "$code $gone"
code="$(curl -s --max-time 180 -o /dev/null -w '%{http_code}' -H "$auth" -X POST "$api/sandboxes/$wid/start")"
# shellcheck disable=SC2016 # the sandbox's shell expands it
out="$(run "$wid" 'echo "after-start $WARM_CANARY"')"
ann="$(k -n "$sns" get pod "$wpod" -o jsonpath='{.metadata.annotations.aerolvm\.io/sandbox-id}' 2>&1)"
[[ "$code" == 200 && "$ann" == "$wid" ]] && grep -q "after-start $canary" <<<"$out"; step $? "start: its pod again, under its name, bound to it, env back" "$code $ann $out"

echo "== a size the pool has not parked: a miss, then learned"
small='"cpu":0.25,"memory_mb":128,"disk_gb":1'
out="$(create '{"image":"'"$image"'",'"$small"'}')"
mid="$(j "d['id']" <<<"$out" 2>/dev/null)"
[[ "$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)" == "$mid-0" ]]; step $? "a size not parked makes its own pod ($mid)" "$out"
destroy "$mid" >/dev/null
# Two sizes now, each at depth: the gauge counts both.
wait_parked $((depth * 2)) 180; step $? "the pool learned that size and parked it" "$(parked_why)"
out="$(create '{"image":"'"$image"'",'"$small"'}')"
lid="$(j "d['id']" <<<"$out" 2>/dev/null)"
[[ "$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)" == aerolvm-park-* ]]; step $? "the next create of that size is served warm ($lid)" "$out"
destroy "$lid" >/dev/null

echo "== a worker restart"
wait_parked "$depth" 120 || echo "  before the restart: $(parked_why), after 120 s"
old="$(parked | sort)"
# sandboxd restarts with its state (the database and the kept specs): its
# container ends, the pod stays. Deleting the pod would lose an emptyDir
# state volume, and every sandbox with it.
agent_restarts() { k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].restartCount}'; }
restarts="$(agent_restarts)"
now="$restarts"
k -n "$ns" exec "$release-0" -c agent -- /bin/sh -c 'kill 1' >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
  now="$(agent_restarts)"
  [[ "$now" != "$restarts" ]] && break
  sleep 1
done
k -n "$ns" wait --for=condition=Ready "pod/$release-0" --timeout=3m >/dev/null
kill "$pf" 2>/dev/null
wait "$pf" 2>/dev/null
# The waits below read the new worker's /v1/metrics through this: a
# port-forward that does not answer fails here, not as an empty pool.
start_pf; step $? "the port-forward to the restarted worker answers on $port" "is the port in use?"
left=""
for _ in $(seq 1 120); do
  left="$(k -n "$sns" get pods -l aerolvm.io/warm-pool=true -o name 2>/dev/null | sed 's#pod/##' | grep -xF -f <(printf '%s\n' "$old") || true)"
  [[ -z "$left" ]] && break
  sleep 1
done
[[ -z "$left" ]]; step $? "the old sandboxd's parked pods are removed after its restart (restarts $restarts -> $now)" "$left"
wait_parked "$depth" 180; step $? "the new worker parks its own" "$(parked_why)"
out="$(run "$wid" 'echo still-here')"
grep -q still-here <<<"$out"; step $? "the warm sandbox still answers after the restart" "$out"

echo "== a gateway restart"
# The gateway restarts: sandboxd syncs it in full, parked pods in it, and
# the warm sandbox's own rules hold again.
gw_restarts() { k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[?(@.name=="egress")].restartCount}'; }
gw_before="$(gw_restarts)"
k -n "$ns" exec "$release-0" -c egress -- /bin/sh -c 'kill 1' >/dev/null 2>&1 || true
for _ in $(seq 1 60); do [[ "$(gw_restarts)" != "$gw_before" ]] && break; sleep 1; done
out=""
for _ in $(seq 1 30); do
  out="$(run "$wid" "curl -s -o /dev/null -w code=%{http_code} --max-time 10 https://$allowed_host")"
  grep -q 'code=200' <<<"$out" && break
  sleep 2
done
grep -q 'code=200' <<<"$out"; step $? "after a gateway restart (restarts $gw_before -> $(gw_restarts)) the warm sandbox's rules hold again" "$out"

code="$(destroy "$wid")"
[[ "$code" == 200 || "$code" == 204 ]]; step $? "destroy the warm sandbox ($code)"
[[ -z "$(k -n "$sns" get pod "$wpod" -o name 2>/dev/null)" ]]; step $? "its pod is gone"
claimed=""

echo "== a parked pod Kubernetes removes"
# Removed behind the worker's back (an eviction, an operator's delete): the
# next create never gets it. With another parked pod it is served from
# that one; with none (depth 1) it makes its own. Either way the pool
# parks again.
wait_parked "$depth" 180 || echo "  before the delete: $(parked_why), after 180 s"
gone="$(parked | head -1)"
k -n "$sns" delete pod "$gone" --grace-period=0 --force >/dev/null 2>&1
for _ in $(seq 1 60); do [[ -z "$(k -n "$sns" get pod "$gone" -o name 2>/dev/null)" ]] && break; sleep 1; done
out="$(create '{"image":"'"$image"'"}')"
did="$(j "d['id']" <<<"$out" 2>/dev/null)"
dpod="$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)"
if [[ "$depth" -ge 2 ]]; then
  [[ "$dpod" == aerolvm-park-* && "$dpod" != "$gone" ]]; step $? "a parked pod deleted by hand: the next create is served from another ($dpod)" "$out"
else
  [[ -n "$did" && "$dpod" == "$did-0" ]]; step $? "a parked pod deleted by hand, none other parked: the next create makes its own pod ($dpod)" "$out"
fi
destroy "$did" >/dev/null
wait_parked "$depth" 180; step $? "the pool parks again after the removed pod" "$(parked_why)"

echo "== latency: $n warm creates against $n cold"
warm=() cold=() short=""
for i in $(seq 1 "$n"); do
  # The create before took a parked pod, and the pool parks one in its
  # place: wait until the pool has queued it, not only until it runs.
  if ! wait_parked "$depth" 120; then
    short+=" $i"
    echo "  before warm create $i: $(parked_why), after 120 s"
  fi
  t0=$(now_ms)
  out="$(create '{"image":"'"$image"'"}')"
  ms=$(($(now_ms) - t0))
  id="$(j "d['id']" <<<"$out" 2>/dev/null)"
  if [[ "$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)" == aerolvm-park-* ]]; then warm+=("$ms"); else echo "  warm create $i was not served warm: $out"; fi
  destroy "$id" >/dev/null
done
[[ -z "$short" ]]; step $? "the pool held $depth ready parked pods before each warm create" "not before create(s)$short"
for i in $(seq 1 "$n"); do
  t0=$(now_ms)
  # A command keeps a create off the pool (skip reason "command").
  out="$(create '{"image":"'"$image"'","container_command":["sleep","3600"]}')"
  ms=$(($(now_ms) - t0))
  id="$(j "d['id']" <<<"$out" 2>/dev/null)"
  [[ "$(j "d.get('container_id','')" <<<"$out" 2>/dev/null)" == "$id-0" ]] && cold+=("$ms")
  destroy "$id" >/dev/null
done
stats() { python3 -c 'import sys,statistics as s; v=sorted(int(x) for x in sys.argv[1:]); q=lambda p: v[min(len(v)-1,int(round(p*(len(v)-1))))]; print(f"n={len(v)} p50={q(0.5)} p90={q(0.9)} min={v[0]} max={v[-1]} ms")' "$@"; }
echo "  warm: $(stats "${warm[@]}")   [${warm[*]}]"
echo "  cold: $(stats "${cold[@]}")   [${cold[*]}]"
[[ "${#warm[@]}" == "$n" && "${#cold[@]}" == "$n" ]]; step $? "every warm create was served warm, every cold one made its own pod" "warm ${#warm[@]}, cold ${#cold[@]}"
wp50="$(python3 -c 'import sys,statistics; print(int(statistics.median(int(x) for x in sys.argv[1:])))' "${warm[@]}")"
cp50="$(python3 -c 'import sys,statistics; print(int(statistics.median(int(x) for x in sys.argv[1:])))' "${cold[@]}")"
[[ "$wp50" -lt "$cp50" ]]; step $? "warm create p50 ${wp50} ms against cold ${cp50} ms"

if [[ "${AEROL_PODMODE_KEEP:-}" != 1 ]]; then
  kill "$pf" 2>/dev/null; pf=""
  worker_log
  h uninstall "$release" -n "$ns" --wait >/dev/null; step $? "helm uninstall"
  left=""
  for _ in $(seq 1 60); do
    left="$(k -n "$sns" get pods -o name 2>/dev/null)"
    [[ -z "$left" ]] && break
    sleep 2
  done
  [[ -z "$left" ]]; step $? "no sandbox pods left" "$left"
fi
rm -f "$hdrs"
exit "$failed"
