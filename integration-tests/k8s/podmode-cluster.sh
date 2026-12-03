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
#   - the install: at least two workers Serving, in two zones, each a
#     pod-mode worker (no runtime container) in a namespace that enforces
#     Pod Security restricted, and the cell's CA in the sandbox namespace;
#   - a gateway per worker: a sandbox on each worker resolves names and
#     goes out through that worker's own egress gateway, at the worker
#     pod's address (its pod's DNS server and proxy), and its pod stays in
#     its worker's zone; an allowed host answers, another is refused (403);
#   - failover behind the fence (plan D17): a failover.policy=recreate
#     sandbox on worker A and an unfenced one beside it; A's pod is deleted
#     (lost); the fenced sandbox's old pod ends by its lease, and its new
#     pod on another worker is made only after the old one is gone; its
#     egress rules hold there, through that worker's gateway;
#   - a lost worker's leftovers: once A has left the cluster, its unfenced
#     sandbox's pod is deleted by the operator;
#   - drain: the worker that now holds the fenced sandbox is decommissioned
#     (aerolvm.io/decommission); the sandbox moves to another worker, its
#     new pod made only after the old one is gone, and its rules hold.
# AEROL_PODCLUSTER_KEEP=1 keeps the sandboxes for a look afterwards. Exits 0
# when every step passed. It refuses any cluster but a local kind one.
# shellcheck disable=SC2319
set -euo pipefail
cluster="${AEROL_KIND_CLUSTER:-aerolvm-podcluster}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
ns="${AEROL_NAMESPACE:-aerolvm-system}"
wns=aerolvm-workers
sns=aerolvm-sandboxes
image="${AEROL_PODCLUSTER_IMAGE:-curlimages/curl:8.11.1}"
allowed_host="${AEROL_PODCLUSTER_ALLOWED_HOST:-example.com}"
blocked_host="${AEROL_PODCLUSTER_BLOCKED_HOST:-example.org}"
port="${AEROL_PODCLUSTER_PORT:-31221}"

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "podmode-cluster.sh: no kind cluster named $cluster; it runs only on a local kind cluster" >&2
  exit 2
fi
k() { kubectl --kubeconfig "$kc" --context "kind-$cluster" "$@"; }
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }
failed=0
step() { if [[ "$2" == 0 ]]; then echo "PASS $1"; else echo "FAIL $1: ${3:-}"; failed=1; fi; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
pf=""
made=()
# shellcheck disable=SC2329 # called from the EXIT trap below
cleanup() {
  if [[ "${AEROL_PODCLUSTER_KEEP:-}" != 1 && -n "$pf" ]]; then
    for id in "${made[@]+"${made[@]}"}"; do
      curl -s --max-time 60 -o /dev/null -H "$auth" -X DELETE "$api/sandboxes/$id" || true
    done
  fi
  [[ -n "$pf" ]] && kill "$pf" 2>/dev/null || true
  echo "== podmode-cluster.sh: $([[ "$failed" == 0 ]] && echo 'all steps passed' || echo 'some steps FAILED')"
}
trap cleanup EXIT

echo "== the install"
docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
kind load docker-image --name "$cluster" "$image" >/dev/null 2>&1 || echo "podmode-cluster.sh: kind could not load $image; the nodes pull it"
phase=""
for _ in $(seq 1 60); do
  phase="$(k -n "$ns" get aerolcluster aerolvm -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  [[ "$phase" == Ready ]] && break
  sleep 5
done
[[ "$phase" == Ready ]]; step "the AerolCluster is Ready" $? "$phase"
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
workers="$(serving_workers)"
zones="$(awk '{print $2}' <<<"$workers" | sort -u | wc -l | tr -d ' ')"
[[ "$(wc -l <<<"$workers" | tr -d ' ')" -ge 2 && "$zones" -ge 2 ]]; step "two or more workers Serving, in $zones zones" $? "$workers"
set +e
bad=""
while read -r name _ _; do
  cs="$(k -n "$wns" get pod "$name" -o jsonpath='{.spec.containers[*].name}')"
  [[ "$cs" == "agent egress" ]] || bad="$bad $name:[$cs]"
done <<<"$workers"
[[ -z "$bad" ]]; step "each worker pod is a pod-mode worker: sandboxd and its egress gateway, no runtime container" $? "$bad"
enforce="$(k get namespace "$wns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')"
[[ "$enforce" == restricted ]]; step "the worker namespace enforces Pod Security restricted" $? "$enforce"
ca="$(k -n "$sns" get configmap aerolvm-worker-ca -o jsonpath='{.data.ca\.crt}' 2>/dev/null)"
grep -q "BEGIN CERTIFICATE" <<<"$ca"; step "the operator published the cell's CA in the sandbox namespace" $? "no aerolvm-worker-ca"

echo "== the API"
k -n "$ns" port-forward svc/aerolvm-gateway "$port:21212" >/dev/null 2>&1 &
pf=$!
for _ in $(seq 1 30); do curl -sf --max-time 5 -o /dev/null "http://127.0.0.1:$port/ready" && break; sleep 1; done
api="http://127.0.0.1:$port/v1"
token="$(k -n "$ns" get secret aerolvm-admin -o jsonpath='{.data.token}' | base64 -d)"
auth="Authorization: Bearer $token"
# create sets out (the answer) and id (the new sandbox's), and keeps the
# id for the clean-up.
create() {
  out="$(curl -s --max-time 240 -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes" -d "$1")"
  id="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
  if [[ -n "$id" ]]; then made+=("$id"); fi
}
run() { # sandbox, shell command: prints what the command printed
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  curl -s --max-time 90 -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes/$1/toolbox/process/execute" -d "$body" |
    j "d.get('result','')+d.get('stdout','')+d.get('stderr','')" 2>/dev/null
}
# pod_of prints "pod-name worker uid" of sandbox id's pod.
pod_of() {
  k -n "$sns" get pods -o json | python3 -c '
import json, sys
id = sys.argv[1]
for p in json.load(sys.stdin)["items"]:
    m = p["metadata"]
    if m.get("annotations", {}).get("aerolvm.io/sandbox-id") == id or m["name"] == id:
        print(m["name"], m.get("labels", {}).get("aerolvm.io/node", ""), m["uid"], m.get("deletionTimestamp", ""))' "$1"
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
  [[ "$out" == "['$wip'] http://$wip:15080" ]]; step "$what: the pod's DNS server and proxy are its own worker's gateway ($wip)" $? "$out"
  out="$(run "$id" "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
  grep -q 'code=200' <<<"$out"; step "$what: an allowed host answers through the gateway" $? "$out"
  out="$(run "$id" "curl -sS -m 20 -o /dev/null https://$blocked_host/ 2>&1; echo rc=\$?")"
  grep -q '403' <<<"$out"; step "$what: a host the rules do not allow is refused (403)" $? "$out"
}
rules='"network_allow_out":["'"$allowed_host"'"]'
body() { echo '{"image":"'"$image"'","runtime":"docker","cpu":0.25,"memory_mb":128,"container_command":["sleep","36000"],'"$rules$1"'}'; }

echo "== a gateway per worker"
while read -r name zone wip; do
  create "$(body ',"placement":{"zone":"'"$zone"'"}')"
  read -r pod owner _ _ <<<"$(pod_of "$id")"
  [[ "$owner" == "$name" ]]; step "a sandbox placed in $zone runs on worker $name ($id)" $? "$out / owner $owner"
  aff="$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values[0]}')"
  node_zone="$(k get node "$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.nodeName}')" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}')"
  [[ "$aff" == "$zone" && "$node_zone" == "$zone" ]]; step "its pod is pinned to and runs in its worker's zone ($aff, on a $node_zone machine)" $? "$aff $node_zone"
  egress_check "$id" "$wip" "worker $name"
done <<<"$workers"

echo "== failover behind the fence (plan D17)"
read -r wa za _ <<<"$(head -1 <<<"$workers")"
create "$(body ',"placement":{"zone":"'"$za"'"},"failover":{"policy":"recreate"}')"
fid="$id"
read -r fpod fowner fuid _ <<<"$(pod_of "$fid")"
[[ "$fowner" == "$wa" ]]; step "a failover.policy=recreate sandbox on worker $wa ($fid)" $? "$out / owner $fowner"
lease="$(k -n "$sns" get pod "$fpod" -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)["spec"]
print({e["name"]: e.get("value") for c in s["containers"] for e in c.get("env", [])}.get("SB_POD_LEASE_MS", ""))')"
[[ -n "$lease" ]]; step "its pod holds a lease (SB_POD_LEASE_MS=$lease)" $? "no lease"
# The fence's placement rule says only where it was made: a recreate goes
# wherever there is room. An unfenced sandbox beside it stays with A.
create "$(body ',"placement":{"zone":"'"$za"'"}')"
uid_sb="$id"
read -r upod uowner _ _ <<<"$(pod_of "$uid_sb")"
[[ "$uowner" == "$wa" ]]; step "an unfenced sandbox beside it on $wa ($uid_sb)" $? "$out / owner $uowner"
run "$fid" 'echo before > /tmp/marker' >/dev/null

echo "   losing worker $wa (its pod deleted past the delete guard)"
k -n "$wns" annotate pod "$wa" aerolvm.io/force-delete=true --overwrite >/dev/null
t_lost=$(now_ms)
k -n "$wns" delete pod "$wa" --wait=false >/dev/null
# The old pod ends by its own lease once nobody renews it; its node is
# fine, so the kubelet reports it ended.
ended=""
for _ in $(seq 1 120); do
  ended="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.status.phase}' 2>/dev/null || echo gone)"
  [[ "$ended" == Succeeded || "$ended" == Failed || "$ended" == gone ]] && break
  sleep 1
done
t_ended=$(now_ms)
[[ "$ended" == Succeeded || "$ended" == Failed || "$ended" == gone ]]
step "the fenced sandbox's old pod ends by its lease, $(( (t_ended - t_lost) / 1000 )) s after its worker went ($ended)" $? "$ended"
# The new pod: same name, another worker, made only once the old one (by
# UID) is gone.
new_owner="" new_uid="" overlap=0
for _ in $(seq 1 240); do
  read -r _ owner uid _ <<<"$(pod_of "$fid")"
  if [[ -n "$uid" && "$uid" != "$fuid" ]]; then
    new_owner="$owner" new_uid="$uid"
    break
  fi
  # While the old pod exists, no second pod of the sandbox may.
  n="$(k -n "$sns" get pods -o json | python3 -c '
import json, sys
id = sys.argv[1]
print(sum(1 for p in json.load(sys.stdin)["items"] if p["metadata"]["name"] == id or p["metadata"].get("annotations", {}).get("aerolvm.io/sandbox-id") == id))' "$fid")"
  [[ "$n" -gt 1 ]] && overlap=1
  sleep 2
done
t_new=$(now_ms)
[[ -n "$new_uid" && "$new_owner" != "$wa" && "$overlap" == 0 ]]
step "the sandbox is recreated on worker $new_owner, $(( (t_new - t_lost) / 1000 )) s after $wa went, never beside its old pod" $? "owner $new_owner uid $new_uid overlap $overlap"
old_still="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.metadata.uid}' 2>/dev/null)"
[[ "$old_still" != "$fuid" ]]; step "the old pod (by UID) is gone before the new one runs" $? "$old_still"
nip="$(k -n "$wns" get pod "$new_owner" -o jsonpath='{.status.podIP}')"
for _ in $(seq 1 60); do [[ "$(run "$fid" 'echo up')" == *up* ]] && break; sleep 2; done
egress_check "$fid" "$nip" "after the failover, on $new_owner"
out="$(run "$fid" 'cat /tmp/marker 2>&1 || echo NOFILE')"
grep -q NOFILE <<<"$out"; step "the recreated sandbox is a new copy (a pod's files do not move)" $? "$out"

echo "== a lost worker's leftovers"
swept=1
for _ in $(seq 1 180); do
  k -n "$ns" get aerolnode "$wa" >/dev/null 2>&1 && { sleep 2; continue; }
  if ! k -n "$sns" get pod "$upod" >/dev/null 2>&1; then swept=0; break; fi
  sleep 2
done
step "once worker $wa has left the cluster, its unfenced sandbox's pod is deleted" "$swept" "$(k -n "$sns" get pod "$upod" -o wide 2>&1 | tail -1)"

echo "== drain"
# The cluster keeps its workers: a replacement for $wa joins.
for _ in $(seq 1 90); do
  [[ "$(serving_workers | grep -v "^$new_owner " | grep -vc "^$wa ")" -ge 1 ]] && break
  sleep 5
done
read -r fpod fowner fuid _ <<<"$(pod_of "$fid")"
k -n "$ns" annotate aerolnode "$fowner" aerolvm.io/decommission=true --overwrite >/dev/null
t_drain=$(now_ms)
moved_owner="" moved_uid="" overlap=0
for _ in $(seq 1 240); do
  read -r _ owner uid _ <<<"$(pod_of "$fid")"
  if [[ -n "$uid" && "$uid" != "$fuid" ]]; then
    moved_owner="$owner" moved_uid="$uid"
    break
  fi
  n="$(k -n "$sns" get pods -o json | python3 -c '
import json, sys
id = sys.argv[1]
print(sum(1 for p in json.load(sys.stdin)["items"] if p["metadata"]["name"] == id or p["metadata"].get("annotations", {}).get("aerolvm.io/sandbox-id") == id))' "$fid")"
  [[ "$n" -gt 1 ]] && overlap=1
  sleep 2
done
[[ -n "$moved_uid" && "$moved_owner" != "$fowner" && "$overlap" == 0 ]]
step "drain: worker $fowner's fenced sandbox moves to $moved_owner, $(( ($(now_ms) - t_drain) / 1000 )) s after the decommission, never beside its old pod" $? "owner $moved_owner overlap $overlap"
mip="$(k -n "$wns" get pod "$moved_owner" -o jsonpath='{.status.podIP}')"
for _ in $(seq 1 60); do [[ "$(run "$fid" 'echo up')" == *up* ]] && break; sleep 2; done
egress_check "$fid" "$mip" "after the drain, on $moved_owner"

[[ "$failed" == 0 ]]
