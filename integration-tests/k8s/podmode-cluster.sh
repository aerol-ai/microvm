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
#     Pod Security restricted, reporting its pool's quota as its capacity
#     with the machine floors off, and the cell's CA in the sandbox
#     namespace;
#   - a gateway per worker: a sandbox on each worker resolves names and
#     goes out through that worker's own egress gateway, at the worker
#     pod's address (its pod's DNS server and proxy), and its pod stays in
#     its worker's zone; an allowed host answers, another is refused (403);
#     another worker's gateway does not answer it at all (its gateway
#     policy, made by the operator);
#   - failover behind the fence (plan D17): a failover.policy=recreate
#     sandbox on worker A and an unfenced one beside it; A's pod is deleted
#     (lost); the fenced sandbox's old pod ends by its lease, and its new
#     pod on another worker is made only after the old one is gone; its
#     egress rules hold there, through that worker's gateway;
#   - a lost worker's leftovers: once A has left the cluster, its unfenced
#     sandbox's pod is deleted by the operator;
#   - drain: the worker that now holds the fenced sandbox is decommissioned
#     (aerolvm.io/decommission); the sandbox moves to another worker, its
#     new pod made only after the old one is gone, and its rules hold;
#   - a cut-off worker is not swept: a worker whose pod is still there but
#     cut off from the network (a deny-all NetworkPolicy on its pod) keeps
#     its sandbox pods; the operator sweeps only a worker gone for good.
# AEROL_PODCLUSTER_KEEP=1 keeps the sandboxes for a look afterwards. Exits 0
# only when every step passed; a step that cannot run is a FAIL, and the
# script stopping early is one too. It refuses any cluster but a local kind
# one, unless asked for EKS by name:
#
#   AEROL_PODCLUSTER_EKS=1 AEROL_PODCLUSTER_EKS_CLUSTER=<name> KUBECONFIG=<file> \
#     integration-tests/k8s/podmode-cluster.sh
#
# (m4/m4-eks.sh proof does this). Then KUBECONFIG must be one file whose
# current context is that EKS cluster's (arn:aws:eks:...:cluster/<name>),
# and only that context is used. Two kind-only parts are skipped: loading
# the image into kind (EKS's machines pull it), and dropping the cut-off
# worker's tracked flows on kind's nodes (if the cluster's network policy
# keeps an open flow open, that step's check fails and says so).
# AEROL_PODCLUSTER_RUNTIME (docker), AEROL_PODCLUSTER_CPU (0.25) and
# AEROL_PODCLUSTER_MEMORY_MB (128) size each sandbox the steps make: on EKS
# Auto Mode the runtime is gvisor, which the m4 kit maps to the
# isolated-sandbox RuntimeClass.
# shellcheck disable=SC2319
# No errexit: each check is "[[ test ]]; step name $?", and under bash 5 a
# failed [[ ]] would end the script before step could print FAIL.
set -uo pipefail
cluster="${AEROL_KIND_CLUSTER:-aerolvm-podcluster}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
ns="${AEROL_NAMESPACE:-aerolvm-system}"
wns=aerolvm-workers
sns=aerolvm-sandboxes
image="${AEROL_PODCLUSTER_IMAGE:-curlimages/curl:8.11.1}"
allowed_host="${AEROL_PODCLUSTER_ALLOWED_HOST:-example.com}"
blocked_host="${AEROL_PODCLUSTER_BLOCKED_HOST:-example.org}"
port="${AEROL_PODCLUSTER_PORT:-31221}"
# What each worker reports as its capacity: its pool's quota
# (scripts/k8s-dev.sh: cpu 2, memoryGiB 4).
quota="${AEROL_PODCLUSTER_QUOTA:-quota=true cpu_cores=2 memory_mb=4096 memory_floor=off disk_floor=off}"
partition=podcluster-partition
runtime="${AEROL_PODCLUSTER_RUNTIME:-docker}"
cpu="${AEROL_PODCLUSTER_CPU:-0.25}"
memory_mb="${AEROL_PODCLUSTER_MEMORY_MB:-128}"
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
step() { if [[ "$2" == 0 ]]; then echo "PASS $1"; else echo "FAIL $1: ${3:-}"; failed=1; fi; }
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
  k -n "$wns" delete networkpolicy "$partition" --ignore-not-found >/dev/null 2>&1 || true
  if [[ "${AEROL_PODCLUSTER_KEEP:-}" != 1 && -n "$pf" && -n "$auth" ]]; then
    for id in "${made[@]+"${made[@]}"}"; do
      curl -s --max-time 60 -o /dev/null -H "@$auth" -X DELETE "$api/sandboxes/$id" || true
    done
  fi
  [[ -n "$auth" ]] && rm -f "$auth"
  [[ -n "$pf" ]] && kill "$pf" 2>/dev/null || true
  echo "== podmode-cluster.sh: $([[ "$failed" == 0 ]] && echo 'all steps passed' || echo 'some steps FAILED')"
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
bad=""
while read -r name _ _; do
  cs="$(k -n "$wns" get pod "$name" -o jsonpath='{.spec.containers[*].name}')"
  [[ "$cs" == "agent egress" ]] || bad="$bad $name:[$cs]"
done <<<"$workers"
[[ -z "$bad" ]]; step "each worker pod is a pod-mode worker: sandboxd and its egress gateway, no runtime container" $? "$bad"
bad=""
while read -r name _ _; do
  line="$(k -n "$wns" logs "$name" -c agent 2>/dev/null | grep -m1 'pod mode: capacity is what the worker may place')"
  [[ "$line" == *"$quota"* ]] || bad="$bad $name:[${line:-no capacity line}]"
done <<<"$workers"
[[ -z "$bad" ]]; step "each worker reports its pool's quota as its capacity, machine floors off ($quota)" $? "$bad"
enforce="$(k get namespace "$wns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')"
[[ "$enforce" == restricted ]]; step "the worker namespace enforces Pod Security restricted" $? "$enforce"
ca="$(k -n "$sns" get configmap aerolvm-worker-ca -o jsonpath='{.data.ca\.crt}' 2>/dev/null)"
grep -q "BEGIN CERTIFICATE" <<<"$ca"; step "the operator published the cell's CA in the sandbox namespace" $? "no aerolvm-worker-ca"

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
# id for the clean-up.
create() {
  out="$(curl -s --max-time 240 -H "@$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes" -d "$1")"
  id="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
  if [[ -n "$id" ]]; then made+=("$id"); fi
}
run() { # sandbox, shell command: prints what the command printed
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  curl -s --max-time 90 -H "@$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes/$1/toolbox/process/execute" -d "$body" |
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
body() { echo '{"image":"'"$image"'","runtime":"'"$runtime"'","cpu":'"$cpu"',"memory_mb":'"$memory_mb"',"container_command":["sleep","36000"],'"$rules$1"'}'; }

echo "== a gateway per worker"
first_id="" first_ip="" other_ip=""
while read -r name zone wip; do
  create "$(body ',"placement":{"zone":"'"$zone"'"}')"
  if [[ -z "$first_id" ]]; then first_id="$id" first_ip="$wip"; elif [[ -z "$other_ip" ]]; then other_ip="$wip"; fi
  read -r pod owner _ _ <<<"$(pod_of "$id")"
  [[ "$owner" == "$name" ]]; step "a sandbox placed in $zone runs on worker $name ($id)" $? "$out / owner $owner"
  aff="$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].values[0]}')"
  node_zone="$(k get node "$(k -n "$sns" get pod "$pod" -o jsonpath='{.spec.nodeName}')" -o jsonpath='{.metadata.labels.topology\.kubernetes\.io/zone}')"
  [[ "$aff" == "$zone" && "$node_zone" == "$zone" ]]; step "its pod is pinned to and runs in its worker's zone ($aff, on a $node_zone machine)" $? "$aff $node_zone"
  egress_check "$id" "$wip" "worker $name"
done <<<"$workers"
# Its own worker's proxy, named by hand, answers; another worker's does not
# answer at all: the sandbox pod's gateway policy reaches its worker only.
# The policy drops the packets, so the connect times out (curl exit 28). A
# refused connect (7) would mean they reached the other worker's pod.
curl_rc() { local r="${1##*rc=}"; echo "${r%%[^0-9]*}"; }
out="$(run "$first_id" "curl -sS -m 20 -x http://$first_ip:15080 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
grep -q 'code=200' <<<"$out"; step "a sandbox reaches its own worker's proxy by address ($first_ip)" $? "$out"
out="$(run "$first_id" "curl -sS --connect-timeout 8 -m 12 -x http://$other_ip:15080 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1; echo rc=\$?")"
[[ "$(curl_rc "$out")" == 28 && "$out" != *"code=200"* ]]
step "the same sandbox cannot reach another worker's proxy ($other_ip; curl $(curl_rc "$out"))" $? "$out"
out="$(run "$first_id" "curl -sS --connect-timeout 8 -m 12 telnet://$other_ip:53 </dev/null 2>&1; echo rc=\$?")"
[[ "$(curl_rc "$out")" == 28 ]]
step "nor another worker's DNS port ($other_ip:53, TCP; curl $(curl_rc "$out"))" $? "$out"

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
# The old pod ends by its own lease once nobody renews it: toolboxd exits
# 75 with an "aerolvm: ..." termination message (the pod never restarts:
# restartPolicy Never). Seen while the pod is still there: a pod that is
# just gone proves nothing about how it ended. The kubelet records the
# container's end a moment before the pod's phase, so the check is on the
# container's own record; the phase is reported as seen.
ended=""
for _ in $(seq 1 240); do
  ended="$(k -n "$sns" get pod "$fpod" -o json 2>/dev/null | python3 -c '
import json, sys
p = json.load(sys.stdin)
for c in p["status"].get("containerStatuses", []):
    t = c.get("state", {}).get("terminated")
    if t:
        print(t.get("exitCode"), (t.get("message") or "").splitlines()[0][:80] if t.get("message") else "")
        break' 2>/dev/null)"
  [[ -n "$ended" ]] && break
  k -n "$sns" get pod "$fpod" >/dev/null 2>&1 || { ended="gone before it was seen ending"; break; }
  sleep 0.5
done
t_ended=$(now_ms)
phase="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.status.phase}' 2>/dev/null)"
for _ in $(seq 1 20); do
  [[ "$phase" == Running || "$phase" == Pending ]] || break
  sleep 0.5
  phase="$(k -n "$sns" get pod "$fpod" -o jsonpath='{.status.phase}' 2>/dev/null)"
done
[[ "$ended" == "75 aerolvm:"* ]]
step "the fenced sandbox's old pod ends by its lease, $(( (t_ended - t_lost) / 1000 )) s after its worker went (exit $ended; pod then ${phase:-deleted})" $? "$ended"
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

echo "== a cut-off worker is not swept"
# A worker whose pod is still there, cut off from the network: gossip sees
# it gone, but it has not left the cluster for good, so the operator must
# keep its sandbox pods.
read -r pw pz _ <<<"$(serving_workers | grep -v "^$moved_owner " | head -1)"
create "$(body ',"placement":{"zone":"'"$pz"'"}')"
pid="$id"
read -r _ powner puid _ <<<"$(pod_of "$pid")"
[[ -n "$pw" && "$powner" == "$pw" ]]; step "an unfenced sandbox on worker $pw ($pid)" $? "$out / owner $powner"
k -n "$wns" apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $partition, namespace: $wns}
spec:
  podSelector: {matchLabels: {aerolvm.io/node: "$pw"}}
  policyTypes: [Ingress, Egress]
EOF
# kindnet checks a NetworkPolicy on new connections only, and gossip keeps
# its flows open: drop the worker pod's tracked connections on every node
# of this kind cluster, so its next packets are checked and refused. Not
# on EKS: its nodes are no containers here, and nothing is changed on them.
pw_ip="$(k -n "$wns" get pod "$pw" -o jsonpath='{.status.podIP}')"
forget_flows() {
  [[ "$eks" == 1 ]] && return 0
  local node
  for node in $(kind get nodes --name "$cluster"); do
    docker exec "$node" conntrack -D -s "$pw_ip" >/dev/null 2>&1
    docker exec "$node" conntrack -D -d "$pw_ip" >/dev/null 2>&1
  done
  return 0
}
t_cut=$(now_ms)
seen=""
for i in $(seq 1 60); do
  [[ "$i" == 2 || "$i" == 6 ]] && forget_flows
  seen="$(k -n "$ns" get aerolnode "$pw" -o jsonpath='{.status.state}' 2>/dev/null)"
  [[ "$seen" != Serving ]] && break
  sleep 2
done
t_seen=$(now_ms)
[[ -n "$seen" && "$seen" != Serving ]]
step "the cut-off worker $pw is seen as not serving ($seen), $(( (t_seen - t_cut) / 1000 )) s after the cut" $? "$seen"
# Five leases and more after that: long past the point a lost worker's
# sweep runs.
while (( $(now_ms) - t_seen < 90000 )); do sleep 5; done
state="$(k -n "$ns" get aerolnode "$pw" -o jsonpath='{.status.state}' 2>/dev/null || echo gone)"
read -r _ _ uid_now _ <<<"$(pod_of "$pid")"
[[ "$uid_now" == "$puid" && "$state" != gone && "$state" != Removed ]]
step "90 s cut off: worker $pw is $state, and its sandbox pod is still there (same UID)" $? "state $state uid ${uid_now:-gone}"
k -n "$wns" delete networkpolicy "$partition" >/dev/null

[[ "$failed" == 0 ]]
