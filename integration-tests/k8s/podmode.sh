#!/usr/bin/env bash
# podmode.sh: the Helm chart's pod mode (install.mode: pod;
# plans/security-gaps-m1-m4.md §6, M4 PR 7) on a local kind cluster. It
# installs the chart, then uses one sandbox through the API the way an SDK
# would, and checks the walls around it.
#
#   kind create cluster --name aerolvm-podmode --kubeconfig /path/to/kubeconfig
#   AEROL_KIND_CLUSTER=aerolvm-podmode KUBECONFIG=/path/to/kubeconfig \
#     integration-tests/k8s/podmode.sh
#
# The image: AEROL_PODMODE_IMAGE_TAG=<tag> uses ghcr.io/aerol-ai/aerolvm:<tag>
# from Docker (make k8s-dev builds it). Without it, this builds
# a small image with what pod mode runs and nothing else: sandboxd (in a
# golang container, as scripts/k8s-dev.sh builds it, for its glibc) and
# toolboxd, at the release image's paths. AEROL_PODMODE_GO_IMAGE names the
# golang image (default public.ecr.aws/docker/library/golang:1.26), run for the kind node's platform.
#
# What it does:
#   - a namespace with Pod Security "restricted" for the release, and the
#     chart in pod mode there, runc allowed (kind has no gVisor), and
#     podMode.networkPolicyEnforced=true (kind's own network plugin
#     enforces NetworkPolicy; the NetworkPolicy step checks it);
#   - Pod Security baseline and the admission policy refuse a privileged
#     pod and pods without an allowed RuntimeClass in the sandbox namespace;
#   - the worker's service account can manage pods there and nothing else;
#   - through the API: create (timed), exec, the create's env in the
#     sandbox and not in its pod spec, stop (the pod goes), start (a new
#     pod), a helm upgrade (the CA stays, the worker's certificate is new),
#     a worker restart (the running sandbox still answers, over a link
#     proved again with the new certificate), the NetworkPolicy (the
#     sandbox reaches no private address), egress through the egress
#     gateway (the pod's proxy and DNS are the gateway's Service; an
#     allowed host answers through the proxy; a host the rules do not
#     allow gets a 403 and no DNS answer; direct TCP and UDP past the
#     proxy go nowhere; the refusal is in the sandbox's audit log; a live
#     policy change, block-all (held shut) and back; rules listing the
#     cluster's own ranges still reach neither the API server nor the
#     worker; a gateway restart; a block-all create held shut), destroy
#     twice;
#   - helm uninstall, and nothing left: no sandbox pod, no admission policy
#     or its binding, no ClusterRoleBinding, no sandbox namespace.
# AEROL_PODMODE_KEEP=1 keeps the install for a look afterwards. Exits 0 when
# every step passed. It refuses any cluster but a local kind one.
# Each step reads the result of the test just before it.
# shellcheck disable=SC2319
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cluster="${AEROL_KIND_CLUSTER:-aerolvm-podmode}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
helm="${HELM:-helm}"
release=podmode
ns=aerolvm-podmode
sns=aerolvm-podmode-sandboxes
sandbox_image="${AEROL_PODMODE_SANDBOX_IMAGE:-public.ecr.aws/docker/library/busybox:1.36.1}"
# The egress steps: an image with curl, and two public hosts, one the
# sandbox's rules allow and one they do not.
curl_image="${AEROL_PODMODE_CURL_IMAGE:-mirror.gcr.io/curlimages/curl:8.11.1}"
allowed_host="${AEROL_PODMODE_ALLOWED_HOST:-example.com}"
blocked_host="${AEROL_PODMODE_BLOCKED_HOST:-example.org}"

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "podmode.sh: no kind cluster named $cluster; it runs only on a local kind cluster" >&2
  exit 2
fi
k() { kubectl --kubeconfig "$kc" --context "kind-$cluster" "$@"; }
h() { "$helm" --kubeconfig "$kc" --kube-context "kind-$cluster" "$@"; }
now_ms() { python3 -c 'import time; print(int(time.time()*1000))'; }

# The image (podmode-image.sh).
# shellcheck source=integration-tests/k8s/podmode-image.sh
source "$HERE/podmode-image.sh"
# The sandbox image, loaded when Docker can hand it over. Docker's
# containerd image store keeps one platform of a pulled multi-platform
# image, and kind's import of all its platforms then fails (CI's runner):
# the node pulls it from the registry instead. An ECR Public image comes
# from its mirror when ECR Public refuses (scripts/pull-image.sh), and the
# node then pulls the mirror's name too.
if [[ "$sandbox_image" == public.ecr.aws/docker/library/* ]]; then
  sandbox_image="$("$ROOT/scripts/pull-image.sh" "$sandbox_image")" || exit 1
  sandbox_image="${sandbox_image%@*}"
else
  docker image inspect "$sandbox_image" >/dev/null 2>&1 || docker pull -q "$sandbox_image" >/dev/null
fi
if ! kind load docker-image --name "$cluster" "$sandbox_image" >/dev/null 2>&1; then
  echo "podmode.sh: kind could not load $sandbox_image; the node pulls it"
fi

failed=0
# step <exit code> <name> [why]: one check's result. The exit code comes
# first, and each check is written "<check>; step $? <name> <why>" on one
# line. Bash expands a command's words left to right, so $? is read
# before a $(...) in the name or the reason runs; with $? after them, it
# was that command's exit (0), and the step passed whatever the check
# said. On one line, nothing else runs between the check and the read.
# integration-tests/safety's TestStepReadsItsChecksStatus holds every
# script to this.
step() { if [[ "$1" == 0 ]]; then echo "PASS $2"; else echo "FAIL $2: ${3:-}"; failed=1; fi; }

# RuntimeClass is cluster-wide: one named runc that was already there is
# used as it is, and left in place at the end.
made_runtimeclass=0
if ! k get runtimeclass runc >/dev/null 2>&1; then
  printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: runc}\nhandler: runc\n' | k apply -f - >/dev/null
  made_runtimeclass=1
fi
# A RuntimeClass that exists but the install does not offer: Kubernetes'
# own RuntimeClass check would refuse one that does not exist first.
unoffered=podmode-not-offered
printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: %s}\nhandler: runc\n' "$unoffered" | k apply -f - >/dev/null
pf=""
# The worker's log, once, when a step failed. The uninstall at the end
# takes the worker pod away, so it is printed before that, and from the
# EXIT trap when the script stops sooner. The pod has two containers
# (agent and egress) and names no default one.
logged=0
worker_log() {
  [[ "$failed" != 0 && "$logged" == 0 ]] || return 0
  logged=1
  echo "== the worker's log"
  k -n "$ns" logs "$release-0" --all-containers --prefix --tail=60 2>&1 || true
}
# shellcheck disable=SC2329 # called from the EXIT trap below
cleanup() {
  [[ -n "$pf" ]] && kill "$pf" 2>/dev/null || true
  worker_log
  [[ "${AEROL_PODMODE_KEEP:-}" == 1 ]] && return 0
  h uninstall "$release" -n "$ns" --wait >/dev/null 2>&1 || true
  k delete namespace "$ns" "$sns" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  k delete runtimeclass "$unoffered" --ignore-not-found >/dev/null 2>&1 || true
  if [[ "$made_runtimeclass" == 1 ]]; then
    k delete runtimeclass runc --ignore-not-found >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# A kind cluster answers DNS some seconds after `kind create cluster`
# returns: CoreDNS starts only once the node is Ready. The worker looks up
# the egress gateway's Service name at each create, within 2 s, so a
# create made before then fails. Wait for CoreDNS first.
if ! k -n kube-system rollout status deployment/coredns --timeout=3m >/dev/null; then
  echo "podmode.sh: the cluster's DNS (CoreDNS) is not ready" >&2
  exit 1
fi

echo "== install (pod mode) in $ns, Pod Security restricted"
k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
flags=(--set install.mode=pod --set podMode.sandboxNamespace="$sns"
  --set podMode.runtimeClasses.docker=runc --set podMode.runtimeClasses.gvisor=null --set podMode.allowRunc=true
  # kind's own network plugin (kindnet, kind v0.24 and later) enforces
  # NetworkPolicy; the private-address step below checks it does.
  --set podMode.networkPolicyEnforced=true
  --set image.registry="$registry" --set image.tag="$tag" --set image.pullPolicy=Never
  --set worker.agent.resources.requests.cpu=250m --set worker.agent.resources.limits.cpu=250m
  --set worker.agent.resources.requests.memory=512Mi --set worker.agent.resources.limits.memory=512Mi)
t0=$(now_ms)
h upgrade --install "$release" "$ROOT/charts/aerolvm" -n "$ns" "${flags[@]}" >/dev/null
for _ in $(seq 1 30); do k -n "$ns" get pod "$release-0" >/dev/null 2>&1 && break; sleep 1; done
if ! k -n "$ns" wait --for=condition=Ready "pod/$release-0" --timeout=3m >/dev/null; then
  k -n "$ns" describe pod "$release-0" | tail -n 20
  k -n "$ns" logs "$release-0" --tail=40 || true
  step 1 "the worker starts in a restricted namespace" "not ready"
  exit 1
fi
step 0 "the worker starts in a restricted namespace ($(($(now_ms) - t0)) ms from helm install to Ready)"
# From here on a failed step is reported, and the next one runs.
set +e

echo "== the sandbox namespace's walls"
pod_yaml() { # name, RuntimeClass ("" for none), container securityContext ("" for none)
  printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s}\nspec:\n' "$1" "$sns"
  [[ -n "$2" ]] && printf '  runtimeClassName: %s\n' "$2"
  printf '  containers:\n    - name: c\n      image: %s\n' "$sandbox_image"
  [[ -n "$3" ]] && printf '      securityContext: %s\n' "$3"
  return 0
}
refused() { # what, wanted words, pod yaml args...
  local what="$1" want="$2" out rc=0
  shift 2
  if out="$(pod_yaml "$@" | k apply --dry-run=server -f - 2>&1)"; then rc=1; fi
  grep -q "$want" <<<"$out" || rc=1
  step "$rc" "$what" "$out"
}
# policy_in_force: waits, up to 20 tries 0.5 s apart (about 10 s), until
# the API refuses a pod with no RuntimeClass in the sandbox namespace.
# Kubernetes enforces a new ValidatingAdmissionPolicy only once its own
# cache holds it, a moment after the install: in one CI run (#1635) the
# worker was Ready 1252 ms after the install, this check's pod was
# admitted at 09:24:22.44, and the next check was refused at 22.51. Out of
# time, one FAIL that says so; the checks below still run.
policy_in_force() {
  local out="" t0 _
  t0=$(now_ms)
  for _ in $(seq 1 20); do
    out="$(pod_yaml no-class "" "" | k apply --dry-run=server -f - 2>&1)"
    if grep -q "RuntimeClasses" <<<"$out"; then
      echo "   the admission policy is in force, $(($(now_ms) - t0)) ms after the worker was Ready"
      return 0
    fi
    sleep 0.5
  done
  step 1 "the admission policy is in force within about 10 s of the worker being Ready" "the last pod with no RuntimeClass was not refused: $out"
  return 0
}
refused "Pod Security baseline refuses a privileged pod" "violates PodSecurity" privileged runc '{privileged: true}'
policy_in_force
refused "the admission policy refuses a pod with no RuntimeClass" "RuntimeClasses" no-class "" ""
refused "the admission policy refuses a RuntimeClass the install does not offer" "RuntimeClasses" other-class "$unoffered" ""
out="$(pod_yaml offered runc "" | k apply --dry-run=server -f - 2>&1)" && rc=0 || rc=1
step "$rc" "a pod with an offered RuntimeClass is admitted" "$out"

as="system:serviceaccount:$ns:$release-worker"
can() { k auth can-i --as="$as" "$@" 2>/dev/null || true; }
rbac=""
for v in create delete get list watch; do [[ "$(can "$v" pods -n "$sns")" == yes ]] || rbac="$rbac $v-pods"; done
for denied in "update pods -n $sns" "patch pods -n $sns" "create pods --subresource=exec -n $sns" "get secrets -n $sns" "get configmaps -n $sns" \
  "create pods -n $ns" "get secrets -n $ns" "list pods -n default" "list nodes" "create tokenreviews" "create serviceaccounts/token -n $ns"; do
  # shellcheck disable=SC2086 # the words are kubectl's arguments
  [[ "$(can $denied)" == no ]] || rbac="$rbac [$denied]"
done
[[ -z "$rbac" ]]; step $? "the worker's account: pods create, delete, get, list, watch in $sns, and nothing else" "$rbac"

echo "== one sandbox through the API"
port="${AEROL_PODMODE_PORT:-31219}"
start_pf() {
  # kubectl itself, not the k function: $! must be kubectl's PID, or the
  # kill below would leave it holding the port.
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
create() {
  curl -s --max-time 180 -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes" -d "$1"
}
run() { # sandbox, shell command
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"command": sys.argv[1]}))' "$2")"
  curl -s --max-time 60 -H "$auth" -H 'Content-Type: application/json' -X POST "$api/sandboxes/$1/toolbox/process/execute" -d "$body"
}
canary="env-canary-podmode-$RANDOM"
t0=$(now_ms)
out="$(create '{"image":"'"$sandbox_image"'","cpu":0.25,"memory_mb":128,"container_command":["sleep","3600"],"env":{"PM_CANARY":"'"$canary"'"}}')"
create_ms=$(($(now_ms) - t0))
id="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
engine="$(j "d.get('engine')" <<<"$out" 2>/dev/null || true)"
[[ -n "$id" && "$engine" == kubepod ]]; step $? "create: engine kubepod, $id, $create_ms ms" "$out"
# The pod's name is the sandbox's container_id: the ID and "-0", so the
# part before the last "-" is this sandbox's own (the AWS VPC CNI keys
# network policy state by it; internal/runtime/kubepod podNameSuffix).
pod="$(j "d.get('container_id','')" <<<"$out" 2>/dev/null || true)"
[[ -n "$id" && "$pod" == "$id-0" ]]; step $? "the pod is named after the sandbox, up to its last '-' ($pod)" "$out"
# shellcheck disable=SC2016 # the sandbox's shell expands it
out="$(run "$id" 'echo "host=$(uname -n)."')"
grep -q "host=$id\." <<<"$out"; step $? "the sandbox's hostname is its ID" "$out"

out="$(run "$id" 'echo pod-mode-hello')"
grep -q pod-mode-hello <<<"$out"; step $? "exec through the API (the pinned mTLS link)" "$out"
# shellcheck disable=SC2016 # the sandbox's shell expands it
out="$(run "$id" 'echo $PM_CANARY')"
grep -q "$canary" <<<"$out"; step $? "the create's env is in the sandbox" "$out"
spec="$(k -n "$sns" get pod "$pod" -o json)"
leak=0
grep -q -e "$canary" -e SB_TOOLBOX_TOKEN <<<"$spec" && leak=1
step "$leak" "the pod spec holds neither the env nor a toolbox token" "found in the spec"
rc="$(python3 -c 'import json,sys; s=json.load(sys.stdin)["spec"]; print(s.get("runtimeClassName",""), s.get("automountServiceAccountToken"))' <<<"$spec")"
[[ "$rc" == "runc False" ]]; step $? "the pod names its RuntimeClass and gets no API token ($rc)" "$rc"
dnd="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["metadata"]["annotations"].get("karpenter.sh/do-not-disrupt",""))' <<<"$spec")"
[[ "$dnd" == true ]]; step $? "Karpenter may not move the pod (karpenter.sh/do-not-disrupt: $dnd)" "$dnd"

# A sandbox link cannot reach a pod-mode sandbox: a clear 501, the same on
# a retry, and the sandbox unchanged (still private, no port kept).
expose() { curl -s --max-time 30 -H "$auth" -w ' %{http_code}' -X POST "$api/sandboxes/$id/ports/8080"; }
first="$(expose)"
again="$(expose)"
after="$(curl -s --max-time 30 -H "$auth" "$api/sandboxes/$id")"
links="$(j "(d.get('allow_public_traffic') or False, len(d.get('exposed_ports') or []))" <<<"$after" 2>/dev/null || true)"
[[ "$first" == *'"sandbox_links_unavailable"'*' 501' && "$again" == *'"sandbox_links_unavailable"'*' 501' && "$links" == "(False, 0)" ]]; step $? "expose_port: 501 sandbox_links_unavailable, the same on a retry, and the sandbox unchanged ($links)" "$first / $again / $links"

code="$(curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X POST "$api/sandboxes/$id/stop")"
gone="$(k -n "$sns" get pod "$pod" -o name 2>&1 || true)"
[[ "$code" == 200 && "$gone" == *NotFound* ]]; step $? "stop: the pod is deleted" "$code $gone"
t0=$(now_ms)
code="$(curl -s --max-time 180 -o /dev/null -w '%{http_code}' -H "$auth" -X POST "$api/sandboxes/$id/start")"
start_ms=$(($(now_ms) - t0))
out="$(run "$id" 'echo after-start')"
[[ "$code" == 200 ]] && grep -q after-start <<<"$out"; step $? "start: a new pod, $start_ms ms, exec works" "$code $out"

echo "== upgrade: the CA stays, the worker gets a new certificate"
ca_before="$(k -n "$sns" get configmap "$release-worker-ca" -o jsonpath='{.data.ca\.crt}')"
cert_before="$(k -n "$ns" get secret "$release-worker-cert" -o jsonpath='{.data.tls\.crt}')"
h upgrade "$release" "$ROOT/charts/aerolvm" -n "$ns" "${flags[@]}" >/dev/null
ca_after="$(k -n "$sns" get configmap "$release-worker-ca" -o jsonpath='{.data.ca\.crt}')"
cert_after="$(k -n "$ns" get secret "$release-worker-cert" -o jsonpath='{.data.tls\.crt}')"
[[ -n "$ca_before" && "$ca_before" == "$ca_after" && "$cert_before" != "$cert_after" ]]; step $? "helm upgrade keeps the worker CA and signs a new worker certificate" ""
# The kubelet brings the Secret's new content into the worker pod.
new_cert="$(base64 -d <<<"$cert_after")"
synced=1
for _ in $(seq 1 90); do
  [[ "$(k -n "$ns" exec "$release-0" -- cat /etc/aerolvm/worker-cert/tls.crt 2>/dev/null)" == "$new_cert" ]] && { synced=0; break; }
  sleep 2
done
step "$synced" "the worker pod sees the new certificate" "the mounted file did not change"

echo "== worker restart: the sandbox keeps running"
restarts="$(k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
now="$restarts"
k -n "$ns" exec "$release-0" -- /bin/sh -c 'kill 1' >/dev/null 2>&1 || true
for _ in $(seq 1 60); do
  now="$(k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  [[ "$now" != "$restarts" ]] && break
  sleep 1
done
k -n "$ns" wait --for=condition=Ready "pod/$release-0" --timeout=2m >/dev/null
kill "$pf" 2>/dev/null
wait "$pf" 2>/dev/null
start_pf
out="$(run "$id" 'echo after-worker-restart')"
grep -q after-worker-restart <<<"$out"; step $? "after a worker restart (restarts $restarts -> $now) the running sandbox answers, proved again with the new certificate" "$out"

echo "== the sandbox's NetworkPolicy"
worker_ip="$(k -n "$ns" get pod "$release-0" -o jsonpath='{.status.podIP}')"
# The worker answers /ready (its readiness probe): a refused or answered
# request would mean the packets got through; only a timeout is the policy.
# Past the proxy (the sandbox's proxy env taken away), straight at it.
out="$(run "$id" "env -u http_proxy -u HTTP_PROXY wget -q -T 3 -O- http://$worker_ip:21212/ready 2>&1 && echo REACHED")"
grep -q "timed out" <<<"$out" && ! grep -q REACHED <<<"$out"; step $? "the sandbox cannot reach a private address (the worker's API, $worker_ip:21212: the request times out)" "$out"
# Through the proxy: the gateway refuses a private address the sandbox's
# rules do not open.
out="$(run "$id" "wget -q -T 3 -O- http://$worker_ip:21212/ready 2>&1 && echo REACHED")"
grep -q "403" <<<"$out" && ! grep -q REACHED <<<"$out"; step $? "through the proxy, the gateway refuses it (403)" "$out"
# The control: the same request from a pod outside the sandbox namespace
# (no policy there) is answered, so the timeout above is the policy's.
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: podmode-probe, namespace: $ns}
spec:
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: $sandbox_image
      command: [wget, -q, -T, "3", -O-, "http://$worker_ip:21212/ready"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF
k -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/podmode-probe --timeout=60s >/dev/null 2>&1; step $? "control: from the release namespace the worker's API answers" "$(k -n "$ns" logs podmode-probe 2>&1 | tail -2)"
k -n "$ns" delete pod podmode-probe --wait=false >/dev/null 2>&1

echo "== egress through the egress gateway (plans/security-gaps-m1-m4.md §6.3)"
gw_ip="$(k -n "$ns" get service "$release-egress" -o jsonpath='{.spec.clusterIP}')"
# The first sandbox has no egress rules: it goes out through the gateway too.
out="$(run "$id" 'cat /etc/resolv.conf; env | grep -i _proxy | sort')"
grep -q "nameserver $gw_ip" <<<"$out" && grep -q "HTTPS_PROXY=http://$gw_ip:3128" <<<"$out" && grep -q "NO_PROXY=localhost" <<<"$out"; step $? "the sandbox's DNS server and proxy are the egress gateway's Service ($gw_ip)" "$out"
out="$(run "$id" 'nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1 && echo RESOLVED || echo NODNS')"
grep -q RESOLVED <<<"$out"; step $? "a sandbox with no rules resolves names through the gateway's DNS" "$out"
spec="$(k -n "$sns" get pod "$pod" -o json)"
dns="$(python3 -c 'import json,sys; s=json.load(sys.stdin)["spec"]; print(s.get("dnsPolicy"), s.get("dnsConfig",{}).get("nameservers"))' <<<"$spec")"
[[ "$dns" == "None ['$gw_ip']" ]]; step $? "the pod spec names the gateway, and nothing secret ($dns)" "$dns"

# A sandbox with egress rules, in an image with curl.
docker image inspect "$curl_image" >/dev/null 2>&1 || docker pull -q "$curl_image" >/dev/null
kind load docker-image --name "$cluster" "$curl_image" >/dev/null 2>&1 || echo "podmode.sh: kind could not load $curl_image; the node pulls it"
out="$(create '{"image":"'"$curl_image"'","cpu":0.25,"memory_mb":128,"container_command":["sleep","3600"],"network_allow_out":["'"$allowed_host"'"]}')"
fid="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
[[ -n "$fid" ]]; step $? "create with egress rules (allow $allowed_host): $fid" "$out"
probe() { run "$fid" "$1" | j "d.get('result','')+d.get('stdout','')+d.get('stderr','')" 2>/dev/null; }
out="$(probe "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
grep -q 'code=200' <<<"$out"; step $? "an allowed host answers through the proxy (https://$allowed_host)" "$out"
out="$(probe "curl -sS -m 20 -o /dev/null https://$blocked_host/ 2>&1; echo rc=\$?")"
grep -q '403' <<<"$out"; step $? "a host the rules do not allow is refused by the gateway (https://$blocked_host: 403)" "$out"
out="$(probe "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' http://$blocked_host/ 2>&1")"
grep -q 'code=403' <<<"$out"; step $? "plain http to it is refused too (403)" "$out"
out="$(probe "nslookup $blocked_host 2>&1; echo rc=\$?")"
grep -qi -e NXDOMAIN -e "can't find" <<<"$out"; step $? "the gateway's DNS does not answer a name the rules do not allow" "$out"
t0=$(now_ms)
out="$(probe "curl -sS -m 8 --noproxy '*' -o /dev/null https://$allowed_host/ 2>&1; echo rc=\$?")"
grep -q 'rc=28' <<<"$out"; step $? "direct egress past the proxy, even to an allowed host, is dropped by the NetworkPolicy ($(($(now_ms) - t0)) ms, timed out)" "$out"
out="$(probe "nslookup $allowed_host 1.1.1.1 2>&1; echo rc=\$?")"
! grep -q 'Address: [0-9]' <<<"$(sed -n '/Name:/,$p' <<<"$out")"; step $? "DNS straight to a public resolver (UDP) gets no answer" "$out"
# Attribution: the gateway logged its refusal against this sandbox.
audit=""
for _ in $(seq 1 20); do
  audit="$(curl -s --max-time 10 -H "$auth" "$api/sandboxes/$fid/audit")"
  grep -q "$blocked_host" <<<"$audit" && break
  sleep 1
done
python3 -c '
import json, sys
host, sid = sys.argv[1], sys.argv[2]
evs = json.load(sys.stdin).get("events") or []
ok = any(host in (e.get("destination") or "") and e.get("sandbox_id") == sid and e.get("result") == "failure" for e in evs)
sys.exit(0 if ok else 1)' "$blocked_host" "$fid" <<<"$audit"; step $? "the refusal is in the sandbox's audit log, with its ID" "$(head -c 600 <<<"$audit")"

# A policy change on the running sandbox: the gateway enforces the new one
# at once, and again the same.
policy() { curl -s --max-time 30 -o /dev/null -w '%{http_code}' -H "$auth" -H 'Content-Type: application/json' -X PUT "$api/sandboxes/$fid/network/policy" -d "$1"; }
code="$(policy '{"network_allow_out":["'"$blocked_host"'"]}')"
code2="$(policy '{"network_allow_out":["'"$blocked_host"'"]}')"
a="$(probe "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://$blocked_host/ 2>&1")"
b="$(probe "curl -sS -m 20 -o /dev/null https://$allowed_host/ 2>&1; echo rc=\$?")"
[[ "$code" == 200 && "$code2" == 200 ]] && grep -q 'code=200' <<<"$a" && grep -q 403 <<<"$b"; step $? "a live policy change swaps what the gateway allows ($code, again $code2)" "$a | $b"
code="$(policy '{"network_block_all":true}')"
a="$(probe "curl -sS -m 20 -o /dev/null https://$blocked_host/ 2>&1; echo rc=\$?")"
[[ "$code" == 200 ]] && grep -q 403 <<<"$a"; step $? "block-all: the gateway refuses everything ($code)" "$a"
a="$(probe "curl -sS -m 20 http://$allowed_host/ 2>&1")"
grep -q 'blocked for this sandbox' <<<"$a"; step $? "block-all: the gateway holds the pod's address shut, not unknown" "$a"
code="$(policy '{"network_allow_out":["'"$allowed_host"'"]}')"
a="$(probe "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
[[ "$code" == 200 ]] && grep -q 'code=200' <<<"$a"; step $? "and back: the allowed host answers again ($code)" "$a"
# A sandbox's own rules never open the cluster's private network: the
# gateway connects from inside it.
kube_api="$(k -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')"
code="$(policy '{"network_allow_out":["'"$allowed_host"'","10.96.0.0/12","10.244.0.0/16"]}')"
a="$(probe "curl -sSk -m 20 -o /dev/null https://$kube_api/version 2>&1; echo rc=\$?")"
b="$(probe "curl -sS -m 20 -o /dev/null -w 'code=%{http_code}' http://$worker_ip:21212/ready 2>&1")"
[[ "$code" == 200 ]] && grep -q 'response 403' <<<"$a" && grep -q 'code=403' <<<"$b"; step $? "rules that list the cluster's ranges still reach neither the API server ($kube_api) nor the worker ($worker_ip)" "$a | $b"
code="$(policy '{"network_allow_out":["'"$allowed_host"'"]}')"

# The gateway restarts: sandboxes are shut until sandboxd syncs it, then
# their rules hold again.
gw_restarts="$(k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[?(@.name=="egress")].restartCount}')"
k -n "$ns" exec "$release-0" -c egress -- /bin/sh -c 'kill 1' >/dev/null 2>&1 || true
a=""
for _ in $(seq 1 60); do
  a="$(probe "curl -sS -m 10 -o /dev/null -w 'code=%{http_code}' https://$allowed_host/ 2>&1")"
  grep -q 'code=200' <<<"$a" && break
  sleep 2
done
gw_now="$(k -n "$ns" get pod "$release-0" -o jsonpath='{.status.containerStatuses[?(@.name=="egress")].restartCount}')"
[[ "$gw_now" != "$gw_restarts" ]] && grep -q 'code=200' <<<"$a"; step $? "after a gateway restart (restarts $gw_restarts -> $gw_now) the sandbox's rules hold again" "$a"
code="$(curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X DELETE "$api/sandboxes/$fid")"
[[ "$code" == 200 || "$code" == 204 ]]; step $? "destroy the sandbox with egress rules ($code)" ""
# A sandbox created block-all is attached too, shut: its pod's address is
# its own at the gateway before its command runs.
out="$(create '{"image":"'"$curl_image"'","cpu":0.25,"memory_mb":128,"container_command":["sleep","3600"],"network_block_all":true}')"
bid="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
a="$(run "$bid" "curl -sS -m 20 http://$allowed_host/ 2>&1" | j "d.get('stdout','')+d.get('stderr','')" 2>/dev/null)"
[[ -n "$bid" ]] && grep -q 'blocked for this sandbox' <<<"$a"; step $? "a block-all create is attached shut ($bid)" "$out $a"
[[ -n "$bid" ]] && curl -s --max-time 120 -o /dev/null -H "$auth" -X DELETE "$api/sandboxes/$bid"

echo "== more creates, for the numbers"
times="$create_ms"
for n in 2 3; do
  t0=$(now_ms)
  out="$(create '{"image":"'"$sandbox_image"'","cpu":0.25,"memory_mb":128,"container_command":["sleep","3600"]}')"
  ms=$(($(now_ms) - t0))
  extra="$(j "d['id']" <<<"$out" 2>/dev/null || true)"
  [[ -n "$extra" ]]; step $? "create $n: $extra, $ms ms" "$out"
  times="$times $ms"
  [[ -n "$extra" ]] && curl -s --max-time 120 -o /dev/null -H "$auth" -X DELETE "$api/sandboxes/$extra"
done
echo "creates (ms): $times"

code="$(curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X DELETE "$api/sandboxes/$id")"
code2="$(curl -s --max-time 120 -o /dev/null -w '%{http_code}' -H "$auth" -X DELETE "$api/sandboxes/$id")"
[[ ( "$code" == 200 || "$code" == 204 ) && "$code2" == 404 ]]; step $? "destroy, then again ($code, $code2)" ""
left=""
for _ in $(seq 1 30); do
  left="$(k -n "$sns" get pods -o name 2>&1)"
  [[ -z "$left" ]] && break
  sleep 1
done
[[ -z "$left" ]]; step $? "no sandbox pods left" "$left"

if [[ "${AEROL_PODMODE_KEEP:-}" != 1 ]]; then
  echo "== uninstall: nothing left, the cluster-wide objects included"
  kill "$pf" 2>/dev/null
  wait "$pf" 2>/dev/null
  pf=""
  worker_log
  h uninstall "$release" -n "$ns" --wait --timeout 3m >/dev/null; step $? "helm uninstall" ""
  left=""
  for what in "validatingadmissionpolicy $release-sandbox-runtime-class" "validatingadmissionpolicybinding $release-sandbox-runtime-class" \
    "clusterrolebinding $release-worker-issuer-discovery"; do
    # shellcheck disable=SC2086 # kind and name
    k get $what -o name >/dev/null 2>&1 && left="$left [$what]"
  done
  for _ in $(seq 1 60); do
    k get namespace "$sns" >/dev/null 2>&1 || break
    sleep 2
  done
  k get namespace "$sns" >/dev/null 2>&1 && left="$left [namespace $sns]"
  [[ -z "$left" ]]; step $? "no admission policy, binding, ClusterRoleBinding or sandbox namespace left" "$left"
fi
exit "$failed"
