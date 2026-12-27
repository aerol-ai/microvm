#!/usr/bin/env bash
# kubepod-driver.sh: the pod-mode driver (internal/runtime/kubepod,
# plans/security-gaps-m1-m4.md M4, PR 1 of the M4 stack) against a real API
# server, on a local kind cluster. Nothing in sandboxd uses the driver yet;
# this runs its own test, TestKindDriver, inside a pod.
#
#   kind create cluster --name aerolvm-kubepod --kubeconfig /path/to/kubeconfig
#   AEROL_KIND_CLUSTER=aerolvm-kubepod KUBECONFIG=/path/to/kubeconfig \
#     integration-tests/k8s/kubepod-driver.sh
#
# It builds toolboxd and the test as static binaries, puts each in an image
# of its own with nothing else in it, loads them into kind, and runs the
# test in a pod. The pod and its namespaces show what pod mode needs:
#   worker     the test runs as the worker would: a pod in a namespace with
#              Pod Security "restricted" (not root, no capabilities, read-only
#              root disk) whose service account may only create, delete, get,
#              list and watch pods, and only in the sandbox namespace;
#   sandboxes  the namespace of the sandbox pods, with Pod Security
#              "baseline": no privileged pod, no host path, no host network;
#   toolbox    the toolbox image holds toolboxd alone (no shell, no cp): its
#              init container copies toolboxd with --install-to.
# The test then creates a sandbox, reads toolboxd's /health from the worker
# pod, checks a second create is a duplicate, stops, starts and destroys it.
# TestKindDriverWatch does it again with the driver's pod watch running
# (M4 PR 2): the waits use the watch, and each start, stop and pod deleted
# behind the worker's back comes as an event with the kubelet's time.
# Since M4 PR 4 every sandbox proves who it is (its projected token,
# checked against the cluster's own service-account keys) before the
# worker hands it the toolbox token and env over the pinned mTLS channel.
# Since M4 PR 5 a failover.policy=recreate sandbox's pod holds a lease its
# worker renews, and ends by itself when the worker stops renewing it
# (TestKindDriverLease); a second worker then takes the sandbox over.
# The script makes a cell CA and both workers' certificates on this machine
# (TestKindMakeWorkerCerts), and captures the traffic between the worker
# and the sandbox pods on the kind node: neither the toolbox token, the env
# nor the pod's identity token may appear in it (tcpdump is installed in
# the node if missing).
# First, a privileged pod is refused in the sandbox namespace, so the Pod
# Security labels are known to be enforced.
#
# Env: AEROL_KUBEPOD_IMAGE is the sandbox image (default public.ecr.aws/docker/library/busybox:1.36.1,
# pulled once by Docker if it is not there; any local image works, with a
# tag other than "latest", for which the kubelet would pull again);
# AEROL_KUBEPOD_KEEP=1 keeps the namespaces for a look afterwards. Exits 0
# when every step passed. It refuses any cluster but a local kind one.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cluster="${AEROL_KIND_CLUSTER:-aerolvm-kubepod}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
sandbox_image="${AEROL_KUBEPOD_IMAGE:-public.ecr.aws/docker/library/busybox:1.36.1}"
worker_ns=kubepod-worker
sandbox_ns=kubepod-sandboxes

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "kubepod-driver.sh: no kind cluster named $cluster; it runs only on a local kind cluster" >&2
  exit 2
fi
k() { kubectl --kubeconfig "$kc" --context "kind-$cluster" "$@"; }

case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) goarch=arm64 ;;
  x86_64 | amd64) goarch=amd64 ;;
  *) echo "kubepod-driver.sh: unknown Docker architecture" >&2; exit 2 ;;
esac

work="$(mktemp -d)"
tag="m4-$(date +%s)"
toolbox_image="aerolvm-toolbox:$tag"
test_image="aerolvm-kubepod-test:$tag"
mkdir -p "$work/toolbox" "$work/test" "$work/certs" "$work/host"
# The build folder holds only the files named here; they go on any exit.
cleanup_work() {
  rm -f "$work/toolbox/toolboxd" "$work/toolbox/Dockerfile" "$work/test/kubepod.test" "$work/test/Dockerfile" \
    "$work/certs/ca.crt" "$work/certs/tls.crt" "$work/certs/tls.key" "$work/certs/peer.crt" "$work/certs/peer.key" \
    "$work/host/kubepod.test"
  rmdir "$work/toolbox" "$work/test" "$work/certs" "$work/host" "$work" 2>/dev/null || true
}
trap cleanup_work EXIT
worker_id=kind-worker-0
peer_id=kind-worker-1
echo "== build ($goarch, static) in $work"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -o "$work/toolbox/toolboxd" ./cmd/toolboxd)
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go test -c -tags integration -o "$work/test/kubepod.test" ./internal/runtime/kubepod)
# The cell CA and the worker's node certificate, made the cluster's own
# way (TestKindMakeWorkerCerts), on this machine.
(cd "$ROOT" && go test -c -tags integration -o "$work/host/kubepod.test" ./internal/runtime/kubepod)
AEROL_KUBEPOD_MAKE_CERTS="$work/certs" AEROL_KUBEPOD_WORKER="$worker_id" AEROL_KUBEPOD_PEER_WORKER="$peer_id" \
  "$work/host/kubepod.test" -test.run '^TestKindMakeWorkerCerts$' >/dev/null
printf 'FROM scratch\nCOPY toolboxd /toolboxd\n' >"$work/toolbox/Dockerfile"
printf 'FROM scratch\nCOPY kubepod.test /kubepod.test\n' >"$work/test/Dockerfile"
docker build -q -t "$toolbox_image" "$work/toolbox" >/dev/null
docker build -q -t "$test_image" "$work/test" >/dev/null
# Into the node before any pod wants them; the node never pulls one
# (scripts/kind-load-image.sh says why).
for img in "$toolbox_image" "$test_image" "$sandbox_image"; do
  "$ROOT/scripts/kind-load-image.sh" "$cluster" "$img" || exit 1
done

echo "== namespaces, RuntimeClass, the worker's Role"
# RuntimeClass is cluster-wide: one named runc that was already there is
# used as it is, and left in place at the end.
made_runtimeclass=0
if ! k get runtimeclass runc >/dev/null 2>&1; then
  k apply -f - >/dev/null <<EOF
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: runc
handler: runc
EOF
  made_runtimeclass=1
fi
# From here on, any exit (a failed step included) removes what this run
# made, unless AEROL_KUBEPOD_KEEP=1.
# shellcheck disable=SC2329 # called from the EXIT trap below
cleanup_cluster() {
  [[ "${AEROL_KUBEPOD_KEEP:-}" == 1 ]] && return 0
  k delete namespace "$worker_ns" "$sandbox_ns" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  if [[ "$made_runtimeclass" == 1 ]]; then
    k delete runtimeclass runc --ignore-not-found >/dev/null 2>&1 || true
  fi
}
trap 'cleanup_work; cleanup_cluster' EXIT
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $worker_ns
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: Namespace
metadata:
  name: $sandbox_ns
  labels:
    pod-security.kubernetes.io/enforce: baseline
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: kubepod-worker
  namespace: $worker_ns
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: kubepod-worker
  namespace: $sandbox_ns
rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [create, delete, get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: kubepod-worker
  namespace: $sandbox_ns
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: kubepod-worker
subjects:
  - kind: ServiceAccount
    name: kubepod-worker
    namespace: $worker_ns
EOF
# The worker CA's certificate (public) where sandbox pods mount it, and the
# two workers' node certificates where the test pod (the workers) mounts
# them.
k -n "$sandbox_ns" create configmap aerolvm-worker-ca --from-file=ca.crt="$work/certs/ca.crt" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$worker_ns" create secret generic kubepod-worker-cert \
  --from-file=tls.crt="$work/certs/tls.crt" --from-file=tls.key="$work/certs/tls.key" \
  --from-file=peer.crt="$work/certs/peer.crt" --from-file=peer.key="$work/certs/peer.key" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
cleanup_work

failed=0
echo "== a privileged pod is refused in the sandbox namespace"
if out="$(k apply --dry-run=server -f - 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: refused
  namespace: $sandbox_ns
spec:
  containers:
    - name: c
      image: $sandbox_image
      securityContext:
        privileged: true
EOF
)"; then
  echo "FAIL a privileged pod was admitted: $out"
  failed=1
else
  echo "PASS refused: $(grep -o 'violates PodSecurity[^:]*' <<<"$out" | head -1)"
fi

# A packet capture of every byte between the worker and the sandbox pods
# (toolboxd's ports 2280 and 2281), on the kind node, while the test runs.
# The toolbox token and the env never appear in it in clear.
node="$cluster-control-plane"
capture=0
if [[ "${AEROL_KUBEPOD_NO_CAPTURE:-}" != 1 ]]; then
  if ! docker exec "$node" sh -c 'command -v tcpdump' >/dev/null 2>&1; then
    echo "== installing tcpdump in the kind node (for the capture)"
    docker exec "$node" sh -c 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tcpdump >/dev/null 2>&1' || true
  fi
  if docker exec "$node" sh -c 'command -v tcpdump' >/dev/null 2>&1; then
    docker exec "$node" sh -c 'rm -f /tmp/kubepod.pcap; tcpdump -i any -U -s 0 -w /tmp/kubepod.pcap "tcp port 2280 or tcp port 2281" >/tmp/kubepod-tcpdump.log 2>&1 & echo $! >/tmp/kubepod-tcpdump.pid'
    capture=1
    sleep 1
  else
    echo "FAIL no tcpdump in the kind node: the no-token-on-the-wire check cannot run (AEROL_KUBEPOD_NO_CAPTURE=1 skips it)"
    failed=1
  fi
fi

echo "== the test, as the worker"
k -n "$worker_ns" delete pod kubepod-driver-test --ignore-not-found --wait=true >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kubepod-driver-test
  namespace: $worker_ns
spec:
  serviceAccountName: kubepod-worker
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: test
      image: $test_image
      imagePullPolicy: Never
      command: [/kubepod.test, -test.run, TestKindDriver, -test.v, -test.count=1]
      env:
        - {name: AEROL_KUBEPOD_KIND, value: "1"}
        - {name: AEROL_KUBEPOD_NAMESPACE, value: $sandbox_ns}
        - {name: AEROL_KUBEPOD_WORKER, value: $worker_id}
        - {name: AEROL_KUBEPOD_PEER_WORKER, value: $peer_id}
        - {name: AEROL_KUBEPOD_CLASS, value: runc}
        - {name: AEROL_KUBEPOD_TOOLBOX_IMAGE, value: "$toolbox_image"}
        - {name: AEROL_KUBEPOD_TOOLBOX_PATH, value: /toolboxd}
        - {name: AEROL_KUBEPOD_IMAGE, value: "$sandbox_image"}
        - {name: AEROL_KUBEPOD_WORKER_CERT_DIR, value: /worker-cert}
        - {name: AEROL_KUBEPOD_WORKER_CA_CONFIGMAP, value: aerolvm-worker-ca}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      volumeMounts:
        - {name: tmp, mountPath: /tmp}
        - {name: worker-cert, mountPath: /worker-cert, readOnly: true}
  volumes:
    - name: tmp
      emptyDir: {}
    - name: worker-cert
      secret:
        secretName: kubepod-worker-cert
EOF

phase=Pending
for _ in $(seq 1 240); do
  # One failed read (an API server hiccup) is tried again, not the end.
  phase="$(k -n "$worker_ns" get pod kubepod-driver-test -o jsonpath='{.status.phase}' 2>/dev/null || echo unread)"
  [[ "$phase" == Succeeded || "$phase" == Failed ]] && break
  sleep 3
done
k -n "$worker_ns" logs kubepod-driver-test | grep -E 'PASS|FAIL|^---|^ok|^panic|kind_integration_test' || true
if [[ "$phase" == Succeeded ]]; then
  echo "PASS TestKindDriver"
else
  echo "FAIL TestKindDriver: the test pod ended $phase"
  failed=1
fi
if ! left="$(k -n "$sandbox_ns" get pods -o name 2>&1)"; then
  echo "FAIL could not list the sandbox namespace: $left"
  failed=1
elif [[ -n "$left" ]]; then
  echo "FAIL sandbox pods left behind: $left"
  failed=1
fi

if [[ "$capture" == 1 ]]; then
  # Stop the tcpdump this script started (its own PID), then read the
  # capture. The strings are the test's (kind_integration_test.go).
  docker exec "$node" sh -c 'kill "$(cat /tmp/kubepod-tcpdump.pid)" 2>/dev/null; sleep 1'
  on_mtls="$(docker exec "$node" sh -c 'tcpdump -r /tmp/kubepod.pcap "tcp port 2281" 2>/dev/null | wc -l' | tr -d ' ')"
  health_clear="$(docker exec "$node" sh -c 'grep -a -c "GET /health" /tmp/kubepod.pcap || true')"
  token_clear="$(docker exec "$node" sh -c 'grep -a -c "tok-kind-never-in-a-spec" /tmp/kubepod.pcap || true')"
  env_clear="$(docker exec "$node" sh -c 'grep -a -c "env-kind-canary-7c2e" /tmp/kubepod.pcap || true')"
  # The pod's identity token is a JWT; every JWT starts with this (the
  # base64 of {"alg":).
  jwt_clear="$(docker exec "$node" sh -c 'grep -a -c "eyJhbGciOi" /tmp/kubepod.pcap || true')"
  docker exec "$node" rm -f /tmp/kubepod.pcap /tmp/kubepod-tcpdump.pid /tmp/kubepod-tcpdump.log
  # The capture works (it saw the mTLS traffic, and the plain /health
  # request in clear), and neither the toolbox token, the env nor the
  # pod's identity token is in it.
  if [[ "${on_mtls:-0}" -gt 0 && "${health_clear:-0}" -gt 0 && "${token_clear:-1}" -eq 0 && "${env_clear:-1}" -eq 0 && "${jwt_clear:-1}" -eq 0 ]]; then
    echo "PASS capture: $on_mtls packets on the mTLS port, plain /health seen in clear, toolbox token 0 times, env 0 times, identity token 0 times"
  else
    echo "FAIL capture: mTLS packets $on_mtls, plain /health $health_clear, toolbox token $token_clear, env $env_clear, identity token $jwt_clear"
    failed=1
  fi
fi
# The EXIT trap removes the namespaces, and the RuntimeClass if this run
# made it.
exit "$failed"
