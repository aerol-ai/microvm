#!/usr/bin/env bash
# k8s-dev.sh: AerolVM in single mode on a local kind cluster, built from this
# checkout (plans/kubernetes-v2-architecture.md P4).
#
#   make k8s-dev                   # build the images, start kind, install the chart
#   AEROL_K8S_EDGE=1 make k8s-dev  # the same with the edge (C25): HTTPS sandbox
#                                  # links on aerolvm.test, the certificate from
#                                  # cert-manager with a self-signed issuer
#   make k8s-dev-down              # delete the kind cluster
#   AEROL_K8S_MODE=cluster make k8s-dev
#                                  # cluster mode (P2): the operator, three
#                                  # servers, gateways and a worker pool on a
#                                  # kind cluster of three nodes, one per zone
#   AEROL_K8S_MODE=cluster AEROL_K8S_EXTERNAL_CA=1 make k8s-dev
#                                  # the same in external-CA mode (C23): every
#                                  # node's certificate from a cert-manager CA
#                                  # issuer that stands in for a bank's
#   AEROL_K8S_IDENTITY=1 ...       # with API tokens on every node
#                                  # (identity.enabled): a pod reads it when
#                                  # it is made, so set it at the install
#   AEROL_K8S_PRIVILEGE_MODE=split ...
#                                  # workers in privilege mode split
#                                  # (privilegeMode): the agent has no
#                                  # rights and a signed root helper does
#                                  # the root work. A local build has no
#                                  # release signature, so this signs the
#                                  # helper with a throwaway key made in
#                                  # dist/k8s-dev and builds the runtime
#                                  # image's supervisor to trust that key
#                                  # alone (go build -overlay on
#                                  # internal/rootswap/release-keys.pub).
#                                  # Never push these images.
#   AEROL_K8S_MODE=cluster AEROL_K8S_INSTALL_MODE=pod make k8s-dev
#                                  # pod mode in a cluster (install.mode: pod,
#                                  # M4 PR 10): the operator makes pod-mode
#                                  # workers, two to start, each sandbox a
#                                  # pod of its own on the runc RuntimeClass
#                                  # (kind has no gVisor). Then
#                                  # integration-tests/k8s/podmode-cluster.sh.
#                                  # Set KUBECONFIG to a file of the run's own.
#   AEROL_K8S_WASM_V8=1 ...        # with WASM and V8-isolate sandboxes on
#                                  # (worker.wasm.enabled,
#                                  # worker.isolate.enabled), in either
#                                  # privilege mode
#   AEROL_K8S_GOCACHE=/abs/dir ... # keep the sandboxd build's Go cache in
#                                  # this folder, so the next run compiles
#                                  # only what changed (CI keeps it between
#                                  # runs). Unset, the cache dies with the
#                                  # build container, as it always did.
#   AEROL_K8S_GO_IMAGE=<ref> ...   # the golang image that builds sandboxd
#                                  # (default public.ecr.aws/docker/library/golang:<go.mod's
#                                  # go>; CI pulls it through scripts/pull-image.sh, which
#                                  # falls back to mirror.gcr.io, and pins it to a digest)
#   AEROL_K8S_BUILD_ONLY=1 ...     # build the images and stop: no kind
#                                  # cluster, no install (the BYOC lab,
#                                  # integration-tests/byoc-lab, loads them
#                                  # into two clusters of its own)
#   AEROL_BUILDKIT_SYNTAX=<ref> ... # the Dockerfiles' frontend, passed on
#                                  # to build-images.sh as the BUILDKIT_SYNTAX
#                                  # build arg (the BYOC lab sets a mirror's
#                                  # copy). Unset, the Dockerfiles' own
#                                  # "# syntax" line picks it, as always
#
# Needs Docker, kind, kubectl and Helm 3.8 or later (HELM names another).
# sandboxd links glibc, so it is compiled in a golang container; toolboxd, the
# runtime supervisor and Caddy cross-compile here. Nothing is pushed anywhere.
# Running it again replaces the worker pod, ending its sandboxes, so the new
# build runs: the StatefulSet replaces its pod only when the pod is deleted.
set -euo pipefail

mode="${AEROL_K8S_MODE:-single}"
case "$mode" in
  single) cluster="${AEROL_KIND_CLUSTER:-aerolvm}" namespace="${AEROL_NAMESPACE:-aerolvm}" ;;
  cluster) cluster="${AEROL_KIND_CLUSTER:-aerolvm-cluster}" namespace="${AEROL_NAMESPACE:-aerolvm-system}" ;;
  *) echo "k8s-dev: AEROL_K8S_MODE is single or cluster, got $mode" >&2; exit 2 ;;
esac
edge="${AEROL_K8S_EDGE:-0}"
external_ca="${AEROL_K8S_EXTERNAL_CA:-0}"
identity_flags=()
[[ "${AEROL_K8S_IDENTITY:-0}" == 1 ]] && identity_flags=(--set identity.enabled=true)
# The images' tag, and in cluster mode the version sandboxd reports: an
# AerolCluster's version is a release tag, and the operator upgrades any
# node that reports another (AEROL_K8S_VERSION=v0.0.0-dev.2 builds a
# second version to upgrade to).
privilege="${AEROL_K8S_PRIVILEGE_MODE:-single}"
case "$privilege" in single|split) ;; *) echo "k8s-dev: AEROL_K8S_PRIVILEGE_MODE is single or split, got $privilege" >&2; exit 2 ;; esac
# Named either way: the chart's default, auto, makes a new install split
# (T4), and only split's build below signs the helper.
privilege_flags=(--set "privilegeMode=$privilege")
hosts_flags=()
[[ "${AEROL_K8S_WASM_V8:-0}" == 1 ]] && hosts_flags=(--set worker.wasm.enabled=true --set worker.isolate.enabled=true)
install_mode="${AEROL_K8S_INSTALL_MODE:-default}"
case "$install_mode" in
  default) ;;
  pod)
    # Single mode's pod-mode proof installs the chart itself
    # (integration-tests/k8s/podmode.sh).
    [[ "$mode" == cluster ]] || { echo "k8s-dev: AEROL_K8S_INSTALL_MODE=pod is for AEROL_K8S_MODE=cluster; single mode's is integration-tests/k8s/podmode.sh" >&2; exit 2; }
    [[ "$privilege" == single && "${AEROL_K8S_WASM_V8:-0}" != 1 && "$edge" != 1 ]] ||
      { echo "k8s-dev: pod mode takes no split privilege mode, no WASM or V8 isolates and no edge" >&2; exit 2; } ;;
  *) echo "k8s-dev: AEROL_K8S_INSTALL_MODE is default or pod, got $install_mode" >&2; exit 2 ;;
esac
# A signed helper carries a release version (internal/rootswap), so split
# builds one too.
tag="dev"
[[ "$mode" == cluster || "$privilege" == split ]] && tag="${AEROL_K8S_VERSION:-v0.0.0-dev.1}"
ldflags="-X github.com/aerol-ai/microvm/internal/version.Version=$tag"
# test.yml reads this default to pull and pin the image: keep the form.
# The tag is go.mod's go line, the Go every other CI job builds with, so a
# registry that falls back serves the same Go (integration-tests/safety
# keeps the two equal).
go_image="${AEROL_K8S_GO_IMAGE:-public.ecr.aws/docker/library/golang:1.26.12}"
# Docker takes a bare name in -v as a named volume, not a folder, and this
# script runs from the repository root, not the caller's folder.
gocache="${AEROL_K8S_GOCACHE:-}"
[[ -z "$gocache" || "$gocache" == /* ]] || { echo "k8s-dev: AEROL_K8S_GOCACHE is an absolute path, got $gocache" >&2; exit 2; }
helm="${HELM:-helm}"
# cert-manager for the edge's certificate, pinned by checksum like Helm and
# kind in CI.
cert_manager_version="v1.21.3"
cert_manager_sha256="c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74"
root="$(git rev-parse --show-toplevel)"
cd "$root"

if [[ "${1:-}" == down ]]; then
  kind delete cluster --name "$cluster"
  exit 0
fi

case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
dist="$root/dist/k8s-dev"
mkdir -p "$dist"
echo "k8s-dev: building linux/$arch binaries" >&2
# toolboxd carries sandboxd's version, as a release builds it: a warm slot
# is refused when the agent in it reports another (readysock_park.go).
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ldflags" -o "$dist/toolboxd_linux_$arch" ./cmd/toolboxd
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$dist/aerolvm-supervisor_linux_$arch" ./cmd/aerolvm-supervisor
# The root helper the agent image carries (privilege mode split). A local
# build is unsigned, and a split worker's supervisor refuses it.
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ldflags" -o "$dist/aerolvm-rootd_linux_$arch" ./cmd/aerolvm-rootd
rm -f "$dist/aerolvm-rootd_linux_$arch.manifest" "$dist/aerolvm-rootd_linux_$arch.sig"
if [[ "$privilege" == split ]]; then
  # A throwaway key, kept in dist/k8s-dev so a rebuild signs with the same
  # one; the supervisor built here trusts it alone, in place of the release
  # keys. The signer runs nothing it signs (-no-exec).
  go build -trimpath -o "$dist/aerolvm-rootd-sign" ./cmd/aerolvm-rootd-sign
  if [[ ! -s "$dist/rootd-dev.pub" ]]; then
    "$dist/aerolvm-rootd-sign" -genkey "$dist/rootd-dev.key" > "$dist/rootd-dev.pub"
  fi
  "$dist/aerolvm-rootd-sign" -key "$dist/rootd-dev.key" -version "$tag" -no-exec "$dist/aerolvm-rootd_linux_$arch"
  printf '{"Replace":{"%s":"%s"}}\n' "$root/internal/rootswap/release-keys.pub" "$dist/rootd-dev.pub" > "$dist/rootd-dev-overlay.json"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -overlay "$dist/rootd-dev-overlay.json" \
    -o "$dist/aerolvm-supervisor_linux_$arch" ./cmd/aerolvm-supervisor
fi
if [[ "$mode" == cluster ]]; then
  # The operator is its own Go module (operator/). It gets the release in
  # ldflags too, as release.yml stamps it: a customer's operator reports
  # it to its remote cell, and the cell refuses a data-plane rollout while
  # that report is "dev", a build it cannot order (internal/cluster
  # operator_skew.go). Unstamped, the BYOC lab's upgrade could never move
  # B's nodes.
  (cd operator && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ldflags" -o "$dist/aerolvm-operator_linux_$arch" ./cmd/aerolvm-operator)
fi
# As this user, not root: the module cache is this machine's, and folders
# root makes in it stop a later Go build here (CI's Caddy build, which runs
# scripts/build-caddy.sh).
# -buildvcs=false: the container's git refuses a checkout another user owns
# (a CI runner's), and sandboxd's version comes from ldflags anyway.
#
# With AEROL_K8S_GOCACHE the build cache outlives the container. Go's cache
# is content-addressed: an entry is found by the hash of everything that
# made it (source, flags, Go and C compiler versions), so a code change
# misses and compiles, and a missing or cut-short entry is a miss too. The
# binary is the same either way. Go also leaves an existing
# sandboxd_linux_<arch> alone when its build ID shows the same inputs, so
# a second run with nothing changed writes nothing. The cache cannot see
# the C headers and libraries cgo compiles against (go help cache), so it
# belongs to one golang image: test.yml keys it on the image's digest.
cache_mount=()
if [[ -n "$gocache" ]]; then
  # Made here, as this user: a folder Docker makes for a mount is root's.
  mkdir -p "$gocache"
  cache_mount=(-v "$gocache":/tmp/go-build)
fi
echo "k8s-dev: building sandboxd in $go_image" >&2
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/tmp/go -e GOMODCACHE=/go/pkg/mod \
  -e GOCACHE=/tmp/go-build -e GOTOOLCHAIN=auto -e CGO_ENABLED=1 \
  -v "$root":/src -v "$(go env GOMODCACHE)":/go/pkg/mod ${cache_mount[@]+"${cache_mount[@]}"} -v "$dist":/out -w /src \
  "$go_image" go build -buildvcs=false -trimpath -ldflags "$ldflags" -o "/out/sandboxd_linux_$arch" ./cmd/sandboxd

images="aerolvm,aerolvm-runtime"
if [[ "$edge" == 1 ]]; then
  # The release's Caddy: the release job runs the same script, with the
  # same pins and patches (integration-tests/safety keeps the two in step).
  echo "k8s-dev: building Caddy" >&2
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    bash scripts/build-caddy.sh build --output "$dist/caddy_linux_$arch"
  images="$images,aerolvm-edge"
fi
[[ "$mode" == cluster ]] && images="$images,aerolvm-operator"
scripts/build-images.sh --dist "$dist" --version "$tag" --platforms "linux/$arch" --images "$images"
if [[ "${AEROL_K8S_BUILD_ONLY:-0}" == 1 ]]; then
  echo "k8s-dev: built $(printf "ghcr.io/aerol-ai/%s:$tag " ${images//,/ })" >&2
  exit 0
fi

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  if [[ "$mode" == cluster ]]; then
    # Three nodes, one per zone, so the operator spreads servers, gateways
    # and workers as it would across a cloud region's zones.
    cat >"$dist/kind-cluster.yaml" <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
    labels: { topology.kubernetes.io/zone: z-a }
  - role: worker
    labels: { topology.kubernetes.io/zone: z-b }
  - role: worker
    labels: { topology.kubernetes.io/zone: z-c }
KIND
    kind create cluster --name "$cluster" --config "$dist/kind-cluster.yaml"
  else
    kind create cluster --name "$cluster"
  fi
fi
kind load docker-image --name "$cluster" $(printf "ghcr.io/aerol-ai/%s:$tag " ${images//,/ })

edge_flags=()
if [[ "$edge" == 1 || "$mode" == cluster ]]; then
  # cert-manager: the edge's certificate, and in cluster mode the
  # operator's webhook certificate too.
  if ! kubectl --context "kind-$cluster" get crd certificates.cert-manager.io >/dev/null 2>&1; then
    # Retried as the image builds retry: GitHub's release downloads
    # sometimes answer a CI runner with a bad status for a moment.
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 10 -o "$dist/cert-manager.yaml" \
      "https://github.com/cert-manager/cert-manager/releases/download/$cert_manager_version/cert-manager.yaml"
    echo "$cert_manager_sha256  $dist/cert-manager.yaml" | shasum -a 256 -c - >/dev/null
    kubectl --context "kind-$cluster" apply -f "$dist/cert-manager.yaml" >/dev/null
  fi
  kubectl --context "kind-$cluster" -n cert-manager wait --for=condition=Available deployment --all --timeout=5m >/dev/null
  # The webhook answers a little after it reports Available.
  for _ in $(seq 1 30); do
    printf 'apiVersion: cert-manager.io/v1\nkind: ClusterIssuer\nmetadata: {name: aerolvm-dev}\nspec: {selfSigned: {}}\n' |
      kubectl --context "kind-$cluster" apply -f - >/dev/null 2>&1 && break
    sleep 2
  done
  if [[ "$edge" == 1 ]]; then
    # Raw TCP ports on, so split.sh's hostport step can reach one from
    # another pod (the chart turns them off by default).
    edge_flags=(--set edge.enabled=true --set edge.domain=aerolvm.test
      --set edge.certManager.issuerRef.name=aerolvm-dev --set edge.service.type=ClusterIP
      --set edge.exposeTCP=true)
  fi
fi

ca_flags=()
if [[ "$mode" == cluster && "$external_ca" == 1 ]]; then
  # The bank's issuer, stood in for by a CA of its own: a root the
  # self-signed issuer makes, and a CA ClusterIssuer that signs with it
  # (it returns the root as ca.crt, as the operator needs).
  kubectl --context "kind-$cluster" apply -f - >/dev/null <<'YAML'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: aerolvm-dev-bank-ca, namespace: cert-manager }
spec:
  isCA: true
  commonName: aerolvm-dev-bank-ca
  secretName: aerolvm-dev-bank-ca
  privateKey: { algorithm: ECDSA, size: 256 }
  issuerRef: { kind: ClusterIssuer, name: aerolvm-dev }
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: aerolvm-dev-bank-ca }
spec: { ca: { secretName: aerolvm-dev-bank-ca } }
YAML
  kubectl --context "kind-$cluster" -n cert-manager wait --for=condition=Ready certificate/aerolvm-dev-bank-ca --timeout=2m >/dev/null
  ca_flags=(--set cluster.externalCA.issuerRef.name=aerolvm-dev-bank-ca)
fi

if [[ "$mode" == cluster && "$install_mode" == pod ]]; then
  # Pod mode: each sandbox is a pod on a RuntimeClass. kind has no gVisor:
  # runc, allowed on purpose for this throwaway cluster.
  if ! kubectl --context "kind-$cluster" get runtimeclass runc >/dev/null 2>&1; then
    printf 'apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: runc}\nhandler: runc\n' |
      kubectl --context "kind-$cluster" apply -f - >/dev/null
  fi
  # Two pod-mode workers, small, each placing up to 2 CPU and 4 GiB of
  # sandbox pods (its quota); kind's network plugin enforces NetworkPolicy.
  cat >"$dist/cluster-values.yaml" <<'VALUES'
mode: cluster
install:
  mode: pod
podMode:
  runtimeClasses: { docker: runc, gvisor: null }
  allowRunc: true
  networkPolicyEnforced: true
worker:
  defaultRuntime: docker
  agent:
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
cluster:
  zones: [z-a, z-b, z-c]
  servers:
    count: 3
    storage: { size: 1Gi }
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
  gateways:
    minReplicas: 3
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
    service: { type: ClusterIP }
  workerPools:
    - name: general
      runtimes: [runc]
      machine: { cpu: 4, memoryGiB: 8 }
      quota: { cpu: 2, memoryGiB: 4 }
      minWorkers: 2
      maxWorkers: 4
      headroomPercent: 0
      decommission: { drainWindow: 30s, deadline: 5m }
  operator:
    replicas: 1
VALUES
elif [[ "$mode" == cluster ]]; then
  # Small requests: kind's nodes all share this machine. Each node reports
  # the whole machine, so the pods fit on paper; little runs in them.
  cat >"$dist/cluster-values.yaml" <<'VALUES'
mode: cluster
cluster:
  zones: [z-a, z-b, z-c]
  servers:
    count: 3
    storage: { size: 1Gi }
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
  gateways:
    minReplicas: 3
    resources: { requests: { cpu: 100m, memory: 256Mi }, limits: { cpu: "1", memory: 1Gi } }
    service: { type: ClusterIP }
  workerPools:
    - name: general
      runtimes: [runc, gvisor]
      machine: { cpu: 4, memoryGiB: 8 }
      minWorkers: 3
      maxWorkers: 6
      headroomPercent: 15
      decommission: { drainWindow: 30s, deadline: 5m }
  operator:
    replicas: 1
VALUES
fi
if [[ "$mode" == cluster ]]; then
  kubectl --context "kind-$cluster" create namespace "$namespace" --dry-run=client -o yaml | kubectl --context "kind-$cluster" apply -f - >/dev/null
  # Servers, gateways and the operator run under `restricted` (C5).
  kubectl --context "kind-$cluster" label namespace "$namespace" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  "$helm" --kube-context "kind-$cluster" upgrade --install aerolvm charts/aerolvm -n "$namespace" \
    -f "$dist/cluster-values.yaml" --set image.tag="$tag" --set cluster.version="$tag" --set image.pullPolicy=Never \
    ${edge_flags[@]+"${edge_flags[@]}"} ${ca_flags[@]+"${ca_flags[@]}"} ${identity_flags[@]+"${identity_flags[@]}"} \
    ${privilege_flags[@]+"${privilege_flags[@]}"} ${hosts_flags[@]+"${hosts_flags[@]}"}
  # The operator replaces nothing a new image changes on its own: restart it
  # so a rebuilt operator runs.
  kubectl --context "kind-$cluster" -n "$namespace" rollout restart deployment/aerolvm-operator >/dev/null
  echo "k8s-dev: waiting for the AerolCluster to be Ready (servers, gateways, workers)" >&2
  for _ in $(seq 1 120); do
    phase="$(kubectl --context "kind-$cluster" -n "$namespace" get aerolcluster aerolvm -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [[ "$phase" == Ready ]] && break
    sleep 5
  done
  kubectl --context "kind-$cluster" -n "$namespace" get aerolcluster,aerolnodes >&2
  [[ "$phase" == Ready ]] || { echo "k8s-dev: the AerolCluster is $phase, not Ready" >&2; exit 1; }
  # With the edge the gateway Service carries only 443, 80 and 2220 (the
  # edge serves the API on 443), so the API port is the servers' Service.
  api_svc=aerolvm-gateway
  [[ "$edge" == 1 ]] && api_svc=aerolvm-api
  echo "k8s-dev: ready. Next: kubectl -n $namespace port-forward svc/$api_svc 21212:21212" >&2
  exit 0
fi

kubectl --context "kind-$cluster" create namespace "$namespace" --dry-run=client -o yaml | kubectl --context "kind-$cluster" apply -f - >/dev/null
# The worker pod is privileged (plan §8.7): only its namespace allows it.
kubectl --context "kind-$cluster" label namespace "$namespace" pod-security.kubernetes.io/enforce=privileged --overwrite >/dev/null
existing=0
kubectl --context "kind-$cluster" -n "$namespace" get pod aerolvm-0 >/dev/null 2>&1 && existing=1
"$helm" --kube-context "kind-$cluster" upgrade --install aerolvm charts/aerolvm -n "$namespace" \
  --set image.tag="$tag" --set image.pullPolicy=Never ${edge_flags[@]+"${edge_flags[@]}"} ${identity_flags[@]+"${identity_flags[@]}"} \
  ${privilege_flags[@]+"${privilege_flags[@]}"} ${hosts_flags[@]+"${hosts_flags[@]}"}
if [[ "$existing" == 1 ]]; then
  kubectl --context "kind-$cluster" -n "$namespace" delete pod aerolvm-0 --wait=true --timeout=2m >/dev/null
fi
# Helm does not wait for a StatefulSet that updates OnDelete; wait for the pod.
# Created only after the install, so give it a moment to appear.
for _ in $(seq 1 30); do
  kubectl --context "kind-$cluster" -n "$namespace" get pod aerolvm-0 >/dev/null 2>&1 && break
  sleep 2
done
kubectl --context "kind-$cluster" -n "$namespace" wait --for=condition=Ready pod/aerolvm-0 --timeout=5m
echo "k8s-dev: ready. Next: kubectl -n $namespace port-forward svc/aerolvm 21212:21212" >&2
if [[ "$edge" == 1 ]]; then
  echo "k8s-dev: the edge: kubectl -n $namespace port-forward svc/aerolvm-edge 8443:443, then https://aerolvm.test:8443 (resolve aerolvm.test and *.aerolvm.test to 127.0.0.1)" >&2
fi
