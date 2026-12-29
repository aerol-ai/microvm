#!/usr/bin/env bash
# crd-rules.sh: after `make k8s-dev`, check the AerolCluster CRD's rules
# where they run, in kube-apiserver (#2167). Each object goes through a
# server-side dry run: the API server checks it against the CRD's schema
# and CEL rules, and stores nothing. The chart's own remote cells must be
# admitted. A cell the operator refuses for having no orchestrator pin
# (checkRolePins) must be refused at kubectl apply too. CI runs it on kind
# after the single-mode install, which installs the chart's CRDs.
set -euo pipefail
# Each check pipes an object into admitted or refused: their failed=1 must
# outlive the pipe, so its last command runs in this shell, not a subshell.
shopt -s lastpipe

cluster="${AEROL_KIND_CLUSTER:-aerolvm}"
namespace="${AEROL_NAMESPACE:-aerolvm}"
root="$(git rev-parse --show-toplevel)"
k() { kubectl --context "kind-$cluster" -n "$namespace" "$@"; }
failed=0
step() { if [[ "$1" == 0 ]]; then echo "PASS $2"; else echo "FAIL $2: ${3:-}"; failed=1; fi; }

orch_pin="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
data_pin="sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
refusal="rolePins.orchestrator is empty"

# chart ARGS...: the AerolCluster the chart renders for a remote cell, in
# this install's namespace, with ARGS added.
# A remote cell still runs workers: the chart refuses cluster mode with no pool.
chart() {
  helm template t "$root/charts/aerolvm" --namespace "$namespace" \
    --set mode=cluster --set 'cluster.zones={z-a,z-b,z-c}' \
    --set cluster.orchestrator.remote.apiURL=https://api.cell-1.example \
    --set cluster.orchestrator.remote.joinURL=https://join.cell-1.example:443 \
    --set 'cluster.orchestrator.remote.endpoints={link.cell-1.example:443}' \
    --set cluster.orchestrator.remote.dataRing.wrappedKeySecret=data-ring-wrapped \
    --set cluster.orchestrator.remote.dataRing.keyStoreSecret=key-store \
    --set cluster.orchestrator.remote.subCAIssuerRef.name=bank-root \
    --set cluster.externalCA.issuerRef.name=data-plane-ca \
    --set "cluster.externalCA.rolePins.dataPlane={$data_pin}" \
    --set 'cluster.workerPools[0].name=g' \
    --set 'cluster.workerPools[0].machine.cpu=8' \
    --set 'cluster.workerPools[0].machine.memoryGiB=32' \
    --set 'cluster.workerPools[0].minWorkers=1' \
    --set 'cluster.workerPools[0].maxWorkers=2' \
    "$@" --show-only templates/cluster.yaml
}

# cell ORCHESTRATOR_PINS TOKEN: a remote cell. ORCHESTRATOR_PINS is the
# rolePins.orchestrator line ("" leaves it out); TOKEN is "token" to set
# orchestrator.remote.enrollmentTokenSecret, or "".
cell() {
  cat <<EOF
apiVersion: aerolvm.io/v1alpha1
kind: AerolCluster
metadata:
  name: crd-rules
spec:
  version: v0.8.0
  zones: [z-a]
  orchestrator:
    remote:
      apiURL: https://api.cell-1.example
      joinURL: https://join.cell-1.example:443
      endpoints: ["link.cell-1.example:443"]
$([[ "$2" == token ]] && printf '      enrollmentTokenSecret: {name: aerolvm-enrollment-token}\n')
  security:
    externalCA:
      issuerRef: {kind: ClusterIssuer, name: data-plane-ca}
      rolePins:
$([[ -n "$1" ]] && printf '        %s\n' "$1")
        dataPlane: ["$data_pin"]
EOF
}

admitted() { # what, then the object on stdin
  local out rc=0
  out="$(k apply --dry-run=server -f - 2>&1)" || rc=1
  step "$rc" "admitted: $1" "$out"
}
refused() { # what, then the object on stdin
  local out rc=0
  if out="$(k apply --dry-run=server -f - 2>&1)"; then rc=1; fi
  grep -q "$refusal" <<<"$out" || rc=1
  step "$rc" "refused: $1" "$out"
}

chart --set cluster.orchestrator.remote.enrollmentSecret=enroll \
  --set cluster.orchestrator.remote.caBundleSecret=cell-ca \
  --set "cluster.externalCA.rolePins.orchestrator={$orch_pin}" |
  admitted "the chart's remote cell, with an orchestrator pin"
chart --set cluster.orchestrator.remote.enrollmentTokenSecret=aerolvm-enrollment-token \
  --set cluster.orchestrator.remote.enrollURL=https://enroll.aerol.example \
  --set cluster.orchestrator.remote.dataPlaneCASecret=data-plane-ca-chain |
  admitted "the chart's remote cell that trades an enrollment token, with no orchestrator pin"
cell "" token | admitted "no orchestrator list, with an enrollment token"
cell "orchestrator: []" token | admitted "an empty orchestrator list, with an enrollment token"
cell "orchestrator: [\"$orch_pin\"]" "" | admitted "an orchestrator pin, with no enrollment token"
cell "" "" | refused "no orchestrator list and no enrollment token"
cell "orchestrator: []" "" | refused "an empty orchestrator list and no enrollment token"
exit "$failed"
