#!/usr/bin/env bash
# trial-cells.sh: one shared operator for many trial cells, on a local kind
# cluster (plans/managed-sandbox-plane.md Phase 6 item 6, ER19). Not part
# of `make test`. It touches no cloud.
#
#   kind create cluster --name aerolvm-trials --kubeconfig /path/to/kubeconfig \
#     --config integration-tests/k8s/trial-cells-kind.yaml
#   AEROL_KIND_CLUSTER=aerolvm-trials KUBECONFIG=/path/to/kubeconfig \
#     integration-tests/k8s/trial-cells.sh <state-dir> [cells]
#
# trial-cells-kind.yaml runs etcd without fsync. On a laptop's Docker disk,
# etcd with fsync times out ("etcdserver: request timed out") while the
# 1,000 cells are made. What is measured is the operator, not etcd.
#
# What it does, with cells (default 1,000):
#   1. Applies the CRDs, and the shared operator's account and rights as
#      this checkout's chart renders them (cluster.operator.scope: cluster).
#      Not its Deployment: the operator runs on this machine, built from
#      this checkout, signed in as that account with a token from the
#      TokenRequest API. So the chart's rights are the ones under test, and
#      the memory measured is the operator process's own.
#   2. Makes all cells but the last ten, each a trial in a namespace of its
#      own, set up as the runbook says: the RoleBinding to the chart's
#      trial Secrets ClusterRole, the labels
#      pod-security.kubernetes.io/enforce=restricted and
#      aerolvm.io/trial-release=<the cell's release>, the cell (this
#      chart's render with cluster.operator.enabled false, applied whole)
#      and, last, the label aerolvm.io/trial-cell=true. The cells are of
#      two Helm releases, trial (even) and trial-b (odd): the operator
#      takes each one's pod templates from its own. Every tenth cell is
#      instead the previous release's AerolCluster and pod templates, from
#      that release's chart in git (AEROL_TRIAL_PREVIOUS, default v0.8.0).
#      Each server asks for a node label no node has, so its pod stays
#      Pending: no sandboxd runs, and every object the operator reads
#      exists.
#   3. Starts the operator and waits until every cell has its server pod:
#      the time a restart takes to get round every cell.
#   4. Makes the last ten cells with the operator running: each is picked
#      up with no restart (the time to its server pod).
#   5. Makes one cell a cell that is not a trial: it is refused
#      (NotATrial), no server is added for it, and the shared operator's
#      aerolvm_operator_cell_without_operator names it.
#   6. Watches the operator for AEROL_TRIAL_STEADY seconds (300) with
#      nothing changing: its memory, CPU, calls to the API server, passes
#      and their time, errors, and Secret reads past its cache.
#   6b. Breaks every watch: the API server is stopped, etcd gets one write
#      and is compacted past every watch's revision, and the API server
#      comes back, so the operator lists every kind again (a relist). It
#      records the operator's peak memory meanwhile, and the API server's
#      count of cluster-wide lists of AerolClusters and AerolNodes.
#   7. Trial to paid, as the runbook does it: one cell gets the annotation
#      aerolvm.io/operator=namespaced, its namespace the label
#      aerolvm.io/trial-cell=handed-off, then loses the shared operator's
#      RoleBinding, and gets its own operator's account and
#      rights as this chart renders them (enabled true, sharedNamespace
#      kept). The shared operator lets it go: it does not make the
#      server pod again. The cell's own operator, run on this machine as
#      that account, does. Then trial comes off and the cell grows to 3
#      servers: its own operator makes them, and the shared operator
#      still writes nothing to the cell: no object there names its field
#      manager (aerolvm-shared-operator) with a time after the hand-off.
#   8. The fence: the chart's admission policy, applied in step 1, refuses
#      the shared operator's account every write to each kind it may write
#      (pods, Services, ConfigMaps, volume claims, Events, AerolClusters,
#      AerolNodes) in kube-system and in the handed-off cell's namespace;
#      Secrets there RBAC refuses first (no RoleBinding). It refuses a pod
#      as any account but a trial server's (a 403 with the rule's own
#      message), a pod in a trial namespace that does not enforce Pod
#      Security restricted, and a Service with spec.externalIPs; it lets
#      the other writes through in a trial namespace. Server-side dry runs:
#      nothing is written. (No AerolCluster create: RBAC gives it none.)
#      A pod as the other release's node account is refused too, and so
#      is any pod in a trial namespace without aerolvm.io/trial-release.
#   8b. One trial namespace loses its label: the operator names its cell
#      NotATrialNamespace. The label comes back: the cell runs again.
#      Both only through the operator's watch on namespaces.
#   8c. Secret reads, as the shared operator's account: none in
#      kube-system, no list across namespaces, a list in a trial namespace
#      with its RoleBinding, none in the handed-off one after its
#      RoleBinding went. A new trial namespace without the RoleBinding:
#      the operator names its cell NoSecretAccess and makes nothing; the
#      RoleBinding added, the cell runs within its minute's retry.
#   8d. The release label: a trial namespace without it gets no server
#      (NoTrialRelease), nor does one whose label names a release whose
#      pod templates are not there, or are there only as another
#      release's copy under its name (NoPodTemplates). The label put
#      right, each cell runs.
# The operator's rate limit (--kube-api-qps, --kube-api-burst) is the
# chart's (clusterAPIQPS, clusterAPIBurst), and its Go soft memory limit
# 85% of the chart's clusterResources memory limit, as in its pod
# (AEROLVM_MEMORY_LIMIT).
# The webhooks are not under test: the API server cannot reach an operator
# on this machine. Nor is the leader lease: outside a pod the operator
# cannot tell its namespace, so it runs with --leader-elect=false.
#
# Every 10 s it records the operator's resident memory and metrics in
# <state-dir>/samples.csv. results.txt has the summary. It exits 0 when
# every step passed. AEROL_TRIAL_CONCURRENCY (4) is the operator's
# --cluster-concurrency. It refuses any cluster but a local kind one, and
# a state folder that is not empty.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
sd="${1:?usage: trial-cells.sh <state-dir> [cells]}"
cells="${2:-1000}"
cluster="${AEROL_KIND_CLUSTER:?set AEROL_KIND_CLUSTER to the name of the kind cluster}"
kc="${KUBECONFIG:?set KUBECONFIG to the kubeconfig file of the kind cluster}"
helm="${HELM:-helm}"
previous="${AEROL_TRIAL_PREVIOUS:-v0.8.0}"
# The git checkout the previous release is read from: this one, unless the
# script runs from an exported copy (git archive) of it.
repo="${AEROL_TRIAL_REPO:-$ROOT}"
steady="${AEROL_TRIAL_STEADY:-300}"
concurrency="${AEROL_TRIAL_CONCURRENCY:-4}"
late=10
opns=aerolvm-trials
oprel=trials
cellrel=trial
cellrel2=trial-b
server=aerolvm-server-0
metrics=127.0.0.1:18080

if ! [[ "$cells" =~ ^[0-9]+$ ]] || (( cells <= late )); then
  echo "trial-cells.sh: cells must be a number above $late" >&2
  exit 2
fi
if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  echo "trial-cells.sh: no kind cluster named $cluster; it runs only on a local kind cluster" >&2
  exit 2
fi
if ! command -v jq >/dev/null; then
  echo "trial-cells.sh: needs jq (step 8d copies a ConfigMap with it)" >&2
  exit 2
fi
mkdir -p "$sd"
if [[ -n "$(ls -A "$sd")" ]]; then
  echo "trial-cells.sh: $sd is not empty; give it a new state folder" >&2
  exit 2
fi
sd="$(cd "$sd" && pwd)"
k() { kubectl --kubeconfig "$kc" --context "kind-$cluster" "$@"; }
h() { "$helm" "$@"; }
now() { date +%s; }
report="$sd/results.txt"
fails=0
pass() { echo "PASS $1" | tee -a "$report"; }
fail() { echo "FAIL $1" | tee -a "$report"; fails=$((fails + 1)); }
note() { echo "NOTE $1" | tee -a "$report"; }
ns_of() { printf 'trial-%04d' "$1"; }
# rel_of i: the Helm release cell i is installed as. Every tenth cell is
# the previous chart's, as release trial; of the others, the odd ones are
# trial-b's.
rel_of() { if (( $1 % 10 != 0 && $1 % 2 == 1 )); then echo "$cellrel2"; else echo "$cellrel"; fi; }

# keep file want...: the documents of a Helm render whose kind, or
# kind/name, is one of want.
keep() {
  local file="$1"; shift
  awk -v want=" $* " 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
    { k = ""; n = ""
      if (match($0, /(^|\n)kind: [A-Za-z]+/)) { k = substr($0, RSTART, RLENGTH); sub(/^\n?kind: /, "", k) }
      if (match($0, /\nmetadata:\n(  [^\n]*\n)*  name: [^\n]+/)) { n = substr($0, RSTART, RLENGTH); sub(/.*  name: /, "", n); gsub(/"/, "", n) }
      if (index(want, " " k " ") || index(want, " " k "/" n " ")) print }' "$file"
}

# apply args...: a server-side apply, tried up to five times. A kind API
# server on a busy laptop times a write out now and then; an apply is safe
# to repeat.
apply() {
  local try
  for try in 1 2 3 4 5; do
    k apply --server-side --field-manager=trial-cells "$@" >/dev/null 2>"$sd/apply.err" && return 0
    echo "apply $* failed (try $try): $(head -n 1 "$sd/apply.err")" >&2
    sleep $((try * 5))
  done
  return 1
}

opid=""
hopid=""
cleanup() {
  local p
  for p in "$opid" "$hopid"; do
    if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

# 1. The CRDs, and the shared operator's account and rights.
apply -f "$ROOT/charts/aerolvm/crds/"
k create namespace "$opns" --dry-run=client -o yaml > "$sd/operator-namespace.yaml"
apply -f "$sd/operator-namespace.yaml"
h template "$oprel" "$ROOT/charts/aerolvm" --namespace "$opns" --set mode=cluster \
  --set cluster.operator.scope=cluster \
  --show-only templates/operator.yaml > "$sd/operator-release.yaml"
# The account goes in the release namespace, as Helm puts it; each Role
# names its own namespace.
keep "$sd/operator-release.yaml" ServiceAccount > "$sd/operator-account.yaml"
keep "$sd/operator-release.yaml" ClusterRole ClusterRoleBinding Role RoleBinding ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding > "$sd/operator-rbac.yaml"
# The rate limit the chart gives the operator.
qps="$(grep -oE -- '--kube-api-qps=[0-9.]+' "$sd/operator-release.yaml" | cut -d= -f2 || true)"
burst="$(grep -oE -- '--kube-api-burst=[0-9]+' "$sd/operator-release.yaml" | cut -d= -f2 || true)"
# Its memory limit, in bytes, from the chart's clusterResources.
memlimit="$("$helm" show values "$ROOT/charts/aerolvm" | awk '/^    clusterResources:/ { c = 1 } c && /limits:/ { if (match($0, /memory: [0-9]+Mi/)) { print substr($0, RSTART + 8, RLENGTH - 10) * 1048576; exit } }')"
if ! [[ "$memlimit" =~ ^[0-9]+$ ]]; then
  echo "trial-cells.sh: no memory limit in Mi in the chart's cluster.operator.clusterResources" >&2
  exit 1
fi
apply -n "$opns" -f "$sd/operator-account.yaml"
apply -f "$sd/operator-rbac.yaml"
if [[ "$(grep -c '^kind: ValidatingAdmissionPolicy' "$sd/operator-rbac.yaml")" != 2 ]]; then
  fail "the chart renders no fence (ValidatingAdmissionPolicy and binding) for the shared operator"
  exit 1
fi
pass "the shared operator's account, rights and fence, from the chart"

# 2. The cells. One render each for this release and the previous one,
# with a placeholder namespace.
trial=(--set mode=cluster --set 'cluster.zones={z-a,z-b,z-c}' --set cluster.orchestrator.controlOnly.enabled=true
  --set identity.enabled=true --set cluster.servers.count=1
  --set cluster.orchestrator.controlOnly.trial.maxSandboxes=50 --set cluster.orchestrator.controlOnly.trial.maxWorkers=2
  --set-string cluster.servers.nodeSelector.trial-cells-test=no-such-node)
h template "$cellrel" "$ROOT/charts/aerolvm" --namespace NSPLACEHOLDER "${trial[@]}" \
  --set cluster.operator.enabled=false --set cluster.operator.sharedNamespace="$opns" > "$sd/cell-current.yaml"
h template "$cellrel2" "$ROOT/charts/aerolvm" --namespace NSPLACEHOLDER "${trial[@]}" \
  --set cluster.operator.enabled=false --set cluster.operator.sharedNamespace="$opns" > "$sd/cell-current-b.yaml"
mkdir -p "$sd/previous"
git -C "$repo" archive "$previous" charts/aerolvm | tar -x -C "$sd/previous"
# That release has no shared operator: each cell has its own. Only the
# cell itself is kept: what the shared operator reads.
h template "$cellrel" "$sd/previous/charts/aerolvm" --namespace NSPLACEHOLDER "${trial[@]}" > "$sd/cell-previous-all.yaml"
keep "$sd/cell-previous-all.yaml" AerolCluster/aerolvm "ConfigMap/$cellrel-pod-templates" ConfigMap/aerolvm-create-policy > "$sd/cell-previous.yaml"
if [[ "$(grep -cE '^kind: (AerolCluster|ConfigMap)$' "$sd/cell-previous.yaml")" != 3 ]]; then
  echo "trial-cells.sh: the $previous render has no AerolCluster and pod templates" >&2
  exit 1
fi

# make_cells from to: cells from..to, ten to a kubectl call.
make_cells() {
  local i batch="$sd/batch.yaml" n=0 names=()
  : > "$batch"
  for ((i = $1; i <= $2; i++)); do
    local ns; ns="$(ns_of "$i")"
    names+=("$ns")
    printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    aerolvm.io/trial-release: %s\n---\n' "$ns" "$(rel_of "$i")" >> "$batch"
    secrets_binding "$ns" >> "$batch"
    local src="$sd/cell-current.yaml"
    [[ "$(rel_of "$i")" == "$cellrel2" ]] && src="$sd/cell-current-b.yaml"
    (( i % 10 == 0 )) && src="$sd/cell-previous.yaml"
    # Each object into the cell's namespace, as Helm would put it there.
    awk -v ns="$ns" 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
      /(^|\n)kind: / { gsub(/NSPLACEHOLDER/, ns)
        if ($0 !~ /\n  namespace: /) sub(/\nmetadata:\n/, "\nmetadata:\n  namespace: " ns "\n")
        print }' "$src" >> "$batch"
    n=$((n + 1))
    if (( n == 10 || i == $2 )); then
      apply -f "$batch"
      # Last, the trial label: the operator runs the cells once their
      # RoleBindings are in.
      k label namespace "${names[@]}" aerolvm.io/trial-cell=true --overwrite >/dev/null
      : > "$batch"; n=0; names=()
    fi
  done
}
# secrets_binding ns: the RoleBinding that gives the shared operator the
# chart's trial Secrets ClusterRole in ns, as the runbook's step 2 makes it.
secrets_binding() {
  printf 'apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: %s\n  namespace: %s\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %s}\nsubjects: [{kind: ServiceAccount, name: %s, namespace: %s}]\n---\n' \
    "$oprel-operator-trial-secrets" "$1" "$oprel-operator-trial-secrets" "$oprel-operator" "$opns"
}
early=$((cells - late))
t0=$(now)
make_cells 1 "$early"
note "made $early cells in $(( $(now) - t0 )) s (every tenth from $previous's chart)"

# 3. The operator, on this machine, as the chart's account.
(cd "$ROOT/operator" && go build -o "$sd/aerolvm-operator" ./cmd/aerolvm-operator)
mkdir -p "$sd/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=trial-cells-test \
  -keyout "$sd/certs/tls.key" -out "$sd/certs/tls.crt" 2>/dev/null
cp "$sd/certs/tls.crt" "$sd/certs/ca.crt"
token="$(k create token "$oprel-operator" -n "$opns" --duration 6h)"
apiserver="$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')"
apica="$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')"
(umask 077; cat > "$sd/operator.kubeconfig" <<EOF
apiVersion: v1
kind: Config
clusters: [{name: kind, cluster: {server: "$apiserver", certificate-authority-data: "$apica"}}]
users: [{name: operator, user: {token: "$token"}}]
contexts: [{name: operator, context: {cluster: kind, user: operator}}]
current-context: operator
EOF
)
unset token
KUBECONFIG="$sd/operator.kubeconfig" AEROLVM_MEMORY_LIMIT="$memlimit" "$sd/aerolvm-operator" --namespace "$opns" --watch-all-namespaces \
  --cluster-concurrency "$concurrency" --cluster-resync 30s \
  --service-account "$oprel-operator" --join-url "https://$oprel-operator.$opns.svc/v1/join-token" \
  --kube-api-qps "${qps:-0}" --kube-api-burst "${burst:-0}" \
  --pin-image-digests=false --leader-elect=false --metrics-bind-address "$metrics" --health-probe-bind-address 127.0.0.1:18081 \
  --webhook-port 19443 --webhook-cert-dir "$sd/certs" > "$sd/operator.log" 2>&1 &
opid=$!
started=$(now)

# metrics: the operator's metrics page, or a failure when it does not
# answer: a missing page is never read as zeros.
metrics() {
  curl -sf --max-time 5 "http://$metrics/metrics" 2>/dev/null || { echo "trial-cells.sh: the operator's metrics did not answer" >&2; return 1; }
}
# metric name [filter]: the sum of a metric's series, optionally only those
# whose labels hold filter. Fails when the operator does not answer, so
# x="$(metric ...)" stops the script (set -e) instead of taking 0.
metric() {
  local page; page="$(metrics)" || return 1
  printf '%s\n' "$page" |
    awk -v m="$1" -v f="${2:-}" '$1 ~ "^"m"({|$)" && (f == "" || index($1, f)) { s += $2 } END { printf "%.0f", s + 0 }'
}
# metric_ms name [filter]: the same, times 1,000: a seconds sum in
# milliseconds.
metric_ms() {
  local page; page="$(metrics)" || return 1
  printf '%s\n' "$page" |
    awk -v m="$1" -v f="${2:-}" '$1 ~ "^"m"({|$)" && (f == "" || index($1, f)) { s += $2 } END { printf "%.0f", s * 1000 }'
}
rss_mib() { ps -o rss= -p "$opid" 2>/dev/null | awk '{ printf "%.0f", $1 / 1024 }'; }
servers() { k get pods -A --field-selector "metadata.name=$server" --no-headers 2>/dev/null | grep -c '^trial-' || true; }
echo "seconds,server_pods,rss_mib,heap_inuse_mib,cluster_reconciles,node_reconciles,reconcile_errors,secret_reads_past_cache,cluster_queue,cpu_ms,api_calls,rate_limit_wait_ms" > "$sd/samples.csv"
# na and na_ms are metric and metric_ms, or NA while the operator does
# not answer (it is starting): for the samples file only, never a check.
na() { metric "$@" 2>/dev/null || echo NA; }
na_ms() { metric_ms "$@" 2>/dev/null || echo NA; }
sample() {
  local s heap; s="$(servers)"
  heap="$(na go_memstats_heap_inuse_bytes)"
  [[ "$heap" == NA ]] || heap=$(( heap / 1048576 ))
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$(( $(now) - started ))" "$s" "$(rss_mib)" "$heap" \
    "$(na controller_runtime_reconcile_total 'controller="aerolcluster"')" \
    "$(na controller_runtime_reconcile_total 'controller="aerolnode"')" \
    "$(na controller_runtime_reconcile_errors_total)" \
    "$(na aerolvm_operator_secret_reads_past_cache_total)" \
    "$(na workqueue_depth 'name="aerolcluster"')" \
    "$(na_ms process_cpu_seconds_total)" "$(na rest_client_requests_total)" \
    "$(na_ms rest_client_rate_limiter_duration_seconds_sum)" >> "$sd/samples.csv"
  echo "$s"
}
deadline=$(( $(now) + ${AEROL_TRIAL_WAIT:-3600} ))
until [[ "$(sample)" -ge "$early" ]]; do
  if ! kill -0 "$opid" 2>/dev/null; then fail "the operator exited (operator.log)"; exit 1; fi
  if (( $(now) > deadline )); then fail "not every cell had its server pod after ${AEROL_TRIAL_WAIT:-3600} s"; exit 1; fi
  sleep 10
done
cold=$(( $(now) - started ))
pass "all $early cells have their server pod, $cold s after the operator started"
cold_cpu="$(metric_ms process_cpu_seconds_total)"
cold_calls="$(metric rest_client_requests_total)"
cold_wait="$(metric_ms rest_client_rate_limiter_duration_seconds_sum)"
note "cold start: $(awk -v c="$cold_cpu" -v s="$cold" 'BEGIN { printf "%.2f", c / 1000 / (s > 0 ? s : 1) }') CPU cores on average, $cold_calls calls to the API server ($(awk -v n="$cold_calls" -v s="$cold" 'BEGIN { printf "%.0f", n / (s > 0 ? s : 1) }') a second); the rate limit (--kube-api-qps ${qps:-0}, burst ${burst:-0}) held calls back $(( cold_wait / 1000 )) s in all"

# 4. New cells with the operator running.
t1=$(now)
make_cells $((early + 1)) "$cells"
until [[ "$(servers)" -ge "$cells" ]]; do
  if (( $(now) - t1 > 300 )); then fail "the last $late cells had no server pod 300 s after they were made"; break; fi
  sleep 2
done
(( $(servers) >= cells )) && pass "$late new cells picked up with no restart: all server pods $(( $(now) - t1 )) s after they were made"

# 5. A cell that is not a trial.
nt="$(ns_of 3)"
k patch aerolcluster aerolvm -n "$nt" --type json \
  -p '[{"op":"remove","path":"/spec/orchestrator/controlOnly/trial"},{"op":"replace","path":"/spec/servers/count","value":3}]' >/dev/null
refused=""
for _ in $(seq 60); do
  refused="$(k get aerolcluster aerolvm -n "$nt" -o jsonpath='{.status.phase}/{.status.conditions[?(@.type=="Refused")].reason}' 2>/dev/null || true)"
  [[ "$refused" == "Refused/NotATrial" ]] && break
  sleep 2
done
nodes="$(k get aerolnodes -n "$nt" --no-headers 2>/dev/null | wc -l | tr -d ' ')"
without="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$nt\"")"
if [[ "$refused" == "Refused/NotATrial" && "$nodes" == 1 && "$without" == 1 ]]; then
  pass "a cell that is not a trial is refused (NotATrial), and the operator's metric names it; it still has $nodes AerolNode"
else
  fail "a cell that is not a trial: status $refused, $nodes AerolNodes, cell_without_operator $without"
fi

# 6. Steady.
# calls_by_method: the operator's calls to the API server so far, one line
# a method and code.
calls_by_method() { metrics | awk '$1 ~ /^rest_client_requests_total\{/ { k = $1; gsub(/.*method="|".*/, "", k); c = $1; gsub(/.*code="|".*/, "", c); s[k " " c] += $2 } END { for (x in s) print x, s[x] }' | sort; }
calls_by_method > "$sd/calls-steady-start.txt"
base_rec="$(metric controller_runtime_reconcile_total 'controller="aerolcluster"')"
base_err="$(metric controller_runtime_reconcile_errors_total)"
base_past="$(metric aerolvm_operator_secret_reads_past_cache_total)"
base_ms="$(metric_ms controller_runtime_reconcile_time_seconds_sum 'controller="aerolcluster"')"
base_cpu="$(metric_ms process_cpu_seconds_total)"
base_calls="$(metric rest_client_requests_total)"
peak=0
end=$(( $(now) + steady ))
while (( $(now) < end )); do
  sample >/dev/null
  r="$(rss_mib)"; (( r > peak )) && peak=$r
  sleep 10
done
# Each read on its own line: a metrics page that does not answer stops
# the script here (set -e), never counts as 0.
now_rec="$(metric controller_runtime_reconcile_total 'controller="aerolcluster"')"
now_err="$(metric controller_runtime_reconcile_errors_total)"
now_past="$(metric aerolvm_operator_secret_reads_past_cache_total)"
now_ms="$(metric_ms controller_runtime_reconcile_time_seconds_sum 'controller="aerolcluster"')"
now_cpu="$(metric_ms process_cpu_seconds_total)"
now_calls="$(metric rest_client_requests_total)"
heap="$(metric go_memstats_heap_inuse_bytes)"
rec=$(( now_rec - base_rec ))
errs=$(( now_err - base_err ))
past=$(( now_past - base_past ))
pass_ms=$(( (now_ms - base_ms) / (rec > 0 ? rec : 1) ))
maxrss="$(awk -F, 'NR > 1 && $3 > m { m = $3 } END { print m + 0 }' "$sd/samples.csv")"
note "operator memory: $(rss_mib) MiB resident now, $peak MiB at most while steady, $maxrss MiB at most in the whole run; Go heap in use $(( heap / 1048576 )) MiB"
note "steady $steady s: $rec cell passes ($(awk -v r="$rec" -v s="$steady" 'BEGIN { printf "%.1f", r / s }') a second), $errs reconcile errors, $past Secret reads past the cache"
note "a cell pass took $pass_ms ms on average: $concurrency workers make up to $(( concurrency * 1000 / (pass_ms > 0 ? pass_ms : 1) )) passes a second. No cell here serves (no sandboxd runs), so each comes round every 1 to 5 s, not every 30 s, and each pass waits on a server that does not answer"
cpu=$(( now_cpu - base_cpu ))
calls=$(( now_calls - base_calls ))
note "steady $steady s: $(awk -v c="$cpu" -v s="$steady" 'BEGIN { printf "%.2f", c / 1000 / s }') CPU cores on average, $(awk -v n="$calls" -v s="$steady" 'BEGIN { printf "%.1f", n / s }') calls a second to the API server"
note "busiest 10 s of the whole run: $(awk -F, 'NR > 1 && ($10 == "NA" || $11 == "NA") { t = ""; next } t != "" && $1 > t { c = ($10 - pc) / 1000 / ($1 - t); a = ($11 - pa) / ($1 - t); if (c > mc) mc = c; if (a > ma) ma = a } NR > 1 { t = $1; pc = $10; pa = $11 } END { printf "%.2f CPU cores, %.0f API calls a second", mc, ma }' "$sd/samples.csv")"
note "cells: $cells ($(( cells / 10 )) from $previous's chart); --cluster-concurrency $concurrency; --kube-api-qps ${qps:-0}, --kube-api-burst ${burst:-0}"
calls_by_method > "$sd/calls-steady-end.txt"
note "steady calls by method and code: $(awk 'NR == FNR { a[$1 " " $2] = $3; next } { d = $3 - a[$1 " " $2]; if (d > 0) { printf "%s%s %s %.0f", sep, $1, $2, d; sep = ", " } }' "$sd/calls-steady-start.txt" "$sd/calls-steady-end.txt")"
if (( past > cells / 10 )); then
  fail "steady passes read $past Secrets past the cache: more than one in ten cells"
else
  pass "steady passes read $past Secrets past the cache"
fi
# 6b. A watch break: etcd compacted and the API server restarted, so every
# informer's next watch is refused as too old and the operator lists each
# kind again, every cell's objects at once (a relist). Its memory is
# sampled every 2 s meanwhile, against the chart's limit.
node="$cluster-control-plane"
# A minute for each call to the node's container runtime: on a busy
# laptop, stopping the API server takes longer than crictl's 2 s default.
crictl() { docker exec "$node" crictl --timeout 60s "$@"; }
etcd_id="$(crictl ps --name etcd -q | head -n 1)"
api_id="$(crictl ps --name kube-apiserver -q | head -n 1)"
etcdctl() { crictl exec "$etcd_id" etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key "$@"; }
before_gets="$(metric rest_client_requests_total 'method="GET"')"
rss0="$(rss_mib)"
crictl stop "$api_id" >/dev/null
# One write past every informer's last revision, then a compaction at it:
# no watch can go on from where it was, so each kind is listed again.
etcdctl put /aerolvm-trial-cells/relist "$(now)" >/dev/null
rev="$(etcdctl endpoint status -w json | grep -oE '"revision":[0-9]+' | head -n 1 | cut -d: -f2)"
etcdctl compact "$rev" >/dev/null
note "watch break: API server stopped, etcd compacted at revision $rev"
relist_peak=0
t2=$(now)
while (( $(now) - t2 < 240 )); do
  r="$(rss_mib)"; (( r > relist_peak )) && relist_peak=$r
  sleep 2
done
if ! kill -0 "$opid" 2>/dev/null; then fail "the operator exited after the watch break (operator.log)"; exit 1; fi
after_gets="$(metric rest_client_requests_total 'method="GET"')"
relist_heap="$(metric go_memstats_heap_inuse_bytes)"
# The API server's own counts, from its restart: only the shared operator
# reads AerolClusters across every namespace, with a list or with a
# watch that sends the objects first (client-go's watch list).
k get --raw /metrics | grep -E '^apiserver_request_total\{.*resource="(aerolclusters|aerolnodes)".*scope="cluster"' |
  grep -E 'verb="(LIST|WATCH)"' > "$sd/relist-requests.txt" || true
lists="$(awk '{ s += $2 } END { printf "%.0f", s + 0 }' "$sd/relist-requests.txt")"
note "watch break: resident memory $rss0 MiB before, $relist_peak MiB at most in the 240 s after (limit $(( memlimit / 1048576 )) MiB, Go soft limit $(( memlimit / 100 * 85 / 1048576 )) MiB); Go heap in use $(( relist_heap / 1048576 )) MiB after; $(( after_gets - before_gets )) GET calls (lists and reads) meanwhile; $lists cluster-wide lists and watches of AerolClusters and AerolNodes since the API server came back (relist-requests.txt)"
if (( relist_peak * 1048576 >= memlimit )); then
  fail "watch break: the operator reached $relist_peak MiB, at or over its limit of $(( memlimit / 1048576 )) MiB"
else
  pass "watch break: the operator relisted under its memory limit ($relist_peak of $(( memlimit / 1048576 )) MiB)"
fi
until [[ "$(servers)" -ge "$cells" ]]; do
  if (( $(now) - t2 > 600 )); then fail "after the watch break, server pods went missing"; break; fi
  sleep 5
done

# 7. Trial to paid: the hand-off, in the runbook's order, with the label
# contract: the annotation, then the namespace's aerolvm.io/trial-cell to
# handed-off, after which the fence refuses the shared operator's writes
# there.
ho="$(ns_of 5)"
horel="$(rel_of 5)"
handoff_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
k annotate aerolcluster aerolvm -n "$ho" aerolvm.io/operator=namespaced >/dev/null
k label namespace "$ho" aerolvm.io/trial-cell=handed-off --overwrite >/dev/null
k delete rolebinding "$oprel-operator-trial-secrets" -n "$ho" >/dev/null
# The cell's own operator's account and rights, as the chart renders them
# for this cell with its own operator (enabled true, sharedNamespace kept).
h template "$horel" "$ROOT/charts/aerolvm" --namespace "$ho" "${trial[@]}" \
  --set cluster.operator.sharedNamespace="$opns" > "$sd/handoff-release.yaml"
keep "$sd/handoff-release.yaml" ServiceAccount > "$sd/handoff-account.yaml"
keep "$sd/handoff-release.yaml" ClusterRole ClusterRoleBinding Role RoleBinding > "$sd/handoff-rbac.yaml"
apply -n "$ho" -f "$sd/handoff-account.yaml"
apply -f "$sd/handoff-rbac.yaml"
# The shared operator lets the cell go: a server pod deleted now is not
# made again.
sleep 5
k delete pod "$server" -n "$ho" --wait=false >/dev/null
sleep 45
if k get pod "$server" -n "$ho" >/dev/null 2>&1; then
  fail "hand-off: the shared operator made the server pod of a cell handed off again"
else
  pass "hand-off: the shared operator does not make a handed-off cell's server pod again (45 s)"
fi
# The cell's own operator, on this machine, as that account, with the args
# the chart gives it.
hotoken="$(k create token "$horel-operator" -n "$ho" --duration 1h)"
(umask 077; sed -e "s#^users: .*#users: [{name: operator, user: {token: \"$hotoken\"}}]#" "$sd/operator.kubeconfig" > "$sd/handoff.kubeconfig")
unset hotoken
hoargs=()
while IFS= read -r a; do hoargs+=("$a"); done < <(awk '/^kind: Deployment/ { d = 1 } d && /^            - --/ { sub(/^            - /, ""); gsub(/"/, ""); print } d && /^---/ { d = 0 }' "$sd/handoff-release.yaml" |
  grep -E '^--(namespace|worker-namespace|pod-templates|service-account|join-url)=')
KUBECONFIG="$sd/handoff.kubeconfig" "$sd/aerolvm-operator" "${hoargs[@]}" --pin-image-digests=false --leader-elect=false \
  --metrics-bind-address 127.0.0.1:18090 --health-probe-bind-address 127.0.0.1:18091 \
  --webhook-port 19444 --webhook-cert-dir "$sd/certs" > "$sd/handoff-operator.log" 2>&1 &
hopid=$!
back=""
for _ in $(seq 60); do
  k get pod "$server" -n "$ho" >/dev/null 2>&1 && { back=yes; break; }
  kill -0 "$hopid" 2>/dev/null || break
  sleep 2
done
if [[ "$back" == yes ]]; then
  pass "hand-off: the cell's own operator (args ${hoargs[*]}) makes its server pod again"
else
  fail "hand-off: the cell's own operator did not make the server pod in 120 s (handoff-operator.log)"
fi
# Trial comes off and the cell asks for 3 servers, in one update (the
# runbook's step 3). Its own operator takes the new spec: it writes 3 as
# the servers wanted, and no refusal. It makes the two new servers only
# once the cell has started (CondBootstrapped), which needs a sandboxd that
# answers, and this run has none; the operator's unit tests cover that
# growth. The shared operator still writes nothing to the cell.
k patch aerolcluster aerolvm -n "$ho" --type json \
  -p '[{"op":"remove","path":"/spec/orchestrator/controlOnly/trial"},{"op":"replace","path":"/spec/servers/count","value":3}]' >/dev/null
ho_desired=""
for _ in $(seq 45); do
  ho_desired="$(k get aerolcluster aerolvm -n "$ho" -o jsonpath='{.status.servers.desired}' 2>/dev/null || true)"
  [[ "$ho_desired" == 3 ]] && break
  sleep 2
done
sleep 30
ho_refused="$(k get aerolcluster aerolvm -n "$ho" -o jsonpath='{.status.conditions[?(@.type=="Refused")].status}/{.status.conditions[?(@.type=="Refused")].reason}' 2>/dev/null || true)"
ho_without="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$ho\"")"
if [[ "$ho_desired" == 3 && "$ho_refused" != True/* && "$ho_without" == 0 ]] && kill -0 "$hopid" 2>/dev/null; then
  pass "hand-off: trial off and 3 servers: the cell's own operator takes it (3 servers wanted, no refusal); the shared operator writes no refusal and its metric does not name the cell"
else
  fail "hand-off: trial off and 3 servers: servers wanted '$ho_desired', Refused '$ho_refused', cell_without_operator $ho_without, own operator running: $(kill -0 "$hopid" 2>/dev/null && echo yes || echo no)"
fi
kill "$hopid" 2>/dev/null || true
wait "$hopid" 2>/dev/null || true
# "Writes nothing", read from the objects themselves: the API server
# records each field manager's last write in managedFields, and the shared
# operator writes as aerolvm-shared-operator (its user agent). No object
# in the handed-off cell's namespace may name it with a time after the
# hand-off.
late_writes="$(k get aerolclusters,aerolnodes,pods,secrets,services,configmaps,persistentvolumeclaims -n "$ho" \
  -o jsonpath='{range .items[*]}{.kind}/{.metadata.name}{range .metadata.managedFields[*]}{" "}{.manager}@{.time}{end}{"\n"}{end}' |
  awk -v at="$handoff_at" '{ for (i = 2; i <= NF; i++) { split($i, mt, "@"); if (mt[1] == "aerolvm-shared-operator" && mt[2] >= at) print $1 " " mt[2] } }')"
shared_before="$(k get aerolclusters,pods -n "$ho" -o jsonpath='{range .items[*]}{range .metadata.managedFields[*]}{.manager}{"\n"}{end}{end}' | grep -c '^aerolvm-shared-operator$' || true)"
if [[ -z "$late_writes" && "$shared_before" -gt 0 ]]; then
  pass "hand-off: no object in $ho names the shared operator's field manager after the hand-off ($shared_before older entries show it wrote there before)"
else
  fail "hand-off: the shared operator wrote to $ho after the hand-off ($late_writes), or never shows in managedFields ($shared_before)"
fi

# 8. The fence, as the shared operator's own account (its token), with
# server-side dry runs: the API server checks each write, admission
# included, and stores nothing.
op() { kubectl --kubeconfig "$sd/operator.kubeconfig" "$@"; }
tn="$(ns_of 7)"
# objs ns: one object of each kind the operator may write, in ns.
objs() {
  cat <<OBJ
apiVersion: v1
kind: ConfigMap
metadata: {name: fence-test, namespace: $1}
data: {a: b}
---
apiVersion: v1
kind: Secret
metadata: {name: fence-test, namespace: $1}
stringData: {a: b}
---
apiVersion: v1
kind: Service
metadata: {name: fence-test, namespace: $1}
spec: {ports: [{port: 80}], selector: {a: b}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: fence-test, namespace: $1}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
apiVersion: v1
kind: Pod
metadata: {name: fence-test, namespace: $1}
spec:
  serviceAccountName: default
  securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
  containers: [{name: a, image: "public.ecr.aws/docker/library/busybox:1.37", securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}}]
---
apiVersion: v1
kind: Event
metadata: {name: fence-test, namespace: $1}
involvedObject: {kind: ConfigMap, name: fence-test, namespace: $1}
reason: FenceTest
message: fence test
type: Normal
---
apiVersion: aerolvm.io/v1alpha1
kind: AerolNode
metadata: {name: fence-test, namespace: $1}
spec: {cluster: aerolvm, role: server, zone: z-a}
---
OBJ
  # The cell's own AerolCluster, as its release renders it.
  keep "$sd/cell-current.yaml" AerolCluster | awk -v ns="$1" 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
    /(^|\n)kind: / { gsub(/NSPLACEHOLDER/, ns)
      if ($0 !~ /\n  namespace: /) sub(/\nmetadata:\n/, "\nmetadata:\n  namespace: " ns "\n")
      print }'
}
# refused ns: every create in ns refused, one by one: by the fence, or for
# a Secret by RBAC (no RoleBinding there gives the operator Secrets). Not
# an AerolCluster: the operator has no right to make one (RBAC refuses it
# first), so its update and delete are checked below.
fence_kinds=(ConfigMap Secret Service PersistentVolumeClaim Pod Event AerolNode)
refused() {
  local kind out ok=0 total=0
  for kind in "${fence_kinds[@]}"; do
    total=$((total + 1))
    objs "$1" | keep /dev/stdin "$kind" > "$sd/fence-one.yaml"
    if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then
      echo "  $kind in $1: created (dry run): $out" >> "$sd/fence.txt"
    elif grep -q 'trial-cells-only' <<<"$out"; then
      ok=$((ok + 1))
    elif [[ "$kind" == Secret ]] && grep -q 'cannot create resource "secrets"' <<<"$out"; then
      ok=$((ok + 1))
    else
      echo "  $kind in $1: refused, but not by the fence or RBAC: $out" >> "$sd/fence.txt"
    fi
  done
  echo "$ok/$total"
}
: > "$sd/fence.txt"
ks="$(refused kube-system)"
hs="$(refused "$ho")"
nk=${#fence_kinds[@]}
[[ "$ks" == "$nk/$nk" ]] && pass "fence: the shared operator may create none of the $nk kinds in kube-system (Secrets: RBAC)" || fail "fence: kube-system: $ks refused (fence.txt)"
[[ "$hs" == "$nk/$nk" ]] && pass "fence: nor in the handed-off cell's namespace $ho" || fail "fence: $ho: $hs refused (fence.txt)"
# Updates and deletes of what is there: kube-system's own objects, and the
# handed-off cell's.
# Each verb the operator's rights allow on that kind (update for every one;
# patch and delete where the ClusterRole has them), so the refusal is the
# fence's, not RBAC's.
ud_ok=0; ud_total=0
dns_pod="$(k get pods -n kube-system -l k8s-app=kube-dns -o jsonpath='{.items[0].metadata.name}')"
for t in "kube-system configmap/coredns update" "kube-system service/kube-dns update delete" "kube-system pod/$dns_pod update patch delete" \
  "$ho aerolcluster/aerolvm update patch" "$ho configmap/$horel-pod-templates update"; do
  read -r ns obj verbs <<<"$t"
  for verb in $verbs; do
    ud_total=$((ud_total + 1))
    case "$verb" in
      update) out="$(op get -n "$ns" "$obj" -o yaml | op replace --dry-run=server -f - 2>&1)" && rc=0 || rc=$? ;;
      patch) out="$(op label --dry-run=server -n "$ns" "$obj" aerolvm.io/fence-test=1 2>&1)" && rc=0 || rc=$? ;;
      delete) out="$(op delete --dry-run=server -n "$ns" "$obj" 2>&1)" && rc=0 || rc=$? ;;
    esac
    if (( rc != 0 )) && grep -q 'trial-cells-only' <<<"$out"; then
      ud_ok=$((ud_ok + 1))
    else
      echo "  $verb $obj in $ns: $out" >> "$sd/fence.txt"
    fi
  done
done
(( ud_ok == ud_total )) && pass "fence: every update and delete of kube-system's and the handed-off cell's objects refused ($ud_ok)" || fail "fence: $ud_ok of $ud_total updates and deletes refused (fence.txt)"
# In a trial namespace the same writes go through, and a pod as another
# account does not.
allowed=0
for kind in "${fence_kinds[@]}"; do
  objs "$tn" | keep /dev/stdin "$kind" > "$sd/fence-one.yaml"
  if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then allowed=$((allowed + 1)); else echo "  $kind in $tn: $out" >> "$sd/fence.txt"; fi
done
# The account must be there, or the API server refuses the pod before the
# fence looks at it. The refusal is a 403 with the rule's own message (the
# rule reads request.subResource through has()).
k create serviceaccount intruder -n "$tn" >/dev/null
objs "$tn" | keep /dev/stdin Pod | sed -e 's/serviceAccountName: default/serviceAccountName: intruder/' > "$sd/fence-one.yaml"
if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then sa="created"
elif grep -q 'Error from server (Forbidden)' <<<"$out" && grep -q "a pod the shared operator makes runs as a trial cell server's account" <<<"$out"; then sa="refused"
else sa="refused otherwise: $out"; fi
echo "  a pod as intruder in $tn: $out" >> "$sd/fence.txt"
if [[ "$allowed" == "$nk" && "$sa" == refused ]]; then
  pass "fence: in trial namespace $tn the shared operator may write each of the $nk kinds, but not a pod as another account (403, the rule's message)"
else
  fail "fence: in $tn $allowed of $nk writes went through; a pod as another account: $sa (fence.txt)"
fi
# The node account is the release's the namespace names: tn is trial-b's,
# so a pod as trial-b-node goes through and one as trial-node does not.
tnrel="$(rel_of 7)"
otherrel="$cellrel"; [[ "$tnrel" == "$cellrel" ]] && otherrel="$cellrel2"
for a in "$tnrel-node" "$otherrel-node"; do
  k create serviceaccount "$a" -n "$tn" --dry-run=client -o yaml | apply -f -
done
podas() { # podas ns account: "created", "refused" (the account rule), or why not
  local out
  objs "$1" | keep /dev/stdin Pod | sed -e "s/serviceAccountName: default/serviceAccountName: $2/" > "$sd/fence-one.yaml"
  if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then echo created
  elif grep -q "a pod the shared operator makes runs as a trial cell server's account" <<<"$out"; then echo refused
  else echo "refused otherwise: $out"; fi
  echo "  a pod as $2 in $1: $out" >> "$sd/fence.txt"
}
own="$(podas "$tn" "$tnrel-node")"
other="$(podas "$tn" "$otherrel-node")"
if [[ "$own" == created && "$other" == refused ]]; then
  pass "fence: in $tn (release $tnrel) a pod as $tnrel-node goes through, one as $otherrel-node is refused"
else
  fail "fence: in $tn (release $tnrel) a pod as $tnrel-node: $own; as $otherrel-node: $other (fence.txt)"
fi
# A trial namespace that does not enforce Pod Security restricted: no pod.
# A Service with external IPs: refused anywhere.
np="trial-cells-no-pss"
printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    aerolvm.io/trial-release: %s\n    aerolvm.io/trial-cell: "true"\n---\n' "$np" "$cellrel" > "$sd/no-pss.yaml"
apply -f "$sd/no-pss.yaml"
# The API server refuses a pod in a namespace with no default account yet
# (the ServiceAccount admission plugin) before the fence looks at it: wait
# for the account the namespace's controller makes.
for _ in $(seq 60); do k get serviceaccount default -n "$np" >/dev/null 2>&1 && break; sleep 1; done
objs "$np" | keep /dev/stdin Pod > "$sd/fence-one.yaml"
if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then pss="created"
elif grep -q 'enforce Pod Security restricted' <<<"$out"; then pss="refused"; else pss="refused otherwise: $out"; fi
objs "$tn" | keep /dev/stdin Service | sed -e 's/^spec: {ports:/spec: {externalIPs: [203.0.113.7], ports:/' > "$sd/fence-one.yaml"
if out="$(op create --dry-run=server -f "$sd/fence-one.yaml" 2>&1)"; then ext="created"
elif grep -q 'no Service with spec.externalIPs' <<<"$out"; then ext="refused"; else ext="refused otherwise: $out"; fi
if [[ "$pss" == refused && "$ext" == refused ]]; then
  pass "fence: no pod in a trial namespace without Pod Security restricted, and no Service with external IPs"
else
  fail "fence: a pod where restricted is not enforced: $pss; a Service with external IPs: $ext"
fi

# 8b. A trial namespace loses its label, then gets it back. The operator
# passes a cell it refuses again only on an event, not on a timer, so this
# checks its watch on namespaces both ways: the cell stops at once, and
# runs again once the label is back.
ln="$(ns_of 9)"
k label namespace "$ln" aerolvm.io/trial-cell- >/dev/null
t3=$(now); off=0
while (( $(now) - t3 < 60 )); do
  off="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$ln\",reason=\"NotATrialNamespace\"")"
  [[ "$off" == 1 ]] && break
  sleep 1
done
off_s=$(( $(now) - t3 ))
k label namespace "$ln" aerolvm.io/trial-cell=true >/dev/null
t3=$(now); back=1
while (( $(now) - t3 < 60 )); do
  back="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$ln\"")"
  [[ "$back" == 0 ]] && break
  sleep 1
done
back_s=$(( $(now) - t3 ))
if [[ "$off" == 1 && "$back" == 0 ]]; then
  pass "namespace label: off, the cell is named NotATrialNamespace in ${off_s} s; back on, it runs again in ${back_s} s"
else
  fail "namespace label: off, the metric read $off after ${off_s} s; back on, $back after ${back_s} s"
fi

# 8c. Secret reads, as the shared operator's account (#2670 review, r3):
# its ClusterRoles hold no Secret right; each trial namespace's RoleBinding
# gives it that namespace's.
: > "$sd/secrets.txt"
reads() { # reads want args...: "yes" if the read goes through, else "no"
  local want="$1" out got; shift
  if out="$(op "$@" 2>&1)"; then got=yes; else got=no; fi
  echo "  $* -> $got: $(head -c 300 <<<"$out")" >> "$sd/secrets.txt"
  [[ "$got" == "$want" ]]
}
sr_ok=0
reads no get secrets -n kube-system && sr_ok=$((sr_ok + 1))
reads no get secret aws-creds -n kube-system && sr_ok=$((sr_ok + 1))
reads no get secrets -A && sr_ok=$((sr_ok + 1))
reads yes get secrets -n "$tn" && sr_ok=$((sr_ok + 1))
reads no get secrets -n "$ho" && sr_ok=$((sr_ok + 1))
[[ "$(op auth can-i list secrets -n kube-system 2>/dev/null)" == no ]] && sr_ok=$((sr_ok + 1))
if (( sr_ok == 6 )); then
  pass "Secret reads: none in kube-system, no list across namespaces, a list in trial namespace $tn, none in $ho after its RoleBinding went"
else
  fail "Secret reads: $sr_ok of 6 as they should be (secrets.txt)"
fi
# A new trial namespace without the RoleBinding: the cell is refused
# NoSecretAccess, with no server pod; the RoleBinding added, it runs.
nb="trial-cells-no-binding"
{
  printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    aerolvm.io/trial-release: %s\n    aerolvm.io/trial-cell: "true"\n---\n' "$nb" "$cellrel"
  awk -v ns="$nb" 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
    /(^|\n)kind: / { gsub(/NSPLACEHOLDER/, ns)
      if ($0 !~ /\n  namespace: /) sub(/\nmetadata:\n/, "\nmetadata:\n  namespace: " ns "\n")
      print }' "$sd/cell-current.yaml"
} > "$sd/no-binding.yaml"
apply -f "$sd/no-binding.yaml"
t4=$(now); nsa=0
while (( $(now) - t4 < 90 )); do
  nsa="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$nb\",reason=\"NoSecretAccess\"")"
  [[ "$nsa" == 1 ]] && break
  sleep 1
done
nsa_s=$(( $(now) - t4 ))
nb_nodes="$(k get aerolnodes -n "$nb" --no-headers 2>/dev/null | wc -l | tr -d ' ')"
secrets_binding "$nb" > "$sd/no-binding-rb.yaml"
apply -f "$sd/no-binding-rb.yaml"
t4=$(now); nb_back=1
while (( $(now) - t4 < 150 )); do
  nb_back="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$nb\"")"
  [[ "$nb_back" == 0 ]] && k get aerolnode "$(k get aerolnodes -n "$nb" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo none)" -n "$nb" >/dev/null 2>&1 && break
  sleep 2
done
nb_back_s=$(( $(now) - t4 ))
if [[ "$nsa" == 1 && "$nb_nodes" == 0 && "$nb_back" == 0 ]]; then
  pass "no RoleBinding: the cell is named NoSecretAccess in ${nsa_s} s with nothing made; the RoleBinding added, it runs in ${nb_back_s} s"
else
  fail "no RoleBinding: NoSecretAccess read $nsa after ${nsa_s} s, $nb_nodes AerolNodes made; with it, the metric read $nb_back after ${nb_back_s} s"
fi

# 8d. The release label (controller/trial_release.go). Each namespace is
# set up as the runbook says but for that label: none, then one naming a
# release whose pod templates are not there, then a copy of another
# release's under that name. No AerolNode is made meanwhile; the label put
# right, the cell runs.
rn="trial-cells-no-release"
{
  printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    aerolvm.io/trial-cell: "true"\n---\n' "$rn"
  secrets_binding "$rn"
  awk -v ns="$rn" 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
    /(^|\n)kind: / { gsub(/NSPLACEHOLDER/, ns)
      if ($0 !~ /\n  namespace: /) sub(/\nmetadata:\n/, "\nmetadata:\n  namespace: " ns "\n")
      print }' "$sd/cell-current.yaml"
} > "$sd/no-release.yaml"
apply -f "$sd/no-release.yaml"
for _ in $(seq 60); do k get serviceaccount default -n "$rn" >/dev/null 2>&1 && break; sleep 1; done
# refusal ns reason: waits up to 60 s for the metric to name the cell in
# ns with reason; echoes the seconds, or "none".
refusal() {
  local t5; t5=$(now)
  while (( $(now) - t5 < 60 )); do
    [[ "$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$1\",reason=\"$2\"")" == 1 ]] && { echo $(( $(now) - t5 )); return; }
    sleep 1
  done
  echo none
}
# runs ns: waits up to 60 s for the cell in ns to have an AerolNode and
# the metric to name it no more; echoes the seconds, or "none".
runs() {
  local t5; t5=$(now)
  while (( $(now) - t5 < 60 )); do
    if [[ "$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$1\"")" == 0 ]] &&
      [[ "$(k get aerolnodes -n "$1" --no-headers 2>/dev/null | wc -l | tr -d ' ')" -gt 0 ]]; then
      echo $(( $(now) - t5 )); return
    fi
    sleep 2
  done
  echo none
}
nolabel="$(refusal "$rn" NoTrialRelease)"
nolabel_pod="$(podas "$rn" default)"
k label namespace "$rn" aerolvm.io/trial-release="$cellrel2" >/dev/null
missing="$(refusal "$rn" NoPodTemplates)"
# A copy of release trial's ConfigMap under trial-b's name: still not
# trial-b's (its app.kubernetes.io/instance says trial).
k get configmap "$cellrel-pod-templates" -n "$rn" -o json |
  jq --arg n "$cellrel2-pod-templates" 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields, .metadata.ownerReferences) | .metadata.name = $n' > "$sd/forged-templates.json"
apply -f "$sd/forged-templates.json"
sleep 15
forged="$(metric aerolvm_operator_cell_without_operator "aerolcluster_namespace=\"$rn\",reason=\"NoPodTemplates\"")"
rn_nodes="$(k get aerolnodes -n "$rn" --no-headers 2>/dev/null | wc -l | tr -d ' ')"
k label namespace "$rn" aerolvm.io/trial-release="$cellrel" --overwrite >/dev/null
fixed="$(runs "$rn")"
if [[ "$nolabel" != none && "$nolabel_pod" == refused && "$missing" != none && "$forged" == 1 && "$rn_nodes" == 0 && "$fixed" != none ]]; then
  pass "release label: none, the cell is named NoTrialRelease in $nolabel s and the fence refuses a pod there; a release with no templates, NoPodTemplates in $missing s; another release's copy under its name, still NoPodTemplates, with no AerolNode made; the label put right, it runs in $fixed s"
else
  fail "release label: NoTrialRelease after '$nolabel' s, a pod there: $nolabel_pod; NoPodTemplates after '$missing' s; with a forged copy: $forged; AerolNodes before the fix: $rn_nodes; runs after the fix: '$fixed' s"
fi

(( fails == 0 ))
