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
#      own labeled aerolvm.io/trial-cell=true: this chart's render with
#      cluster.operator.enabled false, applied whole. Every tenth cell is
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
#   7. Trial to paid, as the runbook does it: one cell gets the annotation
#      aerolvm.io/operator=namespaced, and its own operator's account and
#      rights as this chart renders them (enabled true, sharedNamespace
#      kept). The shared operator lets it go: it does not make the
#      server pod again. The cell's own operator, run on this machine as
#      that account, does. Then trial comes off and the cell grows to 3
#      servers: its own operator makes them, and the shared operator
#      still writes nothing to the cell.
# The operator's rate limit (--kube-api-qps, --kube-api-burst) is the
# chart's (clusterAPIQPS, clusterAPIBurst).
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
  --set cluster.operator.scope=cluster --set cluster.operator.cellRelease="$cellrel" \
  --show-only templates/operator.yaml > "$sd/operator-release.yaml"
# The account goes in the release namespace, as Helm puts it; each Role
# names its own namespace.
keep "$sd/operator-release.yaml" ServiceAccount > "$sd/operator-account.yaml"
keep "$sd/operator-release.yaml" ClusterRole ClusterRoleBinding Role RoleBinding > "$sd/operator-rbac.yaml"
# The rate limit the chart gives the operator.
qps="$(grep -oE -- '--kube-api-qps=[0-9.]+' "$sd/operator-release.yaml" | cut -d= -f2 || true)"
burst="$(grep -oE -- '--kube-api-burst=[0-9]+' "$sd/operator-release.yaml" | cut -d= -f2 || true)"
apply -n "$opns" -f "$sd/operator-account.yaml"
apply -f "$sd/operator-rbac.yaml"
pass "the shared operator's account and rights, from the chart"

# 2. The cells. One render each for this release and the previous one,
# with a placeholder namespace.
trial=(--set mode=cluster --set 'cluster.zones={z-a,z-b,z-c}' --set cluster.orchestrator.controlOnly.enabled=true
  --set identity.enabled=true --set cluster.servers.count=1
  --set cluster.orchestrator.controlOnly.trial.maxSandboxes=50 --set cluster.orchestrator.controlOnly.trial.maxWorkers=2
  --set-string cluster.servers.nodeSelector.trial-cells-test=no-such-node)
h template "$cellrel" "$ROOT/charts/aerolvm" --namespace NSPLACEHOLDER "${trial[@]}" \
  --set cluster.operator.enabled=false --set cluster.operator.sharedNamespace="$opns" > "$sd/cell-current.yaml"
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
  local i batch="$sd/batch.yaml" n=0
  : > "$batch"
  for ((i = $1; i <= $2; i++)); do
    local ns; ns="$(ns_of "$i")"
    printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n  labels:\n    aerolvm.io/trial-cell: "true"\n---\n' "$ns" >> "$batch"
    local src="$sd/cell-current.yaml"
    (( i % 10 == 0 )) && src="$sd/cell-previous.yaml"
    # Each object into the cell's namespace, as Helm would put it there.
    awk -v ns="$ns" 'BEGIN { RS = "\n---\n"; ORS = "\n---\n" }
      /(^|\n)kind: / { gsub(/NSPLACEHOLDER/, ns)
        if ($0 !~ /\n  namespace: /) sub(/\nmetadata:\n/, "\nmetadata:\n  namespace: " ns "\n")
        print }' "$src" >> "$batch"
    n=$((n + 1))
    if (( n == 10 || i == $2 )); then
      apply -f "$batch"
      : > "$batch"; n=0
    fi
  done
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
KUBECONFIG="$sd/operator.kubeconfig" "$sd/aerolvm-operator" --namespace "$opns" --watch-all-namespaces \
  --cluster-concurrency "$concurrency" --cluster-resync 30s --pod-templates "$cellrel-pod-templates" \
  --service-account "$oprel-operator" --join-url "https://$oprel-operator.$opns.svc/v1/join-token" \
  --kube-api-qps "${qps:-0}" --kube-api-burst "${burst:-0}" \
  --pin-image-digests=false --leader-elect=false --metrics-bind-address "$metrics" --health-probe-bind-address 127.0.0.1:18081 \
  --webhook-port 19443 --webhook-cert-dir "$sd/certs" > "$sd/operator.log" 2>&1 &
opid=$!
started=$(now)

metric() { # sum of a metric's series, optionally only those whose labels match $2
  curl -s --max-time 5 "http://$metrics/metrics" 2>/dev/null |
    awk -v m="$1" -v f="${2:-}" '$1 ~ "^"m"({|$)" && (f == "" || index($1, f)) { s += $2 } END { printf "%.0f", s + 0 }'
}
metric_ms() { # the same, times 1,000: a seconds sum in milliseconds
  curl -s --max-time 5 "http://$metrics/metrics" 2>/dev/null |
    awk -v m="$1" -v f="${2:-}" '$1 ~ "^"m"({|$)" && (f == "" || index($1, f)) { s += $2 } END { printf "%.0f", s * 1000 }'
}
rss_mib() { ps -o rss= -p "$opid" 2>/dev/null | awk '{ printf "%.0f", $1 / 1024 }'; }
servers() { k get pods -A --field-selector "metadata.name=$server" --no-headers 2>/dev/null | grep -c '^trial-' || true; }
echo "seconds,server_pods,rss_mib,heap_inuse_mib,cluster_reconciles,node_reconciles,reconcile_errors,secret_reads_past_cache,cluster_queue,cpu_ms,api_calls,rate_limit_wait_ms" > "$sd/samples.csv"
sample() {
  local s; s="$(servers)"
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$(( $(now) - started ))" "$s" "$(rss_mib)" \
    "$(( $(metric go_memstats_heap_inuse_bytes) / 1048576 ))" \
    "$(metric controller_runtime_reconcile_total 'controller="aerolcluster"')" \
    "$(metric controller_runtime_reconcile_total 'controller="aerolnode"')" \
    "$(metric controller_runtime_reconcile_errors_total)" \
    "$(metric aerolvm_operator_secret_reads_past_cache_total)" \
    "$(metric workqueue_depth 'name="aerolcluster"')" \
    "$(metric_ms process_cpu_seconds_total)" "$(metric rest_client_requests_total)" \
    "$(metric_ms rest_client_rate_limiter_duration_seconds_sum)" >> "$sd/samples.csv"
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
rec=$(( $(metric controller_runtime_reconcile_total 'controller="aerolcluster"') - base_rec ))
errs=$(( $(metric controller_runtime_reconcile_errors_total) - base_err ))
past=$(( $(metric aerolvm_operator_secret_reads_past_cache_total) - base_past ))
pass_ms=$(( ($(metric_ms controller_runtime_reconcile_time_seconds_sum 'controller="aerolcluster"') - base_ms) / (rec > 0 ? rec : 1) ))
maxrss="$(awk -F, 'NR > 1 && $3 > m { m = $3 } END { print m + 0 }' "$sd/samples.csv")"
note "operator memory: $(rss_mib) MiB resident now, $peak MiB at most while steady, $maxrss MiB at most in the whole run; Go heap in use $(( $(metric go_memstats_heap_inuse_bytes) / 1048576 )) MiB"
note "steady $steady s: $rec cell passes ($(awk -v r="$rec" -v s="$steady" 'BEGIN { printf "%.1f", r / s }') a second), $errs reconcile errors, $past Secret reads past the cache"
note "a cell pass took $pass_ms ms on average: $concurrency workers make up to $(( concurrency * 1000 / (pass_ms > 0 ? pass_ms : 1) )) passes a second. No cell here serves (no sandboxd runs), so each comes round every 1 to 5 s, not every 30 s, and each pass waits on a server that does not answer"
cpu=$(( $(metric_ms process_cpu_seconds_total) - base_cpu ))
calls=$(( $(metric rest_client_requests_total) - base_calls ))
note "steady $steady s: $(awk -v c="$cpu" -v s="$steady" 'BEGIN { printf "%.2f", c / 1000 / s }') CPU cores on average, $(awk -v n="$calls" -v s="$steady" 'BEGIN { printf "%.1f", n / s }') calls a second to the API server"
note "busiest 10 s of the whole run: $(awk -F, 'NR > 2 && $1 > t { c = ($10 - pc) / 1000 / ($1 - t); a = ($11 - pa) / ($1 - t); if (c > mc) mc = c; if (a > ma) ma = a } { t = $1; pc = $10; pa = $11 } END { printf "%.2f CPU cores, %.0f API calls a second", mc, ma }' "$sd/samples.csv")"
note "cells: $cells ($(( cells / 10 )) from $previous's chart); --cluster-concurrency $concurrency; --kube-api-qps ${qps:-0}, --kube-api-burst ${burst:-0}"
if (( past > cells / 10 )); then
  fail "steady passes read $past Secrets past the cache: more than one in ten cells"
else
  pass "steady passes read $past Secrets past the cache"
fi
# 7. Trial to paid: the hand-off, in the runbook's order.
ho="$(ns_of 5)"
k annotate aerolcluster aerolvm -n "$ho" aerolvm.io/operator=namespaced >/dev/null
# The cell's own operator's account and rights, as the chart renders them
# for this cell with its own operator (enabled true, sharedNamespace kept).
h template "$cellrel" "$ROOT/charts/aerolvm" --namespace "$ho" "${trial[@]}" \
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
hotoken="$(k create token "$cellrel-operator" -n "$ho" --duration 1h)"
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

(( fails == 0 ))
