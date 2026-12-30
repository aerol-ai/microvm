#!/usr/bin/env bash
# trial-idle.sh: what an idle trial cell's one server uses, to size the
# trial's requests (the managed sandbox plane plan, Phase 6 item 6, ER18).
# Cell A of the BYOC lab (lab.sh), made a trial: one control-only server
# with caps, and no workers. It idles, and every 10 s the script samples
# the server pod's CPU and memory from its cgroups on the kind node,
# sandboxd's Go heap from /debug/vars, and the size of its data folder.
#
#   HELM=<helm 3.8 or later> integration-tests/byoc-lab/trial-idle.sh <state-dir> up
#   integration-tests/byoc-lab/trial-idle.sh <state-dir> sample [<minutes>]
#   integration-tests/byoc-lab/trial-idle.sh <state-dir> report
#   integration-tests/byoc-lab/trial-idle.sh <state-dir> down
#
#   up      builds the images (as lab.sh does), makes the kind cluster
#           aerolvm-trial-idle, cert-manager in it, and installs the trial
#           cell with the chart's default server size; waits until Ready
#   sample  samples for <minutes> (30), into <state-dir>/samples.csv. A
#           read that fails leaves its fields empty, and sampling goes on.
#           TRIAL_IDLE_EVERY: seconds between samples (10).
#           TRIAL_IDLE_SAMPLES: stop after this many, if sooner.
#   report  reads samples.csv: CPU (p50, p95, max) and the working set,
#           heap and data folder (first, max, last), and the sizes they
#           give: CPU request p95 x 1.5 (10m at least), limit 1; memory
#           peak working set x 1.3 (64Mi at least), times four for a
#           trial in use (which an idle run does not measure), as both
#           the request and the limit
#   down    deletes the kind cluster, if this state folder made it
#
# It sources lab.sh for its functions, with its own kind cluster, so it
# never touches the lab's cells, and checks the owner id the same way.
# The numbers come from kind on a laptop: they give the shape and a floor,
# not a cloud node's numbers. A trial with workers and sandboxes uses
# more: this measures the server alone.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $# -ge 2 ]] || { sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
state="$1"
shift
# lab.sh with a state folder and no step: its functions, its EXIT trap.
# shellcheck source=lab.sh
source "$here/lab.sh" "$state"
A=aerolvm-trial-idle
port_a="${TRIAL_IDLE_PORT:-31541}"
node="$A-control-plane"
csv="$sd/samples.csv"

install_trial() {
  cat >"$sd/values-a.yaml" <<'VALUES'
mode: cluster
privilegeMode: single
identity: { enabled: true }
cluster:
  zones: [z-a]
  servers:
    count: 1
    storage: { size: 1Gi }
  orchestrator:
    controlOnly:
      enabled: true
      linkService: { type: NodePort }
      trial: { maxSandboxes: 50, maxWorkers: 2 }
  operator:
    replicas: 1
VALUES
  helm_install a
  wait_phase a 900
}

trial_up() {
  local why
  need docker; need kind; need kubectl; need curl; need python3; need "$helm"
  "$helm" version --template '{{.Version}}' | grep -Eq '^v3\.([89]|[1-9][0-9])\.' || die "needs Helm 3.8 or later (HELM=...)"
  (exec 3<>"/dev/tcp/127.0.0.1/$port_a") 2>/dev/null && die "port $port_a on 127.0.0.1 is already taken: set TRIAL_IDLE_PORT"
  check_owner "$A"
  why="$(disk_room "${TRIAL_IDLE_DISK_GB:-20}" TRIAL_IDLE_DISK_GB "the trial cell")" || die "$why"
  : >"$report"
  build_images "$tag"
  make_cluster "$A" 0
  cert_manager a
  load_images "$A" "$tag"
  install_trial
  step 0 "up: the trial cell (one control-only server, caps 50 and 2) is Ready"
}

# pod_cgroup <uid>: the pod's cgroup folder on the kind node (cgroup v2),
# under the systemd driver's name or cgroupfs's, wherever kind's kubelet
# puts its root.
pod_cgroup() {
  docker exec "$node" find /sys/fs/cgroup -maxdepth 6 -type d \( -name "*pod${1//-/_}.slice" -o -name "pod$1" \) | head -n 1
}

# cg_read <folder>: usage_usec,memory.current,inactive_file,anon.
cg_read() {
  docker exec "$node" sh -c "grep '^usage_usec ' $1/cpu.stat; echo memory_current \$(cat $1/memory.current); grep -E '^(inactive_file|anon) ' $1/memory.stat" |
    awk '{v[$1] = $2} END {printf "%s,%s,%s,%s\n", v["usage_usec"], v["memory_current"], v["inactive_file"], v["anon"]}'
}

# trial_down: only this folder's cluster. lab.sh's down also works on
# cell B and the lab's forwarders, which may be another run's.
trial_down() {
  local mine theirs
  kind get clusters 2>/dev/null | grep -qx "$A" || return 0
  mine="$(cat "$sd/owner-id" 2>/dev/null || true)"
  theirs="$(owner_of "$A")" || die "could not read the owner id of $A: try again in a minute"
  [[ -n "$mine" && "$theirs" == "$mine" ]] || die "kept kind cluster $A: this state folder ($sd) did not make it"
  kind delete cluster --name "$A"
}

# trial_sample: one row, then TRIAL_IDLE_EVERY seconds before the next
# (the reads take time too, so rows come further apart). A read that fails
# (a docker exec or kubectl call that times out on a busy host, the API
# away for a moment) leaves its fields empty, and the report skips rows
# without a cgroup reading. Under set -e a failed read would end the run.
trial_sample() {
  local minutes="${1:-30}" every="${TRIAL_IDLE_EVERY:-10}" most="${TRIAL_IDLE_SAMPLES:-0}" n=0
  local pod uid cg end now line heap du port vars restarts
  [[ "$minutes" =~ ^[1-9][0-9]*$ ]] || die "minutes is a whole number above 0, got $minutes"
  [[ "$every" =~ ^[0-9]+$ ]] || die "TRIAL_IDLE_EVERY is a whole number of seconds, got $every"
  [[ "$most" =~ ^[0-9]+$ ]] || die "TRIAL_IDLE_SAMPLES is a whole number, got $most"
  pod="$(ka -n "$NS" get pods -l app.kubernetes.io/component=server -o jsonpath='{.items[0].metadata.name}')"
  uid="$(ka -n "$NS" get pod "$pod" -o jsonpath='{.metadata.uid}')"
  cg="$(pod_cgroup "$uid")"
  [[ -n "$cg" ]] || die "no cgroup for pod $pod ($uid) on $node"
  docker exec "$node" uname -m >"$sd/node-arch"
  echo "unix,usage_usec,memory_current,inactive_file,anon,heap_inuse,heap_sys,data_kib,restarts" >"$csv"
  end=$((SECONDS + minutes * 60))
  while ((SECONDS < end)) && ((most == 0 || n < most)); do
    n=$((n + 1))
    now="$(date +%s)"
    line="$(cg_read "$cg")" || line=",,,"
    vars=""
    if port="$(reach a)"; then
      vars="$(curl -s --max-time 10 -H "@$sd/auth-a" "http://127.0.0.1:$port/debug/vars" || true)"
    fi
    heap="$(j "'%d,%d' % (d['memstats']['HeapInuse'], d['memstats']['HeapSys'])" <<<"$vars" 2>/dev/null || echo ",")"
    du="$(ka -n "$NS" exec "$pod" -c agent -- du -sk /var/lib/sandboxd 2>/dev/null | awk '{print $1}' || true)"
    restarts="$(ka -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].restartCount}' 2>/dev/null)" || restarts=""
    echo "$now,$line,$heap,$du,$restarts" >>"$csv"
    sleep "$every"
  done
  note "sampled $pod for $minutes minutes into $csv"
}

trial_report() {
  [[ -s "$csv" ]] || die "no samples: run sample first"
  note "measured on kind, $(cat "$sd/node-arch" 2>/dev/null || echo "arch not recorded")"
  python3 - "$csv" <<'PY' | tee -a "$report"
import csv, math, sys
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r["usage_usec"] and r["memory_current"]]
if len(rows) < 3:
    sys.exit("too few samples")
cores = []
for a, b in zip(rows, rows[1:]):
    dt = (int(b["unix"]) - int(a["unix"])) * 1e6
    if dt > 0:
        cores.append((int(b["usage_usec"]) - int(a["usage_usec"])) / dt)
if not cores:
    sys.exit("too few samples: no two are a second apart")
cores.sort()
def pct(xs, p):
    return xs[min(len(xs) - 1, math.ceil(p / 100 * len(xs)) - 1)]
ws = [int(r["memory_current"]) - int(r["inactive_file"] or 0) for r in rows]
heap = [int(r["heap_inuse"]) for r in rows if r["heap_inuse"]]
data = [int(r["data_kib"]) for r in rows if r["data_kib"]]
mib = 1 << 20
hours = (int(rows[-1]["unix"]) - int(rows[0]["unix"])) / 3600
print(f"NOTE samples {len(rows)} over {hours * 60:.0f} min; agent restarts {rows[-1]['restarts']}")
print(f"NOTE cpu cores p50 {pct(cores, 50):.4f} p95 {pct(cores, 95):.4f} max {cores[-1]:.4f}")
print(f"NOTE working set MiB first {ws[0] / mib:.1f} max {max(ws) / mib:.1f} last {ws[-1] / mib:.1f}")
if heap:
    print(f"NOTE heap in use MiB first {heap[0] / mib:.1f} max {max(heap) / mib:.1f} last {heap[-1] / mib:.1f}")
if data:
    grow = (data[-1] - data[0]) / 1024 / hours if hours else 0
    print(f"NOTE data folder MiB first {data[0] / 1024:.1f} last {data[-1] / 1024:.1f}, growth {grow:.2f} MiB an hour")
cpu_m = max(10, math.ceil(pct(cores, 95) * 1.5 * 1000 / 10) * 10)
# Memory's request is its limit: a pod over its request is the first one
# the kubelet evicts when its machine runs short. That guards against
# eviction only: the pod is Burstable (CPU request under its limit), so
# the kernel's OOM killer still ranks it by its small memory request.
# A trial has one server.
mem_mi = 4 * max(64, math.ceil(max(ws) * 1.3 / mib / 16) * 16)
print(f"NOTE sizes: requests cpu {cpu_m}m memory {mem_mi}Mi; limits cpu 1 memory {mem_mi}Mi")
PY
}

for s in "$@"; do
  case "$s" in
    up) trial_up ;;
    sample) trial_sample "${2:-30}"; break ;;
    report) trial_report ;;
    down) trial_down ;;
    *) sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
  esac
done
exit "$failed"
