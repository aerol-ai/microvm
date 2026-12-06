#!/usr/bin/env bash
# m4-eks.sh: the live proof for M4, pod mode (plans/security-gaps-m1-m4.md
# §6.5): AerolVM with install.mode: pod on an EKS Auto Mode cluster, each
# sandbox a pod on Auto Mode's isolated-sandbox RuntimeClass, and N1's
# numbers for §6.4.
#
#   m4-eks.sh <name> estimate          # the cost table; makes nothing
#   m4-eks.sh <name> all               # every step below in order, then down
#   m4-eks.sh <name> <step> [step...]
#   DRY_RUN=1 m4-eks.sh <name> all     # the plan, the cost and every AWS,
#                                      # kubectl and Helm call; calls none
#
# It spends real AWS money (README.md beside it): the owner says yes first.
#
# Run it from a checkout of the commit under test. cluster.sh and its
# Terraform state (integration-tests/k8s/.state/<name>/) are this
# checkout's; the chart, `aerolvm k8s verify` and the images come from the
# commit AEROL_BUILD_REF names (default HEAD), never from the working tree.
# The images are built inside the cluster from that commit's source (~12 MB
# to S3). Nothing large leaves this machine.
#
# One cluster (us-east-1, EKS 1.36, Auto Mode, two zones) with no node
# group: every machine comes from the run's NodePool (nodes.yaml), of the
# types M4_TYPES, at most M4_MAX_CPU CPUs of them at once, each tagged with
# the run. AWS's own teardown timer deletes the cluster at the TTL.
#
# Steps, in the order `all` runs them:
#   estimate  cost.py: planned and worst case; exit 3 past M4_CEILING ($8)
#   up        estimate, then cluster.sh up --auto-mode
#   nodes     the run's NodeClass and NodePool, network policy on, a gp3
#             class; the RuntimeClass M4_RUNTIME_CLASS must be there, and
#             one machine, tagged with the run, Ready (8 minutes at most)
#   build     source to S3; aerolvm and aerolvm-operator built in the cluster
#   install   cert-manager; the chart in pod mode, cluster mode
#             (values.yaml); the AerolCluster Ready, 2 workers Serving
#   verify    aerolvm k8s verify (pod mode's own walls)
#   n1        N1 from a pod in the cluster (n1/bench.sh pm-*), one worker
#             open: cold creates, warm-pool creates, a burst, exec round
#             trips, and the Kubernetes writes per create; n1-stats.py
#   proof     first frees what N1 left (its sandboxes, the bench pod) and
#             waits for room for a sandbox in every zone (proof_room); then
#             podmode-cluster.sh on this cluster (AEROL_PODCLUSTER_EKS=1): a
#             gateway per worker, failover behind the fence, a lost worker's
#             sandboxes swept, drain, a cut-off worker kept
#   final     verify again; evidence
#   down      the chart, its volumes and the worker namespace, cluster.sh
#             down (the NodePool and NodeClass first), leak-check.sh; a
#             leak or a spend past the limit fails the run (exit 6)
# Not in `all`: teardown (diag, then down: what on_exit runs, with no
# terminal).
#
# up, nodes, build and install are what the rest needs: one that fails ends
# the run (and `all` tears it down unless M4_KEEP=1). verify, n1, proof and
# final are checks: a failure is a FAIL line in .state/<name>/m4.txt, its
# diagnostics are saved, and the run goes on. Once every step has run (for
# `all`, once it is down) a FAIL line this run wrote makes it exit 7. A
# NOT-PROVEN line (a proof check that ran but could not show what it is for
# on EKS) does not.
#
# Exit codes: 0 no FAIL; 2 refused (a bad setting, the gate, an AWS CLI too
# old for the leak check); 3 the estimate passed M4_CEILING; 5 stopped (the
# cost limit), torn down; 6 down found something of the run left, could
# not check (the leak check did not run), or a spend past the limit; 7 a
# check FAILed; 129, 130, 143 a hangup, Ctrl-C or TERM. A run with both 6
# and 7 exits 6. Only 7 is a verdict of a run that went to its end:
# on_exit never tears down for it.
#
# Cost guards: up refuses when cost.py's worst case passes M4_CEILING. After
# every step the spend so far and its projection go to .state/<name>/cost.log;
# a projection past M4_COST_LIMIT stops the run and tears it down. A run of
# `all` tears itself down whatever stops it (on_exit), in a session of its
# own that a second Ctrl-C does not reach. The cluster, its machines and
# volumes carry aerol:ttl; the teardown timer deletes the cluster at that
# time, and reap.sh removes what is left after it. down tears down by name
# (cluster.sh down <name>), then leak-check.sh lists anything of the run
# still in AWS: by tag, and by each machine, volume and network interface
# ID the run recorded (record_ids). up refuses to start on an AWS CLI too
# old for that check to see Auto Mode's machines (leak-check.sh
# --cli-check).
#
# Settings: DRY_RUN (0|1), AEROL_BUILD_REF (default HEAD), M4_CEILING (8),
# M4_COST_LIMIT (5.5), M4_TTL_HOURS (4), M4_KEEP (0|1), M4_TEARDOWN_ON_EXIT
# (0|1), HELM (a Helm 3.8+), M4_RUNTIME_CLASS (isolated-sandbox), M4_TYPES
# (m7i.xlarge,m6i.xlarge,m5.xlarge), M4_MAX_CPU (20), M4_DISK_GIB (60),
# M4_N1_COLD (30), M4_N1_WARM (30), M4_N1_BURST (10), M4_N1_EXEC (20),
# M4_N1_COLD_CPU (1), M4_N1_MEMORY_MB (512), M4_N1_PHASE_WAIT (1500),
# M4_PROOF_MEMORY_MB (512), M4_ROOM_WAIT (600, seconds), M4_GW_PORT (21420,
# the local end of the API's port-forward), M4_PROOF_PORT (21421, the
# proof's own).
set -euo pipefail
# bash 4 or newer: macOS's /bin/bash is 3.2 (`brew install bash`).
[[ "${BASH_VERSINFO[0]}" -ge 4 ]] || { echo "m4-eks.sh: needs bash 4 or newer; this is bash $BASH_VERSION" >&2; exit 2; }
# ME: the folder this file is in: the checkout's m4/, or .state/<name>/ for
# the copy on_exit runs (keep_copy). HERE: the kit's folder, which that copy
# is told (M4_KIT_DIR).
ME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HERE="${M4_KIT_DIR:-$ME}"
K8S="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$K8S/../.." && pwd)"
usage() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
name="${1:-}"; [[ -n "$name" ]] || usage
shift
[[ $# -gt 0 ]] || usage
bad() { echo "m4-eks.sh: $*; nothing ran" >&2; exit 2; }
case "${DRY_RUN:-0}" in
  0|1) dry="${DRY_RUN:-0}" ;;
  *) bad "DRY_RUN must be 0 or 1, not \"$DRY_RUN\"" ;;
esac
[[ "$name" =~ ^[a-z][a-z0-9-]{2,30}$ ]] || bad "\"$name\" is not a cluster.sh run name"
# The settings, checked before anything runs: each goes into a manifest, a
# request or a flag as it is.
class="${M4_RUNTIME_CLASS:-isolated-sandbox}"
types="${M4_TYPES:-m7i.xlarge,m6i.xlarge,m5.xlarge}"
# The NodePool's CPU limit: five 4-CPU machines. The proof alone fits in
# them: in run m4p-1205d, once what N1 left was gone, a fifth machine came
# in us-east-1a and every later step passed. What N1 leaves is freed before
# the proof starts, and the proof waits for room (proof_room): in runs
# m4p-1205b (16 CPUs) and m4p-1205d (20) N1's parked pods held machines,
# and a create in the zone with no room got no pod.
max_cpu="${M4_MAX_CPU:-20}"
disk="${M4_DISK_GIB:-60}"
ttl_h="${M4_TTL_HOURS:-4}"
[[ "$class" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || bad "M4_RUNTIME_CLASS \"$class\" is not a RuntimeClass name"
[[ "$types" =~ ^[a-z][a-z0-9-]*\.[0-9]*x?large(,[a-z][a-z0-9-]*\.[0-9]*x?large)*$ ]] ||
  bad "M4_TYPES is machine types, comma-separated (m7i.xlarge,m6i.xlarge)"
[[ "$max_cpu" =~ ^[1-9][0-9]*$ && "$disk" =~ ^[1-9][0-9]*$ && "$ttl_h" =~ ^[1-9][0-9]?$ ]] ||
  bad "M4_MAX_CPU, M4_DISK_GIB and M4_TTL_HOURS are whole numbers above 0"
for v in M4_N1_COLD M4_N1_WARM M4_N1_BURST M4_N1_EXEC M4_N1_MEMORY_MB M4_N1_PHASE_WAIT M4_PROOF_MEMORY_MB M4_ROOM_WAIT M4_GW_PORT M4_PROOF_PORT; do
  [[ -z "${!v:-}" || "${!v}" =~ ^[0-9]+$ ]] || bad "$v is a whole number"
done
for v in M4_N1_COLD_CPU M4_CEILING M4_COST_LIMIT; do
  [[ -z "${!v:-}" || "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || bad "$v is a number"
done
for v in M4_KEEP M4_TEARDOWN_ON_EXIT; do
  case "${!v:-0}" in 0|1) ;; *) bad "$v must be 0 or 1" ;; esac
done
sd="$K8S/.state/$name"
mkdir -p "$sd/evidence"
# Owner only: the folder holds the run's kubeconfig, the admin token, the
# Terraform state and build-job.yaml (a presigned URL that carries a
# session token). cluster.sh may have made it first, with the default mode.
chmod 700 "$sd"
# keep_copy: this script and m1-lib.sh copied into $sd, and SELF set to the
# copy, which on_exit's teardown runs: a branch switched in the checkout
# while the run goes on must not change what tears it down. Each copy is a
# new file moved into place, never a copy over the old one (a teardown still
# reading the old one keeps it). The copy itself (ME is $sd) copies nothing.
keep_copy() {
  SELF="$sd/$(basename "${BASH_SOURCE[0]}")"
  [[ "$ME" != "$sd" ]] || return 0
  cp "${BASH_SOURCE[0]}" "$SELF.new.$$"
  mv -f "$SELF.new.$$" "$SELF"
  cp "$K8S/m1/m1-lib.sh" "$sd/m1-lib.sh.new.$$"
  mv -f "$sd/m1-lib.sh.new.$$" "$sd/m1-lib.sh"
}
keep_copy
lib="$K8S/m1/m1-lib.sh"
[[ "$ME" != "$sd" ]] || lib="$sd/m1-lib.sh"
sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
T1=v0.0.0-m4pod.1
# m1-lib.sh's helpers, with this kit's log and result files (m4.log, m4.txt)
# and its own API port.
M1LIB_KIT="m4"
M1LIB_GW_PORT="${M4_GW_PORT:-21420}"
# shellcheck source=../m1/m1-lib.sh
source "$lib"
# made_here: this process called cluster.sh up (step_up sets it).
made_here=0
CERT_MANAGER_VERSION=v1.21.3
CERT_MANAGER_SHA256=c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74
sns=aerolvm-sandboxes

chart_dir() { [[ "$dry" == 1 ]] && echo "$REPO/charts/aerolvm" || echo "$(src_tree)/charts/aerolvm"; }
# m4_diag <label>: m1-lib.sh's diag, and what pod mode adds: the sandbox
# pods, the machines and what Auto Mode made for them, the RuntimeClasses.
m4_diag() {
  diag "$1"
  [[ "$dry" == 1 ]] && return 0
  ctx_ok || return 0
  local d; d="$sd/evidence/diag-$1-podmode-$(date +%H%M%S)"
  mkdir -p "$d"
  kr -n "$sns" get pods -o wide > "$d/sandbox-pods.txt" 2>&1 || true
  kr -n "$sns" get events --sort-by=.lastTimestamp > "$d/sandbox-events.txt" 2>&1 || true
  kr get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone > "$d/nodes.txt" 2>&1 || true
  kr get nodepools.karpenter.sh,nodeclaims.karpenter.sh -o wide > "$d/nodeclaims.txt" 2>&1 || true
  kr get runtimeclass -o yaml > "$d/runtimeclasses.yaml" 2>&1 || true
}
# record_machines <file>: what a create can wait on, with times: each
# NodeClaim (a machine Auto Mode is making or made: when it was asked for,
# launched, registered and ready), the nodes, and the sandbox namespace's
# events, oldest first (FailedScheduling, Nominated, Pulling, Started...).
# Kept after n1 and after proof, whether they passed or not: consolidation
# removes an empty machine 5 minutes after its last pod, so the end of the
# run no longer shows the machine a burst waited for (as in run
# m4p-1205b). Masked: a providerID or an event can name the account.
record_machines() {
  [[ "$dry" == 1 ]] && return 0
  ctx_ok || return 0
  {
    echo "== NodeClaims: name, created, then each condition's time (Launched, Registered, Initialized, Ready), node, type, zone"
    kr get nodeclaims.karpenter.sh -o json | python3 -I -c '
import json, sys
for c in json.load(sys.stdin)["items"]:
    m, s = c["metadata"], c.get("status", {})
    when = {x["type"]: x.get("lastTransitionTime", "") for x in s.get("conditions", []) if x.get("status") == "True"}
    lb = m.get("labels", {})
    print(m["name"], "created=" + m["creationTimestamp"],
          *(k + "=" + when.get(k, "-") for k in ("Launched", "Registered", "Initialized", "Ready")),
          "node=" + (s.get("nodeName") or "-"), lb.get("node.kubernetes.io/instance-type", "-"),
          lb.get("topology.kubernetes.io/zone", "-"), ("deleting=" + m["deletionTimestamp"]) if m.get("deletionTimestamp") else "")'
    echo "== nodes"
    kr get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone
    echo "== events in $sns, oldest first"
    kr -n "$sns" get events --sort-by=.lastTimestamp \
      -o custom-columns=FIRST:.firstTimestamp,LAST:.lastTimestamp,TIME:.eventTime,COUNT:.count,REASON:.reason,OBJECT:.involvedObject.name,FROM:.source.component,MESSAGE:.message
    echo "== events about NodeClaims"
    kr get events -A --field-selector involvedObject.kind=NodeClaim --sort-by=.lastTimestamp \
      -o custom-columns=LAST:.lastTimestamp,REASON:.reason,OBJECT:.involvedObject.name,MESSAGE:.message
  } 2>&1 | masked > "$1" || true
}
workers_serving() {
  local n=0 p
  for p in $(worker_pods); do serving "$p" && n=$((n + 1)); done
  [[ "$n" -ge "$1" ]]
}
cluster_ready() {
  [[ "$(kr -n "$ns" get aerolcluster "$cname" -o jsonpath='{.status.phase}' 2>/dev/null)" == Ready ]] && workers_serving 2
}

plan() {
  echo "PLAN m4 run $name: steps ${steps[*]}"
  echo "PLAN build $sha as $T1 (aerolvm, aerolvm-operator); chart in pod mode, cluster mode; RuntimeClass $class"
  echo "PLAN machines: EKS Auto Mode, NodePool of $types, at most $max_cpu CPUs at once, ${disk} GiB disk each; TTL ${ttl_h} h"
  echo "PLAN guards: refuse past \$${M4_CEILING:-8} worst case; stop and tear down past \$${M4_COST_LIMIT:-5.5} projected;" \
    "AWS's timer deletes the cluster at the TTL; leak check after down, by tag and by each recorded ID"
}

# --- estimate and up ---------------------------------------------------------------
step_estimate() {
  python3 -I "$HERE/cost.py" --ceiling "${M4_CEILING:-8}" --ttl-hours "$ttl_h" --types "$types" --max-cpu "$max_cpu" \
    --json "$sd/estimate.json" | tee "$sd/estimate.txt"
}
step_up() {
  step_estimate
  # From here this process makes the cluster, so on_exit may tear it down.
  # Not before: a refused estimate never tears down an older cluster that
  # used the same name (its Terraform state is in the same folder).
  made_here=1
  # The running cost (cost_check) counts the cluster from here.
  [[ "$dry" == 1 ]] || date +%s > "$sd/cost-start"
  # --type: the zones are those that offer the first machine type.
  x "$K8S/cluster.sh" up "$name" --auto-mode --ttl "${ttl_h}h" --zones 2 --type "${types%%,*}" \
    --ecr aerolvm,aerolvm-operator --teardown
}

# --- nodes, build, install ---------------------------------------------------------
step_nodes() {
  gate
  local ttl subnets zones
  ttl="$(jq -r .ttl "$sd/run.tfvars.json" 2>/dev/null || echo dry-ttl)"
  subnets="$(tfout subnet_ids | jq -r '.[] | "    - id: \"" + . + "\""')"
  zones="$(tfout zones | jq -r 'join(", ")')"
  sed -e "s|@@NODE_ROLE@@|$(tfout node_role_name)|" -e "s|@@CLUSTER_SG@@|$(tfout cluster_security_group_id)|" \
    -e "s|@@DISK_GIB@@|$disk|" -e "s|@@TTL@@|$ttl|g" -e "s|@@NAME@@|$name|g" -e "s|@@TYPES@@|${types//,/, }|" \
    -e "s|@@ZONES@@|$zones|" -e "s|@@MAX_CPU@@|$max_cpu|" "$HERE/nodes.yaml" |
    SUBNETS="$subnets" awk '$0 == "@@SUBNETS@@" {print ENVIRON["SUBNETS"]; next} {print}' > "$sd/nodes.yaml"
  k apply -f - < "$sd/nodes.yaml" >/dev/null
  # Auto Mode's own RuntimeClass (Kubernetes 1.36 and later): pod mode's
  # sandboxes all run on it.
  if ! wait_until 300 "RuntimeClass $class" kr get runtimeclass "$class"; then
    say "nodes: no RuntimeClass $class in the cluster"
    return 1
  fi
  # One machine of the NodePool, Ready and tagged with the run, before any
  # step puts work on it. If EKS may not set the run's tags (the cluster
  # role's custom-tags policy, terraform/main.tf), it launches nothing, and
  # each later step would wait out its own long timeout instead. Nothing
  # is pending yet, so a small pod asks for the machine.
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: m4-first-machine, namespace: default }
spec:
  nodeSelector: { karpenter.sh/nodepool: aerolvm }
  containers:
    - name: wait
      image: $ALPINE
      command: [sleep, "3600"]
      resources: { requests: { cpu: 100m, memory: 64Mi } }
YAML
  local up=0 region
  region="$(tfout region)"
  wait_until 480 "a machine of NodePool aerolvm Ready, tagged aerol:run=$name" tagged_machine_ready "$region" && up=1
  k -n default delete pod m4-first-machine --ignore-not-found --wait=false >/dev/null || true
  if [[ "$up" != 1 ]]; then
    say "nodes: no machine of NodePool aerolvm came up tagged with the run in 8 minutes; the last try above and the NodeClaims in the diagnostics say why"
    m4_diag nodes
    return 1
  fi
  say "nodes: NodePool aerolvm ($types, at most $max_cpu CPUs), network policy on; RuntimeClass $class; a tagged machine Ready"
}
# tagged_machine_ready <region>: a node of the NodePool is Ready, and its
# machine runs with the run's tag and EKS's cluster tag. The machine is
# found by the instance ID in the node's spec.providerID, never by a tag
# filter. Auto Mode's machines are EC2 managed instances, and EC2 leaves
# those out of filtered and listed describe calls by default: the filter
# found nothing for 8 minutes while the machine was up and tagged (live
# run m4p-1205a). A call that names the instance ID always gets it. Why a
# try fails goes to stderr, which wait_until keeps.
tagged_machine_ready() {
  local ids id
  ids="$(kr get nodes -l karpenter.sh/nodepool=aerolvm -o json | ready_instance_ids)" || return 1
  for id in $ids; do
    aws ec2 describe-instances --region "$1" --instance-ids "$id" --output json | machine_tagged "$id" "$name" && return 0
  done
  return 1
}
# ready_instance_ids: a node list (kubectl get nodes -o json) on stdin; out,
# the EC2 instance ID of each Ready node, from its spec.providerID
# (aws:///<zone>/i-...). With none, it says why on stderr and fails.
ready_instance_ids() {
  python3 -I -c '
import json, re, sys
raw = sys.stdin.read().strip()
if not raw:
    sys.exit("kubectl gave no node list")
ids, why = [], []
for n in json.loads(raw).get("items") or []:
    node = (n.get("metadata") or {}).get("name", "?")
    conds = (n.get("status") or {}).get("conditions") or []
    if not any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds):
        why.append("node %s is not Ready" % node)
        continue
    pid = (n.get("spec") or {}).get("providerID") or ""
    m = re.fullmatch(r"aws:///[^/]+/(i-[0-9a-f]+)", pid)
    if not m:
        why.append("node %s has no EC2 instance in spec.providerID (%r)" % (node, pid))
        continue
    ids.append(m.group(1))
if not ids:
    sys.exit("no Ready node of the NodePool with an EC2 instance: " + ("; ".join(why) or "no node yet"))
print("\n".join(ids))
'
}
# machine_tagged <instance id> <run name>: a describe-instances answer
# (JSON) on stdin. It passes when that instance is running and its tags
# aerol:run and eks:eks-cluster-name both name the run; else it says which
# is wrong on stderr.
machine_tagged() {
  python3 -I -c '
import json, sys
want, run = sys.argv[1], sys.argv[2]
raw = sys.stdin.read().strip()
if not raw:
    sys.exit("instance %s: AWS gave no answer" % want)
found = [i for r in json.loads(raw).get("Reservations") or [] for i in r.get("Instances") or [] if i.get("InstanceId") == want]
if not found:
    sys.exit("instance %s: not in the answer" % want)
inst = found[0]
tags = {t.get("Key"): t.get("Value") for t in inst.get("Tags") or []}
why = []
state = (inst.get("State") or {}).get("Name")
if state != "running":
    why.append("is %s, not running" % state)
for k in ("aerol:run", "eks:eks-cluster-name"):
    if k not in tags:
        why.append("has no tag %s" % k)
    elif tags[k] != run:
        why.append("has tag %s=%s, not %s" % (k, tags[k], run))
if why:
    sys.exit("instance %s " % want + "; ".join(why))
' "$1" "$2"
}

# ecr_secret <registry host>: the ecr-push Secret (a docker config.json for
# BuildKit), with the ECR password read from stdin.
ecr_secret() {
  python3 -I -c '
import base64, json, sys
host, pw = sys.argv[1], sys.stdin.read().strip()
b64 = lambda x: base64.b64encode(x.encode()).decode()
conf = json.dumps({"auths": {host: {"username": "AWS", "password": pw, "auth": b64("AWS:" + pw)}}})
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson",
                  "metadata": {"name": "ecr-push", "namespace": "aerolvm-build"},
                  "data": {".dockerconfigjson": b64(conf)}}))' "$1"
}
step_build() {
  gate
  local region reg bucket key url pass st=""
  region="$(tfout region)"; reg="$(tfout ecr_registry)"
  if [[ "$dry" == 1 ]]; then bucket=aerol-itest-artifacts-111122223333; else
    bucket="aerol-itest-artifacts-$(aws sts get-caller-identity --query Account --output text)"; fi
  key="k8s-m4/$sha.tar.gz"
  if [[ "$dry" == 1 ]]; then
    echo "dry-run: git archive --format=tar.gz $sha | aws s3 cp --region us-east-1 - s3://$bucket/$key (if absent)" >&2
    url="https://$bucket.s3.amazonaws.com/$key?X-Amz-Signature=dry&X-Amz-Expires=21600"
    pass=dry
  else
    aws s3api head-object --region us-east-1 --bucket "$bucket" --key "$key" >/dev/null 2>&1 ||
      git -C "$REPO" archive --format=tar.gz "$sha" | aws s3 cp --region us-east-1 - "s3://$bucket/$key" >/dev/null
    url="$(aws s3 presign "s3://$bucket/$key" --expires-in 21600 --region us-east-1)"
    pass="$(aws ecr get-login-password --region "$region")"
  fi
  say "build: $sha as $T1; source s3://$bucket/$key"
  k create namespace aerolvm-build --dry-run=client -o yaml | k apply -f - >/dev/null
  # ECR's push token (12 hours), for BuildKit only; in a dry run a
  # placeholder. The Secret is built from stdin, so the token is on no
  # command line and never printed.
  printf '%s' "$pass" | ecr_secret "${reg%%/*}" | k apply -f - >/dev/null
  # In a sed replacement & is "what matched": the presigned URL's & signs
  # are escaped. The file is made new, owner only: the URL carries a
  # session token.
  ( umask 077
    rm -f "$sd/build-job.yaml"
    sed -e "s|@@SOURCE_URL@@|${url//&/\\&}|" -e "s|@@REGISTRY@@|$reg|g" -e "s|@@SHA@@|$sha|g" \
      -e "s|@@SHORT@@|${sha:0:8}|g" -e "s|@@T1@@|$T1|g" "$HERE/build-job.yaml" > "$sd/build-job.yaml" )
  k apply -f - < "$sd/build-job.yaml" >/dev/null
  if [[ "$dry" == 1 ]]; then echo "dry-run: (wait up to 45 min for job/images-${sha:0:8})" >&2; return 0; fi
  for _ in $(seq 1 180); do
    st="$(kr -n aerolvm-build get "job/images-${sha:0:8}" -o jsonpath='{.status.succeeded}/{.status.failed}')"
    [[ "$st" == 1/* || "$st" == */1 ]] && break
    sleep 15
  done
  kr -n aerolvm-build logs "job/images-${sha:0:8}" --all-containers --tail=-1 > "$sd/build.log" 2>&1 || true
  if [[ "$st" != 1/* ]] || ! grep -q 'images: done' "$sd/build.log"; then
    say "build: FAILED ($st); last lines:"; tail -30 "$sd/build.log" >&2
    return 1
  fi
  say "build: images pushed to $reg"
}

step_install() {
  gate
  local zones
  x curl -fsSL -o "$sd/cert-manager.yaml" "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml"
  [[ "$dry" == 1 ]] || echo "$CERT_MANAGER_SHA256  $sd/cert-manager.yaml" | shasum -a 256 -c - >/dev/null
  # Cluster mode needs it: the operator's webhook certificate.
  k apply -f "$sd/cert-manager.yaml" >/dev/null
  k -n cert-manager wait --for=condition=Available deployment --all --timeout=10m >/dev/null
  # Servers, gateways and the operator run under restricted, as the workers
  # do (the chart labels the worker and sandbox namespaces).
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  zones="$(tfout zones | jq -r 'join(", ")')"
  sed -e "s|@@REGISTRY@@|$(tfout ecr_registry)|" -e "s|@@TAG@@|$T1|g" -e "s|@@ZONES@@|$zones|" \
    -e "s|@@CLASS@@|$class|" "$HERE/values.yaml" > "$sd/values.yaml"
  hm upgrade --install "$release" "$(chart_dir)" -n "$ns" -f "$sd/values.yaml" >/dev/null
  if ! wait_until 1500 "the AerolCluster Ready and 2 workers Serving" cluster_ready; then m4_diag install; return 1; fi
  say "install: chart $T1 in pod mode; workers: $(worker_pods | tr '\n' ' ')"
}

# --- checks ------------------------------------------------------------------------
step_verify() { gate; verify pod; }

# bench_up: the N1 bench pod (Amazon Linux 2023: bash, curl; bench.sh adds
# kubectl and jq), in a namespace of its own. The admin token reaches it as
# a Secret; its service account may only watch pods and events in the
# sandbox namespace, to count the writes each create costs there.
bench_up() {
  [[ "$dry" != 1 ]] && kr -n m4-bench get pod m4-bench >/dev/null 2>&1 && return 0
  k create namespace m4-bench --dry-run=client -o yaml | k apply -f - >/dev/null
  if [[ "$dry" == 1 ]]; then echo "dry-run: secret m4-bench/bench-token from the admin token (never printed)" >&2
  else kubectl --kubeconfig "$sd/kubeconfig" -n m4-bench create secret generic bench-token --from-file=TOKEN="$(token_file)" \
    --dry-run=client -o yaml | kubectl --kubeconfig "$sd/kubeconfig" apply -f - >/dev/null; fi
  k -n m4-bench create configmap bench --from-file=bench.sh="$K8S/n1/bench.sh" --from-file=n1-run.sh="$HERE/n1-run.sh" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ServiceAccount
metadata: { name: m4-bench, namespace: m4-bench }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: m4-bench-watch, namespace: $sns }
rules:
  - apiGroups: [""]
    resources: [pods, events]
    verbs: [get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: m4-bench-watch, namespace: $sns }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: m4-bench-watch }
subjects: [{ kind: ServiceAccount, name: m4-bench, namespace: m4-bench }]
---
apiVersion: v1
kind: Pod
metadata: { name: m4-bench, namespace: m4-bench }
spec:
  serviceAccountName: m4-bench
  containers:
    - name: bench
      image: $DEBUG_IMAGE
      command: [sleep, infinity]
      env:
        - { name: AV_URL, value: "http://aerolvm-gateway.$ns.svc:21212" }
        - name: AV_TOKEN
          valueFrom: { secretKeyRef: { name: bench-token, key: TOKEN } }
        - { name: WATCH_NS, value: "$sns" }
        - { name: PM_RUNTIME, value: gvisor }
        - { name: PM_COLD_CPU, value: "${M4_N1_COLD_CPU:-1}" }
        - { name: PM_MEMORY_MB, value: "${M4_N1_MEMORY_MB:-512}" }
      volumeMounts: [{ name: bench, mountPath: /bench }]
      resources: { requests: { cpu: 500m, memory: 256Mi } }
  volumes: [{ name: bench, configMap: { name: bench } }]
YAML
  k -n m4-bench wait --for=condition=Ready pod/m4-bench --timeout=10m >/dev/null
}
bench_done() { bounded 60 kubectl --kubeconfig "$sd/kubeconfig" -n m4-bench exec m4-bench -- grep -q "^N1 done $1" "/tmp/n1-$1.log" 2>/dev/null; }
# bench_stop <phase>: ends a phase still running at its time limit (its
# process group, n1-run.sh), before the next one starts.
bench_stop() {
  [[ "$dry" == 1 ]] && return 0
  # The script expands in the pod, not here.
  # shellcheck disable=SC2016
  bounded 60 kubectl --kubeconfig "$sd/kubeconfig" -n m4-bench exec m4-bench -- bash -c '
    p="$(cat "/tmp/n1-$1.pid" 2>/dev/null)"
    case "$p" in ""|*[!0-9]*) exit 0 ;; esac
    kill -s KILL -- "-$p" 2>/dev/null && echo "N1 stopped $1 at the time limit" >> "/tmp/n1-$1.log"
    true' bash "$1" || true
}
step_n1() {
  gate
  local out="$sd/evidence/n1" open p ph pname
  local ncold="${M4_N1_COLD:-30}" nwarm="${M4_N1_WARM:-30}" limit="${M4_N1_PHASE_WAIT:-1500}"
  mkdir -p "$out"
  bench_up
  # One worker open, the rest take no new sandbox meanwhile (AerolVM's
  # admission-only cordon): the warm pool is per worker, so every create
  # meets the same pool. check_exit lifts the cordons if the step stops.
  open="$(worker_pods | tr ' ' '\n' | grep . | head -1)"
  [[ -n "$open" ]] || { result FAIL n1 "no worker pod"; return 0; }
  for p in $(worker_pods); do [[ "$p" == "$open" ]] || api_cordon "$p"; done
  echo "open worker $open on $(machine_of "$open")" > "$out/sides.txt"
  : > "$out/bench.log"
  for ph in "pm-cold $ncold" "pm-warm $nwarm" "pm-burst ${M4_N1_BURST:-10}" "pm-exec ${M4_N1_EXEC:-20}"; do
    pname="${ph%% *}"
    # shellcheck disable=SC2086 # the phase and its count, two words
    k -n m4-bench exec m4-bench -- bash /bench/n1-run.sh $ph
    if ! wait_until "$limit" "N1 $pname finished" bench_done "$pname"; then
      say "n1: stopping phase $pname before the next one; what it timed is kept"
      bench_stop "$pname"
    fi
    # Masked here too, not only by bench.sh: an event's message can name an
    # image in the run's ECR, whose address starts with the account ID.
    [[ "$dry" == 1 ]] || kubectl --kubeconfig "$sd/kubeconfig" -n m4-bench exec m4-bench -- cat "/tmp/n1-$pname.log" 2>&1 | masked >> "$out/bench.log" || true
  done
  for p in $(worker_pods); do [[ "$p" == "$open" ]] || api_uncordon "$p"; done
  record_machines "$out/machines.txt"
  # Every phase must have at least half the creates (or exec round trips)
  # asked for, so a log that lost a phase, or a phase that mostly failed,
  # fails N1.
  local need="pm-cold=$ncold,pm-warm=$nwarm,pm-burst=${M4_N1_BURST:-10},pm-exec=${M4_N1_EXEC:-20}"
  [[ "$dry" == 1 ]] && { echo "dry-run: python3 -I n1-stats.py $out/bench.log --need $need" >&2; return 0; }
  if python3 -I "$HERE/n1-stats.py" "$out/bench.log" --need "$need" > "$out/stats.txt" 2>&1; then
    result PASS n1 "$(grep -E '^pm-(cold|warm|burst|exec):|writes:|writes by aerolvm:|writes not counted:' "$out/stats.txt" | tr '\n' ';')"
  else
    result FAIL n1 "$(grep -E '^pm-|VERDICT|NO DATA' "$out/stats.txt" | tr '\n' ';')"
  fi
}

# --- room for the proof -------------------------------------------------------------
# release_n1: frees what N1 holds, the product's way: each sandbox the API
# still lists is deleted through the API (before the proof only verify and
# N1 make sandboxes, and each deletes its own; but the bench cannot delete
# one whose create it gave up on, as it has no id), and the bench pod, the
# kit's own, goes. N1's parked warm-pool pods are the
# worker's to drop: values.yaml sets podMode.warmPool.idleTTL to 3m, so it
# does that 3 minutes after N1's last create of their kind. No API can
# drop them sooner (an API warm-pool entry is per image, and pod mode
# parks per image and size).
# Each delete's answer counts: 2xx deleted, 404 already gone, anything
# else not deleted. A list that fails or is not a JSON list, a delete that
# fails, or a bench pod that would not go is an INFO line in m4.txt, and
# the run goes on to the wait for room. It does not stop here: the wait
# reads the cluster as it is, so a leftover that holds a machine is named
# in its FAIL line, and one that holds nothing the proof needs does not
# cost the proof.
release_n1() {
  local out code ids="" id n=0 gone=0 bad="" problems=""
  out="$(api GET /v1/sandboxes)"
  code="$(code_of "$out")"
  if [[ "$dry" == 1 ]]; then
    :
  elif [[ "$code" != 200 ]]; then
    problems="the list of sandboxes answered HTTP $code"
  elif ! ids="$(body_of "$out" | jq -r 'if type == "array" then .[] | .id // empty else error("not a list") end' 2>/dev/null)"; then
    ids=""
    problems="the list of sandboxes was not a JSON list"
  fi
  for id in $ids; do
    code="$(code_of "$(api DELETE "/v1/sandboxes/$id")")"
    case "$code" in
      2??) n=$((n + 1)) ;;
      404) gone=$((gone + 1)) ;;
      *) bad="${bad:+$bad, }$id (HTTP $code)" ;;
    esac
  done
  [[ -z "$bad" ]] || problems="${problems:+$problems; }not deleted: $bad"
  k -n m4-bench delete pod m4-bench --ignore-not-found --wait=false >/dev/null ||
    problems="${problems:+$problems; }the bench pod's delete failed"
  say "room: N1's sandboxes: $n deleted, $gone already gone${bad:+, not deleted: $bad}; the bench pod goes"
  [[ -z "$problems" ]] ||
    result INFO room "N1's leftovers were not all freed ($problems); the wait for room goes on, and its line names what holds each machine"
}
# room_now <cpu> <memory MB> <disk GB>: room.py on the cluster as it is
# now: room for a sandbox pod of that size in every zone of the NodePool?
# Prints room.py's line; returns its exit code (2: a read failed).
room_now() {
  local d rc=0
  d="$(mktemp -d "$sd/.room.XXXXXX")" || return 2
  if kr get nodepools.karpenter.sh aerolvm -o json --request-timeout=20s > "$d/np.json" 2> "$d/err" &&
    kr get nodes -o json --request-timeout=20s > "$d/nodes.json" 2>> "$d/err" &&
    kr get pods -A -o json --request-timeout=30s > "$d/pods.json" 2>> "$d/err" &&
    kr get runtimeclass "$class" -o json --request-timeout=20s > "$d/rc.json" 2>> "$d/err"; then
    python3 -I "$HERE/room.py" --nodepool "$d/np.json" --nodes "$d/nodes.json" --pods "$d/pods.json" \
      --runtimeclass "$d/rc.json" --cpu "$1" --memory-mb "$2" --disk-gb "$3" || rc=$?
  else
    rc=2
    echo "could not read the cluster: $(head -1 "$d/err" | masked | cut -c1-200)"
  fi
  rm -f "$d/np.json" "$d/nodes.json" "$d/pods.json" "$d/rc.json" "$d/err"
  rmdir "$d" 2>/dev/null || true
  return "$rc"
}
# proof_room <cpu> <memory MB> <disk GB>: release_n1, then waits up to
# M4_ROOM_WAIT seconds (600: the 3 minute idle time, Auto Mode's 5 minutes
# before it removes an empty machine, and 2 for it to go) for room for one
# of the proof's sandbox pods in every zone. Each try goes to
# evidence/room.txt. Out of time, a FAIL line that says it is the kit's
# capacity, not AerolVM, with the NodePool's limit, each zone's machines
# and what holds them; returns 1, and the proof does not run. Run m4p-1205d
# ran it anyway: a create waited out its 300 s for a machine N1's parked
# pods held, and read as AerolVM's FAIL.
proof_room() {
  local limit="${M4_ROOM_WAIT:-600}" end report="" rc
  release_n1
  if [[ "$dry" == 1 ]]; then echo "dry-run: (wait up to ${limit}s) room for a proof sandbox in every zone" >&2; return 0; fi
  end=$(( $(now) + limit ))
  while :; do
    rc=0
    report="$(room_now "$@")" || rc=$?
    echo "$(date -u +%T) $report" | masked >> "$sd/evidence/room.txt"
    if [[ "$rc" == 0 ]]; then say "room: $(masked <<<"$report")"; return 0; fi
    (( $(now) < end )) || break
    sleep 15
  done
  # Masked, then cut: a cut first can leave part of an account number,
  # fewer than the 12 digits the mask looks for.
  result FAIL room "kit capacity, not AerolVM: after ${limit} s, $(masked <<<"$report" | cut -c1-1500)"
  return 1
}

# proof: podmode-cluster.sh, the kind proof of pod mode in a cluster, on
# this EKS cluster (its opt-in: this cluster's name, and the run's own
# kubeconfig, whose context must be it). Its sandboxes run on gvisor, the
# RuntimeClass values.yaml maps it to; each worker must report the quota
# values.yaml gives it. A create may take 360 s, past values.yaml's
# podMode.startTimeout (5m): one that waits for a machine then ends with
# the worker's answer, which names what its pod waited for. Run m4p-1205b's
# create in us-east-1b gave curl's 240 s limit and an empty answer. Before
# it, proof_room, with the proof's own sandbox size (podmode-cluster.sh
# sends no disk size: the API's default, 10 GB): with no room, the proof
# does not run, and a SKIP line says so after the room FAIL. The proof
# adds the sandbox namespace's PolicyEndpoints to
# evidence/policyendpoints.txt, masked, at each gateway check.
step_proof() {
  gate
  local out="$sd/evidence/proof.txt" rc=0 l passes fails skips np ps cpu=0.25 mem="${M4_PROOF_MEMORY_MB:-512}"
  local run=(env KUBECONFIG="$sd/kubeconfig" AEROL_PODCLUSTER_EKS=1 AEROL_PODCLUSTER_EKS_CLUSTER="$name" AEROL_NAMESPACE="$ns"
    AEROL_PODCLUSTER_RUNTIME=gvisor AEROL_PODCLUSTER_CPU="$cpu" AEROL_PODCLUSTER_MEMORY_MB="$mem"
    AEROL_PODCLUSTER_POLICY_FILE="$sd/evidence/policyendpoints.txt"
    AEROL_PODCLUSTER_PORT="${M4_PROOF_PORT:-21421}" AEROL_PODCLUSTER_CREATE_TIMEOUT=360
    AEROL_PODCLUSTER_QUOTA="quota=true cpu_cores=4 memory_mb=8192 memory_floor=off disk_floor=off"
    bash "$K8S/podmode-cluster.sh")
  if ! proof_room "$cpu" "$mem" 10; then
    result SKIP proof "podmode-cluster.sh did not run: no room for its sandboxes (the room line above says why)"
    record_machines "$sd/evidence/proof-machines.txt"
    return 0
  fi
  # A dry run prints the call where it can be seen, not into the evidence.
  [[ "$dry" == 1 ]] && { x "${run[@]}"; return 0; }
  # Masked as it is written, so its raw text never reaches the disk: a
  # kubectl error in it (a Forbidden one names the IAM role, and with it
  # the account) is part of the script's output. If the mask fails,
  # nothing of it is kept.
  { "${run[@]}" 2>&1 | masked > "$out"; ps=("${PIPESTATUS[@]}"); } || true
  rc="${ps[0]}"
  record_machines "$sd/evidence/proof-machines.txt"
  if [[ "${ps[1]:-1}" != 0 ]]; then
    : > "$out"
    result FAIL proof "podmode-cluster.sh exited $rc, and its output could not be masked, so none of it is kept"
    return 0
  fi
  # The proof always prints its steps. Nothing out of the mask (a perl that
  # exits 0 but writes nothing) would read as "0 steps passed" and pass.
  if [[ ! -s "$out" ]]; then
    result FAIL proof "podmode-cluster.sh exited $rc, and nothing came out of the mask, so there is nothing to check"
    return 0
  fi
  grep -E '^(PASS|FAIL|SKIP|NOT PROVEN|NOTE) ' "$out" | sed 's/^/proof: /' >&2 || true
  # One result line for each FAIL and each NOT PROVEN, so none hides
  # another; then the counts, SKIPs too. NOT PROVEN lines do not fail the
  # run. A SKIP is only ever behind a FAIL (podmode-cluster.sh's skip), so
  # a SKIP in a run that exited 0 is a FAIL here as well. So is a run with
  # no PASS at all: whatever it printed, no check was seen to pass. Each
  # NOTE (another pod the cut-off worker's cut reached) is an INFO line, so
  # the results say it too, not only proof.txt; it decides nothing.
  while IFS= read -r l; do result FAIL proof "${l#FAIL }"; done < <(grep '^FAIL ' "$out")
  while IFS= read -r l; do result NOT-PROVEN proof "${l#NOT PROVEN }"; done < <(grep '^NOT PROVEN ' "$out")
  while IFS= read -r l; do result INFO proof "${l#NOTE }"; done < <(grep '^NOTE ' "$out")
  passes="$(grep -c '^PASS ' "$out" || true)"
  fails="$(grep -c '^FAIL ' "$out" || true)"
  skips="$(grep -c '^SKIP ' "$out" || true)"
  np="$(grep -c '^NOT PROVEN ' "$out" || true)"
  if [[ "$rc" == 0 && "$skips" == 0 && "$passes" -gt 0 ]]; then result PASS proof "podmode-cluster.sh on EKS: $passes steps passed, $skips skipped, $np not proven"
  else result FAIL proof "podmode-cluster.sh exited $rc: $fails FAIL, $passes PASS, $skips SKIP, $np NOT PROVEN (each FAIL above; $out)"; fi
}

step_final() {
  gate
  verify final
  kr -n "$ns" get aerolcluster,aerolnodes -o wide > "$sd/evidence/final-nodes.txt" 2>&1 || true
  kr get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone > "$sd/evidence/final-machines.txt" 2>&1 || true
  [[ "$dry" == 1 ]] || { echo "--- results"; cat "$sd/m4.txt"; } | tee "$sd/evidence/summary.txt"
}

# --- the run's IDs, for the leak check ---------------------------------------------
# record_ids: adds to $sd/aws-ids.txt the ID of each machine the cluster
# names (its nodes' and NodeClaims' providerID), of each volume behind its
# PersistentVolumes (spec.csi.volumeHandle), and of each such machine's own
# volumes and network interfaces, read from EC2 while the machine runs (EC2
# no longer lists them for a terminated one). down's leak check asks EC2
# for each by ID (leak-check.sh --ids). EC2 answers an ask by ID whatever
# its managed-resource visibility; Auto Mode's machines are managed
# instances, which a filtered list leaves out by default. Called after
# every step and twice in down. Best effort: what one call cannot read, a
# later one adds.
record_ids() {
  [[ "$dry" == 1 ]] && { echo "dry-run: (record the run's machine, volume and network interface IDs in $sd/aws-ids.txt)" >&2; return 0; }
  local f="$sd/aws-ids.txt" kube aws_ids="" id before after
  touch "$f"
  ctx_ok || return 0
  # A cluster that does not answer must not hold up a step or down: the
  # read gives up after 60 s, and a later call adds what this one missed.
  if ! kube="$(kr get nodes,nodeclaims.karpenter.sh,pv --request-timeout=60s -o json 2>/dev/null |
      jq -r '.items[]? | (.spec.providerID?, .status.providerID?, .spec.csi.volumeHandle?) | strings' |
      sed -nE 's#^(aws:///[^/]+/)?((i|vol)-[0-9a-f]{8,17})$#\2#p')"; then
    say "ids: could not read all of the cluster's nodes, NodeClaims and volumes; the leak check has what was recorded before"
  fi
  while read -r id; do
    aws_ids+=" $(aws ec2 describe-instances --region us-east-1 --instance-ids "$id" \
      --query 'Reservations[].Instances[].[NetworkInterfaces[].NetworkInterfaceId, BlockDeviceMappings[].Ebs.VolumeId]' \
      --output text 2>/dev/null || true)"
  done < <(grep -E '^i-' <<<"$kube" | sort -u)
  before="$(($(wc -l < "$f")))"
  { cat "$f"; printf '%s\n' "$kube"; grep -oE '(eni|vol)-[0-9a-f]{8,17}' <<<"$aws_ids"; } |
    { grep -E '^(i|vol|eni)-[0-9a-f]{8,17}$' || true; } | sort -u > "$f.new"
  mv -f "$f.new" "$f"
  after="$(($(wc -l < "$f")))"
  [[ "$after" == "$before" ]] || say "ids: $((after - before)) more machine, volume or network interface IDs recorded for the leak check ($after in all)"
}

step_down() {
  same_account
  gw_keeper_stop
  # The machines and volumes the cluster names, before the chart and the
  # claims go.
  record_ids || true
  # The chart goes only from the run's own cluster: a kubeconfig that names
  # another context is never used (cluster.sh down still runs; it checks the
  # account and works from the run's Terraform state).
  if [[ "$dry" == 1 ]] || ctx_ok; then
    # stdout only to /dev/null: a dry run prints each call on stderr.
    hm uninstall "$release" -n "$ns" --wait --timeout 10m >/dev/null || true
    # The servers' volumes, while Auto Mode's disk driver still runs.
    k -n "$ns" delete pvc --all --wait=true --timeout=5m >/dev/null || true
    # The chart keeps the worker namespace on an uninstall (deleting it
    # would end every sandbox), and the worker pods in it, made by the
    # operator the uninstall just removed, carry karpenter.sh/do-not-disrupt.
    # Left there, they hold their machines, and deleting the NodePool
    # (cluster.sh down) waits on them. The run is over: they go now, with
    # the sandbox namespace and the run's own.
    k delete namespace "$workers" "$sns" m4-bench aerolvm-build --ignore-not-found --wait=true --timeout=10m >/dev/null || true
  fi
  # Again, right before the NodePool and the cluster go.
  record_ids || true
  # The NodePool and NodeClass go first (cluster.sh down, --auto-mode), so
  # EKS ends their machines before the cluster goes.
  x "$K8S/cluster.sh" down "$name"
  [[ "$dry" == 1 ]] || date +%s > "$sd/cost-end"
  # Anything of the run still in AWS, or a spend past the limit, fails the
  # run: a FAIL line now, and exit 6 once the steps are done (the run is
  # down, so it is not torn down again). The leak check exits 2 when it
  # could not run at all (an old AWS CLI, no working perl, an IDs file it
  # cannot read) and says why on stderr. That is a FAIL of its own, with its
  # reason (run_leak_check, leak_not_run): nothing was checked, so nothing
  # can be named as left.
  local leak_rc=0
  run_leak_check "$K8S/m1/leak-check.sh" --ids "$sd/aws-ids.txt" "$name" || leak_rc=$?
  if [[ "$leak_rc" == 2 ]]; then
    say "down: the leak check could not run; see $sd/leaks.err"
    result FAIL leak-check "$(leak_not_run)"
    down_failed=1
  elif [[ "$leak_rc" != 0 ]]; then
    say "down: something is left; see $sd/leaks.txt"
    result FAIL leak-check "something of $name is left in AWS: $(grep -Ev ': none$|^artifact bucket|^leak-check:' "$sd/leaks.txt" | head -5 | tr '\n' ';')"
    down_failed=1
  fi
  if ! cost_check down; then
    result FAIL cost "the run's spend passed \$${M4_COST_LIMIT:-5.5}; see $sd/cost.log"
    down_failed=1
  fi
}

# --- cost and results -------------------------------------------------------------
# cost_check <step>: the run's spend so far and its projection (cost.py
# --running), logged after every step. Past M4_COST_LIMIT it returns 4 and
# the run stops and tears down.
cost_check() {
  [[ "$dry" == 1 ]] && { echo "dry-run: (cost check after $1)" >&2; return 0; }
  echo "$1" >> "$sd/done-steps"
  local out rc=0
  out="$(python3 -I "$HERE/cost.py" --running --limit "${M4_COST_LIMIT:-5.5}" --types "$types" --max-cpu "$max_cpu" \
    --cell-start "$(cat "$sd/cost-start" 2>/dev/null || echo 0)" --cell-end "$(cat "$sd/cost-end" 2>/dev/null || echo 0)" \
    --done "$(paste -sd, "$sd/done-steps")" --plan "$(IFS=,; echo "${steps[*]}")")" || rc=$?
  say "after $1: $out"
  echo "$(date -u +%FT%TZ) after $1: $out" >> "$sd/cost.log"
  return "$rc"
}
stop_run() { # stop_run <why>: a FAIL line, then out; on_exit tears the run down
  say "STOP: $1"
  result FAIL run-stopped "$1"
  stop_teardown=1
  exit 5
}

# --- running steps ------------------------------------------------------------------
# As m1-eks.sh runs its own (its comments say why each part is so).
core=(up nodes build install)
checks=(verify n1 proof final)
check_pid=""
# run_check <step>: one check in a subshell of its own with errexit on, in
# the background with a wait (a signal here is handled at once), in a
# process group of its own (set -m) that stop_check ends whole.
run_check() {
  local s="$1" rc=0
  set +e
  set -m
  (
    set +m
    set -e
    trap check_exit EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    "step_$s"
  ) < /dev/null &
  check_pid=$!
  set +m
  wait "$check_pid"
  rc=$?
  check_pid=""
  set -e
  # Exit 2 is the gate's refusal: nothing more is read or changed.
  if [[ "$rc" == 2 ]]; then result FAIL "$s" "refused by the gate (see above)"
  elif [[ "$rc" != 0 ]]; then result FAIL "$s" "the step exited $rc"; m4_diag "$s"; fi
  return 0
}
# check_exit: a check's EXIT trap. It lifts the AerolVM cordons the check
# placed and did not lift (n1's), unless on_exit tears the run down next.
check_exit() {
  local rc=$?
  trap : INT TERM
  [[ -f "$sd/.teardown-next" ]] || lift_cordons || true
  exit "$rc"
}
kill_tree() {
  local kid
  for kid in $(pgrep -P "$1" 2>/dev/null || true); do kill_tree "$kid"; done
  kill -TERM "$1" 2>/dev/null || true
}
# stop_check: TERM, then CONT, to the running check's whole process group;
# its tree if it still runs after 5 s.
stop_check() {
  [[ -n "$check_pid" ]] || return 0
  local _
  if kill -0 "$check_pid" 2>/dev/null; then
    kill -TERM -- "-$check_pid" 2>/dev/null || kill -TERM "$check_pid" 2>/dev/null || true
    kill -CONT -- "-$check_pid" 2>/dev/null || kill -CONT "$check_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$check_pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$check_pid" 2>/dev/null; then kill_tree "$check_pid"; kill -CONT -- "-$check_pid" 2>/dev/null || true; fi
    wait "$check_pid" 2>/dev/null || true
  fi
  kill -TERM -- "-$check_pid" 2>/dev/null || true
  kill -CONT -- "-$check_pid" 2>/dev/null || true
  check_pid=""
}

steps=("$@")
# run_all is read here, at the top level: an EXIT trap's "$*" is the
# arguments of the function bash exits from, not the script's.
run_all=0
[[ "$*" == all ]] && run_all=1
[[ "$run_all" == 1 ]] && steps=("${core[@]}" "${checks[@]}" down)
for s in "${steps[@]}"; do
  case "$s" in
    estimate|up|nodes|build|install|verify|n1|proof|final|down|teardown) ;;
    *) bad "unknown step $s" ;;
  esac
done
# Auto Mode's machines are EC2 managed instances: the leak check after down
# sees them only on an AWS CLI new enough to ask EC2 for them. A run that
# makes a cluster checks that first, before it makes anything.
if [[ "$dry" != 1 && " ${steps[*]} " == *" up "* ]]; then
  "$K8S/m1/leak-check.sh" --cli-check || bad "the leak check after down needs a newer AWS CLI (above)"
fi
[[ "$dry" != 1 ]] || plan
torn=0
stop_teardown=0
# down_failed: down found something of the run left in AWS, could not
# check (the leak check did not run), or a spend past the limit (step_down).
down_failed=0
# results_from: how many lines the results file had before this run. The
# FAIL lines after them are this run's own; an earlier run of the name
# wrote the rest, and they do not decide this run's exit.
results_from=0
if [[ -f "$sd/m4.txt" ]]; then results_from="$(wc -l < "$sd/m4.txt" | tr -d ' ')"; fi
# verdict: set just before exit 7. A run that ends because a check FAILed
# ran every step it was asked for: not a reason to tear it down.
verdict=0
# on_exit: whatever ends the script (a failed core step, the cost limit,
# Ctrl-C, TERM, a closed terminal) tears the run down for `all` (and after
# stop_run, or with M4_TEARDOWN_ON_EXIT=1), unless M4_KEEP=1 or it is the
# verdict exit (7). Only a cluster this process made (made_here) or passed
# the gate for: never after a refused estimate, so an older cluster that
# used the name is not taken down.
on_exit() {
  local rc=$? teardown=0
  trap - EXIT
  trap '' INT TERM HUP
  if [[ "$rc" == 129 ]]; then exec > /dev/null 2>&1 < /dev/null || true; fi
  if [[ "$rc" != 0 && "$verdict" == 0 && ( "$run_all" == 1 || "$stop_teardown" == 1 || "${M4_TEARDOWN_ON_EXIT:-0}" == 1 ) &&
        "${M4_KEEP:-0}" != 1 && "$torn" == 0 && "$dry" != 1 && -f "$sd/terraform.tfstate" ]] &&
     [[ "$made_here" == 1 || ( "$refused" == 0 && "$gated" == 1 ) ]]; then
    teardown=1
    : > "$sd/.teardown-next"
  fi
  stop_check
  gw_keeper_stop
  if [[ "$teardown" == 1 ]]; then
    say "the run stopped (exit $rc): tearing $name down (M4_KEEP=1 keeps it)" || true
    # Credentials first, here in the foreground, where an MFA prompt can be
    # answered; then the teardown with no terminal (m1-lib.sh detach).
    [[ "$rc" == 129 ]] || refresh_credentials || true
    if ! teardown_detached env M4_TEARDOWN_ON_EXIT=0 M4_KIT_DIR="$HERE" "$BASH" "$SELF" "$name" teardown; then
      say "down did not finish: run ./m4-eks.sh $name down again, or ../reap.sh after the TTL" || true
    fi
  fi
  rm -f "$sd/.teardown-next"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
for s in "${steps[@]}"; do
  case "$s" in
    estimate|up|nodes|build|install) "step_$s" ;;
    down) step_down; torn=1 ;;
    teardown) m4_diag exit || true; step_down; torn=1 ;;
    # The API's port-forward keeper, from this (the main) shell, once the
    # gate passes: each check runs in a subshell, which must never own it.
    verify|n1|proof|final)
      if ( gate ) 2>/dev/null; then gated=1; gw_keeper_start; fi
      run_check "$s" ;;
  esac
  if [[ "$s" != down && "$s" != teardown && "$s" != estimate ]]; then
    cost_check "$s" || [[ "$dry" == 1 ]] || stop_run "the projected cost passed \$${M4_COST_LIMIT:-5.5} after $s"
    record_ids || true
  fi
done
# A leak or an overspend that down found fails the run, after it is down
# (torn=1, so on_exit does not tear it down again).
[[ "$down_failed" == 0 ]] || { say "the run is down, but down found a problem (FAIL lines in $sd/m4.txt)"; exit 6; }
# A check that FAILed fails the run too (exit 7), once every step asked
# for has run and, for `all`, the run is down: the FAIL lines in m4.txt
# say which. NOT-PROVEN lines do not. Only this run's lines count.
fails="$(tail -n "+$((results_from + 1))" "$sd/m4.txt" 2>/dev/null | grep -c '^FAIL ' || true)"
if [[ "${fails:-0}" != 0 ]]; then
  verdict=1
  say "$fails FAIL line(s) in $sd/m4.txt: the run fails (exit 7)"
  exit 7
fi
