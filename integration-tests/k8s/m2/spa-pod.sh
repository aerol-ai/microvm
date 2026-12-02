#!/usr/bin/env bash
# spa-pod.sh: spike SP-A's bench (spa-bench.py) from a pod inside a
# Kubernetes cluster, against the AerolVM API there (M2 (a),
# plans/security-gaps-m1-m4.md §4.4). Run from inside the cluster, the
# times are the cluster's own, with no laptop link in them.
#
#   spa-pod.sh --api <URL> --token <namespace>/<secret>/<key>
#              [--samples 20] [--cycles 40] [--idle-cycles 20] [--depth 4]
#              [--leg <name>] [--namespace aerolvm-spa] [--timeout-min 90]
#              [--warm-only 1]
#
# One Job runs `spa-bench.py base` (cold creates, a template, creates from
# it, pause and resume of busy and idle VMs) and then `spa-bench.py warm`
# (creates from the warm VM pool). When it ends, this prints the bench's
# SPA lines and deletes the namespace it made. --warm-only 1 makes the base
# phase as small as the warm phase allows (one cold create, the template,
# one create from it, no pause/resume): fckind's spa proof uses it for its
# second pass (M2_SPA_AGENT_CPU_B).
#
# --api is the API as pods reach it: http://aerolvm.aerolvm:21212 for
# scripts/k8s-dev.sh's single mode, http://aerolvm-gateway.aerolvm-system:21212
# for cluster mode (the one-click EKS stack). --token names the Secret
# that holds the admin API token; the bench pod gets a copy as a file, and
# the token is never printed. KUBECTL is the kubectl command, with its
# context or kubeconfig (default: kubectl). It makes no AWS call.
#
# Exit: 0 when every verdict passes (the bench prints two: pause/resume
# and warm create); 1 when one fails or the Job does not finish; 2 on a bad
# argument; 3 when the only ones not PASS were skipped as asked (0 cycles).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
read -r -a kc <<<"${KUBECTL:-kubectl}"

die() { echo "spa-pod.sh: $*" >&2; exit 2; }
usage() { sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

api="" token="" samples=20 cycles=40 idle=20 depth=4 leg=pod ns=aerolvm-spa timeout_min=90 warm_only=0
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --api) api="$2" ;;
    --token) token="$2" ;;
    --samples) samples="$2" ;;
    --cycles) cycles="$2" ;;
    --idle-cycles) idle="$2" ;;
    --depth) depth="$2" ;;
    --leg) leg="$2" ;;
    --namespace) ns="$2" ;;
    --timeout-min) timeout_min="$2" ;;
    --warm-only) warm_only="$2" ;;
    *) die "unknown flag $1" ;;
  esac
  shift 2
done
[[ "$api" =~ ^https?://[a-z0-9.-]+(:[0-9]+)?$ ]] || die "--api wants http(s)://<host>[:<port>], got \"$api\""
IFS=/ read -r tns tname tkey <<<"$token"
[[ "$tns" =~ ^[a-z0-9-]+$ && "$tname" =~ ^[a-z0-9.-]+$ && "$tkey" =~ ^[A-Za-z0-9_.-]+$ ]] ||
  die "--token wants <namespace>/<secret>/<key>, got \"$token\""
for n in "$samples" "$cycles" "$idle" "$depth" "$timeout_min"; do
  [[ "$n" =~ ^[0-9]+$ ]] || die "--samples, --cycles, --idle-cycles, --depth and --timeout-min want whole numbers"
done
[[ "$leg" =~ ^[a-z0-9-]+$ ]] || die "--leg wants lower-case letters, digits and -"
[[ "$warm_only" =~ ^[01]$ ]] || die "--warm-only wants 0 or 1"
[[ "$ns" =~ ^[a-z0-9-]+$ ]] || die "--namespace wants a namespace name"

k() { "${kc[@]}" "$@"; }
cleanup() { k delete namespace "$ns" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }
trap cleanup EXIT

k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$ns" create configmap spa-bench --from-file=spa-bench.py="$here/spa-bench.py" --dry-run=client -o yaml | k apply -f - >/dev/null
# The token's Secret, copied as it is stored (base64): it never passes
# through this script's output.
k -n "$tns" get secret "$tname" -o json | NS="$ns" KEY="$tkey" python3 -I -c '
import json, os, sys
data = json.load(sys.stdin).get("data") or {}
if not data.get(os.environ["KEY"]):
    sys.exit("spa-pod.sh: the token Secret has no key " + os.environ["KEY"])
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                  "metadata": {"name": "spa-token", "namespace": os.environ["NS"]},
                  "data": {"pat": data[os.environ["KEY"]]}}))' | k apply -f - >/dev/null

args="--samples $samples --cycles $cycles --idle-cycles $idle --leg $leg --pat-file /token/pat"
# --warm-only 1: a base phase just big enough to make the template the
# warm phase reads.
base="$args"
[[ "$warm_only" == 1 ]] && base="--samples 1 --cycles 0 --idle-cycles 0 --leg $leg --pat-file /token/pat"
k apply -f - >/dev/null <<EOF
apiVersion: batch/v1
kind: Job
metadata: { name: spa-bench, namespace: $ns }
spec:
  backoffLimit: 0
  activeDeadlineSeconds: $((timeout_min * 60))
  template:
    metadata: { labels: { app: spa-bench } }
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      # fsGroup: the token Secret's files are owned by root; without it the
      # bench (uid 65532) cannot read its own token and exits at once.
      securityContext: { runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: bench
          image: public.ecr.aws/docker/library/python:3.12-slim
          # The warm phase reads the template the base phase made.
          command: [sh, -c, "python3 -I /bench/spa-bench.py base $base; python3 -I /bench/spa-bench.py warm $args --depth $depth"]
          env:
            - { name: SPA_API, value: "$api" }
            - { name: SPA_HOME, value: /work }
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
          resources:
            requests: { cpu: 100m, memory: 128Mi }
            limits: { cpu: "1", memory: 256Mi }
          volumeMounts:
            - { name: bench, mountPath: /bench, readOnly: true }
            - { name: token, mountPath: /token, readOnly: true }
            - { name: work, mountPath: /work }
      volumes:
        - { name: bench, configMap: { name: spa-bench } }
        - { name: token, secret: { secretName: spa-token, defaultMode: 0440 } }
        - { name: work, emptyDir: {} }
EOF
echo "SPA-POD bench Job started in namespace $ns against $api (leg $leg)"

# Done when the Job has succeeded or failed; the deadline above ends it.
state=""
for _ in $(seq 1 $((timeout_min * 6 + 30))); do
  state="$(k -n "$ns" get job spa-bench -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)"
  [[ "$state" == 1/* || "$state" == */1 ]] && break
  sleep 10
done
echo "SPA-POD Job ended (succeeded/failed: ${state:-unknown}) on node $(k -n "$ns" get pods -l app=spa-bench -o jsonpath='{.items[0].spec.nodeName}' 2>/dev/null || echo unknown)"
logs="$(k -n "$ns" logs job/spa-bench --tail=-1 2>/dev/null || true)"
if ! grep '^SPA ' <<<"$logs"; then
  echo "SPA-POD the bench printed no SPA lines; its last lines:"
  # The bench never prints the token; its last lines say why it stopped.
  tail -15 <<<"$logs" | sed 's/^/SPA-POD   /'
fi
verdicts="$(grep -c '^SPA VERDICT ' <<<"$logs" || true)"
failed="$(grep '^SPA VERDICT ' <<<"$logs" | grep -vc -- '-> PASS$' || true)"
skipped="$(grep '^SPA VERDICT ' <<<"$logs" | grep -c -- '-> SKIPPED$' || true)"
if [[ "$verdicts" -ge 2 && "$failed" -eq 0 ]]; then
  echo "SPA-POD PASS: $verdicts verdicts, all PASS"
  exit 0
fi
if [[ "$verdicts" -ge 2 && "$failed" -eq "$skipped" ]]; then
  echo "SPA-POD SKIPPED: $verdicts verdicts, $skipped not run as asked, none failed"
  exit 3
fi
echo "SPA-POD FAIL: $verdicts verdicts, $failed not PASS"
exit 1
