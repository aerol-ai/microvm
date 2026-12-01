#!/bin/bash
# spa.sh: fckind's spa proof, sourced by userdata.sh for
# AEROL_FCKIND_PROOF=spa (m2/spa.sh's pod-m8i leg runs it) after
# scripts/k8s-dev.sh brought up single mode. It lives here, not in
# userdata.sh, because EC2 takes at most 16 KB of user data.
#
# The SP-A bench in the worker pod (M2 (a), plans/security-gaps-m1-m4.md
# §4.4): single mode with worker.firecracker on and its warm pool at 4 VMs
# per template, as the one-click EKS stack's NestedVirtSandboxes option sets
# them; spa-bench.py runs from a pod in the cluster (m2/spa-pod.sh), so its
# times have no port-forward in them. Its SPA lines come out as FCK SPA.
proof_spa() {
  local k="kubectl --context kind-aerolvm -n aerolvm" pod=aerolvm-0 rc
  helm --kube-context kind-aerolvm upgrade aerolvm charts/aerolvm -n aerolvm --reuse-values \
    --set worker.firecracker.enabled=true --set worker.firecracker.warmPool.depth=4 --set worker.diskFloorRatio=0 >/dev/null ||
    { say "helm upgrade with Firecracker and its warm pool failed"; return; }
  $k delete pod $pod --wait=true >/dev/null
  sleep 5
  if ! $k wait --for=condition=Ready pod/$pod --timeout=300s >/dev/null; then
    say "worker not ready:"; $k describe pod $pod | tail -15 | sed 's/^/FCK   /'
    $k logs $pod -c preflight 2>&1 | tail -10 | sed 's/^/FCK   preflight: /'
    $k logs $pod -c agent 2>&1 | tail -15 | sed 's/^/FCK   agent: /'
    return
  fi
  say "worker: $($k get pod $pod -o jsonpath='{range .spec.containers[?(@.name=="agent")].env[*]}{.name}={.value} {end}' | tr ' ' '\n' | grep -E '^SB_(ENABLE_FIRECRACKER|FIRECRACKER_VMM_POOL_[A-Z_]+)=' | tr '\n' ' ')"
  KUBECTL="kubectl --context kind-aerolvm" bash integration-tests/k8s/m2/spa-pod.sh --api http://aerolvm.aerolvm:21212 \
    --token aerolvm/aerolvm-api-token/SB_PAT_TOKEN --leg pod-m8i --depth 4 2>&1 | sed -u 's/^/FCK /'
  rc=${PIPESTATUS[0]}
  # The first warm spawn that failed, in short.
  $k logs $pod -c agent 2>&1 | grep -m1 'vmm pool: spawn failed' | grep -o 'error=.*' | cut -c1-400 | sed 's/^/FCK   warm spawn: /'
  [ "$rc" = 0 ] || spa_agent_log "$k" $pod
  if [ "$rc" = 0 ]; then say "RESULT PASS: SP-A in the worker pod"; else say "RESULT FAIL: SP-A in the worker pod"; fi
}

# spa_agent_log prints, after a failed verdict, what the agent logged about
# the warm pool and the toolbox calls: how many lines of each kind and the
# first two of each, so a run shows why without a second run (m2a-pod-1201b
# showed 0 warm hits and 15-30 s first execs, and its console said neither
# why). The span tells whether the log still covers the bench (kubelet
# rotates a container's log).
spa_agent_log() {
  local k="$1" pod="$2" log pat n
  log=$(mktemp)
  $k logs "$pod" -c agent --tail=-1 >"$log" 2>&1 || true
  say "agent log: $(wc -l <"$log" | tr -d ' ') lines, $(head -1 "$log" | grep -o 'time=[^ ]*' || echo 'time=?') to $(tail -1 "$log" | grep -o 'time=[^ ]*' || echo 'time=?')"
  for pat in 'firecracker vmm pool enabled' 'vmm pool depth capped' 'vmm pool: refill tick' 'vmm pool: slot loaded' \
    'vmm pool: spawn failed' 'refill skipped by tap capacity guard' 'warm pool hit' 'warm pool miss' 'warm pool skipped' \
    'private-range deny list' 'toolbox tcp reachable' 'toolbox tcp not reachable' 'toolbox proxy failed' \
    "read the TAP's MAC failed" 'post_resume send failed'; do
    n=$(grep -c -F -- "$pat" "$log" || true)
    say "agent log: ${n:-0} lines with \"$pat\""
    grep -F -- "$pat" "$log" | head -2 | cut -c1-300 | sed 's/^/FCK   /'
  done
  rm -f "$log"
}
