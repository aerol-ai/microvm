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
  local k="kubectl --context kind-aerolvm -n aerolvm" pod=aerolvm-0 rc samples cycles idle agent_b
  spa_settings
  helm --kube-context kind-aerolvm upgrade aerolvm charts/aerolvm -n aerolvm --reuse-values \
    --set worker.firecracker.enabled=true --set worker.firecracker.warmPool.depth=4 --set worker.diskFloorRatio=0 >/dev/null ||
    { say "helm upgrade with Firecracker and its warm pool failed"; return; }
  spa_restart "$k" $pod || return
  say "worker: $($k get pod $pod -o jsonpath='{range .spec.containers[?(@.name=="agent")].env[*]}{.name}={.value} {end}' | tr ' ' '\n' | grep -E '^SB_(ENABLE_FIRECRACKER|FIRECRACKER_VMM_POOL_[A-Z_]+)=' | tr '\n' ' ')"
  local cpu0a cpu0r
  cpu0a=$(spa_cpu "$k" $pod agent) cpu0r=$(spa_cpu "$k" $pod runtime)
  KUBECTL="kubectl --context kind-aerolvm" bash integration-tests/k8s/m2/spa-pod.sh --api http://aerolvm.aerolvm:21212 \
    --token aerolvm/aerolvm-api-token/SB_PAT_TOKEN --leg pod-m8i --depth 4 \
    --samples "$samples" --cycles "$cycles" --idle-cycles "$idle" 2>&1 | sed -u 's/^/FCK /'
  rc=${PIPESTATUS[0]}
  say "cpu agent over the bench: $(spa_cpu_delta "$cpu0a" "$(spa_cpu "$k" $pod agent)")"
  say "cpu runtime over the bench: $(spa_cpu_delta "$cpu0r" "$(spa_cpu "$k" $pod runtime)")"
  # The first warm spawn that failed, in short.
  $k logs $pod -c agent 2>&1 | grep -m1 'vmm pool: spawn failed' | grep -o 'error=.*' | cut -c1-400 | sed 's/^/FCK   warm spawn: /'
  spa_cgroup "$k" $pod
  # 3: the only verdicts not PASS were checks skipped as asked (0 cycles);
  # nothing failed, so no agent log.
  [ "$rc" = 0 ] || [ "$rc" = 3 ] || spa_agent_log "$k" $pod
  case $rc in
    0) say "RESULT PASS: SP-A in the worker pod" ;;
    3) say "RESULT SKIPPED: SP-A in the worker pod ran with a check skipped as asked; read each VERDICT line" ;;
    *) say "RESULT FAIL: SP-A in the worker pod" ;;
  esac
  [ -z "$agent_b" ] || spa_pass_b "$k" $pod
}

# spa_settings reads M2_SPA ("samples cycles idle-cycles [agent-cpu-B]",
# from m2/spa.sh through the user data) into samples, cycles, idle and
# agent_b; a value that is not one keeps its default (20, 40, 20, off).
spa_settings() {
  local a b c d
  read -r a b c d <<<"${M2_SPA:-}"
  samples=20 cycles=40 idle=20 agent_b=
  [[ "$a" =~ ^[0-9]+$ ]] && samples=$a
  [[ "$b" =~ ^[0-9]+$ ]] && cycles=$b
  [[ "$c" =~ ^[0-9]+$ ]] && idle=$c
  [[ "$d" =~ ^([1-9][0-9]?|[1-9][0-9]{2,4}m)$ ]] && agent_b=$d
  say "spa settings: samples $samples, cycles $cycles busy + $idle idle${agent_b:+, B pass with agent cpu $agent_b}"
}

# spa_restart makes the worker pod again from its template and waits for
# it; on a worker that never gets ready it prints why and fails.
spa_restart() {
  local k="$1" pod="$2"
  $k delete pod "$pod" --wait=true >/dev/null
  sleep 5
  if ! $k wait --for=condition=Ready "pod/$pod" --timeout=300s >/dev/null; then
    say "worker not ready:"; $k describe pod "$pod" | tail -15 | sed 's/^/FCK   /'
    $k logs "$pod" -c preflight 2>&1 | tail -10 | sed 's/^/FCK   preflight: /'
    $k logs "$pod" -c agent 2>&1 | tail -15 | sed 's/^/FCK   agent: /'
    return 1
  fi
}

# spa_pass_b is the B pass (M2_SPA_AGENT_CPU_B): the agent at agent_b CPUs,
# requests equal to limits as the chart keeps them (memory as it was), the
# worker made again, and the same bench as the graded pass, in the same
# order (spa-pod.sh with the same samples and cycles: cold and template
# creates, pause/resume, then the warm creates). So the two warm results
# differ in the CPU limit, not in what ran before them. It used to run
# only a small base phase on the new worker, with no pause/resume: that
# compared a 2-CPU warm phase on a fresh worker with a 500m one after 60
# pause/resume cycles, which fill the agent's memory with snapshot pages
# and push its store WAL out of the page cache (m2e-1210a: each graded
# warm create then made about 47 disk reads). Every line it prints starts "FCK SPA B
# agent_cpu=<n>" or "FCK SPA-POD B": evidence for the CPU-limit question,
# which verdict.py never grades (it reads "FCK SPA VERDICT" lines). Its Job
# gets the minutes left before the machine's own power-off
# (spa_minutes_left), so a B pass that hangs cannot cost the graded pass
# its verdict; with under 15 left it does not run, and says so.
spa_pass_b() {
  local k="$1" pod="$2" tag="SPA B agent_cpu=$agent_b" c0a c0r left
  left=$(spa_minutes_left)
  if [ "$left" -lt 15 ]; then
    say "$tag: not run: $left minutes left before this machine powers off, too few for the same bench as the graded pass"
    return
  fi
  if ! helm --kube-context kind-aerolvm upgrade aerolvm charts/aerolvm -n aerolvm --reuse-values \
    --set worker.agent.resources.requests.cpu="$agent_b" --set worker.agent.resources.limits.cpu="$agent_b" >/dev/null; then
    say "$tag: helm upgrade failed"; return
  fi
  spa_restart "$k" "$pod" || { say "$tag: worker not ready"; return; }
  say "$tag: agent cpu limit now $($k get pod "$pod" -o jsonpath='{.spec.containers[?(@.name=="agent")].resources.limits.cpu}')"
  c0a=$(spa_cpu "$k" "$pod" agent) c0r=$(spa_cpu "$k" "$pod" runtime)
  KUBECTL="kubectl --context kind-aerolvm" bash integration-tests/k8s/m2/spa-pod.sh --api http://aerolvm.aerolvm:21212 \
    --token aerolvm/aerolvm-api-token/SB_PAT_TOKEN --leg pod-m8i-b --depth 4 --samples "$samples" --cycles "$cycles" --idle-cycles "$idle" \
    --namespace aerolvm-spa-b --timeout-min "$left" 2>&1 | sed -u -e "s/^SPA-POD /SPA-POD B /" -e "s/^SPA /$tag /" -e 's/^/FCK /'
  say "$tag: cpu agent over the bench: $(spa_cpu_delta "$c0a" "$(spa_cpu "$k" "$pod" agent)")"
  say "$tag: cpu runtime over the bench: $(spa_cpu_delta "$c0r" "$(spa_cpu "$k" "$pod" runtime)")"
}

# spa_minutes_left prints how many minutes the B pass's Job may take: the
# 100 minutes userdata.sh gives the machine (its shutdown -h +100, set
# about a minute after boot) less the uptime, less 10 for the rest of the
# proof (the Job's end and logs, the CPU lines, DONE and the 180 s the
# console needs after it), at most spa-pod.sh's own 90. Uptime is a little
# more than the time since the shutdown was set, so this errs short. With
# no uptime to read, 20, the B pass's old fixed cap.
spa_minutes_left() {
  local f="${SPA_UPTIME_FILE:-/proc/uptime}"
  [ -r "$f" ] || { echo 20; return; }
  awk 'NR == 1 { m = 100 - int($1 / 60) - 10; if (m > 90) m = 90; if (m < 0) m = 0; print m; found = 1 }
    END { if (!found) print 20 }' "$f"
}

# spa_cpu prints a worker pod container's CPU limit and counters, read from
# the kind node's cgroup files (one way for every container, and no process
# exec'd into the container it measures):
# "max=<quota>/<period> usage_usec=N nr_periods=N nr_throttled=N
# throttled_usec=N", or "unknown". The chart caps the agent (sandboxd) at
# worker.agent.resources (500m by default), a host install not at all: the
# warm claim's untimed part was ~46 ms in a pod and ~9 ms on a host (M2
# (a), m2a-pod-1202), and throttling is the first thing to rule in or out.
# The container's own group is the one directory named for its ID: the
# runtime container's has groups under it (supervisor/, sandboxes/), whose
# cpu.stat a search by path could take instead.
spa_cpu() {
  local k="$1" pod="$2" c="$3" id
  id=$($k get pod "$pod" -o jsonpath="{.status.containerStatuses[?(@.name==\"$c\")].containerID}" 2>/dev/null)
  id=${id#*://}
  [[ "$id" =~ ^[0-9a-f]{12,64}$ ]] || { echo unknown; return; }
  docker exec "${SPA_KIND_NODE:-aerolvm-control-plane}" sh -c '
    d=$(find /sys/fs/cgroup -type d -name "*$1*" -print -quit 2>/dev/null)
    [ -n "$d" ] && [ -f "$d/cpu.stat" ] || { echo unknown; exit 0; }
    printf "max=%s " "$(tr " " / <"$d/cpu.max")"
    grep -E "^(usage_usec|nr_periods|nr_throttled|throttled_usec) " "$d/cpu.stat" | tr " " = | tr "\n" " "
    echo' sh "$id" 2>/dev/null || echo unknown
}

# spa_cpu_delta prints the second spa_cpu reading less the first: the limit
# and how much the container ran and was throttled in between.
spa_cpu_delta() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    if (a == "unknown" || b == "unknown" || a == "" || b == "") { print "unknown"; exit }
    n = split(a, x, " "); for (i = 1; i <= n; i++) { split(x[i], kv, "="); before[kv[1]] = kv[2] }
    n = split(b, y, " "); out = ""
    for (i = 1; i <= n; i++) {
      split(y[i], kv, "=")
      if (kv[1] == "max") out = out "max=" kv[2]
      else out = out " " kv[1] "=" (kv[2] - before[kv[1]])
    }
    print out
  }'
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

# spa_cgroup prints, after the bench, what a VM's move between cgroups costs
# depends on (a warm claim moves its VM from the slot's group to the
# sandbox's): the cgroup2 mount on the kind node and in the worker pod
# (without favordynmods, each write to cgroup.procs waits out an RCU grace
# period), and the VMs' cgroup in the pod: its groups, the VM processes in
# them, and the live and dying groups under it (cgroup.stat).
spa_cgroup() {
  local k="$1" pod="$2" line
  line=$(docker exec aerolvm-control-plane awk '$5 == "/sys/fs/cgroup"' /proc/self/mountinfo 2>&1 | head -1)
  say "cgroup2 on the node: ${line:-not found}; favordynmods: $(grep -q favordynmods <<<"$line" && echo on || echo off)"
  line=$($k exec "$pod" -c agent -- cat /proc/self/mountinfo 2>&1 | awk '$5 == "/sys/fs/cgroup"' | head -1)
  say "cgroup2 in the pod: ${line:-not found}"
  # shellcheck disable=SC2016 # expanded by the pod's shell
  $k exec "$pod" -c agent -- sh -c 'for d in $(find /sys/fs/cgroup -maxdepth 6 -type d -name aerolvm-vmm 2>/dev/null); do
      n=0; p=0
      for c in "$d"/*/; do [ -f "${c}cgroup.procs" ] || continue; n=$((n+1)); p=$((p+$(wc -l <"${c}cgroup.procs"))); done
      echo "$d: $n groups, $p VM processes, $(grep -E "^nr_(dying_)?descendants" "$d/cgroup.stat" | tr "\n" " ")"
    done' 2>&1 | head -4 | sed 's/^/FCK   VMs cgroup after the bench: /'
}
