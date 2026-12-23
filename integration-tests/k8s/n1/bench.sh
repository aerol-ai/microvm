#!/bin/bash
# bench.sh: N1's measurements, run inside the cluster (pod n1-bench) so both
# systems are timed from the same place. Prints "N1 ..." lines.
#   bench.sh as-cold|as-warm|as-burst|av-cold|av-warm|av-burst [n]
#   bench.sh as-image|av-image <n> <image>   cold creates of another image
#   bench.sh as-exec|av-exec <n>             one command's round trip
#   bench.sh as-fill|av-fill <max>           sandboxes until the machine is full
#   bench.sh pm-cold|pm-warm|pm-burst|pm-exec [n] [image]
#                                            AerolVM in pod mode (below)
#
# The pm-* phases time AerolVM installed with install.mode: pod (the M4 kit,
# m4/m4-eks.sh n1): each sandbox is a pod on a RuntimeClass, here the one
# the install maps PM_RUNTIME (gvisor) to, such as EKS Auto Mode's
# isolated-sandbox. Through AV_URL with AV_TOKEN, like the av-* phases.
#   pm-cold   creates that never use the warm pool: each gives a command,
#             and a parked pod has none (kubepod warmSkipReason), so the
#             pool neither serves nor learns them. PM_COLD_CPU (1) CPUs,
#             PM_MEMORY_MB (512). Kubernetes writes are counted in
#             WATCH_NS (the sandbox namespace), as for av-cold.
#   pm-warm   creates the warm pool may serve: no command, 0.25 CPU, 256 MB.
#             The first, untimed, teaches the pool this image and size.
#             Until n creates came from the pool (at most 3n): a create the
#             pool served is "pm-warm", any other "pm-warm-miss", with the
#             worker's own word (Server-Timing kubepod_pool) on its N1T line.
#   pm-burst  n creates at once, warm-pool shaped; the total and p50.
#   pm-exec   one command's round trip in one sandbox, n times.
# Each create prints "N1 <label> <i>: <ms> ms" (-1 when it failed) and an
# "N1T" line with the code, id, when it was asked for and answered (t0, t1,
# Unix ms) and the Server-Timing header. pm-cold, pm-warm and pm-burst also
# split the phase's writes into AerolVM's own and Kubernetes' (pm_writes),
# and print each new pod's times (N1P) and each unusual event (N1E).
set -uo pipefail
phase="$1"; n="${2:-10}"; image="${3:-public.ecr.aws/docker/library/alpine:3.20}"
now() { date +%s%3N; }
[[ -x /usr/local/bin/kubectl ]] || {
  dnf -y -q install jq findutils >/dev/null 2>&1
  curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
  chmod +x /usr/local/bin/kubectl
}
k() { kubectl -n n1 "$@"; }

# Writes to the Kubernetes API during a phase: every ADDED/MODIFIED/DELETED
# event a watch sees is one write (etcd) of that object. In every
# namespace, or only WATCH_NS when it is set (the pm-* phases' bench pod may
# read its sandbox namespace alone).
watch_start() {
  rm -f /tmp/w.*
  local r scope=(-A)
  [[ -n "${WATCH_NS:-}" ]] && scope=(-n "$WATCH_NS")
  for r in "$@"; do
    kubectl get "$r" "${scope[@]}" --watch-only --output-watch-events -o name > "/tmp/w.${r//\//_}" 2>/dev/null &
  done
  sleep 3
}
watch_stop() {
  sleep 3
  kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
  local total=0 f c
  for f in /tmp/w.*; do c=$(wc -l < "$f"); total=$((total + c)); echo "N1 $phase writes ${f#/tmp/w.}: $c"; done
  echo "N1 $phase writes total: $total"
}

# The pm-* phases' watch: as watch_start and watch_stop (the same counts,
# from the same watch events), but each event is kept whole, so
# pm_writes can say whose writes they were. Through the API's own watch
# (kubectl get --raw), one JSON event a line, in WATCH_NS (the sandbox
# namespace), from the moment it starts: from the resourceVersion of a
# list. With none (the list failed), no watch: one from no resourceVersion
# would first replay every object already there as ADDED, and count them
# as this phase's writes. pm_writes then says the writes were not counted.
pm_watch_start() {
  rm -f /tmp/pw.*
  local r rv
  for r in pods events; do
    rv="$(kubectl get --raw "/api/v1/namespaces/$WATCH_NS/$r?limit=1" | jq -r '.metadata.resourceVersion // empty' 2>/dev/null)"
    if [[ -z "$rv" ]]; then
      echo "N1 $phase warning: no resourceVersion for $r, so no watch of them"
      continue
    fi
    kubectl get --raw "/api/v1/namespaces/$WATCH_NS/$r?watch=true&resourceVersion=$rv" > "/tmp/pw.$r" 2>/dev/null &
  done
  sleep 3
}
pm_watch_stop() {
  sleep 3
  # shellcheck disable=SC2046 # the watches' PIDs, one a word
  kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
  pm_writes /tmp/pw.pods /tmp/pw.events
}
# pm_writes <pod events> <event events>: one write is one watch event
# (ADDED, MODIFIED or DELETED). AerolVM's own are each pod it made (ADDED)
# and each pod whose delete it asked for (a deletionTimestamp, once a
# pod); its driver makes no other write (kubepod Client: CreatePod,
# DeletePod). The rest are Kubernetes': the scheduler binding each pod to
# a machine, the kubelets' status updates, the API server's final removal,
# and every event (AerolVM writes none). Then, per pod made in the phase,
# when it was made, scheduled and ready, and on which machine (N1P); and
# each event that is not a pod's usual path, such as FailedScheduling or
# Nominated (N1E, 40 at most). An N1E line is masked (each 12-digit number
# as <account>) before its message is cut: a Failed or BackOff event names
# the toolbox image, and its ECR address starts with the account ID. With
# no watch file (pm_watch_start found no resourceVersion), the phase's
# writes were not counted: it says so, and prints no 0s.
pm_writes() {
  local pods events
  if [[ ! -f "$1" || ! -f "$2" ]]; then
    echo "N1 $phase writes not counted: no watch of pods and events (see the warning above)"
    return 0
  fi
  pods="$(jq -c -R 'fromjson? | select(.type == "ADDED" or .type == "MODIFIED" or .type == "DELETED")' "$1" 2>/dev/null)"
  events="$(jq -c -R 'fromjson? | select(.type == "ADDED" or .type == "MODIFIED" or .type == "DELETED")' "$2" 2>/dev/null)"
  printf '%s\n' "$pods" | jq -s -r --arg ph "$phase" --argjson ne "$(printf '%s\n' "$events" | jq -s length)" '
    (map(select(.type == "ADDED")) | length) as $c
    | (map(select(.object.metadata.deletionTimestamp)) | map(.object.metadata.uid) | unique | length) as $d
    | (group_by(.object.metadata.uid) | map(select((.[0].object.spec.nodeName | not) and any(.[]; .object.spec.nodeName))) | length) as $b
    | "N1 \($ph) writes pods: \(length)",
      "N1 \($ph) writes events: \($ne)",
      "N1 \($ph) writes total: \(length + $ne)",
      "N1 \($ph) writes by aerolvm: \($c + $d) (pod creates \($c), pod deletes \($d))",
      "N1 \($ph) writes by kubernetes: \(length - $c - $d + $ne) (scheduler binds \($b), other pod writes \(length - $c - $d - $b), events \($ne))",
      (group_by(.object.metadata.uid)[]
        | select(any(.[]; .type == "ADDED"))
        | map(.object) as $o
        | ([$o[].status.conditions // [] | .[] | select(.type == "PodScheduled" and .status == "True") | .lastTransitionTime] | first // "-") as $s
        | ([$o[].status.conditions // [] | .[] | select(.type == "Ready" and .status == "True") | .lastTransitionTime] | first // "-") as $r
        | "N1P \($ph) \($o[0].metadata.name) created=\($o[0].metadata.creationTimestamp) scheduled=\($s) ready=\($r) node=\([$o[].spec.nodeName // empty] | first // "-")")'
  printf '%s\n' "$events" | jq -s -r --arg ph "$phase" '
    def mask: gsub("(?<![0-9])[0-9]{12}(?![0-9])"; "<account>");
    map(.object) as $e
    | "N1 \($ph) event writes by reason: " + ($e | group_by((.reportingComponent // .source.component // "-") + "/" + (.reason // "-"))
        | map("\(.[0].reportingComponent // .[0].source.component // "-")/\(.[0].reason // "-")=\(length)") | join(" ")
        | if . == "" then "none" else . end),
      ($e | group_by(.metadata.uid) | map(last)
        | map(select(.reason | IN("Scheduled", "Pulling", "Pulled", "Created", "Started", "Killing") | not))
        | limit(40; .[])
        | "N1E \($ph) \(.reason) \(.involvedObject.name) first=\(.firstTimestamp // .eventTime // "-") last=\(.lastTimestamp // .series.lastObservedTime // "-") count=\(.count // .series.count // 1) \((.message // "") | gsub("\n"; " ") | mask | .[0:160])" | mask)'
}

sandbox_yaml() {
  cat <<Y
apiVersion: agents.x-k8s.io/v1beta1
kind: Sandbox
metadata: { name: $1, namespace: n1 }
spec:
  podTemplate:
    spec:
      runtimeClassName: gvisor
      containers:
        - name: sandbox
          image: ${2:-public.ecr.aws/docker/library/alpine:3.20}
          command: ["sleep", "infinity"]
          resources:
            requests: { cpu: 100m, memory: 64Mi }
            limits: { cpu: 100m, memory: 64Mi }
Y
}
claim_yaml() {
  cat <<Y
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: { name: $1, namespace: n1, labels: { n1: "$2" } }
spec:
  warmPoolRef: { name: n1-pool }
Y
}
pool_ready() {
  local want="$1" r
  for _ in $(seq 1 120); do
    r="$(k get sandboxwarmpool n1-pool -o jsonpath='{.status.readyReplicas}' 2>/dev/null)"
    [[ "${r:-0}" -ge "$want" ]] && return 0
    sleep 2
  done
  echo "N1 $phase warning: pool not ready ($r of $want)"
}
av() {
  local route="$1"; shift
  curl -fsS --max-time 120 -H "Authorization: Bearer $AV_TOKEN" -H 'Content-Type: application/json' "$AV_URL$route" "$@"
}
av_create() { av /v1/sandboxes -X POST -d "{\"image\":\"${1:-public.ecr.aws/docker/library/alpine:3.20}\",\"runtime\":\"gvisor\",\"cpu\":0.1,\"memory_mb\":64}" | jq -r '.id // empty'; }
# sandbox_pod <sandbox>: the pod agent-sandbox made for it.
sandbox_pod() {
  k get pods -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.ownerReferences[0].name}{"\n"}{end}' | awk -v s="$1" '$2 == s {print $1; exit}'
}

# --- pod mode (pm-*) ---------------------------------------------------------
# pm_body <cpu> <memory MB> [command as JSON]: a create's body.
pm_body() {
  printf '{"image":"%s","runtime":"%s","cpu":%s,"memory_mb":%s%s}' "$image" "${PM_RUNTIME:-gvisor}" "$1" "$2" "${3:+,\"container_command\":$3}"
}
pm_last="" pm_id=""
# pm_one <label> <i> <body> [keep]: one create, timed from this pod, then
# its delete (not timed) unless keep. Sets pm_id, and pm_last to the
# worker's word on the warm pool: hit, miss, claim_failed, adopt_failed, or
# none (the create never asked the pool).
pm_one() {
  local label="$1" i="$2" hdr out code st t0 t1 ms=-1
  hdr="$(mktemp)"
  t0=$(now)
  out="$(curl -sS --max-time 300 -D "$hdr" -o - -w '\n%{http_code}' -X POST -H "Authorization: Bearer $AV_TOKEN" \
    -H 'Content-Type: application/json' -d "$3" "$AV_URL/v1/sandboxes" 2>/dev/null)"
  t1=$(now)
  code="${out##*$'\n'}"
  pm_id="$(jq -r '.id // empty' <<<"${out%$'\n'*}" 2>/dev/null)"
  st="$(grep -i '^server-timing:' "$hdr" | tr -d '\r' | sed 's/^[Ss]erver-[Tt]iming: *//' | tr '\n' ',')"
  rm -f "$hdr"
  pm_last="$(grep -o 'kubepod_pool;[^,]*desc=[a-z_]*' <<<"$st" | head -1 | sed 's/.*desc=//')"
  pm_last="${pm_last:-none}"
  [[ "$label" == pm-warm && "$pm_last" != hit ]] && label=pm-warm-miss
  [[ -n "$pm_id" && ( "$code" == 200 || "$code" == 201 ) ]] && ms=$(( t1 - t0 ))
  echo "N1 $label $i: $ms ms"
  # t0 and t1: when it was asked for and answered (Unix ms), to set beside
  # the pods' and NodeClaims' own times (pm_watch_stop, m4-eks.sh).
  echo "N1T $label $i code=$code id=${pm_id:-none} pool=$pm_last t0=$t0 t1=$t1 $st"
  if [[ -z "${4:-}" && -n "$pm_id" ]]; then av "/v1/sandboxes/$pm_id" -X DELETE >/dev/null 2>&1; fi
  return 0
}

case "$phase" in
  as-cold)
    sandbox_yaml n1-prime | k apply -f - >/dev/null; k wait --for=condition=Ready sandbox/n1-prime --timeout=300s >/dev/null; k delete sandbox n1-prime --wait=false >/dev/null
    watch_start sandboxes.agents.x-k8s.io pods events
    for i in $(seq 1 "$n"); do
      t0=$(now); sandbox_yaml "n1-cold-$i" | k apply -f - >/dev/null
      k wait --for=condition=Ready "sandbox/n1-cold-$i" --timeout=300s >/dev/null && t1=$(now) || t1=0
      echo "N1 as-cold $i: $(( t1 > 0 ? t1 - t0 : -1 )) ms"
      k delete sandbox "n1-cold-$i" --wait=false >/dev/null
    done
    watch_stop ;;
  as-warm)
    for i in $(seq 1 "$n"); do
      pool_ready 5
      t0=$(now); claim_yaml "n1-warm-$i" warm | k apply -f - >/dev/null
      k wait --for=condition=Ready "sandboxclaim/n1-warm-$i" --timeout=300s >/dev/null && t1=$(now) || t1=0
      echo "N1 as-warm $i: $(( t1 > 0 ? t1 - t0 : -1 )) ms"
    done
    k delete sandboxclaim -l n1=warm --wait=false >/dev/null ;;
  as-burst)
    pool_ready 5
    t0=$(now)
    for i in $(seq 1 "$n"); do claim_yaml "n1-burst-$i" burst; echo ---; done | k apply -f - >/dev/null
    k wait --for=condition=Ready sandboxclaim -l n1=burst --timeout=600s >/dev/null; t1=$(now)
    # Only the total: a claim served from the pool keeps its sandbox's Ready
    # time from when it joined the pool, so per-claim times read negative.
    echo "N1 as-burst all $n ready in $(( t1 - t0 )) ms (pool of 5)"
    k delete sandboxclaim -l n1=burst --wait=false >/dev/null ;;
  av-cold|av-warm)
    id="$(av_create)"; [[ -n "$id" ]] && av "/v1/sandboxes/$id" -X DELETE >/dev/null
    [[ "$phase" == av-warm ]] && sleep 20
    [[ "$phase" == av-cold ]] && watch_start pods events
    for i in $(seq 1 "$n"); do
      t0=$(now); id="$(av_create)"; t1=$(now)
      echo "N1 $phase $i: $([[ -n "$id" ]] && echo $(( t1 - t0 )) || echo -1) ms"
      [[ -n "$id" ]] && av "/v1/sandboxes/$id" -X DELETE >/dev/null
      [[ "$phase" == av-warm ]] && sleep 5
    done
    [[ "$phase" == av-cold ]] && watch_stop ;;
  av-burst)
    sleep 20
    t0=$(now)
    seq 1 "$n" | xargs -P "$n" -I{} bash -c 'a=$(date +%s%3N); curl -fsS --max-time 120 -o /dev/null -H "Authorization: Bearer $AV_TOKEN" -H "Content-Type: application/json" -d "{\"image\":\"public.ecr.aws/docker/library/alpine:3.20\",\"runtime\":\"gvisor\",\"cpu\":0.1,\"memory_mb\":64}" "$AV_URL/v1/sandboxes" && echo $(( $(date +%s%3N) - a ))' > /tmp/burst.txt
    t1=$(now)
    sort -n /tmp/burst.txt | awk -v n="$n" -v tot=$(( t1 - t0 )) '{a[NR]=$1} END {print "N1 av-burst " NR " of " n " created in " tot " ms; per create ms: min " a[1] " p50 " a[int(NR/2)+1] " max " a[NR]}' ;;
  as-image)
    label="as-image($image)"
    sandbox_yaml n1-img-prime "$image" | k apply -f - >/dev/null; k wait --for=condition=Ready sandbox/n1-img-prime --timeout=300s >/dev/null; k delete sandbox n1-img-prime --wait=false >/dev/null
    for i in $(seq 1 "$n"); do
      t0=$(now); sandbox_yaml "n1-img-$i" "$image" | k apply -f - >/dev/null
      k wait --for=condition=Ready "sandbox/n1-img-$i" --timeout=300s >/dev/null && t1=$(now) || t1=0
      echo "N1 $label $i: $(( t1 > 0 ? t1 - t0 : -1 )) ms"
      k delete sandbox "n1-img-$i" --wait=false >/dev/null
    done ;;
  av-image)
    label="av-image($image)"
    id="$(av_create "$image")"; [[ -n "$id" ]] && av "/v1/sandboxes/$id" -X DELETE >/dev/null
    for i in $(seq 1 "$n"); do
      t0=$(now); id="$(av_create "$image")"; t1=$(now)
      echo "N1 $label $i: $([[ -n "$id" ]] && echo $(( t1 - t0 )) || echo -1) ms"
      [[ -n "$id" ]] && av "/v1/sandboxes/$id" -X DELETE >/dev/null
    done ;;
  as-exec)
    # agent-sandbox has no command API for a plain image: kubectl exec is
    # how a client runs one.
    sandbox_yaml n1-exec | k apply -f - >/dev/null; k wait --for=condition=Ready sandbox/n1-exec --timeout=300s >/dev/null
    pod="$(sandbox_pod n1-exec)"
    for i in $(seq 1 "$n"); do
      t0=$(now); out="$(k exec "$pod" -- echo hi 2>/dev/null)"; t1=$(now)
      echo "N1 as-exec $i: $([[ "$out" == hi ]] && echo $(( t1 - t0 )) || echo -1) ms"
    done
    k delete sandbox n1-exec --wait=false >/dev/null ;;
  av-exec)
    id="$(av_create)"
    for i in $(seq 1 "$n"); do
      t0=$(now); out="$(av "/v1/sandboxes/$id/toolbox/process/execute" -X POST -d '{"command":"echo hi"}' | jq -r '.stdout // empty' | tr -d '\n')"; t1=$(now)
      echo "N1 av-exec $i: $([[ "$out" == hi ]] && echo $(( t1 - t0 )) || echo -1) ms"
    done
    av "/v1/sandboxes/$id" -X DELETE >/dev/null ;;
  as-fill)
    # The warm pool off, so its sandboxes take no room.
    k patch sandboxwarmpool n1-pool --type merge -p '{"spec":{"replicas":0}}' >/dev/null 2>&1 || echo "N1 as-fill warning: the pool could not be scaled to 0"
    sleep 20
    ready=0
    for i in $(seq 1 "$n"); do
      sandbox_yaml "n1-fill-$i" | k apply -f - >/dev/null
      if k wait --for=condition=Ready "sandbox/n1-fill-$i" --timeout=90s >/dev/null 2>&1; then
        ready=$i
      else
        pod="$(sandbox_pod "n1-fill-$i")"
        why="$(k get pod "$pod" -o jsonpath='{.status.conditions[?(@.type=="PodScheduled")].message}' 2>/dev/null)"
        echo "N1 as-fill stopped: sandbox $i not ready in 90 s: ${why:-no reason given}"
        break
      fi
    done
    echo "N1 as-fill ready sandboxes on one machine: $ready"
    for i in $(seq 1 "$((ready + 1))"); do k delete sandbox "n1-fill-$i" --wait=false >/dev/null 2>&1; done
    k patch sandboxwarmpool n1-pool --type merge -p '{"spec":{"replicas":5}}' >/dev/null 2>&1 || true ;;
  av-fill)
    : > /tmp/fill-ids
    count=0
    for i in $(seq 1 "$n"); do
      code="$(curl -sS --max-time 120 -o /tmp/fill.json -w '%{http_code}' -H "Authorization: Bearer $AV_TOKEN" -H 'Content-Type: application/json' \
        -d '{"image":"public.ecr.aws/docker/library/alpine:3.20","runtime":"gvisor","cpu":0.1,"memory_mb":64}' "$AV_URL/v1/sandboxes")"
      if [[ "$code" != 201 && "$code" != 200 ]]; then
        echo "N1 av-fill stopped: create $i got HTTP $code: $(head -c 300 /tmp/fill.json)"
        break
      fi
      jq -r '.id' /tmp/fill.json >> /tmp/fill-ids
      count=$i
    done
    echo "N1 av-fill ready sandboxes on one machine: $count"
    while read -r id; do av "/v1/sandboxes/$id" -X DELETE >/dev/null; done < /tmp/fill-ids ;;
  pm-cold)
    cold="$(pm_body "${PM_COLD_CPU:-1}" "${PM_MEMORY_MB:-512}" '["sleep","infinity"]')"
    # One untimed create first, so the image is on a machine already.
    pm_one pm-cold-prime 0 "$cold" >/dev/null
    pm_watch_start
    for i in $(seq 1 "$n"); do pm_one pm-cold "$i" "$cold"; done
    pm_watch_stop ;;
  pm-warm)
    warm="$(pm_body 0.25 256)"
    # Untimed: a miss, which teaches the pool this image, runtime and size.
    # Its parked pods come with the next refills.
    pm_one pm-warm-teach 0 "$warm" >/dev/null
    sleep "${PM_REFILL_WAIT:-60}"
    # Refills are counted too: each claimed pod is replaced by a new one.
    pm_watch_start
    hits=0; i=0
    while (( hits < n && i < 3 * n )); do
      i=$((i + 1))
      pm_one pm-warm "$i" "$warm"
      if [[ "$pm_last" == hit ]]; then hits=$((hits + 1)); sleep "${PM_HIT_PAUSE:-5}"
      else sleep "${PM_MISS_PAUSE:-30}"; fi
    done
    pm_watch_stop
    echo "N1 pm-warm-rounds $i creates, $hits from the pool" ;;
  pm-burst)
    warm="$(pm_body 0.25 256)"
    sleep "${PM_REFILL_WAIT:-60}"
    # Watched too: when each pod was scheduled and ready, and what it waited
    # for (a new machine, its image), beside each create's own t0 and t1.
    pm_watch_start
    t0=$(now)
    # Only the creates are waited for here: the watch runs on.
    pids=()
    for i in $(seq 1 "$n"); do pm_one pm-burst "$i" "$warm" keep & pids+=($!); done > /tmp/pm-burst.txt
    wait "${pids[@]}"
    t1=$(now)
    cat /tmp/pm-burst.txt
    sed -n 's/^N1 pm-burst [0-9]*: \(-\{0,1\}[0-9]*\) ms$/\1/p' /tmp/pm-burst.txt | sort -n |
      awk -v n="$n" -v tot=$(( t1 - t0 )) '$1 >= 0 {a[++k]=$1} END {print "N1 pm-burst-total " k " of " n " created in " tot " ms; per create ms: min " a[1] " p50 " a[int(k/2)+1] " max " a[k]}'
    sed -n 's/^N1T pm-burst [0-9]* code=[0-9]* id=\([^ ]*\) .*/\1/p' /tmp/pm-burst.txt | while read -r id; do
      [[ "$id" == none ]] || av "/v1/sandboxes/$id" -X DELETE >/dev/null 2>&1
    done
    pm_watch_stop ;;
  pm-exec)
    pm_one pm-exec-sandbox 0 "$(pm_body 0.25 256)" keep >/dev/null
    id="$pm_id"
    for i in $(seq 1 "$n"); do
      t0=$(now); out="$(av "/v1/sandboxes/$id/toolbox/process/execute" -X POST -d '{"command":"echo hi"}' | jq -r '.stdout // empty' | tr -d '\n')"; t1=$(now)
      echo "N1 pm-exec $i: $([[ -n "$id" && "$out" == hi ]] && echo $(( t1 - t0 )) || echo -1) ms"
    done
    [[ -z "$id" ]] || av "/v1/sandboxes/$id" -X DELETE >/dev/null 2>&1 ;;
  *) echo "bench.sh: unknown phase $phase" >&2; exit 2 ;;
esac
