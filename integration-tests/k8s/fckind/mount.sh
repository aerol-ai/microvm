#!/bin/bash
# mount.sh: external storage in the split worker pod, checked live on kind.
# userdata.sh sources it for AEROL_FCKIND_PROOF=mount, after
# scripts/k8s-dev.sh brought up single mode (one worker pod, aerolvm-0).
#
# proof_mount (finding F13, eng review OV-E2): external storage is off by
# default, so a create with a mount is refused (501 mounts_unavailable) and
# the pod keeps its process namespace unshared. Turned on
# (worker.externalStorage.enabled), a gVisor sandbox gets an rclone mount
# of an s3 remote on a MinIO pod the proof starts (../minio-store.sh).
# sandboxd refuses rclone's local backend, which stood in for a remote
# store here before. What it writes must reach the store, keep reaching it
# across an agent restart (the helper runs in the runtime container's group
# and the next agent adopts it), and the pod's end must leave no mount on
# the machine.
# shellcheck source-path=SCRIPTDIR source=../minio-store.sh
. "$(dirname "${BASH_SOURCE[0]}")/../minio-store.sh"
proof_mount() {
  local k="kubectl --context kind-aerolvm -n aerolvm" pod=aerolvm-0 port=21294 pf="" tok id out body
  tok=$($k get secret -o json | python3 -c 'import json,sys,base64
for s in json.load(sys.stdin)["items"]:
    d=s.get("data") or {}
    if "SB_PAT_TOKEN" in d: print(base64.b64decode(d["SB_PAT_TOKEN"]).decode()); break')
  fwdm() {
    for _ in $(seq 1 30); do
      [ -n "$pf" ] && kill $pf 2>/dev/null
      $k port-forward pod/$pod $port:21212 >/dev/null 2>&1 & pf=$!
      sleep 2
      curl -fsS -m 3 -o /dev/null http://127.0.0.1:$port/health 2>/dev/null && return 0
    done
    return 1
  }
  fwdm || { say "RESULT FAIL: mount: the API never answered"; return; }
  api() { curl -sS -m 300 -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' "$@"; }
  # The store, in the release's namespace, outside the worker pod.
  # shellcheck disable=SC2086 # $k is a command and its flags
  minio_store_up $k || { say "RESULT FAIL: mount: the test MinIO did not start"; return; }
  say "store: MinIO at $MINIO_IP, bucket $MINIO_BUCKET"
  body=$(python3 -c 'import json, sys; print(json.dumps({"runtime": "gvisor", "image": "public.ecr.aws/docker/library/alpine:3.20", "mounts": [{"type": "rclone", "source": sys.argv[1], "target": "/mnt/ext", "credentials": {"rclone_conf": sys.argv[2]}}]}))' \
    "store:$MINIO_BUCKET" "$MINIO_RCLONE_CONF")
  # Off by default: the namespace stays unshared, so the edge container
  # cannot read the pod's command lines, and a mount is refused rather
  # than served from the worker's own disk.
  local share0
  share0=$($k get pod $pod -o jsonpath='{.spec.shareProcessNamespace}')
  out=$(api -w '\nHTTP %{http_code}' -X POST http://127.0.0.1:$port/v1/sandboxes -d "$body")
  say "external storage off (shareProcessNamespace=${share0:-unset}): mount create: $(tr '\n' ' ' <<<"$out" | head -c 400)"
  if [ "$share0" != true ] && grep -q '"mounts_unavailable"' <<<"$out" && grep -q 'HTTP 501' <<<"$out"; then
    say "RESULT PASS: mount: off by default, the pod's namespace is unshared and a create with a mount is refused (501 mounts_unavailable)"
  else
    say "RESULT FAIL: mount: off by default, shareProcessNamespace=${share0:-unset}, create answered: $(tr '\n' ' ' <<<"$out" | head -c 200)"
  fi
  # The worker's egress policy shuts private addresses, MinIO's among them:
  # it is opened the way an operator opens a private object store
  # (networkPolicy.extraEgressCIDRs).
  helm --kube-context kind-aerolvm upgrade aerolvm charts/aerolvm -n aerolvm --reuse-values \
    --set worker.externalStorage.enabled=true --set "networkPolicy.extraEgressCIDRs={$MINIO_IP/32}" >/dev/null
  $k delete pod $pod --wait=true --timeout=180s >/dev/null 2>&1
  local share1="" ready1=""
  for _ in $(seq 1 150); do
    share1=$($k get pod $pod -o jsonpath='{.spec.shareProcessNamespace}' 2>/dev/null)
    ready1=$($k get pod $pod -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].ready}' 2>/dev/null)
    [ "$share1" = true ] && [ "$ready1" = true ] && break
    sleep 2
  done
  say "external storage on: shareProcessNamespace=${share1:-unset}, agent ready ${ready1:-?}"
  pf=""
  fwdm || { say "RESULT FAIL: mount: the API never answered with external storage on"; return; }
  ex() { api -X POST http://127.0.0.1:$port/v1/sandboxes/$id/toolbox/process/execute \
    -d "$(python3 -c 'import json, sys; print(json.dumps({"command": sys.argv[1]}))' "$1")" | head -c 400; }
  # The writer makes one file a second: rclone uploads a file 5 s after its
  # last use, so a file appended to every second never reached the store
  # while it was written (the first run's 0 lines).
  storelines() { minio_mc ls "store/$MINIO_BUCKET/" 2>/dev/null | grep -c ' log-'; }
  helper() { $k exec $pod -c agent -- sh -c 'for p in $(pgrep -f "^rclone mount"); do echo "pid $p cgroup $(sed -n "s/^0:://p" /proc/$p/cgroup)"; done' 2>&1 | tr '\n' ' '; }
  say "mount tools in the agent image: $($k exec $pod -c agent -- sh -c 'for t in rclone sshfs mount-s3 fusermount3 mount.nfs; do command -v $t >/dev/null && printf "%s " $t || printf "MISSING-%s " $t; done' 2>&1)"
  echo seed-ok | minio_mc pipe "store/$MINIO_BUCKET/seed.txt" >/dev/null
  out=$(api -X POST http://127.0.0.1:$port/v1/sandboxes -d "$body")
  id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("id",""))' "$out" 2>/dev/null)
  say "mount create: $(head -c 300 <<<"$out")"
  if [ -z "$id" ]; then
    $k logs $pod -c agent 2>&1 | grep -iE 'mount|rclone|fuse' | tail -8 | cut -c1-300 | sed 's/^/FCK   agent: /'
    say "RESULT FAIL: mount: the create was refused"
    return
  fi
  local seed1 s1 s2 s3 seed2 h1 h2
  seed1=$(ex 'cat /mnt/ext/seed.txt')
  ex 'setsid nohup sh -c "i=0; while true; do i=\$((i+1)); echo \$i > /mnt/ext/log-\$i; sleep 1; done" </dev/null >/dev/null 2>&1 &' >/dev/null
  sleep 20
  s1=$(storelines)
  h1=$(helper)
  say "before the agent restart: the sandbox reads the store's seed: $seed1; the store has $s1 lines from it; helper: $h1"
  local node cid n r
  node=$($k get pod $pod -o jsonpath='{.spec.nodeName}')
  cid=$($k get pod $pod -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].containerID}' | sed 's#containerd://##')
  docker exec "$node" crictl --timeout 60s stop --timeout 30 "$cid" >/dev/null 2>&1
  for _ in $(seq 1 90); do
    n=$($k get pod $pod -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].restartCount}')
    r=$($k get pod $pod -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].ready}')
    [ "${n:-0}" -ge 1 ] && [ "$r" = true ] && break
    sleep 2
  done
  fwdm
  sleep 10
  s2=$(storelines)
  sleep 10
  s3=$(storelines)
  seed2=$(ex 'cat /mnt/ext/seed.txt')
  h2=$(helper)
  say "after the agent restart (restarts $n, ready $r): the store went $s2 -> $s3 lines; helper: $h2; the sandbox reads: $seed2"
  $k logs $pod -c agent 2>&1 | grep -iE 'adopt|reestablish|mount' | grep -v 'request complete' | tail -4 | cut -c1-260 | sed 's/^/FCK   agent after: /'
  if grep -q seed-ok <<<"$seed1" && [ "${s1:-0}" -ge 5 ] && grep -q '/sandboxes/aerolvm-mounts' <<<"$h1" && [ "$h1" = "$h2" ] &&
    [ "${s3:-0}" -gt "${s2:-0}" ] && [ "${s2:-0}" -gt "${s1:-0}" ] && grep -q seed-ok <<<"$seed2"; then
    say "RESULT PASS: mount: the sandbox's writes reach the store, before and across the agent restart, through one helper in the runtime container's group"
  else
    say "RESULT FAIL: mount: seed $seed1 / $seed2, store $s1 -> $s2 -> $s3, helper $h1 -> $h2"
  fi
  # The pod's end leaves no mount on the machine (as F8 for netns): the
  # supervisor unmounts the propagated ones.
  local uid t0 left
  uid=$($k get pod $pod -o jsonpath='{.metadata.uid}')
  t0=$(date +%s)
  $k delete pod $pod --wait=true --timeout=180s >/dev/null 2>&1
  left=$(docker exec "$node" sh -c "grep '$uid' /proc/self/mountinfo | grep -c fuse" 2>/dev/null)
  say "pod deleted in $(( $(date +%s) - t0 ))s; FUSE mounts of it left on the machine: ${left:-?}"
  if [ "${left:-1}" = 0 ] && [ $(( $(date +%s) - t0 )) -lt 180 ]; then say "RESULT PASS: mount: the pod's end left no mount on the machine"
  else say "RESULT FAIL: mount: pod end left ${left:-?} FUSE mounts"; fi

  # Without propagation on the runtime side (what main rendered), the
  # create is refused instead of handing the sandbox the empty folder.
  local where
  where=$($k get statefulset aerolvm -o json | python3 -c 'import json,sys
cs=json.load(sys.stdin)["spec"]["template"]["spec"]["containers"]
ci=[i for i,x in enumerate(cs) if x["name"]=="runtime"][0]
mi=[i for i,m in enumerate(cs[ci]["volumeMounts"]) if m["name"]=="mounts"][0]
print("/spec/template/spec/containers/%d/volumeMounts/%d/mountPropagation" % (ci, mi))')
  $k patch statefulset aerolvm --type=json -p "[{\"op\":\"remove\",\"path\":\"$where\"}]" >/dev/null 2>&1 ||
    say "could not patch the runtime container's mounts propagation ($where)"
  $k delete pod $pod --wait=true --timeout=180s >/dev/null 2>&1
  for _ in $(seq 1 60); do
    $k get pod $pod >/dev/null 2>&1 && break
    sleep 2
  done
  $k wait --for=condition=Ready pod/$pod --timeout=300s >/dev/null 2>&1
  say "runtime mounts propagation now: $($k get pod $pod -o jsonpath='{.spec.containers[?(@.name=="runtime")].volumeMounts[?(@.name=="mounts")].mountPropagation}')"
  pf=""
  fwdm
  out=$(api -X POST http://127.0.0.1:$port/v1/sandboxes -d "$body")
  say "create without propagation: $(head -c 400 <<<"$out")"
  if grep -q 'not visible to the container runtime' <<<"$out"; then
    say "RESULT PASS: mount: without propagation the create is refused, not served the empty folder"
  else
    say "RESULT FAIL: mount: without propagation the create answered: $(head -c 200 <<<"$out")"
  fi
  minio_store_down
  kill $pf 2>/dev/null
}
