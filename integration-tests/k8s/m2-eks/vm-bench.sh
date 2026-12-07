#!/bin/bash
# vm-bench.sh: N1's numbers for a VM runtime, run inside the cluster (pod
# m2e-bench, m2-eks.sh *-n1) so the times are the cluster's own, with no
# laptop link in them. Prints "N1 <label> <i>: <ms> ms" lines (-1 for a
# create that failed), the lines ../m4/n1-stats.py reads.
#
#   vm-bench.sh cold|warm|burst|exec [n]
#
#   cold   n creates of VM_IMAGE that no warm pool answers (VM_COLD_MEM, a
#          shape the parked pool does not hold), each deleted after
#   warm   n creates the warm pool should answer: VM_WARM_IMAGE at 1 vCPU
#          and VM_WARM_MEM (the Nitro parked pool's shape). A create the
#          pool answered says so in its Server-Timing header (fc_parked for
#          Nitro, fc_warm_acquire for KVM): it is "<rt>-warm"; any other is
#          "<rt>-warm-miss". The first, untimed, lets the pool refill.
#   burst  n creates at once (the cold shape); each one's time, then the
#          total
#   exec   one command's round trip in one sandbox, n times
#
# Through AV_URL with AV_TOKEN (the admin token, from a Secret). VM_RUNTIME
# is firecracker or firecracker-nitro. It deletes every sandbox it made.
set -uo pipefail
phase="${1:?usage: vm-bench.sh cold|warm|burst|exec [n]}"
n="${2:-10}"
rt="${VM_RUNTIME:?VM_RUNTIME}"
image="${VM_IMAGE:-public.ecr.aws/docker/library/alpine:3.20}"
cold_mem="${VM_COLD_MEM:-768}"
warm_image="${VM_WARM_IMAGE:-$image}"
warm_mem="${VM_WARM_MEM:-512}"
now() { date +%s%3N; }
[[ -x /usr/bin/jq ]] || dnf -y -q install jq >/dev/null 2>&1

# post <body> <headers file>: the create's HTTP code and body, one line each.
post() {
  curl -sS --max-time 300 -D "$2" -o - -w '\n%{http_code}' -X POST -H "Authorization: Bearer $AV_TOKEN" \
    -H 'Content-Type: application/json' -d "$1" "$AV_URL/v1/sandboxes" 2>/dev/null
}
del() { curl -sS --max-time 120 -o /dev/null -X DELETE -H "Authorization: Bearer $AV_TOKEN" "$AV_URL/v1/sandboxes/$1" 2>/dev/null || true; }
shape() { printf '{"image":"%s","runtime":"%s","cpu":1,"memory_mb":%s}' "$1" "$rt" "$2"; }

# one <label> <i> <body>: one timed create, then its delete.
one() {
  local hdr out code id t0 t1 timing label="$1"
  hdr="$(mktemp)"
  t0=$(now)
  out="$(post "$3" "$hdr")"
  t1=$(now)
  code="$(tail -1 <<<"$out")"
  id="$(sed '$d' <<<"$out" | jq -r '.id // empty' 2>/dev/null)"
  # The whole header: a claim's fc_parked and fc_egress stages come late
  # in it, and the parked bar reads them (m2-eks.sh nitro_parked_bar).
  timing="$(grep -i '^server-timing:' "$hdr" | tr -d '\r' | cut -c1-2000)"
  rm -f "$hdr"
  if [[ "$label" == *-warm ]] && [[ "$timing" != *fc_parked* && "$timing" != *fc_warm_acquire* ]]; then
    label="$label-miss"
  fi
  if [[ "$code" =~ ^2 && -n "$id" ]]; then
    echo "N1 $label $2: $((t1 - t0)) ms"
  else
    echo "N1 $label $2: -1 ms"
  fi
  echo "N1T $label $2 code=$code id=${id:-none} t0=$t0 t1=$t1 ${timing:-no-server-timing}"
  [[ -z "$id" ]] || del "$id"
}

case "$phase" in
  cold)
    for i in $(seq 1 "$n"); do one "$rt-cold" "$i" "$(shape "$image" "$cold_mem")"; done ;;
  warm)
    # Untimed: the pool refills after the last run's claims.
    one "$rt-warm-first" 0 "$(shape "$warm_image" "$warm_mem")" >/dev/null
    sleep 20
    for i in $(seq 1 "$n"); do one "$rt-warm" "$i" "$(shape "$warm_image" "$warm_mem")"; sleep 5; done ;;
  burst)
    t0=$(now)
    for i in $(seq 1 "$n"); do one "$rt-burst" "$i" "$(shape "$image" "$cold_mem")" & done
    wait
    echo "N1 $rt-burst-total 1: $(($(now) - t0)) ms" ;;
  exec)
    hdr="$(mktemp)"
    id="$(post "$(shape "$image" "$cold_mem")" "$hdr" | sed '$d' | jq -r '.id // empty' 2>/dev/null)"
    rm -f "$hdr"
    if [[ -z "$id" ]]; then
      for i in $(seq 1 "$n"); do echo "N1 $rt-exec $i: -1 ms"; done
    else
      for i in $(seq 1 "$n"); do
        t0=$(now)
        if curl -fsS --max-time 60 -o /dev/null -X POST -H "Authorization: Bearer $AV_TOKEN" -H 'Content-Type: application/json' \
          -d '{"command":"true"}' "$AV_URL/v1/sandboxes/$id/toolbox/process/execute" 2>/dev/null; then
          echo "N1 $rt-exec $i: $(($(now) - t0)) ms"
        else
          echo "N1 $rt-exec $i: -1 ms"
        fi
      done
      del "$id"
    fi ;;
  *) echo "vm-bench.sh: unknown phase $phase" >&2; exit 2 ;;
esac
echo "N1 done $phase"
