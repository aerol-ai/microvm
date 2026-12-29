#!/bin/bash
# soak/driver.sh: the soak's driver machine (soak.sh, issue #84). It waits
# for every member, holds SOAK_LIVE sandboxes and replaces SOAK_CHURN of
# them a minute for SOAK_MIN minutes, through the gateways as a client
# would. Mid-way it kills one worker for good (its sandboxes must move) and
# stops the Raft leader for a while (a new leader, then the old one back).
# Every line it prints starts with "SOAK " and goes to the serial console,
# which soak.sh reads from outside; the last two are the verdict and DONE.
#
# Checks (each a row of the verdict):
#   join      every member alive within SOAK_JOIN_WAIT_S
#   members   no member the run did not kill is ever missing (heartbeats hold)
#   creates   outside the drills' minutes: ok share >= SOAK_OK_PCT, and p99
#             <= SOAK_CREATE_P99_MS
#   deletes   ok share >= SOAK_OK_PCT (outside the drills' minutes)
#   apply     the servers' Raft apply p99 over the soak <= SOAK_APPLY_P99_MS
#   leak      no machine's sandboxd memory, and no server's goroutines, grew
#             more than SOAK_GROWTH_PCT (and a floor) from the first third
#             of the soak to its end
#   failover  the killed worker's sandboxes all on a live worker within
#             SOAK_FAILOVER_S
#   leader    a new leader within SOAK_LEADER_S; the old one back within 180 s
#   held      every sandbox the driver still holds answers at the end
set -u
export LC_ALL=C
. /etc/soak/env
. "$SOAK_KIT/soak/lib.sh"
w=/srv/soak www=/srv/www
mkdir -p "$w" "$www" "$w/m"
cd "$w" || exit 1
(cd "$www" && exec python3 -m http.server 8080 >/dev/null 2>&1) &
command -v jq >/dev/null || dnf -y -q install jq >/dev/null 2>&1 || true

read -r -a S <<<"$SOAK_SERVERS"
read -r -a G <<<"$SOAK_GATEWAYS"
tr ' ' '\n' <<<"$SOAK_EXPECT" | grep . | sort > expect
want=$(grep -c . expect)
api() { curl -fsS -m 30 -H "Authorization: Bearer $SOAK_ADMIN" "$@"; }
# from_servers <path>: the first server's answer that comes back 200 (it
# runs in xargs' shells too, so it reads the exported string, not S).
from_servers() {
  local s
  for s in $SOAK_SERVERS; do curl -fsS -m 10 -H "Authorization: Bearer $SOAK_ADMIN" "http://$s:21212$1" 2>/dev/null && return 0; done
  return 1
}
leader() { from_servers /v1/cluster/leader | jq -r '.leader // empty' 2>/dev/null; }
owner_of() { from_servers "/v1/cluster/placements/$1" | jq -r '.owner.node_id // .owner // "none"' 2>/dev/null || echo none; }
export -f owner_of from_servers
export SOAK_ADMIN SOAK_SERVERS

fails=""
fail() { fails="$fails $1"; soak_line "FAIL $1: ${*:2}"; }
finish() {
  [ -f "$www/done" ] && return 0
  if [ -n "$fails" ]; then soak_line "VERDICT FAIL$fails"; else soak_line "VERDICT PASS"; fi
  soak_line DONE
  touch "$www/done"
}
trap 'rc=$?; [ -f "$www/done" ] || { fail driver "stopped early (rc $rc)"; finish; }; sleep "$SOAK_DONE_GRACE_S"; $SOAK_POWEROFF' EXIT

# op.sh c <gateway> | d <gateway> <id>: one create or delete, printed as
# "<c|d> <http code> <ms> <id>".
cat > "$w/op.sh" <<'OP'
#!/bin/bash
body='{"runtime":"wasm","module_ref":"soak","cpu":0.1,"memory_mb":16,"failover":{"policy":"recreate"},"tags":{"soak":"1"}}'
if [ "$1" = c ]; then
  out=$(curl -sS -m 60 -w '\n%{http_code} %{time_total}' -H "Authorization: Bearer $SOAK_ADMIN" -H 'Content-Type: application/json' \
    -X POST "http://$2:21212/v1/sandboxes" -d "$body" 2>/dev/null)
  id=$(head -n -1 <<<"$out" | jq -r '.id // empty' 2>/dev/null)
else
  out=$(curl -sS -m 60 -o /dev/null -w '\n%{http_code} %{time_total}' -H "Authorization: Bearer $SOAK_ADMIN" \
    -X DELETE "http://$2:21212/v1/sandboxes/$3" 2>/dev/null)
  id=$3
fi
read -r code secs < <(tail -n 1 <<<"$out")
echo "$1 ${code:-000} $(awk -v s="${secs:-0}" 'BEGIN { printf "%d", s * 1000 }') ${id:--}"
OP
chmod +x "$w/op.sh"
# creates <n> <ops file>: n creates spread over the gateways, 8 at a time;
# the ok ids go to the end of live.
creates() {
  local i
  for i in $(seq 1 "$1"); do echo "c ${G[$((i % ${#G[@]}))]}"; done | xargs -r -P 8 -L 1 "$w/op.sh" > "$w/c.out"
  cat "$w/c.out" >> "$2"
  awk '$2 ~ /^2/ && $4 != "-" { print $4 }' "$w/c.out" >> live
}
# deletes <n> <ops file>: the n oldest held sandboxes deleted; a 2xx or 404
# takes one off live, any other answer keeps it for the next minute.
deletes() {
  head -n "$1" live | awk -v g="${G[*]}" 'BEGIN { n = split(g, gw, " ") } { print "d", gw[NR % n + 1], $1 }' |
    xargs -r -P 8 -L 1 "$w/op.sh" > "$w/d.out"
  cat "$w/d.out" >> "$2"
  awk '$2 ~ /^2/ || $2 == 404 { print $4 }' "$w/d.out" | sort > "$w/gone"
  grep -vxF -f "$w/gone" live > live.next || true
  mv live.next live
}
# snapshot <tag>: each server's Raft apply histogram and goroutines, and
# every machine's sandboxd memory.
snapshot() {
  local s i id rss
  for i in "${!S[@]}"; do
    s=${S[$i]}; id=s$((i + 1))
    api "http://$s:21212/v1/metrics" > "$w/m/$id.metrics" 2>/dev/null || continue
    buckets aerolvm_raft_apply_latency_seconds_bucket < "$w/m/$id.metrics" > "$w/m/$id.$1"
    [ -f "$w/m/$id.prev" ] && bucket_accum "$w/m/$id.prev" "$w/m/$id.$1" "$w/apply.total"
    cp "$w/m/$id.$1" "$w/m/$id.prev"
    echo "$1 $id $(gauge aerolvm_go_goroutines < "$w/m/$id.metrics")" >> goroutines
  done
  for i in $SOAK_MACHINES; do
    rss=$(curl -fsS -m 5 "http://${i#*=}:8080/load" 2>/dev/null | awk '{ print $1 }')
    [ -n "$rss" ] && echo "$1 ${i%%=*} $rss" >> rss
  done
}

# --- join ---------------------------------------------------------------------
t0=$(date +%s)
while :; do
  from_servers /v1/cluster/members | alive_ids > alive
  n=$(comm -12 expect alive | grep -c .)
  [ "$n" -ge "$want" ] && break
  if (( $(date +%s) - t0 > SOAK_JOIN_WAIT_S )); then
    fail join "$n of $want members after $(( $(date +%s) - t0 ))s; missing: $(comm -23 expect alive | head -12 | tr '\n' ' ')"
    finish; exit 0
  fi
  soak_line "members $n of $want ($(( $(date +%s) - t0 ))s)"
  sleep 30
done
soak_line "members $want of $want after $(( $(date +%s) - t0 ))s"
# A member is not a placement target until a server has its capacity: wait
# for one create to go through.
ready=""
for try in $(seq 1 60); do
  read -r _ code _ id < <("$w/op.sh" c "${G[0]}")
  [[ "$code" == 2* && "$id" != - ]] && { ready=$id; break; }
  sleep 5
done
[ -n "$ready" ] || { fail join "no create went through in 5 minutes (last answer $code)"; finish; exit 0; }
"$w/op.sh" d "${G[0]}" "$ready" >/dev/null
soak_line "placement ready after $(( $(date +%s) - t0 ))s"

# --- fill ---------------------------------------------------------------------
: > live
creates "$SOAK_LIVE" fill.ops
read -r ok total p50 p99 < <(ops_stats fill.ops c)
soak_line "fill $ok of $total created; p50 ${p50}ms p99 ${p99}ms"
at_least "$(pct "$ok" "$total")" 99 || { fail creates "fill: $ok of $total"; finish; exit 0; }
snapshot m0

# --- soak ---------------------------------------------------------------------
start=$(date +%s) end=$(( $(date +%s) + SOAK_MIN * 60 ))
third=$(( SOAK_MIN / 3 ))
drill_until=0 grace="" seq=0 killed_worker=0 stopped_leader=0 flaps=0 m=0 base_taken=0
: > ops.steady; : > ops.drill
while (( $(date +%s) < end )); do
  tm=$(date +%s); m=$(( (tm - start) / 60 + 1 ))
  ops=ops.steady; (( tm < drill_until )) && ops=ops.drill
  : > win.ops
  deletes "$SOAK_CHURN" win.ops
  # As many creates as bring the held sandboxes back to SOAK_LIVE: a create
  # that failed in an earlier minute is made up here.
  creates $(( SOAK_LIVE - $(grep -c . live) )) win.ops
  cat win.ops >> "$ops"

  # The worker drill: one worker killed for good; its sandboxes must move.
  if (( killed_worker == 0 && SOAK_KILL_WORKER_AT > 0 && m >= SOAK_KILL_WORKER_AT )); then
    killed_worker=1; v=$SOAK_KILL_WORKER
    xargs -P 16 -I{} bash -c 'echo {} $(owner_of {})' < live > owners
    awk -v v="$v" '$2 == v { print $1 }' owners > victims
    nv=$(grep -c . victims)
    seq=$((seq + 1)); echo "$seq $v -1" >> "$www/kill-$SOAK_KILL_WORKER_MACHINE"
    grep -vx "$v" expect > expect.next; mv expect.next expect
    td=$(date +%s); moved=0
    soak_line "drill worker-kill $v: $nv held sandboxes on it"
    while (( $(date +%s) - td < SOAK_FAILOVER_S )); do
      sleep 10
      moved=$(xargs -P 16 -I{} bash -c 'owner_of {}' < victims | awk -v v="$v" '$1 != v && $1 != "none"' | grep -c .)
      (( moved >= nv )) && break
    done
    soak_line "drill worker-kill $v: $moved of $nv moved to a live worker in $(( $(date +%s) - td ))s"
    (( nv > 0 )) || fail failover "no held sandbox was on $v, so nothing had to move"
    (( moved >= nv )) || fail failover "$moved of $nv moved within ${SOAK_FAILOVER_S}s"
    drill_until=$(( $(date +%s) + 120 ))
  fi

  # The leader drill: the leader's sandboxd killed and held off for
  # SOAK_LEADER_DOWN_S; a new leader, then the old one back as a member.
  if (( stopped_leader == 0 && SOAK_LEADER_AT > 0 && m >= SOAK_LEADER_AT )); then
    stopped_leader=1; L=$(leader)
    if [ -z "$L" ]; then
      fail leader "no leader to stop"
    else
      seq=$((seq + 1)); echo "$seq $L $SOAK_LEADER_DOWN_S" >> "$www/kill-$L"
      grace="$L"; td=$(date +%s); nl=""
      while (( $(date +%s) - td < SOAK_LEADER_S + 10 )); do
        sleep 1; nl=$(leader); [ -n "$nl" ] && [ "$nl" != "$L" ] && break; nl=""
      done
      el=$(( $(date +%s) - td ))
      soak_line "drill leader $L stopped: new leader ${nl:-none} after ${el}s"
      { [ -n "$nl" ] && (( el <= SOAK_LEADER_S )); } || fail leader "new leader ${nl:-none} after ${el}s"
      back=""
      while (( $(date +%s) - td < SOAK_LEADER_DOWN_S + 180 )); do
        sleep 5; from_servers /v1/cluster/members | alive_ids | grep -qx "$L" && { back=$(( $(date +%s) - td )); break; }
      done
      soak_line "drill leader $L back as a member after ${back:-never}s (held off ${SOAK_LEADER_DOWN_S}s)"
      [ -n "$back" ] || fail leader "$L not back within $(( SOAK_LEADER_DOWN_S + 180 ))s"
      grace=""
    fi
    drill_until=$(( $(date +%s) + 120 ))
  fi

  # Heartbeats: every member the run did not kill is alive.
  from_servers /v1/cluster/members | alive_ids > alive
  missing=$(comm -23 expect alive | awk -v g="$grace" '$1 != g' | tr '\n' ' ')
  if [ -n "${missing// }" ]; then
    flaps=$((flaps + $(wc -w <<<"$missing")))
    soak_line "missing m=$m: $(cut -c1-200 <<<"$missing")"
  fi
  read -r c_ok c_n c50 c99 < <(ops_stats win.ops c)
  read -r d_ok d_n _ _ < <(ops_stats win.ops d)
  soak_line "m=$m alive=$(comm -12 expect alive | grep -c .)/$(grep -c . expect) leader=$(leader) creates=$c_ok/$c_n p50=${c50}ms p99=${c99}ms deletes=$d_ok/$d_n held=$(grep -c . live)$([ "$ops" = ops.drill ] && echo ' (drill)')"
  if (( m % 10 == 0 )); then snapshot "m$m"; fi
  if (( base_taken == 0 && m >= third )); then snapshot base; base_taken=1; fi
  sleep $(( tm + 60 - $(date +%s) > 0 ? tm + 60 - $(date +%s) : 0 ))
done
snapshot end
(( base_taken == 1 )) || snapshot base

# --- verdict ------------------------------------------------------------------
(( flaps == 0 )) && soak_line "members: no member missing in $m minutes" || fail members "$flaps missing-member samples (see the missing lines)"
read -r ok total p50 p99 < <(ops_stats ops.steady c)
soak_line "creates (steady): $ok of $total ($(pct "$ok" "$total")%), p50 ${p50}ms p99 ${p99}ms"
at_least "$(pct "$ok" "$total")" "$SOAK_OK_PCT" || fail creates "$(pct "$ok" "$total")% ok, under $SOAK_OK_PCT%"
[ "$p99" != - ] && at_least "$SOAK_CREATE_P99_MS" "$p99" || fail creates "p99 ${p99}ms over ${SOAK_CREATE_P99_MS}ms"
read -r ok total _ _ < <(ops_stats ops.steady d)
soak_line "deletes (steady): $ok of $total ($(pct "$ok" "$total")%)"
at_least "$(pct "$ok" "$total")" "$SOAK_OK_PCT" || fail deletes "$(pct "$ok" "$total")% ok, under $SOAK_OK_PCT%"
read -r ok total p50 p99 < <(ops_stats ops.drill c)
soak_line "creates (drill minutes): $ok of $total, p50 ${p50}ms p99 ${p99}ms"
ap99=$(bucket_quantile 0.99 < apply.total 2>/dev/null)
soak_line "apply: p99 <= ${ap99}ms over $(awk '{ t += $2 } END { print t + 0 }' apply.total 2>/dev/null) applies (buckets: $(sort apply.total 2>/dev/null | tr '\n' ' '))"
{ [ "$ap99" != none ] && at_least "$SOAK_APPLY_P99_MS" "$ap99"; } || fail apply "p99 ${ap99}ms over ${SOAK_APPLY_P99_MS}ms"
# Leak: from the first third of the soak to its end, per machine and per
# server; a server the leader drill restarted counts from its restart (its
# goroutines start again from zero).
while read -r who first; do
  last=$(awk -v w="$who" '$1 == "end" && $2 == w { print $3 }' rss)
  [ -n "$last" ] || continue
  soak_line "rss $who: ${first}MB -> ${last}MB"
  [ "$who" = "${L:-}" ] && continue
  grew_too_much "$first" "$last" "$SOAK_GROWTH_PCT" 64 && fail leak "$who sandboxd memory ${first}MB -> ${last}MB"
done < <(awk '$1 == "base" { print $2, $3 }' rss)
while read -r who first; do
  last=$(awk -v w="$who" '$1 == "end" && $2 == w { print $3 }' goroutines)
  [ -n "$last" ] && [ -n "$first" ] || continue
  soak_line "goroutines $who: $first -> $last"
  [ "$who" = "${L:-}" ] && continue
  grew_too_much "$first" "$last" "$SOAK_GROWTH_PCT" 200 && fail leak "$who goroutines $first -> $last"
done < <(awk '$1 == "base" { print $2, $3 }' goroutines)
# Held: each sandbox still held answers through a gateway.
bad=$(xargs -P 16 -I{} curl -sS -m 30 -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $SOAK_ADMIN" "http://${G[0]}:21212/v1/sandboxes/{}" < live | grep -vc '^200$')
soak_line "held: $(( $(grep -c . live) - bad )) of $(grep -c . live) answer"
(( bad == 0 )) || fail held "$bad held sandboxes do not answer"
soak_line "soak ran $m minutes with $want members, $SOAK_LIVE held, $SOAK_CHURN replaced a minute"
finish
