#!/bin/bash
# soak/server.sh: one server machine of the soak (soak.sh, issue #84). Its
# parameters are in /etc/soak/env (the user data writes them).
#
# s1 starts the cluster and hands the other machines their join tokens over
# plain HTTP on port 8080, on the private network only. Every server runs
# sandboxd under a loop that starts it again, so the driver can stop the
# leader and see it come back with its data (the leader drill), and serves
# its machine's load at :8080/load for the driver's leak check.
set -u
. /etc/soak/env
. "$SOAK_KIT/soak/lib.sh"
id="$SOAK_ID"
say() { echo "SOAKNODE $id $(date -u +%T) $*"; }
command -v jq >/dev/null || dnf -y -q install jq >/dev/null 2>&1 || true
install -m 0755 "$SOAK_KIT/bin/sandboxd" "$SOAK_KIT/bin/toolboxd" /usr/local/bin/
mkdir -p /etc/sandboxd /var/lib/sandboxd/db /var/lib/sandboxd/mounts /run/sandboxd /srv/www /srv/state
(cd /srv/www && exec python3 -m http.server 8080 >/dev/null 2>&1) &

cat > /etc/sandboxd/sandboxd.env <<EOF
SB_PAT_TOKEN=$SOAK_ADMIN
SB_API_HOST=0.0.0.0
SB_API_PORT=21212
SB_DB_PATH=/var/lib/sandboxd/db/state.db
SB_CREDENTIAL_ENCRYPTION_KEY_PATH=/var/lib/sandboxd/credential_encryption.key
SB_DOCKER_ENABLED=false
SB_ENABLE_NETWORK_RULES=false
SB_ENABLE_CADDY=false
SB_ENABLE_SSH_GATEWAY=false
SB_CONTAINER_ENGINE=containerd
SB_CLUSTER_OWNER_CACHE=true
SB_TOOLBOX_BINARY_PATH=/usr/local/bin/toolboxd
SB_MOUNTS_ROOT=/var/lib/sandboxd/mounts
SB_MOUNTS_CRED_DIR=/run/sandboxd
EOF
if [ "$id" = s1 ]; then
  sandboxd init --files-only --role server --node-id s1 --advertise "$SOAK_IP" || say "init FAILED"
else
  until tok="$(curl -fsS -m 10 "http://$SOAK_S1:8080/token-$id")" && [ -n "$tok" ]; do sleep 3; done
  until sandboxd join "https://$SOAK_S1:7003" --token "$tok" --role server --node-id "$id" --advertise "$SOAK_IP" --files-only; do sleep 5; done
fi

# One sandboxd at a time, from /etc/sandboxd, as the chart's agent starts
# it. /srv/state/hold holds a restart back for the seconds it names.
start_sandboxd() {
  set -a; . /etc/sandboxd/sandboxd.env; [ -s /etc/sandboxd/cluster.env ] && . /etc/sandboxd/cluster.env; set +a
  exec sandboxd
}
(
  while :; do
    (start_sandboxd) >> /var/log/sandboxd.log 2>&1 &
    echo $! > /srv/state/sandboxd.pid
    wait $!
    say "sandboxd exited (rc $?)"
    if [ -s /srv/state/hold ]; then sleep "$(cat /srv/state/hold)"; : > /srv/state/hold; else sleep 2; fi
    say "sandboxd starting again"
  done
) &
until curl -fsS -m 5 -o /dev/null http://127.0.0.1:21212/health; do sleep 1; done
say "up"

if [ "$id" = s1 ]; then
  # A token only once one comes back: right after /health the node may not
  # lead yet (503), and an empty answer must never be published.
  mint() { # <file> <body>
    local out t try
    for try in $(seq 1 120); do
      out="$(curl -sS -m 30 -H "Authorization: Bearer $SOAK_ADMIN" -H 'Content-Type: application/json' -X POST \
        http://127.0.0.1:21212/v1/cluster/join-tokens -d "$2")"
      t="$(jq -r '.token // empty' <<<"$out" 2>/dev/null)"
      [ -n "$t" ] && { echo "$t" > "/srv/www/$1.tmp" && mv "/srv/www/$1.tmp" "/srv/www/$1"; return 0; }
      say "mint $1 try $try: $(head -c 200 <<<"$out")"; sleep 2
    done
    return 1
  }
  for s in $SOAK_SERVER_IDS; do
    [ "$s" = s1 ] || mint "token-$s" '{"role":"server","ttl":"4h","reusable":false,"created_by":"soak"}'
  done
  mint token-worker '{"role":"worker","ttl":"4h","reusable":true,"created_by":"soak"}'
  mint token-ingress '{"role":"ingress","ttl":"4h","reusable":true,"created_by":"soak"}'
  say "tokens published"
fi

# The driver's signals: a kill line stops sandboxd (kill -9, no clean
# shutdown) and holds the restart back its seconds; done powers the machine
# off a while after the driver finished, so a run whose laptop went to
# sleep still stops paying (the TTL's shutdown is the last guard).
last=0
n=0
while :; do
  if curl -fsS -m 5 -o /srv/state/kill "http://$SOAK_DRIVER:8080/kill-$id" 2>/dev/null; then
    while read -r seq node after; do
      [ "$node" = "$id" ] || continue
      echo "$after" > /srv/state/hold
      kill -9 "$(cat /srv/state/sandboxd.pid)" 2>/dev/null
      say "KILLED sandboxd for $after s (seq $seq)"
      last=$seq
    done < <(new_kills /srv/state/kill "$last")
  fi
  if curl -fsS -m 5 -o /dev/null "http://$SOAK_DRIVER:8080/done" 2>/dev/null; then
    say "driver done; powering off in ${SOAK_DONE_GRACE_S}s"
    sleep "$SOAK_DONE_GRACE_S"; $SOAK_POWEROFF; exit 0
  fi
  # The load every 60 s for the driver, and on the console every 5 min.
  if (( n % 30 == 0 )); then
    read -r rss cpu < <(ps -C sandboxd -o rss=,%cpu= | awk '{ r += $1; c += $2 } END { printf "%.0f %.0f", r / 1024, c }')
    echo "$rss $cpu" > /srv/www/load
    (( n % 150 == 0 )) && say "LOAD rss=${rss}MB cpu=${cpu}% loadavg=$(cut -d' ' -f1 /proc/loadavg)"
  fi
  n=$((n + 1))
  sleep 2
done
