#!/bin/bash
# soak/workers.sh: one worker machine of the soak (soak.sh, issue #84): its
# share of the worker stand-ins, and on the first machine the gateways.
# Parameters in /etc/soak/env.
#
# A stand-in is a real sandboxd that runs only WASM sandboxes (an empty
# module), so it costs tens of MB and one machine holds many; every join,
# gossip message, capacity heartbeat, placement and failover is the real
# one (the cell bench's design, cellbench.sh). Each stand-in has its own
# address (join and gossip use fixed ports): an ipvlan link in its own
# network namespace, and its own /etc/sandboxd, /var/lib/sandboxd and
# /run/sandboxd in its own mount namespace. The addresses come from the
# IPv4 prefixes soak.sh gave this machine's network interface. Namespace
# names carry the machine (sbm01-01): the local smoke runs every machine in
# one container, where /run/netns is shared.
set -u
. /etc/soak/env
. "$SOAK_KIT/soak/lib.sh"
m="$SOAK_MACHINE"
say() { echo "SOAKNODE $m $(date -u +%T) $*"; }
command -v jq >/dev/null || dnf -y -q install jq >/dev/null 2>&1 || true
install -m 0755 "$SOAK_KIT/bin/sandboxd" "$SOAK_KIT/bin/toolboxd" /usr/local/bin/
modprobe ipvlan 2>/dev/null || true
# The mount points each stand-in binds its own folders over.
mkdir -p /etc/sandboxd /var/lib/sandboxd /run/sandboxd /srv/www /srv/state
(cd /srv/www && exec python3 -m http.server 8080 >/dev/null 2>&1) &

wtok=; until wtok="$(curl -fsS -m 10 "http://$SOAK_S1:8080/token-worker")" && [ -n "$wtok" ]; do sleep 3; done
gtok=
if [ "${SOAK_GATEWAYS_HERE:-0}" -gt 0 ]; then
  until gtok="$(curl -fsS -m 10 "http://$SOAK_S1:8080/token-ingress")" && [ -n "$gtok" ]; do sleep 3; done
fi
dev=$(ip route show default | awk '{ print $5; exit }')
gw=$(ip route show default | awk '{ print $3; exit }')
plen=$(ip -o -4 addr show dev "$dev" | awk '{ print $4 }' | head -1 | cut -d/ -f2)
read -r -a addrs <<<"$SOAK_ADDRS"
zones=(z-a z-b z-c)
total=$((SOAK_PER + ${SOAK_GATEWAYS_HERE:-0}))
(( ${#addrs[@]} >= total )) || { say "FAILED: ${#addrs[@]} addresses for $total stand-ins"; exit 1; }

# node_of <i>: the node id, role and token of stand-in i (1-based).
node_of() {
  if (( $1 <= SOAK_PER )); then
    printf 'w%s-%02d worker %s\n' "${m#m}" "$1" "$wtok"
  else
    printf 'g%d ingress %s\n' $(( SOAK_GW_FIRST + $1 - SOAK_PER - 1 )) "$gtok"
  fi
}

launch() { # <i>
  local i=$1 n ip ns d node role tk wasm
  n=$(printf %02d "$i"); ip=${addrs[$((i - 1))]}; ns=sb$m-$n; d=/srv/sb$n
  read -r node role tk < <(node_of "$i")
  wasm=""
  [ "$role" = worker ] && wasm="SB_ENABLE_WASM=true SB_HOST_RUNTIMES=wasm SB_WASM_MODULES_DIR=/var/lib/sandboxd/wasm/modules SB_WASM_STANDARD_MODULES=soak=soak.wasm"
  if [ ! -d "$d" ]; then
    mkdir -p "$d/etc" "$d/lib/db" "$d/lib/mounts" "$d/lib/wasm/modules" "$d/run"
    cp "$SOAK_KIT/bin/soak.wasm" "$d/lib/wasm/modules/soak.wasm"
    ip netns add "$ns"
    ip link add "ipv$n" link "$dev" type ipvlan mode l2
    ip link set "ipv$n" netns "$ns"
    ip netns exec "$ns" ip addr add "$ip/$plen" dev "ipv$n"
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "ipv$n" up
    ip netns exec "$ns" ip route add default via "$gw"
    cat > "$d/standin.sh" <<STANDIN
#!/bin/bash
set -u
mount --bind $d/etc /etc/sandboxd && mount --bind $d/lib /var/lib/sandboxd && mount --bind $d/run /run/sandboxd || exit 1
if [ ! -s /etc/sandboxd/cluster.env ]; then
  cat > /etc/sandboxd/sandboxd.env <<ENV
SB_API_HOST=0.0.0.0
SB_API_PORT=21212
SB_DB_PATH=/var/lib/sandboxd/db/state.db
SB_CREDENTIAL_ENCRYPTION_KEY_PATH=/var/lib/sandboxd/credential_encryption.key
SB_DOCKER_ENABLED=false
SB_ENABLE_NETWORK_RULES=false
SB_ENABLE_CADDY=false
SB_ENABLE_SSH_GATEWAY=false
SB_CONTAINER_ENGINE=containerd
SB_NODE_ZONE=${zones[$(( (i - 1) % 3 ))]}
SB_TOOLBOX_BINARY_PATH=/usr/local/bin/toolboxd
SB_MOUNTS_ROOT=/var/lib/sandboxd/mounts
SB_MOUNTS_CRED_DIR=/run/sandboxd
$(tr ' ' '\n' <<<"$wasm")
ENV
  for try in 1 2 3 4 5 6 7 8 9 10; do
    sandboxd join https://$SOAK_S1:7003 --token $tk --role $role --node-id $node --advertise $ip --files-only && break
    sleep \$((try * 3))
  done
fi
set -a; . /etc/sandboxd/sandboxd.env; [ -s /etc/sandboxd/cluster.env ] && . /etc/sandboxd/cluster.env; set +a
exec sandboxd
STANDIN
    chmod +x "$d/standin.sh"
  fi
  (ip netns exec "$ns" unshare -m --propagation private "$d/standin.sh" >> "$d/sandboxd.log" 2>&1 &)
}

for i in $(seq 1 "$total"); do launch "$i"; sleep 0.3; done
say "started $SOAK_PER workers and ${SOAK_GATEWAYS_HERE:-0} gateways"

# index_of <node id>: the stand-in number of a node id on this machine.
index_of() {
  local i node
  for i in $(seq 1 "$total"); do
    read -r node _ < <(node_of "$i")
    [ "$node" = "$1" ] && { echo "$i"; return 0; }
  done
  return 1
}

# The driver's signals (see server.sh), the console's down lines (each
# stand-in that is not up, with its log's last line) and the load.
last=0
n=0
while :; do
  if curl -fsS -m 5 -o /srv/state/kill "http://$SOAK_DRIVER:8080/kill-$m" 2>/dev/null; then
    while read -r seq node after; do
      if i=$(index_of "$node"); then
        ns=sb$m-$(printf %02d "$i")
        kill -9 $(ip netns pids "$ns") 2>/dev/null
        say "KILLED $node (seq $seq, restart ${after})"
        if [ "$after" -ge 0 ] 2>/dev/null; then (sleep "$after"; launch "$i"; say "restarted $node") & fi
      fi
      last=$seq
    done < <(new_kills /srv/state/kill "$last")
  fi
  if curl -fsS -m 5 -o /dev/null "http://$SOAK_DRIVER:8080/done" 2>/dev/null; then
    say "driver done; powering off in ${SOAK_DONE_GRACE_S}s"
    sleep "$SOAK_DONE_GRACE_S"; $SOAK_POWEROFF; exit 0
  fi
  if (( n % 30 == 0 )); then
    read -r rss cpu procs < <(ps -C sandboxd -o rss=,%cpu= | awk '{ r += $1; c += $2; k++ } END { printf "%.0f %.0f %d", r / 1024, c, k }')
    echo "$rss $cpu" > /srv/www/load
    if (( n % 150 == 0 )); then
      say "LOAD sandboxd=$procs rss=${rss}MB cpu=${cpu}% loadavg=$(cut -d' ' -f1 /proc/loadavg)"
      for d in /srv/sb*; do
        k=${d##*/sb}
        ip netns pids "sb$m-$k" 2>/dev/null | grep -q . && continue
        say "STANDIN sb$k down: $(grep -v 'request complete' "$d/sandboxd.log" 2>/dev/null | tail -1 | cut -c1-220)"
      done
    fi
  fi
  n=$((n + 1))
  sleep 2
done
