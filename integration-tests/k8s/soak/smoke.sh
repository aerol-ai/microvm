#!/bin/bash
# soak/smoke.sh: soak.sh's local smoke, run inside one privileged Linux
# container (soak.sh smoke puts the kit at /opt/soak and pipes this in).
# Each machine of /opt/soak/ud/machines.txt becomes a network namespace on
# one bridge, with its own mount and PID namespaces, and runs its role's
# script with its own env file, as its user data would on EC2. The
# driver's SOAK lines are printed as they come, until DONE.
set -u
dnf -y -q install iproute jq python3 util-linux procps-ng tar gzip findutils >/dev/null 2>&1 ||
  { echo "SMOKE: dnf install failed"; exit 1; }
mkdir -p /etc/soak /etc/sandboxd /var/lib/sandboxd /run/sandboxd /srv /machines
ip link add br-soak type bridge && ip addr add 10.77.0.1/24 dev br-soak && ip link set br-soak up ||
  { echo "SMOKE: no bridge"; exit 1; }
while read -r id role ip; do
  ns="m-$id" d="/machines/$id"
  mkdir -p "$d/etc-soak" "$d/etc-sandboxd" "$d/lib" "$d/run" "$d/srv" "$d/log"
  cp "/opt/soak/ud/$id.env" "$d/etc-soak/env"
  ip netns add "$ns"
  ip link add "v-$id" type veth peer name eth0 netns "$ns"
  ip link set "v-$id" master br-soak up
  ip netns exec "$ns" ip addr add "$ip/24" dev eth0
  ip netns exec "$ns" ip link set eth0 up
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip route add default via 10.77.0.1
  ip netns exec "$ns" unshare -m -p -f --mount-proc --propagation private bash -c "
    mount --bind $d/etc-soak /etc/soak && mount --bind $d/etc-sandboxd /etc/sandboxd &&
    mount --bind $d/lib /var/lib/sandboxd && mount --bind $d/run /run/sandboxd &&
    mount --bind $d/srv /srv && mount --bind $d/log /var/log && exec bash /opt/soak/soak/$role.sh" > "$d/console.log" 2>&1 &
  echo "SMOKE: started $id ($role) at $ip"
  sleep 2
done < /opt/soak/ud/machines.txt

end=$(( $(date +%s) + ${SOAK_SMOKE_WAIT_S:-1800} ))
seen=0
while (( $(date +%s) < end )); do
  n=$(grep -c . /machines/driver/console.log)
  if (( n > seen )); then sed -n "$((seen + 1)),${n}p" /machines/driver/console.log | grep '^SOAK '; seen=$n; fi
  grep -q '^SOAK DONE' /machines/driver/console.log && break
  sleep 5
done
grep -q '^SOAK DONE' /machines/driver/console.log || echo "SMOKE: the driver did not finish"
for f in /machines/*/console.log; do
  echo "== ${f%/console.log}"
  grep -vE '^SOAK ' "$f" | tail -12 | cut -c1-300
done
