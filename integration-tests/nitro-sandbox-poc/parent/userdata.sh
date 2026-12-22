#!/bin/bash
# userdata.sh: the parent's first boot (EC2 user data, rendered by run.sh).
# It unpacks the kit, sets a power-off deadline that holds across the
# reboot, reserves the Nitro memory pool on the kernel line, and reboots
# once. The kernel sets the pool aside only at boot, and every sandbox's
# memory comes from it. second-boot.sh does the rest.
exec >>/var/log/poc.log 2>&1
mkdir -p /opt/poc
command -v tar >/dev/null || dnf -y -q install tar gzip
if ! base64 -d <<'KIT' | tar -xz -C /opt/poc; then
@KIT@
KIT
  echo "POC 0001 kit unpack FAILED" >/dev/console
  echo "POC 0002 DONE" >/dev/console
  sleep 60
  poweroff
  exit 0
fi
# shellcheck source-path=SCRIPTDIR source=console.sh
. /opt/poc/parent/console.sh

# The deadline: powering off terminates the machine (run.sh launches it
# with shutdown behavior "terminate"). Re-armed on every boot, since a
# reboot cancels a scheduled shutdown.
ttl_min='@TTL_MIN@'
echo "$(($(date +%s) + ttl_min * 60))" >/etc/poc-deadline
cat >/usr/local/sbin/poc-deadline <<'SH'
#!/bin/sh
left=$(( ($(cat /etc/poc-deadline) - $(date +%s)) / 60 ))
[ "$left" -gt 1 ] || left=1
shutdown -h +"$left"
SH
chmod 755 /usr/local/sbin/poc-deadline
cat >/etc/systemd/system/poc-deadline.service <<'UNIT'
[Unit]
Description=Nitro Sandbox POC power-off deadline
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/poc-deadline
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/poc-second-boot.service <<'UNIT'
[Unit]
Description=Nitro Sandbox POC (second boot)
After=network-online.target poc-deadline.service
Wants=network-online.target
ConditionPathExists=/etc/poc-second-boot
[Service]
Type=simple
ExecStart=/bin/bash /opt/poc/parent/second-boot.sh
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now poc-deadline.service
systemctl enable poc-second-boot.service

say "first boot $(date -u +%FT%TZ); $(nproc) vCPU; kernel $(uname -r); /dev/nitro_enclaves: $(ls -l /dev/nitro_enclaves 2>&1 | cut -c1-60)"
if ! grubby --update-kernel=ALL --args="nitro_enclaves.mempool=@POOL@"; then
  say "grubby FAILED: cannot reserve the Nitro memory pool"
  say "DONE"
  sleep 60
  poweroff
  exit 0
fi
say "reserved the Nitro memory pool (nitro_enclaves.mempool=@POOL@); rebooting"
touch /etc/poc-second-boot
sync
reboot
