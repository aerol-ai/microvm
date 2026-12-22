#!/bin/bash
# second-boot.sh: runs once, on the parent's second boot (poc-second-boot
# service), when the kernel has set the Nitro memory pool aside. It installs
# the tools (setup.sh), starts one Nitro Sandbox in direct mode and one in
# confidential mode (spawn.py), copies their POC lines to the serial console,
# and powers off. Powering off terminates the machine.
exec >>/var/log/poc.log 2>&1
# shellcheck source-path=SCRIPTDIR source=console.sh
. /opt/poc/parent/console.sh
rm -f /etc/poc-second-boot
finish() {
  say "DONE"
  sync
  # Time for run.sh to read the last lines before the machine goes away.
  sleep 60
  poweroff
}
trap finish EXIT
say "second boot $(date -u +%FT%TZ); kernel $(uname -r); $(grep -o 'nitro_enclaves.mempool=[^ ]*' /proc/cmdline || echo 'NO mempool on the kernel line')"
# AWS's minimum parent kernel for Nitro Sandboxes.
min=6.18.51-120.162
if ! printf '%s\n%s\n' "$min" "$(uname -r | sed 's/\.amzn2023.*//')" | sort -V -C; then
  say "WARNING: kernel $(uname -r) is older than $min, AWS's minimum for Nitro Sandboxes"
fi
t0=$(date +%s)
if ! bash /opt/poc/parent/setup.sh >/var/log/poc-setup.log 2>&1; then
  say "setup FAILED; last lines:"
  tail -15 /var/log/poc-setup.log | while IFS= read -r l; do say "  setup | $l"; done
  exit 0
fi
say "$(tail -1 /var/log/poc-setup.log) (setup took $(($(date +%s) - t0)) s)"
for mode in direct confidential; do
  timeout 600 python3 /opt/poc/parent/spawn.py --mode "$mode" 2>&1 | while IFS= read -r l; do
    case "$l" in
      "POC "*) say "${l#POC }" ;;
      *) echo "$l" ;;
    esac
  done
done
