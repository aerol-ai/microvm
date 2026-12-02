#!/bin/bash
# fchost-userdata.sh: the Firecracker host checks on one EC2 machine with
# nested virtualization, rendered by fchost.sh. Ubuntu 24.04. It installs
# AerolVM single mode with Firecracker from the staged commit
# (scripts/install.sh --with-firecracker --build-from-source; the jailer is
# on, its default), runs fchost-check.py (which turns the warm VM pool on
# itself), and PUTs its logs and results to the results link. FCH lines go
# to the serial console, which fchost.sh reads; nothing comes in over the
# network. The machine powers off when done, or after @TTL_MIN@ minutes
# whatever happens; powering off terminates it.
exec >>/var/log/fch.log 2>&1
shutdown -h +@TTL_MIN@
say() { echo "FCH $*"; echo "FCH $*" >/dev/console; }
results=/root/fch-results
mkdir -p "$results"
# mask: the throwaway admin token (/root/pat, made below) never reaches
# fch.log, the console or the results; it is hex, so it is safe in sed.
mask() {
  if [ -s /root/pat ]; then sed -u "s/$(cat /root/pat)/<pat>/g"; else cat; fi
}
# finish: results up, then DONE. The console is read every 20 s from
# outside: stay up long enough after the last line for it to be read.
finish() {
  journalctl -u sandboxd --no-pager 2>/dev/null | mask | gzip -c >"$results/sandboxd-journal.log.gz"
  dmesg 2>/dev/null | tail -400 >"$results/dmesg-tail.txt"
  mask </var/log/fch.log >"$results/fch.log" 2>/dev/null
  tar -czf /root/fch-results.tgz -C /root fch-results
  if curl -fsS --retry 3 -X PUT -T /root/fch-results.tgz '@RESULTS_URL@' -o /dev/null; then
    say "results uploaded ($(stat -c %s /root/fch-results.tgz) bytes)"
  else
    say "results upload FAILED"
  fi
  say "DONE"
  sync
  sleep 90
  poweroff
}
export HOME=/root DEBIAN_FRONTEND=noninteractive
cd /root || exit 0
imds() {
  local t
  t="$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')"
  curl -fsS -H "X-aws-ec2-metadata-token: $t" "http://169.254.169.254/latest/meta-data/$1"
}
say "start $(date -u +%FT%TZ) on $(imds instance-type); kernel $(uname -r); $(nproc) cpus, $(grep -c -w vmx /proc/cpuinfo) with vmx"
[ -e /dev/kvm ] || modprobe kvm_intel
if [ ! -e /dev/kvm ]; then say "/dev/kvm ABSENT"; finish; exit 0; fi

# The source and the kit, each checked against the SHA-256 fchost.sh took.
fetch() { # <file> <url> <sha256>
  curl -fsS --retry 5 --retry-all-errors -o "$1" "$2" && echo "$3  $1" | sha256sum -c --quiet -
}
if ! fetch src.tgz '@SRC_URL@' '@SRC_SHA@' || ! fetch kit.tgz '@KIT_URL@' '@KIT_SHA@'; then
  say "staging download FAILED or checksum wrong"; finish; exit 0
fi
mkdir -p src kit && tar -xzf src.tgz -C src && tar -xzf kit.tgz -C kit
gov="$(awk '/^go /{print $2; exit}' src/go.mod)"
curl -fsSL --retry 5 "https://go.dev/dl/go${gov}.linux-amd64.tar.gz" | tar -C /usr/local -xz
export PATH=/usr/local/go/bin:$PATH GOFLAGS=-buildvcs=false
( umask 077 && openssl rand -hex 24 >/root/pat )
t0=$(date +%s)
# The installer's output goes through mask, so fch.log never holds the token.
if ! (cd src && ./scripts/install.sh --with-firecracker --public-host 127.0.0.1 --pat-token "$(cat /root/pat)" --build-from-source 2>&1 | mask
  exit "${PIPESTATUS[0]}"); then
  say "install FAILED; last lines:"; tail -20 /var/log/fch.log | sed 's/^/FCH   /' >/dev/console; finish; exit 0
fi
say "install done in $(( $(date +%s) - t0 ))s; $(/usr/local/bin/firecracker --version 2>&1 | head -1); jailer user: $(getent passwd sandboxd-jailer)"

# Only FCH lines go to the console (it keeps its last 64 KB); the rest is
# in the results.
python3 -I kit/fchost-check.py run --depth @DEPTH@ --warm-samples @SAMPLES@ 2>&1 | mask | while IFS= read -r l; do
  echo "$l"
  case "$l" in FCH*) echo "$l" >/dev/console ;; esac
done
finish
