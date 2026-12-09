#!/bin/bash
# vm-userdata.sh: part B of the M1 drill, on one EC2 machine (vm-n1.sh
# launches it). The chart refused WASM in a split worker pod, so N1's WASM
# question (+0.63 ms focused, +1.79 ms busy mix on Docker Desktop, #1430) is
# measured on a VM install: AerolVM from the commit's source
# (scripts/install.sh --build-from-source --with-containerd-engine), in
# privilege mode single, then split, then single, then split (ABAB on the
# same machine, so the hardware is the same for both). After the last split
# install, vm-build.py checks rootless BuildKit (plan task T6), which
# install.sh turns on in split. With BUILD_ONLY=1 (M1_VM_BUILD_ONLY) it
# installs once, in split, runs the build check, and skips the timing: no
# WASM modules, no V8, no bench settings. A source build's helper is
# unsigned; install.sh trusts the checkout for it, as for sandboxd. No key
# is used.
# VMN1 and VMB lines go to the serial console, which vm-n1.sh reads;
# everything else to /var/log/m1vm.log. The machine powers off (and so
# terminates) when done, or after @TTL_MIN@ minutes whatever happens.
BUILD_ONLY=@BUILD_ONLY@
# The serial console, which vm-n1.sh reads (a file in the kit's tests).
CONSOLE=/dev/console
exec >>/var/log/m1vm.log 2>&1
shutdown -h +@TTL_MIN@
say() { echo "VMN1 $*"; echo "VMN1 $*" >>"$CONSOLE"; }
finish() { say "DONE"; sync; sleep 120; poweroff; }
# to_console: each line to the log, and the kit's lines to the console too.
to_console() {
  local l
  while IFS= read -r l; do
    echo "$l"
    case "$l" in N1*|VMN1*|VMB*) echo "$l" >>"$CONSOLE" ;; esac
  done
}
export HOME=/root DEBIAN_FRONTEND=noninteractive
cd /root || { say "no /root"; finish; exit 0; }
say "start $(date -u +%FT%TZ); kernel $(uname -r); $(nproc) cpus; build only $BUILD_ONLY"
if ! { curl -fsS --retry 5 --retry-all-errors -o src.tgz "@SRC_URL@" &&
  curl -fsS --retry 5 --retry-all-errors -o kit.tgz "@KIT_URL@"; }; then
  say "staging download FAILED"; finish; exit 0
fi
mkdir -p src kit && tar -xzf src.tgz -C src && tar -xzf kit.tgz -C kit
gov="$(awk '/^go /{print $2; exit}' src/go.mod)"
# Go, unpacked only after its SHA-256 matches the one go.dev lists for it.
if ! { curl -fsSL --retry 5 -o go.json 'https://go.dev/dl/?mode=json&include=all' &&
  want="$(python3 -I -c 'import json, sys; print(next(f["sha256"] for r in json.load(open(sys.argv[1])) for f in r["files"] if f["filename"] == sys.argv[2]))' go.json "go${gov}.linux-amd64.tar.gz")" &&
  curl -fsSL --retry 5 -o go.tgz "https://go.dev/dl/go${gov}.linux-amd64.tar.gz" &&
  echo "$want  go.tgz" | sha256sum -c - >/dev/null &&
  tar -C /usr/local -xzf go.tgz; }; then
  say "Go ${gov} download FAILED or its SHA-256 did not match"; finish; exit 0
fi
export PATH=/usr/local/go/bin:$PATH GOFLAGS=-buildvcs=false

# The two WASM modules the busy mix refills (python, ruby), checked by
# their digests from integration-tests/fixtures/wasm/modules.yml. Only the
# timing needs them.
fetch_mod() { # fetch_mod <alias> <file>
  local ref dig
  ref="$(awk -v a="$1" '$0 ~ "alias: "a"$" {f=1} f && /ref:/ {gsub(/"/, "", $2); print $2; exit}' src/integration-tests/fixtures/wasm/modules.yml)"
  dig="$(awk -v a="$1" '$0 ~ "alias: "a"$" {f=1} f && /digest:/ {gsub(/"|sha256:/, "", $2); print $2; exit}' src/integration-tests/fixtures/wasm/modules.yml)"
  curl -fsSL --retry 5 -o "/root/wasm/$2" "$ref" && echo "$dig  /root/wasm/$2" | sha256sum -c - >/dev/null
}
if [[ "$BUILD_ONLY" != 1 ]]; then
  mkdir -p /root/wasm
  if ! { fetch_mod python python.wasm && fetch_mod ruby ruby.wasm; }; then say "WASM module download FAILED"; finish; exit 0; fi
fi
openssl rand -hex 24 >/root/pat && chmod 600 /root/pat

# install_mode <single|split>: install.sh in that mode (a re-run switches
# the node); for the timing, then the bench's settings and a restart.
install_mode() {
  local t0 sd h extra=()
  t0=$(date +%s)
  [[ "$BUILD_ONLY" == 1 ]] || extra=(--with-isolate)
  if ! (cd src && ./scripts/install.sh --with-containerd-engine "${extra[@]}" --privilege-mode "$1" \
      --public-host 127.0.0.1 --pat-token "$(cat /root/pat)" --build-from-source); then
    say "install $1 FAILED; last lines:"; tail -20 /var/log/m1vm.log | sed 's/^/VMN1   /' >>"$CONSOLE"
    return 1
  fi
  if [[ "$BUILD_ONLY" != 1 ]]; then
    install -d /var/lib/sandboxd/wasm/modules
    install -m 0644 /root/wasm/python.wasm /root/wasm/ruby.wasm /var/lib/sandboxd/wasm/modules/
    # The warm pool with the resident host off, as #1430 measured it; two
    # modules of 8 slots each (16 slots refilling in the busy mix).
    cat >>/etc/sandboxd/sandboxd.env <<'ENV'

# M1 drill part B (vm-userdata.sh)
SB_ENABLE_WASM=true
SB_WASM_POOL_ENABLED=true
SB_WASM_RESIDENT_HOST_ENABLED=false
SB_WASM_POOL_DEPTH_DEFAULT=8
SB_WASM_STANDARD_MODULES=python=python.wasm,ruby=ruby.wasm
SB_ISOLATE_POOL_DEPTH_DEFAULT=8
ENV
    systemctl restart aerolvm-rootd 2>/dev/null || true
    systemctl restart sandboxd
  fi
  for _ in $(seq 1 60); do curl -fsS -m 3 http://127.0.0.1:21212/health >/dev/null 2>&1 && break; sleep 2; done
  [[ "$BUILD_ONLY" == 1 ]] || say "isolate: $(grep -E '^SB_(ENABLE_ISOLATE|ISOLATE_USE_JAIL)=' /etc/sandboxd/sandboxd.env | tr '\n' ' ')root mount $(findmnt -no PROPAGATION /)"
  # The user of sandboxd.service's main process, as vm-build.py reads it:
  # the egress gateway, the WASM workers and the V8 jail shim run the same
  # binary as other users, so the first process named sandboxd can be any
  # of them. none: the unit has no main process; unknown: it is gone.
  sd=$(systemctl show -p MainPID --value sandboxd.service 2>/dev/null)
  if [[ "$sd" =~ ^[1-9][0-9]*$ ]]; then sd=$(ps -o user= -p "$sd"); else sd=none; fi
  # is-active prints a state (inactive for a unit that is not there) and
  # fails for every state but active: keep what it printed, on one line;
  # none only when it printed nothing.
  h=$(systemctl is-active aerolvm-rootd 2>/dev/null) || true
  say "installed $1 in $(( $(date +%s) - t0 ))s; sandboxd user ${sd:-unknown}; helper ${h:-none}"
}

# bench <mode> <block>: the WASM and V8 warm creates (vm-bench.py). Block 1
# (single) pairs with block 2 (split), block 3 with block 4.
bench() {
  sleep 30   # pools fill
  python3 kit/vm-bench.py --mode "$1" --pair $(( ($2 + 1) / 2 )) --rounds @ROUNDS@ --busy-rounds @BUSY@ \
    --pat-file /root/pat 2>&1 | to_console
}

# build_check: vm-build.py's facts about rootless BuildKit on this split
# install, one VMB line each; vm-n1.sh grades them. The VM has no SSH: if
# vm-build.py ends with an error, its last stderr lines go to the console
# too, as install_mode's do.
build_check() {
  local rc
  say "build check: rootless BuildKit (vm-build.py)"
  python3 -I kit/vm-build.py --pat-file /root/pat 2>vm-build.err | to_console
  rc=${PIPESTATUS[0]}
  cat vm-build.err
  if [[ "$rc" != 0 ]]; then
    say "vm-build.py exited $rc; last lines:"
    tail -8 vm-build.err | cut -c1-300 | sed 's/^/VMN1   /' >>"$CONSOLE"
  fi
  # The two units' own last lines, as evidence (not graded).
  journalctl -u buildkit -u aerolvm-build-net --no-pager -n 4 2>/dev/null | cut -c1-300 | sed 's/^/VMB info buildkit-log: /' | to_console
}

# run_blocks: the installs, and what runs after each. The timing: single,
# split, single, split, the bench after each, then the build check after
# the last split. Build only: one split install, then the build check.
run_blocks() {
  local modes="single split single split" mode block=0 last=4
  if [[ "$BUILD_ONLY" == 1 ]]; then modes="split"; last=1; fi
  for mode in $modes; do
    block=$((block + 1))
    install_mode "$mode" || return 1
    [[ "$BUILD_ONLY" == 1 ]] || bench "$mode" "$block"
    if (( block == last )); then build_check; fi
  done
}

run_blocks || { finish; exit 0; }
journalctl -u sandboxd -u aerolvm-rootd --no-pager 2>/dev/null | grep -E 'level=(WARN|ERROR)' | tail -6 | cut -c1-300 | sed 's/^/VMN1   log: /' >>"$CONSOLE"
finish
