#!/usr/bin/env bash
# soak.sh: a multi-machine soak of a real cluster on EC2 (issue #84): 5
# servers, 50 workers and 2 gateways, each a real sandboxd, for SOAK_HOURS,
# with a worker killed for good and the Raft leader stopped part way.
#
#   soak.sh <name> estimate         the cost table; makes nothing, calls nothing
#   soak.sh <name> preflight        every local step for real: the build, the
#                                   kit, each machine's user data; no AWS call
#   soak.sh <name> smoke            the machines' own scripts, run for real in
#                                   one local privileged Linux container (3
#                                   servers, 4 workers, 1 gateway, 6 minutes);
#                                   no AWS call. Docker; heavy, so on a shared
#                                   machine run it through its job limiter
#   DRY_RUN=1 soak.sh <name> run    preflight for real, then every AWS call
#                                   printed and none made
#   soak.sh <name> run              estimate gate, preflight, stage, launch,
#                                   soak, report, down
#   soak.sh <name> down             the run's machines terminated, its security
#                                   group and kit object deleted; never gated
#   soak.sh <name> awscheck         read-only AWS calls: what run needs from the
#                                   account is there (bucket, VPC, subnet room,
#                                   AMI, types, vCPU quota); makes nothing
#
# The machines (servers m7i.large, worker machines m7i.xlarge holding 25
# stand-in workers each, a driver m7i.large) and the soak are the cell
# bench's design (cellbench.sh): a stand-in is a real sandboxd that runs
# only WASM sandboxes, so 25 fit on one machine. What the driver checks,
# and the verdict's rows, are in soak/driver.sh.
#
# Cost guards:
#   - estimate first: run refuses when the worst case (every machine alive
#     until its own shutdown timer) passes SOAK_CEILING_USD (default 15);
#   - each machine's user data starts with `shutdown -h +<TTL>` and the
#     machines launch with shutdown behavior terminate, so AWS ends each one
#     at its TTL whatever this laptop does;
#   - every machine powers off SOAK_DONE_GRACE_S after the driver is done;
#   - run ends with down (an EXIT trap), and keeps the laptop awake while it
#     waits (caffeinate, on macOS).
# Nothing goes from this machine to a node directly: the kit goes through
# the artifact bucket (a presigned link). The machines talk on the private
# network only: their security group admits only itself.
set -euo pipefail
# mapfile and associative arrays: refuse macOS's /bin/bash 3.2 before anything runs.
(( BASH_VERSINFO[0] >= 4 )) || { echo "soak: needs bash 4 or later (this is $BASH_VERSION)" >&2; exit 2; }
name="${1:?usage: soak.sh <name> estimate|userdata|preflight|smoke|awscheck|run|down}"
shift
[[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]] || { echo "soak: the name is 1-24 of a-z, 0-9 and -" >&2; exit 2; }
(( $# > 0 )) || { echo "soak: name a step: estimate, userdata, preflight, smoke, awscheck, run or down" >&2; exit 2; }
dry="${DRY_RUN:-0}"
[[ "$dry" == 0 || "$dry" == 1 ]] || { echo "soak: DRY_RUN is 0 or 1" >&2; exit 2; }

here="${SOAK_HERE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
root="${SOAK_ROOT:-$(git -C "$here" rev-parse --show-toplevel)}"
sd="${SOAK_STATE_DIR:-$here/.state/$name}"
# run and smoke last an hour or more, and bash reads a script as it runs it:
# they run from a copy of this script and of soak/ made now, so an edit or
# a branch switch in the checkout cannot change them half way.
if [[ -z "${SOAK_HERE:-}" && " $* " =~ \ (run|smoke)\  ]]; then
  mkdir -p "$sd/running"
  cp "$here/soak.sh" "$sd/running/soak.sh"
  cp -R "$here/soak" "$sd/running/"
  SOAK_HERE="$sd/running" SOAK_ROOT="$root" SOAK_STATE_DIR="$sd" exec bash "$sd/running/soak.sh" "$name" "$@"
fi
region="${SOAK_REGION:-us-east-1}"

n_servers="${SOAK_SERVERS_N:-5}"
n_workers="${SOAK_WORKERS:-50}"
n_wm="${SOAK_WORKER_MACHINES:-2}"
n_gw="${SOAK_GATEWAYS_N:-2}"
hours="${SOAK_HOURS:-4}"
server_type="${SOAK_SERVER_TYPE:-m7i.large}"
worker_type="${SOAK_WORKER_TYPE:-m7i.xlarge}"
driver_type="${SOAK_DRIVER_TYPE:-m7i.large}"
disk_gb="${SOAK_DISK_GB:-20}"
ceiling="${SOAK_CEILING_USD:-15}"
live="${SOAK_LIVE:-500}"
churn="${SOAK_CHURN:-60}"
grace_s="${SOAK_DONE_GRACE_S:-600}"
poweroff="shutdown -h now"
soak_min=$(awk -v h="$hours" 'BEGIN { printf "%d", h * 60 }')
# Minutes: boot and join before the soak, and after it the verdict, the
# done grace and the teardown. The TTL is the hard stop on each machine:
# the soak plus the longest the driver may take around it (the join wait,
# up to 30 min; the placement wait, 5; the drills, about 5; the verdict
# and the done grace, 15) and 20 to spare.
boot_min=25 wrap_min=$(( 5 + grace_s / 60 + 5 ))
ttl_min=$(( soak_min + 75 ))
per=$(( (n_workers + n_wm - 1) / n_wm ))

say() { echo "[$(date -u +%T)] $*" | tee -a "$sd/soak.log"; }
die() { say "soak: $*"; exit 1; }

check_shape() {
  (( n_servers >= 3 && n_servers <= 7 && n_servers % 2 == 1 )) || die "SOAK_SERVERS_N is 3, 5 or 7 (a Raft quorum; at most 7 servers)"
  (( n_wm >= 1 && n_workers >= 2 && per <= 60 )) || die "at least 2 workers, at most 60 a machine"
  (( n_gw >= 1 && n_gw <= 4 )) || die "SOAK_GATEWAYS_N is 1 to 4 (a cell of more than 10 needs a gateway tier)"
  (( soak_min >= 6 )) || die "SOAK_HOURS gives at least 6 minutes"
  (( live >= churn && churn >= 1 )) || die "SOAK_LIVE is at least SOAK_CHURN, which is at least 1"
}

# --- estimate -----------------------------------------------------------------
# On-demand prices, us-east-1, Linux (AWS's price list, 2026-12); each can be
# overridden with SOAK_PRICE_<TYPE> (m7i.large: SOAK_PRICE_M7I_LARGE).
estimate() {
  python3 -I - "$n_servers" "$server_type" "$n_wm" "$worker_type" "$driver_type" "$disk_gb" \
    "$boot_min" "$soak_min" "$wrap_min" "$ttl_min" "$ceiling" <<'PY'
import os, sys
ns, st, nw, wt, dt = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
disk, boot, soak, wrap, ttl, ceiling = int(sys.argv[6]), *map(int, sys.argv[7:11]), float(sys.argv[11])
price = {"m7i.large": 0.1008, "m7i.xlarge": 0.2016, "m7i.2xlarge": 0.4032, "m7i.4xlarge": 0.8064,
         "c7i.large": 0.08925, "c7i.xlarge": 0.1785, "t3.medium": 0.0416}
def p(t):
    v = os.environ.get("SOAK_PRICE_" + t.upper().replace(".", "_"))
    if v is None and t not in price:
        sys.exit(f"soak: no price for {t}; set SOAK_PRICE_{t.upper().replace('.', '_')}")
    return float(v) if v is not None else price[t]
IPV4, GP3 = 0.005, 0.08 / 730            # each public IPv4, gp3 GiB-month, per hour
rows = [("server", ns, st), ("worker machine", nw, wt), ("driver", 1, dt)]
n = sum(r[1] for r in rows)
per_h = sum(c * p(t) for _, c, t in rows) + n * (IPV4 + disk * GP3)
plan_h = (boot + soak + wrap) / 60
worst_h = ttl / 60
print(f"soak plan: {ns} servers + {nw} worker machines + 1 driver = {n} machines, {disk} GiB gp3 each")
for what, c, t in rows:
    print(f"  {c} x {t:<12} {what:<15} ${p(t):.4f}/h each")
print(f"  + public IPv4 and disk         ${n * (IPV4 + disk * GP3):.4f}/h for all {n}")
print(f"  = ${per_h:.4f} an hour for the whole run")
print(f"timeline: boot+join {boot} min, soak {soak} min, verdict+grace+down {wrap} min = {plan_h:.2f} h")
print(f"planned:  ${per_h * plan_h:.2f}  ({n * plan_h:.1f} machine-hours)")
print(f"worst:    ${per_h * worst_h:.2f}  ({n * worst_h:.1f} machine-hours; every machine alive until its shutdown timer at {ttl} min)")
print(f"ceiling:  ${ceiling:.2f} (SOAK_CEILING_USD)")
if per_h * worst_h > ceiling:
    print(f"REFUSED: the worst case ${per_h * worst_h:.2f} is over the ceiling ${ceiling:.2f}; shorten SOAK_HOURS")
    sys.exit(3)
PY
}

# --- build and kit ----------------------------------------------------------------
# build <goarch> <out dir>: sandboxd (CGO, zig cc: the release's glibc floor)
# and toolboxd for linux, from AEROL_BUILD_REF (default HEAD) as git archive
# gives it: nothing is written to the repository. Reused when the ref matches.
build() {
  local arch="$1" out="$2" ref target src
  ref="$(git -C "$root" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
  if [[ -x "$out/sandboxd" && -x "$out/toolboxd" && "$(cat "$out/ref" 2>/dev/null)" == "$ref-$arch" ]]; then
    say "build: reusing $arch binaries of ${ref:0:12}"; return 0
  fi
  target="$(sed -n "s/^ZIG_TARGET_${arch}=\"\(.*\)\"/\1/p" "$root/integration-tests/lib/build.sh")"
  [[ -n "$target" ]] || die "no zig target for $arch in integration-tests/lib/build.sh"
  src="$sd/src-${ref:0:12}"
  mkdir -p "$src" "$out"
  git -C "$root" archive "$ref" | tar -x -C "$src"
  say "build: sandboxd and toolboxd for linux/$arch at ${ref:0:12}"
  (cd "$src" && CGO_ENABLED=1 GOOS=linux GOARCH="$arch" CC="zig cc -target $target" CXX="zig c++ -target $target" \
    go build -buildvcs=false -trimpath -ldflags "-X github.com/aerol-ai/microvm/internal/version.Version=soak-${ref:0:12}" \
    -o "$out/sandboxd" ./cmd/sandboxd &&
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -trimpath -o "$out/toolboxd" ./cmd/toolboxd) ||
    die "build failed"
  echo "$ref-$arch" > "$out/ref"
}
# elf_arch <file>: x86-64 or aarch64, read from the ELF header.
elf_arch() {
  python3 -I -c 'import sys; b=open(sys.argv[1],"rb").read(20); print({62:"x86-64",183:"aarch64"}.get(int.from_bytes(b[18:20],"little"),"?") if b[:4]==b"\x7fELF" else "not-elf")' "$1"
}
# kit <bin dir> <tgz> [with-ud]: the binaries, the empty WASM module the
# stand-ins run, and the machines' scripts; the smoke's also carries the
# machines' env files (the EC2 kit never does: they hold the admin token).
kit() {
  local bin="$1" tgz="$2" k="${2%.tgz}"
  mkdir -p "$k/bin" "$k/soak"
  cp "$bin/sandboxd" "$bin/toolboxd" "$k/bin/"
  printf '\x00asm\x01\x00\x00\x00' > "$k/bin/soak.wasm"
  cp "$here"/soak/{lib,server,workers,driver}.sh "$k/soak/"
  if [[ "${3:-}" == with-ud ]]; then
    mkdir -p "$k/ud" && cp "$sd"/ud/*.env "$sd/ud/machines.txt" "$k/ud/"
    tar -C "$k" -czf "$tgz" bin soak ud
  else
    tar -C "$k" -czf "$tgz" bin soak
  fi
}

# --- user data ------------------------------------------------------------------
# The plan's addresses: with real ones from the subnet in run, stand-ins in
# preflight and DRY_RUN.
s_ips=() m_ips=() m_addrs=() m_prefixes=() drv_ip="" admin="" kit_url="" subnet="" sg="" ami=""
expect_ids() {
  local i m k
  for i in $(seq 1 "$n_servers"); do echo "s$i"; done
  for m in $(seq 1 "$n_wm"); do
    for k in $(seq 1 "$(machine_workers "$m")"); do printf 'w%02d-%02d\n' "$m" "$k"; done
  done
  for i in $(seq 1 "$n_gw"); do echo "g$i"; done
}
# machine_workers <m>: how many workers machine m holds (the last takes the rest).
machine_workers() { local left=$(( n_workers - per * ($1 - 1) )); echo $(( left < per ? left : per )); }
gateway_ips() { tr ' ' '\n' <<<"${m_addrs[0]}" | sed -n "$(( per + 1 )),$(( per + n_gw ))p" | paste -sd' ' -; }

# render: for every machine, its parameters ($sd/ud/<id>.env, what
# /etc/soak/env holds on it) and its user data ($sd/ud/<id>.sh), and the
# list "<id> <role> <address>" (machines.txt; the smoke starts from it).
render() {
  local i m mm ids machines="" ud="$sd/ud"
  mkdir -p "$ud"
  : > "$ud/machines.txt"
  ids="$(expect_ids | paste -sd' ' -)"
  common() {
    printf '%s\n' SOAK_KIT=/opt/soak "SOAK_ADMIN=$admin" "SOAK_S1=${s_ips[0]}" "SOAK_DRIVER=$drv_ip" \
      "SOAK_POWEROFF=\"$poweroff\"" "SOAK_DONE_GRACE_S=$grace_s"
  }
  for i in $(seq 1 "$n_servers"); do
    { common; printf '%s\n' "SOAK_ID=s$i" "SOAK_IP=${s_ips[$((i - 1))]}" \
        "SOAK_SERVER_IDS=\"$(seq 1 "$n_servers" | sed 's/^/s/' | paste -sd' ' -)\""; } > "$ud/s$i.env"
    echo "s$i server ${s_ips[$((i - 1))]}" >> "$ud/machines.txt"
    machines+="s$i=${s_ips[$((i - 1))]} "
  done
  for m in $(seq 1 "$n_wm"); do
    mm="m$(printf %02d "$m")"
    { common; printf '%s\n' "SOAK_MACHINE=$mm" "SOAK_PER=$(machine_workers "$m")" \
        "SOAK_GATEWAYS_HERE=$([ "$m" = 1 ] && echo "$n_gw" || echo 0)" SOAK_GW_FIRST=1 \
        "SOAK_ADDRS=\"${m_addrs[$((m - 1))]}\""; } > "$ud/$mm.env"
    echo "$mm workers ${m_ips[$((m - 1))]}" >> "$ud/machines.txt"
    machines+="$mm=${m_ips[$((m - 1))]} "
  done
  { common; printf '%s\n' "SOAK_SERVERS=\"${s_ips[*]}\"" "SOAK_GATEWAYS=\"$(gateway_ips)\"" \
      "SOAK_EXPECT=\"$ids\"" "SOAK_MACHINES=\"${machines% }\"" \
      "SOAK_MIN=$soak_min" "SOAK_LIVE=$live" "SOAK_CHURN=$churn" \
      SOAK_KILL_WORKER=w01-01 SOAK_KILL_WORKER_MACHINE=m01 \
      "SOAK_KILL_WORKER_AT=${SOAK_KILL_WORKER_AT:-$(( soak_min * 2 / 5 ))}" \
      "SOAK_LEADER_AT=${SOAK_LEADER_AT:-$(( soak_min * 7 / 10 ))}" \
      "SOAK_LEADER_DOWN_S=${SOAK_LEADER_DOWN_S:-30}" "SOAK_JOIN_WAIT_S=${SOAK_JOIN_WAIT_S:-1800}" \
      "SOAK_FAILOVER_S=${SOAK_FAILOVER_S:-120}" "SOAK_LEADER_S=${SOAK_LEADER_S:-30}" \
      "SOAK_OK_PCT=${SOAK_OK_PCT:-99.9}" "SOAK_CREATE_P99_MS=${SOAK_CREATE_P99_MS:-1000}" \
      "SOAK_APPLY_P99_MS=${SOAK_APPLY_P99_MS:-25}" "SOAK_GROWTH_PCT=${SOAK_GROWTH_PCT:-25}"; } > "$ud/driver.env"
  echo "driver driver $drv_ip" >> "$ud/machines.txt"
  while read -r i m _; do userdata "$m" "$i" "$ud/$i.env" > "$ud/$i.sh"; done < "$ud/machines.txt"
}
userdata() { # <role> <id> <env file>
  cat <<EOF
#!/bin/bash
# soak.sh $name: $2 ($1). The guard first: whatever happens next, this
# machine powers off at its TTL, and its shutdown behavior terminates it.
shutdown -h +$ttl_min
exec > >(tee -a /var/log/soak.log /dev/console) 2>&1
mkdir -p /etc/soak /opt/soak
cat > /etc/soak/env <<'ENV'
$(cat "$3")
ENV
for try in 1 2 3 4 5 6 7 8 9 10; do
  curl -fsSL -m 120 -o /opt/soak/kit.tgz '$kit_url' && tar -C /opt/soak -xzf /opt/soak/kit.tgz && break
  sleep 10
done
[ -f /opt/soak/soak/$1.sh ] || { echo "SOAKNODE $2 kit download FAILED"; shutdown -h now; }
exec bash /opt/soak/soak/$1.sh
EOF
}
# check_userdata: each machine's user data parses, fits EC2's 16 KB, and
# its first command is the shutdown timer.
check_userdata() {
  local f first
  for f in "$sd"/ud/*.sh; do
    bash -n "$f" || die "user data $f does not parse"
    (( $(wc -c < "$f") <= 16384 )) || die "user data $f is over EC2's 16 KB"
    first="$(grep -v '^#' "$f" | grep -m1 .)"
    [[ "$first" == "shutdown -h +$ttl_min" ]] || die "user data $f does not start with the shutdown timer (first: $first)"
  done
}

# render_offline: every machine's user data, with stand-in addresses in a
# /20 like the default VPC's and a fresh token, checked.
render_offline() {
  admin="$(openssl rand -hex 24)"
  kit_url="https://example.invalid/kit.tgz"
  plan_addresses 10.0.0.0/20 ""
  render
  check_userdata
}

# --- preflight ------------------------------------------------------------------
preflight() {
  local t v
  check_shape
  for t in go zig python3 openssl tar git aws; do command -v "$t" >/dev/null || die "preflight: $t is not installed"; done
  estimate > "$sd/estimate.txt" || { cat "$sd/estimate.txt"; die "preflight: the estimate refused"; }
  build amd64 "$sd/bin-amd64"
  for t in sandboxd toolboxd; do
    v="$(elf_arch "$sd/bin-amd64/$t")"
    [[ "$v" == x86-64 ]] || die "preflight: $t is $v, not linux x86-64"
  done
  for t in "$here"/soak/*.sh; do bash -n "$t" || die "preflight: $t does not parse"; done
  if command -v shellcheck >/dev/null; then
    shellcheck -S error -s bash "$here"/soak/*.sh || die "preflight: shellcheck found errors"
  fi
  kit "$sd/bin-amd64" "$sd/kit.tgz"
  (( $(wc -c < "$sd/kit.tgz") < 200000000 )) || die "preflight: the kit is over 200 MB"
  render_offline
  say "preflight ok: tools, estimate, linux/amd64 build $(cut -c1-12 "$sd/bin-amd64/ref"), kit $(( $(wc -c < "$sd/kit.tgz") / 1048576 )) MB, $(ls "$sd"/ud/*.sh | wc -l | tr -d ' ') machines' user data"
}

# plan_addresses <subnet cidr> <used addresses file>: fixed addresses deep
# in the subnet for the servers, the driver and the worker machines, and
# each worker machine's /28 prefixes, past any address or prefix in use.
plan_addresses() {
  local out m needs=""
  # Machine 1 also holds the gateways.
  for m in $(seq 1 "$n_wm"); do needs+="$(( $(machine_workers "$m") + (m == 1 ? n_gw : 0) )) "; done
  out="$(python3 -I - "$1" "$n_servers" "$n_wm" "$needs" "${2:-}" <<'PY'
import ipaddress, sys
net = ipaddress.ip_network(sys.argv[1]); ns, nw = int(sys.argv[2]), int(sys.argv[3])
needs = [int(x) for x in sys.argv[4].split()]
used = open(sys.argv[5]).read().split() if sys.argv[5] else []
taken = [ipaddress.ip_network(x if "/" in x else x + "/32", strict=False) for x in used if x != "None"]
fixed = [net.network_address + 2700 + i for i in range(ns + 1 + nw)]
for a in fixed:
    if any(ipaddress.ip_network(f"{a}/32").overlaps(t) for t in taken):
        sys.exit(f"soak: {a} is in use in {net}")
taken += [ipaddress.ip_network(f"{a}/32") for a in fixed]
blocks = [-(-n // 16) for n in needs]
pref = []
for off in range(3584, net.num_addresses - 16, 16):
    b = ipaddress.ip_network(f"{net.network_address + off}/28")
    if not any(b.overlaps(t) for t in taken):
        pref.append(b)
    if len(pref) == sum(blocks):
        break
if len(pref) < sum(blocks):
    sys.exit(f"soak: only {len(pref)} free /28 prefixes in {net}, need {sum(blocks)}")
print("S", *fixed[:ns]); print("D", fixed[ns]); print("M", *fixed[ns + 1:])
for m in range(nw):
    mine = pref[sum(blocks[:m]):sum(blocks[:m + 1])]
    print("P", *mine); print("A", *[a for p in mine for a in p][:needs[m]])
PY
)" || die "address plan failed"
  read -r -a s_ips <<<"$(awk '$1 == "S" { $1 = ""; print }' <<<"$out")"
  drv_ip="$(awk '$1 == "D" { print $2 }' <<<"$out")"
  read -r -a m_ips <<<"$(awk '$1 == "M" { $1 = ""; print }' <<<"$out")"
  mapfile -t m_prefixes < <(awk '$1 == "P" { $1 = ""; sub(/^ /, ""); print }' <<<"$out")
  mapfile -t m_addrs < <(awk '$1 == "A" { $1 = ""; sub(/^ /, ""); print }' <<<"$out")
}

# --- AWS --------------------------------------------------------------------------
# awsx: every AWS call of run and down. DRY_RUN=1 prints it and answers with
# a stand-in.
awsx() {
  if [[ "$dry" == 1 ]]; then
    echo "DRY aws --region $region $*" >&2
    case "$1 $2" in
      "sts get-caller-identity") echo dry-account ;;
      "ec2 describe-vpcs") echo vpc-dry ;;
      "ec2 describe-subnets") printf 'subnet-dry\t10.0.0.0/20\n' ;;
      "ec2 create-security-group") echo sg-dry ;;
      "ssm get-parameter") echo ami-dry ;;
      "ec2 run-instances") echo "i-dry$RANDOM" ;;
      "s3 presign") echo "https://example.invalid/kit.tgz" ;;
    esac
    return 0
  fi
  command aws --region "$region" "$@"
}
tags() { # <resource type>
  printf 'ResourceType=%s,Tags=[{Key=Name,Value=aerol-soak-%s},{Key=aerol:run,Value=%s},{Key=aerol:kit,Value=soak},{Key=aerol:ttl,Value=%s}]' \
    "$1" "$name" "$name" "$ttl_iso"
}
run_instance() { # <user data file> <type> <ip> [prefixes]
  local ni="DeviceIndex=0,SubnetId=$subnet,Groups=$sg,AssociatePublicIpAddress=true,PrivateIpAddress=$3"
  [[ -n "${4:-}" ]] && ni+=",Ipv4Prefixes=[$(for p in $4; do printf '{Ipv4Prefix=%s},' "$p"; done | sed 's/,$//')]"
  awsx ec2 run-instances --image-id "$ami" --instance-type "$2" --network-interfaces "$ni" \
    --instance-initiated-shutdown-behavior terminate --user-data "file://$1" \
    --block-device-mappings "DeviceName=/dev/xvda,Ebs={VolumeSize=$disk_gb,VolumeType=gp3,DeleteOnTermination=true}" \
    --tag-specifications "$(tags instance)" "$(tags volume)" \
    --query 'Instances[0].InstanceId' --output text
}
console() { awsx ec2 get-console-output --instance-id "$1" --latest --query Output --output text 2>/dev/null || true; }

down() {
  local ids sg_id acct
  say "down: terminating the run's machines"
  ids="$(awsx ec2 describe-instances --filters "Name=tag:aerol:run,Values=$name" "Name=tag:aerol:kit,Values=soak" \
    "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" --query 'Reservations[].Instances[].InstanceId' --output text || true)"
  ids="$(echo "$ids $(cat "$sd/instances" 2>/dev/null)" | tr ' \t' '\n\n' | grep '^i-' | sort -u | paste -sd' ' -)"
  if [[ -n "$ids" ]]; then
    awsx ec2 terminate-instances --instance-ids $ids >/dev/null || true
    awsx ec2 wait instance-terminated --instance-ids $ids || say "down: not all terminated yet: $ids"
  fi
  sg_id="$(awsx ec2 describe-security-groups --filters "Name=group-name,Values=aerol-soak-$name" --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || true)"
  if [[ -n "$sg_id" && "$sg_id" != None ]]; then
    awsx ec2 delete-security-group --group-id "$sg_id" >/dev/null || say "down: delete security group $sg_id by hand"
  fi
  if [[ -s "$sd/kit-key" ]]; then
    acct="$(awsx sts get-caller-identity --query Account --output text)"
    awsx s3 rm --only-show-errors "s3://aerol-itest-artifacts-$acct/$(cat "$sd/kit-key")" || true
  fi
  left="$(awsx ec2 describe-instances --filters "Name=tag:aerol:run,Values=$name" "Name=tag:aerol:kit,Values=soak" \
    "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" --query 'Reservations[].Instances[].InstanceId' --output text || true)"
  [[ -z "${left// }" || "$left" == None ]] && say "down: leak check clean" || say "down: LEFT running: $left"
}

# awscheck: what run needs from the account, with read-only calls only
# (nothing made, nothing billed): the artifact bucket, the default VPC and
# its subnet in zone a with room for the plan's addresses and prefixes,
# the AMI, each instance type offered in that zone, and the on-demand
# standard vCPU quota against the run's vCPUs.
awscheck() {
  local acct vpc cidr t got v need=0 quota
  check_shape
  acct="$(awsx sts get-caller-identity --query Account --output text)" || die "awscheck: no AWS identity"
  awsx s3api head-bucket --bucket "aerol-itest-artifacts-$acct" >/dev/null || die "awscheck: no artifact bucket aerol-itest-artifacts-<account>"
  vpc="$(awsx ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
  [[ -n "$vpc" && "$vpc" != None ]] || die "awscheck: no default VPC in $region"
  read -r subnet cidr <<<"$(awsx ec2 describe-subnets --filters Name=vpc-id,Values="$vpc" Name=availability-zone,Values="${region}a" \
    --query 'Subnets[0].[SubnetId,CidrBlock]' --output text)"
  [[ -n "$subnet" && "$subnet" != None ]] || die "awscheck: no default subnet in ${region}a"
  awsx ec2 describe-network-interfaces --filters Name=subnet-id,Values="$subnet" \
    --query 'NetworkInterfaces[].[PrivateIpAddresses[].PrivateIpAddress, Ipv4Prefixes[].Ipv4Prefix][]' --output text | tr '\t' '\n' > "$sd/used-addresses.txt"
  plan_addresses "$cidr" "$sd/used-addresses.txt"
  v="$(awsx ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)"
  [[ "$v" == ami-* ]] || die "awscheck: no Amazon Linux 2023 AMI"
  for t in "$server_type:$n_servers" "$worker_type:$n_wm" "$driver_type:1"; do
    got="$(awsx ec2 describe-instance-type-offerings --location-type availability-zone \
      --filters Name=location,Values="${region}a" Name=instance-type,Values="${t%%:*}" --query 'InstanceTypeOfferings[0].InstanceType' --output text)"
    [[ "$got" == "${t%%:*}" ]] || die "awscheck: ${t%%:*} is not offered in ${region}a"
    v="$(awsx ec2 describe-instance-types --instance-types "${t%%:*}" --query 'InstanceTypes[0].VCpuInfo.DefaultVCpus' --output text)"
    need=$(( need + v * ${t##*:} ))
  done
  quota="$(awsx service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --query 'Quota.Value' --output text)"
  quota="${quota%.*}"
  (( quota >= need )) || die "awscheck: the on-demand standard vCPU quota is $quota; the run needs $need, and the quota also counts what runs now"
  say "awscheck ok: bucket, default VPC and subnet ${region}a ($cidr; addresses and $(( ${#m_prefixes[@]} )) machines' prefixes free), AMI, types offered, vCPU quota $quota for the run's $need"
}

run() {
  local acct vpc used ref key t0 deadline out new
  mkdir -p "$sd"
  [[ "$dry" == 1 ]] && say "DRY_RUN=1: the AWS calls are printed, none is made"
  estimate | tee "$sd/estimate.txt" || die "the estimate refused (exit 3): nothing made"
  preflight
  [[ "$(uname)" == Darwin && "$dry" == 0 ]] && command -v caffeinate >/dev/null && { caffeinate -dimsu -w $$ & }
  ttl_iso="$(python3 -I -c 'import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$ttl_min")"
  : > "$sd/instances"
  [[ "$dry" == 1 ]] || trap 'down' EXIT

  # Stage the kit.
  acct="$(awsx sts get-caller-identity --query Account --output text)"
  ref="$(cut -c1-12 "$sd/bin-amd64/ref")"
  key="builds/soak-$ref/$name-kit.tgz"
  awsx s3 cp --only-show-errors "$sd/kit.tgz" "s3://aerol-itest-artifacts-$acct/$key"
  echo "$key" > "$sd/kit-key"
  kit_url="$(awsx s3 presign "s3://aerol-itest-artifacts-$acct/$key" --expires-in 7200)"

  # The network: the default VPC, one subnet, a security group that admits
  # only itself.
  vpc="$(awsx ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
  read -r subnet cidr <<<"$(awsx ec2 describe-subnets --filters Name=vpc-id,Values="$vpc" Name=availability-zone,Values="${region}a" \
    --query 'Subnets[0].[SubnetId,CidrBlock]' --output text)"
  used="$sd/used-addresses.txt"
  awsx ec2 describe-network-interfaces --filters Name=subnet-id,Values="$subnet" \
    --query 'NetworkInterfaces[].[PrivateIpAddresses[].PrivateIpAddress, Ipv4Prefixes[].Ipv4Prefix][]' --output text | tr '\t' '\n' > "$used"
  plan_addresses "$cidr" "$used"
  sg="$(awsx ec2 create-security-group --group-name "aerol-soak-$name" --description "soak $name" --vpc-id "$vpc" \
    --tag-specifications "$(tags security-group)" --query GroupId --output text)"
  awsx ec2 authorize-security-group-ingress --group-id "$sg" --ip-permissions "IpProtocol=-1,UserIdGroupPairs=[{GroupId=$sg}]" >/dev/null
  ami="$(awsx ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)"
  admin="$(openssl rand -hex 24)"
  render
  check_userdata

  declare -A ids
  local i m mm
  for i in $(seq 1 "$n_servers"); do
    ids[s$i]="$(run_instance "$sd/ud/s$i.sh" "$server_type" "${s_ips[$((i - 1))]}")"; echo "${ids[s$i]}" >> "$sd/instances"
  done
  for m in $(seq 1 "$n_wm"); do
    mm="m$(printf %02d "$m")"
    ids[$mm]="$(run_instance "$sd/ud/$mm.sh" "$worker_type" "${m_ips[$((m - 1))]}" "${m_prefixes[$((m - 1))]}")"; echo "${ids[$mm]}" >> "$sd/instances"
  done
  ids[driver]="$(run_instance "$sd/ud/driver.sh" "$driver_type" "$drv_ip")"; echo "${ids[driver]}" >> "$sd/instances"
  say "launched $(grep -c . "$sd/instances") machines; each powers off by $ttl_iso whatever happens"
  [[ "$dry" == 1 ]] && { say "DRY_RUN=1: stopping before the wait"; return 0; }

  # Wait: the driver's SOAK lines, read every 5 minutes (its console keeps
  # the last 64 KB, so nothing is missed at this pace), until DONE.
  report="$sd/report.txt"; : > "$report"
  t0=$(date +%s); deadline=$(( t0 + (ttl_min - 10) * 60 ))
  while (( $(date +%s) < deadline )); do
    out="$(console "${ids[driver]}" | tr -d '\r' | grep -E '^SOAK ' || true)"
    new="$(comm -13 <(sort -u "$report") <(sort -u <<<"$out") || true)"
    [[ -n "$new" ]] && grep -Fx -f <(printf '%s\n' "$new") <<<"$out" | tee -a "$report"
    grep -q '^SOAK DONE' "$report" && break
    sleep 300
  done
  for k in "${!ids[@]}"; do
    [[ "$k" == driver ]] && continue
    console "${ids[$k]}" | tr -d '\r' | grep -E '^SOAKNODE' | tail -40 >> "$sd/nodes.txt" || true
  done
  grep -q '^SOAK DONE' "$report" || say "the driver did not finish before the TTL"
  say "verdict: $(grep -m1 '^SOAK VERDICT' "$report" || echo none); report in $report"
}

# --- smoke ------------------------------------------------------------------------
# The smoke's shape is small and its timing loose: it proves the machines'
# scripts, the product's answers they read and the drills end to end, not
# the soak's numbers (a container on a laptop is no EC2 machine). The
# failover and leader limits stay as in the real run.
smoke() {
  local c="aerol-soak-smoke-$name" img="${SOAK_SMOKE_IMAGE:-amazonlinux:2023}" arch
  n_servers=3 n_workers=4 n_wm=2 n_gw=1 per=2 live=20 churn=5 grace_s=5 poweroff=true
  soak_min="${SOAK_SMOKE_MIN:-6}"
  : "${SOAK_KILL_WORKER_AT:=2}" "${SOAK_LEADER_AT:=4}" "${SOAK_LEADER_DOWN_S:=15}" "${SOAK_JOIN_WAIT_S:=600}"
  : "${SOAK_APPLY_P99_MS:=5000}" "${SOAK_CREATE_P99_MS:=30000}" "${SOAK_GROWTH_PCT:=1000}"
  s_ips=(10.77.0.11 10.77.0.12 10.77.0.13) drv_ip=10.77.0.10 m_ips=(10.77.0.21 10.77.0.22)
  m_addrs=("10.77.0.101 10.77.0.102 10.77.0.103" "10.77.0.111 10.77.0.112")
  admin="$(openssl rand -hex 24)" kit_url=https://example.invalid/kit.tgz
  check_shape
  case "$(uname -m)" in arm64|aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
  build "$arch" "$sd/bin-$arch"
  render
  kit "$sd/bin-$arch" "$sd/smoke-kit.tgz" with-ud
  docker run -d --privileged --init --name "$c" --tmpfs /tmp "$img" sleep infinity >/dev/null || die "smoke: docker run failed"
  [[ "${SOAK_SMOKE_KEEP:-0}" == 1 ]] || trap 'docker rm -f "'"$c"'" >/dev/null 2>&1 || true' EXIT
  docker cp "$sd/smoke-kit/." "$c:/opt/soak/" >/dev/null || die "smoke: docker cp failed"
  docker exec -i -e SOAK_SMOKE_WAIT_S="$(( (soak_min + 20) * 60 ))" "$c" bash -s < "$here/soak/smoke.sh" | tee "$sd/smoke.txt"
  grep -q '^SOAK VERDICT PASS' "$sd/smoke.txt" || die "smoke: no PASS verdict (see $sd/smoke.txt)"
  say "smoke ok: the machines' scripts ran a $soak_min-minute soak in one container"
}

mkdir -p "$sd"
ttl_iso=""
for step in "$@"; do
  case "$step" in
    estimate) check_shape; estimate ;;
    userdata) check_shape; render_offline; say "user data ok: $(grep -c . "$sd/ud/machines.txt") machines in $sd/ud" ;;
    preflight) preflight ;;
    smoke) smoke ;;
    run) run ;;
    down) down ;;
    awscheck) awscheck ;;
    *) die "unknown step $step" ;;
  esac
done
