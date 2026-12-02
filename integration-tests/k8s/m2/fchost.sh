#!/usr/bin/env bash
# fchost.sh: the Firecracker host checks on one real KVM machine: an
# m8i.xlarge with nested virtualization, Ubuntu 24.04, AerolVM installed
# from the commit in single mode with Firecracker, the jailer on and the
# warm VM pool on. fchost-check.py runs the checks:
#   A1-A7  the warm VM pool and the template's disk file (#1481): each
#          waiting slot's disk file and the template's are root's, with the
#          jailer's group, mode 0640, one inode; no other owner is seen
#          while the pool refills; the jailer's uid cannot open the file for
#          writing; a warm create works and leaves the file as it was; the
#          cold paths work as before;
#   B1-B7  the jailer's user (#1486): the install made sandboxd-jailer with
#          no login shell; a jailer user of its own is left as it is; every
#          Firecracker process runs as it; with the settings naming uid 1000
#          (a login user in sudo) sandboxd starts normally, runs new VMs as
#          sandboxd-jailer and keeps the VM that ran as uid 1000;
#   C1-C3  a template sandbox's writable root: two sandboxes from the
#          template write /root and /usr/local and read them back on a later
#          exec, neither sees the other's write, and the template's rootfs
#          and overlay image do not change (the rootfs still root's, 0640).
#
#   fchost.sh --dry-run                       print the cost and every AWS call; make none
#   fchost.sh --i-have-owner-approval         run it (real AWS money: the owner says yes first)
#   options: --run <name>  --ceiling <dollars, default 1>
#
# No SSH and no inbound rule. The machine fetches the commit's source and
# this kit from S3 (presigned links, each checked against its SHA-256),
# installs, runs the checks and PUTs its results to S3; FCH lines come back
# on the serial console. It powers itself off when done or at its deadline,
# and powering off terminates it; this script terminates it on any exit and
# runs the leak check.
#
# Settings: AEROL_BUILD_REF (default HEAD), AEROL_PYTHON (a python whose
# boto3 can send CpuOptions.NestedVirtualization), M2_FCH_TYPE (m8i.xlarge),
# M2_FCH_DEPTH (warm slots per template, 2), M2_FCH_WARM_SAMPLES (warm
# creates, 4), M2_PRICE_<TYPE> (cost.py).
# Results: integration-tests/k8s/.state/<run>/ (report.txt, fchost.txt,
# fchost-results.tgz). Go: every check A1-A7, B1-B7 and C1-C3 passes.
# Exit: 0 go; 5 the run finished without a go; 3 past the ceiling; 4 not
# approved; 130/143/129 Ctrl-C/TERM/hangup; 1 something left.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

usage() { sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; }

run="m2-fch-$(date -u +%m%d%H%M)"
ceiling=1
m2_parse_flags "$@"
[[ -z "$legs_arg" ]] || { echo "fchost.sh has one machine; --legs is for spa.sh" >&2; exit 2; }
itype="${M2_FCH_TYPE:-m8i.xlarge}"
depth="${M2_FCH_DEPTH:-2}"
samples="${M2_FCH_WARM_SAMPLES:-4}"
[[ "$depth" =~ ^[1-8]$ ]] || { echo "M2_FCH_DEPTH must be 1 to 8" >&2; exit 2; }
# A6 wants two warm hits at least.
if ! [[ "$samples" =~ ^[0-9]+$ ]] || ((samples < 2 || samples > 20)); then
  echo "M2_FCH_WARM_SAMPLES must be 2 to 20" >&2
  exit 2
fi
ttl=60 plan=40 disk=40

sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
sd="$M2_STATE/$run"
mkdir -p "$sd"
report="$sd/report.txt"
: >"$report"
say "Firecracker host checks $run: $itype, nested virtualization; warm pool depth $depth, $samples warm creates; source ${sha:0:12}"
m2_gate --leg "fchost:$itype:$plan:$ttl:$disk"

# From here on AWS is called (or, dry, printed).
if [[ "$dry" != 1 ]]; then
  "$M2_PY" -I "$here/launch.py" check || exit 2
fi
trap m2_finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
m2_bucket="aerol-itest-artifacts-$(m2_account)"
m2_stage_src "$sha"
src_sum="$M2_SUM"
src_url="$(m2_get_url "$M2_KEY")"
# fchost-check.py makes its API calls with spa-bench.py's.
m2_stage_kit kit "$here" fchost-check.py spa-bench.py
kit_sum="$M2_SUM"
kit_url="$(m2_get_url "$M2_KEY")"
results_url="$(m2_put_url "spike-m2/$run/fchost-results.tgz")"
m2_sg_create
ud="$sd/userdata-fchost.sh"
m2_render "$here/fchost-userdata.sh" "$ud" SRC_URL="$src_url" SRC_SHA="$src_sum" KIT_URL="$kit_url" KIT_SHA="$kit_sum" \
  RESULTS_URL="$results_url" TTL_MIN="$ttl" DEPTH="$depth" SAMPLES="$samples"
m2_launch fchost "$itype" /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  "$ud" /dev/sda1 "$disk" 1 0 "$ttl" FCH

m2_follow $((ttl + 5))
x aws s3 cp --only-show-errors --region "$M2_REGION" "s3://$m2_bucket/spike-m2/$run/fchost-results.tgz" "$sd/fchost-results.tgz" ||
  say "no results in S3"
if [[ "$dry" != 1 ]]; then
  vrc=0
  python3 -I "$here/fchost-check.py" verdict "$sd/fchost.txt" >"$sd/verdict.txt" 2>&1 || vrc=$?
  while IFS= read -r line; do m2_out "$line"; done <"$sd/verdict.txt"
  # m2_finish reports this code (5: the run finished without a go).
  [[ "$vrc" == 0 ]] || exit 5
fi
