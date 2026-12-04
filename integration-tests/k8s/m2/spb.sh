#!/usr/bin/env bash
# spb.sh: spike SP-B steps 1-4 (plans/security-gaps-m1-m4.md §4.2) on one
# m7i.xlarge launched with Nitro Enclaves on: Firecracker v1.18 in direct
# mode under AerolVM's jailer argv, an EFI bzImage guest kernel, toolboxd
# answering on vsock port 1024 (step 1); TAP networking under nft rules
# (step 2); confidential mode and an attestation document from /dev/nsm
# checked up to the AWS root (step 3); 50 creates at once against the
# 5-per-vCPU cap (step 4); and a parked VM's claim time (eng review R19).
# The Nitro live check runs here too (plan §4.3 and §5.4): AerolVM's own
# guest kernel in direct and confidential mode (kernel-direct,
# kernel-confidential), its measured guest's attestation and PCRs
# (eif-attest, eif-negative), and AerolVM's sandboxd on Nitro (sandboxd).
#
#   spb.sh --dry-run                          print the cost and every AWS call; make none
#   spb.sh --i-have-owner-approval            run it (real AWS money: the owner says yes first)
#   options: --run <name>  --ceiling <dollars, default 3>
#   M2_SPB_GUEST_DIR=<dir> M2_SPB_STEPS=sandboxd-kms spb.sh --i-have-owner-approval
#                                             the KMS check alone (its AWS pieces below)
#   M2_SPB_GUEST_DIR=<dir> M2_SPB_STEPS=kms-ecdh-spike spb.sh --i-have-owner-approval
#                                             the sealed env spike alone (spb_ecdh.py)
#
# No SSH and no inbound rule. The machine's first boot (spb-userdata.sh)
# fetches the commit's source and this kit from S3, checks both, reserves
# the Nitro memory pool (kernel argument) and reboots; the second boot
# (spb-run.sh, a systemd unit) builds the tools (spb-setup.sh), runs the
# steps (spb.py) and PUTs its results to S3. SPB lines come back on the
# serial console. It powers itself off when done or at its deadline,
# across the reboot, and powering off terminates it; this script
# terminates it on any exit and runs the leak check.
#
# Settings: AEROL_BUILD_REF (default HEAD), AEROL_PYTHON (for boto3),
# M2_SPB_TYPE (m7i.xlarge), M2_SPB_POOL (6G@0: 20 VMs of 256 MiB fit after
# the slot donations), M2_SPB_STEPS ("step1 step2 step3a step3b step4
# parked"; step5, step6, probe-*, kernel-direct, kernel-confidential,
# eif-attest, eif-negative, sandboxd, sandboxd-confidential,
# sandboxd-kms and kms-ecdh-spike too; sandboxd runs AerolVM's own sandboxd on the Nitro
# backend, plan §4.3, sandboxd-confidential runs it in confidential mode,
# every VM booting the measured guest, plan §5.4, and sandboxd-kms runs it
# in confidential mode with a KMS key of the run's own, sealed guests that
# stop and start, spb_kms.py), M2_PRICE_<TYPE>, and
# M2_SPB_GUEST_DIR: AerolVM's guest files, the kernel from
# packaging/guest-kernel and the EIF from packaging/guest-initrd, as a
# release ships them or as the "Nitro guest" workflow hands them over
# (gh run download <run> -n dist-nitro-guest-kernel -n dist-nitro-guest-image
# -D <dir>). The kernel-*, eif-*, sandboxd-confidential, sandboxd-kms and
# kms-ecdh-spike steps need it; with it, sandboxd boots that kernel too. They are checked
# here with the commit's own build.sh --verify against its pins before
# anything is paid for, staged through S3, and checked again on the machine.
# sandboxd-kms makes AWS pieces of its own, after the approval and before
# the kit is staged (spb_kms_aws.py up; the kit then carries their kms.env):
# a bucket aerol-itest-issuer-<run> whose .well-known/* anyone may read
# (sandboxd's OIDC issuer documents, for AWS STS), an IAM OIDC provider for
# it, a role aerol-itest-kms-<run> only that issuer's kms tokens assume, and
# a KMS key (alias/aerol-itest-kms-<run>) whose policy pins the measured
# guest's PCR0, the sealed profile's PCR17 and the run's PCR19. On any exit,
# after the machine is gone, spb_kms_aws.py down removes them all and
# schedules the key's deletion (7 days, AWS's minimum; about $0.25 at most).
# kms-ecdh-spike (spb_ecdh.py, the sealed env spike) makes the same issuer,
# provider and role, and in place of the disk key two keys of its own
# (spb_kms_aws.py --keys ecdh-spike: an ECC_NIST_P256 key-agreement key and
# an RSA_3072 key, each pinned to the spike guest's PCR16); one guest of
# AerolVM's kernel then asks KMS DeriveSharedSecret with a Recipient. Both
# keys' deletion is scheduled the same way (at most about $0.50). It needs
# M2_SPB_GUEST_DIR (the kernel), and runs apart from sandboxd-kms.
# Results: integration-tests/k8s/.state/<run>/ (report.txt, spb.txt,
# spb-results.tgz). Go (plan §4.2): steps 1-4 pass and a cold create is
# under 2 s end to end; with other steps asked, each asked step passes.
# Exit: 0 go; 5 the run finished without a go; 3 past the ceiling; 4 not
# approved; 2 a bad setting (or guest files that are not the pinned ones);
# 130/143/129 Ctrl-C/TERM/hangup; 1 something left.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"

usage() { sed -n '2,/^set -euo pipefail$/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'; }

run="m2-spb-$(date -u +%m%d%H%M)"
ceiling=3
m2_parse_flags "$@"
[[ -z "$legs_arg" ]] || { echo "spb.sh has one leg; --legs is for spa.sh" >&2; exit 2; }
itype="${M2_SPB_TYPE:-m7i.xlarge}"
pool="${M2_SPB_POOL:-6G@0}"
steps="${M2_SPB_STEPS:-step1 step2 step3a step3b step4 parked}"
[[ "$pool" =~ ^[0-9]+[GM](@[0-9]+)?(,[0-9]+[GM](@[0-9]+)?)*$ ]] || { echo "M2_SPB_POOL looks wrong: $pool" >&2; exit 2; }
guest_dir="${M2_SPB_GUEST_DIR:-}"
needs_guest=""
kms=0
# The KMS keys the run makes (spb_kms_aws.py --keys): sandboxd-kms's disk
# key, or kms-ecdh-spike's two.
kms_keys=""
kms_step=""
for s in $steps; do
  case "$s" in step1 | step2 | step3a | step3b | step4 | step5 | step6 | parked | sandboxd | probe-pci-off | probe-dirty-pages | probe-min-mem | probe-pause) ;;
    kernel-direct | kernel-confidential | eif-attest | eif-negative | sandboxd-confidential) needs_guest="$s" ;;
    sandboxd-kms | kms-ecdh-spike)
      # Each publishes a signing key of its own at the run's one issuer, so
      # one run holds one of them.
      if [[ -n "$kms_step" && "$kms_step" != "$s" ]]; then
        echo "$kms_step and $s each publish their own issuer key: run them in separate runs" >&2
        exit 2
      fi
      needs_guest="$s" kms=1 kms_step="$s"
      if [[ "$s" == sandboxd-kms ]]; then kms_keys=disk; else kms_keys=ecdh-spike; fi
      ;;
    *) echo "unknown step \"$s\" in M2_SPB_STEPS" >&2; exit 2 ;;
  esac
done
if [[ -n "$needs_guest" && -z "$guest_dir" ]]; then
  echo "step $needs_guest boots AerolVM's guest files: set M2_SPB_GUEST_DIR (see --help)" >&2
  exit 2
fi
# spb_kms_aws.py runs as "$M2_PY -I", which skips the user site: a boto3
# installed with pip --user is not there (run m2-kms-1203a). Check before
# any AWS call. A dry run imports no boto3.
if [[ "$kms" == 1 && "$dry" != 1 ]] && ! "$M2_PY" -I -c 'import boto3' >/dev/null 2>&1; then
  echo "$kms_step needs boto3, and \"$M2_PY -I -c 'import boto3'\" fails (-I skips the user site): set AEROL_PYTHON to a Python that has boto3 itself, such as a venv's python" >&2
  exit 2
fi
ttl=120 plan=45 disk=30

sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
sd="$M2_STATE/$run"
mkdir -p "$sd"
report="$sd/report.txt"
: >"$report"
say "SP-B $run: $itype with Nitro Enclaves, pool $pool, steps: $steps; source ${sha:0:12}"
m2_gate --leg "spb:$itype:$plan:$ttl:$disk"
if [[ -n "$guest_dir" ]]; then
  # AerolVM's guest files: the kernel's three and the image's four, flat
  # (a release download) or in the two folders gh run download makes.
  guest_k="$guest_dir/dist-nitro-guest-kernel" guest_i="$guest_dir/dist-nitro-guest-image"
  [[ -d "$guest_k" ]] || guest_k="$guest_dir"
  [[ -d "$guest_i" ]] || guest_i="$guest_dir"
  # Checked with the commit's own scripts and pins, the ones the machine
  # runs, after the cost and before any AWS call.
  recipe="$sd/guest-recipe"
  mkdir -p "$recipe"
  git -C "$REPO" archive "$sha" packaging/guest-kernel packaging/guest-initrd | tar -x -C "$recipe" ||
    { say "M2_SPB_GUEST_DIR: commit ${sha:0:12} has no packaging/guest-kernel and packaging/guest-initrd"; exit 2; }
  if ! { bash "$recipe/packaging/guest-kernel/build.sh" --verify "$guest_k" &&
    bash "$recipe/packaging/guest-initrd/build.sh" --verify "$guest_i"; } >"$sd/guest-verify.txt" 2>&1; then
    m2_out "$(cat "$sd/guest-verify.txt")"
    say "M2_SPB_GUEST_DIR: the guest files in $guest_dir are not the ones commit ${sha:0:12} pins (above); nothing was started"
    exit 2
  fi
  say "guest files: $(tail -1 "$sd/guest-verify.txt")"
fi

trap m2_finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
# sandboxd-kms's AWS pieces (spb_kms_aws.py): made here, after the
# approval and before the kit is staged, since the kit carries their
# kms.env; removed by m2_finish (m2_extra_cleanup) on every exit, after the
# machine is gone, even when up stopped half way.
kms_up=0
kms_tar=()
kms_aws() { # <up|down> [args]: spb_kms_aws.py, its lines in the report
  local out rc=0 d=() l
  [[ "$dry" == 1 ]] && d=(--dry-run)
  out="$("$M2_PY" -I "$here/spb_kms_aws.py" ${d[@]+"${d[@]}"} "$1" --run "$run" --region "$M2_REGION" --keys "$kms_keys" "${@:2}" 2>&1)" || rc=$?
  while IFS= read -r l; do [[ -z "$l" ]] || m2_out "$l"; done <<<"$out"
  return "$rc"
}
m2_extra_cleanup() {
  [[ "$kms_up" == 1 ]] || return 0
  say "$kms_step: removing the run's AWS test pieces (key deletion waits 7 days)"
  kms_aws down && return 0
  say "$kms_step: AWS test pieces may be LEFT: $M2_PY $here/spb_kms_aws.py down --run $run --region $M2_REGION --keys $kms_keys"
  return 1
}
if [[ "$kms" == 1 ]]; then
  mkdir -p "$sd/kms"
  chmod 700 "$sd/kms"
  kms_up=1
  kms_aws up --pcrs "$guest_i/nitro-guest_x86_64.pcrs.json" --out "$sd/kms/kms.env" ||
    { say "$kms_step: spb_kms_aws.py up failed (above); nothing was launched"; exit 1; }
  kms_tar=(-C "$sd/kms" kms.env)
fi
m2_bucket="aerol-itest-artifacts-$(m2_account)"
m2_stage_src "$sha"
src_sum="$M2_SUM"
src_url="$(m2_get_url "$M2_KEY")"
m2_stage_kit kit "$here" spb-run.sh spb-setup.sh spb.py spb_attest.py nsm-attest.go spb-sandboxd.sh spb_sandboxd.py \
  spb_guest.py spb-attest-init.sh spb_confidential.py spb_kms.py spb_ecdh.py kms-ecdh-spike.go spb-ecdh-init.sh \
  ${kms_tar[@]+"${kms_tar[@]}"}
kit_sum="$M2_SUM"
kit_url="$(m2_get_url "$M2_KEY")"
guest_url=none guest_sum=none
if [[ -n "$guest_dir" ]]; then
  gs="$sd/guest-stage"
  mkdir -p "$gs/kernel" "$gs/image"
  cp "$guest_k"/nitro-guest-kernel_x86_64.{bzImage,config,sha256} "$gs/kernel/"
  cp "$guest_i"/nitro-guest-initrd_x86_64.cpio.gz "$guest_i"/nitro-guest_x86_64.{eif,pcrs.json,sha256} "$gs/image/"
  m2_stage_kit guest "$gs" kernel image
  guest_sum="$M2_SUM"
  guest_url="$(m2_get_url "$M2_KEY")"
fi
results_url="$(m2_put_url "spike-m2/$run/spb-results.tgz")"
m2_sg_create
ud="$sd/userdata-spb.sh"
m2_render "$here/spb-userdata.sh" "$ud" SRC_URL="$src_url" SRC_SHA="$src_sum" KIT_URL="$kit_url" KIT_SHA="$kit_sum" \
  RESULTS_URL="$results_url" TTL_MIN="$ttl" POOL="$pool" STEPS="$steps" GUEST_URL="$guest_url" GUEST_SHA="$guest_sum"
m2_launch spb "$itype" /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.18-x86_64 "$ud" /dev/xvda "$disk" 0 1 "$ttl" SPB

m2_follow $((ttl + 5))
x aws s3 cp --only-show-errors --region "$M2_REGION" "s3://$m2_bucket/spike-m2/$run/spb-results.tgz" "$sd/spb-results.tgz" ||
  say "no results in S3"
if [[ "$dry" != 1 ]]; then
  verdicts="$(grep -h '^SPB VERDICT' "$sd/spb.txt" 2>/dev/null || true)"
  while IFS= read -r line; do [[ -z "$line" ]] || m2_out "$line"; done <<<"$verdicts"
  [[ -n "$verdicts" ]] || say "no verdict lines: the run did not finish"
  # m2_finish reports this code (5: the run finished without a go).
  grep -q '^SPB VERDICT SP-B: go$' <<<"$verdicts" || exit 5
fi
