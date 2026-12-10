#!/usr/bin/env bash
# m2-eks.sh: the live proof for M2 on EKS (plans/security-gaps-m1-m4.md §4):
# Firecracker VMs in AerolVM worker pods on ordinary EKS machines, with
# KVM on nested virtualization (M2 (a)), through Nitro (M2 (b)), and Nitro
# confidential mode with the customer's KMS keys (M3).
#
#   m2-eks.sh <name> estimate [kvm|nitro|confidential|all ...]
#   m2-eks.sh <name> kvm|nitro|confidential|all [more phases]
#                                   # those phases' steps in order, then down
#   m2-eks.sh <name> <step> [step...]
#   DRY_RUN=1 m2-eks.sh <name> all  # the plan, the cost and every AWS,
#                                   # kubectl and Helm call; calls none
#
# It spends real AWS money (README.md beside it): the owner says yes first.
#
# The phases, each separable (README.md has the scenario matrix):
#   kvm           M2 (a): a Karpenter pool of m8i machines with nested
#                 virtualization; the chart with a firecracker-kvm pool
#   nitro         M2 (b): a Karpenter pool of m7i machines with Nitro
#                 Enclaves and the memory pool; a firecracker-nitro pool
#   confidential  M3: the Nitro pool in confidential mode, with the run's
#                 KMS keys (made at kms-up, scheduled for deletion at
#                 kms-down and again at down)
# Steps (cost.py --list-steps is the one list): up build base, then each
# phase's, then final down. A phase run (or `all`) tears itself down
# whatever stops it, unless M2E_KEEP=1.
#
# Run it from a checkout of the commit under test. cluster.sh and its
# Terraform state (integration-tests/k8s/.state/<name>/) are this
# checkout's; the chart, `aerolvm k8s verify` and the images come from the
# commit AEROL_BUILD_REF names (default HEAD), never from the working tree.
# The images are built inside the cluster from that commit's source (about
# 12 MB to S3); the Nitro guest files (M2E_GUEST_DIR) go to S3 too. Nothing
# goes to a machine any other way.
#
# One cluster (us-east-1, EKS 1.36, two zones, cluster.sh up --karpenter):
# two system machines (a managed node group) and Karpenter 1.15.1, which
# makes the worker machines from the run's EC2NodeClass and NodePool, one
# pool at a time (nodes-kvm.yaml, nodes-nitro.yaml). EKS Auto Mode cannot
# do this: its NodeClass has no nested virtualization or enclave field and
# takes no user data (README.md, "Node setup").
#
# Core steps (up, build, base, *-nodes, *-install, kvm-off, nitro-off,
# kms-up, conf-install, conf-off) are what the rest needs: one that fails
# ends the run. The others are checks: a failure is a FAIL line in
# .state/<name>/m2.txt, its diagnostics are saved, and the run goes on.
#
# Exit codes: 0 no FAIL; 2 refused (a bad setting, the gate, guest files
# that are not the commit's, an AWS CLI too old for the leak check); 3 the
# estimate passed M2E_CEILING; 5 stopped (the cost limit, or a core step),
# torn down; 6 down found something of the run left, could not check, or a
# spend past the limit; 7 a check FAILed; 129, 130, 143 a hangup, Ctrl-C or
# TERM. A run with both 6 and 7 exits 6. NOT-PROVEN lines change no code;
# the end names the must items among them (INFO not-proven-must).
#
# Cost guards (as the M4 kit's): up refuses when cost.py's worst case
# passes M2E_CEILING. After every step the spend so far and its projection
# go to .state/<name>/cost.log; a projection past the stop (M2E_COST_LIMIT,
# by default 1.15 times the planned cost with margin) stops the run and
# tears it down. The cluster carries aerol:ttl, and AWS's own teardown timer
# (cluster.sh up --teardown) ends Karpenter's machines and the node groups
# at the TTL and deletes the cluster after. Every Karpenter machine carries
# the run's tags. down tears down by name (cluster.sh down <name>: the
# NodePools and EC2NodeClasses first), schedules the KMS keys' deletion if
# kms-down did not, then the leak checks: ../m1/leak-check.sh by tag and by
# each machine, volume and network interface ID the run recorded, and
# ../m2/leak-check.sh for the KMS pieces (a key pending deletion is
# expected). Every line that goes to a log is masked (12-digit numbers).
#
# Settings: DRY_RUN (0|1), AEROL_BUILD_REF (HEAD), M2E_SCOPE (all|must),
# M2E_CEILING (12), M2E_COST_LIMIT (0: from the plan), M2E_TTL_HOURS (0:
# from the plan), M2E_KEEP (0|1), M2E_TEARDOWN_ON_EXIT (0|1), HELM (a Helm
# 3.8+), M2E_WORKERS (3), M2E_SYSTEM (2), M2E_SYSTEM_TYPE (m7i.xlarge),
# M2E_KVM_TYPE (m8i.xlarge), M2E_NITRO_TYPE (m7i.xlarge), M2E_NITRO_POOL
# (by type: 6G@0 on an xlarge; the worker pods are sized from the first
# machine of each pool: pool_room), M2E_DISK_GIB (60), M2E_GUEST_DIR (the Nitro
# guest files: gh run download <run> -n dist-nitro-guest-kernel -n
# dist-nitro-guest-image -D <dir>), M2E_N1_COLD (20), M2E_N1_WARM (20),
# M2E_N1_BURST (10), M2E_N1_EXEC (20), M2E_SPA_CYCLES (40),
# M2E_SPA_IDLE (20), M2E_CAP_TRIES (24), M2E_GW_PORT (21430), M2E_PRICE_<NAME>,
# M2E_DB_WAL_LIMIT (unset: off; a whole number of bytes, 0 the one to use:
# the KVM phase's install sets worker.database.walSizeLimit to it),
# M2E_PREBUILT (the kit's tests and dry runs only: a folder with
# envbox-seal, aerolvm, aerolvm-netprobe, walcore and walcore-host for the
# local preflight to try instead of building them), M2E_CREDS_RENEW (0|1: 1 says the AWS credentials renew
# themselves, and the preflight does not judge their expiry),
# M2E_CREDS_SOURCE (unset|imds: imds says the CLI's credentials are this
# machine's EC2 instance credentials, which renew, when no profile or
# environment setting gives others), M2E_SPA_DIAG (0|1: kvm-n1 also runs
# the warm phase before pause/resume, and samples each worker's disk,
# page cache, memory, disk reads and throttling every second, reported
# phase by phase, as INFO evidence), M2E_SPA_WAL_WARM
# (0|1: kvm-n1 adds an ungraded warm phase after the graded one, with each
# worker's store WAL read into memory just before it, INFO).
set -euo pipefail
[[ "${BASH_VERSINFO[0]}" -ge 4 ]] || { echo "m2-eks.sh: needs bash 4 or newer; this is bash $BASH_VERSION" >&2; exit 2; }
# ME: this file's folder (the checkout's m2-eks/, or .state/<name>/ for the
# copy on_exit runs); HERE: the kit's folder (M2E_KIT_DIR for that copy).
ME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HERE="${M2E_KIT_DIR:-$ME}"
K8S="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$K8S/../.." && pwd)"
usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }
name="${1:-}"; [[ -n "$name" ]] || usage
shift
[[ $# -gt 0 ]] || usage
bad() { echo "m2-eks.sh: $*; nothing ran" >&2; exit 2; }
case "${DRY_RUN:-0}" in
  0|1) dry="${DRY_RUN:-0}" ;;
  *) bad "DRY_RUN must be 0 or 1, not \"$DRY_RUN\"" ;;
esac
# cluster.sh's rule, and spb_kms_aws.py's (it names a bucket): no trailing -.
[[ "$name" =~ ^[a-z][a-z0-9-]{1,29}[a-z0-9]$ ]] || bad "\"$name\" is not a run name (3-31 of a-z, 0-9 and -, a letter first)"

# --- settings, checked before anything runs ------------------------------------
scope="${M2E_SCOPE:-all}"
nworkers="${M2E_WORKERS:-3}"
nsystem="${M2E_SYSTEM:-2}"
system_type="${M2E_SYSTEM_TYPE:-m7i.xlarge}"
kvm_type="${M2E_KVM_TYPE:-m8i.xlarge}"
nitro_type="${M2E_NITRO_TYPE:-m7i.xlarge}"
disk="${M2E_DISK_GIB:-60}"
[[ "$scope" == all || "$scope" == must ]] || bad "M2E_SCOPE is all or must"
for v in M2E_WORKERS M2E_SYSTEM M2E_DISK_GIB M2E_TTL_HOURS M2E_N1_COLD M2E_N1_WARM M2E_N1_BURST M2E_N1_EXEC \
         M2E_SPA_CYCLES M2E_SPA_IDLE M2E_CAP_TRIES M2E_GW_PORT; do
  [[ -z "${!v:-}" || "${!v}" =~ ^[0-9]+$ ]] || bad "$v is a whole number"
done
(( nworkers >= 2 && nworkers <= 6 )) || bad "M2E_WORKERS is 2 to 6 (moves and failover need a second worker)"
(( nsystem >= 1 && nsystem <= 3 )) || bad "M2E_SYSTEM is 1 to 3"
[[ -z "${M2E_TTL_HOURS:-}" || "${M2E_TTL_HOURS}" -le 12 ]] || bad "M2E_TTL_HOURS is at most 12"
for v in M2E_CEILING M2E_COST_LIMIT; do
  [[ -z "${!v:-}" || "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || bad "$v is a number"
done
for v in M2E_KEEP M2E_TEARDOWN_ON_EXIT M2E_CREDS_RENEW M2E_SPA_DIAG M2E_SPA_WAL_WARM; do
  case "${!v:-0}" in 0|1) ;; *) bad "$v must be 0 or 1" ;; esac
done
case "${M2E_CREDS_SOURCE:-}" in ""|imds) ;; *) bad "M2E_CREDS_SOURCE must be imds or unset" ;; esac
[[ -z "${M2E_DB_WAL_LIMIT:-}" || "$M2E_DB_WAL_LIMIT" =~ ^[0-9]{1,18}$ ]] || bad "M2E_DB_WAL_LIMIT is a whole number of bytes (0: cut the WAL back after each checkpoint)"
for t in "$system_type" "$kvm_type" "$nitro_type"; do
  [[ "$t" =~ ^[a-z][a-z0-9-]*\.[0-9]*x?large$ ]] || bad "\"$t\" is not a machine type"
done
# The KVM type must have nested virtualization (AWS: M7i, C7i, R7i, M8i,
# C8i, R8i and their kin; never flex here), the Nitro type Nitro Sandboxes
# (no flex, no metal, nothing of size large: whole cores per VM).
[[ "$kvm_type" =~ ^(m|c|r)(7i|8i)\. && "$kvm_type" != *flex* ]] || bad "M2E_KVM_TYPE $kvm_type has no nested virtualization (m7i, c7i, r7i, m8i, c8i or r8i)"
[[ "$nitro_type" != *flex* && "$nitro_type" != *metal* && "$nitro_type" != *.large ]] || bad "M2E_NITRO_TYPE $nitro_type cannot run Nitro Sandboxes (no flex, metal or .large)"
# cpus_of <type>: its vCPUs (the sizes these runs use).
cpus_of() { case "${1#*.}" in xlarge) echo 4 ;; 2xlarge) echo 8 ;; 4xlarge) echo 16 ;; *) echo 0 ;; esac; }
for t in "$kvm_type" "$nitro_type"; do [[ "$(cpus_of "$t")" != 0 ]] || bad "$t: use an xlarge, 2xlarge or 4xlarge"; done
# The Nitro memory pool: room for the most Nitro VMs a machine may run, as
# the one-click stack's map has it (aerolvm-eks.yaml NitroPool).
case "${nitro_type#*.}" in xlarge) dpool=6G@0 ;; 2xlarge) dpool=11G@0 ;; *) dpool=22G@0 ;; esac
nitro_pool="${M2E_NITRO_POOL:-$dpool}"
[[ "$nitro_pool" =~ ^[0-9]+G@0$ ]] || bad "M2E_NITRO_POOL is <size>G@0"

# --- phases and steps ---------------------------------------------------------
COST=(python3 -I "$HERE/cost.py" --scope "$scope" --workers "$nworkers" --system "$nsystem"
      --system-type "$system_type" --kvm-type "$kvm_type" --nitro-type "$nitro_type")
is_phase() { [[ "$1" == kvm || "$1" == nitro || "$1" == confidential || "$1" == all ]]; }
sd="$K8S/.state/$name"
phases=""
run_all=0
add_phase() { case ",$phases," in *",$1,"*) ;; *) phases="${phases:+$phases,}$1" ;; esac; }
# want_phases <args...>: the phases named (all is the three).
want_phases() {
  local a
  for a in "$@"; do
    is_phase "$a" || bad "unknown phase $a (kvm, nitro, confidential or all)"
    if [[ "$a" == all ]]; then add_phase kvm; add_phase nitro; add_phase confidential; else add_phase "$a"; fi
  done
}
# phases_of_steps <steps...>: the phases a hand-picked list of steps belongs
# to; a run with only core steps takes the phases its plan recorded.
phases_of_steps() {
  local s
  for s in "$@"; do
    case "$s" in
      kvm-*) add_phase kvm ;;
      nitro-*) add_phase nitro ;;
      kms-*|conf-*) add_phase confidential ;;
    esac
  done
  if [[ -z "$phases" ]]; then
    phases="$(cat "$sd/phases" 2>/dev/null || echo kvm,nitro,confidential)"
    [[ "$phases" =~ ^(kvm|nitro|confidential)(,(kvm|nitro|confidential))*$ ]] || phases=kvm,nitro,confidential
  fi
  return 0
}
steps=()
if [[ "$1" == estimate ]]; then
  shift
  if [[ $# -gt 0 ]]; then want_phases "$@"; else want_phases all; fi
  steps=(estimate)
elif is_phase "$1"; then
  want_phases "$@"
  run_all=1
  mapfile -t steps < <("${COST[@]}" --phases "$phases" --list-steps)
  [[ "${#steps[@]}" -gt 3 ]] || bad "cost.py gave no steps"
else
  steps=("$@")
  phases_of_steps "$@"
  mapfile -t known < <("${COST[@]}" --phases kvm,nitro,confidential --list-steps)
  for s in "${steps[@]}"; do
    case " ${known[*]} teardown " in *" $s "*) ;; *) bad "unknown step $s" ;; esac
  done
fi
has() { case ",$phases," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
# The guest files: the Nitro phases boot AerolVM's own guest kernel, and
# confidential mode its measured guest. Checked before anything is made.
guest="${M2E_GUEST_DIR:-}"
needs_guest=0
for s in "${steps[@]}"; do
  case "$s" in build|kms-up) if has nitro || has confidential; then needs_guest=1; fi ;; esac
done
if [[ "$needs_guest" == 1 && -z "$guest" && "$dry" != 1 ]]; then
  bad "the nitro and confidential phases boot AerolVM's guest files: set M2E_GUEST_DIR (README.md, \"How to run it\")"
fi

mkdir -p "$sd/evidence"
# Owner only: the folder holds the kubeconfig, the admin token, the
# Terraform state, kms.env (two bearer links) and build-job.yaml (presigned
# links with a session token).
chmod 700 "$sd"
# keep_copy: this script, proof.sh and m1-lib.sh copied into $sd, which
# on_exit's teardown runs: a branch switched in the checkout while the run
# goes on must not change what tears it down. Each copy is a new file moved
# into place (a teardown still reading the old one keeps it).
keep_copy() {
  SELF="$sd/$(basename "${BASH_SOURCE[0]}")"
  [[ "$ME" != "$sd" ]] || return 0
  local f
  for f in "${BASH_SOURCE[0]}" "$HERE/proof.sh" "$K8S/m1/m1-lib.sh"; do
    cp "$f" "$sd/$(basename "$f").new.$$"
    mv -f "$sd/$(basename "$f").new.$$" "$sd/$(basename "$f")"
  done
}
keep_copy
lib="$K8S/m1/m1-lib.sh"; proof="$HERE/proof.sh"
[[ "$ME" != "$sd" ]] || { lib="$sd/m1-lib.sh"; proof="$sd/proof.sh"; }
sha="$(git -C "$REPO" rev-parse "${AEROL_BUILD_REF:-HEAD}^{commit}")"
T1=v0.0.0-m2eks.1
M1LIB_KIT="m2"
# verify never builds the aerolvm CLI mid-run: the local preflight built it.
# shellcheck disable=SC2034 # m1-lib.sh reads it
M1LIB_PREBUILT_ONLY=1
M1LIB_GW_PORT="${M2E_GW_PORT:-21430}"
# shellcheck source=../m1/m1-lib.sh
source "$lib"
# shellcheck source=proof.sh
source "$proof"
# say and result as m1-lib.sh's, with every line masked as it is written:
# a detail can quote an image in the run's ECR or an ARN, both of which
# start with or hold the account ID.
say() { echo "$(date -u +%H:%M:%S) $*" | masked | tee -a "$sd/m2.log" >&2; }
result() {
  if [[ "$dry" == 1 ]]; then echo "dry-run: (a result line for $2; no verdict in a dry run)" >&2; return 0; fi
  echo "$1 $2 $3" | masked | tee -a "$sd/m2.txt" "$sd/m2.log"
}
# diag: m1-lib.sh's, then its files masked in place (it copies pod logs).
eval "m1lib_$(declare -f diag)"
diag() { m1lib_diag "$@"; mask_tree "$sd/evidence"; }
made_here=0
CERT_MANAGER_VERSION=v1.21.3
CERT_MANAGER_SHA256=c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74
REGION=us-east-1
# KIT_PY: the one python of the kit's helpers that need boto3
# (../m2/spb_kms_aws.py at kms-up and kms-down, presign_put in proof.sh):
# AEROL_PYTHON when set, else python3, never a mix. Run m2e-1207b's python3
# became a new Homebrew python without boto3, and kms-up failed after 2.1 h
# of spend; boto3_check now refuses such a run before anything is paid for.
KIT_PY="${AEROL_PYTHON:-python3}"

chart_dir() { [[ "$dry" == 1 ]] && echo "$REPO/charts/aerolvm" || echo "$(src_tree)/charts/aerolvm"; }
ttl_hours() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ttl_hours"])' "$sd/estimate.json"; }
plan() {
  echo "PLAN m2 run $name: phases $phases, scope $scope; steps ${steps[*]}"
  echo "PLAN build $sha as $T1 (aerolvm, aerolvm-runtime, aerolvm-operator, aerolvm-netprobe)${guest:+; Nitro guest files from $guest}"
  echo "PLAN machines: system $nsystem x $system_type; Karpenter pools of $nworkers: kvm $kvm_type (nested virtualization), nitro $nitro_type (Nitro Enclaves, pool $nitro_pool); one pool at a time"
  echo "PLAN guards: refuse past \$${M2E_CEILING:-12} worst case; stop and tear down past the stop; AWS's timer at the TTL;" \
    "KMS keys scheduled for deletion at kms-down and at down; leak checks after down (by tag, by ID, KMS)"
}

# --- estimate and up ---------------------------------------------------------------
step_estimate() {
  local rc=0
  "${COST[@]}" --phases "$phases" --ceiling "${M2E_CEILING:-12}" --ttl-hours "${M2E_TTL_HOURS:-0}" \
    ${M2E_COST_LIMIT:+--limit "$M2E_COST_LIMIT"} --json "$sd/estimate.json" > "$sd/estimate.txt" || rc=$?
  cat "$sd/estimate.txt"
  return "$rc"
}
step_up() {
  step_estimate
  # From here this process makes the cluster, so on_exit may tear it down;
  # never before (a refused estimate must not take down an older cluster
  # of the same name).
  made_here=1
  echo "$phases" > "$sd/phases"
  [[ "$dry" == 1 ]] || date +%s > "$sd/cost-start"
  local zt="$nitro_type"
  has kvm && zt="$kvm_type"
  # --type: the zones are two that offer it. --workers 0: every worker
  # machine is Karpenter's. --karpenter: its IAM in Terraform, its chart once
  # up (cluster.sh pins 1.15.1).
  cluster_up "$name" --karpenter --workers 0 --system "$nsystem" --system-type "$system_type" \
    --type "$zt" --zones 2 --ttl "$(ttl_hours)h" --ebs-csi --network-policy \
    --ecr aerolvm,aerolvm-runtime,aerolvm-operator,aerolvm-netprobe --teardown
}

# --- build ------------------------------------------------------------------------
# guest_check: the guest files in M2E_GUEST_DIR are the ones this commit
# pins (its own packaging/guest-*/build.sh --verify), before anything is
# paid for. Sets guest_k and guest_i. As the M2 kit's m2_guest_check.
guest_k=""; guest_i=""
guest_check() {
  [[ -n "$guest" ]] || return 0
  local recipe="$sd/guest-recipe"
  guest_k="$guest/dist-nitro-guest-kernel"; guest_i="$guest/dist-nitro-guest-image"
  [[ -d "$guest_k" ]] || guest_k="$guest"
  [[ -d "$guest_i" ]] || guest_i="$guest"
  mkdir -p "$recipe"
  git -C "$REPO" archive "$sha" packaging/guest-kernel packaging/guest-initrd | tar -x -C "$recipe"
  if ! { bash "$recipe/packaging/guest-kernel/build.sh" --verify "$guest_k" &&
    bash "$recipe/packaging/guest-initrd/build.sh" --verify "$guest_i"; } > "$sd/guest-verify.txt" 2>&1; then
    cat "$sd/guest-verify.txt" >&2
    echo "m2-eks.sh: the guest files in $guest are not the ones commit ${sha:0:12} pins (above); nothing was started" >&2
    exit 2
  fi
}
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
bucket_name() {
  if [[ "$dry" == 1 ]]; then echo aerol-itest-artifacts-111122223333
  else echo "aerol-itest-artifacts-$(aws sts get-caller-identity --query Account --output text)"; fi
}
step_build() {
  gate
  local region reg bucket key url pass st="" src="$sd/src.tgz" ssum gurl=none gsum=none
  region="$(tfout region)"; reg="$(tfout ecr_registry)"; bucket="$(bucket_name)"
  git -C "$REPO" archive --format=tar.gz -o "$src" "$sha"
  ssum="$(sha256_of "$src")"
  key="k8s-m2e/$sha.tar.gz"
  x aws s3 cp --only-show-errors --region "$REGION" "$src" "s3://$bucket/$key"
  if [[ "$dry" == 1 ]]; then url="https://$bucket.s3.amazonaws.com/$key?X-Amz-Signature=dry&X-Amz-Expires=21600"; pass=dry
  else url="$(aws s3 presign "s3://$bucket/$key" --expires-in 21600 --region "$REGION")"; pass="$(aws ecr get-login-password --region "$region")"; fi
  # The guest files, laid out as the image build wants them; this run's
  # only (deleted at down).
  if has nitro || has confidential; then
    if [[ -n "$guest" ]]; then
      local gs="$sd/guest-stage"
      mkdir -p "$gs/nitro-guest-kernel" "$gs/nitro-guest-image"
      cp "$guest_k/nitro-guest-kernel_x86_64.bzImage" "$gs/nitro-guest-kernel/bzImage"
      cp "$guest_k/nitro-guest-kernel_x86_64.config" "$gs/nitro-guest-kernel/bzImage.config"
      cp "$guest_i/nitro-guest_x86_64.eif" "$gs/nitro-guest-image/nitro-guest.eif"
      tar -czf "$sd/guest.tgz" -C "$gs" nitro-guest-kernel nitro-guest-image
      gsum="$(sha256_of "$sd/guest.tgz")"
      x aws s3 cp --only-show-errors --region "$REGION" "$sd/guest.tgz" "s3://$bucket/k8s-m2e/$name/guest.tgz"
      if [[ "$dry" == 1 ]]; then gurl="https://$bucket.s3.amazonaws.com/k8s-m2e/$name/guest.tgz?X-Amz-Signature=dry"
      else gurl="$(aws s3 presign "s3://$bucket/k8s-m2e/$name/guest.tgz" --expires-in 21600 --region "$REGION")"; fi
    else
      echo "dry-run: (no M2E_GUEST_DIR: the image has no Nitro guest files; a live run refuses)" >&2
    fi
  fi
  say "build: $sha as $T1; source${guest:+ and guest files} in the run's artifact bucket"
  k create namespace aerolvm-build --dry-run=client -o yaml | k apply -f - >/dev/null
  printf '%s' "$pass" | ecr_secret "${reg%%/*}" | k apply -f - >/dev/null
  ( umask 077
    rm -f "$sd/build-job.yaml"
    sed -e "s|@@SOURCE_URL@@|${url//&/\\&}|" -e "s|@@SOURCE_SHA@@|$ssum|" -e "s|@@GUEST_URL@@|${gurl//&/\\&}|" \
      -e "s|@@GUEST_SHA@@|$gsum|" -e "s|@@REGISTRY@@|$reg|g" -e "s|@@SHA@@|$sha|g" \
      -e "s|@@SHORT@@|${sha:0:8}|g" -e "s|@@T1@@|$T1|g" "$HERE/build-job.yaml" > "$sd/build-job.yaml" )
  k apply -f - < "$sd/build-job.yaml" >/dev/null
  if [[ "$dry" == 1 ]]; then echo "dry-run: (wait up to 45 min for job/images-${sha:0:8})" >&2; return 0; fi
  for _ in $(seq 1 180); do
    st="$(kr -n aerolvm-build get "job/images-${sha:0:8}" -o jsonpath='{.status.succeeded}/{.status.failed}')"
    [[ "$st" == 1/* || "$st" == */1 ]] && break
    sleep 15
  done
  kr -n aerolvm-build logs "job/images-${sha:0:8}" --all-containers --tail=-1 2>&1 | masked > "$sd/build.log" || true
  if [[ "$st" != 1/* ]] || ! grep -q 'images: done' "$sd/build.log"; then
    say "build: FAILED ($st); last lines:"; tail -30 "$sd/build.log" >&2
    return 1
  fi
  say "build: images pushed to the run's ECR"
}
# ecr_secret <registry host>: the ecr-push Secret for BuildKit, the ECR
# password read from stdin (never on a command line, never printed).
ecr_secret() {
  python3 -I -c '
import base64, json, sys
host, pw = sys.argv[1], sys.stdin.read().strip()
b64 = lambda x: base64.b64encode(x.encode()).decode()
conf = json.dumps({"auths": {host: {"username": "AWS", "password": pw, "auth": b64("AWS:" + pw)}}})
print(json.dumps({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson",
                  "metadata": {"name": "ecr-push", "namespace": "aerolvm-build"},
                  "data": {".dockerconfigjson": b64(conf)}}))' "$1"
}

step_base() {
  gate
  local ttl
  x curl -fsSL -o "$sd/cert-manager.yaml" "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml"
  [[ "$dry" == 1 ]] || echo "$CERT_MANAGER_SHA256  $sd/cert-manager.yaml" | shasum -a 256 -c - >/dev/null
  k apply -f "$sd/cert-manager.yaml" >/dev/null
  k -n cert-manager wait --for=condition=Available deployment --all --timeout=10m >/dev/null
  ttl="$(jq -r .ttl "$sd/run.tfvars.json" 2>/dev/null || echo dry-ttl)"
  # The servers' volumes carry the run's tags (cluster.sh down and reap.sh
  # find any a run leaves).
  k apply -f - >/dev/null <<YAML
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: { name: gp3 }
provisioner: ebs.csi.aws.com
volumeBindingMode: WaitForFirstConsumer
reclaimPolicy: Delete
parameters:
  type: gp3
  tagSpecification_1: "aerol:purpose=m2-eks"
  tagSpecification_2: "aerol:run=$name"
  tagSpecification_3: "aerol:ttl=$ttl"
YAML
  say "base: cert-manager $CERT_MANAGER_VERSION, gp3 class with the run's tags"
}

# --- worker pools -------------------------------------------------------------------
pool_label() { [[ "$1" == kvm ]] && echo firecracker-kvm || echo firecracker-nitro; }
pool_type() { [[ "$1" == kvm ]] && echo "$kvm_type" || echo "$nitro_type"; }
# mib_of <quantity>: a Kubernetes memory quantity (Ki, Mi, Gi) in MiB.
mib_of() {
  case "$1" in
    *Ki) echo $(( ${1%Ki} / 1024 )) ;;
    *Mi) echo "${1%Mi}" ;;
    *Gi) echo $(( ${1%Gi} * 1024 )) ;;
    *[0-9]) echo $(( $1 / 1048576 )) ;;
    *) echo 0 ;;
  esac
}
# karpenter_plan_mib <memory MiB> <pods>: the memory Karpenter 1.15.1, as
# cluster.sh installs it (its defaults), plans a new machine to offer pods
# before it has made one of that type: the machine's memory less 7.5%
# (VM_MEMORY_OVERHEAD_PERCENT, rounded up), less the kubelet's reserve on
# the EKS AL2023 image, 11 MiB a pod plus 255 MiB, and 100 MiB for its
# eviction threshold (nodeadm's defaults, which Karpenter takes too).
karpenter_plan_mib() { echo $(( $1 - ($1 * 75 + 999) / 1000 - (11 * $2 + 255) - 100 )); }
# stack_alloc_mib <kvm|nitro> <type>: the allocatableMemoryMiB the one-click
# stack gives such a pool on that type (packaging/eks/aerolvm-eks.yaml, the
# WorkerMachine map: NestedAllocMiB for an m8i, AllocMiB less this run's pool for
# Nitro on an m7i). Nothing when the stack does not offer the type.
stack_alloc_mib() {
  local col row
  case "$1/${2%%.*}" in kvm/m8i) col=NestedAllocMiB ;; nitro/m7i) col=AllocMiB ;; *) return 0 ;; esac
  row="$(grep -E "^    m7i\.${2#*.}: \{.* $col: \"[0-9]+\"" "$REPO/packaging/eks/aerolvm-eks.yaml")" || return 0
  row="$(sed -E "s/.* $col: \"([0-9]+)\".*/\1/" <<<"$row")"
  [[ "$1" == nitro ]] && row=$(( row - ${nitro_pool%%G@*} * 1024 ))
  echo "$row"
}
# daemonset_mib <node>: the memory the DaemonSets' pods on the node ask
# for, in MiB rounded up, as the scheduler counts it: per pod, the larger
# of its containers' sum and its largest init container. The machine is
# tainted for the pool, so they and the worker pod are all it runs (the
# probe pod and node_sh's debug pods come and go).
daemonset_mib() {
  kr get pods -A --field-selector "spec.nodeName=$1" -o json | jq -r '
    def bytes: if . == null then 0 else tostring | capture("^(?<n>[0-9.]+)(?<u>[A-Za-z]*)$")
      | (.n | tonumber) * ({"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "Ki": 1024, "Mi": 1048576, "Gi": 1073741824}[.u]
        // error("memory request in unknown units: \(.u)")) end;
    [.items[] | select(any(.metadata.ownerReferences[]?; .kind == "DaemonSet"))
      | select(.status.phase != "Succeeded" and .status.phase != "Failed")
      | [([.spec.containers[].resources.requests.memory | bytes] | add // 0),
         ([(.spec.initContainers // [])[].resources.requests.memory | bytes] | max // 0)] | max]
    | add // 0 | . / 1048576 | ceil'
}
# pool_room <kvm|nitro> <node>: the pool's worker pod size, from the first
# machine Karpenter made for it, written to $sd/machine-<pool> as "<cpu>
# <memoryGiB> <allocatableMemoryMiB>" for the chart. allocatableMemoryMiB is
# the smaller of what the machine offers and what Karpenter plans a new one
# to offer (it buys the other workers' machines by its plan), less a Nitro
# machine's memory pool when the machine still offers it to pods: the
# kernel counts the pool (spike SP-B), and the kubelet leaves it out only
# when it is hugepages (the node's hugepages-* capacity holds it). The
# worker pod asks for that less 1 GiB. It must be at least a quarter of
# the machine, and fit what the machine offers with the DaemonSets'
# requests; if not, the run stops here, before the chart, early and cheap.
pool_room() {
  local p="$1" m="$2" cpu mem pods have ds hp=0 poolsize=0 pool=0 plan alloc need floor stack node
  cpu="$(cpus_of "$(pool_type "$p")")"
  [[ "$p" == nitro ]] && poolsize=$(( ${nitro_pool%%G@*} * 1024 ))
  if [[ "$dry" == 1 ]]; then
    # No machine: an m machine (4 GiB a vCPU), the kubelet's default of 110
    # pods, offering what Karpenter plans.
    mem=$(( cpu * 4096 )); pods=110; ds=0
    have="$(karpenter_plan_mib "$mem" "$pods")"
  else
    node="$(kr get node "$m" -o json)"
    mem="$(jq -r '.metadata.labels["karpenter.k8s.aws/instance-memory"] // ""' <<<"$node")"
    pods="$(jq -r '.status.capacity.pods // ""' <<<"$node")"
    have="$(mib_of "$(jq -r '.status.allocatable.memory // ""' <<<"$node")")"
    if ! [[ "$mem" =~ ^[0-9]+$ && "$pods" =~ ^[0-9]+$ && "$have" -gt 0 ]]; then
      say "$p-nodes: machine $m does not say its memory (label karpenter.k8s.aws/instance-memory: \"$mem\"), pods (\"$pods\") or allocatable memory ($have MiB)"
      result FAIL "$p-node-room" "machine $m: memory \"$mem\", pods \"$pods\", allocatable $have MiB"
      return 1
    fi
    # Called after ||, so set -e is off in here: every failure is checked.
    if ! ds="$(daemonset_mib "$m")" || ! [[ "$ds" =~ ^[0-9]+$ ]]; then
      say "$p-nodes: could not add up the memory the DaemonSets ask for on machine $m ($ds)"
      result FAIL "$p-node-room" "machine $m: the DaemonSets' memory requests unread"
      return 1
    fi
    local q
    for q in $(jq -r '.status.capacity // {} | to_entries[] | select(.key | startswith("hugepages-")) | .value' <<<"$node"); do
      hp=$(( hp + $(mib_of "$q") ))
    done
  fi
  (( hp >= poolsize )) || pool=$poolsize
  plan="$(karpenter_plan_mib "$mem" "$pods")"
  alloc=$(( (have < plan ? have : plan) - pool ))
  need=$(( alloc - 1024 )); floor=$(( mem / 4 ))
  echo "$cpu $(( mem / 1024 )) $alloc" > "$sd/machine-$p"
  [[ "$dry" != 1 ]] || return 0
  # Evidence for the one-click stack, which gives the chart a fixed figure
  # per type: would its worker pod fit on this machine?
  stack="$(stack_alloc_mib "$p" "$(pool_type "$p")")"
  if [[ -n "$stack" ]]; then
    result INFO "$p-node-room-stack" "the one-click stack's worker pod asks for $(( stack - 1024 )) MiB (allocatableMemoryMiB $stack); with the DaemonSets' $ds MiB and $(( have - pool )) MiB here: $( (( stack - 1024 + ds <= have - pool )) && echo fits || echo "does not fit")"
  else
    result INFO "$p-node-room-stack" "the one-click stack does not offer $(pool_type "$p")"
  fi
  if (( need < floor || need + ds > have - pool )); then
    say "$p-nodes: the worker pod asks for $need MiB (at least $floor, a quarter of the machine) and the DaemonSets $ds MiB; machine $m offers $have MiB, less $pool MiB of the pool (hugepages $hp MiB)"
    result FAIL "$p-node-room" "worker pod $need MiB (floor $floor) and DaemonSets $ds MiB; allocatable $have MiB less the pool's $pool (hugepages $hp MiB)"
    return 1
  fi
  result PASS "$p-node-room" "allocatable $have MiB (Karpenter plans $plan; pool $pool off, hugepages $hp MiB), DaemonSets $ds MiB; the worker pod asks for $need MiB (allocatableMemoryMiB $alloc)"
}
# nitro_boot_evidence <node>: what the Nitro machine's boots did with its
# user data, into evidence/nitro-boot.txt, masked: the kernel line, the boot
# entries, the boots, the user scripts cloud-init wrote (a MIME part it
# cannot write is dropped and never runs), its handler errors and output,
# cloud-final and the nodeadm units on this boot and the one before, the
# setup script's aerolvm-nitro lines, and the instance's console output.
# Each AWS call here has a connect and a read timeout (10 s, 30 s), so a
# slow or unreachable endpoint cannot hold the step: it is evidence only.
nitro_boot_evidence() {
  local m="$1" out="$sd/evidence/nitro-boot.txt" pid
  node_sh "$m" 'echo "== /proc/cmdline"; cat /proc/cmdline; echo "== boots"; journalctl --list-boots --no-pager 2>&1 | tail -n 5; echo "== grubby --info=ALL"; grubby --info=ALL 2>&1 | grep -E "^(index|kernel|args)="; echo "== boot entries"; grep -H "^options" /boot/loader/entries/*.conf 2>&1; echo "== user scripts"; ls -l /var/lib/cloud/instance/scripts/ /var/lib/cloud/scripts/per-boot/ /var/lib/aerolvm/ 2>&1; echo "== cloud-init.log, the parts and their errors"; grep -n -i -E "error|fail|warn|traceback|surrogate|handler|part-0" /var/log/cloud-init.log 2>&1 | tail -n 80; echo "== cloud-init-output.log"; tail -n 150 /var/log/cloud-init-output.log 2>&1; for b in -1 0; do echo "== journal, boot $b: cloud-final, nodeadm-config, nodeadm-run"; journalctl -b "$b" -u cloud-final -u nodeadm-config -u nodeadm-run --no-pager 2>&1 | tail -n 80; echo "== journal, boot $b: aerolvm-nitro"; journalctl -b "$b" --no-pager 2>&1 | grep "aerolvm-nitro:" | tail -n 40; done' | ev "$out"
  [[ "$dry" == 1 ]] && return 0
  pid="$(kr get node "$m" -o jsonpath='{.spec.providerID}' 2>/dev/null || true)"
  if [[ "$pid" =~ ^aws:///[^/]+/(i-[0-9a-f]+)$ ]]; then
    { echo "== EC2 console output, ${BASH_REMATCH[1]}"
      aws ec2 get-console-output --cli-connect-timeout 10 --cli-read-timeout 30 --region "$REGION" --instance-id "${BASH_REMATCH[1]}" --latest --query Output --output text 2>&1 | tail -n 300 || true
    } | ev_add "$out"
  else echo "== EC2 console output: no instance ID in the node's providerID (${pid:-none})" | ev_add "$out"; fi
}
# nitro_console_by_tag: no Nitro machine became Ready, so no node names
# one. The instances Karpenter made for the run's Nitro pool, found by
# their tags (aerol:run, and karpenter.sh/nodepool m2e-nitro), and the EC2
# console output of the three launched last, into evidence/nitro-boot.txt,
# masked: a machine that never joined still shows how its boots went. The
# list comes newest first (one describe-instances call, sorted by its
# --query), so when Karpenter tried many machines the latest tries are
# read. The calls have timeouts, as in nitro_boot_evidence.
nitro_console_by_tag() {
  local out="$sd/evidence/nitro-boot.txt" list id
  [[ "$dry" == 1 ]] && return 0
  list="$(aws ec2 describe-instances --cli-connect-timeout 10 --cli-read-timeout 30 --region "$REGION" \
    --filters "Name=tag:aerol:run,Values=$name" "Name=tag:karpenter.sh/nodepool,Values=m2e-nitro" \
    --query 'reverse(sort_by(Reservations[].Instances[], &LaunchTime))[].[InstanceId,State.Name,LaunchTime]' --output text 2>&1 || true)"
  { echo "== no Nitro machine Ready in 15 minutes; the run's Nitro instances, by tag"; echo "${list:-none}"; } | ev "$out"
  for id in $(grep -oE 'i-[0-9a-f]{8,17}' <<<"$list" | awk '!seen[$0]++' | head -n 3); do
    { echo "== EC2 console output, $id"
      aws ec2 get-console-output --cli-connect-timeout 10 --cli-read-timeout 30 --region "$REGION" --instance-id "$id" --latest --query Output --output text 2>&1 | tail -n 300 || true
    } | ev_add "$out"
  done
}
# nitro_boot_why: the lines of evidence/nitro-boot.txt that say why a Nitro
# machine has no pool, for the FAIL line: the setup script's own lines and
# cloud-init's handler errors.
nitro_boot_why() {
  grep -E "aerolvm-nitro:|Failed calling handler|UnicodeEncodeError|surrogates not allowed" "$sd/evidence/nitro-boot.txt" 2>/dev/null |
    sort -u | head -n 6 | tr '\n' ';' | masked | cut -c1-600
}
# pool_machine_ready <label>: a Ready node of the pool whose EC2 instance
# carries aerol:run=<name> (the teardown Lambda, reap.sh and the leak check
# find machines by it). Why a try fails goes to stderr (wait_until keeps it).
pool_machine_ready() {
  local ids id t
  ids="$(kr get nodes -l "aerolvm.io/pool=$1" -o json | ready_instance_ids)" || return 1
  for id in $ids; do
    t="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$id" \
      --query 'Reservations[].Instances[].Tags[?Key==`aerol:run`].Value' --output text)"
    [[ "$t" == "$name" ]] && return 0
    echo "instance $id has aerol:run=${t:-none}, not $name" >&2
  done
  return 1
}
no_pool_nodes() { [[ -z "$(kr get nodes -l "aerolvm.io/pool=$1" -o name 2>/dev/null)" ]]; }
# pool_nodes <kvm|nitro>: the run's EC2NodeClass and NodePool for the pool,
# one machine Ready and tagged, and its device there.
pool_nodes() {
  gate
  local p="$1" label type ttl zones out="$sd/nodes-$1.yaml" chk ud
  label="$(pool_label "$p")"; type="$(pool_type "$p")"
  # A machine cannot have nested virtualization and Nitro Enclaves at once,
  # and the cost assumes one pool at a time: the KVM pool must be gone.
  if [[ "$p" == nitro ]] && ! { [[ "$dry" == 1 ]] || no_pool_nodes firecracker-kvm; }; then
    say "nitro-nodes: machines of the KVM pool are still there (kvm-off did not finish)"
    return 1
  fi
  ttl="$(jq -r .ttl "$sd/run.tfvars.json" 2>/dev/null || echo dry-ttl)"
  zones="$(tfout zones | jq -r 'join(", ")')"
  sed -e "s|@@NODE_ROLE@@|$(tfout node_role_name)|" -e "s|@@CLUSTER_SG@@|$(tfout cluster_security_group_id)|" \
    -e "s|@@DISK_GIB@@|$disk|" -e "s|@@TTL@@|$ttl|g" -e "s|@@NAME@@|$name|g" -e "s|@@TYPE@@|$type|" \
    -e "s|@@ZONES@@|$zones|" -e "s|@@MAX_CPU@@|$(( nworkers * $(cpus_of "$type") ))|" "$HERE/nodes-$p.yaml" > "$out"
  if [[ "$p" == nitro ]]; then
    # The stack's own first-boot script, with this pool's size, indented
    # into the user data.
    ud="$(sed -e "s/__AEROLVM_NITRO_MEMPOOL__/$nitro_pool/" "$REPO/packaging/eks/nitro-node.sh" | sed -e '/./s/^/    /')"
    UD="$ud" awk '$0 == "@@USERDATA@@" {print ENVIRON["UD"]; next} {print}' "$out" > "$out.new"
    mv -f "$out.new" "$out"
  fi
  k apply -f - < "$out" >/dev/null
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: m2e-first-$p, namespace: default }
spec:
  nodeSelector: { aerolvm.io/pool: $label }
  tolerations: [{ key: aerolvm.io/pool, operator: Exists, effect: NoSchedule }]
  containers:
    - name: wait
      image: $ALPINE
      command: [sleep, "3600"]
      resources: { requests: { cpu: 100m, memory: 64Mi } }
YAML
  # A Nitro machine reboots once at first boot (the memory pool).
  local up=0
  wait_until 900 "a machine of the $label pool Ready, tagged aerol:run=$name" pool_machine_ready "$label" && up=1
  k -n default delete pod "m2e-first-$p" --ignore-not-found --wait=false >/dev/null || true
  if [[ "$up" != 1 ]]; then
    say "$p-nodes: no machine of the $label pool came up tagged with the run in 15 minutes"
    if [[ "$p" == nitro ]]; then
      nitro_console_by_tag
      result FAIL nitro-node-setup "no machine Ready in 15 minutes (evidence/nitro-boot.txt has the console of each one Karpenter made); why: $(nitro_boot_why)"
    fi
    return 1
  fi
  local m
  m="dry-machine-1"
  [[ "$dry" == 1 ]] || m="$(kr get nodes -l "aerolvm.io/pool=$label" -o jsonpath='{.items[0].metadata.name}')"
  if [[ "$p" == kvm ]]; then
    chk="$(node_sh "$m" 'echo "KVM=$(test -c /dev/kvm && echo yes || echo no) VMX=$(grep -c -w vmx /proc/cpuinfo) NE=$(test -e /dev/nitro_enclaves && echo yes || echo no) KERNEL=$(uname -r) MEMTOTAL=$(sed -n "s/^MemTotal: *//p" /proc/meminfo | tr -d " ") HUGEPAGES=$(sed -n "s/^HugePages_Total: *//p" /proc/meminfo)x$(sed -n "s/^Hugepagesize: *//p" /proc/meminfo | tr -d " ") CMA=$(sed -n "s/^CmaTotal: *//p" /proc/meminfo | tr -d " ")"')"
    echo "$chk" | ev "$sd/evidence/kvm-nodes.txt"
    if [[ "$dry" == 1 ]] || [[ "$chk" == *KVM=yes* && "$chk" == *NE=no* && "$chk" != *VMX=0* ]]; then
      result PASS kvm-node-setup "$type with nested virtualization: $chk"
    else say "kvm-nodes: the machine has no /dev/kvm: $chk"; result FAIL kvm-node-setup "$chk"; return 1; fi
  else
    chk="$(node_sh "$m" 'echo "NE=$(test -c /dev/nitro_enclaves && echo yes || echo no) KVM=$(test -e /dev/kvm && echo yes || echo no) POOL=$(grep -o "nitro_enclaves.mempool=[^ ]*" /proc/cmdline) SLOTS=$(cat /sys/class/misc/nitro_enclaves/pcie_slots 2>/dev/null) KERNEL=$(uname -r) MEMTOTAL=$(sed -n "s/^MemTotal: *//p" /proc/meminfo | tr -d " ") HUGEPAGES=$(sed -n "s/^HugePages_Total: *//p" /proc/meminfo)x$(sed -n "s/^Hugepagesize: *//p" /proc/meminfo | tr -d " ") CMA=$(sed -n "s/^CmaTotal: *//p" /proc/meminfo | tr -d " ")"')"
    echo "$chk" | ev "$sd/evidence/nitro-nodes.txt"
    # Always, as evidence: how its boots went (live run m2e-1207a's machine
    # joined with no pool and no reboot, and nothing said why).
    nitro_boot_evidence "$m"
    if [[ "$dry" == 1 ]] || [[ "$chk" == *NE=yes* && "$chk" == *"POOL=nitro_enclaves.mempool=$nitro_pool"* ]]; then
      result PASS nitro-node-setup "$type with Nitro Enclaves and the pool: $chk"
    else
      say "nitro-nodes: the machine has no Nitro device or pool: $chk (evidence/nitro-boot.txt has its boots)"
      result FAIL nitro-node-setup "$chk; why: $(nitro_boot_why)"
      return 1
    fi
  fi
  # Room for the worker pod before the chart asks for it (pool_room). The
  # machine's MemTotal, HugePages_Total (count x size) and CmaTotal go with
  # the checks above: on a Nitro machine they show where the pool is.
  pool_room "$p" "$m" || return 1
  say "$p-nodes: EC2NodeClass and NodePool m2e-$p ($type, at most $nworkers machines); a tagged machine Ready"
}
step_kvm_nodes() { pool_nodes kvm; }
step_nitro_nodes() { pool_nodes nitro; }

# --- install --------------------------------------------------------------------------
cluster_ready() {
  [[ "$(kr -n "$ns" get aerolcluster "$cname" -o jsonpath='{.status.phase}' 2>/dev/null)" == Ready ]] || return 1
  local n=0 p
  for p in $(worker_pods); do serving "$p" && n=$((n + 1)); done
  [[ "$n" -ge "$nworkers" ]]
}
# kms_env <name>: a value of kms.env (spb_kms_aws.py up wrote it, 0600).
kms_env() { sed -n "s/^$1=//p" "$sd/kms/kms.env" 2>/dev/null | head -1; }
# install <kvm|nitro|confidential>: the chart with that phase's values.
install() {
  gate
  local p="$1" zones files=() be mcpu mgib malloc wal=""
  be="$p"; [[ "$p" == confidential ]] && be=nitro
  # The worker pod's size, from the pool's first machine (pool_room).
  if ! read -r mcpu mgib malloc 2>/dev/null < "$sd/machine-$be" || ! [[ "$mcpu $mgib $malloc" =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]]; then
    say "install: no worker size in $sd/machine-$be; run $be-nodes first"
    return 1
  fi
  zones="$(tfout zones | jq -r 'join(", ")')"
  k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
  k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
  sed -e "s|@@REGISTRY@@|$(tfout ecr_registry)|" -e "s|@@TAG@@|$T1|g" -e "s|@@ZONES@@|$zones|" \
    "$HERE/values.yaml" > "$sd/values.yaml"
  sed -e "s|@@CPU@@|$mcpu|" -e "s|@@MEM_GIB@@|$mgib|" -e "s|@@ALLOC_MIB@@|$malloc|" \
    -e "s|@@WORKERS@@|$nworkers|g" -e "s|@@PARKED_IMAGE@@|$ALPINE|" "$HERE/values-$be.yaml" > "$sd/values-$be.yaml"
  files=(-f "$sd/values.yaml" -f "$sd/values-$be.yaml")
  # M2E_DB_WAL_LIMIT: the KVM workers' store WAL size limit (values-kvm.yaml).
  if [[ "$be" == kvm && -n "${M2E_DB_WAL_LIMIT:-}" ]]; then
    files+=(--set-string "worker.database.walSizeLimit=$M2E_DB_WAL_LIMIT")
    wal=", worker.database.walSizeLimit=$M2E_DB_WAL_LIMIT"
  fi
  if [[ "$p" == confidential ]]; then
    ( umask 077
      sed -e "s|@@ISSUER@@|$(kms_env ISSUER)|" -e "s|@@KEY_ARN@@|$(kms_env KEY_ARN)|" \
        -e "s|@@ENV_KEY_ARN@@|$(kms_env ENV_KEY_ARN)|" -e "s|@@ENV_PUBLIC_KEY@@|$(kms_env ENV_PUBLIC_KEY)|" \
        "$HERE/values-confidential.yaml" > "$sd/values-confidential.yaml" )
    files+=(-f "$sd/values-confidential.yaml")
  fi
  hm upgrade --install "$release" "$(chart_dir)" -n "$ns" "${files[@]}" >/dev/null
  if ! wait_until 1800 "the AerolCluster Ready and $nworkers workers Serving" cluster_ready; then diag "$p-install"; return 1; fi
  say "install: chart $T1, $p$wal; workers: $(worker_pods | tr '\n' ' ')"
}
step_kvm_install() { install kvm; }
step_nitro_install() { install nitro; }
step_conf_install() {
  install confidential
  publish_issuer
}
# publish_issuer: the cluster's two issuer documents (served by its
# gateways) put where AWS STS reads them: the run's bucket, through
# kms.env's presigned links, which are never printed. The first
# confidential create waits for this (up's JWKS has no key). Only once the
# keys have settled (issuer_ready). conf_install publishes, and conf_proof
# again at its start.
publish_issuer() {
  [[ "$dry" == 1 ]] && { echo "dry-run: (wait until servers sign at cluster version 25+ and the JWKS reads the same 35 s apart; then PUT the cluster's /.well-known/openid-configuration and jwks.json to kms.env's presigned links, and read them back from the issuer)" >&2; return 0; }
  gw_keeper_start
  gw_up || { say "conf-install: no port-forward to the API"; return 1; }
  issuer_ready || return 1
  local doc put iss tmp ok=1
  iss="$(kms_env ISSUER)"
  tmp="$(mktemp "$sd/.issuer.XXXXXX")"
  for doc in openid-configuration:PUT_DISCOVERY jwks.json:PUT_JWKS; do
    put="$(kms_env "${doc#*:}")"
    if curl -fsS -m 30 -o "$tmp" "http://127.0.0.1:$gw_lport/.well-known/${doc%%:*}" &&
       curl -fsS -m 30 -o /dev/null -X PUT -H 'Content-Type: application/json' --data-binary "@$tmp" "$put" &&
       curl -fsS -m 30 "$iss/.well-known/${doc%%:*}" | cmp -s - "$tmp"; then :; else ok=0; fi
  done
  rm -f "$tmp"
  if [[ "$ok" == 1 ]]; then say "conf-install: the cluster's issuer documents are public at the run's issuer"
  else say "conf-install: the issuer documents did not publish"; return 1; fi
}
# issuer_ready: servers sign tokens at cluster version 25 or later
# (GET /v1/cluster/upgrade/signing, as ../m2/spb_move.py waits: a sealed
# env's server record needs 25, and a confidential move needs servers
# signing), then the JWKS the gateways serve reads the same twice, 35 s
# apart. When signing turns on, the leader replaces the first identity key
# (identity_server_signing.go): a JWKS copied before that leaves STS unable
# to check the guests' new tokens, and they get no disk key. At most 15
# minutes in all. The signing answer goes to evidence/issuer-signing.json.
issuer_ready() {
  local t0 body on fv j1 j2
  t0="$(date +%s)"
  while :; do
    body="$(body_of "$(api GET /v1/cluster/upgrade/signing)")"
    on="$(jq -r '.on // false' <<<"$body" 2>/dev/null || echo false)"
    fv="$(jq -r '.active_fsm_ops_version // 0' <<<"$body" 2>/dev/null || echo 0)"
    [[ "$on" == true && "$fv" =~ ^[0-9]+$ && "$fv" -ge 25 ]] && break
    if (( $(date +%s) - t0 >= 900 )); then
      echo "$body" | ev "$sd/evidence/issuer-signing.json"
      say "issuer: servers do not sign at cluster version 25+ after 15 min (on=$on, version ${fv:-none}): not published"
      return 1
    fi
    sleep 10
  done
  echo "$body" | ev "$sd/evidence/issuer-signing.json"
  j1="$(curl -fsS -m 30 "http://127.0.0.1:$gw_lport/.well-known/jwks.json" 2>/dev/null || true)"
  while :; do
    sleep 35
    j2="$(curl -fsS -m 30 "http://127.0.0.1:$gw_lport/.well-known/jwks.json" 2>/dev/null || true)"
    [[ -n "$j2" && "$j1" == "$j2" ]] && break
    if (( $(date +%s) - t0 >= 900 )); then say "issuer: the JWKS did not read the same 35 s apart within 15 min: not published"; return 1; fi
    j1="$j2"
  done
  say "issuer: servers sign at cluster version $fv; the JWKS read the same 35 s apart"
}

# chart_off: the chart, its volumes and the worker namespace (the chart
# keeps it on an uninstall, and its pods would hold their machines). The
# admin token goes with the chart: the next install makes a new one.
chart_off() {
  gate
  gw_keeper_stop
  hm uninstall "$release" -n "$ns" --wait --timeout 10m >/dev/null || true
  k -n "$ns" delete pvc --all --wait=true --timeout=5m >/dev/null || true
  k delete namespace "$workers" m2e-bench aerolvm-spa --ignore-not-found --wait=true --timeout=10m >/dev/null
  rm -f "$sd/admin-token" "$sd/admin-auth-header"
}
step_kvm_off() {
  chart_off
  # The KVM pool goes, and its machines with it, before any Nitro machine.
  k delete nodepools.karpenter.sh m2e-kvm --ignore-not-found --wait=true --timeout=15m >/dev/null
  k delete ec2nodeclasses.karpenter.k8s.aws m2e-kvm --ignore-not-found --wait=true --timeout=10m >/dev/null
  if ! wait_until 900 "no machine of the KVM pool left" no_pool_nodes firecracker-kvm; then return 1; fi
  record_ids || true
  say "kvm-off: the chart and the KVM pool are gone"
}
step_nitro_off() { chart_off; say "nitro-off: the chart is gone; the Nitro pool stays for the next phase or down"; }
step_conf_off() { chart_off; say "conf-off: the chart is gone"; }

# --- KMS (M3) ---------------------------------------------------------------------------
# kms_pcrs: the measured guest's pcrs.json from M2E_GUEST_DIR; in a dry run
# without it, one from the commit's own pins (packaging/guest-initrd/nitro.env).
kms_pcrs() {
  if [[ -n "$guest_i" ]]; then echo "$guest_i/nitro-guest_x86_64.pcrs.json"; return 0; fi
  local f="$sd/dry-pcrs.json" pcr0
  pcr0="$(git -C "$REPO" show "$sha:packaging/guest-initrd/nitro.env" | sed -n 's/^NITRO_GUEST_PCR0_X86_64=//p')"
  printf '{"HashAlgorithm":"SHA384","PCR0":"%s"}\n' "$pcr0" > "$f"
  echo "$f"
}
kms_aws() { # kms_aws <up|down> [args]: spb_kms_aws.py on KIT_PY, masked, into the log
  local d=() rc=0
  [[ "$dry" == 1 ]] && d=(--dry-run)
  if [[ "$dry" != 1 ]] && ! "$KIT_PY" -I -c 'import boto3' >/dev/null 2>&1; then
    echo "kms-aws: spb_kms_aws.py $1 did NOT run: $KIT_PY has no boto3; $(kit_py_fix)" | tee -a "$sd/kms.log" >&2
    return 1
  fi
  "$KIT_PY" -I "$K8S/m2/spb_kms_aws.py" ${d[@]+"${d[@]}"} "$1" --run "$name" --region "$REGION" --keys disk-env "${@:2}" 2>&1 |
    masked | tee -a "$sd/kms.log" >&2 || rc=$?
  return "$rc"
}
step_kms_up() {
  gate
  mkdir -p "$sd/kms"
  chmod 700 "$sd/kms"
  # Written first: down removes the pieces even if up stops half way.
  [[ "$dry" == 1 ]] || : > "$sd/kms-made"
  kms_aws up --pcrs "$(kms_pcrs)" --out "$sd/kms/kms.env"
  say "kms-up: the run's issuer bucket, OIDC provider, role, disk key and env key (alias/aerol-itest-*-$name)"
}
# down_kms: in down, the KMS pieces kms-up made and kms-down did not remove
# (a stop part way; kms-made says what was made, whatever the phases).
# Pieces it cannot remove (no boto3, an AWS error) make down's result a
# problem (exit 6), never a silent pass; down goes on either way, and the
# KMS leak check after it reads with the AWS CLI, not python, so it still
# runs and lists what is left.
down_kms() {
  if [[ "$dry" == 1 ]]; then
    ! has confidential || echo "dry-run: (spb_kms_aws.py down again here if kms-up made pieces and kms-down did not remove them)" >&2
  elif [[ -f "$sd/kms-made" && ! -f "$sd/kms-done" ]]; then
    step_kms_down
    [[ -f "$sd/kms-done" ]] || down_failed=1
  fi
  return 0
}
step_kms_down() {
  same_account
  [[ "$dry" == 1 || -f "$sd/kms-made" ]] || return 0
  if kms_aws down; then
    [[ "$dry" == 1 ]] || : > "$sd/kms-done"
    say "kms-down: the KMS pieces removed; both keys scheduled for deletion (AWS waits 7 days and charges nothing meanwhile)"
  elif ! "$KIT_PY" -I -c 'import boto3' >/dev/null 2>&1; then
    result FAIL kms-down "spb_kms_aws.py down did NOT run: $KIT_PY has no boto3, so the run's KMS pieces may be LEFT; $(kit_py_fix), then run: AEROL_PYTHON=<a python with boto3> ./m2-eks.sh $name down"
    return 0
  else
    result FAIL kms-down "spb_kms_aws.py down failed; down tries again"
    return 0
  fi
}

# --- checks ---------------------------------------------------------------------------
# verify_pool <phase> <VM runtime> <backend words>: aerolvm k8s verify,
# probing from a VM too; its line for each pool's runtimes (T13-B); and the
# workers' preflight: "offers:" names the VM runtime, and the device checks
# are ok.
verify_pool() {
  local p="$1" rt="$2" want="$3" vf="$sd/evidence/verify-$1.txt" pf="$sd/evidence/$1-preflight.txt" w
  # The confidential pool probes from gVisor only: the probe runs a
  # command in its sandbox, and the host can run no command in a sealed
  # confidential one (run m2e-1208a's verify-conf failed on it). gVisor's
  # walls on that pool are still probed; the sealed guest's own network
  # walls are conf_proof's conf-wall item (aerolvm k8s verify --sealed-probe).
  local probes="gvisor,$rt"
  [[ "$p" != conf ]] || probes=gvisor
  M1LIB_PROBE_RUNTIMES="$probes" verify "$p"
  if [[ "$dry" == 1 ]] || grep -q "$(pool_label "${p/conf/nitro}").*$rt.*Firecracker on $want" "$vf"; then
    result PASS "$p-runtimes-line" "$(grep -m1 -o "$(pool_label "${p/conf/nitro}") ([0-9]*): [^;]*" "$vf" 2>/dev/null)"
  else result FAIL "$p-runtimes-line" "verify does not report the pool's runtimes as $rt on $want: $(grep -i -m1 'runtimes' "$vf" | masked | cut -c1-200)"; fi
  : > "$pf"
  for w in $(worker_pods); do
    { echo "== $w"; kr -n "$workers" logs "$w" -c preflight 2>&1 | masked; } >> "$pf" || true
  done
  local checks="kvm.*ok|nested virt.*ok"
  [[ "$rt" == firecracker-nitro ]] && checks="nitro enclaves.*ok|nitro memory pool.*ok|nitro kernel.*ok"
  if [[ "$dry" == 1 ]] || { grep -q "^offers:.*$rt" "$pf" && ! grep -qE "^(nitro enclaves|nitro memory pool|nitro kernel|kvm|nested virt)[[:space:]]+(warn|fail)" "$pf" &&
       [[ "$(grep -cE "^($checks)" "$pf")" -ge "$(grep -c '^== ' "$pf")" ]]; }; then
    result PASS "$p-preflight" "every worker: $(grep -m1 '^offers:' "$pf" 2>/dev/null); $(grep -m1 -E "^(nested virt|nitro memory pool)" "$pf" 2>/dev/null | tr -s ' \t' ' ')"
  else result FAIL "$p-preflight" "$(grep -E '^(offers|not offered|nested virt|kvm|nitro)' "$pf" | head -6 | tr -s ' \t' ' ' | tr '\n' ';')"; fi
}
step_kvm_verify() { gate; verify_pool kvm firecracker kvm; }
step_nitro_verify() { gate; verify_pool nitro firecracker-nitro nitro; }
step_conf_verify() {
  gate
  verify_pool conf firecracker-nitro "nitro, confidential"
  conf_info
  f_runtimes conf firecracker-nitro false false none parked true
}

# bench_up <runtime>: the N1 bench pod (Amazon Linux 2023: bash, curl), in
# a namespace of its own, with vm-bench.sh and the admin token (a Secret).
bench_up() {
  [[ "$dry" != 1 ]] && kr -n m2e-bench get pod m2e-bench >/dev/null 2>&1 && return 0
  k create namespace m2e-bench --dry-run=client -o yaml | k apply -f - >/dev/null
  if [[ "$dry" == 1 ]]; then echo "dry-run: secret m2e-bench/bench-token from the admin token (never printed)" >&2
  else kubectl --kubeconfig "$sd/kubeconfig" -n m2e-bench create secret generic bench-token --from-file=TOKEN="$(token_file)" \
    --dry-run=client -o yaml | kubectl --kubeconfig "$sd/kubeconfig" apply -f - >/dev/null; fi
  k -n m2e-bench create configmap bench --from-file=vm-bench.sh="$HERE/vm-bench.sh" --dry-run=client -o yaml | k apply -f - >/dev/null
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: m2e-bench, namespace: m2e-bench }
spec:
  containers:
    - name: bench
      image: $DEBUG_IMAGE
      command: [sleep, infinity]
      env:
        - { name: AV_URL, value: "http://aerolvm-gateway.$ns.svc:21212" }
        - name: AV_TOKEN
          valueFrom: { secretKeyRef: { name: bench-token, key: TOKEN } }
        - { name: VM_RUNTIME, value: "$1" }
        - { name: VM_IMAGE, value: "$ALPINE" }
        - { name: VM_WARM_IMAGE, value: "$ALPINE" }
        - { name: VM_COLD_MEM, value: "768" }
        - { name: VM_WARM_MEM, value: "512" }
      volumeMounts: [{ name: bench, mountPath: /bench }]
      resources: { requests: { cpu: 500m, memory: 256Mi } }
  volumes: [{ name: bench, configMap: { name: bench } }]
YAML
  k -n m2e-bench wait --for=condition=Ready pod/m2e-bench --timeout=10m >/dev/null
}
# bench <phase> <n> <log>: one vm-bench.sh phase, at most 30 minutes.
bench() {
  if [[ "$dry" == 1 ]]; then k -n m2e-bench exec m2e-bench -- bash /bench/vm-bench.sh "$1" "$2"; return 0; fi
  bounded 1800 kubectl --kubeconfig "$sd/kubeconfig" -n m2e-bench exec m2e-bench -- bash /bench/vm-bench.sh "$1" "$2" 2>&1 | masked >> "$3" || true
}
# n1_stats <phase> <log> <need>: ../m4/n1-stats.py's table; every label must
# keep half its count.
n1_stats() {
  [[ "$dry" == 1 ]] && { echo "dry-run: python3 -I ../m4/n1-stats.py $2 --need $3" >&2; return 0; }
  if python3 -I "$K8S/m4/n1-stats.py" "$2" --need "$3" > "${2%.log}-stats.txt" 2>&1; then
    result PASS "$1-n1" "$(grep -E '^(firecracker|firecracker-nitro)-' "${2%.log}-stats.txt" | tr '\n' ';')"
  else result FAIL "$1-n1" "$(grep -E '^firecracker|VERDICT|NO DATA' "${2%.log}-stats.txt" | tr '\n' ';')"; fi
}
# worker_cpu <worker pod> <container>: the container's CPU limit and
# counters from its own cgroup (../fckind/spa.sh's spa_cpu, on EKS): "id=<12
# characters of the container's ID> max=<quota>/<period> usage_usec=N
# nr_periods=N nr_throttled=N throttled_usec=N", or "unknown". The chart
# caps the agent (sandboxd) at 500m: the warm create's svc_persist stage
# took ~10 ms at 500m, on kind and on EKS, and none at 2 CPUs (M2 (a)), so
# the agent's throttling over the bench is the first thing to rule in or
# out. fckind reads the files on the kind node; EKS has no node to read
# them on, so they are read in the container. The shell kubectl execs
# there joins the container's own group, so it reads its own cgroup
# (/proc/self), never PID 1's: a worker with Firecracker in single mode
# shares one process namespace across the pod (shareProcessNamespace), so
# its PID 1 is the pod's pause process, whose group has no limit and is
# never throttled (review of #1681). The runtime container's exec may join
# its supervisor's group, so a trailing /supervisor goes. The group is read
# only when its path ends in the container's own scope,
# cri-containerd-<its ID from kubectl>.scope: any other (a cgroup namespace
# of the container's own shows "/", the pause group, the root) gives
# unknown, never another group's numbers. The paths and the ID are
# arguments for the tests. Plain sh: the images' shell.
worker_cpu() {
  if [[ "$dry" == 1 ]]; then echo "dry-run: kubectl exec $1 -c $2 -- sh: its cgroup's cpu.max and cpu.stat" >&2; echo unknown; return 0; fi
  local id r
  id="$(kr -n "$workers" get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name==\"$2\")].containerID}" 2>/dev/null || true)"
  id="${id#*://}"
  # The script expands in the container, not here.
  # shellcheck disable=SC2016
  r="$(bounded 60 kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec "$1" -c "$2" -- sh -c '
    g=""
    while IFS= read -r l; do case "$l" in 0::*) g="${l#0::}" ;; esac; done < "$1"
    g="${g%/supervisor}"
    [ -n "$3" ] || { echo unknown; exit 0; }
    case "$g" in */cri-containerd-"$3".scope) ;; *) echo unknown; exit 0 ;; esac
    g="$2$g"
    if [ ! -f "$g/cpu.max" ] || [ ! -f "$g/cpu.stat" ]; then echo unknown; exit 0; fi
    read -r q p < "$g/cpu.max"
    printf "max=%s/%s" "$q" "$p"
    while read -r k v; do case "$k" in usage_usec|nr_periods|nr_throttled|throttled_usec) printf " %s=%s" "$k" "$v" ;; esac; done < "$g/cpu.stat"
    echo' sh /proc/self/cgroup /sys/fs/cgroup "$id" 2>/dev/null)" || r=""
  # Only the first line: one reading a line in workers_cpu.
  r="${r%%$'\n'*}"
  case "$r" in max=*) echo "id=${id:0:12} $r" ;; *) echo unknown ;; esac
}
# workers_cpu: worker_cpu of each worker's agent and runtime, a line each,
# "<pod> <container> <reading>". The VMs run in the runtime container's
# group (SB_HOST_PROCESS_CGROUP_PARENT), so its line says what they used.
workers_cpu() {
  local p c
  for p in $(worker_pods); do
    for c in agent runtime; do echo "$p $c $(worker_cpu "$p" "$c")"; done
  done
}
# cpu_delta <before> <after>: the second worker_cpu reading less the first
# (../fckind/spa.sh's spa_cpu_delta): the limit, and how much the container
# ran and was throttled in between. A new container ID between them is a
# restart, whose counters started again: no delta.
cpu_delta() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    if (a !~ /usage_usec=/ || b !~ /usage_usec=/) { print "unknown"; exit }
    n = split(a, x, " "); for (i = 1; i <= n; i++) { split(x[i], kv, "="); before[kv[1]] = kv[2] }
    n = split(b, y, " "); out = ""
    for (i = 1; i <= n; i++) {
      split(y[i], kv, "=")
      if (kv[1] == "id") {
        if (kv[2] != before["id"]) { print "unknown: a new container since the first reading (a restart)"; exit }
      } else if (kv[1] == "max") out = out " max=" kv[2]
      else out = out " " kv[1] "=" sprintf("%.0f", kv[2] - before[kv[1]])
    }
    print substr(out, 2)
  }'
}
# cpu_brief <cpu_delta words>: "throttled <n> of <m> periods (<p>%), <t> ms
# throttled, <u> ms of CPU, limit <quota>/<period>"; words that hold no
# counters as they are.
cpu_brief() {
  awk -v d="$1" 'BEGIN {
    n = split(d, x, " "); for (i = 1; i <= n; i++) { split(x[i], kv, "="); v[kv[1]] = kv[2] }
    if (!("nr_periods" in v)) { print d; exit }
    pc = 0; if (v["nr_periods"] + 0 > 0) pc = 100 * v["nr_throttled"] / v["nr_periods"]
    lim = "unknown"; if ("max" in v) lim = v["max"]
    printf "throttled %d of %d periods (%.1f%%), %.0f ms throttled, %.0f ms of CPU, limit %s\n", v["nr_throttled"], v["nr_periods"],
      pc, v["throttled_usec"] / 1000, v["usage_usec"] / 1000, lim
  }'
}
# cpu_over_bench <dir> <before> <after>: workers_cpu's readings from before
# and after the bench, and each container's use over it (cpu_delta), into
# <dir>/cpu.txt; it prints, for the result line, each worker's agent in
# short (cpu_brief). The readings are kept raw until written, so a count
# the mask would change still subtracts.
cpu_over_bench() {
  local p c r0 r1 deltas="" brief=""
  while read -r p c r1; do
    [[ -n "$p" ]] || continue
    r0="$(awk -v p="$p" -v c="$c" '$1 == p && $2 == c { sub(/^[^ ]+ [^ ]+ /, ""); print; exit }' <<<"$2")"
    deltas+="$p $c $(cpu_delta "${r0:-unknown}" "$r1")"$'\n'
  done <<<"$3"
  printf '== before the bench\n%s\n== after the bench\n%s\n== over the bench\n%s' "$2" "$3" "$deltas" | ev "$1/cpu.txt"
  while read -r p c r1; do
    if [[ "$c" == agent ]]; then brief+="; $p $(cpu_brief "$r1")"; fi
  done <<<"$deltas"
  echo "agent cpu over the bench: ${brief#; }"
}
# worker_cgroup <worker pod>: what a warm claim's move of its VM between
# cgroups costs depends on (../fckind/spa.sh's spa_cgroup, on EKS): the
# cgroup2 mount as the agent sees it (a cgroup2 mount's options are the
# hierarchy's, so its favordynmods is the node's; without it, each write to
# cgroup.procs waits out an RCU grace period), and the VMs' cgroup: its
# groups, the VM processes in them, and its live and dying groups
# (cgroup.stat).
worker_cgroup() {
  if [[ "$dry" == 1 ]]; then echo "dry-run: kubectl exec $1 -c agent -- its cgroup2 mount and the VMs' cgroup" >&2; return 0; fi
  local line fdm=unknown
  line="$(bounded 60 kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec "$1" -c agent -- cat /proc/self/mountinfo 2>/dev/null |
    awk '$5 == "/sys/fs/cgroup" { print; exit }')" || true
  if [[ -n "$line" ]]; then fdm=off; [[ "$line" == *favordynmods* ]] && fdm=on; fi
  echo "$1: cgroup2 in the agent container: ${line:-not found}; favordynmods: $fdm"
  # The script expands in the container, not here.
  # shellcheck disable=SC2016
  { bounded 60 kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec "$1" -c agent -- sh -c '
      for d in $(find /sys/fs/cgroup -maxdepth 8 -type d -name aerolvm-vmm 2>/dev/null); do
        n=0; p=0
        for c in "$d"/*/; do [ -f "${c}cgroup.procs" ] || continue; n=$((n+1)); p=$((p+$(wc -l <"${c}cgroup.procs"))); done
        echo "$d: $n groups, $p VM processes, $(grep -E "^nr_(dying_)?descendants" "$d/cgroup.stat" | tr "\n" " ")"
      done' 2>&1 || true; } | head -n 4 | sed "s|^|$1: VMs' cgroup after the bench: |" || true
}
# IO_SAMPLER: what io_sampler_start runs in each worker's runtime container
# (M2E_SPA_DIAG): one line at once, then one a second until $1 seconds have
# passed, of
#   - the node's Dirty and Writeback (/proc/meminfo; node-wide: the
#     Firecracker snapshots' writes are most of it, sandboxd's own dirty
#     pages are agent_file_dirty below) and its io pressure
#     (/proc/pressure/io, avg10);
#   - the state volume's disk (/proc/diskstats: the device of
#     /var/lib/sandboxd from mountinfo; reads, ms reading, writes, ms
#     writing, in flight);
#   - the agent container's cgroup (sandboxd's; its ID is $2):
#     memory.current and memory.max; memory.stat's anon (sandboxd's own
#     memory), file (page cache charged to it: in m2e-1210a up to 992 of
#     its 1024 MiB, which an earlier report read as sandboxd's memory),
#     active_file, inactive_file, file_dirty, file_writeback and
#     workingset_refault_file (pages read back after reclaim, a counter);
#     io.stat's reads over all its devices (rios, and rbytes as agent_rkb
#     in KiB: a byte count can reach 12 digits, which the kit's mask
#     hides; no line yet is 0, no io.stat is none);
#     cpu.stat's nr_throttled and throttled_usec (counters); and
#     memory.pressure avg10;
#   - the store's WAL: its size, and how much of it is in the page cache by
#     walcore ($4: its path; walcore/main.go, which walcore_ship copies in:
#     neither image has fincore).
# A warm KVM create's row insert took 7.1 ms against 0.4 ms cold in
# m2e-1209b, and the graded warm p50 was 103.8 ms in m2e-1210a: during
# pause/resume the agent's cgroup filled with snapshot pages (992 of its
# 1024 MiB was page cache at the peak) and its WAL was pushed out of
# memory; in the graded phase the WAL's writes read pages back from disk
# (about 47 disk reads a warm create).
# These say, phase by phase (io_phase_table), whether that happened again.
# The runtime container, not the agent: the agent's 500m limit is part of
# what is measured, and the sampler's few processes a second would take
# from it. walcore maps the WAL and reads no page of it, so the count
# moves nothing into memory. Plain sh and awk (Debian's, both images), and
# stat GNU first (BSD's for the kit's tests on a Mac); $3, empty in a run,
# roots every path it reads (the kit's tests and preflight). The loop ends
# by itself; a closed stream ends it at its next line.
IO_SAMPLER='secs=$1 id=$2 r=${3:-} wc=${4:-} wal=${3:-}/var/lib/sandboxd/state.db-wal
end=$(( $(date +%s) + secs ))
mi=$(awk '"'"'$5 == "/var/lib/sandboxd" { print $3; exit }'"'"' "$r/proc/self/mountinfo")
maj=${mi%%:*} min=${mi#*:}
cg=""
[ -n "$id" ] && cg=$(find "$r/sys/fs/cgroup" -maxdepth 8 -type d -name "cri-containerd-$id.scope" 2>/dev/null | head -n 1)
[ -n "$wc" ] && [ -x "$wc" ] || wc=""
echo "# each second: time, node dirty/writeback kB, node io pressure, state volume disk ($mi), agent cgroup memory.stat, io.stat reads and cpu.stat throttling, WAL size and bytes cached (walcore${wc:+ $wc})"
while :; do
  m=$(awk '"'"'/^Dirty:/ { d = $2 } /^Writeback:/ { w = $2 } END { printf "dirty_kb=%s writeback_kb=%s", d, w }'"'"' "$r/proc/meminfo")
  p=$(awk '"'"'{ for (i = 2; i <= NF; i++) if ($i ~ /^avg10=/) { sub(/avg10=/, "", $i); printf "io_%s_avg10=%s ", $1, $i } }'"'"' "$r/proc/pressure/io" 2>/dev/null)
  d=$(awk -v a="$maj" -v b="$min" '"'"'$1 == a && $2 == b { printf "disk=%s reads=%s read_ms=%s writes=%s write_ms=%s inflight=%s", $3, $4, $7, $8, $11, $12 }'"'"' "$r/proc/diskstats")
  g=""
  if [ -n "$cg" ]; then
    g=$(awk '"'"'$1 ~ /^(anon|file|active_file|inactive_file|file_dirty|file_writeback|workingset_refault_file)$/ { printf "agent_%s=%s ", $1, $2 }'"'"' "$cg/memory.stat")
    io="agent_rios=none"
    [ ! -f "$cg/io.stat" ] || io=$(awk '"'"'{ for (i = 2; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "rbytes") b += kv[2]; else if (kv[1] == "rios") o += kv[2] } }
      END { printf "agent_rios=%.0f agent_rkb=%.0f", o, b / 1024 }'"'"' "$cg/io.stat")
    t=$(awk '"'"'$1 == "nr_throttled" || $1 == "throttled_usec" { printf "agent_%s=%s ", $1, $2 }'"'"' "$cg/cpu.stat" 2>/dev/null)
    g="agent_mem=$(cat "$cg/memory.current") agent_max=$(cat "$cg/memory.max") ${g}$io ${t}agent_mem_some_avg10=$(awk '"'"'$1 == "some" { sub(/avg10=/, "", $2); print $2 }'"'"' "$cg/memory.pressure" 2>/dev/null)"
  fi
  if [ -f "$wal" ]; then
    f="wal_size=$(stat -c %s "$wal" 2>/dev/null || stat -f %z "$wal" 2>/dev/null)"
    x=no-walcore
    [ -z "$wc" ] || x=$("$wc" "$wal" 2>/dev/null | awk '"'"'{ for (i = 2; i <= NF; i++) if ($i ~ /^res=/) { sub(/^res=/, "", $i); print $i } }'"'"')
    f="$f wal_res=${x:-unknown}"
  else f="wal_size=0 wal_res=0"; fi
  echo "$(date +%s) $m ${p:-io_psi=none} ${d:-disk=unknown} ${g:-agent_cgroup=unknown} $f" || exit 0
  [ "$(date +%s)" -lt "$end" ] || break
  sleep 1
done'
# WALCORE_POD: where walcore_ship puts walcore in each worker's runtime
# container (its own root file system, writable in single mode; gone with
# the container). walcore counts by mincore(2), and since Linux 5.0
# mincore tells a file's real pages only to a caller that owns the file,
# has CAP_FOWNER, or may write to it; to any other caller it says every
# page is cached. The runtime container is privileged (root, with
# CAP_FOWNER), so its counts are real. Where they would not be, walcore
# prints res=unknown and says why, never a false 100%.
WALCORE_POD=/tmp/aerolvm-walcore
# walcore_ship <pod>...: the walcore the local preflight built
# ($sd/walcore: linux/amd64, static) into each pod's runtime container, on
# kubectl exec's stdin (about 1.5 MB a pod, nothing through a node), then
# run there once on the store's WAL, so a copy that cannot run is seen
# here. It prints a line a pod for the evidence. Best effort: without it
# the samplers and WAL_LOOK say no-walcore, and the step goes on.
walcore_ship() {
  local p out
  for p in "$@"; do
    if [[ "$dry" == 1 ]]; then echo "dry-run: kubectl exec -i $p -c runtime -- sh: $sd/walcore to $WALCORE_POD, then run once on the store's WAL" >&2; continue; fi
    if [[ ! -x "$sd/walcore" ]]; then echo "$p: no $sd/walcore (the local preflight builds it): WAL residency not counted"; continue; fi
    # The script expands in the container, not here.
    # shellcheck disable=SC2016
    out="$(bounded 120 kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec -i "$p" -c runtime -- sh -c \
      'cat > "$1.part" && chmod 0755 "$1.part" && mv -f "$1.part" "$1" && "$1" /var/lib/sandboxd/state.db-wal' sh "$WALCORE_POD" \
      < "$sd/walcore" 2>&1 | tail -n 3 | tr '\n' ' ')" || true
    echo "$p: walcore to $WALCORE_POD: ${out:-no answer}"
  done
}
# io_sampler_start <secs>: IO_SAMPLER in each worker's runtime container,
# in the background, its lines to $sd/io-<pod>.raw (io_sampler_stop moves
# them, masked, into the evidence), with walcore at WALCORE_POD.
# kubectl itself is the background job, so stopping it is a kill of the
# kit's own child; the loop's own end bounds it if the kit is gone.
io_samplers=()
io_sampler_start() {
  local p id
  for p in $(worker_pods); do
    if [[ "$dry" == 1 ]]; then
      echo "dry-run: kubectl exec $p -c runtime -- sh: IO_SAMPLER for up to $1 s (dirty/writeback, io pressure, the state volume's disk, the agent cgroup's memory, io reads and throttling, the WAL's size and cached bytes by walcore) -> evidence/kvm-n1/io-$p.txt" >&2
      continue
    fi
    id="$(kr -n "$workers" get pod "$p" -o jsonpath='{.status.containerStatuses[?(@.name=="agent")].containerID}' 2>/dev/null || true)"
    id="${id#*://}"
    [[ "$id" =~ ^[0-9a-f]{12,64}$ ]] || id=""
    kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" exec "$p" -c runtime -- sh -c "$IO_SAMPLER" sh "$1" "$id" "" "$WALCORE_POD" > "$sd/io-$p.raw" 2>&1 &
    io_samplers+=("$!:$p")
  done
}
# io_sampler_stop <dir>: stops each sampler (the kit's own kubectl PIDs)
# and writes its lines, masked, to <dir>/io-<pod>.txt.
io_sampler_stop() {
  local e pid p
  for e in "${io_samplers[@]}"; do
    pid="${e%%:*}" p="${e#*:}"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    ev "$1/io-$p.txt" < "$sd/io-$p.raw"
    rm -f "$sd/io-$p.raw"
  done
  io_samplers=()
}
# io_phase_table <spa.txt> <dir>: each worker's per-second samples
# (<dir>/io-<pod>.txt) cut into the bench's phases by spa-bench.py's MARK
# lines in <spa.txt>: early (the counted warm creates before pause/resume,
# "SPA EARLY MARK warm-creates"), cycles (pause/resume, "SPA MARK
# cycles"), graded (the graded warm creates, "SPA MARK warm-creates") and
# after (the counted warm creates of the phase after the graded one, "SPA
# WALWARM MARK warm-creates"). A warm phase is its counted creates only:
# its settle, where WALWARM's read of the WAL falls, is not in it. With no
# MARK line (a bench from before them, or one that stopped first), one
# phase, whole, of every sample. One line a worker and phase:
#   <pod> <phase> samples= creates= dirty_kb= agent_dirty_kb= io_psi=
#   anon_mib= file_mib= max_mib= rios= rkb= disk_reads= disk_read_ms=
#   refaults= throttled= throttled_ms= wal_first= wal_last= wal_size=
# with "?" for what the samples do not have. Most-of values (the node's
# Dirty, io pressure, the agent's dirty pages, anon and file) are over the
# samples from the second the phase's start falls in to the one its end
# falls in. Counters (the agent's disk reads, all reads of the state
# volume's disk and their time from /proc/diskstats, refaults, throttling)
# are the change from the last sample before the second its start falls
# in (a sample in that second can come after the mark) to the first sample
# in or after the second its end falls in, rounded up: with a sample a
# second, up to two seconds more on each side. With no sample before the
# start, or none at or after the end (the sampler started late or stopped
# early), a counter is "?": never a count of part of the phase. A phase
# with no end mark (the bench stopped in it) runs to the last sample. The
# WAL's share in the page cache is at the phase's first and last sample.
io_phase_table() {
  local f p spa="$1"
  [[ -f "$spa" ]] || spa=/dev/null
  for f in "$2"/io-*.txt; do
    [[ -f "$f" ]] || continue
    p="${f##*/io-}"
    awk -v pod="${p%.txt}" '
      FILENAME == ARGV[1] {
        if ($1 != "SPA") next
        tag = ""; i = 2
        if ($2 != "MARK") { tag = $2; i = 3 }
        if ($i != "MARK") next
        name = $(i + 1); edge = $(i + 2); at = $(i + 3) + 0
        ph = ""
        if (name == "warm-creates") ph = (tag == "" ? "graded" : tag == "EARLY" ? "early" : tag == "WALWARM" ? "after" : "")
        else if (name == "cycles" && tag == "") ph = "cycles"
        if (ph == "") next
        if (edge == "start") { if (!(ph in S)) order[++np] = ph; S[ph] = int(at) }
        if (edge == "end") { E[ph] = int(at) + (at > int(at)); for (j = i + 4; j <= NF; j++) if ($j ~ /^n=[0-9]+$/) N[ph] = substr($j, 3) }
        next }
      /^[0-9]+ / { ns++; T[ns] = $1 + 0
        for (j = 2; j <= NF; j++) { k = index($j, "="); if (k) V[ns, substr($j, 1, k - 1)] = substr($j, k + 1) } }
      function num(i, k) { return ((i, k) in V) && V[i, k] ~ /^[0-9]+(\.[0-9]+)?$/ }
      function most(lo, hi, k,   i, m, any) { for (i = lo; i <= hi; i++) if (num(i, k) && (!any || V[i, k] + 0 > m)) { m = V[i, k] + 0; any = 1 } return any ? m : "?" }
      function delta(a, b, k) { return (a && b && num(a, k) && num(b, k)) ? V[b, k] - V[a, k] : "?" }
      function scaled(v, d, fmt) { return v == "?" ? "?" : sprintf(fmt, v / d) }
      function pct(i) { return (i && num(i, "wal_res") && num(i, "wal_size") && V[i, "wal_size"] > 0) ? sprintf("%.0f%%", 100 * V[i, "wal_res"] / V[i, "wal_size"]) : "?" }
      function row(ph, lo, hi, b, f, n,   mx) {
        mx = hi && num(hi, "agent_max") ? sprintf("%.0f", V[hi, "agent_max"] / 1048576) : (hi && V[hi, "agent_max"] == "max" ? "none" : "?")
        printf "%s %s samples=%d creates=%s dirty_kb=%s agent_dirty_kb=%s io_psi=%s anon_mib=%s file_mib=%s max_mib=%s", pod, ph,
          (lo && hi >= lo ? hi - lo + 1 : 0), n, most(lo, hi, "dirty_kb"), scaled(most(lo, hi, "agent_file_dirty"), 1024, "%.0f"),
          scaled(most(lo, hi, "io_some_avg10"), 1, "%.2f"), scaled(most(lo, hi, "agent_anon"), 1048576, "%.0f"),
          scaled(most(lo, hi, "agent_file"), 1048576, "%.0f"), mx
        printf " rios=%s rkb=%s disk_reads=%s disk_read_ms=%s refaults=%s throttled=%s throttled_ms=%s wal_first=%s wal_last=%s wal_size=%s\n",
          delta(b, f, "agent_rios"), delta(b, f, "agent_rkb"), delta(b, f, "reads"), delta(b, f, "read_ms"), delta(b, f, "agent_workingset_refault_file"),
          delta(b, f, "agent_nr_throttled"), scaled(delta(b, f, "agent_throttled_usec"), 1000, "%.0f"),
          pct(lo), pct(hi), (hi && num(hi, "wal_size") ? V[hi, "wal_size"] : "?") }
      END {
        if (!np) { row("whole", (ns ? 1 : 0), ns, (ns ? 1 : 0), ns, "?"); exit }
        for (q = 1; q <= np; q++) {
          ph = order[q]; s = S[ph]; e = (ph in E) ? E[ph] : (ns ? T[ns] : s)
          lo = hi = b = f = 0
          for (i = 1; i <= ns; i++) {
            if (T[i] < s) b = i
            if (T[i] >= s && T[i] <= e) { if (!lo) lo = i; hi = i }
            if (T[i] >= e && !f) f = i
          }
          row(ph, lo, hi, b, f, (ph in N) ? N[ph] : "?")
        } }' "$spa" "$f"
  done
}
# phase_labels: each phase's name in a report line, for awk -v.
phase_labels() {
  echo 'early=before pause/resume (ungraded);cycles=pause/resume cycles;graded=graded, after pause/resume;after=after the graded phase (ungraded);whole=the whole bench (no phase marks)'
}
# io_brief <dir> <spa.txt>: kvm-n1-diag-io, each worker's samples in short,
# phase by phase (io_phase_table): how many, the node's Dirty memory at
# most and how much of it was sandboxd's own (its cgroup's dirty file
# pages), the node's io pressure at most, and sandboxd's cgroup: its own
# memory (anon) and the page cache charged to it (file) at most, against
# its limit (memory.max). Not the cgroup's whole use: that sits at the
# limit when the page cache fills it, as it did during m2e-1210a's
# pause/resume (992 of the 1024 MiB was file pages).
io_brief() {
  io_phase_table "$2" "$1" | awk -v labels="$(phase_labels)" '
    BEGIN { n = split(labels, l, ";"); for (i = 1; i <= n; i++) { k = index(l[i], "="); L[substr(l[i], 1, k - 1)] = substr(l[i], k + 1) } }
    { for (i = 3; i <= NF; i++) { k = index($i, "="); v[substr($i, 1, k - 1)] = substr($i, k + 1) }
      one = sprintf("%s: %s samples, node Dirty up to %s kB (sandboxd%ss %s kB), io some avg10 up to %s; sandboxd anon up to %s MiB, page cache up to %s MiB, limit %s",
        L[$2], v["samples"], v["dirty_kb"], "\047", v["agent_dirty_kb"], v["io_psi"], v["anon_mib"], v["file_mib"], v["max_mib"] (v["max_mib"] ~ /^[0-9]+$/ ? " MiB" : ""))
      if ($1 != pod) { printf "%s%s: %s", (pod == "" ? "" : " | "), $1, one; pod = $1 } else printf "; %s", one }
    END { if (pod == "") printf "no samples"; printf "\n" }'
}
# io_phase_brief <dir> <spa.txt> <phase>: kvm-n1-diag-<phase>, the phase
# across the workers (io_phase_table): the disk reads charged to
# sandboxd's cgroup (io.stat), and per warm create for a warm phase; all
# reads of the state volume's disk, by any reader, and the time they took
# (/proc/diskstats); the file pages sandboxd read back after reclaim
# (workingset_refault_file); how long it was throttled; and how much of
# each worker's WAL was in the page cache at the phase's first and last
# sample. Each worker's own number follows the sum. A worker with no
# number ("?") makes the sum "at least" the others' and drops the per
# create figure; with no worker's, "unknown". Nothing when no worker has
# the phase.
io_phase_brief() {
  io_phase_table "$2" "$1" | awk -v want="$3" -v labels="$(phase_labels)" '
    BEGIN { n = split(labels, l, ";"); for (i = 1; i <= n; i++) { k = index(l[i], "="); L[substr(l[i], 1, k - 1)] = substr(l[i], k + 1) } }
    $2 != want { next }
    { for (i = 3; i <= NF; i++) { k = index($i, "="); v[substr($i, 1, k - 1)] = substr($i, k + 1) }
      w++; creates = v["creates"]; sep = (w > 1 ? ", " : "")
      add("r", v["rios"]); add("d", v["disk_reads"]); add("m", v["disk_read_ms"]); add("f", v["refaults"]); add("t", v["throttled_ms"])
      each["r"] = each["r"] sep $1 " " v["rios"]
      each["d"] = each["d"] sep $1 " " v["disk_reads"] " in " v["disk_read_ms"] " ms"
      each["f"] = each["f"] sep $1 " " v["refaults"]
      each["t"] = each["t"] sep $1 " " v["throttled_ms"]
      wal = wal sprintf("%s%s %s -> %s of %s bytes", sep, $1, v["wal_first"], v["wal_last"], v["wal_size"]) }
    function add(k, n) { if (n ~ /^-?[0-9]+$/) { sum[k] += n; known[k] = 1 } else part[k] = 1 }
    function total(k) { return !(k in known) ? "unknown" : (k in part) ? "at least " sum[k] : sum[k] }
    END {
      if (!w) exit
      per = ""
      if ((want != "cycles") && ("r" in known) && !("r" in part) && creates ~ /^[1-9][0-9]*$/) per = sprintf(", %.1f per warm create of %d", sum["r"] / creates, creates)
      printf "%s: disk reads charged to sandboxd %s%s (%s); state volume disk reads by all readers (diskstats) %s, %s ms in all (%s); file pages read back after reclaim %s (%s); throttled %s ms (%s); WAL in the page cache, first -> last sample: %s\n",
        L[want], total("r"), per, each["r"], total("d"), total("m"), each["d"], total("f"), each["f"], total("t"), each["t"], wal }'
}
# WAL_LOOK: what warm-wal.sh runs in each worker's runtime container at a
# warm phase's first hit: how much of the store's WAL is in the page cache,
# by walcore ($1: its path, WALCORE_POD; walcore_ship put it there).
# Neither image has fincore. walcore reads no page, so a look changes
# nothing. $2, empty in a run, roots the WAL's path (the kit's tests and
# preflight).
WAL_LOOK='f=${2:-}/var/lib/sandboxd/state.db-wal
[ -f "$f" ] || { echo "no WAL"; exit 0; }
[ -x "$1" ] || { echo "no walcore at $1"; exit 0; }
"$1" "$f" | awk '"'"'{ for (i = 2; i <= NF; i++) { k = index($i, "="); if (k) v[substr($i, 1, k - 1)] = substr($i, k + 1) } printf "%s of %s bytes cached\n", v["res"], v["size"] }'"'"'
exit 0'
# WAL_READ: what warm-wal.sh runs in each worker's agent container for
# WALWARM only (the ungraded phase spa-pod.sh --walwarm-phase adds after
# the graded one): the whole WAL read, so its pages are cached and charged
# to sandboxd's own cgroup.
WAL_READ='cat /var/lib/sandboxd/state.db-wal > /dev/null'
# warm_wal_script <file> <pod>...: writes the script spa-pod.sh
# --before-warm runs at each warm phase's first hit, with its tag (with
# M2E_SPA_DIAG or M2E_SPA_WAL_WARM): WAL_LOOK in each pod's runtime
# container; for WALWARM a look, WAL_READ in the agent container, and a
# look again. The graded phase (MAIN) is only looked at. All pods at once.
# The script runs here, beside the bench (it does not hold the bench up),
# and WALWARM's read must end inside that phase's 30 s settle: so bounded
# (the kit's own, copied in) kills each call at its time, a look at 8 s
# and the read at 10 s, 26 s at most for a worker.
warm_wal_script() {
  local f="$1" p
  shift
  {
    echo '#!/usr/bin/env bash'
    echo '# m2-eks.sh kvm-n1: the store WAL in the page cache before a warm phase ($1: its tag).'
    echo 'tag="${1:-MAIN}"'
    declare -f bounded
    printf 's=%q\nrd=%q\n' "$WAL_LOOK" "$WAL_READ"
    printf 'k() { local t="$1"; shift; bounded "$t" kubectl --kubeconfig %q -n %q "$@"; }\n' "$sd/kubeconfig" "$workers"
    printf 'look() { local o; o="$(k 8 exec "$1" -c runtime -- sh -c "$s" sh %q 2>&1 | tail -n 1)"; echo "${o:-no answer in 8 s}"; }\n' "$WALCORE_POD"
    echo 'one() {'
    echo '  if [[ "$tag" != WALWARM ]]; then echo "$1: $(look "$1")"; return; fi'
    echo '  local b r=""'
    echo '  b=$(look "$1")'
    echo '  k 10 exec "$1" -c agent -- sh -c "$rd" > /dev/null 2>&1 || r="the read failed or took over 10 s; "'
    echo '  echo "$1: ${r}before the read: $b; after: $(look "$1")"'
    echo '}'
    for p in "$@"; do printf 'one %q &\n' "$p"; done
    echo 'wait'
  } > "$f"
}
# phase_order_brief <spa.txt>: the comparison warm phases in one line, each
# that ran: before pause/resume ("SPA EARLY warm ..."), the graded one
# after it, and the one after the graded one ("SPA WALWARM warm ...", its
# WAL read into memory in its settle: kvm-n1-diag-after says whether
# anything was still read from disk by then), each with its client p50,
# its row insert p50 (svc_persist_insert) and the insert's parts
# (store_insert_wait, _exec, _commit; #1716), "?" for a stage the bench did
# not print.
phase_order_brief() {
  awk '
    function p50(line) { if (match(line, /p50=[0-9.]+/)) return substr(line, RSTART + 4, RLENGTH - 4); return "?" }
    { tag = ""; rest = $0
      if (rest ~ /^SPA EARLY warm /) { tag = "e"; sub(/^SPA EARLY warm /, "", rest) }
      else if (rest ~ /^SPA WALWARM warm /) { tag = "w"; sub(/^SPA WALWARM warm /, "", rest) }
      else if (rest ~ /^SPA warm /) { tag = "l"; sub(/^SPA warm /, "", rest) }
      if (tag == "") next
      seen[tag] = 1
      if (rest ~ /^client round trip p50=/) v[tag, "client"] = p50(rest)
      split(rest, w, " ")
      if (w[1] == "stage" && (w[2] == "svc_persist_insert" || w[2] ~ /^store_insert_(wait|exec|commit)$/)) v[tag, w[2]] = p50(rest) }
    function g(t, k) { return ((t, k) in v) ? v[t, k] : "?" }
    function one(t, label) {
      return sprintf("%s: client p50 %s ms, insert p50 %s ms (wait %s, exec %s, commit %s)", label, g(t, "client"),
        g(t, "svc_persist_insert"), g(t, "store_insert_wait"), g(t, "store_insert_exec"), g(t, "store_insert_commit")) }
    END {
      out = ""
      if ("e" in seen) out = out "; " one("e", "before pause/resume (ungraded)")
      if ("l" in seen) out = out "; " one("l", "graded, after pause/resume")
      if ("w" in seen) out = out "; " one("w", "after the graded phase (ungraded)")
      if (out == "") print "no warm phase lines"; else print "warm phase " substr(out, 3) }' "$1"
}
step_kvm_n1() {
  gate
  local out="$sd/evidence/kvm-n1" rc=0 ncyc="${M2E_SPA_CYCLES:-40}" nidle="${M2E_SPA_IDLE:-20}" cpu0 cpu p split
  [[ "$scope" == must ]] && { ncyc=20; nidle=10; }
  mkdir -p "$out"
  # SP-A's bench from a Job in the cluster (../m2/spa-pod.sh): cold, a
  # template, creates from it, the warm VM pool, pause and resume (busy and
  # idle). Its two verdicts: warm create p50 under 100 ms, every cycle
  # intact. The bar stays end to end; the bench's INFO line, relayed as
  # kvm-n1-spa-split, says how much of the warm p50 was the worker's and
  # how much the cluster's. Around it, each worker's CPU counters
  # (workers_cpu: the agent's throttling goes on the kvm-n1-spa line) and,
  # after it, its cgroup setup (worker_cgroup), as evidence.
  #
  # Opt-in diagnostics for the warm insert wait, INFO only. Neither touches
  # the graded phases: each adds a tagged warm phase of its own, which no
  # grader counts. M2E_SPA_DIAG=1: a warm phase right after the template
  # creates, before pause/resume (spa-pod.sh --phase-control 1, "SPA
  # EARLY"), and each worker's disk, page cache, memory, disk reads and CPU
  # throttling sampled every second over the bench (io_sampler_start,
  # evidence/kvm-n1/io-<pod>.txt), cut into the bench's phases by its MARK
  # lines: kvm-n1-diag-io gives each worker's in short, and
  # kvm-n1-diag-<phase> (early, cycles, graded, after) each phase's disk
  # reads charged to sandboxd, all reads of the state volume's disk,
  # refaults, throttling and WAL in the page cache. M2E_SPA_WAL_WARM=1: one
  # more warm phase after the graded one (--walwarm-phase 1, "SPA
  # WALWARM"), with each worker's WAL read into the page cache in its 30 s
  # settle. With either, walcore goes into each
  # worker (walcore_ship, evidence/kvm-n1/walcore.txt), and warm-wal.sh
  # (WAL_LOOK) says how much of the WAL is cached at each warm phase's
  # first hit; for the graded phase it only looks. Each extra warm phase
  # adds about a minute to the step's 30-minute budget.
  local diag="${M2E_SPA_DIAG:-0}" walwarm="${M2E_SPA_WAL_WARM:-0}" extra=() line
  [[ "$diag" == 1 ]] && extra+=(--phase-control 1)
  [[ "$walwarm" == 1 ]] && extra+=(--walwarm-phase 1)
  if [[ "$diag" == 1 || "$walwarm" == 1 ]]; then
    # shellcheck disable=SC2046 # one word a pod
    warm_wal_script "$sd/warm-wal.sh" $(worker_pods)
    extra+=(--before-warm "$sd/warm-wal.sh")
    # shellcheck disable=SC2046 # one word a pod
    walcore_ship $(worker_pods) | ev "$out/walcore.txt"
  fi
  if [[ "$dry" == 1 ]]; then
    workers_cpu >/dev/null
    if [[ "$diag" == 1 ]]; then io_sampler_start 5700; fi
    x env "KUBECTL=kubectl --kubeconfig $sd/kubeconfig" bash "$K8S/m2/spa-pod.sh" --api "http://aerolvm-gateway.$ns:21212" \
      --token "$ns/$cname-admin/token" --samples 20 --cycles "$ncyc" --idle-cycles "$nidle" --depth 4 --leg eks-kvm --timeout-min 90 \
      ${extra[@]+"${extra[@]}"}
    workers_cpu >/dev/null
    for p in $(worker_pods); do worker_cgroup "$p"; done
  else
    cpu0="$(workers_cpu)"
    # The bench's own deadline is 90 minutes; the samplers stop by
    # themselves 5 minutes after it.
    if [[ "$diag" == 1 ]]; then io_sampler_start 5700; fi
    KUBECTL="kubectl --kubeconfig $sd/kubeconfig" bounded 6000 bash "$K8S/m2/spa-pod.sh" --api "http://aerolvm-gateway.$ns:21212" \
      --token "$ns/$cname-admin/token" --samples 20 --cycles "$ncyc" --idle-cycles "$nidle" --depth 4 --leg eks-kvm --timeout-min 90 \
      ${extra[@]+"${extra[@]}"} 2>&1 | masked > "$out/spa.txt" || rc=$?
    if [[ "$diag" == 1 ]]; then io_sampler_stop "$out"; fi
    cpu="$(cpu_over_bench "$out" "$cpu0" "$(workers_cpu)")"
    for p in $(worker_pods); do worker_cgroup "$p"; done | ev "$out/cgroup.txt"
    if [[ "$rc" == 0 ]]; then result PASS kvm-n1-spa "$(grep -E '^SPA VERDICT ' "$out/spa.txt" | tr '\n' ';')$cpu"
    else result FAIL kvm-n1-spa "spa-pod.sh exited $rc: $(grep -E '^SPA VERDICT|FAIL' "$out/spa.txt" | grep -v -E '^SPA (EARLY|WALWARM) ' | head -4 | tr '\n' ';')$cpu"; fi
    split="$(awk '/^SPA INFO / { sub(/^SPA INFO /, ""); print; exit }' "$out/spa.txt")"
    result INFO kvm-n1-spa-split "${split:-the bench printed no INFO line}"
    if [[ "$diag" == 1 || "$walwarm" == 1 ]]; then
      result INFO kvm-n1-diag-order "$(phase_order_brief "$out/spa.txt")"
      result INFO kvm-n1-diag-wal "$(grep '^SPA-POD before-warm' "$out/spa.txt" | tr '\n' ';' || true)"
    fi
    if [[ "$diag" == 1 ]]; then
      result INFO kvm-n1-diag-io "$(io_brief "$out" "$out/spa.txt")"
      # One line a phase the bench marked (none for one it did not). These
      # are INFO: a brief that fails gives no line, and the step's graded
      # checks below still run.
      line="$(io_phase_brief "$out" "$out/spa.txt" early)" || line=""; [[ -z "$line" ]] || result INFO kvm-n1-diag-early "$line"
      line="$(io_phase_brief "$out" "$out/spa.txt" cycles)" || line=""; [[ -z "$line" ]] || result INFO kvm-n1-diag-cycles "$line"
      line="$(io_phase_brief "$out" "$out/spa.txt" graded)" || line=""; [[ -z "$line" ]] || result INFO kvm-n1-diag-graded "$line"
      line="$(io_phase_brief "$out" "$out/spa.txt" after)" || line=""; [[ -z "$line" ]] || result INFO kvm-n1-diag-after "$line"
      line="$(io_phase_brief "$out" "$out/spa.txt" whole)" || line=""; [[ -z "$line" ]] || result INFO kvm-n1-diag-whole "$line"
    fi
  fi
  bench_up firecracker
  : > "$out/bench.log"
  bench cold "${M2E_N1_COLD:-20}" "$out/bench.log"
  bench burst "${M2E_N1_BURST:-10}" "$out/bench.log"
  bench exec "${M2E_N1_EXEC:-20}" "$out/bench.log"
  n1_stats kvm "$out/bench.log" "firecracker-cold=${M2E_N1_COLD:-20},firecracker-burst=${M2E_N1_BURST:-10},firecracker-exec=${M2E_N1_EXEC:-20}"
}
# nitro_cold_bar <stats file>: SP-B's go bar, a cold create under 2 s, here
# end to end through the cluster's API, and no cold create failed (the p50
# is of the creates that worked, and n1-stats' --need passes with half of
# them). ../m4/n1-stats.py writes "firecracker-nitro-cold: n=20 failed=0
# p50=1240 p90=1277 p99=1305": p50=, not "p50 " (run m2e-1207b read none
# and failed a p50 of 1240 ms). A field it cannot read fails the bar.
nitro_cold_bar() {
  local line n="" failed="" p50="" re
  line="$(grep -m1 '^firecracker-nitro-cold:' "$1" 2>/dev/null || true)"
  re=' n=([0-9]+)'; [[ "$line" =~ $re ]] && n="${BASH_REMATCH[1]}"
  re=' failed=([0-9]+)'; [[ "$line" =~ $re ]] && failed="${BASH_REMATCH[1]}"
  re=' p50=([0-9]+)'; [[ "$line" =~ $re ]] && p50="${BASH_REMATCH[1]}"
  if [[ -n "$p50" && "$failed" == 0 && "$p50" -lt 2000 ]]; then
    result PASS nitro-n1-cold-bar "cold create p50 $p50 ms, failed=0 of ${n:-unknown} (SP-B's bar: under 2000 ms, none failed)"
  else result FAIL nitro-n1-cold-bar "cold create p50 ${p50:-unknown} ms, failed=${failed:-unknown} of ${n:-unknown} (SP-B's bar: under 2000 ms, none failed)"; fi
}
# nitro_parked_bar <bench dir> <warm creates> [<from> <to>]: the parked
# pool answers the
# bench's warm creates (vm-bench.sh warm: the pool's image and shape, one
# create every 5 s or so after a 20 s refill; a hit says fc_parked in its
# Server-Timing). The pool holds 2 VMs (values-nitro.yaml) and refills one
# after each claim, so a refill has two gaps, 10 s or more, before the pool
# runs dry; SP-B booted a parked VM in about 0.7 s. So every warm create
# should hit. The bar allows as many misses as the pool holds (a refill
# held off, a boot that fails once): at least <warm creates> - 2 hits, and
# none is a FAIL. The detail gives the hit and miss p50s apart (n1-stats'
# firecracker-nitro-warm and -warm-miss lines), and, for the hits, the p50
# of the claim (fc_parked) and of the claim-time egress install
# (fc_egress, #1668), from the N1T lines; each hit's stages go to
# evidence/nitro-n1/parked-stages.txt. <from> and <to> are the warm
# phase (utc_at), for parked_pool_evidence.
nitro_parked_bar() {
  local dir="$1" n="$2" from="${3:-}" to="${4:-}" hits need hp50 mp50 claim egress
  hits="$(grep -cE '^N1 firecracker-nitro-warm [0-9]+: [0-9]+ ms$' "$dir/bench.log" 2>/dev/null || true)"
  need=$(( n > 2 ? n - 2 : 1 ))
  hp50="$(sed -nE 's/^firecracker-nitro-warm: .* p50=([0-9.]+).*/\1/p' "$dir/bench-stats.txt" 2>/dev/null | head -n 1)"
  mp50="$(sed -nE 's/^firecracker-nitro-warm-miss: .* p50=([0-9.]+).*/\1/p' "$dir/bench-stats.txt" 2>/dev/null | head -n 1)"
  { grep -E '^N1T firecracker-nitro-warm [0-9]+ ' "$dir/bench.log" 2>/dev/null || true; } |
    sed -nE 's/^N1T firecracker-nitro-warm ([0-9]+) .*/\1 &/p' |
    while read -r i line; do
      echo "$i fc_parked=$(grep -oE 'fc_parked;dur=[0-9.]+' <<<"$line" | cut -d= -f2) fc_egress=$(grep -oE 'fc_egress;dur=[0-9.]+' <<<"$line" | cut -d= -f2)"
    done | ev "$dir/parked-stages.txt"
  claim="$(stage_p50 fc_parked "$dir/parked-stages.txt")"; egress="$(stage_p50 fc_egress "$dir/parked-stages.txt")"
  local detail="$hits of $n warm creates from the parked pool (want at least $need); hit p50 ${hp50:-none} ms, miss p50 ${mp50:-none} ms; on the hits, fc_parked p50 ${claim:-none} ms, fc_egress p50 ${egress:-none} ms" why
  why="$(parked_pool_evidence "$dir" "$from" "$to")"
  if [[ "${hits:-0}" -ge "$need" ]]; then result PASS nitro-n1-parked "$detail"
  elif [[ "${hits:-0}" == 0 ]]; then result FAIL nitro-n1-parked "no warm create came from the parked pool: $detail; why: $why"
  else result FAIL nitro-n1-parked "$detail; why: $why"; fi
}
# parked_pool_evidence <dir> [<from> <to>]: for each worker (in the nitro
# phase every worker is a Nitro worker), its aerolvm_nitro_pool_* counters
# and its parked-pool log lines (sandboxd's, in the agent and runtime
# containers' logs, each with its time), masked, into
# <dir>/parked-pool-<worker>.txt, and the pool's events, counted from
# those lines, into <dir>/parked-pool-counts.txt. It prints a short reason
# for a FAIL line: what the lines name, or that they name nothing.
# What a create met (a hit, a miss, a skip, a failed claim, a parked VM
# ended for it) counts only from <from> to <to> (UTC, to the second): the
# warm phase, the creates the bar grades, not the bench's cold, burst and
# exec creates or the checks before them. What the pool itself did is read
# from each worker's whole log: it says once, when it starts to wait, that
# it waits for the node's egress floor and node guard, and a boot that
# failed or the Nitro limits may come before the warm phase too. A worker
# is gated when its last word on the floor is that it waits. A "shape"
# skip is a create of a shape the pool holds no VM of (the product's "not
# pool traffic"): counted, never a reason. The counts come from the log
# lines because each counter goes up with one of them
# (internal/runtime/firecracker/nitro_park.go) and the line also says
# which create and why; the counters are there to check them, and a
# counter read can fail. Run always: cheap, and a must check that fails
# with no reason costs a paid run. A step that exits 0 runs no diag, and
# down then takes the workers' logs with it.
parked_pool_evidence() {
  local dir="$1" from="${2:-}" to="${3:-}" p lines tally skips reasons gated="" why=""
  local all="$1/parked-pool-all.txt" win="$1/parked-pool-warm.txt"
  : > "$all"
  for p in $(worker_pods); do
    {
      echo "== $p: aerolvm_nitro_pool_* on its /v1/metrics"
      nitro_pool_counters "$p"
      echo "== $p: parked-pool log lines (agent and runtime containers)"
      { kr -n "$workers" logs "$p" -c agent --timestamps 2>&1; kr -n "$workers" logs "$p" -c runtime --timestamps 2>&1; } |
        grep -E 'parked pool|parked VM|parked boot' || true
    } | ev "$dir/parked-pool-$p.txt"
    lines="$(grep -v -e '^== ' -e '^aerolvm_nitro_pool_' "$dir/parked-pool-$p.txt" 2>/dev/null | sort -s -k1,1 || true)"
    [[ -z "$lines" ]] || printf '%s\n' "$lines" >> "$all"
    if grep -E "waiting for the node's egress floor and node guard|the node's egress floor and node guard are in" <<<"$lines" |
       tail -n 1 | grep -qF 'waiting for'; then
      gated+="$p "
    fi
  done
  gated="${gated% }"
  if [[ -n "$from" && -n "$to" ]]; then
    awk -v a="$from" -v b="$to" '{ t = substr($1, 1, 19) } t >= a && t <= b' "$all" > "$win"
  else cp "$all" "$win"; fi
  tally="$(grep -F 'parked pool skipped' "$win" | grep -oE 'reason["]?[=:]["]?[A-Za-z_-]+' | sed -E 's/.*[=:]"?//' | sort | uniq -c || true)"
  skips="$(awk 'NF == 2 { printf "%s%s x%s", (n++ ? ", " : ""), $2, $1 }' <<<"$tally")"
  reasons="$(awk 'NF == 2 && $2 != "shape" { printf "%s%s x%s", (n++ ? ", " : ""), $2, $1 }' <<<"$tally")"
  {
    if [[ -n "$from" && -n "$to" ]]; then echo "the warm phase, $from to $to (UTC):"
    else echo "the whole log (no warm phase given):"; fi
    echo "hits (served by a parked VM): $(grep -cF 'served by a parked VM' "$win")"
    echo "misses (none ready): $(grep -cF 'parked pool miss: none ready' "$win")"
    echo "skipped by reason: ${skips:-none}"
    echo "claims failed: $(grep -cF 'parked VM claim failed' "$win")"
    echo "ended or cancelled for a create: $(grep -cE 'ended to make room|cancelled to make room' "$win")"
    echo "each worker's whole log:"
    echo "boots failed: $(grep -cF 'a parked boot failed' "$all")"
    echo "waiting for the egress floor and node guard: $(grep -cF "waiting for the node's egress floor and node guard" "$all")"
    echo "filling (floor and guard in): $(grep -cF "the node's egress floor and node guard are in" "$all")"
    echo "still waiting at the end: ${gated:-none}"
    echo "refill stopped at the Nitro limits: $(grep -cF 'refill stopped at the node' "$all")"
  } | ev "$dir/parked-pool-counts.txt"
  [[ -z "$gated" ]] || why+="gated: waiting for the egress floor and node guard ($gated); "
  [[ -z "$reasons" ]] || why+="skipped: $reasons; "
  grep -qF 'parked VM claim failed' "$win" && why+="claims failed: $(grep -cF 'parked VM claim failed' "$win"); "
  grep -qF 'a parked boot failed' "$all" && why+="boots failed: $(grep -cF 'a parked boot failed' "$all"); "
  grep -qF 'refill stopped at the node' "$all" && why+="refill stopped at the Nitro limits; "
  grep -qF 'parked pool miss: none ready' "$win" && why+="none ready: $(grep -cF 'parked pool miss: none ready' "$win"); "
  echo "${why:-no parked-pool log line names a reason}" | sed 's/; $//' | masked | cut -c1-300
}
# utc_at [<seconds from now>]: the time in UTC, to the second, as the
# first 19 characters of a kubectl logs --timestamps line.
utc_at() { perl -MPOSIX=strftime -e 'print strftime("%Y-%m-%dT%H:%M:%S", gmtime(time + ($ARGV[0] || 0)))' "${1:-0}"; }
# nitro_pool_counters <worker pod>: the worker's aerolvm_nitro_pool_*
# series, from its /v1/metrics with the admin token (its header file:
# never on a command line). Through a port-forward: the chart's network
# policy lets only the servers, the gateways and Prometheus reach a
# worker's API port, and the worker's image has no curl; a forward enters
# the pod through its kubelet, on the port after the gateway forward's
# (M2E_GW_PORT + 1). A port that answers before the forward starts is
# someone else's, and is not read. The forward is kubectl
# itself ($! is its pid, as in gw_keeper_start), ended once the read is
# done. Not under bounded: ending bounded's perl leaves its kubectl
# running. A watchdog ends the forward instead, for a run stopped here (a
# background job ignores Ctrl-C, and an exit leaves it running), after 70
# s (forward_secs, for the tests): the wait for an answer (up to 15 tries
# of 2 s and a 1 s pause), the read (up to 20 s) and 5 s more, so it never
# cuts a read short. It ends itself once the forward is gone. So a worker
# costs at most about 70 s here, and its two log reads. With no answer it
# says so, and the log lines still count the events.
nitro_pool_counters() {
  [[ "$dry" == 1 ]] && { echo "dry-run: no counters read from $1"; return 0; }
  local p="$1" port="$(( gw_lport + 1 ))" pf wd body up="" _
  if curl -s -o /dev/null -m 2 "http://127.0.0.1:$port/health"; then
    echo "127.0.0.1:$port answered before the forward to $p began: not read"; return 0
  fi
  command kubectl --kubeconfig "$sd/kubeconfig" -n "$workers" port-forward "pod/$p" "$port:21212" >/dev/null 2>&1 &
  pf=$!
  # shellcheck disable=SC2016 # perl's own variables
  perl -e 'my ($pid, $secs) = @ARGV; for (1 .. $secs * 10) { exit 0 unless kill 0, $pid; select(undef, undef, undef, 0.1) } kill "TERM", $pid' "$pf" "${forward_secs:-70}" >/dev/null 2>&1 &
  wd=$!
  for _ in $(seq 1 15); do
    kill -0 "$pf" 2>/dev/null || break
    curl -s -o /dev/null -m 2 "http://127.0.0.1:$port/health" && { up=1; break; }
    sleep 1
  done
  if [[ -n "$up" ]]; then
    body="$(curl -sS -m 20 -w '\nHTTP %{http_code}' -H "@$(auth_header)" "http://127.0.0.1:$port/v1/metrics" 2>&1 || true)"
    grep -E '^aerolvm_nitro_pool_' <<<"$body" || echo "no aerolvm_nitro_pool_ series on $p's /v1/metrics ($(tail -n 1 <<<"$body"))"
  else echo "no answer from $p's API through a port-forward on 127.0.0.1:$port"; fi
  kill "$pf" 2>/dev/null || true
  wait "$pf" 2>/dev/null || true
  wait "$wd" 2>/dev/null || true
}
# stage_p50 <stage> <stages file>: the median of the stage's durations, in
# ms, or nothing.
stage_p50() {
  sed -nE "s/.* $1=([0-9.]+)( .*)?\$/\\1/p" "$2" 2>/dev/null | sort -n |
    awk '{a[NR]=$1} END {if (NR) print a[int((NR+1)/2)]}'
}
step_nitro_n1() {
  gate
  local out="$sd/evidence/nitro-n1" w0 w1
  mkdir -p "$out"
  bench_up firecracker-nitro
  : > "$out/bench.log"
  bench cold "${M2E_N1_COLD:-20}" "$out/bench.log"
  # The warm phase, for the parked pool's log lines: from its start (its
  # untimed first create and 20 s wait come before any graded create, room
  # for a node clock behind this machine's) to 10 s after its end (for a
  # node clock ahead).
  w0="$(utc_at)"
  bench warm "${M2E_N1_WARM:-20}" "$out/bench.log"
  w1="$(utc_at 10)"
  bench burst "${M2E_N1_BURST:-10}" "$out/bench.log"
  bench exec "${M2E_N1_EXEC:-20}" "$out/bench.log"
  n1_stats nitro "$out/bench.log" "firecracker-nitro-cold=${M2E_N1_COLD:-20},firecracker-nitro-burst=${M2E_N1_BURST:-10},firecracker-nitro-exec=${M2E_N1_EXEC:-20}"
  [[ "$dry" == 1 ]] && return 0
  nitro_cold_bar "$out/bench-stats.txt"
  nitro_parked_bar "$out" "${M2E_N1_WARM:-20}" "$w0" "$w1"
}

step_kvm_features() {
  gate
  f_runtimes kvm firecracker true true memory snapshot
  f_devshm kvm firecracker
  f_kvm_snapshot
  f_stop_start kvm firecracker kept
}
step_nitro_features() {
  gate
  f_runtimes nitro firecracker-nitro false false none parked false
  f_devshm nitro firecracker-nitro
  f_nitro_refusals
  f_stop_start nitro firecracker-nitro lost
}
# cluster_checks <phase> <runtime>: the must scenarios, then (scope all)
# the should ones.
cluster_checks() {
  local p="$1" rt="$2"
  c_zones "$p" "$rt"
  if [[ "$rt" == firecracker-nitro ]]; then c_recreate_refused "$p" "$rt"; else c_failover "$p" "$rt"; fi
  c_drain "$p" "$rt"
  c_egress "$p" "$rt"
  c_default_runtime "$p"
  if [[ "$scope" == all ]]; then
    c_lost_worker "$p" "$rt"
    c_lease "$p" "$rt"
  else
    result SKIP "$p-lost-worker" "scope must"
    result SKIP "$p-lease" "scope must"
  fi
}
step_kvm_cluster() { gate; cluster_checks kvm firecracker; }
step_nitro_cluster() { gate; cluster_checks nitro firecracker-nitro; }
step_conf_proof() { gate; conf_proof; }

step_final() {
  gate
  kr -n "$ns" get aerolcluster,aerolnodes -o wide 2>&1 | ev "$sd/evidence/final-nodes.txt" || true
  kr get nodes -L node.kubernetes.io/instance-type,topology.kubernetes.io/zone,aerolvm.io/pool 2>&1 | ev "$sd/evidence/final-machines.txt" || true
  [[ "$dry" == 1 ]] || { echo "--- results"; cat "$sd/m2.txt" 2>/dev/null; } | masked | tee "$sd/evidence/summary.txt"
}

step_down() {
  same_account
  gw_keeper_stop
  record_ids || true
  if [[ "$dry" == 1 ]] || ctx_ok; then
    hm uninstall "$release" -n "$ns" --wait --timeout 10m >/dev/null || true
    k -n "$ns" delete pvc --all --wait=true --timeout=5m >/dev/null || true
    k delete namespace "$workers" m2e-bench aerolvm-spa aerolvm-build --ignore-not-found --wait=true --timeout=10m >/dev/null || true
  fi
  record_ids || true
  down_kms
  # This run's guest files; the source tarball stays (a cache by commit).
  if has nitro || has confidential; then
    x aws s3 rm --only-show-errors --region "$REGION" "s3://$(bucket_name)/k8s-m2e/$name/guest.tgz" || true
  fi
  # cluster.sh down: the NodePools and EC2NodeClasses first (Karpenter ends
  # their machines), then the Terraform state.
  x "$K8S/cluster.sh" down "$name"
  [[ "$dry" == 1 ]] || date +%s > "$sd/cost-end"
  local leak_rc=0
  run_leak_check "$K8S/m1/leak-check.sh" --ids "$sd/aws-ids.txt" "$name" || leak_rc=$?
  if [[ "$leak_rc" == 2 ]]; then
    result FAIL leak-check "$(leak_not_run)"; down_failed=1
  elif [[ "$leak_rc" != 0 ]]; then
    result FAIL leak-check "something of $name is left in AWS: $(grep -Ev ': none$|^artifact bucket|^leak-check:' "$sd/leaks.txt" | head -5 | tr '\n' ';')"
    down_failed=1
  fi
  if has confidential || [[ -f "$sd/kms-made" ]]; then
    local krc=0
    if [[ "$dry" == 1 ]]; then x env M2_STATE="$sd" "$K8S/m2/leak-check.sh" "$name"
    else M2_STATE="$sd" "$K8S/m2/leak-check.sh" "$name" > "$sd/kms-leaks.txt" 2>&1 || krc=$?; fi
    if [[ "$krc" != 0 ]]; then
      result FAIL leak-check-kms "$(masked < "$sd/kms-leaks.txt" | grep -E 'LEFT|could not' | head -3 | tr '\n' ';')"; down_failed=1
    fi
  fi
  if ! cost_check down; then
    result FAIL cost "the run's spend passed the stop; see $sd/cost.log"; down_failed=1
  fi
}

# --- cost --------------------------------------------------------------------------------
# cost_check <step>: the spend so far and its projection (cost.py --running,
# each step priced at its own machines from $sd/step-times). Past the stop
# it returns 4: the run stops and tears down.
cost_check() {
  [[ "$dry" == 1 ]] && { echo "dry-run: (cost check after $1)" >&2; return 0; }
  local out rc=0
  out="$("${COST[@]}" --phases "$phases" --running ${M2E_COST_LIMIT:+--limit "$M2E_COST_LIMIT"} --ttl-hours "${M2E_TTL_HOURS:-0}" \
    --cell-start "$(cat "$sd/cost-start" 2>/dev/null || echo 0)" --cell-end "$(cat "$sd/cost-end" 2>/dev/null || echo 0)" \
    --times "$sd/step-times")" || rc=$?
  say "after $1: $out"
  echo "$(date -u +%FT%TZ) after $1: $out" >> "$sd/cost.log"
  return "$rc"
}
stop_run() { say "STOP: $1"; result FAIL run-stopped "$1"; stop_teardown=1; exit 5; }

# --- the local preflight ------------------------------------------------------------
# local_preflight: every local tool the planned steps use, built and tried
# before anything is paid for. Runs m2e-1207b (a python with no boto3,
# boto3_check) and m2e-1208a (an envbox-seal build that could never work)
# each died hours in, on a local tool. It builds the kit's binaries
# once, into $sd, from the build commit; the steps run what it built and
# never build mid-run. A dry run runs it for real too: only cluster and
# AWS calls are stubbed there, so a dry run fails where a paid run would.
# A tool that fails refuses the run (exit 2) before anything starts, and
# says which and why. A tool is tried only when a planned step uses it.
# Never for an invocation of only cleanup or bookkeeping (down,
# teardown, kms-down, a *-off, estimate, final): cleanup must always run
# (#1667). M2E_PREBUILT=<dir> takes envbox-seal, aerolvm,
# aerolvm-netprobe, walcore and walcore-host from <dir> instead of
# building them, for the kit's own tests (a build in each would cost
# minutes); they are tried all the same.
local_preflight() {
  local s spend=0 failed=0
  for s in "${steps[@]}"; do case "$s" in down|teardown|kms-down|*-off|estimate|final) ;; *) spend=1 ;; esac; done
  [[ "$spend" == 1 ]] || return 0
  # M2E_PREBUILT hands the preflight tools it did not build: only for the
  # kit's tests and dry runs. A paid run builds its own, from the build
  # commit (an older envbox-seal or aerolvm would pass the tries too). Here,
  # past the gate, so cleanup steps alone run with it set.
  [[ -z "${M2E_PREBUILT:-}" || "$dry" == 1 ]] || bad "M2E_PREBUILT is for the kit's tests and dry runs; a paid run builds its own tools"
  mkdir -p "$sd/preflight"
  pf_try "local commands" pf_commands || failed=1
  pf_try "cost.py, as the cost check after each step runs it" pf_cost || failed=1
  if pf_planned '*-n1'; then pf_try "n1-stats.py" pf_n1_stats || failed=1; fi
  if pf_planned kvm-n1 && [[ "${M2E_SPA_DIAG:-0}" == 1 || "${M2E_SPA_WAL_WARM:-0}" == 1 ]]; then
    pf_try "kvm-n1's diagnostics (M2E_SPA_DIAG, M2E_SPA_WAL_WARM)" pf_kvm_diag || failed=1
  fi
  if pf_planned '*-verify' conf-proof; then pf_try "the aerolvm CLI (verify, conf-proof)" pf_aerolvm || failed=1; fi
  if pf_planned conf-proof; then pf_try "envbox-seal (conf-proof's sealed env)" pf_envbox_seal || failed=1; fi
  if pf_planned conf-proof; then pf_try "aerolvm-netprobe (conf-wall's probe)" pf_netprobe || failed=1; fi
  if pf_planned conf-proof; then pf_try "a SigV4 PUT link (conf-proof's presign)" pf_presign || failed=1; fi
  if pf_planned kms-up conf-proof; then pf_try "AWS credentials that outlast the run" pf_credentials || failed=1; fi
  [[ "$failed" == 0 ]] || bad "the local preflight failed (above): a tool a planned step uses does not work on this machine; nothing was started (cleanup steps alone never run it)"
}
# pf_planned <pattern>...: a planned step matches one of the patterns.
pf_planned() {
  local s p
  for s in "${steps[@]}"; do
    for p in "$@"; do
      # shellcheck disable=SC2053 # a pattern on purpose
      [[ "$s" == $p ]] && return 0
    done
  done
  return 1
}
# pf_try <what> <check>: one check, its output in $sd/preflight/<check>.txt.
pf_try() {
  local out="$sd/preflight/$2.txt"
  if "$2" > "$out" 2>&1; then say "preflight: $1: ok ($(tail -n 1 "$out" | masked | cut -c1-160))"; return 0; fi
  say "preflight: $1: FAILED (all of it in $out):"
  tail -n 15 "$out" | masked >&2
  return 1
}
pf_commands() {
  local c miss=""
  for c in jq perl python3 git tar curl base64 od awk sed; do command -v "$c" >/dev/null 2>&1 || miss+=" $c"; done
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || miss+=" sha256sum-or-shasum"
  [[ -z "$miss" ]] || { echo "not on PATH:$miss"; return 1; }
  [[ "$(jq -n '{a: 1} | .a')" == 1 ]] || { echo "jq does not run a filter"; return 1; }
  echo "jq perl python3 git tar curl base64 od awk sed and a SHA-256 tool"
}
# pf_cost: cost.py as cost_check runs it, with nothing spent yet.
pf_cost() {
  : > "$sd/preflight/no-times"
  "${COST[@]}" --phases "$phases" --running ${M2E_COST_LIMIT:+--limit "$M2E_COST_LIMIT"} --ttl-hours "${M2E_TTL_HOURS:-0}" \
    --cell-start 0 --cell-end 0 --times "$sd/preflight/no-times"
}
# pf_kvm_diag: kvm-n1's opt-in diagnostics (M2E_SPA_DIAG, M2E_SPA_WAL_WARM),
# their local parts run for real, as a dry run would otherwise skip them.
# walcore: built from the build commit for the workers (linux/amd64,
# static; walcore_ship copies it in) and checked to be that, and built for
# this machine too and run on a real file: 64 KiB just written and read
# back, so in the page cache (up to three counts; the shipped build itself
# runs too when this machine is linux/amd64). Neither worker image has
# fincore, which an earlier version counted on and never had (its
# preflight tried a fake folder, not the tool). Then on a small fake tree with that real file as its WAL:
# IO_SAMPLER for 3 s with the real walcore, WAL_LOOK with it, and
# io_brief, io_phase_brief and phase_order_brief on canned lines with
# phase marks; warm-wal.sh written and parsed, spa-pod.sh parsed, and
# spa-bench.py compiled (into the preflight folder, not a __pycache__ in
# the checkout) and asked for the cycles phase's help.
pf_kvm_diag() {
  local root="$sd/preflight/diag-root" ev="$sd/preflight/diag-ev" id=0123456789abcdef got wc res="" t last try
  local cg="$root/sys/fs/cgroup/cri-containerd-$id.scope" wal
  wal="$root/var/lib/sandboxd/state.db-wal"
  mkdir -p "$root/proc/self" "$root/proc/pressure" "$cg" "$root/var/lib/sandboxd" "$ev"
  pf_get walcore walcore_build || return 1
  got="$(od -An -tx1 -N20 "$sd/walcore" | tr -d ' \n')"
  [[ "${got:0:10}" == 7f454c4602 && "${got:36:4}" == 3e00 ]] || { echo "$sd/walcore is not a 64-bit x86 ELF program (the workers' kind): $got"; return 1; }
  pf_get walcore-host walcore_host_build || return 1
  wc="$sd/walcore-host"
  # Read back just before each count, so a loaded machine has had no time
  # to drop it from the cache; up to three counts, as one on a busy Mac
  # has come back 0. A walcore that never counts it fails all three.
  head -c 65536 /dev/urandom > "$wal"
  for try in 1 2 3; do
    cat "$wal" > /dev/null
    got="$("$wc" "$wal")" || { echo "walcore failed on a real file: $got"; return 1; }
    if [[ "$got" =~ \ res=([0-9]+)\ size=65536$ && "${BASH_REMATCH[1]}" -gt 0 ]]; then res="${BASH_REMATCH[1]}"; break; fi
  done
  [[ -n "$res" ]] || { echo "walcore read a 64 KiB file just written and read, three times, as: $got"; return 1; }
  [[ "$("$wc" "$root/var/lib/sandboxd/no-such-file")" == *" res=0 size=0" ]] || { echo "walcore on a file that is not there is not res=0 size=0"; return 1; }
  if [[ "$(uname -s) $(uname -m)" == "Linux x86_64" ]]; then
    for try in 1 2 3; do
      cat "$wal" > /dev/null
      got="$("$sd/walcore" "$wal")" && [[ "$got" =~ \ res=[1-9][0-9]*\ size=65536$ ]] && break
      [[ "$try" != 3 ]] || { echo "the workers' walcore read a 64 KiB file just written and read, three times, as: $got"; return 1; }
    done
  fi
  printf '1 0 259:1 / /var/lib/sandboxd rw - xfs /dev/x rw\n' > "$root/proc/self/mountinfo"
  printf 'Dirty: 10 kB\nWriteback: 0 kB\n' > "$root/proc/meminfo"
  printf 'some avg10=0.50 avg60=0 avg300=0 total=1\nfull avg10=0.00 avg60=0 avg300=0 total=1\n' > "$root/proc/pressure/io"
  printf ' 259 1 x 1 0 8 1 2 0 16 1 0 2 3\n' > "$root/proc/diskstats"
  printf 'anon 2097152\nfile 4096\nactive_file 0\ninactive_file 4096\nfile_dirty 0\nfile_writeback 0\nworkingset_refault_file 3\n' > "$cg/memory.stat"
  printf '259:1 rbytes=8192 wbytes=0 rios=2 wios=0 dbytes=0 dios=0\n' > "$cg/io.stat"
  printf 'usage_usec 9\nnr_periods 4\nnr_throttled 1\nthrottled_usec 2500\n' > "$cg/cpu.stat"
  echo 4096 > "$cg/memory.current"
  echo max > "$cg/memory.max"
  printf 'some avg10=0.00 avg60=0 avg300=0 total=1\n' > "$cg/memory.pressure"
  sh -c "$IO_SAMPLER" sh 3 "$id" "$root" "$wc" > "$ev/io-preflight.txt" || { echo "IO_SAMPLER failed"; cat "$ev/io-preflight.txt"; return 1; }
  # The WAL's count is walcore's own, read and parsed (not unknown or
  # no-walcore); it can differ from the count above by a page dropped since.
  grep -q "dirty_kb=10 .*disk=x reads=1 read_ms=1 .*agent_mem=4096 .*agent_anon=2097152 .*agent_workingset_refault_file=3 agent_rios=2 agent_rkb=8 agent_nr_throttled=1 agent_throttled_usec=2500 .*wal_size=65536 wal_res=[0-9][0-9]*\$" "$ev/io-preflight.txt" ||
    { echo "IO_SAMPLER's sample is not as expected:"; cat "$ev/io-preflight.txt"; return 1; }
  got="$(sh -c "$WAL_LOOK" sh "$wc" "$root")"
  [[ "$got" =~ ^[0-9]+\ of\ 65536\ bytes\ cached$ ]] || { echo "WAL_LOOK with walcore: $got"; return 1; }
  # Phase marks inside the samples just taken: the graded phase starts in
  # the second after the first sample (a counter's change runs from the
  # last sample before its start) and ends at the last. Its counters are 0
  # (the fake files do not change) and its WAL share is the real file's.
  t="$(awk '/^[0-9]+ / { print $1; exit }' "$ev/io-preflight.txt")"
  last="$(awk '/^[0-9]+ / { l = $1 } END { print l }' "$ev/io-preflight.txt")"
  (( last > t )) || { echo "IO_SAMPLER took no two samples a second apart:"; cat "$ev/io-preflight.txt"; return 1; }
  printf 'SPA EARLY warm client round trip p50=90.0 p90=91.0 n=2\nSPA warm stage svc_persist_insert p50=7.1 p90=8.0 n=2\nSPA MARK warm-creates start %s.000\nSPA MARK warm-creates end %s.000 n=2\n' "$((t + 1))" "$last" > "$ev/spa.txt"
  got="$(io_brief "$ev" "$ev/spa.txt")"
  [[ "$got" == "preflight: graded, after pause/resume: "*" samples, node Dirty up to 10 kB (sandboxd's 0 kB), io some avg10 up to 0.50; sandboxd anon up to 2 MiB, page cache up to 0 MiB, limit none" ]] ||
    { echo "io_brief: $got"; return 1; }
  got="$(io_phase_brief "$ev" "$ev/spa.txt" graded)"
  [[ "$got" == "graded, after pause/resume: disk reads charged to sandboxd 0, 0.0 per warm create of 2 (preflight 0); state volume disk reads by all readers (diskstats) 0, 0 ms in all (preflight 0 in 0 ms);"*"WAL in the page cache, first -> last sample: preflight "*" of 65536 bytes" ]] ||
    { echo "io_phase_brief: $got"; return 1; }
  got="$(phase_order_brief "$ev/spa.txt")"
  [[ "$got" == "warm phase before pause/resume (ungraded): client p50 90.0 ms"*"graded, after pause/resume: client p50 ? ms, insert p50 7.1 ms"* ]] || { echo "phase_order_brief: $got"; return 1; }
  warm_wal_script "$sd/preflight/warm-wal.sh" w1 w2
  bash -n "$sd/preflight/warm-wal.sh" || { echo "warm-wal.sh does not parse"; return 1; }
  bash -n "$K8S/m2/spa-pod.sh" || { echo "spa-pod.sh does not parse"; return 1; }
  python3 -I -c 'import py_compile, sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)' "$K8S/m2/spa-bench.py" "$sd/preflight/spa-bench.pyc" ||
    { echo "spa-bench.py does not compile"; return 1; }
  python3 -I "$K8S/m2/spa-bench.py" cycles --help | grep -q -- --defer-cycles || { echo "spa-bench.py has no cycles phase"; return 1; }
  echo "walcore ran here on a real file ($res of 65536 bytes cached; the workers' copy is linux/amd64); the samplers, briefs and bench scripts ran"
}
# pf_n1_stats: ../m4/n1-stats.py as n1_stats runs it, on three made-up
# creates.
pf_n1_stats() {
  local out
  printf 'N1 preflight-cold %s: %s ms\n' 1 1200 2 1300 3 1250 > "$sd/preflight/n1-sample.log"
  out="$(python3 -I "$K8S/m4/n1-stats.py" "$sd/preflight/n1-sample.log" --need preflight-cold=3)" || { echo "$out"; return 1; }
  echo "$out"
  grep -q '^preflight-cold: n=3 failed=0 p50=1250 ' <<<"$out" || { echo "n1-stats.py read the sample wrong"; return 1; }
  echo "read three creates: p50 1250 ms"
}
# pf_get <tool> <build>: the tool into $sd, built fresh from the build
# commit (never an older invocation's), or copied from M2E_PREBUILT.
pf_get() {
  rm -f "$sd/$1"
  if [[ -n "${M2E_PREBUILT:-}" ]]; then
    [[ -x "$M2E_PREBUILT/$1" ]] || { echo "M2E_PREBUILT ($M2E_PREBUILT) has no $1"; return 1; }
    cp "$M2E_PREBUILT/$1" "$sd/$1"
  else "$2" || return 1; fi
  [[ -x "$sd/$1" ]] || { echo "no $sd/$1 after the build"; return 1; }
}
pf_aerolvm() {
  pf_get aerolvm aerolvm_build || return 1
  "$sd/aerolvm" version
}
# pf_envbox_seal: a test env sealed by the binary conf_proof will use, with
# its flags (seal_with), to a throwaway P-256 key, then opened with that
# key: the env, the profile, the owner, the image and a command come back.
pf_envbox_seal() {
  local pd="$sd/preflight" pub box got
  pf_get envbox-seal envbox_seal_build || return 1
  pub="$("$sd/envbox-seal" -new-key "$pd/seal-test.key")" || return 1
  box="$(printf '{"M2E_PREFLIGHT":"sealed-and-opened"}' |
    seal_with "$sd/envbox-seal" "$pub" m2e-preflight-env-key "sha256:$(printf '%064d' 0)" m2e-preflight '["python3","-c","print(1)"]')" || return 1
  got="$(printf '%s\n' "$box" | "$sd/envbox-seal" -open "$pd/seal-test.key")" || return 1
  rm -f "$pd/seal-test.key"
  jq -e '.env.M2E_PREFLIGHT == "sealed-and-opened" and .key_arn == "m2e-preflight-env-key" and .profile == "sealed"
    and .owner == "m2e-preflight" and (.image | test("^sha256:0{64}$")) and (.command | test("^sha256:[0-9a-f]{64}$"))' <<<"$got" >/dev/null ||
    { echo "the box opened to something else: $got"; return 1; }
  echo "sealed a test env to a throwaway P-256 key and opened it again"
}
# pf_netprobe: the probe conf-wall's sealed sandbox runs
# (cmd/aerolvm-netprobe), from the build commit, for one real run on this
# machine's loopback, on a port the system picks free: its own port takes
# the connection (answered), port 1 refuses it (refused), a UDP socket that
# never answers gets the DNS try's full wait (timed out, the one result
# that can pass, about 5 s), the control (its own port, by address)
# answers, there is no NSM here (so no document, and it says why), and the
# program exits after its one run. Without an NSM the document's binding
# cannot be tried here: cmd/aerolvm-netprobe's tests and verify's
# (TestK8sSealedVerdict) do that. The cluster builds conf-wall's image from
# the same commit (build-job.yaml); this tries the program before anything
# is paid for.
pf_netprobe() {
  local port key digest nonce ans res pid
  pf_get aerolvm-netprobe netprobe_build || return 1
  port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')" || return 1
  key="m2e-preflight-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  digest="$(printf '%s' "$key" | sha256_hex)"
  "$sd/aerolvm-netprobe" serve -port "$port" -key-sha256 "$digest" -max-life 60s > "$sd/preflight/netprobe.log" 2>&1 &
  pid=$!
  nonce="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
  # Python's urllib, as link_works sends its PUT: curl is the kit's remote
  # tool, which a dry run stands in for. It holds a UDP socket that reads
  # nothing (the timed-out target, its port the system's pick), waits up
  # to 10 s for /health, then sends the one run. The key and the nonce go
  # on the environment only.
  if ! ans="$(M2E_PORT="$port" M2E_KEY="$key" M2E_NONCE="$nonce" python3 -I -c 'import json, os, socket, time, urllib.request as u
p = int(os.environ["M2E_PORT"])
quiet = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
quiet.bind(("127.0.0.1", 0))
body = json.dumps({"key": os.environ["M2E_KEY"], "nonce": os.environ["M2E_NONCE"],
    "targets": [{"addr": "127.0.0.1", "port": p, "proto": "tcp"}, {"addr": "127.0.0.1", "port": 1, "proto": "tcp"},
                {"addr": "127.0.0.1", "port": quiet.getsockname()[1], "proto": "udp"}],
    "control": {"host": "127.0.0.1", "port": p}}).encode()
for _ in range(50):
    try:
        u.urlopen("http://127.0.0.1:%d/health" % p, timeout=2).read()
        break
    except Exception:
        time.sleep(0.2)
r = u.Request("http://127.0.0.1:%d/run" % p, body, {"Content-Type": "application/json"}, method="POST")
print(u.urlopen(r, timeout=30).read().decode())' 2>&1)"; then
    kill "$pid" 2>/dev/null || true
    echo "no answer from the probe on port $port: $(tail -n 3 "$sd/preflight/netprobe.log")"
    return 1
  fi
  for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    echo "the probe did not exit after its run"
    return 1
  fi
  res="$(jq -r '.results // empty | @base64d' <<<"$ans" 2>/dev/null || true)"
  jq -e --argjson p "$port" '.tries[0].kind == "answered" and .tries[1].kind == "refused" and .tries[2].kind == "timed_out"
    and .control.tcp == "answered" and .self.port == $p' <<<"$res" >/dev/null 2>&1 ||
    { echo "the probe read the loopback wrong: answer $(jq -c 'del(.results)' <<<"$ans" 2>/dev/null), results $res"; return 1; }
  jq -e '(.document // "") == "" and (.no_document // "" | test("no Nitro Security Module"))' <<<"$ans" >/dev/null 2>&1 ||
    { echo "the answer is not one with no NSM: $(jq -c 'del(.results)' <<<"$ans" 2>/dev/null)"; return 1; }
  echo "one run on loopback: a listener answered, port 1 refused, a silent UDP port timed out, no NSM here (no document); the program exited after its run"
}
# pf_presign: presign_link, offline, with throwaway keys and no profile:
# the link must be SigV4 (run m2e-1208a's was SigV2, and no PUT of the
# program would have landed) and name the bucket as a virtual host.
pf_presign() {
  local url
  url="$(unset AWS_PROFILE AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
    export AWS_ACCESS_KEY_ID=AKIAM2EPREFLIGHT0000 AWS_SECRET_ACCESS_KEY=m2e-preflight-throwaway AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
    presign_link aerol-itest-m2e-preflight m2e/preflight)" || return 1
  if [[ "$url" != "https://aerol-itest-m2e-preflight.s3."* || "$url" != *"X-Amz-Algorithm=AWS4-HMAC-SHA256"* ]]; then
    echo "presign_link made no SigV4 virtual-host link: ${url%%\?*}"
    return 1
  fi
  echo "a SigV4 link to the bucket's own host, made offline with throwaway keys"
}
# pf_credentials: the AWS credentials last the run: the planned minutes
# (cost.py) x 1.25, and 30 more. E's PUT link is signed with them and used
# until after its move, and kms-down and down need them at the end; a
# session that ends part way leaves the proof unproven and the cleanup to
# the timer. Credentials the CLI renews by itself report only their current
# expiry, so a short one is judged by their kind (creds_kind.py, which
# reads the AWS config and the SSO and login token caches, and prints no
# secret). A role is
# judged by its source, as the CLI renews it only while the source works:
# creds_kind.py prints assume-role/<the source's kind>, and the source's
# kind decides. An SSO login lasts until its session ends (the cached
# token's expiresAt); with a refresh token the CLI renews it until the
# session ends, which the cache does not say, so it passes with an INFO
# line; an `aws login` session renews the same way, with its refresh
# token, until the login session ends; credential_process, web identity,
# instance or container credentials (a role's, or the CLI's own) renew; a
# role's long-lived keys never end. The CLI's own instance credentials come
# from the metadata service, which only a network call would show, so they
# count only with M2E_CREDS_SOURCE=imds (maybe-imds, refused, says to set
# it). Static session credentials (a session token in the environment or a
# file, a role with MFA, a login with no refresh token) cannot renew, and a
# short expiry refuses the run, as does a kind it cannot tell (a loop, a
# source that is not there). M2E_CREDS_RENEW=1 says they renew, and the
# expiry is not judged. A dry run reads no credentials. The credentials
# pass through a pipe and a shell variable only; only their expiry is read.
pf_credentials() {
  [[ "$dry" == 1 ]] && { echo "dry-run: a real run reads the credentials' expiry (aws configure export-credentials)"; return 0; }
  [[ "${M2E_CREDS_RENEW:-0}" != 1 ]] || { echo "M2E_CREDS_RENEW=1: the credentials renew themselves; their expiry is not judged"; return 0; }
  local mins need creds exp left kind end base
  "${COST[@]}" --phases "$phases" --ceiling "${M2E_CEILING:-12}" --ttl-hours "${M2E_TTL_HOURS:-0}" \
    ${M2E_COST_LIMIT:+--limit "$M2E_COST_LIMIT"} --json "$sd/preflight/estimate.json" > /dev/null || true
  mins="$(jq -r '.minutes // empty' "$sd/preflight/estimate.json" 2>/dev/null || true)"
  [[ "$mins" =~ ^[0-9]+$ ]] || { echo "cost.py gave no planned minutes"; return 1; }
  need=$(( mins * 5 / 4 + 30 ))
  creds="$(aws configure export-credentials --format process 2>/dev/null)" ||
    { echo "aws configure export-credentials read no credentials: sign in first (this run needs about $need minutes of them)"; return 1; }
  exp="$(jq -r '.Expiration // ""' <<<"$creds" 2>/dev/null || true)"
  creds=""
  if [[ -z "$exp" ]]; then echo "keys that do not expire: nothing to check (the run needs about $need minutes)"; return 0; fi
  left="$(mins_until "$exp")" || { echo "the credentials' expiry was not read ($left): $exp"; return 1; }
  if (( left >= need )); then echo "the AWS credentials last $left more minutes; the run needs about $need"; return 0; fi
  read -r kind end < <(python3 -I "$HERE/creds_kind.py" 2>/dev/null || echo unknown)
  # A role's source decides (assume-role/assume-role/sso: the last).
  base="${kind##*/}"
  case "$base" in
    sso)
      if [[ -z "$end" ]]; then
        echo "INFO: SSO credentials ($kind) end in $left minutes; the CLI renews them until the SSO session ends, which the SSO cache does not have (the run needs $need)"
        return 0
      fi
      left="$(mins_until "$end")" || { echo "the SSO session's end was not read ($left): $end"; return 1; }
      if (( left < need )); then
        echo "the SSO session ends in $left minutes ($kind), and the run needs about $need ($mins planned x 1.25, and 30 more): sign in again (aws sso login), then run again"
        return 1
      fi
      echo "INFO: SSO credentials ($kind), renewed by the CLI until the SSO session ends in $left minutes; the run needs about $need" ;;
    sso-refresh)
      echo "INFO: SSO credentials ($kind) end in $left minutes; the CLI renews them until the SSO session ends, which the SSO cache does not say (the run needs $need)" ;;
    login)
      echo "INFO: aws login credentials ($kind) end in $left minutes; the CLI renews them with its refresh token until the login session ends (the run needs $need)" ;;
    login-no-refresh)
      echo "the AWS credentials expire in $left minutes, and the run needs about $need ($mins planned x 1.25, and 30 more); the aws login session's cache has no refresh token, so the CLI cannot renew them ($kind): sign in again (aws login), then run again (if they do renew, set M2E_CREDS_RENEW=1)"
      return 1 ;;
    maybe-imds)
      echo "the AWS credentials expire in $left minutes, and the run needs about $need ($mins planned x 1.25, and 30 more); no profile or environment setting gives them, so they may be this machine's instance credentials (EC2 instance metadata), which the CLI renews, but the preflight makes no network call to see ($kind): if they are, set M2E_CREDS_SOURCE=imds; else start a longer session (if they do renew, set M2E_CREDS_RENEW=1)"
      return 1 ;;
    process|web-identity|imds|container)
      echo "INFO: these credentials end in $left minutes, but the CLI renews them ($kind); the run needs about $need" ;;
    env|file)
      # Long-lived keys expire only as a role's source, which they renew.
      if [[ "$kind" != */* ]]; then
        echo "the AWS credentials expire in $left minutes, and the run needs about $need ($mins planned x 1.25, and 30 more); they cannot renew themselves ($kind): start a longer session, then run again (if they do renew, set M2E_CREDS_RENEW=1)"
        return 1
      fi
      echo "INFO: these credentials end in $left minutes, but the CLI assumes the role again with long-lived keys ($kind); the run needs about $need" ;;
    *)
      echo "the AWS credentials expire in $left minutes, and the run needs about $need ($mins planned x 1.25, and 30 more); they cannot renew themselves ($kind): start a longer session, then run again (if they do renew, set M2E_CREDS_RENEW=1)"
      return 1 ;;
  esac
}
# mins_until <ISO 8601 time>: whole minutes from now until then. A time
# with no time zone could be any zone, so it is not read (the CLI and the
# SSO cache always give one); on failure it prints why.
mins_until() {
  python3 -I -c 'import datetime, sys
t = sys.argv[1].strip().replace("Z", "+00:00").replace("UTC", "+00:00")
try:
    e = datetime.datetime.fromisoformat(t)
except ValueError:
    print("not an ISO 8601 time")
    sys.exit(1)
if e.tzinfo is None:
    print("a time with no time zone, which could be any zone")
    sys.exit(1)
print(int((e - datetime.datetime.now(datetime.timezone.utc)).total_seconds() // 60))' "$1"
}

# --- running steps -------------------------------------------------------------------
# matrix_items [tag]: the items README.md's scenario matrix names, one per
# line (some are patterns: *-zones): its rows under "## Scenario matrix"
# whose tag starts with <tag>, or every row with no <tag>.
matrix_items() {
  local row tag cell in=0
  [[ -f "$HERE/README.md" ]] || return 0
  while IFS= read -r row; do
    case "$row" in "## Scenario matrix"*) in=1; continue ;; "## "*) in=0; continue ;; esac
    [[ "$in" == 1 && "$row" == '| `'* ]] || continue
    tag="${row%|}"; tag="${tag%"${tag##*[! ]}"}"; tag="${tag##*|}"; tag="${tag# }"
    [[ "$tag" == "${1:-}"* ]] || continue
    cell="${row#| }"; cell="${cell%%|*}"
    grep -oE '`[^`]+`' <<<"$cell" | tr -d '`' || true
  done < "$HERE/README.md"
}
# must_items: the items the matrix tags must (a tag that starts "must").
must_items() { matrix_items must; }
# matched <item> <patterns>: the item is one of the patterns (one a line).
matched() {
  local p
  while IFS= read -r p; do
    # shellcheck disable=SC2053 # a matrix item can be a pattern
    [[ -n "$p" && "$1" == $p ]] && return 0
  done <<<"$2"
  return 1
}
# not_proven_must: this run's NOT-PROVEN lines whose item is a must item,
# or has no row in the matrix at all (nobody said it may be skipped, so it
# is not a go either; it is written <item>(no-row)), as " <item> ...",
# each once.
not_proven_must() {
  local must all item out=""
  must="$(must_items)"; all="$(matrix_items)"
  while read -r _ item _; do
    if matched "$item" "$must"; then :
    elif ! matched "$item" "$all"; then item="$item(no-row)"
    else continue; fi
    [[ " $out " == *" $item "* ]] || out+=" $item"
  done < <(tail -n "+$((results_from + 1))" "$sd/m2.txt" 2>/dev/null | grep '^NOT-PROVEN ' || true)
  echo "$out"
}
is_check() {
  case "$1" in
    kvm-verify|kvm-n1|kvm-features|kvm-cluster|nitro-verify|nitro-n1|nitro-features|nitro-cluster|conf-verify|conf-proof|final) return 0 ;;
  esac
  return 1
}
check_pid=""
# run_check <step>: a check in a subshell with errexit on, in the background
# with a wait (a signal here is handled at once), in a process group of its
# own that stop_check ends whole (as the M1 and M4 kits run theirs).
run_check() {
  local s="$1" rc=0 fn
  fn="step_${s//-/_}"
  set +e
  set -m
  (
    set +m
    set -e
    trap check_exit EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    "$fn"
  ) < /dev/null &
  check_pid=$!
  set +m
  wait "$check_pid"
  rc=$?
  check_pid=""
  set -e
  if [[ "$rc" == 2 ]]; then result FAIL "$s" "refused by the gate (see above)"
  elif [[ "$rc" != 0 ]]; then result FAIL "$s" "the step exited $rc"; diag "$s"; fi
  return 0
}
# check_exit: a check's EXIT trap: the AerolVM cordons it placed, a stopped
# sandboxd, and its sandboxes, unless on_exit tears the run down next.
check_exit() {
  local rc=$?
  trap : INT TERM
  # conf_proof's canary, however the check ended (errexit included).
  rm -f "$sd/kms/canary"
  if [[ ! -f "$sd/.teardown-next" ]]; then
    lift_cordons || true
    continue_agent || true
    drop_made || true
  fi
  exit "$rc"
}
kill_tree() {
  local kid
  for kid in $(pgrep -P "$1" 2>/dev/null || true); do kill_tree "$kid"; done
  kill -TERM "$1" 2>/dev/null || true
}
stop_check() {
  [[ -n "$check_pid" ]] || return 0
  local _
  if kill -0 "$check_pid" 2>/dev/null; then
    kill -TERM -- "-$check_pid" 2>/dev/null || kill -TERM "$check_pid" 2>/dev/null || true
    kill -CONT -- "-$check_pid" 2>/dev/null || kill -CONT "$check_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$check_pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$check_pid" 2>/dev/null; then kill_tree "$check_pid"; kill -CONT -- "-$check_pid" 2>/dev/null || true; fi
    wait "$check_pid" 2>/dev/null || true
  fi
  check_pid=""
}

# boto3_check: an invocation that will make KMS pieces (kms-up) or use the
# presigned link (conf-proof's presign_put) needs boto3 in KIT_PY: checked
# before anything is paid for (run m2e-1207b: kms-up failed after 2.1 h of
# spend). Never down or teardown: they must always run and tear the
# cluster down (a missing boto3 there is down_kms's loud FAIL and exit 6),
# and the teardown on exit runs this script again with teardown. Not an
# estimate either (no AWS call). A dry run refuses too, as the preflight
# does: a dry run fails where a paid run would.
kit_py_fix() { echo "install it for that python ($KIT_PY -m pip install boto3), or set AEROL_PYTHON to a python that has it"; }
boto3_check() {
  [[ " ${steps[*]} " == *" kms-up "* || " ${steps[*]} " == *" conf-proof "* ]] || return 0
  "$KIT_PY" -I -c 'import boto3' >/dev/null 2>&1 && return 0
  bad "the confidential phase's KMS helpers run on $KIT_PY, which has no boto3: $(kit_py_fix). Nothing was started"
}
boto3_check
# The leak check after down needs an AWS CLI new enough to see EC2's
# managed resources; a run that makes a cluster checks that first.
if [[ "$dry" != 1 && " ${steps[*]} " == *" up "* ]]; then
  "$K8S/m1/leak-check.sh" --cli-check || bad "the leak check after down needs a newer AWS CLI (above)"
fi
# The guest files are the commit's, before anything is paid for.
[[ "$needs_guest" == 1 || " ${steps[*]} " == *" kms-up "* ]] && guest_check
# A run past the ceiling refuses before the preflight builds anything: the
# estimate costs nothing, the builds take minutes. up runs it again and
# prints it.
if pf_planned up; then
  est_rc=0
  step_estimate > /dev/null || est_rc=$?
  if [[ "$est_rc" != 0 ]]; then cat "$sd/estimate.txt"; exit "$est_rc"; fi
fi
local_preflight
[[ "$dry" != 1 ]] || plan
torn=0
stop_teardown=0
down_failed=0
results_from=0
if [[ -f "$sd/m2.txt" ]]; then results_from="$(wc -l < "$sd/m2.txt" | tr -d ' ')"; fi
verdict=0
# core_step: the core step running now; a failure in it ends the run.
core_step=""
# on_exit: whatever ends the script tears the run down for a phase run (and
# after stop_run, or with M2E_TEARDOWN_ON_EXIT=1), unless M2E_KEEP=1 or it is
# the verdict exit (7); only a cluster this process made or passed the gate
# for. The teardown runs detached from the terminal, from the copy of the
# kit made when the run started (keep_copy), as the M4 kit's does.
on_exit() {
  local rc=$? teardown=0
  trap - EXIT
  trap '' INT TERM HUP
  if [[ "$rc" == 129 ]]; then exec > /dev/null 2>&1 < /dev/null || true; fi
  if [[ "$rc" != 0 && -n "$core_step" && "$dry" != 1 ]]; then result FAIL "$core_step" "the step exited $rc; the run stops" || true; fi
  if [[ "$rc" != 0 && "$verdict" == 0 && ( "$run_all" == 1 || "$stop_teardown" == 1 || "${M2E_TEARDOWN_ON_EXIT:-0}" == 1 ) &&
        "${M2E_KEEP:-0}" != 1 && "$torn" == 0 && "$dry" != 1 && -f "$sd/terraform.tfstate" ]] &&
     [[ "$made_here" == 1 || ( "$refused" == 0 && "$gated" == 1 ) ]]; then
    teardown=1
    : > "$sd/.teardown-next"
  fi
  stop_check
  # conf_wall's files that live only while verify runs (proof.sh): the
  # run's ECR login, and verify's output before masking. A run stopped
  # there leaves neither.
  rm -f "$sd/ecr-auth.json" "$sd/conf-wall.raw.json" "$sd/conf-wall.raw.err" 2>/dev/null || true
  mask_tree "$sd/evidence" || true
  continue_agent 2>/dev/null || true
  gw_keeper_stop
  if [[ "$teardown" == 1 ]]; then
    say "the run stopped (exit $rc): tearing $name down (M2E_KEEP=1 keeps it)" || true
    [[ "$rc" == 129 ]] || refresh_credentials || true
    if ! teardown_detached env M2E_TEARDOWN_ON_EXIT=0 M2E_KIT_DIR="$HERE" "$BASH" "$SELF" "$name" teardown; then
      say "down did not finish: run ./m2-eks.sh $name down again, or ../reap.sh after the TTL" || true
    fi
  fi
  rm -f "$sd/.teardown-next"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
for s in "${steps[@]}"; do
  t0="$(date +%s)"
  case "$s" in
    estimate) step_estimate || exit 3 ;;
    down) step_down; torn=1 ;;
    teardown) diag exit || true; step_down; torn=1 ;;
    *)
      if is_check "$s"; then
        if ( gate ) 2>/dev/null; then gated=1; gw_keeper_start; fi
        run_check "$s"
      else
        # A core step runs in this shell with errexit on: any command in it
        # that fails ends the run, and on_exit writes the FAIL line and (for
        # a phase run) tears down. Never "step || ...": that turns errexit
        # off inside the whole function.
        core_step="$s"
        "step_${s//-/_}"
        core_step=""
      fi ;;
  esac
  [[ "$dry" == 1 ]] || echo "$s $t0 $(date +%s)" >> "$sd/step-times"
  # What m1-lib.sh's helpers wrote (verify, creates.log, diag), masked.
  mask_tree "$sd/evidence"
  if [[ "$s" != down && "$s" != teardown && "$s" != estimate ]]; then
    cost_check "$s" || [[ "$dry" == 1 ]] || stop_run "the projected cost passed the stop after $s"
    record_ids || true
  fi
done
# A NOT-PROVEN line fails nothing, so the exit codes stay as documented (0
# is no FAIL; the owner's run notes and the exit tests read them). But a
# must item that is not proven is not a go: the end names them, in m2.txt
# too, with any item the matrix has no row for.
np="$(not_proven_must)"
if [[ -n "$np" ]]; then
  result INFO not-proven-must "$(wc -w <<<"$np" | tr -d ' ') must item(s) NOT-PROVEN:$np"
  say "$(wc -w <<<"$np" | tr -d ' ') must item(s) NOT-PROVEN:$np. That changes no exit code, but it is not a go: each line in $sd/m2.txt says why"
fi
[[ "$down_failed" == 0 ]] || { say "the run is down, but down found a problem (FAIL lines in $sd/m2.txt)"; exit 6; }
fails="$(tail -n "+$((results_from + 1))" "$sd/m2.txt" 2>/dev/null | grep -c '^FAIL ' || true)"
if [[ "${fails:-0}" != 0 ]]; then
  verdict=1
  say "$fails FAIL line(s) in $sd/m2.txt: the run fails (exit 7)"
  exit 7
fi
