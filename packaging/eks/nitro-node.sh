#!/bin/bash
# nitro-node.sh: the first-boot setup of an AerolVM worker machine that runs
# Firecracker VMs on AWS Nitro (worker.firecracker.backend: nitro,
# plans/security-gaps-m1-m4.md section 4.3). It is the user data of the one-click
# EKS stack's Nitro machines (aerolvm-eks.yaml holds a copy, and
# integration-tests/safety keeps the two the same) and of the live
# harness's Nitro node group (integration-tests/k8s/terraform/nitro.tf). It
# does what the SP-B spike did on an m7i.xlarge launched with Nitro
# Enclaves on (integration-tests/k8s/m2/spb-userdata.sh):
#
#   1. It loads br_netfilter. Every AerolVM worker needs it, and stock
#      Amazon Linux 2023 does not load it.
#   2. It makes the machine boot an Amazon Linux 2023 kernel with the Nitro
#      Sandboxes driver, 6.18.51-120.162 or later. The EKS AL2023 image for
#      Kubernetes 1.36 has one. On an older image it installs kernel6.18
#      and makes it the default.
#   3. It reserves the Nitro memory pool: nitro_enclaves.mempool=<size>@<NUMA
#      node> on the kernel line. Every Nitro VM's memory comes from it, and
#      the kernel sets it aside only at boot.
#   4. It reboots once. On the EKS AL2023 image the kubelet starts only after
#      cloud-init's user scripts end (nodeadm-run.service runs after
#      cloud-final.service), and this script waits for the reboot. So the
#      machine joins the cluster after the reboot, with the pool in place.
#
# It does not touch the PCIe slots: sandboxd grows them as VMs need them.
# A step that cannot be done is logged, and the machine joins without it.
# The worker's preflight (sandboxd preflight --pod --nitro) then stops the
# worker and says what is missing and how to fix it. The script reboots at
# most once, and does nothing on a machine that is already set up.
#
# Keep this file ASCII. It goes in a MIME part, and cloud-init 22.2.2 (the
# EKS AL2023 image's) cannot write a part's other characters back out as
# they came. One from U+0080 to U+00FF drops the whole part, so it never
# runs (live run m2e-1207a: a section sign in a comment did that, and the
# machine joined with no pool and no reboot). One from U+0100 up is
# written, but as escape text in its place. integration-tests/safety
# checks it.
#
# The stack or Terraform writes the pool size in place of the marker below.
set -u
pool='__AEROLVM_NITRO_MEMPOOL__'
min_kernel=6.18.51-120.162
# Tests run the script against a fake machine under this folder.
root="${AEROLVM_NITRO_ROOT:-}"

log() {
  echo "aerolvm-nitro: $*"
  echo "aerolvm-nitro: $*" >>"$root/dev/console" 2>/dev/null || true
}

# kernel_ok <release>: an Amazon Linux 2023 kernel at or past min_kernel.
kernel_ok() {
  case "$1" in *.amzn2023.*) ;; *) return 1 ;; esac
  printf '%s\n%s\n' "$min_kernel" "${1%%.amzn2023*}" | sort -V -C
}

# pool_mib <spec>: the pool's whole size in MiB ("6G@0" is 6144).
pool_mib() {
  local total=0 part size parts
  IFS=, read -ra parts <<<"$1"
  for part in "${parts[@]}"; do
    size="${part%%@*}"
    case "$size" in
      *G) total=$((total + ${size%G} * 1024)) ;;
      *M) total=$((total + ${size%M})) ;;
    esac
  done
  echo "$total"
}

log "started on kernel $(uname -r), pool $pool"

# 1. br_netfilter, now and on every boot.
mkdir -p "$root/etc/modules-load.d"
echo br_netfilter >"$root/etc/modules-load.d/br_netfilter.conf"
modprobe br_netfilter || log "modprobe br_netfilter failed"

if [[ ! "$pool" =~ ^[0-9]+[GM](@[0-9]+)?(,[0-9]+[GM](@[0-9]+)?)*$ ]]; then
  log "the pool size \"$pool\" is not <size>G@<node>; no Nitro memory pool is set"
  exit 0
fi
mem_mib=$(($(awk '/^MemTotal:/ {print $2}' "$root/proc/meminfo" 2>/dev/null || echo 0) / 1024))
if (($(pool_mib "$pool") * 4 > mem_mib * 3)); then
  log "a $pool pool is more than three quarters of this machine's $mem_mib MiB; no Nitro memory pool is set"
  exit 0
fi

arg="nitro_enclaves.mempool=$pool"
running="$(uname -r)"
cmdline=" $(cat "$root/proc/cmdline") "
if kernel_ok "$running" && [[ "$cmdline" == *" $arg "* ]]; then
  log "ready: kernel $running, Nitro memory pool $pool"
  exit 0
fi
marker="$root/var/lib/aerolvm/nitro-rebooted"
if [ -e "$marker" ]; then
  log "this machine rebooted once and is still not ready (kernel $running); not rebooting again"
  exit 0
fi

# 2. The kernel.
kernel=""
if ! kernel_ok "$running"; then
  log "kernel $running has no Nitro Sandboxes driver (it needs Amazon Linux 2023 $min_kernel or later); installing kernel6.18"
  if ! dnf -y -q install kernel6.18; then
    log "dnf could not install kernel6.18; this machine joins without Nitro"
    exit 0
  fi
  kernel="$(printf '%s\n' "$root"/boot/vmlinuz-6.18.* | sort -V | tail -n 1)"
  if ! kernel_ok "${kernel##*/vmlinuz-}"; then
    log "no kernel $min_kernel or later in /boot after the install; this machine joins without Nitro"
    exit 0
  fi
  if ! grubby --set-default "${kernel#"$root"}"; then
    log "grubby could not make ${kernel##*/vmlinuz-} the default; this machine joins without Nitro"
    exit 0
  fi
fi

# 3. The pool, on every boot entry, so whichever kernel boots has it, and
# read back from the entry that boots next, for the log (the per-boot check
# below says on the next boot whether it took).
if ! grubby --update-kernel=ALL --args="$arg"; then
  log "grubby could not add $arg; this machine joins without a Nitro memory pool"
  exit 0
fi
next="$(grubby --info=DEFAULT 2>&1)"
if [[ " $(sed -n 's/^args=//p' <<<"$next" | tr -d '"') " != *" $arg "* ]]; then
  log "grubby added $arg, but the next boot's entry does not show it (grubby --info=DEFAULT: $(tr '\n' ' ' <<<"$next")); rebooting anyway"
else
  log "the next boot's entry has $arg"
fi

# On every later boot, whether the pool made it onto the kernel line: a
# cloud-init per-boot script, since this one runs only on the first.
check="$root/var/lib/cloud/scripts/per-boot/aerolvm-nitro-check.sh"
mkdir -p "${check%/*}"
cat >"$check" <<CHECK
#!/bin/bash
# Written by nitro-node.sh: is the Nitro memory pool on this boot's kernel line?
if [[ " \$(cat /proc/cmdline) " == *" $arg "* ]]; then
  m="kernel \$(uname -r) booted with $arg"
else
  m="kernel \$(uname -r) booted WITHOUT $arg: no Nitro memory pool (cmdline: \$(cat /proc/cmdline))"
fi
echo "aerolvm-nitro: boot check: \$m"
echo "aerolvm-nitro: boot check: \$m" >/dev/console 2>/dev/null || true
CHECK
chmod 755 "$check"

# 4. One reboot. cloud-init waits here, so the kubelet cannot start first.
mkdir -p "${marker%/*}" && : >"$marker"
log "rebooting once to reserve the Nitro memory pool ($pool${kernel:+, kernel ${kernel##*/vmlinuz-}})"
sync
if ! systemctl reboot; then
  log "systemctl reboot failed; this machine joins without a Nitro memory pool"
  exit 0
fi
sleep 600
log "the reboot did not come within 10 minutes"
