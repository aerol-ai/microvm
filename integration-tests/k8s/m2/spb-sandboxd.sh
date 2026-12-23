#!/bin/bash
# spb-sandboxd.sh: SP-B's "sandboxd" step setup (plans/security-gaps-m1-m4.md
# §4.3): AerolVM's own sandboxd, built from the staged commit, running
# Firecracker VMs on the Nitro backend (SB_FIRECRACKER_BACKEND=nitro) on
# this Nitro machine. spb-run.sh runs it after spb-setup.sh, which already
# put Firecracker v1.18, its jailer, the EFI bzImage guest kernel, toolboxd,
# the jailer user and a NAT rule for 172.16.0.0/20 in place. spb.py
# sandboxd then drives the API, and stops sandboxd at its end.
#
# The guest kernel is the one a release ships (packaging/guest-kernel,
# checked against the commit's pins by spb-setup.sh) when the run staged
# it, else Firecracker CI's. The parked pool (#1525) is on with one small
# shape, written to /opt/spb/parked-pool.json for spb.py to claim from.
#
#   spb-sandboxd.sh <source dir> <kit dir> [confidential|kms|move]
#
# With confidential (the sandboxd-confidential step, plan §5.4): Nitro mode
# confidential, every VM booting the measured guest spb-setup.sh checked
# against the commit's pins (/opt/spb/nitro-guest.eif), and no parked pool
# (sandboxd refuses one in that mode). It needs AerolVM's guest files staged.
# With kms (the sandboxd-kms step, spb_kms.py): the same, plus the customer's
# KMS key from the kit's kms.env (spb_kms_aws.py up wrote it):
# SB_CONFIDENTIAL_KMS_KEY_ARN, SB_IDENTITY_ISSUER_URL (sandboxd signs the
# sandboxes' tokens) and the sealed profile; and, when kms.env names one
# (spb_kms_aws.py --keys disk-env), the env key a sealed env is sealed to:
# SB_CONFIDENTIAL_ENV_KEY_ARN and SB_CONFIDENTIAL_ENV_PUBLIC_KEY, which
# sandboxd checks at boot. kms.env is read line by line, never sourced: its
# PUT links are full of "&".
# With move (the move-a and move-b steps, spb_move.py): kms with the open
# profile (kms.env's PROFILE must say open, and the server releases to it:
# SB_CONFIDENTIAL_PROFILES=sealed,open), as a node of a two-machine cluster:
# the API on every address, the machine's own address advertised, the
# stale-ownership sweep every minute (SB_RECONCILE_INTERVAL; 5 by default),
# and sandboxd run by systemd from the source's packaging/sandboxd.service,
# since sandboxd init and join restart it with systemctl.
#
# Amazon Linux 2023, not Ubuntu, so not scripts/install.sh: AL2023 is the
# only parent kernel with the Nitro Sandboxes driver patches. Docker from
# dnf is the container engine sandboxd starts with; skopeo and umoci (the
# Firecracker image pipeline, pkg/oci) come from dnf when it has them, or
# are built from pinned tags. The admin token is made here, 0600, and never
# printed. The last line it prints sums it up.
set -euo pipefail
src="${1:?usage: spb-sandboxd.sh <source dir> <kit dir> [confidential|kms|move]}"
kit="${2:?usage: spb-sandboxd.sh <source dir> <kit dir> [confidential|kms|move]}"
mode="${3:-direct}"
case "$mode" in direct | confidential | kms | move) ;; *) echo "sandboxd-setup: mode $mode is direct, confidential, kms or move"; exit 2 ;; esac
# kms is confidential mode with the customer's key; move is kms in a cluster.
nitro_mode="$mode"
case "$mode" in kms | move) nitro_mode=confidential ;; esac
SKOPEO_TAG="${SKOPEO_TAG:-v1.17.0}"
UMOCI_TAG="${UMOCI_TAG:-v0.4.7}"
D=/opt/spb
export HOME=/root PATH=/usr/local/go/bin:$PATH GOFLAGS=-buildvcs=false

dnf install -y -q gcc git docker e2fsprogs nftables iproute >/dev/null
systemctl enable --now docker >/dev/null 2>&1

# sandboxd needs cgo (go-sqlite3).
(cd "$src" && CGO_ENABLED=1 go build -ldflags "-s -w" -o /usr/local/bin/sandboxd ./cmd/sandboxd)

tool() { # <name> <repo> <tag> <package> [build tags]: dnf first, then a pinned source build
  if dnf install -y -q "$1" >/dev/null 2>&1 && command -v "$1" >/dev/null; then
    command -v "$1"
    return
  fi
  rm -rf "/root/build-$1"
  git clone -q --depth 1 --branch "$3" "https://github.com/$2" "/root/build-$1"
  (cd "/root/build-$1" && CGO_ENABLED=0 go build -tags "${5:-}" -o "/usr/local/bin/$1" "$4")
  echo "/usr/local/bin/$1"
}
skopeo_bin="$(tool skopeo containers/skopeo "$SKOPEO_TAG" ./cmd/skopeo \
  "containers_image_openpgp exclude_graphdriver_btrfs exclude_graphdriver_devicemapper")"
umoci_bin="$(tool umoci opencontainers/umoci "$UMOCI_TAG" ./cmd/umoci)"
# skopeo's default signature policy; the builder passes --insecure-policy,
# but some versions still read the file.
[ -s /etc/containers/policy.json ] || { mkdir -p /etc/containers; echo '{"default":[{"type":"insecureAcceptAnything"}]}' >/etc/containers/policy.json; }

mkdir -p /var/lib/sandboxd/firecracker /etc/sandboxd /run/sandboxd
kernel="$D/bzImage" kernel_name="Firecracker CI's"
if [ -s "$D/nitro-bzImage" ]; then kernel="$D/nitro-bzImage" kernel_name="AerolVM's pinned"; fi
install -m 0644 "$kernel" /var/lib/sandboxd/firecracker/bzImage
[ -s "$kernel.config" ] && install -m 0644 "$kernel.config" /var/lib/sandboxd/firecracker/bzImage.config
# One shape the step's cold creates (512 MiB) and budget fill (2 vCPUs)
# never ask for, so only its claims take a parked VM.
parked='[{"image":"public.ecr.aws/docker/library/alpine:3.20","vcpus":1,"memory_mb":384,"count":2}]'
mode_env="SB_FIRECRACKER_NITRO_PARKED_POOL='$parked'
SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL=2s"
kms_note=""
if [ "$nitro_mode" = confidential ]; then
  # The measured guest every VM boots, as spb-setup.sh checked it.
  [ -s "$D/nitro-guest.eif" ] || { echo "sandboxd-setup: confidential mode needs AerolVM's measured guest (stage M2_SPB_GUEST_DIR)"; exit 1; }
  install -m 0644 "$D/nitro-guest.eif" /var/lib/sandboxd/firecracker/nitro-guest.eif
  parked="none (confidential mode)"
  mode_env="SB_FIRECRACKER_NITRO_EIF=/var/lib/sandboxd/firecracker/nitro-guest.eif"
  rm -f "$D/parked-pool.json"
else
  printf '%s\n' "$parked" >"$D/parked-pool.json"
fi
api_host=127.0.0.1 public_host=127.0.0.1
if [ "$mode" = kms ] || [ "$mode" = move ]; then
  kms_env="$kit/kms.env"
  [ -s "$kms_env" ] || { echo "sandboxd-setup: $mode mode needs the kit's kms.env (spb.sh and spb-move.sh run spb_kms_aws.py up)"; exit 1; }
  kv() { sed -n "s/^$1=//p" "$kms_env" | head -n 1; }
  key_arn="$(kv KEY_ARN)"
  issuer="$(kv ISSUER)"
  # The profile the key policy pins: sealed unless up was told otherwise.
  profile="$(kv PROFILE)"
  profile="${profile:-sealed}"
  [[ "$key_arn" =~ ^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$ ]] || { echo "sandboxd-setup: kms.env's KEY_ARN is not a KMS key ARN"; exit 1; }
  [[ "$issuer" =~ ^https://[a-z0-9.-]+$ ]] || { echo "sandboxd-setup: kms.env's ISSUER is not an https URL with no path"; exit 1; }
  want=sealed
  [ "$mode" = move ] && want=open
  [ "$profile" = "$want" ] || { echo "sandboxd-setup: kms.env's key policy pins the $profile profile, and $mode mode runs $want guests"; exit 1; }
  mode_env="$mode_env
SB_IDENTITY_ISSUER_URL=$issuer
SB_CONFIDENTIAL_KMS_KEY_ARN=$key_arn
SB_FIRECRACKER_NITRO_PROFILE=$profile"
  kms_note="; KMS key $key_arn, issuer $issuer, profile $profile"
  env_key="$(kv ENV_KEY_ARN)"
  if [ -n "$env_key" ]; then
    env_pub="$(kv ENV_PUBLIC_KEY)"
    [[ "$env_key" =~ ^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$ ]] || { echo "sandboxd-setup: kms.env's ENV_KEY_ARN is not a KMS key ARN"; exit 1; }
    [[ "$env_pub" =~ ^[A-Za-z0-9+/]+=*$ ]] || { echo "sandboxd-setup: kms.env's ENV_PUBLIC_KEY is not base64"; exit 1; }
    mode_env="$mode_env
SB_CONFIDENTIAL_ENV_KEY_ARN=$env_key
SB_CONFIDENTIAL_ENV_PUBLIC_KEY=$env_pub"
    kms_note="$kms_note, env key $env_key"
  fi
fi
if [ "$mode" = move ]; then
  # A cluster node: its peer reaches its API (forwarded calls), and the
  # server releases to open guests too.
  api_host=0.0.0.0
  public_host="$(ip -o route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')"
  [[ "$public_host" =~ ^[0-9.]+$ ]] || { echo "sandboxd-setup: no address of this machine on its default route"; exit 1; }
  mode_env="$mode_env
SB_CONFIDENTIAL_PROFILES=sealed,open
SB_RECONCILE_INTERVAL=60s"
  kms_note="$kms_note; cluster node at $public_host"
fi
( umask 077 && openssl rand -hex 24 >/root/pat )
uid="$(id -u sandboxd-jailer)"
gid="$(id -g sandboxd-jailer)"
umask 077
cat >/etc/sandboxd/sandboxd.env <<EOF
SB_PAT_TOKEN=$(cat /root/pat)
SB_API_HOST=$api_host
SB_API_PORT=21212
SB_PUBLIC_HOST=$public_host
SB_DB_PATH=/var/lib/sandboxd/state.db
SB_TOOLBOX_BINARY_PATH=$D/toolboxd
SB_TOOLBOX_MOUNT_PATH=/usr/local/bin/toolboxd
SB_TOOLBOX_PORT=2280
SB_ENABLE_CADDY=false
SB_ENABLE_FIRECRACKER=true
SB_FIRECRACKER_BACKEND=nitro
SB_FIRECRACKER_NITRO_MODE=$nitro_mode
SB_FIRECRACKER_KERNEL=/var/lib/sandboxd/firecracker/bzImage
SB_FIRECRACKER_BINARY=/usr/local/bin/firecracker
SB_JAILER_BINARY=/usr/local/bin/jailer
SB_FIRECRACKER_USE_JAILER=true
SB_JAILER_CHROOT_BASE=/srv/jailer
SB_JAILER_UID=$uid
SB_JAILER_GID=$gid
SB_FIRECRACKER_SKOPEO_BIN=$skopeo_bin
SB_FIRECRACKER_UMOCI_BIN=$umoci_bin
SB_FIRECRACKER_MKFS_BIN=$(command -v mkfs.ext4)
$mode_env
EOF
umask 022
# Its log stays on the machine and goes up with the results, masked.
if [ "$mode" = move ]; then
  # sandboxd init and join write a drop-in for this unit and restart it.
  install -m 0644 "$src/packaging/sandboxd.service" /etc/systemd/system/sandboxd.service
  mkdir -p /etc/systemd/system/sandboxd.service.d
  printf '[Service]\nStandardOutput=append:/var/log/sandboxd.log\nStandardError=append:/var/log/sandboxd.log\n' \
    >/etc/systemd/system/sandboxd.service.d/spb-log.conf
  systemctl daemon-reload
  systemctl enable --now sandboxd >/dev/null 2>&1
else
  (
    set -a
    # shellcheck source=/dev/null # written just above
    . /etc/sandboxd/sandboxd.env
    set +a
    exec /usr/local/bin/sandboxd </dev/null >>/var/log/sandboxd.log 2>&1
  ) &
  echo $! >/run/sandboxd/spb.pid
fi
for _ in $(seq 1 120); do
  curl -fsS -o /dev/null http://127.0.0.1:21212/health && break
  sleep 1
done
curl -fsS -o /dev/null http://127.0.0.1:21212/health || { echo "sandboxd-setup: no /health after 120 s"; tail -20 /var/log/sandboxd.log | sed "s/$(cat /root/pat)/<pat>/g"; exit 1; }
echo "sandboxd-setup: sandboxd $(cd "$src" && git rev-parse --short=12 HEAD 2>/dev/null || echo staged) up, Nitro mode $nitro_mode$kms_note; guest kernel $kernel_name; parked pool $parked; skopeo $skopeo_bin; umoci $umoci_bin; docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
