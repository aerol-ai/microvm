#!/usr/bin/env bash

set -euo pipefail

DOMAIN=""
PUBLIC_HOST=""
PAT_TOKEN=""
INSTALL_PREFIX="/usr/local/bin"
INSTALL_PREFIX_EXPLICIT="false"
BUILD_FROM_SOURCE="auto"
GITHUB_REPO="aerol-ai/microvm"
VERSION="latest"
SANDBOXD_URL=""
TOOLBOXD_URL=""
CHECKSUMS_URL=""
# The release key's signature over checksums.txt (check_checksums_signature):
# "none" once this run found the release has none, so later file groups do
# not ask again; the note that it went unchecked is printed once.
CHECKSUMS_SIG_STATE=""
CHECKSUMS_SIG_NOTED="false"
# The release public keys checksums.txt.sig is checked against: the ones
# every sandboxd has built in (internal/rootswap/release-keys.pub), which
# TestInstallShReleaseKeysMatchTheNodes keeps equal. A change here is
# reviewed like a change to that file.
RELEASE_PUBLIC_KEYS='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAMgf89eeSq2QP6k8liLcrPQNQRaAXrQtHZ6zsOIayM2k=
-----END PUBLIC KEY-----'
# A known-good Ed25519 signature, of a throwaway key made once and dropped,
# over ED25519_PROBE_MESSAGE (a line). If this host's openssl cannot verify
# it, it cannot check any Ed25519 signature: a FIPS-mode OpenSSL 3 turns
# Ed25519 off. Then a failed check of checksums.txt.sig says nothing about
# the release, so it warns as with no OpenSSL 3 instead of refusing.
ED25519_PROBE_KEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAeqZYlZC0BYY2fkbQzD5veK4yvGonSPRmQZPICe6HUDU=
-----END PUBLIC KEY-----'
ED25519_PROBE_MESSAGE='aerolvm ed25519 probe'
ED25519_PROBE_SIGNATURE='uKI2gdeM2GZMzYhSf3iFsrBURUIWsA5PYgw8tPwq7OLWhJLQLqDLwYi9ggcjZAKgcWHIlmwXOpcmMneWrFN6DA=='
# The root helper of --privilege-mode split, looked for beside sandboxd
# (resolve_release_urls), with its .manifest and .sig.
ROOTD_URL=""
# install_root_helper sets it when a new helper landed: the running one
# restarts onto it.
ROOTD_CHANGED="false"
IDLE_TIMEOUT_MIN="0"
DNS_PROVIDER=""
DNS_API_TOKEN=""
ACME_EMAIL=""
ACME_CA=""
ACME_CA_ROOT=""
TLS_ISSUER="acme"
CADDY_BUILD_URL_BASE="https://caddyserver.com/api/download"
CADDY_BINARY_URL=""
CADDY_BINARY_URL_EXPLICIT="false"
# Caddy's build service cannot build AerolVM's Caddy: it has neither the
# patches in caddymod/patches (a refused certificate reload can hang every
# TLS handshake) nor AerolVM's own plugin. install_custom_caddy uses it only
# when this is true (--allow-unpatched-caddy), for one run.
ALLOW_UNPATCHED_CADDY="false"
WITH_GVISOR="false"
RUNSC_PATH=""
WITH_ISOLATE="false"
# Routing without per-sandbox Caddy writes (plans/ingress-proxy-routing.md).
# Sets SB_INGRESS_PROXY_ROUTING and routes *.rt.internal to the sandboxd
# route responder via systemd-resolved. Empty until the flags are parsed:
# --ingress-proxy-routing / --no-ingress-proxy-routing decide, and without
# either resolve_ingress_proxy_routing turns it on for a --domain install.
INGRESS_PROXY_ROUTING=""
# true once resolve_ingress_proxy_routing chose the value itself, so node.json
# keeps "auto" rather than freezing what this run derived: a node that gets a
# --domain later would otherwise keep routing off.
INGRESS_PROXY_ROUTING_AUTO="false"
ROUTE_DNS_ADDR="127.0.0.1:53053"
# The aerolvm-rt link's own address. systemd-resolved sends *.rt.internal
# here, not to ROUTE_DNS_ADDR (write_route_dns_resolver says why), and
# sandboxd listens here too (SB_ROUTE_DNS_LINK_ADDR).
ROUTE_DNS_LINK_IP="169.254.53.53"
ROUTE_DNS_LINK_ADDR="${ROUTE_DNS_LINK_IP}:53053"
WORKERD_PATH=""
WITH_FIRECRACKER="false"
# The daemon's own defaults (SB_FIRECRACKER_BINARY, SB_JAILER_BINARY,
# SB_FIRECRACKER_KERNEL, SB_FIRECRACKER_TEMPLATES_DIR, SB_JAILER_CHROOT_BASE),
# so sandboxd.env carries no path settings for them.
FIRECRACKER_BIN="/usr/local/bin/firecracker"
JAILER_BIN="/usr/local/bin/jailer"
FIRECRACKER_KERNEL_PATH="/var/lib/sandboxd/firecracker/vmlinux"
# --firecracker-binary-path, --firecracker-jailer-path and
# --firecracker-kernel-path (plans/firecracker-v1.18-kvm.md D11): where a
# node keeps these files when it does not use the defaults above. The
# Terraform bootstrap passes its own. Empty means the default. They are
# saved apart from the three paths above, so a split run never saves split's
# kernel folder as the node's own choice (check_firecracker_paths).
FIRECRACKER_BINARY_PATH_FLAG=""
FIRECRACKER_JAILER_PATH_FLAG=""
FIRECRACKER_KERNEL_PATH_FLAG=""
# --firecracker-template-rotation-interval and --firecracker-template-max-age
# (SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL, SB_FIRECRACKER_TEMPLATE_MAX_AGE):
# how often sandboxd looks for templates older than the max age, and that
# age. It saves such a template's snapshot again, so a kernel or Firecracker
# upgrade reaches it. Empty is sandboxd's default, 0: no rotation. A node's
# first Firecracker install gets the two values below unless given others
# (resolve_template_rotation, #148); a node that ran Firecracker before keeps
# what it has, so an upgrade starts no rebuilds.
FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=""
FIRECRACKER_TEMPLATE_MAX_AGE=""
NEW_NODE_TEMPLATE_ROTATION_INTERVAL="24h"
NEW_NODE_TEMPLATE_MAX_AGE="720h"
FIRECRACKER_TEMPLATES_DIR="/var/lib/sandboxd/firecracker/templates"
JAILER_CHROOT_BASE="/srv/jailer"
# The V8 jail's chroot base (--with-isolate; SB_ISOLATE_JAIL_CHROOT_BASE).
ISOLATE_JAIL_CHROOT_BASE="/srv/isolate-jail"
# The jailer drops every firecracker process to this user. The daemon's
# default (uid/gid 1000) is the first login user on most images — on AWS
# Ubuntu that is `ubuntu`, with sudo — so the VMs get an identity that owns
# nothing and can log in nowhere, like the isolate jail's.
JAILER_USER="sandboxd-jailer"
KVM_DEVICE="/dev/kvm"
WITH_NVIDIA_GPU="false"
WITH_AMD_GPU="false"
WITH_CONTAINERD_ENGINE="false"
BUILDKIT_ROOTLESS="false"
# Privilege mode (plans/security-gaps-m1-m4.md D22, M1 PR 10): "single" is
# today's sandboxd, root, doing its root work itself. "split" runs sandboxd
# as the sandboxd user with no rights, and aerolvm-rootd.service, the root
# helper, does the root work over a unix socket (see setup_privilege_mode).
# Empty until resolve_privilege_mode picks it (T4): --privilege-mode, else
# the mode node.json saved, else the mode a node already installed runs,
# else, on a machine with no sandboxd state, split where it can run.
PRIVILEGE_MODE=""
# true when resolve_privilege_mode chose split on its own, so a refusal
# later can say how to keep single.
PRIVILEGE_MODE_DEFAULTED="false"
# The first release that ships the signed root helper split needs, and the
# first whose default for a new node is split. A new node installing an
# older --version gets single: before v0.7.8 there is no helper, and
# v0.7.8 runs split only when it is named, as its own installer did.
FIRST_ROOTD_RELEASE="v0.7.8"
FIRST_SPLIT_RELEASE="v0.7.9"
LOCAL_MODE="false"
# --cli-only installs just the aerolvm agent CLI: no daemon, Docker or root.
CLI_ONLY="false"
CLI_URL=""
NODE_NAME=""
PAT_TOKEN_EXPLICIT="false"
# macOS --local installs for the current user only — no sudo, nothing outside
# $HOME. Everything lives under one directory inside /Users, which Docker's
# Linux VM (OrbStack / Docker Desktop) shares with containers, so the Linux
# toolboxd bind-mounts into sandboxes from here (a /usr/local/bin path would
# arrive as an empty directory). sandboxd runs as a LaunchAgent.
# ${HOME:-}: these run before any OS check, and under `set -u` an unset HOME
# (EC2 user data, which cloud-init runs without one) would stop a Linux
# install here. Only the macOS path reads them, and macOS always sets HOME.
DARWIN_HOME="${HOME:-}/.aerolvm"
DARWIN_LAUNCH_AGENT="${HOME:-}/Library/LaunchAgents/com.aerol.sandboxd.plist"

# Bound every bootstrap download. Without low-speed and total timeouts, a dead
# CDN/GitHub connection can sit at 0 bytes forever and leave cloud-init running
# with no sandboxd.service installed.
DOWNLOAD_CONNECT_TIMEOUT="${AEROL_DOWNLOAD_CONNECT_TIMEOUT:-20}"
DOWNLOAD_MAX_TIME="${AEROL_DOWNLOAD_MAX_TIME:-300}"
DOWNLOAD_LOW_SPEED_LIMIT="${AEROL_DOWNLOAD_LOW_SPEED_LIMIT:-1024}"
DOWNLOAD_LOW_SPEED_TIME="${AEROL_DOWNLOAD_LOW_SPEED_TIME:-30}"
DOWNLOAD_RETRY="${AEROL_DOWNLOAD_RETRY:-60}"
DOWNLOAD_RETRY_DELAY="${AEROL_DOWNLOAD_RETRY_DELAY:-5}"
DOWNLOAD_RETRY_MAX_TIME="${AEROL_DOWNLOAD_RETRY_MAX_TIME:-900}"

# The download mirror fetch_with_fallback tries when a file's own source
# fails. On 2026-11-08 GitHub's release downloads answered 504 for hours
# while its status page stayed green, and every install, Terraform node and
# integration run failed, because GitHub was the only source. The public
# bucket holds each AerolVM release at aerolvm/<tag>/<file> and each pinned
# third-party file at deps/<project>/<version>/<file>; scripts/mirror-sync.sh
# fills it. It is checked like GitHub is: release files against the
# release's checksums.txt, third-party files against the SHA-256 pins below.
# AEROL_DOWNLOAD_MIRROR or --download-mirror replace it; "" or "off" turns it
# off. ${VAR-default}, not :-, so an empty AEROL_DOWNLOAD_MIRROR turns it off.
DOWNLOAD_MIRROR_DEFAULT="https://aerolvm-downloads.s3.us-east-1.amazonaws.com"
DOWNLOAD_MIRROR="${AEROL_DOWNLOAD_MIRROR-$DOWNLOAD_MIRROR_DEFAULT}"
# The latest release on the mirror, read once from aerolvm/latest.txt when a
# "latest" download first needs it ("none" once that read failed).
MIRROR_LATEST_TAG=""

# Shared Caddy cert storage (S3). All default empty / off; the feature is
# off unless --caddy-storage-s3 is passed. When enabled, every node points
# at the same S3 bucket. A node checks it before it orders a cert and uses
# a valid one it finds there, which keeps 10+ ingress nodes under Let's
# Encrypt rate limits. There is no lock between nodes (certmagic-s3's Lock
# does nothing), so nodes that start together can each order one. See
# setup/multi-node-cert-sharing.md.
CADDY_STORAGE_S3="false"
CADDY_STORAGE_S3_BUCKET=""
CADDY_STORAGE_S3_REGION=""
CADDY_STORAGE_S3_ENDPOINT=""
CADDY_STORAGE_S3_PREFIX="caddy"
CADDY_STORAGE_S3_ACCESS_KEY=""
CADDY_STORAGE_S3_SECRET_KEY=""
CADDY_STORAGE_S3_ENCRYPTION_KEY=""

# Operator-token confinement and the real client address through Caddy
# (plans/identity-and-access.md §5.11). Both default off, so a default
# install writes exactly what it always did.
#   --pat-scope host     SB_PAT_SCOPE=host; Caddy proxies to the public
#                        Unix socket, where every request is public.
#   --l4-proxy-protocol  caddy-l4's fallback sends PROXY v2 to the 8443
#                        site, which gets the proxy_protocol listener
#                        wrapper; Caddy forwards the client address to
#                        sandboxd in X-AerolVM-Client-IP. Both halves are
#                        written in this one step: the flag without the
#                        wrapper breaks every HTTPS handshake.
PAT_SCOPE="any"
KEY_CUSTODY="file"
SECRET_PROVIDER_ENV=""
NO_START="false"
# `init` or `join` as a word on the command line (plans/kubectl-style-
# cluster-ops.md §3.1, §7): install this host, then hand the rest of the
# arguments to `sandboxd init` / `sandboxd join`.
NODE_COMMAND=""
NODE_COMMAND_ARGS=()
PRINT_JOIN_VERSION="false"
PUBLIC_API_SOCKET="/run/sandboxd-public/api.sock"
L4_PROXY_PROTOCOL="false"
# --lb-health-port: a plain-HTTP /health listener for a load balancer's
# health check (Terraform api_load_balancer = "nlb"). Empty writes none, so
# a default install opens no new port.
LB_HEALTH_PORT=""

# A re-run restarts a running sandboxd when it changed the daemon's binary,
# settings file or unit (see restart_sandboxd_if_reconfigured).
# record_sandboxd_state fills the two state variables before anything is
# written.
SANDBOXD_ENV_FILE="/etc/sandboxd/sandboxd.env"
SANDBOXD_UNIT_FILE="/etc/systemd/system/sandboxd.service"
# Saved answers (plans/kubectl-style-cluster-ops.md D7). node.json holds
# every non-secret setting a run used, so a re-run with no flags rebuilds
# the same node; flags given on a re-run win over it. Secrets stay only in
# the env files they are written to and are read back from there. On a node
# installed before node.json existed, the first re-run reads its settings
# back from the files below once (see migrate_node_settings).
NODE_SETTINGS_FILE="/etc/sandboxd/node.json"
CADDY_ENV_FILE="/etc/default/caddy"
CADDYFILE_PATH="/etc/caddy/Caddyfile"
# Caddy's admin API listens on a unix socket, not on a TCP port: only the
# users the file system lets in can reach a socket, where every local
# process can reach a loopback port. The socket's folder is Caddy's and
# setgid, so the socket Caddy makes there takes the folder's group: the
# helper socket's group in privilege mode split (sandboxd's user is in it),
# caddy's own in single, where sandboxd runs as root. Mode 0220: a client
# needs write only to connect. resolve_caddy_admin picks the address a run
# renders; a node moves to the socket on a full run (switch_caddy_admin_to_socket).
CADDY_ADMIN_SOCKET_DIR="/run/aerolvm-caddy"
CADDY_ADMIN_SOCKET="$CADDY_ADMIN_SOCKET_DIR/admin.sock"
CADDY_ADMIN_SOCKET_URL="unix://$CADDY_ADMIN_SOCKET"
CADDY_ADMIN_SOCKET_LISTEN="unix/$CADDY_ADMIN_SOCKET|0220"
CADDY_ADMIN_TCP="localhost:2019"
CADDY_ADMIN_TCP_URL="http://127.0.0.1:2019"
CADDY_ADMIN_URL="$CADDY_ADMIN_SOCKET_URL"
CADDY_ADMIN_LISTEN="$CADDY_ADMIN_SOCKET_LISTEN"
# The flags this run was given, each followed by a space (flag_given).
GIVEN_FLAGS=" "
# true when PUBLIC_HOST came from this machine's address, not from
# --public-host or node.json: node.json then keeps it empty, so a machine
# whose address changed gets its new one on the next run.
PUBLIC_HOST_DETECTED="false"
# The key-store lines read back from sandboxd.env when a wrapped-custody
# node is re-run without --secret-provider-env (secret_provider_lines).
SAVED_SECRET_PROVIDER_LINES=""
# The cgroup v2 and proc mounts keep_firecracker_vms_running reads (tests
# point them at fixtures).
CGROUP_ROOT="/sys/fs/cgroup"
PROC_ROOT="/proc"
SANDBOXD_HEALTH_URL="http://127.0.0.1:21212/health"
SANDBOXD_READY_TRIES=60
SANDBOXD_WAS_ACTIVE="false"
SANDBOXD_CONFIG_BEFORE=""
# Where install_buildkit puts buildkitd, buildctl and their unit: the paths
# the Terraform bootstrap uses (tests point them elsewhere).
BUILDKIT_BIN_DIR="/usr/local/bin"
BUILDKIT_UNIT_FILE="/etc/systemd/system/buildkit.service"
# Rootless BuildKit (--buildkit-rootless): the unit that builds its network
# namespace, the user buildkitd runs as and that user's state folder, the
# user's subordinate ids (one 65536 range above systemd's container ranges,
# below 2^31 and away from SB_CONTAINERD_BUILD_CONTEXT_ID_BASE's 64 ids), and
# RootlessKit's AppArmor profile (tests point them elsewhere).
BUILD_NET_UNIT_FILE="/etc/systemd/system/aerolvm-build-net.service"
BUILDKIT_BUILD_USER="aerolvm-build"
BUILDKIT_ROOTLESS_STATE_DIR="/var/lib/aerolvm-buildkit"
BUILDKIT_SUBID_RANGE="2100000000-2100065535"
BUILDKIT_ROOTLESS_CONFIG_DIR="/etc/aerolvm-buildkit"
ROOTLESSKIT_APPARMOR_PROFILE="/etc/apparmor.d/aerolvm-rootlesskit"
APPARMOR_USERNS_KNOB="/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
# Where upgrade_containerd_engine_tools reads the node's engine settings.
SANDBOXD_ENV_DIR="/etc/sandboxd"
# Privilege mode split (--privilege-mode split). The users: sandboxd (uid
# 65531, the uid the root helper expects by default, rootd.DefaultAgentUID;
# 65532 is the egress gateway's and the images', 65534 nobody's), the mount
# tools' user, the helper socket's group, and the WASM workers' group (gid
# 61000, config.DefaultWasmWorkerID): sandboxd shares their work folders by
# group. The helper's binary sits in a folder of root's, outside the install
# prefix (nodeupgrade.DefaultRootdDir); the upgrade folder moves out of
# sandboxd's data folder, which sandboxd's user then owns. Tests point them
# elsewhere.
SANDBOXD_USER="sandboxd"
SANDBOXD_UID="65531"
ROOTD_SOCKET_GROUP="aerolvm"
ROOTD_MOUNT_USER="aerolvm-mounts"
WASM_WORKER_GROUP="aerolvm-wasm"
WASM_WORKER_GID="61000"
# The user each jailed workerd (--with-isolate) runs as, and the ids it
# gets when they are free: sandboxd's default, beside the WASM workers'.
ISOLATE_JAIL_USER="sandboxd-isolate"
ISOLATE_JAIL_ID="61001"
# The Firecracker jailer's default uid when its settings name none
# (config.DefaultJailerID; 1000 before #2460). --with-firecracker writes
# sandboxd-jailer's own ids instead; the helper still refuses this uid for
# sandboxd.
JAILER_DEFAULT_ID="61002"
ROOTD_BIN_DIR="/usr/local/lib/aerolvm-rootd"
ROOTD_UNIT_FILE="/etc/systemd/system/aerolvm-rootd.service"
ROOTD_ENV_FILE="/etc/sandboxd/rootd.env"
ROOTD_SOCKET="/run/aerolvm-rootd/sock/root.sock"
SPLIT_UPGRADE_STATE_DIR="/var/lib/aerolvm-upgrade"
SPLIT_PROCID_DIR="/run/aerolvm-procid"
# The Firecracker guest kernel in split (--with-firecracker): root links it
# into every VM's jail, so it sits in a folder only root writes. Single
# keeps it in sandboxd's data folder, which sandboxd's user owns in split.
SPLIT_FIRECRACKER_KERNEL_PATH="/usr/local/lib/aerolvm-firecracker/vmlinux"
# Set by install_firecracker on a switch back from split
# (stage_switch_back_kernel): the guest kernel, in a folder of root's, that
# finish_firecracker_after_switch_back copies over single's once
# leave_split_mode has given /var/lib/sandboxd back to root; and the folder
# it was downloaded to, when split had no kernel to copy.
FIRECRACKER_KERNEL_FOR_SWITCH_BACK=""
FIRECRACKER_KERNEL_STAGE=""
# Set by install_firecracker when the installed sandboxd is to install the
# Firecracker files (firecracker_handoff_mode): how they reach the node, the
# folder they were checked into, and whether they were put in place after
# the hand-off, so sandboxd restarts onto them.
FIRECRACKER_HANDOFF_MODE="direct"
FIRECRACKER_STAGE=""
FIRECRACKER_CHANGED_AFTER_HANDOFF="false"
# The privilege mode this node ran in before this run, read from sandboxd.env
# (setup_privilege_mode): a change is a switch, which moves files' owners.
PREVIOUS_PRIVILEGE_MODE=""
# Says a switch back to privilege mode single has started and not finished.
# mark_switch_back writes it just before write_environment makes sandboxd.env
# say single, and leave_split_mode removes it once the cleanup is done. A
# run stopped in between leaves it, so the next run still sees a node
# coming from split (running_privilege_mode) and finishes the switch.
# Nothing before mark_switch_back changes the node's split setup (its
# settings, its units, BuildKit's split drop-in: install_buildkit_rootless
# leaves that to leave_split_mode), so a run stopped earlier, on a download
# say, leaves no marker, and the node runs and re-runs as split. Root's
# folder, never one of sandboxd's user's.
PRIVILEGE_SWITCH_BACK_MARKER="/etc/sandboxd/privilege-mode-switch-back"

# agent_may_own_folders reports whether sandboxd's user may own its folders
# and have written in them: the node ran in privilege mode split before this
# run (--config-only, which never switches a node, reads the mode it
# renders). That user can then swap any name in /var/lib/sandboxd,
# /run/sandboxd or the certificate folders for a link, and root's tools
# follow links, so root makes, changes and writes nothing inside them: the
# steps that must happen there run as that user (as_agent).
agent_may_own_folders() {
	[[ "${PREVIOUS_PRIVILEGE_MODE:-${PRIVILEGE_MODE:-single}}" == "split" ]]
}

# --- BEGIN DOWNLOAD PINS ------------------------------------------------------
# Every pinned third-party download, with its SHA-256. A file is installed
# only if it has the pinned hash, whichever source served it, so neither
# GitHub nor the mirror has to be trusted with these files.
# scripts/mirror-sync.sh --deps runs this block (and nothing else from this
# file) to copy each file listed by download_pins to the mirror, so the
# installer and the mirror cannot disagree about a version or a hash. Keep it
# to NAME="value" lines and download_pins. Bump a version and its hashes
# together, and run mirror-sync.sh --deps before the release that ships them.

# Two Caddy pins. CADDY_VERSION is a Caddy release: the stock package below
# and the build-service fallback in install_custom_caddy (taken only with
# --allow-unpatched-caddy), which can only build releases.
# CADDY_BUILD_VERSION is the Caddy core (a Go module
# version) of every custom build this project makes. Each one runs
# scripts/build-caddy.sh, which reads these pins and applies the patches in
# caddymod/patches: the build each release attaches
# (.github/workflows/release.yml), the integration harness
# (integration-tests/lib/build.sh), the kind and EKS edge images
# (scripts/k8s-dev.sh, integration-tests/k8s/cell/build-job.yaml), the e2e
# tests (Makefile, internal/service/testfixtures/caddyfx), and a source
# install (install_custom_caddy with --build-from-source). Before these pins,
# the release build named no version and shipped whatever Caddy was newest
# on release day, untested. integration-tests/safety/caddy_version_test.go
# fails if any place builds Caddy without that script, or if the patches no
# longer match the pins. To move Caddy: change the pins and the package
# hashes here, drop or rebase the patches (caddymod/patches/README.md), then
# run mirror-sync.sh --deps.
CADDY_VERSION="2.11.9"
# v2.11.9 still requires github.com/go-jose/go-jose/v3 v3.0.5
# (GHSA-mgcc-cww5-fp2q, high, denial of service while parsing an RSA
# JWK). v3 has no patched release; the fix is only in v4. Caddy master
# 31f9f0cb99491fdd1a27f82793b78d216c5b2a76 (caddyserver/caddy#8368,
# 2026-11-06) moves github.com/smallstep/certificates to
# v0.30.3-0.20261105213751-6d5a251fbe01, which drops v3 and leaves
# go-jose/v4 v4.1.9. No release tag contains that commit yet. An
# allow-list would leave v3 in the binary a bank scanner reads, so the
# custom build tracks this commit until a Caddy release includes it,
# then this pin goes back to that tag.
CADDY_BUILD_VERSION="v2.11.8-0.20261106223313-31f9f0cb9949"
# The plugins in the custom build, at fixed versions. The release build also
# carries AerolVM's own plugin from the same commit (caddymod/: the sandbox
# route's upstream lookup). The build service in install_custom_caddy cannot
# add it, so a Caddy from there routes with Caddy's stock lookup: it works,
# and sandboxd logs a warning (pkg/caddy HasRouteUpstream).
CADDY_L4_MODULE="github.com/mholt/caddy-l4@v0.1.2"
CADDY_DNS_CLOUDFLARE_MODULE="github.com/caddy-dns/cloudflare@v0.2.4"
CADDY_STORAGE_S3_MODULE="github.com/ss098/certmagic-s3@v0.0.0-20250922022452-8af482af5f39"
# Minimum versions for modules in the Caddy build, as <module>@<version>
# words. An entry can name any module the build uses, and can only raise its
# version, never lower it. It is how a known advisory in a module only a
# plugin uses (minio-go, say) is fixed before the plugin releases a version
# that requires the fix; raise a module caddymod uses in caddymod/go.mod
# instead, where the patch tests see it too. scripts/build-caddy.sh requires
# each one and fails once the build no longer uses the module. Empty when no
# advisory needs it; drop an entry once the build requires that version or
# later anyway (setup/runbooks/edge-certificate-reload.md). Keep it on one
# line: the build refuses a second CADDY_EXTRA_REQUIRE line.
CADDY_EXTRA_REQUIRE=""
# The stock Caddy package, which provides the caddy user, caddy.service and
# /etc/caddy; install_custom_caddy then swaps in the plugin build. It comes
# from Caddy's GitHub release, not the Cloudsmith apt repository: that
# answers 402 Payment Required whenever Cloudsmith's bandwidth quota runs
# out (2023, 2024, and from 2026-10-09), and then every install failed. The
# hashes are the release's .deb files (their SHA-512 matches
# caddy_2.11.9_checksums.txt).
CADDY_PACKAGE_URL_BASE="https://github.com/caddyserver/caddy/releases/download"
CADDY_PACKAGE_SHA256_AMD64="bbea4aeaadc86b233c168cc33bad9daa1cbce756dc08949b783b45398f8e65cb"
CADDY_PACKAGE_SHA256_ARM64="a226cafaddf2db7f392d232cecccc8b3bfaf8b2919f65d80e5e6aed15a97fe66"
CADDY_PACKAGE_SHA256_ARMV7="e77fa0132065af043c8d7e42ee8aba27d35f3d9aae850d8f13d0fa0b250e5873"
CADDY_PACKAGE_SHA256_ARMV6="cba34c8025ee631a538b78652186511e5aafa0d7cf166846c881e1f5a357684f"

# Version-pinned workerd release for --with-isolate (plans/isolate-runtime.md
# Phase 1). Upstream ships gzipped standalone binaries with no checksum
# sidecar, so the per-arch SHA-256 is pinned here and MUST be bumped together
# with the version — see setup/runbooks for the upgrade recipe.
WORKERD_VERSION="v1.20261223.1"
WORKERD_SHA256_LINUX_64="2e748c9b469139bd740d01a7ed9cadc6b54f071c5e371b72921a7efe48ac4dc6"
WORKERD_SHA256_LINUX_ARM64="6c6e315297d1d40b2a3d663ff5f380e84d53681b67944223d21250b624b42098"

# Version-pinned Firecracker for --with-firecracker, per CPU type: the
# release, the guest kernel and its build config this script installs, and
# the files packaging/images/versions.env puts in the Kubernetes image and
# `sandboxd upgrade node` carries (internal/nodeupgrade FirecrackerPins;
# tests keep the three equal). The kernel bucket publishes no checksums,
# and the release's .sha256.txt comes from the same place as the tarball,
# so it cannot catch a replaced release. Every file is checked against a
# SHA-256 pinned here instead, as for workerd. Bump a CPU type's versions
# and all its hashes together. The BIN hashes are the firecracker and jailer
# binaries inside each tarball (its own SHA256SUMS lists the same); the
# mirror holds them so a Terraform operator can point firecracker_binary_url
# and firecracker_jailer_url at it.
#
# x86_64 runs v1.18.0 and Firecracker CI's 6.18.65 kernel, from a dated CI
# folder (plans/firecracker-v1.18-kvm.md D1, D3, D14). aarch64 stays on
# v1.15.1 and 5.10.245 until it can be tested live (D8).
FIRECRACKER_VERSION_X86_64="v1.18.0"
FIRECRACKER_VERSION_AARCH64="v1.15.1"
FIRECRACKER_KERNEL_CI_VERSION_X86_64="20261209-90f750c9a2cf-0"
FIRECRACKER_KERNEL_CI_VERSION_AARCH64="v1.15"
FIRECRACKER_KERNEL_VERSION_X86_64="6.18.65"
FIRECRACKER_KERNEL_VERSION_AARCH64="5.10.245"
FIRECRACKER_SHA256_X86_64="1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"
FIRECRACKER_SHA256_AARCH64="00654ac1e702a22744121ea9f10a4f792ebd7c3a744cba587dfac9fcb79b41a5"
FIRECRACKER_KERNEL_SHA256_X86_64="1fd20d8cca2c2e332e42eb5594e5765f2d05bb960ad55235667d74b990b33942"
FIRECRACKER_KERNEL_SHA256_AARCH64="f88e4f934b8d9c3f3a58a4df24c3cef4e6d94976d34a9360525c008e7e5df0a7"
FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64="014085af24ebb9b284e54acc76ce1750c46b72c3987b67765487bb9c940acc07"
FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64="ecd245d7a011920456813472f5182db730884a3088dbe79aad4c1e7e23401656"
FIRECRACKER_BIN_SHA256_X86_64="b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba"
FIRECRACKER_BIN_SHA256_AARCH64="e9ce7466c3b0d879d7a9158f4bf710dd5e131bbc5e580e5269fec66d5b5a0f0a"
JAILER_BIN_SHA256_X86_64="ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460"
JAILER_BIN_SHA256_AARCH64="7faa581395fd1994ee005efc0a9c8826b4a9f0616dd942c2486adb8a8eac13f0"
# Guest kernels (and their configs) an earlier release of this script
# installed, per CPU type, space-separated. A kernel with one of these
# hashes is AerolVM's, so a run replaces it with the pinned one; any other
# kernel is the node's own and stays (install_firecracker_kernel). x86_64:
# 5.10.245, the kernel every node ran before 6.18.65. Never drop a hash
# here: a node that skipped a release still has that kernel.
# internal/nodeupgrade's previousFirecrackerPins holds the same list.
FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64="c453f36520d2f2792ab8e4532a814e4a647a4a41a4c94d4e9083a502800159b1"
FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_X86_64="bccb4a2403d902e1e184e6281270b2b755c6ad6eff1a830c5b8bc788c7b205f8"
FIRECRACKER_PREVIOUS_KERNEL_SHA256_AARCH64=""
FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_AARCH64=""

# CNI plugins and BuildKit for --with-containerd-engine: the versions the
# Terraform bootstrap installs (Terraform/templates/bootstrap.sh.tftpl), so a
# node where install.sh put them first, and the bootstrap skips its own
# install, ends up the same. Hashes: the CNI release's .sha256 files, and
# the subject digests in BuildKit's provenance attestations.
#
# BuildKit v0.17.2 and CNI v1.5.1 (before v0.7.0) were built with Go 1.22:
# govulncheck counts 92 known vulnerabilities in that buildkitd. The
# bootstrap installs these versions on the one-line join path only; its old
# path keeps the old ones, because any byte it changes there replaces every
# node of a running cluster, and this installer upgrades them in place
# (upgrade_containerd_engine_tools).
CNI_PLUGINS_VERSION="v1.9.1"
CNI_PLUGINS_SHA256_AMD64="b98f74a0f8522f0a83867178729c1aa70f2158f90c45a2ca8fa791db1c76b303"
CNI_PLUGINS_SHA256_ARM64="56171987d3947707c3563db2f4001bccaf50fd63468611b9f3cbecb1375ee7ec"
BUILDKIT_VERSION="v0.34.2"
BUILDKIT_SHA256_AMD64="b9f18b8e37eb450e9e5df03117045237cdd12d3c4a0034ffeeaa857852a15e13"
BUILDKIT_SHA256_ARM64="a4ad483a33b2f1544c5ccce1c5956c559e1a6e84b8bf6cedd847d695885237a3"
ROOTLESSKIT_VERSION="v3.3.0"
ROOTLESSKIT_SHA256_X86_64="0e757c8f80510d764df8c9a5f169805580b48d02329f0a200900e261ecec27ed"
ROOTLESSKIT_SHA256_AARCH64="7a159e79ef3e65e1f2702ab89537bb79de67b433428328b9626cf75786dbe43a"

# download_pins prints one line per file the mirror holds:
#   <project> <version> <file> <sha256> <origin>
# The mirror keeps it at deps/<project>/<version>/<file>. <origin> is the
# file's own URL, or tar:<file>:<member> for a file mirror-sync.sh takes out
# of another file already listed (and checked) for the same project and
# version. fetch_pinned looks downloads up here.
download_pins() {
	local caddy="${CADDY_PACKAGE_URL_BASE}/v${CADDY_VERSION}"
	local workerd="https://github.com/cloudflare/workerd/releases/download/${WORKERD_VERSION}"
	local fc="https://github.com/firecracker-microvm/firecracker/releases/download"
	local fc_ci="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci"
	local cni="https://github.com/containernetworking/plugins/releases/download/${CNI_PLUGINS_VERSION}"
	local buildkit="https://github.com/moby/buildkit/releases/download/${BUILDKIT_VERSION}"
	local rootlesskit="https://github.com/rootless-containers/rootlesskit/releases/download/${ROOTLESSKIT_VERSION}"
	local v="$CADDY_VERSION" k
	echo "caddy v${v} caddy_${v}_linux_amd64.deb ${CADDY_PACKAGE_SHA256_AMD64} ${caddy}/caddy_${v}_linux_amd64.deb"
	echo "caddy v${v} caddy_${v}_linux_arm64.deb ${CADDY_PACKAGE_SHA256_ARM64} ${caddy}/caddy_${v}_linux_arm64.deb"
	echo "caddy v${v} caddy_${v}_linux_armv7.deb ${CADDY_PACKAGE_SHA256_ARMV7} ${caddy}/caddy_${v}_linux_armv7.deb"
	echo "caddy v${v} caddy_${v}_linux_armv6.deb ${CADDY_PACKAGE_SHA256_ARMV6} ${caddy}/caddy_${v}_linux_armv6.deb"
	echo "workerd ${WORKERD_VERSION} workerd-linux-64.gz ${WORKERD_SHA256_LINUX_64} ${workerd}/workerd-linux-64.gz"
	echo "workerd ${WORKERD_VERSION} workerd-linux-arm64.gz ${WORKERD_SHA256_LINUX_ARM64} ${workerd}/workerd-linux-arm64.gz"
	v="$FIRECRACKER_VERSION_X86_64"
	echo "firecracker ${v} firecracker-${v}-x86_64.tgz ${FIRECRACKER_SHA256_X86_64} ${fc}/${v}/firecracker-${v}-x86_64.tgz"
	echo "firecracker ${v} firecracker-${v}-x86_64 ${FIRECRACKER_BIN_SHA256_X86_64} tar:firecracker-${v}-x86_64.tgz:release-${v}-x86_64/firecracker-${v}-x86_64"
	echo "firecracker ${v} jailer-${v}-x86_64 ${JAILER_BIN_SHA256_X86_64} tar:firecracker-${v}-x86_64.tgz:release-${v}-x86_64/jailer-${v}-x86_64"
	v="$FIRECRACKER_VERSION_AARCH64"
	echo "firecracker ${v} firecracker-${v}-aarch64.tgz ${FIRECRACKER_SHA256_AARCH64} ${fc}/${v}/firecracker-${v}-aarch64.tgz"
	echo "firecracker ${v} firecracker-${v}-aarch64 ${FIRECRACKER_BIN_SHA256_AARCH64} tar:firecracker-${v}-aarch64.tgz:release-${v}-aarch64/firecracker-${v}-aarch64"
	echo "firecracker ${v} jailer-${v}-aarch64 ${JAILER_BIN_SHA256_AARCH64} tar:firecracker-${v}-aarch64.tgz:release-${v}-aarch64/jailer-${v}-aarch64"
	# The x86_64 release before v1.18.0, which the release before this one
	# installs: a rollback to it, or a Terraform node still on its own
	# v1.15.1 pins, fetches these from the mirror when GitHub fails.
	echo "firecracker v1.15.1 firecracker-v1.15.1-x86_64.tgz d4a32ab2322d887ca1bc4a4e7afa9cc35393e6362dfc2b3becb389d362e4275a ${fc}/v1.15.1/firecracker-v1.15.1-x86_64.tgz"
	echo "firecracker v1.15.1 firecracker-v1.15.1-x86_64 7e8b57e88c459396d4680d83dcdd8c7f72305447cb55b11f4ac98ad70a3f7825 tar:firecracker-v1.15.1-x86_64.tgz:release-v1.15.1-x86_64/firecracker-v1.15.1-x86_64"
	echo "firecracker v1.15.1 jailer-v1.15.1-x86_64 4830a9b1fc6cece036d8992ff12f1fe9c5247aacad77f42c7aba683c7a08622e tar:firecracker-v1.15.1-x86_64.tgz:release-v1.15.1-x86_64/jailer-v1.15.1-x86_64"
	# The guest kernel and its config, from Firecracker's CI bucket, which
	# names the file vmlinux-<version> for both CPU types. The mirror keeps
	# them at deps/firecracker-kernel/<CI folder>/vmlinux-<version>-<arch>.
	v="$FIRECRACKER_KERNEL_CI_VERSION_X86_64"
	k="vmlinux-${FIRECRACKER_KERNEL_VERSION_X86_64}"
	echo "firecracker-kernel ${v} ${k}-x86_64 ${FIRECRACKER_KERNEL_SHA256_X86_64} ${fc_ci}/${v}/x86_64/${k}"
	echo "firecracker-kernel ${v} ${k}-x86_64.config ${FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64} ${fc_ci}/${v}/x86_64/${k}.config"
	v="$FIRECRACKER_KERNEL_CI_VERSION_AARCH64"
	k="vmlinux-${FIRECRACKER_KERNEL_VERSION_AARCH64}"
	echo "firecracker-kernel ${v} ${k}-aarch64 ${FIRECRACKER_KERNEL_SHA256_AARCH64} ${fc_ci}/${v}/aarch64/${k}"
	echo "firecracker-kernel ${v} ${k}-aarch64.config ${FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64} ${fc_ci}/${v}/aarch64/${k}.config"
	v="$CNI_PLUGINS_VERSION"
	echo "cni-plugins ${v} cni-plugins-linux-amd64-${v}.tgz ${CNI_PLUGINS_SHA256_AMD64} ${cni}/cni-plugins-linux-amd64-${v}.tgz"
	echo "cni-plugins ${v} cni-plugins-linux-arm64-${v}.tgz ${CNI_PLUGINS_SHA256_ARM64} ${cni}/cni-plugins-linux-arm64-${v}.tgz"
	v="$BUILDKIT_VERSION"
	echo "buildkit ${v} buildkit-${v}.linux-amd64.tar.gz ${BUILDKIT_SHA256_AMD64} ${buildkit}/buildkit-${v}.linux-amd64.tar.gz"
	echo "buildkit ${v} buildkit-${v}.linux-arm64.tar.gz ${BUILDKIT_SHA256_ARM64} ${buildkit}/buildkit-${v}.linux-arm64.tar.gz"
	v="$ROOTLESSKIT_VERSION"
	echo "rootlesskit ${v} rootlesskit-x86_64.tar.gz ${ROOTLESSKIT_SHA256_X86_64} ${rootlesskit}/rootlesskit-x86_64.tar.gz"
	echo "rootlesskit ${v} rootlesskit-aarch64.tar.gz ${ROOTLESSKIT_SHA256_AARCH64} ${rootlesskit}/rootlesskit-aarch64.tar.gz"
	# Upstream's own checksum files, kept beside the files on the mirror for
	# anyone checking by hand. install.sh does not read them, so their
	# hashes need bumping only when CADDY_VERSION, CNI_PLUGINS_VERSION or a
	# FIRECRACKER_VERSION_* changes (and then these lines must change
	# anyway). The Terraform bootstrap does read the Firecracker ones: with
	# download_mirror set it fetches the tarball and its .sha256.txt from the
	# mirror when GitHub fails, and checks one against the other.
	v="$FIRECRACKER_VERSION_X86_64"
	echo "firecracker ${v} firecracker-${v}-x86_64.tgz.sha256.txt 742bd137d135e55498fb11b21d0b3cf625c5e9e6cb3a4f86f7a3bba5df6e6758 ${fc}/${v}/firecracker-${v}-x86_64.tgz.sha256.txt"
	v="$FIRECRACKER_VERSION_AARCH64"
	echo "firecracker ${v} firecracker-${v}-aarch64.tgz.sha256.txt 6215cbde7ae9981d20fafec8d3939c0b8da8d7c9055d48bd963d03199fcd7279 ${fc}/${v}/firecracker-${v}-aarch64.tgz.sha256.txt"
	echo "firecracker v1.15.1 firecracker-v1.15.1-x86_64.tgz.sha256.txt 3405b4dffd6afdbd99824de84c1eabbcc71030a3166ce1f3255b08cf61e874cc ${fc}/v1.15.1/firecracker-v1.15.1-x86_64.tgz.sha256.txt"
	v="$CADDY_VERSION"
	echo "caddy v${v} caddy_${v}_checksums.txt e4e1e43b78299733b19b8aeab8abebcf57aef4f5dae617be125016f9e4e0299f ${caddy}/caddy_${v}_checksums.txt"
	v="$CNI_PLUGINS_VERSION"
	echo "cni-plugins ${v} cni-plugins-linux-amd64-${v}.tgz.sha256 059bc7641eb3e6b5b5086d675e3a1db25a003262c6b9ee0587affcee6abf1320 ${cni}/cni-plugins-linux-amd64-${v}.tgz.sha256"
	echo "cni-plugins ${v} cni-plugins-linux-amd64-${v}.tgz.sha512 b059f6ab13e3109356492cd07c43734f96c331e0508c108ae1bf946ffe7f5ecc ${cni}/cni-plugins-linux-amd64-${v}.tgz.sha512"
	echo "cni-plugins ${v} cni-plugins-linux-arm64-${v}.tgz.sha256 641b0eb7769e98671922f91868892f4a63abe03782c6a872a420efb4b6054377 ${cni}/cni-plugins-linux-arm64-${v}.tgz.sha256"
	echo "cni-plugins ${v} cni-plugins-linux-arm64-${v}.tgz.sha512 16750ad60f2136ad2f097035e5f32f75e1f3f1b5ef4c73dd233e12b6937d04c6 ${cni}/cni-plugins-linux-arm64-${v}.tgz.sha512"
}
# --- END DOWNLOAD PINS --------------------------------------------------------
# --config-only re-renders an installed node's configuration and touches
# nothing else (apply_config_only); `sandboxd host apply` runs it.
CONFIG_ONLY="false"
# The upgrader hand-off (plans/kubectl-style-cluster-ops.md eng D7). When the
# installed sandboxd has `sandboxd upgrade node`, a re-run downloads and
# checks the files as before, puts them in HANDOFF_DIR instead of over the
# installed ones, and hands them to the upgrader, so every binary swap keeps
# the *.prev copies, the database backup and running VMs, and is put back if
# the new set does not come up. A first install, and a node whose sandboxd
# predates the command, install the files directly as before.
RELEASE_JSON_URL=""
UPGRADER_HANDOFF="false"
HANDOFF_DIR=""
HANDOFF_VERSION=""
HANDOFF_UPGRADED="false"

usage() {
	cat <<'EOF'
Usage: install.sh [options]

Options:
  --domain <domain>            Base domain for wildcard sandbox routes
  --public-host <host-or-ip>   Public host used for IP mode or local URLs
	--pat-token <token>          PAT token required for sandbox API requests
  --github-repo <owner/repo>   GitHub repo used for release downloads
  --version <tag|latest>       Release tag to install (default: latest)
  --sandboxd-url <url>         Download URL for sandboxd binary
  --toolboxd-url <url>         Download URL for toolboxd binary
  --checksums-url <url>        Download URL for release checksums file
  --caddy-binary-url <url>     Download URL for a prebuilt custom Caddy binary
                               containing caddy-l4, caddy-dns/cloudflare, and
                               certmagic-s3. Defaults to the matching GitHub
                               release asset (then the download mirror). With
                               --build-from-source, Caddy is built from the
                               checkout with scripts/build-caddy.sh instead.
  --allow-unpatched-caddy      If no AerolVM Caddy can be downloaded or built,
                               use a Caddy from Caddy's build service. It lacks
                               AerolVM's Caddy patches (a refused certificate
                               reload can hang every TLS handshake) and
                               AerolVM's own plugin. Off by default: the
                               install stops instead. For this run only.
  --download-mirror <url|off>  Where a download goes next when its own source
                               (GitHub, for most files) fails: release files
                               from <url>/aerolvm/<tag>/, pinned third-party
                               files from <url>/deps/. Every file is still
                               checked: release files against the release's
                               checksums.txt, third-party files against the
                               SHA-256 pinned in this script. Must be https.
                               "off" or "" turns the mirror off. Default:
                               https://aerolvm-downloads.s3.us-east-1.amazonaws.com
                               or $AEROL_DOWNLOAD_MIRROR when that is set.
  --install-prefix <dir>       Binary install directory (default: /usr/local/bin)
  --idle-timeout-min <minutes> Idle auto-stop timeout in minutes
  --build-from-source          Build binaries from the current checkout
  --dns-provider <name>        DNS provider for wildcard TLS (DNS-01 ACME).
                               Currently supported: cloudflare. Required
                               whenever --domain is set, alongside
                               --dns-api-token. Operators that cannot run
                               DNS-01 should use --local (no TLS, 127.0.0.1
                               only) or omit --domain to fall back to
                               IP/path mode.
  --dns-api-token <token>      API token for the configured DNS provider.
                               For cloudflare: a scoped API token with
                               Zone:Read + DNS:Edit on the target zone.
  --acme-email <email>         Contact email registered with Let's Encrypt.
                               Lets ACME send cert-expiry and revocation
                               notices, and surfaces this account in any
                               future rate-limit/abuse triage. Optional but
                               strongly recommended in domain mode; without
                               it Caddy creates an anonymous account and
                               you get no warnings before things break.
  --acme-ca <url>              ACME directory to issue from instead of Let's
                               Encrypt: a bank PKI or step-ca on a network
                               with no route to the public CAs. Applies to
                               the wildcard certificates and to custom
                               domains (SB_TLS_ACME_CA). https only.
  --acme-ca-root <pem>         PEM file of roots to trust for --acme-ca
                               (SB_TLS_ACME_CA_ROOT). Absolute path.
  --tls-issuer <acme|internal> internal: Caddy's own CA issues every
                               certificate, for labs. No DNS provider is
                               needed; clients must trust Caddy's root.
                               Default acme.
  --with-gvisor                Install gVisor's runsc and register it as an
                               alternative OCI runtime in
                               /etc/docker/daemon.json so sandboxes can opt
                               into gVisor isolation via runtime: "runsc" on
                               create. Also installs containerd-shim-runsc-v1
                               so the containerd engine can serve the same
                               runtime via the io.containerd.runsc.v1 shim.
                               Downloads both from the upstream release
                               bucket (verified by SHA-512) if not already on
                               PATH. Restarts Docker if daemon.json actually
                               changed.
  --with-containerd-engine     Opt into SB_CONTAINER_ENGINE=containerd
                               (dark default remains docker). Installs CNI
                               bridge + host-local plugins under /opt/cni/bin
                               and BuildKit (buildkitd, buildctl and
                               buildkit.service) for image builds, and writes
                               SB_CONTAINER_ENGINE=containerd into
                               sandboxd.env. Requires a system containerd
                               socket (usually /run/containerd/containerd.sock).
                               Server install only: refused with --local and
                               --cli-only.
  --buildkit-rootless          Run BuildKit rootless (BuildKit's rootless
                               mode, OCI worker) as the aerolvm-build user,
                               in its own network namespace on the
                               sandboxes' bridge, so build steps get the
                               sandboxes' firewall rules. sandboxd imports
                               each build into containerd itself, and
                               holds no root-level BuildKit socket. Installs
                               RootlessKit (SHA-256 pinned) and the uidmap
                               package, and writes
                               SB_CONTAINERD_BUILDKIT_ROOTLESS=true. Needs
                               the containerd engine. --no-buildkit-rootless
                               goes back to the root BuildKit.
  --privilege-mode <single|split>
                               split runs sandboxd as the sandboxd user with
                               no rights (no capabilities, NoNewPrivileges,
                               a read-only system) and aerolvm-rootd.service,
                               the root helper, does its root work. single
                               runs sandboxd as root, as before. Without the
                               flag a new machine gets split where it can run
                               (Linux, --with-containerd-engine) and single
                               elsewhere, and says which; a node installed
                               before keeps its mode. split needs
                               --with-containerd-engine;
                               turns on --buildkit-rootless. Installs the
                               helper only once its release signature checks.
                               With --with-isolate and --with-firecracker the
                               helper runs every V8 group in its jail and
                               every VM through the jailer, and the guest
                               kernel goes to a folder only root writes.
                               Switching an existing node
                               keeps its sandboxes; --privilege-mode single
                               goes back.
  --runsc-path <path>          Absolute path to a pre-installed runsc binary.
                               Skips the download step and registers this
                               binary instead. Only consulted with
                               --with-gvisor.
  --ingress-proxy-routing      Route sandboxes without per-sandbox Caddy
                               writes (static routes + sandboxd route
                               responder; configures systemd-resolved for
                               *.rt.internal). On by default with --domain;
                               it does not apply without one.
  --no-ingress-proxy-routing   Keep a --domain install on per-sandbox Caddy
                               routes (every expose and destroy reloads
                               Caddy). Writes SB_INGRESS_PROXY_ROUTING=false.
  --with-isolate               Install Cloudflare's workerd (version-pinned,
                               SHA-256 verified against hashes embedded in
                               this script) to /usr/local/bin/workerd and
                               write SB_ENABLE_ISOLATE=true so sandboxes can
                               opt into the V8-isolate runtime via
                               runtime:"isolate" on create
                               (plans/isolate-runtime.md).
  --workerd-path <path>        Absolute path to a pre-installed workerd
                               binary. Skips the download and points
                               SB_ISOLATE_WORKERD_PATH at it. Only consulted
                               with --with-isolate.
  --with-firecracker           Set this node up for the Firecracker runtime
                               (runtime: "firecracker" on create): each
                               sandbox runs in its own microVM. Needs
                               /dev/kvm, so a bare-metal server or a VM with
                               nested virtualization, on x86_64 or aarch64.
                               Installs firecracker and jailer to
                               /usr/local/bin, a guest kernel to
                               /var/lib/sandboxd/firecracker/vmlinux, and
                               skopeo, umoci and e2fsprogs. A kernel an
                               earlier release installed is replaced; any
                               other kernel already there is kept. Each
                               download is checked against a SHA-256 pinned
                               in this script. When the installed sandboxd
                               has 'sandboxd upgrade node', it installs them
                               instead. VMs run as the sandboxd-jailer
                               system user. Writes SB_ENABLE_FIRECRACKER=true.
                               Not with --local.
  --firecracker-binary-path <path>
  --firecracker-jailer-path <path>
  --firecracker-kernel-path <path>
                               Where --with-firecracker puts firecracker,
                               jailer and the guest kernel (its config goes
                               next to it, as <path>.config), when not at the
                               defaults above. Each must be a clean absolute
                               path. Written to sandboxd.env as
                               SB_FIRECRACKER_BINARY, SB_JAILER_BINARY and
                               SB_FIRECRACKER_KERNEL.
  --firecracker-template-rotation-interval <duration>
  --firecracker-template-max-age <duration>
                               How often sandboxd looks for Firecracker
                               templates older than the max age, and that
                               age (Go durations, such as 24h and 720h). It
                               saves such a template's snapshot again. A
                               node's first --with-firecracker run gets 24h
                               and 720h (30 days); a node that ran
                               Firecracker before keeps what it has (none:
                               no rotation). 0 turns rotation off. Written
                               to sandboxd.env as
                               SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL
                               and SB_FIRECRACKER_TEMPLATE_MAX_AGE.
  --with-nvidia-gpu            Install nvidia-container-toolkit and register
                               the nvidia OCI runtime in daemon.json. Requires
                               NVIDIA drivers already installed on the host
                               (nvidia-smi must be present). Downloads the
                               toolkit from the official NVIDIA package repo
                               and runs nvidia-ctk to configure Docker.
                               Restarts Docker on completion.
  --with-amd-gpu               Install AMD ROCm from the official AMD package
                               repository so containers can access AMD GPUs via
                               /dev/kfd and /dev/dri. Only supported on x86_64.
                               Requires the amdgpu kernel module loaded on the
                               host (the GPU must already be recognized by the
                               OS — /dev/kfd must exist).
  --node-name <name>           Human-readable identifier broadcast to the
                               cluster (shown in the dashboard's CLUSTER
                               table). Persisted as SB_NODE_NAME in
                               sandboxd.env. Defaults to empty, in which
                               case the dashboard falls back to the
                               hostname-derived node_id.
  --caddy-storage-s3           Enable S3-backed shared Caddy cert storage.
                               Every node keeps its certs in one S3 bucket
                               and uses a valid cert it finds there before
                               it orders one. There is no lock: nodes that
                               start together can each order one. Start one
                               node first on a new cluster.
                               Requires --domain and --dns-provider.
                               Off by default; each node issues its own
                               cert when off (fine up to a handful of
                               ingress nodes, brittle at 10+ because of
                               Let's Encrypt rate limits).
  --caddy-storage-s3-bucket <name>
                               S3 bucket holding the encrypted cert
                               objects. Required when --caddy-storage-s3
                               is set.
  --caddy-storage-s3-region <region>
                               AWS region of the bucket (or the region
                               header for non-AWS endpoints). Required
                               when --caddy-storage-s3 is set.
  --caddy-storage-s3-endpoint <url>
                               Optional S3-compatible endpoint URL for
                               Cloudflare R2, MinIO, etc. Empty selects
                               the default AWS S3 endpoint for the region.
  --caddy-storage-s3-prefix <path>
                               Key prefix inside the bucket. Default
                               "caddy". All nodes must agree.
  --caddy-storage-s3-access-key <key>
                               Static access key. Optional — empty falls
                               back to the AWS default credential chain
                               (env vars, EC2 instance role, IRSA).
  --caddy-storage-s3-secret-key <secret>
                               Static secret key. Pair with access key.
  --caddy-storage-s3-encryption-key <b64>
                               Base64-encoded 32-byte key used to encrypt
                               cert + private key bytes before upload.
                               Generate once with
                               'openssl rand -base64 32' and use the
                               SAME value on every node. Required when
                               --caddy-storage-s3 is set; losing it
                               renders stored certs unrecoverable.
  --pat-scope <any|host>       Where the operator token (PAT) works. "any"
                               (default) keeps today's behavior. "host"
                               accepts it only from this host
                               (127.0.0.1:21212) and from cluster peers, so
                               remote people must use SSO or a named token;
                               Caddy then proxies to the public socket
                               /run/sandboxd-public/api.sock. Enterprise
                               mode requires "host". Turn it on only after
                               every node runs a release that has it.
  --config-only                Re-render this node's configuration (env files,
                               Caddyfile, systemd units) from node.json and the
                               secrets saved in the env files. Downloads
                               nothing, replaces no binary, installs no package
                               and starts or restarts no service; it only runs
                               systemctl daemon-reload. Restart sandboxd to use
                               the new settings. `sandboxd host apply` runs it.
  --no-start                   Install and enable everything but leave sandboxd
                               stopped, for a node cluster-join.sh will start
                               once it has the cluster's config and server key.
                               Booting it before that, as a lone node, would
                               make a server key of its own. Not with --local.
  --key-custody <file|wrapped> "wrapped" keeps the server key only wrapped by
                               the customer's key store (AWS KMS, Vault or an
                               HSM): the first boot generates it and writes no
                               plaintext copy; a re-run over a plaintext key
                               wraps it. Needs --secret-provider-env.
                               (plans/customer-key-custody.md)
  --secret-provider-env <file> SB_SECRET_* lines naming the key store
                               (SB_SECRET_PROVIDER=awskms|vault|pkcs11 and its
                               settings), appended to sandboxd.env.
  --l4-proxy-protocol          Domain mode: send the real client address
                               from caddy-l4 to the HTTPS site (PROXY
                               protocol v2) and on to sandboxd, so audit
                               records and the "operator token used from
                               outside" alert see it instead of 127.0.0.1.
                               Writes the Caddy listener wrapper and
                               SB_L4_FALLBACK_PROXY_PROTOCOL=true together.
  --lb-health-port <port>      Domain mode: serve GET /health in plain HTTP
                               on <port> for a load balancer's health check.
                               It answers 200 only when the whole path a
                               client takes works (caddy-l4 on :443, the
                               HTTPS site and sandboxd), and 502 otherwise,
                               so the balancer drops this node while its
                               daemon is down. Open the port to the load
                               balancer only.
  --local                     Local development mode. The server binds to
                               127.0.0.1:21212 with no Caddy or TLS. Supported
                               on both macOS and Linux. No domain name required.
                               Linux: run with sudo; Docker Engine is installed
                               if missing and a systemd unit without a Caddy
                               dependency is used.
                               macOS: run WITHOUT sudo. Installs for the current
                               user into ~/.aerolvm and registers a LaunchAgent;
                               OrbStack or Docker Desktop must be running. Each
                               sandbox publishes only its toolbox port, on
                               127.0.0.1; every listener stays on 127.0.0.1.
  --cli-only                   Install only the aerolvm CLI (also an MCP
                               server: 'aerolvm mcp') on Linux or macOS. No
                               daemon, Docker or root needed; without root
                               it installs to ~/.local/bin unless
                               --install-prefix says otherwise. Ignores
                               every server option.
  --cli-url <url>              Download URL for the aerolvm binary
                               (--cli-only).
  --print-join-version         With join: print the version the cluster asks
                               new nodes to install, and stop.
  --help                       Show this help

Starting or joining a cluster (one line per machine):
  install.sh [options] init [sandboxd init options]
  install.sh [options] join <url> --token <id.secret> [--ca-cert-hash sha256:<hex>] [--node-id <id>]
  Installs this host (sandboxd is left for the command to start), then runs
  `sandboxd init` or `sandboxd join` with everything after the word. For
  join, the installer first asks the cluster which version to install
  (checked with the token), unless --version or --sandboxd-url says. Get a
  join line from `aerolvm join-command`; install options go before the word.

Re-running (Linux):
  Each run saves every option except secrets and download choices to
  /etc/sandboxd/node.json (root only). Secrets stay in the env files, and
  a re-run reads them back, so it keeps the PAT. A re-run with no options
  installs the latest release onto the same settings and restarts sandboxd
  when its binary or settings changed. Options you pass win over saved
  ones. To turn a saved switch such as --with-gvisor off, set it to false
  in node.json.

  When the installed sandboxd has `sandboxd upgrade node`, a re-run hands
  the downloaded and checked binaries to it instead of copying them over
  the installed ones: the swap keeps the old files as *.prev and a backup
  of the database, keeps Firecracker VMs running, and puts the old files
  back if the new sandboxd does not come up.

Examples:
	curl -fsSL https://aerolvm.aerol.ai | sudo bash -s -- --domain sandbox.example.com --pat-token my-pat-token
  ./scripts/install.sh --version v0.1.0 --public-host 203.0.113.42
	./scripts/install.sh --public-host 203.0.113.42 --pat-token dev-token --build-from-source
	curl -fsSL https://aerolvm.aerol.ai | bash -s -- --cli-only
	./scripts/install.sh --domain sandbox.example.com --pat-token my-pat-token \
	    --dns-provider cloudflare --dns-api-token cf-scoped-token
EOF
}

detect_platform() {
	local os
	local arch

	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	if [[ "$os" == "darwin" ]] && [[ "$LOCAL_MODE" != "true" ]]; then
		echo "macOS is only supported with --local mode; for a VPS install use a Linux host" >&2
		exit 1
	fi
	if [[ "$os" != "linux" && "$os" != "darwin" ]]; then
		echo "Only Linux (and macOS with --local) hosts are supported by this installer" >&2
		exit 1
	fi

	case "$(uname -m)" in
		x86_64|amd64)
			arch="amd64"
			;;
		i686|i386)
			arch="386"
			;;
		aarch64|arm64)
			arch="arm64"
			;;
		armv7l|armv7)
			arch="armv7"
			;;
		armv6l|armv6)
			arch="armv6"
			;;
		*)
			echo "Unsupported architecture: $(uname -m)" >&2
			exit 1
			;;
	esac

	echo "${os}_${arch}"
}

resolve_release_urls() {
	local platform
	local toolbox_platform
	local release_base

	platform="$(detect_platform)"
	# toolboxd is the in-sandbox agent: it always runs inside a Linux
	# container (on macOS, Docker's Linux VM), so a darwin host still needs
	# the linux build of the same architecture.
	toolbox_platform="${platform/#darwin_/linux_}"
	release_base="https://github.com/${GITHUB_REPO}/releases"

	if [[ "$VERSION" == "latest" ]]; then
		SANDBOXD_URL="${SANDBOXD_URL:-${release_base}/latest/download/sandboxd_${platform}}"
		TOOLBOXD_URL="${TOOLBOXD_URL:-${release_base}/latest/download/toolboxd_${toolbox_platform}}"
		CHECKSUMS_URL="${CHECKSUMS_URL:-${release_base}/latest/download/checksums.txt}"
		CADDY_BINARY_URL="${CADDY_BINARY_URL:-${release_base}/latest/download/caddy_${platform}}"
	else
		SANDBOXD_URL="${SANDBOXD_URL:-${release_base}/download/${VERSION}/sandboxd_${platform}}"
		TOOLBOXD_URL="${TOOLBOXD_URL:-${release_base}/download/${VERSION}/toolboxd_${toolbox_platform}}"
		CHECKSUMS_URL="${CHECKSUMS_URL:-${release_base}/download/${VERSION}/checksums.txt}"
		CADDY_BINARY_URL="${CADDY_BINARY_URL:-${release_base}/download/${VERSION}/caddy_${platform}}"
	fi
	# release.json sits beside the binaries in every release since it was
	# added; for an explicit --sandboxd-url it is looked for in the same
	# place. Only the upgrader hand-off reads it.
	RELEASE_JSON_URL="${RELEASE_JSON_URL:-${SANDBOXD_URL%/*}/release.json}"
	# The root helper (--privilege-mode split) and its signed manifest sit
	# beside sandboxd too. Only a split node downloads them.
	ROOTD_URL="${ROOTD_URL:-${SANDBOXD_URL%/*}/aerolvm-rootd_${platform}}"
}

download_asset() {
	local url="$1"
	local output="$2"

	fetch_with_fallback "$output" "$(release_mirror_path "$url")" "$url"
}

curl_download() {
	local url="$1"
	shift

	curl -fL \
		--retry "$DOWNLOAD_RETRY" \
		--retry-delay "$DOWNLOAD_RETRY_DELAY" \
		--retry-all-errors \
		--retry-max-time "$DOWNLOAD_RETRY_MAX_TIME" \
		--retry-connrefused \
		--connect-timeout "$DOWNLOAD_CONNECT_TIMEOUT" \
		--max-time "$DOWNLOAD_MAX_TIME" \
		--speed-limit "$DOWNLOAD_LOW_SPEED_LIMIT" \
		--speed-time "$DOWNLOAD_LOW_SPEED_TIME" \
		"$url" "$@"
}

# fetch_with_fallback [--sha256 <hex>] <dest> <mirror-path> <primary-url> [vendor-url...]
#
# Downloads one file to <dest>, trying its sources in order: <primary-url>
# (the file's origin, usually GitHub), then the download mirror at
# $DOWNLOAD_MIRROR/<mirror-path>, then each vendor URL. An empty mirror path,
# or the mirror turned off, skips the mirror.
#
# Every source but the last gets two quick retries, so a 504 moves on to the
# next source in seconds, not after curl_download's 15 minutes. The last
# source keeps curl_download's patient retries: there is nothing left to
# move on to, so waiting out a blip costs nothing.
#
# With --sha256 the file must have that SHA-256, whichever source served it.
# A mismatch fails at once, without trying the next source: either the pin
# is wrong or a source serves a different file, and a person must look.
fetch_with_fallback() {
	local want=""
	if [[ "${1:-}" == "--sha256" ]]; then
		want="$2"
		shift 2
	fi
	local dest="$1" mirror_path="$2"
	shift 2
	local sources=("$1")
	shift
	if [[ -n "$mirror_path" ]] && download_mirror_on; then
		sources+=("mirror:${mirror_path}")
	fi
	sources+=("$@")

	local i url got mode last=$((${#sources[@]} - 1)) tried=()
	for i in "${!sources[@]}"; do
		url="${sources[$i]}"
		if [[ "$url" == mirror:* ]]; then
			if ! mirror_url_for "${url#mirror:}"; then
				tried+=("the mirror (${DOWNLOAD_MIRROR}): no latest release named there")
				continue
			fi
			url="$MIRROR_URL"
		fi
		mode="quick"
		((i < last)) || mode="patient"
		rm -f "$dest"
		if ! fetch_source "$url" "$dest" "$mode"; then
			tried+=("$url")
			if ((i < last)); then
				echo "Download failed: ${url}; trying the next source" >&2
			fi
			continue
		fi
		if [[ -n "$want" ]]; then
			got="$(sha256_of "$dest")"
			if [[ "$got" != "$want" ]]; then
				rm -f "$dest"
				echo "checksum verification failed for ${dest##*/}: got ${got}, pinned ${want} (served by ${url}); refusing it" >&2
				return 1
			fi
		fi
		if ((i > 0)); then
			echo "Downloaded ${dest##*/} from ${url}"
		fi
		return 0
	done
	echo "Failed to download ${dest##*/} from every source:" >&2
	local t
	for t in "${tried[@]}"; do
		echo "  ${t}" >&2
	done
	return 1
}

# fetch_source downloads one URL to dest ("-" for stdout). "quick" overrides
# curl_download's retry settings for this one call (bash locals are visible
# to the functions they call); "patient" keeps them.
fetch_source() {
	local url="$1" dest="$2" mode="$3"
	if [[ "$mode" == "quick" ]]; then
		local DOWNLOAD_RETRY=2 DOWNLOAD_RETRY_DELAY=2 DOWNLOAD_RETRY_MAX_TIME=30
	fi
	curl_download "$url" -o "$dest"
}

download_mirror_on() {
	[[ -n "${DOWNLOAD_MIRROR:-}" && "${DOWNLOAD_MIRROR:-}" != "off" ]]
}

# mirror_url_for sets MIRROR_URL to the mirror's URL for a mirror path. A path
# under aerolvm/latest/ names a file of the latest release, which the mirror
# records in aerolvm/latest.txt; that is read once, and fails when the
# mirror has none. A global rather than printed output, so that one read
# serves every later file instead of being lost in a $(...) subshell.
mirror_url_for() {
	local path="$1" base="${DOWNLOAD_MIRROR%/}"
	MIRROR_URL=""
	download_mirror_on || return 1
	if [[ "$path" == aerolvm/latest/* ]]; then
		if [[ -z "${MIRROR_LATEST_TAG:-}" ]]; then
			local tag
			tag="$(fetch_source "${base}/aerolvm/latest.txt" - quick 2>/dev/null)" || tag=""
			tag="${tag//[[:space:]]/}"
			if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
				MIRROR_LATEST_TAG="$tag"
			else
				MIRROR_LATEST_TAG="none"
			fi
		fi
		[[ "$MIRROR_LATEST_TAG" != "none" ]] || return 1
		path="aerolvm/${MIRROR_LATEST_TAG}/${path#aerolvm/latest/}"
	fi
	MIRROR_URL="${base}/${path}"
}

# release_mirror_path prints where the mirror keeps a file of an AerolVM
# GitHub release URL: aerolvm/<tag>/<file>, or aerolvm/latest/<file> for a
# releases/latest URL. For any other URL (a fork's release, a presigned
# bucket URL, an operator's own server) it prints nothing, and that download
# has no mirror. The mirror holds aerol-ai/microvm's releases only.
release_mirror_path() {
	local re='^https://github\.com/aerol-ai/microvm/releases/(download/(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)|latest/download)/([A-Za-z0-9._-]+)$'
	[[ "$1" =~ $re ]] || return 0
	if [[ -n "${BASH_REMATCH[2]}" ]]; then
		echo "aerolvm/${BASH_REMATCH[2]}/${BASH_REMATCH[4]}"
	else
		echo "aerolvm/latest/${BASH_REMATCH[4]}"
	fi
}

# fetch_pinned <dest> <project> <file> [vendor-url...] downloads a file
# listed in download_pins: from its origin, then the mirror's copy at
# deps/<project>/<version>/<file>, then the vendor URLs, and refuses it
# unless it has the pinned SHA-256.
fetch_pinned() {
	local dest="$1" project="$2" file="$3"
	shift 3
	local p v f sha origin row=""
	while read -r p v f sha origin; do
		if [[ "$p" == "$project" && "$f" == "$file" ]]; then
			row="${v} ${sha} ${origin}"
			break
		fi
	done < <(download_pins)
	if [[ -z "$row" ]]; then
		echo "install.sh: no pinned download for ${project} ${file}" >&2
		return 1
	fi
	read -r v sha origin <<<"$row"
	fetch_with_fallback --sha256 "$sha" "$dest" "deps/${project}/${v}/${file}" "$origin" "$@"
}

# sha256_of prints a file's SHA-256. macOS before 14 has no sha256sum.
sha256_of() {
	local out
	if command -v sha256sum >/dev/null 2>&1; then
		out="$(sha256sum "$1")"
	else
		out="$(shasum -a 256 "$1")"
	fi
	echo "${out%% *}"
}

# fetch_checksums_signature downloads the release key's signature over
# checksums.txt to <dest>: from beside CHECKSUMS_URL, then the download
# mirror. It fails, and the run stops asking, when the release has none.
fetch_checksums_signature() {
	local dest="$1" url="${CHECKSUMS_URL}.sig" mirror_path src
	# A presigned (query) checksums URL names no signature beside it.
	if [[ "${CHECKSUMS_SIG_STATE:-}" == "none" || "$CHECKSUMS_URL" == *\?* ]]; then
		return 1
	fi
	local sources=("$url")
	mirror_path="$(release_mirror_path "$url")"
	if [[ -n "$mirror_path" ]] && mirror_url_for "$mirror_path"; then
		sources+=("$MIRROR_URL")
	fi
	# Not curl_download: it retries every error, a 404 too, and a release
	# from before signed checksums answers 404. These retry only the errors
	# curl calls transient (5xx, timeouts), so a missing file costs one
	# request per source.
	for src in "${sources[@]}"; do
		rm -f "$dest"
		if curl -fsSL --retry 2 --retry-delay 2 --connect-timeout "$DOWNLOAD_CONNECT_TIMEOUT" --max-time 60 "$src" -o "$dest" 2>/dev/null; then
			return 0
		fi
	done
	rm -f "$dest"
	CHECKSUMS_SIG_STATE="none"
	return 1
}

# openssl_checks_ed25519 says this host's openssl can check an ed25519
# signature: OpenSSL 3 or newer (pkeyutl -rawin). LibreSSL, macOS's
# openssl, cannot.
openssl_checks_ed25519() {
	command -v openssl >/dev/null 2>&1 || return 1
	[[ "$(openssl version 2>/dev/null)" =~ ^OpenSSL\ ([3-9]|[1-9][0-9]+)\. ]]
}

# openssl_verifies_ed25519 says this host's openssl verifies the known-good
# signature ED25519_PROBE_SIGNATURE, with its files in <dir>: the same
# command the release signature is checked with.
openssl_verifies_ed25519() {
	local dir="$1"
	printf '%s\n' "$ED25519_PROBE_KEY" >"$dir/probe.pem" &&
		printf '%s\n' "$ED25519_PROBE_MESSAGE" >"$dir/probe.msg" &&
		printf '%s' "$ED25519_PROBE_SIGNATURE" | openssl base64 -d -A -out "$dir/probe.sig" 2>/dev/null &&
		openssl pkeyutl -verify -pubin -inkey "$dir/probe.pem" -rawin \
			-in "$dir/probe.msg" -sigfile "$dir/probe.sig" >/dev/null 2>&1
}

# checksums_signature_note prints, once a run, why checksums.txt's release
# signature went unchecked.
checksums_signature_note() {
	[[ "${CHECKSUMS_SIG_NOTED:-false}" == "true" ]] && return 0
	CHECKSUMS_SIG_NOTED="true"
	echo "Warning: $1" >&2
}

# check_checksums_signature checks <dir>/checksums.txt against the release
# key's signature, <CHECKSUMS_URL>.sig, which it leaves at
# <dir>/checksums.txt.sig: the check every sandboxd makes before an upgrade
# (internal/nodeupgrade signature.go), here for a fresh install too. A
# signature that no release key made refuses the install. When there is
# nothing to check with (a release from before signed checksums, a build
# that is not a release, no OpenSSL 3, or an OpenSSL that cannot check
# Ed25519, as in FIPS mode), it warns and goes on as installs did before
# it: each file is still checked against checksums.txt.
check_checksums_signature() {
	local dir="$1" work key ok="false"
	if ! fetch_checksums_signature "$dir/checksums.txt.sig"; then
		checksums_signature_note "the release publishes no checksums.txt.sig (a release from before signed checksums, or a build that is not a release): the files are checked against checksums.txt, but who made it is not"
		return 0
	fi
	if ! openssl_checks_ed25519; then
		checksums_signature_note "OpenSSL 3 or newer is not installed, so the release signature on checksums.txt is not checked: the files are checked against checksums.txt, but who made it is not"
		return 0
	fi
	work="$(mktemp -d)"
	if ! openssl_verifies_ed25519 "$work"; then
		rm -rf "$work"
		checksums_signature_note "this host's OpenSSL cannot check an Ed25519 signature (FIPS mode turns Ed25519 off), so the release signature on checksums.txt is not checked: the files are checked against checksums.txt, but who made it is not"
		return 0
	fi
	if tr -d '\r\n' <"$dir/checksums.txt.sig" | openssl base64 -d -A -out "$work/signature" 2>/dev/null; then
		printf '%s\n' "$RELEASE_PUBLIC_KEYS" | awk -v dir="$work" '
			/-----BEGIN PUBLIC KEY-----/ { n++; f = dir "/key" n ".pem" }
			f { print > f }
			/-----END PUBLIC KEY-----/ { close(f); f = "" }'
		for key in "$work"/key*.pem; do
			if [[ -f "$key" ]] && openssl pkeyutl -verify -pubin -inkey "$key" -rawin \
				-in "$dir/checksums.txt" -sigfile "$work/signature" >/dev/null 2>&1; then
				ok="true"
				break
			fi
		done
	fi
	rm -rf "$work"
	if [[ "$ok" != "true" ]]; then
		echo "checksums.txt is not signed by an AerolVM release key: checksums.txt.sig does not match it. Refusing to install from it." >&2
		echo "If --version latest moved to a new release during this run, run the installer again, or pin one release with --version <tag>." >&2
		return 1
	fi
	return 0
}

verify_downloads() {
	local tmp_dir="$1"
	shift

	if [[ -z "$CHECKSUMS_URL" ]]; then
		echo "Checksum URL is required for prebuilt release installation" >&2
		return 1
	fi

	if ! download_asset "$CHECKSUMS_URL" "$tmp_dir/checksums.txt"; then
		echo "Failed to download release checksums; refusing unverified installation" >&2
		return 1
	fi
	# Leaves checksums.txt.sig beside checksums.txt when the release has
	# one, which the upgrader hand-off needs (prepare_upgrader_handoff).
	if ! check_checksums_signature "$tmp_dir"; then
		return 1
	fi

	if ! (
		cd "$tmp_dir"
		: > selected-checksums.txt
		local asset
		for asset in "$@"; do
			if ! awk -v name="$asset" '$2 == name { print }' checksums.txt > "checksum-${asset}.txt" \
				|| [[ "$(wc -l < "checksum-${asset}.txt")" -ne 1 ]]; then
				echo "Missing or ambiguous checksum for release asset: $asset" >&2
				exit 1
			fi
			cat "checksum-${asset}.txt" >> selected-checksums.txt
		done
		sha256_check selected-checksums.txt
	); then
		# With --version latest, a GitHub that fails part way through can
		# leave some files from GitHub's latest release and some from the
		# mirror's, which may be one release behind.
		echo "Release files do not match checksums.txt; refusing to install them." >&2
		echo "If some downloads fell back to the mirror, run the installer again, or pin one release with --version <tag>." >&2
		return 1
	fi
}

# sha256_check verifies a checksum file. macOS before 14 has no sha256sum,
# only shasum, and the --cli-only path runs there.
sha256_check() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -c "$1"
	else
		shasum -a 256 -c "$1"
	fi
}

# resolve_ingress_proxy_routing settles the routing flag once the flags are
# parsed. An explicit --ingress-proxy-routing or --no-ingress-proxy-routing
# wins. Otherwise it is on for a --domain install, the only kind it applies
# to: sandboxd routes names under the domain with static Caddy routes and
# its own responder, so an expose or destroy no longer reloads Caddy and
# drops new connections (plans/ingress-proxy-routing.md §1). Without a domain, or
# with --local (no Caddy), it is off: sandboxd would skip it anyway, and the
# resolver link would be set up for nothing.
resolve_ingress_proxy_routing() {
	if [[ -n "$INGRESS_PROXY_ROUTING" ]]; then
		return
	fi
	INGRESS_PROXY_ROUTING_AUTO="true"
	if [[ -n "$DOMAIN" && "$LOCAL_MODE" != "true" ]]; then
		INGRESS_PROXY_ROUTING="true"
	else
		INGRESS_PROXY_ROUTING="false"
	fi
}

# NODE_SETTINGS lists every setting node.json keeps, as VARIABLE:--flag:type.
# A setting's key in node.json is its flag without the dashes, with "_" for
# "-", so a saved file maps back to flags one to one. Left out on purpose:
#   - secrets (--pat-token, --dns-api-token, the --caddy-storage-s3-*-key
#     flags, --secret-provider-env): node.json is not where secrets live;
#     load_saved_node_settings reads them back from the env files;
#   - what one run fetches or does (--version, the --*-url flags,
#     --build-from-source, --no-start, --cli-only, --config-only): a re-run
#     with no flags installs the latest release, which is how a node is
#     upgraded, and --no-start is only for a joiner's first install.
# Types: string; bool, a switch saved as true or false; auto, a switch whose
# default depends on other settings, saved as true or false only when a flag
# gave it and as "auto" otherwise, so a re-run derives it again. A --no-<flag>
# given now wins over a saved bool or auto setting, like <flag> itself.
NODE_SETTINGS=(
	DOMAIN:--domain:string
	PUBLIC_HOST:--public-host:string
	NODE_NAME:--node-name:string
	GITHUB_REPO:--github-repo:string
	INSTALL_PREFIX:--install-prefix:string
	IDLE_TIMEOUT_MIN:--idle-timeout-min:string
	DNS_PROVIDER:--dns-provider:string
	ACME_EMAIL:--acme-email:string
	ACME_CA:--acme-ca:string
	ACME_CA_ROOT:--acme-ca-root:string
	TLS_ISSUER:--tls-issuer:string
	LOCAL_MODE:--local:bool
	INGRESS_PROXY_ROUTING:--ingress-proxy-routing:auto
	WITH_GVISOR:--with-gvisor:bool
	RUNSC_PATH:--runsc-path:string
	WITH_CONTAINERD_ENGINE:--with-containerd-engine:bool
	BUILDKIT_ROOTLESS:--buildkit-rootless:bool
	PRIVILEGE_MODE:--privilege-mode:string
	WITH_ISOLATE:--with-isolate:bool
	WORKERD_PATH:--workerd-path:string
	WITH_FIRECRACKER:--with-firecracker:bool
	FIRECRACKER_BINARY_PATH_FLAG:--firecracker-binary-path:string
	FIRECRACKER_JAILER_PATH_FLAG:--firecracker-jailer-path:string
	FIRECRACKER_KERNEL_PATH_FLAG:--firecracker-kernel-path:string
	FIRECRACKER_TEMPLATE_ROTATION_INTERVAL:--firecracker-template-rotation-interval:string
	FIRECRACKER_TEMPLATE_MAX_AGE:--firecracker-template-max-age:string
	WITH_NVIDIA_GPU:--with-nvidia-gpu:bool
	WITH_AMD_GPU:--with-amd-gpu:bool
	CADDY_STORAGE_S3:--caddy-storage-s3:bool
	CADDY_STORAGE_S3_BUCKET:--caddy-storage-s3-bucket:string
	CADDY_STORAGE_S3_REGION:--caddy-storage-s3-region:string
	CADDY_STORAGE_S3_ENDPOINT:--caddy-storage-s3-endpoint:string
	CADDY_STORAGE_S3_PREFIX:--caddy-storage-s3-prefix:string
	PAT_SCOPE:--pat-scope:string
	L4_PROXY_PROTOCOL:--l4-proxy-protocol:bool
	LB_HEALTH_PORT:--lb-health-port:string
	KEY_CUSTODY:--key-custody:string
)

# flag_given reports whether this run was given flag $1 on its command line.
flag_given() {
	[[ "$GIVEN_FLAGS" == *" $1 "* ]]
}

# env_file_value prints KEY's value from an env file install.sh wrote
# (KEY=value lines; the value may hold "="), or nothing.
env_file_value() {
	[[ -r "$1" ]] || return 0
	awk -F= -v key="$2" '$1 == key { value = substr($0, length($1) + 2); found = 1 } END { if (found) print value }' "$1"
}

# detect_public_host prints this machine's first address, the default
# public host. macOS hostname has no -I; under pipefail the failed pipeline
# would exit the script silently, so it falls through to 127.0.0.1.
detect_public_host() {
	local host
	host="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
	echo "${host:-127.0.0.1}"
}

# json_string prints $1 as a JSON string. sed, not ${v//...}: how bash
# treats a backslash in a replacement changed in 5.2. A control character
# would need an escape the reader does not take, and it would break the env
# files anyway, so it fails the run.
json_string() {
	if [[ "$1" == *[[:cntrl:]]* ]]; then
		echo "Cannot save $2: its value holds a control character" >&2
		exit 1
	fi
	printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# json_unescape undoes json_string, one character at a time so an escaped
# backslash is never read as the start of the next escape.
json_unescape() {
	local in="$1" out="" c i
	for ((i = 0; i < ${#in}; i++)); do
		c="${in:i:1}"
		if [[ "$c" == '\' ]]; then
			i=$((i + 1))
			c="${in:i:1}"
			case "$c" in
			'"' | '\' | '/') ;;
			*)
				echo "$NODE_SETTINGS_FILE: unsupported escape \\$c; keep values free of control characters" >&2
				return 1
				;;
			esac
		fi
		out+="$c"
	done
	printf '%s' "$out"
}

# saved_setting stores one saved value as NODE_JSON_<key>.
saved_setting() {
	printf -v "NODE_JSON_$1" '%s' "$2"
}

# read_node_settings loads node.json into NODE_JSON_<key>. It takes the
# shape write_node_settings writes (and jq prints): one "key": value per
# line. Anything else fails the run, so a broken hand edit never silently
# drops a setting.
read_node_settings() {
	local line n=0 value
	local brace='^[[:space:]]*[{}]?[[:space:]]*$'
	local re='^[[:space:]]*"([a-z0-9_]+)"[[:space:]]*:[[:space:]]*("(([^"\\]|\\.)*)"|true|false|[0-9]+)[[:space:]]*,?[[:space:]]*$'
	while IFS= read -r line || [[ -n "$line" ]]; do
		n=$((n + 1))
		[[ "$line" =~ $brace ]] && continue
		if [[ ! "$line" =~ $re ]]; then
			echo "$NODE_SETTINGS_FILE line $n is not one \"key\": value setting. Fix it, or delete the file to read the settings back from $SANDBOXD_ENV_FILE." >&2
			exit 1
		fi
		value="${BASH_REMATCH[2]}"
		if [[ "$value" == \"* ]]; then
			value="$(json_unescape "${BASH_REMATCH[3]}")" || exit 1
		fi
		saved_setting "${BASH_REMATCH[1]}" "$value"
	done <"$NODE_SETTINGS_FILE"
	if [[ "${NODE_JSON_format:-}" != "1" ]]; then
		echo "$NODE_SETTINGS_FILE has format '${NODE_JSON_format:-}'; this install.sh reads format 1. Use the install.sh of the release that wrote it." >&2
		exit 1
	fi
}

# migrate_node_settings recovers the non-secret settings of a node installed
# before node.json existed, from the files those installs wrote: sandboxd.env
# and, in domain mode, /etc/default/caddy and the Caddyfile. A setting none
# of them records (--runsc-path, the GPU flags) stays at its default; those
# only install extra software, which a re-run leaves in place.
migrate_node_settings() {
	local env="$SANDBOXD_ENV_FILE" v
	echo "No $NODE_SETTINGS_FILE yet: reading this node's settings back from $env"
	saved_setting format 1
	saved_setting node_name "$(env_file_value "$env" SB_NODE_NAME)"
	saved_setting idle_timeout_min "$(env_file_value "$env" SB_IDLE_TIMEOUT_MIN)"
	v="$(env_file_value "$env" SB_TOOLBOX_BINARY_PATH)"
	[[ -n "$v" ]] && saved_setting install_prefix "$(dirname "$v")"
	# Only a --local install binds the API to loopback, and it writes none
	# of the settings below.
	if [[ "$(env_file_value "$env" SB_API_HOST)" == "127.0.0.1" ]]; then
		saved_setting local true
		return 0
	fi
	saved_setting domain "$(env_file_value "$env" SB_DOMAIN)"
	v="$(env_file_value "$env" SB_PUBLIC_HOST)"
	[[ "$v" == "$(detect_public_host)" ]] || saved_setting public_host "$v"
	saved_setting acme_ca "$(env_file_value "$env" SB_TLS_ACME_CA)"
	saved_setting acme_ca_root "$(env_file_value "$env" SB_TLS_ACME_CA_ROOT)"
	saved_setting tls_issuer "$(env_file_value "$env" SB_TLS_ISSUER)"
	saved_setting pat_scope "$(env_file_value "$env" SB_PAT_SCOPE)"
	[[ "$(env_file_value "$env" SB_INGRESS_PROXY_ROUTING)" == "true" ]] && saved_setting ingress_proxy_routing true
	[[ "$(env_file_value "$env" SB_L4_FALLBACK_PROXY_PROTOCOL)" == "true" ]] && saved_setting l4_proxy_protocol true
	[[ ",$(env_file_value "$env" SB_HOST_RUNTIMES)," == *,gvisor,* ]] && saved_setting with_gvisor true
	[[ "$(env_file_value "$env" SB_ENABLE_FIRECRACKER)" == "true" ]] && saved_setting with_firecracker true
	# A Firecracker path is the node's own choice only when it is not a
	# default: split writes all three out, with split's kernel folder.
	v="$(env_file_value "$env" SB_FIRECRACKER_BINARY)"
	[[ -z "$v" || "$v" == "$FIRECRACKER_BIN" ]] || saved_setting firecracker_binary_path "$v"
	v="$(env_file_value "$env" SB_JAILER_BINARY)"
	[[ -z "$v" || "$v" == "$JAILER_BIN" ]] || saved_setting firecracker_jailer_path "$v"
	v="$(env_file_value "$env" SB_FIRECRACKER_KERNEL)"
	[[ -z "$v" || "$v" == "$FIRECRACKER_KERNEL_PATH" || "$v" == "$SPLIT_FIRECRACKER_KERNEL_PATH" ]] || saved_setting firecracker_kernel_path "$v"
	saved_setting firecracker_template_rotation_interval "$(env_file_value "$env" SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL)"
	saved_setting firecracker_template_max_age "$(env_file_value "$env" SB_FIRECRACKER_TEMPLATE_MAX_AGE)"
	[[ "$(env_file_value "$env" SB_ENABLE_ISOLATE)" == "true" ]] && saved_setting with_isolate true
	saved_setting workerd_path "$(env_file_value "$env" SB_ISOLATE_WORKERD_PATH)"
	[[ "$(env_file_value "$env" SB_CONTAINER_ENGINE)" == "containerd" ]] && saved_setting with_containerd_engine true
	[[ "$(env_file_value "$env" SB_CONTAINERD_BUILDKIT_ROOTLESS)" == "true" ]] && saved_setting buildkit_rootless true
	[[ "$(env_file_value "$env" SB_PRIVILEGE_MODE)" == "split" ]] && saved_setting privilege_mode split
	[[ "$(env_file_value "$env" SB_CREDENTIAL_KEY_CUSTODY)" == "wrapped" ]] && saved_setting key_custody wrapped
	# Cloudflare is the only DNS provider install.sh supports, and it writes
	# the provider's token to /etc/default/caddy only when one is set.
	[[ -n "$(env_file_value "$CADDY_ENV_FILE" SB_DNS_API_TOKEN)" ]] && saved_setting dns_provider cloudflare
	v="$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_BUCKET)"
	if [[ -n "$v" ]]; then
		saved_setting caddy_storage_s3 true
		saved_setting caddy_storage_s3_bucket "$v"
		saved_setting caddy_storage_s3_region "$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_REGION)"
		saved_setting caddy_storage_s3_endpoint "$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_ENDPOINT)"
		saved_setting caddy_storage_s3_prefix "$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_PREFIX)"
	fi
	if [[ -r "$CADDYFILE_PATH" ]]; then
		saved_setting acme_email "$(awk '/^\temail / { sub(/^\temail /, ""); print; exit }' "$CADDYFILE_PATH")"
		# Dropping this listener would take the node out of its load
		# balancer, so it is recovered too.
		saved_setting lb_health_port "$(sed -n 's/^http:\/\/:\([0-9][0-9]*\) {$/\1/p' "$CADDYFILE_PATH" | head -n1)"
	fi
	return 0
}

# load_saved_node_settings applies the saved settings this run was not
# given a flag for, then reads back the secrets it was not given. macOS
# --local keeps its token in the LaunchAgent (reuse_darwin_pat_token) and has
# no /etc/sandboxd, so this is Linux only.
load_saved_node_settings() {
	[[ "$(uname -s)" == "Darwin" ]] && return 0
	if [[ -f "$NODE_SETTINGS_FILE" ]]; then
		if [[ ! -r "$NODE_SETTINGS_FILE" ]]; then
			echo "Cannot read $NODE_SETTINGS_FILE: run install.sh as root" >&2
			exit 1
		fi
		echo "Using the settings saved in $NODE_SETTINGS_FILE; flags given now win over them"
		read_node_settings
	elif [[ -f "$SANDBOXD_ENV_FILE" ]]; then
		migrate_node_settings
	fi
	local entry var flag kind key name value
	for entry in "${NODE_SETTINGS[@]}"; do
		IFS=: read -r var flag kind <<<"$entry"
		key="${flag#--}"
		key="${key//-/_}"
		name="NODE_JSON_$key"
		value="${!name-}"
		# Empty means "the default": every setting with a non-empty default
		# is always saved with its value.
		[[ -n "$value" ]] || continue
		flag_given "$flag" && continue
		[[ "$kind" != string ]] && flag_given "--no-${flag#--}" && continue
		[[ "$kind" == auto && "$value" == auto ]] && continue
		if [[ "$kind" != string && "$value" != true && "$value" != false ]]; then
			if [[ "$kind" == auto ]]; then
				echo "$NODE_SETTINGS_FILE: $key must be true, false or auto, got '$value'" >&2
			else
				echo "$NODE_SETTINGS_FILE: $key must be true or false, got '$value'" >&2
			fi
			exit 1
		fi
		printf -v "$var" '%s' "$value"
	done

	# Secrets. A re-run must never make a new PAT while one exists: every
	# client, and every peer in a cluster, holds the old one.
	if ! flag_given --pat-token; then
		value="$(env_file_value "$SANDBOXD_ENV_FILE" SB_PAT_TOKEN)"
		[[ -n "$value" ]] && PAT_TOKEN="$value"
	fi
	if [[ -n "$DNS_PROVIDER" ]] && ! flag_given --dns-api-token; then
		DNS_API_TOKEN="$(env_file_value "$CADDY_ENV_FILE" SB_DNS_API_TOKEN)"
	fi
	if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
		flag_given --caddy-storage-s3-access-key || CADDY_STORAGE_S3_ACCESS_KEY="$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_ACCESS_KEY)"
		flag_given --caddy-storage-s3-secret-key || CADDY_STORAGE_S3_SECRET_KEY="$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_SECRET_KEY)"
		flag_given --caddy-storage-s3-encryption-key || CADDY_STORAGE_S3_ENCRYPTION_KEY="$(env_file_value "$CADDY_ENV_FILE" SB_CADDY_S3_ENCRYPTION_KEY)"
	fi
	if [[ "$KEY_CUSTODY" == "wrapped" ]] && ! flag_given --secret-provider-env && [[ -r "$SANDBOXD_ENV_FILE" ]]; then
		SAVED_SECRET_PROVIDER_LINES="$(grep -E '^(SB_SECRET_[A-Z0-9_]+|AWS_REGION)=' "$SANDBOXD_ENV_FILE" || true)"
	fi
	return 0
}

# resolve_privilege_mode picks the privilege mode when neither
# --privilege-mode nor node.json named one (plans/security-gaps-m1-m4.md
# D22, T4): split is the default for a new node, and a node that exists
# keeps its mode. "Exists" is any sandboxd state on the machine: a node
# from before node.json, or one whose node.json predates the setting, runs
# what its sandboxd.env says (running_privilege_mode: none is single). On a
# machine with none, split where it can run, single elsewhere with the
# reason, so a default install never fails where single worked: Docker
# (split runs the containerd engine only, and install.sh's default engine
# is Docker, which keeps a Terraform node in single mode, whose bootstrap
# never passes --with-containerd-engine), --no-buildkit-rootless, a
# --version from before the signed helper, a uid split's user needs that
# another user has, and a release with no signed helper to download (one
# built without the signing key, or "latest" while that is still an older
# release). A --version that has the helper but predates split as the
# default (v0.7.8) gets that release's own default, single: its installer
# made every node single, and a node that joins a cluster on it installs
# it (resolve_join_version), so the cluster stays in one mode. Named, split
# runs on it. --local, --cli-only and macOS are single without a word: split
# never applies there. --cli-only comes first: it installs no node, so the
# mode of a node on the same machine is not its own (a split node's mode
# would have check_privilege_mode refuse --cli-only).
resolve_privilege_mode() {
	[[ -z "$PRIVILEGE_MODE" ]] || return 0
	if [[ "$CLI_ONLY" == "true" ]]; then
		PRIVILEGE_MODE="single"
		return 0
	fi
	if [[ -f "$SANDBOXD_ENV_FILE" || -f "$NODE_SETTINGS_FILE" || -e "$PRIVILEGE_SWITCH_BACK_MARKER" || -e /var/lib/sandboxd/state.db ]]; then
		PRIVILEGE_MODE="$(running_privilege_mode)"
		return 0
	fi
	if [[ "$LOCAL_MODE" == "true" || "$(uname -s)" != "Linux" ]]; then
		PRIVILEGE_MODE="single"
		return 0
	fi
	local why="" owner
	owner="$(getent passwd "$SANDBOXD_UID" 2>/dev/null | cut -d: -f1 || true)"
	if [[ "$WITH_CONTAINERD_ENGINE" != "true" ]]; then
		why="it runs on the containerd engine only (add --with-containerd-engine)"
	elif flag_given --no-buildkit-rootless; then
		why="it builds images with rootless BuildKit only (drop --no-buildkit-rootless)"
	elif release_predates "$VERSION" "$FIRST_ROOTD_RELEASE"; then
		why="release $VERSION has no root helper ($FIRST_ROOTD_RELEASE is the first release with one)"
	elif [[ -n "$owner" && "$owner" != "$SANDBOXD_USER" ]]; then
		why="uid $SANDBOXD_UID, which it runs sandboxd as, belongs to the user $owner"
	elif release_predates "$VERSION" "$FIRST_SPLIT_RELEASE"; then
		PRIVILEGE_MODE="single"
		echo "Privilege mode: single, release $VERSION's default for a new node. Split is the default from $FIRST_SPLIT_RELEASE; to run split on $VERSION, run with --privilege-mode split."
		return 0
	elif ! building_from_source && ! { resolve_release_urls && split_helper_published; }; then
		why="its release has no signed root helper to download ($(basename "${ROOTD_URL%%\?*}").sig)"
	fi
	if [[ -n "$why" ]]; then
		PRIVILEGE_MODE="single"
		echo "Privilege mode: single. Split, the default for a new node, cannot run here: $why."
		return 0
	fi
	PRIVILEGE_MODE="split"
	PRIVILEGE_MODE_DEFAULTED="true"
	echo "Privilege mode: split, the default for a new node: sandboxd runs with no rights, and a signed root helper does its root work. To keep the old mode, run with --privilege-mode single."
}

# building_from_source reports whether this run builds sandboxd from the
# checkout it runs in: --build-from-source, or the default (auto) with a
# go.mod here. Such a run installs the helper it builds, unsigned.
building_from_source() {
	[[ "$BUILD_FROM_SOURCE" == "true" || ("$BUILD_FROM_SOURCE" == "auto" && -f ./go.mod) ]]
}

# split_helper_published reports whether the release this run downloads
# ships the root helper's signature, which install_binaries needs for split.
# A release built without the signing key has none (release.yml sign-rootd).
# The source, then the mirror, with quick tries only: a missing file costs
# seconds, not curl's patient retries. The file is a few hundred bytes.
split_helper_published() {
	local sig dest mirror_path ok=1
	sig="${ROOTD_URL%/*}/$(basename "${ROOTD_URL%%\?*}").sig"
	dest="$(mktemp)"
	if fetch_source "$sig" "$dest" quick 2>/dev/null; then
		ok=0
	else
		mirror_path="$(release_mirror_path "$sig")"
		if [[ -n "$mirror_path" ]] && mirror_url_for "$mirror_path" && fetch_source "$MIRROR_URL" "$dest" quick 2>/dev/null; then
			ok=0
		fi
	fi
	rm -f "$dest"
	return "$ok"
}

# release_predates reports whether release tag $1 (vX.Y.Z, any suffix) is
# older than release tag $2. "latest", or anything that is not a release
# tag, is not.
release_predates() {
	local re='^v([0-9]+)\.([0-9]+)\.([0-9]+)'
	[[ "$1" =~ $re ]] || return 1
	local have=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}")
	[[ "$2" =~ $re ]] || return 1
	local want=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}") i
	for i in 0 1 2; do
		if ((10#${have[i]} < 10#${want[i]})); then
			return 0
		fi
		if ((10#${have[i]} > 10#${want[i]})); then
			return 1
		fi
	done
	return 1
}

# check_privilege_mode checks --privilege-mode once the flags and the saved
# settings are in (plans/security-gaps-m1-m4.md M1 PR 10). Split runs only
# what the root helper does: the containerd engine (Docker's socket is as
# good as root, and nothing gates it) and builds through rootless BuildKit
# alone (a root buildkitd writes into containerd past the helper's gate, so
# split turns --buildkit-rootless on). sandboxd refuses each of these at
# start too; refusing here stops a node that would never come up. V8
# isolates and Firecracker run through the helper (M1 PRs 9, 9b, 14 and
# 14b): it builds each V8 group's jail and runs workerd, and runs every VM
# through the jailer. Their split settings are isolate_environment's and
# firecracker_environment's; the guest kernel moves to a folder only root
# writes (SPLIT_FIRECRACKER_KERNEL_PATH).
check_privilege_mode() {
	case "$PRIVILEGE_MODE" in
	single | split) ;;
	*)
		echo "--privilege-mode must be single or split, got '$PRIVILEGE_MODE'" >&2
		exit 1
		;;
	esac
	[[ "$PRIVILEGE_MODE" == "split" ]] || return 0
	if [[ "$CLI_ONLY" == "true" || "$LOCAL_MODE" == "true" || "$(uname -s)" != "Linux" ]]; then
		echo "--privilege-mode split sets up a Linux server node; it does not work with --cli-only or --local (a local install runs Docker, whose socket is as good as root)" >&2
		exit 1
	fi
	if [[ "$WITH_CONTAINERD_ENGINE" != "true" ]]; then
		echo "--privilege-mode split needs --with-containerd-engine: Docker's socket is as good as root, and nothing gates it" >&2
		exit 1
	fi
	if flag_given --no-buildkit-rootless; then
		echo "--privilege-mode split builds images only with rootless BuildKit; drop --no-buildkit-rootless" >&2
		exit 1
	fi
	BUILDKIT_ROOTLESS="true"
	# A kernel path the node was given wins; the root helper checks at the
	# first VM that root alone can write its folder.
	[[ -n "$FIRECRACKER_KERNEL_PATH_FLAG" ]] || FIRECRACKER_KERNEL_PATH="$SPLIT_FIRECRACKER_KERNEL_PATH"
}

# clean_absolute_path reports whether $1 is an absolute path with no empty,
# "." or ".." part and no character outside [A-Za-z0-9/._+-]: the upgrader
# writes there as root and refuses any other path (nodeupgrade
# firecrackerSkip), and sandboxd.env holds it unquoted.
clean_absolute_path() {
	[[ "$1" =~ ^/[A-Za-z0-9._+-][A-Za-z0-9/._+-]*$ && "$1" != */ && "$1" != *//* ]] || return 1
	[[ "/$1/" != */./* && "/$1/" != */../* ]]
}

# check_firecracker_paths checks --firecracker-binary-path,
# --firecracker-jailer-path and --firecracker-kernel-path (given now or
# saved) and points the install at them. They are for a node that runs
# Firecracker: given without --with-firecracker they are refused, and a
# saved one is ignored while Firecracker is off. It runs before
# check_privilege_mode, which puts split's kernel in a folder of root's
# unless a path was given.
check_firecracker_paths() {
	local spec flag var value
	for spec in --firecracker-binary-path:FIRECRACKER_BINARY_PATH_FLAG \
		--firecracker-jailer-path:FIRECRACKER_JAILER_PATH_FLAG \
		--firecracker-kernel-path:FIRECRACKER_KERNEL_PATH_FLAG; do
		flag="${spec%%:*}"
		var="${spec#*:}"
		value="${!var}"
		[[ -n "$value" ]] || continue
		if [[ "$WITH_FIRECRACKER" != "true" ]]; then
			if flag_given "$flag"; then
				echo "$flag goes with --with-firecracker" >&2
				exit 1
			fi
			printf -v "$var" '%s' ""
			continue
		fi
		if ! clean_absolute_path "$value"; then
			echo "$flag must be a clean absolute path (letters, digits and /._+- only, no '.' or '..' part), got '$value'" >&2
			exit 1
		fi
		# In split sandboxd's user owns these folders and can leave a link
		# in them, which root would follow when it writes the file.
		if [[ "$PRIVILEGE_MODE" == "split" || "$(running_privilege_mode)" == "split" ]]; then
			case "$value" in
				/var/lib/sandboxd/* | /run/* | /etc/sandboxd/*)
					echo "$flag ($value) is in a folder sandboxd's user owns in privilege mode split; root installs this file, so give a path in a folder only root writes" >&2
					exit 1
					;;
			esac
		fi
	done
	[[ -z "$FIRECRACKER_BINARY_PATH_FLAG" ]] || FIRECRACKER_BIN="$FIRECRACKER_BINARY_PATH_FLAG"
	[[ -z "$FIRECRACKER_JAILER_PATH_FLAG" ]] || JAILER_BIN="$FIRECRACKER_JAILER_PATH_FLAG"
	[[ -z "$FIRECRACKER_KERNEL_PATH_FLAG" ]] || FIRECRACKER_KERNEL_PATH="$FIRECRACKER_KERNEL_PATH_FLAG"
	if [[ "$FIRECRACKER_BIN" == "$JAILER_BIN" || "$FIRECRACKER_BIN" == "$FIRECRACKER_KERNEL_PATH" || "$JAILER_BIN" == "$FIRECRACKER_KERNEL_PATH" ]]; then
		echo "--firecracker-binary-path, --firecracker-jailer-path and --firecracker-kernel-path must name three different files" >&2
		exit 1
	fi
}

# resolve_template_rotation checks --firecracker-template-rotation-interval
# and --firecracker-template-max-age, and gives a node that runs Firecracker
# for the first time the new-node values for any it was not given (#148).
# "For the first time" is this run turning Firecracker on where no earlier
# run did: a new node, or one that adds it. Such a node has no templates
# yet, so rotation starts no rebuilds. A node that ran Firecracker before
# keeps what it has, saved or not (no value is sandboxd's 0, no rotation),
# so an upgrade or a re-run never turns rotation on. A Terraform node gets
# them too, and Terraform's own values, in cluster.env, which systemd loads
# after sandboxd.env, win over them. Unlike the paths above, a saved value
# is kept while Firecracker is off: a node that turns it off and on again
# gets back the answer it had.
resolve_template_rotation() {
	local spec flag var value
	for spec in --firecracker-template-rotation-interval:FIRECRACKER_TEMPLATE_ROTATION_INTERVAL:NEW_NODE_TEMPLATE_ROTATION_INTERVAL \
		--firecracker-template-max-age:FIRECRACKER_TEMPLATE_MAX_AGE:NEW_NODE_TEMPLATE_MAX_AGE; do
		IFS=: read -r flag var value <<<"$spec"
		if flag_given "$flag" && [[ "$WITH_FIRECRACKER" != "true" ]]; then
			echo "$flag goes with --with-firecracker" >&2
			exit 1
		fi
		if [[ -z "${!var}" && "$WITH_FIRECRACKER" == "true" && "${NODE_JSON_with_firecracker:-}" != "true" ]]; then
			printf -v "$var" '%s' "${!value}"
		fi
		# sandboxd reads a value it cannot parse as 0 and says nothing, so a
		# typo would leave rotation off unnoticed. Go durations, no sign.
		if [[ -n "${!var}" && ! "${!var}" =~ ^(0|([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+)$ ]]; then
			echo "$flag must be a duration such as 24h, 720h or 90m, or 0 to turn rotation off (got '${!var}')" >&2
			exit 1
		fi
	done
}

# check_firecracker_switch_back refuses a given kernel path on a run that
# switches the node back from split to single. The switch back removes the
# kernel at single's path before it puts a fresh copy there
# (leave_split_mode), and a given path is the same in both modes, so the
# node's own kernel there would be lost.
check_firecracker_switch_back() {
	[[ "$WITH_FIRECRACKER" == "true" && -n "$FIRECRACKER_KERNEL_PATH_FLAG" && "$CONFIG_ONLY" != "true" ]] || return 0
	[[ "$PRIVILEGE_MODE" == "single" && "$(running_privilege_mode)" == "split" ]] || return 0
	echo "A switch back from privilege mode split puts the guest kernel at its default path, and --firecracker-kernel-path ($FIRECRACKER_KERNEL_PATH_FLAG) is saved for this node. Run the switch back with --firecracker-kernel-path \"\", then set the path again in a later run." >&2
	exit 1
}

# running_privilege_mode prints the privilege mode this node runs in now:
# SB_PRIVILEGE_MODE in sandboxd.env (none is single), or split while a
# switch back to single has not finished (PRIVILEGE_SWITCH_BACK_MARKER).
# sandboxd.env says single by then, but sandboxd's user may still own its
# folders, and the cleanup and the warning are still owed.
running_privilege_mode() {
	if [[ -e "$PRIVILEGE_SWITCH_BACK_MARKER" ]]; then
		echo split
		return 0
	fi
	local mode
	mode="$(env_file_value "$SANDBOXD_ENV_FILE" SB_PRIVILEGE_MODE)"
	echo "${mode:-single}"
}

# switching_back_to_single reports whether this run moves the node from
# privilege mode split back to single (setup_privilege_mode has set
# PREVIOUS_PRIVILEGE_MODE).
switching_back_to_single() {
	[[ "$PRIVILEGE_MODE" == "single" && "${PREVIOUS_PRIVILEGE_MODE:-}" == "split" ]]
}

# check_privilege_mode_change refuses a run that would leave a node's
# privilege mode half changed. --config-only never switches a mode: it
# restarts and moves nothing, and it reads the mode it renders as the
# mode the node runs (agent_may_own_folders), so rendering single on a
# split node would have root write in folders sandboxd's user owns, with no
# cleanup and no warning. And while a switch back to single is unfinished,
# only a full --privilege-mode single run may go on: it finishes it.
check_privilege_mode_change() {
	[[ "$CLI_ONLY" == "true" ]] && return 0
	if [[ -e "$PRIVILEGE_SWITCH_BACK_MARKER" ]] &&
		[[ "$CONFIG_ONLY" == "true" || "$LOCAL_MODE" == "true" || "$PRIVILEGE_MODE" != "single" ]]; then
		echo "A switch of this node back to privilege mode single did not finish. Run install.sh --privilege-mode single, with your other flags and without --config-only, to finish it first." >&2
		exit 1
	fi
	local running
	running="$(running_privilege_mode)"
	# A switch back keeps rootless BuildKit as split set it up until its
	# cleanup (leave_split_mode). Moving BuildKit to root in the same run
	# would change the node before the downloads; it is a run of its own.
	if [[ "$CONFIG_ONLY" != "true" && "$running" == "split" && "$PRIVILEGE_MODE" == "single" ]] && flag_given --no-buildkit-rootless; then
		echo "Switch this node back to privilege mode single first, then run install.sh again with --no-buildkit-rootless: one run does not do both." >&2
		exit 1
	fi
	[[ "$CONFIG_ONLY" == "true" ]] || return 0
	if [[ "$running" != "$PRIVILEGE_MODE" ]]; then
		echo "--config-only never changes a node's privilege mode: this node runs $running, and this run asks for $PRIVILEGE_MODE. Run install.sh --privilege-mode $PRIVILEGE_MODE without --config-only: a full run stops sandboxd, gives its files to the right owner and starts or stops the root helper." >&2
		exit 1
	fi
}

# secret_provider_lines prints the key-store settings write_environment
# appends for --key-custody wrapped: from --secret-provider-env when given,
# else the lines read back from the existing sandboxd.env.
secret_provider_lines() {
	if [[ -n "$SECRET_PROVIDER_ENV" ]]; then
		grep -E '^(SB_SECRET_[A-Z0-9_]+|AWS_REGION)=' "$SECRET_PROVIDER_ENV" || true
	elif [[ -n "$SAVED_SECRET_PROVIDER_LINES" ]]; then
		printf '%s\n' "$SAVED_SECRET_PROVIDER_LINES"
	fi
}

# node_setting_answer prints what node.json keeps for a setting: the answer,
# not what install.sh derived from it. A detected address or the default S3
# endpoint is left empty, so the next run derives it afresh.
node_setting_answer() {
	case "$1" in
	PUBLIC_HOST)
		[[ "$PUBLIC_HOST_DETECTED" == "true" ]] && return 0
		;;
	CADDY_STORAGE_S3_ENDPOINT)
		[[ "$CADDY_STORAGE_S3_ENDPOINT" == "s3.${CADDY_STORAGE_S3_REGION}.amazonaws.com" ]] && return 0
		;;
	INGRESS_PROXY_ROUTING)
		[[ "$INGRESS_PROXY_ROUTING_AUTO" == "true" ]] && return 0
		;;
	esac
	printf '%s' "${!1}"
}

# write_node_settings saves this run's settings to node.json, mode 0600 (it
# names the key store and buckets the node uses). It is replaced in one
# rename, so a run that dies mid-write leaves the old file.
write_node_settings() {
	local dir entry var flag kind key value tmp
	dir="$(dirname "$NODE_SETTINGS_FILE")"
	mkdir -p "$dir"
	tmp="$(mktemp "$dir/.node.json.XXXXXX")"
	{
		printf '{\n  "format": 1'
		for entry in "${NODE_SETTINGS[@]}"; do
			IFS=: read -r var flag kind <<<"$entry"
			key="${flag#--}"
			key="${key//-/_}"
			value="$(node_setting_answer "$var")"
			if [[ "$kind" == bool ]]; then
				[[ "$value" == "true" ]] || value="false"
			elif [[ "$kind" == auto ]]; then
				[[ "$value" == "true" || "$value" == "false" ]] || value='"auto"'
			else
				value="$(json_string "$value" "$flag")" || {
					rm -f "$tmp"
					exit 1
				}
			fi
			printf ',\n  "%s": %s' "$key" "$value"
		done
		printf '\n}\n'
	} >"$tmp"
	chmod 0600 "$tmp"
	mv -f "$tmp" "$NODE_SETTINGS_FILE"
}

# install_cli installs the aerolvm agent CLI alone
# (plans/mcp-server-and-agent-cli.md §5.8): the path for laptops and CI
# runners that drive a sandboxd running somewhere else.
install_cli() {
	local os
	local arch
	local dest
	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	case "$os" in
		linux|darwin) ;;
		*)
			echo "--cli-only supports Linux and macOS; on Windows download aerolvm_windows_<arch>.exe from the release page" >&2
			exit 1
			;;
	esac
	case "$(uname -m)" in
		x86_64|amd64) arch="amd64" ;;
		aarch64|arm64) arch="arm64" ;;
		*)
			echo "aerolvm is released for amd64 and arm64, not $(uname -m)" >&2
			exit 1
			;;
	esac

	dest="$INSTALL_PREFIX"
	if [[ "$INSTALL_PREFIX_EXPLICIT" != "true" && $EUID -ne 0 && ! -w "$dest" ]]; then
		# One user-level binary is not worth a sudo prompt.
		dest="$HOME/.local/bin"
	fi
	mkdir -p "$dest"

	# Unlike the server path, "auto" builds from source only inside this
	# repo: piping the installer into bash from some other Go project must
	# not try to build ./cmd/aerolvm there.
	if [[ "$BUILD_FROM_SOURCE" == "true" || ( "$BUILD_FROM_SOURCE" == "auto" && -z "$CLI_URL" && -f ./go.mod && -d ./cmd/aerolvm ) ]]; then
		CGO_ENABLED=0 go build -trimpath -o "$dest/aerolvm" ./cmd/aerolvm
	else
		local release_base
		local asset
		local tmp_dir
		release_base="https://github.com/${GITHUB_REPO}/releases"
		if [[ "$VERSION" == "latest" ]]; then
			CLI_URL="${CLI_URL:-${release_base}/latest/download/aerolvm_${os}_${arch}}"
			CHECKSUMS_URL="${CHECKSUMS_URL:-${release_base}/latest/download/checksums.txt}"
		else
			CLI_URL="${CLI_URL:-${release_base}/download/${VERSION}/aerolvm_${os}_${arch}}"
			CHECKSUMS_URL="${CHECKSUMS_URL:-${release_base}/download/${VERSION}/checksums.txt}"
		fi
		asset="$(basename "${CLI_URL%%\?*}")"
		tmp_dir="$(mktemp -d)"
		download_asset "$CLI_URL" "$tmp_dir/$asset"
		verify_downloads "$tmp_dir" "$asset"
		install -m 0755 "$tmp_dir/$asset" "$dest/aerolvm"
		rm -rf "$tmp_dir"
	fi

	echo "aerolvm installed: $dest/aerolvm"
	case ":$PATH:" in
		*":$dest:"*) ;;
		*) echo "Add $dest to your PATH to run it as aerolvm." ;;
	esac
	echo "Point it at a sandboxd: aerolvm login <api url>"
	echo "Add it to an MCP client: aerolvm mcp config claude-code"
}

# join_cluster_version asks the join server which build a new node installs
# (plans/kubectl-style-cluster-ops.md §6.5): GET /v1/join/cluster-info.
# TLS is not checked yet; the answer is, with a key only the token derives
# (HKDF, then HMAC over the CA and over the version and join URLs), so a man
# in the middle can't pick the build. Prints the version; fails with a
# message on any refusal. Without python3 it prints nothing and warns.
join_cluster_version() {
	if ! command -v python3 >/dev/null 2>&1; then
		echo "python3 not found: installing $VERSION without asking the cluster which version it runs" >&2
		return 0
	fi
	python3 - "$1" "$2" <<'PY'
import base64, hashlib, hmac, json, re, ssl, sys, urllib.error, urllib.parse, urllib.request
url, token = sys.argv[1].strip(), sys.argv[2].strip()
m = re.fullmatch(r"([a-z0-9]{6})\.([a-z0-9]{32})", token)
if not m:
    sys.exit("the join token must look like <6 chars>.<32 chars>, lowercase letters and digits")
tid, secret = m.group(1), m.group(2)
if "://" not in url:
    url = "https://" + url
u = urllib.parse.urlsplit(url)
if u.scheme != "https" or not u.hostname:
    sys.exit("the join URL %s must be https://<server>:7003" % url)
host = u.netloc if u.port else u.netloc + ":7003"
ctx = ssl._create_unverified_context()  # trust comes from the MACs below
try:
    with urllib.request.urlopen("https://%s/v1/join/cluster-info?token_id=%s" % (host, tid), context=ctx, timeout=20) as r:
        info = json.load(r)
except urllib.error.HTTPError as e:
    sys.exit("the join server refused the token (%d): %s; make a new one with: aerolvm join-command" % (e.code, e.read().decode(errors="replace").strip()))
except Exception as e:
    sys.exit("can't reach the join server %s: %s; open TCP 7003 to the servers" % (host, e))
def mac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()
key = mac(mac(("aerolvm-join:" + tid).encode(), secret.encode()), b"aerolvm join discovery v1\x01")
ca = info.get("ca_cert") or ""
signed = "\n".join(["aerolvm-cluster-info-v1", ca, info.get("cluster_id") or "", info.get("version") or "", ",".join(info.get("join_urls") or [])])
try:
    ok = hmac.compare_digest(mac(key, ca.encode()), base64.b64decode(info.get("mac") or "")) and \
        hmac.compare_digest(mac(key, signed.encode()), base64.b64decode(info.get("info_mac") or ""))
except Exception:
    ok = False
if not ok:
    sys.exit("the join server could not prove it knows the token: a wrong token, or not this cluster")
print(info.get("version") or "")
PY
}

# resolve_join_version sets VERSION to the cluster's build for `join`,
# unless the operator chose one (--version or --sandboxd-url).
resolve_join_version() {
	local url="" token="" arg prev=""
	for arg in ${NODE_COMMAND_ARGS[@]+"${NODE_COMMAND_ARGS[@]}"}; do
		case "$arg" in
			--token=*) token="${arg#--token=}"; prev=""; continue ;;
			-*) ;;
			*)
				if [[ "$prev" == "--token" ]]; then
					token="$arg"
				elif [[ -z "$url" && "$prev" != -* ]]; then
					url="$arg"
				fi
				;;
		esac
		prev="$arg"
	done
	if [[ -z "$url" || -z "$token" ]]; then
		echo "join needs the join URL and a token: install.sh join https://<server>:7003 --token <id.secret> (aerolvm join-command prints the whole line)" >&2
		exit 1
	fi
	if [[ "$PRINT_JOIN_VERSION" != "true" ]] && { [[ -n "$SANDBOXD_URL" ]] || flag_given --version; }; then
		return 0
	fi
	local want
	want="$(join_cluster_version "$url" "$token")" || exit 1
	if [[ "$PRINT_JOIN_VERSION" == "true" ]]; then
		echo "$want"
		exit 0
	fi
	[[ -n "$want" ]] || return 0
	if [[ ! "$want" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.+-][0-9A-Za-z.-]+)?$ ]]; then
		echo "the cluster runs $want, which is not a release this installer can download; pass --sandboxd-url, --toolboxd-url and --checksums-url for that build (before the word join)" >&2
		exit 1
	fi
	VERSION="$want"
	echo "The cluster runs $want; installing that version."
}

# check_node_command refuses init and join where they can't work, before
# anything on the machine changes.
check_node_command() {
	if [[ "$CLI_ONLY" == "true" || "$LOCAL_MODE" == "true" || "$CONFIG_ONLY" == "true" ]]; then
		echo "$NODE_COMMAND sets up a cluster node; it does not work with --cli-only, --local or --config-only" >&2
		exit 1
	fi
	if [[ "$NODE_COMMAND" == "join" ]]; then
		resolve_join_version
	fi
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "$NODE_COMMAND sets up a Linux cluster node; this is $(uname -s)" >&2
		exit 1
	fi
	# sandboxd init and join start sandboxd once the cluster's config and
	# keys are in place. Booted before that, as a lone node, it would make
	# a server key of its own.
	NO_START="true"
}

# run_node_command hands over to sandboxd init or join with the arguments
# after the word. A release older than the command can't run it.
run_node_command() {
	local bin="$INSTALL_PREFIX/sandboxd"
	if ! "$bin" version -o json 2>/dev/null | grep -q "\"$NODE_COMMAND\""; then
		echo "the sandboxd installed here ($("$bin" version 2>/dev/null | head -n1)) has no 'sandboxd $NODE_COMMAND'; install a newer release" >&2
		exit 1
	fi
	echo "Running sandboxd $NODE_COMMAND"
	exec "$bin" "$NODE_COMMAND" ${NODE_COMMAND_ARGS[@]+"${NODE_COMMAND_ARGS[@]}"}
}

while [[ $# -gt 0 ]]; do
	# init and join end the installer's options: everything after the word
	# belongs to sandboxd, so it is never parsed here.
	if [[ "$1" == "init" || "$1" == "join" ]]; then
		NODE_COMMAND="$1"
		shift
		NODE_COMMAND_ARGS=("$@")
		break
	fi
	# Every arm shifts its value away, so $1 here is always a flag.
	GIVEN_FLAGS+="$1 "
	case "$1" in
		--domain)
			DOMAIN="$2"
			shift 2
			;;
		--public-host)
			PUBLIC_HOST="$2"
			shift 2
			;;
		--pat-token)
			PAT_TOKEN="$2"
			PAT_TOKEN_EXPLICIT="true"
			shift 2
			;;
		--github-repo)
			GITHUB_REPO="$2"
			shift 2
			;;
		--version)
			VERSION="$2"
			shift 2
			;;
		--sandboxd-url)
			SANDBOXD_URL="$2"
			BUILD_FROM_SOURCE="false"
			shift 2
			;;
		--toolboxd-url)
			TOOLBOXD_URL="$2"
			BUILD_FROM_SOURCE="false"
			shift 2
			;;
		--checksums-url)
			CHECKSUMS_URL="$2"
			BUILD_FROM_SOURCE="false"
			shift 2
			;;
		--caddy-binary-url)
			CADDY_BINARY_URL="$2"
			CADDY_BINARY_URL_EXPLICIT="true"
			shift 2
			;;
		--allow-unpatched-caddy)
			ALLOW_UNPATCHED_CADDY="true"
			shift
			;;
		--install-prefix)
			INSTALL_PREFIX="$2"
			INSTALL_PREFIX_EXPLICIT="true"
			shift 2
			;;
		--idle-timeout-min)
			IDLE_TIMEOUT_MIN="$2"
			shift 2
			;;
		--build-from-source)
			BUILD_FROM_SOURCE="true"
			shift
			;;
		--download-mirror)
			DOWNLOAD_MIRROR="$2"
			shift 2
			;;
		--dns-provider)
			DNS_PROVIDER="$2"
			shift 2
			;;
		--dns-api-token)
			DNS_API_TOKEN="$2"
			shift 2
			;;
		--acme-email)
			ACME_EMAIL="$2"
			shift 2
			;;
		--acme-ca)
			ACME_CA="$2"
			shift 2
			;;
		--acme-ca-root)
			ACME_CA_ROOT="$2"
			shift 2
			;;
		--tls-issuer)
			TLS_ISSUER="$2"
			shift 2
			;;
		--with-gvisor)
			WITH_GVISOR="true"
			shift
			;;
		--with-containerd-engine)
			WITH_CONTAINERD_ENGINE="true"
			shift
			;;
		--buildkit-rootless)
			BUILDKIT_ROOTLESS="true"
			shift
			;;
		--no-buildkit-rootless)
			BUILDKIT_ROOTLESS="false"
			shift
			;;
		--privilege-mode)
			PRIVILEGE_MODE="$2"
			shift 2
			;;
		--runsc-path)
			RUNSC_PATH="$2"
			shift 2
			;;
		--with-isolate)
			WITH_ISOLATE="true"
			shift
			;;
		--with-firecracker)
			WITH_FIRECRACKER="true"
			shift
			;;
		--firecracker-binary-path)
			FIRECRACKER_BINARY_PATH_FLAG="$2"
			shift 2
			;;
		--firecracker-jailer-path)
			FIRECRACKER_JAILER_PATH_FLAG="$2"
			shift 2
			;;
		--firecracker-kernel-path)
			FIRECRACKER_KERNEL_PATH_FLAG="$2"
			shift 2
			;;
		--firecracker-template-rotation-interval)
			FIRECRACKER_TEMPLATE_ROTATION_INTERVAL="$2"
			shift 2
			;;
		--firecracker-template-max-age)
			FIRECRACKER_TEMPLATE_MAX_AGE="$2"
			shift 2
			;;
		--ingress-proxy-routing)
			INGRESS_PROXY_ROUTING="true"
			shift
			;;
		--no-ingress-proxy-routing)
			INGRESS_PROXY_ROUTING="false"
			shift
			;;
		--workerd-path)
			WORKERD_PATH="$2"
			shift 2
			;;
		--with-nvidia-gpu)
			WITH_NVIDIA_GPU="true"
			shift
			;;
		--with-amd-gpu)
			WITH_AMD_GPU="true"
			shift
			;;
		--local)
			LOCAL_MODE="true"
			shift
			;;
		--cli-only)
			CLI_ONLY="true"
			shift
			;;
		--cli-url)
			CLI_URL="$2"
			shift 2
			;;
		--node-name)
			NODE_NAME="$2"
			shift 2
			;;
		--caddy-storage-s3)
			CADDY_STORAGE_S3="true"
			shift
			;;
		--caddy-storage-s3-bucket)
			CADDY_STORAGE_S3_BUCKET="$2"
			shift 2
			;;
		--caddy-storage-s3-region)
			CADDY_STORAGE_S3_REGION="$2"
			shift 2
			;;
		--caddy-storage-s3-endpoint)
			CADDY_STORAGE_S3_ENDPOINT="$2"
			shift 2
			;;
		--caddy-storage-s3-prefix)
			CADDY_STORAGE_S3_PREFIX="$2"
			shift 2
			;;
		--caddy-storage-s3-access-key)
			CADDY_STORAGE_S3_ACCESS_KEY="$2"
			shift 2
			;;
		--caddy-storage-s3-secret-key)
			CADDY_STORAGE_S3_SECRET_KEY="$2"
			shift 2
			;;
		--caddy-storage-s3-encryption-key)
			CADDY_STORAGE_S3_ENCRYPTION_KEY="$2"
			shift 2
			;;
		--pat-scope)
			PAT_SCOPE="$2"
			shift 2
			;;
		--l4-proxy-protocol)
			L4_PROXY_PROTOCOL="true"
			shift
			;;
		--lb-health-port)
			LB_HEALTH_PORT="$2"
			shift 2
			;;
		--key-custody)
			KEY_CUSTODY="$2"
			shift 2
			;;
		--no-start)
			NO_START="true"
			shift
			;;
		--config-only)
			CONFIG_ONLY="true"
			shift
			;;
		--secret-provider-env)
			SECRET_PROVIDER_ENV="$2"
			shift 2
			;;
		--print-join-version)
			PRINT_JOIN_VERSION="true"
			shift
			;;
		--help)
			usage
			exit 0
			;;
		*)
			# The error goes after the long usage text: sandboxd host apply
			# reports only the end of this script's output.
			usage
			echo "Unknown argument: $1" >&2
			exit 1
			;;
	esac
done

# Before any check, so saved settings are checked exactly like flags. A
# --cli-only run installs no node and must not pick up a node's settings.
if [[ "$CLI_ONLY" != "true" ]]; then
	load_saved_node_settings
fi

if [[ "$PRINT_JOIN_VERSION" == "true" && "$NODE_COMMAND" != "join" ]]; then
	echo "--print-join-version goes with join: install.sh --print-join-version join <url> --token <id.secret>" >&2
	exit 1
fi
if [[ -n "$NODE_COMMAND" ]]; then
	check_node_command
fi

# --config-only re-renders a node that exists: it never makes a PAT, and with
# nothing saved there is nothing to re-render.
if [[ "$CONFIG_ONLY" == "true" ]]; then
	if [[ "$CLI_ONLY" == "true" || "$(uname -s)" != "Linux" ]]; then
		echo "--config-only re-renders a Linux node's configuration; it does not work with --cli-only or on $(uname -s)" >&2
		exit 1
	fi
	if [[ ! -f "$NODE_SETTINGS_FILE" && ! -f "$SANDBOXD_ENV_FILE" ]]; then
		echo "--config-only re-renders an installed node, and this one has neither $NODE_SETTINGS_FILE nor $SANDBOXD_ENV_FILE. Run install.sh without it first." >&2
		exit 1
	fi
	if [[ -z "$PAT_TOKEN" ]]; then
		echo "--config-only found no SB_PAT_TOKEN in $SANDBOXD_ENV_FILE and never makes a new one: every client holds the old one. Pass --pat-token." >&2
		exit 1
	fi
fi

# Firecracker is a runtime for a server node: --cli-only installs no daemon,
# and --local is the Docker-only developer install (macOS has no KVM at all).
# Refused before either branch runs, so neither half-installs it.
if [[ "$WITH_FIRECRACKER" == "true" && ("$CLI_ONLY" == "true" || "$LOCAL_MODE" == "true") ]]; then
	echo "--with-firecracker sets up a server node; it does not work with --cli-only or --local" >&2
	exit 1
fi
# The containerd engine is a server-node setting too: only the server path
# writes SB_CONTAINER_ENGINE=containerd and installs the CNI plugins, so with
# --local the flag used to be ignored and the node silently ran Docker.
if [[ "$WITH_CONTAINERD_ENGINE" == "true" && ("$CLI_ONLY" == "true" || "$LOCAL_MODE" == "true") ]]; then
	echo "--with-containerd-engine sets up a server node; it does not work with --cli-only or --local" >&2
	exit 1
fi
if [[ "$BUILDKIT_ROOTLESS" == "true" && ("$CLI_ONLY" == "true" || "$LOCAL_MODE" == "true") ]]; then
	echo "--buildkit-rootless sets up a server node's BuildKit; it does not work with --cli-only or --local" >&2
	exit 1
fi
# Release files from the mirror are checked against a checksums.txt from the
# same mirror, so only TLS keeps a network attacker from swapping both.
# Before resolve_privilege_mode: its default looks for the release's signed
# root helper, on the mirror too.
case "$DOWNLOAD_MIRROR" in
	"" | off) ;;
	https://*) DOWNLOAD_MIRROR="${DOWNLOAD_MIRROR%/}" ;;
	*)
		echo "--download-mirror (or AEROL_DOWNLOAD_MIRROR) must be an https:// URL, \"off\" or empty (got ${DOWNLOAD_MIRROR})" >&2
		exit 1
		;;
esac
resolve_privilege_mode
check_firecracker_paths
resolve_template_rotation
check_privilege_mode
check_privilege_mode_change
check_firecracker_switch_back

if [[ "$CLI_ONLY" == "true" ]]; then
	install_cli
	exit 0
fi

resolve_ingress_proxy_routing

if [[ "$NO_START" == "true" && "$LOCAL_MODE" == "true" ]]; then
	echo "--no-start is for a node cluster-join.sh will start; --local never joins a cluster" >&2
	exit 1
fi

case "$KEY_CUSTODY" in
	file) ;;
	wrapped)
		if [[ "$LOCAL_MODE" == "true" ]]; then
			echo "--key-custody wrapped is not supported with --local" >&2
			exit 1
		fi
		# A re-run may leave --secret-provider-env out: the settings are then
		# the ones the last run wrote to sandboxd.env.
		if [[ -n "$SECRET_PROVIDER_ENV" && ! -f "$SECRET_PROVIDER_ENV" ]] ||
			[[ -z "$SECRET_PROVIDER_ENV" && -z "$SAVED_SECRET_PROVIDER_LINES" ]]; then
			echo "--key-custody wrapped needs --secret-provider-env <file> with SB_SECRET_PROVIDER and its settings" >&2
			exit 1
		fi
		if ! grep -Eq '^SB_SECRET_PROVIDER=(awskms|vault|pkcs11)$' <<<"$(secret_provider_lines)"; then
			echo "${SECRET_PROVIDER_ENV:-$SANDBOXD_ENV_FILE} must set SB_SECRET_PROVIDER to awskms, vault or pkcs11" >&2
			exit 1
		fi
		;;
	*)
		echo "--key-custody must be file or wrapped (got $KEY_CUSTODY)" >&2
		exit 1
		;;
esac

if [[ -z "$PAT_TOKEN" ]]; then
	if command -v openssl >/dev/null 2>&1; then
		PAT_TOKEN="$(openssl rand -hex 24)"
	else
		echo "--pat-token is required when openssl is unavailable" >&2
		exit 1
	fi
fi

if [[ -z "$PUBLIC_HOST" ]]; then
	PUBLIC_HOST="$(detect_public_host)"
	PUBLIC_HOST_DETECTED="true"
fi

# Host path of the toolboxd binary bind-mounted into every sandbox.
TOOLBOX_BINARY_PATH="$INSTALL_PREFIX/toolboxd"
if [[ "$(uname -s)" == "Darwin" ]]; then
	if [[ "$INSTALL_PREFIX" == "/usr/local/bin" ]]; then
		INSTALL_PREFIX="$DARWIN_HOME/bin"
	fi
	TOOLBOX_BINARY_PATH="$DARWIN_HOME/toolbox/toolboxd"
fi

if [[ -n "$DNS_PROVIDER" ]]; then
	if [[ -z "$DOMAIN" ]]; then
		echo "--dns-provider requires --domain" >&2
		exit 1
	fi
	if [[ -z "$DNS_API_TOKEN" ]]; then
		echo "--dns-provider requires --dns-api-token" >&2
		exit 1
	fi
	case "$DNS_PROVIDER" in
		cloudflare)
			;;
		*)
			echo "Unsupported --dns-provider: $DNS_PROVIDER (currently supported: cloudflare)" >&2
			exit 1
			;;
	esac
fi

# Domain mode requires DNS-01 wildcard issuance. The previous HTTP-01
# on-demand fallback was removed because Caddy's `ask` endpoint accepts any
# subdomain under the configured domain — random probes can burn the Let's
# Encrypt 50-cert/week quota for the registered domain and DoS real sandbox
# provisioning. Operators who can't run DNS-01 should use --local (no TLS,
# 127.0.0.1 only) or omit --domain to fall back to IP/path mode.
# Certificates from an internal CA (plans/egress-domain-filtering.md §5.10
# PC-5): a private network can't reach Let's Encrypt. Checked here so a typo
# fails the install, not the first issuance.
case "$TLS_ISSUER" in
acme | internal) ;;
*)
	echo "--tls-issuer must be acme or internal, got '$TLS_ISSUER'." >&2
	exit 1
	;;
esac
if [[ "$TLS_ISSUER" != "acme" || -n "$ACME_CA" || -n "$ACME_CA_ROOT" ]] && [[ -z "$DOMAIN" ]]; then
	echo "--tls-issuer, --acme-ca and --acme-ca-root need --domain (there is no TLS without one)." >&2
	exit 1
fi
if [[ "$TLS_ISSUER" == "internal" && (-n "$ACME_CA" || -n "$ACME_CA_ROOT") ]]; then
	echo "--acme-ca and --acme-ca-root don't apply with --tls-issuer internal." >&2
	exit 1
fi
if [[ -n "$ACME_CA" && "$ACME_CA" != https://* ]]; then
	echo "--acme-ca must be an https ACME directory URL, got '$ACME_CA'." >&2
	exit 1
fi
if [[ -n "$ACME_CA_ROOT" && ("$ACME_CA_ROOT" != /* || ! -f "$ACME_CA_ROOT") ]]; then
	echo "--acme-ca-root must be an absolute path to an existing PEM file, got '$ACME_CA_ROOT'." >&2
	exit 1
fi

# Caddy's internal CA needs no DNS-01: it issues without a challenge.
if [[ -n "$DOMAIN" && -z "$DNS_PROVIDER" && "$TLS_ISSUER" != "internal" ]]; then
	echo "--domain requires --dns-provider and --dns-api-token (DNS-01 wildcard TLS)." >&2
	echo "HTTP-01 on-demand TLS is no longer supported because it exposes the" >&2
	echo "Let's Encrypt cert-issuance quota to arbitrary-subdomain probes." >&2
	echo "Re-run with --dns-provider cloudflare --dns-api-token <token>, or use --local." >&2
	exit 1
fi

# TLS-SNI multiplexing piggy-backs on the DNS-01 wildcard cert. With DNS-01
# in place ACME never needs :443, so caddy-l4 can own it and the regular
# Caddy HTTPS site moves to 127.0.0.1:8443. In IP/path mode (no --domain)
# there is no TLS at all and the multiplexer stays off.
if [[ -n "$DNS_PROVIDER" || (-n "$DOMAIN" && "$TLS_ISSUER" == "internal") ]]; then
	L4_TLS_LISTEN_DEFAULT=":443"
else
	L4_TLS_LISTEN_DEFAULT=""
fi

case "$PAT_SCOPE" in
any | host) ;;
*)
	echo "--pat-scope must be any or host, got '$PAT_SCOPE'." >&2
	exit 1
	;;
esac
# PROXY protocol rides caddy-l4's SNI fallback to the 8443 site, which only
# exists in domain mode.
if [[ "$L4_PROXY_PROTOCOL" == "true" && -z "$L4_TLS_LISTEN_DEFAULT" ]]; then
	echo "--l4-proxy-protocol requires domain mode (--domain with --dns-provider, or --tls-issuer internal)." >&2
	exit 1
fi
# The load-balancer health listener probes through caddy-l4 on :443, which
# only exists in domain mode. Its port must not be one this node already
# listens on, or Caddy fails to start and takes the API down with it.
if [[ -n "$LB_HEALTH_PORT" ]]; then
	if [[ -z "$L4_TLS_LISTEN_DEFAULT" ]]; then
		echo "--lb-health-port requires domain mode (--domain with --dns-provider, or --tls-issuer internal)." >&2
		exit 1
	fi
	if ! [[ "$LB_HEALTH_PORT" =~ ^[1-9][0-9]{3,4}$ ]] || ((LB_HEALTH_PORT > 65535)); then
		echo "--lb-health-port must be a port from 1024 to 65535, got '$LB_HEALTH_PORT'." >&2
		exit 1
	fi
	case "$LB_HEALTH_PORT" in
	2019 | 2220 | 7000 | 7001 | 7002 | 8443 | 21212 | 21215 | 53053)
		echo "--lb-health-port $LB_HEALTH_PORT is already used on this node (Caddy admin, SSH gateway, cluster, HTTPS site, API, host-port redirect or route DNS)." >&2
		exit 1
		;;
	esac
	if ((LB_HEALTH_PORT >= 22000 && LB_HEALTH_PORT <= 23000)); then
		echo "--lb-health-port $LB_HEALTH_PORT is inside the raw-TCP port pool (22000-23000)." >&2
		exit 1
	fi
fi

# Shared cert storage validation. The feature only makes sense alongside
# DNS-01 wildcard issuance — sharing has no benefit in IP/local mode (no
# TLS) and HTTP-01 isn't supported here anyway. Missing required values
# should fail at install time with a paste-able remediation, never at
# first cert-renewal hours/days later.
if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
	if [[ -z "$DOMAIN" || -z "$DNS_PROVIDER" ]]; then
		echo "--caddy-storage-s3 requires --domain and --dns-provider (DNS-01 wildcard TLS)." >&2
		echo "Shared cert storage only matters when there is a wildcard cert to share." >&2
		exit 1
	fi
	missing=()
	[[ -z "$CADDY_STORAGE_S3_BUCKET" ]] && missing+=("--caddy-storage-s3-bucket")
	[[ -z "$CADDY_STORAGE_S3_REGION" ]] && missing+=("--caddy-storage-s3-region")
	[[ -z "$CADDY_STORAGE_S3_ENCRYPTION_KEY" ]] && missing+=("--caddy-storage-s3-encryption-key")
	if [[ ${#missing[@]} -gt 0 ]]; then
		echo "--caddy-storage-s3 requires: ${missing[*]}" >&2
		echo "" >&2
		echo "Generate the encryption key ONCE for the whole cluster and reuse it on every node:" >&2
		echo "  openssl rand -base64 32" >&2
		echo "Losing the key means stored certs cannot be decrypted — keep it in a secrets manager." >&2
		exit 1
	fi
	if [[ -n "$CADDY_STORAGE_S3_ACCESS_KEY" && -z "$CADDY_STORAGE_S3_SECRET_KEY" ]] \
	   || [[ -z "$CADDY_STORAGE_S3_ACCESS_KEY" && -n "$CADDY_STORAGE_S3_SECRET_KEY" ]]; then
		echo "--caddy-storage-s3-access-key and --caddy-storage-s3-secret-key must be set together (or both omitted to use the default credential chain)." >&2
		exit 1
	fi
	# Default the S3 endpoint to the AWS regional host when none was passed.
	# The ss098/certmagic-s3 module wraps minio-go, which has no built-in AWS
	# default — an empty host fails immediately with "Endpoint: does not
	# follow ip address or domain name standards". The regional form works
	# for every region (us-east-1 included) and gives correct SigV4 region
	# inference inside minio-go.
	if [[ -z "$CADDY_STORAGE_S3_ENDPOINT" ]]; then
		CADDY_STORAGE_S3_ENDPOINT="s3.${CADDY_STORAGE_S3_REGION}.amazonaws.com"
	fi
fi

if [[ "$BUILD_FROM_SOURCE" == "auto" ]]; then
	if [[ -f ./go.mod ]]; then
		BUILD_FROM_SOURCE="true"
	else
		BUILD_FROM_SOURCE="false"
	fi
fi

if [[ "$BUILD_FROM_SOURCE" != "true" ]]; then
	resolve_release_urls
	if [[ -z "$SANDBOXD_URL" || -z "$TOOLBOXD_URL" ]]; then
		echo "download mode requires release asset URLs or a valid --github-repo/--version combination" >&2
		exit 1
	fi
fi

# ensure_docker installs and starts the Docker engine if it isn't already
# present. sandboxd's systemd unit hard-Requires docker.service, so this must
# run on every Linux install path — including --local, which otherwise skips
# install_packages entirely and leaves the daemon unable to start (the unit's
# Requires=docker.service can't be satisfied, so `enable --now` is a silent
# no-op: enabled but dead, no ExecStart, no journal). Idempotent.
ensure_docker() {
	if ! command -v docker >/dev/null 2>&1; then
		apt-get update
		apt-get install -y docker.io
		systemctl enable --now docker
	fi
}

# drop_caddy_apt_source removes the Cloudsmith apt source earlier installers
# added. While that repository answers 402, every apt-get update on the host
# fails with it in place, so re-running this installer (an upgrade) failed
# too. An apt upgrade from it would also replace the plugin build with stock
# Caddy, losing layer4.
drop_caddy_apt_source() {
	rm -f /etc/apt/sources.list.d/caddy-stable.list /usr/share/keyrings/caddy-stable-archive-keyring.gpg
}

# install_caddy_package installs the stock Caddy .deb from Caddy's GitHub
# release (or the mirror's copy), checked against the SHA-256 pinned in the
# download pins. It is the same package Cloudsmith served: its postinst
# creates the caddy user, and it ships caddy.service and /etc/caddy, which
# the rest of this installer builds on.
install_caddy_package() {
	local arch
	case "$(uname -m)" in
		x86_64|amd64)  arch="amd64" ;;
		aarch64|arm64) arch="arm64" ;;
		armv7l|armv7)  arch="armv7" ;;
		armv6l|armv6)  arch="armv6" ;;
		*)
			echo "No Caddy package for architecture $(uname -m)" >&2
			exit 1
			;;
	esac
	local asset="caddy_${CADDY_VERSION}_linux_${arch}.deb"
	local tmp_dir
	tmp_dir="$(mktemp -d)"
	if ! fetch_pinned "${tmp_dir}/${asset}" caddy "$asset"; then
		rm -rf "$tmp_dir"
		echo "Failed to download the Caddy ${CADDY_VERSION} package, or it failed its checksum; refusing to install it" >&2
		exit 1
	fi
	apt-get install -y "${tmp_dir}/${asset}"
	rm -rf "$tmp_dir"
}

# APT_UPDATED is "true" once this run has refreshed the apt package index,
# so install_mount_tools refreshes it only on the --local path, where
# install_packages (and its apt-get update) does not run.
APT_UPDATED="false"

# rpcbind_on_host is true when the rpcbind package is installed, or a unit
# of an rpcbind installed some other way is enabled.
rpcbind_on_host() {
	if [[ "$(dpkg-query -W -f='${Status}' rpcbind 2>/dev/null || true)" == "install ok installed" ]]; then
		return 0
	fi
	command -v systemctl >/dev/null 2>&1 || return 1
	systemctl is-enabled --quiet rpcbind.socket 2>/dev/null || systemctl is-enabled --quiet rpcbind.service 2>/dev/null
}

# install_mount_tools installs the programs that mount external storage and
# platform volumes. The mount runs on the host, not in the sandbox, so
# sandboxd needs them on its own PATH. Both Linux install paths call it:
# --local skips install_packages, and a local server used to fail every
# volume create with `exec: "mount-s3": executable file not found`. A tool
# that will not install costs only its own mount type, so nothing here fails
# the install.
install_mount_tools() {
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "Skipping the mount tools (fuse3, sshfs, nfs-common, rclone, mount-s3): Linux only" >&2
		return 0
	fi
	if ! command -v apt-get >/dev/null 2>&1; then
		echo "Warning: only apt-based distributions get the mount tools from this installer; install fuse3, sshfs, nfs-common, rclone and mount-s3 by hand for external storage and platform volumes" >&2
		return 0
	fi
	if [[ "${APT_UPDATED:-false}" != "true" ]]; then
		if apt-get update; then
			APT_UPDATED="true"
		else
			echo "Warning: apt-get update failed; installing the mount tools from the existing package index" >&2
		fi
	fi
	# nfs-common depends on rpcbind (the RPC portmapper), whose package
	# enables and starts it on port 111 on every address: a finding in any
	# port scan. The NFS client needs it only for an NFSv3 mount that locks,
	# and then mount.nfs starts rpc-statd.service, which Requires=
	# rpcbind.socket and so starts it on demand. So it is disabled, not
	# masked: a mask fails that start, and with it every such mount. A host
	# that had rpcbind before this run keeps it as it was; it may be in use.
	local rpcbind_before="false"
	if rpcbind_on_host; then
		rpcbind_before="true"
	fi
	# fuse3 is required by mountpoint-s3, sshfs, and rclone mount.
	# nfs-common provides mount.nfs. mountpoint-s3 ships as a .deb from AWS;
	# we attempt an apt install first and fall back to the AWS download.
	apt-get install -y fuse3 sshfs nfs-common rclone || true
	if [[ "$rpcbind_before" == "true" ]]; then
		echo "rpcbind was on this host before this run; leaving it as it is" >&2
	elif ! command -v systemctl >/dev/null 2>&1; then
		echo "Skipping the rpcbind disable: no systemctl on this host" >&2
	elif rpcbind_on_host; then
		systemctl disable --now rpcbind.socket rpcbind.service || \
			echo "Warning: could not disable rpcbind, so it may listen on port 111; run: systemctl disable --now rpcbind.socket rpcbind.service" >&2
	fi
	if ! command -v mount-s3 >/dev/null 2>&1; then
		local arch_suffix
		case "$(uname -m)" in
			x86_64|amd64) arch_suffix="x86_64" ;;
			aarch64|arm64) arch_suffix="arm64" ;;
			*) arch_suffix="" ;;
		esac
		if [[ -n "$arch_suffix" ]]; then
			local tmp_deb
			tmp_deb="$(mktemp --suffix=.deb)"
			if curl_download "https://s3.amazonaws.com/mountpoint-s3-release/latest/${arch_suffix}/mount-s3.deb" -o "$tmp_deb"; then
				apt-get install -y "$tmp_deb" || \
					echo "Warning: mountpoint-s3 install failed; s3 mounts will be unavailable until installed manually" >&2
			else
				echo "Warning: failed to download mountpoint-s3; s3 mounts will be unavailable until installed manually" >&2
			fi
			rm -f "$tmp_deb"
		fi
	fi
}

install_packages() {
	if command -v apt-get >/dev/null 2>&1; then
		drop_caddy_apt_source
		apt-get update
		APT_UPDATED="true"
		apt-get install -y build-essential ca-certificates curl gnupg lsb-release software-properties-common
		# Mount tooling for the host-managed external storage feature.
		install_mount_tools
		ensure_docker
		if ! command -v caddy >/dev/null 2>&1; then
			install_caddy_package
		fi
		if [[ "$BUILD_FROM_SOURCE" == "true" ]] && ! command -v go >/dev/null 2>&1; then
			apt-get install -y golang-go make
		fi
		# A source install builds Caddy with scripts/build-caddy.sh, which
		# applies caddymod/patches with git apply; a minimal image has no git.
		if [[ "$BUILD_FROM_SOURCE" == "true" ]] && ! command -v git >/dev/null 2>&1; then
			apt-get install -y git
		fi
	else
		echo "Only apt-based distributions are supported by this installer right now" >&2
		exit 1
	fi
}

# check_caddy_core_version refuses a Caddy whose core is not CADDY_VERSION.
# Only the build-service fallback needs it: a release's own Caddy is checked
# against that release's checksums.txt, and an older release may pin an older
# Caddy. The build service builds the newest Caddy whatever it is asked for,
# so after a Caddy release it serves a version no AerolVM release was tested
# with; refusing it is better than running it unseen.
check_caddy_core_version() {
	local binary="$1"
	local source_label="$2"
	local got
	got="$("$binary" version 2>/dev/null | awk '{print $1; exit}')"
	if [[ "$got" != "v${CADDY_VERSION}" ]]; then
		echo "${source_label} built Caddy ${got:-of an unknown version}, but this installer pins v${CADDY_VERSION}; refusing it." >&2
		echo "Retry when GitHub or the download mirror answers, or pass --caddy-binary-url with a v${CADDY_VERSION} build." >&2
		return 1
	fi
}

verify_custom_caddy_binary() {
	local tmp_binary="$1"
	local source_label="$2"
	shift 2
	local required_modules=("$@")

	if [[ ! -s "$tmp_binary" ]]; then
		echo "${source_label} returned an empty binary" >&2
		return 1
	fi

	if ! file "$tmp_binary" 2>/dev/null | grep -q ELF; then
		echo "${source_label} did not return an ELF binary; first bytes:" >&2
		head -c 200 "$tmp_binary" >&2 || true
		echo "" >&2
		return 1
	fi

	chmod +x "$tmp_binary"

	# Verify every requested module is actually compiled in. Without this the
	# Caddyfile / admin API calls we make later would fail at runtime with a
	# cryptic "loading module 'X'" error long after install.sh exits.
	local module
	local present
	present="$("$tmp_binary" list-modules 2>/dev/null || true)"
	for module in "${required_modules[@]}"; do
		if ! grep -q "^${module}\$" <<<"$present"; then
			echo "${source_label} does not include required module: ${module}" >&2
			echo "Modules present (filtered):" >&2
			grep -E "^(layer4|dns\.providers|caddy\.storage)" <<<"$present" >&2 || true
			return 1
		fi
	done
}

# warn_unpatched_caddy REASON prints the --allow-unpatched-caddy warning. The
# install prints it again at the end, below the summary, where it is seen.
UNPATCHED_CADDY_REASON=""
warn_unpatched_caddy() {
	UNPATCHED_CADDY_REASON="$1"
	{
		echo "################################################################"
		echo "WARNING: installing an UNPATCHED Caddy from Caddy's build service"
		echo "(--allow-unpatched-caddy), because ${UNPATCHED_CADDY_REASON}."
		echo "- It lacks AerolVM's Caddy patches: after Caddy refuses a"
		echo "  certificate reload, every TLS handshake can hang until Caddy"
		echo "  restarts."
		echo "- It lacks AerolVM's own plugin: sandboxd routes with Caddy's"
		echo "  stock lookup and logs a warning."
		echo "Run the installer again without --allow-unpatched-caddy once"
		echo "that is fixed, to put AerolVM's Caddy in its place."
		echo "################################################################"
	} >&2
}

install_custom_caddy() {
	# Replace the apt-installed Caddy binary with a custom build that includes
	# every plugin AerolVM needs. caddy-l4 is always required so sandboxes can
	# expose native TCP endpoints (Postgres, Redis, MySQL, etc.) via the
	# layer4 admin API. caddy-dns/$DNS_PROVIDER is added when --dns-provider
	# is set so DNS-01 wildcard TLS works.
	#
	# AerolVM's Caddy comes from the release (GitHub, then the mirror) or,
	# for a source install, from scripts/build-caddy.sh on the same
	# checkout. Caddy's build service is a last resort taken only with
	# --allow-unpatched-caddy: its Caddy lacks the patches in
	# caddymod/patches and AerolVM's own plugin, so without the flag the
	# install stops instead. If the service stalls at 0 bytes, bounded curl
	# timeouts fail bootstrap cleanly instead of leaving cloud-init running
	# forever.
	local provider="${1:-}"
	local arch_tag
	local arch_extra=""

	case "$(uname -m)" in
		x86_64|amd64)  arch_tag="amd64" ;;
		i686|i386)     arch_tag="386" ;;
		aarch64|arm64) arch_tag="arm64" ;;
		armv7l|armv7)  arch_tag="arm"; arch_extra="&arm=7" ;;
		armv6l|armv6)  arch_tag="arm"; arch_extra="&arm=6" ;;
		*)
			echo "Unsupported architecture for custom Caddy build: $(uname -m)" >&2
			exit 1
			;;
	esac

	local caddy_path
	caddy_path="$(command -v caddy 2>/dev/null || true)"
	if [[ -z "$caddy_path" ]]; then
		caddy_path="/usr/bin/caddy"
	fi

	local required_modules=("layer4" "layer4.handlers.proxy")
	if [[ -n "$provider" ]]; then
		required_modules+=("dns.providers.${provider}")
	fi
	if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
		# The ss098 module registers under caddy.storage.s3.
		required_modules+=("caddy.storage.s3")
	fi

	local tmp_binary unpatched_reason=""
	if [[ "$BUILD_FROM_SOURCE" == "true" && "$CADDY_BINARY_URL_EXPLICIT" != "true" ]]; then
		# The checkout's own Caddy: the same pins, patches and plugin as the
		# release built from it. Go is already here for make build.
		local build_dir
		build_dir="$(mktemp -d)"
		echo "Building AerolVM's Caddy from this checkout (scripts/build-caddy.sh)"
		if bash scripts/build-caddy.sh build --output "$build_dir/caddy" &&
			verify_custom_caddy_binary "$build_dir/caddy" "Caddy built from this checkout" "${required_modules[@]}"; then
			systemctl stop caddy >/dev/null 2>&1 || true
			install -m 0755 "$build_dir/caddy" "$caddy_path"
			rm -rf "$build_dir"
			return
		fi
		rm -rf "$build_dir"
		unpatched_reason="scripts/build-caddy.sh could not build Caddy from this checkout (its messages are above)"
	elif [[ -n "$CADDY_BINARY_URL" ]]; then
		local prebuilt_dir
		local prebuilt_asset
		prebuilt_dir="$(mktemp -d)"
		prebuilt_asset="$(basename "${CADDY_BINARY_URL%%\?*}")"
		tmp_binary="$prebuilt_dir/$prebuilt_asset"
		echo "Downloading prebuilt custom Caddy from ${CADDY_BINARY_URL}"
		# An AerolVM release URL, explicit or not, falls back to the
		# mirror's copy of the same release file.
		if fetch_with_fallback "$tmp_binary" "$(release_mirror_path "$CADDY_BINARY_URL")" "$CADDY_BINARY_URL"; then
			if [[ "$CADDY_BINARY_URL_EXPLICIT" != "true" ]] \
				&& ! verify_downloads "$prebuilt_dir" "$prebuilt_asset"; then
				rm -rf "$prebuilt_dir"
				echo "Prebuilt custom Caddy checksum verification failed" >&2
				exit 1
			fi
			if ! verify_custom_caddy_binary "$tmp_binary" "Prebuilt custom Caddy binary" "${required_modules[@]}"; then
				rm -rf "$prebuilt_dir"
				exit 1
			fi
			# Checked against the release's checksums.txt, so the upgrader
			# can be given its hash: it swaps Caddy, and restarts it, only
			# when the file changed.
			if [[ "$UPGRADER_HANDOFF" == "true" && "$CADDY_BINARY_URL_EXPLICIT" != "true" ]]; then
				handoff_add "$tmp_binary" "$prebuilt_asset" "$prebuilt_dir/checksums.txt" "$prebuilt_asset"
				rm -rf "$prebuilt_dir"
				return
			fi
			systemctl stop caddy >/dev/null 2>&1 || true
			install -m 0755 "$tmp_binary" "$caddy_path"
			rm -rf "$prebuilt_dir"
			return
		fi
		rm -rf "$prebuilt_dir"
		if [[ "$CADDY_BINARY_URL_EXPLICIT" == "true" ]]; then
			echo "Failed to install custom Caddy from explicit --caddy-binary-url: ${CADDY_BINARY_URL}" >&2
			exit 1
		fi
		unpatched_reason="the release's Caddy (${CADDY_BINARY_URL}) could not be downloaded from GitHub or the download mirror"
	else
		unpatched_reason="no release Caddy URL is set"
	fi
	if [[ "$ALLOW_UNPATCHED_CADDY" != "true" ]]; then
		echo "Cannot install AerolVM's Caddy: ${unpatched_reason}." >&2
		echo "Caddy's build service could build a Caddy instead, but it would lack AerolVM's Caddy patches (after Caddy refuses a certificate reload, every TLS handshake can hang until Caddy restarts) and AerolVM's own plugin." >&2
		echo "Fix the cause and run the installer again, or pass --allow-unpatched-caddy to use that Caddy for now." >&2
		exit 1
	fi
	warn_unpatched_caddy "$unpatched_reason"

	# Caddy build server accepts repeated &p= for additional modules, each
	# at the version after its @. It always builds the newest Caddy core: it
	# ignores a requested version (checked 2026-11-10), so the core is
	# checked after the download instead (check_caddy_core_version).
	local download_url="${CADDY_BUILD_URL_BASE}?os=linux&arch=${arch_tag}${arch_extra}&p=${CADDY_L4_MODULE}"
	if [[ "$provider" == "cloudflare" ]]; then
		download_url="${download_url}&p=${CADDY_DNS_CLOUDFLARE_MODULE}"
	elif [[ -n "$provider" ]]; then
		# Only Cloudflare is pinned: it is the only DNS plugin the release
		# build carries.
		download_url="${download_url}&p=github.com/caddy-dns/${provider}"
	fi
	# Shared cert storage adds the certmagic-s3 plugin so multiple ingress
	# nodes share one S3 object set and reuse the certs in it. The plugin
	# does not lock (its Lock does nothing), and no orchestration code lives
	# in install.sh.
	if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
		download_url="${download_url}&p=${CADDY_STORAGE_S3_MODULE}"
	fi

	tmp_binary="$(mktemp)"

	if ! curl_download "$download_url" -o "$tmp_binary"; then
		rm -f "$tmp_binary"
		echo "Failed to download custom Caddy build from ${download_url}" >&2
		exit 1
	fi

	if ! verify_custom_caddy_binary "$tmp_binary" "Caddy build server" "${required_modules[@]}" \
		|| ! check_caddy_core_version "$tmp_binary" "Caddy build server"; then
		rm -f "$tmp_binary"
		exit 1
	fi

	systemctl stop caddy >/dev/null 2>&1 || true
	install -m 0755 "$tmp_binary" "$caddy_path"
	rm -f "$tmp_binary"
}

install_binaries() {
	mkdir -p "$INSTALL_PREFIX" "$(dirname "$TOOLBOX_BINARY_PATH")"
	if [[ "$BUILD_FROM_SOURCE" == "true" ]]; then
		if [[ "$(uname -s)" == "Darwin" ]]; then
			# sandboxd runs on the Mac; toolboxd runs in Linux containers.
			local goarch
			goarch="$(detect_platform)"
			goarch="${goarch#*_}"
			make build-sandboxd
			GOOS=linux GOARCH="$goarch" make build-toolboxd
		else
			make build
		fi
		install -m 0755 ./bin/sandboxd "$INSTALL_PREFIX/sandboxd"
		install -m 0755 ./bin/toolboxd "$TOOLBOX_BINARY_PATH"
		if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
			install_root_helper_from_source
		fi
	else
		local tmp_dir
		local sandboxd_asset
		local toolboxd_asset

		tmp_dir="$(mktemp -d)"
		sandboxd_asset="$(basename "${SANDBOXD_URL%%\?*}")"
		toolboxd_asset="$(basename "${TOOLBOXD_URL%%\?*}")"

		download_asset "$SANDBOXD_URL" "$tmp_dir/$sandboxd_asset"
		download_asset "$TOOLBOXD_URL" "$tmp_dir/$toolboxd_asset"
		local rootd_assets=() a
		if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
			rootd_assets=("$(basename "${ROOTD_URL%%\?*}")")
			rootd_assets+=("${rootd_assets[0]}.manifest" "${rootd_assets[0]}.sig")
			for a in "${rootd_assets[@]}"; do
				if ! download_asset "${ROOTD_URL%/*}/$a" "$tmp_dir/$a"; then
					echo "--privilege-mode split: the release has no $a; it needs a release that ships the signed root helper" >&2
					if [[ "$PRIVILEGE_MODE_DEFAULTED" == "true" ]]; then
						echo "Split is the default for a new node. To install this release in the old mode, run again with --privilege-mode single." >&2
					fi
					exit 1
				fi
			done
		fi
		verify_downloads "$tmp_dir" "$sandboxd_asset" "$toolboxd_asset" ${rootd_assets[@]+"${rootd_assets[@]}"}
		if [[ ${#rootd_assets[@]} -gt 0 ]]; then
			# Before the hand-off moves sandboxd away: the new sandboxd checks
			# the helper's signature.
			install_root_helper "$tmp_dir/$sandboxd_asset" "$tmp_dir" "${rootd_assets[0]}"
		fi

		if [[ "$UPGRADER_HANDOFF" == "true" ]]; then
			# hand_off_to_upgrader installs them.
			handoff_add "$tmp_dir/$sandboxd_asset" "$sandboxd_asset" "$tmp_dir/checksums.txt" "$sandboxd_asset"
			handoff_add "$tmp_dir/$toolboxd_asset" "$toolboxd_asset" "$tmp_dir/checksums.txt" "$toolboxd_asset"
			rm -rf "$tmp_dir"
			return 0
		fi
		install -m 0755 "$tmp_dir/$sandboxd_asset" "$INSTALL_PREFIX/sandboxd"
		install -m 0755 "$tmp_dir/$toolboxd_asset" "$TOOLBOX_BINARY_PATH"
		rm -rf "$tmp_dir"
	fi
}

# mark_switch_back writes PRIVILEGE_SWITCH_BACK_MARKER on a switch back to
# single. The main flow calls it right before write_environment, after
# every download, so the marker is there from the moment sandboxd.env says
# single until leave_split_mode is done, and not before: a run that stops
# on a download leaves a split node that re-runs as split.
mark_switch_back() {
	switching_back_to_single || return 0
	printf '%s\n' "install.sh started to switch this node back to privilege mode single and has not finished. Run install.sh --privilege-mode single to finish it." >"$PRIVILEGE_SWITCH_BACK_MARKER"
}

write_environment() {
	mkdir -p /etc/sandboxd /var/lib/sandboxd /run/sandboxd
	chmod 0700 /var/lib/sandboxd /run/sandboxd
	# The mounts folder is inside /var/lib/sandboxd. When sandboxd's user owns
	# that folder (split, or a switch back from it: agent_may_own_folders,
	# written out here so this function stands alone) root makes nothing in
	# it: a link that user left would take root's chmod elsewhere. Split's
	# unit makes it as that user (split_sandboxd_unit), single's unit as root
	# once leave_split_mode has removed every link.
	if [[ "${PRIVILEGE_MODE:-single}" != "split" && "${PREVIOUS_PRIVILEGE_MODE:-${PRIVILEGE_MODE:-single}}" != "split" ]]; then
		mkdir -p /var/lib/sandboxd/mounts
		chmod 0700 /var/lib/sandboxd/mounts
	fi
	local route_dns_link_addr=""
	if [[ "$INGRESS_PROXY_ROUTING" == "true" ]]; then
		route_dns_link_addr="$ROUTE_DNS_LINK_ADDR"
	fi
	cat > /etc/sandboxd/sandboxd.env <<EOF
SB_PAT_TOKEN=$PAT_TOKEN
SB_NODE_NAME=$NODE_NAME
SB_API_HOST=0.0.0.0
SB_API_PORT=21212
SB_DOMAIN=$DOMAIN
SB_PUBLIC_HOST=$PUBLIC_HOST
SB_CADDY_ADMIN_URL=$CADDY_ADMIN_URL
SB_CADDY_SERVER_ID=srv0
SB_DB_PATH=/var/lib/sandboxd/state.db
SB_DOCKER_NETWORK=bridge
SB_TOOLBOX_BINARY_PATH=$INSTALL_PREFIX/toolboxd
SB_TOOLBOX_MOUNT_PATH=/usr/local/bin/toolboxd
SB_TOOLBOX_PORT=2280
SB_IDLE_TIMEOUT_MIN=$IDLE_TIMEOUT_MIN
SB_ENABLE_CADDY=true
SB_ENABLE_NETWORK_RULES=true
SB_MOUNTS_ROOT=/var/lib/sandboxd/mounts
SB_MOUNTS_CRED_DIR=/run/sandboxd
SB_MOUNT_WAIT_TIMEOUT=30s
SB_RECORDING_DIR=/var/lib/toolboxd/recordings
SB_RECORDING_RETENTION=168h
SB_SESSION_BUFFER_BYTES=1048576
SB_L4_PORT_RANGE_START=22000
SB_L4_PORT_RANGE_END=23000
# TLS-SNI multiplexing. In domain mode (--dns-provider required) we bind
# caddy-l4 to :443 by default; the Caddyfile above moves the regular HTTPS
# site to 127.0.0.1:8443 so they don't collide. ACME goes via DNS so :443
# isn't needed for issuance. In IP/path mode (no --domain) this stays
# empty and the layer4 multiplexer is never started.
SB_L4_TLS_LISTEN=$L4_TLS_LISTEN_DEFAULT
SB_INGRESS_PROXY_ROUTING=$INGRESS_PROXY_ROUTING
SB_ROUTE_DNS_ADDR=$ROUTE_DNS_ADDR
SB_ROUTE_DNS_LINK_ADDR=$route_dns_link_addr
SB_L4_TLS_FALLBACK=127.0.0.1:8443
EOF
	# The custom-domain certificate policy sandboxd installs follows the
	# same issuer as the Caddyfile (§5.10 PC-5).
	if [[ -n "$ACME_CA" ]]; then
		echo "SB_TLS_ACME_CA=$ACME_CA" >> /etc/sandboxd/sandboxd.env
	fi
	if [[ -n "$ACME_CA_ROOT" ]]; then
		echo "SB_TLS_ACME_CA_ROOT=$ACME_CA_ROOT" >> /etc/sandboxd/sandboxd.env
	fi
	if [[ "$TLS_ISSUER" != "acme" ]]; then
		echo "SB_TLS_ISSUER=$TLS_ISSUER" >> /etc/sandboxd/sandboxd.env
	fi
	# Written only when asked for, so a default install's env is unchanged.
	# write_caddyfile writes the matching Caddy half in the same run.
	if [[ "$PAT_SCOPE" == "host" ]]; then
		{
			echo "SB_PAT_SCOPE=host"
			echo "SB_PUBLIC_API_SOCKET=$PUBLIC_API_SOCKET"
		} >> /etc/sandboxd/sandboxd.env
	fi
	if [[ "$L4_PROXY_PROTOCOL" == "true" ]]; then
		echo "SB_L4_FALLBACK_PROXY_PROTOCOL=true" >> /etc/sandboxd/sandboxd.env
	fi
	# gVisor has no SB_ENABLE_* flag of its own: registering runsc in
	# /etc/docker/daemon.json lets a sandbox opt into runtime:"runsc", but
	# the daemon still defaults SB_HOST_RUNTIMES to {"docker"} and only
	# appends firecracker/wasm from their enable flags. In cluster mode that
	# means a --with-gvisor node never advertises "gvisor" to placement, so
	# every gVisor create is rejected with ErrNoPlacementTarget even though
	# runsc is installed. Advertise it explicitly here so the host the runsc
	# binary landed on also tells the cluster it can place gVisor sandboxes.
	if [[ "$WITH_GVISOR" == "true" ]]; then
		echo "SB_HOST_RUNTIMES=docker,gvisor" >> /etc/sandboxd/sandboxd.env
	fi
	if [[ "$WITH_FIRECRACKER" == "true" ]]; then
		firecracker_environment >> /etc/sandboxd/sandboxd.env
	fi
	# Isolate runtime (plans/isolate-runtime.md). SB_ENABLE_ISOLATE is enough
	# for advertisement — the daemon appends "isolate" to SupportedRuntimes
	# from the flag itself. SB_ISOLATE_WORKERD_PATH only needs writing when
	# the binary is somewhere other than the daemon's default.
	if [[ "$WITH_ISOLATE" == "true" ]]; then
		echo "SB_ENABLE_ISOLATE=true" >> /etc/sandboxd/sandboxd.env
		if [[ -n "${WORKERD_BIN_RESOLVED:-}" && "$WORKERD_BIN_RESOLVED" != "/usr/local/bin/workerd" ]]; then
			echo "SB_ISOLATE_WORKERD_PATH=$WORKERD_BIN_RESOLVED" >> /etc/sandboxd/sandboxd.env
		fi
		# The jail drops each workerd group process to a system user of its
		# own, which owns nothing and logs in nowhere (sandboxd refuses a
		# jail user with a login shell).
		ensure_isolate_user
		isolate_environment >> /etc/sandboxd/sandboxd.env
		install -d -m 0755 "$ISOLATE_JAIL_CHROOT_BASE"
	fi
	# Containerd engine is opt-in and dark by default (plans/containerd-engine.md).
	# Flipping SB_CONTAINER_ENGINE here does not remove dockerd; coexistence is
	# intentional during migration (engine column keeps old sandboxes driveable).
	if [[ "$WITH_CONTAINERD_ENGINE" == "true" ]]; then
		cat >> /etc/sandboxd/sandboxd.env <<'EOF'
SB_CONTAINER_ENGINE=containerd
SB_CONTAINERD_SOCKET=/run/containerd/containerd.sock
SB_CONTAINERD_NAMESPACE=aerolvm
SB_CONTAINERD_CNI_PLUGIN_DIR=/opt/cni/bin
SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED=true
EOF
	fi
	# Rootless BuildKit (plans/security-gaps-m1-m4.md PR 10b): builds go to
	# the rootless buildkitd, and sandboxd imports each one into containerd.
	# Defaulted: the env-file render tests run this function under set -u
	# without the flag parsing that sets it.
	if [[ "${BUILDKIT_ROOTLESS:-false}" == "true" ]]; then
		echo "SB_CONTAINERD_BUILDKIT_ROOTLESS=true" >> /etc/sandboxd/sandboxd.env
	fi
	if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
		split_environment >> /etc/sandboxd/sandboxd.env
	fi
	# The S3 audit witness (plans/open-audit-witness.md) is documented here and
	# never configured. It needs an Object Lock bucket, and the lock mode,
	# retention and IAM are the operator's decisions; in compliance mode nobody
	# can delete what the bucket holds until the lock ends, so an installer
	# that created one would leave an undeletable bucket nobody chose. The
	# lines are comments, so the daemon behaves exactly as before.
	cat >> /etc/sandboxd/sandboxd.env <<'EOF'

# S3 Object Lock audit witness: off while these lines stay commented out.
# Keeps each audit hash-chain head in a locked bucket off this server, so a
# later compromise cannot rewrite the audit history unnoticed. The bucket
# needs Object Lock, versioning, a default retention of at least
# SB_SECRET_AUDIT_RETENTION_DAYS (30), and a role that includes s3:ListBucket.
# sandboxd checks all of this at boot and refuses to start if one is missing.
# Recipe: setup/runbooks/secrets-and-audit.md, "S3 audit witness".
# SB_NODE_ID is required with a witness and must be unique among servers
# sharing the bucket; the default id, "standalone", is refused.
# Re-running install.sh rewrites this file, so keep a copy of these settings.
#SB_NODE_ID=
#SB_AUDIT_WITNESS_BACKEND=s3
#SB_AUDIT_WITNESS_S3_BUCKET=
#SB_AUDIT_WITNESS_S3_PREFIX=witness/
#SB_AUDIT_WITNESS_S3_REGION=
#SB_AUDIT_WITNESS_S3_ENDPOINT=
#SB_AUDIT_WITNESS_S3_PATH_STYLE=false
EOF
	if [[ "$KEY_CUSTODY" == "wrapped" ]]; then
		{
			echo "# Key custody (plans/customer-key-custody.md): the server key exists"
			echo "# only wrapped by the key store below; see sandboxd key status."
			# AWS_REGION too: the AWS KMS client needs it, and the SDK's
			# IMDS fallback turns a missing region into an opaque timeout.
			secret_provider_lines
			echo "SB_CREDENTIAL_KEY_CUSTODY=wrapped"
		} >> /etc/sandboxd/sandboxd.env
	fi
	chmod 0600 /etc/sandboxd/sandboxd.env
}

# prepare_key_custody wraps a plaintext server key left by an earlier
# install, so the daemon (which refuses wrapped custody while a plaintext
# key file exists) starts. A fresh install has no key: the first boot
# generates it and writes only the wrapped file.
prepare_key_custody() {
	[[ "$KEY_CUSTODY" == "wrapped" ]] || return 0
	local plain=/var/lib/sandboxd/credential_encryption.key
	local wrapped=/var/lib/sandboxd/credential_encryption.key.wrapped
	if agent_may_own_folders; then
		prepare_key_custody_as_agent "$plain" "$wrapped"
		return 0
	fi
	if [[ -f "$plain" && ! -f "$wrapped" ]]; then
		echo "Wrapping the existing server key at $plain"
		"$INSTALL_PREFIX/sandboxd" key wrap --env-file /etc/sandboxd/sandboxd.env
		# Not a secure delete; `sandboxd key status` reports the migration
		# until `sandboxd key ack-migration`.
		rm -f "$plain"
	elif [[ -f "$plain" && -f "$wrapped" ]]; then
		"$INSTALL_PREFIX/sandboxd" key verify --env-file /etc/sandboxd/sandboxd.env
		rm -f "$plain"
	fi
}

# prepare_key_custody_as_agent is prepare_key_custody on a node whose key
# files are sandboxd's user's (agent_may_own_folders): that user looks at,
# wraps and removes them, so a link left in its folder leads only where it
# could read and write anyway. It reaches the key store as sandboxd does at
# every start. sandboxd.env is root's, so root opens it and hands it over on
# stdin.
prepare_key_custody_as_agent() {
	local plain="$1" wrapped="$2"
	if runuser -u "$SANDBOXD_USER" -- test -f "$plain" && ! runuser -u "$SANDBOXD_USER" -- test -f "$wrapped"; then
		echo "Wrapping the existing server key at $plain, as $SANDBOXD_USER"
		runuser -u "$SANDBOXD_USER" -- "$INSTALL_PREFIX/sandboxd" key wrap --env-file /dev/stdin </etc/sandboxd/sandboxd.env
		runuser -u "$SANDBOXD_USER" -- rm -f "$plain"
	elif runuser -u "$SANDBOXD_USER" -- test -f "$plain" && runuser -u "$SANDBOXD_USER" -- test -f "$wrapped"; then
		runuser -u "$SANDBOXD_USER" -- "$INSTALL_PREFIX/sandboxd" key verify --env-file /dev/stdin </etc/sandboxd/sandboxd.env
		runuser -u "$SANDBOXD_USER" -- rm -f "$plain"
	fi
}

write_caddyfile() {
	mkdir -p /etc/caddy
	if [[ -z "$DOMAIN" ]]; then
		cat > /etc/caddy/Caddyfile <<EOF
{
	admin $CADDY_ADMIN_LISTEN
}

:80 {
	respond "Sandbox not found" 404
}
EOF
		return
	fi

	# Domain mode: DNS-01 wildcard issuance is the only supported path
	# (HTTP-01 on-demand was removed because the per-subdomain ask endpoint
	# could be abused to burn the Let's Encrypt 50-cert/week quota — argument
	# parsing has already required --dns-provider whenever --domain is set).
	#
	# Caddy issues exactly two certs that are renewed automatically:
	#   - one for $DOMAIN
	#   - one for *.$DOMAIN  (covers every sandbox subdomain forever)
	# {env.SB_DNS_API_TOKEN} is read from /etc/default/caddy.
	#
	# TLS-SNI multiplexing is on by default. caddy-l4 owns :443, peeks at the
	# ClientHello SNI, routes per-sandbox subdomains directly to the sandbox
	# container, and forwards unmatched SNI (the API host itself, stray
	# probes) to the Caddy HTTPS listener on 127.0.0.1:8443. Two implications:
	#   - The HTTPS sites below bind 127.0.0.1:8443, NOT :443. caddy-l4 gets
	#     :443, sandboxd writes the L4 server config via the admin API on
	#     first L4 expose call.
	#   - DNS-01 means we don't need :443 free for ACME (validation goes
	#     through DNS), so handing :443 to caddy-l4 is safe.
	#
	# Shared cert storage: when --caddy-storage-s3 is set, we inject a
	# `storage s3` directive so every node points at the same bucket. A node
	# that finds a valid cert there uses it instead of ordering one.
	# certmagic-s3 takes no lock, so two nodes can still both order.
	# Optional lines (host, access_id/secret_key) are emitted only when
	# the operator supplied a value — empty strings would otherwise
	# override the AWS default credential chain / endpoint.
	# ACME account email lives in the global block. Without it Caddy creates
	# an anonymous LE account and operators get no advance notice of
	# expiring / revoked / rate-limited certs. Empty string omits the line
	# entirely (preserves prior behavior for installs that don't pass one).
	local email_line=""
	if [[ -n "$ACME_EMAIL" ]]; then
		email_line=$'\n\temail '"$ACME_EMAIL"
	fi
	# An internal ACME CA (--acme-ca) issues the wildcard certificates as
	# well as custom domains; sandboxd sets the same CA on the on-demand
	# policy it installs (SB_TLS_ACME_CA). --tls-issuer internal skips ACME.
	if [[ -n "$ACME_CA" ]]; then
		email_line+=$'\n\tacme_ca '"$ACME_CA"
	fi
	if [[ -n "$ACME_CA_ROOT" ]]; then
		email_line+=$'\n\tacme_ca_root '"$ACME_CA_ROOT"
	fi
	local tls_block=$'\ttls {\n\t\tdns '"$DNS_PROVIDER"$' {env.SB_DNS_API_TOKEN}\n\t}'
	if [[ "$TLS_ISSUER" == "internal" ]]; then
		tls_block=$'\ttls internal'
	fi
	local storage_block=""
	if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
		storage_block=$'\n\tstorage s3 {'
		# host is always emitted: certmagic-s3 / minio-go reject an empty
		# endpoint. CADDY_STORAGE_S3_ENDPOINT was defaulted upstream to
		# s3.<region>.amazonaws.com when the operator didn't pass one.
		storage_block+=$'\n\t\thost {env.SB_CADDY_S3_ENDPOINT}'
		storage_block+=$'\n\t\tbucket {env.SB_CADDY_S3_BUCKET}'
		storage_block+=$'\n\t\tprefix {env.SB_CADDY_S3_PREFIX}'
		if [[ -n "$CADDY_STORAGE_S3_ACCESS_KEY" ]]; then
			storage_block+=$'\n\t\taccess_id {env.SB_CADDY_S3_ACCESS_KEY}'
			storage_block+=$'\n\t\tsecret_key {env.SB_CADDY_S3_SECRET_KEY}'
		else
			# No static creds → fall back to the AWS default credential
			# chain (EC2 instance role, IRSA, env vars, ~/.aws/credentials).
			# Without this line certmagic-s3 refuses to start with
			# "access_id is empty and use_iam_provider is false".
			storage_block+=$'\n\t\tuse_iam_provider true'
		fi
		storage_block+=$'\n\t\tencryption_key {env.SB_CADDY_S3_ENCRYPTION_KEY}'
		storage_block+=$'\n\t}'
	fi
	# --pat-scope host: Caddy reaches sandboxd on the public socket, where
	# every request is public, instead of on 127.0.0.1:21212, where a
	# loopback peer may present the operator token.
	local api_upstream="127.0.0.1:21212"
	if [[ "$PAT_SCOPE" == "host" ]]; then
		api_upstream="unix/${PUBLIC_API_SOCKET}"
	fi
	# --l4-proxy-protocol: the 8443 server accepts the PROXY v2 header
	# caddy-l4's fallback sends (only from 127.0.0.1; a connection with no
	# header is still accepted, so this half can land first), and the API
	# proxy stamps the client address it learned. {remote_host} replaces
	# whatever the client sent in that header, so it cannot be forged.
	local servers_block=""
	local client_ip_line=""
	if [[ "$L4_PROXY_PROTOCOL" == "true" ]]; then
		servers_block=$'\n\tservers 127.0.0.1:8443 {\n\t\tlistener_wrappers {\n\t\t\tproxy_protocol {\n\t\t\t\tallow 127.0.0.1/32\n\t\t\t}\n\t\t\ttls\n\t\t}\n\t}'
		client_ip_line=$'\n\t\t\theader_up X-AerolVM-Client-IP {remote_host}'
	fi
	cat > /etc/caddy/Caddyfile <<EOF
{
	admin $CADDY_ADMIN_LISTEN${email_line}
	# caddy-l4 owns :443; the HTTPS sites below run on 127.0.0.1:8443 and
	# only receive traffic forwarded from caddy-l4's SNI fallback route.
	# Disable Caddy's auto-managed :80 -> :443 redirect since :443 isn't ours.
	auto_https disable_redirects${storage_block}${servers_block}
}

https://$DOMAIN:8443 {
	bind 127.0.0.1
${tls_block}
	@api path /health /ready /v1 /v1/* /daytona /daytona/* /e2b /e2b/* /runloop /runloop/* /mcp /ui /ui/* /.well-known/aerolvm-auth /.well-known/oauth-protected-resource* /.well-known/openid-configuration /.well-known/jwks.json
	handle @api {
		# stream_close_delay: every admin-API change reloads Caddy, and a
		# reload closes each WebSocket this proxy carries (exec streams,
		# aerolvm shell, session attach) with code 1001 unless a delay is set
		# (#712). A stream that outlives a reload keeps the old config in
		# memory until it closes or the delay ends. pkg/caddy sets the same
		# value on the routes sandboxd writes.
		reverse_proxy ${api_upstream} {
			stream_close_delay 10m${client_ip_line}
		}
	}
	handle {
		respond "Sandbox API not found" 404
	}
}

https://*.$DOMAIN:8443 {
	bind 127.0.0.1
${tls_block}
	# close: caddy-l4 picks a backend once per TCP connection, so a client
	# that connected before its sandbox's route existed would otherwise keep
	# reusing a connection pinned to this 404. Closing makes its next attempt
	# dial again and be routed afresh.
	respond "Sandbox not found" 404 {
		close
	}
}
EOF
	if [[ -n "$LB_HEALTH_PORT" ]]; then
		cat >> /etc/caddy/Caddyfile <<EOF

# Load-balancer health listener (--lb-health-port). Plain HTTP, so keep the
# port closed to everything but the balancer (Terraform opens it to the
# balancer's security group only). GET /health walks the path a client
# takes: caddy-l4 on :443, its SNI fallback, the HTTPS API site and
# sandboxd. Any of them down answers 502, and the balancer stops sending
# this node new connections. Bound to every address: Caddy numbers its
# servers by sorted listen address, so ":${LB_HEALTH_PORT}" sorts after
# "127.0.0.1:8443" and the API site stays srv0, where sandboxd writes routes.
http://:${LB_HEALTH_PORT} {
	handle /health {
		reverse_proxy https://127.0.0.1:443 {
			# The balancer's probe carries its own address as Host and no
			# SNI. Send the API site's name in both, or the probe matches
			# no site and Caddy answers an empty 200 with sandboxd down.
			header_up Host ${DOMAIN}
			# Required on every reverse_proxy here; the probe holds no stream.
			stream_close_delay 10m
			transport http {
				tls_server_name ${DOMAIN}
				# A loopback hop to this same Caddy: the probe checks that
				# the handshake works (certificate loaded), not who answers.
				tls_insecure_skip_verify
			}
		}
	}
	handle {
		respond 404
	}
}
EOF
	fi
}

write_caddy_env() {
	if [[ -z "$DNS_PROVIDER" && "$CADDY_STORAGE_S3" != "true" ]]; then
		return
	fi
	# The stock Caddy debian unit does NOT load
	# /etc/default/caddy as an EnvironmentFile, so writing it alone is not
	# enough. write_caddy_systemd_dropin() installs a drop-in that wires it
	# in. 0600 root:root is fine — Caddy receives the value via process env.
	{
		echo "# Managed by AerolVM install.sh."
		echo "# Read by Caddy via {env.NAME} substitution in /etc/caddy/Caddyfile."
		if [[ -n "$DNS_PROVIDER" ]]; then
			echo "SB_DNS_API_TOKEN=$DNS_API_TOKEN"
		fi
		if [[ "$CADDY_STORAGE_S3" == "true" ]]; then
			# certmagic-s3 reads these via the {env.NAME} substitutions
			# emitted by write_caddyfile. Encryption key MUST match every
			# other node — losing it means the bucket's cert objects are
			# unreadable. See setup/multi-node-cert-sharing.md.
			echo "SB_CADDY_S3_BUCKET=$CADDY_STORAGE_S3_BUCKET"
			echo "SB_CADDY_S3_REGION=$CADDY_STORAGE_S3_REGION"
			echo "SB_CADDY_S3_ENDPOINT=$CADDY_STORAGE_S3_ENDPOINT"
			echo "SB_CADDY_S3_PREFIX=$CADDY_STORAGE_S3_PREFIX"
			# AWS_REGION lets minio-go (inside certmagic-s3) sign SigV4
			# with the correct region. The endpoint host alone isn't
			# enough — minio-go infers signing region from this env var.
			echo "AWS_REGION=$CADDY_STORAGE_S3_REGION"
			if [[ -n "$CADDY_STORAGE_S3_ACCESS_KEY" ]]; then
				echo "SB_CADDY_S3_ACCESS_KEY=$CADDY_STORAGE_S3_ACCESS_KEY"
				echo "SB_CADDY_S3_SECRET_KEY=$CADDY_STORAGE_S3_SECRET_KEY"
				# Also expose under the canonical AWS SDK names so the
				# default credential chain inside certmagic-s3 picks them
				# up even when the Caddyfile lines are omitted.
				echo "AWS_ACCESS_KEY_ID=$CADDY_STORAGE_S3_ACCESS_KEY"
				echo "AWS_SECRET_ACCESS_KEY=$CADDY_STORAGE_S3_SECRET_KEY"
			fi
			echo "SB_CADDY_S3_ENCRYPTION_KEY=$CADDY_STORAGE_S3_ENCRYPTION_KEY"
		fi
	} > /etc/default/caddy
	chmod 0600 /etc/default/caddy
	chown root:root /etc/default/caddy
}

# write_route_dns_resolver routes the ingress zone (and ONLY that zone) to the
# sandboxd route responder. The release Caddy's aerolvm_route layer4 handler
# asks the responder itself (#1997), but a Caddy without it (one from Caddy's
# build service, --allow-unpatched-caddy) dials "{sni}.rt.internal" through
# the system resolver. sandboxd then refuses SB_INGRESS_PROXY_ROUTING at boot
# if this routing is missing (routedns.ProbeName), so a half-configured node
# stays on the per-sandbox route path.
#
# WHY a dedicated dummy link, not a resolved.conf.d drop-in: DNS servers in
# resolved's GLOBAL section serve every name, and Domains=~rt.internal there
# does not restrict them. The responder then answered general lookups, and
# Caddy's ACME zone detection broke ("expected 1 zone, got 0"), so no cert
# issued (found live on cluster-3-mixed-routing). Per-link DNS with
# DNSDefaultRoute=false is used ONLY for the link's routing domains.
#
# The link needs an address and no IPv6 autoconf, or networkd leaves it in
# "configuring" and resolved ignores its DNS settings. Requires
# systemd-networkd and systemd >= 249 (ActivationPolicy, DNS=ip:port).
#
# WHY the DNS server is the link's own address, not the loopback responder:
# resolved pins its socket for a link's DNS server to that link
# (IP_UNICAST_IF), so a UDP query to 127.0.0.1 leaves through the dummy link
# and is dropped. resolved then stalls every lookup for about 20s while it
# falls back to TCP, and it re-probes UDP every few minutes and stalls again.
# Each stall failed new connections through the ingress with EOF
# (cluster-bank-flagship UC-171, 2026-11-01). A query to the link's own
# address is delivered locally, and sandboxd answers there.
route_dns_network_unit() {
	cat <<EOF
[Match]
Name=aerolvm-rt

[Link]
RequiredForOnline=no
ActivationPolicy=always-up

[Network]
ConfigureWithoutCarrier=yes
DNS=$ROUTE_DNS_LINK_ADDR
Domains=~rt.internal
DNSDefaultRoute=false
Address=$ROUTE_DNS_LINK_IP/32
LinkLocalAddressing=no
IPv6AcceptRA=no
EOF
}

write_route_dns_resolver() {
	if [[ "$INGRESS_PROXY_ROUTING" != "true" ]]; then
		return
	fi
	# An earlier build wrote a global drop-in; it must go (see above).
	if [[ -f /etc/systemd/resolved.conf.d/aerolvm-route-dns.conf ]]; then
		rm -f /etc/systemd/resolved.conf.d/aerolvm-route-dns.conf
	fi
	if ! systemctl is-active --quiet systemd-networkd || ! systemctl is-active --quiet systemd-resolved; then
		# Routing is on by default with --domain, so say how to turn it off.
		echo "WARNING: ingress proxy routing needs systemd-networkd + systemd-resolved to scope *.rt.internal;" >&2
		echo "         not configuring it. On a cluster ingress node sandboxd will refuse the flag at boot and keep" >&2
		echo "         per-sandbox Caddy routes. Re-run with --no-ingress-proxy-routing to turn it off." >&2
		return
	fi
	mkdir -p /etc/systemd/network
	local units_before
	units_before="$({ cat /etc/systemd/network/10-aerolvm-rt.netdev /etc/systemd/network/10-aerolvm-rt.network 2>/dev/null || true; } | cksum)"
	cat > /etc/systemd/network/10-aerolvm-rt.netdev <<'EOF'
[NetDev]
Name=aerolvm-rt
Kind=dummy
EOF
	route_dns_network_unit > /etc/systemd/network/10-aerolvm-rt.network
	# --config-only restarts nothing; it says when a restart is owed.
	if [[ "$CONFIG_ONLY" == "true" ]]; then
		if [[ "$({ cat /etc/systemd/network/10-aerolvm-rt.netdev /etc/systemd/network/10-aerolvm-rt.network 2>/dev/null || true; } | cksum)" != "$units_before" ]]; then
			echo "Note: the aerolvm-rt network units changed; apply them with: systemctl restart systemd-networkd systemd-resolved"
		fi
		return
	fi
	systemctl restart systemd-networkd
	systemctl restart systemd-resolved
	local i
	for i in $(seq 1 30); do
		if resolvectl status aerolvm-rt 2>/dev/null | grep -q "Current Scopes: DNS"; then
			return
		fi
		sleep 1
	done
	echo "WARNING: aerolvm-rt never got a DNS scope; on a cluster ingress node sandboxd will refuse ingress proxy routing at boot." >&2
}

write_caddy_systemd_dropin() {
	local lines=""
	if [[ -n "$DNS_PROVIDER" || "$CADDY_STORAGE_S3" == "true" ]]; then
		lines+=$'EnvironmentFile=/etc/default/caddy\n'
	fi
	if [[ "$CADDY_ADMIN_URL" == unix://* ]]; then
		# The admin socket's folder (CADDY_ADMIN_SOCKET_DIR), made at every
		# start: /run is empty after a reboot.
		lines+="ExecStartPre=+/usr/bin/install -d -o caddy -g $(caddy_admin_socket_group) -m 2750 $CADDY_ADMIN_SOCKET_DIR"$'\n'
	fi
	if [[ -z "$lines" ]]; then
		return
	fi
	mkdir -p /etc/systemd/system/caddy.service.d
	printf '[Service]\n%s' "$lines" >/etc/systemd/system/caddy.service.d/override.conf
}

# resolve_caddy_admin picks the admin address the files this run writes
# first name: the socket, unless the node is still on the TCP port and the
# sandboxd that runs after this run might be one that cannot reach a socket.
#   - --config-only restarts nothing (`sandboxd upgrade node` restarts Caddy
#     only for a new Caddy binary), so it keeps the address the running
#     Caddy listens on; the next full run moves the node.
#   - A run that hands the binaries to `sandboxd upgrade node` keeps the TCP
#     port until the hand-off succeeds: a new sandboxd that fails its health
#     check is replaced by the old one, which may predate the socket.
#     move_caddy_admin_after_handoff moves the node once the hand-off is
#     done (CADDY_ADMIN_AFTER_HANDOFF).
# A node whose sandboxd.env names the socket stays on it: the sandboxd that
# runs there reached it already.
resolve_caddy_admin() {
	CADDY_ADMIN_AFTER_HANDOFF="false"
	if [[ -f "$SANDBOXD_ENV_FILE" ]] && grep -q '^SB_CADDY_ADMIN_URL=unix://' "$SANDBOXD_ENV_FILE"; then
		return 0
	fi
	if [[ "$CONFIG_ONLY" == "true" ]]; then
		if [[ -f "$SANDBOXD_ENV_FILE" ]]; then
			use_caddy_admin_tcp
		fi
	elif [[ "${UPGRADER_HANDOFF:-false}" == "true" ]]; then
		use_caddy_admin_tcp
		CADDY_ADMIN_AFTER_HANDOFF="true"
	fi
}

use_caddy_admin_tcp() {
	CADDY_ADMIN_URL="$CADDY_ADMIN_TCP_URL"
	CADDY_ADMIN_LISTEN="$CADDY_ADMIN_TCP"
}

# move_caddy_admin_after_handoff moves a node resolve_caddy_admin kept on
# the TCP port for the hand-off, now that it succeeded: the sandboxd in
# place is this release's, or was already, so nothing puts back one that
# cannot reach the socket. Only the admin line of sandboxd.env changes (the
# rest is as this run wrote it), then Caddy's drop-in and the Caddyfile.
# switch_caddy_admin_to_socket then moves the running Caddy, and
# restart_sandboxd_if_reconfigured restarts sandboxd onto the socket: the
# upgrader's restart read the TCP address.
move_caddy_admin_after_handoff() {
	[[ "${CADDY_ADMIN_AFTER_HANDOFF:-false}" == "true" ]] || return 0
	CADDY_ADMIN_URL="$CADDY_ADMIN_SOCKET_URL"
	CADDY_ADMIN_LISTEN="$CADDY_ADMIN_SOCKET_LISTEN"
	# The file holds the PAT: the new copy is never readable by others,
	# not even before the rename.
	(
		umask 077
		awk -v url="$CADDY_ADMIN_URL" '/^SB_CADDY_ADMIN_URL=/ { print "SB_CADDY_ADMIN_URL=" url; next } { print }' \
			"$SANDBOXD_ENV_FILE" >"$SANDBOXD_ENV_FILE.new"
	)
	chmod 0600 "$SANDBOXD_ENV_FILE.new"
	mv -f "$SANDBOXD_ENV_FILE.new" "$SANDBOXD_ENV_FILE"
	write_caddy_systemd_dropin
	write_caddyfile
	systemctl daemon-reload
	CADDY_ADMIN_MOVED_AFTER_HANDOFF="true"
}

# caddy_admin_socket_group is the group that may open the admin socket
# besides Caddy: the one sandboxd's user is in under privilege mode split.
caddy_admin_socket_group() {
	if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
		echo "$ROOTD_SOCKET_GROUP"
	else
		echo caddy
	fi
}

# prepare_caddy_admin_socket_dir makes the socket's folder now, as the
# drop-in does at Caddy's start, and gives a socket already there the group
# of this run's privilege mode: a switch of mode keeps Caddy running.
prepare_caddy_admin_socket_dir() {
	local group
	group="$(caddy_admin_socket_group)"
	install -d -o caddy -g "$group" -m 2750 "$CADDY_ADMIN_SOCKET_DIR"
	# A folder already there (a switch of privilege mode, no reboot) may keep
	# its old group under install -d; set it.
	chgrp "$group" "$CADDY_ADMIN_SOCKET_DIR"
	if [[ -S "$CADDY_ADMIN_SOCKET" ]]; then
		chgrp "$group" "$CADDY_ADMIN_SOCKET"
	fi
}

# switch_caddy_admin_to_socket moves a running Caddy's admin API from the
# TCP port to the socket, just before sandboxd restarts onto the socket's
# address. Only admin.listen changes, through the old port: Caddy keeps the
# rest of its running config, so every route sandboxd wrote stays and no
# public URL misses. (A reload would load the Caddyfile alone in its place
# and drop those routes until sandboxd wrote them back.) Caddy answers
# before it closes the old port. The rest of this run's Caddyfile waits for
# Caddy's next start, as on any run that keeps the Caddy binary. If the
# socket does not come up, Caddy restarts onto the Caddyfile, and
# sandboxd's restart writes its routes back. A stopped Caddy reads the new
# Caddyfile when it starts; one already on the socket is left alone.
switch_caddy_admin_to_socket() {
	[[ "$CADDY_ADMIN_URL" == unix://* ]] || return 0
	prepare_caddy_admin_socket_dir
	if [[ -S "$CADDY_ADMIN_SOCKET" ]] || ! systemctl is-active --quiet caddy; then
		return 0
	fi
	echo "Moving Caddy's admin API from $CADDY_ADMIN_TCP to $CADDY_ADMIN_SOCKET"
	if curl -fsS -m 10 -o /dev/null -X POST -H 'Content-Type: application/json' \
		--data "\"$CADDY_ADMIN_LISTEN\"" "http://$CADDY_ADMIN_TCP/config/admin/listen"; then
		local i
		for i in $(seq 1 10); do
			if [[ -S "$CADDY_ADMIN_SOCKET" ]]; then
				return 0
			fi
			sleep 0.5
		done
	fi
	echo "warning: Caddy's admin API did not move to $CADDY_ADMIN_SOCKET; restarting Caddy" >&2
	systemctl restart caddy
}

write_systemd_unit() {
	# Privilege mode split has a unit of its own; single writes what it
	# always did, plus one condition. On a switch back this unit is written
	# while PRIVILEGE_SWITCH_BACK_MARKER is there (mark_switch_back runs
	# first, and leave_split_mode removes the marker last). A reboot in that
	# window would start this root sandboxd on folders split's user still
	# owns; the condition makes systemd skip the start instead, so the node
	# waits for the installer. Split's unit, on disk until this function
	# replaces it, has the same condition (split_sandboxd_unit). A skipped
	# start is no failure: Restart= and the healthcheck timer leave the
	# unit alone. Defaulted: the unit render tests run this under set -u
	# without the flag parsing that sets it.
	if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
		split_sandboxd_unit > /etc/systemd/system/sandboxd.service
		return 0
	fi
	cat > /etc/systemd/system/sandboxd.service <<EOF
[Unit]
Description=AerolVM daemon
After=docker.service caddy.service network-online.target
Wants=network-online.target
Requires=docker.service
# The file named below exists only while a switch back from privilege mode
# split is unfinished. Root's sandboxd does not start until install.sh
# --privilege-mode single finishes the switch and removes the file.
ConditionPathExists=!$PRIVILEGE_SWITCH_BACK_MARKER
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
EnvironmentFile=/etc/sandboxd/sandboxd.env
ExecStartPre=/bin/mkdir -p /var/lib/sandboxd/mounts /run/sandboxd
ExecStartPre=/bin/chmod 0700 /var/lib/sandboxd/mounts /run/sandboxd
ExecStart=$INSTALL_PREFIX/sandboxd
# MountFlags=shared lets bind-mounts created by sandboxd (FUSE mounts under
# /var/lib/sandboxd/mounts/<id>/) propagate into the Docker daemon's view
# so containers actually see the storage. Without this some configurations
# leave the daemon with a private mount namespace and the bind appears empty.
MountFlags=shared
Restart=always
RestartSec=5
# A cluster server whose build is below the cluster's active version exits
# 78. Starting the same build again cannot help, so the unit stays failed
# until another release is installed and sandboxd is started again.
RestartPreventExitStatus=78
TimeoutStartSec=60
TimeoutStopSec=30
# Stopping sandboxd stops what runs in its cgroup. Firecracker VMs are not
# there: sandboxd moves each into the aerolvm-vmm cgroup, so a restart or an
# upgrade leaves them running and the next sandboxd takes them over.
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF
}

# sandboxd_config_fingerprint identifies the three files a running sandboxd
# was started from and install.sh rewrites: its binary, its settings file
# and its unit. The binary is in it because re-running the installer is how
# a node is upgraded: without it, a run that only installed a new release
# left the old one running. cksum, not sha256sum, because it is POSIX; it
# only has to notice a change. On a fresh install no file exists yet, and
# under pipefail a failing cat would abort the install, hence the `|| true`.
sandboxd_config_fingerprint() {
	{ cat "$INSTALL_PREFIX/sandboxd" "$SANDBOXD_ENV_FILE" "$SANDBOXD_UNIT_FILE" 2>/dev/null || true; } | cksum | cut -d' ' -f1-2
}

# record_sandboxd_state notes, before any file is written, whether sandboxd
# is running and what it was started from.
record_sandboxd_state() {
	SANDBOXD_WAS_ACTIVE="false"
	if systemctl is-active --quiet sandboxd 2>/dev/null; then
		SANDBOXD_WAS_ACTIVE="true"
	fi
	SANDBOXD_CONFIG_BEFORE="$(sandboxd_config_fingerprint)"
}

# wait_for_sandboxd_ready waits until sandboxd answers /health and, under
# --pat-scope host, has made the public socket Caddy proxies to.
wait_for_sandboxd_ready() {
	local try
	for ((try = 0; try < SANDBOXD_READY_TRIES; try++)); do
		if curl -fsS --max-time 2 -o /dev/null "$SANDBOXD_HEALTH_URL" 2>/dev/null &&
			{ [[ "$PAT_SCOPE" != "host" ]] || [[ -S "$PUBLIC_API_SOCKET" ]]; }; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# keep_firecracker_vms_running moves running Firecracker VMs out of
# sandboxd's cgroup before sandboxd restarts. Releases up to v0.6.11 started
# them there, and the restart (KillMode=control-group) would stop them;
# moved, they keep running, and the new sandboxd takes them over. Current
# releases start every VM outside it already. Needs cgroup v2; a no-op
# without it or without such VMs.
#
# Those releases also gave each VM's output to a pipe sandboxd read. With
# sandboxd gone, the VM's next write would fail with EPIPE, and Firecracker's
# SIGPIPE handler deadlocks the VMM: the guest freezes. So each such VM gets
# a reader of its own, in the VMs' cgroup, that drains the pipe for as long
# as the VM lives and exits with it.
keep_firecracker_vms_running() {
	local cg pid argv0
	[[ -f "$CGROUP_ROOT/cgroup.controllers" ]] || return 0
	cg="$(systemctl show -p ControlGroup --value sandboxd 2>/dev/null || true)"
	[[ -n "$cg" && -f "${CGROUP_ROOT}${cg}/cgroup.procs" ]] || return 0
	mkdir -p "$CGROUP_ROOT/aerolvm-vmm" 2>/dev/null || return 0
	while read -r pid; do
		# A jailed VM's argv[0] is /firecracker; an unjailed one's the
		# binary's path.
		argv0="$(tr '\0' '\n' <"${PROC_ROOT}/${pid}/cmdline" 2>/dev/null | head -n1 || true)"
		[[ "${argv0##*/}" == firecracker ]] || continue
		echo "$pid" >"$CGROUP_ROOT/aerolvm-vmm/cgroup.procs" 2>/dev/null || true
		if [[ "$(readlink "${PROC_ROOT}/${pid}/fd/1" 2>/dev/null || true)" == pipe:* ]]; then
			setsid cat "${PROC_ROOT}/${pid}/fd/1" </dev/null >/dev/null 2>&1 &
			echo "$!" >"$CGROUP_ROOT/aerolvm-vmm/cgroup.procs" 2>/dev/null || true
		fi
	done <"${CGROUP_ROOT}${cg}/cgroup.procs"
}

# restart_sandboxd_if_reconfigured restarts sandboxd when it was running
# before this run and the run changed its binary, settings file or unit.
# `systemctl enable --now` only starts a stopped unit, so before this a
# re-run left the old process on its old settings. Under --pat-scope host
# that was an outage: Caddy, restarted onto the public socket, proxied to a
# socket the old process never made. It runs before Caddy starts, and waits
# for the restarted sandboxd (and its socket) so Caddy never points at a
# socket that is not there yet. A fresh install, a stopped unit or a run
# that changed nothing is left to `enable --now`, as before.
restart_sandboxd_if_reconfigured() {
	if [[ "$SANDBOXD_WAS_ACTIVE" != "true" ]]; then
		return 0
	fi
	# The upgrader restarted it onto the new binary, after this run wrote
	# the settings and the unit. Firecracker files put in place after that
	# (finish_firecracker_after_handoff) need one more: sandboxd reads which
	# firecracker it runs at its start.
	# So do the admin address's, moved after it (move_caddy_admin_after_handoff).
	if [[ "${FIRECRACKER_CHANGED_AFTER_HANDOFF:-}" != "true" && "${CADDY_ADMIN_MOVED_AFTER_HANDOFF:-}" != "true" ]]; then
		if [[ "${HANDOFF_UPGRADED:-}" == "true" ]]; then
			return 0
		fi
		if [[ "$(sandboxd_config_fingerprint)" == "$SANDBOXD_CONFIG_BEFORE" ]]; then
			return 0
		fi
	fi
	echo "sandboxd binary or settings changed; restarting sandboxd before Caddy"
	keep_firecracker_vms_running
	systemctl restart sandboxd
	if ! wait_for_sandboxd_ready; then
		echo "warning: sandboxd is not answering ${SANDBOXD_HEALTH_URL} (or has not made ${PUBLIC_API_SOCKET}) ${SANDBOXD_READY_TRIES}s after its restart; starting Caddy anyway. Check: journalctl -u sandboxd" >&2
	fi
}

# prepare_upgrader_handoff decides whether this run hands the binaries to
# `sandboxd upgrade node` (eng D7): only when the installed sandboxd has the
# command and the release ships a release.json its checksums.txt vouches
# for, which names the version to pass. Anything else keeps the direct
# install, so first installs and older nodes work as before.
prepare_upgrader_handoff() {
	UPGRADER_HANDOFF="false"
	[[ "$BUILD_FROM_SOURCE" != "true" && "$(uname -s)" == "Linux" ]] || return 0
	local bin="$INSTALL_PREFIX/sandboxd"
	[[ -x "$bin" ]] || return 0
	# A sandboxd from before the command takes "upgrade" as no argument at
	# all and boots a second daemon on the live state directory, so it is
	# only run when it carries the command's usage text.
	grep -aqF 'usage: sandboxd upgrade node' "$bin" || return 0
	"$bin" upgrade node --help >/dev/null 2>&1 || return 0
	HANDOFF_DIR="$(mktemp -d)"
	# Few retries: an older release has no release.json, and the direct
	# install is a fine answer to that.
	if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout "$DOWNLOAD_CONNECT_TIMEOUT" --max-time 120 \
		"$RELEASE_JSON_URL" -o "$HANDOFF_DIR/release.json" 2>/dev/null ||
		! verify_downloads "$HANDOFF_DIR" release.json >/dev/null 2>&1; then
		echo "The release has no release.json that checksums.txt vouches for; installing the binaries directly"
		rm -rf "$HANDOFF_DIR"
		HANDOFF_DIR=""
		return 0
	fi
	HANDOFF_VERSION="$(sed -n 's/^ *"version": *"\([^"]*\)",* *$/\1/p' "$HANDOFF_DIR/release.json" | head -n1)"
	if [[ -z "$HANDOFF_VERSION" ]]; then
		echo "release.json names no version; installing the binaries directly"
		rm -rf "$HANDOFF_DIR"
		HANDOFF_DIR=""
		return 0
	fi
	handoff_add "$HANDOFF_DIR/release.json" release.json "$HANDOFF_DIR/checksums.txt" release.json
	# verify_downloads left checksums.txt in HANDOFF_DIR, and
	# checksums.txt.sig beside it when the release has one: a sandboxd that
	# checks release signatures reads both from --from. Without the
	# signature (a release from before it) that sandboxd refuses, and an
	# older one never looks.
	UPGRADER_HANDOFF="true"
	echo "The installed sandboxd has 'sandboxd upgrade node'; it will install $HANDOFF_VERSION"
}

# handoff_add puts a downloaded, checked file into HANDOFF_DIR under the name
# the upgrader takes ($4), and notes its hash from the checksums file it was
# checked against. That name is the release asset's own
# (sandboxd_linux_amd64, not sandboxd): a sandboxd that checks release
# signatures looks each file up by it in the signed checksums.txt, and every
# sandboxd with `upgrade node` takes it.
handoff_add() {
	local file="$1" asset="$2" sums="$3" name="$4" hash
	hash="$(awk -v name="$asset" '$2 == name { print $1 }' "$sums" | head -n1)"
	if [[ -z "$hash" ]]; then
		echo "No checksum for $asset in $sums" >&2
		exit 1
	fi
	if [[ "$file" != "$HANDOFF_DIR/$name" ]]; then
		mv -f "$file" "$HANDOFF_DIR/$name"
	fi
	echo "$hash $name" >>"$HANDOFF_DIR/handoff.sha256"
}

# handoff_add_pinned puts a file checked against a SHA-256 this script pins
# into HANDOFF_DIR under its release asset name, with that hash. The
# release's checksums.txt lists the same one: its Firecracker assets are
# built from the same pins (cmd/releasefirecracker, nodeupgrade
# FirecrackerPins).
handoff_add_pinned() {
	local file="$1" name="$2" hash="$3"
	mv -f "$file" "$HANDOFF_DIR/$name"
	echo "$hash $name" >>"$HANDOFF_DIR/handoff.sha256"
}

# hand_off_to_upgrader runs `sandboxd upgrade node` on the files this run
# staged. It runs after the settings and units are written and loaded, so
# the restart it does starts the new binary on them, and it tells the
# upgrader the host setup is applied: this run just did that. A failure is
# put back by the upgrader and ends the run.
hand_off_to_upgrader() {
	[[ "$UPGRADER_HANDOFF" == "true" ]] || return 0
	local args=() hash name out
	while read -r hash name; do
		[[ -n "$name" ]] && args+=(--sha256 "$name=$hash")
	done <"$HANDOFF_DIR/handoff.sha256"
	echo "Handing the new binaries to sandboxd upgrade node $HANDOFF_VERSION"
	if ! out="$("$INSTALL_PREFIX/sandboxd" upgrade node "$HANDOFF_VERSION" --from "$HANDOFF_DIR" "${args[@]}" --skip-host-apply -o json)"; then
		printf '%s\n' "$out"
		rm -rf "$HANDOFF_DIR"
		echo "sandboxd upgrade node failed and kept (or put back) the previous binaries; see its output above" >&2
		exit 1
	fi
	printf '%s\n' "$out"
	if grep -q '"result": "upgraded"' <<<"$out"; then
		HANDOFF_UPGRADED="true"
	fi
	rm -rf "$HANDOFF_DIR"
}

# apply_config_only is --config-only: every file a full run writes from the
# settings, and nothing else (plans/kubectl-style-cluster-ops.md §6.3 step 7).
# It never downloads or replaces a binary, never installs a package, and
# never starts or restarts a service; `sandboxd upgrade node`, which runs it
# through `sandboxd host apply`, owns the binaries and every restart. So a
# host change must keep working with the previous binary too.
apply_config_only() {
	# What register_isolate_runtime resolves, without its download.
	if [[ -n "$WORKERD_PATH" ]]; then
		WORKERD_BIN_RESOLVED="$WORKERD_PATH"
	elif command -v workerd >/dev/null 2>&1; then
		WORKERD_BIN_RESOLVED="$(command -v workerd)"
	else
		WORKERD_BIN_RESOLVED="/usr/local/bin/workerd"
	fi
	if [[ "$LOCAL_MODE" == "true" ]]; then
		write_local_environment
		write_node_settings
		write_local_systemd_unit
	else
		if [[ "$PRIVILEGE_MODE" == "split" ]]; then
			resolve_split_ids
		fi
		resolve_caddy_admin
		write_environment
		write_node_settings
		prepare_key_custody
		write_caddy_env
		write_caddy_systemd_dropin
		write_route_dns_resolver
		write_caddyfile
		write_systemd_unit
		# A switch of mode moves files' owners and starts or stops the
		# helper: a full install.sh run does that, never this one.
		if [[ "$PRIVILEGE_MODE" == "split" ]]; then
			write_privilege_mode_units
		fi
	fi
	write_egress_gateway_units
	write_healthcheck_script
	write_healthcheck_units
	systemctl daemon-reload
	echo "Configuration re-rendered from $NODE_SETTINGS_FILE; no binary or service was touched. Restart sandboxd to use it."
}

write_healthcheck_script() {
	cat > "$INSTALL_PREFIX/sandboxd-healthcheck" <<'EOF'
#!/usr/bin/env bash
# sandboxd-healthcheck: run by sandboxd-healthcheck.timer every 30 s.
#
# It restarts sandboxd only when the process has stopped answering, never
# because it is busy. A restart kills every request in flight on the node,
# so on the bank flagship (2026-11-01) restarting an overloaded node after
# one slow /health turned overload into an outage. Hence:
#   - it probes the liveness socket, which the daemon answers from its own
#     listener with no I/O and no lock (pkg/daemon/liveness.go), not
#     /health, which reads the store and pings the engines;
#   - it restarts only after FAILS_TO_RESTART failed probes in a row of one
#     run of the daemon (its InvocationID), the first and the last at least
#     FAIL_WINDOW_SECONDS apart; the streak is kept between timer runs;
#   - it never restarts a daemon younger than BOOT_GRACE_SECONDS, nor while
#     a start, stop or restart of the unit is already under way, and it
#     asks systemd for the restart without waiting for it, so its next run
#     sees the restart in progress instead of probing a half-booted daemon.
# A failed unit is started again, except one that exited REFUSED_EXIT_STATUS:
# a cluster server whose build is below the cluster's active version.

set -euo pipefail

ENV_FILE="/etc/sandboxd/sandboxd.env"
if [[ -f "$ENV_FILE" ]]; then
	# shellcheck source=/dev/null
	source "$ENV_FILE"
fi

UNIT="sandboxd.service"
STATE_DIR="${SANDBOXD_HEALTHCHECK_STATE_DIR:-/run/sandboxd-healthcheck}"
STATE_FILE="$STATE_DIR/streak"
REFUSED_FILE="$STATE_DIR/refused"
REFUSED_EXIT_STATUS=78
LIVENESS_SOCKET="${SB_LIVENESS_SOCKET:-/run/sandboxd/live.sock}"
FAILS_TO_RESTART=3
FAIL_WINDOW_SECONDS=90
BOOT_GRACE_SECONDS=120
PROBE_TIMEOUT_SECONDS=10

log() {
	logger -t sandboxd-healthcheck "$*"
}

clear_streak() {
	rm -f "$STATE_FILE"
}

unit_prop() {
	systemctl show -p "$1" --value "$UNIT" 2>/dev/null || true
}

mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"
# One watchdog at a time: a manual run beside the timer's must not ask for
# a second restart.
if command -v flock >/dev/null 2>&1; then
	exec 9>"$STATE_DIR/lock"
	flock -n 9 || exit 0
fi

# A cluster server whose build is below the cluster's active version exits
# REFUSED_EXIT_STATUS, and its unit does not restart it: the same build
# would refuse again (cmd/sandboxd exitBelowActiveVersion). Leave it failed
# too, so the node does not boot a daemon every 30 s only to have it refuse,
# and say so once for each failed run.
if systemctl is-failed --quiet "$UNIT" && [[ "$(unit_prop ExecMainStatus)" == "$REFUSED_EXIT_STATUS" ]]; then
	clear_streak
	refused_run="$(unit_prop InvocationID)"
	if [[ "$(cat "$REFUSED_FILE" 2>/dev/null || true)" != "$refused_run" ]]; then
		log "sandboxd.service exited $REFUSED_EXIT_STATUS: this server's sandboxd is below the cluster's active version, so it is left stopped. journalctl -u sandboxd names the release to install; start sandboxd after installing it"
		printf '%s\n' "$refused_run" >"$REFUSED_FILE"
	fi
	exit 0
fi

# systemd stops restarting a unit that failed StartLimitBurst times within
# StartLimitIntervalSec. A node whose key store was unreachable at boot
# (wrapped server-key custody) fails that way and would stay down after the
# key store came back, so a failed unit is reset and started again here,
# every run of this timer. A unit an operator stopped is inactive, not
# failed, and is left alone.
if systemctl is-failed --quiet "$UNIT"; then
	clear_streak
	# Last look before acting, like the restart path's below: a unit an
	# operator disabled or masked is not ours to start. Lost-quorum
	# recovery keeps an old server down that way, and started on its old
	# Raft log it could elect a second leader. Nothing runs between this
	# read and reset-failed + start, not even log: logger can wait on the
	# journal, and on a live box a disable that landed in that wait was
	# undone by the start that followed. install.sh itself always enables
	# sandboxd.
	enabled="$(systemctl is-enabled "$UNIT" 2>/dev/null || true)"
	case "$enabled" in
	disabled | masked | masked-runtime)
		log "sandboxd.service is failed and $enabled, so it is left stopped; systemctl enable --now sandboxd starts it"
		exit 0
		;;
	esac
	systemctl reset-failed "$UNIT"
	systemctl start "$UNIT" || true
	log "sandboxd.service was failed; reset it and started it again"
	exit 0
fi

# inactive: stopped by an operator. activating, deactivating, reloading: a
# start, stop or restart is already under way. Neither is ours to touch.
if [[ "$(unit_prop ActiveState)" != "active" ]]; then
	clear_streak
	exit 0
fi
# A job queued on the unit (a restart someone already asked for) is under
# way too: never stack a second restart on it.
if [[ -n "$(systemctl list-jobs --no-legend "$UNIT" 2>/dev/null || true)" ]]; then
	exit 0
fi
invocation="$(unit_prop InvocationID)"
main_pid="$(unit_prop MainPID)"

probe() {
	# Privilege mode split: the socket is in /run/sandboxd, which sandboxd's
	# user owns and could fill with a link, so the probe runs as that user
	# and root never connects there.
	if [[ "${SB_PRIVILEGE_MODE:-single}" == "split" ]]; then
		if runuser -u sandboxd -- test -S "$LIVENESS_SOCKET"; then
			runuser -u sandboxd -- curl -fsS --max-time "$PROBE_TIMEOUT_SECONDS" --unix-socket "$LIVENESS_SOCKET" "http://localhost/livez" >/dev/null
			return
		fi
	elif [[ -S "$LIVENESS_SOCKET" ]]; then
		curl -fsS --max-time "$PROBE_TIMEOUT_SECONDS" --unix-socket "$LIVENESS_SOCKET" "http://localhost/livez" >/dev/null
		return
	fi
	# A daemon older than the liveness socket, or one run with
	# SB_LIVENESS_SOCKET=off: /health is the only signal it has.
	curl -fsS --max-time "$PROBE_TIMEOUT_SECONDS" "http://127.0.0.1:${SB_API_PORT:-21212}/health" >/dev/null
}

if probe; then
	clear_streak
	exit 0
fi

now="$(date +%s)"
streak_invocation=""
fails=0
first=0
if [[ -f "$STATE_FILE" ]]; then
	read -r streak_invocation fails first <"$STATE_FILE" || true
fi
# Failures of an earlier run of the daemon say nothing about this one.
if [[ "$streak_invocation" != "$invocation" || ! "$fails" =~ ^[0-9]+$ || ! "$first" =~ ^[0-9]+$ ]]; then
	fails=0
	first="$now"
fi
fails=$((fails + 1))
printf '%s %s %s\n' "$invocation" "$fails" "$first" >"$STATE_FILE.tmp"
mv -f "$STATE_FILE.tmp" "$STATE_FILE"
span=$((now - first))

age="$(ps -o etimes= -p "$main_pid" 2>/dev/null | tr -d ' ' || true)"
if [[ ! "$age" =~ ^[0-9]+$ ]]; then
	age=0
fi
if ((age < BOOT_GRACE_SECONDS)); then
	log "liveness probe failed ($fails in a row over ${span}s) for a daemon ${age}s old; a daemon in its first ${BOOT_GRACE_SECONDS}s is never restarted"
	exit 0
fi
if ((fails < FAILS_TO_RESTART || span < FAIL_WINDOW_SECONDS)); then
	log "liveness probe failed ($fails in a row over ${span}s); restarting only after $FAILS_TO_RESTART in a row over ${FAIL_WINDOW_SECONDS}s"
	exit 0
fi
clear_streak
# Last look before acting: a restart that began while we probed is not ours
# to repeat, and a unit an operator stopped is not ours to start (restart
# starts an inactive unit). Nothing runs between the look and the restart,
# not even log: a stop that landed while logger waited on the journal would
# be undone by the restart. The log line comes after, and keeps "restarting
# sandboxd.service", which the overload live test counts.
if [[ "$(unit_prop InvocationID)" != "$invocation" || "$(unit_prop ActiveState)" != "active" ]]; then
	exit 0
fi
systemctl --no-block restart "$UNIT"
log "liveness probe failed $fails times in a row over ${span}s; restarting sandboxd.service (restart requested)"
EOF
	chmod 0755 "$INSTALL_PREFIX/sandboxd-healthcheck"
}

write_healthcheck_units() {
	cat > /etc/systemd/system/sandboxd-healthcheck.service <<EOF
[Unit]
Description=AerolVM health watchdog
After=sandboxd.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$INSTALL_PREFIX/sandboxd-healthcheck
EOF

	# OnActiveSec: every start of the timer begins the cycle, not only a
	# boot. Without it, a timer that was off for a while and is started
	# again (lost-quorum-recovery.md turns it off and on) comes back
	# "elapsed" with no next run: its Persistent stamp counts OnBootSec as
	# fired, and OnUnitActiveSec has no base until the service runs once
	# (seen on systemd 255). That first run can come in sandboxd's first
	# BOOT_GRACE_SECONDS, where the watchdog only records a failed probe.
	cat > /etc/systemd/system/sandboxd-healthcheck.timer <<EOF
[Unit]
Description=Run AerolVM health watchdog

[Timer]
OnBootSec=45s
OnActiveSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
Persistent=true
Unit=sandboxd-healthcheck.service

[Install]
WantedBy=timers.target
EOF
}

install_nvidia_gpu() {
	# Install nvidia-container-toolkit from the official NVIDIA repo and wire it
	# into Docker via nvidia-ctk. The host NVIDIA driver (and nvidia-smi) must
	# already be present — the toolkit only provides the container integration
	# layer on top of the driver. We warn but continue when nvidia-smi is absent
	# so pre-staging the toolkit before driver installation is also possible.
	if ! command -v nvidia-smi >/dev/null 2>&1; then
		echo "Warning: nvidia-smi not found — NVIDIA drivers may not be installed." >&2
		echo "  Install the NVIDIA drivers first (https://docs.nvidia.com/cuda/cuda-installation-guide-linux/)," >&2
		echo "  then re-run with --with-nvidia-gpu, or continue if drivers will be installed separately." >&2
	fi

	case "$(uname -m)" in
		x86_64|amd64|aarch64|arm64) ;;
		*)
			echo "--with-nvidia-gpu: unsupported architecture $(uname -m)" >&2
			exit 1
			;;
	esac

	local keyring="/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg"
	if [[ ! -f "$keyring" ]]; then
		curl_download "https://nvidia.github.io/libnvidia-container/gpgkey" \
			| gpg --dearmor -o "$keyring"
	fi

	# nvidia-container-toolkit.list uses plain https:// refs; rewrite to
	# include the signed-by pointer so apt can verify the packages.
	if [[ ! -f /etc/apt/sources.list.d/nvidia-container-toolkit.list ]]; then
		curl_download "https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list" \
			| sed "s#deb https://#deb [signed-by=${keyring}] https://#g" \
			> /etc/apt/sources.list.d/nvidia-container-toolkit.list
		apt-get update
	fi

	apt-get install -y nvidia-container-toolkit

	# nvidia-ctk handles the daemon.json merge and sets the default runtime
	# field so docker run --gpus just works out of the box.
	nvidia-ctk runtime configure --runtime=docker

	systemctl restart docker
	echo "NVIDIA container toolkit installed. Docker restarted."
	echo "Verify GPU access inside a container: docker run --rm --gpus all nvidia/cuda:12.2.0-base-ubuntu22.04 nvidia-smi"
}

install_amd_gpu() {
	# Install AMD ROCm so containers can access AMD GPUs via /dev/kfd
	# (compute) and /dev/dri (render nodes). No Docker daemon.json changes
	# are needed — sandboxd uses device bind-mounts for AMD, not a custom OCI
	# runtime. Only x86_64 is supported by the ROCm stack.
	case "$(uname -m)" in
		x86_64|amd64) ;;
		*)
			echo "--with-amd-gpu: ROCm only supports x86_64; $(uname -m) is not supported" >&2
			exit 1
			;;
	esac

	if [[ ! -e /dev/kfd ]]; then
		echo "Warning: /dev/kfd not found — amdgpu kernel module may not be loaded." >&2
		echo "  Make sure the GPU is present and 'modprobe amdgpu' has run (or the" >&2
		echo "  driver is loaded automatically via /etc/modules-load.d/)." >&2
		echo "  Continuing; /dev/kfd will appear after the driver loads." >&2
	fi

	local dist_codename
	dist_codename="$(lsb_release -cs 2>/dev/null || echo "jammy")"

	# Try the amdgpu-install convenience package first — it's the approach AMD
	# documents and handles kernel module + ROCm library installation together.
	local tmp_deb
	tmp_deb="$(mktemp --suffix=.deb)"
	if curl_download \
		"https://repo.radeon.com/amdgpu-install/latest/ubuntu/${dist_codename}/amdgpu-install_latest_all.deb" \
		-o "$tmp_deb" 2>/dev/null; then
		apt-get install -y "$tmp_deb"
		rm -f "$tmp_deb"
		# --usecase=rocm installs the ROCm compute stack.
		# --no-dkms skips recompiling kernel modules (existing amdgpu driver is enough).
		amdgpu-install -y --usecase=rocm --no-dkms
	else
		rm -f "$tmp_deb"
		echo "amdgpu-install package unavailable for '${dist_codename}'; falling back to direct ROCm apt repo" >&2
		local keyring="/usr/share/keyrings/rocm-archive-keyring.gpg"
		curl_download "https://repo.radeon.com/rocm/rocm.gpg.key" | gpg --dearmor -o "$keyring"
		echo "deb [arch=amd64 signed-by=${keyring}] https://repo.radeon.com/rocm/apt/latest ${dist_codename} main" \
			> /etc/apt/sources.list.d/rocm.list
		apt-get update
		apt-get install -y rocm-hip-sdk || apt-get install -y rocm
	fi

	# Ensure the render group exists and add current user if running interactively.
	groupadd -f render
	groupadd -f video
	echo "AMD ROCm installed."
	echo "Note: container users need 'video' and 'render' group membership to access GPU devices."
	echo "Verify with: rocm-smi"
}

# gvisor_fetch_release downloads and verifies the gVisor release tarball ONCE
# per install, extracting it into a shared directory both installers read.
#
# Upstream changed its release layout: the bucket no longer publishes bare
# runsc / containerd-shim-runsc-v1 objects, only
#   releases/release/latest/<arch>/gvisor.tar.{bz2,zstd}(.sha512)
# so every `--with-gvisor` install failed at download with a plain 404:
#
#   curl: (22) The requested URL returned error: 404
#   --with-gvisor: failed to download runsc from .../latest/x86_64/runsc
#
# install.sh exits on that, so sandboxd was never installed at all on a
# gvisor node. It took out all four workers of an 8-node scenario while the
# servers — which do not set with_gvisor — came up fine, so the cluster
# reported "expected 8 members, never reached (last 4)" and looked like a
# membership bug.
GVISOR_RELEASE_DIR=""
GVISOR_TMP_DIRS=()
gvisor_cleanup_tmp() {
	local d
	for d in ${GVISOR_TMP_DIRS+"${GVISOR_TMP_DIRS[@]}"}; do
		[[ -n "$d" ]] && rm -rf "$d"
	done
	GVISOR_TMP_DIRS=()
}
trap gvisor_cleanup_tmp EXIT

gvisor_fetch_release() {
	if [[ -n "$GVISOR_RELEASE_DIR" && -x "${GVISOR_RELEASE_DIR}/runsc" ]]; then
		return 0
	fi
	local arch
	case "$(uname -m)" in
		x86_64|amd64)   arch="x86_64" ;;
		aarch64|arm64)  arch="aarch64" ;;
		*)
			echo "--with-gvisor: unsupported architecture $(uname -m) for gVisor" >&2
			exit 1
			;;
	esac

	local base="https://storage.googleapis.com/gvisor/releases/release/latest/${arch}"
	local tmp_dir
	tmp_dir="$(mktemp -d)"
	# Cleaned on exit rather than on RETURN: the extracted tree is shared by
	# install_runsc_binary and install_runsc_shim, so a RETURN trap would
	# delete it out from under the second caller. It is ~500MB extracted, on
	# a 20GB root volume, so leaving it behind is not an option either.
	GVISOR_TMP_DIRS+=("$tmp_dir")

	echo "Downloading gVisor release for ${arch} from ${base}"
	if ! curl_download "${base}/gvisor.tar.bz2" -o "${tmp_dir}/gvisor.tar.bz2"; then
		echo "--with-gvisor: failed to download gvisor.tar.bz2 from ${base}/gvisor.tar.bz2" >&2
		exit 1
	fi
	if ! curl_download "${base}/gvisor.tar.bz2.sha512" -o "${tmp_dir}/gvisor.tar.bz2.sha512"; then
		echo "--with-gvisor: failed to download gvisor.tar.bz2.sha512" >&2
		exit 1
	fi

	# The published checksum names the file as "gvisor.tar.bz2", which is what
	# we wrote, but rewrite it anyway so a future rename upstream cannot turn
	# verification into a silent no-op.
	(
		cd "$tmp_dir"
		awk '{print $1"  gvisor.tar.bz2"}' gvisor.tar.bz2.sha512 > gvisor.sha512.local
		if ! sha512sum -c gvisor.sha512.local; then
			echo "--with-gvisor: gvisor.tar.bz2 checksum verification failed" >&2
			exit 1
		fi
	)

	if ! tar xjf "${tmp_dir}/gvisor.tar.bz2" -C "$tmp_dir"; then
		echo "--with-gvisor: failed to extract gvisor.tar.bz2" >&2
		exit 1
	fi
	# runsc now ships with a gvisor-bin/ payload beside it (gvisor_sentry,
	# checkpointgofer, the metric server…). Installing the single binary and
	# dropping the rest would produce a runsc that fails at first container
	# start rather than at install time.
	if [[ ! -x "${tmp_dir}/runsc" ]]; then
		echo "--with-gvisor: gvisor.tar.bz2 did not contain runsc (upstream layout changed again?)" >&2
		exit 1
	fi
	GVISOR_RELEASE_DIR="$tmp_dir"
}

install_runsc_binary() {
	gvisor_fetch_release
	install -m 0755 "${GVISOR_RELEASE_DIR}/runsc" /usr/local/bin/runsc
	if [[ -d "${GVISOR_RELEASE_DIR}/gvisor-bin" ]]; then
		install -d -m 0755 /usr/local/bin/gvisor-bin
		find "${GVISOR_RELEASE_DIR}/gvisor-bin" -maxdepth 1 -type f -exec \
			install -m 0755 {} /usr/local/bin/gvisor-bin/ \;
		echo "Installed gVisor support binaries to /usr/local/bin/gvisor-bin"
	fi
	echo "Installed runsc to /usr/local/bin/runsc"
}

install_runsc_shim() {
	# The containerd engine reaches gVisor through the io.containerd.runsc.v1
	# shim (internal/runtime/containerd/runtime_gvisor.go): containerd resolves
	# that runtime name by exec'ing containerd-shim-runsc-v1 from its PATH, so
	# the daemon.json registration below covers dockerd only. Install the shim
	# next to runsc so --with-gvisor works under both engines — without it a
	# runtime:"gvisor" create on a containerd node fails at shim launch.
	if command -v containerd-shim-runsc-v1 >/dev/null 2>&1; then
		echo "containerd-shim-runsc-v1 already installed"
		return 0
	fi
	gvisor_fetch_release
	if [[ ! -x "${GVISOR_RELEASE_DIR}/containerd-shim-runsc-v1" ]]; then
		echo "--with-gvisor: gvisor.tar.bz2 did not contain containerd-shim-runsc-v1" >&2
		exit 1
	fi
	install -m 0755 "${GVISOR_RELEASE_DIR}/containerd-shim-runsc-v1" /usr/local/bin/containerd-shim-runsc-v1
	echo "Installed containerd-shim-runsc-v1 to /usr/local/bin/containerd-shim-runsc-v1"
}

install_workerd_binary() {
	# Download the version-pinned workerd release from GitHub and install it
	# to /usr/local/bin (plans/isolate-runtime.md Phase 1 — same recipe as the
	# runsc shim). Assets are gzipped standalone binaries
	# (workerd-linux-{64,arm64}.gz); upstream publishes no checksum sidecar,
	# so verification runs against the SHA-256 pinned next to WORKERD_VERSION
	# in the download pins. Bump version + hashes together.
	local arch
	case "$(uname -m)" in
		x86_64|amd64)   arch="linux-64" ;;
		aarch64|arm64)  arch="linux-arm64" ;;
		*)
			echo "--with-isolate: unsupported architecture $(uname -m) for workerd" >&2
			exit 1
			;;
	esac

	local tmp_dir
	tmp_dir="$(mktemp -d)"
	# shellcheck disable=SC2064  # capture tmp_dir at trap-install time, not at exit
	trap "rm -rf '$tmp_dir'" RETURN

	echo "Downloading workerd ${WORKERD_VERSION} for ${arch}"
	if ! fetch_pinned "${tmp_dir}/workerd.gz" workerd "workerd-${arch}.gz"; then
		echo "--with-isolate: failed to download workerd ${WORKERD_VERSION}/${arch}, or it failed its checksum" >&2
		exit 1
	fi
	gunzip -f "${tmp_dir}/workerd.gz"
	install -m 0755 "${tmp_dir}/workerd" /usr/local/bin/workerd
	echo "Installed workerd ${WORKERD_VERSION} to /usr/local/bin/workerd"
}

register_isolate_runtime() {
	# Resolve the workerd binary for SB_ISOLATE_WORKERD_PATH: an explicit
	# --workerd-path wins, then a binary already on PATH, then the pinned
	# download. Unlike gVisor there is no daemon.json registration — the
	# isolate driver execs workerd directly (host-mediated, no OCI runtime).
	if [[ -n "$WORKERD_PATH" ]]; then
		WORKERD_BIN_RESOLVED="$WORKERD_PATH"
	elif command -v workerd >/dev/null 2>&1; then
		WORKERD_BIN_RESOLVED="$(command -v workerd)"
	else
		install_workerd_binary
		WORKERD_BIN_RESOLVED="/usr/local/bin/workerd"
	fi
	if [[ ! -x "$WORKERD_BIN_RESOLVED" ]]; then
		echo "--with-isolate: workerd binary at $WORKERD_BIN_RESOLVED is not executable" >&2
		exit 1
	fi
}

# firecracker_preflight refuses a host Firecracker cannot run on. It runs
# before anything is installed: without it a non-KVM host gets Docker, Caddy
# and sandboxd, and only the first runtime:"firecracker" create fails.
firecracker_preflight() {
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "--with-firecracker: Firecracker runs on Linux only" >&2
		exit 1
	fi
	case "$(uname -m)" in
		x86_64 | amd64 | aarch64 | arm64) ;;
		*)
			echo "--with-firecracker: unsupported architecture $(uname -m); Firecracker runs on x86_64 and aarch64" >&2
			exit 1
			;;
	esac
	if [[ ! -e "$KVM_DEVICE" ]]; then
		{
			echo "--with-firecracker: $KVM_DEVICE is missing, so this host cannot run Firecracker VMs."
			echo "Firecracker needs hardware virtualization (KVM):"
			echo "  * AWS: use a bare-metal instance type (c5.metal, m5zn.metal, c7g.metal ...)."
			echo "    Other instance types are VMs themselves and have no /dev/kvm."
			echo "  * GCP or Azure: use a machine type with nested virtualization turned on."
			echo "  * Your own server: turn on Intel VT-x or AMD-V in the BIOS, then run"
			echo "    'sudo modprobe kvm_intel' (or kvm_amd)."
			echo "Or re-run without --with-firecracker."
		} >&2
		exit 1
	fi
}

# firecracker_binary_version prints the first line of `<bin> --version`
# ("Firecracker v1.15.1", "Jailer v1.15.1"), or nothing when bin is missing
# or does not run.
firecracker_binary_version() {
	local out
	[[ -x "$1" ]] || return 0
	out="$("$1" --version 2>/dev/null)" || return 0
	printf '%s\n' "${out%%$'\n'*}"
}

# firecracker_verify stops the install unless file $1 has SHA-256 $2.
firecracker_verify() {
	if ! echo "$2  $1" | sha256sum -c - >/dev/null; then
		echo "--with-firecracker: checksum verification failed for ${1##*/} (pinned $2)" >&2
		exit 1
	fi
}

# firecracker_pins_for sets the FC_* pins for one CPU type (Firecracker's
# name for it: x86_64 or aarch64), which the steps below read. FC_GOARCH is
# Go's name for it, which the release assets carry.
firecracker_pins_for() {
	case "$1" in
		x86_64)
			FC_GOARCH="amd64"
			FC_VERSION="$FIRECRACKER_VERSION_X86_64"
			FC_KERNEL_CI_VERSION="$FIRECRACKER_KERNEL_CI_VERSION_X86_64"
			FC_KERNEL_VERSION="$FIRECRACKER_KERNEL_VERSION_X86_64"
			FC_BIN_SHA256="$FIRECRACKER_BIN_SHA256_X86_64"
			FC_JAILER_SHA256="$JAILER_BIN_SHA256_X86_64"
			FC_KERNEL_SHA256="$FIRECRACKER_KERNEL_SHA256_X86_64"
			FC_KERNEL_CONFIG_SHA256="$FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64"
			FC_PREVIOUS_KERNEL_SHA256="$FIRECRACKER_PREVIOUS_KERNEL_SHA256_X86_64"
			FC_PREVIOUS_KERNEL_CONFIG_SHA256="$FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_X86_64"
			;;
		aarch64)
			FC_GOARCH="arm64"
			FC_VERSION="$FIRECRACKER_VERSION_AARCH64"
			FC_KERNEL_CI_VERSION="$FIRECRACKER_KERNEL_CI_VERSION_AARCH64"
			FC_KERNEL_VERSION="$FIRECRACKER_KERNEL_VERSION_AARCH64"
			FC_BIN_SHA256="$FIRECRACKER_BIN_SHA256_AARCH64"
			FC_JAILER_SHA256="$JAILER_BIN_SHA256_AARCH64"
			FC_KERNEL_SHA256="$FIRECRACKER_KERNEL_SHA256_AARCH64"
			FC_KERNEL_CONFIG_SHA256="$FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64"
			FC_PREVIOUS_KERNEL_SHA256="$FIRECRACKER_PREVIOUS_KERNEL_SHA256_AARCH64"
			FC_PREVIOUS_KERNEL_CONFIG_SHA256="$FIRECRACKER_PREVIOUS_KERNEL_CONFIG_SHA256_AARCH64"
			;;
		*)
			echo "--with-firecracker: no Firecracker pins for $1" >&2
			exit 1
			;;
	esac
}

# install_firecracker_release installs firecracker and jailer from the pinned
# release (GitHub, then the mirror), unless both already report the pinned
# version. A different version is replaced, as the Ansible install does.
# They go to FIRECRACKER_BIN and JAILER_BIN, or to the two paths given third
# and fourth (install_firecracker's stage for the upgrader), each checked
# against its own pin first: those are the hashes the upgrader is handed.
install_firecracker_release() {
	local arch="$1" tmp_dir="$2" fc_dest="${3:-$FIRECRACKER_BIN}" jailer_dest="${4:-$JAILER_BIN}"
	if [[ "$(firecracker_binary_version "$FIRECRACKER_BIN")" == "Firecracker $FC_VERSION" &&
		"$(firecracker_binary_version "$JAILER_BIN")" == "Jailer $FC_VERSION" ]]; then
		echo "firecracker and jailer $FC_VERSION already installed"
		return 0
	fi
	local tarball="firecracker-${FC_VERSION}-${arch}.tgz"
	echo "Downloading Firecracker ${FC_VERSION} for ${arch}"
	if ! fetch_pinned "${tmp_dir}/${tarball}" firecracker "$tarball"; then
		echo "--with-firecracker: failed to download ${tarball}, or it failed its checksum" >&2
		exit 1
	fi
	tar -xzf "${tmp_dir}/${tarball}" -C "$tmp_dir"
	local release="${tmp_dir}/release-${FC_VERSION}-${arch}"
	if [[ -n "${3:-}" ]]; then
		firecracker_verify "${release}/firecracker-${FC_VERSION}-${arch}" "$FC_BIN_SHA256"
		firecracker_verify "${release}/jailer-${FC_VERSION}-${arch}" "$FC_JAILER_SHA256"
	fi
	install -m 0755 "${release}/firecracker-${FC_VERSION}-${arch}" "$fc_dest"
	install -m 0755 "${release}/jailer-${FC_VERSION}-${arch}" "$jailer_dest"
	if [[ -n "${3:-}" ]]; then
		echo "Downloaded and checked firecracker and jailer ${FC_VERSION}; they go in place later in this run"
	else
		echo "Installed firecracker and jailer ${FC_VERSION} to ${fc_dest%/*}"
	fi
}

# firecracker_kernel_rule prints what a run does with the guest kernel at
# $1 (plans/firecracker-v1.18-kvm.md §4.6), the rule `sandboxd upgrade node`
# applies too (nodeupgrade isOwnFile):
#   install  no kernel there;
#   pinned   the pinned kernel: kept, nothing downloaded;
#   replace  a kernel an earlier release of this script installed (its
#            SHA-256 is a previous pin), with a config that is missing or
#            AerolVM's too, since the two go together: both are replaced;
#   own      anything else, a link or another kind of file included: the
#            node's own kernel, kept.
firecracker_kernel_rule() {
	local kernel="$1" config="${1}.config" sum
	if [[ -L "$kernel" || (-e "$kernel" && ! -f "$kernel") ]]; then
		echo own
		return 0
	fi
	if [[ ! -e "$kernel" ]]; then
		echo install
		return 0
	fi
	sum="$(sha256_of "$kernel")"
	if [[ "$sum" == "$FC_KERNEL_SHA256" ]]; then
		echo pinned
		return 0
	fi
	if [[ -n "$FC_PREVIOUS_KERNEL_SHA256" && " $FC_PREVIOUS_KERNEL_SHA256 " == *" $sum "* ]]; then
		if [[ ! -e "$config" && ! -L "$config" ]]; then
			echo replace
			return 0
		fi
		if [[ -f "$config" && ! -L "$config" ]]; then
			sum="$(sha256_of "$config")"
			if [[ "$sum" == "$FC_KERNEL_CONFIG_SHA256" ||
				(-n "$FC_PREVIOUS_KERNEL_CONFIG_SHA256" && " $FC_PREVIOUS_KERNEL_CONFIG_SHA256 " == *" $sum "*) ]]; then
				echo replace
				return 0
			fi
		fi
	fi
	echo own
}

# install_firecracker_kernel puts the pinned guest kernel and its build
# config in place by firecracker_kernel_rule: it installs one where there is
# none, replaces one an earlier release installed, and keeps the pinned one
# and the node's own. The config must set CONFIG_VMGENID=y either way.
# Without it, VMs restored from one snapshot can start with the same
# random-number state, and sandboxd's /health reports Firecracker degraded.
# The kernel looked at is FIRECRACKER_KERNEL_PATH, or the path given third
# (stage_switch_back_kernel); a download goes there, or to the path given
# fourth (install_firecracker, for the hand-off), with its config next to it.
install_firecracker_kernel() {
	local arch="$1" tmp_dir="$2" kernel="${3:-$FIRECRACKER_KERNEL_PATH}"
	local dest="${4:-$kernel}" config="${kernel}.config" downloaded="false"
	local name="vmlinux-${FC_KERNEL_VERSION}-${arch}"
	case "$(firecracker_kernel_rule "$kernel")" in
		pinned) echo "Keeping the guest kernel already at $kernel: it is the pinned ${FC_KERNEL_VERSION}" ;;
		own) echo "Keeping the guest kernel already at $kernel: AerolVM did not install it, so it is this node's own" ;;
		*)
			if [[ -e "$kernel" ]]; then
				echo "Replacing the guest kernel at $kernel: an earlier AerolVM release installed it"
			fi
			echo "Downloading guest kernel ${FC_KERNEL_VERSION} for ${arch} (Firecracker CI ${FC_KERNEL_CI_VERSION})"
			if ! fetch_pinned "${tmp_dir}/vmlinux" firecracker-kernel "$name" ||
				! fetch_pinned "${tmp_dir}/vmlinux.config" firecracker-kernel "${name}.config"; then
				echo "--with-firecracker: failed to download guest kernel ${FC_KERNEL_VERSION}, or it failed its checksum" >&2
				exit 1
			fi
			config="${tmp_dir}/vmlinux.config"
			downloaded="true"
			;;
	esac
	if [[ "$downloaded" != "true" && ! -f "$config" ]]; then
		echo "--with-firecracker: the kernel at $kernel has no build config at $config." >&2
		echo "Put the kernel's .config there, or remove the kernel to install the pinned one." >&2
		exit 1
	fi
	if ! grep -qx 'CONFIG_VMGENID=y' "$config"; then
		echo "--with-firecracker: the guest kernel's config ($config) does not set CONFIG_VMGENID=y" >&2
		exit 1
	fi
	if [[ "$downloaded" == "true" ]]; then
		# Config first: a run cut off between the two leaves the old kernel
		# (which the next run replaces) or none, never a new kernel without
		# its config.
		install -d -m 0755 "${dest%/*}"
		install -m 0644 "${tmp_dir}/vmlinux.config" "${dest}.config"
		install -m 0644 "${tmp_dir}/vmlinux" "$dest"
		if [[ -n "${4:-}" ]]; then
			echo "Downloaded and checked guest kernel ${FC_KERNEL_VERSION}; it goes in place later in this run"
		else
			echo "Installed guest kernel ${FC_KERNEL_VERSION} to $dest"
		fi
	fi
}

# install_firecracker sets up what the Firecracker driver needs on this host:
# firecracker and jailer, the guest kernel and its config, the tools that turn
# an image into a VM disk, the template and jailer directories, and the
# jailer's user. Every download is checked before anything is installed from
# it. Same artifacts as the Terraform bootstrap and Ansible configure-ops.yml.
#
# When the installed sandboxd is to install them (firecracker_handoff_mode),
# firecracker, jailer, the kernel and its config are only downloaded and
# checked here, into FIRECRACKER_STAGE under their release asset names;
# place_firecracker_files hands them over or installs them later.
install_firecracker() {
	local arch
	case "$(uname -m)" in
		x86_64 | amd64) arch="x86_64" ;;
		aarch64 | arm64) arch="aarch64" ;;
		*)
			echo "--with-firecracker: unsupported architecture $(uname -m); Firecracker runs on x86_64 and aarch64" >&2
			exit 1
			;;
	esac
	firecracker_pins_for "$arch"

	# skopeo and umoci unpack an image, mkfs.ext4 (e2fsprogs) makes the VM's
	# disk from it, and ip (iproute2) makes each VM's TAP device.
	apt-get install -y skopeo umoci e2fsprogs iproute2

	local tmp_dir
	tmp_dir="$(mktemp -d)"
	# shellcheck disable=SC2064  # capture tmp_dir at trap-install time, not at return
	trap "rm -rf '$tmp_dir'" RETURN

	FIRECRACKER_HANDOFF_MODE="$(firecracker_handoff_mode)"
	# The upgrader skips a file whose folder is missing (nodeupgrade
	# firecrackerSkip), and a given path may name a new folder. A folder
	# that is there keeps its mode.
	local d
	for d in "${FIRECRACKER_BIN%/*}" "${JAILER_BIN%/*}"; do
		[[ -d "$d" ]] || install -d -m 0755 "$d"
	done
	if [[ "$FIRECRACKER_HANDOFF_MODE" != "direct" ]]; then
		FIRECRACKER_STAGE="$(mktemp -d)"
		install_firecracker_release "$arch" "$tmp_dir" "$FIRECRACKER_STAGE/firecracker_linux_$FC_GOARCH" "$FIRECRACKER_STAGE/jailer_linux_$FC_GOARCH"
		[[ -d "${FIRECRACKER_KERNEL_PATH%/*}" ]] || install -d -m 0755 "${FIRECRACKER_KERNEL_PATH%/*}"
		install_firecracker_kernel "$arch" "$tmp_dir" "" "$FIRECRACKER_STAGE/firecracker-kernel_linux_$FC_GOARCH"
	else
		install_firecracker_release "$arch" "$tmp_dir"
		# Single's guest kernel and templates folder are in /var/lib/sandboxd.
		# On a switch back from split, sandboxd's user still owns that folder
		# and may have left links in it until leave_split_mode gives it back
		# to root, so root writes nothing there before then: the main flow
		# runs finish_firecracker_after_switch_back after leave_split_mode.
		if [[ "${PRIVILEGE_MODE:-single}" != "split" ]] && agent_may_own_folders; then
			stage_switch_back_kernel "$arch" "$tmp_dir"
			echo "The guest kernel and the templates folder go in /var/lib/sandboxd once it is root's again, after the switch back"
		else
			install_firecracker_kernel "$arch" "$tmp_dir"
		fi
	fi
	install -d -m 0755 "$JAILER_CHROOT_BASE"
	[[ -n "${FIRECRACKER_KERNEL_FOR_SWITCH_BACK:-}" ]] || make_firecracker_templates_dir
	if ! getent passwd "$JAILER_USER" >/dev/null 2>&1; then
		useradd --system --no-create-home --shell /usr/sbin/nologin --user-group "$JAILER_USER"
	fi
}

# make_firecracker_templates_dir makes single's templates folder. It is
# sandboxd's, inside /var/lib/sandboxd. In split sandboxd's user owns that
# folder and could leave a link there for root to follow, so root makes
# nothing in it: sandboxd makes the templates folder itself when it first
# needs one.
make_firecracker_templates_dir() {
	if [[ "${PRIVILEGE_MODE:-single}" != "split" ]]; then
		install -d -m 0755 "$FIRECRACKER_TEMPLATES_DIR"
	fi
}

# stage_switch_back_kernel picks, before the switch back's cleanup, the
# guest kernel single will boot. The one already in /var/lib/sandboxd (from
# an earlier single period) sat in a folder sandboxd's user controlled in
# split, so it is replaced, never kept. The new one is split's kernel, from
# a folder only root writes (the pinned kernel, or an operator's own), or,
# when split has none or has one an earlier release installed
# (firecracker_kernel_rule), the pinned kernel, downloaded and checked here
# into a folder of root's. Either way nothing is downloaded after the
# cleanup has stopped sandboxd (finish_firecracker_after_switch_back only
# copies), and a config without CONFIG_VMGENID=y stops the run before
# anything of the switch changes.
stage_switch_back_kernel() {
	local arch="$1" tmp_dir="$2"
	case "$(firecracker_kernel_rule "$SPLIT_FIRECRACKER_KERNEL_PATH")" in
		pinned | own)
			if [[ -f "$SPLIT_FIRECRACKER_KERNEL_PATH" && -f "${SPLIT_FIRECRACKER_KERNEL_PATH}.config" ]]; then
				if ! grep -qx 'CONFIG_VMGENID=y' "${SPLIT_FIRECRACKER_KERNEL_PATH}.config"; then
					echo "--with-firecracker: the guest kernel's config (${SPLIT_FIRECRACKER_KERNEL_PATH}.config) does not set CONFIG_VMGENID=y" >&2
					exit 1
				fi
				FIRECRACKER_KERNEL_FOR_SWITCH_BACK="$SPLIT_FIRECRACKER_KERNEL_PATH"
				return 0
			fi
			;;
	esac
	FIRECRACKER_KERNEL_STAGE="$(mktemp -d)"
	install_firecracker_kernel "$arch" "$tmp_dir" "${FIRECRACKER_KERNEL_STAGE}/vmlinux"
	FIRECRACKER_KERNEL_FOR_SWITCH_BACK="${FIRECRACKER_KERNEL_STAGE}/vmlinux"
}

# firecracker_handoff_mode prints how this run's Firecracker files reach the
# node (plans/firecracker-v1.18-kvm.md §4.6):
#   upgrader  the installed sandboxd's `sandboxd upgrade node` installs them,
#             with its replace rule, when this run hands it the binaries:
#             its usage names the kernel's release asset (Release A on);
#   deferred  it has the command but not these files (an older release).
#             This release's upgrade_from_min refuses that hand-off, and the
#             node's sandboxd stays the old one, which must keep the
#             Firecracker it was built for, so they are installed only after
#             the hand-off succeeds;
#   direct    no hand-off (a first install, a node from before the command,
#             a build from source), or a switch back from split, which puts
#             single's kernel in place itself: installed now, as before.
# The hand-off itself may still not happen (prepare_upgrader_handoff); the
# staged files are then installed directly (place_firecracker_files).
firecracker_handoff_mode() {
	local bin="$INSTALL_PREFIX/sandboxd" help
	if [[ "$BUILD_FROM_SOURCE" == "true" || ! -x "$bin" ]] || switching_back_to_single ||
		! grep -aqF 'usage: sandboxd upgrade node' "$bin" ||
		! help="$("$bin" upgrade node --help 2>/dev/null)"; then
		echo direct
	elif grep -qF 'firecracker-kernel_linux_' <<<"$help"; then
		echo upgrader
	else
		echo deferred
	fi
}

# place_firecracker_files runs once prepare_upgrader_handoff has decided on
# the hand-off: the files install_firecracker staged go to the upgrader
# (handoff_add_pinned) or, with no hand-off, in place now. Deferred ones
# wait for finish_firecracker_after_handoff.
place_firecracker_files() {
	[[ -n "${FIRECRACKER_STAGE:-}" ]] || return 0
	if [[ "$UPGRADER_HANDOFF" != "true" ]]; then
		install_staged_firecracker
		return 0
	fi
	[[ "$FIRECRACKER_HANDOFF_MODE" == "upgrader" ]] || return 0
	local name g="$FC_GOARCH"
	for name in "firecracker_linux_$g" "jailer_linux_$g" "firecracker-kernel_linux_$g" "firecracker-kernel_linux_$g.config"; do
		[[ -f "$FIRECRACKER_STAGE/$name" ]] || continue
		handoff_add_pinned "$FIRECRACKER_STAGE/$name" "$name" "$(firecracker_asset_sha256 "$name")"
	done
	remove_firecracker_stage
	echo "sandboxd upgrade node $HANDOFF_VERSION installs firecracker, jailer and the guest kernel; it keeps any of them that is this node's own"
}

# finish_firecracker_after_handoff installs the deferred Firecracker files
# once the upgrader has put this release's sandboxd in place, and asks for
# the restart that makes sandboxd read the new firecracker
# (restart_sandboxd_if_reconfigured).
finish_firecracker_after_handoff() {
	[[ -n "${FIRECRACKER_STAGE:-}" && "$FIRECRACKER_HANDOFF_MODE" == "deferred" ]] || return 0
	install_staged_firecracker
	FIRECRACKER_CHANGED_AFTER_HANDOFF="true"
}

# firecracker_asset_sha256 prints the pinned SHA-256 of a staged Firecracker
# file, by its release asset name.
firecracker_asset_sha256() {
	case "$1" in
		firecracker_linux_*) echo "$FC_BIN_SHA256" ;;
		jailer_linux_*) echo "$FC_JAILER_SHA256" ;;
		firecracker-kernel_linux_*.config) echo "$FC_KERNEL_CONFIG_SHA256" ;;
		firecracker-kernel_linux_*) echo "$FC_KERNEL_SHA256" ;;
	esac
}

# install_staged_firecracker puts the staged Firecracker files in place, as
# install_firecracker_release and install_firecracker_kernel would have: the
# kernel's config before the kernel.
install_staged_firecracker() {
	local s="$FIRECRACKER_STAGE" g="$FC_GOARCH"
	if [[ -f "$s/firecracker_linux_$g" ]]; then
		install -m 0755 "$s/firecracker_linux_$g" "$FIRECRACKER_BIN"
		install -m 0755 "$s/jailer_linux_$g" "$JAILER_BIN"
		echo "Installed firecracker and jailer ${FC_VERSION} to ${FIRECRACKER_BIN%/*}"
	fi
	if [[ -f "$s/firecracker-kernel_linux_$g" ]]; then
		install -d -m 0755 "${FIRECRACKER_KERNEL_PATH%/*}"
		install -m 0644 "$s/firecracker-kernel_linux_$g.config" "${FIRECRACKER_KERNEL_PATH}.config"
		install -m 0644 "$s/firecracker-kernel_linux_$g" "$FIRECRACKER_KERNEL_PATH"
		echo "Installed guest kernel ${FC_KERNEL_VERSION} to $FIRECRACKER_KERNEL_PATH"
	fi
	remove_firecracker_stage
}

# remove_firecracker_stage removes FIRECRACKER_STAGE and the files in it.
remove_firecracker_stage() {
	local f
	for f in "$FIRECRACKER_STAGE"/*; do
		[[ -e "$f" ]] && rm -f "$f"
	done
	rmdir "$FIRECRACKER_STAGE" 2>/dev/null || true
	FIRECRACKER_STAGE=""
}

# finish_firecracker_after_switch_back puts single's guest kernel and
# templates folder in place, now that leave_split_mode has given sandboxd's
# folders back to root: a copy of the kernel stage_switch_back_kernel chose.
# leave_split_mode has already removed the old kernel and its config, before
# it removed the switch-back marker, so a run cut off before this copy
# leaves no kernel, and the next run installs the pinned one instead of
# keeping the old one. Nothing is at either path now (leave_split_mode
# stopped at anything it could not remove), so install writes new files
# there and never copies into a folder.
finish_firecracker_after_switch_back() {
	[[ -n "${FIRECRACKER_KERNEL_FOR_SWITCH_BACK:-}" ]] || return 0
	local from="$FIRECRACKER_KERNEL_FOR_SWITCH_BACK"
	install -d -m 0755 "${FIRECRACKER_KERNEL_PATH%/*}"
	install -m 0644 "${from}.config" "${FIRECRACKER_KERNEL_PATH}.config"
	install -m 0644 "$from" "$FIRECRACKER_KERNEL_PATH"
	echo "Replaced the guest kernel at $FIRECRACKER_KERNEL_PATH with a copy of $from"
	if [[ -n "${FIRECRACKER_KERNEL_STAGE:-}" ]]; then
		rm -f "${FIRECRACKER_KERNEL_STAGE}/vmlinux" "${FIRECRACKER_KERNEL_STAGE}/vmlinux.config"
		rmdir "$FIRECRACKER_KERNEL_STAGE" 2>/dev/null || true
		FIRECRACKER_KERNEL_STAGE=""
	fi
	FIRECRACKER_KERNEL_FOR_SWITCH_BACK=""
	make_firecracker_templates_dir
}

# firecracker_environment prints the sandboxd.env lines for
# --with-firecracker. SB_ENABLE_FIRECRACKER also advertises "firecracker" to
# cluster placement, even next to the SB_HOST_RUNTIMES --with-gvisor writes
# (pkg/runtimeoffer Settings.Runtimes appends it). In single a path is
# written only when the node was given one (--firecracker-binary-path,
# --firecracker-jailer-path, --firecracker-kernel-path); otherwise it is the
# daemon's default, and only the jailer's identity has to be written.
#
# In split the root helper runs each VM, and it reads these from this same
# file (aerolvm-rootd.service loads sandboxd.env first), so the helper and
# sandboxd name one jailer, one firecracker, one chroot base and one
# kernel; each is written out rather than left to two defaults. The helper
# refuses a VM without the jailer (it would run as root), and a kernel or
# chroot base in a folder sandboxd's user writes: root links the kernel into
# every VM's jail and makes, links and removes in the chroot base.
firecracker_environment() {
	local uid gid
	uid="$(id -u "$JAILER_USER")"
	gid="$(id -g "$JAILER_USER")"
	echo "SB_ENABLE_FIRECRACKER=true"
	echo "SB_JAILER_UID=$uid"
	echo "SB_JAILER_GID=$gid"
	# Unset is sandboxd's default, no rotation (resolve_template_rotation).
	[[ -z "${FIRECRACKER_TEMPLATE_ROTATION_INTERVAL:-}" ]] || echo "SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL=$FIRECRACKER_TEMPLATE_ROTATION_INTERVAL"
	[[ -z "${FIRECRACKER_TEMPLATE_MAX_AGE:-}" ]] || echo "SB_FIRECRACKER_TEMPLATE_MAX_AGE=$FIRECRACKER_TEMPLATE_MAX_AGE"
	if [[ "${PRIVILEGE_MODE:-single}" != "split" ]]; then
		# A path given with --firecracker-*-path: sandboxd, and the upgrader
		# that replaces the files (nodeupgrade.ResolvePaths), read it here.
		[[ -z "${FIRECRACKER_BINARY_PATH_FLAG:-}" ]] || echo "SB_FIRECRACKER_BINARY=$FIRECRACKER_BINARY_PATH_FLAG"
		[[ -z "${FIRECRACKER_JAILER_PATH_FLAG:-}" ]] || echo "SB_JAILER_BINARY=$FIRECRACKER_JAILER_PATH_FLAG"
		[[ -z "${FIRECRACKER_KERNEL_PATH_FLAG:-}" ]] || echo "SB_FIRECRACKER_KERNEL=$FIRECRACKER_KERNEL_PATH_FLAG"
		return 0
	fi
	echo "SB_FIRECRACKER_USE_JAILER=true"
	echo "SB_JAILER_BINARY=$JAILER_BIN"
	echo "SB_FIRECRACKER_BINARY=$FIRECRACKER_BIN"
	echo "SB_JAILER_CHROOT_BASE=$JAILER_CHROOT_BASE"
	echo "SB_FIRECRACKER_KERNEL=$FIRECRACKER_KERNEL_PATH"
}

# ensure_isolate_user makes the user each jailed workerd runs as: a system
# user with no login shell, with uid and gid $ISOLATE_JAIL_ID when they are
# free, else ids useradd and groupadd pick. An existing user keeps its ids:
# a release before this one made it the same way, with ids picked for it,
# and its running groups' jails are its.
ensure_isolate_user() {
	getent passwd "$ISOLATE_JAIL_USER" >/dev/null 2>&1 && return 0
	if ! getent group "$ISOLATE_JAIL_USER" >/dev/null 2>&1; then
		if getent group "$ISOLATE_JAIL_ID" >/dev/null 2>&1; then
			groupadd --system "$ISOLATE_JAIL_USER"
		else
			groupadd --system --gid "$ISOLATE_JAIL_ID" "$ISOLATE_JAIL_USER"
		fi
	fi
	if getent passwd "$ISOLATE_JAIL_ID" >/dev/null 2>&1; then
		useradd --system --gid "$ISOLATE_JAIL_USER" --no-create-home --home-dir /nonexistent \
			--shell /usr/sbin/nologin "$ISOLATE_JAIL_USER"
	else
		useradd --system --uid "$ISOLATE_JAIL_ID" --gid "$ISOLATE_JAIL_USER" --no-create-home --home-dir /nonexistent \
			--shell /usr/sbin/nologin "$ISOLATE_JAIL_USER"
	fi
}

# isolate_environment prints the sandboxd.env lines for --with-isolate's
# jail: the jail user (made by write_environment), its chroot base and its
# cgroup root. In split the root helper builds each group's jail and runs
# workerd from this same file; it never runs a group unjailed (workerd would
# be root), so split writes the switch out. The chroot base is a folder of
# root's, outside every folder sandboxd's user writes: root links, mounts and
# removes in it, and each group's run folder there is the helper's tmpfs.
isolate_environment() {
	local uid gid
	uid="$(id -u "$ISOLATE_JAIL_USER")"
	gid="$(id -g "$ISOLATE_JAIL_USER")"
	echo "SB_ISOLATE_JAIL_UID=$uid"
	echo "SB_ISOLATE_JAIL_GID=$gid"
	echo "SB_ISOLATE_JAIL_CHROOT_BASE=$ISOLATE_JAIL_CHROOT_BASE"
	echo "SB_ISOLATE_JAIL_CGROUP_ROOT=/sys/fs/cgroup/aerolvm-isolate"
	[[ "${PRIVILEGE_MODE:-single}" == "split" ]] || return 0
	echo "SB_ISOLATE_USE_JAIL=true"
}

install_cni_plugins() {
	# CNI bridge + host-local are required for containerd native netns
	# (plans/containerd-engine.md §4 / Phase 5). Install under /opt/cni/bin.
	local arch
	case "$(uname -m)" in
		x86_64|amd64)   arch="amd64" ;;
		aarch64|arm64)  arch="arm64" ;;
		*)
			echo "--with-containerd-engine: unsupported architecture $(uname -m) for CNI plugins" >&2
			exit 1
			;;
	esac

	local file="cni-plugins-linux-${arch}-${CNI_PLUGINS_VERSION}.tgz"
	local tmp_dir
	tmp_dir="$(mktemp -d)"
	# shellcheck disable=SC2064
	trap "rm -rf '$tmp_dir'" RETURN

	echo "Downloading CNI plugins ${CNI_PLUGINS_VERSION} (${arch})"
	if ! fetch_pinned "${tmp_dir}/cni.tgz" cni-plugins "$file"; then
		echo "--with-containerd-engine: failed to download ${file}, or it failed its checksum" >&2
		exit 1
	fi
	mkdir -p /opt/cni/bin
	tar -xzf "${tmp_dir}/cni.tgz" -C /opt/cni/bin
	for plugin in bridge host-local loopback; do
		if [[ ! -x "/opt/cni/bin/${plugin}" ]]; then
			echo "--with-containerd-engine: expected /opt/cni/bin/${plugin} after extract" >&2
			exit 1
		fi
	done
	echo "Installed CNI plugins to /opt/cni/bin (bridge, host-local, loopback)"
}

# buildkit_version_at prints the release a buildkitd binary reports
# ("buildkitd github.com/moby/buildkit v0.34.2 <commit>"), or nothing.
buildkit_version_at() {
	"$1" --version 2>/dev/null | awk 'NR == 1 { print $3 }' || true
}

# cni_version_at prints the release of the CNI plugins in a directory, from
# its bridge plugin ("CNI bridge plugin v1.9.1"), or nothing. The plugins
# print --version to stderr, not stdout.
cni_version_at() {
	"$1/bridge" --version 2>&1 | awk 'NR == 1 && $1 == "CNI" { print $4 }' || true
}

# node_env_value prints KEY's value from the node's sandboxd.env or
# cluster.env (the Terraform bootstrap writes the engine to cluster.env),
# or nothing.
node_env_value() {
	local key="$1" f
	for f in "${SANDBOXD_ENV_DIR}/sandboxd.env" "${SANDBOXD_ENV_DIR}/cluster.env"; do
		[[ -r "$f" ]] || continue
		awk -F= -v k="$key" '$1 == k { v = substr($0, length(k) + 2) } END { if (v != "") print v }' "$f"
	done | tail -n 1
}

# upgrade_containerd_engine_tools moves a containerd-engine node that was not
# installed with --with-containerd-engine (the Terraform bootstrap installs
# CNI and BuildKit itself) to the pinned CNI plugins and BuildKit. It only
# replaces what is already there: a node without them is left for the
# bootstrap, which installs them after this script runs.
upgrade_containerd_engine_tools() {
	[[ "$(node_env_value SB_CONTAINER_ENGINE)" == "containerd" ]] || return 0
	local cni_dir have
	cni_dir="$(node_env_value SB_CONTAINERD_CNI_PLUGIN_DIR)"
	cni_dir="${cni_dir:-/opt/cni/bin}"
	if [[ -x "${cni_dir}/bridge" ]]; then
		have="$(cni_version_at "$cni_dir")"
		if [[ "$have" != "$CNI_PLUGINS_VERSION" ]]; then
			if [[ "$cni_dir" == "/opt/cni/bin" ]]; then
				echo "Upgrading CNI plugins ${have:-(unknown version)} to ${CNI_PLUGINS_VERSION}"
				install_cni_plugins
			else
				echo "warning: CNI plugins in ${cni_dir} are ${have:-of an unknown version}; this installer updates /opt/cni/bin only. Install ${CNI_PLUGINS_VERSION} there by hand." >&2
			fi
		fi
	fi
	if [[ -x "${BUILDKIT_BIN_DIR}/buildkitd" ]]; then
		install_buildkit
	fi
}

# install_buildkit sets up BuildKit for image builds on the containerd engine
# (POST /v1/images/build, snapshot from a Dockerfile) exactly as the
# Terraform bootstrap does: the same release, the same two binaries and the
# same unit, each skipped when already there. The bootstrap runs install.sh
# before its own BuildKit step, which it skips when buildkitd and the unit
# exist, so a node where this ran first must end up the same. The bootstrap
# downloads from GitHub only; this goes through the mirror. (Today's
# bootstrap does not pass --with-containerd-engine, so on a Terraform node
# its own step still does the install.)
install_buildkit() {
	if [[ "${BUILDKIT_ROOTLESS:-false}" == "true" ]]; then
		install_buildkit_rootless
		return
	fi
	# Three cases. No buildkitd at all: install it. Ours (BUILDKIT_BIN_DIR,
	# the path this installer and the Terraform bootstrap use) at another
	# version: replace it, so a re-run moves an older node to the pinned
	# release. A buildkitd somewhere else on PATH is the operator's own: leave
	# it alone, as before.
	local ours="${BUILDKIT_BIN_DIR}/buildkitd" have="" upgrade="false" fresh="false"
	if [[ -x "$ours" ]]; then
		have="$(buildkit_version_at "$ours")"
		[[ "$have" == "$BUILDKIT_VERSION" ]] || upgrade="true"
	elif ! command -v buildkitd >/dev/null 2>&1; then
		fresh="true"
	fi
	if [[ "$fresh" == "true" || "$upgrade" == "true" ]]; then
		local arch
		case "$(uname -m)" in
			x86_64|amd64)   arch="amd64" ;;
			aarch64|arm64)  arch="arm64" ;;
			*)
				echo "--with-containerd-engine: unsupported architecture $(uname -m) for BuildKit" >&2
				exit 1
				;;
		esac
		local file="buildkit-${BUILDKIT_VERSION}.linux-${arch}.tar.gz"
		local tmp_dir
		tmp_dir="$(mktemp -d)"
		# shellcheck disable=SC2064  # capture tmp_dir at trap-install time, not at return
		trap "rm -rf '$tmp_dir'" RETURN
		echo "Downloading BuildKit ${BUILDKIT_VERSION} (${arch})"
		if ! fetch_pinned "${tmp_dir}/${file}" buildkit "$file"; then
			echo "--with-containerd-engine: failed to download ${file}, or it failed its checksum" >&2
			exit 1
		fi
		tar -xzf "${tmp_dir}/${file}" -C "$tmp_dir"
		if [[ "$upgrade" == "true" ]]; then
			# Stopped first: a build in progress fails either way when the
			# daemon restarts, and nothing then runs the old binary while
			# it is replaced. enable --now below starts the new one.
			echo "Upgrading BuildKit ${have:-(unknown version)} to ${BUILDKIT_VERSION}"
			systemctl stop buildkit.service || true
		fi
		install -m 0755 "${tmp_dir}/bin/buildkitd" "${BUILDKIT_BIN_DIR}/buildkitd"
		install -m 0755 "${tmp_dir}/bin/buildctl" "${BUILDKIT_BIN_DIR}/buildctl"
		echo "Installed buildkitd and buildctl ${BUILDKIT_VERSION} to ${BUILDKIT_BIN_DIR}"
	fi
	# Our own older unit ran build steps on the host's network: replace it
	# and restart, so a re-run moves an existing node to the sandbox network.
	# Our rootless unit (--no-buildkit-rootless): back to the root one, and
	# the rootless BuildKit's network unit is stopped.
	local restart="false"
	if [[ -f "$BUILDKIT_UNIT_FILE" ]] && buildkit_unit_is_ours_on_host_net "$BUILDKIT_UNIT_FILE"; then
		echo "Moving BuildKit build steps off the host network"
		buildkit_unit > "$BUILDKIT_UNIT_FILE"
		systemctl daemon-reload
		restart="true"
	elif [[ -f "$BUILDKIT_UNIT_FILE" ]] && buildkit_unit_is_ours_rootless "$BUILDKIT_UNIT_FILE"; then
		echo "Moving BuildKit back from rootless to root (--no-buildkit-rootless)"
		buildkit_unit > "$BUILDKIT_UNIT_FILE"
		# The split mode ACL drop-in names the rootless socket's folder.
		rm -f "${BUILDKIT_UNIT_FILE}.d/privilege-split.conf"
		systemctl disable --now aerolvm-build-net.service || true
		systemctl daemon-reload
		restart="true"
	fi
	if [[ ! -f "$BUILDKIT_UNIT_FILE" ]]; then
		buildkit_unit > "$BUILDKIT_UNIT_FILE"
		systemctl daemon-reload
	fi
	systemctl enable --now buildkit.service || echo "warning: buildkit.service failed to start" >&2
	if [[ "$restart" == "true" ]]; then
		systemctl restart buildkit.service || echo "warning: buildkit.service failed to restart" >&2
	fi
}

# buildkit_unit prints the bootstrap's buildkit.service, rendered with the
# socket, namespace and CNI plugin dir this installer writes into
# sandboxd.env (and Terraform's defaults): the containerd worker only, in the
# aerolvm namespace, so builds land in the image store the driver runs from.
#
# Build steps (RUN) join the sandboxes' own CNI network, the aerolvm0 bridge
# that sandboxd describes in /etc/cni/net.d/aerolvm.conflist. So each step
# gets its own network namespace and the same host firewall a sandbox gets:
# the egress floor (cloud metadata and the operator's floor addresses) and
# the node guard (no node ports). sandboxd writes that conflist when it
# starts, so the unit waits for it: ExecStartPre fails until the file is
# there, and Restart retries every 5 s with no start limit.
buildkit_unit() {
	cat <<'UNIT'
[Unit]
Description=BuildKit (aerolvm containerd worker)
Requires=containerd.service
After=containerd.service sandboxd.service
StartLimitIntervalSec=0

[Service]
ExecStartPre=/usr/bin/test -s /etc/cni/net.d/aerolvm.conflist
ExecStart=/usr/local/bin/buildkitd --oci-worker=false --containerd-worker=true --containerd-worker-addr=/run/containerd/containerd.sock --containerd-worker-namespace=aerolvm --containerd-worker-net=cni --containerd-cni-config-path=/etc/cni/net.d/aerolvm.conflist --containerd-cni-binary-dir=/opt/cni/bin
Restart=on-failure
RestartSec=5
Delegate=yes

[Install]
WantedBy=multi-user.target
UNIT
}

# buildkit_unit_is_ours_on_host_net reports whether the unit at $1 is one an
# earlier installer or bootstrap wrote (its Description) that still runs
# build steps on the host's network. Only that unit is replaced on upgrade;
# any other buildkit.service is the operator's and is left alone. Bash
# pattern matching only, no external tools.
buildkit_unit_is_ours_on_host_net() {
	local body
	body="$(<"$1")"
	[[ "$body" == *"Description=BuildKit (aerolvm containerd worker)"* && "$body" == *"--containerd-worker-net=host"* ]]
}

# buildkit_unit_is_ours_rootless reports whether the unit at $1 is the
# rootless one this installer writes (buildkit_rootless_unit).
buildkit_unit_is_ours_rootless() {
	local body
	body="$(<"$1")"
	[[ "$body" == *"Description=BuildKit (aerolvm rootless)"* ]]
}

# install_buildkit_rootless sets up BuildKit's rootless mode
# (plans/security-gaps-m1-m4.md PR 10b, eng review D14): buildkitd runs as
# the aerolvm-build user inside a user namespace RootlessKit makes, with the
# OCI worker, so it never touches containerd; sandboxd imports each build's
# OCI archive itself (SB_CONTAINERD_BUILDKIT_ROOTLESS). Its network is the
# aerolvm.build namespace on the sandboxes' bridge (build_net_unit), so its
# pulls and build steps get the sandboxes' firewall rules. Each build step
# gets a point-to-point link of its own (the CNI ptp plugin,
# buildkit_steps_conflist), and `sandboxd host build-network guard` closes
# the steps' namespace before buildkitd starts, so no step reaches another
# step or this node. Every download is checked against the pins above. A
# buildkit.service that is neither of ours is the operator's and is kept.
install_buildkit_rootless() {
	local arch rk_arch
	case "$(uname -m)" in
		x86_64|amd64)   arch="amd64"; rk_arch="x86_64" ;;
		aarch64|arm64)  arch="arm64"; rk_arch="aarch64" ;;
		*)
			echo "--buildkit-rootless: unsupported architecture $(uname -m) for BuildKit" >&2
			exit 1
			;;
	esac
	# newuidmap/newgidmap map the build user's subordinate ids into its
	# user namespace; the step guard and the ptp plugin's NAT run iptables
	# inside it.
	if ! command -v newuidmap >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; then
		if [[ "${APT_UPDATED:-false}" != "true" ]]; then
			apt-get update
			APT_UPDATED="true"
		fi
		apt-get install -y uidmap iptables
	fi
	local tmp_dir
	tmp_dir="$(mktemp -d)"
	# shellcheck disable=SC2064  # capture tmp_dir at trap-install time, not at return
	trap "rm -rf '$tmp_dir'" RETURN
	# The build user first: RootlessKit is installed for its group alone.
	ensure_buildkit_build_user
	# The release's buildkitd and buildctl, as for root BuildKit, plus the
	# runc its OCI worker runs. Build steps' links come from the node's own
	# CNI plugins (loopback, ptp, host-local).
	local bk_bins=(buildkitd buildctl buildkit-runc)
	local have="" b need="false"
	[[ -x "${BUILDKIT_BIN_DIR}/buildkitd" ]] && have="$(buildkit_version_at "${BUILDKIT_BIN_DIR}/buildkitd")"
	[[ "$have" == "$BUILDKIT_VERSION" ]] || need="true"
	for b in "${bk_bins[@]}"; do
		[[ -x "${BUILDKIT_BIN_DIR}/${b}" ]] || need="true"
	done
	if [[ "$need" == "true" ]]; then
		local file="buildkit-${BUILDKIT_VERSION}.linux-${arch}.tar.gz"
		echo "Downloading BuildKit ${BUILDKIT_VERSION} (${arch}) for rootless mode"
		if ! fetch_pinned "${tmp_dir}/${file}" buildkit "$file"; then
			echo "--buildkit-rootless: failed to download ${file}, or it failed its checksum" >&2
			exit 1
		fi
		tar -xzf "${tmp_dir}/${file}" -C "$tmp_dir"
		systemctl stop buildkit.service 2>/dev/null || true
		for b in "${bk_bins[@]}"; do
			install -m 0755 "${tmp_dir}/bin/${b}" "${BUILDKIT_BIN_DIR}/${b}"
		done
		echo "Installed BuildKit ${BUILDKIT_VERSION} (${bk_bins[*]}) to ${BUILDKIT_BIN_DIR}"
	fi
	if [[ "$(rootlesskit_version_at "${BUILDKIT_BIN_DIR}/rootlesskit")" != "${ROOTLESSKIT_VERSION#v}" ]]; then
		local rk="rootlesskit-${rk_arch}.tar.gz"
		echo "Downloading RootlessKit ${ROOTLESSKIT_VERSION} (${rk_arch})"
		if ! fetch_pinned "${tmp_dir}/${rk}" rootlesskit "$rk"; then
			echo "--buildkit-rootless: failed to download ${rk}, or it failed its checksum" >&2
			exit 1
		fi
		mkdir -p "${tmp_dir}/rk"
		tar -xzf "${tmp_dir}/${rk}" -C "${tmp_dir}/rk"
		install -m 0750 -o root -g "$BUILDKIT_BUILD_USER" "${tmp_dir}/rk/rootlesskit" "${BUILDKIT_BIN_DIR}/rootlesskit"
		echo "Installed RootlessKit ${ROOTLESSKIT_VERSION} to ${BUILDKIT_BIN_DIR}"
	fi
	# Only root and the build user may run RootlessKit: the AppArmor
	# profile below lets whoever runs it make user namespaces, and every
	# other user stays under the host's restriction. Set on every run, so a
	# RootlessKit installed by an earlier run (0755) is narrowed too.
	chown "root:${BUILDKIT_BUILD_USER}" "${BUILDKIT_BIN_DIR}/rootlesskit"
	chmod 0750 "${BUILDKIT_BIN_DIR}/rootlesskit"
	ensure_rootlesskit_apparmor
	# buildkitd's own state, and the CNI state of its steps' links, which
	# the unit binds over /var/lib/cni (the build user cannot write the
	# host's, and must not see the sandboxes' leases).
	install -d -m 0755 /var/lib/cni "$BUILDKIT_ROOTLESS_CONFIG_DIR"
	install -d -m 0700 -o "$BUILDKIT_BUILD_USER" -g "$BUILDKIT_BUILD_USER" \
		"$BUILDKIT_ROOTLESS_STATE_DIR" "${BUILDKIT_ROOTLESS_STATE_DIR}/cni"
	local cni_dir
	cni_dir="$(node_env_value SB_CONTAINERD_CNI_PLUGIN_DIR)"
	cni_dir="${cni_dir:-/opt/cni/bin}"
	if [[ ! -x "${cni_dir}/ptp" ]]; then
		echo "warning: ${cni_dir}/ptp is not there yet; rootless BuildKit starts once the CNI plugins are installed" >&2
	fi
	local restart="false" body
	body="$(buildkit_steps_conflist)"
	if [[ ! -f "${BUILDKIT_ROOTLESS_CONFIG_DIR}/steps.conflist" || "$(<"${BUILDKIT_ROOTLESS_CONFIG_DIR}/steps.conflist")" != "$body" ]]; then
		printf '%s\n' "$body" > "${BUILDKIT_ROOTLESS_CONFIG_DIR}/steps.conflist"
		restart="true"
	fi
	body="$(buildkit_rootless_config "$cni_dir")"
	if [[ ! -f "${BUILDKIT_ROOTLESS_CONFIG_DIR}/buildkitd.toml" || "$(<"${BUILDKIT_ROOTLESS_CONFIG_DIR}/buildkitd.toml")" != "$body" ]]; then
		printf '%s\n' "$body" > "${BUILDKIT_ROOTLESS_CONFIG_DIR}/buildkitd.toml"
		restart="true"
	fi
	body="$(build_net_unit)"
	if [[ ! -f "$BUILD_NET_UNIT_FILE" || "$(<"$BUILD_NET_UNIT_FILE")" != "$body" ]]; then
		printf '%s\n' "$body" > "$BUILD_NET_UNIT_FILE"
		restart="true"
	fi
	body="$(buildkit_rootless_unit)"
	if [[ ! -f "$BUILDKIT_UNIT_FILE" ]] || buildkit_unit_is_ours_rootless "$BUILDKIT_UNIT_FILE" ||
		[[ "$(<"$BUILDKIT_UNIT_FILE")" == *"Description=BuildKit (aerolvm containerd worker)"* ]]; then
		if [[ ! -f "$BUILDKIT_UNIT_FILE" || "$(<"$BUILDKIT_UNIT_FILE")" != "$body" ]]; then
			[[ -f "$BUILDKIT_UNIT_FILE" ]] && echo "Moving BuildKit to rootless mode"
			printf '%s\n' "$body" > "$BUILDKIT_UNIT_FILE"
			restart="true"
		fi
	else
		echo "warning: ${BUILDKIT_UNIT_FILE} is not one this installer wrote; leaving it. Rootless BuildKit needs install.sh's unit." >&2
	fi
	# Privilege mode split: sandboxd's user reaches the socket by an ACL
	# (buildkit_split_dropin). Single has no drop-in. On a switch back the
	# split sandboxd keeps it until it stops: leave_split_mode removes it,
	# so a run that fails before then (on a download) leaves split working.
	local dropin="${BUILDKIT_UNIT_FILE}.d/privilege-split.conf"
	if [[ "${PRIVILEGE_MODE:-single}" == "split" ]]; then
		body="$(buildkit_split_dropin)"
		if [[ ! -f "$dropin" || "$(<"$dropin")" != "$body" ]]; then
			mkdir -p "${dropin%/*}"
			printf '%s\n' "$body" > "$dropin"
			restart="true"
		fi
	elif [[ -f "$dropin" ]] && ! switching_back_to_single; then
		rm -f "$dropin"
		restart="true"
	fi
	if [[ "$restart" == "true" ]]; then
		systemctl daemon-reload
	fi
	# --no-block: the network unit waits for sandboxd's CNI config, which
	# appears when sandboxd starts, later in this run.
	systemctl enable --now --no-block aerolvm-build-net.service buildkit.service ||
		echo "warning: rootless BuildKit failed to start" >&2
	if [[ "$restart" == "true" ]]; then
		systemctl restart --no-block buildkit.service || echo "warning: buildkit.service failed to restart" >&2
	fi
}

# buildkit_steps_conflist prints the CNI config rootless BuildKit's build
# steps get: a point-to-point link each (ptp), from 198.18.0.0/16
# (buildnet.StepRange), with NAT out through RootlessKit. No bridge: no step
# shares a segment with another, so none can spoof another's address.
buildkit_steps_conflist() {
	cat <<'CONF'
{"cniVersion":"1.0.0","name":"aerolvm-build-steps","plugins":[{"type":"loopback"},{"type":"ptp","ipMasq":true,"ipam":{"type":"host-local","ranges":[[{"subnet":"198.18.0.0/16"}]],"routes":[{"dst":"0.0.0.0/0"}]}}]}
CONF
}

# buildkit_rootless_config prints rootless buildkitd's config: the OCI
# worker only, its steps on buildkit_steps_conflist with the CNI plugins in
# $1. A file, not flags: buildkitd v0.34.2's --oci-cni-config-path flag is
# read under another name and has no effect.
buildkit_rootless_config() {
	cat <<TOML
[worker.oci]
  enabled = true
  networkMode = "cni"
  cniConfigPath = "${BUILDKIT_ROOTLESS_CONFIG_DIR}/steps.conflist"
  cniBinaryPath = "$1"
[worker.containerd]
  enabled = false
TOML
}

# rootlesskit_version_at prints the release of a rootlesskit binary
# ("rootlesskit version 3.3.0"), or nothing.
rootlesskit_version_at() {
	"$1" --version 2>/dev/null | awk 'NR == 1 { print $3 }' || true
}

# ensure_buildkit_build_user makes the system user rootless BuildKit runs
# as, with no login and no home of its own, and its subordinate uid and gid
# range: build steps run as ids from it, never as a host account. A range
# the user already has is kept.
ensure_buildkit_build_user() {
	if ! id -u "$BUILDKIT_BUILD_USER" >/dev/null 2>&1; then
		useradd --system --user-group --no-create-home --home-dir "$BUILDKIT_ROOTLESS_STATE_DIR" \
			--shell /usr/sbin/nologin "$BUILDKIT_BUILD_USER"
	fi
	if ! grep -q "^${BUILDKIT_BUILD_USER}:" /etc/subuid 2>/dev/null; then
		usermod --add-subuids "$BUILDKIT_SUBID_RANGE" "$BUILDKIT_BUILD_USER"
	fi
	if ! grep -q "^${BUILDKIT_BUILD_USER}:" /etc/subgid 2>/dev/null; then
		usermod --add-subgids "$BUILDKIT_SUBID_RANGE" "$BUILDKIT_BUILD_USER"
	fi
}

# ensure_rootlesskit_apparmor lets RootlessKit make its user namespace on a
# host that allows that only to programs with an AppArmor profile (Ubuntu
# 23.10 and later: kernel.apparmor_restrict_unprivileged_userns=1). The
# profile names RootlessKit alone, so the restriction stays on for every
# other program.
ensure_rootlesskit_apparmor() {
	local knob="$APPARMOR_USERNS_KNOB"
	[[ -r "$knob" && "$(<"$knob")" == "1" ]] || return 0
	command -v apparmor_parser >/dev/null 2>&1 || return 0
	{
		echo 'abi <abi/4.0>,'
		echo 'include <tunables/global>'
		echo
		echo "profile aerolvm-rootlesskit ${BUILDKIT_BIN_DIR}/rootlesskit flags=(unconfined) {"
		echo '  userns,'
		echo
		echo '  include if exists <local/aerolvm-rootlesskit>'
		echo '}'
	} > "$ROOTLESSKIT_APPARMOR_PROFILE"
	apparmor_parser -r "$ROOTLESSKIT_APPARMOR_PROFILE" || echo "warning: could not load ${ROOTLESSKIT_APPARMOR_PROFILE}; rootless BuildKit may fail to start" >&2
}

# build_net_unit prints aerolvm-build-net.service: root, once per boot, it
# makes the aerolvm.build network namespace on the sandboxes' bridge with
# sandboxd's own CNI config (sandboxd host build-network up). sandboxd (or,
# in privilege mode split, the root helper) writes that config when it
# starts, so the unit waits for it, retrying every 5 s with no start limit.
# Stopping it removes the namespace; buildkit.service stops with it.
build_net_unit() {
	cat <<UNIT
[Unit]
Description=AerolVM rootless BuildKit network (aerolvm.build)
After=sandboxd.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
RemainAfterExit=yes
EnvironmentFile=-/etc/sandboxd/sandboxd.env
EnvironmentFile=-/etc/sandboxd/cluster.env
ExecStartPre=/bin/sh -c 'test -s "\$\${SB_CONTAINERD_CNI_CONF_PATH:-/etc/cni/net.d/aerolvm.conflist}"'
ExecStart=${INSTALL_PREFIX}/sandboxd host build-network up
ExecStop=${INSTALL_PREFIX}/sandboxd host build-network down
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
}

# buildkit_rootless_unit prints the rootless buildkit.service. buildkitd
# runs as the build user in RootlessKit's user namespace, OCI worker only,
# in the aerolvm.build namespace (NetworkNamespacePath): its pulls leave
# from there. Each build step gets a namespace and a point-to-point link of
# its own inside RootlessKit's detached namespace (on 198.19.0.0/24,
# buildnet.UplinkRange), whose traffic leaves through aerolvm.build too.
# `sandboxd host build-network guard` runs first, as RootlessKit's child,
# and closes that namespace: no step reaches another step, the namespace
# itself, RootlessKit's network or aerolvm.build's own addresses, or sends
# from an address that is not its own. buildkitd reads the host's upstream
# resolvers (a loopback stub is not reachable from the namespace) and keeps
# its CNI state in its own folder. Its socket is 0660 to the build user's
# group. Until the namespace is there the start fails and is retried every
# 5 s; restarting the network unit restarts it (PartOf).
buildkit_rootless_unit() {
	cat <<UNIT
[Unit]
Description=BuildKit (aerolvm rootless)
Wants=aerolvm-build-net.service
After=aerolvm-build-net.service
PartOf=aerolvm-build-net.service
StartLimitIntervalSec=0

[Service]
User=${BUILDKIT_BUILD_USER}
Group=${BUILDKIT_BUILD_USER}
Environment=XDG_RUNTIME_DIR=/run/aerolvm-buildkit
RuntimeDirectory=aerolvm-buildkit
RuntimeDirectoryMode=0750
NetworkNamespacePath=/run/netns/aerolvm.build
BindReadOnlyPaths=/run/aerolvm-build-net/resolv.conf:/etc/resolv.conf
BindPaths=${BUILDKIT_ROOTLESS_STATE_DIR}/cni:/var/lib/cni
ExecStart=${BUILDKIT_BIN_DIR}/rootlesskit --state-dir=/run/aerolvm-buildkit/rootlesskit --net=gvisor-tap-vsock --cidr=198.19.0.0/24 --detach-netns --copy-up=/etc ${INSTALL_PREFIX}/sandboxd host build-network guard -- ${BUILDKIT_BIN_DIR}/buildkitd --config ${BUILDKIT_ROOTLESS_CONFIG_DIR}/buildkitd.toml --addr unix:///run/aerolvm-buildkit/buildkitd.sock --root ${BUILDKIT_ROOTLESS_STATE_DIR}
Restart=on-failure
RestartSec=5
Delegate=yes

[Install]
WantedBy=multi-user.target
UNIT
}

# --- Privilege mode split (plans/security-gaps-m1-m4.md M1 PR 10) ----------
#
# sandboxd runs as the sandboxd user with no rights: no capabilities,
# NoNewPrivileges, a read-only system, and write access only to its own
# folders (split_sandboxd_unit). aerolvm-rootd.service, the root helper,
# does its root work over a unix socket (rootd_unit). What else changes:
#   - users: sandboxd (65531), aerolvm-mounts (the mount tools'), the
#     helper socket's group aerolvm, the WASM workers' group (gid 61000);
#   - the helper's binary in ROOTD_BIN_DIR, installed only once the new
#     sandboxd checked its release signature (install_root_helper);
#   - files root made in sandboxd's folders become sandboxd's before every
#     start (`aerolvm-rootd agent-folders` in the unit), and go back to
#     root on a switch back to single (leave_split_mode);
#   - drop-ins (privilege-split.conf) let sandboxd reach the egress
#     gateway's control socket and rootless BuildKit's socket, by owner
#     and by an ACL, never by joining the build user's group.
# Single mode writes exactly the files it wrote before.

# privilege_split_dropin is the drop-in name for a unit's split-mode lines.
privilege_split_dropin() {
	echo "/etc/systemd/system/$1.d/privilege-split.conf"
}

# setup_privilege_mode notes the mode this node ran in and, for split,
# makes the users, the folders and the ACL tool split needs. Before
# install_buildkit: the BuildKit drop-in names sandboxd's user.
setup_privilege_mode() {
	SPLIT_CONFIG_BEFORE="$(split_fingerprint)"
	SPLIT_SHARED_ENV_BEFORE="$(split_shared_env_fingerprint)"
	PREVIOUS_PRIVILEGE_MODE="$(running_privilege_mode)"
	if [[ "$PRIVILEGE_MODE" == "single" && "$PREVIOUS_PRIVILEGE_MODE" == "split" ]]; then
		if [[ -e "$PRIVILEGE_SWITCH_BACK_MARKER" ]]; then
			echo "A switch of this node back to privilege mode single did not finish; finishing it now"
		fi
	fi
	[[ "$PRIVILEGE_MODE" == "split" ]] || return 0
	if ! command -v setfacl >/dev/null 2>&1; then
		if [[ "${APT_UPDATED:-false}" != "true" ]]; then
			apt-get update
			APT_UPDATED="true"
		fi
		apt-get install -y acl
	fi
	ensure_split_users
	# sandboxd reaches rootless BuildKit's socket by an ACL on /run
	# (buildkit_split_dropin). A kernel built without tmpfs ACLs refuses
	# it, and then image builds fail; say so now rather than at a build.
	local probe
	if probe="$(mktemp -p /run aerolvm-acl.XXXXXX 2>/dev/null)"; then
		if ! setfacl -m "u:${SANDBOXD_USER}:r" "$probe" 2>/dev/null; then
			echo "warning: /run takes no ACLs on this kernel (CONFIG_TMPFS_POSIX_ACL), so sandboxd cannot reach rootless BuildKit's socket: image builds will fail in privilege mode split. Sandboxes are not affected." >&2
		fi
		rm -f "$probe"
	fi
	# Root's alone: the upgrader stages binaries here, and root installs
	# them (SB_UPGRADE_STATE_DIR).
	install -d -m 0700 "$SPLIT_UPGRADE_STATE_DIR"
	chmod 0700 "$SPLIT_UPGRADE_STATE_DIR"
	install -d -m 0755 "$ROOTD_BIN_DIR"
	if [[ "$PREVIOUS_PRIVILEGE_MODE" != "split" && -f "$SANDBOXD_ENV_FILE" ]]; then
		echo "Switching this node to privilege mode split: sandboxd will run as the $SANDBOXD_USER user, and its files become that user's when it next starts. Running sandboxes keep running."
		forget_single_upgrade_folder
	fi
}

# forget_single_upgrade_folder removes single mode's upgrade folder, beside
# the database, on a switch of mode either way. Split never uses it (its
# upgrades stage in SPLIT_UPGRADE_STATE_DIR, root's own), and it sits in
# the folder sandboxd's user owns in split: a record or backup left there
# must never reach the root sandboxd's boot recovery after a switch back.
# find, not rm -r: it deletes a link in place of the folder as a link, and
# stays on this file system.
forget_single_upgrade_folder() {
	local dir="/var/lib/sandboxd/upgrade"
	if [[ -e "$dir" || -L "$dir" ]]; then
		echo "Removing single mode's upgrade records (${dir}): the other mode never reads them"
		find "$dir" -xdev -delete
	fi
}

# ensure_split_users makes the users and groups split mode runs as. An
# existing sandboxd user keeps its uid when that uid is its own.
ensure_split_users() {
	local name
	if ! getent group "$ROOTD_SOCKET_GROUP" >/dev/null 2>&1; then
		groupadd --system "$ROOTD_SOCKET_GROUP"
	fi
	if ! getent group "$WASM_WORKER_GID" >/dev/null 2>&1; then
		groupadd --system --gid "$WASM_WORKER_GID" "$WASM_WORKER_GROUP"
	fi
	name="$(getent group "$WASM_WORKER_GID" 2>/dev/null | cut -d: -f1 || true)"
	[[ -n "$name" ]] && WASM_WORKER_GROUP="$name"
	if ! getent passwd "$SANDBOXD_USER" >/dev/null 2>&1; then
		name="$(getent passwd "$SANDBOXD_UID" 2>/dev/null | cut -d: -f1 || true)"
		if [[ -n "$name" ]]; then
			echo "--privilege-mode split: uid $SANDBOXD_UID, which sandboxd runs as, already belongs to the user $name" >&2
			exit 1
		fi
		useradd --system --uid "$SANDBOXD_UID" --user-group --no-create-home --home-dir /var/lib/sandboxd \
			--shell /usr/sbin/nologin "$SANDBOXD_USER"
	fi
	SANDBOXD_UID="$(id -u "$SANDBOXD_USER")"
	# The root helper lets one uid in; others' uids would let them in too.
	case "$SANDBOXD_UID" in
	0 | 1000 | "$WASM_WORKER_GID" | "$ISOLATE_JAIL_ID" | "$JAILER_DEFAULT_ID" | 65532 | 65534)
		echo "--privilege-mode split: the user $SANDBOXD_USER has uid $SANDBOXD_UID, which other processes run as; it needs a uid of its own" >&2
		exit 1
		;;
	esac
	if ! getent passwd "$ROOTD_MOUNT_USER" >/dev/null 2>&1; then
		useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$ROOTD_MOUNT_USER"
	fi
}

# resolve_split_ids reads the ids ensure_split_users made, for a run that
# makes no user (--config-only): a node switched to split by a full run.
resolve_split_ids() {
	local name
	if ! SANDBOXD_UID="$(id -u "$SANDBOXD_USER" 2>/dev/null)" || [[ ! -x "$ROOTD_BIN_DIR/aerolvm-rootd" ]]; then
		echo "--config-only renders privilege mode split for a node a full install.sh --privilege-mode split set up (its users and root helper); run that first" >&2
		exit 1
	fi
	name="$(getent group "$WASM_WORKER_GID" 2>/dev/null | cut -d: -f1 || true)"
	[[ -n "$name" ]] && WASM_WORKER_GROUP="$name"
	return 0
}

# install_root_helper installs the root helper the release signed. The
# downloaded files go under rootswap's names into a folder of root's, and
# the new sandboxd ($1) checks the manifest against the release keys built
# into it and installs only its own checked copy (`sandboxd upgrade
# root-helper`: the check `sandboxd upgrade node` makes, in the same Go
# code). A helper newer than this release's is kept: helpers only add
# calls, and an older one is never installed over it.
install_root_helper() {
	local sandboxd_bin="$1" dir="$2" asset="$3" stage out
	stage="$dir/rootd-stage"
	install -d -m 0700 "$stage"
	install -m 0644 "$dir/$asset" "$stage/aerolvm-rootd"
	install -m 0644 "$dir/$asset.manifest" "$stage/aerolvm-rootd.manifest"
	install -m 0644 "$dir/$asset.sig" "$stage/aerolvm-rootd.sig"
	chmod 0755 "$sandboxd_bin"
	if ! out="$("$sandboxd_bin" upgrade root-helper --from "$stage" --dir "$ROOTD_BIN_DIR" --env-file "$SANDBOXD_ENV_FILE" 2>&1)"; then
		if [[ "$out" == *"refused (older)"* ]]; then
			echo "warning: keeping the newer root helper already in $ROOTD_BIN_DIR ($out)" >&2
			return 0
		fi
		printf '%s\n' "$out" >&2
		echo "--privilege-mode split: the root helper failed its signature check; nothing was installed" >&2
		exit 1
	fi
	printf '%s\n' "$out"
	if [[ "$out" == *"installed root helper"* ]]; then
		ROOTD_CHANGED="true"
	fi
	return 0
}

# install_root_helper_from_source installs the helper built from this
# checkout (--build-from-source). It has no release signature: whoever
# builds from source trusts the checkout, as for sandboxd itself. Any signed
# manifest beside the old helper goes, so it is never taken for this one's.
install_root_helper_from_source() {
	local dst="$ROOTD_BIN_DIR/aerolvm-rootd" before=""
	make build-rootd
	install -d -m 0755 "$ROOTD_BIN_DIR"
	[[ -f "$dst" ]] && before="$(sha256_of "$dst")"
	echo "Installing the root helper built from this checkout; a source build carries no release signature"
	install -m 0755 ./bin/aerolvm-rootd "$dst"
	rm -f "$dst.manifest" "$dst.sig"
	if [[ "$(sha256_of "$dst")" != "$before" ]]; then
		ROOTD_CHANGED="true"
	fi
}

# split_environment prints the sandboxd.env lines of split mode.
split_environment() {
	cat <<EOF

# Privilege mode split (plans/security-gaps-m1-m4.md M1 PR 10): sandboxd
# runs as the $SANDBOXD_USER user with no rights, and aerolvm-rootd.service,
# the root helper, does its root work over its socket. Docker is off for
# sandboxd: its socket is as good as root. Upgrades over the API need root
# to start the upgrader, so they are off; run sudo sandboxd upgrade node or
# install.sh. The upgrader's folder is root's own, and the egress gateway's
# executable lookups use a folder sandboxd can make a socket in.
SB_PRIVILEGE_MODE=split
SB_ROOTD_SOCKET=$ROOTD_SOCKET
SB_DOCKER_ENABLED=false
SB_REMOTE_UPGRADE=false
SB_UPGRADE_STATE_DIR=$SPLIT_UPGRADE_STATE_DIR
SB_ROOTD_BIN_DIR=$ROOTD_BIN_DIR
SB_EGRESS_PROCID_SOCKET=$SPLIT_PROCID_DIR/egress-procid.sock
EOF
}

# write_rootd_env writes the root helper's own settings. sandboxd.env and
# cluster.env load first, so the helper reads every setting sandboxd shares
# with it under the same name (the containerd socket and namespace, the CNI
# folders, the host-port range); these are the helper's alone. Root's file:
# nothing sandboxd writes can change the helper's policy.
write_rootd_env() {
	local uid="${SANDBOXD_UID}"
	mkdir -p "$(dirname "$ROOTD_ENV_FILE")"
	cat > "$ROOTD_ENV_FILE" <<EOF
# The root helper's own settings (install.sh --privilege-mode split).
# The agent it serves: only this uid, in sandboxd.service, may use the socket.
SB_ROOTD_AGENT_UID=$uid
SB_ROOTD_AGENT_CGROUP=sandboxd.service
SB_ROOTD_SOCKET_GROUP=$ROOTD_SOCKET_GROUP
# External storage: the mount tools run as this user, never as root.
SB_ROOTD_MOUNT_USER=$ROOTD_MOUNT_USER
EOF
	chmod 0600 "$ROOTD_ENV_FILE"
}

# split_sandboxd_unit prints sandboxd.service for split mode: the plan's
# hardening (§3.3 "VMs"), started after the root helper and with it. As
# root, before sandboxd starts ("+"): settle an upgrade the machine lost
# half way (the upgrader's files are root's), give sandboxd the files root
# left in its folders, and make the folder for the egress gateway's lookup
# socket. RuntimeDirectory makes /run/sandboxd sandboxd's and keeps it
# across restarts: the sandboxes' files there outlive a sandboxd restart.
# Like root's unit, it does not start while PRIVILEGE_SWITCH_BACK_MARKER is
# there. On a switch back, mark_switch_back and write_environment run
# before write_systemd_unit replaces this unit: a reboot in between would
# start sandboxd as split's user with settings that already say single.
# A split node never has the marker (check_privilege_mode_change refuses
# a split run while it is there), so split runs as before.
split_sandboxd_unit() {
	local groups="$ROOTD_SOCKET_GROUP $WASM_WORKER_GROUP" runtime="sandboxd" writable=""
	# --pat-scope host: sandboxd gives Caddy its public API socket by group.
	if [[ "${PAT_SCOPE:-any}" == "host" ]]; then
		groups+=" caddy"
		runtime+=" sandboxd-public"
	fi
	# --with-firecracker: the helper makes a stage folder of sandboxd's for
	# each VM, <chroot base>/firecracker/<id>/stage, and sandboxd puts files
	# there for the helper to move into the jail (a start's disk copies, the
	# snapshot and template files it shares), but the system is read-only to
	# sandboxd. Only that folder is sandboxd's there; the chroot base, each
	# jail and its chroot stay root's or the jailer user's, so this lifts the
	# read-only mount, not the owners.
	if [[ "${WITH_FIRECRACKER:-false}" == "true" ]]; then
		writable+=" -$JAILER_CHROOT_BASE"
	fi
	cat <<EOF
[Unit]
Description=AerolVM daemon (privilege mode split)
After=aerolvm-rootd.service containerd.service caddy.service network-online.target
Wants=network-online.target
Requires=aerolvm-rootd.service
# The file named below exists only while a switch back to privilege mode
# single is unfinished. sandboxd does not start until install.sh
# --privilege-mode single finishes the switch and removes the file.
ConditionPathExists=!$PRIVILEGE_SWITCH_BACK_MARKER
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
User=$SANDBOXD_USER
Group=$SANDBOXD_USER
SupplementaryGroups=$groups
EnvironmentFile=/etc/sandboxd/sandboxd.env
ExecStartPre=-+$INSTALL_PREFIX/sandboxd upgrade recover --env-file /etc/sandboxd/sandboxd.env
ExecStartPre=+$ROOTD_BIN_DIR/aerolvm-rootd agent-folders --user $SANDBOXD_USER
ExecStartPre=+/usr/bin/install -d -m 0755 -o $SANDBOXD_USER -g $SANDBOXD_USER $SPLIT_PROCID_DIR
ExecStartPre=/bin/mkdir -p /var/lib/sandboxd/mounts
ExecStartPre=/bin/chmod 0700 /var/lib/sandboxd/mounts
ExecStart=$INSTALL_PREFIX/sandboxd
RuntimeDirectory=$runtime
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/sandboxd -$SPLIT_PROCID_DIR -/etc/sandboxd/tls -/etc/sandboxd/cluster-ca$writable
Restart=always
RestartSec=5
# Exit 78: a cluster server below the cluster's active version (see the
# single unit).
RestartPreventExitStatus=78
TimeoutStartSec=60
TimeoutStopSec=30
# Stopping sandboxd stops what runs in its cgroup: sandboxd alone. Every
# sandbox, mount tool and host process lives in a cgroup of its own.
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF
}

# rootd_unit prints aerolvm-rootd.service: the root helper, root, before
# sandboxd. It reads sandboxd's settings and its own (write_rootd_env). It
# is no sandbox's parent: containerd's shims, the mount tools and host
# processes run in cgroups of their own, so a helper restart or crash
# stops no sandbox. systemd restarts it at once; sandboxd retries the calls
# that failed meanwhile (each is idempotent). Restarting it by hand also
# restarts sandboxd (Requires= in sandboxd.service), which no sandbox needs
# either.
rootd_unit() {
	cat <<EOF
[Unit]
Description=AerolVM root helper (aerolvm-rootd)
After=containerd.service network-online.target
Wants=network-online.target
Before=sandboxd.service
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile=/etc/sandboxd/sandboxd.env
EnvironmentFile=-/etc/sandboxd/cluster.env
EnvironmentFile=$ROOTD_ENV_FILE
ExecStart=$ROOTD_BIN_DIR/aerolvm-rootd
Restart=always
RestartSec=1
TimeoutStopSec=15
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF
}

# gateway_split_dropins writes, for split, the egress gateway's drop-ins:
# the control socket becomes sandboxd's user's, and the gateway takes that
# uid (SB_EGRESS_PEER_UIDS) and dials sandboxd's lookup socket where split
# makes it. Single removes them, so the units are today's again.
gateway_split_dropins() {
	local sock svc
	sock="$(privilege_split_dropin aerolvm-egress-gateway.socket)"
	svc="$(privilege_split_dropin aerolvm-egress-gateway.service)"
	if [[ "${PRIVILEGE_MODE:-single}" != "split" ]]; then
		rm -f "$sock" "$svc"
		return 0
	fi
	mkdir -p "${sock%/*}" "${svc%/*}"
	cat > "$sock" <<EOF
# install.sh --privilege-mode split: sandboxd is not root, so the control
# socket is its user's. The gateway checks the peer's uid and cgroup too.
[Socket]
SocketUser=$SANDBOXD_USER
SocketGroup=$SANDBOXD_USER
EOF
	cat > "$svc" <<EOF
# install.sh --privilege-mode split: the gateway takes sandboxd's uid as its
# peer, and dials sandboxd's executable-lookup socket in split's folder.
[Service]
Environment=SB_EGRESS_PEER_UIDS=$SANDBOXD_UID
Environment=SB_EGRESS_PROCID_SOCKET=$SPLIT_PROCID_DIR/egress-procid.sock
EOF
}

# buildkit_split_dropin prints the rootless buildkit.service drop-in of
# split: sandboxd's user may enter BuildKit's runtime folder and use its
# socket, by an ACL on each, set as root. It never joins the build user's
# group, which may run RootlessKit and so make user namespaces. setfacl -P
# skips a symbolic link: the build user owns that folder and could leave a
# link where the socket goes, and root must never add an ACL to what a link
# names. buildkitd makes its socket after it starts, so the socket's ACL
# waits for it, two
# minutes at most. A file system with no ACLs (setup_privilege_mode warns)
# leaves BuildKit running and sandboxd's builds refused, never BuildKit
# restarting in a loop: hence "-", which systemd reads as "a failure here
# does not fail the start".
buildkit_split_dropin() {
	local setfacl
	setfacl="$(command -v setfacl 2>/dev/null || echo /usr/bin/setfacl)"
	cat <<EOF
# install.sh --privilege-mode split: sandboxd's user reaches BuildKit's
# socket by an ACL, not by the build user's group.
[Service]
ExecStartPre=-+$setfacl -P -m u:$SANDBOXD_USER:x /run/aerolvm-buildkit
ExecStartPost=-+/bin/sh -c 'i=0; while [ ! -S /run/aerolvm-buildkit/buildkitd.sock ]; do i=\$\$((i+1)); [ \$\$i -lt 600 ] || exit 1; sleep 0.2; done; exec $setfacl -P -m u:$SANDBOXD_USER:rw /run/aerolvm-buildkit/buildkitd.sock'
EOF
}

# write_privilege_mode_units writes the root helper's unit and env for
# split, or removes ours for single (leave_split_mode stops it first).
write_privilege_mode_units() {
	gateway_split_dropins
	if [[ "${PRIVILEGE_MODE:-single}" != "split" ]]; then
		if [[ -f "$ROOTD_UNIT_FILE" ]] && grep -qxF "Description=AerolVM root helper (aerolvm-rootd)" "$ROOTD_UNIT_FILE"; then
			rm -f "$ROOTD_UNIT_FILE" "$ROOTD_ENV_FILE"
		fi
		return 0
	fi
	write_rootd_env
	rootd_unit > "$ROOTD_UNIT_FILE"
}

# split_fingerprint identifies the files the root helper and the egress
# gateway were started from, besides sandboxd's own: a run that changed one
# restarts that service.
split_fingerprint() {
	{ cat "$ROOTD_UNIT_FILE" "$ROOTD_ENV_FILE" /etc/systemd/system/aerolvm-egress-gateway.socket \
		"$(privilege_split_dropin aerolvm-egress-gateway.socket)" "$(privilege_split_dropin aerolvm-egress-gateway.service)" 2>/dev/null || true; } | cksum | cut -d' ' -f1-2
}

# split_shared_env_fingerprint is the settings the helper shares with
# sandboxd (aerolvm-rootd.service loads sandboxd.env and cluster.env): a run
# that turns V8 isolates or Firecracker on for a split node changes only
# these, and the running helper must start again to serve them.
split_shared_env_fingerprint() {
	{ cat "$SANDBOXD_ENV_FILE" /etc/sandboxd/cluster.env 2>/dev/null || true; } | cksum | cut -d' ' -f1-2
}

# leave_split_mode is the way back to single (--privilege-mode single on a
# split node): sandboxd stops, every file in its folders that sandboxd's
# user owns becomes root's again (other users' files keep their owner, and
# no other file system is entered), and the root helper stops. Its binary
# stays in ROOTD_BIN_DIR for a later switch; the users stay too. Running
# sandboxes keep running, and the root sandboxd that starts next takes them
# over.
leave_split_mode() {
	switching_back_to_single || return 0
	echo "Switching this node back to privilege mode single: sandboxd runs as root again"
	# The steps below remove links and give files back to root; they cannot
	# tell whether what sandboxd's user wrote is honest. The docs say so
	# (privilege-mode.mdx, installer-options.mdx); this says it on the node,
	# on this switch only.
	echo "warning: in single mode, sandboxd runs as root and trusts its database and its files in /var/lib/sandboxd, /etc/sandboxd/tls and /etc/sandboxd/cluster-ca. sandboxd wrote them while it ran without root. This switch gives them back to root and removes links, but does not check what they hold. That includes Firecracker templates and saved VM snapshots, which single uses as they are: if in doubt, rebuild the templates after the switch back. If you think this server was broken into, rebuild the machine instead." >&2
	systemctl stop sandboxd 2>/dev/null || true
	# Rootless BuildKit's split drop-in (the socket's ACL for sandboxd's
	# user) was kept until the split sandboxd stopped
	# (install_buildkit_rootless); single has none.
	local buildkit_dropin="${BUILDKIT_UNIT_FILE}.d/privilege-split.conf"
	if [[ -f "$buildkit_dropin" ]]; then
		rm -f "$buildkit_dropin"
		systemctl daemon-reload
		systemctl restart --no-block buildkit.service || echo "warning: buildkit.service failed to restart" >&2
	fi
	# What the root sandboxd would act on by path at its first boot, and
	# sandboxd's user could write in split, goes first: the upgrade folder
	# (boot recovery reads its records), the runtime folders (sockets and
	# folders are made again at start), and every symbolic link in the
	# data and certificate folders (sandboxd makes none there itself).
	forget_single_upgrade_folder
	local d
	for d in /run/sandboxd /run/sandboxd-public "$SPLIT_PROCID_DIR"; do
		if [[ -e "$d" || -L "$d" ]]; then
			find "$d" -xdev -delete
		fi
	done
	for d in /var/lib/sandboxd /etc/sandboxd/tls /etc/sandboxd/cluster-ca; do
		[[ -d "$d" && ! -L "$d" ]] || continue
		find "$d" -xdev -type l -delete
	done
	local uid gid
	uid="$(id -u "$SANDBOXD_USER" 2>/dev/null || true)"
	gid="$(id -g "$SANDBOXD_USER" 2>/dev/null || true)"
	if [[ -n "$uid" && "$uid" != "0" ]]; then
		for d in /var/lib/sandboxd /run/sandboxd /run/sandboxd-public /etc/sandboxd/tls /etc/sandboxd/cluster-ca; do
			[[ -d "$d" && ! -L "$d" ]] || continue
			find "$d" -xdev -uid "$uid" -exec chown -h root {} +
			find "$d" -xdev -gid "$gid" -exec chgrp -h root {} +
		done
	fi
	systemctl disable --now aerolvm-rootd.service 2>/dev/null || true
	# Single's guest kernel and its build config were sandboxd's user's to
	# change in split, and every new VM boots that kernel: both go while the
	# marker still says the switch is unfinished, so no run, however it
	# stops, keeps them. finish_firecracker_after_switch_back copies the
	# new pair in.
	# Only a file or a link goes here. sandboxd's user could have made a
	# folder (or a pipe, a socket, a device) at either path in split; rm -f
	# cannot remove it, and root does not go into it. At the config's path
	# a folder would also fool the copy: install puts the new config inside
	# the folder and reports success, then sandboxd's VMGENID check and the
	# next run both find no config. A link is removed, never followed. Both
	# paths are checked before either goes, so a stop removes nothing; the
	# marker stays, and the next run, after the operator has looked,
	# finishes the switch.
	local f what
	for f in "$FIRECRACKER_KERNEL_PATH" "${FIRECRACKER_KERNEL_PATH}.config"; do
		[[ ! -L "$f" && -e "$f" && ! -f "$f" ]] || continue
		what="Firecracker's guest kernel file"
		[[ "$f" == "$FIRECRACKER_KERNEL_PATH" ]] || what="the build config file of Firecracker's guest kernel"
		echo "The switch back to privilege mode single stopped: $f should be $what, but it is a folder or another kind of file. sandboxd's user could change it while this node ran in split mode, so the installer does not remove it or look inside it. Check what it holds, remove it (sudo rm -r $f), then run install.sh --privilege-mode single again, with your other flags, to finish the switch back." >&2
		exit 1
	done
	rm -f "$FIRECRACKER_KERNEL_PATH"
	rm -f "${FIRECRACKER_KERNEL_PATH}.config"
	# Done: from here sandboxd.env alone says this node runs single.
	rm -f "$PRIVILEGE_SWITCH_BACK_MARKER"
}

# restart_split_services restarts what split mode's files changed: the
# egress gateway when its socket's owner changed (a mode switch), and the
# root helper when its binary, unit or settings changed. The helper starts
# before sandboxd; a restart stops no sandbox.
restart_split_services() {
	if [[ "$(split_fingerprint)" != "${SPLIT_CONFIG_BEFORE:-}" ]] && systemctl is-active --quiet aerolvm-egress-gateway.socket 2>/dev/null; then
		echo "The egress gateway's socket changed owner; restarting the gateway"
		systemctl stop aerolvm-egress-gateway.service aerolvm-egress-gateway.socket || true
	fi
	[[ "$PRIVILEGE_MODE" == "split" ]] || return 0
	# A switch from single: the root sandboxd stops before the helper
	# starts, so the two never keep the host's firewall at once. Sandboxes
	# keep running; the restart below brings sandboxd back as its user.
	if [[ "$PREVIOUS_PRIVILEGE_MODE" != "split" ]] && systemctl is-active --quiet sandboxd 2>/dev/null; then
		systemctl stop sandboxd
	fi
	if systemctl is-active --quiet aerolvm-rootd 2>/dev/null; then
		if [[ "$ROOTD_CHANGED" == "true" || "$(split_fingerprint)" != "${SPLIT_CONFIG_BEFORE:-}" ||
			"$(split_shared_env_fingerprint)" != "${SPLIT_SHARED_ENV_BEFORE:-}" ]]; then
			echo "Restarting the root helper onto its new binary or settings; sandboxes keep running"
			systemctl restart aerolvm-rootd
		fi
	fi
	systemctl enable --now aerolvm-rootd
}

register_gvisor_runtime() {
	# Idempotently register gVisor's runsc as an alternative OCI runtime in
	# /etc/docker/daemon.json. If runsc isn't already present we download and
	# verify the upstream release first.
	local runsc_bin
	if [[ -n "$RUNSC_PATH" ]]; then
		runsc_bin="$RUNSC_PATH"
	elif command -v runsc >/dev/null 2>&1; then
		runsc_bin="$(command -v runsc)"
	else
		install_runsc_binary
		runsc_bin="/usr/local/bin/runsc"
	fi
	if [[ ! -x "$runsc_bin" ]]; then
		echo "--with-gvisor: runsc binary at $runsc_bin is not executable" >&2
		exit 1
	fi

	install_runsc_shim

	mkdir -p /etc/docker
	local daemon_json="/etc/docker/daemon.json"
	local desired
	desired="$(printf '{"runtimes":{"runsc":{"path":"%s","runtimeArgs":["--host-uds=open"]}}}' "$runsc_bin")"

	# Merge our runtimes.runsc entry into any existing daemon.json instead of
	# replacing the file. jq does this cleanly when present; a Python fallback
	# covers minimal hosts that don't have jq.
	local merged
	if [[ -s "$daemon_json" ]]; then
		if command -v jq >/dev/null 2>&1; then
			merged="$(jq --arg path "$runsc_bin" '.runtimes = (.runtimes // {}) | .runtimes.runsc = {"path": $path, "runtimeArgs": ["--host-uds=open"]}' "$daemon_json")"
		elif command -v python3 >/dev/null 2>&1; then
			merged="$(RUNSC_PATH="$runsc_bin" python3 - <<'PY'
import json, os, sys
path = "/etc/docker/daemon.json"
with open(path) as f:
    cfg = json.load(f)
cfg.setdefault("runtimes", {})
cfg["runtimes"]["runsc"] = {"path": os.environ["RUNSC_PATH"], "runtimeArgs": ["--host-uds=open"]}
print(json.dumps(cfg, indent=2))
PY
)"
		else
			echo "--with-gvisor: neither jq nor python3 available to merge $daemon_json" >&2
			exit 1
		fi
	else
		merged="$desired"
	fi

	# Skip the write+restart if the file already looks right. Avoids restarting
	# Docker for re-runs of the installer, which would kick every running
	# sandbox unnecessarily.
	if [[ -s "$daemon_json" ]] && diff -q <(printf '%s\n' "$merged") "$daemon_json" >/dev/null 2>&1; then
		echo "gVisor runsc runtime already registered in $daemon_json"
		return 0
	fi

	printf '%s\n' "$merged" > "$daemon_json"
	echo "Registered gVisor runtime in $daemon_json (path=$runsc_bin); restarting docker"
	systemctl restart docker
}

write_local_environment() {
	mkdir -p /etc/sandboxd /var/lib/sandboxd /var/lib/sandboxd/mounts /run/sandboxd
	chmod 0700 /var/lib/sandboxd /var/lib/sandboxd/mounts /run/sandboxd
	cat > /etc/sandboxd/sandboxd.env <<EOF
SB_PAT_TOKEN=$PAT_TOKEN
SB_NODE_NAME=$NODE_NAME
SB_API_HOST=127.0.0.1
SB_API_PORT=21212
SB_PUBLIC_HOST=127.0.0.1
SB_DB_PATH=/var/lib/sandboxd/state.db
SB_DOCKER_NETWORK=bridge
SB_TOOLBOX_BINARY_PATH=$TOOLBOX_BINARY_PATH
SB_TOOLBOX_MOUNT_PATH=/usr/local/bin/toolboxd
SB_TOOLBOX_PORT=2280
SB_IDLE_TIMEOUT_MIN=$IDLE_TIMEOUT_MIN
SB_ENABLE_CADDY=false
# No per-sandbox firewall in local mode: a create or update that asks for
# network policy (block-all, address lists, hostname rules, byte caps) is
# refused with 501 network_policy_unenforced instead of being accepted and not
# enforced. SB_ALLOW_UNENFORCED_NETWORK_POLICY=true accepts it unenforced
# (development only); SB_ENABLE_NETWORK_RULES=true enforces it.
SB_ENABLE_NETWORK_RULES=false
SB_MOUNTS_ROOT=/var/lib/sandboxd/mounts
SB_MOUNTS_CRED_DIR=/run/sandboxd
SB_MOUNT_WAIT_TIMEOUT=30s
SB_RECORDING_DIR=/var/lib/toolboxd/recordings
SB_RECORDING_RETENTION=168h
SB_SESSION_BUFFER_BYTES=1048576
SB_L4_PORT_RANGE_START=22000
SB_L4_PORT_RANGE_END=23000
# Local mode runs without Caddy, so TLS-SNI multiplexing is permanently off.
SB_L4_TLS_LISTEN=
SB_L4_TLS_FALLBACK=127.0.0.1:8443
EOF
	chmod 0600 /etc/sandboxd/sandboxd.env
}

# write_egress_gateway_units installs the egress gateway (plans/
# egress-domain-filtering.md D9, CEO D22): a dedicated unprivileged user, a
# root-owned 0600 control socket created by systemd, and the hardened unit.
# The gateway's own env file holds only SB_EGRESS_* settings, never the
# daemon's secrets.
write_egress_gateway_units() {
	if ! id aerolvm-egress >/dev/null 2>&1; then
		useradd --system --no-create-home --shell /usr/sbin/nologin aerolvm-egress
	fi
	mkdir -p /etc/sandboxd
	if [[ ! -f /etc/sandboxd/egress-gateway.env ]]; then
		cat > /etc/sandboxd/egress-gateway.env <<EOF
# Egress gateway settings (setup/config-defaults.md). sandboxd reads the same
# SB_EGRESS_GATEWAY_SOCKET from its own env.
SB_EGRESS_GATEWAY_SOCKET=/run/aerolvm/egress-gateway.sock
SB_EGRESS_DNS_PORT=53054
SB_EGRESS_PROXY_PORT=15080
EOF
		chmod 0644 /etc/sandboxd/egress-gateway.env
	fi
	cat > /etc/systemd/system/aerolvm-egress-gateway.socket <<EOF
[Unit]
Description=AerolVM egress gateway control socket

[Socket]
ListenStream=/run/aerolvm/egress-gateway.sock
SocketUser=root
SocketGroup=root
SocketMode=0600
DirectoryMode=0755

[Install]
WantedBy=sockets.target
EOF
	cat > /etc/systemd/system/aerolvm-egress-gateway.service <<EOF
[Unit]
Description=AerolVM egress gateway (filtering DNS + SNI/Host proxy)
After=network-online.target containerd.service docker.service
Wants=network-online.target
Requires=aerolvm-egress-gateway.socket

[Service]
Type=simple
User=aerolvm-egress
Group=aerolvm-egress
EnvironmentFile=-/etc/sandboxd/egress-gateway.env
ExecStart=$INSTALL_PREFIX/sandboxd egress-gateway
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
StateDirectory=aerolvm-egress
StateDirectoryMode=0700
LimitCORE=0
LimitNOFILE=131072
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
}

write_local_systemd_unit() {
	cat > /etc/systemd/system/sandboxd.service <<EOF
[Unit]
Description=AerolVM daemon (local)
After=docker.service network-online.target
Wants=network-online.target
Requires=docker.service
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
EnvironmentFile=/etc/sandboxd/sandboxd.env
ExecStartPre=/bin/mkdir -p /var/lib/sandboxd/mounts /run/sandboxd
ExecStartPre=/bin/chmod 0700 /var/lib/sandboxd/mounts /run/sandboxd
ExecStart=$INSTALL_PREFIX/sandboxd
MountFlags=shared
Restart=always
RestartSec=5
TimeoutStartSec=60
TimeoutStopSec=30
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF
}

# detect_darwin_docker_host prints the unix:// endpoint of the current user's
# Docker engine. launchd starts the agent with an empty environment, and
# OrbStack / Docker Desktop serve the engine from a socket under $HOME
# (~/.orbstack/run/docker.sock, ~/.docker/run/docker.sock);
# /var/run/docker.sock exists only when Docker Desktop's default-socket option
# is on. Order: DOCKER_HOST, the active docker context, /var/run/docker.sock.
detect_darwin_docker_host() {
	local host=""
	if [[ "${DOCKER_HOST:-}" == unix://* ]]; then
		host="$DOCKER_HOST"
	elif command -v docker >/dev/null 2>&1; then
		host="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
	fi
	if [[ "$host" != unix://* || ! -S "${host#unix://}" ]]; then
		host=""
		if [[ -S /var/run/docker.sock ]]; then
			host="unix:///var/run/docker.sock"
		fi
	fi
	[[ -n "$host" ]] || return 1
	echo "$host"
}

# reuse_darwin_pat_token keeps an existing install's token so re-running the
# installer (the upgrade path) does not lock out clients already holding it.
reuse_darwin_pat_token() {
	if [[ "$PAT_TOKEN_EXPLICIT" == "true" || ! -f "$DARWIN_LAUNCH_AGENT" ]]; then
		return
	fi
	local existing
	existing="$(plutil -extract EnvironmentVariables.SB_PAT_TOKEN raw -o - "$DARWIN_LAUNCH_AGENT" 2>/dev/null || true)"
	if [[ -n "$existing" ]]; then
		PAT_TOKEN="$existing"
	fi
}

# write_launch_agent_plist registers sandboxd as a per-user LaunchAgent: every
# path is under $DARWIN_HOME and every listener is bound to 127.0.0.1.
#   SB_DOCKER_TOOLBOX_LOOPBACK  each sandbox publishes only its toolbox port,
#                               on 127.0.0.1; macOS Local Network privacy
#                               blocks a user process from dialing the Docker
#                               VM's container IPs, but not loopback.
#   SB_SSH_LISTEN_ADDR          the SSH gateway otherwise binds 0.0.0.0:2220.
#   SB_RESOURCE_LIMITS_DISABLED every create carries a disk quota (StorageOpt
#                               size), which dockerd only honours on overlay
#                               over xfs+pquota; the OrbStack / Docker Desktop
#                               VMs reject it with a 500.
# The plist carries the PAT token, so it is created under umask 077.
write_launch_agent_plist() {
	local docker_host="$1"
	local state="$DARWIN_HOME/state"
	local run="$DARWIN_HOME/run"
	mkdir -p "$state" "$DARWIN_HOME/mounts" "$run" "$DARWIN_HOME/logs" "$(dirname "$DARWIN_LAUNCH_AGENT")"
	chmod 0700 "$state" "$DARWIN_HOME/mounts" "$run"
	local old_umask
	old_umask="$(umask)"
	umask 077
	cat > "$DARWIN_LAUNCH_AGENT" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.aerol.sandboxd</string>
	<key>ProgramArguments</key>
	<array>
		<string>$INSTALL_PREFIX/sandboxd</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>DOCKER_HOST</key>
		<string>$docker_host</string>
		<key>SB_PAT_TOKEN</key>
		<string>$PAT_TOKEN</string>
		<key>SB_NODE_NAME</key>
		<string>$NODE_NAME</string>
		<key>SB_API_HOST</key>
		<string>127.0.0.1</string>
		<key>SB_API_PORT</key>
		<string>21212</string>
		<key>SB_PUBLIC_HOST</key>
		<string>127.0.0.1</string>
		<key>SB_SSH_LISTEN_ADDR</key>
		<string>127.0.0.1:2220</string>
		<key>SB_DB_PATH</key>
		<string>$state/state.db</string>
		<key>SB_CREDENTIAL_ENCRYPTION_KEY_PATH</key>
		<string>$state/credential_encryption.key</string>
		<key>SB_SSH_HOST_KEY_PATH</key>
		<string>$state/ssh_host_ed25519_key</string>
		<key>SB_WASM_MODULES_DIR</key>
		<string>$state/wasm/modules</string>
		<key>SB_FIRECRACKER_TEMPLATES_DIR</key>
		<string>$state/firecracker/templates</string>
		<key>SB_PLATFORM_VOLUMES_RECLAIM_MOUNT_ROOT</key>
		<string>$state/volume-reclaim</string>
		<key>SB_DOCKER_NETWORK</key>
		<string>bridge</string>
		<key>SB_DOCKER_TOOLBOX_LOOPBACK</key>
		<string>true</string>
		<key>SB_TOOLBOX_BINARY_PATH</key>
		<string>$TOOLBOX_BINARY_PATH</string>
		<key>SB_TOOLBOX_MOUNT_PATH</key>
		<string>/usr/local/bin/toolboxd</string>
		<key>SB_TOOLBOX_PORT</key>
		<string>2280</string>
		<key>SB_IDLE_TIMEOUT_MIN</key>
		<string>$IDLE_TIMEOUT_MIN</string>
		<key>SB_ENABLE_CADDY</key>
		<string>false</string>
		<key>SB_ENABLE_NETWORK_RULES</key>
		<string>false</string>
		<key>SB_RESOURCE_LIMITS_DISABLED</key>
		<string>true</string>
		<key>SB_MOUNTS_ROOT</key>
		<string>$DARWIN_HOME/mounts</string>
		<key>SB_MOUNTS_CRED_DIR</key>
		<string>$run</string>
		<key>SB_INTERNAL_L4_WAKE_DIR</key>
		<string>$run/l4wake</string>
		<key>SB_RECORDING_DIR</key>
		<string>/var/lib/toolboxd/recordings</string>
		<key>SB_RECORDING_RETENTION</key>
		<string>168h</string>
		<key>SB_SESSION_BUFFER_BYTES</key>
		<string>1048576</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>$DARWIN_HOME/logs/sandboxd.log</string>
	<key>StandardErrorPath</key>
	<string>$DARWIN_HOME/logs/sandboxd.err</string>
</dict>
</plist>
EOF
	umask "$old_umask"
}

# install_darwin_local is --local on macOS: a per-user install, no root.
install_darwin_local() {
	if [[ $EUID -eq 0 ]]; then
		echo "On macOS, run install.sh --local without sudo: it installs into ~/.aerolvm for the current user." >&2
		exit 1
	fi
	local docker_host
	if ! docker_host="$(detect_darwin_docker_host)"; then
		echo "No running Docker engine socket found. Start OrbStack or Docker Desktop and re-run," >&2
		echo "or name it: DOCKER_HOST=unix:///path/to/docker.sock ./install.sh --local" >&2
		exit 1
	fi
	reuse_darwin_pat_token
	install_binaries
	write_launch_agent_plist "$docker_host"
	local domain
	domain="gui/$(id -u)"
	launchctl bootout "$domain/com.aerol.sandboxd" >/dev/null 2>&1 || true
	launchctl bootstrap "$domain" "$DARWIN_LAUNCH_AGENT"

	local healthy="false"
	local _
	for _ in $(seq 1 30); do
		if curl -fsS -o /dev/null http://127.0.0.1:21212/health 2>/dev/null; then
			healthy="true"
			break
		fi
		sleep 1
	done
	if [[ "$healthy" != "true" ]]; then
		echo "sandboxd did not become healthy within 30s; see $DARWIN_HOME/logs/sandboxd.err" >&2
		exit 1
	fi

	echo "AerolVM installed (local mode, current user)"
	echo "PAT token: $PAT_TOKEN"
	echo "Use header: Authorization: Bearer <PAT token>"
	echo "API URL: http://127.0.0.1:21212"
	echo "Health URL: http://127.0.0.1:21212/health"
	echo "Docker engine: $docker_host"
	echo "Service: LaunchAgent com.aerol.sandboxd (starts at login)"
	echo "Files: $DARWIN_HOME (logs in $DARWIN_HOME/logs)"
	echo "Stop: launchctl bootout $domain/com.aerol.sandboxd"
}

if [[ "$CONFIG_ONLY" == "true" ]]; then
	if [[ $EUID -ne 0 ]]; then
		echo "install.sh --config-only must run as root" >&2
		exit 1
	fi
	apply_config_only
	exit 0
fi

if [[ "$LOCAL_MODE" == "true" ]]; then
	if [[ -n "$DOMAIN" || -n "$DNS_PROVIDER" ]]; then
		echo "--local is incompatible with --domain and --dns-provider" >&2
		exit 1
	fi
	if [[ "$(uname -s)" == "Darwin" ]]; then
		install_darwin_local
		exit 0
	fi
	if [[ $EUID -ne 0 ]]; then
		echo "install.sh must run as root (use sudo)" >&2
		exit 1
	fi
	prepare_upgrader_handoff
	# Before install_binaries, so the restart check sees a new binary too.
	record_sandboxd_state
	install_binaries
	write_local_environment
	write_node_settings
	# This branch skips install_packages, so it installs the two parts of it
	# a local server still needs, in the same order: the mount tools (platform
	# volumes and external storage are mounted on the host), then Docker.
	install_mount_tools
	# The local unit hard-Requires docker.service; on Linux we must install
	# the engine here since this branch skips install_packages.
	ensure_docker
	write_local_systemd_unit
	write_egress_gateway_units
	write_healthcheck_script
	write_healthcheck_units
	systemctl daemon-reload
	systemctl enable --now aerolvm-egress-gateway.socket aerolvm-egress-gateway.service
	hand_off_to_upgrader
	restart_sandboxd_if_reconfigured
	systemctl enable --now sandboxd sandboxd-healthcheck.timer
	echo "AerolVM installed (local mode)"
	echo "PAT token: $PAT_TOKEN"
	echo "Use header: Authorization: Bearer <PAT token>"
	echo "API URL: http://127.0.0.1:21212"
	echo "Health URL: http://127.0.0.1:21212/health"
	echo "systemd restart policy: always (5 second backoff, 10 restarts per 5 minutes)"
	echo "Health watchdog: sandboxd-healthcheck.timer probes the liveness socket every 30 seconds and restarts sandboxd only after 3 failed probes in a row over 90 seconds"
	exit 0
fi

if [[ $EUID -ne 0 ]]; then
	echo "install.sh must run as root" >&2
	exit 1
fi

if [[ "$WITH_FIRECRACKER" == "true" ]]; then
	# Before install_packages, so a host without KVM fails before Docker and
	# Caddy are installed on it.
	firecracker_preflight
fi
install_packages
# Before install_buildkit, whose split drop-in names sandboxd's user.
setup_privilege_mode
if [[ "$WITH_GVISOR" == "true" ]]; then
	register_gvisor_runtime
fi
if [[ "$WITH_ISOLATE" == "true" ]]; then
	register_isolate_runtime
fi
if [[ "$WITH_FIRECRACKER" == "true" ]]; then
	install_firecracker
fi
if [[ "$WITH_CONTAINERD_ENGINE" == "true" ]]; then
	install_cni_plugins
	install_buildkit
elif [[ "$BUILDKIT_ROOTLESS" == "true" ]]; then
	# The Terraform bootstrap sets the containerd engine itself, after this
	# script, and installs the CNI plugins; it finds BuildKit here.
	install_buildkit
else
	upgrade_containerd_engine_tools
fi
if [[ "$WITH_NVIDIA_GPU" == "true" ]]; then
	install_nvidia_gpu
fi
if [[ "$WITH_AMD_GPU" == "true" ]]; then
	install_amd_gpu
fi
# Always replace the apt-installed Caddy with a custom build that includes
# caddy-l4 (TCP routing for sandbox-exposed ports). DNS plugin gets folded
# into the same build when --dns-provider is set so we make exactly one
# trip to the Caddy build server.
prepare_upgrader_handoff
# After the hand-off decision, before sandboxd.env and the Caddyfile.
resolve_caddy_admin
place_firecracker_files
install_custom_caddy "$DNS_PROVIDER"
# Before install_binaries, so the restart check sees a new binary too.
record_sandboxd_state
install_binaries
mark_switch_back
write_environment
write_node_settings
prepare_key_custody
write_caddy_env
write_caddy_systemd_dropin
write_route_dns_resolver
write_caddyfile
write_systemd_unit
leave_split_mode
finish_firecracker_after_switch_back
write_privilege_mode_units
write_egress_gateway_units
write_healthcheck_script
write_healthcheck_units

systemctl daemon-reload
restart_split_services
systemctl enable --now aerolvm-egress-gateway.socket aerolvm-egress-gateway.service
hand_off_to_upgrader
finish_firecracker_after_handoff
move_caddy_admin_after_handoff
# Just before sandboxd restarts onto the socket: until then the running
# sandboxd still uses the TCP port.
switch_caddy_admin_to_socket
if [[ "$NO_START" == "true" ]]; then
	# A joiner: cluster-join.sh starts sandboxd once cluster.env and the
	# cluster's server key are in place (see --no-start).
	systemctl enable caddy sandboxd sandboxd-healthcheck.timer
	systemctl start caddy sandboxd-healthcheck.timer
else
	# Before Caddy: a re-run that changed sandboxd's settings restarts it and
	# waits for it, so Caddy starts in front of a sandboxd (and, under
	# --pat-scope host, a public socket) that is already there.
	restart_sandboxd_if_reconfigured
	systemctl enable --now caddy sandboxd sandboxd-healthcheck.timer
fi

echo "AerolVM installed"
if [[ -n "$NODE_COMMAND" ]]; then
	echo "sandboxd: enabled, not started; sandboxd $NODE_COMMAND starts it"
elif [[ "$NO_START" == "true" ]]; then
	echo "sandboxd: enabled, not started (--no-start); cluster-join.sh starts it"
fi
# A joining node takes the cluster's PAT from its join answer, so this
# machine's own one is never the one to use.
if [[ "$NODE_COMMAND" != "join" ]]; then
	echo "PAT token: $PAT_TOKEN"
	echo "Use header: Authorization: Bearer <PAT token>"
fi
if [[ -n "$DOMAIN" ]]; then
	echo "API URL: https://$DOMAIN"
	echo "Health URL: https://$DOMAIN/health"
	echo "Public sandbox URL pattern: https://<docker-short-id>.$DOMAIN"
	echo "TLS: wildcard DNS-01 via $DNS_PROVIDER (one cert covers all subdomains)"
	echo "TLS-SNI multiplexing: ENABLED on :443 (caddy-l4 routes by SNI)"
	echo "  Regular HTTPS sites moved to 127.0.0.1:8443; caddy-l4 forwards"
	echo "  unmatched SNI to that listener. exposeTLSPort() works out of the box."
	if [[ -n "$LB_HEALTH_PORT" ]]; then
		echo "Load-balancer health check: http://<this node>:${LB_HEALTH_PORT}/health (open it to the balancer only)"
	fi
else
	echo "API URL: http://$PUBLIC_HOST:21212"
	echo "Health URL: http://$PUBLIC_HOST:21212/health"
	echo "Public sandbox URL pattern: http://$PUBLIC_HOST/<docker-short-id>/"
fi
echo "TCP port pool: 22000-23000 (open these on the host firewall to publish native TCP ports)"
echo "  This range sits below the Linux ephemeral range (32768-60999) on purpose so the"
echo "  kernel never hands these out as outbound source ports — eliminates random EADDRINUSE"
echo "  failures on ExposeTCPPort. 1000 slots = max concurrent TCP exposures per host."
echo "systemd restart policy: always (5 second backoff, 10 restarts per 5 minutes)"
echo "Health watchdog: sandboxd-healthcheck.timer probes the liveness socket every 30 seconds and restarts sandboxd only after 3 failed probes in a row over 90 seconds"
if [[ -n "$UNPATCHED_CADDY_REASON" ]]; then
	warn_unpatched_caddy "$UNPATCHED_CADDY_REASON"
fi

# init or join: the host is set up; sandboxd does the rest.
if [[ -n "$NODE_COMMAND" ]]; then
	run_node_command
fi
