#!/bin/sh
# toolboxd-init — PID 1 for cold-boot Firecracker guests booted from a
# stock OCI image.
#
# A plain OCI image (alpine, ubuntu, ...) has no init that brings up the
# AerolVM agent, so the host's Create handshake (vsock CID 3 port 1024)
# and exec/files/sessions (HTTP on :2280) have nothing to talk to. The
# cold-boot driver injects this script as init=/usr/local/bin/toolboxd-init
# so the very first userspace process is us: mount the pseudo-filesystems
# toolboxd needs, load the per-sandbox env, then exec the agent as PID 1.
#
# The kernel `ip=` autoconf should configure the interface before userspace,
# but not every host kernel/image combination has CONFIG_IP_PNP wired the way
# we need. Re-apply the same static address from userspace as a fallback before
# toolboxd starts accepting host HTTP traffic on :2280.
#
# This script must run under the guest's /bin/sh (busybox or bash). Keep
# it POSIX and dependency-free. If toolboxd exits, PID 1 exits and the
# kernel panics; boot args carry `panic=1` so the VMM exits cleanly and
# the host's cleanup contract fires rather than leaving a hung guest.

# The pseudo-filesystems toolboxd and the sandbox's programs need. A
# function: the root overlay below moves the root, and they are mounted
# again on the new one.
mount_system() {
	mount -t proc     proc /proc        2>/dev/null || true
	mount -t sysfs    sys  /sys         2>/dev/null || true
	mount -t devtmpfs dev  /dev         2>/dev/null || true
	mount -t tmpfs    tmp  /tmp         2>/dev/null || true

	# Terminals (aerolvm shell, exec -t, SSH) need devpts on /dev/pts:
	# without it, opening /dev/ptmx fails with ENODEV. A container runtime
	# mounts it from the OCI spec; in a VM nothing does but us. It goes
	# after /dev, which would hide it, with the options runc uses (gid 5 is
	# "tty"). One mkdir for every folder below: each command here is a
	# process started on the boot path.
	mkdir -p /dev/pts /dev/shm /dev/mqueue
	mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts /dev/pts 2>/dev/null || true

	# POSIX shared memory (shm_open, sem_open) lives in /dev/shm: Python's
	# multiprocessing, Chromium, PostgreSQL and PyTorch's DataLoader fail
	# without it, and devtmpfs has no such folder. The options and the
	# 64 MiB cap are the container's (containerd's default spec, Docker's
	# default --shm-size), so a program that fits in a container sandbox
	# fits here. The cap is a limit, not a reservation: tmpfs takes memory
	# only as files are written. /dev/mqueue is the container's too (POSIX
	# message queues). A template's snapshot holds both mounts, so its
	# sandboxes resume with them and pay nothing; a template built before
	# them keeps this script as it was on its disk, without them, until it
	# is created again.
	mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=65536k shm /dev/shm 2>/dev/null || true
	mount -t mqueue -o nosuid,nodev,noexec mqueue /dev/mqueue 2>/dev/null || true
}
mount_system

# A writable root, for a template's VM. Its root disk is the template's,
# shared read-only by every sandbox made from it; the host asks for an
# overlay with aerolvm.root_overlay=<disk> on the kernel command line, and
# toolboxd puts an overlayfs over the root with its upper layer on that
# disk. It runs now, while this script is the only process, so the move
# happens under nothing that runs. The template's snapshot is taken later
# with the overlay in place, and every sandbox resumes on its own copy of
# the disk. If the move fails, the root stays read-only, as before.
#
# The sandbox's container_command, when the create has one, comes on the
# same line as aerolvm.cmd=<word>: base64url of the argv as JSON, so the
# word has no character the shell would act on. It is handed to toolboxd
# as it is, in SB_HELD_COMMAND; toolboxd decodes it and holds the command
# until the host says to start it (cmd/toolboxd held_command.go).
root_overlay=""
held_command=""
if [ -r /proc/cmdline ]; then
	read -r cmdline < /proc/cmdline || true
	for arg in $cmdline; do
		case "$arg" in
		aerolvm.root_overlay=*) root_overlay=${arg#aerolvm.root_overlay=} ;;
		aerolvm.cmd=*) held_command=${arg#aerolvm.cmd=} ;;
		esac
	done
fi
if [ -n "$root_overlay" ]; then
	if /usr/local/bin/toolboxd --root-overlay "/dev/$root_overlay"; then
		mount_system
	else
		echo "toolboxd-init: no writable root; it stays read-only" >&2
	fi
fi

find_cmd() {
	if command -v "$1" >/dev/null 2>&1; then
		command -v "$1"
		return 0
	fi
	for dir in /sbin /bin /usr/sbin /usr/bin; do
		if [ -x "$dir/$1" ]; then
			printf '%s\n' "$dir/$1"
			return 0
		fi
	done
	return 1
}

# Per-sandbox environment (token, port) injected alongside this script.
if [ -f /etc/toolboxd.env ]; then
	# shellcheck disable=SC1091
	. /etc/toolboxd.env
	export SB_TOOLBOX_TOKEN SB_TOOLBOX_PORT SB_TOOLBOX_GUEST_IP SB_TOOLBOX_GATEWAY_IP SB_TOOLBOX_NETMASK SB_TOOLBOX_PREFIX_LEN
fi

configure_network() {
	[ -n "${SB_TOOLBOX_GUEST_IP:-}" ] || return 0
	[ -n "${SB_TOOLBOX_GATEWAY_IP:-}" ] || return 0
	[ -n "${SB_TOOLBOX_PREFIX_LEN:-}" ] || return 0

	iface=""
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		for dev in /sys/class/net/*; do
			[ -e "$dev" ] || continue
			name=${dev##*/}
			[ "$name" = "lo" ] && continue
			iface=$name
			break
		done
		[ -n "$iface" ] && break
		sleep 0.1
	done
	[ -n "$iface" ] || return 0

	ip_cmd=$(find_cmd ip || true)
	ifconfig_cmd=$(find_cmd ifconfig || true)
	route_cmd=$(find_cmd route || true)

	if [ -n "$ip_cmd" ]; then
		"$ip_cmd" link set lo up 2>/dev/null || true
		"$ip_cmd" link set "$iface" up 2>/dev/null || true
		"$ip_cmd" addr replace "$SB_TOOLBOX_GUEST_IP/$SB_TOOLBOX_PREFIX_LEN" dev "$iface" 2>/dev/null || true
		"$ip_cmd" route replace default via "$SB_TOOLBOX_GATEWAY_IP" dev "$iface" 2>/dev/null || true
	elif [ -n "$ifconfig_cmd" ]; then
		"$ifconfig_cmd" lo up 2>/dev/null || true
		if [ -n "${SB_TOOLBOX_NETMASK:-}" ]; then
			"$ifconfig_cmd" "$iface" "$SB_TOOLBOX_GUEST_IP" netmask "$SB_TOOLBOX_NETMASK" up 2>/dev/null || true
		else
			"$ifconfig_cmd" "$iface" "$SB_TOOLBOX_GUEST_IP" up 2>/dev/null || true
		fi
		if [ -n "$route_cmd" ]; then
			"$route_cmd" add default gw "$SB_TOOLBOX_GATEWAY_IP" "$iface" 2>/dev/null || true
		fi
	fi
}

configure_network

# Name resolution. A container runtime mounts a resolv.conf in; here the
# host's resolvers are injected beside it and installed now, replacing the
# image's (stock images often ship none, and musl then asks 127.0.0.1, so no
# lookup ever leaves the guest). rm first: the image's may be a symlink.
# Copied with shell builtins only; the image may lack cp.
if [ -f /etc/toolboxd.resolv.conf ]; then
	rm -f /etc/resolv.conf
	while IFS= read -r line || [ -n "$line" ]; do
		printf '%s\n' "$line"
	done < /etc/toolboxd.resolv.conf > /etc/resolv.conf
fi

if [ -n "$held_command" ]; then
	SB_HELD_COMMAND=$held_command
	export SB_HELD_COMMAND
fi

exec /usr/local/bin/toolboxd
