#!/usr/bin/env bash
# build.sh: build the measured guest for confidential Nitro sandboxes (the
# initrd, and the EIF that joins it to the guest kernel), the same bytes
# every time, and compute the PCRs the Nitro System measures for it.
# nitro.env says what is pinned and why.
#
#   packaging/guest-initrd/build.sh --kernel <dir> --out <dir> [--eif-build-source <tarball>] [--check]
#   packaging/guest-initrd/build.sh --verify <dir> [<dir>...]
#   packaging/guest-initrd/build.sh --pcrs <file.eif>
#   packaging/guest-initrd/build.sh --refresh-lock [--eif-build-source <tarball>]
#
# --kernel is a folder with the guest kernel from packaging/guest-kernel
# (a build, or a release's download); the kernel must have the SHA-256
# packaging/guest-kernel/nitro.env pins. The build, each step in a fresh
# linux/amd64 container (Docker):
#   1. builds cmd/aerolvm-guest-init and packs it as the initrd's /init
#      (NITRO_GUEST_GO_IMAGE), with mke2fs and its libraries from the
#      snapshot's packages for the sandbox's encrypted disk;
#   2. builds eif_build from its pinned source and Cargo.lock, and with it
#      the EIF: the kernel, the command line, the initrd and the flags
#      (NITRO_GUEST_RUST_IMAGE);
#   3. computes the EIF's PCRs with the recipe below (pcrs_of) and stops
#      unless they equal the ones eif_build printed.
# It writes four files to <dir>:
#   nitro-guest-initrd_x86_64.cpio.gz  the initrd
#   nitro-guest_x86_64.eif             the EIF a confidential sandbox boots
#   nitro-guest_x86_64.pcrs.json       its PCRs, and what they cover
#   nitro-guest_x86_64.sha256          the three files' SHA-256
# It prints the pin lines for nitro.env; --check fails unless all match.
#
# --verify and --pcrs need no Docker: only bash, od and openssl. --verify
# checks the files in each <dir> (builds, or a release's download): the
# .sha256 file; the EIF's sections (the pinned kernel, command line and
# flags, and the initrd next to it); pcrs.json against the recipe; that
# every <dir> holds the same bytes; and that they are the pinned ones. It
# says which check failed. --pcrs prints the PCRs of any EIF.
#
# --refresh-lock writes a new eif_build.Cargo.lock after a deliberate
# change of NITRO_GUEST_EIF_BUILD_COMMIT.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=packaging/guest-initrd/nitro.env
source "$here/nitro.env"
# The kernel's pins, when this file sits in the repo (--verify and --pcrs
# also run from a copy, as the safety tests do).
if [[ -f "$here/../guest-kernel/nitro.env" ]]; then
	# shellcheck source=packaging/guest-kernel/nitro.env
	source "$here/../guest-kernel/nitro.env"
fi
kernel_name=nitro-guest-kernel_x86_64.bzImage
initrd_name=nitro-guest-initrd_x86_64.cpio.gz
eif_name=nitro-guest_x86_64.eif
pcrs_name=nitro-guest_x86_64.pcrs.json
sums_name=nitro-guest_x86_64.sha256

die() { echo "build.sh: $*" >&2; exit 1; }

# apt_snapshot installs packages from the dated Debian snapshot, so every
# package has one fixed version. apt checks every file against Debian's
# signed index, so plain http is fine; the snapshot's index is past its
# Valid-Until date by design.
apt_snapshot() {
	local snap="http://snapshot.debian.org/archive" key=/usr/share/keyrings/debian-archive-keyring.pgp
	rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list
	printf '%s\n' "Types: deb" "URIs: $snap/debian/$NITRO_GUEST_DEBIAN_SNAPSHOT" \
		"Suites: trixie trixie-updates" "Components: main" "Signed-By: $key" "" \
		"Types: deb" "URIs: $snap/debian-security/$NITRO_GUEST_DEBIAN_SNAPSHOT" \
		"Suites: trixie-security" "Components: main" "Signed-By: $key" \
		>/etc/apt/sources.list.d/debian.sources
	local apt=(-o Acquire::Check-Valid-Until=false -o Acquire::Retries=5 -o Acquire::http::Timeout=60)
	apt-get "${apt[@]}" update -qq
	# shellcheck disable=SC2086 # the package list is words
	apt-get "${apt[@]}" install -y -qq --no-install-recommends $1 >/dev/null
}

# guest_mkfs_files puts mke2fs, its configuration and the libraries it
# loads into the initrd root $1. The init formats the sandbox's encrypted
# disk with it inside the guest, where the disk's key is (plans/security-
# gaps-m1-m4.md §5.2 point 3). The files come from the snapshot's own
# packages, unpacked as they are, never from this image's installed
# copies: their bytes depend on NITRO_GUEST_DEBIAN_SNAPSHOT alone. The
# initrd has no ld.so.cache, so the init runs mke2fs through the loader
# with the library folder named (cmd/aerolvm-guest-init mkfs.go), and so
# does the check at the end: a missing library stops the build here.
guest_mkfs_files() {
	local root="$1" deb lib
	local apt=(-o Acquire::Check-Valid-Until=false -o Acquire::Retries=5 -o Acquire::http::Timeout=60 -o APT::Sandbox::User=root)
	mkdir -p /build/debs /build/pkgs
	# shellcheck disable=SC2086 # the package list is words
	(cd /build/debs && apt-get "${apt[@]}" download $NITRO_GUEST_MKFS_PACKAGES >/dev/null)
	for deb in /build/debs/*.deb; do dpkg-deb -x "$deb" /build/pkgs; done
	install -D -m 0755 /build/pkgs/usr/sbin/mke2fs "$root/sbin/mke2fs"
	install -D -m 0644 /build/pkgs/etc/mke2fs.conf "$root/etc/mke2fs.conf"
	install -D -m 0755 "$(readlink -f /build/pkgs/usr/lib64/ld-linux-x86-64.so.2)" "$root/lib/ld-linux-x86-64.so.2"
	for lib in $NITRO_GUEST_MKFS_LIBS; do
		install -D -m 0644 "$(readlink -f "/build/pkgs/usr/lib/x86_64-linux-gnu/$lib")" "$root/lib/$lib"
	done
	# mke2fs reads /etc/mtab to refuse a mounted disk; the guest's is the
	# kernel's list, as on any Linux system.
	ln -s /proc/self/mounts "$root/etc/mtab"
	local version
	version="$(chroot "$root" /lib/ld-linux-x86-64.so.2 --library-path /lib /sbin/mke2fs -V 2>&1)" ||
		die "the packed mke2fs does not run (a library missing from NITRO_GUEST_MKFS_LIBS?): $version"
	echo "mke2fs: ${version%%$'\n'*}"
}

# inside_initrd runs in the Go container: /src is the repo and /recipe
# this folder (both read-only); /work gets initrd.cpio.gz.
inside_initrd() {
	export DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC
	umask 022
	apt_snapshot "$NITRO_GUEST_GO_PACKAGES"
	echo "toolchain: $(go version); $(cpio --version | head -1); $(gzip --version | head -1)"
	mkdir -p /build/root/dev /build/root/proc /build/root/sys
	# The init: static, no VCS stamp, no paths of this machine, no build ID,
	# and only the standard library (guest-init.mod has no requires; GOPROXY
	# off would stop any download).
	(cd /src && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS='' \
		GOCACHE=/build/gocache go build -modfile=/recipe/guest-init.mod -trimpath -buildvcs=false \
		-ldflags='-s -w -buildid=' -o /build/root/init "$NITRO_GUEST_INIT_PACKAGE")
	guest_mkfs_files /build/root
	cd /build/root
	chmod 0755 . dev proc sys init
	find . -exec touch -h -d "@$NITRO_GUEST_SOURCE_DATE_EPOCH" {} +
	# Sorted names, owner root, no device or inode numbers of this machine,
	# and a gzip with no name or time in it.
	find . -print0 | LC_ALL=C sort -z |
		cpio --null --create --format=newc --reproducible --owner=0:0 --quiet |
		gzip -9 -n >/work/initrd.cpio.gz
	chown "$HOST_UID:$HOST_GID" /work/initrd.cpio.gz
}

# eif_build_dep is the line in eif_build/Cargo.toml that pulls in the
# library with its default kms feature (the AWS SDK, for signing with KMS);
# manifest_without_kms turns that feature off. The build stops if the line
# moved, rather than build with the AWS SDK.
eif_build_dep='aws-nitro-enclaves-image-format = { version = "0.9", path = ".." }'
manifest_without_kms() {
	local manifest=eif_build/Cargo.toml content
	grep -qxF "$eif_build_dep" "$manifest" || die "$manifest has no line '$eif_build_dep'"
	content="$(<"$manifest")"
	printf '%s\n' "${content/"$eif_build_dep"/${eif_build_dep% \}}, default-features = false \}}" >"$manifest"
	grep -qxF 'aws-nitro-enclaves-image-format = { version = "0.9", path = "..", default-features = false }' "$manifest" ||
		die "could not turn off the kms feature in $manifest"
}

# inside_eif runs in the Rust container: /recipe is this folder
# (read-only); /work holds eif-src.tar.gz, kernel.bzImage and
# initrd.cpio.gz, and gets guest.eif and eif_build.out (or, for
# refresh-lock, eif_build.Cargo.lock).
inside_eif() {
	local mode="$1"
	export DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC CARGO_NET_RETRY=5
	umask 022
	apt_snapshot "$NITRO_GUEST_RUST_PACKAGES"
	echo "toolchain: $(rustc --version); $(cargo --version)"
	mkdir -p /build
	tar -xzf /work/eif-src.tar.gz -C /build --no-same-owner
	mv /build/aws-nitro-enclaves-image-format-* /build/src
	cd /build/src
	manifest_without_kms
	if [[ "$mode" == refresh-lock ]]; then
		cargo generate-lockfile
		install -m 0644 Cargo.lock /work/eif_build.Cargo.lock
		chown "$HOST_UID:$HOST_GID" /work/eif_build.Cargo.lock
		return
	fi
	cp /recipe/eif_build.Cargo.lock Cargo.lock
	# From eif_build's own folder: this workspace uses Cargo's first
	# resolver, which turns on the default features of the package in the
	# current folder (the library's kms) even with -p eif_build.
	(cd eif_build && cargo build --locked --release)
	# shellcheck disable=SC2086 # the flags are words
	./target/release/eif_build --arch x86_64 --algo sha384 \
		--kernel /work/kernel.bzImage --cmdline "$NITRO_GUEST_CMDLINE" --ramdisk /work/initrd.cpio.gz \
		$NITRO_GUEST_EIF_FLAGS --build-time "$NITRO_GUEST_EIF_BUILD_TIME" \
		--name "$NITRO_GUEST_EIF_NAME" --version "$NITRO_GUEST_EIF_VERSION" \
		--output /work/guest.eif >/work/eif_build.out
	cat /work/eif_build.out
	chown "$HOST_UID:$HOST_GID" /work/guest.eif /work/eif_build.out
}

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi | cut -d' ' -f1
}

# The PCR recipe, from the EIF format's README ("EIF Measurements") and the
# EC2 guide's "Attest a Nitro Sandbox":
#   - A PCR starts as 48 zero bytes. A PCR measured once holds
#     SHA-384(48 zero bytes || SHA-384(data)) (measure).
#   - PCR0: the data of the kernel, command line and every ramdisk section,
#     in file order, then the header's flags without the ARM64 bit as two
#     big-endian bytes (none when that is 0).
#   - PCR1: the kernel, the command line and the first ramdisk.
#   - PCR2: the ramdisks after the first; with one ramdisk, empty data.
#   - PCR6: the whole file, up to the end of its last section.
# Only section data counts for PCR0 to PCR2, never headers or metadata.
measure() {
	{ head -c 48 /dev/zero; openssl dgst -sha384 -binary; } | openssl dgst -sha384 -binary | od -An -tx1 -v | tr -d ' \n'
}

# eif_parse <file> reads the EIF header and sets EIF_FLAGS, EIF_SIZE,
# EIF_EXTENT and EIF_SECTIONS (one "type offset size" line per section, in
# file order). It refuses a file that is not a consistent EIF.
eif_parse() {
	local f="$1" n i j off size sh sh_size
	[[ -f "$f" ]] || die "$f: no such file"
	[[ "$(head -c 4 "$f")" == ".eif" ]] || die "$f is not an EIF (no .eif magic)"
	EIF_SIZE="$(wc -c <"$f" | tr -d ' ')"
	(( EIF_SIZE >= 548 )) || die "$f is shorter than an EIF header"
	# shellcheck disable=SC2207 # numbers only
	local hdr=($(od -An -tu1 -v -N 548 "$f"))
	(( ${#hdr[@]} == 548 )) || die "$f: cannot read its header"
	EIF_FLAGS=$((hdr[6] * 256 + hdr[7]))
	n=$((hdr[26] * 256 + hdr[27]))
	(( n >= 2 && n <= 32 )) || die "$f has $n sections (an EIF has 2 to 32)"
	EIF_SECTIONS="" EIF_EXTENT=548
	for ((i = 0; i < n; i++)); do
		off=0 size=0
		for ((j = 0; j < 8; j++)); do
			off=$((off * 256 + hdr[28 + 8 * i + j]))
			size=$((size * 256 + hdr[284 + 8 * i + j]))
		done
		(( off >= 548 && off + 12 + size <= EIF_SIZE )) || die "$f: section $i (offset $off, $size bytes) is outside the file"
		# shellcheck disable=SC2207 # numbers only
		sh=($(od -An -tu1 -v -j "$off" -N 12 "$f"))
		sh_size=0
		for ((j = 4; j < 12; j++)); do sh_size=$((sh_size * 256 + sh[j])); done
		(( sh_size == size )) || die "$f: section $i's header says $sh_size bytes, the file header $size"
		EIF_SECTIONS+="$((sh[0] * 256 + sh[1])) $off $size"$'\n'
		(( off + 12 + size > EIF_EXTENT )) && EIF_EXTENT=$((off + 12 + size))
	done
	return 0
}

# section <file> <offset> <size>: one section's data (after its 12-byte
# header). tail stops with SIGPIPE when head has its bytes, which is not an
# error here; eif_parse already checked the section is inside the file.
section() { { tail -c +"$(($2 + 13))" "$1" 2>/dev/null || true; } | head -c "$3"; }

# stream <file> <0|1|2>: the bytes PCR0, PCR1 or PCR2 measures (eif_parse first).
stream() {
	local f="$1" which="$2" typ off size ramdisks=0 fold
	while read -r typ off size; do
		case "$typ" in
		1 | 2) [[ "$which" == 2 ]] || section "$f" "$off" "$size" ;;
		3)
			if ((ramdisks == 0)); then
				[[ "$which" == 2 ]] || section "$f" "$off" "$size"
			else
				[[ "$which" == 1 ]] || section "$f" "$off" "$size"
			fi
			ramdisks=$((ramdisks + 1))
			;;
		esac
	done <<<"$EIF_SECTIONS"
	fold=$((EIF_FLAGS & 0xFFFE))
	if [[ "$which" == 0 ]] && ((fold != 0)); then
		# shellcheck disable=SC2059 # the format is the two octal escapes
		printf "\\$(printf %03o $((fold >> 8)))\\$(printf %03o $((fold & 255)))"
	fi
	return 0
}

# pcrs_of <file> sets PCR0, PCR1, PCR2 and PCR6 for an EIF.
pcrs_of() {
	eif_parse "$1"
	PCR0="$(stream "$1" 0 | measure)"
	PCR1="$(stream "$1" 1 | measure)"
	PCR2="$(stream "$1" 2 | measure)"
	PCR6="$(head -c "$EIF_EXTENT" "$1" | measure)"
}

# pcrs_json prints nitro-guest_x86_64.pcrs.json for the files in <dir>:
# the PCRs, the files they cover, and the PUT /enclave settings this EIF
# needs: confidential (direct mode has no NSM), no debug mode (it zeroes
# the PCRs), and the flags' own settings (a launch with others fails).
pcrs_json() {
	local dir="$1" flags=$((NITRO_GUEST_EIF_FLAGS_HEX))
	on() { if ((flags & $1)); then echo true; else echo false; fi; }
	printf '{\n'
	printf '  "HashAlgorithm": "SHA384",\n'
	printf '  "PCR0": "%s",\n  "PCR1": "%s",\n  "PCR2": "%s",\n  "PCR6": "%s",\n' "$PCR0" "$PCR1" "$PCR2" "$PCR6"
	printf '  "eif": "%s",\n  "eif_sha256": "%s",\n' "$eif_name" "$(sha256 "$dir/$eif_name")"
	printf '  "kernel": "%s",\n  "kernel_sha256": "%s",\n' "$kernel_name" "$KERNEL_SHA"
	printf '  "initrd": "%s",\n  "initrd_sha256": "%s",\n' "$initrd_name" "$(sha256 "$dir/$initrd_name")"
	printf '  "cmdline": "%s",\n' "$NITRO_GUEST_CMDLINE"
	printf '  "eif_flags": "%s",\n' "$NITRO_GUEST_EIF_FLAGS_HEX"
	printf '  "enclave": {"direct_mode": false, "debug_mode": false, "cpu_overcommit": %s, "cpu_accounting": %s, "hotplug_mode": %s}\n' \
		"$(on 0x800)" "$(on 0x1000)" "$(on 0x100)"
	printf '}\n'
}

sums() {
	local dir="$1" f
	for f in "$initrd_name" "$eif_name" "$pcrs_name"; do
		echo "$(sha256 "$dir/$f")  $f"
	done
}

# check_eif <dir> checks that the EIF in <dir> is the measured guest: one
# kernel (the pinned one), the pinned command line, one ramdisk (the initrd
# next to it), metadata, no signature, the pinned flags and nothing after
# its last section. It sets the PCRs and KERNEL_SHA.
check_eif() {
	local dir="$1" f="$1/$eif_name" typ off size kinds=""
	pcrs_of "$f"
	while read -r typ off size; do
		[[ -n "$typ" ]] || continue
		kinds+="$typ"
		case "$typ" in
		1) KERNEL_SHA="$(section "$f" "$off" "$size" | sha256)" ;;
		2) [[ "$(section "$f" "$off" "$size")" == "$NITRO_GUEST_CMDLINE" ]] || die "$f: its command line is not NITRO_GUEST_CMDLINE" ;;
		3) [[ "$(section "$f" "$off" "$size" | sha256)" == "$(sha256 "$dir/$initrd_name")" ]] || die "$f: its ramdisk is not $dir/$initrd_name" ;;
		esac
	done <<<"$EIF_SECTIONS"
	[[ "$kinds" == 1253 ]] || die "$f: sections of types $kinds, want kernel, command line, metadata, ramdisk (1253)"
	[[ "$KERNEL_SHA" == "${NITRO_KERNEL_SHA256_X86_64:-}" ]] || die "$f: its kernel has SHA-256 $KERNEL_SHA, not the pinned guest kernel's (${NITRO_KERNEL_SHA256_X86_64:-unknown})"
	[[ "$(printf '0x%04x' "$EIF_FLAGS")" == "$NITRO_GUEST_EIF_FLAGS_HEX" ]] || die "$f: flags $(printf '0x%04x' "$EIF_FLAGS"), want $NITRO_GUEST_EIF_FLAGS_HEX"
	[[ "$EIF_EXTENT" == "$EIF_SIZE" ]] || die "$f: $((EIF_SIZE - EIF_EXTENT)) bytes after its last section"
}

pins() {
	echo "NITRO_GUEST_INITRD_SHA256_X86_64=$1"
	echo "NITRO_GUEST_EIF_SHA256_X86_64=$2"
	echo "NITRO_GUEST_PCR0_X86_64=$PCR0"
	echo "NITRO_GUEST_PCR1_X86_64=$PCR1"
	echo "NITRO_GUEST_PCR2_X86_64=$PCR2"
	echo "NITRO_GUEST_PCR6_X86_64=$PCR6"
}

pinned() {
	[[ "$1" == "$NITRO_GUEST_INITRD_SHA256_X86_64" && "$2" == "$NITRO_GUEST_EIF_SHA256_X86_64" &&
		"$PCR0" == "$NITRO_GUEST_PCR0_X86_64" && "$PCR1" == "$NITRO_GUEST_PCR1_X86_64" &&
		"$PCR2" == "$NITRO_GUEST_PCR2_X86_64" && "$PCR6" == "$NITRO_GUEST_PCR6_X86_64" ]]
}

# verify checks build outputs (see the top of this file). The first
# failures say a build is broken or the builds differ (not reproducible);
# the last says nitro.env needs the new pins (or the change was a mistake).
verify() {
	[[ $# -gt 0 ]] || die "--verify needs at least one folder"
	local dir f first="" this
	for dir in "$@"; do
		for f in "$initrd_name" "$eif_name" "$pcrs_name" "$sums_name"; do
			[[ -s "$dir/$f" ]] || die "$dir has no $f"
		done
		[[ "$(cat "$dir/$sums_name")" == "$(sums "$dir")" ]] || die "$dir/$sums_name does not match the files next to it"
		check_eif "$dir"
		[[ "$(cat "$dir/$pcrs_name")" == "$(pcrs_json "$dir")" ]] ||
			die "$dir/$pcrs_name does not hold the PCRs the recipe computes from $eif_name (PCR0 $PCR0)"
		this="$(sha256 "$dir/$initrd_name") $(sha256 "$dir/$eif_name") $(sha256 "$dir/$pcrs_name")"
		echo "$dir: initrd $(sha256 "$dir/$initrd_name"), EIF $(sha256 "$dir/$eif_name"), PCR0 $PCR0"
		if [[ -z "$first" ]]; then
			first="$this"
		elif [[ "$this" != "$first" ]]; then
			die "the builds differ: the build is not reproducible"
		fi
	done
	[[ $# -lt 2 ]] || echo "all $# builds are the same bytes"
	local initrd_sha eif_sha
	read -r initrd_sha eif_sha _ <<<"$first"
	if ! pinned "$initrd_sha" "$eif_sha"; then
		pins "$initrd_sha" "$eif_sha"
		die "the files differ from the pins in nitro.env (the lines above are the new values)"
	fi
	echo "the files match the pins: PCR0 $PCR0"
}

fetch_eif_build_source() {
	local dest="$1" src="$2" got header commit
	if [[ -n "$src" ]]; then
		cp "$src" "$dest"
	else
		echo "build.sh: downloading eif_build at $NITRO_GUEST_EIF_BUILD_COMMIT"
		curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20 -o "$dest" "$NITRO_GUEST_EIF_BUILD_SOURCE_URL"
	fi
	got="$(sha256 "$dest")"
	[[ "$got" == "$NITRO_GUEST_EIF_BUILD_SOURCE_SHA256" ]] || die "the eif_build source has SHA-256 $got, want $NITRO_GUEST_EIF_BUILD_SOURCE_SHA256"
	# A git archive names its commit in its first header (pax "comment").
	header="$(gzip -dc "$dest" 2>/dev/null | head -c 1024 | tail -c 512 | tr -d '\000' || true)"
	commit="$(sed -n 's/^52 comment=\([0-9a-f]\{40\}\)$/\1/p' <<<"$header")"
	[[ "$commit" == "$NITRO_GUEST_EIF_BUILD_COMMIT" ]] || die "the eif_build source names commit '${commit}', want $NITRO_GUEST_EIF_BUILD_COMMIT"
}

case "${1:-}" in
	--inside-initrd) inside_initrd; exit 0 ;;
	--inside-eif) inside_eif "${2:?}"; exit 0 ;;
	--verify) shift; verify "$@"; exit 0 ;;
	--pcrs)
		pcrs_of "${2:?--pcrs needs an EIF}"
		printf 'PCR0=%s\nPCR1=%s\nPCR2=%s\nPCR6=%s\n' "$PCR0" "$PCR1" "$PCR2" "$PCR6"
		exit 0
		;;
esac

kernel_dir="" out="" eif_source="" check=0 mode=build
while [[ $# -gt 0 ]]; do
	case "$1" in
		--kernel) kernel_dir="${2:?--kernel needs a folder}"; shift 2 ;;
		--out) out="${2:?--out needs a folder}"; shift 2 ;;
		--eif-build-source) eif_source="${2:?--eif-build-source needs a file}"; shift 2 ;;
		--check) check=1; shift ;;
		--refresh-lock) mode=refresh-lock; shift ;;
		*) die "unknown flag $1 (see the top of this file)" ;;
	esac
done
command -v docker >/dev/null || die "needs docker"
repo="$(cd "$here/../.." && pwd)"

work="$(mktemp -d)"
cleanup() {
	rm -f "$work/eif-src.tar.gz" "$work/kernel.bzImage" "$work/initrd.cpio.gz" "$work/guest.eif" \
		"$work/eif_build.out" "$work/eif_build.Cargo.lock"
	rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT
fetch_eif_build_source "$work/eif-src.tar.gz" "$eif_source"

run_in() {
	docker run --rm --platform linux/amd64 -v "$here:/recipe:ro" -v "$work:/work" \
		-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$@"
}

if [[ "$mode" == refresh-lock ]]; then
	run_in "$NITRO_GUEST_RUST_IMAGE" bash /recipe/build.sh --inside-eif refresh-lock
	cp "$work/eif_build.Cargo.lock" "$here/eif_build.Cargo.lock"
	echo "build.sh: wrote $here/eif_build.Cargo.lock"
	exit 0
fi

[[ -n "$kernel_dir" && -n "$out" ]] || die "--kernel <dir> and --out <dir> are required"
kernel="$kernel_dir/$kernel_name"
[[ -f "$kernel" ]] || die "$kernel_dir has no $kernel_name"
got="$(sha256 "$kernel")"
[[ "$got" == "${NITRO_KERNEL_SHA256_X86_64:-}" ]] || die "$kernel has SHA-256 $got, not the guest kernel packaging/guest-kernel/nitro.env pins"
cp "$kernel" "$work/kernel.bzImage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

run_in -v "$repo:/src:ro" "$NITRO_GUEST_GO_IMAGE" bash /recipe/build.sh --inside-initrd
run_in "$NITRO_GUEST_RUST_IMAGE" bash /recipe/build.sh --inside-eif build

install -m 0644 "$work/initrd.cpio.gz" "$out/$initrd_name"
install -m 0644 "$work/guest.eif" "$out/$eif_name"
check_eif "$out"
# The recipe must give what AWS's own tool printed.
for n in 0 1 2 6; do
	printed="$(sed -n 's/^ *"PCR'"$n"'": "\([0-9a-f]\{96\}\)",\{0,1\}$/\1/p' "$work/eif_build.out")"
	mine="PCR$n"
	[[ "$printed" == "${!mine}" ]] || die "PCR$n: the recipe computes ${!mine}, eif_build printed '${printed}'"
done
pcrs_json "$out" >"$out/$pcrs_name"
sums "$out" >"$out/$sums_name"
initrd_sha="$(sha256 "$out/$initrd_name")"
eif_sha="$(sha256 "$out/$eif_name")"
echo "build.sh: built $out/$eif_name ($EIF_SIZE bytes); its PCRs match eif_build's"
pins "$initrd_sha" "$eif_sha"
if [[ "$check" == 1 ]]; then
	pinned "$initrd_sha" "$eif_sha" || die "the files differ from the pins in nitro.env"
	echo "build.sh: every file and PCR matches the pins in nitro.env"
fi
