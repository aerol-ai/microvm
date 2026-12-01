#!/usr/bin/env bash
# build.sh: build the guest kernel for Firecracker on AWS Nitro (nitro.env
# says which source, toolchain and config, and why), the same bytes every
# time.
#
#   packaging/guest-kernel/build.sh --out <dir> [--source <tarball>] [--jobs <n>] [--check]
#   packaging/guest-kernel/build.sh --verify <dir> [<dir>...]
#   packaging/guest-kernel/build.sh --refresh-config [--source <tarball>]
#
# It takes the kernel source (NITRO_KERNEL_SOURCE_URL, or a copy given with
# --source) only when it has the pinned SHA-256 and names the pinned
# commit. Then it builds in a fresh container of NITRO_KERNEL_BUILD_IMAGE
# (Docker, linux/amd64) with nitro-x86_64.config and the fixed build
# stamps, and writes three files to <dir>:
#   nitro-guest-kernel_x86_64.bzImage  the EFI-stub bzImage Firecracker boots
#   nitro-guest-kernel_x86_64.config   the config it was built with
#   nitro-guest-kernel_x86_64.sha256   both files' SHA-256, as sha256sum prints them
# It prints the two pin lines for nitro.env; --check fails unless both
# files match the pins there.
#
# --verify needs no Docker: it checks the files in each <dir> (builds, or a
# release's download) against their .sha256 file, against each other and
# against the pins, and says which check failed.
#
# The build stops if `make olddefconfig` would change the config: the
# source or the toolchain then differs from the one the config was made
# with. --refresh-config runs olddefconfig on the checked-in config and
# writes the result back, after a deliberate change to the config, the
# source or the toolchain.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=packaging/guest-kernel/nitro.env
source "$here/nitro.env"
name=nitro-guest-kernel_x86_64

die() { echo "build.sh: $*" >&2; exit 1; }

# inside runs in the build container: /recipe is this folder (read-only),
# /in holds source.tar.gz (read-only), /out gets the result.
inside() {
	local mode="$1"
	export DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC
	umask 022
	# The toolchain, from the snapshot the image was made from. apt checks
	# every file against Debian's signed index, so plain http is fine; the
	# snapshot's index is past its Valid-Until date by design.
	local snap="http://snapshot.debian.org/archive" key=/usr/share/keyrings/debian-archive-keyring.pgp
	printf '%s\n' "Types: deb" "URIs: $snap/debian/$NITRO_KERNEL_DEBIAN_SNAPSHOT" \
		"Suites: trixie trixie-updates" "Components: main" "Signed-By: $key" "" \
		"Types: deb" "URIs: $snap/debian-security/$NITRO_KERNEL_DEBIAN_SNAPSHOT" \
		"Suites: trixie-security" "Components: main" "Signed-By: $key" \
		>/etc/apt/sources.list.d/debian.sources
	local apt=(-o Acquire::Check-Valid-Until=false -o Acquire::Retries=5 -o Acquire::http::Timeout=60)
	apt-get "${apt[@]}" update -qq
	# shellcheck disable=SC2086 # the package list is words
	apt-get "${apt[@]}" install -y -qq --no-install-recommends $NITRO_KERNEL_PACKAGES >/dev/null
	echo "toolchain: $(gcc --version | head -1); $(ld --version | head -1); $(make --version | head -1)"

	mkdir -p /build
	tar -xzf /in/source.tar.gz -C /build --no-same-owner
	mv /build/linux-* /build/linux
	cd /build/linux
	# The stamps a build writes into the kernel, fixed.
	export SOURCE_DATE_EPOCH="$NITRO_KERNEL_SOURCE_DATE_EPOCH"
	KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$SOURCE_DATE_EPOCH")"
	export KBUILD_BUILD_TIMESTAMP
	export KBUILD_BUILD_USER="$NITRO_KERNEL_BUILD_USER" KBUILD_BUILD_HOST="$NITRO_KERNEL_BUILD_HOST"
	export KBUILD_BUILD_VERSION="$NITRO_KERNEL_BUILD_VERSION"
	cp /recipe/nitro-x86_64.config .config
	make -s ARCH=x86_64 olddefconfig
	if [[ "$mode" == refresh ]]; then
		install -m 0644 .config /out/nitro-x86_64.config
		chown "$HOST_UID:$HOST_GID" /out/nitro-x86_64.config
		return
	fi
	if ! cmp -s .config /recipe/nitro-x86_64.config; then
		diff -u /recipe/nitro-x86_64.config .config | head -60 >&2 || true
		echo "build.sh: olddefconfig changed nitro-x86_64.config (above): the source or the toolchain moved; run --refresh-config on purpose" >&2
		exit 1
	fi
	make ARCH=x86_64 -j"${JOBS:-$(nproc)}" bzImage
	local release
	release="$(make -s ARCH=x86_64 kernelrelease)"
	[[ "$release" == "$NITRO_KERNEL_RELEASE" ]] || { echo "build.sh: built $release, want $NITRO_KERNEL_RELEASE" >&2; exit 1; }
	install -m 0644 arch/x86/boot/bzImage "/out/$name.bzImage"
	install -m 0644 .config "/out/$name.config"
	(cd /out && sha256sum "$name.bzImage" "$name.config" >"$name.sha256")
	chown "$HOST_UID:$HOST_GID" "/out/$name.bzImage" "/out/$name.config" "/out/$name.sha256"
}

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# verify checks build outputs: every <dir> has the three files, its .sha256
# file is right, every <dir> holds the same bytes, and they are the pinned
# ones. The first two failures say the builds differ (not reproducible); the
# last says nitro.env needs the new pins (or the change was a mistake).
verify() {
	[[ $# -gt 0 ]] || die "--verify needs at least one folder"
	local dir kernel config first_kernel="" first_config="" same=1
	for dir in "$@"; do
		for f in "$name.bzImage" "$name.config" "$name.sha256"; do
			[[ -s "$dir/$f" ]] || die "$dir has no $f"
		done
		kernel="$(sha256 "$dir/$name.bzImage")"
		config="$(sha256 "$dir/$name.config")"
		[[ "$(cat "$dir/$name.sha256")" == "$kernel  $name.bzImage"$'\n'"$config  $name.config" ]] ||
			die "$dir/$name.sha256 does not match the files next to it"
		echo "$dir: kernel $kernel, config $config"
		if [[ -z "$first_kernel" ]]; then
			first_kernel="$kernel" first_config="$config"
		elif [[ "$kernel" != "$first_kernel" || "$config" != "$first_config" ]]; then
			same=0
		fi
	done
	[[ "$same" == 1 ]] || die "the builds differ: the build is not reproducible"
	[[ $# -lt 2 ]] || echo "all $# builds are the same bytes"
	echo "pinned in nitro.env: kernel $NITRO_KERNEL_SHA256_X86_64, config $NITRO_KERNEL_CONFIG_SHA256_X86_64"
	if [[ "$first_kernel" != "$NITRO_KERNEL_SHA256_X86_64" || "$first_config" != "$NITRO_KERNEL_CONFIG_SHA256_X86_64" ]]; then
		echo "NITRO_KERNEL_SHA256_X86_64=$first_kernel"
		echo "NITRO_KERNEL_CONFIG_SHA256_X86_64=$first_config"
		die "the files differ from the pins in nitro.env (the two lines above are the new values)"
	fi
	echo "the files match the pins"
}

case "${1:-}" in
	--inside) inside "${2:?}"; exit 0 ;;
	--verify) shift; verify "$@"; exit 0 ;;
esac

out="" source_file="" jobs="" check=0 mode=build
while [[ $# -gt 0 ]]; do
	case "$1" in
		--out) out="${2:?--out needs a folder}"; shift 2 ;;
		--source) source_file="${2:?--source needs a file}"; shift 2 ;;
		--jobs) jobs="${2:?--jobs needs a number}"; shift 2 ;;
		--check) check=1; shift ;;
		--refresh-config) mode=refresh; shift ;;
		*) die "unknown flag $1 (see the top of this file)" ;;
	esac
done
[[ -z "$jobs" || "$jobs" =~ ^[1-9][0-9]*$ ]] || die "--jobs wants a number"
if [[ "$mode" == refresh ]]; then
	out="$here"
else
	[[ -n "$out" ]] || die "--out <dir> is required"
	mkdir -p "$out"
	out="$(cd "$out" && pwd)"
fi
command -v docker >/dev/null || die "needs docker"

work="$(mktemp -d)"
trap 'rm -f "$work/source.tar.gz"; rmdir "$work" 2>/dev/null || true' EXIT
if [[ -n "$source_file" ]]; then
	cp "$source_file" "$work/source.tar.gz"
else
	echo "build.sh: downloading $NITRO_KERNEL_TAG"
	curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20 -o "$work/source.tar.gz" "$NITRO_KERNEL_SOURCE_URL"
fi
got="$(sha256 "$work/source.tar.gz")"
[[ "$got" == "$NITRO_KERNEL_SOURCE_SHA256" ]] || die "the source has SHA-256 $got, want $NITRO_KERNEL_SOURCE_SHA256"
# A git archive names its commit in its first header (pax "comment").
header="$(gzip -dc "$work/source.tar.gz" 2>/dev/null | head -c 1024 | tail -c 512 | tr -d '\000' || true)"
commit="$(sed -n 's/^52 comment=\([0-9a-f]\{40\}\)$/\1/p' <<<"$header")"
[[ "$commit" == "$NITRO_KERNEL_COMMIT" ]] || die "the source names commit '${commit}', want $NITRO_KERNEL_COMMIT"
echo "build.sh: source $NITRO_KERNEL_TAG, commit $commit, SHA-256 $got"

docker run --rm --platform linux/amd64 \
	-v "$here:/recipe:ro" -v "$work:/in:ro" -v "$out:/out" \
	-e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e JOBS="$jobs" \
	"$NITRO_KERNEL_BUILD_IMAGE" bash /recipe/build.sh --inside "$mode"

if [[ "$mode" == refresh ]]; then
	echo "build.sh: refreshed $here/nitro-x86_64.config; NITRO_KERNEL_CONFIG_SHA256_X86_64=$(sha256 "$here/nitro-x86_64.config")"
	exit 0
fi
kernel_sha="$(sha256 "$out/$name.bzImage")"
config_sha="$(sha256 "$out/$name.config")"
echo "build.sh: built $out/$name.bzImage ($(wc -c <"$out/$name.bzImage" | tr -d ' ') bytes)"
echo "NITRO_KERNEL_SHA256_X86_64=$kernel_sha"
echo "NITRO_KERNEL_CONFIG_SHA256_X86_64=$config_sha"
if [[ "$check" == 1 ]]; then
	[[ "$kernel_sha" == "$NITRO_KERNEL_SHA256_X86_64" ]] || die "the kernel's SHA-256 is $kernel_sha; nitro.env pins $NITRO_KERNEL_SHA256_X86_64"
	[[ "$config_sha" == "$NITRO_KERNEL_CONFIG_SHA256_X86_64" ]] || die "the config's SHA-256 is $config_sha; nitro.env pins $NITRO_KERNEL_CONFIG_SHA256_X86_64"
	echo "build.sh: both files match the pins in nitro.env"
fi
