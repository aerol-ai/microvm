#!/usr/bin/env bash
# build-caddy.sh builds AerolVM's Caddy: the Caddy core and plugins that
# scripts/install.sh pins, AerolVM's own plugin (caddymod/) from this
# checkout, and the patches in caddymod/patches/ on the Caddy and certmagic
# sources. Every place that builds Caddy runs this script (release.yml, the
# integration harness, the kind and EKS edge images, the e2e tests), so they
# all build the same Caddy. integration-tests/safety/caddy_version_test.go
# checks that none of them runs xcaddy itself.
#
# Why the patches: caddymod/patches/README.md. In short: without them, about
# an hour after Caddy refuses a certificate reload, every TLS handshake hangs
# until Caddy restarts. No Caddy or certmagic release has the fixes yet.
#
#   scripts/build-caddy.sh build --output <file>
#       Builds Caddy for $GOOS/$GOARCH (default: this machine). GOARM is
#       passed on; CGO_ENABLED defaults to 0.
#   scripts/build-caddy.sh test [go test flags]
#       Runs the patches' regression tests (caddymod/patches/wedgetest and
#       locktest) against the patched sources.
#   scripts/build-caddy.sh sources <dir>
#       Writes the patched module sources to <dir>, to read or diff them.
#
# Supply chain. Each module to patch comes from `go mod download` into an
# empty module cache of this run's own, so its files are the ones in the
# module zip that Go checked against go.sum's checksum database. The script
# then checks the zip's h1: hash against caddymod/patches/manifest.txt,
# whatever GOSUMDB, GONOSUMDB or GOFLAGS say, and each patch file's SHA-256,
# before it applies anything. git apply takes no fuzz: a patch that does not
# apply exactly stops the build. After the build, the binary's build info
# must show each patched module built from its patched copy, at the
# manifest's version: a plugin that asked for a newer version would
# otherwise get the patched older copy without a word.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
patches="$root/caddymod/patches"
manifest="$patches/manifest.txt"
xcaddy_module="github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.6"
plugin="github.com/aerol-ai/microvm/caddymod=./caddymod"

die() {
	echo "build-caddy: $*" >&2
	exit 1
}
log() { echo "build-caddy: $*" >&2; }

# pin NAME prints scripts/install.sh's NAME="value".
pin() { sed -n "s/^$1=\"\(.*\)\"$/\1/p" "$root/scripts/install.sh"; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# host_go runs go for this machine, whatever GOOS and GOARCH ask of the build.
host_go() { env -u GOOS -u GOARCH -u GOARM go "$@"; }

# manifest_lines prints the manifest's patch lines.
manifest_lines() { grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$manifest" || true; }

# manifest_modules prints each patched module and its version, once.
manifest_modules() { manifest_lines | awk '!seen[$1]++ {print $1, $2}'; }

work=""
cleanup() {
	# The private module cache is made writable (-modcacherw), so this can
	# remove it.
	[[ -z "$work" ]] || rm -rf "$work"
}
trap cleanup EXIT

new_work() {
	work="$(mktemp -d "${TMPDIR:-/tmp}/build-caddy.XXXXXX")"
}

# check_manifest checks the manifest against the patch files and the pins.
check_manifest() {
	[[ -s "$manifest" ]] || die "no $manifest"
	local mod ver sum patch want extra got f version
	version="$(pin CADDY_BUILD_VERSION)"
	[[ -n "$version" ]] || die "scripts/install.sh has no CADDY_BUILD_VERSION"
	while read -r mod ver sum patch want extra; do
		[[ -n "$want" && -z "$extra" ]] || die "manifest line for ${mod} must have 5 fields"
		[[ -f "$patches/$patch" ]] || die "the manifest names $patch, which is not in caddymod/patches"
		got="$(sha256 "$patches/$patch")"
		[[ "$got" == "$want" ]] || die "$patch has SHA-256 $got; the manifest says $want"
		if [[ "$mod" == github.com/caddyserver/caddy/v2 && "$ver" != "$version" ]]; then
			die "the manifest patches Caddy $ver, but install.sh's CADDY_BUILD_VERSION is $version"
		fi
	done < <(manifest_lines)
	for f in "$patches"/*.patch; do
		[[ -e "$f" ]] || continue
		manifest_lines | awk '{print $4}' | grep -qxF "$(basename "$f")" ||
			die "$(basename "$f") is in caddymod/patches but not in the manifest"
	done
}

# prepare_sources DEST writes each patched module to DEST/<module path>.
prepare_sources() {
	local dest="$1" cache="$work/modcache" mod ver sum patch want dir json got_sum zip_dir prev=""
	check_manifest
	mkdir -p "$dest" "$cache"
	while read -r mod ver sum patch want; do
		dir="$dest/$mod"
		if [[ "$mod" != "$prev" ]]; then
			[[ ! -e "$dir" ]] || die "$mod appears twice in the manifest; keep its patches on adjacent lines"
			# Outside any module, into an empty cache: the files come from
			# the module zip, checked against the checksum database.
			json="$(cd "$cache" && GOMODCACHE="$cache" GOFLAGS=-modcacherw GOWORK=off \
				host_go mod download -json "$mod@$ver")" || die "go mod download $mod@$ver failed: $json"
			got_sum="$(printf '%s\n' "$json" | sed -n 's/^[[:space:]]*"Sum": "\(.*\)",*$/\1/p')"
			zip_dir="$(printf '%s\n' "$json" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",*$/\1/p')"
			[[ "$got_sum" == "$sum" ]] || die "$mod@$ver downloaded with hash ${got_sum:-none}; the manifest says $sum"
			[[ -d "$zip_dir" ]] || die "go mod download gave no folder for $mod@$ver"
			mkdir -p "$dir"
			cp -R "$zip_dir/." "$dir/"
			chmod -R u+w "$dir"
			prev="$mod"
		fi
		# Outside any git repository, git apply works on the folder it runs
		# in; the ceiling stops it from finding one above.
		(cd "$dir" && GIT_CEILING_DIRECTORIES="$(dirname "$dir")" git apply --check "$patches/$patch" &&
			GIT_CEILING_DIRECTORIES="$(dirname "$dir")" git apply "$patches/$patch") ||
			die "$patch does not apply to $mod@$ver. If that version has the fix, drop the patch; otherwise rebase it (caddymod/patches/README.md)"
		log "applied $patch to $mod@$ver"
	done < <(manifest_lines)
}

# check_build_info BINARY SRC fails unless every patched module in BINARY was
# built from SRC/<module path>, at the manifest's version.
check_build_info() {
	local bin="$1" src="$2" info mod ver problem
	info="$(host_go version -m "$bin")" || die "go version -m $bin failed"
	while read -r mod ver; do
		problem="$(printf '%s\n' "$info" | awk -v mod="$mod" -v ver="$ver" -v dir="$src/$mod" '
			$1 == "dep" && $2 == mod {
				found = 1
				if ($3 != ver) bad = "the build selected " $3 ", not " ver
				if ((getline) <= 0 || $1 != "=>" || $2 != dir) bad = bad " it was not built from the patched copy"
			}
			END { if (!found) print "it is not in the binary"; else print bad }')"
		[[ -z "$problem" ]] || die "$mod in $bin: $problem. Rebase the patches on the version the build selects (caddymod/patches/README.md)."
	done < <(manifest_modules)
}

cmd_build() {
	local out="" version l4 cloudflare s3 mod ver
	while (($#)); do
		case "$1" in
		--output)
			[[ $# -ge 2 ]] || die "--output needs a file"
			out="$2"
			shift 2
			;;
		*) die "unknown flag for build: $1" ;;
		esac
	done
	[[ -n "$out" ]] || die "build needs --output <file>"
	[[ "$out" == /* ]] || out="$PWD/$out"
	version="$(pin CADDY_BUILD_VERSION)"
	l4="$(pin CADDY_L4_MODULE)"
	cloudflare="$(pin CADDY_DNS_CLOUDFLARE_MODULE)"
	s3="$(pin CADDY_STORAGE_S3_MODULE)"
	[[ -n "$version" && -n "$l4" && -n "$cloudflare" && -n "$s3" ]] ||
		die "scripts/install.sh lacks CADDY_BUILD_VERSION or a CADDY_*_MODULE plugin pin"

	new_work
	prepare_sources "$work/src"
	log "installing $xcaddy_module"
	GOBIN="$work/bin" host_go install "$xcaddy_module"
	local replaces=()
	while read -r mod ver; do
		replaces+=(--replace "$mod=$work/src/$mod")
	done < <(manifest_modules)
	log "building Caddy $version for ${GOOS:-$(host_go env GOOS)}/${GOARCH:-$(host_go env GOARCH)}"
	(cd "$root" && CGO_ENABLED="${CGO_ENABLED:-0}" "$work/bin/xcaddy" build "$version" \
		--output "$out" \
		--with "$plugin" \
		--with "$l4" \
		--with "$cloudflare" \
		--with "$s3" \
		${replaces[@]+"${replaces[@]}"})
	check_build_info "$out" "$work/src"
	log "built $out with the patches in caddymod/patches"
}

cmd_test() {
	local mod ver selected
	new_work
	prepare_sources "$work/src"
	# caddymod's own go.mod and go.sum, pointed at the patched copies. The
	# tests then compile against exactly what the build ships.
	cp "$root/caddymod/go.mod" "$work/test.mod"
	cp "$root/caddymod/go.sum" "$work/test.sum"
	while read -r mod ver; do
		host_go mod edit -replace="$mod=$work/src/$mod" "$work/test.mod"
		selected="$(cd "$root/caddymod" && host_go list -modfile="$work/test.mod" -m -f '{{.Version}}' "$mod")"
		[[ "$selected" == "$ver" ]] || die "caddymod selects $mod $selected, but the patches are for $ver"
	done < <(manifest_modules)
	(cd "$root/caddymod" && go test -modfile="$work/test.mod" -tags caddypatches -count=1 -timeout 5m "$@" ./patches/...)
}

cmd_sources() {
	[[ $# -eq 1 ]] || die "sources needs one folder"
	local dest="$1"
	[[ "$dest" == /* ]] || dest="$PWD/$dest"
	if [[ -e "$dest" ]] && [[ -n "$(ls -A "$dest")" ]]; then
		die "$dest is not empty"
	fi
	new_work
	prepare_sources "$dest"
	log "patched sources are in $dest"
}

case "${1:-}" in
build)
	shift
	cmd_build "$@"
	;;
test)
	shift
	cmd_test "$@"
	;;
sources)
	shift
	cmd_sources "$@"
	;;
*)
	sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
