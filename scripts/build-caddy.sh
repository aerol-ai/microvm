#!/usr/bin/env bash
# build-caddy.sh builds AerolVM's Caddy: the Caddy core and plugins that
# scripts/install.sh pins, AerolVM's own plugin (caddymod/) from this
# checkout, and the patches in caddymod/patches/ on the Caddy and certmagic
# sources. Every place that builds Caddy runs this script (release.yml, the
# integration harness, the kind and EKS edge images, the e2e tests, a source
# install with scripts/install.sh --build-from-source), so they all build the
# same Caddy. integration-tests/safety/caddy_version_test.go checks that
# nothing else builds Caddy.
#
# Why the patches: caddymod/patches/README.md. In short: without them, some
# minutes to an hour after Caddy refuses a certificate reload, every TLS
# handshake hangs until Caddy restarts. No Caddy or certmagic release has
# the fixes yet.
#
#   scripts/build-caddy.sh build --output <file>
#       Builds Caddy for $GOOS/$GOARCH (default: this machine), with the
#       root go.mod's Go or newer, as sandboxd and the release; under
#       GOTOOLCHAIN=auto (the default) the go command downloads that Go.
#       GOARM is passed on; CGO_ENABLED defaults to 0. Needs go and git.
#   scripts/build-caddy.sh test [go test flags]
#       Runs the patches' regression tests (caddymod/patches/wedgetest,
#       locktest and renewtest) against the patched modules.
#   scripts/build-caddy.sh sources <dir>
#       Writes the patched module sources to <dir>, to read or diff them.
#
# Supply chain. Each module to patch comes from `go mod download` into an
# empty module cache of this run's own, so its files are the ones in the
# module zip that Go checked against the checksum database. The script then
# checks the zip's h1: hash against caddymod/patches/manifest.txt, whatever
# GOSUMDB, GONOSUMDB or GOFLAGS say, and each patch file's SHA-256, before
# it applies anything. git apply takes no fuzz: a patch that does not apply
# exactly stops the build.
#
# The patched module is then served from a module proxy in a local folder
# (GOPROXY=file://...) under a version of its own that sorts just after the
# upstream version, for example github.com/caddyserver/certmagic
# v0.25.7-0.0.aerolvm.2 for v0.25.6 (patched_prefix has the rule), and the
# build replaces the upstream module with that version. Its h1: hash is
# pinned in the manifest and written into the build's go.sum, so the go
# command refuses any other content. The binary's build info then names the
# patched module with a version and a hash, the way vulnerability scanners
# (govulncheck, Trivy, Grype) read it; a replacement by a local folder would
# have no version, and scanners skip it. After the build, the build info
# must show each patched module at the manifest's versions and hash, and a
# Go no older than the root go.mod's, or the binary is not written to
# --output.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
patches="$root/caddymod/patches"
manifest="$patches/manifest.txt"
modzip="$patches/modzip/main.go"
plugin="github.com/aerol-ai/microvm/caddymod"
caddy_module="github.com/caddyserver/caddy/v2"

die() {
	echo "build-caddy: $*" >&2
	exit 1
}
log() { echo "build-caddy: $*" >&2; }

# pin NAME prints scripts/install.sh's NAME="value".
pin() { sed -n "s/^$1=\"\(.*\)\"$/\1/p" "$root/scripts/install.sh"; }

# extra_requires prints scripts/install.sh's CADDY_EXTRA_REQUIRE entries, one
# per line, after checking them. Each is <module>@<version>, a minimum
# version for any module in the build (go mod edit -require): it can raise
# the version the build selects, never lower it. It is meant for a module
# only a plugin uses, so an advisory in it can be fixed before the plugin
# releases a version that requires the fix: go mod tidy keeps such a
# requirement in the build's own go.mod (its packages are in the build), but
# drops it from caddymod/go.mod, which does not import the plugins. A module
# caddymod uses is better raised in caddymod/go.mod, where the patch tests
# (cmd_test) see it too: they do not apply these entries. The arguments are
# the pinned plugin modules.
extra_requires() {
	local entries=() entry mod seen=" " lines
	# pin prints every matching line, and read takes only the first, so a
	# second line would be dropped without a word.
	lines="$(grep -c '^CADDY_EXTRA_REQUIRE=' "$root/scripts/install.sh")" || true
	[[ "$lines" == 1 ]] || die "scripts/install.sh must have one CADDY_EXTRA_REQUIRE line; it has $lines"
	grep -q '^CADDY_EXTRA_REQUIRE="[^"]*"$' "$root/scripts/install.sh" ||
		die "scripts/install.sh's CADDY_EXTRA_REQUIRE line is not CADDY_EXTRA_REQUIRE=\"<module>@<version> ...\""
	# read -a splits on spaces without expanding a * in the line.
	read -r -a entries <<<"$(pin CADDY_EXTRA_REQUIRE)"
	for entry in ${entries[@]+"${entries[@]}"}; do
		[[ "$entry" =~ ^[A-Za-z0-9][-A-Za-z0-9._~/]*@v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+incompatible)?$ ]] ||
			die "CADDY_EXTRA_REQUIRE: $entry is not <module>@<version>"
		mod="${entry%@*}"
		[[ "$seen" != *" $mod "* ]] || die "CADDY_EXTRA_REQUIRE names $mod twice"
		seen+="$mod "
		if [[ "$mod" == "$caddy_module" || "$mod" == "$plugin" ]] || printf '%s\n' "$@" | grep -qxF "$mod" ||
			manifest_modules | awk '{print $1}' | grep -qxF "$mod"; then
			die "CADDY_EXTRA_REQUIRE: $mod has its own pin (CADDY_BUILD_VERSION, a CADDY_*_MODULE plugin pin or caddymod/patches/manifest.txt); move that pin instead"
		fi
		printf '%s\n' "$entry"
	done
}

# check_extra_requires BINARY ENTRY... fails unless BINARY uses every module
# an entry names: an entry for a module the build no longer uses does
# nothing, so it must go. The go command never selects a lower version than
# a requirement; a higher one means the build now requires it anyway, and
# the entry can go too.
check_extra_requires() {
	local bin="$1" info entry mod want got
	shift
	(($#)) || return 0
	info="$(host_go version -m "$bin")" || die "go version -m $bin failed"
	for entry in "$@"; do
		mod="${entry%@*}" want="${entry##*@}"
		got="$(printf '%s\n' "$info" | awk -v mod="$mod" '$1 == "dep" && $2 == mod {print $3}')"
		[[ -n "$got" ]] || die "CADDY_EXTRA_REQUIRE names $mod, but $bin does not use it: drop the entry from scripts/install.sh"
		[[ "$got" == "$want" ]] || log "the build selected $mod $got, above CADDY_EXTRA_REQUIRE's $want: the build now requires it anyway, so the entry can go"
	done
}

# go_version_key VERSION prints a number that orders Go versions (go1.26.12,
# 1.26.12, 1.26, go1.27rc1) the way Go does, a release candidate or beta
# below its .0 release. It fails for anything else, a devel build say.
go_version_key() {
	[[ "$1" =~ ^(go)?([1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)|(rc|beta)[1-9][0-9]*)?$ ]] || return 1
	local patch=1
	if [[ -n "${BASH_REMATCH[5]}" ]]; then
		patch=$((${BASH_REMATCH[5]} + 1))
	elif [[ -n "${BASH_REMATCH[6]}" ]]; then
		patch=0
	fi
	echo $(((${BASH_REMATCH[2]} * 1000 + ${BASH_REMATCH[3]}) * 100000 + patch))
}

# go_floor prints the oldest Go that may build Caddy: the root go.mod's go
# line, or its toolchain line when that names a newer Go. sandboxd builds
# with that Go (make build), and the release sets it up from go.mod, so the
# Caddy that ends TLS for every sandbox URL gets no older standard library
# (crypto/tls, net/http) than they do.
go_floor() {
	local gomod="$root/go.mod" line tc
	line="$(awk '$1 == "go" {print $2; exit}' "$gomod")"
	go_version_key "$line" >/dev/null || die "$gomod has no go line this script can read (go ${line:-?})"
	tc="$(awk '$1 == "toolchain" {print $2; exit}' "$gomod")"
	if [[ -n "$tc" ]]; then
		[[ "$tc" == go* ]] && go_version_key "$tc" >/dev/null || die "$gomod's toolchain line ($tc) is not go<version>"
		(($(go_version_key "$tc") <= $(go_version_key "$line"))) || line="${tc#go}"
	fi
	echo "$line"
}

# write_build_mod DIR writes the build's go.mod: module caddy, with the root
# go.mod's go and toolchain lines. go mod init would write the go line of
# the Go that runs it, and tidy raises it only to the highest of the
# dependencies' (Caddy's go 1.26.0), so GOTOOLCHAIN=auto would switch only up
# to that, and a host Go at or above it would build with itself. With the
# root's lines, every go command in DIR runs the root's Go or newer: it
# switches to it when GOTOOLCHAIN allows (auto, the default), and refuses
# to run otherwise.
write_build_mod() {
	local gomod="$root/go.mod" line tc
	line="$(awk '$1 == "go" {print $2; exit}' "$gomod")"
	tc="$(awk '$1 == "toolchain" {print $2; exit}' "$gomod")"
	{
		printf 'module caddy\n\ngo %s\n' "$line"
		[[ -z "$tc" ]] || printf '\ntoolchain %s\n' "$tc"
	} >"$1/go.mod"
}

# build_go_version DIR WANT prints the Go that go commands in DIR run, and
# fails unless it is WANT or newer. It runs before any module download.
# GOTOOLCHAIN=auto switches to the go line's Go, downloading it; with
# GOTOOLCHAIN=local an older Go still answers go env, and only a later go
# mod tidy would refuse.
build_go_version() {
	local got
	got="$(cd "$1" && host_build_go env GOVERSION)" || got=""
	go_version_key "$got" >/dev/null && (($(go_version_key "$got") >= $(go_version_key "$2"))) ||
		die "Go ${got:-(go env failed)} cannot build Caddy: the build needs go $2 or newer (the root go.mod's, which sandboxd and the release build with). Install it, or let the go command download it (GOTOOLCHAIN=auto)"
	echo "$got"
}

# check_go_version BINARY WANT fails unless BINARY was built with Go WANT or
# newer.
check_go_version() {
	local bin="$1" want="$2" got
	got="$(host_go version "$bin" | sed -n '1s/^.*: \(go[^ ]*\).*$/\1/p')" || die "go version $bin failed"
	go_version_key "$got" >/dev/null || die "$bin was built with ${got:-an unknown Go}, not a Go release; the build needs go $want or newer"
	(($(go_version_key "$got") >= $(go_version_key "$want"))) ||
		die "$bin was built with $got, older than go $want (the root go.mod's, which sandboxd and the release build with)"
}

# need_git fails unless git is installed: every command applies the patches
# with git apply. Without it, the failed apply would read as a patch that
# needs a rebase.
need_git() {
	command -v git >/dev/null 2>&1 || die "git is not installed, and the build applies caddymod/patches with git apply: install git (apt-get install git) and run this again"
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# host_go runs go for this machine, whatever GOOS and GOARCH ask of the build.
host_go() { env -u GOOS -u GOARCH -u GOARM go "$@"; }

# build_go runs go for the build, with the settings new_work chose
# (go_settings): the patched modules from the local proxy first, everything
# else from the caller's GOPROXY. GOFLAGS, GOPRIVATE or GONOPROXY could send
# the patched versions past the local proxy or change how go.sum is used, so
# the build takes none of them, from the environment or from the go env file.
build_go() { env -u GOFLAGS -u GOPRIVATE -u GONOPROXY "${go_settings[@]}" go "$@"; }
host_build_go() { env -u GOOS -u GOARCH -u GOARM -u GOFLAGS -u GOPRIVATE -u GONOPROXY "${go_settings[@]}" go "$@"; }

# manifest_lines prints the manifest's patch lines.
manifest_lines() { grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$manifest" || true; }

# manifest_modules prints each patched module once: its upstream version,
# its patched version and the patched zip's h1: hash.
manifest_modules() { manifest_lines | awk '!seen[$1]++ {print $1, $2, $6, $7}'; }

work=""
go_settings=()
cleanup() {
	# The script's own exit code, whatever the cleanup does.
	local rc=$?
	if [[ -n "$work" ]]; then
		# -modcacherw keeps the private module cache writable, but not a Go
		# toolchain that a GOTOOLCHAIN switch downloaded into it: go makes
		# those files read-only.
		chmod -R u+w "$work" 2>/dev/null || true
		rm -rf "$work" 2>/dev/null || log "could not clean up $work"
	fi
	exit "$rc"
}
trap cleanup EXIT

new_work() {
	local proxy sumdb modcache cache toolchain auth flags private noproxy
	need_git
	work="$(mktemp -d "${TMPDIR:-/tmp}/build-caddy.XXXXXX")"
	# The caller's settings as go sees them: the environment, then the go
	# env file (go env -w). An empty environment variable does not hide a
	# setting in that file, so the build runs with GOENV=off and carries
	# over only these (GOAUTH: a private GOPROXY mirror may need it).
	{
		read -r proxy
		read -r sumdb
		read -r modcache
		read -r cache
		read -r toolchain
		read -r auth
		read -r flags
		read -r private
		read -r noproxy
	} < <(host_go env GOPROXY GOSUMDB GOMODCACHE GOCACHE GOTOOLCHAIN GOAUTH GOFLAGS GOPRIVATE GONOPROXY)
	# Absolute, so file:// gets three slashes.
	go_settings=(GOENV=off GOWORK=off "GOPROXY=file://$work/proxy,$proxy" "GOSUMDB=$sumdb"
		"GOMODCACHE=$modcache" "GOCACHE=$cache" "GOTOOLCHAIN=$toolchain" "GOAUTH=$auth")
	[[ -z "$flags$private$noproxy" ]] ||
		log "the build ignores GOFLAGS='$flags' GOPRIVATE='$private' GONOPROXY='$noproxy' (environment or go env -w): they could send the patched modules past the local proxy"
}

# patched_prefix VERSION prints what a patched version of VERSION starts
# with; the manifest's patched version is that and <n>. The patched module
# must match the same advisories as the upstream one, and an advisory is a
# range of versions, so the patched version sorts just after VERSION: above
# it, and below the next release and every later commit.
#   release vX.Y.Z     -> vX.Y.(Z+1)-0.0.aerolvm.<n>
#   pseudo-version P   -> P-aerolvm.<n> (P is vX.Y.Z-0.<time>-<commit>)
# Not vX.Y.Z-aerolvm.<n>: a pre-release sorts below vX.Y.Z, so an advisory
# that starts at vX.Y.Z would miss the binary. Not vX.Y.(Z+1)-0.aerolvm.<n>
# either: it sorts above the pseudo-versions of later commits
# (vX.Y.(Z+1)-0.<time>-<commit>), so an advisory fixed at one of them would
# miss the binary. A numeric 0 sorts below them. Other bases (pre-releases)
# have no rule yet and are refused.
patched_prefix() {
	if [[ "$1" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
		echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-0.0.aerolvm."
	elif [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-0\.[0-9]{14}-[0-9a-f]{12}$ ]]; then
		echo "$1-aerolvm."
	fi
}

# check_manifest checks the manifest against the patch files and the pins.
check_manifest() {
	[[ -s "$manifest" ]] || die "no $manifest"
	local mod ver sum patch want pver psum extra got f version n prefix
	version="$(pin CADDY_BUILD_VERSION)"
	[[ -n "$version" ]] || die "scripts/install.sh has no CADDY_BUILD_VERSION"
	while read -r mod ver sum patch want pver psum extra; do
		[[ -n "$psum" && -z "$extra" ]] || die "manifest line for ${mod} must have 7 fields"
		[[ -f "$patches/$patch" ]] || die "the manifest names $patch, which is not in caddymod/patches"
		got="$(sha256 "$patches/$patch")"
		[[ "$got" == "$want" ]] || die "$patch has SHA-256 $got; the manifest says $want"
		if [[ "$mod" == "$caddy_module" && "$ver" != "$version" ]]; then
			die "the manifest patches Caddy $ver, but install.sh's CADDY_BUILD_VERSION is $version"
		fi
		prefix="$(patched_prefix "$ver")"
		[[ -n "$prefix" ]] || die "$mod $ver is neither a release (vX.Y.Z) nor a pseudo-version; there is no patched-version rule for it"
		n="${pver#"$prefix"}"
		[[ "$pver" == "$prefix$n" && "$n" =~ ^[1-9][0-9]*$ ]] ||
			die "$mod's patched version must be ${prefix}<n>, not $pver (patched_prefix in this script says why)"
		[[ "$sum" == h1:* && "$psum" == h1:* ]] || die "manifest line for $mod: hashes must be h1: hashes"
	done < <(manifest_lines)
	manifest_lines | awk '{k = $1; v = $6 " " $7; if ((k in seen) && seen[k] != v) bad = k; seen[k] = v} END {print bad}' |
		grep -q . && die "a module's manifest lines disagree on its patched version or hash"
	for f in "$patches"/*.patch; do
		[[ -e "$f" ]] || continue
		manifest_lines | awk '{print $4}' | grep -qxF "$(basename "$f")" ||
			die "$(basename "$f") is in caddymod/patches but not in the manifest"
	done
}

# field NAME prints a string field of go mod download -json output in $json.
field() { printf '%s\n' "$json" | sed -n "s/^[[:space:]]*\"$1\": \"\(.*\)\",*$/\1/p"; }

# prepare_sources DEST writes each patched module to DEST/<module path>, and
# lists each upstream zip in $work/upstream.txt for serve_patched.
prepare_sources() {
	local dest="$1" cache="$work/modcache" mod ver sum patch want pver psum dir json got_sum zip_dir zip gomod_sum info stamp prev=""
	check_manifest
	mkdir -p "$dest" "$cache"
	: >"$work/upstream.txt"
	while read -r mod ver sum patch want pver psum; do
		dir="$dest/$mod"
		if [[ "$mod" != "$prev" ]]; then
			[[ ! -e "$dir" ]] || die "$mod appears twice in the manifest; keep its patches on adjacent lines"
			# Outside any module, into an empty cache: the files come from
			# the module zip, checked against the checksum database.
			json="$(cd "$cache" && GOMODCACHE="$cache" GOFLAGS=-modcacherw GOWORK=off \
				host_go mod download -json "$mod@$ver" </dev/null)" || die "go mod download $mod@$ver failed: $json"
			got_sum="$(field Sum)"
			zip_dir="$(field Dir)"
			zip="$(field Zip)"
			gomod_sum="$(field GoModSum)"
			info="$(field Info)"
			[[ "$got_sum" == "$sum" ]] || die "$mod@$ver downloaded with hash ${got_sum:-none}; the manifest says $sum"
			[[ -d "$zip_dir" && -f "$zip" && -n "$gomod_sum" ]] || die "go mod download gave no folder, zip or go.mod hash for $mod@$ver"
			stamp="$(sed -n 's/.*"Time": *"\([^"]*\)".*/\1/p' "$info" 2>/dev/null || true)"
			printf '%s %s %s %s %s\n' "$mod" "$ver" "$zip" "$gomod_sum" "${stamp:-1970-01-01T00:00:00Z}" >>"$work/upstream.txt"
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

# serve_patched writes each patched module from $work/src into the local
# proxy at $work/proxy, under its patched version, and checks the result
# against the manifest. It appends each module's two go.sum lines to the
# file named.
serve_patched() {
	local sums="$1" mod ver pver psum zip gomod_sum stamp got got_mod
	while read -r mod ver pver psum; do
		read -r zip gomod_sum stamp < <(awk -v m="$mod" '$1 == m {print $3, $4, $5}' "$work/upstream.txt")
		read -r got got_mod < <(cd "$work" && host_build_go run "$modzip" \
			-zip "$zip" -module "$mod" -from "$ver" -to "$pver" -src "$work/src/$mod" -proxy "$work/proxy" -time "$stamp" </dev/null) ||
			die "could not serve the patched $mod"
		[[ "$got" == "$psum" ]] ||
			die "the patched $mod hashes to $got; the manifest says $psum. After a reviewed change to its patches, raise <n> in its patched version ($pver) and record the hash the new version gives."
		# The patches leave go.mod alone, so its hash is upstream's, which
		# the checksum database vouched for.
		[[ "$got_mod" == "$gomod_sum" ]] || die "a patch changed $mod's go.mod; the build does not support that"
		printf '%s %s %s\n%s %s/go.mod %s\n' "$mod" "$pver" "$psum" "$mod" "$pver" "$gomod_sum" >>"$sums"
		log "serving the patched $mod as $pver"
	done < <(manifest_modules)
}

# check_build_info BINARY fails unless every patched module in BINARY is the
# manifest's upstream version, replaced by its patched version and hash.
check_build_info() {
	local bin="$1" info mod ver pver psum problem
	info="$(host_go version -m "$bin")" || die "go version -m $bin failed"
	while read -r mod ver pver psum; do
		problem="$(printf '%s\n' "$info" | awk -v mod="$mod" -v ver="$ver" -v pver="$pver" -v psum="$psum" '
			$1 == "dep" && $2 == mod {
				found = 1
				if ($3 != ver) bad = "the build selected " $3 ", not " ver "."
				if ((getline) <= 0 || $1 != "=>" || $2 != mod || $3 != pver || $4 != psum) bad = bad (bad == "" ? "" : " ") "It is not " mod " " pver " " psum "."
			}
			END { if (!found) print "it is not in the binary"; else print bad }')"
		[[ -z "$problem" ]] || die "$mod in $bin: $problem Rebase the patches on the version the build selects (caddymod/patches/README.md)."
	done < <(manifest_modules)
}

cmd_build() {
	local out="" version l4 cloudflare s3 mod ver pver psum build extra entry want_go have_go reqs=() reps=() extras=()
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
	# An assignment, so a refused entry stops the script (set -e).
	extra="$(extra_requires "${l4%@*}" "${cloudflare%@*}" "${s3%@*}")"
	for entry in $extra; do
		extras+=("$entry")
	done
	want_go="$(go_floor)"

	new_work
	build="$work/build"
	mkdir -p "$build"
	write_build_mod "$build"
	have_go="$(build_go_version "$build" "$want_go")"
	log "building with $have_go (go $want_go or newer)"
	prepare_sources "$work/src"
	serve_patched "$build/go.sum"

	# The main package xcaddy writes: Caddy's command, its standard
	# modules, and the plugins.
	{
		printf 'package main\n\nimport (\n\tcaddycmd "%s/cmd"\n\n' "$caddy_module"
		printf '\t_ "%s/modules/standard"\n' "$caddy_module"
		printf '\t_ "%s"\n' "$plugin" "${l4%@*}" "${cloudflare%@*}" "${s3%@*}"
		printf ')\n\nfunc main() {\n\tcaddycmd.Main()\n}\n'
	} >"$build/main.go"
	reqs=(-require="$caddy_module@$version" -require="$l4" -require="$cloudflare" -require="$s3")
	for entry in ${extras[@]+"${extras[@]}"}; do
		reqs+=(-require="$entry")
	done
	reps=(-replace="$plugin=$root/caddymod")
	while read -r mod ver pver psum; do
		reps+=(-replace="$mod=$mod@$pver")
	done < <(manifest_modules)
	(cd "$build" && host_build_go mod edit "${reqs[@]}" "${reps[@]}")
	# go.sum already holds the patched modules' lines, so the go command
	# checks them against those and never asks the checksum database about
	# versions it cannot know. Every other module is checked as usual.
	log "resolving modules"
	(cd "$build" && host_build_go mod tidy) || die "go mod tidy failed"
	log "building Caddy $version for ${GOOS:-$(host_go env GOOS)}/${GOARCH:-$(host_go env GOARCH)}"
	# xcaddy's flags for a release build.
	(cd "$build" && CGO_ENABLED="${CGO_ENABLED:-0}" build_go build -mod=readonly -trimpath \
		-ldflags "-w -s" -tags nobadger,nomysql,nopgx -o "$work/caddy" .) || die "go build failed"
	check_build_info "$work/caddy"
	check_go_version "$work/caddy" "$want_go"
	check_extra_requires "$work/caddy" ${extras[@]+"${extras[@]}"}
	# Only a binary that passed the check reaches --output: callers that
	# skip the build when the file exists must never reuse a bad one.
	mkdir -p "$(dirname "$out")"
	mv -f "$work/caddy" "$out"
	log "built $out with the patches in caddymod/patches"
}

cmd_test() {
	local mod ver pver psum selected
	new_work
	prepare_sources "$work/src"
	# caddymod's own go.mod and go.sum, pointed at the patched modules. The
	# tests then compile against exactly what the build ships.
	cp "$root/caddymod/go.mod" "$work/test.mod"
	cp "$root/caddymod/go.sum" "$work/test.sum"
	serve_patched "$work/test.sum"
	while read -r mod ver pver psum; do
		host_build_go mod edit -replace="$mod=$mod@$pver" "$work/test.mod"
		selected="$(cd "$root/caddymod" && host_build_go list -modfile="$work/test.mod" -m -f '{{.Version}} {{with .Replace}}{{.Version}}{{end}}' "$mod")"
		[[ "$selected" == "$ver $pver" ]] || die "caddymod selects $mod $selected, but the patches are for $ver (served as $pver)"
	done < <(manifest_modules)
	(cd "$root/caddymod" && host_build_go test -modfile="$work/test.mod" -tags caddypatches -count=1 -timeout 5m "$@" ./patches/...)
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
	sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
