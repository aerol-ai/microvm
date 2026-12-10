#!/usr/bin/env bash
# Keeps a Go build cache to what one CI job used, before the job saves it.
#
# Why: test.yml's go-tests, go-race and kubernetes jobs restore the cache
# main's last push saved and, on a push to main, save it again under a new
# key. The go command deletes a build cache entry only once it has gone
# unused for 5 days (trimLimit in cmd/go/internal/cache/cache.go), so each
# save carried every build of the last 5 days: go-tests (rest) restored
# 2,948 MB in run 48544527653, most of it builds of code that had changed
# since. All of the repository's caches share GitHub's 10 GB. Over it,
# GitHub evicts the caches used longest ago: in run 48516735920 both
# go-race jobs found their caches gone.
#
# How: when the go command uses a build cache entry, it sets the entry's
# mtime to now, but only when the mtime is an hour old or more (markUsed
# and mtimeInterval in cmd/go/internal/cache/cache.go). A restored cache
# keeps the mtimes it was saved with, so an entry saved less than an hour
# ago would not be marked when used. `start` sets those mtimes back two
# hours, so every use marks them, and writes STAMP: the time, and the
# entries the cache holds. `trim` deletes every entry not marked since:
# the ones no go command in the job used. It keeps the output (-d) that
# each kept action entry (-a) names, which the go command does not always
# mark. The next run needs the same entries, less those of the packages
# that change in between.
#
# A module cache (GOMODCACHE, told apart by its cache/download folder) is
# never trimmed: the go command does not mark what it reads there. trim
# only counts the modules the job downloaded.
#
# Usage:
#   scripts/go-cache-trim.sh start STAMP DIR...   # right after the restore
#   scripts/go-cache-trim.sh trim STAMP DIR...    # right before the save
#
# Each DIR is a build cache (GOCACHE) or a module cache; one that does not
# exist is skipped. trim prints each folder's size before and after. With
# GITHUB_OUTPUT set it writes added=N there: the build cache entries and
# module downloads the job added. With none, a save would store a part of
# the cache the job restored, so the workflow skips it.
#
# Works with the bash 3.2 and BSD tools that macOS ships, so the safety
# tests run it the same way locally.
set -euo pipefail
shopt -s nullglob

usage() {
	echo "usage: $0 start|trim STAMP DIR..." >&2
	exit 2
}

[[ $# -ge 2 ]] || usage
mode="$1" stamp="$2"
shift 2
case "$mode" in
start | trim) ;;
*) usage ;;
esac
[[ "$stamp" == /* ]] || { echo "$0: STAMP must be an absolute path, got $stamp" >&2; exit 2; }

# touch_at FILE SECONDS sets FILE's mtime to SECONDS since the epoch.
touch_at() {
	local t
	t="$(date -u -d "@$2" +%Y%m%d%H%M.%S 2>/dev/null || date -u -r "$2" +%Y%m%d%H%M.%S)"
	TZ=UTC touch -t "$t" "$1"
}

# is_modcache DIR reports whether DIR is a module cache.
is_modcache() {
	[[ -d "$1/cache/download" ]]
}

# find_entries DIR FIND_ARGS... runs find over the build cache entries in
# DIR: the NN/HASH-a and NN/HASH-d files of the go command's own layout,
# and the NN/HASH-d folders that hold a cached program. Never trim.txt,
# README or the fuzz folder. An empty cache runs nothing: find with no
# folder would search the current one.
find_entries() {
	local sub=("$1"/[0-9a-f][0-9a-f])
	shift
	[[ ${#sub[@]} -gt 0 ]] || return 0
	find "${sub[@]}" -mindepth 1 -maxdepth 1 \( -name '*-a' -o -name '*-d' \) "$@"
}

# size_mb DIR prints DIR's size in MB.
size_mb() {
	du -sk "$1" | awk '{printf "%d", $1 / 1024}'
}

if [[ "$mode" == start ]]; then
	now="$(date +%s)"
	recent="$stamp.recent" old="$stamp.old"
	touch_at "$recent" $((now - 65 * 60))
	touch_at "$old" $((now - 2 * 60 * 60))
	: >"$stamp.list"
	for dir in "$@"; do
		[[ -d "$dir" ]] || continue
		is_modcache "$dir" && continue
		# Marked in the last 65 minutes, or ahead of this clock: the go
		# command would not mark it again. 65, not 60, leaves room for
		# clocks a little apart.
		find_entries "$dir" -newer "$recent" -exec touch -r "$old" {} +
		find_entries "$dir" -print >>"$stamp.list"
	done
	LC_ALL=C sort "$stamp.list" >"$stamp"
	rm -f "$recent" "$old" "$stamp.list"
	# A second before now: whatever the job marks or adds is newer.
	touch_at "$stamp" $((now - 1))
	echo "go-cache-trim: $(wc -l <"$stamp" | tr -d ' ') build cache entries restored"
	exit 0
fi

[[ -f "$stamp" ]] || { echo "$0: no $stamp: run $0 start first" >&2; exit 2; }
added=0
for dir in "$@"; do
	[[ -d "$dir" ]] || continue
	if is_modcache "$dir"; then
		n="$(find "$dir/cache/download" -name '*.zip' -newer "$stamp" | wc -l | tr -d ' ')"
		echo "go-cache-trim: $dir: module cache, $(size_mb "$dir") MB, $n modules downloaded"
		added=$((added + n))
		continue
	fi
	before="$(size_mb "$dir")"
	before_n="$(find_entries "$dir" -print | wc -l | tr -d ' ')"
	# Each -a names its output, the -d of the output ID in its third field.
	# The go command does not always mark that -d: when it stores an output
	# the cache already holds, it leaves the file alone (copyFile in
	# cmd/go/internal/cache/cache.go). A vet whose inputs changed but whose
	# result did not writes a new -a that points at an old -d. So every -a
	# that stays keeps its -d; a deleted -d would make the -a useless.
	outs="$stamp.outputs"
	# shellcheck disable=SC2016 # $3 is awk's field, not a shell variable.
	find_entries "$dir" -type f -name '*-a' -newer "$stamp" -exec env D="$dir" awk '
		length($3) == 64 && $3 !~ /[^0-9a-f]/ { print ENVIRON["D"] "/" substr($3, 1, 2) "/" $3 "-d" }
	' {} + >"$outs"
	# GNU xargs runs touch once even with no input, and touch then fails.
	if [[ -s "$outs" ]]; then
		tr '\n' '\0' <"$outs" | xargs -0 touch -c
	fi
	rm -f "$outs"
	# Not marked since start: no go command used it. A program's entry is
	# a folder, deleted with what it holds.
	find_entries "$dir" -type f ! -newer "$stamp" -delete
	find_entries "$dir" -type d ! -newer "$stamp" -print | while IFS= read -r d; do
		find "$d" -delete
	done
	find_entries "$dir" -print | LC_ALL=C sort >"$stamp.kept"
	kept_n="$(wc -l <"$stamp.kept" | tr -d ' ')"
	new="$(LC_ALL=C comm -13 "$stamp" "$stamp.kept" | wc -l | tr -d ' ')"
	rm -f "$stamp.kept"
	echo "go-cache-trim: $dir: $before MB in $before_n entries, kept $(size_mb "$dir") MB in $kept_n ($new new)"
	added=$((added + new))
done
echo "go-cache-trim: added $added"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
	echo "added=$added" >>"$GITHUB_OUTPUT"
fi
