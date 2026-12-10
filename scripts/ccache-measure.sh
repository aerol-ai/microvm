#!/usr/bin/env bash
# TEMPORARY (ci/cache-trim measurement only; removed before merge).
# Prints the sizes a cache save would store, compressed as actions/cache
# compresses (tar --posix | zstd -T0 --long=30), and with MEASURE_RERUN
# rebuilds with the trimmed cache and counts the entries the rebuild adds.
set -uo pipefail
phase="$1"
shift
dirs=()
for d in "$@"; do
	[[ -d "$d" ]] && dirs+=("$d")
done
zsize() {
	tar --posix -cf - -P "$@" 2>/dev/null | zstd -T0 --long=30 -q -c | wc -c
}
for d in "${dirs[@]}"; do
	echo "measure $phase: $d: $(du -sm "$d" | cut -f1) MB on disk, $(find "$d" -type f | wc -l) files, $(($(zsize "$d") / 1048576)) MB compressed"
done
t0=$SECONDS
total=$(zsize "${dirs[@]}")
echo "measure $phase: all: $((total / 1048576)) MB compressed (in $((SECONDS - t0)) s)"

if [[ "$phase" == before ]]; then
	mc="$(go env GOMODCACHE)"
	if [[ -d "$mc" ]]; then
		go list -m -f '{{if .Dir}}{{.Dir}}{{end}}' all 2>/dev/null | LC_ALL=C sort -u >"$RUNNER_TEMP/m-needed"
		find "$mc" -path "$mc/cache" -prune -o -type d -name '*@*' -prune -print | LC_ALL=C sort -u >"$RUNNER_TEMP/m-all"
		LC_ALL=C comm -23 "$RUNNER_TEMP/m-all" "$RUNNER_TEMP/m-needed" >"$RUNNER_TEMP/m-stale"
		smb=$(tr '\n' '\0' <"$RUNNER_TEMP/m-stale" | xargs -0 -r du -sk | awk '{s += $1} END {printf "%d", s / 1024}')
		zmb=0
		while IFS= read -r d; do
			rel="${d#"$mc"/}"
			z="$mc/cache/download/${rel%@*}/@v/${rel##*@}.zip"
			[[ -f "$z" ]] && zmb=$((zmb + $(du -sk "$z" | cut -f1)))
		done <"$RUNNER_TEMP/m-stale"
		echo "measure: module dirs $(wc -l <"$RUNNER_TEMP/m-all"), needed by go list -m all $(wc -l <"$RUNNER_TEMP/m-needed"), stale $(wc -l <"$RUNNER_TEMP/m-stale"): $smb MB of folders, $((zmb / 1024)) MB of zips"
		head -20 "$RUNNER_TEMP/m-stale"
		sz=$(tar --posix -cf - -P $(cat "$RUNNER_TEMP/m-needed") 2>/dev/null | zstd -T0 --long=30 -q -c | wc -c)
		echo "measure: needed module folders alone: $((sz / 1048576)) MB compressed"
	fi
fi

if [[ -n "${MEASURE_RERUN:-}" ]]; then
	gc="$(go env GOCACHE)"
	find "$gc" -mindepth 2 -maxdepth 2 -name '*-[ad]' | LC_ALL=C sort >"$RUNNER_TEMP/r1"
	t0=$SECONDS
	bash -c "$MEASURE_RERUN" >"$RUNNER_TEMP/rerun.log" 2>&1
	rc=$?
	find "$gc" -mindepth 2 -maxdepth 2 -name '*-[ad]' | LC_ALL=C sort >"$RUNNER_TEMP/r2"
	LC_ALL=C comm -13 "$RUNNER_TEMP/r1" "$RUNNER_TEMP/r2" >"$RUNNER_TEMP/rnew"
	nmb=$(tr '\n' '\0' <"$RUNNER_TEMP/rnew" | xargs -0 -r du -sk | awk '{s += $1} END {printf "%d", s / 1024}')
	echo "measure rerun: exit $rc in $((SECONDS - t0)) s; $(wc -l <"$RUNNER_TEMP/rnew") new entries, $nmb MB"
	tail -5 "$RUNNER_TEMP/rerun.log"
	# Which actions the new entries came from: the -a files name no
	# package, but GODEBUG=gocachehash would. Print a sample of sizes.
	tr '\n' '\0' <"$RUNNER_TEMP/rnew" | xargs -0 -r ls -la | sort -k5 -n -r | head -10
fi
exit 0
