#!/usr/bin/env bash
# TEMPORARY (ci/cache-trim measurement only; removed before merge).
# Prints the size a cache save would store, compressed as the pinned
# actions/cache compresses (tar --posix | zstdmt, no --long: it picks
# ZstdWithoutLong), and with MEASURE_RERUN rebuilds with the trimmed cache
# under go -x and counts the compiler and vet runs and the new entries.
set -uo pipefail
phase="$1"
shift
dirs=()
for d in "$@"; do
	[[ -d "$d" ]] && dirs+=("$d")
done
zsize() {
	tar --posix -cf - -P "$@" 2>/dev/null | zstd -T0 -q -c | wc -c
}
for d in "${dirs[@]}"; do
	echo "measure $phase: $d: $(du -sm "$d" | cut -f1) MB on disk, $(find "$d" -type f | wc -l) files, $(($(zsize "$d") / 1048576)) MB compressed"
done
t0=$SECONDS
total=$(zsize "${dirs[@]}")
echo "measure $phase: all: $((total / 1048576)) MB compressed as actions/cache does (in $((SECONDS - t0)) s)"

if [[ -n "${MEASURE_RERUN:-}" ]]; then
	gc="$(go env GOCACHE)"
	find "$gc" -mindepth 2 -maxdepth 2 -name '*-[ad]' | LC_ALL=C sort >"$RUNNER_TEMP/r1"
	t0=$SECONDS
	bash -c "$MEASURE_RERUN" >"$RUNNER_TEMP/rerun.log" 2>&1
	rc=$?
	find "$gc" -mindepth 2 -maxdepth 2 -name '*-[ad]' | LC_ALL=C sort >"$RUNNER_TEMP/r2"
	LC_ALL=C comm -13 "$RUNNER_TEMP/r1" "$RUNNER_TEMP/r2" >"$RUNNER_TEMP/rnew"
	nkb=$(tr '\n' '\0' <"$RUNNER_TEMP/rnew" | xargs -0 -r du -sk | awk '{s += $1} END {printf "%d", s}')
	compiles=$(grep -cE '/pkg/tool/[^/]+/compile ' "$RUNNER_TEMP/rerun.log")
	vets=$(grep -cE '/pkg/tool/[^/]+/vet ' "$RUNNER_TEMP/rerun.log")
	links=$(grep -cE '/pkg/tool/[^/]+/link ' "$RUNNER_TEMP/rerun.log")
	echo "measure rerun: exit $rc in $((SECONDS - t0)) s; $(wc -l <"$RUNNER_TEMP/rnew") new entries, $nkb KB; $compiles compile runs, $vets vet runs, $links link runs"
	grep -E '/pkg/tool/[^/]+/(compile|vet) ' "$RUNNER_TEMP/rerun.log" | grep -oE ' -p [^ ]+' | sort | uniq -c | head -20
	grep -vE '^(mkdir|cat|cd|WORK=|#|EOF|packagefile|/)' "$RUNNER_TEMP/rerun.log" | grep -E 'FAIL|ok|error' | tail -5
fi
exit 0
