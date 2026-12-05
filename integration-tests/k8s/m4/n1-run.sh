#!/bin/bash
# n1-run.sh <phase> [n]: one N1 phase (bench.sh <phase> [n]) in the
# background, inside the bench pod (m4-eks.sh n1). A phase runs for
# minutes, and one long kubectl exec over the run's link can drop, so the
# phase writes to /tmp/n1-<phase>.log and ends it with "N1 done <phase>".
# It runs in a process group of its own (set -m) whose id is in
# /tmp/n1-<phase>.pid, so m4-eks.sh can end it, and everything it started,
# at the phase's time limit.
set -m
# The inner script's $1 and $2 are its own arguments, set after it.
# shellcheck disable=SC2016
nohup bash -c 'bash /bench/bench.sh "$1" "$2"; echo "N1 done $1"' bench "$1" "${2:-10}" > "/tmp/n1-$1.log" 2>&1 < /dev/null &
echo $! > "/tmp/n1-$1.pid"
