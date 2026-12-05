#!/usr/bin/env python3
"""n1-stats.py: N1's table for pod mode, from the bench's log (m4-eks.sh n1).

    python3 -I n1-stats.py bench.log [--need pm-cold=30,pm-warm=30]

Reads the "N1 <label> <i>: <ms> ms" lines (-1 is a create that failed) and
prints, per label, how many there were, how many failed, and p50, p90 and
p99 of the rest; then the Kubernetes writes each counted phase saw ("N1
<phase> writes total: <n>"), per create, and their split into AerolVM's
own and Kubernetes' ("N1 <phase> writes by aerolvm|kubernetes: <n>
(...)", bench.sh pm_writes) with the events by reason; then the burst and
warm-pool totals as they are. --need: each named label must have at
least half its asked number of successful creates, or the exit is 1 (a
phase whose log was lost, or whose creates mostly failed, then reads as a
failure). Reads only its file; calls nothing.
"""
import argparse
import collections
import re
import sys


def pct(ok, p):
    return ok[min(len(ok) - 1, int(round(p * (len(ok) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--need", default="")
    a = ap.parse_args()
    runs = collections.OrderedDict()
    writes = {}
    split = collections.OrderedDict()
    reasons = []
    totals = []
    with open(a.log, errors="replace") as fh:
        for line in fh:
            line = line.strip()
            m = re.match(r"^N1 (\S+) \d+: (-?\d+) ms$", line)
            if m:
                runs.setdefault(m.group(1), []).append(int(m.group(2)))
                continue
            m = re.match(r"^N1 (\S+) writes total: (\d+)$", line)
            if m:
                writes[m.group(1)] = int(m.group(2))
                continue
            m = re.match(r"^N1 (\S+) writes by (aerolvm|kubernetes): (\d+) \((.*)\)$", line)
            if m:
                split[(m.group(1), m.group(2))] = (int(m.group(3)), m.group(4))
                continue
            if re.match(r"^N1 \S+ event writes by reason: ", line):
                reasons.append(line[3:])
                continue
            if re.match(r"^N1 \S+ writes not counted: ", line):
                reasons.append(line[3:])
                continue
            if line.startswith(("N1 pm-burst-total ", "N1 pm-warm-rounds ")):
                totals.append(line[3:])
    if not runs:
        print("NO DATA: no N1 line in", a.log)
        return 1
    ok_count = {}
    for label, v in runs.items():
        ok = sorted(x for x in v if x >= 0)
        ok_count[label] = len(ok)
        if not ok:
            print(f"{label}: n={len(v)} all failed")
            continue
        print(f"{label}: n={len(v)} failed={len(v) - len(ok)} p50={pct(ok, .5)} p90={pct(ok, .9)} p99={pct(ok, .99)}")
    def creates_of(phase):
        # pm-warm's writes are its claims' and its misses' together, and
        # the refills that replace each claimed pod.
        return len(runs.get(phase, [])) + len(runs.get(phase + "-miss", []))

    for phase, n in writes.items():
        creates = creates_of(phase)
        per = f"{n / creates:.1f} per create" if creates else "no create"
        print(f"{phase} writes: {n} in {creates} creates ({per}; pods and events in the sandbox namespace)")
    for (phase, who), (n, detail) in split.items():
        creates = creates_of(phase)
        per = f"{n / creates:.1f} per create" if creates else "no create"
        print(f"{phase} writes by {who}: {n} in {creates} creates ({per}; {detail})")
    for r in reasons:
        print(r)
    for t in totals:
        print(t)
    short = []
    for item in [x for x in a.need.split(",") if x]:
        label, _, want = item.partition("=")
        if ok_count.get(label, 0) * 2 < int(want or 0):
            short.append(f"{label} has {ok_count.get(label, 0)} of {want}")
    if short:
        print("VERDICT short: " + "; ".join(short))
        return 1
    print("VERDICT ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
