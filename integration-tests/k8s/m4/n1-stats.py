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

Then, per label, the Server-Timing stages of its creates that worked (the
header on each "N1T" line, code 200 or 201): two lines,

    <label> stages p50 ms (n=<creates>): <stage>=<p50> ...
    <label> stages mean ms (n=<creates>): <stage>=<mean> ...

in the order the stages first came. A stage some creates lack says in how
many it was: <stage>=<value>(<k>/<n>). A stage twice in one create counts
once, as the two added up. The kube_* stages (the pod's own times) are
whole seconds, so their mean says more than their p50.
"""
import argparse
import collections
import re
import sys


def pct(ok, p):
    return ok[min(len(ok) - 1, int(round(p * (len(ok) - 1))))]


N1T = re.compile(r"^N1T (\S+) \d+ code=(\d+) id=\S+ pool=\S+ t0=\d+ t1=\d+ ?(.*)$")
ENTRY = re.compile(r"^([A-Za-z0-9_.-]+)(?:;.*)?$")
DUR = re.compile(r"(?:^|;)dur=(-?[0-9]+(?:\.[0-9]+)?)(?:;|$)")


def stages_of(header):
    """The stages of one Server-Timing header: name to ms, in order. An
    entry with no dur (engine;desc=...) is no stage."""
    out = collections.OrderedDict()
    for part in header.split(","):
        part = part.strip()
        m = ENTRY.match(part)
        d = DUR.search(part)
        if not m or not d:
            continue
        out[m.group(1)] = out.get(m.group(1), 0.0) + float(d.group(1))
    return out


def stage_lines(label, creates):
    """The p50 and mean lines of one label's creates (each a stage dict)."""
    names = []
    for c in creates:
        names += [s for s in c if s not in names]
    if not names:
        return []
    n = len(creates)
    p50, mean = [], []
    for s in names:
        vals = sorted(c[s] for c in creates if s in c)
        k = f"({len(vals)}/{n})" if len(vals) < n else ""
        p50.append(f"{s}={pct(vals, .5):.1f}{k}")
        mean.append(f"{s}={sum(vals) / len(vals):.1f}{k}")
    return [f"{label} stages p50 ms (n={n}): " + " ".join(p50),
            f"{label} stages mean ms (n={n}): " + " ".join(mean)]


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
    timed = collections.OrderedDict()
    with open(a.log, errors="replace") as fh:
        for line in fh:
            line = line.strip()
            m = N1T.match(line)
            if m:
                if m.group(2) in ("200", "201"):
                    timed.setdefault(m.group(1), []).append(stages_of(m.group(3)))
                continue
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
    for label, creates in timed.items():
        for line in stage_lines(label, creates):
            print(line)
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
