#!/usr/bin/env python3
"""verdict.py: SP-A's go or no-go from one run's folder (spa.sh writes it).

    python3 -I verdict.py integration-tests/k8s/.state/<run>

Reads each leg's console lines (<leg>.txt). A bench leg prints its own
verdicts ("SPA VERDICT ..."); a pod leg (fckind's spa proof: the same bench
from a pod in a kind cluster) prints them as "FCK SPA VERDICT ..."; a move
leg (fckind's move proof) passes when the sandbox answers after the move
with the boot ID it had before and its counter kept counting. Plan §4.2's go: warm create under 100 ms p50, no
pause/resume cycle lost, the move passes. Exit 0 on go, 1 otherwise.
"""
import glob
import os
import re
import sys


def bench(lines):
    out = [l[len("SPA VERDICT "):] for l in lines if l.startswith("SPA VERDICT ")]
    ok = bool(out) and all(l.endswith("PASS") for l in out) and len(out) >= 2
    if any(l.endswith("SKIPPED") for l in out):
        # A check the run was told to skip (0 pause/resume cycles) is not
        # a pass: the leg is no go, and the line says why.
        out.append("a check was skipped, so this leg cannot be go; read each VERDICT line above on its own")
    return out, ok


def move(lines):
    before = after = None
    for l in lines:
        m = re.search(r"boot-([0-9a-f]{8}) counter-(\d+)", l)
        if not m:
            continue
        if l.startswith("FCK before:"):
            before = (m.group(1), int(m.group(2)))
        elif l.startswith("FCK after (try"):
            after = (m.group(1), int(m.group(2)))
    if not before or not after:
        return ["move: no before/after lines (the proof did not finish)"], False
    ok = before[0] == after[0] and after[1] > before[1]
    return ["move: boot %s counter %d -> boot %s counter %d -> %s" % (before + after + ("PASS" if ok else "FAIL",))], ok


def main(argv):
    d = argv[1]
    go = True
    files = sorted(glob.glob(os.path.join(d, "*.txt")))
    # verdict.txt is this script's own output: spa.sh redirects into it, so
    # it already exists (empty) while this runs, and read as a leg it has no
    # DONE line and turns every run into NO GO.
    legs = [f for f in files if os.path.basename(f) not in ("report.txt", "cost.txt", "verdict.txt")]
    if not legs:
        print("verdict: no leg output in %s" % d)
        return 1
    for f in legs:
        leg = os.path.basename(f)[:-4]
        lines = [l.rstrip("\n") for l in open(f, errors="replace")]
        if leg.startswith("move-"):
            notes, ok = move(lines)
        elif leg.startswith("pod-"):
            notes, ok = bench([l[len("FCK "):] for l in lines if l.startswith("FCK SPA ")])
        else:
            notes, ok = bench(lines)
        if not any(l.endswith("DONE") for l in lines):
            notes.append("no DONE line: the leg did not finish")
            ok = False
        for n in notes or ["no verdict lines"]:
            print("VERDICT %s: %s" % (leg, n))
        print("VERDICT %s: %s" % (leg, "go" if ok else "NO GO"))
        go = go and ok
    print("VERDICT SP-A: %s" % ("go" if go else "NO GO"))
    return 0 if go else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
