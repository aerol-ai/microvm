#!/usr/bin/env python3
"""n1-stats.py: N1's verdict from n1-bench.sh output.

    python3 -I n1-stats.py <bench log> [--need cold=40,warm=120]
        [--warm-budget 1] [--cold-budget 3] [--seed 1]

For each phase: p50, p90, p99 of each side (the worker's create;dur from
Server-Timing, and the client's whole round trip), and the median of the
per-round differences split - single with a bootstrap 95% interval (10,000
resamples of the rounds, fixed seed). The budget (plan §3.7) is on the
worker's create p50: +1 ms warm, +3 ms cold.

Two tests per phase, and a phase passes only when both do:
  p50 gap         split's p50 minus single's p50, the budget's own terms:
                  INSIDE (at or under the budget) or OVER
  paired median   the median per-round difference and its interval:
    MEETS          the interval's top is at or under the budget
    LIKELY MEETS   the median difference is at or under it, the interval is not
    OVER           the interval's bottom is over the budget
    UNCLEAR        otherwise: run more rounds
The paired median alone graded run m1d-2's warm phase LIKELY MEETS (+0.80
ms) while its p50 gap was +1.30 ms, over the +1 ms budget.
Warm rounds where either side missed the pool are left out (reported), so
a miss never reads as split's cost. A miss is what the worker's
Server-Timing says (pool=miss on the N1 line); a log without that field
(older than m1d-3) falls back to "either side took over 100 ms".

A phase with too few usable pairs is NO DATA, and fails the run. --need
names the phases the run asked for, each with the pairs it asked for
(m1-eks.sh: cold=M1_N1_COLD, warm=M1_N1_WARM): a phase named there with no
line at all is NO DATA too, and it needs at least half of what it asked
for. Any other phase needs 2. A log with no paired phase (burst only)
fails.
"""
import argparse
import math
import random
import re
import statistics
import sys

LINE = re.compile(r"^N1 (\S+) (\S+) (split|single) client_ms=(-?\d+) create_ms=(-?[\d.]+) code=(\d+) id=(\S+)(?: pool=(\S+))?")


def pct(xs, p):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1)))))
    return xs[k]


def is_warm(phase):
    # warm (containerd pool), wasm-warm and wasm-busy (part B): +1 ms.
    return "warm" in phase or "busy" in phase


def boot(diffs, seed, n=10000):
    rnd = random.Random(seed)
    meds = []
    for _ in range(n):
        s = [diffs[rnd.randrange(len(diffs))] for _ in diffs]
        meds.append(statistics.median(s))
    meds.sort()
    return meds[int(0.025 * n)], meds[int(0.975 * n) - 1]


def parse_need(arg):
    """--need: "cold=40,warm=120" -> {"cold": 40, "warm": 120}; a phase
    with no count ("cold") must be there, with the least of 2 pairs."""
    need = {}
    for item in filter(None, (x.strip() for x in arg.split(","))):
        phase, _, count = item.partition("=")
        need[phase] = int(count) if count else 0
    return need


def least_pairs(asked):
    # At least half of the pairs the phase asked for, and never under 2.
    # WHY half: the pairs left after the failed creates and pool misses
    # are the rounds that went well (for warm, the ones the pool kept up
    # with), so a verdict on a few of them can pass while the phase did
    # not run as planned. A fixed 2 passed a warm phase with 3 hits in 240
    # rounds (review of #1490). Half still passes every real run so far:
    # m1d-2 kept 70 of 120 warm rounds, m1d-3 150 of 150.
    return max(2, math.ceil(asked / 2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--warm-budget", type=float, default=1.0)
    ap.add_argument("--cold-budget", type=float, default=3.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--need", type=parse_need, default="",
                    help="phases that must have a verdict, with the pairs each asked for: cold=40,warm=120")
    a = ap.parse_args()
    rows = {}
    bad = 0
    with open(a.log) as fh:
        for ln in fh:
            m = LINE.match(ln.strip())
            if not m:
                continue
            phase, rnd, mode, cms, wms, code, _, pool = m.groups()
            if code not in ("200", "201") or float(wms) < 0:
                bad += 1
                continue
            rows.setdefault(phase, {}).setdefault(rnd, {})[mode] = (float(wms), int(cms), pool)
    if not rows:
        print("n1-stats: no N1 lines")
        return 2
    print(f"failed or untimed creates left out: {bad}")
    verdicts = {}
    for phase in sorted(rows):
        warm = is_warm(phase)
        budget = a.warm_budget if warm else a.cold_budget
        pairs = [(r["split"], r["single"]) for k, r in rows[phase].items() if "split" in r and "single" in r and k != "prime"]
        misses = 0
        if warm:
            if any(p[0][2] in ("hit", "miss") or p[1][2] in ("hit", "miss") for p in pairs):
                kept = [p for p in pairs if p[0][2] == "hit" and p[1][2] == "hit"]
            else:
                kept = [p for p in pairs if p[0][0] <= 100 and p[1][0] <= 100]
            misses = len(pairs) - len(kept)
            pairs = kept
        p50 = {}
        for side, i in (("split", 0), ("single", 1)):
            w = [p[i][0] for p in pairs]
            p50[side] = pct(w, 50)
            c = [p[i][1] for p in pairs]
            if w:
                print(f"{phase:<6} {side:<6} n={len(w):<4} worker create ms p50 {pct(w, 50):8.2f} p90 {pct(w, 90):8.2f} p99 {pct(w, 99):8.2f}"
                      f" | client ms p50 {pct(c, 50):7.0f} p99 {pct(c, 99):7.0f}")
        # A burst runs one side, then the other: not paired, no verdict.
        if phase == "burst":
            continue
        # A phase that ran but left too few usable pairs (for example a
        # pool that missed on almost every warm round) has no result. That
        # is a failure, never a silent pass: say why and fail the run.
        least = least_pairs(a.need.get(phase, 0))
        if len(pairs) < least:
            why = f"; {misses} pool-miss rounds left out" if warm else ""
            print(f"{phase:<6} NO DATA: {len(pairs)} usable pair(s), need {least}{why}")
            verdicts[phase] = ("NO DATA", "NO DATA")
            continue
        diffs = [p[0][0] - p[1][0] for p in pairs]
        med = statistics.median(diffs)
        lo, hi = boot(diffs, a.seed)
        if hi <= budget:
            v = "MEETS"
        elif lo > budget:
            v = "OVER"
        elif med <= budget:
            v = "LIKELY MEETS"
        else:
            v = "UNCLEAR"
        gap = p50["split"] - p50["single"]
        g = "INSIDE" if gap <= budget else "OVER"
        verdicts[phase] = (v, g)
        extra = f"; {misses} pool-miss rounds left out" if warm else ""
        print(f"{phase:<6} split-single median {med:+.2f} ms (95% {lo:+.2f} to {hi:+.2f}), budget +{budget:g}: {v}{extra}")
        print(f"{phase:<6} split-single p50 gap {gap:+.2f} ms ({p50['split']:.2f} - {p50['single']:.2f}), budget +{budget:g}: {g}")
    # A phase the run asked for with no timed line at all (it never ran, or
    # every create failed) got no verdict above, and all() passes over a
    # phase it never sees.
    for phase in sorted(set(a.need) - set(rows)):
        print(f"{phase:<6} NO DATA: no timed N1 line, need {least_pairs(a.need[phase])} pairs")
        verdicts[phase] = ("NO DATA", "NO DATA")
    if not verdicts:
        print("n1-stats: NO DATA: no paired phase (burst alone has no verdict)")
        return 1
    return 0 if all(v in ("MEETS", "LIKELY MEETS") and g == "INSIDE" for v, g in verdicts.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
