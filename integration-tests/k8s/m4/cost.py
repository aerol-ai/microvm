#!/usr/bin/env python3
"""cost.py: the M4 pod-mode run's cost table (m4-eks.sh), planned and worst
case.

    python3 -I cost.py [--ceiling 8] [--ttl-hours 4] [--json out.json]
                       [--types m7i.xlarge,m6i.xlarge,m5.xlarge] [--max-cpu 20]
                       [--disk-gib 200]
    python3 -I cost.py --running --cell-start <epoch> [--cell-end <epoch>]
                       --done up,nodes --plan up,nodes,build --limit 5.5

Makes nothing and calls nothing. On-demand prices, us-east-1, per hour: the
m1 kit's (read from AWS's price list on 2026-11-24) and AWS's public price
pages for the other machine types. Check them before a run; each can be
overridden with M4_PRICE_<NAME>, the name in upper case with dots and
dashes as _ (M4_PRICE_M7I_XLARGE, M4_PRICE_EKS). EKS Auto Mode adds a fee
of 12% of each machine's on-demand price.

The machines: at most --max-cpu CPUs of them at once (the run's NodePool
limit, nodes.yaml), so at most max-cpu / (the smallest type's CPUs)
machines; each priced as the dearest type allowed. Both planned and worst
case count that many machines for the whole time, so the real bill is
lower. Exits 3 when the worst case passes the ceiling, or for a type with
no price, so m4-eks.sh up refuses before anything is made.
"""
import argparse
import json
import os
import re
import sys

PRICES = {
    "EKS": 0.10,            # EKS control plane (standard support)
    "IPV4": 0.005,          # each public IPv4 address
    "GP3_GB_MONTH": 0.08,
    "M7I_XLARGE": 0.2016,
    "M6I_XLARGE": 0.192,
    "M5_XLARGE": 0.192,
    "C7I_XLARGE": 0.1785,
    "C6I_XLARGE": 0.17,
    "C5_XLARGE": 0.17,
}
AUTO_MODE_FEE = 0.12      # of each machine's on-demand price
# Each machine's disk (nodes.yaml ephemeralStorage), m4-eks.sh's
# M4_DISK_GIB: --disk-gib, this when not given.
DISK_GB = 200
SERVER_DISKS_GB = 3 * 10  # the three servers' volumes (values.yaml)

# Each step's planned minutes, in run order (m4-eks.sh).
STEPS = [
    ("up", 20, "cluster.sh up --auto-mode: EKS, ECR, teardown timer"),
    ("nodes", 8, "NodeClass, NodePool, network policy on, gp3 class; RuntimeClass; a tagged machine Ready"),
    ("build", 25, "source to S3; aerolvm and aerolvm-operator built in the cluster"),
    ("install", 15, "cert-manager, the chart in pod mode (cluster mode); workers Serving"),
    ("verify", 5, "aerolvm k8s verify (pod mode's walls)"),
    ("n1", 30, "N1 on pod mode: cold, warm pool, burst, exec; Kubernetes writes"),
    ("proof", 25, "podmode-cluster.sh on EKS: gateways, failover, sweep, drain, cut-off"),
    ("final", 3, "verify again; evidence"),
    ("down", 20, "chart off, NodePool off, cluster.sh down, leak check"),
]
MARGIN = 1.25      # waits, a retried step
ALLOWANCE = 0.50   # ECR and S3 storage, Lambda, logs, cross-zone bytes
TEARDOWN_H = 0.5   # after the TTL: the timer deletes the cluster, which ends the machines

SIZES = {"large": 2, "xlarge": 4, "2xlarge": 8, "4xlarge": 16}


def price(name):
    key = re.sub(r"[.-]", "_", name).upper()
    v = os.environ.get("M4_PRICE_" + key)
    if v is not None:
        return float(v)
    return PRICES.get(key)


def cpus(t):
    m = re.match(r"^[a-z][a-z0-9-]*\.([0-9]*x?large)$", t)
    return SIZES.get(m.group(1)) if m else None


class Plan:
    def __init__(self, types, max_cpu, disk_gb=DISK_GB):
        self.types = types
        self.max_cpu = max_cpu
        self.disk_gb = disk_gb
        self.missing = [t for t in types if price(t) is None or cpus(t) is None]
        if self.missing:
            return
        self.machines = max(1, int(max_cpu // min(cpus(t) for t in types)))
        self.machine_h = max(price(t) for t in types) * (1 + AUTO_MODE_FEE)
        gp3_h = price("GP3_GB_MONTH") / 730
        self.per_h = (price("EKS") + self.machines * (self.machine_h + price("IPV4"))
                      + (self.machines * self.disk_gb + SERVER_DISKS_GB) * gp3_h)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ceiling", type=float, default=8.0)
    ap.add_argument("--ttl-hours", type=float, default=4.0)
    ap.add_argument("--types", default="m7i.xlarge,m6i.xlarge,m5.xlarge")
    ap.add_argument("--max-cpu", type=float, default=20)
    ap.add_argument("--disk-gib", type=int, default=DISK_GB, help="each machine's disk, GiB (M4_DISK_GIB)")
    ap.add_argument("--json")
    ap.add_argument("--running", action="store_true", help="the run's spend so far and its projection")
    ap.add_argument("--cell-start", type=float, default=0, help="epoch the cluster's up began (0: not up)")
    ap.add_argument("--cell-end", type=float, default=0, help="epoch the cluster was down (0: still up)")
    ap.add_argument("--done", default="", help="steps finished, comma-separated")
    ap.add_argument("--plan", default="", help="the steps this run does, comma-separated (empty: every step)")
    ap.add_argument("--limit", type=float, default=5.5)
    a = ap.parse_args()
    types = [t for t in a.types.split(",") if t]
    plan = Plan(types, a.max_cpu, a.disk_gib)
    if not types or plan.missing:
        print(f"REFUSED: no price for {', '.join(plan.missing) or 'any machine type'};"
              " set M4_PRICE_<TYPE> to its on-demand price per hour")
        return 3
    if a.running:
        return running(a, plan)

    print(f"Cluster: ${plan.per_h:.3f}/h = EKS {price('EKS'):.2f} + {plan.machines} machines x"
          f" ({max(types, key=price)} {plan.machine_h / (1 + AUTO_MODE_FEE):.4f} + Auto Mode fee"
          f" {AUTO_MODE_FEE:.0%} + IPv4 {price('IPV4'):.3f}) + {plan.machines * plan.disk_gb + SERVER_DISKS_GB} GB gp3"
          f"  (types {','.join(types)}; at most {a.max_cpu:g} CPUs)")
    print(f"{'step':<10}{'min':>5}{'USD':>8}  what")
    tot_min = 0
    for s, m, what in STEPS:
        tot_min += m
        print(f"{s:<10}{m:>5}{plan.per_h * m / 60:>8.2f}  {what}")
    hours = tot_min / 60
    planned = plan.per_h * hours + ALLOWANCE
    margin = plan.per_h * hours * MARGIN + ALLOWANCE
    # Worst: nothing torn down by hand. AWS's teardown timer deletes the
    # cluster at the TTL, and deleting it ends the machines.
    worst = plan.per_h * (a.ttl_hours + TEARDOWN_H) + ALLOWANCE
    print(f"{'allowance':<10}{'':>5}{ALLOWANCE:>8.2f}  ECR/S3 storage, Lambda, logs, cross-zone traffic")
    print(f"TOTAL {tot_min} min = {hours:.2f} h -> planned ${planned:.2f} (with {MARGIN:g}x time ${margin:.2f});"
          f" worst (teardown timer at {a.ttl_hours:g} h, +{TEARDOWN_H:g} h to end) ${worst:.2f}; ceiling ${a.ceiling:.2f}")
    if a.json:
        with open(a.json, "w") as fh:
            json.dump({"per_hour": round(plan.per_h, 4), "machines": plan.machines, "types": types,
                       "planned": round(planned, 2), "margin": round(margin, 2), "worst": round(worst, 2),
                       "ceiling": a.ceiling}, fh)
            fh.write("\n")
    if worst > a.ceiling:
        print(f"REFUSED: the worst case ${worst:.2f} passes the ceiling ${a.ceiling:.2f}")
        return 3
    return 0


def running(a, plan):
    """Spend so far (time x rate) and the projection: what is spent plus
    the planned minutes of the steps not done yet, plus the allowance. Exit
    4 when the projection passes the limit: the run stops and tears down."""
    import time
    now = time.time()
    done = {x for x in a.done.split(",") if x}
    want = {x for x in a.plan.split(",") if x}
    h = ((a.cell_end or now) - a.cell_start) / 3600 if a.cell_start else 0.0
    spent = plan.per_h * h
    left = sum(m for s, m, _ in STEPS if s not in done and (not want or s in want)) if not a.cell_end else 0
    proj = spent + plan.per_h * left / 60 + (ALLOWANCE if a.cell_start else 0)
    print(f"COST spent ${spent:.2f} (cluster {h:.2f} h); projected ${proj:.2f} with {left} planned min left;"
          f" limit ${a.limit:.2f}")
    if proj > a.limit:
        print(f"COST STOP: the projection ${proj:.2f} passes the limit ${a.limit:.2f}")
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
