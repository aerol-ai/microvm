#!/usr/bin/env python3
"""cost.py: the M2-on-EKS run's steps and cost (m2-eks.sh), planned and
worst case, per phase and in total.

    python3 -I cost.py --phases kvm,nitro,confidential [--scope all|must]
                       [--ceiling 12] [--ttl-hours 0] [--json out.json]
    python3 -I cost.py --phases kvm --list-steps
    python3 -I cost.py --phases kvm --running --cell-start <epoch>
                       [--cell-end <epoch>] --times <file> --limit 5.5

Makes nothing and calls nothing. It is the one list of the run's steps:
m2-eks.sh asks it for them (--list-steps), so the plan, the cost and what
runs cannot drift apart.

The cluster (cluster.sh up --karpenter): EKS, two system machines (a
managed node group) for the servers, gateways, operator, Karpenter and the
image build, and one worker pool at a time from Karpenter: --workers
machines of the KVM type (nested virtualization on) during the kvm phase,
or of the Nitro type (Nitro Enclaves on) during the nitro and confidential
phases. m2-eks.sh removes the KVM pool and waits for its machines to end
before the Nitro pool is made, so at most one pool runs at a time. Each
step is priced at the machines that run during it. Each machine also pays
one public IPv4 address and its gp3 disk.

Prices: on-demand, us-east-1, per hour, Linux, read on 2026-12-06 from
public price pages (instances.vantage.sh, which copies AWS's price list):
m8i.xlarge $0.21168, m8i.2xlarge $0.42336, m7i.xlarge $0.2016,
m7i.2xlarge $0.4032; EKS $0.10 an hour; public IPv4 $0.005 an hour; gp3
$0.08 per GB-month. Check them before a run. Each can be overridden with
M2E_PRICE_<NAME>, the name in capitals with dots and dashes as _
(M2E_PRICE_M8I_XLARGE, M2E_PRICE_EKS). Nested virtualization and Nitro
Sandboxes cost nothing extra (AWS's EC2 guide).

KMS (the confidential phase): two customer keys, the disk key and the env
key, at $1 a month each, prorated hourly. AWS charges nothing for a key
that is scheduled for deletion, and deletion waits at least 7 days. The
planned cost counts the keys' hours and their calls; the worst case counts
each key for the full 7 days anyway ($0.23 each), as the M2 spike kit does.

Planned is the run as expected. With margin is every step taking 1.25
times as long. Worst is nothing torn down by hand: AWS's timer (the
teardown Lambda) ends Karpenter's machines and the node groups at the TTL
and deletes the cluster up to an hour later; the largest pool is counted
for the whole TTL. The TTL is the planned time with margin, rounded up,
plus 30 minutes (at least 3 hours), unless --ttl-hours gives one. The stop
(--limit, m2-eks.sh's M2E_COST_LIMIT) is 1.15 times the planned cost with
margin, rounded up to 50 cents, unless given. Exits 3 when the worst case
passes the ceiling or a type has no price; 4 (--running) when the
projection passes the stop; 2 on a bad argument.
"""
import argparse
import json
import math
import os
import re
import sys
import time

PRICES = {
    "EKS": 0.10,
    "IPV4": 0.005,
    "GP3_GB_MONTH": 0.08,
    "KMS_KEY_MONTH": 1.00,
    "M8I_XLARGE": 0.21168,
    "M8I_2XLARGE": 0.42336,
    "M7I_XLARGE": 0.2016,
    "M7I_2XLARGE": 0.4032,
}
SYSTEM_DISK_GB = 20       # the system node group's disks (EKS's default)
WORKER_DISK_GB = 60       # each worker machine (nodes-*.yaml)
SERVER_DISKS_GB = 3 * 10  # the three servers' volumes (values.yaml)
MARGIN = 1.25
ALLOWANCE = 0.50          # ECR and S3 storage, the teardown Lambda, logs, cross-zone traffic
KMS_KEYS = 2              # the disk key and the env key (spb_kms_aws.py --keys disk-env)
KMS_CALLS = 0.05          # GenerateDataKey, Decrypt, DeriveSharedSecret, GetPublicKey: a few hundred calls
KMS_WAIT_DAYS = 7         # AWS's shortest deletion wait
CLUSTER_AFTER_TTL_H = 1.0  # the Lambda deletes the cluster 30 and 60 minutes after the TTL

# Each step: (name, pool, minutes with scope all, minutes with scope must, what).
# pool: None (the system machines only), "kvm", "nitro", or "last" (the
# largest pool of the run: final and down still have it, or end it).
CORE = [
    ("up", None, 25, 25, "cluster.sh up --karpenter: EKS, 2 system machines, Karpenter 1.15.1, ECR, teardown timer"),
    ("build", None, 25, 25, "source (and Nitro guest files) to S3; aerolvm, aerolvm-runtime, aerolvm-operator, aerolvm-netprobe built in the cluster"),
    ("base", None, 8, 8, "cert-manager, a gp3 class with the run's tags"),
]
KVM = [
    ("kvm-nodes", "kvm", 10, 10, "EC2NodeClass (nested virtualization on) and NodePool; a machine Ready, tagged, /dev/kvm there"),
    ("kvm-install", "kvm", 15, 15, "the chart: one firecracker-kvm pool (gvisor, firecracker), warm pool 4; 3 workers Serving"),
    ("kvm-verify", "kvm", 6, 6, "aerolvm k8s verify (probe from a VM); the pool's runtimes line; preflight offers and nested virt"),
    ("kvm-n1", "kvm", 30, 15, "SP-A's bench from a pod: cold, template, warm pool, pause/resume; burst and exec"),
    ("kvm-features", "kvm", 12, 8, "/dev/shm in a VM; snapshot and a create from it; GET /v1/runtimes; stop/start keeps memory"),
    ("kvm-cluster", "kvm", 30, 18, "both zones, failover, a move by drain, a lost worker's leftovers, the lease, egress, default runtime"),
    ("kvm-off", "kvm", 10, 10, "the chart off; the KVM pool removed and its machines gone"),
]
NITRO_NODES = ("nitro-nodes", "nitro", 15, 15, "EC2NodeClass (Nitro Enclaves on, memory pool at first boot) and NodePool; a machine Ready")
NITRO = [
    NITRO_NODES,
    ("nitro-install", "nitro", 15, 15, "the chart: one firecracker-nitro pool (gvisor, firecracker-nitro), parked pool; 3 workers Serving"),
    ("nitro-verify", "nitro", 6, 6, "aerolvm k8s verify (probe from a Nitro VM); the pool's runtimes line; preflight offers and Nitro checks"),
    ("nitro-n1", "nitro", 20, 10, "cold creates, parked-pool claims, burst and exec, from a pod"),
    ("nitro-features", "nitro", 12, 8, "/dev/shm in a VM; clean refusals (snapshot, small or odd memory, the 5-per-vCPU cap); stop/start boots from disk"),
    ("nitro-cluster", "nitro", 30, 18, "both zones, recreate refused, drain (no policy), a lost worker's leftovers, egress, default runtime"),
    ("nitro-off", "nitro", 5, 5, "the chart off; the Nitro pool stays for the next phase or for down"),
]
CONF = [
    ("kms-up", "nitro", 5, 5, "the run's KMS pieces: issuer bucket, OIDC provider, role, disk key, env key (spb_kms_aws.py)"),
    ("conf-install", "nitro", 15, 15, "the chart: nitroMode confidential, the KMS settings, the issuer; 3 workers Serving"),
    ("conf-verify", "nitro", 6, 6, "aerolvm k8s verify; GET /v1/confidential; runtimes say confidential"),
    ("conf-proof", "nitro", 30, 23, "the sealed pool's walls from inside (conf-wall: verify --sealed-probe, a sealed sandbox, about 5 min); a sealed sandbox with a sealed env (SDK) and /dev/shm, attestation and KMS release, stop/start, a disk move"),
    ("conf-off", "nitro", 5, 5, "the chart off"),
    ("kms-down", "nitro", 3, 3, "the KMS pieces removed; both keys scheduled for deletion (7 days)"),
]
END = [
    ("final", "last", 3, 3, "evidence; the results"),
    ("down", "last", 25, 25, "NodePools and node groups off, cluster.sh down, leak checks (by tag, by ID, KMS)"),
]
PHASES = ("kvm", "nitro", "confidential")
SIZES = {"large": 2, "xlarge": 4, "2xlarge": 8, "4xlarge": 16}


def price(name):
    key = re.sub(r"[.-]", "_", name).upper()
    v = os.environ.get("M2E_PRICE_" + key)
    if v is not None:
        return float(v)
    return PRICES.get(key)


def steps_for(phases):
    """The run's steps, in order: the core, each phase asked for (kvm, then
    nitro, then confidential, whatever order they were given in), then final
    and down. The confidential phase brings the Nitro pool itself when the
    nitro phase is not in the run."""
    out = list(CORE)
    if "kvm" in phases:
        out += KVM
    if "nitro" in phases:
        out += NITRO
    if "confidential" in phases:
        if "nitro" not in phases:
            out.append(NITRO_NODES)
        out += CONF
    return out + END


class Model:
    def __init__(self, a):
        self.a = a
        self.missing = []
        need = ["EKS", "IPV4", "GP3_GB_MONTH", "KMS_KEY_MONTH", a.system_type]
        if "kvm" in a.phases:
            need.append(a.kvm_type)
        if "nitro" in a.phases or "confidential" in a.phases:
            need.append(a.nitro_type)
        self.missing = [n for n in need if price(n) is None]
        if self.missing:
            return
        gp3_h = price("GP3_GB_MONTH") / 730
        self.base = (price("EKS") + a.system * (price(a.system_type) + price("IPV4"))
                     + (a.system * SYSTEM_DISK_GB + SERVER_DISKS_GB) * gp3_h)
        self.pool = {}
        if "kvm" in a.phases:
            self.pool["kvm"] = a.workers * (price(a.kvm_type) + price("IPV4") + WORKER_DISK_GB * gp3_h)
        if "nitro" in a.phases or "confidential" in a.phases:
            self.pool["nitro"] = a.workers * (price(a.nitro_type) + price("IPV4") + WORKER_DISK_GB * gp3_h)
        self.max_pool = max(self.pool.values()) if self.pool else 0.0
        self.steps = steps_for(a.phases)
        conf = "confidential" in a.phases
        self.kms_key_h = price("KMS_KEY_MONTH") / 730
        self.kms_wait = KMS_KEYS * price("KMS_KEY_MONTH") * KMS_WAIT_DAYS / 30 if conf else 0.0
        self.kms_calls = KMS_CALLS if conf else 0.0

    def rate(self, pool):
        if pool is None:
            return self.base
        if pool == "last":
            return self.base + self.max_pool
        return self.base + self.pool[pool]

    def minutes(self, step):
        return step[3] if self.a.scope == "must" else step[2]

    def kms_hours(self):
        """Hours the keys exist: from kms-up to kms-down."""
        names = [s[0] for s in self.steps]
        if "kms-up" not in names:
            return 0.0
        i, j = names.index("kms-up"), names.index("kms-down")
        return sum(self.minutes(s) for s in self.steps[i:j + 1]) / 60


def ceil_to(v, step):
    return math.ceil(round(v / step, 6)) * step


def plan_numbers(m, ttl_hours):
    run = sum(m.minutes(s) * m.rate(s[1]) / 60 for s in m.steps)
    total_min = sum(m.minutes(s) for s in m.steps)
    kms_planned = KMS_KEYS * m.kms_key_h * m.kms_hours() + m.kms_calls
    planned = run + ALLOWANCE + kms_planned
    margin = run * MARGIN + ALLOWANCE + KMS_KEYS * m.kms_key_h * m.kms_hours() * MARGIN + m.kms_calls
    ttl = ttl_hours or max(3, math.ceil(total_min * MARGIN / 60 + 0.5))
    worst = ((m.base + m.max_pool) * ttl + price("EKS") * CLUSTER_AFTER_TTL_H + ALLOWANCE
             + m.kms_wait + m.kms_calls)
    limit = ceil_to(margin * 1.15, 0.5)
    return total_min, planned, margin, ttl, worst, limit


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--phases", default="kvm,nitro,confidential")
    ap.add_argument("--scope", choices=["all", "must"], default="all")
    ap.add_argument("--ceiling", type=float, default=12.0)
    ap.add_argument("--ttl-hours", type=int, default=0, help="0: worked out from the plan")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--system", type=int, default=2)
    ap.add_argument("--system-type", default="m7i.xlarge")
    ap.add_argument("--kvm-type", default="m8i.xlarge")
    ap.add_argument("--nitro-type", default="m7i.xlarge")
    ap.add_argument("--json")
    ap.add_argument("--list-steps", action="store_true", help="print the run's steps, one a line, and exit")
    ap.add_argument("--running", action="store_true", help="the run's spend so far and its projection")
    ap.add_argument("--cell-start", type=float, default=0, help="epoch the cluster's up began (0: not up)")
    ap.add_argument("--cell-end", type=float, default=0, help="epoch the cluster was down (0: still up)")
    ap.add_argument("--times", help="the run's step times: '<step> <start> <end>' a line")
    ap.add_argument("--limit", type=float, default=0, help="the stop; 0: worked out from the plan")
    a = ap.parse_args(argv)
    a.phases = [p for p in a.phases.split(",") if p]
    bad = [p for p in a.phases if p not in PHASES]
    if not a.phases or bad:
        print("cost.py: --phases is kvm, nitro or confidential, comma-separated; got %r" % ",".join(bad or a.phases))
        return 2
    if a.workers < 2 or a.system < 1 or a.ttl_hours < 0:
        print("cost.py: --workers is at least 2 (moves and failover need a second worker), --system at least 1")
        return 2
    for t in (a.system_type, a.kvm_type, a.nitro_type):
        if not re.match(r"^[a-z][a-z0-9-]*\.[0-9]*x?large$", t):
            print("cost.py: %r is not a machine type" % t)
            return 2
    if a.list_steps:
        for s in steps_for(a.phases):
            print(s[0])
        return 0
    m = Model(a)
    if m.missing:
        print("REFUSED: no price for %s; set M2E_PRICE_<NAME> to its on-demand price per hour" % ", ".join(m.missing))
        return 3
    total_min, planned, margin, ttl, worst, auto_limit = plan_numbers(m, a.ttl_hours)
    if a.running:
        return running(a, m, a.limit or auto_limit)

    print("Machines: system %d x %s; %s; at most one worker pool at a time"
          % (a.system, a.system_type, ", ".join("%s pool %d x %s" % (p, a.workers, a.kvm_type if p == "kvm" else a.nitro_type)
                                                for p in m.pool)))
    print("Rates (USD/h): system only %.3f%s" % (m.base, "".join("; with the %s pool %.3f" % (p, m.base + v)
                                                                    for p, v in m.pool.items())))
    print("%-15s %5s %8s  %s" % ("step", "min", "USD", "what"))
    per_phase = {}
    for s in m.steps:
        mins = m.minutes(s)
        usd = mins * m.rate(s[1]) / 60
        ph = phase_of(s[0])
        per_phase[ph] = per_phase.get(ph, 0.0) + usd
        print("%-15s %5d %8.2f  %s" % (s[0], mins, usd, s[4]))
    print("%-15s %5s %8.2f  ECR/S3 storage, the teardown Lambda, logs, cross-zone traffic" % ("allowance", "", ALLOWANCE))
    if m.kms_calls:
        print("%-15s %5s %8.2f  2 keys for %.1f h ($1/month each, hourly) and their calls; worst counts 7 days each: $%.2f"
              % ("kms", "", KMS_KEYS * m.kms_key_h * m.kms_hours() + m.kms_calls, m.kms_hours(), m.kms_wait))
    print("BY PHASE " + "; ".join("%s $%.2f" % (p, v) for p, v in per_phase.items()))
    print("TOTAL %d min = %.2f h (scope %s) -> planned $%.2f (with %gx time $%.2f); worst $%.2f (nothing torn down by"
          " hand: the timer at the %d h TTL, the cluster +%g h); stop $%.2f; ceiling $%.2f"
          % (total_min, total_min / 60, a.scope, planned, MARGIN, margin, worst, ttl, CLUSTER_AFTER_TTL_H,
             a.limit or auto_limit, a.ceiling))
    if a.json:
        with open(a.json, "w") as fh:
            json.dump({"phases": a.phases, "scope": a.scope, "minutes": total_min, "planned": round(planned, 2),
                       "margin": round(margin, 2), "worst": round(worst, 2), "ttl_hours": ttl,
                       "limit": round(a.limit or auto_limit, 2), "ceiling": a.ceiling,
                       "by_phase": {p: round(v, 2) for p, v in per_phase.items()}}, fh)
            fh.write("\n")
    if (a.limit or auto_limit) > a.ceiling:
        print("REFUSED: the stop $%.2f passes the ceiling $%.2f" % (a.limit or auto_limit, a.ceiling))
        return 3
    if worst > a.ceiling:
        print("REFUSED: the worst case $%.2f passes the ceiling $%.2f" % (worst, a.ceiling))
        return 3
    return 0


def phase_of(step):
    if step in ("up", "build", "base"):
        return "core"
    if step in ("final", "down"):
        return "end"
    if step.startswith("kvm-"):
        return "kvm"
    if step in ("kms-up", "kms-down") or step.startswith("conf-"):
        return "confidential"
    return "nitro"


def running(a, m, limit):
    """Spend so far and the projection. Each finished step is priced at its
    own machines for the time it took; any time outside a recorded step at
    the largest pool's rate (a step still running, a gap). The projection
    adds the planned minutes of the steps not done yet, the allowance and
    the KMS keys. Exit 4 when it passes the stop: the run stops and tears
    down."""
    now = time.time()
    end = a.cell_end or now
    rates = {s[0]: m.rate(s[1]) for s in m.steps}
    spent, covered, done = 0.0, 0.0, set()
    if a.times and os.path.exists(a.times):
        with open(a.times) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) != 3 or parts[0] not in rates:
                    continue
                try:
                    t0, t1 = float(parts[1]), float(parts[2])
                except ValueError:
                    continue
                if t1 < t0:
                    continue
                spent += (t1 - t0) / 3600 * rates[parts[0]]
                covered += t1 - t0
                done.add(parts[0])
    wall = max(0.0, end - a.cell_start) if a.cell_start else 0.0
    spent += max(0.0, wall - covered) / 3600 * (m.base + m.max_pool)
    left = 0 if a.cell_end else sum(m.minutes(s) * rates[s[0]] / 60 for s in m.steps if s[0] not in done)
    kms = (m.kms_calls + KMS_KEYS * m.kms_key_h * m.kms_hours()) if m.kms_calls else 0.0
    proj = spent + left + (ALLOWANCE + kms if a.cell_start else 0.0)
    print("COST spent $%.2f (cluster %.2f h); projected $%.2f with %d steps left; stop $%.2f"
          % (spent, wall / 3600, proj, 0 if a.cell_end else len([s for s in m.steps if s[0] not in done]), limit))
    if proj > limit:
        print("COST STOP: the projection $%.2f passes the stop $%.2f" % (proj, limit))
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
