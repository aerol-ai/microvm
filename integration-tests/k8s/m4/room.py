#!/usr/bin/env python3
"""room.py: is there room for one of the proof's sandbox pods in every zone
of the run's NodePool? (m4-eks.sh proof_room)

    python3 -I room.py --nodepool np.json --nodes nodes.json --pods pods.json
                       --runtimeclass rc.json --cpu 0.25 --memory-mb 512
                       --disk-gb 10

The four files are kubectl's JSON: the NodePool, every node, every pod
(all namespaces) and the RuntimeClass the sandboxes run on. A zone has room
when a node in it takes a sandbox pod now: Ready, schedulable, not being
deleted, with the RuntimeClass's node labels, every taint tolerated by it,
and as much of each resource free (allocatable less what its pods ask for)
as the pod asks for: the create's CPU, memory and disk, the RuntimeClass's
overhead (podFixed) and one pod. The zones with no such node each need a
new machine, and the NodePool must have room for all of them at once: its
CPU limit less the CPUs it has (status.resources.cpu) is at least that
many of the smallest machine type it allows.

Exit 0, with one line that says where the room is; 1, no room in some
zone, with one line that says the NodePool's limit, each zone's machines
and the pods on each, a karpenter.sh/do-not-disrupt one marked *; 2, a
file it could not read, or a NodePool with no CPU limit or no count of
its CPUs. Makes nothing and calls nothing.
"""
import argparse
import json
import re
import sys

UNITS = {"": 1, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
         "Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40, "Pi": 2 ** 50, "Ei": 2 ** 60}
SIZES = {"large": 2, "xlarge": 4, "2xlarge": 8, "4xlarge": 16}
ZONE = "topology.kubernetes.io/zone"
TYPE = "node.kubernetes.io/instance-type"
DND = "karpenter.sh/do-not-disrupt"
# The most pods named for one machine in the report: the line stays short.
MAX_PODS = 6


class Bad(Exception):
    pass


def qty(s):
    """A Kubernetes quantity ("250m", "15896772Ki", "4", "10Gi") as a number."""
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([a-zA-Z]*)", str(s).strip())
    if not m or m.group(2) not in UNITS:
        raise Bad("not a quantity: %r" % (s,))
    return float(m.group(1)) * UNITS[m.group(2)]


def load(path, what):
    try:
        with open(path) as fh:
            raw = fh.read()
    except OSError as e:
        raise Bad("%s: %s" % (what, e.strerror))
    if not raw.strip():
        raise Bad("%s: kubectl gave nothing" % what)
    try:
        return json.loads(raw)
    except ValueError:
        raise Bad("%s: not JSON" % what)


def requests_of(pod):
    """What a pod asks the scheduler for: its containers' requests, or an
    init container's when larger, plus the pod's overhead and one pod."""
    spec = pod.get("spec") or {}
    tot = {}
    for c in spec.get("containers") or []:
        for k, v in ((c.get("resources") or {}).get("requests") or {}).items():
            tot[k] = tot.get(k, 0) + qty(v)
    for c in spec.get("initContainers") or []:
        for k, v in ((c.get("resources") or {}).get("requests") or {}).items():
            tot[k] = max(tot.get(k, 0), qty(v))
    for k, v in (spec.get("overhead") or {}).items():
        tot[k] = tot.get(k, 0) + qty(v)
    tot["pods"] = tot.get("pods", 0) + 1
    return tot


def live(pod):
    st = (pod.get("status") or {}).get("phase")
    return bool((pod.get("spec") or {}).get("nodeName")) and st not in ("Succeeded", "Failed")


def tolerated(taint, tolerations):
    if taint.get("effect") not in ("NoSchedule", "NoExecute"):
        return True
    for t in tolerations:
        if t.get("effect") and t.get("effect") != taint.get("effect"):
            continue
        if t.get("operator") == "Exists":
            if not t.get("key") or t.get("key") == taint.get("key"):
                return True
        elif t.get("key") == taint.get("key") and (t.get("value") or "") == (taint.get("value") or ""):
            return True
    return False


def gib(n):
    return "%.1f GiB" % (n / 2 ** 30)


def show(res, n):
    if res == "cpu":
        return "%g CPU" % round(n, 3)
    if res in ("memory", "ephemeral-storage"):
        return gib(n)
    return "%g" % n


def main():
    ap = argparse.ArgumentParser()
    for f in ("nodepool", "nodes", "pods", "runtimeclass"):
        ap.add_argument("--" + f, required=True)
    ap.add_argument("--cpu", type=float, required=True)
    ap.add_argument("--memory-mb", type=int, required=True)
    ap.add_argument("--disk-gb", type=int, required=True)
    a = ap.parse_args()
    try:
        return room(a)
    except Bad as e:
        print("could not read the cluster: %s" % e)
        return 2


def room(a):
    np = load(a.nodepool, "the NodePool")
    nodes = load(a.nodes, "the nodes").get("items") or []
    pods = load(a.pods, "the pods").get("items") or []
    rc = load(a.runtimeclass, "the RuntimeClass")
    pool = (np.get("metadata") or {}).get("name", "?")
    reqs = ((np.get("spec") or {}).get("template") or {}).get("spec", {}).get("requirements") or []
    zones = [v for r in reqs if r.get("key") == ZONE for v in r.get("values") or []]
    types = [v for r in reqs if r.get("key") == TYPE for v in r.get("values") or []]
    sizes = [SIZES[m.group(1)] for m in (re.match(r"^[a-z][a-z0-9-]*\.([0-9]*x?large)$", t) for t in types) if m and m.group(1) in SIZES]
    if not sizes:
        raise Bad("the NodePool names no machine type of a known size: %s" % (types or "none"))
    machine = min(sizes)
    limit_s = ((np.get("spec") or {}).get("limits") or {}).get("cpu")
    if limit_s is None:
        raise Bad("the NodePool has no CPU limit")
    limit = qty(limit_s)
    # Karpenter's own count of the CPUs the NodePool's machines have. With
    # none, there is nothing to measure room against: reading it as 0 would
    # find room everywhere.
    used_s = ((np.get("status") or {}).get("resources") or {}).get("cpu")
    if used_s is None:
        raise Bad("the NodePool has no status.resources.cpu (Karpenter's count of its machines' CPUs)")
    used = qty(used_s)

    sched = rc.get("scheduling") or {}
    selector = sched.get("nodeSelector") or {}
    tolerations = sched.get("tolerations") or []
    need = {"cpu": a.cpu, "memory": a.memory_mb * 2 ** 20, "ephemeral-storage": a.disk_gb * 2 ** 30, "pods": 1}
    for k, v in ((rc.get("overhead") or {}).get("podFixed") or {}).items():
        need[k] = need.get(k, 0) + qty(v)

    on = {}
    for p in pods:
        if live(p):
            on.setdefault(p["spec"]["nodeName"], []).append(p)

    by_zone, why, fits = {}, {}, {}
    for n in nodes:
        meta, st, spec = n.get("metadata") or {}, n.get("status") or {}, n.get("spec") or {}
        name, labels = meta.get("name", "?"), meta.get("labels") or {}
        z = labels.get(ZONE, "?")
        by_zone.setdefault(z, []).append(n)
        ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in st.get("conditions") or [])
        if not ready:
            why[name] = "not Ready"
        elif spec.get("unschedulable"):
            why[name] = "cordoned"
        elif meta.get("deletionTimestamp"):
            why[name] = "being deleted"
        elif any(labels.get(k) != v for k, v in selector.items()):
            why[name] = "not a node for %s pods" % (rc.get("metadata") or {}).get("name", "its RuntimeClass")
        elif not all(tolerated(t, tolerations) for t in spec.get("taints") or []):
            why[name] = "a taint the RuntimeClass does not tolerate"
        else:
            free = {k: qty(v) for k, v in (st.get("allocatable") or {}).items()}
            for p in on.get(name, []):
                for k, v in requests_of(p).items():
                    free[k] = free.get(k, 0) - v
            short = ["%s: %s free, %s needed" % (k, show(k, max(free.get(k, 0), 0)), show(k, v))
                     for k, v in sorted(need.items()) if free.get(k, 0) < v]
            if short:
                why[name] = "; ".join(short)
            else:
                fits.setdefault(z, []).append("%s (%s, %s, %s disk free)" % (
                    name, show("cpu", free.get("cpu", 0)), show("memory", free.get("memory", 0)), gib(free.get("ephemeral-storage", 0))))

    zones = zones or sorted(by_zone)
    pool_line = "NodePool %s: %g of %g CPUs in machines, a machine has %d" % (pool, used, limit, machine)
    # A machine is in one zone, and the NodePool's CPU limit is shared by
    # all of them: each zone with no node that takes the pod needs a machine
    # of its own under that one limit.
    lacking = [z for z in zones if not fits.get(z)]
    can = max(int((limit - used) // machine), 0)
    if can >= len(lacking):
        where = ["%s: on %s" % (z, fits[z][0]) if fits.get(z) else "%s: a new machine" % z for z in zones]
        print("room in every zone (%s): %s" % (pool_line, "; ".join(where)))
        return 0

    sandbox = "%g CPU, %d MiB, %d GiB disk, plus %s's overhead" % (
        a.cpu, a.memory_mb, a.disk_gb, (rc.get("metadata") or {}).get("name", "the RuntimeClass"))
    parts = []
    for z in zones:
        ms = []
        for n in by_zone.get(z, []):
            name = (n.get("metadata") or {}).get("name", "?")
            held = []
            for p in on.get(name, []):
                if any(o.get("kind") == "DaemonSet" for o in (p.get("metadata") or {}).get("ownerReferences") or []):
                    continue
                pm = p.get("metadata") or {}
                star = "*" if (pm.get("annotations") or {}).get(DND) == "true" else ""
                held.append("%s/%s%s" % (pm.get("namespace", "?"), pm.get("name", "?"), star))
            more = " and %d more" % (len(held) - MAX_PODS) if len(held) > MAX_PODS else ""
            state = why.get(name, "takes a sandbox")
            ms.append("%s (%s): %s%s" % (name, state, ", ".join(held[:MAX_PODS]) or "no pods", more))
        parts.append("%s: %s" % (z, "; ".join(ms) or "no machine"))
    print("no room for a sandbox pod (%s) in %s: no machine there takes one, and %s, so it can make %d more, not the %d"
          " needed. Machines by zone (* karpenter.sh/do-not-disrupt): %s" % (
              sandbox, ", ".join(lacking), pool_line, can, len(lacking), " | ".join(parts)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
