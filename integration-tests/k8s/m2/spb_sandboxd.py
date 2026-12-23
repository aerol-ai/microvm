"""spb_sandboxd.py: SP-B's "sandboxd" step (plans/security-gaps-m1-m4.md
§4.3): AerolVM's own sandboxd on this Nitro machine, Firecracker backend
nitro (spb-sandboxd.sh started it), driven through its v1 API the way a
user would. spb.py sandboxd calls run().

Checks, each recorded:
  - GET /v1/runtimes offers firecracker-nitro (backend nitro) and not
    firecracker;
  - the parked pool (#1525, eng review D21) that spb-sandboxd.sh turned on
    (parked-pool.json: one small shape) fills before anything is timed;
  - N cold creates of runtime firecracker-nitro, one after another, of
    another shape than the parked one (so none takes a parked VM): each
    one starts, runs a command, writes and reads a file, reaches the
    internet through its TAP, and is deleted; create time from the API;
  - the guest: its kernel, its boot line (no pci=off, the agent's init),
    whether it sees VMX (information);
  - stop and start on the first sandbox: a file written before the stop is
    there after the start, the env comes back, the address is the same,
    and the boot ID is new (no memory is kept on Nitro);
  - what a Nitro sandbox cannot do answers 501 with the runtime's name
    (a snapshot); a create for "firecracker" is refused here;
  - the parked pool: creates of exactly the parked shape, one per parked
    VM and one more after the pool refills, are each a hit (the pool's hit
    counter in /debug/vars goes up by one, and the create's Server-Timing
    names fc_parked=hit), and each guest has its create's env;
  - the Nitro vCPU budget: 2-vCPU sandboxes created until one is refused;
    the refusal is AerolVM's capacity answer (503, "Nitro vCPU budget"),
    not a Firecracker failure, and comes exactly at 5 sandbox vCPUs per
    host vCPU, after the real creates ended the parked VMs for room; every
    one that started is deleted;
  - sandboxd stopped (TERM), which ends its parked VMs; then nothing is
    left: no Firecracker process and no sandbox TAP.

Stdlib only. The API, the token file, the parked pool file, the pid file
and the host's vCPU count can be pointed at a stand-in (SPB_API,
SPB_PAT_FILE, SPB_PARKED_POOL_FILE, SPB_SANDBOXD_PID_FILE, SPB_HOST_VCPUS)
so the safety tests run it off the machine.
"""
import json
import os
import re
import signal
import time
import urllib.error
import urllib.request

API = os.environ.get("SPB_API", "http://127.0.0.1:21212")
PAT_FILE = os.environ.get("SPB_PAT_FILE", "/root/pat")
# spb-sandboxd.sh writes the parked pool it turned on here, and the pid of
# the sandboxd it started.
PARKED_FILE = os.environ.get("SPB_PARKED_POOL_FILE", "/opt/spb/parked-pool.json")
PID_FILE = os.environ.get("SPB_SANDBOXD_PID_FILE", "/run/sandboxd/spb.pid")
HOST_VCPUS = int(os.environ.get("SPB_HOST_VCPUS") or os.cpu_count() or 1)
IMAGE = "public.ecr.aws/docker/library/alpine:3.20"
NITRO = "firecracker-nitro"
COLD_GO_MS = 2000.0
# The budget fill's sandboxes take two vCPUs each, so the vCPU budget (5 per
# host vCPU: 20 on an m7i.xlarge) runs out at 10 sandboxes, well before the
# memory pool (6 GiB) does.
BUDGET_VCPUS = 2
NITRO_VCPUS_PER_HOST_VCPU = 5
POOL_PREFIX = "aerolvm_nitro_pool_"


def _token():
    with open(PAT_FILE) as f:
        return f.read().strip()


def call(method, path, body=None, timeout=300, headers_out=None):
    """One API call: (status, JSON, ms). headers_out, a dict, gets the
    answer's headers, names in lower case."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method, headers={
        "Authorization": "Bearer " + _token(), "Content-Type": "application/json"})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status = r.read(), r.status
            if headers_out is not None:
                headers_out.update((k.lower(), v) for k, v in r.headers.items())
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except (urllib.error.URLError, OSError) as e:
        return 0, {"error": str(e)}, (time.monotonic() - t0) * 1000
    ms = (time.monotonic() - t0) * 1000
    try:
        js = json.loads(raw) if raw else None
    except ValueError:
        js = {"raw": raw[:300].decode(errors="replace")}
    return status, js, ms


def exec_cmd(sid, command):
    """(HTTP status, exit code, output) of a command in the guest. The
    exit code is None when the answer has none: toolboxd's exit_code, or
    the Daytona shape's exitCode, as a plain integer."""
    st, js, _ = call("POST", "/v1/sandboxes/%s/toolbox/process/execute" % sid, {"command": command})
    out, code = "", None
    if isinstance(js, dict):
        out = js.get("stdout") or js.get("result") or js.get("output") or ""
        for k in ("exit_code", "exitCode"):
            v = js.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                code = v
                break
    return st, code, str(out).strip()


def run_cmd(sid, command):
    """(HTTP status, output); the exit code is not checked (exec_cmd has
    it)."""
    st, _, out = exec_cmd(sid, command)
    return st, out


# What the guest kernel's boot_id holds: a random UUID, lower case.
BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def boot_id(sid):
    """The guest kernel's boot ID, or "" when the read did not answer 200
    with exit code 0, or its output is not a boot ID: "new boot" and "same
    boot" compare two of them, and a failed read's error text must never
    pass for one."""
    st, code, out = exec_cmd(sid, "cat /proc/sys/kernel/random/boot_id")
    return out if st == 200 and code == 0 and BOOT_ID_RE.fullmatch(out) else ""


def boot_note(*ids):
    """What a step prints after its boot verdict: why it failed when a
    boot ID read did, else nothing."""
    return "" if all(ids) else " (a boot ID read failed)"


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    return round(s[min(len(s) - 1, max(0, int(p / 100 * (len(s) - 1) + 0.5)))], 1)


def firecracker_processes(proc="/proc"):
    """Processes named firecracker (0 where there is no /proc)."""
    n = 0
    for pid in os.listdir(proc) if os.path.isdir(proc) else []:
        try:
            with open(os.path.join(proc, pid, "comm")) as f:
                n += f.read().strip() == "firecracker"
        except OSError:
            pass
    return n


def sandbox_taps(net="/sys/class/net"):
    """Network devices named like sandboxd's TAPs (fctap...)."""
    return sum(1 for d in (os.listdir(net) if os.path.isdir(net) else []) if d.startswith("fctap"))


def runtimes(record, say):
    st, js, _ = call("GET", "/v1/runtimes")
    rows = {r.get("name"): r for r in ((js or {}).get("runtimes") or [])}
    nitro, kvm = rows.get(NITRO) or {}, rows.get("firecracker") or {}
    ok = st == 200 and nitro.get("available") is True and nitro.get("backend") == "nitro" and not kvm.get("available")
    record("sandboxd-runtimes", {"ok": ok, "status": st, "nitro": nitro, "firecracker_available": kvm.get("available")})
    say("sandboxd runtimes: firecracker-nitro available=%s backend=%s; firecracker available=%s"
        % (nitro.get("available"), nitro.get("backend"), kvm.get("available")))
    return ok


def one(i, say):
    """One sandbox, end to end. Returns (result dict, create ms or None)."""
    r = {"i": i}
    body = {"image": IMAGE, "runtime": NITRO, "memory_mb": 512, "cpu": 1}
    if i == 0:
        body["env"] = {"SPB_ENV": "kept-across-start"}
    hdr = {}
    st, js, ms = call("POST", "/v1/sandboxes", body, headers_out=hdr)
    sid = (js or {}).get("id")
    if st >= 300 or not sid:
        r["create_error"] = "HTTP %s %s" % (st, json.dumps(js)[:400])
        return r, None
    r["id"] = sid
    # A cold create's shape is not the parked one: it must boot.
    r["took_parked"] = parked_hit(hdr.get("server-timing", ""))
    try:
        r["status"] = (js or {}).get("status")
        r["runtime"], r["backend"] = (js or {}).get("runtime"), (js or {}).get("backend")
        st, out = run_cmd(sid, "echo ran-$(( 6 * 7 ))")
        r["exec"] = st == 200 and "ran-42" in out
        st, out = run_cmd(sid, "echo nitro-file > /tmp/spb.txt && cat /tmp/spb.txt")
        r["file"] = st == 200 and "nitro-file" in out
        st, out = run_cmd(sid, "wget -q -T 8 -O - http://checkip.amazonaws.com >/dev/null && echo net-ok || echo net-fail")
        r["egress"] = st == 200 and "net-ok" in out
        if i == 0:
            _, r["guest_kernel"] = run_cmd(sid, "uname -r")
            _, r["guest_version"] = run_cmd(sid, "head -1 /proc/version")
            _, r["guest_cmdline"] = run_cmd(sid, "cat /proc/cmdline")
            _, r["guest_vmx"] = run_cmd(sid, "grep -c -w -e vmx -e svm /proc/cpuinfo || true")
            r.update(stop_start(sid, say))
            st, js, _ = call("POST", "/v1/sandboxes/%s/snapshot" % sid, {"name": "spb-nitro-snap"})
            r["snapshot_refused"] = st == 501 and NITRO in json.dumps(js)
            r["snapshot_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    finally:
        st, _, _ = call("DELETE", "/v1/sandboxes/" + sid)
        r["deleted"] = st in (200, 202, 204)
    say("sandboxd sample %d: %s create %.0f ms exec=%s file=%s egress=%s deleted=%s"
        % (i, sid, ms, r.get("exec"), r.get("file"), r.get("egress"), r.get("deleted")))
    return r, ms


def stop_start(sid, say):
    """Stop and start one sandbox; what it keeps and what it does not."""
    r = {}
    run_cmd(sid, "echo persist > /root/spb-keep.txt && sync")
    boot_before = boot_id(sid)
    _, ip_before = run_cmd(sid, "ip -4 -o addr show eth0 | awk '{print $4}'")
    st, js, stop_ms = call("POST", "/v1/sandboxes/%s/stop" % sid)
    r["stop_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    stopped = st < 300
    st, js, start_ms = call("POST", "/v1/sandboxes/%s/start" % sid)
    r["start_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    started = st < 300
    _, kept = run_cmd(sid, "cat /root/spb-keep.txt")
    _, env = run_cmd(sid, "echo $SPB_ENV")
    boot_after = boot_id(sid)
    _, ip_after = run_cmd(sid, "ip -4 -o addr show eth0 | awk '{print $4}'")
    r.update({
        "stop_ms": round(stop_ms), "start_ms": round(start_ms),
        "file_kept": kept == "persist", "env_kept": env == "kept-across-start",
        "same_address": bool(ip_before) and ip_before == ip_after,
        "new_boot": bool(boot_before) and bool(boot_after) and boot_before != boot_after,
    })
    r["stop_start_ok"] = stopped and started and r["file_kept"] and r["env_kept"] and r["same_address"] and r["new_boot"]
    say("sandboxd stop/start: stop %s ms, start %s ms; file kept %s, env kept %s, same address %s (%s), new boot %s%s"
        % (r["stop_ms"], r["start_ms"], r["file_kept"], r["env_kept"], r["same_address"], ip_after, r["new_boot"],
           boot_note(boot_before, boot_after)))
    return r


NITRO_SYSFS = os.environ.get("SPB_NITRO_SYSFS", "/sys/class/misc/nitro_enclaves")


def nitro_counters(root=NITRO_SYSFS):
    """Every small readable file under the Nitro driver's sysfs folder (two
    levels): its pools and slots, for the record."""
    out = {}
    for base, dirs, files in os.walk(root):
        if base[len(root):].count(os.sep) > 1:
            dirs[:] = []
            continue
        for name in files:
            path = os.path.join(base, name)
            try:
                with open(path) as f:
                    v = f.read(200).strip()
            except OSError:
                continue
            if v and "\n" not in v:
                out[os.path.relpath(path, root)] = v
    return out


def fill_budget(say, most=40, settle=30, retry_after=30):
    """Create BUDGET_VCPUS-vCPU, 256 MiB sandboxes until one is refused,
    after the earlier deletes have had settle seconds to give memory back;
    then, the refusal noted, wait retry_after seconds and try once more."""
    time.sleep(settle)
    before = nitro_counters()
    pool_before = pool_counters()
    made, refusal = [], None
    shape = {"image": IMAGE, "runtime": NITRO, "memory_mb": 256, "cpu": BUDGET_VCPUS}
    for _ in range(most):
        st, js, _ = call("POST", "/v1/sandboxes", shape)
        if st < 300 and (js or {}).get("id"):
            made.append(js["id"])
            continue
        refusal = "HTTP %s %s" % (st, json.dumps(js)[:300])
        break
    at_refusal = nitro_counters()
    started = len(made)
    retry = None
    if refusal is not None:
        time.sleep(retry_after)
        st, js, _ = call("POST", "/v1/sandboxes", shape)
        retry = "HTTP %s" % st
        if st < 300 and (js or {}).get("id"):
            made.append(js["id"])
    pool_at_refusal = pool_counters()
    for sid in made:
        call("DELETE", "/v1/sandboxes/" + sid)
    cap = HOST_VCPUS * NITRO_VCPUS_PER_HOST_VCPU
    # At the budget: the refusal names it, and it came when the started
    # sandboxes held every sandbox vCPU the host has.
    ok = (refusal is not None and refusal.startswith("HTTP 503") and "Nitro vCPU budget" in refusal
          and started > 0 and started * BUDGET_VCPUS == cap)
    evicted = None
    if pool_before is not None and pool_at_refusal is not None:
        evicted = pool_at_refusal.get("evictions_total", 0) - pool_before.get("evictions_total", 0)
    say("sandboxd budget: %d sandboxes of %d vCPUs started (cap %d sandbox vCPUs) before the refusal: %s; retry after %ds: %s; parked VMs ended for room: %s"
        % (started, BUDGET_VCPUS, cap, refusal, retry_after, retry, evicted))
    say("sandboxd budget: nitro counters before %s; at the refusal %s" % (json.dumps(before), json.dumps(at_refusal)))
    return {"budget_started": started, "budget_vcpus": BUDGET_VCPUS, "budget_cap_vcpus": cap, "budget_refusal": refusal,
            "budget_ok": ok, "budget_retry": retry, "budget_parked_evicted": evicted,
            "nitro_before": before, "nitro_at_refusal": at_refusal}


def pool_counters():
    """The parked pool's counters from /debug/vars (nitro_park.go), names
    without their prefix, or None when they cannot be read."""
    st, js, _ = call("GET", "/debug/vars", timeout=30)
    if st != 200 or not isinstance(js, dict):
        return None
    return {k[len(POOL_PREFIX):]: v for k, v in js.items() if k.startswith(POOL_PREFIX)}


def parked_hit(server_timing):
    """Whether a create's Server-Timing names a parked VM's claim
    (createtiming stage fc_parked, desc hit)."""
    for entry in server_timing.split(","):
        parts = [p.strip() for p in entry.split(";")]
        if parts[0] == "fc_parked" and "desc=hit" in parts[1:]:
            return True
    return False


def parked_shape(path=PARKED_FILE):
    """The one shape spb-sandboxd.sh parks, or None."""
    try:
        with open(path) as f:
            entries = json.load(f)
        return entries[0] if isinstance(entries, list) and entries else None
    except (OSError, ValueError):
        return None


def wait_parked(count, timeout, step=2.0):
    """Seconds until the pool holds count parked VMs, or None by timeout."""
    t0 = time.monotonic()
    while True:
        c = pool_counters() or {}
        if (c.get("parked") or 0) >= count:
            return round(time.monotonic() - t0, 1)
        if time.monotonic() - t0 > timeout:
            return None
        time.sleep(step)


def claim(i, shape, say):
    """One create of exactly the parked shape, with its own env: a hit if
    the pool's hit counter went up by one across it and its Server-Timing
    names the claim; its guest must have the env and run a command."""
    before = pool_counters()
    hdr = {}
    body = {"image": shape["image"], "runtime": NITRO, "memory_mb": shape["memory_mb"], "cpu": shape["vcpus"],
            "env": {"SPB_PARKED": "claim-%d" % i}}
    if shape.get("disk_gb"):
        body["disk_gb"] = shape["disk_gb"]
    st, js, ms = call("POST", "/v1/sandboxes", body, headers_out=hdr)
    after = pool_counters()
    timing = hdr.get("server-timing", "")
    r = {"i": i, "create_ms": round(ms, 1), "server_timing": timing[:300]}
    if before is not None and after is not None:
        r["hits_added"] = (after.get("hits_total") or 0) - (before.get("hits_total") or 0)
    r["hit"] = parked_hit(timing) and r.get("hits_added") == 1
    sid = (js or {}).get("id")
    if st >= 300 or not sid:
        r["create_error"] = "HTTP %s %s" % (st, json.dumps(js)[:300])
        say("sandboxd parked claim %d failed: %s" % (i, r["create_error"]))
        return r
    try:
        _, out = run_cmd(sid, "echo $SPB_PARKED")
        r["env"] = out == "claim-%d" % i
        _, out = run_cmd(sid, "echo ran-$(( 6 * 7 ))")
        r["exec"] = "ran-42" in out
    finally:
        st, _, _ = call("DELETE", "/v1/sandboxes/" + sid)
        r["deleted"] = st in (200, 202, 204)
    say("sandboxd parked claim %d: %s create %.0f ms hit=%s (counter +%s) env=%s exec=%s deleted=%s"
        % (i, sid, ms, r["hit"], r.get("hits_added"), r.get("env"), r.get("exec"), r.get("deleted")))
    return r


def parked(shape, filled_s, say, refill_wait=120):
    """The parked pool: one claim per parked VM, then, once the pool has
    refilled, one more."""
    count = int(shape.get("count") or 0)
    claims = [claim(i, shape, say) for i in range(count)]
    refilled_s = wait_parked(count, refill_wait)
    claims.append(claim(count, shape, say))
    ok = (filled_s is not None and refilled_s is not None and count > 0
          and all(c.get("hit") and c.get("env") and c.get("exec") and c.get("deleted") for c in claims))
    say("sandboxd parked pool %s: filled in %s s; %d of %d claims hit; refilled in %s s"
        % (json.dumps(shape), filled_s, sum(1 for c in claims if c.get("hit")), len(claims), refilled_s))
    return {"parked_shape": shape, "parked_filled_s": filled_s, "parked_refilled_s": refilled_s,
            "parked_claims": claims, "parked_ok": ok, "parked_counters": pool_counters()}


def wait_no_sandboxes(timeout=60, step=1.0):
    """Waits until sandboxd lists no sandbox (the deletes have ended), at
    most timeout seconds; returns how many it still lists."""
    t0 = time.monotonic()
    while True:
        st, js, _ = call("GET", "/v1/sandboxes", timeout=30)
        left = len(js) if st == 200 and isinstance(js, list) else -1
        if left == 0 or time.monotonic() - t0 > timeout:
            return left
        time.sleep(step)


def stop_sandboxd(say, pid_file=PID_FILE, wait=60):
    """Stops sandboxd (TERM); on the way out it ends its parked VMs
    (pkg/daemon nitro_parked_wiring.go), so the leftover check after it
    expects none. None when there is no sandboxd of ours here (a stand-in)."""
    try:
        with open(pid_file) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        return None
    t0 = time.monotonic()
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return {"stopped": True, "note": "it had already exited"}

    def alive():
        try:
            with open("/proc/%d/stat" % pid) as f:
                return f.read().split(")")[-1].split()[0] != "Z"
        except (OSError, IndexError):
            return False
    while alive() and time.monotonic() - t0 < wait:
        time.sleep(0.5)
    r = {"stopped": not alive(), "after_s": round(time.monotonic() - t0, 1)}
    say("sandboxd stopped (TERM): %s after %s s" % (r["stopped"], r["after_s"]))
    return r


def run(a, record, say):
    say("sandboxd: %d sandboxes of runtime %s through sandboxd's API" % (a.samples, NITRO))
    ok_runtimes = runtimes(record, say)
    shape = parked_shape()
    filled_s = None
    if shape:
        # Nothing is timed while the pool fills: its first boots build the
        # image's disk.
        filled_s = wait_parked(int(shape.get("count") or 0), 300)
        say("sandboxd parked pool %s: full after %s s" % (json.dumps(shape), filled_s))
    results, create_ms = [], []
    for i in range(a.samples):
        r, ms = one(i, say)
        results.append(r)
        if ms is not None:
            create_ms.append(ms)
        if "create_error" in r:
            say("sandboxd sample %d failed: %s" % (i, r["create_error"][:600]))
    pool = parked(shape, filled_s, say) if shape else {"parked_ok": False, "parked_shape": None}
    budget = fill_budget(say, settle=float(os.environ.get("SPB_SETTLE", "30")), retry_after=float(os.environ.get("SPB_RETRY_AFTER", "30")))
    st, js, _ = call("POST", "/v1/sandboxes", {"image": IMAGE, "runtime": "firecracker"})
    kvm_refused = st >= 400 and "firecracker-nitro" in json.dumps(js)
    if st < 300 and (js or {}).get("id"):
        call("DELETE", "/v1/sandboxes/" + js["id"])
    listed = wait_no_sandboxes()
    stopped = stop_sandboxd(say)
    leftovers = {"firecracker_processes": firecracker_processes(), "sandbox_taps": sandbox_taps()}
    first = results[0] if results else {}
    cmdline = first.get("guest_cmdline", "")
    good = [r for r in results if r.get("exec") and r.get("file") and r.get("egress") and r.get("deleted")
            and r.get("runtime") == NITRO and not r.get("took_parked")]
    out = {
        "samples": a.samples, "passed": len(good),
        "create_ms": {"p50_ms": pct(create_ms, 50), "p90_ms": pct(create_ms, 90), "max_ms": pct(create_ms, 100)},
        "runtimes_ok": ok_runtimes, "kvm_create_refused": kvm_refused, "kvm_create_answer": "HTTP %s %s" % (st, json.dumps(js)[:240]),
        "guest_kernel": first.get("guest_kernel"), "guest_version": first.get("guest_version"), "guest_cmdline": cmdline,
        "guest_vmx_lines": first.get("guest_vmx"),
        "boot_line_ok": "pci=off" not in cmdline.split() and "init=/usr/local/bin/toolboxd-init" in cmdline.split(),
        "stop_start_ok": first.get("stop_start_ok"), "stop_ms": first.get("stop_ms"), "start_ms": first.get("start_ms"),
        "stop_answer": first.get("stop_answer"), "start_answer": first.get("start_answer"),
        "snapshot_refused": first.get("snapshot_refused"), "snapshot_answer": first.get("snapshot_answer"),
        "sandboxes_listed_before_stop": listed, "sandboxd_stop": stopped, "leftovers": leftovers, "results": results,
    }
    out.update(pool)
    out.update(budget)
    record("sandboxd", out)


def verdict(r):
    """(ok, text) for spb.py's verdict: every cold sandbox passed and booted
    cold, the parked pool served its shape, the refusals and the runtime
    list are right, the budget refused at its cap, sandboxd stopped and
    nothing was left, and a cold create is under SP-B's 2 s bar at the p50."""
    if not r:
        return False, "no result"
    p50 = (r.get("create_ms") or {}).get("p50_ms")
    left = r.get("leftovers") or {}
    stop = r.get("sandboxd_stop")
    claims = r.get("parked_claims") or []
    ok = (r.get("samples", 0) > 0 and r.get("passed") == r.get("samples") and r.get("runtimes_ok")
          and r.get("kvm_create_refused") and r.get("boot_line_ok") and r.get("stop_start_ok") and r.get("snapshot_refused")
          and r.get("parked_ok") and r.get("budget_ok")
          and (stop is None or stop.get("stopped"))
          and left.get("firecracker_processes") == 0 and left.get("sandbox_taps") == 0
          and p50 is not None and p50 < COLD_GO_MS)
    text = ("%s of %s cold sandboxes passed through sandboxd (create p50 %s ms, go under %g); runtimes %s; firecracker refused %s; "
            "boot line %s; stop/start keeps files and env %s (stop %s ms, start %s ms); snapshot refused %s; "
            "parked pool %s (%s of %s claims hit, refilled in %s s); vCPU budget %s (%s x %s vCPUs started of %s, then %s); "
            "sandboxd stopped %s; left: %s processes, %s TAPs; guest %s"
            % (r.get("passed"), r.get("samples"), p50, COLD_GO_MS, r.get("runtimes_ok"), r.get("kvm_create_refused"),
               r.get("boot_line_ok"), r.get("stop_start_ok"), r.get("stop_ms"), r.get("start_ms"), r.get("snapshot_refused"),
               r.get("parked_ok"), sum(1 for c in claims if c.get("hit")), len(claims), r.get("parked_refilled_s"),
               r.get("budget_ok"), r.get("budget_started"), r.get("budget_vcpus"), r.get("budget_cap_vcpus"),
               (r.get("budget_refusal") or "")[:100], (stop or {}).get("stopped", "n/a"),
               left.get("firecracker_processes"), left.get("sandbox_taps"),
               (r.get("guest_version") or r.get("guest_kernel") or "")[:90]))
    return bool(ok), text
