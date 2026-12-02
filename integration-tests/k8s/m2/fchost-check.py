#!/usr/bin/env python3
"""fchost-check.py: the Firecracker host checks (fchost.sh) on one KVM
machine, run as root by fchost-userdata.sh after scripts/install.sh
--with-firecracker installed single mode, with the jailer on, from the
staged commit.

    fchost-check.py run [--depth N] [--warm-samples N]   the checks; prints FCH lines
    fchost-check.py verdict <file>                       go or NO GO from a file of FCH lines

Part A, the warm VM pool and the template's disk file (#1481):
  A1 every waiting warm slot's disk file (rootfs.ext4 in its chroot) is
     owned by root, with the jailer's group, mode 0640;
  A2 the template's disk file is owned and moded the same;
  A3 each slot's disk file is the template's own file (same inode);
  A4 while the pool fills and refills, no other owner, group or mode is
     ever seen on those files (sampled every 2 ms);
  A5 the jailer's uid can read the file and cannot open it for writing;
  A6 a create takes a warm slot (fc_warm=hit), the guest runs (writes and
     reads a marker in /tmp), and the template's file keeps its content,
     owner and mode;
  A7 the cold paths work as before: a create from an image (which writes
     to its own disk), and a create from the template with the pool off,
     which leaves the file root's.
A6 and A7 record a template VM's write to /root ("root write"); part C
checks it.
Part C, a template sandbox's writable root (root_overlay.go): the
template's root disk is shared and read-only, and each sandbox writes to
its own overlay disk, a copy of the template's overlay image:
  C1 two creates from the template write to /root and /usr/local, a later
     exec reads both back, their root is an overlayfs, and the cold load
     in A7 wrote /root too;
  C2 neither sandbox sees the other's write;
  C3 the template's rootfs and overlay image are byte for byte the same
     after the writes, the rootfs is still root's with the jailer's group,
     mode 0640, and every VM's overlay disk is the jailer user's and never
     the template's image itself.
Part B, the jailer's user (#1486):
  B1 the install made sandboxd-jailer: a system uid, a no-login shell, no
     group but its own, and the settings name its ids;
  B2 sandboxd leaves a jailer user of its own as it is: no switch line on
     a start with sandboxd-jailer's ids, nor with uid 1000 while that user
     has no login shell and no group but its own;
  B3 every Firecracker process runs as the jailer's uid and gid;
  B4 with the settings naming uid 1000 as a login user in sudo, as the
     image made it, sandboxd starts normally, logs one switch line, runs
     new VMs as sandboxd-jailer (made again when it was removed) and leaves
     the settings file as it was;
  B5 the VM that ran as uid 1000 runs on across that start: the same
     process, the same guest boot ID, taken over;
  B6 that VM stops and starts again, now as sandboxd-jailer;
  B7 the next start switches the same way and makes no second user.

Stdlib only; the API calls are spa-bench.py's. Every sandbox it makes, it
deletes. It writes /root/fch-results/checks.json.
"""
import argparse
import grp
import hashlib
import importlib.util
import json
import os
import pwd
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _load_bench():
    # No __pycache__ beside the kit (the verdict runs from the repo).
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("spa_bench", os.path.join(HERE, "spa-bench.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sb = _load_bench()

IMAGE = sb.IMAGE
ENV_FILE = "/etc/sandboxd/sandboxd.env"
TEMPLATES = "/var/lib/sandboxd/firecracker/templates"
CHROOTS = "/srv/jailer/firecracker"
RESULTS = "/root/fch-results"
JAILER_USER = "sandboxd-jailer"
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")
# What sandboxd logs (pkg/daemon firecracker_jailer_user.go and daemon.go);
# integration-tests/safety keeps these equal to the code.
SWITCH = "new VMs run as the system user " + JAILER_USER
ADOPTED = "running VMs taken over"
TAP_FAILED = "Open tap device failed"
CHECKS = ("A1", "A2", "A3", "A4", "A5", "A6", "A7", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "C1", "C2", "C3")

results = {}
data = {}
made = []


def say(*parts):
    print("FCH", *parts, flush=True)


def check(cid, ok, detail):
    results[cid] = {"ok": bool(ok), "detail": detail}
    say("CHECK %s %s: %s" % (cid, "PASS" if ok else "FAIL", detail))
    return bool(ok)


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=kw.pop("timeout", 300), **kw)


# --- pure helpers (integration-tests/safety tests them) ---------------------

_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


def parse_kv(line):
    """The key=value fields of one slog text line."""
    out = {}
    for k, v in _KV.findall(line):
        if v.startswith('"'):
            try:
                v = json.loads(v)
            except ValueError:
                v = v[1:-1]
        out[k] = v
    return out


def parse_switch(text):
    """sandboxd's jailer-user switch lines in a journal, as dicts."""
    return [parse_kv(l) for l in text.splitlines() if SWITCH in l]


def set_env_lines(text, updates):
    """An env file's text with each KEY=... of updates set: the first line
    of a key replaced, any later one dropped, a missing key added."""
    out, seen = [], set()
    for line in text.splitlines():
        key = line.split("=", 1)[0].strip()
        if key in updates:
            if key not in seen:
                out.append("%s=%s" % (key, updates[key]))
                seen.add(key)
            continue
        out.append(line)
    for key, value in updates.items():
        if key not in seen:
            out.append("%s=%s" % (key, value))
    return "\n".join(out) + "\n"


def fc_procs(proc="/proc"):
    """Every firecracker process, by the ID on its command line (--id):
    {id: {"pid", "uid": [real, effective, saved, fs], "gid": [...],
    "groups": [...], "start": its start time in ticks}}."""
    out = {}
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        try:
            with open(os.path.join(proc, pid, "cmdline"), "rb") as fh:
                args = fh.read().decode(errors="replace").split("\0")
            with open(os.path.join(proc, pid, "status")) as fh:
                status = fh.read()
        except OSError:
            continue
        if not args or os.path.basename(args[0]) != "firecracker" or "--id" not in args[:-1]:
            continue
        rec = {"pid": int(pid), "uid": [], "gid": [], "groups": [], "start": ""}
        for line in status.splitlines():
            name, _, rest = line.partition(":")
            if name in ("Uid", "Gid", "Groups"):
                rec[name.lower()] = [int(x) for x in rest.split()]
        try:
            with open(os.path.join(proc, pid, "stat")) as fh:
                rec["start"] = fh.read().rsplit(")", 1)[1].split()[19]
        except (OSError, IndexError):
            pass
        out[args[args.index("--id") + 1]] = rec
    return out


class Watcher:
    """Samples the owner, group and mode of some files every interval
    seconds in a thread of its own, and keeps each state seen per file, by
    device and inode, so the links of one file count as one. paths is
    called every rescan seconds for the files to watch now."""

    def __init__(self, paths, interval=0.002, rescan=0.25):
        self.paths, self.interval, self.rescan = paths, interval, rescan
        self.files = {}
        self.samples = 0
        self.seconds = 0.0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def _loop(self):
        t0 = time.monotonic()
        scanned, current = -1.0, []
        while not self._stop.is_set():
            now = time.monotonic()
            if now - scanned >= self.rescan:
                current, scanned = list(self.paths()), now
            for p in current:
                try:
                    s = os.stat(p)
                except OSError:
                    continue
                f = self.files.setdefault("%d:%d" % (s.st_dev, s.st_ino), {"states": {}, "paths": set()})
                f["states"].setdefault("%d:%d:%04o" % (s.st_uid, s.st_gid, s.st_mode & 0o7777), round(now - t0, 3))
                f["paths"].add(p)
                self.samples += 1
            self._stop.wait(self.interval)
        self.seconds = round(time.monotonic() - t0, 1)

    def stop(self):
        self._stop.set()
        self._thread.join()
        return {"samples": self.samples, "seconds": self.seconds,
                "files": {k: {"states": v["states"], "paths": sorted(v["paths"])} for k, v in self.files.items()}}


def verdict(lines):
    """go when every check's last line is PASS: (go, failed, missing)."""
    last = {}
    for line in lines:
        m = re.match(r"^FCH CHECK ([ABC][0-9]+) (PASS|FAIL)\b", line.strip())
        if m:
            last[m.group(1)] = m.group(2)
    failed = [c for c in CHECKS if last.get(c) == "FAIL"]
    missing = [c for c in CHECKS if c not in last]
    return not failed and not missing, failed, missing


# --- the machine ------------------------------------------------------------

def state(path):
    s = os.stat(path)
    return {"owner": "%d:%d:%04o" % (s.st_uid, s.st_gid, s.st_mode & 0o7777), "inode": "%d:%d" % (s.st_dev, s.st_ino)}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def user(name=None, uid=None):
    p = pwd.getpwnam(name) if name is not None else pwd.getpwuid(uid)
    groups = sorted(g.gr_name for g in grp.getgrall() if p.pw_name in g.gr_mem)
    return {"name": p.pw_name, "uid": p.pw_uid, "gid": p.pw_gid, "shell": p.pw_shell, "groups": groups}


def env_value(key):
    with open(ENV_FILE) as fh:
        for line in fh:
            k, _, v = line.strip().partition("=")
            if k == key:
                return v
    return None


def env_set(updates):
    with open(ENV_FILE) as fh:
        text = fh.read()
    with open(ENV_FILE, "w") as fh:
        fh.write(set_env_lines(text, updates))


def cursor():
    out = run(["journalctl", "-u", "sandboxd", "-n", "1", "--show-cursor", "--no-pager", "-o", "cat"]).stdout
    m = re.search(r"^-- cursor: (\S+)", out, re.M)
    return m.group(1) if m else ""


def journal_since(c):
    args = ["journalctl", "-u", "sandboxd", "--no-pager", "-o", "cat"]
    if c:
        args.append("--after-cursor=" + c)
    return run(args, timeout=120).stdout


def nrestarts():
    out = run(["systemctl", "show", "-p", "NRestarts", "--value", "sandboxd"]).stdout.strip()
    return int(out) if out.isdigit() else -1


def restart():
    """A restart of sandboxd: (healthy and active, how many times systemd
    restarted it on its own meanwhile)."""
    before = nrestarts()
    ok = run(["systemctl", "restart", "sandboxd"], timeout=120).returncode == 0 and sb.wait_health()
    time.sleep(3)
    ok = ok and run(["systemctl", "is-active", "sandboxd"]).stdout.strip() == "active"
    return ok, nrestarts() - before


def create(body):
    sid, ms, stages, err = sb.create(dict(body))
    if sid:
        made.append(sid)
    return sid, stages, err


def delete(sid):
    if sid:
        sb.delete(sid)
        if sid in made:
            made.remove(sid)


def exec_detail(status, js, limit=200):
    """One exec's answer, short: the HTTP code, the command's exit code and
    the last bytes of its stdout and stderr (or of the API's error body).
    Only the answer goes in, never the request, so the token never does."""
    parts = ["HTTP %s" % status]
    if not isinstance(js, dict):
        return parts[0] + ", no JSON answer"
    if "exit_code" in js:
        parts.append("exit %s" % js.get("exit_code"))
    if js.get("timed_out"):
        parts.append("timed out")
    for key in ("stdout", "stderr"):
        text = str(js.get(key) or "").strip()
        if text:
            parts.append("%s %s" % (key, json.dumps(text[-limit:])))
    if status >= 300 or not ({"stdout", "stderr", "exit_code"} & set(js)):
        parts.append("answer %s" % json.dumps(js)[:limit])
    return ", ".join(parts)


def root_write(sid, tag):
    """A template VM's answer to a write to its root disk: "ok" or
    exec_detail. Recorded, not checked (see the docstring)."""
    st, js, _, _ = sb.call("POST", "/v1/sandboxes/%s/toolbox/process/execute" % sid,
                           {"command": "echo %s > /root/fch && cat /root/fch" % tag})
    out = str(js.get("stdout") or "") if isinstance(js, dict) else ""
    return "ok" if st < 300 and tag in out else exec_detail(st, js)


def in_guest(sid, command, want=None, label=""):
    """Runs command in the guest: (ok, its stdout). ok needs a 2xx answer
    and, when want is given, want in stdout. A failed one is printed and
    kept in data["exec_failures"] with exec_detail, so the results say
    whether the call failed or the command did (fchost-1201: a template
    VM's write to /root answered 200 in 9 ms and failed in the guest)."""
    st, js, _, ms = sb.call("POST", "/v1/sandboxes/%s/toolbox/process/execute" % sid, {"command": command})
    out = ""
    if isinstance(js, dict):
        out = str(js.get("stdout") or js.get("result") or js.get("output") or "").strip()
    ok = st < 300 and (want is None or want in out)
    if not ok:
        detail = exec_detail(st, js)
        data.setdefault("exec_failures", []).append(
            {"label": label, "sandbox": sid, "command": command, "ms": round(ms, 1), "detail": detail})
        say("exec %s in %s failed after %.0f ms: %s" % (label or "-", sid, ms, detail))
    return ok, out


def open_as(uid, gid, path, flags):
    """Opens path as uid:gid with no other group: "ok" or the errno's name."""
    code = ("import errno, os, sys\n"
            "try:\n    os.close(os.open(sys.argv[1], getattr(os, sys.argv[2])))\n    print('ok')\n"
            "except OSError as e:\n    print(errno.errorcode.get(e.errno, str(e.errno)))\n")
    r = run(["setpriv", "--reuid=%d" % uid, "--regid=%d" % gid, "--clear-groups", sys.executable, "-I", "-c", code, path, flags])
    return (r.stdout.strip() or r.stderr.strip()[:120]) or "no answer"


def template_rootfs(tid):
    for root, _dirs, files in os.walk(TEMPLATES):
        if tid in root and "rootfs.ext4" in files:
            return os.path.join(root, "rootfs.ext4")
    return None


def slot_files():
    out = []
    try:
        names = os.listdir(CHROOTS)
    except OSError:
        return out
    for n in names:
        if n.startswith("vmms-"):
            p = os.path.join(CHROOTS, n, "root", "rootfs.ext4")
            if os.path.exists(p):
                out.append(p)
    return out


def waiting_slots():
    """The warm slots whose VM runs: {slot id: its disk file}."""
    procs = fc_procs()
    return {p.split("/")[-3]: p for p in slot_files() if p.split("/")[-3] in procs}


def sample_procs(into):
    for sid, rec in fc_procs().items():
        into["%d" % rec["pid"]] = {"id": sid, "uid": rec["uid"], "gid": rec["gid"], "groups": rec["groups"]}


def build_template():
    t0 = time.monotonic()
    st, js, _, _ = sb.call("POST", "/v1/templates", {"image": "docker://" + IMAGE})
    tid = (js or {}).get("id") if isinstance(js, dict) else None
    if not tid:
        return None, "create HTTP %s %s" % (st, json.dumps(js)[:200])
    status = ""
    while time.monotonic() - t0 < 1200:
        _, js, _, _ = sb.call("GET", "/v1/templates/" + tid)
        status = (js or {}).get("status", "") if isinstance(js, dict) else ""
        if status in ("ready", "ready_no_snapshot", "failed", "unhealthy"):
            break
        time.sleep(2)
    say("template %s %s after %.0f s" % (tid, status, time.monotonic() - t0))
    return (tid, status) if status == "ready" else (None, "status %s" % status)


def phase_a(a, ju, procs):
    want = "0:%d:0640" % ju["gid"]
    image = {"runtime": "firecracker", "image": IMAGE}

    # A7, first part: a cold create from an image, the pool off.
    sid, _, err = create(image)
    ok_image, out = (False, err) if err else in_guest(sid, "echo fch-cold > /root/fch && cat /root/fch", "fch-cold", "A7 image")
    sample_procs(procs)
    delete(sid)
    say("cold create from an image: %s (%s)" % ("ok" if ok_image else "FAILED", str(out)[:160]))

    tid, why = build_template()
    if not tid:
        for c in ("A1", "A2", "A3", "A4", "A5", "A6", "A7"):
            check(c, False, "no template: %s" % why)
        return
    tpl = template_rootfs(tid)
    if not tpl:
        for c in ("A1", "A2", "A3", "A4", "A5", "A6", "A7"):
            check(c, False, "template %s has no rootfs.ext4 under %s" % (tid, TEMPLATES))
        return
    data["template"] = {"id": tid, "rootfs": tpl}

    # A7, second part: a create from the template with the pool off (a cold
    # load), which stages the template's file in the VM's chroot.
    body = dict(image, template_id=tid)
    sid, stages, err = create(body)
    ok_load, out = (False, err) if err else in_guest(sid, "echo fch-load > /tmp/fch && cat /tmp/fch", "fch-load", "A7 template, pool off")
    data["root_write"] = {"cold_load": root_write(sid, "fch-load-root") if not err else "no sandbox"}
    vm_root = os.path.join(CHROOTS, sid or "-", "root")
    link = state(os.path.join(vm_root, "rootfs.ext4")) if os.path.exists(os.path.join(vm_root, "rootfs.ext4")) else None
    overlay = state(os.path.join(vm_root, "overlay.ext4")) if os.path.exists(os.path.join(vm_root, "overlay.ext4")) else None
    sample_procs(procs)
    delete(sid)
    tpl_cold = state(tpl)
    data["cold_load"] = {"link": link, "overlay": overlay, "template": tpl_cold, "fc_warm": stages.get("fc_warm")}

    # The pool on, the file watched from before the restart: the first fill
    # and every refill after a claim.
    sum0 = sha256(tpl)
    w = Watcher(lambda: [tpl] + slot_files()).start()
    env_set({"SB_FIRECRACKER_VMM_POOL_ENABLED": "true", "SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT": str(a.depth)})
    c = cursor()
    ok_restart, auto = restart()
    data["pool_on_start"] = {"ok": ok_restart, "auto_restarts": auto, "switch_lines": len(parse_switch(journal_since(c)))}
    slots = {}
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        slots = waiting_slots()
        if len(slots) >= a.depth:
            break
        time.sleep(2)
    sample_procs(procs)
    say("warm pool: %d of %d slots waiting (%s)" % (len(slots), a.depth, " ".join(sorted(slots))))
    tpl_now = state(tpl)
    slot_states = {s: state(p) for s, p in slots.items()}
    data["slots"] = slot_states
    check("A1", len(slots) >= a.depth and all(v["owner"] == want for v in slot_states.values()),
          "%d warm slots; each disk file uid:gid:mode %s (want %s)"
          % (len(slots), sorted({v["owner"] for v in slot_states.values()}), want))
    check("A2", tpl_now["owner"] == want, "the template's disk file is %s (want %s)" % (tpl_now["owner"], want))
    check("A3", bool(slots) and all(v["inode"] == tpl_now["inode"] for v in slot_states.values()),
          "template inode %s; slots %s" % (tpl_now["inode"], sorted({v["inode"] for v in slot_states.values()})))

    # A5: the jailer's uid, with its group and no other, on the file itself:
    # through one more link in a folder of root's that every user may enter,
    # so the folders above a slot's chroot play no part in the answer.
    slot = sorted(slots.values())[0] if slots else None
    probe_dir = "/var/tmp/fch-probe"
    probe = os.path.join(probe_dir, "rootfs.ext4")
    try:
        os.makedirs(probe_dir, mode=0o755, exist_ok=True)
        os.chmod(probe_dir, 0o755)
        if os.path.lexists(probe):
            os.unlink(probe)
        os.link(slot or tpl, probe)
        answers = {f: open_as(ju["uid"], ju["gid"], probe, f) for f in ("O_RDONLY", "O_WRONLY", "O_RDWR")}
        os.unlink(probe)
    except OSError as e:
        answers = {"link": "%s: %s" % (type(e).__name__, e)}
    in_slot = open_as(ju["uid"], ju["gid"], slot, "O_WRONLY") if slot else "no slot"
    check("A5", bool(slot) and answers.get("O_RDONLY") == "ok" and answers.get("O_WRONLY") in ("EACCES", "EPERM")
          and answers.get("O_RDWR") in ("EACCES", "EPERM") and in_slot != "ok",
          "as %d:%d on the slot's disk file: read %s, write %s, read-write %s; write through its chroot path %s"
          % (ju["uid"], ju["gid"], answers.get("O_RDONLY", answers.get("link")), answers.get("O_WRONLY"),
             answers.get("O_RDWR"), in_slot))

    # A6: creates from the template take warm slots; a gap lets the refill
    # put each one back.
    hits, ran, notes = 0, 0, []
    for i in range(a.warm_samples):
        sid, stages, err = create(body)
        if err:
            notes.append("create %d: %s" % (i, err[:120]))
            delete(sid)
            continue
        hit = stages.get("fc_warm", (None, ""))[1] == "hit"
        ok, out = in_guest(sid, "echo fch-warm-%d > /tmp/fch && cat /tmp/fch" % i, "fch-warm-%d" % i, "A6 warm %d" % i)
        if hit and "warm" not in data.setdefault("root_write", {}):
            data["root_write"]["warm"] = root_write(sid, "fch-warm-root")
        if hit:
            hits += 1
            ran += 1 if ok and ("fch-warm-%d" % i) in out else 0
        if i == 0:
            sample_procs(procs)
        delete(sid)
        time.sleep(a.gap)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and len(waiting_slots()) < a.depth:
        time.sleep(2)
    time.sleep(3)
    watched = w.stop()
    data["watch"] = watched
    tpl_end = state(tpl)
    sum1 = sha256(tpl)
    check("A6", hits >= 2 and ran == hits and sum1 == sum0 and tpl_end["owner"] == want,
          "%d of %d creates took a warm slot, %d of those ran; template file content %s, now %s; root write (not checked): %s %s"
          % (hits, a.warm_samples, ran, "unchanged" if sum1 == sum0 else "CHANGED", tpl_end["owner"],
             data.get("root_write", {}).get("warm", "none"), "; ".join(notes[:2])))
    others = {k: v["states"] for k, v in watched["files"].items() if set(v["states"]) != {want}}
    slot_paths = {p for v in watched["files"].values() for p in v["paths"]} - {tpl}
    check("A4", watched["samples"] > 0 and not others and len(slot_paths) > a.depth,
          "%d samples over %.0f s, %d slot files seen (a fill of %d and refills); states other than %s: %s"
          % (watched["samples"], watched["seconds"], len(slot_paths), a.depth, want, json.dumps(others) if others else "none"))

    # A7, last part: a create from an image with the pool on.
    sid, _, err = create(image)
    ok_image2, out = (False, err) if err else in_guest(sid, "echo fch-cold2 > /root/fch && cat /root/fch", "fch-cold2", "A7 image, pool on")
    delete(sid)
    check("A7", ok_image and ok_load and ok_image2 and tpl_cold["owner"] == want and link is not None and link["owner"] == want,
          "image create %s, template create with the pool off %s (fc_warm %s), image create with the pool on %s; "
          "after the cold load the template file is %s, its link in the VM's chroot %s (inode %s), the overlay %s; "
          "the template VM's root write (not checked): %s"
          % ("ok" if ok_image else "FAILED", "ok" if ok_load else "FAILED", data["cold_load"]["fc_warm"],
             "ok" if ok_image2 else "FAILED", tpl_cold["owner"], link and link["owner"],
             "same" if link and link["inode"] == tpl_cold["inode"] else "different",
             overlay and overlay["owner"], data.get("root_write", {}).get("cold_load", "none")))


def template_overlay_image(tid, templates=TEMPLATES):
    """The template's overlay image (snapshot.overlay or
    snapshot.<gen>.overlay), the newest when there are more: None for a
    template whose sandboxes keep a read-only root."""
    found = []
    for root, _dirs, files in os.walk(templates):
        if os.path.basename(root) == tid:
            found += [os.path.join(root, f) for f in files if f.startswith("snapshot.") and f.endswith(".overlay")]
    return max(found, key=os.path.getmtime) if found else None


def isolation(seen):
    """seen[i] is what sandbox i read back from its own /root/fch-c: each
    must see its own marker, fch-c-<i>, and no other's. (ok, detail)."""
    bad = {i: s for i, s in seen.items() if s.split() != ["fch-c-%d" % i]}
    return bool(seen) and not bad, ("each sees only its own write" if not bad else "saw %s" % json.dumps(bad))


def overlay_disks(chroots=CHROOTS):
    """Every VM's overlay disk: {path: state}."""
    out = {}
    try:
        names = os.listdir(chroots)
    except OSError:
        return out
    for n in names:
        p = os.path.join(chroots, n, "root", "overlay.ext4")
        if os.path.exists(p):
            out[p] = state(p)
    return out


def phase_c(a, ju):
    """Part C, a template sandbox's writable root: its writes go to its own
    overlay disk, a copy of the template's overlay image."""
    want = "0:%d:0640" % ju["gid"]
    tpl = data.get("template")
    if not tpl:
        for c in ("C1", "C2", "C3"):
            check(c, False, "no template from part A")
        return
    tid, rootfs = tpl["id"], tpl["rootfs"]
    image_file = template_overlay_image(tid)
    data["overlay_image"] = state(image_file) if image_file else None
    sums0 = {"rootfs": sha256(rootfs), "image": sha256(image_file) if image_file else None}
    body = {"runtime": "firecracker", "image": IMAGE, "template_id": tid}

    # Two sandboxes from the template (warm slots while the pool has them).
    sids, creates = [], []
    for i in range(2):
        sid, ms, stages, err = sb.create(dict(body))
        if sid:
            made.append(sid)
        creates.append({"ms": round(ms, 1), "fc_warm": stages.get("fc_warm"), "fc_overlay": stages.get("fc_overlay"), "error": err})
        if sid and not err:
            sids.append(sid)
    data["writable_root_creates"] = creates

    # C1: each writes to /root and /usr/local, and a later exec reads both
    # back. The root is the overlay. The cold load in part A wrote /root too.
    wrote, kinds = 0, []
    for i, sid in enumerate(sids):
        mark = "fch-c-%d" % i
        ok_w, _ = in_guest(sid, "echo %s > /root/fch-c && mkdir -p /usr/local/fch && echo %s > /usr/local/fch/m && sync" % (mark, mark),
                           label="C1 write %d" % i)
        ok_r, out = in_guest(sid, "cat /root/fch-c /usr/local/fch/m", label="C1 read back %d" % i)
        ok_t, fstype = in_guest(sid, "stat -f -c %T /", label="C1 root type %d" % i)
        kinds.append(fstype.strip() if ok_t else "?")
        if ok_w and ok_r and out.split() == [mark, mark]:
            wrote += 1
    cold = data.get("root_write", {}).get("cold_load", "none")
    check("C1", len(sids) == 2 and wrote == 2 and cold == "ok" and all(k == "overlayfs" for k in kinds),
          "%d of 2 template sandboxes wrote /root and /usr/local and read both back on a later exec; root type %s; "
          "the cold load's /root write: %s; creates %s"
          % (wrote, kinds, cold, json.dumps(creates)))

    # C2: neither sees the other's write.
    seen = {}
    for i, sid in enumerate(sids):
        ok, out = in_guest(sid, "cat /root/fch-c", label="C2 own file %d" % i)
        seen[i] = out if ok else "exec failed"
    ok_iso, why = isolation(seen)
    check("C2", len(sids) == 2 and ok_iso, why)

    # C3: the template's files did not change, the shared rootfs is still
    # root's with the jailer's group, 0640; each VM's overlay disk is the
    # jailer user's and its own file, never the template's image.
    disks = overlay_disks()
    data["overlay_disks"] = disks
    img = data["overlay_image"]
    not_jailers = {p: s["owner"] for p, s in disks.items() if not s["owner"].startswith("%d:%d:" % (ju["uid"], ju["gid"]))}
    shared = [p for p, s in disks.items() if img and s["inode"] == img["inode"]]
    sums1 = {"rootfs": sha256(rootfs), "image": sha256(image_file) if image_file else None}
    rootfs_now = state(rootfs)
    check("C3", image_file is not None and sums1 == sums0 and rootfs_now["owner"] == want and disks and not not_jailers and not shared,
          "template rootfs %s and overlay image %s %s; rootfs is %s (want %s); the image is %s; %d VM overlay disks, "
          "not the jailer's: %s; the image's own inode in a VM: %s"
          % (rootfs, image_file, "unchanged" if sums1 == sums0 else "CHANGED", rootfs_now["owner"], want,
             img and img["owner"], len(disks), json.dumps(not_jailers) if not_jailers else "none", shared or "none"))
    for sid in sids:
        delete(sid)


def phase_b(ju, procs):
    # B3: every Firecracker process seen in part A.
    bad = {pid: p for pid, p in procs.items()
           if set(p["uid"]) != {ju["uid"]} or set(p["gid"]) != {ju["gid"]}}
    check("B3", bool(procs) and not bad,
          "%d firecracker processes seen, uid and gid %d:%d: %s; supplementary groups %s"
          % (len(procs), ju["uid"], ju["gid"], "all" if not bad else "NOT %s" % json.dumps(bad)[:300],
             sorted({g for p in procs.values() for g in p["groups"]})))

    switch_before = parse_switch(journal_since(""))
    # uid 1000 (the image's login user) as a user of its own for a while:
    # no login shell and no group but its own.
    try:
        login = user(uid=1000)
    except KeyError:
        run(["useradd", "-m", "-u", "1000", "-U", "-s", "/bin/bash", "-G", "sudo", "fchlogin"])
        login = user(uid=1000)
    data["uid1000"] = login
    run(["usermod", "-s", "/usr/sbin/nologin", "-G", "", login["name"]])
    env_set({"SB_JAILER_UID": "1000", "SB_JAILER_GID": str(login["gid"])})
    c = cursor()
    ok1, auto1 = restart()
    switch1 = parse_switch(journal_since(c))
    check("B2", ok1 and not switch_before and not switch1,
          "switch lines on the starts with %s's ids: %d; on a start with uid 1000 while it has no login shell "
          "and no group but its own: %d (started %s)" % (JAILER_USER, len(switch_before), len(switch1), "ok" if ok1 else "FAILED"))

    # X: a VM that runs as uid 1000 (an image create, never a warm slot, so
    # its process carries its own ID).
    image = {"runtime": "firecracker", "image": IMAGE}
    x, _, err = create(image)
    ok, boot = (False, err) if err else in_guest(x, "echo fch-x > /tmp/fch; cut -c1-8 /proc/sys/kernel/random/boot_id", label="B5 uid-1000 VM")
    boot = str(boot).strip() if ok else ""
    xp = fc_procs().get(x or "-")
    say("VM %s as uid 1000: %s; process %s; boot %s" % (x, "ok" if ok else "FAILED", xp and xp["pid"], boot or "?"))

    # uid 1000 as the image made it again: a login shell, and sudo.
    groups = sorted(set(login["groups"]) | {"sudo"})
    run(["usermod", "-s", login["shell"] if login["shell"] not in NOLOGIN else "/bin/bash", "-G", ",".join(groups), login["name"]])
    now1000 = user(uid=1000)
    # A node that never had the dedicated user (Terraform's single-mode
    # nodes): it is removed when nothing runs as it, so sandboxd makes it.
    busy = [p for p in fc_procs().values() if ju["uid"] in p["uid"]]
    removed = not busy and run(["userdel", JAILER_USER]).returncode == 0
    say("uid 1000 is %s, shell %s, groups %s; %s %s" % (now1000["name"], now1000["shell"], now1000["groups"], JAILER_USER,
                                                         "removed" if removed else "kept (%d processes run as it)" % len(busy)))
    env_sum = sha256(ENV_FILE)
    c = cursor()
    ok2, auto2 = restart()
    text = journal_since(c)
    switch2 = parse_switch(text)
    try:
        ju1 = user(name=JAILER_USER)
    except KeyError:
        ju1 = {"name": JAILER_USER, "uid": -1, "gid": -1, "shell": "", "groups": []}
    y, _, err = create(image)
    yp = fc_procs().get(y or "-")
    line = switch2[0] if len(switch2) == 1 else {}
    check("B4", ok2 and auto2 == 0 and len(switch2) == 1 and line.get("configured_uid") == "1000"
          and line.get("uid") == str(ju1["uid"]) and line.get("gid") == str(ju1["gid"])
          and line.get("made_user") == ("true" if removed else "false") and ju1["shell"] in NOLOGIN
          and sha256(ENV_FILE) == env_sum and yp is not None and set(yp["uid"]) == {ju1["uid"]},
          "started %s (systemd restarts %d); switch lines %d: configured %s:%s, now %s:%s, made_user %s; %s is %d:%d, shell %s; "
          "settings file %s; a new VM runs as %s"
          % ("ok" if ok2 else "FAILED", auto2, len(switch2), line.get("configured_uid"), line.get("configured_gid"),
             line.get("uid"), line.get("gid"), line.get("made_user"), JAILER_USER, ju1["uid"], ju1["gid"], ju1["shell"],
             "unchanged" if sha256(ENV_FILE) == env_sum else "CHANGED", yp and yp["uid"]))
    delete(y)

    xp2 = fc_procs().get(x or "-")
    _, xj, _, _ = sb.call("GET", "/v1/sandboxes/%s" % x)
    ok, boot2 = in_guest(x, "cat /tmp/fch; cut -c1-8 /proc/sys/kernel/random/boot_id", "fch-x", "B5 taken over") if x else (False, "")
    same = bool(xp and xp2 and xp["pid"] == xp2["pid"] and xp["start"] == xp2["start"])
    check("B5", same and set(xp2["uid"]) == {1000} and ok and "fch-x" in boot2 and len(boot) == 8 and boot in boot2 and ADOPTED in text,
          "the uid-1000 VM: process %s -> %s (%s), uid %s, status %s, guest %s; taken over: %s"
          % (xp and xp["pid"], xp2 and xp2["pid"], "same" if same else "NOT the same", xp2 and xp2["uid"],
             (xj or {}).get("status") if isinstance(xj, dict) else "?", " ".join(str(boot2).split())[:60],
             "yes" if ADOPTED in text else "no"))

    c = cursor()
    s1, j1, _, _ = sb.call("POST", "/v1/sandboxes/%s/stop" % x)
    s2, j2, _, _ = sb.call("POST", "/v1/sandboxes/%s/start" % x)
    xp3 = fc_procs().get(x or "-")
    ok, out = in_guest(x, "cat /tmp/fch; cut -c1-8 /proc/sys/kernel/random/boot_id", "fch-x", "B6 after stop and start")
    tap = TAP_FAILED in journal_since(c)
    check("B6", s1 < 300 and s2 < 300 and xp3 is not None and set(xp3["uid"]) == {ju1["uid"]} and ok and not tap,
          "stop HTTP %s, start HTTP %s; its process now %s, uid %s; guest %s; '%s' in the log: %s"
          % (s1, s2, xp3 and xp3["pid"], xp3 and xp3["uid"], " ".join(str(out).split())[:60], TAP_FAILED, "yes" if tap else "no"))
    delete(x)

    c = cursor()
    ok3, auto3 = restart()
    switch3 = parse_switch(journal_since(c))
    entries = [p for p in pwd.getpwall() if p.pw_name == JAILER_USER]
    line = switch3[0] if len(switch3) == 1 else {}
    check("B7", ok3 and auto3 == 0 and len(switch3) == 1 and line.get("made_user") == "false"
          and line.get("uid") == str(ju1["uid"]) and len(entries) == 1,
          "started %s; switch lines %d, now %s:%s, made_user %s; %d %s entries"
          % ("ok" if ok3 else "FAILED", len(switch3), line.get("uid"), line.get("gid"), line.get("made_user"), len(entries), JAILER_USER))


def cmd_run(a):
    sb.TOKEN = open(a.pat_file).read().strip()
    os.makedirs(RESULTS, exist_ok=True)
    try:
        if not sb.wait_health():
            raise RuntimeError("sandboxd never answered /health")
        ju = user(name=JAILER_USER)
        data["jailer_user"] = ju
        env_ids = (env_value("SB_JAILER_UID"), env_value("SB_JAILER_GID"))
        check("B1", ju["uid"] < 1000 and ju["shell"] in NOLOGIN and ju["groups"] == []
              and grp.getgrgid(ju["gid"]).gr_name == JAILER_USER and env_ids == (str(ju["uid"]), str(ju["gid"])),
              "%s is %d:%d, shell %s, member of %s, its group %s; the settings name %s:%s"
              % (JAILER_USER, ju["uid"], ju["gid"], ju["shell"], ju["groups"] or "no other group",
                 grp.getgrgid(ju["gid"]).gr_name, env_ids[0], env_ids[1]))
        procs = {}
        data["procs"] = procs
        # Parts C and B run even when part A stopped part way. C runs while
        # the pool A turned on still has the template's slots.
        for name, phase in (("A", lambda: phase_a(a, ju, procs)), ("C", lambda: phase_c(a, ju)),
                            ("B", lambda: phase_b(ju, procs))):
            try:
                phase()
            except Exception as e:  # report what is left as failed, never hang
                say("part %s stopped: %s: %s" % (name, type(e).__name__, str(e)[:300]))
    except Exception as e:
        say("stopped: %s: %s" % (type(e).__name__, str(e)[:300]))
    for c in CHECKS:
        if c not in results:
            check(c, False, "not reached")
    for sid in list(made):
        delete(sid)
    with open(os.path.join(RESULTS, "checks.json"), "w") as fh:
        json.dump({"checks": results, "data": data}, fh, indent=1, default=sorted)
    go, failed, missing = verdict("FCH CHECK %s %s" % (c, "PASS" if r["ok"] else "FAIL") for c, r in results.items())
    say("VERDICT fchost: %s" % ("go" if go else "NO GO (failed %s)" % ", ".join(failed + missing)))
    return 0 if go else 5


def cmd_verdict(a):
    try:
        with open(a.file, errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        lines = []
    go, failed, missing = verdict(lines)
    parts = []
    if failed:
        parts.append("failed " + ", ".join(failed))
    if missing:
        parts.append("no line for " + ", ".join(missing))
    print("VERDICT fchost: %s" % ("go" if go else "NO GO (%s)" % "; ".join(parts)))
    return 0 if go else 5


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--depth", type=int, default=2)
    r.add_argument("--warm-samples", type=int, default=4)
    # Seconds between warm creates: the refill puts a slot back every 5 s.
    r.add_argument("--gap", type=float, default=6.0)
    r.add_argument("--pat-file", default="/root/pat")
    v = sub.add_parser("verdict")
    v.add_argument("file")
    a = ap.parse_args(argv)
    return cmd_run(a) if a.cmd == "run" else cmd_verdict(a)


if __name__ == "__main__":
    sys.exit(main())
