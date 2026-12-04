"""spb_move.py: the two-machine live proof of disk-only moves for KMS
confidential sandboxes (plans/security-gaps-m1-m4.md D19). spb-move.sh runs
it on two m7i.xlarge machines with Nitro Enclaves on. Each runs AerolVM's
sandboxd built from the staged commit, in confidential mode with the run's
KMS key and issuer (spb_kms_aws.py up --profile open) and the open
profile, under systemd (spb-sandboxd.sh move). spb.py move-a and move-b
call run().

Machine A (move-a) starts the cluster (sandboxd init: a mixed server whose
cluster version moves up on its own to 23 or later, with servers signing)
and drives the proof through its own API. Machine B (move-b) joins it as a
worker (sandboxd join, with the join token spb-move.sh made) and answers A
through an S3 mailbox: two objects, each written by one machine and read
by the other through presigned links (move.env). Each object holds that
machine's phases so far. Nothing else passes between the two but the
cluster's own traffic, inside the run's security group.

The proof, each part recorded on A:
  1. the cluster: A initialised; B joined and is a live member; both run
     the same agent (a server releases only to the toolboxd it knows);
     servers sign and the cluster version is 23 or later (the placement's
     confidential record needs it); the issuer documents are public
     (spb_kms.publish) and the role tag is allowed;
  2. a sandbox on B: A cordoned, so a create through A's API lands on B
     (its placement names B); attested with this key's PCR19 and the open
     profile's PCR17, and its token released (in A's or B's audit log); a
     marker (a random line) written in the guest and read back; stopped.
     B reports its stopped folder: the manifest (a wrapped key for this
     sandbox, key, role, issuer and profile), the wrapped key's SHA-256,
     and the disk's written 64 KiB parts (spb_kms.fingerprint);
  3. the move: A uncordoned, B cordoned, then evacuate passes over B until
     the sandbox moved. On A: the placement names A and the sandbox runs,
     on a new boot; a new attestation (PCR19, PCR17) and a release=attested
     token, both after the move began; the same wrapped key; the disk's
     parts byte-identical to B's (every one, and no other); the marker
     there. B reports it holds nothing of it: no stopped folder, no jail,
     no row in its database, no Firecracker process, no TAP;
  4. the refusal: B restarted with another KMS key (the same account and
     region, a key ID that does not exist), A cordoned and B uncordoned,
     and one evacuate pass over A. The move fails, and its reason is B's
     import refusal: the disk key is wrapped by another KMS key. The
     sandbox starts again on A when the move's fence lapses (5 minutes),
     with the marker there, and B holds nothing of it;
  5. cleanup: the sandbox deleted with its stopped folder, sandboxd stopped
     on both machines, and no Firecracker process or TAP left on either.

The open profile, because a sealed guest refuses the host's commands and
file reads, so no marker could be written or read back. The key policy
pins that profile for this run's key only.

The join token, the admin tokens, the mailbox and issuer links and the
wrapped keys are never printed or recorded (the SHA-256 of a wrapped key
and of the marker are). Stdlib only. The paths, the sandboxd commands, the
machine's address and every wait can be pointed at stand-ins (SPB_*
settings), so the safety tests run both machines' sides off any machine.
"""
import hashlib
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import uuid

import spb_confidential
import spb_kms
import spb_sandboxd

MOVE_ENV = os.environ.get("SPB_MOVE_ENV", "/opt/spb/kit/move.env")
NODE_A, NODE_B = "move-a", "move-b"
SANDBOXD = os.environ.get("SPB_SANDBOXD_BIN", "/usr/local/bin/sandboxd")
RESTART = os.environ.get("SPB_SANDBOXD_RESTART", "systemctl restart sandboxd")
STOP = os.environ.get("SPB_SANDBOXD_STOP", "systemctl stop sandboxd")
# A sandbox's jail on the machine (spb-sandboxd.sh SB_JAILER_CHROOT_BASE),
# its database and sandboxd's log.
JAIL_PATH = os.environ.get("SPB_JAIL_PATH", "/srv/jailer/firecracker/%s")
DB_PATH = os.environ.get("SPB_DB_PATH", "/var/lib/sandboxd/state.db")
LOG_PATH = os.environ.get("SPB_SANDBOXD_LOG", "/var/log/sandboxd.log")
# The machine's address, when a stand-in names one.
ADVERTISE = os.environ.get("SPB_ADVERTISE", "")
POLL_S = float(os.environ.get("SPB_MOVE_POLL_S", "5"))
MARKER = "/root/spb-move-marker"
PROFILE = "open"
# The placement's confidential record (internal/cluster fsm_confidential.go).
RECORD_VERSION = 23
# B's import refusal (internal/runtime/firecracker nitro_guest.go
# confidentialStartMeasure, through nitro_move.go moveManifestRefusal).
REFUSAL = "its disk key is wrapped by KMS key"
TOKEN_RE = re.compile(r"^[a-z0-9]{6}\.[a-z0-9]{32}$")
TOKEN_ANY = re.compile(r"[a-z0-9]{6}\.[a-z0-9]{32}")
HEX48 = re.compile(r"\b[0-9a-f]{48}\b")
JOIN_URL_RE = re.compile(r"^https://[0-9.]+:7003$")
MOVE_KEYS = ("TOKEN", "NONCE", "A_PUT", "A_GET", "B_PUT", "B_GET")


def wait_s(name, default):
    """A wait in seconds: SPB_MOVE_<name>_S, or default."""
    return float(os.environ.get("SPB_MOVE_%s_S" % name, default))


def read_move_env(path=None):
    """move.env (spb-move.sh): the join token, the run's nonce and the four
    mailbox links."""
    return spb_kms.read_kms_env(path or MOVE_ENV)


class Mailbox:
    """This machine's object (PUT) and the other's (GET), in S3 through
    presigned links. Each object is its machine's whole state: the phases so
    far with their facts, and the run's nonce (an object a run of the same
    name left is not this run's)."""

    def __init__(self, put_url, get_url, role, nonce):
        self.put_url, self.get_url, self.nonce = put_url, get_url, nonce
        self.state = {"role": role, "nonce": nonce, "phases": {}}

    def post(self, phase, facts=None):
        self.state["phases"][phase] = facts if facts is not None else {}
        body = json.dumps(self.state).encode()
        for _ in range(5):
            st, _ = spb_kms.raw("PUT", self.put_url, body, {"Content-Type": "application/json"})
            if st in (200, 201, 204):
                return True
            time.sleep(min(POLL_S, 2.0))
        return False

    def read(self):
        st, body = spb_kms.raw("GET", self.get_url)
        if st != 200:
            return {}
        try:
            js = json.loads(body)
        except ValueError:
            return {}
        if not isinstance(js, dict) or js.get("nonce") != self.nonce:
            return {}
        return js.get("phases") or {}

    def wait(self, phase, timeout):
        """The other machine's facts for phase; None when it aborted, went
        on to its cleanup ("done") without that phase, or timeout seconds
        passed."""
        deadline = time.monotonic() + timeout
        while True:
            got = self.read()
            if phase in got:
                return got[phase]
            if "abort" in got or "done" in got or time.monotonic() >= deadline:
                return None
            time.sleep(POLL_S)

    def why(self, phase):
        """Why a wait for phase came back empty."""
        got = self.read()
        if "abort" in got:
            return "the other machine stopped: %s" % (got["abort"] or {}).get("why", "")
        if "done" in got:
            return "the other machine stopped: it went on to its cleanup"
        return "the other machine did not reach %s in time" % phase


# --- this machine ------------------------------------------------------------

def local_ip():
    """The default route's source address (sandboxd init's default)."""
    if ADVERTISE:
        return ADVERTISE
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 80))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def mask(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "<secret>")
    return HEX48.sub("<pat>", TOKEN_ANY.sub("<token>", text))


def run_tool(args, secrets, timeout=420):
    """A command's exit code and the end of its output, masked: init prints
    a join command and a login line."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        rc, out = p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        rc, out = -1, type(e).__name__
    return rc, mask(out, secrets)[-800:]


def shell(cmd, timeout=180):
    try:
        return subprocess.run(["bash", "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        return -1


def sync_pat():
    """init and join may give this node another admin token (internal/
    nodejoin pat.go): the token file follows the env file, 0600."""
    pat = spb_confidential.sandboxd_setting("SB_PAT_TOKEN")
    if not pat:
        return False
    fd = os.open(spb_sandboxd.PAT_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(pat + "\n")
    return True


def call(method, path, body=None, timeout=300):
    """spb_sandboxd.call, where a missing admin token file (sandboxd's
    setup stopped before it wrote one) is an answer of 0, not an
    exception: the cleanup and the mailbox's "done" must still come."""
    try:
        return spb_sandboxd.call(method, path, body, timeout=timeout)
    except OSError as e:
        return 0, {"error": type(e).__name__}, 0.0


def healthy(timeout):
    t0 = time.monotonic()
    while True:
        st, _, _ = call("GET", "/health", timeout=5)
        if st == 200:
            return True
        if time.monotonic() - t0 >= timeout:
            return False
        time.sleep(1)


def stop_sandboxd():
    rc = shell(STOP)
    st, _, _ = call("GET", "/health", timeout=5)
    return {"exit": rc, "stopped": rc == 0 and st != 200}


def leftovers():
    return {"firecracker_processes": spb_sandboxd.firecracker_processes(), "sandbox_taps": spb_sandboxd.sandbox_taps()}


def db_rows(sid):
    """The sandbox's rows in this node's database, read-only; -1 when it
    cannot be read."""
    try:
        con = sqlite3.connect("file:%s?mode=ro" % DB_PATH, uri=True, timeout=10)
        try:
            return int(con.execute("SELECT COUNT(*) FROM sandboxes WHERE id = ?", (sid,)).fetchone()[0])
        finally:
            con.close()
    except sqlite3.Error:
        return -1


def holds(sid):
    """What this node still holds of sid."""
    h = {"stopped_folder": os.path.exists(os.path.dirname(spb_kms.MANIFEST_PATH % sid)),
         "jail": os.path.exists(JAIL_PATH % sid), "row": db_rows(sid)}
    h.update(leftovers())
    return h


def holds_nothing(h):
    return bool(h) and h.get("stopped_folder") is False and h.get("jail") is False and h.get("row") == 0 \
        and h.get("firecracker_processes") == 0 and h.get("sandbox_taps") == 0


def wait_empty(sid, timeout):
    """holds(sid) once it holds nothing (the stale-ownership sweep runs
    every minute here), or when timeout seconds passed."""
    t0 = time.monotonic()
    while True:
        h = holds(sid)
        if holds_nothing(h) or time.monotonic() - t0 >= timeout:
            h["after_s"] = round(time.monotonic() - t0, 1)
            return h
        time.sleep(POLL_S)


def stopped_folder(sid, env):
    """sid's stopped folder here: the manifest's checks, the wrapped key's
    SHA-256, and the disk's written parts ({offset: SHA-256 prefix})."""
    m = spb_kms.manifest(sid)
    w = spb_kms.wrapped_of(m)
    try:
        parts, err = {str(k): v for k, v in spb_kms.fingerprint(spb_kms.STOPPED_DISK_PATH % sid).items()}, ""
    except OSError as e:
        parts, err = {}, type(e).__name__
    return {"manifest": spb_kms.manifest_checks(sid, m, env, PROFILE) if m else {},
            "wrapped_key_sha256": hashlib.sha256(w.encode()).hexdigest() if w else "", "parts": parts, "disk_error": err}


def shared_audit(recs, sid):
    """sid's attestation and token records, as the other machine needs
    them (no other field)."""
    keep = ("kind", "sandbox_id", "reason", "result", "ref")
    return [{k: e.get(k) for k in keep} for e in recs
            if e.get("sandbox_id") == sid and e.get("kind") in (spb_kms.KIND_ATTEST, spb_kms.KIND_TOKEN)]


def attestation(recs, sid, pcr19):
    v = spb_kms.verified(recs, sid)
    last = v[-1] if v else {}
    return {"attested": bool(v), "pcr19_ok": bool(v) and spb_kms.ref_value(last, "pcr19") == pcr19,
            "pcr17_open": bool(v) and spb_kms.ref_value(last, "pcr17") == spb_kms.profile_pcr(PROFILE),
            "released": len(spb_kms.released(recs, sid))}


def log_size():
    try:
        return os.path.getsize(LOG_PATH)
    except OSError:
        return 0


def log_has(offset, text):
    try:
        with open(LOG_PATH, "rb") as f:
            f.seek(offset)
            return text.encode() in f.read()
    except OSError:
        return False


# --- the cluster API -------------------------------------------------------------

def members():
    st, js, _ = call("GET", "/v1/cluster/members", timeout=30)
    rows = (js or {}).get("members") if st == 200 and isinstance(js, dict) else None
    return {m.get("node_id"): m for m in rows or [] if isinstance(m, dict)}


def wait_member(node, timeout):
    t0 = time.monotonic()
    while True:
        if (members().get(node) or {}).get("alive"):
            return True
        if time.monotonic() - t0 >= timeout:
            return False
        time.sleep(POLL_S)


def placement(sid):
    """(HTTP status, owner node) of sid's placement."""
    st, js, _ = call("GET", "/v1/cluster/placements/" + sid, timeout=30)
    return st, (((js or {}).get("owner") or {}).get("node_id", "") if st == 200 and isinstance(js, dict) else "")


def owner(sid):
    return placement(sid)[1]


def sandbox_state(sid):
    """(HTTP status, status, last error) of sid, as this node's API answers."""
    st, js, _ = call("GET", "/v1/sandboxes/" + sid, timeout=60)
    js = js if st == 200 and isinstance(js, dict) else {}
    return st, js.get("status", ""), js.get("last_error", "")


# Reads in a row that find neither the placement nor the sandbox before a
# wait calls the sandbox lost: a move rewrites the placement's owner and
# never deletes it, so two such reads are not a move in progress.
GONE_READS = 2
LOST = "the cluster lost it: its placement and its sandbox answer 404"


def wait_running_on(sid, node, timeout):
    """Waits until sid runs on node. It ends at once, with why, when the
    cluster lost the sandbox: nothing brings it back, and waiting out the
    timeout would only hide that. On a timeout, why names the owner, the
    status and the sandbox's last error."""
    t0 = time.monotonic()
    gone = 0
    while True:
        pst, o = placement(sid)
        sst, s, err = sandbox_state(sid)
        r = {"owner": o, "status": s, "after_s": round(time.monotonic() - t0, 1)}
        if o == node and s == "started":
            return r
        gone = gone + 1 if pst == 404 and sst == 404 else 0
        if gone >= GONE_READS:
            r["why"] = LOST
            return r
        if time.monotonic() - t0 >= timeout:
            r["why"] = "not started on %s in %d s: owner %s, status %s%s" % (
                node, timeout, o or "none", s or "none", ("; last error: " + err[:300]) if err else "")
            return r
        time.sleep(POLL_S)


def why_of(r):
    """The why of a wait's result, as a say line's tail; empty for none."""
    return ("; why: " + r["why"]) if r.get("why") else ""


def wait_signing(timeout):
    """Servers sign, at cluster version RECORD_VERSION or later: a fresh
    cluster of one build moves up on its own, and servers start signing a
    little after version 22."""
    t0 = time.monotonic()
    while True:
        st, js, _ = call("GET", "/v1/cluster/upgrade/signing", timeout=30)
        js = js if isinstance(js, dict) else {}
        on, fv = js.get("on") is True, int(js.get("active_fsm_ops_version") or 0)
        ok = st == 200 and on and fv >= RECORD_VERSION
        if ok or time.monotonic() - t0 >= timeout:
            return {"ok": ok, "on": on, "active_fsm_ops_version": fv, "blocked": js.get("blocked", ""),
                    "waiting": js.get("waiting") or [], "after_s": round(time.monotonic() - t0, 1)}
        time.sleep(POLL_S)


def node_op(node, op):
    st, _, _ = call("POST", "/v1/cluster/nodes/%s/%s" % (node, op), timeout=60)
    return st < 300


def evacuate(node):
    """One decommission pass over node (the leader's, so A's own API)."""
    st, js, ms = call("POST", "/v1/cluster/nodes/%s/evacuate" % node, {"max": 8}, timeout=330)
    js = js if isinstance(js, dict) else {}
    return {"status": st, "moved": js.get("moved") or [], "failed": js.get("failed") or {},
            "remaining_movable": js.get("remaining_movable"), "remaining": js.get("remaining"),
            "done": js.get("done") is True, "error": str(js.get("error") or "")[:300] if st >= 300 else "", "ms": round(ms)}


def cmd(sid, command):
    """(ran, output) of a command in the guest. ran only for a 200 answer
    with exit code 0: a failed command can still answer 200, with error
    text for its output, and an answer with no exit code proves nothing."""
    st, code, out = spb_sandboxd.exec_cmd(sid, command)
    return st == 200 and code == 0, out


# What the guest kernel's boot_id holds: a random UUID, lower case.
BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def boot_id(sid):
    """The guest kernel's boot ID, or "" when the command failed or its
    output is not a boot ID: "new boot" compares two of them, and error
    text must never pass for one."""
    ran, out = cmd(sid, "cat /proc/sys/kernel/random/boot_id")
    return out if ran and BOOT_ID_RE.fullmatch(out) else ""


def short(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def guarded(fn, *args):
    """fn(*args), or a failed part naming the exception's kind: one broken
    part must not skip the cleanup."""
    try:
        return fn(*args)
    except Exception as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, str(e)[:200])}


# --- machine A: the cluster and the proof -------------------------------------

def init_a(mv):
    ip = local_ip()
    rc, tail = run_tool([SANDBOXD, "init", "--node-id", NODE_A, "--advertise", ip,
                         "--token", "worker=%s:2h" % mv.get("TOKEN", "")], [mv.get("TOKEN", "")])
    sync_pat()
    up = healthy(wait_s("HEALTH", 240))
    return {"ok": rc == 0 and up and bool(ip), "exit": rc, "healthy": up, "ip": ip,
            "join_url": "https://%s:7003" % ip, "tail": tail}


def create_on_b(env, pcr19, say):
    """2. A cordoned, a create through A's API: on B, attested, released;
    the marker written; stopped."""
    r = {"cordon_a": node_op(NODE_A, "cordon")}
    pinned, _ = spb_confidential.pinned_image(say)
    r["image"] = pinned
    off = spb_kms.audit_size()
    st, js, ms = call("POST", "/v1/sandboxes", spb_kms.create_body(pinned, env))
    js = js if isinstance(js, dict) else {}
    sid = js.get("id")
    r.update(id=sid, create_ms=round(ms), started=st < 300 and bool(sid) and js.get("status", "started") == "started")
    if not r["started"]:
        r["answer"] = spb_kms.answer(st, js)
        return r, None
    r["owner"] = owner(sid)
    r["on_b"] = r["owner"] == NODE_B
    nonce = "spb-move-" + uuid.uuid4().hex
    ran, got = cmd(sid, "printf %%s %s > %s && sync && cat %s" % (nonce, MARKER, MARKER))
    r["marker_written"] = ran and got == nonce
    r["marker_sha256"] = short(nonce)
    r["boot_id"] = boot_id(sid)
    # A's records of the create (the release is a server's); B's come
    # with its stopped folder.
    r["audit_a"] = shared_audit(spb_kms.audit_since(off), sid)
    st, js, ms = call("POST", "/v1/sandboxes/%s/stop" % sid)
    r["stopped"], r["stop_answer"], r["stop_ms"] = st < 300, spb_kms.answer(st, js), round(ms)
    say("move: sandbox %s created on %s (create %s ms), marker written %s, stopped %s"
        % (sid, r["owner"], r["create_ms"], r["marker_written"], r["stopped"]))
    return r, nonce


def move_to_a(sid, b_stop, env, pcr19, nonce, boot_b, say):
    """3. B cordoned, evacuated; the sandbox runs on A from B's disk."""
    r = {"uncordon_a": node_op(NODE_A, "uncordon"), "cordon_b": node_op(NODE_B, "cordon")}
    off = spb_kms.audit_size()
    passes = []
    t0 = time.monotonic()
    while True:
        p = evacuate(NODE_B)
        passes.append(p)
        if sid in p["moved"] or p["done"] or time.monotonic() - t0 >= wait_s("MOVE", 900):
            break
        time.sleep(wait_s("PASS_PAUSE", 20))
    r["passes"] = passes
    r["moved"] = any(sid in p["moved"] for p in passes)
    r["after"] = wait_running_on(sid, NODE_A, wait_s("SETTLE", 300))
    r["on_a"] = r["after"]["owner"] == NODE_A and r["after"]["status"] == "started"
    recs = spb_kms.wait_audit(off, lambda rs: spb_kms.verified(rs, sid) and spb_kms.released(rs, sid))
    r["attestation"] = attestation(recs, sid, pcr19)
    here = stopped_folder(sid, env)
    r["manifest"] = here["manifest"]
    r["same_wrapped_key"] = bool(here["wrapped_key_sha256"]) and here["wrapped_key_sha256"] == b_stop.get("wrapped_key_sha256")
    parts_b, parts_a = b_stop.get("parts") or {}, here["parts"]
    same = sum(1 for o, h in parts_b.items() if parts_a.get(o) == h)
    r["disk"] = {"parts_b": len(parts_b), "parts_a": len(parts_a), "same_parts": same,
                 "identical": bool(parts_b) and parts_a == parts_b, "error": here["disk_error"]}
    ran, got = cmd(sid, "cat " + MARKER)
    r["marker_there"] = ran and got == nonce
    boot = boot_id(sid)
    r["new_boot"] = bool(boot) and bool(boot_b) and boot != boot_b
    say("move: B evacuated in %d passes, moved %s; on A %s (%s s%s); attested %s, released %s; same wrapped key %s; "
        "disk %d of %d parts identical %s; marker there %s; new boot %s"
        % (len(passes), r["moved"], r["on_a"], r["after"]["after_s"], why_of(r["after"]), r["attestation"]["pcr19_ok"],
           r["attestation"]["released"], r["same_wrapped_key"], same, len(parts_b), r["disk"]["identical"],
           r["marker_there"], r["new_boot"]))
    return r


def refusal(sid, nonce, box, say):
    """4. B on another key: A's evacuation is refused by B's import, and
    the sandbox starts again on A."""
    r = {}
    box.post("rekey", {})
    rk = box.wait("rekeyed", wait_s("PHASE", 900))
    r["rekeyed"] = rk or {"error": box.why("rekeyed")}
    if not (rk and rk.get("healthy") and rk.get("key_changed")):
        return r
    r["b_alive"] = wait_member(NODE_B, wait_s("HEALTH", 240))
    r["uncordon_b"], r["cordon_a"] = node_op(NODE_B, "uncordon"), node_op(NODE_A, "cordon")
    # The guest's boot before the pass: "started again" is a new boot, not
    # the same VM still running because the pass never released it.
    boot_before = boot_id(sid)
    # One pass only: every pass releases the sandbox again, and the fence
    # it renews is what starts it again on A when it lapses.
    p = evacuate(NODE_A)
    r["pass"] = {k: v for k, v in p.items() if k != "failed"}
    reason = (p["failed"] or {}).get(sid, "")
    r["reason"] = reason[:400]
    r["refused_by_b"] = REFUSAL in reason and NODE_B in reason
    r["after"] = wait_running_on(sid, NODE_A, wait_s("RESUME", 720))
    r["started_again_on_a"] = r["after"]["owner"] == NODE_A and r["after"]["status"] == "started"
    boot_after = boot_id(sid)
    r["boot_before"], r["boot_after"] = boot_before, boot_after
    r["new_boot"] = bool(boot_before) and bool(boot_after) and boot_after != boot_before
    ran, got = cmd(sid, "cat " + MARKER)
    r["marker_there"] = ran and got == nonce
    box.post("refused", {"sid": sid})
    b = box.wait("refused", wait_s("PHASE", 900))
    r["b"] = b or {"error": box.why("refused")}
    say("move: B on another key; A's evacuation refused by B's import %s; started again on A %s (%s s%s), new boot %s; "
        "marker there %s; B holds nothing %s" % (r["refused_by_b"], r["started_again_on_a"], r["after"]["after_s"],
                                                 why_of(r["after"]), r["new_boot"], r["marker_there"], holds_nothing(b or {})))
    return r


def proof_a(env, mv, box, out, say):
    """Parts 1-4 into out; the sandbox's ID (for the cleanup) or None."""
    pcr19 = out["pcr19"]
    if not (out["env_ok"] and out["pcr19_is_the_policys"]):
        return stop_a(box, "kms.env or move.env is incomplete")
    out["setup"] = init_a(mv)
    say("move: cluster started on A: %s (exit %s); join %s" % (out["setup"]["ok"], out["setup"]["exit"], out["setup"]["join_url"]))
    if not out["setup"]["ok"]:
        return stop_a(box, "sandboxd init failed on A")
    agent = spb_confidential.agent_digest()
    box.post("ready", {"join_url": out["setup"]["join_url"]})
    joined = box.wait("joined", wait_s("PEER", 3600))
    out["joined"] = dict(joined or {"error": box.why("joined")})
    out["joined"]["member_alive"] = bool(joined) and wait_member(NODE_B, wait_s("HEALTH", 240))
    out["agents_same"] = bool(agent) and (joined or {}).get("agent") == agent
    say("move: B joined %s, a live member %s; same agent %s%s" % ((joined or {}).get("ok"), out["joined"]["member_alive"], out["agents_same"],
                                                                  "" if joined else "; " + out["joined"]["error"]))
    if not (out["joined"].get("ok") and out["joined"]["member_alive"] and out["agents_same"]):
        return stop_a(box, "B did not join, or runs another agent")
    out["signing"] = wait_signing(wait_s("SIGNING", 900))
    say("move: servers sign %s at cluster version %s (%s s)" % (out["signing"]["on"], out["signing"]["active_fsm_ops_version"],
                                                              out["signing"]["after_s"]))
    if not out["signing"]["ok"]:
        return stop_a(box, "servers do not sign, or the cluster version is under %d" % RECORD_VERSION)
    out["publish"] = guarded(spb_kms.publish, env, say)
    out["role_allowed"] = guarded(spb_kms.allow_role, say) is True
    if not (out["publish"].get("ok") and out["role_allowed"]):
        return stop_a(box, "the issuer documents are not public, or the role tag is not allowed")

    out["create"], nonce = create_on_b(env, pcr19, say)
    sid = out["create"].get("id")
    if not (out["create"]["started"] and out["create"].get("on_b") and out["create"].get("stopped")):
        stop_a(box, "the sandbox did not start on B, or did not stop")
        return sid
    box.post("stopped", {"sid": sid})
    b_stop = box.wait("stopped", wait_s("PHASE", 900))
    if b_stop is None:
        out["b_stopped"] = {"error": box.why("stopped")}
        stop_a(box, "B did not report its stopped folder")
        return sid
    out["create"]["attestation"] = attestation(out["create"].pop("audit_a") + (b_stop.get("audit") or []), sid, pcr19)
    out["b_stopped"] = {"manifest": b_stop.get("manifest") or {}, "wrapped_key": bool(b_stop.get("wrapped_key_sha256")),
                        "wrapped_key_sha256": (b_stop.get("wrapped_key_sha256") or "")[:16],
                        "parts": len(b_stop.get("parts") or {}), "disk_error": b_stop.get("disk_error", "")}

    out["move"] = move_to_a(sid, b_stop, env, pcr19, nonce, out["create"].get("boot_id"), say)
    if not (out["move"]["moved"] and out["move"]["on_a"]):
        stop_a(box, "the sandbox did not move to A" + why_of(out["move"]["after"]))
        return sid
    box.post("moved", {"sid": sid})
    b_moved = box.wait("moved", wait_s("PHASE", 900))
    out["b_after_move"] = b_moved or {"error": box.why("moved")}
    say("move: B holds nothing of it after the move %s" % holds_nothing(b_moved or {}))

    out["refusal"] = refusal(sid, nonce, box, say)
    return sid


def stop_a(box, why):
    box.post("abort", {"why": why})
    return None


def cleanup_a(sid, box, say):
    """5. on A; then B's own cleanup, which waits for "done"."""
    r = {}
    if sid:
        st, _, _ = call("DELETE", "/v1/sandboxes/" + sid)
        r["deleted"] = st in (200, 202, 204, 404)
        r["listed_after"] = spb_sandboxd.wait_no_sandboxes()
        folder = os.path.dirname(spb_kms.MANIFEST_PATH % sid)
        t0 = time.monotonic()
        while os.path.exists(folder) and time.monotonic() - t0 < wait_s("FOLDER", 60):
            time.sleep(1)
        r["folder_left"] = os.path.exists(folder)
    r["uncordon_a"] = node_op(NODE_A, "uncordon")
    box.post("done", {})
    b = box.wait("done", wait_s("DONE", 300))
    r["b"] = b or {"error": box.why("done")}
    r["sandboxd_stop"] = stop_sandboxd()
    r["leftovers"] = leftovers()
    say("move: cleanup on A: deleted %s, stopped folder left %s, sandboxd stopped %s, left %s; B: %s"
        % (r.get("deleted"), r.get("folder_left"), r["sandboxd_stop"]["stopped"], r["leftovers"],
           (b or {}).get("leftovers", r["b"].get("error"))))
    return r


def env_checks(env, mv):
    return (all(env.get(k) for k in ("KEY_ARN", "ROLE_ARN", "ISSUER", "PUT_DISCOVERY", "PUT_JWKS"))
            and env.get("PROFILE") == PROFILE and all(mv.get(k) for k in MOVE_KEYS)
            and bool(TOKEN_RE.match(mv.get("TOKEN", ""))))


def run_a(a, record, say):
    env, mv = spb_kms.read_kms_env(), read_move_env()
    box = Mailbox(mv.get("A_PUT", ""), mv.get("B_GET", ""), "a", mv.get("NONCE", ""))
    pcr19 = spb_kms.kms_pcr19(env)
    out = {"key_arn": env.get("KEY_ARN"), "issuer": env.get("ISSUER"), "profile": env.get("PROFILE"), "pcr19": pcr19,
           "pcr19_is_the_policys": env.get("PCR19", "").lower() == pcr19, "env_ok": env_checks(env, mv)}
    say("move: A drives the proof; KMS key %s, issuer %s, profile %s" % (out["key_arn"], out["issuer"], out["profile"]))
    sid = None
    if getattr(a, "setup_failed", False):
        stop_a(box, "sandboxd setup failed on A")
        out["setup"] = {"ok": False, "error": "sandboxd setup failed (spb-sandboxd.sh move)"}
    else:
        try:
            sid = proof_a(env, mv, box, out, say)
        except Exception as e:  # the cleanup and the record still run
            out["error"] = "%s: %s" % (type(e).__name__, str(e)[:300])
            stop_a(box, "A's step failed: " + out["error"])
    out["cleanup"] = guarded(cleanup_a, sid, box, say)
    record("move-a", out)


# --- machine B: the joining worker ------------------------------------------------

def join_b(join_url, mv):
    if not JOIN_URL_RE.match(join_url or ""):
        return {"ok": False, "error": "A's join URL is not https://<address>:7003"}
    rc, tail = run_tool([SANDBOXD, "join", join_url, "--token", mv.get("TOKEN", ""), "--node-id", NODE_B,
                         "--advertise", local_ip()], [mv.get("TOKEN", "")])
    sync_pat()
    up = healthy(wait_s("HEALTH", 240))
    return {"ok": rc == 0 and up, "exit": rc, "healthy": up, "tail": tail}


def rekey(env):
    """B's sandboxd restarted with another KMS key: the same account and
    region, a key ID nobody has. B never calls KMS with it: its import is
    refused before any start."""
    key = env.get("KEY_ARN", "")
    other = re.sub(r"key/[0-9a-f-]+$", "key/" + str(uuid.uuid4()), key)
    path = spb_confidential.SANDBOXD_ENV
    text = spb_kms.env_with(spb_kms.read_text(path), {"SB_CONFIDENTIAL_KMS_KEY_ARN": other})
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    rc = shell(RESTART)
    up = healthy(wait_s("HEALTH", 240))
    now = spb_confidential.sandboxd_setting("SB_CONFIDENTIAL_KMS_KEY_ARN")
    return {"restart_exit": rc, "healthy": up, "key_changed": bool(key) and now == other and other != key, "other_key": other}


def helper_b(env, mv, box, out, say):
    """B's half; returns why it stopped early, or ""."""
    long_wait = wait_s("PEER", 3600)
    ready = box.wait("ready", long_wait)
    if ready is None:
        return box.why("ready")
    out["join"] = join_b(ready.get("join_url", ""), mv)
    box.post("joined", {"ok": out["join"]["ok"], "agent": spb_confidential.agent_digest(), "exit": out["join"]["exit"],
                        "tail": out["join"].get("tail") or out["join"].get("error", "")})
    say("move: B joined %s (exit %s)" % (out["join"]["ok"], out["join"]["exit"]))
    if not out["join"]["ok"]:
        return "sandboxd join failed on B"
    stopped = box.wait("stopped", long_wait)
    if stopped is None:
        return box.why("stopped")
    sid = stopped.get("sid", "")
    out["sid"] = sid
    facts = stopped_folder(sid, env)
    facts["audit"] = shared_audit(spb_kms.audit_since(0), sid)
    box.post("stopped", facts)
    out["stopped"] = {"manifest": facts["manifest"], "parts": len(facts["parts"]), "disk_error": facts["disk_error"],
                      "wrapped_key_sha256": facts["wrapped_key_sha256"][:16]}
    say("move: B's stopped folder: manifest %s, %d written parts" % (facts["manifest"], len(facts["parts"])))
    if box.wait("moved", long_wait) is None:
        return box.why("moved")
    # A has read the parts by now: the later posts need not carry them.
    box.state["phases"]["stopped"]["parts"] = len(facts["parts"])
    out["moved"] = wait_empty(sid, wait_s("EMPTY", 420))
    box.post("moved", out["moved"])
    say("move: B after the move: %s" % out["moved"])
    if box.wait("rekey", long_wait) is None:
        return box.why("rekey")
    off = log_size()
    out["rekeyed"] = rekey(env)
    box.post("rekeyed", out["rekeyed"])
    say("move: B restarted on another key: healthy %s, key changed %s" % (out["rekeyed"]["healthy"], out["rekeyed"]["key_changed"]))
    if box.wait("refused", long_wait) is None:
        return box.why("refused")
    h = holds(sid)
    h["refusal_logged"] = log_has(off, REFUSAL)
    out["refused"] = h
    box.post("refused", h)
    say("move: B after the refusal: %s" % h)
    return ""


def cleanup_b(box, early, say):
    if early and not early.startswith("the other machine stopped"):
        box.post("abort", {"why": "B: " + early})
    done = box.wait("done", wait_s("DONE", 300) if early else wait_s("PEER", 3600))
    r = {"a_done": done is not None, "sandboxd_stop": stop_sandboxd(), "leftovers": leftovers()}
    box.post("done", {"leftovers": r["leftovers"], "sandboxd_stopped": r["sandboxd_stop"]["stopped"]})
    say("move: cleanup on B: sandboxd stopped %s, left %s" % (r["sandboxd_stop"]["stopped"], r["leftovers"]))
    return r


def run_b(a, record, say):
    env, mv = spb_kms.read_kms_env(), read_move_env()
    box = Mailbox(mv.get("B_PUT", ""), mv.get("A_GET", ""), "b", mv.get("NONCE", ""))
    out = {"env_ok": env_checks(env, mv)}
    say("move: B joins A's cluster and answers through the mailbox")
    if getattr(a, "setup_failed", False):
        early = "sandboxd setup failed on B"
    elif not out["env_ok"]:
        early = "kms.env or move.env is incomplete"
    else:
        try:
            early = helper_b(env, mv, box, out, say)
        except Exception as e:  # the cleanup and the record still run
            early = "B's step failed: %s: %s" % (type(e).__name__, str(e)[:300])
    out["early"] = early
    out["cleanup"] = guarded(cleanup_b, box, early, say)
    record("move-b", out)


def run(step, a, record, say):
    (run_a if step == "move-a" else run_b)(a, record, say)


# --- the verdicts -----------------------------------------------------------

def dig(r, *path):
    for p in path:
        r = r.get(p) if isinstance(r, dict) else None
    return r


def checks_a(r):
    """(name, ok) for each claim of the proof, from A's record alone."""
    g = lambda *p: dig(r, *p)  # noqa: E731
    att = lambda part: bool(g(part, "attestation", "pcr19_ok") and g(part, "attestation", "pcr17_open")  # noqa: E731
                            and (g(part, "attestation", "released") or 0) > 0)
    manifest_ok = lambda m: bool(m) and all(m.values())  # noqa: E731
    left_none = lambda h: bool(h) and h.get("firecracker_processes") == 0 and h.get("sandbox_taps") == 0  # noqa: E731
    return [
        ("cluster", bool(r.get("env_ok") and r.get("pcr19_is_the_policys") and g("setup", "ok") and g("joined", "ok")
                         and g("joined", "member_alive") and r.get("agents_same"))),
        ("servers sign at version %d+" % RECORD_VERSION, g("signing", "on") is True
         and (g("signing", "active_fsm_ops_version") or 0) >= RECORD_VERSION),
        ("issuer public, role allowed", bool(g("publish", "ok") and r.get("role_allowed"))),
        ("created on B, attested, released", bool(g("create", "started") and g("create", "on_b") and att("create"))),
        ("data written, stopped", bool(g("create", "marker_written") and g("create", "stopped"))),
        ("B kept a wrapped key and the disk", manifest_ok(g("b_stopped", "manifest")) and bool(g("b_stopped", "wrapped_key"))
         and (g("b_stopped", "parts") or 0) > 0),
        ("moved to A, running", bool(g("move", "moved") and g("move", "on_a"))),
        ("attested again on A, released, new boot", att("move") and g("move", "new_boot") is True),
        ("same wrapped key", bool(g("move", "same_wrapped_key")) and manifest_ok(g("move", "manifest"))),
        ("disk byte-identical", g("move", "disk", "identical") is True),
        ("data present on A", g("move", "marker_there") is True),
        ("B empty after the move", holds_nothing(g("b_after_move"))),
        ("B on another key refused the import", bool(g("refusal", "rekeyed", "healthy") and g("refusal", "rekeyed", "key_changed")
                                                      and g("refusal", "refused_by_b"))),
        ("started again on A (new boot), data present, B empty", bool(g("refusal", "started_again_on_a")
                                                                     and g("refusal", "new_boot") is True
                                                                     and g("refusal", "marker_there"))
         and holds_nothing(g("refusal", "b"))),
        ("cleanup", bool(g("cleanup", "deleted")) and g("cleanup", "folder_left") is False
         and g("cleanup", "sandboxd_stop", "stopped") is True and left_none(g("cleanup", "leftovers"))
         and left_none(g("cleanup", "b", "leftovers")) and g("cleanup", "b", "sandboxd_stopped") is True),
    ]


def verdict_a(r):
    """(ok, text): every claim of the proof holds (checks_a)."""
    if not r:
        return False, "no result"
    cs = checks_a(r)
    ok = all(v for _, v in cs)
    disk = dig(r, "move", "disk") or {}
    failed = [n for n, v in cs if not v]
    # Why a wait for the sandbox ended without it: the move's first.
    whys = ["%s: %s" % (part, dig(r, part, "after", "why")) for part in ("move", "refusal") if dig(r, part, "after", "why")]
    errors = "; ".join(str(x) for x in [r.get("error")] + whys + [dig(r, "cleanup", "error")] if x)
    return ok, ("KMS key %s, profile %s; %d of %d claims hold%s; disk %s of %s parts identical; refusal: %s; "
                "started again after %s s%s"
                % (r.get("key_arn"), r.get("profile"), len(cs) - len(failed), len(cs),
                   ("; FAILED: " + ", ".join(failed)) if failed else "", disk.get("same_parts"), disk.get("parts_b"),
                   (dig(r, "refusal", "reason") or "none")[:160], dig(r, "refusal", "after", "after_s"),
                   ("; " + errors[:300]) if errors else ""))


def verdict_b(r):
    """(ok, text): B joined, answered every phase, and ended with nothing
    left. The proof's own claims are A's verdict."""
    if not r:
        return False, "no result"
    c = r.get("cleanup") or {}
    left = c.get("leftovers") or {}
    phases = all(r.get(p) for p in ("join", "stopped", "moved", "rekeyed", "refused"))
    ok = bool(r.get("env_ok") and not r.get("early") and phases and dig(r, "join", "ok") and c.get("a_done")
              and dig(c, "sandboxd_stop", "stopped") is True and left.get("firecracker_processes") == 0
              and left.get("sandbox_taps") == 0)
    return ok, ("joined %s; answered every phase %s; stopped early: %s; sandboxd stopped %s; left %s processes, %s TAPs"
                % (dig(r, "join", "ok"), phases, r.get("early") or "no", dig(c, "sandboxd_stop", "stopped"),
                   left.get("firecracker_processes"), left.get("sandbox_taps")))


VERDICTS = {"move-a": verdict_a, "move-b": verdict_b}
