"""spb_guest.py: the Nitro live check's guest steps on the SP-B machine
(plans/security-gaps-m1-m4.md §4.3, "A second guest kernel", and §5.4,
"The live check for the first PR"). They boot AerolVM's own guest, the
files a release ships: the kernel from packaging/guest-kernel and the
measured guest (the EIF) from packaging/guest-initrd. spb-setup.sh has
already checked both with the commit's own build.sh --verify, against the
commit's pins, and put them at /opt/spb/nitro-bzImage and
/opt/spb/nitro-guest.eif. spb.py runs each step; each records one result
and gets one verdict line.

  kernel-direct        N boots in direct mode with the toolboxd disk, to
                       toolboxd's ping. One more guest then says which
                       kernel it runs, shows it has no /dev/nsm (direct mode
                       has no NSM), and reaches the internet over its TAP.
  kernel-confidential  N boots in confidential mode, to the ping. Then one
                       boot whose init (spb-attest-init.sh) asks /dev/nsm
                       for an attestation document on the parent's nonce
                       and sends it, with the guest's facts, over vsock
                       port 5000. The document must check up to AWS's root.
  eif-attest           the EIF booted the way the driver's putEnclave
                       boots a confidential VM: no boot args, no initrd, no
                       drives, no network, 2 vCPUs, 512 MiB, vsock CID 3.
                       Its init (cmd/aerolvm-guest-init) dials port 5000;
                       the parent sends ATTEST, reads DOC, sends DONE. The
                       document is checked, and its PCR0, PCR1, PCR2 and
                       PCR6 must equal the published pcrs.json.
  eif-negative         the same EIF three ways that must not attest: debug
                       mode (PCR0, PCR1 and PCR2 are all zeros), direct
                       mode (no NSM: the init answers "ERR nsm: ..."), and
                       no CPU overcommit (the EIF's flags do not match:
                       InstanceStart fails).

The parts that need no machine (the talk with the init, the document
checks, the verdicts) are plain functions, so the safety tests run them off
the machine. Each step takes the spb.py module (k) for VM, boot_series,
record, say and BOOT_BASE. The paths above are read when used, so the
tests can point them at their own files.
"""
import base64
import hashlib
import json
import os
import socket
import threading
import time
import urllib.request

import spb_attest

D = "/opt/spb"
# The protocol the measured guest's init speaks (cmd/aerolvm-guest-init
# protocol.go protocolVersion; integration-tests/safety keeps them equal).
GUEST_INIT_PROTOCOL = 6
KERNEL = "nitro-bzImage"
EIF = "nitro-guest.eif"
PCRS = os.path.join(D, "nitro-guest.pcrs.json")
VERIFY = os.path.join(D, "guest-verify.txt")
KERNEL_ENV = os.path.join(D, "src", "packaging", "guest-kernel", "nitro.env")
# Where each document is kept for the results (spb-run.sh copies them).
DOC_DIR = "/root"
PORT = 5000
COLD_GO_MS = 2000.0
# How far the document's timestamp may be from this run's own clock (the
# NSM's clock and the parent's both follow AWS's time service).
SKEW_MS = 120000
# An attestation document's PCRs as AWS's guide lists them; 16 to 18 are
# the guest's own (spb_confidential.py).
PCR_INDEXES = range(9)


def read_env(path=None):
    """NAME=value lines of a nitro.env, quotes dropped."""
    out = {}
    try:
        with open(path or KERNEL_ENV) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k] = v.strip('"')
    except OSError:
        pass
    return out


def expected_kernel(env):
    """What a guest of the pinned kernel says: `uname -r`, and the
    "(user@host)" its build stamped into /proc/version."""
    return env.get("NITRO_KERNEL_RELEASE"), "(%s@%s)" % (env.get("NITRO_KERNEL_BUILD_USER"), env.get("NITRO_KERNEL_BUILD_HOST"))


def files_verified(path=None):
    """Whether spb-setup.sh's two build.sh --verify runs passed: each ends
    with a line that says the files match the pins."""
    try:
        with open(path or VERIFY) as f:
            text = f.read()
    except OSError:
        return False, "no check ran (were the guest files staged?)"
    lines = [l for l in text.splitlines() if l.strip()]
    return text.count("the files match the pins") == 2, "; ".join(lines[-2:])[:300]


class Lines:
    """Lines off a socket. A line longer than maxlen ends the talk."""

    def __init__(self, sock, maxlen=1 << 20):
        self.sock, self.buf, self.maxlen = sock, b"", maxlen

    def line(self):
        while b"\n" not in self.buf:
            if len(self.buf) > self.maxlen:
                raise ConnectionError("a line over %d bytes" % self.maxlen)
            chunk = self.sock.recv(65536)
            if not chunk:
                if self.buf:
                    rest, self.buf = self.buf, b""
                    return rest.decode(errors="replace").rstrip("\r")
                raise ConnectionError("the guest closed the connection")
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\n", 1)
        return raw.decode(errors="replace").rstrip("\r")


class Listener:
    """The parent's end of vsock port PORT. Firecracker hands a guest's
    connection to port N to the Unix socket <uds_path>_N next to the VM,
    so the parent listens there before the VM starts."""

    def __init__(self, path, uid=None, gid=None):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        if uid is not None:
            os.chown(path, uid, gid)
        self.sock.listen(1)
        self.stop = threading.Event()

    def accept(self, timeout):
        """One connection, or OSError by the deadline or once stop is set."""
        deadline = time.monotonic() + timeout
        self.sock.settimeout(0.5)
        while True:
            try:
                conn, _ = self.sock.accept()
                conn.settimeout(30)
                return conn
            except socket.timeout:
                if self.stop.is_set():
                    raise OSError("no connection: the VM did not start")
                if time.monotonic() > deadline:
                    raise OSError("no connection from the guest in %d s" % timeout)

    def close(self):
        self.sock.close()


def serve(listener, timeout, talk, box):
    """Takes the guest's one connection and runs talk(conn, box) on it;
    what goes wrong lands in box["error"]."""
    try:
        conn = listener.accept(timeout)
    except OSError as e:
        box["error"] = str(e)
        return
    try:
        talk(conn, box)
    except (OSError, ConnectionError, ValueError) as e:
        box["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        conn.close()


def converse(nonce, clock=time.monotonic):
    """The parent's side of aerolvm-guest-init's protocol
    (cmd/aerolvm-guest-init protocol.go serve): the guest's hello, then
    ATTEST <nonce in hex>, its DOC <base64> or ERR <reason>, then DONE and
    its BYE."""
    def talk(conn, box):
        rd = Lines(conn)
        box["hello"] = rd.line()
        box["hello_at"] = clock()
        conn.sendall(b"ATTEST " + nonce.hex().encode() + b"\n")
        box["answer"] = rd.line()
        box["answer_at"] = clock()
        conn.sendall(b"DONE\n")
        box["bye"] = rd.line()
    return talk


def read_lines(conn, box):
    """nsm-attest's side (spb-attest-init.sh): lines until it closes."""
    rd, lines = Lines(conn), []
    while True:
        try:
            lines.append(rd.line())
        except ConnectionError:
            break
    box["lines"] = lines


def parse_nsm_attest(lines):
    """nsm-attest's lines: NSM-INFO <base64 of key=value lines>, then
    NSM-DOC <microseconds> <base64> or NSM-ERROR <reason>."""
    out = {"info": {}, "doc_b64": None, "error": None}
    for l in lines:
        if l.startswith("NSM-INFO "):
            for kv in base64.b64decode(l[len("NSM-INFO "):]).decode(errors="replace").splitlines():
                k, _, v = kv.partition("=")
                out["info"][k] = v
        elif l.startswith("NSM-DOC "):
            parts = l.split(" ", 2)
            if len(parts) == 3:
                out["nsm_us"], out["doc_b64"] = int(parts[1]), parts[2]
        elif l.startswith("NSM-ERROR"):
            out["error"] = l[:300]
    return out


def boot_and_talk(vm, talk, timeout=90):
    """Prepares and starts vm with the parent listening on port PORT
    first, and runs talk on the guest's connection. Returns (started, box,
    the start's monotonic time). The caller destroys the VM."""
    vm.prepare()
    lis = Listener(os.path.join(vm.root, "v.sock_%d" % PORT), vm.uid, vm.gid)
    box = {}
    th = threading.Thread(target=serve, args=(lis, timeout, talk, box))
    th.start()
    t0 = time.monotonic()
    started = vm.start(wait_ready=False)
    if not started:
        lis.stop.set()
    th.join(timeout + 40)
    lis.stop.set()
    lis.close()
    return started, box, t0


def measure(data):
    """One measurement into a zeroed PCR, as the Nitro System makes it:
    SHA-384(48 zero bytes || SHA-384(data))."""
    return hashlib.sha384(b"\0" * 48 + hashlib.sha384(data).digest()).hexdigest()


def instance_id():
    """This machine's instance ID from IMDSv2, or None."""
    try:
        tok = urllib.request.urlopen(urllib.request.Request(
            "http://169.254.169.254/latest/api/token", method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=2).read().decode()
        return urllib.request.urlopen(urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/instance-id",
            headers={"X-aws-ec2-metadata-token": tok}), timeout=2).read().decode().strip()
    except OSError:
        return None


def checked_doc(b64, label):
    """Keeps the document for the results and checks its signature and
    chain (spb_attest.verify, as SP-B step 3b did). Never raises."""
    try:
        with open(os.path.join(DOC_DIR, "spb-doc-%s.b64" % label), "w") as f:
            f.write(b64)
    except OSError:
        pass
    try:
        return spb_attest.verify(b64)
    except Exception as e:  # a bad document is a result, not a crash
        return {"ok": False, "error": repr(e)[:300]}


def doc_checks(v, nonce, run_start_ms, now_ms, want=None):
    """Plan §5.4's checks on a document spb_attest.verify read: the chain
    to AWS's root (its full fingerprint) with every certificate in date,
    the COSE signature, the nonce sent, the SHA384 digest, a timestamp
    within this run, PCR0 not zero, and, with want (pcrs.json), PCR0,
    PCR1, PCR2 and PCR6 equal to the published ones."""
    pcrs = v.get("pcrs_full") or {}
    ts = v.get("timestamp") or 0
    c = {
        "chain_to_aws_root": bool(v.get("ok")) and bool(v.get("chain_verified")),
        "cose_signature": bool(v.get("cose_signature_verified")),
        "nonce_matches": v.get("nonce_hex") == nonce.hex(),
        "digest_sha384": v.get("digest") == "SHA384",
        "timestamp_in_run": run_start_ms - SKEW_MS <= ts <= now_ms + SKEW_MS,
        "pcr0_not_zero": bool(pcrs.get("0")) and set(pcrs["0"]) != {"0"},
    }
    if want is not None:
        for n in (0, 1, 2, 6):
            got = pcrs.get(str(n))
            c["pcr%d_matches" % n] = bool(got) and got == want.get("PCR%d" % n)
    return c


def zero_pcrs(v, indexes=(0, 1, 2)):
    """Whether each PCR is there and all zeros (debug mode's mark)."""
    pcrs = v.get("pcrs_full") or {}
    return {str(n): bool(pcrs.get(str(n))) and set(pcrs[str(n)]) == {"0"} for n in indexes}


def short(v):
    """A document check's result, small enough for the console."""
    keep = ("ok", "error", "nsm_response", "chain_verified", "cose_signature_verified", "root_fingerprint_matches_aws",
            "module_id", "digest", "timestamp", "pcr_count", "pcrs_full")
    return {k: v[k] for k in keep if k in v}


def exec_out(vm, command, timeout=60):
    try:
        js = vm.exec(command, timeout=timeout)
    except Exception as e:  # http.client raises more than OSError; a probe records it
        return "exec failed: %s" % e
    if js.get("http") != 200:
        return "HTTP %s" % js.get("http")
    return str(js.get("stdout") or "").strip()


def guest_facts(vm):
    """What a running guest of the toolboxd disk says about its kernel,
    its NSM and its network (after vm.adopt())."""
    return {
        "release": exec_out(vm, "uname -r"),
        "version": exec_out(vm, "head -1 /proc/version"),
        "nsm": exec_out(vm, "test -e /dev/nsm && echo present || echo absent"),
        "internet": exec_out(vm, "wget -q -T 8 -O /dev/null http://checkip.amazonaws.com && echo ok || echo fail"),
    }


def _common():
    ok, text = files_verified()
    release, build = expected_kernel(read_env())
    return {"files_verified": ok, "files_check": text, "want_release": release, "want_build": build}


def kernel_direct(a, k):
    r = _common()
    k.say("kernel-direct: %d boots of AerolVM's guest kernel %s in direct mode, then one guest checked"
          % (a.samples, r["want_release"]))
    r.update(k.boot_series("AerolVM kernel, direct", a.samples, mode="direct", vcpus=1, mem=512, kernel=KERNEL))
    vm = k.VM(0, kernel=KERNEL)
    vm.prepare()
    guest = {"started": vm.start()}
    if guest["started"]:
        try:
            vm.adopt()
            guest.update(guest_facts(vm))
        except Exception as e:  # recorded; the verdict fails it
            guest["error"] = repr(e)[:300]
    else:
        guest["error"] = vm.error
    vm.destroy()
    r["guest"] = guest
    k.record("kernel-direct", r)


def kernel_confidential(a, k):
    r = _common()
    k.say("kernel-confidential: %d boots of AerolVM's guest kernel in confidential mode, then an attestation boot" % a.samples)
    r.update(k.boot_series("AerolVM kernel, confidential", a.samples, mode="confidential", vcpus=1, mem=512, kernel=KERNEL))
    # Information for M3: does toolboxd answer exec over the TAP in
    # confidential mode? (M3 v1 refuses host exec by profile anyway.)
    vm = k.VM(0, mode="confidential", kernel=KERNEL)
    vm.prepare()
    probe = {"started": vm.start(ready_timeout=30)}
    if probe["started"]:
        try:
            vm.adopt()
            probe["release"] = exec_out(vm, "uname -r", timeout=15)
        except Exception as e:  # information only
            probe["error"] = repr(e)[:200]
    else:
        probe["error"] = vm.error
    vm.destroy()
    r["exec_over_tap"] = probe
    # The attestation boot: the same disk and kernel, its own init.
    nonce = os.urandom(16).hex()
    vm = k.VM(0, mode="confidential", kernel=KERNEL, net=False,
              boot_args="%s spb_nonce=%s init=/usr/local/bin/spb-attest-init" % (k.BOOT_BASE, nonce))
    start_ms = time.time() * 1000
    started, box, t0 = boot_and_talk(vm, read_lines)
    att = {"started": started, "error": vm.error or box.get("error"), "t": vm.t}
    vm.destroy()
    p = parse_nsm_attest(box.get("lines") or [])
    att.update({"info": p["info"], "nsm_error": p["error"], "nsm_us": p.get("nsm_us")})
    if p["doc_b64"]:
        v = checked_doc(p["doc_b64"], "kernel-confidential")
        att["verify"] = short(v)
        att["checks"] = doc_checks(v, nonce.encode(), start_ms, time.time() * 1000)
    r["attest"] = att
    k.record("kernel-confidential", r)


def _load_pcrs(path=None):
    try:
        with open(path or PCRS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def eif_vm(k, **kw):
    """The EIF as putEnclave boots it: confidential, no debug, CPU
    overcommit (the VM class sends exactly those three fields), 2 vCPUs,
    512 MiB, vsock CID 3 (VM 0), and no boot args, initrd, drive or TAP."""
    opts = dict(mode="confidential", vcpus=2, mem=512, kernel=EIF, eif=True)
    opts.update(kw)
    return k.VM(0, **opts)


def eif_attest(a, k):
    r = _common()
    want = _load_pcrs()
    r["want_pcrs"] = {n: (want or {}).get(n) for n in ("PCR0", "PCR1", "PCR2", "PCR6")}
    r["want_hello"] = "AEROLVM-GUEST-INIT %d %s" % (GUEST_INIT_PROTOCOL, r["want_release"])
    k.say("eif-attest: the measured guest, booted as putEnclave boots it; PCR0 must be %s" % (r["want_pcrs"]["PCR0"] or "?")[:24])
    nonce = os.urandom(32)
    vm = eif_vm(k)
    start_ms = time.time() * 1000
    started, box, t0 = boot_and_talk(vm, converse(nonce))
    r.update({"started": started, "error": vm.error or box.get("error"), "t": vm.t,
              "hello": box.get("hello"), "bye": box.get("bye")})
    vm.destroy()
    if "hello_at" in box:
        r["hello_after_ms"] = round((box["hello_at"] - t0) * 1000)
    if "answer_at" in box:
        r["doc_ms"] = round((box["answer_at"] - box["hello_at"]) * 1000)
    answer = box.get("answer") or ""
    if answer.startswith("DOC "):
        v = checked_doc(answer[4:], "eif-attest")
        r["verify"] = short(v)
        r["checks"] = doc_checks(v, nonce, start_ms, time.time() * 1000, want or {})
        pcrs = v.get("pcrs_full") or {}
        # Recorded, not judged: PCR3 is the instance role (this machine has
        # none), PCR4 the instance ID, by AWS's recipe; PCR5 is unused.
        r["pcr3"], r["pcr4"], r["pcr5"] = pcrs.get("3"), pcrs.get("4"), pcrs.get("5")
        iid = instance_id()
        r["instance_id"] = iid
        r["pcr4_is_instance_id"] = (pcrs.get("4") == measure(iid.encode())) if iid else None
    else:
        r["answer"] = answer[:300]
    k.record("eif-attest", r)


def eif_negative(a, k):
    k.say("eif-negative: the measured guest in debug mode, in direct mode, and with no CPU overcommit")
    files_ok, files_text = files_verified()
    legs = {}
    # Debug mode turns the console on and zeroes PCR0-2: a key policy
    # pinned to PCR0 never opens for a debug-mode guest.
    nonce = os.urandom(32)
    vm = eif_vm(k, debug=True)
    started, box, _ = boot_and_talk(vm, converse(nonce))
    leg = {"started": started, "error": vm.error or box.get("error"), "hello": box.get("hello"),
           "serial_tail": [l[:200] for l in vm.serial(8)]}
    vm.destroy()
    answer = box.get("answer") or ""
    if answer.startswith("DOC "):
        v = checked_doc(answer[4:], "eif-debug")
        leg["verify"] = short(v)
        leg["zero"] = zero_pcrs(v)
        leg["ok"] = all(leg["zero"].values())
    else:
        leg["answer"], leg["ok"] = answer[:300], False
    legs["debug"] = leg
    # Direct mode has no NSM: the init must say so, not hand out a document.
    vm = eif_vm(k, mode="direct")
    started, box, _ = boot_and_talk(vm, converse(os.urandom(32)))
    answer = box.get("answer") or ""
    legs["direct"] = {"started": started, "error": vm.error or box.get("error"), "hello": box.get("hello"),
                      "answer": answer[:300], "ok": answer.startswith("ERR nsm:")}
    vm.destroy()
    # No CPU overcommit: the EIF's flags (0x0a40) carry CPU_OVERCOMMIT, so
    # the flags Firecracker derives from PUT /enclave differ and the launch
    # must fail at InstanceStart.
    vm = eif_vm(k, dedicated=True)
    vm.prepare()
    started = vm.start(wait_ready=False)
    legs["no-overcommit"] = {"started": started, "error": vm.error,
                             "ok": not started and "PUT /actions" in (vm.error or "")}
    vm.destroy()
    k.record("eif-negative", {"files_verified": files_ok, "files_check": files_text, "legs": legs})


STEPS = {"kernel-direct": kernel_direct, "kernel-confidential": kernel_confidential,
         "eif-attest": eif_attest, "eif-negative": eif_negative}


def _boots(r):
    p50 = (r.get("total_ms") or {}).get("p50_ms")
    ok = r.get("samples", 0) > 0 and r.get("failures") == 0
    return ok, p50, "%s boots, %s failed" % (r.get("samples", 0), r.get("failures"))


def _kernel_seen(r, release, version):
    """The guest ran the pinned kernel: its release and its build stamp."""
    return bool(release) and release == r.get("want_release") and (r.get("want_build") or "?") in (version or "")


def _checks_text(c):
    return ", ".join("%s %s" % (k, "yes" if v else "NO") for k, v in c.items()) if c else "no document"


def verdict_kernel_direct(r):
    if not r:
        return False, "no result"
    boots, p50, btext = _boots(r)
    g = r.get("guest") or {}
    seen = _kernel_seen(r, g.get("release"), g.get("version"))
    ok = (r.get("files_verified") and boots and p50 is not None and p50 < COLD_GO_MS and seen
          and g.get("nsm") == "absent" and g.get("internet") == "ok")
    return bool(ok), ("AerolVM's kernel, files match the pins %s; direct mode: %s, start to ping p50 %s ms (go: under %g); "
                      "guest runs it %s (%s); /dev/nsm %s (want absent); internet over the TAP %s"
                      % (r.get("files_verified"), btext, p50, COLD_GO_MS, seen, (g.get("version") or g.get("error") or "")[:90],
                         g.get("nsm"), g.get("internet")))


def verdict_kernel_confidential(r):
    if not r:
        return False, "no result"
    boots, p50, btext = _boots(r)
    a = r.get("attest") or {}
    info = a.get("info") or {}
    c = a.get("checks") or {}
    seen = _kernel_seen(r, info.get("release"), info.get("version"))
    nsm = (info.get("nsm") or "").startswith("c")
    ok = r.get("files_verified") and boots and seen and nsm and bool(c) and all(c.values())
    probe = r.get("exec_over_tap") or {}
    return bool(ok), ("AerolVM's kernel, files match the pins %s; confidential mode: %s, start to ping p50 %s ms; "
                      "attestation guest runs it %s; /dev/nsm %s; document: %s%s; exec over the TAP (information): %s"
                      % (r.get("files_verified"), btext, p50, seen, (info.get("nsm") or "none")[:60], _checks_text(c),
                         "" if c else " (%s)" % (a.get("nsm_error") or a.get("error") or "no answer"),
                         probe.get("release") or probe.get("error") or "not tried"))


def verdict_eif_attest(r):
    if not r:
        return False, "no result"
    c = r.get("checks") or {}
    hello_ok = bool(r.get("hello")) and r.get("hello") == r.get("want_hello")
    ok = r.get("files_verified") and r.get("started") and hello_ok and bool(c) and all(c.values()) and r.get("bye") == "BYE"
    pcr0 = ((r.get("verify") or {}).get("pcrs_full") or {}).get("0") or ""
    return bool(ok), ("measured guest, files match the pins %s; booted %s; hello %r (want %r); document: %s; PCR0 %s; "
                      "hello after %s ms, document in %s ms%s"
                      % (r.get("files_verified"), r.get("started"), r.get("hello"), r.get("want_hello"), _checks_text(c),
                         pcr0[:24] or "none", r.get("hello_after_ms"), r.get("doc_ms"),
                         "" if c else "; %s" % (r.get("answer") or r.get("error") or "no answer")[:160]))


def verdict_eif_negative(r):
    if not r:
        return False, "no result"
    legs = r.get("legs") or {}
    d, x, n = legs.get("debug") or {}, legs.get("direct") or {}, legs.get("no-overcommit") or {}
    ok = bool(r.get("files_verified")) and all(bool(legs.get(k, {}).get("ok")) for k in ("debug", "direct", "no-overcommit"))
    return ok, ("measured guest, files match the pins %s; debug mode: PCR0-2 all zeros %s (%s); direct mode: init answered %r, "
                "want ERR nsm %s; no CPU overcommit: refused at InstanceStart %s (%s)"
                % (r.get("files_verified"), bool(d.get("ok")), d.get("zero") or d.get("answer") or d.get("error"),
                   (x.get("answer") or x.get("error") or "")[:80],
                   bool(x.get("ok")), bool(n.get("ok")), (n.get("error") or "it started")[:120]))


VERDICTS = {"kernel-direct": verdict_kernel_direct, "kernel-confidential": verdict_kernel_confidential,
            "eif-attest": verdict_eif_attest, "eif-negative": verdict_eif_negative}
