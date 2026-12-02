"""spb_confidential.py: the Nitro live check's "sandboxd-confidential" step
(plans/security-gaps-m1-m4.md §5.4, M3 step 2): AerolVM's own sandboxd on
this Nitro machine in confidential mode (spb-sandboxd.sh confidential
started it), so every VM it creates boots the measured guest, the EIF the
commit pins (packaging/guest-initrd), and gets its sandbox from the guest's
init over vsock. Driven through the v1 API as a user would; spb.py
sandboxd-confidential calls run().

Checks, each recorded:
  - GET /v1/runtimes offers firecracker-nitro;
  - N creates, one after another: the first of an image pinned by digest
    (alpine@sha256:..., the digest skopeo reads), the rest by tag. Each
    one starts, runs a command, writes and reads a file, reaches the
    internet through its TAP (the address the init set from its boot
    config), runs the EIF's own kernel command line (pcrs.json's cmdline:
    no ip=, no root=, the same for every sandbox), sees /dev/nsm, and is
    deleted;
  - each create's boot attestation, the record sandboxd keeps next to the
    VM (guest-attestation.json): the document checks up to AWS's root, on
    the nonce sandboxd sent, with a timestamp in this run; its PCR0, PCR1,
    PCR2 and PCR6 equal pcrs.json; and its PCR16, PCR17 and PCR18 equal
    the texts this step builds on its own from what the create asked for
    (the digest, or none; the open profile; the sandbox's ID, and no owner:
    the admin token's creates are an operator's). sandboxd checked it too
    (M3 step 3): the record says "verified", and sandboxd's audit log holds
    a guest_attestation record for that boot, verified, naming its nonce;
  - stop and start of the first: the file is kept, the boot is new, and so
    is the document (another nonce), with the same PCR16-18;
  - a create with env is refused (M3 step 4): 409 with the code
    confidential_refused, because the env would reach the guest through
    the machine in the clear; the answer does not echo the value, no
    sandbox is made, and the value is in none of sandboxd's files (its
    state folder, the jail, its log);
  - sandboxd stopped (TERM); nothing left: no Firecracker process, no TAP.

Stdlib only, past spb_attest's check of the documents (cbor2 and
cryptography, as SP-B step 3b). The API, the token and the pid file come
from spb_sandboxd and its settings; the attestation records' path
(SPB_ATTESTATION_PATH, with %s for the sandbox ID) and the pinned image
(SPB_PINNED_IMAGE) can be pointed at a stand-in, so the safety tests run
this off the machine.
"""
import hashlib
import json
import os
import subprocess
import time

import spb_guest
import spb_sandboxd
from spb_sandboxd import call, run_cmd, pct

NITRO = spb_sandboxd.NITRO
IMAGE = spb_sandboxd.IMAGE
# Where sandboxd keeps a confidential VM's boot attestation: its run folder,
# the jail spb-sandboxd.sh sets (SB_JAILER_CHROOT_BASE /srv/jailer).
ATTEST_PATH = os.environ.get("SPB_ATTESTATION_PATH", "/srv/jailer/firecracker/%s/root/guest-attestation.json")
# sandboxd's audit log: next to its database (spb-sandboxd.sh sets
# SB_DB_PATH=/var/lib/sandboxd/state.db).
AUDIT_PATH = os.environ.get("SPB_AUDIT_PATH", "/var/lib/sandboxd/audit/secrets.jsonl")
# How long to wait for the log's writer to put a record down.
AUDIT_WAIT_S = float(os.environ.get("SPB_AUDIT_WAIT_S", "5"))
SANDBOXD_ENV = os.environ.get("SPB_SANDBOXD_ENV", "/etc/sandboxd/sandboxd.env")
# Where a refused env value must not appear: sandboxd's state folder, the
# jail and its log (spb-sandboxd.sh), separated by ":".
TRACE_PATHS = os.environ.get("SPB_TRACE_PATHS", "/var/lib/sandboxd:/srv/jailer:/var/log/sandboxd.log")


def expected_texts(sandbox_id, owner, digest):
    """PCR16-18's texts, built here from what the create asked for
    (cmd/aerolvm-guest-init boot.go writes the same)."""
    return {
        "16": "aerolvm-image/1 disk=host-built digest=%s" % (digest or "none"),
        "17": "aerolvm-profile/1 name=open",
        "18": "aerolvm-sandbox/1 id=%s owner=%s" % (sandbox_id, owner),
    }


def pinned_image(say):
    """(image, digest) for an image pinned by digest: alpine:3.20's, read
    with the skopeo sandboxd uses. (None, None) when it cannot be read."""
    if os.environ.get("SPB_PINNED_IMAGE"):
        image = os.environ["SPB_PINNED_IMAGE"]
        return image, image.split("@", 1)[1]
    skopeo = "skopeo"
    try:
        with open(SANDBOXD_ENV) as f:
            for line in f:
                if line.startswith("SB_FIRECRACKER_SKOPEO_BIN="):
                    skopeo = line.split("=", 1)[1].strip()
    except OSError:
        pass
    try:
        raw = subprocess.run([skopeo, "inspect", "--raw", "docker://docker.io/library/" + IMAGE],
                             capture_output=True, check=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as e:
        say("sandboxd-confidential: cannot read %s's digest: %s" % (IMAGE, e))
        return None, None
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    return "alpine@" + digest, digest


def audit_record(sandbox_id, nonce):
    """Whether sandboxd's audit log holds a guest_attestation record of the
    boot that sent nonce: verified, for this sandbox. The log's writer is
    asynchronous, so it waits a little for the line."""
    deadline = time.monotonic() + AUDIT_WAIT_S
    while True:
        try:
            with open(AUDIT_PATH) as f:
                for line in f:
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if (ev.get("kind") == "guest_attestation" and ev.get("sandbox_id") == sandbox_id
                            and ev.get("result") == "success" and ev.get("reason") == "verified"
                            and "nonce=" + nonce in (ev.get("ref") or "").split()):
                        return True
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)


def attestation(sandbox_id, digest, start_ms, want):
    """The checks on sandboxd's record of one boot's attestation."""
    try:
        with open(ATTEST_PATH % sandbox_id) as f:
            rec = json.load(f)
        nonce = bytes.fromhex(rec["nonce"])
        doc = rec["document"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {"error": "no attestation record: %s" % e, "checks": {}}
    v = spb_guest.checked_doc(doc, "confidential-%s-%d" % (sandbox_id, int(start_ms)))
    c = spb_guest.doc_checks(v, nonce, start_ms, time.time() * 1000, want or {})
    pcrs = v.get("pcrs_full") or {}
    texts = expected_texts(sandbox_id, "", digest)
    for n, text in texts.items():
        c["pcr%s_matches" % n] = pcrs.get(n) == spb_guest.measure(text.encode())
    c["record_names_these_texts"] = rec.get("texts") == texts
    c["sandboxd_verified"] = rec.get("verified") is True
    c["audit_record_verified"] = audit_record(sandbox_id, rec["nonce"])
    return {"checks": c, "nonce": rec["nonce"], "verify": spb_guest.short(v),
            "pcr16_18": {n: pcrs.get(n) for n in ("16", "17", "18")}}


def all_pass(att):
    c = (att or {}).get("checks") or {}
    return bool(c) and all(c.values())


def guest_checks(sid, cmdline_want):
    """What the running guest says: commands, a file, the internet, its
    kernel command line, /dev/nsm and its address."""
    r = {}
    st, out = run_cmd(sid, "echo ran-$(( 6 * 7 ))")
    r["exec"] = st == 200 and "ran-42" in out
    st, out = run_cmd(sid, "echo nitro-file > /tmp/spb.txt && cat /tmp/spb.txt")
    r["file"] = st == 200 and "nitro-file" in out
    st, out = run_cmd(sid, "wget -q -T 8 -O - http://checkip.amazonaws.com >/dev/null && echo net-ok || echo net-fail")
    r["egress"] = st == 200 and "net-ok" in out
    _, r["cmdline"] = run_cmd(sid, "cat /proc/cmdline")
    r["eif_cmdline"] = bool(cmdline_want) and r["cmdline"] == cmdline_want
    _, out = run_cmd(sid, "test -e /dev/nsm && echo present || echo absent")
    r["nsm"] = out == "present"
    _, r["address"] = run_cmd(sid, "ip -4 -o addr show eth0 | awk '{print $4}'")
    return r


def stop_start(sid, digest, want, say):
    """Stop and start: the file is kept, the boot is new, and the new boot's
    document measures the same sandbox on another nonce."""
    r = {}
    run_cmd(sid, "echo persist > /root/spb-keep.txt && sync")
    _, boot_before = run_cmd(sid, "cat /proc/sys/kernel/random/boot_id")
    first = attestation(sid, digest, 0, want).get("nonce")
    st, js, stop_ms = call("POST", "/v1/sandboxes/%s/stop" % sid)
    r["stop_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    stopped = st < 300
    start_ms = time.time() * 1000
    st, js, ms = call("POST", "/v1/sandboxes/%s/start" % sid)
    r["start_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    started = st < 300
    _, kept = run_cmd(sid, "cat /root/spb-keep.txt")
    _, boot_after = run_cmd(sid, "cat /proc/sys/kernel/random/boot_id")
    att = attestation(sid, digest, start_ms, want)
    r.update({
        "stop_ms": round(stop_ms), "start_ms": round(ms), "file_kept": kept == "persist",
        "new_boot": bool(boot_before) and bool(boot_after) and boot_before != boot_after,
        "start_attestation": att, "new_nonce": bool(att.get("nonce")) and att.get("nonce") != first,
    })
    r["stop_start_ok"] = (stopped and started and r["file_kept"] and r["new_boot"] and r["new_nonce"] and all_pass(att))
    say("sandboxd-confidential stop/start: stop %s ms, start %s ms; file kept %s, new boot %s, new document %s, its checks pass %s"
        % (r["stop_ms"], r["start_ms"], r["file_kept"], r["new_boot"], r["new_nonce"], all_pass(att)))
    return r


def one(i, image, digest, want, say):
    """One confidential sandbox, end to end. Returns (result, create ms)."""
    r = {"i": i, "image": image, "digest": digest}
    start_ms = time.time() * 1000
    st, js, ms = call("POST", "/v1/sandboxes", {"image": image, "runtime": NITRO, "memory_mb": 512, "cpu": 1})
    sid = (js or {}).get("id")
    if st >= 300 or not sid:
        r["create_error"] = "HTTP %s %s" % (st, json.dumps(js)[:400])
        say("sandboxd-confidential sample %d failed: %s" % (i, r["create_error"]))
        return r, None
    r["id"] = sid
    try:
        r.update(guest_checks(sid, (want or {}).get("cmdline")))
        r["attestation"] = attestation(sid, digest, start_ms, want)
        r["attested"] = all_pass(r["attestation"])
        if i == 0:
            r.update(stop_start(sid, digest, want, say))
    finally:
        st, _, _ = call("DELETE", "/v1/sandboxes/" + sid)
        r["deleted"] = st in (200, 202, 204)
    r["ok"] = all(r.get(k) for k in ("exec", "file", "egress", "eif_cmdline", "nsm", "attested", "deleted"))
    say("sandboxd-confidential sample %d: %s (%s) create %.0f ms exec=%s egress=%s EIF command line=%s nsm=%s attested=%s; checks %s"
        % (i, sid, image, ms, r.get("exec"), r.get("egress"), r.get("eif_cmdline"), r.get("nsm"), r.get("attested"),
           spb_guest._checks_text((r.get("attestation") or {}).get("checks"))))
    return r, ms


def holds(path, needle, chunk=1 << 20):
    """Whether the file at path holds needle. Read in chunks, with an
    overlap, so a disk image costs no more memory than one chunk."""
    tail = b""
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                return False
            seen = tail + block
            if needle in seen:
                return True
            tail = seen[-(len(needle) - 1):]


def traces(value, paths=None):
    """The files under paths (folders walked, files read) that hold value.
    Unreadable files are skipped: the step runs as root on the machine."""
    found, needle = [], value.encode()
    for top in (paths or TRACE_PATHS).split(":"):
        files = [top] if os.path.isfile(top) else [os.path.join(d, n) for d, _, ns in os.walk(top) for n in ns]
        for f in files:
            try:
                if os.path.isfile(f) and holds(f, needle):
                    found.append(f)
            except OSError:
                pass
    return found


def refuses_env(say):
    """A confidential create with env must be refused before any work: 409,
    code confidential_refused, the value not echoed, no sandbox made, and
    the value nowhere in sandboxd's files."""
    value = "spb-canary-" + os.urandom(8).hex()
    before = call("GET", "/v1/sandboxes")[1]
    st, js, _ = call("POST", "/v1/sandboxes", {"image": IMAGE, "runtime": NITRO, "memory_mb": 512, "cpu": 1,
                                               "env": {"SPB_CONFIDENTIAL_CANARY": value}})
    answer = json.dumps(js or {})
    made = (js or {}).get("id")
    if made:
        call("DELETE", "/v1/sandboxes/" + made)
    after = call("GET", "/v1/sandboxes")[1]
    r = {
        "status": st, "code": (js or {}).get("code"), "answer": answer[:300],
        "refused": st == 409 and (js or {}).get("code") == "confidential_refused",
        "not_echoed": value not in answer,
        "nothing_made": not made and len(after or []) == len(before or []),
        "traces": traces(value),
    }
    r["ok"] = r["refused"] and r["not_echoed"] and r["nothing_made"] and not r["traces"]
    say("sandboxd-confidential env refusal: HTTP %s code %s; value echoed %s; sandbox made %s; files holding the value: %s"
        % (st, r["code"], not r["not_echoed"], not r["nothing_made"], r["traces"] or "none"))
    return r


def run(a, record, say):
    say("sandboxd-confidential: %d sandboxes of runtime %s through sandboxd's API, each booting the measured guest" % (a.samples, NITRO))
    ok_runtimes = spb_sandboxd.runtimes(record, say)
    files_ok, files_text = spb_guest.files_verified()
    want = spb_guest._load_pcrs()
    pinned, digest = pinned_image(say)
    results, create_ms = [], []
    for i in range(a.samples):
        image, d = (pinned, digest) if i == 0 and pinned else (IMAGE, "")
        r, ms = one(i, image, d, want, say)
        results.append(r)
        if ms is not None:
            create_ms.append(ms)
    listed = spb_sandboxd.wait_no_sandboxes()
    # After the deletes: the jail is near empty, and a refused create must
    # leave the list as it is.
    env_refusal = refuses_env(say)
    stopped = spb_sandboxd.stop_sandboxd(say)
    leftovers = {"firecracker_processes": spb_sandboxd.firecracker_processes(), "sandbox_taps": spb_sandboxd.sandbox_taps()}
    first = results[0] if results else {}
    record("sandboxd-confidential", {
        "samples": a.samples, "passed": sum(1 for r in results if r.get("ok")),
        "files_verified": files_ok, "files_check": files_text, "want_pcrs": want,
        "pinned_image": pinned, "pinned_sample_ok": bool(pinned) and first.get("digest") == digest and bool(first.get("ok")),
        "create_ms": {"p50_ms": pct(create_ms, 50), "p90_ms": pct(create_ms, 90), "max_ms": pct(create_ms, 100)},
        "runtimes_ok": ok_runtimes, "stop_start_ok": first.get("stop_start_ok"), "env_refusal": env_refusal,
        "stop_ms": first.get("stop_ms"), "start_ms": first.get("start_ms"),
        "sandboxes_listed_before_stop": listed, "sandboxd_stop": stopped, "leftovers": leftovers, "results": results,
    })


def verdict(r):
    """(ok, text): the guest files are the pinned ones; every sandbox
    passed and its boot attested with the published PCR0-2 and 6 and the
    PCR16-18 of what it is; the pinned image's sandbox measured its
    digest; stop and start measured the same sandbox again; a create with
    env was refused and left no trace; sandboxd stopped and nothing was
    left. Create time is information."""
    if not r:
        return False, "no result"
    left = r.get("leftovers") or {}
    stop = r.get("sandboxd_stop")
    first = (r.get("results") or [{}])[0]
    refusal = r.get("env_refusal") or {}
    ok = (r.get("files_verified") and r.get("samples", 0) > 0 and r.get("passed") == r.get("samples") and r.get("runtimes_ok")
          and r.get("pinned_sample_ok") and r.get("stop_start_ok") and refusal.get("ok")
          and (stop is None or stop.get("stopped"))
          and left.get("firecracker_processes") == 0 and left.get("sandbox_taps") == 0)
    p16 = ((first.get("attestation") or {}).get("pcr16_18") or {}).get("16") or ""
    return bool(ok), ("measured guest, files match the pins %s; %s of %s confidential sandboxes passed through sandboxd "
                      "(create p50 %s ms, information); first sandbox (%s): checks %s; PCR16 %s; stop/start measures it again %s "
                      "(stop %s ms, start %s ms); env refused %s; runtimes %s; sandboxd stopped %s; left: %s processes, %s TAPs"
                      % (r.get("files_verified"), r.get("passed"), r.get("samples"), (r.get("create_ms") or {}).get("p50_ms"),
                         r.get("pinned_image") or "no pinned image", spb_guest._checks_text((first.get("attestation") or {}).get("checks")),
                         p16[:24] or "none", r.get("stop_start_ok"), r.get("stop_ms"), r.get("start_ms"), refusal.get("ok"), r.get("runtimes_ok"),
                         (stop or {}).get("stopped", "n/a"), left.get("firecracker_processes"), left.get("sandbox_taps")))
