"""spb_confidential.py: the Nitro live check's "sandboxd-confidential" step
(plans/security-gaps-m1-m4.md §5.4, M3 step 2): AerolVM's own sandboxd on
this Nitro machine in confidential mode (spb-sandboxd.sh confidential
started it), so every VM it creates boots the measured guest, the EIF the
commit pins (packaging/guest-initrd), and gets its sandbox from the guest's
init over vsock. Driven through the v1 API as a user would; spb.py
sandboxd-confidential calls run().

Checks, each recorded:
  - GET /v1/runtimes offers firecracker-nitro;
  - a create of an image by tag is refused (400): the guest checks the
    image against the digest a confidential create names;
  - N creates, one after another, of an image pinned by digest
    (alpine@sha256:..., the index digest skopeo reads, so the guest picks
    its linux/amd64 manifest itself). Each one starts, runs a command,
    writes and reads a file, reaches the internet through its TAP (the
    address the init set from its boot config), runs the EIF's own kernel
    command line (pcrs.json's cmdline: no ip=, no root=, the same for
    every sandbox), sees /dev/nsm, and is deleted;
  - each create's boot attestation, the record sandboxd keeps next to the
    VM (guest-attestation.json): the document checks up to AWS's root, on
    the nonce sandboxd sent, with a timestamp in this run; its PCR0, PCR1,
    PCR2 and PCR6 equal pcrs.json; and its PCR16, PCR17 and PCR18 equal
    the texts this step builds on its own: "aerolvm-image/3
    disk=guest-verified" with the create's digest, the SHA-256 of the
    agent sandboxd hands the guest (SB_TOOLBOX_BINARY_PATH), "cmd=image"
    (no container_command: the image's own program) and "env=none"; the open
    profile; the sandbox's ID, and no owner (the admin token's creates are
    an operator's). sandboxd checked it too
    (M3 step 3): the record says "verified", and sandboxd's audit log holds
    a guest_attestation record for that boot, verified, naming its nonce;
  - the first's disk holds only ciphertext: inside the guest, the root is
    the dm-crypt mapping aerolvm-disk (/dev/dm-0); on the machine, its
    disk file (rootfs.ext4 in the jail) has no ext4 superblock, and a
    random value written and synced inside the guest is nowhere in it;
  - a stop of the first is refused (409 confidential_refused: its disk's
    key lives only in the guest), and it keeps running: the same boot,
    the same document;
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
import struct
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
# A confidential VM's disk on the machine: its run folder in the jail.
DISK_PATH = os.environ.get("SPB_DISK_PATH", "/srv/jailer/firecracker/%s/root/rootfs.ext4")
# Where a refused env value must not appear: sandboxd's state folder, the
# jail and its log (spb-sandboxd.sh), separated by ":".
TRACE_PATHS = os.environ.get("SPB_TRACE_PATHS", "/var/lib/sandboxd:/srv/jailer:/var/log/sandboxd.log")


def sandboxd_setting(name):
    """A setting from sandboxd's env file, or ""."""
    try:
        with open(SANDBOXD_ENV) as f:
            for line in f:
                if line.startswith(name + "="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def agent_digest():
    """The SHA-256 of the agent sandboxd hands every confidential guest
    (sha256:<hex>), which the guest measures into PCR16. SPB_AGENT_SHA256
    stands in for it off the machine."""
    if os.environ.get("SPB_AGENT_SHA256"):
        return os.environ["SPB_AGENT_SHA256"]
    path = sandboxd_setting("SB_TOOLBOX_BINARY_PATH")
    try:
        with open(path, "rb") as f:
            return "sha256:" + hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ""


COMMAND_DOMAIN = b"aerolvm-argv/1"


def command_text(argv):
    """PCR16's cmd= for a create's container_command (pkg/confidential
    CommandText): "image" for none, else the SHA-256 of the argv's
    canonical bytes: the domain, the number of arguments, then each
    argument's length and bytes, every number 4 bytes big-endian."""
    if not argv:
        return "image"
    enc = bytearray(COMMAND_DOMAIN) + struct.pack(">I", len(argv))
    for a in argv:
        b = a.encode()
        enc += struct.pack(">I", len(b)) + b
    return "sha256:" + hashlib.sha256(bytes(enc)).hexdigest()


def image_text(digest, agent, command=None, env="none"):
    """PCR16's text (pkg/confidential ImageMeasure); env is "none" or the
    sealed env's digest (pkg/envbox Digest)."""
    return "aerolvm-image/3 disk=guest-verified digest=%s agent=%s cmd=%s env=%s" % (digest, agent, command_text(command), env)


def expected_texts(sandbox_id, owner, digest, agent):
    """PCR16-18's texts, built here from what the create asked for
    (cmd/aerolvm-guest-init boot.go writes the same)."""
    return {
        "16": image_text(digest, agent),
        "17": "aerolvm-profile/1 name=open",
        "18": "aerolvm-sandbox/1 id=%s owner=%s" % (sandbox_id, owner),
    }


def pinned_image(say):
    """(image, digest) for an image pinned by digest: IMAGE's, read with
    the skopeo sandboxd uses, from the registry IMAGE names (ECR Public:
    Docker Hub limits anonymous pulls, #1793). (None, None) when it cannot
    be read."""
    if os.environ.get("SPB_PINNED_IMAGE"):
        image = os.environ["SPB_PINNED_IMAGE"]
        return image, image.split("@", 1)[1]
    skopeo = sandboxd_setting("SB_FIRECRACKER_SKOPEO_BIN") or "skopeo"
    try:
        raw = subprocess.run([skopeo, "inspect", "--raw", "docker://" + IMAGE],
                             capture_output=True, check=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as e:
        say("sandboxd-confidential: cannot read %s's digest: %s" % (IMAGE, e))
        return None, None
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    # The repository without the tag, so the pinned pull goes to the same
    # registry.
    return IMAGE.rsplit(":", 1)[0] + "@" + digest, digest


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


def attestation(sandbox_id, digest, start_ms, want, agent=None):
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
    texts = expected_texts(sandbox_id, "", digest, agent if agent is not None else agent_digest())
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


def stop_refused(sid, digest, want, say):
    """A stop is refused (409 confidential_refused) and changes nothing:
    the same boot, still running commands, the same document."""
    r = {}
    boot_before = spb_sandboxd.boot_id(sid)
    first = attestation(sid, digest, 0, want).get("nonce")
    st, js, ms = call("POST", "/v1/sandboxes/%s/stop" % sid)
    r["stop_answer"] = "HTTP %s %s" % (st, json.dumps(js)[:240])
    boot_after = spb_sandboxd.boot_id(sid)
    st2, out = run_cmd(sid, "echo still-here")
    r.update({
        "stop_ms": round(ms), "stop_status": st, "stop_code": (js or {}).get("code"),
        "same_boot": bool(boot_before) and boot_before == boot_after,
        "still_runs": st2 == 200 and "still-here" in out,
        "same_document": bool(first) and attestation(sid, digest, 0, want).get("nonce") == first,
    })
    r["stop_refused_ok"] = (st == 409 and r["stop_code"] == "confidential_refused" and r["same_boot"]
                            and r["still_runs"] and r["same_document"])
    say("sandboxd-confidential stop: %s; same boot %s%s, still runs %s, same document %s"
        % (r["stop_answer"][:80], r["same_boot"], spb_sandboxd.boot_note(boot_before, boot_after), r["still_runs"],
           r["same_document"]))
    return r


def ext4_magic(path):
    """Whether the file at path starts as an ext4 file system: the
    superblock's magic 0xEF53 at byte 1080."""
    with open(path, "rb") as f:
        f.seek(1080)
        return f.read(2) == b"\x53\xef"


def disk_ciphertext(sid, say):
    """The sandbox's disk holds only ciphertext: the guest's root is the
    dm-crypt mapping; the machine's disk file has no ext4 superblock and
    no trace of a value written inside the guest."""
    value = "spb-disk-canary-" + os.urandom(8).hex()
    st, _ = run_cmd(sid, "echo %s > /root/spb-disk-canary.txt && sync" % value)
    _, mounts = run_cmd(sid, "cat /proc/mounts")
    _, dm_name = run_cmd(sid, "cat /sys/block/dm-0/dm/name")
    root = [line.split() for line in (mounts or "").splitlines() if len(line.split()) > 2 and line.split()[1] == "/"]
    r = {"written": st == 200, "guest_root": " ".join(root[-1][:3]) if root else "", "dm_name": dm_name}
    r["root_is_the_mapping"] = bool(root) and root[-1][0] == "/dev/dm-0" and root[-1][2] == "ext4" and dm_name == "aerolvm-disk"
    disk = DISK_PATH % sid
    try:
        r["disk_bytes"] = os.path.getsize(disk)
        r["no_ext4_superblock"] = not ext4_magic(disk)
        r["value_not_on_disk"] = not holds(disk, value.encode())
    except OSError as e:
        r["disk_error"] = str(e)
        r["no_ext4_superblock"] = r["value_not_on_disk"] = False
    r["ok"] = r["written"] and r["root_is_the_mapping"] and r["no_ext4_superblock"] and r["value_not_on_disk"]
    say("sandboxd-confidential disk: guest root %s (%s); the machine's file %s: ext4 superblock %s, the guest's value found %s"
        % (r["guest_root"], dm_name, disk, not r["no_ext4_superblock"], not r["value_not_on_disk"]))
    return r


def tag_refused(say):
    """A confidential create of an image by tag is refused with 400 and the
    reason, and makes no sandbox."""
    st, js, _ = call("POST", "/v1/sandboxes", {"image": IMAGE, "runtime": NITRO, "memory_mb": 512, "cpu": 1})
    made = (js or {}).get("id")
    if made:
        call("DELETE", "/v1/sandboxes/" + made)
    r = {"status": st, "answer": json.dumps(js or {})[:240]}
    r["ok"] = st == 400 and "digest" in r["answer"] and not made
    say("sandboxd-confidential by tag (%s): HTTP %s, refused %s" % (IMAGE, st, r["ok"]))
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
            r["disk"] = disk_ciphertext(sid, say)
            r.update(stop_refused(sid, digest, want, say))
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
    by_tag = tag_refused(say)
    results, create_ms = [], []
    for i in range(a.samples if pinned else 0):
        r, ms = one(i, pinned, digest, want, say)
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
        "runtimes_ok": ok_runtimes, "stop_refused_ok": first.get("stop_refused_ok"), "env_refusal": env_refusal,
        "tag_refusal": by_tag, "disk": first.get("disk"), "agent": agent_digest(), "stop_ms": first.get("stop_ms"),
        "sandboxes_listed_before_stop": listed, "sandboxd_stop": stopped, "leftovers": leftovers, "results": results,
    })


def verdict(r):
    """(ok, text): the guest files are the pinned ones; every sandbox
    passed and its boot attested with the published PCR0-2 and 6 and the
    PCR16-18 of what it is (the guest-verified image and the agent); the
    first's disk is ciphertext on the machine; its stop was refused and it
    ran on; a create by tag and one with env were refused and left no
    trace; sandboxd stopped and nothing was left. Create time is
    information."""
    if not r:
        return False, "no result"
    left = r.get("leftovers") or {}
    stop = r.get("sandboxd_stop")
    first = (r.get("results") or [{}])[0]
    refusal = r.get("env_refusal") or {}
    disk = r.get("disk") or {}
    ok = (r.get("files_verified") and r.get("samples", 0) > 0 and r.get("passed") == r.get("samples") and r.get("runtimes_ok")
          and r.get("pinned_sample_ok") and r.get("stop_refused_ok") and refusal.get("ok") and (r.get("tag_refusal") or {}).get("ok")
          and disk.get("ok") and (stop is None or stop.get("stopped"))
          and left.get("firecracker_processes") == 0 and left.get("sandbox_taps") == 0)
    p16 = ((first.get("attestation") or {}).get("pcr16_18") or {}).get("16") or ""
    return bool(ok), ("measured guest, files match the pins %s; %s of %s confidential sandboxes passed through sandboxd "
                      "(create p50 %s ms, information); first sandbox (%s): checks %s; PCR16 %s (agent %s); disk ciphertext %s; "
                      "stop refused %s; by tag refused %s; env refused %s; runtimes %s; sandboxd stopped %s; left: %s processes, %s TAPs"
                      % (r.get("files_verified"), r.get("passed"), r.get("samples"), (r.get("create_ms") or {}).get("p50_ms"),
                         r.get("pinned_image") or "no pinned image", spb_guest._checks_text((first.get("attestation") or {}).get("checks")),
                         p16[:24] or "none", (r.get("agent") or "")[:19], disk.get("ok"), r.get("stop_refused_ok"),
                         (r.get("tag_refusal") or {}).get("ok"), refusal.get("ok"), r.get("runtimes_ok"),
                         (stop or {}).get("stopped", "n/a"), left.get("firecracker_processes"), left.get("sandbox_taps")))
