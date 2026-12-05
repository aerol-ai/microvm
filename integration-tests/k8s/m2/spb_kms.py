"""spb_kms.py: the Nitro live check's "sandboxd-kms" step: AerolVM's own
sandboxd on this Nitro machine in confidential mode with the customer's
KMS key (spb-sandboxd.sh kms started it: SB_CONFIDENTIAL_KMS_KEY_ARN,
SB_IDENTITY_ISSUER_URL, SB_FIRECRACKER_NITRO_PROFILE=sealed). Each guest
gets its sandbox's OIDC token sealed to its own key once a server checked
its attestation, assumes the run's role with it (STS), and asks the run's
KMS key for its disk key with a Recipient attestation. spb_kms_aws.py up
made the AWS side on the operator's machine and wrote kms.env into the
kit. spb.py sandboxd-kms calls run().

Checks, each recorded:
  a. publish: sandboxd's two issuer documents (GET /.well-known/...) go to
     the presigned PUT links, over the ones up put there, and the public
     issuer URL gives back the same bytes; the discovery document names
     the issuer and its JWKS. The first create runs only once they are
     public (up's JWKS has no key);
  b. the role tag kms is allow-listed (admin), and sandbox A, an image
     pinned by digest on firecracker-nitro with identity {role_tag kms,
     aws_role_arn ROLE_ARN}, starts. The audit log holds a verified
     guest_attestation for A whose PCR19 is this key, role, region and
     issuer (and PCR17 the sealed profile), and an identity.token_issued
     for A with release=attested. A sealed agent answers 403 to an exec,
     200 to its health, and lets the port proxy through (its answer is not
     the sealed refusal);
  c. the disk comes back: stop A (its stopped folder's manifest holds a
     wrapped_key, ciphertext, for this key, role and issuer, profile
     sealed), start A (attested and released again, the agent answers
     again), stop A again: the same wrapped key, and the same ciphertext
     in written parts of the disk. The proof is the start itself: a cold
     start never formats (cmd/aerolvm-guest-init boot.go buildDisk), it
     mounts the old disk and writes the agent into it, and only the key
     KMS unwrapped makes that disk mountable. The matching parts show the
     host kept the same disk file, not a new one; they say nothing about
     the key alone (a part nobody wrote again keeps its old bytes). The
     host can neither run a command in a sealed guest nor read a file in
     it, so there is no marker file to read back;
  d. another sandbox's key: sandbox B is made the same way and stopped;
     A's wrapped key goes into B's manifest; B's start must fail after its
     token was released (KMS refuses: the key was made for A's encryption
     context), and A's own start still works after it. B is deleted;
  e. the sandbox's own program: sandbox P is made the same way with a
     container_command that serves HTTP on port 8080. Its verified
     guest_attestation's PCR16 is "aerolvm-image/3" with cmd= the
     SHA-256 of that argv (pkg/confidential CommandText), its token is
     released, and the program answers on the guest's own address (over
     the TAP, the address a public URL's route dials; the toolbox port
     proxy does not reach ports on Firecracker yet). P is stopped and its
     manifest edited to name another program, as a host that changes the
     command would: P's start must fail with a release_refused whose
     PCR16 measured that other program, and no token released. With the
     manifest put back, P starts, is released to and serves again;
  f. an agent the server does not know: sandboxd restarted with
     SB_CONFIDENTIAL_AGENT_SHA256 set to all zeros; a create must fail with
     a guest_attestation release_refused and no token released. sandboxd
     restarted as it was;
  g. the open profile: sandboxd restarted with
     SB_FIRECRACKER_NITRO_PROFILE=open and SB_CONFIDENTIAL_PROFILES=
     sealed,open (by default a server releases to sealed guests only and
     would refuse this one itself, before KMS saw it); the server releases
     but the key policy refuses the open guest's PCR17, so the create must
     fail after an identity.token_issued for it, and its guest_attestation
     names the open profile's PCR17. The refusal is the key policy's
     NoKeyMaterialUnlessSealed Deny, which an explicit match always makes
     final (the Allow, which pins sealed, does not match either). KMS's
     answer does not say which statement refused, and the audit log keeps
     no free text, so the step checks the refusal; that the run's policy
     holds the Deny is checked offline (TestM2KMSAWSDryRunUp). Restored;
  h. the sealed env (M3 PR 4; kms.env's ENV_* from spb_kms_aws.py --keys
     disk-env): GET /v1/confidential names the run's env key (its ARN and
     public key, kms.env's) and the owner a box is sealed for; up's own
     DeriveSharedSecret with no attestation was refused (ENV_NO_DOCUMENT).
     envbox-seal (the kit's tool, pkg/envbox) seals a random canary as
     SPB_SEALED_ENV for sandbox E, whose container_command serves the
     SHA-256 of that variable on port 8080. E starts attested with PCR16
     env= the box's digest, released, and serves the canary's SHA-256: the
     env reached the program. Stopped, its manifest keeps the box; started,
     it serves it again. Then four starts with E's manifest edited, as a
     host would, each refused with no token released and the manifest put
     back after: another box for the same sandbox (swapped; the server
     refuses its release: PCR16 measured that box), no box (dropped; the
     server refuses: PCR16 env=none), a box for another owner and one for
     another image (the guest refuses its BOOT: no document at all). E
     starts and serves again. The hand-off, while E runs after its first
     stop and start: the step sends E's own program the kit's
     spb-kms-ecdh with a job (E's box's one-time key, E's wrapped disk
     key), and the program runs it with its own role and token: it reads
     PCR20 and tries one more extend, then asks KMS, with a Recipient
     document of its own, for DeriveSharedSecret on E's box and Decrypt of
     E's disk key, as E's init did before the program started. PCR20 must
     be the hand-off's value and locked (so the program's documents list
     it), STS must give it the role, and KMS must refuse both
     (AccessDeniedException) with an explicit deny: both key policies
     deny a document that lists PCR20, so a Deny must have fired, not just
     no Allow matched. The step reads that from KMS's message and keeps
     only the yes or no, never the message. Then sandbox Y, another sealed
     sandbox, runs the probe with E's box's one-time key and no disk key:
     refused too, the same way.
     Y is deleted. Last, a leak check: neither canary is in any file under
     the logs (sandboxd's and journald's), sandboxd's and the jailer's
     data folders, /tmp, /var/tmp or /run (SPB_LEAK_PATHS). The step
     itself never prints or records them;
  i. every sandbox deleted (with its stopped folder), sandboxd stopped,
     and nothing left: no Firecracker process, no TAP.
Since A started and restarted through the same STS and KMS path, B's and
the open guest's failures are the key policy's and KMS's refusals, not a
broken path.

The token, the AWS credentials and the disk keys never reach this step,
and the canaries reach only envbox-seal's stdin;
the wrapped keys and the PUT links are never printed or recorded (only a
SHA-256 prefix of a wrapped key; the probe gets E's wrapped key, which
is ciphertext, inside E's own guest only). Stdlib only. The
paths (SPB_KMS_ENV, SPB_MANIFEST_PATH, SPB_STOPPED_DISK_PATH, the env
file, the audit log, the pid file, SPB_PROGRAM_URL, SPB_ENVBOX_SEAL,
SPB_PROBE, SPB_PROBE_ADDR, SPB_PROBE_URL, SPB_LEAK_PATHS) and the way
sandboxd starts (SPB_SANDBOXD_START)
can be pointed at a stand-in, so the safety tests run this off the machine.
"""
import base64
import errno
import hashlib
import io
import json
import os
import re
import socket
import stat
import subprocess
import tarfile
import time
import urllib.error
import urllib.request

import spb_confidential
import spb_guest
import spb_sandboxd
from spb_sandboxd import call

NITRO = spb_sandboxd.NITRO
KMS_ENV = os.environ.get("SPB_KMS_ENV", "/opt/spb/kit/kms.env")
# A stopped sandbox's folder (SB_FIRECRACKER_TEMPLATES_DIR's _sandboxes,
# internal/runtime/firecracker sandbox_snapshot.go).
MANIFEST_PATH = os.environ.get("SPB_MANIFEST_PATH", "/var/lib/sandboxd/firecracker/templates/_sandboxes/%s/manifest.json")
STOPPED_DISK_PATH = os.environ.get("SPB_STOPPED_DISK_PATH", "/var/lib/sandboxd/firecracker/templates/_sandboxes/%s/rootfs.ext4")
# How sandboxd starts again after a settings change: as spb-sandboxd.sh
# starts it. {env} is the env file's path.
SANDBOXD_START = os.environ.get(
    "SPB_SANDBOXD_START",
    "set -a; . {env}; set +a; exec /usr/local/bin/sandboxd </dev/null >>/var/log/sandboxd.log 2>&1")
RESTART_WAIT_S = float(os.environ.get("SPB_RESTART_WAIT_S", "120"))
# How long a deleted sandbox's stopped folder may take to go, and how long
# the public issuer URL may take to show what was put there.
FOLDER_WAIT_S = float(os.environ.get("SPB_FOLDER_WAIT_S", "30"))
PUBLISH_WAIT_S = float(os.environ.get("SPB_PUBLISH_WAIT_S", "10"))
ROLE_TAG = "kms"
ZERO_AGENT = "sha256:" + "0" * 64
# Sandbox P's program (its container_command): BusyBox nc in alpine answers
# one HTTP request per connection, on every address, again and again.
PROGRAM_MARKER = "spb-program-ok"
PROGRAM = ["/bin/sh", "-c",
           "while :; do printf 'HTTP/1.0 200 OK\\r\\nContent-Length: %d\\r\\n\\r\\n%s\\n' | nc -l -p 8080 >/dev/null 2>&1 || sleep 1; done"
           % (len(PROGRAM_MARKER) + 1, PROGRAM_MARKER)]
# The program a host that edits P's stopped manifest asks the guest to run.
OTHER_PROGRAM = ["/bin/sh", "-c", "exec sleep 3600"]
# Where the step reaches P's program: the guest's own address over its TAP,
# the address a public URL's route dials (%s is the sandbox's container_ip).
# The toolbox port proxy does not reach ports on Firecracker yet: the driver
# never sends toolboxd the allowed ports (PushAllowedPorts).
PROGRAM_URL = os.environ.get("SPB_PROGRAM_URL", "http://%s:8080/")
PROGRAM_WAIT_S = float(os.environ.get("SPB_PROGRAM_WAIT_S", "30"))
# The sealed env part (h): the seal tool spb-setup.sh builds, sandbox E's
# program, which serves the SHA-256 of its sealed env's one variable (never
# the value), and the owner and image of the boxes a host might swap in.
ENVBOX_SEAL = os.environ.get("SPB_ENVBOX_SEAL", "/opt/spb/envbox-seal")
ENV_VAR = "SPB_SEALED_ENV"
# The hand-off probe (part h): the kit's spb-kms-ecdh (spb-setup.sh builds
# it), run by a sandbox's own program. The program's part is short, since
# a container_command rides the guest's boot line (MAX_COMMAND_JSON):
# PROBE_SH takes one tar on PROBE_PORT and runs the run.sh in it. The tar
# (probe_tar, which the step sends to PROBE_ADDR) holds the tool, its job
# and run.sh, which runs the probe and then serves its one JSON line on
# that port, with BusyBox nc and tar as P's program serves. The step reads
# the line at PROBE_URL (%s is the sandbox's container_ip, as in
# PROGRAM_URL).
PROBE = os.environ.get("SPB_PROBE", "/opt/spb/spb-kms-ecdh")
PROBE_PORT = 8081
PROBE_DIR = "/tmp/spb"


def probe_boot(d=PROBE_DIR, port=PROBE_PORT):
    """The program's part of the probe: take the tar on port, unpack it
    in d, and run its run.sh."""
    return "mkdir -p %(d)s; nc -l -p %(port)d </dev/null | tar -x -C %(d)s; sh %(d)s/run.sh" % {"d": d, "port": port}


def probe_run_sh(d=PROBE_DIR, port=PROBE_PORT):
    """run.sh, in the probe's tar. When the tool fails or prints no JSON
    line, it serves {"error": ...} with the tool's exit code and the end
    of its stderr (quotes, backslashes and control bytes dropped), so a
    failed probe never reads as one that ran and found nothing."""
    return ("chmod 0755 %(d)s/spb-kms-ecdh\n"
            "%(d)s/spb-kms-ecdh probe -job %(d)s/job.json >%(d)s/result 2>%(d)s/stderr\n"
            "rc=$?\n"
            "if [ \"$rc\" != 0 ] || [ \"$(head -c 1 %(d)s/result)\" != '{' ]; then\n"
            "  printf '{\"error\":\"spb-kms-ecdh exited %%s with no JSON line: %%s\"}\\n' \"$rc\" "
            "\"$(tail -c 300 %(d)s/stderr | tr -d '\\000-\\037\"\\\\')\" >%(d)s/result\n"
            "fi\n"
            "while :; do\n"
            "  { printf 'HTTP/1.0 200 OK\\r\\nContent-Length: %%d\\r\\n\\r\\n' $(wc -c <%(d)s/result); cat %(d)s/result; } "
            "| nc -l -p %(port)d >/dev/null 2>&1 || sleep 1\n"
            "done\n") % {"d": d, "port": port}


def probe_tar(tool, job, d=PROBE_DIR, port=PROBE_PORT):
    """The tar the step sends a program: the tool (None leaves it out, for
    a test), its job and run.sh."""
    files = [("run.sh", probe_run_sh(d, port).encode(), 0o644), ("job.json", json.dumps(job).encode(), 0o644)]
    if tool is not None:
        files.insert(0, ("spb-kms-ecdh", tool, 0o755))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data, mode in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


PROBE_SH = probe_boot()
PROBE_ADDR = os.environ.get("SPB_PROBE_ADDR", "%s:" + str(PROBE_PORT))
PROBE_URL = os.environ.get("SPB_PROBE_URL", "http://%s:" + str(PROBE_PORT) + "/")
PROBE_WAIT_S = float(os.environ.get("SPB_PROBE_WAIT_S", "60"))
# Sandbox Y's program: the probe alone.
PROBE_PROGRAM = ["/bin/sh", "-c", PROBE_SH]
# PCR20's text (pkg/confidential HandoffRunMeasure): the init leaves PCR20
# open through its KMS calls and extends it with this, and locks it, just
# before the sandbox's agent and program start.
HANDOFF_RUN = "aerolvm-handoff/1 run"
# E's program serves the SHA-256 of its sealed env on 8080, and runs the
# probe beside it.
ENV_PROGRAM = ["/bin/sh", "-c",
               "(" + PROBE_SH + ") & "
               "while :; do v=$(printf %s \"$" + ENV_VAR + "\" | sha256sum | cut -c1-64); "
               "printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 65\\r\\n\\r\\n%s\\n' \"$v\" | nc -l -p 8080 >/dev/null 2>&1 || sleep 1; done"]
# A container_command rides a Firecracker guest's boot line, so a create
# whose command is longer than this as JSON is refused (pkg/models
# MaxFirecrackerCommandJSONBytes; run m3pr4-env4's E was 824 bytes). The
# kit keeps COMMAND_MARGIN under it, and spb.sh checks before any AWS call
# (check_commands), a dry run too.
MAX_COMMAND_JSON = 768
COMMAND_MARGIN = 100


def command_json_bytes(argv):
    """argv's size as pkg/models FirecrackerCommandJSON counts it: compact
    JSON, no HTML escaping, UTF-8."""
    return len(json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode())


def kit_commands():
    """Every command the step puts on a guest's boot line, by sandbox: the
    creates' container_command, and the program a host's manifest edit
    names."""
    return {"P": PROGRAM, "E": ENV_PROGRAM, "Y": PROBE_PROGRAM, "host-edited": OTHER_PROGRAM}


def check_commands(say):
    """0 when every kit command fits under MAX_COMMAND_JSON with
    COMMAND_MARGIN to spare, else 1. Says each size."""
    sizes = {k: command_json_bytes(v) for k, v in kit_commands().items()}
    ok = all(n <= MAX_COMMAND_JSON - COMMAND_MARGIN for n in sizes.values())
    say("sandboxd-kms container_command sizes as JSON: %s bytes (limit %d, margin %d): %s"
        % (", ".join("%s %d" % kv for kv in sizes.items()), MAX_COMMAND_JSON, COMMAND_MARGIN, "ok" if ok else "TOO LONG"))
    return 0 if ok else 1


OTHER_OWNER = "team:spb-other"
OTHER_IMAGE = "sha256:" + "e" * 64
# Where the leak check looks for the canaries: the logs (sandboxd's, and
# journald's), sandboxd's data folder (the database, the audit log,
# stopped folders), the jailer's (the VMs' run folders) and the host's
# scratch and runtime folders. Files only; holes are skipped.
LEAK_PATHS = [x for x in os.environ.get("SPB_LEAK_PATHS", "/var/log:/var/lib/sandboxd:/srv/jailer:/tmp:/var/tmp:/run").split(":") if x]
CHUNK = 64 << 10
KIND_ATTEST = "guest_attestation"
KIND_TOKEN = "identity.token_issued"


def read_kms_env(path=None):
    """kms.env's NAME=value lines."""
    out = {}
    try:
        with open(path or KMS_ENV) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k] = v
    except OSError:
        pass
    return out


def profile_pcr(name):
    return spb_guest.measure(("aerolvm-profile/1 name=%s" % name).encode())


def kms_pcr19(env):
    """PCR19 of a guest of this key, role and issuer (pkg/confidential
    KMSMeasure; the region is the key's)."""
    key = env.get("KEY_ARN", "")
    parts = key.split(":")
    region = parts[3] if len(parts) > 3 else ""
    return spb_guest.measure(("aerolvm-kms/1 region=%s role=%s key=%s issuer=%s"
                              % (region, env.get("ROLE_ARN", ""), key, env.get("ISSUER", ""))).encode())


def short_hash(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()[:16]


# --- the audit log ---------------------------------------------------------

def audit_size():
    try:
        return os.path.getsize(spb_confidential.AUDIT_PATH)
    except OSError:
        return 0


def audit_since(offset):
    """The audit log's records written after offset (bytes); all of them
    if the log is shorter now (a new file)."""
    try:
        with open(spb_confidential.AUDIT_PATH, "rb") as f:
            f.seek(0, 2)
            f.seek(offset if offset <= f.tell() else 0)
            raw = f.read()
    except OSError:
        return []
    out = []
    for line in raw.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out


def wait_audit(offset, want):
    """The records after offset, once want(records) holds or the wait
    (SPB_AUDIT_WAIT_S) is over: the log's writer is asynchronous."""
    deadline = time.monotonic() + spb_confidential.AUDIT_WAIT_S
    while True:
        recs = audit_since(offset)
        if want(recs) or time.monotonic() >= deadline:
            return recs
        time.sleep(0.2)


def ref_value(ev, name):
    for part in (ev.get("ref") or "").split():
        k, _, v = part.partition("=")
        if k == name:
            return v
    return ""


def attests(recs, sid=None, reason=None):
    return [e for e in recs if e.get("kind") == KIND_ATTEST and (sid is None or e.get("sandbox_id") == sid)
            and (reason is None or e.get("reason") == reason)]


def verified(recs, sid):
    return [e for e in attests(recs, sid, "verified") if e.get("result") == "success"]


def released(recs, sid=None):
    return [e for e in recs if e.get("kind") == KIND_TOKEN and (sid is None or e.get("sandbox_id") == sid)
            and "release=attested" in (e.get("reason") or "").split()]


def failed_after_release(recs):
    """Sandboxes whose guest failed after a server released their token:
    the shape of a KMS refusal."""
    return sorted({e.get("sandbox_id") for e in attests(recs, reason="guest_failed")
                   if e.get("result") != "success" and released(recs, e.get("sandbox_id"))})


# --- sandboxd -------------------------------------------------------------

def raw(method, url, body=None, headers=None, timeout=60):
    """One HTTP call with no credential: (status, bytes). Errors name
    their kind only, never the URL (a PUT link is a bearer link)."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, type(e).__name__.encode()


def listed():
    st, js, _ = call("GET", "/v1/sandboxes", timeout=60)
    return {s.get("id"): s.get("status") for s in js if isinstance(s, dict)} if st == 200 and isinstance(js, list) else {}


def answer(st, js):
    return "HTTP %s %s" % (st, json.dumps(js)[:200])


def create_body(image, env):
    return {"image": image, "runtime": NITRO, "memory_mb": 512, "cpu": 1,
            "identity": {"role_tag": ROLE_TAG, "aws_role_arn": env.get("ROLE_ARN", "")}}


def toolbox(sid, method, path, body=None):
    return call(method, "/v1/sandboxes/%s/toolbox/%s" % (sid, path), body, timeout=60)


def health(sid):
    st, _, _ = toolbox(sid, "GET", "health")
    return st == 200


def manifest(sid):
    try:
        with open(MANIFEST_PATH % sid) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def wrapped_of(m):
    return ((m or {}).get("guest_measure") or {}).get("wrapped_key") or ""


def manifest_checks(sid, m, env, profile="sealed"):
    """The stopped folder's manifest: a wrapped key (base64 ciphertext) for
    this sandbox, this key, role and issuer, and the profile (sealed here;
    spb_move.py's guests run the open one)."""
    gm = (m or {}).get("guest_measure") or {}
    kms = gm.get("kms") or {}
    w = gm.get("wrapped_key") or ""
    try:
        decodes = bool(w) and len(base64.b64decode(w, validate=True)) > 0
    except ValueError:
        decodes = False
    return {"wrapped_key": decodes, "sandbox": gm.get("sandbox_id") == sid, "profile": gm.get("profile") == profile,
            "key": kms.get("key_arn") == env.get("KEY_ARN"), "role": kms.get("role_arn") == env.get("ROLE_ARN"),
            "issuer": kms.get("issuer") == env.get("ISSUER")}


def write_json_atomic(path, data):
    mode = 0o600
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        pass
    tmp = path + ".spb-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def fingerprint(path, chunk=CHUNK):
    """{offset: SHA-256 prefix} of every 64 KiB part of the file that holds
    a non-zero byte. Holes are skipped (SEEK_DATA), so a big sparse disk
    costs only its written parts."""
    out = {}
    with open(path, "rb") as f:
        fd = f.fileno()
        size = os.fstat(fd).st_size
        seek_data = getattr(os, "SEEK_DATA", None)
        pos = 0
        while pos < size:
            if seek_data is not None:
                try:
                    pos = os.lseek(fd, pos, seek_data)
                except OSError as e:
                    if e.errno == errno.ENXIO:
                        break  # no data after pos
                    seek_data = None
            start = pos - pos % chunk
            os.lseek(fd, start, os.SEEK_SET)
            block = os.read(fd, chunk)
            if not block:
                break
            if block.strip(b"\0"):
                out[start] = hashlib.sha256(block).hexdigest()[:32]
            pos = start + chunk
    return out


def env_with(text, settings):
    """The env file's text with settings set (lines replaced or added)."""
    lines = [l for l in text.splitlines() if l.split("=", 1)[0] not in settings]
    lines += ["%s=%s" % kv for kv in sorted(settings.items())]
    return "\n".join(lines) + "\n"


def restart_sandboxd(text, say):
    """Stops sandboxd, writes its env file, starts it again the way
    spb-sandboxd.sh does, and waits for /health. The env file holds the
    admin token: it is written 0600 and never printed."""
    stopped = spb_sandboxd.stop_sandboxd(say)
    path = spb_confidential.SANDBOXD_ENV
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    cmd = SANDBOXD_START.replace("{env}", "'%s'" % path.replace("'", "'\\''"))
    p = subprocess.Popen(["bash", "-c", cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        with open(spb_sandboxd.PID_FILE, "w") as f:
            f.write("%d\n" % p.pid)
    except OSError:
        pass
    t0 = time.monotonic()
    healthy = False
    while time.monotonic() - t0 < RESTART_WAIT_S:
        st, _, _ = call("GET", "/health", timeout=5)
        if st == 200:
            healthy = True
            break
        time.sleep(1)
    r = {"stopped": (stopped or {}).get("stopped", "n/a"), "healthy": healthy, "after_s": round(time.monotonic() - t0, 1)}
    say("sandboxd-kms: sandboxd restarted: healthy %s after %s s" % (healthy, r["after_s"]))
    return r


def read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def delete(sid):
    st, _, _ = call("DELETE", "/v1/sandboxes/" + sid)
    return st in (200, 202, 204, 404)


# --- the checks -----------------------------------------------------------

def publish(env, say):
    """a. sandboxd's issuer documents, put where AWS STS reads them."""
    r = {}
    issuer = env.get("ISSUER", "")
    bodies = {}
    for name, put in (("openid-configuration", "PUT_DISCOVERY"), ("jwks.json", "PUT_JWKS")):
        path = "/.well-known/" + name
        st, body = raw("GET", spb_sandboxd.API + path)
        put_st, _ = raw("PUT", env.get(put, ""), body, {"Content-Type": "application/json"}) if st == 200 and env.get(put) else (0, b"")
        got_st, got = 0, b""
        t0 = time.monotonic()
        while True:
            got_st, got = raw("GET", issuer + path)
            if (got_st == 200 and got == body) or time.monotonic() - t0 >= PUBLISH_WAIT_S:
                break
            time.sleep(1)
        bodies[name] = body
        r[name] = {"sandboxd": st, "put": put_st, "public": got_st, "bytes": len(body), "sha256": short_hash(body),
                   "same": st == 200 and put_st in (200, 201, 204) and got_st == 200 and len(body) > 0 and got == body}
    try:
        doc = json.loads(bodies.get("openid-configuration") or b"{}")
        keys = json.loads(bodies.get("jwks.json") or b"{}").get("keys") or []
    except ValueError:
        doc, keys = {}, []
    r["issuer_named"] = bool(issuer) and doc.get("issuer") == issuer and doc.get("jwks_uri") == issuer + "/.well-known/jwks.json"
    r["jwks_keys"] = len(keys)
    r["ok"] = r["openid-configuration"]["same"] and r["jwks.json"]["same"] and r["issuer_named"] and len(keys) > 0
    say("sandboxd-kms publish: discovery %s, JWKS %s (%d keys) at the public issuer; issuer named %s"
        % (r["openid-configuration"]["same"], r["jwks.json"]["same"], len(keys), r["issuer_named"]))
    return r


def allow_role(say):
    st, js, _ = call("PUT", "/v1/identity/roles/" + ROLE_TAG, {"min_role": "admin"})
    ok = st == 200 and (js or {}).get("tag") == ROLE_TAG
    say("sandboxd-kms role tag %s allow-listed (admin): %s (HTTP %s)" % (ROLE_TAG, ok, st))
    return ok


def first_sandbox(body, pcr19, say):
    """b. sandbox A: started, attested with this PCR19, its token released,
    and sealed."""
    off = audit_size()
    st, js, ms = call("POST", "/v1/sandboxes", body)
    sid = (js or {}).get("id")
    r = {"id": sid, "create_ms": round(ms), "started": st < 300 and bool(sid) and (js or {}).get("status", "started") == "started"}
    if not r["started"]:
        r["answer"] = answer(st, js)
        say("sandboxd-kms sandbox A: create failed: %s" % r["answer"])
        return r
    recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
    v = verified(recs, sid)
    r["attested"] = bool(v)
    r["pcr19"] = ref_value(v[-1], "pcr19") if v else ""
    r["pcr19_ok"] = bool(v) and r["pcr19"] == pcr19
    r["pcr17_sealed"] = bool(v) and ref_value(v[-1], "pcr17") == profile_pcr("sealed")
    r["released"] = len(released(recs, sid))
    st, js, _ = toolbox(sid, "POST", "process/execute", {"command": "echo spb"})
    r["exec_answer"] = answer(st, js)
    r["exec_sealed"] = st == 403 and "sealed" in json.dumps(js or {})
    r["health"] = health(sid)
    st, js, _ = toolbox(sid, "GET", "proxy/8080/")
    r["proxy_answer"] = answer(st, js)
    r["proxy_passes_seal"] = st != 0 and "sealed" not in json.dumps(js or {})
    r["ok"] = (r["started"] and r["pcr19_ok"] and r["pcr17_sealed"] and r["released"] > 0 and r["exec_sealed"]
               and r["health"] and r["proxy_passes_seal"])
    say("sandboxd-kms sandbox A %s: create %s ms; attested %s, PCR19 this key's %s, PCR17 sealed %s; tokens released %s; "
        "exec refused (sealed) %s; health %s; port proxy not sealed %s"
        % (sid, r["create_ms"], r["attested"], r["pcr19_ok"], r["pcr17_sealed"], r["released"], r["exec_sealed"],
           r["health"], r["proxy_passes_seal"]))
    return r


def stop(sid):
    st, js, ms = call("POST", "/v1/sandboxes/%s/stop" % sid)
    return st < 300, answer(st, js), round(ms)


def start(sid):
    st, js, ms = call("POST", "/v1/sandboxes/%s/start" % sid)
    return st < 300, answer(st, js), round(ms)


def stop_start(sid, env, pcr19, say):
    """c. stop, start, stop: the wrapped key and the disk's ciphertext
    stay; the start was attested and released again."""
    r = {}
    r["stopped"], r["stop_answer"], r["stop_ms"] = stop(sid)
    m1 = manifest(sid)
    r["manifest"] = manifest_checks(sid, m1, env)
    w1 = wrapped_of(m1)
    r["wrapped_key_sha256"] = short_hash(w1) if w1 else ""
    try:
        f1 = fingerprint(STOPPED_DISK_PATH % sid)
    except OSError as e:
        f1, r["disk_error"] = {}, type(e).__name__
    off = audit_size()
    r["started"], r["start_answer"], r["start_ms"] = start(sid)
    r["health_after_start"] = r["started"] and health(sid)
    recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
    v = verified(recs, sid)
    r["start_attested"] = bool(v) and ref_value(v[-1], "pcr19") == pcr19
    r["start_released"] = bool(released(recs, sid))
    r["stopped_again"], r["stop2_answer"], _ = stop(sid)
    w2 = wrapped_of(manifest(sid))
    r["same_wrapped_key"] = bool(w1) and w1 == w2
    try:
        f2 = fingerprint(STOPPED_DISK_PATH % sid)
    except OSError as e:
        f2, r["disk_error"] = {}, type(e).__name__
    same = sum(1 for o, h in f1.items() if f2.get(o) == h)
    r["disk"] = {"written_parts": len(f1), "same_parts": same, "same_share": round(same / len(f1), 3) if f1 else 0.0}
    # The host kept the same disk file: a new file (or a formatted one)
    # shares no written part with the old. The key itself is proved by
    # the start above: a cold start mounts the old disk or fails.
    r["disk_kept"] = same > 0
    r["ok"] = (r["stopped"] and all(r["manifest"].values()) and r["started"] and r["health_after_start"]
               and r["start_attested"] and r["start_released"] and r["stopped_again"] and r["same_wrapped_key"] and r["disk_kept"])
    say("sandboxd-kms stop/start of A: stop %s (%s ms), manifest %s; start %s (%s ms), agent answers %s, attested %s, released %s; "
        "stop again %s; same wrapped key %s (sha256 %s); disk: %d of %d written 64 KiB parts byte-identical"
        % (r["stopped"], r["stop_ms"], "ok" if all(r["manifest"].values()) else r["manifest"], r["started"], r["start_ms"],
           r["health_after_start"], r["start_attested"], r["start_released"], r["stopped_again"], r["same_wrapped_key"],
           r["wrapped_key_sha256"], same, len(f1)))
    return r


def wrong_sandbox(sid_a, body, say):
    """d. B's start with A's wrapped key must fail after a release; A's
    own start still works. A is stopped when this begins."""
    r = {}
    st, js, _ = call("POST", "/v1/sandboxes", body)
    sid_b = (js or {}).get("id")
    r["b"] = sid_b
    r["b_started"] = st < 300 and bool(sid_b)
    if not r["b_started"]:
        r["b_answer"] = answer(st, js)
        say("sandboxd-kms sandbox B: create failed: %s" % r["b_answer"])
        return r
    try:
        r["b_stopped"], r["b_stop_answer"], _ = stop(sid_b)
        mb, wa = manifest(sid_b), wrapped_of(manifest(sid_a))
        r["swapped"] = bool(wa) and bool(wrapped_of(mb)) and wrapped_of(mb) != wa
        if r["swapped"]:
            mb["guest_measure"]["wrapped_key"] = wa
            write_json_atomic(MANIFEST_PATH % sid_b, mb)
        off = audit_size()
        ok, r["b_start_answer"], _ = start(sid_b)
        r["b_start_refused"] = not ok
        recs = wait_audit(off, lambda rs: sid_b in failed_after_release(rs))
        r["b_failed_after_release"] = sid_b in failed_after_release(recs)
        r["a_started"], r["a_start_answer"], _ = start(sid_a)
        r["a_answers"] = r["a_started"] and health(sid_a)
    finally:
        r["b_deleted"] = delete(sid_b)
    r["ok"] = (r["b_started"] and r.get("b_stopped") and r.get("swapped") and r.get("b_start_refused")
               and r.get("b_failed_after_release") and r.get("a_answers") and r["b_deleted"])
    say("sandboxd-kms another sandbox's key: B %s started %s, stopped %s, given A's wrapped key %s; B's start refused %s "
        "(its guest failed after its token was released: %s); A starts after %s; B deleted %s"
        % (sid_b, r["b_started"], r.get("b_stopped"), r.get("swapped"), r.get("b_start_refused"),
           r.get("b_failed_after_release"), r.get("a_answers"), r["b_deleted"]))
    return r


def serves(sid, marker=PROGRAM_MARKER):
    """Whether P's program answers with marker on the guest's own address,
    within PROGRAM_WAIT_S (it starts after the guest's agent)."""
    st, js, _ = call("GET", "/v1/sandboxes/" + sid)
    ip = (js or {}).get("container_ip") if st == 200 and isinstance(js, dict) else ""
    if not ip:
        return False
    t0 = time.monotonic()
    while True:
        st, got = raw("GET", PROGRAM_URL % ip, timeout=5)
        if st == 200 and marker.encode() in got:
            return True
        if time.monotonic() - t0 >= PROGRAM_WAIT_S:
            return False
        time.sleep(1)


def program(body, digest, agent, say):
    """e. sandbox P runs its create's container_command: its PCR16 names
    that program (cmd=), and the program serves on the guest's address.
    Stopped, its manifest edited to name another program (what a host that
    changes the command does), P's start must fail with a release_refused
    attestation that measured the other program, and no token released.
    The manifest put back, P starts, is released to and serves again."""
    off = audit_size()
    st, js, ms = call("POST", "/v1/sandboxes", dict(body, container_command=PROGRAM))
    sid = (js or {}).get("id")
    r = {"id": sid, "create_ms": round(ms), "started": st < 300 and bool(sid) and (js or {}).get("status", "started") == "started"}
    if not r["started"]:
        r["answer"] = answer(st, js)
        say("sandboxd-kms sandbox P: create failed: %s" % r["answer"])
        return r
    own = spb_guest.measure(spb_confidential.image_text(digest, agent, PROGRAM).encode())
    other = spb_guest.measure(spb_confidential.image_text(digest, agent, OTHER_PROGRAM).encode())
    recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
    v = verified(recs, sid)
    r["pcr16_program"] = bool(v) and ref_value(v[-1], "pcr16") == own
    r["released"] = bool(released(recs, sid))
    r["serves"] = serves(sid)
    r["stopped"], r["stop_answer"], _ = stop(sid)
    m = manifest(sid)
    r["manifest_program"] = ((m or {}).get("guest_measure") or {}).get("command") == PROGRAM
    if r["stopped"] and r["manifest_program"]:
        changed = json.loads(json.dumps(m))
        changed["guest_measure"]["command"] = OTHER_PROGRAM
        try:
            write_json_atomic(MANIFEST_PATH % sid, changed)
            off = audit_size()
            ok, r["changed_start_answer"], _ = start(sid)
            r["changed_start_refused"] = not ok
            recs = wait_audit(off, lambda rs: bool(attests(rs, sid, "release_refused")))
            refused = attests(recs, sid, "release_refused")
            r["changed_release_refused"] = bool(refused)
            r["changed_pcr16_measured"] = bool(refused) and ref_value(refused[-1], "pcr16") == other
            r["changed_no_token"] = not released(recs, sid)
        finally:
            write_json_atomic(MANIFEST_PATH % sid, m)
        off = audit_size()
        r["restarted"], r["restart_answer"], _ = start(sid)
        recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
        v = verified(recs, sid)
        r["restart_released"] = bool(v) and ref_value(v[-1], "pcr16") == own and bool(released(recs, sid))
        r["serves_again"] = r["restarted"] and serves(sid)
    r["ok"] = bool(r["pcr16_program"] and r["released"] and r["serves"] and r["stopped"] and r["manifest_program"]
                   and r.get("changed_start_refused") and r.get("changed_release_refused") and r.get("changed_pcr16_measured")
                   and r.get("changed_no_token") and r.get("restart_released") and r.get("serves_again"))
    say("sandboxd-kms sandbox P %s (its own program): create %s ms; PCR16 names the program %s, released %s, serves on its address %s; "
        "stopped %s, manifest names the program %s; another program in the manifest: start refused %s, release refused %s "
        "(PCR16 measured the other program %s), no token %s; put back: started and released %s, serves again %s"
        % (sid, r["create_ms"], r["pcr16_program"], r["released"], r["serves"], r["stopped"], r["manifest_program"],
           r.get("changed_start_refused"), r.get("changed_release_refused"), r.get("changed_pcr16_measured"),
           r.get("changed_no_token"), r.get("restart_released"), r.get("serves_again")))
    return r


def seal(env, canary, owner, image, command):
    """A box for {SPB_SEALED_ENV: canary}, sealed by envbox-seal as the SDK
    seals it; base64, or "" when the tool fails. The canary goes on its
    stdin only."""
    try:
        p = subprocess.run([ENVBOX_SEAL, "-public-key", env.get("ENV_PUBLIC_KEY", ""), "-key-arn", env.get("ENV_KEY_ARN", ""),
                            "-image", image, "-owner", owner, "-command", json.dumps(command)],
                           input=json.dumps({ENV_VAR: canary}).encode(), capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout.decode().strip() if p.returncode == 0 else ""


def box_digest(b64):
    """pkg/envbox Digest of a base64 box."""
    try:
        return "sha256:" + hashlib.sha256(base64.b64decode(b64, validate=True)).hexdigest()
    except ValueError:
        return ""


def box_public_key(b64):
    """The one-time public key in a box's header (pkg/envbox: the version,
    then u32 big-endian length-prefixed fields: the key ARN, the one-time
    key, ...), base64; "" when the box is not one."""
    try:
        box = base64.b64decode(b64, validate=True)
    except ValueError:
        return ""
    head = b"aerolvm-envbox/1"
    at, fields = len(head), []
    if not box.startswith(head):
        return ""
    for _ in range(2):
        if len(box) - at < 4:
            return ""
        n = int.from_bytes(box[at:at + 4], "big")
        at += 4
        if n > len(box) - at:
            return ""
        fields.append(box[at:at + n])
        at += n
    return base64.b64encode(fields[1]).decode()


def handoff_after():
    """PCR20 after the hand-off, as the program's own documents show it:
    one extend with its text from zeros (pkg/confidential
    HandoffAfterHex)."""
    return spb_guest.measure(HANDOFF_RUN.encode())


def push_probe(ip, job):
    """The probe, its job and run.sh, as one tar (probe_tar), to the
    program's PROBE_PORT, once the program listens (within PROBE_WAIT_S);
    True once sent. The job holds no secret: ARNs, a box's one-time public
    key, a wrapped key's ciphertext. It waits for the program to close the
    connection."""
    try:
        with open(PROBE, "rb") as f:
            tool = f.read()
    except OSError:
        return False
    payload = probe_tar(tool, job)
    host, _, port = (PROBE_ADDR % ip if "%s" in PROBE_ADDR else PROBE_ADDR).rpartition(":")
    deadline = time.monotonic() + PROBE_WAIT_S
    while True:
        try:
            conn = socket.create_connection((host, int(port)), timeout=30)
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                return False
            time.sleep(1)
            continue
        try:
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            conn.close()
            return False
        try:
            while conn.recv(4096):
                pass
        except OSError:
            pass
        conn.close()
        return True


def probe_result(ip):
    """The probe's JSON line, once the program serves it (within
    PROBE_WAIT_S). An answer that is not one JSON object, or no answer,
    comes back as {"error": ...}: a probe that failed must never read as
    one that ran and found nothing."""
    deadline = time.monotonic() + PROBE_WAIT_S
    while True:
        st, got = raw("GET", PROBE_URL % ip, timeout=10)
        if st == 200:
            try:
                v = json.loads(got)
            except ValueError:
                v = None
            if isinstance(v, dict):
                return v
            return {"error": "the probe served no JSON object (%d bytes)" % len(got or b"")}
        if time.monotonic() >= deadline:
            return {"error": "the probe served no answer in %g s" % PROBE_WAIT_S}
        time.sleep(1)


def short_error(text, n=160):
    """A probe's error as the step keeps it: one line, at most n
    characters, cut where an AWS refusal's words start ("is not
    authorized"), and no ARN or account number."""
    s = " ".join(str(text or "").split())
    s = s.split("is not authorized")[0].rstrip()
    s = re.sub(r"arn:aws[\w-]*:\S*", "<arn>", s)
    s = re.sub(r"\b[0-9]{12}\b", "<account>", s)
    return s[:n]


def probe_note(p):
    """'; probe error: ...' when probe p has one, for the step's lines."""
    return "; probe error: %s" % p["probe_error"] if (p or {}).get("probe_error") else ""


def denied(c):
    return isinstance(c, dict) and c.get("ok") is False and c.get("code") == "AccessDeniedException"


def explicit_deny(c):
    """denied, and KMS's message says a Deny fired ("... with an explicit
    deny in a resource-based policy"), not that no Allow matched ("...
    because no resource-based policy allows ..."). The kit's role has no
    Deny, so the key policy's did. Only this yes or no is kept: the
    message names the role and the key."""
    return denied(c) and "with an explicit deny" in str(c.get("error") or "").lower()


def after_handoff(sid, job, disk):
    """The probe run in sid's own program (part h), and its checks: it ran
    there; its documents list PCR20 at the hand-off's value, locked, and
    one more extend was refused; STS gave it the role, so KMS saw its calls; and
    KMS refused each (the env key, and the disk key when disk) with
    AccessDeniedException and an explicit deny (explicit_deny: every one
    of them)."""
    st, js, _ = call("GET", "/v1/sandboxes/" + sid)
    ip = (js or {}).get("container_ip") if st == 200 and isinstance(js, dict) else ""
    sent = bool(ip) and push_probe(ip, job)
    res = probe_result(ip) if sent else {"error": "the probe was not sent"}
    r = {"sent": sent, "ran_in": res.get("ran_in") == sid,
         "pcr20_after": str(res.get("pcr20") or "").lower() == handoff_after(),
         "pcr20_locked": res.get("pcr20_locked") is True and res.get("pcr20_extend_refused") is True,
         "role": (res.get("sts") or {}).get("ok") is True, "env_denied": denied(res.get("derive"))}
    calls = [res.get("derive")]
    if disk:
        r["disk_denied"] = denied(res.get("decrypt"))
        calls.append(res.get("decrypt"))
    r["explicit_deny"] = all(explicit_deny(c) for c in calls)
    checks = list(r.values())
    # The codes (never a message, which names the role and keys) say what
    # KMS or STS answered.
    r["codes"] = {k: (res.get(k) or {}).get("code") or ("answered" if (res.get(k) or {}).get("ok") else "")
                  for k in ("sts", "derive", "decrypt") if isinstance(res.get(k), dict)}
    # How long the probe waited for the sandbox's first token, which
    # sandboxd delivers after the create has answered.
    r["token_wait_ms"] = res.get("token_wait_ms")
    if res.get("error"):
        r["probe_error"] = short_error(res["error"])
    r["ok"] = all(checks) and not res.get("error")
    return r


def other_probe(body, epk, env):
    """Sandbox Y: another sealed sandbox, whose own program, after its
    hand-off, asks the env key for E's box (E's one-time key). Y is
    deleted after; its ID is in the result for the cleanup."""
    st, js, _ = call("POST", "/v1/sandboxes", dict(body, container_command=PROBE_PROGRAM))
    sid = (js or {}).get("id")
    r = {"id": sid, "started": st < 300 and bool(sid) and (js or {}).get("status", "started") == "started"}
    if not r["started"]:
        r["answer"], r["ok"] = answer(st, js), False
        return r
    job = {"ran_in": sid, "region": env.get("REGION", ""), "env_key_arn": env.get("ENV_KEY_ARN", ""), "public_key": epk}
    probe = after_handoff(sid, job, False)
    r["deleted"] = delete(sid)
    r.update(probe)
    r["ok"] = bool(probe["ok"] and r["deleted"])
    return r


def leaks(needles, paths=None):
    """The files under paths that hold any of needles (bytes), by name
    only. Regular files only: a socket or a FIFO is never opened. Holes
    are skipped (SEEK_DATA), so a big sparse disk costs its written parts."""
    found = []
    longest = max(len(n) for n in needles)
    for root in paths if paths is not None else LEAK_PATHS:
        files = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
        for path in files:
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode):
                    continue
                with open(path, "rb") as f:
                    fd = f.fileno()
                    pos, tail = 0, b""
                    seek_data = getattr(os, "SEEK_DATA", None)
                    while pos < st.st_size:
                        if seek_data is not None:
                            try:
                                nxt = os.lseek(fd, pos, seek_data)
                            except OSError as e:
                                if e.errno == errno.ENXIO:
                                    break
                                seek_data, nxt = None, pos
                            if nxt != pos:
                                tail = b""
                            pos = nxt
                        os.lseek(fd, pos, os.SEEK_SET)
                        block = os.read(fd, 1 << 20)
                        if not block:
                            break
                        buf = tail + block
                        if any(n in buf for n in needles):
                            found.append(path)
                            break
                        tail = buf[-(longest - 1):] if longest > 1 else b""
                        pos += len(block)
            except OSError:
                continue
    return found


def edited_start(sid, m, edit, refuser, pcr16=""):
    """A start of E with its manifest's guest_measure edited by edit, as a
    host would: refused, with no token released, and refused by refuser:
    "server" (a release_refused whose PCR16 is pcr16: the guest measured
    what it was given) or "guest" (a guest_failed with no document: the
    guest refused its BOOT). The manifest is put back after."""
    changed = json.loads(json.dumps(m))
    edit(changed["guest_measure"])
    r = {}
    try:
        write_json_atomic(MANIFEST_PATH % sid, changed)
        off = audit_size()
        ok, r["answer"], _ = start(sid)
        r["start_refused"] = not ok
        reason = "release_refused" if refuser == "server" else "guest_failed"
        recs = wait_audit(off, lambda rs: bool(attests(rs, sid, reason)))
        got = attests(recs, sid, reason)
        if refuser == "server":
            r["refused_by"] = bool(got) and ref_value(got[-1], "pcr16") == pcr16
        else:
            r["refused_by"] = bool(got) and not ref_value(got[-1], "pcr16")
        r["no_token"] = not released(recs, sid)
    finally:
        write_json_atomic(MANIFEST_PATH % sid, m)
    r["ok"] = bool(r.get("start_refused") and r.get("refused_by") and r.get("no_token"))
    return r


def sealed_env(body, digest, agent, env, say):
    """h. the sealed env (the module's text). E's ID is in the result
    whatever happens, for the cleanup."""
    r = {"no_document_denied": env.get("ENV_NO_DOCUMENT") == "AccessDeniedException"}
    if not (env.get("ENV_KEY_ARN") and env.get("ENV_PUBLIC_KEY")):
        r["error"] = "kms.env names no env key (spb_kms_aws.py up --keys disk-env writes it)"
        return r
    st, js, _ = call("GET", "/v1/confidential", timeout=60)
    info = js if st == 200 and isinstance(js, dict) else {}
    key = info.get("env_key") or {}
    owner = info.get("owner")
    r["info"] = {"status": st, "key_arn": key.get("key_arn") == env["ENV_KEY_ARN"], "public_key": key.get("public_key") == env["ENV_PUBLIC_KEY"],
                 "owner_named": isinstance(owner, str)}
    if not all(r["info"].values()) or st != 200:
        r["error"] = "GET /v1/confidential: HTTP %s, env key %s, public key %s, owner %s" % (
            st, r["info"]["key_arn"], r["info"]["public_key"], r["info"]["owner_named"])
        return r
    canary, swapped_canary = "spb-sealed-env-" + os.urandom(12).hex(), "spb-sealed-env-" + os.urandom(12).hex()
    box = seal(env, canary, owner, digest, ENV_PROGRAM)
    boxes = {"swapped": seal(env, swapped_canary, owner, digest, ENV_PROGRAM),
             "owner": seal(env, canary, OTHER_OWNER, digest, ENV_PROGRAM),
             "image": seal(env, canary, owner, OTHER_IMAGE, ENV_PROGRAM)}
    r["sealed"] = bool(box) and all(boxes.values())
    if not r["sealed"]:
        r["error"] = "envbox-seal (%s) did not seal the boxes" % ENVBOX_SEAL
        return r
    want = hashlib.sha256(canary.encode()).hexdigest()
    own = spb_guest.measure(spb_confidential.image_text(digest, agent, ENV_PROGRAM, box_digest(box)).encode())
    off = audit_size()
    st, js, ms = call("POST", "/v1/sandboxes", dict(body, container_command=ENV_PROGRAM, confidential={"sealed_env": box}))
    sid = (js or {}).get("id")
    r["id"] = sid
    r["create_ms"] = round(ms)
    r["started"] = st < 300 and bool(sid) and (js or {}).get("status", "started") == "started"
    if not r["started"]:
        r["answer"] = answer(st, js)
        say("sandboxd-kms sandbox E (sealed env): create failed: %s" % r["answer"])
        return r
    recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
    v = verified(recs, sid)
    r["pcr16_env"] = bool(v) and ref_value(v[-1], "pcr16") == own
    r["released"] = bool(released(recs, sid))
    r["reaches_program"] = serves(sid, want)
    r["stopped"], r["stop_answer"], _ = stop(sid)
    m = manifest(sid)
    gm = (m or {}).get("guest_measure") or {}
    r["manifest_keeps_box"] = gm.get("sealed_env") == box
    off = audit_size()
    r["restarted"], r["restart_answer"], _ = start(sid)
    recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
    v = verified(recs, sid)
    r["back_after_start"] = bool(r["restarted"] and v and ref_value(v[-1], "pcr16") == own and released(recs, sid) and serves(sid, want))
    # The hand-off: E's own program, now running, asks KMS for what E's
    # init asked before it started (the env key on E's box, E's disk key),
    # with E's own role and token; then another sandbox's program asks for
    # E's env key. KMS must refuse each with an explicit deny: their
    # documents list PCR20, and both key policies deny a document that
    # lists PCR20.
    epk = box_public_key(box)
    if r["back_after_start"] and epk and wrapped_of(m):
        r["own_probe"] = after_handoff(sid, {"ran_in": sid, "region": env.get("REGION", ""), "env_key_arn": env["ENV_KEY_ARN"],
                                             "public_key": epk, "disk_key_arn": env.get("KEY_ARN", ""),
                                             "wrapped_key": wrapped_of(m), "sandbox": sid}, True)
        r["other_probe"] = other_probe(body, epk, env)
    else:
        r["own_probe"] = r["other_probe"] = {"ok": False, "error": "skipped: E did not start again, or no box or wrapped key"}
    r["stopped_again"], _, _ = stop(sid)
    m = manifest(sid)
    if r["stopped_again"] and m and (m.get("guest_measure") or {}).get("sealed_env") == box:
        none_pcr16 = spb_guest.measure(spb_confidential.image_text(digest, agent, ENV_PROGRAM).encode())
        swapped_pcr16 = spb_guest.measure(spb_confidential.image_text(digest, agent, ENV_PROGRAM, box_digest(boxes["swapped"])).encode())
        r["swapped"] = edited_start(sid, m, lambda g: g.update(sealed_env=boxes["swapped"]), "server", swapped_pcr16)
        r["dropped"] = edited_start(sid, m, lambda g: g.pop("sealed_env", None), "server", none_pcr16)
        r["other_owner"] = edited_start(sid, m, lambda g: g.update(sealed_env=boxes["owner"]), "guest")
        r["other_image"] = edited_start(sid, m, lambda g: g.update(sealed_env=boxes["image"]), "guest")
        off = audit_size()
        ok, r["last_start_answer"], _ = start(sid)
        recs = wait_audit(off, lambda rs: verified(rs, sid) and released(rs, sid))
        r["serves_after_refusals"] = bool(ok and verified(recs, sid) and released(recs, sid) and serves(sid, want))
    found = leaks([canary.encode(), swapped_canary.encode()])
    r["leaks"] = found
    r["no_leak"] = not found
    refusals = ("swapped", "dropped", "other_owner", "other_image")
    r["ok"] = bool(r["no_document_denied"] and r["pcr16_env"] and r["released"] and r["reaches_program"] and r["stopped"]
                   and r["manifest_keeps_box"] and r["back_after_start"] and all((r.get(k) or {}).get("ok") for k in refusals)
                   and r.get("serves_after_refusals") and r["no_leak"] and r["own_probe"].get("ok") and r["other_probe"].get("ok"))
    say("sandboxd-kms sandbox E %s (sealed env): create %s ms; PCR16 names the box %s, released %s, the env reaches the program %s; "
        "stopped, manifest keeps the box %s; started again, the env is back %s; refused with no token: a swapped box (by the server) %s, "
        "no box (by the server) %s, another owner's box (by the guest) %s, another image's box (by the guest) %s; serves after %s; "
        "no-document call denied %s; canaries in %d files %s; after the hand-off: E's own program refused the env key %s and "
        "the disk key %s (explicit deny %s, PCR20 the hand-off's value %s, locked %s, role taken %s, token after %s ms; codes %s%s), "
        "Y %s's program refused E's env key %s (explicit deny %s, PCR20 the hand-off's value %s, locked %s, role taken %s, "
        "token after %s ms; codes %s%s)"
        % (sid, r["create_ms"], r["pcr16_env"], r["released"], r["reaches_program"], r["manifest_keeps_box"], r["back_after_start"],
           (r.get("swapped") or {}).get("ok"), (r.get("dropped") or {}).get("ok"), (r.get("other_owner") or {}).get("ok"),
           (r.get("other_image") or {}).get("ok"), r.get("serves_after_refusals"), r["no_document_denied"], len(found), found[:5],
           r["own_probe"].get("env_denied"), r["own_probe"].get("disk_denied"), r["own_probe"].get("explicit_deny"),
           r["own_probe"].get("pcr20_after"), r["own_probe"].get("pcr20_locked"), r["own_probe"].get("role"),
           r["own_probe"].get("token_wait_ms"), r["own_probe"].get("codes"), probe_note(r["own_probe"]),
           r["other_probe"].get("id"), r["other_probe"].get("env_denied"), r["other_probe"].get("explicit_deny"), r["other_probe"].get("pcr20_after"),
           r["other_probe"].get("pcr20_locked"), r["other_probe"].get("role"), r["other_probe"].get("token_wait_ms"),
           r["other_probe"].get("codes"), probe_note(r["other_probe"])))
    return r


def refused_create(body, settings, orig, say, what):
    """f and g: sandboxd restarted with settings; one create must fail the
    way what says; then sandboxd as it was."""
    r = {"settings": sorted(settings)}
    try:
        r["restart"] = restart_sandboxd(env_with(orig, settings), say)
        before = listed()
        off = audit_size()
        st, js, _ = call("POST", "/v1/sandboxes", body)
        made = (js or {}).get("id")
        r["answer"] = answer(st, js)
        r["refused"] = st >= 300 and not made
        if what == "release_refused":
            recs = wait_audit(off, lambda rs: bool(attests(rs, reason="release_refused")))
            r["release_refused"] = bool(attests(recs, reason="release_refused"))
            r["no_token"] = not released(recs)
            checks = r["release_refused"] and r["no_token"]
        else:
            recs = wait_audit(off, lambda rs: bool(failed_after_release(rs)))
            ids = failed_after_release(recs)
            r["failed_after_release"] = ids
            r["pcr17_open"] = any(ref_value(e, "pcr17") == profile_pcr("open") for e in attests(recs, reason="guest_failed")
                                  if e.get("sandbox_id") in ids)
            checks = bool(ids) and r["pcr17_open"]
        after = listed()
        r["started_after"] = [s for s, status in after.items() if s not in before and status == "started"]
        for s in after:
            if s not in before:
                delete(s)
        r["ok_before_restore"] = bool(r["restart"]["healthy"] and r["refused"] and checks and not r["started_after"])
    finally:
        r["restore"] = restart_sandboxd(orig, say)
        r["restored"] = r["restore"]["healthy"] and read_text(spb_confidential.SANDBOXD_ENV) == orig
    r["ok"] = bool(r.get("ok_before_restore") and r["restored"])
    say("sandboxd-kms %s: create refused %s (%s); %s; started: %s; restored %s"
        % ("unknown agent" if what == "release_refused" else "open profile", r.get("refused"), (r.get("answer") or "")[:80],
           ("release refused %s, no token %s" % (r.get("release_refused"), r.get("no_token"))) if what == "release_refused"
           else ("released then refused by KMS (the PCR17 Deny) %s, PCR17 open %s"
                 % (r.get("failed_after_release"), r.get("pcr17_open"))),
           r.get("started_after"), r["restored"]))
    return r


def delete_all(ids, say, wait=None):
    """Every sandbox deleted, with its stopped folder (its wrapped key)."""
    for sid in listed():
        delete(sid)
    left = spb_sandboxd.wait_no_sandboxes()
    t0 = time.monotonic()
    while True:
        folders = [s for s in ids if s and os.path.exists(os.path.dirname(MANIFEST_PATH % s))]
        if not folders or time.monotonic() - t0 > (FOLDER_WAIT_S if wait is None else wait):
            break
        time.sleep(1)
    say("sandboxd-kms: sandboxes listed after the deletes: %s; stopped folders left: %s" % (left, folders or "none"))
    return {"listed": left, "stopped_folders_left": folders, "ok": left == 0 and not folders}


def guarded(fn, *args):
    """fn(*args), or a failed result naming the exception's kind."""
    try:
        return fn(*args)
    except Exception as e:  # one broken part must not skip the cleanup
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, str(e)[:200])}


def run(a, record, say):
    env = read_kms_env()
    say("sandboxd-kms: confidential sandboxes with the customer's KMS key %s, role %s, issuer %s"
        % (env.get("KEY_ARN"), env.get("ROLE_ARN"), env.get("ISSUER")))
    pcr19 = kms_pcr19(env)
    out = {"key_arn": env.get("KEY_ARN"), "role_arn": env.get("ROLE_ARN"), "issuer": env.get("ISSUER"), "pcr19": pcr19,
           "env_ok": all(env.get(k) for k in ("KEY_ARN", "ROLE_ARN", "ISSUER", "PUT_DISCOVERY", "PUT_JWKS")),
           # The PCR19 this step expects is the one the key policy pins.
           "pcr19_is_the_policys": env.get("PCR19", "").lower() == pcr19}
    orig = read_text(spb_confidential.SANDBOXD_ENV)
    out["runtimes_ok"] = spb_sandboxd.runtimes(record, say)
    out["publish"] = guarded(publish, env, say)
    out["role_allowed"] = guarded(allow_role, say) is True
    pinned, digest = spb_confidential.pinned_image(say)
    out["pinned_image"] = pinned
    # The agent sandboxd hands every guest, measured into PCR16 (agent=).
    agent = spb_confidential.agent_digest()
    out["agent"] = agent
    body = create_body(pinned, env)
    # The first create waits for sandboxd's own documents to be public: up
    # put a JWKS with no key there, and STS reads the JWKS only when the
    # first guest assumes the role.
    if not pinned:
        out["first"] = {"ok": False, "error": "no pinned image"}
    elif not out["publish"].get("ok"):
        out["first"] = {"ok": False, "error": "skipped: sandboxd's issuer documents are not public"}
    else:
        out["first"] = guarded(first_sandbox, body, pcr19, say)
    sid_a = out["first"].get("id")
    skipped = {"ok": False, "error": "skipped: sandbox A did not start"}
    out["stop_start"] = guarded(stop_start, sid_a, env, pcr19, say) if out["first"].get("started") else skipped
    out["wrong_sandbox"] = (guarded(wrong_sandbox, sid_a, body, say) if out["stop_start"].get("stopped_again")
                            else {"ok": False, "error": "skipped: sandbox A did not stop twice"})
    if not (pinned and agent and out["publish"].get("ok")):
        out["program"] = {"ok": False, "error": "skipped: no pinned image, no agent digest, or the issuer documents are not public"}
    else:
        out["program"] = guarded(program, body, digest, agent, say)
    if not (pinned and agent and out["publish"].get("ok")):
        out["sealed_env"] = {"ok": False, "error": "skipped: no pinned image, no agent digest, or the issuer documents are not public"}
    else:
        out["sealed_env"] = guarded(sealed_env, body, digest, agent, env, say)
    ids = [sid_a, out["wrong_sandbox"].get("b"), out["program"].get("id"), out["sealed_env"].get("id"),
           (out["sealed_env"].get("other_probe") or {}).get("id")]
    out["deleted"] = guarded(delete_all, ids, say)
    if orig:
        out["wrong_agent"] = guarded(refused_create, body, {"SB_CONFIDENTIAL_AGENT_SHA256": ZERO_AGENT}, orig, say, "release_refused")
        # The server is told to release to open guests too, so the refusal
        # this proves is the key policy's (its PCR17 Deny), not the server's.
        out["open_profile"] = guarded(refused_create, body, {"SB_FIRECRACKER_NITRO_PROFILE": "open",
                                                             "SB_CONFIDENTIAL_PROFILES": "sealed,open"}, orig, say, "kms_refused")
    else:
        out["wrong_agent"] = out["open_profile"] = {"ok": False, "error": "no sandboxd env file to restart from"}
    out["cleanup"] = guarded(delete_all, ids, say)
    out["sandboxd_stop"] = spb_sandboxd.stop_sandboxd(say)
    out["leftovers"] = {"firecracker_processes": spb_sandboxd.firecracker_processes(), "sandbox_taps": spb_sandboxd.sandbox_taps()}
    record("sandboxd-kms", out)


PARTS = ("publish", "first", "stop_start", "wrong_sandbox", "program", "sealed_env", "wrong_agent", "open_profile", "cleanup")


def verdict(r):
    """(ok, text): the issuer documents are public; A started attested with
    this key's PCR19, its token released to it, and sealed; its disk came
    back under the KMS key across a stop and a start; P measured and served
    its own program, and a start told to run another got no token; E's
    sealed env reached its program and came back after a stop and a start,
    a swapped or dropped box was refused by the server and another owner's
    or image's by the guest, a call with no attestation was denied, and the
    env is in no log or file; after the hand-off, KMS refused E's own
    program the env key and the disk key, and another sandbox's program
    E's env key; another sandbox's key, an unknown agent and
    the open profile were each refused where they should be; everything was
    deleted, sandboxd stopped, nothing left."""
    if not r:
        return False, "no result"
    left = r.get("leftovers") or {}
    stop = r.get("sandboxd_stop")
    parts = {p: bool((r.get(p) or {}).get("ok")) for p in PARTS}
    ok = (r.get("env_ok") and r.get("pcr19_is_the_policys") and r.get("runtimes_ok") and r.get("role_allowed")
          and all(parts.values()) and (stop is None or stop.get("stopped"))
          and left.get("firecracker_processes") == 0 and left.get("sandbox_taps") == 0)
    first, ss, prog, se = r.get("first") or {}, r.get("stop_start") or {}, r.get("program") or {}, r.get("sealed_env") or {}
    disk = ss.get("disk") or {}
    errors = "; ".join("%s: %s" % (p, (r.get(p) or {}).get("error")) for p in PARTS if (r.get(p) or {}).get("error"))
    return bool(ok), ("KMS key %s, PCR19 %s (the policy's %s); issuer documents public %s; role tag %s; A attested and released %s, "
                      "sealed %s, port proxy let through %s; disk back under the key %s (%s of %s parts, same wrapped key %s); another sandbox's key refused %s; "
                      "P's own program measured and served %s, another program refused its token %s; "
                      "sealed env: reaches the program %s, back after stop/start %s, swapped %s and dropped %s refused by the server, "
                      "another owner's %s and image's %s by the guest, no-document call denied %s, no leak %s; "
                      "after the hand-off KMS refused E's own program the env key %s and the disk key %s (explicit deny %s%s), "
                      "and another sandbox's program E's env key %s (explicit deny %s%s); "
                      "unknown agent refused %s; open profile refused by KMS (the PCR17 Deny) %s; cleanup %s; sandboxd stopped %s; left: %s processes, "
                      "%s TAPs%s"
                      % (r.get("key_arn"), (r.get("pcr19") or "")[:24], r.get("pcr19_is_the_policys"), parts["publish"],
                         r.get("role_allowed"), bool(first.get("pcr19_ok") and first.get("released")), first.get("exec_sealed"), first.get("proxy_passes_seal"),
                         parts["stop_start"], disk.get("same_parts"), disk.get("written_parts"), ss.get("same_wrapped_key"),
                         parts["wrong_sandbox"], bool(prog.get("pcr16_program") and prog.get("serves")),
                         bool(prog.get("changed_release_refused") and prog.get("changed_no_token")),
                         se.get("reaches_program"), se.get("back_after_start"), (se.get("swapped") or {}).get("ok"),
                         (se.get("dropped") or {}).get("ok"), (se.get("other_owner") or {}).get("ok"), (se.get("other_image") or {}).get("ok"),
                         se.get("no_document_denied"), se.get("no_leak"),
                         (se.get("own_probe") or {}).get("env_denied"), (se.get("own_probe") or {}).get("disk_denied"),
                         (se.get("own_probe") or {}).get("explicit_deny"), probe_note(se.get("own_probe")),
                         (se.get("other_probe") or {}).get("env_denied"), (se.get("other_probe") or {}).get("explicit_deny"),
                         probe_note(se.get("other_probe")),
                         parts["wrong_agent"], parts["open_profile"], parts["cleanup"],
                         (stop or {}).get("stopped", "n/a"), left.get("firecracker_processes"), left.get("sandbox_taps"),
                         ("; " + errors[:300]) if errors else ""))
