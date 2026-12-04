"""spb_ecdh.py: the Nitro live check's "kms-ecdh-spike" step (M3 sealed
env, PR 0: the spike the design note asks for before the sealed env is
built on KMS DeriveSharedSecret). spb_kms_aws.py up --keys ecdh-spike made
the AWS side on the operator's machine and wrote kms.env into the kit: the
run's issuer bucket, OIDC provider and role (as for sandboxd-kms), an
ECC_NIST_P256 KEY_AGREEMENT key and an RSA_3072 ENCRYPT_DECRYPT key, each
with a key policy that lets the role use it only with a Recipient
attestation whose PCR16 is this run's spike text, and denies every
key-material call that carries none. spb.py kms-ecdh-spike calls run().

The guest is AerolVM's own guest kernel (packaging/guest-kernel, checked
against the commit's pins) in confidential mode, with the toolboxd disk and
init=spb-ecdh-init: no debug mode, a TAP for STS and KMS, vsock to this
parent. It runs spb-kms-ecdh (kms-ecdh-spike.go), built from the measured
init's own files, so its NSM calls, STS and KMS client and CMS opener are
the init's code. It is not the release's measured guest (that one runs
only AerolVM's own init, and the production init gets no debug path for a
spike), so its PCR0 is not known before the run: the key policies pin
PCR16 instead, which the guest extends with the run's text and locks
before its first document.

Checks, each recorded:
  a. issuer: a signing key of the step's own (spb-kms-ecdh issuer); its
     JWKS goes to the presigned PUT link, over the empty one up put there,
     and the public issuer URL gives back the same bytes; the discovery
     document up put names the issuer. The token is in the shape sandboxd
     releases to a confidential guest, for the role up made;
  b. the SDK's side (spb-kms-ecdh sdk): a one-time P-256 key and Z =
     ECDH(it, the KMS key's public key from GetPublicKey); only SHA-256(Z)
     leaves the tool;
  c. the guest, in one boot: PCR16 extended and locked; a document on this
     step's nonce with the guest's RSA key; STS AssumeRoleWithWebIdentity
     with the token; DeriveSharedSecret with a Recipient, whose
     CiphertextForRecipient the guest opens (the init's CMS opener): the
     go needs KMS to answer for the key asked, with no plain SharedSecret
     next to it, and the opened Z to be 32 bytes with the SDK's SHA-256;
     DeriveSharedSecret without a Recipient, which the key policy must
     refuse (AccessDeniedException); and for the record Decrypt with
     RSAES_OAEP_SHA_256 and a Recipient on the RSA key (the fallback):
     whether it works is a finding, not part of the go;
  d. the document checks up to AWS's root, carries the nonce, and its
     PCR16 is the one the key policies pin.

The token, the PUT links and the secrets never reach the output or the
results (only SHA-256 of Z and of the RSA plaintext). Stdlib only. The
tool's path (SPB_ECDH_TOOL), kms.env (SPB_KMS_ENV) and the waits can be
pointed elsewhere, and boot_guest replaced, so the safety tests run this
off the machine.
"""
import base64
import json
import os
import shutil
import subprocess
import tempfile
import time

import spb_guest
from spb_kms import raw, read_kms_env, short_hash

STEP = "kms-ecdh-spike"
TOOL = os.environ.get("SPB_ECDH_TOOL", "/opt/spb/spb-kms-ecdh")
WORK = os.environ.get("SPB_ECDH_WORK", "/root")
PUBLISH_WAIT_S = float(os.environ.get("SPB_PUBLISH_WAIT_S", "30"))
GUEST_WAIT_S = float(os.environ.get("SPB_ECDH_GUEST_WAIT_S", "180"))
INIT = "init=/usr/local/bin/spb-ecdh-init"
NEEDED = ("ISSUER", "REGION", "ROLE_ARN", "ECDH_KEY_ARN", "ECDH_PUBLIC_KEY", "RSA_KEY_ARN", "RSA_CIPHERTEXT",
          "RSA_PLAINTEXT_SHA256", "PCR16_TEXT", "PCR16", "PUT_JWKS")
DENIED = "AccessDeniedException"


def tool(args, timeout=60):
    """spb-kms-ecdh <args>: its output, or raises with its error line."""
    p = subprocess.run([TOOL] + args, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError("spb-kms-ecdh %s: %s" % (args[0], (p.stderr or p.stdout).strip()[:300]))
    return p.stdout


def publish_jwks(env, jwks, say):
    """a. the step's JWKS at the public issuer, over up's empty one."""
    issuer = env.get("ISSUER", "")
    put_st, _ = raw("PUT", env.get("PUT_JWKS", ""), jwks, {"Content-Type": "application/json"})
    got_st, got = 0, b""
    t0 = time.monotonic()
    while True:
        got_st, got = raw("GET", issuer + "/.well-known/jwks.json")
        if (got_st == 200 and got == jwks) or time.monotonic() - t0 >= PUBLISH_WAIT_S:
            break
        time.sleep(1)
    d_st, d = raw("GET", issuer + "/.well-known/openid-configuration")
    try:
        doc = json.loads(d) if d_st == 200 else {}
    except ValueError:
        doc = {}
    r = {"put": put_st, "public": got_st, "same": put_st in (200, 201, 204) and got_st == 200 and got == jwks,
         "sha256": short_hash(jwks), "discovery": d_st,
         "issuer_named": bool(issuer) and doc.get("issuer") == issuer and doc.get("jwks_uri") == issuer + "/.well-known/jwks.json"}
    r["ok"] = r["same"] and r["issuer_named"]
    say("%s issuer: JWKS public and the same %s; the discovery document names the issuer %s" % (STEP, r["same"], r["issuer_named"]))
    return r


def guest_vm(k):
    """AerolVM's guest kernel in confidential mode with the toolboxd disk,
    a TAP and vsock, booting spb-ecdh-init instead of toolboxd-init."""
    vm = k.VM(0, mode="confidential", kernel=spb_guest.KERNEL)
    vm.boot_args = vm.boot_args.replace("init=/usr/local/bin/toolboxd-init", INIT)
    if INIT not in vm.boot_args.split():
        # A boot line of another shape would boot toolboxd, and the step
        # would wait out GUEST_WAIT_S for an answer that never comes.
        raise RuntimeError("the spike guest's boot line has no %s: %s" % (INIT, vm.boot_args))
    return vm


def boot_guest(job, k):
    """c. one boot: the job to the guest, its result line back. Returns
    (started, result or None, error, the VM's times)."""
    line = (json.dumps(job) + "\n").encode()

    def talk(conn, box):
        conn.settimeout(GUEST_WAIT_S)
        conn.sendall(line)
        box["answer"] = spb_guest.Lines(conn).line()

    vm = guest_vm(k)
    started, box, _ = spb_guest.boot_and_talk(vm, talk, timeout=GUEST_WAIT_S)
    err = vm.error or box.get("error")
    times = dict(vm.t)
    if not box.get("answer"):
        err = err or "no answer from the guest"
        tail = vm.fc_log(6)
        if tail:
            err = "%s; firecracker: %s" % (err, " | ".join(tail)[:300])
    vm.destroy()
    try:
        res = json.loads(box["answer"]) if box.get("answer") else None
    except ValueError:
        res, err = None, "the guest's answer is not JSON: %r" % box.get("answer", "")[:200]
    return started, res, err, times


def run(a, k):
    env = read_kms_env()
    r = {"env": {n: bool(env.get(n)) for n in NEEDED}}
    missing = [n for n in NEEDED if not env.get(n)]
    if missing:
        k.say("%s: kms.env lacks %s (spb_kms_aws.py up --keys ecdh-spike writes it)" % (STEP, ", ".join(missing)))
        r["error"] = "kms.env lacks " + ", ".join(missing)
        k.record(STEP, r)
        return
    r["pcr16_policy"] = env["PCR16"]
    r["pcr16_text_is_policys"] = spb_guest.measure(env["PCR16_TEXT"].encode()) == env["PCR16"].lower()
    work = tempfile.mkdtemp(prefix="spb-ecdh-", dir=WORK)
    try:
        sandbox = "spike-ecdh-" + os.urandom(4).hex()
        tool(["issuer", "-issuer", env["ISSUER"], "-sandbox", sandbox, "-out", work])
        with open(os.path.join(work, "jwks.json"), "rb") as f:
            jwks = f.read()
        with open(os.path.join(work, "token")) as f:
            token = f.read().strip()
        r["publish"] = publish_jwks(env, jwks, k.say)
        sdk = json.loads(tool(["sdk", "-public-key", env["ECDH_PUBLIC_KEY"]]))
        r["sdk"] = {"z_sha256": sdk.get("z_sha256"), "z_len": sdk.get("z_len")}
        if not r["publish"]["ok"]:
            r["guest"] = {"skipped": "the step's JWKS is not public: STS could not check its token"}
            k.record(STEP, r)
            return
        nonce = os.urandom(32)
        job = {"region": env["REGION"], "role_arn": env["ROLE_ARN"], "session": sandbox, "token": token,
               "pcr16_text": env["PCR16_TEXT"], "nonce": base64.b64encode(nonce).decode(),
               "ecdh": {"key_arn": env["ECDH_KEY_ARN"], "public_key": sdk.get("public_key")},
               "rsa": {"key_arn": env["RSA_KEY_ARN"], "ciphertext": env["RSA_CIPHERTEXT"]}}
        k.say("%s: booting the spike guest (AerolVM's guest kernel, confidential mode)" % STEP)
        start_ms = time.time() * 1000
        started, res, err, times = boot_guest(job, k)
        job["token"] = None
        g = {"started": started, "error": err, "t": times}
        if res:
            doc = res.pop("doc", None)
            g.update(res)
            if doc:
                v = spb_guest.checked_doc(doc, STEP)
                c = spb_guest.doc_checks(v, nonce, start_ms, time.time() * 1000)
                pcr16 = (v.get("pcrs_full") or {}).get("16") or ""
                c["pcr16_is_policys"] = pcr16.lower() == env["PCR16"].lower()
                g["doc"] = {"checks": c, "pcr16": pcr16, "pcr0": (v.get("pcrs_full") or {}).get("0")}
        g["rsa_plaintext_matches"] = bool((g.get("rsa") or {}).get("sha256")) and g["rsa"]["sha256"] == env["RSA_PLAINTEXT_SHA256"]
        r["guest"] = g
        k.record(STEP, r)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verdict(r):
    """The go: the DeriveSharedSecret legs and the document. The RSA leg is
    reported by finding_rsa, apart from the go."""
    if not r:
        return False, "no result"
    if r.get("error"):
        return False, r["error"]
    pub = r.get("publish") or {}
    g = r.get("guest") or {}
    sdk = r.get("sdk") or {}
    e, p, s = g.get("ecdh") or {}, g.get("ecdh_no_recipient") or {}, g.get("sts") or {}
    checks = (g.get("doc") or {}).get("checks") or {}
    z_same = bool(e.get("sha256")) and e.get("sha256") == sdk.get("z_sha256") and e.get("len") == 32 == sdk.get("z_len")
    refused = not p.get("ok") and p.get("code") == DENIED
    ok = (bool(pub.get("ok")) and bool(r.get("pcr16_text_is_policys")) and bool(g.get("started")) and not g.get("error")
          and bool(s.get("ok")) and bool(e.get("ok")) and bool(e.get("key_id_matches")) and not e.get("secret_in_answer")
          and z_same and refused and bool(checks) and all(checks.values()))
    return ok, ("issuer public %s; guest booted %s%s; STS %s (%s ms); DeriveSharedSecret with a Recipient: opened %s, "
                "Z equals the SDK's %s (%s bytes), plain SharedSecret in the answer %s, key %s (%s ms); "
                "without a Recipient: %s (want %s); document: %s"
                % (pub.get("ok"), g.get("started"), "" if not g.get("error") else " (%s)" % str(g["error"])[:200],
                   s.get("ok"), s.get("ms"), e.get("ok"), z_same, e.get("len"), bool(e.get("secret_in_answer")),
                   bool(e.get("key_id_matches")), e.get("ms"),
                   "refused %s" % p.get("code") if not p.get("ok") else "ANSWERED", DENIED,
                   ", ".join("%s %s" % (n, "yes" if v else "NO") for n, v in checks.items()) or "none"))


def finding_rsa(r):
    """The fallback's answer, for the record: Decrypt with
    RSAES_OAEP_SHA_256 and a Recipient on the RSA_3072 key."""
    g = (r or {}).get("guest") or {}
    x = g.get("rsa") or {}
    if not x:
        return "not tried"
    if x.get("ok"):
        return ("works: KMS answered CiphertextForRecipient, opened %s, plaintext matches %s, plain Plaintext in the answer %s (%s ms)"
                % (x.get("ok"), g.get("rsa_plaintext_matches"), bool(x.get("secret_in_answer")), x.get("ms")))
    return "does not work: %s %s" % (x.get("code") or "", (x.get("error") or "")[:200])
