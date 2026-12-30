#!/usr/bin/env python3
"""oidc_root.py: the lab check behind the managed EKS stack's sandbox
issuer (packaging/eks/aerolvm-eks.yaml, SandboxCloudIdentity; Phase 6
item 3). It runs on the operator's machine and makes no machine.

    oidc_root.py [--dry-run] run --run R --region REG
    oidc_root.py [--dry-run] down --run R --region REG

The stack keeps the sandboxes' issuer in an S3 bucket of the customer's
account (https://<bucket>.s3.<region>.amazonaws.com). It puts the two
documents there first (IssuerSeed), then makes the IAM OIDC provider with
no thumbprint, and the gateways write the real JWKS once the cell links.
This run does the same steps in the same order, with a bucket of its own,
and checks each with AWS itself:

  seed      the bucket as the stack makes it: ACLs off, a policy that lets
            anyone read the two documents only, over TLS 1.2 or later, and
            denies every write and delete of an object to all but the
            writers. The stack names its three roles; this run names its
            own principal (a role session's role, with its path), so every
            write below also proves S3 matches it. The
            two documents go up as IssuerSeed writes them: sandboxd's
            discovery document, byte for byte (spb_kms_aws.discovery), and
            a JWKS with no key, each with If-None-Match "*".
  no-overwrite
            a second such write is refused (412 PreconditionFailed): the
            seed never writes over a document.
  provider  IAM makes the issuer's provider with no thumbprint while the
            JWKS has no key, as the stack's SandboxIssuerProvider does.
  sts       the gateways' write: a JWKS with the run's own RSA key, over
            the seed's. A token of the issuer (RS256, aud
            sts.amazonaws.com, sub operator:role:oidc-root, as
            internal/cloudidentity writes one) becomes the role
            aerol-itest-oidc-R, which only such a token may assume and
            which has no rights (AssumeRoleWithWebIdentity).
  controls  the same token signed by another key, and one for another
            audience, are refused: STS checked the token against the JWKS.

The bucket is aerol-itest-issuer-R; the role and the provider are tagged
owner=aerolvm-p6i1, aerol:run=R, itest=true, and so is the bucket, right
after it is made. run removes them all at the end, also after a failure or
a stop (Ctrl-C, TERM, HUP), and down does the same (any number of times;
it leaves alone a piece tagged for another run). The bucket goes last, and
only once AWS says the role and the provider are gone: its name is the
issuer they trust, and anyone could make a bucket of that name again. A
bucket of the run's name with no tags (a run stopped between making and
tagging it) is removed only if AWS says it was made in the last 24 hours.
Then down asks AWS for each piece again, and passes only when none is
there. Nothing secret is printed: not the token, not the role's
credentials, and not the account (the role and session names only).

It needs a boto3 that knows S3's conditional writes (IfNoneMatch; 1.35 or
later). With --dry-run it imports nothing from boto3 and calls nothing: it
prints each call it would make ("dry-run: <service>.<operation> <JSON>")
with placeholder answers. The key and the tokens are still made (openssl),
so the local half runs for real.

Exit: 0 all checks passed and nothing is left; 1 a check failed or a piece
is left; 2 a bad argument, or an account that cannot hold a public issuer.
"""
import argparse
import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spb_kms_aws import (DRY_ACCOUNT, GONE, REGION_RE, RUN_RE, code_of,  # noqa: E402
                         discovery, retry)

OWNER = "aerolvm-p6i1"
AUDIENCE = "sts.amazonaws.com"
SUBJECT = "operator:role:oidc-root"
DOCS = (".well-known/openid-configuration", ".well-known/jwks.json")
EMPTY_JWKS = '{"keys":[]}'
# IAM and STS take a few seconds to know a provider and a role just made.
STS_RETRY = {"InvalidIdentityToken", "AccessDenied", "IDPCommunicationError", "IDPRejectedClaim"}
# An untagged bucket of the run's name is the run's own only if it is this
# new: a run lasts minutes, and down follows it the same day.
UNTAGGED_MAX_AGE = 24 * 3600


def say(msg):
    print("oidc_root: " + msg, flush=True)


def names(run, region):
    bucket = "aerol-itest-issuer-" + run
    host = "%s.s3.%s.amazonaws.com" % (bucket, region)
    return {"bucket": bucket, "host": host, "issuer": "https://" + host, "role": "aerol-itest-oidc-" + run}


def tags(run):
    return [{"Key": "owner", "Value": OWNER}, {"Key": "aerol:run", "Value": run}, {"Key": "itest", "Value": "true"}]


def tagged_for(got, run):
    return {t.get("Key"): t.get("Value") for t in got or []}.get("aerol:run") == run


def bucket_policy(bucket, writer):
    """The stack's IssuerBucketPolicy: anyone may read the two documents,
    and nothing else, over TLS 1.2 or later; only the writers may put an
    object, and only the installer may delete one. The stack names two
    writer roles and its installer's role there; this run is all three,
    its own principal (principal_arn)."""
    whole = ["arn:aws:s3:::" + bucket, "arn:aws:s3:::%s/*" % bucket]
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AnyoneReadsTheTwoIssuerDocuments", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": ["arn:aws:s3:::%s/%s" % (bucket, d) for d in DOCS]},
        {"Sid": "OnlyTls", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": whole,
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Sid": "OnlyTls12OrLater", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": whole,
         "Condition": {"NumericLessThan": {"s3:TlsVersion": "1.2"}}},
        {"Sid": "OnlyTheIssuerRolesWrite", "Effect": "Deny", "Principal": "*",
         "Action": ["s3:PutObject", "s3:ReplicateObject"],
         "Resource": "arn:aws:s3:::%s/*" % bucket,
         "Condition": {"ArnNotEquals": {"aws:PrincipalArn": [writer]}}},
        {"Sid": "OnlyTheInstallerDeletes", "Effect": "Deny", "Principal": "*",
         "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:ReplicateDelete"],
         "Resource": "arn:aws:s3:::%s/*" % bucket,
         "Condition": {"ArnNotEquals": {"aws:PrincipalArn": [writer]}}}]}


def principal_arn(aws, caller):
    """The caller as S3 matches aws:PrincipalArn: for a role session, the
    role's ARN with its path (which the session's ARN does not carry), so
    IAM is asked; for a user or the root, its own ARN."""
    resource = caller.split(":", 5)[5] if caller.count(":") >= 5 else ""
    if resource.startswith("assumed-role/"):
        return aws.call("iam", "get_role", RoleName=resource.split("/")[1])["Role"]["Arn"]
    if not resource:
        raise ValueError("STS named no caller ARN")
    return caller


def trust_policy(provider_arn, host):
    """Only a token of this issuer, for STS, with the run's subject."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "TokenOfThisIssuer", "Effect": "Allow", "Principal": {"Federated": provider_arn},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {host + ":aud": AUDIENCE, host + ":sub": SUBJECT}}}]}


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Key:
    """An RSA key of the run's own, made and used with openssl."""

    def __init__(self, work, name):
        self.path = os.path.join(work, name + ".pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", self.path], check=True, capture_output=True)
        os.chmod(self.path, 0o600)
        mod = subprocess.run(["openssl", "rsa", "-in", self.path, "-noout", "-modulus"], check=True,
                             capture_output=True, text=True).stdout.strip().split("=", 1)[1]
        self.n = bytes.fromhex(mod)
        self.kid = hashlib.sha256(self.n).hexdigest()[:16]

    def jwks(self):
        return json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": self.kid,
                                     "n": b64url(self.n), "e": "AQAB"}]}, separators=(",", ":"))

    def token(self, issuer, aud, kid=None):
        now = int(time.time())
        head = {"alg": "RS256", "typ": "JWT", "kid": kid or self.kid}
        claims = {"iss": issuer, "sub": SUBJECT, "aud": aud, "iat": now, "nbf": now - 60, "exp": now + 900,
                  "jti": os.urandom(8).hex()}
        signing = (b64url(json.dumps(head, separators=(",", ":")).encode()) + "." +
                   b64url(json.dumps(claims, separators=(",", ":")).encode()))
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.path], input=signing.encode(),
                             check=True, capture_output=True).stdout
        return signing + "." + b64url(sig)


class AWS:
    """The calls, made with boto3, or printed with --dry-run."""

    def __init__(self, region, run, dry):
        self.region, self.run, self.dry = region, run, dry
        self.clients = {}
        # Calls by service, for the run's real cost (only S3's are billed).
        self.counts = {}
        # A dry run's documents, so its second conditional write is refused.
        self.dry_docs = set()

    def client(self, svc):
        if svc not in self.clients:
            import boto3  # only for a real run
            kw = {"region_name": self.region}
            if svc == "sts":
                import botocore
                import botocore.config
                # AssumeRoleWithWebIdentity takes no credential: the token
                # is the only proof, as for a sandbox.
                kw["config"] = botocore.config.Config(signature_version=botocore.UNSIGNED)
            self.clients[svc] = boto3.client(svc, **kw)
        return self.clients[svc]

    def call(self, svc, op, **kw):
        self.counts[svc] = self.counts.get(svc, 0) + 1
        if self.dry:
            shown = {k: ("<token>" if k == "WebIdentityToken" else v) for k, v in kw.items()}
            print("dry-run: %s.%s %s" % (svc, op, json.dumps(shown, sort_keys=True)), flush=True)
            return self.dry_answer(svc, op, kw)
        if svc == "sts" and op == "get_caller_identity":
            import boto3
            return boto3.client("sts", region_name=self.region).get_caller_identity()
        return getattr(self.client(svc), op)(**kw)

    def dry_answer(self, svc, op, kw):
        n = names(self.run, self.region)
        if op == "assume_role_with_web_identity" and kw.get("RoleSessionName", "").startswith("control-"):
            raise DryRefused("InvalidIdentityToken")
        if (svc, op) == ("s3", "put_object") and kw.get("IfNoneMatch") == "*":
            if kw["Key"] in self.dry_docs:
                raise DryRefused("PreconditionFailed")
            self.dry_docs.add(kw["Key"])
        arn = "arn:aws:iam::%s:oidc-provider/%s" % (DRY_ACCOUNT, kw.get("Url", "https://" + n["host"])[len("https://"):])
        return {
            ("sts", "get_caller_identity"): {"Account": DRY_ACCOUNT, "Arn": "arn:aws:iam::%s:user/dry-run" % DRY_ACCOUNT},
            ("s3control", "get_public_access_block"): {"PublicAccessBlockConfiguration": {}},
            ("iam", "create_open_id_connect_provider"): {"OpenIDConnectProviderArn": arn},
            ("iam", "get_open_id_connect_provider"): {"Url": n["host"], "Tags": tags(self.run)},
            ("iam", "create_role"): {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (DRY_ACCOUNT, n["role"])}},
            ("iam", "get_role"): {"Role": {"Tags": tags(self.run)}},
            ("s3", "get_bucket_tagging"): {"TagSet": tags(self.run)},
            ("s3", "list_buckets"): {"Buckets": []},
            ("sts", "assume_role_with_web_identity"): {
                "AssumedRoleUser": {"Arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (DRY_ACCOUNT, n["role"], kw.get("RoleSessionName"))},
                "Credentials": {"AccessKeyId": "dry", "SecretAccessKey": "dry", "SessionToken": "dry"}},
        }.get((svc, op), {})


class DryRefused(Exception):
    """A dry run's refusal: what the control tokens and the second
    conditional write get."""

    def __init__(self, code):
        Exception.__init__(self, code)
        self.response = {"Error": {"Code": code, "Message": "dry run"}}


def message_of(e):
    r = getattr(e, "response", None) or {}
    return str((r.get("Error") or {}).get("Message") or e)[:200]


def provider_arn(account, host):
    return "arn:aws:iam::%s:oidc-provider/%s" % (account, host)


def run_checks(aws, a, account, caller, work):
    n = names(a.run, a.region)
    results = {}
    writer = principal_arn(aws, caller)
    # seed: the bucket, tagged at once, as the stack makes it, then the two
    # documents as IssuerSeed writes them.
    kw = {"Bucket": n["bucket"], "ObjectOwnership": "BucketOwnerEnforced"}
    if a.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": a.region}
    try:
        aws.call("s3", "create_bucket", **kw)
    except Exception as e:
        if code_of(e) != "BucketAlreadyOwnedByYou":
            raise
    owner = {"Bucket": n["bucket"], "ExpectedBucketOwner": account}
    aws.call("s3", "put_bucket_tagging", Tagging={"TagSet": tags(a.run)}, **owner)
    aws.call("s3", "put_public_access_block", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}, **owner)
    retry(lambda: aws.call("s3", "put_bucket_policy", Policy=json.dumps(bucket_policy(n["bucket"], writer)), **owner),
          {"AccessDenied"}, tries=6)
    seed = ((DOCS[0], discovery(n["issuer"]), "max-age=300"), (DOCS[1], EMPTY_JWKS, "no-store"))
    for doc, body, cache in seed:
        aws.call("s3", "put_object", Key=doc, Body=body, ContentType="application/json", CacheControl=cache,
                 IfNoneMatch="*", **owner)
    results["seed"] = (True, "the two documents went up with If-None-Match")
    say("seed: %s" % results["seed"][1])
    try:
        aws.call("s3", "put_object", Key=DOCS[1], Body=EMPTY_JWKS, ContentType="application/json", CacheControl="no-store",
                 IfNoneMatch="*", **owner)
        results["no-overwrite"] = (False, "S3 took a second conditional write of the JWKS")
    except Exception as e:
        if code_of(e) not in ("PreconditionFailed", "412"):
            raise
        results["no-overwrite"] = (True, "S3 refused a second conditional write: %s" % code_of(e))
    say("no-overwrite: %s" % results["no-overwrite"][1])

    # provider: no thumbprint, while the JWKS has no key.
    arn = None
    try:
        arn = retry(lambda: aws.call("iam", "create_open_id_connect_provider", Url=n["issuer"], ClientIDList=[AUDIENCE],
                                     Tags=tags(a.run))["OpenIDConnectProviderArn"],
                    {"OpenIdIdpCommunicationError"}, tries=6)
        results["provider"] = (True, "IAM made the issuer's provider with no thumbprint, the JWKS holding no key")
    except Exception as e:
        results["provider"] = (False, "IAM refused the provider: %s %s" % (code_of(e), message_of(e)))
    say("provider: %s" % results["provider"][1])
    if arn is None:
        return results

    # sts: the gateways' JWKS, the role, and the token.
    key, other = Key(work, "issuer"), Key(work, "other")
    aws.call("s3", "put_object", Key=DOCS[1], Body=key.jwks(), ContentType="application/json", CacheControl="max-age=300", **owner)
    try:
        aws.call("iam", "create_role", RoleName=n["role"], AssumeRolePolicyDocument=json.dumps(trust_policy(arn, n["host"])),
                 MaxSessionDuration=3600, Tags=tags(a.run))
    except Exception as e:
        if code_of(e) != "EntityAlreadyExists":
            raise
    role_arn = "arn:aws:iam::%s:role/%s" % (account, n["role"])

    def assume(token, session):
        return aws.call("sts", "assume_role_with_web_identity", RoleArn=role_arn, RoleSessionName=session,
                        WebIdentityToken=token, DurationSeconds=900)

    try:
        got = retry(lambda: assume(key.token(n["issuer"], AUDIENCE), "oidc-root-" + a.run), STS_RETRY, tries=12)
        who = got["AssumedRoleUser"]["Arn"].split(":assumed-role/", 1)[-1]
        results["sts"] = (True, "STS took the token: assumed-role %s" % who)
    except Exception as e:
        results["sts"] = (False, "STS refused the token: %s %s" % (code_of(e), message_of(e)))
    say("sts: %s" % results["sts"][1])

    # controls: another key (its kid is the run key's, so STS must check
    # the signature), and another audience.
    for name, token in (("other-key", other.token(n["issuer"], AUDIENCE, kid=key.kid)),
                        ("other-audience", key.token(n["issuer"], "aerolvm-itest"))):
        try:
            assume(token, "control-" + name)
            results[name] = (False, "STS took it")
        except Exception as e:
            results[name] = (code_of(e) in ("InvalidIdentityToken", "AccessDenied"), "refused: %s" % code_of(e))
        say("control %s: %s" % (name, results[name][1]))
    return results


def down(aws, a, account):
    """Remove the run's pieces; True when none is left."""
    n = names(a.run, a.region)
    left = []
    arn = provider_arn(account, n["host"])
    owner = {"Bucket": n["bucket"], "ExpectedBucketOwner": account}

    def tagged(fn, what):
        try:
            if tagged_for(fn(), a.run):
                return True
            left.append(what + " (tagged for another run, left alone)")
        except Exception as e:
            if code_of(e) not in GONE:
                left.append("%s: %s" % (what, code_of(e)))
        return False

    def still_there(what, fn):
        """AWS's own answer: False only when it says the piece is gone."""
        if aws.dry:
            return False
        try:
            fn()
        except Exception as e:
            if code_of(e) in GONE:
                return False
            if not any(x.startswith(what) for x in left):
                left.append("%s: %s" % (what, code_of(e)))
            return True
        if not any(x.startswith(what) for x in left):
            left.append(what + " is still there")
        return True

    for what, fn, gone in (
            ("role " + n["role"], lambda: aws.call("iam", "get_role", RoleName=n["role"])["Role"].get("Tags"),
             lambda: aws.call("iam", "delete_role", RoleName=n["role"])),
            ("provider " + n["host"], lambda: aws.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=arn).get("Tags"),
             lambda: aws.call("iam", "delete_open_id_connect_provider", OpenIDConnectProviderArn=arn))):
        if tagged(fn, what):
            try:
                gone()
            except Exception as e:
                if code_of(e) not in GONE:
                    left.append("%s: %s" % (what, code_of(e)))
    # Ask AWS again: the bucket's name is the issuer the role and the
    # provider trust, so it goes only once AWS says both are gone.
    trusting = [still_there("role " + n["role"], lambda: aws.call("iam", "get_role", RoleName=n["role"])),
                still_there("provider " + n["host"], lambda: aws.call("iam", "get_open_id_connect_provider",
                                                                       OpenIDConnectProviderArn=arn))]
    if any(trusting):
        left.append("bucket %s (kept: a role or a provider that trusts its name is still there)" % n["bucket"])
    elif ours_bucket(aws, a, n, owner, left):
        # The policy lets only the run's own principal delete a document,
        # and down may run as another: the policy goes first, as an
        # account admin's break-glass would.
        aws.call("s3", "delete_bucket_policy", **owner)
        for doc in DOCS:
            aws.call("s3", "delete_object", Key=doc, **owner)
        aws.call("s3", "delete_bucket", **owner)
    if not any(x.startswith("bucket ") for x in left):
        still_there("bucket " + n["bucket"], lambda: aws.call("s3", "head_bucket", **owner))
    for x in left:
        say("LEFT " + x)
    return not left


def ours_bucket(aws, a, n, owner, left):
    """The run's bucket: tagged for the run, or, with no tags at all (a run
    stopped between making and tagging it), made in the last 24 hours."""
    what = "bucket " + n["bucket"]
    try:
        got = aws.call("s3", "get_bucket_tagging", **owner).get("TagSet")
    except Exception as e:
        if code_of(e) in ("NoSuchBucket", "404", "NotFound"):
            return False
        if code_of(e) not in ("NoSuchTagSet", "NoSuchTagSetError"):
            left.append("%s: %s" % (what, code_of(e)))
            return False
        made = [b.get("CreationDate") for b in aws.call("s3", "list_buckets", Prefix=n["bucket"]).get("Buckets") or []
                if b.get("Name") == n["bucket"]]
        if made and made[0] is not None and time.time() - made[0].timestamp() < UNTAGGED_MAX_AGE:
            say("bucket %s has no tags; it was made %d minutes ago, so it is this run's" %
                (n["bucket"], (time.time() - made[0].timestamp()) // 60))
            return True
        left.append(what + " (no tags, and not made in the last 24 hours: left alone)")
        return False
    if tagged_for(got, a.run):
        return True
    left.append(what + " (tagged for another run, left alone)")
    return False


def stopped(signum, _frame):
    raise KeyboardInterrupt("signal %d" % signum)


def main(argv=None):
    ap = argparse.ArgumentParser(description="the lab check behind the managed EKS stack's sandbox issuer")
    ap.add_argument("--dry-run", dest="dry_main", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "down"):
        p = sub.add_parser(name)
        p.add_argument("--run", required=True)
        p.add_argument("--region", required=True)
        p.add_argument("--dry-run", dest="dry_sub", action="store_true")
    a = ap.parse_args(argv)
    if not RUN_RE.match(a.run):
        print("oidc_root.py: --run must match %s (it names a bucket)" % RUN_RE.pattern, file=sys.stderr)
        return 2
    if not REGION_RE.match(a.region):
        print("oidc_root.py: --region %r is not a region name" % a.region, file=sys.stderr)
        return 2
    aws = AWS(a.region, a.run, a.dry_main or a.dry_sub)
    say("COST: an S3 bucket for a few minutes, a few S3 requests, and IAM and STS calls (no charge): under one cent")
    ident = aws.call("sts", "get_caller_identity")
    account = ident["Account"]
    if a.cmd == "down":
        return 0 if down(aws, a, account) else 1
    # The account's own Block Public Access wins over the bucket's, as the
    # stack's input check says.
    try:
        block = aws.call("s3control", "get_public_access_block", AccountId=account).get("PublicAccessBlockConfiguration") or {}
    except Exception as e:
        if code_of(e) not in GONE:
            raise
        block = {}
    if block.get("BlockPublicPolicy") or block.get("RestrictPublicBuckets"):
        print("oidc_root.py: the account's S3 Block Public Access forbids the public bucket policy STS needs to read "
              "the issuer documents. Nothing was made.", file=sys.stderr)
        return 2
    results, err = {}, None
    # A stop (Ctrl-C, kill, a closed terminal) must still remove what was
    # made: TERM and HUP become the same interrupt as Ctrl-C.
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stopped)
    with tempfile.TemporaryDirectory() as work:
        try:
            results = run_checks(aws, a, account, ident.get("Arn") or "", work)
        except Exception as e:  # still remove what was made
            err = "%s %s" % (code_of(e), message_of(e))
            say("FAILED: %s" % err)
        except KeyboardInterrupt as e:
            err = "stopped (%s)" % (str(e) or "interrupt")
            say("STOPPED: %s; removing what was made" % err)
        clean = down(aws, a, account)
    passed = err is None and clean and all(ok for ok, _ in results.values()) and len(results) == 6
    say("RESULT %s: %s" % ("PASS" if passed else "FAIL",
                           ", ".join("%s %s" % (k, "ok" if ok else "NO") for k, (ok, _) in results.items()) or "no check ran"))
    say("CALLS: %s (only the S3 requests are billed)" % ", ".join(
        "%s %d" % (svc, n) for svc, n in sorted(aws.counts.items())))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
