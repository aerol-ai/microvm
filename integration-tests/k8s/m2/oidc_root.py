#!/usr/bin/env python3
"""oidc_root.py: the lab check behind the managed EKS stack's sandbox
issuer provider (Phase 6 item 3; P6i1 design, question 2). It runs on the
operator's machine and makes no machine.

    oidc_root.py [--dry-run] run --run R --region REG
    oidc_root.py [--dry-run] down --run R --region REG

The stack makes an AWS::IAM::OIDCProvider for the cell's issuer https://D
when the stack is made. D serves nothing then: its DNS records and its
certificate come later. Without a thumbprint, IAM connects to the issuer
as it makes the provider, and refuses one it cannot read (InvalidInput;
spb_kms_aws.py met that). So the stack would give IAM a placeholder
thumbprint, and rely on AWS checking an issuer whose certificate chains to
a public root against its own list of trusted root CAs, not against the
thumbprint. This run checks both halves, with STS itself:

  unborn   IAM makes a provider with a placeholder thumbprint for a host
           that does not resolve (aerol-itest-unborn-R.invalid). It is
           removed at once.
  early    an S3 bucket aerol-itest-issuer-R is the issuer
           (https://<bucket>.s3.<region>.amazonaws.com, no path; its
           certificate chains to a public root, as D's does). Its
           provider, with a placeholder thumbprint, is made before the
           issuer serves its two documents.
  sts      the documents go up: sandboxd's discovery document, byte for
           byte (spb_kms_aws.discovery), and a JWKS with the run's own RSA
           key. A token of the issuer (RS256, aud sts.amazonaws.com, sub
           operator:role:oidc-root, as internal/cloudidentity writes one)
           becomes the role aerol-itest-oidc-R, which only such a token may
           assume and which has no rights (AssumeRoleWithWebIdentity). The
           provider still holds the placeholder afterwards.
  controls the same token signed by another key, and one for another
           audience, are refused: STS checked the token against the JWKS.

Every piece is named for the run and tagged owner=aerolvm-p6i1,
aerol:run=R, itest=true. run removes them all at the end, also after a
failure or a stop (Ctrl-C, TERM, HUP), and down does the same (any number
of times; it leaves alone a piece tagged for another run). Both then ask
AWS for each piece again, and pass only when none is there. The bucket
goes last: its name is the
issuer the role trusts, and anyone could make a bucket of that name again.
Nothing secret is printed: not the token, not the role's credentials, and
not the account (the role and session names only).

With --dry-run it imports nothing from boto3 and calls nothing: it prints
each call it would make ("dry-run: <service>.<operation> <JSON>") with
placeholder answers. The key and the tokens are still made (openssl), so
the local half runs for real.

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
from spb_kms_aws import (DRY_ACCOUNT, GONE, REGION_RE, RUN_RE, bucket_policy,  # noqa: E402
                         code_of, discovery, retry)

OWNER = "aerolvm-p6i1"
AUDIENCE = "sts.amazonaws.com"
SUBJECT = "operator:role:oidc-root"
# Any 40 hex digits: the stack cannot know D's certificate when it is made.
PLACEHOLDER_THUMBPRINT = "0" * 40
DOCS = (".well-known/openid-configuration", ".well-known/jwks.json")
# IAM and STS take a few seconds to know a provider and a role just made.
STS_RETRY = {"InvalidIdentityToken", "AccessDenied", "IDPCommunicationError", "IDPRejectedClaim"}


def say(msg):
    print("oidc_root: " + msg, flush=True)


def names(run, region):
    bucket = "aerol-itest-issuer-" + run
    host = "%s.s3.%s.amazonaws.com" % (bucket, region)
    return {"bucket": bucket, "host": host, "issuer": "https://" + host,
            "unborn_host": "aerol-itest-unborn-%s.invalid" % run,
            "role": "aerol-itest-oidc-" + run}


def tags(run):
    return [{"Key": "owner", "Value": OWNER}, {"Key": "aerol:run", "Value": run}, {"Key": "itest", "Value": "true"}]


def tagged_for(got, run):
    return {t.get("Key"): t.get("Value") for t in got or []}.get("aerol:run") == run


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
            raise DryRefused()
        arn = "arn:aws:iam::%s:oidc-provider/%s" % (DRY_ACCOUNT, kw.get("Url", "https://" + n["host"])[len("https://"):])
        return {
            ("sts", "get_caller_identity"): {"Account": DRY_ACCOUNT},
            ("s3control", "get_public_access_block"): {"PublicAccessBlockConfiguration": {}},
            ("iam", "create_open_id_connect_provider"): {"OpenIDConnectProviderArn": arn},
            ("iam", "get_open_id_connect_provider"): {"Url": n["host"], "ThumbprintList": [PLACEHOLDER_THUMBPRINT],
                                                      "Tags": tags(self.run)},
            ("iam", "create_role"): {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (DRY_ACCOUNT, n["role"])}},
            ("iam", "get_role"): {"Role": {"Tags": tags(self.run)}},
            ("s3", "get_bucket_tagging"): {"TagSet": tags(self.run)},
            ("sts", "assume_role_with_web_identity"): {
                "AssumedRoleUser": {"Arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (DRY_ACCOUNT, n["role"], kw.get("RoleSessionName"))},
                "Credentials": {"AccessKeyId": "dry", "SecretAccessKey": "dry", "SessionToken": "dry"}},
        }.get((svc, op), {})


class DryRefused(Exception):
    """A dry run's STS refusal: what the control tokens get."""
    response = {"Error": {"Code": "InvalidIdentityToken", "Message": "dry run"}}


def message_of(e):
    r = getattr(e, "response", None) or {}
    return str((r.get("Error") or {}).get("Message") or e)[:200]


def provider_arn(account, host):
    return "arn:aws:iam::%s:oidc-provider/%s" % (account, host)


def make_provider(aws, url, run):
    return aws.call("iam", "create_open_id_connect_provider", Url=url, ClientIDList=[AUDIENCE],
                    ThumbprintList=[PLACEHOLDER_THUMBPRINT], Tags=tags(run))["OpenIDConnectProviderArn"]


def run_checks(aws, a, account, work):
    n = names(a.run, a.region)
    results = {}
    # unborn: no DNS, no certificate.
    try:
        arn = make_provider(aws, "https://" + n["unborn_host"], a.run)
        results["unborn"] = (True, "IAM made the provider for a host that does not resolve")
        aws.call("iam", "delete_open_id_connect_provider", OpenIDConnectProviderArn=arn)
    except Exception as e:
        results["unborn"] = (False, "IAM refused: %s %s" % (code_of(e), message_of(e)))
    say("unborn: %s" % results["unborn"][1])

    # early: the bucket and its policy, and the provider before the documents.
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
    retry(lambda: aws.call("s3", "put_bucket_policy", Policy=json.dumps(bucket_policy(n["bucket"])), **owner),
          {"AccessDenied"}, tries=6)
    arn = None
    try:
        arn = make_provider(aws, n["issuer"], a.run)
        results["early"] = (True, "IAM made the issuer's provider before the issuer served its documents")
    except Exception as e:
        results["early"] = (False, "IAM refused before the documents: %s %s" % (code_of(e), message_of(e)))
    say("early: %s" % results["early"][1])

    # sts: the documents, the role, and the token.
    key, other = Key(work, "issuer"), Key(work, "other")
    for doc, body in zip(DOCS, (discovery(n["issuer"]), key.jwks())):
        aws.call("s3", "put_object", Key=doc, Body=body, ContentType="application/json", CacheControl="no-store", **owner)
    if arn is None:
        # Still check the trusted root, on a provider made after the
        # documents (the fallback's order).
        arn = retry(lambda: make_provider(aws, n["issuer"], a.run), {"InvalidInput", "OpenIdIdpCommunicationError"}, tries=6)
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
    prov = aws.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=arn)
    kept = prov.get("ThumbprintList") == [PLACEHOLDER_THUMBPRINT]
    results["thumbprint"] = (kept, "the provider's thumbprint list is %s" %
                             ("still the placeholder" if kept else "now %s" % prov.get("ThumbprintList")))
    say("thumbprint: %s" % results["thumbprint"][1])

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

    def tagged(fn, what):
        try:
            if tagged_for(fn(), a.run):
                return True
            left.append(what + " (tagged for another run, left alone)")
        except Exception as e:
            if code_of(e) not in GONE:
                left.append("%s: %s" % (what, code_of(e)))
        return False

    if tagged(lambda: aws.call("iam", "get_role", RoleName=n["role"])["Role"].get("Tags"), "role " + n["role"]):
        aws.call("iam", "delete_role", RoleName=n["role"])
    for host in (n["host"], n["unborn_host"]):
        arn = provider_arn(account, host)
        if tagged(lambda: aws.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=arn).get("Tags"),
                  "provider " + host):
            aws.call("iam", "delete_open_id_connect_provider", OpenIDConnectProviderArn=arn)
    owner = {"Bucket": n["bucket"], "ExpectedBucketOwner": account}
    if tagged(lambda: aws.call("s3", "get_bucket_tagging", **owner).get("TagSet"), "bucket " + n["bucket"]):
        for doc in DOCS:
            aws.call("s3", "delete_object", Key=doc, **owner)
        aws.call("s3", "delete_bucket", **owner)
    # Then ask AWS again for each piece: down passes only when AWS says
    # none is there, not when the deletes merely returned.
    for what, fn in (("role " + n["role"], lambda: aws.call("iam", "get_role", RoleName=n["role"])),
                     ("provider " + n["host"], lambda: aws.call("iam", "get_open_id_connect_provider",
                                                                 OpenIDConnectProviderArn=provider_arn(account, n["host"]))),
                     ("provider " + n["unborn_host"], lambda: aws.call(
                         "iam", "get_open_id_connect_provider",
                         OpenIDConnectProviderArn=provider_arn(account, n["unborn_host"]))),
                     ("bucket " + n["bucket"], lambda: aws.call("s3", "head_bucket", **owner))):
        if aws.dry:
            continue
        try:
            fn()
            if not any(x.startswith(what) for x in left):
                left.append(what + " is still there")
        except Exception as e:
            if code_of(e) not in GONE:
                left.append("%s: %s" % (what, code_of(e)))
    for x in left:
        say("LEFT " + x)
    return not left


def stopped(signum, _frame):
    raise KeyboardInterrupt("signal %d" % signum)


def main(argv=None):
    ap = argparse.ArgumentParser(description="the lab check behind the managed EKS stack's sandbox issuer provider")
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
    account = aws.call("sts", "get_caller_identity")["Account"]
    if a.cmd == "down":
        return 0 if down(aws, a, account) else 1
    # The account's own Block Public Access wins over the bucket's.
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
            results = run_checks(aws, a, account, work)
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
