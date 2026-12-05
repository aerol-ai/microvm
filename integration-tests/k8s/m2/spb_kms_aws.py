#!/usr/bin/env python3
"""spb_kms_aws.py: the AWS side of the Nitro live check's "sandboxd-kms"
step (spb_kms.py) and "kms-ecdh-spike" step (spb_ecdh.py). spb.sh runs it
on the operator's machine, never on the Nitro machine: "up" after the
approval gate and before the kit is staged, "down" on every exit.

    spb_kms_aws.py [--dry-run] up --run R --region REG --pcrs PCRS.json --out kms.env
                   [--keys disk|disk-env|ecdh-spike] [--profile sealed|open]
    spb_kms_aws.py [--dry-run] down --run R --region REG [--keys disk|disk-env|ecdh-spike]

--keys says which keys the run has; disk (the default) is the disk key
below (spb-move.sh's). disk-env (sandboxd-kms's) is the disk key and an env
key: an ECC_NIST_P256 KEY_AGREEMENT key (alias alias/aerol-itest-env-R)
that sealed env boxes are sealed to (pkg/envbox; the SDK needs only its
public key). Its policy lets the role DeriveSharedSecret, with ECDH only,
only with a Recipient attestation of the sealed guest the disk key names
(PCR0, PCR17 sealed, PCR19, and no PCR20: made before the hand-off), and
has the disk key's five Denies. up reads
its public key (GetPublicKey) and then asks DeriveSharedSecret itself, with
the operator's own credentials and no attestation: the key policy must
refuse that (AccessDeniedException); an answer means a policy that hands
the env key out, and up fails without printing it. kms.env gets
ENV_KEY_ARN, ENV_PUBLIC_KEY (base64 DER) and ENV_NO_DOCUMENT (the refusal's
code). The env key pins the sealed profile, so disk-env takes no --profile
open. ecdh-spike makes, in place of the disk key, the kms-ecdh-spike
step's two keys: an ECC_NIST_P256 KEY_AGREEMENT key (alias
alias/aerol-itest-ecdh-R) the role may use only for DeriveSharedSecret
with ECDH, and an RSA_3072 ENCRYPT_DECRYPT key (alias
alias/aerol-itest-rsa-R) the role may use only for Decrypt with
RSAES_OAEP_SHA_256 (the sealed env's fallback, tried for the record).
Each only with a Recipient attestation whose PCR16 is the run's spike text
("aerolvm-spike/1 kms-ecdh run=R"), which the spike's guest measures and
locks; and each denies everyone every key-material call that carries no
attestation or another PCR16. That is looser than the disk key's policy:
the spike's guest is not the release's image, so its PCR0 is not known
before the run, and it measures no profile (PCR17) or KMS settings
(PCR19). up then reads the ECC key's public key (GetPublicKey) and has the
RSA key encrypt 32 random bytes (Encrypt, which is no key-material call),
and kms.env gets them: ECDH_KEY_ARN, ECDH_PUBLIC_KEY, RSA_KEY_ARN,
RSA_CIPHERTEXT, RSA_PLAINTEXT_SHA256 (never the bytes), PCR16_TEXT and
PCR16, with ROLE_ARN, ISSUER, REGION and the two links. --profile is for
the disk key only: the spike's keys pin no profile, so up refuses it with
--keys ecdh-spike.

up makes these, each named for the run (and tagged owner=aerolvm-spike,
aerol:run=R, itest=true where AWS takes tags):
  - an S3 bucket aerol-itest-issuer-R, the OIDC issuer the sandboxes'
    tokens name (https://<bucket>.s3.<region>.amazonaws.com, no path). Its
    Block Public Access stays on for ACLs and is off for bucket policies
    only, and its policy lets anyone read .well-known/* and nothing else:
    AWS STS reads the two issuer documents there without a credential.
    When the account's own Block Public Access forbids that, up stops
    before it makes anything;
  - the issuer's two documents, put there first: the discovery document
    sandboxd will serve, byte for byte, and a JWKS with no key. IAM reads
    the discovery document when it creates the provider, and sandboxd,
    which makes the real JWKS, starts on the machine only later;
  - two presigned PUT links (2 hours, Content-Type application/json
    signed) the machine sends sandboxd's two issuer documents to, over
    those two (spb_kms.py publishes them before the first create);
  - an IAM OIDC provider for that URL, client ID sts.amazonaws.com;
  - a role aerol-itest-kms-R that only a token of that issuer with
    aud=sts.amazonaws.com and sub=operator:role:kms (an admin token's
    sandbox with role tag kms, internal/cloudidentity Subject) can assume,
    and only with the sandbox session tag (a released token's);
  - a symmetric KMS key (alias alias/aerol-itest-kms-R) whose policy keeps
    the account root as admin and lets the role GenerateDataKey and
    Decrypt only with a Nitro attestation (a Recipient) whose PCR0 is the
    release's measured guest (pcrs.json), PCR17 the sealed profile,
    PCR19 this key, role, region and issuer, and no PCR20 (a document
    made before the hand-off, by the guest's first program, before the
    sandbox's own code runs; pkg/confidential), and only for the sandbox
    its session tag names, for its disk; and denies everyone every
    key-material call that carries no attestation, another PCR0, PCR17
    or PCR19, or a PCR20 at all.
    --profile open pins the open profile's PCR17 instead (spb-move.sh:
    the two-machine move proof writes a file in the guest and reads it
    back after the move, which a sealed guest refuses). Such a key is
    for that run only: an open guest's host can run commands in it.
It writes kms.env (mode 0600): KEY_ARN, ROLE_ARN, ISSUER, REGION, PCR19,
PROFILE and the two links (PUT_DISCOVERY, PUT_JWKS). The links are
bearer links: they are never printed.

down schedules the deletion of the run's keys (7 days, AWS's minimum) and
removes their aliases, the role, the OIDC provider, every object in the
bucket and the bucket. Each piece already gone is fine, so it can run any
number of times. It touches only what is named for the run, and leaves
alone a piece whose aerol:run tag names another run or is missing. The
bucket goes only once the role is gone: its name is the issuer the role
trusts, and anyone could make a bucket of that name again. Then it checks
each piece is gone; anything left (or refused) exits 1. A key pending
deletion is expected, not left: it is listed as such.

With --dry-run it imports nothing from boto3 and calls nothing: it prints
every call it would make ("dry-run: <service>.<operation> <JSON>"), with
placeholder answers, and up still writes kms.env, with placeholder values,
so the kit can be staged and checked.

Exit: 0 done; 1 something failed or is left (down); 2 a bad argument, or
an account that cannot hold a public issuer.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time

OWNER = "aerolvm-spike"
AUDIENCE = "sts.amazonaws.com"
# The role tag the step allow-lists, and the subject of a token for a
# sandbox an admin token made with it: the owner "" reads "operator"
# (internal/cloudidentity SubjectOwner).
ROLE_TAG = "kms"
SUBJECT = "operator:role:" + ROLE_TAG
# The session tag a released token carries: the sandbox's ID
# (internal/cloudidentity SessionTagSandbox).
SESSION_TAG = "sandbox"
# PCR17 and PCR19's texts (pkg/confidential ProfileMeasure, KMSMeasure).
PROFILE_TEXT = "aerolvm-profile/1 name=%s"
KMS_TEXT = "aerolvm-kms/1 region=%s role=%s key=%s issuer=%s"
# PCR20 is the hand-off (pkg/confidential HandoffPCR). A Nitro attestation
# document lists only the PCRs locked when it was made ("map of all
# locked PCRs at the moment the attestation document was generated",
# aws-nitro-enclaves-nsm-api docs/attestation_process.md). The guest's
# first program leaves PCR20 open through its KMS calls, so its documents
# have no PCR20, and extends and locks it just before the sandbox's agent
# and program start, so every later document has one. Both keys answer
# only a document with no PCR20 (HANDOFF_BEFORE, in the Allow) and deny
# any document with one (HANDOFF_AFTER, in a Deny).
HANDOFF_BEFORE = {"Null": {"kms:RecipientAttestation:PCR20": "true"}}
HANDOFF_AFTER = {"Null": {"kms:RecipientAttestation:PCR20": "false"}}
KEY_WAIT_DAYS = 7
LINK_SECONDS = 2 * 3600
# --keys: the disk key (spb-move.sh), the disk and env keys (sandboxd-kms)
# or the spike's two (kms-ecdh-spike).
KEY_SETS = ("disk", "disk-env", "ecdh-spike")
# The text the spike's guest measures into PCR16, which its keys pin.
SPIKE_TEXT = "aerolvm-spike/1 kms-ecdh run=%s"
# Dry-run placeholders: the account m2_account prints, and a key ID of the
# shape KMS gives.
DRY_ACCOUNT = "111122223333"
DRY_KEY_ID = "00000000-0000-0000-0000-000000000000"
# The env key's (--keys disk-env), so kms.env's two keys differ as
# sandboxd requires.
DRY_ENV_KEY_ID = "00000000-0000-0000-0000-000000000001"
# A dry run's public key: a valid P-256 SubjectPublicKeyInfo (pkg/envbox's
# test vectors' env key), so sandboxd and the seal tool take the kms.env a
# dry run writes.
DRY_PUBLIC_KEY = base64.b64decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==")
# A P-256 SubjectPublicKeyInfo's DER before its 65-byte uncompressed point.
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
# How long up waits for the env key's new policy to refuse a call with no
# attestation (KMS applies a policy change within seconds, at most minutes).
DENY_TRIES, DENY_WAIT_S = 24, 5.0
# Error codes that mean "already gone".
GONE = {"NoSuchEntity", "NotFoundException", "NoSuchBucket", "404", "NotFound",
        "NoSuchPublicAccessBlockConfiguration", "NoSuchTagSet", "NoSuchTagSetError"}

RUN_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
HEX96_RE = re.compile(r"^[0-9a-fA-F]{96}$")


def measure(text):
    """A PCR after one extend from zeros: SHA-384(48 zero bytes ||
    SHA-384(text)), lower-case hex (pkg/confidential MeasuredPCR)."""
    return hashlib.sha384(b"\0" * 48 + hashlib.sha384(text.encode()).digest()).hexdigest()


def names(run, region):
    """Every name up makes, from the run and the region."""
    bucket = "aerol-itest-issuer-" + run
    host = "%s.s3.%s.amazonaws.com" % (bucket, region)
    return {"bucket": bucket, "host": host, "issuer": "https://" + host,
            "role": "aerol-itest-kms-" + run, "alias": "alias/aerol-itest-kms-" + run,
            "ecdh_alias": "alias/aerol-itest-ecdh-" + run, "rsa_alias": "alias/aerol-itest-rsa-" + run,
            "env_alias": "alias/aerol-itest-env-" + run}


def aliases(n, keys):
    """The aliases of the run's keys for --keys."""
    return {"disk": [n["alias"]], "disk-env": [n["alias"], n["env_alias"]]}.get(keys) or [n["ecdh_alias"], n["rsa_alias"]]


def tags(run):
    return [("owner", OWNER), ("aerol:run", run), ("itest", "true")]


def discovery(issuer):
    """sandboxd's discovery document for issuer, byte for byte
    (internal/cloudidentity Discovery, which Go's json.Marshal writes from
    a map: keys sorted, no spaces; a safety test compares the two)."""
    return json.dumps({
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "sandbox", "team", "role"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "issuer": issuer,
        "jwks_uri": issuer + "/.well-known/jwks.json",
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
    }, sort_keys=True, separators=(",", ":"))


# The JWKS up puts before sandboxd's: no key at all, so no token verifies
# against it, whoever signed it.
EMPTY_JWKS = '{"keys":[]}'


def bucket_policy(bucket):
    """Public read of the two issuer documents' folder, nothing else."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "PublicIssuerDocuments", "Effect": "Allow", "Principal": "*",
        "Action": "s3:GetObject", "Resource": "arn:aws:s3:::%s/.well-known/*" % bucket}]}


def trust_policy(provider_arn, host):
    """Only a token of this issuer, for STS, of an admin's kms sandbox, and
    only one that carries the sandbox session tag (and no other tag): a
    server puts it only on a token it released to an attested guest, so a
    token from the plain sign route cannot become this role."""
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "SandboxTokenOfThisIssuer", "Effect": "Allow",
        "Principal": {"Federated": provider_arn},
        "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
        "Condition": {"StringEquals": {host + ":aud": AUDIENCE, host + ":sub": SUBJECT},
                      "StringLike": {"aws:RequestTag/" + SESSION_TAG: "*"},
                      "ForAllValues:StringEquals": {"aws:TagKeys": [SESSION_TAG]}}}]}


# Every KMS call that can hand out the key's material: the five that take
# a Recipient attestation (Decrypt, DeriveSharedSecret, GenerateDataKey,
# GenerateDataKeyPair; GenerateRandom uses no key, so no key policy can
# hold it), the WithoutPlaintext forms GenerateDataKey* also names, and
# ReEncrypt, which moves a ciphertext under a key the caller may hold.
KEY_MATERIAL_ACTIONS = ["kms:Decrypt", "kms:DeriveSharedSecret", "kms:GenerateDataKey*", "kms:ReEncrypt*"]


def deny_key_material(sid, condition):
    """A Deny, for everyone, of every key-material call that condition
    matches."""
    return {"Sid": sid, "Effect": "Deny", "Principal": "*", "Action": KEY_MATERIAL_ACTIONS, "Resource": "*",
            "Condition": condition}


PROFILES = ("sealed", "open")


def key_policy(account, role_arn, pcr0, pcr19, profile="sealed"):
    """The account root as admin (so the key can never lock everyone out),
    and the role's two disk-key calls, only for an attested guest of the
    sealed profile with this KMS text, before the hand-off, and only for
    its own sandbox. Then five Denies, for everyone, of every key-material
    call: one that carries no attestation document (ReEncrypt never carries
    one, so it is refused outright), and one each whose document is not of
    this release's guest image (PCR0), not of the sealed profile (PCR17),
    not set up for this key, role, region and issuer (PCR19), or made after
    the hand-off (it lists PCR20). So no other statement, IAM policy or grant can
    hand the key out in the clear, into an enclave of someone else's image,
    into an open guest whose host can run commands in it, into a guest that
    took its token from another role or issuer, or to the sandbox's own
    code. The role and issuer matter because they are what make a guest's
    token come from a server's release, which checks PCR16 (the image and a
    known agent): a guest of the published image set up for a role of its
    own takes whatever token its host hands it and runs whatever agent its
    host declares, so with a grant of its own a host could put its own
    agent on another sandbox's disk. PCR20 matters because the sandbox's
    own code runs in the same guest, with the same token and the same NSM:
    the guest's first program leaves PCR20 open through its KMS calls and
    extends and locks it before the sandbox's agent and program start, so
    only documents made before that leave PCR20 out (HANDOFF_BEFORE). The
    key answers only before the hand-off; after it, every attestation
    shows PCR20 and KMS refuses. They are separate statements because the conditions of one
    statement must all hold: two conditions in one statement would deny
    only a call that fails both. The admin calls (the policy, the alias,
    the deletion) are not key-material calls, so the root stays the key's
    admin. With profile open, the profile pinned is the open one (a test
    key, spb-move.sh): its Sids name that profile."""
    if profile not in PROFILES:
        raise ValueError("profile %r is not one of %s" % (profile, ", ".join(PROFILES)))
    pinned = measure(PROFILE_TEXT % profile)
    name = profile.capitalize()
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%s:root" % account},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "Attested%sGuestDiskKey" % name, "Effect": "Allow", "Principal": {"AWS": role_arn},
         "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
         "Condition": {
             "StringEqualsIgnoreCase": {
                 "kms:RecipientAttestation:PCR0": pcr0.lower(),
                 "kms:RecipientAttestation:PCR17": pinned,
                 "kms:RecipientAttestation:PCR19": pcr19},
             "Null": HANDOFF_BEFORE["Null"],
             "StringEquals": {
                 "kms:EncryptionContext:" + SESSION_TAG: "${aws:PrincipalTag/%s}" % SESSION_TAG,
                 "kms:EncryptionContext:purpose": "disk"}}},
        deny_key_material("NoKeyMaterialWithoutAttestation", {"Null": {"kms:RecipientAttestation:PCR0": "true"}}),
        deny_key_material("NoKeyMaterialForAnotherImage",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": pcr0.lower()}}),
        deny_key_material("NoKeyMaterialUnless%s" % name,
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR17": pinned}}),
        deny_key_material("NoKeyMaterialForAnotherRoleOrIssuer",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR19": pcr19}}),
        deny_key_material("NoKeyMaterialAfterTheHandoff", HANDOFF_AFTER),
    ]}


def env_key_policy(account, role_arn, pcr0, pcr19):
    """The env key's policy (--keys disk-env): the account root as admin,
    and the role's one call, DeriveSharedSecret with ECDH, only for an
    attested guest of the release's image (PCR0), the sealed profile
    (PCR17), the disk key's KMS text (PCR19) and a document made before
    the hand-off (no PCR20): the guests that open a sealed env are the
    ones the disk key serves, and only sealed ones, whose host cannot run
    commands in them or read their env, and only their first program,
    before the sandbox's own code runs. Then the disk key's five Denies,
    for everyone, of every key-material call: no attestation document,
    another image, another profile, another role or issuer, a document
    made after the hand-off (one that lists PCR20). DeriveSharedSecret
    takes no encryption context, so the key
    cannot name the sandbox the way the disk key does: what binds a box to
    its sandbox is the box's header (the guest checks it at BOOT) and its
    digest in PCR16, which the server's release compares with the
    sandbox's record."""
    sealed = measure(PROFILE_TEXT % "sealed")
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%s:root" % account},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "AttestedSealedGuestEnv", "Effect": "Allow", "Principal": {"AWS": role_arn},
         "Action": "kms:DeriveSharedSecret", "Resource": "*",
         "Condition": {
             "StringEqualsIgnoreCase": {
                 "kms:RecipientAttestation:PCR0": pcr0.lower(),
                 "kms:RecipientAttestation:PCR17": sealed,
                 "kms:RecipientAttestation:PCR19": pcr19},
             "Null": HANDOFF_BEFORE["Null"],
             "StringEquals": {"kms:KeyAgreementAlgorithm": "ECDH"}}},
        deny_key_material("NoKeyMaterialWithoutAttestation", {"Null": {"kms:RecipientAttestation:PCR0": "true"}}),
        deny_key_material("NoKeyMaterialForAnotherImage",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": pcr0.lower()}}),
        deny_key_material("NoKeyMaterialUnlessSealed",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR17": sealed}}),
        deny_key_material("NoKeyMaterialForAnotherRoleOrIssuer",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR19": pcr19}}),
        deny_key_material("NoKeyMaterialAfterTheHandoff", HANDOFF_AFTER),
    ]}


def spike_key_policy(account, role_arn, pcr16, action, condition):
    """A kms-ecdh-spike key's policy: the account root as admin, and the
    role's one call (action, under condition: the algorithm), only with a
    Recipient attestation whose PCR16 is the run's spike text. Then the two
    Denies that do not need the release's image: every key-material call
    with no attestation document, and every one whose document has another
    PCR16. The disk key's PCR0, PCR17 and PCR19 Denies are left out: the
    spike's guest is not the release's image and measures neither a
    profile nor KMS settings (see the module's text)."""
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountRootAdmin", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::%s:root" % account},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "AttestedSpikeGuest", "Effect": "Allow", "Principal": {"AWS": role_arn},
         "Action": action, "Resource": "*",
         "Condition": {"StringEqualsIgnoreCase": {"kms:RecipientAttestation:PCR16": pcr16}, "StringEquals": condition}},
        deny_key_material("NoKeyMaterialWithoutAttestation", {"Null": {"kms:RecipientAttestation:PCR0": "true"}}),
        deny_key_material("NoKeyMaterialForAnotherGuest",
                          {"StringNotEqualsIgnoreCase": {"kms:RecipientAttestation:PCR16": pcr16}}),
    ]}


def code_of(e):
    """The AWS error code of a boto3 error, or ""."""
    r = getattr(e, "response", None) or {}
    return str((r.get("Error") or {}).get("Code") or "")


class DryGone(Exception):
    """A dry run's "not there": a first up finds no key behind its alias."""
    response = {"Error": {"Code": "NotFoundException"}}


class DryDenied(Exception):
    """A dry run's key policy refusal: what up's no-attestation call gets."""
    response = {"Error": {"Code": "AccessDeniedException"}}


class AWS:
    """The calls, made with boto3, or printed with --dry-run."""

    def __init__(self, region, run, dry, cmd="up"):
        self.region, self.run, self.dry, self.cmd = region, run, dry, cmd
        self.clients = {}

    def client(self, svc):
        if svc not in self.clients:
            import boto3  # only for a real run
            kw = {"region_name": self.region}
            if svc == "s3":
                import botocore.config
                # SigV4 links on the bucket's own regional name.
                kw["config"] = botocore.config.Config(signature_version="s3v4", s3={"addressing_style": "virtual"})
            self.clients[svc] = boto3.client(svc, **kw)
        return self.clients[svc]

    def call(self, svc, op, **kw):
        if self.dry:
            # Bytes (Encrypt's plaintext) print as their length only.
            print("dry-run: %s.%s %s" % (svc, op, json.dumps(kw, sort_keys=True, default=lambda b: "<%d bytes>" % len(b))),
                  flush=True)
            return self.dry_answer(svc, op, kw)
        return getattr(self.client(svc), op)(**kw)

    def dry_answer(self, svc, op, kw):
        n = names(self.run, self.region)
        if self.cmd == "up" and (svc, op) == ("kms", "describe_key"):
            raise DryGone()
        if (svc, op) == ("kms", "derive_shared_secret"):
            raise DryDenied()
        env_key = kw.get("KeyId") in (n["env_alias"], DRY_ENV_KEY_ID) or "sealed env" in str(kw.get("Description") or "")
        kid = DRY_ENV_KEY_ID if env_key else DRY_KEY_ID
        key_arn = "arn:aws:kms:%s:%s:key/%s" % (self.region, DRY_ACCOUNT, kid)
        meta = {"KeyId": kid, "Arn": key_arn, "KeyState": "Enabled", "KeyManager": "CUSTOMER"}
        return {
            ("sts", "get_caller_identity"): {"Account": DRY_ACCOUNT},
            ("s3control", "get_public_access_block"): {"PublicAccessBlockConfiguration": {}},
            ("s3", "generate_presigned_url"): "https://%s/%s?X-Amz-Signature=dry" % (n["host"], (kw.get("Params") or {}).get("Key", "")),
            ("iam", "create_open_id_connect_provider"): {"OpenIDConnectProviderArn": "arn:aws:iam::%s:oidc-provider/%s" % (DRY_ACCOUNT, n["host"])},
            ("iam", "create_role"): {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (DRY_ACCOUNT, n["role"])}},
            ("iam", "get_role"): {"Role": {"Arn": "arn:aws:iam::%s:role/%s" % (DRY_ACCOUNT, n["role"]),
                                           "Tags": [{"Key": k, "Value": v} for k, v in tags(self.run)]}},
            ("iam", "get_open_id_connect_provider"): {"Url": n["issuer"],
                                                      "Tags": [{"Key": k, "Value": v} for k, v in tags(self.run)]},
            ("iam", "list_role_policies"): {"PolicyNames": []},
            ("iam", "list_attached_role_policies"): {"AttachedPolicies": []},
            ("kms", "create_key"): {"KeyMetadata": meta},
            ("kms", "describe_key"): {"KeyMetadata": meta},
            ("kms", "list_resource_tags"): {"Tags": [{"TagKey": k, "TagValue": v} for k, v in tags(self.run)]},
            ("s3", "get_bucket_tagging"): {"TagSet": [{"Key": k, "Value": v} for k, v in tags(self.run)]},
            ("s3", "list_object_versions"): {"Versions": [], "DeleteMarkers": [], "IsTruncated": False},
            ("kms", "get_public_key"): {"PublicKey": DRY_PUBLIC_KEY, "KeySpec": "ECC_NIST_P256"},
            ("kms", "encrypt"): {"CiphertextBlob": b"dry-run ciphertext"},
        }.get((svc, op), {})


def retry(fn, codes, tries=12, wait=5.0):
    """fn(), again while it fails with one of codes (IAM and KMS take a
    few seconds to know a principal that was just made)."""
    for i in range(tries):
        try:
            return fn()
        except Exception as e:  # boto3's ClientError, by its code
            if code_of(e) not in codes or i == tries - 1:
                raise
            time.sleep(wait)
    return None


def gone_ok(fn):
    """fn(); True when it ran or its piece was already gone."""
    try:
        fn()
        return True
    except Exception as e:
        if code_of(e) in GONE:
            return False
        raise


def read_pcr0(path):
    with open(path) as f:
        pcr0 = str(json.load(f).get("PCR0") or "")
    if not HEX96_RE.match(pcr0):
        raise SystemExit("spb_kms_aws.py: %s has no PCR0 of 96 hex digits" % path)
    return pcr0.lower()


# kms.env's names, in order, for each --keys.
ENV_NAMES = {
    "disk": ("KEY_ARN", "ROLE_ARN", "ISSUER", "REGION", "PCR19", "PROFILE", "PUT_DISCOVERY", "PUT_JWKS"),
    "disk-env": ("KEY_ARN", "ROLE_ARN", "ISSUER", "REGION", "PCR19", "PROFILE", "PUT_DISCOVERY", "PUT_JWKS",
                 "ENV_KEY_ARN", "ENV_PUBLIC_KEY", "ENV_NO_DOCUMENT"),
    "ecdh-spike": ("ECDH_KEY_ARN", "ECDH_PUBLIC_KEY", "RSA_KEY_ARN", "RSA_CIPHERTEXT", "RSA_PLAINTEXT_SHA256",
                   "ROLE_ARN", "ISSUER", "REGION", "PCR16_TEXT", "PCR16", "PUT_DISCOVERY", "PUT_JWKS"),
}


def write_env(path, values, keys="disk"):
    """kms.env, mode 0600 from the start: it holds two bearer links."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write("# spb_kms_aws.py up: the %s step's settings. The PUT links\n"
                "# are bearer links (2 hours): keep this file private.\n"
                % ("kms-ecdh-spike" if keys == "ecdh-spike" else "sandboxd-kms"))
        for k in ENV_NAMES[keys]:
            f.write("%s=%s\n" % (k, values[k]))


def say(text):
    print("kms-aws: " + text, flush=True)


def cost_line(keys="disk"):
    n = len(aliases(names("r", "us-east-1"), keys))
    print("COST kms: %s at about $1 a month each, billed by the hour (a few cents for a run of hours); "
          "down schedules their deletion, which AWS makes wait %d days (the minimum): at most about $%.2f if "
          "those days are billed. The bucket, the IAM pieces and the API calls: under one cent."
          % ("one KMS key" if n == 1 else "%d KMS keys" % n, KEY_WAIT_DAYS, 0.25 * n), flush=True)


def up(aws, a):
    n = names(a.run, a.region)
    pcr0 = read_pcr0(a.pcrs)
    cost_line(a.keys)
    account = aws.call("sts", "get_caller_identity")["Account"]
    # The account's own Block Public Access wins over the bucket's: check
    # it before anything is made.
    try:
        acct_block = aws.call("s3control", "get_public_access_block", AccountId=account).get("PublicAccessBlockConfiguration") or {}
    except Exception as e:
        if code_of(e) not in GONE:
            raise
        acct_block = {}
    if acct_block.get("BlockPublicPolicy") or acct_block.get("RestrictPublicBuckets"):
        print("spb_kms_aws.py: account %s's S3 Block Public Access (BlockPublicPolicy or RestrictPublicBuckets) forbids "
              "the public bucket policy AWS STS needs to read the issuer documents. Nothing was made. Turn those two "
              "off for the account, or run in another account." % account, file=sys.stderr)
        return 2
    # The bucket, its tags, Block Public Access off for policies only, and
    # its policy (retried: the block's change takes a moment).
    kw = {"Bucket": n["bucket"], "ObjectOwnership": "BucketOwnerEnforced"}
    if a.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": a.region}
    try:
        aws.call("s3", "create_bucket", **kw)
    except Exception as e:
        if code_of(e) != "BucketAlreadyOwnedByYou":
            raise
    owner = {"Bucket": n["bucket"], "ExpectedBucketOwner": account}
    aws.call("s3", "put_bucket_tagging", Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in tags(a.run)]}, **owner)
    aws.call("s3", "put_public_access_block", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}, **owner)
    retry(lambda: aws.call("s3", "put_bucket_policy", Policy=json.dumps(bucket_policy(n["bucket"])), **owner), {"AccessDenied"}, tries=6)
    say("bucket %s: anyone may read .well-known/* (the issuer documents), nothing else" % n["bucket"])
    # IAM reads the discovery document as it creates the provider, and
    # refuses an issuer it cannot read (InvalidInput, run m2-kms-1203b).
    # sandboxd, which writes the real documents, starts on the machine
    # later, so put its discovery document (the same bytes) and a JWKS
    # with no key now. spb_kms.py publish overwrites both, and the first
    # create waits for that: no STS call is made before it. no-store asks
    # any reader that honors it not to keep the empty JWKS.
    for key, body in ((".well-known/openid-configuration", discovery(n["issuer"])), (".well-known/jwks.json", EMPTY_JWKS)):
        aws.call("s3", "put_object", Key=key, Body=body, ContentType="application/json", CacheControl="no-store", **owner)
    links = {}
    for env_name, key in (("PUT_DISCOVERY", ".well-known/openid-configuration"), ("PUT_JWKS", ".well-known/jwks.json")):
        links[env_name] = aws.call("s3", "generate_presigned_url", ClientMethod="put_object",
                                   Params={"Bucket": n["bucket"], "Key": key, "ContentType": "application/json"},
                                   ExpiresIn=LINK_SECONDS)
    # The issuer's OIDC provider and the role.
    provider_arn = "arn:aws:iam::%s:oidc-provider/%s" % (account, n["host"])
    iam_tags = [{"Key": k, "Value": v} for k, v in tags(a.run)]
    try:
        # Retried while IAM cannot read the documents yet: the bucket
        # policy that makes them public takes a moment to apply.
        provider_arn = retry(lambda: aws.call("iam", "create_open_id_connect_provider", Url=n["issuer"], ClientIDList=[AUDIENCE],
                                              Tags=iam_tags)["OpenIDConnectProviderArn"],
                             {"InvalidInput", "OpenIdIdpCommunicationError"}, tries=6)
    except Exception as e:
        if code_of(e) != "EntityAlreadyExists":
            raise
    trust = json.dumps(trust_policy(provider_arn, n["host"]))
    try:
        role_arn = retry(lambda: aws.call("iam", "create_role", RoleName=n["role"], AssumeRolePolicyDocument=trust,
                                          MaxSessionDuration=3600, Tags=iam_tags,
                                          Description="aerolvm itest %s: sandboxd-kms step" % a.run)["Role"]["Arn"],
                         {"MalformedPolicyDocument"})
    except Exception as e:
        if code_of(e) != "EntityAlreadyExists":
            raise
        aws.call("iam", "update_assume_role_policy", RoleName=n["role"], PolicyDocument=trust)
        role_arn = aws.call("iam", "get_role", RoleName=n["role"])["Role"]["Arn"]
    say("OIDC provider %s; role %s (sub %s, aud %s)" % (n["host"], n["role"], SUBJECT, AUDIENCE))
    if a.keys == "ecdh-spike":
        return up_spike_keys(aws, a, n, account, role_arn, links)
    key_arn = run_key(aws, a.run, n["alias"], "ENCRYPT_DECRYPT", "SYMMETRIC_DEFAULT", "sandboxd-kms step")
    if key_arn is None:
        return 2
    pcr19 = measure(KMS_TEXT % (a.region, role_arn, key_arn, n["issuer"]))
    policy = json.dumps(key_policy(account, role_arn, pcr0, pcr19, a.profile))
    retry(lambda: aws.call("kms", "put_key_policy", KeyId=key_arn, PolicyName="default", Policy=policy),
          {"MalformedPolicyDocumentException"})
    say("key %s (%s): the role may GenerateDataKey and Decrypt only for an attested %s guest, PCR0 %s..., "
        "PCR19 %s..., its own sandbox, purpose disk" % (key_arn, n["alias"], a.profile, pcr0[:16], pcr19[:16]))
    values = {"KEY_ARN": key_arn, "ROLE_ARN": role_arn, "ISSUER": n["issuer"], "REGION": a.region,
              "PCR19": pcr19, "PROFILE": a.profile, "PUT_DISCOVERY": links["PUT_DISCOVERY"], "PUT_JWKS": links["PUT_JWKS"]}
    if a.keys == "disk-env":
        got = up_env_key(aws, a, n, account, role_arn, pcr0, pcr19)
        if not isinstance(got, dict):
            return got
        values.update(got)
    write_env(a.out, values, a.keys)
    say("settings written to %s (mode 0600)" % a.out)
    return 0


def is_p256_spki(der):
    """Whether der is a P-256 SubjectPublicKeyInfo with an uncompressed
    point (what GetPublicKey gives for ECC_NIST_P256, and what sandboxd's
    SB_CONFIDENTIAL_ENV_PUBLIC_KEY takes)."""
    return (isinstance(der, (bytes, bytearray)) and len(der) == len(P256_SPKI_PREFIX) + 65
            and der.startswith(P256_SPKI_PREFIX) and der[len(P256_SPKI_PREFIX)] == 4)


def up_env_key(aws, a, n, account, role_arn, pcr0, pcr19):
    """--keys disk-env: the env key, its policy, its public key, and the
    policy's refusal of a call with no attestation document (the module's
    text). kms.env's ENV_* values, or an exit code."""
    env_arn = run_key(aws, a.run, n["env_alias"], "KEY_AGREEMENT", "ECC_NIST_P256", "sandboxd-kms step, sealed env")
    if env_arn is None:
        return 2
    policy = json.dumps(env_key_policy(account, role_arn, pcr0, pcr19))
    retry(lambda: aws.call("kms", "put_key_policy", KeyId=env_arn, PolicyName="default", Policy=policy),
          {"MalformedPolicyDocumentException"})
    public_key = aws.call("kms", "get_public_key", KeyId=env_arn)["PublicKey"]
    if not is_p256_spki(public_key):
        print("spb_kms_aws.py: the env key's public key is not a P-256 SubjectPublicKeyInfo", file=sys.stderr)
        return 1
    say("key %s (%s): ECC_NIST_P256 key agreement; the role may DeriveSharedSecret (ECDH) only for an attested sealed "
        "guest, PCR0 %s..., PCR19 %s..." % (env_arn, n["env_alias"], pcr0[:16], pcr19[:16]))
    # The policy's Deny, seen from outside: the operator's own call, with
    # no attestation, must be refused. The key's own public key is a valid
    # peer key. KMS applies a new policy within seconds, so an answer is
    # tried again for a while; a secret it answers with is dropped unread.
    code = ""
    for i in range(DENY_TRIES):
        try:
            aws.call("kms", "derive_shared_secret", KeyId=env_arn, KeyAgreementAlgorithm="ECDH", PublicKey=public_key)
            code = "answered"
        except Exception as e:
            code = code_of(e) or type(e).__name__
        if code != "answered":
            break
        if i < DENY_TRIES - 1:
            time.sleep(DENY_WAIT_S)
    if code != "AccessDeniedException":
        print("spb_kms_aws.py: the env key's policy did not refuse DeriveSharedSecret with no attestation (%s): "
              "down removes the key" % code, file=sys.stderr)
        return 1
    say("key %s: DeriveSharedSecret with no attestation document refused (%s), as its policy says" % (n["env_alias"], code))
    return {"ENV_KEY_ARN": env_arn, "ENV_PUBLIC_KEY": base64.b64encode(public_key).decode(), "ENV_NO_DOCUMENT": code}


def run_key(aws, run, alias, usage, spec, what):
    """The run's key behind alias, made (and named) when there is none:
    one per alias, found again by it on a second up. None when the alias
    names a key that is not this run's, or not enabled."""
    try:
        meta = aws.call("kms", "describe_key", KeyId=alias)["KeyMetadata"]
        if not key_is_runs(aws, meta["KeyId"], run) or meta.get("KeyState") != "Enabled":
            print("spb_kms_aws.py: %s names key %s, %s and not this run's: pick another --run"
                  % (alias, meta.get("KeyId"), meta.get("KeyState")), file=sys.stderr)
            return None
        return meta["Arn"]
    except Exception as e:
        if code_of(e) not in GONE:
            raise
    meta = aws.call("kms", "create_key", Description="aerolvm itest %s: %s" % (run, what),
                    KeyUsage=usage, KeySpec=spec,
                    Tags=[{"TagKey": k, "TagValue": v} for k, v in tags(run)])["KeyMetadata"]
    aws.call("kms", "create_alias", AliasName=alias, TargetKeyId=meta["KeyId"])
    return meta["Arn"]


def up_spike_keys(aws, a, n, account, role_arn, links):
    """--keys ecdh-spike: the spike's two keys, their policies, the ECC
    key's public key and the RSA key's ciphertext (the module's text)."""
    text = SPIKE_TEXT % a.run
    pcr16 = measure(text)
    ecdh_arn = run_key(aws, a.run, n["ecdh_alias"], "KEY_AGREEMENT", "ECC_NIST_P256", "kms-ecdh-spike step, ECDH")
    if ecdh_arn is None:
        return 2
    policy = json.dumps(spike_key_policy(account, role_arn, pcr16, "kms:DeriveSharedSecret", {"kms:KeyAgreementAlgorithm": "ECDH"}))
    retry(lambda: aws.call("kms", "put_key_policy", KeyId=ecdh_arn, PolicyName="default", Policy=policy),
          {"MalformedPolicyDocumentException"})
    public_key = aws.call("kms", "get_public_key", KeyId=ecdh_arn)["PublicKey"]
    say("key %s (%s): ECC_NIST_P256 key agreement; the role may DeriveSharedSecret (ECDH) only with an attested "
        "guest whose PCR16 is %s..." % (ecdh_arn, n["ecdh_alias"], pcr16[:16]))
    rsa_arn = run_key(aws, a.run, n["rsa_alias"], "ENCRYPT_DECRYPT", "RSA_3072", "kms-ecdh-spike step, RSA fallback")
    if rsa_arn is None:
        return 2
    policy = json.dumps(spike_key_policy(account, role_arn, pcr16, "kms:Decrypt", {"kms:EncryptionAlgorithm": "RSAES_OAEP_SHA_256"}))
    retry(lambda: aws.call("kms", "put_key_policy", KeyId=rsa_arn, PolicyName="default", Policy=policy),
          {"MalformedPolicyDocumentException"})
    plain = os.urandom(32)
    blob = aws.call("kms", "encrypt", KeyId=rsa_arn, Plaintext=plain, EncryptionAlgorithm="RSAES_OAEP_SHA_256")["CiphertextBlob"]
    say("key %s (%s): RSA_3072; the role may Decrypt (RSAES_OAEP_SHA_256) only with an attested guest whose PCR16 "
        "is %s...; 32 random bytes encrypted to it" % (rsa_arn, n["rsa_alias"], pcr16[:16]))
    write_env(a.out, {"ECDH_KEY_ARN": ecdh_arn, "ECDH_PUBLIC_KEY": base64.b64encode(public_key).decode(),
                      "RSA_KEY_ARN": rsa_arn, "RSA_CIPHERTEXT": base64.b64encode(blob).decode(),
                      "RSA_PLAINTEXT_SHA256": hashlib.sha256(plain).hexdigest(),
                      "ROLE_ARN": role_arn, "ISSUER": n["issuer"], "REGION": a.region, "PCR16_TEXT": text, "PCR16": pcr16,
                      "PUT_DISCOVERY": links["PUT_DISCOVERY"], "PUT_JWKS": links["PUT_JWKS"]}, a.keys)
    say("settings written to %s (mode 0600)" % a.out)
    return 0


def key_is_runs(aws, key_id, run):
    """Whether the key's tags name this run (and the spike owner)."""
    got = {t.get("TagKey"): t.get("TagValue") for t in aws.call("kms", "list_resource_tags", KeyId=key_id).get("Tags") or []}
    return got.get("aerol:run") == run and got.get("owner") == OWNER


def run_keys(aws, run, alias_list):
    """This run's keys: the aliases', and when one of them is not there (an
    up that stopped between a key and its alias) the keys tagged for the
    run too, each once."""
    found, missing = {}, False
    for alias in alias_list:
        try:
            meta = aws.call("kms", "describe_key", KeyId=alias)["KeyMetadata"]
            found.setdefault(meta["KeyId"], meta)
        except Exception as e:
            if code_of(e) not in GONE:
                raise
            missing = True
    if not missing:
        return list(found.values())
    for meta in tagged_keys(aws, run):
        found.setdefault(meta["KeyId"], meta)
    return list(found.values())


def tagged_keys(aws, run):
    """Every key in the region tagged for the run."""
    found, marker = [], None
    for _ in range(20):  # at most 20 pages of 100 keys
        kw = {"Limit": 100}
        if marker:
            kw["Marker"] = marker
        page = aws.call("kms", "list_keys", **kw)
        for k in page.get("Keys") or []:
            try:
                if key_is_runs(aws, k["KeyId"], run):
                    found.append(aws.call("kms", "describe_key", KeyId=k["KeyId"])["KeyMetadata"])
            except Exception as e:  # an AWS-managed key's tags: not ours to read
                if code_of(e) not in GONE | {"AccessDeniedException"}:
                    raise
        if not page.get("Truncated"):
            break
        marker = page.get("NextMarker")
    return found


def down(aws, a):
    n = names(a.run, a.region)
    account = aws.call("sts", "get_caller_identity")["Account"]
    failed, keys = [], []

    def step(what, fn):
        try:
            fn()
        except Exception as e:
            failed.append(what)
            say("%s: FAILED (%s %s)" % (what, code_of(e) or type(e).__name__, str(e)[:200]))

    def drop_key():
        run_aliases = aliases(n, a.keys)
        for meta in run_keys(aws, a.run, run_aliases):
            if not key_is_runs(aws, meta["KeyId"], a.run):
                raise RuntimeError("key %s behind %s is not tagged for run %s: left alone"
                                   % (meta["KeyId"], " or ".join(run_aliases), a.run))
            keys.append(meta["KeyId"])
            if meta.get("KeyState") == "PendingDeletion":
                say("key %s: already pending deletion" % meta["KeyId"])
                continue
            aws.call("kms", "schedule_key_deletion", KeyId=meta["KeyId"], PendingWindowInDays=KEY_WAIT_DAYS)
            say("key %s: deletion scheduled (%d days)" % (meta["KeyId"], KEY_WAIT_DAYS))
        for alias in run_aliases:
            gone_ok(lambda alias=alias: aws.call("kms", "delete_alias", AliasName=alias))

    def ours(what, tag_list):
        """Raises unless the piece's aerol:run tag names this run: one with
        another run's tag, or with none, is not provably this run's."""
        got = {t.get("Key"): t.get("Value") for t in tag_list or []}
        if got.get("aerol:run") != a.run:
            why = "tagged for run %s" % got["aerol:run"] if got.get("aerol:run") else "not tagged for any run"
            raise RuntimeError("%s is %s: left alone" % (what, why))

    role_gone = []

    def drop_role():
        try:
            role = aws.call("iam", "get_role", RoleName=n["role"])["Role"]
        except Exception as e:
            if code_of(e) in GONE:
                role_gone.append(True)
                say("role %s: already gone" % n["role"])
                return
            raise
        ours("role " + n["role"], role.get("Tags"))
        for p in aws.call("iam", "list_role_policies", RoleName=n["role"]).get("PolicyNames") or []:
            gone_ok(lambda p=p: aws.call("iam", "delete_role_policy", RoleName=n["role"], PolicyName=p))
        for p in aws.call("iam", "list_attached_role_policies", RoleName=n["role"]).get("AttachedPolicies") or []:
            gone_ok(lambda p=p: aws.call("iam", "detach_role_policy", RoleName=n["role"], PolicyArn=p["PolicyArn"]))
        gone_ok(lambda: aws.call("iam", "delete_role", RoleName=n["role"]))
        role_gone.append(True)
        say("role %s: deleted" % n["role"])

    provider_arn = "arn:aws:iam::%s:oidc-provider/%s" % (account, n["host"])

    def drop_provider():
        try:
            prov = aws.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=provider_arn)
        except Exception as e:
            if code_of(e) in GONE:
                say("OIDC provider %s: already gone" % n["host"])
                return
            raise
        ours("OIDC provider " + n["host"], prov.get("Tags"))
        if gone_ok(lambda: aws.call("iam", "delete_open_id_connect_provider", OpenIDConnectProviderArn=provider_arn)):
            say("OIDC provider %s: deleted" % n["host"])
        else:
            say("OIDC provider %s: already gone" % n["host"])

    owner = {"Bucket": n["bucket"], "ExpectedBucketOwner": account}

    def drop_bucket():
        # The bucket's name is the issuer the role trusts, and S3 names are
        # global: while the role is there, anyone who made a bucket of this
        # name again could serve their own issuer documents and keys, and
        # sign tokens the role takes. So the bucket goes only after the role.
        if not role_gone:
            raise RuntimeError("bucket %s: kept, because the role %s that trusts its issuer is still there"
                               % (n["bucket"], n["role"]))
        try:
            got = aws.call("s3", "get_bucket_tagging", **owner).get("TagSet") or []
        except Exception as e:
            if code_of(e) == "NoSuchBucket":
                say("bucket %s: already gone" % n["bucket"])
                return
            if code_of(e) not in GONE:
                raise
            got = []
        ours("bucket " + n["bucket"], [{"Key": t.get("Key"), "Value": t.get("Value")} for t in got])
        removed, kw = 0, {}
        for _ in range(1000):
            page = aws.call("s3", "list_object_versions", **owner, **kw)
            objs = [{"Key": o["Key"], "VersionId": o["VersionId"]} for o in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                aws.call("s3", "delete_objects", Delete={"Objects": objs, "Quiet": True}, **owner)
                removed += len(objs)
            if not page.get("IsTruncated"):
                break
            kw = {"KeyMarker": page.get("NextKeyMarker"), "VersionIdMarker": page.get("NextVersionIdMarker")}
        gone_ok(lambda: aws.call("s3", "delete_bucket", **owner))
        say("bucket %s: %d objects and the bucket deleted" % (n["bucket"], removed))

    step("key", drop_key)
    step("role", drop_role)
    step("OIDC provider", drop_provider)
    step("bucket", drop_bucket)
    if aws.dry:
        say("dry run: then each piece is checked gone (the bucket, the role, the provider) and each key pending deletion")
        return 0
    left = list(failed)
    for what, fn in (("bucket " + n["bucket"], lambda: aws.call("s3", "head_bucket", **owner)),
                     ("role " + n["role"], lambda: aws.call("iam", "get_role", RoleName=n["role"])),
                     ("OIDC provider " + n["host"], lambda: aws.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=provider_arn))):
        try:
            if gone_ok(fn):
                left.append(what)
        except Exception as e:
            left.append("%s (could not check: %s)" % (what, code_of(e) or type(e).__name__))
    pending = []
    for k in keys:
        try:
            state = aws.call("kms", "describe_key", KeyId=k)["KeyMetadata"].get("KeyState")
            if state == "PendingDeletion":
                pending.append(k)
            else:
                left.append("key %s (%s)" % (k, state))
        except Exception as e:
            left.append("key %s (could not check: %s)" % (k, code_of(e) or type(e).__name__))
    # A key pending deletion can do nothing until AWS deletes it: expected,
    # not a leak.
    if pending:
        say("down: pending deletion, as expected (AWS waits %d days; at most about $0.25 each): %s"
            % (KEY_WAIT_DAYS, ", ".join(pending)))
    say("down: left: %s" % ("; ".join(left) if left else "none (the keys wait out their %d days)" % KEY_WAIT_DAYS))
    return 1 if left else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="the AWS side of the sandboxd-kms and kms-ecdh-spike steps")
    # --dry-run before or after the command; argparse lets a subparser's
    # default win over the main parser's, so the two have their own names.
    ap.add_argument("--dry-run", dest="dry_main", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("up", "down"):
        p = sub.add_parser(name)
        p.add_argument("--run", required=True)
        p.add_argument("--region", required=True)
        p.add_argument("--dry-run", dest="dry_sub", action="store_true")
        p.add_argument("--keys", choices=KEY_SETS, default="disk",
                       help="the run's keys: the disk key, the disk and env keys, or the spike's two")
        if name == "up":
            p.add_argument("--pcrs", required=True, help="the release's nitro-guest_x86_64.pcrs.json")
            p.add_argument("--out", required=True, help="kms.env to write (mode 0600)")
            # No default here, so up can tell a --profile given with the
            # spike's keys (which pin no profile) from one left out.
            p.add_argument("--profile", choices=PROFILES, default=None,
                           help="the profile whose PCR17 the disk key's policy pins (default sealed; open: spb-move.sh's test key)")
    a = ap.parse_args(argv)
    if a.cmd == "up":
        if a.profile is not None and a.keys == "ecdh-spike":
            print("spb_kms_aws.py: --profile is for the disk key; the %s keys pin no profile" % a.keys, file=sys.stderr)
            return 2
        a.profile = a.profile or "sealed"
        if a.keys == "disk-env" and a.profile != "sealed":
            print("spb_kms_aws.py: the env key opens a sealed env only in sealed guests: disk-env takes no --profile %s"
                  % a.profile, file=sys.stderr)
            return 2
    if not RUN_RE.match(a.run):
        print("spb_kms_aws.py: --run must match %s (it names a bucket)" % RUN_RE.pattern, file=sys.stderr)
        return 2
    if not REGION_RE.match(a.region):
        print("spb_kms_aws.py: --region %r is not a region name" % a.region, file=sys.stderr)
        return 2
    aws = AWS(a.region, a.run, a.dry_main or a.dry_sub, a.cmd)
    return up(aws, a) if a.cmd == "up" else down(aws, a)


if __name__ == "__main__":
    sys.exit(main())
