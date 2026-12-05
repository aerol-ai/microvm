"""Sealed env for confidential sandboxes: the aerolvm-envbox/1 format.

Internal: the create seals with it (MicroVM.create with
``confidential={"env": ..., "env_key": ...}``). It must make the bytes Go's
pkg/envbox makes, so the guest opens them; tests/test_sealed_env.py checks
pkg/envbox/testdata/vectors.json and go_vectors.json byte for byte.

A box is::

    header | 12-byte nonce | AES-256-GCM(env, aad=header)
    header = "aerolvm-envbox/1" | field(key ARN) | field(one-time key) |
             field(image) | field(profile) | field(owner) | field(command)
    field(x) = 4-byte big-endian length of x | x

The one-time key is a fresh P-256 public key (SubjectPublicKeyInfo, DER).
The AES key is HKDF-SHA256 over the ECDH secret of the one-time key and the
env key, no salt, with "aerolvm-envbox/1" | header as the info. Only a
guest the env key's KMS policy names gets that secret back, so nothing on
the way (the AerolVM server, the host) can open the box.

``cryptography`` is optional ("aerolvm-sdk[confidential]") and is loaded
only when a create seals: the env checks and the command text need none.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import os
import re
import struct
from typing import Any, Dict, Sequence

from .client import MicroVMSealedEnvError

VERSION = "aerolvm-envbox/1"
# Env is names and short secrets, and the box rides the create's body, the
# server's replicated spec and the guest's boot line.
MAX_BOX = 64 << 10
MAX_VARS = 1024
NONCE_SIZE = 12
SECRET_SIZE = 32
# The header's command for a create with no container_command.
COMMAND_IMAGE = "image"
# Starts the argv encoding, so its bytes are never taken for another hash input.
COMMAND_DOMAIN = "aerolvm-argv/1"

_KEY_SIZE = 32
_MAX_KEY_ARN = 2048
_MAX_PROFILE = 32
_MAX_OWNER = 256
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_PROFILE_RE = re.compile(r"[a-z][a-z0-9-]*")
_PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
_PEM_END = "-----END PUBLIC KEY-----"

_NOT_SPKI = "the env key: not a SubjectPublicKeyInfo"
_NOT_P256 = "the env key: not a P-256 key (ECC_NIST_P256)"
_NOT_CANONICAL = "the env key: the key is not in its canonical encoding"

# Go's json.Encoder with SetEscapeHTML(false), which writes the env the
# guest parses: the five short escapes, \u00XX in lower-case hex for the
# other control bytes, and U+2028 / U+2029 escaped. Everything else,
# "/", "<", ">", "&", DEL and all non-ASCII, goes out as it is. Python's
# json module escapes differently, so the box would not match Go's.
_JSON_ESCAPES: Dict[int, str] = {c: "\\u%04x" % c for c in range(0x20)}
_JSON_ESCAPES.update(
    {
        ord('"'): '\\"',
        ord("\\"): "\\\\",
        0x08: "\\b",
        0x0C: "\\f",
        0x0A: "\\n",
        0x0D: "\\r",
        0x09: "\\t",
        0x2028: "\\u2028",
        0x2029: "\\u2029",
    }
)


@dataclasses.dataclass(frozen=True)
class _Crypto:
    ec: Any
    hashes: Any
    serialization: Any
    AESGCM: Any
    HKDF: Any


def _crypto() -> _Crypto:
    """The cryptography modules sealing uses. Imported on each call rather
    than kept, so `import microvm` never needs the package, and a missing
    one is named the same way every time."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError:
        raise MicroVMSealedEnvError(
            'sealing env needs the cryptography package: pip install "aerolvm-sdk[confidential]"'
        ) from None
    return _Crypto(ec=ec, hashes=hashes, serialization=serialization, AESGCM=AESGCM, HKDF=HKDF)


def _reserved(name: str) -> bool:
    # SB_ and AEROLVM_ names, in any case, are the guest agent's own
    # settings. upper() maps "ſ" to "S" as Go's ToUpper does, so "ſb_x"
    # is refused too.
    upper = name.upper()
    return upper.startswith("SB_") or upper.startswith("AEROLVM_")


def _json_string(s: str) -> str:
    return '"' + s.translate(_JSON_ESCAPES) + '"'


def encode_env(env: Dict[str, str]) -> bytes:
    """The env's sealed form: one JSON object, names sorted by their UTF-8
    bytes, no spaces. Refuses what no process env can carry, AerolVM's own
    names, and text that is not valid UTF-8. The texts never quote a name
    or a value: a value can be a secret."""
    if not isinstance(env, dict):
        raise TypeError("a sealed env is a dict of str names to str values")
    if len(env) == 0 or len(env) > MAX_VARS:
        raise MicroVMSealedEnvError(f"an env of {len(env)} names, not 1 to {MAX_VARS}")
    encoded = []
    for name, value in env.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise TypeError("a sealed env is a dict of str names to str values")
        if name == "" or "=" in name or "\x00" in name or "\x00" in value:
            raise MicroVMSealedEnvError("a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte")
        if _reserved(name):
            raise MicroVMSealedEnvError("names that start with SB_ or AEROLVM_ are AerolVM's own")
        try:
            # A str can hold a lone surrogate, which is not UTF-8.
            raw_name = name.encode("utf-8")
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise MicroVMSealedEnvError("a name or a value is not valid UTF-8") from None
        encoded.append((raw_name, name, value))
    # Go sorts map keys by their bytes. For valid text that is also code
    # point order, but sorting the bytes says what is meant.
    encoded.sort(key=lambda item: item[0])
    body = ",".join(_json_string(name) + ":" + _json_string(value) for _, name, value in encoded)
    return ("{" + body + "}").encode("utf-8")


def command_encoding(argv: Sequence[str]) -> bytes:
    """argv's canonical bytes (pkg/confidential CommandEncoding): the
    domain, the count, then each argument's length and bytes, every number
    a 4-byte big-endian unsigned integer. Lengths frame each argument, so
    ["a b"] and ["a", "b"] differ."""
    out = bytearray(COMMAND_DOMAIN.encode("ascii"))
    out += struct.pack(">I", len(argv))
    for arg in argv:
        raw = arg.encode("utf-8")
        out += struct.pack(">I", len(raw))
        out += raw
    return bytes(out)


def command_text(argv: Sequence[str]) -> str:
    """The header's command (pkg/confidential CommandText): "image" for no
    container_command, else sha256:<hex> of its encoding. The guest
    measures the same text, so a box opens only for the command it names."""
    if not argv:
        return COMMAND_IMAGE
    return "sha256:" + hashlib.sha256(command_encoding(argv)).hexdigest()


def env_key_der(value: Any) -> bytes:
    """The env key's DER bytes from what a caller has: DER itself, a PEM
    PUBLIC KEY, or base64 (what `aws kms get-public-key --query PublicKey
    --output text` prints). parse_public_key checks the DER."""
    if isinstance(value, str):
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError:
            raise MicroVMSealedEnvError(_NOT_SPKI) from None
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raise TypeError("confidential.env_key must be a str or bytes")
    # DER starts with a SEQUENCE tag; PEM and base64 text never do.
    if raw[:1] == b"\x30":
        return raw
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise MicroVMSealedEnvError(_NOT_SPKI) from None
    if text.startswith(_PEM_BEGIN):
        lines = [line.strip() for line in text.splitlines()]
        if len(lines) < 2 or lines[0] != _PEM_BEGIN or lines[-1] != _PEM_END:
            raise MicroVMSealedEnvError(_NOT_SPKI)
        text = "".join(lines[1:-1])
    try:
        return base64.b64decode("".join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        raise MicroVMSealedEnvError(_NOT_SPKI) from None


def parse_public_key(der: bytes) -> Any:
    """The P-256 public key in ``der``, a SubjectPublicKeyInfo as KMS
    GetPublicKey returns it. Only its one canonical encoding (an
    uncompressed point, nothing after it) is taken, as Go's ParsePublicKey
    does, so both sides agree on the bytes the header carries."""
    c = _crypto()
    try:
        key = c.serialization.load_der_public_key(bytes(der))
    except Exception:  # ValueError, UnsupportedAlgorithm: any parse failure
        raise MicroVMSealedEnvError(_NOT_SPKI) from None
    if not isinstance(key, c.ec.EllipticCurvePublicKey) or not isinstance(key.curve, c.ec.SECP256R1):
        raise MicroVMSealedEnvError(_NOT_P256)
    if _spki(c, key) != bytes(der):
        raise MicroVMSealedEnvError(_NOT_CANONICAL)
    return key


def _spki(c: Any, key: Any) -> bytes:
    return key.public_bytes(c.serialization.Encoding.DER, c.serialization.PublicFormat.SubjectPublicKeyInfo)


def is_digest(text: str) -> bool:
    """Whether ``text`` is "sha256:" and 64 lower-case hex digits."""
    return _DIGEST_RE.fullmatch(text) is not None


def _word(s: str) -> bool:
    # Printable ASCII without space: what the guest's measured texts take
    # for an owner, and what a KMS key ARN holds.
    return all(0x21 <= ord(ch) <= 0x7E for ch in s)


@dataclasses.dataclass(frozen=True)
class Header:
    """What a box is for: the env key it is sealed to and the sandbox it may
    open in. Seal fills ``ephemeral_key``."""

    key_arn: str
    image: str
    profile: str
    owner: str
    command: str
    ephemeral_key: bytes = b""

    def check(self) -> None:
        if not self.key_arn or len(self.key_arn) > _MAX_KEY_ARN or not _word(self.key_arn):
            raise MicroVMSealedEnvError("the env key's ARN is empty, too long or not plain text")
        if not is_digest(self.image):
            raise MicroVMSealedEnvError("the image is not named by its digest (sha256:<64 hex>)")
        if len(self.profile) > _MAX_PROFILE or not _PROFILE_RE.fullmatch(self.profile):
            raise MicroVMSealedEnvError("the profile is not a profile name")
        if len(self.owner) > _MAX_OWNER or not _word(self.owner):
            raise MicroVMSealedEnvError(
                f"the owner is longer than {_MAX_OWNER} characters, or not printable ASCII without spaces"
            )
        if self.command != COMMAND_IMAGE and not is_digest(self.command):
            raise MicroVMSealedEnvError(f'the command is neither "{COMMAND_IMAGE}" nor a sha256 digest')

    def encode(self) -> bytes:
        out = bytearray(VERSION.encode("ascii"))
        for field in (
            self.key_arn.encode("ascii"),
            self.ephemeral_key,
            self.image.encode("ascii"),
            self.profile.encode("ascii"),
            self.owner.encode("ascii"),
            self.command.encode("ascii"),
        ):
            out += struct.pack(">I", len(field))
            out += field
        return bytes(out)


def aes_key(z: bytes, header: bytes) -> bytes:
    """The AES-256 key a box with ``header`` is sealed with, from Z."""
    if len(z) != SECRET_SIZE:
        raise MicroVMSealedEnvError(f"a shared secret of {len(z)} bytes, not {SECRET_SIZE}")
    c = _crypto()
    hkdf = c.HKDF(algorithm=c.hashes.SHA256(), length=_KEY_SIZE, salt=None, info=VERSION.encode("ascii") + header)
    return hkdf.derive(z)


def digest(box: bytes) -> str:
    """The box's digest, as the server records it and the guest measures it."""
    return "sha256:" + hashlib.sha256(box).hexdigest()


def seal(env_key: bytes, header: Header, env: Dict[str, str]) -> bytes:
    """Seals ``env`` for ``header`` to ``env_key`` (DER). Each call makes a
    new one-time key pair and a new random nonce, so the AES key seals this
    one box only; a retried create resends these bytes instead of sealing
    again."""
    c = _crypto()
    public = parse_public_key(env_key)
    plain = encode_env(env)
    one_time = c.ec.generate_private_key(c.ec.SECP256R1())
    return _seal(c, one_time, os.urandom(NONCE_SIZE), public, header, plain)


def _seal_with(one_time_private: bytes, nonce: bytes, env_key: bytes, header: Header, env: Dict[str, str]) -> bytes:
    """Tests only: seal with a fixed one-time key (a P-256 scalar) and nonce,
    the vectors' path, so the bytes can be checked against Go's."""
    # A test hook, never called by the SDK: the vectors need a fixed one-time
    # key and nonce to give Go's bytes. Two boxes sealed with the same ones
    # for the same header share an AES-GCM key and nonce, which breaks both,
    # so create seals only through seal, which makes a fresh key and nonce
    # for each box. Keep it off every public path.
    c = _crypto()
    public = parse_public_key(env_key)
    one_time = c.ec.derive_private_key(int.from_bytes(one_time_private, "big"), c.ec.SECP256R1())
    return _seal(c, one_time, nonce, public, header, encode_env(env))


def _seal(c: Any, one_time: Any, nonce: bytes, public: Any, header: Header, plain: bytes) -> bytes:
    # Takes the one-time key and nonce so seal and the _seal_with test hook
    # share one path. Only seal passes fresh ones; no public path reaches it
    # with a key or nonce from the caller.
    sealed_for = dataclasses.replace(header, ephemeral_key=_spki(c, one_time.public_key()))
    sealed_for.check()
    encoded = sealed_for.encode()
    z = one_time.exchange(c.ec.ECDH(), public)
    box = encoded + nonce + c.AESGCM(aes_key(z, encoded)).encrypt(nonce, plain, encoded)
    if len(box) > MAX_BOX:
        raise MicroVMSealedEnvError(f"the sealed env is {len(box)} bytes, more than {MAX_BOX}")
    return box
