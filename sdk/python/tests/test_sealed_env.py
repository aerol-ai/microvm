"""Sealed env (confidential={"env": ..., "env_key": ...}): the box format
byte for byte against pkg/envbox's vectors, the create flow against a fake
server, and the boxes pkg/envbox TestSDKBoxes opens.

ENVBOX_WRITE_SDK_BOXES=1 rewrites pkg/envbox/testdata/sdk/python.json from
the create path. Without it the test still runs both creates and checks the
committed file opens.

The format and refusal tests that need no crypto always run. The rest need
the optional cryptography ("aerolvm-sdk[confidential]") and skip without
it, as tests/test_async.py does for httpx; CI installs it.
"""

import asyncio
import base64
import copy
import hashlib
import http.server
import json
import os
import pathlib
import sys
import threading
import unittest
import unittest.mock
import urllib.parse

from microvm import (
    Image,
    MicroVM,
    MicroVMConfidentialUnavailableError,
    MicroVMConfidentialUnsupportedError,
    MicroVMConflictError,
    MicroVMError,
    MicroVMSealedEnvError,
)
from microvm import _envbox

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:  # the install without the [confidential] extra
    ec = None

try:
    import httpx
except ImportError:  # the sync-only install
    httpx = None

needs_crypto = unittest.skipIf(ec is None, 'sealing needs the optional cryptography ("aerolvm-sdk[confidential]")')
needs_httpx = unittest.skipIf(httpx is None, "AsyncMicroVM needs the optional httpx")

# The fixtures live in the Go tree; found from this file, not the cwd.
REPO = pathlib.Path(__file__).resolve().parents[3]
ENVBOX_TESTDATA = REPO / "pkg" / "envbox" / "testdata"
SDK_BOXES = ENVBOX_TESTDATA / "sdk" / "python.json"


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


VECTORS = _load(ENVBOX_TESTDATA / "vectors.json")
GO_VECTORS = _load(ENVBOX_TESTDATA / "go_vectors.json")
COMMAND_VECTORS = _load(REPO / "pkg" / "confidential" / "testdata" / "command_vectors.json")

ARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
ENV_KEY_B64 = VECTORS["env_key_public_key"]
ENV_KEY_DER = base64.b64decode(ENV_KEY_B64)
ENV_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYD\n"
    "k12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==\n"
    "-----END PUBLIC KEY-----\n"
)
IMAGE_DIGEST = "sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"
IMAGE = "registry.example.com/team/app@" + IMAGE_DIGEST
P384_KEY = next(k["key"] for k in GO_VECTORS["refused_keys"] if k["name"] == "P-384")
_FAST = {"retry": {"maxRetries": 3, "baseDelayMs": 1, "maxDelayMs": 1}}

# The creates pkg/envbox TestSDKBoxes expects, in its order.
SCENARIOS = [
    {
        "name": "the image's own command, a team's sandbox, the env key as base64 DER",
        "owner": "team:acme",
        "options": {
            "image": IMAGE,
            "confidential": {"env": {"API_TOKEN": "canary-sdk-python", "MODE": "prod"}, "env_key": ENV_KEY_B64},
        },
        "argv": [],
    },
    {
        "name": "a container_command, an operator's sandbox, the env key as PEM",
        "owner": "",
        "options": {
            "image": IMAGE,
            "containerCommand": ["/http-echo", "-text=awake", "-listen=:8080"],
            "confidential": {
                "profile": "sealed",
                "env": {
                    "DB_URL": "postgres://u:p@db/x?a=1&b=<2>",
                    "MULTI": 'line one\nline\ttwo "quoted" back\\slash',
                    "UNICODE": "café ☃ \U0001f600",
                    "SEP": "a\u2028b",
                    "EMPTY": "",
                },
                "env_key": ENV_KEY_PEM,
            },
        },
        "argv": ["/http-echo", "-text=awake", "-listen=:8080"],
    },
]


def open_box(box):
    """Tests only: opens a box with vectors.json's env private key, as the
    guest does with the secret KMS gives it. Returns the header's fields
    and the env."""
    assert box.startswith(_envbox.VERSION.encode()), "not an aerolvm-envbox/1 box"
    at = len(_envbox.VERSION)
    fields = []
    for _ in range(6):
        size = int.from_bytes(box[at : at + 4], "big")
        at += 4
        fields.append(box[at : at + size])
        at += size
    header = box[:at]
    env_key = ec.derive_private_key(int(VECTORS["env_key_private_key"], 16), ec.SECP256R1())
    z = env_key.exchange(ec.ECDH(), serialization.load_der_public_key(fields[1]))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_envbox.VERSION.encode() + header).derive(z)
    nonce = box[at : at + 12]
    env = json.loads(AESGCM(key).decrypt(nonce, box[at + 12 :], header).decode("utf-8"))
    names = ("key_arn", "one_time_key", "image", "profile", "owner", "command")
    opened = dict(zip(names, fields))
    for name in names:
        if name != "one_time_key":
            opened[name] = opened[name].decode("ascii")
    opened["nonce"] = nonce
    return opened, env


def _sealed_reply(box):
    return {"profile": "sealed", "sealed_env": True, "env_digest": "sha256:" + hashlib.sha256(box).hexdigest()}


# Each (name, reply, reason): a sealed create's answer the client refuses.
WRONG_REPLIES = [
    ("no sealed_env", lambda box: {"profile": "sealed"}, "came back without its sealed env"),
    ("sealed_env false", lambda box: {"profile": "sealed", "sealed_env": False}, "came back without its sealed env"),
    ("another digest", lambda box: dict(_sealed_reply(box + b"x")), "came back with another sealed env"),
    ("no digest", lambda box: {"profile": "sealed", "sealed_env": True}, "came back without its sealed env's digest"),
    ("the open profile", lambda box: dict(_sealed_reply(box), profile="open"), 'came back with profile "open", not "sealed"'),
    ("no confidential", lambda box: None, "came back without confidential"),
]
NOT_DELETED = (
    "It was not deleted: this create used your own idempotency key, so an earlier call may have made it; "
    "check it, and delete it if it should not run."
)


class FakeServer:
    """A sandboxd that answers GET /v1/confidential with ``info`` (or
    ``info_status``), POST /v1/sandboxes with a confidential sandbox whose
    record ``reply(box)`` makes (after any ``post_statuses`` first), name
    lookups with none, and DELETE with 204. ``requests`` holds (method,
    path, headers, body) for each request."""

    def __init__(self, test, owner="team:acme"):
        self.info_status = 200
        self.info = {
            "available": True,
            "profiles": ["sealed"],
            "env_key": {"key_arn": ARN, "public_key": ENV_KEY_B64, "alg": "aerolvm-envbox/1"},
            "owner": owner,
        }
        self.post_statuses = []
        self.reply = _sealed_reply
        self.requests = []
        self.lock = threading.Lock()
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload=None):
                raw = b"" if payload is None else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                path = urllib.parse.urlparse(self.path).path
                with fake.lock:
                    fake.requests.append((self.command, self.path, dict(self.headers), body))
                    status = fake.post_statuses.pop(0) if self.command == "POST" and fake.post_statuses else None
                if self.command == "GET" and path == "/v1/confidential":
                    if fake.info_status != 200:
                        self._send(fake.info_status, {"error": "404 page not found"})
                    else:
                        self._send(200, fake.info)
                elif self.command == "GET" and path == "/v1/sandboxes":
                    self._send(200, [])
                elif self.command == "POST" and path == "/v1/sandboxes":
                    if status is not None:
                        self._send(status, {"error": "busy", "code": "overloaded"})
                        return
                    sent = json.loads(body)
                    box = base64.b64decode(sent.get("confidential", {}).get("sealed_env") or "")
                    sandbox = {"id": "sb-sealed", "image": sent.get("image"), "status": "started", "runtime": "firecracker-nitro"}
                    sandbox["confidential"] = fake.reply(box)
                    self._send(201, sandbox)
                elif self.command == "DELETE":
                    self._send(204)
                else:
                    self._send(404, {"error": "not found"})

            do_GET = do_POST = do_DELETE = _answer

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.url = "http://127.0.0.1:%d" % server.server_port

    def client(self):
        return MicroVM(self.url, "pat", config=_FAST)

    def calls(self):
        return [(method, urllib.parse.urlparse(path).path) for method, path, _, _ in self.requests]

    def posts(self):
        return [r for r in self.requests if r[0] == "POST"]


class EnvboxFormatTests(unittest.TestCase):
    """The parts of the format that need no crypto: the env's JSON, the
    refusals, the command text and the header's checks."""

    def test_the_public_names(self):
        import microvm
        from microvm import client as client_module

        for name in ("MicroVMSealedEnvError", "ConfidentialEnvKey"):
            self.assertIn(name, microvm.__all__)
        self.assertIs(microvm.MicroVMSealedEnvError, client_module.MicroVMSealedEnvError)
        self.assertTrue(issubclass(MicroVMSealedEnvError, MicroVMError))
        self.assertTrue(issubclass(MicroVMSealedEnvError, ValueError))
        # The envelope is internal: the package does not export it.
        self.assertFalse(any("envbox" in name.lower() for name in microvm.__all__))

    def test_env_encodes_as_go_does(self):
        for case in VECTORS["cases"] + GO_VECTORS["cases"]:
            with self.subTest(case["name"]):
                self.assertEqual(_envbox.encode_env(case["env"]), case["plaintext"].encode("utf-8"))

    def test_refused_envs(self):
        for case in GO_VECTORS["refused_envs"]:
            with self.subTest(case["name"]):
                with self.assertRaises(MicroVMSealedEnvError) as ctx:
                    _envbox.encode_env(case["env"])
                self.assertIn(case["want"], str(ctx.exception))
                self.assertTrue(str(ctx.exception).startswith("sealed env: "))

    def test_limits_and_text_that_is_not_utf8(self):
        many = {"VAR_%04d" % i: "v" for i in range(1025)}
        with self.assertRaises(MicroVMSealedEnvError) as ctx:
            _envbox.encode_env(many)
        self.assertEqual(str(ctx.exception), "sealed env: an env of 1025 names, not 1 to 1024")
        del many["VAR_1024"]
        self.assertTrue(_envbox.encode_env(many).startswith(b'{"VAR_0000":"v",'))
        # A str can hold a lone surrogate; Go's strings cannot.
        for env in ({"A\ud800": "v"}, {"A": "secret\udfff"}):
            with self.subTest(env=ascii(env)):
                with self.assertRaises(MicroVMSealedEnvError) as ctx:
                    _envbox.encode_env(env)
                self.assertEqual(str(ctx.exception), "sealed env: a name or a value is not valid UTF-8")
        for env in ({"A": 1}, {1: "v"}, ["A"]):
            with self.assertRaises(TypeError):
                _envbox.encode_env(env)

    def test_escapes_are_go_s(self):
        # Go's encoder with SetEscapeHTML(false), not Python's json module.
        env = {"K": '"\\/<>&\x7f\x01\b\f\n\r\t\x1f\u2028\u2029é'}
        self.assertEqual(
            _envbox.encode_env(env),
            '{"K":"\\"\\\\/<>&\x7f\\u0001\\b\\f\\n\\r\\t\\u001f\\u2028\\u2029é"}'.encode("utf-8"),
        )

    def test_command_vectors(self):
        for case in COMMAND_VECTORS["vectors"]:
            with self.subTest(case["name"]):
                self.assertEqual(_envbox.command_text(case["argv"]), case["cmd"])
                if "encoding_hex" in case:
                    self.assertEqual(_envbox.command_encoding(case["argv"]).hex(), case["encoding_hex"])
        for case in GO_VECTORS["cases"]:
            self.assertEqual(_envbox.command_text(case.get("argv") or []), case["command"])

    def test_header_checks(self):
        good = dict(key_arn=ARN, image=IMAGE_DIGEST, profile="sealed", owner="team:acme", command="image")
        _envbox.Header(**good).check()
        _envbox.Header(**dict(good, owner="")).check()
        for field, value, want in [
            ("key_arn", "", "the env key's ARN is empty, too long or not plain text"),
            ("key_arn", "arn with space", "the env key's ARN is empty, too long or not plain text"),
            ("key_arn", "a" * 2049, "the env key's ARN is empty, too long or not plain text"),
            ("image", "app:latest", "the image is not named by its digest (sha256:<64 hex>)"),
            ("image", IMAGE_DIGEST + "\n", "the image is not named by its digest (sha256:<64 hex>)"),
            ("profile", "Sealed", "the profile is not a profile name"),
            ("profile", "s" * 33, "the profile is not a profile name"),
            ("owner", "team acme", "the owner is longer than 256 characters, or not printable ASCII without spaces"),
            ("owner", "o" * 257, "the owner is longer than 256 characters, or not printable ASCII without spaces"),
            ("owner", "café", "the owner is longer than 256 characters, or not printable ASCII without spaces"),
            ("command", "sh", 'the command is neither "image" nor a sha256 digest'),
        ]:
            with self.subTest(field=field, value=value[:20]):
                with self.assertRaises(MicroVMSealedEnvError) as ctx:
                    _envbox.Header(**dict(good, **{field: value})).check()
                self.assertEqual(str(ctx.exception), "sealed env: " + want)
        _envbox.Header(**dict(good, owner="o" * 256, key_arn="a" * 2048, profile="s" * 32)).check()

    def test_missing_cryptography_names_the_extra(self):
        # Runs with or without the package: hide it, as an install without
        # the extra has none. Nothing is sent.
        hidden = {name: None for name in list(sys.modules) if name == "cryptography" or name.startswith("cryptography.")}
        hidden["cryptography"] = None
        fake = FakeServer(self)
        with unittest.mock.patch.dict(sys.modules, hidden):
            with self.assertRaises(MicroVMSealedEnvError) as ctx:
                fake.client().create(image=IMAGE, confidential={"env": {"A": "canary-value"}, "env_key": ENV_KEY_B64})
        self.assertIn('pip install "aerolvm-sdk[confidential]"', str(ctx.exception))
        self.assertEqual(fake.requests, [])


@needs_crypto
class EnvboxVectorTests(unittest.TestCase):
    """Every SDK makes pkg/envbox's boxes byte for byte, so the guest opens
    what it sends."""

    def test_vectors_byte_for_byte(self):
        for source, vectors in (("vectors.json", VECTORS), ("go_vectors.json", GO_VECTORS)):
            der = base64.b64decode(vectors["env_key_public_key"])
            for case in vectors["cases"]:
                with self.subTest(source=source, case=case["name"]):
                    header = _envbox.Header(
                        key_arn=case["key_arn"], image=case["image"], profile=case["profile"],
                        owner=case["owner"], command=case["command"],
                    )
                    box = _envbox._seal_with(
                        bytes.fromhex(case["ephemeral_private_key"]), bytes.fromhex(case["nonce"]), der, header, case["env"]
                    )
                    self.assertEqual(base64.b64encode(box).decode("ascii"), case["box"])
                    one_time = base64.b64decode(case["ephemeral_public_key"])
                    encoded = base64.b64decode(case["header"])
                    self.assertEqual(
                        _envbox.Header(
                            key_arn=case["key_arn"], image=case["image"], profile=case["profile"],
                            owner=case["owner"], command=case["command"], ephemeral_key=one_time,
                        ).encode(),
                        encoded,
                    )
                    self.assertTrue(box.startswith(encoded))
                    self.assertEqual(
                        _envbox.aes_key(bytes.fromhex(case["shared_secret"]), encoded).hex(), case["aes_key"]
                    )
                    self.assertEqual(_envbox.digest(box), case["digest"])
                    opened, env = open_box(box)
                    self.assertEqual(env, case["env"])
                    self.assertEqual(opened["one_time_key"], one_time)

    def test_refused_keys(self):
        for case in GO_VECTORS["refused_keys"]:
            with self.subTest(case["name"]):
                der = base64.b64decode(case["key"])
                for given in (der, case["key"]):
                    with self.assertRaises(MicroVMSealedEnvError) as ctx:
                        _envbox.parse_public_key(_envbox.env_key_der(given))
                    text = str(ctx.exception)
                    self.assertTrue(any(want in text for want in case["want_any"]), text)
                    self.assertTrue(text.startswith("sealed env: the env key: "), text)

    def test_env_key_forms(self):
        for name, given in [
            ("DER bytes", ENV_KEY_DER),
            ("DER bytearray", bytearray(ENV_KEY_DER)),
            ("base64", ENV_KEY_B64),
            ("base64 bytes with a newline", (ENV_KEY_B64 + "\n").encode()),
            ("base64 in lines", ENV_KEY_B64[:40] + "\n  " + ENV_KEY_B64[40:]),
            ("PEM", ENV_KEY_PEM),
            ("PEM bytes, CRLF", ENV_KEY_PEM.replace("\n", "\r\n").encode()),
            ("PEM, spaces around", "  \n" + ENV_KEY_PEM + "\n\n"),
        ]:
            with self.subTest(name):
                der = _envbox.env_key_der(given)
                self.assertEqual(der, ENV_KEY_DER)
                _envbox.parse_public_key(der)
        for name, given in [
            ("another PEM label", ENV_KEY_PEM.replace("PUBLIC KEY", "EC PUBLIC KEY")),
            ("PEM without its end", ENV_KEY_PEM.split("-----END")[0]),
            ("base64 without padding", ENV_KEY_B64.rstrip("=")),
            ("text", "not-a-key"),
            ("not UTF-8", b"\xff\xfe"),
        ]:
            with self.subTest(name):
                with self.assertRaises(MicroVMSealedEnvError) as ctx:
                    _envbox.parse_public_key(_envbox.env_key_der(given))
                self.assertEqual(str(ctx.exception), "sealed env: the env key: not a SubjectPublicKeyInfo")
        with self.assertRaises(TypeError):
            _envbox.env_key_der(12)

    def test_each_seal_is_new_and_opens(self):
        header = _envbox.Header(key_arn=ARN, image=IMAGE_DIGEST, profile="sealed", owner="team:acme", command="image")
        env = {"API_TOKEN": "canary-twice"}
        first = _envbox.seal(ENV_KEY_DER, header, env)
        second = _envbox.seal(ENV_KEY_DER, header, env)
        self.assertNotEqual(first, second)
        one, env_one = open_box(first)
        two, env_two = open_box(second)
        self.assertEqual((env_one, env_two), (env, env))
        self.assertNotEqual(one["one_time_key"], two["one_time_key"])
        self.assertNotEqual(one["nonce"], two["nonce"])
        self.assertEqual(len(one["one_time_key"]), 91)
        self.assertEqual((one["key_arn"], one["image"], one["profile"], one["owner"], one["command"]),
                         (ARN, IMAGE_DIGEST, "sealed", "team:acme", "image"))

    def test_a_box_over_64_kib_is_refused(self):
        header = _envbox.Header(key_arn=ARN, image=IMAGE_DIGEST, profile="sealed", owner="", command="image")
        with self.assertRaises(MicroVMSealedEnvError) as ctx:
            _envbox.seal(ENV_KEY_DER, header, {"BIG": "x" * 65536})
        self.assertRegex(str(ctx.exception), r"^sealed env: the sealed env is \d+ bytes, more than 65536$")
        self.assertLessEqual(len(_envbox.seal(ENV_KEY_DER, header, {"BIG": "x" * 65000})), 65536)

    def test_a_bad_header_is_refused_before_sealing(self):
        header = _envbox.Header(key_arn=ARN, image=IMAGE_DIGEST, profile="sealed", owner="team acme", command="image")
        with self.assertRaises(MicroVMSealedEnvError) as ctx:
            _envbox.seal(ENV_KEY_DER, header, {"A": "v"})
        self.assertIn("the owner is longer than 256 characters", str(ctx.exception))


class _Canary:
    """An env whose name and value no error text may hold."""

    CANARY_NAME = "CANARY_NAME_7f3a"
    CANARY_VALUE = "canary-value-9c2e"

    def sealed(self, **extra):
        confidential = {"env": {self.CANARY_NAME: self.CANARY_VALUE}, "env_key": ENV_KEY_B64}
        confidential.update(extra)
        return confidential

    def assert_private(self, err):
        for canary in (self.CANARY_NAME, self.CANARY_VALUE):
            self.assertNotIn(canary, str(err))

    def assert_refused_locally(self, cases):
        """Each (name, options, want) is refused with want, by create and
        get_or_create alike, before any request."""
        for name, options, want in cases:
            with self.subTest(name):
                fake = FakeServer(self)
                given = dict({"image": IMAGE}, **options)
                for call in (
                    lambda: fake.client().create(given),
                    lambda: fake.client().get_or_create("named", given),
                ):
                    with self.assertRaises(MicroVMSealedEnvError) as ctx:
                        call()
                    self.assertIn(want, str(ctx.exception))
                    self.assertIsInstance(ctx.exception, ValueError)
                    self.assertIsInstance(ctx.exception, MicroVMError)
                    self.assert_private(ctx.exception)
                self.assertEqual(fake.requests, [])


class SealedEnvOptionTests(_Canary, unittest.TestCase):
    """The refusals that come before the env key is read need no
    cryptography, so an install without the extra gets them too."""

    def test_refusals_before_the_key_send_nothing(self):
        env = {self.CANARY_NAME: self.CANARY_VALUE}
        self.assert_refused_locally([
            ("env without env_key", {"confidential": {"env": env}},
             "sealed env: confidential.env needs confidential.env_key: the env key's public key, as aws kms get-public-key prints it"),
            ("env_key without env", {"confidential": {"env_key": ENV_KEY_B64}},
             "sealed env: confidential.env_key without confidential.env: there is no env to seal"),
            ("an empty env", {"confidential": {"env": {}, "env_key": ENV_KEY_B64}},
             "sealed env: an env of 0 names, not 1 to 1024"),
            ("too many names", {"confidential": {"env": {"V%d" % i: "v" for i in range(1025)}, "env_key": ENV_KEY_B64}},
             "sealed env: an env of 1025 names, not 1 to 1024"),
            ("a reserved name", {"confidential": {"env": {"sb_" + self.CANARY_NAME: self.CANARY_VALUE}, "env_key": ENV_KEY_B64}},
             "sealed env: names that start with SB_ or AEROLVM_ are AerolVM's own"),
            ("a NUL in a value", {"confidential": {"env": {self.CANARY_NAME: self.CANARY_VALUE + "\x00"}, "env_key": ENV_KEY_B64}},
             "sealed env: a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte"),
            ("a lone surrogate", {"confidential": {"env": {self.CANARY_NAME: self.CANARY_VALUE + "\ud800"}, "env_key": ENV_KEY_B64}},
             "sealed env: a name or a value is not valid UTF-8"),
            ("the open profile", {"confidential": self.sealed(profile="open")},
             'sealed env: a sealed env needs the "sealed" profile: with "open" the host can run commands in the guest and read the program\'s env'),
            ("plain env too", {"env": {"PLAIN": self.CANARY_VALUE}, "confidential": self.sealed()},
             "sealed env: plain env on a confidential create would reach the host in the clear; put it in confidential.env, which the SDK seals"),
        ])

    def test_wrong_env_types_send_nothing(self):
        for name, options in [
            ("env not a dict", {"confidential": {"env": ["A=1"], "env_key": ENV_KEY_B64}}),
            ("a value not a str", {"confidential": {"env": {"PORT": 8080}, "env_key": ENV_KEY_B64}}),
            ("env_key not text", {"confidential": {"env": {"A": "1"}, "env_key": 7}}),
        ]:
            with self.subTest(name):
                fake = FakeServer(self)
                with self.assertRaises(TypeError):
                    fake.client().create(dict({"image": IMAGE}, **options))
                self.assertEqual(fake.requests, [])


@needs_crypto
class SealedEnvCreateTests(_Canary, unittest.TestCase):
    """create seals the env, sends only the box, and checks what comes back."""

    def test_create_seals_and_sends_only_the_box(self):
        fake = FakeServer(self)
        options = {"image": IMAGE, "confidential": self.sealed(), "tags": {"t": "1"}}
        before = copy.deepcopy(options)
        sandbox = fake.client().create(options)

        self.assertEqual(options, before, "the caller's options are not changed")
        self.assertEqual(fake.calls(), [("GET", "/v1/confidential"), ("POST", "/v1/sandboxes")])
        raw = fake.posts()[0][3]
        for canary in (self.CANARY_NAME, self.CANARY_VALUE, "env_key"):
            self.assertNotIn(canary.encode(), raw)
        body = json.loads(raw)
        self.assertNotIn("env", body)
        self.assertEqual(body["runtime"], "firecracker-nitro")
        self.assertEqual(body["tags"], {"t": "1"})
        self.assertEqual(sorted(body["confidential"]), ["profile", "sealed_env"])
        self.assertEqual(body["confidential"]["profile"], "sealed")
        box = base64.b64decode(body["confidential"]["sealed_env"], validate=True)
        opened, env = open_box(box)
        self.assertEqual(env, {self.CANARY_NAME: self.CANARY_VALUE})
        self.assertEqual(
            (opened["key_arn"], opened["image"], opened["profile"], opened["owner"], opened["command"]),
            (ARN, IMAGE_DIGEST, "sealed", "team:acme", "image"),
        )
        self.assertEqual(sandbox.confidential, _sealed_reply(box))

    def test_both_spellings_and_a_command(self):
        fake = FakeServer(self, owner="")
        argv = ["/bin/app", "--port", "8080"]
        fake.client().create(
            image="  " + IMAGE + " ",
            container_command=argv,
            confidential={"profile": " Sealed ", "env": {"A": "1"}, "envKey": ENV_KEY_PEM.encode()},
        )
        opened, env = open_box(base64.b64decode(json.loads(fake.posts()[0][3])["confidential"]["sealed_env"]))
        self.assertEqual(env, {"A": "1"})
        self.assertEqual((opened["owner"], opened["command"]), ("", _envbox.command_text(argv)))

    def test_every_sealed_create_asks_the_server(self):
        # The owner depends on the credential and the key can change, so
        # the answer is never kept. Each call seals anew.
        fake = FakeServer(self)
        client = fake.client()
        client.create(image=IMAGE, confidential=self.sealed())
        client.create(image=IMAGE, confidential=self.sealed())
        self.assertEqual([c for c in fake.calls() if c[0] == "GET"], [("GET", "/v1/confidential")] * 2)
        first, second = (json.loads(p[3])["confidential"]["sealed_env"] for p in fake.posts())
        self.assertNotEqual(first, second)
        self.assertNotEqual(fake.posts()[0][2]["Idempotency-Key"], fake.posts()[1][2]["Idempotency-Key"])

    def test_get_or_create_seals(self):
        fake = FakeServer(self)
        sandbox, created = fake.client().get_or_create("named", image=IMAGE, confidential=self.sealed())
        self.assertTrue(created)
        self.assertEqual(sandbox.confidential["sealed_env"], True)
        self.assertEqual(
            fake.calls(), [("GET", "/v1/sandboxes"), ("GET", "/v1/confidential"), ("POST", "/v1/sandboxes")]
        )
        self.assertEqual(json.loads(fake.posts()[0][3])["name"], "named")

    def test_an_automatic_retry_resends_the_same_bytes(self):
        fake = FakeServer(self)
        fake.post_statuses = [503, 502]
        fake.client().create(image=IMAGE, confidential=self.sealed(), idempotency_key="mine-1")
        posts = fake.posts()
        self.assertEqual(len(posts), 3)
        self.assertEqual({p[3] for p in posts}, {posts[0][3]}, "one box, sealed once")
        self.assertEqual({p[2]["Idempotency-Key"] for p in posts}, {"mine-1"})
        self.assertEqual(len([c for c in fake.calls() if c[0] == "GET"]), 1)

    def test_server_refusals_send_no_create(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cases = [
            ("an old server", lambda f: setattr(f, "info_status", 404), MicroVMConfidentialUnsupportedError,
             "does not support confidential sandboxes"),
            ("no env key", lambda f: f.info.pop("env_key"), MicroVMConfidentialUnavailableError,
             "no node opens a sealed env now: GET /v1/confidential names no env key"),
            ("another key", lambda f: f.info["env_key"].update(public_key=base64.b64encode(other).decode()),
             MicroVMSealedEnvError,
             "sealed env: the server's env key (" + ARN + ") is not the key in confidential.env_key: "
             "seal with the public key of the key the server names, or fix the server's settings"),
            ("a key that is not base64", lambda f: f.info["env_key"].update(public_key="%%%"),
             MicroVMSealedEnvError, "is not the key in confidential.env_key"),
            ("another format", lambda f: f.info["env_key"].update(alg="aerolvm-envbox/2"), MicroVMSealedEnvError,
             'sealed env: the server\'s env key is for "aerolvm-envbox/2"; this SDK seals aerolvm-envbox/1 only: upgrade the SDK'),
            ("an owner the guest cannot measure", lambda f: f.info.update(owner="team acme"), MicroVMSealedEnvError,
             "the owner is longer than 256 characters"),
        ]
        for name, change, error, want in cases:
            with self.subTest(name):
                fake = FakeServer(self)
                change(fake)
                with self.assertRaises(error) as ctx:
                    fake.client().create(image=IMAGE, confidential=self.sealed())
                self.assertIn(want, str(ctx.exception))
                self.assert_private(ctx.exception)
                self.assertEqual(fake.calls(), [("GET", "/v1/confidential")])
                if error is MicroVMConfidentialUnavailableError:
                    self.assertIsInstance(ctx.exception, MicroVMConflictError)
                    self.assertEqual((ctx.exception.status_code, ctx.exception.code), (409, "confidential_unavailable"))

    def test_a_box_over_64_kib_sends_no_create(self):
        fake = FakeServer(self)
        with self.assertRaises(MicroVMSealedEnvError) as ctx:
            fake.client().create(image=IMAGE, confidential={"env": {"BIG": "x" * 65536}, "env_key": ENV_KEY_B64})
        self.assertIn("more than 65536", str(ctx.exception))
        self.assertEqual(fake.calls(), [("GET", "/v1/confidential")])

    def test_key_and_image_refusals_send_nothing(self):
        self.assert_refused_locally([
            ("an image by tag", {"image": "registry.example.com/team/app:1.0", "confidential": self.sealed()},
             "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it"),
            ("an image by a short digest", {"image": "app@sha256:abc", "confidential": self.sealed()},
             "the image must be named by its digest"),
            ("no image", {"image": None, "confidential": self.sealed()}, "the image must be named by its digest"),
            ("a bad key", {"confidential": self.sealed(env_key="not-a-key")},
             "sealed env: the env key: not a SubjectPublicKeyInfo"),
            ("a P-384 key", {"confidential": self.sealed(env_key=P384_KEY)},
             "sealed env: the env key: not a P-256 key (ECC_NIST_P256)"),
        ])

    def test_a_container_command_that_is_not_a_list_sends_nothing(self):
        fake = FakeServer(self)
        with self.assertRaises(TypeError):
            fake.client().create(image=IMAGE, container_command="sleep 1", confidential=self.sealed())
        self.assertEqual(fake.requests, [])

    def test_a_sandbox_that_did_not_get_its_box_is_deleted(self):
        # No idempotency_key: the SDK made a random one, so the sandbox
        # under it is this call's and is deleted.
        for name, reply, want in WRONG_REPLIES:
            with self.subTest(name):
                fake = FakeServer(self)
                fake.reply = reply
                with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
                    fake.client().create(image=IMAGE, confidential=self.sealed())
                self.assertEqual(ctx.exception.sandbox_id, "sb-sealed")
                self.assertIn("sandbox sb-sealed " + want + ":", str(ctx.exception))
                self.assertTrue(str(ctx.exception).endswith("It was deleted."))
                self.assertTrue(ctx.exception.deleted)
                self.assertTrue(fake.posts()[0][2]["Idempotency-Key"])
                self.assertEqual(fake.calls()[-1], ("DELETE", "/v1/sandboxes/sb-sealed"))
                self.assert_private(ctx.exception)

    def test_under_your_own_idempotency_key_a_wrong_sandbox_is_not_deleted(self):
        # The answer does not say whether the server made the sandbox or
        # replayed one an earlier call made under this key, so it is left
        # alone. Every reason, sealed or not, and get_or_create too.
        cases = [(name, reply, want, self.sealed()) for name, reply, want in WRONG_REPLIES]
        cases.append(("no env, no confidential", lambda box: None, "came back without confidential", {}))
        for name, reply, want, confidential in cases:
            for how, call in [
                ("create", lambda c, conf: c.create(image=IMAGE, confidential=conf, idempotency_key=" order-7 ")),
                ("idempotencyKey", lambda c, conf: c.create({"image": IMAGE, "confidential": conf, "idempotencyKey": "order-7"})),
                ("get_or_create", lambda c, conf: c.get_or_create("named", image=IMAGE, confidential=conf, idempotency_key="order-7")),
            ]:
                with self.subTest(name, how=how):
                    fake = FakeServer(self)
                    fake.reply = reply
                    with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
                        call(fake.client(), confidential)
                    self.assertEqual(ctx.exception.sandbox_id, "sb-sealed")
                    self.assertIn("sandbox sb-sealed " + want + ":", str(ctx.exception))
                    self.assertTrue(str(ctx.exception).endswith(NOT_DELETED), str(ctx.exception))
                    self.assertFalse(ctx.exception.deleted)
                    self.assertIsNone(ctx.exception.delete_error)
                    self.assertEqual({p[2]["Idempotency-Key"] for p in fake.posts()}, {"order-7"})
                    self.assertNotIn("DELETE", [method for method, _ in fake.calls()])
                    self.assert_private(ctx.exception)

    def test_a_create_that_seals_with_no_env_key_target_sends_nothing(self):
        # Not reachable today: a create that seals always asks the server
        # for the env key first. Forced here, so a later change to that step
        # cannot send a create without the env it was given.
        fake = FakeServer(self)
        client = fake.client()

        def no_target(options, sealing=None):
            return None
            yield  # a generator, like the step it stands in for

        client._op_prepare_confidential_create = no_target
        with self.assertRaises(MicroVMSealedEnvError) as ctx:
            client.create(image=IMAGE, confidential=self.sealed())
        self.assertEqual(str(ctx.exception), "sealed env: the server was not asked for the env key")
        self.assertEqual(fake.requests, [])

    def test_a_fluent_image_is_refused_before_its_build(self):
        # A build always names its image by a tag, so a sealed create with
        # an Image would fail after the build. It fails first, sending no
        # build, no GET /v1/confidential and no create.
        self.assert_refused_locally([
            ("an Image", {"image": Image.base("python:3.12").run_commands("pip install x"), "confidential": self.sealed()},
             "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it"),
            ("an Image from a digest", {"image": Image.base(IMAGE), "confidential": self.sealed()},
             "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it"),
        ])

    def test_a_confidential_create_without_env_is_unchanged(self):
        # No env and no env_key: the old path. Plain env is sent as it was
        # (the server answers 409), and the support check is kept.
        fake = FakeServer(self)
        fake.reply = lambda box: {"profile": "sealed"}
        client = fake.client()
        client.create(image=IMAGE, env={"PLAIN": "1"}, confidential={"profile": "sealed"})
        client.create(image=IMAGE, confidential={})
        self.assertEqual(
            fake.calls(), [("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes")]
        )
        first, second = (json.loads(p[3]) for p in fake.posts())
        self.assertEqual((first["env"], first["confidential"]), ({"PLAIN": "1"}, {"profile": "sealed"}))
        self.assertEqual(second["confidential"], {})

    def test_confidential_info_names_the_env_key_and_owner(self):
        fake = FakeServer(self)
        self.assertEqual(
            fake.client().confidential_info(),
            {
                "available": True,
                "profiles": ["sealed"],
                "owner": "team:acme",
                "env_key": {"key_arn": ARN, "public_key": ENV_KEY_B64, "alg": "aerolvm-envbox/1"},
            },
        )


@needs_crypto
@needs_httpx
class AsyncSealedEnvTests(unittest.TestCase):
    def test_async_create_seals_and_retries_the_same_bytes(self):
        from microvm import AsyncMicroVM

        fake = FakeServer(self)
        fake.post_statuses = [503]

        async def go():
            async with AsyncMicroVM(fake.url, "pat", config=_FAST) as client:
                first = await client.create(image=IMAGE, confidential={"env": {"A": "canary-async"}, "env_key": ENV_KEY_B64})
                await client.create(image=IMAGE, confidential={"env": {"A": "canary-async"}, "env_key": ENV_KEY_DER})
                with self.assertRaises(MicroVMSealedEnvError):
                    await client.create(image=IMAGE, confidential={"env": {"A": "1"}})
                return first

        first = asyncio.run(go())
        self.assertEqual(
            fake.calls(),
            [("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes"),
             ("GET", "/v1/confidential"), ("POST", "/v1/sandboxes")],
        )
        posts = fake.posts()
        self.assertEqual(posts[0][3], posts[1][3])
        self.assertEqual(posts[0][2]["Idempotency-Key"], posts[1][2]["Idempotency-Key"])
        box = base64.b64decode(json.loads(posts[0][3])["confidential"]["sealed_env"])
        self.assertEqual(open_box(box)[1], {"A": "canary-async"})
        self.assertNotIn(b"canary-async", posts[0][3])
        self.assertEqual(first.confidential, _sealed_reply(box))

    def test_async_under_your_own_idempotency_key_a_wrong_sandbox_is_not_deleted(self):
        from microvm import AsyncMicroVM

        fake = FakeServer(self)
        fake.reply = lambda box: {"profile": "sealed"}

        async def go():
            async with AsyncMicroVM(fake.url, "pat", config=_FAST) as client:
                with self.assertRaises(MicroVMConfidentialUnsupportedError) as own:
                    await client.create(
                        image=IMAGE, confidential={"env": {"A": "canary-async"}, "env_key": ENV_KEY_B64}, idempotency_key="order-7"
                    )
                with self.assertRaises(MicroVMConfidentialUnsupportedError) as minted:
                    await client.create(image=IMAGE, confidential={"env": {"A": "canary-async"}, "env_key": ENV_KEY_B64})
                return own.exception, minted.exception

        own, minted = asyncio.run(go())
        self.assertEqual(own.sandbox_id, "sb-sealed")
        self.assertIn("sandbox sb-sealed came back without its sealed env:", str(own))
        self.assertTrue(str(own).endswith(NOT_DELETED))
        self.assertTrue(str(minted).endswith("It was deleted."))
        self.assertNotIn("canary-async", str(own) + str(minted))
        self.assertEqual(
            fake.calls(),
            [("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"),
             ("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"), ("DELETE", "/v1/sandboxes/sb-sealed")],
        )


@needs_crypto
class SDKBoxesTests(unittest.TestCase):
    """pkg/envbox TestSDKBoxes (and the guest's init) open what this SDK's
    create sends. ENVBOX_WRITE_SDK_BOXES=1 rewrites the file it reads."""

    def run_scenarios(self):
        creates = []
        for scenario in SCENARIOS:
            fake = FakeServer(self, owner=scenario["owner"])
            options = copy.deepcopy(scenario["options"])
            fake.client().create(options)
            self.assertEqual(options, scenario["options"])
            raw = fake.posts()[0][3]
            request = json.loads(raw)
            env = scenario["options"]["confidential"]["env"]
            self.assertFalse(request.get("env"))
            for value in env.values():
                if len(value) >= 6:
                    self.assertNotIn(json.dumps(value)[1:-1].encode(), raw)
            self.assertEqual(request["confidential"]["profile"], "sealed")
            opened, opened_env = open_box(base64.b64decode(request["confidential"]["sealed_env"]))
            self.assertEqual(opened_env, env)
            self.assertEqual(
                (opened["key_arn"], opened["owner"], opened["image"], opened["profile"], opened["command"]),
                (ARN, scenario["owner"], IMAGE_DIGEST, "sealed", _envbox.command_text(scenario["argv"])),
            )
            creates.append(
                {"name": scenario["name"], "owner": scenario["owner"], "key_arn": ARN, "env": env, "request": request}
            )
        return creates

    def test_sdk_boxes(self):
        creates = self.run_scenarios()
        if os.environ.get("ENVBOX_WRITE_SDK_BOXES") == "1":
            doc = {
                "comment": "Boxes made by sdk/python's create path against a fake server (tests/test_sealed_env.py). "
                "pkg/envbox TestSDKBoxes and cmd/aerolvm-guest-init TestEnvBoxSDKBoxes open them. "
                "Rewrite: ENVBOX_WRITE_SDK_BOXES=1 python -m unittest discover -s tests (in sdk/python).",
                "sdk": "python",
                "creates": creates,
            }
            SDK_BOXES.parent.mkdir(parents=True, exist_ok=True)
            SDK_BOXES.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if not SDK_BOXES.exists():
            self.skipTest(f"{SDK_BOXES} is not written yet: ENVBOX_WRITE_SDK_BOXES=1 writes it")
        committed = _load(SDK_BOXES)
        self.assertEqual(committed["sdk"], "python")
        self.assertEqual([c["name"] for c in committed["creates"]], [s["name"] for s in SCENARIOS])
        for create in committed["creates"]:
            with self.subTest(create["name"]):
                box = base64.b64decode(create["request"]["confidential"]["sealed_env"])
                opened, env = open_box(box)
                self.assertEqual(env, create["env"])
                self.assertEqual((opened["key_arn"], opened["owner"]), (create["key_arn"], create["owner"]))
                self.assertFalse(create["request"].get("env"))


if __name__ == "__main__":
    unittest.main()
