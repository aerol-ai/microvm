"""Confidential sandboxes: the create option, the one-time support check,
confidential_info(), sandbox.confidential and the typed 409."""

import asyncio
import json
import unittest

from microvm import (
    MicroVM,
    MicroVMConfidentialUnavailableError,
    MicroVMConfidentialUnsupportedError,
    MicroVMConflictError,
    MicroVMHTTPError,
)
from microvm.client import _from_api_sandbox, _new_http_error, _to_api_create_options

try:
    import httpx
except ImportError:  # the sync-only install
    httpx = None

DIGEST_IMAGE = "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _sandbox(**extra):
    body = {"id": "sb-conf", "image": DIGEST_IMAGE, "status": "started", "runtime": "firecracker-nitro"}
    body.update(extra)
    return body


class ConfidentialRecordingMicroVM(MicroVM):
    """Answers GET /v1/confidential with ``info`` (a dict, or an error to
    raise), POST /v1/sandboxes with ``create`` and DELETE with ``delete``."""

    def __init__(self, info, create=None, delete=None) -> None:
        super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")
        self.info = info
        self.create_reply = create if create is not None else _sandbox(confidential={"profile": "sealed"})
        self.delete_reply = delete
        self.calls = []

    def _do_json(self, method, path, payload, *, idempotent=True, headers=None):  # type: ignore[override]
        self.calls.append((method, path, payload))
        if method == "DELETE":
            reply = self.delete_reply
        else:
            reply = self.info if path == "/v1/confidential" else self.create_reply
        if isinstance(reply, Exception):
            raise reply
        return reply


class ConfidentialTests(unittest.TestCase):
    def test_create_option_maps_to_the_wire(self):
        self.assertEqual(_to_api_create_options({"image": "a", "confidential": {"profile": "open"}})["confidential"], {"profile": "open"})
        # An empty object asks for any profile, so it is still sent.
        self.assertEqual(_to_api_create_options({"image": "a", "confidential": {}})["confidential"], {})
        self.assertNotIn("confidential", _to_api_create_options({"image": "a"}))

    def test_sandbox_view(self):
        self.assertEqual(_from_api_sandbox(_sandbox(confidential={"profile": "sealed"}))["confidential"], {"profile": "sealed"})
        self.assertNotIn("confidential", _from_api_sandbox(_sandbox()))
        sealed = {"profile": "sealed", "sealed_env": True, "env_digest": "sha256:ab"}
        self.assertEqual(_from_api_sandbox(_sandbox(confidential=sealed))["confidential"], sealed)
        self.assertEqual(
            _from_api_sandbox(_sandbox(confidential={"profile": "sealed", "sealed_env": False, "env_digest": ""}))["confidential"],
            {"profile": "sealed"},
        )

    def test_confidential_info(self):
        for reply, want in [
            ({"available": True, "profiles": ["open", "sealed"]}, {"available": True, "profiles": ["open", "sealed"], "owner": ""}),
            ({"available": False, "profiles": None}, {"available": False, "profiles": [], "owner": ""}),
            ({}, {"available": False, "profiles": [], "owner": ""}),
            (None, {"available": False, "profiles": [], "owner": ""}),
            # The sealed-env fields: the owner always, the env key when a
            # node opens sealed env.
            (
                {"available": True, "profiles": ["sealed"], "owner": "team:acme",
                 "env_key": {"key_arn": "arn:k", "public_key": "MFkw", "alg": "aerolvm-envbox/1"}},
                {"available": True, "profiles": ["sealed"], "owner": "team:acme",
                 "env_key": {"key_arn": "arn:k", "public_key": "MFkw", "alg": "aerolvm-envbox/1"}},
            ),
            ({"available": True, "profiles": ["sealed"], "env_key": None}, {"available": True, "profiles": ["sealed"], "owner": ""}),
        ]:
            client = ConfidentialRecordingMicroVM(reply)
            self.assertEqual(client.confidential_info(), want)
            self.assertEqual([(m, p) for m, p, _ in client.calls], [("GET", "/v1/confidential")])

    def test_create_checks_the_server_once(self):
        client = ConfidentialRecordingMicroVM({"available": True, "profiles": ["sealed"]})
        plain = client.create(image="alpine")
        options = {"image": DIGEST_IMAGE, "confidential": {"profile": "sealed"}}
        sandbox = client.create(options)
        client.create(image=DIGEST_IMAGE, runtime="firecracker-nitro", confidential={})

        self.assertEqual(sandbox.confidential, {"profile": "sealed"})
        self.assertNotIn("runtime", options, "the caller's options are not changed")
        self.assertEqual(
            [(m, p) for m, p, _ in client.calls],
            [("POST", "/v1/sandboxes"), ("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes")],
        )
        self.assertNotIn("confidential", client.calls[0][2])
        self.assertNotIn("runtime", client.calls[0][2])
        self.assertEqual(client.calls[2][2]["confidential"], {"profile": "sealed"})
        self.assertEqual(client.calls[2][2]["runtime"], "firecracker-nitro")
        self.assertEqual(client.calls[3][2]["confidential"], {})
        # The plain create got a confidential reply from this fake, so read a
        # real plain one: it has no profile.
        self.assertIsNotNone(plain.confidential)
        client.create_reply = _sandbox()
        self.assertIsNone(client.create(image="alpine").confidential)

    def test_create_on_an_old_server_is_not_sent(self):
        client = ConfidentialRecordingMicroVM(_new_http_error(404, "404 page not found"))
        for _ in range(2):
            with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
                client.create(image=DIGEST_IMAGE, confidential={})
            self.assertIn("does not support confidential sandboxes", str(ctx.exception))
            self.assertIsNone(ctx.exception.__cause__)
        # A "no" is not kept, so each call asks; nothing was created.
        self.assertEqual([(m, p) for m, p, _ in client.calls], [("GET", "/v1/confidential")] * 2)

    def test_a_confidential_option_that_is_not_a_dict_is_refused(self):
        # The body carries only a dict, so these would be dropped and the
        # create would not ask to be confidential. Refused before any call.
        for value in (True, False, "sealed", ["sealed"], 1):
            with self.subTest(value=value):
                client = ConfidentialRecordingMicroVM({"available": True, "profiles": ["sealed"]})
                with self.assertRaises(TypeError) as ctx:
                    client.create(image=DIGEST_IMAGE, confidential=value)
                self.assertIn("confidential must be a dict", str(ctx.exception))
                with self.assertRaises(TypeError):
                    client.create({"image": DIGEST_IMAGE, "confidential": value})
                with self.assertRaises(TypeError):
                    client.get_or_create("named", image=DIGEST_IMAGE, confidential=value)
                self.assertEqual(client.calls, [])
        # None is the option left out: a plain create, no check.
        client = ConfidentialRecordingMicroVM({"available": True, "profiles": ["sealed"]}, create=_sandbox())
        client.create(image="alpine", confidential=None)
        self.assertEqual([(m, p) for m, p, _ in client.calls], [("POST", "/v1/sandboxes")])

    def test_a_failed_check_is_raised_as_it_is(self):
        client = ConfidentialRecordingMicroVM(_new_http_error(403, "forbidden"))
        with self.assertRaises(MicroVMHTTPError) as ctx:
            client.create(image=DIGEST_IMAGE, confidential={})
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(len(client.calls), 1)

    def test_unavailable_is_a_typed_conflict(self):
        message = 'confidential_unavailable: no node runs confidential sandboxes with the "open" profile'
        client = ConfidentialRecordingMicroVM(
            {"available": True, "profiles": ["sealed"]},
            create=_new_http_error(409, message, code="confidential_unavailable"),
        )
        with self.assertRaises(MicroVMConfidentialUnavailableError) as ctx:
            client.create(image=DIGEST_IMAGE, confidential={"profile": "open"})
        self.assertIsInstance(ctx.exception, MicroVMConflictError)
        self.assertEqual((ctx.exception.status_code, ctx.exception.code, str(ctx.exception)), (409, "confidential_unavailable", message))
        # Another 409 stays a plain conflict.
        other = _new_http_error(409, "refused", code="confidential_refused")
        self.assertIsInstance(other, MicroVMConflictError)
        self.assertNotIsInstance(other, MicroVMConfidentialUnavailableError)

    # Behind a load balancer the check can reach an upgraded server while
    # the create reaches an older one that drops the option. A sandbox that
    # comes back without confidential, or with another profile, is deleted
    # and the create fails with the unsupported error naming it.
    def test_create_that_comes_back_ordinary_is_deleted_and_refused(self):
        info = {"available": True, "profiles": ["sealed"]}
        for name, asked, reply, want in [
            ("present", {"profile": "sealed"}, _sandbox(confidential={"profile": "sealed"}), None),
            ("present, any profile", {}, _sandbox(confidential={"profile": "open"}), None),
            ("present, profile case", {"profile": " Sealed "}, _sandbox(confidential={"profile": "sealed"}), None),
            ("missing", {}, _sandbox(), "sandbox sb-conf came back without confidential"),
            ("other profile", {"profile": "sealed"}, _sandbox(confidential={"profile": "open"}),
             'sandbox sb-conf came back with profile "open", not "sealed"'),
        ]:
            with self.subTest(name):
                client = ConfidentialRecordingMicroVM(info, create=reply)
                if want is None:
                    self.assertEqual(client.create(image=DIGEST_IMAGE, confidential=asked).id, "sb-conf")
                    self.assertNotIn("DELETE", [m for m, _, _ in client.calls])
                    continue
                with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
                    client.create(image=DIGEST_IMAGE, confidential=asked)
                self.assertEqual(ctx.exception.sandbox_id, "sb-conf")
                self.assertIsNone(ctx.exception.delete_error)
                self.assertIn(want, str(ctx.exception))
                self.assertTrue(str(ctx.exception).endswith("It was deleted."), str(ctx.exception))
                self.assertEqual(client.calls[-1][:2], ("DELETE", "/v1/sandboxes/sb-conf"))

    def test_a_failed_delete_is_still_refused_and_names_the_sandbox(self):
        info = {"available": True, "profiles": ["sealed"]}
        failure = _new_http_error(500, "disk on fire")
        client = ConfidentialRecordingMicroVM(info, create=_sandbox(), delete=failure)
        with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
            client.create(image=DIGEST_IMAGE, confidential={})
        self.assertEqual(ctx.exception.sandbox_id, "sb-conf")
        self.assertIs(ctx.exception.delete_error, failure)
        self.assertIs(ctx.exception.__cause__, failure)
        self.assertIn("sandbox sb-conf came back without confidential", str(ctx.exception))
        self.assertIn("Deleting it failed (", str(ctx.exception))
        self.assertIn("disk on fire", str(ctx.exception))
        self.assertTrue(str(ctx.exception).endswith("delete it yourself."))
        self.assertEqual([m for m, _, _ in client.calls].count("DELETE"), 1)

        # A 404 on the delete means it is gone: that counts as deleted.
        gone = ConfidentialRecordingMicroVM(info, create=_sandbox(), delete=_new_http_error(404, "not found"))
        with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
            gone.create(image=DIGEST_IMAGE, confidential={})
        self.assertIsNone(ctx.exception.delete_error)
        self.assertTrue(str(ctx.exception).endswith("It was deleted."))


@unittest.skipIf(httpx is None, "AsyncMicroVM needs the optional httpx")
class AsyncConfidentialTests(unittest.TestCase):
    def test_async_create_checks_once_and_reads_info(self):
        from microvm import AsyncMicroVM

        seen = []

        def handler(request):
            body = json.loads(request.content) if request.content else None
            seen.append((request.method, request.url.path, body))
            if request.url.path == "/v1/confidential":
                return httpx.Response(200, json={"available": True, "profiles": ["sealed"]})
            return httpx.Response(201, json=_sandbox(confidential={"profile": "sealed"}))

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
                client = AsyncMicroVM("http://sandboxd.test", "pat", http_client=http)
                try:
                    info = await client.confidential_info()
                    first = await client.create(image=DIGEST_IMAGE, confidential={"profile": "sealed"})
                    await client.create(image=DIGEST_IMAGE, confidential={})
                    return info, first
                finally:
                    await client.close()

        info, first = asyncio.run(go())
        self.assertEqual(info, {"available": True, "profiles": ["sealed"], "owner": ""})
        self.assertEqual(first.confidential, {"profile": "sealed"})
        self.assertEqual(
            [(m, p) for m, p, _ in seen],
            [("GET", "/v1/confidential"), ("GET", "/v1/confidential"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes")],
        )
        self.assertEqual(seen[2][2]["runtime"], "firecracker-nitro")

    def test_async_old_server(self):
        from microvm import AsyncMicroVM

        def handler(request):
            return httpx.Response(404, text="404 page not found")

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
                client = AsyncMicroVM("http://sandboxd.test", "pat", http_client=http)
                try:
                    await client.create(image=DIGEST_IMAGE, confidential={})
                finally:
                    await client.close()

        with self.assertRaises(MicroVMConfidentialUnsupportedError):
            asyncio.run(go())

    def test_async_ordinary_sandbox_is_deleted(self):
        from microvm import AsyncMicroVM

        seen = []

        def handler(request):
            seen.append((request.method, request.url.path))
            if request.url.path == "/v1/confidential":
                return httpx.Response(200, json={"available": True, "profiles": ["sealed"]})
            if request.method == "DELETE":
                return httpx.Response(204)
            return httpx.Response(201, json=_sandbox())

        async def go():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
                client = AsyncMicroVM("http://sandboxd.test", "pat", http_client=http)
                try:
                    await client.create(image=DIGEST_IMAGE, confidential={})
                finally:
                    await client.close()

        with self.assertRaises(MicroVMConfidentialUnsupportedError) as ctx:
            asyncio.run(go())
        self.assertEqual(ctx.exception.sandbox_id, "sb-conf")
        self.assertEqual(seen[-1], ("DELETE", "/v1/sandboxes/sb-conf"))


if __name__ == "__main__":
    unittest.main()
