import concurrent.futures
import email.utils
import http.client
import http.server
import json
import os
import signal
import socket
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

from microvm import Image
from microvm import client as client_module
from microvm.client import MicroVM, MicroVMError, MicroVMHTTPError, _to_api_create_options


class RecordingMicroVM(MicroVM):
    def __init__(self) -> None:
        super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")
        self.calls = []
        self.raw_calls = []
        self.non_idempotent_calls = []
        self.headers = []

    def _do_json(self, method, path, payload, *, idempotent=True, headers=None):  # type: ignore[override]
        self.calls.append((method, path, payload))
        self.headers.append(dict(headers or {}))
        if not idempotent:
            self.non_idempotent_calls.append((method, path))
        if method == "POST" and path == "/v1/images/build":
            return {"image": "aerolvm-build/abc123:latest"}
        if method == "POST" and path == "/v1/sandboxes":
            return {
                "id": "sb-1",
                "image": "ubuntu:22.04",
                "status": "started",
                "public_url": "https://sb-1.example.com",
                "cpu": 2,
                "memory_mb": 2048,
                "disk_gb": 20,
                "os_user": "root",
                "network_block_all": True,
                "toolbox_enabled": True,
                "ssh_public_key": "ssh-ed25519 AAAA sandbox",
                "ssh_private_key": "PRIVATE",
                "exposed_ports": [],
                "created_at": "2026-05-07T10:00:00Z",
                "updated_at": "2026-05-07T10:00:00Z",
                "last_active_at": "2026-05-07T10:00:00Z",
                "lifecycle": payload.get("lifecycle", {}),
                "failover": payload.get("failover"),
            }
        if method == "PUT" and path == "/v1/sandboxes/sb-1/lifecycle":
            return {
                "id": "sb-1",
                "image": "ubuntu:22.04",
                "status": "started",
                "public_url": "https://sb-1.example.com",
                "cpu": 2,
                "memory_mb": 2048,
                "disk_gb": 20,
                "os_user": "root",
                "network_block_all": True,
                "toolbox_enabled": True,
                "ssh_public_key": "ssh-ed25519 AAAA sandbox",
                "exposed_ports": [],
                "created_at": "2026-05-07T10:00:00Z",
                "updated_at": "2026-05-07T11:00:00Z",
                "last_active_at": "2026-05-07T10:30:00Z",
                "lifecycle": payload,
            }
        if method == "POST" and path == "/v1/sandboxes/sb-1/snapshot":
            return {
                "name": payload.get("name", "snapshots/default:v1"),
                "image": payload.get("name", "snapshots/default:v1"),
                "image_id": "sha256:snap-1",
                "source_sandbox_id": "sb-1",
                "created_at": "2026-05-14T10:00:00Z",
            }
        if method == "POST" and path == "/v1/snapshots":
            return {
                "name": payload.get("name", "snapshots/default:v1"),
                "image": payload.get("image") or "snapshots/built:resolved",
                "image_id": "sha256:snap-2",
                "source_sandbox_id": "",
                "created_at": "2026-05-15T10:00:00Z",
                "entrypoint": payload.get("entrypoint") or [],
                "region_id": payload.get("region_id", ""),
                "cpu": payload.get("cpu", 0),
                "gpu": payload.get("gpu", 0),
                "memory_mb": payload.get("memory_mb", 0),
                "disk_gb": payload.get("disk_gb", 0),
            }
        if method == "GET" and (path == "/v1/snapshots" or path.startswith("/v1/snapshots?")):
            return {
                "snapshots": [
                    {
                        "name": "snapshots/a:v1",
                        "image": "snapshots/a:v1",
                        "image_id": "sha256:a",
                        "source_sandbox_id": "sb-a",
                        "created_at": "2026-05-16T10:00:00Z",
                    }
                ],
                "has_more": True,
            }
        if method == "GET" and path.startswith("/v1/snapshots/"):
            name = urllib.parse.unquote(path[len("/v1/snapshots/"):])
            return {
                "name": name,
                "image": "snapshots/built:resolved",
                "image_id": "sha256:snap-get",
                "source_sandbox_id": "sb-1",
                "created_at": "2026-05-16T10:00:00Z",
                "region_id": "us",
                "cpu": 2,
                "gpu": 0,
                "memory_mb": 2048,
                "disk_gb": 20,
            }
        if method == "DELETE" and path.startswith("/v1/snapshots/"):
            return None
        if path == "/v1/sandboxes/sb-1/network/learned":
            return {
                "mode": "learn",
                "truncated": True,
                "entries": [{"host": "pypi.org", "ports": [443], "first_seen": "a", "last_seen": "b", "hits": 2}],
                "cidrs": None,
                "suggested_allow_out": [],
                "suggested_profile": {"allow_out": ["x.example"], "description": "d"},
            }
        if path.startswith("/v1/teams/"):
            if method == "DELETE":
                return None
            return {
                "team": "risk", "max_sandboxes": 3, "max_cpu": 4.0, "generation": 1, "created_at": "c", "updated_at": "u",
                "usage": {"sandboxes": 2, "cpu": 1.5, "memory_mb": 1024},
            }
        if path.startswith("/v1/egress-profiles"):
            if method == "DELETE":
                return None
            if method == "GET" and path.startswith("/v1/egress-profiles?"):
                return {"profiles": [{"name": "python", "allow_out": ["pypi.org"], "generation": 1}], "next_cursor": "python"}
            return {"name": "python", "allow_out": (payload or {}).get("allow_out", ["pypi.org"]), "description": "pip", "generation": 2, "created_at": "c", "updated_at": "u"}
        if method == "PUT" and path == "/v1/sandboxes/sb-1/network/policy":
            out = {
                "network_block_all": payload.get("network_block_all", False),
                "network_allow_out": payload.get("network_allow_out") or None,
                "network_deny_out": payload.get("network_deny_out") or None,
            }
            if payload.get("network_allow_out"):
                out["egress_status"] = "active"
            if payload.get("network_egress_rules"):
                out["network_egress_rules"] = payload["network_egress_rules"]
            return out
        if method == "POST" and path == "/v1/network/policy/check":
            return {"allowed": True, "matched_rule": "*.github.com", "default_verdict": "deny", "outside_ceiling": "x.example"}
        if method == "GET" and path.startswith("/v1/sandboxes/sb-1/audit"):
            return {
                "events": [
                    {
                        "time": "2026-10-06T10:00:00Z",
                        "kind": "egress",
                        "result": "failure",
                        "reason": "host_not_allowed",
                        "destination": "evil.example:443",
                        "event_id": "ae-1",
                    },
                    {"time": "2026-10-06T10:00:01Z", "result": "gap", "kind": "gap", "dropped": 3},
                ],
                "coverage": {"answered": ["node-a"], "missing": None, "partial": False},
                "next_cursor": "c2",
            }
        if method == "GET" and path == "/v1/sandboxes/sb-1/network/usage":
            return {
                "sandbox_id": "sb-1",
                "bytes_in": 1024,
                "bytes_out": 2048,
                "bytes_in_limit": 1048576,
                "bytes_out_limit": 0,
                "quota_exceeded": False,
                "last_sampled_at": "2026-05-15T10:00:00Z",
            }
        if method == "PATCH" and path == "/v1/sandboxes/sb-1/network/limits":
            return {
                "sandbox_id": "sb-1",
                "bytes_in": 1024,
                "bytes_out": 2048,
                "bytes_in_limit": payload.get("network_bytes_in_limit", 0) if payload else 0,
                "bytes_out_limit": payload.get("network_bytes_out_limit", 0) if payload else 0,
                "quota_exceeded": False,
                "quota_exceeded_at": "2026-05-15T09:00:00Z",
                "last_sampled_at": "2026-05-15T10:00:00Z",
            }
        if method == "GET" and path == "/v1/sandboxes/sb-1/mounts":
            return {
                "mounts": [
                    {
                        "type": "s3",
                        "target": "/workspace",
                        "source": "s3://bucket/prefix",
                        "options": {"region": "us-east-1"},
                        "read_only": True,
                        "has_credentials": True,
                    }
                ]
            }
        if method == "POST" and path == "/v1/sandboxes/sb-1/sessions":
            return {
                "id": "ses-1",
                "name": payload.get("name", "default"),
                "argv": payload.get("argv") or ["sh", "-c", payload.get("command", "")],
                "workdir": payload.get("workdir"),
                "pty": bool(payload.get("pty", False)),
                "status": "running",
                "exit_code": 0,
                "created_at": "2026-05-07T10:05:00Z",
                "started_at": "2026-05-07T10:05:01Z",
                "recording": True,
                "bytes": 0,
                "attached": 1,
            }
        if method == "GET" and path == "/v1/sandboxes/sb-1/sessions":
            return {
                "sessions": [
                    {
                        "id": "ses-1",
                        "name": "default",
                        "argv": ["bash"],
                        "pty": True,
                        "status": "running",
                        "exit_code": 0,
                        "created_at": "2026-05-07T10:05:00Z",
                        "started_at": "2026-05-07T10:05:01Z",
                        "recording": True,
                        "bytes": 12,
                        "attached": 1,
                    }
                ]
            }
        if method == "GET" and path == "/v1/sandboxes/sb-1/sessions/ses-1":
            return {
                "id": "ses-1",
                "name": "default",
                "argv": ["bash"],
                "workdir": "/workspace",
                "pty": True,
                "status": "running",
                "exit_code": 0,
                "created_at": "2026-05-07T10:05:00Z",
                "started_at": "2026-05-07T10:05:01Z",
                "recording": True,
                "bytes": 99,
                "attached": 2,
            }
        if method == "POST" and path == "/v1/sandboxes/sb-1/sessions/ses-1/signal":
            return {}
        if method == "POST" and path == "/v1/sandboxes/sb-1/sessions/ses-1/resize":
            return {}
        if method == "DELETE" and path == "/v1/sandboxes/sb-1/sessions/ses-1":
            return {}
        if method == "POST" and path.endswith("/process/execute"):
            return {
                "stdout": "ok",
                "stderr": "",
                "exit_code": 0,
                "duration_ms": 5,
            }
        if method == "GET" and path == "/health":
            return {
                "status": "ok",
                "sandboxes": 1,
                "docker": "ok",
                "caddy": "ok",
                "ssh_gateway": "disabled",
                "version": "dev",
            }
        raise AssertionError(f"unexpected call: {method} {path} {payload}")

    def _request(self, method, url, body=None, content_type=None, extra_headers=None):  # type: ignore[override]
        path = url.replace(self.api_url, "")
        self.raw_calls.append((method, path, body, content_type, extra_headers))
        if method == "GET" and path == "/v1/sandboxes/sb-1/sessions/ses-1/log":
            return b"session log"
        if method == "GET" and path == "/v1/sandboxes/sb-1/sessions/ses-1/recording":
            return b'{"version":2}'
        raise AssertionError(f"unexpected raw call: {method} {path}")


class FakeABNF:
    OPCODE_BINARY = 2


class FakeWebSocket:
    def __init__(self, responses):
        self.responses = list(responses)
        self.sent = []
        self.closed = False

    def send(self, payload, opcode=None):
        self.sent.append((payload, opcode))

    def recv(self):
        if not self.responses:
            raise RuntimeError("socket exhausted")
        return self.responses.pop(0)

    def close(self):
        self.closed = True


class FakeWebSocketModule:
    ABNF = FakeABNF

    def __init__(self, ws):
        self.ws = ws
        self.calls = []

    def create_connection(self, url, header, enable_multithread):
        self.calls.append((url, header, enable_multithread))
        return self.ws


class ClientTests(unittest.TestCase):
    def test_create_with_image_builds_before_create(self):
        client = RecordingMicroVM()

        sandbox = client.create(
            {
                "image": Image.base("ubuntu:22.04").run_commands("apt-get update", "apt-get install -y curl"),
            }
        )

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/images/build",
                {
                    "dockerfile_content": "FROM ubuntu:22.04\nRUN apt-get update\nRUN apt-get install -y curl\n",
                },
            ),
        )
        self.assertEqual(client.calls[1][0], "POST")
        self.assertEqual(client.calls[1][1], "/v1/sandboxes")
        self.assertEqual(client.calls[1][2]["image"], "aerolvm-build/abc123:latest")
        self.assertEqual(sandbox.id, "sb-1")

    def test_build_image_with_push_forwards_push_options(self):
        class PushRecordingMicroVM(RecordingMicroVM):
            def _do_json(self, method, path, payload):  # type: ignore[override]
                self.calls.append((method, path, payload))
                if method == "POST" and path == "/v1/images/build":
                    return {
                        "image": "aerolvm-build/abc123:latest",
                        "pushed": "ghcr.io/x/y:v1",
                    }
                return super()._do_json(method, path, payload)

        client = PushRecordingMicroVM()
        result = client.build_image_with_push(
            Image.base("alpine"),
            push={
                "registry": "ghcr.io/x/y",
                "tag": "v1",
                "server": "ghcr.io",
                "username": "u",
                "password": "p",
            },
        )

        self.assertEqual(result.image, "aerolvm-build/abc123:latest")
        self.assertEqual(result.pushed, "ghcr.io/x/y:v1")
        self.assertEqual(
            client.calls[-1],
            (
                "POST",
                "/v1/images/build",
                {
                    "dockerfile_content": "FROM alpine\n",
                    "push": {
                        "registry": "ghcr.io/x/y",
                        "username": "u",
                        "password": "p",
                        "tag": "v1",
                        "server": "ghcr.io",
                    },
                },
            ),
        )

    def test_build_image_with_push_rejects_missing_credentials(self):
        client = RecordingMicroVM()
        with self.assertRaisesRegex(ValueError, "push.registry is required"):
            client.build_image_with_push(
                Image.base("alpine"),
                push={"username": "u", "password": "p"},
            )
        with self.assertRaisesRegex(ValueError, r"push\.username and push\.password"):
            client.build_image_with_push(
                Image.base("alpine"),
                push={"registry": "ghcr.io/x/y", "password": "p"},
            )
        with self.assertRaisesRegex(ValueError, r"push\.username and push\.password"):
            client.build_image_with_push(
                Image.base("alpine"),
                push={"registry": "ghcr.io/x/y", "username": "u"},
            )

    def test_build_image_maps_404_to_actionable_error(self):
        class NotFoundBuildMicroVM(RecordingMicroVM):
            def _do_json(self, method, path, payload):  # type: ignore[override]
                if method == "POST" and path == "/v1/images/build":
                    raise client_module.MicroVMHTTPError(404, "Not Found")
                return super()._do_json(method, path, payload)

        client = NotFoundBuildMicroVM()

        with self.assertRaisesRegex(client_module.MicroVMError, "does not support Image builds"):
            client.build_image(Image.base("alpine"))

    def test_request_retries_421_misdirected(self):
        # 421: an owner answered for a sandbox it doesn't hold (connection
        # coalescing / stale route). The server closes the connection, so
        # the retry reconnects and the ingress re-routes it.
        import http.server
        import threading

        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                if len(hits) == 1:
                    self.send_response(421)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b'{"error": "misdirected request; reconnect"}')
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = "http://127.0.0.1:%d" % server.server_port
            client = MicroVM(base, "pat", config={"retry": {"maxRetries": 2, "baseDelayMs": 1, "maxDelayMs": 1}})
            self.assertEqual(client._request("GET", base + "/x"), b"ok")
            self.assertEqual(len(hits), 2)
        finally:
            server.shutdown()
            server.server_close()

    def test_create_serializes_selective_egress(self):
        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04", "networkAllowOut": ["1.1.1.0/24", "8.8.8.8/32"]})
        _, path, payload = client.calls[0]
        self.assertEqual(path, "/v1/sandboxes")
        self.assertEqual(payload["network_allow_out"], ["1.1.1.0/24", "8.8.8.8/32"])
        # network_deny_out is unset, so _compact() drops it from the body.
        self.assertNotIn("network_deny_out", payload)

    def test_create_accepts_keyword_arguments(self):
        cases = [
            ("dict", lambda c: c.create({"image": "python:3.12", "memoryMB": 512})),
            ("keywords camelCase", lambda c: c.create(image="python:3.12", memoryMB=512)),
            ("keywords snake_case", lambda c: c.create(image="python:3.12", memory_mb=512)),
            ("keyword overrides dict", lambda c: c.create({"image": "alpine", "memoryMB": 512}, image="python:3.12")),
        ]
        for name, call in cases:
            with self.subTest(name):
                client = RecordingMicroVM()
                sandbox = call(client)
                _, path, payload = client.calls[0]
                self.assertEqual(path, "/v1/sandboxes")
                self.assertEqual(payload["image"], "python:3.12")
                self.assertEqual(payload["memory_mb"], 512)
                self.assertEqual(sandbox.id, "sb-1")

    def test_sandbox_exec_accepts_plain_command_string(self):
        client = RecordingMicroVM()
        sandbox = client.create(image="ubuntu:22.04")

        sandbox.exec("echo hello")
        sandbox.exec({"command": "echo hello", "workDir": "/tmp"})

        exec_calls = [c for c in client.calls if c[1].endswith("/toolbox/process/execute")]
        self.assertEqual(
            exec_calls,
            [
                ("POST", "/v1/sandboxes/sb-1/toolbox/process/execute", {"command": "echo hello"}),
                ("POST", "/v1/sandboxes/sb-1/toolbox/process/execute", {"command": "echo hello", "workdir": "/tmp"}),
            ],
        )

    def test_create_serializes_allow_public_traffic(self):
        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04", "allowPublicTraffic": False})
        _, _, payload = client.calls[0]
        self.assertEqual(payload["allow_public_traffic"], False)

    def test_create_omits_allow_public_traffic_when_unset(self):
        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04"})
        _, _, payload = client.calls[0]
        self.assertNotIn("allow_public_traffic", payload)

    def test_create_serializes_mask_request_host(self):
        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04", "maskRequestHost": "localhost"})
        _, _, payload = client.calls[0]
        self.assertEqual(payload["mask_request_host"], "localhost")

    def test_create_serializes_gpus(self):
        cases = [
            (
                "camelCase deviceIDs",
                {"vendor": "nvidia", "count": 2, "deviceIDs": ["0", "GPU-abc"]},
                {"vendor": "nvidia", "count": 2, "device_ids": ["0", "GPU-abc"]},
            ),
            (
                "snake_case device_ids",
                {"vendor": "nvidia", "device_ids": ["1"]},
                {"vendor": "nvidia", "device_ids": ["1"]},
            ),
            ("all GPUs", {"vendor": "nvidia", "count": -1}, {"vendor": "nvidia", "count": -1}),
            ("vendor only", {"vendor": "amd"}, {"vendor": "amd"}),
        ]
        for name, gpus, want in cases:
            with self.subTest(name):
                client = RecordingMicroVM()
                client.create({"image": "ubuntu:22.04", "gpus": gpus})
                _, _, payload = client.calls[0]
                self.assertEqual(payload["gpus"], want)

        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04"})
        self.assertNotIn("gpus", client.calls[0][2])

    def test_create_serializes_template_id(self):
        cases = [
            ("camelCase", {"templateId": "tpl-py312"}),
            ("snake_case", {"template_id": "tpl-py312"}),
        ]
        for name, fields in cases:
            with self.subTest(name):
                client = RecordingMicroVM()
                client.create({"image": "python:3.12", "runtime": "firecracker", **fields})
                _, _, payload = client.calls[0]
                self.assertEqual(payload["template_id"], "tpl-py312")
                self.assertNotIn("templateId", payload)

        client = RecordingMicroVM()
        client.create({"image": "python:3.12", "runtime": "firecracker"})
        self.assertNotIn("template_id", client.calls[0][2])

    def test_create_serializes_custom_domains(self):
        cases = [
            ("camelCase", lambda c: c.create({"image": "ubuntu:22.04", "customDomains": ["app.example.com"]})),
            ("snake_case", lambda c: c.create({"image": "ubuntu:22.04", "custom_domains": ["app.example.com"]})),
            ("keyword", lambda c: c.create(image="ubuntu:22.04", customDomains=["app.example.com"])),
        ]
        for name, call in cases:
            with self.subTest(name):
                client = RecordingMicroVM()
                call(client)
                _, _, payload = client.calls[0]
                self.assertEqual(payload["custom_domains"], ["app.example.com"])
                self.assertNotIn("customDomains", payload)

        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04"})
        self.assertNotIn("custom_domains", client.calls[0][2])

    def test_only_exec_is_sent_as_non_idempotent(self):
        client = RecordingMicroVM()
        sandbox = client.create(image="ubuntu:22.04")
        sandbox.exec("echo a")
        sandbox.exec({"command": "echo b"})
        sandbox.exec_command("echo c")
        client.exec("sb-1", {"command": "echo d"})
        client.health()

        execute = ("POST", "/v1/sandboxes/sb-1/toolbox/process/execute")
        self.assertEqual(client.non_idempotent_calls, [execute] * 4)

    def test_create_maps_request_and_response_shapes(self):
        client = RecordingMicroVM()
        sandbox = client.create(
            {
                "image": "ubuntu:22.04",
                "memoryMB": 2048,
                "diskGB": 20,
                "networkBlockAll": True,
                "containerCommand": ["bash", "-lc", "echo hi"],
                "mounts": [
                    {
                        "type": "s3",
                        "target": "/workspace",
                        "source": "s3://bucket/prefix",
                        "options": {"region": "us-east-1"},
                        "credentials": {"access_key_id": "AKIA", "secret_access_key": "SECRET"},
                        "readOnly": True,
                    }
                ],
                "lifecycle": {
                    "stopIfIdleFor": 3_600_000_000_000,
                    "destroyAtAge": 86_400_000_000_000,
                },
                "failover": {"policy": "recreate"},
            }
        )

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/sandboxes",
                {
                    "image": "ubuntu:22.04",
                    "memory_mb": 2048,
                    "disk_gb": 20,
                    "network_block_all": True,
                    "container_command": ["bash", "-lc", "echo hi"],
                    "mounts": [
                        {
                            "type": "s3",
                            "target": "/workspace",
                            "source": "s3://bucket/prefix",
                            "options": {"region": "us-east-1"},
                            "credentials": {"access_key_id": "AKIA", "secret_access_key": "SECRET"},
                            "read_only": True,
                        }
                    ],
                    "platform_volumes": [],
                    "lifecycle": {
                        "stop_if_idle_for": 3_600_000_000_000,
                        "destroy_at_age": 86_400_000_000_000,
                    },
                    "failover": {"policy": "recreate"},
                },
            ),
        )
        self.assertEqual(sandbox.publicURL, "https://sb-1.example.com")
        self.assertEqual(sandbox.memoryMB, 2048)
        self.assertTrue(sandbox.networkBlockAll)
        self.assertEqual(sandbox.sshPublicKey, "ssh-ed25519 AAAA sandbox")
        self.assertEqual(sandbox.sshPrivateKey, "PRIVATE")
        self.assertEqual(
            sandbox.lifecycle,
            {
                "stopIfIdleFor": 3_600_000_000_000,
                "destroyAtAge": 86_400_000_000_000,
            },
        )
        self.assertEqual(sandbox.failover, {"policy": "recreate"})

    def test_create_sends_placement_rule(self):
        client = RecordingMicroVM()
        client.create({"image": "ubuntu:22.04", "placement": {"zone": "eu-west-1a", "labels": {"tier": "pci"}}})
        self.assertEqual(client.calls[0][2]["placement"], {"zone": "eu-west-1a", "labels": {"tier": "pci"}})
        # A zone alone sends only the zone, and no rule sends no key at all.
        client.create({"image": "ubuntu:22.04", "placement": {"zone": "eu-west-1a"}})
        self.assertEqual(client.calls[1][2]["placement"], {"zone": "eu-west-1a"})
        client.create({"image": "ubuntu:22.04"})
        self.assertNotIn("placement", client.calls[2][2])

    def test_update_lifecycle_maps_request_and_updates_sandbox_state(self):
        client = RecordingMicroVM()

        sandbox = client.create({"image": "ubuntu:22.04"})
        updated = client.update_lifecycle(
            "sb-1",
            {
                "stopIfIdleFor": 7_200_000_000_000,
                "destroyAtAge": 172_800_000_000_000,
            },
        )
        sandbox.update_lifecycle(
            {
                "stopIfIdleFor": 10_800_000_000_000,
                "destroyIfIdleFor": 14_400_000_000_000,
            }
        )

        self.assertEqual(
            client.calls[1],
            (
                "PUT",
                "/v1/sandboxes/sb-1/lifecycle",
                {
                    "stop_if_idle_for": 7_200_000_000_000,
                    "destroy_at_age": 172_800_000_000_000,
                },
            ),
        )
        self.assertEqual(
            client.calls[2],
            (
                "PUT",
                "/v1/sandboxes/sb-1/lifecycle",
                {
                    "stop_if_idle_for": 10_800_000_000_000,
                    "destroy_if_idle_for": 14_400_000_000_000,
                },
            ),
        )
        self.assertEqual(
            updated.lifecycle,
            {
                "stopIfIdleFor": 7_200_000_000_000,
                "destroyAtAge": 172_800_000_000_000,
            },
        )
        self.assertEqual(
            sandbox.lifecycle,
            {
                "stopIfIdleFor": 10_800_000_000_000,
                "destroyIfIdleFor": 14_400_000_000_000,
            },
        )

    def test_create_round_trips_serverless_lifecycle_flag(self):
        client = RecordingMicroVM()
        sandbox = client.create(
            {
                "image": "ubuntu:22.04",
                "lifecycle": {
                    "stopIfIdleFor": 300_000_000_000,
                    "serverless": True,
                },
            }
        )

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/sandboxes",
                {
                    "image": "ubuntu:22.04",
                    "mounts": [],
                    "platform_volumes": [],
                    "lifecycle": {
                        "stop_if_idle_for": 300_000_000_000,
                        "serverless": True,
                    },
                },
            ),
        )
        self.assertEqual(
            sandbox.lifecycle,
            {
                "stopIfIdleFor": 300_000_000_000,
                "serverless": True,
            },
        )

    def test_create_round_trips_restart_on_failure(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04", "lifecycle": {"restartOnFailure": True}})

        self.assertEqual(client.calls[0][2]["lifecycle"], {"restart_on_failure": True})
        self.assertEqual(sandbox.lifecycle, {"restartOnFailure": True})
        # An explicit False goes on the wire as false, which the server reads as off.
        client.create({"image": "ubuntu:22.04", "lifecycle": {"restartOnFailure": False, "stopAtAge": 5}})
        self.assertEqual(client.calls[1][2]["lifecycle"], {"restart_on_failure": False, "stop_at_age": 5})

    def test_destroy_at_goes_out_as_rfc3339(self):
        import datetime as dt

        client = RecordingMicroVM()
        at = dt.datetime(2026, 11, 6, 18, 0, tzinfo=dt.timezone.utc)
        client.create({"image": "ubuntu:22.04", "lifecycle": {"destroyAt": at}})
        self.assertEqual(client.calls[0][2]["lifecycle"], {"destroy_at": "2026-11-06T18:00:00+00:00"})
        client.create({"image": "ubuntu:22.04", "lifecycle": {"destroyAt": dt.datetime(2026, 11, 6, 18, 0)}})
        self.assertEqual(client.calls[1][2]["lifecycle"], {"destroy_at": "2026-11-06T18:00:00+00:00"})
        client.create({"image": "ubuntu:22.04", "lifecycle": {"destroyAt": "2026-11-06T18:00:00Z"}})
        self.assertEqual(client.calls[2][2]["lifecycle"], {"destroy_at": "2026-11-06T18:00:00Z"})
        with self.assertRaises(TypeError):
            client.create({"image": "ubuntu:22.04", "lifecycle": {"destroyAt": 12345}})

    def test_create_round_trips_destroy_after_exit_for(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04", "lifecycle": {"destroyAfterExitFor": 60_000_000_000}})

        self.assertEqual(client.calls[0][2]["lifecycle"], {"destroy_after_exit_for": 60_000_000_000})
        self.assertEqual(sandbox.lifecycle, {"destroyAfterExitFor": 60_000_000_000})

    def test_create_snapshot_maps_request_and_response_shapes(self):
        client = RecordingMicroVM()
        snapshot = client.create_snapshot("sb-1", "snapshots/demo:v1")
        sandbox = client.create({"image": "ubuntu:22.04"})
        sandbox_snapshot = sandbox.create_snapshot("snapshots/from-sandbox:v1")

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/sandboxes/sb-1/snapshot",
                {"name": "snapshots/demo:v1"},
            ),
        )
        self.assertEqual(snapshot["imageID"], "sha256:snap-1")
        self.assertEqual(snapshot["sourceSandboxID"], "sb-1")
        self.assertEqual(sandbox_snapshot["name"], "snapshots/from-sandbox:v1")

    def test_create_snapshot_sends_allow_pause_only_when_set(self):
        client = RecordingMicroVM()
        client.create_snapshot("sb-1", "snap", allow_pause=False)
        client.create_snapshot("sb-1", "snap", allow_pause=True)
        sandbox = client.create({"image": "ubuntu:22.04"})
        sandbox.create_snapshot("snap", allow_pause=False)
        sandbox.create_snapshot("snap")

        snapshot_bodies = [call[2] for call in client.calls if call[1].endswith("/snapshot")]
        self.assertEqual(
            snapshot_bodies,
            [
                {"name": "snap", "allow_pause": False},
                {"name": "snap", "allow_pause": True},
                {"name": "snap", "allow_pause": False},
                {"name": "snap"},
            ],
        )

    def test_register_snapshot_maps_request_and_response_shapes(self):
        client = RecordingMicroVM()

        snapshot = client.register_snapshot(
            {
                "name": "py-base",
                "image": "python:3.12-slim",
                "regionID": "us",
                "cpu": 2,
                "gpu": 1,
                "memoryMB": 4096,
                "diskGB": 10,
            }
        )

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/snapshots",
                {
                    "name": "py-base",
                    "image": "python:3.12-slim",
                    "region_id": "us",
                    "cpu": 2,
                    "gpu": 1,
                    "memory_mb": 4096,
                    "disk_gb": 10,
                },
            ),
        )
        self.assertEqual(snapshot["imageID"], "sha256:snap-2")
        self.assertEqual(snapshot["regionID"], "us")
        self.assertEqual(snapshot["cpu"], 2.0)
        self.assertEqual(snapshot["gpu"], 1.0)
        self.assertEqual(snapshot["memoryMB"], 4096)
        self.assertEqual(snapshot["diskGB"], 10)

    def test_register_snapshot_from_image_uses_dockerfile_content(self):
        client = RecordingMicroVM()

        snapshot = client.register_snapshot_from_image(
            "built",
            Image.base("debian:bookworm-slim").run_commands("apt-get update"),
            {"entrypoint": ["/bin/sh", "-c", "echo hi"]},
        )

        method, path, payload = client.calls[0]
        self.assertEqual((method, path), ("POST", "/v1/snapshots"))
        self.assertEqual(payload["name"], "built")
        self.assertNotIn("image", payload)
        self.assertIn("dockerfile_content", payload)
        self.assertIn("FROM debian:bookworm-slim", payload["dockerfile_content"])
        self.assertIn("RUN apt-get update", payload["dockerfile_content"])
        self.assertEqual(payload["entrypoint"], ["/bin/sh", "-c", "echo hi"])
        self.assertEqual(snapshot["image"], "snapshots/built:resolved")
        self.assertEqual(snapshot["entrypoint"], ["/bin/sh", "-c", "echo hi"])

    def test_register_snapshot_validates_input_before_sending(self):
        client = RecordingMicroVM()

        with self.assertRaisesRegex(client_module.MicroVMError, "name is required"):
            client.register_snapshot({"image": "alpine"})

        with self.assertRaisesRegex(client_module.MicroVMError, "image or dockerfile_content is required"):
            client.register_snapshot({"name": "x"})

        with self.assertRaisesRegex(client_module.MicroVMError, "mutually exclusive"):
            client.register_snapshot({"name": "x", "image": "alpine", "dockerfileContent": "FROM busybox"})

        self.assertEqual(client.calls, [])

    def test_get_snapshot_hits_versioned_path_and_parses_object(self):
        client = RecordingMicroVM()

        snapshot = client.get_snapshot("snapshots/demo:v1")

        self.assertEqual(
            client.calls[0],
            ("GET", "/v1/snapshots/snapshots%2Fdemo%3Av1", None),
        )
        self.assertEqual(snapshot["name"], "snapshots/demo:v1")
        self.assertEqual(snapshot["imageID"], "sha256:snap-get")
        self.assertEqual(snapshot["sourceSandboxID"], "sb-1")
        self.assertEqual(snapshot["regionID"], "us")
        self.assertEqual(snapshot["memoryMB"], 2048)

    def test_list_snapshots_sends_paging_and_parses_page(self):
        client = RecordingMicroVM()

        page = client.list_snapshots(limit=10, starting_after="snapshots/prev:v1")

        method, path, payload = client.calls[0]
        self.assertEqual((method, payload), ("GET", None))
        self.assertTrue(path.startswith("/v1/snapshots?"))
        query = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
        self.assertEqual(query["limit"], ["10"])
        self.assertEqual(query["starting_after"], ["snapshots/prev:v1"])
        self.assertEqual(page["hasMore"], True)
        self.assertEqual(len(page["snapshots"]), 1)
        self.assertEqual(page["snapshots"][0]["name"], "snapshots/a:v1")
        self.assertEqual(page["snapshots"][0]["sourceSandboxID"], "sb-a")

    def test_list_snapshots_omits_unset_paging_params(self):
        client = RecordingMicroVM()

        page = client.list_snapshots()

        self.assertEqual(client.calls[0], ("GET", "/v1/snapshots", None))
        self.assertEqual(page["hasMore"], True)
        # The recorded response has no `partial` field; absent reads False.
        self.assertIs(page["partial"], False)

    def test_list_snapshots_parses_partial_page(self):
        client = RecordingMicroVM()
        client._do_json = lambda *a, **k: {"snapshots": [], "has_more": False, "partial": True}  # type: ignore[assignment]

        page = client.list_snapshots()

        self.assertIs(page["partial"], True)
        self.assertIs(page["hasMore"], False)
        self.assertEqual(page["snapshots"], [])

    def test_delete_snapshot_issues_versioned_delete(self):
        client = RecordingMicroVM()

        self.assertIsNone(client.delete_snapshot("snapshots/demo:v1"))

        self.assertEqual(
            client.calls[0],
            ("DELETE", "/v1/snapshots/snapshots%2Fdemo%3Av1", None),
        )

    def test_exec_and_health_map_api_shapes(self):
        client = RecordingMicroVM()

        result = client.exec("sb-1", {"command": "echo ok", "workDir": "/workspace", "timeoutSeconds": 2})
        health = client.health()

        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/sandboxes/sb-1/toolbox/process/execute",
                {"command": "echo ok", "workdir": "/workspace", "timeout_seconds": 2},
            ),
        )
        self.assertEqual(result["exitCode"], 0)
        self.assertEqual(result["durationMS"], 5)
        self.assertFalse(result["timedOut"])
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["sshGateway"], "disabled")

    def test_exec_result_maps_timed_out(self):
        from microvm.client import _from_api_exec_result

        timed_out = _from_api_exec_result({"stdout": "", "stderr": "", "exit_code": -1, "duration_ms": 1000, "timed_out": True})
        self.assertTrue(timed_out["timedOut"])
        self.assertEqual(timed_out["exitCode"], -1)

    def test_mounts_maps_redacted_mount_shapes(self):
        client = RecordingMicroVM()

        mounts = client.mounts("sb-1")

        self.assertEqual(client.calls[0], ("GET", "/v1/sandboxes/sb-1/mounts", None))
        self.assertEqual(
            mounts,
            [
                {
                    "type": "s3",
                    "target": "/workspace",
                    "source": "s3://bucket/prefix",
                    "options": {"region": "us-east-1"},
                    "readOnly": True,
                    "hasCredentials": True,
                }
            ],
        )

    def test_create_serializes_platform_volumes(self):
        client = RecordingMicroVM()
        client.create(
            {
                "image": "ubuntu:22.04",
                "platformVolumes": [
                    {"name": "data", "path": "/workspace"},
                    {"name": "cache", "path": "/cache", "readOnly": True},
                    {"name": "scratch", "path": "/scratch", "deleteWithSandbox": True},
                    {"name": "tmp", "path": "/tmp/vol", "delete_with_sandbox": True},
                ],
            }
        )
        body = client.calls[0][2]
        self.assertEqual(
            body["platform_volumes"],
            [
                {"name": "data", "path": "/workspace"},
                {"name": "cache", "path": "/cache", "read_only": True},
                {"name": "scratch", "path": "/scratch", "delete_with_sandbox": True},
                {"name": "tmp", "path": "/tmp/vol", "delete_with_sandbox": True},
            ],
        )

    def test_create_with_network_byte_limits_maps_snake_case_fields(self):
        client = RecordingMicroVM()
        client.create(
            {
                "image": "ubuntu:22.04",
                "networkBytesInLimit": 1048576,
                "networkBytesOutLimit": 524288,
            }
        )
        self.assertEqual(
            client.calls[0],
            (
                "POST",
                "/v1/sandboxes",
                {
                    "image": "ubuntu:22.04",
                    "network_bytes_in_limit": 1048576,
                    "network_bytes_out_limit": 524288,
                    "mounts": [],
                    "platform_volumes": [],
                },
            ),
        )

    def test_check_network_policy(self):
        client = RecordingMicroVM()

        result = client.check_network_policy({"networkAllowOut": ["*.github.com"], "destination": "api.github.com"})

        method, path, body = client.calls[0]
        self.assertEqual((method, path), ("POST", "/v1/network/policy/check"))
        self.assertEqual(body["network_allow_out"], ["*.github.com"])
        self.assertEqual(body["destination"], "api.github.com")
        self.assertEqual(
            result,
            {"allowed": True, "matchedRule": "*.github.com", "defaultVerdict": "deny", "outsideCeiling": "x.example"},
        )

    def test_sandbox_maps_egress_status(self):
        from microvm.client import _from_api_sandbox

        self.assertEqual(_from_api_sandbox({"id": "sb", "egress_status": "unavailable"})["egressStatus"], "unavailable")
        self.assertNotIn("egressStatus", _from_api_sandbox({"id": "sb"}))

    def test_sandbox_maps_status_reason_and_exit_code(self):
        from microvm.client import _from_api_sandbox

        crashed = _from_api_sandbox({"id": "sb", "status": "stopped", "status_reason": "crashed", "exit_code": 3})
        self.assertEqual(crashed["statusReason"], "crashed")
        self.assertEqual(crashed["exitCode"], 3)
        # Exit code 0 is a real exit, not "no exit".
        exited = _from_api_sandbox({"id": "sb", "status_reason": "program_exited", "exit_code": 0})
        self.assertEqual(exited["exitCode"], 0)
        plain = _from_api_sandbox({"id": "sb", "status": "started"})
        self.assertNotIn("statusReason", plain)
        self.assertNotIn("exitCode", plain)
        # A drain stopped it to boot it again in another snapshot format.
        converting = _from_api_sandbox({"id": "sb", "status": "stopped", "status_reason": "format_conversion"})
        self.assertEqual(converting["statusReason"], "format_conversion")
        self.assertNotIn("exitCode", converting)
        from microvm.types import StatusReason
        from typing import get_args

        self.assertIn("format_conversion", get_args(StatusReason))

    def test_sandbox_maps_backend_and_warm(self):
        from microvm.client import Sandbox, _from_api_sandbox

        vm = _from_api_sandbox({"id": "sb", "runtime": "firecracker", "backend": "kvm", "warm": "snapshot"})
        self.assertEqual((vm["backend"], vm["warm"]), ("kvm", "snapshot"))
        sandbox = Sandbox(None, vm)
        self.assertEqual((sandbox.backend, sandbox.warm), ("kvm", "snapshot"))
        # A container has no backend; an older server sends neither field.
        for wire in ({"id": "sb", "runtime": "docker", "warm": "parked"}, {"id": "sb", "runtime": "docker"}):
            data = _from_api_sandbox(wire)
            self.assertNotIn("backend", data)
            self.assertEqual(Sandbox(None, data).backend, None)
        self.assertEqual(Sandbox(None, _from_api_sandbox({"id": "sb", "warm": "parked"})).warm, "parked")
        old = _from_api_sandbox({"id": "sb", "runtime": "docker", "backend": "", "warm": ""})
        self.assertNotIn("warm", old)
        self.assertIsNone(Sandbox(None, old).warm)

    def test_get_audit_sends_filters_and_maps_page(self):
        client = RecordingMicroVM()

        page = client.get_audit("sb-1", {"kind": "egress", "limit": 50, "cursor": "c1", "incarnationID": "inc-1", "caller": "system:*"})

        self.assertEqual(
            client.calls[0],
            ("GET", "/v1/sandboxes/sb-1/audit?kind=egress&limit=50&cursor=c1&incarnation_id=inc-1&caller=system%3A%2A", None),
        )
        self.assertEqual(page["events"][0]["reason"], "host_not_allowed")
        self.assertEqual(page["events"][0]["eventID"], "ae-1")
        self.assertEqual(page["events"][1]["dropped"], 3)
        self.assertEqual(page["coverage"], {"answered": ["node-a"], "missing": [], "removed": [], "partial": False})
        self.assertEqual(page["nextCursor"], "c2")

    def test_audit_page_keeps_removed_nodes_apart_with_the_hint(self):
        from microvm.client import _from_api_audit_page

        page = _from_api_audit_page(
            {
                "events": None,
                "coverage": {
                    "answered": ["node-new"],
                    "missing": ["node-down"],
                    "removed": ["node-old"],
                    "hint": "their records for this sandbox are only in the audit export",
                    "partial": True,
                },
            }
        )
        self.assertEqual(
            page["coverage"],
            {
                "answered": ["node-new"],
                "missing": ["node-down"],
                "removed": ["node-old"],
                "hint": "their records for this sandbox are only in the audit export",
                "partial": True,
            },
        )
        self.assertEqual(page["events"], [])

    def test_sandbox_audit_without_options(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04"})

        sandbox.audit()

        self.assertEqual(client.calls[-1], ("GET", "/v1/sandboxes/sb-1/audit", None))

    def test_set_network_policy_replaces_whole_policy(self):
        client = RecordingMicroVM()

        policy = client.set_network_policy("sb-1", {"networkAllowOut": ["pypi.org"]})

        self.assertEqual(
            client.calls[0],
            ("PUT", "/v1/sandboxes/sb-1/network/policy", {"network_block_all": False, "network_allow_out": ["pypi.org"], "network_deny_out": [], "egress_profiles": []}),
        )
        self.assertEqual(
            policy,
            {"networkBlockAll": False, "networkAllowOut": ["pypi.org"], "networkDenyOut": [], "egressProfiles": [], "networkEgressMode": "enforce", "networkEgressRules": [], "effectiveHostnameCount": 0, "egressStatus": "active"},
        )

    def test_egress_profile_crud(self):
        client = RecordingMicroVM()

        profile = client.put_egress_profile("python", {"allowOut": ["pypi.org"], "description": "pip"})
        self.assertEqual(client.calls[0], ("PUT", "/v1/egress-profiles/python", {"allow_out": ["pypi.org"], "description": "pip"}))
        self.assertEqual(
            profile,
            {"name": "python", "allowOut": ["pypi.org"], "description": "pip", "generation": 2, "createdAt": "c", "updatedAt": "u"},
        )
        self.assertEqual(client.get_egress_profile("python")["generation"], 2)
        page = client.list_egress_profiles({"cursor": "a", "limit": 10})
        self.assertEqual(client.calls[2][1], "/v1/egress-profiles?cursor=a&limit=10")
        self.assertEqual(page["nextCursor"], "python")
        client.delete_egress_profile("python")
        self.assertEqual(client.calls[3][:2], ("DELETE", "/v1/egress-profiles/python"))

    def test_warm_pool_crud(self):
        client = MicroVM(api_url="https://sandbox.example.com", pat_token="pat-token")
        calls = []
        wire = {
            "image": "ghcr.io/acme/agent:1",
            "depth": 2,
            "generation": 1,
            "created_at": "c",
            "updated_at": "u",
            "status": {"ready": 3, "target": 4, "servers": [{"node_id": "n1", "ready": 2, "target": 2}, {"node_id": "n2", "ready": 1, "target": 2, "stale": True}]},
        }

        def fake(method, path, payload, *, idempotent=True, headers=None):
            calls.append((method, path, payload, idempotent))
            if method == "DELETE":
                return None
            if method == "PUT":
                return {k: v for k, v in wire.items() if k != "status"}
            if path.endswith("/warm-pools"):
                return {"pools": [wire] if len(calls) < 4 else None}
            return wire

        client._do_json = fake  # type: ignore[assignment]
        pool = client.put_warm_pool("ghcr.io/acme/agent:1", {"depth": 2})
        self.assertEqual(pool, {"image": "ghcr.io/acme/agent:1", "depth": 2, "onImageChange": "replace_now", "generation": 1, "createdAt": "c", "updatedAt": "u"})
        # The image's slashes stay slashes; each segment is escaped.
        self.assertEqual(calls[0], ("PUT", "/v1/warm-pools/ghcr.io/acme/agent%3A1", {"depth": 2}, True))
        got = client.get_warm_pool("ghcr.io/acme/agent:1")
        self.assertEqual(
            got["status"],
            {"ready": 3, "target": 4, "outdated": 0, "servers": [{"nodeId": "n1", "ready": 2, "target": 2, "outdated": 0}, {"nodeId": "n2", "ready": 1, "target": 2, "outdated": 0, "stale": True}]},
        )
        self.assertEqual(len(client.list_warm_pools()), 1)
        self.assertEqual(client.list_warm_pools(), [])
        client.delete_warm_pool("python:3.12")
        self.assertEqual(calls[-1], ("DELETE", "/v1/warm-pools/python%3A3.12", None, True))
        # Every warm-pool call is safe to retry.
        self.assertTrue(all(c[3] for c in calls))

    def test_warm_pool_follows_demand(self):
        client = MicroVM(api_url="https://sandbox.example.com", pat_token="pat-token")
        sent = []

        def fake(method, path, payload, *, idempotent=True, headers=None):
            sent.append(payload)
            return {"image": "python:3.12", "depth": 0, "min_depth": 1, "max_depth": 4, "generation": 1}

        client._do_json = fake  # type: ignore[assignment]
        pool = client.put_warm_pool("python:3.12", {"minDepth": 1, "maxDepth": 4})
        self.assertEqual(sent[0], {"depth": 0, "min_depth": 1, "max_depth": 4})
        self.assertEqual((pool["minDepth"], pool["maxDepth"]), (1, 4))

    def test_warm_pool_on_image_change(self):
        client = MicroVM(api_url="https://sandbox.example.com", pat_token="pat-token")
        sent = []

        def fake(method, path, payload, *, idempotent=True, headers=None):
            sent.append(payload)
            return {"image": "python:3.12", "depth": 2, "on_image_change": "replace_as_used",
                    "status": {"ready": 2, "target": 2, "outdated": 1, "servers": [{"node_id": "n1", "ready": 2, "target": 2, "outdated": 1}]}}

        client._do_json = fake  # type: ignore[assignment]
        pool = client.put_warm_pool("python:3.12", {"depth": 2, "onImageChange": "replace_as_used"})
        self.assertEqual(sent[0], {"depth": 2, "on_image_change": "replace_as_used"})
        self.assertEqual(pool["onImageChange"], "replace_as_used")
        self.assertEqual((pool["status"]["outdated"], pool["status"]["servers"][0]["outdated"]), (1, 1))

    def test_team_quota_calls(self):
        client = RecordingMicroVM()
        quota = client.put_team_quota("risk", {"maxSandboxes": 3, "maxCPU": 4})
        self.assertEqual(client.calls[0], ("PUT", "/v1/teams/risk/quota", {"max_sandboxes": 3, "max_cpu": 4}))
        self.assertEqual(
            quota,
            {
                "team": "risk", "maxSandboxes": 3, "maxCPU": 4.0, "generation": 1, "createdAt": "c", "updatedAt": "u",
                "usage": {"sandboxes": 2, "cpu": 1.5, "memoryMB": 1024},
            },
        )
        self.assertEqual(client.get_team_quota("risk")["usage"]["sandboxes"], 2)
        self.assertEqual(client.calls[1][:2], ("GET", "/v1/teams/risk/quota"))
        client.delete_team_quota("risk")
        self.assertEqual(client.calls[2][:2], ("DELETE", "/v1/teams/risk/quota"))
        # Every quota call is safe to retry: PUT and DELETE converge.
        self.assertEqual(client.non_idempotent_calls, [])

    def test_learn_mode(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "alpine", "networkEgressMode": "learn"})
        self.assertEqual(client.calls[0][2]["network_egress_mode"], "learn")
        sandbox.set_network_policy({"networkEgressMode": "learn"})
        self.assertEqual(client.calls[-1][2]["network_egress_mode"], "learn")
        learned = sandbox.learned()
        self.assertEqual(learned["entries"][0], {"host": "pypi.org", "ports": [443], "firstSeen": "a", "lastSeen": "b", "hits": 2})
        self.assertEqual(learned["cidrs"], [])
        self.assertEqual(learned["suggestedProfile"], {"allowOut": ["x.example"], "description": "d"})
        self.assertTrue(learned["truncated"])

        from microvm.client import _from_api_sandbox

        self.assertEqual(_from_api_sandbox({"id": "sb", "network_egress_mode": "learn"})["networkEgressMode"], "learn")

    def test_egress_rules(self):
        client = RecordingMicroVM()
        rule = {"host": "api.github.com", "methods": ["GET"], "paths": ["/repos/acme/**"], "inspect": True}
        sandbox = client.create({"image": "alpine", "networkAllowOut": ["api.github.com"], "networkEgressRules": [rule]})
        self.assertEqual(client.calls[0][2]["network_egress_rules"], [rule])

        policy = sandbox.set_network_policy({"networkAllowOut": ["api.github.com"], "networkEgressRules": [rule]})
        self.assertEqual(client.calls[-1][2]["network_egress_rules"], [rule])
        self.assertEqual(policy["networkEgressRules"], [rule])
        self.assertEqual(sandbox.networkEgressRules, [rule])

        policy = sandbox.set_network_policy({"networkAllowOut": ["api.github.com"]})
        self.assertNotIn("network_egress_rules", client.calls[-1][2])
        self.assertEqual(policy["networkEgressRules"], [])
        self.assertNotIn("networkEgressRules", sandbox.to_dict())

        from microvm.client import _from_api_sandbox

        data = _from_api_sandbox({"id": "sb", "network_egress_rules": [{"host": "example.com", "ports": [80], "paths": ["/ok/*"]}]})
        self.assertEqual(data["networkEgressRules"], [{"host": "example.com", "ports": [80], "paths": ["/ok/*"]}])
        self.assertNotIn("networkEgressRules", _from_api_sandbox({"id": "sb"}))

    def test_egress_rule_inject(self):
        client = RecordingMicroVM()
        rule = {"host": "api.github.com", "paths": ["/repos/**"], "inspect": True, "inject": {"header": "Authorization", "secretRef": "env:GITHUB_TOKEN"}}
        wire = {"host": "api.github.com", "paths": ["/repos/**"], "inspect": True, "inject": {"header": "Authorization", "secret_ref": "env:GITHUB_TOKEN"}}
        sandbox = client.create({"image": "alpine", "env": {"GITHUB_TOKEN": "Bearer ghp_x"}, "networkAllowOut": ["api.github.com"], "networkEgressRules": [rule]})
        self.assertEqual(client.calls[0][2]["network_egress_rules"], [wire])

        # The recorder answers with the wire rules it was sent; the SDK maps
        # them back. A snake_case secret_ref is accepted on the way in too.
        policy = sandbox.set_network_policy({"networkAllowOut": ["api.github.com"], "networkEgressRules": [wire, {"host": "api.github.com"}]})
        self.assertEqual(client.calls[-1][2]["network_egress_rules"], [wire, {"host": "api.github.com"}])
        self.assertEqual(policy["networkEgressRules"], [rule, {"host": "api.github.com"}])
        self.assertEqual(sandbox.networkEgressRules, [rule, {"host": "api.github.com"}])

        from microvm.client import _from_api_sandbox

        data = _from_api_sandbox({"id": "sb", "network_egress_rules": [{**wire, "ports": [443]}]})
        self.assertEqual(data["networkEgressRules"], [{**rule, "ports": [443]}])

    def test_egress_rule_binaries(self):
        client = RecordingMicroVM()
        git = {"host": "github.com", "ports": [22], "binaries": ["/usr/bin/git"]}
        pip = {"host": "pypi.org", "ports": [443], "binaries": ["/usr/local/bin/pip"]}
        sandbox = client.create({"image": "alpine", "networkAllowOut": ["github.com:22", "pypi.org"], "networkEgressRules": [git, pip]})
        self.assertEqual(client.calls[0][2]["network_egress_rules"], [git, pip])

        # A rule without binaries goes out with no binaries key at all.
        policy = sandbox.set_network_policy({"networkAllowOut": ["github.com:22", "pypi.org"], "networkEgressRules": [git, {"host": "pypi.org", "binaries": []}]})
        self.assertEqual(client.calls[-1][2]["network_egress_rules"], [git, {"host": "pypi.org"}])
        self.assertEqual(policy["networkEgressRules"], [git, {"host": "pypi.org"}])
        self.assertEqual(sandbox.networkEgressRules, [git, {"host": "pypi.org"}])

        from microvm.client import _from_api_sandbox

        data = _from_api_sandbox({"id": "sb", "network_egress_rules": [git, pip]})
        self.assertEqual(data["networkEgressRules"], [git, pip])

    def test_sandbox_maps_egress_profiles(self):
        from microvm.client import _from_api_sandbox

        data = _from_api_sandbox({"id": "sb", "egress_profiles": ["python"], "egress_profiles_applied": [{"name": "python", "generation": 2}]})
        self.assertEqual(data["egressProfiles"], ["python"])
        self.assertEqual(data["egressProfilesApplied"], [{"name": "python", "generation": 2}])

    def test_sandbox_set_network_policy_updates_fields(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04"})

        sandbox.set_network_policy({"networkAllowOut": ["pypi.org"]})
        self.assertEqual(sandbox.egressStatus, "active")
        policy = sandbox.set_network_policy({"networkBlockAll": True})

        self.assertTrue(policy["networkBlockAll"])
        self.assertTrue(sandbox.networkBlockAll)
        self.assertNotIn("egressStatus", sandbox.to_dict())

    def test_get_network_usage_maps_response_shape(self):
        client = RecordingMicroVM()

        usage = client.get_network_usage("sb-1")

        self.assertEqual(client.calls[0], ("GET", "/v1/sandboxes/sb-1/network/usage", None))
        self.assertEqual(
            usage,
            {
                "sandboxID": "sb-1",
                "bytesIn": 1024,
                "bytesOut": 2048,
                "bytesInLimit": 1048576,
                "bytesOutLimit": 0,
                "quotaExceeded": False,
                "lastSampledAt": "2026-05-15T10:00:00Z",
            },
        )

    def test_set_network_limits_sends_patch_and_returns_usage(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04"})

        usage = sandbox.set_network_limits({"networkBytesInLimit": 2097152})

        self.assertEqual(
            client.calls[1],
            (
                "PATCH",
                "/v1/sandboxes/sb-1/network/limits",
                {"network_bytes_in_limit": 2097152},
            ),
        )
        self.assertEqual(usage["bytesInLimit"], 2097152)
        self.assertEqual(usage["quotaExceededAt"], "2026-05-15T09:00:00Z")

    def test_exec_stream_sends_handshake_and_control_frames(self):
        stdout_chunks = []
        stderr_chunks = []
        errors = []
        fake_ws = FakeWebSocket(
            [
                bytes([1]) + b"hello",
                bytes([2]) + b"warn",
                json.dumps({"type": "exit", "code": 0}),
            ]
        )
        fake_module = FakeWebSocketModule(fake_ws)
        original_loader = client_module._load_websocket_module
        client_module._load_websocket_module = lambda: fake_module
        try:
            client = RecordingMicroVM()
            handle = client.exec_stream(
                "sb-1",
                {
                    "command": "bash",
                    "tty": True,
                    "cols": 120,
                    "rows": 40,
                    "onStdout": stdout_chunks.append,
                    "onStderr": stderr_chunks.append,
                    "onError": errors.append,
                },
            )

            handle.write("pwd\n")
            handle.resize(120, 40)
            handle.signal("INT")
            result = handle.wait(1)

            self.assertEqual(result["code"], 0)
            self.assertEqual(stdout_chunks, [b"hello"])
            self.assertEqual(stderr_chunks, [b"warn"])
            self.assertEqual(errors, [])
            self.assertEqual(fake_module.calls[0][0], "wss://sandbox.example.com/v1/sandboxes/sb-1/toolbox/process/exec/stream")
            self.assertEqual(fake_module.calls[0][1], ["Authorization: Bearer pat-token"])
            self.assertTrue(fake_module.calls[0][2])
            self.assertEqual(json.loads(fake_ws.sent[0][0]), {"command": "bash", "tty": True, "cols": 120, "rows": 40})
            self.assertEqual(fake_ws.sent[1], (b"pwd\n", 2))
            self.assertEqual(json.loads(fake_ws.sent[2][0]), {"type": "resize", "cols": 120, "rows": 40})
            self.assertEqual(json.loads(fake_ws.sent[3][0]), {"type": "signal", "signal": "INT"})
        finally:
            client_module._load_websocket_module = original_loader

    def test_session_methods_map_api_shapes(self):
        client = RecordingMicroVM()
        sandbox = client.create({"image": "ubuntu:22.04"})

        created = sandbox.create_session(
            {"name": "default", "command": "bash", "workDir": "/workspace", "pty": True, "cols": 120, "rows": 40}
        )
        listed = sandbox.list_sessions()
        loaded = sandbox.get_session("ses-1")
        sandbox.signal_session("ses-1", "TERM")
        sandbox.resize_session("ses-1", 120, 40)
        log = sandbox.session_log("ses-1")
        recording = sandbox.session_recording("ses-1")
        sandbox.delete_session("ses-1")

        self.assertEqual(
            client.calls[1],
            (
                "POST",
                "/v1/sandboxes/sb-1/sessions",
                {
                    "name": "default",
                    "command": "bash",
                    "workdir": "/workspace",
                    "pty": True,
                    "cols": 120,
                    "rows": 40,
                },
            ),
        )
        self.assertEqual(client.calls[2], ("GET", "/v1/sandboxes/sb-1/sessions", None))
        self.assertEqual(client.calls[3], ("GET", "/v1/sandboxes/sb-1/sessions/ses-1", None))
        self.assertEqual(client.calls[4], ("POST", "/v1/sandboxes/sb-1/sessions/ses-1/signal", {"signal": "TERM"}))
        self.assertEqual(client.calls[5], ("POST", "/v1/sandboxes/sb-1/sessions/ses-1/resize", {"cols": 120, "rows": 40}))
        self.assertEqual(client.calls[6], ("DELETE", "/v1/sandboxes/sb-1/sessions/ses-1", None))
        self.assertEqual(client.raw_calls[0][:2], ("GET", "/v1/sandboxes/sb-1/sessions/ses-1/log"))
        self.assertEqual(client.raw_calls[1][:2], ("GET", "/v1/sandboxes/sb-1/sessions/ses-1/recording"))

        self.assertEqual(created["argv"], ["sh", "-c", "bash"])
        self.assertEqual(listed[0]["status"], "running")
        self.assertEqual(loaded["bytes"], 99)
        self.assertEqual(log, b"session log")
        self.assertEqual(recording, b'{"version":2}')

    def test_attach_session_sends_control_frames_and_waits_for_exit(self):
        stdout_chunks = []
        stderr_chunks = []
        errors = []
        exits = []
        fake_ws = FakeWebSocket(
            [
                bytes([1]) + b"hello",
                bytes([2]) + b"warn",
                json.dumps({"type": "exit", "code": 0, "signal": "TERM"}),
            ]
        )
        fake_module = FakeWebSocketModule(fake_ws)
        original_loader = client_module._load_websocket_module
        client_module._load_websocket_module = lambda: fake_module
        try:
            client = RecordingMicroVM()
            handle = client.attach_session(
                "sb-1",
                "ses-1",
                {
                    "cols": 120,
                    "rows": 40,
                    "onStdout": stdout_chunks.append,
                    "onStderr": stderr_chunks.append,
                    "onError": errors.append,
                    "onExit": exits.append,
                },
            )

            handle.write("pwd\n")
            handle.resize(100, 30)
            handle.signal("INT")
            result = handle.wait(1)

            self.assertEqual(result, {"code": 0, "signal": "TERM"})
            self.assertEqual(stdout_chunks, [b"hello"])
            self.assertEqual(stderr_chunks, [b"warn"])
            self.assertEqual(errors, [])
            self.assertEqual(exits, [{"code": 0, "signal": "TERM"}])
            self.assertEqual(fake_module.calls[0][0], "wss://sandbox.example.com/v1/sandboxes/sb-1/sessions/ses-1/attach")
            self.assertEqual(fake_module.calls[0][1], ["Authorization: Bearer pat-token"])
            self.assertTrue(fake_module.calls[0][2])
            self.assertEqual(json.loads(fake_ws.sent[0][0]), {"type": "resize", "cols": 120, "rows": 40})
            self.assertEqual(fake_ws.sent[1], (b"pwd\n", 2))
            self.assertEqual(json.loads(fake_ws.sent[2][0]), {"type": "resize", "cols": 100, "rows": 30})
            self.assertEqual(json.loads(fake_ws.sent[3][0]), {"type": "signal", "signal": "INT"})
        finally:
            client_module._load_websocket_module = original_loader


_FAST_RETRY = {"retry": {"maxRetries": 3, "baseDelayMs": 1, "maxDelayMs": 1}}
_EXEC_PATH = "/v1/sandboxes/sb-1/toolbox/process/execute"


def _hang_up(handler, attempt):
    # Read the request, then close the connection without a status line: the
    # client cannot tell whether the command started.
    handler.close_connection = True


def _status_then_ok(status):
    def respond(handler, attempt):
        if attempt == 1:
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(b'{"error": "try again"}')
            return
        _ok(handler, attempt)

    return respond


def _hang_up_then_ok(handler, attempt):
    if attempt == 1:
        _hang_up(handler, attempt)
        return
    _ok(handler, attempt)


def _ok(handler, attempt):
    body = json.dumps({"id": "sb-1", "stdout": "ok", "exit_code": 0}).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class ExecRetryTests(unittest.TestCase):
    """A re-sent exec runs the user's command again, so exec retries only
    failures that prove the server never got the request (plus 429/503).
    Every other endpoint keeps retrying ambiguous transport failures."""

    def _serve(self, respond):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                hits.append((self.command, self.path, self.rfile.read(length)))
                respond(self, len(hits))

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        # A short poll keeps shutdown() from adding half a second per test.
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config=_FAST_RETRY), hits

    def test_exec_is_not_resent_when_server_hangs_up_after_reading(self):
        client, hits = self._serve(_hang_up)

        with self.assertRaises(http.client.RemoteDisconnected):
            client.exec("sb-1", {"command": "sleep 40"})

        self.assertEqual(hits, [("POST", _EXEC_PATH, b'{"command": "sleep 40"}')])

    def test_sandbox_exec_is_not_resent_when_server_hangs_up(self):
        client, hits = self._serve(_hang_up)
        sandbox = client_module.Sandbox(client, {"id": "sb-1"})

        for call in (lambda: sandbox.exec("sleep 40"), lambda: sandbox.exec_command("sleep 40")):
            with self.assertRaises(http.client.RemoteDisconnected):
                call()

        self.assertEqual([h[1] for h in hits], [_EXEC_PATH, _EXEC_PATH])

    def test_get_still_retries_a_hang_up(self):
        client, hits = self._serve(_hang_up_then_ok)

        sandbox = client.get("sb-1")

        self.assertEqual(sandbox.id, "sb-1")
        self.assertEqual([h[1] for h in hits], ["/v1/sandboxes/sb-1", "/v1/sandboxes/sb-1"])

    def test_exec_retry_by_status(self):
        cases = [
            # The server turned the request away before doing work.
            (429, True),
            (503, True),
            # Sent by a hop that already read the request.
            (421, False),
            (502, False),
            (504, False),
        ]
        for status, retried in cases:
            with self.subTest(status=status):
                client, hits = self._serve(_status_then_ok(status))
                if retried:
                    result = client.exec("sb-1", {"command": "true"})
                    self.assertEqual(result["stdout"], "ok")
                    self.assertEqual(len(hits), 2)
                else:
                    with self.assertRaises(MicroVMHTTPError) as ctx:
                        client.exec("sb-1", {"command": "true"})
                    self.assertEqual(ctx.exception.status_code, status)
                    self.assertEqual(len(hits), 1)

    def test_exec_retries_connection_refused(self):
        # Bind then close to get a port nothing listens on.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        client = MicroVM("http://127.0.0.1:%d" % port, "pat", config=_FAST_RETRY)

        with unittest.mock.patch.object(urllib.request, "urlopen", wraps=urllib.request.urlopen) as opened:
            with self.assertRaises(urllib.error.URLError) as ctx:
                client.exec("sb-1", {"command": "true"})

        self.assertIsInstance(ctx.exception.reason, ConnectionRefusedError)
        self.assertEqual(opened.call_count, 4)

    def test_transport_failures_by_request_kind(self):
        # (name, error raised by the transport, whether exec may retry it).
        cases = [
            ("connection refused", urllib.error.URLError(ConnectionRefusedError(61, "Connection refused")), True),
            ("dns failure", urllib.error.URLError(socket.gaierror(8, "nodename nor servname provided")), True),
            ("connect timeout", urllib.error.URLError(TimeoutError("timed out")), True),
            ("reset while sending", urllib.error.URLError(ConnectionResetError(54, "Connection reset by peer")), False),
            ("broken pipe", urllib.error.URLError(BrokenPipeError(32, "Broken pipe")), False),
            ("closed without response", http.client.RemoteDisconnected("Remote end closed connection without response"), False),
            ("read timeout", TimeoutError("timed out"), False),
            ("reset while reading", ConnectionResetError(54, "Connection reset by peer"), False),
            ("truncated body", http.client.IncompleteRead(b"", 10), False),
        ]
        requests = [
            ("exec", lambda c: c.exec("sb-1", {"command": "true"}), False),
            ("get", lambda c: c.get("sb-1"), True),
        ]
        for name, error, exec_retries in cases:
            for kind, call, idempotent in requests:
                with self.subTest(error=name, request=kind):
                    client = MicroVM("http://127.0.0.1:1", "pat", config=_FAST_RETRY)
                    with unittest.mock.patch.object(urllib.request, "urlopen", side_effect=error) as opened:
                        with self.assertRaises(type(error)):
                            call(client)
                    retried = idempotent or exec_retries
                    self.assertEqual(opened.call_count, 4 if retried else 1)


class HTTPErrorTests(unittest.TestCase):
    """Every HTTP error is a MicroVMHTTPError carrying the status, the
    server's stable code and its Retry-After, with the message unchanged."""

    def _serve(self, status, body, content_type="application/json", retry_after=None, retry=None):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                hits.append(self.rfile.read(length))
                self.send_response(status)
                if retry_after is not None:
                    self.send_header("Retry-After", retry_after)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config = {"retry": dict(_FAST_RETRY["retry"], **(retry or {}))}
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config=config), hits

    def test_create_errors_carry_status_code_and_retry_after(self):
        cases = [
            # (name, status, body, content type, Retry-After, retry config,
            #  want code, want message, want retry_after, want hits)
            (
                "422 idempotency_key_reused is not retried",
                422,
                b'{"error": "Idempotency-Key reused with a different request", "code": "idempotency_key_reused"}',
                "application/json",
                None,
                None,
                "idempotency_key_reused",
                "Idempotency-Key reused with a different request",
                None,
                1,
            ),
            (
                "503 egress_floor_not_ready with Retry-After",
                503,
                b'{"error": "egress deny floor not ready", "code": "egress_floor_not_ready"}',
                "application/json",
                "5",
                {"maxRetries": 0},
                "egress_floor_not_ready",
                "egress deny floor not ready",
                5.0,
                1,
            ),
            (
                "non-JSON body keeps the reason phrase and has no code",
                502,
                b"<html>Bad Gateway</html>",
                "text/html",
                None,
                {"maxRetries": 0},
                "",
                "Bad Gateway",
                None,
                1,
            ),
        ]
        for name, status, body, ctype, header, retry, code, message, wait, want_hits in cases:
            with self.subTest(name):
                client, hits = self._serve(status, body, ctype, header, retry)
                with self.assertRaises(MicroVMHTTPError) as ctx:
                    client.create(image="ubuntu:22.04")
                err = ctx.exception
                self.assertIsInstance(err, MicroVMError)
                self.assertEqual(err.status_code, status)
                self.assertEqual(err.code, code)
                self.assertEqual(str(err), message)
                self.assertEqual(err.retry_after, wait)
                self.assertEqual(len(hits), want_hits)

    def test_error_types_are_exported_from_the_package(self):
        import microvm

        self.assertIs(microvm.MicroVMHTTPError, MicroVMHTTPError)
        self.assertIs(microvm.MicroVMError, MicroVMError)
        for name in (
            "MicroVMNotFoundError",
            "MicroVMConflictError",
            "MicroVMCapacityError",
            "MicroVMTimeoutError",
            "MicroVMAuthError",
        ):
            self.assertIs(getattr(microvm, name), getattr(client_module, name))
            self.assertIn(name, microvm.__all__)


class TypedErrorTests(unittest.TestCase):
    """Each common status raises its own MicroVMHTTPError subclass, so a
    caller can catch the case it handles; MicroVMHTTPError still catches
    them all, with the status, code and message unchanged."""

    def _serve(self, status, body, content_type):
        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_DELETE = _answer

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config={"retry": {"maxRetries": 0}})

    def test_status_picks_the_error_class(self):
        cases = [
            # (status, want class, also a builtin TimeoutError)
            (401, client_module.MicroVMAuthError, False),
            (403, client_module.MicroVMAuthError, False),
            (404, client_module.MicroVMNotFoundError, False),
            (408, client_module.MicroVMTimeoutError, True),
            (409, client_module.MicroVMConflictError, False),
            (503, client_module.MicroVMCapacityError, False),
            (504, client_module.MicroVMTimeoutError, True),
            # Statuses without a class of their own stay MicroVMHTTPError.
            (400, MicroVMHTTPError, False),
            (412, MicroVMHTTPError, False),
            (422, MicroVMHTTPError, False),
            (500, MicroVMHTTPError, False),
            (502, MicroVMHTTPError, False),
        ]
        bodies = [
            ("JSON body", b'{"error": "nope", "code": "some_code"}', "application/json", "nope", "some_code"),
            ("proxy page", b"<html>error</html>", "text/html", None, ""),
        ]
        for status, want, is_timeout in cases:
            for label, body, ctype, message, code in bodies:
                with self.subTest(status=status, body=label):
                    client = self._serve(status, body, ctype)
                    with self.assertRaises(MicroVMHTTPError) as ctx:
                        client.get("sb-1")
                    err = ctx.exception
                    self.assertIs(type(err), want)
                    self.assertEqual(err.status_code, status)
                    self.assertEqual(err.code, code)
                    if message is not None:
                        self.assertEqual(str(err), message)
                    self.assertEqual(isinstance(err, TimeoutError), is_timeout)

    def test_typed_errors_keep_the_identity_fields(self):
        err = client_module._http_error(
            403,
            {"error": "forbidden", "code": "forbidden", "reason": "no_binding", "role": "viewer", "groups": ["a"]},
            "Forbidden",
        )
        self.assertIsInstance(err, client_module.MicroVMAuthError)
        self.assertEqual((err.reason, err.role, err.groups), ("no_binding", "viewer", ["a"]))

    def test_a_typed_error_is_caught_by_the_older_except_clauses(self):
        # Code written before the typed errors existed catches these the
        # same way: by MicroVMHTTPError or MicroVMError.
        client = self._serve(404, b'{"error": "sandbox not found"}', "application/json")
        try:
            client.destroy("sb-1")
        except MicroVMError as err:
            self.assertIsInstance(err, MicroVMHTTPError)
            self.assertEqual(err.status_code, 404)
        else:
            self.fail("destroy of a missing sandbox did not raise")


class IdempotencyKeyTests(unittest.TestCase):
    """A create carries an Idempotency-Key: the caller's, or one the SDK makes
    per call and sends unchanged on every automatic retry of that call."""

    def _serve(self, script):
        """Answers request N with script[N] ("ok", "503", "hangup" or "422";
        the last entry repeats). Returns the client and, per request, its
        method, path, Idempotency-Key header and body."""
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, self.headers.get("Idempotency-Key"), self.rfile.read(length)))
                step = script[min(len(seen), len(script)) - 1]
                if step == "hangup":
                    self.close_connection = True
                    return
                if step in ("503", "422"):
                    code = "egress_floor_not_ready" if step == "503" else "idempotency_key_reused"
                    body = json.dumps({"error": "refused", "code": code}).encode("utf-8")
                    self.send_response(int(step))
                    if step == "503":
                        self.send_header("Retry-After", "0")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = json.dumps({"id": "sb-keyed", "image": "ubuntu:22.04", "stdout": "", "exit_code": 0}).encode("utf-8")
                self.send_response(201 if self.command == "POST" and self.path == "/v1/sandboxes" else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config=_FAST_RETRY), seen

    def test_sends_the_callers_key_and_keeps_it_out_of_the_body(self):
        for name, call in [
            ("keyword", lambda c: c.create(image="ubuntu:22.04", idempotency_key=" order-42 ")),
            ("dict camelCase", lambda c: c.create({"image": "ubuntu:22.04", "idempotencyKey": "order-42"})),
        ]:
            with self.subTest(name):
                client, seen = self._serve(["ok"])
                call(client)
                self.assertEqual(seen[0][2], "order-42")
                body = json.loads(seen[0][3])
                self.assertNotIn("idempotency_key", body)
                self.assertNotIn("idempotencyKey", body)
                self.assertEqual(body["image"], "ubuntu:22.04")

    def test_generated_key_is_the_same_on_every_retry(self):
        for first in ("503", "hangup"):
            with self.subTest(first=first):
                client, seen = self._serve([first, first, "ok"])
                sandbox = client.create(image="ubuntu:22.04")
                self.assertEqual(sandbox.id, "sb-keyed")
                keys = [entry[2] for entry in seen]
                self.assertEqual(len(keys), 3)
                self.assertRegex(keys[0], r"^[0-9a-f]{32}$")
                self.assertEqual(keys, [keys[0]] * 3)

    def test_callers_key_is_the_same_on_every_retry(self):
        client, seen = self._serve(["503", "ok"])
        client.create(image="ubuntu:22.04", idempotency_key="order-42")
        self.assertEqual([entry[2] for entry in seen], ["order-42", "order-42"])

    def test_each_create_call_gets_a_new_key(self):
        client, seen = self._serve(["ok"])
        client.create(image="ubuntu:22.04")
        client.create(image="ubuntu:22.04")
        client.create(image="ubuntu:22.04", idempotency_key="   ")
        keys = [entry[2] for entry in seen]
        self.assertEqual(len(set(keys)), 3)
        for key in keys:
            self.assertRegex(key, r"^[0-9a-f]{32}$")

    def test_reused_key_is_not_retried(self):
        client, seen = self._serve(["422"])
        with self.assertRaises(MicroVMHTTPError) as ctx:
            client.create(image="ubuntu:22.04", idempotency_key="order-42")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertEqual(ctx.exception.code, "idempotency_key_reused")
        self.assertEqual(len(seen), 1)

    def test_only_sandbox_create_sends_the_header(self):
        client, seen = self._serve(["ok"])
        client.get("sb-keyed")
        client.exec("sb-keyed", {"command": "true"})
        self.assertEqual([entry[2] for entry in seen], [None, None])


class RetryAfterTests(unittest.TestCase):
    """A 429 or 503 waits as long as the server's Retry-After asks, within
    ``maxRetryAfterMs``; anything else keeps the client's own backoff."""

    def _serve(self, status, refusals, retry_after, retry=None):
        """Answer the first ``refusals`` requests with ``status`` and the
        Retry-After ``retry_after()`` returns, then 200. Returns the client
        and the arrival time of each request."""
        arrivals = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                arrivals.append(time.monotonic())
                if len(arrivals) <= refusals:
                    body = b'{"error": "busy", "code": "overloaded"}'
                    self.send_response(status)
                    value = retry_after()
                    if value is not None:
                        self.send_header("Retry-After", value)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                _ok(self, len(arrivals))

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config = {"retry": dict(_FAST_RETRY["retry"], **(retry or {}))}
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config=config), arrivals

    # Get is idempotent; exec is re-sent only after a refusal. Both honour it.
    _CALLS = [
        ("get", lambda c: c.get("sb-1")),
        ("exec", lambda c: c.exec("sb-1", {"command": "true"})),
    ]

    def test_parse_retry_after(self):
        now = 1793620800.0  # Mon, 02 Nov 2026 12:00:00 GMT
        cases = [
            (None, None),
            ("", None),
            ("   ", None),
            ("3", 3.0),
            (" 3 ", 3.0),
            ("0", 0.0),
            ("-1", None),
            ("+3", None),
            ("1.5", None),
            ("\u00b2", None),
            ("soon", None),
            ("99999999999999999999", float(10**9)),
            ("Mon, 02 Nov 2026 12:00:07 GMT", 7.0),
            ("Monday, 02-Nov-26 12:00:07 GMT", 7.0),
            ("Mon Nov  2 12:00:07 2026", 7.0),
            ("Mon, 02 Nov 2026 11:59:00 GMT", 0.0),
            ("Mon, 32 Nov 2026 12:00:07 GMT", None),
        ]
        for value, want in cases:
            with self.subTest(value=value):
                self.assertEqual(client_module._parse_retry_after(value, now), want)

    def test_retry_delay(self):
        now = 1793620800.0
        cases = [
            # (name, maxRetryAfterMs, attempt, header, rand, seconds)
            ("no header: backoff minus a quarter", 2000, 0, None, 0, 0.075),
            ("no header: backoff plus a quarter", 2000, 0, None, 1, 0.125),
            ("no header: doubles per attempt", 2000, 2, None, 0.5, 0.4),
            ("no header: capped by maxDelayMs", 2000, 5, None, 0.5, 1.0),
            ("malformed header falls back", 2000, 0, "soon", 0, 0.075),
            ("seconds: never sooner than asked", 2000, 0, "1", 0, 1.0),
            ("seconds: at most a fifth later", 2000, 0, "1", 1, 1.2),
            ("HTTP date", 2000, 0, "Mon, 02 Nov 2026 12:00:01 GMT", 0, 1.0),
            ("backoff is the floor", 2000, 2, "0", 0, 0.4),
            ("spread stops at the cap", 1100, 0, "1", 1, 1.1),
            ("long ask is cut to the cap", 2000, 0, "120", 0, 2.0),
            ("long ask spreads below the cap", 2000, 0, "120", 1, 1.6),
            ("cap 0 ignores the header", 0, 0, "120", 0, 0.075),
        ]
        for name, limit, attempt, header, rand, want in cases:
            with self.subTest(name):
                client = MicroVM(
                    "http://127.0.0.1:1",
                    "pat",
                    config={"retry": {"baseDelayMs": 100, "maxDelayMs": 1000, "maxRetryAfterMs": limit}},
                )
                self.assertAlmostEqual(client._retry_delay(attempt, header, now, rand), want)

    def test_default_cap_is_thirty_seconds(self):
        self.assertEqual(MicroVM("http://127.0.0.1:1", "pat")._retry_config["maxRetryAfterMs"], 30000)

    def test_waits_out_retry_after_on_429_and_503(self):
        # With a 1 ms backoff, only the server's Retry-After explains a 1 s
        # gap. The cases run side by side so the test takes about 2 s.
        def in_two_seconds():
            return email.utils.formatdate(time.time() + 2, usegmt=True)

        cases = [
            # (name, status, header, min seconds, max seconds). The date has
            # whole-second precision, so it asks for 1-2 s.
            ("429 seconds", 429, lambda: "1", 1.0, 2.0),
            ("503 seconds", 503, lambda: "1", 1.0, 2.0),
            ("503 HTTP date", 503, in_two_seconds, 1.0, 3.0),
        ]
        runs = []
        for name, status, header, low, high in cases:
            for kind, call in self._CALLS:
                client, arrivals = self._serve(status, 1, header)
                runs.append(("%s/%s" % (name, kind), call, client, arrivals, low, high))
        with concurrent.futures.ThreadPoolExecutor(len(runs)) as pool:
            for future in [pool.submit(call, client) for _, call, client, _, _, _ in runs]:
                future.result()
        for name, _, _, arrivals, low, high in runs:
            with self.subTest(name):
                self.assertEqual(len(arrivals), 2)
                self.assertGreaterEqual(arrivals[1] - arrivals[0], low)
                self.assertLessEqual(arrivals[1] - arrivals[0], high)

    def test_cap_applies(self):
        client, arrivals = self._serve(503, 1, lambda: "120", retry={"maxRetryAfterMs": 100})

        client.get("sb-1")

        self.assertEqual(len(arrivals), 2)
        self.assertGreaterEqual(arrivals[1] - arrivals[0], 0.08)
        self.assertLessEqual(arrivals[1] - arrivals[0], 1.0)

    def test_falls_back_to_backoff_without_a_usable_header(self):
        # A missing or malformed header, or one on a status that is a hop's
        # rather than the server's pacing (421/502/504).
        cases = [(503, None), (429, "soon"), (503, "-1"), (421, "120"), (502, "120"), (504, "120")]
        for status, header in cases:
            with self.subTest(status=status, header=header):
                client, arrivals = self._serve(status, 1, lambda: header)
                client.get("sb-1")
                self.assertEqual(len(arrivals), 2)
                self.assertLess(arrivals[1] - arrivals[0], 0.5)

    def test_keeps_retry_budget_and_statuses(self):
        client, arrivals = self._serve(503, 100, lambda: "0")
        with self.assertRaises(MicroVMHTTPError) as ctx:
            client.get("sb-1")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(len(arrivals), 4)  # 1 + 3 retries

        for status in (400, 404, 500):
            with self.subTest(status=status):
                client, arrivals = self._serve(status, 100, lambda: "1")
                with self.assertRaises(MicroVMHTTPError):
                    client.get("sb-1")
                self.assertEqual(len(arrivals), 1)

        client, arrivals = self._serve(502, 100, lambda: "1")
        with self.assertRaises(MicroVMHTTPError):
            client.exec("sb-1", {"command": "true"})
        self.assertEqual(len(arrivals), 1)

    @unittest.skipUnless(hasattr(signal, "setitimer"), "needs signal.setitimer")
    def test_raising_signal_handler_ends_the_wait(self):
        # A sync client is cancelled by a signal (Ctrl-C, a signal.alarm
        # timeout). The wait must end there, not after a 30 s Retry-After.
        class Interrupted(Exception):
            pass

        def interrupt(signum, frame):
            raise Interrupted()

        for kind, call in self._CALLS:
            with self.subTest(kind):
                client, arrivals = self._serve(503, 100, lambda: "30")
                previous = signal.signal(signal.SIGALRM, interrupt)
                try:
                    signal.setitimer(signal.ITIMER_REAL, 0.2)
                    start = time.monotonic()
                    with self.assertRaises(Interrupted):
                        call(client)
                    self.assertLess(time.monotonic() - start, 2.0)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    signal.signal(signal.SIGALRM, previous)
                self.assertEqual(len(arrivals), 1)


class ListFilterTests(unittest.TestCase):
    """Mirrors pkg/api/v1/list_filter_test.go: a tag-filter list call must
    render every tag as `?tag.<k>=<v>` on the wire, since that is the prefix
    the server's parseTagFilter inspects. A bare list() call must produce the
    pre-filter URL byte-for-byte so existing callers and fixtures don't see a
    stray trailing "?".
    """

    def _client_capturing(self):
        captured = {"paths": []}

        class CapturingClient(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                captured["paths"].append((method, path, payload))
                return []

            def _do_json_headers(self, method, path, payload):  # type: ignore[override]
                captured["paths"].append((method, path, payload))
                return [], {}

        return CapturingClient(), captured

    def test_list_with_tags_renders_tag_prefix(self):
        client, captured = self._client_capturing()
        client.list(tags={"user_id": "alice", "project_id": "p1"})
        method, path, _ = captured["paths"][0]
        self.assertEqual(method, "GET")
        # Dict iteration is insertion-ordered on every supported Python; assert
        # both pairs are present without depending on a stable join order.
        self.assertTrue(path.startswith("/v1/sandboxes?"))
        self.assertIn("tag.user_id=alice", path)
        self.assertIn("tag.project_id=p1", path)

    def test_list_with_tags_url_encodes_keys_and_values(self):
        client, captured = self._client_capturing()
        client.list(tags={"user/id": "alice bob", "needs=encode": "v&v"})
        _, path, _ = captured["paths"][0]
        self.assertIn("tag.user%2Fid=alice%20bob", path)
        self.assertIn("tag.needs%3Dencode=v%26v", path)

    def test_list_without_tags_omits_query_string(self):
        client, captured = self._client_capturing()
        client.list()
        client.list(tags=None)
        client.list(tags={})
        for _, path, _ in captured["paths"]:
            self.assertEqual(path, "/v1/sandboxes")

    def test_get_and_list_include_env(self):
        client, captured = self._client_capturing()
        client.get("sb-1", include_env=True)
        client.list(tags={"team": "a"}, include_env=True)
        self.assertEqual(captured["paths"][0][1], "/v1/sandboxes/sb-1?include_env=true")
        self.assertIn("tag.team=a", captured["paths"][1][1])
        self.assertIn("include_env=true", captured["paths"][1][1])

    def test_list_forwards_name_filter(self):
        client, captured = self._client_capturing()
        client.list(name=" agent ", tags={"team": "a"})
        _, path, _ = captured["paths"][0]
        self.assertIn("name=agent", path)
        self.assertIn("tag.team=a", path)

    def test_get_by_name_verifies_the_reply(self):
        replies = {
            "agent": [{"id": "sb-1", "name": "agent", "tags": {"team": "x"}, "status": "started"}],
            "missing": [],
            "old": [{"id": "sb-1", "name": "a"}, {"id": "sb-2", "name": "b"}],
            "mismatch": [{"id": "sb-3", "name": "someone-else"}],
        }
        seen = []

        class NameClient(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                seen.append(path)
                query = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
                return replies[query["name"][0]]

        client = NameClient()
        found = client.get_by_name(" agent ")
        self.assertIsNotNone(found)
        self.assertEqual(found.id, "sb-1")
        self.assertEqual(found.name, "agent")
        self.assertEqual(found.tags, {"team": "x"})
        self.assertEqual(seen[0], "/v1/sandboxes?name=agent")
        self.assertIsNone(client.get_by_name("missing"))
        for name in ("old", "mismatch"):
            with self.assertRaisesRegex(MicroVMError, "does not support sandbox name lookup"):
                client.get_by_name(name)
        with self.assertRaises(ValueError):
            client.get_by_name("  ")

    def test_create_sends_name_and_tags(self):
        payload = _to_api_create_options({"image": "alpine", "name": "agent", "tags": {"a": "b"}})
        self.assertEqual(payload["name"], "agent")
        self.assertEqual(payload["tags"], {"a": "b"})
        self.assertNotIn("name", _to_api_create_options({"image": "alpine"}))

    def test_list_drains_cluster_pages(self):
        captured = {"paths": []}

        class PagingClient(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json_headers(self, method, path, payload):  # type: ignore[override]
                captured["paths"].append(path)
                if "page_token=" not in path:
                    return (
                        [{"id": "sb-1", "image": "alpine", "status": "started"}],
                        {
                            "X-Cluster-List-Partial": "false",
                            "X-Cluster-List-Placement-Ready": "true",
                            "X-Cluster-List-Next-Page-Token": "tok-1",
                        },
                    )
                return (
                    [{"id": "sb-2", "image": "alpine", "status": "started"}],
                    {
                        "X-Cluster-List-Partial": "false",
                        "X-Cluster-List-Placement-Ready": "true",
                    },
                )

        items = PagingClient().list()
        self.assertEqual([s.id for s in items], ["sb-1", "sb-2"])
        self.assertEqual(captured["paths"][1], "/v1/sandboxes?page_token=tok-1")

    def test_iter_pages_is_incremental(self):
        calls = []

        class PagingClient(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json_headers(self, method, path, payload):  # type: ignore[override]
                calls.append(path)
                number = len(calls)
                headers = {"X-Cluster-List-Placement-Ready": "true"}
                if number == 1:
                    headers["X-Cluster-List-Next-Page-Token"] = "tok-1"
                return [{"id": f"sb-{number}", "image": "alpine", "status": "started"}], headers

        pages = PagingClient().iter_pages()
        self.assertEqual([s.id for s in next(pages)], ["sb-1"])
        self.assertEqual(len(calls), 1)
        self.assertEqual([s.id for s in next(pages)], ["sb-2"])
        self.assertEqual(len(calls), 2)
        with self.assertRaises(StopIteration):
            next(pages)

    def test_list_errors_on_partial_cluster_coverage(self):
        class PartialClient(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json_headers(self, method, path, payload):  # type: ignore[override]
                return [], {"X-Cluster-List-Partial": "true", "X-Cluster-List-Placement-Ready": "true"}

        with self.assertRaisesRegex(client_module.MicroVMError, "incomplete cluster list"):
            PartialClient().list()


class CustomDomainsTests(unittest.TestCase):
    """Mirrors the wire shape of the custom-domains endpoints
    (POST/GET/DELETE /v1/sandboxes/{id}/custom-domains[...]).
    """

    def _client(self, *, post_status=201, post_body=None, get_body=None, delete_status=204):
        captured = {"calls": []}

        class FakeMicroVM(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                captured["calls"].append((method, path, payload))
                if method == "POST" and path.endswith("/custom-domains"):
                    if post_status >= 400:
                        raise client_module.MicroVMHTTPError(post_status, "boom")
                    return post_body or {"custom_domains": []}
                if method == "GET" and path.endswith("/custom-domains"):
                    return get_body or {"custom_domains": []}
                if method == "DELETE" and "/custom-domains/" in path:
                    if delete_status >= 400:
                        raise client_module.MicroVMHTTPError(delete_status, "boom")
                    return {}
                raise AssertionError(f"unexpected call: {method} {path}")

        return FakeMicroVM(), captured

    def test_add_custom_domain_returns_list_and_sends_body(self):
        client, captured = self._client(
            post_body={
                "custom_domains": [
                    {
                        "hostname": "api.acme.com",
                        "status": "pending_dns",
                        "created_at": "2026-05-25T10:00:00Z",
                        "updated_at": "2026-05-25T10:00:00Z",
                    }
                ]
            },
        )

        domains = client.add_custom_domain("sb-1", "api.acme.com")

        self.assertEqual(
            captured["calls"][0],
            ("POST", "/v1/sandboxes/sb-1/custom-domains", {"hostname": "api.acme.com"}),
        )
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0]["hostname"], "api.acme.com")
        self.assertEqual(domains[0]["status"], "pending_dns")
        self.assertEqual(domains[0]["createdAt"], "2026-05-25T10:00:00Z")
        self.assertNotIn("lastError", domains[0])

    def test_add_custom_domain_forwards_target_port_when_set(self):
        client, captured = self._client(
            post_body={
                "custom_domains": [
                    {
                        "hostname": "api.acme.com",
                        "status": "pending_dns",
                        "target_port": 3333,
                        "created_at": "2026-05-25T10:00:00Z",
                        "updated_at": "2026-05-25T10:00:00Z",
                    }
                ]
            },
        )
        domains = client.add_custom_domain("sb-1", "api.acme.com", port=3333)
        self.assertEqual(
            captured["calls"][0][2],
            {"hostname": "api.acme.com", "target_port": 3333},
        )
        self.assertEqual(domains[0]["targetPort"], 3333)

    def test_add_custom_domain_omits_target_port_when_unset_or_zero(self):
        for port_arg in (None, 0):
            client, captured = self._client(post_body={"custom_domains": []})
            client.add_custom_domain("sb-1", "api.acme.com", port=port_arg)
            self.assertEqual(captured["calls"][0][2], {"hostname": "api.acme.com"})

    def test_add_custom_domain_preserves_hostname_case(self):
        # Case is forwarded as-passed; the server normalizes. The SDK must not
        # lowercase locally or the wire payload diverges from caller intent.
        client, captured = self._client(post_body={"custom_domains": []})
        client.add_custom_domain("sb-1", "API.AcMe.COM")
        self.assertEqual(captured["calls"][0][2], {"hostname": "API.AcMe.COM"})

    def test_list_custom_domains_maps_response_shape(self):
        client, captured = self._client(
            get_body={
                "custom_domains": [
                    {
                        "hostname": "a.acme.com",
                        "status": "ready",
                        "created_at": "2026-05-24T10:00:00Z",
                        "updated_at": "2026-05-25T10:00:00Z",
                    },
                    {
                        "hostname": "b.acme.com",
                        "status": "failed",
                        "last_error": "challenge timeout",
                        "created_at": "2026-05-24T10:00:00Z",
                        "updated_at": "2026-05-25T10:01:00Z",
                    },
                ]
            },
        )

        domains = client.list_custom_domains("sb-1")

        self.assertEqual(captured["calls"][0], ("GET", "/v1/sandboxes/sb-1/custom-domains", None))
        self.assertEqual(len(domains), 2)
        self.assertEqual(domains[0]["status"], "ready")
        self.assertNotIn("lastError", domains[0])
        self.assertEqual(domains[1]["status"], "failed")
        self.assertEqual(domains[1]["lastError"], "challenge timeout")

    def test_remove_custom_domain_returns_none_and_url_encodes_host(self):
        client, captured = self._client()
        # Hostname with characters that require percent-encoding to round-trip.
        result = client.remove_custom_domain("sb-1", "weird host/.example.com")
        self.assertIsNone(result)
        method, path, payload = captured["calls"][0]
        self.assertEqual(method, "DELETE")
        self.assertEqual(payload, None)
        self.assertEqual(
            path,
            "/v1/sandboxes/sb-1/custom-domains/weird%20host%2F.example.com",
        )

    def test_add_custom_domain_propagates_409_protocol_conflict(self):
        client, _ = self._client(post_status=409)
        with self.assertRaises(client_module.MicroVMHTTPError) as ctx:
            client.add_custom_domain("sb-1", "api.acme.com")
        self.assertEqual(ctx.exception.status_code, 409)

    def test_add_custom_domain_propagates_412_not_supported(self):
        client, _ = self._client(post_status=412)
        with self.assertRaises(client_module.MicroVMHTTPError) as ctx:
            client.add_custom_domain("sb-1", "api.acme.com")
        self.assertEqual(ctx.exception.status_code, 412)

    def test_sandbox_methods_delegate_to_client(self):
        client, captured = self._client(
            post_body={
                "custom_domains": [
                    {
                        "hostname": "api.acme.com",
                        "status": "pending_dns",
                        "created_at": "2026-05-25T10:00:00Z",
                        "updated_at": "2026-05-25T10:00:00Z",
                    }
                ]
            },
        )
        # Construct a Sandbox without a create roundtrip.
        sandbox = client_module.Sandbox(client, {"id": "sb-1"})

        sandbox.add_custom_domain("api.acme.com")
        sandbox.list_custom_domains()
        sandbox.remove_custom_domain("api.acme.com")

        self.assertEqual(
            [(m, p) for (m, p, _) in captured["calls"]],
            [
                ("POST", "/v1/sandboxes/sb-1/custom-domains"),
                ("GET", "/v1/sandboxes/sb-1/custom-domains"),
                ("DELETE", "/v1/sandboxes/sb-1/custom-domains/api.acme.com"),
            ],
        )

    def test_create_forwards_custom_domains_list(self):
        client = RecordingMicroVM()
        client.create(
            {
                "image": "ubuntu:22.04",
                "customDomains": ["api.acme.com", "edge.acme.com"],
            }
        )
        method, path, payload = client.calls[0]
        self.assertEqual((method, path), ("POST", "/v1/sandboxes"))
        self.assertEqual(payload["custom_domains"], ["api.acme.com", "edge.acme.com"])


class ExposeVisibilityTests(unittest.TestCase):
    """A2: expose_port sends visibility only when set, and maps a token port."""

    def test_visibility_is_sent_only_when_set(self):
        calls = []

        class FakeMicroVM(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                calls.append(payload)
                out = {"protocol": "http", "public_url": "https://sb-1-3000.example.com"}
                if payload and payload.get("visibility") == "token":
                    out["visibility"] = "token"
                return out

        client = FakeMicroVM()
        gated = client.expose_port("sb-1", 3000, visibility="token")
        plain = client.expose_port("sb-1", 3000)
        client.expose_port("sb-1", 5432, protocol="tcp")
        self.assertEqual(calls, [{"visibility": "token"}, None, {"protocol": "tcp"}])
        self.assertEqual(gated.visibility, "token")
        self.assertIsNone(plain.visibility)

    def test_exposed_port_maps_visibility(self):
        mapped = client_module._from_api_exposed_port({"sandbox_id": "sb", "port": 1, "visibility": "token"})
        self.assertEqual(mapped["visibility"], "token")
        self.assertNotIn("visibility", client_module._from_api_exposed_port({"port": 2, "visibility": "public"}))


class SandboxTokenTests(unittest.TestCase):
    """POST /v1/sandboxes/{id}/tokens: the body carries only the fields the
    caller set, and the answer maps onto SandboxToken."""

    def _client(self, answer=None, status=201):
        captured = {"calls": []}

        class FakeMicroVM(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                captured["calls"].append((method, path, payload))
                if status >= 400:
                    raise client_module.MicroVMHTTPError(status, "invalid sandbox token request")
                return answer

        return FakeMicroVM(), captured

    def test_create_token_sends_scope_and_maps_answer(self):
        client, captured = self._client(
            answer={
                "token": "avmst_0.payload.sig",
                "token_id": "stk_abc",
                "sandbox_id": "sb-1",
                "path_prefix": "/files",
                "methods": ["GET"],
                "expires_at": "2026-11-06T10:15:00Z",
            }
        )
        sandbox = client_module.Sandbox(client, {"id": "sb-1"})  # type: ignore[typeddict-item]
        tok = sandbox.create_token(expires_in="15m", path_prefix="/files", methods=["GET"])
        self.assertEqual(
            captured["calls"][0],
            ("POST", "/v1/sandboxes/sb-1/tokens", {"expires_in": "15m", "path_prefix": "/files", "methods": ["GET"]}),
        )
        self.assertEqual(
            tok,
            {
                "token": "avmst_0.payload.sig",
                "tokenID": "stk_abc",
                "sandboxID": "sb-1",
                "pathPrefix": "/files",
                "methods": ["GET"],
                "expiresAt": "2026-11-06T10:15:00Z",
            },
        )

    def test_port_token_sends_only_the_port(self):
        client, captured = self._client(
            answer={"token": "avmst_0.p.s", "token_id": "stk_x", "sandbox_id": "sb-1", "port": 3000, "expires_at": "t"}
        )
        tok = client.create_sandbox_token("sb-1", expires_in="1h", port=3000, methods=[])
        self.assertEqual(captured["calls"][0][2], {"expires_in": "1h", "port": 3000})
        self.assertEqual(tok["port"], 3000)
        self.assertNotIn("pathPrefix", tok)

    def test_create_token_surfaces_a_400(self):
        client, _ = self._client(status=400)
        with self.assertRaises(client_module.MicroVMHTTPError):
            client.create_sandbox_token("sb-1", expires_in="")

    def test_create_token_tolerates_an_empty_answer(self):
        client, _ = self._client(answer=None)
        tok = client.create_sandbox_token("sb-1", expires_in="1m")
        self.assertEqual(tok["token"], "")

    def test_revoke_tokens_posts_no_body_and_maps_answer(self):
        client, captured = self._client(answer={"sandbox_id": "sb-1", "tokens_not_before": "2026-11-07T10:00:01Z"}, status=200)
        sandbox = client_module.Sandbox(client, {"id": "sb-1"})  # type: ignore[typeddict-item]
        want = {"sandboxID": "sb-1", "tokensNotBefore": "2026-11-07T10:00:01Z"}
        self.assertEqual(sandbox.revoke_tokens(), want)
        self.assertEqual(client.revoke_sandbox_tokens("sb-1"), want)
        self.assertEqual(captured["calls"], [("POST", "/v1/sandboxes/sb-1/tokens/revoke", None)] * 2)

    def test_revoke_tokens_surfaces_a_404_and_an_empty_answer(self):
        client, _ = self._client(status=404)
        with self.assertRaises(client_module.MicroVMHTTPError):
            client.revoke_sandbox_tokens("sb-none")
        client, _ = self._client(answer=None, status=200)
        self.assertEqual(client.revoke_sandbox_tokens("sb-1"), {"sandboxID": "", "tokensNotBefore": ""})


class DNSRecordsTests(unittest.TestCase):
    """Covers the two DNS helper endpoints:

    - ``GET /v1/ingress/dns``                                 → ``dns_target``
    - ``GET /v1/sandboxes/{id}/custom-domains/dns``           → ``custom_domain_dns``
    """

    def _client(self, *, body=None):
        captured = {"calls": []}

        class FakeMicroVM(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                captured["calls"].append((method, path, payload))
                return body or {}

        return FakeMicroVM(), captured

    def test_dns_target_hostname_source(self):
        client, captured = self._client(body={"hostname": "ingress.example.com", "source": "hostname"})

        target = client.dns_target()

        self.assertEqual(captured["calls"][0], ("GET", "/v1/ingress/dns", None))
        self.assertEqual(target["hostname"], "ingress.example.com")
        self.assertEqual(target["source"], "hostname")
        self.assertNotIn("ips", target)

    def test_dns_target_ips_source(self):
        client, _ = self._client(body={"ips": ["198.51.100.10", "198.51.100.11"], "source": "ips"})

        target = client.dns_target()

        self.assertEqual(target["ips"], ["198.51.100.10", "198.51.100.11"])
        self.assertEqual(target["source"], "ips")
        self.assertNotIn("hostname", target)

    def test_dns_target_empty_payload_yields_unknown_source(self):
        # Daemon must still answer; absent fields decode to a minimal target
        # with source="unknown" so callers can branch on the documented enum
        # without seeing "" or server typos.
        client, _ = self._client(body={})

        target = client.dns_target()

        self.assertEqual(target, {"source": "unknown"})

    def test_dns_target_unknown_source_value_normalises_to_unknown(self):
        # Daemon advertises source ∈ {hostname, ips, mixed, unknown}.
        # Defensive: any out-of-contract value collapses to "unknown" so
        # callers' branching stays exhaustive.
        client, _ = self._client(body={"source": "some-future-value"})

        target = client.dns_target()

        self.assertEqual(target["source"], "unknown")

    def test_custom_domain_dns_maps_records_and_target(self):
        client, captured = self._client(
            body={
                "records": [
                    {
                        "hostname": "api.acme.com",
                        "type": "CNAME",
                        "name": "api.acme.com",
                        "value": "ingress.example.com",
                        "notes": "use proxied=false if behind Cloudflare",
                    },
                    {
                        "hostname": "edge.acme.com",
                        "type": "A",
                        "name": "edge.acme.com",
                        "value": "198.51.100.10",
                    },
                ],
                "target": {"hostname": "ingress.example.com", "source": "hostname"},
            },
        )

        bundle = client.custom_domain_dns("sb-1")

        self.assertEqual(captured["calls"][0], ("GET", "/v1/sandboxes/sb-1/custom-domains/dns", None))
        self.assertEqual(len(bundle["records"]), 2)
        self.assertEqual(bundle["records"][0]["type"], "CNAME")
        self.assertEqual(bundle["records"][0]["value"], "ingress.example.com")
        self.assertEqual(bundle["records"][0]["notes"], "use proxied=false if behind Cloudflare")
        self.assertEqual(bundle["records"][1]["type"], "A")
        self.assertNotIn("notes", bundle["records"][1])
        self.assertEqual(bundle["target"]["hostname"], "ingress.example.com")
        self.assertEqual(bundle["target"]["source"], "hostname")

    def test_custom_domain_dns_empty_records_list(self):
        client, _ = self._client(body={"records": [], "target": {"ips": ["198.51.100.10"], "source": "ips"}})

        bundle = client.custom_domain_dns("sb-1")

        self.assertEqual(bundle["records"], [])
        self.assertEqual(bundle["target"]["ips"], ["198.51.100.10"])

    def test_sandbox_custom_domain_dns_delegates_to_client(self):
        client, captured = self._client(
            body={
                "records": [
                    {"hostname": "api.acme.com", "type": "CNAME", "name": "api.acme.com", "value": "ingress.example.com"},
                ],
                "target": {"hostname": "ingress.example.com", "source": "hostname"},
            },
        )
        sandbox = client_module.Sandbox(client, {"id": "sb-1"})

        bundle = sandbox.custom_domain_dns()

        self.assertEqual(captured["calls"][0], ("GET", "/v1/sandboxes/sb-1/custom-domains/dns", None))
        self.assertEqual(bundle["records"][0]["hostname"], "api.acme.com")
        self.assertEqual(bundle["target"]["source"], "hostname")


if __name__ == "__main__":
    unittest.main()


class TemplateLifecycleTests(unittest.TestCase):
    """Cover the Firecracker rootfs-template surface:
    POST/GET/DELETE /v1/templates[/{id}] and the operator-triggered
    POST /v1/templates/{id}/rebuild. Validates that the SDK maps
    snake_case wire fields to the camelCase Template dict, sends the
    right method/path, and surfaces 412 errors as MicroVMHTTPError.
    """

    def _client(self, *, response=None):
        captured = {"calls": []}

        class FakeMicroVM(MicroVM):
            def __init__(self) -> None:
                super().__init__(api_url="https://sandbox.example.com", pat_token="pat-token")

            def _do_json(self, method, path, payload):  # type: ignore[override]
                captured["calls"].append((method, path, payload))
                # Each individual test installs its own response, so we
                # consume from a shared mailbox here.
                if isinstance(response, Exception):
                    raise response
                return response

        return FakeMicroVM(), captured

    def test_create_template_sends_request_and_maps_response(self):
        api_response = {
            "id": "tpl-create",
            "image": "docker://python:3.11",
            "status": "pending",
            "min_size_mib": 512,
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "has_snapshot": False,
            "has_overlay": False,
        }
        client, captured = self._client(response=api_response)
        tpl = client.create_template({"id": "tpl-create", "image": "docker://python:3.11", "minSizeMiB": 512})
        self.assertEqual(captured["calls"][0][0], "POST")
        self.assertEqual(captured["calls"][0][1], "/v1/templates")
        self.assertEqual(captured["calls"][0][2], {"id": "tpl-create", "image": "docker://python:3.11", "min_size_mib": 512})
        self.assertEqual(tpl["id"], "tpl-create")
        self.assertEqual(tpl["status"], "pending")
        self.assertEqual(tpl["minSizeMiB"], 512)
        self.assertEqual(tpl["hasSnapshot"], False)

    def test_create_template_requires_image(self):
        client, _ = self._client(response={})
        with self.assertRaises(client_module.MicroVMError):
            client.create_template({"id": "tpl-x", "image": ""})

    def test_list_templates_normalizes_null_to_empty(self):
        client, _ = self._client(response=None)
        rows = client.list_templates()
        self.assertEqual(rows, [])

    def test_list_templates_maps_each_row(self):
        api_response = [
            {
                "id": "tpl-1",
                "image": "docker://alpine:3.19",
                "status": "ready",
                "created_at": "2026-05-27T10:00:00Z",
                "updated_at": "2026-05-27T10:05:00Z",
                "ready_at": "2026-05-27T10:04:00Z",
                "has_snapshot": True,
                "has_overlay": False,
                "push_state": "active",
            },
        ]
        client, _ = self._client(response=api_response)
        rows = client.list_templates()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], "tpl-1")
        self.assertEqual(rows[0]["status"], "ready")
        self.assertEqual(rows[0]["hasSnapshot"], True)
        self.assertEqual(rows[0]["readyAt"], "2026-05-27T10:04:00Z")
        self.assertEqual(rows[0]["pushState"], "active")

    def test_get_template_targets_per_id_path(self):
        client, captured = self._client(response={
            "id": "tpl-x",
            "image": "docker://alpine:3.19",
            "status": "ready",
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "has_snapshot": True,
            "has_overlay": False,
        })
        tpl = client.get_template("tpl-x")
        self.assertEqual(captured["calls"][0], ("GET", "/v1/templates/tpl-x", None))
        self.assertEqual(tpl["id"], "tpl-x")

    def test_delete_template_sends_delete(self):
        client, captured = self._client(response=None)
        client.delete_template("tpl-x")
        self.assertEqual(captured["calls"][0], ("DELETE", "/v1/templates/tpl-x", None))

    def test_create_wasm_module_sends_request_and_maps_response(self):
        api_response = {
            "id": "abc123",
            "module_ref": "file:///opt/mod.wasm",
            "status": "ready",
            "module_size_bytes": 4096,
            "digest": "abc123",
            "entrypoint": "_start",
            "has_warm": True,
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "ready_at": "2026-05-27T10:00:00Z",
        }
        client, captured = self._client(response=api_response)
        mod = client.create_wasm_module({"moduleRef": "file:///opt/mod.wasm", "entrypoint": "_start"})
        self.assertEqual(captured["calls"][0][0], "POST")
        self.assertEqual(captured["calls"][0][1], "/v1/wasm-modules")
        self.assertEqual(captured["calls"][0][2], {"module_ref": "file:///opt/mod.wasm", "entrypoint": "_start"})
        self.assertEqual(mod["id"], "abc123")
        self.assertEqual(mod["status"], "ready")
        self.assertEqual(mod["moduleRef"], "file:///opt/mod.wasm")
        self.assertEqual(mod["hasWarm"], True)

    def test_create_wasm_module_requires_module_ref(self):
        client, _ = self._client(response={})
        with self.assertRaises(client_module.MicroVMError):
            client.create_wasm_module({"moduleRef": ""})

    def test_list_wasm_modules_normalizes_null_to_empty(self):
        client, _ = self._client(response=None)
        rows = client.list_wasm_modules()
        self.assertEqual(rows, [])

    def test_get_wasm_module_targets_per_id_path(self):
        client, captured = self._client(response={
            "id": "mod-x",
            "module_ref": "file:///a.wasm",
            "status": "ready",
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "has_warm": False,
        })
        mod = client.get_wasm_module("mod-x")
        self.assertEqual(captured["calls"][0], ("GET", "/v1/wasm-modules/mod-x", None))
        self.assertEqual(mod["id"], "mod-x")

    def test_delete_wasm_module_sends_delete(self):
        client, captured = self._client(response=None)
        client.delete_wasm_module("mod-x")
        self.assertEqual(captured["calls"][0], ("DELETE", "/v1/wasm-modules/mod-x", None))

    def test_rebuild_template_posts_and_maps_unhealthy_response(self):
        api_response = {
            "id": "tpl-rebuild",
            "image": "docker://alpine:3.19",
            "status": "unhealthy",
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:10:00Z",
            "has_snapshot": True,
            "has_overlay": False,
        }
        client, captured = self._client(response=api_response)
        tpl = client.rebuild_template("tpl-rebuild")
        self.assertEqual(captured["calls"][0], ("POST", "/v1/templates/tpl-rebuild/rebuild", None))
        self.assertEqual(tpl["status"], "unhealthy")

    def test_rebuild_template_surfaces_412_as_http_error(self):
        client, _ = self._client(response=client_module.MicroVMHTTPError(412, "template not eligible for rebuild: current status=pending"))
        with self.assertRaises(client_module.MicroVMHTTPError) as ctx:
            client.rebuild_template("tpl-pending")
        self.assertEqual(ctx.exception.status_code, 412)


class CloneGenerationTest(unittest.TestCase):
    def test_clone_generation_reads_token_via_toolbox_proxy(self):
        class CloneGenMicroVM(RecordingMicroVM):
            def _do_json(self, method, path, payload):  # type: ignore[override]
                self.calls.append((method, path, payload))
                return {"generation": "2d0d8c69", "resumed_at": 1700000000000000000}

        client = CloneGenMicroVM()
        gen = client.clone_generation("sb-clone")

        self.assertEqual(
            client.calls[0],
            ("GET", "/v1/sandboxes/sb-clone/toolbox/clone-generation", None),
        )
        self.assertEqual(gen.generation, "2d0d8c69")
        self.assertEqual(gen.resumedAt, 1700000000000000000)


class _IdentityServer:
    """A local sandboxd stand-in for the identity routes. Records each
    request's method, path, auth and team headers and JSON body."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                outer.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "team": self.headers.get_all(client_module.TEAM_HEADER),
                        "body": json.loads(raw) if raw else None,
                    }
                )
                status, body = outer.routes.get((self.command, self.path), (404, {"error": "unexpected"}))
                self.send_response(status)
                if body is None:
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = json.dumps(body).encode("utf-8")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _serve
            do_POST = _serve
            do_DELETE = _serve

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        # A short poll interval keeps shutdown() from adding 0.5 s per test.
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


_WHOAMI_BODY = {
    "principal": {"kind": "token", "id": "tok_abc123def456", "name": "ci"},
    "role": "runner",
    "team": "payments",
    "expires_at": "2027-01-02T03:04:05Z",
    "created_at": "2026-10-04T03:04:05Z",
}

_TOKEN_BODY = {
    "id": "tok_abc123def456",
    "name": "ci",
    "role": "runner",
    "team": "payments",
    "created_by": "operator",
    "created_at": "2026-10-17T09:00:00Z",
    "expires_at": "2027-01-02T03:04:05Z",
    "expired": False,
}


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.server = _IdentityServer({("GET", "/v1/whoami"): (200, _WHOAMI_BODY)})
        self.addCleanup(self.server.close)

    def _env(self, **values):
        """Patches the three identity env vars: the given ones set, the rest unset."""
        env = {k: v for k, v in os.environ.items() if k not in ("SB_PAT_TOKEN", "SB_API_TOKEN", "SB_TEAM")}
        env.update(values)
        return unittest.mock.patch.dict(os.environ, env, clear=True)

    def test_token_and_team_resolution(self):
        cases = [
            ("SB_PAT_TOKEN only", {}, {"SB_PAT_TOKEN": "pat"}, "Bearer pat", None),
            ("SB_API_TOKEN alias", {}, {"SB_API_TOKEN": "avm_alias"}, "Bearer avm_alias", None),
            ("SB_PAT_TOKEN beats the alias", {}, {"SB_PAT_TOKEN": "pat", "SB_API_TOKEN": "avm_alias"}, "Bearer pat", None),
            ("option beats both", {"pat_token": "opt"}, {"SB_PAT_TOKEN": "pat", "SB_API_TOKEN": "avm_alias"}, "Bearer opt", None),
            ("config patToken beats both", {"config": {"patToken": "cfg"}}, {"SB_PAT_TOKEN": "pat"}, "Bearer cfg", None),
            ("SB_TEAM sends the header", {}, {"SB_API_TOKEN": "avm_alias", "SB_TEAM": " payments "}, "Bearer avm_alias", ["payments"]),
            ("team option beats SB_TEAM", {"team": "ml"}, {"SB_PAT_TOKEN": "pat", "SB_TEAM": "payments"}, "Bearer pat", ["ml"]),
            ("config team beats SB_TEAM", {"config": {"team": "ml"}}, {"SB_PAT_TOKEN": "pat", "SB_TEAM": "payments"}, "Bearer pat", ["ml"]),
            ("blank SB_TEAM sends nothing", {}, {"SB_PAT_TOKEN": "pat", "SB_TEAM": "   "}, "Bearer pat", None),
        ]
        for name, kwargs, env, want_auth, want_team in cases:
            with self.subTest(name), self._env(**env):
                self.server.requests.clear()
                client = MicroVM(self.server.url, **kwargs)
                client.whoami()
                self.assertEqual(self.server.requests[0]["authorization"], want_auth)
                self.assertEqual(self.server.requests[0]["team"], want_team)
                self.assertEqual(client.team, (want_team or [""])[0])

    def test_missing_token_names_the_alias(self):
        with self._env():
            with self.assertRaisesRegex(MicroVMError, "SB_API_TOKEN"):
                MicroVM(self.server.url)

    def test_whoami_maps_the_identity(self):
        client = MicroVM(self.server.url, "avm_x")
        self.assertEqual(
            client.whoami(),
            {
                "principal": {"kind": "token", "id": "tok_abc123def456", "name": "ci"},
                "role": "runner",
                "team": "payments",
                "expiresAt": "2027-01-02T03:04:05Z",
                "createdAt": "2026-10-04T03:04:05Z",
            },
        )
        self.server.routes[("GET", "/v1/whoami")] = (200, {"principal": {"kind": "operator", "id": "operator"}, "role": "admin"})
        self.assertEqual(client.whoami(), {"principal": {"kind": "operator", "id": "operator"}, "role": "admin"})

    def test_tokens_create_list_revoke(self):
        self.server.routes.update(
            {
                ("POST", "/v1/tokens"): (201, {**_TOKEN_BODY, "token": "avm_secret"}),
                ("GET", "/v1/tokens"): (200, {"tokens": [{**_TOKEN_BODY, "expired": True}]}),
                ("DELETE", "/v1/tokens/tok_abc123def456"): (204, None),
                ("DELETE", "/v1/tokens/..%2Fsandboxes"): (204, None),
            }
        )
        client = MicroVM(self.server.url, "avm_admin", team="ops")

        created = client.tokens.create(name="ci", role="runner", team="payments", expires_in="90d")
        self.assertEqual(created["token"], "avm_secret")
        self.assertEqual(created["id"], "tok_abc123def456")
        self.assertEqual(created["createdBy"], "operator")
        self.assertFalse(created["expired"])
        self.assertEqual(self.server.requests[0]["body"], {"name": "ci", "role": "runner", "team": "payments", "expires_in": "90d"})
        # The dict spelling sends the same body.
        client.tokens.create({"name": "ci", "role": "runner", "team": "payments", "expiresIn": "90d"})
        self.assertEqual(self.server.requests[1]["body"], self.server.requests[0]["body"])

        listed = client.tokens.list()
        self.assertEqual(len(listed["tokens"]), 1)
        self.assertTrue(listed["tokens"][0]["expired"])
        self.assertNotIn("token", listed["tokens"][0])

        # A repeat revoke is another 204; the id stays one escaped path segment.
        client.tokens.revoke("tok_abc123def456")
        client.tokens.revoke(" tok_abc123def456 ")
        client.tokens.revoke("../sandboxes")
        with self.assertRaisesRegex(ValueError, "token id is required"):
            client.tokens.revoke("  ")

        self.assertEqual(
            [(r["method"], r["path"]) for r in self.server.requests],
            [
                ("POST", "/v1/tokens"),
                ("POST", "/v1/tokens"),
                ("GET", "/v1/tokens"),
                ("DELETE", "/v1/tokens/tok_abc123def456"),
                ("DELETE", "/v1/tokens/tok_abc123def456"),
                ("DELETE", "/v1/tokens/..%2Fsandboxes"),
            ],
        )
        for request in self.server.requests:
            self.assertEqual(request["team"], ["ops"], request)

    def test_runtimes_list_maps_every_field(self):
        self.server.routes[("GET", "/v1/runtimes")] = (
            200,
            {
                "runtimes": [
                    {
                        "name": "firecracker",
                        "isolation": "hardware-vm",
                        "backend": "kvm",
                        "features": {"snapshots": True, "pause": True, "moves": "memory", "warm_pool": "snapshot", "confidential": False},
                        "available": True,
                        "nodes": 3,
                    },
                    {
                        "name": "wasm",
                        "isolation": "wasm",
                        "features": {"snapshots": False, "pause": False, "moves": "memory", "warm_pool": "parked", "confidential": False},
                        "limits": {"max_checkpoint_memory_mb": 1024},
                        "available": False,
                        "nodes": 0,
                        "future_field": "ignored",
                    },
                    {
                        "name": "firecracker-nitro",
                        "isolation": "hardware-vm",
                        "backend": "nitro",
                        "features": {"snapshots": False, "pause": False, "moves": "none", "warm_pool": "parked", "confidential": True},
                        "limits": {"min_memory_mb": 256},
                        "available": True,
                        "free": [
                            {"pool": "nitro", "nodes": 2, "cpu": 6.5, "memory_mb": 8192, "nitro_vcpus": 0, "nitro_memory_mb": 4096},
                            {"nodes": 1, "cpu": 1, "memory_mb": 512},
                        ],
                    },
                    # A tenant's view: no backend, limits or node count.
                    {"name": "docker", "isolation": "container", "available": True},
                ]
            },
        )
        client = MicroVM(self.server.url, "pat", team="ops")
        listed = client.runtimes.list()
        self.assertEqual(
            listed,
            [
                {
                    "name": "firecracker",
                    "isolation": "hardware-vm",
                    "backend": "kvm",
                    "features": {"snapshots": True, "pause": True, "moves": "memory", "warmPool": "snapshot", "confidential": False},
                    "available": True,
                    "nodes": 3,
                },
                {
                    "name": "wasm",
                    "isolation": "wasm",
                    "features": {"snapshots": False, "pause": False, "moves": "memory", "warmPool": "parked", "confidential": False},
                    "limits": {"maxCheckpointMemoryMB": 1024},
                    "available": False,
                    # A fleet admin's 0 is a count, not a missing field.
                    "nodes": 0,
                },
                {
                    "name": "firecracker-nitro",
                    "isolation": "hardware-vm",
                    "backend": "nitro",
                    "features": {"snapshots": False, "pause": False, "moves": "none", "warmPool": "parked", "confidential": True},
                    "limits": {"minMemoryMB": 256},
                    "available": True,
                    "free": [
                        {"pool": "nitro", "nodes": 2, "cpu": 6.5, "memoryMB": 8192, "nitroVcpus": 0, "nitroMemoryMB": 4096},
                        {"nodes": 1, "cpu": 1.0, "memoryMB": 512},
                    ],
                },
                {
                    "name": "docker",
                    "isolation": "container",
                    # No features object: safe defaults, never a KeyError.
                    "features": {"snapshots": False, "pause": False, "moves": "", "warmPool": "", "confidential": False},
                    "available": True,
                },
            ],
        )
        for key in ("backend", "limits", "nodes", "free"):
            self.assertIsNone(listed[3].get(key), key)
        self.assertEqual([(r["method"], r["path"], r["team"]) for r in self.server.requests], [("GET", "/v1/runtimes", ["ops"])])

    def test_runtimes_list_normalizes_null(self):
        for body in ({"runtimes": None}, {}, None):
            with self.subTest(body=body):
                self.server.routes[("GET", "/v1/runtimes")] = (200, body)
                self.assertEqual(MicroVM(self.server.url, "pat").runtimes.list(), [])

    def test_tokens_list_normalizes_null(self):
        self.server.routes[("GET", "/v1/tokens")] = (200, {"tokens": None})
        self.assertEqual(MicroVM(self.server.url, "pat").tokens.list(), {"tokens": []})

    def test_http_errors_carry_identity_fields(self):
        cases = [
            (
                "name taken",
                409,
                {"error": 'token name already used in this team: "ci"'},
                {"code": "", "reason": "", "required_permission": "", "role": "", "issuer": "", "name": "", "groups": []},
            ),
            (
                "expired token",
                401,
                {"error": "unauthorized", "reason": "expired"},
                {"reason": "expired", "required_permission": "", "groups": []},
            ),
            (
                "missing permission",
                403,
                {"error": "role viewer on team payments cannot token.write", "required_permission": "token.write", "role": "viewer"},
                {"reason": "", "required_permission": "token.write", "role": "viewer"},
            ),
            (
                "no binding",
                403,
                {"error": "no binding matches", "reason": "no_binding", "issuer": "okta", "name": "Ada", "groups": ["eng", "oncall"]},
                {"reason": "no_binding", "issuer": "okta", "name": "Ada", "groups": ["eng", "oncall"]},
            ),
        ]
        client = MicroVM(self.server.url, "avm_x", config={"retry": {"maxRetries": 0}})
        for name, status, body, want in cases:
            with self.subTest(name):
                self.server.routes[("POST", "/v1/tokens")] = (status, body)
                with self.assertRaises(MicroVMHTTPError) as ctx:
                    client.tokens.create(name="ci", role="runner", team="payments", expiresIn="90d")
                self.assertEqual(ctx.exception.status_code, status)
                self.assertEqual(str(ctx.exception), body["error"])
                for attr, value in want.items():
                    self.assertEqual(getattr(ctx.exception, attr), value, attr)

    def test_websocket_handshakes_carry_the_team(self):
        for team, want in (("payments", ["Authorization: Bearer pat", "X-AerolVM-Team: payments"]), (None, ["Authorization: Bearer pat"])):
            with self.subTest(team=team), self._env():
                exec_module = FakeWebSocketModule(FakeWebSocket([json.dumps({"type": "exit", "code": 0})]))
                attach_module = FakeWebSocketModule(FakeWebSocket([json.dumps({"type": "exit", "code": 0})]))
                original_loader = client_module._load_websocket_module
                try:
                    client = MicroVM("https://sandbox.example.com", "pat", team=team)
                    client_module._load_websocket_module = lambda: exec_module
                    client.exec_stream("sb-1", {"command": "true"}).wait(1)
                    client_module._load_websocket_module = lambda: attach_module
                    client.attach_session("sb-1", "ses-1").wait(1)
                finally:
                    client_module._load_websocket_module = original_loader
                self.assertEqual(exec_module.calls[0][1], want)
                self.assertEqual(attach_module.calls[0][1], want)


class ToolboxFeatureTests(unittest.TestCase):
    """The SDK refuses an option an older sandbox agent would ignore."""

    def _client(self, features):
        client = MicroVM(api_url="https://sandbox.example.com", pat_token="pat-token")
        calls = []

        def fake(method, path, payload, *, idempotent=True, headers=None):
            calls.append((method, path))
            body = {"version": "v9"}
            if features is not None:
                body["features"] = features
            return body

        client._do_json = fake  # type: ignore[assignment]
        return client, calls

    def test_listed_features_pass_and_are_cached(self):
        client, calls = self._client(["files.copy", "exec.argv"])
        client._require_toolbox_features("sb-1", "files.copy")
        client._require_toolbox_features("sb-1", "exec.argv", "files.copy")
        self.assertEqual(calls, [("GET", "/v1/sandboxes/sb-1/toolbox/version")])

    def test_missing_feature_fails_closed(self):
        from microvm import MicroVMUnsupportedFeatureError

        client, _ = self._client(["files.copy"])
        with self.assertRaises(MicroVMUnsupportedFeatureError) as ctx:
            client._require_toolbox_features("sb-1", "files.copy", "exec.argv")
        self.assertEqual(ctx.exception.features, ["exec.argv"])
        self.assertIn("toolboxd v9", str(ctx.exception))

    def test_agent_without_a_features_list_fails_closed(self):
        from microvm import MicroVMError, MicroVMUnsupportedFeatureError

        client, _ = self._client(None)
        with self.assertRaises(MicroVMUnsupportedFeatureError) as ctx:
            client._require_toolbox_features("sb-1", "files.copy")
        self.assertIsInstance(ctx.exception, MicroVMError)

    def test_no_features_needs_no_call(self):
        client, calls = self._client([])
        client._require_toolbox_features("sb-1")
        self.assertEqual(calls, [])

    def test_a_runtime_that_cannot_offer_the_feature_says_so(self):
        from microvm import MicroVMUnsupportedFeatureError

        client = MicroVM(api_url="https://sandbox.example.com", pat_token="pat-token")
        client._do_json = lambda *a, **k: {"version": "v9", "features": [], "runtime": "wasm"}  # type: ignore[assignment]
        with self.assertRaises(MicroVMUnsupportedFeatureError) as ctx:
            client._require_toolbox_features("sb-w", "files.verbs")
        self.assertEqual(ctx.exception.runtime, "wasm")
        self.assertIn("is a WebAssembly sandbox, which does not support files.verbs", str(ctx.exception))
        self.assertNotIn("restart", str(ctx.exception))


class ExecOptionsTests(unittest.TestCase):
    """Exec options an older sandbox agent would ignore, against a real HTTP
    server that plays the agent: the SDK reads /version first and refuses to
    send what the agent does not list (plan section 10, ER4)."""

    def _serve(self, features, result=None):
        hits = []
        body = json.dumps(result or {"stdout": "", "stderr": "", "exit_code": 0, "duration_ms": 1}).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def _reply(self, payload):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                hits.append(("GET", self.path, None))
                info = {"version": "0.6.11"}
                if features is not None:
                    info["features"] = features
                self._reply(json.dumps(info).encode())

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                hits.append(("POST", self.path, json.loads(self.rfile.read(length))))
                self._reply(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return MicroVM("http://127.0.0.1:%d" % server.server_port, "pat", config=_FAST_RETRY), hits

    def test_output_caps_are_sent_when_the_agent_lists_them(self):
        client, hits = self._serve(
            ["exec.max_output_bytes"],
            {"stdout": "aaaa", "stderr": "", "exit_code": 0, "duration_ms": 1, "stdout_truncated": True},
        )
        result = client.exec("sb-1", {"command": "yes a", "maxStdoutBytes": 4, "max_stderr_bytes": 100})
        self.assertEqual(
            hits,
            [
                ("GET", "/v1/sandboxes/sb-1/toolbox/version", None),
                ("POST", _EXEC_PATH, {"command": "yes a", "max_stdout_bytes": 4, "max_stderr_bytes": 100}),
            ],
        )
        self.assertEqual(result["stdout"], "aaaa")
        self.assertTrue(result["stdoutTruncated"])
        self.assertFalse(result["stderrTruncated"])

    def test_mixed_version_agent_without_caps_is_refused_before_exec(self):
        from microvm import MicroVMUnsupportedFeatureError

        for features in ([], None, ["files.copy"]):
            with self.subTest(features=features):
                client, hits = self._serve(features)
                with self.assertRaises(MicroVMUnsupportedFeatureError) as ctx:
                    client.exec("sb-1", {"command": "yes", "maxStdoutBytes": 1024})
                self.assertEqual(ctx.exception.features, ["exec.max_output_bytes"])
                self.assertIn("restart the sandbox", str(ctx.exception))
                # The command never ran: the only call was the /version read.
                self.assertEqual([method for method, _, _ in hits], ["GET"])

    def test_exec_without_caps_needs_no_version_call(self):
        client, hits = self._serve([])
        client.exec("sb-1", {"command": "ls", "maxStdoutBytes": 0})
        self.assertEqual(hits, [("POST", _EXEC_PATH, {"command": "ls", "max_stdout_bytes": 0})])

    def test_truncated_flags_default_to_false_for_older_agents(self):
        from microvm.client import _from_api_exec_result

        old = _from_api_exec_result({"stdout": "x", "stderr": "", "exit_code": 0, "duration_ms": 1})
        self.assertFalse(old["stdoutTruncated"])
        self.assertFalse(old["stderrTruncated"])
        new = _from_api_exec_result({"stdout": "", "stderr": "e", "exit_code": 0, "duration_ms": 1, "stderr_truncated": True})
        self.assertTrue(new["stderrTruncated"])

    def test_argv_is_sent_when_the_agent_lists_it(self):
        argv = ["printf", "%s|", "a b", "$HOME", "; echo pwned"]
        client, hits = self._serve(["exec.argv"])
        client.exec("sb-1", {"argv": argv})
        self.assertEqual(
            hits,
            [
                ("GET", "/v1/sandboxes/sb-1/toolbox/version", None),
                ("POST", _EXEC_PATH, {"argv": argv}),
            ],
        )

    def test_mixed_version_agent_without_argv_is_refused_before_exec(self):
        from microvm import MicroVMUnsupportedFeatureError

        for features in (None, ["exec.max_output_bytes"]):
            with self.subTest(features=features):
                client, hits = self._serve(features)
                with self.assertRaises(MicroVMUnsupportedFeatureError) as ctx:
                    client.exec("sb-1", {"argv": ["ls", "-l"], "maxStdoutBytes": 10})
                self.assertIn("exec.argv", ctx.exception.features)
                self.assertEqual([method for method, _, _ in hits], ["GET"])

    def _stream_module(self):
        fake_ws = FakeWebSocket([json.dumps({"type": "exit", "code": 0})])
        fake_module = FakeWebSocketModule(fake_ws)
        original_loader = client_module._load_websocket_module
        client_module._load_websocket_module = lambda: fake_module
        self.addCleanup(setattr, client_module, "_load_websocket_module", original_loader)
        return fake_module, fake_ws

    def test_exec_stream_sends_argv_when_the_agent_lists_it(self):
        fake_module, fake_ws = self._stream_module()
        client, hits = self._serve(["exec.argv"])
        handle = client.exec_stream("sb-1", {"argv": ["ls", "a b"]})
        self.assertEqual(handle.wait(1)["code"], 0)
        self.assertEqual(hits, [("GET", "/v1/sandboxes/sb-1/toolbox/version", None)])
        self.assertEqual(json.loads(fake_ws.sent[0][0]), {"argv": ["ls", "a b"]})

    def test_exec_stream_argv_on_an_older_agent_never_opens_the_stream(self):
        from microvm import MicroVMUnsupportedFeatureError

        fake_module, _ = self._stream_module()
        client, _ = self._serve([])
        with self.assertRaises(MicroVMUnsupportedFeatureError):
            client.exec_stream("sb-1", {"argv": ["ls"]})
        self.assertEqual(fake_module.calls, [])

    def test_exec_stream_command_or_argv(self):
        fake_module, _ = self._stream_module()
        client, hits = self._serve(["exec.argv"])
        for options, message in (
            ({"command": "ls", "argv": ["ls"]}, "set command or argv, not both"),
            ({"command": "  "}, "command is required"),
            ({}, "command is required"),
        ):
            with self.assertRaises(MicroVMError) as ctx:
                client.exec_stream("sb-1", options)
            self.assertEqual(str(ctx.exception), message)
        self.assertEqual((hits, fake_module.calls), ([], []))

    def test_exec_result_reads_the_signal(self):
        from microvm.client import _from_api_exec_result

        killed = _from_api_exec_result({"stdout": "", "stderr": "", "exit_code": -1, "duration_ms": 1000, "timed_out": True, "signal": "SIGKILL"})
        self.assertEqual((killed["signal"], killed["exitCode"]), ("SIGKILL", -1))
        older = _from_api_exec_result({"stdout": "", "stderr": "", "exit_code": -1, "duration_ms": 1})
        self.assertEqual(older["signal"], "")
