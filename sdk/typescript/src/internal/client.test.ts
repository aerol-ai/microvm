import assert from "node:assert/strict";
import { createServer, type RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";

import { APIClient, CELL_ENDPOINT_HEADER, SandboxResource, newIdempotencyKey, parseRetryAfter, retryDelayMs } from "./client.js";
import {
  MicroVMApiError,
  MicroVMAuthError,
  MicroVMCapacityError,
  MicroVMConflictError,
  MicroVMNotFoundError,
  MicroVMTimeoutError,
  MicroVMUnsupportedFeatureError,
} from "../errors.js";
import { Image } from "../Image.js";
import type { CreateOptions, Sandbox, StatusReason } from "../types.js";

test("internal client uses config object and auth header", async () => {
  let seenAuthorization = "";
  const client = new APIClient({
    baseURL: "https://api.example.com/",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenAuthorization = new Request(input, init).headers.get("authorization") ?? "";
      return jsonResponse(apiSandbox("sb-config"));
    },
  });

  const sandbox = await client.get("sb-config");
  assert.equal(client.baseURL, "https://api.example.com");
  assert.equal(seenAuthorization, "Bearer pat-token");
  assert.ok(sandbox instanceof SandboxResource);
});

test("internal client cloneGeneration reads token via toolbox proxy", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({ generation: "2d0d8c69", resumed_at: 1700000000000000000 });
    },
  });

  const gen = await client.cloneGeneration("sb-clone");

  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  assert.equal(seenRequest.url, "https://api.example.com/v1/sandboxes/sb-clone/toolbox/clone-generation");
  assert.equal(gen.generation, "2d0d8c69");
  assert.equal(gen.resumedAt, 1700000000000000000);
});

test("internal client create serializes selective egress CIDRs", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-egress"));
    },
  });
  await client.create({
    image: "ubuntu:22.04",
    networkAllowOut: ["1.1.1.0/24", "8.8.8.8/32"],
  });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  assert.deepEqual(body.network_allow_out, ["1.1.1.0/24", "8.8.8.8/32"]);
  assert.equal(body.network_deny_out, undefined);
});

test("internal client create serializes platform volumes", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-vol"));
    },
  });
  await client.create({
    image: "ubuntu:22.04",
    platformVolumes: [
      { name: "data", path: "/workspace" },
      { name: "cache", path: "/cache", readOnly: true },
      { name: "scratch", path: "/scratch", deleteWithSandbox: true },
    ],
  });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  // read_only and delete_with_sandbox are omitted (undefined) when unset
  // after JSON serialization, and present+true when set.
  assert.deepEqual(body.platform_volumes, [
    { name: "data", path: "/workspace" },
    { name: "cache", path: "/cache", read_only: true },
    { name: "scratch", path: "/scratch", delete_with_sandbox: true },
  ]);
});

test("internal client create omits allowPublicTraffic when unset", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-default-private"));
    },
  });
  await client.create({ image: "ubuntu:22.04" });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  assert.equal(body.allow_public_traffic, undefined);
});

test("internal client create serializes allowPublicTraffic=false", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-nopublic"));
    },
  });
  await client.create({ image: "ubuntu:22.04", allowPublicTraffic: false });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  assert.equal(body.allow_public_traffic, false);
});

test("internal client create serializes maskRequestHost", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-mask"));
    },
  });
  await client.create({ image: "ubuntu:22.04", maskRequestHost: "localhost" });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  assert.equal(body.mask_request_host, "localhost");
});

test("internal client create maps request and response", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-create", {
        lifecycle: {
          stop_if_idle_for: 3_600_000_000_000,
          destroy_at_age: 86_400_000_000_000,
        },
        failover: { policy: "recreate" },
      }));
    },
  });

  const sandbox = await client.create({
    image: "ubuntu:22.04",
    memoryMB: 2048,
    networkBlockAll: true,
    lifecycle: {
      stopIfIdleFor: 3_600_000_000_000,
      destroyAtAge: 86_400_000_000_000,
    },
    failover: { policy: "recreate" },
  });
  assert.equal(sandbox.id, "sb-create");
  assert.ok(seenRequest);
  assert.equal(seenRequest.headers.get("authorization"), "Bearer pat-token");
  assert.deepEqual(await seenRequest.json(), {
    image: "ubuntu:22.04",
    memory_mb: 2048,
    network_block_all: true,
    lifecycle: {
      stop_if_idle_for: 3_600_000_000_000,
      destroy_at_age: 86_400_000_000_000,
    },
    failover: { policy: "recreate" },
  });
  assert.deepEqual(sandbox.lifecycle, {
    stopIfIdleFor: 3_600_000_000_000,
    destroyAtAge: 86_400_000_000_000,
  });
  assert.deepEqual(sandbox.failover, { policy: "recreate" });
});

test("internal client createSnapshot maps request and response", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        name: "snapshots/demo:v1",
        image: "snapshots/demo:v1",
        image_id: "sha256:snap-1",
        source_sandbox_id: "sb-create",
        created_at: "2026-05-14T10:00:00Z",
      });
    },
  });

  const snapshot = await client.createSnapshot("sb-create", "snapshots/demo:v1");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "POST");
  assert.deepEqual(await seenRequest.json(), { name: "snapshots/demo:v1" });
  assert.equal(snapshot.name, "snapshots/demo:v1");
  assert.equal(snapshot.imageID, "sha256:snap-1");
  assert.equal(snapshot.sourceSandboxID, "sb-create");
});

test("internal client registerSnapshot maps image path and response", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        name: "py-base",
        image: "python:3.12-slim",
        source_sandbox_id: "",
        created_at: "2026-05-15T10:00:00Z",
        region_id: "us",
        cpu: 2,
        gpu: 1,
        memory_mb: 4096,
        disk_gb: 10,
      }, 201);
    },
  });

  const snapshot = await client.registerSnapshot({
    name: "py-base",
    image: "python:3.12-slim",
    regionID: "us",
    cpu: 2,
    gpu: 1,
    memoryMB: 4096,
    diskGB: 10,
  });

  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "POST");
  assert.equal(seenRequest.url, "https://api.example.com/v1/snapshots");
  assert.deepEqual(await seenRequest.json(), {
    name: "py-base",
    image: "python:3.12-slim",
    region_id: "us",
    cpu: 2,
    gpu: 1,
    memory_mb: 4096,
    disk_gb: 10,
  });
  assert.equal(snapshot.regionID, "us");
  assert.equal(snapshot.cpu, 2);
  assert.equal(snapshot.gpu, 1);
  assert.equal(snapshot.memoryMB, 4096);
  assert.equal(snapshot.diskGB, 10);
});

test("internal client registerSnapshotFromImage sends dockerfile path", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        name: "built",
        image: "snapshots/built:resolved",
        source_sandbox_id: "",
        created_at: "2026-05-15T10:00:00Z",
        entrypoint: ["/bin/sh", "-c", "echo hi"],
      }, 201);
    },
  });

  const snapshot = await client.registerSnapshotFromImage(
    "built",
    Image.base("debian:bookworm-slim").runCommands("apt-get update"),
    { entrypoint: ["/bin/sh", "-c", "echo hi"] },
  );

  assert.ok(seenRequest);
  const payload = await seenRequest.json() as Record<string, unknown>;
  assert.equal(payload.name, "built");
  assert.match(String(payload.dockerfile_content), /FROM debian:bookworm-slim/);
  assert.match(String(payload.dockerfile_content), /RUN apt-get update/);
  assert.equal("image" in payload, false);
  assert.deepEqual(payload.entrypoint, ["/bin/sh", "-c", "echo hi"]);
  assert.deepEqual(snapshot.entrypoint, ["/bin/sh", "-c", "echo hi"]);
});

test("internal client registerSnapshot validates input before sending", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    fetch: async () => {
      throw new Error("should not send request");
    },
  });

  await assert.rejects(() => client.registerSnapshot({ name: "", image: "alpine" }), /name is required/);
  await assert.rejects(() => client.registerSnapshot({ name: "x" }), /image or dockerfile_content is required/);
  await assert.rejects(
    () => client.registerSnapshot({ name: "x", image: "alpine", dockerfileContent: "FROM busybox" }),
    /image and dockerfile_content are mutually exclusive/,
  );
});

test("internal client updateLifecycle sends flat request body", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-lifecycle", {
        lifecycle: {
          stop_if_idle_for: 7_200_000_000_000,
          destroy_at_age: 172_800_000_000_000,
        },
      }));
    },
  });

  const sandbox = await client.updateLifecycle("sb-lifecycle", {
    stopIfIdleFor: 7_200_000_000_000,
    destroyAtAge: 172_800_000_000_000,
  });

  assert.equal(sandbox.id, "sb-lifecycle");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "PUT");
  assert.deepEqual(await seenRequest.json(), {
    stop_if_idle_for: 7_200_000_000_000,
    destroy_at_age: 172_800_000_000_000,
  });
  assert.deepEqual(sandbox.lifecycle, {
    stopIfIdleFor: 7_200_000_000_000,
    destroyAtAge: 172_800_000_000_000,
  });
});

test("internal client create round-trips serverless lifecycle flag", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-serverless", {
        lifecycle: {
          stop_if_idle_for: 300_000_000_000,
          serverless: true,
        },
      }));
    },
  });

  const sandbox = await client.create({
    image: "ubuntu:22.04",
    lifecycle: {
      stopIfIdleFor: 300_000_000_000,
      serverless: true,
    },
  });

  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as { lifecycle?: Record<string, unknown> };
  assert.deepEqual(body.lifecycle, {
    stop_if_idle_for: 300_000_000_000,
    serverless: true,
  });
  assert.equal(sandbox.lifecycle.serverless, true);
  assert.equal(sandbox.lifecycle.stopIfIdleFor, 300_000_000_000);
});

test("internal client create round-trips restartOnFailure", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-restart", { lifecycle: { restart_on_failure: true } }));
    },
  });

  const sandbox = await client.create({ image: "ubuntu:22.04", lifecycle: { restartOnFailure: true } });

  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as { lifecycle?: Record<string, unknown> };
  assert.deepEqual(body.lifecycle, { restart_on_failure: true });
  assert.equal(sandbox.lifecycle.restartOnFailure, true);
});

test("internal client sends destroyAt as an RFC 3339 string", async () => {
  const bodies: Record<string, unknown>[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      bodies.push((await new Request(input, init).json()) as Record<string, unknown>);
      return jsonResponse(apiSandbox("sb-at", { lifecycle: { destroy_at_age: 3_600_000_000_000 } }));
    },
  });

  const sandbox = await client.create({ image: "ubuntu:22.04", lifecycle: { destroyAt: new Date("2026-11-06T18:00:00Z") } });
  await sandbox.updateLifecycle({ destroyAt: "2026-11-06T19:00:00+05:30" });

  assert.deepEqual(bodies[0].lifecycle, { destroy_at: "2026-11-06T18:00:00.000Z" });
  assert.deepEqual(bodies[1], { destroy_at: "2026-11-06T19:00:00+05:30" });
  // The server answers with the age it stored.
  assert.equal(sandbox.lifecycle.destroyAtAge, 3_600_000_000_000);
  assert.equal(sandbox.lifecycle.destroyAt, undefined);
});

test("internal client create round-trips destroyAfterExitFor", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-exit", { lifecycle: { destroy_after_exit_for: 60_000_000_000 } }));
    },
  });

  const sandbox = await client.create({ image: "ubuntu:22.04", lifecycle: { destroyAfterExitFor: 60_000_000_000 } });

  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as { lifecycle?: Record<string, unknown> };
  assert.deepEqual(body.lifecycle, { destroy_after_exit_for: 60_000_000_000 });
  assert.equal(sandbox.lifecycle.destroyAfterExitFor, 60_000_000_000);
});

test("internal client uploadFile sends multipart form", async () => {
  let request: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      request = new Request(input, init);
      return new Response(null, { status: 201 });
    },
  });

  await client.uploadFile("sb-upload", "/workspace/file.txt", "hello");
  assert.ok(request);
  const form = await request.formData();
  assert.equal(form.get("path"), "/workspace/file.txt");
  const file = form.get("file");
  assert.ok(file instanceof File);
  assert.equal(await file.text(), "hello");
});

test("sandbox resource methods refresh and resize data", async () => {
  let call = 0;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    fetch: async (input, init) => {
      call += 1;
      const request = new Request(input, init);
      if (request.method === "POST" && request.url.endsWith("/resize")) {
        return jsonResponse(apiSandbox("sb-resource", { cpu: 8, memory_mb: 8192 }));
      }
      if (request.method === "PUT" && request.url.endsWith("/lifecycle")) {
        return jsonResponse(apiSandbox("sb-resource", {
          lifecycle: {
            stop_if_idle_for: 7_200_000_000_000,
            destroy_if_idle_for: 14_400_000_000_000,
          },
        }));
      }
      return jsonResponse(apiSandbox("sb-resource", { public_url: call === 1 ? "https://old.example.com" : "https://new.example.com" }));
    },
  });

  const sandbox = await client.get("sb-resource");
  await sandbox.refresh();
  assert.equal(sandbox.publicURL, "https://new.example.com");
  await sandbox.resize({ cpu: 8, memoryMB: 8192 });
  assert.equal(sandbox.cpu, 8);
  assert.equal(sandbox.memoryMB, 8192);
  await sandbox.updateLifecycle({ stopIfIdleFor: 7_200_000_000_000, destroyIfIdleFor: 14_400_000_000_000 });
  assert.deepEqual(sandbox.lifecycle, {
    stopIfIdleFor: 7_200_000_000_000,
    destroyIfIdleFor: 14_400_000_000_000,
  });
});

test("sandbox resource createSnapshot delegates to client", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    fetch: async (input, init) => {
      const request = new Request(input, init);
      if (request.method === "POST" && request.url.endsWith("/snapshot")) {
        return jsonResponse({
          name: "snapshots/resource:v1",
          image: "snapshots/resource:v1",
          source_sandbox_id: "sb-resource",
          created_at: "2026-05-14T10:00:00Z",
        });
      }
      return jsonResponse(apiSandbox("sb-resource"));
    },
  });

  const sandbox = await client.get("sb-resource");
  const snapshot = await sandbox.createSnapshot("snapshots/resource:v1");
  assert.equal(snapshot.sourceSandboxID, "sb-resource");
});

test("createSnapshot sends allow_pause only when it is set", async () => {
  const bodies: unknown[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    fetch: async (input, init) => {
      const request = new Request(input, init);
      if (request.method === "POST" && request.url.endsWith("/sandboxes/sb-pause/snapshot")) {
        bodies.push(await request.json());
        return jsonResponse({
          name: "snap",
          image: "aerolvm-snapshot/abc:latest",
          source_sandbox_id: "sb-pause",
          created_at: "2026-11-04T10:00:00Z",
        });
      }
      return jsonResponse(apiSandbox("sb-pause"));
    },
  });

  await client.createSnapshot("sb-pause", "snap");
  await client.createSnapshot("sb-pause", "snap", { allowPause: false });
  await client.createSnapshot("sb-pause", "snap", { allowPause: true });
  const sandbox = await client.get("sb-pause");
  await sandbox.createSnapshot("snap", { allowPause: false });
  assert.deepEqual(bodies, [
    { name: "snap" },
    { name: "snap", allow_pause: false },
    { name: "snap", allow_pause: true },
    { name: "snap", allow_pause: false },
  ]);
});

test("internal client decodes API errors", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    fetch: async () => jsonResponse({ error: "bad request" }, 400),
  });

  await assert.rejects(() => client.create({ image: "ubuntu:22.04" }), /bad request/);
});

test("internal client execStream uses sandbox bearer subprotocol", async () => {
  const originalWebSocket = globalThis.WebSocket;
  const stdoutChunks: Uint8Array[] = [];
  const stderrChunks: Uint8Array[] = [];

  class FakeWebSocket {
    static instances: FakeWebSocket[] = [];

    readonly url: string;
    readonly protocols: string[];
    binaryType = "blob";
    sent: Array<string | Uint8Array> = [];
    closed = false;
    private readonly listeners = new Map<string, Array<(event?: unknown) => void>>();

    constructor(url: string, protocols?: string | string[]) {
      this.url = url;
      this.protocols = Array.isArray(protocols) ? protocols : protocols ? [protocols] : [];
      FakeWebSocket.instances.push(this);
    }

    addEventListener(name: string, listener: (event?: unknown) => void): void {
      const listeners = this.listeners.get(name) ?? [];
      listeners.push(listener);
      this.listeners.set(name, listeners);
    }

    send(data: string | Uint8Array): void {
      this.sent.push(data);
    }

    close(): void {
      this.closed = true;
    }

    emit(name: string, event?: unknown): void {
      for (const listener of this.listeners.get(name) ?? []) {
        listener(event);
      }
    }
  }

  try {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
    });

    const handle = client.execStream("sb-stream", {
      command: "npm install",
      onStdout: (chunk) => stdoutChunks.push(chunk),
      onStderr: (chunk) => stderrChunks.push(chunk),
    });

    const ws = FakeWebSocket.instances[0];
    assert.ok(ws);
    assert.equal(ws.url, "wss://api.example.com/v1/sandboxes/sb-stream/toolbox/process/exec/stream");
    assert.deepEqual(ws.protocols, ["sandbox.bearer", "pat-token"]);

    ws.emit("open");
    assert.equal(ws.sent[0], JSON.stringify({ command: "npm install", tty: false, cols: 0, rows: 0 }));

    ws.emit("message", { data: new Uint8Array([0x01, 0x68, 0x69]).buffer });
    ws.emit("message", { data: new Uint8Array([0x02, 0x6f, 0x6b]).buffer });
    ws.emit("message", { data: JSON.stringify({ type: "exit", code: 0 }) });

    const result = await handle.done;
    assert.equal(result.code, 0);
    assert.equal(new TextDecoder().decode(stdoutChunks[0]), "hi");
    assert.equal(new TextDecoder().decode(stderrChunks[0]), "ok");
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});

test("internal client execStream close keeps waiting for exit", async () => {
  const originalWebSocket = globalThis.WebSocket;

  class FakeWebSocket {
    static instances: FakeWebSocket[] = [];

    readonly url: string;
    readonly protocols: string[];
    binaryType = "blob";
    sent: Array<string | Uint8Array> = [];
    closed = false;
    private readonly listeners = new Map<string, Array<(event?: unknown) => void>>();

    constructor(url: string, protocols?: string | string[]) {
      this.url = url;
      this.protocols = Array.isArray(protocols) ? protocols : protocols ? [protocols] : [];
      FakeWebSocket.instances.push(this);
    }

    addEventListener(name: string, listener: (event?: unknown) => void): void {
      const listeners = this.listeners.get(name) ?? [];
      listeners.push(listener);
      this.listeners.set(name, listeners);
    }

    send(data: string | Uint8Array): void {
      this.sent.push(data);
    }

    close(): void {
      this.closed = true;
    }

    emit(name: string, event?: unknown): void {
      for (const listener of this.listeners.get(name) ?? []) {
        listener(event);
      }
    }
  }

  try {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
    });

    const handle = client.execStream("sb-stream", { command: "npm install" });
    const ws = FakeWebSocket.instances[0];
    assert.ok(ws);

    ws.emit("open");
    handle.close();

    assert.equal(ws.sent[1], JSON.stringify({ type: "close" }));
    assert.equal(ws.closed, false);

    ws.emit("message", { data: JSON.stringify({ type: "exit", code: 0 }) });
    const result = await handle.done;
    assert.equal(result.code, 0);
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});

test("internal client execStream rejects when stream closes before exit", async () => {
  const originalWebSocket = globalThis.WebSocket;

  class FakeWebSocket {
    static instances: FakeWebSocket[] = [];

    readonly url: string;
    readonly protocols: string[];
    binaryType = "blob";
    sent: Array<string | Uint8Array> = [];
    private readonly listeners = new Map<string, Array<(event?: unknown) => void>>();

    constructor(url: string, protocols?: string | string[]) {
      this.url = url;
      this.protocols = Array.isArray(protocols) ? protocols : protocols ? [protocols] : [];
      FakeWebSocket.instances.push(this);
    }

    addEventListener(name: string, listener: (event?: unknown) => void): void {
      const listeners = this.listeners.get(name) ?? [];
      listeners.push(listener);
      this.listeners.set(name, listeners);
    }

    send(data: string | Uint8Array): void {
      this.sent.push(data);
    }

    close(): void {}

    emit(name: string, event?: unknown): void {
      for (const listener of this.listeners.get(name) ?? []) {
        listener(event);
      }
    }
  }

  try {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
    });

    const handle = client.execStream("sb-stream", { command: "npm install" });
    const ws = FakeWebSocket.instances[0];
    assert.ok(ws);

    ws.emit("open");
    ws.emit("close");

    await assert.rejects(handle.done, /stream closed before exit/);
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});

test("internal client attachSession close detaches transport", async () => {
  const originalWebSocket = globalThis.WebSocket;

  class FakeWebSocket {
    static instances: FakeWebSocket[] = [];

    readonly url: string;
    readonly protocols: string[];
    binaryType = "blob";
    sent: Array<string | Uint8Array> = [];
    closed = false;
    private readonly listeners = new Map<string, Array<(event?: unknown) => void>>();

    constructor(url: string, protocols?: string | string[]) {
      this.url = url;
      this.protocols = Array.isArray(protocols) ? protocols : protocols ? [protocols] : [];
      FakeWebSocket.instances.push(this);
    }

    addEventListener(name: string, listener: (event?: unknown) => void): void {
      const listeners = this.listeners.get(name) ?? [];
      listeners.push(listener);
      this.listeners.set(name, listeners);
    }

    send(data: string | Uint8Array): void {
      this.sent.push(data);
    }

    close(): void {
      this.closed = true;
    }

    emit(name: string, event?: unknown): void {
      for (const listener of this.listeners.get(name) ?? []) {
        listener(event);
      }
    }
  }

  try {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
    });

    const handle = client.attachSession("sb-stream", "ses-1");
    const ws = FakeWebSocket.instances[0];
    assert.ok(ws);

    ws.emit("open");
    handle.close();

    assert.equal(ws.url, "wss://api.example.com/v1/sandboxes/sb-stream/sessions/ses-1/attach");
    assert.deepEqual(ws.protocols, ["sandbox.bearer", "pat-token"]);
    assert.equal(ws.sent[0], JSON.stringify({ type: "close" }));
    assert.equal(ws.closed, true);
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});

test("internal client create forwards runtime selector and parses response", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-runtime", { runtime: "gvisor" }));
    },
  });

  const sandbox = await client.create({ image: "ubuntu:22.04", runtime: "gvisor" });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as { runtime?: string };
  assert.equal(body.runtime, "gvisor", "request body should carry runtime selector");
  assert.equal(sandbox.runtime, "gvisor", "response should expose runtime");
});

test("internal client create defaults runtime to '' when sandboxd omits the field", async () => {
  // Older sandboxd builds don't send the runtime field. The SDK must surface
  // it as the empty string rather than undefined so the type stays narrow.
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse(apiSandbox("sb-legacy")),
  });
  const sandbox = await client.create({ image: "ubuntu:22.04" });
  assert.equal(sandbox.runtime, "");
});

test("internal client getNetworkUsage maps response shape", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        sandbox_id: "sb-net",
        bytes_in: 1024,
        bytes_out: 2048,
        bytes_in_limit: 4096,
        bytes_out_limit: 0,
        quota_exceeded: false,
        quota_exceeded_at: null,
        last_sampled_at: "2026-05-15T10:00:00Z",
      });
    },
  });

  const usage = await client.getNetworkUsage("sb-net");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-net/network/usage"));
  assert.deepEqual(usage, {
    sandboxID: "sb-net",
    bytesIn: 1024,
    bytesOut: 2048,
    bytesInLimit: 4096,
    bytesOutLimit: 0,
    quotaExceeded: false,
    quotaExceededAt: undefined,
    lastSampledAt: "2026-05-15T10:00:00Z",
  });
});

test("internal client getNetworkUsage handles absent last_sampled_at (pre-first-tick)", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () =>
      jsonResponse({
        sandbox_id: "sb-fresh",
        bytes_in: 0,
        bytes_out: 0,
        bytes_in_limit: 0,
        bytes_out_limit: 0,
        quota_exceeded: false,
      }),
  });

  const usage = await client.getNetworkUsage("sb-fresh");
  assert.equal(usage.lastSampledAt, undefined);
});

test("internal client setNetworkLimits sends PATCH with provided fields only", async () => {
  let seenRequest: Request | undefined;
  let seenBody: unknown;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      seenBody = await seenRequest.clone().json();
      return jsonResponse({
        sandbox_id: "sb-net",
        bytes_in: 0,
        bytes_out: 0,
        bytes_in_limit: 4096,
        bytes_out_limit: 0,
        quota_exceeded: false,
        quota_exceeded_at: null,
        last_sampled_at: "2026-05-15T10:01:00Z",
      });
    },
  });

  const usage = await client.setNetworkLimits("sb-net", { networkBytesInLimit: 4096 });
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "PATCH");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-net/network/limits"));
  // Unset egress limit must be omitted entirely so the server reads "leave alone".
  assert.deepEqual(seenBody, { network_bytes_in_limit: 4096 });
  assert.equal(usage.bytesInLimit, 4096);
});

test("internal client create with Image builds first then creates", async () => {
  const seenRequests: { url: string; method: string; body: unknown }[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      const body = req.method === "POST" ? await req.json().catch(() => undefined) : undefined;
      seenRequests.push({ url: req.url, method: req.method, body });
      if (req.url.endsWith("/v1/images/build")) {
        return jsonResponse({ image: "aerolvm-build/abc123:latest" });
      }
      return jsonResponse(apiSandbox("sb-from-image", { image: "aerolvm-build/abc123:latest" }));
    },
  });

  const image = Image.base("ubuntu:22.04").runCommands("apt-get update", "apt-get install -y curl");
  const sandbox = await client.create({ image });

  assert.equal(sandbox.id, "sb-from-image");
  assert.equal(seenRequests.length, 2);
  assert.equal(seenRequests[0].method, "POST");
  assert.ok(seenRequests[0].url.endsWith("/v1/images/build"));
  assert.deepEqual(seenRequests[0].body, {
    dockerfile_content:
      "FROM ubuntu:22.04\nRUN apt-get update\nRUN apt-get install -y curl\n",
  });
  assert.ok(seenRequests[1].url.endsWith("/v1/sandboxes"));
  assert.deepEqual(seenRequests[1].body, { image: "aerolvm-build/abc123:latest" });
});

test("internal client buildImage forwards push options and returns pushed ref", async () => {
  const seenBodies: any[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seenBodies.push(await req.json());
      return jsonResponse({ image: "aerolvm-build/abc123:latest", pushed: "ghcr.io/x/y:v1" });
    },
  });

  const result = await client.buildImage(Image.base("alpine"), {
    push: { registry: "ghcr.io/x/y", tag: "v1", server: "ghcr.io", username: "u", password: "p" },
  });
  assert.equal(result.image, "aerolvm-build/abc123:latest");
  assert.equal(result.pushed, "ghcr.io/x/y:v1");
  assert.deepEqual(seenBodies[0].push, {
    registry: "ghcr.io/x/y",
    tag: "v1",
    server: "ghcr.io",
    username: "u",
    password: "p",
  });
});

test("internal client buildImage rejects push without credentials", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ image: "x" }),
  });
  await assert.rejects(
    client.buildImage(Image.base("alpine"), {
      push: { registry: "ghcr.io/x/y", username: "", password: "p" },
    }),
    /push.username and push.password are required/,
  );
});

test("internal client buildImage maps 404 to actionable error", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () =>
      new Response("404 page not found\n", { status: 404, headers: { "content-type": "text/plain" } }),
  });

  await assert.rejects(
    client.buildImage(Image.base("alpine")),
    (err: Error) => /does not support Image builds/.test(err.message) && /string image reference/.test(err.message),
  );
});

test("internal client create with bare image string skips build call", async () => {
  const seenURLs: string[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seenURLs.push(req.url);
      return jsonResponse(apiSandbox("sb-string"));
    },
  });

  await client.create({ image: "ubuntu:22.04" });
  assert.equal(seenURLs.length, 1);
  assert.ok(seenURLs[0].endsWith("/v1/sandboxes"));
});

test("exposePort sends visibility only when set and maps a token port", async () => {
  const bodies: (string | null)[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      const text = await req.text();
      bodies.push(text === "" ? null : text);
      const sent = text === "" ? {} : JSON.parse(text);
      return jsonResponse({
        protocol: "http",
        public_url: "https://sb-1-3000.example.com",
        ...(sent.visibility === "token" ? { visibility: "token" } : {}),
      });
    },
  });
  const gated = await client.exposePort("sb-1", 3000, { visibility: "token" });
  assert.deepEqual(gated, { protocol: "http", url: "https://sb-1-3000.example.com", visibility: "token" });
  const plain = await client.exposePort("sb-1", 3000);
  assert.deepEqual(plain, { protocol: "http", url: "https://sb-1-3000.example.com" });
  await client.exposePort("sb-1", 5432, { protocol: "tcp" });
  assert.deepEqual(bodies, ['{"visibility":"token"}', null, '{"protocol":"tcp"}']);
});

test("sandbox createToken POSTs the scope and maps the answer", async () => {
  const seen: Request[] = [];
  const bodies: unknown[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push(req);
      if (req.url.endsWith("/tokens")) {
        bodies.push(await req.json());
        return jsonResponse(
          {
            token: "avmst_0.payload.sig",
            token_id: "stk_abc",
            sandbox_id: "sb-tok",
            path_prefix: "/files",
            methods: ["GET"],
            expires_at: "2026-11-06T10:15:00Z",
          },
          201,
        );
      }
      return jsonResponse(apiSandbox("sb-tok"));
    },
  });
  const sandbox = await client.get("sb-tok");
  const tok = await sandbox.createToken({ expiresIn: "15m", pathPrefix: "/files", methods: ["GET"] });
  const post = seen[seen.length - 1];
  assert.equal(post.method, "POST");
  assert.equal(post.url, "https://api.example.com/v1/sandboxes/sb-tok/tokens");
  assert.deepEqual(bodies[0], { expires_in: "15m", path_prefix: "/files", methods: ["GET"] });
  assert.deepEqual(tok, {
    token: "avmst_0.payload.sig",
    tokenID: "stk_abc",
    sandboxID: "sb-tok",
    pathPrefix: "/files",
    methods: ["GET"],
    expiresAt: "2026-11-06T10:15:00Z",
  });

  // A port token sends only the port; empty options are left out.
  await client.createSandboxToken("sb-tok", { expiresIn: "1h", port: 3000, methods: [] });
  assert.deepEqual(bodies[1], { expires_in: "1h", port: 3000 });
});

test("sandbox createToken surfaces a 400 as an API error", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ error: "invalid sandbox token request: expires_in is required" }, 400),
  });
  await assert.rejects(client.createSandboxToken("sb-tok", { expiresIn: "" }), (err: unknown) => {
    assert.ok(err instanceof MicroVMApiError);
    assert.equal(err.status, 400);
    return true;
  });
});

test("sandbox revokeTokens POSTs no body to the revoke route and maps the answer", async () => {
  const seen: Request[] = [];
  const bodies: (string | null)[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push(req);
      if (req.url.endsWith("/tokens/revoke")) {
        bodies.push(await req.text());
        return jsonResponse({ sandbox_id: "sb-tok", tokens_not_before: "2026-11-07T10:00:01Z" });
      }
      return jsonResponse(apiSandbox("sb-tok"));
    },
  });
  const sandbox = await client.get("sb-tok");
  const result = await sandbox.revokeTokens();
  const post = seen[seen.length - 1];
  assert.equal(post.method, "POST");
  assert.equal(post.url, "https://api.example.com/v1/sandboxes/sb-tok/tokens/revoke");
  assert.deepEqual(result, { sandboxID: "sb-tok", tokensNotBefore: "2026-11-07T10:00:01Z" });

  // The client call by id is the same request.
  assert.deepEqual(await client.revokeSandboxTokens("sb-tok"), result);
  assert.deepEqual(bodies, ["", ""]);
});

test("sandbox revokeTokens surfaces a 404 as an API error", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ error: "sandbox not found" }, 404),
  });
  await assert.rejects(client.revokeSandboxTokens("sb-none"), (err: unknown) => {
    assert.ok(err instanceof MicroVMApiError);
    assert.equal(err.status, 404);
    return true;
  });
});

test("internal client addCustomDomain POSTs hostname and parses list", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(
        {
          custom_domains: [
            {
              hostname: "api.acme.com",
              status: "pending_dns",
              created_at: "2026-05-24T10:00:00Z",
              updated_at: "2026-05-24T10:00:00Z",
            },
          ],
        },
        201,
      );
    },
  });

  const domains = await client.addCustomDomain("sb-cd", "api.acme.com");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "POST");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-cd/custom-domains"));
  assert.deepEqual(await seenRequest.json(), { hostname: "api.acme.com" });
  assert.equal(domains.length, 1);
  assert.equal(domains[0].hostname, "api.acme.com");
  assert.equal(domains[0].status, "pending_dns");
  assert.equal(domains[0].lastError, undefined);
});

test("internal client addCustomDomain forwards target_port when port option set", async () => {
  let sentBody: { hostname?: string; target_port?: number } | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      sentBody = (await req.json()) as { hostname?: string; target_port?: number };
      return jsonResponse(
        {
          custom_domains: [
            {
              hostname: "api.acme.com",
              status: "pending_dns",
              target_port: 3333,
              created_at: "2026-05-24T10:00:00Z",
              updated_at: "2026-05-24T10:00:00Z",
            },
          ],
        },
        201,
      );
    },
  });

  const domains = await client.addCustomDomain("sb-cd", "api.acme.com", { port: 3333 });
  assert.equal(sentBody?.hostname, "api.acme.com");
  assert.equal(sentBody?.target_port, 3333);
  assert.equal(domains[0].targetPort, 3333);
});

test("internal client addCustomDomain omits target_port when port option absent or zero", async () => {
  const seen: Array<Record<string, unknown>> = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push((await req.json()) as Record<string, unknown>);
      return jsonResponse({ custom_domains: [] }, 201);
    },
  });

  await client.addCustomDomain("sb-cd", "api.acme.com");
  await client.addCustomDomain("sb-cd", "api.acme.com", {});
  await client.addCustomDomain("sb-cd", "api.acme.com", { port: 0 });
  for (const body of seen) {
    assert.equal("target_port" in body, false);
  }
});

test("internal client addCustomDomain preserves hostname case sent by caller", async () => {
  let sentBody: { hostname?: string } | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      sentBody = (await req.json()) as { hostname?: string };
      return jsonResponse({ custom_domains: [] }, 201);
    },
  });

  await client.addCustomDomain("sb-cd", "API.Acme.COM");
  assert.equal(sentBody?.hostname, "API.Acme.COM");
});

test("internal client listCustomDomains GETs and maps response", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        custom_domains: [
          {
            hostname: "a.example.com",
            status: "ready",
            created_at: "2026-05-24T10:00:00Z",
            updated_at: "2026-05-24T10:05:00Z",
          },
          {
            hostname: "b.example.com",
            status: "failed",
            last_error: "dns lookup failed",
            created_at: "2026-05-24T10:01:00Z",
            updated_at: "2026-05-24T10:06:00Z",
          },
        ],
      });
    },
  });

  const domains = await client.listCustomDomains("sb-cd");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-cd/custom-domains"));
  assert.equal(domains.length, 2);
  assert.equal(domains[0].status, "ready");
  assert.equal(domains[1].status, "failed");
  assert.equal(domains[1].lastError, "dns lookup failed");
});

test("internal client removeCustomDomain DELETEs encoded hostname and resolves void", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return new Response(null, { status: 204 });
    },
  });

  const result = await client.removeCustomDomain("sb-cd", "weird host.example.com");
  assert.equal(result, undefined);
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "DELETE");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-cd/custom-domains/weird%20host.example.com"));
});

test("internal client addCustomDomain throws with server status on conflict", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ error: "hostname already bound to another sandbox" }, 409),
  });

  await assert.rejects(
    () => client.addCustomDomain("sb-cd", "api.acme.com"),
    /hostname already bound/,
  );
});

test("internal client addCustomDomain surfaces 412 precondition errors", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ error: "custom domains require SB_PUBLIC_DOMAIN" }, 412),
  });

  await assert.rejects(
    () => client.addCustomDomain("sb-cd", "api.acme.com"),
    /SB_PUBLIC_DOMAIN/,
  );
});

test("sandbox resource customDomains accessor delegates to client", async () => {
  const calls: string[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (req.url.endsWith("/v1/sandboxes/sb-cd")) {
        return jsonResponse(apiSandbox("sb-cd"));
      }
      if (req.method === "POST" && req.url.endsWith("/custom-domains")) {
        calls.push("add");
        return jsonResponse(
          {
            custom_domains: [
              {
                hostname: "staging.acme.com",
                status: "pending_dns",
                created_at: "2026-05-24T10:00:00Z",
                updated_at: "2026-05-24T10:00:00Z",
              },
            ],
          },
          201,
        );
      }
      if (req.method === "GET" && req.url.endsWith("/custom-domains")) {
        calls.push("list");
        return jsonResponse({ custom_domains: [] });
      }
      if (req.method === "DELETE" && req.url.includes("/custom-domains/")) {
        calls.push("remove");
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected ${req.method} ${req.url}`);
    },
  });

  const sandbox = await client.get("sb-cd");
  const added = await sandbox.customDomains.add("staging.acme.com");
  assert.equal(added[0].hostname, "staging.acme.com");
  await sandbox.customDomains.list();
  await sandbox.customDomains.remove("staging.acme.com");
  assert.deepEqual(calls, ["add", "list", "remove"]);
});

test("internal client create forwards customDomains as snake_case", async () => {
  let body: { custom_domains?: unknown } | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      body = (await req.json()) as { custom_domains?: unknown };
      return jsonResponse(apiSandbox("sb-cd-create"));
    },
  });

  await client.create({ image: "ubuntu:22.04", customDomains: ["api.acme.com", "www.acme.com"] });
  assert.deepEqual(body?.custom_domains, ["api.acme.com", "www.acme.com"]);
});

test("internal client create sends gpus and template_id in the wire shape", async () => {
  const cases: Array<{ name: string; options: Partial<CreateOptions>; want: Record<string, unknown> }> = [
    {
      name: "nvidia with count and device ids",
      options: { gpus: { vendor: "nvidia", count: 2, deviceIDs: ["0", "GPU-abc123"] } },
      want: { gpus: { vendor: "nvidia", count: 2, device_ids: ["0", "GPU-abc123"] } },
    },
    {
      name: "vendor only leaves count and device_ids out",
      options: { gpus: { vendor: "amd" } },
      want: { gpus: { vendor: "amd" } },
    },
    {
      name: "firecracker template",
      options: { runtime: "firecracker", templateId: "py311" },
      want: { runtime: "firecracker", template_id: "py311" },
    },
    {
      name: "neither set stays omitted",
      options: {},
      want: {},
    },
  ];

  for (const tc of cases) {
    let body: Record<string, unknown> | undefined;
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      fetch: async (input, init) => {
        body = (await new Request(input, init).json()) as Record<string, unknown>;
        return jsonResponse(apiSandbox("sb-create-fields"));
      },
    });
    await client.create({ image: "python:3.11", ...tc.options });
    assert.deepEqual(body, { image: "python:3.11", ...tc.want }, tc.name);
  }
});

test("internal client ingressDNS GETs and returns target verbatim", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        hostname: "ingress.example.com",
        source: "hostname",
      });
    },
  });

  const target = await client.ingressDNS();
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  assert.ok(seenRequest.url.endsWith("/v1/ingress/dns"));
  assert.equal(target.hostname, "ingress.example.com");
  assert.equal(target.source, "hostname");
  assert.equal(target.ips, undefined);
});

test("internal client ingressDNS maps IPs source", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () =>
      jsonResponse({ ips: ["203.0.113.10", "203.0.113.11"], source: "ips" }),
  });

  const target = await client.ingressDNS();
  assert.equal(target.source, "ips");
  assert.deepEqual(target.ips, ["203.0.113.10", "203.0.113.11"]);
  assert.equal(target.hostname, undefined);
});

test("internal client customDomainDNS GETs and maps records + target", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        records: [
          {
            hostname: "api.acme.com",
            type: "CNAME",
            name: "api",
            value: "ingress.example.com",
          },
          {
            hostname: "acme.com",
            type: "A",
            name: "@",
            value: "203.0.113.10",
            notes: "Cloudflare users: set proxy status to DNS only (gray cloud).",
          },
        ],
        target: {
          hostname: "ingress.example.com",
          ips: ["203.0.113.10"],
          source: "mixed",
        },
      });
    },
  });

  const result = await client.customDomainDNS("sb-cd");
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  assert.ok(seenRequest.url.endsWith("/v1/sandboxes/sb-cd/custom-domains/dns"));
  assert.equal(result.records.length, 2);
  assert.equal(result.records[0].type, "CNAME");
  assert.equal(result.records[0].value, "ingress.example.com");
  assert.equal(result.records[1].type, "A");
  assert.match(result.records[1].notes ?? "", /Cloudflare/);
  assert.equal(result.target.source, "mixed");
  assert.equal(result.target.hostname, "ingress.example.com");
  assert.deepEqual(result.target.ips, ["203.0.113.10"]);
});

test("sandbox resource customDomains.dns delegates to client", async () => {
  let dnsCalls = 0;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (req.url.endsWith("/v1/sandboxes/sb-cd")) {
        return jsonResponse(apiSandbox("sb-cd"));
      }
      if (req.method === "GET" && req.url.endsWith("/custom-domains/dns")) {
        dnsCalls++;
        return jsonResponse({
          records: [
            {
              hostname: "api.acme.com",
              type: "CNAME",
              name: "api",
              value: "ingress.example.com",
            },
          ],
          target: { hostname: "ingress.example.com", source: "hostname" },
        });
      }
      throw new Error(`unexpected ${req.method} ${req.url}`);
    },
  });

  const sandbox = await client.get("sb-cd");
  const result = await sandbox.customDomains.dns();
  assert.equal(dnsCalls, 1);
  assert.equal(result.records[0].hostname, "api.acme.com");
  assert.equal(result.target.source, "hostname");
});

function jsonResponse(value: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function apiSandbox(id: string, overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    id,
    image: "ubuntu:22.04",
    status: "started",
    public_url: `https://${id}.example.com`,
    container_id: `container-${id}`,
    container_ip: "10.0.0.10",
    cpu: 2,
    memory_mb: 2048,
    disk_gb: 20,
    os_user: "root",
    env: { KEY: "VALUE" },
    network_block_all: false,
    toolbox_enabled: true,
    exposed_ports: [],
    created_at: "2026-05-07T10:00:00Z",
    updated_at: "2026-05-07T10:00:00Z",
    last_active_at: "2026-05-07T10:00:00Z",
    last_error: "",
    container_command: ["bash", "-lc", "echo hello"],
    lifecycle: {},
    ...overrides,
  };
}

void ({} as Sandbox);

// 421 Misdirected Request: an owner answered for a sandbox it does not hold
// (HTTP/2 connection coalescing or a stale route after failover). The server
// closes the connection, so a retry reconnects and the ingress re-routes it.
test("internal client retries 421 Misdirected Request", async () => {
  let calls = 0;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
    fetch: async () => {
      calls++;
      if (calls === 1) {
        return new Response(JSON.stringify({ error: "misdirected request; reconnect" }), {
          status: 421,
          headers: { "content-type": "application/json" },
        });
      }
      return jsonResponse(apiSandbox("sb-421"));
    },
  });
  const sandbox = await client.get("sb-421");
  assert.equal(calls, 2);
  assert.ok(sandbox instanceof SandboxResource);
});

// C16: a sandbox in another cell of a federation is answered 421 with that
// cell's base URL. The client sends the same request there once and sends the
// sandbox's later requests straight there.

function cellAnswer(endpoint: string): Response {
  return jsonResponse({ error: "this sandbox is in another cell" }, 421, { [CELL_ENDPOINT_HEADER]: endpoint });
}

/** A fake fetch that records each URL and answers from `route`. */
function cellFetch(route: (url: URL, init?: RequestInit) => Response): { urls: string[]; fetch: typeof fetch } {
  const urls: string[] = [];
  return {
    urls,
    fetch: async (input, init) => {
      const url = new URL(String(input));
      urls.push(`${init?.method ?? "GET"} ${url.href}`);
      return route(url, init);
    },
  };
}

test("internal client follows a cell redirect once, with the same auth, headers and body", async () => {
  type Seen = { cell: string; method: string; url: string; auth: string; team: string; body: string };
  const seen: Seen[] = [];
  const record = (cell: string, req: Parameters<RequestListener>[0], then: () => void) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => (body += chunk));
    req.on("end", () => {
      seen.push({
        cell,
        method: req.method ?? "",
        url: req.url ?? "",
        auth: req.headers.authorization ?? "",
        team: String(req.headers["x-aerolvm-team"] ?? ""),
        body,
      });
      then();
    });
  };
  const send = (res: Parameters<RequestListener>[1], status: number, value: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(value));
  };

  await withServer((req, res) => {
    record("cell2", req, () => {
      if (req.method === "POST") send(res, 200, { stdout: "from cell 2\n", stderr: "", exit_code: 0, duration_ms: 1 });
      else send(res, 200, apiSandbox("sb-x"));
    });
  }, async (cell2) => {
    await withServer((req, res) => {
      record("cell1", req, () => {
        // Each install has its own path prefix, and the header may carry a
        // trailing slash.
        if (req.url?.includes("/sb-x")) send(res, 421, { error: "another cell" }, { [CELL_ENDPOINT_HEADER]: `${cell2}/edge/` });
        else send(res, 200, apiSandbox("sb-y"));
      });
    }, async (cell1) => {
      // fetch itself sends a 421 once more on a new connection (the Fetch
      // standard), so cell 1 sees the first request twice; what the client
      // sends is counted here.
      const sent: string[] = [];
      const client = new APIClient({
        baseURL: `${cell1}/api`,
        patToken: "pat-token",
        team: "acme",
        retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
        fetch: (input, init) => {
          sent.push(`${init?.method} ${String(input)}`);
          return fetch(input, init);
        },
      });

      // exec is not idempotent, but the cell router turns it away before
      // any work, so it follows too.
      const result = await client.exec("sb-x", { command: "echo hi" });
      assert.equal(result.stdout, "from cell 2\n");
      assert.deepEqual(sent, [
        `POST ${cell1}/api/v1/sandboxes/sb-x/toolbox/process/execute`,
        `POST ${cell2}/edge/v1/sandboxes/sb-x/toolbox/process/execute`,
      ]);
      assert.deepEqual(
        seen.filter((s) => s.cell === "cell2").map((s) => `${s.method} ${s.url}`),
        ["POST /edge/v1/sandboxes/sb-x/toolbox/process/execute"],
      );
      for (const s of seen) {
        assert.equal(s.auth, "Bearer pat-token", s.cell);
        assert.equal(s.team, "acme", s.cell);
        assert.equal(s.body, seen[0].body, s.cell);
      }
      assert.equal((JSON.parse(seen[0].body) as { command: string }).command, "echo hi");

      // Remembered: X goes straight to cell 2; Y still goes to cell 1.
      seen.length = 0;
      assert.equal((await client.get("sb-x")).id, "sb-x");
      assert.equal((await client.get("sb-y")).id, "sb-y");
      assert.deepEqual(
        seen.map((s) => `${s.cell} ${s.method} ${s.url}`),
        ["cell2 GET /edge/v1/sandboxes/sb-x", "cell1 GET /api/v1/sandboxes/sb-y"],
      );
    });
  });
});

test("internal client retries a 421 without a cell header at the same address", async () => {
  let misdirected = 1;
  const { urls, fetch } = cellFetch(() => (misdirected-- > 0 ? jsonResponse({ error: "misdirected" }, 421) : jsonResponse(apiSandbox("sb-x"))));
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
    fetch,
  });
  await client.get("sb-x");
  await client.get("sb-x");
  assert.deepEqual(urls, Array(3).fill("GET https://api.example.com/v1/sandboxes/sb-x"));
});

test("internal client does not follow a second cell redirect", async () => {
  const { urls, fetch } = cellFetch((url) =>
    cellAnswer(url.host === "api.example.com" ? "https://cell2.example.com" : "https://api.example.com"),
  );
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
    fetch,
  });
  await assert.rejects(client.get("sb-x"), (err: unknown) => err instanceof MicroVMApiError && err.status === 421);
  assert.deepEqual(urls, ["GET https://api.example.com/v1/sandboxes/sb-x", "GET https://cell2.example.com/v1/sandboxes/sb-x"]);
});

test("internal client refuses a cell endpoint it may not send its token to", async () => {
  const cases: Array<{ name: string; endpoint: string }> = [
    { name: "https to http downgrade", endpoint: "http://cell2.example.com" },
    { name: "no scheme", endpoint: "cell2.example.com" },
    { name: "relative", endpoint: "/cell2" },
    { name: "not http", endpoint: "ftp://cell2.example.com" },
  ];
  for (const tc of cases) {
    const { urls, fetch } = cellFetch((url) => (url.host === "api.example.com" ? cellAnswer(tc.endpoint) : jsonResponse(apiSandbox("sb-x"))));
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
      fetch,
    });
    // Neither followed nor retried in place, and not remembered.
    await assert.rejects(client.get("sb-x"), (err: unknown) => err instanceof MicroVMApiError && err.status === 421, tc.name);
    await assert.rejects(client.get("sb-x"), (err: unknown) => err instanceof MicroVMApiError && err.status === 421, tc.name);
    assert.deepEqual(urls, Array(2).fill("GET https://api.example.com/v1/sandboxes/sb-x"), tc.name);
  }
});

test("internal client follows an http cell endpoint from an http client", async () => {
  const { urls, fetch } = cellFetch((url) => (url.host === "api.example.com" ? cellAnswer("http://cell2.example.com") : jsonResponse(apiSandbox("sb-x"))));
  const client = new APIClient({ baseURL: "http://api.example.com", patToken: "pat-token", fetch });
  assert.equal((await client.get("sb-x")).id, "sb-x");
  assert.deepEqual(urls, ["GET http://api.example.com/v1/sandboxes/sb-x", "GET http://cell2.example.com/v1/sandboxes/sb-x"]);
});

test("internal client forgets a sandbox's cell on a 404 from it, but not on a missing file", async () => {
  let gone = false;
  const { urls, fetch } = cellFetch((url) => {
    if (url.host === "api.example.com") return cellAnswer("https://cell2.example.com");
    if (url.pathname.endsWith("/toolbox/files/info")) {
      return jsonResponse({ error: "stat /nope: no such file or directory", code: "file_not_found" }, 404);
    }
    return gone ? jsonResponse({ error: "sandbox not found" }, 404) : jsonResponse(apiSandbox("sb-x"));
  });
  const client = new APIClient({ baseURL: "https://api.example.com", patToken: "pat-token", fetch });
  const api = "https://api.example.com/v1/sandboxes/sb-x";
  const cell2 = "https://cell2.example.com/v1/sandboxes/sb-x";

  await client.get("sb-x");
  assert.equal(await client.fileExists("sb-x", "/nope"), false);
  gone = true;
  await assert.rejects(client.get("sb-x"), MicroVMNotFoundError);
  // Forgotten: the next call asks the configured server again.
  gone = false;
  await client.get("sb-x");
  assert.deepEqual(urls, [
    `GET ${api}`,
    `GET ${cell2}`,
    `GET ${cell2}/toolbox/files/info?path=%2Fnope&extended=true`,
    `GET ${cell2}`,
    `GET ${api}`,
    `GET ${cell2}`,
  ]);
});

test("internal client remembers the cell but does not re-send a streamed body", async () => {
  const { urls, fetch } = cellFetch((url) => (url.host === "api.example.com" ? cellAnswer("https://cell2.example.com") : new Response(null, { status: 204 })));
  const client = new APIClient({ baseURL: "https://api.example.com", patToken: "pat-token", fetch });
  async function* chunks() {
    yield new TextEncoder().encode("data");
  }
  await assert.rejects(client.uploadFileStream("sb-x", "/w/f", chunks()), (err: unknown) => err instanceof MicroVMApiError && err.status === 421);
  // The caller's own retry, here with a body in memory, goes to the right cell.
  await client.uploadFile("sb-x", "/w/f", "data");
  assert.deepEqual(urls, [
    "POST https://api.example.com/v1/sandboxes/sb-x/toolbox/files/upload",
    "POST https://cell2.example.com/v1/sandboxes/sb-x/toolbox/files/upload",
  ]);
});

test("internal client opens a stream to a sandbox's remembered cell", async () => {
  const originalWebSocket = globalThis.WebSocket;
  const opened: string[] = [];
  class FakeWebSocket {
    binaryType = "blob";
    constructor(url: string) {
      opened.push(url);
    }
    addEventListener(): void {}
    send(): void {}
    close(): void {}
  }
  try {
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
    const { fetch } = cellFetch((url) => (url.host === "api.example.com" ? cellAnswer("https://cell2.example.com/edge") : jsonResponse(apiSandbox("sb-x"))));
    const client = new APIClient({ baseURL: "https://api.example.com", patToken: "pat-token", fetch });
    await client.get("sb-x");
    client.execStream("sb-x", { command: "true" });
    client.execStream("sb-y", { command: "true" });
    assert.deepEqual(opened, [
      "wss://cell2.example.com/edge/v1/sandboxes/sb-x/toolbox/process/exec/stream",
      "wss://api.example.com/v1/sandboxes/sb-y/toolbox/process/exec/stream",
    ]);
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});

test("internal client keeps at most 10,000 remembered cells, dropping the oldest", async () => {
  const { urls, fetch } = cellFetch((url) => (url.host === "api.example.com" ? cellAnswer("https://cell2.example.com") : new Response(null, { status: 204 })));
  const client = new APIClient({ baseURL: "https://api.example.com", patToken: "pat-token", fetch });
  for (let i = 0; i <= 10_000; i++) {
    await client.destroy(`sb-${i}`);
  }
  urls.length = 0;
  await client.destroy("sb-10000");
  await client.destroy("sb-1");
  await client.destroy("sb-0");
  assert.deepEqual(urls, [
    "DELETE https://cell2.example.com/v1/sandboxes/sb-10000",
    "DELETE https://cell2.example.com/v1/sandboxes/sb-1",
    "DELETE https://api.example.com/v1/sandboxes/sb-0",
    "DELETE https://cell2.example.com/v1/sandboxes/sb-0",
  ]);
});

// A re-sent exec runs the caller's command again (the Rust SDK once ran a 40 s
// command 4 times), so exec must not retry once the request may have arrived.
test("internal client exec is not re-sent after the server read it", async () => {
  const seen: string[] = [];
  await withServer((req) => {
    seen.push(`${req.method} ${req.url}`);
    req.resume();
    // Read the whole request, then hang up without answering: the command
    // may be running, and the client cannot know.
    req.on("end", () => req.socket.destroy());
  }, async (baseURL) => {
    let attempts = 0;
    const client = new APIClient({
      baseURL,
      patToken: "pat-token",
      retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
      fetch: (input, init) => {
        attempts++;
        return fetch(input, init);
      },
    });
    await assert.rejects(client.exec("sb-exec", { command: "sleep 40" }), TypeError);
    assert.equal(attempts, 1);
  });
  assert.deepEqual(seen, ["POST /v1/sandboxes/sb-exec/toolbox/process/execute"]);
});

test("internal client exec retries a refused connection", async () => {
  // Grab a free port, then close it so the connect is refused.
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));

  let attempts = 0;
  const client = new APIClient({
    baseURL: `http://127.0.0.1:${port}`,
    patToken: "pat-token",
    retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
    fetch: (input, init) => {
      attempts++;
      return fetch(input, init);
    },
  });
  await assert.rejects(client.exec("sb-exec", { command: "true" }), TypeError);
  assert.equal(attempts, 3);
});

test("internal client get still retries a connection closed after the request was read", async () => {
  let served = 0;
  await withServer((req, res) => {
    served++;
    req.resume();
    if (served === 1) {
      req.on("end", () => req.socket.destroy());
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(apiSandbox("sb-get-retry")));
  }, async (baseURL) => {
    let attempts = 0;
    const client = new APIClient({
      baseURL,
      patToken: "pat-token",
      retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
      fetch: (input, init) => {
        attempts++;
        return fetch(input, init);
      },
    });
    const sandbox = await client.get("sb-get-retry");
    assert.equal(sandbox.id, "sb-get-retry");
    assert.equal(attempts, 2);
  });
  assert.equal(served, 2);
});

test("internal client exec retries only transport errors that prove the request was never sent", async () => {
  const errno = (code: string, syscall?: string, message = code): NodeJS.ErrnoException =>
    Object.assign(new Error(message), { code, syscall });
  // Shape every error the way undici's fetch does: a TypeError whose cause
  // carries the Node / undici code.
  const fetchFailed = (cause: unknown) => new TypeError("fetch failed", { cause });
  const cases: Array<{ name: string; error: unknown; retried: boolean }> = [
    { name: "connection refused", error: fetchFailed(errno("ECONNREFUSED", "connect")), retried: true },
    {
      name: "connection refused on every address",
      error: fetchFailed(Object.assign(
        new AggregateError([errno("ECONNREFUSED", "connect"), errno("ECONNREFUSED", "connect")]),
        { code: "ECONNREFUSED" },
      )),
      retried: true,
    },
    { name: "DNS lookup failed transiently", error: fetchFailed(errno("EAI_AGAIN", "getaddrinfo")), retried: true },
    { name: "undici connect timeout", error: fetchFailed(errno("UND_ERR_CONNECT_TIMEOUT")), retried: true },
    { name: "TCP connect timed out", error: fetchFailed(errno("ETIMEDOUT", "connect")), retried: true },
    {
      name: "TCP connect timed out on every address",
      error: fetchFailed(Object.assign(
        new AggregateError([errno("ETIMEDOUT", "connect"), errno("ETIMEDOUT", "connect")]),
        { code: "ETIMEDOUT" },
      )),
      retried: true,
    },
    { name: "open socket timed out", error: fetchFailed(errno("ETIMEDOUT", "read")), retried: false },
    { name: "ETIMEDOUT with no syscall", error: fetchFailed(errno("ETIMEDOUT")), retried: false },
    { name: "headers timeout", error: fetchFailed(errno("UND_ERR_HEADERS_TIMEOUT")), retried: false },
    { name: "body timeout", error: fetchFailed(errno("UND_ERR_BODY_TIMEOUT")), retried: false },
    { name: "connection reset", error: fetchFailed(errno("ECONNRESET", "read")), retried: false },
    { name: "broken pipe", error: fetchFailed(errno("EPIPE", "write")), retried: false },
    { name: "other side closed", error: fetchFailed(errno("UND_ERR_SOCKET", undefined, "other side closed")), retried: false },
    { name: "socket hang up", error: fetchFailed(new Error("socket hang up")), retried: false },
  ];

  for (const tc of cases) {
    let attempts = 0;
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
      fetch: async () => {
        attempts++;
        throw tc.error;
      },
    });
    await assert.rejects(client.exec("sb-exec", { command: "true" }), (err) => err === tc.error, tc.name);
    assert.equal(attempts, tc.retried ? 3 : 1, tc.name);
  }
});

test("internal client exec retries 429 and 503 but surfaces other gateway statuses", async () => {
  const cases: Array<{ status: number; retried: boolean }> = [
    { status: 429, retried: true },
    { status: 503, retried: true },
    { status: 421, retried: false },
    { status: 502, retried: false },
    { status: 504, retried: false },
  ];

  for (const tc of cases) {
    let attempts = 0;
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
      fetch: async () => {
        attempts++;
        if (attempts === 1) {
          return jsonResponse({ error: `status ${tc.status}` }, tc.status);
        }
        return jsonResponse({ stdout: "ok\n", stderr: "", exit_code: 0, duration_ms: 1 });
      },
    });
    const run = client.exec("sb-exec", { command: "echo ok" });
    if (tc.retried) {
      assert.equal((await run).stdout, "ok\n", `status ${tc.status}`);
      assert.equal(attempts, 2, `status ${tc.status}`);
    } else {
      await assert.rejects(run, { message: `status ${tc.status}` });
      assert.equal(attempts, 1, `status ${tc.status}`);
    }
  }
});

async function withServer(handler: RequestListener, fn: (baseURL: string) => Promise<void>): Promise<void> {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test("internal client getAudit sends filters and maps the page", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse({
        events: [
          {
            time: "2026-10-06T10:00:00Z",
            kind: "egress",
            result: "failure",
            reason: "host_not_allowed",
            destination: "evil.example:443",
            network: "tcp",
            event_id: "ae-1",
            incarnation_id: "inc-1",
          },
        ],
        coverage: { answered: ["node-a"], missing: null, partial: false },
        next_cursor: "c2",
      });
    },
  });

  const page = await client.getAudit("sb-audit", { kind: "egress", limit: 50, cursor: "c1", incarnationID: "inc-1" });
  assert.ok(seenRequest);
  assert.equal(seenRequest.method, "GET");
  const url = new URL(seenRequest.url);
  assert.equal(url.pathname, "/v1/sandboxes/sb-audit/audit");
  assert.equal(url.searchParams.get("kind"), "egress");
  assert.equal(url.searchParams.get("limit"), "50");
  assert.equal(url.searchParams.get("cursor"), "c1");
  assert.equal(url.searchParams.get("incarnation_id"), "inc-1");
  assert.equal(page.events[0].reason, "host_not_allowed");
  assert.equal(page.events[0].eventID, "ae-1");
  assert.deepEqual(page.coverage, { answered: ["node-a"], missing: [], removed: [], partial: false });
  assert.equal(page.nextCursor, "c2");
});

test("internal client getAudit without options sends no query and tolerates null events", async () => {
  let seenURL = "";
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenURL = new Request(input, init).url;
      return jsonResponse({ events: null });
    },
  });
  const page = await client.getAudit("sb-x");
  assert.ok(seenURL.endsWith("/v1/sandboxes/sb-x/audit"));
  assert.deepEqual(page, { events: [], coverage: { answered: [], missing: [], removed: [], partial: false } });
});

test("internal client getAudit keeps removed nodes apart from missing ones, with the hint", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () =>
      jsonResponse({
        events: [],
        coverage: {
          answered: ["node-new"],
          missing: ["node-down"],
          removed: ["node-old"],
          hint: "their records for this sandbox are only in the audit export",
          partial: true,
        },
      }),
  });
  const page = await client.getAudit("sb-moved");
  assert.deepEqual(page.coverage, {
    answered: ["node-new"],
    missing: ["node-down"],
    removed: ["node-old"],
    hint: "their records for this sandbox are only in the audit export",
    partial: true,
  });
});

test("sandbox.audit reads its own sandbox's log", async () => {
  const urls: string[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      urls.push(req.url);
      if (req.method === "POST") return jsonResponse(apiSandbox("sb-own"));
      return jsonResponse({ events: [], coverage: { answered: [], missing: [], partial: false } });
    },
  });
  const sandbox = await client.create({ image: "ubuntu:22.04" });
  await sandbox.audit({ kind: "egress" });
  assert.ok(urls[urls.length - 1].endsWith("/v1/sandboxes/sb-own/audit?kind=egress"));
  await sandbox.audit({ caller: "system:*" });
  assert.ok(urls[urls.length - 1].endsWith("/v1/sandboxes/sb-own/audit?caller=system%3A*"));
});

test("get maps egress_status for gateway-mode sandboxes", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ ...apiSandbox("sb-eg"), egress_status: "held" }),
  });
  const sandbox = await client.get("sb-eg");
  assert.equal(sandbox.egressStatus, "held");
});

test("get maps status_reason and exit_code, keeping exit code 0", async () => {
  const rows: Record<string, unknown> = {
    "sb-crash": { ...apiSandbox("sb-crash"), status: "stopped", status_reason: "crashed", exit_code: 3 },
    "sb-done": { ...apiSandbox("sb-done"), status_reason: "program_exited", exit_code: 0 },
    "sb-plain": { ...apiSandbox("sb-plain"), exit_code: null },
    "sb-conv": { ...apiSandbox("sb-conv"), status: "stopped", status_reason: "format_conversion" },
  };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input) => jsonResponse(rows[String(input).split("/").pop() as string]),
  });
  const crashed = await client.get("sb-crash");
  assert.equal(crashed.statusReason, "crashed");
  assert.equal(crashed.exitCode, 3);
  const done = await client.get("sb-done");
  assert.equal(done.statusReason, "program_exited");
  assert.equal(done.exitCode, 0);
  const plain = await client.get("sb-plain");
  assert.equal(plain.statusReason, undefined);
  assert.equal(plain.exitCode, undefined);
  // A drain stopped it to boot it again in another snapshot format.
  const converting = await client.get("sb-conv");
  const reason: StatusReason | undefined = converting.statusReason;
  assert.equal(reason, "format_conversion");
  assert.equal(converting.exitCode, undefined);
});

test("checkNetworkPolicy posts the policy and maps the answer", async () => {
  let seen: Request | undefined;
  let body: Record<string, unknown> = {};
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seen = new Request(input, init);
      body = JSON.parse(String(init?.body));
      return jsonResponse({ allowed: true, matched_rule: "*.github.com", default_verdict: "deny", outside_ceiling: "x.example" });
    },
  });
  const res = await client.checkNetworkPolicy({ networkAllowOut: ["*.github.com"], destination: "api.github.com" });
  assert.ok(seen && seen.url.endsWith("/v1/network/policy/check"));
  assert.equal(seen?.method, "POST");
  assert.deepEqual(body.network_allow_out, ["*.github.com"]);
  assert.equal(body.destination, "api.github.com");
  assert.deepEqual(res, { allowed: true, matchedRule: "*.github.com", defaultVerdict: "deny", outsideCeiling: "x.example" });
});

test("setNetworkPolicy PUTs the whole policy and maps the effective one", async () => {
  let seen: Request | undefined;
  let body: Record<string, unknown> = {};
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seen = new Request(input, init);
      body = JSON.parse(String(init?.body));
      return jsonResponse({ network_block_all: false, network_allow_out: ["pypi.org"], network_deny_out: null, egress_profiles: ["python"], effective_hostname_count: 3, egress_status: "active" });
    },
  });
  const res = await client.setNetworkPolicy("sb-pol", { networkAllowOut: ["pypi.org"], egressProfiles: ["python"] });
  assert.ok(seen && seen.url.endsWith("/v1/sandboxes/sb-pol/network/policy"));
  assert.equal(seen?.method, "PUT");
  assert.deepEqual(body, { network_block_all: false, network_allow_out: ["pypi.org"], network_deny_out: [], egress_profiles: ["python"] });
  assert.deepEqual(res, { networkBlockAll: false, networkAllowOut: ["pypi.org"], networkDenyOut: [], egressProfiles: ["python"], networkEgressMode: "enforce", networkEgressRules: [], effectiveHostnameCount: 3, egressStatus: "active" });
});

test("sandbox.setNetworkPolicy updates its own policy fields", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (req.method === "POST") return jsonResponse(apiSandbox("sb-own"));
      assert.ok(req.url.endsWith("/v1/sandboxes/sb-own/network/policy"));
      return jsonResponse({ network_block_all: true, network_allow_out: [], network_deny_out: [] });
    },
  });
  const sandbox = await client.create({ image: "ubuntu:22.04" });
  const res = await sandbox.setNetworkPolicy({ networkBlockAll: true });
  assert.equal(res.networkBlockAll, true);
  assert.equal(sandbox.networkBlockAll, true);
  assert.equal(sandbox.egressStatus, undefined);
});

test("egress profile CRUD maps the wire shape", async () => {
  const seen: { method: string; url: string; body?: unknown }[] = [];
  const profile = { name: "python", allow_out: ["pypi.org"], description: "pip", generation: 2, created_at: "c", updated_at: "u" };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push({ method: req.method, url: req.url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (req.method === "DELETE") return new Response(null, { status: 204 });
      if (req.url.includes("/egress-profiles?")) return jsonResponse({ profiles: [profile], next_cursor: "python" });
      if (req.url.endsWith("/egress-profiles")) return jsonResponse({ profiles: null });
      return jsonResponse(profile);
    },
  });
  const put = await client.putEgressProfile("python", { allowOut: ["pypi.org"], description: "pip" });
  assert.deepEqual(put, { name: "python", allowOut: ["pypi.org"], description: "pip", generation: 2, createdAt: "c", updatedAt: "u" });
  assert.deepEqual(seen[0], { method: "PUT", url: "https://api.example.com/v1/egress-profiles/python", body: { allow_out: ["pypi.org"], description: "pip" } });
  assert.equal((await client.getEgressProfile("python")).generation, 2);
  const page = await client.listEgressProfiles({ cursor: "a", limit: 10 });
  assert.equal(page.nextCursor, "python");
  assert.ok(seen[2].url.endsWith("/v1/egress-profiles?cursor=a&limit=10"));
  assert.deepEqual(await client.listEgressProfiles(), { profiles: [] });
  await client.deleteEgressProfile("python");
  assert.equal(seen[4].method, "DELETE");
});

test("warm pool CRUD maps the wire shape and keeps an image's slashes", async () => {
  const seen: { method: string; url: string; body?: unknown }[] = [];
  const wire = {
    image: "ghcr.io/acme/agent:1",
    depth: 2,
    generation: 1,
    created_at: "c",
    updated_at: "u",
    status: { ready: 3, target: 4, servers: [{ node_id: "n1", ready: 2, target: 2 }, { node_id: "n2", ready: 1, target: 2, stale: true }] },
  };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push({ method: req.method, url: req.url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (req.method === "DELETE") return new Response(null, { status: 204 });
      if (req.method === "PUT") return jsonResponse({ ...wire, status: undefined });
      if (req.url.endsWith("/warm-pools")) return jsonResponse({ pools: seen.length > 3 ? null : [wire] });
      return jsonResponse(wire);
    },
  });
  const put = await client.putWarmPool("ghcr.io/acme/agent:1", { depth: 2 });
  assert.deepEqual(put, { image: "ghcr.io/acme/agent:1", depth: 2, onImageChange: "replace_now", generation: 1, createdAt: "c", updatedAt: "u" });
  assert.deepEqual(seen[0], { method: "PUT", url: "https://api.example.com/v1/warm-pools/ghcr.io/acme/agent%3A1", body: { depth: 2 } });
  const got = await client.getWarmPool("ghcr.io/acme/agent:1");
  assert.deepEqual(got.status, {
    ready: 3,
    target: 4,
    outdated: 0,
    servers: [
      { nodeId: "n1", ready: 2, target: 2, outdated: 0 },
      { nodeId: "n2", ready: 1, target: 2, outdated: 0, stale: true },
    ],
  });
  assert.equal((await client.listWarmPools())[0].status?.servers.length, 2);
  assert.deepEqual(await client.listWarmPools(), []);
  await client.deleteWarmPool("python:3.12");
  assert.deepEqual(seen[4], { method: "DELETE", url: "https://api.example.com/v1/warm-pools/python%3A3.12", body: undefined });
});

test("a warm pool that follows demand sends and maps its range", async () => {
  let body: unknown;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      body = init?.body ? JSON.parse(String(init.body)) : undefined;
      return jsonResponse({ image: "python:3.12", depth: 0, min_depth: 1, max_depth: 4, generation: 1, created_at: "c", updated_at: "u" });
    },
  });
  const pool = await client.putWarmPool("python:3.12", { minDepth: 1, maxDepth: 4 });
  assert.deepEqual(body, { depth: 0, min_depth: 1, max_depth: 4 });
  assert.equal(pool.minDepth, 1);
  assert.equal(pool.maxDepth, 4);
});

test("a warm pool sends its image-change strategy and maps outdated slots", async () => {
  let body: unknown;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      body = init?.body ? JSON.parse(String(init.body)) : undefined;
      return jsonResponse({
        image: "python:3.12", depth: 2, on_image_change: "replace_as_used", generation: 1, created_at: "c", updated_at: "u",
        status: { ready: 2, target: 2, outdated: 1, servers: [{ node_id: "n1", ready: 2, target: 2, outdated: 1 }] },
      });
    },
  });
  const pool = await client.putWarmPool("python:3.12", { depth: 2, onImageChange: "replace_as_used" });
  assert.deepEqual(body, { depth: 2, on_image_change: "replace_as_used" });
  assert.equal(pool.onImageChange, "replace_as_used");
  assert.equal(pool.status?.outdated, 1);
  assert.equal(pool.status?.servers[0].outdated, 1);
});

test("sandboxes carry their egress profiles", async () => {
  let body: Record<string, unknown> = {};
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (_input, init) => {
      if (init?.body) body = JSON.parse(String(init.body));
      return jsonResponse({ ...apiSandbox("sb-p"), egress_profiles: ["python"], egress_profiles_applied: [{ name: "python", generation: 2 }] });
    },
  });
  const sandbox = await client.create({ image: "alpine", egressProfiles: ["python"] });
  assert.deepEqual(body.egress_profiles, ["python"]);
  assert.deepEqual(sandbox.egressProfiles, ["python"]);
  assert.deepEqual(sandbox.egressProfilesApplied, [{ name: "python", generation: 2 }]);
});

test("learn mode: create, the policy answer and the learned read", async () => {
  const bodies: Record<string, unknown>[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      if (req.url.endsWith("/network/learned")) {
        return jsonResponse({
          mode: "learn",
          truncated: false,
          entries: [{ host: "pypi.org", ports: [443], first_seen: "a", last_seen: "b", hits: 3 }],
          cidrs: null,
          suggested_allow_out: ["pypi.org"],
          suggested_profile: { allow_out: ["x.example"], description: "d" },
        });
      }
      if (req.url.endsWith("/network/policy")) {
        return jsonResponse({ network_block_all: false, network_allow_out: [], network_deny_out: [], network_egress_mode: "learn" });
      }
      return jsonResponse({ ...apiSandbox("sb-learn"), network_egress_mode: "learn" });
    },
  });
  const sandbox = await client.create({ image: "alpine", networkEgressMode: "learn" });
  assert.equal(bodies[0].network_egress_mode, "learn");
  assert.equal(sandbox.networkEgressMode, "learn");
  const pol = await sandbox.setNetworkPolicy({ networkEgressMode: "learn" });
  assert.equal(pol.networkEgressMode, "learn");
  assert.equal(bodies[1].network_egress_mode, "learn");
  const learned = await sandbox.learned();
  assert.deepEqual(learned.entries[0], { host: "pypi.org", ports: [443], firstSeen: "a", lastSeen: "b", hits: 3 });
  assert.deepEqual(learned.cidrs, []);
  assert.deepEqual(learned.suggestedProfile, { allowOut: ["x.example"], description: "d" });
});

test("egress rules: create, the policy answer and the sandbox's own copy", async () => {
  const bodies: Record<string, unknown>[] = [];
  const rule = { host: "api.github.com", methods: ["GET"], paths: ["/repos/acme/**"], inspect: true };
  let policyRules: unknown = [rule];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      if (req.url.endsWith("/network/policy")) {
        return jsonResponse({ network_block_all: false, network_allow_out: ["api.github.com"], network_deny_out: [], network_egress_rules: policyRules });
      }
      return jsonResponse({ ...apiSandbox("sb-rules"), network_egress_rules: [{ ...rule, ports: [443] }] });
    },
  });
  const sandbox = await client.create({ image: "alpine", networkAllowOut: ["api.github.com"], networkEgressRules: [rule] });
  assert.deepEqual(bodies[0].network_egress_rules, [rule]);
  assert.deepEqual(sandbox.networkEgressRules, [{ ...rule, ports: [443] }]);

  const pol = await sandbox.setNetworkPolicy({ networkAllowOut: ["api.github.com"], networkEgressRules: [rule] });
  assert.deepEqual(bodies[1].network_egress_rules, [rule]);
  assert.deepEqual(pol.networkEgressRules, [rule]);
  assert.deepEqual(sandbox.networkEgressRules, [rule]);

  policyRules = null;
  const cleared = await sandbox.setNetworkPolicy({ networkAllowOut: ["api.github.com"] });
  assert.equal("network_egress_rules" in bodies[2], false);
  assert.deepEqual(cleared.networkEgressRules, []);
  assert.equal(sandbox.networkEgressRules, undefined);
});

test("egress rules: inject goes out as secret_ref and comes back as secretRef", async () => {
  const bodies: Record<string, unknown>[] = [];
  const rule = { host: "api.github.com", inspect: true, paths: ["/repos/**"], inject: { header: "Authorization", secretRef: "env:GITHUB_TOKEN" } };
  const wire = { host: "api.github.com", inspect: true, paths: ["/repos/**"], inject: { header: "Authorization", secret_ref: "env:GITHUB_TOKEN" } };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      if (req.url.endsWith("/network/policy")) {
        return jsonResponse({ network_block_all: false, network_allow_out: ["api.github.com"], network_deny_out: [], network_egress_rules: [wire] });
      }
      return jsonResponse({ ...apiSandbox("sb-inject"), network_egress_rules: [{ ...wire, ports: [443] }] });
    },
  });
  const sandbox = await client.create({
    image: "alpine",
    env: { GITHUB_TOKEN: "Bearer ghp_x" },
    networkAllowOut: ["api.github.com"],
    networkEgressRules: [rule],
  });
  assert.deepEqual(bodies[0].network_egress_rules, [wire]);
  assert.deepEqual(sandbox.networkEgressRules, [{ ...rule, ports: [443] }]);

  // A rule without inject goes out unchanged, with no inject key at all.
  const pol = await sandbox.setNetworkPolicy({ networkAllowOut: ["api.github.com"], networkEgressRules: [rule, { host: "api.github.com" }] });
  assert.deepEqual(bodies[1].network_egress_rules, [wire, { host: "api.github.com" }]);
  assert.deepEqual(pol.networkEgressRules, [rule]);
  assert.deepEqual(sandbox.networkEgressRules, [rule]);
});

test("egress rules: binaries go out and come back as written", async () => {
  const bodies: Record<string, unknown>[] = [];
  const git = { host: "github.com", ports: [22], binaries: ["/usr/bin/git"] };
  const pip = { host: "pypi.org", ports: [443], binaries: ["/usr/local/bin/pip"] };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      if (req.url.endsWith("/network/policy")) {
        return jsonResponse({ network_block_all: false, network_allow_out: ["github.com:22", "pypi.org"], network_deny_out: [], network_egress_rules: [git, pip] });
      }
      return jsonResponse({ ...apiSandbox("sb-binaries"), network_egress_rules: [git, pip] });
    },
  });
  const sandbox = await client.create({ image: "alpine", networkAllowOut: ["github.com:22", "pypi.org"], networkEgressRules: [git, pip] });
  assert.deepEqual(bodies[0].network_egress_rules, [git, pip]);
  assert.deepEqual(sandbox.networkEgressRules, [git, pip]);

  // A rule without binaries goes out with no binaries key at all.
  const pol = await sandbox.setNetworkPolicy({ networkAllowOut: ["github.com:22", "pypi.org"], networkEgressRules: [git, { host: "pypi.org" }] });
  assert.deepEqual(bodies[1].network_egress_rules, [git, { host: "pypi.org" }]);
  assert.deepEqual(pol.networkEgressRules, [git, pip]);
  assert.deepEqual(sandbox.networkEgressRules, [git, pip]);
});

test("parseRetryAfter reads delta-seconds and HTTP dates", () => {
  const now = Date.parse("2026-11-02T12:00:00Z");
  const cases: Array<[string | null, number | undefined]> = [
    [null, undefined],
    ["", undefined],
    ["   ", undefined],
    ["3", 3000],
    [" 3 ", 3000],
    ["0", 0],
    ["-1", undefined],
    ["+3", undefined],
    ["1.5", undefined],
    ["soon", undefined],
    ["Mon, 02 Nov 2026 12:00:07 GMT", 7000],
    ["Mon, 02 Nov 2026 11:59:00 GMT", 0],
    ["Mon, 32 Nov 2026 12:00:07 GMT", undefined],
    // No zone: Date.parse would read it in local time, so it is refused.
    ["Mon Nov  2 12:00:07 2026", undefined],
  ];
  for (const [value, want] of cases) {
    assert.equal(parseRetryAfter(value, now), want, String(value));
  }
  assert.ok(parseRetryAfter("99999999999999999999", now)! > 1e20);
});

test("retryDelayMs honours Retry-After between the backoff and the cap", () => {
  const now = Date.parse("2026-11-02T12:00:00Z");
  const config = (maxRetryAfterMs: number) => ({ maxRetries: 3, baseDelayMs: 100, maxDelayMs: 1000, maxRetryAfterMs });
  const cases: Array<{ name: string; limit: number; attempt: number; header: string | null; random: number; want: number }> = [
    { name: "no header: backoff minus a quarter", limit: 2000, attempt: 0, header: null, random: 0, want: 75 },
    { name: "no header: backoff plus a quarter", limit: 2000, attempt: 0, header: null, random: 1, want: 125 },
    { name: "no header: doubles per attempt", limit: 2000, attempt: 2, header: null, random: 0.5, want: 400 },
    { name: "no header: capped by maxDelayMs", limit: 2000, attempt: 5, header: null, random: 0.5, want: 1000 },
    { name: "malformed header falls back", limit: 2000, attempt: 0, header: "soon", random: 0, want: 75 },
    { name: "seconds: never sooner than asked", limit: 2000, attempt: 0, header: "1", random: 0, want: 1000 },
    { name: "seconds: at most a fifth later", limit: 2000, attempt: 0, header: "1", random: 1, want: 1200 },
    { name: "HTTP date", limit: 2000, attempt: 0, header: "Mon, 02 Nov 2026 12:00:01 GMT", random: 0, want: 1000 },
    { name: "backoff is the floor", limit: 2000, attempt: 2, header: "0", random: 0, want: 400 },
    { name: "spread stops at the cap", limit: 1100, attempt: 0, header: "1", random: 1, want: 1100 },
    { name: "long ask is cut to the cap", limit: 2000, attempt: 0, header: "120", random: 0, want: 2000 },
    { name: "long ask spreads below the cap", limit: 2000, attempt: 0, header: "120", random: 1, want: 1600 },
    { name: "cap 0 ignores the header", limit: 0, attempt: 0, header: "120", random: 0, want: 75 },
  ];
  for (const tc of cases) {
    assert.ok(Math.abs(retryDelayMs(config(tc.limit), tc.attempt, tc.header, now, tc.random) - tc.want) < 1e-9, tc.name);
  }
});

/**
 * A fetch that answers the first `refusals` calls with `status` and the
 * Retry-After `header()` returns, then a sandbox (or an exec result). It
 * records when each call arrived.
 */
function pacedFetch(status: number, refusals: number, header: () => string | null) {
  const arrivals: number[] = [];
  const signals: Array<AbortSignal | null | undefined> = [];
  const fetchFn = async (input: RequestInfo | URL, init?: RequestInit) => {
    arrivals.push(performance.now());
    signals.push(init?.signal);
    if (arrivals.length <= refusals) {
      const value = header();
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (value !== null) headers["retry-after"] = value;
      return new Response(JSON.stringify({ error: "busy", code: "overloaded" }), { status, headers });
    }
    if (String(input).endsWith("/toolbox/process/execute")) {
      return jsonResponse({ stdout: "ok\n", stderr: "", exit_code: 0, duration_ms: 1 });
    }
    return jsonResponse(apiSandbox("sb-paced"));
  };
  const gap = () => {
    assert.ok(arrivals.length >= 2, `saw ${arrivals.length} calls, want a retry`);
    return arrivals[1] - arrivals[0];
  };
  return { fetchFn, arrivals, signals, gap };
}

function pacedClient(fetchFn: ReturnType<typeof pacedFetch>["fetchFn"], extra: { maxRetryAfterMs?: number; signal?: AbortSignal } = {}) {
  return new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1, maxRetryAfterMs: extra.maxRetryAfterMs },
    signal: extra.signal,
    fetch: fetchFn,
  });
}

// Get is idempotent; exec is re-sent only after a refusal. Both honour it.
const callBoth: Array<[string, (client: APIClient) => Promise<unknown>]> = [
  ["get", (client) => client.get("sb-paced")],
  ["exec", (client) => client.exec("sb-paced", { command: "true" })],
];

// With a 1 ms backoff, only the server's Retry-After explains a 1 s gap.
test("internal client waits out Retry-After on 429 and 503", async () => {
  const inTwoSeconds = () => new Date(Date.now() + 2000).toUTCString();
  const cases: Array<{ name: string; status: number; header: () => string; min: number; max: number }> = [
    { name: "429 seconds", status: 429, header: () => "1", min: 1000, max: 2000 },
    { name: "503 seconds", status: 503, header: () => "1", min: 1000, max: 2000 },
    // Whole-second precision: the date asks for 1-2 s.
    { name: "503 HTTP date", status: 503, header: inTwoSeconds, min: 1000, max: 3000 },
  ];
  await Promise.all(cases.flatMap((tc) => callBoth.map(async ([callName, call]) => {
    const paced = pacedFetch(tc.status, 1, tc.header);
    await call(pacedClient(paced.fetchFn));
    const gap = paced.gap();
    // setTimeout may fire up to a millisecond early.
    assert.ok(gap >= tc.min - 2 && gap <= tc.max, `${tc.name}/${callName}: retried after ${gap} ms`);
  })));
});

test("internal client caps Retry-After at maxRetryAfterMs", async () => {
  const paced = pacedFetch(503, 1, () => "120");
  await pacedClient(paced.fetchFn, { maxRetryAfterMs: 100 }).get("sb-paced");
  const gap = paced.gap();
  assert.ok(gap >= 78 && gap <= 1000, `retried after ${gap} ms`);
});

// A missing or malformed header, or one on a status that is a hop's rather
// than the server's pacing (421/502/504), leaves the 1 ms backoff in charge.
test("internal client falls back to backoff without a usable Retry-After", async () => {
  const cases: Array<[number, string | null]> = [
    [503, null],
    [429, "soon"],
    [503, "-1"],
    [421, "120"],
    [502, "120"],
    [504, "120"],
  ];
  for (const [status, header] of cases) {
    const paced = pacedFetch(status, 1, () => header);
    await pacedClient(paced.fetchFn).get("sb-paced");
    assert.ok(paced.gap() < 500, `${status} ${header}: retried after ${paced.gap()} ms`);
  }
});

test("internal client keeps its retry budget and statuses with Retry-After", async () => {
  const exhausted = pacedFetch(503, 100, () => "0");
  await assert.rejects(pacedClient(exhausted.fetchFn).get("sb-paced"), { message: "busy" });
  assert.equal(exhausted.arrivals.length, 4, "1 + 3 retries");

  for (const status of [400, 404, 500]) {
    const paced = pacedFetch(status, 100, () => "1");
    await assert.rejects(pacedClient(paced.fetchFn).get("sb-paced"));
    assert.equal(paced.arrivals.length, 1, `${status} is not retried`);
  }
  const exec502 = pacedFetch(502, 100, () => "1");
  await assert.rejects(pacedClient(exec502.fetchFn).exec("sb-paced", { command: "true" }));
  assert.equal(exec502.arrivals.length, 1, "exec does not re-send a 502");
});

test("internal client signal ends a Retry-After wait", async () => {
  const cases: Array<{ name: string; signal: () => AbortSignal; error: (err: unknown) => boolean }> = [
    {
      name: "abort",
      signal: () => {
        const controller = new AbortController();
        setTimeout(() => controller.abort(new Error("caller gave up")), 100);
        return controller.signal;
      },
      error: (err) => err instanceof Error && err.message === "caller gave up",
    },
    {
      name: "timeout",
      signal: () => AbortSignal.timeout(100),
      error: (err) => err instanceof DOMException && err.name === "TimeoutError",
    },
  ];
  for (const tc of cases) {
    for (const [callName, call] of callBoth) {
      const paced = pacedFetch(503, 100, () => "30");
      const signal = tc.signal();
      const start = performance.now();
      await assert.rejects(call(pacedClient(paced.fetchFn, { signal })), tc.error, `${tc.name}/${callName}`);
      const elapsed = performance.now() - start;
      assert.ok(elapsed < 2000, `${tc.name}/${callName}: returned after ${elapsed} ms`);
      assert.equal(paced.arrivals.length, 1, `${tc.name}/${callName}`);
      assert.equal(paced.signals[0], signal, "fetch gets the client's signal");
    }
  }
});

test("internal client does not retry once its signal has aborted", async () => {
  const controller = new AbortController();
  let attempts = 0;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
    signal: controller.signal,
    fetch: async () => {
      attempts++;
      controller.abort();
      // A transport error that would otherwise be retried.
      throw new TypeError("fetch failed", { cause: Object.assign(new Error("reset"), { code: "ECONNRESET" }) });
    },
  });
  await assert.rejects(client.get("sb-paced"), TypeError);
  assert.equal(attempts, 1);
});

// Every HTTP error is a MicroVMApiError carrying the status, the server's
// stable code and its Retry-After, with the message the SDK always threw.
test("internal client errors carry status, code and Retry-After", async () => {
  const cases: Array<{
    name: string;
    response: () => Response;
    status: number;
    code: string | undefined;
    message: string;
    retryAfterMs: number | undefined;
    attempts: number;
  }> = [
    {
      name: "422 idempotency_key_reused is not retried",
      response: () => jsonResponse({ error: 'Idempotency-Key "k-1" was already used with a different request', code: "idempotency_key_reused" }, 422),
      status: 422,
      code: "idempotency_key_reused",
      message: 'Idempotency-Key "k-1" was already used with a different request',
      retryAfterMs: undefined,
      attempts: 1,
    },
    {
      name: "503 egress_floor_not_ready keeps Retry-After after the retries run out",
      response: () =>
        new Response(JSON.stringify({ error: "this node's egress deny floor is not ready", code: "egress_floor_not_ready" }), {
          status: 503,
          headers: { "content-type": "application/json", "retry-after": "0" },
        }),
      status: 503,
      code: "egress_floor_not_ready",
      message: "this node's egress deny floor is not ready",
      retryAfterMs: 0,
      attempts: 3,
    },
    {
      name: "non-JSON body has no code and the status message",
      response: () => new Response("<html>Bad Gateway</html>", { status: 502, headers: { "content-type": "text/html" } }),
      status: 502,
      code: undefined,
      message: "request failed with status 502",
      retryAfterMs: undefined,
      attempts: 3,
    },
  ];
  for (const tc of cases) {
    let attempts = 0;
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
      fetch: async () => {
        attempts++;
        return tc.response();
      },
    });
    const err = await client.create({ image: "ubuntu:22.04" }).then(
      () => assert.fail(`${tc.name}: create should fail`),
      (e: unknown) => e,
    );
    assert.ok(err instanceof MicroVMApiError, `${tc.name}: ${String(err)}`);
    assert.ok(err instanceof Error, tc.name);
    assert.equal(err.name, "MicroVMApiError", tc.name);
    assert.equal(err.status, tc.status, tc.name);
    assert.equal(err.code, tc.code, tc.name);
    assert.equal(err.message, tc.message, tc.name);
    assert.equal(err.retryAfterMs, tc.retryAfterMs, tc.name);
    assert.equal(attempts, tc.attempts, tc.name);
  }
});

// Each common status throws its own MicroVMApiError subclass, so a caller can
// test for the case it handles; MicroVMApiError (and its name) still match.
test("internal client throws a typed error per status", async () => {
  const cases: Array<[number, Function]> = [
    [401, MicroVMAuthError],
    [403, MicroVMAuthError],
    [404, MicroVMNotFoundError],
    [408, MicroVMTimeoutError],
    [409, MicroVMConflictError],
    [503, MicroVMCapacityError],
    [504, MicroVMTimeoutError],
    // Statuses without a class of their own stay MicroVMApiError.
    [400, MicroVMApiError],
    [412, MicroVMApiError],
    [422, MicroVMApiError],
    [500, MicroVMApiError],
    [502, MicroVMApiError],
  ];
  const bodies: Array<[string, () => BodyInit, string, string | undefined]> = [
    ["JSON body", () => JSON.stringify({ error: "nope", code: "some_code" }), "nope", "some_code"],
    ["proxy page", () => "<html>error</html>", "", undefined],
  ];
  for (const [status, want] of cases) {
    for (const [label, body, message, code] of bodies) {
      const client = new APIClient({
        baseURL: "https://api.example.com",
        patToken: "pat-token",
        retry: { maxRetries: 0 },
        fetch: async () => new Response(body(), { status, headers: { "content-type": "application/json" } }),
      });
      const err = await client.get("sb-1").catch((e: unknown) => e);
      const name = `${status} ${label}`;
      assert.ok(err instanceof MicroVMApiError, name);
      assert.equal(Object.getPrototypeOf(err).constructor, want, name);
      assert.equal(err.name, "MicroVMApiError", name);
      assert.equal(err.status, status, name);
      assert.equal(err.code, code, name);
      assert.equal(err.message, message || `request failed with status ${status}`, name);
    }
  }
});

test("internal client error Retry-After reads seconds and HTTP dates", async () => {
  const at = Date.now() + 60_000;
  const cases: Array<[string, (ms: number | undefined) => boolean]> = [
    ["7", (ms) => ms === 7000],
    [new Date(at).toUTCString(), (ms) => ms !== undefined && ms > 50_000 && ms <= 60_000],
    ["soon", (ms) => ms === undefined],
  ];
  for (const [header, ok] of cases) {
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      retry: { maxRetries: 0 },
      fetch: async () =>
        new Response(JSON.stringify({ error: "busy", code: "overloaded" }), {
          status: 503,
          headers: { "content-type": "application/json", "retry-after": header },
        }),
    });
    const err = await client.list().catch((e: unknown) => e);
    assert.ok(err instanceof MicroVMApiError, header);
    assert.ok(ok(err.retryAfterMs), `${header}: retryAfterMs=${err.retryAfterMs}`);
  }
});

// A create carries an Idempotency-Key: the caller's, or one the SDK makes per
// call and sends unchanged on every automatic retry of that call.
function keyRecordingClient(script: Array<"ok" | "503" | "reset" | "422">) {
  const keys: Array<string | null> = [];
  const bodies: Array<Record<string, unknown>> = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    retry: { maxRetries: 3, baseDelayMs: 1, maxDelayMs: 1 },
    fetch: async (input, init) => {
      const request = new Request(input, init);
      keys.push(request.headers.get("idempotency-key"));
      if (request.method === "POST" && request.url.endsWith("/v1/sandboxes")) {
        bodies.push((await request.json()) as Record<string, unknown>);
      }
      const step = script[Math.min(keys.length - 1, script.length - 1)];
      switch (step) {
        case "503":
          return new Response(JSON.stringify({ error: "busy", code: "egress_floor_not_ready" }), {
            status: 503,
            headers: { "content-type": "application/json", "retry-after": "0" },
          });
        case "reset":
          throw new TypeError("fetch failed", { cause: Object.assign(new Error("reset"), { code: "ECONNRESET" }) });
        case "422":
          return jsonResponse({ error: "Idempotency-Key reused", code: "idempotency_key_reused" }, 422);
        default:
          return jsonResponse(apiSandbox("sb-keyed"), 201);
      }
    },
  });
  return { client, keys, bodies };
}

test("internal client create sends the caller's Idempotency-Key, not in the body", async () => {
  const { client, keys, bodies } = keyRecordingClient(["ok"]);
  await client.create({ image: "ubuntu:22.04", idempotencyKey: " order-42 " });
  assert.deepEqual(keys, ["order-42"]);
  assert.equal(bodies[0].idempotencyKey, undefined);
  assert.equal(bodies[0].idempotency_key, undefined);
  assert.equal(bodies[0].image, "ubuntu:22.04");
});

test("internal client create keeps one generated Idempotency-Key across retries", async () => {
  for (const first of ["503", "reset"] as const) {
    const { client, keys } = keyRecordingClient([first, first, "ok"]);
    const sandbox = await client.create({ image: "ubuntu:22.04" });
    assert.equal(sandbox.id, "sb-keyed", first);
    assert.equal(keys.length, 3, first);
    assert.match(keys[0] ?? "", /^[0-9a-f]{32}$/, first);
    assert.deepEqual(keys, [keys[0], keys[0], keys[0]], `${first}: every attempt sends the first key`);
  }
});

test("internal client create keeps the caller's Idempotency-Key across retries", async () => {
  const { client, keys } = keyRecordingClient(["503", "ok"]);
  await client.create({ image: "ubuntu:22.04", idempotencyKey: "order-42" });
  assert.deepEqual(keys, ["order-42", "order-42"]);
});

test("internal client makes a new Idempotency-Key for each create call", async () => {
  const { client, keys } = keyRecordingClient(["ok"]);
  await client.create({ image: "ubuntu:22.04" });
  await client.create({ image: "ubuntu:22.04" });
  assert.equal(keys.length, 2);
  assert.notEqual(keys[0], keys[1]);
  // A blank key counts as none.
  await client.create({ image: "ubuntu:22.04", idempotencyKey: "   " });
  assert.match(keys[2] ?? "", /^[0-9a-f]{32}$/);
});

test("internal client create surfaces idempotency_key_reused without retrying", async () => {
  const { client, keys } = keyRecordingClient(["422"]);
  const err = await client.create({ image: "ubuntu:22.04", idempotencyKey: "order-42" }).catch((e: unknown) => e);
  assert.ok(err instanceof MicroVMApiError);
  assert.equal(err.status, 422);
  assert.equal(err.code, "idempotency_key_reused");
  assert.equal(keys.length, 1);
});

test("internal client sends Idempotency-Key only on sandbox create", async () => {
  const { client, keys } = keyRecordingClient(["ok"]);
  await client.get("sb-keyed");
  await client.exec("sb-keyed", { command: "true" }).catch(() => undefined);
  await client.createSnapshot("sb-keyed", "snap").catch(() => undefined);
  assert.deepEqual(keys, [null, null, null]);
});

test("newIdempotencyKey is 32 hex characters and unique", () => {
  const seen = new Set<string>();
  for (let i = 0; i < 1000; i++) {
    const key = newIdempotencyKey();
    assert.match(key, /^[0-9a-f]{32}$/);
    seen.add(key);
  }
  assert.equal(seen.size, 1000);
});

test("requireToolboxFeatures passes listed features and caches them", async () => {
  const seen: string[] = [];
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seen.push(new URL(new Request(input, init).url).pathname);
      return jsonResponse({ version: "v9", features: ["files.copy", "exec.argv"] });
    },
  });
  await client.requireToolboxFeatures("sb-1", "files.copy");
  await client.requireToolboxFeatures("sb-1", "exec.argv", "files.copy");
  assert.deepEqual(seen, ["/v1/sandboxes/sb-1/toolbox/version"]);
});

test("requireToolboxFeatures fails closed on a missing feature or an older agent", async () => {
  for (const body of [{ version: "v9", features: ["files.copy"] }, { version: "v8" }]) {
    const client = new APIClient({
      baseURL: "https://api.example.com",
      patToken: "pat-token",
      fetch: async () => jsonResponse(body),
    });
    await assert.rejects(client.requireToolboxFeatures("sb-1", "exec.argv"), (err: unknown) => {
      assert.ok(err instanceof MicroVMUnsupportedFeatureError);
      assert.deepEqual(err.features, ["exec.argv"]);
      return true;
    });
  }
});

test("requireToolboxFeatures names a runtime that cannot offer the feature", async () => {
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async () => jsonResponse({ version: "v9", features: [], runtime: "wasm" }),
  });
  await assert.rejects(client.requireToolboxFeatures("sb-w", "files.verbs"), (err: unknown) => {
    assert.ok(err instanceof MicroVMUnsupportedFeatureError);
    assert.equal(err.runtime, "wasm");
    assert.match(err.message, /is a WebAssembly sandbox, which does not support files\.verbs/);
    assert.doesNotMatch(err.message, /restart/);
    return true;
  });
  assert.match(new MicroVMUnsupportedFeatureError("s", ["x"], "", "isolate").message, /V8 isolate/);
});

test("internal client create sends a placement rule", async () => {
  let seenRequest: Request | undefined;
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      seenRequest = new Request(input, init);
      return jsonResponse(apiSandbox("sb-placed"));
    },
  });
  await client.create({
    image: "ubuntu:22.04",
    placement: { zone: "eu-west-1a", labels: { tier: "pci" } },
  });
  assert.ok(seenRequest);
  const body = (await seenRequest.json()) as Record<string, unknown>;
  assert.deepEqual(body.placement, { zone: "eu-west-1a", labels: { tier: "pci" } });

  await client.create({ image: "ubuntu:22.04" });
  const plain = (await seenRequest.json()) as Record<string, unknown>;
  assert.equal("placement" in plain, false);
});

test("team quota calls map the wire shape", async () => {
  const seen: { method: string; url: string; body?: unknown }[] = [];
  const quota = {
    team: "risk", max_sandboxes: 3, max_cpu: 4, generation: 1, created_at: "c", updated_at: "u",
    usage: { sandboxes: 2, cpu: 1.5, memory_mb: 1024 },
  };
  const client = new APIClient({
    baseURL: "https://api.example.com",
    patToken: "pat-token",
    fetch: async (input, init) => {
      const req = new Request(input, init);
      seen.push({ method: req.method, url: req.url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (req.method === "DELETE") return new Response(null, { status: 204 });
      return jsonResponse(quota);
    },
  });
  const put = await client.putTeamQuota("risk", { maxSandboxes: 3, maxCPU: 4 });
  assert.deepEqual(put, {
    team: "risk", maxSandboxes: 3, maxCPU: 4, generation: 1, createdAt: "c", updatedAt: "u",
    usage: { sandboxes: 2, cpu: 1.5, memoryMB: 1024 },
  });
  assert.deepEqual(seen[0], { method: "PUT", url: "https://api.example.com/v1/teams/risk/quota", body: { max_sandboxes: 3, max_cpu: 4 } });
  assert.equal((await client.getTeamQuota("risk")).usage?.sandboxes, 2);
  assert.equal(seen[1].method, "GET");
  await client.deleteTeamQuota("risk");
  assert.deepEqual({ method: seen[2].method, url: seen[2].url }, { method: "DELETE", url: "https://api.example.com/v1/teams/risk/quota" });
});
