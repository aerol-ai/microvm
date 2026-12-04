import assert from "node:assert/strict";
import test from "node:test";

import {
  type CreateOptions,
  MicroVMApiError,
  MicroVMConfidentialUnavailableError,
  MicroVMConfidentialUnsupportedError,
  MicroVMConflictError,
} from "./index.js";
import { MicroVM } from "./MicroVM.js";

const DIGEST_IMAGE = "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const sandboxBody = (extra: Record<string, unknown> = {}) => ({
  id: "sb-conf",
  image: DIGEST_IMAGE,
  status: "started",
  cpu: 1,
  memory_mb: 512,
  disk_gb: 10,
  os_user: "root",
  network_block_all: false,
  toolbox_enabled: true,
  exposed_ports: [],
  created_at: "2026-12-04T10:00:00Z",
  updated_at: "2026-12-04T10:00:00Z",
  last_active_at: "2026-12-04T10:00:00Z",
  runtime: "firecracker-nitro",
  ...extra,
});

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/**
 * A fake server: GET /v1/confidential answers `info`, POST /v1/sandboxes
 * answers `create`, DELETE /v1/sandboxes/{id} answers `del`.
 */
function fakeServer(
  info: () => Response,
  create: (body: Record<string, unknown>) => Response = () => jsonResponse(201, sandboxBody({ confidential: { profile: "sealed" } })),
  del: () => Response = () => new Response(null, { status: 204 }),
) {
  const seen: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [];
  const fetchFn = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    const text = await request.text();
    const body = text === "" ? undefined : (JSON.parse(text) as Record<string, unknown>);
    seen.push({ method: request.method, path, body });
    if (request.method === "GET" && path === "/v1/confidential") return info();
    if (request.method === "POST" && path === "/v1/sandboxes") return create(body ?? {});
    if (request.method === "DELETE" && path.startsWith("/v1/sandboxes/")) return del();
    return jsonResponse(404, { error: "unexpected" });
  };
  return { seen, fetchFn };
}

test("confidentialInfo reads GET /v1/confidential", async () => {
  for (const [reply, want] of [
    [{ available: true, profiles: ["open", "sealed"] }, { available: true, profiles: ["open", "sealed"] }],
    [{ available: false, profiles: null }, { available: false, profiles: [] }],
    [{}, { available: false, profiles: [] }],
  ] as const) {
    const { seen, fetchFn } = fakeServer(() => jsonResponse(200, reply));
    const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
    assert.deepEqual(await sdk.confidentialInfo(), want);
    assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), ["GET /v1/confidential"]);
  }
});

test("a confidential create checks the server once, sends the option, and reads sandbox.confidential", async () => {
  const { seen, fetchFn } = fakeServer(() => jsonResponse(200, { available: true, profiles: ["sealed"] }));
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });

  await sdk.create({ image: "alpine" });
  const options = { image: DIGEST_IMAGE, confidential: { profile: "sealed" as const } };
  const sandbox = await sdk.create(options);
  await sdk.create({ image: DIGEST_IMAGE, runtime: "firecracker-nitro", confidential: {} });

  assert.deepEqual(sandbox.confidential, { profile: "sealed" });
  assert.equal("runtime" in options, false, "the caller's options are not changed");
  assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), [
    "POST /v1/sandboxes",
    "GET /v1/confidential",
    "POST /v1/sandboxes",
    "POST /v1/sandboxes",
  ]);
  assert.equal(seen[0]?.body?.confidential, undefined);
  assert.equal(seen[0]?.body?.runtime, undefined);
  assert.deepEqual(seen[2]?.body?.confidential, { profile: "sealed" });
  assert.equal(seen[2]?.body?.runtime, "firecracker-nitro");
  assert.deepEqual(seen[3]?.body?.confidential, {});
});

test("a confidential create on an old server is not sent", async () => {
  const { seen, fetchFn } = fakeServer(() => jsonResponse(404, { error: "404 page not found" }));
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
  for (let i = 0; i < 2; i++) {
    await assert.rejects(sdk.create({ image: DIGEST_IMAGE, confidential: {} }), (err: unknown) => {
      assert.ok(err instanceof MicroVMConfidentialUnsupportedError);
      assert.match((err as Error).message, /does not support confidential sandboxes/);
      return true;
    });
  }
  // A "no" is not kept, so each call asks; nothing was created.
  assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), ["GET /v1/confidential", "GET /v1/confidential"]);
});

test("a confidential option that is not an object is refused before any call", async () => {
  const { seen, fetchFn } = fakeServer(() => jsonResponse(200, { available: true, profiles: ["sealed"] }));
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
  for (const value of [true, false, "sealed", ["sealed"], 1]) {
    const options = { image: DIGEST_IMAGE, confidential: value } as unknown as CreateOptions;
    await assert.rejects(sdk.create(options), (err: unknown) => {
      assert.ok(err instanceof TypeError, String(value));
      assert.match((err as Error).message, /confidential must be an object/);
      return true;
    });
    await assert.rejects(sdk.getOrCreate("named", options), TypeError);
  }
  assert.equal(seen.length, 0, "nothing was sent");
  // null is the option left out: a plain create, no check.
  await sdk.create({ image: "alpine", confidential: null } as unknown as CreateOptions);
  assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), ["POST /v1/sandboxes"]);
});

test("a failed support check is thrown as it is", async () => {
  const { seen, fetchFn } = fakeServer(() => jsonResponse(403, { error: "forbidden" }));
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
  await assert.rejects(sdk.create({ image: DIGEST_IMAGE, confidential: {} }), (err: unknown) => {
    assert.ok(err instanceof MicroVMApiError);
    assert.equal((err as MicroVMApiError).status, 403);
    return true;
  });
  assert.equal(seen.length, 1);
});

test("409 confidential_unavailable is a typed error and still a conflict", async () => {
  const message = 'confidential_unavailable: no node runs confidential sandboxes with the "open" profile';
  const { fetchFn } = fakeServer(
    () => jsonResponse(200, { available: true, profiles: ["sealed"] }),
    () => jsonResponse(409, { error: message, code: "confidential_unavailable" }),
  );
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
  await assert.rejects(sdk.create({ image: DIGEST_IMAGE, confidential: { profile: "open" } }), (err: unknown) => {
    assert.ok(err instanceof MicroVMConfidentialUnavailableError);
    assert.ok(err instanceof MicroVMConflictError);
    assert.equal((err as MicroVMApiError).code, "confidential_unavailable");
    assert.equal((err as Error).message, message);
    return true;
  });
  // Another 409 stays a plain conflict.
  const other = fakeServer(
    () => jsonResponse(200, { available: true, profiles: ["sealed"] }),
    () => jsonResponse(409, { error: "refused", code: "confidential_refused" }),
  );
  const sdk2 = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: other.fetchFn });
  await assert.rejects(sdk2.create({ image: DIGEST_IMAGE, confidential: {} }), (err: unknown) => {
    assert.ok(err instanceof MicroVMConflictError);
    assert.ok(!(err instanceof MicroVMConfidentialUnavailableError));
    return true;
  });
});

// Behind a load balancer the check can reach an upgraded server while the
// create reaches an older one that drops the option. A sandbox that comes
// back without confidential, or with another profile, is deleted and the
// create fails with the unsupported error naming it.
test("a confidential create that comes back ordinary is deleted and refused", async () => {
  const ok = () => jsonResponse(200, { available: true, profiles: ["sealed"] });
  const cases = [
    { name: "present", profile: "sealed", reply: { confidential: { profile: "sealed" } }, want: undefined },
    { name: "present, any profile", profile: undefined, reply: { confidential: { profile: "open" } }, want: undefined },
    { name: "missing", profile: undefined, reply: {}, want: /sandbox sb-conf came back without confidential.*It was deleted\./ },
    {
      name: "other profile",
      profile: "sealed",
      reply: { confidential: { profile: "open" } },
      want: /sandbox sb-conf came back with profile "open", not "sealed".*It was deleted\./,
    },
  ] as const;
  for (const c of cases) {
    const { seen, fetchFn } = fakeServer(ok, () => jsonResponse(201, sandboxBody(c.reply)));
    const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
    const create = sdk.create({ image: DIGEST_IMAGE, confidential: c.profile ? { profile: c.profile } : {} });
    if (c.want === undefined) {
      assert.equal((await create).id, "sb-conf", c.name);
      assert.ok(!seen.some((r) => r.method === "DELETE"), c.name);
      continue;
    }
    await assert.rejects(create, (err: unknown) => {
      assert.ok(err instanceof MicroVMConfidentialUnsupportedError, c.name);
      assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "sb-conf");
      assert.match((err as Error).message, c.want);
      assert.equal((err as Error).cause, undefined);
      return true;
    });
    assert.deepEqual(seen.at(-1), { method: "DELETE", path: "/v1/sandboxes/sb-conf", body: undefined }, c.name);
  }
});

test("a failed delete of an ordinary sandbox is still refused and names the sandbox", async () => {
  const { seen, fetchFn } = fakeServer(
    () => jsonResponse(200, { available: true, profiles: ["sealed"] }),
    () => jsonResponse(201, sandboxBody()),
    () => jsonResponse(500, { error: "disk on fire" }),
  );
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn, retry: { maxRetries: 0 } });
  await assert.rejects(sdk.create({ image: DIGEST_IMAGE, confidential: {} }), (err: unknown) => {
    assert.ok(err instanceof MicroVMConfidentialUnsupportedError);
    assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "sb-conf");
    assert.match((err as Error).message, /sandbox sb-conf came back without confidential.*Deleting it failed \(.*disk on fire.*\); delete it yourself\./);
    assert.ok((err as Error).cause instanceof MicroVMApiError);
    return true;
  });
  assert.equal(seen.filter((r) => r.method === "DELETE").length, 1);

  // A 404 on the delete means it is gone: that counts as deleted.
  const gone = fakeServer(
    () => jsonResponse(200, { available: true, profiles: ["sealed"] }),
    () => jsonResponse(201, sandboxBody()),
    () => jsonResponse(404, { error: "not found" }),
  );
  const sdk2 = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: gone.fetchFn });
  await assert.rejects(sdk2.create({ image: DIGEST_IMAGE, confidential: {} }), /It was deleted\./);
});
