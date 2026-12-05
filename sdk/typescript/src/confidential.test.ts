import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import test from "node:test";

import {
  type CreateOptions,
  Image,
  MicroVMApiError,
  MicroVMConfidentialUnavailableError,
  MicroVMConfidentialUnsupportedError,
  MicroVMConflictError,
  MicroVMSealedEnvError,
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
    [{ available: true, profiles: ["open", "sealed"] }, { available: true, profiles: ["open", "sealed"], owner: "" }],
    [{ available: false, profiles: null }, { available: false, profiles: [], owner: "" }],
    [{}, { available: false, profiles: [], owner: "" }],
    [
      { available: true, profiles: ["sealed"], env_key: { key_arn: "arn:k", public_key: "MFkw", alg: "aerolvm-envbox/1" }, owner: "team:acme" },
      { available: true, profiles: ["sealed"], envKey: { keyArn: "arn:k", publicKey: "MFkw", alg: "aerolvm-envbox/1" }, owner: "team:acme" },
    ],
    [{ available: true, profiles: ["sealed"], env_key: null, owner: "" }, { available: true, profiles: ["sealed"], owner: "" }],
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

// Sealed env (confidential.env): the SDK seals the env to the caller's env
// key inside create and sends only the box. envbox.test.ts opens the boxes;
// these tests cover the create flow around the seal.

// pkg/envbox/testdata/vectors.json's test env key.
const ENV_KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==";
const KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
// Neither may show up in an error text: a value can be a secret.
const CANARY_NAME = "CANARY_SECRET_NAME";
const CANARY_VALUE = "canary-secret-value-7f3a";
const CANARY_ENV = { [CANARY_NAME]: CANARY_VALUE };

const sealedInfo = (extra: Record<string, unknown> = {}) =>
  jsonResponse(200, {
    available: true,
    profiles: ["sealed"],
    env_key: { key_arn: KEY_ARN, public_key: ENV_KEY, alg: "aerolvm-envbox/1" },
    owner: "team:acme",
    ...extra,
  });

function digestOf(body: string): string {
  const box = Buffer.from((JSON.parse(body) as { confidential: { sealed_env: string } }).confidential.sealed_env, "base64");
  return `sha256:${createHash("sha256").update(box).digest("hex")}`;
}

/**
 * A fake server that keeps each request's raw body and Idempotency-Key.
 * `create` gets the body text and the attempt number (from 1); by default
 * it answers a sandbox that got the box it was sent. A name lookup finds
 * nothing, so getOrCreate creates.
 */
function sealedServer(info: () => Response = () => sealedInfo(), create?: (text: string, attempt: number) => Response) {
  const seen: Array<{ method: string; path: string; text: string; key: string }> = [];
  let posts = 0;
  const fetchFn = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    const text = await request.text();
    seen.push({ method: request.method, path, text, key: request.headers.get("idempotency-key") ?? "" });
    if (request.method === "GET" && path === "/v1/confidential") return info();
    if (request.method === "GET" && path === "/v1/sandboxes") return jsonResponse(200, []);
    if (request.method === "POST" && path === "/v1/images/build") return jsonResponse(200, { image: "aerolvm-build:0123abcd" });
    if (request.method === "POST" && path === "/v1/sandboxes") {
      posts++;
      if (create) return create(text, posts);
      const sealed = (JSON.parse(text) as { confidential?: { sealed_env?: string } }).confidential?.sealed_env;
      return jsonResponse(201, sandboxBody({ confidential: sealed ? { profile: "sealed", sealed_env: true, env_digest: digestOf(text) } : { profile: "sealed" } }));
    }
    if (request.method === "DELETE" && path.startsWith("/v1/sandboxes/")) return new Response(null, { status: 204 });
    return jsonResponse(404, { error: "unexpected" });
  };
  const sdk = new MicroVM({
    patToken: "avm_tenant",
    apiUrl: "https://api.example.com",
    fetch: fetchFn,
    retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 1 },
  });
  return { seen, sdk };
}

function assertNoCanary(err: unknown): void {
  const text = `${(err as Error).message} ${String((err as Error).cause ?? "")}`;
  assert.ok(!text.includes(CANARY_NAME) && !text.includes(CANARY_VALUE), `an env name or value in: ${text}`);
}

test("a sealed create asks the server each time, seals, and sends no plain env", async () => {
  const { seen, sdk } = sealedServer();
  const options: CreateOptions = { image: DIGEST_IMAGE, confidential: { env: { ...CANARY_ENV, MODE: "prod" }, envKey: ENV_KEY } };
  const before = JSON.stringify(options);
  const first = await sdk.create(options);
  await sdk.create(options);
  assert.equal(JSON.stringify(options), before, "the caller's options are not changed");
  assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), [
    "GET /v1/confidential",
    "POST /v1/sandboxes",
    "GET /v1/confidential",
    "POST /v1/sandboxes",
  ]);
  const bodies = [seen[1], seen[3]].map((r) => JSON.parse(r.text) as Record<string, unknown>);
  for (const [i, body] of bodies.entries()) {
    assert.ok(!seen[1 + 2 * i].text.includes(CANARY_NAME) && !seen[1 + 2 * i].text.includes(CANARY_VALUE));
    assert.equal(body.env, undefined);
    assert.equal(body.runtime, "firecracker-nitro");
    assert.deepEqual(Object.keys(body.confidential as object).sort(), ["profile", "sealed_env"]);
    assert.equal((body.confidential as { profile: string }).profile, "sealed");
  }
  // A new one-time key and nonce on each call.
  assert.notEqual((bodies[0].confidential as { sealed_env: string }).sealed_env, (bodies[1].confidential as { sealed_env: string }).sealed_env);
  assert.notEqual(seen[1].key, seen[3].key);
  assert.deepEqual(first.confidential, { profile: "sealed", sealedEnv: true, envDigest: digestOf(seen[1].text) });

  // A confidential create without env is as before: the support check is
  // kept, and only the profile goes on the wire.
  await sdk.create({ image: DIGEST_IMAGE, confidential: { profile: "sealed" } });
  assert.deepEqual(seen.at(-1)?.path, "/v1/sandboxes");
  assert.deepEqual((JSON.parse(seen.at(-1)?.text ?? "{}") as Record<string, unknown>).confidential, { profile: "sealed" });
  assert.equal(seen.length, 5);
});

test("a sealed create the SDK can refuse alone sends nothing", async () => {
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ format: "der", type: "spki" });
  const cases: Array<{ name: string; options: CreateOptions; want: string }> = [
    {
      name: "env without envKey",
      options: { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV } },
      want: "sealed env: confidential.env needs confidential.envKey: the env key's public key, as aws kms get-public-key prints it",
    },
    {
      name: "envKey without env",
      options: { image: DIGEST_IMAGE, confidential: { envKey: ENV_KEY } },
      want: "sealed env: confidential.envKey without confidential.env: there is no env to seal",
    },
    { name: "an empty env", options: { image: DIGEST_IMAGE, confidential: { env: {}, envKey: ENV_KEY } }, want: "sealed env: an env of 0 names, not 1 to 1024" },
    {
      name: "the open profile",
      options: { image: DIGEST_IMAGE, confidential: { profile: "open", env: CANARY_ENV, envKey: ENV_KEY } },
      want: 'sealed env: a sealed env needs the "sealed" profile: with "open" the host can run commands in the guest and read the program\'s env',
    },
    {
      name: "plain env too",
      options: { image: DIGEST_IMAGE, env: { OTHER: "x" }, confidential: { env: CANARY_ENV, envKey: ENV_KEY } },
      want: "sealed env: plain env on a confidential create would reach the host in the clear; put it in confidential.env, which the SDK seals",
    },
    {
      name: "an image by tag",
      options: { image: "python:3.12", confidential: { env: CANARY_ENV, envKey: ENV_KEY } },
      want: "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it",
    },
    {
      name: "a bad key",
      options: { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: "bm90IGEga2V5" } },
      want: "sealed env: the env key: not a SubjectPublicKeyInfo",
    },
    {
      name: "a P-384 key",
      options: { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: p384 } },
      want: "sealed env: the env key: not a P-256 key (ECC_NIST_P256)",
    },
    {
      name: "a reserved name",
      options: { image: DIGEST_IMAGE, confidential: { env: { SB_CANARY_SECRET_NAME: CANARY_VALUE }, envKey: ENV_KEY } },
      want: "sealed env: names that start with SB_ or AEROLVM_ are AerolVM's own",
    },
    {
      name: "a NUL in a value",
      options: { image: DIGEST_IMAGE, confidential: { env: { [CANARY_NAME]: `${CANARY_VALUE}\0` }, envKey: ENV_KEY } },
      want: "sealed env: a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte",
    },
    {
      name: "env that is not an object",
      options: { image: DIGEST_IMAGE, confidential: { env: CANARY_VALUE as unknown as Record<string, string>, envKey: ENV_KEY } },
      want: "sealed env: confidential.env must be an object",
    },
    {
      name: "an envKey that is neither text nor bytes",
      options: { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: 7 as unknown as string } },
      want: "sealed env: confidential.envKey must be a string or a Uint8Array",
    },
  ];
  for (const c of cases) {
    const { seen, sdk } = sealedServer();
    for (const call of [() => sdk.create(c.options), () => sdk.getOrCreate("named", c.options)]) {
      await assert.rejects(call(), (err: unknown) => {
        assert.ok(err instanceof MicroVMSealedEnvError, `${c.name}: ${String(err)}`);
        assert.equal((err as Error).name, "MicroVMSealedEnvError");
        assert.ok((err as Error).message.startsWith(c.want), `${c.name}: ${(err as Error).message}`);
        assertNoCanary(err);
        return true;
      });
    }
    assert.equal(seen.length, 0, `${c.name}: nothing was sent`);
  }
});

test("the server's answer stops a sealed create before the create is sent", async () => {
  const other = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ format: "der", type: "spki" }).toString("base64");
  const options: CreateOptions = { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: ENV_KEY } };
  const cases: Array<{ name: string; info: () => Response; check: (err: unknown) => void }> = [
    {
      name: "an old server",
      info: () => jsonResponse(404, { error: "404 page not found" }),
      check: (err) => {
        assert.ok(err instanceof MicroVMConfidentialUnsupportedError);
        assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "");
      },
    },
    {
      name: "no env key",
      info: () => jsonResponse(200, { available: true, profiles: ["sealed"], owner: "team:acme" }),
      check: (err) => {
        assert.ok(err instanceof MicroVMConfidentialUnavailableError);
        assert.equal((err as MicroVMApiError).status, 409);
        assert.equal((err as MicroVMApiError).code, "confidential_unavailable");
        assert.equal((err as Error).message, "no node opens a sealed env now: GET /v1/confidential names no env key");
      },
    },
    {
      name: "another key",
      info: () => sealedInfo({ env_key: { key_arn: KEY_ARN, public_key: other, alg: "aerolvm-envbox/1" } }),
      check: (err) => {
        assert.ok(err instanceof MicroVMSealedEnvError);
        assert.equal(
          (err as Error).message,
          `sealed env: the server's env key (${KEY_ARN}) is not the key in confidential.envKey: seal with the public key of the key the server names, or fix the server's settings`,
        );
      },
    },
    {
      name: "another format",
      info: () => sealedInfo({ env_key: { key_arn: KEY_ARN, public_key: ENV_KEY, alg: "aerolvm-envbox/2" } }),
      check: (err) => {
        assert.ok(err instanceof MicroVMSealedEnvError);
        assert.equal((err as Error).message, "sealed env: the server's env key is for aerolvm-envbox/2; this SDK seals aerolvm-envbox/1 only: upgrade the SDK");
      },
    },
    {
      name: "an owner the guest cannot measure",
      info: () => sealedInfo({ owner: "team acme" }),
      check: (err) => {
        assert.ok(err instanceof MicroVMSealedEnvError);
        assert.match((err as Error).message, /^sealed env: the owner is longer than 256 characters, or not printable ASCII without spaces$/);
      },
    },
  ];
  for (const c of cases) {
    const { seen, sdk } = sealedServer(c.info);
    await assert.rejects(sdk.create(options), (err: unknown) => {
      c.check(err);
      assertNoCanary(err);
      return true;
    });
    assert.deepEqual(seen.map((r) => `${r.method} ${r.path}`), ["GET /v1/confidential"], c.name);
  }
});

// A build always answers with a tag, never a digest, so a fluent Image
// could only be built and then thrown away. Even one built on a digest
// base comes back as a tag.
test("a fluent Image with a sealed env is refused before its build: no build, no create", async () => {
  for (const image of [Image.base("python:3.12"), Image.base(DIGEST_IMAGE)]) {
    const { seen, sdk } = sealedServer();
    const options: CreateOptions = { image, confidential: { env: CANARY_ENV, envKey: ENV_KEY } };
    for (const call of [() => sdk.create(options), () => sdk.getOrCreate("named", options)]) {
      await assert.rejects(call(), (err: unknown) => {
        assert.ok(err instanceof MicroVMSealedEnvError);
        assert.equal((err as Error).message, "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it");
        assertNoCanary(err);
        return true;
      });
    }
    assert.deepEqual(seen, [], "nothing was sent: no build, no support check, no create");
  }
});

test("an automatic retry of a sealed create resends the same bytes and key", async () => {
  for (const idempotencyKey of [undefined, "my-key-1"]) {
    const { seen, sdk } = sealedServer(undefined, (text, attempt) =>
      attempt === 1
        ? jsonResponse(503, { error: "overloaded", code: "overloaded" })
        : jsonResponse(201, sandboxBody({ confidential: { profile: "sealed", sealed_env: true, env_digest: digestOf(text) } })),
    );
    const sandbox = await sdk.create({ image: DIGEST_IMAGE, idempotencyKey, confidential: { env: CANARY_ENV, envKey: ENV_KEY } });
    assert.equal(sandbox.id, "sb-conf");
    const posts = seen.filter((r) => r.method === "POST");
    assert.equal(posts.length, 2);
    assert.equal(posts[1].text, posts[0].text, "the same body bytes");
    assert.ok(posts[0].key !== "");
    assert.equal(posts[1].key, posts[0].key, "the same Idempotency-Key");
    if (idempotencyKey) assert.equal(posts[0].key, idempotencyKey);
    assert.equal(seen.filter((r) => r.method === "GET").length, 1, "sealed once, asked once");
  }
});

// Each way a sealed create's answer can miss the box. The reason is followed
// by ": " in the message, so "without its sealed env" does not also match
// the digest case.
const SEALED_MISMATCHES: Array<{ name: string; reply: (text: string) => Record<string, unknown> | undefined; want: RegExp }> = [
  { name: "sealed_env absent", reply: () => ({ profile: "sealed" }), want: /sandbox sb-conf came back without its sealed env: / },
  { name: "sealed_env false", reply: () => ({ profile: "sealed", sealed_env: false }), want: /sandbox sb-conf came back without its sealed env: / },
  // A server that keeps the box always names its digest.
  { name: "the box, no digest", reply: () => ({ profile: "sealed", sealed_env: true }), want: /sandbox sb-conf came back without its sealed env's digest: / },
  {
    name: "another digest",
    reply: () => ({ profile: "sealed", sealed_env: true, env_digest: `sha256:${"0".repeat(64)}` }),
    want: /sandbox sb-conf came back with another sealed env: /,
  },
  { name: "the open profile", reply: (text) => ({ profile: "open", sealed_env: true, env_digest: digestOf(text) }), want: /came back with profile "open", not "sealed"/ },
  { name: "no confidential", reply: () => undefined, want: /came back without confidential/ },
];

const replyWith = (reply: (text: string) => Record<string, unknown> | undefined) => (text: string) => {
  const confidential = reply(text);
  return jsonResponse(201, sandboxBody(confidential ? { confidential } : {}));
};

test("a sealed create that comes back without its box, its digest, or with another box is deleted and refused", async () => {
  // The answer a server that kept the box gives passes.
  const good = sealedServer();
  const sandbox = await good.sdk.create({ image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: ENV_KEY } });
  assert.deepEqual(sandbox.confidential, { profile: "sealed", sealedEnv: true, envDigest: digestOf(good.seen[1].text) });
  assert.ok(!good.seen.some((r) => r.method === "DELETE"));

  // getOrCreate's create gets a key the SDK made too, so the same rule holds.
  for (const c of SEALED_MISMATCHES) {
    for (const call of ["create", "getOrCreate"] as const) {
      const { seen, sdk } = sealedServer(undefined, replyWith(c.reply));
      const options: CreateOptions = { image: DIGEST_IMAGE, confidential: { env: CANARY_ENV, envKey: ENV_KEY } };
      await assert.rejects(call === "create" ? sdk.create(options) : sdk.getOrCreate("named", options), (err: unknown) => {
        assert.ok(err instanceof MicroVMConfidentialUnsupportedError, `${c.name} (${call})`);
        assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "sb-conf");
        assert.match((err as Error).message, c.want);
        assert.match((err as Error).message, /It was deleted\.$/);
        assertNoCanary(err);
        return true;
      });
      assert.deepEqual(`${seen.at(-1)?.method} ${seen.at(-1)?.path}`, "DELETE /v1/sandboxes/sb-conf", `${c.name} (${call})`);
    }
  }
});

// The answer does not say whether the server made the sandbox or replayed
// one an earlier call made under the same key. Only a key the SDK made
// proves the sandbox is this call's; under the caller's own key, deleting
// it could delete a sandbox the caller still uses.
test("under the caller's own idempotencyKey a mismatching sandbox is refused, named, and not deleted", async () => {
  const notDeleted =
    /It was not deleted: this create used your own idempotency key, so an earlier call may have made it; check it, and delete it if it should not run\.$/;
  for (const c of SEALED_MISMATCHES) {
    for (const call of ["create", "getOrCreate"] as const) {
      const { seen, sdk } = sealedServer(undefined, replyWith(c.reply));
      const options: CreateOptions = { image: DIGEST_IMAGE, idempotencyKey: "my-key-1", confidential: { env: CANARY_ENV, envKey: ENV_KEY } };
      await assert.rejects(call === "create" ? sdk.create(options) : sdk.getOrCreate("named", options), (err: unknown) => {
        assert.ok(err instanceof MicroVMConfidentialUnsupportedError, `${c.name} (${call})`);
        assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "sb-conf");
        assert.match((err as Error).message, c.want);
        assert.match((err as Error).message, notDeleted);
        assert.equal((err as Error).cause, undefined);
        assertNoCanary(err);
        return true;
      });
      assert.equal(seen.find((r) => r.method === "POST" && r.path === "/v1/sandboxes")?.key, "my-key-1", `${c.name} (${call})`);
      assert.ok(!seen.some((r) => r.method === "DELETE"), `${c.name} (${call}): no DELETE`);
    }
  }

  // A confidential create without a sealed env follows the same rule.
  const { seen, fetchFn } = fakeServer(
    () => jsonResponse(200, { available: true, profiles: ["sealed"] }),
    () => jsonResponse(201, sandboxBody()),
  );
  const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
  await assert.rejects(sdk.create({ image: DIGEST_IMAGE, idempotencyKey: "my-key-2", confidential: {} }), (err: unknown) => {
    assert.ok(err instanceof MicroVMConfidentialUnsupportedError);
    assert.equal((err as MicroVMConfidentialUnsupportedError).sandboxID, "sb-conf");
    assert.match((err as Error).message, /sandbox sb-conf came back without confidential: /);
    assert.match((err as Error).message, notDeleted);
    return true;
  });
  assert.ok(!seen.some((r) => r.method === "DELETE"), "no DELETE");
});
