import assert from "node:assert/strict";
import { createDecipheriv, createECDH, createHash, generateKeyPairSync, hkdfSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { MicroVMSealedEnvError } from "../errors.js";
import { MicroVM } from "../MicroVM.js";
import {
  COMMAND_IMAGE,
  ENVBOX_VERSION,
  type EnvBoxHeader,
  commandEncoding,
  commandText,
  encodeEnv,
  encodeHeader,
  envBoxKey,
  envDigest,
  envKeyDER,
  imageDigest,
  parsePublicKey,
  sealEnv,
  sealWith,
} from "./envbox.js";

// The fixtures live in the Go tree. Tests run from dist-test/, so the repo
// root is found from this file, not from the working directory.
function repoRoot(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    if (existsSync(join(dir, "pkg", "envbox", "testdata", "vectors.json"))) return dir;
    const parent = dirname(dir);
    if (parent === dir) throw new Error("the repo root (pkg/envbox/testdata) is not above this test");
    dir = parent;
  }
}

const ROOT = repoRoot();

function readJSON<T>(rel: string): T {
  return JSON.parse(readFileSync(join(ROOT, rel), "utf8")) as T;
}

interface VectorCase {
  name: string;
  ephemeral_private_key: string;
  ephemeral_public_key: string;
  nonce: string;
  key_arn: string;
  image: string;
  profile: string;
  owner: string;
  command: string;
  argv?: string[];
  env: Record<string, string>;
  plaintext: string;
  header: string;
  shared_secret: string;
  aes_key: string;
  box: string;
  digest: string;
}

interface Vectors {
  env_key_private_key: string;
  env_key_public_key: string;
  cases: VectorCase[];
  refused_envs?: Array<{ name: string; env: Record<string, string>; want: string }>;
  refused_keys?: Array<{ name: string; key: string; want_any: string[] }>;
}

const vectors = readJSON<Vectors>("pkg/envbox/testdata/vectors.json");
const goVectors = readJSON<Vectors>("pkg/envbox/testdata/go_vectors.json");
const ENV_KEY_DER = Buffer.from(vectors.env_key_public_key, "base64");
const ENV_KEY_PRIVATE = Buffer.from(vectors.env_key_private_key, "hex");
const KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
const DIGEST = "sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac";

function headerOf(c: { key_arn: string; image: string; profile: string; owner: string; command: string }): EnvBoxHeader {
  return { keyArn: c.key_arn, image: c.image, profile: c.profile, owner: c.owner, command: c.command };
}

/**
 * The test opener: what the guest does with the Z KMS gives it, here from
 * the env key's private half. It reads the header, runs ECDH with the
 * one-time key the header names, derives the key and opens the box with
 * the header as additional data.
 */
function openBox(box: Buffer): { header: EnvBoxHeader; ephemeralKey: Buffer; env: Record<string, string> } {
  assert.equal(box.subarray(0, ENVBOX_VERSION.length).toString("utf8"), ENVBOX_VERSION);
  let at = ENVBOX_VERSION.length;
  const fields: Buffer[] = [];
  for (let i = 0; i < 6; i++) {
    const n = box.readUInt32BE(at);
    at += 4;
    assert.ok(at + n <= box.length, "the header is cut short");
    fields.push(box.subarray(at, at + n));
    at += n;
  }
  const headerBytes = box.subarray(0, at);
  const nonce = box.subarray(at, at + 12);
  const sealed = box.subarray(at + 12);
  const ephemeralKey = parsePublicKey(fields[1]);
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(ENV_KEY_PRIVATE);
  const z = ecdh.computeSecret(ephemeralKey.subarray(26));
  const info = Buffer.concat([Buffer.from(ENVBOX_VERSION), headerBytes]);
  // hkdfSync takes info up to 1024 bytes; a longer header (a long ARN)
  // uses the SDK's own KDF, which the vectors pin.
  const key = info.length <= 1024 ? Buffer.from(hkdfSync("sha256", z, Buffer.alloc(0), info, 32)) : envBoxKey(z, headerBytes);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(headerBytes);
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  const plain = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
  const text = fields.map((f) => f.toString("utf8"));
  return {
    header: { keyArn: text[0], image: text[2], profile: text[3], owner: text[4], command: text[5] },
    ephemeralKey,
    env: JSON.parse(plain.toString("utf8")) as Record<string, string>,
  };
}

function assertSealedEnvError(fn: () => unknown, want: string | string[], what: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof MicroVMSealedEnvError, `${what}: ${String(err)}`);
    const message = (err as Error).message;
    assert.ok(message.startsWith("sealed env: "), `${what}: ${message}`);
    const wants = Array.isArray(want) ? want : [want];
    assert.ok(wants.some((w) => message.includes(w)), `${what}: ${message}, want one of ${JSON.stringify(wants)}`);
    return true;
  });
}

test("every vector's box, byte for byte: plaintext, header, key, box and digest", () => {
  const all = [...vectors.cases.map((c) => ["vectors.json", c] as const), ...goVectors.cases.map((c) => ["go_vectors.json", c] as const)];
  assert.ok(all.length >= 6);
  let longInfo = 0;
  for (const [file, c] of all) {
    const what = `${file}: ${c.name}`;
    const plain = encodeEnv(c.env);
    assert.equal(plain.toString("utf8"), c.plaintext, what);
    assert.deepEqual(plain, Buffer.from(c.plaintext, "utf8"), what);
    const header = encodeHeader(headerOf(c), Buffer.from(c.ephemeral_public_key, "base64"));
    assert.equal(header.toString("base64"), c.header, what);
    const z = Buffer.from(c.shared_secret, "hex");
    assert.equal(envBoxKey(z, header).toString("hex"), c.aes_key, what);
    // The KDF on HMAC agrees with Node's own HKDF where that takes the
    // info. Over 1024 bytes hkdfSync refuses it, which is why envBoxKey
    // is built on HMAC; go_vectors.json has a case for that.
    const info = Buffer.concat([Buffer.from(ENVBOX_VERSION), header]);
    if (info.length <= 1024) {
      assert.equal(Buffer.from(hkdfSync("sha256", z, Buffer.alloc(0), info, 32)).toString("hex"), c.aes_key, what);
    } else {
      longInfo++;
      assert.throws(() => hkdfSync("sha256", z, Buffer.alloc(0), info, 32), RangeError, what);
    }
    const box = sealWith(Buffer.from(c.ephemeral_private_key, "hex"), Buffer.from(c.nonce, "hex"), ENV_KEY_DER, headerOf(c), plain);
    assert.equal(box.toString("base64"), c.box, what);
    assert.equal(envDigest(box), c.digest, what);
    if (c.argv) assert.equal(commandText(c.argv), c.command, what);
    const opened = openBox(box);
    assert.deepEqual(opened.env, c.env, what);
    assert.deepEqual(opened.header, headerOf(c), what);
  }
  assert.ok(longInfo >= 1, "a vector whose HKDF info is over 1024 bytes");
});

test("every refused env in go_vectors.json is refused", () => {
  assert.ok((goVectors.refused_envs ?? []).length > 0);
  for (const r of goVectors.refused_envs ?? []) {
    assertSealedEnvError(() => encodeEnv(r.env), r.want, r.name);
  }
  const many: Record<string, string> = {};
  for (let i = 0; i < 1025; i++) many[`VAR_${i}`] = "v";
  assertSealedEnvError(() => encodeEnv(many), "an env of 1025 names, not 1 to 1024", "1025 names");
  delete many.VAR_0;
  assert.ok(encodeEnv(many).length > 0, "1024 names are fine");
  // A JS string can hold half a surrogate pair, which has no UTF-8 form.
  const halves: Array<Record<string, string>> = [{ A: "x\uD800" }, { A: "\uDC00y" }, { "\uDBFF": "v" }, { ["B\uDC00"]: "v" }];
  for (const env of halves) {
    assertSealedEnvError(() => encodeEnv(env), "a name or a value is not valid UTF-8", JSON.stringify(env));
  }
  assert.equal(encodeEnv({ A: "😀" }).toString("utf8"), '{"A":"😀"}');
  assertSealedEnvError(() => encodeEnv({ A: 1 } as unknown as Record<string, string>), "not a string", "a number value");
});

test("every refused env key in go_vectors.json is refused, as DER and as base64 text", () => {
  assert.ok((goVectors.refused_keys ?? []).length > 0);
  for (const r of goVectors.refused_keys ?? []) {
    assertSealedEnvError(() => parsePublicKey(Buffer.from(r.key, "base64")), r.want_any, `${r.name} (DER)`);
    assertSealedEnvError(() => envKeyDER(r.key), r.want_any, `${r.name} (base64)`);
    assertSealedEnvError(() => sealEnv(Buffer.from(r.key, "base64"), headerOf(vectors.cases[0]), Buffer.from("{}")), r.want_any, `${r.name} (seal)`);
  }
});

test("the env key is taken as DER bytes, PEM or base64 text, and nothing looser", () => {
  const b64 = vectors.env_key_public_key;
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.slice(0, 64)}\n${b64.slice(64)}\n-----END PUBLIC KEY-----\n`;
  const forms: Array<[string, string | Uint8Array]> = [
    ["base64", b64],
    ["base64 with a newline", `${b64}\n`],
    ["base64 split over lines", `${b64.slice(0, 40)}\n${b64.slice(40)}`],
    ["PEM", pem],
    ["PEM with CRLF", pem.replace(/\n/g, "\r\n")],
    ["PEM as bytes", Buffer.from(pem)],
    ["DER Buffer", Buffer.from(ENV_KEY_DER)],
    ["DER Uint8Array", new Uint8Array(ENV_KEY_DER)],
    ["base64 as bytes", new TextEncoder().encode(b64)],
  ];
  for (const [what, input] of forms) {
    assert.deepEqual(envKeyDER(input), ENV_KEY_DER, what);
  }
  const notSPKI = "the env key: not a SubjectPublicKeyInfo";
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ format: "der", type: "spki" });
  const refused: Array<[string, string | Uint8Array, string]> = [
    ["empty", "", notSPKI],
    ["URL-safe base64 characters", `${b64.slice(0, 8)}-_${b64.slice(10)}`, notSPKI],
    ["base64 without its padding", b64.replace(/=+$/, ""), notSPKI],
    ["base64 with a stray character", `${b64.slice(0, 10)}!${b64.slice(10)}`, notSPKI],
    ["another PEM label", pem.replace(/PUBLIC KEY/g, "EC PUBLIC KEY"), notSPKI],
    ["PEM without its end", pem.replace("-----END PUBLIC KEY-----", ""), notSPKI],
    ["P-384 DER", p384, "not a P-256 key (ECC_NIST_P256)"],
    ["P-384 base64", p384.toString("base64"), "not a P-256 key (ECC_NIST_P256)"],
  ];
  for (const [what, input, want] of refused) {
    assertSealedEnvError(() => envKeyDER(input), want, what);
  }
});

test("pkg/confidential command vectors", () => {
  const file = readJSON<{ vectors: Array<{ name: string; argv: string[]; cmd: string; encoding_hex?: string }> }>(
    "pkg/confidential/testdata/command_vectors.json",
  );
  assert.ok(file.vectors.length > 0);
  for (const v of file.vectors) {
    assert.equal(commandText(v.argv), v.cmd, v.name);
    if (v.encoding_hex) assert.equal(commandEncoding(v.argv).toString("hex"), v.encoding_hex, v.name);
  }
  assert.equal(commandText(undefined), COMMAND_IMAGE);
});

test("a header the guest would refuse is refused before sealing", () => {
  const base = headerOf(vectors.cases[0]);
  const plain = encodeEnv({ A: "b" });
  const cases: Array<[string, Partial<EnvBoxHeader>, string]> = [
    ["no ARN", { keyArn: "" }, "the env key's ARN is empty, too long or not plain text"],
    ["an ARN with a space", { keyArn: "arn:aws:kms key" }, "the env key's ARN is empty"],
    ["an ARN over 2048", { keyArn: "a".repeat(2049) }, "the env key's ARN is empty"],
    ["a tag for the image", { image: "latest" }, "the image is not named by its digest (sha256:<64 hex>)"],
    ["a short digest", { image: "sha256:abc" }, "the image is not named by its digest"],
    ["an upper-case profile", { profile: "Sealed" }, "the profile is not a profile name"],
    ["a long profile", { profile: "s".repeat(33) }, "the profile is not a profile name"],
    ["an owner with a space", { owner: "team acme" }, "the owner is longer than 256 characters, or not printable ASCII without spaces"],
    ["an owner over 256", { owner: "o".repeat(257) }, "the owner is longer than 256 characters"],
    ["a non-ASCII owner", { owner: "tëam" }, "not printable ASCII"],
    ["a bad command", { command: "sh -c x" }, 'the command is neither "image" nor a sha256 digest'],
  ];
  for (const [what, change, want] of cases) {
    assertSealedEnvError(() => sealEnv(ENV_KEY_DER, { ...base, ...change }, plain), want, what);
  }
  // The longest header the guest takes still seals and opens; its HKDF
  // info is over the 1024 bytes Node's hkdfSync allows.
  const longest = { ...base, keyArn: "a".repeat(2048), owner: "o".repeat(256), profile: "s".repeat(32) };
  const box = sealEnv(ENV_KEY_DER, longest, plain);
  assert.deepEqual(openBox(box).header, longest);
  assert.deepEqual(openBox(box).env, { A: "b" });
});

test("a box over 64 KiB is refused", () => {
  const header = headerOf(vectors.cases[0]);
  assertSealedEnvError(() => sealEnv(ENV_KEY_DER, header, encodeEnv({ BIG: "x".repeat(65536) })), "more than 65536", "one 64 KiB value");
  // Just under the limit seals.
  const fixed = sealEnv(ENV_KEY_DER, header, encodeEnv({ BIG: "" })).length;
  const room = 65536 - fixed;
  assert.equal(sealEnv(ENV_KEY_DER, header, encodeEnv({ BIG: "x".repeat(room) })).length, 65536);
  assertSealedEnvError(() => sealEnv(ENV_KEY_DER, header, encodeEnv({ BIG: "x".repeat(room + 1) })), "the sealed env is 65537 bytes, more than 65536", "one byte over");
});

test("each seal makes a new one-time key and nonce", () => {
  const header = headerOf(vectors.cases[0]);
  const plain = encodeEnv({ API_TOKEN: "canary-twice" });
  const a = sealEnv(ENV_KEY_DER, header, plain);
  const b = sealEnv(ENV_KEY_DER, header, plain);
  assert.notDeepEqual(a, b);
  const oa = openBox(a);
  const ob = openBox(b);
  assert.notDeepEqual(oa.ephemeralKey, ob.ephemeralKey);
  const nonceAt = encodeHeader(header, oa.ephemeralKey).length;
  assert.notDeepEqual(a.subarray(nonceAt, nonceAt + 12), b.subarray(nonceAt, nonceAt + 12));
  assert.deepEqual(oa.env, { API_TOKEN: "canary-twice" });
  assert.deepEqual(ob.env, { API_TOKEN: "canary-twice" });
});

test("imageDigest takes the part after the first @", () => {
  assert.equal(imageDigest(`registry.example.com/team/app@${DIGEST}`), DIGEST);
  assert.equal(imageDigest(`  app@${DIGEST}\n`), DIGEST);
  assert.equal(imageDigest("app:latest"), "");
  assert.equal(imageDigest("app@sha256:abc"), "");
  assert.equal(imageDigest(`app@${DIGEST.toUpperCase()}`), "");
  assert.equal(imageDigest(`a@b@${DIGEST}`), "");
});

// sealWith takes a fixed one-time key and nonce, which only a test may do.
// Without an "exports" map a user could deep-import it from dist/internal;
// with one, only the package root resolves. The test imports the package
// by its own name (Node's self-reference), so it needs `npm run build`.
test("the package exports its root only, so sealWith cannot be deep-imported", async () => {
  // Specifiers in variables, so tsc does not try to resolve them.
  const root = "@aerol-ai/aerolvm-sdk";
  const deep = `${root}/dist/internal/envbox.js`;
  const pkg = (await import(root)) as Record<string, unknown>;
  assert.equal(typeof pkg.MicroVM, "function");
  assert.equal(pkg.sealWith, undefined);
  await assert.rejects(import(deep), (err: unknown) => {
    assert.equal((err as { code?: string }).code, "ERR_PACKAGE_PATH_NOT_EXPORTED");
    return true;
  });
});

// Test B: the boxes the public create path sends open with the env key, and
// with ENVBOX_WRITE_SDK_BOXES=1 they are written for pkg/envbox
// TestSDKBoxes and the guest's init to open with Go.

const SDK = "typescript";
const SDK_BOXES = join(ROOT, "pkg", "envbox", "testdata", "sdk", `${SDK}.json`);
const IMAGE = `registry.example.com/team/app@${DIGEST}`;
const PEM =
  "-----BEGIN PUBLIC KEY-----\n" +
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYD\n" +
  "k12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==\n" +
  "-----END PUBLIC KEY-----\n";

const scenarios: Array<{
  name: string;
  owner: string;
  argv: string[] | undefined;
  profile: "sealed" | undefined;
  env: Record<string, string>;
  envKey: string;
}> = [
  {
    name: "the image's own command, a team's sandbox, the env key as base64 DER",
    owner: "team:acme",
    argv: undefined,
    profile: undefined,
    env: { API_TOKEN: `canary-sdk-${SDK}`, MODE: "prod" },
    envKey: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==",
  },
  {
    name: "a container_command, an operator's sandbox, the env key as PEM",
    owner: "",
    argv: ["/http-echo", "-text=awake", "-listen=:8080"],
    profile: "sealed",
    env: {
      DB_URL: "postgres://u:p@db/x?a=1&b=<2>",
      MULTI: 'line one\nline\ttwo "quoted" back\\slash',
      UNICODE: "café ☃ 😀",
      SEP: "a\u2028b",
      EMPTY: "",
    },
    envKey: PEM,
  },
];

interface SDKBoxes {
  comment: string;
  sdk: string;
  creates: Array<{ name: string; owner: string; key_arn: string; env: Record<string, string>; request: Record<string, unknown> }>;
}

function checkCreateBody(text: string, c: { name: string; owner: string; argv?: string[]; env: Record<string, string> }): Buffer {
  for (const [name, value] of Object.entries(c.env)) {
    if (value.length >= 6) assert.ok(!text.includes(value), `${c.name}: the body holds a value in the clear`);
    if (name.length >= 6) assert.ok(!text.includes(name), `${c.name}: the body holds a name in the clear`);
  }
  const body = JSON.parse(text) as { env?: Record<string, string>; image: string; runtime: string; confidential: Record<string, unknown> };
  assert.ok(body.env === undefined || Object.keys(body.env).length === 0, c.name);
  assert.deepEqual(Object.keys(body.confidential).sort(), ["profile", "sealed_env"], c.name);
  assert.equal(body.confidential.profile, "sealed", c.name);
  assert.equal(body.image, IMAGE, c.name);
  assert.equal(body.runtime, "firecracker-nitro", c.name);
  const box = Buffer.from(body.confidential.sealed_env as string, "base64");
  assert.equal(box.toString("base64"), body.confidential.sealed_env, `${c.name}: standard base64 with padding`);
  const opened = openBox(box);
  assert.deepEqual(opened.env, c.env, c.name);
  assert.deepEqual(opened.header, { keyArn: KEY_ARN, image: DIGEST, profile: "sealed", owner: c.owner, command: commandText(c.argv) }, c.name);
  return box;
}

test("the create path's boxes open with the env key (ENVBOX_WRITE_SDK_BOXES=1 writes them for pkg/envbox)", async () => {
  const creates: SDKBoxes["creates"] = [];
  for (const s of scenarios) {
    const posts: string[] = [];
    const fetchFn = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname;
      if (request.method === "GET" && path === "/v1/confidential") {
        return Response.json({
          available: true,
          profiles: ["sealed"],
          env_key: { key_arn: KEY_ARN, public_key: vectors.env_key_public_key, alg: "aerolvm-envbox/1" },
          owner: s.owner,
        });
      }
      if (request.method === "POST" && path === "/v1/sandboxes") {
        const text = await request.text();
        posts.push(text);
        const box = Buffer.from((JSON.parse(text) as { confidential: { sealed_env: string } }).confidential.sealed_env, "base64");
        return Response.json(
          {
            id: "sb-sealed",
            image: IMAGE,
            status: "started",
            cpu: 1,
            memory_mb: 512,
            disk_gb: 10,
            os_user: "root",
            network_block_all: false,
            toolbox_enabled: true,
            exposed_ports: [],
            created_at: "2026-12-06T10:00:00Z",
            updated_at: "2026-12-06T10:00:00Z",
            last_active_at: "2026-12-06T10:00:00Z",
            runtime: "firecracker-nitro",
            confidential: { profile: "sealed", sealed_env: true, env_digest: `sha256:${createHash("sha256").update(box).digest("hex")}` },
          },
          { status: 201 },
        );
      }
      return Response.json({ error: "unexpected" }, { status: 404 });
    };
    const sdk = new MicroVM({ patToken: "avm_tenant", apiUrl: "https://api.example.com", fetch: fetchFn });
    const sandbox = await sdk.create({
      image: IMAGE,
      containerCommand: s.argv,
      confidential: { ...(s.profile ? { profile: s.profile } : {}), env: s.env, envKey: s.envKey },
    });
    assert.equal(posts.length, 1, s.name);
    const box = checkCreateBody(posts[0], s);
    assert.deepEqual(sandbox.confidential, { profile: "sealed", sealedEnv: true, envDigest: envDigest(box) }, s.name);
    creates.push({ name: s.name, owner: s.owner, key_arn: KEY_ARN, env: s.env, request: JSON.parse(posts[0]) as Record<string, unknown> });
  }

  if (process.env.ENVBOX_WRITE_SDK_BOXES === "1") {
    const file: SDKBoxes = {
      comment:
        `Boxes made by sdk/${SDK}'s create path against a fake server (src/internal/envbox.test.ts). ` +
        "pkg/envbox TestSDKBoxes and cmd/aerolvm-guest-init TestEnvBoxSDKBoxes open them. " +
        "Rewrite: ENVBOX_WRITE_SDK_BOXES=1 npm test, in sdk/typescript.",
      sdk: SDK,
      creates,
    };
    mkdirSync(dirname(SDK_BOXES), { recursive: true });
    writeFileSync(SDK_BOXES, `${JSON.stringify(file, null, 2)}\n`);
  }

  // The committed file, when there is one, holds both scenarios and its
  // boxes open here too.
  if (!existsSync(SDK_BOXES)) return;
  const committed = JSON.parse(readFileSync(SDK_BOXES, "utf8")) as SDKBoxes;
  assert.equal(committed.sdk, SDK);
  assert.deepEqual(
    committed.creates.map((c) => c.name),
    scenarios.map((s) => s.name),
  );
  for (const [i, c] of committed.creates.entries()) {
    assert.equal(c.key_arn, KEY_ARN, c.name);
    checkCreateBody(JSON.stringify(c.request), { ...c, argv: scenarios[i].argv });
  }
});
