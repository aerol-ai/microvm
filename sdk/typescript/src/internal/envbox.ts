// The sealed env of a confidential sandbox (aerolvm-envbox/1). This is the
// SDK's copy of the format pkg/envbox defines; pkg/envbox/testdata holds the
// vectors this copy must make byte for byte (envbox.test.ts).
//
// A box is header | 12-byte nonce | AES-256-GCM(env, aad = header). The
// header names the env key's ARN, a one-time P-256 public key, the image
// digest, the profile, the owner and the command, each framed by a 4-byte
// big-endian length. The AES key is HKDF-SHA256 over the ECDH secret of the
// one-time key and the customer's env key, so only a guest KMS lets use the
// env key can open the box. No AerolVM server or host holds a key that does.

import { createCipheriv, createECDH, createHash, createHmac, createPublicKey, randomBytes, type ECDH, type KeyObject } from "node:crypto";

import { MicroVMSealedEnvError } from "../errors.js";

/** Starts every header and the HKDF info. */
export const ENVBOX_VERSION = "aerolvm-envbox/1";
/** The biggest box: it rides the create's body, the replicated spec and the guest's boot. */
export const MAX_BOX = 64 << 10;
/** The most names one env may hold. */
export const MAX_VARS = 1024;
/** The header's command for a create with no container_command. */
export const COMMAND_IMAGE = "image";

const NONCE_SIZE = 12;
const SECRET_SIZE = 32;
const KEY_SIZE = 32;
const MAX_KEY_ARN = 2048;
const MAX_PROFILE = 32;
const MAX_OWNER = 256;
const COMMAND_DOMAIN = "aerolvm-argv/1";

// Every P-256 public key in its one canonical SubjectPublicKeyInfo form
// starts with these 26 bytes; then 0x04 and the 32-byte X and Y follow.
const P256_SPKI_PREFIX = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
const P256_SPKI_SIZE = P256_SPKI_PREFIX.length + 65;

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const PROFILE_RE = /^[a-z][a-z0-9-]*$/;
// A UTF-16 surrogate without its other half: a JS string can hold one, and
// it has no UTF-8 form (Buffer.from would quietly write U+FFFD).
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PEM_BEGIN = "-----BEGIN PUBLIC KEY-----";
const PEM_END = "-----END PUBLIC KEY-----";

/** What a box is for: the key it is sealed to and the sandbox it may open in. */
export interface EnvBoxHeader {
  /** The env key's ARN: the guest asks this key for the shared secret. */
  keyArn: string;
  /** The image's digest, `sha256:<64 hex>`. */
  image: string;
  /** The confidential profile, `"sealed"`. */
  profile: string;
  /** The sandbox's owner as GET /v1/confidential names it; "" for an operator. */
  owner: string;
  /** {@link commandText} of the create's container_command. */
  command: string;
}

function refuse(reason: string): never {
  throw new MicroVMSealedEnvError(reason);
}

/**
 * The env's sealed form: Go's json.Encoder output for a map[string]string
 * with HTML escaping off and no trailing newline. The guest opens it with
 * Go, and the vectors pin these bytes, so a library encoder (which sorts and
 * escapes differently) is not used.
 */
export function encodeEnv(env: Record<string, string>): Buffer {
  const entries = Object.entries(env);
  if (entries.length === 0 || entries.length > MAX_VARS) {
    refuse(`an env of ${entries.length} names, not 1 to ${MAX_VARS}`);
  }
  for (const [name, value] of entries) {
    if (typeof value !== "string") refuse("a value is not a string");
    if (name === "" || name.includes("=") || name.includes("\0") || value.includes("\0")) {
      refuse("a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte");
    }
    if (reserved(name)) refuse("names that start with SB_ or AEROLVM_ are AerolVM's own");
    if (LONE_SURROGATE_RE.test(name) || LONE_SURROGATE_RE.test(value)) {
      refuse("a name or a value is not valid UTF-8");
    }
  }
  // Go sorts names by their UTF-8 bytes. Array.prototype.sort compares
  // UTF-16 code units, which puts U+E000-U+FFFF after the astral planes.
  const named = entries.map(([name, value]) => ({ key: Buffer.from(name, "utf8"), name, value }));
  named.sort((a, b) => Buffer.compare(a.key, b.key));
  const out = named.map(({ name, value }) => `${jsonString(name)}:${jsonString(value)}`).join(",");
  return Buffer.from(`{${out}}`, "utf8");
}

// SB_ and AEROLVM_ names, in any case, are the guest agent's own settings.
function reserved(name: string): boolean {
  const upper = name.toUpperCase();
  return upper.startsWith("SB_") || upper.startsWith("AEROLVM_");
}

// Go's encoding/json string escaping with SetEscapeHTML(false).
function jsonString(s: string): string {
  let out = '"';
  for (const ch of s) {
    switch (ch) {
      case '"':
        out += '\\"';
        break;
      case "\\":
        out += "\\\\";
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      case "\u2028":
        out += "\\u2028";
        break;
      case "\u2029":
        out += "\\u2029";
        break;
      default: {
        const code = ch.codePointAt(0) ?? 0;
        out += code < 0x20 ? `\\u00${code.toString(16).padStart(2, "0")}` : ch;
      }
    }
  }
  return out + '"';
}

/**
 * The env key as DER, from what the caller passed: DER bytes (they start
 * with 0x30), a PEM `PUBLIC KEY` block, or the base64 text
 * `aws kms get-public-key --query PublicKey --output text` prints. Then
 * {@link parsePublicKey} checks it.
 */
export function envKeyDER(input: string | Uint8Array): Buffer {
  const bytes = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  if (bytes.length > 0 && bytes[0] === 0x30) return parsePublicKey(bytes);
  const text = bytes.toString("latin1").trim();
  let body: string;
  if (text.startsWith(PEM_BEGIN)) {
    if (!text.endsWith(PEM_END)) refuse("the env key: not a SubjectPublicKeyInfo");
    body = text.slice(PEM_BEGIN.length, text.length - PEM_END.length);
  } else {
    body = text;
  }
  body = body.replace(/\s+/g, "");
  // Buffer's base64 decoder skips what it does not know; a strict check
  // keeps a typo from decoding into some other key.
  if (!STRICT_BASE64_RE.test(body)) refuse("the env key: not a SubjectPublicKeyInfo");
  return parsePublicKey(Buffer.from(body, "base64"));
}

/**
 * Checks a P-256 public key in the form KMS GetPublicKey returns and the
 * header carries: a SubjectPublicKeyInfo in DER with an uncompressed point,
 * in its one canonical encoding (what Go's x509.MarshalPKIXPublicKey
 * writes). Returns a copy of the DER.
 */
export function parsePublicKey(spki: Uint8Array): Buffer {
  const der = Buffer.from(spki);
  let key: KeyObject;
  try {
    key = createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    refuse("the env key: not a SubjectPublicKeyInfo");
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    refuse("the env key: not a P-256 key (ECC_NIST_P256)");
  }
  // OpenSSL also takes a compressed point or bytes after the key; the
  // canonical form is rebuilt from the point and compared byte for byte.
  const jwk = key.export({ format: "jwk" });
  const canonical = Buffer.concat([P256_SPKI_PREFIX, Buffer.from([0x04]), coordinate(jwk.x), coordinate(jwk.y)]);
  if (!canonical.equals(der)) refuse("the env key: the key is not in its canonical encoding");
  return der;
}

function coordinate(value: string | undefined): Buffer {
  const raw = Buffer.from(value ?? "", "base64url");
  if (raw.length > 32) refuse("the env key: not a P-256 key (ECC_NIST_P256)");
  return Buffer.concat([Buffer.alloc(32 - raw.length), raw]);
}

/** The header's bytes, with `ephemeralKey` (the one-time public key's SPKI) in it. */
export function encodeHeader(header: EnvBoxHeader, ephemeralKey: Uint8Array): Buffer {
  const fields = [header.keyArn, ephemeralKey, header.image, header.profile, header.owner, header.command];
  const parts: Buffer[] = [Buffer.from(ENVBOX_VERSION, "utf8")];
  for (const field of fields) {
    const bytes = typeof field === "string" ? Buffer.from(field, "utf8") : Buffer.from(field);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    parts.push(length, bytes);
  }
  return Buffer.concat(parts);
}

// The same refusals as Go's Header.check, before any key is used.
function checkHeader(h: EnvBoxHeader): void {
  if (h.keyArn === "" || h.keyArn.length > MAX_KEY_ARN || !word(h.keyArn)) {
    refuse("the env key's ARN is empty, too long or not plain text");
  }
  if (!DIGEST_RE.test(h.image)) refuse("the image is not named by its digest (sha256:<64 hex>)");
  if (h.profile.length > MAX_PROFILE || !PROFILE_RE.test(h.profile)) refuse("the profile is not a profile name");
  if (h.owner.length > MAX_OWNER || !word(h.owner)) {
    refuse(`the owner is longer than ${MAX_OWNER} characters, or not printable ASCII without spaces`);
  }
  if (h.command !== COMMAND_IMAGE && !DIGEST_RE.test(h.command)) {
    refuse(`the command is neither "${COMMAND_IMAGE}" nor a sha256 digest`);
  }
}

// Printable ASCII with no space: what the guest's PCR texts take for an
// owner, and what a KMS key ARN holds. Every such character is one byte,
// so the string's length is its byte length.
function word(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

/**
 * The AES-256 key a box with `header` is sealed with: HKDF-SHA256 (RFC 5869)
 * with Z as the secret, no salt, and the version then the header as info.
 * Written on HMAC because Node's hkdfSync refuses info over 1024 bytes, and
 * a header with a long key ARN or owner is longer than that.
 */
export function envBoxKey(z: Uint8Array, header: Uint8Array): Buffer {
  if (z.length !== SECRET_SIZE) refuse(`a shared secret of ${z.length} bytes, not ${SECRET_SIZE}`);
  // An absent salt is HashLen zero bytes; HMAC pads an empty key to the same.
  const prk = createHmac("sha256", Buffer.alloc(32)).update(z).digest();
  // One block of output: T(1) = HMAC(PRK, info | 0x01), and KEY_SIZE is SHA-256's size.
  const key = createHmac("sha256", prk)
    .update(ENVBOX_VERSION)
    .update(header)
    .update(Buffer.from([0x01]))
    .digest()
    .subarray(0, KEY_SIZE);
  prk.fill(0);
  return key;
}

/**
 * Seals the env's bytes ({@link encodeEnv}) to `envKey` (canonical DER) for
 * `header`. Each call makes a new one-time key pair and a new random nonce,
 * so the AES key seals this one box only. A create seals once and resends
 * the same box on its retries.
 */
export function sealEnv(envKey: Uint8Array, header: EnvBoxHeader, plain: Uint8Array): Buffer {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  return sealWithECDH(ecdh, randomBytes(NONCE_SIZE), envKey, header, plain);
}

/**
 * {@link sealEnv} with the one-time private key (a 32-byte scalar) and the
 * nonce given: the vectors' path. A test hook only: a real seal never
 * reuses either, and a box sealed with a known key is open to anyone. It
 * is exported for envbox.test.ts; the package.json "exports" map keeps it
 * (and all of dist/internal) out of the published package's surface.
 */
export function sealWith(ephemeralPrivateKey: Uint8Array, nonce: Uint8Array, envKey: Uint8Array, header: EnvBoxHeader, plain: Uint8Array): Buffer {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(ephemeralPrivateKey));
  return sealWithECDH(ecdh, nonce, envKey, header, plain);
}

function sealWithECDH(ecdh: ECDH, nonce: Uint8Array, envKey: Uint8Array, header: EnvBoxHeader, plain: Uint8Array): Buffer {
  const pub = parsePublicKey(envKey);
  if (nonce.length !== NONCE_SIZE) refuse(`a nonce of ${nonce.length} bytes, not ${NONCE_SIZE}`);
  checkHeader(header);
  const ephemeralKey = Buffer.concat([P256_SPKI_PREFIX, ecdh.getPublicKey()]);
  if (ephemeralKey.length !== P256_SPKI_SIZE) refuse("the one-time key: not a P-256 key (ECC_NIST_P256)");
  const headerBytes = encodeHeader(header, ephemeralKey);
  const z = ecdh.computeSecret(pub.subarray(P256_SPKI_PREFIX.length));
  const key = envBoxKey(z, headerBytes);
  z.fill(0);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  key.fill(0);
  cipher.setAAD(headerBytes);
  const sealed = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  const box = Buffer.concat([headerBytes, nonce, sealed]);
  if (box.length > MAX_BOX) refuse(`the sealed env is ${box.length} bytes, more than ${MAX_BOX}`);
  return box;
}

/** The box's digest, `sha256:<hex>`: what the server records and the guest measures. */
export function envDigest(box: Uint8Array): string {
  return `sha256:${createHash("sha256").update(box).digest("hex")}`;
}

/**
 * argv's canonical bytes, as pkg/confidential CommandEncoding writes them:
 * the domain, the argument count, then each argument's length and bytes,
 * every number a 4-byte big-endian integer.
 */
export function commandEncoding(argv: readonly string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(COMMAND_DOMAIN, "utf8"), u32(argv.length)];
  for (const arg of argv) {
    const bytes = Buffer.from(arg, "utf8");
    parts.push(u32(bytes.length), bytes);
  }
  return Buffer.concat(parts);
}

/** The guest's measured command text for argv: `image` for none, else `sha256:<hex>` of {@link commandEncoding}. */
export function commandText(argv: readonly string[] | undefined): string {
  if (!argv || argv.length === 0) return COMMAND_IMAGE;
  return `sha256:${createHash("sha256").update(commandEncoding(argv)).digest("hex")}`;
}

function u32(n: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(n);
  return out;
}

/**
 * The digest an image reference names after its first `@`, when that is
 * `sha256:<64 hex>`; else "". The header binds the box to it.
 */
export function imageDigest(image: string): string {
  const trimmed = image.trim();
  const at = trimmed.indexOf("@");
  if (at < 0) return "";
  const digest = trimmed.slice(at + 1);
  return DIGEST_RE.test(digest) ? digest : "";
}
