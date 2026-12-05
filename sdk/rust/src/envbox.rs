//! A confidential create's sealed env ([`ConfidentialOptions::env`]): the
//! `aerolvm-envbox/1` box, byte for byte what the server's pkg/envbox makes
//! and the guest's init opens. pkg/envbox/envbox.go is the reference.
//!
//! The SDK makes a one-time P-256 key pair for each box, runs ECDH with the
//! customer's env key (a KMS key only the measured guest can use), and seals
//! the env with AES-256-GCM under HKDF-SHA256(Z, no salt, "aerolvm-envbox/1"
//! || header). The header names the key, the one-time key, the image's
//! digest, the profile, the owner and the command, so the box opens only in
//! the sandbox it was sealed for. No AerolVM server or worker can open it.
//!
//! ```text
//! box    = header || nonce(12) || AES-256-GCM(env) (ciphertext || 16-byte tag)
//! header = "aerolvm-envbox/1" || field(key ARN) || field(one-time key) ||
//!          field(image) || field(profile) || field(owner) || field(command)
//! field  = 4-byte big-endian length || bytes
//! ```
//!
//! [`ConfidentialOptions::env`]: crate::ConfidentialOptions::env

use std::collections::HashMap;
use std::fmt;

use aws_lc_rs::{aead, agreement, digest, hkdf, rand};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use crate::types::{ConfidentialEnvKey, CreateOptions};

/// Starts every header, and the HKDF info.
pub(crate) const VERSION: &str = "aerolvm-envbox/1";
/// The profile a sealed env needs: with "open" the host can run commands in
/// the guest and read the program's env.
pub(crate) const PROFILE_SEALED: &str = "sealed";
/// The header's command for a create with no container_command: the image
/// runs its own, which its digest already names.
const COMMAND_IMAGE: &str = "image";
/// Starts the argv encoding that names a container_command (pkg/confidential
/// CommandEncoding), so those bytes are never taken for another hash input.
const COMMAND_DOMAIN: &str = "aerolvm-argv/1";
/// Bounds a whole box: it rides the create's body, the replicated spec and
/// the guest's boot.
const MAX_BOX: usize = 64 << 10;
const MAX_VARS: usize = 1024;
const NONCE_SIZE: usize = 12;
const MAX_KEY_ARN: usize = 2048;
const MAX_PROFILE: usize = 32;
const MAX_OWNER: usize = 256;

/// A P-256 SubjectPublicKeyInfo up to its point. With `04 || X || Y` after
/// it, this is the one DER form KMS GetPublicKey returns and the header
/// carries (91 bytes).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const P256_SPKI_LEN: usize = P256_SPKI_PREFIX.len() + 65;
/// id-ecPublicKey and prime256v1 (OID contents), to word a refusal only.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

const NOT_SPKI: &str = "not a SubjectPublicKeyInfo";
const NOT_P256: &str = "not a P-256 key (ECC_NIST_P256)";
const NOT_CANONICAL: &str = "the key is not in its canonical encoding";
const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";

/// Returned as [`Error::SealedEnv`](crate::Error::SealedEnv): the SDK would
/// not seal a confidential create's env ([`ConfidentialOptions::env`](crate::ConfidentialOptions::env)),
/// so it sent no create. The text says why. It never quotes an env name or
/// value, since a value can be a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvError {
    reason: String,
}

impl SealedEnvError {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        SealedEnvError { reason: reason.into() }
    }

    /// Why, without the `"sealed env: "` the error's text starts with.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for SealedEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sealed env: {}", self.reason)
    }
}

impl std::error::Error for SealedEnvError {}

/// What a box is for. Its bytes ([`Header::encode`]) are the GCM's
/// additional data and part of the HKDF info, so changing any field after
/// sealing makes the box not open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Header {
    /// The env key's ARN: the guest asks this key for Z.
    pub key_arn: String,
    /// The one-time public key, a canonical P-256 SubjectPublicKeyInfo.
    /// Sealing sets it.
    pub ephemeral_key: Vec<u8>,
    /// The image's digest, `sha256:<hex>`.
    pub image: String,
    pub profile: String,
    /// The sandbox's owner as GET /v1/confidential names it; "" for an
    /// operator's sandbox.
    pub owner: String,
    /// [`command_text`] of the create's container_command.
    pub command: String,
}

impl Header {
    /// Refuses a header pkg/envbox would not seal or open.
    fn check(&self) -> Result<(), SealedEnvError> {
        let refuse = |reason: &str| Err(SealedEnvError::new(reason));
        if self.key_arn.is_empty() || self.key_arn.len() > MAX_KEY_ARN || !word(&self.key_arn) {
            return refuse("the env key's ARN is empty, too long or not plain text");
        }
        if !is_digest(&self.image) {
            return refuse("the image is not named by its digest (sha256:<64 hex>)");
        }
        if self.profile.len() > MAX_PROFILE || !is_profile(&self.profile) {
            return refuse("the profile is not a profile name");
        }
        if self.owner.len() > MAX_OWNER || !word(&self.owner) {
            return refuse("the owner is longer than 256 characters, or not printable ASCII without spaces");
        }
        if self.command != COMMAND_IMAGE && !is_digest(&self.command) {
            return refuse("the command is neither \"image\" nor a sha256 digest");
        }
        check_public_key(&self.ephemeral_key)
            .map_err(|reason| SealedEnvError::new(format!("the one-time key: {reason}")))
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let fields: [&[u8]; 6] = [
            self.key_arn.as_bytes(),
            &self.ephemeral_key,
            self.image.as_bytes(),
            self.profile.as_bytes(),
            self.owner.as_bytes(),
            self.command.as_bytes(),
        ];
        let mut out = Vec::with_capacity(VERSION.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>());
        out.extend_from_slice(VERSION.as_bytes());
        for field in fields {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// Printable ASCII with no space: what the guest's PCR texts take for an
/// owner, and what a KMS key ARN holds. "" passes.
fn word(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `sha256:` and 64 lowercase hex digits.
fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// `^[a-z][a-z0-9-]*$`
fn is_profile(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A box's digest, `sha256:<hex>`: what the server records for the sandbox
/// (`env_digest`) and the guest measures.
pub(crate) fn digest(sealed: &[u8]) -> String {
    format!("sha256:{}", hex(digest::digest(&digest::SHA256, sealed).as_ref()))
}

/// argv's canonical bytes (pkg/confidential CommandEncoding): each argument
/// framed by its length, so `["a b"]` and `["a", "b"]` differ.
pub(crate) fn command_encoding(argv: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMMAND_DOMAIN.len() + 4 + argv.iter().map(|a| 4 + a.len()).sum::<usize>());
    out.extend_from_slice(COMMAND_DOMAIN.as_bytes());
    out.extend_from_slice(&(argv.len() as u32).to_be_bytes());
    for arg in argv {
        out.extend_from_slice(&(arg.len() as u32).to_be_bytes());
        out.extend_from_slice(arg.as_bytes());
    }
    out
}

/// The header's command for a create's container_command: what the guest
/// measures as cmd=, so a box sealed for one command opens for no other.
pub(crate) fn command_text(argv: &[String]) -> String {
    if argv.is_empty() {
        return COMMAND_IMAGE.to_string();
    }
    digest(&command_encoding(argv))
}

/// Refuses a name or value no process environment carries, or a name
/// AerolVM keeps for its own settings.
fn check_var(name: &str, value: &str) -> Result<(), SealedEnvError> {
    if name.is_empty() || name.contains(&['=', '\0'][..]) || value.contains('\0') {
        return Err(SealedEnvError::new(
            "a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte",
        ));
    }
    if reserved(name) {
        return Err(SealedEnvError::new("names that start with SB_ or AEROLVM_ are AerolVM's own"));
    }
    Ok(())
}

/// Full upper-casing, as the guest checks: "ſb_x" upper-cases to "SB_X".
fn reserved(name: &str) -> bool {
    let upper = name.to_uppercase();
    upper.starts_with("SB_") || upper.starts_with("AEROLVM_")
}

/// The env's sealed form: exactly Go's json.Encoder with SetEscapeHTML(false)
/// on a map[string]string, without its newline. The box is checked byte for
/// byte, so serde_json (which escapes differently) is not used.
pub(crate) fn encode_env(env: &HashMap<String, String>) -> Result<Vec<u8>, SealedEnvError> {
    if env.is_empty() || env.len() > MAX_VARS {
        return Err(SealedEnvError::new(format!(
            "an env of {} names, not 1 to {}",
            env.len(),
            MAX_VARS
        )));
    }
    // Go sorts a map's keys by their UTF-8 bytes; a String's order is that
    // order. Checking in this order also makes the refusal the same each run.
    let mut names: Vec<(&String, &String)> = env.iter().collect();
    names.sort();
    for (name, value) in &names {
        check_var(name, value)?;
    }
    // Go also refuses text that is not valid UTF-8; a Rust String always is.
    let mut out = Vec::with_capacity(2 + names.iter().map(|(n, v)| n.len() + v.len() + 6).sum::<usize>());
    out.push(b'{');
    for (i, (name, value)) in names.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        json_string(&mut out, name);
        out.push(b':');
        json_string(&mut out, value);
    }
    out.push(b'}');
    Ok(out)
}

/// One JSON string as Go writes it with HTML escaping off: `/`, `<`, `>`,
/// `&`, DEL and other non-ASCII stay as they are; U+2028 and U+2029 are
/// escaped; other control characters use `\u00xx` in lowercase hex.
fn json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out.push(b'"');
}

/// The env key's SubjectPublicKeyInfo (DER) from what a caller passes: the
/// DER itself, PEM ("PUBLIC KEY" only), or the base64 text `aws kms
/// get-public-key --query PublicKey --output text` prints.
pub(crate) fn env_key_der(input: &[u8]) -> Result<Vec<u8>, SealedEnvError> {
    let refuse = |reason: &str| SealedEnvError::new(format!("the env key: {reason}"));
    let der = if input.first() == Some(&0x30) {
        input.to_vec()
    } else {
        let text = std::str::from_utf8(input).map_err(|_| refuse(NOT_SPKI))?.trim();
        let body = match text.strip_prefix(PEM_BEGIN) {
            Some(rest) => rest.strip_suffix(PEM_END).ok_or_else(|| refuse(NOT_SPKI))?,
            None => text,
        };
        let body: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        STANDARD.decode(body).map_err(|_| refuse(NOT_SPKI))?
    };
    check_public_key(&der).map_err(refuse)?;
    Ok(der)
}

/// Says why `spki` is not a P-256 public key in the one form KMS returns
/// and the header carries (pkg/envbox ParsePublicKey).
fn check_public_key(spki: &[u8]) -> Result<(), &'static str> {
    if spki.len() == P256_SPKI_LEN && spki.starts_with(&P256_SPKI_PREFIX) && spki[P256_SPKI_PREFIX.len()] == 0x04 {
        // aws-lc-rs checks that the point is on the curve.
        return match agreement::ParsedPublicKey::try_from(agreement::UnparsedPublicKey::new(
            &agreement::ECDH_P256,
            spki,
        )) {
            Ok(key) if key.format() == agreement::ParsedPublicKeyFormat::X509 => Ok(()),
            _ => Err(NOT_SPKI),
        };
    }
    // Refused. The DER only picks the words, so a KMS key of another spec
    // (RSA, P-384, secp256k1) is named as the wrong kind of key.
    match spki_algorithm(spki) {
        Some((algorithm, curve)) if algorithm == OID_EC_PUBLIC_KEY && curve == Some(OID_P256) => Err(NOT_CANONICAL),
        Some(_) => Err(NOT_P256),
        None => Err(NOT_SPKI),
    }
}

/// One DER element of `input`: its tag, its contents and what follows it.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, tail) = rest.split_at(n);
        rest = tail;
        bytes.iter().fold(0usize, |len, &b| len << 8 | usize::from(b))
    };
    if rest.len() < len {
        return None;
    }
    let (contents, tail) = rest.split_at(len);
    Some((tag, contents, tail))
}

/// The algorithm OID of something shaped like a SubjectPublicKeyInfo, and
/// the curve OID its parameters start with, if any.
fn spki_algorithm(spki: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let (0x30, body, []) = der(spki)? else { return None };
    let (0x30, algorithm, key) = der(body)? else { return None };
    let (0x03, _, []) = der(key)? else { return None };
    let (0x06, oid, params) = der(algorithm)? else { return None };
    let curve = match der(params) {
        Some((0x06, curve, _)) => Some(curve),
        _ => None,
    };
    Some((oid, curve))
}

/// The one-time public key as the header carries it.
fn one_time_spki(key: &agreement::PublicKey) -> Result<Vec<u8>, SealedEnvError> {
    let point = key.as_ref();
    if point.len() != 65 || point[0] != 0x04 {
        return Err(SealedEnvError::new("the one-time key: not an uncompressed P-256 point"));
    }
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(point);
    Ok(spki)
}

fn crypto_failed() -> SealedEnvError {
    SealedEnvError::new("the crypto library failed")
}

fn agreement_failed() -> SealedEnvError {
    SealedEnvError::new("ECDH with the env key failed")
}

/// Seals `plain` (encode_env's output) for `header` to `env_key`, a
/// canonical P-256 SubjectPublicKeyInfo. Each call makes a new one-time key
/// pair and a new random nonce, so the AES key seals this one box only, as
/// in HPKE's single-shot base mode. A retried create resends the box; it
/// never seals again.
pub(crate) fn seal(env_key: &[u8], header: Header, plain: &[u8]) -> Result<Vec<u8>, SealedEnvError> {
    let rng = rand::SystemRandom::new();
    let one_time =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).map_err(|_| crypto_failed())?;
    let one_time_key = one_time_spki(&one_time.compute_public_key().map_err(|_| crypto_failed())?)?;
    // rand::generate returns the nonce straight from the system RNG, so the
    // code never binds a fixed value as a nonce, not even one filled later.
    let nonce: [u8; NONCE_SIZE] = rand::generate(&rng).map_err(|_| crypto_failed())?.expose();
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, env_key);
    agreement::agree_ephemeral(one_time, peer, agreement_failed(), |z| {
        seal_with(z, one_time_key, nonce, header, plain)
    })
}

/// The test hook: [`seal`] with the one-time key (a P-256 scalar) and the
/// nonce given, so the vectors' boxes can be made byte for byte.
#[cfg(test)]
pub(crate) fn seal_fixed(
    one_time_scalar: &[u8],
    nonce: [u8; NONCE_SIZE],
    env_key: &[u8],
    header: Header,
    plain: &[u8],
) -> Result<Vec<u8>, SealedEnvError> {
    let one_time = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, one_time_scalar)
        .map_err(|_| crypto_failed())?;
    let one_time_key = one_time_spki(&one_time.compute_public_key().map_err(|_| crypto_failed())?)?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, env_key);
    agreement::agree(&one_time, peer, agreement_failed(), |z| {
        seal_with(z, one_time_key, nonce, header, plain)
    })
}

/// HKDF-SHA256's PRK for Z: no salt, as pkg/envbox Key.
fn prk(z: &[u8]) -> hkdf::Prk {
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(z)
}

/// The box's AES-256-GCM key, from Z and the header's bytes.
fn box_key(z: &[u8], header: &[u8]) -> Result<aead::LessSafeKey, SealedEnvError> {
    let prk = prk(z);
    let info = [VERSION.as_bytes(), header];
    let okm = prk.expand(&info[..], &aead::AES_256_GCM).map_err(|_| crypto_failed())?;
    Ok(aead::LessSafeKey::new(aead::UnboundKey::from(okm)))
}

fn seal_with(
    z: &[u8],
    one_time_key: Vec<u8>,
    nonce: [u8; NONCE_SIZE],
    mut header: Header,
    plain: &[u8],
) -> Result<Vec<u8>, SealedEnvError> {
    header.ephemeral_key = one_time_key;
    header.check()?;
    let head = header.encode();
    let key = box_key(z, &head)?;
    let mut sealed = plain.to_vec();
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&head[..]), &mut sealed)
        .map_err(|_| crypto_failed())?;
    let mut out = head;
    out.extend_from_slice(&nonce);
    out.append(&mut sealed);
    if out.len() > MAX_BOX {
        return Err(SealedEnvError::new(format!(
            "the sealed env is {} bytes, more than {}",
            out.len(),
            MAX_BOX
        )));
    }
    Ok(out)
}

/// A create's sealed env after the checks that need no server: what the box
/// needs besides the key ARN and the owner GET /v1/confidential names.
pub(crate) struct Sealing {
    env_key: Vec<u8>,
    plain: Vec<u8>,
    image: String,
    command: String,
}

impl Sealing {
    /// Checks a create's sealed env before anything is sent. `None` for a
    /// create without `confidential.env` and `confidential.env_key`, which
    /// is sent as it always was.
    pub(crate) fn check(opts: &CreateOptions) -> Result<Option<Sealing>, SealedEnvError> {
        let Some(asked) = &opts.confidential else {
            return Ok(None);
        };
        let (env, env_key) = match (&asked.env, &asked.env_key) {
            (None, None) => return Ok(None),
            (Some(_), None) => {
                return Err(SealedEnvError::new(
                    "confidential.env needs confidential.env_key: the env key's public key, as aws kms get-public-key prints it",
                ))
            }
            (None, Some(_)) => {
                return Err(SealedEnvError::new(
                    "confidential.env_key without confidential.env: there is no env to seal",
                ))
            }
            (Some(env), Some(env_key)) => (env, env_key),
        };
        let plain = encode_env(env)?;
        if opts.env.as_ref().is_some_and(|env| !env.is_empty()) {
            return Err(SealedEnvError::new(
                "plain env on a confidential create would reach the host in the clear; put it in confidential.env, which the SDK seals",
            ));
        }
        let profile = asked.profile.as_deref().unwrap_or_default().trim().to_lowercase();
        if !profile.is_empty() && profile != PROFILE_SEALED {
            return Err(SealedEnvError::new(
                "a sealed env needs the \"sealed\" profile: with \"open\" the host can run commands in the guest and read the program's env",
            ));
        }
        let env_key = env_key_der(env_key)?;
        // The server takes the image's digest from after its first '@'.
        let image = match opts.image.trim().split_once('@') {
            Some((_, digest)) if is_digest(digest) => digest.to_string(),
            _ => {
                return Err(SealedEnvError::new(
                    "the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it",
                ))
            }
        };
        let command = command_text(opts.container_command.as_deref().unwrap_or_default());
        Ok(Some(Sealing { env_key, plain, image, command }))
    }

    /// Seals to the env key the server names for `owner`. That key must be
    /// the caller's own: a server that lied about the key could otherwise
    /// read the env. The server's answer still gives the key's ARN and the
    /// owner, which the box must name.
    pub(crate) fn seal(&self, server: &ConfidentialEnvKey, owner: &str) -> Result<Vec<u8>, SealedEnvError> {
        if server.alg != VERSION {
            return Err(SealedEnvError::new(format!(
                "the server's env key is for {}; this SDK seals {} only: upgrade the SDK",
                server.alg, VERSION
            )));
        }
        if STANDARD.decode(server.public_key.trim()).ok().as_deref() != Some(&self.env_key[..]) {
            return Err(SealedEnvError::new(format!(
                "the server's env key ({}) is not the key in confidential.env_key: seal with the public key of the key the server names, or fix the server's settings",
                server.key_arn
            )));
        }
        let header = Header {
            key_arn: server.key_arn.clone(),
            ephemeral_key: Vec::new(),
            image: self.image.clone(),
            profile: PROFILE_SEALED.to_string(),
            owner: owner.to_string(),
            command: self.command.clone(),
        };
        seal(&self.env_key, header, &self.plain)
    }
}

/// The sealed env as the create's body carries it: standard base64 with
/// padding, as Go writes a `[]byte`.
pub(crate) fn wire(sealed: &[u8]) -> String {
    STANDARD.encode(sealed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeMap;

    const VECTORS: &str = "pkg/envbox/testdata/vectors.json";
    const GO_VECTORS: &str = "pkg/envbox/testdata/go_vectors.json";
    const COMMAND_VECTORS: &str = "pkg/confidential/testdata/command_vectors.json";

    /// A file under the repo root, found from this crate's folder rather
    /// than the working directory.
    pub(crate) fn repo_path(path: &str) -> String {
        format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), path)
    }

    pub(crate) fn testdata(path: &str) -> Value {
        let file = repo_path(path);
        let raw = std::fs::read_to_string(&file).unwrap_or_else(|err| panic!("{file}: {err}"));
        serde_json::from_str(&raw).unwrap_or_else(|err| panic!("{file}: {err}"))
    }

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
    }

    fn unb64(s: &str) -> Vec<u8> {
        STANDARD.decode(s).expect("base64")
    }

    fn text(value: &Value) -> &str {
        value.as_str().unwrap_or_default()
    }

    fn env_of(value: &Value) -> HashMap<String, String> {
        value
            .as_object()
            .expect("env object")
            .iter()
            .map(|(k, v)| (k.clone(), text(v).to_string()))
            .collect()
    }

    fn strings(value: &Value) -> Vec<String> {
        value.as_array().map_or_else(Vec::new, |a| a.iter().map(|v| text(v).to_string()).collect())
    }

    /// vectors.json's env key, private half: what the guest gets Z with.
    pub(crate) fn env_key_private() -> Vec<u8> {
        unhex(text(&testdata(VECTORS)["env_key_private_key"]))
    }

    fn env_key_public() -> Vec<u8> {
        unb64(text(&testdata(VECTORS)["env_key_public_key"]))
    }

    fn shared_secret(private: &[u8], public: &[u8]) -> Vec<u8> {
        let key = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, private).expect("private key");
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, public);
        agreement::agree(&key, peer, (), |z| Ok(z.to_vec())).expect("ECDH")
    }

    /// The test opener: what the guest does with the Z KMS gives it. It
    /// parses the header, derives the key, opens the box and reads the env,
    /// which must be in its one canonical encoding.
    pub(crate) fn open(sealed: &[u8], env_private: &[u8]) -> Result<(Header, BTreeMap<String, String>), String> {
        if sealed.len() > MAX_BOX || !sealed.starts_with(VERSION.as_bytes()) {
            return Err("not a box".to_string());
        }
        let mut at = VERSION.len();
        let mut fields = Vec::new();
        for _ in 0..6 {
            let len = sealed.get(at..at + 4).ok_or("the header is cut short")?;
            let len = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
            at += 4;
            fields.push(sealed.get(at..at + len).ok_or("the header is cut short")?.to_vec());
            at += len;
        }
        let text = |field: &Vec<u8>| String::from_utf8(field.clone()).map_err(|_| "a header field is not UTF-8");
        let header = Header {
            key_arn: text(&fields[0])?,
            ephemeral_key: fields[1].clone(),
            image: text(&fields[2])?,
            profile: text(&fields[3])?,
            owner: text(&fields[4])?,
            command: text(&fields[5])?,
        };
        header.check().map_err(|err| err.to_string())?;
        let nonce: [u8; NONCE_SIZE] =
            sealed.get(at..at + NONCE_SIZE).ok_or("the box is cut short")?.try_into().expect("nonce");
        let z = shared_secret(env_private, &header.ephemeral_key);
        let key = box_key(&z, &sealed[..at]).map_err(|err| err.to_string())?;
        let mut body = sealed[at + NONCE_SIZE..].to_vec();
        let plain = key
            .open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&sealed[..at]), &mut body)
            .map_err(|_| "the box does not open")?;
        let env: BTreeMap<String, String> = serde_json::from_slice(plain).map_err(|err| err.to_string())?;
        let again = encode_env(&env.clone().into_iter().collect()).map_err(|err| err.to_string())?;
        if again != plain {
            return Err("the env is not in its canonical encoding".to_string());
        }
        Ok((header, env))
    }

    // Test A: vectors.json (made in Python) and go_vectors.json (made by
    // pkg/envbox's seal) are made byte for byte, step by step.
    #[test]
    fn vectors_seal_byte_for_byte() {
        let env_public = env_key_public();
        let env_private = env_key_private();
        let mut count = 0;
        for file in [VECTORS, GO_VECTORS] {
            let vectors = testdata(file);
            assert_eq!(unb64(text(&vectors["env_key_public_key"])), env_public, "{file}");
            for case in vectors["cases"].as_array().expect("cases") {
                let name = format!("{file}: {}", text(&case["name"]));
                let env = env_of(&case["env"]);
                let plain = encode_env(&env).expect(&name);
                assert_eq!(String::from_utf8(plain.clone()).unwrap(), text(&case["plaintext"]), "{name}");
                if case.get("argv").is_some() {
                    assert_eq!(command_text(&strings(&case["argv"])), text(&case["command"]), "{name}");
                }
                let scalar = unhex(text(&case["ephemeral_private_key"]));
                let nonce: [u8; NONCE_SIZE] = unhex(text(&case["nonce"])).try_into().expect("nonce");
                let header = Header {
                    key_arn: text(&case["key_arn"]).to_string(),
                    ephemeral_key: Vec::new(),
                    image: text(&case["image"]).to_string(),
                    profile: text(&case["profile"]).to_string(),
                    owner: text(&case["owner"]).to_string(),
                    command: text(&case["command"]).to_string(),
                };
                let sealed = seal_fixed(&scalar, nonce, &env_public, header.clone(), &plain).expect(&name);
                assert_eq!(wire(&sealed), text(&case["box"]), "{name}");

                let one_time = unb64(text(&case["ephemeral_public_key"]));
                let head = Header { ephemeral_key: one_time.clone(), ..header }.encode();
                assert_eq!(head, unb64(text(&case["header"])), "{name}");
                let z = shared_secret(&scalar, &env_public);
                assert_eq!(hex(&z), text(&case["shared_secret"]), "{name}");
                assert_eq!(z, shared_secret(&env_private, &one_time), "{name}");
                let mut aes = [0u8; 32];
                prk(&unhex(text(&case["shared_secret"])))
                    .expand(&[VERSION.as_bytes(), &head], hkdf::HKDF_SHA256)
                    .and_then(|okm| okm.fill(&mut aes))
                    .expect("HKDF");
                assert_eq!(hex(&aes), text(&case["aes_key"]), "{name}");
                assert_eq!(digest(&sealed), text(&case["digest"]), "{name}");

                let (opened_header, opened) = open(&sealed, &env_private).expect(&name);
                assert_eq!(opened_header.encode(), head, "{name}");
                assert_eq!(opened, env.into_iter().collect::<BTreeMap<_, _>>(), "{name}");
                count += 1;
            }
        }
        assert!(count >= 5, "only {count} cases");
    }

    #[test]
    fn refused_envs_are_refused() {
        let vectors = testdata(GO_VECTORS);
        for case in vectors["refused_envs"].as_array().expect("refused_envs") {
            let err = encode_env(&env_of(&case["env"])).expect_err(text(&case["name"]));
            let message = err.to_string();
            assert!(message.starts_with("sealed env: "), "{message}");
            assert!(message.contains(text(&case["want"])), "{}: {message}", text(&case["name"]));
        }
        let many: HashMap<String, String> = (0..1025).map(|i| (format!("VAR_{i}"), "v".to_string())).collect();
        assert_eq!(
            encode_env(&many).expect_err("1025 names").to_string(),
            "sealed env: an env of 1025 names, not 1 to 1024"
        );
        let most: HashMap<String, String> = (0..1024).map(|i| (format!("VAR_{i}"), "v".to_string())).collect();
        assert!(encode_env(&most).is_ok());
        // Upper-casing is full, and only a prefix is reserved.
        for (name, refused) in [("Sb_x", true), ("aerolVM_x", true), ("XSB_", false), ("SBX", false), ("sbx_lower", false)] {
            let env = HashMap::from([(name.to_string(), "v".to_string())]);
            assert_eq!(encode_env(&env).is_err(), refused, "{name}");
        }
    }

    #[test]
    fn refused_keys_are_refused() {
        let vectors = testdata(GO_VECTORS);
        for case in vectors["refused_keys"].as_array().expect("refused_keys") {
            let name = text(&case["name"]);
            let want_any = strings(&case["want_any"]);
            let reason = check_public_key(&unb64(text(&case["key"]))).expect_err(name);
            assert!(want_any.iter().any(|want| reason.contains(want.as_str())), "{name}: {reason}");
            // The same key as the base64 text a caller passes.
            let err = env_key_der(text(&case["key"]).as_bytes()).expect_err(name).to_string();
            assert!(err.starts_with("sealed env: the env key: "), "{name}: {err}");
            assert!(want_any.iter().any(|want| err.contains(want.as_str())), "{name}: {err}");
        }
    }

    #[test]
    fn env_key_forms_give_one_key() {
        let der = env_key_public();
        let b64 = wire(&der);
        let pem = format!("{PEM_BEGIN}\n{}\n{}\n{PEM_END}\n", &b64[..64], &b64[64..]);
        let wrapped = format!("  {}\n{}\r\n", &b64[..30], &b64[30..]);
        for input in [der.clone(), b64.clone().into_bytes(), pem.clone().into_bytes(), wrapped.into_bytes()] {
            assert_eq!(env_key_der(&input).expect("env key"), der);
        }
        for bad in [
            pem.replace(PEM_END, "").into_bytes(),
            pem.replace("PUBLIC KEY", "EC PUBLIC KEY").into_bytes(),
            b"MFkw!!".to_vec(),
            vec![0xff, 0xfe],
        ] {
            assert_eq!(
                env_key_der(&bad).expect_err("bad key").to_string(),
                "sealed env: the env key: not a SubjectPublicKeyInfo"
            );
        }
        // A point off the curve, in the canonical form.
        let mut off = der.clone();
        off[90] ^= 1;
        assert_eq!(check_public_key(&off), Err(NOT_SPKI));
        // The raw point is not an SPKI, though aws-lc-rs would take it.
        assert_eq!(check_public_key(&der[26..]), Err(NOT_SPKI));
    }

    #[test]
    fn command_vectors_match() {
        let vectors = testdata(COMMAND_VECTORS);
        let list = vectors["vectors"].as_array().expect("vectors");
        assert!(!list.is_empty());
        for case in list {
            let argv = strings(&case["argv"]);
            assert_eq!(command_text(&argv), text(&case["cmd"]), "{}", text(&case["name"]));
            if let Some(want) = case.get("encoding_hex") {
                assert_eq!(hex(&command_encoding(&argv)), text(want), "{}", text(&case["name"]));
            }
        }
    }

    fn header() -> Header {
        Header {
            key_arn: "arn:aws:kms:us-east-1:111122223333:key/k".to_string(),
            ephemeral_key: Vec::new(),
            image: format!("sha256:{}", "ab".repeat(32)),
            profile: PROFILE_SEALED.to_string(),
            owner: "team:acme".to_string(),
            command: COMMAND_IMAGE.to_string(),
        }
    }

    #[test]
    fn header_checks_match_the_server() {
        let env = HashMap::from([("A".to_string(), "1".to_string())]);
        let plain = encode_env(&env).unwrap();
        let cases: Vec<(Header, &str)> = vec![
            (Header { key_arn: String::new(), ..header() }, "ARN is empty"),
            (Header { key_arn: "a b".to_string(), ..header() }, "ARN is empty"),
            (Header { key_arn: "a".repeat(2049), ..header() }, "ARN is empty"),
            (Header { image: "sha256:AB".to_string(), ..header() }, "not named by its digest"),
            (Header { profile: "Sealed".to_string(), ..header() }, "not a profile name"),
            (Header { profile: "s".repeat(33), ..header() }, "not a profile name"),
            (Header { owner: "o".repeat(257), ..header() }, "longer than 256"),
            (Header { owner: "a\tb".to_string(), ..header() }, "not printable ASCII"),
            (Header { command: "ls".to_string(), ..header() }, "neither \"image\""),
        ];
        for (bad, want) in cases {
            let err = seal(&env_key_public(), bad, &plain).expect_err(want).to_string();
            assert!(err.contains(want), "{want}: {err}");
        }
        for good in [
            Header { owner: String::new(), ..header() },
            Header { owner: "o".repeat(256), ..header() },
            Header { command: command_text(&["sh".to_string()]), ..header() },
        ] {
            seal(&env_key_public(), good, &plain).expect("a good header");
        }
    }

    #[test]
    fn a_box_over_64_kib_is_refused() {
        let env = HashMap::from([("BIG".to_string(), "x".repeat(65536))]);
        let plain = encode_env(&env).expect("the env itself is fine");
        let err = seal(&env_key_public(), header(), &plain).expect_err("too big").to_string();
        assert!(err.starts_with("sealed env: the sealed env is ") && err.ends_with("bytes, more than 65536"), "{err}");
        assert!(!err.contains("xxxx"), "{err}");
    }

    #[test]
    fn each_seal_is_new() {
        let env = HashMap::from([("API_TOKEN".to_string(), "canary".to_string())]);
        let plain = encode_env(&env).unwrap();
        let one = seal(&env_key_public(), header(), &plain).unwrap();
        let two = seal(&env_key_public(), header(), &plain).unwrap();
        assert_ne!(one, two);
        let (h1, e1) = open(&one, &env_key_private()).expect("open one");
        let (h2, e2) = open(&two, &env_key_private()).expect("open two");
        // A new one-time key and a new nonce each time.
        assert_ne!(h1.ephemeral_key, h2.ephemeral_key);
        let nonce = |b: &[u8], h: &Header| b[h.encode().len()..h.encode().len() + NONCE_SIZE].to_vec();
        assert_ne!(nonce(&one, &h1), nonce(&two, &h2));
        assert_eq!((h1.ephemeral_key.len(), e1.clone()), (P256_SPKI_LEN, e2));
        assert_eq!(e1["API_TOKEN"], "canary");
        // A changed byte anywhere stops it opening.
        for at in [20, one.len() - 1] {
            let mut bad = one.clone();
            bad[at] ^= 1;
            assert!(open(&bad, &env_key_private()).is_err(), "byte {at}");
        }
    }

    #[test]
    fn json_strings_are_go_s() {
        let env = HashMap::from([(
            "K".to_string(),
            "\u{0}\u{1}\u{8}\u{c}\u{1f}\u{7f}<>&/\"\\\u{2028}\u{2029}é😀".to_string(),
        )]);
        // NUL is refused before encoding, so drop it for this check.
        let env: HashMap<String, String> = env.into_iter().map(|(k, v)| (k, v.replace('\0', ""))).collect();
        assert_eq!(
            String::from_utf8(encode_env(&env).unwrap()).unwrap(),
            "{\"K\":\"\\u0001\\b\\f\\u001f\u{7f}<>&/\\\"\\\\\\u2028\\u2029é😀\"}"
        );
    }
}
