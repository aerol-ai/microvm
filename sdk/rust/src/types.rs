use serde::{Deserialize, Serialize};

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MountType {
    S3,
    Nfs,
    Sshfs,
    Rclone,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RegistryAuth {
    pub server: String,
    pub username: String,
    pub password: String,
}

/// Per-request push directive for `Client::build_image_with_options`.
/// Credentials are forwarded to the daemon as a one-shot `X-Registry-Auth`
/// header on the underlying push call and are never persisted server-side.
#[derive(Debug, Clone, Default)]
pub struct BuildImagePushOptions {
    /// Destination repository, e.g. `"ghcr.io/my-org/my-image"`.
    pub registry: String,
    /// Destination tag. The daemon defaults to `"latest"` when empty.
    pub tag: Option<String>,
    /// Registry serveraddress, e.g. `"ghcr.io"`. Sent inside `X-Registry-Auth`.
    pub server: Option<String>,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default)]
pub struct BuildImageOptions {
    pub push: Option<BuildImagePushOptions>,
}

#[derive(Debug, Clone)]
pub struct BuildImageResult {
    /// Local content-addressed tag (always returned).
    pub image: String,
    /// Pushed reference (e.g. `"ghcr.io/x/y:v1"`) when push was requested.
    pub pushed: Option<String>,
}

/// Clone-generation marker for a sandbox.
///
/// `generation` changes every time the sandbox is resumed from a snapshot
/// (i.e. it is a clone). A long-lived process running *inside* the sandbox can
/// poll this and reseed its own userspace PRNGs when the token changes — two
/// clones otherwise share the snapshot's frozen seed state. Read-only: the SDK
/// cannot reseed an in-guest process from the client side. See the "Randomness
/// in cloned sandboxes" docs page.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CloneGeneration {
    /// Opaque token that changes on every resume-from-snapshot.
    pub generation: String,
    /// Host wall-clock of the last resume, in unix nanoseconds. 0 = never resumed.
    #[serde(default)]
    pub resumed_at: i64,
}

/// Options for `create_snapshot_with_options`.
#[derive(Debug, Clone, Default)]
pub struct CreateSnapshotOptions {
    /// Whether the snapshot may pause a running sandbox. `None` (the
    /// default) or `Some(true)`: a running sandbox is paused while it is
    /// copied (its disk writes wait; Docker pauses the container) and keeps
    /// running afterwards. `Some(false)`: a sandbox that is not stopped is
    /// refused with HTTP 409 instead, for a workload that must never stall.
    pub allow_pause: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct RegisterSnapshotOptions {
    /// Human-readable identifier other callers use in create-time snapshot references.
    pub name: String,
    /// Pre-built registry image reference. Mutually exclusive with `dockerfile_content`.
    pub image: Option<String>,
    /// Literal Dockerfile the daemon will build. Mutually exclusive with `image`.
    pub dockerfile_content: Option<String>,
    /// Uploaded build-context hashes for future COPY/ADD resolution.
    pub context_hashes: Vec<String>,
    /// Optional command override persisted on the snapshot row.
    pub entrypoint: Vec<String>,
    /// Region hint persisted for read-back.
    pub region_id: Option<String>,
    /// Resource hints surfaced back on the snapshot row.
    pub cpu: Option<f64>,
    pub gpu: Option<f64>,
    pub memory_mb: Option<u32>,
    pub disk_gb: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MountSpec {
    #[serde(rename = "type")]
    pub mount_type: MountType,
    pub target: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "read_only", skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MountSpecRedacted {
    #[serde(rename = "type")]
    pub mount_type: MountType,
    pub target: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "read_only", default)]
    pub read_only: bool,
    #[serde(rename = "has_credentials", default)]
    pub has_credentials: bool,
}

/// A named, operator-backed persistent volume to attach by name. The operator
/// configures the shared backend (S3/NFS); the caller supplies nothing else.
/// Persists across the sandbox lifecycle and can be re-attached by name.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct PlatformVolumeMount {
    pub name: String,
    pub path: String,
    #[serde(rename = "read_only", skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    /// `Some(true)` deletes the volume (its files and its record) once the
    /// last sandbox using it is deleted. It is set when the volume is first
    /// made; a later sandbox naming the same volume must pass the same value,
    /// or the create fails with HTTP 409. `None` is `false`: the volume
    /// outlives its sandboxes.
    #[serde(
        rename = "delete_with_sandbox",
        skip_serializing_if = "Option::is_none"
    )]
    pub delete_with_sandbox: Option<bool>,
}

/// GPU hardware vendor for sandbox GPU allocation.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GPUVendor {
    /// NVIDIA GPUs via nvidia-container-runtime. Requires
    /// nvidia-container-toolkit on the host.
    Nvidia,
    /// AMD GPUs via ROCm (/dev/kfd + /dev/dri). Requires ROCm drivers
    /// on the host.
    Amd,
    /// Apple Silicon GPU via Docker Desktop's experimental Metal support.
    /// Only functional on macOS with Docker Desktop.
    Apple,
}

/// GPU resources to attach to a sandbox at creation time. Not compatible
/// with runtime `"gvisor"`.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GPUOptions {
    /// GPU hardware vendor. Required.
    pub vendor: GPUVendor,
    /// Number of GPUs. `-1` = all available, `0`/omit = default (1).
    /// Ignored for AMD (all AMD GPUs on the host are exposed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<i32>,
    /// For NVIDIA: GPU indices (`"0"`, `"1"`) or UUIDs (`"GPU-abc123..."`).
    /// For AMD and Apple: ignored.
    #[serde(rename = "device_ids", skip_serializing_if = "Option::is_none")]
    pub device_ids: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CreateOptions {
    pub image: String,
    /// Sent as the create's `Idempotency-Key` header, never in the body. A
    /// create sent again with the same key and the same options returns the
    /// sandbox the first one made instead of making a second; the same key
    /// with different options fails with an `Error::Api` whose code is
    /// `"idempotency_key_reused"` (HTTP 422). Keys are scoped to the caller's
    /// account.
    ///
    /// `None` makes the SDK send a random key for each `create` call, reused
    /// on that call's automatic retries, so a retry after a timeout cannot
    /// make a second sandbox. Set your own to make your own retries of the
    /// whole call safe too, such as after your process restarts.
    #[serde(skip)]
    pub idempotency_key: Option<String>,
    /// Optional name, unique among the caller's sandboxes (another account may
    /// use the same name); a repeat create with a held name returns HTTP 409.
    /// Names starting with `owner:` or shaped like a sandbox ID (`sb-` plus 16
    /// hex) are rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Free-form key/value labels; filter on them with `Client::list_with_tags`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u32>,
    #[serde(rename = "memory_mb", skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(rename = "disk_gb", skip_serializing_if = "Option::is_none")]
    pub disk_gb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "os_user", skip_serializing_if = "Option::is_none")]
    pub os_user: Option<String>,
    #[serde(rename = "network_block_all", skip_serializing_if = "Option::is_none")]
    pub network_block_all: Option<bool>,
    /// Egress allowlist: CIDRs, hostnames, `*.suffix` wildcards and
    /// `host:port` entries. Alone, the sandbox may reach only these; with
    /// `network_deny_out`, allow wins, then deny, then the default is allow.
    /// Use `network_block_all` for a full block.
    #[serde(rename = "network_allow_out", skip_serializing_if = "Option::is_none")]
    pub network_allow_out: Option<Vec<String>>,
    /// Egress blocklist of CIDRs (never hostnames): alone, the sandbox may
    /// reach anything except these destinations.
    #[serde(rename = "network_deny_out", skip_serializing_if = "Option::is_none")]
    pub network_deny_out: Option<Vec<String>>,
    /// Named egress profiles whose entries join `network_allow_out` (see
    /// `put_egress_profile`). A profile change reaches every sandbox using it.
    #[serde(rename = "egress_profiles", skip_serializing_if = "Option::is_none")]
    pub egress_profiles: Option<Vec<String>>,
    /// `"learn"` gives the sandbox open egress and records what it reaches,
    /// so `learned` can suggest an allow list. Trusted runs only. `None` is
    /// `"enforce"`.
    #[serde(rename = "network_egress_mode", skip_serializing_if = "Option::is_none")]
    pub network_egress_mode: Option<String>,
    /// Method and path rules that refine hosts the allow list already admits
    /// (at most 32). An inspect rule makes the egress gateway terminate TLS
    /// on 443 with the node's CA, which only a sandbox created with such a
    /// rule trusts, so set inspect rules here rather than adding them later.
    #[serde(rename = "network_egress_rules", skip_serializing_if = "Option::is_none")]
    pub network_egress_rules: Option<Vec<EgressRule>>,
    /// Public exposure at create. `None` or `Some(false)` creates the sandbox
    /// private (no public URL; reachable through the toolbox proxy and SSH
    /// gateway); `Some(true)` makes it public from boot. Either way, the first
    /// `expose_port` makes the sandbox public.
    #[serde(rename = "allow_public_traffic", skip_serializing_if = "Option::is_none")]
    pub allow_public_traffic: Option<bool>,
    /// Rewrite the upstream `Host` header on ingress to exposed HTTP ports to
    /// this value so frameworks that validate Host (Vite, Django, webpack-dev-
    /// server) accept the request. `None`/empty passes it through. HTTP-only;
    /// TCP/TLS exposures ignore it.
    #[serde(rename = "mask_request_host", skip_serializing_if = "Option::is_none")]
    pub mask_request_host: Option<String>,
    /// Cap on bytes the sandbox may receive before its ingress is dropped via
    /// per-IP iptables rule. `0` (or omit) means unlimited. Limits can be
    /// raised or lifted at runtime via [`Client::set_network_limits`].
    #[serde(
        rename = "network_bytes_in_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_bytes_in_limit: Option<i64>,
    /// Cap on bytes the sandbox may send before its egress is dropped. `0`
    /// (or omit) means unlimited. The block reuses the same iptables row as
    /// `network_block_all`; clearing the quota does not lift an operator-set
    /// blanket egress block.
    #[serde(
        rename = "network_bytes_out_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_bytes_out_limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryAuth>,
    #[serde(rename = "container_command", skip_serializing_if = "Option::is_none")]
    pub container_command: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mounts: Option<Vec<MountSpec>>,
    /// Named, operator-backed persistent volumes to attach by name. Requires the
    /// operator to have enabled platform volumes (else the create returns 412).
    #[serde(rename = "platform_volumes", skip_serializing_if = "Option::is_none")]
    pub platform_volumes: Option<Vec<PlatformVolumeMount>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<Lifecycle>,
    /// Owner-node death policy. Omit for non-HA sandboxes; set
    /// `Failover { policy: "recreate".into() }` to opt into best-effort
    /// cluster recreation from the replicated create spec.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<Failover>,
    /// Limit which nodes may run the sandbox, by zone and node labels. Kept
    /// on failover. No matching node fails the create with 409
    /// `placement_unsatisfiable`; it never falls back to another node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<PlacementRule>,
    /// Container runtime for this sandbox. Omit to inherit the host default
    /// (SB_CONTAINER_RUNTIME). Use `"gvisor"` for runsc-backed isolation when
    /// running untrusted workloads. `"kata"` is reserved and rejected by the
    /// API today. Not compatible with `gpus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Firecracker template id from [`Client::create_template`](crate::Client::create_template).
    /// Requires `runtime = "firecracker"` and `image`; the sandbox boots the
    /// template's prepared rootfs instead of building one per create, so the
    /// template must be ready. Other runtimes ignore it.
    #[serde(rename = "template_id", skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Attach GPU resources to the sandbox. Omit for CPU-only workloads.
    /// Not compatible with `runtime = "gvisor"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpus: Option<GPUOptions>,
    /// Custom hostnames to attach to the sandbox at create time. Each entry
    /// is server-normalized (lowercased, trailing dot stripped). Server-side
    /// cap: `MaxCustomDomainsPerCreateRequest` (5). After create, manage the
    /// list via [`Sandbox::add_custom_domain`] / [`Sandbox::remove_custom_domain`].
    #[serde(rename = "custom_domains", skip_serializing_if = "Option::is_none")]
    pub custom_domains: Option<Vec<String>>,
    /// Survival class across daemon restarts. Omit for the runtime default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durability: Option<String>,
    /// WASM module / isolate bundle reference. When runtime is wasm or
    /// isolate, may be used instead of image.
    #[serde(rename = "module_ref", skip_serializing_if = "Option::is_none")]
    pub module_ref: Option<String>,
    /// Isolate-group key for `runtime = "isolate"`. Server-authorized; when
    /// omitted the group key falls back to the authenticated identity.
    /// Ignored by other runtimes.
    #[serde(rename = "tenant_id", skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// A short-lived cloud identity token for the sandbox (AWS, GCP,
    /// Azure). The role tag must be on your team's allow list
    /// ([`Client::put_identity_role`](crate::Client::put_identity_role)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityOptions>,
    /// Ask for a confidential sandbox: a Firecracker VM on an AWS Nitro
    /// node set up for confidential work. `Some(ConfidentialOptions::default())`
    /// takes any profile. The image must be named by digest, and plain
    /// `env` is refused: pass the env as [`ConfidentialOptions::env`], which
    /// the SDK seals. Before the first such create, [`Client::create`](crate::Client::create)
    /// checks once that the server knows this option (a create with a
    /// sealed env checks every time), and fills in
    /// `runtime = "firecracker-nitro"` when `runtime` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<ConfidentialOptions>,
}

/// What a confidential create asks for.
///
/// `env` and `env_key` never go on the wire: [`Client::create`](crate::Client::create)
/// sends only the sealed box made from them.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct ConfidentialOptions {
    /// `"sealed"` (the host can run nothing in the sandbox and read nothing
    /// from it) or `"open"` (commands and files work as on any sandbox).
    /// `None` takes either; with `env` it must be `None` or `"sealed"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The sandbox's env, sealed. [`Client::create`](crate::Client::create)
    /// seals it in this process to the customer's env key (`env_key`), and
    /// only the sandbox's measured guest can open it (it asks KMS, which
    /// answers only that guest). No AerolVM server or worker can read it;
    /// the create sends only the sealed box. It needs the `"sealed"`
    /// profile, an image named by its digest (`repo@sha256:...`) and no
    /// plain [`CreateOptions::env`]. 1 to 1024 names; names that start
    /// with `SB_` or `AEROLVM_` (in any case) are AerolVM's own.
    ///
    /// Each `create` call seals anew, and a new box is a new body. So with
    /// your own [`CreateOptions::idempotency_key`], a second `create` call
    /// gets the error code `"idempotency_key_reused"`: get the sandbox
    /// instead. The call's own automatic retries resend the same box.
    #[serde(skip)]
    pub env: Option<std::collections::HashMap<String, String>>,
    /// The env key's public key, required with `env`: what `aws kms
    /// get-public-key` gives for the customer's env key (ECC_NIST_P256,
    /// KEY_AGREEMENT). Pass the base64 text `--query PublicKey --output
    /// text` prints, its DER bytes, or PEM. The SDK seals only to this key
    /// and refuses a server that names another: a server that lied about
    /// the key could otherwise read the env.
    #[serde(skip)]
    pub env_key: Option<Vec<u8>>,
}

// By hand: an env value can be a secret, so Debug shows how many names the
// env has and how long the key is, never a name, a value or the key.
impl std::fmt::Debug for ConfidentialOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Count(usize, &'static str);
        impl std::fmt::Debug for Count {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "<{} {}>", self.0, self.1)
            }
        }
        f.debug_struct("ConfidentialOptions")
            .field("profile", &self.profile)
            .field("env", &self.env.as_ref().map(|env| Count(env.len(), "names")))
            .field("env_key", &self.env_key.as_ref().map(|key| Count(key.len(), "bytes")))
            .finish()
    }
}

/// The confidential part of a sandbox, as `get` shows it.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxConfidential {
    /// The profile of the node the sandbox runs on: `"sealed"` or `"open"`.
    #[serde(default)]
    pub profile: String,
    /// The create gave the guest a sealed env ([`ConfidentialOptions::env`]).
    #[serde(default, skip_serializing_if = "is_false")]
    pub sealed_env: bool,
    /// That sealed env's digest, `"sha256:<hex>"`, which the guest measures.
    /// The server keeps the digest, never the env. Empty without one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub env_digest: String,
}

/// The body of `GET /v1/confidential`, from [`Client::confidential_info`](crate::Client::confidential_info).
/// It never names a node.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ConfidentialInfo {
    /// A node that can run a confidential sandbox is up now.
    pub available: bool,
    /// The profiles a create can ask for now, sorted.
    #[serde(deserialize_with = "null_as_empty_strings")]
    pub profiles: Vec<String>,
    /// The env key a sealed env ([`ConfidentialOptions::env`]) is sealed
    /// to, when a node that takes creates opens sealed env; `None` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_key: Option<ConfidentialEnvKey>,
    /// The caller's owner as a confidential guest measures it, which a
    /// sealed env must name: `""` for an operator.
    pub owner: String,
}

/// The customer's env key, as `GET /v1/confidential` names it.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ConfidentialEnvKey {
    /// The key's ARN: a sealed env names it, and the guest asks this key
    /// for the secret that opens the env.
    pub key_arn: String,
    /// The key's public half: a P-256 SubjectPublicKeyInfo in DER, as
    /// base64 text (as on the wire, and as `aws kms get-public-key` prints).
    pub public_key: String,
    /// The sealed env's format: `"aerolvm-envbox/1"`.
    pub alg: String,
}

/// A cloud identity for a sandbox. The server signs a one-hour token whose
/// subject is your team and `role_tag`, writes it to
/// `/run/aerolvm/identity/token` inside the sandbox and refreshes it.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityOptions {
    pub role_tag: String,
    /// The token's `aud`; empty means `"sts.amazonaws.com"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audience: String,
    /// Also sets `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` for the AWS SDKs.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aws_role_arn: String,
    /// Set both to give the Azure SDKs `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`
    /// and `AZURE_FEDERATED_TOKEN_FILE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub azure_client_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub azure_tenant_id: String,
}

/// A sandbox's cloud identity as `get` shows it. Never the token.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxIdentity {
    pub role_tag: String,
    pub audience: String,
    /// The token's `sub`: what your cloud's trust policy matches.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_role_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azure_tenant_id: Option<String>,
    pub token_file: String,
    /// When the token now in the sandbox expires; `None` until the first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// One role tag on a team's identity allow list.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityRole {
    pub tag: String,
    /// The least caller role that may create a sandbox with this tag:
    /// `"runner"` or `"admin"`.
    pub min_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// The body of `put_identity_role`, and the team it changes (`None` is the
/// operator namespace: sandboxes the operator token creates).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityRoleOptions {
    pub min_role: String,
    pub team: Option<String>,
}

/// Paging for `list_identity_roles`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListIdentityRolesOptions {
    pub team: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

/// One page of a team's identity allow list.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityRoleList {
    #[serde(default, deserialize_with = "null_as_empty_roles")]
    pub roles: Vec<IdentityRole>,
    /// Pass back as `cursor` for the next page; absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

fn null_as_empty_roles<'de, D>(d: D) -> Result<Vec<IdentityRole>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<IdentityRole>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct Lifecycle {
    #[serde(
        rename = "stop_if_idle_for",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub stop_if_idle_for: u64,
    #[serde(
        rename = "destroy_if_idle_for",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub destroy_if_idle_for: u64,
    #[serde(rename = "stop_at_age", default, skip_serializing_if = "is_zero_u64")]
    pub stop_at_age: u64,
    #[serde(
        rename = "destroy_at_age",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub destroy_at_age: u64,
    /// Opts the sandbox into HTTP wake-on-request: auto-stop when idle,
    /// resume on the next inbound HTTP request. Requires `stop_if_idle_for`
    /// to be set; the server rejects `serverless = true` without an idle
    /// window.
    #[serde(default, skip_serializing_if = "is_false")]
    pub serverless: bool,
    /// Starts the sandbox again when it crashes or runs out of memory,
    /// waiting 5 s, then 10 s, 20 s and so on up to 5 minutes; the wait goes
    /// back to 5 s after 10 minutes of running. Docker, gVisor and
    /// containerd sandboxes only (others answer 400).
    #[serde(rename = "restart_on_failure", default, skip_serializing_if = "is_false")]
    pub restart_on_failure: bool,
    /// Deletes the sandbox this long (nanoseconds) after its main program
    /// ends; checked about once a minute. Not for WebAssembly or V8-isolate
    /// sandboxes (400).
    #[serde(
        rename = "destroy_after_exit_for",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub destroy_after_exit_for: u64,
    /// Deletes the sandbox at this clock time, an RFC 3339 string such as
    /// `"2026-11-06T18:00:00Z"`. The server turns it into `destroy_at_age`,
    /// which is what the sandbox shows; a past time is refused with a 400.
    #[serde(rename = "destroy_at", default, skip_serializing_if = "Option::is_none")]
    pub destroy_at: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub type UpdateLifecycleOptions = Lifecycle;

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct Failover {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
}

/// Where a sandbox may run in a cluster. Every field you set must match the
/// node's labels exactly.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct PlacementRule {
    /// Run only on nodes in this zone (the node's `SB_NODE_ZONE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Run only on nodes that have all of these labels (`SB_NODE_LABELS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<std::collections::HashMap<String, String>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ResizeOptions {
    pub cpu: Option<u32>,
    #[serde(rename = "memory_mb", skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(rename = "disk_gb", skip_serializing_if = "Option::is_none")]
    pub disk_gb: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ExposedPort {
    #[serde(rename = "sandbox_id")]
    pub sandbox_id: String,
    pub port: u16,
    #[serde(rename = "public_url")]
    pub public_url: String,
    #[serde(rename = "created_at")]
    pub created_at: String,
}

/// Per-domain lifecycle state surfaced through the API. Mirrors
/// `pkg/models/custom_domain.go::CustomDomainStatus` on the server.
/// - `PendingDns`: row exists, Caddy has not yet asked for the hostname.
/// - `Issuing`: first ask hit, ACME flow started.
/// - `Ready`: cert in shared storage, serving connections.
/// - `Failed`: Caddy gave up on ACME for this host (see `last_error`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustomDomainStatus {
    PendingDns,
    Issuing,
    Ready,
    Failed,
}

/// Per-hostname row returned by the custom-domains endpoints. Mirrors
/// `pkg/models.CustomDomain`. `last_error` is only populated when
/// `status == CustomDomainStatus::Failed`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CustomDomain {
    pub hostname: String,
    pub status: CustomDomainStatus,
    #[serde(rename = "last_error", default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "updated_at")]
    pub updated_at: String,
    /// Container port traffic to this hostname dials. `0` (the default) means
    /// the sandbox's toolbox port — preserves the pre-target-port behavior.
    /// Set once at attach time via [`AddCustomDomainOptions::port`].
    #[serde(rename = "target_port", default, skip_serializing_if = "is_zero_u16")]
    pub target_port: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

/// Options for [`Sandbox::add_custom_domain`]. `port` pins the container port
/// traffic to this hostname dials; leave `None` (or set to `0`) to route to the
/// sandbox's toolbox port (the default). Re-adding the same hostname with a
/// different port returns 409 — detach first.
#[derive(Debug, Clone, Default)]
pub struct AddCustomDomainOptions {
    pub port: Option<u16>,
}

impl AddCustomDomainOptions {
    pub fn with_port(port: u16) -> Self {
        Self { port: Some(port) }
    }
}

/// Wire envelope returned by the custom-domains endpoints — kept private;
/// callers consume the public `Vec<CustomDomain>` instead.
#[derive(Deserialize)]
pub(crate) struct CustomDomainListWire {
    #[serde(rename = "custom_domains", default)]
    pub custom_domains: Vec<CustomDomain>,
}

/// Cluster-published address(es) DNS for a custom domain must point at.
/// Mirrors `pkg/models.IngressTarget` on the server.
///
/// - `source = "hostname"`: cluster advertises a stable hostname — DNS for
///   custom domains is a CNAME to `hostname`.
/// - `source = "ips"`: cluster advertises one or more raw IPs — DNS is one A
///   (and AAAA for IPv6) record per entry in `ips`.
/// - `source = "mixed"`: some ingress nodes gossip a hostname, others gossip
///   raw IPs. Prefer the hostname; render both for apex domains without
///   CNAME flattening.
/// - `source = "unknown"`: no ingress node has gossiped a public address yet.
///   Treat the target as unusable rather than guessing.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct IngressTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    pub source: String,
}

/// One DNS row a user must add at their provider to make a custom domain
/// reach the cluster. Mirrors `pkg/models.DNSRecord`. `notes` carries
/// provider-specific gotchas the server pre-renders (e.g. Cloudflare
/// "DNS only, gray cloud" warning) when relevant. `record_type` is one of
/// `CNAME`, `A`, `AAAA`, `ANAME`, or `ALIAS` — the last two appear only for
/// an apex domain on a hostname ingress, as mutually-exclusive flattening
/// alternatives to `CNAME` (add the one your provider supports, per `notes`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub hostname: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Response body for `GET /v1/sandboxes/{id}/custom-domains/dns`. Mirrors
/// `pkg/models.CustomDomainDNSRecords`. `records` is the flat ready-to-paste
/// list (one row per custom domain × per ingress address); `target` is the
/// raw aggregation the records were composed from, so callers can render
/// their own UI without a second fetch.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct CustomDomainDnsRecords {
    #[serde(default)]
    pub records: Vec<DnsRecord>,
    pub target: IngressTarget,
}

/// Wire protocol an exposure publishes through.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExposeProtocol {
    /// Caddy HTTP reverse proxy at `https://<id>-<port>.<domain>`.
    Http,
    /// Raw caddy-l4 listener on a parent-host port.
    Tcp,
    /// caddy-l4 TLS-SNI route on the shared layer4 server.
    Tls,
}

impl Default for ExposeProtocol {
    fn default() -> Self {
        ExposeProtocol::Http
    }
}

/// Options for [`Sandbox::expose_port`] / [`Client::expose_port`]. Defaults to
/// `ExposeProtocol::Http` so `ExposeOptions::default()` keeps the historical
/// behavior.
#[derive(Default, Debug, Clone, Copy)]
pub struct ExposeOptions {
    pub protocol: ExposeProtocol,
    /// Who can open the URL. `None` sends nothing: a new port is public and
    /// an exposed port keeps what it has. Pass a value to change it.
    pub visibility: Option<ExposeVisibility>,
}

/// Who can open a port's URL. `Token` makes it need a sandbox token for
/// that port (`sandbox.create_token` with `port`); HTTP ports on a server
/// with a domain only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposeVisibility {
    Public,
    Token,
}

impl ExposeVisibility {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExposeVisibility::Public => "public",
            ExposeVisibility::Token => "token",
        }
    }
}

impl ExposeOptions {
    pub fn http() -> Self {
        Self {
            protocol: ExposeProtocol::Http,
            visibility: None,
        }
    }
    pub fn tcp() -> Self {
        Self {
            protocol: ExposeProtocol::Tcp,
            visibility: None,
        }
    }
    pub fn tls() -> Self {
        Self {
            protocol: ExposeProtocol::Tls,
            visibility: None,
        }
    }
    /// An HTTP port whose URL needs a sandbox token.
    pub fn token() -> Self {
        Self {
            protocol: ExposeProtocol::Http,
            visibility: Some(ExposeVisibility::Token),
        }
    }
    /// Sets who can open the URL.
    pub fn with_visibility(mut self, visibility: ExposeVisibility) -> Self {
        self.visibility = Some(visibility);
        self
    }
}

/// Outcome of a successful expose call. The `Tcp` variant carries `host` and
/// `host_port` because native protocol clients (psql, redis-cli, mysql,
/// mongosh) need them to dial; HTTP and TLS exposures only need the URL.
#[derive(Debug, Clone)]
pub enum ExposeResult {
    Http {
        url: String,
    },
    Tcp {
        url: String,
        host: String,
        host_port: u16,
    },
    Tls {
        url: String,
    },
}

/// Everything an expose call reports, including who can open the URL.
/// [`Client::expose_port_info`](crate::Client::expose_port_info) returns it.
/// It exists beside [`ExposeResult`] because that enum's variants have no
/// room for the visibility: adding a field to them would break every match
/// on `ExposeResult::Http { url }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposePortInfo {
    pub protocol: ExposeProtocol,
    pub url: String,
    /// Set for TCP exposures: native clients (psql, redis-cli) dial it.
    pub host: Option<String>,
    /// Set for TCP exposures, with `host`.
    pub host_port: Option<u16>,
    /// `Token` when the URL needs a sandbox token, `Public` otherwise. The
    /// server leaves the field out for a public port, and servers from
    /// before token-only ports never send it; both read as `Public`.
    pub visibility: ExposeVisibility,
}

/// Wire shape for the expose response — kept private; callers consume the
/// public [`ExposeResult`] enum or [`ExposePortInfo`] instead.
#[derive(Deserialize)]
pub(crate) struct ExposePortResponseWire {
    pub protocol: String,
    #[serde(rename = "public_url")]
    pub public_url: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(rename = "host_port", default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub visibility: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Sandbox {
    pub id: String,
    /// Name set at create time, unique per owner. `None` for unnamed sandboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<std::collections::HashMap<String, String>>,
    pub image: String,
    pub status: String,
    #[serde(rename = "public_url")]
    pub public_url: String,
    #[serde(rename = "container_id")]
    pub container_id: Option<String>,
    #[serde(rename = "container_ip")]
    pub container_ip: Option<String>,
    pub cpu: u32,
    #[serde(rename = "memory_mb")]
    pub memory_mb: u32,
    #[serde(rename = "disk_gb")]
    pub disk_gb: u32,
    #[serde(rename = "os_user")]
    pub os_user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "network_block_all")]
    pub network_block_all: bool,
    /// Hostname-egress state on get (container runtimes): "active", "held"
    /// or "unavailable"; "unenforced" when the server's firewall is off and
    /// nothing filters the sandbox. `None` otherwise, and on list results.
    #[serde(default, rename = "egress_status", skip_serializing_if = "Option::is_none")]
    pub egress_status: Option<String>,
    /// Egress profiles this sandbox references.
    #[serde(default, rename = "egress_profiles", skip_serializing_if = "Option::is_none")]
    pub egress_profiles: Option<Vec<String>>,
    /// The generation of each referenced profile live on the sandbox.
    #[serde(default, rename = "egress_profiles_applied", skip_serializing_if = "Option::is_none")]
    pub egress_profiles_applied: Option<Vec<EgressProfileRef>>,
    /// `"learn"` while the sandbox records its egress.
    #[serde(default, rename = "network_egress_mode", skip_serializing_if = "Option::is_none")]
    pub network_egress_mode: Option<String>,
    /// Method and path rules on the sandbox's egress; `None` when it has none.
    #[serde(default, rename = "network_egress_rules", skip_serializing_if = "Option::is_none")]
    pub network_egress_rules: Option<Vec<EgressRule>>,
    #[serde(rename = "toolbox_enabled")]
    pub toolbox_enabled: bool,
    #[serde(rename = "ssh_public_key", skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(rename = "exposed_ports", skip_serializing_if = "Option::is_none")]
    pub exposed_ports: Option<Vec<ExposedPort>>,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "updated_at")]
    pub updated_at: String,
    #[serde(rename = "last_active_at")]
    pub last_active_at: String,
    #[serde(rename = "last_error", skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Why the sandbox is in its status (see the `STATUS_REASON_*`
    /// constants). `None` when a call simply created or started it.
    #[serde(default, rename = "status_reason", skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    /// Exit code behind `out_of_memory`, `crashed`, `program_exited` and
    /// `restarted`. `Some(0)` is a real exit code.
    #[serde(default, rename = "exit_code", skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(rename = "container_command", skip_serializing_if = "Option::is_none")]
    pub container_command: Option<Vec<String>>,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    /// Owner-node death policy this sandbox was created with. `None` means
    /// the default non-HA behavior.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<Failover>,
    /// Container runtime this sandbox is running under. Empty string indicates
    /// a pre-migration row that resolves to the host default at start time.
    #[serde(default)]
    pub runtime: String,
    /// The hardware a VM runtime runs on: `"kvm"` for `firecracker`,
    /// `"nitro"` for `firecracker-nitro`. `None`
    /// for runtimes that are not VMs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// How the create that made this sandbox started: `"snapshot"` (a
    /// Firecracker VM the warm pool had already restored), `"parked"` (a
    /// container, WASM worker or workerd host started ahead of time) or
    /// `"none"` (nothing was waiting). `None` for a sandbox made before the
    /// server recorded it, a WASM sandbox moved to another node, or a durable
    /// WASM sandbox recreated after its node failed. A Firecracker sandbox
    /// moved to another node keeps its value; a gVisor sandbox moved with its
    /// memory reports how it was rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm: Option<String>,
    /// GPU configuration this sandbox was created with. `None` means no GPU
    /// was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpus: Option<GPUOptions>,
    /// Survival class this sandbox was created with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durability: Option<String>,
    #[serde(rename = "module_ref", skip_serializing_if = "Option::is_none")]
    pub module_ref: Option<String>,
    #[serde(rename = "module_digest", skip_serializing_if = "Option::is_none")]
    pub module_digest: Option<String>,
    /// Isolate-group key this sandbox was created under (`runtime = "isolate"` only).
    #[serde(rename = "tenant_id", skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// The sandbox's cloud identity, when it was created with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<SandboxIdentity>,
    /// Set only for a confidential sandbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<SandboxConfidential>,
}

/// Status reasons: why a sandbox is in its current status
/// (`Sandbox::status_reason`). The first eight are reasons a sandbox is
/// stopped; `program_exited`, `failover` and `restarted` can also describe a
/// started one.
pub const STATUS_REASON_USER_STOP: &str = "user_stop";
pub const STATUS_REASON_IDLE: &str = "idle";
pub const STATUS_REASON_MAX_AGE: &str = "max_age";
pub const STATUS_REASON_OUT_OF_MEMORY: &str = "out_of_memory";
pub const STATUS_REASON_DISK_LIMIT: &str = "disk_limit";
pub const STATUS_REASON_CRASHED: &str = "crashed";
pub const STATUS_REASON_RECONCILE: &str = "reconcile";
/// A drain stopped the sandbox to boot it again from its disks, so it can
/// move to another node. It is started again at once.
pub const STATUS_REASON_FORMAT_CONVERSION: &str = "format_conversion";
pub const STATUS_REASON_PROGRAM_EXITED: &str = "program_exited";
pub const STATUS_REASON_FAILOVER: &str = "failover";
pub const STATUS_REASON_RESTARTED: &str = "restarted";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CreateSandboxResponse {
    #[serde(flatten)]
    pub sandbox: Sandbox,
    #[serde(rename = "ssh_private_key", skip_serializing_if = "Option::is_none")]
    pub ssh_private_key: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SandboxSnapshot {
    pub name: String,
    pub image: String,
    #[serde(rename = "image_id", skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(rename = "source_sandbox_id")]
    pub source_sandbox_id: String,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(rename = "region_id", skip_serializing_if = "Option::is_none")]
    pub region_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<f64>,
    #[serde(rename = "memory_mb", skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(rename = "disk_gb", skip_serializing_if = "Option::is_none")]
    pub disk_gb: Option<u32>,
}

/// Paging for `list_snapshots`: one name-ordered page. Both fields are
/// optional — an empty value maps to the first page at the server default
/// page size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListSnapshotsOptions {
    pub limit: Option<u32>,
    pub starting_after: Option<String>,
}

/// One page of snapshots from `list_snapshots`.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct SnapshotList {
    #[serde(default, deserialize_with = "null_as_empty_snapshots")]
    pub snapshots: Vec<SandboxSnapshot>,
    /// `true` when another page follows; fetch it with the last name as
    /// `starting_after`.
    #[serde(rename = "has_more", default)]
    pub has_more: bool,
    /// `true` when this page may be missing some of your snapshots. Most
    /// often a cluster node that holds some of them did not answer: list
    /// again with the same `starting_after`. The server leaves it out when
    /// the page is complete.
    #[serde(default)]
    pub partial: bool,
}

fn null_as_empty_snapshots<'de, D>(d: D) -> Result<Vec<SandboxSnapshot>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<SandboxSnapshot>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HealthStatus {
    pub status: String,
    pub sandboxes: u32,
    pub docker: String,
    pub caddy: String,
    #[serde(rename = "ssh_gateway", default)]
    pub ssh_gateway: String,
    pub version: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ExecRequest {
    /// A shell command. Leave it empty when you set `argv`.
    pub command: String,
    /// Run a program with these arguments instead of `command`: spaces,
    /// quotes, `$` and `;` reach it as written. Set `command` or `argv`, not
    /// both. A sandbox whose agent predates argv returns
    /// `Error::UnsupportedFeature` before anything runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(rename = "workdir", skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "timeout_seconds", skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// Keep only the first N bytes of stdout; the rest is dropped and the
    /// command is not slowed down. A sandbox whose agent predates the caps
    /// returns `Error::UnsupportedFeature` instead of all output.
    #[serde(rename = "max_stdout_bytes", skip_serializing_if = "Option::is_none")]
    pub max_stdout_bytes: Option<u64>,
    /// Keep only the first N bytes of stderr. Same rules as `max_stdout_bytes`.
    #[serde(rename = "max_stderr_bytes", skip_serializing_if = "Option::is_none")]
    pub max_stderr_bytes: Option<u64>,
}

// A plain string is a shell command with default options, so
// `sandbox.exec("echo hello")` reads the same as exec(string) in the other SDKs.
impl From<&str> for ExecRequest {
    fn from(command: &str) -> Self {
        ExecRequest { command: command.to_string(), ..Default::default() }
    }
}

impl From<String> for ExecRequest {
    fn from(command: String) -> Self {
        ExecRequest { command, ..Default::default() }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    #[serde(rename = "exit_code")]
    pub exit_code: i32,
    #[serde(rename = "duration_ms")]
    pub duration_ms: i64,
    /// True when the command ran past its timeout and the sandbox killed its
    /// whole process group. Older sandbox agents never set it.
    #[serde(rename = "timed_out", default)]
    pub timed_out: bool,
    /// True when stdout was longer than its cap (`max_stdout_bytes`, or the
    /// server's own limit) and was cut.
    #[serde(rename = "stdout_truncated", default)]
    pub stdout_truncated: bool,
    /// True when stderr was longer than its cap and was cut.
    #[serde(rename = "stderr_truncated", default)]
    pub stderr_truncated: bool,
    /// The signal that ended the command, such as `"SIGKILL"`; `None` when
    /// it exited on its own. `exit_code` is -1 then; a shell would say 128 +
    /// the signal's number (137 for SIGKILL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ExecExitInfo {
    pub code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
}

/// Options for [`crate::Client::watch_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchOptions {
    /// Also watch every folder below the path, including folders made
    /// after the watch starts.
    pub recursive: bool,
}

/// One change a file watch reports.
///
/// `kind` is `create`, `write`, `remove`, `rename` or `chmod`, or
/// `overflow` when events were lost (list the folder again to catch up). A
/// rename shows as `rename` for the old name and `create` for the new one.
/// A newer agent may send other kinds; they are passed through unchanged.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FileEvent {
    #[serde(rename = "type")]
    pub kind: String,
    /// The absolute path that changed. Empty for most overflow events.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub is_dir: bool,
    /// Why events were lost, on an overflow only: `kernel_queue`,
    /// `event_buffer` or `watch_limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CreateSessionOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(rename = "workdir", skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SessionStatus {
    Running,
    Exited,
    Killed,
    Failed,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub name: String,
    pub argv: Vec<String>,
    #[serde(rename = "workdir", skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<String>,
    pub pty: bool,
    pub status: SessionStatus,
    #[serde(rename = "exit_code")]
    pub exit_code: i32,
    #[serde(rename = "exit_signal", skip_serializing_if = "Option::is_none")]
    pub exit_signal: Option<String>,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "started_at")]
    pub started_at: String,
    #[serde(rename = "exited_at", skip_serializing_if = "Option::is_none")]
    pub exited_at: Option<String>,
    pub recording: bool,
    pub bytes: i64,
    pub attached: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SessionList {
    pub sessions: Vec<Session>,
}

/// One record from a sandbox's audit log (`Sandbox::audit`). Kind "egress"
/// covers outbound connections and denials; a denial has result "failure"
/// and the policy reason ("host_not_allowed", "sni_not_allowed", ...).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditEvent {
    pub time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation_id: Option<String>,
    /// Records lost at this point (a gap record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<i64>,
}

/// Which nodes answered an audit read. `partial` is true when the page may
/// lack records: `missing` nodes did not answer this time (ask again), and
/// `removed` nodes left the cluster for good, so their records are only in
/// the audit export (`hint` says how to search it).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditCoverage {
    #[serde(default, deserialize_with = "null_as_empty")]
    pub answered: Vec<String>,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub missing: Vec<String>,
    #[serde(default, deserialize_with = "null_as_empty", skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default)]
    pub partial: bool,
}

/// One page of a sandbox's audit log.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditPage {
    #[serde(default, deserialize_with = "null_as_empty")]
    pub events: Vec<AuditEvent>,
    #[serde(default)]
    pub coverage: AuditCoverage,
    /// Pass back as `AuditOptions::cursor` for the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// A sandbox's whole egress policy, for `set_network_policy`. It replaces the
/// current policy: an empty field is cleared, so the default means open
/// egress. The grammar is the create one (hostnames, `*.` wildcards,
/// `host:port` and CIDRs in the allow list; CIDRs only in the deny list).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkPolicyOptions {
    pub network_block_all: bool,
    pub network_allow_out: Vec<String>,
    pub network_deny_out: Vec<String>,
    pub egress_profiles: Vec<String>,
    /// `"enforce"` or `"learn"`; empty is `"enforce"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network_egress_mode: String,
    /// Replaces the method and path rules. Adding an inspect rule to a
    /// container sandbox created without one is refused with 409: recreate
    /// it with the rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_egress_rules: Vec<EgressRule>,
}

/// The policy a sandbox enforces after `set_network_policy`.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub network_block_all: bool,
    #[serde(default)]
    pub network_allow_out: Vec<String>,
    #[serde(default)]
    pub network_deny_out: Vec<String>,
    #[serde(default)]
    pub egress_profiles: Vec<String>,
    /// `"enforce"` or `"learn"`.
    #[serde(default)]
    pub network_egress_mode: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub network_egress_rules: Vec<EgressRule>,
    /// Hostname entries in force: inline plus every profile's (at most 1024).
    #[serde(default)]
    pub effective_hostname_count: usize,
    /// "active", "held" or "unavailable" for hostname rules on a container;
    /// "unenforced" when the server's firewall is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_status: Option<String>,
}

/// One method, path or program rule. Rules refine a host the allow list
/// already admits: a request to a ruled host passes when some rule for that
/// host admits its program, method and path, and gets a 403 otherwise. A
/// host no rule names keeps its allow-list decision.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressRule {
    /// An exact name or `*.` wildcard, without a port.
    pub host: String,
    /// `[80]` by default, or `[443]` with `inspect`; only 80 and 443, except
    /// that a rule with only `binaries` may name any port the allow list
    /// opens.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub ports: Vec<u16>,
    /// Exact, upper case (`GET`, `POST`); empty allows any.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub methods: Vec<String>,
    /// Path globs: `*` within one segment, `**` as a whole segment for any
    /// number of them. Empty allows any path.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub paths: Vec<String>,
    /// Terminate TLS on 443 with the node's CA so the rule can see requests.
    /// The request's Host must then equal the TLS server name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inspect: bool,
    /// Replace a header on the requests this rule allows with a secret from
    /// the sandbox's own env, which the sandbox itself only sees as a
    /// placeholder. Needs `inspect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject: Option<EgressInject>,
    /// Limit the rule to connections opened by these executables: clean
    /// absolute paths inside the sandbox, at most 16. For an interpreter
    /// (python, node, a shell) the script it runs counts too, so
    /// `/usr/local/bin/pip` works. A rule with only `binaries` decides whole
    /// connections, on any port the allow list opens. Runc sandboxes only
    /// (docker and containerd); least privilege for trusted tooling, not a
    /// security boundary.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub binaries: Vec<String>,
}

/// A rule's credential injection. The sandbox's env holds
/// `aerolvm-placeholder:<KEY>` in place of the value, and the egress gateway
/// replaces `header` with the real value on each request the rule allows,
/// so code in the sandbox never holds the secret.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressInject {
    /// The header to replace, such as `Authorization`. It is replaced, never
    /// added to a body or URL. Headers that frame or route the request, such
    /// as `Host` or `Content-Length`, can't be injected.
    pub header: String,
    /// `"env:<KEY>"`: a key in the create's `env`, whose value is the whole
    /// header value (for example `Bearer ghp_...`). Rotating it means
    /// recreating the sandbox.
    #[serde(rename = "secret_ref")]
    pub secret_ref: String,
}

/// A team quota's limits, the body of `put_team_quota`. `None` (or 0) is no
/// limit on that axis; at least one must be set.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct TeamQuotaOptions {
    /// Most sandboxes the team may hold, running or stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sandboxes: Option<u32>,
    /// Most CPU the team's sandboxes may ask for in total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu: Option<f64>,
    /// Most memory, in MB, the team's sandboxes may ask for in total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u32>,
}

/// What a team holds now: every sandbox not deleted, at the size it asked for.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct TeamQuotaUsage {
    #[serde(default)]
    pub sandboxes: u32,
    #[serde(default)]
    pub cpu: f64,
    #[serde(default)]
    pub memory_mb: u32,
}

/// A team's quota, and its usage when read back.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct TeamQuota {
    pub team: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sandboxes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u32>,
    #[serde(default)]
    pub generation: i64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TeamQuotaUsage>,
}

/// A named allowlist sandboxes reference through `egress_profiles`.
/// Profiles belong to your account; `generation` goes up on every change.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressProfile {
    pub name: String,
    /// Hostnames, `*.` wildcards, `host:port` entries and CIDRs.
    #[serde(default)]
    pub allow_out: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub generation: i64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// The body of `put_egress_profile`: a full replace.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressProfileOptions {
    pub allow_out: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Paging for `list_egress_profiles`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListEgressProfilesOptions {
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

/// One page of egress profiles.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressProfileList {
    #[serde(default, deserialize_with = "null_as_empty_profiles")]
    pub profiles: Vec<EgressProfile>,
    /// Pass back as `cursor` for the next page; absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

fn null_as_empty_profiles<'de, D>(d: D) -> Result<Vec<EgressProfile>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<EgressProfile>>::deserialize(d)?.unwrap_or_default())
}

/// A warm-pool entry: how many ready sandboxes every server with a warm pool
/// keeps for one image. The server's `SB_DOCKER_POOL_*` /
/// `SB_CONTAINERD_POOL_*` settings stay the default for every other image.
/// Admin only.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmPool {
    /// The image, exactly as creates name it (`python:3.12`, `ghcr.io/acme/agent:1`).
    pub image: String,
    /// Warm slots each server keeps for this image; 0 turns warming off for it.
    #[serde(default)]
    pub depth: u32,
    /// With `max_depth`, each server sets its own target from recent
    /// demand, never below `min_depth` and never above `max_depth`.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub min_depth: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_depth: u32,
    /// What happens to warm sandboxes when the image changes:
    /// `"replace_now"` or `"replace_as_used"`.
    #[serde(default)]
    pub on_image_change: String,
    /// Goes up by one on every change; the same put twice leaves it alone.
    #[serde(default)]
    pub generation: i64,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    /// How full the pools are. Set by `get_warm_pool` and `list_warm_pools`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<WarmPoolStatus>,
}

/// The body of `put_warm_pool`: a full replace. Set `depth` for a fixed
/// size, or `min_depth` and `max_depth` to follow demand, not both.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmPoolOptions {
    /// Warm slots each server keeps for this image (0 to 128).
    pub depth: u32,
    /// The fewest warm slots a server keeps when demand is low (0 lets it reach zero).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub min_depth: u32,
    /// The most warm slots a server keeps when demand is high (1 to 128).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_depth: u32,
    /// When the image changes: `"replace_now"` (the default, when empty)
    /// swaps every waiting sandbox at once; `"replace_as_used"` hands the
    /// old ones out first and replaces each as it is used.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_image_change: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Ready and target slots in total, and on each server that runs a warm pool.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmPoolStatus {
    #[serde(default)]
    pub ready: u32,
    #[serde(default)]
    pub target: u32,
    /// Ready sandboxes still on an older image.
    #[serde(default)]
    pub outdated: u32,
    #[serde(default, deserialize_with = "null_as_empty_servers")]
    pub servers: Vec<WarmPoolServerStatus>,
}

/// One server's pool for an image.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmPoolServerStatus {
    pub node_id: String,
    #[serde(default)]
    pub ready: u32,
    #[serde(default)]
    pub target: u32,
    #[serde(default)]
    pub outdated: u32,
    /// The server's last report is too old to trust; the numbers are its last ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
}

fn null_as_empty_servers<'de, D>(d: D) -> Result<Vec<WarmPoolServerStatus>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<WarmPoolServerStatus>>::deserialize(d)?.unwrap_or_default())
}

/// The wire shape of `GET /v1/warm-pools`; `list_warm_pools` returns the
/// entries themselves.
#[derive(Deserialize, Debug, Default)]
pub(crate) struct WarmPoolListWire {
    #[serde(default, deserialize_with = "null_as_empty_pools")]
    pub pools: Vec<WarmPool>,
}

fn null_as_empty_pools<'de, D>(d: D) -> Result<Vec<WarmPool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<WarmPool>>::deserialize(d)?.unwrap_or_default())
}

/// One destination a learn-mode sandbox reached.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkLearnedEntry {
    pub host: String,
    /// Connection ports; empty when the name was only resolved.
    #[serde(default, deserialize_with = "null_as_empty_ports")]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default)]
    pub hits: u64,
}

fn null_as_empty_ports<'de, D>(d: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<u16>>::deserialize(d)?.unwrap_or_default())
}

fn null_as_empty_strings<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}

/// What a sandbox reached in learn mode, and the allow list that would have
/// allowed it: `suggested_allow_out` when it fits 64 hostnames, otherwise
/// `suggested_profile` (a body for `put_egress_profile`).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkLearned {
    pub mode: String,
    /// Recording stopped at its cap.
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, deserialize_with = "null_as_empty_entries")]
    pub entries: Vec<NetworkLearnedEntry>,
    #[serde(default, deserialize_with = "null_as_empty_strings")]
    pub cidrs: Vec<String>,
    #[serde(default, deserialize_with = "null_as_empty_strings")]
    pub suggested_allow_out: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_profile: Option<EgressProfileOptions>,
}

fn null_as_empty_entries<'de, D>(d: D) -> Result<Vec<NetworkLearnedEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<NetworkLearnedEntry>>::deserialize(d)?.unwrap_or_default())
}

/// A referenced profile and the generation of it live on a sandbox.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressProfileRef {
    pub name: String,
    pub generation: i64,
}

/// Asks whether a sandbox created with these egress fields would reach
/// `destination` ("host", "host:port", "IP" or "IP:port").
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkPolicyCheckOptions {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_block_all: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_allow_out: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_deny_out: Vec<String>,
    pub destination: String,
}

/// The answer to a policy check.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkPolicyCheckResult {
    pub allowed: bool,
    /// The entry that decided; empty when the default verdict did.
    #[serde(default)]
    pub matched_rule: String,
    /// "allow" or "deny": what happens to a destination no entry matches.
    #[serde(default)]
    pub default_verdict: String,
    /// The first allow entry outside this deployment's ceiling, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside_ceiling: Option<String>,
}

/// Filters and paging for `Sandbox::audit`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditOptions {
    pub kind: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub incarnation_id: Option<String>,
    /// Only records by this caller: an id such as `"system:lifecycle"`, or
    /// `"system:*"` for everything the server did on its own.
    pub caller: Option<String>,
}

fn null_as_empty<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}


/// Per-sandbox network byte counters and the configured caps that drive the
/// quota enforcer. `bytes_in` is traffic the container received (ingress);
/// `bytes_out` is traffic the container sent (egress). A `*_limit` of `0`
/// means unlimited. `quota_exceeded` flips true the first time the meter
/// crosses either configured cap and stays true until the operator raises
/// the limit.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct NetworkUsage {
    #[serde(rename = "sandbox_id")]
    pub sandbox_id: String,
    #[serde(rename = "bytes_in")]
    pub bytes_in: i64,
    #[serde(rename = "bytes_out")]
    pub bytes_out: i64,
    #[serde(rename = "bytes_in_limit")]
    pub bytes_in_limit: i64,
    #[serde(rename = "bytes_out_limit")]
    pub bytes_out_limit: i64,
    #[serde(rename = "quota_exceeded")]
    pub quota_exceeded: bool,
    #[serde(rename = "quota_exceeded_at", skip_serializing_if = "Option::is_none")]
    pub quota_exceeded_at: Option<String>,
    /// Absent (`None`) until the netstats poller has produced at least one
    /// sample. `default` lets us deserialize a server response that omits the
    /// field entirely (pre-first-tick) rather than failing.
    #[serde(
        rename = "last_sampled_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_sampled_at: Option<String>,
}

/// Lifecycle states for a Firecracker rootfs template. See the daemon-side
/// plan `snapshot-clone-fast-boot.md` for the state machine.
///
/// - `Pending` / `BuildingRootfs` / `Snapshotting`: build pipeline in
///   flight; sandbox creations against this template will not see fast-boot
///   until the row reaches `Ready`.
/// - `Ready`: cold boot + fast snapshot clone both available.
/// - `ReadyNoSnapshot`: cold boot works; the snapshot phase failed and
///   `snapshot_error` carries the cause.
/// - `Unhealthy`: snapshot was detected as corrupt; a rebuild is in flight
///   (or pending the next daemon restart).
/// - `Failed`: terminal state from a failed initial build; the row must be
///   deleted and recreated.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TemplateStatus {
    Pending,
    BuildingRootfs,
    Snapshotting,
    Ready,
    ReadyNoSnapshot,
    Failed,
    Unhealthy,
}

/// Background-push state for a template's artifacts.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TemplatePushState {
    Active,
    Pending,
    Pushing,
    Error,
}

/// A Firecracker rootfs template. Created once from an OCI image and
/// boot-shared across many sandboxes. Construct one with
/// [`Client::create_template`]; poll [`Client::get_template`] until
/// `status` reaches `Ready` (fast-boot) or `ReadyNoSnapshot` (cold boot
/// only).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Template {
    pub id: String,
    pub image: String,
    pub status: TemplateStatus,
    #[serde(rename = "rootfs_size_bytes", skip_serializing_if = "Option::is_none")]
    pub rootfs_size_bytes: Option<i64>,
    #[serde(rename = "min_size_mib", skip_serializing_if = "Option::is_none")]
    pub min_size_mib: Option<u32>,
    #[serde(rename = "last_error", skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "updated_at")]
    pub updated_at: String,
    #[serde(rename = "ready_at", skip_serializing_if = "Option::is_none")]
    pub ready_at: Option<String>,
    #[serde(
        rename = "snapshot_size_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_size_bytes: Option<i64>,
    #[serde(rename = "snapshot_error", skip_serializing_if = "Option::is_none")]
    pub snapshot_error: Option<String>,
    #[serde(rename = "has_snapshot")]
    pub has_snapshot: bool,
    #[serde(rename = "has_overlay")]
    pub has_overlay: bool,
    #[serde(rename = "push_state", skip_serializing_if = "Option::is_none")]
    pub push_state: Option<TemplatePushState>,
    #[serde(rename = "push_error", skip_serializing_if = "Option::is_none")]
    pub push_error: Option<String>,
}

/// Request body for [`Client::create_template`]. An explicit `id` lets
/// retried CI steps be idempotent: a duplicate id is rejected with 409 so
/// you don't end up with two rows for the same logical template.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct CreateTemplateOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub image: String,
    #[serde(rename = "min_size_mib", skip_serializing_if = "Option::is_none")]
    pub min_size_mib: Option<u32>,
}

/// Catalogue lifecycle for POST /v1/wasm-modules rows.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WasmModuleStatus {
    Ready,
    Failed,
}

/// A WASM module catalogue entry on the host.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WasmModule {
    pub id: String,
    #[serde(rename = "module_ref")]
    pub module_ref: String,
    pub status: WasmModuleStatus,
    #[serde(rename = "module_size_bytes", skip_serializing_if = "Option::is_none")]
    pub module_size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    #[serde(rename = "has_warm")]
    pub has_warm: bool,
    #[serde(rename = "last_error", skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(rename = "created_at")]
    pub created_at: String,
    #[serde(rename = "updated_at")]
    pub updated_at: String,
    #[serde(rename = "ready_at", skip_serializing_if = "Option::is_none")]
    pub ready_at: Option<String>,
}

/// Request body for [`Client::create_wasm_module`].
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CreateWasmModuleOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "module_ref")]
    pub module_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
}

/// Input for [`Client::push_wasm_module`]: a BYO compiled core-wasip1 upload.
/// The daemon validates and forwards the bytes to the registry under your own
/// credentials; it never stores them.
#[derive(Debug, Clone, Default)]
pub struct PushWasmModuleOptions {
    /// Target repository path, e.g. `tenant/my-app`.
    pub name: String,
    /// Image tag; defaults to `latest` when empty.
    pub tag: String,
    /// The compiled core-wasip1 module bytes.
    pub module: Vec<u8>,
    /// Registry login (your AOCR username).
    pub registry_username: String,
    /// Registry token (your AOCR PAT). Required.
    pub registry_token: String,
}

/// Result of [`Client::push_wasm_module`].
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PushWasmModuleResponse {
    /// The `oci://` ref to pass as `module_ref` on create.
    #[serde(rename = "module_ref")]
    pub module_ref: String,
    /// sha256 content digest of the uploaded module.
    pub digest: String,
    /// Uploaded size in bytes.
    #[serde(rename = "size_bytes")]
    pub size_bytes: i64,
}

/// Patch body for [`Client::set_network_limits`]. Each field is `Option`-wrapped
/// so an unset key serializes as missing (server reads as "leave alone");
/// `Some(0)` means unlimited.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct SetNetworkLimitsOptions {
    #[serde(
        rename = "network_bytes_in_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_bytes_in_limit: Option<i64>,
    #[serde(
        rename = "network_bytes_out_limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_bytes_out_limit: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: Option<i32>,
    pub base_delay_ms: Option<u64>,
    pub max_delay_ms: Option<u64>,
    /// Cap in milliseconds on the wait before re-sending a 429 or 503. The
    /// client waits as long as the server's `Retry-After` header asks
    /// (seconds or an HTTP date), never less than its own backoff, plus up
    /// to a fifth more so clients told the same value spread out; a longer
    /// ask is cut to this. A missing or malformed header uses the backoff.
    /// `None` means 30000; `Some(0)` ignores `Retry-After`. The client is
    /// blocking, so the wait holds the calling thread: lower this to bound
    /// how long a call can take under load.
    #[serde(default)]
    pub max_retry_after_ms: Option<u64>,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: Some(3),
            base_delay_ms: Some(200),
            max_delay_ms: Some(5000),
            max_retry_after_ms: Some(30_000),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ClientConfig {
    pub api_url: Option<String>,
    /// The bearer every request carries: the operator PAT, an `avm_` API
    /// token or an OIDC ID token. `None` (or blank) falls back to
    /// `SB_PAT_TOKEN`, then to its alias `SB_API_TOKEN`; when both are set,
    /// `SB_PAT_TOKEN` wins.
    pub pat_token: Option<String>,
    pub retry: Option<RetryConfig>,
    /// The team requests act for, sent as the `X-AerolVM-Team` header on
    /// every request, WebSocket handshakes included. `None` (or blank) falls
    /// back to `SB_TEAM`; with neither, no header is sent and the server
    /// uses the credential's first matching binding. The header only chooses
    /// among teams the credential is already bound to: a team it does not
    /// hold is refused (403), and the operator PAT ignores it.
    #[serde(default)]
    pub team: Option<String>,
}

/// Who the caller is, as [`crate::Client::whoami`] reports it.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WhoAmIPrincipal {
    /// `"operator"`, `"token"`, `"oidc"`, `"controlplane"`, ...
    pub kind: String,
    /// Stable id: `"operator"`, `"tok_…"`, `"oidc:<issuer>:<sub>"`, ...
    pub id: String,
    /// Display name; empty when the server has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

/// The body of `GET /v1/whoami`: the caller's own resolved identity.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WhoAmI {
    pub principal: WhoAmIPrincipal,
    /// `viewer`, `runner`, `auditor` or `admin`.
    pub role: String,
    /// `"*"` for every team, a team name, or `None` for a managed account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    /// When the credential stops working (RFC 3339); `None` if it never does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// When the credential was made (RFC 3339): an API token's creation
    /// time. `None` for other credentials, and from servers older than this
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// One scoped API token as `client.tokens().list()` returns it. Never the
/// secret.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiToken {
    /// Public id (`tok_…`): what `tokens().revoke` takes and audit records
    /// name.
    pub id: String,
    pub name: String,
    pub role: String,
    /// A team name, or `"*"` for every team.
    pub team: String,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    /// Expired tokens no longer work; they stay listed for 30 days.
    #[serde(default)]
    pub expired: bool,
}

/// `client.tokens().create()`'s result: the stored token plus `token`, the
/// secret (`avm_…`), returned this once and never stored by the server.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CreatedApiToken {
    #[serde(flatten)]
    pub api_token: ApiToken,
    pub token: String,
}

/// The body of `sandbox.create_token()`: a signed token for one sandbox
/// that you can hand to a browser or an end user. Only `expires_in` is
/// required ("15m", "2h", "1d"; the server caps it, 24 hours by default).
/// `port` makes a public-port token; without it the token is for the
/// sandbox's toolbox (commands, files, sessions). `path_prefix` and
/// `methods` narrow it further.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateSandboxTokenOptions {
    pub expires_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
}

/// `sandbox.create_token()`'s result. `token` (`avmst_…`) is shown only
/// here: the server keeps no copy. `token_id` (`stk_…`) is safe to log.
/// A token stops working when it expires, when its sandbox is deleted, or
/// when `sandbox.revoke_tokens()` is called.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxToken {
    pub token: String,
    pub token_id: String,
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// RFC 3339 time the token stops working.
    #[serde(default)]
    pub expires_at: String,
}

/// `sandbox.revoke_tokens()`'s result: every token issued for the sandbox
/// before `tokens_not_before` no longer works. A token made after the call
/// works.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokeSandboxTokensResult {
    pub sandbox_id: String,
    /// RFC 3339 time. Tokens issued before it are refused.
    #[serde(default)]
    pub tokens_not_before: String,
}

/// The body of `client.tokens().create()`. All four fields are required.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateApiTokenOptions {
    /// 1 to 64 of `A-Z a-z 0-9 . _ -`, unique among the team's tokens.
    pub name: String,
    /// `viewer`, `runner`, `auditor` or `admin`.
    pub role: String,
    /// A team name, or `"*"` for every team. `auditor` and `admin` require
    /// `"*"`.
    pub team: String,
    /// The lifetime: `"90d"`, `"720h"` or any Go duration.
    pub expires_in: String,
}

/// `client.tokens().list()`'s result.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiTokenList {
    #[serde(default, deserialize_with = "null_as_empty_tokens")]
    pub tokens: Vec<ApiToken>,
}

fn null_as_empty_tokens<'de, D>(d: D) -> Result<Vec<ApiToken>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<ApiToken>>::deserialize(d)?.unwrap_or_default())
}

/// What a runtime can do. The server fills this from one fixed table, so
/// every caller sees the same values.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
// A response type: non_exhaustive, so a field a later server adds is not a
// breaking change for code that matches on it.
#[non_exhaustive]
pub struct RuntimeFeatures {
    /// A sandbox can be saved as a named snapshot that new sandboxes start
    /// from.
    pub snapshots: bool,
    /// A stop keeps memory and running programs, and the next start
    /// resumes them.
    pub pause: bool,
    /// What a sandbox keeps when the cluster moves it to another node:
    /// `"memory"` (running programs and memory), `"disk"` (files only) or
    /// `"none"`.
    pub moves: String,
    /// How a create can start warm: `"snapshot"`, `"parked"` or `"none"`.
    /// The operator decides whether a warm pool runs.
    pub warm_pool: String,
    /// Memory is sealed from the host. True on the `firecracker-nitro` row
    /// while a node runs confidential guests.
    pub confidential: bool,
}

/// Fixed limits a runtime has, whatever the operator sets.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(default)]
// A response type: non_exhaustive, so a field a later server adds is not a
// breaking change for code that matches on it.
#[non_exhaustive]
pub struct RuntimeLimits {
    /// The least memory (MiB) a create of this runtime may ask for, such as
    /// 256 for `firecracker-nitro`. A smaller `memory_mb` is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_memory_mb: Option<u32>,
    /// The most memory (MiB) a checkpoint can restore. A bigger sandbox
    /// still runs, but cannot come back from a passivation or a move.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_checkpoint_memory_mb: Option<u32>,
}

/// The free room, now, on the nodes that offer a runtime and share one node
/// pool. `GET /v1/runtimes` sends it to fleet admins only. A node that
/// offers several runtimes counts under each of them.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(default)]
// A response type: non_exhaustive, so a field a later server adds is not a
// breaking change for code that matches on it.
#[non_exhaustive]
pub struct RuntimeFree {
    /// The nodes' `aerolvm.io/pool` label; `None` for nodes without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// How many nodes this entry adds up.
    pub nodes: u32,
    /// CPU their admitters would still admit.
    pub cpu: f64,
    /// Memory (MiB) their admitters would still admit.
    pub memory_mb: u64,
    /// Free Nitro sandbox vCPUs, on `firecracker-nitro` only, when the
    /// nodes report them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nitro_vcpus: Option<u32>,
    /// Free Nitro VM pool memory (MiB), on `firecracker-nitro` only, when
    /// the nodes report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nitro_memory_mb: Option<u64>,
}

/// One runtime as `client.runtimes().list()` returns it. Not `Eq`: the free
/// room's CPU is a float.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(default)]
// A response type: non_exhaustive, so a field a later server adds is not a
// breaking change for code that matches on it.
#[non_exhaustive]
pub struct RuntimeInfo {
    /// The name to pass as `runtime` on create, such as `"firecracker"`.
    pub name: String,
    /// What walls the sandbox off from the server: `"container"`,
    /// `"user-space-kernel"`, `"hardware-vm"`, `"wasm"` or `"v8-isolate"`.
    pub isolation: String,
    /// The hardware a VM runtime runs on, such as `"kvm"`. `None` for
    /// runtimes that are not VMs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// What it can do. A `null` from the server reads as all off.
    #[serde(deserialize_with = "null_as_default_features")]
    pub features: RuntimeFeatures,
    /// `None` when the runtime has no fixed limits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<RuntimeLimits>,
    /// At least one node that runs sandboxes offers this runtime now.
    pub available: bool,
    /// How many nodes offer it. The server sends this to fleet admins
    /// only; for everyone else it is `None`. Node names are never sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<u32>,
    /// The free room on the nodes that offer it, one entry per node pool.
    /// Fleet admins only, like `nodes`; `None` for everyone else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free: Option<Vec<RuntimeFree>>,
}

/// The body of `GET /v1/runtimes`. `client.runtimes().list()` returns its
/// `runtimes` field.
#[derive(Deserialize, Debug, Default)]
pub(crate) struct RuntimeListWire {
    #[serde(default, deserialize_with = "null_as_empty_runtimes")]
    pub runtimes: Vec<RuntimeInfo>,
}

fn null_as_default_features<'de, D>(d: D) -> Result<RuntimeFeatures, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<RuntimeFeatures>::deserialize(d)?.unwrap_or_default())
}

fn null_as_empty_runtimes<'de, D>(d: D) -> Result<Vec<RuntimeInfo>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<RuntimeInfo>>::deserialize(d)?.unwrap_or_default())
}

#[cfg(test)]
mod exec_result_tests {
    use super::ExecResult;

    #[test]
    fn signal_reads_and_defaults_to_none() {
        let killed: ExecResult = serde_json::from_str(
            r#"{"stdout":"","stderr":"","exit_code":-1,"duration_ms":1000,"timed_out":true,"signal":"SIGKILL"}"#,
        )
        .unwrap();
        assert_eq!(killed.signal.as_deref(), Some("SIGKILL"));
        assert_eq!(killed.exit_code, -1);
        let old: ExecResult = serde_json::from_str(r#"{"stdout":"","stderr":"","exit_code":0,"duration_ms":1}"#).unwrap();
        assert!(old.signal.is_none());
    }

    #[test]
    fn timed_out_defaults_to_false_and_reads_true() {
        let old: ExecResult = serde_json::from_str(r#"{"stdout":"","stderr":"","exit_code":0,"duration_ms":1}"#).unwrap();
        assert!(!old.timed_out);
        let new: ExecResult = serde_json::from_str(r#"{"stdout":"","stderr":"","exit_code":-1,"duration_ms":1000,"timed_out":true}"#).unwrap();
        assert!(new.timed_out);
    }
}

#[cfg(test)]
mod status_reason_tests {
    use super::{Sandbox, STATUS_REASON_CRASHED, STATUS_REASON_PROGRAM_EXITED};

    fn sandbox(extra: &str) -> Sandbox {
        let body = format!(
            r#"{{"id":"sb","image":"i","status":"stopped","public_url":"","container_id":null,"container_ip":null,"cpu":1,"memory_mb":1,"disk_gb":1,"os_user":"root","network_block_all":false,"toolbox_enabled":true,"created_at":"","updated_at":"","last_active_at":""{}}}"#,
            extra
        );
        serde_json::from_str(&body).unwrap()
    }

    #[test]
    fn reads_status_reason_and_exit_code() {
        let crashed = sandbox(r#","status_reason":"crashed","exit_code":3"#);
        assert_eq!(crashed.status_reason.as_deref(), Some(STATUS_REASON_CRASHED));
        assert_eq!(crashed.exit_code, Some(3));
        // Exit code 0 is a real exit, not "no exit".
        let exited = sandbox(r#","status_reason":"program_exited","exit_code":0"#);
        assert_eq!(exited.status_reason.as_deref(), Some(STATUS_REASON_PROGRAM_EXITED));
        assert_eq!(exited.exit_code, Some(0));
        let plain = sandbox("");
        assert_eq!(plain.status_reason, None);
        assert_eq!(plain.exit_code, None);
    }

    #[test]
    fn reads_format_conversion() {
        let converting = sandbox(r#","status_reason":"format_conversion""#);
        assert_eq!(
            converting.status_reason.as_deref(),
            Some(super::STATUS_REASON_FORMAT_CONVERSION)
        );
        assert_eq!(converting.exit_code, None);
    }
}
