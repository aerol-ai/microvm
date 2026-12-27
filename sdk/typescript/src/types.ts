export type SandboxStatus =
  | "creating"
  | "started"
  | "stopped"
  | "destroyed"
  | "error"
  | "passivated"
  | "awaiting_runtime";

/**
 * Why a sandbox is in its current status. A stopped sandbox says what
 * stopped it; a started one may say `"program_exited"` (its main program
 * ended and `lifecycle.destroyAfterExitFor` is counting), `"failover"`
 * (recreated on another node) or `"restarted"` (by `restartOnFailure`).
 * `"format_conversion"` is a sandbox a drain stopped to boot it again from
 * its disks, so it can move to another node; it is started again at once.
 */
export type StatusReason =
  | "user_stop"
  | "idle"
  | "max_age"
  | "out_of_memory"
  | "disk_limit"
  | "crashed"
  | "reconcile"
  | "format_conversion"
  | "program_exited"
  | "failover"
  | "restarted";

export type Durability = "ephemeral" | "passivatable" | "durable";

export interface RegistryAuth {
  server: string;
  username: string;
  password: string;
}

/**
 * Per-request push directive for `MicroVM.buildImage`. Credentials are
 * forwarded to the daemon as a one-shot `X-Registry-Auth` header on the
 * push call and are never persisted.
 */
export interface BuildImagePushOptions {
  /** Destination repository, e.g. "ghcr.io/my-org/my-image". */
  registry: string;
  /** Destination tag. Defaults to "latest" on the daemon when omitted. */
  tag?: string;
  /** Registry serveraddress, e.g. "ghcr.io". Sent inside X-Registry-Auth. */
  server?: string;
  username: string;
  password: string;
}

export interface BuildImageOptions {
  push?: BuildImagePushOptions;
}

export interface BuildImageResult {
  /** Local content-addressed tag (always returned). */
  image: string;
  /** Pushed reference, e.g. "ghcr.io/my-org/my-image:v1.2.3". */
  pushed?: string;
}

export interface CreateSnapshotOptions {
  /**
   * Whether the snapshot may pause a running sandbox. Defaults to true: a
   * running sandbox is paused while it is copied (its disk writes wait;
   * Docker pauses the container) and keeps running afterwards. Set false to
   * have a sandbox that is not stopped refused with HTTP 409 instead, for a
   * workload that must never stall. A stopped sandbox needs no pause.
   */
  allowPause?: boolean;
}

export interface RegisterSnapshotOptions {
  /** Human-readable identifier other callers use in `CreateOptions.snapshot`. */
  name: string;
  /** Pre-built registry reference. Mutually exclusive with `dockerfileContent`. */
  image?: string;
  /** Literal Dockerfile the daemon will build. Mutually exclusive with `image`. */
  dockerfileContent?: string;
  /** Uploaded build-context hashes for future COPY/ADD resolution. */
  contextHashes?: string[];
  /** Optional command override persisted on the snapshot row. */
  entrypoint?: string[];
  /** Region hint persisted for read-back. */
  regionID?: string;
  /** Resource hints surfaced back on the snapshot row. */
  cpu?: number;
  gpu?: number;
  memoryMB?: number;
  diskGB?: number;
}

export type MountType = "s3" | "nfs" | "sshfs" | "rclone";

export interface MountSpec {
  type: MountType;
  target: string;
  source: string;
  options?: Record<string, string>;
  credentials?: Record<string, string>;
  readOnly?: boolean;
}

export interface MountSpecRedacted {
  type: MountType;
  target: string;
  source: string;
  options?: Record<string, string>;
  readOnly: boolean;
  hasCredentials: boolean;
}

/**
 * A named, operator-backed persistent volume to attach by name. The operator
 * configures the shared backend (S3/NFS); you never supply storage coordinates
 * or credentials. Persists across the sandbox lifecycle and can be re-attached
 * by name from another sandbox.
 */
export interface PlatformVolumeMount {
  /** Volume name, scoped to your tenant. */
  name: string;
  /** Absolute path to mount it at inside the sandbox. */
  path: string;
  /** Mount read-only. Defaults to read-write. */
  readOnly?: boolean;
  /**
   * Delete the volume, its files and its record, once the last sandbox using
   * it is deleted. Set when the volume is first made; a later sandbox that
   * names the same volume must pass the same value, or the create fails with
   * 409. Defaults to false: the volume outlives its sandboxes.
   */
  deleteWithSandbox?: boolean;
}

export interface Lifecycle {
  /** Duration in integer nanoseconds. */
  stopIfIdleFor?: number;
  /** Duration in integer nanoseconds. */
  destroyIfIdleFor?: number;
  /** Duration in integer nanoseconds. */
  stopAtAge?: number;
  /** Duration in integer nanoseconds. */
  destroyAtAge?: number;
  /**
   * Opt the sandbox into HTTP wake-on-request: auto-stop when idle,
   * resume on the next inbound HTTP request. Requires `stopIfIdleFor`
   * to be set explicitly — the server rejects `serverless: true`
   * without an idle window. TCP and TLS exposures stay always-on.
   */
  serverless?: boolean;
  /**
   * Start the sandbox again when it crashes or runs out of memory, waiting
   * 5 s, then 10 s, 20 s and so on up to 5 minutes between tries. The wait
   * goes back to 5 s once it has run for 10 minutes. Off by default.
   * Docker, gVisor and containerd sandboxes only: Firecracker, WebAssembly
   * and V8-isolate sandboxes refuse it with a 400.
   */
  restartOnFailure?: boolean;
  /**
   * Delete the sandbox this long (integer nanoseconds) after its main
   * program ends. The server checks about once a minute. Not for
   * WebAssembly or V8-isolate sandboxes, which have no main program (400).
   */
  destroyAfterExitFor?: number;
  /**
   * Delete the sandbox at this clock time: a `Date`, or an RFC 3339 string
   * such as `"2026-11-06T18:00:00Z"`. The server turns it into
   * `destroyAtAge`, so the sandbox you get back shows `destroyAtAge`, not
   * this. A time in the past is refused with a 400, as is setting both.
   */
  destroyAt?: Date | string;
}

export type UpdateLifecycleOptions = Lifecycle;

export type FailoverPolicy = "none" | "recreate";

export interface Failover {
  /**
   * "none" (default) returns 410 Gone after owner-node death. "recreate"
   * opts into best-effort cluster recreation from the replicated create spec.
   */
  policy: FailoverPolicy;
}

/**
 * Where a sandbox may run in a cluster. Every field you set must match the
 * node's labels exactly. If no node matches, create fails with 409
 * `placement_unsatisfiable`; it never falls back to another node.
 */
export interface PlacementRule {
  /** Run only on nodes in this zone (the node's `SB_NODE_ZONE`). */
  zone?: string;
  /** Run only on nodes that have all of these labels (`SB_NODE_LABELS`). */
  labels?: Record<string, string>;
}

export type GPUVendor = "nvidia" | "amd" | "apple";

export interface GPUOptions {
  /**
   * GPU hardware vendor. Required when gpus is set.
   * - "nvidia": NVIDIA GPUs via nvidia-container-runtime. Requires
   *   nvidia-container-toolkit on the host.
   * - "amd": AMD GPUs via ROCm (/dev/kfd + /dev/dri). Requires ROCm
   *   drivers on the host.
   * - "apple": Apple Silicon GPU via Docker Desktop's experimental Metal
   *   support. Only functional on macOS with Docker Desktop.
   *
   * GPU access is not supported with runtime="gvisor" — the API returns
   * an error if both gpus and runtime="gvisor" are set.
   */
  vendor: GPUVendor;
  /**
   * Number of GPUs to allocate. Use -1 to request all GPUs on the host.
   * Defaults to 1 when omitted. Ignored for AMD (all AMD GPUs are exposed
   * via /dev/kfd and /dev/dri).
   */
  count?: number;
  /**
   * Pin the sandbox to specific GPU device indices or UUIDs.
   * For NVIDIA: indices ("0", "1") or UUIDs ("GPU-abc123...").
   * For AMD and Apple: ignored.
   */
  deviceIDs?: string[];
}

import type { Image } from "./Image.js";

export interface CreateOptions {
  /**
   * Sent as the create's `Idempotency-Key` header, never in the body. A create
   * sent again with the same key and the same options returns the sandbox the
   * first one made instead of making a second; the same key with different
   * options fails with a 422 `MicroVMApiError` whose `code` is
   * `"idempotency_key_reused"`. Keys are scoped to the caller's account.
   *
   * Leave it unset and the SDK makes a random key for each `create` call and
   * reuses it on that call's automatic retries, so a retry after a timeout
   * cannot make a second sandbox. Set your own to make your own retries of
   * the whole call safe too, such as after your process restarts.
   */
  idempotencyKey?: string;
  /**
   * Client-side only, never sent. When true, the returned sandbox deletes
   * itself when an `await using` block around it ends. Off by default, so
   * leaving the block keeps the sandbox.
   */
  destroyOnExit?: boolean;
  /**
   * Optional name, unique among the caller's sandboxes (another account may
   * use the same name). A repeat create with a name the caller already holds
   * returns HTTP 409. Names starting with `owner:` or shaped like a sandbox
   * ID (`sb-` plus 16 hex) are rejected.
   */
  name?: string;
  /** Free-form key/value labels; filter on them with `ListOptions.tags`. */
  tags?: Record<string, string>;
  /**
   * The base image for this sandbox. A bare image reference (e.g.
   * `"ubuntu:22.04"`) is pulled by the daemon as-is. An {@link Image} builder
   * is compiled to a Dockerfile and sent to the daemon's
   * `POST /v1/images/build` endpoint; the resulting content-addressed tag is
   * used for the sandbox. The daemon must have an image builder configured
   * (every official deployment does); otherwise the build call returns 503.
   */
  image: string | Image;
  /** Number of CPU cores to allocate. Fractional values are supported (e.g. 0.5 = half a core). */
  cpu?: number;
  memoryMB?: number;
  diskGB?: number;
  env?: Record<string, string>;
  osUser?: string;
  networkBlockAll?: boolean;
  /**
   * Egress allowlist: CIDRs, hostnames (`pypi.org`), `*.suffix` wildcards and
   * `host:port` entries. Alone, the sandbox may reach only these. With
   * `networkDenyOut`, allow wins, then deny, then the default is allow; a
   * deny of `0.0.0.0/0` makes it an allowlist. For a full block use
   * `networkBlockAll`.
   */
  networkAllowOut?: string[];
  /**
   * Egress blocklist of CIDRs (never hostnames). Alone, the sandbox may reach
   * anything except these destinations.
   */
  networkDenyOut?: string[];
  /**
   * Named egress profiles whose entries join `networkAllowOut` (see
   * `putEgressProfile`). A profile change reaches every sandbox that
   * references it.
   */
  egressProfiles?: string[];
  /**
   * `"learn"` gives the sandbox open egress and records what it reaches, so
   * `learned()` can suggest an allow list. Trusted runs only. Needs no lists,
   * profiles or block-all. Omitted is `"enforce"`.
   */
  networkEgressMode?: "enforce" | "learn";
  /**
   * Method and path rules that refine hosts the allow list already admits
   * (at most 32). A rule with `inspect: true` makes the egress gateway
   * terminate TLS on 443 with the node's CA, which only a sandbox created
   * with such a rule trusts, so set inspect rules here rather than adding
   * them later.
   */
  networkEgressRules?: EgressRule[];
  /**
   * Whether the sandbox is public from boot. Omitted or `false` creates it
   * private: no public URL and no ingress route. `true` makes it public from
   * boot. Either way the first `exposePort` call makes the sandbox public, so
   * `false` does not stop a later `exposePort`.
   */
  allowPublicTraffic?: boolean;
  /**
   * Rewrite the upstream `Host` header on ingress to exposed HTTP ports to this
   * value. Frameworks that validate the Host (Vite `allowedHosts`,
   * webpack-dev-server, Django `ALLOWED_HOSTS`) reject the per-sandbox public
   * hostname; set this to a value they accept (e.g. `"localhost"`). Empty/unset
   * passes the host through unchanged. HTTP-only; TCP/TLS exposures ignore it.
   */
  maskRequestHost?: string;
  /**
   * Cap on bytes the sandbox may receive from outside the container before its
   * ingress is dropped via per-IP iptables rule. `0` (default) is unlimited.
   * Limits can be raised or lifted at runtime via `setNetworkLimits`.
   */
  networkBytesInLimit?: number;
  /**
   * Cap on bytes the sandbox may send to outside the container before its
   * egress is dropped. `0` (default) is unlimited. The block reuses the same
   * iptables row as `networkBlockAll`; clearing the quota does not lift an
   * operator-set blanket egress block.
   */
  networkBytesOutLimit?: number;
  registry?: RegistryAuth;
  containerCommand?: string[];
  mounts?: MountSpec[];
  /**
   * Named, operator-backed persistent volumes to attach by name. Requires the
   * operator to have enabled platform volumes; otherwise the create is rejected
   * with 412. Only supported on the docker/gvisor runtimes.
   */
  platformVolumes?: PlatformVolumeMount[];
  lifecycle?: Lifecycle;
  failover?: Failover;
  /**
   * Limit which nodes may run the sandbox, by zone and node labels. Kept on
   * failover. No matching node gives a 409 `placement_unsatisfiable` error.
   */
  placement?: PlacementRule;
  /**
   * Container runtime to use for this sandbox. Omit to inherit the host
   * default (`SB_CONTAINER_RUNTIME`). Use `"gvisor"` for runsc-backed
   * isolation when running untrusted workloads — note that gVisor rejects
   * privileged containers and ignores per-sandbox disk quotas. `"kata"` is
   * reserved for future Kata Containers support and is rejected by the API
   * today.
   *
   * GPU access is not supported with `"gvisor"`.
   */
  runtime?: "docker" | "gvisor" | "kata" | "firecracker" | "firecracker-nitro" | "wasm" | "isolate";
  /**
   * Survival class across daemon restarts. Omit for the runtime default:
   * `passivatable` for docker/gvisor/firecracker, `ephemeral` for wasm/isolate.
   * `durable` is wasm-only and not yet implemented.
   */
  durability?: Durability;
  /** WASM module / isolate bundle reference. When runtime is wasm or isolate, may be used instead of image. */
  moduleRef?: string;
  /**
   * Isolate-group key for `runtime: "isolate"`. Sandboxes with the same
   * tenant share one workerd process. Server-authorized; when omitted the
   * group key falls back to the authenticated identity. Ignored by other
   * runtimes.
   */
  tenantId?: string;
  /**
   * Attach GPU resources to the sandbox. Omit for CPU-only workloads.
   * Not compatible with runtime="gvisor".
   */
  gpus?: GPUOptions;
  /**
   * Custom hostnames to bind to this sandbox at create-time. Each entry is
   * lowercased server-side and progresses through the standard custom-domain
   * lifecycle (pending_dns → issuing → ready). Equivalent to calling
   * `sandbox.customDomains.add(host)` for each entry after create.
   */
  customDomains?: string[];
  /**
   * Firecracker template id (from `createTemplate`); the template must be
   * ready. Requires `runtime: "firecracker"` and `image`: pass the image the
   * template was built from. The sandbox boots from the template's prepared
   * rootfs instead of building one from `image` on every create.
   */
  templateId?: string;
  /**
   * A short-lived cloud identity token for the sandbox (AWS, GCP, Azure).
   * The role tag must be on your team's allow list (`putIdentityRole`).
   */
  identity?: IdentityOptions;
  /**
   * Run the sandbox only on a node whose host cannot read the sandbox's
   * memory (an AWS Nitro node in confidential mode), or fail the create with
   * {@link MicroVMConfidentialUnavailableError}. The runtime becomes
   * `"firecracker-nitro"`, the image must be named by its digest
   * (`repo@sha256:...`), and plain `env` is refused: pass the env as
   * `confidential.env`, which the SDK seals. Before the first such create
   * the SDK checks that the server knows this option.
   */
  confidential?: ConfidentialOptions;
}

/** The `confidential` create option. */
export interface ConfidentialOptions {
  /**
   * The profile the guest must run: `"sealed"` or `"open"`. Leave it out
   * to take any. A node runs one profile, set by its operator. A create
   * with `env` needs `"sealed"` (left out, it becomes `"sealed"`).
   */
  profile?: ConfidentialProfile;
  /**
   * The sandbox's env, sealed. The SDK seals it in this process to your
   * env key (`envKey`), and only the sandbox's measured guest can open it:
   * the guest needs KMS to open it, and your key's policy names that guest.
   * No AerolVM server or host sees the values; the create carries only the
   * sealed box (`confidential.sealed_env`). It needs `envKey`, the
   * `"sealed"` profile and an image named by its digest; plain `env` on
   * the same create is refused.
   *
   * Each create call seals anew (a new one-time key and nonce), so a
   * second create call with your own `idempotencyKey` gets
   * `idempotency_key_reused`: get the sandbox instead. The SDK's own
   * retries of one call resend the same sealed bytes.
   */
  env?: Record<string, string>;
  /**
   * Your env key's public key: the KMS key (ECC_NIST_P256, key usage
   * KEY_AGREEMENT) the guest opens the env with. Pass what
   * `aws kms get-public-key --key-id <key> --query PublicKey --output text`
   * prints (base64), a PEM `PUBLIC KEY` block, or the DER bytes. Needed
   * with `env`. The SDK seals only to this key and checks that the server
   * names the same one, so a server cannot swap in a key it holds.
   */
  envKey?: string | Uint8Array;
}

/**
 * A confidential guest's profile. `"sealed"`: the host can run nothing in
 * the sandbox and read nothing from it. `"open"`: commands and files work
 * as on any sandbox.
 */
export type ConfidentialProfile = "sealed" | "open";

/** A confidential sandbox's record, as `get` shows it. */
export interface SandboxConfidential {
  /** The profile its guest runs. */
  profile: string;
  /** True when the create gave the guest a sealed env (`confidential.env`). */
  sealedEnv?: boolean;
  /**
   * The sealed env's digest, `sha256:<hex>`, which the guest measures. The
   * server keeps the digest, never the env.
   */
  envDigest?: string;
}

/** The answer of `microvm.confidentialInfo()`. */
export interface ConfidentialInfo {
  /** True when a create with `confidential` can be placed now. */
  available: boolean;
  /** The profiles a create can ask for now, sorted. Empty when none. */
  profiles: string[];
  /**
   * The env key a create's `confidential.env` is sealed to. Absent when no
   * node that takes creates opens a sealed env now.
   */
  envKey?: ConfidentialEnvKey;
  /**
   * The caller's owner as a confidential guest measures it; a sealed env
   * is sealed for it. "" for an operator.
   */
  owner: string;
}

/** The customer's env key, as `confidentialInfo()` names it. */
export interface ConfidentialEnvKey {
  /** The KMS key's ARN. */
  keyArn: string;
  /** Its public key: a P-256 SubjectPublicKeyInfo in DER, base64 as on the wire. */
  publicKey: string;
  /** The sealed-env format the server takes, `"aerolvm-envbox/1"`. */
  alg: string;
}

/**
 * A cloud identity for a sandbox. The server signs a one-hour token whose
 * subject is your team and `roleTag`, writes it to
 * `/run/aerolvm/identity/token` inside the sandbox and refreshes it.
 */
export interface IdentityOptions {
  roleTag: string;
  /** The token's `aud`; default `"sts.amazonaws.com"`. */
  audience?: string;
  /** Also sets `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` for the AWS SDKs. */
  awsRoleArn?: string;
  /** Set both to give the Azure SDKs `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_FEDERATED_TOKEN_FILE`. */
  azureClientId?: string;
  azureTenantId?: string;
}

/** A sandbox's cloud identity as `get` shows it. Never the token. */
export interface SandboxIdentity {
  roleTag: string;
  audience: string;
  /** The token's `sub`: what your cloud's trust policy matches. */
  subject: string;
  awsRoleArn?: string;
  azureClientId?: string;
  azureTenantId?: string;
  tokenFile: string;
  /** When the token now in the sandbox expires; absent until the first one. */
  tokenExpiresAt?: string;
  lastError?: string;
}

/** One role tag on a team's identity allow list. */
export interface IdentityRole {
  tag: string;
  /** The least caller role that may create a sandbox with this tag: `"runner"` or `"admin"`. */
  minRole: string;
  team?: string;
  createdAt: string;
  updatedAt: string;
}

/** The body of `putIdentityRole`. */
export interface IdentityRoleOptions {
  minRole: "runner" | "admin";
  /** The team whose list to change; omit for sandboxes the operator token creates. */
  team?: string;
}

export interface ListIdentityRolesOptions {
  team?: string;
  cursor?: string;
  limit?: number;
}

export interface IdentityRoleList {
  roles: IdentityRole[];
  /** Pass back as `cursor` for the next page; absent on the last one. */
  nextCursor?: string;
}

export interface ResizeOptions {
  /** Number of CPU cores. Fractional values supported (e.g. 0.5). */
  cpu?: number;
  memoryMB?: number;
  diskGB?: number;
}

/**
 * The last, optional argument of every `MicroVM` and `Sandbox` call that
 * talks to the server.
 */
export interface CallOptions {
  /**
   * Cancels this call: aborting it ends the request in flight and any retry
   * wait, and the call rejects with the signal's reason. Pass
   * `AbortSignal.timeout(ms)` to give one call a time limit. It works with
   * the client-wide `signal`; either one aborting ends the call. Calls that
   * open a stream (`execStream`, `attachSession`, `watchFiles`) take no
   * `CallOptions`, as the client-wide signal does not cover streams either.
   */
  signal?: AbortSignal;
}

/** Options for {@link MicroVM.destroyAll}. */
export interface DestroyAllOptions {
  /**
   * Delete only sandboxes whose `tags` hold every key/value pair given here.
   * Required and must not be empty: with no filter the call would delete
   * every sandbox you own.
   */
  tags: Record<string, string>;
}

export interface ListOptions {
  /**
   * Filter the result to only sandboxes whose `tags` map contains every
   * key/value pair given here (AND semantics on the server). Wire format is
   * `?tag.<key>=<value>`; the SDK URL-encodes keys and values for you. Omit
   * or pass an empty map to list every sandbox visible to the PAT.
   */
  tags?: Record<string, string>;
  /**
   * When true, include sandbox env vars in the response (`?include_env=true`).
   * Env is omitted by default — opt-in reads are audited server-side.
   */
  includeEnv?: boolean;
  /**
   * Filter to the caller's sandbox with exactly this name (`?name=<name>`);
   * the result has zero or one entries. Names are unique per owner. Servers
   * that predate name lookup ignore the filter and return a normal list, so
   * prefer `MicroVM.getByName`, which checks the reply.
   */
  name?: string;
}

export interface GetOptions {
  /**
   * When true, include sandbox env vars in the response (`?include_env=true`).
   * Env is omitted by default — opt-in reads are audited server-side.
   */
  includeEnv?: boolean;
}

export interface CreateSessionOptions {
  name?: string;
  argv?: string[];
  command?: string;
  workDir?: string;
  env?: Record<string, string>;
  pty?: boolean;
  cols?: number;
  rows?: number;
}

export type SessionStatus = "running" | "exited" | "killed" | "failed";

export interface Session {
  id: string;
  name: string;
  argv: string[];
  workDir?: string;
  pty: boolean;
  status: SessionStatus;
  exitCode: number;
  exitSignal?: string;
  createdAt: string;
  startedAt: string;
  exitedAt?: string;
  recording: boolean;
  bytes: number;
  attached: number;
}

export interface ExposedPort {
  sandboxID: string;
  port: number;
  publicURL: string;
  createdAt: string;
  /** `"token"` when the URL needs a sandbox token; absent for a public port. */
  visibility?: ExposeVisibility;
}

/**
 * Lifecycle states for a per-sandbox custom hostname.
 *  - "pending_dns": hostname registered; awaiting DNS to point at the daemon.
 *  - "issuing":     DNS resolves; Caddy is acquiring an ACME certificate.
 *  - "ready":       certificate issued; traffic served end-to-end on the host.
 *  - "failed":      ACME or DNS validation failed; see `lastError`.
 */
export type CustomDomainStatus = "pending_dns" | "issuing" | "ready" | "failed";

export interface CustomDomain {
  hostname: string;
  status: CustomDomainStatus;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
  /**
   * Target container port traffic to this hostname dials. `0` (or omitted)
   * means the sandbox's toolbox port — the default that preserves the
   * pre-target-port behavior. Set once at attach time; to change it, remove
   * the binding and re-add it with the new port.
   */
  targetPort?: number;
}

/**
 * Options for `sandbox.customDomains.add()`. `port` pins the container port
 * traffic to this hostname dials; omit it to route to the sandbox's toolbox
 * port (the default). Re-adding the same hostname with a different `port`
 * returns 409 — detach first.
 */
export interface AddCustomDomainOptions {
  port?: number;
}

/**
 * Where the SDK derived the ingress address(es) from. Reflects how the
 * operator deployed the cluster:
 *   - "hostname": the cluster gossips a stable hostname (CNAME target).
 *   - "ips":      one or more raw ingress IPs (one A/AAAA record per IP).
 *   - "mixed":    some nodes gossip a hostname, others raw IPs — prefer
 *                 the hostname but render both so apex domains still work.
 *   - "unknown":  no ingress node has gossiped a public address yet; the
 *                 target is unusable and callers should surface that, not
 *                 guess.
 */
export type IngressTargetSource = "hostname" | "ips" | "mixed" | "unknown";

/**
 * The cluster's published ingress address(es) — the value that DNS for a
 * custom domain must ultimately resolve to. Returned by `microvm.dns.target()`
 * and embedded in {@link CustomDomainDNSRecords}.
 */
export interface IngressTarget {
  hostname?: string;
  ips?: string[];
  source: IngressTargetSource;
}

/**
 * DNS record types the daemon emits for custom-domain wiring. `ANAME` and
 * `ALIAS` only appear for an apex domain on a hostname ingress, where they are
 * mutually-exclusive flattening alternatives to `CNAME` (add the one your
 * provider supports — see each record's `notes`).
 */
export type DNSRecordType = "CNAME" | "A" | "AAAA" | "ANAME" | "ALIAS";

/**
 * One ready-to-paste DNS record a user adds at their DNS provider to make a
 * custom domain reach the cluster. `name` is the leftmost label (or "@" for
 * apex) the way DNS UIs accept it. `notes` carries provider-specific gotchas
 * the daemon pre-renders (e.g. Cloudflare "DNS only, gray cloud") when
 * applicable.
 */
export interface DNSRecord {
  hostname: string;
  type: DNSRecordType;
  name: string;
  value: string;
  notes?: string;
}

/**
 * Response from `sandbox.customDomains.dns()`. `records` is the flat
 * ready-to-paste list (one row per custom domain × per ingress address);
 * `target` is the raw aggregation the records were composed from, included
 * so callers can render their own UI without a second round trip.
 */
export interface CustomDomainDNSRecords {
  records: DNSRecord[];
  target: IngressTarget;
}

/**
 * Wire protocol an exposure publishes through:
 *   - "http": Caddy HTTP reverse proxy at https://<id>-<port>.<domain>.
 *   - "tcp":  raw caddy-l4 listener on a parent-host port.
 *   - "tls":  caddy-l4 TLS-SNI route on the shared :443 listener.
 */
export type ExposeProtocol = "http" | "tcp" | "tls";

/**
 * Who can open a port's URL:
 *   - "public": anyone with the URL.
 *   - "token":  only a visitor with a sandbox token for this port (see
 *               `sandbox.createToken({ port })`). HTTP ports on a server
 *               with a domain only.
 */
export type ExposeVisibility = "public" | "token";

export interface ExposePortOptions {
  /** Defaults to "http" when omitted. */
  protocol?: ExposeProtocol;
  /**
   * Left out, a new port is public and an exposed port keeps what it has.
   * Pass it to change it.
   */
  visibility?: ExposeVisibility;
}

export interface SandboxSnapshot {
  name: string;
  image: string;
  imageID?: string;
  sourceSandboxID: string;
  createdAt: string;
  entrypoint?: string[];
  regionID?: string;
  cpu?: number;
  gpu?: number;
  memoryMB?: number;
  diskGB?: number;
}

/** Options for {@link MicroVM.listSnapshots}: one name-ordered page. */
export interface ListSnapshotsOptions {
  /** Maximum snapshots to return in this page. */
  limit?: number;
  /** Exclusive name cursor — pass the last name of the previous page. */
  startingAfter?: string;
}

/** One page of snapshots from {@link MicroVM.listSnapshots}. */
export interface SnapshotList {
  snapshots: SandboxSnapshot[];
  /** True when more snapshots remain after this page. */
  hasMore: boolean;
  /**
   * True when this page may be missing some of your snapshots. Most often a
   * cluster node that holds some of them did not answer: list again with
   * the same `startingAfter`. `listSnapshots` always sets it (false on a complete
   * page); it is optional so a `SnapshotList` built by hand still compiles.
   */
  partial?: boolean;
}

/**
 * Options for `sandbox.createToken`: a signed token for this one sandbox that
 * you can hand to a browser or an end user. Every field but `expiresIn`
 * narrows it; leave one out and that part is not limited.
 */
export interface CreateSandboxTokenOptions {
  /** Required lifetime: `"15m"`, `"2h"` or `"1d"`. The server caps it (24 hours by default). */
  expiresIn: string;
  /**
   * A port token opens that port's public URL (a port exposed with
   * `visibility: "token"`). Without a port the token is for the sandbox's
   * toolbox: commands, files and terminal sessions.
   */
  port?: number;
  /** Only paths under this one, for example `"/files"` (toolbox) or `"/app"` (public URL). */
  pathPrefix?: string;
  /** Only these HTTP methods, for example `["GET"]`. */
  methods?: string[];
}

/**
 * A sandbox token from `sandbox.createToken`. The server keeps no copy, so
 * `token` is shown only here. Every call makes a new token. It stops working
 * when it expires, when its sandbox is deleted, or when
 * `sandbox.revokeTokens()` is called.
 */
export interface SandboxToken {
  /** The token (`avmst_…`). Send it as the bearer credential. */
  token: string;
  /** Public id (`stk_…`): what audit records name. Safe to log. */
  tokenID: string;
  sandboxID: string;
  port?: number;
  pathPrefix?: string;
  methods?: string[];
  /** RFC 3339 time the token stops working. */
  expiresAt: string;
}

/**
 * The result of `sandbox.revokeTokens()`. Every token issued for the sandbox
 * before `tokensNotBefore` no longer works; a token made after the call works.
 */
export interface RevokeSandboxTokensResult {
  sandboxID: string;
  /** RFC 3339 time. Tokens issued before it are refused. */
  tokensNotBefore: string;
}

/**
 * Discriminated result from `exposePort`. Branch on `protocol` to access the
 * fields that are meaningful for the chosen wire protocol — only the raw-TCP
 * variant carries `host` and `hostPort`, which are what native protocol
 * clients (psql, redis-cli, mysql, mongosh, …) need to dial.
 */
export type ExposeResult =
  | { protocol: "http"; url: string; visibility?: "token" }
  | { protocol: "tcp"; url: string; host: string; hostPort: number }
  | { protocol: "tls"; url: string };

export interface Sandbox {
  id: string;
  /** Name set at create time, unique per owner. Absent for unnamed sandboxes. */
  name?: string;
  /** Labels set at create time. */
  tags?: Record<string, string>;
  image: string;
  status: SandboxStatus;
  publicURL: string;
  containerID?: string;
  containerIP?: string;
  cpu: number;
  memoryMB: number;
  diskGB: number;
  osUser: string;
  env?: Record<string, string>;
  networkBlockAll: boolean;
  /**
   * Hostname-egress state on `get` for a sandbox whose allow list names
   * hosts (container runtimes): "active", "held" or "unavailable";
   * "unenforced" when the server's firewall is off and nothing filters the
   * sandbox. Absent otherwise, and on list results.
   */
  egressStatus?: string;
  /** Egress profiles this sandbox references. */
  egressProfiles?: string[];
  /**
   * The generation of each referenced profile that is live on the sandbox,
   * so a caller can see when a profile change has reached it.
   */
  egressProfilesApplied?: EgressProfileRef[];
  /** `"learn"` while the sandbox records its egress; absent otherwise. */
  networkEgressMode?: string;
  /** Method and path rules on the sandbox's egress; absent when it has none. */
  networkEgressRules?: EgressRule[];
  toolboxEnabled: boolean;
  sshPublicKey?: string;
  sshPrivateKey?: string;
  exposedPorts?: ExposedPort[];
  createdAt: string;
  updatedAt: string;
  lastActiveAt: string;
  lastError?: string;
  /** Why the sandbox is in its status; absent when a call simply created or started it. */
  statusReason?: StatusReason;
  /** Exit code behind `out_of_memory`, `crashed`, `program_exited` and `restarted`. */
  exitCode?: number;
  containerCommand?: string[];
  lifecycle: Lifecycle;
  failover?: Failover;
  /**
   * Container runtime this sandbox is running under. Empty string indicates
   * a pre-migration row that resolves to the host default at start time.
   */
  runtime: "" | "docker" | "gvisor" | "kata" | "firecracker" | "firecracker-nitro" | "wasm" | "isolate";
  /**
   * The hardware a VM runtime runs on: `"kvm"` for `firecracker`, `"nitro"`
   * for `firecracker-nitro`. Absent for runtimes that are not VMs.
   */
  backend?: string;
  /**
   * How the create that made this sandbox started: `"snapshot"` (a
   * Firecracker VM the warm pool had already restored), `"parked"` (a
   * container, WASM worker or workerd host started ahead of time) or
   * `"none"` (nothing was waiting). Absent on sandboxes made before the
   * server recorded it, on a WASM sandbox moved to another node, and on a
   * durable WASM sandbox recreated after its node failed. A Firecracker
   * sandbox moved to another node keeps its value; a gVisor sandbox moved
   * with its memory reports how it was rebuilt.
   */
  warm?: string;
  /** Survival class this sandbox was created with. */
  durability?: Durability;
  /** Resolved WASM module / isolate bundle reference when runtime is wasm or isolate. */
  moduleRef?: string;
  /** sha256 hex digest of the resolved WASM module bytes. */
  moduleDigest?: string;
  /** Isolate-group key this sandbox was created under (`runtime: "isolate"` only). */
  tenantId?: string;
  /** GPU configuration this sandbox was created with. Absent means no GPU. */
  gpus?: GPUOptions;
  /** The sandbox's cloud identity, when it was created with one. */
  identity?: SandboxIdentity;
  /** Set on a confidential sandbox: the profile its guest runs. */
  confidential?: SandboxConfidential;
}

/**
 * Per-sandbox network byte counters and the configured caps that drive the
 * quota enforcer. `bytesIn` is traffic the container received (ingress);
 * `bytesOut` is traffic the container sent (egress). A `*Limit` of `0` means
 * unlimited. `quotaExceeded` flips true the first time the meter crosses
 * either configured cap and stays true until the operator raises the limit.
 */
export interface NetworkUsage {
  sandboxID: string;
  bytesIn: number;
  bytesOut: number;
  bytesInLimit: number;
  bytesOutLimit: number;
  quotaExceeded: boolean;
  quotaExceededAt?: string;
  /** Absent until the netstats poller has produced at least one sample. */
  lastSampledAt?: string;
}

/** One record from a sandbox's audit log (`sandbox.audit()`). */
export interface AuditEvent {
  time: string;
  /** "egress" for outbound connections and denials; secret kinds otherwise. */
  kind?: string;
  /** "success", or "failure" for a denial. */
  result: string;
  /** Why it was denied, e.g. "host_not_allowed", "sni_not_allowed". */
  reason?: string;
  /** host:port (or host) the sandbox tried to reach. */
  destination?: string;
  network?: string;
  actor?: string;
  ref?: string;
  eventID?: string;
  incarnationID?: string;
  /** Records lost at this point (a gap record). */
  dropped?: number;
}

export interface AuditPage {
  events: AuditEvent[];
  /**
   * Which nodes answered. `partial` is true when the page may lack records:
   * `missing` nodes did not answer this time (ask again), and `removed` nodes
   * left the cluster for good, so their records are only in the audit export
   * (`hint` says how to search it).
   */
  coverage: { answered: string[]; missing: string[]; removed?: string[]; hint?: string; partial: boolean };
  /** Pass to `audit({ cursor })` for the next page. */
  nextCursor?: string;
}

export interface AuditOptions {
  /** Only this kind, e.g. "egress". */
  kind?: string;
  limit?: number;
  cursor?: string;
  incarnationID?: string;
  /**
   * Only records by this caller: an id such as `"system:lifecycle"`, or
   * `"system:*"` for everything the server did on its own (automatic
   * stops, deletes, restarts and recreates).
   */
  caller?: string;
}

/**
 * Would a sandbox created with these egress fields reach `destination`?
 * `destination` is "host", "host:port", "IP" or "IP:port"; a bare host is
 * checked as the web ports.
 */
export interface NetworkPolicyCheckOptions {
  networkBlockAll?: boolean;
  networkAllowOut?: string[];
  networkDenyOut?: string[];
  destination: string;
}

export interface NetworkPolicyCheckResult {
  allowed: boolean;
  /** The entry that decided; "" when the default verdict did. */
  matchedRule: string;
  /** "allow" or "deny": what happens to a destination no entry matches. */
  defaultVerdict: string;
  /** The first allow entry outside this deployment's ceiling, if any. */
  outsideCeiling?: string;
}

/**
 * A sandbox's whole egress policy, for `setNetworkPolicy`. It replaces the
 * current policy: a field left out is cleared, so `{}` means open egress.
 * The grammar is the create one (hostnames, `*.` wildcards, `host:port` and
 * CIDRs in the allow list; CIDRs only in the deny list).
 */
export interface NetworkPolicyOptions {
  networkBlockAll?: boolean;
  networkAllowOut?: string[];
  networkDenyOut?: string[];
  egressProfiles?: string[];
  networkEgressMode?: "enforce" | "learn";
  /**
   * Replaces the method and path rules. Adding an inspect rule to a
   * container sandbox created without one is refused with 409: recreate it
   * with the rule.
   */
  networkEgressRules?: EgressRule[];
}

/** The policy a sandbox enforces after `setNetworkPolicy`. */
export interface NetworkPolicy {
  networkBlockAll: boolean;
  networkAllowOut: string[];
  networkDenyOut: string[];
  egressProfiles: string[];
  /** `"enforce"` or `"learn"`. */
  networkEgressMode: string;
  networkEgressRules: EgressRule[];
  /** Hostname entries in force: inline plus every profile's (at most 1024). */
  effectiveHostnameCount: number;
  /**
   * "active", "held" or "unavailable" for hostname rules on a container;
   * "unenforced" when the server's firewall is off.
   */
  egressStatus?: string;
}

/**
 * One method, path or program rule. Rules refine a host the allow list
 * already admits: a request to a ruled host passes when some rule for that
 * host admits its program, method and path, and gets a 403 otherwise. A host
 * no rule names keeps its allow-list decision.
 */
export interface EgressRule {
  /** An exact name or `*.` wildcard, without a port. */
  host: string;
  /**
   * `[80]` by default, or `[443]` with `inspect`; only 80 and 443, except
   * that a rule with only `binaries` may name any port the allow list opens.
   */
  ports?: number[];
  /** Exact, upper case (`GET`, `POST`); empty allows any. */
  methods?: string[];
  /**
   * Path globs: `*` within one segment, `**` as a whole segment for any
   * number of them. Empty allows any path.
   */
  paths?: string[];
  /**
   * Terminate TLS on 443 with the node's CA so the rule can see requests.
   * The request's Host must then equal the TLS server name.
   */
  inspect?: boolean;
  /**
   * Replace a header on the requests this rule allows with a secret from
   * the sandbox's own `env`, which the sandbox itself only sees as a
   * placeholder. Needs `inspect: true`.
   */
  inject?: EgressInject;
  /**
   * Limit the rule to connections opened by these executables: clean
   * absolute paths inside the sandbox, at most 16. For an interpreter
   * (python, node, a shell) the script it runs counts too, so
   * `/usr/local/bin/pip` works. A rule with only `binaries` decides whole
   * connections, on any port the allow list opens. Runc sandboxes only
   * (docker and containerd); least privilege for trusted tooling, not a
   * security boundary.
   */
  binaries?: string[];
}

/**
 * A rule's credential injection. The sandbox's env holds
 * `aerolvm-placeholder:<KEY>` in place of the value, and the egress gateway
 * replaces `header` with the real value on each request the rule allows, so
 * code in the sandbox never holds the secret.
 */
export interface EgressInject {
  /**
   * The header to replace, such as `Authorization`. It is replaced, never
   * added to a body or URL. Headers that frame or route the request, such as
   * `Host` or `Content-Length`, can't be injected.
   */
  header: string;
  /**
   * `"env:<KEY>"`: a key in the create's `env`, whose value is the whole
   * header value (for example `Bearer ghp_...`). Rotating it means
   * recreating the sandbox.
   */
  secretRef: string;
}

/**
 * A named allowlist sandboxes reference through `egressProfiles`. Profiles
 * belong to your account; `generation` goes up by one on every change.
 */
export interface EgressProfile {
  name: string;
  /** Hostnames, `*.` wildcards, `host:port` entries and CIDRs (at most 512 hostnames). */
  allowOut: string[];
  description?: string;
  generation: number;
  createdAt: string;
  updatedAt: string;
}

/**
 * A team quota's limits, the body of `putTeamQuota`. Omit a limit (or set
 * 0) for no limit on it. At least one must be set.
 */
export interface TeamQuotaOptions {
  /** Most sandboxes the team may hold, running or stopped. */
  maxSandboxes?: number;
  /** Most CPU the team's sandboxes may ask for in total. */
  maxCPU?: number;
  /** Most memory, in MB, the team's sandboxes may ask for in total. */
  maxMemoryMB?: number;
}

/** What a team holds now: every sandbox not deleted, at the size it asked for. */
export interface TeamQuotaUsage {
  sandboxes: number;
  cpu: number;
  memoryMB: number;
}

/** A team's quota, and its usage when read back. */
export interface TeamQuota extends TeamQuotaOptions {
  team: string;
  generation: number;
  createdAt: string;
  updatedAt: string;
  usage?: TeamQuotaUsage;
}

/** The body of `putEgressProfile`: a full replace. */
export interface EgressProfileOptions {
  allowOut: string[];
  description?: string;
}

export interface ListEgressProfilesOptions {
  cursor?: string;
  limit?: number;
}

export interface EgressProfileList {
  profiles: EgressProfile[];
  /** Pass back as `cursor` for the next page; absent on the last one. */
  nextCursor?: string;
}

/**
 * A warm-pool entry: how many ready sandboxes every server with a warm pool
 * keeps for one image. The server's `SB_DOCKER_POOL_*` / `SB_CONTAINERD_POOL_*`
 * settings stay the default for every other image. Admin only.
 */
export interface WarmPool {
  /** The image, exactly as creates name it (`python:3.12`, `ghcr.io/acme/agent:1`). */
  image: string;
  /** Warm slots each server keeps for this image. 0 turns warming off for it. */
  depth: number;
  /** With `maxDepth`, each server sets its own target from recent demand, never below this. */
  minDepth?: number;
  /** Set to follow demand: each server's target moves with its recent creates, up to this. */
  maxDepth?: number;
  /** What happens to warm sandboxes when the image changes. */
  onImageChange: WarmPoolOnImageChange;
  /** Goes up by one on every change; the same `putWarmPool` twice leaves it alone. */
  generation: number;
  createdAt: string;
  updatedAt: string;
  /** How full the pools are. Set by `getWarmPool` and `listWarmPools`. */
  status?: WarmPoolStatus;
}

/**
 * The body of `putWarmPool`: a full replace. Set `depth` for a fixed size, or
 * `minDepth` and `maxDepth` to follow demand, not both.
 */
export interface WarmPoolOptions {
  /** Warm slots each server keeps for this image (0 to 128). */
  depth?: number;
  /** The fewest warm slots a server keeps when demand is low (0 lets it reach zero). */
  minDepth?: number;
  /** The most warm slots a server keeps when demand is high (1 to 128). */
  maxDepth?: number;
  /** What happens to warm sandboxes when the image changes. Default `"replace_now"`. */
  onImageChange?: WarmPoolOnImageChange;
}

/**
 * What a warm pool does when the image its name points to changes on a
 * server. `"replace_now"` swaps every waiting sandbox for one on the new
 * image at once; `"replace_as_used"` keeps handing out the old ones and
 * replaces each as it is used.
 */
export type WarmPoolOnImageChange = "replace_now" | "replace_as_used";

/** Ready and target slots in total, and on each server that runs a warm pool. */
export interface WarmPoolStatus {
  ready: number;
  target: number;
  /** Ready sandboxes still on an older image (a `"replace_as_used"` change in progress). */
  outdated: number;
  servers: WarmPoolServerStatus[];
}

export interface WarmPoolServerStatus {
  nodeId: string;
  ready: number;
  target: number;
  outdated: number;
  /** The server's last report is too old to trust; the numbers are its last ones. */
  stale?: boolean;
}

/** Who the caller is, as `microvm.whoami()` reports it. */
export interface WhoAmIPrincipal {
  /** `"operator"`, `"token"`, `"oidc"`, `"controlplane"`, ... */
  kind: string;
  /** Stable id: `"operator"`, `"tok_…"`, `"oidc:<issuer>:<sub>"`, ... */
  id: string;
  /** Display name; absent when the server has none. */
  name?: string;
}

/** The body of `microvm.whoami()`: the caller's own resolved identity. */
export interface WhoAmI {
  principal: WhoAmIPrincipal;
  /** `"viewer"`, `"runner"`, `"auditor"` or `"admin"`. */
  role: string;
  /** `"*"` for every team, a team name, or absent for a managed account. */
  team?: string;
  /** When the credential stops working (RFC 3339); absent if it never does. */
  expiresAt?: string;
  /**
   * When the credential was made (RFC 3339): an API token's creation time.
   * Absent for other credentials, and from servers older than this field.
   */
  createdAt?: string;
}

/** One scoped API token as `microvm.tokens.list()` returns it. Never the secret. */
export interface APIToken {
  /** Public id (`tok_…`): what `tokens.revoke` takes and audit records name. */
  id: string;
  name: string;
  role: string;
  /** A team name, or `"*"` for every team. */
  team: string;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  /** Expired tokens no longer work; they stay listed for 30 days. */
  expired: boolean;
}

/** `microvm.tokens.create()`'s result: the token plus its secret. */
export interface CreatedAPIToken extends APIToken {
  /** The secret (`avm_…`), returned this once and never stored by the server. */
  token: string;
}

/** The body of `microvm.tokens.create()`. */
export interface CreateAPITokenOptions {
  /** 1 to 64 of `A-Z a-z 0-9 . _ -`, unique among the team's tokens. */
  name: string;
  /** `"viewer"`, `"runner"`, `"auditor"` or `"admin"`. */
  role: string;
  /** A team name, or `"*"` for every team. `auditor` and `admin` require `"*"`. */
  team: string;
  /** Required lifetime: `"90d"`, `"720h"` or any Go duration. */
  expiresIn: string;
}

/** `microvm.tokens.list()`'s result. */
export interface APITokenList {
  tokens: APIToken[];
}

/**
 * What a runtime can do. The warm pool is what the runtime can use; the
 * operator decides whether one runs.
 */
export interface RuntimeFeatures {
  /** A snapshot saves the sandbox as a named image that new sandboxes can start from. */
  snapshots: boolean;
  /** A stop keeps memory and running programs, and the next start resumes them. */
  pause: boolean;
  /**
   * What a sandbox keeps when the cluster moves it to another node:
   * `"memory"` (running programs and memory move too), `"disk"` (files
   * move, memory does not) or `"none"` (nothing moves).
   */
  moves: string;
  /**
   * How a create can start warm: `"snapshot"` (a VM restored from a
   * pre-booted memory snapshot), `"parked"` (a sandbox started ahead of
   * time) or `"none"` (every create starts cold).
   */
  warmPool: string;
  /** Memory is sealed from the host. True on the firecracker-nitro row while a node runs confidential guests. */
  confidential: boolean;
}

/** Fixed limits a runtime has, whatever the operator sets. */
export interface RuntimeLimits {
  /**
   * The least memory a create of this runtime may ask for, in MiB, such as
   * 256 for `firecracker-nitro`. A smaller `memoryMB` is refused.
   */
  minMemoryMB?: number;
  /**
   * The most memory a checkpoint can restore, in MiB. A bigger sandbox
   * still runs, but cannot come back from a passivation or a move.
   */
  maxCheckpointMemoryMB?: number;
}

/** One runtime as `microvm.runtimes.list()` returns it. */
export interface RuntimeInfo {
  /** The name a create takes as `runtime`, such as `"firecracker"`. */
  name: string;
  /**
   * What stands between a sandbox and the server: `"container"`,
   * `"user-space-kernel"` (gVisor), `"hardware-vm"`, `"wasm"` or
   * `"v8-isolate"`.
   */
  isolation: string;
  /** The hardware a VM runtime runs on, such as `"kvm"`. Absent for runtimes that are not VMs. */
  backend?: string;
  features: RuntimeFeatures;
  /** Absent when the runtime has no fixed limits. */
  limits?: RuntimeLimits;
  /** True when at least one node offers this runtime now, so a create can ask for it. */
  available: boolean;
  /**
   * How many nodes offer it. The server sends this only to fleet admins;
   * everyone else never sees node names or counts.
   */
  nodes?: number;
  /**
   * The free room on the nodes that offer it, one entry per node pool.
   * Fleet admins only, like `nodes`; absent for everyone else and when no
   * node offers it.
   */
  free?: RuntimeFree[];
}

/**
 * The free room, now, on the nodes that offer a runtime and share one node
 * pool (`GET /v1/runtimes`, fleet admins only). A node that offers several
 * runtimes counts under each of them.
 */
export interface RuntimeFree {
  /** The nodes' `aerolvm.io/pool` label; absent for nodes without one. */
  pool?: string;
  /** How many nodes this entry adds up. */
  nodes: number;
  /** CPU their admitters would still admit. */
  cpu: number;
  /** Memory, in MiB, their admitters would still admit. */
  memoryMB: number;
  /** Free Nitro sandbox vCPUs (`firecracker-nitro` only, when reported). */
  nitroVcpus?: number;
  /** Free Nitro VM pool memory, in MiB (`firecracker-nitro` only, when reported). */
  nitroMemoryMB?: number;
}

/** One destination a learn-mode sandbox reached. */
export interface NetworkLearnedEntry {
  host: string;
  /** Connection ports; empty when the name was only resolved. */
  ports: number[];
  firstSeen: string;
  lastSeen: string;
  hits: number;
}

/**
 * What a sandbox reached in learn mode, and the allow list that would have
 * allowed it: `suggestedAllowOut` when it fits 64 hostnames, otherwise
 * `suggestedProfile` (a body for `putEgressProfile`).
 */
export interface NetworkLearned {
  mode: string;
  /** Recording stopped at its cap. */
  truncated: boolean;
  entries: NetworkLearnedEntry[];
  cidrs: string[];
  suggestedAllowOut: string[];
  suggestedProfile?: EgressProfileOptions;
}

/** A referenced profile and the generation of it that is live on a sandbox. */
export interface EgressProfileRef {
  name: string;
  generation: number;
}

export interface SetNetworkLimitsOptions {
  /** Omit (undefined) to leave unchanged. `0` means unlimited. */
  networkBytesInLimit?: number;
  networkBytesOutLimit?: number;
}

export interface ExecRequest {
  /** A shell command. Set `command` or `argv`, not both. */
  command?: string;
  /**
   * Run a program with these arguments instead of a shell command: spaces,
   * quotes, `$` and `;` reach it as written. A sandbox whose agent predates
   * argv throws MicroVMUnsupportedFeatureError before anything runs.
   */
  argv?: string[];
  workDir?: string;
  env?: Record<string, string>;
  timeoutSeconds?: number;
  /**
   * Keep only the first N bytes of stdout. The rest is dropped and the command
   * is not slowed down. A sandbox whose agent predates the caps throws
   * MicroVMUnsupportedFeatureError instead of returning everything.
   */
  maxStdoutBytes?: number;
  /** Keep only the first N bytes of stderr. Same rules as maxStdoutBytes. */
  maxStderrBytes?: number;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMS: number;
  /** True when the command ran past its timeout and the sandbox killed its whole process group. Older sandbox agents never set it. */
  timedOut: boolean;
  /** True when stdout was longer than its cap (maxStdoutBytes, or the server's own limit) and was cut. */
  stdoutTruncated: boolean;
  /** True when stderr was longer than its cap and was cut. */
  stderrTruncated: boolean;
  /**
   * The signal that ended the command, such as "SIGKILL"; undefined when it
   * exited on its own. exitCode is -1 then; a shell would say 128 + the
   * signal's number (137 for SIGKILL).
   */
  signal?: string;
}

/**
 * How an upload writes its file. With none set, missing folders are made and
 * an existing file is replaced in place.
 */
export interface UploadFileOptions {
  /** Add to the end of the file instead of replacing it. */
  append?: boolean;
  /** Write only if the file does not exist yet (HTTP 412 otherwise). Of two uploads racing for one new path, exactly one wins. */
  createOnly?: boolean;
  /** Write a temp file and rename it into place, so a reader never sees half a file. Cannot be combined with `append`. */
  atomic?: boolean;
  /** Permissions such as `0o600`. Without it a new file is 0644 and an existing one keeps its own. */
  mode?: number;
}

export interface DownloadFileOptions {
  /**
   * Refuse a file larger than this many bytes with `MicroVMFileTooLargeError`:
   * before reading when the server states the size, otherwise as soon as more
   * arrives. A guard against a file larger than expected filling memory.
   */
  maxBytes?: number;
}

/** One file, folder or symlink in a sandbox. */
export interface FileInfo {
  name: string;
  /** The full path in the sandbox. */
  path: string;
  isDir: boolean;
  /** Bytes. */
  size: number;
  /** Type and permission string, such as `-rw-r--r--`. */
  mode: string;
  /** Octal permission bits, such as `0644`. */
  permissions: string;
  owner: string;
  group: string;
  /** Last change time, RFC 3339 in UTC. */
  modTime: string;
  /**
   * Where a symlink points. Only on `listFiles` entries: `getFileInfo`
   * follows a symlink and describes what it names.
   */
  symlinkTarget?: string;
}

/** The result of `listFiles`. `truncated` means the listing reached its limit and more entries exist. */
export interface FileList {
  entries: FileInfo[];
  truncated: boolean;
}

export interface ListFilesOptions {
  /** Levels to go down; 1 (the default) is the folder's own entries. Symlinked folders are listed but never entered. */
  depth?: number;
  /** The most entries to return. Defaults to 10,000. */
  limit?: number;
}

export interface DeleteFileOptions {
  /** Delete a folder and everything in it. Without it a folder is refused (HTTP 409). */
  recursive?: boolean;
}

export interface MakeDirOptions {
  /** Also make missing parent folders, and accept an existing folder (`mkdir -p`). */
  parents?: boolean;
  /** Permissions such as `0o750`. Defaults to 0755. */
  mode?: number;
}

export interface MoveFileOptions {
  /** Replace an existing destination. Without it an existing destination is refused (HTTP 409). */
  overwrite?: boolean;
}

export interface CopyFileOptions {
  /** Replace an existing destination. Without it an existing destination is refused (HTTP 409). */
  overwrite?: boolean;
  /** Copy a folder and everything in it, keeping modes and symlinks. Without it a folder is refused (HTTP 409). */
  recursive?: boolean;
}

/** One line `findInFiles` found. */
export interface FileMatch {
  file: string;
  line: number;
  content: string;
}

export interface ExecStreamOptions {
  /** A shell command. Set `command` or `argv`, not both. */
  command?: string;
  /** Same as ExecRequest.argv. */
  argv?: string[];
  workdir?: string;
  env?: Record<string, string>;
  tty?: boolean;
  cols?: number;
  rows?: number;
  onStdout?: (chunk: Uint8Array) => void;
  onStderr?: (chunk: Uint8Array) => void;
  onError?: (message: string) => void;
}

export interface ExecExitInfo {
  code: number;
  signal?: string;
}

export interface ExecStreamHandle {
  /** Send raw stdin bytes (or a UTF-8 string) to the process. */
  write(data: Uint8Array | string): void;
  /** PTY mode only — tell the process its terminal size has changed. */
  resize(cols: number, rows: number): void;
  /** Send a signal (e.g. "INT", "TERM") to the process group. */
  signal(name: string): void;
  /** Close stdin and gracefully end the stream. The process keeps running until it exits on its own. */
  close(): void;
  /** Resolves when the process exits, with its final exit code/signal. */
  done: Promise<ExecExitInfo>;
}

export interface SessionAttachOptions {
  onStdout?: (chunk: Uint8Array) => void;
  onStderr?: (chunk: Uint8Array) => void;
  onExit?: (info: ExecExitInfo) => void;
  onError?: (message: string) => void;
  cols?: number;
  rows?: number;
}

export interface SessionAttachHandle {
  /** Send raw stdin bytes (or a UTF-8 string) to the attached session. */
  write(data: Uint8Array | string): void;
  /** PTY sessions only — tell the session its terminal size has changed. */
  resize(cols: number, rows: number): void;
  /** Send a signal (e.g. "INT", "TERM", "KILL") to the session process group. */
  signal(name: string): void;
  /** Detach from the live stream without killing the session. */
  close(): void;
  /** Resolves when the session exits, or rejects if the attach stream drops first. */
  done: Promise<ExecExitInfo>;
}

/**
 * The kinds of change a file watch reports. `overflow` means some events were
 * lost (the kernel's queue filled, too many changes in one batch, or a folder
 * could not be watched): list the folder again to catch up. A rename is
 * reported as `rename` for the old name and `create` for the new one.
 */
export type FileEventType = "create" | "write" | "remove" | "rename" | "chmod" | "overflow";

/** One change reported by {@link FileWatchHandle}'s watch. */
export interface FileEvent {
  /**
   * One of {@link FileEventType}. A newer sandbox agent may add kinds; they
   * are passed through as they come rather than dropped.
   */
  type: FileEventType | (string & {});
  /** The entry's absolute path in the sandbox. Empty on most overflow events. */
  path: string;
  /** True when the entry is a folder. */
  isDir: boolean;
  /** Overflow events only: `kernel_queue`, `event_buffer` or `watch_limit`. */
  reason?: string;
}

export interface WatchFilesOptions {
  /** Also watch every subfolder, including ones made after the watch starts. */
  recursive?: boolean;
}

export interface FileWatchHandle {
  /** Stop watching. Safe to call more than once; `wait()` then resolves. */
  stop(): void;
  /**
   * Resolves after `stop()`. Rejects when the sandbox ends the watch (the
   * watched folder was removed or moved; the error message says which), when
   * the connection drops, or with the error `onEvent` threw.
   */
  wait(): Promise<void>;
}

/**
 * A code interpreter context: one interpreter process in the sandbox that
 * keeps its variables, imports and working folder between runs.
 */
export interface CodeContext {
  id: string;
  /** `python`, `javascript`, `typescript`, `bash`, `r` or `java`. */
  language: string;
  /** The folder the context's code runs in. */
  cwd: string;
  /** When the context was made, as the server sent it (RFC 3339). */
  createdAt: string;
  /**
   * False after the interpreter stopped (a run timed out and was killed, or
   * the process died). The next run starts a fresh interpreter in the same
   * context, without the old variables.
   */
  active: boolean;
}

export interface CreateCodeContextOptions {
  /** Defaults to `python`. The sandbox's image must have the language's interpreter. */
  language?: string;
  /** The folder the context's code runs in. Defaults to the sandbox's working folder. */
  cwd?: string;
}

/**
 * One rich output of a run: the value of the last line, or something the code
 * displayed (a matplotlib chart as `png`, a pandas table as `html` and
 * `data`). Each field is set only when the output has that format.
 */
export interface CodeResult {
  text?: string;
  html?: string;
  markdown?: string;
  svg?: string;
  /** Base64-encoded PNG image. */
  png?: string;
  /** Base64-encoded JPEG image. */
  jpeg?: string;
  pdf?: string;
  latex?: string;
  json?: unknown;
  javascript?: string;
  /** A table's data (a pandas DataFrame as column name to values). */
  data?: Record<string, unknown>;
  /** Formats the fields above do not name, by MIME type. */
  extra?: Record<string, unknown>;
  /** True for the value of the run's last line (what a notebook shows as the cell's output). */
  isMainResult: boolean;
  /** The formats this result has: `text`, `html`, ..., then the keys of `extra`. */
  formats(): string[];
}

/** The exception the code raised. */
export interface ExecutionError {
  /** The exception's type, such as `ZeroDivisionError`. */
  name: string;
  /** The exception's message. */
  value: string;
  traceback: string;
}

export interface ExecutionLogs {
  /** Standard output, in the chunks it arrived in. */
  stdout: string[];
  /** Standard error, in the chunks it arrived in. */
  stderr: string[];
}

/** Everything one `runCode` produced. */
export interface Execution {
  results: CodeResult[];
  logs: ExecutionLogs;
  /** Set when the code raised an exception. The run itself still ended normally. */
  error?: ExecutionError;
  /** The interpreter's run counter (1 for the context's first run). */
  executionCount?: number;
  /** True when an interrupt stopped the code. */
  interrupted: boolean;
  /** The main result's text, if the run had a main result. */
  readonly text: string | undefined;
}

export interface RunCodeOptions {
  /**
   * The context to run in (a {@link CodeContext} or its id). Without one the
   * code runs in the sandbox's default context for `language`.
   */
  context?: CodeContext | string;
  /**
   * Run in this language's default context (default `python`). Set
   * `context` or `language`, not both.
   */
  language?: string;
  /** Environment variables for this run only. */
  envs?: Record<string, string>;
  /**
   * Stop the code after this many seconds and reject with
   * `MicroVMCodeTimeoutError`. The server's default is 600; 0 means no limit.
   * Code that ignores the stop is killed, and its context starts again on
   * its next run without its variables.
   */
  timeoutSeconds?: number;
  onStdout?: (text: string) => void;
  onStderr?: (text: string) => void;
  onResult?: (result: CodeResult) => void;
  /** Called when the code raises an exception. */
  onError?: (error: ExecutionError) => void;
  /**
   * Aborting interrupts the code (like Ctrl-C). The call then resolves with
   * `interrupted: true` once the sandbox confirms, or rejects with the
   * signal's reason if it does not confirm within 5 seconds. Closing the
   * connection alone would not stop the code.
   */
  signal?: AbortSignal;
}

export interface HealthStatus {
  status: string;
  sandboxes: number;
  docker: string;
  caddy: string;
  sshGateway: string;
  version: string;
}

/**
 * Clone-generation marker for a sandbox. The `generation` token changes every
 * time the sandbox is resumed from a snapshot (i.e. it is a clone). A
 * long-lived process running *inside* the sandbox can poll this and reseed its
 * own userspace PRNGs when the token changes — two clones otherwise share the
 * snapshot's frozen seed state. This is a read-only signal; the SDK cannot
 * reseed an in-guest process from the client side. See the "Randomness in
 * cloned sandboxes" docs page.
 */
export interface CloneGeneration {
  /** Opaque token that changes on every resume-from-snapshot. */
  generation: string;
  /** Host wall-clock of the last resume, in unix nanoseconds. 0 = never resumed. */
  resumedAt: number;
}

export type BinaryLike = Uint8Array | ArrayBuffer | Blob | string;

/**
 * Lifecycle states reported by a Firecracker rootfs template. See
 * `plans/snapshot-clone-fast-boot.md` for the state machine.
 *
 * - `pending`, `building_rootfs`, `snapshotting`: the build pipeline is in
 *   flight; no sandbox creation against this template will succeed yet.
 * - `ready`: cold boot + fast snapshot clone both available.
 * - `ready_no_snapshot`: cold boot works; snapshot phase failed and
 *   sandboxes will not get the fast-boot path until a rebuild succeeds.
 * - `unhealthy`: snapshot was detected as corrupt; an async rebuild is in
 *   flight (or pending the next daemon restart).
 * - `failed`: terminal state from a failed initial build; the row must be
 *   deleted and recreated.
 */
export type TemplateStatus =
  | "pending"
  | "building_rootfs"
  | "snapshotting"
  | "ready"
  | "ready_no_snapshot"
  | "failed"
  | "unhealthy";

/**
 * Background-push state for the template's artifacts (rootfs.ext4 +
 * snapshot.*). "active" means push succeeded or push is disabled; "pending"
 * / "pushing" are in-flight states; "error" carries `pushError` for the
 * last failure.
 */
export type TemplatePushState = "active" | "pending" | "pushing" | "error";

/**
 * A Firecracker rootfs template. Created once from an OCI image and
 * boot-shared across many sandboxes. Use {@link MicroVM.createTemplate} to
 * register one, then pass its {@link Template.id} on subsequent sandbox
 * `create` calls (when the sandbox runtime is `firecracker`).
 */
export interface Template {
  id: string;
  image: string;
  status: TemplateStatus;
  rootfsSizeBytes?: number;
  /** Optional floor for the ext4 image size, in MiB. */
  minSizeMiB?: number;
  /** Last build-pipeline error, populated when `status` is `failed`. */
  lastError?: string;
  createdAt: string;
  updatedAt: string;
  /** First time the template reached `ready` / `ready_no_snapshot`. */
  readyAt?: string;
  snapshotSizeBytes?: number;
  /** Populated when `status` is `ready_no_snapshot` — why the snapshot phase failed. */
  snapshotError?: string;
  /** True when the template has a usable snapshot for fast-boot. */
  hasSnapshot: boolean;
  /** True when the template was built with a per-sandbox writable overlay placeholder. */
  hasOverlay: boolean;
  pushState?: TemplatePushState;
  /** Populated when `pushState` is `error` — the last push failure. */
  pushError?: string;
}

export interface CreateTemplateOptions {
  /** Optional explicit ID. Empty means the daemon generates one. Supplying an explicit ID lets retries be idempotent — a duplicate ID returns 409. */
  id?: string;
  /** skopeo-style image reference, e.g. `"docker://python:3.11"`. */
  image: string;
  /** Optional floor for the ext4 image size, in MiB. */
  minSizeMiB?: number;
}

/** Catalogue lifecycle for POST /v1/wasm-modules rows. */
export type WasmModuleStatus = "ready" | "failed";

/**
 * A WASM module catalogue entry. Resolved synchronously on the host and
 * referenced by `moduleRef` when creating `runtime: "wasm"` sandboxes.
 */
export interface WasmModule {
  id: string;
  moduleRef: string;
  status: WasmModuleStatus;
  moduleSizeBytes?: number;
  digest?: string;
  entrypoint?: string;
  hasWarm: boolean;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
  readyAt?: string;
}

export interface CreateWasmModuleOptions {
  /** Optional explicit ID. Empty means the daemon uses the module digest. */
  id?: string;
  /** Module reference resolved on this host (file path, URL, etc.). */
  moduleRef: string;
  /** WASI entry export; defaults to `_start` on the daemon. */
  entrypoint?: string;
}

/**
 * Upload a compiled core-wasip1 `.wasm` to the registry. The daemon validates
 * and forwards it under YOUR registry credentials — it never stores the bytes.
 * The returned {@link PushWasmModuleResult.moduleRef} is what you pass as
 * `moduleRef` on a later `create`.
 */
export interface PushWasmModuleOptions {
  /** Target repository path, e.g. `tenant/my-app`. */
  name: string;
  /** Image tag; defaults to `latest`. */
  tag?: string;
  /** The compiled core-wasip1 module bytes. */
  module: Uint8Array;
  /** Registry login (your AOCR username). */
  registryUsername?: string;
  /** Registry token (your AOCR PAT). Required. */
  registryToken: string;
}

export interface PushWasmModuleResult {
  /** The `oci://` ref to pass as `moduleRef` on create. */
  moduleRef: string;
  /** sha256 content digest of the uploaded module. */
  digest: string;
  /** Uploaded size in bytes. */
  sizeBytes: number;
}
