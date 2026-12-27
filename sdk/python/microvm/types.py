from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Literal, Optional, Tuple, TypedDict, Union

if TYPE_CHECKING:
    from .image import Image


MountType = Literal["s3", "nfs", "sshfs", "rclone"]


class RegistryAuth(TypedDict, total=False):
    server: str
    username: str
    password: str


class BuildImagePushOptions(TypedDict, total=False):
    """Per-request push directive for :meth:`MicroVM.build_image_with_push`.

    Credentials are forwarded to the daemon as a one-shot ``X-Registry-Auth``
    header on the underlying push call and are never persisted server-side.
    """

    registry: str  # required: e.g. "ghcr.io/my-org/my-image"
    tag: str       # optional: defaults to "latest" on the daemon
    server: str    # optional: serveraddress in X-Registry-Auth
    username: str  # required
    password: str  # required


@dataclass(frozen=True)
class BuildImageResult:
    image: str
    pushed: Optional[str] = None


@dataclass(frozen=True)
class CloneGeneration:
    """Clone-generation marker for a sandbox.

    ``generation`` changes every time the sandbox is resumed from a snapshot
    (i.e. it is a clone). A long-lived process running *inside* the sandbox can
    poll this and reseed its own userspace PRNGs when the token changes — two
    clones otherwise share the snapshot's frozen seed state. Read-only: the SDK
    cannot reseed an in-guest process from the client side. See the "Randomness
    in cloned sandboxes" docs page.
    """

    generation: str
    resumedAt: int = 0


class RegisterSnapshotOptions(TypedDict, total=False):
    name: str
    image: str
    dockerfileContent: str
    contextHashes: List[str]
    entrypoint: List[str]
    regionID: str
    cpu: float
    gpu: float
    memoryMB: int
    diskGB: int


class MountSpec(TypedDict, total=False):
    type: MountType
    target: str
    source: str
    options: Dict[str, str]
    credentials: Dict[str, str]
    readOnly: bool


class PlatformVolumeMount(TypedDict, total=False):
    # Named, operator-backed persistent volume to attach by name. The operator
    # configures the shared backend (S3/NFS); the caller supplies nothing else.
    name: str
    path: str
    readOnly: bool
    # Delete the volume (its files and its record) once the last sandbox
    # using it is deleted. Set when the volume is first made; a later
    # sandbox naming the same volume must pass the same value, or the create
    # fails with 409. Also accepted as delete_with_sandbox.
    deleteWithSandbox: bool


class MountSpecRedacted(TypedDict, total=False):
    type: MountType
    target: str
    source: str
    options: Dict[str, str]
    readOnly: bool
    hasCredentials: bool


class Lifecycle(TypedDict, total=False):
    # Durations are integer nanoseconds to match the API wire format.
    stopIfIdleFor: int
    destroyIfIdleFor: int
    stopAtAge: int
    destroyAtAge: int
    # serverless=True opts the sandbox into HTTP wake-on-request:
    # auto-stop when idle, resume on the next inbound HTTP request.
    # stopIfIdleFor must also be set explicitly — the server rejects
    # serverless=True without an idle window.
    serverless: bool
    # restartOnFailure=True starts the sandbox again when it crashes or runs
    # out of memory, waiting 5 s, then 10 s, 20 s and so on up to 5 minutes;
    # the wait goes back to 5 s after 10 minutes of running. Docker, gVisor
    # and containerd sandboxes only (others answer 400).
    restartOnFailure: bool
    # Delete the sandbox this long (integer nanoseconds) after its main
    # program ends; checked about once a minute. Not for WebAssembly or
    # V8-isolate sandboxes (400).
    destroyAfterExitFor: int
    # Delete the sandbox at this clock time: a timezone-aware datetime, or an
    # RFC 3339 string such as "2026-11-06T18:00:00Z" (a naive datetime is
    # taken as UTC). The server turns it into destroyAtAge, which is what
    # the sandbox shows; a past time is refused with a 400.
    destroyAt: Union[str, datetime.datetime]


UpdateLifecycleOptions = Lifecycle


FailoverPolicy = Literal["none", "recreate"]


class Failover(TypedDict, total=False):
    # "none" (default) returns 410 Gone after owner-node death. "recreate"
    # opts into best-effort cluster recreation from the replicated create spec.
    policy: FailoverPolicy


class PlacementRule(TypedDict, total=False):
    """Where a sandbox may run in a cluster.

    Every field you set must match the node's labels exactly. If no node
    matches, create fails with 409 ``placement_unsatisfiable``; it never
    falls back to another node.
    """
    # Run only on nodes in this zone (the node's SB_NODE_ZONE).
    zone: str
    # Run only on nodes that have all of these labels (SB_NODE_LABELS).
    labels: Dict[str, str]


GPUVendor = Literal["nvidia", "amd", "apple"]


class GPUOptions(TypedDict, total=False):
    """GPU resources to attach to a sandbox at creation time.

    Not compatible with runtime="gvisor" — the API returns an error if both
    gpus and runtime="gvisor" are set.

    vendor values:
    - "nvidia": NVIDIA GPUs via nvidia-container-runtime. Requires
      nvidia-container-toolkit on the host.
    - "amd": AMD GPUs via ROCm (/dev/kfd + /dev/dri). Requires ROCm
      drivers on the host.
    - "apple": Apple Silicon GPU via Docker Desktop's experimental Metal
      support. Only functional on macOS with Docker Desktop.
    """
    vendor: GPUVendor
    # Number of GPUs. -1 = all available. 0/omit = default (1).
    # Ignored for AMD (all AMD GPUs on the host are exposed).
    count: int
    # For NVIDIA: indices ("0", "1") or UUIDs ("GPU-abc123...").
    # For AMD and Apple: ignored.
    deviceIDs: List[str]


class CreateOptions(TypedDict, total=False):
    image: Union[str, "Image"]
    # Sent as the create's Idempotency-Key header, never in the body. A
    # create sent again with the same key and the same options returns the
    # sandbox the first one made instead of making a second; the same key
    # with different options raises a 422 MicroVMHTTPError whose code is
    # "idempotency_key_reused". Keys are scoped to the caller's account.
    # Unset, the SDK makes a random key for each create call and reuses it on
    # that call's automatic retries, so a retry after a timeout cannot make a
    # second sandbox. Set your own to make your own retries of the whole call
    # safe too, such as after your process restarts. idempotencyKey is
    # accepted too.
    idempotency_key: str
    # Optional name, unique among the caller's sandboxes (another account may
    # use the same name); a repeat create with a held name returns HTTP 409.
    # Names starting with "owner:" or shaped like a sandbox ID ("sb-" plus 16
    # hex) are rejected.
    name: str
    # Free-form key/value labels; filter on them with list(tags=...).
    tags: Dict[str, str]
    # cpu accepts fractional cores: 0.5 = half a core, 1.5 = one and a half.
    cpu: float
    memoryMB: int
    diskGB: int
    env: Dict[str, str]
    osUser: str
    networkBlockAll: bool
    # Egress policy. networkAllowOut takes CIDRs, hostnames, *.suffix wildcards
    # and host:port entries; alone the sandbox may reach ONLY these.
    # networkDenyOut takes CIDRs only; alone the sandbox may reach anything
    # EXCEPT these. Both together: allow wins, then deny, then allow by default
    # (a 0.0.0.0/0 deny makes it an allowlist). A full block is networkBlockAll.
    networkAllowOut: List[str]
    networkDenyOut: List[str]
    # Named egress profiles whose entries join networkAllowOut (see
    # put_egress_profile). A profile change reaches every sandbox using it.
    egressProfiles: List[str]
    # "learn" gives the sandbox open egress and records what it reaches, so
    # learned() can suggest an allow list. Trusted runs only. Omitted is
    # "enforce".
    networkEgressMode: str
    # Method and path rules that refine hosts the allow list already admits
    # (at most 32). An inspect rule makes the egress gateway terminate TLS on
    # 443 with the node's CA, which only a sandbox created with such a rule
    # trusts, so set inspect rules here rather than adding them later.
    networkEgressRules: List["EgressRule"]
    # Omitted or False: the sandbox is private at create (no public URL).
    # True: public from boot. The first expose_port makes a private sandbox
    # public whether the flag was omitted or False, because asking for a
    # public port is the opt-in.
    allowPublicTraffic: bool
    # Rewrite the upstream Host header on ingress to exposed HTTP ports to this
    # value so frameworks that validate Host (Vite, Django ALLOWED_HOSTS,
    # webpack-dev-server) accept the request. Empty/unset passes it through.
    # HTTP-only; TCP/TLS exposures ignore it.
    maskRequestHost: str
    # Caps on network bytes the sandbox may receive (in) / send (out) before
    # per-IP iptables block fires. 0 (default) means unlimited; both can be
    # raised or lifted at runtime via set_network_limits.
    networkBytesInLimit: int
    networkBytesOutLimit: int
    registry: RegistryAuth
    containerCommand: List[str]
    mounts: List[MountSpec]
    # Named, operator-backed persistent volumes to attach by name. Requires the
    # operator to have enabled platform volumes (else the create returns 412).
    platformVolumes: List[PlatformVolumeMount]
    lifecycle: Lifecycle
    failover: Failover
    # Limit which nodes may run the sandbox, by zone and node labels. Kept on
    # failover. No matching node gives a 409 placement_unsatisfiable error.
    placement: PlacementRule
    # Container runtime to use for this sandbox. Omit to inherit the host
    # default (SB_CONTAINER_RUNTIME). Use "gvisor" for runsc-backed isolation
    # when running untrusted workloads. "kata" is reserved and rejected by the
    # API today. Not compatible with gpus.
    runtime: Literal["docker", "gvisor", "kata", "firecracker", "firecracker-nitro", "wasm", "isolate"]
    # Survival class across daemon restarts. Omit for the runtime default.
    durability: Literal["ephemeral", "passivatable", "durable"]
    # WASM module / isolate bundle reference. When runtime is wasm or isolate,
    # may be used instead of image.
    module_ref: str
    # Isolate-group key for runtime=isolate. Server-authorized; when omitted
    # the group key falls back to the authenticated identity. Ignored by other
    # runtimes.
    tenant_id: str
    # Attach GPU resources to the sandbox. Omit for CPU-only workloads.
    # Not compatible with runtime="gvisor".
    gpus: GPUOptions
    # Operator-provided public hostnames to attach to this sandbox at create
    # time. Server-side cap: ``MaxCustomDomainsPerCreateRequest`` (5). Each
    # host is normalized + validated; the server lowercases for you.
    customDomains: List[str]
    # Firecracker template id (see create_template): boots from the
    # template's prepared rootfs instead of building one from the image.
    # Requires runtime="firecracker" and image; the template must be ready.
    # template_id is accepted too.
    templateId: str
    # A short-lived cloud identity token for the sandbox (AWS, GCP, Azure).
    # The role tag must be on your team's allow list (put_identity_role).
    identity: "IdentityOptions"
    # Run the sandbox only on a node whose host cannot read the sandbox's
    # memory (an AWS Nitro Enclave), or fail the create with
    # MicroVMConfidentialUnavailableError. The runtime becomes
    # "firecracker-nitro", the image must be named by its digest
    # (repo@sha256:...), and plain env is refused: put it in
    # confidential["env"], which the SDK seals. Before the first such
    # create the SDK checks that the server knows this option.
    confidential: "ConfidentialOptions"
    # Client-side only, never sent: the returned Sandbox deletes itself when
    # a with block around it ends (Sandbox.close). Off by default, so leaving
    # a block keeps the sandbox. destroyOnExit is accepted too.
    destroy_on_exit: bool


class ConfidentialOptions(TypedDict, total=False):
    """The ``confidential`` create option."""

    # The profile the guest must run: "sealed" or "open". Leave it out to
    # take any. A node runs one profile, set by its operator.
    profile: Literal["sealed", "open"]
    # The sandbox's env, sealed in this process to your env key: only the
    # measured guest opens it (it asks KMS), never the host or AerolVM.
    # Needs env_key, the "sealed" profile (the default with env) and an
    # image named by its digest: a string, not a fluent Image, which builds
    # to a tag. Each create call seals anew, so a second
    # call with your own idempotency_key gets "idempotency_key_reused": get
    # the sandbox instead. Sealing needs the optional cryptography
    # package: pip install "aerolvm-sdk[confidential]".
    env: Dict[str, str]
    # The env key's public key, as `aws kms get-public-key --query PublicKey
    # --output text` prints it (base64), or PEM, or DER bytes. Required with
    # env: the SDK seals only to the key you name here, and checks that the
    # server's key is the same one. envKey is accepted too.
    env_key: Union[str, bytes]


class SandboxConfidential(TypedDict, total=False):
    """A confidential sandbox's record, as ``get`` shows it."""

    # The profile its guest runs.
    profile: str
    # True when the create gave the guest a sealed env.
    sealed_env: bool
    # The sealed env's digest, "sha256:<hex>" of the box: what the guest
    # measures. The server keeps the digest, never the env.
    env_digest: str


class ConfidentialEnvKey(TypedDict):
    """The env key a sealed env is sealed to, as GET /v1/confidential names it."""

    # The KMS key's ARN.
    key_arn: str
    # Its public key: a P-256 SubjectPublicKeyInfo in DER, base64 as on the wire.
    public_key: str
    # The box format, "aerolvm-envbox/1".
    alg: str


class _ConfidentialInfoFields(TypedDict):
    # True when a create with ``confidential`` can be placed now.
    available: bool
    # The profiles a create can ask for now, sorted. Empty when none.
    profiles: List[str]
    # The caller's owner as a confidential guest measures it; a sealed env
    # is sealed for it. "" for an operator.
    owner: str


class ConfidentialInfo(_ConfidentialInfoFields, total=False):
    """The result of :meth:`MicroVM.confidential_info`."""

    # The env key, when a node that takes creates opens sealed env.
    env_key: ConfidentialEnvKey


class IdentityOptions(TypedDict, total=False):
    """A cloud identity for a sandbox. The server signs a one-hour token whose
    subject is your team and ``roleTag``, writes it to
    ``/run/aerolvm/identity/token`` inside the sandbox and refreshes it."""

    roleTag: str
    # The token's ``aud``; default "sts.amazonaws.com".
    audience: str
    # Also set AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE for the AWS SDKs.
    awsRoleArn: str
    # Set both to give the Azure SDKs AZURE_CLIENT_ID, AZURE_TENANT_ID and
    # AZURE_FEDERATED_TOKEN_FILE.
    azureClientId: str
    azureTenantId: str


class SandboxIdentity(TypedDict, total=False):
    """A sandbox's cloud identity as ``get`` shows it. Never the token."""

    roleTag: str
    audience: str
    # The token's ``sub``: what your cloud's trust policy matches.
    subject: str
    awsRoleArn: str
    azureClientId: str
    azureTenantId: str
    tokenFile: str
    # When the token now in the sandbox expires; absent until the first one.
    tokenExpiresAt: str
    lastError: str


class IdentityRole(TypedDict, total=False):
    """One role tag on a team's identity allow list."""

    tag: str
    # The least caller role that may create a sandbox with this tag:
    # "runner" or "admin".
    minRole: str
    team: str
    createdAt: str
    updatedAt: str


class IdentityRoleOptions(TypedDict, total=False):
    """The body of ``put_identity_role``."""

    minRole: str
    # The team whose list to change; omit for sandboxes the operator token
    # creates.
    team: str


class ListIdentityRolesOptions(TypedDict, total=False):
    team: str
    cursor: str
    limit: int


class IdentityRoleList(TypedDict, total=False):
    roles: List[IdentityRole]
    # Pass back as ``cursor`` for the next page; absent on the last one.
    nextCursor: str


class ResizeOptions(TypedDict, total=False):
    cpu: float
    memoryMB: int
    diskGB: int


class CreateSessionOptions(TypedDict, total=False):
    name: str
    argv: List[str]
    command: str
    workDir: str
    env: Dict[str, str]
    pty: bool
    cols: int
    rows: int


class ExecRequest(TypedDict, total=False):
    command: str
    # Run a program with these arguments instead of a shell command: spaces,
    # quotes, $ and ; reach it as written. Set command or argv, not both.
    argv: List[str]
    workDir: str
    env: Dict[str, str]
    timeoutSeconds: int
    # Keep only the first N bytes of stdout / stderr; the rest is dropped and
    # the command is not slowed down. Sandboxes whose agent predates the caps
    # raise MicroVMUnsupportedFeatureError instead of returning everything.
    maxStdoutBytes: int
    maxStderrBytes: int


class ExecResult(TypedDict):
    stdout: str
    stderr: str
    exitCode: int
    durationMS: int
    # True when the command ran past its timeout and the sandbox killed its
    # whole process group. Older sandbox agents never set it.
    timedOut: bool
    # True when the stream printed more than its cap (maxStdoutBytes /
    # maxStderrBytes, or the server's own limit) and was cut.
    stdoutTruncated: bool
    stderrTruncated: bool
    # The signal that ended the command, such as "SIGKILL"; "" when it
    # exited on its own. exitCode is -1 then; a shell would say 128 + the
    # signal's number (137 for SIGKILL).
    signal: str


class FileInfo(TypedDict, total=False):
    """One file, folder or symlink in a sandbox."""

    name: str
    # The full path in the sandbox.
    path: str
    isDir: bool
    # Bytes, 64-bit (no 2 GiB limit).
    size: int
    # Type and permission string, such as "-rw-r--r--".
    mode: str
    # Octal permission bits, such as "0644".
    permissions: str
    owner: str
    group: str
    # Last change time, RFC 3339 in UTC.
    modTime: str
    # Where a symlink points. Only on list_files entries: get_file_info
    # follows a symlink and describes what it names.
    symlinkTarget: str


class FileList(TypedDict):
    entries: List[FileInfo]
    # True when the listing reached its limit and stopped; more exist.
    truncated: bool


class FileMatch(TypedDict):
    file: str
    line: int
    content: str


ChunkCallback = Callable[[bytes], None]
ErrorCallback = Callable[[str], None]


class ExecStreamOptions(TypedDict, total=False):
    command: str
    # Same as ExecRequest.argv. Set command or argv, not both.
    argv: List[str]
    workdir: str
    env: Dict[str, str]
    tty: bool
    cols: int
    rows: int
    onStdout: ChunkCallback
    onStderr: ChunkCallback
    onError: ErrorCallback


class ExecExitInfo(TypedDict, total=False):
    code: int
    signal: str


@dataclass(frozen=True)
class FileEvent:
    """One change a file watch reports (:meth:`MicroVM.watch_files`).

    ``type`` is ``create``, ``write``, ``remove``, ``rename`` or ``chmod``, or
    ``overflow`` when events were lost: the kernel's queue filled up
    (``reason`` ``kernel_queue``), too many changes came at once
    (``event_buffer``), or a folder could not be watched (``watch_limit``,
    ``path`` names it). After an overflow, list the folder again to catch up.
    A rename shows as ``rename`` for the old name and ``create`` for the new
    one. ``path`` is absolute inside the sandbox.
    """

    type: str
    path: str = ""
    is_dir: bool = False
    reason: Optional[str] = None


FileEventCallback = Callable[[FileEvent], None]


@dataclass(frozen=True)
class CodeContext:
    """A code interpreter context (:meth:`MicroVM.create_code_context`): one
    interpreter process in the sandbox that keeps its variables, imports and
    working folder between runs. ``created_at`` is the server's timestamp,
    as sent. ``active`` is False after the interpreter stopped (a timeout
    killed it, or it crashed); its next run starts a fresh one, with the
    state lost."""

    id: str
    language: str = ""
    cwd: str = ""
    created_at: str = ""
    active: bool = False


# The order formats() lists a result's fields in; extra's keys follow.
_CODE_RESULT_FORMATS = ("text", "html", "markdown", "svg", "png", "jpeg", "pdf", "latex", "json", "javascript", "data")


@dataclass(frozen=True)
class CodeResult:
    """One rich result of a code run: the value of the last expression, a
    displayed object, a chart (``png``, base64) or a table (``html`` and
    ``data``). A field is None when the result has no such format.
    ``is_main_result`` marks the value of the run's last expression, the one
    :attr:`Execution.text` reads."""

    text: Optional[str] = None
    html: Optional[str] = None
    markdown: Optional[str] = None
    svg: Optional[str] = None
    png: Optional[str] = None
    jpeg: Optional[str] = None
    pdf: Optional[str] = None
    latex: Optional[str] = None
    json: Optional[Any] = None
    javascript: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    extra: Optional[Dict[str, Any]] = None
    is_main_result: bool = False

    def formats(self) -> List[str]:
        """The formats this result has, such as ``["text", "png"]``, then
        the keys of ``extra``."""
        present = [name for name in _CODE_RESULT_FORMATS if getattr(self, name) is not None]
        return present + sorted(self.extra or {})


@dataclass(frozen=True)
class ExecutionError:
    """The exception the user's code raised. A run that raises still ends
    normally: this is data on the :class:`Execution`, not an SDK error."""

    name: str = ""
    value: str = ""
    traceback: str = ""


@dataclass
class ExecutionLogs:
    """Everything the run printed, chunk by chunk, as it arrived."""

    stdout: List[str] = field(default_factory=list)
    stderr: List[str] = field(default_factory=list)


@dataclass
class Execution:
    """The outcome of :meth:`MicroVM.run_code`. ``execution_count`` is the
    context's run counter (None when the server sent none). ``interrupted``
    is True when the run was stopped by an interrupt."""

    results: List[CodeResult] = field(default_factory=list)
    logs: ExecutionLogs = field(default_factory=ExecutionLogs)
    error: Optional[ExecutionError] = None
    execution_count: Optional[int] = None
    interrupted: bool = False

    @property
    def text(self) -> Optional[str]:
        """The text of the main result (the last expression's value), or
        None when the run had none."""
        for result in self.results:
            if result.is_main_result:
                return result.text
        return None


CodeOutputCallback = Callable[[str], None]
CodeResultCallback = Callable[[CodeResult], None]
CodeErrorCallback = Callable[[ExecutionError], None]


SessionStatus = Literal["running", "exited", "killed", "failed"]


class Session(TypedDict, total=False):
    id: str
    name: str
    argv: List[str]
    workDir: str
    pty: bool
    status: SessionStatus
    exitCode: int
    exitSignal: str
    createdAt: str
    startedAt: str
    exitedAt: str
    recording: bool
    bytes: int
    attached: int


ExitCallback = Callable[[ExecExitInfo], None]


class SessionAttachOptions(TypedDict, total=False):
    onStdout: ChunkCallback
    onStderr: ChunkCallback
    onError: ErrorCallback
    onExit: ExitCallback
    cols: int
    rows: int


class ExposedPort(TypedDict, total=False):
    sandboxID: str
    port: int
    publicURL: str
    createdAt: str


# Per-domain lifecycle state surfaced through the API. Mirrors
# pkg/models/custom_domain.go::CustomDomainStatus on the server.
# - "pending_dns": row exists, Caddy has not yet asked for the hostname.
# - "issuing":     first ask hit, ACME flow started.
# - "ready":       cert in shared storage, serving connections.
# - "failed":      Caddy gave up on ACME for this host (see ``lastError``).
CustomDomainStatus = Literal["pending_dns", "issuing", "ready", "failed"]


class CustomDomain(TypedDict, total=False):
    """Per-hostname row returned by the custom-domains endpoints.

    Mirrors ``pkg/models.CustomDomain``. ``lastError`` is only present when
    ``status == "failed"``.
    """

    hostname: str
    status: CustomDomainStatus
    lastError: str
    createdAt: str
    updatedAt: str
    # Container port traffic to this hostname dials. 0 (or absent) means the
    # sandbox's toolbox port (the default). Set once at attach time.
    targetPort: int


class IngressTarget(TypedDict, total=False):
    """DNS target a custom hostname should point at to reach this daemon.

    Mirrors ``pkg/models.IngressTarget`` on the server. ``source`` is one of
    ``"hostname"``, ``"ips"``, ``"mixed"``, or ``"unknown"`` and describes
    the shape of the target (NOT how it was resolved):

    - ``"hostname"`` — ``hostname`` is set; DNS for custom domains is a
      CNAME to it.
    - ``"ips"`` — ``ips`` is populated; DNS is one A/AAAA per IP.
    - ``"mixed"`` — both fields populated (ingress nodes advertise a mix);
      callers should prefer hostname for subdomains and IPs at apex.
    - ``"unknown"`` — no usable target; callers should render an
      operator-must-configure-ingress error rather than fake records.
    """

    hostname: str
    ips: List[str]
    source: str


class DNSRecord(TypedDict, total=False):
    """Single DNS record the operator should create for a custom hostname.

    Mirrors ``pkg/models.DNSRecord`` on the server. ``notes`` is optional and
    only set when the server has additional human-readable guidance to attach
    (TTL recommendations, CNAME vs A choice rationale, etc.).

    ``type`` is one of ``CNAME``, ``A``, ``AAAA``, ``ANAME``, or ``ALIAS``. The
    last two appear only for an apex domain on a hostname ingress, as
    mutually-exclusive flattening alternatives to ``CNAME`` — add the one your
    DNS provider supports (see ``notes``).
    """

    hostname: str
    type: str
    name: str
    value: str
    notes: str


class CustomDomainDNSRecords(TypedDict, total=False):
    """Response shape of ``GET /sandboxes/{id}/custom-domains/dns``.

    Bundles the per-hostname records the operator needs to publish with the
    underlying :class:`IngressTarget` that all hostnames ultimately resolve
    to, so a caller can render a single instruction list without a follow-up
    call to :meth:`MicroVM.dns_target`.
    """

    records: List[DNSRecord]
    target: IngressTarget


class SandboxSnapshot(TypedDict, total=False):
    name: str
    image: str
    imageID: str
    sourceSandboxID: str
    createdAt: str
    entrypoint: List[str]
    regionID: str
    cpu: float
    gpu: float
    memoryMB: int
    diskGB: int


class SnapshotList(TypedDict, total=False):
    """One name-ordered page of snapshots from ``MicroVM.list_snapshots``."""

    snapshots: List[SandboxSnapshot]
    # True when more snapshots remain after this page.
    hasMore: bool
    # True when this page may be missing some of your snapshots. Most often a
    # cluster node that holds some of them did not answer: list again with
    # the same starting_after.
    partial: bool


# Wire protocol an exposure publishes through. "http" maps to the Caddy HTTP
# reverse proxy; "tcp" and "tls" map to caddy-l4 surfaces.
ExposeProtocol = Literal["http", "tcp", "tls"]
# Who can open a port's URL: "public" (anyone) or "token" (only a visitor
# with a sandbox token for that port; HTTP ports on a server with a domain).
ExposeVisibility = Literal["public", "token"]


@dataclass(frozen=True)
class ExposeResult:
    """Result of ``MicroVM.expose_port`` / ``Sandbox.expose_port``.

    ``host`` and ``host_port`` are populated only when ``protocol == "tcp"`` —
    they are what native protocol clients (psql, redis-cli, mysql, mongosh)
    need to dial. For ``"http"`` and ``"tls"`` exposures the dialable URL is
    in ``url`` and the host/port fields are ``None``.
    """

    protocol: ExposeProtocol
    url: str
    host: Optional[str] = None
    host_port: Optional[int] = None
    # "token" when the URL needs a sandbox token; None for a public port.
    visibility: Optional[str] = None


# Why a sandbox is in its current status. A stopped sandbox has one of the
# first eight (plus "program_exited" when its init ended with code 0); a
# started one may have "program_exited" (its main program ended and
# lifecycle.destroyAfterExitFor is counting), "failover" or "restarted".
# "format_conversion" is a sandbox a drain stopped to boot it again from
# its disks, so it can move to another node; it is started again at once.
StatusReason = Literal[
    "user_stop",
    "idle",
    "max_age",
    "out_of_memory",
    "disk_limit",
    "crashed",
    "reconcile",
    "format_conversion",
    "program_exited",
    "failover",
    "restarted",
]


class SandboxData(TypedDict, total=False):
    id: str
    # Name set at create time, unique per owner. Absent for unnamed sandboxes.
    name: str
    tags: Dict[str, str]
    image: str
    status: str
    publicURL: str
    containerID: str
    containerIP: str
    cpu: float
    memoryMB: int
    diskGB: int
    osUser: str
    env: Dict[str, str]
    networkBlockAll: bool
    # Hostname-egress state on get (container runtimes): "active", "held" or
    # "unavailable"; "unenforced" when the server's firewall is off and
    # nothing filters the sandbox. Absent otherwise.
    egressStatus: str
    # Egress profiles this sandbox references, and the generation of each
    # that is live on it.
    egressProfiles: List[str]
    egressProfilesApplied: List["EgressProfileRef"]
    # "learn" while the sandbox records its egress; absent otherwise.
    networkEgressMode: str
    # Method and path rules on the sandbox's egress; absent when it has none.
    networkEgressRules: List["EgressRule"]
    toolboxEnabled: bool
    sshPublicKey: str
    sshPrivateKey: str
    exposedPorts: List[ExposedPort]
    customDomains: List[CustomDomain]
    createdAt: str
    updatedAt: str
    lastActiveAt: str
    lastError: str
    # Why the sandbox is in its status; absent when a call simply created or
    # started it. exitCode is set for out_of_memory, crashed, program_exited
    # and restarted.
    statusReason: StatusReason
    exitCode: int
    containerCommand: List[str]
    lifecycle: Lifecycle
    failover: Failover
    # Container runtime this sandbox is running under. Empty string indicates
    # a pre-migration row that resolves to the host default at start time.
    runtime: Literal["", "docker", "gvisor", "kata", "firecracker", "firecracker-nitro", "wasm", "isolate"]
    # The hardware a VM runtime runs on: "kvm" for firecracker, "nitro" for
    # firecracker-nitro. Absent for runtimes that are not VMs.
    backend: str
    # How the create that made this sandbox started: "snapshot" (a
    # Firecracker VM the warm pool had already restored), "parked" (a
    # container, WASM worker or workerd host started ahead of time) or
    # "none" (nothing was waiting). Absent on sandboxes made before the
    # field, on a WASM sandbox moved to another node, and on a durable WASM
    # sandbox recreated after its node failed. A Firecracker sandbox moved
    # to another node keeps its value; a gVisor sandbox moved with its
    # memory reports how it was rebuilt.
    warm: Literal["snapshot", "parked", "none"]
    durability: Literal["ephemeral", "passivatable", "durable"]
    module_ref: str
    module_digest: str
    # Isolate-group key this sandbox was created under (runtime=isolate only).
    tenant_id: str
    # GPU configuration this sandbox was created with. Absent means no GPU.
    gpus: GPUOptions
    # The sandbox's cloud identity, when it was created with one.
    identity: SandboxIdentity
    # Set on a confidential sandbox: the profile its guest runs.
    confidential: SandboxConfidential


class NetworkUsage(TypedDict, total=False):
    sandboxID: str
    bytesIn: int
    bytesOut: int
    bytesInLimit: int
    bytesOutLimit: int
    quotaExceeded: bool
    quotaExceededAt: str
    # Absent until the netstats poller has produced at least one sample.
    lastSampledAt: str


class AuditEvent(TypedDict, total=False):
    """One record from a sandbox's audit log (``sandbox.audit()``).

    ``kind`` is ``"egress"`` for outbound connections and denials; a denial
    has ``result`` ``"failure"`` and the policy ``reason``
    (``"host_not_allowed"``, ``"sni_not_allowed"``, ...).
    """

    time: str
    kind: str
    result: str
    reason: str
    destination: str
    network: str
    actor: str
    ref: str
    eventID: str
    incarnationID: str
    dropped: int


class _AuditCoverageRequired(TypedDict):
    answered: List[str]
    missing: List[str]
    partial: bool


class AuditCoverage(_AuditCoverageRequired, total=False):
    # ``partial`` is true when the page may lack records. ``missing`` nodes
    # did not answer this time: ask again. ``removed`` nodes left the cluster
    # for good, so their records are only in the audit export, and ``hint``
    # says how to search it.
    removed: List[str]
    hint: str


class AuditPage(TypedDict, total=False):
    events: List[AuditEvent]
    coverage: AuditCoverage
    # Pass to ``audit({"cursor": ...})`` for the next page.
    nextCursor: str


class AuditOptions(TypedDict, total=False):
    kind: str
    limit: int
    cursor: str
    incarnationID: str
    # Only records by this caller: an id such as "system:lifecycle", or
    # "system:*" for everything the server did on its own.
    caller: str


class NetworkPolicyCheckOptions(TypedDict, total=False):
    """Would a sandbox created with these egress fields reach ``destination``?

    ``destination`` is "host", "host:port", "IP" or "IP:port"; a bare host is
    checked as the web ports.
    """

    networkBlockAll: bool
    networkAllowOut: List[str]
    networkDenyOut: List[str]
    destination: str


class NetworkPolicyCheckResult(TypedDict, total=False):
    allowed: bool
    # The entry that decided; "" when the default verdict did.
    matchedRule: str
    # "allow" or "deny": what happens to a destination no entry matches.
    defaultVerdict: str
    # The first allow entry outside this deployment's ceiling, if any.
    outsideCeiling: str


class EgressProfileRef(TypedDict):
    name: str
    generation: int


class TeamQuotaOptions(TypedDict, total=False):
    """A team quota's limits, the body of ``put_team_quota``. Leave a limit
    out (or 0) for no limit on it. At least one must be set."""

    # Most sandboxes the team may hold, running or stopped.
    maxSandboxes: int
    # Most CPU the team's sandboxes may ask for in total.
    maxCPU: float
    # Most memory, in MB, the team's sandboxes may ask for in total.
    maxMemoryMB: int


class TeamQuotaUsage(TypedDict):
    """What a team holds now: every sandbox not deleted, at its asked size."""

    sandboxes: int
    cpu: float
    memoryMB: int


class TeamQuota(TeamQuotaOptions, total=False):
    """A team's quota, and its usage when read back."""

    team: str
    generation: int
    createdAt: str
    updatedAt: str
    usage: TeamQuotaUsage


class EgressProfile(TypedDict, total=False):
    """A named allowlist sandboxes reference through ``egressProfiles``.
    Profiles belong to your account; ``generation`` goes up on every change."""

    name: str
    # Hostnames, *. wildcards, host:port entries and CIDRs (at most 512 hostnames).
    allowOut: List[str]
    description: str
    generation: int
    createdAt: str
    updatedAt: str


class EgressProfileOptions(TypedDict, total=False):
    """The body of ``put_egress_profile``: a full replace."""

    allowOut: List[str]
    description: str


class ListEgressProfilesOptions(TypedDict, total=False):
    cursor: str
    limit: int


class EgressProfileList(TypedDict, total=False):
    profiles: List[EgressProfile]
    # Pass back as ``cursor`` for the next page; absent on the last one.
    nextCursor: str


class WarmPoolServerStatus(TypedDict, total=False):
    nodeId: str
    ready: int
    target: int
    # Ready sandboxes still on an older image.
    outdated: int
    # The server's last report is too old to trust; the numbers are its last ones.
    stale: bool


class WarmPoolStatus(TypedDict):
    """Ready and target slots in total, and on each server that runs a warm pool."""

    ready: int
    target: int
    # Ready sandboxes still on an older image (a replace_as_used change in progress).
    outdated: int
    servers: List[WarmPoolServerStatus]


class WarmPool(TypedDict, total=False):
    """A warm-pool entry: how many ready sandboxes every server with a warm
    pool keeps for one image. The server's SB_DOCKER_POOL_* /
    SB_CONTAINERD_POOL_* settings stay the default for every other image.
    Admin only."""

    # The image, exactly as creates name it (python:3.12, ghcr.io/acme/agent:1).
    image: str
    # Warm slots each server keeps for this image; 0 turns warming off for it.
    depth: int
    # With maxDepth, each server sets its own target from recent demand,
    # never below minDepth and never above maxDepth.
    minDepth: int
    maxDepth: int
    # What happens to warm sandboxes when the image changes:
    # "replace_now" or "replace_as_used".
    onImageChange: str
    # Goes up by one on every change; the same put twice leaves it alone.
    generation: int
    createdAt: str
    updatedAt: str
    # How full the pools are. Set by get_warm_pool and list_warm_pools.
    status: WarmPoolStatus


class WarmPoolOptions(TypedDict, total=False):
    """The body of ``put_warm_pool``: a full replace. Set ``depth`` for a
    fixed size, or ``minDepth`` and ``maxDepth`` to follow demand, not both."""

    # Warm slots each server keeps for this image (0 to 128).
    depth: int
    # The fewest warm slots a server keeps when demand is low (0 lets it reach zero).
    minDepth: int
    # The most warm slots a server keeps when demand is high (1 to 128).
    maxDepth: int
    # When the image changes: "replace_now" (the default) swaps every waiting
    # sandbox at once; "replace_as_used" hands the old ones out first.
    onImageChange: str


class NetworkPolicyOptions(TypedDict, total=False):
    """A sandbox's whole egress policy, for ``set_network_policy``.

    It replaces the current policy: a key left out is cleared, so ``{}``
    means open egress. The grammar is the create one (hostnames, ``*.``
    wildcards, ``host:port`` and CIDRs in the allow list; CIDRs only in the
    deny list).
    """

    networkBlockAll: bool
    networkAllowOut: List[str]
    networkDenyOut: List[str]
    egressProfiles: List[str]
    networkEgressMode: str
    # Replaces the method and path rules. Adding an inspect rule to a
    # container sandbox created without one is refused with 409: recreate it
    # with the rule.
    networkEgressRules: List["EgressRule"]


class NetworkPolicy(TypedDict, total=False):
    networkBlockAll: bool
    networkAllowOut: List[str]
    networkDenyOut: List[str]
    egressProfiles: List[str]
    # "enforce" or "learn".
    networkEgressMode: str
    networkEgressRules: List["EgressRule"]
    # Hostname entries in force: inline plus every profile's (at most 1024).
    effectiveHostnameCount: int
    # "active", "held" or "unavailable" for hostname rules on a container;
    # "unenforced" when the server's firewall is off.
    egressStatus: str


class EgressRule(TypedDict, total=False):
    """One method, path or program rule. Rules refine a host the allow list
    already admits: a request to a ruled host passes when some rule for that
    host admits its program, method and path, and gets a 403 otherwise. A
    host no rule names keeps its allow-list decision."""

    # An exact name or "*." wildcard, without a port. Required.
    host: str
    # [80] by default, or [443] with inspect; only 80 and 443, except that a
    # rule with only binaries may name any port the allow list opens.
    ports: List[int]
    # Exact, upper case ("GET", "POST"); empty allows any.
    methods: List[str]
    # Path globs: "*" within one segment, "**" as a whole segment for any
    # number of them. Empty allows any path.
    paths: List[str]
    # Terminate TLS on 443 with the node's CA so the rule can see requests.
    # The request's Host must then equal the TLS server name.
    inspect: bool
    # Replace a header on the requests this rule allows with a secret from
    # the sandbox's own env, which the sandbox itself only sees as a
    # placeholder. Needs inspect.
    inject: "EgressInject"
    # Limit the rule to connections opened by these executables: clean
    # absolute paths inside the sandbox, at most 16. For an interpreter
    # (python, node, a shell) the script it runs counts too, so
    # "/usr/local/bin/pip" works. A rule with only binaries decides whole
    # connections, on any port the allow list opens. Runc sandboxes only
    # (docker and containerd); least privilege for trusted tooling, not a
    # security boundary.
    binaries: List[str]


class EgressInject(TypedDict):
    """A rule's credential injection. The sandbox's env holds
    ``aerolvm-placeholder:<KEY>`` in place of the value, and the egress
    gateway replaces ``header`` with the real value on each request the rule
    allows, so code in the sandbox never holds the secret."""

    # The header to replace, such as "Authorization". It is replaced, never
    # added to a body or URL. Headers that frame or route the request, such
    # as Host or Content-Length, can't be injected.
    header: str
    # "env:<KEY>": a key in the create's env, whose value is the whole header
    # value (for example "Bearer ghp_..."). Sent as secret_ref on the wire.
    # Rotating it means recreating the sandbox.
    secretRef: str


class NetworkLearnedEntry(TypedDict, total=False):
    host: str
    # Connection ports; empty when the name was only resolved.
    ports: List[int]
    firstSeen: str
    lastSeen: str
    hits: int


class NetworkLearned(TypedDict, total=False):
    """What a sandbox reached in learn mode, and the allow list that would
    have allowed it: ``suggestedAllowOut`` when it fits 64 hostnames,
    otherwise ``suggestedProfile`` (a body for ``put_egress_profile``)."""

    mode: str
    truncated: bool
    entries: List[NetworkLearnedEntry]
    cidrs: List[str]
    suggestedAllowOut: List[str]
    suggestedProfile: "EgressProfileOptions"


class SetNetworkLimitsOptions(TypedDict, total=False):
    # Omit a key to leave that direction unchanged. 0 means unlimited.
    networkBytesInLimit: int
    networkBytesOutLimit: int


class HealthStatus(TypedDict):
    status: str
    sandboxes: int
    docker: str
    caddy: str
    sshGateway: str
    version: str


class RetryConfig(TypedDict, total=False):
    maxRetries: int
    baseDelayMs: int
    maxDelayMs: int
    # Cap in milliseconds on the wait before re-sending a 429 or 503. The
    # client waits as long as the server's Retry-After header asks (seconds
    # or an HTTP date), never less than its own backoff, plus up to a fifth
    # more so clients told the same value spread out; a longer ask is cut to
    # this. A missing or malformed header uses the backoff. Defaults to
    # 30000; 0 ignores Retry-After.
    maxRetryAfterMs: int


class MicroVMConfig(TypedDict, total=False):
    apiUrl: str
    # The bearer every request carries: the operator PAT, an avm_ API token
    # or an OIDC ID token. Defaults to SB_PAT_TOKEN, then its alias
    # SB_API_TOKEN; when both are set, SB_PAT_TOKEN wins.
    patToken: str
    # The team requests act for, sent as the X-AerolVM-Team header on every
    # request. Defaults to SB_TEAM; with neither, no header is sent.
    team: str
    retry: RetryConfig
    # A PEM file of the certificate authorities to trust for https, used
    # instead of the system's list (a company proxy that inspects TLS).
    caFile: str
    # A client certificate: one PEM file with the certificate and key, or a
    # (cert_file, key_file) pair.
    clientCert: Union[str, Tuple[str, str]]
    # Extra headers for every request and WebSocket handshake. They cannot
    # replace Authorization, X-AerolVM-Team, Content-Type or Idempotency-Key.
    headers: Dict[str, str]


class WhoAmIPrincipal(TypedDict, total=False):
    """Who the caller is: ``kind`` ("operator", "token", "oidc", ...), a
    stable ``id`` ("operator", "tok_…") and a display ``name``."""

    kind: str
    id: str
    name: str


class WhoAmI(TypedDict, total=False):
    """The result of :meth:`MicroVM.whoami`: the caller's own identity."""

    principal: WhoAmIPrincipal
    # viewer, runner, auditor or admin.
    role: str
    # "*" for every team, a team name, or absent for a managed account.
    team: str
    # When the credential stops working (RFC 3339); absent if it never does.
    expiresAt: str
    # When the credential was made (RFC 3339): an API token's creation time.
    # Absent for other credentials, and from servers older than this field.
    createdAt: str


class APIToken(TypedDict):
    """One scoped API token as ``client.tokens.list()`` returns it. Never
    the secret."""

    # Public id (tok_…): what tokens.revoke takes and audit records name.
    id: str
    name: str
    role: str
    # A team name, or "*" for every team.
    team: str
    createdBy: str
    createdAt: str
    expiresAt: str
    # Expired tokens no longer work; they stay listed for 30 days.
    expired: bool


class CreatedAPIToken(APIToken):
    """The result of ``client.tokens.create()``: the token plus ``token``,
    the secret (avm_…), returned this once and never stored by the server."""

    token: str


class CreateAPITokenOptions(TypedDict, total=False):
    """The body of ``client.tokens.create()``. All four fields are required."""

    # 1 to 64 of A-Z a-z 0-9 . _ -, unique among the team's tokens.
    name: str
    # viewer, runner, auditor or admin.
    role: str
    # A team name, or "*" for every team. auditor and admin require "*".
    team: str
    # The lifetime: "90d", "720h" or any Go duration.
    expiresIn: str


class APITokenList(TypedDict):
    tokens: List[APIToken]


class RuntimeFeatures(TypedDict):
    """What a runtime can do. A warm pool is what the runtime can use; the
    operator decides whether one runs."""

    # The sandbox can be saved as a named image that new sandboxes start from.
    snapshots: bool
    # A stop keeps memory and running programs, and the next start resumes them.
    pause: bool
    # What a sandbox keeps when the cluster moves it to another node:
    # "memory" (running programs too), "disk" (files only) or "none".
    moves: str
    # How a create can start warm: "snapshot" (a VM restored from a memory
    # snapshot), "parked" (a sandbox started ahead of time) or "none".
    warmPool: str
    # Memory is sealed from the host. True on the firecracker-nitro row while
    # a node runs confidential guests.
    confidential: bool


class RuntimeLimits(TypedDict, total=False):
    """Fixed limits a runtime has whatever the operator sets. A limit the
    runtime does not have is left out."""

    # The least memory a create of this runtime may ask for, such as 256 for
    # "firecracker-nitro". A smaller memory_mb is refused.
    minMemoryMB: int
    # The most memory a checkpoint can restore. A bigger sandbox still runs,
    # but cannot come back from a passivation or a move.
    maxCheckpointMemoryMB: int


class RuntimeInfo(TypedDict, total=False):
    """One runtime as ``client.runtimes.list()`` returns it: a runtime name
    a create accepts, what it can do, and whether this deployment offers it
    now. ``name``, ``isolation``, ``features`` and ``available`` are always
    set; the other keys are left out when the server sends nothing."""

    # The name to pass as ``runtime`` on create: "docker", "gvisor",
    # "firecracker", "wasm", "isolate", ...
    name: str
    # What stands between the sandbox and the server: "container",
    # "user-space-kernel", "hardware-vm", "wasm" or "v8-isolate".
    isolation: str
    # The hardware a VM runtime runs on ("kvm"). Left out for runtimes that
    # are not VMs.
    backend: str
    features: RuntimeFeatures
    limits: RuntimeLimits
    # At least one node that can run sandboxes offers it now.
    available: bool
    # How many nodes offer it. The server sends it to fleet admins only;
    # other callers never see node names or counts.
    nodes: int
    # The free room on the nodes that offer it, one entry per node pool.
    # Fleet admins only, like ``nodes``; left out for everyone else.
    free: List["RuntimeFree"]


class RuntimeFree(TypedDict, total=False):
    """The free room, now, on the nodes that offer a runtime and share one
    node pool (fleet admins only). A node that offers several runtimes
    counts under each. ``nodes``, ``cpu`` and ``memoryMB`` are always set."""

    # The nodes' ``aerolvm.io/pool`` label; left out for nodes without one.
    pool: str
    # How many nodes this entry adds up.
    nodes: int
    # CPU and memory (MiB) their admitters would still admit.
    cpu: float
    memoryMB: int
    # Free Nitro sandbox vCPUs and Nitro VM pool memory (MiB), on
    # firecracker-nitro only, when the nodes report them.
    nitroVcpus: int
    nitroMemoryMB: int


class SandboxToken(TypedDict, total=False):
    """The result of ``sandbox.create_token()``: a signed token for one
    sandbox, to hand to a browser or an end user. The server keeps no copy,
    so ``token`` is shown only here. It stops working when it expires, when
    its sandbox is deleted, or when ``sandbox.revoke_tokens()`` is called."""

    # The token (avmst_…). Send it as the bearer credential.
    token: str
    # Public id (stk_…): what audit records name. Safe to log.
    tokenID: str
    sandboxID: str
    # Set for a public-port token; absent for a toolbox token.
    port: int
    pathPrefix: str
    methods: List[str]
    # RFC 3339 time the token stops working.
    expiresAt: str


class RevokeSandboxTokensResult(TypedDict):
    """The result of ``sandbox.revoke_tokens()``: every token issued for the
    sandbox before ``tokensNotBefore`` no longer works. A token made after
    the call works."""

    sandboxID: str
    # RFC 3339 time. Tokens issued before it are refused.
    tokensNotBefore: str


# Firecracker rootfs templates. The lifecycle mirrors the daemon's
# state machine; see plans/snapshot-clone-fast-boot.md for the
# transitions. A template is created once from an OCI image and
# boot-shared across many sandboxes; the SDK exposes CRUD + rebuild on
# the MicroVM client so application code can drive the pipeline.
TemplateStatus = Literal[
    "pending",
    "building_rootfs",
    "snapshotting",
    "ready",
    "ready_no_snapshot",
    "failed",
    "unhealthy",
]


TemplatePushState = Literal["active", "pending", "pushing", "error"]


class CreateTemplateOptions(TypedDict, total=False):
    # Optional explicit ID — supplying one lets retries be idempotent
    # (a duplicate ID returns 409). Omit to let the daemon generate.
    id: str
    image: str  # required: skopeo-style ref, e.g. "docker://python:3.11"
    minSizeMiB: int  # optional ext4 floor


class Template(TypedDict, total=False):
    id: str
    image: str
    status: TemplateStatus
    rootfsSizeBytes: int
    minSizeMiB: int
    lastError: str
    createdAt: str
    updatedAt: str
    readyAt: str
    snapshotSizeBytes: int
    snapshotError: str
    hasSnapshot: bool
    hasOverlay: bool
    pushState: TemplatePushState
    pushError: str


WasmModuleStatus = Literal["ready", "failed"]


class CreateWasmModuleOptions(TypedDict, total=False):
    id: str
    moduleRef: str  # required
    entrypoint: str


class WasmModule(TypedDict, total=False):
    id: str
    moduleRef: str
    status: WasmModuleStatus
    moduleSizeBytes: int
    digest: str
    entrypoint: str
    hasWarm: bool
    lastError: str
    createdAt: str
    updatedAt: str
    readyAt: str


class PushWasmModuleOptions(TypedDict, total=False):
    name: str  # required: target repo path, e.g. "tenant/my-app"
    tag: str  # defaults to "latest"
    module: bytes  # required: compiled core-wasip1 bytes
    registryUsername: str
    registryToken: str  # required: your registry PAT


class PushWasmModuleResult(TypedDict, total=False):
    moduleRef: str
    digest: str
    sizeBytes: int
