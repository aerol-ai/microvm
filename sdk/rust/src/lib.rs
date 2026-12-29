mod cells;
mod code_interpreter;
mod envbox;
mod files;
mod fleet;
mod image;
mod types;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use reqwest::blocking::Client as HttpClient;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use tokio::runtime::Builder;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WebSocketError, Message};

use cells::{CellHint, CellRoutes};

pub use code_interpreter::{
    CodeContext, CodeContextOptions, CodeResult, CodeResultCallback, CodeRunError, CodeRunHandle, Execution,
    ExecutionError, ExecutionErrorCallback, ExecutionLogs, RunCodeOptions, TextCallback,
};
pub use files::{
    CopyFileOptions, DeleteFileOptions, FileInfo, FileList, FileMatch, ListFilesOptions, MakeDirOptions,
    DownloadFileOptions, MoveFileOptions, UploadFileOptions, DEFAULT_LIST_LIMIT,
};
pub use envbox::SealedEnvError;
pub use fleet::SandboxGuard;
pub use image::Image;
pub use types::CreateSandboxResponse;
pub use types::{
    STATUS_REASON_CRASHED, STATUS_REASON_DISK_LIMIT, STATUS_REASON_FAILOVER,
    STATUS_REASON_FORMAT_CONVERSION, STATUS_REASON_IDLE, STATUS_REASON_MAX_AGE,
    STATUS_REASON_OUT_OF_MEMORY, STATUS_REASON_PROGRAM_EXITED, STATUS_REASON_RECONCILE,
    STATUS_REASON_RESTARTED, STATUS_REASON_USER_STOP,
};
use types::{CustomDomainListWire, ExposePortResponseWire, RuntimeListWire, WarmPoolListWire};
pub use types::{RuntimeFeatures, RuntimeFree, RuntimeInfo, RuntimeLimits};
pub use types::{ApiToken, ApiTokenList, CreateApiTokenOptions, CreatedApiToken, WhoAmI, WhoAmIPrincipal};
pub use types::{CreateSandboxTokenOptions, ExposeVisibility, RevokeSandboxTokensResult, SandboxToken};
pub use types::{
    AddCustomDomainOptions, AuditCoverage, AuditEvent, AuditOptions, AuditPage, BuildImageOptions,
    EgressInject, EgressProfile, EgressProfileList, EgressProfileOptions, EgressProfileRef, EgressRule,
    IdentityOptions, IdentityRole, IdentityRoleList, IdentityRoleOptions, ListIdentityRolesOptions,
    SandboxIdentity, ConfidentialEnvKey, ConfidentialInfo, ConfidentialOptions, SandboxConfidential,
    ListEgressProfilesOptions, ListSnapshotsOptions, SnapshotList, NetworkLearned, NetworkLearnedEntry,
    NetworkPolicy, NetworkPolicyCheckOptions, NetworkPolicyCheckResult, NetworkPolicyOptions,
    BuildImagePushOptions, BuildImageResult,
    CloneGeneration, ClientConfig, CreateOptions, CreateSessionOptions, CreateTemplateOptions,
    CreateSnapshotOptions, CreateWasmModuleOptions,
    CustomDomain,
    CustomDomainDnsRecords,
    CustomDomainStatus, DnsRecord, ExecExitInfo, ExecRequest, ExecResult, ExposeOptions, FileEvent,
    ExposePortInfo, ExposeProtocol, ExposeResult, ExposedPort, Failover, GPUOptions, GPUVendor, HealthStatus,
    IngressTarget, Lifecycle,
    MountSpec, MountSpecRedacted, MountType, NetworkUsage, PlacementRule, PlatformVolumeMount,
    TeamQuota, TeamQuotaOptions, TeamQuotaUsage,
    RegisterSnapshotOptions, RegistryAuth,
    ResizeOptions, RetryConfig, Sandbox as SandboxData, SandboxSnapshot, Session, SessionList,
    SessionStatus, SetNetworkLimitsOptions, Template, TemplatePushState, TemplateStatus,
    UpdateLifecycleOptions, WasmModule, WasmModuleStatus, PushWasmModuleOptions,
    PushWasmModuleResponse, WatchOptions,
};
pub use types::{WarmPool, WarmPoolOptions, WarmPoolServerStatus, WarmPoolStatus};

const DEFAULT_API_URL: &str = "http://127.0.0.1:21212";

/// The request header that selects which of a credential's teams a request
/// acts for. Keep in sync with `pkg/api.HeaderTeam` on the server.
pub const TEAM_HEADER: &str = "X-AerolVM-Team";

/// The header a sandbox create carries so the server can recognise a retry
/// of it. Keep in sync with `clustercreate.HeaderIdempotencyKey` on the
/// server.
pub const IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";

/// The header a 421 names the cell that holds the sandbox in, when several
/// AerolVM installs form a federation. The client re-sends the request
/// there and remembers the cell for the sandbox. Keep in sync with
/// `models.CellEndpointHeader` on the server.
pub const CELL_ENDPOINT_HEADER: &str = "X-Aerolvm-Cell-Endpoint";

/// A fresh create key: 128 random bits as 32 lowercase hex characters.
fn new_idempotency_key() -> String {
    format!("{:032x}", rand::random::<u128>())
}

const STREAM_PREFIX_STDOUT: u8 = 0x01;
const STREAM_PREFIX_STDERR: u8 = 0x02;

pub type StreamCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>;
pub type ErrorCallback = Arc<dyn Fn(String) + Send + Sync + 'static>;
pub type ExitCallback = Arc<dyn Fn(ExecExitInfo) + Send + Sync + 'static>;

#[derive(Default)]
pub struct ExecStreamOptions {
    pub command: String,
    /// Run a program with these arguments instead of `command`, with no
    /// shell parsing. Set `command` or `argv`, not both. A sandbox whose
    /// agent predates argv returns `Error::UnsupportedFeature` before the
    /// stream opens.
    pub argv: Option<Vec<String>>,
    pub workdir: Option<String>,
    pub env: Option<std::collections::HashMap<String, String>>,
    pub tty: bool,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub on_stdout: Option<StreamCallback>,
    pub on_stderr: Option<StreamCallback>,
    pub on_error: Option<ErrorCallback>,
}

#[derive(Default)]
pub struct SessionAttachOptions {
    pub on_stdout: Option<StreamCallback>,
    pub on_stderr: Option<StreamCallback>,
    pub on_exit: Option<ExitCallback>,
    pub on_error: Option<ErrorCallback>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

/// Every failure a [`Client`] call can return.
///
/// It is `#[non_exhaustive]`: a later SDK may add a variant without a
/// breaking release, so a `match` on it needs a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Reqwest(reqwest::Error),
    MissingToken,
    /// The server, or a proxy in front of it, answered with an HTTP error
    /// status. [`ApiError`] carries the status, the server's stable error
    /// code and its `Retry-After`.
    Api(ApiError),
    /// A failure the SDK client found itself rather than an HTTP error
    /// response: a missing or invalid argument, a server that lacks a
    /// feature (Image builds, name lookup), an incomplete cluster list, or a
    /// WebSocket handshake or stream failure. Before 0.8.0 these were
    /// `Error::Api(String)`.
    Client(String),
    /// The sandbox's agent (toolboxd) is older than an option the call
    /// needs. An older agent would silently ignore the option (an overwrite
    /// guard, an output cap), so the SDK refuses instead of sending it.
    UnsupportedFeature(UnsupportedFeatureError),
    /// A code run ([`Client::run_code`]) that did not end normally: the
    /// server's run timeout fired ([`CodeRunError::is_timeout`]), the server
    /// refused or ended the run, or the connection dropped. It carries what
    /// the run produced before that.
    CodeRun(CodeRunError),
    /// A create asked for `confidential`, but the option did not reach a
    /// server that knows it. Upgrade sandboxd first. See
    /// [`ConfidentialUnsupportedError`].
    ConfidentialUnsupported(ConfidentialUnsupportedError),
    /// A create with a sealed env ([`ConfidentialOptions::env`]) that the
    /// SDK would not seal, so it sent no create. See [`SealedEnvError`].
    SealedEnv(SealedEnvError),
    WebSocket(WebSocketError),
    Http(http::Error),
    SerdeJson(serde_json::Error),
    ChannelClosed,
    Runtime(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Reqwest(err) => write!(f, "HTTP error: {}", err),
            Error::MissingToken => write!(
                f,
                "PAT token is required. Set SB_PAT_TOKEN or SB_API_TOKEN, or pass pat_token."
            ),
            Error::Api(err) => write!(f, "API error: {}", err),
            // The text these errors had as Error::Api(String) before 0.8.0.
            Error::Client(message) => write!(f, "API error: {}", message),
            Error::UnsupportedFeature(err) => write!(f, "{}", err),
            Error::CodeRun(err) => write!(f, "{}", err),
            Error::ConfidentialUnsupported(err) => write!(f, "{}", err),
            Error::SealedEnv(err) => write!(f, "{}", err),
            Error::WebSocket(err) => write!(f, "WebSocket error: {}", err),
            Error::Http(err) => write!(f, "HTTP request build error: {}", err),
            Error::SerdeJson(err) => write!(f, "JSON error: {}", err),
            Error::ChannelClosed => write!(f, "stream control channel is closed"),
            Error::Runtime(err) => write!(f, "runtime error: {}", err),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The [`ApiError`] behind this error when the server answered with an
    /// HTTP error status, or `None` for any other failure.
    pub fn api_error(&self) -> Option<&ApiError> {
        match self {
            Error::Api(err) => Some(err),
            _ => None,
        }
    }

    /// The server answered 404. See [`ApiError::is_not_found`].
    pub fn is_not_found(&self) -> bool {
        self.api_error().is_some_and(ApiError::is_not_found)
    }

    /// The server answered 409. See [`ApiError::is_conflict`].
    pub fn is_conflict(&self) -> bool {
        self.api_error().is_some_and(ApiError::is_conflict)
    }

    /// The server answered 503. See [`ApiError::is_capacity`].
    pub fn is_capacity(&self) -> bool {
        self.api_error().is_some_and(ApiError::is_capacity)
    }

    /// No node can run this confidential create now. See
    /// [`ApiError::is_confidential_unavailable`].
    pub fn is_confidential_unavailable(&self) -> bool {
        self.api_error().is_some_and(ApiError::is_confidential_unavailable)
    }

    /// The call timed out: the server answered 408 or 504
    /// ([`ApiError::is_timeout`]), the HTTP client itself gave up waiting
    /// (a connect or request timeout), or a code run hit its timeout
    /// ([`CodeRunError::is_timeout`]).
    pub fn is_timeout(&self) -> bool {
        match self {
            Error::Api(err) => err.is_timeout(),
            Error::Reqwest(err) => err.is_timeout(),
            Error::CodeRun(err) => err.is_timeout(),
            _ => false,
        }
    }

    /// The server answered 401 or 403. See [`ApiError::is_auth`].
    pub fn is_auth(&self) -> bool {
        self.api_error().is_some_and(ApiError::is_auth)
    }
}

/// The sandbox and the features its agent did not list on `/version`,
/// returned as [`Error::UnsupportedFeature`]. Restart the sandbox, or
/// re-create its Firecracker template, to get the current agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedFeatureError {
    sandbox_id: String,
    features: Vec<String>,
    agent_version: String,
    runtime: String,
}

impl UnsupportedFeatureError {
    /// The sandbox whose agent is too old.
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// The features the agent did not list.
    pub fn features(&self) -> &[String] {
        &self.features
    }

    /// The agent's version, empty when it did not say.
    pub fn agent_version(&self) -> &str {
        &self.agent_version
    }

    /// Set (for example `"wasm"`) when the sandbox's runtime cannot offer
    /// the features at all; a restart does not help there.
    pub fn runtime(&self) -> &str {
        &self.runtime
    }
}

impl fmt::Display for UnsupportedFeatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.runtime.is_empty() {
            let runtime = match self.runtime.as_str() {
                "wasm" => "WebAssembly",
                "isolate" => "V8 isolate",
                other => other,
            };
            return write!(
                f,
                "sandbox {} is a {} sandbox, which does not support {}",
                self.sandbox_id,
                runtime,
                self.features.join(", ")
            );
        }
        let agent = if self.agent_version.is_empty() {
            "an older toolboxd".to_string()
        } else {
            format!("toolboxd {}", self.agent_version)
        };
        write!(
            f,
            "sandbox {} runs {}, which does not support {}; restart the sandbox, or re-create its Firecracker template, to get the current agent",
            self.sandbox_id,
            agent,
            self.features.join(", ")
        )
    }
}

impl std::error::Error for UnsupportedFeatureError {}

/// Returned as [`Error::ConfidentialUnsupported`]: a create asked for
/// `confidential`, but the option did not reach a server that knows it.
///
/// Either the server has no `GET /v1/confidential`, so it would drop the
/// option and make an ordinary sandbox; then the SDK does not send the
/// create. Or the create came back as an ordinary sandbox: behind a load
/// balancer the check can reach an upgraded server while the create
/// reaches an older one. Then [`sandbox_id`](Self::sandbox_id) names that
/// sandbox. The SDK deletes it when the create used a key the SDK made;
/// when the delete fails, [`delete_error`](Self::delete_error) says why,
/// and you should delete it yourself. Under your own
/// [`CreateOptions::idempotency_key`] the SDK leaves it alone, since an
/// earlier call may have made it: check it, and delete it if it should not
/// run.
#[derive(Debug, Default)]
pub struct ConfidentialUnsupportedError {
    sandbox_id: String,
    reason: String,
    delete_error: Option<Box<Error>>,
    /// The create used the caller's own idempotency key, so the sandbox
    /// was left alone.
    kept: bool,
}

impl ConfidentialUnsupportedError {
    /// The sandbox a create made without `confidential`, or empty when the
    /// create was not sent.
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Why deleting that sandbox failed, or `None` when it was deleted,
    /// was left alone under your own idempotency key, or no sandbox was
    /// made.
    pub fn delete_error(&self) -> Option<&Error> {
        self.delete_error.as_deref()
    }
}

impl fmt::Display for ConfidentialUnsupportedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "this server does not support confidential sandboxes; upgrade sandboxd before you ask for one"
        )?;
        if self.sandbox_id.is_empty() {
            return Ok(());
        }
        write!(
            f,
            ": sandbox {} {}: a server or node on the way does not know the option. ",
            self.sandbox_id, self.reason
        )?;
        if self.kept {
            return write!(
                f,
                "It was not deleted: this create used your own idempotency key, so an earlier call may have made it; check it, and delete it if it should not run."
            );
        }
        match &self.delete_error {
            None => write!(f, "It was deleted."),
            Some(err) => write!(f, "Deleting it failed ({}); delete it yourself.", err),
        }
    }
}

impl std::error::Error for ConfidentialUnsupportedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.delete_error.as_deref().map(|err| err as &(dyn std::error::Error + 'static))
    }
}

/// An HTTP error response from the AerolVM server, returned as
/// [`Error::Api`].
///
/// Branch on [`ApiError::code`], not on the message: the code is a stable
/// identifier such as `"idempotency_key_reused"` or `"overloaded"`, the
/// message is wording for a person. It displays as
/// `"<status>: <message>"`, the same text `Error::Api(String)` carried for
/// these errors before 0.8.0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    status: reqwest::StatusCode,
    code: Option<String>,
    message: String,
    retry_after: Option<Duration>,
}

impl ApiError {
    /// Reads an error response: the server's `{"error": ..., "code": ...}`
    /// body, or, for any other body (a proxy's error page), the body text as
    /// the message with no code.
    fn from_response(status: reqwest::StatusCode, retry_after: Option<&str>, body: &str) -> Self {
        let mut message = body.to_string();
        let mut code = None;
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            if let Some(error) = value.get("error").and_then(|entry| entry.as_str()) {
                message = error.to_string();
                code = value
                    .get("code")
                    .and_then(|entry| entry.as_str())
                    .filter(|entry| !entry.is_empty())
                    .map(String::from);
            }
        }
        ApiError {
            status,
            code,
            message,
            retry_after: retry_after.and_then(|value| parse_retry_after(value, SystemTime::now())),
        }
    }

    /// The HTTP status of the final attempt, such as 422 or 503.
    pub fn status(&self) -> u16 {
        self.status.as_u16()
    }

    /// The server's stable error code, or `None` when the response has
    /// none: many errors are only ever shown to a person, and a proxy's
    /// error page has no code.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// The server's message, or the response body when it was not the
    /// server's JSON error.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// How long the response's `Retry-After` header asked the caller to
    /// wait, or `None` without a usable header.
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    // The predicates below name the common statuses, so a caller can branch
    // on the case it handles instead of comparing numbers. They are methods,
    // not new `Error` variants, so existing `Error::Api(_)` arms keep
    // matching every HTTP error.

    /// HTTP 404: the sandbox, file, snapshot or other thing the call named
    /// does not exist (or is not yours).
    pub fn is_not_found(&self) -> bool {
        self.status() == 404
    }

    /// HTTP 409: the call clashes with what is there now, such as a sandbox
    /// name you already use.
    pub fn is_conflict(&self) -> bool {
        self.status() == 409
    }

    /// HTTP 503: the server has no room for the call right now or is
    /// shedding load. The client has already retried it.
    pub fn is_capacity(&self) -> bool {
        self.status() == 503
    }

    /// HTTP 409 with code `"confidential_unavailable"`: a create with
    /// `confidential` that no node can run now. None runs confidential
    /// sandboxes, or none runs the profile asked for; the message says
    /// which. [`ApiError::is_conflict`] is true for it too.
    pub fn is_confidential_unavailable(&self) -> bool {
        self.status() == 409 && self.code() == Some("confidential_unavailable")
    }

    /// HTTP 408 or 504: the server, or a proxy in front of it, gave up
    /// waiting.
    pub fn is_timeout(&self) -> bool {
        matches!(self.status(), 408 | 504)
    }

    /// HTTP 401 (the token is missing, wrong or expired) or 403 (the token
    /// may not do this).
    pub fn is_auth(&self) -> bool {
        matches!(self.status(), 401 | 403)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<reqwest::Error> for Error {
    fn from(err: reqwest::Error) -> Self {
        Error::Reqwest(err)
    }
}

impl From<WebSocketError> for Error {
    fn from(err: WebSocketError) -> Self {
        Error::WebSocket(err)
    }
}

impl From<http::Error> for Error {
    fn from(err: http::Error) -> Self {
        Error::Http(err)
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::SerdeJson(err)
    }
}

impl From<SealedEnvError> for Error {
    fn from(err: SealedEnvError) -> Self {
        Error::SealedEnv(err)
    }
}

/// Wire version of the sandbox daemon API the [`Client`] speaks.
///
/// Today only [`ApiVersion::V1`] exists. The Rust SDK package version and the
/// API wire version evolve independently — bumping the SDK does not move the
/// wire version. When v2 lands, a new variant is added here without removing
/// `V1`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ApiVersion {
    V1,
}

impl ApiVersion {
    /// URL prefix for routes at this version. Mirrors the constants exposed
    /// by `pkg/api/v1/dto.go::PathPrefix` on the server.
    pub fn path_prefix(self) -> &'static str {
        match self {
            ApiVersion::V1 => api_v1::PATH_PREFIX,
        }
    }
}

impl Default for ApiVersion {
    fn default() -> Self {
        ApiVersion::V1
    }
}

/// v1 wire constants. Mirrors `microvm/_internal/api/v1/paths.py` in the
/// Python SDK and `sdk/go/internal/apiclient/v1/paths.go` in the Go SDK.
mod api_v1 {
    pub const PATH_PREFIX: &str = "/v1";
}

/// The bearer a client sends: the explicit value, else `SB_PAT_TOKEN`, else
/// its alias `SB_API_TOKEN`. A blank value counts as unset. `SB_PAT_TOKEN`
/// wins over the alias so a setup that already exports it keeps its token.
fn resolve_token(explicit: Option<String>, env: impl Fn(&str) -> Option<String>) -> Option<String> {
    let set = |value: &String| !value.trim().is_empty();
    explicit
        .filter(set)
        .or_else(|| env("SB_PAT_TOKEN").filter(set))
        .or_else(|| env("SB_API_TOKEN").filter(set))
}

/// The team a client sends in [`TEAM_HEADER`]: the explicit value, else
/// `SB_TEAM`, trimmed; `None` (no header) when both are blank.
fn resolve_team(explicit: Option<String>, env: impl Fn(&str) -> Option<String>) -> Option<String> {
    let trimmed = |value: String| Some(value.trim().to_string()).filter(|v| !v.is_empty());
    explicit
        .and_then(trimmed)
        .or_else(|| env("SB_TEAM").and_then(trimmed))
}

/// Adds the client's credential and team selection to a request. Every HTTP
/// call goes through it, so a client built with a team never sends a
/// request that acts for another one.
trait Authorize {
    fn authorize(self, client: &Client) -> Self;
}

impl Authorize for reqwest::blocking::RequestBuilder {
    fn authorize(self, client: &Client) -> Self {
        let builder = self.bearer_auth(&client.pat_token);
        match &client.team {
            Some(team) => builder.header(TEAM_HEADER, team),
            None => builder,
        }
    }
}

/// The WebSocket handshake for `ws_url`, carrying the same credential and
/// team header as every HTTP request.
fn websocket_request(
    ws_url: String,
    pat_token: &str,
    team: Option<&str>,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, Error> {
    let mut request = ws_url.into_client_request().map_err(Error::WebSocket)?;
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", pat_token))
            .map_err(|err| Error::Client(format!("invalid auth header: {}", err)))?,
    );
    if let Some(team) = team {
        request.headers_mut().insert(
            TEAM_HEADER,
            http::HeaderValue::from_str(team)
                .map_err(|err| Error::Client(format!("invalid {} header: {}", TEAM_HEADER, err)))?,
        );
    }
    Ok(request)
}

type WsStream = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// What a WebSocket call takes from its [`Client`] to the thread that runs
/// it, so the handshake is routed to the sandbox's cell like an HTTP call.
struct WsDial {
    api_url: String,
    api_version: ApiVersion,
    pat_token: String,
    team: Option<String>,
    cells: Arc<CellRoutes>,
}

impl WsDial {
    /// Opens the WebSocket at `path`, following a 421 that names another
    /// cell once as [`Client::send_routed`] does. The handshake carries no
    /// body, so it can always be sent again. `refused` turns the server's
    /// refusal into the call's error.
    async fn connect(&self, path: &str, refused: impl FnOnce(WebSocketError) -> Error) -> Result<WsStream, Error> {
        let sandbox = cells::sandbox_of(path, self.api_version.path_prefix());
        let mut cell = sandbox.as_deref().and_then(|id| self.cells.get(id));
        let mut followed = false;
        loop {
            let base = cell.as_deref().unwrap_or(&self.api_url);
            let request = websocket_request(websocket_url(base, path)?, &self.pat_token, self.team.as_deref())?;
            let err = match connect_async(request).await {
                Ok((stream, _)) => return Ok(stream),
                Err(err) => err,
            };
            if let (Some(id), WebSocketError::Http(response)) = (sandbox.as_deref(), &err) {
                match cells::cell_hint(response.status(), response.headers(), &self.api_url) {
                    // No chains: a second cell redirect is the caller's error.
                    CellHint::Follow(next) if !followed => {
                        self.cells.remember(id, &next);
                        followed = true;
                        cell = Some(next);
                        continue;
                    }
                    CellHint::None if response.status() == http::StatusCode::NOT_FOUND => {
                        if let Some(cell) = cell.as_deref() {
                            self.cells.forget(id, cell);
                        }
                    }
                    _ => {}
                }
            }
            return Err(refused(err));
        }
    }
}

/// Scoped API tokens (`avm_…`) for services and CI, reached through
/// [`Client::tokens`]. Creating and revoking needs an admin credential;
/// listing needs an auditor or an admin.
pub struct Tokens<'a> {
    client: &'a Client,
}

impl Tokens<'_> {
    fn path(&self, suffix: &str) -> String {
        format!("{}/tokens{}", self.client.version_prefix(), suffix)
    }

    /// Mints a token. The result's `token` is the secret, returned this once
    /// and never again. A 409 means the name is taken, possibly by an
    /// earlier attempt whose reply was lost; that secret cannot be
    /// recovered, so revoke the token and create it again.
    pub fn create(&self, opts: CreateApiTokenOptions) -> Result<CreatedApiToken, Error> {
        self.client
            .do_json::<CreateApiTokenOptions, CreatedApiToken>(Method::POST, &self.path(""), Some(&opts))
    }

    /// Lists every token, expired ones included (`expired` is true) until
    /// the server removes them 30 days after expiry. Never a secret.
    pub fn list(&self) -> Result<ApiTokenList, Error> {
        self.client.do_json::<(), ApiTokenList>(Method::GET, &self.path(""), None)
    }

    /// Revokes a token by id (`tok_…`). Revoking one that is already gone
    /// succeeds, so a retried revoke is safe.
    pub fn revoke(&self, id: &str) -> Result<(), Error> {
        let id = id.trim();
        if id.is_empty() {
            return Err(Error::Client("token id is required".to_string()));
        }
        let path = self.path(&format!("/{}", urlencoding::encode(id)));
        self.client.do_json::<(), ()>(Method::DELETE, &path, None)
    }
}

/// The runtimes this server offers, reached through [`Client::runtimes`].
/// A read: any credential that may read sandboxes may list them.
pub struct Runtimes<'a> {
    client: &'a Client,
}

impl Runtimes<'_> {
    /// Lists every runtime a create accepts: its isolation, what it can do,
    /// and whether this server offers it now (`available`). Pick one whose
    /// `available` is true and pass its `name` as `runtime` on create.
    /// Safe to retry: it only reads.
    pub fn list(&self) -> Result<Vec<RuntimeInfo>, Error> {
        let wire = self.client.do_json::<(), RuntimeListWire>(
            Method::GET,
            &format!("{}/runtimes", self.client.version_prefix()),
            None,
        )?;
        Ok(wire.runtimes)
    }
}

/// Bounds only the TCP/TLS connect, which no legitimate call needs long for.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// `HttpClient::new()` caps every request at 30 s in total, which fails any
/// exec, build or upload that legitimately runs longer, so production passes
/// `None` (no total cap) and leaves ending long calls to the server's own
/// limits, such as exec `timeout_seconds`. The argument exists so a test can
/// prove the value reaches reqwest rather than its 30 s default.
fn build_http_client(total_timeout: Option<Duration>) -> Result<HttpClient, Error> {
    HttpClient::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(total_timeout)
        .build()
        .map_err(Error::Reqwest)
}

/// Which failures [`Client::send_json`] answers by sending the request again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetryPolicy {
    /// The daemon designs these endpoints for retry under duplicates, so any
    /// transport error and the routing/overload statuses re-send.
    Idempotent,
    /// Re-sending repeats the work (exec runs the user's command again), so
    /// only re-send what provably did none: a connection that never opened,
    /// or a 429/503 the server refused up front. A timeout, reset or 502/504
    /// can arrive after the command started, so it goes to the caller.
    UnsentOnly,
}

impl RetryPolicy {
    fn retries_status(self, status: reqwest::StatusCode) -> bool {
        use reqwest::StatusCode as S;
        match self {
            // 421: misdirected (connection coalescing or a stale route); the
            // server closed the connection, so the retry reconnects.
            RetryPolicy::Idempotent => [
                S::MISDIRECTED_REQUEST,
                S::TOO_MANY_REQUESTS,
                S::BAD_GATEWAY,
                S::SERVICE_UNAVAILABLE,
                S::GATEWAY_TIMEOUT,
            ]
            .contains(&status),
            RetryPolicy::UnsentOnly => {
                [S::TOO_MANY_REQUESTS, S::SERVICE_UNAVAILABLE].contains(&status)
            }
        }
    }

    fn retries_error(self, err: &reqwest::Error) -> bool {
        match self {
            RetryPolicy::Idempotent => err.is_request() || err.is_connect() || err.is_timeout(),
            // is_connect covers refused, DNS failure and connect timeout, all
            // of which fail before a byte of the request is written.
            RetryPolicy::UnsentOnly => err.is_connect(),
        }
    }
}

/// Default cap on one retry's wait for the server's `Retry-After`. An
/// overloaded node asks for about a second, so the cap only bites on a long
/// ask (maintenance, a misconfigured proxy), which should not hold a call for
/// minutes per retry.
const DEFAULT_MAX_RETRY_AFTER_MS: u64 = 30_000;

/// Longer delta-seconds values are clamped: no cap is that long anyway.
const MAX_RETRY_AFTER_SECS: u64 = 1_000_000_000;

/// The response's `Retry-After` when the status is one the server paces
/// clients with: 429 (this caller is over its share) and 503 (the node is
/// shedding load). A 421, 502 or 504 comes from a routing or proxy hop, so
/// a `Retry-After` on it is not the server's and the backoff applies.
fn retry_after_hint(response: &reqwest::blocking::Response) -> Option<String> {
    use reqwest::StatusCode as S;
    if ![S::TOO_MANY_REQUESTS, S::SERVICE_UNAVAILABLE].contains(&response.status()) {
        return None;
    }
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(String::from)
}

/// Reads a `Retry-After` value in either form RFC 9110 allows:
/// delta-seconds (`"120"`) or an HTTP date in IMF-fixdate form (`"Sun, 06
/// Nov 1994 08:49:37 GMT"`, the form servers send). A date already past is
/// a zero wait; `None` for a malformed value.
fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // All digits, so parse fails only on overflow: absurdly long.
        let secs = value.parse::<u64>().unwrap_or(u64::MAX).min(MAX_RETRY_AFTER_SECS);
        return Some(Duration::from_secs(secs));
    }
    let when = parse_imf_fixdate(value)?;
    Some(when.duration_since(now).unwrap_or(Duration::ZERO))
}

fn parse_imf_fixdate(value: &str) -> Option<SystemTime> {
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Byte offsets below are only char boundaries for ASCII.
    let b = value.as_bytes();
    if !value.is_ascii()
        || b.len() != 29
        || &b[3..5] != b", "
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || &b[25..] != b" GMT"
        || !WEEKDAYS.contains(&&value[0..3])
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let text = &value[range];
        if text.bytes().all(|c| c.is_ascii_digit()) {
            text.parse().ok()
        } else {
            None
        }
    };
    let month = MONTHS.iter().position(|m| *m == &value[8..11])? as i64 + 1;
    let (day, year) = (number(5..7)?, number(12..16)?);
    let (hour, minute, second) = (number(17..19)?, number(20..22)?, number(23..25)?);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
    // days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    // A date before 1970 is long past: a zero wait.
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or(0)))
}

/// Turns the server's `Retry-After` into a wait. It never retries sooner
/// than the server asked (nor sooner than the client's own backoff), and
/// adds up to a fifth on top so clients told the same value spread out.
/// `limit` is a hard ceiling: when the server asks for at least that long,
/// the client is early anyway, so the spread goes below the limit instead.
fn wait_for_hint(hint: Duration, backoff: Duration, limit: Duration, r: f64) -> Duration {
    let target = hint.max(backoff);
    if target >= limit {
        return limit - limit.mul_f64(0.2 * r);
    }
    let upper = (target + target / 5).min(limit);
    target + (upper - target).mul_f64(r)
}

#[derive(Clone, Debug)]
pub struct Client {
    api_url: String,
    pat_token: String,
    team: Option<String>,
    api_version: ApiVersion,
    inner: HttpClient,
    retry_config: RetryConfig,
    /// Each sandbox's agent feature list from `/version`
    /// ([`Client::require_toolbox_features`]). A miss refreshes it, because
    /// a restart can bring a newer agent. Clones share it.
    toolbox_features: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    /// The cell each sandbox lives in, learned from 421 answers
    /// ([`CELL_ENDPOINT_HEADER`]). Clones share it.
    cells: Arc<CellRoutes>,
    /// The server said yes to `GET /v1/confidential` once. Only a yes is
    /// kept, so an upgraded server is asked again. Clones share it.
    confidential_supported: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
pub struct Sandbox {
    pub client: Client,
    pub data: SandboxData,
    pub ssh_private_key: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SandboxPage {
    pub sandboxes: Vec<Sandbox>,
    /// Opaque token to pass to the next call; `None` marks the final page.
    pub next_page_token: Option<String>,
}

pub struct ExecStreamHandle {
    control_tx: UnboundedSender<ControlMessage>,
    done_rx: mpsc::Receiver<Result<ExecExitInfo, Error>>,
}

pub struct SessionAttachHandle {
    control_tx: UnboundedSender<ControlMessage>,
    done_rx: mpsc::Receiver<Result<ExecExitInfo, Error>>,
}

/// A running file watch, from [`Client::watch_files`]. Dropping it stops
/// the watch, so keep it for as long as you want events.
pub struct FileWatchHandle {
    stop_tx: UnboundedSender<()>,
    done_rx: mpsc::Receiver<Result<(), Error>>,
}

/// The feature name an agent too old to watch files is reported with.
const FILE_WATCH_FEATURE: &str = "files.watch";

#[derive(serde::Deserialize)]
struct FileWatchServerFrame {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<FileEvent>,
    #[serde(default)]
    reason: Option<String>,
}

enum ControlMessage {
    Binary(Vec<u8>),
    Text(String),
}

#[derive(Serialize)]
struct ExecStreamStartRequest {
    command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workdir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<std::collections::HashMap<String, String>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    tty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cols: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rows: Option<u16>,
}

#[derive(serde::Deserialize)]
struct ExecStreamServerMessage {
    #[serde(rename = "type")]
    kind: String,
    code: Option<i32>,
    signal: Option<String>,
    message: Option<String>,
}

#[derive(Serialize)]
struct SessionSignalRequest {
    signal: String,
}

#[derive(Serialize)]
struct SessionResizeRequest {
    cols: u16,
    rows: u16,
}

impl ExecStreamHandle {
    pub fn write(&self, data: &[u8]) -> Result<(), Error> {
        self.control_tx
            .send(ControlMessage::Binary(data.to_vec()))
            .map_err(|_| Error::ChannelClosed)
    }

    pub fn write_string(&self, data: &str) -> Result<(), Error> {
        self.write(data.as_bytes())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), Error> {
        self.send_text(
            serde_json::json!({ "type": "resize", "cols": cols, "rows": rows }).to_string(),
        )
    }

    pub fn signal(&self, name: &str) -> Result<(), Error> {
        self.send_text(serde_json::json!({ "type": "signal", "signal": name }).to_string())
    }

    pub fn close(&self) -> Result<(), Error> {
        self.send_text(serde_json::json!({ "type": "close" }).to_string())
    }

    pub fn wait(self) -> Result<ExecExitInfo, Error> {
        self.done_rx.recv().map_err(|_| Error::ChannelClosed)?
    }

    fn send_text(&self, payload: String) -> Result<(), Error> {
        self.control_tx
            .send(ControlMessage::Text(payload))
            .map_err(|_| Error::ChannelClosed)
    }
}

impl SessionAttachHandle {
    pub fn write(&self, data: &[u8]) -> Result<(), Error> {
        self.control_tx
            .send(ControlMessage::Binary(data.to_vec()))
            .map_err(|_| Error::ChannelClosed)
    }

    pub fn write_string(&self, data: &str) -> Result<(), Error> {
        self.write(data.as_bytes())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), Error> {
        self.send_text(
            serde_json::json!({ "type": "resize", "cols": cols, "rows": rows }).to_string(),
        )
    }

    pub fn signal(&self, name: &str) -> Result<(), Error> {
        self.send_text(serde_json::json!({ "type": "signal", "signal": name }).to_string())
    }

    pub fn close(&self) -> Result<(), Error> {
        self.send_text(serde_json::json!({ "type": "close" }).to_string())
    }

    pub fn wait(self) -> Result<ExecExitInfo, Error> {
        self.done_rx.recv().map_err(|_| Error::ChannelClosed)?
    }

    fn send_text(&self, payload: String) -> Result<(), Error> {
        self.control_tx
            .send(ControlMessage::Text(payload))
            .map_err(|_| Error::ChannelClosed)
    }
}

impl FileWatchHandle {
    /// Stops the watch. Calling it again, or after the watch ended, does
    /// nothing.
    pub fn stop(&self) {
        // The stream task is gone once the watch ended; nothing to stop.
        let _ = self.stop_tx.send(());
    }

    /// Blocks until the watch ends. It returns `Ok(())` after [`stop`], and
    /// an [`Error::Client`] carrying the reason when the sandbox ended the
    /// watch (the folder was removed or moved) or the connection dropped.
    ///
    /// [`stop`]: FileWatchHandle::stop
    pub fn wait(self) -> Result<(), Error> {
        // Held until the end: dropping the sender stops the watch.
        let FileWatchHandle { stop_tx, done_rx } = self;
        let result = done_rx.recv().map_err(|_| Error::ChannelClosed)?;
        drop(stop_tx);
        result
    }
}

impl Sandbox {
    fn new(client: Client, data: SandboxData) -> Self {
        Sandbox {
            client,
            data,
            ssh_private_key: None,
        }
    }

    fn new_with_ssh_private_key(
        client: Client,
        data: SandboxData,
        ssh_private_key: Option<String>,
    ) -> Self {
        Sandbox {
            client,
            data,
            ssh_private_key,
        }
    }

    pub fn refresh(&mut self) -> Result<&Self, Error> {
        let updated = self.client.get(&self.data.id)?;
        self.data = updated.data;
        Ok(self)
    }

    /// Runs a command and waits for it to exit. See [`Client::exec`] for why a
    /// failure after the request was sent is returned instead of retried.
    pub fn exec(&self, request: impl Into<ExecRequest>) -> Result<ExecResult, Error> {
        self.client.exec(&self.data.id, request.into())
    }

    /// Read this sandbox's clone-generation token (changes on
    /// resume-from-snapshot). Read-only; does not reseed in-guest PRNGs.
    pub fn clone_generation(&self) -> Result<CloneGeneration, Error> {
        self.client.clone_generation(&self.data.id)
    }

    pub fn exec_stream(&self, options: ExecStreamOptions) -> Result<ExecStreamHandle, Error> {
        self.client.exec_stream(&self.data.id, options)
    }

    /// Watches a folder in this sandbox. See [`Client::watch_files`].
    pub fn watch_files(
        &self,
        path: &str,
        options: WatchOptions,
        on_event: impl FnMut(FileEvent) + Send + 'static,
    ) -> Result<FileWatchHandle, Error> {
        self.client.watch_files(&self.data.id, path, options, on_event)
    }

    pub fn create_session(&self, options: CreateSessionOptions) -> Result<Session, Error> {
        self.client.create_session(&self.data.id, options)
    }

    pub fn list_sessions(&self) -> Result<Vec<Session>, Error> {
        self.client.list_sessions(&self.data.id)
    }

    pub fn get_session(&self, session_id: &str) -> Result<Session, Error> {
        self.client.get_session(&self.data.id, session_id)
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), Error> {
        self.client.delete_session(&self.data.id, session_id)
    }

    pub fn signal_session(&self, session_id: &str, signal: &str) -> Result<(), Error> {
        self.client
            .signal_session(&self.data.id, session_id, signal)
    }

    pub fn resize_session(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), Error> {
        self.client
            .resize_session(&self.data.id, session_id, cols, rows)
    }

    pub fn session_log(&self, session_id: &str) -> Result<Vec<u8>, Error> {
        self.client.session_log(&self.data.id, session_id)
    }

    pub fn session_recording(&self, session_id: &str) -> Result<Vec<u8>, Error> {
        self.client.session_recording(&self.data.id, session_id)
    }

    pub fn attach_session(
        &self,
        session_id: &str,
        options: SessionAttachOptions,
    ) -> Result<SessionAttachHandle, Error> {
        self.client
            .attach_session(&self.data.id, session_id, options)
    }

    pub fn upload_file(&self, target_path: &str, data: Vec<u8>) -> Result<(), Error> {
        self.client.upload_file(&self.data.id, target_path, data)
    }

    /// Upload with write options: append, create-only, atomic replace and a
    /// file mode. See [`UploadFileOptions`].
    pub fn upload_file_with_options(&self, target_path: &str, data: Vec<u8>, options: UploadFileOptions) -> Result<(), Error> {
        self.client.upload_file_with_options(&self.data.id, target_path, data, options)
    }

    pub fn download_file(&self, target_path: &str) -> Result<Vec<u8>, Error> {
        self.client.download_file(&self.data.id, target_path)
    }

    /// Read a file with a size limit. See [`DownloadFileOptions`].
    pub fn download_file_with_options(&self, target_path: &str, options: DownloadFileOptions) -> Result<Vec<u8>, Error> {
        self.client.download_file_with_options(&self.data.id, target_path, options)
    }

    /// Stream a file into `dest`. See [`Client::download_file_to`].
    pub fn download_file_to(&self, target_path: &str, dest: &mut impl std::io::Write, options: DownloadFileOptions) -> Result<u64, Error> {
        self.client.download_file_to(&self.data.id, target_path, dest, options)
    }

    /// Upload from a reader, sent once. See [`Client::upload_file_from`].
    pub fn upload_file_from(
        &self,
        target_path: &str,
        reader: impl std::io::Read + Send + 'static,
        options: UploadFileOptions,
    ) -> Result<(), Error> {
        self.client.upload_file_from(&self.data.id, target_path, reader, options)
    }

    /// Publish a sandbox container port. Pass [`ExposeOptions::default()`] (or
    /// [`ExposeOptions::http()`]) for the historical HTTP routing, or
    /// [`ExposeOptions::tcp()`] / [`ExposeOptions::tls()`] for the caddy-l4
    /// surfaces. The returned [`ExposeResult`] is a discriminated enum —
    /// pattern-match on it to read the variant-specific fields.
    pub fn expose_port(&self, port: u16, options: ExposeOptions) -> Result<ExposeResult, Error> {
        self.client.expose_port(&self.data.id, port, options)
    }

    /// Like [`Sandbox::expose_port`], but returns every field the server
    /// reports, including the port's visibility. See [`ExposePortInfo`].
    pub fn expose_port_info(
        &self,
        port: u16,
        options: ExposeOptions,
    ) -> Result<ExposePortInfo, Error> {
        self.client.expose_port_info(&self.data.id, port, options)
    }

    pub fn unexpose_port(&self, port: u16) -> Result<(), Error> {
        self.client.unexpose_port(&self.data.id, port)
    }

    /// Issue a signed token for this sandbox only, to hand to a browser or
    /// an end user. Each call makes a new token; the server keeps no copy.
    pub fn create_token(&self, options: CreateSandboxTokenOptions) -> Result<SandboxToken, Error> {
        self.client.create_sandbox_token(&self.data.id, options)
    }

    /// Make every token issued for this sandbox so far stop working,
    /// toolbox and port tokens alike. A token made after the call works.
    /// Safe to call again.
    pub fn revoke_tokens(&self) -> Result<RevokeSandboxTokensResult, Error> {
        self.client.revoke_sandbox_tokens(&self.data.id)
    }

    /// Attach a custom hostname to this sandbox. Returns the post-add list
    /// of bindings (sorted by hostname). Idempotent: calling with an
    /// already-registered hostname returns the existing list — but re-adding
    /// with a different `port` returns 409 (detach first).
    pub fn add_custom_domain(
        &self,
        hostname: &str,
        options: Option<AddCustomDomainOptions>,
    ) -> Result<Vec<CustomDomain>, Error> {
        self.client
            .add_custom_domain(&self.data.id, hostname, options)
    }

    /// List all custom hostnames currently bound to this sandbox.
    pub fn list_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        self.client.list_custom_domains(&self.data.id)
    }

    /// Detach a custom hostname from this sandbox. Idempotent: 204 on success
    /// regardless of whether the hostname was registered.
    pub fn remove_custom_domain(&self, hostname: &str) -> Result<(), Error> {
        self.client.remove_custom_domain(&self.data.id, hostname)
    }

    /// Fetch the ready-to-paste DNS records for every custom hostname
    /// attached to this sandbox, along with the underlying [`IngressTarget`]
    /// they resolve to. Returns an empty `records` list when no domains are
    /// attached; the `target` is populated either way so callers can render
    /// instructions before the first attach.
    pub fn custom_domain_dns(&self) -> Result<CustomDomainDnsRecords, Error> {
        self.client.custom_domain_dns(&self.data.id)
    }

    pub fn start(&mut self) -> Result<&Self, Error> {
        let updated = self.client.start(&self.data.id)?;
        self.data = updated.data;
        Ok(self)
    }

    pub fn stop(&mut self) -> Result<&Self, Error> {
        let updated = self.client.stop(&self.data.id)?;
        self.data = updated.data;
        Ok(self)
    }

    pub fn create_snapshot(&self, name: &str) -> Result<SandboxSnapshot, Error> {
        self.client.create_snapshot(&self.data.id, name)
    }

    /// `create_snapshot` with options, such as `allow_pause`.
    pub fn create_snapshot_with_options(
        &self,
        name: &str,
        opts: &CreateSnapshotOptions,
    ) -> Result<SandboxSnapshot, Error> {
        self.client.create_snapshot_with_options(&self.data.id, name, opts)
    }

    pub fn destroy(self) -> Result<(), Error> {
        self.client.destroy(&self.data.id)
    }

    pub fn resize(&mut self, options: ResizeOptions) -> Result<&Self, Error> {
        let updated = self.client.resize(&self.data.id, options)?;
        self.data = updated.data;
        Ok(self)
    }

    pub fn update_lifecycle(&mut self, lifecycle: Lifecycle) -> Result<&Self, Error> {
        let updated = self.client.update_lifecycle(&self.data.id, lifecycle)?;
        self.data = updated.data;
        Ok(self)
    }

    pub fn get_network_usage(&self) -> Result<NetworkUsage, Error> {
        self.client.get_network_usage(&self.data.id)
    }

    pub fn set_network_limits(&self, opts: SetNetworkLimitsOptions) -> Result<NetworkUsage, Error> {
        self.client.set_network_limits(&self.data.id, opts)
    }

    /// Replaces this sandbox's egress policy while it runs (see
    /// [`Client::set_network_policy`]) and updates its policy fields.
    pub fn set_network_policy(&mut self, opts: NetworkPolicyOptions) -> Result<NetworkPolicy, Error> {
        let policy = self.client.set_network_policy(&self.data.id, opts)?;
        self.data.network_block_all = policy.network_block_all;
        self.data.egress_status = policy.egress_status.clone();
        self.data.egress_profiles = if policy.egress_profiles.is_empty() {
            None
        } else {
            Some(policy.egress_profiles.clone())
        };
        self.data.network_egress_mode = if policy.network_egress_mode == "learn" {
            Some("learn".to_string())
        } else {
            None
        };
        self.data.network_egress_rules = if policy.network_egress_rules.is_empty() {
            None
        } else {
            Some(policy.network_egress_rules.clone())
        };
        Ok(policy)
    }

    /// Reads what this sandbox reached in learn mode. A recording stays
    /// readable after a switch to enforce, until the sandbox is destroyed.
    pub fn learned(&self) -> Result<NetworkLearned, Error> {
        self.client.get_network_learned(&self.data.id)
    }

    /// Reads one page of this sandbox's audit log: outbound connections and
    /// egress denials (kind "egress") and secret reads.
    pub fn audit(&self, opts: AuditOptions) -> Result<AuditPage, Error> {
        self.client.get_audit(&self.data.id, opts)
    }
}

impl Client {
    pub fn new(api_url: Option<&str>, pat_token: Option<&str>) -> Result<Self, Error> {
        Self::with_api_version(api_url, pat_token, ApiVersion::default())
    }

    /// Construct a client pinned to a specific wire version. Use this if you
    /// need to test against a non-default version explicitly; otherwise
    /// [`Client::new`] picks the SDK's default ("v1" today).
    pub fn with_api_version(
        api_url: Option<&str>,
        pat_token: Option<&str>,
        api_version: ApiVersion,
    ) -> Result<Self, Error> {
        Self::with_config(ClientConfig {
            api_url: api_url.map(String::from),
            pat_token: pat_token.map(String::from),
            retry: None,
            team: None,
        }, api_version)
    }

    pub fn with_config(
        config: ClientConfig,
        api_version: ApiVersion,
    ) -> Result<Self, Error> {
        let env = |name: &str| std::env::var(name).ok();
        let pat_token = resolve_token(config.pat_token, env).ok_or(Error::MissingToken)?;
        let team = resolve_team(config.team, env);
        let api_url = config.api_url
            .filter(|value| !value.trim().is_empty())
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .or_else(|| {
                std::env::var("SB_API_URL")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .map(|value| value.trim().trim_end_matches('/').to_string())
            })
            .unwrap_or_else(|| DEFAULT_API_URL.to_string());

        Ok(Client {
            api_url,
            pat_token,
            team,
            api_version,
            inner: build_http_client(None)?,
            retry_config: config.retry.unwrap_or_default(),
            toolbox_features: Arc::default(),
            cells: Arc::default(),
            confidential_supported: Arc::default(),
        })
    }

    /// URL prefix for the active wire version (e.g. `"/v1"`).
    fn version_prefix(&self) -> &'static str {
        self.api_version.path_prefix()
    }

    /// Creates a sandbox. The request carries an `Idempotency-Key`: the
    /// caller's [`CreateOptions::idempotency_key`], or a random one made for
    /// this call. Either way it is sent unchanged on each of the call's
    /// automatic retries, so a create retried after a timeout gets back the
    /// sandbox the first attempt made instead of making a second one.
    ///
    /// With [`ConfidentialOptions::env`], the env is sealed here, in this
    /// process, to the customer's env key, and only the sandbox's measured
    /// guest can open it; the request carries the sealed box, never the
    /// values. Each call seals anew (see that field for what this means
    /// for your own idempotency key). Any refusal the SDK can see first is
    /// an [`Error::SealedEnv`], before anything is sent.
    pub fn create(&self, mut opts: CreateOptions) -> Result<Sandbox, Error> {
        let sealing = envbox::Sealing::check(&opts)?;
        let own_key = opts.idempotency_key.as_deref().map(str::trim).filter(|key| !key.is_empty());
        // Only a key made here is this call's alone; see
        // check_confidential_sandbox.
        let minted = own_key.is_none();
        let key = own_key.map(String::from).unwrap_or_else(new_idempotency_key);
        let path = format!("{}/sandboxes", self.version_prefix());
        let headers = [(IDEMPOTENCY_KEY_HEADER, key.as_str())];
        let mut sealed = None;
        let (raw, _) = match &sealing {
            Some(sealing) => {
                let (body, sealed_box) = self.seal_confidential_create(&mut opts, sealing)?;
                sealed = Some(sealed_box);
                // Sealed once, before the retry loop: each retry sends these
                // same bytes, as the Idempotency-Key needs. Sealing again
                // would make other bytes, which the server refuses.
                self.send_with_retry::<CreateSandboxResponse>(
                    Method::POST,
                    &path,
                    RetryPolicy::Idempotent,
                    &headers,
                    None,
                    |builder| {
                        builder
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .body(body.clone())
                    },
                )?
            }
            None => {
                if opts.confidential.is_some() {
                    self.prepare_confidential_create(&mut opts)?;
                }
                self.send_json_with_headers::<CreateOptions, CreateSandboxResponse>(
                    Method::POST,
                    &path,
                    Some(&opts),
                    RetryPolicy::Idempotent,
                    &headers,
                )?
            }
        };
        if let Some(asked) = &opts.confidential {
            self.check_confidential_sandbox(asked, &raw.sandbox, sealed.as_deref(), minted)?;
        }
        Ok(Sandbox::new_with_ssh_private_key(
            self.clone(),
            raw.sandbox,
            raw.ssh_private_key,
        ))
    }

    /// Runs after a confidential create returns. Behind a load balancer,
    /// the check before it can reach an upgraded server while the create
    /// reaches an older one that drops the option and makes an ordinary
    /// sandbox. Only the client can see that: the sandbox comes back
    /// without `confidential`, or with another profile than the one asked
    /// for. Then the create fails with [`Error::ConfidentialUnsupported`]
    /// naming the sandbox. `sealed` is the box a create with a sealed env
    /// sent: a sandbox that dropped it would start without its env, and one
    /// with another digest holds another box.
    ///
    /// The sandbox is deleted (best effort) only when this call made it,
    /// which the client knows only when it made the Idempotency-Key itself
    /// (`minted`): a random key no other call holds, so the sandbox under
    /// it is this call's. The answer does not say whether the server
    /// created or replayed it. Under the caller's own key the sandbox may
    /// be one an earlier call made, so it is left alone and the error says
    /// to check it.
    fn check_confidential_sandbox(
        &self,
        asked: &ConfidentialOptions,
        sandbox: &SandboxData,
        sealed: Option<&[u8]>,
        minted: bool,
    ) -> Result<(), Error> {
        let want = asked.profile.as_deref().unwrap_or("").trim().to_lowercase();
        let reason = match &sandbox.confidential {
            None => "came back without confidential".to_string(),
            Some(got) if !want.is_empty() && got.profile.trim().to_lowercase() != want => {
                format!("came back with profile {:?}, not {:?}", got.profile, want)
            }
            Some(got) if sealed.is_some() && !got.sealed_env => "came back without its sealed env".to_string(),
            // A server that keeps the box always names its digest.
            Some(got) if sealed.is_some() && got.env_digest.is_empty() => {
                "came back without its sealed env's digest".to_string()
            }
            Some(got) if sealed.is_some_and(|sealed| got.env_digest != envbox::digest(sealed)) => {
                "came back with another sealed env".to_string()
            }
            Some(_) => return Ok(()),
        };
        let delete_error = match minted.then(|| self.destroy(&sandbox.id)) {
            None | Some(Ok(())) => None,
            // A 404 means it is gone already, which is what the delete is for.
            Some(Err(err)) if err.is_not_found() => None,
            Some(Err(err)) => Some(Box::new(err)),
        };
        Err(Error::ConfidentialUnsupported(ConfidentialUnsupportedError {
            sandbox_id: sandbox.id.clone(),
            reason,
            delete_error,
            kept: !minted,
        }))
    }

    /// Runs before a create with `confidential`. The first time, it asks
    /// the server whether it knows the option: an older server ignores
    /// unknown fields, so it would make an ordinary sandbox. A 404 stops the
    /// create with [`Error::ConfidentialUnsupported`]; any other failure is
    /// returned as it is. It also names the runtime when the caller did
    /// not, so a node that drops the option still gets a create it can only
    /// run on firecracker-nitro.
    fn prepare_confidential_create(&self, opts: &mut CreateOptions) -> Result<(), Error> {
        if !self.confidential_supported.load(Ordering::Acquire) {
            match self.confidential_info() {
                Ok(_) => self.confidential_supported.store(true, Ordering::Release),
                Err(err) if err.is_not_found() => {
                    return Err(Error::ConfidentialUnsupported(ConfidentialUnsupportedError::default()))
                }
                Err(err) => return Err(err),
            }
        }
        if opts.runtime.as_deref().map_or(true, str::is_empty) {
            opts.runtime = Some("firecracker-nitro".to_string());
        }
        Ok(())
    }

    /// Runs before a create with a sealed env, after its local checks. It
    /// asks `GET /v1/confidential` on every such create, not once: the
    /// owner the box must name depends on the credential, and the operator
    /// can change the key. That answer also stands for
    /// [`Client::prepare_confidential_create`]'s check. It returns the
    /// request body, which carries the box and no plain value, and the box.
    fn seal_confidential_create(
        &self,
        opts: &mut CreateOptions,
        sealing: &envbox::Sealing,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let info = match self.confidential_info() {
            Ok(info) => info,
            Err(err) if err.is_not_found() => {
                return Err(Error::ConfidentialUnsupported(ConfidentialUnsupportedError::default()))
            }
            Err(err) => return Err(err),
        };
        self.confidential_supported.store(true, Ordering::Release);
        let Some(env_key) = &info.env_key else {
            // The same typed error a create gets from the server when no
            // node can take it, so a caller handles both one way.
            return Err(Error::Api(ApiError {
                status: reqwest::StatusCode::CONFLICT,
                code: Some("confidential_unavailable".to_string()),
                message: "no node opens a sealed env now: GET /v1/confidential names no env key".to_string(),
                retry_after: None,
            }));
        };
        let sealed = sealing.seal(env_key, &info.owner)?;
        if opts.runtime.as_deref().unwrap_or_default().is_empty() {
            opts.runtime = Some("firecracker-nitro".to_string());
        }
        // The plain env stays here: only the box goes on the wire.
        opts.env = None;
        opts.confidential = Some(ConfidentialOptions {
            profile: Some(envbox::PROFILE_SEALED.to_string()),
            ..Default::default()
        });
        let mut body = serde_json::to_value(&*opts)?;
        body["confidential"]["sealed_env"] = Value::String(envbox::wire(&sealed));
        Ok((serde_json::to_vec(&body)?, sealed))
    }

    /// Whether a create with `confidential` can be placed now
    /// (`available`) and which profiles it can ask for. Any caller that can
    /// read sandboxes may ask. It only reads, so a retry is safe, and it
    /// never names a node. [`Client::create`] calls it by itself once,
    /// before the first confidential create, and before every create with
    /// a sealed env, whose box names the env key and owner it gives.
    pub fn confidential_info(&self) -> Result<ConfidentialInfo, Error> {
        self.do_json::<(), ConfidentialInfo>(
            Method::GET,
            &format!("{}/confidential", self.version_prefix()),
            None,
        )
    }

    pub fn build_image(&self, image: &Image) -> Result<String, Error> {
        Ok(self
            .build_image_with_options(image, &BuildImageOptions::default())?
            .image)
    }

    /// Build an `Image` and optionally push the result to a remote registry.
    /// Push credentials are forwarded to the daemon as a one-shot
    /// `X-Registry-Auth` header on the underlying push call and are never
    /// persisted server-side.
    pub fn build_image_with_options(
        &self,
        image: &Image,
        options: &BuildImageOptions,
    ) -> Result<BuildImageResult, Error> {
        #[derive(Serialize)]
        struct BuildImageRequest<'a> {
            dockerfile_content: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            push: Option<BuildImagePushBody<'a>>,
        }

        #[derive(Serialize)]
        struct BuildImagePushBody<'a> {
            registry: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            tag: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            server: Option<&'a str>,
            username: &'a str,
            password: &'a str,
        }

        #[derive(serde::Deserialize)]
        struct BuildImageResponse {
            image: String,
            #[serde(default)]
            pushed: Option<String>,
        }

        if let Some(message) = image.validation_error() {
            return Err(Error::Client(message.to_string()));
        }

        let push_body = if let Some(push) = options.push.as_ref() {
            let registry = push.registry.trim();
            if registry.is_empty() {
                return Err(Error::Client(
                    "push.registry is required when push is set".to_string(),
                ));
            }
            if push.username.is_empty() || push.password.is_empty() {
                return Err(Error::Client(
                    "push.username and push.password are required when push is set".to_string(),
                ));
            }
            Some(BuildImagePushBody {
                registry,
                tag: push.tag.as_deref().filter(|s| !s.is_empty()),
                server: push.server.as_deref().filter(|s| !s.is_empty()),
                username: push.username.as_str(),
                password: push.password.as_str(),
            })
        } else {
            None
        };

        let path = format!("{}/images/build", self.version_prefix());
        let response = self
            .inner
            .request(Method::POST, self.full_url(&path))
            .authorize(self)
            .json(&BuildImageRequest {
                dockerfile_content: image.dockerfile(),
                push: push_body,
            })
            .send()?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            let _ = response.text();
            return Err(Error::Client(format!(
                "this daemon does not support Image builds (POST {} is not registered) — pass a string image reference (e.g. \"ubuntu:22.04\") instead, or upgrade the daemon",
                path,
            )));
        }
        let response = self.handle_response(response)?;
        let payload: BuildImageResponse = response.json().map_err(Error::Reqwest)?;
        Ok(BuildImageResult {
            image: payload.image,
            pushed: payload.pushed.filter(|s| !s.is_empty()),
        })
    }

    pub fn create_with_image(
        &self,
        image: &Image,
        mut opts: CreateOptions,
    ) -> Result<Sandbox, Error> {
        opts.image = self.build_image(image)?;
        self.create(opts)
    }

    pub fn list(&self) -> Result<Vec<Sandbox>, Error> {
        self.list_with_tags(&std::collections::HashMap::new())
    }

    /// Lists sandboxes filtered by tag. Every key/value pair in `tags` must
    /// be present on a sandbox's `tags` map for it to be returned (AND
    /// semantics on the server). Wire format is `?tag.<key>=<value>`; both
    /// key and value are percent-encoded. Passing an empty map is identical
    /// to calling [`Client::list`].
    pub fn list_with_tags(
        &self,
        tags: &std::collections::HashMap<String, String>,
    ) -> Result<Vec<Sandbox>, Error> {
        self.list_with_options(tags, false)
    }

    /// Lists sandboxes with optional `include_env=true` (env omitted by default).
    /// Drains cluster pages via `X-Cluster-List-Next-Page-Token` and errors on
    /// partial / unready placement coverage instead of returning a silent subset.
    pub fn list_with_options(
        &self,
        tags: &std::collections::HashMap<String, String>,
        include_env: bool,
    ) -> Result<Vec<Sandbox>, Error> {
        let mut items = Vec::new();
        let mut page_token = String::new();
        // Safety cap: enough for 100k sandboxes at page size 1 (default page
        // size is 100). Stop earlier when the next-page token is empty.
        for _ in 0..100_000 {
            let page = self.list_page_with_options(tags, include_env, &page_token)?;
            items.extend(page.sandboxes);
            match page.next_page_token {
                Some(next) => page_token = next,
                None => return Ok(items),
            }
        }
        Err(Error::Client(
            "incomplete cluster list: exceeded max pages".into(),
        ))
    }

    /// Fetches exactly one cluster-list page for bounded-memory fleet scans.
    pub fn list_page_with_options(
        &self,
        tags: &std::collections::HashMap<String, String>,
        include_env: bool,
        page_token: &str,
    ) -> Result<SandboxPage, Error> {
        let mut base_path = format!("{}/sandboxes", self.version_prefix());
        base_path.push_str(&build_sandbox_query(tags, include_env));
        let path = append_query_param(&base_path, "page_token", page_token);
        let (raw, headers) =
            self.do_json_headers::<(), Vec<SandboxData>>(Method::GET, &path, None)?;
        let partial = headers
            .get("X-Cluster-List-Partial")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ready = headers
            .get("X-Cluster-List-Placement-Ready")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if partial == "true" || ready == "false" {
            return Err(Error::Client("incomplete cluster list".into()));
        }
        let next = headers
            .get("X-Cluster-List-Next-Page-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim()
            .to_string();
        Ok(SandboxPage {
            sandboxes: raw
                .into_iter()
                .map(|item| Sandbox::new(self.clone(), item))
                .collect(),
            next_page_token: if next.is_empty() { None } else { Some(next) },
        })
    }

    /// Returns the caller's sandbox with this name, or `None` if there is
    /// none. Names are unique per owner. The reply is only trusted when it
    /// holds at most one sandbox carrying the requested name: a server that
    /// predates `?name=` ignores the filter and returns an ordinary list page,
    /// and acting on its first row would target the wrong sandbox.
    pub fn get_by_name(&self, name: &str) -> Result<Option<Sandbox>, Error> {
        self.get_by_name_with_options(name, false)
    }

    /// [`Client::get_by_name`] with optional `include_env=true`.
    pub fn get_by_name_with_options(
        &self,
        name: &str,
        include_env: bool,
    ) -> Result<Option<Sandbox>, Error> {
        let wanted = name.trim();
        if wanted.is_empty() {
            return Err(Error::Client("sandbox name is required".into()));
        }
        let mut path = format!("{}/sandboxes", self.version_prefix());
        path.push_str(&build_sandbox_query(
            &std::collections::HashMap::new(),
            include_env,
        ));
        let path = append_query_param(&path, "name", wanted);
        let mut raw = self.do_json::<(), Vec<SandboxData>>(Method::GET, &path, None)?;
        if raw.is_empty() {
            return Ok(None);
        }
        if raw.len() > 1 || raw[0].name.as_deref() != Some(wanted) {
            return Err(Error::Client(format!(
                "{} does not support sandbox name lookup; use the sandbox ID or upgrade the server",
                self.api_url
            )));
        }
        Ok(Some(Sandbox::new(self.clone(), raw.remove(0))))
    }

    pub fn get(&self, id: &str) -> Result<Sandbox, Error> {
        self.get_with_options(id, false)
    }

    /// Fetches a sandbox; when `include_env` is true, appends `?include_env=true`.
    pub fn get_with_options(&self, id: &str, include_env: bool) -> Result<Sandbox, Error> {
        let mut path = format!("{}/sandboxes/{}", self.version_prefix(), id);
        path.push_str(&build_sandbox_query(
            &std::collections::HashMap::new(),
            include_env,
        ));
        let raw = self.do_json::<(), SandboxData>(Method::GET, &path, None)?;
        Ok(Sandbox::new(self.clone(), raw))
    }

    pub fn start(&self, id: &str) -> Result<Sandbox, Error> {
        let raw = self.do_json::<(), SandboxData>(
            Method::POST,
            &format!("{}/sandboxes/{}/start", self.version_prefix(), id),
            None,
        )?;
        Ok(Sandbox::new(self.clone(), raw))
    }

    pub fn stop(&self, id: &str) -> Result<Sandbox, Error> {
        let raw = self.do_json::<(), SandboxData>(
            Method::POST,
            &format!("{}/sandboxes/{}/stop", self.version_prefix(), id),
            None,
        )?;
        Ok(Sandbox::new(self.clone(), raw))
    }

    pub fn create_snapshot(&self, id: &str, name: &str) -> Result<SandboxSnapshot, Error> {
        self.create_snapshot_with_options(id, name, &CreateSnapshotOptions::default())
    }

    /// `create_snapshot` with options. `allow_pause: Some(false)` has a
    /// sandbox that is not stopped refused (HTTP 409) instead of paused.
    pub fn create_snapshot_with_options(
        &self,
        id: &str,
        name: &str,
        opts: &CreateSnapshotOptions,
    ) -> Result<SandboxSnapshot, Error> {
        #[derive(Serialize)]
        struct CreateSnapshotRequest<'a> {
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            allow_pause: Option<bool>,
        }

        self.do_json::<CreateSnapshotRequest<'_>, SandboxSnapshot>(
            Method::POST,
            &format!("{}/sandboxes/{}/snapshot", self.version_prefix(), id),
            Some(&CreateSnapshotRequest {
                name,
                allow_pause: opts.allow_pause,
            }),
        )
    }

    pub fn register_snapshot(
        &self,
        opts: RegisterSnapshotOptions,
    ) -> Result<SandboxSnapshot, Error> {
        #[derive(Serialize)]
        struct RegisterSnapshotRequest<'a> {
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            image: Option<&'a str>,
            #[serde(rename = "dockerfile_content", skip_serializing_if = "Option::is_none")]
            dockerfile_content: Option<&'a str>,
            #[serde(rename = "context_hashes", skip_serializing_if = "Option::is_none")]
            context_hashes: Option<&'a [String]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            entrypoint: Option<&'a [String]>,
            #[serde(rename = "region_id", skip_serializing_if = "Option::is_none")]
            region_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            cpu: Option<f64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            gpu: Option<f64>,
            #[serde(rename = "memory_mb", skip_serializing_if = "Option::is_none")]
            memory_mb: Option<u32>,
            #[serde(rename = "disk_gb", skip_serializing_if = "Option::is_none")]
            disk_gb: Option<u32>,
        }

        let name = opts.name.trim();
        if name.is_empty() {
            return Err(Error::Client("name is required".to_string()));
        }

        let image = opts
            .image
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let dockerfile_content = opts
            .dockerfile_content
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        match (&image, &dockerfile_content) {
            (None, None) => {
                return Err(Error::Client(
                    "image or dockerfile_content is required".to_string(),
                ))
            }
            (Some(_), Some(_)) => {
                return Err(Error::Client(
                    "image and dockerfile_content are mutually exclusive".to_string(),
                ))
            }
            _ => {}
        }

        let region_id = opts
            .region_id
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        self.do_json::<RegisterSnapshotRequest<'_>, SandboxSnapshot>(
            Method::POST,
            &format!("{}/snapshots", self.version_prefix()),
            Some(&RegisterSnapshotRequest {
                name,
                image: image.as_deref(),
                dockerfile_content: dockerfile_content.as_deref(),
                context_hashes: if opts.context_hashes.is_empty() {
                    None
                } else {
                    Some(opts.context_hashes.as_slice())
                },
                entrypoint: if opts.entrypoint.is_empty() {
                    None
                } else {
                    Some(opts.entrypoint.as_slice())
                },
                region_id: region_id.as_deref(),
                cpu: opts.cpu,
                gpu: opts.gpu,
                memory_mb: opts.memory_mb,
                disk_gb: opts.disk_gb,
            }),
        )
    }

    pub fn register_snapshot_from_image(
        &self,
        name: &str,
        image: &Image,
        mut opts: RegisterSnapshotOptions,
    ) -> Result<SandboxSnapshot, Error> {
        if let Some(message) = image.validation_error() {
            return Err(Error::Client(message.to_string()));
        }
        opts.name = name.to_string();
        opts.image = None;
        opts.dockerfile_content = Some(image.dockerfile().to_string());
        self.register_snapshot(opts)
    }

    /// Look a snapshot up by name. In a cluster the request is routed to the
    /// node holding the image. A missing snapshot surfaces as an
    /// [`Error::Api`] carrying the server's 404.
    pub fn get_snapshot(&self, name: &str) -> Result<SandboxSnapshot, Error> {
        self.do_json::<(), SandboxSnapshot>(
            Method::GET,
            &format!(
                "{}/snapshots/{}",
                self.version_prefix(),
                urlencoding::encode(name)
            ),
            None,
        )
    }

    /// List the caller's snapshots, one name-ordered page at a time. Maps
    /// `limit` / `starting_after` to the matching query params; a null
    /// `snapshots` array in the reply decodes to an empty vec.
    pub fn list_snapshots(&self, opts: ListSnapshotsOptions) -> Result<SnapshotList, Error> {
        let mut path = format!("{}/snapshots", self.version_prefix());
        if let Some(limit) = opts.limit {
            path = append_query_param(&path, "limit", &limit.to_string());
        }
        if let Some(starting_after) = &opts.starting_after {
            path = append_query_param(&path, "starting_after", starting_after);
        }
        self.do_json::<(), SnapshotList>(Method::GET, &path, None)
    }

    /// Delete a snapshot by name. A missing snapshot surfaces as the server's
    /// 404.
    pub fn delete_snapshot(&self, name: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!(
                "{}/snapshots/{}",
                self.version_prefix(),
                urlencoding::encode(name)
            ),
            None,
        )
    }

    pub fn destroy(&self, id: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!("{}/sandboxes/{}", self.version_prefix(), id),
            None,
        )
    }

    /// Register a Firecracker rootfs template. Returns immediately with a
    /// `status = TemplateStatus::Pending` row; poll [`Client::get_template`]
    /// until the row reaches `Ready` (fast-boot available) or
    /// `ReadyNoSnapshot` (cold boot only).
    ///
    /// Idempotent when `opts.id` is supplied: a duplicate id returns 409 so a
    /// retried CI step does not register two rows for the same logical
    /// template.
    pub fn create_template(&self, opts: CreateTemplateOptions) -> Result<Template, Error> {
        if opts.image.trim().is_empty() {
            return Err(Error::Client("image is required".to_string()));
        }
        self.do_json::<CreateTemplateOptions, Template>(
            Method::POST,
            &format!("{}/templates", self.version_prefix()),
            Some(&opts),
        )
    }

    pub fn list_templates(&self) -> Result<Vec<Template>, Error> {
        self.do_json::<(), Vec<Template>>(
            Method::GET,
            &format!("{}/templates", self.version_prefix()),
            None,
        )
    }

    pub fn get_template(&self, id: &str) -> Result<Template, Error> {
        self.do_json::<(), Template>(
            Method::GET,
            &format!("{}/templates/{}", self.version_prefix(), id),
            None,
        )
    }

    pub fn delete_template(&self, id: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!("{}/templates/{}", self.version_prefix(), id),
            None,
        )
    }

    /// Register a WASM module in the host catalogue. Resolution is synchronous —
    /// the returned row is typically already `WasmModuleStatus::Ready`.
    pub fn create_wasm_module(&self, opts: CreateWasmModuleOptions) -> Result<WasmModule, Error> {
        if opts.module_ref.trim().is_empty() {
            return Err(Error::Client("module_ref is required".to_string()));
        }
        self.do_json::<CreateWasmModuleOptions, WasmModule>(
            Method::POST,
            &format!("{}/wasm-modules", self.version_prefix()),
            Some(&opts),
        )
    }

    pub fn list_wasm_modules(&self) -> Result<Vec<WasmModule>, Error> {
        self.do_json::<(), Vec<WasmModule>>(
            Method::GET,
            &format!("{}/wasm-modules", self.version_prefix()),
            None,
        )
    }

    pub fn get_wasm_module(&self, id: &str) -> Result<WasmModule, Error> {
        self.do_json::<(), WasmModule>(
            Method::GET,
            &format!("{}/wasm-modules/{}", self.version_prefix(), id),
            None,
        )
    }

    pub fn delete_wasm_module(&self, id: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!("{}/wasm-modules/{}", self.version_prefix(), id),
            None,
        )
    }

    /// Upload a compiled core-wasip1 module to the registry under your own
    /// credentials and get back the `oci://` ref to use as `module_ref` on a
    /// later `create`. The daemon validates and forwards the bytes; it never
    /// stores them.
    pub fn push_wasm_module(
        &self,
        opts: PushWasmModuleOptions,
    ) -> Result<PushWasmModuleResponse, Error> {
        if opts.name.trim().is_empty() {
            return Err(Error::Client("name is required".to_string()));
        }
        if opts.registry_token.trim().is_empty() {
            return Err(Error::Client("registry_token is required".to_string()));
        }
        let tag = if opts.tag.trim().is_empty() {
            "latest"
        } else {
            opts.tag.as_str()
        };
        let path = format!(
            "{}/wasm-modules/push?name={}&tag={}",
            self.version_prefix(),
            urlencoding::encode(&opts.name),
            urlencoding::encode(tag),
        );
        let url = self.full_url(&path);
        let mut builder = self
            .inner
            .post(&url)
            .authorize(self)
            .header("Content-Type", "application/octet-stream")
            .header("X-Registry-Token", &opts.registry_token)
            .body(opts.module);
        if !opts.registry_username.trim().is_empty() {
            builder = builder.header("X-Registry-Username", &opts.registry_username);
        }
        let response = self.handle_response(builder.send()?)?;
        response.json().map_err(Error::Reqwest)
    }

    /// Re-run the snapshot phase against an existing template. Idempotent
    /// under concurrent retry: the daemon's CAS collapses N parallel calls
    /// for the same ready template into one rebuild kick. Returns the row
    /// in its post-transition state (typically `Unhealthy`); poll
    /// [`Client::get_template`] to observe the transition back to `Ready`.
    ///
    /// Returns an [`Error::Api`] wrapping a 412 response when the template
    /// is in a state where rebuild is unsafe (build in flight) or
    /// unsupported (`Failed`, which needs delete+recreate; `ReadyNoSnapshot`
    /// on a server that takes no snapshots). A `ReadyNoSnapshot` template is
    /// otherwise rebuilt from its disk.
    pub fn rebuild_template(&self, id: &str) -> Result<Template, Error> {
        self.do_json::<(), Template>(
            Method::POST,
            &format!("{}/templates/{}/rebuild", self.version_prefix(), id),
            None,
        )
    }

    pub fn resize(&self, id: &str, opts: ResizeOptions) -> Result<Sandbox, Error> {
        let raw = self.do_json::<ResizeOptions, SandboxData>(
            Method::POST,
            &format!("{}/sandboxes/{}/resize", self.version_prefix(), id),
            Some(&opts),
        )?;
        Ok(Sandbox::new(self.clone(), raw))
    }

    pub fn update_lifecycle(&self, id: &str, lifecycle: Lifecycle) -> Result<Sandbox, Error> {
        let raw = self.do_json::<Lifecycle, SandboxData>(
            Method::PUT,
            &format!("{}/sandboxes/{}/lifecycle", self.version_prefix(), id),
            Some(&lifecycle),
        )?;
        Ok(Sandbox::new(self.clone(), raw))
    }

    pub fn reconcile(&self) -> Result<(), Error> {
        self.do_json::<(), serde_json::Value>(
            Method::POST,
            &format!("{}/admin/reconcile", self.version_prefix()),
            None,
        )
        .map(|_| ())
    }

    pub fn health(&self) -> Result<HealthStatus, Error> {
        self.do_json::<(), HealthStatus>(Method::GET, "/health", None)
    }

    /// Asks whether a sandbox created with these egress fields would reach a
    /// destination, with the same matcher the filter enforces. No sandbox is
    /// needed.
    pub fn check_network_policy(
        &self,
        opts: NetworkPolicyCheckOptions,
    ) -> Result<NetworkPolicyCheckResult, Error> {
        self.do_json::<NetworkPolicyCheckOptions, NetworkPolicyCheckResult>(
            Method::POST,
            &format!("{}/network/policy/check", self.version_prefix()),
            Some(&opts),
        )
    }

    pub fn mounts(&self, id: &str) -> Result<Vec<MountSpecRedacted>, Error> {
        #[derive(serde::Deserialize)]
        struct MountList {
            mounts: Vec<MountSpecRedacted>,
        }

        let raw = self.do_json::<(), MountList>(
            Method::GET,
            &format!("{}/sandboxes/{}/mounts", self.version_prefix(), id),
            None,
        )?;
        Ok(raw.mounts)
    }

    /// Read a sandbox's clone-generation token. The token changes whenever the
    /// sandbox is resumed from a snapshot, so a change signals "this is a
    /// clone." Read-only — the SDK cannot reseed a process inside the guest;
    /// see the "Randomness in cloned sandboxes" docs for the in-guest pattern.
    pub fn clone_generation(&self, id: &str) -> Result<CloneGeneration, Error> {
        self.do_json::<(), CloneGeneration>(
            Method::GET,
            &format!(
                "{}/sandboxes/{}/toolbox/clone-generation",
                self.version_prefix(),
                id
            ),
            None,
        )
    }

    pub fn get_network_usage(&self, id: &str) -> Result<NetworkUsage, Error> {
        self.do_json::<(), NetworkUsage>(
            Method::GET,
            &format!("{}/sandboxes/{}/network/usage", self.version_prefix(), id),
            None,
        )
    }

    /// Reads what a sandbox reached in learn mode and the allow list that
    /// would have allowed it.
    pub fn get_network_learned(&self, id: &str) -> Result<NetworkLearned, Error> {
        self.do_json::<(), NetworkLearned>(
            Method::GET,
            &format!("{}/sandboxes/{}/network/learned", self.version_prefix(), id),
            None,
        )
    }

    fn egress_profile_path(&self, name: &str) -> String {
        format!("{}/egress-profiles/{}", self.version_prefix(), urlencoding::encode(name))
    }

    /// Creates or replaces a named egress profile (a full replace: the same
    /// body twice is a no-op). A change reaches every sandbox using it.
    pub fn put_egress_profile(&self, name: &str, opts: EgressProfileOptions) -> Result<EgressProfile, Error> {
        self.do_json::<EgressProfileOptions, EgressProfile>(Method::PUT, &self.egress_profile_path(name), Some(&opts))
    }

    pub fn get_egress_profile(&self, name: &str) -> Result<EgressProfile, Error> {
        self.do_json::<(), EgressProfile>(Method::GET, &self.egress_profile_path(name), None)
    }

    pub fn list_egress_profiles(&self, opts: ListEgressProfilesOptions) -> Result<EgressProfileList, Error> {
        let mut path = format!("{}/egress-profiles", self.version_prefix());
        if let Some(cursor) = &opts.cursor {
            path = append_query_param(&path, "cursor", cursor);
        }
        if let Some(limit) = opts.limit {
            path = append_query_param(&path, "limit", &limit.to_string());
        }
        self.do_json::<(), EgressProfileList>(Method::GET, &path, None)
    }

    /// Deletes a profile; one that sandboxes still reference is refused (409).
    pub fn delete_egress_profile(&self, name: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(Method::DELETE, &self.egress_profile_path(name), None)
    }

    // An image is the rest of the warm-pool path: each segment is escaped and
    // the slashes kept, so no proxy has an encoded slash to rewrite. Every
    // warm-pool call is a PUT, GET or DELETE of one entry, safe to retry.
    fn warm_pool_path(&self, image: &str) -> String {
        let segments: Vec<String> = image.split('/').map(|s| urlencoding::encode(s).into_owned()).collect();
        format!("{}/warm-pools/{}", self.version_prefix(), segments.join("/"))
    }

    /// Sets how many ready sandboxes every server with a warm pool keeps for
    /// an image (a full replace: the same call twice is a no-op). A create
    /// that names the image then starts from a warm sandbox. Admin only.
    pub fn put_warm_pool(&self, image: &str, opts: WarmPoolOptions) -> Result<WarmPool, Error> {
        self.do_json::<WarmPoolOptions, WarmPool>(Method::PUT, &self.warm_pool_path(image), Some(&opts))
    }

    /// Reads an image's warm-pool entry with its status (ready and target,
    /// in total and per server).
    pub fn get_warm_pool(&self, image: &str) -> Result<WarmPool, Error> {
        self.do_json::<(), WarmPool>(Method::GET, &self.warm_pool_path(image), None)
    }

    /// Reads every warm-pool entry, by image, with its status.
    pub fn list_warm_pools(&self) -> Result<Vec<WarmPool>, Error> {
        let wire = self.do_json::<(), WarmPoolListWire>(Method::GET, &format!("{}/warm-pools", self.version_prefix()), None)?;
        Ok(wire.pools)
    }

    /// Deletes an image's warm-pool entry; its warm sandboxes are removed.
    /// Deleting a missing entry succeeds.
    pub fn delete_warm_pool(&self, image: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(Method::DELETE, &self.warm_pool_path(image), None)
    }

    fn identity_role_path(&self, tag: &str, team: Option<&str>) -> String {
        let path = format!("{}/identity/roles/{}", self.version_prefix(), urlencoding::encode(tag));
        match team {
            Some(team) if !team.is_empty() => append_query_param(&path, "team", team),
            _ => path,
        }
    }

    /// Puts a role tag on a team's cloud identity allow list, or changes its
    /// minimum caller role (`"runner"` or `"admin"`). Admin only. The same
    /// call twice changes nothing, so it is safe to retry.
    pub fn put_identity_role(&self, tag: &str, opts: IdentityRoleOptions) -> Result<IdentityRole, Error> {
        let body = serde_json::json!({ "min_role": opts.min_role });
        self.do_json::<serde_json::Value, IdentityRole>(
            Method::PUT,
            &self.identity_role_path(tag, opts.team.as_deref()),
            Some(&body),
        )
    }

    /// Lists a team's cloud identity allow list, one page at a time. Admin only.
    pub fn list_identity_roles(&self, opts: ListIdentityRolesOptions) -> Result<IdentityRoleList, Error> {
        let mut path = format!("{}/identity/roles", self.version_prefix());
        if let Some(team) = &opts.team {
            path = append_query_param(&path, "team", team);
        }
        if let Some(cursor) = &opts.cursor {
            path = append_query_param(&path, "cursor", cursor);
        }
        if let Some(limit) = opts.limit {
            path = append_query_param(&path, "limit", &limit.to_string());
        }
        self.do_json::<(), IdentityRoleList>(Method::GET, &path, None)
    }

    /// Takes a role tag off a team's allow list (`None` is the operator
    /// namespace). Admin only. Sandboxes that use it keep their current
    /// token (at most one hour) and get no new one. Deleting a tag that is
    /// already gone succeeds.
    pub fn delete_identity_role(&self, tag: &str, team: Option<&str>) -> Result<(), Error> {
        self.do_json::<(), ()>(Method::DELETE, &self.identity_role_path(tag, team), None)
    }

    fn team_quota_path(&self, team: &str) -> String {
        format!("{}/teams/{}/quota", self.version_prefix(), urlencoding::encode(team))
    }

    /// Sets a team's quota: the most sandboxes, CPU and memory its sandboxes
    /// may hold. Admin only. The same limits twice change nothing. A create,
    /// resize or start past the quota fails with a 429 whose code is
    /// `team_quota_exceeded`.
    pub fn put_team_quota(&self, team: &str, opts: TeamQuotaOptions) -> Result<TeamQuota, Error> {
        self.do_json::<TeamQuotaOptions, TeamQuota>(Method::PUT, &self.team_quota_path(team), Some(&opts))
    }

    /// Reads a team's quota and what the team holds now (404 if none).
    pub fn get_team_quota(&self, team: &str) -> Result<TeamQuota, Error> {
        self.do_json::<(), TeamQuota>(Method::GET, &self.team_quota_path(team), None)
    }

    /// Removes a team's quota. Removing one that is already gone succeeds.
    pub fn delete_team_quota(&self, team: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(Method::DELETE, &self.team_quota_path(team), None)
    }

    /// Who the server says the caller is: principal, role, team and when
    /// the credential expires. Every valid credential may ask.
    pub fn whoami(&self) -> Result<WhoAmI, Error> {
        self.do_json::<(), WhoAmI>(
            Method::GET,
            &format!("{}/whoami", self.version_prefix()),
            None,
        )
    }

    /// Scoped API tokens: `client.tokens().create/list/revoke`.
    pub fn tokens(&self) -> Tokens<'_> {
        Tokens { client: self }
    }

    /// The runtimes this server offers: `client.runtimes().list()`.
    pub fn runtimes(&self) -> Runtimes<'_> {
        Runtimes { client: self }
    }

    pub fn get_audit(&self, id: &str, opts: AuditOptions) -> Result<AuditPage, Error> {
        let mut path = format!("{}/sandboxes/{}/audit", self.version_prefix(), id);
        if let Some(kind) = &opts.kind {
            path = append_query_param(&path, "kind", kind);
        }
        if let Some(limit) = opts.limit {
            path = append_query_param(&path, "limit", &limit.to_string());
        }
        if let Some(cursor) = &opts.cursor {
            path = append_query_param(&path, "cursor", cursor);
        }
        if let Some(inc) = &opts.incarnation_id {
            path = append_query_param(&path, "incarnation_id", inc);
        }
        if let Some(caller) = &opts.caller {
            path = append_query_param(&path, "caller", caller);
        }
        self.do_json::<(), AuditPage>(Method::GET, &path, None)
    }

    pub fn set_network_limits(
        &self,
        id: &str,
        opts: SetNetworkLimitsOptions,
    ) -> Result<NetworkUsage, Error> {
        self.do_json::<SetNetworkLimitsOptions, NetworkUsage>(
            Method::PATCH,
            &format!("{}/sandboxes/{}/network/limits", self.version_prefix(), id),
            Some(&opts),
        )
    }

    /// Replaces a sandbox's egress policy while it runs and returns once the
    /// new policy is enforced. Sending the same policy again is a no-op, so
    /// it is safe to retry.
    pub fn set_network_policy(
        &self,
        id: &str,
        opts: NetworkPolicyOptions,
    ) -> Result<NetworkPolicy, Error> {
        self.do_json::<NetworkPolicyOptions, NetworkPolicy>(
            Method::PUT,
            &format!("{}/sandboxes/{}/network/policy", self.version_prefix(), id),
            Some(&opts),
        )
    }

    /// Runs a command and waits for it to exit. Unlike other calls, a failure
    /// after the request may have reached the sandbox (timeout, reset, 502,
    /// 504) is returned rather than retried, because a re-send would run the
    /// command a second time; the command may or may not have run.
    ///
    /// Output caps and argv are checked against the sandbox's agent first: an
    /// agent older than them would ignore the caps and return all output, or
    /// refuse argv with a confusing "command is required", so the call fails
    /// with `Error::UnsupportedFeature` instead.
    pub fn exec(&self, id: &str, request: ExecRequest) -> Result<ExecResult, Error> {
        let mut features = Vec::new();
        if request.max_stdout_bytes.unwrap_or(0) > 0 || request.max_stderr_bytes.unwrap_or(0) > 0 {
            features.push("exec.max_output_bytes");
        }
        if request.argv.as_ref().is_some_and(|argv| !argv.is_empty()) {
            features.push("exec.argv");
        }
        self.require_toolbox_features(id, &features)?;
        let (body, _) = self.send_json::<ExecRequest, ExecResult>(
            Method::POST,
            &format!(
                "{}/sandboxes/{}/toolbox/process/execute",
                self.version_prefix(),
                id
            ),
            Some(&request),
            RetryPolicy::UnsentOnly,
        )?;
        Ok(body)
    }

    pub fn create_session(&self, id: &str, opts: CreateSessionOptions) -> Result<Session, Error> {
        self.do_json::<CreateSessionOptions, Session>(
            Method::POST,
            &format!("{}/sandboxes/{}/sessions", self.version_prefix(), id),
            Some(&opts),
        )
    }

    pub fn list_sessions(&self, id: &str) -> Result<Vec<Session>, Error> {
        let raw = self.do_json::<(), SessionList>(
            Method::GET,
            &format!("{}/sandboxes/{}/sessions", self.version_prefix(), id),
            None,
        )?;
        Ok(raw.sessions)
    }

    pub fn get_session(&self, id: &str, session_id: &str) -> Result<Session, Error> {
        self.do_json::<(), Session>(
            Method::GET,
            &format!(
                "{}/sandboxes/{}/sessions/{}",
                self.version_prefix(),
                id,
                session_id
            ),
            None,
        )
    }

    pub fn delete_session(&self, id: &str, session_id: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!(
                "{}/sandboxes/{}/sessions/{}",
                self.version_prefix(),
                id,
                session_id
            ),
            None,
        )
    }

    pub fn signal_session(&self, id: &str, session_id: &str, signal: &str) -> Result<(), Error> {
        self.do_json::<SessionSignalRequest, ()>(
            Method::POST,
            &format!(
                "{}/sandboxes/{}/sessions/{}/signal",
                self.version_prefix(),
                id,
                session_id
            ),
            Some(&SessionSignalRequest {
                signal: signal.to_string(),
            }),
        )
    }

    pub fn resize_session(
        &self,
        id: &str,
        session_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), Error> {
        self.do_json::<SessionResizeRequest, ()>(
            Method::POST,
            &format!(
                "{}/sandboxes/{}/sessions/{}/resize",
                self.version_prefix(),
                id,
                session_id
            ),
            Some(&SessionResizeRequest { cols, rows }),
        )
    }

    pub fn session_log(&self, id: &str, session_id: &str) -> Result<Vec<u8>, Error> {
        let path = format!(
            "{}/sandboxes/{}/sessions/{}/log",
            self.version_prefix(),
            id,
            session_id
        );
        let (response, _) = self.send_routed(&Method::GET, &path, true, |builder| builder)?;
        self.handle_response(response)?
            .bytes()
            .map_err(Error::Reqwest)
            .map(|bytes| bytes.to_vec())
    }

    pub fn session_recording(&self, id: &str, session_id: &str) -> Result<Vec<u8>, Error> {
        let path = format!(
            "{}/sandboxes/{}/sessions/{}/recording",
            self.version_prefix(),
            id,
            session_id
        );
        let (response, _) = self.send_routed(&Method::GET, &path, true, |builder| builder)?;
        self.handle_response(response)?
            .bytes()
            .map_err(Error::Reqwest)
            .map(|bytes| bytes.to_vec())
    }

    pub fn attach_session(
        &self,
        id: &str,
        session_id: &str,
        options: SessionAttachOptions,
    ) -> Result<SessionAttachHandle, Error> {
        let (control_tx, control_rx) = unbounded_channel();
        let (done_tx, done_rx) = mpsc::channel();
        let dial = self.ws_dial();
        let sandbox_id = id.to_string();
        let session_id = session_id.to_string();

        thread::spawn(move || {
            let runtime = Builder::new_current_thread().enable_all().build();
            let result = match runtime {
                Ok(runtime) => runtime.block_on(run_session_attach(
                    dial,
                    sandbox_id,
                    session_id,
                    options,
                    control_rx,
                )),
                Err(err) => Err(Error::Runtime(err)),
            };
            let _ = done_tx.send(result);
        });

        Ok(SessionAttachHandle {
            control_tx,
            done_rx,
        })
    }

    pub fn exec_stream(
        &self,
        id: &str,
        options: ExecStreamOptions,
    ) -> Result<ExecStreamHandle, Error> {
        let has_command = !options.command.trim().is_empty();
        let has_argv = options.argv.as_ref().is_some_and(|argv| !argv.is_empty());
        if has_command && has_argv {
            return Err(Error::Client("set command or argv, not both".to_string()));
        }
        if !has_command && !has_argv {
            return Err(Error::Client("command is required".to_string()));
        }
        if has_argv {
            // Before the stream opens, so an older agent never gets a start
            // message it cannot run.
            self.require_toolbox_features(id, &["exec.argv"])?;
        }

        let (control_tx, control_rx) = unbounded_channel();
        let (done_tx, done_rx) = mpsc::channel();
        let dial = self.ws_dial();
        let sandbox_id = id.to_string();

        thread::spawn(move || {
            let runtime = Builder::new_current_thread().enable_all().build();
            let result = match runtime {
                Ok(runtime) => runtime.block_on(run_exec_stream(
                    dial,
                    sandbox_id,
                    options,
                    control_rx,
                )),
                Err(err) => Err(Error::Runtime(err)),
            };
            let _ = done_tx.send(result);
        });

        Ok(ExecStreamHandle {
            control_tx,
            done_rx,
        })
    }

    /// Watches a folder in a sandbox and calls `on_event` once per change,
    /// in order, on a background thread. Events arrive in batches at most
    /// every 250 ms. It returns once the watch is in place, so a change made
    /// after it returns is reported.
    ///
    /// File watching needs a gVisor or Firecracker sandbox; any other
    /// runtime answers [`Error::Api`] with status 501. A sandbox whose agent
    /// predates file watching gives [`Error::UnsupportedFeature`] naming
    /// `files.watch`. The request is sent once and never retried.
    pub fn watch_files(
        &self,
        id: &str,
        path: &str,
        options: WatchOptions,
        on_event: impl FnMut(FileEvent) + Send + 'static,
    ) -> Result<FileWatchHandle, Error> {
        let (stop_tx, stop_rx) = unbounded_channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let dial = self.ws_dial();
        let sandbox_id = id.to_string();
        let path = path.to_string();

        thread::spawn(move || {
            // ready_tx answers watch_files: an error before the start frame,
            // or Ok once the watch is in place. Later results go to wait().
            let mut ready = Some(ready_tx);
            let result = match Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(run_file_watch(
                    dial,
                    sandbox_id,
                    path,
                    options,
                    on_event,
                    &mut ready,
                    stop_rx,
                )),
                Err(err) => Err(Error::Runtime(err)),
            };
            match ready {
                Some(ready_tx) => {
                    let _ = ready_tx.send(result);
                }
                None => {
                    let _ = done_tx.send(result);
                }
            }
        });

        ready_rx.recv().map_err(|_| Error::ChannelClosed)??;
        Ok(FileWatchHandle { stop_tx, done_rx })
    }

    /// Uploads `data` to `target_path` with no write options; see
    /// [`Client::upload_file_with_options`].
    pub fn upload_file(&self, id: &str, target_path: &str, data: Vec<u8>) -> Result<(), Error> {
        self.upload_file_with_options(id, target_path, data, UploadFileOptions::default())
    }

    /// Reads a whole file. It retries like any safe call; see
    /// [`Client::download_file_with_options`] for a size limit.
    pub fn download_file(&self, id: &str, target_path: &str) -> Result<Vec<u8>, Error> {
        self.download_file_with_options(id, target_path, DownloadFileOptions::default())
    }

    pub fn expose_port(
        &self,
        id: &str,
        port: u16,
        options: ExposeOptions,
    ) -> Result<ExposeResult, Error> {
        let wire = self.expose_port_wire(id, port, options)?;
        match wire.protocol.as_str() {
            "tcp" => Ok(ExposeResult::Tcp {
                url: wire.public_url,
                host: wire.host.unwrap_or_default(),
                host_port: wire.host_port.unwrap_or(0),
            }),
            "tls" => Ok(ExposeResult::Tls {
                url: wire.public_url,
            }),
            "http" | "" => Ok(ExposeResult::Http {
                url: wire.public_url,
            }),
            other => Err(Error::Client(format!("unknown expose protocol: {}", other))),
        }
    }

    /// Like [`Client::expose_port`], but returns every field the server
    /// reports, including the port's visibility, in one struct.
    pub fn expose_port_info(
        &self,
        id: &str,
        port: u16,
        options: ExposeOptions,
    ) -> Result<ExposePortInfo, Error> {
        let wire = self.expose_port_wire(id, port, options)?;
        let protocol = match wire.protocol.as_str() {
            "tcp" => ExposeProtocol::Tcp,
            "tls" => ExposeProtocol::Tls,
            "http" | "" => ExposeProtocol::Http,
            other => return Err(Error::Client(format!("unknown expose protocol: {}", other))),
        };
        // An unknown value is an error, not Public: reporting a gated port
        // as open to everyone would be the wrong way to be lenient.
        let visibility = match wire.visibility.as_deref() {
            None | Some("") | Some("public") => ExposeVisibility::Public,
            Some("token") => ExposeVisibility::Token,
            Some(other) => {
                return Err(Error::Client(format!("unknown port visibility: {}", other)))
            }
        };
        Ok(ExposePortInfo {
            protocol,
            url: wire.public_url,
            host: wire.host.filter(|h| !h.is_empty()),
            host_port: wire.host_port.filter(|p| *p != 0),
            visibility,
        })
    }

    fn expose_port_wire(
        &self,
        id: &str,
        port: u16,
        options: ExposeOptions,
    ) -> Result<ExposePortResponseWire, Error> {
        let protocol_str = match options.protocol {
            ExposeProtocol::Http => "http",
            ExposeProtocol::Tcp => "tcp",
            ExposeProtocol::Tls => "tls",
        };
        // Only what the caller set: an omitted visibility keeps an exposed
        // port's gate, so a plain retry never opens a token port.
        let mut fields = serde_json::Map::new();
        if !matches!(options.protocol, ExposeProtocol::Http) {
            fields.insert("protocol".into(), Value::from(protocol_str));
        }
        if let Some(visibility) = options.visibility {
            fields.insert("visibility".into(), Value::from(visibility.as_str()));
        }
        let body = if fields.is_empty() {
            None
        } else {
            Some(Value::Object(fields))
        };
        self.do_json::<Value, ExposePortResponseWire>(
            Method::POST,
            &format!("{}/sandboxes/{}/ports/{}", self.version_prefix(), id, port),
            body.as_ref(),
        )
    }

    pub fn unexpose_port(&self, id: &str, port: u16) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!("{}/sandboxes/{}/ports/{}", self.version_prefix(), id, port),
            None,
        )
    }

    /// Issue a signed token scoped to one sandbox (`POST
    /// /v1/sandboxes/{id}/tokens`). Not idempotent by nature: every call
    /// makes a new token and the server stores none. It uses the normal
    /// retry tier: a retry after a lost answer makes a second token nobody
    /// holds, which simply expires.
    pub fn create_sandbox_token(
        &self,
        id: &str,
        options: CreateSandboxTokenOptions,
    ) -> Result<SandboxToken, Error> {
        self.do_json::<CreateSandboxTokenOptions, SandboxToken>(
            Method::POST,
            &format!("{}/sandboxes/{}/tokens", self.version_prefix(), id),
            Some(&options),
        )
    }

    /// Make every token issued for one sandbox so far stop working (`POST
    /// /v1/sandboxes/{id}/tokens/revoke`). A token issued after it works.
    /// Safe to retry: a repeated call refuses the same tokens again (plus
    /// any issued in between), so it uses the normal retry tier.
    pub fn revoke_sandbox_tokens(&self, id: &str) -> Result<RevokeSandboxTokensResult, Error> {
        self.do_json::<(), RevokeSandboxTokensResult>(
            Method::POST,
            &format!("{}/sandboxes/{}/tokens/revoke", self.version_prefix(), id),
            None,
        )
    }

    /// Register a custom hostname against `id`. Returns the post-add list of
    /// bindings, sorted by hostname server-side. The hostname is forwarded
    /// verbatim — the server lowercases and validates it. `options.port`, if
    /// set to a non-zero value, pins the container port traffic dials.
    pub fn add_custom_domain(
        &self,
        id: &str,
        hostname: &str,
        options: Option<AddCustomDomainOptions>,
    ) -> Result<Vec<CustomDomain>, Error> {
        let mut body = serde_json::json!({ "hostname": hostname });
        if let Some(opts) = options {
            if let Some(port) = opts.port {
                if port != 0 {
                    body.as_object_mut()
                        .expect("body is object")
                        .insert("target_port".to_string(), Value::from(port));
                }
            }
        }
        let wire = self.do_json::<Value, CustomDomainListWire>(
            Method::POST,
            &format!("{}/sandboxes/{}/custom-domains", self.version_prefix(), id),
            Some(&body),
        )?;
        Ok(wire.custom_domains)
    }

    /// Fetch the current list of custom hostnames bound to `id`.
    pub fn list_custom_domains(&self, id: &str) -> Result<Vec<CustomDomain>, Error> {
        let wire = self.do_json::<(), CustomDomainListWire>(
            Method::GET,
            &format!("{}/sandboxes/{}/custom-domains", self.version_prefix(), id),
            None,
        )?;
        Ok(wire.custom_domains)
    }

    /// Detach a custom hostname from `id`. The hostname is URL-encoded into
    /// the path. Idempotent: returns Ok on 204 regardless of prior state.
    pub fn remove_custom_domain(&self, id: &str, hostname: &str) -> Result<(), Error> {
        self.do_json::<(), ()>(
            Method::DELETE,
            &format!(
                "{}/sandboxes/{}/custom-domains/{}",
                self.version_prefix(),
                id,
                urlencoding::encode(hostname),
            ),
            None,
        )
    }

    /// Cluster-wide ingress target advertised for DNS planning. Mirrors
    /// `GET /v1/ingress/dns`. Returns an [`IngressTarget`] with `source =
    /// "unknown"` when no ingress node has yet gossiped a public address —
    /// callers should treat that as unusable rather than guessing.
    pub fn dns_target(&self) -> Result<IngressTarget, Error> {
        self.do_json::<(), IngressTarget>(
            Method::GET,
            &format!("{}/ingress/dns", self.version_prefix()),
            None,
        )
    }

    /// Ready-to-paste DNS records for every custom hostname currently bound
    /// to `id`, plus the [`IngressTarget`] they were composed against. The
    /// records list may be empty (no custom domains attached) but `target`
    /// is always populated.
    pub fn custom_domain_dns(&self, id: &str) -> Result<CustomDomainDnsRecords, Error> {
        self.do_json::<(), CustomDomainDnsRecords>(
            Method::GET,
            &format!(
                "{}/sandboxes/{}/custom-domains/dns",
                self.version_prefix(),
                id
            ),
            None,
        )
    }

    fn full_url(&self, path: &str) -> String {
        format!("{}{}", self.api_url, path)
    }

    fn ws_dial(&self) -> WsDial {
        WsDial {
            api_url: self.api_url.clone(),
            api_version: self.api_version,
            pat_token: self.pat_token.clone(),
            team: self.team.clone(),
            cells: Arc::clone(&self.cells),
        }
    }

    /// Fails closed unless the sandbox's agent lists every feature on
    /// `/version`. toolboxd ignores request options it does not know, so
    /// sending a newer option to an older agent would silently skip it.
    pub(crate) fn require_toolbox_features(&self, sandbox_id: &str, features: &[&str]) -> Result<(), Error> {
        if features.is_empty() {
            return Ok(());
        }
        {
            let cache = self.toolbox_features.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(have) = cache.get(sandbox_id) {
                if features.iter().all(|feature| have.contains(*feature)) {
                    return Ok(());
                }
            }
        }
        let info: Value = self.do_json::<Value, Value>(
            Method::GET,
            &format!("{}/sandboxes/{}/toolbox/version", self.version_prefix(), sandbox_id),
            None,
        )?;
        let have: HashSet<String> = info
            .get("features")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default();
        let missing: Vec<String> = features
            .iter()
            .filter(|feature| !have.contains(**feature))
            .map(|feature| feature.to_string())
            .collect();
        self.toolbox_features
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(sandbox_id.to_string(), have);
        if missing.is_empty() {
            return Ok(());
        }
        Err(Error::UnsupportedFeature(UnsupportedFeatureError {
            sandbox_id: sandbox_id.to_string(),
            features: missing,
            agent_version: info.get("version").and_then(Value::as_str).unwrap_or_default().to_string(),
            runtime: info.get("runtime").and_then(Value::as_str).unwrap_or_default().to_string(),
        }))
    }

    fn do_json<T: Serialize, U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: Option<&T>,
    ) -> Result<U, Error> {
        let (body, _) = self.do_json_headers(method, path, payload)?;
        Ok(body)
    }

    fn do_json_headers<T: Serialize, U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: Option<&T>,
    ) -> Result<(U, reqwest::header::HeaderMap), Error> {
        self.send_json(method, path, payload, RetryPolicy::Idempotent)
    }

    /// How long [`Client::send_json`] sleeps before re-sending. `attempt`
    /// counts from 0, `retry_after` is [`retry_after_hint`]'s result and `r`
    /// is uniform in [0, 1). Without a usable header it is the exponential
    /// backoff ±25%; with one, see [`wait_for_hint`].
    fn retry_wait(&self, attempt: i32, retry_after: Option<&str>, now: SystemTime, r: f64) -> Duration {
        let base_delay = self.retry_config.base_delay_ms.unwrap_or(200);
        let max_delay = self.retry_config.max_delay_ms.unwrap_or(5000);
        let factor = 1u64.checked_shl(attempt.max(0) as u32).unwrap_or(u64::MAX);
        let backoff = Duration::from_millis(base_delay.saturating_mul(factor).min(max_delay));
        let limit = self
            .retry_config
            .max_retry_after_ms
            .unwrap_or(DEFAULT_MAX_RETRY_AFTER_MS);
        if limit > 0 {
            if let Some(hint) = retry_after.and_then(|value| parse_retry_after(value, now)) {
                return wait_for_hint(hint, backoff, Duration::from_millis(limit), r);
            }
        }
        backoff.mul_f64(0.75 + 0.5 * r)
    }

    fn send_json<T: Serialize, U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: Option<&T>,
        policy: RetryPolicy,
    ) -> Result<(U, reqwest::header::HeaderMap), Error> {
        self.send_json_with_headers(method, path, payload, policy, &[])
    }

    /// [`Client::send_json`] with extra request headers, set on every
    /// attempt so a retry carries them unchanged.
    fn send_json_with_headers<T: Serialize, U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: Option<&T>,
        policy: RetryPolicy,
        headers: &[(&str, &str)],
    ) -> Result<(U, reqwest::header::HeaderMap), Error> {
        self.send_json_done(method, path, payload, policy, headers, None)
    }

    /// [`Client::send_json_with_headers`] for a call whose retry can find
    /// its own work done: a delete finds the path gone, a mkdir its folder.
    /// When a re-sent attempt (never the first) gets an error carrying the
    /// toolbox error code `done_code`, the first attempt's reply was lost
    /// and the call succeeds as an empty reply.
    fn send_json_done<T: Serialize, U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: Option<&T>,
        policy: RetryPolicy,
        headers: &[(&str, &str)],
        done_code: Option<&str>,
    ) -> Result<(U, reqwest::header::HeaderMap), Error> {
        self.send_with_retry(method, path, policy, headers, done_code, |builder| match payload {
            Some(body) => builder.json(body),
            None => builder,
        })
    }

    /// The retry loop behind every request with a body that can be sent
    /// again: `body` adds the body to each attempt's request, so a body that
    /// is consumed when sent (a multipart form) is built afresh each time.
    fn send_with_retry<U: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        policy: RetryPolicy,
        headers: &[(&str, &str)],
        done_code: Option<&str>,
        body: impl Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    ) -> Result<(U, reqwest::header::HeaderMap), Error> {
        let Some(response) = self.send_raw_with_retry(method, path, policy, headers, done_code, body)? else {
            let body = serde_json::from_str("null").map_err(Error::SerdeJson)?;
            return Ok((body, reqwest::header::HeaderMap::new()));
        };
        let headers = response.headers().clone();
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            let body = serde_json::from_str("null").map_err(Error::SerdeJson)?;
            return Ok((body, headers));
        }
        // A success may come with no body at all (the toolbox's mkdir
        // answers a bare 201): read it as null.
        let text = response.text().map_err(Error::Reqwest)?;
        let text = if text.trim().is_empty() { "null" } else { text.as_str() };
        Ok((serde_json::from_str(text).map_err(Error::SerdeJson)?, headers))
    }

    /// The retry loop itself. It returns the first successful response with
    /// its body unread (a download streams it), or `None` when a retry found
    /// its work done (`done_code`). Nothing is retried once a response is
    /// returned.
    fn send_raw_with_retry(
        &self,
        method: Method,
        path: &str,
        policy: RetryPolicy,
        headers: &[(&str, &str)],
        done_code: Option<&str>,
        body: impl Fn(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    ) -> Result<Option<reqwest::blocking::Response>, Error> {
        let max_retries = self.retry_config.max_retries.unwrap_or(3);

        // done_code counts only after an attempt whose reply was lost (a
        // dropped connection, 502 or 504): that attempt may have done the
        // work. A 421, 429 or 503 is answered before any work, so after one
        // a delete of a path that was never there still reports it.
        let mut may_have_run = false;
        let mut attempt = 0;
        loop {
            let mut retry_after = None;
            let sent = self.send_routed(&method, path, true, |builder| {
                let mut builder = body(builder);
                for (name, value) in headers {
                    builder = builder.header(*name, *value);
                }
                builder
            });

            match sent {
                Ok((response, cell_answer)) => {
                    let earlier_may_have_run = may_have_run;
                    may_have_run |= matches!(response.status().as_u16(), 502 | 504);
                    let retries = !cell_answer && policy.retries_status(response.status());
                    if let (Some(code), true) = (done_code, earlier_may_have_run && !response.status().is_success()) {
                        let status = response.status();
                        let hint = retry_after_hint(&response);
                        let header_retry_after = response
                            .headers()
                            .get(reqwest::header::RETRY_AFTER)
                            .and_then(|value| value.to_str().ok())
                            .map(String::from);
                        let body = response.text().unwrap_or_default();
                        let err = ApiError::from_response(status, header_retry_after.as_deref(), &body);
                        if err.code() == Some(code) {
                            return Ok(None);
                        }
                        if attempt >= max_retries || !retries {
                            return Err(Error::Api(err));
                        }
                        retry_after = hint;
                    } else if attempt < max_retries && retries {
                        // Fall through to retry logic; dropping the response
                        // frees the connection before the wait.
                        retry_after = retry_after_hint(&response);
                    } else {
                        return self.handle_response(response).map(Some);
                    }
                }
                Err(err) => {
                    if attempt >= max_retries || !policy.retries_error(&err) {
                        return Err(Error::Reqwest(err));
                    }
                    // is_connect fails before a byte of the request is written.
                    may_have_run |= !err.is_connect();
                }
            }

            // A 429 or 503 waits as long as its Retry-After asks, within
            // max_retry_after_ms. The client is blocking, so nothing can
            // interrupt this sleep; the cap is what bounds it.
            std::thread::sleep(self.retry_wait(
                attempt,
                retry_after.as_deref(),
                SystemTime::now(),
                rand::random::<f64>(),
            ));
            attempt += 1;
        }
    }

    /// Sends one attempt to the cell that holds the path's sandbox: the one
    /// this client learned for it, else the configured base URL.
    ///
    /// A cell answers 421 + [`CELL_ENDPOINT_HEADER`] before doing any work,
    /// so the request goes to the named cell once, under any retry policy,
    /// when `resend` says its body can be built again. The cell is
    /// remembered either way, so a caller's own retry of a one-shot body
    /// goes to the right place. The flag is true for a cell answer that must
    /// reach the caller as it is (a second hop, a downgrade to http, a body
    /// that cannot be re-sent): the retry loop would only repeat it.
    fn send_routed(
        &self,
        method: &Method,
        path: &str,
        resend: bool,
        mut build: impl FnMut(reqwest::blocking::RequestBuilder) -> reqwest::blocking::RequestBuilder,
    ) -> Result<(reqwest::blocking::Response, bool), reqwest::Error> {
        let sandbox = cells::sandbox_of(path, self.version_prefix());
        let mut cell = sandbox.as_deref().and_then(|id| self.cells.get(id));
        let mut send = |base: &str| {
            build(self.inner.request(method.clone(), format!("{}{}", base, path)).authorize(self)).send()
        };
        let mut response = send(cell.as_deref().unwrap_or(&self.api_url))?;
        let Some(id) = sandbox.as_deref() else {
            return Ok((response, false));
        };
        let mut cell_answer = false;
        match cells::cell_hint(response.status(), response.headers(), &self.api_url) {
            CellHint::None => {}
            CellHint::Downgrade => cell_answer = true,
            CellHint::Follow(next) => {
                self.cells.remember(id, &next);
                if resend {
                    response = send(&next)?;
                    // No chains: a second cell redirect is the caller's error.
                    cell_answer = cells::cell_hint(response.status(), response.headers(), &self.api_url) != CellHint::None;
                    cell = Some(next);
                } else {
                    cell_answer = true;
                }
            }
        }
        // The sandbox may have been deleted; the configured base finds its
        // cell again if not. Any 404 counts (a missing file too): telling
        // them apart is not worth a wrong guess, and a wrong forget costs
        // only one more 421 round trip.
        if let (Some(cell), reqwest::StatusCode::NOT_FOUND) = (cell.as_deref(), response.status()) {
            self.cells.forget(id, cell);
        }
        Ok((response, cell_answer))
    }

    fn handle_response(
        &self,
        response: reqwest::blocking::Response,
    ) -> Result<reqwest::blocking::Response, Error> {
        if response.status().is_success() {
            Ok(response)
        } else {
            let status = response.status();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(String::from);
            let body = response.text().unwrap_or_default();
            Err(Error::Api(ApiError::from_response(
                status,
                retry_after.as_deref(),
                &body,
            )))
        }
    }
}

async fn run_exec_stream(
    dial: WsDial,
    sandbox_id: String,
    options: ExecStreamOptions,
    mut control_rx: tokio::sync::mpsc::UnboundedReceiver<ControlMessage>,
) -> Result<ExecExitInfo, Error> {
    let route = format!(
        "{}/sandboxes/{}/toolbox/process/exec/stream",
        dial.api_version.path_prefix(),
        urlencoding::encode(&sandbox_id)
    );
    let stream = dial
        .connect(&route, |err| decorate_ws_handshake("exec stream", err))
        .await?;
    let (mut write, mut read) = stream.split();

    let start = ExecStreamStartRequest {
        command: options.command.clone(),
        argv: options.argv.clone(),
        workdir: options.workdir.clone(),
        env: options.env.clone(),
        tty: options.tty,
        cols: options.cols,
        rows: options.rows,
    };
    write
        .send(Message::Text(serde_json::to_string(&start)?.into()))
        .await?;

    loop {
        tokio::select! {
            Some(control) = control_rx.recv() => {
                match control {
                    ControlMessage::Binary(data) => write.send(Message::Binary(data.into())).await?,
                    ControlMessage::Text(text) => write.send(Message::Text(text.into())).await?,
                }
            }
            message = read.next() => {
                match message {
                    Some(Ok(Message::Binary(payload))) => {
                        if payload.is_empty() {
                            continue;
                        }
                        let stream_kind = payload[0];
                        let chunk = payload[1..].to_vec();
                        match stream_kind {
                            STREAM_PREFIX_STDOUT => {
                                if let Some(callback) = &options.on_stdout {
                                    callback(chunk);
                                }
                            }
                            STREAM_PREFIX_STDERR => {
                                if let Some(callback) = &options.on_stderr {
                                    callback(chunk);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        let payload: ExecStreamServerMessage = serde_json::from_str(text.as_ref())?;
                        if payload.kind == "exit" {
                            return Ok(ExecExitInfo {
                                code: payload.code.unwrap_or(0),
                                signal: payload.signal,
                            });
                        }
                        if payload.kind == "error" {
                            let message = payload.message.unwrap_or_else(|| "stream error".to_string());
                            if let Some(callback) = &options.on_error {
                                callback(message.clone());
                            }
                            return Err(Error::Client(message));
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => return Err(Error::Client("stream closed before exit".to_string())),
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return Err(Error::WebSocket(err)),
                }
            }
        }
    }
}

async fn run_session_attach(
    dial: WsDial,
    sandbox_id: String,
    session_id: String,
    options: SessionAttachOptions,
    mut control_rx: tokio::sync::mpsc::UnboundedReceiver<ControlMessage>,
) -> Result<ExecExitInfo, Error> {
    let route = format!(
        "{}/sandboxes/{}/sessions/{}/attach",
        dial.api_version.path_prefix(),
        urlencoding::encode(&sandbox_id),
        urlencoding::encode(&session_id)
    );
    let stream = dial
        .connect(&route, |err| decorate_ws_handshake("session attach", err))
        .await?;
    let (mut write, mut read) = stream.split();

    if let (Some(cols), Some(rows)) = (options.cols, options.rows) {
        if cols > 0 && rows > 0 {
            write
                .send(Message::Text(
                    serde_json::json!({ "type": "resize", "cols": cols, "rows": rows })
                        .to_string()
                        .into(),
                ))
                .await?;
        }
    }

    loop {
        tokio::select! {
            Some(control) = control_rx.recv() => {
                match control {
                    ControlMessage::Binary(data) => write.send(Message::Binary(data.into())).await?,
                    ControlMessage::Text(text) => write.send(Message::Text(text.into())).await?,
                }
            }
            message = read.next() => {
                match message {
                    Some(Ok(Message::Binary(payload))) => {
                        if payload.is_empty() {
                            continue;
                        }
                        let stream_kind = payload[0];
                        let chunk = payload[1..].to_vec();
                        match stream_kind {
                            STREAM_PREFIX_STDOUT => {
                                if let Some(callback) = &options.on_stdout {
                                    callback(chunk);
                                }
                            }
                            STREAM_PREFIX_STDERR => {
                                if let Some(callback) = &options.on_stderr {
                                    callback(chunk);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        let payload: ExecStreamServerMessage = serde_json::from_str(text.as_ref())?;
                        if payload.kind == "exit" {
                            let exit = ExecExitInfo {
                                code: payload.code.unwrap_or(0),
                                signal: payload.signal,
                            };
                            if let Some(callback) = &options.on_exit {
                                callback(exit.clone());
                            }
                            return Ok(exit);
                        }
                        if payload.kind == "error" {
                            let message = payload.message.unwrap_or_else(|| "session error".to_string());
                            if let Some(callback) = &options.on_error {
                                callback(message.clone());
                            }
                            return Err(Error::Client(message));
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => return Err(Error::Client("session stream closed before exit".to_string())),
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return Err(Error::WebSocket(err)),
                }
            }
        }
    }
}

/// How long a file watch waits for the agent to say the watch is armed.
const FILE_WATCH_START_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs the wait for the start frame, giving up after `limit`.
async fn within_file_watch_start<F>(limit: Duration, wait_for_start: F) -> Result<(), Error>
where
    F: std::future::Future<Output = Result<(), Error>>,
{
    match tokio::time::timeout(limit, wait_for_start).await {
        Ok(started) => started,
        Err(_) => Err(Error::Client(format!("file watch did not start within {:?}", limit))),
    }
}

async fn run_file_watch(
    dial: WsDial,
    sandbox_id: String,
    path: String,
    options: WatchOptions,
    mut on_event: impl FnMut(FileEvent),
    ready: &mut Option<mpsc::Sender<Result<(), Error>>>,
    mut stop_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> Result<(), Error> {
    let mut route = format!(
        "{}/sandboxes/{}/toolbox/files/watch?path={}",
        dial.api_version.path_prefix(),
        urlencoding::encode(&sandbox_id),
        urlencoding::encode(&path)
    );
    if options.recursive {
        route.push_str("&recursive=true");
    }
    let stream = dial
        .connect(&route, |err| file_watch_handshake_error(&sandbox_id, err))
        .await?;
    let (mut write, mut read) = stream.split();

    // The watch is in place only once the start frame arrives; returning
    // before it would lose a change the caller makes right away. The wait is
    // bounded: a proxy that accepts the upgrade and then goes quiet would
    // otherwise block the caller forever. Later reads are not bounded, since
    // a quiet folder sends nothing for as long as it stays quiet.
    let wait_for_start = async {
        loop {
            match read.next().await {
                Some(Ok(Message::Text(text))) => {
                    let frame: FileWatchServerFrame = serde_json::from_str(text.as_ref())?;
                    match frame.kind.as_str() {
                        "start" => return Ok::<(), Error>(()),
                        "end" => return Err(file_watch_ended(frame.reason)),
                        _ => {}
                    }
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err(Error::Client("file watch closed before it started".to_string()))
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => return Err(Error::WebSocket(err)),
            }
        }
    };
    within_file_watch_start(FILE_WATCH_START_TIMEOUT, wait_for_start).await?;
    if let Some(ready_tx) = ready.take() {
        let _ = ready_tx.send(Ok(()));
    }

    loop {
        tokio::select! {
            // stop(), or the handle dropped (recv gives None).
            _ = stop_rx.recv() => {
                let _ = write.send(Message::Close(None)).await;
                return Ok(());
            }
            message = read.next() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        let frame: FileWatchServerFrame = serde_json::from_str(text.as_ref())?;
                        match frame.kind.as_str() {
                            "events" => frame.events.into_iter().for_each(&mut on_event),
                            "end" => return Err(file_watch_ended(frame.reason)),
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Err(Error::Client("file watch stream closed before the watch ended".to_string()))
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return Err(Error::WebSocket(err)),
                }
            }
        }
    }
}

/// The sandbox ended the watch on its own: the folder was removed or moved.
fn file_watch_ended(reason: Option<String>) -> Error {
    Error::Client(
        reason
            .filter(|reason| !reason.trim().is_empty())
            .unwrap_or_else(|| "file watch ended".to_string()),
    )
}

/// Maps a refused watch handshake to an error. A 404 that toolboxd marks
/// as "no such route" (the `X-Toolbox-Route: none` header, or the bare
/// `not found` an agent sends from before the header existed) means the
/// agent predates file watching. sandboxd's own 404 says "sandbox not
/// found" and a missing path "path not found: ...", so neither is taken for
/// it. Every other refusal is the server's [`ApiError`].
fn file_watch_handshake_error(sandbox_id: &str, err: WebSocketError) -> Error {
    let response = match err {
        WebSocketError::Http(response) => response,
        other => return Error::WebSocket(other),
    };
    let status = response.status();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(String::from)
    };
    let route_missing = header("X-Toolbox-Route").is_some_and(|value| value.trim() == "none");
    let retry_after = header("Retry-After");
    let body = String::from_utf8_lossy(response.body().as_deref().unwrap_or_default()).to_string();
    let api = ApiError::from_response(status, retry_after.as_deref(), &body);
    if status == reqwest::StatusCode::NOT_FOUND && (route_missing || api.message() == "not found") {
        return Error::UnsupportedFeature(UnsupportedFeatureError {
            sandbox_id: sandbox_id.to_string(),
            features: vec![FILE_WATCH_FEATURE.to_string()],
            agent_version: String::new(),
            runtime: String::new(),
        });
    }
    Error::Api(api)
}

// decorate_ws_handshake unwraps tungstenite's Http error variant so the
// caller sees the actual status + body the server returned (e.g.
// "status=502, body=\"toolbox unavailable\"") instead of just
// "Http error: 502 Bad Gateway".
// Renders the tag filter as the server's `?tag.<key>=<value>` wire format.
// The `tag.` prefix is literal — parseTagFilter on the server inspects the
// decoded query key — so only the user-supplied key and value get
// percent-encoded. An empty map returns "" so the URL is byte-identical to
// the pre-filter call (no stray trailing "?"). Map iteration order is
// unspecified; the server treats every `tag.*` pair as an AND clause so the
// emitted order does not affect the response.
fn build_sandbox_query(tags: &std::collections::HashMap<String, String>, include_env: bool) -> String {
    if tags.is_empty() && !include_env {
        return String::new();
    }
    let mut out = String::from("?");
    let mut first = true;
    for (key, value) in tags {
        if !first {
            out.push('&');
        }
        first = false;
        out.push_str("tag.");
        out.push_str(&urlencoding::encode(key));
        out.push('=');
        out.push_str(&urlencoding::encode(value));
    }
    if include_env {
        if !first {
            out.push('&');
        }
        out.push_str("include_env=true");
    }
    out
}

fn append_query_param(path: &str, key: &str, value: &str) -> String {
    if value.trim().is_empty() {
        return path.to_string();
    }
    let sep = if path.contains('?') { '&' } else { '?' };
    format!(
        "{}{}{}={}",
        path,
        sep,
        urlencoding::encode(key),
        urlencoding::encode(value)
    )
}

fn decorate_ws_handshake(label: &str, err: WebSocketError) -> Error {
    match err {
        WebSocketError::Http(response) => {
            let status = response.status();
            let body = response.into_body().unwrap_or_default();
            let body_str = String::from_utf8_lossy(&body);
            let trimmed = body_str.trim();
            if trimmed.is_empty() {
                Error::Client(format!(
                    "{} websocket handshake failed: status={}",
                    label, status
                ))
            } else {
                Error::Client(format!(
                    "{} websocket handshake failed: status={}, body={:?}",
                    label, status, trimmed
                ))
            }
        }
        other => Error::WebSocket(other),
    }
}

fn websocket_url(base_url: &str, path: &str) -> Result<String, Error> {
    let mut parsed = reqwest::Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), path))
        .map_err(|err| Error::Client(format!("invalid API URL: {}", err)))?;
    match parsed.scheme() {
        "http" => {
            let _ = parsed.set_scheme("ws");
        }
        "https" => {
            let _ = parsed.set_scheme("wss");
        }
        "ws" | "wss" => {}
        other => return Err(Error::Client(format!("unsupported API URL scheme: {}", other))),
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread;
    use tokio_tungstenite::accept_async;

    fn spawn_json_server(body: String) -> (String, std::sync::mpsc::Receiver<String>) {
        spawn_response_server("200 OK", "application/json", body.into_bytes())
    }

    fn spawn_response_server(
        status_line: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        spawn_response_server_with_headers(status_line, content_type, "", body)
    }

    /// [`spawn_response_server`] with `extra_headers` (each line ending in
    /// `\r\n`) added to the response head.
    fn spawn_response_server_with_headers(
        status_line: &str,
        content_type: &str,
        extra_headers: &str,
        body: Vec<u8>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        let status_line = status_line.to_string();
        let content_type = content_type.to_string();
        let extra_headers = extra_headers.to_string();

        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("server should accept");
            let request = read_http_request(&mut stream);
            request_tx.send(request).expect("request should be sent");

            let response = format!(
                "HTTP/1.1 {}\r\n{}Content-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status_line,
                extra_headers,
                content_type,
                body.len(),
            );
            stream
                .write_all(response.as_bytes())
                .expect("response should write");
            stream.write_all(&body).expect("response body should write");
        });

        (format!("http://{}", addr), request_rx)
    }

    /// One scripted answer per accepted connection.
    enum Reply {
        /// Read the whole request, then close without answering, as a daemon
        /// or proxy that dies mid-call does.
        Hangup,
        Json {
            status: &'static str,
            body: String,
            delay: Duration,
        },
        /// A refusal carrying a `Retry-After` header (none when `None`).
        Paced {
            status: &'static str,
            retry_after: Option<String>,
        },
        /// A 421 naming another cell in [`CELL_ENDPOINT_HEADER`].
        Cell(String),
    }

    impl Reply {
        fn ok(body: String) -> Self {
            Reply::Json { status: "200 OK", body, delay: Duration::ZERO }
        }

        fn status(status: &'static str) -> Self {
            Reply::Json {
                status,
                body: r#"{"error":"scripted"}"#.to_string(),
                delay: Duration::ZERO,
            }
        }
    }

    /// Serves `script` one connection at a time and counts the requests it
    /// read. The last reply repeats for every further connection, so a client
    /// that re-sends more than expected is counted rather than refused.
    fn spawn_scripted_server(script: Vec<Reply>) -> (String, Arc<AtomicUsize>) {
        let (url, hits, _) = spawn_recording_scripted_server(script);
        (url, hits)
    }

    /// [`spawn_scripted_server`] that also keeps every raw request it read.
    fn spawn_recording_scripted_server(
        script: Vec<Reply>,
    ) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server_requests = requests.clone();
        thread::spawn(move || {
            for (i, stream) in listener.incoming().enumerate() {
                let Ok(mut stream) = stream else { continue };
                let request = read_http_request(&mut stream);
                server_requests.lock().expect("requests lock").push(request);
                server_hits.fetch_add(1, Ordering::SeqCst);
                let paced_body = r#"{"error":"busy","code":"overloaded"}"#.to_string();
                let cell_body = r#"{"error":"sandbox lives in another cell"}"#.to_string();
                let (status, body, delay, extra) = match &script[i.min(script.len() - 1)] {
                    Reply::Hangup => continue,
                    Reply::Json { status, body, delay } => (*status, body, *delay, String::new()),
                    Reply::Paced { status, retry_after } => (
                        *status,
                        &paced_body,
                        Duration::ZERO,
                        retry_after
                            .as_ref()
                            .map(|v| format!("Retry-After: {}\r\n", v))
                            .unwrap_or_default(),
                    ),
                    Reply::Cell(endpoint) => (
                        "421 Misdirected Request",
                        &cell_body,
                        Duration::ZERO,
                        format!("{}: {}\r\n", CELL_ENDPOINT_HEADER, endpoint),
                    ),
                };
                thread::sleep(delay);
                let head = format!(
                    "HTTP/1.1 {}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    extra,
                    body.len()
                );
                // The client may have given up already; that is the point
                // of some scripts, so a failed write is not an error.
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        (format!("http://{}", addr), hits, requests)
    }

    /// Retries in milliseconds, so a test that counts re-sends stays fast.
    fn fast_retry_client(url: &str) -> Client {
        Client::with_config(
            ClientConfig {
                api_url: Some(url.to_string()),
                pat_token: Some("pat-token".to_string()),
                retry: Some(RetryConfig {
                    max_retries: Some(3),
                    base_delay_ms: Some(1),
                    max_delay_ms: Some(5),
                    max_retry_after_ms: None,
                }),
                ..Default::default()
            },
            ApiVersion::V1,
        )
        .expect("client should build")
    }

    fn exec_ok_json() -> String {
        serde_json::json!({"stdout": "", "stderr": "", "exit_code": 0, "duration_ms": 1}).to_string()
    }

    fn spawn_create_with_image_server() -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (request_tx, request_rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("server should accept");
                let request = read_http_request(&mut stream);
                request_tx
                    .send(request.clone())
                    .expect("request should be sent");

                let body = if request.starts_with("POST /v1/images/build HTTP/1.1\r\n") {
                    serde_json::json!({ "image": "aerolvm-build/abc123:latest" })
                        .to_string()
                        .into_bytes()
                } else if request.starts_with("POST /v1/sandboxes HTTP/1.1\r\n") {
                    serde_json::json!({
                        "id": "sb-from-image",
                        "image": "aerolvm-build/abc123:latest",
                        "status": "started",
                        "public_url": "https://sb-from-image.example.com",
                        "cpu": 2,
                        "memory_mb": 2048,
                        "disk_gb": 20,
                        "os_user": "root",
                        "network_block_all": false,
                        "toolbox_enabled": true,
                        "exposed_ports": [],
                        "created_at": "2026-05-07T10:00:00Z",
                        "updated_at": "2026-05-07T10:00:00Z",
                        "last_active_at": "2026-05-07T10:00:00Z"
                    })
                    .to_string()
                    .into_bytes()
                } else {
                    panic!("unexpected request: {}", request);
                };

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len(),
                );
                stream
                    .write_all(response.as_bytes())
                    .expect("response should write");
                stream.write_all(&body).expect("response body should write");
            }
        });

        (format!("http://{}", addr), request_rx)
    }

    fn spawn_session_attach_server() -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        listener
            .set_nonblocking(true)
            .expect("listener should be non-blocking");
        let (control_tx, control_rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let runtime = Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime should build");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)
                    .expect("tokio listener should build");
                let (stream, _) = listener.accept().await.expect("server should accept");
                let ws_stream = accept_async(stream).await.expect("websocket should accept");
                let (mut write, mut read) = ws_stream.split();

                for _ in 0..4 {
                    match read.next().await {
                        Some(Ok(Message::Text(text))) => {
                            control_tx
                                .send(text.to_string())
                                .expect("text control should send");
                        }
                        Some(Ok(Message::Binary(payload))) => {
                            control_tx
                                .send(format!("binary:{}", String::from_utf8_lossy(&payload)))
                                .expect("binary control should send");
                        }
                        Some(Ok(_)) => {}
                        Some(Err(err)) => panic!("websocket read failed: {}", err),
                        None => panic!("websocket closed early"),
                    }
                }

                write
                    .send(Message::Binary(
                        [vec![STREAM_PREFIX_STDOUT], b"hello".to_vec()]
                            .concat()
                            .into(),
                    ))
                    .await
                    .expect("stdout frame should send");
                write
                    .send(Message::Binary(
                        [vec![STREAM_PREFIX_STDERR], b"warn".to_vec()]
                            .concat()
                            .into(),
                    ))
                    .await
                    .expect("stderr frame should send");
                write
                    .send(Message::Text(
                        serde_json::json!({ "type": "exit", "code": 0, "signal": "TERM" })
                            .to_string()
                            .into(),
                    ))
                    .await
                    .expect("exit frame should send");
            });
        });

        (format!("http://{}", addr), control_rx)
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut buffer = Vec::new();
        let mut header_end = None;
        let mut content_length = 0usize;
        let mut chunked = false;

        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).expect("request should read");
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);

            if header_end.is_none() {
                if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&buffer[..end]);
                    for line in headers.lines() {
                        if let Some(value) = line.split_once(':') {
                            if value.0.eq_ignore_ascii_case("content-length") {
                                content_length = value.1.trim().parse::<usize>().unwrap_or(0);
                            }
                            // A streamed body (a reader upload) has no length.
                            if value.0.eq_ignore_ascii_case("transfer-encoding")
                                && value.1.trim().eq_ignore_ascii_case("chunked")
                            {
                                chunked = true;
                            }
                        }
                    }
                }
            }

            if let Some(end) = header_end {
                if chunked {
                    if buffer[end..].ends_with(b"0\r\n\r\n") {
                        break;
                    }
                } else if buffer.len() >= end + content_length {
                    break;
                }
            }
        }

        String::from_utf8_lossy(&buffer).to_string()
    }

    fn minimal_create_options() -> CreateOptions {
        CreateOptions {
            image: "ubuntu:22.04".to_string(),
            cpu: None,
            memory_mb: None,
            disk_gb: None,
            env: None,
            os_user: None,
            network_block_all: None,
            network_allow_out: None,
            network_deny_out: None,
            egress_profiles: None,
            network_egress_mode: None,
            network_egress_rules: None,
            allow_public_traffic: None,
            mask_request_host: None,
            network_bytes_in_limit: None,
            network_bytes_out_limit: None,
            registry: None,
            container_command: None,
            mounts: None,
            platform_volumes: None,
            lifecycle: None,
            failover: None,
            placement: None,
            runtime: None,
            template_id: None,
            gpus: None,
            custom_domains: None,
            durability: None,
            module_ref: None,
            tenant_id: None,
            name: None,
            tags: None,
            idempotency_key: None,
            identity: None,
            confidential: None,
        }
    }

    fn request_json_body(request: &str) -> serde_json::Value {
        let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        serde_json::from_str(body).expect("request body should be valid JSON")
    }

    #[test]
    fn create_options_omits_allow_public_traffic_when_unset() {
        let opts = minimal_create_options();
        let value = serde_json::to_value(&opts).expect("serialize create options");
        assert!(value.get("allow_public_traffic").is_none());
    }

    #[test]
    fn create_options_serializes_selective_egress() {
        let mut opts = minimal_create_options();
        opts.network_allow_out = Some(vec!["1.1.1.0/24".to_string(), "8.8.8.8/32".to_string()]);
        opts.allow_public_traffic = Some(false);
        let value = serde_json::to_value(&opts).expect("serialize create options");
        assert_eq!(
            value["network_allow_out"],
            serde_json::json!(["1.1.1.0/24", "8.8.8.8/32"])
        );
        assert_eq!(value["allow_public_traffic"], serde_json::json!(false));
        // network_deny_out is None, so skip_serializing_if omits it entirely.
        assert!(value.get("network_deny_out").is_none());
    }

    #[test]
    fn create_options_serializes_platform_volumes() {
        let mut opts = minimal_create_options();
        opts.platform_volumes = Some(vec![
            PlatformVolumeMount {
                name: "data".to_string(),
                path: "/workspace".to_string(),
                read_only: None,
                delete_with_sandbox: None,
            },
            PlatformVolumeMount {
                name: "cache".to_string(),
                path: "/cache".to_string(),
                read_only: Some(true),
                delete_with_sandbox: None,
            },
            PlatformVolumeMount {
                name: "scratch".to_string(),
                path: "/scratch".to_string(),
                delete_with_sandbox: Some(true),
                ..Default::default()
            },
        ]);
        let value = serde_json::to_value(&opts).expect("serialize create options");
        assert_eq!(value["platform_volumes"][0]["name"], serde_json::json!("data"));
        assert_eq!(
            value["platform_volumes"][0]["path"],
            serde_json::json!("/workspace")
        );
        // read_only is None on the first => omitted; Some(true) on the second.
        assert!(value["platform_volumes"][0].get("read_only").is_none());
        assert_eq!(
            value["platform_volumes"][1]["read_only"],
            serde_json::json!(true)
        );
        // delete_with_sandbox follows the same rule.
        assert!(value["platform_volumes"][0]
            .get("delete_with_sandbox")
            .is_none());
        assert_eq!(
            value["platform_volumes"][2]["delete_with_sandbox"],
            serde_json::json!(true)
        );
        // Unset by default => skip_serializing_if omits the field.
        let plain = serde_json::to_value(minimal_create_options()).expect("serialize");
        assert!(plain.get("platform_volumes").is_none());
    }

    #[test]
    fn create_options_serializes_mask_request_host() {
        let mut opts = minimal_create_options();
        opts.mask_request_host = Some("localhost".to_string());
        let value = serde_json::to_value(&opts).expect("serialize create options");
        assert_eq!(value["mask_request_host"], serde_json::json!("localhost"));
        // Unset by default => skip_serializing_if omits it.
        let plain = serde_json::to_value(minimal_create_options()).expect("serialize");
        assert!(plain.get("mask_request_host").is_none());
    }

    #[test]
    fn new_client_uses_environment_defaults() {
        std::env::set_var("SB_PAT_TOKEN", "env-pat");
        std::env::set_var("SB_API_URL", "https://sandbox.example.com/");

        let client = Client::new(None, None).expect("client should build");

        assert_eq!(client.pat_token, "env-pat");
        assert_eq!(client.api_url, "https://sandbox.example.com");
    }

    #[test]
    fn websocket_url_switches_schemes() {
        let ws = websocket_url(
            "https://sandbox.example.com",
            "/v1/sandboxes/sb/toolbox/process/exec/stream",
        )
        .expect("ws url");
        assert_eq!(
            ws,
            "wss://sandbox.example.com/v1/sandboxes/sb/toolbox/process/exec/stream"
        );
    }

    // 421: an owner answered for a sandbox it doesn't hold (connection
    // coalescing or a stale route). The server closes the connection, so
    // the retry reconnects and the ingress re-routes it.
    #[test]
    fn get_retries_421_misdirected_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let body = serde_json::json!({
            "id": "sb-421",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-421.example.com",
            "cpu": 1,
            "memory_mb": 512,
            "disk_gb": 10,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T10:00:00Z",
            "last_active_at": "2026-05-07T10:00:00Z"
        })
        .to_string();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server_hits = hits.clone();
        thread::spawn(move || {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().expect("server should accept");
                let _ = read_http_request(&mut stream);
                server_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (status, payload) = if i == 0 {
                    (
                        "421 Misdirected Request",
                        r#"{"error":"misdirected request; reconnect"}"#.to_string(),
                    )
                } else {
                    ("200 OK", body.clone())
                };
                let head = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    payload.len()
                );
                stream
                    .write_all(head.as_bytes())
                    .expect("head should write");
                stream
                    .write_all(payload.as_bytes())
                    .expect("body should write");
            }
        });
        let client = Client::new(Some(&format!("http://{}", addr)), Some("pat-token"))
            .expect("client should build");
        let sandbox = client
            .get("sb-421")
            .expect("421 should be retried to success");
        assert_eq!(sandbox.data.id, "sb-421");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    // The proven failure: a 40 s exec ran four times because a transport
    // error after the POST was sent re-sent it. Once the server has read the
    // request, the failure must reach the caller with the command sent once.
    #[test]
    fn exec_does_not_resend_after_the_request_was_sent() {
        let (url, hits) = spawn_scripted_server(vec![Reply::Hangup]);
        let err = fast_retry_client(&url)
            .exec("sb-1", ExecRequest::from("sleep 40"))
            .expect_err("a hangup after the request was sent must surface");
        assert!(matches!(err, Error::Reqwest(_)), "unexpected error: {}", err);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    // 429 and 503 are refusals before any work, so exec re-sends them; 421,
    // 502 and 504 can follow a command that already started, so they surface.
    #[test]
    fn exec_retries_only_up_front_refusal_statuses() {
        for (status, retried) in [
            ("429 Too Many Requests", true),
            ("503 Service Unavailable", true),
            ("421 Misdirected Request", false),
            ("502 Bad Gateway", false),
            ("504 Gateway Timeout", false),
        ] {
            let (url, hits) =
                spawn_scripted_server(vec![Reply::status(status), Reply::ok(exec_ok_json())]);
            let result = fast_retry_client(&url).exec("sb-1", ExecRequest::from("true"));
            assert_eq!(result.is_ok(), retried, "{}: {:?}", status, result.as_ref().err());
            assert_eq!(hits.load(Ordering::SeqCst), if retried { 2 } else { 1 }, "{}", status);
        }
    }

    // Refused means the connection never opened, so nothing ran and exec may
    // re-send. Nothing listens, so attempts are counted by time instead: each
    // re-send first sleeps its backoff (at least 75% of 40 + 80 + 160 ms
    // here), while an unretried refusal on loopback returns at once.
    #[test]
    fn exec_retries_connection_refused() {
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("listener should bind")
            .local_addr()
            .expect("listener address")
            .port();
        let client = Client::with_config(
            ClientConfig {
                api_url: Some(format!("http://127.0.0.1:{}", port)),
                pat_token: Some("pat-token".to_string()),
                retry: Some(RetryConfig {
                    max_retries: Some(3),
                    base_delay_ms: Some(40),
                    max_delay_ms: Some(1000),
                    max_retry_after_ms: None,
                }),
                ..Default::default()
            },
            ApiVersion::V1,
        )
        .expect("client should build");
        let started = std::time::Instant::now();
        let err = client
            .exec("sb-1", ExecRequest::from("true"))
            .expect_err("nothing listens on the port");
        let elapsed = started.elapsed();
        assert!(
            matches!(&err, Error::Reqwest(inner) if inner.is_connect()),
            "unexpected error: {}",
            err
        );
        assert!(elapsed >= Duration::from_millis(200), "refusal was not retried: {:?}", elapsed);
    }

    // Every other call is safe to repeat, so an ambiguous failure (the
    // connection dying after the request was read) still re-sends.
    #[test]
    fn get_still_retries_a_hangup_after_the_request_was_sent() {
        let body = named_sandbox_json("sb-1", "web").to_string();
        let (url, hits) = spawn_scripted_server(vec![Reply::Hangup, Reply::ok(body)]);
        let sandbox = fast_retry_client(&url)
            .get("sb-1")
            .expect("get should retry to success");
        assert_eq!(sandbox.data.id, "sb-1");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    fn sandbox_body(id: &str) -> String {
        named_sandbox_json(id, id).to_string()
    }

    fn api_status_of<T: fmt::Debug>(result: Result<T, Error>) -> u16 {
        match result {
            Err(Error::Api(api)) => api.status(),
            other => panic!("want an API error, got {:?}", other),
        }
    }

    // C16: a cell asked about a sandbox another cell holds answers 421 and
    // names that cell. The same request goes there once, under the cell's
    // own path prefix. Exec shows it holds under the retry tier that never
    // re-sends a plain 421: the first cell did no work.
    #[test]
    fn cell_redirect_resends_the_request_to_the_named_cell() {
        let (cell2, cell2_hits, cell2_requests) =
            spawn_recording_scripted_server(vec![Reply::ok(exec_ok_json())]);
        let (cell1, cell1_hits, cell1_requests) =
            spawn_recording_scripted_server(vec![Reply::Cell(format!("{}/cell2/", cell2))]);
        let mut client = fast_retry_client(&format!("{}/edge", cell1));
        client.team = Some("payments".to_string());

        let result = client
            .exec("sb-x", ExecRequest::from("echo hi"))
            .expect("exec should reach cell 2");

        assert_eq!(result.exit_code, 0);
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 1);
        let first = cell1_requests.lock().expect("requests lock")[0].clone();
        let second = cell2_requests.lock().expect("requests lock")[0].clone();
        assert!(
            first.starts_with("POST /edge/v1/sandboxes/sb-x/toolbox/process/execute HTTP/1.1\r\n"),
            "{}",
            first
        );
        assert!(
            second.starts_with("POST /cell2/v1/sandboxes/sb-x/toolbox/process/execute HTTP/1.1\r\n"),
            "{}",
            second
        );
        assert_eq!(header_value(&second, "Authorization"), Some("Bearer pat-token"));
        assert_eq!(header_value(&second, TEAM_HEADER), Some("payments"));
        assert_eq!(header_value(&second, "Content-Type"), header_value(&first, "Content-Type"));
        assert_eq!(request_json_body(&second), request_json_body(&first));
        assert_eq!(request_json_body(&second)["command"], "echo hi");
    }

    // The cell is remembered for that sandbox, by the client and every
    // clone of it (a returned Sandbox); other sandboxes still start at the
    // configured base.
    #[test]
    fn cell_redirect_is_remembered_for_that_sandbox_only() {
        let (cell2, cell2_hits) = spawn_scripted_server(vec![Reply::ok(sandbox_body("sb-x"))]);
        let (cell1, cell1_hits) =
            spawn_scripted_server(vec![Reply::Cell(cell2.clone()), Reply::ok(sandbox_body("sb-y"))]);
        let client = fast_retry_client(&cell1);

        let sandbox = client.get("sb-x").expect("first get follows the redirect");
        assert_eq!(sandbox.data.id, "sb-x");
        client.get("sb-x").expect("second get");
        sandbox.client.get("sb-x").expect("get through the sandbox's client");
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 1, "cell 1 asked again");
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 3);

        assert_eq!(client.get("sb-y").expect("other sandbox").data.id, "sb-y");
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 3);
    }

    // A 421 with no cell header (or one that is not an absolute URL) is the
    // in-cluster kind: retried on the same endpoint as before, nothing
    // remembered.
    #[test]
    fn misdirected_without_a_usable_cell_header_retries_the_same_endpoint() {
        for first in [Reply::status("421 Misdirected Request"), Reply::Cell("cell2.example.com".to_string())] {
            let (url, hits) = spawn_scripted_server(vec![first, Reply::ok(sandbox_body("sb-x"))]);
            let client = fast_retry_client(&url);
            assert_eq!(client.get("sb-x").expect("421 should be retried").data.id, "sb-x");
            assert_eq!(hits.load(Ordering::SeqCst), 2);
            assert_eq!(client.cells.len(), 0);
        }
    }

    // No chains: the named cell answering with yet another cell is the
    // caller's error. Each cell is asked once (the retry loop does not
    // repeat a cell answer) and the third is never dialled.
    #[test]
    fn cell_redirect_is_followed_at_most_once() {
        let (cell3, cell3_hits) = spawn_scripted_server(vec![Reply::ok(sandbox_body("sb-x"))]);
        let (cell2, cell2_hits) = spawn_scripted_server(vec![Reply::Cell(cell3)]);
        let (cell1, cell1_hits) = spawn_scripted_server(vec![Reply::Cell(cell2.clone())]);
        let client = fast_retry_client(&cell1);

        assert_eq!(api_status_of(client.get("sb-x")), 421);
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell3_hits.load(Ordering::SeqCst), 0);
        assert_eq!(client.cells.get("sb-x").as_deref(), Some(cell2.as_str()));
    }

    // An https client never follows a cell to http: that would send its
    // token in clear text. The fake servers speak plain HTTP, so sandbox X
    // is pinned to one of them directly; the https base is never dialled.
    #[test]
    fn cell_redirect_never_downgrades_an_https_client_to_http() {
        let (cell3, cell3_hits) = spawn_scripted_server(vec![Reply::ok(sandbox_body("sb-x"))]);
        let (cell2, cell2_hits) = spawn_scripted_server(vec![Reply::Cell(cell3)]);
        let client = fast_retry_client("https://cell1.invalid");
        client.cells.remember("sb-x", &cell2);

        assert_eq!(api_status_of(client.get("sb-x")), 421);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell3_hits.load(Ordering::SeqCst), 0);
        assert_eq!(client.cells.get("sb-x").as_deref(), Some(cell2.as_str()));
    }

    // A 404 from the remembered cell (the sandbox may be gone) forgets it,
    // so the next call starts at the configured base again.
    #[test]
    fn not_found_from_the_remembered_cell_forgets_it() {
        let (cell2, cell2_hits) =
            spawn_scripted_server(vec![Reply::ok(sandbox_body("sb-x")), Reply::status("404 Not Found")]);
        let (cell1, cell1_hits) =
            spawn_scripted_server(vec![Reply::Cell(cell2.clone()), Reply::ok(sandbox_body("sb-x"))]);
        let client = fast_retry_client(&cell1);

        client.get("sb-x").expect("first get follows the redirect");
        assert_eq!(api_status_of(client.get("sb-x")), 404);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 2);
        assert_eq!(client.cells.get("sb-x"), None);

        client.get("sb-x").expect("third get starts at the configured base");
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 2);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 2);
    }

    // A streamed body cannot be sent twice: the 421 reaches the caller, but
    // the cell is remembered, so the caller's own retry goes to it.
    #[test]
    fn streamed_upload_is_not_resent_but_its_cell_is_remembered() {
        let (cell2, cell2_hits, cell2_requests) =
            spawn_recording_scripted_server(vec![Reply::ok("{}".to_string())]);
        let (cell1, cell1_hits) = spawn_scripted_server(vec![Reply::Cell(cell2.clone())]);
        let client = fast_retry_client(&cell1);
        let upload = || {
            client.upload_file_from(
                "sb-x",
                "/w/a.txt",
                std::io::Cursor::new(b"streamed-bytes".to_vec()),
                UploadFileOptions::default(),
            )
        };

        assert_eq!(api_status_of(upload()), 421);
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 0);
        assert_eq!(client.cells.get("sb-x").as_deref(), Some(cell2.as_str()));

        upload().expect("the caller's retry reaches cell 2");
        assert_eq!(cell1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(cell2_hits.load(Ordering::SeqCst), 1);
        let request = cell2_requests.lock().expect("requests lock")[0].clone();
        assert!(request.starts_with("POST /v1/sandboxes/sb-x/toolbox/files/upload HTTP/1.1\r\n"), "{}", request);
        assert!(request.contains("streamed-bytes"), "{}", request);
    }

    /// Formats `t` as an IMF-fixdate, the HTTP-date form servers send.
    fn format_imf_fixdate(t: SystemTime) -> String {
        const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let secs = t.duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64;
        let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        // Howard Hinnant's civil_from_days.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
        format!(
            "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
            WEEKDAYS[days.rem_euclid(7) as usize],
            day,
            MONTHS[(month - 1) as usize],
            year,
            rem / 3_600,
            rem % 3_600 / 60,
            rem % 60
        )
    }

    #[test]
    fn parse_retry_after_reads_seconds_and_http_dates() {
        // Mon, 02 Nov 2026 12:00:00 GMT
        let now = UNIX_EPOCH + Duration::from_secs(1_793_620_800);
        let secs = |s: u64| Some(Duration::from_secs(s));
        for (value, want) in [
            ("", None),
            ("   ", None),
            ("3", secs(3)),
            (" 3 ", secs(3)),
            ("0", secs(0)),
            ("-1", None),
            ("+3", None),
            ("1.5", None),
            ("soon", None),
            ("99999999999999999999", secs(MAX_RETRY_AFTER_SECS)),
            ("Mon, 02 Nov 2026 12:00:07 GMT", secs(7)),
            ("Mon, 02 Nov 2026 11:59:00 GMT", secs(0)),
            ("Thu, 01 Jan 1960 00:00:00 GMT", secs(0)),
            ("Mon, 32 Nov 2026 12:00:07 GMT", None),
            ("Mon, 02 Foo 2026 12:00:07 GMT", None),
            ("Mon, 02 Nov 2026 12:00:07 UTC", None),
            ("Monday, 02-Nov-26 12:00:07 GMT", None),
            ("Mon, 02 Nov 2026 12:00:07 GMT\u{e9}", None),
        ] {
            assert_eq!(parse_retry_after(value, now), want, "{:?}", value);
        }
        assert_eq!(format_imf_fixdate(now), "Mon, 02 Nov 2026 12:00:00 GMT");
        // Round trip across leap years and month ends.
        for secs in [0u64, 951_782_400, 1_709_208_000, 1_793_620_807, 4_102_444_799] {
            let t = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(parse_imf_fixdate(&format_imf_fixdate(t)), Some(t), "{}", secs);
        }
    }

    #[test]
    fn retry_wait_honours_retry_after_between_backoff_and_cap() {
        let now = UNIX_EPOCH + Duration::from_secs(1_793_620_800);
        let ms = Duration::from_millis;
        let client = |limit: u64| {
            Client::with_config(
                ClientConfig {
                    api_url: Some("http://unused".to_string()),
                    pat_token: Some("pat-token".to_string()),
                    retry: Some(RetryConfig {
                        max_retries: Some(3),
                        base_delay_ms: Some(100),
                        max_delay_ms: Some(1000),
                        max_retry_after_ms: Some(limit),
                    }),
                    ..Default::default()
                },
                ApiVersion::V1,
            )
            .expect("client should build")
        };
        for (name, limit, attempt, header, r, want) in [
            ("no header: backoff minus a quarter", 2000, 0, None, 0.0, ms(75)),
            ("no header: backoff plus a quarter", 2000, 0, None, 1.0, ms(125)),
            ("no header: doubles per attempt", 2000, 2, None, 0.5, ms(400)),
            ("no header: capped by max_delay_ms", 2000, 5, None, 0.5, ms(1000)),
            ("no header: huge attempt saturates", 2000, 200, None, 0.5, ms(1000)),
            ("malformed header falls back", 2000, 0, Some("soon"), 0.0, ms(75)),
            ("seconds: never sooner than asked", 2000, 0, Some("1"), 0.0, ms(1000)),
            ("seconds: at most a fifth later", 2000, 0, Some("1"), 1.0, ms(1200)),
            ("HTTP date", 2000, 0, Some("Mon, 02 Nov 2026 12:00:01 GMT"), 0.0, ms(1000)),
            ("backoff is the floor", 2000, 2, Some("0"), 0.0, ms(400)),
            ("spread stops at the cap", 1100, 0, Some("1"), 1.0, ms(1100)),
            ("long ask is cut to the cap", 2000, 0, Some("120"), 0.0, ms(2000)),
            ("long ask spreads below the cap", 2000, 0, Some("120"), 1.0, ms(1600)),
            ("cap 0 ignores the header", 0, 0, Some("120"), 0.0, ms(75)),
        ] {
            assert_eq!(client(limit).retry_wait(attempt, header, now, r), want, "{}", name);
        }
        assert_eq!(RetryConfig::default().max_retry_after_ms, Some(DEFAULT_MAX_RETRY_AFTER_MS));
    }

    fn paced(status: &'static str, retry_after: Option<&str>) -> Reply {
        Reply::Paced { status, retry_after: retry_after.map(String::from) }
    }

    /// Runs one call through each retry policy: get is idempotent, exec is
    /// re-sent only after a refusal.
    fn get_or_exec(client: &Client, exec: bool) -> Result<(), Error> {
        if exec {
            client.exec("sb-1", ExecRequest::from("true")).map(|_| ())
        } else {
            client.get("sb-1").map(|_| ())
        }
    }

    // With a 1 ms backoff, only the server's Retry-After explains a 1 s wait.
    // The cases run side by side so the test takes about 2 s.
    #[test]
    fn retry_waits_out_retry_after_on_429_and_503() {
        // Whole-second precision: the date asks for 1-2 s.
        let in_two_seconds = format_imf_fixdate(SystemTime::now() + Duration::from_secs(2));
        let cases = [
            ("429 seconds", "429 Too Many Requests", "1".to_string(), 1000, 2000),
            ("503 seconds", "503 Service Unavailable", "1".to_string(), 1000, 2000),
            ("503 HTTP date", "503 Service Unavailable", in_two_seconds, 1000, 3000),
        ];
        let runs: Vec<_> = cases
            .into_iter()
            .flat_map(|(name, status, header, low, high)| {
                [false, true].map(move |exec| {
                    let header = header.clone();
                    thread::spawn(move || {
                        let ok = if exec { exec_ok_json() } else { named_sandbox_json("sb-1", "web").to_string() };
                        let (url, hits) = spawn_scripted_server(vec![paced(status, Some(&header)), Reply::ok(ok)]);
                        let started = std::time::Instant::now();
                        let result = get_or_exec(&fast_retry_client(&url), exec);
                        let elapsed = started.elapsed();
                        assert!(result.is_ok(), "{} exec={}: {:?}", name, exec, result.err());
                        assert_eq!(hits.load(Ordering::SeqCst), 2, "{} exec={}", name, exec);
                        assert!(
                            elapsed >= Duration::from_millis(low) && elapsed <= Duration::from_millis(high),
                            "{} exec={}: retried after {:?}",
                            name,
                            exec,
                            elapsed
                        );
                    })
                })
            })
            .collect();
        for run in runs {
            run.join().expect("case should pass");
        }
    }

    #[test]
    fn retry_after_is_capped() {
        let ok = named_sandbox_json("sb-1", "web").to_string();
        let (url, hits) = spawn_scripted_server(vec![paced("503 Service Unavailable", Some("120")), Reply::ok(ok)]);
        let client = Client::with_config(
            ClientConfig {
                api_url: Some(url),
                pat_token: Some("pat-token".to_string()),
                retry: Some(RetryConfig { max_retry_after_ms: Some(100), ..fast_retry_client("http://unused").retry_config }),
                ..Default::default()
            },
            ApiVersion::V1,
        )
        .expect("client should build");
        let started = std::time::Instant::now();
        client.get("sb-1").expect("get should retry to success");
        let elapsed = started.elapsed();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(
            elapsed >= Duration::from_millis(80) && elapsed <= Duration::from_secs(1),
            "Retry-After: 120 with a 100 ms cap waited {:?}",
            elapsed
        );
    }

    // A missing or malformed header, or one on a status that is a hop's
    // rather than the server's pacing (421/502/504), keeps the 1 ms backoff.
    #[test]
    fn retry_without_usable_retry_after_uses_backoff() {
        for (status, header) in [
            ("503 Service Unavailable", None),
            ("429 Too Many Requests", Some("soon")),
            ("503 Service Unavailable", Some("-1")),
            ("421 Misdirected Request", Some("120")),
            ("502 Bad Gateway", Some("120")),
            ("504 Gateway Timeout", Some("120")),
        ] {
            let ok = named_sandbox_json("sb-1", "web").to_string();
            let (url, hits) = spawn_scripted_server(vec![paced(status, header), Reply::ok(ok)]);
            let started = std::time::Instant::now();
            fast_retry_client(&url).get("sb-1").expect("get should retry to success");
            assert_eq!(hits.load(Ordering::SeqCst), 2, "{} {:?}", status, header);
            assert!(started.elapsed() < Duration::from_millis(500), "{} {:?}: {:?}", status, header, started.elapsed());
        }
    }

    #[test]
    fn retry_after_keeps_retry_budget_and_statuses() {
        let (url, hits) = spawn_scripted_server(vec![paced("503 Service Unavailable", Some("0"))]);
        let err = fast_retry_client(&url).get("sb-1").expect_err("every attempt is refused");
        assert!(err.to_string().contains("503"), "unexpected error: {}", err);
        assert_eq!(hits.load(Ordering::SeqCst), 4, "1 + 3 retries");

        for status in ["400 Bad Request", "404 Not Found", "500 Internal Server Error"] {
            let (url, hits) = spawn_scripted_server(vec![paced(status, Some("1"))]);
            assert!(fast_retry_client(&url).get("sb-1").is_err(), "{}", status);
            assert_eq!(hits.load(Ordering::SeqCst), 1, "{} is not retried", status);
        }

        let (url, hits) = spawn_scripted_server(vec![paced("502 Bad Gateway", Some("1"))]);
        assert!(get_or_exec(&fast_retry_client(&url), true).is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exec does not re-send a 502");
    }

    // reqwest's 30 s default total timeout failed every exec longer than
    // 30 s. Waiting that out is too slow for a unit test, so prove both
    // halves: the value build_http_client takes reaches reqwest (a 50 ms cap
    // trips on a reply 300 ms away), and the client Client::new builds waits
    // for that same slow reply.
    #[test]
    fn http_client_has_no_total_request_timeout() {
        let slow = |body: String| Reply::Json {
            status: "200 OK",
            body,
            delay: Duration::from_millis(300),
        };
        let (url, _) = spawn_scripted_server(vec![slow("{}".to_string())]);
        let err = build_http_client(Some(Duration::from_millis(50)))
            .expect("client should build")
            .get(&url)
            .send()
            .expect_err("a 50 ms cap must trip on a 300 ms reply");
        assert!(err.is_timeout(), "unexpected error: {}", err);

        let (url, hits) = spawn_scripted_server(vec![slow(exec_ok_json())]);
        let result = Client::new(Some(&url), Some("pat-token"))
            .expect("client should build")
            .exec("sb-1", ExecRequest::from("sleep 1"))
            .expect("a slow exec must not time out");
        assert_eq!(result.exit_code, 0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn create_returns_ssh_key_material() {
        let body = serde_json::json!({
            "id": "sb-create",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-create.example.com",
            "cpu": 2,
            "memory_mb": 2048,
            "disk_gb": 20,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "ssh_public_key": "ssh-ed25519 AAAA sandbox",
            "ssh_private_key": "PRIVATE",
            "exposed_ports": [],
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T10:00:00Z",
            "last_active_at": "2026-05-07T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create(minimal_create_options())
            .expect("create should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let request_lower = request.to_ascii_lowercase();

        assert!(
            request.starts_with("POST /v1/sandboxes HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(
            request_lower.contains("authorization: bearer pat-token"),
            "missing bearer auth: {}",
            request
        );
        assert_eq!(
            sandbox.data.ssh_public_key.as_deref(),
            Some("ssh-ed25519 AAAA sandbox")
        );
        assert_eq!(sandbox.ssh_private_key.as_deref(), Some("PRIVATE"));
    }

    #[test]
    fn image_builder_emits_expected_dockerfile() {
        let image = Image::base("alpine")
            .run_command("apk add curl")
            .run_command_group(["apk add bash", "echo ready"])
            .env([("FOO", "bar"), ("PATH", "/opt/bin:/usr/bin")])
            .workdir("/app")
            .user("nobody")
            .expose(8080)
            .entrypoint(["/bin/sh", "-c"])
            .cmd(["echo", "hi"]);

        assert_eq!(
            image.dockerfile(),
            "FROM alpine\nRUN apk add curl\nRUN apk add bash && echo ready\nENV FOO=bar PATH=/opt/bin:/usr/bin\nWORKDIR /app\nUSER nobody\nEXPOSE 8080\nENTRYPOINT [\"/bin/sh\",\"-c\"]\nCMD [\"echo\",\"hi\"]\n"
        );
    }

    #[test]
    fn image_builder_tracks_invalid_inputs() {
        assert!(Image::base("   ").validation_error().is_some());
        assert!(Image::from_dockerfile("   ").validation_error().is_some());
        assert!(Image::base("alpine")
            .workdir(" ")
            .validation_error()
            .is_some());
        assert!(Image::base("alpine").user(" ").validation_error().is_some());
        assert!(Image::base("alpine").expose(0).validation_error().is_some());
        assert!(Image::base("alpine")
            .expose(70_000)
            .validation_error()
            .is_some());
    }

    #[test]
    fn create_with_image_builds_then_creates() {
        let (url, request_rx) = spawn_create_with_image_server();

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create_with_image(
                &Image::base("ubuntu:22.04")
                    .run_commands(["apt-get update", "apt-get install -y curl"]),
                minimal_create_options(),
            )
            .expect("create_with_image should succeed");

        let build_request = request_rx.recv().expect("build request should be captured");
        let create_request = request_rx
            .recv()
            .expect("create request should be captured");

        assert!(
            build_request.starts_with("POST /v1/images/build HTTP/1.1\r\n"),
            "unexpected request: {}",
            build_request
        );
        assert_eq!(
            request_json_body(&build_request),
            serde_json::json!({
                "dockerfile_content": "FROM ubuntu:22.04\nRUN apt-get update\nRUN apt-get install -y curl\n"
            })
        );
        assert_eq!(
            request_json_body(&create_request),
            serde_json::json!({
                "image": "aerolvm-build/abc123:latest"
            })
        );
        assert_eq!(sandbox.data.id, "sb-from-image");
    }

    #[test]
    fn build_image_with_options_forwards_push_directive() {
        let (url, request_rx) = spawn_json_server(
            serde_json::json!({
                "image": "aerolvm-build/abc123:latest",
                "pushed": "ghcr.io/x/y:v1"
            })
            .to_string(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");

        let result = client
            .build_image_with_options(
                &Image::base("alpine"),
                &BuildImageOptions {
                    push: Some(BuildImagePushOptions {
                        registry: "ghcr.io/x/y".to_string(),
                        tag: Some("v1".to_string()),
                        server: Some("ghcr.io".to_string()),
                        username: "u".to_string(),
                        password: "p".to_string(),
                    }),
                },
            )
            .expect("build_image_with_options should succeed");

        assert_eq!(result.image, "aerolvm-build/abc123:latest");
        assert_eq!(result.pushed.as_deref(), Some("ghcr.io/x/y:v1"));

        let request = request_rx.recv().expect("request should be received");
        assert_eq!(
            request_json_body(&request),
            serde_json::json!({
                "dockerfile_content": "FROM alpine\n",
                "push": {
                    "registry": "ghcr.io/x/y",
                    "tag": "v1",
                    "server": "ghcr.io",
                    "username": "u",
                    "password": "p"
                }
            })
        );
    }

    #[test]
    fn build_image_with_options_rejects_missing_credentials() {
        // Validation must happen client-side: no listener — if any HTTP call
        // leaks, reqwest will surface a connect error and the asserts on the
        // returned Validation message will fail.
        let client = Client::new(Some("http://127.0.0.1:1"), Some("pat-token"))
            .expect("client should build");

        let cases: &[(BuildImagePushOptions, &str)] = &[
            (
                BuildImagePushOptions {
                    registry: String::new(),
                    tag: None,
                    server: None,
                    username: "u".to_string(),
                    password: "p".to_string(),
                },
                "registry",
            ),
            (
                BuildImagePushOptions {
                    registry: "ghcr.io/x/y".to_string(),
                    tag: None,
                    server: None,
                    username: String::new(),
                    password: "p".to_string(),
                },
                "username",
            ),
            (
                BuildImagePushOptions {
                    registry: "ghcr.io/x/y".to_string(),
                    tag: None,
                    server: None,
                    username: "u".to_string(),
                    password: String::new(),
                },
                "password",
            ),
        ];

        for (push, want_substr) in cases {
            let err = client
                .build_image_with_options(
                    &Image::base("alpine"),
                    &BuildImageOptions {
                        push: Some(push.clone()),
                    },
                )
                .expect_err("must reject missing credentials");
            let msg = err.to_string();
            assert!(
                msg.contains(want_substr),
                "expected error containing {want_substr:?}, got {msg:?}"
            );
        }
    }

    #[test]
    fn build_image_maps_404_to_actionable_error() {
        let (url, _request_rx) = spawn_response_server(
            "404 Not Found",
            "text/plain",
            b"404 page not found\n".to_vec(),
        );

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client
            .build_image(&Image::base("alpine"))
            .expect_err("build_image should fail");

        assert!(err.to_string().contains("does not support Image builds"));
        assert!(err.to_string().contains("string image reference"));
    }

    #[test]
    fn create_sends_nested_lifecycle_body() {
        let body = serde_json::json!({
            "id": "sb-lifecycle-create",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-lifecycle-create.example.com",
            "cpu": 2,
            "memory_mb": 2048,
            "disk_gb": 20,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T10:00:00Z",
            "last_active_at": "2026-05-07T10:00:00Z",
            "lifecycle": {
                "stop_if_idle_for": 3600000000000u64,
                "destroy_at_age": 86400000000000u64
            },
            "failover": { "policy": "recreate" }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create(CreateOptions {
                lifecycle: Some(Lifecycle {
                    stop_if_idle_for: 3600000000000,
                    destroy_at_age: 86400000000000,
                    ..Default::default()
                }),
                failover: Some(Failover {
                    policy: "recreate".to_string(),
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert_eq!(
            body,
            serde_json::json!({
                "image": "ubuntu:22.04",
                "lifecycle": {
                    "stop_if_idle_for": 3600000000000u64,
                    "destroy_at_age": 86400000000000u64
                },
                "failover": { "policy": "recreate" }
            })
        );
        assert_eq!(
            sandbox.data.lifecycle,
            Lifecycle {
                stop_if_idle_for: 3600000000000,
                destroy_if_idle_for: 0,
                stop_at_age: 0,
                destroy_at_age: 86400000000000,
                serverless: false,
                restart_on_failure: false,
                destroy_after_exit_for: 0,
                destroy_at: None,
            }
        );
        assert_eq!(
            sandbox.data.failover,
            Some(Failover {
                policy: "recreate".to_string()
            })
        );
    }

    #[test]
    fn create_sends_placement_rule() {
        let body = serde_json::json!({
            "id": "sb-placed",
            "image": "ubuntu:22.04",
            "status": "running",
            "public_url": "",
            "cpu": 1,
            "memory_mb": 512,
            "disk_gb": 10,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T10:00:00Z",
            "last_active_at": "2026-05-07T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let mut labels = std::collections::HashMap::new();
        labels.insert("tier".to_string(), "pci".to_string());
        client
            .create(CreateOptions {
                placement: Some(PlacementRule {
                    zone: Some("eu-west-1a".to_string()),
                    labels: Some(labels),
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);
        assert_eq!(
            body,
            serde_json::json!({
                "image": "ubuntu:22.04",
                "placement": { "zone": "eu-west-1a", "labels": { "tier": "pci" } }
            })
        );
    }

    #[test]
    fn update_lifecycle_sends_flat_body_and_maps_response() {
        let body = serde_json::json!({
            "id": "sb-lifecycle-update",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-lifecycle-update.example.com",
            "cpu": 2,
            "memory_mb": 2048,
            "disk_gb": 20,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T11:00:00Z",
            "last_active_at": "2026-05-07T10:30:00Z",
            "lifecycle": {
                "stop_if_idle_for": 7200000000000u64,
                "destroy_at_age": 172800000000000u64
            }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .update_lifecycle(
                "sb-lifecycle-update",
                Lifecycle {
                    stop_if_idle_for: 7200000000000,
                    destroy_at_age: 172800000000000,
                    ..Default::default()
                },
            )
            .expect("update lifecycle should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert!(
            request.starts_with("PUT /v1/sandboxes/sb-lifecycle-update/lifecycle HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            body,
            serde_json::json!({
                "stop_if_idle_for": 7200000000000u64,
                "destroy_at_age": 172800000000000u64
            })
        );
        assert_eq!(
            sandbox.data.lifecycle,
            Lifecycle {
                stop_if_idle_for: 7200000000000,
                destroy_if_idle_for: 0,
                stop_at_age: 0,
                destroy_at_age: 172800000000000,
                serverless: false,
                restart_on_failure: false,
                destroy_after_exit_for: 0,
                destroy_at: None,
            }
        );
    }

    #[test]
    fn create_round_trips_serverless_lifecycle_flag() {
        let body = serde_json::json!({
            "id": "sb-serverless",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-serverless.example.com",
            "cpu": 1,
            "memory_mb": 1024,
            "disk_gb": 10,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-05-24T10:00:00Z",
            "updated_at": "2026-05-24T10:00:00Z",
            "last_active_at": "2026-05-24T10:00:00Z",
            "lifecycle": {
                "stop_if_idle_for": 300000000000u64,
                "serverless": true
            }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create(CreateOptions {
                lifecycle: Some(Lifecycle {
                    stop_if_idle_for: 300000000000,
                    serverless: true,
                    ..Default::default()
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let wire = request_json_body(&request);

        assert_eq!(
            wire,
            serde_json::json!({
                "image": "ubuntu:22.04",
                "lifecycle": {
                    "stop_if_idle_for": 300000000000u64,
                    "serverless": true
                }
            })
        );
        assert!(sandbox.data.lifecycle.serverless);
    }

    #[test]
    fn create_round_trips_restart_on_failure() {
        let body = serde_json::json!({
            "id": "sb-restart",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "",
            "cpu": 1,
            "memory_mb": 1024,
            "disk_gb": 10,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "created_at": "2026-11-06T10:00:00Z",
            "updated_at": "2026-11-06T10:00:00Z",
            "last_active_at": "2026-11-06T10:00:00Z",
            "lifecycle": { "restart_on_failure": true }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create(CreateOptions {
                lifecycle: Some(Lifecycle {
                    restart_on_failure: true,
                    ..Default::default()
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let wire = request_json_body(&request);

        assert_eq!(
            wire,
            serde_json::json!({
                "image": "ubuntu:22.04",
                "lifecycle": { "restart_on_failure": true }
            })
        );
        assert!(sandbox.data.lifecycle.restart_on_failure);
    }

    #[test]
    fn lifecycle_destroy_after_exit_for_round_trips() {
        let lc = Lifecycle {
            destroy_after_exit_for: 60_000_000_000,
            ..Default::default()
        };
        let wire = serde_json::to_value(&lc).unwrap();
        assert_eq!(wire, serde_json::json!({ "destroy_after_exit_for": 60_000_000_000u64 }));
        let back: Lifecycle = serde_json::from_value(wire).unwrap();
        assert_eq!(back, lc);
        assert_eq!(serde_json::to_value(Lifecycle::default()).unwrap(), serde_json::json!({}));
    }

    #[test]
    fn lifecycle_destroy_at_goes_out_as_a_string() {
        let lc = Lifecycle {
            destroy_at: Some("2026-11-06T18:00:00Z".into()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&lc).unwrap(),
            serde_json::json!({ "destroy_at": "2026-11-06T18:00:00Z" })
        );
    }

    #[test]
    fn create_snapshot_sends_name_and_maps_response() {
        let body = serde_json::json!({
            "name": "snapshots/demo:v1",
            "image": "snapshots/demo:v1",
            "image_id": "sha256:snap-1",
            "source_sandbox_id": "sb-1",
            "created_at": "2026-05-14T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let snapshot = client
            .create_snapshot("sb-1", "snapshots/demo:v1")
            .expect("create snapshot should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/snapshot HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(body, serde_json::json!({"name": "snapshots/demo:v1"}));
        assert_eq!(snapshot.name, "snapshots/demo:v1");
        assert_eq!(snapshot.image_id.as_deref(), Some("sha256:snap-1"));
        assert_eq!(snapshot.source_sandbox_id, "sb-1");
    }

    #[test]
    fn create_snapshot_with_options_sends_allow_pause_only_when_set() {
        let body = serde_json::json!({
            "name": "snap",
            "image": "aerolvm-snapshot/abc:latest",
            "source_sandbox_id": "sb-1",
            "created_at": "2026-11-04T10:00:00Z"
        })
        .to_string();
        for (opts, want) in [
            (
                CreateSnapshotOptions { allow_pause: Some(false) },
                serde_json::json!({"name": "snap", "allow_pause": false}),
            ),
            (
                CreateSnapshotOptions { allow_pause: Some(true) },
                serde_json::json!({"name": "snap", "allow_pause": true}),
            ),
            (CreateSnapshotOptions::default(), serde_json::json!({"name": "snap"})),
        ] {
            let (url, request_rx) = spawn_json_server(body.clone());
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            client
                .create_snapshot_with_options("sb-1", "snap", &opts)
                .expect("create snapshot should succeed");
            let request = request_rx.recv().expect("request should be captured");
            assert_eq!(request_json_body(&request), want);
        }
    }

    #[test]
    fn register_snapshot_sends_image_path_and_maps_response() {
        let body = serde_json::json!({
            "name": "py-base",
            "image": "python:3.12-slim",
            "image_id": "sha256:snap-2",
            "source_sandbox_id": "",
            "created_at": "2026-05-15T10:00:00Z",
            "region_id": "us",
            "cpu": 2.0,
            "gpu": 1.0,
            "memory_mb": 4096,
            "disk_gb": 10
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let snapshot = client
            .register_snapshot(RegisterSnapshotOptions {
                name: "py-base".to_string(),
                image: Some("python:3.12-slim".to_string()),
                region_id: Some("us".to_string()),
                cpu: Some(2.0),
                gpu: Some(1.0),
                memory_mb: Some(4096),
                disk_gb: Some(10),
                ..Default::default()
            })
            .expect("register snapshot should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert!(
            request.starts_with("POST /v1/snapshots HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            body,
            serde_json::json!({
                "name": "py-base",
                "image": "python:3.12-slim",
                "region_id": "us",
                "cpu": 2.0,
                "gpu": 1.0,
                "memory_mb": 4096,
                "disk_gb": 10
            })
        );
        assert_eq!(snapshot.image_id.as_deref(), Some("sha256:snap-2"));
        assert_eq!(snapshot.region_id.as_deref(), Some("us"));
        assert_eq!(snapshot.cpu, Some(2.0));
        assert_eq!(snapshot.gpu, Some(1.0));
        assert_eq!(snapshot.memory_mb, Some(4096));
        assert_eq!(snapshot.disk_gb, Some(10));
    }

    #[test]
    fn register_snapshot_from_image_sends_dockerfile_path() {
        let body = serde_json::json!({
            "name": "built",
            "image": "snapshots/built:resolved",
            "image_id": "sha256:snap-3",
            "source_sandbox_id": "",
            "created_at": "2026-05-15T10:00:00Z",
            "entrypoint": ["/bin/sh", "-c", "echo hi"]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let snapshot = client
            .register_snapshot_from_image(
                "built",
                &Image::base("debian:bookworm-slim").run_command("apt-get update"),
                RegisterSnapshotOptions {
                    entrypoint: vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "echo hi".to_string(),
                    ],
                    ..Default::default()
                },
            )
            .expect("register snapshot from image should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert!(
            request.starts_with("POST /v1/snapshots HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        let dockerfile = body
            .get("dockerfile_content")
            .and_then(|value| value.as_str())
            .expect("dockerfile_content should be present");
        assert!(dockerfile.contains("FROM debian:bookworm-slim"));
        assert!(dockerfile.contains("RUN apt-get update"));
        assert!(body.get("image").is_none());
        assert_eq!(
            body.get("entrypoint"),
            Some(&serde_json::json!(["/bin/sh", "-c", "echo hi"]))
        );
        assert_eq!(snapshot.image, "snapshots/built:resolved");
        assert_eq!(snapshot.entrypoint, vec!["/bin/sh", "-c", "echo hi"]);
    }

    #[test]
    fn register_snapshot_validates_input_before_sending() {
        let client = Client::new(Some("http://127.0.0.1:1"), Some("pat-token"))
            .expect("client should build");

        let missing_name = client
            .register_snapshot(RegisterSnapshotOptions {
                image: Some("alpine".to_string()),
                ..Default::default()
            })
            .expect_err("missing name should fail");
        assert!(missing_name.to_string().contains("name is required"));

        let missing_payload = client
            .register_snapshot(RegisterSnapshotOptions {
                name: "x".to_string(),
                ..Default::default()
            })
            .expect_err("missing image/dockerfile should fail");
        assert!(missing_payload
            .to_string()
            .contains("image or dockerfile_content is required"));

        let both_set = client
            .register_snapshot(RegisterSnapshotOptions {
                name: "x".to_string(),
                image: Some("alpine".to_string()),
                dockerfile_content: Some("FROM busybox".to_string()),
                ..Default::default()
            })
            .expect_err("mutually exclusive fields should fail");
        assert!(both_set.to_string().contains("mutually exclusive"));
    }

    #[test]
    fn get_snapshot_url_encodes_name_and_maps_response() {
        let body = serde_json::json!({
            "name": "team/py base:v1",
            "image": "snapshots/py:v1",
            "image_id": "sha256:snap-9",
            "source_sandbox_id": "sb-7",
            "created_at": "2026-05-16T10:00:00Z",
            "region_id": "us",
            "cpu": 2.0,
            "memory_mb": 2048,
            "disk_gb": 10
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let snapshot = client
            .get_snapshot("team/py base:v1")
            .expect("get snapshot should succeed");
        let request = request_rx.recv().expect("request should be captured");

        // The name carries a slash and a space, so the path must be
        // percent-encoded; pin the encoded form so a regression that drops
        // the encoder is caught.
        assert!(
            request.starts_with("GET /v1/snapshots/team%2Fpy%20base%3Av1 HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(snapshot.name, "team/py base:v1");
        assert_eq!(snapshot.image_id.as_deref(), Some("sha256:snap-9"));
        assert_eq!(snapshot.source_sandbox_id, "sb-7");
        assert_eq!(snapshot.region_id.as_deref(), Some("us"));
        assert_eq!(snapshot.cpu, Some(2.0));
        assert_eq!(snapshot.memory_mb, Some(2048));
    }

    #[test]
    fn list_snapshots_sends_query_params_and_maps_page() {
        let body = serde_json::json!({
            "snapshots": [
                {
                    "name": "a",
                    "image": "snapshots/a:v1",
                    "image_id": "sha256:a",
                    "source_sandbox_id": "sb-a",
                    "created_at": "2026-05-16T10:00:00Z"
                },
                {
                    "name": "b",
                    "image": "snapshots/b:v1",
                    "source_sandbox_id": "sb-b",
                    "created_at": "2026-05-16T11:00:00Z"
                }
            ],
            "has_more": true,
            "partial": true
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .list_snapshots(ListSnapshotsOptions {
                limit: Some(2),
                starting_after: Some("last-name".to_string()),
            })
            .expect("list snapshots should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with(
                "GET /v1/snapshots?limit=2&starting_after=last-name HTTP/1.1\r\n"
            ),
            "unexpected request: {}",
            request
        );
        assert_eq!(page.snapshots.len(), 2);
        assert_eq!(page.snapshots[0].name, "a");
        assert_eq!(page.snapshots[1].name, "b");
        assert!(page.has_more);
        assert!(page.partial);
    }

    #[test]
    fn list_snapshots_defaults_params_and_null_array_to_empty() {
        // A null `snapshots` array and absent `has_more` / `partial` must
        // decode to an empty, complete page, and no query string should be
        // sent when both options are unset.
        let (url, request_rx) =
            spawn_json_server(serde_json::json!({ "snapshots": null }).to_string());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .list_snapshots(ListSnapshotsOptions::default())
            .expect("list snapshots should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/snapshots HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(page.snapshots.is_empty());
        assert!(!page.has_more);
        assert!(!page.partial);
    }

    #[test]
    fn delete_snapshot_url_encodes_and_accepts_no_content() {
        let (url, request_rx) =
            spawn_response_server("204 No Content", "application/json", Vec::new());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client
            .delete_snapshot("team/py base:v1")
            .expect("delete snapshot should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("DELETE /v1/snapshots/team%2Fpy%20base%3Av1 HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
    }

    #[test]
    fn mounts_returns_redacted_mount_specs() {
        let body = serde_json::json!({
            "mounts": [
                {
                    "type": "s3",
                    "target": "/workspace",
                    "source": "s3://bucket/prefix",
                    "options": { "region": "us-east-1" },
                    "read_only": true,
                    "has_credentials": true
                }
            ]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let mounts = client.mounts("sb-1").expect("mounts should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/sandboxes/sb-1/mounts HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            mounts,
            vec![MountSpecRedacted {
                mount_type: MountType::S3,
                target: "/workspace".to_string(),
                source: "s3://bucket/prefix".to_string(),
                options: Some(std::collections::HashMap::from([(
                    String::from("region"),
                    String::from("us-east-1")
                )])),
                read_only: true,
                has_credentials: true,
            }]
        );
    }

    #[test]
    fn clone_generation_reads_token_via_toolbox_proxy() {
        let body = serde_json::json!({
            "generation": "2d0d8c69",
            "resumed_at": 1700000000000000000i64
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let gen = client
            .clone_generation("sb-1")
            .expect("clone_generation should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/sandboxes/sb-1/toolbox/clone-generation HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(gen.generation, "2d0d8c69");
        assert_eq!(gen.resumed_at, 1700000000000000000);
    }

    #[test]
    fn check_network_policy_posts_and_maps() {
        let body = serde_json::json!({"allowed": true, "matched_rule": "*.github.com", "default_verdict": "deny"}).to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let res = client
            .check_network_policy(NetworkPolicyCheckOptions {
                network_allow_out: vec!["*.github.com".to_string()],
                destination: "api.github.com".to_string(),
                ..Default::default()
            })
            .expect("check should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("POST /v1/network/policy/check HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert!(request.contains("\"network_allow_out\":[\"*.github.com\"]"), "body: {}", request);
        assert!(!request.contains("network_block_all"), "unset fields are not sent: {}", request);
        assert!(res.allowed);
        assert_eq!(res.matched_rule, "*.github.com");
        assert_eq!(res.outside_ceiling, None);
    }

    #[test]
    fn get_audit_sends_filters_and_maps_page() {
        let body = serde_json::json!({
            "events": [{
                "time": "2026-10-06T10:00:00Z",
                "kind": "egress",
                "result": "failure",
                "reason": "host_not_allowed",
                "destination": "evil.example:443",
                "event_id": "ae-1"
            }],
            "coverage": {"answered": ["n1"], "missing": null, "partial": false},
            "next_cursor": "c2"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .get_audit(
                "sb-1",
                AuditOptions {
                    kind: Some("egress".to_string()),
                    limit: Some(50),
                    cursor: Some("c1".to_string()),
                    incarnation_id: Some("inc-1".to_string()),
                    caller: Some("system:*".to_string()),
                },
            )
            .expect("get_audit should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with(
                "GET /v1/sandboxes/sb-1/audit?kind=egress&limit=50&cursor=c1&incarnation_id=inc-1&caller=system%3A%2A HTTP/1.1\r\n"
            ),
            "unexpected request: {}",
            request
        );
        assert_eq!(page.events[0].reason.as_deref(), Some("host_not_allowed"));
        assert_eq!(page.events[0].event_id.as_deref(), Some("ae-1"));
        assert_eq!(page.coverage.answered, vec!["n1".to_string()]);
        assert!(page.coverage.missing.is_empty());
        assert!(page.coverage.removed.is_empty());
        assert_eq!(page.coverage.hint, None);
        assert_eq!(page.next_cursor.as_deref(), Some("c2"));
    }

    #[test]
    fn audit_coverage_keeps_removed_nodes_apart_with_the_hint() {
        let page: AuditPage = serde_json::from_value(serde_json::json!({
            "events": [],
            "coverage": {
                "answered": ["node-new"],
                "missing": ["node-down"],
                "removed": ["node-old"],
                "hint": "their records for this sandbox are only in the audit export",
                "partial": true
            }
        }))
        .expect("page should decode");
        assert_eq!(page.coverage.missing, vec!["node-down".to_string()]);
        assert_eq!(page.coverage.removed, vec!["node-old".to_string()]);
        assert_eq!(
            page.coverage.hint.as_deref(),
            Some("their records for this sandbox are only in the audit export")
        );
        assert!(page.coverage.partial);
        // A server from before the field, or a null list, reads as none.
        let old: AuditCoverage =
            serde_json::from_value(serde_json::json!({"answered": [], "missing": [], "removed": null, "partial": false}))
                .expect("coverage should decode");
        assert!(old.removed.is_empty());
        let wire = serde_json::to_value(&old).expect("coverage should encode");
        assert!(wire.get("removed").is_none() && wire.get("hint").is_none());
    }

    #[test]
    fn get_audit_without_options_and_null_events() {
        let (url, request_rx) = spawn_json_server(serde_json::json!({"events": null}).to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .get_audit("sb-1", AuditOptions::default())
            .expect("get_audit should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/sandboxes/sb-1/audit HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert!(page.events.is_empty());
    }

    #[test]
    fn get_network_usage_maps_response_shape() {
        let body = serde_json::json!({
            "sandbox_id": "sb-1",
            "bytes_in": 1024,
            "bytes_out": 2048,
            "bytes_in_limit": 1048576,
            "bytes_out_limit": 0,
            "quota_exceeded": false,
            "last_sampled_at": "2026-05-15T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let usage = client
            .get_network_usage("sb-1")
            .expect("get_network_usage should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/sandboxes/sb-1/network/usage HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(usage.bytes_in, 1024);
        assert_eq!(usage.bytes_out_limit, 0);
        assert!(!usage.quota_exceeded);
    }

    #[test]
    fn get_network_usage_handles_absent_last_sampled_at() {
        let body = serde_json::json!({
            "sandbox_id": "sb-fresh",
            "bytes_in": 0,
            "bytes_out": 0,
            "bytes_in_limit": 0,
            "bytes_out_limit": 0,
            "quota_exceeded": false
        })
        .to_string();
        let (url, _rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let usage = client
            .get_network_usage("sb-fresh")
            .expect("get_network_usage should succeed");
        assert_eq!(usage.last_sampled_at, None);
    }

    #[test]
    fn set_network_policy_puts_whole_policy() {
        let body = serde_json::json!({
            "network_block_all": false,
            "network_allow_out": ["pypi.org"],
            "network_deny_out": [],
            "egress_status": "active"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": true,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker"
        }))
        .expect("sandbox data should parse");
        let mut sandbox = Sandbox::new(client, data);
        let policy = sandbox
            .set_network_policy(NetworkPolicyOptions {
                network_allow_out: vec!["pypi.org".to_string()],
                ..Default::default()
            })
            .expect("set_network_policy should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("PUT /v1/sandboxes/sb-1/network/policy HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            request_json_body(&request),
            serde_json::json!({"network_block_all": false, "network_allow_out": ["pypi.org"], "network_deny_out": [], "egress_profiles": []})
        );
        assert_eq!(policy.network_allow_out, vec!["pypi.org".to_string()]);
        assert!(!sandbox.data.network_block_all);
        assert_eq!(sandbox.data.egress_status.as_deref(), Some("active"));
    }

    #[test]
    fn set_network_policy_sends_and_syncs_egress_rules() {
        let body = serde_json::json!({
            "network_block_all": false,
            "network_allow_out": ["api.github.com"],
            "network_deny_out": [],
            "network_egress_rules": [{"host": "api.github.com", "ports": [443], "methods": ["GET"], "paths": ["/repos/acme/**"], "inspect": true}]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": false,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker",
            "network_egress_rules": [{"host": "old.example", "ports": null}]
        }))
        .expect("sandbox data should parse");
        assert_eq!(data.network_egress_rules.as_ref().map(|r| r[0].ports.is_empty()), Some(true));
        let mut sandbox = Sandbox::new(client, data);
        let rule = EgressRule {
            host: "api.github.com".to_string(),
            methods: vec!["GET".to_string()],
            paths: vec!["/repos/acme/**".to_string()],
            inspect: true,
            ..Default::default()
        };
        let policy = sandbox
            .set_network_policy(NetworkPolicyOptions {
                network_allow_out: vec!["api.github.com".to_string()],
                network_egress_rules: vec![rule],
                ..Default::default()
            })
            .expect("set_network_policy should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(
            request_json_body(&request)["network_egress_rules"],
            serde_json::json!([{"host": "api.github.com", "methods": ["GET"], "paths": ["/repos/acme/**"], "inspect": true}])
        );
        assert_eq!(policy.network_egress_rules[0].ports, vec![443]);
        let synced = sandbox.data.network_egress_rules.as_ref().expect("rules should be synced");
        assert_eq!(synced[0].host, "api.github.com");
        assert!(synced[0].inspect);
    }

    #[test]
    fn egress_rule_inject_round_trips_as_secret_ref() {
        let wire = serde_json::json!({
            "host": "api.github.com", "ports": [443], "paths": ["/repos/**"], "inspect": true,
            "inject": {"header": "Authorization", "secret_ref": "env:GITHUB_TOKEN"}
        });
        let body = serde_json::json!({
            "network_block_all": false,
            "network_allow_out": ["api.github.com"],
            "network_deny_out": [],
            "network_egress_rules": [wire.clone()]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": false,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker",
            "network_egress_rules": [wire.clone(), {"host": "pypi.org", "inject": null}]
        }))
        .expect("sandbox data should parse");
        let inject = EgressInject {
            header: "Authorization".to_string(),
            secret_ref: "env:GITHUB_TOKEN".to_string(),
        };
        let parsed = data.network_egress_rules.as_ref().expect("rules should parse");
        assert_eq!(parsed[0].inject.as_ref(), Some(&inject));
        assert_eq!(parsed[1].inject, None);
        let mut sandbox = Sandbox::new(client, data);
        let rule = EgressRule {
            host: "api.github.com".to_string(),
            paths: vec!["/repos/**".to_string()],
            inspect: true,
            inject: Some(inject.clone()),
            ..Default::default()
        };
        let plain = EgressRule { host: "api.github.com".to_string(), ..Default::default() };
        let policy = sandbox
            .set_network_policy(NetworkPolicyOptions {
                network_allow_out: vec!["api.github.com".to_string()],
                network_egress_rules: vec![rule, plain],
                ..Default::default()
            })
            .expect("set_network_policy should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(
            request_json_body(&request)["network_egress_rules"],
            serde_json::json!([
                {"host": "api.github.com", "paths": ["/repos/**"], "inspect": true,
                 "inject": {"header": "Authorization", "secret_ref": "env:GITHUB_TOKEN"}},
                {"host": "api.github.com"}
            ])
        );
        assert_eq!(policy.network_egress_rules[0].inject.as_ref(), Some(&inject));
        let synced = sandbox.data.network_egress_rules.as_ref().expect("rules should be synced");
        assert_eq!(synced[0].inject.as_ref(), Some(&inject));
    }

    #[test]
    fn egress_rule_binaries_round_trip() {
        let git = serde_json::json!({"host": "github.com", "ports": [22], "binaries": ["/usr/bin/git"]});
        let pip = serde_json::json!({"host": "pypi.org", "ports": [443], "binaries": ["/usr/local/bin/pip"]});
        let body = serde_json::json!({
            "network_block_all": false,
            "network_allow_out": ["github.com:22", "pypi.org"],
            "network_deny_out": [],
            "network_egress_rules": [git.clone(), pip.clone()]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": false,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker",
            "network_egress_rules": [git.clone(), {"host": "pypi.org", "binaries": null}]
        }))
        .expect("sandbox data should parse");
        let parsed = data.network_egress_rules.as_ref().expect("rules should parse");
        assert_eq!(parsed[0].binaries, vec!["/usr/bin/git".to_string()]);
        assert!(parsed[1].binaries.is_empty());
        let mut sandbox = Sandbox::new(client, data);
        let rule = EgressRule {
            host: "github.com".to_string(),
            ports: vec![22],
            binaries: vec!["/usr/bin/git".to_string()],
            ..Default::default()
        };
        let plain = EgressRule { host: "pypi.org".to_string(), ..Default::default() };
        let policy = sandbox
            .set_network_policy(NetworkPolicyOptions {
                network_allow_out: vec!["github.com:22".to_string(), "pypi.org".to_string()],
                network_egress_rules: vec![rule.clone(), plain],
                ..Default::default()
            })
            .expect("set_network_policy should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(
            request_json_body(&request)["network_egress_rules"],
            serde_json::json!([git, {"host": "pypi.org"}])
        );
        assert_eq!(policy.network_egress_rules[0], rule);
        assert_eq!(policy.network_egress_rules[1].binaries, vec!["/usr/local/bin/pip".to_string()]);
        let synced = sandbox.data.network_egress_rules.as_ref().expect("rules should be synced");
        assert_eq!(synced[1].binaries, vec!["/usr/local/bin/pip".to_string()]);
    }

    #[test]
    fn exec_request_defaults_the_options() {
        let req = ExecRequest { command: "true".to_string(), ..Default::default() };
        assert!(req.work_dir.is_none() && req.env.is_none() && req.timeout_seconds.is_none());
    }

    #[test]
    fn exec_request_from_plain_command_string() {
        for req in [ExecRequest::from("echo hello"), ExecRequest::from("echo hello".to_string())] {
            assert_eq!(req.command, "echo hello");
            assert!(req.work_dir.is_none() && req.env.is_none() && req.timeout_seconds.is_none());
        }
    }

    #[test]
    fn sandbox_exec_accepts_plain_command_string() {
        let body = serde_json::json!({"stdout": "hello\n", "stderr": "", "exit_code": 0, "duration_ms": 3}).to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": false,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker"
        }))
        .expect("sandbox data should parse");
        let sandbox = Sandbox::new(client, data);
        let result = sandbox.exec("echo hello").expect("exec should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/toolbox/process/execute HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(request_json_body(&request), serde_json::json!({"command": "echo hello"}));
        assert_eq!(result.stdout, "hello\n");
    }

    #[test]
    fn get_network_learned_maps_nulls() {
        let body = serde_json::json!({
            "mode": "learn", "truncated": false,
            "entries": [{"host": "pypi.org", "ports": null, "hits": 1}],
            "cidrs": null, "suggested_allow_out": ["pypi.org"], "suggested_profile": null
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let learned = client.get_network_learned("sb-1").expect("learned should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/sandboxes/sb-1/network/learned HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(learned.mode, "learn");
        assert!(learned.entries[0].ports.is_empty());
        assert!(learned.cidrs.is_empty());
        assert_eq!(learned.suggested_allow_out, vec!["pypi.org".to_string()]);
        assert!(learned.suggested_profile.is_none());
    }

    #[test]
    fn egress_profile_crud_maps_wire_shape() {
        let body = serde_json::json!({
            "name": "python", "allow_out": ["pypi.org"], "description": "pip",
            "generation": 2, "created_at": "c", "updated_at": "u"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let profile = client
            .put_egress_profile(
                "python",
                EgressProfileOptions { allow_out: vec!["pypi.org".to_string()], description: "pip".to_string() },
            )
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("PUT /v1/egress-profiles/python HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(request_json_body(&request), serde_json::json!({"allow_out": ["pypi.org"], "description": "pip"}));
        assert_eq!(profile.generation, 2);
        assert_eq!(profile.description, "pip");

        let (url, request_rx) = spawn_json_server(serde_json::json!({"profiles": null, "next_cursor": "z"}).to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .list_egress_profiles(ListEgressProfilesOptions { cursor: Some("a".to_string()), limit: Some(5) })
            .expect("list should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/egress-profiles?cursor=a&limit=5 HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert!(page.profiles.is_empty());
        assert_eq!(page.next_cursor.as_deref(), Some("z"));
    }

    #[test]
    fn warm_pool_crud_maps_wire_shape() {
        let body = serde_json::json!({
            "image": "ghcr.io/acme/agent:1", "depth": 2, "generation": 1, "created_at": "c", "updated_at": "u"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let pool = client
            .put_warm_pool("ghcr.io/acme/agent:1", WarmPoolOptions { depth: 2, ..Default::default() })
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("PUT /v1/warm-pools/ghcr.io/acme/agent%3A1 HTTP/1.1\r\n"),
            "an image keeps its slashes and each segment is escaped: {}",
            request
        );
        assert_eq!(request_json_body(&request), serde_json::json!({"depth": 2}));
        assert_eq!(pool.depth, 2);
        assert!(pool.status.is_none());

        let got = serde_json::json!({
            "image": "python:3.12", "depth": 2, "generation": 3,
            "status": {"ready": 3, "target": 4, "servers": [
                {"node_id": "n1", "ready": 2, "target": 2},
                {"node_id": "n2", "ready": 1, "target": 2, "stale": true}
            ]}
        });
        let (url, request_rx) = spawn_json_server(got.to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let pool = client.get_warm_pool("python:3.12").expect("get should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/warm-pools/python%3A3.12 HTTP/1.1\r\n"), "unexpected request: {}", request);
        let status = pool.status.expect("a GET carries status");
        assert_eq!((status.ready, status.target, status.servers.len()), (3, 4, 2));
        assert!(status.servers[1].stale && !status.servers[0].stale);

        let (url, request_rx) = spawn_json_server(serde_json::json!({"pools": [got]}).to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let pools = client.list_warm_pools().expect("list should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/warm-pools HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(pools.len(), 1);

        let (url, _rx) = spawn_json_server(serde_json::json!({"pools": null}).to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        assert!(client.list_warm_pools().expect("list should succeed").is_empty());

        let (url, request_rx) = spawn_response_server("204 No Content", "application/json", Vec::new());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client.delete_warm_pool("python:3.12").expect("delete should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("DELETE /v1/warm-pools/python%3A3.12 HTTP/1.1\r\n"), "unexpected request: {}", request);

        let (url, request_rx) = spawn_json_server(
            serde_json::json!({"image": "python:3.12", "depth": 0, "min_depth": 1, "max_depth": 4, "generation": 1}).to_string(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let pool = client
            .put_warm_pool("python:3.12", WarmPoolOptions { min_depth: 1, max_depth: 4, ..Default::default() })
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(request_json_body(&request), serde_json::json!({"depth": 0, "min_depth": 1, "max_depth": 4}));
        assert_eq!((pool.min_depth, pool.max_depth), (1, 4));

        let (url, request_rx) = spawn_json_server(
            serde_json::json!({
                "image": "python:3.12", "depth": 2, "on_image_change": "replace_as_used",
                "status": {"ready": 2, "target": 2, "outdated": 1, "servers": [{"node_id": "n1", "ready": 2, "target": 2, "outdated": 1}]}
            })
            .to_string(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let pool = client
            .put_warm_pool(
                "python:3.12",
                WarmPoolOptions { depth: 2, on_image_change: "replace_as_used".to_string(), ..Default::default() },
            )
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(request_json_body(&request), serde_json::json!({"depth": 2, "on_image_change": "replace_as_used"}));
        assert_eq!(pool.on_image_change, "replace_as_used");
        let status = pool.status.expect("status");
        assert_eq!((status.outdated, status.servers[0].outdated), (1, 1));
    }

    #[test]
    fn identity_role_calls_map_wire_shape() {
        let role = serde_json::json!({
            "tag": "deploy", "min_role": "runner", "team": "payments", "created_at": "c", "updated_at": "u"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(role);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let got = client
            .put_identity_role(
                "deploy",
                IdentityRoleOptions { min_role: "runner".to_string(), team: Some("payments".to_string()) },
            )
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("PUT /v1/identity/roles/deploy?team=payments HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(request_json_body(&request), serde_json::json!({"min_role": "runner"}));
        assert_eq!(got.min_role, "runner");
        assert_eq!(got.team.as_deref(), Some("payments"));

        let (url, request_rx) = spawn_json_server(serde_json::json!({"roles": null, "next_cursor": "z"}).to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let page = client
            .list_identity_roles(ListIdentityRolesOptions {
                team: Some("payments".to_string()),
                cursor: Some("a".to_string()),
                limit: Some(5),
            })
            .expect("list should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("GET /v1/identity/roles?team=payments&cursor=a&limit=5 HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(page.roles.is_empty());
        assert_eq!(page.next_cursor.as_deref(), Some("z"));

        let (url, request_rx) = spawn_response_server("204 No Content", "application/json", Vec::new());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client.delete_identity_role("ops", None).expect("delete should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("DELETE /v1/identity/roles/ops HTTP/1.1\r\n"), "unexpected request: {}", request);
    }

    #[test]
    fn create_sends_identity_and_reads_it_back() {
        let body = serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1, "memory_mb": 256,
            "disk_gb": 5, "os_user": "root", "network_block_all": false, "toolbox_enabled": true,
            "created_at": "c", "updated_at": "u", "last_active_at": "l",
            "identity": {
                "role_tag": "deploy", "audience": "sts.amazonaws.com", "subject": "team:payments:role:deploy",
                "aws_role_arn": "arn:aws:iam::123456789012:role/deploy", "token_file": "/run/aerolvm/identity/token"
            }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sandbox = client
            .create(CreateOptions {
                identity: Some(IdentityOptions {
                    role_tag: "deploy".to_string(),
                    aws_role_arn: "arn:aws:iam::123456789012:role/deploy".to_string(),
                    ..Default::default()
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let sent = request_json_body(&request_rx.recv().expect("request should be captured"));
        assert_eq!(
            sent["identity"],
            serde_json::json!({"role_tag": "deploy", "aws_role_arn": "arn:aws:iam::123456789012:role/deploy"})
        );
        let identity = sandbox.data.identity.clone().expect("identity should be read back");
        assert_eq!(identity.subject, "team:payments:role:deploy");
        assert_eq!(identity.token_file, "/run/aerolvm/identity/token");
        assert!(identity.token_expires_at.is_none());
    }

    #[test]
    fn team_quota_calls_map_wire_shape() {
        let body = serde_json::json!({
            "team": "risk", "max_sandboxes": 3, "max_cpu": 4.0, "generation": 1,
            "created_at": "c", "updated_at": "u",
            "usage": {"sandboxes": 2, "cpu": 1.5, "memory_mb": 1024}
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body.clone());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let quota = client
            .put_team_quota("risk", TeamQuotaOptions { max_sandboxes: Some(3), max_cpu: Some(4.0), max_memory_mb: None })
            .expect("put should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("PUT /v1/teams/risk/quota HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(request_json_body(&request), serde_json::json!({"max_sandboxes": 3, "max_cpu": 4.0}));
        assert_eq!(quota.max_sandboxes, Some(3));
        assert_eq!(quota.usage.as_ref().map(|u| u.sandboxes), Some(2));

        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let quota = client.get_team_quota("risk").expect("get should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("GET /v1/teams/risk/quota HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(quota.usage.map(|u| u.memory_mb), Some(1024));
    }

    #[test]
    fn set_network_limits_sends_patch_with_provided_fields_only() {
        let body = serde_json::json!({
            "sandbox_id": "sb-1",
            "bytes_in": 0,
            "bytes_out": 0,
            "bytes_in_limit": 4096,
            "bytes_out_limit": 0,
            "quota_exceeded": false,
            "last_sampled_at": "2026-05-15T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let usage = client
            .set_network_limits(
                "sb-1",
                SetNetworkLimitsOptions {
                    network_bytes_in_limit: Some(4096),
                    network_bytes_out_limit: None,
                },
            )
            .expect("set_network_limits should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let body = request_json_body(&request);

        assert!(
            request.starts_with("PATCH /v1/sandboxes/sb-1/network/limits HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(body, serde_json::json!({"network_bytes_in_limit": 4096}));
        assert_eq!(usage.bytes_in_limit, 4096);
    }

    #[test]
    fn health_maps_ssh_gateway_status() {
        let body = serde_json::json!({
            "status": "degraded",
            "sandboxes": 1,
            "docker": "ok",
            "caddy": "ok",
            "ssh_gateway": "disabled",
            "version": "dev"
        })
        .to_string();
        let (url, _request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let health = client.health().expect("health should succeed");

        assert_eq!(health.ssh_gateway, "disabled");
    }

    #[test]
    fn create_session_sends_expected_body() {
        let body = serde_json::json!({
            "id": "ses-1",
            "name": "default",
            "argv": ["sh", "-c", "bash"],
            "workdir": "/workspace",
            "pty": true,
            "status": "running",
            "exit_code": 0,
            "created_at": "2026-05-07T10:05:00Z",
            "started_at": "2026-05-07T10:05:01Z",
            "recording": true,
            "bytes": 0,
            "attached": 1
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let session = client
            .create_session(
                "sb-1",
                CreateSessionOptions {
                    name: Some("default".to_string()),
                    command: Some("bash".to_string()),
                    work_dir: Some("/workspace".to_string()),
                    pty: Some(true),
                    cols: Some(120),
                    rows: Some(40),
                    ..Default::default()
                },
            )
            .expect("create session should succeed");
        let request = request_rx.recv().expect("request should be captured");
        let request_lower = request.to_ascii_lowercase();

        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/sessions HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(
            request_lower.contains("authorization: bearer pat-token"),
            "missing bearer auth: {}",
            request
        );
        assert!(
            request.contains("\"command\":\"bash\""),
            "missing command: {}",
            request
        );
        assert!(
            request.contains("\"workdir\":\"/workspace\""),
            "missing workdir: {}",
            request
        );
        assert_eq!(session.status, SessionStatus::Running);
        assert_eq!(
            session.argv,
            vec!["sh".to_string(), "-c".to_string(), "bash".to_string()]
        );
    }

    #[test]
    fn list_sessions_parses_response() {
        let body = serde_json::json!({
            "sessions": [
                {
                    "id": "ses-1",
                    "name": "default",
                    "argv": ["bash"],
                    "pty": true,
                    "status": "running",
                    "exit_code": 0,
                    "created_at": "2026-05-07T10:05:00Z",
                    "started_at": "2026-05-07T10:05:01Z",
                    "recording": true,
                    "bytes": 12,
                    "attached": 1
                }
            ]
        })
        .to_string();
        let (url, _request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let sessions = client
            .list_sessions("sb-1")
            .expect("list sessions should succeed");

        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].name, "default");
        assert_eq!(sessions[0].status, SessionStatus::Running);
    }

    #[test]
    fn delete_session_accepts_no_content() {
        let (url, request_rx) =
            spawn_response_server("204 No Content", "application/json", Vec::new());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client
            .delete_session("sb-1", "ses-1")
            .expect("delete session should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("DELETE /v1/sandboxes/sb-1/sessions/ses-1 HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
    }

    #[test]
    fn session_log_returns_bytes() {
        let (url, _request_rx) =
            spawn_response_server("200 OK", "text/plain", b"session log".to_vec());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let body = client
            .session_log("sb-1", "ses-1")
            .expect("session log should succeed");

        assert_eq!(body, b"session log".to_vec());
    }

    #[test]
    fn attach_session_streams_and_signals() {
        let (url, control_rx) = spawn_session_attach_server();
        let stdout_chunks = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let stderr_chunks = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let error_messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let exits = Arc::new(Mutex::new(Vec::<ExecExitInfo>::new()));

        let stdout_capture = Arc::clone(&stdout_chunks);
        let stderr_capture = Arc::clone(&stderr_chunks);
        let error_capture = Arc::clone(&error_messages);
        let exit_capture = Arc::clone(&exits);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let handle = client
            .attach_session(
                "sb-1",
                "ses-1",
                SessionAttachOptions {
                    cols: Some(120),
                    rows: Some(40),
                    on_stdout: Some(Arc::new(move |chunk| {
                        stdout_capture.lock().expect("stdout lock").push(chunk)
                    })),
                    on_stderr: Some(Arc::new(move |chunk| {
                        stderr_capture.lock().expect("stderr lock").push(chunk)
                    })),
                    on_error: Some(Arc::new(move |message| {
                        error_capture.lock().expect("error lock").push(message)
                    })),
                    on_exit: Some(Arc::new(move |info| {
                        exit_capture.lock().expect("exit lock").push(info)
                    })),
                },
            )
            .expect("attach session should succeed");

        handle
            .write_string("pwd\n")
            .expect("stdin write should succeed");
        handle.resize(100, 30).expect("resize should succeed");
        handle.signal("INT").expect("signal should succeed");
        let result = handle.wait().expect("attach should exit cleanly");

        assert_eq!(
            result,
            ExecExitInfo {
                code: 0,
                signal: Some("TERM".to_string())
            }
        );
        assert_eq!(
            stdout_chunks.lock().expect("stdout lock").clone(),
            vec![b"hello".to_vec()]
        );
        assert_eq!(
            stderr_chunks.lock().expect("stderr lock").clone(),
            vec![b"warn".to_vec()]
        );
        assert!(error_messages.lock().expect("error lock").is_empty());
        assert_eq!(
            exits.lock().expect("exit lock").clone(),
            vec![ExecExitInfo {
                code: 0,
                signal: Some("TERM".to_string())
            }]
        );
        assert_eq!(
            serde_json::from_str::<Value>(
                &control_rx
                    .recv()
                    .expect("initial resize should be captured")
            )
            .expect("initial resize should parse"),
            serde_json::json!({ "type": "resize", "cols": 120, "rows": 40 })
        );
        assert_eq!(
            control_rx.recv().expect("stdin should be captured"),
            "binary:pwd\n"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&control_rx.recv().expect("resize should be captured"))
                .expect("resize should parse"),
            serde_json::json!({ "type": "resize", "cols": 100, "rows": 30 })
        );
        assert_eq!(
            serde_json::from_str::<Value>(&control_rx.recv().expect("signal should be captured"))
                .expect("signal should parse"),
            serde_json::json!({ "type": "signal", "signal": "INT" })
        );
    }

    // Mirrors pkg/api/v1/list_filter_test.go: list_with_tags must render every
    // tag as `?tag.<k>=<v>`, which is the prefix the server's parseTagFilter
    // keys on. The check is on the request line rather than parsed URL params
    // because the test server captures the raw HTTP request.
    #[test]
    fn list_with_tags_renders_tag_prefix_on_wire() {
        let (url, request_rx) = spawn_json_server("[]".to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let mut tags = std::collections::HashMap::new();
        tags.insert("user_id".to_string(), "alice".to_string());
        client
            .list_with_tags(&tags)
            .expect("list_with_tags should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("GET /v1/sandboxes?tag.user_id=alice HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
    }

    // URL-encoding is delegated to urlencoding::encode in build_tag_query.
    // This pins that both keys and values with reserved characters survive
    // the round trip via the server's url.Values decode (which percent-
    // decodes both sides before the `tag.` prefix check).
    #[test]
    fn list_with_tags_url_encodes_keys_and_values() {
        let (url, request_rx) = spawn_json_server("[]".to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let mut tags = std::collections::HashMap::new();
        tags.insert("user/id".to_string(), "alice bob".to_string());
        client
            .list_with_tags(&tags)
            .expect("list_with_tags should succeed");
        let request = request_rx.recv().expect("request should be captured");
        // urlencoding crate encodes space as %20 (not '+'), slash as %2F.
        assert!(
            request.starts_with("GET /v1/sandboxes?tag.user%2Fid=alice%20bob HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
    }

    fn named_sandbox_json(id: &str, name: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "name": name,
            "tags": {"team": "x"},
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb.example.com",
            "container_id": "c1",
            "container_ip": "10.0.0.1",
            "cpu": 1,
            "memory_mb": 512,
            "disk_gb": 5,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z",
            "last_active_at": "2024-01-01T00:00:00Z",
            "lifecycle": {}
        })
    }

    // Names are unique per owner and looked up with ?name=. get_by_name must
    // trust the reply only when it holds at most one sandbox carrying that
    // name: an old server ignores the filter and returns a normal list page.
    #[test]
    fn get_by_name_sends_name_query_and_verifies_reply() {
        let body = serde_json::json!([named_sandbox_json("sb-1", "agent")]).to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let found = client
            .get_by_name(" agent ")
            .expect("get_by_name should succeed")
            .expect("sandbox should be found");
        assert_eq!(found.data.id, "sb-1");
        assert_eq!(found.data.name.as_deref(), Some("agent"));
        assert_eq!(
            found.data.tags.as_ref().and_then(|t| t.get("team")).map(String::as_str),
            Some("x")
        );
        let request = request_rx.recv().expect("request");
        assert!(
            request.starts_with("GET /v1/sandboxes?name=agent HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );

        let (url, _rx) = spawn_json_server("[]".to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        assert!(client.get_by_name("agent").expect("empty reply is ok").is_none());

        for reply in [
            serde_json::json!([named_sandbox_json("sb-1", "a"), named_sandbox_json("sb-2", "b")]),
            serde_json::json!([named_sandbox_json("sb-3", "someone-else")]),
        ] {
            let (url, _rx) = spawn_json_server(reply.to_string());
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            match client.get_by_name("agent") {
                Err(Error::Client(msg)) => assert!(msg.contains("does not support sandbox name lookup"), "{}", msg),
                other => panic!("expected unsupported error, got {:?}", other.map(|s| s.map(|s| s.data.id))),
            }
        }

        let client = Client::new(Some("http://127.0.0.1:1"), Some("pat-token")).expect("client should build");
        assert!(matches!(client.get_by_name("  "), Err(Error::Client(_))));
    }

    #[test]
    fn create_options_serializes_name_and_tags() {
        let mut opts = minimal_create_options();
        assert!(serde_json::to_value(&opts).expect("serialize").get("name").is_none());
        opts.name = Some("agent".to_string());
        let mut tags = std::collections::HashMap::new();
        tags.insert("a".to_string(), "b".to_string());
        opts.tags = Some(tags);
        let value = serde_json::to_value(&opts).expect("serialize create options");
        assert_eq!(value["name"], "agent");
        assert_eq!(value["tags"]["a"], "b");
    }

    #[test]
    fn create_sends_template_id_and_gpus() {
        let (url, request_rx) = spawn_json_server(named_sandbox_json("sb-fc", "fc").to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client
            .create(CreateOptions {
                runtime: Some("firecracker".to_string()),
                template_id: Some("tpl-1".to_string()),
                gpus: Some(GPUOptions {
                    vendor: GPUVendor::Nvidia,
                    count: Some(2),
                    device_ids: Some(vec!["0".to_string(), "GPU-abc".to_string()]),
                }),
                ..minimal_create_options()
            })
            .expect("create should succeed");
        let body = request_json_body(&request_rx.recv().expect("request should be captured"));
        assert_eq!(body["template_id"], "tpl-1");
        assert_eq!(
            body["gpus"],
            serde_json::json!({"vendor": "nvidia", "count": 2, "device_ids": ["0", "GPU-abc"]})
        );

        let plain = serde_json::to_value(minimal_create_options()).expect("serialize");
        assert!(plain.get("template_id").is_none());
        assert!(plain.get("gpus").is_none());
        let amd = serde_json::to_value(GPUOptions {
            vendor: GPUVendor::Amd,
            count: None,
            device_ids: None,
        })
        .expect("serialize gpus");
        assert_eq!(amd, serde_json::json!({"vendor": "amd"}));
    }

    #[test]
    fn get_and_list_include_env() {
        // Only assert wire query for include_env; list returns [] so we avoid
        // needing a full Sandbox decode fixture for get.
        let (url, request_rx) = spawn_json_server("[]".to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let mut tags = std::collections::HashMap::new();
        tags.insert("team".to_string(), "a".to_string());
        client
            .list_with_options(&tags, true)
            .expect("list_with_options should succeed");
        let list_req = request_rx.recv().expect("list request");
        assert!(
            list_req.contains("include_env=true") && list_req.contains("tag.team=a"),
            "unexpected list request: {}",
            list_req
        );

        // get_with_options shares build_sandbox_query; assert path via a raw
        // request capture with a minimal valid Sandbox payload.
        let body = serde_json::json!({
            "id": "sb-1",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-1.example.com",
            "container_id": "c1",
            "container_ip": "10.0.0.1",
            "cpu": 1,
            "memory_mb": 512,
            "disk_gb": 5,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2024-01-01T00:00:00Z",
            "last_active_at": "2024-01-01T00:00:00Z",
            "lifecycle": {}
        })
        .to_string();
        let (url2, request_rx2) = spawn_json_server(body);
        let client2 = Client::new(Some(&url2), Some("pat-token")).expect("client should build");
        client2
            .get_with_options("sb-1", true)
            .expect("get_with_options should succeed");
        let get_req = request_rx2.recv().expect("get request");
        assert!(
            get_req.starts_with("GET /v1/sandboxes/sb-1?include_env=true HTTP/1.1\r\n"),
            "unexpected get request: {}",
            get_req
        );
    }

    // Empty filters should produce the canonical collection URL without a
    // stray query delimiter.
    #[test]
    fn list_without_tags_omits_query_string() {
        let (url, request_rx) = spawn_json_server("[]".to_string());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client.list().expect("list should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("GET /v1/sandboxes HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );

        let (url2, request_rx2) = spawn_json_server("[]".to_string());
        let client2 = Client::new(Some(&url2), Some("pat-token")).expect("client should build");
        client2
            .list_with_tags(&std::collections::HashMap::new())
            .expect("list_with_tags should succeed");
        let request2 = request_rx2.recv().expect("request should be captured");
        assert!(
            request2.starts_with("GET /v1/sandboxes HTTP/1.1\r\n"),
            "unexpected request: {}",
            request2
        );
    }

    #[test]
    fn list_page_fetches_only_one_page() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let request = read_http_request(&mut stream);
            request_tx.send(request).expect("send request");
            let body = serde_json::json!([{
                "id": "sb-page", "image": "alpine", "status": "started",
                "public_url": "", "container_id": null, "container_ip": null,
                "cpu": 1, "memory_mb": 256, "disk_gb": 1, "os_user": "root",
                "network_block_all": false, "toolbox_enabled": true,
                "created_at": "2024-01-01T00:00:00Z",
                "updated_at": "2024-01-01T00:00:00Z",
                "last_active_at": "2024-01-01T00:00:00Z", "lifecycle": {}
            }]).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Cluster-List-Placement-Ready: true\r\nX-Cluster-List-Next-Page-Token: tok-next\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            stream.write_all(response.as_bytes()).expect("write response");
        });
        let client = Client::new(Some(&format!("http://{}", addr)), Some("pat-token"))
            .expect("client");
        let page = client
            .list_page_with_options(&std::collections::HashMap::new(), false, "tok-current")
            .expect("list page");
        assert_eq!(page.sandboxes.len(), 1);
        assert_eq!(page.sandboxes[0].data.id, "sb-page");
        assert_eq!(page.next_page_token.as_deref(), Some("tok-next"));
        let request = request_rx.recv().expect("request");
        assert!(request.starts_with("GET /v1/sandboxes?page_token=tok-current HTTP/1.1\r\n"));
    }

    #[test]
    fn list_errors_on_partial_cluster_coverage() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_http_request(&mut stream);
            let body = b"[]";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Cluster-List-Partial: true\r\nX-Cluster-List-Placement-Ready: true\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).expect("write headers");
            stream.write_all(body).expect("write body");
        });
        let client =
            Client::new(Some(&format!("http://{}", addr)), Some("pat-token")).expect("client");
        let err = client.list().expect_err("partial list must fail");
        match err {
            Error::Client(msg) => assert!(msg.contains("incomplete cluster list"), "msg={msg}"),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // A2: expose_port sends visibility only when it is set.
    #[test]
    fn expose_port_sends_visibility_only_when_set() {
        for (options, want) in [
            (ExposeOptions::token(), Some(serde_json::json!({"visibility": "token"}))),
            (
                ExposeOptions::http().with_visibility(ExposeVisibility::Public),
                Some(serde_json::json!({"visibility": "public"})),
            ),
            (ExposeOptions::default(), None),
        ] {
            let (url, request_rx) = spawn_response_server(
                "200 OK",
                "application/json",
                br#"{"protocol":"http","public_url":"https://sb-1-3000.example.com","visibility":"token"}"#.to_vec(),
            );
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            let result = client.expose_port("sb-1", 3000, options).expect("expose_port should succeed");
            assert!(matches!(result, ExposeResult::Http { .. }));
            let request = request_rx.recv().expect("request should be captured");
            match want {
                Some(body) => assert_eq!(request_json_body(&request), body),
                None => assert!(request.ends_with("\r\n\r\n"), "unexpected body: {}", request),
            }
        }
    }

    // expose_port_info reports what the server sent, visibility included,
    // which ExposeResult has no field for.
    #[test]
    fn expose_port_info_reports_every_field() {
        let cases: Vec<(&[u8], ExposePortInfo)> = vec![
            (
                br#"{"protocol":"http","public_url":"https://sb-1-3000.example.com","visibility":"token"}"#,
                ExposePortInfo {
                    protocol: ExposeProtocol::Http,
                    url: "https://sb-1-3000.example.com".into(),
                    host: None,
                    host_port: None,
                    visibility: ExposeVisibility::Token,
                },
            ),
            (
                // A public port: the server leaves visibility out.
                br#"{"protocol":"http","public_url":"https://sb-1-3000.example.com"}"#,
                ExposePortInfo {
                    protocol: ExposeProtocol::Http,
                    url: "https://sb-1-3000.example.com".into(),
                    host: None,
                    host_port: None,
                    visibility: ExposeVisibility::Public,
                },
            ),
            (
                br#"{"protocol":"tcp","public_url":"tcp://example.com:40001","host":"example.com","host_port":40001}"#,
                ExposePortInfo {
                    protocol: ExposeProtocol::Tcp,
                    url: "tcp://example.com:40001".into(),
                    host: Some("example.com".into()),
                    host_port: Some(40001),
                    visibility: ExposeVisibility::Public,
                },
            ),
            (
                br#"{"protocol":"tls","public_url":"tls://sb-1-5432.example.com:443"}"#,
                ExposePortInfo {
                    protocol: ExposeProtocol::Tls,
                    url: "tls://sb-1-5432.example.com:443".into(),
                    host: None,
                    host_port: None,
                    visibility: ExposeVisibility::Public,
                },
            ),
        ];
        for (body, want) in cases {
            let (url, request_rx) =
                spawn_response_server("200 OK", "application/json", body.to_vec());
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            let got = client
                .expose_port_info("sb-1", 3000, ExposeOptions::default())
                .expect("expose_port_info should succeed");
            assert_eq!(got, want);
            let request = request_rx.recv().expect("request should be captured");
            assert!(
                request.starts_with("POST /v1/sandboxes/sb-1/ports/3000 "),
                "request: {}",
                request
            );
        }
    }

    // A value this SDK does not know is an error, never Public: reading a
    // gated port as open to everyone is the unsafe mistake.
    #[test]
    fn expose_port_info_refuses_unknown_values() {
        for (body, want) in [
            (
                br#"{"protocol":"http","public_url":"https://x","visibility":"team"}"#.as_slice(),
                "unknown port visibility: team",
            ),
            (
                br#"{"protocol":"udp","public_url":"udp://x"}"#.as_slice(),
                "unknown expose protocol: udp",
            ),
        ] {
            let (url, _request_rx) =
                spawn_response_server("200 OK", "application/json", body.to_vec());
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            match client.expose_port_info("sb-1", 3000, ExposeOptions::token()) {
                Err(Error::Client(msg)) => assert_eq!(msg, want),
                other => panic!("want Error::Client({want}), got {other:?}"),
            }
        }
    }

    // expose_port is unchanged: same variants, and a visibility it cannot
    // carry is ignored, so existing callers see no difference.
    #[test]
    fn expose_port_keeps_its_shape() {
        let (url, _request_rx) = spawn_response_server(
            "200 OK",
            "application/json",
            br#"{"protocol":"http","public_url":"https://sb-1-3000.example.com","visibility":"team"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        match client.expose_port("sb-1", 3000, ExposeOptions::default()) {
            Ok(ExposeResult::Http { url }) => assert_eq!(url, "https://sb-1-3000.example.com"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    // Sandbox tokens: the body carries only the fields that were set, and
    // the 201 maps onto SandboxToken. Mirrors the other SDKs' tests.
    #[test]
    fn create_sandbox_token_posts_scope_and_maps_answer() {
        let body = serde_json::json!({
            "token": "avmst_0.p.s",
            "token_id": "stk_abc",
            "sandbox_id": "sb-1",
            "path_prefix": "/files",
            "methods": ["GET"],
            "expires_at": "2026-11-06T10:15:00Z"
        })
        .to_string();
        let (url, request_rx) =
            spawn_response_server("201 Created", "application/json", body.into_bytes());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let token = client
            .create_sandbox_token(
                "sb-1",
                CreateSandboxTokenOptions {
                    expires_in: "15m".into(),
                    path_prefix: Some("/files".into()),
                    methods: vec!["GET".into()],
                    ..Default::default()
                },
            )
            .expect("create_sandbox_token should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/tokens HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            request_json_body(&request),
            serde_json::json!({"expires_in": "15m", "path_prefix": "/files", "methods": ["GET"]})
        );
        assert_eq!(token.token, "avmst_0.p.s");
        assert_eq!(token.token_id, "stk_abc");
        assert_eq!(token.sandbox_id, "sb-1");
        assert_eq!(token.port, None);
        assert_eq!(token.methods, vec!["GET".to_string()]);
    }

    #[test]
    fn create_sandbox_token_sends_only_the_port() {
        let (url, request_rx) = spawn_response_server(
            "201 Created",
            "application/json",
            br#"{"token":"avmst_0.p.s","token_id":"stk_x","sandbox_id":"sb-1","port":3000,"expires_at":"t"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let token = client
            .create_sandbox_token(
                "sb-1",
                CreateSandboxTokenOptions { expires_in: "1h".into(), port: Some(3000), ..Default::default() },
            )
            .expect("create_sandbox_token should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert_eq!(request_json_body(&request), serde_json::json!({"expires_in": "1h", "port": 3000}));
        assert_eq!(token.port, Some(3000));
    }

    #[test]
    fn create_sandbox_token_surfaces_400() {
        let (url, _rx) = spawn_response_server(
            "400 Bad Request",
            "application/json",
            br#"{"error":"invalid sandbox token request: expires_in is required"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client
            .create_sandbox_token("sb-1", CreateSandboxTokenOptions::default())
            .expect_err("a 400 must be an error");
        assert!(format!("{}", err).contains("expires_in"), "error: {}", err);
    }

    #[test]
    fn revoke_sandbox_tokens_posts_no_body_and_maps_answer() {
        let (url, request_rx) = spawn_response_server(
            "200 OK",
            "application/json",
            br#"{"sandbox_id":"sb-1","tokens_not_before":"2026-11-07T10:00:01Z"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let result = client.revoke_sandbox_tokens("sb-1").expect("revoke_sandbox_tokens should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/tokens/revoke HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(request.ends_with("\r\n\r\n"), "unexpected body: {}", request);
        assert_eq!(result.sandbox_id, "sb-1");
        assert_eq!(result.tokens_not_before, "2026-11-07T10:00:01Z");
    }

    #[test]
    fn sandbox_revoke_tokens_uses_its_own_id() {
        let (url, request_rx) = spawn_response_server(
            "200 OK",
            "application/json",
            br#"{"sandbox_id":"sb-1","tokens_not_before":"2026-11-07T10:00:01Z"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let data: SandboxData = serde_json::from_value(serde_json::json!({
            "id": "sb-1", "image": "alpine", "status": "started", "public_url": "", "cpu": 1,
            "memory_mb": 512, "disk_gb": 1, "os_user": "root", "network_block_all": false,
            "toolbox_enabled": true, "created_at": "", "updated_at": "", "last_active_at": "",
            "lifecycle": {}, "runtime": "docker"
        }))
        .expect("sandbox data should parse");
        let result = Sandbox::new(client, data).revoke_tokens().expect("revoke_tokens should succeed");
        let request = request_rx.recv().expect("request should be captured");
        assert!(request.starts_with("POST /v1/sandboxes/sb-1/tokens/revoke HTTP/1.1\r\n"), "unexpected request: {}", request);
        assert_eq!(result.tokens_not_before, "2026-11-07T10:00:01Z");
    }

    #[test]
    fn revoke_sandbox_tokens_surfaces_404() {
        let (url, _rx) = spawn_response_server(
            "404 Not Found",
            "application/json",
            br#"{"error":"sandbox not found"}"#.to_vec(),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client.revoke_sandbox_tokens("sb-none").expect_err("a 404 must be an error");
        assert!(format!("{}", err).contains("not found"), "error: {}", err);
    }

    // Custom-domains: POST returns 201 with the post-add list envelope, body
    // is `{"hostname": "..."}`, hostname is forwarded verbatim (server
    // lowercases). Mirrors the TS/Python/Go SDK tests for the same endpoint.
    #[test]
    fn add_custom_domain_posts_hostname_and_returns_list() {
        let body = serde_json::json!({
            "custom_domains": [
                {
                    "hostname": "api.acme.com",
                    "status": "pending_dns",
                    "created_at": "2026-05-24T10:00:00Z",
                    "updated_at": "2026-05-24T10:00:00Z"
                }
            ]
        })
        .to_string();
        let (url, request_rx) =
            spawn_response_server("201 Created", "application/json", body.into_bytes());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let domains = client
            .add_custom_domain("sb-1", "api.acme.com", None)
            .expect("add_custom_domain should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("POST /v1/sandboxes/sb-1/custom-domains HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(
            request_json_body(&request),
            serde_json::json!({"hostname": "api.acme.com"})
        );
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].hostname, "api.acme.com");
        assert_eq!(domains[0].status, CustomDomainStatus::PendingDns);
        assert!(domains[0].last_error.is_none());
        assert_eq!(domains[0].target_port, 0);
    }

    #[test]
    fn add_custom_domain_forwards_target_port() {
        let body = serde_json::json!({
            "custom_domains": [
                {
                    "hostname": "api.acme.com",
                    "status": "pending_dns",
                    "target_port": 3333,
                    "created_at": "2026-05-24T10:00:00Z",
                    "updated_at": "2026-05-24T10:00:00Z"
                }
            ]
        })
        .to_string();
        let (url, request_rx) =
            spawn_response_server("201 Created", "application/json", body.into_bytes());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let domains = client
            .add_custom_domain(
                "sb-1",
                "api.acme.com",
                Some(AddCustomDomainOptions::with_port(3333)),
            )
            .expect("add_custom_domain should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert_eq!(
            request_json_body(&request),
            serde_json::json!({"hostname": "api.acme.com", "target_port": 3333})
        );
        assert_eq!(domains[0].target_port, 3333);
    }

    #[test]
    fn add_custom_domain_omits_target_port_when_zero() {
        let (url, request_rx) = spawn_response_server(
            "201 Created",
            "application/json",
            br#"{"custom_domains":[]}"#.to_vec(),
        );

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client
            .add_custom_domain(
                "sb-1",
                "api.acme.com",
                Some(AddCustomDomainOptions::with_port(0)),
            )
            .expect("add_custom_domain should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert_eq!(
            request_json_body(&request),
            serde_json::json!({"hostname": "api.acme.com"})
        );
    }

    #[test]
    fn list_custom_domains_returns_envelope_contents() {
        let body = serde_json::json!({
            "custom_domains": [
                {
                    "hostname": "a.acme.com",
                    "status": "ready",
                    "created_at": "2026-05-24T10:00:00Z",
                    "updated_at": "2026-05-24T10:00:00Z"
                },
                {
                    "hostname": "b.acme.com",
                    "status": "failed",
                    "last_error": "no DNS",
                    "created_at": "2026-05-24T10:00:00Z",
                    "updated_at": "2026-05-24T10:00:00Z"
                }
            ]
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let domains = client
            .list_custom_domains("sb-1")
            .expect("list_custom_domains should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/sandboxes/sb-1/custom-domains HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].status, CustomDomainStatus::Ready);
        assert_eq!(domains[1].status, CustomDomainStatus::Failed);
        assert_eq!(domains[1].last_error.as_deref(), Some("no DNS"));
    }

    // 204 No Content is the success path for DELETE — `do_json` already
    // handles that case for `Result<(), Error>`. Hostname must be URL-encoded
    // into the path so dots, hyphens, and uppercase survive intact.
    #[test]
    fn remove_custom_domain_url_encodes_and_accepts_no_content() {
        let (url, request_rx) =
            spawn_response_server("204 No Content", "application/json", Vec::new());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client
            .remove_custom_domain("sb-1", "API.Acme.com")
            .expect("remove_custom_domain should succeed");
        let request = request_rx.recv().expect("request should be captured");

        // urlencoding::encode preserves unreserved chars (letters, digits,
        // '-', '_', '.', '~') so this hostname round-trips verbatim. The
        // assertion still pins the encoded path so a regression that drops
        // the helper or swaps in a stricter encoder is caught.
        assert!(
            request.starts_with(
                "DELETE /v1/sandboxes/sb-1/custom-domains/API.Acme.com HTTP/1.1\r\n"
            ),
            "unexpected request: {}",
            request
        );
    }

    // 409 Conflict is the documented response when the hostname is already
    // bound to a different sandbox. We just need to confirm it surfaces as an
    // Status error carrying the server-supplied JSON `error` field — that's the
    // contract handle_response promises for any 4xx.
    #[test]
    fn add_custom_domain_surfaces_409_conflict() {
        let body = serde_json::json!({ "error": "hostname already in use" })
            .to_string()
            .into_bytes();
        let (url, _request_rx) = spawn_response_server("409 Conflict", "application/json", body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client
            .add_custom_domain("sb-1", "taken.acme.com", None)
            .expect_err("add_custom_domain should fail on 409");

        let message = err.to_string();
        assert!(
            message.contains("409"),
            "expected status in error: {}",
            message
        );
        assert!(
            message.contains("hostname already in use"),
            "expected server message in error: {}",
            message
        );
    }

    // 412 Precondition Failed is what the server returns when the cluster
    // hasn't finished bootstrapping TLS-on-demand yet. Same propagation path
    // as 409 — we lock in the status code passes through.
    #[test]
    fn add_custom_domain_surfaces_412_precondition() {
        let body = serde_json::json!({ "error": "tls-on-demand not ready" })
            .to_string()
            .into_bytes();
        let (url, _request_rx) =
            spawn_response_server("412 Precondition Failed", "application/json", body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client
            .add_custom_domain("sb-1", "api.acme.com", None)
            .expect_err("add_custom_domain should fail on 412");

        let message = err.to_string();
        assert!(
            message.contains("412"),
            "expected status in error: {}",
            message
        );
        assert!(
            message.contains("tls-on-demand not ready"),
            "expected server message in error: {}",
            message
        );
    }

    // dns_target unwraps GET /v1/ingress/dns straight into IngressTarget —
    // no envelope on this endpoint. Locks in the path, the hostname variant
    // (most common production config), and that an empty `ips` field
    // round-trips to an empty Vec rather than failing to deserialize.
    #[test]
    fn dns_target_returns_ingress_target() {
        let body = serde_json::json!({
            "hostname": "ingress.example.com",
            "source": "hostname"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let target = client.dns_target().expect("dns_target should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/ingress/dns HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(target.hostname.as_deref(), Some("ingress.example.com"));
        assert_eq!(target.source, "hostname");
        assert!(target.ips.is_empty());
    }

    // The IPs-source variant: server returns ips array, hostname omitted.
    // Confirms `hostname` deserializes to `None` when missing and the ips
    // list round-trips intact.
    #[test]
    fn dns_target_returns_ips_variant() {
        let body = serde_json::json!({
            "ips": ["203.0.113.10", "2001:db8::1"],
            "source": "ips"
        })
        .to_string();
        let (url, _request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let target = client.dns_target().expect("dns_target should succeed");

        assert!(target.hostname.is_none());
        assert_eq!(target.source, "ips");
        assert_eq!(target.ips, vec!["203.0.113.10", "2001:db8::1"]);
    }

    // custom_domain_dns returns the composed records + target. Locks in the
    // path, the records list, the embedded target, and that `notes` is
    // optional (omitted on most rows, present on Cloudflare-style hints).
    #[test]
    fn custom_domain_dns_returns_records_and_target() {
        let body = serde_json::json!({
            "records": [
                {
                    "hostname": "api.acme.com",
                    "type": "CNAME",
                    "name": "api",
                    "value": "ingress.example.com"
                },
                {
                    "hostname": "acme.com",
                    "type": "CNAME",
                    "name": "@",
                    "value": "ingress.example.com",
                    "notes": "Cloudflare: DNS only (gray cloud)"
                }
            ],
            "target": {
                "hostname": "ingress.example.com",
                "source": "hostname"
            }
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let dns = client
            .custom_domain_dns("sb-1")
            .expect("custom_domain_dns should succeed");
        let request = request_rx.recv().expect("request should be captured");

        assert!(
            request.starts_with("GET /v1/sandboxes/sb-1/custom-domains/dns HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(dns.records.len(), 2);
        assert_eq!(dns.records[0].hostname, "api.acme.com");
        assert_eq!(dns.records[0].record_type, "CNAME");
        assert_eq!(dns.records[0].name, "api");
        assert_eq!(dns.records[0].value, "ingress.example.com");
        assert!(dns.records[0].notes.is_none());
        assert_eq!(
            dns.records[1].notes.as_deref(),
            Some("Cloudflare: DNS only (gray cloud)")
        );
        assert_eq!(dns.target.hostname.as_deref(), Some("ingress.example.com"));
        assert_eq!(dns.target.source, "hostname");
    }

    // Firecracker rootfs template lifecycle. We stub the server response
    // shape and assert the SDK maps snake_case wire fields to the Template
    // struct and hits the right method/path. Daemon-side concurrency /
    // state-machine behaviour is covered by the internal/service tests on
    // the server side.
    #[test]
    fn create_template_posts_request_and_maps_response() {
        let body = serde_json::json!({
            "id": "tpl-rust",
            "image": "docker://alpine:3.19",
            "status": "pending",
            "min_size_mib": 256,
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "has_snapshot": false,
            "has_overlay": false
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");

        let tpl = client
            .create_template(CreateTemplateOptions {
                id: Some("tpl-rust".to_string()),
                image: "docker://alpine:3.19".to_string(),
                min_size_mib: Some(256),
            })
            .expect("create_template should succeed");
        let request = request_rx.recv().expect("request captured");

        assert!(
            request.starts_with("POST /v1/templates HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(
            request.contains("\"image\":\"docker://alpine:3.19\""),
            "request body missing image: {}",
            request
        );
        assert!(
            request.contains("\"min_size_mib\":256"),
            "request body missing min_size_mib: {}",
            request
        );
        assert_eq!(tpl.id, "tpl-rust");
        assert_eq!(tpl.status, TemplateStatus::Pending);
        assert_eq!(tpl.min_size_mib, Some(256));
        assert!(!tpl.has_snapshot);
    }

    #[test]
    fn create_template_rejects_empty_image() {
        let client = Client::new(Some("http://127.0.0.1:1"), Some("pat-token"))
            .expect("client should build");
        let err = client
            .create_template(CreateTemplateOptions::default())
            .expect_err("empty image must be rejected");
        match err {
            Error::Client(msg) => assert!(msg.contains("image is required"), "msg = {}", msg),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn create_wasm_module_posts_request_and_maps_response() {
        let body = serde_json::json!({
            "id": "mod-rust",
            "module_ref": "file:///agent.wasm",
            "status": "ready",
            "module_size_bytes": 4096,
            "has_warm": true,
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:00:00Z",
            "ready_at": "2026-05-27T10:00:00Z"
        })
        .to_string();
        let (url, request_rx) = spawn_json_server(body);
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");

        let module = client
            .create_wasm_module(CreateWasmModuleOptions {
                id: None,
                module_ref: "file:///agent.wasm".to_string(),
                entrypoint: Some("_start".to_string()),
            })
            .expect("create_wasm_module should succeed");
        let request = request_rx.recv().expect("request captured");

        assert!(
            request.starts_with("POST /v1/wasm-modules HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert!(
            request.contains("\"module_ref\":\"file:///agent.wasm\""),
            "request body missing module_ref: {}",
            request
        );
        assert_eq!(module.id, "mod-rust");
        assert_eq!(module.status, WasmModuleStatus::Ready);
        assert_eq!(module.module_ref, "file:///agent.wasm");
        assert!(module.has_warm);
    }

    #[test]
    fn create_wasm_module_rejects_empty_module_ref() {
        let client = Client::new(Some("http://127.0.0.1:1"), Some("pat-token"))
            .expect("client should build");
        let err = client
            .create_wasm_module(CreateWasmModuleOptions {
                id: None,
                module_ref: String::new(),
                entrypoint: None,
            })
            .expect_err("empty module_ref must be rejected");
        match err {
            Error::Client(msg) => assert!(msg.contains("module_ref is required"), "msg = {}", msg),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn delete_wasm_module_sends_delete() {
        let (url, request_rx) = spawn_response_server("204 No Content", "application/json", Vec::new());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        client.delete_wasm_module("mod-x").expect("delete ok");
        let request = request_rx.recv().expect("request captured");
        assert!(
            request.starts_with("DELETE /v1/wasm-modules/mod-x HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
    }

    #[test]
    fn rebuild_template_surfaces_412_as_error() {
        let body = serde_json::json!({
            "error": "template not eligible for rebuild: current status=pending"
        })
        .to_string();
        let (url, _rx) = spawn_response_server("412 Precondition Failed", "application/json", body.into_bytes());

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let err = client
            .rebuild_template("tpl-pending")
            .expect_err("412 must surface as error");
        match err {
            Error::Api(api) => {
                assert_eq!(api.status(), 412);
                assert!(api.message().contains("not eligible"), "msg = {}", api.message());
            }
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn rebuild_template_returns_unhealthy_post_transition_state() {
        let body = serde_json::json!({
            "id": "tpl-rebuild",
            "image": "docker://alpine:3.19",
            "status": "unhealthy",
            "created_at": "2026-05-27T10:00:00Z",
            "updated_at": "2026-05-27T10:10:00Z",
            "has_snapshot": true,
            "has_overlay": false
        })
        .to_string();
        let (url, request_rx) = spawn_response_server("202 Accepted", "application/json", body.into_bytes());
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");

        let tpl = client.rebuild_template("tpl-rebuild").expect("rebuild ok");
        let request = request_rx.recv().expect("request captured");

        assert!(
            request.starts_with("POST /v1/templates/tpl-rebuild/rebuild HTTP/1.1\r\n"),
            "unexpected request: {}",
            request
        );
        assert_eq!(tpl.status, TemplateStatus::Unhealthy);
    }

    // Empty-records case: server returns `target` populated even when no
    // custom domains are attached, so the UI can show DNS instructions
    // before the first attach.
    #[test]
    fn custom_domain_dns_handles_empty_records() {
        let body = serde_json::json!({
            "records": [],
            "target": {
                "hostname": "ingress.example.com",
                "source": "hostname"
            }
        })
        .to_string();
        let (url, _request_rx) = spawn_json_server(body);

        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let dns = client
            .custom_domain_dns("sb-1")
            .expect("custom_domain_dns should succeed");

        assert!(dns.records.is_empty());
        assert_eq!(dns.target.hostname.as_deref(), Some("ingress.example.com"));
    }

    fn env_from(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name: &str| map.get(name).cloned()
    }

    // SB_API_TOKEN is an alias of SB_PAT_TOKEN; SB_PAT_TOKEN wins when both
    // are set, and an explicit pat_token beats both.
    #[test]
    fn resolve_token_prefers_option_then_pat_then_alias() {
        let cases: Vec<(&str, Option<&str>, Vec<(&str, &str)>, Option<&str>)> = vec![
            ("pat only", None, vec![("SB_PAT_TOKEN", "pat")], Some("pat")),
            ("alias only", None, vec![("SB_API_TOKEN", "avm_alias")], Some("avm_alias")),
            ("pat beats alias", None, vec![("SB_PAT_TOKEN", "pat"), ("SB_API_TOKEN", "avm_alias")], Some("pat")),
            ("blank pat falls through", None, vec![("SB_PAT_TOKEN", "  "), ("SB_API_TOKEN", "avm_alias")], Some("avm_alias")),
            ("option beats both", Some("opt"), vec![("SB_PAT_TOKEN", "pat"), ("SB_API_TOKEN", "avm_alias")], Some("opt")),
            ("blank option falls through", Some(" "), vec![("SB_API_TOKEN", "avm_alias")], Some("avm_alias")),
            ("nothing set", None, vec![], None),
        ];
        for (name, explicit, env, want) in cases {
            let got = resolve_token(explicit.map(String::from), env_from(&env));
            assert_eq!(got.as_deref(), want, "{}", name);
        }
    }

    #[test]
    fn resolve_team_trims_and_falls_back_to_sb_team() {
        let cases: Vec<(&str, Option<&str>, Vec<(&str, &str)>, Option<&str>)> = vec![
            ("SB_TEAM", None, vec![("SB_TEAM", " payments ")], Some("payments")),
            ("option beats SB_TEAM", Some("ml"), vec![("SB_TEAM", "payments")], Some("ml")),
            ("blank option falls through", Some("  "), vec![("SB_TEAM", "payments")], Some("payments")),
            ("blank SB_TEAM is no header", None, vec![("SB_TEAM", "   ")], None),
            ("nothing set", None, vec![], None),
        ];
        for (name, explicit, env, want) in cases {
            let got = resolve_team(explicit.map(String::from), env_from(&env));
            assert_eq!(got.as_deref(), want, "{}", name);
        }
    }

    #[test]
    fn missing_token_error_names_the_alias() {
        assert!(Error::MissingToken.to_string().contains("SB_API_TOKEN"));
    }

    /// Serves `count` requests, answering each by its request line from
    /// `routes` (404 otherwise), and hands back every raw request.
    fn spawn_route_server(
        routes: Vec<(&'static str, &'static str, String)>,
        count: usize,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for _ in 0..count {
                let (mut stream, _) = listener.accept().expect("server should accept");
                let request = read_http_request(&mut stream);
                let line = request.lines().next().unwrap_or_default().to_string();
                let (status, body) = routes
                    .iter()
                    .find(|(prefix, _, _)| line.starts_with(prefix))
                    .map(|(_, status, body)| (*status, body.clone()))
                    .unwrap_or(("404 Not Found", r#"{"error":"unexpected"}"#.to_string()));
                let head = if status.starts_with("204") {
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        body.len(),
                        body
                    )
                };
                stream.write_all(head.as_bytes()).expect("response should write");
                request_tx.send(request).expect("request should be sent");
            }
        });
        (format!("http://{}", addr), request_rx)
    }

    fn header_value<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request
            .lines()
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    }

    fn team_client(url: &str, team: Option<&str>) -> Client {
        let mut client = Client::with_config(
            ClientConfig {
                api_url: Some(url.to_string()),
                pat_token: Some("avm_admin".to_string()),
                team: team.map(String::from),
                retry: Some(RetryConfig { max_retries: Some(0), base_delay_ms: Some(1), max_delay_ms: Some(1), max_retry_after_ms: None }),
            },
            ApiVersion::V1,
        )
        .expect("client should build");
        // Pin the team so an SB_TEAM in the test environment can't leak in.
        client.team = team.map(String::from);
        client
    }

    #[test]
    fn whoami_and_tokens_round_trip_with_the_team_header() {
        let token = serde_json::json!({
            "id": "tok_abc123def456",
            "name": "ci",
            "role": "runner",
            "team": "payments",
            "created_by": "operator",
            "created_at": "2026-10-17T09:00:00Z",
            "expires_at": "2027-01-02T03:04:05Z",
            "expired": false
        });
        let mut created = token.clone();
        created["token"] = serde_json::json!("avm_secret");
        let mut expired = token.clone();
        expired["expired"] = serde_json::json!(true);
        let routes = vec![
            (
                "GET /v1/whoami ",
                "200 OK",
                serde_json::json!({
                    "principal": {"kind": "token", "id": "tok_abc123def456", "name": "ci"},
                    "role": "runner",
                    "team": "payments",
                    "expires_at": "2027-01-02T03:04:05Z",
                    "created_at": "2026-10-04T03:04:05Z"
                })
                .to_string(),
            ),
            ("POST /v1/tokens ", "201 Created", created.to_string()),
            ("GET /v1/tokens ", "200 OK", serde_json::json!({ "tokens": [expired] }).to_string()),
            ("DELETE /v1/tokens/", "204 No Content", String::new()),
        ];
        let (url, request_rx) = spawn_route_server(routes, 6);
        let client = team_client(&url, Some("ops"));

        let who = client.whoami().expect("whoami should succeed");
        assert_eq!(who.principal.id, "tok_abc123def456");
        assert_eq!(who.principal.name, "ci");
        assert_eq!(who.role, "runner");
        assert_eq!(who.team.as_deref(), Some("payments"));
        assert_eq!(who.expires_at.as_deref(), Some("2027-01-02T03:04:05Z"));
        assert_eq!(who.created_at.as_deref(), Some("2026-10-04T03:04:05Z"));
        // The operator token has no creation time: the field stays None.
        let operator: WhoAmI =
            serde_json::from_value(serde_json::json!({"principal": {"kind": "operator", "id": "operator"}, "role": "admin"}))
                .expect("an operator's whoami should decode");
        assert_eq!(operator.created_at, None);

        let made = client
            .tokens()
            .create(CreateApiTokenOptions {
                name: "ci".into(),
                role: "runner".into(),
                team: "payments".into(),
                expires_in: "90d".into(),
            })
            .expect("create should succeed");
        assert_eq!(made.token, "avm_secret");
        assert_eq!(made.api_token.id, "tok_abc123def456");
        assert_eq!(made.api_token.created_by, "operator");

        let list = client.tokens().list().expect("list should succeed");
        assert_eq!(list.tokens.len(), 1);
        assert!(list.tokens[0].expired);

        // A repeat revoke is another 204; the id is one escaped path segment.
        client.tokens().revoke("tok_abc123def456").expect("revoke should succeed");
        client.tokens().revoke(" tok_abc123def456 ").expect("repeat revoke should succeed");
        client.tokens().revoke("../sandboxes").expect("revoke should succeed");
        assert!(client.tokens().revoke("  ").is_err(), "a blank id must fail before sending");

        let requests: Vec<String> = (0..6).map(|_| request_rx.recv().expect("request")).collect();
        let lines: Vec<&str> = requests.iter().map(|r| r.lines().next().unwrap_or_default()).collect();
        assert_eq!(
            lines,
            vec![
                "GET /v1/whoami HTTP/1.1",
                "POST /v1/tokens HTTP/1.1",
                "GET /v1/tokens HTTP/1.1",
                "DELETE /v1/tokens/tok_abc123def456 HTTP/1.1",
                "DELETE /v1/tokens/tok_abc123def456 HTTP/1.1",
                "DELETE /v1/tokens/..%2Fsandboxes HTTP/1.1",
            ]
        );
        let body = requests[1].split("\r\n\r\n").nth(1).unwrap_or_default();
        let body: Value = serde_json::from_str(body).expect("create body is JSON");
        assert_eq!(
            body,
            serde_json::json!({"name": "ci", "role": "runner", "team": "payments", "expires_in": "90d"})
        );
        for request in &requests {
            assert_eq!(header_value(request, TEAM_HEADER), Some("ops"), "{}", request);
            assert_eq!(header_value(request, "authorization"), Some("Bearer avm_admin"));
        }
    }

    #[test]
    fn no_team_header_without_a_team() {
        let (url, request_rx) = spawn_route_server(
            vec![("GET /v1/tokens ", "200 OK", r#"{"tokens":null}"#.to_string())],
            1,
        );
        let client = team_client(&url, None);
        let list = client.tokens().list().expect("list should succeed");
        assert!(list.tokens.is_empty(), "a null list decodes as empty");
        let request = request_rx.recv().expect("request");
        assert_eq!(header_value(&request, TEAM_HEADER), None, "{}", request);
    }

    // runtimes().list() reads GET /v1/runtimes and maps every field the
    // server sends. backend, limits and nodes are left out by the server
    // when they do not apply (nodes for anyone but a fleet admin), and
    // decode as None.
    #[test]
    fn runtimes_list_maps_the_wire_shape() {
        let body = serde_json::json!({"runtimes": [
            {"name": "docker", "isolation": "container",
             "features": {"snapshots": true, "pause": false, "moves": "none", "warm_pool": "parked", "confidential": false},
             "available": true},
            {"name": "firecracker", "isolation": "hardware-vm", "backend": "kvm",
             "features": {"snapshots": true, "pause": true, "moves": "memory", "warm_pool": "snapshot", "confidential": false},
             "available": false, "nodes": 0, "future_field": "ignored"},
            {"name": "wasm", "isolation": "wasm",
             "features": {"snapshots": false, "pause": false, "moves": "memory", "warm_pool": "parked", "confidential": false},
             "limits": {"max_checkpoint_memory_mb": 1024},
             "available": true, "nodes": 3},
            {"name": "firecracker-nitro", "isolation": "hardware-vm", "backend": "nitro",
             "features": {"snapshots": false, "pause": false, "moves": "none", "warm_pool": "parked", "confidential": false},
             "limits": {"min_memory_mb": 256},
             "free": [{"pool": "nitro", "nodes": 2, "cpu": 6.5, "memory_mb": 8192, "nitro_vcpus": 0, "nitro_memory_mb": 4096}, {"nodes": 1, "cpu": 1, "memory_mb": 512}],
             "available": true}
        ]});
        let (url, request_rx) = spawn_route_server(vec![("GET /v1/runtimes ", "200 OK", body.to_string())], 1);
        let client = team_client(&url, Some("payments"));

        let runtimes = client.runtimes().list().expect("list should succeed");
        assert_eq!(runtimes.len(), 4);

        let docker = &runtimes[0];
        assert_eq!(docker.name, "docker");
        assert_eq!(docker.isolation, "container");
        assert_eq!(docker.backend, None);
        assert_eq!(docker.limits, None);
        assert_eq!(docker.nodes, None, "a tenant gets no node count");
        assert_eq!(docker.free, None, "a tenant gets no free room");
        assert!(docker.available);
        assert_eq!(
            docker.features,
            RuntimeFeatures {
                snapshots: true,
                pause: false,
                moves: "none".into(),
                warm_pool: "parked".into(),
                confidential: false,
            }
        );

        let fc = &runtimes[1];
        assert_eq!(fc.backend.as_deref(), Some("kvm"));
        assert!(fc.features.pause);
        assert_eq!(fc.features.moves, "memory");
        assert_eq!(fc.features.warm_pool, "snapshot");
        assert!(!fc.available);
        assert_eq!(fc.nodes, Some(0));

        let wasm = &runtimes[2];
        assert_eq!(wasm.limits, Some(RuntimeLimits { max_checkpoint_memory_mb: Some(1024), min_memory_mb: None }));
        assert_eq!(wasm.nodes, Some(3));

        let nitro = &runtimes[3];
        assert_eq!(nitro.backend.as_deref(), Some("nitro"));
        assert_eq!(nitro.features.warm_pool, "parked");
        assert_eq!(nitro.limits, Some(RuntimeLimits { min_memory_mb: Some(256), max_checkpoint_memory_mb: None }));
        assert_eq!(
            nitro.free,
            Some(vec![
                RuntimeFree { pool: Some("nitro".into()), nodes: 2, cpu: 6.5, memory_mb: 8192, nitro_vcpus: Some(0), nitro_memory_mb: Some(4096) },
                RuntimeFree { pool: None, nodes: 1, cpu: 1.0, memory_mb: 512, nitro_vcpus: None, nitro_memory_mb: None },
            ])
        );

        let request = request_rx.recv().expect("request");
        assert_eq!(request.lines().next().unwrap_or_default(), "GET /v1/runtimes HTTP/1.1");
        assert_eq!(header_value(&request, TEAM_HEADER), Some("payments"), "{}", request);
    }

    #[test]
    fn runtimes_list_reads_null_and_missing_fields_as_empty() {
        let (url, _rx) = spawn_route_server(vec![("GET /v1/runtimes ", "200 OK", r#"{"runtimes":null}"#.to_string())], 1);
        let runtimes = team_client(&url, None).runtimes().list().expect("list should succeed");
        assert!(runtimes.is_empty(), "a null list decodes as empty");

        let bare: RuntimeInfo = serde_json::from_str(r#"{"name":"gvisor"}"#).expect("a sparse entry decodes");
        assert_eq!(bare.name, "gvisor");
        assert_eq!(bare.features, RuntimeFeatures::default());
        assert!(!bare.available);
        assert_eq!((bare.backend, bare.limits, bare.nodes), (None, None, None));
    }

    // A null features or limits reads as the empty value, as the other SDKs
    // read it, instead of failing the whole list (#1456 review).
    #[test]
    fn runtimes_list_reads_null_features_and_limits() {
        let body = r#"{"runtimes":[{"name":"wasm","isolation":"wasm","features":null,"limits":null,"available":true}]}"#;
        let (url, _rx) = spawn_route_server(vec![("GET /v1/runtimes ", "200 OK", body.to_string())], 1);
        let runtimes = team_client(&url, None).runtimes().list().expect("null features should decode");
        assert_eq!(runtimes.len(), 1);
        assert_eq!(runtimes[0].features, RuntimeFeatures::default());
        assert_eq!(runtimes[0].limits, None);
        assert!(runtimes[0].available);
    }

    // backend and warm map when the server sends them, and are None when it
    // leaves them out (a container, or a sandbox made before the fields).
    #[test]
    fn sandbox_reads_backend_and_warm() {
        let sandbox = |extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "id": "sb-1",
                "image": "ubuntu:22.04",
                "status": "started",
                "public_url": "https://sb-1.example.com",
                "cpu": 1,
                "memory_mb": 512,
                "disk_gb": 10,
                "os_user": "root",
                "network_block_all": false,
                "toolbox_enabled": true,
                "created_at": "2026-05-07T10:00:00Z",
                "updated_at": "2026-05-07T10:00:00Z",
                "last_active_at": "2026-05-07T10:00:00Z",
                "runtime": "firecracker"
            });
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            body.to_string()
        };
        let (url, rx) = spawn_route_server(
            vec![("GET /v1/sandboxes/sb-1 ", "200 OK", sandbox(serde_json::json!({"backend": "kvm", "warm": "snapshot"})))],
            1,
        );
        let got = team_client(&url, None).get("sb-1").expect("get should succeed");
        assert!(rx.recv().unwrap().starts_with("GET /v1/sandboxes/sb-1 HTTP/1.1\r\n"));
        assert_eq!(got.data.backend.as_deref(), Some("kvm"));
        assert_eq!(got.data.warm.as_deref(), Some("snapshot"));

        let (url, _rx) = spawn_route_server(vec![("GET /v1/sandboxes/sb-1 ", "200 OK", sandbox(serde_json::json!({})))], 1);
        let got = team_client(&url, None).get("sb-1").expect("get should succeed");
        assert_eq!((got.data.backend, got.data.warm), (None, None));

        // Absent fields are not written back out.
        let raw: SandboxData = serde_json::from_str(&sandbox(serde_json::json!({}))).unwrap();
        let out = serde_json::to_value(&raw).unwrap();
        assert!(out.get("backend").is_none() && out.get("warm").is_none(), "{}", out);
    }

    #[test]
    fn runtimes_list_keeps_the_server_refusal() {
        let (url, _rx) = spawn_route_server(
            vec![(
                "GET /v1/runtimes ",
                "403 Forbidden",
                r#"{"error":"sandbox token cannot sandbox.read"}"#.to_string(),
            )],
            1,
        );
        let err = team_client(&url, None).runtimes().list().expect_err("a refusal is an error");
        assert!(err.to_string().contains("cannot sandbox.read"), "{}", err);
    }

    #[test]
    fn token_refusal_keeps_the_server_message() {
        let (url, _request_rx) = spawn_route_server(
            vec![(
                "POST /v1/tokens ",
                "403 Forbidden",
                r#"{"error":"role viewer on team payments cannot token.write","required_permission":"token.write","role":"viewer"}"#.to_string(),
            )],
            1,
        );
        let err = team_client(&url, None)
            .tokens()
            .create(CreateApiTokenOptions::default())
            .expect_err("a viewer cannot create tokens");
        assert!(err.to_string().contains("cannot token.write"), "{}", err);
    }

    #[test]
    fn websocket_request_carries_the_team() {
        let request = websocket_request("wss://sandbox.example.com/v1/x".into(), "pat", Some("payments"))
            .expect("request should build");
        assert_eq!(request.headers().get("authorization").unwrap(), "Bearer pat");
        assert_eq!(request.headers().get(TEAM_HEADER).unwrap(), "payments");

        let bare = websocket_request("wss://sandbox.example.com/v1/x".into(), "pat", None)
            .expect("request should build");
        assert!(bare.headers().get(TEAM_HEADER).is_none());

        assert!(websocket_request("wss://sandbox.example.com/v1/x".into(), "pat", Some("bad\nteam")).is_err());
    }

    // ER4: a call that sends a newer option first checks the agent lists it
    // and fails closed against an older toolboxd. The list is cached per
    // sandbox and refetched on a miss.
    #[test]
    fn require_toolbox_features_fails_closed_on_an_older_agent() {
        let (url, hits, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(r#"{"version":"0.6.12","features":["files.create_only"]}"#.to_string()),
            Reply::ok(r#"{"version":"0.6.12","features":["files.create_only"]}"#.to_string()),
            Reply::ok(r#"{"version":"0.6.0"}"#.to_string()),
            Reply::status("404 Not Found"),
        ]);
        let client = no_retry_client(&url);

        client.require_toolbox_features("sb-1", &[]).expect("no features needs no call");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        client
            .require_toolbox_features("sb-1", &["files.create_only"])
            .expect("listed feature is allowed");
        client
            .require_toolbox_features("sb-1", &["files.create_only"])
            .expect("cached feature is allowed");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(requests.lock().unwrap()[0].starts_with("GET /v1/sandboxes/sb-1/toolbox/version "));

        match client.require_toolbox_features("sb-1", &["files.create_only", "exec.max_output_bytes"]) {
            Err(Error::UnsupportedFeature(err)) => {
                assert_eq!(err.sandbox_id(), "sb-1");
                assert_eq!(err.features(), &["exec.max_output_bytes".to_string()]);
                assert_eq!(err.agent_version(), "0.6.12");
                assert!(err.to_string().contains("toolboxd 0.6.12"));
            }
            other => panic!("want UnsupportedFeature, got {:?}", other),
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // An agent older than the features list sends none.
        match client.require_toolbox_features("sb-1", &["exec.max_output_bytes"]) {
            Err(Error::UnsupportedFeature(err)) => {
                assert_eq!(err.features(), &["exec.max_output_bytes".to_string()]);
                assert!(err.to_string().contains("toolboxd 0.6.0"));
            }
            other => panic!("want UnsupportedFeature, got {:?}", other),
        }
        let unnamed = UnsupportedFeatureError {
            sandbox_id: "sb-1".to_string(),
            features: vec!["a".to_string(), "b".to_string()],
            agent_version: String::new(),
            runtime: String::new(),
        };
        let wasm = UnsupportedFeatureError {
            sandbox_id: "sb-w".to_string(),
            features: vec!["files.verbs".to_string()],
            agent_version: "v9".to_string(),
            runtime: "wasm".to_string(),
        };
        assert_eq!(wasm.runtime(), "wasm");
        assert_eq!(wasm.to_string(), "sandbox sb-w is a WebAssembly sandbox, which does not support files.verbs");
        assert!(unnamed.to_string().contains("runs an older toolboxd, which does not support a, b;"));

        // A failed /version call is returned as is.
        match client.require_toolbox_features("sb-missing", &["files.create_only"]) {
            Err(Error::Api(err)) => assert_eq!(err.status(), 404),
            other => panic!("want Api 404, got {:?}", other),
        }
    }

    // E1 + ER4 mixed-version: an exec with an output cap against an agent
    // that does not list the caps reads /version and stops there; the
    // command is never sent.
    #[test]
    fn exec_output_caps_fail_closed_on_an_older_agent() {
        for version in [r#"{"version":"0.6.11","features":[]}"#, r#"{"version":"0.6.0"}"#] {
            let (url, hits, requests) = spawn_recording_scripted_server(vec![Reply::ok(version.to_string())]);
            let client = no_retry_client(&url);
            let err = client
                .exec(
                    "sb-1",
                    ExecRequest { command: "yes".into(), max_stderr_bytes: Some(1024), ..Default::default() },
                )
                .expect_err("an older agent must refuse the cap");
            match err {
                Error::UnsupportedFeature(err) => {
                    assert_eq!(err.features(), &["exec.max_output_bytes".to_string()]);
                    assert!(err.to_string().contains("restart the sandbox"));
                }
                other => panic!("want UnsupportedFeature, got {:?}", other),
            }
            assert_eq!(hits.load(Ordering::SeqCst), 1, "only /version may be called");
            assert!(requests.lock().unwrap()[0].starts_with("GET /v1/sandboxes/sb-1/toolbox/version "));
        }
    }

    #[test]
    fn exec_sends_output_caps_when_the_agent_lists_them() {
        let (url, hits, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(r#"{"version":"0.6.12","features":["exec.max_output_bytes"]}"#.to_string()),
            Reply::ok(r#"{"stdout":"aaaa","stderr":"","exit_code":0,"duration_ms":1,"stdout_truncated":true}"#.to_string()),
        ]);
        let client = no_retry_client(&url);
        let result = client
            .exec(
                "sb-1",
                ExecRequest { command: "yes a".into(), max_stdout_bytes: Some(4), ..Default::default() },
            )
            .expect("capped exec");
        assert!(result.stdout_truncated && !result.stderr_truncated);
        assert_eq!(result.stdout, "aaaa");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let exec = requests.lock().unwrap()[1].clone();
        assert!(exec.starts_with("POST /v1/sandboxes/sb-1/toolbox/process/execute "), "{}", exec);
        assert!(exec.contains(r#""max_stdout_bytes":4"#) && !exec.contains("max_stderr_bytes"), "{}", exec);

        // No cap, no /version call; an older agent's reply reads untruncated.
        let (url, hits, _) = spawn_recording_scripted_server(vec![Reply::ok(
            r#"{"stdout":"","stderr":"","exit_code":0,"duration_ms":1}"#.to_string(),
        )]);
        let result = no_retry_client(&url).exec("sb-1", "ls".into()).expect("plain exec");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(!result.stdout_truncated && !result.stderr_truncated);
    }

    /// Serves one HTTP `/version` answer, then accepts one exec-stream
    /// WebSocket, reports its start message and answers exit 0.
    fn spawn_version_then_stream_server(version: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut first, _) = listener.accept().expect("version request");
            let request = read_http_request(&mut first);
            assert!(request.starts_with("GET /v1/sandboxes/sb-1/toolbox/version "), "{}", request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                version.len()
            );
            first.write_all(head.as_bytes()).expect("version head");
            first.write_all(version.as_bytes()).expect("version body");
            drop(first);
            listener.set_nonblocking(true).expect("non-blocking");
            let runtime = Builder::new_current_thread().enable_all().build().expect("runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                let (stream, _) = listener.accept().await.expect("stream accept");
                let ws = accept_async(stream).await.expect("websocket accept");
                let (mut write, mut read) = ws.split();
                if let Some(Ok(Message::Text(text))) = read.next().await {
                    start_tx.send(text.to_string()).expect("start message");
                }
                write
                    .send(Message::Text(serde_json::json!({ "type": "exit", "code": 0 }).to_string().into()))
                    .await
                    .expect("exit frame");
            });
        });
        (format!("http://{}", addr), start_rx)
    }

    // E2 + ER4: argv on exec and the exec stream goes out only after the
    // agent listed exec.argv; an older agent gets the /version read only.
    #[test]
    fn exec_argv_is_checked_against_the_agent() {
        let argv: Vec<String> = ["printf", "%s|", "a b", "$HOME", "; echo pwned"].iter().map(|s| s.to_string()).collect();
        let (url, hits, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(r#"{"version":"0.6.12","features":["exec.argv"]}"#.to_string()),
            Reply::ok(r#"{"stdout":"","stderr":"","exit_code":0,"duration_ms":1}"#.to_string()),
        ]);
        no_retry_client(&url)
            .exec("sb-1", ExecRequest { argv: Some(argv.clone()), ..Default::default() })
            .expect("argv exec");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let exec = requests.lock().unwrap()[1].clone();
        assert!(exec.contains(&serde_json::to_string(&argv).unwrap()), "{}", exec);

        let (url, hits, requests) = spawn_recording_scripted_server(vec![Reply::ok(
            r#"{"version":"0.6.11","features":["exec.max_output_bytes"]}"#.to_string(),
        )]);
        let client = no_retry_client(&url);
        match client.exec("sb-1", ExecRequest { argv: Some(argv.clone()), ..Default::default() }) {
            Err(Error::UnsupportedFeature(err)) => assert_eq!(err.features(), &["exec.argv".to_string()]),
            other => panic!("want UnsupportedFeature, got {:?}", other.map(|r| r.exit_code)),
        }
        match client.exec_stream("sb-1", ExecStreamOptions { argv: Some(argv.clone()), ..Default::default() }) {
            Err(Error::UnsupportedFeature(err)) => assert_eq!(err.features(), &["exec.argv".to_string()]),
            Err(other) => panic!("want UnsupportedFeature, got {:?}", other),
            Ok(_) => panic!("an older agent got an argv stream"),
        }
        assert_eq!(hits.load(Ordering::SeqCst), 2, "only /version may be called");
        assert!(requests.lock().unwrap().iter().all(|r| r.starts_with("GET /v1/sandboxes/sb-1/toolbox/version ")));

        let (url, start_rx) = spawn_version_then_stream_server(r#"{"version":"0.6.12","features":["exec.argv"]}"#);
        let handle = no_retry_client(&url)
            .exec_stream("sb-1", ExecStreamOptions { argv: Some(argv.clone()), ..Default::default() })
            .expect("argv stream");
        assert_eq!(handle.wait().expect("exit").code, 0);
        let start: Value = serde_json::from_str(&start_rx.recv_timeout(Duration::from_secs(5)).expect("start")).unwrap();
        assert_eq!(start["argv"], serde_json::json!(argv));
    }

    #[test]
    fn exec_stream_needs_command_or_argv() {
        let client = no_retry_client("http://127.0.0.1:9");
        for (options, want) in [
            (
                ExecStreamOptions { command: "ls".into(), argv: Some(vec!["ls".into()]), ..Default::default() },
                "set command or argv, not both",
            ),
            (ExecStreamOptions { command: " ".into(), ..Default::default() }, "command is required"),
            (ExecStreamOptions { argv: Some(vec![]), ..Default::default() }, "command is required"),
        ] {
            match client.exec_stream("sb-1", options) {
                Err(Error::Client(msg)) => assert_eq!(msg, want),
                Err(other) => panic!("want Client error {:?}, got {:?}", want, other),
                Ok(_) => panic!("want Client error {:?}", want),
            }
        }
    }

    fn no_retry_client(url: &str) -> Client {
        Client::with_config(
            ClientConfig {
                api_url: Some(url.to_string()),
                pat_token: Some("pat-token".to_string()),
                retry: Some(RetryConfig {
                    max_retries: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ApiVersion::V1,
        )
        .expect("client should build")
    }

    // Every HTTP error response is Error::Api(ApiError) carrying the status,
    // the server's stable code and its Retry-After; Display keeps the
    // "API error: <status>: <message>" text of the old Error::Api(String).
    #[test]
    fn http_errors_carry_status_code_and_retry_after() {
        struct Case {
            name: &'static str,
            status_line: &'static str,
            content_type: &'static str,
            headers: &'static str,
            body: &'static str,
            status: u16,
            code: Option<&'static str>,
            message: &'static str,
            retry_after: Option<Duration>,
        }
        let cases = [
            Case {
                name: "422 idempotency_key_reused",
                status_line: "422 Unprocessable Entity",
                content_type: "application/json",
                headers: "",
                body: r#"{"error":"Idempotency-Key reused with a different request","code":"idempotency_key_reused"}"#,
                status: 422,
                code: Some("idempotency_key_reused"),
                message: "Idempotency-Key reused with a different request",
                retry_after: None,
            },
            Case {
                name: "503 egress_floor_not_ready with Retry-After",
                status_line: "503 Service Unavailable",
                content_type: "application/json",
                headers: "Retry-After: 5\r\n",
                body: r#"{"error":"egress deny floor not ready","code":"egress_floor_not_ready"}"#,
                status: 503,
                code: Some("egress_floor_not_ready"),
                message: "egress deny floor not ready",
                retry_after: Some(Duration::from_secs(5)),
            },
            Case {
                name: "non-JSON body keeps the body text and has no code",
                status_line: "502 Bad Gateway",
                content_type: "text/html",
                headers: "",
                body: "<html>Bad Gateway</html>",
                status: 502,
                code: None,
                message: "<html>Bad Gateway</html>",
                retry_after: None,
            },
        ];
        for case in cases {
            let (url, _request_rx) = spawn_response_server_with_headers(
                case.status_line,
                case.content_type,
                case.headers,
                case.body.as_bytes().to_vec(),
            );
            let err = no_retry_client(&url)
                .create(CreateOptions {
                    image: "ubuntu:22.04".to_string(),
                    ..Default::default()
                })
                .expect_err(case.name);
            let display = err.to_string();
            let Error::Api(api) = err else {
                panic!("{}: want Error::Api, got {:?}", case.name, err);
            };
            assert_eq!(api.status(), case.status, "{}", case.name);
            assert_eq!(api.code(), case.code, "{}", case.name);
            assert_eq!(api.message(), case.message, "{}", case.name);
            assert_eq!(api.retry_after(), case.retry_after, "{}", case.name);
            assert_eq!(
                display,
                format!("API error: {}: {}", case.status_line, case.message),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn status_predicates_name_the_common_statuses() {
        // (status line, not_found, conflict, capacity, timeout, auth)
        let cases = [
            ("401 Unauthorized", false, false, false, false, true),
            ("403 Forbidden", false, false, false, false, true),
            ("404 Not Found", true, false, false, false, false),
            ("408 Request Timeout", false, false, false, true, false),
            ("409 Conflict", false, true, false, false, false),
            ("503 Service Unavailable", false, false, true, false, false),
            ("504 Gateway Timeout", false, false, false, true, false),
            ("400 Bad Request", false, false, false, false, false),
            ("412 Precondition Failed", false, false, false, false, false),
            ("500 Internal Server Error", false, false, false, false, false),
            ("502 Bad Gateway", false, false, false, false, false),
        ];
        for (line, not_found, conflict, capacity, timeout, auth) in cases {
            let (url, _rx) = spawn_response_server_with_headers(
                line,
                "application/json",
                "",
                br#"{"error":"no"}"#.to_vec(),
            );
            let err = no_retry_client(&url).get("sb-1").expect_err(line);
            let got = (
                err.is_not_found(),
                err.is_conflict(),
                err.is_capacity(),
                err.is_timeout(),
                err.is_auth(),
            );
            assert_eq!(got, (not_found, conflict, capacity, timeout, auth), "{line}");
            let api = err.api_error().expect(line);
            assert_eq!(
                (api.is_not_found(), api.is_conflict(), api.is_capacity(), api.is_timeout(), api.is_auth()),
                got,
                "{line}"
            );
            // The existing Error::Api arm still matches every HTTP error.
            assert!(matches!(err, Error::Api(_)), "{line}");
        }
        let client_err = Error::Client("bad argument".to_string());
        assert!(client_err.api_error().is_none());
        assert!(!client_err.is_not_found() && !client_err.is_timeout() && !client_err.is_auth());
    }

    #[test]
    fn idempotency_key_reused_is_not_retried() {
        let (url, hits) = spawn_scripted_server(vec![Reply::Json {
            status: "422 Unprocessable Entity",
            body: r#"{"error":"reused","code":"idempotency_key_reused"}"#.to_string(),
            delay: Duration::ZERO,
        }]);
        let err = fast_retry_client(&url)
            .create(CreateOptions {
                image: "ubuntu:22.04".to_string(),
                ..Default::default()
            })
            .expect_err("a reused key is refused");
        assert!(
            matches!(&err, Error::Api(api) if api.code() == Some("idempotency_key_reused")),
            "unexpected error: {:?}",
            err
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1, "a 422 is not re-sent");
    }

    #[test]
    fn error_retry_after_reads_an_http_date() {
        let at = SystemTime::now() + Duration::from_secs(60);
        let api = ApiError::from_response(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            Some(&format_imf_fixdate(at)),
            r#"{"error":"busy","code":"overloaded"}"#,
        );
        let wait = api.retry_after().expect("a date parses");
        assert!(wait > Duration::from_secs(50) && wait <= Duration::from_secs(60), "{:?}", wait);
        let malformed = ApiError::from_response(reqwest::StatusCode::SERVICE_UNAVAILABLE, Some("soon"), "{}");
        assert_eq!(malformed.retry_after(), None);
        assert_eq!(malformed.code(), None, "JSON without an error field has no code");
        assert_eq!(malformed.message(), "{}");
    }

    /// The `Idempotency-Key` header of a raw request, if it has one.
    fn idempotency_key_of(request: &str) -> Option<String> {
        request
            .split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case(IDEMPOTENCY_KEY_HEADER))
            .map(|(_, value)| value.trim().to_string())
    }

    fn is_generated_key(key: &str) -> bool {
        key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn create_ok_json() -> String {
        serde_json::json!({
            "id": "sb-keyed",
            "image": "ubuntu:22.04",
            "status": "started",
            "public_url": "https://sb-keyed.example.com",
            "cpu": 2,
            "memory_mb": 2048,
            "disk_gb": 20,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-05-07T10:00:00Z",
            "updated_at": "2026-05-07T10:00:00Z",
            "last_active_at": "2026-05-07T10:00:00Z"
        })
        .to_string()
    }

    #[test]
    fn create_sends_the_callers_idempotency_key_not_in_the_body() {
        let (url, _hits, requests) = spawn_recording_scripted_server(vec![Reply::ok(create_ok_json())]);
        fast_retry_client(&url)
            .create(CreateOptions {
                image: "ubuntu:22.04".to_string(),
                idempotency_key: Some(" order-42 ".to_string()),
                ..Default::default()
            })
            .expect("create should succeed");
        let requests = requests.lock().expect("requests lock");
        assert_eq!(idempotency_key_of(&requests[0]).as_deref(), Some("order-42"));
        let body = request_json_body(&requests[0]);
        assert!(body.get("idempotency_key").is_none(), "key leaked into the body: {}", body);
        assert_eq!(body["image"], "ubuntu:22.04");
    }

    #[test]
    fn create_keeps_one_idempotency_key_across_retries() {
        let cases: Vec<(&str, Vec<Reply>, Option<&str>)> = vec![
            (
                "generated key across 503s",
                vec![paced("503 Service Unavailable", Some("0")), paced("503 Service Unavailable", Some("0")), Reply::ok(create_ok_json())],
                None,
            ),
            ("generated key across dropped connections", vec![Reply::Hangup, Reply::Hangup, Reply::ok(create_ok_json())], None),
            ("caller's key across a 503", vec![paced("503 Service Unavailable", Some("0")), Reply::ok(create_ok_json())], Some("order-42")),
        ];
        for (name, script, key) in cases {
            let attempts = script.len();
            let (url, hits, requests) = spawn_recording_scripted_server(script);
            let sandbox = fast_retry_client(&url)
                .create(CreateOptions {
                    image: "ubuntu:22.04".to_string(),
                    idempotency_key: key.map(String::from),
                    ..Default::default()
                })
                .unwrap_or_else(|err| panic!("{}: {}", name, err));
            assert_eq!(sandbox.data.id, "sb-keyed", "{}", name);
            assert_eq!(hits.load(Ordering::SeqCst), attempts, "{}", name);
            let keys: Vec<String> = requests
                .lock()
                .expect("requests lock")
                .iter()
                .map(|request| idempotency_key_of(request).expect("every attempt sends a key"))
                .collect();
            match key {
                Some(key) => assert_eq!(keys[0], key, "{}", name),
                None => assert!(is_generated_key(&keys[0]), "{}: {:?}", name, keys),
            }
            assert!(keys.iter().all(|k| *k == keys[0]), "{}: {:?}", name, keys);
        }
    }

    #[test]
    fn each_create_call_gets_a_new_idempotency_key() {
        let (url, _hits, requests) = spawn_recording_scripted_server(vec![Reply::ok(create_ok_json())]);
        let client = fast_retry_client(&url);
        for key in [None, None, Some("   ")] {
            client
                .create(CreateOptions {
                    image: "ubuntu:22.04".to_string(),
                    idempotency_key: key.map(String::from),
                    ..Default::default()
                })
                .expect("create should succeed");
        }
        let keys: Vec<String> = requests
            .lock()
            .expect("requests lock")
            .iter()
            .map(|request| idempotency_key_of(request).expect("a key"))
            .collect();
        assert_eq!(keys.len(), 3);
        assert!(keys.iter().all(|k| is_generated_key(k)), "{:?}", keys);
        assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2], "{:?}", keys);
    }

    #[test]
    fn only_sandbox_create_sends_the_idempotency_key() {
        let (url, _hits, requests) = spawn_recording_scripted_server(vec![Reply::ok(create_ok_json())]);
        let client = fast_retry_client(&url);
        let _ = client.get("sb-keyed");
        let _ = client.exec("sb-keyed", ExecRequest::from("true"));
        let requests = requests.lock().expect("requests lock");
        assert_eq!(requests.len(), 2);
        for request in requests.iter() {
            assert_eq!(idempotency_key_of(request), None, "{}", request.lines().next().unwrap_or(""));
        }
    }

    #[test]
    fn new_idempotency_keys_are_hex_and_unique() {
        let keys: std::collections::HashSet<String> = (0..1000).map(|_| new_idempotency_key()).collect();
        assert_eq!(keys.len(), 1000);
        assert!(keys.iter().all(|k| is_generated_key(k)));
    }

    /// How the fake file-watch server ends its side.
    enum WatchServerEnd {
        /// Send `{"type":"end","reason":...}` and close normally.
        EndFrame(&'static str),
        /// Wait for the client to close, then report "client closed".
        AwaitClientClose,
        /// Drop the connection without a close frame.
        Drop,
    }

    // tungstenite fixes the handshake callback's error type (a whole HTTP
    // response), which clippy calls large.
    #[allow(clippy::result_large_err)]
    /// A toolboxd-like file-watch WebSocket. It reports the handshake's URI
    /// and Authorization header, waits `delay`, sends `frames` in order, then
    /// ends as `end` says.
    fn spawn_watch_server(
        delay: Duration,
        frames: Vec<serde_json::Value>,
        end: WatchServerEnd,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        listener.set_nonblocking(true).expect("listener should be non-blocking");
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let runtime = Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime should build");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)
                    .expect("tokio listener should build");
                let (stream, _) = listener.accept().await.expect("server should accept");
                let handshake_tx = seen_tx.clone();
                let ws_stream = tokio_tungstenite::accept_hdr_async(
                    stream,
                    move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        let auth = request
                            .headers()
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let _ = handshake_tx.send(format!("uri {}", request.uri()));
                        let _ = handshake_tx.send(format!("auth {}", auth));
                        Ok(response)
                    },
                )
                .await
                .expect("websocket should accept");
                let (mut write, mut read) = ws_stream.split();
                tokio::time::sleep(delay).await;
                for frame in frames {
                    write
                        .send(Message::Text(frame.to_string().into()))
                        .await
                        .expect("frame should send");
                }
                match end {
                    WatchServerEnd::EndFrame(reason) => {
                        write
                            .send(Message::Text(
                                serde_json::json!({ "type": "end", "reason": reason }).to_string().into(),
                            ))
                            .await
                            .expect("end frame should send");
                        let _ = write.send(Message::Close(None)).await;
                    }
                    WatchServerEnd::AwaitClientClose => loop {
                        match read.next().await {
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                let _ = seen_tx.send("client closed".to_string());
                                break;
                            }
                            Some(Ok(_)) => {}
                        }
                    },
                    WatchServerEnd::Drop => {}
                }
            });
        });

        (format!("http://{}", addr), seen_rx)
    }

    /// A server that refuses the WebSocket handshake with one write, so the
    /// client reads the head and the body together.
    fn spawn_handshake_refusal(status_line: &str, extra_headers: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let response = format!(
            "HTTP/1.1 {}\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status_line,
            extra_headers,
            body.len(),
            body
        );
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("server should accept");
            let _ = read_http_request(&mut stream);
            stream.write_all(response.as_bytes()).expect("response should write");
        });
        format!("http://{}", addr)
    }

    fn watch_start(path: &str, recursive: bool) -> serde_json::Value {
        serde_json::json!({ "type": "start", "path": path, "recursive": recursive })
    }

    fn recorded_events() -> (Arc<Mutex<Vec<FileEvent>>>, impl FnMut(FileEvent) + Send + 'static) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let capture = Arc::clone(&events);
        (events, move |event| capture.lock().expect("events lock").push(event))
    }

    #[test]
    fn watch_files_returns_after_start_and_delivers_events_in_order() {
        let (url, seen) = spawn_watch_server(
            Duration::from_millis(150),
            vec![
                watch_start("/work dir", true),
                serde_json::json!({ "type": "events", "events": [
                    { "type": "create", "path": "/work dir/a.txt" },
                    { "type": "write", "path": "/work dir/a.txt" },
                    { "type": "create", "path": "/work dir/sub", "is_dir": true },
                    { "type": "overflow", "reason": "kernel_queue" },
                ]}),
                serde_json::json!({ "type": "something_new" }),
                serde_json::json!({ "type": "events", "events": [
                    { "type": "future_kind", "path": "/work dir/b" },
                ]}),
            ],
            WatchServerEnd::EndFrame("the watched folder was removed"),
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let (events, on_event) = recorded_events();
        let started = std::time::Instant::now();
        let handle = client
            .watch_files("sb-1", "/work dir", WatchOptions { recursive: true }, on_event)
            .expect("watch should start");
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "watch_files returned before the start frame"
        );
        assert_eq!(
            seen.recv().expect("uri"),
            "uri /v1/sandboxes/sb-1/toolbox/files/watch?path=%2Fwork%20dir&recursive=true"
        );
        assert_eq!(seen.recv().expect("auth"), "auth Bearer pat-token");

        match handle.wait() {
            Err(Error::Client(reason)) => assert_eq!(reason, "the watched folder was removed"),
            other => panic!("want the end reason, got {:?}", other),
        }
        let event = |kind: &str, path: &str, is_dir: bool, reason: Option<&str>| FileEvent {
            kind: kind.to_string(),
            path: path.to_string(),
            is_dir,
            reason: reason.map(String::from),
        };
        assert_eq!(
            events.lock().expect("events lock").clone(),
            vec![
                event("create", "/work dir/a.txt", false, None),
                event("write", "/work dir/a.txt", false, None),
                event("create", "/work dir/sub", true, None),
                event("overflow", "", false, Some("kernel_queue")),
                event("future_kind", "/work dir/b", false, None),
            ]
        );
    }

    #[test]
    fn watch_files_stop_closes_the_socket_and_wait_returns_ok() {
        let (url, seen) = spawn_watch_server(
            Duration::ZERO,
            vec![watch_start("/work", false)],
            WatchServerEnd::AwaitClientClose,
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let (_, on_event) = recorded_events();
        let sandbox_handle = client
            .watch_files("sb-1", "/work", WatchOptions::default(), on_event)
            .expect("watch should start");
        // Not recursive: the query has no recursive parameter at all.
        assert_eq!(seen.recv().expect("uri"), "uri /v1/sandboxes/sb-1/toolbox/files/watch?path=%2Fwork");
        sandbox_handle.stop();
        sandbox_handle.stop();
        sandbox_handle.wait().expect("wait after stop should be Ok");
        let _ = seen.recv().expect("auth");
        assert_eq!(
            seen.recv_timeout(Duration::from_secs(5)).expect("server should see the close"),
            "client closed"
        );
    }

    #[test]
    fn dropping_the_watch_handle_stops_the_watch() {
        let (url, seen) = spawn_watch_server(
            Duration::ZERO,
            vec![watch_start("/work", false)],
            WatchServerEnd::AwaitClientClose,
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let (_, on_event) = recorded_events();
        let handle = client
            .watch_files("sb-1", "/work", WatchOptions::default(), on_event)
            .expect("watch should start");
        drop(handle);
        let _ = seen.recv().expect("uri");
        let _ = seen.recv().expect("auth");
        assert_eq!(
            seen.recv_timeout(Duration::from_secs(5)).expect("server should see the close"),
            "client closed"
        );
    }

    #[test]
    fn watch_files_reports_a_dropped_connection() {
        let (url, _seen) = spawn_watch_server(
            Duration::ZERO,
            vec![watch_start("/work", false)],
            WatchServerEnd::Drop,
        );
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let (_, on_event) = recorded_events();
        let handle = client
            .watch_files("sb-1", "/work", WatchOptions::default(), on_event)
            .expect("watch should start");
        assert!(handle.wait().is_err(), "a dropped connection must not look like a clean stop");
    }

    #[test]
    fn watch_files_fails_when_the_watch_ends_before_it_starts() {
        let (url, _seen) = spawn_watch_server(Duration::ZERO, vec![], WatchServerEnd::EndFrame("gone"));
        let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
        let (_, on_event) = recorded_events();
        match client.watch_files("sb-1", "/work", WatchOptions::default(), on_event) {
            Err(Error::Client(reason)) => assert_eq!(reason, "gone"),
            Err(other) => panic!("want the end reason, got {:?}", other),
            Ok(_) => panic!("want an error"),
        }
    }

    // The wait for the start frame is bounded; a result inside the limit
    // passes through unchanged.
    #[test]
    fn file_watch_start_wait_is_bounded() {
        let runtime = Builder::new_current_thread().enable_all().build().expect("runtime should build");
        match runtime.block_on(within_file_watch_start(Duration::from_millis(20), std::future::pending())) {
            Err(Error::Client(reason)) => assert_eq!(reason, "file watch did not start within 20ms"),
            other => panic!("want the timeout, got {:?}", other),
        }
        assert!(runtime
            .block_on(within_file_watch_start(Duration::from_millis(20), async { Ok(()) }))
            .is_ok());
        match runtime.block_on(within_file_watch_start(Duration::from_millis(20), async {
            Err(Error::Client("gone".to_string()))
        })) {
            Err(Error::Client(reason)) => assert_eq!(reason, "gone"),
            other => panic!("want the inner error, got {:?}", other),
        }
        assert_eq!(format!("{:?}", FILE_WATCH_START_TIMEOUT), "60s");
    }

    #[test]
    fn watch_files_on_an_agent_without_the_route_is_unsupported() {
        for (headers, body) in [
            ("X-Toolbox-Route: none\r\n", r#"{"error":"not found"}"#),
            ("X-Toolbox-Route: none\r\n", ""),
            ("", r#"{"error":"not found"}"#),
        ] {
            let url = spawn_handshake_refusal("404 Not Found", headers, body);
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            let (_, on_event) = recorded_events();
            match client.watch_files("sb-1", "/work", WatchOptions::default(), on_event) {
                Err(Error::UnsupportedFeature(err)) => {
                    assert_eq!(err.sandbox_id(), "sb-1");
                    assert_eq!(err.features(), ["files.watch".to_string()]);
                    assert!(err.to_string().contains("restart the sandbox"), "{}", err);
                }
                Err(other) => panic!("headers {:?} body {:?}: want UnsupportedFeature, got {:?}", headers, body, other),
                Ok(_) => panic!("want an error"),
            }
        }
    }

    #[test]
    fn watch_files_refusals_are_api_errors() {
        for (status_line, body, status, message) in [
            (
                "501 Not Implemented",
                r#"{"error":"file watching needs a gVisor or Firecracker sandbox"}"#,
                501,
                "file watching needs a gVisor or Firecracker sandbox",
            ),
            ("404 Not Found", r#"{"error":"path not found: /x"}"#, 404, "path not found: /x"),
            ("404 Not Found", r#"{"error":"sandbox not found"}"#, 404, "sandbox not found"),
            ("409 Conflict", r#"{"error":"not a folder: /x"}"#, 409, "not a folder: /x"),
        ] {
            let url = spawn_handshake_refusal(status_line, "", body);
            let client = Client::new(Some(&url), Some("pat-token")).expect("client should build");
            let (_, on_event) = recorded_events();
            match client.watch_files("sb-1", "/x", WatchOptions::default(), on_event) {
                Err(Error::Api(err)) => {
                    assert_eq!(err.status(), status);
                    assert_eq!(err.message(), message);
                }
                Err(other) => panic!("{}: want Error::Api, got {:?}", status_line, other),
                Ok(_) => panic!("want an error"),
            }
        }
    }

    // A WebSocket handshake carries no body, so a 421 naming another cell is
    // followed like an HTTP call's, and the cell is remembered.
    #[test]
    fn watch_files_follows_a_cell_redirect() {
        let (cell2, seen) = spawn_watch_server(
            Duration::ZERO,
            vec![watch_start("/work", false)],
            WatchServerEnd::AwaitClientClose,
        );
        let cell1 = spawn_handshake_refusal(
            "421 Misdirected Request",
            &format!("{}: {}\r\n", CELL_ENDPOINT_HEADER, cell2),
            r#"{"error":"sandbox lives in another cell"}"#,
        );
        let client = Client::new(Some(&cell1), Some("pat-token")).expect("client should build");
        let (_, on_event) = recorded_events();
        let handle = client
            .watch_files("sb-x", "/work", WatchOptions::default(), on_event)
            .expect("watch should start on cell 2");
        assert_eq!(seen.recv().expect("uri"), "uri /v1/sandboxes/sb-x/toolbox/files/watch?path=%2Fwork");
        assert_eq!(seen.recv().expect("auth"), "auth Bearer pat-token");
        assert_eq!(client.cells.get("sb-x").as_deref(), Some(cell2.as_str()));
        handle.stop();
        handle.wait().expect("wait after stop should be Ok");
    }

    #[test]
    fn file_event_reads_the_wire_shape() {
        let event: FileEvent =
            serde_json::from_str(r#"{"type":"overflow","reason":"watch_limit","path":"/w/deep"}"#)
                .expect("event should parse");
        assert_eq!(event.kind, "overflow");
        assert_eq!(event.reason.as_deref(), Some("watch_limit"));
        assert!(!event.is_dir);
        let bare: FileEvent = serde_json::from_str(r#"{"type":"chmod"}"#).expect("event should parse");
        assert_eq!(bare.path, "");
        assert_eq!(bare.reason, None);
    }

    const CONFIDENTIAL_IMAGE: &str =
        "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn confidential_sandbox_json(profile: Option<&str>) -> String {
        let mut body = serde_json::json!({
            "id": "sb-conf",
            "image": CONFIDENTIAL_IMAGE,
            "status": "started",
            "public_url": "https://sb-conf.example.com",
            "cpu": 1,
            "memory_mb": 512,
            "disk_gb": 10,
            "os_user": "root",
            "network_block_all": false,
            "toolbox_enabled": true,
            "exposed_ports": [],
            "created_at": "2026-12-04T10:00:00Z",
            "updated_at": "2026-12-04T10:00:00Z",
            "last_active_at": "2026-12-04T10:00:00Z",
            "runtime": "firecracker-nitro"
        });
        if let Some(profile) = profile {
            body["confidential"] = serde_json::json!({ "profile": profile });
        }
        body.to_string()
    }

    /// The request line ("GET /v1/confidential") and the JSON body (Null
    /// when there is none) of a raw request.
    fn request_summary(raw: &str) -> (String, Value) {
        let line = raw.lines().next().unwrap_or_default();
        let line = line.rsplit_once(' ').map_or(line, |(head, _)| head).to_string();
        let body = raw.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        (line, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    #[test]
    fn confidential_options_on_the_wire() {
        let body = |confidential| {
            serde_json::to_value(CreateOptions {
                image: "a".to_string(),
                confidential,
                ..Default::default()
            })
            .expect("options should serialize")
        };
        let sealed = Some(ConfidentialOptions { profile: Some("sealed".to_string()), ..Default::default() });
        assert_eq!(body(sealed)["confidential"], serde_json::json!({"profile": "sealed"}));
        // An empty object asks for any profile, so it is still sent.
        assert_eq!(body(Some(ConfidentialOptions::default()))["confidential"], serde_json::json!({}));
        assert!(body(None).get("confidential").is_none());

        let sandbox: SandboxData =
            serde_json::from_str(&confidential_sandbox_json(Some("sealed"))).expect("sandbox should parse");
        assert_eq!(sandbox.confidential, Some(SandboxConfidential { profile: "sealed".to_string(), ..Default::default() }));
        let plain: SandboxData =
            serde_json::from_str(&confidential_sandbox_json(None)).expect("sandbox should parse");
        assert_eq!(plain.confidential, None);
    }

    #[test]
    fn confidential_info_reads_the_route() {
        let (url, _, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(r#"{"available":true,"profiles":["open","sealed"]}"#.to_string()),
            Reply::ok(r#"{"available":false,"profiles":null}"#.to_string()),
            Reply::ok("{}".to_string()),
        ]);
        let client = fast_retry_client(&url);
        let want = [(true, vec!["open", "sealed"]), (false, vec![]), (false, vec![])];
        for (available, profiles) in want {
            let info = client.confidential_info().expect("info should load");
            assert_eq!(info.available, available);
            assert_eq!(info.profiles, profiles);
        }
        let requests = requests.lock().expect("requests lock");
        assert!(requests.iter().all(|raw| request_summary(raw).0 == "GET /v1/confidential"));
        assert_eq!(requests.len(), 3);
    }

    #[test]
    fn confidential_create_checks_the_server_once() {
        let (url, _, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(confidential_sandbox_json(None)),
            Reply::ok(r#"{"available":true,"profiles":["sealed"]}"#.to_string()),
            Reply::ok(confidential_sandbox_json(Some("sealed"))),
            Reply::ok(confidential_sandbox_json(Some("sealed"))),
        ]);
        let client = fast_retry_client(&url);
        let plain = client
            .create(CreateOptions { image: "alpine".to_string(), ..Default::default() })
            .expect("plain create should work");
        assert_eq!(plain.data.confidential, None);
        let sandbox = client
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions { profile: Some("sealed".to_string()), ..Default::default() }),
                ..Default::default()
            })
            .expect("confidential create should work");
        assert_eq!(sandbox.data.confidential, Some(SandboxConfidential { profile: "sealed".to_string(), ..Default::default() }));
        // A clone shares the yes, so it does not ask again.
        client
            .clone()
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                runtime: Some("firecracker-nitro".to_string()),
                confidential: Some(ConfidentialOptions::default()),
                ..Default::default()
            })
            .expect("second confidential create should work");

        let seen: Vec<(String, Value)> =
            requests.lock().expect("requests lock").iter().map(|raw| request_summary(raw)).collect();
        let lines: Vec<&str> = seen.iter().map(|(line, _)| line.as_str()).collect();
        assert_eq!(
            lines,
            ["POST /v1/sandboxes", "GET /v1/confidential", "POST /v1/sandboxes", "POST /v1/sandboxes"]
        );
        assert!(seen[0].1.get("confidential").is_none());
        assert!(seen[0].1.get("runtime").is_none());
        assert_eq!(seen[2].1["confidential"], serde_json::json!({"profile": "sealed"}));
        assert_eq!(seen[2].1["runtime"], "firecracker-nitro");
        assert_eq!(seen[3].1["confidential"], serde_json::json!({}));
    }

    #[test]
    fn confidential_create_on_an_old_server_is_not_sent() {
        let (url, hits) = spawn_scripted_server(vec![Reply::status("404 Not Found")]);
        let client = fast_retry_client(&url);
        for _ in 0..2 {
            let err = client
                .create(CreateOptions {
                    image: CONFIDENTIAL_IMAGE.to_string(),
                    confidential: Some(ConfidentialOptions::default()),
                    ..Default::default()
                })
                .expect_err("an old server must stop the create");
            assert!(
                matches!(&err, Error::ConfidentialUnsupported(e) if e.sandbox_id().is_empty()),
                "{:?}",
                err
            );
            assert!(err.to_string().contains("does not support confidential sandboxes"));
        }
        // A "no" is not kept, so each call asks; nothing was created.
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn confidential_check_failure_is_returned_as_it_is() {
        let (url, hits) = spawn_scripted_server(vec![Reply::status("403 Forbidden")]);
        let err = fast_retry_client(&url)
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions::default()),
                ..Default::default()
            })
            .expect_err("a refused check must stop the create");
        assert_eq!(err.api_error().map(ApiError::status), Some(403));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn confidential_unavailable_is_a_typed_conflict() {
        let message = r#"confidential_unavailable: no node runs confidential sandboxes with the \"open\" profile"#;
        let (url, _) = spawn_scripted_server(vec![
            Reply::ok(r#"{"available":true,"profiles":["sealed"]}"#.to_string()),
            Reply::Json {
                status: "409 Conflict",
                body: format!(r#"{{"error":"{}","code":"confidential_unavailable"}}"#, message),
                delay: Duration::ZERO,
            },
        ]);
        let err = fast_retry_client(&url)
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions { profile: Some("open".to_string()), ..Default::default() }),
                ..Default::default()
            })
            .expect_err("no node can run it");
        assert!(err.is_confidential_unavailable());
        assert!(err.is_conflict());
        assert_eq!(err.api_error().and_then(ApiError::code), Some("confidential_unavailable"));
        // Another 409 stays a plain conflict.
        let other = ApiError::from_response(
            reqwest::StatusCode::CONFLICT,
            None,
            r#"{"error":"refused","code":"confidential_refused"}"#,
        );
        assert!(other.is_conflict());
        assert!(!other.is_confidential_unavailable());
        assert!(!Error::ConfidentialUnsupported(ConfidentialUnsupportedError::default()).is_confidential_unavailable());
    }

    // Behind a load balancer the check can reach an upgraded server while
    // the create reaches an older one that drops the option. A sandbox that
    // comes back without confidential, or with another profile, is deleted
    // and the create fails with Error::ConfidentialUnsupported naming it.
    #[test]
    fn confidential_create_that_comes_back_ordinary_is_deleted() {
        let info = || Reply::ok(r#"{"available":true,"profiles":["sealed"]}"#.to_string());
        let cases: [(&str, Option<&str>, Option<&str>, Option<&str>); 5] = [
            ("present", Some("sealed"), Some("sealed"), None),
            ("present, any profile", None, Some("open"), None),
            ("present, profile case", Some(" Sealed "), Some("sealed"), None),
            ("missing", None, None, Some("sandbox sb-conf came back without confidential")),
            (
                "other profile",
                Some("sealed"),
                Some("open"),
                Some(r#"sandbox sb-conf came back with profile "open", not "sealed""#),
            ),
        ];
        for (name, asked, got, want) in cases {
            let (url, _, requests) = spawn_recording_scripted_server(vec![
                info(),
                Reply::ok(confidential_sandbox_json(got)),
                Reply::status("204 No Content"),
            ]);
            let result = fast_retry_client(&url).create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions { profile: asked.map(String::from), ..Default::default() }),
                ..Default::default()
            });
            let lines: Vec<String> =
                requests.lock().expect("requests lock").iter().map(|raw| request_summary(raw).0).collect();
            let Some(want) = want else {
                assert_eq!(result.expect(name).data.id, "sb-conf", "{}", name);
                assert_eq!(lines, ["GET /v1/confidential", "POST /v1/sandboxes"], "{}", name);
                continue;
            };
            let err = result.expect_err(name);
            let Error::ConfidentialUnsupported(detail) = &err else {
                panic!("{}: {:?}", name, err);
            };
            assert_eq!(detail.sandbox_id(), "sb-conf", "{}", name);
            assert!(detail.delete_error().is_none(), "{}", name);
            let text = err.to_string();
            assert!(text.contains(want) && text.ends_with("It was deleted."), "{}: {}", name, text);
            assert_eq!(
                lines,
                ["GET /v1/confidential", "POST /v1/sandboxes", "DELETE /v1/sandboxes/sb-conf"],
                "{}",
                name
            );
        }
    }

    #[test]
    fn confidential_create_whose_delete_fails_names_the_sandbox() {
        let (url, _, requests) = spawn_recording_scripted_server(vec![
            Reply::ok(r#"{"available":true,"profiles":["sealed"]}"#.to_string()),
            Reply::ok(confidential_sandbox_json(None)),
            Reply::status("500 Internal Server Error"),
        ]);
        let err = fast_retry_client(&url)
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions::default()),
                ..Default::default()
            })
            .expect_err("an ordinary sandbox must be refused");
        let Error::ConfidentialUnsupported(detail) = &err else {
            panic!("{:?}", err);
        };
        assert_eq!(detail.sandbox_id(), "sb-conf");
        assert_eq!(detail.delete_error().and_then(Error::api_error).map(ApiError::status), Some(500));
        assert!(std::error::Error::source(detail).is_some());
        let text = err.to_string();
        assert!(text.contains("sandbox sb-conf came back without confidential"), "{}", text);
        assert!(text.contains("Deleting it failed (") && text.ends_with("delete it yourself."), "{}", text);
        // The delete was tried (and retried, as any delete is).
        let lines: Vec<String> =
            requests.lock().expect("requests lock").iter().map(|raw| request_summary(raw).0).collect();
        assert!(lines.len() > 2 && lines[2..].iter().all(|l| l == "DELETE /v1/sandboxes/sb-conf"), "{:?}", lines);

        // A 404 on the delete means it is gone: that counts as deleted.
        let (url, _) = spawn_scripted_server(vec![
            Reply::ok(r#"{"available":true,"profiles":["sealed"]}"#.to_string()),
            Reply::ok(confidential_sandbox_json(None)),
            Reply::status("404 Not Found"),
        ]);
        let err = fast_retry_client(&url)
            .create(CreateOptions {
                image: CONFIDENTIAL_IMAGE.to_string(),
                confidential: Some(ConfidentialOptions::default()),
                ..Default::default()
            })
            .expect_err("an ordinary sandbox must be refused");
        assert!(err.to_string().ends_with("It was deleted."), "{}", err);
    }

    // Sealed env (envbox.rs): create seals ConfidentialOptions::env to the
    // pinned env key and sends only the box.

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use std::collections::BTreeMap;

    const ENV_KEY_ARN: &str = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    const SEALED_IMAGE: &str =
        "registry.example.com/team/app@sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac";
    /// pkg/envbox/testdata/vectors.json's env key, as `aws kms get-public-key` prints it.
    const ENV_KEY_BASE64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==";
    const ENV_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYD
k12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==
-----END PUBLIC KEY-----
";
    /// Another P-256 key: vectors.json's first one-time key.
    const OTHER_P256_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/fmXS66uDqFqmO7saF0qnfoH8AvSddGRjT9Z5I5i9Epqgs7JfcxGO1UHXpXqFsqRzY06X3NJsSpdXXO26yOUvA==";
    const CANARY_NAME: &str = "CANARY_NAME_7f3a";
    const CANARY_VALUE: &str = "canary-value-91c4";

    fn sealed_info(owner: &str) -> Value {
        serde_json::json!({
            "available": true,
            "profiles": ["sealed"],
            "env_key": {"key_arn": ENV_KEY_ARN, "public_key": ENV_KEY_BASE64, "alg": "aerolvm-envbox/1"},
            "owner": owner,
        })
    }

    /// The sandbox a server that took `request`'s sealed env answers with.
    fn sealed_sandbox_json(request: &Value) -> String {
        let sealed = STANDARD
            .decode(request["confidential"]["sealed_env"].as_str().unwrap_or_default())
            .unwrap_or_default();
        let mut body: Value = serde_json::from_str(&confidential_sandbox_json(None)).expect("sandbox json");
        body["confidential"] =
            serde_json::json!({"profile": "sealed", "sealed_env": true, "env_digest": envbox::digest(&sealed)});
        body.to_string()
    }

    /// Answers a request from its line ("POST /v1/sandboxes"), its JSON body
    /// and how many requests came before it.
    type Answer = Box<dyn Fn(&str, &Value, usize) -> (&'static str, String) + Send>;

    /// Serves every request with `answer` and keeps each raw request.
    fn spawn_answering_server(answer: Answer) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        thread::spawn(move || {
            for (i, stream) in listener.incoming().enumerate() {
                let Ok(mut stream) = stream else { continue };
                let raw = read_http_request(&mut stream);
                let (line, body) = request_summary(&raw);
                seen.lock().expect("requests lock").push(raw);
                let (status, body) = answer(&line, &body, i);
                let head = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        (format!("http://{}", addr), requests)
    }

    /// A server that opens sealed env, answering GET /v1/confidential with `info`.
    fn sealed_server(info: Value) -> Answer {
        Box::new(move |line, body, _| match line {
            "GET /v1/confidential" => ("200 OK", info.to_string()),
            "POST /v1/sandboxes" => ("200 OK", sealed_sandbox_json(body)),
            line if line.starts_with("DELETE ") => ("204 No Content", String::new()),
            _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
        })
    }

    fn sealed_options() -> CreateOptions {
        CreateOptions {
            image: SEALED_IMAGE.to_string(),
            confidential: Some(ConfidentialOptions {
                env: Some(HashMap::from([
                    (CANARY_NAME.to_string(), CANARY_VALUE.to_string()),
                    ("MODE".to_string(), "prod".to_string()),
                ])),
                env_key: Some(ENV_KEY_BASE64.as_bytes().to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn lines_of(requests: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        requests.lock().expect("requests lock").iter().map(|raw| request_summary(raw).0).collect()
    }

    /// An error's text and Debug never hold an env name or value.
    fn assert_no_canary(err: &Error) {
        for text in [err.to_string(), format!("{:?}", err)] {
            assert!(!text.contains(CANARY_NAME) && !text.contains(CANARY_VALUE), "{}", text);
        }
    }

    /// A sealed create's body: no plain env and no plain value, the sealed
    /// profile, and a box that opens to `env` and names this create.
    fn check_sealed_request(body: &Value, env: &HashMap<String, String>, owner: &str, argv: &[String]) {
        if let Some(plain) = body.get("env") {
            assert_eq!(plain, &serde_json::json!({}), "{}", body);
        }
        let text = body.to_string();
        for value in env.values().filter(|value| value.len() >= 6) {
            let escaped = serde_json::to_string(value).expect("json");
            assert!(!text.contains(value.as_str()) && !text.contains(&escaped[1..escaped.len() - 1]), "{}", text);
        }
        assert_eq!(body["runtime"], "firecracker-nitro");
        let confidential = body["confidential"].as_object().expect("confidential");
        assert_eq!(confidential.keys().collect::<Vec<_>>(), ["profile", "sealed_env"]);
        assert_eq!(confidential["profile"], "sealed");
        let sealed = STANDARD.decode(confidential["sealed_env"].as_str().expect("base64")).expect("base64");
        let (header, opened) =
            envbox::tests::open(&sealed, &envbox::tests::env_key_private()).expect("the box should open");
        assert_eq!(opened, env.clone().into_iter().collect::<BTreeMap<_, _>>());
        assert_eq!(header.key_arn, ENV_KEY_ARN);
        assert_eq!(header.owner, owner);
        assert_eq!(header.image, SEALED_IMAGE.split_once('@').expect("digest").1);
        assert_eq!(header.profile, "sealed");
        assert_eq!(header.command, envbox::command_text(argv));
    }

    #[derive(Serialize)]
    struct SdkBoxes {
        comment: &'static str,
        sdk: &'static str,
        creates: Vec<SdkCreate>,
    }

    #[derive(Serialize)]
    struct SdkCreate {
        name: &'static str,
        owner: &'static str,
        key_arn: &'static str,
        env: BTreeMap<String, String>,
        request: Value,
    }

    const SDK_BOXES: &str = "pkg/envbox/testdata/sdk/rust.json";

    // Both creates every SDK makes, through the public create. With
    // ENVBOX_WRITE_SDK_BOXES=1 the test writes pkg/envbox/testdata/sdk/
    // rust.json, which pkg/envbox TestSDKBoxes and the guest's init open
    // with Go's real code.
    #[test]
    fn sealed_env_creates_make_boxes_the_guest_opens() {
        struct Scenario {
            name: &'static str,
            owner: &'static str,
            argv: Vec<String>,
            profile: Option<&'static str>,
            env: HashMap<String, String>,
            key: &'static [u8],
        }
        let env = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        let scenarios = [
            Scenario {
                name: "the image's own command, a team's sandbox, the env key as base64 DER",
                owner: "team:acme",
                argv: vec![],
                profile: None,
                env: env(&[("API_TOKEN", "canary-sdk-rust"), ("MODE", "prod")]),
                key: ENV_KEY_BASE64.as_bytes(),
            },
            Scenario {
                name: "a container_command, an operator's sandbox, the env key as PEM",
                owner: "",
                argv: vec!["/http-echo".to_string(), "-text=awake".to_string(), "-listen=:8080".to_string()],
                profile: Some("sealed"),
                env: env(&[
                    ("DB_URL", "postgres://u:p@db/x?a=1&b=<2>"),
                    ("MULTI", "line one\nline\ttwo \"quoted\" back\\slash"),
                    ("UNICODE", "café ☃ 😀"),
                    ("SEP", "a\u{2028}b"),
                    ("EMPTY", ""),
                ]),
                key: ENV_KEY_PEM.as_bytes(),
            },
        ];
        let names: Vec<&str> = scenarios.iter().map(|s| s.name).collect();
        let mut creates = Vec::new();
        for Scenario { name, owner, argv, profile, env, key } in scenarios {
            let (url, requests) = spawn_answering_server(sealed_server(sealed_info(owner)));
            let sandbox = fast_retry_client(&url)
                .create(CreateOptions {
                    image: SEALED_IMAGE.to_string(),
                    container_command: (!argv.is_empty()).then(|| argv.clone()),
                    confidential: Some(ConfidentialOptions {
                        profile: profile.map(String::from),
                        env: Some(env.clone()),
                        env_key: Some(key.to_vec()),
                    }),
                    ..Default::default()
                })
                .expect(name);
            assert!(sandbox.data.confidential.expect("confidential").sealed_env, "{}", name);
            assert_eq!(lines_of(&requests), ["GET /v1/confidential", "POST /v1/sandboxes"], "{}", name);
            let request = request_summary(&requests.lock().expect("requests lock")[1]).1;
            check_sealed_request(&request, &env, owner, &argv);
            creates.push(SdkCreate { name, owner, key_arn: ENV_KEY_ARN, env: env.into_iter().collect(), request });
        }

        let path = envbox::tests::repo_path(SDK_BOXES);
        if std::env::var("ENVBOX_WRITE_SDK_BOXES").as_deref() == Ok("1") {
            let file = SdkBoxes {
                comment: "Boxes made by sdk/rust's create path against a fake server (src/lib.rs). pkg/envbox TestSDKBoxes and cmd/aerolvm-guest-init TestEnvBoxSDKBoxes open them. Rewrite: ENVBOX_WRITE_SDK_BOXES=1 cargo test, in sdk/rust.",
                sdk: "rust",
                creates,
            };
            if let Some(dir) = std::path::Path::new(&path).parent() {
                std::fs::create_dir_all(dir).expect("testdata/sdk");
            }
            let text = serde_json::to_string_pretty(&file).expect("json") + "\n";
            std::fs::write(&path, text).expect("write rust.json");
        }
        // The committed file holds these creates, and its boxes open too.
        let Ok(raw) = std::fs::read_to_string(&path) else { return };
        let file: Value = serde_json::from_str(&raw).expect("rust.json");
        assert_eq!(file["sdk"], "rust");
        let creates = file["creates"].as_array().expect("creates");
        let got: Vec<&str> = creates.iter().map(|c| c["name"].as_str().unwrap_or_default()).collect();
        assert_eq!(got, names);
        for create in creates {
            let env: HashMap<String, String> = serde_json::from_value(create["env"].clone()).expect("env");
            let argv: Vec<String> =
                serde_json::from_value(create["request"]["container_command"].clone()).unwrap_or_default();
            assert_eq!(create["key_arn"], ENV_KEY_ARN);
            check_sealed_request(&create["request"], &env, create["owner"].as_str().expect("owner"), &argv);
        }
    }

    #[test]
    fn sealed_env_asks_the_server_on_each_create() {
        let (url, requests) = spawn_answering_server(sealed_server(sealed_info("team:acme")));
        let client = fast_retry_client(&url);
        let mut boxes = Vec::new();
        for _ in 0..2 {
            client.create(sealed_options()).expect("sealed create");
        }
        for raw in requests.lock().expect("requests lock").iter() {
            if let Some(sealed) = request_summary(raw).1["confidential"]["sealed_env"].as_str() {
                boxes.push(sealed.to_string());
            }
        }
        assert_eq!(
            lines_of(&requests),
            ["GET /v1/confidential", "POST /v1/sandboxes", "GET /v1/confidential", "POST /v1/sandboxes"]
        );
        // Each call seals anew.
        assert_eq!(boxes.len(), 2);
        assert_ne!(boxes[0], boxes[1]);
    }

    /// A sealed create the server's GET /v1/confidential answer stops:
    /// nothing is created.
    fn refused_after_the_check(answer: Answer) -> Error {
        let (url, requests) = spawn_answering_server(answer);
        let err = fast_retry_client(&url).create(sealed_options()).expect_err("the create must stop");
        assert_eq!(lines_of(&requests), ["GET /v1/confidential"], "{}", err);
        assert_no_canary(&err);
        err
    }

    #[test]
    fn sealed_env_server_refusals_send_no_create() {
        // An old server: no GET /v1/confidential.
        let err = refused_after_the_check(Box::new(|_, _, _| ("404 Not Found", r#"{"error":"not found"}"#.to_string())));
        assert!(matches!(&err, Error::ConfidentialUnsupported(e) if e.sandbox_id().is_empty()), "{:?}", err);

        // No node opens a sealed env: the server's own typed refusal.
        let mut info = sealed_info("");
        info.as_object_mut().expect("object").remove("env_key");
        let err = refused_after_the_check(sealed_server(info));
        assert!(err.is_confidential_unavailable() && err.is_conflict(), "{:?}", err);
        assert_eq!(err.api_error().and_then(ApiError::code), Some("confidential_unavailable"));
        assert!(err.to_string().contains("no node opens a sealed env now: GET /v1/confidential names no env key"));

        let sealed_env_text = |info: Value| {
            let err = refused_after_the_check(sealed_server(info));
            let Error::SealedEnv(detail) = &err else { panic!("{:?}", err) };
            assert_eq!(err.to_string(), format!("sealed env: {}", detail.reason()));
            err.to_string()
        };
        let mut info = sealed_info("");
        info["env_key"]["public_key"] = OTHER_P256_KEY.into();
        assert_eq!(
            sealed_env_text(info),
            format!("sealed env: the server's env key ({}) is not the key in confidential.env_key: seal with the public key of the key the server names, or fix the server's settings", ENV_KEY_ARN)
        );
        let mut info = sealed_info("");
        info["env_key"]["alg"] = "aerolvm-envbox/2".into();
        assert_eq!(
            sealed_env_text(info),
            "sealed env: the server's env key is for aerolvm-envbox/2; this SDK seals aerolvm-envbox/1 only: upgrade the SDK"
        );
        // An owner the guest could not measure.
        let text = sealed_env_text(sealed_info("team acme"));
        assert!(text.contains("the owner is longer than 256 characters"), "{}", text);
    }

    #[test]
    fn sealed_env_local_refusals_send_nothing() {
        let go_vectors = envbox::tests::testdata("pkg/envbox/testdata/go_vectors.json");
        let p384 = go_vectors["refused_keys"]
            .as_array()
            .and_then(|keys| keys.iter().find(|k| k["name"] == "P-384"))
            .and_then(|k| k["key"].as_str())
            .expect("a P-384 key")
            .to_string();
        let with = |change: &dyn Fn(&mut CreateOptions)| {
            let mut opts = sealed_options();
            change(&mut opts);
            opts
        };
        fn asked(opts: &mut CreateOptions) -> &mut ConfidentialOptions {
            opts.confidential.as_mut().expect("confidential")
        }
        let cases: Vec<(&str, CreateOptions, String)> = vec![
            (
                "env without a key",
                with(&|o| asked(o).env_key = None),
                "confidential.env needs confidential.env_key: the env key's public key, as aws kms get-public-key prints it".into(),
            ),
            (
                "a key without env",
                with(&|o| asked(o).env = None),
                "confidential.env_key without confidential.env: there is no env to seal".into(),
            ),
            ("an empty env", with(&|o| asked(o).env = Some(HashMap::new())), "an env of 0 names, not 1 to 1024".into()),
            (
                "a reserved name",
                with(&|o| asked(o).env = Some(HashMap::from([("aerolvm_x".to_string(), CANARY_VALUE.to_string())]))),
                "names that start with SB_ or AEROLVM_ are AerolVM's own".into(),
            ),
            (
                "the open profile",
                with(&|o| asked(o).profile = Some("open".to_string())),
                "a sealed env needs the \"sealed\" profile: with \"open\" the host can run commands in the guest and read the program's env".into(),
            ),
            (
                "plain env as well",
                with(&|o| o.env = Some(HashMap::from([(CANARY_NAME.to_string(), CANARY_VALUE.to_string())]))),
                "plain env on a confidential create would reach the host in the clear; put it in confidential.env, which the SDK seals".into(),
            ),
            (
                "an image by tag",
                with(&|o| o.image = "registry.example.com/team/app:1.0".to_string()),
                "the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it".into(),
            ),
            (
                "a bad key",
                with(&|o| asked(o).env_key = Some(b"not a key".to_vec())),
                "the env key: not a SubjectPublicKeyInfo".into(),
            ),
            (
                "a P-384 key",
                with(&|o| asked(o).env_key = Some(p384.clone().into_bytes())),
                "the env key: not a P-256 key (ECC_NIST_P256)".into(),
            ),
        ];
        let (url, requests) = spawn_answering_server(sealed_server(sealed_info("")));
        let client = fast_retry_client(&url);
        for (name, opts, want) in cases {
            let err = client.create(opts).expect_err(name);
            assert!(matches!(&err, Error::SealedEnv(_)), "{}: {:?}", name, err);
            assert_eq!(err.to_string(), format!("sealed env: {}", want), "{}", name);
            assert_no_canary(&err);
        }
        assert!(requests.lock().expect("requests lock").is_empty());
        // Empty plain env is no env: the create goes on.
        let mut opts = sealed_options();
        opts.env = Some(HashMap::new());
        client.create(opts).expect("an empty plain env is fine");
        let request = request_summary(&requests.lock().expect("requests lock")[1]).1;
        assert!(request.get("env").is_none(), "{}", request);
    }

    // A retry after a 503 sends the box sealed once: the same bytes and the
    // same Idempotency-Key, so the server can tell it is the same create.
    #[test]
    fn sealed_env_retry_resends_the_same_bytes() {
        let info = sealed_info("team:acme");
        let posts = Arc::new(AtomicUsize::new(0));
        let (url, requests) = spawn_answering_server(Box::new(move |line, body, _| match line {
            "GET /v1/confidential" => ("200 OK", info.to_string()),
            "POST /v1/sandboxes" if posts.fetch_add(1, Ordering::SeqCst) == 0 => {
                ("503 Service Unavailable", r#"{"error":"busy","code":"overloaded"}"#.to_string())
            }
            "POST /v1/sandboxes" => ("200 OK", sealed_sandbox_json(body)),
            _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
        }));
        fast_retry_client(&url).create(sealed_options()).expect("the retry should succeed");
        let raws = requests.lock().expect("requests lock").clone();
        assert_eq!(lines_of(&requests), ["GET /v1/confidential", "POST /v1/sandboxes", "POST /v1/sandboxes"]);
        let body_of = |raw: &str| raw.split_once("\r\n\r\n").map(|(_, body)| body.to_string()).unwrap_or_default();
        let key_of = |raw: &str| {
            raw.lines().find_map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case(IDEMPOTENCY_KEY_HEADER))
                    .map(|(_, value)| value.trim().to_string())
            })
        };
        assert!(!body_of(&raws[1]).is_empty());
        assert_eq!(body_of(&raws[1]), body_of(&raws[2]));
        assert!(key_of(&raws[1]).is_some());
        assert_eq!(key_of(&raws[1]), key_of(&raws[2]));
    }

    /// A server whose create answers with `confidential` (none when Null),
    /// whose name lookups find nothing, and which deletes anything.
    fn mismatch_server(confidential: Value) -> Answer {
        let info = sealed_info("");
        Box::new(move |line, _, _| match line {
            "GET /v1/confidential" => ("200 OK", info.to_string()),
            line if line.starts_with("GET /v1/sandboxes?") => ("200 OK", "[]".to_string()),
            "POST /v1/sandboxes" => {
                let mut body: Value = serde_json::from_str(&confidential_sandbox_json(None)).expect("json");
                body["confidential"] = confidential.clone();
                ("200 OK", body.to_string())
            }
            line if line.starts_with("DELETE ") => ("204 No Content", String::new()),
            _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
        })
    }

    // A sandbox that came back without the box the create sent, without
    // its digest, or with another one, is deleted, as one that came back
    // ordinary is.
    #[test]
    fn sealed_env_sandbox_without_its_box_is_deleted() {
        let other = format!("sha256:{}", "0".repeat(64));
        let cases = [
            ("absent", serde_json::json!({"profile": "sealed"}), "came back without its sealed env"),
            ("false", serde_json::json!({"profile": "sealed", "sealed_env": false}), "came back without its sealed env"),
            (
                "no digest",
                serde_json::json!({"profile": "sealed", "sealed_env": true}),
                "came back without its sealed env's digest",
            ),
            (
                "an empty digest",
                serde_json::json!({"profile": "sealed", "sealed_env": true, "env_digest": ""}),
                "came back without its sealed env's digest",
            ),
            (
                "another digest",
                serde_json::json!({"profile": "sealed", "sealed_env": true, "env_digest": other}),
                "came back with another sealed env",
            ),
            ("another profile", serde_json::json!({"profile": "open", "sealed_env": true}), "came back with profile \"open\", not \"sealed\""),
        ];
        for (name, confidential, want) in cases {
            let (url, requests) = spawn_answering_server(mismatch_server(confidential));
            let err = fast_retry_client(&url).create(sealed_options()).expect_err(name);
            let Error::ConfidentialUnsupported(detail) = &err else { panic!("{}: {:?}", name, err) };
            assert_eq!(detail.sandbox_id(), "sb-conf", "{}", name);
            let text = err.to_string();
            assert!(text.contains(&format!("sandbox sb-conf {}", want)) && text.ends_with("It was deleted."), "{}: {}", name, text);
            assert_eq!(
                lines_of(&requests),
                ["GET /v1/confidential", "POST /v1/sandboxes", "DELETE /v1/sandboxes/sb-conf"],
                "{}",
                name
            );
            assert_no_canary(&err);
        }
    }

    // The answer does not say whether the server made the sandbox or
    // replayed an earlier call's. Under the caller's own idempotency key it
    // may be an earlier call's, so a mismatch fails naming it and nothing
    // is deleted. get_or_create hands its options' key to create, so the
    // same holds there; with a key the SDK made, it deletes.
    #[test]
    fn confidential_create_under_your_own_key_is_not_deleted() {
        const NOT_DELETED: &str = "It was not deleted: this create used your own idempotency key, so an earlier call may have made it; check it, and delete it if it should not run.";
        let ordinary = CreateOptions {
            image: CONFIDENTIAL_IMAGE.to_string(),
            confidential: Some(ConfidentialOptions::default()),
            ..Default::default()
        };
        let other = format!("sha256:{}", "0".repeat(64));
        let cases = [
            ("ordinary", ordinary, Value::Null, "came back without confidential"),
            ("no box", sealed_options(), serde_json::json!({"profile": "sealed"}), "came back without its sealed env"),
            (
                "no digest",
                sealed_options(),
                serde_json::json!({"profile": "sealed", "sealed_env": true}),
                "came back without its sealed env's digest",
            ),
            (
                "another digest",
                sealed_options(),
                serde_json::json!({"profile": "sealed", "sealed_env": true, "env_digest": other}),
                "came back with another sealed env",
            ),
            (
                "another profile",
                sealed_options(),
                serde_json::json!({"profile": "open", "sealed_env": true}),
                "came back with profile \"open\", not \"sealed\"",
            ),
        ];
        for (name, mut opts, confidential, want) in cases {
            opts.idempotency_key = Some(" order-42 ".to_string());
            let (url, requests) = spawn_answering_server(mismatch_server(confidential));
            let err = fast_retry_client(&url).create(opts).expect_err(name);
            let Error::ConfidentialUnsupported(detail) = &err else { panic!("{}: {:?}", name, err) };
            assert_eq!(detail.sandbox_id(), "sb-conf", "{}", name);
            assert!(detail.delete_error().is_none(), "{}", name);
            let text = err.to_string();
            assert!(
                text.contains(&format!("sandbox sb-conf {}", want)) && text.ends_with(NOT_DELETED),
                "{}: {}",
                name,
                text
            );
            assert_eq!(lines_of(&requests), ["GET /v1/confidential", "POST /v1/sandboxes"], "{}", name);
            let post = requests.lock().expect("requests lock")[1].clone();
            assert_eq!(idempotency_key_of(&post).as_deref(), Some("order-42"), "{}", name);
            assert_no_canary(&err);
        }

        for (key, deleted) in [(Some("order-42"), false), (None, true)] {
            let (url, requests) = spawn_answering_server(mismatch_server(serde_json::json!({"profile": "sealed"})));
            let mut opts = sealed_options();
            opts.idempotency_key = key.map(String::from);
            let err = fast_retry_client(&url).get_or_create("agent-1", opts).expect_err("a mismatch");
            let text = err.to_string();
            let tail = if deleted { "It was deleted." } else { NOT_DELETED };
            assert!(text.contains("sandbox sb-conf came back without its sealed env") && text.ends_with(tail), "{}", text);
            let mut want = vec!["GET /v1/sandboxes?name=agent-1", "GET /v1/confidential", "POST /v1/sandboxes"];
            if deleted {
                want.push("DELETE /v1/sandboxes/sb-conf");
            }
            assert_eq!(lines_of(&requests), want, "{:?}", key);
            assert_no_canary(&err);
        }
    }

    #[test]
    fn sealed_env_stays_off_the_wire_and_out_of_debug() {
        let opts = sealed_options();
        let wire = serde_json::to_value(&opts).expect("options should serialize");
        assert_eq!(wire["confidential"], serde_json::json!({}));
        assert!(wire.get("env").is_none());
        let debug = format!("{:?}", opts);
        assert!(!debug.contains(CANARY_NAME) && !debug.contains(CANARY_VALUE) && !debug.contains("MFkw"), "{}", debug);
        assert!(
            debug.contains("profile: None, env: Some(<2 names>), env_key: Some(<124 bytes>)"),
            "{}",
            debug
        );

        let info: ConfidentialInfo = serde_json::from_value(sealed_info("team:acme")).expect("info");
        assert_eq!(info.owner, "team:acme");
        assert_eq!(
            info.env_key,
            Some(ConfidentialEnvKey {
                key_arn: ENV_KEY_ARN.to_string(),
                public_key: ENV_KEY_BASE64.to_string(),
                alg: "aerolvm-envbox/1".to_string(),
            })
        );
        // An older server's answer has neither.
        let old: ConfidentialInfo =
            serde_json::from_str(r#"{"available":true,"profiles":["sealed"]}"#).expect("info");
        assert_eq!((old.env_key, old.owner.as_str()), (None, ""));
        let sandbox: SandboxData = serde_json::from_str(&sealed_sandbox_json(&serde_json::json!({}))).expect("sandbox");
        let got = sandbox.confidential.expect("confidential");
        assert!(got.sealed_env && got.env_digest.starts_with("sha256:"));
    }
}
