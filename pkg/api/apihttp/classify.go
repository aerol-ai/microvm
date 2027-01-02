package apihttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

// Key-store Retry-After hints. A throttle clears in about a second once the
// limiter's own backoff has run out; an unreachable key store needs longer.
const (
	keyStoreThrottledRetryAfterSeconds   = 1
	keyStoreUnavailableRetryAfterSeconds = 5
)

// Create-retry hints. A create still running past a waiter's bound has run
// for the whole create timeout, so the retry is spaced out; a reservation
// that is gone is replaced by the very next retry.
const (
	createInProgressRetryAfterSeconds = 5
	reservationGoneRetryAfterSeconds  = 1
	// The default per-image pull backoff (SB_IMAGE_PULL_FAILURE_BACKOFF):
	// asking sooner only meets the backoff again. An error that carries
	// the node's own wait overrides it (imagePullRetryAfter).
	imagePullRetryAfterSeconds = 30
)

// hostFirewallRetryAfterSeconds is the Retry-After for a create or start
// the host firewall failed: the race behind it (F8) passes in well under a
// second, and a firewall that stays broken is told apart by the SDK's
// bounded retries ending, not by a longer wait.
const hostFirewallRetryAfterSeconds = 1

// customDomainProofRetryAfterSeconds is the Retry-After for a custom
// domain's TXT lookup that got no answer: a resolver timeout or a
// temporary failure usually clears within seconds.
const customDomainProofRetryAfterSeconds = 5

// imagePullRetryAfter is the Retry-After for an image-pull 503: the wait
// the error carries (models.ImagePullUnavailableError, docker's backoff
// refusal), rounded up to whole seconds, else the default backoff.
func imagePullRetryAfter(err error) int {
	var hint interface{ PullRetryAfter() time.Duration }
	if errors.As(err, &hint) {
		if d := hint.PullRetryAfter(); d > 0 {
			return int((d + time.Second - 1) / time.Second)
		}
	}
	return imagePullRetryAfterSeconds
}

// ErrKind names the few service errors a facade words differently for its own
// SDK (otherwise it uses Classification.Message verbatim). Every other error
// is ErrKindOther.
type ErrKind int

const (
	ErrKindOther ErrKind = iota
	ErrKindNotFound
	ErrKindSandboxNameConflict
	ErrKindSnapshotNameConflict
	ErrKindSandboxExists
	// ErrKindSandboxNotRunning / ErrKindSandboxNotResumable are the two
	// lifecycle-precondition 409s (pause a non-running sandbox, resume a
	// non-stopped one); a facade words them for its own SDK ("devbox is not
	// running" vs "Sandbox is not running").
	ErrKindSandboxNotRunning
	ErrKindSandboxNotResumable
	// ErrKindUnclassified is the catch-all 400: an error no sentinel matched.
	// A facade may keep its own default wording for it.
	ErrKindUnclassified
)

// Classification is one service error's HTTP rendering, independent of which
// surface serves it: the single source of truth every facade's error writer
// shares (plan D1). A facade turns it into its own envelope shape and adds any
// envelope-specific header (Runloop's x-should-retry), but never decides the
// status, the Retry-After or whether to log.
type Classification struct {
	Status     int
	Code       string // models.ErrorResponse.Code; "" when none
	Message    string // canonical message, already cut (truncate, refusalMessage)
	RetryAfter int    // seconds; 0 = no Retry-After header
	Kind       ErrKind
	LogLevel   slog.Level
	Log        bool // emit LogLevel with the error; false = no log line
}

// truncate cuts a message that can carry text this server did not write
// (a registry's or the Docker daemon's answer, a file path, a lower
// layer's error) to 200 bytes. Surface only the top-level error message;
// underlying causes (Docker daemon strings, file paths) stay in the server
// log. The catch-all logs the whole error for that reason.
func truncate(message string) string {
	if len(message) > 200 {
		return cutAtRune(message, 200)
	}
	return message
}

// refusalMessage caps a refusal whose whole text this server wrote, such as
// a create check naming its reason and its fix. Its reason or fix often
// sits past 200 bytes, and the caller needs both, so it is sent whole. The
// 1 KiB cap only bounds a long value the caller sent in, such as an image
// name or a tag, that the text quotes.
func refusalMessage(message string) string {
	if len(message) > 1<<10 {
		return cutAtRune(message, 1<<10)
	}
	return message
}

// TruncateMessage is truncate for a facade's own message that can carry
// text this server did not write (Runloop's snapshot status).
func TruncateMessage(message string) string { return truncate(message) }

// cutAtRune keeps the first max bytes of message, less the start of a
// UTF-8 character the cut would split: a split one reaches a JSON client
// as U+FFFD. A UTF-8 character is at most 4 bytes, so it looks back at
// most 3; text that is not UTF-8 there is cut at max-4. A message of max
// bytes or fewer comes back as it is: the look-back reads message[max].
func cutAtRune(message string, max int) string {
	if len(message) <= max {
		return message
	}
	cut := max
	for cut > max-utf8.UTFMax && !utf8.RuneStart(message[cut]) {
		cut--
	}
	return message[:cut]
}

// OrchestratorUnreachableMessage is the fixed text of the
// orchestrator_unreachable answer, shared with the router's lookup refusal.
const OrchestratorUnreachableMessage = "cluster: this call needs the control cell, which cannot be reached right now; retry shortly"

// orchestratorUnreachablePortKeptMessage is that answer for an unexpose
// in a cut (service.ErrPortRecordUnavailable around the cut). The client
// still needs to know what the answer outside a cut tells it: the port is
// still exposed.
const orchestratorUnreachablePortKeptMessage = "cluster: this call needs the control cell, which cannot be reached right now; the port is still exposed, retry shortly"

// Classify maps a service-layer error to its HTTP rendering. The mapping is
// the one that used to live inline in WriteStoreAwareError; it now has one
// home so v1, Daytona, E2B and Runloop cannot drift (plan D1).
func Classify(err error) Classification {
	var guestTimeout *models.GuestAgentTimeoutError
	switch {
	// The node's root helper (internal/rootclient) refused a call this node
	// made (plans/security-gaps-m1-m4.md §3.3, eng review D9). The agent
	// only sends what its own code built, so this is drift or a compromised
	// agent, never the caller's request: a 500, not the 400 catch-all, and
	// not the 503 of a helper that is down, since a retry meets the same
	// refusal. It comes first so no sentinel wrapped with it can turn it
	// into anything else. The call and the reason go to the audit record,
	// the metric and this node's log, never to the caller.
	case errors.Is(err, rootclient.ErrRefused):
		return Classification{Status: http.StatusInternalServerError, Message: "internal error: the node's root helper refused a call this node made", Log: true, LogLevel: slog.LevelError}
	// A remote-mode node reached no node of its control cell (the link is
	// cut): nothing ran there, so retryable, with a code an SDK can act on.
	// Above every service sentinel: a service that wraps the cut in its own
	// error (a sandbox token mint wraps it in ErrSandboxTokensUnavailable,
	// "no server key loaded") still answers the cut, since the only fix is
	// the link coming back. Above the transport cases too: the error wraps
	// the dial failure that proved it, and that one's answer has no code.
	case errors.Is(err, cluster.ErrOrchestratorUnreachable):
		msg := OrchestratorUnreachableMessage
		if errors.Is(err, service.ErrPortRecordUnavailable) {
			msg = orchestratorUnreachablePortKeptMessage
		}
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeOrchestratorUnreachable, RetryAfter: cluster.OrchestratorUnreachableRetryAfterSeconds, Message: msg, LogLevel: slog.LevelWarn, Log: true}
	case errors.Is(err, store.ErrNotFound):
		return Classification{Status: http.StatusNotFound, Message: "sandbox not found", Kind: ErrKindNotFound}
	// A keyed create whose Idempotency-Key was used with a different request.
	// The text names the key (models.IdempotencyKeyReusedError) and nothing
	// about the sandbox; no Retry-After, since the same request fails again.
	case errors.Is(err, models.ErrIdempotencyKeyReused):
		return Classification{Status: http.StatusUnprocessableEntity, Code: models.ErrorCodeIdempotencyKeyReused, Message: idempotencyKeyReusedMessage(err)}
	// A create that waited its bound for another create of the same sandbox
	// id on this node (service create_lease.go). Nothing was created; the
	// same request retried replays that create's sandbox.
	case errors.Is(err, service.ErrCreateInProgress):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: createInProgressRetryAfterSeconds, Code: models.ErrorCodeCreateInProgress, Message: service.ErrCreateInProgress.Error()}
	// A reserved create whose reservation is gone (a failed create of the
	// same id cancelled it, or it expired). Nothing was created; a retry
	// reserves afresh.
	case errors.Is(err, service.ErrReservedPlacementGone):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: reservationGoneRetryAfterSeconds, Message: "cluster: the create's placement reservation is gone; retry to create afresh"}

	// Fleet admission verdicts (managed builds only). Denied is a definite
	// 403; unavailable is a retryable 503.
	case errors.Is(err, controlplane.ErrAdmissionDenied):
		return Classification{Status: http.StatusForbidden, Message: "account access is not currently permitted"}
	case errors.Is(err, controlplane.ErrAdmissionUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: admissionRetryAfterSeconds, Message: "fleet access validation temporarily unavailable; retry shortly"}

	// The operator's create policy (SB_CREATE_POLICY_FILE): a definite 403
	// whose message names the rule, so the caller knows which limit it hit
	// and a retry is pointless; and the fail-closed 503 while a set file has
	// not loaded, which clears when the operator fixes it. The policy's own
	// words, sent whole: the images and require_non_root rules put the fix
	// after the image name.
	case errors.Is(err, models.ErrCreatePolicyDenied):
		return Classification{Status: http.StatusForbidden, Code: models.ErrorCodeCreatePolicyDenied, Message: refusalMessage(err.Error())}
	case errors.Is(err, service.ErrCreatePolicyInvalid):
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeCreatePolicyInvalid, Message: service.ErrCreatePolicyInvalid.Error(), Log: true, LogLevel: slog.LevelError}

	// An image pull the registry failed for a reason that passes (rate
	// limit, 5xx, no answer in time, or the per-image backoff after one):
	// 503 + Retry-After, so SDKs back off and retry instead of taking the
	// catch-all 400 as final (issue #1343, every create of a storm).
	// Logged like that 400 was: the image-pull-storm runbook reads the
	// worker's log for which image and registry fail, which the metrics do
	// not name.
	// Retry-After is the node's own wait when the error carries it (its
	// SB_IMAGE_PULL_FAILURE_BACKOFF, or what is left of a running backoff).
	// Cut to 200 bytes: the error wraps the registry's own answer.
	case errors.Is(err, models.ErrImagePullUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: imagePullRetryAfter(err), Code: models.ErrorCodeImagePullUnavailable, Message: truncate(err.Error()), Log: true, LogLevel: slog.LevelWarn}

	// A VM whose guest agent did not answer within this node's handshake
	// timeout, on a create or a start (issue #1499). The request was not
	// bad, so not the 400 catch-all, which also cut the error at 200 bytes,
	// before the hint. A 500 with no Retry-After, as for the other things
	// an operator must fix on this node (rootclient.ErrRefused,
	// cluster.ErrClusterTLS): the node knows the call failed and rolled it
	// back, and a retry on this node meets the same wait. Not a 502 or 504:
	// here those mean the call may have run and its answer was lost (see
	// cluster.PeerCallTimedOut below), so the SDKs would send it again and
	// a cluster router would keep a forwarded create's volume rows
	// (clustercreate answerStatus.refused). The message is the hint alone,
	// all this server's words, so the caller learns which setting the
	// operator can raise; the dial's own error names host paths and stays
	// in the log, as the catch-all logged it.
	case errors.As(err, &guestTimeout):
		return Classification{Status: http.StatusInternalServerError, Message: "firecracker runtime: vsock handshake: " + guestTimeout.Hint(), Log: true, LogLevel: slog.LevelWarn}

	// A sandbox whose container engine is not wired on this node: host
	// wiring state, not client fault. 503+Retry-After so SDKs back off.
	case errors.Is(err, models.ErrContainerEngineNotRegistered):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: admissionRetryAfterSeconds, Message: "container engine for this sandbox is not available on this node; retry shortly"}

	// Key-store classes (plans/customer-key-custody.md, eng review Section
	// 2): 503 with a stable code, so a caller can tell "the customer's key
	// store said no" from our bug. The message is fixed text: the key store's
	// own response never reaches a client.
	case errors.Is(err, secrets.ErrKeyRevoked):
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeKeyRevoked, Message: "key revoked by the key store", Log: true, LogLevel: slog.LevelWarn}
	case errors.Is(err, secrets.ErrKeyVersionRetired):
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeKeyVersionRetired, Message: "key version retired by the key store", Log: true, LogLevel: slog.LevelWarn}
	case errors.Is(err, secrets.ErrProviderDenied):
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeKeyStoreDenied, Message: "key store denied this node", Log: true, LogLevel: slog.LevelWarn}
	case errors.Is(err, secrets.ErrProviderThrottled):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: keyStoreThrottledRetryAfterSeconds, Code: models.ErrorCodeKeyStoreThrottled, Message: "key store throttled; retry shortly"}
	case errors.Is(err, secrets.ErrProviderUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: keyStoreUnavailableRetryAfterSeconds, Code: models.ErrorCodeKeyStoreUnavailable, Message: "key store unavailable; retry shortly"}

	// Lifecycle-precondition conflicts (pause/resume). Each facade words them
	// for its own SDK via the Kind.
	case errors.Is(err, service.ErrSandboxNotRunning):
		return Classification{Status: http.StatusConflict, Message: err.Error(), Kind: ErrKindSandboxNotRunning}
	case errors.Is(err, service.ErrSandboxNotResumable):
		return Classification{Status: http.StatusConflict, Message: err.Error(), Kind: ErrKindSandboxNotResumable}

	// A snapshot of a sandbox in a state its runtime cannot snapshot (a
	// running Firecracker sandbox). The message says what to do.
	case errors.Is(err, models.ErrSnapshotSourceNotReady):
		return Classification{Status: http.StatusConflict, Message: err.Error()}

	// Wake-aware proxy sentinels.
	case errors.Is(err, service.ErrSandboxManuallyStopped):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrWakeCircuitOpen):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 60, Message: err.Error()}

	// Load shedding (admission.go): this node runs as many requests of an
	// expensive kind as it is configured to. Retryable at once, no log line
	// (a storm would otherwise write one per refused request).
	case errors.Is(err, ErrOverloaded):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: OverloadedRetryAfterSeconds, Code: models.ErrorCodeOverloaded, Message: ErrOverloaded.Error()}
	// The caller's own tenant holds its share of those slots: 429, so the
	// noisy tenant (not the node) is named as the one to slow down.
	case errors.Is(err, ErrRateLimited):
		return Classification{Status: http.StatusTooManyRequests, RetryAfter: RateLimitedRetryAfterSeconds, Code: models.ErrorCodeRateLimited, Message: ErrRateLimited.Error()}

	case errors.Is(err, service.ErrSecretAuditBusy):
		return Classification{Status: http.StatusTooManyRequests, RetryAfter: 1, Message: service.ErrSecretAuditBusy.Error()}
	case errors.Is(err, service.ErrSecretAuditChainBroken):
		return Classification{Status: http.StatusServiceUnavailable, Message: service.ErrSecretAuditChainBroken.Error()}
	case errors.Is(err, service.ErrPortRecordUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: service.ErrPortRecordUnavailable.Error()}
	case errors.Is(err, service.ErrClusterFinalizationUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: service.ErrClusterFinalizationUnavailable.Error()}

	// A network policy this node's host firewall would leave unenforced. It
	// also matches ErrRuntimeNotImplemented, so it must come first to keep
	// its code.
	case errors.Is(err, service.ErrNetworkPolicyUnenforced):
		return Classification{Status: http.StatusNotImplemented, Code: models.ErrorCodeNetworkPolicyUnenforced, Message: err.Error()}

	// A mount whose tool is not installed on this node (a local install
	// skips them): the node's configuration, not the request, so not the
	// catch-all 400. 501 like the policy refusal above, not 503: every SDK
	// retries 503, and a missing program will not appear between retries.
	// Logged, so the node's journal names the missing tool.
	case errors.Is(err, mounts.ErrMountToolUnavailable):
		return Classification{Status: http.StatusNotImplemented, Code: models.ErrorCodeMountToolUnavailable, Message: err.Error(), Log: true, LogLevel: slog.LevelWarn}
	// External storage off on this node (a Kubernetes worker pod set up
	// without it, F13): the node's configuration again, logged once at boot.
	case errors.Is(err, mounts.ErrMountsUnavailable):
		return Classification{Status: http.StatusNotImplemented, Code: models.ErrorCodeMountsUnavailable, Message: err.Error()}
	// An expose_port no link could serve (a pod-mode sandbox). It also
	// matches ErrRuntimeNotImplemented, so it comes first to keep its code.
	case errors.Is(err, service.ErrPodLinksUnsupported):
		return Classification{Status: http.StatusNotImplemented, Code: models.ErrorCodeSandboxLinksUnavailable, Message: err.Error()}
	// A protocol=tcp expose_port on an install whose ingress publishes no
	// host-port range (SB_EXPOSE_TCP=false). Same reason to come first.
	case errors.Is(err, service.ErrTCPExposeUnavailable):
		return Classification{Status: http.StatusNotImplemented, Code: models.ErrorCodeTCPExposeUnavailable, Message: err.Error()}

	// The node cannot keep IPv6 off its sandbox networks right now. The
	// cause (a netlink error) is for the node's log, not the caller.
	case errors.Is(err, service.ErrIPv6FenceNotReady):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeIPv6FenceNotReady, Message: service.ErrIPv6FenceNotReady.Error(), Log: true, LogLevel: slog.LevelError}

	// The node's root helper (internal/rootclient): down, or one release
	// older than this agent and missing a call. Both pass: the supervisor
	// restarts a helper that died, and swaps in the one the agent staged
	// (plans/security-gaps-m1-m4.md, eng review D4). The unavailable cause
	// names the socket and gRPC's error, which are for the node's log; the
	// unsupported text names the call and the helper's version, which tell
	// the caller why.
	case errors.Is(err, rootclient.ErrBusy):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 1, Message: "the node's root helper is at its limit of network calls in flight; retry shortly", Log: true, LogLevel: slog.LevelWarn}
	case errors.Is(err, rootclient.ErrUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: "the node's root helper is unavailable; retry shortly", Log: true, LogLevel: slog.LevelError}
	// Cut to 200 bytes. A missing call's text does not reach it; a missing
	// host kind's does, wrapped by a create path, so it puts its fix (the
	// helper's restart) first, well inside the cut. The version in it is
	// what the helper reports.
	case errors.Is(err, rootclient.ErrUnsupported):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: truncate(err.Error()), Log: true, LogLevel: slog.LevelWarn}

	// An option this runtime/build can't honor is 501, not 400.
	case errors.Is(err, models.ErrRuntimeNotImplemented):
		return Classification{Status: http.StatusNotImplemented, Message: err.Error()}

	// Egress sentinels (plans/egress-domain-filtering.md).
	case errors.Is(err, service.ErrEgressOperatorConfigInvalid):
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeEgressOperatorConfigInvalid, Message: err.Error()}
	case errors.Is(err, service.ErrNodeGuardNotReady):
		// The cause (an iptables error) is for the node's log, not the caller.
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeNodeGuardNotReady, Message: service.ErrNodeGuardNotReady.Error(), Log: true, LogLevel: slog.LevelError}
	case errors.Is(err, service.ErrEgressFloorNotReady):
		// The cause (an iptables or netlink error) is for the node's log,
		// not the caller.
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeEgressFloorNotReady, Message: service.ErrEgressFloorNotReady.Error(), Log: true, LogLevel: slog.LevelError}
	case errors.Is(err, service.ErrEgressGatewayUnavailable), errors.Is(err, cluster.ErrNoEgressGatewayTarget):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeEgressGatewayUnavailable, Message: err.Error()}
	case errors.Is(err, service.ErrEgressSpecCommitFailed):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeEgressSpecCommitFailed, Message: err.Error()}
	case errors.Is(err, service.ErrEgressApplyFailedHeld):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Code: models.ErrorCodeEgressApplyFailedHeld, Message: err.Error()}
	case errors.Is(err, service.ErrEgressProfileNotFound):
		return Classification{Status: http.StatusNotFound, Message: "egress profile not found"}
	case errors.Is(err, service.ErrEgressProfilesConflict), errors.Is(err, service.ErrEgressLearnConflict):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrEgressProfileInUse):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeEgressProfileInUse, Message: err.Error()}
	case errors.Is(err, service.ErrEgressProfileCapExceeded):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeEgressProfileCapExceeded, Message: err.Error()}
	case errors.Is(err, service.ErrEgressProfileUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: err.Error()}
	case errors.Is(err, service.ErrEgressInspectRecreate), errors.Is(err, service.ErrEgressInjectRecreate):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrConfidentialRefused):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeConfidentialRefused, Message: err.Error()}
	// A confidential create no node can take, or a start this node cannot
	// do (its env key or KMS key is not the create's): 409 with a code and
	// no Retry-After, as for a placement rule. The message says what is
	// missing and where to start it; with two key ARNs in it, that is past
	// 200 bytes, so it is sent whole, as the invalid create's below.
	case errors.Is(err, models.ErrConfidentialUnavailable):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeConfidentialUnavailable, Message: refusalMessage(err.Error())}
	case errors.Is(err, models.ErrInvalidConfidential):
		return Classification{Status: http.StatusBadRequest, Message: refusalMessage(err.Error())}
	// A command its sandbox would never run (a firecracker-nitro create
	// without confidential): 400 with a code, as the router answers it.
	// The fix comes after the reason, so it is sent whole.
	case errors.Is(err, models.ErrContainerCommandUnsupported):
		return Classification{Status: http.StatusBadRequest, Code: models.ErrorCodeContainerCommandUnsupported, Message: refusalMessage(err.Error())}
	case errors.Is(err, service.ErrEgressPolicyBusy):
		return Classification{Status: http.StatusConflict, RetryAfter: 1, Message: err.Error()}
	case errors.Is(err, service.ErrPublicTrafficDisabled):
		return Classification{Status: http.StatusConflict, Message: err.Error()}

	// Warm pools (plans/agent-sandbox-feature-parity.md W1).
	case errors.Is(err, service.ErrWarmPoolNotFound):
		return Classification{Status: http.StatusNotFound, Message: "warm pool not found"}
	case errors.Is(err, models.ErrWarmPoolInvalid):
		// Its own checks' words, quoting an image name of up to 512 bytes.
		return Classification{Status: http.StatusBadRequest, Message: refusalMessage(err.Error())}
	case errors.Is(err, service.ErrWarmPoolLimit):
		return Classification{Status: http.StatusConflict, Message: service.ErrWarmPoolLimit.Error()}
	case errors.Is(err, service.ErrWarmPoolsUnavailable):
		// The cause can name a peer's internal address: it goes to this
		// node's log, the caller gets what to do.
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: "warm pools are unavailable right now (no cluster leader, a rolling upgrade in progress, or the server tier out of reach); retry shortly"}
	// Cloud identity per sandbox (plans/sandbox-cloud-identity.md): a tag
	// not on the allow list, or a caller below its role, is 403 (D1.5), and
	// so is a key call to a remote cell's node that keeps no keys;
	// too many rotations inside the JWKS window is 409, and so is a rotation
	// before the next key has been in the JWKS for the lead time (the active
	// key did not change, though one that found no usable next key wrote a
	// new one; the text says when to rotate again); a bad option, or
	// identity on a deployment that is no issuer, is 400. The denial and the
	// too-early rotation are the service's own words, sent whole; the
	// invalid and unavailable ones wrap errors from the cluster and the
	// store, so they keep the 200-byte cut.
	case errors.Is(err, service.ErrIdentityRoleDenied):
		return Classification{Status: http.StatusForbidden, Message: refusalMessage(err.Error())}
	case errors.Is(err, service.ErrIdentityAtGateways):
		return Classification{Status: http.StatusForbidden, Message: service.ErrIdentityAtGateways.Error()}
	case errors.Is(err, cloudidentity.ErrTooManyKeys):
		return Classification{Status: http.StatusConflict, Message: cloudidentity.ErrTooManyKeys.Error()}
	case errors.Is(err, cloudidentity.ErrNextKeyNotReady):
		return Classification{Status: http.StatusConflict, Message: refusalMessage(err.Error())}
	case errors.Is(err, service.ErrIdentityInvalid), errors.Is(err, service.ErrIdentityDisabled):
		return Classification{Status: http.StatusBadRequest, Message: truncate(err.Error())}
	case errors.Is(err, service.ErrIdentityRoleNotFound):
		return Classification{Status: http.StatusNotFound, Message: "identity role tag not found"}
	case errors.Is(err, service.ErrIdentityUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: truncate(err.Error())}

	// API tokens (plans/identity-and-access.md §5.4, finding 5.6).
	case errors.Is(err, service.ErrAPITokenInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrAPITokenNameTaken):
		return Classification{Status: http.StatusConflict, Message: service.ErrAPITokenNameTaken.Error()}
	case errors.Is(err, service.ErrAPITokenNameReserved):
		return Classification{Status: http.StatusForbidden, Message: service.ErrAPITokenNameReserved.Error()}
	case errors.Is(err, service.ErrAPITokenOperatorSuccessorOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrAPITokenOperatorSuccessorOnly.Error()}
	case errors.Is(err, service.ErrAPITokenClusterVersion):
		return Classification{Status: http.StatusConflict, Message: service.ErrAPITokenClusterVersion.Error()}
	case errors.Is(err, service.ErrAPITokenUncarryGeneration):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	// A token read and the enrollment credential's renewal (#2309, #2300).
	case errors.Is(err, service.ErrAPITokenNotFound):
		return Classification{Status: http.StatusNotFound, Code: models.ErrorCodeTokenNotFound, Kind: ErrKindNotFound, Message: service.ErrAPITokenNotFound.Error()}
	case errors.Is(err, service.ErrAPITokenRenewEnrollmentOnly):
		return Classification{Status: http.StatusForbidden, Code: models.ErrorCodeEnrollmentCredentialOnly, Message: service.ErrAPITokenRenewEnrollmentOnly.Error()}
	case errors.Is(err, service.ErrAPITokenRenewalRefused):
		// The control plane's reason follows the sentinel's text.
		return Classification{Status: http.StatusForbidden, Code: models.ErrorCodeCredentialRenewalRefused, Log: true, LogLevel: slog.LevelWarn, Message: truncate(err.Error())}
	case errors.Is(err, service.ErrAPITokenRenewalUnavailable):
		// No Retry-After: every node of this kind answers the same.
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeCredentialRenewalUnavailable, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrAPITokenRenewalUnavailable.Error()}
	case errors.Is(err, service.ErrAPITokenRenewedGone):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeCredentialReplaced, Message: service.ErrAPITokenRenewedGone.Error()}
	case errors.Is(err, service.ErrAPITokenRenewalConflict):
		return Classification{Status: http.StatusConflict, Message: truncate(err.Error())}
	// A remote cell's tokens are made at its gateways (Phase 4i part 3b).
	case errors.Is(err, service.ErrAPITokenCreateAtGateway):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeCreateAtGateway, Message: service.ErrAPITokenCreateAtGateway.Error()}
	case errors.Is(err, service.ErrAPITokenGatewayCaller):
		return Classification{Status: http.StatusForbidden, Message: service.ErrAPITokenGatewayCaller.Error()}
	case errors.Is(err, service.ErrAPITokenCellOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrAPITokenCellOnly.Error()}
	case errors.Is(err, service.ErrAPITokenCreateLimit):
		// No Retry-After: creates start again as tokens expire, in days.
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeTokenCreateLimit, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrAPITokenCreateLimit.Error()}
	case errors.Is(err, service.ErrAPITokenResetPending):
		// No Retry-After: creates wait for an operator step.
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeResetPending, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrAPITokenResetPending.Error()}
	case errors.Is(err, service.ErrAPITokenSigningUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrAPITokenSigningUnavailable.Error()}
	// A remote cell's tokens are revoked at its gateways (Phase 4i part 3b-3).
	case errors.Is(err, service.ErrAPITokenRevokeAtGateway):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeRevokeAtGateway, Message: service.ErrAPITokenRevokeAtGateway.Error()}
	case errors.Is(err, service.ErrAPITokenRevokeCellOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrAPITokenRevokeCellOnly.Error()}
	case errors.Is(err, service.ErrAPITokenRevokedListFull):
		// No Retry-After: a retry finds the list as full.
		return Classification{Status: http.StatusServiceUnavailable, Code: models.ErrorCodeRevokedListFull, Log: true, LogLevel: slog.LevelError,
			Message: service.ErrAPITokenRevokedListFull.Error()}
	case errors.Is(err, service.ErrAPITokenRevokeUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrAPITokenRevokeUnavailable.Error()}
	case errors.Is(err, service.ErrAPITokenRevokeUnchecked):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: service.ErrAPITokenRevokeUnchecked.Error()}
	// A remote cell's approval key (Phase 4i part 3b-4).
	case errors.Is(err, service.ErrApprovalKeyOperatorOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrApprovalKeyOperatorOnly.Error()}
	case errors.Is(err, service.ErrApprovalKeyAtGateway):
		return Classification{Status: http.StatusConflict, Message: service.ErrApprovalKeyAtGateway.Error()}
	case errors.Is(err, service.ErrApprovalKeyIdentityApproved):
		return Classification{Status: http.StatusConflict, Message: service.ErrApprovalKeyIdentityApproved.Error()}
	case errors.Is(err, service.ErrApprovalKeyIdentityUnchecked):
		// The text names the version the gateway uses and the Secret's.
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrApprovalKeyInvalid):
		return Classification{Status: http.StatusBadRequest, Message: service.ErrApprovalKeyInvalid.Error()}
	case errors.Is(err, service.ErrApprovalKeyUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrApprovalKeyUnavailable.Error()}
	// The break-glass reset of a remote cell node's identity floor
	// (#2228). A refusal's text names its guard and what to do.
	case errors.Is(err, service.ErrIdentityFloorResetOperatorOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrIdentityFloorResetOperatorOnly.Error()}
	case errors.Is(err, service.ErrIdentityFloorResetNotHere):
		return Classification{Status: http.StatusConflict, Message: service.ErrIdentityFloorResetNotHere.Error()}
	case errors.Is(err, service.ErrIdentityFloorResetInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrIdentityFloorResetRefused):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrIdentityFloorResetUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrIdentityFloorResetUnavailable.Error()}
	// A remote cell node's command-call gates and the lowering of one
	// (#2691): the node's own operator only.
	case errors.Is(err, service.ErrActionLogGateOperatorOnly):
		return Classification{Status: http.StatusForbidden, Message: service.ErrActionLogGateOperatorOnly.Error()}
	case errors.Is(err, service.ErrActionLogGateNotHere):
		return Classification{Status: http.StatusConflict, Message: service.ErrActionLogGateNotHere.Error()}
	case errors.Is(err, service.ErrActionLogGateInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	// The customer's approval of a remote cell's identity file (Phase 4i
	// part 2, #2168). The texts carry what to do next, never a file.
	case errors.Is(err, service.ErrSignInApprovalsOff):
		return Classification{Status: http.StatusNotFound, Message: service.ErrSignInApprovalsOff.Error()}
	case errors.Is(err, service.ErrSignInApproverCaller):
		return Classification{Status: http.StatusForbidden, Message: service.ErrSignInApproverCaller.Error()}
	case errors.Is(err, service.ErrSignInProposalNotFound):
		return Classification{Status: http.StatusNotFound, Message: service.ErrSignInProposalNotFound.Error()}
	case errors.Is(err, service.ErrSignInApprovalInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrSignInApprovalStale), errors.Is(err, service.ErrSignInApprovalRefused),
		errors.Is(err, service.ErrSignInRecoveryOnly), errors.Is(err, service.ErrSignInApprovalChecks):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrSignInApprovalExpired):
		return Classification{Status: http.StatusGone, Message: err.Error()}
	case errors.Is(err, service.ErrSignInApprovalUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 30, Log: true, LogLevel: slog.LevelWarn, Message: err.Error()}
	// A rolled-back signer Secret's reset, acknowledged (part 3b-4b).
	case errors.Is(err, service.ErrGatewayResetInvalid):
		return Classification{Status: http.StatusBadRequest, Message: service.ErrGatewayResetInvalid.Error()}
	case errors.Is(err, service.ErrGatewayResetOther):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, service.ErrGatewayResetUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: service.ErrGatewayResetUnavailable.Error()}
	case errors.Is(err, service.ErrAPITokensUnavailable):
		// The write may have committed (a leader change mid-apply): say how
		// to recover, never the raw cluster error.
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Log: true, LogLevel: slog.LevelWarn,
			Message: "the token store did not confirm the write: retry a revoke; after a create the token may exist: list tokens, revoke it by id, then create it again"}

	// Token-gated ports (A2).
	case errors.Is(err, service.ErrTokenVisibilityInvalid), errors.Is(err, service.ErrTokenVisibilityUnavailable):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrTokenVisibilityConflict):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	// Sandbox tokens (A1). The 400 text names the bad field, never a token.
	case errors.Is(err, service.ErrSandboxTokenInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrSandboxTokensUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, Message: service.ErrSandboxTokensUnavailable.Error(), Log: true, LogLevel: slog.LevelWarn}
	case errors.Is(err, service.ErrSandboxTokenRevoked):
		return Classification{Status: http.StatusUnauthorized, Message: service.ErrSandboxTokenRevoked.Error()}

	case errors.Is(err, store.ErrSandboxNameConflict):
		return Classification{Status: http.StatusConflict, Message: "sandbox name already in use", Kind: ErrKindSandboxNameConflict}
	case errors.Is(err, models.ErrSandboxExists):
		return Classification{Status: http.StatusConflict, Message: "sandbox already exists", Kind: ErrKindSandboxExists}
	case errors.Is(err, store.ErrSnapshotNameConflict):
		return Classification{Status: http.StatusConflict, Message: "snapshot name already in use", Kind: ErrKindSnapshotNameConflict}

	// Image builds (service.BuildImage): one status per failure.
	case errors.Is(err, service.ErrBuildTimeout):
		return Classification{Status: http.StatusGatewayTimeout, Message: err.Error()}
	case errors.Is(err, service.ErrBuildFailed):
		return Classification{Status: http.StatusBadGateway, Message: err.Error()}
	case errors.Is(err, service.ErrBuilderUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, Message: err.Error()}
	case errors.Is(err, service.ErrBuildNotImplemented):
		return Classification{Status: http.StatusNotImplemented, Message: err.Error()}
	case errors.Is(err, service.ErrBuildInvalid):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, service.ErrImageDigest):
		// Cut to 200 bytes: it wraps the image reference parser's errors.
		return Classification{Status: http.StatusBadRequest, Message: truncate(err.Error())}

	// Firecracker template + wasm module + js bundle sentinels.
	case errors.Is(err, store.ErrTemplateIDConflict), errors.Is(err, store.ErrTemplateInUse):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, store.ErrWasmModuleIDConflict), errors.Is(err, store.ErrWasmModuleInUse):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, store.ErrJSBundleInUse):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, models.ErrTemplateNotRebuildable):
		return Classification{Status: http.StatusPreconditionFailed, Message: err.Error()}

	// Platform-volume sentinels (plans/e2b-volume-mounts.md).
	case errors.Is(err, models.ErrPlatformVolumesDisabled):
		return Classification{Status: http.StatusPreconditionFailed, Message: err.Error()}
	case errors.Is(err, models.ErrPlatformVolumesUnsupportedRuntime):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, models.ErrPlatformVolumeQuota), errors.Is(err, models.ErrPlatformVolumeConflict):
		return Classification{Status: http.StatusConflict, Message: err.Error()}

	// Custom-domain sentinels (plans/custom-domains.md).
	case errors.Is(err, models.ErrCustomDomainNotSupported):
		return Classification{Status: http.StatusPreconditionFailed, Message: err.Error()}
	case errors.Is(err, models.ErrCustomDomainProtocolConflict),
		errors.Is(err, models.ErrCustomDomainPerSandboxCap),
		errors.Is(err, store.ErrCustomDomainConflict),
		errors.Is(err, store.ErrCustomDomainPortMismatch):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, models.ErrCustomDomainInvalidTargetPort),
		errors.Is(err, service.ErrWasmCustomDomainPortNotExposed):
		return Classification{Status: http.StatusBadRequest, Message: err.Error()}
	case errors.Is(err, models.ErrCustomDomainVerificationFailed):
		return Classification{Status: http.StatusForbidden, Message: err.Error()}
	case errors.Is(err, models.ErrCustomDomainProofUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: customDomainProofRetryAfterSeconds, Message: err.Error()}
	case errors.Is(err, models.ErrMountOperatorOnly):
		return Classification{Status: http.StatusForbidden, Message: err.Error()}
	// A mount whose rclone settings would act as this node's own cloud
	// identity, which the operator has not allowed: the caller's to fix, so
	// a 400 like the catch-all it was, but sent whole, as the fix (its own
	// credentials, or the operator's SB_MOUNTS_ALLOW_NODE_CREDENTIALS) is
	// past 200 bytes.
	case errors.Is(err, models.ErrMountNodeCredentials):
		return Classification{Status: http.StatusBadRequest, Message: refusalMessage(err.Error())}

	// WASM module resolution taxonomy.
	case errors.Is(err, wasmmod.ErrModuleNotFound):
		return Classification{Status: http.StatusNotFound, Message: err.Error()}
	case errors.Is(err, wasmmod.ErrRegistryNotAllowed), errors.Is(err, wasmmod.ErrModuleDigestMismatch):
		return Classification{Status: http.StatusForbidden, Message: err.Error()}
	case errors.Is(err, wasmmod.ErrRegistryAuth):
		return Classification{Status: http.StatusUnauthorized, Message: err.Error()}
	case errors.Is(err, wasmmod.ErrModuleTooLarge), errors.Is(err, service.ErrExecRequestTooLarge):
		return Classification{Status: http.StatusRequestEntityTooLarge, Message: err.Error()}
	case errors.Is(err, wasmmod.ErrComponentModelUnsupported):
		return Classification{Status: http.StatusUnprocessableEntity, Message: err.Error()}
	case errors.Is(err, wasmmod.ErrRegistryUnavailable):
		return Classification{Status: http.StatusBadGateway, RetryAfter: 5, Message: err.Error()}

	// Team quotas (plan item P2): 429 with a code naming the limit, and no
	// Retry-After: only a delete or a raised quota frees the room.
	case errors.Is(err, models.ErrTeamQuotaExceeded):
		return Classification{Status: http.StatusTooManyRequests, Code: models.ErrorCodeTeamQuotaExceeded, Message: refusalMessage(err.Error())}
	// The cell at its sandbox cap (SB_CLUSTER_MAX_SANDBOXES): the team
	// quota's status and shape, so a client handles both the same way.
	case errors.Is(err, models.ErrCellSandboxLimit):
		return Classification{Status: http.StatusTooManyRequests, Code: models.ErrorCodeCellSandboxLimit, Message: refusalMessage(err.Error())}
	case errors.Is(err, models.ErrTeamQuotaNotFound):
		return Classification{Status: http.StatusNotFound, Message: "team quota not found"}
	case errors.Is(err, service.ErrTeamQuotaUnavailable):
		// Cut to 200 bytes: it wraps the quota store's and the cluster's
		// errors.
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: 5, Message: truncate(err.Error()), Log: true, LogLevel: slog.LevelWarn}

	// Capacity / placement.
	// A placement rule no node satisfies: 409 with a code and no
	// Retry-After, because waiting does not give a node a label
	// (plans/placement-rules.md P1.4). The message names the rule, sent
	// whole, as the create forwarder (clustercreate) sends it.
	case errors.Is(err, models.ErrPlacementUnsatisfiable):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodePlacementUnsatisfiable, Message: refusalMessage(err.Error())}
	// A create that names no runtime, bound to one node whose default is
	// weaker than this deployment's: 409, no Retry-After, as for a rule.
	// The runtime to name comes last, so it is sent whole.
	case errors.Is(err, models.ErrDefaultRuntimeTooWeak):
		return Classification{Status: http.StatusConflict, Code: models.ErrorCodeDefaultRuntimeTooWeak, Message: refusalMessage(err.Error())}
	// Cut to 200 bytes: it wraps the admitter's reasons and other nodes'
	// answers, and the Retry-After is what the caller acts on.
	case errors.Is(err, capacity.ErrCapacityExceeded), errors.Is(err, cluster.ErrCapacityExceeded):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.CapacityRetryAfterSeconds, Message: truncate(err.Error()), LogLevel: slog.LevelInfo, Log: true}
	case errors.Is(err, cluster.ErrCreateBackpressure):
		return Classification{Status: http.StatusTooManyRequests, RetryAfter: cluster.CreateBackpressureRetryAfterSeconds, Message: err.Error()}
	// An admin paused new creates (internal/cluster/fsm_create_control.go).
	// The sentinel's fixed words only: the pause's reason is for the
	// cell's admins, and the caller may be any tenant.
	case errors.Is(err, cluster.ErrCreatesPaused):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.CreatesPausedRetryAfterSeconds, Message: cluster.ErrCreatesPaused.Error()}
	// A move of a row from before the cell's restore
	// (internal/cluster/restored_frozen.go): 409 until its owner or an
	// admin confirms it. No Retry-After: waiting alone may never end it.
	case errors.Is(err, cluster.ErrRestoredRowFrozen):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	// A sandbox this node holds until the cell decides it
	// (internal/store/cell_holds.go): 409, for the same reason.
	case errors.Is(err, store.ErrCellHeld):
		return Classification{Status: http.StatusConflict, Message: err.Error()}
	case errors.Is(err, cluster.ErrInvalidTopology):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.InvalidTopologyRetryAfterSeconds, Message: err.Error()}
	// No worker can take it now: 503 with the capacity Retry-After, as the
	// create path sends (clustercreate). The wake route reaches it here
	// (ingressproxy writeWakeError). A node-bound artifact whose node is
	// gone stays without one: waiting does not bring the node back.
	case errors.Is(err, cluster.ErrArtifactNodeUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, Message: err.Error()}
	case errors.Is(err, cluster.ErrNoPlacementTarget):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.CapacityRetryAfterSeconds, Message: err.Error()}
	// This node's TLS to another node failed (a certificate that does not
	// verify, or one the peer refused): a misconfiguration, not an
	// election, so no Retry-After. A 500 worded without the error, which can
	// name an internal address or host; the error goes to this node's log.
	case errors.Is(err, cluster.ErrClusterTLS):
		return Classification{Status: http.StatusInternalServerError, Message: "internal error: this node's TLS connection to another cluster node failed; an operator must check the cluster certificates", Log: true, LogLevel: slog.LevelError}
	// A write that found no reachable leader: an election is in flight.
	// Retryable, and worded without the error itself, which names the old
	// leader's internal address.
	case cluster.IsLeaderUnavailable(err):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.LeaderChangeRetryAfterSeconds, Message: "cluster leader unavailable (an election is in progress); retry shortly", LogLevel: slog.LevelInfo, Log: true}
	// The leader does not see this node in gossip yet (a leader change or a
	// restart in progress). The write never reached the FSM: retryable.
	case errors.Is(err, cluster.ErrMembershipPending):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.LeaderChangeRetryAfterSeconds, Message: "the cluster leader does not see this node yet (a leader change or restart is in progress); retry shortly", LogLevel: slog.LevelInfo, Log: true}
	// A node whose placement view has not caught up (after a restart, or a
	// leader whose round before an attestation did not finish) cannot prove
	// a sandbox is gone: retry, never 404 (a client that trusts a 404 leaks
	// the sandbox, its secrets and its capacity).
	case errors.Is(err, cluster.ErrNotCaughtUp):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.CatchUpRetryAfterSeconds, Message: "this node is still catching up with the cluster's records; retry shortly"}
	// A failover.policy=recreate sandbox paused because its node could not
	// confirm it still owns it: retry, by then the node has either resumed
	// it or learned where it moved.
	case errors.Is(err, service.ErrOwnershipFenced):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.LeaderChangeRetryAfterSeconds, Message: "this sandbox's node has lost contact with the cluster, so the sandbox is paused; retry shortly"}
	// A create or start on a node the cluster deleted (#2010). Not a retry
	// here: the node runs nothing until it joins again.
	case errors.Is(err, service.ErrNodeDeleted):
		return Classification{Status: http.StatusServiceUnavailable, Message: "this node was deleted from the cluster, so it runs no sandboxes"}
	// A recreate-policy create whose own context ended while it waited for
	// an ownership read: its client went away, or its create timeout ran
	// out. The same answer the v1 and Daytona create handlers give a
	// create's own end before they reach here, so the E2B, Runloop and
	// Daytona-cancel paths give it too: a 504 for the timeout, a 503 for a
	// client that left. Not logged: nothing failed on this node, and the
	// catch-all's WARN "unclassified" line would page on every client that
	// hangs up during a slow read (review of #2361, P3-B).
	case errors.Is(err, service.ErrCreateEndedBeforeOwnershipRead):
		if errors.Is(err, context.DeadlineExceeded) {
			return Classification{Status: http.StatusGatewayTimeout, Message: "sandbox create exceeded timeout"}
		}
		return Classification{Status: http.StatusServiceUnavailable, Message: "sandbox create cancelled"}
	// A failover.policy=recreate create of a runtime this node cannot stop
	// alone if it loses touch with the cluster: a 400 like every create
	// check, with a code, and sent whole: the reason and the fix (another
	// policy or runtime) are past 200 bytes.
	// A trial cell's leader refuses the same policy on a pod-mode worker
	// (SB_CLUSTER_TRIAL), with the same code.
	case errors.Is(err, service.ErrRecreateUnfenceable), errors.Is(err, models.ErrTrialRecreateUnavailable):
		return Classification{Status: http.StatusBadRequest, Code: models.ErrorCodeFailoverRecreateUnavailable, Message: refusalMessage(err.Error())}

	// A server's refusal of a call this node forwarded, about the request
	// itself: the caller gets the server's status, not a guess. Cut to 200
	// bytes: the text is that server's, and can wrap anything.
	case cluster.ForwardedStatus(err) != 0:
		return Classification{Status: cluster.ForwardedStatus(err), Message: truncate(err.Error())}

	// A call to another cluster node failed in transport. These used to
	// fall to the 400 below, which tells an SDK to give up and sent the
	// error, with the peer's internal address, to the caller. Now fixed
	// words, and a status by whether the peer may have run the call (the
	// SDKs send any call again after a 503, but only a call safe to repeat
	// after a 502 or a 504):
	//   - it never reached the peer (no connection was up: the dial or
	//     the handshake failed): 503 with Retry-After, since that node may
	//     be back in a moment;
	//   - it may have run there and its answer was lost: 502, or 504 when
	//     it ran out of time. Never a 503, or an SDK would make a create
	//     with no name twice.
	// Last on purpose: a sentinel above that wraps such an error keeps its
	// own answer, so only what was the catch-all changes.
	case errors.Is(err, cluster.ErrPeerUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: cluster.LeaderChangeRetryAfterSeconds, Message: "a call between cluster nodes did not reach the other node; retry shortly", LogLevel: slog.LevelWarn, Log: true}
	case cluster.PeerCallTimedOut(err):
		return Classification{Status: http.StatusGatewayTimeout, Message: "a call between cluster nodes timed out; it may have run", LogLevel: slog.LevelWarn, Log: true}
	case errors.Is(err, cluster.ErrPeerReplyLost):
		return Classification{Status: http.StatusBadGateway, Message: "a call between cluster nodes failed; it may have run", LogLevel: slog.LevelWarn, Log: true}

	// This node's host firewall did not take a create's or a start's
	// network rules (F8: an insert that met another sandbox's teardown).
	// The request was fine and the sandbox was rolled back (a create
	// leaves no row and no reservation; a start stops the run again), so a
	// 503 with Retry-After, which every SDK retries, not the catch-all 400,
	// which they take as final. Not a 500: a retry passes, on this node or
	// another. Not a 502 or 504 (it may have run): the node knows it
	// failed. Fixed words, as the netlink error is for the node's log.
	// Last, like the peer cases: an error that also carries a sentinel
	// above (a root helper's refusal, a runtime with no firewall) keeps
	// its answer.
	case errors.Is(err, models.ErrHostFirewallUnavailable):
		return Classification{Status: http.StatusServiceUnavailable, RetryAfter: hostFirewallRetryAfterSeconds, Message: "this node's host firewall could not install the sandbox's network rules; retry shortly", LogLevel: slog.LevelWarn, Log: true}

	// Everything else: 400, cut to 200 bytes (truncate), the whole error in
	// the log.
	default:
		return Classification{Status: http.StatusBadRequest, Message: truncate(err.Error()), Kind: ErrKindUnclassified, LogLevel: slog.LevelWarn, Log: true}
	}
}

// Apply sets the Retry-After header and emits the classification's log line.
func (c Classification) Apply(logger *slog.Logger, err error) {
	if c.Log && logger != nil {
		msg := "request failed"
		if c.LogLevel == slog.LevelInfo {
			msg = "capacity rejected"
		}
		logger.Log(context.Background(), c.LogLevel, msg, "error", err)
	}
}

func (c Classification) SetRetryAfter(w http.ResponseWriter) {
	if c.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(c.RetryAfter))
	}
}

// idempotencyKeyReusedMessage names the key, cut to 200 bytes: the key is the
// caller's own, of any length, and the code says what happened.
func idempotencyKeyReusedMessage(err error) string {
	var reused *models.IdempotencyKeyReusedError
	if errors.As(err, &reused) {
		return truncate(reused.Error())
	}
	return (&models.IdempotencyKeyReusedError{}).Error()
}
