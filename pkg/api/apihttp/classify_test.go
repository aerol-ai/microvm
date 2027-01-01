package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/containerd/errdefs"
	"google.golang.org/grpc/codes"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// missingMountS3 is the create error from a node without mount-s3, as the
// service wraps it (the local-mode run on main f34b607e answered it 400).
var missingMountS3 = fmt.Errorf("mount external storage: mount 0 (s3): spawn mount tool: %w: mount-s3: %w",
	mounts.ErrMountToolUnavailable, &exec.Error{Name: "mount-s3", Err: exec.ErrNotFound})

// Classify is the single table every surface shares. These are the cases the
// E2B and Runloop copies used to miss (defaulting them to 400) or map with a
// literal Retry-After; pinning them here keeps the surfaces from drifting
// again.
func TestClassify(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		status     int
		retryAfter int
		code       string
		kind       ErrKind
	}{
		{"not found", store.ErrNotFound, http.StatusNotFound, 0, "", ErrKindNotFound},
		{"token visibility invalid", service.ErrTokenVisibilityInvalid, http.StatusBadRequest, 0, "", ErrKindOther},
		{"identity rotation before the next key may sign", fmt.Errorf("rotate: %w", cloudidentity.ErrNextKeyNotReady), http.StatusConflict, 0, "", ErrKindOther},
		{"token visibility unavailable", fmt.Errorf("%w: needs a domain", service.ErrTokenVisibilityUnavailable), http.StatusBadRequest, 0, "", ErrKindOther},
		{"token visibility conflict", service.ErrTokenVisibilityConflict, http.StatusConflict, 0, "", ErrKindOther},
		{"sandbox token request invalid", fmt.Errorf("%w: expires_in is required", service.ErrSandboxTokenInvalid), http.StatusBadRequest, 0, "", ErrKindOther},
		{"sandbox tokens unavailable", service.ErrSandboxTokensUnavailable, http.StatusServiceUnavailable, 0, "", ErrKindOther},
		{"sandbox token revoked", service.ErrSandboxTokenRevoked, http.StatusUnauthorized, 0, "", ErrKindOther},
		// Load shedding: a fast retryable 503, never the 400 catch-all.
		{"overloaded", ErrOverloaded, http.StatusServiceUnavailable, OverloadedRetryAfterSeconds, models.ErrorCodeOverloaded, ErrKindOther},
		{"overloaded while the caller left", fmt.Errorf("%w: %w", ErrOverloaded, context.Canceled), http.StatusServiceUnavailable, OverloadedRetryAfterSeconds, models.ErrorCodeOverloaded, ErrKindOther},
		{"rate limited (the tenant's own share)", ErrRateLimited, http.StatusTooManyRequests, RateLimitedRetryAfterSeconds, models.ErrorCodeRateLimited, ErrKindOther},
		{"admission denied", controlplane.ErrAdmissionDenied, http.StatusForbidden, 0, "", ErrKindOther},
		// The operator create policy: a definite 403 naming the rule, and a
		// fail-closed 503 while a set file has not loaded.
		{"create policy denied", &models.CreatePolicyError{Rule: "runtimes", Detail: "runtime \"docker\" is not allowed"}, http.StatusForbidden, 0, models.ErrorCodeCreatePolicyDenied, ErrKindOther},
		{"create policy invalid", service.ErrCreatePolicyInvalid, http.StatusServiceUnavailable, 0, models.ErrorCodeCreatePolicyInvalid, ErrKindOther},
		{"platform volume delete_with_sandbox conflict", models.ErrPlatformVolumeConflict, http.StatusConflict, 0, "", ErrKindOther},
		{"admission unavailable", controlplane.ErrAdmissionUnavailable, http.StatusServiceUnavailable, admissionRetryAfterSeconds, "", ErrKindOther},
		{"engine not registered", models.ErrContainerEngineNotRegistered, http.StatusServiceUnavailable, admissionRetryAfterSeconds, "", ErrKindOther},
		// A registry failure that passes, as the engines mark it: retryable,
		// never the catch-all 400 every create of a pull storm used to get
		// (issue #1343).
		{"image pull unavailable", fmt.Errorf("%w: image pull for %q backing off after recent failure", models.ErrImagePullUnavailable, "r.example/a:1"), http.StatusServiceUnavailable, imagePullRetryAfterSeconds, models.ErrorCodeImagePullUnavailable, ErrKindOther},
		// A create the host firewall failed, as the containerd driver wraps
		// it (F8, live EKS run fu2): retryable, never the catch-all 400.
		{"host firewall", hostFirewallCreateErr, http.StatusServiceUnavailable, hostFirewallRetryAfterSeconds, "", ErrKindOther},
		// Marked over a sentinel above, that sentinel keeps its answer: a
		// root helper's (split mode) or a runtime's with no firewall.
		{"host firewall through a busy root helper", fmt.Errorf("apply network rules: %w", models.HostFirewallFailure(fmt.Errorf("%w: rpc error: code = ResourceExhausted", rootclient.ErrBusy))), http.StatusServiceUnavailable, 1, "", ErrKindOther},
		{"host firewall the root helper refused", fmt.Errorf("apply network rules: %w", models.HostFirewallFailure(&rootclient.RefusedError{Err: rootdpb.Refused(codes.InvalidArgument, "bad_request", "y")})), http.StatusInternalServerError, 0, "", ErrKindOther},
		{"host firewall a runtime does not have", fmt.Errorf("firecracker runtime: egress policy: %w", models.HostFirewallFailure(models.ErrRuntimeNotImplemented)), http.StatusNotImplemented, 0, "", ErrKindOther},
		// An IPv6 network the host firewall would get is refused by the
		// service before it, unmarked: the caller's 400, not a retry.
		{"IPv6 network for the host firewall", fmt.Errorf("apply egress policy on start: %w", &egresspolicy.EntryError{Field: egresspolicy.FieldDenyOut, Entry: "2001:db8::/32", Reason: "an IPv6 network"}), http.StatusBadRequest, 0, "", ErrKindUnclassified},
		{"cluster finalization", service.ErrClusterFinalizationUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"port record unavailable", fmt.Errorf("%w: cluster: remove exposed port: no leader", service.ErrPortRecordUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"wake circuit open", service.ErrWakeCircuitOpen, http.StatusServiceUnavailable, 60, "", ErrKindOther},
		{"manually stopped", service.ErrSandboxManuallyStopped, http.StatusConflict, 0, "", ErrKindOther},
		{"not running", service.ErrSandboxNotRunning, http.StatusConflict, 0, "", ErrKindSandboxNotRunning},
		// A toolbox request whose sandbox stopped under it: 409, never a
		// retryable 5xx (an SDK must not resend an exec that may have run).
		{"stopped mid request", service.ErrSandboxStoppedMidRequest, http.StatusConflict, 0, "", ErrKindSandboxNotRunning},
		{"not resumable", service.ErrSandboxNotResumable, http.StatusConflict, 0, "", ErrKindSandboxNotResumable},
		{"runtime not implemented", models.ErrRuntimeNotImplemented, http.StatusNotImplemented, 0, "", ErrKindOther},
		// A split-mode node's refusal of a step it does not cover yet,
		// wrapped as a caller wraps it: 501, not a 5xx a client retries.
		{"refused by privilege mode split", fmt.Errorf("create sandbox: %w", privmode.NotYet("read an image's users", privmode.StepImageUser)), http.StatusNotImplemented, 0, "", ErrKindOther},
		// The root helper: down, or older than the agent (M1). Both clear
		// on their own (a restart, the staged helper's swap), so 503.
		{"root helper unavailable", fmt.Errorf("%w at /run/aerolvm/root.sock: connection refused", rootclient.ErrUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"root helper busy", fmt.Errorf("%w: rpc error: code = ResourceExhausted", rootclient.ErrBusy), http.StatusServiceUnavailable, 1, "", ErrKindOther},
		{"root helper lacks a call", &rootclient.UnsupportedError{Feature: "EnsureHost", Helper: rootclient.Info{HelperVersion: "v0.7.7", API: 1}}, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		// A refusal by the helper or its gate (eng review D9): drift or a
		// compromised agent, so 500, never the 400 catch-all its
		// InvalidArgument or PermissionDenied would get, and never a 503,
		// even joined with one: a retry meets the same refusal.
		{"root helper refused its own call", &rootclient.RefusedError{Refusal: rootclient.Refusal{Call: "RootHelper.EnsureHostFiles", Reason: "bad_request"},
			Err: rootdpb.Refused(codes.InvalidArgument, "bad_request", "root helper: hostname too long")}, http.StatusInternalServerError, 0, "", ErrKindOther},
		{"root gate refused, as containerd's client rebuilds it", errors.Join(fmt.Errorf("aerolvm root gate refused: %w", errdefs.ErrPermissionDenied), &rootdpb.HelperRefused{Reason: "mount"}),
			http.StatusInternalServerError, 0, "", ErrKindOther},
		{"refused, with the helper unavailable too", errors.Join(&rootclient.RefusedError{Err: rootdpb.Refused(codes.PermissionDenied, "x", "y")}, rootclient.ErrUnavailable, store.ErrNotFound),
			http.StatusInternalServerError, 0, "", ErrKindOther},
		{"snapshot of a running firecracker sandbox", fmt.Errorf("stop the sandbox before taking a snapshot of it: %w", models.ErrSnapshotSourceNotReady), http.StatusConflict, 0, "", ErrKindOther},
		// The service's refusal matches both sentinels; it keeps its code.
		{"network policy unenforced", errors.Join(service.ErrNetworkPolicyUnenforced, models.ErrRuntimeNotImplemented), http.StatusNotImplemented, 0, models.ErrorCodeNetworkPolicyUnenforced, ErrKindOther},
		{"mount tool unavailable", missingMountS3, http.StatusNotImplemented, 0, models.ErrorCodeMountToolUnavailable, ErrKindOther},
		{"external storage off on this node", fmt.Errorf("%w: external storage is off on this Kubernetes worker", mounts.ErrMountsUnavailable), http.StatusNotImplemented, 0, models.ErrorCodeMountsUnavailable, ErrKindOther},
		// It matches ErrRuntimeNotImplemented too; it keeps its code.
		{"no link for a pod-mode sandbox", service.ErrPodLinksUnsupported, http.StatusNotImplemented, 0, models.ErrorCodeSandboxLinksUnavailable, ErrKindOther},
		{"no host-port range for a tcp expose", service.ErrTCPExposeUnavailable, http.StatusNotImplemented, 0, models.ErrorCodeTCPExposeUnavailable, ErrKindOther},
		// A mount tool that ran and failed (bad bucket, bad credentials) is
		// the caller's to fix: it stays the 400.
		{"mount tool failed", errors.New("mount 0 (s3): mount tool exited before the mount was ready: exit status 2 (mount tool output: bucket does not exist)"), http.StatusBadRequest, 0, "", ErrKindUnclassified},
		{"build timeout", service.ErrBuildTimeout, http.StatusGatewayTimeout, 0, "", ErrKindOther},
		{"build failed", service.ErrBuildFailed, http.StatusBadGateway, 0, "", ErrKindOther},
		{"builder unavailable", service.ErrBuilderUnavailable, http.StatusServiceUnavailable, 0, "", ErrKindOther},
		{"build not implemented", service.ErrBuildNotImplemented, http.StatusNotImplemented, 0, "", ErrKindOther},
		{"build invalid", service.ErrBuildInvalid, http.StatusBadRequest, 0, "", ErrKindOther},
		{"image digest", fmt.Errorf("%w: image %q names digest sha256:aa, but image_digest is sha256:bb", service.ErrImageDigest, "acme/app@sha256:aa"), http.StatusBadRequest, 0, "", ErrKindOther},
		{"egress gateway", service.ErrEgressGatewayUnavailable, http.StatusServiceUnavailable, 5, models.ErrorCodeEgressGatewayUnavailable, ErrKindOther},
		{"egress inspect recreate", service.ErrEgressInspectRecreate, http.StatusConflict, 0, "", ErrKindOther},
		// A confidential sandbox refuses what would reach its guest through
		// the host in the clear: 409 with its code, and the reason kept.
		{"confidential refused", fmt.Errorf("%w: env is not supported yet", service.ErrConfidentialRefused), http.StatusConflict, 0, models.ErrorCodeConfidentialRefused, ErrKindOther},
		// The real refusal of a KMS node for a create with no AWS role,
		// past 200 bytes; its text is checked whole in
		// TestClassifyConfidentialRefusalKeepsTheRolePhrase.
		{"confidential refused: no AWS role on a KMS node", models.RefuseConfidentialCreate(&models.CreateSandboxRequest{}, true), http.StatusConflict, 0, models.ErrorCodeConfidentialRefused, ErrKindOther},
		// A confidential create no node can take: 409 with its code and no
		// Retry-After, as a placement rule; a malformed one is a 400 it
		// names, not an unclassified one.
		{"confidential unavailable", models.ConfidentialUnavailableError("sealed", true), http.StatusConflict, 0, models.ErrorCodeConfidentialUnavailable, ErrKindOther},
		// A start on a node whose env key is not the box's (the driver's
		// checkSealedEnv, under the service's start): the same 409.
		{"a start on a node with another env key", fmt.Errorf("firecracker runtime: start sb-1: %w",
			fmt.Errorf("%w: the sealed env is sealed to env key a, and this node uses another env key", models.ErrConfidentialUnavailable)),
			http.StatusConflict, 0, models.ErrorCodeConfidentialUnavailable, ErrKindOther},
		{"confidential invalid", fmt.Errorf("%w: bad", models.ErrInvalidConfidential), http.StatusBadRequest, 0, "", ErrKindOther},
		// An older control plane is a no-target 503: retryable, with the
		// capacity Retry-After the create path already sends for it.
		{"control plane without confidential placement", cluster.ErrConfidentialPlacementUnsupported, http.StatusServiceUnavailable, cluster.CapacityRetryAfterSeconds, "", ErrKindOther},
		{"capacity", cluster.ErrCapacityExceeded, http.StatusServiceUnavailable, cluster.CapacityRetryAfterSeconds, "", ErrKindOther},
		// A placement rule no node satisfies: 409 with its code and no
		// Retry-After (waiting gives no node a label); malformed is a 400.
		{"placement unsatisfiable", models.PlacementUnsatisfiableError(map[string]string{"zone": "z1"}), http.StatusConflict, 0, models.ErrorCodePlacementUnsatisfiable, ErrKindOther},
		// A plain firecracker-nitro create: no node in direct mode is the
		// same 409; a command its guest would never run is a coded 400.
		{"no Nitro node in direct mode", models.NitroDirectUnavailableError(false), http.StatusConflict, 0, models.ErrorCodePlacementUnsatisfiable, ErrKindOther},
		{"a confidential node for a plain Nitro create", fmt.Errorf("worker w-1: %w", models.NitroDirectUnavailableError(true)), http.StatusConflict, 0, models.ErrorCodePlacementUnsatisfiable, ErrKindOther},
		{"a command on plain Nitro", models.RefuseNitroDirectCommand(&models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, ContainerCommand: []string{"sh"}}),
			http.StatusBadRequest, 0, models.ErrorCodeContainerCommandUnsupported, ErrKindOther},
		{"placement invalid", fmt.Errorf("%w: bad", models.ErrInvalidPlacement), http.StatusBadRequest, 0, "", ErrKindUnclassified},
		{"control plane without placement rules", cluster.ErrPlacementRulesUnsupported, http.StatusServiceUnavailable, cluster.CapacityRetryAfterSeconds, "", ErrKindOther},
		// A no-runtime create bound to one node whose default is weaker: 409
		// with its code and no Retry-After; an older control plane is a 503.
		{"default runtime too weak", models.DefaultRuntimeTooWeakError(models.RuntimeDocker, models.RuntimeGvisor), http.StatusConflict, 0, models.ErrorCodeDefaultRuntimeTooWeak, ErrKindOther},
		{"control plane without the default-runtime floor", cluster.ErrDefaultRuntimePlacementUnsupported, http.StatusServiceUnavailable, cluster.CapacityRetryAfterSeconds, "", ErrKindOther},
		// Team quotas: 429 with its code and no Retry-After (only a delete or
		// a raised quota frees room); a missing quota is 404; an unreachable
		// quota store is a retryable 503.
		{"team quota exceeded", models.CheckTeamQuota("risk", models.TeamQuotaRequest{MaxSandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}), http.StatusTooManyRequests, 0, models.ErrorCodeTeamQuotaExceeded, ErrKindOther},
		// The cell's sandbox cap: the team quota's status and shape, its
		// own code, and no Retry-After.
		{"cell sandbox limit", models.CellSandboxLimitError(10, 1, 10), http.StatusTooManyRequests, 0, models.ErrorCodeCellSandboxLimit, ErrKindOther},
		// A trial cell's refusal of a recreate create: the code clients
		// already handle for failover.policy=recreate.
		{"trial recreate", fmt.Errorf("cluster: %w", models.TrialRecreateError()), http.StatusBadRequest, 0, models.ErrorCodeFailoverRecreateUnavailable, ErrKindOther},
		{"team quota not found", models.ErrTeamQuotaNotFound, http.StatusNotFound, 0, "", ErrKindOther},
		{"team quota unavailable", service.ErrTeamQuotaUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"backpressure", cluster.ErrCreateBackpressure, http.StatusTooManyRequests, cluster.CreateBackpressureRetryAfterSeconds, "", ErrKindOther},
		// An admin's pause of new creates: 503 with its long Retry-After.
		{"creates paused", fmt.Errorf("cluster: fsm apply: %w", cluster.ErrCreatesPaused), http.StatusServiceUnavailable, cluster.CreatesPausedRetryAfterSeconds, "", ErrKindOther},
		{"restored row frozen", fmt.Errorf("%w: sb-1", cluster.ErrRestoredRowFrozen), http.StatusConflict, 0, "", ErrKindOther},
		{"cell held", fmt.Errorf("wasm migrate: %w: sb-1", store.ErrCellHeld), http.StatusConflict, 0, "", ErrKindOther},
		{"not leader", cluster.ErrNotLeader, http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"no leader", fmt.Errorf("storage retirement: %w", cluster.ErrNoLeader), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"leader gone mid-forward", fmt.Errorf("%w: leader-forward apply: dial tcp 10.42.1.198:7002: connect: connection refused", cluster.ErrNotLeader), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		// A new leader whose gossip view does not list the forwarder yet:
		// retryable like an election, never the unclassified 400.
		{"leader does not see this node yet", fmt.Errorf("%w: leader-forward apply: %s", cluster.ErrMembershipPending, cluster.PeerNotInMembershipMessage), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"placement view catching up", fmt.Errorf("destroy: %w", cluster.ErrNotCaughtUp), http.StatusServiceUnavailable, cluster.CatchUpRetryAfterSeconds, "", ErrKindOther},
		{"ownership fenced", fmt.Errorf("start: %w", service.ErrOwnershipFenced), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		// A node the cluster deleted (#2010): no Retry-After, it runs
		// nothing until it joins again.
		{"node deleted", fmt.Errorf("start: %w", service.ErrNodeDeleted), http.StatusServiceUnavailable, 0, "", ErrKindOther},
		// A recreate-policy create that ended while it waited for an
		// ownership read: the create handlers' answers for a create's own
		// end (TestClassifyCreateEndedBeforeOwnershipRead checks the rest).
		{"create's client left during an ownership read", fmt.Errorf("start: %w: %w", service.ErrCreateEndedBeforeOwnershipRead, context.Canceled), http.StatusServiceUnavailable, 0, "", ErrKindOther},
		{"create timed out during an ownership read", fmt.Errorf("start: %w: %w", service.ErrCreateEndedBeforeOwnershipRead, context.DeadlineExceeded), http.StatusGatewayTimeout, 0, "", ErrKindOther},
		// A recreate-policy create of a runtime the node cannot stop alone:
		// still the 400 every create check is, now with its own code.
		{"recreate unfenceable", fmt.Errorf("%w: runtime \"wasm\"", service.ErrRecreateUnfenceable), http.StatusBadRequest, 0, models.ErrorCodeFailoverRecreateUnavailable, ErrKindOther},
		// A mount that would use the node's own cloud credentials: still a
		// 400, no longer the unclassified one.
		{"mount uses the node's credentials", fmt.Errorf("mount 0: %w", models.ErrMountNodeCredentials), http.StatusBadRequest, 0, "", ErrKindOther},
		// A start on a node whose KMS key or issuer is not the create's: the
		// sealed env key's 409, no longer the unclassified 400.
		{"a start on a node with another KMS key", fmt.Errorf("firecracker runtime: start sb-1: %w: its disk key is wrapped by KMS key a for issuer i, and this node uses another KMS key or issuer",
			models.ErrConfidentialUnavailable), http.StatusConflict, 0, models.ErrorCodeConfidentialUnavailable, ErrKindOther},
		{"snapshot name conflict", store.ErrSnapshotNameConflict, http.StatusConflict, 0, "", ErrKindSnapshotNameConflict},
		{"sandbox exists", models.ErrSandboxExists, http.StatusConflict, 0, "", ErrKindSandboxExists},
		{"idempotency key reused", models.ErrIdempotencyKeyReused, http.StatusUnprocessableEntity, 0, models.ErrorCodeIdempotencyKeyReused, ErrKindOther},
		{"idempotency key reused, named", &models.IdempotencyKeyReusedError{Key: "job-42"}, http.StatusUnprocessableEntity, 0, models.ErrorCodeIdempotencyKeyReused, ErrKindOther},
		{"create of the id still running", service.ErrCreateInProgress, http.StatusServiceUnavailable, createInProgressRetryAfterSeconds, models.ErrorCodeCreateInProgress, ErrKindOther},
		{"reservation gone", service.ErrReservedPlacementGone, http.StatusServiceUnavailable, reservationGoneRetryAfterSeconds, "", ErrKindOther},
		{"token request invalid", service.ErrAPITokenInvalid, http.StatusBadRequest, 0, "", ErrKindOther},
		{"token name taken", service.ErrAPITokenNameTaken, http.StatusConflict, 0, "", ErrKindOther},
		{"token name kept for the operator", service.ErrAPITokenNameReserved, http.StatusForbidden, 0, "", ErrKindOther},
		{"the operator's token makes only its successor", service.ErrAPITokenOperatorSuccessorOnly, http.StatusForbidden, 0, "", ErrKindOther},
		{"token ops not on every server", service.ErrAPITokenClusterVersion, http.StatusConflict, 0, "", ErrKindOther},
		{"token uncarry before the id settles", service.ErrAPITokenUncarryGeneration, http.StatusConflict, 0, "", ErrKindOther},
		{"a token gone or expired", service.ErrAPITokenNotFound, http.StatusNotFound, 0, models.ErrorCodeTokenNotFound, ErrKindNotFound},
		{"a renewal by another caller", service.ErrAPITokenRenewEnrollmentOnly, http.StatusForbidden, 0, models.ErrorCodeEnrollmentCredentialOnly, ErrKindOther},
		{"a renewal the control plane refused", fmt.Errorf("%w: suspended", service.ErrAPITokenRenewalRefused), http.StatusForbidden, 0, models.ErrorCodeCredentialRenewalRefused, ErrKindOther},
		{"a renewal with no server ring", service.ErrAPITokenRenewalUnavailable, http.StatusServiceUnavailable, 0, models.ErrorCodeCredentialRenewalUnavailable, ErrKindOther},
		{"a renewal of a credential replaced meanwhile", fmt.Errorf("%w: gone", service.ErrAPITokenRenewedGone), http.StatusConflict, 0, models.ErrorCodeCredentialReplaced, ErrKindOther},
		{"a renewal whose id another token holds", fmt.Errorf("%w: taken", service.ErrAPITokenRenewalConflict), http.StatusConflict, 0, "", ErrKindOther},
		{"token store unavailable", service.ErrAPITokensUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"a remote cell's token made at a gateway", service.ErrAPITokenCreateAtGateway, http.StatusConflict, 0, models.ErrorCodeCreateAtGateway, ErrKindOther},
		{"a gateway token for an Aerol caller", service.ErrAPITokenGatewayCaller, http.StatusForbidden, 0, "", ErrKindOther},
		{"a gateway token of the cell's own", service.ErrAPITokenCellOnly, http.StatusForbidden, 0, "", ErrKindOther},
		{"gateway token lists full", fmt.Errorf("%w: 10000 revoked", service.ErrAPITokenCreateLimit), http.StatusServiceUnavailable, 0, models.ErrorCodeTokenCreateLimit, ErrKindOther},
		{"gateway cannot sign tokens", fmt.Errorf("%w: not read lately", service.ErrAPITokenSigningUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"a remote cell's token revoked at a gateway", service.ErrAPITokenRevokeAtGateway, http.StatusConflict, 0, models.ErrorCodeRevokeAtGateway, ErrKindOther},
		{"a gateway revoke of the cell's own", fmt.Errorf("%w: unsigned", service.ErrAPITokenRevokeCellOnly), http.StatusForbidden, 0, "", ErrKindOther},
		{"gateway cannot list a revoke", fmt.Errorf("%w: Secret down", service.ErrAPITokenRevokeUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"a gateway revoke past the full list", service.ErrAPITokenRevokedListFull, http.StatusServiceUnavailable, 0, models.ErrorCodeRevokedListFull, ErrKindOther},
		{"a gateway revoke it cannot check yet", service.ErrAPITokenRevokeUnchecked, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"an approval key call by a non-operator", service.ErrApprovalKeyOperatorOnly, http.StatusForbidden, 0, "", ErrKindOther},
		{"an approval key call off a signer gateway", service.ErrApprovalKeyAtGateway, http.StatusConflict, 0, "", ErrKindOther},
		{"an approval key rotate over an approved file", service.ErrApprovalKeyIdentityApproved, http.StatusConflict, 0, "", ErrKindOther},
		{"an approval key rotate on a gateway that has not checked the file", fmt.Errorf("%w (it uses version 1, and the Secret holds version 2)", service.ErrApprovalKeyIdentityUnchecked), http.StatusConflict, 0, "", ErrKindOther},
		{"an approval key rotate naming no key", service.ErrApprovalKeyInvalid, http.StatusBadRequest, 0, "", ErrKindOther},
		{"an approval key call with the Secret down", fmt.Errorf("%w: Secret down", service.ErrApprovalKeyUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"an identity floor call by a non-operator", service.ErrIdentityFloorResetOperatorOnly, http.StatusForbidden, 0, "", ErrKindOther},
		{"an identity floor call off a remote cell", service.ErrIdentityFloorResetNotHere, http.StatusConflict, 0, "", ErrKindOther},
		{"an identity floor reset with no ticket", fmt.Errorf("%w: ticket", service.ErrIdentityFloorResetInvalid), http.StatusBadRequest, 0, "", ErrKindOther},
		{"an identity floor reset a guard refuses", fmt.Errorf("%w (from): moved", service.ErrIdentityFloorResetRefused), http.StatusConflict, 0, "", ErrKindOther},
		{"an identity floor reset with the Secret down", fmt.Errorf("%w: Secret down", service.ErrIdentityFloorResetUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"a sign-in approval off a signer gateway", service.ErrSignInApprovalsOff, http.StatusNotFound, 0, "", ErrKindOther},
		{"a sign-in approval by the cell's operator", service.ErrSignInApproverCaller, http.StatusForbidden, 0, "", ErrKindOther},
		{"a sign-in proposal the cell does not hold", service.ErrSignInProposalNotFound, http.StatusNotFound, 0, "", ErrKindOther},
		{"a sign-in approval naming no version", fmt.Errorf("%w: base_version", service.ErrSignInApprovalInvalid), http.StatusBadRequest, 0, "", ErrKindOther},
		{"a sign-in approval over a newer one", fmt.Errorf("%w (v3)", service.ErrSignInApprovalStale), http.StatusConflict, 0, "", ErrKindOther},
		{"a sign-in approval the cell refused", fmt.Errorf("%w: base", service.ErrSignInApprovalRefused), http.StatusConflict, 0, "", ErrKindOther},
		{"a sign-in recovery over a floor", service.ErrSignInRecoveryOnly, http.StatusConflict, 0, "", ErrKindOther},
		{"a sign-in approval failing a check", service.ErrSignInApprovalChecks, http.StatusConflict, 0, "", ErrKindOther},
		{"a sign-in approval of an expired proposal", fmt.Errorf("%w: v2", service.ErrSignInApprovalExpired), http.StatusGone, 0, "", ErrKindOther},
		{"a sign-in approval with the Secret down", fmt.Errorf("%w: Secret down", service.ErrSignInApprovalUnavailable), http.StatusServiceUnavailable, 30, "", ErrKindOther},
		{"a gateway create after a Secret restore", fmt.Errorf("%w: reset at 8", service.ErrAPITokenResetPending), http.StatusServiceUnavailable, 0, models.ErrorCodeResetPending, ErrKindOther},
		{"a reset ack naming no reset", service.ErrGatewayResetInvalid, http.StatusBadRequest, 0, "", ErrKindOther},
		{"a reset ack of another reset", fmt.Errorf("%w (generation 9 is pending, not 8)", service.ErrGatewayResetOther), http.StatusConflict, 0, "", ErrKindOther},
		{"a reset ack with the Secret down", fmt.Errorf("%w: Secret down", service.ErrGatewayResetUnavailable), http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"key revoked", secrets.ErrKeyRevoked, http.StatusServiceUnavailable, 0, models.ErrorCodeKeyRevoked, ErrKindOther},
		{"key version retired", secrets.ErrKeyVersionRetired, http.StatusServiceUnavailable, 0, models.ErrorCodeKeyVersionRetired, ErrKindOther},
		{"key store denied", secrets.ErrProviderDenied, http.StatusServiceUnavailable, 0, models.ErrorCodeKeyStoreDenied, ErrKindOther},
		{"key store throttled", secrets.ErrProviderThrottled, http.StatusServiceUnavailable, keyStoreThrottledRetryAfterSeconds, models.ErrorCodeKeyStoreThrottled, ErrKindOther},
		{"key store unavailable", secrets.ErrProviderUnavailable, http.StatusServiceUnavailable, keyStoreUnavailableRetryAfterSeconds, models.ErrorCodeKeyStoreUnavailable, ErrKindOther},
		{"unclassified", errors.New("boom"), http.StatusBadRequest, 0, "", ErrKindUnclassified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Wrapped, as handlers surface them.
			c := Classify(fmt.Errorf("context: %w", tc.err))
			if c.Status != tc.status || c.RetryAfter != tc.retryAfter || c.Code != tc.code || c.Kind != tc.kind {
				t.Fatalf("Classify = status %d retry %d code %q kind %d; want %d %d %q %d",
					c.Status, c.RetryAfter, c.Code, c.Kind, tc.status, tc.retryAfter, tc.code, tc.kind)
			}
		})
	}
}

// A key-store error reaches the client as fixed text with its code: the key
// store's own error text (here a stand-in for a provider message) stays in
// the server log.
func TestWriteStoreAwareErrorKeyStoreClasses(t *testing.T) {
	for _, class := range []error{secrets.ErrKeyRevoked, secrets.ErrKeyVersionRetired, secrets.ErrProviderDenied, secrets.ErrProviderThrottled, secrets.ErrProviderUnavailable} {
		rec := httptest.NewRecorder()
		WriteStoreAwareError(nil, rec, fmt.Errorf("open: %w: provider said key arn:aws:kms:secret-detail", class))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%v: status %d", class, rec.Code)
		}
		var body models.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Code == "" || strings.Contains(rec.Body.String(), "secret-detail") {
			t.Fatalf("%v: body %s", class, rec.Body.String())
		}
		wantRetry := errors.Is(class, secrets.ErrProviderThrottled) || errors.Is(class, secrets.ErrProviderUnavailable)
		if got := rec.Header().Get("Retry-After") != ""; got != wantRetry {
			t.Fatalf("%v: Retry-After %q", class, rec.Header().Get("Retry-After"))
		}
	}
}

// hostFirewallCreateErr is the F8 create error (worker aerolvm-gvisor-
// general-6jrde, 07:27:47.203Z) as the containerd driver now marks it.
var hostFirewallCreateErr = fmt.Errorf("apply egress policy: %w", models.HostFirewallFailure(
	errors.New("insert egress policy rule: nft insert: conn.Receive: netlink receive: no such file or directory")))

// A host firewall 503 is logged whole, as the catch-all 400 it replaced
// was, and its message carries none of the netlink error: that is for the
// node's log.
func TestClassifyHostFirewall(t *testing.T) {
	c := Classify(hostFirewallCreateErr)
	if !c.Log || c.LogLevel != slog.LevelWarn {
		t.Fatalf("logs=%v at %v, want a warning", c.Log, c.LogLevel)
	}
	if strings.Contains(c.Message, "nft") || strings.Contains(c.Message, "netlink") || !strings.Contains(c.Message, "retry") {
		t.Fatalf("message = %q, want fixed words that say to retry", c.Message)
	}
	rec := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rec, hostFirewallCreateErr)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("status %d Retry-After %q, want 503 and 1", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// An image-pull 503 is logged as the catch-all 400 it replaced was: the
// image-pull-storm runbook greps the worker's log for the failing image and
// registry (issue #1343: on the first build with the 503 the log had none).
func TestClassifyImagePullUnavailableIsLogged(t *testing.T) {
	err := fmt.Errorf("%w: failed to resolve reference %q: 429 Too Many Requests", models.ErrImagePullUnavailable, "r.example/a:1")
	if c := Classify(err); !c.Log || c.LogLevel != slog.LevelWarn {
		t.Fatalf("Classify(%v) logs=%v at %v, want a warning", err, c.Log, c.LogLevel)
	}
}

// A VM whose guest agent did not answer within the node's handshake timeout
// is a 500 whose message is the whole hint, not the 400 catch-all cut at
// 200 bytes before it (issue #1499), and not a 504, which here means the
// call may have run: the node knows it failed. The dial's error, which
// names the VM's jail path, stays in the log; no Retry-After (a retry on
// the same node meets the same wait), and the class holds however the
// driver's callers wrap it.
func TestClassifyGuestAgentTimeout(t *testing.T) {
	dial := fmt.Errorf("vsock dial cid=3 port=1024: %w (last error: vsock dial socket=/srv/jailer/firecracker/sb-5f0de909afe73a29/root/vsock.sock cid=3 port=1024: read connect ack: EOF)", context.DeadlineExceeded)
	read := fmt.Errorf("vsock read: %w", os.ErrDeadlineExceeded)
	for _, tc := range []struct {
		name    string
		err     error
		wantMsg string
	}{
		{
			name:    "a create, the dial loop ran out",
			err:     fmt.Errorf("firecracker runtime: vsock handshake: %w", &models.GuestAgentTimeoutError{Limit: 300 * time.Millisecond, Err: dial}),
			wantMsg: "firecracker runtime: vsock handshake: the guest agent did not answer within 300ms: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)",
		},
		{
			name:    "a start, the ping read ran out",
			err:     fmt.Errorf("firecracker runtime: start sb-1: vsock handshake: %w", &models.GuestAgentTimeoutError{Limit: 90 * time.Second, Err: read}),
			wantMsg: "firecracker runtime: vsock handshake: the guest agent did not answer within 1m30s: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)",
		},
		{
			// A runtime the deployment does not list on offer wraps the
			// refusal; the class still holds.
			name: "wrapped in a runtime-not-offered refusal",
			err: &models.RuntimeNotOfferedError{Runtime: models.RuntimeFirecracker,
				Err: fmt.Errorf("firecracker runtime: vsock handshake: %w", &models.GuestAgentTimeoutError{Limit: 5 * time.Second, Err: dial})},
			wantMsg: "firecracker runtime: vsock handshake: the guest agent did not answer within 5s: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Classify(tc.err)
			if c.Status != http.StatusInternalServerError || c.Message != tc.wantMsg || c.RetryAfter != 0 || c.Code != "" {
				t.Fatalf("Classify = %d %q (Retry-After %d, code %q), want 500 %q", c.Status, c.Message, c.RetryAfter, c.Code, tc.wantMsg)
			}
			if !c.Log || c.LogLevel != slog.LevelWarn {
				t.Fatalf("logs=%v at %v, want a warning with the whole error", c.Log, c.LogLevel)
			}
			rec := httptest.NewRecorder()
			WriteStoreAwareError(nil, rec, tc.err)
			if rec.Code != http.StatusInternalServerError || rec.Header().Get("Retry-After") != "" || strings.Contains(rec.Body.String(), "/srv/jailer") {
				t.Fatalf("answer %d (Retry-After %q) %s, want 500 with no Retry-After and no host path", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
			}
		})
	}
	// A deadline with no hint (the caller's own deadline came first) is not
	// this class: it keeps the answer it had, the 400 catch-all.
	if c := Classify(fmt.Errorf("firecracker runtime: vsock handshake: %w", dial)); c.Status != http.StatusBadRequest || strings.Contains(c.Message, "SB_FIRECRACKER_HANDSHAKE_TIMEOUT") {
		t.Fatalf("a bare handshake deadline is %d %q, want the 400 it had", c.Status, c.Message)
	}
}

// A root helper refusal is a 500 with fixed text and no Retry-After: the
// call, the reason and the gate's detail (which can name a path from the
// spec) stay in the node's log, the audit record and the metric, logged as
// an error.
func TestWriteStoreAwareErrorRootRefusal(t *testing.T) {
	err := fmt.Errorf("create sandbox: %w", &rootclient.RefusedError{
		Refusal: rootclient.Refusal{Call: "Containers.Create", Reason: "mount"},
		Err:     rootdpb.Refused(codes.PermissionDenied, "mount", "aerolvm root gate refused: bind source \"/etc/shadow-x\""),
	})
	rec := httptest.NewRecorder()
	WriteStoreAwareError(nil, rec, err)
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Retry-After") != "" {
		t.Fatalf("status %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	for _, leak := range []string{"shadow-x", "Containers.Create", "mount"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("the body %s names %q", rec.Body.String(), leak)
		}
	}
	if c := Classify(err); !c.Log || c.LogLevel != slog.LevelError {
		t.Fatalf("logs=%v at %v, want an error", c.Log, c.LogLevel)
	}
}

// An image-pull 503's Retry-After is the node's own wait when the error
// carries it (its SB_IMAGE_PULL_FAILURE_BACKOFF, or what is left of a
// running backoff), rounded up to seconds; 30 s otherwise.
func TestClassifyImagePullRetryAfterIsTheNodesBackoff(t *testing.T) {
	cause := errors.New("429 Too Many Requests")
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"the node's backoff", &models.ImagePullUnavailableError{Err: cause, RetryAfter: 2 * time.Minute}, 120},
		{"part of a second", fmt.Errorf("create: %w", &models.ImagePullUnavailableError{Err: cause, RetryAfter: 1500 * time.Millisecond}), 2},
		{"no wait carried", &models.ImagePullUnavailableError{Err: cause}, imagePullRetryAfterSeconds},
		{"bare mark", fmt.Errorf("%w: %w", models.ErrImagePullUnavailable, cause), imagePullRetryAfterSeconds},
	} {
		if c := Classify(tc.err); c.Status != http.StatusServiceUnavailable || c.RetryAfter != tc.want {
			t.Errorf("%s: status %d, Retry-After %d; want 503 and %d", tc.name, c.Status, c.RetryAfter, tc.want)
		}
	}
}

// A leader change is answered in fixed words: the forward's error names the
// old leader's internal address, which is not the caller's business.
func TestClassifyLeaderChangeHidesTheInternalAddress(t *testing.T) {
	err := fmt.Errorf("%w: leader-forward apply: Post \"https://10.42.1.198:7002/internal/apply\": dial tcp 10.42.1.198:7002: connect: connection refused", cluster.ErrNotLeader)
	c := Classify(err)
	if c.Status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", c.Status)
	}
	if strings.Contains(c.Message, "10.42.1.198") || strings.Contains(c.Message, "7002") {
		t.Fatalf("message leaks the internal address: %q", c.Message)
	}
}

// A TLS failure to another node is a misconfiguration, not an election: a
// 500 in fixed words, logged at Error, with no Retry-After, and not the
// leader-change 503. The error's host and reason stay in the log.
func TestClassifyClusterTLSIsNotALeaderChange(t *testing.T) {
	err := fmt.Errorf("%w: leader-forward apply: tls: failed to verify certificate: x509: certificate is valid for node-7.internal, not 10.42.1.198", cluster.ErrClusterTLS)
	c := Classify(err)
	if c.Status != http.StatusInternalServerError || c.RetryAfter != 0 || !c.Log || c.LogLevel != slog.LevelError {
		t.Fatalf("classification = %+v, want a logged 500 with no Retry-After", c)
	}
	if strings.Contains(c.Message, "10.42.1.198") || strings.Contains(c.Message, "node-7") || strings.Contains(c.Message, "x509") {
		t.Fatalf("message leaks the TLS details: %q", c.Message)
	}
	if leader := Classify(cluster.ErrNotLeader); leader.Message == c.Message || leader.Status == c.Status {
		t.Fatalf("a TLS failure reads like a leader change: %+v vs %+v", c, leader)
	}
}

// A failed call between cluster nodes gets fixed words, never the catch-all
// 400 that tells an SDK to give up and sent the peer's address. Its status
// says whether the peer may have run it: a 503 with Retry-After only when
// the call never reached the peer, and a 502 (a 504 when it ran out of
// time) when it may have run, because an SDK sends any call again after a
// 503, a create with no name included. A sentinel that wraps such an error
// keeps its own answer: a leader change stays the leader change, a TLS
// failure the TLS 500.
func TestClassifyPeerCallFailures(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.3.17"), Port: 7443}
	lost := func(err error) error { return fmt.Errorf("%w: %w", cluster.ErrPeerReplyLost, err) }
	reset := lost(&net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: syscall.ECONNRESET})
	for _, tc := range []struct {
		name       string
		err        error
		status     int
		retryAfter int
	}{
		{"never reached: refused", fmt.Errorf("%w: %w", cluster.ErrPeerUnavailable, &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: syscall.ECONNREFUSED}), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds},
		{"never reached: deadline before a connection", fmt.Errorf("%w: %w", cluster.ErrPeerUnavailable, context.DeadlineExceeded), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds},
		{"reply lost: reset", reset, http.StatusBadGateway, 0},
		{"reply lost: EOF", lost(io.ErrUnexpectedEOF), http.StatusBadGateway, 0},
		{"reply lost: caller went away", lost(context.Canceled), http.StatusBadGateway, 0},
		{"reply lost: caller deadline", lost(context.DeadlineExceeded), http.StatusGatewayTimeout, 0},
		{"reply lost: read timeout", lost(&net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: os.ErrDeadlineExceeded}), http.StatusGatewayTimeout, 0},
	} {
		c := Classify(fmt.Errorf("cluster: authoritative placement read: %w", tc.err))
		if c.Status != tc.status || c.RetryAfter != tc.retryAfter || c.Kind == ErrKindUnclassified || !c.Log {
			t.Fatalf("%s: classification = %+v, want a logged %d with Retry-After %d", tc.name, c, tc.status, tc.retryAfter)
		}
		if errors.Is(tc.err, cluster.ErrPeerReplyLost) && c.Status == http.StatusServiceUnavailable {
			t.Fatalf("%s: a call that may have run is a 503: an SDK would send a create again", tc.name)
		}
		if strings.Contains(c.Message, "10.0.3.17") || strings.Contains(c.Message, "reset") {
			t.Fatalf("%s: message leaks the transport error: %q", tc.name, c.Message)
		}
	}
	leader := Classify(fmt.Errorf("%w: leader-forward apply: %w", cluster.ErrNotLeader, reset))
	if leader.Message != Classify(cluster.ErrNotLeader).Message {
		t.Fatalf("a leader change around a peer failure = %+v, want the leader-change answer", leader)
	}
	tlsErr := Classify(fmt.Errorf("%w: %w", cluster.ErrClusterTLS, reset))
	if tlsErr.Status != http.StatusInternalServerError {
		t.Fatalf("a TLS failure around a peer failure = %+v, want the TLS 500", tlsErr)
	}
}

// Phase 3 item 4: a remote-mode node whose control cell is cut off answers
// a call that needs the cell with 503 orchestrator_unreachable and a
// Retry-After, in fixed words, however the error is wrapped. The dial
// failure it wraps would get a 503 with no code; the code wins. A plain
// peer failure keeps its own answer.
func TestClassifyOrchestratorUnreachable(t *testing.T) {
	refused := fmt.Errorf("%w: %w", cluster.ErrPeerUnavailable, &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.0.3.17"), Port: 7443}, Err: syscall.ECONNREFUSED})
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"no cell node in view", fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)},
		{"every try refused", fmt.Errorf("%w: %w", cluster.ErrOrchestratorUnreachable, refused)},
		{"wrapped by the caller", fmt.Errorf("cluster: delete placement: %w", fmt.Errorf("%w: %w", cluster.ErrOrchestratorUnreachable, refused))},
		// A sandbox token minted in a cut, as service.IssueSandboxToken
		// wraps doServerJSON's error: the service's own sentinel outside,
		// the cut inside. The cut wins.
		{"a sandbox token minted in a cut", fmt.Errorf("%w: %w", service.ErrSandboxTokensUnavailable,
			fmt.Errorf("a server did not sign the token: %w", fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)))},
		{"a cut wrapped in a not found", fmt.Errorf("%w: %w", store.ErrNotFound, fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable))},
	} {
		c := Classify(tc.err)
		if c.Status != http.StatusServiceUnavailable || c.Code != models.ErrorCodeOrchestratorUnreachable ||
			c.RetryAfter != cluster.OrchestratorUnreachableRetryAfterSeconds || c.Message != OrchestratorUnreachableMessage || !c.Log {
			t.Fatalf("%s: classification = %+v, want a logged 503 orchestrator_unreachable with Retry-After %d", tc.name, c, cluster.OrchestratorUnreachableRetryAfterSeconds)
		}
		rec := httptest.NewRecorder()
		WriteStoreAwareError(nil, rec, tc.err)
		var body models.ErrorResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeOrchestratorUnreachable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s: WriteStoreAwareError = %d %+v Retry-After %q", tc.name, rec.Code, body, rec.Header().Get("Retry-After"))
		}
	}
	if c := Classify(refused); c.Code != "" || c.RetryAfter != cluster.LeaderChangeRetryAfterSeconds {
		t.Fatalf("a plain peer failure = %+v, want its own answer", c)
	}

	// An unexpose in a cut, as service.UnexposePort wraps it: the cut's
	// status, code and Retry-After, and the fact the answer outside a cut
	// gives, that the port is still exposed.
	unexpose := fmt.Errorf("%w: %w", service.ErrPortRecordUnavailable,
		fmt.Errorf("cluster: remove exposed port: %w", fmt.Errorf("%w: %w", cluster.ErrOrchestratorUnreachable, refused)))
	c := Classify(unexpose)
	if c.Status != http.StatusServiceUnavailable || c.Code != models.ErrorCodeOrchestratorUnreachable ||
		c.RetryAfter != cluster.OrchestratorUnreachableRetryAfterSeconds || !strings.Contains(c.Message, "the port is still exposed") ||
		!strings.Contains(c.Message, "control cell") {
		t.Fatalf("an unexpose in a cut = %+v, want 503 orchestrator_unreachable saying the port is still exposed", c)
	}
	rec := httptest.NewRecorder()
	WriteStoreAwareError(nil, rec, unexpose)
	var body models.ErrorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeOrchestratorUnreachable || body.Error != c.Message {
		t.Fatalf("an unexpose in a cut, written = %d %+v", rec.Code, body)
	}
	// Outside a cut the port's own answer stays.
	if c := Classify(fmt.Errorf("%w: cluster: remove exposed port: no leader", service.ErrPortRecordUnavailable)); c.Code != "" ||
		c.Message != service.ErrPortRecordUnavailable.Error() {
		t.Fatalf("an unexpose with no leader = %+v, want the port's own answer", c)
	}
}

// A network policy the node's firewall can't enforce reaches the client as
// 501 with its stable code and the service's message, which names the
// refused field and the flag that fixes the node.
func TestWriteStoreAwareErrorNetworkPolicyUnenforced(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteStoreAwareError(nil, rec, fmt.Errorf("network_block_all refused, see SB_ENABLE_NETWORK_RULES: %w",
		errors.Join(service.ErrNetworkPolicyUnenforced, models.ErrRuntimeNotImplemented)))
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status %d, want 501", rec.Code)
	}
	var body models.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != models.ErrorCodeNetworkPolicyUnenforced || !strings.Contains(body.Error, "SB_ENABLE_NETWORK_RULES") {
		t.Fatalf("body %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") != "" {
		t.Fatal("retrying cannot help: no Retry-After")
	}
}

// A mount tool missing on the node reaches the client as 501 with its code
// and the message naming the tool, without Retry-After (installing a program
// is not something a retry waits out), and is logged for the operator.
func TestWriteStoreAwareErrorMountToolUnavailable(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteStoreAwareError(nil, rec, fmt.Errorf("create sandbox: %w", missingMountS3))
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status %d, want 501", rec.Code)
	}
	var body models.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != models.ErrorCodeMountToolUnavailable || !strings.Contains(body.Error, `"mount-s3": executable file not found`) {
		t.Fatalf("body %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") != "" {
		t.Fatal("retrying cannot help: no Retry-After")
	}
	if c := Classify(missingMountS3); !c.Log {
		t.Fatal("the missing tool must reach the node's log")
	}
}

// The refusal names the key the client sent, and says nothing else.
func TestClassifyIdempotencyKeyReusedMessage(t *testing.T) {
	cases := map[string]struct {
		err  error
		want string
	}{
		"named":   {&models.IdempotencyKeyReusedError{Key: "job-42"}, `Idempotency-Key "job-42" was already used with a different request`},
		"unnamed": {models.ErrIdempotencyKeyReused, "Idempotency-Key was already used with a different request"},
		"long":    {&models.IdempotencyKeyReusedError{Key: strings.Repeat("k", 300)}, `Idempotency-Key "` + strings.Repeat("k", 300)[:200-len(`Idempotency-Key "`)]},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := Classify(fmt.Errorf("create: %w", tc.err)).Message; got != tc.want {
				t.Fatalf("message = %q, want %q", got, tc.want)
			}
		})
	}
}

// fwdErr stands in for a server's refusal of a forwarded call
// (cluster.statusError).
type fwdErr struct{ status int }

func (e fwdErr) Error() string        { return "cluster control-plane request failed" }
func (e fwdErr) ForwardedStatus() int { return e.status }

// A server's refusal of a call this node forwarded keeps its status.
func TestClassifyForwardedRefusal(t *testing.T) {
	if c := Classify(fmt.Errorf("join token: %w", fwdErr{412})); c.Status != http.StatusPreconditionFailed {
		t.Fatalf("a forwarded 412 = %d", c.Status)
	}
	if c := Classify(fwdErr{0}); c.Status != http.StatusBadRequest || c.Kind != ErrKindUnclassified {
		t.Fatalf("a forwarded error with no request status = %+v", c)
	}
}

// longReason is a refusal whose fix sits at its end, n bytes long, as the
// product's own refusals put the reason and the fix last.
func longReason(n int) string {
	const fix = " use failover.policy=none"
	return strings.Repeat("r", n-len(fix)) + fix
}

// A refusal this server wrote whole reaches the caller whole, up to 1 KiB,
// fix included; past 1 KiB it is cut there, on a character boundary. Before,
// each was cut at 200 bytes, which lost the fix.
func TestClassifySendsProductRefusalsWhole(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(msg string) error
	}{
		{"create policy", func(m string) error { return &models.CreatePolicyError{Rule: "images", Detail: m} }},
		{"confidential unavailable", func(m string) error { return fmt.Errorf("%w: %s", models.ErrConfidentialUnavailable, m) }},
		{"confidential invalid", func(m string) error { return fmt.Errorf("%w: %s", models.ErrInvalidConfidential, m) }},
		{"warm pool invalid", func(m string) error { return fmt.Errorf("%w: %s", models.ErrWarmPoolInvalid, m) }},
		{"identity role denied", func(m string) error { return fmt.Errorf("%w: %s", service.ErrIdentityRoleDenied, m) }},
		{"identity next key too new", func(m string) error { return fmt.Errorf("%w: %s", cloudidentity.ErrNextKeyNotReady, m) }},
		{"team quota exceeded", func(m string) error { return fmt.Errorf("%w: %s", models.ErrTeamQuotaExceeded, m) }},
		{"cell sandbox limit", func(m string) error { return fmt.Errorf("%w: %s", models.ErrCellSandboxLimit, m) }},
		{"trial recreate", func(m string) error { return fmt.Errorf("%w: %s", models.ErrTrialRecreateUnavailable, m) }},
		{"placement unsatisfiable", func(m string) error { return fmt.Errorf("%w: %s", models.ErrPlacementUnsatisfiable, m) }},
		{"container command unsupported", func(m string) error { return fmt.Errorf("%w: %s", models.ErrContainerCommandUnsupported, m) }},
		{"default runtime too weak", func(m string) error { return fmt.Errorf("%w: %s", models.ErrDefaultRuntimeTooWeak, m) }},
		{"recreate unfenceable", func(m string) error { return fmt.Errorf("%w: %s", service.ErrRecreateUnfenceable, m) }},
		{"mount uses the node's credentials", func(m string) error { return fmt.Errorf("mount 0: %w: %s", models.ErrMountNodeCredentials, m) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			whole := tc.wrap(longReason(600))
			if got := Classify(fmt.Errorf("create: %w", whole)).Message; got != "create: "+whole.Error() {
				t.Fatalf("a %d-byte refusal came back as %d bytes: %q", len(whole.Error())+8, len(got), got)
			}
			// 2 KiB, with a 2-byte character across the 1 KiB mark.
			big := tc.wrap(strings.Repeat("é", 1<<10))
			got := Classify(big).Message
			if len(got) > 1<<10 || len(got) < 1<<10-1 || !utf8.ValidString(got) || !strings.HasPrefix(big.Error(), got) {
				t.Fatalf("a %d-byte refusal came back as %d bytes (valid UTF-8 %v)", len(big.Error()), len(got), utf8.ValidString(got))
			}
		})
	}
}

// Errors that can carry text this server did not write (a registry's
// answer, a lower layer's or another node's error) keep the 200-byte cut,
// the catch-all first among them.
func TestClassifyKeepsTheCutOnWrappedErrors(t *testing.T) {
	long := strings.Repeat("x", 300)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"unclassified", errors.New(long)},
		{"image pull", fmt.Errorf("%w: %s", models.ErrImagePullUnavailable, long)},
		{"image digest", fmt.Errorf("%w: %s", service.ErrImageDigest, long)},
		{"identity invalid", fmt.Errorf("%w: %s", service.ErrIdentityInvalid, long)},
		{"identity unavailable", fmt.Errorf("%w: %s", service.ErrIdentityUnavailable, long)},
		{"team quota unavailable", fmt.Errorf("%w: %s", service.ErrTeamQuotaUnavailable, long)},
		{"capacity", fmt.Errorf("%w: %s", cluster.ErrCapacityExceeded, long)},
		{"root helper lacks a call", fmt.Errorf("%w: %s", rootclient.ErrUnsupported, long)},
		{"forwarded refusal", fmt.Errorf("%s: %w", long, fwdErr{412})},
	} {
		if got := Classify(tc.err).Message; len(got) != 200 {
			t.Errorf("%s: %d bytes, want the 200-byte cut", tc.name, len(got))
		}
	}
}

// The cut never splits a UTF-8 character: a split one reaches a JSON client
// as U+FFFD. It looks back at most 3 bytes, so text that is not UTF-8 there
// still gets cut.
func TestCutKeepsUTF8(t *testing.T) {
	for _, tc := range []struct {
		name    string
		message string
		max     int
		want    int
	}{
		{"2-byte character across the cut", strings.Repeat("a", 199) + "é" + strings.Repeat("a", 50), 200, 199},
		{"3-byte character across the cut", strings.Repeat("a", 198) + "€" + strings.Repeat("a", 50), 200, 198},
		{"4-byte character across the cut", strings.Repeat("a", 197) + "😀" + strings.Repeat("a", 50), 200, 197},
		{"a character that ends at the cut", strings.Repeat("a", 198) + "é" + strings.Repeat("a", 50), 200, 200},
		{"4-byte character across 1 KiB", strings.Repeat("a", 1<<10-2) + "😀" + "tail", 1 << 10, 1<<10 - 2},
		{"not UTF-8 at the cut", strings.Repeat("a", 190) + strings.Repeat("\x80", 60), 200, 196},
	} {
		got := cutAtRune(tc.message, tc.max)
		if len(got) != tc.want || !strings.HasPrefix(tc.message, got) {
			t.Errorf("%s: kept %d bytes, want %d", tc.name, len(got), tc.want)
		}
		if utf8.ValidString(tc.message[:tc.want]) && !utf8.ValidString(got) {
			t.Errorf("%s: the cut is not valid UTF-8", tc.name)
		}
	}
	msg := strings.Repeat("a", 199) + "é" + strings.Repeat("a", 50)
	for name, got := range map[string]string{
		"truncate":           truncate(msg),
		"TruncateMessage":    TruncateMessage(msg),
		"unclassified error": Classify(errors.New(msg)).Message,
	} {
		if !utf8.ValidString(got) || len(got) != 199 {
			t.Errorf("%s = %d bytes, valid UTF-8 %v; want the 199 before the é", name, len(got), utf8.ValidString(got))
		}
	}
	if got := refusalMessage("short"); got != "short" {
		t.Errorf("refusalMessage cut a short message: %q", got)
	}
}

// The refusals still on the catch-all lead with their reason and fix, so
// the 200 bytes it keeps hold them, behind the service's own prefix.
func TestCatchAllRefusalsKeepTheirFix(t *testing.T) {
	floor := models.Lifecycle{Serverless: true, StopIfIdleFor: 59*time.Second + 999*time.Millisecond}.ValidateWithBypassFloor(30*time.Second, 30*time.Second)
	inClear := (&models.MountSpec{Type: models.MountTypeS3, Source: "b", Target: "/d",
		Options: map[string]string{"extra_args": "a b c d e f g h i j k https://u:p@host/x"}}).ValidateSecretsPlacement()
	for _, tc := range []struct {
		name  string
		err   error
		wants []string
	}{
		{"stop_if_idle_for below the bypass floor", fmt.Errorf("invalid lifecycle: %w", floor),
			[]string{"below the 1m30s floor", "raise it", "SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED", "SB_L4_WAKE_DIRECT_BYPASS_ENABLED"}},
		{"a credential in the clear", fmt.Errorf("mount 0: %w", inClear),
			[]string{`options "extra_args" word 12 holds a URL`, "put it in credentials", "other processes can read them"}},
	} {
		c := Classify(tc.err)
		if c.Kind != ErrKindUnclassified {
			t.Fatalf("%s: %+v, want the catch-all", tc.name, c)
		}
		for _, w := range tc.wants {
			if !strings.Contains(c.Message, w) {
				t.Errorf("%s: %q lacks %q", tc.name, c.Message, w)
			}
		}
	}
}

// The real refusals reach the client whole through every writer: the
// recreate refusal with its code, the rclone one, and the start on a node
// with another KMS key, with the sealed env key's code.
func TestWriteStoreAwareErrorSendsRefusalsWhole(t *testing.T) {
	recreate := fmt.Errorf("%w: %s", service.ErrRecreateUnfenceable, longReason(364))
	rclone := (&models.MountSpec{Type: models.MountTypeRclone, Source: "r:b", Target: "/d",
		Credentials: map[string]string{"rclone_conf": "[r]\ntype = s3\nenv_auth = true\n"}}).ValidateToolOptions()
	// As the Firecracker driver words it: the sandbox's own key and issuer,
	// never the node's (internal/runtime/firecracker
	// TestConfidentialRefusalsNameNoNodeKey).
	kms := fmt.Errorf("firecracker runtime: start sb-1: %w: its disk key is wrapped by KMS key %s for issuer %s, and this node uses another KMS key or issuer: "+
		"start it where SB_CONFIDENTIAL_KMS_KEY_ARN and SB_IDENTITY_ISSUER_URL are the create's", models.ErrConfidentialUnavailable,
		"arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", "https://issuer.example.com/aerolvm")
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
		fix    string
	}{
		{"recreate", recreate, http.StatusBadRequest, models.ErrorCodeFailoverRecreateUnavailable, "use failover.policy=none"},
		{"rclone node credentials", fmt.Errorf("mount 0: %w", rclone), http.StatusBadRequest, "", "SB_MOUNTS_ALLOW_NODE_CREDENTIALS"},
		{"kms key at start", kms, http.StatusConflict, models.ErrorCodeConfidentialUnavailable, "SB_IDENTITY_ISSUER_URL are the create's"},
	} {
		if !strings.Contains(tc.err.Error(), tc.fix) || len(tc.err.Error()) <= 200 {
			t.Fatalf("%s: the case is not a long refusal with its fix: %v", tc.name, tc.err)
		}
		rec := httptest.NewRecorder()
		WriteStoreAwareError(nil, rec, tc.err)
		var body models.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.status || body.Code != tc.code || body.Error != tc.err.Error() {
			t.Errorf("%s: %d %q %q; want %d %q and the whole text", tc.name, rec.Code, body.Code, body.Error, tc.status, tc.code)
		}
	}
}

// A KMS node's refusal of a confidential create with no AWS role ends with
// models.ConfidentialNeedsAWSRole, past byte 200. `aerolvm k8s verify` and
// the agent tools' role hint (internal/agenttools) look for that phrase, so
// the refusal goes out whole: a 200-byte cut would drop it.
func TestClassifyConfidentialRefusalKeepsTheRolePhrase(t *testing.T) {
	refusal := models.RefuseConfidentialCreate(&models.CreateSandboxRequest{}, true)
	if refusal == nil || len(refusal.Error()) <= 200 || !strings.HasSuffix(refusal.Error(), models.ConfidentialNeedsAWSRole) {
		t.Fatalf("not the long refusal that ends with the role phrase: %v", refusal)
	}
	err := fmt.Errorf("create sandbox: %w", refusal)
	c := Classify(err)
	if c.Status != http.StatusConflict || c.Code != models.ErrorCodeConfidentialRefused {
		t.Fatalf("status %d code %q, want 409 %q", c.Status, c.Code, models.ErrorCodeConfidentialRefused)
	}
	if c.Message != err.Error() || !strings.HasSuffix(c.Message, models.ConfidentialNeedsAWSRole) {
		t.Fatalf("message (%d of %d bytes) = %q, want it whole, ending with %q", len(c.Message), len(err.Error()), c.Message, models.ConfidentialNeedsAWSRole)
	}
	t.Logf("the refusal is %d bytes; the phrase starts at byte %d", len(refusal.Error()), len(refusal.Error())-len(models.ConfidentialNeedsAWSRole))
}

// The exact edges of both caps: a message of the cap or less comes back
// as it is (cutAtRune never reads past its end), one byte more is cut to
// the cap. Before cutAtRune checked the length itself, a `>=` in truncate
// or refusalMessage would have read message[200] of a 200-byte message.
func TestCutEdges(t *testing.T) {
	for _, tc := range []struct {
		name string
		cut  func(string) string
		n    int
		want int
	}{
		{"truncate 199", truncate, 199, 199},
		{"truncate 200", truncate, 200, 200},
		{"truncate 201", truncate, 201, 200},
		{"refusalMessage 1023", refusalMessage, 1023, 1023},
		{"refusalMessage 1024", refusalMessage, 1024, 1024},
		{"refusalMessage 1025", refusalMessage, 1025, 1024},
		{"cutAtRune at its max", func(s string) string { return cutAtRune(s, 200) }, 200, 200},
		{"cutAtRune under its max", func(s string) string { return cutAtRune(s, 200) }, 7, 7},
	} {
		msg := strings.Repeat("m", tc.n)
		if got := tc.cut(msg); got != msg[:tc.want] {
			t.Errorf("%s: %d bytes, want %d", tc.name, len(got), tc.want)
		}
	}
	// Through Classify: the catch-all at 200 and 201, a product refusal at
	// 1024 and 1025 bytes.
	for n, want := range map[int]int{200: 200, 201: 200} {
		if got := Classify(errors.New(strings.Repeat("u", n))).Message; len(got) != want {
			t.Errorf("unclassified %d bytes: sent %d, want %d", n, len(got), want)
		}
	}
	prefix := models.ErrPlacementUnsatisfiable.Error() + ": "
	for n, want := range map[int]int{1024: 1024, 1025: 1024} {
		err := fmt.Errorf("%w: %s", models.ErrPlacementUnsatisfiable, strings.Repeat("p", n-len(prefix)))
		if got := Classify(err).Message; len(err.Error()) != n || len(got) != want {
			t.Errorf("placement refusal of %d bytes: sent %d, want %d", len(err.Error()), len(got), want)
		}
	}
}

// A write forwarded to the leader (an API token, an egress profile, an
// identity setting, a team quota, a warm pool) that failed in its call
// between nodes answers with its store's own 503 and Retry-After, above the
// peer-call cases. Egress profiles, identity and team quotas put the
// error's text in that answer. The text is cluster.DoPeer's, so it names no
// IP or port, for a refused dial, a peer that dropped the call, a call that
// ran out of time, and an answer whose body broke off or ran out of time
// partway (DoPeer's body). The errors come from real calls to loopback
// peers, wrapped as the cluster client and each service wrap them.
func TestLeaderForwardedWritesNameNoAddress(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedURL := "http://" + closed.Addr().String() + "/internal/apply"
	_ = closed.Close()
	dropped := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer dropped.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)
	call := func(client *http.Client, url string) error {
		req, err := http.NewRequest(http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cluster.DoPeer(client, req)
		return err
	}
	peers := peerReplyBodyFailures(t)
	address := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|:\d{2,5}\b`)
	for name, peerErr := range map[string]error{
		"refused":      call(&http.Client{}, refusedURL),
		"dropped":      call(&http.Client{}, dropped.URL+"/internal/apply"),
		"timeout":      call(&http.Client{Timeout: 100 * time.Millisecond}, slow.URL+"/internal/apply"),
		"body cut":     peers.read(&http.Client{}, peers.cut),
		"body timeout": peers.read(&http.Client{Timeout: 100 * time.Millisecond}, peers.stalled),
	} {
		if !errors.Is(peerErr, cluster.ErrPeerUnavailable) && !errors.Is(peerErr, cluster.ErrPeerReplyLost) {
			t.Fatalf("%s: DoPeer = %v, want a peer-call error", name, peerErr)
		}
		for what, wrap := range map[string]error{
			"API token":      service.ErrAPITokensUnavailable,
			"egress profile": service.ErrEgressProfileUnavailable,
			"identity":       service.ErrIdentityUnavailable,
			"team quota":     service.ErrTeamQuotaUnavailable,
			"warm pool":      service.ErrWarmPoolsUnavailable,
		} {
			err := fmt.Errorf("%w: %v", wrap, fmt.Errorf("cluster: %s write: %w", what, peerErr))
			cl := Classify(err)
			if cl.Status != http.StatusServiceUnavailable || cl.RetryAfter == 0 {
				t.Fatalf("%s %s write: answer %d (Retry-After %d), want its store's 503", name, what, cl.Status, cl.RetryAfter)
			}
			if address.MatchString(cl.Message) {
				t.Fatalf("%s %s write: answer %q names an address", name, what, cl.Message)
			}
		}
	}
}

// peerBodyPeers are loopback peers that answer 200 and then fail in the
// body: cut cuts it off, stalled stops sending, long sends 16 KiB (read it
// through resetting, whose connection resets after 1 KiB).
type peerBodyPeers struct {
	t                  *testing.T
	cut, stalled, long string
	resetting          *http.Client
}

// peerReplyBodyFailures starts the peerBodyPeers.
func peerReplyBodyFailures(t *testing.T) peerBodyPeers {
	t.Helper()
	cutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"sb-1",`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(cutSrv.Close)
	release := make(chan struct{})
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"sb-1",`)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(stalledSrv.Close)
	t.Cleanup(func() { close(release) }) // before Close, which waits for the handler
	longSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 16<<10))
	}))
	t.Cleanup(longSrv.Close)
	resetting := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &resetAfterConn{Conn: conn, left: 1024}, nil
	}}}
	return peerBodyPeers{t: t, cut: cutSrv.URL, stalled: stalledSrv.URL, long: longSrv.URL, resetting: resetting}
}

// read calls url through cluster.DoPeer and returns the error of reading
// the whole body.
func (p peerBodyPeers) read(client *http.Client, url string) error {
	return p.readWith(context.Background(), client, url, nil)
}

// readWith is read with the caller's ctx; afterHeaders, when set, runs once
// the headers came (a caller that cancels mid-answer).
func (p peerBodyPeers) readWith(ctx context.Context, client *http.Client, url string, afterHeaders func()) error {
	p.t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/internal/apply", nil)
	if err != nil {
		p.t.Fatal(err)
	}
	resp, err := cluster.DoPeer(client, req)
	if err != nil {
		p.t.Fatalf("DoPeer = %v; the headers came", err)
	}
	defer resp.Body.Close()
	if afterHeaders != nil {
		afterHeaders()
	}
	_, err = io.ReadAll(resp.Body)
	return err
}

// resetAfterConn fails a read with the error a reset gives, after left
// bytes: net/http's read error, which names both ends of the connection.
type resetAfterConn struct {
	net.Conn
	left int
}

func (c *resetAfterConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		return 0, &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	}
	if len(b) > c.left {
		b = b[:c.left]
	}
	n, err := c.Conn.Read(b)
	c.left -= n
	return n, err
}

// An answer whose body broke off partway (cut, reset) is a reply lost like
// one lost before its headers: a 502, a 504 when the client's timeout ran
// out, never the 503 an SDK sends a create again on, and fixed words. It
// used to be the read error's text, which names both ends of the
// connection, through the catch-all's 400. A caller that cancels, or whose
// own deadline ends, while the body is read gets the answer it got before
// DoPeer wrapped the body (the catch-all's 400 with the context's words,
// which name no address): a client that went away is not a failed call
// between nodes, and must not add a 502 to the 5xx rate.
func TestClassifyPeerReplyBodyFailures(t *testing.T) {
	peers := peerReplyBodyFailures(t)
	callerCancel := func() error {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		return peers.readWith(ctx, &http.Client{}, peers.stalled, cancel)
	}
	callerDeadline := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		return peers.readWith(ctx, &http.Client{}, peers.stalled, nil)
	}
	wrap := func(err error) error { return fmt.Errorf("cluster: decode authoritative placement read: %w", err) }
	for _, tc := range []struct {
		name   string
		err    error
		status int
		// asBefore is the error whose answer this one keeps: the
		// caller's own, as net/http hands it back.
		asBefore error
	}{
		{name: "cut", err: peers.read(&http.Client{}, peers.cut), status: http.StatusBadGateway},
		{name: "peer reset", err: peers.read(peers.resetting, peers.long), status: http.StatusBadGateway},
		{name: "client timeout", err: peers.read(&http.Client{Timeout: 100 * time.Millisecond}, peers.stalled), status: http.StatusGatewayTimeout},
		{name: "caller cancel", err: callerCancel(), status: http.StatusBadRequest, asBefore: context.Canceled},
		{name: "caller deadline", err: callerDeadline(), status: http.StatusBadRequest, asBefore: context.DeadlineExceeded},
	} {
		c := Classify(wrap(tc.err))
		if strings.Contains(c.Message, "127.0.0.1") {
			t.Fatalf("%s: message names an address: %q", tc.name, c.Message)
		}
		if tc.asBefore != nil {
			if before := Classify(wrap(tc.asBefore)); c != before || c.Status != tc.status {
				t.Fatalf("%s: classification = %+v, want %+v, the caller's own error's answer", tc.name, c, before)
			}
			continue
		}
		if c.Status != tc.status || c.RetryAfter != 0 || c.Kind == ErrKindUnclassified || !c.Log {
			t.Fatalf("%s: classification = %+v, want a logged %d with no Retry-After", tc.name, c, tc.status)
		}
		if strings.Contains(c.Message, "EOF") || strings.Contains(c.Message, "reset") {
			t.Fatalf("%s: message leaks the read error: %q", tc.name, c.Message)
		}
	}
}

// A recreate-policy create whose own context ended while it waited for an
// ownership read gets the answer the v1 create handler gives a create's own
// end, on every surface, with no log line: it used to fall to the
// catch-all's 400 and its WARN "unclassified" line (review of #2361, P3-B).
// Only the sentinel moves it: a bare context error keeps the catch-all's
// answer (TestClassifyPeerReplyBodyFailures relies on that).
func TestClassifyCreateEndedBeforeOwnershipRead(t *testing.T) {
	for _, tc := range []struct {
		cause   error
		status  int
		message string
	}{
		{context.Canceled, http.StatusServiceUnavailable, "sandbox create cancelled"},
		{context.DeadlineExceeded, http.StatusGatewayTimeout, "sandbox create exceeded timeout"},
	} {
		err := fmt.Errorf("start a failover.policy=recreate sandbox: %w: %w", service.ErrCreateEndedBeforeOwnershipRead, tc.cause)
		c := Classify(fmt.Errorf("create sb-1: %w", err))
		if c.Status != tc.status || c.Message != tc.message || c.Log || c.RetryAfter != 0 || c.Kind == ErrKindUnclassified {
			t.Fatalf("%v: classification = %+v, want an unlogged %d %q", tc.cause, c, tc.status, tc.message)
		}
		if bare := Classify(fmt.Errorf("create sb-1: %w", tc.cause)); bare.Kind != ErrKindUnclassified || bare.Status != http.StatusBadRequest {
			t.Fatalf("%v without the sentinel: classification = %+v, want the catch-all's", tc.cause, bare)
		}
	}
}

// The warm-pool, identity and custom-domain refusals the other tables do
// not reach keep their status and words.
func TestClassifyMoreRefusals(t *testing.T) {
	for _, tc := range []struct {
		err        error
		status     int
		retryAfter int
		message    string
	}{
		{service.ErrWarmPoolNotFound, http.StatusNotFound, 0, "warm pool not found"},
		{fmt.Errorf("pool: %w", service.ErrWarmPoolLimit), http.StatusConflict, 0, service.ErrWarmPoolLimit.Error()},
		{fmt.Errorf("rotate: %w", cloudidentity.ErrNextKeyNotReady), http.StatusConflict, 0, "rotate: " + cloudidentity.ErrNextKeyNotReady.Error()},
		{service.ErrIdentityRoleNotFound, http.StatusNotFound, 0, "identity role tag not found"},
		{fmt.Errorf("rotate: %w", service.ErrIdentityAtGateways), http.StatusForbidden, 0, service.ErrIdentityAtGateways.Error()},
		{models.ErrCustomDomainProofUnavailable, http.StatusServiceUnavailable, customDomainProofRetryAfterSeconds, models.ErrCustomDomainProofUnavailable.Error()},
	} {
		c := Classify(tc.err)
		if c.Status != tc.status || c.RetryAfter != tc.retryAfter || c.Message != tc.message {
			t.Fatalf("Classify(%v) = %+v, want %d (Retry-After %d) %q", tc.err, c, tc.status, tc.retryAfter, tc.message)
		}
	}
}

// A host kind the root helper does not start: the caller's 503 keeps the
// fix, the helper's restart, though the API cuts the text at 200 bytes and
// a create path puts its own words first. Every kind, a long version.
func TestClassifyHostKindTheHelperDoesNotStartKeepsTheFix(t *testing.T) {
	for _, kind := range []rootdpb.HostKind{rootdpb.HostKind_HOST_KIND_WASM_WORKER, rootdpb.HostKind_HOST_KIND_WASM_RESIDENT,
		rootdpb.HostKind_HOST_KIND_WORKERD, rootdpb.HostKind_HOST_KIND_FIRECRACKER} {
		ue := &rootclient.UnsupportedError{Feature: rootdpb.FeatureSpawnHost, HostKind: rootdpb.HostKindName(kind),
			Helper: rootclient.Info{HelperVersion: "v0.10.12-rc.3", API: rootdpb.APIVersion}}
		for _, err := range []error{ue, fmt.Errorf("start resident host: %w", ue), fmt.Errorf("wasm worker not started: start worker sb-0123456789abcdef: %w", ue)} {
			c := Classify(err)
			if c.Status != http.StatusServiceUnavailable || !strings.Contains(c.Message, "systemctl restart aerolvm-rootd") {
				t.Errorf("%v → %d %q: want 503 with the restart", err, c.Status, c.Message)
			}
		}
		if n := len(ue.Error()); n > 200 {
			t.Errorf("%s: the text alone is %d bytes, past the API's 200", rootdpb.HostKindName(kind), n)
		}
	}
}

// ErrNotCaughtUp answers a restarted node and a leader whose round before
// an attestation did not finish, so the client's message names neither
// cause alone.
func TestClassifyNotCaughtUpNamesNoSingleCause(t *testing.T) {
	c := Classify(fmt.Errorf("storage retirement: %w", cluster.ErrNotCaughtUp))
	if c.Status != http.StatusServiceUnavailable || !strings.Contains(c.Message, "catching up with the cluster's records") || strings.Contains(c.Message, "restart") {
		t.Fatalf("status %d, message %q", c.Status, c.Message)
	}
}
