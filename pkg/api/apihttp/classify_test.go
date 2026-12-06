package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"google.golang.org/grpc/codes"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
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
		{"cluster finalization", service.ErrClusterFinalizationUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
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
		// A confidential create no node can take: 409 with its code and no
		// Retry-After, as a placement rule; a malformed one is a 400 it
		// names, not an unclassified one.
		{"confidential unavailable", models.ConfidentialUnavailableError("sealed", true), http.StatusConflict, 0, models.ErrorCodeConfidentialUnavailable, ErrKindOther},
		// A start on a node whose env key is not the box's (the driver's
		// checkSealedEnv, under the service's start): the same 409.
		{"a start on a node with another env key", fmt.Errorf("firecracker runtime: start sb-1: %w",
			fmt.Errorf("%w: the sealed env is sealed to env key a, and this node's is b", models.ErrConfidentialUnavailable)),
			http.StatusConflict, 0, models.ErrorCodeConfidentialUnavailable, ErrKindOther},
		{"confidential invalid", fmt.Errorf("%w: bad", models.ErrInvalidConfidential), http.StatusBadRequest, 0, "", ErrKindOther},
		{"control plane without confidential placement", cluster.ErrConfidentialPlacementUnsupported, http.StatusServiceUnavailable, 0, "", ErrKindOther},
		{"capacity", cluster.ErrCapacityExceeded, http.StatusServiceUnavailable, cluster.CapacityRetryAfterSeconds, "", ErrKindOther},
		// A placement rule no node satisfies: 409 with its code and no
		// Retry-After (waiting gives no node a label); malformed is a 400.
		{"placement unsatisfiable", models.PlacementUnsatisfiableError(map[string]string{"zone": "z1"}), http.StatusConflict, 0, models.ErrorCodePlacementUnsatisfiable, ErrKindOther},
		{"placement invalid", fmt.Errorf("%w: bad", models.ErrInvalidPlacement), http.StatusBadRequest, 0, "", ErrKindUnclassified},
		{"control plane without placement rules", cluster.ErrPlacementRulesUnsupported, http.StatusServiceUnavailable, 0, "", ErrKindOther},
		// A no-runtime create bound to one node whose default is weaker: 409
		// with its code and no Retry-After; an older control plane is a 503.
		{"default runtime too weak", models.DefaultRuntimeTooWeakError("w1", models.RuntimeDocker, models.RuntimeGvisor), http.StatusConflict, 0, models.ErrorCodeDefaultRuntimeTooWeak, ErrKindOther},
		{"control plane without the default-runtime floor", cluster.ErrDefaultRuntimePlacementUnsupported, http.StatusServiceUnavailable, 0, "", ErrKindOther},
		// Team quotas: 429 with its code and no Retry-After (only a delete or
		// a raised quota frees room); a missing quota is 404; an unreachable
		// quota store is a retryable 503.
		{"team quota exceeded", models.CheckTeamQuota("risk", models.TeamQuotaRequest{MaxSandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}, models.TeamQuotaUsage{Sandboxes: 1}), http.StatusTooManyRequests, 0, models.ErrorCodeTeamQuotaExceeded, ErrKindOther},
		{"team quota not found", models.ErrTeamQuotaNotFound, http.StatusNotFound, 0, "", ErrKindOther},
		{"team quota unavailable", service.ErrTeamQuotaUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
		{"backpressure", cluster.ErrCreateBackpressure, http.StatusTooManyRequests, cluster.CreateBackpressureRetryAfterSeconds, "", ErrKindOther},
		{"not leader", cluster.ErrNotLeader, http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"no leader", fmt.Errorf("storage retirement: %w", cluster.ErrNoLeader), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"leader gone mid-forward", fmt.Errorf("%w: leader-forward apply: dial tcp 10.42.1.198:7002: connect: connection refused", cluster.ErrNotLeader), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		// A new leader whose gossip view does not list the forwarder yet:
		// retryable like an election, never the unclassified 400.
		{"leader does not see this node yet", fmt.Errorf("%w: leader-forward apply: %s", cluster.ErrMembershipPending, cluster.PeerNotInMembershipMessage), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
		{"placement view catching up", fmt.Errorf("destroy: %w", cluster.ErrNotCaughtUp), http.StatusServiceUnavailable, cluster.CatchUpRetryAfterSeconds, "", ErrKindOther},
		{"ownership fenced", fmt.Errorf("start: %w", service.ErrOwnershipFenced), http.StatusServiceUnavailable, cluster.LeaderChangeRetryAfterSeconds, "", ErrKindOther},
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
		{"token store unavailable", service.ErrAPITokensUnavailable, http.StatusServiceUnavailable, 5, "", ErrKindOther},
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

// An image-pull 503 is logged as the catch-all 400 it replaced was: the
// image-pull-storm runbook greps the worker's log for the failing image and
// registry (issue #1343: on the first build with the 503 the log had none).
func TestClassifyImagePullUnavailableIsLogged(t *testing.T) {
	err := fmt.Errorf("%w: failed to resolve reference %q: 429 Too Many Requests", models.ErrImagePullUnavailable, "r.example/a:1")
	if c := Classify(err); !c.Log || c.LogLevel != slog.LevelWarn {
		t.Fatalf("Classify(%v) logs=%v at %v, want a warning", err, c.Log, c.LogLevel)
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
