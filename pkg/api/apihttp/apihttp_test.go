package apihttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestWriteJSON(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteJSON(rr, http.StatusOK, map[string]any{"status": "ok"})
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		t.Errorf("Content-Type = %q, want application/json", rr.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body unmarshal: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("body[status] = %v, want ok", body["status"])
	}
}

func TestWriteError(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteError(rr, http.StatusBadRequest, "something went wrong")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
	var body models.ErrorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("body unmarshal: %v", err)
	}
	if body.Error != "something went wrong" {
		t.Errorf("body.Error = %q, want %q", body.Error, "something went wrong")
	}
}

func TestReadJSONBodyEnforcesSharedLimit(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", MaxJSONBodyBytes+1)))
	if _, err := ReadJSONBody(rr, req); err == nil {
		t.Fatal("expected oversized JSON body rejection")
	}
}

func TestDecodeJSONLimitUsesEndpointLimit(t *testing.T) {
	const endpointLimit = MaxJSONBodyBytes + 128
	body := `{"value":"` + strings.Repeat("x", MaxJSONBodyBytes) + `"}`
	var decoded struct {
		Value string `json:"value"`
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if err := DecodeJSONLimit(httptest.NewRecorder(), req, &decoded, endpointLimit); err != nil {
		t.Fatalf("DecodeJSONLimit() = %v", err)
	}
	if len(decoded.Value) != MaxJSONBodyBytes {
		t.Fatalf("decoded value length = %d, want %d", len(decoded.Value), MaxJSONBodyBytes)
	}

	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if err := DecodeJSON(httptest.NewRecorder(), req, &decoded); err == nil {
		t.Fatal("DecodeJSON accepted body above shared default")
	}
}

func TestDecodeJSONRejectsTrailingValue(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"value":1}{"value":2}`))
	var dst map[string]int
	if err := DecodeJSON(rr, req, &dst); err == nil {
		t.Fatal("DecodeJSON accepted multiple JSON values")
	}
}

func storeAwareErr(t *testing.T, err error) (int, string) {
	t.Helper()
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, err)
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return rr.Code, body.Error
}

func TestWriteStoreAwareError_NotFound(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrNotFound)
	if code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", code)
	}
}

func TestWriteStoreAwareError_AdmissionDenied(t *testing.T) {
	code, _ := storeAwareErr(t, controlplane.ErrAdmissionDenied)
	if code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}

func TestWriteStoreAwareError_AdmissionUnavailable(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, controlplane.ErrAdmissionUnavailable)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing")
	}
}

func TestWriteStoreAwareError_ContainerEngineNotRegistered(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, models.ErrContainerEngineNotRegistered)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 (host wiring state, not client fault)", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing")
	}
}

func TestWriteStoreAwareError_ManuallyStopped(t *testing.T) {
	code, _ := storeAwareErr(t, service.ErrSandboxManuallyStopped)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_WakeCircuitOpen(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, service.ErrWakeCircuitOpen)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if rr.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q, want 60", rr.Header().Get("Retry-After"))
	}
}

func TestWriteStoreAwareError_ClusterFinalizationUnavailable(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("destroy: %w", service.ErrClusterFinalizationUnavailable))
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if rr.Header().Get("Retry-After") != "5" {
		t.Errorf("Retry-After = %q, want 5", rr.Header().Get("Retry-After"))
	}
}

func TestWriteStoreAwareError_SnapshotNameConflict(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrSnapshotNameConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_TemplateIDConflict(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrTemplateIDConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_TemplateInUse(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrTemplateInUse)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_TemplateNotRebuildable(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrTemplateNotRebuildable)
	if code != http.StatusPreconditionFailed {
		t.Errorf("status = %d, want 412", code)
	}
}

func TestWriteStoreAwareError_CustomDomainNotSupported(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrCustomDomainNotSupported)
	if code != http.StatusPreconditionFailed {
		t.Errorf("status = %d, want 412", code)
	}
}

func TestWriteStoreAwareError_CustomDomainProtocolConflict(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrCustomDomainProtocolConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_CustomDomainPerSandboxCap(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrCustomDomainPerSandboxCap)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_CustomDomainConflict(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrCustomDomainConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_CustomDomainPortMismatch(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrCustomDomainPortMismatch)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_CustomDomainInvalidTargetPort(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrCustomDomainInvalidTargetPort)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
}

func TestWriteStoreAwareError_CustomDomainVerificationFailed(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrCustomDomainVerificationFailed)
	if code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}

// A TXT lookup that got no answer is not a refusal: 503 with Retry-After.
func TestWriteStoreAwareError_CustomDomainProofUnavailable(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("%w: TXT lookup timed out", models.ErrCustomDomainProofUnavailable))
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != "5" {
		t.Errorf("status = %d, Retry-After %q; want 503 and 5", rr.Code, rr.Header().Get("Retry-After"))
	}
}

func TestWriteStoreAwareError_CapacityExceeded(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, capacity.ErrCapacityExceeded)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing for capacity exceeded")
	}
}

func TestWriteStoreAwareError_ClusterCapacityExceeded(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, cluster.ErrCapacityExceeded)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
}

func TestWriteStoreAwareError_CreateBackpressure(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, cluster.ErrCreateBackpressure)
	if rr.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing for backpressure")
	}
}

// No target is retryable: 503 with the capacity Retry-After the create
// path sends, except a node-bound artifact whose node is gone.
func TestWriteStoreAwareError_NoPlacementTarget(t *testing.T) {
	want := strconv.Itoa(cluster.CapacityRetryAfterSeconds)
	for _, tc := range []struct {
		name      string
		err       error
		wantRetry string
	}{
		{"no target", cluster.ErrNoPlacementTarget, want},
		{"not alive, across the forward hop", fmt.Errorf("%w: the chosen worker is not an alive placement target", cluster.ErrNoPlacementTarget), want},
		{"every worker full", cluster.ErrClusterAtCapacity, want},
		{"artifact node gone", cluster.ErrArtifactNodeUnavailable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			WriteStoreAwareError(discardLogger(), rr, tc.err)
			if rr.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503", rr.Code)
			}
			if got := rr.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Errorf("Retry-After = %q, want %q", got, tc.wantRetry)
			}
		})
	}
}

func TestWriteStoreAwareError_InvalidTopology(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, cluster.ErrInvalidTopology)
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing for invalid topology")
	}
}

func TestWriteStoreAwareError_WrappedNotFound(t *testing.T) {
	wrapped := errors.Join(errors.New("outer context"), store.ErrNotFound)
	code, _ := storeAwareErr(t, wrapped)
	if code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for wrapped ErrNotFound", code)
	}
}

func TestWriteStoreAwareError_GenericError(t *testing.T) {
	code, msg := storeAwareErr(t, errors.New("something unexpected"))
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
	if msg != "something unexpected" {
		t.Errorf("error message = %q, want %q", msg, "something unexpected")
	}
}

func TestWriteStoreAwareError_LongMessageTruncated(t *testing.T) {
	longMsg := strings.Repeat("x", 300)
	code, msg := storeAwareErr(t, errors.New(longMsg))
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
	if len(msg) > 200 {
		t.Errorf("message length = %d, want <= 200 (truncated)", len(msg))
	}
}

// Fix 2: ErrSandboxNameConflict must map to 409 Conflict, not fall through to
// the generic 400 Bad Request handler. Clients must be able to distinguish
// "name already taken" from "invalid input".
func TestWriteStoreAwareError_SandboxNameConflict(t *testing.T) {
	code, msg := storeAwareErr(t, store.ErrSandboxNameConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409 Conflict", code)
	}
	if msg == "" {
		t.Error("error body must carry the conflict message")
	}
}

// Wrapped ErrSandboxNameConflict (e.g. via fmt.Errorf("...: %w", ...)) must
// still resolve to 409 so middleware or helper wrappers don't accidentally
// drop the sentinel.
func TestWriteStoreAwareError_WrappedSandboxNameConflict(t *testing.T) {
	wrapped := errors.Join(errors.New("outer"), store.ErrSandboxNameConflict)
	code, _ := storeAwareErr(t, wrapped)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409 for wrapped ErrSandboxNameConflict", code)
	}
}

func TestWriteStoreAwareError_SandboxExists(t *testing.T) {
	code, msg := storeAwareErr(t, models.ErrSandboxExists)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409 Conflict", code)
	}
	if msg == "" {
		t.Error("error body must carry the conflict message")
	}
}

func TestWriteStoreAwareError_PublicTrafficDisabled(t *testing.T) {
	code, _ := storeAwareErr(t, service.ErrPublicTrafficDisabled)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_WasmModuleConflict(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrWasmModuleIDConflict)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_WasmModuleInUse(t *testing.T) {
	code, _ := storeAwareErr(t, store.ErrWasmModuleInUse)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_PlatformVolumesDisabled(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrPlatformVolumesDisabled)
	if code != http.StatusPreconditionFailed {
		t.Errorf("status = %d, want 412", code)
	}
}

func TestWriteStoreAwareError_PlatformVolumesUnsupportedRuntime(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrPlatformVolumesUnsupportedRuntime)
	if code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", code)
	}
}

func TestWriteStoreAwareError_PlatformVolumeQuota(t *testing.T) {
	code, _ := storeAwareErr(t, models.ErrPlatformVolumeQuota)
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409", code)
	}
}

func TestWriteStoreAwareError_ModuleNotFound(t *testing.T) {
	code, _ := storeAwareErr(t, wasmmod.ErrModuleNotFound)
	if code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", code)
	}
}

func TestWriteStoreAwareError_RegistryNotAllowed(t *testing.T) {
	code, _ := storeAwareErr(t, wasmmod.ErrRegistryNotAllowed)
	if code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}

func TestWriteStoreAwareError_RegistryAuth(t *testing.T) {
	code, _ := storeAwareErr(t, wasmmod.ErrRegistryAuth)
	if code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", code)
	}
}

func TestWriteStoreAwareError_ModuleTooLarge(t *testing.T) {
	code, _ := storeAwareErr(t, wasmmod.ErrModuleTooLarge)
	if code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", code)
	}
}

// ER5: an exec body too large for sandboxd to apply the operator's maximum.
func TestWriteStoreAwareError_ExecRequestTooLarge(t *testing.T) {
	code, _ := storeAwareErr(t, fmt.Errorf("wrap: %w", service.ErrExecRequestTooLarge))
	if code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", code)
	}
}

func TestWriteStoreAwareError_ComponentModelUnsupported(t *testing.T) {
	code, _ := storeAwareErr(t, wasmmod.ErrComponentModelUnsupported)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("status = %d, want 422", code)
	}
}

func TestWriteErrorCodeAndRemainingStoreMappings(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteErrorCode(rr, http.StatusConflict, "name_taken", "sandbox name already in use")
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "name_taken") {
		t.Fatalf("WriteErrorCode = %d %s", rr.Code, rr.Body.String())
	}

	cases := []struct {
		err    error
		status int
		header string
	}{
		{service.ErrSecretAuditBusy, http.StatusTooManyRequests, "1"},
		{service.ErrSecretAuditChainBroken, http.StatusServiceUnavailable, ""},
		{store.ErrJSBundleInUse, http.StatusConflict, ""},
	}
	for _, tc := range cases {
		rr := httptest.NewRecorder()
		WriteStoreAwareError(discardLogger(), rr, tc.err)
		if rr.Code != tc.status {
			t.Errorf("%v status = %d, want %d", tc.err, rr.Code, tc.status)
		}
		if tc.header != "" && rr.Header().Get("Retry-After") != tc.header {
			t.Errorf("%v Retry-After = %q", tc.err, rr.Header().Get("Retry-After"))
		}
	}

	var decoded struct{ OK bool }
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"ok":true}`))
	if err := DecodeJSONLimit(httptest.NewRecorder(), req, &decoded, 0); err != nil || !decoded.OK {
		t.Fatalf("DecodeJSONLimit default cap = %v %+v", err, decoded)
	}
}

func TestWriteStoreAwareError_RegistryUnavailable(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, wasmmod.ErrRegistryUnavailable)
	if rr.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rr.Code)
	}
	if rr.Header().Get("Retry-After") != "5" {
		t.Errorf("Retry-After = %q, want 5", rr.Header().Get("Retry-After"))
	}
}

// TestWriteStoreAwareError_EgressGatewayUnavailable: a local gateway failure
// and a cluster with no ready gateway both answer 503 with the same code and
// a Retry-After, not the generic placement 503 (plans/egress-domain-filtering.md
// G7, CEO D20).
func TestWriteStoreAwareError_EgressGatewayUnavailable(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("%w: dial", service.ErrEgressGatewayUnavailable),
		cluster.ErrNoEgressGatewayTarget,
	} {
		rr := httptest.NewRecorder()
		WriteStoreAwareError(discardLogger(), rr, err)
		var body models.ErrorResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &body)
		if rr.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeEgressGatewayUnavailable || rr.Header().Get("Retry-After") == "" {
			t.Fatalf("%v: status=%d code=%q retry=%q", err, rr.Code, body.Code, rr.Header().Get("Retry-After"))
		}
	}
}

func TestWriteStoreAwareError_EgressOperatorConfigInvalid(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("%w: bad yaml", service.ErrEgressOperatorConfigInvalid))
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if rr.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeEgressOperatorConfigInvalid {
		t.Fatalf("status=%d code=%q", rr.Code, body.Code)
	}
}

// TestWriteStoreAwareError_CreatePolicyDenied: the wire body a refused
// create gets carries the code and a message that names the rule.
func TestWriteStoreAwareError_CreatePolicyDenied(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("create: %w", &models.CreatePolicyError{Rule: "limits.max_cpu", Detail: "cpu 8 is above this server's limit of 4"}))
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if rr.Code != http.StatusForbidden || body.Code != models.ErrorCodeCreatePolicyDenied || !strings.Contains(body.Error, `"limits.max_cpu"`) {
		t.Fatalf("status=%d code=%q error=%q", rr.Code, body.Code, body.Error)
	}
}

// TestWriteStoreAwareError_NodeGuardNotReady: a create refused because the
// node guard is not installed is a 503 with a retry and its own code, and
// the iptables detail stays in the node's log.
func TestWriteStoreAwareError_NodeGuardNotReady(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("%w (runtime docker: iptables: secret detail)", service.ErrNodeGuardNotReady))
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if rr.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeNodeGuardNotReady || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("status=%d code=%q retry=%q", rr.Code, body.Code, rr.Header().Get("Retry-After"))
	}
	if strings.Contains(rr.Body.String(), "secret detail") {
		t.Fatalf("the cause leaked to the caller: %s", rr.Body.String())
	}
}

// TestWriteStoreAwareError_EgressFloorNotReady: a create refused because the
// egress deny floor is not installed is a 503 with a retry and its own code,
// and the firewall detail stays in the node's log.
func TestWriteStoreAwareError_EgressFloorNotReady(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteStoreAwareError(discardLogger(), rr, fmt.Errorf("%w (runtime containerd: netlink: secret detail)", service.ErrEgressFloorNotReady))
	var body models.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if rr.Code != http.StatusServiceUnavailable || body.Code != models.ErrorCodeEgressFloorNotReady || rr.Header().Get("Retry-After") != "5" {
		t.Fatalf("status=%d code=%q retry=%q", rr.Code, body.Code, rr.Header().Get("Retry-After"))
	}
	if strings.Contains(rr.Body.String(), "secret detail") {
		t.Fatalf("the cause leaked to the caller: %s", rr.Body.String())
	}
}

// TestWriteStoreAwareError_EgressPolicyUpdate: the live-update failures are
// told apart by status and code (plans/egress-domain-filtering.md §5.8), and
// every one carries a Retry-After since the PUT is idempotent.
func TestWriteStoreAwareError_EgressPolicyUpdate(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{fmt.Errorf("%w: no leader", service.ErrEgressSpecCommitFailed), http.StatusServiceUnavailable, models.ErrorCodeEgressSpecCommitFailed},
		{fmt.Errorf("%w: attach", service.ErrEgressApplyFailedHeld), http.StatusServiceUnavailable, models.ErrorCodeEgressApplyFailedHeld},
		{fmt.Errorf("%w (status creating)", service.ErrEgressPolicyBusy), http.StatusConflict, ""},
	} {
		rr := httptest.NewRecorder()
		WriteStoreAwareError(discardLogger(), rr, tc.err)
		var body models.ErrorResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &body)
		if rr.Code != tc.status || body.Code != tc.code || rr.Header().Get("Retry-After") == "" {
			t.Fatalf("%v: status=%d code=%q retry=%q", tc.err, rr.Code, body.Code, rr.Header().Get("Retry-After"))
		}
	}
}

func TestWriteStoreAwareError_EgressProfiles(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{service.ErrEgressProfileNotFound, http.StatusNotFound, ""},
		{fmt.Errorf("%w: 2 sandbox(es)", service.ErrEgressProfileInUse), http.StatusConflict, models.ErrorCodeEgressProfileInUse},
		{fmt.Errorf("%w: sb-1", service.ErrEgressProfileCapExceeded), http.StatusConflict, models.ErrorCodeEgressProfileCapExceeded},
		{fmt.Errorf("%w: no leader", service.ErrEgressProfileUnavailable), http.StatusServiceUnavailable, ""},
		{service.ErrEgressProfilesConflict, http.StatusConflict, ""},
		{service.ErrEgressLearnConflict, http.StatusConflict, ""},
	} {
		rr := httptest.NewRecorder()
		WriteStoreAwareError(discardLogger(), rr, tc.err)
		var body models.ErrorResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &body)
		if rr.Code != tc.status || body.Code != tc.code {
			t.Fatalf("%v: status=%d code=%q", tc.err, rr.Code, body.Code)
		}
	}
}

// Every build failure maps to one status on every surface that builds.
func TestWriteStoreAwareErrorMapsBuildErrors(t *testing.T) {
	for err, want := range map[error]int{
		service.ErrBuildTimeout:        http.StatusGatewayTimeout,
		service.ErrBuildFailed:         http.StatusBadGateway,
		service.ErrBuilderUnavailable:  http.StatusServiceUnavailable,
		service.ErrBuildNotImplemented: http.StatusNotImplemented,
		service.ErrBuildInvalid:        http.StatusBadRequest,
	} {
		if code, _ := storeAwareErr(t, fmt.Errorf("%w: detail", err)); code != want {
			t.Errorf("%v -> %d, want %d", err, code, want)
		}
	}
}

// A fleet.admin route passes an operator and refuses everyone else: a scoped
// user token (403) and a request the auth edge never stamped (403), as the
// operator gate it replaced did.
func TestFleetAdminRouteRefusesNonOperators(t *testing.T) {
	var reached bool
	h := Router{}.Route(controlplane.PermFleetAdmin, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	for name, tc := range map[string]struct {
		ctx  context.Context
		want int
	}{
		"operator":   {controlplane.ContextWithAccess(context.Background(), controlplane.Access{Fleet: true}), http.StatusOK},
		"user token": {controlplane.ContextWithAccess(context.Background(), controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}), http.StatusForbidden},
		"no access":  {context.Background(), http.StatusForbidden},
	} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(tc.ctx))
		if rec.Code != tc.want || (tc.want == http.StatusForbidden && reached) {
			t.Errorf("%s = %d (reached %v), want %d", name, rec.Code, reached, tc.want)
		}
	}
}

// DecodeAndBufferJSON decodes with DecodeJSON's single-value strictness and
// leaves r.Body re-readable so a later forward re-sends the original bytes.
func TestDecodeAndBufferJSON(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}
	t.Run("decodes and restores the body", func(t *testing.T) {
		body := `{"name":"abc"}`
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(body))
		var p payload
		raw, err := DecodeAndBufferJSON(httptest.NewRecorder(), r, &p)
		if err != nil || p.Name != "abc" || string(raw) != body {
			t.Fatalf("decode = %+v raw=%q err=%v", p, raw, err)
		}
		again, _ := io.ReadAll(r.Body)
		if string(again) != body {
			t.Fatalf("r.Body after = %q, want the original %q", again, body)
		}
	})
	t.Run("rejects trailing JSON", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"name":"a"} {}`))
		if _, err := DecodeAndBufferJSON(httptest.NewRecorder(), r, &payload{}); err == nil {
			t.Fatal("want an error for two JSON values")
		}
	})
	t.Run("surfaces a bad JSON error", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`not json`))
		if _, err := DecodeAndBufferJSON(httptest.NewRecorder(), r, &payload{}); err == nil {
			t.Fatal("want a decode error")
		}
	})
	t.Run("malformed trailing bytes error", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"name":"a"} @@@`))
		if _, err := DecodeAndBufferJSON(httptest.NewRecorder(), r, &payload{}); err == nil {
			t.Fatal("want an error for malformed trailing bytes")
		}
	})
	t.Run("oversized body error", func(t *testing.T) {
		big := `{"name":"` + strings.Repeat("a", int(MaxJSONBodyBytes)+10) + `"}`
		r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(big))
		if _, err := DecodeAndBufferJSON(httptest.NewRecorder(), r, &payload{}); err == nil {
			t.Fatal("want an error for an oversized body")
		}
	})
}

// Bytes after the one JSON value that are not JSON at all are refused with
// the decoder's own error, like a second value.
func TestDecodeJSONRejectsTrailingGarbage(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"value":1} }`))
	var dst map[string]int
	if err := DecodeJSON(httptest.NewRecorder(), req, &dst); err == nil || strings.Contains(err.Error(), "exactly one JSON value") {
		t.Fatalf("DecodeJSON = %v, want the decoder's syntax error", err)
	}
}
