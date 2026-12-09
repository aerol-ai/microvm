package clustercreate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime/runtimetest"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCreateOnSelectedNodeRefusesConfidentialSecrets: on a confidential
// node, the facades' shared create refuses a create with env, or one that
// asks to stop, before it seals and sends its secrets to peers, reserved
// or not; the same create of another runtime goes on. A firecracker-nitro
// create without the confidential field is refused there for that first
// (409 placement_unsatisfiable): such a node takes only confidential
// creates.
func TestCreateOnSelectedNodeRefusesConfidentialSecrets(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	svc, _ := newCreateService(t, stub, false)
	svc.SetFirecrackerRuntime(runtimetest.ConfidentialFirecracker{})
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	env := map[string]string{"TOKEN": "secret-value"}
	field := &models.ConfidentialRequest{}
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		res  string
		want error
	}{
		{"env, unreserved", models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, Env: env, Confidential: field}, "", service.ErrConfidentialRefused},
		{"env, reserved", models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, Env: env, Confidential: field}, "res-1", service.ErrConfidentialRefused},
		{"a stop timer", models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecracker,
			Lifecycle: &models.Lifecycle{StopAtAge: 3600e9}}, "", service.ErrConfidentialRefused},
		{"env, without the field", models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, Env: env}, "res-1", models.ErrPlacementUnsatisfiable},
	} {
		_, err := CreateOnSelectedNode(context.Background(), svc, logger, tc.req, tc.res, CreateOptions{})
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "secret-value") {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if list, err := svc.ListSandboxes(context.Background(), nil); err != nil || len(list) != 0 {
		t.Fatalf("a refused create left %v (%v)", list, err)
	}
}

// TestPrepareConfidentialField: the router checks the create's confidential
// field before placement. A create that cannot be confidential anywhere is
// a 400, plain env is a 409 confidential_refused, and neither reaches
// placement. A create no node can take is a 409 confidential_unavailable
// that names what is missing. The settled runtime and the field reach
// placement, the forwarded body and the reservation's spec.
func TestPrepareConfidentialField(t *testing.T) {
	type answer struct {
		status int
		code   string
		msg    string
	}
	writer := func(a *answer) ErrorWriter {
		return func(_ http.ResponseWriter, status int, code, msg string) { *a = answer{status, code, msg} }
	}
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	prepare := func(stub *clusterStub, r *http.Request, req models.CreateSandboxRequest, got *answer) bool {
		t.Helper()
		_, ok := Prepare(httptest.NewRecorder(), r, testServiceWithCluster(stub), req, writer(got), PrepareOptions{SyncBody: true})
		return ok
	}

	for _, tc := range []struct {
		name     string
		req      models.CreateSandboxRequest
		status   int
		code     string
		contains string
	}{
		{"plain env", models.CreateSandboxRequest{Image: image, Env: map[string]string{"TOKEN": "secret-value"}, Confidential: &models.ConfidentialRequest{}},
			http.StatusConflict, models.ErrorCodeConfidentialRefused, "the SDK seals"},
		{"another runtime", models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeDocker, Confidential: &models.ConfidentialRequest{}},
			http.StatusBadRequest, "", `not "docker"`},
		{"a tagged image", models.CreateSandboxRequest{Image: "alpine:3.20", Confidential: &models.ConfidentialRequest{}},
			http.StatusBadRequest, "", "named by its digest"},
		{"an unknown profile", models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{Profile: "locked"}},
			http.StatusBadRequest, "", `"locked"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectTarget: cluster.PlacementTarget{NodeID: "node-a", IsSelf: true}}
			var got answer
			ok := prepare(stub, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), tc.req, &got)
			if ok || got.status != tc.status || got.code != tc.code || !strings.Contains(got.msg, tc.contains) {
				t.Fatalf("ok=%v answer=%+v, want %d %q containing %q", ok, got, tc.status, tc.code, tc.contains)
			}
			if strings.Contains(got.msg, "secret-value") {
				t.Fatalf("the refusal names the secret: %s", got.msg)
			}
			if len(stub.selectReqs) != 0 || len(stub.reserveCalls) != 0 {
				t.Fatalf("a refused create reached placement: selects %d, reserves %d", len(stub.selectReqs), len(stub.reserveCalls))
			}
		})
	}

	t.Run("no node can take it is a 409 naming what is missing", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""),
			selectErr: models.ConfidentialUnavailableError("open", true)}
		var got answer
		ok := prepare(stub, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil),
			models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{Profile: "open"}}, &got)
		if ok || got.status != http.StatusConflict || got.code != models.ErrorCodeConfidentialUnavailable || !strings.Contains(got.msg, `"open" profile`) {
			t.Fatalf("ok=%v answer=%+v", ok, got)
		}
	})

	t.Run("the settled create reaches placement, the forward and the reservation", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b"}}
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		if prepare(stub, r, models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{Profile: " Sealed "}}, &answer{}) {
			t.Fatal("a remote target must forward, not run locally")
		}
		if len(stub.selectReqs) != 1 {
			t.Fatalf("selects = %d, want 1", len(stub.selectReqs))
		}
		if sel := stub.selectReqs[0]; !sel.NeedsConfidential || sel.ConfidentialProfile != "sealed" || sel.Runtime != models.RuntimeFirecrackerNitro {
			t.Fatalf("placement request = %+v, want a sealed firecracker-nitro create", sel)
		}
		if len(stub.reserveCalls) != 1 || stub.reserveCalls[0].redacted.Confidential == nil ||
			stub.reserveCalls[0].redacted.Confidential.Profile != "sealed" || stub.reserveCalls[0].redacted.Runtime != models.RuntimeFirecrackerNitro {
			t.Fatalf("reservation spec = %+v", stub.reserveCalls)
		}
		body, _ := io.ReadAll(r.Body)
		var fwd models.CreateSandboxRequest
		if err := json.Unmarshal(body, &fwd); err != nil {
			t.Fatal(err)
		}
		if fwd.Runtime != models.RuntimeFirecrackerNitro || fwd.Confidential == nil || fwd.Confidential.Profile != "sealed" {
			t.Fatalf("forwarded body = %s", body)
		}
	})
}

// TestCapacityRequestFromCreateCarriesConfidential: placement reads the
// field (and the profile, made canonical) from the create; a create without
// it asks for nothing.
func TestCapacityRequestFromCreateCarriesConfidential(t *testing.T) {
	got := CapacityRequestFromCreate(models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Confidential: &models.ConfidentialRequest{Profile: "Open"}})
	if !got.NeedsConfidential || got.ConfidentialProfile != "open" {
		t.Fatalf("request = %+v, want a confidential open request", got)
	}
	if got := CapacityRequestFromCreate(models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}); got.NeedsConfidential || got.ConfidentialProfile != "" {
		t.Fatalf("a create without the field = %+v", got)
	}
}
