package clustercreate

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
)

// sealedEnvBox seals {TOKEN: secret-value} for a sandbox of image run by
// owner with the image's own program.
func sealedEnvBox(t *testing.T, image, owner string) []byte {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	digest := image[strings.Index(image, "@")+1:]
	box, err := envbox.Seal(rand.Reader, spki, envbox.Header{KeyARN: "arn:aws:kms:eu-west-1:111122223333:key/env", Image: digest,
		Profile: "sealed", Owner: owner, Command: envbox.CommandImage}, map[string]string{"TOKEN": "secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// TestPrepareSealedEnv: the router sends a create with a sealed env only to
// a node that opens one (NeedsSealedEnv), with the box as it came, in the
// forwarded body and the reservation's spec. A box for another owner than
// the caller's is a 400 before placement, and a reservation a server
// refuses (no record could name the box) is the 409 that says so.
func TestPrepareSealedEnv(t *testing.T) {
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

	t.Run("another owner's box", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectTarget: cluster.PlacementTarget{NodeID: "node-a", IsSelf: true}}
		var got answer
		req := models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{SealedEnv: sealedEnvBox(t, image, "team:other")}}
		if prepare(stub, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), req, &got) || got.status != http.StatusBadRequest ||
			!strings.Contains(got.msg, "another owner") || strings.Contains(got.msg, "secret-value") {
			t.Fatalf("answer %+v", got)
		}
		if len(stub.selectReqs) != 0 || len(stub.reserveCalls) != 0 {
			t.Fatalf("a refused create reached placement: selects %d, reserves %d", len(stub.selectReqs), len(stub.reserveCalls))
		}
	})

	t.Run("the box reaches placement, the forward and the reservation", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b"}}
		box := sealedEnvBox(t, image, "")
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		if prepare(stub, r, models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{SealedEnv: box}}, &answer{}) {
			t.Fatal("a remote target must forward, not run locally")
		}
		if len(stub.selectReqs) != 1 || !stub.selectReqs[0].NeedsSealedEnv || stub.selectReqs[0].ConfidentialProfile != "sealed" {
			t.Fatalf("placement requests %+v", stub.selectReqs)
		}
		// Placement also gets the box's env key, as a fingerprint.
		if want := capacity.ConfidentialEnvKeyFingerprint("arn:aws:kms:eu-west-1:111122223333:key/env"); stub.selectReqs[0].SealedEnvKey != want {
			t.Fatalf("placement env key %q, want %q", stub.selectReqs[0].SealedEnvKey, want)
		}
		if len(stub.reserveCalls) != 1 || stub.reserveCalls[0].redacted.Confidential == nil || !bytes.Equal(stub.reserveCalls[0].redacted.Confidential.SealedEnv, box) {
			t.Fatalf("reservation spec = %+v", stub.reserveCalls)
		}
		body, _ := io.ReadAll(r.Body)
		var fwd models.CreateSandboxRequest
		if err := json.Unmarshal(body, &fwd); err != nil {
			t.Fatal(err)
		}
		if fwd.Confidential == nil || !bytes.Equal(fwd.Confidential.SealedEnv, box) || len(fwd.Env) != 0 {
			t.Fatalf("forwarded body = %s", body)
		}
	})

	t.Run("a reservation no record can name is a 409", func(t *testing.T) {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "", ""), selectTarget: cluster.PlacementTarget{NodeID: "worker-b", APIURL: "http://worker-b"},
			reserveErr: fmt.Errorf("%w: a sealed env needs cluster version 25 on every server", cluster.ErrConfidentialUnavailable)}
		var got answer
		req := models.CreateSandboxRequest{Image: image, Confidential: &models.ConfidentialRequest{SealedEnv: sealedEnvBox(t, image, "")}}
		if prepare(stub, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), req, &got) || got.status != http.StatusConflict ||
			got.code != models.ErrorCodeConfidentialUnavailable || !strings.Contains(got.msg, "cluster version 25") {
			t.Fatalf("answer %+v", got)
		}
	})
}

func TestCapacityRequestFromCreateCarriesSealedEnv(t *testing.T) {
	req := models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: []byte("box")}}
	if got := CapacityRequestFromCreate(req); !got.NeedsSealedEnv || !got.NeedsConfidential {
		t.Fatalf("request = %+v", got)
	}
	// "box" has no header to read a key from: placement checks the flag
	// only, and the node's own check refuses it.
	if got := CapacityRequestFromCreate(req); got.SealedEnvKey != "" {
		t.Fatalf("a box with no header names a key: %+v", got)
	}
	req.Confidential.SealedEnv = sealedEnvBox(t, "alpine@sha256:"+strings.Repeat("a", 64), "")
	if got := CapacityRequestFromCreate(req); got.SealedEnvKey != capacity.ConfidentialEnvKeyFingerprint("arn:aws:kms:eu-west-1:111122223333:key/env") {
		t.Fatalf("env key = %q", got.SealedEnvKey)
	}
	req.Confidential.SealedEnv = nil
	if got := CapacityRequestFromCreate(req); got.NeedsSealedEnv || got.SealedEnvKey != "" {
		t.Fatalf("no sealed env, yet %+v", got)
	}
}
