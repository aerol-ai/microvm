package v1

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// subCAStub is a leader with canned renewal answers.
type subCAStub struct {
	*upgradeStub
	renewal *subcawire.Renewal
	changed bool
	err     error
	got     any
	caller  string
}

func (s *subCAStub) SubCARenewal(context.Context) (*subcawire.Renewal, error) {
	return s.renewal, s.err
}

func (s *subCAStub) answer(caller string, req any) (subcawire.Renewal, bool, error) {
	s.caller, s.got = caller, req
	if s.err != nil {
		return subcawire.Renewal{}, false, s.err
	}
	return *s.renewal, s.changed, nil
}

func (s *subCAStub) RequestSubCARenewal(_ context.Context, caller string, req subcawire.RequestBody) (subcawire.Renewal, bool, error) {
	return s.answer(caller, req)
}

func (s *subCAStub) SignSubCARenewal(_ context.Context, caller string, req subcawire.CertificateBody) (subcawire.Renewal, bool, error) {
	return s.answer(caller, req)
}

func (s *subCAStub) SubCARenewalInstalled(_ context.Context, caller string, req subcawire.InstalledBody) (subcawire.Renewal, bool, error) {
	return s.answer(caller, req)
}

func subCAHandlers(t *testing.T, c cluster.Client) (*handlers, *bytes.Buffer) {
	t.Helper()
	ciph, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(config.Config{EnableCluster: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ciph, nil, nil)
	svc.AttachCluster(c)
	var logs bytes.Buffer
	return &handlers{deps: Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(&logs, nil))}}, &logs
}

// subCARequest is a request body with a real CSR and current
// certificate, and the ID it would open.
func subCARequest(t *testing.T) (subcawire.RequestBody, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sub"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: tmpl.Subject}, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	csr, _ := x509.ParseCertificateRequest(csrDER)
	body := subcawire.RequestBody{
		CSR:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		Current: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
	return body, subcawire.RenewalID(csr, cert)
}

func TestSubCARenewalAuditID(t *testing.T) {
	req, reqID := subCARequest(t)
	id := strings.Repeat("0123456789abcdef", 4)
	for _, tc := range []struct {
		name string
		body any
		want string
	}{
		{"a certificate", subcawire.CertificateBody{ID: id}, id},
		{"installed", subcawire.InstalledBody{ID: id}, id},
		{"a request", req, reqID},
		{"an ID in capitals", subcawire.InstalledBody{ID: strings.ToUpper(id)}, ""},
		{"an ID too short", subcawire.CertificateBody{ID: id[1:]}, ""},
		{"an ID with a space", subcawire.CertificateBody{ID: " " + id[1:]}, ""},
		{"a request with no CSR", subcawire.RequestBody{Current: req.Current}, ""},
		{"a request with no current certificate", subcawire.RequestBody{CSR: req.CSR}, ""},
		{"another body", struct{}{}, ""},
	} {
		if got := subCARenewalAuditID(tc.body); got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Each write: the body reaches the leader, a write that moved the renewal
// or failed is audited, and a repeat is not. A refused write's entry names
// the renewal the body was about.
func TestSubCARenewalRoutes(t *testing.T) {
	stub := &subCAStub{upgradeStub: newUpgradeStub(), renewal: &subcawire.Renewal{ID: "abc", CSR: "csr", Current: "cur"}}
	h, logs := subCAHandlers(t, stub)
	id := strings.Repeat("0123456789abcdef", 4)
	req, reqID := subCARequest(t)
	reqJSON, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		path    string
		body    string
		changed bool
		err     error
		code    int
		want    string
		got     any
		audited string
	}{
		{name: "request", handler: h.clusterRequestSubCARenewal(), path: subcawire.SubCARenewalPath, body: `{"csr":"c","current":"k"}`, changed: true,
			code: http.StatusOK, want: `"id":"abc"`, got: subcawire.RequestBody{CSR: "c", Current: "k"}, audited: "route=sub-ca-renewal-request rollout_id=abc"},
		{name: "request again", handler: h.clusterRequestSubCARenewal(), path: subcawire.SubCARenewalPath, body: `{"csr":"c","current":"k"}`,
			code: http.StatusOK, want: `"id":"abc"`, got: subcawire.RequestBody{CSR: "c", Current: "k"}},
		{name: "certificate", handler: h.clusterSignSubCARenewal(), path: subcawire.SubCARenewalCertificatePath, body: `{"id":"abc","certificate":"x"}`, changed: true,
			code: http.StatusOK, want: `"id":"abc"`, got: subcawire.CertificateBody{ID: "abc", Certificate: "x"}, audited: "route=sub-ca-renewal-certificate"},
		{name: "installed", handler: h.clusterSubCARenewalInstalled(), path: subcawire.SubCARenewalInstalledPath, body: `{"id":"abc"}`, changed: true,
			code: http.StatusOK, want: `"id":"abc"`, got: subcawire.InstalledBody{ID: "abc"}, audited: "route=sub-ca-renewal-installed"},
		{name: "a broken body", handler: h.clusterSignSubCARenewal(), path: subcawire.SubCARenewalCertificatePath, body: `{`,
			code: http.StatusBadRequest, want: "bad_request"},
		{name: "a body too large", handler: h.clusterSignSubCARenewal(), path: subcawire.SubCARenewalCertificatePath, body: `{"certificate":"` + strings.Repeat("x", 4*subcawire.MaxPEMBytes) + `"}`,
			code: http.StatusBadRequest, want: "bad_request"},
		{name: "below the cluster version", handler: h.clusterSignSubCARenewal(), path: subcawire.SubCARenewalCertificatePath, body: `{"id":"abc","certificate":"x"}`, err: cluster.ErrClusterVersion,
			code: http.StatusConflict, want: "cluster_version", got: subcawire.CertificateBody{ID: "abc", Certificate: "x"}, audited: `route=sub-ca-renewal-certificate rollout_id=""`},
		{name: "a leader change", handler: h.clusterRequestSubCARenewal(), path: subcawire.SubCARenewalPath, body: `{}`, err: cluster.ErrNotLeader,
			code: http.StatusServiceUnavailable, want: "not_leader", got: subcawire.RequestBody{}, audited: `route=sub-ca-renewal-request rollout_id=""`},
		{name: "a refused certificate", handler: h.clusterSignSubCARenewal(), path: subcawire.SubCARenewalCertificatePath, body: `{"id":"` + id + `","certificate":"x"}`, err: cluster.ErrNotLeader,
			code: http.StatusServiceUnavailable, want: "not_leader", got: subcawire.CertificateBody{ID: id, Certificate: "x"}, audited: "route=sub-ca-renewal-certificate rollout_id=" + id},
		{name: "a refused installed", handler: h.clusterSubCARenewalInstalled(), path: subcawire.SubCARenewalInstalledPath, body: `{"id":"` + id + `"}`, err: cluster.ErrClusterVersion,
			code: http.StatusConflict, want: "cluster_version", got: subcawire.InstalledBody{ID: id}, audited: "route=sub-ca-renewal-installed rollout_id=" + id},
		{name: "a refused request", handler: h.clusterRequestSubCARenewal(), path: subcawire.SubCARenewalPath, body: string(reqJSON), err: cluster.ErrNotLeader,
			code: http.StatusServiceUnavailable, want: "not_leader", got: req, audited: "route=sub-ca-renewal-request rollout_id=" + reqID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			stub.got, stub.changed, stub.err = nil, tc.changed, tc.err
			rr := httptest.NewRecorder()
			tc.handler(rr, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
			if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
				t.Fatalf("= %d %s", rr.Code, rr.Body.String())
			}
			if stub.got != tc.got {
				t.Fatalf("the leader got %#v, want %#v", stub.got, tc.got)
			}
			if got := logs.String(); (tc.audited == "") != !strings.Contains(got, "cluster upgrade call") || (tc.audited != "" && !strings.Contains(got, tc.audited)) {
				t.Fatalf("audit = %q, want %q", got, tc.audited)
			}
		})
	}
}

func TestSubCARenewalRead(t *testing.T) {
	stub := &subCAStub{upgradeStub: newUpgradeStub()}
	h, _ := subCAHandlers(t, stub)
	get := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterGetSubCARenewal(rr, httptest.NewRequest(http.MethodGet, subcawire.SubCARenewalPath, nil))
		return rr
	}
	if rr := get(); rr.Code != http.StatusNotFound {
		t.Fatalf("none = %d %s", rr.Code, rr.Body.String())
	}
	stub.renewal = &subcawire.Renewal{ID: "abc", Certificate: "x"}
	if rr := get(); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"certificate":"x"`) {
		t.Fatalf("one = %d %s", rr.Code, rr.Body.String())
	}
	stub.err = cluster.ErrNotLeader
	if rr := get(); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a leader change = %d %s", rr.Code, rr.Body.String())
	}
}

// A server without the capability answers 409, and cluster mode off
// answers as the other upgrade routes do.
func TestSubCARenewalUnsupported(t *testing.T) {
	h, _ := subCAHandlers(t, newUpgradeStub())
	rr := httptest.NewRecorder()
	h.clusterGetSubCARenewal(rr, httptest.NewRequest(http.MethodGet, subcawire.SubCARenewalPath, nil))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "not_supported") {
		t.Fatalf("no capability = %d %s", rr.Code, rr.Body.String())
	}
	h, _ = subCAHandlers(t, cluster.NewNoop("n1", "http://n1", ""))
	rr = httptest.NewRecorder()
	h.clusterSignSubCARenewal()(rr, httptest.NewRequest(http.MethodPost, subcawire.SubCARenewalCertificatePath, strings.NewReader(`{}`)))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "not_cluster_mode") {
		t.Fatalf("cluster mode off = %d %s", rr.Code, rr.Body.String())
	}
}

// The routes are on the mux behind fleet.admin, and a follower sends them
// to the leader.
func TestSubCARenewalRoutesForward(t *testing.T) {
	stub := &subCAStub{upgradeStub: newUpgradeStub(), renewal: &subcawire.Renewal{ID: "abc"}}
	mux := joinRoutesMux(t, stub, joinOperator())
	if rr := serveBody(mux, http.MethodPost, subcawire.SubCARenewalInstalledPath, `{"id":"abc"}`); rr.Code != http.StatusOK || stub.caller != "operator:operator:alice" {
		t.Fatalf("leader = %d %s caller %q", rr.Code, rr.Body.String(), stub.caller)
	}
	stub.leader = "srv-2"
	stub.got = nil
	for _, path := range []string{subcawire.SubCARenewalPath, subcawire.SubCARenewalCertificatePath, subcawire.SubCARenewalInstalledPath} {
		if rr := serveBody(mux, http.MethodPost, path, `{"id":"abc"}`); rr.Code != http.StatusTeapot || stub.got != nil {
			t.Fatalf("%s on a follower = %d %s", path, rr.Code, rr.Body.String())
		}
	}
	if rr := serveBody(mux, http.MethodGet, subcawire.SubCARenewalPath, ""); rr.Code != http.StatusTeapot {
		t.Fatalf("read on a follower = %d %s", rr.Code, rr.Body.String())
	}
}
