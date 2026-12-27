package kubeapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
)

// fakeSecretAPI is one Secret behind the two routes the gateway calls. A
// PUT whose resourceVersion is not the current one gets 409, as from the
// kube-apiserver.
type fakeSecretAPI struct {
	mu      sync.Mutex
	obj     map[string]any // nil: no such Secret
	version int
	puts    []map[string]any
	code    int // when set, every call answers it
	auth    []string
	// path is the object's path; empty: the signer Secret's. The gateway
	// root ConfigMap's tests use the same fake (configmaps_test.go).
	path string
}

func (f *fakeSecretAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if f.code != 0 {
		http.Error(w, `{"kind":"Status","code":`+strconv.Itoa(f.code)+`}`, f.code)
		return
	}
	path := f.path
	if path == "" {
		path = "/api/v1/namespaces/aerolvm/secrets/t-gateway-signer"
	}
	if r.URL.EscapedPath() != path {
		http.Error(w, "no route", http.StatusNotFound)
		return
	}
	if f.obj == nil {
		http.Error(w, `{"kind":"Status","reason":"NotFound"}`, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.obj)
	case http.MethodPut:
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &in); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		f.puts = append(f.puts, in)
		md, _ := in["metadata"].(map[string]any)
		if md["resourceVersion"] != strconv.Itoa(f.version) {
			http.Error(w, `{"kind":"Status","reason":"Conflict"}`, http.StatusConflict)
			return
		}
		f.version++
		md["resourceVersion"] = strconv.Itoa(f.version)
		f.obj = in
		_ = json.NewEncoder(w).Encode(f.obj)
	default:
		http.Error(w, "no", http.StatusMethodNotAllowed)
	}
}

// emptySecret is the Secret as the chart makes it: no data, Helm's labels
// and the keep policy.
func emptySecret() map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]any{
			"name": "t-gateway-signer", "namespace": "aerolvm", "resourceVersion": "7",
			"labels":      map[string]any{"app.kubernetes.io/managed-by": "Helm"},
			"annotations": map[string]any{"helm.sh/resource-policy": "keep"},
		},
	}
}

func secretClient(t *testing.T, f *fakeSecretAPI) *KubeClient {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &KubeClient{Host: srv.URL, Token: func() (string, error) { return "sa-token", nil }, Client: srv.Client()}
}

// A read, an update that keeps the chart's labels and annotations, and a
// second update from the same read: refused with 409, so of two gateways
// that read the same version only one writes.
func TestSecretReadAndUpdate(t *testing.T) {
	f := &fakeSecretAPI{obj: emptySecret(), version: 7}
	k := secretClient(t, f)
	ctx := context.Background()

	s, err := k.GetSecret(ctx, "aerolvm", "t-gateway-signer")
	if err != nil {
		t.Fatal(err)
	}
	if s.ResourceVersion() != "7" {
		t.Fatalf("version %q", s.ResourceVersion())
	}
	if v, ok, err := s.Data("state"); ok || v != nil || err != nil {
		t.Fatalf("an empty Secret has state: %q %v %v", v, ok, err)
	}
	s.SetData("state", []byte("sealed-1"))
	written, err := k.UpdateSecret(ctx, "aerolvm", "t-gateway-signer", s)
	if err != nil {
		t.Fatal(err)
	}
	if written.ResourceVersion() != "8" {
		t.Fatalf("written version %q", written.ResourceVersion())
	}
	if v, ok, err := written.Data("state"); !ok || string(v) != "sealed-1" || err != nil {
		t.Fatalf("written state %q %v %v", v, ok, err)
	}
	put := f.puts[0]
	md := put["metadata"].(map[string]any)
	if md["annotations"].(map[string]any)["helm.sh/resource-policy"] != "keep" || md["labels"] == nil {
		t.Fatalf("the update dropped the chart's metadata: %v", md)
	}
	if f.auth[0] != "Bearer sa-token" {
		t.Fatalf("authorization %q", f.auth[0])
	}

	// The same read again: the Secret moved on, so the write is refused.
	s.SetData("state", []byte("sealed-2"))
	_, err = k.UpdateSecret(ctx, "aerolvm", "t-gateway-signer", s)
	if APIErrorCode(err) != http.StatusConflict {
		t.Fatalf("a stale update = %v, want 409", err)
	}
	now, err := k.GetSecret(ctx, "aerolvm", "t-gateway-signer")
	if err != nil {
		t.Fatal(err)
	}
	if v, _, _ := now.Data("state"); string(v) != "sealed-1" || now.ResourceVersion() != "8" {
		t.Fatalf("the stale update changed the Secret: %q at %s", v, now.ResourceVersion())
	}
}

func TestSecretErrors(t *testing.T) {
	ctx := context.Background()
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusInternalServerError} {
		f := &fakeSecretAPI{obj: emptySecret(), code: code}
		k := secretClient(t, f)
		if _, err := k.GetSecret(ctx, "aerolvm", "t-gateway-signer"); APIErrorCode(err) != code {
			t.Errorf("GET answered %d: error %v", code, err)
		}
		s := &Secret{obj: emptySecret()}
		if _, err := k.UpdateSecret(ctx, "aerolvm", "t-gateway-signer", s); APIErrorCode(err) != code {
			t.Errorf("PUT answered %d: error %v", code, err)
		}
	}

	// No such Secret: 404, not an empty one.
	k := secretClient(t, &fakeSecretAPI{})
	if _, err := k.GetSecret(ctx, "aerolvm", "t-gateway-signer"); APIErrorCode(err) != http.StatusNotFound {
		t.Fatalf("missing Secret: %v", err)
	}
	// Refused before any call.
	for name, call := range map[string]func() error{
		"no namespace": func() error { _, err := k.GetSecret(ctx, "", "x"); return err },
		"no name":      func() error { _, err := k.UpdateSecret(ctx, "aerolvm", "", &Secret{obj: emptySecret()}); return err },
		"no secret":    func() error { _, err := k.UpdateSecret(ctx, "aerolvm", "x", nil); return err },
		"no version": func() error {
			_, err := k.UpdateSecret(ctx, "aerolvm", "x", &Secret{obj: map[string]any{"metadata": map[string]any{}}})
			return err
		},
	} {
		if err := call(); err == nil || APIErrorCode(err) != 0 {
			t.Errorf("%s: %v, want a refusal before any call", name, err)
		}
	}
	if APIErrorCode(errors.New("dial tcp: refused")) != 0 {
		t.Fatal("a network error has a status")
	}
	if got := (&APIError{Method: "GET", Path: "/p", Code: 403, Message: "no"}).Error(); got != "kubeapi: GET /p: 403 no" {
		t.Fatalf("Error() = %q", got)
	}
}

// A body of null is no object; a token that cannot be read stops the call.
func TestSecretOddAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "null") }))
	t.Cleanup(srv.Close)
	k := &KubeClient{Host: srv.URL, Client: srv.Client()}
	ctx := context.Background()
	if _, err := k.GetSecret(ctx, "aerolvm", "x"); err == nil {
		t.Fatal("a null object read as a Secret")
	}
	if _, err := k.UpdateSecret(ctx, "aerolvm", "x", &Secret{obj: emptySecret()}); err == nil {
		t.Fatal("a null object read as a written Secret")
	}
	k.Token = func() (string, error) { return "", errors.New("no token file") }
	if _, err := k.GetSecret(ctx, "aerolvm", "x"); err == nil {
		t.Fatal("called without a token")
	}
}

func TestSecretData(t *testing.T) {
	s := &Secret{obj: map[string]any{"metadata": map[string]any{}}}
	s.SetData("state", []byte{0, 1, 2})
	if v, ok, err := s.Data("state"); !ok || err != nil || len(v) != 3 {
		t.Fatalf("Data = %v %v %v", v, ok, err)
	}
	s.obj["data"].(map[string]any)["num"] = 5.0
	s.obj["data"].(map[string]any)["bad"] = "%%%"
	s.obj["data"].(map[string]any)["null"] = nil
	if _, ok, err := s.Data("num"); !ok || err == nil {
		t.Fatal("a number read as data")
	}
	if _, ok, err := s.Data("bad"); !ok || err == nil {
		t.Fatal("bad base64 read as data")
	}
	if _, ok, err := s.Data("null"); ok || err != nil {
		t.Fatal("a null value read as data")
	}
	if got := base64.StdEncoding.EncodeToString([]byte{0, 1, 2}); s.obj["data"].(map[string]any)["state"] != got {
		t.Fatal("SetData does not write standard base64")
	}
}
