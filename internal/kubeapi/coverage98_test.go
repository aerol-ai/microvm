package kubeapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/kubeview"
)

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("cut") }

type failWriter struct{ h http.Header }

func (f *failWriter) Header() http.Header {
	if f.h == nil {
		f.h = http.Header{}
	}
	return f.h
}
func (f *failWriter) WriteHeader(int)           {}
func (f *failWriter) Write([]byte) (int, error) { return 0, errors.New("full") }

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type listStore struct {
	lists []map[string]any
	errAt int
	n     int
}

func (s *listStore) List(context.Context, string, string, url.Values) (map[string]any, error) {
	s.n++
	if s.errAt == s.n {
		return nil, errors.New("list")
	}
	if len(s.lists) == 0 {
		return map[string]any{"items": []any{}}, nil
	}
	item := s.lists[0]
	s.lists = s.lists[1:]
	return item, nil
}

type stubObjects struct {
	watch io.ReadCloser
}

func (stubObjects) Get(context.Context, string, string, string) (map[string]any, error) {
	return nil, errors.New("no")
}
func (stubObjects) List(context.Context, string, string, url.Values) (map[string]any, error) {
	return nil, errors.New("no")
}
func (stubObjects) Create(context.Context, string, string, map[string]any) (map[string]any, error) {
	return nil, errors.New("no")
}
func (stubObjects) Update(context.Context, string, string, string, map[string]any) (map[string]any, error) {
	return nil, errors.New("no")
}
func (stubObjects) Patch(context.Context, string, string, string, string, []byte) (map[string]any, error) {
	return nil, errors.New("no")
}
func (stubObjects) Delete(context.Context, string, string, string) (map[string]any, error) {
	return nil, errors.New("no")
}
func (s stubObjects) Watch(context.Context, string, string, url.Values) (io.ReadCloser, error) {
	return s.watch, nil
}

func TestSmallRefusals(t *testing.T) {
	if _, ok := UserFromContext(context.Background()); ok {
		t.Fatal("empty context had a user")
	}
	got, ok := UserFromContext(ContextWithUser(context.Background(), User{Name: "ada"}))
	if !ok || got.Name != "ada" {
		t.Fatalf("user = %+v %v", got, ok)
	}
	if err := hubError(errors.New("other")); err.Error() != "other" {
		t.Fatalf("hubError = %v", err)
	}
	if err := notFoundAs(errors.New("other"), "pool"); err.Error() != "other" {
		t.Fatalf("notFoundAs = %v", err)
	}
	if mapAt(nil, "spec") == nil || firstKey(nil) != "" || toUpstream(nil) != nil {
		t.Fatal("empty helpers")
	}
	if (&Server{}).now().IsZero() {
		t.Fatal("nil clock")
	}
	if _, err := mergeOnto(map[string]any{"c": make(chan int)}, map[string]any{}); err == nil {
		t.Fatal("merge of an unmarshalable object succeeded")
	}
	if _, err := mergeClaimPatch(map[string]any{"c": make(chan int)}, "", nil, map[string]any{}); err == nil {
		t.Fatal("claim patch of an unmarshalable object succeeded")
	}
	if equalDepths([]cluster.KubeWarmDepth{{Image: "a"}}, []cluster.KubeWarmDepth{{Image: "b"}}) {
		t.Fatal("different depths compared equal")
	}
}

func TestUnreadyHubAndCreateEdges(t *testing.T) {
	s := &Server{Hub: kubeview.New(kubeview.Options{}), Owners: OwnerMap{}}
	// hubError answers with a status, so the hub's error is in the text.
	if _, err := s.owned(""); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("owned = %v", err)
	}
	if _, err := s.claims(context.Background(), "team:default", "default", listQuery{}); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("claims = %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if err := s.serveClaims(rec, req, "list", "default", ""); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("list claims = %v", err)
	}
	if err := s.serveClaims(rec, req, "get", "default", "missing"); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("get claim = %v", err)
	}
	if err := s.serveClaims(rec, req, "nope", "default", ""); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("verb = %v", err)
	}
	cut := httptest.NewRequest(http.MethodPost, "/", errBody{})
	if err := s.serveClaims(rec, cut, "create", "default", ""); err == nil || !strings.Contains(err.Error(), "cut") {
		t.Fatalf("claim body = %v", err)
	}
	if err := s.serveClaims(rec, req, "get", "", "n"); err != errNoNamespace {
		t.Fatalf("cluster get = %v", err)
	}

	if err := s.create(rec, httptest.NewRequest(http.MethodPost, "/", errBody{}), "default"); err == nil || !strings.Contains(err.Error(), "cut") {
		t.Fatalf("create body = %v", err)
	}
	// No clock and no suffix: both fall back, then the body is refused.
	if err := s.create(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`)), "default"); err == nil {
		t.Fatal("empty create succeeded")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.CreateWait = time.Hour
	if _, ok := s.waitFor(ctx, "team:a", "gone"); ok {
		t.Fatal("canceled wait returned a sandbox")
	}

	hub := kubeview.New(kubeview.Options{})
	row := p("sb-1", "web", "team:a", 1)
	hub.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row}, Next: 1})
	ready := &Server{Hub: hub, CreateWait: 0}
	if _, ok := ready.waitFor(context.Background(), "team:a", "sb-1"); !ok {
		t.Fatal("a sandbox already in the view was not seen")
	}
}

func TestWatchAndStoredEdges(t *testing.T) {
	hub := kubeview.New(kubeview.Options{TooNewWait: time.Millisecond})
	row := p("sb-1", "web", "team:a", 1)
	hub.Apply(cluster.PlacementFeedEvent{View: true, Full: []cluster.Placement{row}, Next: 1})
	s := &Server{Hub: hub, BookmarkEvery: 0}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/watch", nil).WithContext(ctx)
	err := s.streamWatch(&failWriter{}, req, "team:a", req.URL.Query(), func(context.Context, kubeview.Event) any {
		return map[string]any{"k": "v"}
	}, func(kubeview.RV, bool) any { return map[string]any{"rv": "1"} })
	if err != nil {
		t.Fatalf("watch = %v", err)
	}

	stored := &Server{Store: stubObjects{watch: io.NopCloser(strings.NewReader("hi"))}}
	bad := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader("nope"))
	bad.Header.Set("Content-Type", "application/merge-patch+json")
	if err := stored.serveStored(httptest.NewRecorder(), bad, "patch", SandboxTemplatesResource, "ns", "t"); err == nil {
		t.Fatal("bad patch body succeeded")
	}
	if err := stored.serveStored(&failWriter{}, httptest.NewRequest(http.MethodGet, "/watch", nil), "watch", SandboxTemplatesResource, "ns", ""); err != nil {
		t.Fatalf("watch write = %v", err)
	}
}

func TestKubeClientFailures(t *testing.T) {
	ctx := context.Background()
	down := &KubeClient{Host: "http://example.test", Client: &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("down")
	})}}
	if err := down.do(ctx, http.MethodPost, "/x", map[string]any{"c": make(chan int)}, &struct{}{}); err == nil {
		t.Fatal("marshal succeeded")
	}
	badURL := &KubeClient{Host: "http://[", Client: http.DefaultClient}
	if err := badURL.do(ctx, http.MethodGet, "/", nil, &struct{}{}); err == nil {
		t.Fatal("bad url succeeded")
	}
	if err := down.do(ctx, http.MethodGet, "/x", nil, &struct{}{}); err == nil || !strings.Contains(err.Error(), "down") {
		t.Fatalf("do = %v", err)
	}
	if _, err := badURL.raw(ctx, http.MethodGet, "/", "", nil); err == nil {
		t.Fatal("raw bad url succeeded")
	}
	if _, err := down.object(ctx, http.MethodGet, "/x", "", nil); err == nil {
		t.Fatal("object dial succeeded")
	}
	if _, err := down.Create(ctx, "sandboxtemplates", "ns", map[string]any{"c": make(chan int)}); err == nil {
		t.Fatal("create marshal succeeded")
	}
	if _, err := down.Update(ctx, "sandboxtemplates", "ns", "n", map[string]any{"c": make(chan int)}); err == nil {
		t.Fatal("update marshal succeeded")
	}
	if _, err := down.Watch(ctx, "sandboxtemplates", "ns", nil); err == nil {
		t.Fatal("watch dial succeeded")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{}}`)
	}))
	defer srv.Close()
	k := &KubeClient{Host: srv.URL, Client: srv.Client()}
	if _, err := k.FrontProxyConfig(ctx); err == nil || !strings.Contains(err.Error(), "front-proxy CA") {
		t.Fatalf("front proxy = %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "nope")
	}))
	defer plain.Close()
	k.Host, k.Client = plain.URL, plain.Client()
	if _, err := k.Get(ctx, "sandboxtemplates", "ns", "n"); err == nil {
		t.Fatal("non-json object succeeded")
	}

	release := make(chan struct{})
	stream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "{\"object\":{}}\n")
	}))
	defer stream.Close()
	k.Host, k.Client = stream.URL, stream.Client()
	rc, err := k.Watch(ctx, "sandboxtemplates", "ns", nil)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	close(release)
	time.Sleep(50 * time.Millisecond)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := mustCert(t, key, "leaf")
	mid := mustCert(t, key, "mid")
	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, mid}}, Header: http.Header{}}
	if _, err := (&FrontProxy{CAs: x509.NewCertPool()}).Authenticate(r); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("chain = %v", err)
	}
}

func mustCert(t *testing.T, key *ecdsa.PrivateKey, name string) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWarmDepthSkips(t *testing.T) {
	if _, err := WarmDepths(context.Background(), &listStore{errAt: 2, lists: []map[string]any{{"items": []any{}}}}, time.Now()); err == nil {
		t.Fatal("template list succeeded")
	}
	pool := map[string]any{
		"metadata": map[string]any{"namespace": "ns", "name": "p"},
		"spec":     map[string]any{"replicas": float64(1), "sandboxTemplateRef": map[string]any{"name": "t"}},
	}
	bad := map[string]any{
		"metadata": map[string]any{"namespace": "ns", "name": "t"},
		"spec":     map[string]any{"podTemplate": map[string]any{"c": make(chan int)}},
	}
	empty := map[string]any{
		"metadata": map[string]any{"namespace": "ns", "name": "t"},
		"spec":     map[string]any{"podTemplate": map[string]any{}},
	}
	for _, tpl := range []map[string]any{bad, empty} {
		got, err := WarmDepths(context.Background(), &listStore{lists: []map[string]any{
			{"items": []any{pool}},
			{"items": []any{tpl}},
		}}, time.Now())
		if err != nil || len(got) != 0 {
			t.Fatalf("skipped template = %+v %v", got, err)
		}
	}
}
