package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/testport"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

func TestLoadPodMode(t *testing.T) {
	caPEM, _ := testCell(t)
	otherCA, _ := testCell(t)
	files := map[string][]byte{podWorkerCAPath: caPEM, "/elsewhere/ca.crt": otherCA}
	var asked []string
	read := func(p string) ([]byte, error) {
		asked = append(asked, p)
		if b, ok := files[p]; ok {
			return b, nil
		}
		return nil, os.ErrNotExist
	}
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	if cfg, err := loadPodMode(env(), read); cfg != nil || err != nil {
		t.Fatalf("pod mode off = %+v, %v; want nil, nil", cfg, err)
	}
	// An image's own env naming another CA file changes nothing: the CA
	// is read from the fixed path the pod spec mounts, and only there.
	cfg, err := loadPodMode(env("SB_POD_MODE", "1", "SB_POD_WORKER", " worker-0 ", "SB_SANDBOX_ID", "sb-1", "SB_POD_WORKER_CA", "/elsewhere/ca.crt"), read)
	if err != nil || cfg.worker != "worker-0" || cfg.port != podtrust.DefaultAdoptPort || cfg.sandboxID != "sb-1" || cfg.cas == nil {
		t.Fatalf("loadPodMode = %+v, %v", cfg, err)
	}
	if !slices.Equal(asked, []string{podWorkerCAPath}) {
		t.Fatalf("CA files read = %v, want only the fixed path %s", asked, podWorkerCAPath)
	}
	cfg, err = loadPodMode(env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_ADOPT_PORT", "3001"), read)
	if err != nil || cfg.port != 3001 {
		t.Fatalf("port = %+v, %v", cfg, err)
	}
	bad := []struct {
		name  string
		env   func(string) string
		caPEM []byte
		want  string
	}{
		{"no worker", env("SB_POD_MODE", "1"), caPEM, "SB_POD_WORKER"},
		{"no CA mounted", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w"), nil, podWorkerCAPath},
		{"CA file with no certificate", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w"), []byte("not pem"), "no certificate"},
		{"bad port", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_ADOPT_PORT", "70000"), caPEM, "not a port"},
		{"egress proxy by name", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_EGRESS_PROXY", "http://gw.svc:3128"), caPEM, "SB_POD_EGRESS_PROXY"},
		{"egress proxy with a user", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_EGRESS_PROXY", "http://u:p@10.96.0.40:3128"), caPEM, "SB_POD_EGRESS_PROXY"},
		{"egress proxy over https", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_EGRESS_PROXY", "https://10.96.0.40:3128"), caPEM, "SB_POD_EGRESS_PROXY"},
		{"egress proxy with no port", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_EGRESS_PROXY", "http://10.96.0.40"), caPEM, "SB_POD_EGRESS_PROXY"},
		{"egress proxy with a path", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", "SB_POD_EGRESS_PROXY", "http://10.96.0.40:3128/x"), caPEM, "SB_POD_EGRESS_PROXY"},
		{"a confidential guest", env("SB_POD_MODE", "1", "SB_POD_WORKER", "w", toolboxProfileEnv, "open"), caPEM, "never on a confidential guest"},
	}
	for _, tc := range bad {
		files[podWorkerCAPath] = tc.caPEM
		if tc.caPEM == nil {
			delete(files, podWorkerCAPath)
		}
		if _, err := loadPodMode(tc.env, read); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: loadPodMode = %v, want an error with %q", tc.name, err, tc.want)
		}
	}
}

func TestServeIdentity(t *testing.T) {
	dir := t.TempDir()
	old := podTokenPath
	podTokenPath = dir + "/token"
	t.Cleanup(func() { podTokenPath = old })

	rec := httptest.NewRecorder()
	serveIdentity(rec, httptest.NewRequest(http.MethodGet, podtrust.IdentityPath, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no token file = %d, want 503", rec.Code)
	}
	if err := os.WriteFile(podTokenPath, []byte("jwt.from.kubelet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	serveIdentity(rec, httptest.NewRequest(http.MethodGet, podtrust.IdentityPath, nil))
	var id podtrust.Identity
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &id) != nil || id.Token != "jwt.from.kubelet" {
		t.Fatalf("identity = %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("identity answer may be cached")
	}
	rec = httptest.NewRecorder()
	serveIdentity(rec, httptest.NewRequest(http.MethodPost, podtrust.IdentityPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", rec.Code)
	}
}

func TestPodPlainHandlerServesHealthOnly(t *testing.T) {
	var reached []string
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = append(reached, r.URL.Path) })
	h := podPlainHandler(api)
	for _, path := range []string{"/health", "/files", "/exec", "/", "/proxy/8080/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer tok")
		h.ServeHTTP(rec, req)
		if want := path == "/health"; (rec.Code == http.StatusNotFound) == want {
			t.Errorf("%s = %d on the plain port", path, rec.Code)
		}
	}
	if !slices.Equal(reached, []string{"/health"}) {
		t.Fatalf("the API was reached for %v on the plain port", reached)
	}
}

// The egress gateway's proxy: read from the pod spec, then set for every
// process toolboxd starts, in both spellings, with loopback going direct.
func TestPodEgressProxyEnv(t *testing.T) {
	caPEM, _ := testCell(t)
	read := func(string) ([]byte, error) { return caPEM, nil }
	m := map[string]string{"SB_POD_MODE": "1", "SB_POD_WORKER": "w", "SB_POD_EGRESS_PROXY": " http://10.96.0.40:3128 "}
	cfg, err := loadPodMode(func(k string) string { return m[k] }, read)
	if err != nil || cfg.egressProxy != "http://10.96.0.40:3128" {
		t.Fatalf("loadPodMode = %+v, %v", cfg, err)
	}
	set := map[string]string{}
	if err := applyPodEgress(cfg, func(k, v string) error { set[k] = v; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if set[k] != "http://10.96.0.40:3128" {
			t.Errorf("%s = %q", k, set[k])
		}
	}
	if set["NO_PROXY"] != podEgressNoProxy || set["no_proxy"] != podEgressNoProxy {
		t.Errorf("no proxy = %q / %q", set["NO_PROXY"], set["no_proxy"])
	}
	if _, ok := set["SB_POD_EGRESS_PROXY"]; ok {
		t.Error("the pod-mode setting itself must not reach the sandbox")
	}
	// No gateway, or not pod mode: nothing set.
	for _, c := range []*podModeConfig{nil, {}} {
		if err := applyPodEgress(c, func(k, v string) error { t.Errorf("set %s", k); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyPodEgress(cfg, func(string, string) error { return os.ErrPermission }); err == nil {
		t.Fatal("a failed setenv must stop toolboxd")
	}
	if validEgressProxy("http://10.96.0.40:0") || validEgressProxy("http://10.96.0.40:3128?x=1") || validEgressProxy("http://[fd00::1]:3128") || validEgressProxy("::") {
		t.Fatal("validEgressProxy accepted a value the worker never writes")
	}
	if !validEgressProxy("http://10.96.0.40:3128/") {
		t.Fatal("a trailing slash is still the proxy")
	}
}

func TestScrubPodEnv(t *testing.T) {
	for _, k := range podEnvKeys {
		t.Setenv(k, "x")
	}
	scrubPodEnv()
	for _, k := range podEnvKeys {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set", k)
		}
	}
}

func newAdopter(t *testing.T, sandboxID string) (*podAdopter, *server, *atomic.Int32) {
	t.Helper()
	withSandboxEnv(t, nil)
	srv := &server{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), parkedMode: true, sandboxID: sandboxID}
	var starts atomic.Int32
	return &podAdopter{srv: srv, logger: srv.logger, sandboxID: sandboxID, startCommand: func() { starts.Add(1) }}, srv, &starts
}

func postAdopt(t *testing.T, h http.Handler, frame any) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(frame)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, podtrust.AdoptPath, bytes.NewReader(body)))
	return rec
}

func TestPodAdopt(t *testing.T) {
	a, srv, starts := newAdopter(t, "sb-pod")
	if srv.servingRequests() {
		t.Fatal("a pod-mode agent serves before it is adopted")
	}
	frame := readyproto.AdoptFrame{Event: readyproto.EventAdopt, SandboxID: "sb-pod", Token: "tok-1", Nonce: "n1", Env: map[string]string{"BANK_SECRET": envCanary}}

	rec := postAdopt(t, a, frame)
	if rec.Code != http.StatusOK {
		t.Fatalf("first adopt = %d %s", rec.Code, rec.Body)
	}
	var ack readyproto.ReadySignal
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil || !readyproto.EnvDigestMatches("n1", frame.Env, ack.EnvDigest) || ack.Token != "tok-1" {
		t.Fatalf("ack = %+v, %v", ack, err)
	}
	if !srv.servingRequests() || starts.Load() != 1 {
		t.Fatalf("after adopt: serving=%v, command starts=%d", srv.servingRequests(), starts.Load())
	}
	if got := sandboxEnv.Environ(nil); !slices.Equal(got, []string{"BANK_SECRET=" + envCanary}) {
		t.Fatalf("env = %v", got)
	}

	// The same token again (a retry, or a start sending the env again):
	// applied again, the command not started twice.
	frame.Env = map[string]string{"REGION": "eu"}
	frame.Nonce = "n2"
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusOK || starts.Load() != 1 {
		t.Fatalf("repeat adopt = %d, starts=%d", rec.Code, starts.Load())
	}
	if got := sandboxEnv.Environ(nil); !slices.Equal(got, []string{"REGION=eu"}) {
		t.Fatalf("env after the repeat = %v (it replaces, not merges)", got)
	}

	// Another token never replaces the first.
	other := frame
	other.Token = "tok-2"
	if rec := postAdopt(t, a, other); rec.Code != http.StatusConflict {
		t.Fatalf("adopt with another token = %d", rec.Code)
	}
	if _, tok := srv.identity(); tok != "tok-1" {
		t.Fatalf("token = %q after another adopt", tok)
	}
}

func TestPodAdoptRefusals(t *testing.T) {
	a, srv, starts := newAdopter(t, "sb-pod")
	good := readyproto.AdoptFrame{SandboxID: "sb-pod", Token: "tok", Nonce: "n"}
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		code   int
	}{
		{"another path", http.MethodPost, "/v1/other", "{}", http.StatusNotFound},
		{"not POST", http.MethodGet, podtrust.AdoptPath, "", http.StatusMethodNotAllowed},
		{"not JSON", http.MethodPost, podtrust.AdoptPath, "{", http.StatusBadRequest},
		{"no token", http.MethodPost, podtrust.AdoptPath, `{"sandbox_id":"sb-pod","token":" "}`, http.StatusBadRequest},
		{"another sandbox", http.MethodPost, podtrust.AdoptPath, `{"sandbox_id":"sb-other","token":"tok"}`, http.StatusConflict},
		{"env the store refuses", http.MethodPost, podtrust.AdoptPath, `{"sandbox_id":"sb-pod","token":"tok","env":{"BAD=KEY":"v"}}`, http.StatusBadRequest},
		{"too big", http.MethodPost, podtrust.AdoptPath, `{"token":"` + strings.Repeat("x", maxAdoptBytes) + `"}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code != tc.code {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.code)
		}
		if strings.Contains(rec.Body.String(), "BAD=KEY") {
			t.Errorf("%s: the answer repeats the env", tc.name)
		}
	}
	if srv.servingRequests() || starts.Load() != 0 {
		t.Fatal("a refused adopt changed the agent")
	}
	// A pod parked with no sandbox yet takes any sandbox ID.
	b, _, _ := newAdopter(t, "")
	if rec := postAdopt(t, b, good); rec.Code != http.StatusOK {
		t.Fatalf("adopt of a parked pod = %d", rec.Code)
	}
}

// testCell is a cluster CA made the cluster's own way, and a client
// certificate for node id signed by it.
func testCell(t *testing.T) (caPEM []byte, sign func(id string) tls.Certificate) {
	t.Helper()
	caPEM, keyPEM, err := cluster.GenerateClusterCA("test-cell", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := cluster.ParseClusterCA(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, func(id string) tls.Certificate {
		key, _, err := cluster.NewNodeKey()
		if err != nil {
			t.Fatal(err)
		}
		_, leaf, err := ca.SignNodeCert(cluster.NodeCertRequest{PublicKey: key.Public(), NodeID: id, Role: "worker"})
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
	}
}

// The whole adopt path over a real mTLS listener: only the named worker's
// certificate gets an answer.
func TestPodAdoptOverMTLS(t *testing.T) {
	caPEM, sign := testCell(t)
	cas, err := podtrust.LoadCAs(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	withSandboxEnv(t, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &server{logger: logger, parkedMode: true, sandboxID: "sb-pod", deferredCmd: []string{"sleep", "1"}}
	var started atomic.Int32
	old := startUserCommandFn
	startUserCommandFn = func(_ *slog.Logger, args []string) {
		if slices.Equal(args, []string{"sleep", "1"}) {
			started.Add(1)
		}
	}
	t.Cleanup(func() { startUserCommandFn = old })

	dir := t.TempDir()
	oldToken := podTokenPath
	podTokenPath = dir + "/token"
	t.Cleanup(func() { podTokenPath = oldToken })
	if err := os.WriteFile(podTokenPath, []byte("pod-bound-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	addr, err := startPodAdopt(logger, srv, &podModeConfig{worker: "worker-0", cas: cas, port: 0, sandboxID: "sb-pod"}, srv.routes())
	if err != nil {
		t.Fatal(err)
	}
	base := "https://127.0.0.1:" + portOf(t, addr)
	url := base + podtrust.AdoptPath
	clientFor := func(cert *tls.Certificate) *http.Client {
		cfg := &tls.Config{InsecureSkipVerify: true} // the worker pins this key (kubepod), not tested here
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	post := func(cert *tls.Certificate) (*http.Response, error) {
		body, _ := json.Marshal(readyproto.AdoptFrame{SandboxID: "sb-pod", Token: "tok", Nonce: "n", Env: map[string]string{"A": "b"}})
		return clientFor(cert).Post(url, "application/json", bytes.NewReader(body))
	}

	// Who the pod is: only for its own worker.
	if resp, err := clientFor(ptrTo(sign("worker-7"))).Get(base + podtrust.IdentityPath); err == nil {
		resp.Body.Close()
		t.Fatalf("another worker got the pod's identity token: %d", resp.StatusCode)
	}
	resp, err := clientFor(ptrTo(sign("worker-0"))).Get(base + podtrust.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	var id podtrust.Identity
	_ = json.NewDecoder(resp.Body).Decode(&id)
	resp.Body.Close()
	if id.Token != "pod-bound-jwt" {
		t.Fatalf("identity = %+v", id)
	}

	for name, cert := range map[string]*tls.Certificate{"no certificate": nil, "another worker": ptrTo(sign("worker-7"))} {
		if resp, err := post(cert); err == nil {
			resp.Body.Close()
			t.Errorf("%s: got %d, want the handshake refused", name, resp.StatusCode)
		}
	}
	if srv.servingRequests() {
		t.Fatal("adopted by a caller that is not its worker")
	}
	resp, err = post(ptrTo(sign("worker-0")))
	if err != nil {
		t.Fatalf("its own worker: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !srv.servingRequests() {
		t.Fatalf("its own worker's adopt = %d, serving=%v", resp.StatusCode, srv.servingRequests())
	}
	// The token-protected API is on this listener: with the token, from
	// the worker.
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err = clientFor(ptrTo(sign("worker-0"))).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the toolbox API over mTLS = %v, %v", resp, err)
	}
	resp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for started.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if started.Load() != 1 {
		t.Fatal("the held-back command did not start after the adopt")
	}
}

func ptrTo[T any](v T) *T { return &v }

func portOf(t *testing.T, addr net.Addr) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestStartPodAdoptErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := startPodAdopt(logger, &server{}, &podModeConfig{worker: ""}, nil); err == nil {
		t.Error("no worker: want an error")
	}
	caPEM, _ := testCell(t)
	cas, _ := podtrust.LoadCAs(caPEM)
	old := netListenFn
	t.Cleanup(func() { netListenFn = old })
	netListenFn = func(string, string) (net.Listener, error) { return nil, errors.New("port taken") }
	if _, err := startPodAdopt(logger, &server{}, &podModeConfig{worker: "w", cas: cas}, nil); err == nil || !strings.Contains(err.Error(), "port taken") {
		t.Errorf("listen failure = %v", err)
	}
}

// main in pod mode holds the image's command back until its worker adopts
// it: run toolboxd's main with a command that leaves a marker file. Before
// the adopt, no marker (the command would run without its env); after it,
// the marker. (Review of #1489: removing the line that parks pod mode in
// main broke nothing before this test.)
func TestMainPodModeHoldsTheCommandUntilAdopted(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	caPEM, sign := testCell(t)
	dir := t.TempDir()
	caPath := dir + "/ca.crt"
	marker := dir + "/command-ran"
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	toolboxPort := testport.Reserve(t, false)
	adoptPort := testport.Reserve(t, false)
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainPodModeHolds")
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS_POD_HOLD=1",
		"POD_HOLD_MARKER="+marker,
		"SB_POD_MODE=1",
		"SB_POD_WORKER=worker-0",
		"POD_HOLD_CA="+caPath, // read by the helper below, not by toolboxd
		"SB_POD_ADOPT_PORT="+strconv.Itoa(adoptPort),
		"SB_TOOLBOX_PORT="+strconv.Itoa(toolboxPort),
		"SB_SANDBOX_ID=sb-pod",
		"SB_RECORDING_DIR="+dir+"/recordings",
		"SB_CLONE_GEN_PATH="+dir+"/clonegen",
	)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// A child toolboxd started could still hold the output pipe after the
	// kill; do not wait on it.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	cert := sign("worker-0")
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // the server's own identity is M4 PR 4's
		Certificates:       []tls.Certificate{cert},
	}}}
	adoptURL := "https://127.0.0.1:" + strconv.Itoa(adoptPort) + podtrust.AdoptPath
	healthURL := "http://127.0.0.1:" + strconv.Itoa(toolboxPort) + "/health"
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := http.Get(healthURL)
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("toolboxd never came up: %v\n%s", err, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Up and serving /health, adopt listener open: give a command that was
	// not held back ample time to run.
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("the image's command ran before the worker adopted the pod\n%s", out.String())
	}

	body, _ := json.Marshal(readyproto.AdoptFrame{SandboxID: "sb-pod", Token: "tok", Nonce: "n"})
	resp, err := client.Post(adoptURL, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("adopt: %v\n%s", err, out.String())
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("adopt = %d", resp.StatusCode)
	}
	// Adopted: the API answers on the mTLS listener, never on the plain
	// port, token or not.
	plain, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(toolboxPort)+"/", nil)
	plain.Header.Set("Authorization", "Bearer tok")
	if resp, err := http.DefaultClient.Do(plain); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("the API on the plain port after the adopt = %v, %v; want 404", resp, err)
	} else {
		resp.Body.Close()
	}
	overTLS, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(adoptPort)+"/", nil)
	overTLS.Header.Set("Authorization", "Bearer tok")
	if resp, err := client.Do(overTLS); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the API over mTLS after the adopt = %v, %v; want 200", resp, err)
	} else {
		resp.Body.Close()
	}
	for {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the image's command did not run after the adopt\n%s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHelperProcessMainPodModeHolds(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_POD_HOLD") != "1" {
		return
	}
	// toolboxd reads the CA only from the fixed path the pod spec mounts;
	// a test cannot write there, so it moves the path in this process.
	podWorkerCAPath = os.Getenv("POD_HOLD_CA")
	os.Args = []string{"toolboxd", "sh", "-c", "touch " + os.Getenv("POD_HOLD_MARKER")}
	main()
	os.Exit(0)
}

// A pod-mode toolboxd whose settings are missing exits at once instead of
// serving with no way to be adopted.
func TestMainPodModeExitsWithoutSettings(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainPodMode")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_POD_MODE=1", "SB_POD_MODE=1", "SB_POD_WORKER=")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "SB_POD_WORKER") {
		t.Fatalf("pod mode with no worker: %v: %s; want exit 1 naming SB_POD_WORKER", err, out)
	}
}

func TestHelperProcessMainPodMode(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_POD_MODE") != "1" {
		return
	}
	os.Args = []string{"toolboxd"}
	main()
	os.Exit(0)
}

// A warm pool's parked pod has no sandbox ID: its first adopt names the
// sandbox and binds it, as if the pod were made for it, before the env,
// the token or the command. No later adopt can name another sandbox, even
// with the same token, and an adopt that names none is refused.
func TestParkedPodAdoptBindsTheFirstSandbox(t *testing.T) {
	a, srv, starts := newAdopter(t, "")
	var set []string
	a.setenv = func(k, v string) error { set = append(set, k+"="+v); return nil }
	if rec := postAdopt(t, a, readyproto.AdoptFrame{Token: "tok", Nonce: "n"}); rec.Code != http.StatusBadRequest || starts.Load() != 0 {
		t.Fatalf("adopt naming no sandbox = %d, starts %d", rec.Code, starts.Load())
	}
	frame := readyproto.AdoptFrame{SandboxID: "sb-warm", Token: "tok", Nonce: "n"}
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusOK || starts.Load() != 1 {
		t.Fatalf("first adopt = %d %s, starts %d", rec.Code, rec.Body, starts.Load())
	}
	if id, _ := srv.identity(); id != "sb-warm" || a.sandboxID != "sb-warm" || !slices.Equal(set, []string{"SB_SANDBOX_ID=sb-warm"}) {
		t.Fatalf("bound to %q (adopter %q), env %v", id, a.sandboxID, set)
	}
	other := frame
	other.SandboxID = "sb-other"
	if rec := postAdopt(t, a, other); rec.Code != http.StatusConflict {
		t.Fatalf("same token, another sandbox = %d", rec.Code)
	}
	if rec := postAdopt(t, a, frame); rec.Code != http.StatusOK || len(set) != 1 {
		t.Fatalf("repeat adopt = %d, env set %v", rec.Code, set)
	}
	if id, _ := srv.identity(); id != "sb-warm" {
		t.Fatalf("sandbox after the refused adopt = %q", id)
	}
}

func TestParkedPodAdoptEnvFailureBindsNothing(t *testing.T) {
	a, _, starts := newAdopter(t, "")
	a.setenv = func(string, string) error { return errors.New("no env") }
	if rec := postAdopt(t, a, readyproto.AdoptFrame{SandboxID: "sb-warm", Token: "tok", Nonce: "n"}); rec.Code != http.StatusBadRequest || starts.Load() != 0 {
		t.Fatalf("adopt = %d, starts %d", rec.Code, starts.Load())
	}
	if a.sandboxID != "" {
		t.Fatalf("bound to %q though the env could not be set", a.sandboxID)
	}
}
