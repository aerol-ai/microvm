package kubepod

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/aerol-ai/microvm/internal/identity/identitytest"
	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/podtrust/podtrusttest"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

const (
	secretToken = "tok-NEVER-ON-THE-WIRE-IN-CLEAR"
	secretEnv   = "env-canary-3f9a"
)

// fakeToolboxd is a pod's toolboxd as the worker sees it: the real mTLS
// check (podtrust.ServerConfig), an identity answer the test chooses, and
// an adopt that records what it got and acks like toolboxd.
type fakeToolboxd struct {
	t      *testing.T
	ln     net.Listener
	srv    *http.Server
	port   int
	mu     sync.Mutex
	calls  []string // paths, in order
	frames []readyproto.AdoptFrame
	bodies []string
	// identity is the token to answer with ("" answers 503); ack edits
	// the adopt's answer.
	identity func() string
	ack      func(*readyproto.ReadySignal)
	// The lease, kept as cmd/toolboxd pod_lease.go keeps it, on a clock of
	// the pod's own (clockOrigin plus clockOffset), which shares nothing
	// with the worker's. leaseCap > 0 makes the pod fenced: its adopt then
	// needs a live lease. leaseStatus answers every renewal with that
	// status instead; leaseEdit edits an answer; leaseHold, when set, holds
	// each renewal until it is closed.
	leaseBoot   string
	leaseCap    time.Duration
	leaseUntil  time.Duration
	clockOrigin time.Time
	clockOffset time.Duration
	leaseGrants []podtrust.LeaseGrant
	leaseStatus int
	leaseEdit   func(*podtrust.LeaseState)
	leaseHold   chan struct{}
}

// podClock is the fake pod's lease clock. Callers hold f.mu.
func (f *fakeToolboxd) podClock() time.Duration {
	return time.Since(f.clockOrigin) + f.clockOffset
}

// leaseEndsAt is when, on the real clock, the fake pod's lease runs out.
func (f *fakeToolboxd) leaseEndsAt() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clockOrigin.Add(f.leaseUntil - f.clockOffset)
}

func (f *fakeToolboxd) grants() []podtrust.LeaseGrant {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]podtrust.LeaseGrant(nil), f.leaseGrants...)
}

func (f *fakeToolboxd) serveLease(w http.ResponseWriter, body []byte) {
	var g podtrust.LeaseGrant
	_ = json.Unmarshal(body, &g)
	f.mu.Lock()
	hold := f.leaseHold
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leaseGrants = append(f.leaseGrants, g)
	if f.leaseStatus != 0 {
		http.Error(w, "lease refused", f.leaseStatus)
		return
	}
	now := f.podClock()
	if g.Boot == f.leaseBoot && g.UntilMs > 0 {
		until := min(time.Duration(g.UntilMs)*time.Millisecond, now+f.leaseCap)
		if until > now && until > f.leaseUntil {
			f.leaseUntil = until
		}
	}
	st := podtrust.LeaseState{Boot: f.leaseBoot, NowMs: now.Milliseconds(), UntilMs: f.leaseUntil.Milliseconds()}
	if f.leaseEdit != nil {
		f.leaseEdit(&st)
	}
	_ = json.NewEncoder(w).Encode(st)
}

func (f *fakeToolboxd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.URL.Path)
	f.bodies = append(f.bodies, string(body)+r.Header.Get("Authorization"))
	identity, ackEdit := f.identity, f.ack
	f.mu.Unlock()
	switch r.URL.Path {
	case podtrust.IdentityPath:
		tok := identity()
		if tok == "" {
			http.Error(w, "no token", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(podtrust.Identity{Token: tok})
	case podtrust.LeasePath:
		f.serveLease(w, body)
	case podtrust.AdoptPath:
		var fr readyproto.AdoptFrame
		_ = json.Unmarshal(body, &fr)
		f.mu.Lock()
		if f.leaseCap > 0 && f.leaseUntil <= f.podClock() {
			f.mu.Unlock()
			http.Error(w, "adopt: no live lease", http.StatusPreconditionFailed)
			return
		}
		f.frames = append(f.frames, fr)
		f.mu.Unlock()
		ack := readyproto.ReadySignal{Event: readyproto.EventReady, SandboxID: fr.SandboxID, Token: fr.Token, Nonce: fr.Nonce, EnvDigest: readyproto.EnvDigest(fr.Nonce, fr.Env)}
		if ackEdit != nil {
			ackEdit(&ack)
		}
		_ = json.NewEncoder(w).Encode(ack)
	default:
		if r.Header.Get("Authorization") != "Bearer "+secretToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

func (f *fakeToolboxd) snapshot() (calls []string, frames []readyproto.AdoptFrame, bodies []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...), append([]readyproto.AdoptFrame(nil), f.frames...), append([]string(nil), f.bodies...)
}

// serve starts (or, after stop, starts again on the same port, with a new
// key) the listener. On Linux the port is held from the first serve to the
// end of the test (holdPort), so between a stop and a serve it refuses
// dials, as a pod's port does before toolboxd listens, and nothing else can
// take it.
func (f *fakeToolboxd) serve(pool *podtrustPool) {
	cfg, err := podtrust.ServerConfig(pool.cas, "worker-0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	port := f.port
	f.mu.Unlock()
	if port == 0 {
		port = holdPort(f.t)
	}
	lc := net.ListenConfig{Control: reusePort}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		f.t.Fatal(err)
	}
	// Under mu, and served from a local: a test may start the listener
	// again from another goroutine (TestProofWaitsForToolboxdToListen).
	srv := &http.Server{Handler: f, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second}
	f.mu.Lock()
	f.ln, f.srv = ln, srv
	f.port = ln.Addr().(*net.TCPAddr).Port
	f.mu.Unlock()
	go func() { _ = srv.ServeTLS(ln, "", "") }()
}

func (f *fakeToolboxd) stop() {
	f.mu.Lock()
	srv, ln := f.srv, f.ln
	f.mu.Unlock()
	_ = srv.Close()
	// srv.Close closes only the listeners Serve has picked up. A stop right
	// after a serve can run before the ServeTLS goroutine does, and the
	// port then still listened when stop returned: a dial that wanted the
	// refusal was accepted instead.
	_ = ln.Close()
}

// podtrustPool is a cell CA in the cluster's shape, and worker-0's node
// certificate signed by it. podtrusttest, not internal/cluster: the kind
// test binary is built without cgo, and the cluster package needs cgo
// through the store.
type podtrustPool struct {
	cas    *x509.CertPool
	worker tls.Certificate
}

func newPodtrustPool(t *testing.T) *podtrustPool {
	t.Helper()
	cell := podtrusttest.NewCell(t)
	pool, err := podtrust.LoadCAs(cell.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	worker, _, _ := cell.Node(t, "worker-0", "worker")
	return &podtrustPool{cas: pool, worker: worker}
}

// harness is the fake API server, a token issuer the fake API publishes as
// the cluster's service-account issuer, a cell CA with worker-0's
// certificate, a fake toolboxd at 127.0.0.1, and a driver using them all
// with the real hand-over.
type harness struct {
	f      *fakeAPI
	d      *Driver
	iss    *identitytest.Issuer
	tb     *fakeToolboxd
	pool   *podtrustPool
	issuer string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, nil)
}

// newHarnessWith is newHarness with edit applied to the driver's config.
func newHarnessWith(t *testing.T, edit func(*Config)) *harness {
	t.Helper()
	h := &harness{f: newFakeAPI(t), iss: identitytest.New(t)}
	h.issuer = "https://kubernetes.default.svc.cluster.local"
	h.f.setOIDC(h.issuer, h.iss.JWKS(), false)
	h.pool = newPodtrustPool(t)
	h.tb = &fakeToolboxd{t: t, leaseBoot: "boot-1", clockOrigin: time.Now(), clockOffset: 7 * time.Hour}
	h.tb.identity = func() string { return h.tokenFor(h.currentUID(), nil) }
	h.tb.serve(h.pool)
	t.Cleanup(h.tb.stop)
	h.f.setKubelet(func(p *Pod) {
		if p.Status == nil || p.Status.Phase == "" || p.Status.Phase == PhasePending {
			p.Status = &PodStatus{Phase: PhaseRunning, PodIP: "127.0.0.1", ContainerStatuses: []ContainerStatus{{
				Name: sandboxContainer, State: ContainerState{Running: &StateRunning{}},
			}}}
		}
	})
	h.f.setGoneAfter(0)
	h.d = newTestDriver(t, h.f, func(c *Config) {
		c.AdoptPort = h.tb.port
		worker := h.pool.worker
		c.ClientCertificate = func() (*tls.Certificate, error) { return &worker, nil }
		if edit != nil {
			edit(c)
		}
	})
	h.d.handOverFn = h.d.handOver
	return h
}

func (h *harness) currentUID() string {
	if p := h.f.get(testNS, testPod); p != nil {
		return p.Metadata.UID
	}
	return ""
}

// tokenFor is a pod-bound projected token as the kubelet mints it, for
// testID with uid, edited by edit.
func (h *harness) tokenFor(uid string, edit func(map[string]any)) string {
	now := time.Now()
	claims := map[string]any{
		"iss": h.issuer,
		"aud": []string{podtrust.TokenAudience},
		"sub": "system:serviceaccount:" + testNS + ":default",
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      testNS,
			"pod":            map[string]any{"name": testPod, "uid": uid},
			"serviceaccount": map[string]any{"name": "default", "uid": "sa-uid"},
		},
	}
	if edit != nil {
		edit(claims)
	}
	return h.iss.Mint(h.tb.t, claims)
}

func (h *harness) create(t *testing.T) error {
	t.Helper()
	req := testReq
	req.Env = map[string]string{"BANK_SECRET": secretEnv}
	_, err := h.d.Create(context.Background(), req, testID, secretToken, nil)
	return err
}

func TestCreateProvesThePodThenAdopts(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatalf("Create: %v", err)
	}
	calls, frames, _ := h.tb.snapshot()
	if len(calls) < 2 || calls[0] != podtrust.IdentityPath || calls[1] != podtrust.AdoptPath {
		t.Fatalf("calls = %v: want who-are-you first, then the adopt", calls)
	}
	if len(frames) != 1 || frames[0].Token != secretToken || frames[0].SandboxID != testID || frames[0].Env["BANK_SECRET"] != secretEnv {
		t.Fatalf("adopt frame = %+v", frames)
	}
	// The toolbox API, over the pinned channel, with the token.
	client, base, err := h.d.ToolboxEndpoint(context.Background(), testPod)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("toolbox API over the pinned channel = %v, %v", resp, err)
	}
	resp.Body.Close()
	if calls, _, _ := h.tb.snapshot(); calls[len(calls)-1] != "/" || countOf(calls, podtrust.IdentityPath) != 1 {
		t.Fatalf("calls = %v: the pod is proved once, then its pin is reused", calls)
	}
}

func countOf(s []string, v string) int {
	n := 0
	for _, x := range s {
		if x == v {
			n++
		}
	}
	return n
}

// An impostor at the pod's address (or a pod that is not this one) gets
// nothing: no adopt, no toolbox token, no env. The create fails and its pod
// is removed.
func TestImpostorGetsNothing(t *testing.T) {
	unpublished := func(h *harness) identitytest.Key { return h.iss.NewKey(t, jose.RS256) }
	cases := []struct {
		name  string
		token func(h *harness) string
	}{
		{"no token at all", func(*harness) string { return "" }},
		{"not a token", func(*harness) string { return "not.a.jwt" }},
		{"another pod's name", func(h *harness) string {
			return h.tokenFor(h.currentUID(), func(c map[string]any) {
				c["kubernetes.io"].(map[string]any)["pod"] = map[string]any{"name": "sb-ffffffffffffffff", "uid": h.currentUID()}
			})
		}},
		{"an earlier pod of the same name (another UID)", func(h *harness) string { return h.tokenFor("uid-older", nil) }},
		{"another namespace", func(h *harness) string {
			return h.tokenFor(h.currentUID(), func(c map[string]any) { c["kubernetes.io"].(map[string]any)["namespace"] = "default" })
		}},
		{"expired", func(h *harness) string {
			return h.tokenFor(h.currentUID(), func(c map[string]any) {
				c["exp"] = time.Now().Add(-time.Minute).Unix()
				c["iat"] = time.Now().Add(-11 * time.Minute).Unix()
				c["nbf"] = c["iat"]
			})
		}},
		{"another audience", func(h *harness) string {
			return h.tokenFor(h.currentUID(), func(c map[string]any) { c["aud"] = []string{"https://kubernetes.default.svc"} })
		}},
		{"another issuer", func(h *harness) string {
			return h.tokenFor(h.currentUID(), func(c map[string]any) { c["iss"] = "https://elsewhere.example" })
		}},
		{"signed by a key the cluster does not publish", func(h *harness) string {
			k := unpublished(h)
			return h.iss.MintWith(t, map[string]any{
				"iss": h.issuer, "aud": []string{podtrust.TokenAudience}, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
				"kubernetes.io": map[string]any{"namespace": testNS, "pod": map[string]any{"name": testPod, "uid": h.currentUID()}},
			}, identitytest.MintOptions{Key: &k})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.tb.identity = func() string { return tc.token(h) }
			err := h.create(t)
			if err == nil {
				t.Fatal("Create with a pod that did not prove itself succeeded")
			}
			calls, frames, bodies := h.tb.snapshot()
			if len(frames) != 0 || countOf(calls, podtrust.AdoptPath) != 0 {
				t.Fatalf("the impostor got an adopt: %+v", frames)
			}
			for _, b := range bodies {
				if strings.Contains(b, secretToken) || strings.Contains(b, secretEnv) {
					t.Fatalf("the impostor got the token or env: %q", b)
				}
			}
			if h.f.get(testNS, testPod) != nil || hasSpec(h.d, testID) {
				t.Error("the failed create left its pod or spec")
			}
		})
	}
}

// Once proved, the pod's key is pinned: a server at the same address with
// another key gets no call, the toolbox token included.
func TestPinnedKeyRefusesAnotherServer(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatal(err)
	}
	client, base, err := h.d.ToolboxEndpoint(context.Background(), testPod)
	if err != nil {
		t.Fatal(err)
	}
	// Something else takes the pod's address: same port, a new key.
	h.tb.stop()
	before, _, _ := h.tb.snapshot()
	h.tb.serve(h.pool)
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	if resp, err := client.Do(req); err == nil || !errors.Is(err, podtrust.ErrKeyNotPinned) && !strings.Contains(err.Error(), "pinned") {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("a call to a server with another key = %v; want the pin to refuse it", err)
	}
	// A start of the running pod re-sends the token on the same pin: refused.
	_, err = h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil)
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("re-adopt through another server = %v; want the pin to refuse it", err)
	}
	if after, _, _ := h.tb.snapshot(); len(after) != len(before) {
		t.Fatalf("the new server got calls %v", after[len(before):])
	}
}

func TestAdoptAckMustMatch(t *testing.T) {
	cases := map[string]func(*readyproto.ReadySignal){
		"another token":           func(a *readyproto.ReadySignal) { a.Token = "other" },
		"another sandbox":         func(a *readyproto.ReadySignal) { a.SandboxID = "sb-other" },
		"an env it does not hold": func(a *readyproto.ReadySignal) { a.EnvDigest = "00" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.tb.ack = edit
			if err := h.create(t); !errors.Is(err, ErrAdoptRefused) {
				t.Fatalf("Create = %v, want ErrAdoptRefused", err)
			}
			if h.f.get(testNS, testPod) != nil {
				t.Error("pod left after a refused adopt")
			}
		})
	}
}

func TestStartWithIdentityEnvProvesTheNewPod(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatal(err)
	}
	if err := h.d.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	load := func(context.Context) (map[string]string, error) { return map[string]string{"AFTER": "restart"}, nil }
	st, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, load)
	if err != nil || st.ContainerIP == "" {
		t.Fatalf("StartWithIdentityEnv = %+v, %v", st, err)
	}
	calls, frames, _ := h.tb.snapshot()
	if countOf(calls, podtrust.IdentityPath) != 2 || len(frames) != 2 || frames[1].Env["AFTER"] != "restart" {
		t.Fatalf("calls %v frames %+v: the new pod is proved again and gets the env again", calls, frames)
	}
	// StartWithIdentity: no env.
	if _, err := h.d.StartWithIdentity(context.Background(), testPod, testID, secretToken); err != nil {
		t.Fatal(err)
	}

	t.Run("the env cannot be read: nothing starts", func(t *testing.T) {
		if err := h.d.Stop(context.Background(), testPod); err != nil {
			t.Fatal(err)
		}
		creates := h.f.count("POST ")
		bad := func(context.Context) (map[string]string, error) { return nil, errors.New("sealed row unreadable") }
		if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, bad); err == nil {
			t.Fatal("want an error")
		}
		if h.f.count("POST ") != creates {
			t.Fatal("a pod was made though the env could not be read")
		}
	})
	t.Run("a failed hand-over stops the pod again", func(t *testing.T) {
		h.tb.identity = func() string { return "" }
		if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil); err == nil {
			t.Fatal("want an error")
		}
		if h.f.get(testNS, testPod) != nil {
			t.Fatal("the unadopted pod is still running")
		}
		if !hasSpec(h.d, testID) {
			t.Fatal("the stopped sandbox lost its spec")
		}
	})
	if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, " ", nil); err == nil {
		t.Fatal("start with no token: want an error")
	}
}

func TestVerifierSetup(t *testing.T) {
	h := newHarness(t)
	h.f.setOIDC(h.issuer, h.iss.JWKS(), true)
	if err := h.create(t); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("Create with discovery down = %v", err)
	}
	// Not remembered: the next create sets up and works.
	h.f.setOIDC(h.issuer, h.iss.JWKS(), false)
	if err := h.create(t); err != nil {
		t.Fatalf("Create after discovery came back: %v", err)
	}

	h2 := newHarness(t)
	h2.f.setOIDC("", h2.iss.JWKS(), false)
	if err := h2.create(t); err == nil || !strings.Contains(err.Error(), "no issuer") {
		t.Fatalf("Create with no issuer = %v", err)
	}
}

func TestToolboxEndpointRefusals(t *testing.T) {
	h := newHarness(t)
	if _, _, err := h.d.ToolboxEndpoint(context.Background(), testPod); err == nil {
		t.Fatal("no pod: want an error")
	}
	h.f.setKubelet(nil) // the pod stays pending
	h.f.put(withPhase(podOf("worker-0", testID), PhasePending))
	if _, _, err := h.d.ToolboxEndpoint(context.Background(), testPod); err == nil {
		t.Fatal("pod not running: want an error")
	}
	if _, err := h.d.link(context.Background(), testPod, "", ""); err == nil {
		t.Fatal("no UID or address: want an error")
	}
	if _, err := h.d.Create(context.Background(), testReq, "sb-1111111111111111", "", nil); err == nil {
		t.Fatal("create with no toolbox token: want an error")
	}
	// A pod that does not answer TLS at all.
	h.d.cfg.AdoptPort = 1
	if err := h.d.handOver(context.Background(), &Pod{Metadata: ObjectMeta{Name: testPod, UID: "uid-x"}}, "127.0.0.1", testID, secretToken, nil); err == nil {
		t.Fatal("unreachable pod: want an error")
	}
}
