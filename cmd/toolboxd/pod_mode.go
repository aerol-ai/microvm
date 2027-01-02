package main

import (
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

// Pod mode (plans/security-gaps-m1-m4.md §6.2, eng review D8). The sandbox
// is a Kubernetes pod whose spec is stored in etcd, so toolboxd boots with
// no token and no env. It starts parked: the image's command waits. Its
// worker reaches it over an mTLS listener (podtrust) that admits only the
// worker its spec names, signed by the cell's worker CA. On that listener,
// before anything secret, the worker asks who this pod is (IdentityPath)
// and checks the pod-bound service-account token it gets; then it pins
// this listener's key and adopts the pod: the adopt call carries the
// toolbox token and the env. A fenced sandbox's lease is renewed on this
// listener too, before the adopt and then while its worker owns it
// (pod_lease.go). The token-protected toolbox API is served on
// this listener only; the plain port answers /health and nothing else, so
// no token ever crosses the network in clear.
//
// The spec gives toolboxd these, none of them secret:
//
//	SB_SANDBOX_ID          the sandbox's ID; not set on a pod of the warm
//	                       pool, parked with no sandbox yet: its first adopt
//	                       names the sandbox and binds the pod to it
//	SB_POD_MODE=1          turns pod mode on
//	SB_POD_WORKER          the node ID of the worker that made the pod
//	SB_POD_ADOPT_PORT      the mTLS listener's port (podtrust.DefaultAdoptPort)
//	SB_POD_LEASE_MS        set only for a fenced sandbox: the most one lease
//	                       renewal may give (pod_lease.go)
//	SB_POD_EGRESS_PROXY    the egress gateway's proxy, http://<ip>:<port>
//	                       (pod mode's egress): toolboxd sets HTTP_PROXY and
//	                       HTTPS_PROXY from it (podEgressEnv)
//
// and mounts the worker CA (a ConfigMap) and the projected token at fixed
// paths (podtrust.WorkerCADir, podtrust.TokenDir), which toolboxd reads and
// nothing in the image's own env can move. A pod-mode toolboxd that cannot
// load them exits at once: the pod fails and its create with it, rather
// than serving with no way to be adopted.

var podEnvKeys = []string{"SB_POD_MODE", "SB_POD_WORKER", "SB_POD_ADOPT_PORT", podtrust.LeaseEnv, podtrust.EgressProxyEnv}

// The fixed paths the pod spec mounts at. Variables only so tests, which
// cannot write there, can point them elsewhere; nothing in production
// sets them.
var (
	podWorkerCAPath = podtrust.WorkerCADir + "/" + podtrust.WorkerCAFile
	podTokenPath    = podtrust.TokenDir + "/" + podtrust.TokenFile
)

type podModeConfig struct {
	worker string
	cas    *x509.CertPool
	// caFile is the worker CA read again when it changes; nil in a test
	// that sets cas alone.
	caFile *podtrust.CAFile
	port   int
	// sandboxID is the pod's own sandbox (SB_SANDBOX_ID); an adopt must
	// name it. Empty for a pod parked with no sandbox yet.
	sandboxID string
	// lease is the most one lease renewal may give (podtrust.LeaseEnv);
	// zero: the pod has no lease fence (pod_lease.go).
	lease time.Duration
	// exit ends toolboxd once its queued log lines are written (main:
	// exitAfterLogs); nil is podExitFn.
	exit func(code int)
	// egressProxy is the egress gateway's proxy (podtrust.EgressProxyEnv);
	// empty: the pod's traffic is not sent through one.
	egressProxy string
}

// loadPodMode reads the pod-mode settings: nil when pod mode is off.
func loadPodMode(getenv func(string) string, readFile func(string) ([]byte, error)) (*podModeConfig, error) {
	if strings.TrimSpace(getenv("SB_POD_MODE")) != "1" {
		return nil, nil
	}
	if agentSettingsFromInit(getenv) {
		return nil, errors.New("pod mode: never on a confidential guest")
	}
	cfg := &podModeConfig{
		worker:    strings.TrimSpace(getenv("SB_POD_WORKER")),
		port:      podtrust.DefaultAdoptPort,
		sandboxID: strings.TrimSpace(getenv("SB_SANDBOX_ID")),
	}
	if cfg.worker == "" {
		return nil, errors.New("pod mode: SB_POD_WORKER (the worker's node ID) is required")
	}
	path := podWorkerCAPath
	pemBytes, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("pod mode: worker CA %s: %w", path, err)
	}
	// Read again when the mounted file changes (#2797): the cell's root
	// renewed on its own key reaches a running sandbox.
	if cfg.caFile, err = podtrust.NewCAFile(path, pemBytes); err != nil {
		return nil, fmt.Errorf("pod mode: worker CA %s: %w", path, err)
	}
	cfg.cas = cfg.caFile.Pool()
	if p := strings.TrimSpace(getenv("SB_POD_ADOPT_PORT")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("pod mode: SB_POD_ADOPT_PORT %q is not a port", p)
		}
		cfg.port = n
	}
	if v := strings.TrimSpace(getenv(podtrust.LeaseEnv)); v != "" {
		ms, err := strconv.ParseInt(v, 10, 64)
		if err != nil || ms < 1 || time.Duration(ms)*time.Millisecond > podtrust.MaxLease {
			return nil, fmt.Errorf("pod mode: %s %q is not a lease length in milliseconds (1 to %d)", podtrust.LeaseEnv, v, podtrust.MaxLease.Milliseconds())
		}
		cfg.lease = time.Duration(ms) * time.Millisecond
	}
	if v := strings.TrimSpace(getenv(podtrust.EgressProxyEnv)); v != "" {
		if !validEgressProxy(v) {
			return nil, fmt.Errorf("pod mode: %s %q is not http://<IPv4 address>:<port>", podtrust.EgressProxyEnv, v)
		}
		cfg.egressProxy = v
	}
	return cfg, nil
}

// validEgressProxy accepts exactly what the worker writes: http, an IPv4
// address and a port, nothing else.
func validEgressProxy(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "http" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	ap, err := netip.ParseAddrPort(u.Host)
	return err == nil && ap.Addr().Is4() && ap.Port() != 0
}

// podEgressNoProxy is what goes direct, past the proxy: the sandbox's own
// loopback services. Nothing else can (the NetworkPolicy lets the pod
// reach only the gateway).
const podEgressNoProxy = "localhost,127.0.0.1,::1"

// podEgressEnv is the proxy env every process toolboxd starts inherits in
// a pod-mode sandbox with an egress gateway: the image's command, exec,
// sessions, terminals. Both spellings, since tools read one or the other.
// It goes into toolboxd's own environment, under the sandbox's env from
// the adopt (childEnviron lays that over it), so a create that sets its
// own HTTP_PROXY keeps it; such a proxy is not reachable from the pod, so
// that traffic fails, as all traffic past the gateway does.
func podEgressEnv(proxy string) map[string]string {
	if proxy == "" {
		return nil
	}
	return map[string]string{
		"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy,
		"NO_PROXY": podEgressNoProxy, "no_proxy": podEgressNoProxy,
	}
}

// applyPodEgress sets podEgressEnv in toolboxd's environment.
func applyPodEgress(cfg *podModeConfig, setenv func(k, v string) error) error {
	if cfg == nil {
		return nil
	}
	for k, v := range podEgressEnv(cfg.egressProxy) {
		if err := setenv(k, v); err != nil {
			return fmt.Errorf("pod mode: set %s: %w", k, err)
		}
	}
	return nil
}

// loadPodModeFn is loadPodMode on the process; tests replace it.
var loadPodModeFn = func() (*podModeConfig, error) { return loadPodMode(os.Getenv, os.ReadFile) }

// scrubPodEnv keeps the pod-mode settings out of the sandbox's processes:
// they are AerolVM's, not the image's.
func scrubPodEnv() {
	for _, k := range podEnvKeys {
		_ = os.Unsetenv(k)
	}
}

var (
	errAdoptNoToken      = errors.New("adopt: a token is required")
	errAdoptOtherSandbox = errors.New("adopt: this pod belongs to another sandbox")
	errAdoptNoSandbox    = errors.New("adopt: a parked pod is adopted only for a sandbox, by its ID")
)

// maxAdoptBytes bounds an adopt call: env of a few hundred KB at most.
const maxAdoptBytes = 1 << 20

// podAdopter serves the adopt call. Its lock makes "is it adopted, by
// which token" and the adopt itself one step, so two adopts at once never
// both win.
type podAdopter struct {
	srv    *server
	logger *slog.Logger
	// sandboxID is the pod's sandbox. Empty for a pod of the warm pool,
	// parked with none: its first adopt names it, and from then on it is
	// bound like a pod made for that sandbox (guarded by mu).
	sandboxID string
	// setenv puts the sandbox ID a parked pod is adopted for into
	// toolboxd's environment, which every process it starts inherits, as a
	// pod made for the sandbox has it from its spec; nil is os.Setenv.
	setenv func(k, v string) error
	// startCommand starts the held-back image command; once, on the first
	// adopt.
	startCommand func()
	// lease is the pod's lease fence (nil: it has none). With one, an
	// adopt needs a live grant, so nothing of the sandbox runs without it.
	lease *podLease

	mu      sync.Mutex
	started sync.Once
}

func (a *podAdopter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != podtrust.AdoptPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "adopt: POST only", http.StatusMethodNotAllowed)
		return
	}
	var frame readyproto.AdoptFrame
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdoptBytes)).Decode(&frame); err != nil {
		http.Error(w, "adopt: the body is not an adopt frame", http.StatusBadRequest)
		return
	}
	ack, first, err := a.adopt(frame)
	switch {
	case errors.Is(err, errAdoptedElsewhere), errors.Is(err, errAdoptOtherSandbox):
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case errors.Is(err, errAdoptNoLease):
		http.Error(w, err.Error(), http.StatusPreconditionFailed)
		return
	case err != nil:
		// Never the env or the token: sandboxenv's errors name neither.
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ack)
	if first {
		// After the answer, as the parked handshake starts it after its
		// ack: the env and the identity are in place already.
		a.started.Do(a.startCommand)
	}
}

// adopt applies frame: env, then identity (applyAdoptFrame). The first
// token sticks: the same token again (a retry, or a start sending the env
// again) applies the frame again; another token is refused and changes
// nothing. first reports whether this adopt is the one that bound it.
func (a *podAdopter) adopt(frame readyproto.AdoptFrame) (ack readyproto.ReadySignal, first bool, err error) {
	frame.Token = strings.TrimSpace(frame.Token)
	frame.SandboxID = strings.TrimSpace(frame.SandboxID)
	if frame.Token == "" {
		return ack, false, errAdoptNoToken
	}
	if a.lease != nil && !a.lease.live() {
		return ack, false, errAdoptNoLease
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.sandboxID != "" && frame.SandboxID != a.sandboxID:
		return ack, false, errAdoptOtherSandbox
	case frame.SandboxID == "":
		return ack, false, errAdoptNoSandbox
	}
	a.srv.mu.RLock()
	adopted, held := a.srv.adopted, a.srv.authToken
	a.srv.mu.RUnlock()
	if adopted && subtle.ConstantTimeCompare([]byte(held), []byte(frame.Token)) != 1 {
		return ack, false, errAdoptedElsewhere
	}
	if a.sandboxID == "" {
		// A parked pod's first adopt binds it to the claiming sandbox, before
		// its env, its token or its command: no later adopt names another.
		setenv := a.setenv
		if setenv == nil {
			setenv = os.Setenv
		}
		if err := setenv("SB_SANDBOX_ID", frame.SandboxID); err != nil {
			return ack, false, fmt.Errorf("adopt: %w", err)
		}
		a.sandboxID = frame.SandboxID
	}
	ack, err = a.srv.applyAdoptFrame(frame)
	if err != nil {
		return ack, false, err
	}
	return ack, !adopted, nil
}

// serveIdentity answers who this pod is: the service-account token the
// kubelet projects into the pod, bound to it and for podtrust's audience.
// Only the worker reaches it (the listener checked its certificate), and
// it is read again on each call: the kubelet refreshes it.
func serveIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "identity: GET only", http.StatusMethodNotAllowed)
		return
	}
	raw, err := os.ReadFile(podTokenPath)
	token := strings.TrimSpace(string(raw))
	if err != nil || token == "" {
		http.Error(w, "identity: this pod has no projected token", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(podtrust.Identity{Token: token})
}

// podPlainHandler is the plain port (2280) in pod mode: /health only. The
// token-protected API is on the mTLS listener, so a toolbox token never
// crosses the network in clear.
func podPlainHandler(api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.Error(w, "pod mode: the toolbox API is served only on the worker's mTLS link", http.StatusNotFound)
			return
		}
		api.ServeHTTP(w, r)
	})
}

// startPodAdoptFn is startPodAdopt; tests replace it.
var startPodAdoptFn = startPodAdopt

// endPodSandboxFn is endPodSandbox; tests replace it.
var endPodSandboxFn = endPodSandbox

// startPodAdopt opens the mTLS adopt listener and serves it in the
// background. It returns the address it listens on.
func startPodAdopt(logger *slog.Logger, srv *server, cfg *podModeConfig, api http.Handler) (net.Addr, error) {
	tlsCfg, err := podtrust.ServerConfig(cfg.cas, cfg.worker)
	if cfg.caFile != nil {
		tlsCfg, err = podtrust.ServerConfigFile(cfg.caFile, cfg.worker)
	}
	if err != nil {
		return nil, err
	}
	ln, err := netListenFn("tcp", fmt.Sprintf(":%d", cfg.port))
	if err != nil {
		return nil, fmt.Errorf("pod mode: adopt listener: %w", err)
	}
	var lease *podLease
	if cfg.lease > 0 {
		exit := cfg.exit
		if exit == nil {
			exit = podExitFn
		}
		lease = newPodLease(cfg.lease, logger, func(reason string) { endPodSandboxFn(logger, reason, exit) })
	}
	adopter := &podAdopter{
		srv:       srv,
		logger:    logger,
		sandboxID: cfg.sandboxID,
		lease:     lease,
		startCommand: func() {
			srv.mu.RLock()
			deferred := append([]string(nil), srv.deferredCmd...)
			srv.mu.RUnlock()
			if len(deferred) > 0 {
				startUserCommandFn(logger, deferred)
			}
		},
	}
	// One listener, the worker's only way in: who the pod is, the adopt,
	// and the whole token-protected toolbox API (the plain port answers
	// /health only: podPlainHandler).
	mux := http.NewServeMux()
	mux.Handle(podtrust.AdoptPath, adopter)
	mux.HandleFunc(podtrust.IdentityPath, serveIdentity)
	if lease != nil {
		mux.Handle(podtrust.LeasePath, lease)
		if api != nil {
			api = lease.guard(api)
		}
	}
	if api != nil {
		mux.Handle("/", api)
	}
	hs := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		// A refused handshake is the listener doing its job, not news.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
	}
	go func() {
		if err := hs.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("pod mode: adopt listener stopped", "error", err)
		}
	}()
	if lease != nil {
		// Never stopped: the lease lives as long as this process.
		go lease.run(nil, leaseCheckEvery(cfg.lease))
	}
	logger.Info("pod mode: waiting to be adopted by the worker", "worker", cfg.worker, "port", cfg.port, "lease", cfg.lease)
	return ln.Addr(), nil
}
