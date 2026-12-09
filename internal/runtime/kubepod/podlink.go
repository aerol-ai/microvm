package kubepod

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/readyproto"
	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
)

// The worker's channel to one pod (M4 PR 4). The first connection to a
// pod asks who it is (podtrust.IdentityPath) and checks the answer
// (podidentity.go) before anything secret is sent; that connection's key
// is then pinned, and every later call to the pod (the adopt, the toolbox
// API, the lease renewals of lease.go) goes over TLS to that key only
// (podtrust.PinnedClientConfig). A pod made again (a start) has a new UID
// and a new toolboxd key, so it is proved again.

const (
	// linkDialTimeout bounds the connect and handshake of the proof.
	linkDialTimeout = 10 * time.Second
	// linkCallTimeout bounds one call on a pinned channel other than the
	// toolbox API's (whose calls the caller bounds).
	linkCallTimeout = 30 * time.Second
	// linkIdleTimeout closes a pooled connection to a pod that has been
	// idle this long, so links to quiet or gone pods hold no sockets
	// (review of #1522). Renewals (every third of a lease) keep a fenced
	// pod's connection warm.
	linkIdleTimeout = 90 * time.Second
	// linkListenTimeout bounds the wait for toolboxd's mTLS listener in a
	// pod that has just started: the kubelet reports a pod running as soon
	// as its container starts, a moment before toolboxd has bound the
	// port, and the first dial was refused (seen on kind, sandboxd in pod
	// mode). Only a refused connection is tried again.
	linkListenTimeout = 30 * time.Second
	// maxIdentityBytes bounds the identity answer: one JWT.
	maxIdentityBytes = 64 << 10
)

// podLink is a proved, pinned channel to one pod.
type podLink struct {
	uid    string
	base   string // https://<pod IP>:<adopt port>
	client *http.Client

	// mu guards anchor: the pod's last clock reading, which a lease
	// renewal maps this worker's lease end through (lease.go).
	mu     sync.Mutex
	anchor *leaseAnchor
}

// link returns the pinned channel to pod name (uid at ip), proving the pod
// first when there is none for that UID.
func (d *Driver) link(ctx context.Context, name, uid, ip string) (*podLink, error) {
	if uid == "" || ip == "" {
		return nil, fmt.Errorf("kubepod: pod %s has no UID or address yet", name)
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(d.cfg.AdoptPort))
	d.linkMu.Lock()
	l := d.links[name]
	d.linkMu.Unlock()
	if l != nil && l.uid == uid && l.base == "https://"+addr {
		return l, nil
	}
	key, err := d.proveWhenListening(ctx, addr, name, uid)
	if err != nil {
		return nil, err
	}
	l = &podLink{
		uid:  uid,
		base: "https://" + addr,
		client: &http.Client{Transport: httpsOnly{next: &http.Transport{
			TLSClientConfig: podtrust.PinnedClientConfig(d.cfg.ClientCertificate, key),
			// The toolbox dialer: a pod that dies without closing its
			// connections is noticed within the dead-peer bound
			// (SB_TOOLBOX_DEAD_PEER_TIMEOUT), not when the kernel gives up.
			DialContext:         toolboxhttp.DialContext,
			TLSHandshakeTimeout: linkDialTimeout,
			IdleConnTimeout:     linkIdleTimeout,
			ForceAttemptHTTP2:   false,
		}}},
	}
	d.linkMu.Lock()
	if cur := d.links[name]; cur != nil && cur.uid == uid && cur.base == l.base {
		// Another caller proved the same pod meanwhile: keep its link (and
		// its lease anchor), drop this one.
		d.linkMu.Unlock()
		l.client.CloseIdleConnections()
		return cur, nil
	}
	old := d.links[name]
	d.links[name] = l
	d.linkMu.Unlock()
	if old != nil {
		old.client.CloseIdleConnections()
	}
	return l, nil
}

// proveWhenListening is prove, tried again with backoff while the pod
// refuses the connection (toolboxd not listening yet), up to
// linkListenTimeout (listenWait). Any other failure, a refused proof among them, ends
// it at once.
func (d *Driver) proveWhenListening(ctx context.Context, addr, name, uid string) ([32]byte, error) {
	began := time.Now()
	deadline := began.Add(d.listenWait)
	for delay := d.pollMin; ; delay = min(delay*2, d.pollMax) {
		try := time.Now()
		key, err := d.prove(ctx, addr, name, uid)
		if err == nil {
			// kubepod_listen: the refused dials and their waits before
			// this try; kubepod_prove: this try (create_stages.go). Free
			// when nothing times the call (a park, a start).
			if timing := createtiming.From(ctx); timing != nil {
				timing.RecordStage("kubepod_listen", try.Sub(began))
				timing.RecordStage("kubepod_prove", time.Since(try))
			}
			return key, nil
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || time.Now().Add(delay).After(deadline) {
			return key, err
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return key, err
		case <-t.C:
		}
	}
}

// forgetLink drops the channel to pod name (it was stopped or destroyed,
// or is not there) and closes its idle connections.
func (d *Driver) forgetLink(name string) {
	d.linkMu.Lock()
	l := d.links[name]
	delete(d.links, name)
	d.linkMu.Unlock()
	if l != nil {
		l.client.CloseIdleConnections()
	}
	// The pod's toolboxd, and the port list it held, go with it
	// (allowed_ports.go).
	d.allowed.Forget(name)
}

// ErrPlainToolboxCall is a call to a pod-mode sandbox that is not https:
// its toolbox token would cross the network in clear.
var ErrPlainToolboxCall = errors.New("kubepod: a pod-mode sandbox's toolbox is reached only over its pinned mTLS link (https)")

// httpsOnly is a pod link's transport: it refuses every request that is
// not https, so no caller can send a pod's toolbox token in clear by
// building an http:// URL, and passes the rest to the pinned transport.
type httpsOnly struct{ next *http.Transport }

func (h httpsOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL == nil || r.URL.Scheme != "https" {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, ErrPlainToolboxCall
	}
	return h.next.RoundTrip(r)
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the
// pinned transport.
func (h httpsOnly) CloseIdleConnections() { h.next.CloseIdleConnections() }

// prove connects to addr, asks the pod who it is on that one connection,
// and checks the answer is a token for pod name with uid. It returns the
// connection's key, for the pin. The request and its answer use this TLS
// session and no other, so the key returned is the key of the server that
// proved itself.
func (d *Driver) prove(ctx context.Context, addr, name, uid string) ([32]byte, error) {
	var none [32]byte
	ctx, cancel := context.WithTimeout(ctx, linkDialTimeout)
	defer cancel()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: linkDialTimeout},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return d.cfg.ClientCertificate()
			},
			// No CA can sign for a key made in the pod: the pod's token,
			// checked below before anything secret is sent, is what
			// proves this server; its key is pinned only after that.
			InsecureSkipVerify: true, // #nosec G402 -- the server is proved by its pod-bound token, then pinned
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return none, fmt.Errorf("kubepod: reach pod %s at %s: %w", name, addr, err)
	}
	defer conn.Close()
	tc := conn.(*tls.Conn)
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return none, fmt.Errorf("%w: pod %s showed no certificate", ErrNotThisPod, name)
	}
	key := podtrust.KeyHash(state.PeerCertificates[0])
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+podtrust.IdentityPath, nil)
	if err != nil {
		return none, err
	}
	req.Header.Set("Connection", "close")
	if err := req.Write(conn); err != nil {
		return none, fmt.Errorf("kubepod: ask pod %s who it is: %w", name, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return none, fmt.Errorf("kubepod: ask pod %s who it is: %w", name, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIdentityBytes))
	if err != nil {
		return none, fmt.Errorf("kubepod: ask pod %s who it is: %w", name, err)
	}
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("%w: pod %s answered %d", ErrNotThisPod, name, resp.StatusCode)
	}
	var id podtrust.Identity
	if err := json.Unmarshal(body, &id); err != nil || id.Token == "" {
		return none, fmt.Errorf("%w: pod %s sent no token", ErrNotThisPod, name)
	}
	if err := d.verifier.verify(ctx, id.Token, d.cfg.Namespace, name, uid); err != nil {
		return none, err
	}
	return key, nil
}

// ErrAdoptRefused is an adopt the pod refused, or answered with an ack
// that does not match what was sent.
var ErrAdoptRefused = errors.New("kubepod: the pod did not take the adopt")

// adopt hands the pod its sandbox ID, toolbox token and env over its
// pinned channel, and checks the ack: the same sandbox and token, and an
// env digest keyed by this adopt's nonce (readyproto.EnvDigest), so the
// pod is known to hold exactly this env.
func (d *Driver) adopt(ctx context.Context, l *podLink, sandboxID, token string, env map[string]string) error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	frame := readyproto.AdoptFrame{
		Event:     readyproto.EventAdopt,
		SandboxID: sandboxID,
		Token:     token,
		Nonce:     hex.EncodeToString(nonce),
		Env:       env,
	}
	body, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, linkCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+podtrust.AdoptPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("kubepod: adopt sandbox %s: %w", sandboxID, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxIdentityBytes))
	if resp.StatusCode != http.StatusOK {
		// The pod's error text names no env key, value or token.
		return fmt.Errorf("%w: sandbox %s: %d %s", ErrAdoptRefused, sandboxID, resp.StatusCode, bytes.TrimSpace(raw))
	}
	var ack readyproto.ReadySignal
	if err := json.Unmarshal(raw, &ack); err != nil {
		return fmt.Errorf("%w: sandbox %s: the ack is not JSON", ErrAdoptRefused, sandboxID)
	}
	if ack.SandboxID != sandboxID || ack.Token != token || !readyproto.EnvDigestMatches(frame.Nonce, env, ack.EnvDigest) {
		return fmt.Errorf("%w: sandbox %s: the ack does not match the adopt", ErrAdoptRefused, sandboxID)
	}
	d.noteToolboxVersion(sandboxID, ack.AgentVersion)
	return nil
}

// toolboxVersionMismatch counts adopts whose toolboxd is another version
// than this worker: a pod made before an upgrade reached the toolbox
// image (a parked pod, or a configured image that does not follow the
// worker), or a podMode.toolbox.image of another release.
var toolboxVersionMismatch = expvar.NewInt("aerolvm_kubepod_toolbox_version_mismatch_total")

// noteToolboxVersion makes a toolboxd of another version than this worker
// visible: counted at each adopt, logged once per version. It refuses
// nothing: the adopt protocol is the same across releases, and an older
// toolboxd still serves its sandbox.
func (d *Driver) noteToolboxVersion(sandboxID, got string) {
	if got == version.Version {
		return
	}
	toolboxVersionMismatch.Add(1)
	if _, seen := d.toolboxVersions.LoadOrStore(got, true); seen {
		return
	}
	d.logger.Warn("kubepod: a sandbox pod's toolboxd is another version than this worker",
		"sandbox_id", sandboxID, "toolboxd_version", got, "worker_version", version.Version, "toolbox_image", d.cfg.ToolboxImage)
}

// ToolboxEndpoint is how the rest of the worker reaches a pod-mode
// sandbox's toolbox API: an HTTP client pinned to the pod's proved key and
// the base URL to call, with the toolbox token as usual. The client
// refuses any request that is not https (httpsOnly). The plain port
// answers /health only.
func (d *Driver) ToolboxEndpoint(ctx context.Context, containerRef string) (*http.Client, string, error) {
	name := d.podFor(containerRef)
	if d.parkedOnly(name) {
		return nil, "", fmt.Errorf("kubepod: %s is a parked pod, no sandbox's toolbox", name)
	}
	p, err := d.getPod(ctx, name)
	if err != nil {
		return nil, "", err
	}
	if !d.owns(p) || p.Status == nil || p.Status.Phase != PhaseRunning {
		return nil, "", fmt.Errorf("kubepod: sandbox pod %s is not running here", name)
	}
	l, err := d.link(ctx, name, p.Metadata.UID, p.Status.PodIP)
	if err != nil {
		return nil, "", err
	}
	return l.client, l.base, nil
}

var _ sbruntime.ToolboxChannel = (*Driver)(nil)

// ToolboxChannel is runtime.ToolboxChannel: the pinned link's base URL and
// its https-only transport, for the service's toolbox proxy, identity push
// and health read.
func (d *Driver) ToolboxChannel(ctx context.Context, containerRef string) (string, http.RoundTripper, error) {
	client, base, err := d.ToolboxEndpoint(ctx, containerRef)
	if err != nil {
		return "", nil, err
	}
	return base, client.Transport, nil
}
