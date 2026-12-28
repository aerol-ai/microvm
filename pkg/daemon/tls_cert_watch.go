package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// tlsCertWatchInterval paces the certificate check: cert-manager renews
// well before expiry, and the kubelet updates a mounted Secret within about
// a minute, so a check a minute is ample.
var tlsCertWatchInterval = time.Minute

var (
	// edgeCertNotAfterUnix is when the leaf certificate the edge serves
	// expires (plans/managed-sandbox-plane.md Phase 6 item 2, ER15), in
	// the shape of aerolvm_cluster_mtls_cert_not_after_unix. It is read
	// from a TLS handshake with the edge, not from the file: a reload
	// Caddy refused (a tls.key that does not match) leaves the old
	// certificate served, and the file's expiry would then hide it (review
	// of #1940, P2-1). Nothing in AerolVM renews a certificate brought in
	// edge.existingTLSSecret, and an ACME renewal can fail quietly, so
	// SandboxdEdgeCertExpiring on this is the guard. 0 until known, and
	// again after a handshake that failed.
	edgeCertNotAfterUnix = expvar.NewInt("aerolvm_edge_cert_not_after_unix")
	// edgeCertReloadFailures counts reloads of a changed certificate that
	// Caddy refused: until one succeeds, the edge serves the old one. It
	// also counts each check, after a reload Caddy took, at which the edge
	// still serves another certificate than the file (edgeCertReloader).
	edgeCertReloadFailures = expvar.NewInt("aerolvm_edge_cert_reload_failures_total")
	// edgeCertNamesMissing is how many of the domain and its wildcard the
	// served certificate does not name (review of #1940, P3-4): a
	// certificate brought for the wrong names is served, and fails every
	// client, with no expiry near. 0 until known, and again after a
	// handshake that failed.
	edgeCertNamesMissing = expvar.NewInt("aerolvm_edge_cert_names_missing")
	// edgeCertReadFailures counts handshakes with the edge that got no
	// certificate back: the edge serves no TLS, or not in time.
	edgeCertReadFailures = expvar.NewInt("aerolvm_edge_cert_read_failures_total")
)

// edgeTLSOK backs aerolvm_edge_tls_ok, whether the last handshake with the
// edge got a certificate back. It exists because a failed handshake used
// to leave the last good expiry and names in place: a Caddy whose
// certificate cache is wedged (an upstream lock bug, set off by a refused
// reload about an hour before) accepts connections and never answers, and
// every edge alert then cleared while the edge served nothing. One of the
// edgeTLS values below; the series is absent until the first handshake, so
// a sandboxd that makes none (no domain, no watch) never reads as down.
var edgeTLSOK atomic.Int32

const (
	edgeTLSUnknown int32 = iota
	edgeTLSDown
	edgeTLSUp
)

func init() {
	// nil is not a number, so the metrics exporter leaves the series out.
	expvar.Publish("aerolvm_edge_tls_ok", expvar.Func(func() any {
		switch edgeTLSOK.Load() {
		case edgeTLSDown:
			return 0
		case edgeTLSUp:
			return 1
		}
		return nil
	}))
}

// servedCert reads the leaf certificate the edge serves now.
type servedCert func(context.Context) (*x509.Certificate, error)

// watchTLSCertificate makes Caddy reload its file-loaded certificates each
// time the certificate at path changes (C25): cert-manager renews the
// sandbox-link wildcard into a Secret mounted into the edge container and
// this one, and Caddy reads such files only when its TLS app starts. It
// reloads once at start too: the edge container outlives a sandboxd
// restart, and a renewal that landed while sandboxd was down would
// otherwise never be served. A failed reload is counted and tried again at
// the next check; a reload the edge does not show yet is looked at again,
// and done again later (edgeCertReloader). The certificate is compared by
// content, since the kubelet replaces a Secret's files by swapping a link,
// not by writing them.
//
// At the same pace, and on its own, it reads what the edge serves (served,
// a TLS handshake) and sets aerolvm_edge_tls_ok,
// aerolvm_edge_cert_not_after_unix and aerolvm_edge_cert_names_missing
// from it. On its own because a reload can hang: on a Caddy whose config
// lock is wedged it returns only at the Caddy client's timeout
// (SB_HTTP_CLIENT_TIMEOUT, 180 s, or never at 0), and a read queued
// behind it kept aerolvm_edge_tls_ok at its last 1 all that time (review
// of #1940, P3-R2-1). Each read has its own limit (edgedns.ServedCert).
// With no served (no domain to ask for), the expiry follows the file
// Caddy last loaded without an error: closer to the truth than the file
// alone, but blind to a restart of the edge container itself.
//
// The reader starts once servedFrom is closed (nil: at once). The :443
// listener it reads through is sandboxd's own (the layer4 app), there only
// after boot's EnsureLayer4Ready: read before that, every boot counted a
// read failure and warned that the edge served nothing (#1967 kind lab).
func watchTLSCertificate(ctx context.Context, path, domain string, reload func(context.Context) (bool, error), served servedCert, servedFrom <-chan struct{}, logger *slog.Logger) {
	if served != nil {
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			if servedFrom != nil {
				select {
				case <-servedFrom:
				case <-ctx.Done():
					return
				}
			}
			everyWatchInterval(ctx, func() { recordServedCert(ctx, served, domain, logger) })
		}()
		// The reader writes the metrics; it is done before this returns.
		defer func() { <-readerDone }()
	}
	r := &edgeCertReloader{path: path, reload: reload, served: served, servedFrom: servedFrom, logger: logger}
	everyWatchInterval(ctx, func() { r.check(ctx) })
}

// maxReloadWaitChecks caps the checks a reload waits after the edge kept
// serving another certificate: about 15 minutes at the 1 minute check.
const maxReloadWaitChecks = 15

// edgeCertReloader is the reload half of watchTLSCertificate, one check at a
// time.
//
// A file counts as loaded once the edge is seen serving it, not when Caddy
// takes it (edgeHolds says why). Until then the file is pending, and each
// check looks at the edge before it reloads again:
//   - The edge serves the file: loaded.
//   - The handshake fails: no reload. The edge's :443 listener is gone
//     (an edge that restarted alone, until the edge audit puts it back) or
//     not up yet; a reload cannot fix that, and the next check looks
//     again. The reader counts the failed handshake.
//   - The edge serves another certificate: reload again, but later each
//     time it happens in a row: 1, 2, 4, 8, then 15 checks after the
//     miss. Every reload ends the edge's upgraded streams 10 minutes
//     later (the edge's stream_close_delay), so a reload each minute for
//     as long as it lasted capped every WebSocket and terminal through the
//     edge at about 11 minutes (review of #1981, round 2). The first
//     reload after a miss is still one check later, so the usual lag
//     between the kubelet's two copies of the Secret costs what it did.
//
// Each check that ends with the edge on another certificate counts one
// reload failure, whether it reloaded or waited, so the alert on the
// counter fires as soon as it did before the wait.
type edgeCertReloader struct {
	path   string
	reload func(context.Context) (bool, error)
	served servedCert // nil: the edge is not read
	// servedFrom: closed once boot has tried to put in the edge's :443
	// listener (nil: at once). A handshake before that fails for sure.
	servedFrom <-chan struct{}
	logger     *slog.Logger

	loaded  [32]byte // the file the edge serves (with no served, Caddy last took); zero = none yet
	pending [32]byte // a file Caddy took that the edge was not seen serving yet
	misses  int      // reloads of pending in a row that the edge answered with another certificate
	wait    int      // checks to let pass before pending is reloaded again
}

// edgeHolding is what the edge serves, next to the file.
type edgeHolding int

const (
	edgeHasFile  edgeHolding = iota // the file's leaf, or a file with no leaf to compare
	edgeHasOther                    // another certificate
	edgeUnread                      // nothing known: the handshake failed
)

func (r *edgeCertReloader) check(ctx context.Context) {
	cur, err := fileDigest(r.path)
	if err != nil {
		r.logger.Warn("tls certificate watch: cannot read the certificate", "path", r.path, "error", err)
		return
	}
	if cur == r.loaded {
		if r.pending == ([32]byte{}) {
			return
		}
		// The file went back to the one the edge was last seen serving
		// while a newer one was pending. Caddy may have taken that newer
		// one at a reload the edge could not be read after (no :443), and
		// serve it now: look before calling this file loaded (#2014 item
		// 4). Before, every check returned here and the edge kept the
		// newer certificate until it restarted or the Secret changed again.
		switch held, _, _ := r.edgeHolds(ctx); held {
		case edgeHasFile:
			r.taken(cur)
			r.logger.Info("tls certificate watch: the file went back to the certificate the edge serves", "path", r.path)
			return
		case edgeUnread:
			return
		}
		// The edge serves another one: reload this file as a change.
		r.loaded = [32]byte{}
	}
	if cur != r.pending {
		// A file not taken yet, or changed again since: reload now.
		r.pending, r.misses, r.wait = [32]byte{}, 0, 0
	} else {
		// Caddy took this file at an earlier check: look before reloading.
		switch held, got, want := r.edgeHolds(ctx); held {
		case edgeHasFile:
			r.taken(cur)
			r.logger.Info("tls certificate watch: the edge serves the changed certificate now", "path", r.path)
			return
		case edgeUnread:
			return
		default:
			if r.wait > 0 {
				r.wait--
				edgeCertReloadFailures.Add(1)
				r.logger.Warn("tls certificate watch: the edge still serves another one than the file; waiting before the next reload",
					"path", r.path, "checks_left", r.wait+1, "served_not_after", got.NotAfter, "file_not_after", want.NotAfter)
				return
			}
		}
	}
	reloaded, err := r.reload(ctx)
	switch {
	case err != nil:
		edgeCertReloadFailures.Add(1)
		r.logger.Warn("tls certificate changed but caddy did not reload it; the edge serves the one before; trying again", "path", r.path, "error", err)
		return
	case !reloaded || r.served == nil:
		r.taken(cur)
		r.logger.Info("tls certificate changed; caddy reloaded its certificates", "path", r.path, "reloaded", reloaded)
		if r.served == nil {
			recordEdgeCertExpiry(r.path, r.logger)
		}
		return
	}
	r.pending = cur
	switch held, got, want := r.edgeHolds(ctx); held {
	case edgeHasFile:
		r.taken(cur)
		r.logger.Info("tls certificate changed; caddy reloaded its certificates", "path", r.path, "reloaded", reloaded)
	case edgeUnread:
		// The next check looks again, without a reload.
	default:
		edgeCertReloadFailures.Add(1)
		r.misses++
		r.wait = min(1<<min(r.misses-1, 4), maxReloadWaitChecks) - 1
		r.logger.Warn("tls certificate watch: caddy reloaded its certificates, but the edge serves another one than the file (its copy of the Secret may not have changed yet); trying again",
			"path", r.path, "next_reload_in_checks", r.wait+1, "served_not_after", got.NotAfter, "file_not_after", want.NotAfter)
	}
}

// taken records cur as the file the edge serves.
func (r *edgeCertReloader) taken(cur [32]byte) {
	r.loaded, r.pending, r.misses, r.wait = cur, [32]byte{}, 0, 0
}

// edgeHolds reads what the edge serves now, next to the leaf in the file.
// sandboxd and the edge read the Secret from two volumes, which the kubelet
// updates each on its own (review of #1981, P3-3). When sandboxd's copy
// changes first, a reload makes the edge read its old files again, and it
// succeeds; taking the file as loaded then would stop the reloads for
// good. Caddy has its new certificates in place when a reload returns, so
// one handshake is enough. A file whose leaf does not parse cannot be
// compared, so it counts as served, as before this check.
func (r *edgeCertReloader) edgeHolds(ctx context.Context) (edgeHolding, *x509.Certificate, *x509.Certificate) {
	want, err := fileLeaf(r.path)
	if err != nil {
		return edgeHasFile, nil, nil
	}
	if r.servedFrom != nil {
		select {
		case <-r.servedFrom:
		case <-ctx.Done():
			return edgeUnread, nil, want
		}
	}
	got, err := r.served(ctx)
	if err != nil {
		return edgeUnread, nil, want
	}
	if bytes.Equal(got.Raw, want.Raw) {
		return edgeHasFile, got, want
	}
	return edgeHasOther, got, want
}

// everyWatchInterval runs f now and then each tlsCertWatchInterval until
// ctx ends. A run that takes longer than the interval delays the next; it
// never overlaps it.
func everyWatchInterval(ctx context.Context, f func()) {
	f()
	t := time.NewTicker(tlsCertWatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

// recordServedCert sets the edge certificate metrics from what the edge
// serves. A handshake that fails is counted, sets aerolvm_edge_tls_ok to
// 0 and puts the expiry and names back to 0, "not known": they describe
// what clients get, and clients get nothing.
func recordServedCert(ctx context.Context, served servedCert, domain string, logger *slog.Logger) {
	cert, err := served(ctx)
	if err != nil {
		edgeCertReadFailures.Add(1)
		edgeTLSOK.Store(edgeTLSDown)
		edgeCertNotAfterUnix.Set(0)
		edgeCertNamesMissing.Set(0)
		logger.Warn("tls certificate watch: cannot read the certificate the edge serves", "domain", domain, "error", err)
		return
	}
	edgeTLSOK.Store(edgeTLSUp)
	edgeCertNotAfterUnix.Set(cert.NotAfter.Unix())
	var missing int64
	for _, host := range []string{domain, edgedns.ProbeLabel() + "." + domain} {
		if cert.VerifyHostname(host) != nil {
			missing++
		}
	}
	edgeCertNamesMissing.Set(missing)
}

// edgeCertSource is how this sandboxd reads the certificate its edge
// serves: through the edge's :443 listener, as clients do, for SB_DOMAIN.
// nil without a domain to ask for.
func edgeCertSource(cfg config.Config) servedCert {
	if cfg.Domain == "" {
		return nil
	}
	addr := edgeCertAddr(cfg)
	return func(ctx context.Context) (*x509.Certificate, error) { return edgedns.ServedCert(ctx, addr, cfg.Domain) }
}

// edgeCertAddr is where the handshake goes: caddy-l4's listener when it
// owns :443 (the chart sets it up so), on loopback when it listens on every
// address; else :443. Not caddy-l4's fallback, the local site the listener
// hands the domain to: an edge that restarted alone answers there but has
// lost the listener, which sandboxd installs (#1967). Read on the fallback,
// aerolvm_edge_tls_ok stayed 1 while every link through the edge failed.
func edgeCertAddr(cfg config.Config) string {
	if cfg.L4TLSListen == "" {
		return "127.0.0.1:443"
	}
	host, port, err := net.SplitHostPort(cfg.L4TLSListen)
	if err != nil {
		// Caddy takes host:port too; whatever this is, :443 is the guess.
		return "127.0.0.1:443"
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// recordEdgeCertExpiry sets aerolvm_edge_cert_not_after_unix from the
// certificate at path. A file it cannot parse is logged and leaves the
// last value: the alert then still sees the expiry it last knew.
func recordEdgeCertExpiry(path string, logger *slog.Logger) {
	notAfter, err := leafNotAfter(path)
	if err != nil {
		logger.Warn("tls certificate watch: cannot parse the certificate's expiry", "path", path, "error", err)
		return
	}
	edgeCertNotAfterUnix.Set(notAfter.Unix())
}

// leafNotAfter is the expiry of the first certificate in the PEM file at
// path: the leaf, as cert-manager and other tools write tls.crt, with the
// chain after it. The leaf alone, because a chain may carry an expired
// cross-signed certificate that clients never use.
func leafNotAfter(path string) (time.Time, error) {
	leaf, err := fileLeaf(path)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter, nil
}

// fileLeaf is the first certificate in the PEM file at path.
func fileLeaf(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return nil, errors.New("no CERTIFICATE block")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
}

func fileDigest(path string) ([32]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
