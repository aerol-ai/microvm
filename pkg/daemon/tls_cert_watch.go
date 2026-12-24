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
	// Caddy refused: until one succeeds, the edge serves the old one.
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
// the next check. The certificate is compared by content, since the
// kubelet replaces a Secret's files by swapping a link, not by writing
// them.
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
	var loaded [32]byte // the file Caddy last took; zero = none yet
	everyWatchInterval(ctx, func() {
		cur, err := fileDigest(path)
		if err != nil {
			logger.Warn("tls certificate watch: cannot read the certificate", "path", path, "error", err)
		} else if cur != loaded {
			reloaded, err := reload(ctx)
			switch {
			case err != nil:
				edgeCertReloadFailures.Add(1)
				logger.Warn("tls certificate changed but caddy did not reload it; the edge serves the one before; trying again", "path", path, "error", err)
			case reloaded && served != nil && !edgeServesFile(ctx, served, servedFrom, path, logger):
				// Not recorded: the next check reloads again.
			default:
				loaded = cur
				logger.Info("tls certificate changed; caddy reloaded its certificates", "path", path, "reloaded", reloaded)
				if served == nil {
					recordEdgeCertExpiry(path, logger)
				}
			}
		}
	})
}

// edgeServesFile reports whether the edge, right after a reload, serves the
// leaf in path. sandboxd and the edge read the Secret from two volumes,
// which the kubelet updates each on its own (review of #1981, P3-3). When
// sandboxd's copy changes first, the reload makes the edge read its old
// files again, and it succeeds. Recording the new file as loaded then would
// stop the reloads for good, and the edge would serve the old certificate
// until it expired. So the file counts as loaded only once the edge serves
// it. Caddy has put the new certificates in place when the reload returns,
// so one handshake is enough.
//
// A handshake that fails says nothing either way: the next check reloads
// again, and the reader counts the failure. A file whose leaf does not
// parse cannot be compared, so it counts as loaded, as before this check.
func edgeServesFile(ctx context.Context, served servedCert, servedFrom <-chan struct{}, path string, logger *slog.Logger) bool {
	want, err := fileLeaf(path)
	if err != nil {
		return true
	}
	// The handshake goes through the :443 listener boot puts in, as the
	// reader's does: before it, the handshake fails for sure, and the next
	// check would reload again.
	if servedFrom != nil {
		select {
		case <-servedFrom:
		case <-ctx.Done():
			return false
		}
	}
	got, err := served(ctx)
	if err != nil {
		return false
	}
	if bytes.Equal(got.Raw, want.Raw) {
		return true
	}
	edgeCertReloadFailures.Add(1)
	logger.Warn("tls certificate watch: caddy reloaded its certificates, but the edge serves another one than the file (its copy of the Secret may not have changed yet); trying again",
		"path", path, "served_not_after", got.NotAfter, "file_not_after", want.NotAfter)
	return false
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
