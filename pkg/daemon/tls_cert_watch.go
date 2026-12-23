package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"os"
	"time"
)

// tlsCertWatchInterval paces the certificate check: cert-manager renews
// well before expiry, and the kubelet updates a mounted Secret within about
// a minute, so a check a minute is ample.
var tlsCertWatchInterval = time.Minute

// edgeCertNotAfterUnix is when the edge certificate's leaf expires (plans/
// managed-sandbox-plane.md Phase 6 item 2, ER15), in the shape of
// aerolvm_cluster_mtls_cert_not_after_unix. Nothing in AerolVM renews a
// certificate brought in edge.existingTLSSecret, and an ACME renewal can
// fail quietly, so SandboxdEdgeCertExpiring on this is the guard. 0 until
// a certificate has been read.
var edgeCertNotAfterUnix = expvar.NewInt("aerolvm_edge_cert_not_after_unix")

// watchTLSCertificate makes Caddy reload its file-loaded certificates each
// time the certificate at path changes (C25): cert-manager renews the
// sandbox-link wildcard into a Secret mounted into the edge container and
// this one, and Caddy reads such files only when its TLS app starts. A
// failed reload is tried again at the next check. The certificate is
// compared by content, since the kubelet replaces a Secret's files by
// swapping a link, not by writing them. Each certificate it reads, the
// first and every change, sets aerolvm_edge_cert_not_after_unix, whether
// or not Caddy took it yet: the file is what the next reload serves.
func watchTLSCertificate(ctx context.Context, path string, reload func(context.Context) (bool, error), logger *slog.Logger) {
	last, err := fileDigest(path)
	if err != nil {
		logger.Warn("tls certificate watch: cannot read the certificate yet", "path", path, "error", err)
	} else {
		recordEdgeCertExpiry(path, logger)
	}
	t := time.NewTicker(tlsCertWatchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur, err := fileDigest(path)
		if err != nil {
			logger.Warn("tls certificate watch: cannot read the certificate", "path", path, "error", err)
			continue
		}
		if cur == last {
			continue
		}
		recordEdgeCertExpiry(path, logger)
		reloaded, err := reload(ctx)
		if err != nil {
			logger.Warn("tls certificate changed but caddy did not reload it; trying again", "path", path, "error", err)
			continue
		}
		last = cur
		logger.Info("tls certificate changed; caddy reloaded its certificates", "path", path, "reloaded", reloaded)
	}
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
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return time.Time{}, errors.New("no CERTIFICATE block")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return time.Time{}, err
		}
		return cert.NotAfter, nil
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
