package daemon

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"expvar"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/observability"
)

const testEdgeDomain = "sbx.example.com"

// fastWatch makes the watch check every 10 ms and puts the metrics back
// after the test.
func fastWatch(t *testing.T) {
	orig := tlsCertWatchInterval
	tlsCertWatchInterval = 10 * time.Millisecond
	failures, readFailures := edgeCertReloadFailures.Value(), edgeCertReadFailures.Value()
	t.Cleanup(func() {
		tlsCertWatchInterval = orig
		edgeCertNotAfterUnix.Set(0)
		edgeCertNamesMissing.Set(0)
		edgeCertReloadFailures.Set(failures)
		edgeCertReadFailures.Set(readFailures)
		edgeTLSOK.Store(edgeTLSUnknown)
	})
}

// C25: Caddy reloads once at start (the edge outlives a sandboxd restart)
// and once per change; a failed reload is counted and tried again; an
// unreadable file is reported and changes nothing.
func TestWatchTLSCertificate(t *testing.T) {
	fastWatch(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(cert, []byte("first"), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	calls, failNext := 0, 0
	reload := func(context.Context) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if failNext > 0 {
			failNext--
			return false, errors.New("caddy busy")
		}
		return true, nil
	}
	var logs syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, cert, testEdgeDomain, reload, nil, nil, slog.New(slog.NewTextHandler(&logs, nil)))
		close(done)
	}()
	count := func() int { mu.Lock(); defer mu.Unlock(); return calls }

	waitUntil(t, func() bool { return count() == 1 })
	time.Sleep(60 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("%d reloads with no change, want the one at start", n)
	}
	// A renewal: the first reload fails, the next tick succeeds, then no more.
	before := edgeCertReloadFailures.Value()
	mu.Lock()
	failNext = 1
	mu.Unlock()
	replaceFile(t, cert, "renewed")
	waitUntil(t, func() bool { return count() >= 3 })
	time.Sleep(60 * time.Millisecond)
	if n := count(); n != 3 {
		t.Fatalf("%d reloads for one change (one failed), want 3", n)
	}
	if got := edgeCertReloadFailures.Value() - before; got != 1 {
		t.Fatalf("aerolvm_edge_cert_reload_failures_total rose by %d, want 1", got)
	}
	// The file gone for a moment: reported, no reload.
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return strings.Contains(logs.String(), "cannot read the certificate") })
	if n := count(); n != 3 {
		t.Fatalf("a missing file caused a reload (%d)", n)
	}
	cancel()
	<-done
	for _, want := range []string{"the edge serves the one before; trying again", "caddy reloaded its certificates"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("logs lack %q: %s", want, logs.String())
		}
	}
}

// testCert is a self-signed certificate for names that expires at
// notAfter, and its PEM.
func testCert(t *testing.T, notAfter time.Time, names ...string) (*x509.Certificate, string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		names = []string{testEdgeDomain, "*." + testEdgeDomain}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key
}

// testCertPEM is a self-signed certificate that expires at notAfter, in PEM.
func testCertPEM(t *testing.T, notAfter time.Time) string {
	_, p, _ := testCert(t, notAfter)
	return p
}

// Without a domain to ask the edge for, aerolvm_edge_cert_not_after_unix
// follows the file Caddy last loaded without an error: set once the reload
// at start took it, moved by a renewal Caddy took, kept when a file cannot
// be parsed.
func TestWatchTLSCertificateRecordsExpiry(t *testing.T) {
	fastWatch(t)
	first := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	renewed := first.Add(60 * 24 * time.Hour)
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls.crt")
	// The leaf first, then a chain certificate that expires sooner: the
	// metric is the leaf's.
	if err := os.WriteFile(cert, []byte(testCertPEM(t, first)+testCertPEM(t, first.Add(-24*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	var refuse atomic.Bool
	reload := func(context.Context) (bool, error) {
		if refuse.Load() {
			return false, errors.New("caddy: private key does not match public key")
		}
		return true, nil
	}
	var logs syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, cert, "", reload, nil, nil, slog.New(slog.NewTextHandler(&logs, nil)))
		close(done)
	}()
	waitUntil(t, func() bool { return edgeCertNotAfterUnix.Value() == first.Unix() })

	// A key block before the certificate is skipped.
	replaceFile(t, cert, "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"+testCertPEM(t, renewed))
	waitUntil(t, func() bool { return edgeCertNotAfterUnix.Value() == renewed.Unix() })

	// A renewal Caddy refuses: the metric stays on what Caddy last took.
	refuse.Store(true)
	before := edgeCertReloadFailures.Value()
	replaceFile(t, cert, testCertPEM(t, renewed.Add(30*24*time.Hour)))
	waitUntil(t, func() bool { return edgeCertReloadFailures.Value() >= before+2 })
	if got := edgeCertNotAfterUnix.Value(); got != renewed.Unix() {
		t.Fatalf("a refused file moved the metric to %d", got)
	}

	// Not a certificate: logged, and the last expiry stays. The file is
	// replaced before reloads are accepted again: the other way round, a
	// check in between takes the refused renewal and moves the metric
	// (review of #1940, P3-R2-8).
	replaceFile(t, cert, "not a certificate")
	refuse.Store(false)
	waitUntil(t, func() bool { return strings.Contains(logs.String(), "cannot parse the certificate's expiry") })
	// A CERTIFICATE block that is not DER: the same.
	replaceFile(t, cert, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	waitUntil(t, func() bool { return strings.Count(logs.String(), "cannot parse the certificate's expiry") >= 2 })
	cancel()
	<-done
	if got := edgeCertNotAfterUnix.Value(); got != renewed.Unix() {
		t.Fatalf("after a bad certificate the metric moved to %d", got)
	}
}

// Review of #1940, P2-1: a renewed Secret whose key does not match is
// refused by Caddy, which keeps serving the old certificate. The metric
// shows the served one (3 days left, so the 14-day alert fires), not the
// file's 90 days, and each refused reload is counted.
func TestWatchTLSCertificateReportsWhatIsServed(t *testing.T) {
	fastWatch(t)
	servedLeaf, servedPEM, _ := testCert(t, time.Now().Add(3*24*time.Hour).UTC().Truncate(time.Second))
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls.crt")
	if err := os.WriteFile(cert, []byte(servedPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads atomic.Int32
	reload := func(context.Context) (bool, error) {
		if reloads.Add(1) == 1 {
			return true, nil // the reload at start: the same file
		}
		return false, errors.New("caddy: loading certificates: tls: private key does not match public key")
	}
	var mu sync.Mutex
	serving, servedErr := servedLeaf, error(nil)
	served := func(context.Context) (*x509.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		return serving, servedErr
	}
	var logs syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, cert, testEdgeDomain, reload, served, nil, slog.New(slog.NewTextHandler(&logs, nil)))
		close(done)
	}()
	waitUntil(t, func() bool { return edgeCertNotAfterUnix.Value() == servedLeaf.NotAfter.Unix() })
	before := edgeCertReloadFailures.Value()
	replaceFile(t, cert, testCertPEM(t, time.Now().Add(90*24*time.Hour)))
	waitUntil(t, func() bool { return reloads.Load() >= 4 })
	if got := edgeCertNotAfterUnix.Value(); got != servedLeaf.NotAfter.Unix() {
		t.Fatalf("every reload was refused, so the edge serves the certificate expiring %s; the metric says %s",
			servedLeaf.NotAfter.Format(time.RFC3339), time.Unix(got, 0).UTC().Format(time.RFC3339))
	}
	if got := edgeCertReloadFailures.Value() - before; got < 3 {
		t.Fatalf("aerolvm_edge_cert_reload_failures_total rose by %d after 3 refused reloads", got)
	}
	if got := edgeCertNamesMissing.Value(); got != 0 {
		t.Fatalf("aerolvm_edge_cert_names_missing = %d for a certificate naming both", got)
	}
	// A certificate for other names is served (P3-4): both names missing.
	other, _, _ := testCert(t, time.Now().Add(80*24*time.Hour), "other.example")
	mu.Lock()
	serving = other
	mu.Unlock()
	waitUntil(t, func() bool { return edgeCertNamesMissing.Value() == 2 })
	// One without the wildcard: one missing.
	apex, _, _ := testCert(t, time.Now().Add(80*24*time.Hour), testEdgeDomain)
	mu.Lock()
	serving = apex
	mu.Unlock()
	waitUntil(t, func() bool { return edgeCertNamesMissing.Value() == 1 })
	if got := edgeTLSOKString(); got != "1" {
		t.Fatalf("aerolvm_edge_tls_ok = %s while the edge answers", got)
	}
	// The edge does not answer in time (a wedged Caddy accepts the
	// connection and never finishes the handshake): counted, down, and
	// the expiry and names it last served are no longer claimed.
	readsBefore := edgeCertReadFailures.Value()
	mu.Lock()
	serving, servedErr = nil, context.DeadlineExceeded
	mu.Unlock()
	waitUntil(t, func() bool { return edgeCertReadFailures.Value() >= readsBefore+2 })
	if got := edgeTLSOKString(); got != "0" {
		t.Fatalf("aerolvm_edge_tls_ok = %s while the handshake fails", got)
	}
	if edgeCertNamesMissing.Value() != 0 || edgeCertNotAfterUnix.Value() != 0 {
		t.Fatalf("a failed handshake left the last good values: names missing %d, expiry %d", edgeCertNamesMissing.Value(), edgeCertNotAfterUnix.Value())
	}
	if !strings.Contains(logs.String(), "cannot read the certificate the edge serves") {
		t.Fatalf("logs: %s", logs.String())
	}
	// It answers again: up, and the values are back.
	mu.Lock()
	serving, servedErr = apex, nil
	mu.Unlock()
	waitUntil(t, func() bool { return edgeTLSOKString() == "1" && edgeCertNotAfterUnix.Value() == apex.NotAfter.Unix() })
	cancel()
	<-done
	if edgeCertNamesMissing.Value() != 1 {
		t.Fatalf("aerolvm_edge_cert_names_missing = %d after the edge answered again", edgeCertNamesMissing.Value())
	}
}

// Review of #1940, P3-R2-1: on a wedged Caddy a reload hangs until the
// Caddy client gives up (SB_HTTP_CLIENT_TIMEOUT, 180 s, or never at 0).
// The reads of what the edge serves go on meanwhile, so
// aerolvm_edge_tls_ok drops at the next check, not minutes later.
func TestWatchTLSCertificateReadsWhileReloadHangs(t *testing.T) {
	fastWatch(t)
	cert := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(cert, []byte(testCertPEM(t, time.Now().Add(80*24*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	leaf, _, _ := testCert(t, time.Now().Add(20*24*time.Hour))
	var wedged atomic.Bool
	served := func(context.Context) (*x509.Certificate, error) {
		if wedged.Load() {
			return nil, context.DeadlineExceeded // takes the connection, never answers
		}
		return leaf, nil
	}
	var reloads atomic.Int32
	reload := func(ctx context.Context) (bool, error) {
		if reloads.Add(1) == 1 {
			return false, errors.New("caddy: private key does not match public key")
		}
		<-ctx.Done() // the wedge: the admin API never answers
		return false, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, cert, testEdgeDomain, reload, served, nil, slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
		close(done)
	}()
	waitUntil(t, func() bool { return reloads.Load() == 2 && edgeTLSOKString() == "1" })
	readsBefore := edgeCertReadFailures.Value()
	wedged.Store(true)
	waitUntil(t, func() bool { return edgeTLSOKString() == "0" && edgeCertReadFailures.Value() >= readsBefore+2 })
	if n := reloads.Load(); n != 2 {
		t.Fatalf("%d reloads, want the second still hanging", n)
	}
	if edgeCertNotAfterUnix.Value() != 0 {
		t.Fatalf("the expiry stayed at %d while the edge serves nothing", edgeCertNotAfterUnix.Value())
	}
	cancel()
	<-done
}

// #1967 kind lab: the :443 listener is sandboxd's own, put in by boot's
// EnsureLayer4Ready, so read before that every boot counted a read failure
// and warned. The reader waits for servedFrom, and so does the reload loop's
// look at the edge after a reload
// (TestEdgeCertReloaderLooksOnceTheListenerIsUp). A ctx that ends first
// ends the watch with no read.
func TestWatchTLSCertificateReadsServedFromBoot(t *testing.T) {
	fastWatch(t)
	cert := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(cert, []byte(testCertPEM(t, time.Now().Add(80*24*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	leaf, _, _ := testCert(t, time.Now().Add(20*24*time.Hour))
	var reads, reloads atomic.Int32
	served := func(context.Context) (*x509.Certificate, error) { reads.Add(1); return leaf, nil }
	reload := func(context.Context) (bool, error) { reloads.Add(1); return true, nil }
	readsBefore := edgeCertReadFailures.Value()
	booted := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, cert, testEdgeDomain, reload, served, booted, slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
		close(done)
	}()
	waitUntil(t, func() bool { return reloads.Load() == 1 })
	time.Sleep(50 * time.Millisecond) // five watch intervals
	if n := reads.Load(); n != 0 {
		t.Fatalf("%d reads of the served certificate before the listener booted, want 0", n)
	}
	if got := edgeTLSOKString(); got != "null" {
		t.Fatalf("aerolvm_edge_tls_ok = %s before the listener booted, want no value", got)
	}
	close(booted)
	waitUntil(t, func() bool { return reads.Load() >= 1 && edgeTLSOKString() == "1" })
	if got := edgeCertReadFailures.Value() - readsBefore; got != 0 {
		t.Fatalf("%d read failures, want 0", got)
	}
	cancel()
	<-done

	// The daemon stops before boot put in the listener.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	reads.Store(0)
	watchTLSCertificate(ctx, cert, testEdgeDomain, reload, served, make(chan struct{}), slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	if n := reads.Load(); n != 0 {
		t.Fatalf("%d reads after the watch ended before the listener booted", n)
	}
}

// edgeTLSOKString is aerolvm_edge_tls_ok as the metrics exporter reads it.
func edgeTLSOKString() string { return expvar.Get("aerolvm_edge_tls_ok").String() }

// aerolvm_edge_tls_ok has no value until a handshake ran, so a sandboxd
// that makes none (no domain: the expiry follows the file) is not "down".
// The exporter drops a value that is not a number.
func TestEdgeTLSOKAbsentUntilAHandshake(t *testing.T) {
	fastWatch(t)
	if got := edgeTLSOKString(); got != "null" {
		t.Fatalf("aerolvm_edge_tls_ok = %s before any handshake, want no value", got)
	}
	readsBefore := edgeCertReadFailures.Value()
	cert := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(cert, []byte(testCertPEM(t, time.Now().Add(80*24*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	watchTLSCertificate(ctx, cert, "", func(context.Context) (bool, error) { return true, nil }, nil, nil,
		slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	if got := edgeTLSOKString(); got != "null" {
		t.Fatalf("aerolvm_edge_tls_ok = %s with no handshake to make", got)
	}
	if got := edgeCertReadFailures.Value() - readsBefore; got != 0 {
		t.Fatalf("aerolvm_edge_cert_read_failures_total rose by %d with no handshake to make", got)
	}
	if s, ok := exportedSample("aerolvm_edge_tls_ok"); ok {
		t.Fatalf("the exporter publishes aerolvm_edge_tls_ok %+v with no handshake made", s)
	}
	// A handshake that fails: exported as 0, the value the alert reads.
	recordServedCert(context.Background(), func(context.Context) (*x509.Certificate, error) {
		return nil, context.DeadlineExceeded
	}, testEdgeDomain, slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	if s, ok := exportedSample("aerolvm_edge_tls_ok"); !ok || s.Int64 == nil || *s.Int64 != 0 {
		t.Fatalf("after a failed handshake the exporter has %+v (found %v), want 0", s, ok)
	}
}

func exportedSample(name string) (observability.ExpvarSample, bool) {
	for _, s := range observability.CollectAerolVMExpvars() {
		if s.Name == name {
			return s, true
		}
	}
	return observability.ExpvarSample{}, false
}

// Review of #1940, P2-1: a new sandboxd reloads the file on disk at once.
// The edge container outlives a sandboxd restart, so a renewal that landed
// while sandboxd was down would otherwise never be served.
func TestWatchTLSCertificateReloadsAtStart(t *testing.T) {
	fastWatch(t)
	tlsCertWatchInterval = time.Hour
	cert := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.WriteFile(cert, []byte(testCertPEM(t, time.Now().Add(80*24*time.Hour))), 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	watchTLSCertificate(ctx, cert, testEdgeDomain, func(context.Context) (bool, error) { reloads.Add(1); return true, nil }, nil, nil,
		slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	if reloads.Load() != 1 {
		t.Fatalf("%d reloads at start, want 1", reloads.Load())
	}
}

// The file missing at start: reported, no reload until it is there.
func TestWatchTLSCertificateStartsWithoutTheFile(t *testing.T) {
	var logs syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	watchTLSCertificate(ctx, filepath.Join(t.TempDir(), "missing.crt"), testEdgeDomain, func(context.Context) (bool, error) {
		t.Fatal("reloaded with no certificate")
		return false, nil
	}, nil, nil, slog.New(slog.NewTextHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "cannot read the certificate") {
		t.Fatalf("logs: %s", logs.String())
	}
}

// Review of #1981, P3-3: sandboxd and the edge read the Secret from two
// volumes that the kubelet updates each on its own. When sandboxd's copy
// changes first, a reload makes the edge read its old files again and
// succeeds. The new file must not count as loaded until the edge serves it,
// or the reloads stop and the edge serves the old certificate until it
// expires.
func TestWatchTLSCertificateWaitsForTheEdgesCopy(t *testing.T) {
	fastWatch(t)
	dir := t.TempDir()
	mine, edges := filepath.Join(dir, "sandboxd", "tls.crt"), filepath.Join(dir, "edge", "tls.crt")
	write := func(path string, leaf *x509.Certificate) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	before, _, _ := testCert(t, time.Now().Add(20*24*time.Hour))
	renewed, _, _ := testCert(t, time.Now().Add(80*24*time.Hour))
	write(mine, before)
	write(edges, before)
	var mu sync.Mutex
	var serving *x509.Certificate
	var reloads atomic.Int32
	// The edge loads its own volume's files; it serves what it loaded.
	reload := func(context.Context) (bool, error) {
		leaf, err := fileLeaf(edges)
		if err != nil {
			return false, err
		}
		mu.Lock()
		serving = leaf
		mu.Unlock()
		reloads.Add(1)
		return true, nil
	}
	served := func(context.Context) (*x509.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if serving == nil {
			return nil, errors.New("the edge serves nothing yet")
		}
		return serving, nil
	}
	servingIs := func(c *x509.Certificate) bool {
		mu.Lock()
		defer mu.Unlock()
		return serving != nil && bytes.Equal(serving.Raw, c.Raw)
	}
	var logs syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchTLSCertificate(ctx, mine, testEdgeDomain, reload, served, nil, slog.New(slog.NewTextHandler(&logs, nil)))
		close(done)
	}()
	waitUntil(t, func() bool { return reloads.Load() == 1 })
	time.Sleep(50 * time.Millisecond) // five checks
	if n := reloads.Load(); n != 1 {
		t.Fatalf("%d reloads while both copies were the same, want 1", n)
	}
	failuresBefore := edgeCertReloadFailures.Value()

	write(mine, renewed) // sandboxd's copy first; the edge's is still the one before
	waitUntil(t, func() bool { return reloads.Load() >= 4 })
	if servingIs(renewed) {
		t.Fatal("the edge serves a file its volume does not have")
	}
	if edgeCertReloadFailures.Value() == failuresBefore || !strings.Contains(logs.String(), "the edge serves another one than the file") {
		t.Fatalf("a reload the edge did not take is not counted or logged: failures %d -> %d, logs: %s",
			failuresBefore, edgeCertReloadFailures.Value(), logs.String())
	}

	write(edges, renewed) // the kubelet catches up
	waitUntil(t, func() bool { return servingIs(renewed) })
	time.Sleep(20 * time.Millisecond) // the reload that took it is recorded
	n := reloads.Load()
	time.Sleep(50 * time.Millisecond)
	if got := reloads.Load(); got != n {
		t.Fatalf("%d more reloads after the edge serves the file, want none", got-n)
	}
	cancel()
	<-done
}

// A handshake that fails right after a reload says nothing about the files.
// The listener is gone (an edge that restarted alone, until the edge audit
// puts it back) or not up yet, and a reload cannot bring it back: the
// checks after look at the edge again, with no reload, and count no reload
// failure (the reader counts the failed handshakes). Once the edge answers
// with the file, it is loaded: one reload in all.
func TestEdgeCertReloaderLooksAgainWhenTheHandshakeFails(t *testing.T) {
	cert := filepath.Join(t.TempDir(), "tls.crt")
	leaf, pemText, _ := testCert(t, time.Now().Add(80*24*time.Hour))
	if err := os.WriteFile(cert, []byte(pemText), 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads, reads atomic.Int32
	r := &edgeCertReloader{
		path:   cert,
		reload: func(context.Context) (bool, error) { reloads.Add(1); return true, nil },
		served: func(context.Context) (*x509.Certificate, error) {
			if reads.Add(1) <= 3 {
				return nil, errors.New("connection refused")
			}
			return leaf, nil
		},
		logger: slog.New(slog.NewTextHandler(&syncBuf{}, nil)),
	}
	failuresBefore := edgeCertReloadFailures.Value()
	for range 8 {
		r.check(context.Background())
	}
	if got := reloads.Load(); got != 1 {
		t.Fatalf("%d reloads, want 1: a failed handshake is looked at again, not reloaded", got)
	}
	if n := reads.Load(); n != 4 {
		t.Fatalf("%d handshakes, want 4 (3 failed, then the file, then none)", n)
	}
	if r.loaded == ([32]byte{}) {
		t.Fatal("the file the edge serves is not loaded")
	}
	if got := edgeCertReloadFailures.Value() - failuresBefore; got != 0 {
		t.Fatalf("%d reload failures counted for failed handshakes, want 0", got)
	}

	// A file whose leaf does not parse cannot be compared: it counts as
	// served, as before the check.
	if err := os.WriteFile(cert, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if held, _, _ := r.edgeHolds(context.Background()); held != edgeHasFile {
		t.Fatalf("a file with no leaf to compare: %d, want edgeHasFile", held)
	}
}

// At boot the reload loop reloads at once, but the edge's :443 listener is
// sandboxd's own, up only after boot's EnsureLayer4Ready. The look after
// the reload waits for servedFrom, so boot costs one reload, not one more
// a minute later, and no failed handshake. A ctx that ends first ends the
// wait, and nothing is loaded.
func TestEdgeCertReloaderLooksOnceTheListenerIsUp(t *testing.T) {
	cert := filepath.Join(t.TempDir(), "tls.crt")
	leaf, pemText, _ := testCert(t, time.Now().Add(80*24*time.Hour))
	if err := os.WriteFile(cert, []byte(pemText), 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads, reads atomic.Int32
	booted := make(chan struct{})
	r := &edgeCertReloader{
		path:       cert,
		reload:     func(context.Context) (bool, error) { reloads.Add(1); return true, nil },
		served:     func(context.Context) (*x509.Certificate, error) { reads.Add(1); return leaf, nil },
		servedFrom: booted,
		logger:     slog.New(slog.NewTextHandler(&syncBuf{}, nil)),
	}
	checked := make(chan struct{})
	go func() { r.check(context.Background()); close(checked) }()
	waitUntil(t, func() bool { return reloads.Load() == 1 })
	time.Sleep(30 * time.Millisecond)
	if n := reads.Load(); n != 0 {
		t.Fatalf("%d handshakes before the listener booted, want 0", n)
	}
	close(booted)
	<-checked
	for range 5 {
		r.check(context.Background())
	}
	if got, n := reloads.Load(), reads.Load(); got != 1 || n != 1 {
		t.Fatalf("%d reloads and %d handshakes for the boot, want 1 and 1", got, n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = &edgeCertReloader{path: cert, reload: r.reload, served: r.served, servedFrom: make(chan struct{}), logger: r.logger}
	r.check(ctx)
	if r.loaded != ([32]byte{}) || reads.Load() != 1 {
		t.Fatalf("a check whose ctx ended before the listener booted: loaded %x, %d handshakes", r.loaded, reads.Load())
	}
}

// The edge keeps serving another certificate than the file (its copy of the
// Secret never updates, or the watched file is not the one the edge loads).
// Every reload ends the edge's upgraded streams 10 minutes later, so the
// reloads come later each time: 1, 2, 4, 8, then 15 checks after a miss.
// Each check counts one failure, so the alert fires as before. A change of
// the file, or the edge serving it, starts over.
func TestEdgeCertReloaderWaitsLongerAfterEachMiss(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls.crt")
	write := func(c *x509.Certificate) {
		replaceFile(t, cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
	}
	file, _, _ := testCert(t, time.Now().Add(80*24*time.Hour))
	other, _, _ := testCert(t, time.Now().Add(20*24*time.Hour))
	write(file)
	var serving atomic.Pointer[x509.Certificate]
	serving.Store(other)
	var reloadedAt []int
	check := 0
	var logs syncBuf
	r := &edgeCertReloader{
		path:   cert,
		reload: func(context.Context) (bool, error) { reloadedAt = append(reloadedAt, check); return true, nil },
		served: func(context.Context) (*x509.Certificate, error) { return serving.Load(), nil },
		logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	run := func(n int) {
		for range n {
			r.check(context.Background())
			check++
		}
	}
	failuresBefore := edgeCertReloadFailures.Value()
	run(50)
	if want := []int{0, 1, 3, 7, 15, 30, 45}; !slices.Equal(reloadedAt, want) {
		t.Fatalf("reloads at checks %v, want %v", reloadedAt, want)
	}
	if got := edgeCertReloadFailures.Value() - failuresBefore; got != 50 {
		t.Fatalf("%d reload failures in 50 checks with the edge on another certificate, want one a check", got)
	}
	if !strings.Contains(logs.String(), "the edge serves another one than the file") ||
		!strings.Contains(logs.String(), "waiting before the next reload") {
		t.Fatalf("the misses and the waits are not logged: %s", logs.String())
	}

	// A new file is reloaded at once, and its misses start over.
	renewed, _, _ := testCert(t, time.Now().Add(90*24*time.Hour))
	write(renewed)
	reloadedAt = nil
	run(4)
	if want := []int{50, 51, 53}; !slices.Equal(reloadedAt, want) {
		t.Fatalf("after the file changed, reloads at checks %v, want %v", reloadedAt, want)
	}

	// The edge serves the file while a reload waits (it restarted and read
	// its files): loaded, with no reload, and nothing counted after.
	serving.Store(renewed)
	reloadedAt = nil
	failuresBefore = edgeCertReloadFailures.Value()
	run(20)
	if len(reloadedAt) != 0 || edgeCertReloadFailures.Value() != failuresBefore {
		t.Fatalf("edge serving the file: reloads at %v, %d failures, want none",
			reloadedAt, edgeCertReloadFailures.Value()-failuresBefore)
	}
	if !strings.Contains(logs.String(), "the edge serves the changed certificate now") {
		t.Fatalf("taking the file without a reload is not logged: %s", logs.String())
	}

	// Loaded: the next change is reloaded at once again.
	write(file)
	serving.Store(file)
	run(3)
	if want := []int{74}; !slices.Equal(reloadedAt, want) {
		t.Fatalf("after the edge served the file and it changed again, reloads at %v, want %v", reloadedAt, want)
	}
}

// A Secret put back while the edge could not be read (#2014 item 4). The
// edge serves A; the file becomes B while the handshake fails (no :443), so
// Caddy takes B at the reload and B stays pending; then the file goes back
// to A. Before, every check saw the file equal to the loaded A and returned,
// and the edge served B until it restarted or the Secret changed again.
// Now the check looks at the edge while B is pending: it reloads A when the
// edge serves another certificate, takes A with no reload when the edge
// still serves it, and waits while the edge is unread.
func TestEdgeCertReloaderRevertWhileUnread(t *testing.T) {
	for _, tc := range []struct {
		name string
		// tookB: the reload while unread made the edge serve B.
		tookB bool
		// downAfter: checks after the revert with the handshake still failing.
		downAfter   int
		wantReloads int
	}{
		{"the edge took B: A is reloaded", true, 0, 1},
		{"the edge kept A: taken with no reload", false, 0, 0},
		{"the edge unread for a while, then on B: one reload once it answers", true, 3, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cert := filepath.Join(dir, "tls.crt")
			write := func(c *x509.Certificate) {
				replaceFile(t, cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
			}
			a, _, _ := testCert(t, time.Now().Add(80*24*time.Hour))
			b, _, _ := testCert(t, time.Now().Add(90*24*time.Hour))
			write(a)
			var serving atomic.Pointer[x509.Certificate]
			var down atomic.Bool
			var reloads atomic.Int32
			takeB := tc.tookB
			r := &edgeCertReloader{
				path: cert,
				reload: func(context.Context) (bool, error) {
					reloads.Add(1)
					leaf, err := fileLeaf(cert)
					if err != nil {
						return false, err
					}
					if !down.Load() || takeB {
						serving.Store(leaf) // Caddy reads its files again
					}
					return true, nil
				},
				served: func(context.Context) (*x509.Certificate, error) {
					if down.Load() {
						return nil, errors.New("connection refused")
					}
					return serving.Load(), nil
				},
				logger: slog.New(slog.NewTextHandler(&syncBuf{}, nil)),
			}
			ctx := context.Background()
			r.check(ctx) // boot: the edge serves A
			if !bytes.Equal(serving.Load().Raw, a.Raw) || r.loaded == ([32]byte{}) {
				t.Fatal("harness: A is not loaded at boot")
			}

			down.Store(true)
			write(b)
			r.check(ctx) // Caddy reloads; the handshake fails, so B is pending
			if r.pending == ([32]byte{}) {
				t.Fatal("harness: B is not pending")
			}
			write(a)
			before := reloads.Load()
			for range tc.downAfter {
				r.check(ctx)
			}
			if got := reloads.Load() - before; got != 0 {
				t.Fatalf("%d reloads while the edge was unread, want 0", got)
			}
			down.Store(false)
			for range 20 {
				r.check(ctx)
			}
			if got := reloads.Load() - before; got != int32(tc.wantReloads) {
				t.Fatalf("%d reloads after the revert, want %d", got, tc.wantReloads)
			}
			if !bytes.Equal(serving.Load().Raw, a.Raw) {
				t.Fatal("after 20 checks the edge still serves B, the certificate the Secret no longer holds")
			}
			if r.pending != ([32]byte{}) || r.loaded == ([32]byte{}) {
				t.Fatalf("pending %x, loaded %x: want A loaded and nothing pending", r.pending, r.loaded)
			}
		})
	}
}

// The file removed between the digest and the parse (the kubelet swapping
// the link): the read fails and nothing changes.
func TestLeafNotAfterMissingFile(t *testing.T) {
	if _, err := leafNotAfter(filepath.Join(t.TempDir(), "gone.crt")); err == nil {
		t.Fatal("no error for a missing file")
	}
}

// Through the edge's :443 listener (caddy-l4's when it owns :443, as the
// chart sets it up; on loopback when it listens on every address), never
// its fallback; nothing without a domain. The reader asks for the domain
// and returns the leaf. An edge that lost its listener reads as down even
// while its fallback answers (#1967).
func TestEdgeCertSource(t *testing.T) {
	if edgeCertSource(config.Config{L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443"}) != nil {
		t.Fatal("a reader with no domain to ask for")
	}
	for _, tc := range []struct {
		cfg  config.Config
		addr string
	}{
		{config.Config{Domain: testEdgeDomain, L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443"}, "127.0.0.1:443"},
		{config.Config{Domain: testEdgeDomain, L4TLSListen: "0.0.0.0:9443", L4TLSFallback: "127.0.0.1:8443"}, "127.0.0.1:9443"},
		{config.Config{Domain: testEdgeDomain, L4TLSListen: "[::]:443", L4TLSFallback: "127.0.0.1:8443"}, "127.0.0.1:443"},
		{config.Config{Domain: testEdgeDomain, L4TLSListen: "10.0.0.5:443", L4TLSFallback: "127.0.0.1:8443"}, "10.0.0.5:443"},
		{config.Config{Domain: testEdgeDomain, L4TLSListen: "443", L4TLSFallback: "127.0.0.1:8443"}, "127.0.0.1:443"},
		{config.Config{Domain: testEdgeDomain, L4TLSFallback: "127.0.0.1:8443"}, "127.0.0.1:443"},
		{config.Config{Domain: testEdgeDomain, L4TLSListen: ":443"}, "127.0.0.1:443"},
	} {
		if got := edgeCertAddr(tc.cfg); got != tc.addr {
			t.Errorf("%+v: %s, want %s", tc.cfg, got, tc.addr)
		}
	}

	leaf, certPEM, key := testCert(t, time.Now().Add(40*24*time.Hour))
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	var sni atomic.Value
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni.Store(h.ServerName)
		return &pair, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	src := edgeCertSource(config.Config{Domain: testEdgeDomain, L4TLSListen: l.Addr().String(), L4TLSFallback: "127.0.0.1:8443"})
	got, err := src(context.Background())
	if err != nil || !got.Equal(leaf) || sni.Load() != testEdgeDomain {
		t.Fatalf("the reader got %v, %v (SNI %v)", got, err, sni.Load())
	}

	// The edge restarted alone: its local site (the fallback) answers, its
	// :443 listener is gone. The reader must fail.
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goneAddr := gone.Addr().String()
	gone.Close()
	src = edgeCertSource(config.Config{Domain: testEdgeDomain, L4TLSListen: goneAddr, L4TLSFallback: l.Addr().String()})
	if got, err := src(context.Background()); err == nil {
		t.Fatalf("an edge without its :443 listener read as up (%v)", got.Subject)
	}
}

// replaceFile swaps in a new path at once, as the kubelet updates a
// mounted Secret. os.WriteFile truncates and then writes, and a 10 ms tick
// on a loaded runner read the empty file in between: two "changes" for one
// renewal, so three reloads where the test wants two.
func replaceFile(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
