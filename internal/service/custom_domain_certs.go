package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The custom-domain certificate sweep: issuance status (#132) and the
// certificate clean-up after a detach (#127).
//
// The edge's Caddy issues a custom domain's certificate on its own, at the
// first TLS handshake for the name, after sandboxd's ask allows it. Caddy
// never calls back. Before this sweep nothing moved a domain past
// pending_dns, and a detached domain's certificate stayed in Caddy's
// storage until its renewal came round (about 60 days).
//
// Each pass, on the node that holds the rows (the owner: its Caddy ends
// the TLS for the name, so its ask sees the name):
//
//  1. A name the ask allowed since the last pass moves from pending_dns (or
//     failed: a new attempt) to issuing, stamped with the time of the ask.
//  2. Each issuing name is read from Caddy (the plugin's certificate route,
//     caddymod/certs.go): stored → ready; a failure no older than the ask
//     → failed, with Caddy's reason as last_error. Either drains the
//     aerolvm_acme_lock_held_seconds entry. Otherwise it stays issuing. A
//     failure older than the ask is the last attempt's, read before this
//     attempt started; it is not this attempt's outcome. Caddy and its
//     sandboxd share a clock, and an attempt that fails at the CA ends a
//     round trip after the ask.
//  3. A detached name (a detach, or the destroy of its sandbox) has its
//     certificate deleted from Caddy's storage, unless it is attached again
//     by then, here or anywhere in the cluster.
//
// A pass reads only issuing rows, not pending_dns ones: a domain whose DNS
// never points here stays at pending_dns and costs nothing. A pass with no
// issuing row and no detach makes no call to Caddy. An ask or a detach
// starts a pass at once; otherwise one runs every
// customDomainCertSweepInterval.
//
// Caddy keeps the event subscription that records failures in memory.
// Boot installs it before the on-demand policy
// (EnsureCustomDomainCertEvents), and a pass with issuing rows makes sure
// of it first (one GET; a write only after an edge restart). A Caddy
// without the plugin (an older release Caddy, or one from Caddy's build
// service) answers the route with 404: statuses stay as they are, deletes
// are dropped and counted, and that is logged once.

var (
	customDomainCertSweepInterval = 10 * time.Second
	// customDomainCertSweepLimit caps the issuing rows one pass reads.
	customDomainCertSweepLimit = 256
	// customDomainCertDeleteAttempts is how many passes a delete is tried
	// (Caddy or its storage failing) before it is given up and counted.
	customDomainCertDeleteAttempts = 5
)

// aerolvm_custom_domain_cert_cleanups_total{result}: deleted (files
// removed), none (nothing stored), kept (attached again), orphaned (not
// deleted: the edge's Caddy lacks the plugin, or every attempt failed; the
// certificate stays until its renewal drops it).
var customDomainCertCleanups = expvar.NewMap("aerolvm_custom_domain_cert_cleanups_total")

// aerolvm_custom_domain_status_changes_total{status}: moves the sweep made.
var customDomainStatusChanges = expvar.NewMap("aerolvm_custom_domain_status_changes_total")

// errSweepStore marks a pass's error as the node's store's, so it is
// logged as the store's and not as the edge's: the edge answered, and
// on-call should look at the node's database, not at Caddy (#2622).
var errSweepStore = errors.New("the node's store")

type customDomainCertWork struct {
	mu      sync.Mutex
	asked   map[string]time.Time // name → its first ask since the last pass
	deletes map[string]int       // name → failed attempts
	kick    chan struct{}
	// done drains a name's issuance gauge (ingressproxy
	// RecordIssuanceCompleted, wired by the daemon; ingressproxy imports
	// this package, so it is a func).
	done func(host string)
	// running: the sweep runs on this node. Without it nothing is queued,
	// since nothing would drain the queue.
	running atomic.Bool
	// noPlugin, failing (the edge) and storeFailing make the sweep log
	// once per run.
	noPlugin     atomic.Bool
	failing      atomic.Bool
	storeFailing atomic.Bool
}

func (w *customDomainCertWork) kickChan() chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.kick == nil {
		w.kick = make(chan struct{}, 1)
	}
	return w.kick
}

func (w *customDomainCertWork) wake() {
	select {
	case w.kickChan() <- struct{}{}:
	default:
	}
}

// take returns the work queued since the last pass and clears it.
func (w *customDomainCertWork) take() (asked map[string]time.Time, deletes map[string]int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	asked, deletes = w.asked, w.deletes
	w.asked, w.deletes = nil, nil
	return asked, deletes
}

// retryDelete puts a failed delete back for the next pass.
func (w *customDomainCertWork) retryDelete(host string, attempts int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.deletes == nil {
		w.deletes = map[string]int{}
	}
	if _, queued := w.deletes[host]; !queued {
		w.deletes[host] = attempts
	}
}

// customDomainAskObserver is the TLS ask's issuance observer: the ask
// allowed Caddy an attempt for host. It only queues the name: the ask runs
// inside a client's TLS handshake, and the status write waits for the
// sweep.
type customDomainAskObserver struct{ s *Service }

func (o customDomainAskObserver) Started(host string) {
	w := &o.s.customDomainCerts
	if !w.running.Load() {
		return
	}
	host = strings.ToLower(host)
	now := time.Now()
	w.mu.Lock()
	if w.asked == nil {
		w.asked = map[string]time.Time{}
	}
	if _, ok := w.asked[host]; !ok {
		w.asked[host] = now
	}
	w.mu.Unlock()
	w.wake()
}

// CustomDomainIssuanceObserver is what the daemon adds to the TLS ask's
// issuance observers.
func (s *Service) CustomDomainIssuanceObserver() interface{ Started(hostname string) } {
	return customDomainAskObserver{s: s}
}

// AttachCustomDomainIssuanceDone sets the call that drains a name's
// issuance gauge once the sweep sees it ready or failed.
func (s *Service) AttachCustomDomainIssuanceDone(done func(hostname string)) {
	s.customDomainCerts.mu.Lock()
	s.customDomainCerts.done = done
	s.customDomainCerts.mu.Unlock()
}

// queueCustomDomainCertDelete queues the delete of a detached name's
// certificate. In memory only: a restart before the pass loses it, and the
// certificate then stays until its renewal drops it, as before.
func (s *Service) queueCustomDomainCertDelete(host string) {
	w := &s.customDomainCerts
	if !w.running.Load() {
		return
	}
	w.mu.Lock()
	if w.deletes == nil {
		w.deletes = map[string]int{}
	}
	w.deletes[strings.ToLower(host)] = 0
	w.mu.Unlock()
	w.wake()
}

// EnsureCustomDomainCertEvents installs the certificate event subscription
// at boot, before the on-demand TLS policy lets the first attempt start.
//
// WHY: certmagic sends an attempt's cert_failed to the subscriptions the
// edge holds when it fails. A subscription the sweep installs at the ask
// comes too late for that attempt: a fast failure (a CA that refuses at
// once) is never recorded, and the domain stays issuing until the next
// attempt. A restarted edge loses the subscription with the on-demand
// policy, and boot installs both, so a boot that installs this first
// leaves no such window. A failure here is logged as the sweep logs it;
// the sweep installs it again before it reads failures.
func (s *Service) EnsureCustomDomainCertEvents(ctx context.Context) {
	if s.caddy == nil || !s.caddy.Enabled() || !s.cfg.EnableCustomDomains || strings.TrimSpace(s.cfg.Domain) == "" {
		return
	}
	if err := s.caddy.EnsureCertEvents(ctx); err != nil {
		s.logSweepError(err)
	}
}

// StartCustomDomainCertSweep runs the sweep on a node with custom domains
// and an edge.
func (s *Service) StartCustomDomainCertSweep(ctx context.Context) {
	if s.caddy == nil || !s.caddy.Enabled() || !s.cfg.EnableCustomDomains || strings.TrimSpace(s.cfg.Domain) == "" {
		return
	}
	if s.customDomainCerts.running.Swap(true) {
		return
	}
	kick := s.customDomainCerts.kickChan()
	go func() {
		defer s.customDomainCerts.running.Store(false)
		t := time.NewTicker(customDomainCertSweepInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-kick:
			}
			if ctx.Err() != nil {
				return
			}
			passCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			s.sweepCustomDomainCerts(passCtx)
			cancel()
		}
	}()
}

// sweepCustomDomainCerts is one pass (see the file comment).
func (s *Service) sweepCustomDomainCerts(ctx context.Context) {
	w := &s.customDomainCerts
	asked, deletes := w.take()
	var stayed []string
	for host, at := range asked {
		moved, err := s.store.AdvanceCustomDomainStatus(ctx, host,
			[]models.CustomDomainStatus{models.CustomDomainPendingDNS, models.CustomDomainFailed}, models.CustomDomainIssuing, "", at)
		switch {
		case err != nil:
			s.logger.Warn("custom domain: cannot mark issuing", "hostname", host, "error", err)
		case moved:
			scaleobs.Add(customDomainStatusChanges, string(models.CustomDomainIssuing), 1)
		default:
			stayed = append(stayed, host)
		}
	}
	rows, err := s.store.ListCustomDomainsInStatus(ctx, models.CustomDomainIssuing, customDomainCertSweepLimit)
	if err != nil {
		err = fmt.Errorf("%w: list the issuing domains: %w", errSweepStore, err)
	} else {
		s.drainSettledAsks(stayed, rows)
		err = s.readIssuingCustomDomains(ctx, rows)
	}
	if err != nil {
		s.logSweepError(err)
	} else {
		if w.failing.Swap(false) {
			s.logger.Info("custom domain certificates: the edge answers again")
		}
		if w.storeFailing.Swap(false) {
			s.logger.Info("custom domain certificates: the node's store answers again")
		}
	}
	s.deleteDetachedCustomDomainCerts(ctx, deletes)
}

// drainSettledAsks drains the issuance gauge for an ask that started no
// attempt here: the domain is ready (a restarted edge loads its
// certificate from storage, and certmagic asks first) or is not this
// node's. Nothing else would drain it, and the gauge would read as a stuck
// issuance for 10 minutes. An ask for an issuing domain is the attempt in
// flight; its outcome drains it. With the issuing list cut at its limit,
// a domain missing from it may still be issuing, so nothing is drained.
func (s *Service) drainSettledAsks(stayed []string, issuing []store.CustomDomainRow) {
	if len(stayed) == 0 || len(issuing) >= customDomainCertSweepLimit {
		return
	}
	inFlight := make(map[string]bool, len(issuing))
	for _, r := range issuing {
		inFlight[r.Hostname] = true
	}
	for _, host := range stayed {
		if !inFlight[host] {
			s.issuanceDone(host)
		}
	}
}

func (s *Service) issuanceDone(host string) {
	s.customDomainCerts.mu.Lock()
	done := s.customDomainCerts.done
	s.customDomainCerts.mu.Unlock()
	if done != nil {
		done(host)
	}
}

func (s *Service) readIssuingCustomDomains(ctx context.Context, rows []store.CustomDomainRow) error {
	if len(rows) == 0 {
		return nil
	}
	if err := s.caddy.EnsureCertEvents(ctx); err != nil {
		return err
	}
	for _, r := range rows {
		cert, err := s.caddy.CustomDomainCert(ctx, r.Hostname)
		if err != nil {
			return err
		}
		to, lastError := models.CustomDomainStatus(""), ""
		switch {
		case cert.Stored:
			to = models.CustomDomainReady
		case cert.Failure != nil && !cert.Failure.At.Before(r.UpdatedAt):
			to, lastError = models.CustomDomainFailed, cert.Failure.Error
		default:
			continue
		}
		moved, err := s.store.AdvanceCustomDomainStatus(ctx, r.Hostname, []models.CustomDomainStatus{models.CustomDomainIssuing}, to, lastError, time.Now())
		if err != nil {
			return fmt.Errorf("%w: record %s as %s: %w", errSweepStore, r.Hostname, to, err)
		}
		if !moved {
			continue
		}
		scaleobs.Add(customDomainStatusChanges, string(to), 1)
		s.issuanceDone(r.Hostname)
		if to == models.CustomDomainFailed {
			s.logger.Warn("custom domain: the edge could not get a certificate", "hostname", r.Hostname, "sandbox_id", r.SandboxID, "error", lastError)
		}
	}
	return nil
}

// deleteDetachedCustomDomainCerts deletes each detached name's certificate
// unless the name is attached again.
func (s *Service) deleteDetachedCustomDomainCerts(ctx context.Context, deletes map[string]int) {
	for host, attempts := range deletes {
		if s.customDomainAttached(ctx, host) {
			scaleobs.Add(customDomainCertCleanups, "kept", 1)
			continue
		}
		n, err := s.caddy.DeleteCustomDomainCert(ctx, host)
		switch {
		case errors.Is(err, caddy.ErrNoCertsPlugin):
			scaleobs.Add(customDomainCertCleanups, "orphaned", 1)
			s.logNoCertsPlugin()
		case err != nil && attempts+1 < customDomainCertDeleteAttempts:
			s.customDomainCerts.retryDelete(host, attempts+1)
		case err != nil:
			scaleobs.Add(customDomainCertCleanups, "orphaned", 1)
			s.logger.Warn("custom domain: could not delete a detached domain's certificate; it stays until its renewal drops it",
				"hostname", host, "attempts", attempts+1, "error", err)
		case n > 0:
			scaleobs.Add(customDomainCertCleanups, "deleted", 1)
			s.logger.Info("custom domain: deleted a detached domain's certificate from the edge's storage", "hostname", host, "files", n)
		default:
			scaleobs.Add(customDomainCertCleanups, "none", 1)
		}
	}
}

// customDomainAttached reports whether host is attached to a sandbox again:
// in this node's store, or in the cluster's hostname index. A read that
// fails counts as attached: keeping a certificate is the safe mistake.
func (s *Service) customDomainAttached(ctx context.Context, host string) bool {
	if c := s.Cluster(); c != nil {
		if _, ok := c.ResolveCustomDomain(host); ok {
			return true
		}
	}
	_, err := s.store.ResolveCustomDomain(ctx, host)
	return err == nil || !errors.Is(err, store.ErrNotFound)
}

func (s *Service) logNoCertsPlugin() {
	if !s.customDomainCerts.noPlugin.Swap(true) {
		s.logger.Warn("custom domains: the edge's Caddy lacks AerolVM's certificate route; statuses stay as they are and detached domains' certificates stay until renewal. Install the release Caddy")
	}
}

func (s *Service) logSweepError(err error) {
	if errors.Is(err, caddy.ErrNoCertsPlugin) {
		s.logNoCertsPlugin()
		return
	}
	if errors.Is(err, errSweepStore) {
		// Not the edge's: its failing note stays as it is.
		if !s.customDomainCerts.storeFailing.Swap(true) {
			s.logger.Warn("custom domain certificates: the node's store failed; statuses stay as they are and each pass tries again", "error", err)
		}
		return
	}
	if !s.customDomainCerts.failing.Swap(true) {
		s.logger.Warn("custom domain certificates: cannot read the edge; trying again each pass", "error", err)
	}
}
