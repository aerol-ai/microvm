package ingressproxy

import (
	"expvar"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
)

// Result labels for aerolvm_ask_requests_total. Bounded set — the
// expvar map key space cannot grow with traffic, only with code paths.
const (
	AskResultOK           = "ok"            // 200 — hostname recognised, Caddy may issue
	AskResultBaseDomain   = "base_domain"   // 200 — request is under SB_DOMAIN, served by wildcard policy
	AskResultUnknown      = "unknown"       // 403 — hostname not in FSM/store
	AskResultBadRequest   = "bad_request"   // 400 — missing/malformed query
	AskResultResolveError = "resolve_error" // 500 — resolver transient outage
	AskResultThrottled    = "throttled"     // 429 — daemon ACME budget exhausted
	AskResultNotOwner     = "not_owner"     // 403 — cluster mode: another node owns the name's sandbox
	AskResultOwnerUnknown = "owner_unknown" // 503 — cluster mode: no placement known here for the sandbox yet
)

var (
	// aerolvm_ask_requests_total{result} — TLSAsk hit counter. F4 alert
	// pivots on the absence of any incoming asks: if the loopback
	// listener crashes mid-process but sandboxd keeps running, every
	// new HTTPS connection fails TLS until restart. The counter going
	// flat while up==1 is the canary.
	askRequestsTotal = expvar.NewMap("aerolvm_ask_requests_total")

	// defaultIssuanceTracker is process-global. Tests use newIssuanceTracker
	// directly. We expose Recorder-style helpers so callers don't have to
	// know the tracker exists.
	defaultIssuanceTracker = newIssuanceTracker()
)

func init() {
	// aerolvm_custom_domain_cert_ask_span_seconds: see issuanceTracker.
	expvar.Publish("aerolvm_custom_domain_cert_ask_span_seconds", expvar.Func(func() any {
		return defaultIssuanceTracker.span()
	}))
}

// RecordAskResult bumps the per-result counter. Use the AskResult*
// constants — adding a freeform string would explode the label space.
func RecordAskResult(result string) {
	scaleobs.Add(askRequestsTotal, result, 1)
}

// DefaultIssuanceTracker returns the process-global tracker behind the
// aerolvm_custom_domain_cert_ask_span_seconds gauge. Wire this into
// TLSAskDeps.Tracker in production. Tests build a private tracker with
// newIssuanceTracker so they don't share state.
func DefaultIssuanceTracker() IssuanceObserver {
	return defaultIssuanceTracker
}

// RecordIssuanceStart notes an OK ask for hostname on the process-global
// tracker, as the ask handler does.
func RecordIssuanceStart(hostname string) {
	defaultIssuanceTracker.Started(hostname)
}

// RecordIssuanceReady ends hostname's run on the process-global tracker.
// The daemon wires it to the custom-domain certificate sweep, which calls
// it when it sees the name's certificate in storage (#2623).
func RecordIssuanceReady(hostname string) {
	defaultIssuanceTracker.Ready(hostname)
}

// askRunGap ends a custom domain's run of asks: an OK ask that comes more
// than this long after the domain's last one starts a new run.
//
// Caddy asks before it loads a certificate from storage, before it orders
// one and before it renews one. Once it holds a certificate for the name
// that is not due for renewal, it stops asking. sandboxd
// never hears whether the order worked (Caddy is another process), so a
// run of asks is the signal it has: a run that goes on for minutes means
// Caddy keeps trying and failing to get a certificate for that name.
//
// Caddy tries again only on a visit: its maintenance pass skips on-demand
// certificates. One try lasts up to 3 minutes for a first order and up to
// 5 for a renewal, and the next visit after a failed try asks again. So a
// domain visited at least once every 15 minutes whose certificate keeps
// failing stays one run. A domain nobody visits does not ask and serves
// nothing, so it has nothing to report.
const askRunGap = 15 * time.Minute

// askRun is one domain's run of OK asks.
type askRun struct {
	first, last time.Time
}

// issuanceTracker backs aerolvm_custom_domain_cert_ask_span_seconds: the
// longest live run of OK asks, over every custom domain, from its first
// ask to its latest one, in seconds. 0 when no run is longer than one ask.
//
// It replaced aerolvm_acme_lock_held_seconds (#2489). That gauge counted
// up from a domain's first OK ask and nothing in production ever stopped
// it, so it passed 5 minutes for every new custom domain. And no lock was
// held: certmagic-s3's Lock does nothing.
//
// A run ends when the sweep sees the domain's certificate in storage
// (Ready), or askRunGap after its last ask. Only a stored certificate ends
// it early: a failed try is the very thing a long run shows, and an ask
// that started no order (a renewal that works, a name owned elsewhere)
// is a single ask, a span of 0, that the gap ends.
//
// Memory is bounded: an ended run is dropped on each scrape, and on an ask
// at most once per askRunGap, so a node nobody scrapes does not keep one
// entry for every domain it was ever asked about.
type issuanceTracker struct {
	mu        sync.Mutex
	runs      map[string]askRun
	lastSweep time.Time
	now       func() time.Time
}

func newIssuanceTracker() *issuanceTracker {
	return &issuanceTracker{runs: make(map[string]askRun), now: time.Now}
}

// Started implements IssuanceObserver: the ask handler answered OK for
// host, so Caddy may load, order or renew its certificate now.
func (t *issuanceTracker) Started(host string) {
	if host == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	// One sweep per gap, not one per ask: after a restart Caddy asks once
	// for every domain it serves, and a sweep on each of those asks would
	// cost the square of the domain count.
	if now.Sub(t.lastSweep) > askRunGap {
		t.dropEndedLocked(now)
		t.lastSweep = now
	}
	r, ok := t.runs[host]
	if !ok || now.Sub(r.last) > askRunGap {
		r.first = now
	}
	r.last = now
	t.runs[host] = r
}

// Ready ends host's run: its certificate is in storage, so the asks that
// made the run are over. Without it a domain whose order took minutes
// kept that span on the gauge for askRunGap after it was issued.
func (t *issuanceTracker) Ready(host string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.runs, host)
}

// span is the gauge's value: the longest live run in seconds. It drops the
// runs that ended.
func (t *issuanceTracker) span() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.dropEndedLocked(now)
	t.lastSweep = now
	var longest time.Duration
	for _, r := range t.runs {
		longest = max(longest, r.last.Sub(r.first))
	}
	return longest.Seconds()
}

// dropEndedLocked forgets the runs whose last ask is more than askRunGap
// old. Caller holds t.mu.
func (t *issuanceTracker) dropEndedLocked(now time.Time) {
	for host, r := range t.runs {
		if now.Sub(r.last) > askRunGap {
			delete(t.runs, host)
		}
	}
}

// live reports whether host has a run. Test-only.
func (t *issuanceTracker) live(host string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.runs[host]
	return ok
}

// tracked is the number of domains with a live run. Test-only.
func (t *issuanceTracker) tracked() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.runs)
}
