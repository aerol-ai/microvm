package ingressproxy

import (
	"expvar"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestIssuanceTrackerSpan pins what aerolvm_custom_domain_cert_ask_span_seconds
// reads: the longest live run of OK asks, from a domain's first ask to its
// latest one. Each step moves the clock, then asks for a domain (or not),
// and the gauge is read after the last step.
//
// The first row is #2489's: the old aerolvm_acme_lock_held_seconds counted
// up from a domain's first ask and nothing cleared it, so one new custom
// domain passed 300 s and fired SandboxdACMELockStuck. One ask, then quiet,
// must read 0.
func TestIssuanceTrackerSpan(t *testing.T) {
	type step struct {
		after time.Duration
		host  string // "" moves the clock only
	}
	cases := []struct {
		name  string
		steps []step
		want  time.Duration
	}{
		{"one ask, then quiet for 30 minutes (#2489)", []step{{0, "a.example"}, {30 * time.Minute, ""}}, 0},
		{"no ask", nil, 0},
		{"asks that keep coming", []step{{0, "a.example"}, {3 * time.Minute, "a.example"}, {3 * time.Minute, "a.example"}}, 6 * time.Minute},
		{"a run that ended keeps its span until the gap passes", []step{{0, "a.example"}, {6 * time.Minute, "a.example"}, {askRunGap, ""}}, 6 * time.Minute},
		{"then it reads 0", []step{{0, "a.example"}, {6 * time.Minute, "a.example"}, {askRunGap + time.Second, ""}}, 0},
		{"an ask after the gap starts a new run", []step{{0, "a.example"}, {5 * time.Minute, "a.example"}, {askRunGap + time.Second, "a.example"}}, 0},
		{"an ask just inside the gap keeps the run", []step{{0, "a.example"}, {askRunGap, "a.example"}}, askRunGap},
		{"the longest run over every domain", []step{{0, "a.example"}, {0, "b.example"}, {2 * time.Minute, "a.example"}, {5 * time.Minute, "b.example"}}, 7 * time.Minute},
		{"one ask per domain, as after a restart", []step{{0, "a.example"}, {time.Second, "b.example"}, {time.Second, "c.example"}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			tr := newIssuanceTracker()
			tr.now = clk.Now
			for _, s := range tc.steps {
				clk.advance(s.after)
				if s.host != "" {
					tr.Started(s.host)
				}
			}
			if got := tr.span(); got != tc.want.Seconds() {
				t.Fatalf("span = %v s, want %v s", got, tc.want.Seconds())
			}
		})
	}
}

// TestIssuanceTrackerReady pins #2623: the sweep seeing a domain's
// certificate in storage ends its run at once, so the gauge stops showing
// it then, not askRunGap after its last ask. Each step moves the clock,
// then asks for a domain or marks it ready; the gauge is read at the end.
func TestIssuanceTrackerReady(t *testing.T) {
	type step struct {
		after time.Duration
		host  string
		ready bool // the sweep saw host ready, in place of an ask
	}
	cases := []struct {
		name  string
		steps []step
		want  time.Duration
	}{
		{"a run with no ready keeps its span", []step{{0, "a.example", false}, {6 * time.Minute, "a.example", false}, {10 * time.Second, "", false}}, 6 * time.Minute},
		{"ready ends the run at once", []step{{0, "a.example", false}, {6 * time.Minute, "a.example", false}, {10 * time.Second, "a.example", true}}, 0},
		{"ready ends only that domain's run", []step{{0, "a.example", false}, {0, "b.example", false}, {5 * time.Minute, "a.example", false}, {2 * time.Minute, "b.example", false}, {0, "b.example", true}}, 5 * time.Minute},
		{"an ask after ready starts a new run", []step{{0, "a.example", false}, {6 * time.Minute, "a.example", false}, {0, "a.example", true}, {time.Minute, "a.example", false}}, 0},
		{"ready for a domain with no run", []step{{0, "a.example", true}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			tr := newIssuanceTracker()
			tr.now = clk.Now
			for _, s := range tc.steps {
				clk.advance(s.after)
				switch {
				case s.ready:
					tr.Ready(s.host)
				case s.host != "":
					tr.Started(s.host)
				}
			}
			if got := tr.span(); got != tc.want.Seconds() {
				t.Fatalf("span = %v s, want %v s", got, tc.want.Seconds())
			}
		})
	}
}

// TestIssuanceTrackerDropsEndedRuns: the tracker keeps a run only while it
// is live, so its memory follows the domains Caddy asks about now, not every
// domain it was ever asked about. An ask sweeps at most once per gap; a
// scrape always does.
func TestIssuanceTrackerDropsEndedRuns(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	tr := newIssuanceTracker()
	tr.now = clk.Now
	tr.Started("")
	if got := tr.tracked(); got != 0 {
		t.Fatalf("tracked = %d after an ask with no host, want 0", got)
	}
	for i := range 1000 {
		tr.Started(fmt.Sprintf("d%d.example", i))
	}
	if got := tr.tracked(); got != 1000 {
		t.Fatalf("tracked = %d after 1000 asks, want 1000", got)
	}

	clk.advance(askRunGap + time.Second)
	tr.Started("new.example")
	if got := tr.tracked(); got != 1 {
		t.Fatalf("tracked = %d after an ask past the gap, want 1 (the ended runs dropped)", got)
	}

	// Within one gap of that sweep an ask does not sweep again.
	clk.advance(time.Minute)
	tr.Started("other.example")
	clk.advance(13 * time.Minute)
	tr.Started("third.example")
	if got := tr.tracked(); got != 3 {
		t.Fatalf("tracked = %d, want 3: an ask sweeps once per gap", got)
	}
	// A scrape drops new.example, whose last ask is now past the gap.
	clk.advance(2 * time.Minute)
	if got := tr.span(); got != 0 {
		t.Fatalf("span = %v, want 0", got)
	}
	if got := tr.tracked(); got != 2 {
		t.Fatalf("tracked = %d after a scrape, want 2", got)
	}
}

// TestIssuanceGaugeIsPublished: production publishes the new gauge from the
// default tracker, and neither of the old lock-named series. The histogram
// went too: only a completion call it never had could fill it.
func TestIssuanceGaugeIsPublished(t *testing.T) {
	v := expvar.Get("aerolvm_custom_domain_cert_ask_span_seconds")
	f, ok := v.(expvar.Func)
	if !ok {
		t.Fatalf("aerolvm_custom_domain_cert_ask_span_seconds is %T, want expvar.Func", v)
	}
	if _, ok := f().(float64); !ok {
		t.Fatalf("the gauge returns %T, want float64", f())
	}
	for _, old := range []string{"aerolvm_acme_lock_held_seconds", "aerolvm_acme_lock_acquire_duration_seconds_bucket"} {
		if expvar.Get(old) != nil {
			t.Errorf("%s is still published", old)
		}
	}
	if DefaultIssuanceTracker() != IssuanceObserver(defaultIssuanceTracker) {
		t.Fatal("DefaultIssuanceTracker is not the tracker behind the gauge")
	}
	RecordIssuanceStart("test-global.example.com")
	RecordIssuanceStart("")
	if !defaultIssuanceTracker.live("test-global.example.com") {
		t.Fatal("RecordIssuanceStart did not reach the default tracker")
	}
	RecordIssuanceReady("test-global.example.com")
	if defaultIssuanceTracker.live("test-global.example.com") {
		t.Fatal("RecordIssuanceReady did not end the run on the default tracker")
	}
}

// TestRecordAskResultIncrementsExpvar: the package-level counter
// publishes the result label so /debug/vars surfaces F4 (listener
// liveness) as a per-result series.
func TestRecordAskResultIncrementsExpvar(t *testing.T) {
	before := readCounter(t, askRequestsTotal, AskResultOK)
	RecordAskResult(AskResultOK)
	RecordAskResult(AskResultOK)
	RecordAskResult(AskResultUnknown)

	if got := readCounter(t, askRequestsTotal, AskResultOK) - before; got != 2 {
		t.Fatalf("ok delta = %d, want 2", got)
	}
	if got := readCounter(t, askRequestsTotal, AskResultUnknown); got < 1 {
		t.Fatalf("unknown counter not incremented")
	}
}

func readCounter(t *testing.T, m *expvar.Map, key string) int64 {
	t.Helper()
	v := m.Get(key)
	if v == nil {
		return 0
	}
	if iv, ok := v.(*expvar.Int); ok {
		return iv.Value()
	}
	t.Fatalf("counter %q is not *expvar.Int (got %T)", key, v)
	return 0
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
