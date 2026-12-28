package containerd

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cntr "github.com/containerd/containerd/v2/client"
	remoteerrors "github.com/containerd/containerd/v2/core/remotes/errors"
	"github.com/containerd/errdefs"

	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The containerd engine reports its pulls under the aerolvm_image_pull_*
// names the SandboxdImagePull* alerts read (issue #1343). Before, it had
// its own dedup, slot cap and backoff and moved none of them, so on a
// Kubernetes worker (always containerd) the three image-pull alerts could
// never fire. The expvars are process-wide, so each test reads deltas.

const pullMetricsRef = "localhost:5000/drill/app:v1"

type pullCounters struct {
	requests, waiters, rejects, queued, inflight int64
	errors                                       map[string]int64
}

func readPullCounters() pullCounters {
	intVar := func(name string) int64 { return expvar.Get(name).(*expvar.Int).Value() }
	c := pullCounters{
		requests: intVar("aerolvm_image_pull_requests_total"),
		waiters:  intVar("aerolvm_image_pull_dedup_waiters_total"),
		rejects:  intVar("aerolvm_image_pull_backoff_rejects_total"),
		queued:   intVar("aerolvm_image_pull_queued"),
		inflight: intVar("aerolvm_image_pull_inflight"),
		errors:   map[string]int64{},
	}
	expvar.Get("aerolvm_image_pull_errors_total").(*expvar.Map).Do(func(kv expvar.KeyValue) {
		c.errors[kv.Key] = kv.Value.(*expvar.Int).Value()
	})
	return c
}

func waitForCounter(t *testing.T, what string, read func() int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for read() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d, want %d", what, read(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A failed pull counts one request and one error by reason; the next create
// of that image inside the backoff counts a request, a backoff reject and a
// "backoff" error, and never reaches the registry.
func TestEnsureImagePullMetricsErrorsAndBackoff(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	var pulls atomic.Int64
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		pulls.Add(1)
		return nil, errors.New("unexpected status from HEAD request to http://localhost:5000/v2/drill/app/manifests/v1: 429 Too Many Requests")
	}
	d := New(Config{PullFailureBackoff: time.Minute}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	before := readPullCounters()

	// Both are registry trouble that passes: the API's 503 + Retry-After,
	// not the catch-all 400.
	if _, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil); !errors.Is(err, models.ErrImagePullUnavailable) {
		t.Fatalf("first pull: %v, want the registry's error marked ErrImagePullUnavailable", err)
	}
	if _, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil); !errors.Is(err, models.ErrImagePullUnavailable) {
		t.Fatalf("second pull: %v, want the backoff's refusal marked ErrImagePullUnavailable", err)
	}

	after := readPullCounters()
	for _, c := range []struct {
		name      string
		got, want int64
	}{
		{"registry pulls", pulls.Load(), 1},
		{"requests", after.requests - before.requests, 2},
		{"backoff rejects", after.rejects - before.rejects, 1},
		{"errors{rate_limited}", after.errors["rate_limited"] - before.errors["rate_limited"], 1},
		{"errors{backoff}", after.errors["backoff"] - before.errors["backoff"], 1},
		{"dedup waiters", after.waiters - before.waiters, 0},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// A missing tag is the caller's to fix: neither its failure nor the backoff
// refusals after it are marked as registry trouble that passes, so the API
// keeps answering 400, not a 503 to retry.
func TestEnsureImageMissingTagStaysCallerError(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		return nil, errors.New(`failed to resolve reference "localhost:5000/drill/app:v1": localhost:5000/drill/app:v1: not found`)
	}
	d := New(Config{PullFailureBackoff: time.Minute}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	for i, what := range []string{"the failed pull", "the backoff refusal"} {
		_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
		if err == nil || errors.Is(err, models.ErrImagePullUnavailable) {
			t.Fatalf("%s (%d): %v, want an error not marked ErrImagePullUnavailable", what, i, err)
		}
		if i == 1 && !strings.Contains(err.Error(), "not found") {
			t.Fatalf("the backoff refusal does not name its cause: %v", err)
		}
	}
}

// A permanent failure that is neither a missing tag nor a refused login
// stays a 400 through its whole backoff (issue #1343 review): the refusal's
// own wording used to be classified, not its cause, so every create in the
// 30 s after it was a 503 with Retry-After, which steady traffic re-armed.
func TestEnsureImageBackoffOfPermanentFailureStays400(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		// containerd 2 refuses Docker schema-1 manifests.
		return nil, errors.New("failed to pull: converting from schema 1 manifests is not supported (media type application/vnd.docker.distribution.manifest.v1+prettyjws)")
	}
	d := New(Config{PullFailureBackoff: time.Minute}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	for i, what := range []string{"the failed pull", "the backoff refusal"} {
		_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
		if err == nil || errors.Is(err, models.ErrImagePullUnavailable) {
			t.Errorf("%s (%d): %v: marked ErrImagePullUnavailable (503); the same permanent cause stays 400", what, i, err)
		}
	}
}

// A ref's backoff entry keeps a short cause, never the registry's error
// itself, and expired entries go (issue #1343 review): containerd's
// ErrUnexpectedStatus holds up to 64 KB of the registry's body, and nothing
// pruned the entries, so creates of many distinct failing refs grew the
// worker's heap without bound.
func TestEnsureImagePullFailuresArePrunedAndCapped(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	body := make([]byte, 64000)
	tr.pullImageFn = func(_ context.Context, ref string, _ ...cntr.RemoteOpt) (cntr.Image, error) {
		return nil, fmt.Errorf("failed to resolve reference %q: %w", ref, remoteerrors.ErrUnexpectedStatus{
			Status: "500 Internal Server Error", StatusCode: 500, Body: body,
			RequestURL: "https://evil.example/v2/x/manifests/" + ref + "/" + strings.Repeat("a", 2000), RequestMethod: "GET"})
	}
	d := New(Config{PullFailureBackoff: time.Millisecond}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	const n = 200
	for i := range n {
		_, _ = d.ensureImage(context.Background(), client, fmt.Sprintf("evil.example/x:%d", i), nil)
	}
	time.Sleep(10 * time.Millisecond) // every backoff has run out
	_, err := d.ensureImage(context.Background(), client, "evil.example/x:last", nil)
	if !errors.Is(err, models.ErrImagePullUnavailable) {
		t.Fatalf("a registry 500: %v, want the 503 mark", err)
	}

	d.pullFailMu.Lock()
	defer d.pullFailMu.Unlock()
	if len(d.pullFails) != 1 {
		t.Errorf("%d backoff entries after %d expired and one new failure, want 1", len(d.pullFails), n)
	}
	for ref, f := range d.pullFails {
		if len(f.cause) > 600 || !f.transient {
			t.Errorf("%s: cause %d bytes, transient %v; want a capped cause of a transient failure", ref, len(f.cause), f.transient)
		}
	}
}

// A create whose caller left starts no backoff (issue #1343 review): the
// containerd engine used to record the leader's context.Canceled as the
// image's failure, so every create of that healthy image for the next
// backoff was refused, as a 400. dockerd already skipped it. A create that
// shared the flight gets the leader's cancel with its own ctx alive, so it
// must not record it either.
func TestEnsureImageCallerGoneStartsNoBackoff(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ctx    func() (context.Context, context.CancelFunc, func())
		waiter bool
	}{
		{"cancelled", func() (context.Context, context.CancelFunc, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			return ctx, cancel, cancel
		}, false},
		{"cancelled, with a create sharing its pull", func() (context.Context, context.CancelFunc, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			return ctx, cancel, cancel
		}, true},
		{"its own deadline ran out", func() (context.Context, context.CancelFunc, func()) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			return ctx, cancel, func() {}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newFakeTransport()
			var gets atomic.Int64
			tr.getImageFn = func(context.Context, string) (cntr.Image, error) {
				gets.Add(1)
				return nil, errdefs.ErrNotFound
			}
			var pulls atomic.Int64
			started := make(chan struct{}, 1)
			tr.pullImageFn = func(ctx context.Context, _ string, _ ...cntr.RemoteOpt) (cntr.Image, error) {
				if pulls.Add(1) == 1 {
					started <- struct{}{}
					<-ctx.Done() // the registry is slow; the caller leaves
					return nil, fmt.Errorf("failed to resolve reference: %w", ctx.Err())
				}
				return &fakeImage{name: pullMetricsRef}, nil
			}
			d := New(Config{PullFailureBackoff: time.Minute}, nil, nil)
			client := NewTestClient("aerolvm", tr)

			ctx, cancel, leave := tc.ctx()
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := d.ensureImage(ctx, client, pullMetricsRef, nil)
				done <- err
			}()
			<-started
			waited := make(chan error, 1)
			if tc.waiter {
				go func() {
					_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
					waited <- err
				}()
				// The leader looked twice and once in the flight; the
				// waiter looks twice, then joins (as in the dedup test).
				waitForCounter(t, "image lookups", gets.Load, 5)
				time.Sleep(50 * time.Millisecond)
			}
			leave()
			if err := <-done; err == nil {
				t.Fatal("the pull whose caller left succeeded")
			}
			if tc.waiter {
				if err := <-waited; !errors.Is(err, context.Canceled) {
					t.Fatalf("the create sharing the pull: %v, want the leader's cancel", err)
				}
			}
			if _, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil); err != nil {
				t.Fatalf("the next create of the image: %v, want a fresh pull", err)
			}
			if got := pulls.Load(); got != 2 {
				t.Errorf("registry pulls = %d, want 2: the next create was not let through to the registry", got)
			}
		})
	}
}

// The registry not answering in time still starts the backoff, though its
// error is a context.DeadlineExceeded too (net/http's response-header
// timeout): only the caller's own context ending skips it. This is the
// image-pull-storm drill's hanging registry, which the backoff must shed.
func TestEnsureImageRegistryHeaderTimeoutBacksOff(t *testing.T) {
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stall }))
	defer srv.Close()
	defer close(stall)
	hc := &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 20 * time.Millisecond}}
	_, headerTimeout := hc.Head(srv.URL + "/v2/drill/app/manifests/v1")
	if !errors.Is(headerTimeout, context.DeadlineExceeded) {
		t.Fatalf("net/http's header timeout %v is not a context.DeadlineExceeded; this test's premise is gone", headerTimeout)
	}

	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	var pulls atomic.Int64
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		pulls.Add(1)
		return nil, fmt.Errorf("failed to resolve reference %q: failed to do request: %w", pullMetricsRef, headerTimeout)
	}
	d := New(Config{PullFailureBackoff: time.Minute}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	_, _ = d.ensureImage(context.Background(), client, pullMetricsRef, nil)
	_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
	var refusal *dockerpkg.PullBackoffError
	if !errors.As(err, &refusal) || !errors.Is(err, models.ErrImagePullUnavailable) {
		t.Fatalf("after the registry timed out: %v, want the backoff's refusal, a 503", err)
	}
	if got := pulls.Load(); got != 1 {
		t.Errorf("registry pulls = %d, want 1 while the backoff runs", got)
	}
}

// An image already in the store is no registry request at all.
func TestEnsureImagePullMetricsLocalHitIsNoRequest(t *testing.T) {
	tr := newFakeTransport()
	tr.image = &fakeImage{name: pullMetricsRef}
	d := New(Config{}, nil, nil)
	before := readPullCounters()
	if _, err := d.ensureImage(context.Background(), NewTestClient("aerolvm", tr), pullMetricsRef, nil); err != nil {
		t.Fatal(err)
	}
	if got := readPullCounters().requests - before.requests; got != 0 {
		t.Fatalf("requests = %d, want 0 for a local image", got)
	}
}

// Concurrent creates of one image share one registry pull: every caller is
// a request, and every caller that did not pull is a dedup waiter.
func TestEnsureImagePullMetricsDedupWaiters(t *testing.T) {
	const callers = 8
	tr := newFakeTransport()
	var gets atomic.Int64
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) {
		gets.Add(1)
		return nil, errdefs.ErrNotFound
	}
	release := make(chan struct{})
	var pulls atomic.Int64
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		pulls.Add(1)
		<-release
		return &fakeImage{name: pullMetricsRef}, nil
	}
	d := New(Config{}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	before := readPullCounters()

	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
			errs <- err
		}()
	}
	// Each caller looks for the image twice before it joins the flight (the
	// ref as given, then normalized; this ref is both), and the leader once
	// more inside it. Hold the pull until all of them have looked, so the
	// rest join the leader's flight instead of starting their own.
	waitForCounter(t, "image lookups", gets.Load, 2*callers+1)
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	after := readPullCounters()
	waiters := after.waiters - before.waiters
	if got := after.requests - before.requests; got != callers {
		t.Errorf("requests = %d, want %d", got, callers)
	}
	// Each flight's leader pulls and each other caller waits: the two add up
	// to the callers whatever the scheduling.
	if pulls.Load()+waiters != callers {
		t.Errorf("registry pulls %d + dedup waiters %d, want %d", pulls.Load(), waiters, callers)
	}
	if waiters == 0 {
		t.Errorf("no caller shared a pull (%d registry pulls for %d creates)", pulls.Load(), callers)
	}
}

// A pull waiting for a free slot is queued until it gets one, and in flight
// while it holds it: the gauges SandboxdImagePullQueueBacklog and the
// runbook read.
func TestEnsureImagePullMetricsQueuedAndInflight(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	base := readPullCounters()
	var inflightDuringPull atomic.Int64
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		inflightDuringPull.Store(readPullCounters().inflight - base.inflight)
		return &fakeImage{name: pullMetricsRef}, nil
	}
	d := New(Config{PullMaxConcurrent: 1}, nil, nil)
	d.pullSem <- struct{}{} // another image's pull holds the only slot

	done := make(chan error, 1)
	go func() {
		_, err := d.ensureImage(context.Background(), NewTestClient("aerolvm", tr), pullMetricsRef, nil)
		done <- err
	}()
	waitForCounter(t, "queued", func() int64 { return readPullCounters().queued - base.queued }, 1)
	<-d.pullSem // that pull ends
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := inflightDuringPull.Load(); got != 1 {
		t.Errorf("in flight during the pull = %d, want 1", got)
	}
	end := readPullCounters()
	if end.queued != base.queued || end.inflight != base.inflight {
		t.Errorf("after the pull: queued %d, in flight %d; want both back to %d, %d",
			end.queued, end.inflight, base.queued, base.inflight)
	}
}

// A create given up while queued leaves the queue.
func TestEnsureImagePullMetricsQueuedCancel(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	d := New(Config{PullMaxConcurrent: 1}, nil, nil)
	d.pullSem <- struct{}{}
	t.Cleanup(func() { <-d.pullSem })
	base := readPullCounters()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := d.ensureImage(ctx, NewTestClient("aerolvm", tr), pullMetricsRef, nil)
		done <- err
	}()
	waitForCounter(t, "queued", func() int64 { return readPullCounters().queued - base.queued }, 1)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	end := readPullCounters()
	if end.queued != base.queued {
		t.Errorf("queued = %d after the cancel, want %d", end.queued, base.queued)
	}
	if got := end.errors["canceled"] - base.errors["canceled"]; got != 1 {
		t.Errorf("errors{canceled} = %d, want 1", got)
	}
}

// One registry blip on a fresh worker refuses creates of the image for a
// few seconds, not the whole SB_IMAGE_PULL_FAILURE_BACKOFF, and the failed
// create's Retry-After says so (#2496). In the lab run one TLS handshake
// that timed out refused every create of alpine on the new worker for 30 s.
func TestEnsureImageOneBlipBacksOffBriefly(t *testing.T) {
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	tr.pullImageFn = func(context.Context, string, ...cntr.RemoteOpt) (cntr.Image, error) {
		return nil, errors.New(`failed to fetch anonymous token: Get "https://public.ecr.aws/token/": net/http: TLS handshake timeout`)
	}
	d := New(Config{PullFailureBackoff: 30 * time.Second}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
	var marked *models.ImagePullUnavailableError
	if !errors.As(err, &marked) {
		t.Fatalf("the failed pull: %v, want the 503 mark", err)
	}
	if marked.RetryAfter <= 0 || marked.RetryAfter > 2*time.Second {
		t.Fatalf("Retry-After %v, want at most 2s after one blip", marked.RetryAfter)
	}
	now := time.Now()
	fail, ok := d.pullFailureOf(pullMetricsRef, now)
	if !ok || fail.until.After(now.Add(2*time.Second)) || fail.streak != 1 {
		t.Fatalf("backoff after one blip: %v left, streak %d (running %v); want at most 2s, 1", fail.until.Sub(now), fail.streak, ok)
	}
	// The refusal while it runs is still a 503.
	if _, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil); !errors.Is(err, models.ErrImagePullUnavailable) {
		t.Fatalf("the backoff refusal: %v", err)
	}
}

// The containerd engine's streak (#2496), on a clock the test sets: each
// failure in a row doubles the backoff up to the limit, a failure the
// limit after the last backoff ended starts again, a pull that worked
// ends the streak, and a failure that will not pass, or a rate limit,
// gets the limit.
func TestRecordPullFailureStreak(t *testing.T) {
	const limit = 30 * time.Second
	blip := errors.New("dial tcp 10.0.0.9:5000: connect: connection refused")
	missing := errors.New(`failed to resolve reference "r/a:1": r/a:1: not found`)
	rateLimited := remoteerrors.ErrUnexpectedStatus{Status: "429 Too Many Requests", StatusCode: 429, RequestMethod: "HEAD", RequestURL: "https://r/v2/a/manifests/1"}
	d := New(Config{PullFailureBackoff: limit}, nil, nil)
	t0 := time.Date(2026, 12, 28, 10, 43, 34, 0, time.UTC)
	until := func() time.Time {
		d.pullFailMu.Lock()
		defer d.pullFailMu.Unlock()
		return d.pullFails[pullMetricsRef].until
	}
	for _, tc := range []struct {
		name   string
		at     time.Duration // since t0; 0 with clear: the pull worked
		clear  bool
		err    error
		want   time.Duration // the backoff it starts
		streak int
	}{
		{name: "first blip", at: 0, err: blip, want: 2 * time.Second, streak: 1},
		{name: "again once it ran out", at: 2 * time.Second, err: blip, want: 4 * time.Second, streak: 2},
		{name: "again 29 s later", at: 35 * time.Second, err: blip, want: 8 * time.Second, streak: 3},
		{name: "again at once", at: 43 * time.Second, err: blip, want: 16 * time.Second, streak: 4},
		{name: "at the limit", at: 59 * time.Second, err: blip, want: limit, streak: 5},
		{name: "a quiet limit later", at: 119 * time.Second, err: blip, want: 2 * time.Second, streak: 1},
		{name: "a pull that worked", at: 121 * time.Second, clear: true},
		{name: "after it", at: 122 * time.Second, err: blip, want: 2 * time.Second, streak: 1},
		{name: "a missing tag", at: 124 * time.Second, err: missing, want: limit, streak: 2},
		{name: "a rate limit", at: 154 * time.Second, err: rateLimited, want: limit, streak: 3},
	} {
		now := t0.Add(tc.at)
		if tc.clear {
			d.clearPullFailure(pullMetricsRef)
			if _, ok := d.pullFails[pullMetricsRef]; ok {
				t.Fatalf("%s: the entry stayed", tc.name)
			}
			continue
		}
		if fail, running := d.pullFailureOf(pullMetricsRef, now); running {
			t.Fatalf("%s: the last backoff still runs, until %v", tc.name, fail.until)
		}
		d.recordPullFailure(pullMetricsRef, tc.err, now)
		fail, running := d.pullFailureOf(pullMetricsRef, now)
		if !running || until().Sub(now) != tc.want || fail.streak != tc.streak {
			t.Fatalf("%s: backoff %v, streak %d (running %v); want %v, %d", tc.name, until().Sub(now), fail.streak, running, tc.want, tc.streak)
		}
		if got := d.pullRetryAfter(pullMetricsRef, now); got != tc.want {
			t.Fatalf("%s: Retry-After %v, want %v", tc.name, got, tc.want)
		}
	}
	// An entry is kept while it counts toward a streak, and goes once it
	// no longer does.
	last := until()
	if _, running := d.pullFailureOf(pullMetricsRef, last.Add(limit-time.Second)); running || len(d.pullFails) != 1 {
		t.Fatalf("a run-out entry inside the limit: running %v, %d entries", running, len(d.pullFails))
	}
	if _, running := d.pullFailureOf(pullMetricsRef, last.Add(limit)); running || len(d.pullFails) != 0 {
		t.Fatalf("a forgotten entry: running %v, %d entries", running, len(d.pullFails))
	}
	if got := d.pullRetryAfter(pullMetricsRef, last.Add(limit)); got != limit {
		t.Fatalf("Retry-After with no entry %v, want the limit", got)
	}
}

// A registry rate limit refuses creates of the image for the whole
// SB_IMAGE_PULL_FAILURE_BACKOFF, even as the first failure, and the failed
// create's Retry-After says so (#2496): the limit is the fleet's, so no
// worker retries it within seconds.
func TestEnsureImageRateLimitBacksOffTheLimit(t *testing.T) {
	const limit = 30 * time.Second
	tr := newFakeTransport()
	tr.getImageFn = func(context.Context, string) (cntr.Image, error) { return nil, errdefs.ErrNotFound }
	tr.pullImageFn = func(_ context.Context, ref string, _ ...cntr.RemoteOpt) (cntr.Image, error) {
		return nil, fmt.Errorf("failed to resolve reference %q: %w", ref, remoteerrors.ErrUnexpectedStatus{
			Status: "429 Too Many Requests", StatusCode: 429, RequestMethod: "HEAD", RequestURL: "https://registry-1.docker.io/v2/library/alpine/manifests/3.20"})
	}
	d := New(Config{PullFailureBackoff: limit}, nil, nil)
	client := NewTestClient("aerolvm", tr)
	_, err := d.ensureImage(context.Background(), client, pullMetricsRef, nil)
	var marked *models.ImagePullUnavailableError
	if !errors.As(err, &marked) {
		t.Fatalf("a rate limit: %v, want the 503 mark", err)
	}
	if marked.RetryAfter <= limit-time.Second || marked.RetryAfter > limit {
		t.Fatalf("Retry-After %v after a rate limit, want the limit %v", marked.RetryAfter, limit)
	}
	now := time.Now()
	if fail, ok := d.pullFailureOf(pullMetricsRef, now); !ok || fail.until.Before(now.Add(limit-time.Second)) {
		t.Fatalf("backoff after a rate limit: %v left (running %v), want the limit", fail.until.Sub(now), ok)
	}
}
