package service

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A push asked for while another push runs for the same sandbox is not
// lost (#2034): the run pushes once more when it ends, and every request
// made during one push folds into that one more push.

// heldPushes wraps an identityHarness's delivery. Each delivery records the
// run generation of the row it read, so a test can tell which start a
// token went to. Armed, it holds the next push at one point until let go:
// "during" its delivery, or "after" it, once the token is in but before the
// run checks for requests and lets go of the sandbox.
type heldPushes struct {
	mu   sync.Mutex
	gens []int64

	armed    atomic.Value // "", "during" or "after"
	held     chan struct{}
	letGo    chan struct{}
	active   atomic.Int32
	maxAtOne atomic.Int32
}

func newHeldPushes(h *identityHarness) *heldPushes {
	p := &heldPushes{held: make(chan struct{}, 1), letGo: make(chan struct{})}
	p.armed.Store("")
	deliver := h.svc.identity.deliver
	h.svc.identity.deliver = func(ctx context.Context, sb *models.Sandbox, token string) error {
		n := p.active.Add(1)
		defer p.active.Add(-1)
		for {
			m := p.maxAtOne.Load()
			if n <= m || p.maxAtOne.CompareAndSwap(m, n) {
				break
			}
		}
		p.hold("during")
		if err := deliver(ctx, sb, token); err != nil {
			return err
		}
		p.mu.Lock()
		p.gens = append(p.gens, sb.RunGeneration)
		p.mu.Unlock()
		return nil
	}
	h.svc.identity.afterPush = func(string) { p.hold("after") }
	return p
}

// hold blocks the push at point when armed for it, once.
func (p *heldPushes) hold(point string) {
	if !p.armed.CompareAndSwap(point, "") {
		return
	}
	p.held <- struct{}{}
	<-p.letGo
}

// arm holds the next push at point; wait blocks until it is held.
func (p *heldPushes) arm(point string) { p.armed.Store(point) }

func (p *heldPushes) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.held:
	case <-time.After(10 * time.Second):
		t.Fatal("the push was never held")
	}
}

func (p *heldPushes) generations() []int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]int64(nil), p.gens...)
}

// restart stops and starts a sandbox; the start asks for a push.
func restartIdentitySandbox(t *testing.T, h *identityHarness, ctx context.Context, id string) {
	t.Helper()
	if _, err := h.svc.StopSandbox(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.StartSandbox(ctx, id); err != nil {
		t.Fatal(err)
	}
}

// waitNoPush waits until no push runs for the sandbox.
func waitNoPush(t *testing.T, h *identityHarness, id string) {
	t.Helper()
	waitIdentity(t, func() bool { return !h.svc.identityPushInFlight(id) })
}

func createIdentitySandbox(t *testing.T, h *identityHarness) (context.Context, string) {
	t.Helper()
	h.allow(t, "payments", "deploy", "runner")
	runner := controlplane.ContextWithAccess(context.Background(), paymentsToken())
	resp, err := h.svc.CreateSandbox(runner, models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 256, DiskGB: 5,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::123456789012:role/deploy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return runner, resp.Sandbox.ID
}

// TestIdentityPushAskedForDuringAPushRunsOnceMore (#2034): a sandbox stops
// and starts while a push for it is held: the create's first push, or the
// refresher's, held while it delivers or once it has delivered. The start
// starts no second push alongside it. When the held push ends, its run
// pushes exactly once more, and that push reaches the started sandbox.
func TestIdentityPushAskedForDuringAPushRunsOnceMore(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hold      string
		refresher bool
		// heldTokens is the count while the push is held; want, at the end.
		heldTokens, want int
	}{
		{name: "the create's push, held once delivered", hold: "after", heldTokens: 1, want: 2},
		{name: "the create's push, held while delivering", hold: "during", heldTokens: 0, want: 2},
		{name: "the refresher's push, held once delivered", hold: "after", refresher: true, heldTokens: 2, want: 3},
		{name: "the refresher's push, held while delivering", hold: "during", refresher: true, heldTokens: 1, want: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newIdentityHarness(t)
			p := newHeldPushes(h)
			if !tc.refresher {
				p.arm(tc.hold)
			}
			runner, id := createIdentitySandbox(t, h)
			refreshed := make(chan bool, 1)
			if tc.refresher {
				h.waitTokens(t, id, 1)
				waitNoPush(t, h, id)
				row, err := h.st.GetSandboxIdentity(context.Background(), id)
				if err != nil {
					t.Fatal(err)
				}
				p.arm(tc.hold)
				go func() { refreshed <- h.svc.refreshOne(context.Background(), row) }()
			}
			p.wait(t)

			restartIdentitySandbox(t, h, runner, id)
			sb, err := h.st.Get(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(h.tokens(id)); got != tc.heldTokens {
				t.Fatalf("%d tokens while the push is held, want %d: the start pushed alongside it", got, tc.heldTokens)
			}
			if !h.svc.identityPushInFlight(id) {
				t.Fatal("the held push's run let go of the sandbox")
			}

			close(p.letGo)
			if tc.refresher && !<-refreshed {
				t.Fatal("the held refresh did not deliver")
			}
			h.waitTokens(t, id, tc.want)
			waitNoPush(t, h, id)
			if got := len(h.tokens(id)); got != tc.want {
				t.Fatalf("%d tokens, want %d: the start's request ran more than one push", got, tc.want)
			}
			gens := p.generations()
			if gens[0] >= sb.RunGeneration {
				t.Fatalf("the restart did not start a new run (runs %v, started %d)", gens, sb.RunGeneration)
			}
			if gens[len(gens)-1] != sb.RunGeneration {
				t.Fatalf("the last token went to run %d, want the started run %d (all: %v)", gens[len(gens)-1], sb.RunGeneration, gens)
			}
			if n := p.maxAtOne.Load(); n != 1 {
				t.Fatalf("%d pushes delivered at once to one sandbox, want 1", n)
			}
		})
	}
}

// TestIdentityPushQuickRestarts (#2034): 100 quick restarts of a sandbox
// cost at most one push each, never a pile of goroutines, and the last
// start always gets its token.
func TestIdentityPushQuickRestarts(t *testing.T) {
	const restarts = 100
	h := newIdentityHarness(t)
	p := newHeldPushes(h)

	// All 100 during one held push: they fold into one more push.
	p.arm("after")
	runner, id := createIdentitySandbox(t, h)
	p.wait(t)
	for range restarts {
		restartIdentitySandbox(t, h, runner, id)
	}
	if got := len(h.tokens(id)); got != 1 {
		t.Fatalf("%d tokens while the first push is held, want 1", got)
	}
	close(p.letGo)
	h.waitTokens(t, id, 2)
	waitNoPush(t, h, id)
	time.Sleep(50 * time.Millisecond)
	if got := len(h.tokens(id)); got != 2 {
		t.Fatalf("%d restarts during one push gave %d tokens, want 2: one more push, not one per restart", restarts, got)
	}

	// 100 more with nothing held: at most one push each, one at a time,
	// and the last start's run gets a token.
	before := len(h.tokens(id))
	first, err := h.st.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for range restarts {
		restartIdentitySandbox(t, h, runner, id)
	}
	sb, err := h.st.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if sb.RunGeneration != first.RunGeneration+restarts {
		t.Fatalf("%d restarts moved the run from %d to %d", restarts, first.RunGeneration, sb.RunGeneration)
	}
	waitIdentity(t, func() bool {
		gens := p.generations()
		return len(gens) > 0 && gens[len(gens)-1] == sb.RunGeneration && !h.svc.identityPushInFlight(id)
	})
	if got := len(h.tokens(id)) - before; got < 1 || got > restarts {
		t.Fatalf("%d restarts gave %d tokens, want 1 to %d", restarts, got, restarts)
	}
	if n := p.maxAtOne.Load(); n != 1 {
		t.Fatalf("%d pushes delivered at once to one sandbox, want 1", n)
	}
}

// TestIdentityPushRequestKeepsAnyReason (#2045): a request on a busy
// sandbox is kept whatever its why, the empty one included, and handed to
// the run on release; the last request's why wins.
func TestIdentityPushRequestKeepsAnyReason(t *testing.T) {
	for _, tc := range []struct {
		name     string
		requests []string
		wantWhy  string
	}{
		{name: "a start", requests: []string{identityPushStart}, wantWhy: identityPushStart},
		{name: "an empty reason", requests: []string{""}, wantWhy: ""},
		{name: "a start, then an empty reason", requests: []string{identityPushStart, ""}, wantWhy: ""},
		{name: "an empty reason, then a start", requests: []string{"", identityPushStart}, wantWhy: identityPushStart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p identityPushes
			if !p.claim("sb") {
				t.Fatal("an idle sandbox could not be claimed")
			}
			for _, why := range tc.requests {
				if p.request("sb", why) {
					t.Fatalf("request(%q) took a busy sandbox", why)
				}
			}
			why, again := p.release("sb")
			if !again || why != tc.wantWhy {
				t.Fatalf("release = %q %v, want %q handed to the run", why, again, tc.wantWhy)
			}
			if !p.busy("sb") {
				t.Fatal("the sandbox was let go while the push asked for is still owed")
			}
			if why, again := p.release("sb"); again || why != "" || p.busy("sb") {
				t.Fatalf("second release = %q %v, want the sandbox let go", why, again)
			}
		})
	}
}

// TestIdentityPushDestroyLeavesNoEntry (#2045): a sandbox destroyed while
// a push for it is held, with a start asked for meanwhile, leaves no entry
// once the run ends: the owed push finds no sandbox and lets go. For the
// create's push and the refresher's, held during or after delivery.
func TestIdentityPushDestroyLeavesNoEntry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hold      string
		refresher bool
	}{
		{name: "the create's push, held once delivered", hold: "after"},
		{name: "the create's push, held while delivering", hold: "during"},
		{name: "the refresher's push, held once delivered", hold: "after", refresher: true},
		{name: "the refresher's push, held while delivering", hold: "during", refresher: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newIdentityHarness(t)
			p := newHeldPushes(h)
			if !tc.refresher {
				p.arm(tc.hold)
			}
			runner, id := createIdentitySandbox(t, h)
			refreshed := make(chan bool, 1)
			if tc.refresher {
				h.waitTokens(t, id, 1)
				waitNoPush(t, h, id)
				row, err := h.st.GetSandboxIdentity(context.Background(), id)
				if err != nil {
					t.Fatal(err)
				}
				p.arm(tc.hold)
				go func() { refreshed <- h.svc.refreshOne(context.Background(), row) }()
			}
			p.wait(t)
			restartIdentitySandbox(t, h, runner, id)
			if err := h.svc.DestroySandbox(runner, id); err != nil {
				t.Fatal(err)
			}
			close(p.letGo)
			if tc.refresher {
				<-refreshed
			}
			waitNoPush(t, h, id)
			h.svc.identity.pushes.mu.Lock()
			n := len(h.svc.identity.pushes.runs)
			h.svc.identity.pushes.mu.Unlock()
			if n != 0 {
				t.Fatalf("%d entries left after the destroy", n)
			}
		})
	}
}
