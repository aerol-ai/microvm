package service

import (
	"context"
	"strings"
	"sync"
)

// createsInFlight counts the creates running for each sandbox ID. A create's
// runtime instance exists before its row does: the driver brings the
// container (or VM, WASM worker, isolate) up, and only then is the row
// written. Reconcile's orphan sweep lists the runtime after reading the rows,
// so an instance whose create is still running has no row in its snapshot and
// looks exactly like a leak; destroying it kills the create mid-flight
// ("cannot start a container that has stopped"). The sweep skips an ID with a
// create running, and rechecks the row of any other before destroying it. The
// zombie-route sweep has the same blind spot for the route a create installs
// before its row (ownsRoute).
//
// It is counted, not a set: two concurrent creates of one ID (an idempotent
// create-with-id retry) both hold it until both return.
type createsInFlight struct {
	mu sync.Mutex
	n  map[string]int
}

// begin marks a create of id as running until the returned func is called.
// A create calls it before its runtime create and defers the release, which
// then runs after the row is written or the rollback has removed the
// instance.
func (c *createsInFlight) begin(id string) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[id]++
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.n[id]--; c.n[id] <= 0 {
				delete(c.n, id)
			}
		})
	}
}

// ownsRoute reports whether a Caddy route @id belongs to a sandbox whose
// create is running: every per-sandbox route is "sandbox-<id>" or starts
// "sandbox-<id>-", and a create installs its public route before it writes
// its row, so the zombie-route sweep would otherwise delete it.
func (c *createsInFlight) ownsRoute(routeID string) bool {
	rest, ok := strings.CutPrefix(routeID, "sandbox-")
	if !ok {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range c.n {
		if after, ok := strings.CutPrefix(rest, id); ok && (after == "" || after[0] == '-') {
			return true
		}
	}
	return false
}

// running reports whether a create of id is running.
func (c *createsInFlight) running(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[id] > 0
}

// beginCreate marks a create of id as running (createsInFlight.begin). When
// ctx carries a CreateHold, the mark is handed to the hold and the returned
// func does nothing: the mark then lasts until the caller's own steps after
// the create are done, with no moment between the two without one.
func (s *Service) beginCreate(ctx context.Context, id string) func() {
	release := s.createsInFlight.begin(id)
	if h, _ := ctx.Value(createHoldKey{}).(*CreateHold); h != nil {
		h.add(release)
		return func() {}
	}
	return release
}

type createHoldKey struct{}

// CreateHold keeps a create marked as running after the service create
// returns. A cluster create that made no reservation (a local-only image)
// seals its secrets and then promotes, its only Raft write, after the
// create returns. Without the mark, the reconcile pass could find the young
// row with no placement in that gap and place it itself, with no team-quota
// mark, so neither the team quota nor a create pause would be checked for
// it (assertClusterOwnership skips a create that is running).
type CreateHold struct {
	mu       sync.Mutex
	releases []func()
	done     bool
}

// WithCreateHold returns ctx carrying a new hold. Release must run once
// the promote, or the rollback, is done.
func WithCreateHold(ctx context.Context) (context.Context, *CreateHold) {
	h := &CreateHold{}
	return context.WithValue(ctx, createHoldKey{}, h), h
}

func (h *CreateHold) add(release func()) {
	h.mu.Lock()
	if !h.done {
		h.releases = append(h.releases, release)
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	// A create that began after Release (a caller bug) holds nothing.
	release()
}

// Release drops every mark the hold took. It may run more than once.
func (h *CreateHold) Release() {
	h.mu.Lock()
	releases := h.releases
	h.releases, h.done = nil, true
	h.mu.Unlock()
	for _, release := range releases {
		release()
	}
}

// CreateInFlightForTest reports whether a create of id is marked running.
func (s *Service) CreateInFlightForTest(id string) bool {
	return s.createsInFlight.running(id)
}
