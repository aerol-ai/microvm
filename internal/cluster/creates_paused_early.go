package cluster

import (
	"sync/atomic"
	"time"
)

// A create that makes no reservation (a local-only image) boots its
// sandbox first; its only Raft write is its promote, and that is where an
// admin's create pause refuses it (the binding check, in the apply). Without
// an earlier read, each refused create boots a sandbox, sends out its
// secrets and destroys it, and a client's retries repeat that. These reads
// let the create path refuse first, with no network call:
//
//   - a server reads its FSM's pause flag (one atomic);
//   - a worker has no FSM, so it remembers, for createsPausedLatchFor, that
//     a server answered one of its writes with the pause.
//
// Neither is binding. A pause the node has not seen yet still ends at the
// promote, and a resume reaches a worker at most createsPausedLatchFor after
// its last refusal: an early refusal never renews the latch, since only a
// server's answer does. The pause already answers Retry-After 60.

// createsPausedLatchFor is how long a worker refuses local-only creates
// early after a server answered it with the pause.
const createsPausedLatchFor = 10 * time.Second

// CreatesPausedHinter is a client that can tell, with no network call,
// that creates are paused.
type CreatesPausedHinter interface {
	CreatesPausedHint() bool
}

// CreatesPausedEarly reports whether a create that makes no reservation
// should be refused before it boots. A client with no way to tell (Noop)
// answers false.
func CreatesPausedEarly(c Client) bool {
	if h, ok := c.(CreatesPausedHinter); ok {
		return h.CreatesPausedHint()
	}
	return false
}

// CreatesPausedHint reads this server's FSM. A follower that has not yet
// applied a pause or a resume answers the old state; the apply decides.
func (c *Cluster) CreatesPausedHint() bool {
	return c != nil && c.fsm != nil && c.fsm.createsPaused()
}

// CreatesPausedHint reports whether a server answered one of this
// worker's writes with the pause in the last createsPausedLatchFor.
func (a *Agent) CreatesPausedHint() bool {
	return a != nil && a.createsPaused.active(time.Now())
}

// createsPausedLatch is a worker's memory of a pause answer. The zero value
// is not latched.
type createsPausedLatch struct {
	until atomic.Int64 // UnixNano; 0 is never
}

// note latches for createsPausedLatchFor from now. Only a server's answer
// calls it, never an early refusal, so the latch cannot renew itself.
func (l *createsPausedLatch) note(now time.Time) {
	l.until.Store(now.Add(createsPausedLatchFor).UnixNano())
}

func (l *createsPausedLatch) active(now time.Time) bool {
	return now.UnixNano() < l.until.Load()
}
