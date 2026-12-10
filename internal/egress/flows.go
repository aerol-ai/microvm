package egress

import (
	"net/netip"
	"slices"
	"time"
)

// FlowSetTTL is how long an element of a dynamic flow set (learn_flows,
// rejected_flows) lives after its last packet: the layout's update rule
// sets its timeout to this again on every packet that matches it.
const FlowSetTTL = 2 * time.Minute

// flowClockSlack widens the time an element's last packet is placed in. The
// kernel counts the time an element has left in jiffies (up to 10 ms each),
// so the estimate can be off by about one either way.
const flowClockSlack = 50 * time.Millisecond

// flowReadSpread is the most two reads of one packet can disagree on when
// it passed: each read's count of the time left can be off by a jiffy, and
// a jiffy is 10 ms at the most (HZ=100). That holds only while the
// kernel's jiffies are current. A CPU stall (VM steal time, say) can leave
// them further behind, and then a later read of one refusal looks like a
// new one (Flow.After), so gatewayd counts it twice. That is the safe
// side: a refusal no read can place goes in no sandbox's log, so the
// denied counter is its only trace, and a wider spread would drop real
// refusals from it instead.
const flowReadSpread = 2 * 10 * time.Millisecond

// Flow is one element of a dynamic flow set, credited to the sandbox that
// held its source address when the element's last packet passed.
type Flow struct {
	// SandboxID is that sandbox, or "" when no one's time at the address
	// surely holds the last packet: the address changed hands close to it,
	// or without a Detach that vouched the old holder still had it, or the
	// gateway restarted since, or sandboxd has not confirmed the holder
	// yet. Such an element is credited to no sandbox.
	SandboxID string
	// Mode is the sandbox's class then.
	Mode Mode
	// Current is whether the sandbox still holds the address.
	Current  bool
	Src, Dst netip.Addr
	Port     uint16
	// At estimates when the last packet passed (zero when the kernel
	// reported no usable time left).
	At time.Time
	// Earliest and Latest bound when the last packet passed, the slack
	// included: two reads of one packet always give overlapping bounds.
	Earliest, Latest time.Time
}

// After reports whether f's last packet surely passed after g's: f's
// earliest time, the slack left out, is later than g's latest by more
// than two reads of one packet can disagree (flowReadSpread). So f is a
// new packet of the element, not g's read again. Two reads of one packet
// never are; packets close together may not be either. A read with no
// time (At zero) is never after another; one with time is after one
// without.
func (f Flow) After(g Flow) bool {
	return !f.At.IsZero() && f.At.Sub(g.Latest.Add(-flowClockSlack)) >= flowReadSpread
}

// tenure is one sandbox's time at a source address, kept for a while after
// it left so the flow elements it made still go to it.
type tenure struct {
	id           string
	mode         Mode
	since, until time.Time
}

// ReadFlows lists a dynamic flow set (SetRejectedFlows, SetLearnFlows) and
// credits each element to the sandbox that held its source address when
// the element's last packet passed. Addresses recycle, and an element
// outlives its sandbox by up to FlowSetTTL, so whoever holds the address
// at the read is not the answer: a later holder of the address must never
// be credited with an earlier holder's flows (a firewall_reject naming
// another tenant's destination, a learn-mode recording of its traffic).
//
// The element's time left places its last packet in a window: the kernel
// read the time left at some instant between before and after, and its
// count can be off by a jiffy. An element is credited only when that whole
// window is inside one holder's time at the address: the current holder's
// since it was attached (or confirmed by sandboxd after a restart), or a
// past one's that left while it still had the address (a Detach with
// AddressHeld). Anything else returns with no SandboxID. The kernel is
// never written, so a read that fails changes nothing and the next one
// decides the same way.
func (g *Gateway) ReadFlows(set string) ([]Flow, error) {
	before := g.now()
	elems, err := g.be.List(set)
	if err != nil {
		return nil, err
	}
	after := g.now()
	cur, past := g.holders(elems, after)
	out := make([]Flow, 0, len(elems))
	for _, e := range elems {
		f := Flow{Src: e.Src, Dst: e.Dst, Port: e.Port}
		if left := e.Timeout; left > 0 && left <= FlowSetTTL {
			age := FlowSetTTL - left
			// The kernel read the time left between before and after, so
			// the packet passed between before-age and after-age.
			f.At = before.Add(-age)
			f.Earliest, f.Latest = f.At.Add(-flowClockSlack), after.Add(flowClockSlack-age)
			lo, hi := f.Earliest, f.Latest
			if t, ok := cur[e.Src]; ok && !lo.Before(t.since) {
				f.SandboxID, f.Mode, f.Current = t.id, t.mode, true
			} else if i := slices.IndexFunc(past[e.Src], func(t tenure) bool {
				return !lo.Before(t.since) && hi.Before(t.until)
			}); i >= 0 {
				f.SandboxID, f.Mode = past[e.Src][i].id, past[e.Src][i].mode
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// holders copies, for the sources in elems, who holds each one and since
// when, and the past tenures still young enough to own a live element. It
// drops older past tenures for every source, so the history stays small.
// A holder restored from a snapshot and not yet confirmed holds nothing.
//
// The lock covers one lookup per distinct source (at most one per
// sandbox), not one per element: a full flow set is 65536 elements, and
// Attach must not wait behind them. A handover between the List and the
// copy only makes the answer stricter: the new holder's since and the old
// one's until are both later than the List.
func (g *Gateway) holders(elems []Elem, now time.Time) (map[netip.Addr]tenure, map[netip.Addr][]tenure) {
	srcs := map[netip.Addr]struct{}{}
	for _, el := range elems {
		srcs[el.Src] = struct{}{}
	}
	cur := make(map[netip.Addr]tenure, len(srcs))
	past := map[netip.Addr][]tenure{}
	g.mu.Lock()
	defer g.mu.Unlock()
	for src := range g.past {
		g.prunePastLocked(src, now)
	}
	for src := range srcs {
		if e := g.byID[g.bySrc[src]]; e != nil && !e.since.IsZero() {
			cur[src] = tenure{id: e.spec.ID, mode: e.mode, since: e.since}
		}
		if ts := g.past[src]; len(ts) > 0 {
			past[src] = slices.Clone(ts)
		}
	}
	return cur, past
}

// maxPastTenures caps the clean tenures kept per address. Each one is a
// full create and destroy at that address within FlowSetTTL, so the cap
// only bites on a warm slot reused about every 2 s; past it, the oldest
// holder's elements go to no one, never to another sandbox. It keeps a
// Detach and a read's scan of one address bounded.
const maxPastTenures = 64

// endTenureLocked records that e left its address cleanly at until, so the
// elements it made there before still go to it. Callers hold mu.
func (g *Gateway) endTenureLocked(e *entry, until time.Time) {
	if e.since.IsZero() {
		return // never confirmed: nothing was credited to it
	}
	src := e.spec.IP
	ts := append(g.prunePastLocked(src, until), tenure{id: e.spec.ID, mode: e.mode, since: e.since, until: until})
	if n := len(ts) - maxPastTenures; n > 0 {
		ts = slices.Delete(ts, 0, n)
	}
	g.past[src] = ts
}

// prunePastLocked drops src's past tenures that ended before any live
// element could have been made: an element lives FlowSetTTL after its
// last packet. Callers hold mu.
func (g *Gateway) prunePastLocked(src netip.Addr, now time.Time) []tenure {
	cutoff := now.Add(-FlowSetTTL - flowClockSlack)
	ts := slices.DeleteFunc(g.past[src], func(t tenure) bool { return t.until.Before(cutoff) })
	if len(ts) == 0 {
		delete(g.past, src)
		return nil
	}
	g.past[src] = ts
	return ts
}
