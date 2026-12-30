package cluster

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

func nextLogin(sub string) enrollwire.ACMEDNSLogin {
	return enrollwire.ACMEDNSLogin{Username: "u-" + sub, Password: "secret-" + sub, Subdomain: sub, FullDomain: sub + ".acme.aerol.net"}
}

// The leader keeps one new login for its own term: a follower holds none,
// the same offer again is not a change, another login is refused while
// one is held, an ack only moves forward and only for the held login, and
// a withdrawal drops only the login it names. After a leader change there
// is none, and the fleet manager's next offer is taken again.
func TestNextLoginKeptForTheLeadersTerm(t *testing.T) {
	leading, term := false, uint64(3)
	c := &Cluster{}
	c.leaderTermHook = func() (bool, uint64) { return leading, term }
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	c.nextLoginClock = func() time.Time { return now }
	a, b := nextLogin("a"), nextLogin("b")

	// A follower answers nothing: the API forwards to the leader.
	if _, _, err := c.OfferNextLogin(a); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("offer on a follower: %v, want ErrNotLeader", err)
	}
	if _, err := c.NextLogin(); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("read on a follower: %v", err)
	}
	if _, _, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: edgedns.AckStored}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("ack on a follower: %v", err)
	}
	if _, err := c.NextLoginStatus(); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("status on a follower: %v", err)
	}
	if _, _, err := c.WithdrawNextLogin(a.FullDomain); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("withdraw on a follower: %v", err)
	}

	leading = true
	if got, err := c.NextLogin(); err != nil || got.Login != nil || got.Ack != "" {
		t.Fatalf("read before any offer = %+v, %v; want none", got, err)
	}
	if st, err := c.NextLoginStatus(); err != nil || st != (edgedns.NextLoginStatus{}) {
		t.Fatalf("status before any offer = %+v, %v", st, err)
	}
	if _, _, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: edgedns.AckStored}); !errors.Is(err, ErrNoNextLogin) {
		t.Fatalf("ack with none held: %v, want ErrNoNextLogin", err)
	}
	if st, changed, err := c.WithdrawNextLogin(a.FullDomain); err != nil || changed || st.FullDomain != "" {
		t.Fatalf("withdraw with none held = %+v %v %v; want nothing to do", st, changed, err)
	}

	st, changed, err := c.OfferNextLogin(a)
	if err != nil || !changed || st.FullDomain != a.FullDomain || st.Ack != "" || !st.OfferedAt.Equal(now) || !st.AckedAt.IsZero() {
		t.Fatalf("first offer = %+v %v %v", st, changed, err)
	}
	offered := st.OfferedAt
	if st, changed, err := c.OfferNextLogin(a); err != nil || changed || !st.OfferedAt.Equal(offered) {
		t.Fatalf("the same offer again = %+v %v %v; want no change, the first time kept", st, changed, err)
	}
	// The fulldomain compares as a DNS name.
	upper := a
	upper.FullDomain = "A.ACME.AEROL.NET."
	if _, changed, err := c.OfferNextLogin(upper); err != nil || changed {
		t.Fatalf("the same offer, fulldomain in capitals = %v %v", changed, err)
	}
	for _, tc := range []struct {
		name string
		l    enrollwire.ACMEDNSLogin
	}{
		{"another login", b},
		{"another password for the fulldomain", func() enrollwire.ACMEDNSLogin { l := a; l.Password = "other"; return l }()},
		{"another user for the fulldomain", func() enrollwire.ACMEDNSLogin { l := a; l.Username = "other"; return l }()},
		{"another subdomain for the fulldomain", func() enrollwire.ACMEDNSLogin { l := a; l.Subdomain = "other"; return l }()},
	} {
		if st, changed, err := c.OfferNextLogin(tc.l); !errors.Is(err, ErrOtherNextLogin) || changed || st.FullDomain != a.FullDomain {
			t.Fatalf("%s while one is held = %+v %v %v; want ErrOtherNextLogin and the held one", tc.name, st, changed, err)
		}
	}
	got, err := c.NextLogin()
	if err != nil || got.Login == nil || *got.Login != a || got.Ack != "" {
		t.Fatalf("read = %+v, %v; want the first login", got, err)
	}
	// The read is a copy.
	got.Login.Password = "changed"
	if again, _ := c.NextLogin(); again.Login.Password != a.Password {
		t.Fatal("a read's login is the held one, not a copy")
	}

	// An ack for another login, a stale one, changes nothing.
	if st, changed, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: b.FullDomain, State: edgedns.AckStored}); !errors.Is(err, ErrOtherNextLogin) || changed || st.Ack != "" {
		t.Fatalf("ack for another login = %+v %v %v", st, changed, err)
	}
	if st, changed, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: "A.acme.aerol.net.", State: edgedns.AckStored}); err != nil || !changed || st.Ack != edgedns.AckStored || st.AckedAt.IsZero() {
		t.Fatalf("stored = %+v %v %v", st, changed, err)
	}
	if st, changed, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: edgedns.AckStored}); err != nil || changed || st.Ack != edgedns.AckStored {
		t.Fatalf("stored again = %+v %v %v; want no change", st, changed, err)
	}
	if got, _ := c.NextLogin(); got.Ack != edgedns.AckStored {
		t.Fatalf("read after the ack = %+v; want the ack with it", got)
	}
	if st, changed, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: edgedns.AckSwitched}); err != nil || !changed || st.Ack != edgedns.AckSwitched {
		t.Fatalf("switched = %+v %v %v", st, changed, err)
	}
	// An ack never goes back.
	if st, changed, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: edgedns.AckStored}); err != nil || changed || st.Ack != edgedns.AckSwitched {
		t.Fatalf("stored after switched = %+v %v %v; want switched kept", st, changed, err)
	}
	graceEnds := now.Add(edgedns.NextLoginGrace)
	if st, err := c.NextLoginStatus(); err != nil || st.FullDomain != a.FullDomain || st.Ack != edgedns.AckSwitched || st.OfferedAt != offered || !st.GraceEnds.Equal(graceEnds) || !st.Serving {
		t.Fatalf("status = %+v, %v", st, err)
	}

	// After switched, the login is still served for the grace: the
	// switched ack may have come from a leaked enrollment credential, and
	// the real operator must still read it. A withdrawal waits.
	now = graceEnds.Add(-time.Second)
	if got, err := c.NextLogin(); err != nil || got.Login == nil || *got.Login != a || got.Ack != edgedns.AckSwitched {
		t.Fatalf("read within the grace = %+v, %v; want the login, switched", got, err)
	}
	if st, changed, err := c.WithdrawNextLogin(a.FullDomain); !errors.Is(err, ErrNextLoginInGrace) || changed || st.FullDomain != a.FullDomain || !st.Serving {
		t.Fatalf("withdraw within the grace = %+v %v %v; want ErrNextLoginInGrace", st, changed, err)
	}
	// A withdrawal names the login it drops, in the grace too.
	if st, changed, err := c.WithdrawNextLogin(b.FullDomain); !errors.Is(err, ErrOtherNextLogin) || changed || st.FullDomain != a.FullDomain {
		t.Fatalf("withdraw of another login = %+v %v %v", st, changed, err)
	}

	// Past the grace, the password is gone and the record stays, so the
	// fleet manager still reads switched.
	now = graceEnds
	if got, err := c.NextLogin(); err != nil || got.Login != nil || got.Ack != "" {
		t.Fatalf("read past the grace = %+v, %v; want none", got, err)
	}
	if st, err := c.NextLoginStatus(); err != nil || st.FullDomain != a.FullDomain || st.Ack != edgedns.AckSwitched || st.Serving || !st.GraceEnds.Equal(graceEnds) {
		t.Fatalf("status past the grace = %+v, %v; want switched, not serving", st, err)
	}
	// The fleet manager offering it again (after a lost answer) changes
	// nothing; another login still waits for the withdrawal.
	if st, changed, err := c.OfferNextLogin(a); err != nil || changed || st.Serving || st.Ack != edgedns.AckSwitched {
		t.Fatalf("the same offer past the grace = %+v %v %v; want no change", st, changed, err)
	}
	if _, changed, err := c.OfferNextLogin(b); !errors.Is(err, ErrOtherNextLogin) || changed {
		t.Fatalf("another offer past the grace = %v %v; want ErrOtherNextLogin", changed, err)
	}
	if st, changed, err := c.WithdrawNextLogin("a.acme.aerol.net."); err != nil || !changed || st.FullDomain != "" {
		t.Fatalf("withdraw = %+v %v %v", st, changed, err)
	}
	if got, _ := c.NextLogin(); got.Login != nil || got.Ack != "" {
		t.Fatalf("read after the withdrawal = %+v; want none", got)
	}
	// Then another login may come, with no ack of the one before.
	if st, changed, err := c.OfferNextLogin(b); err != nil || !changed || st.Ack != "" {
		t.Fatalf("offer after the withdrawal = %+v %v %v", st, changed, err)
	}

	// A new term holds none, and takes the next offer.
	term = 4
	if got, err := c.NextLogin(); err != nil || got.Login != nil {
		t.Fatalf("read in a new term = %+v, %v; want none", got, err)
	}
	if st, err := c.NextLoginStatus(); err != nil || st.FullDomain != "" {
		t.Fatalf("status in a new term = %+v, %v; want none", st, err)
	}
	if _, _, err := c.AckNextLogin(edgedns.NextLoginAck{FullDomain: b.FullDomain, State: edgedns.AckStored}); !errors.Is(err, ErrNoNextLogin) {
		t.Fatalf("ack in a new term: %v, want ErrNoNextLogin", err)
	}
	if _, changed, err := c.WithdrawNextLogin(b.FullDomain); err != nil || changed {
		t.Fatalf("withdraw in a new term = %v %v; want nothing to do", changed, err)
	}
	if st, changed, err := c.OfferNextLogin(a); err != nil || !changed || st.FullDomain != a.FullDomain {
		t.Fatalf("offer in a new term = %+v %v %v; want it taken", st, changed, err)
	}
}

// Offers, reads and acks from many callers at once keep one login and
// one ack that only moves forward.
func TestNextLoginConcurrent(t *testing.T) {
	c := &Cluster{}
	c.leaderTermHook = func() (bool, uint64) { return true, 1 }
	a := nextLogin("a")
	var wg sync.WaitGroup
	var mu sync.Mutex
	changes := 0
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, changed, err := c.OfferNextLogin(a)
			if err != nil {
				t.Error(err)
			}
			state := edgedns.AckStored
			if i%2 == 0 {
				state = edgedns.AckSwitched
			}
			_, _, _ = c.AckNextLogin(edgedns.NextLoginAck{FullDomain: a.FullDomain, State: state})
			_, _ = c.NextLogin()
			if changed {
				mu.Lock()
				changes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	st, err := c.NextLoginStatus()
	if err != nil || changes != 1 || st.FullDomain != a.FullDomain || st.Ack != edgedns.AckSwitched || !st.Serving {
		t.Fatalf("after 32 callers: %d offers taken, status %+v, %v; want one, switched", changes, st, err)
	}
}
