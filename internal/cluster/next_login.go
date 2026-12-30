package cluster

import (
	"errors"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// The leader's side of a new acme-dns login for the data plane (pkg/edgedns
// next_login.go has the flow). The leader keeps the login in memory only,
// stamped with its term, like the edge state report (edge_state.go): never
// in Raft, where every server's log and snapshot would keep the password
// on disk, and never in the store. After a leader change or a restart
// there is none; the fleet manager offers it again on its next pass, and
// the operator acks again. Losing it is safe: nothing moves the CNAME
// while the cell holds no ack.
//
// One login at a time. An offer of another fulldomain while one is held
// is refused (ErrOtherNextLogin): the fleet manager may have moved the
// CNAME to the held one, and the operator must not be handed a second
// login in its place. The fleet manager withdraws the held one first.
//
// After a switched ack the leader serves the login for
// edgedns.NextLoginGrace and refuses a withdrawal until then
// (ErrNextLoginInGrace): a switched ack from a leaked enrollment
// credential must not take the login away before the real operator read
// it. Past the grace it drops the password and keeps the record, so the
// fleet manager still reads "switched" and withdraws it.

// ErrNoNextLogin refuses an ack when the leader holds no new login.
var ErrNoNextLogin = errors.New("cluster: this cell holds no new acme-dns login")

// ErrOtherNextLogin refuses an offer, an ack or a withdrawal that names
// another login than the one the leader holds.
var ErrOtherNextLogin = errors.New("cluster: this cell holds another acme-dns login")

// ErrNextLoginInGrace refuses a withdrawal of a login acked switched,
// within edgedns.NextLoginGrace.
var ErrNextLoginInGrace = errors.New("cluster: the acme-dns login was switched to less than a grace ago; the operator may still need it")

// NextLogins is a server's side of the new acme-dns login. It works only
// on the leader (ErrNotLeader elsewhere): the API forwards there.
type NextLogins interface {
	// OfferNextLogin keeps l, which the caller checked (edgedns.CheckLogin).
	// The same login again changes nothing.
	OfferNextLogin(l enrollwire.ACMEDNSLogin) (edgedns.NextLoginStatus, bool, error)
	// NextLogin is the login the leader serves, if any, and its ack.
	NextLogin() (edgedns.NextLogin, error)
	// AckNextLogin takes the operator's ack, which the caller checked
	// (edgedns.CheckAck). An ack never goes back.
	AckNextLogin(a edgedns.NextLoginAck) (edgedns.NextLoginStatus, bool, error)
	// NextLoginStatus is the held login's fulldomain and ack, never the
	// password.
	NextLoginStatus() (edgedns.NextLoginStatus, error)
	// WithdrawNextLogin drops the held login when it is fulldomain's and
	// past its grace. None held changes nothing.
	WithdrawNextLogin(fulldomain string) (edgedns.NextLoginStatus, bool, error)
}

var _ NextLogins = (*Cluster)(nil)

// nextLoginBox is the leader's login. The zero value is ready.
type nextLoginBox struct {
	mu sync.Mutex
	// full is the held login's fulldomain: the record, kept after the
	// password is dropped. "" holds none.
	full string
	// login is the password and the rest, while the leader serves it.
	login      *enrollwire.ACMEDNSLogin
	offeredAt  time.Time
	ack        string
	ackedAt    time.Time
	switchedAt time.Time
	term       uint64
}

// holds: a record this term. b.mu is held. Past the grace it drops the
// password first, so every call sees the same answer.
func (b *nextLoginBox) holds(term uint64, now time.Time) bool {
	if b.full == "" || b.term != term {
		return false
	}
	if b.login != nil && !b.switchedAt.IsZero() && !now.Before(b.switchedAt.Add(edgedns.NextLoginGrace)) {
		b.login = nil
	}
	return true
}

// inGrace: switched, and the grace not over. b.mu is held.
func (b *nextLoginBox) inGrace(now time.Time) bool {
	return !b.switchedAt.IsZero() && now.Before(b.switchedAt.Add(edgedns.NextLoginGrace))
}

// status is the held login's status. b.mu is held, and holds was true.
func (b *nextLoginBox) status() edgedns.NextLoginStatus {
	st := edgedns.NextLoginStatus{FullDomain: b.full, OfferedAt: b.offeredAt, Ack: b.ack, AckedAt: b.ackedAt, Serving: b.login != nil}
	if !b.switchedAt.IsZero() {
		st.GraceEnds = b.switchedAt.Add(edgedns.NextLoginGrace)
	}
	return st
}

func (b *nextLoginBox) offer(leading bool, term uint64, now time.Time, l enrollwire.ACMEDNSLogin) (edgedns.NextLoginStatus, bool, error) {
	if !leading {
		return edgedns.NextLoginStatus{}, false, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.holds(term, now) {
		// Another password for the same fulldomain is another login too:
		// acme-dns never gives two logins one fulldomain. Once the
		// password is dropped, only the fulldomain is left to compare.
		if !edgedns.SameFullDomain(b.full, l.FullDomain) || (b.login != nil && !sameLogin(*b.login, l)) {
			return b.status(), false, ErrOtherNextLogin
		}
		return b.status(), false, nil
	}
	b.full, b.login, b.offeredAt, b.ack, b.ackedAt, b.switchedAt, b.term = l.FullDomain, &l, now, "", time.Time{}, time.Time{}, term
	return b.status(), true, nil
}

func (b *nextLoginBox) get(leading bool, term uint64, now time.Time) (edgedns.NextLogin, error) {
	if !leading {
		return edgedns.NextLogin{}, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.holds(term, now) || b.login == nil {
		return edgedns.NextLogin{}, nil
	}
	l := *b.login
	return edgedns.NextLogin{Login: &l, Ack: b.ack}, nil
}

func (b *nextLoginBox) acked(leading bool, term uint64, now time.Time, a edgedns.NextLoginAck) (edgedns.NextLoginStatus, bool, error) {
	if !leading {
		return edgedns.NextLoginStatus{}, false, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case !b.holds(term, now):
		return edgedns.NextLoginStatus{}, false, ErrNoNextLogin
	case !edgedns.SameFullDomain(b.full, a.FullDomain):
		return b.status(), false, ErrOtherNextLogin
	case edgedns.AckRank(a.State) <= edgedns.AckRank(b.ack):
		return b.status(), false, nil
	}
	b.ack, b.ackedAt = a.State, now
	if a.State == edgedns.AckSwitched {
		b.switchedAt = now
	}
	return b.status(), true, nil
}

func (b *nextLoginBox) read(leading bool, term uint64, now time.Time) (edgedns.NextLoginStatus, error) {
	if !leading {
		return edgedns.NextLoginStatus{}, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.holds(term, now) {
		return edgedns.NextLoginStatus{}, nil
	}
	return b.status(), nil
}

func (b *nextLoginBox) withdraw(leading bool, term uint64, now time.Time, fulldomain string) (edgedns.NextLoginStatus, bool, error) {
	if !leading {
		return edgedns.NextLoginStatus{}, false, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case !b.holds(term, now):
		return edgedns.NextLoginStatus{}, false, nil
	case !edgedns.SameFullDomain(b.full, fulldomain):
		return b.status(), false, ErrOtherNextLogin
	case b.inGrace(now):
		return b.status(), false, ErrNextLoginInGrace
	}
	b.full, b.login, b.offeredAt, b.ack, b.ackedAt, b.switchedAt = "", nil, time.Time{}, "", time.Time{}, time.Time{}
	return edgedns.NextLoginStatus{}, true, nil
}

// sameLogin: a and b are one login. The fulldomain compares as a DNS
// name; the rest exactly.
func sameLogin(a, b enrollwire.ACMEDNSLogin) bool {
	return edgedns.SameFullDomain(a.FullDomain, b.FullDomain) &&
		a.Username == b.Username && a.Password == b.Password && a.Subdomain == b.Subdomain
}

// nextLoginNow is the box's clock; tests replace it.
func (c *Cluster) nextLoginNow() time.Time {
	if c.nextLoginClock != nil {
		return c.nextLoginClock()
	}
	return time.Now()
}

// OfferNextLogin implements NextLogins.
func (c *Cluster) OfferNextLogin(l enrollwire.ACMEDNSLogin) (edgedns.NextLoginStatus, bool, error) {
	leading, term := c.leaderTerm()
	return c.nextLogin.offer(leading, term, c.nextLoginNow(), l)
}

// NextLogin implements NextLogins.
func (c *Cluster) NextLogin() (edgedns.NextLogin, error) {
	leading, term := c.leaderTerm()
	return c.nextLogin.get(leading, term, c.nextLoginNow())
}

// AckNextLogin implements NextLogins.
func (c *Cluster) AckNextLogin(a edgedns.NextLoginAck) (edgedns.NextLoginStatus, bool, error) {
	leading, term := c.leaderTerm()
	return c.nextLogin.acked(leading, term, c.nextLoginNow(), a)
}

// NextLoginStatus implements NextLogins.
func (c *Cluster) NextLoginStatus() (edgedns.NextLoginStatus, error) {
	leading, term := c.leaderTerm()
	return c.nextLogin.read(leading, term, c.nextLoginNow())
}

// WithdrawNextLogin implements NextLogins.
func (c *Cluster) WithdrawNextLogin(fulldomain string) (edgedns.NextLoginStatus, bool, error) {
	leading, term := c.leaderTerm()
	return c.nextLogin.withdraw(leading, term, c.nextLoginNow(), fulldomain)
}
