package edgedns

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// A new acme-dns login for a data plane on an Aerol name, after it is
// linked. Enrollment hands out the first login (enrollwire.TradeAnswer)
// and stops at Linked, so this is the one way a new login reaches the
// data plane: to replace one that may have leaked, or on a schedule. No
// person passes the password by hand, and the certificate never stops
// renewing:
//
//	Aerol's fleet manager ─► PUT NextLoginPath (a ticket): the new login
//	the data plane's operator ─► GET NextLoginPath (its enrollment
//	  credential) ─► keeps it in a Secret of its own
//	  ─► POST NextLoginAckPath {fulldomain, stored}
//	the fleet manager ─► GET NextLoginStatusPath (a ticket): stored, so it
//	  points _acme-challenge.D at the new fulldomain
//	the operator sees that CNAME ─► gives cert-manager the new login
//	  ─► POST NextLoginAckPath {fulldomain, switched}
//	NextLoginGrace later, the fleet manager ─► DELETE
//	  NextLoginPath?fulldomain=F: done
//
// The old login works until the CNAME moves, and the new one works from
// then on, so no challenge falls between them. If the operator never
// acks (an operator from before this, or one that cannot store the
// Secret), the fleet manager never moves the CNAME, and the old login
// goes on working: the steps fail closed. A DELETE before the CNAME moves
// is the rollback.
//
// After switched, the cell goes on serving the login to the enrollment
// credential for NextLoginGrace, and refuses the DELETE until then
// (ErrCodeInGrace). Any holder of that credential may ack: one that
// leaked could ack switched before the real operator read the login. The
// real operator still reads it within the grace, sees the CNAME at it,
// and switches. There is no ack that ends the grace early: the same
// credential could send it.
//
// The cell keeps the login on its leader, in memory only, like the edge
// state report (internal/cluster next_login.go): never in Raft, the store
// or a log line. A new leader has none (the status reads empty), and the
// fleet manager offers it again on its next pass, the grace included; the
// operator then acks again. Only the fulldomain is ever logged.

// The routes. GET NextLoginPath and POST NextLoginAckPath are the data
// plane's operator's (its enrollment credential, nothing else); the
// others are the fleet manager's (a fleet ticket).
const (
	NextLoginPath       = "/v1/cluster/edge-acme-dns/next-login"
	NextLoginAckPath    = NextLoginPath + "/ack"
	NextLoginStatusPath = NextLoginPath + "/status"
)

// The fleet ticket actions: an offer and its withdrawal are writes, the
// status a read (pkg/fleetticket lists the read).
const (
	ActionNextLoginOffer    = "cluster.edge-acme-dns.offer"
	ActionNextLoginWithdraw = "cluster.edge-acme-dns.withdraw"
)

// The ack states, in order. An ack never goes back: stored after switched
// keeps switched.
const (
	// AckStored: the operator holds the new login in its own Secret. The
	// fleet manager may now move the CNAME.
	AckStored = "stored"
	// AckSwitched: cert-manager's acme-dns account holds the new login,
	// and the CNAME points at its fulldomain.
	AckSwitched = "switched"
)

// NextLoginGrace is how long, after switched, the cell serves the login
// to the enrollment credential. The operator reads it every 30 seconds,
// so a week is ample for the real one to read it after a false switched
// from a leaked credential, even over a long outage of the cell, the link
// or the operator. The password stays in the leader's memory that long,
// and Aerol, which made it, holds it anyway.
const NextLoginGrace = 7 * 24 * time.Hour

// More refusal codes (ErrorBody.Error).
const (
	// ErrCodeInvalidLogin (400): CheckLogin or CheckAck refused the body.
	ErrCodeInvalidLogin = "invalid_login"
	// ErrCodeNoNextLogin (409): an ack, and the cell holds no new login.
	// The operator keeps what it has and acks again when one comes.
	ErrCodeNoNextLogin = "no_next_login"
	// ErrCodeOtherLogin (409): an ack for another fulldomain than the
	// one the cell holds: a stale ack. Nothing changes.
	ErrCodeOtherLogin = "other_login"
	// ErrCodeNotEnrollment (403): the GET and the ack are the data
	// plane's operator's only, with its enrollment credential.
	ErrCodeNotEnrollment = "not_enrollment"
	// ErrCodeInGrace (409): a DELETE of a login acked switched, within
	// NextLoginGrace. Nothing changes; the fleet manager withdraws it
	// after NextLoginStatus.GraceEnds.
	ErrCodeInGrace = "in_grace"
)

// The caps on a login: acme-dns makes UUIDs for the user name and the
// subdomain, and a 40-character password.
const (
	maxLoginField = 128
	maxFullDomain = 253
)

// ErrLoginInvalid wraps every reason CheckLogin and CheckAck refuse.
var ErrLoginInvalid = errors.New("acme-dns login refused")

// NextLoginOffer is the PUT's body.
type NextLoginOffer struct {
	Login enrollwire.ACMEDNSLogin `json:"login"`
}

// NextLogin is the GET's answer: the login, or none, and the last ack the
// cell took for it. The operator acks only when Ack is behind what it did,
// so a steady pass writes nothing.
type NextLogin struct {
	Login *enrollwire.ACMEDNSLogin `json:"login,omitempty"`
	Ack   string                   `json:"ack,omitempty"`
}

// NextLoginAck is the operator's ack: the fulldomain only, never the
// login.
type NextLoginAck struct {
	FullDomain string `json:"fulldomain"`
	State      string `json:"state"`
}

// NextLoginStatus is what the fleet manager reads, and what the PUT, the
// ack and the DELETE answer. It never holds the password.
type NextLoginStatus struct {
	// FullDomain is the new login's, or "" when the cell holds none.
	FullDomain string `json:"fulldomain,omitempty"`
	// OfferedAt is when this leader took the offer.
	OfferedAt time.Time `json:"offered_at,omitzero"`
	// Ack is the operator's last ack for it: "", AckStored or
	// AckSwitched.
	Ack string `json:"ack,omitempty"`
	// AckedAt is when this leader took that ack.
	AckedAt time.Time `json:"acked_at,omitzero"`
	// GraceEnds is when the cell stops serving the login after a
	// switched ack (NextLoginGrace); zero before switched.
	GraceEnds time.Time `json:"grace_ends,omitzero"`
	// Serving: the cell still serves the login to the operator. False past
	// GraceEnds: the fleet manager may withdraw it then.
	Serving bool `json:"serving,omitempty"`
}

// CheckLogin refuses a login with an empty or overlong field, or one with
// a byte that is not printable ASCII, and a fulldomain that is not a DNS
// name. It does not say where the login works: acme-dns does, and the
// CNAME the fleet manager points at it.
func CheckLogin(l enrollwire.ACMEDNSLogin) error {
	for _, f := range []struct{ name, v string }{
		{"username", l.Username}, {"password", l.Password}, {"subdomain", l.Subdomain},
	} {
		if err := checkField(f.name, f.v, maxLoginField); err != nil {
			return err
		}
	}
	return checkFullDomain(l.FullDomain)
}

// CheckAck refuses an ack with an unknown state or a fulldomain that is
// not a DNS name.
func CheckAck(a NextLoginAck) error {
	if AckRank(a.State) == 0 {
		return fmt.Errorf("%w: state %q is not %s or %s", ErrLoginInvalid, a.State, AckStored, AckSwitched)
	}
	return checkFullDomain(a.FullDomain)
}

// AckRank orders the ack states: 0 none, 1 stored, 2 switched.
func AckRank(state string) int {
	switch state {
	case AckStored:
		return 1
	case AckSwitched:
		return 2
	}
	return 0
}

// SameFullDomain compares two fulldomains as DNS names: no case, no
// final dot.
func SameFullDomain(a, b string) bool { return canonName(a) == canonName(b) }

func checkFullDomain(name string) error {
	if err := checkField("fulldomain", name, maxFullDomain); err != nil {
		return err
	}
	if err := ValidDomain(name); err != nil {
		return fmt.Errorf("%w: fulldomain: %w", ErrLoginInvalid, err)
	}
	return nil
}

// checkField refuses an empty value, one over max bytes, and one with a
// byte outside printable ASCII. The value is never in the error: it may
// be the password.
func checkField(name, v string, max int) error {
	switch {
	case strings.TrimSpace(v) == "":
		return fmt.Errorf("%w: %s is empty", ErrLoginInvalid, name)
	case len(v) > max:
		return fmt.Errorf("%w: %s is longer than %d bytes", ErrLoginInvalid, name, max)
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] > '~' {
			return fmt.Errorf("%w: %s holds a byte that is not printable ASCII", ErrLoginInvalid, name)
		}
	}
	return nil
}
