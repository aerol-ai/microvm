package edgedns

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

const testPassword = "Zr8sT5xQ0vN2kWb7pL4mY9cJ1hF6gD3eA0uI8oK5"

func testLogin() enrollwire.ACMEDNSLogin {
	return enrollwire.ACMEDNSLogin{
		Username: "c6b2f3a1-0d4e-4f5a-9b8c-7d6e5f4a3b2c", Password: testPassword,
		Subdomain: "5d1f0e2a-7b3c-4c9d-8e6f-1a2b3c4d5e6f", FullDomain: "5d1f0e2a-7b3c-4c9d-8e6f-1a2b3c4d5e6f.acme.aerol.net",
	}
}

// CheckLogin takes a login as acme-dns's /register answers it, and
// refuses an empty, overlong or unprintable field and a fulldomain that is
// not a DNS name, never with the value in the error.
func TestCheckLogin(t *testing.T) {
	if err := CheckLogin(testLogin()); err != nil {
		t.Fatalf("a good login: %v", err)
	}
	dotted := testLogin()
	dotted.FullDomain = "5D1F0E2A-7B3C-4C9D-8E6F-1A2B3C4D5E6F.acme.aerol.net."
	if err := CheckLogin(dotted); err != nil {
		t.Fatalf("a fulldomain in capitals with a final dot: %v", err)
	}
	for _, tc := range []struct {
		name string
		mut  func(*enrollwire.ACMEDNSLogin)
		why  string
	}{
		{"no username", func(l *enrollwire.ACMEDNSLogin) { l.Username = "" }, "username is empty"},
		{"a blank password", func(l *enrollwire.ACMEDNSLogin) { l.Password = "   " }, "password is empty"},
		{"no subdomain", func(l *enrollwire.ACMEDNSLogin) { l.Subdomain = "" }, "subdomain is empty"},
		{"no fulldomain", func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = "" }, "fulldomain is empty"},
		{"a long password", func(l *enrollwire.ACMEDNSLogin) { l.Password = strings.Repeat("p", maxLoginField+1) }, "password is longer than 128 bytes"},
		{"a long fulldomain", func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = strings.Repeat("a.", 127) + "net" }, "fulldomain is longer than 253 bytes"},
		{"a password with a space", func(l *enrollwire.ACMEDNSLogin) { l.Password = testPassword + " x" }, "password holds a byte that is not printable ASCII"},
		{"a password with a new line", func(l *enrollwire.ACMEDNSLogin) { l.Password = testPassword + "\n" }, "password holds a byte"},
		{"a password with a DEL", func(l *enrollwire.ACMEDNSLogin) { l.Password = testPassword + "\x7f" }, "password holds a byte"},
		{"a username past ASCII", func(l *enrollwire.ACMEDNSLogin) { l.Username = "usér" }, "username holds a byte"},
		{"a fulldomain of one label", func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = "acme" }, "fulldomain: \"acme\" is a single label"},
		{"a fulldomain that is no name", func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = "a_b..net" }, "is not a DNS name"},
		{"a special-use fulldomain", func(l *enrollwire.ACMEDNSLogin) { l.FullDomain = "x.acme.localhost" }, "special-use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLogin()
			tc.mut(&l)
			err := CheckLogin(l)
			if !errors.Is(err, ErrLoginInvalid) || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("err = %v, want %q", err, tc.why)
			}
			if strings.Contains(err.Error(), testPassword) {
				t.Fatalf("the error holds the password: %v", err)
			}
		})
	}
}

// CheckAck takes stored and switched for a DNS name, and nothing else.
func TestCheckAck(t *testing.T) {
	full := testLogin().FullDomain
	for _, state := range []string{AckStored, AckSwitched} {
		if err := CheckAck(NextLoginAck{FullDomain: full, State: state}); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
	for _, tc := range []struct {
		name string
		a    NextLoginAck
		why  string
	}{
		{"no state", NextLoginAck{FullDomain: full}, `state "" is not stored or switched`},
		{"another state", NextLoginAck{FullDomain: full, State: "Switched"}, `state "Switched"`},
		{"no fulldomain", NextLoginAck{State: AckStored}, "fulldomain is empty"},
		{"a fulldomain that is no name", NextLoginAck{FullDomain: "a b", State: AckStored}, "fulldomain holds a byte"},
	} {
		if err := CheckAck(tc.a); !errors.Is(err, ErrLoginInvalid) || !strings.Contains(err.Error(), tc.why) {
			t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.why)
		}
	}
}

func TestAckRankAndSameFullDomain(t *testing.T) {
	if AckRank("") != 0 || AckRank("done") != 0 || AckRank(AckStored) != 1 || AckRank(AckSwitched) != 2 {
		t.Fatal("ack ranks: want none 0, stored 1, switched 2")
	}
	if !SameFullDomain("A.Acme.Net.", "a.acme.net") || !SameFullDomain(" a.acme.net", "a.acme.net") || SameFullDomain("a.acme.net", "b.acme.net") {
		t.Fatal("SameFullDomain compares DNS names")
	}
}

// The wire: the status carries no password and leaves out what is not
// set; the GET's answer carries the login and the ack; an empty answer is
// an empty object.
func TestNextLoginWire(t *testing.T) {
	at := time.Unix(1_800_000_000, 0).UTC()
	b, _ := json.Marshal(NextLoginStatus{FullDomain: "a.acme.net", OfferedAt: at, Ack: AckStored, AckedAt: at})
	if string(b) != `{"fulldomain":"a.acme.net","offered_at":"2027-01-15T08:00:00Z","ack":"stored","acked_at":"2027-01-15T08:00:00Z"}` {
		t.Fatalf("status = %s", b)
	}
	if b, _ := json.Marshal(NextLoginStatus{}); string(b) != `{}` {
		t.Fatalf("an empty status = %s", b)
	}
	if b, _ := json.Marshal(NextLogin{}); string(b) != `{}` {
		t.Fatalf("no login = %s", b)
	}
	l := testLogin()
	b, _ = json.Marshal(NextLogin{Login: &l, Ack: AckStored})
	var back NextLogin
	if err := json.Unmarshal(b, &back); err != nil || back.Login == nil || *back.Login != l || back.Ack != AckStored {
		t.Fatalf("the login does not go round: %s", b)
	}
	b, _ = json.Marshal(NextLoginAck{FullDomain: "a.acme.net", State: AckSwitched})
	if string(b) != `{"fulldomain":"a.acme.net","state":"switched"}` {
		t.Fatalf("ack = %s", b)
	}
}
