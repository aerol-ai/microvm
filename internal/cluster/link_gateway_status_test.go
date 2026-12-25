package cluster

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// The leader counts the gateways that hold a link to it now, once each
// whatever their lanes, and only while a session's own certificate names
// role ingress and Authorize still takes it. linked_since is when the
// oldest counted session started.
func TestLinkStatusCountsLinkedGateways(t *testing.T) {
	srv := &LinkServer{reg: newLinkRegistry()}
	deleted := map[string]bool{}
	srv.cfg.Authorize = func(id string, _ *x509.Certificate) error {
		if deleted[id] {
			return errors.New("gateway deleted")
		}
		return nil
	}
	leading := true
	c := &Cluster{link: &orchestratorLink{server: srv}, leaderTermHook: func() (bool, uint64) { return leading, 3 }}
	t0 := time.Unix(1_800_000_000, 0)
	add := func(peer, role string, lane int, started time.Time) *linkSession {
		s := linkPipeSession(t, peer, lane)
		s.leaf, s.started = roleCert(peer, role), started
		srv.reg.put(s)
		return s
	}
	status := func() linkwire.Status {
		t.Helper()
		st, err := c.LinkStatus()
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	want := func(name string, n int, since time.Time) {
		t.Helper()
		st := status()
		if st.LinkedGateways != n || (n == 0) != (st.LinkedSince == nil) || (st.LinkedSince != nil && !st.LinkedSince.Equal(since)) {
			t.Fatalf("%s: %d since %v, want %d since %v", name, st.LinkedGateways, st.LinkedSince, n, since)
		}
		if st.LinkedSince != nil && st.LinkedSince.Location() != time.UTC {
			t.Fatalf("%s: linked_since in %v, want UTC", name, st.LinkedSince.Location())
		}
	}

	want("no session", 0, time.Time{})
	// Sessions that are not a gateway's never count, however old.
	add("wkr-1", JoinRoleWorker, 0, t0.Add(-time.Hour))
	add("srv-2", JoinRoleServer, 0, t0.Add(-time.Hour))
	add("old-1", "", 0, t0.Add(-time.Hour))
	want("only a worker, a server and a certificate with no role", 0, time.Time{})

	add("gw-1", JoinRoleIngress, 0, t0.Add(time.Minute))
	add("gw-1", JoinRoleIngress, 1, t0.Add(2*time.Minute))
	gw2 := add("gw-2", JoinRoleIngress, 0, t0)
	want("two gateways, one on two lanes", 2, t0)

	deleted["gw-2"] = true
	want("gw-2 deleted, its session not swept yet", 1, t0.Add(time.Minute))
	deleted["gw-2"] = false
	_ = gw2.mux.Close()
	want("gw-2's session closed", 1, t0.Add(time.Minute))

	// Without an Authorize hook (a test link server) the role check still holds.
	srv.cfg.Authorize = nil
	want("no Authorize hook", 1, t0.Add(time.Minute))

	b, err := json.Marshal(status())
	if err != nil || string(b) != `{"linked_gateways":1,"linked_since":"2027-01-15T08:01:00Z"}` {
		t.Fatalf("wire = %s (%v)", b, err)
	}
	b, _ = json.Marshal(linkwire.Status{})
	if string(b) != `{"linked_gateways":0}` {
		t.Fatalf("wire with none = %s", b)
	}

	leading = false
	if _, err := c.LinkStatus(); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("a follower: %v, want ErrNotLeader", err)
	}
	leading = true
	for name, l := range map[string]*orchestratorLink{"no link": nil, "a link with no server": {witness: newLinkWitness()}} {
		c := &Cluster{link: l, leaderTermHook: func() (bool, uint64) { return true, 3 }}
		if _, err := c.LinkStatus(); !errors.Is(err, ErrNoLink) {
			t.Fatalf("%s: %v, want ErrNoLink", name, err)
		}
	}
}
