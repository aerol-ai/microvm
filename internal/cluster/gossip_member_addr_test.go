package cluster

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/hashicorp/memberlist"
)

// The operator's longest-name check and sandboxd's gossip must agree on
// the limit, so the operator never needs a memberlist import.
func TestGossipwireMaxSizeIsMemberlists(t *testing.T) {
	if gossipwire.MaxSize != memberlist.MetaMaxSize {
		t.Fatalf("gossipwire.MaxSize = %d, memberlist.MetaMaxSize = %d", gossipwire.MaxSize, memberlist.MetaMaxSize)
	}
}

// cutWorker is a worker delegate whose names are just long enough that its
// record loses internal_url: the shortest such host, found with the real
// cut-down rule rather than a hand-counted length.
func cutWorker(t *testing.T) *gossipDelegate {
	t.Helper()
	for n := 1; n < gossipwire.MaxSize; n++ {
		host := strings.Repeat("h", n) + ".w.ns.svc"
		d := newGossipDelegate("w1", "w1", "http://"+host+":21212", host, "", "https://10.244.3.4:7002", config.NodeRoleWorker, "", nil)
		if _, dropped := gossipwire.Fit(d.selfMeta, gossipwire.MaxSize); slices.Contains(dropped, "internal_url") {
			return d
		}
	}
	t.Fatal("no host length cuts internal_url")
	return nil
}

// TestMemberCarriesGossipAddress: a member's GossipAddr is memberlist's own
// address for it, never a field of its record. So it is an IP whatever the
// record says, and still there when the record was cut down to fit.
func TestMemberCarriesGossipAddress(t *testing.T) {
	whole := newGossipDelegate("w1", "w1", "http://w1.w.ns.svc:21212", "w1.w.ns.svc", "", "https://10.244.3.4:7002", config.NodeRoleWorker, "", nil)
	cut := cutWorker(t)
	cases := []struct {
		name         string
		meta         []byte
		wantInternal string
		wantAPI      string
	}{
		{name: "whole record", meta: whole.NodeMeta(memberlist.MetaMaxSize), wantInternal: "https://10.244.3.4:7002", wantAPI: "http://w1.w.ns.svc:21212"},
		{name: "cut down past internal_url", meta: cut.NodeMeta(memberlist.MetaMaxSize), wantAPI: cut.apiURL},
		{name: "cut to nothing", meta: []byte("{}")},
		{name: "no record", meta: nil},
		{name: "a record peers cannot read", meta: []byte("{not json")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.meta) > memberlist.MetaMaxSize {
				t.Fatalf("meta is %d bytes", len(tc.meta))
			}
			n := &memberlist.Node{Name: "w1", Addr: net.ParseIP("10.244.3.4"), Port: 7001, State: memberlist.StateAlive, Meta: tc.meta}
			m := memberFromMemberlistNode(n)
			if m.GossipAddr != "10.244.3.4:7001" {
				t.Fatalf("GossipAddr = %q, want memberlist's 10.244.3.4:7001", m.GossipAddr)
			}
			if m.InternalURL != tc.wantInternal || m.APIURL != tc.wantAPI || !m.Alive {
				t.Fatalf("member = %+v, want internal %q and API %q", m, tc.wantInternal, tc.wantAPI)
			}
		})
	}
	// A node entry without an address (memberlist fills it at the first
	// alive message) gives none, never ":0".
	if m := memberFromMemberlistNode(&memberlist.Node{Name: "w2"}); m.GossipAddr != "" {
		t.Fatalf("no address: GossipAddr = %q", m.GossipAddr)
	}
}

// TestMemberGossipAddressOverRealGossip: two in-process nodes, one whose
// record is cut down past internal_url. The other sees its gossip address
// anyway, and each lists its own.
func TestMemberGossipAddressOverRealGossip(t *testing.T) {
	seed, err := setupGossip(gossipSetupConfig{NodeID: "seed", BindAddr: "127.0.0.1:0", APIURL: "http://seed.s.ns.svc:21212", Role: config.NodeRoleServer}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = seed.Close() })
	c := cutWorker(t)
	w, err := setupGossip(gossipSetupConfig{
		NodeID: "w1", BindAddr: "127.0.0.1:0", APIURL: c.apiURL, DataPlaneHost: c.dataPlaneHost,
		InternalURL: c.internalURL, Role: config.NodeRoleWorker, BootstrapPeers: []string{seed.selfGossipAddr},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	waitFor(t, 10*time.Second, "the seed to see the worker", func() bool {
		seed.refreshMemberIndex()
		_, ok := seed.lookupMember("w1")
		return ok
	})
	m, _ := seed.lookupMember("w1")
	if m.GossipAddr == "" || m.GossipAddr != w.selfGossipAddr {
		t.Fatalf("seed sees w1 at %q, want memberlist's %q", m.GossipAddr, w.selfGossipAddr)
	}
	if ap, err := net.ResolveTCPAddr("tcp", m.GossipAddr); err != nil || ap.IP == nil {
		t.Fatalf("GossipAddr %q is not an IP and port: %v", m.GossipAddr, err)
	}
	if m.InternalURL != "" {
		t.Fatalf("w1's record should have been cut past internal_url, seed sees %q", m.InternalURL)
	}
	for _, g := range []*gossipNode{seed, w} {
		if self := g.selfMember(); self.GossipAddr == "" || self.GossipAddr != g.selfGossipAddr {
			t.Fatalf("%s lists itself at %q, want %q", self.NodeID, self.GossipAddr, g.selfGossipAddr)
		}
	}
}

// TestNodeMetaCutWarns: a record over the limit is logged once per cut,
// with the fields peers lose and the whole record's size.
func TestNodeMetaCutWarns(t *testing.T) {
	var buf bytes.Buffer
	d := cutWorker(t)
	d.logger = slog.New(slog.NewJSONHandler(&buf, nil))
	d.refreshMeta()
	d.setPATScope("any") // the same record: no second warning
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want one warning, got %d: %s", len(lines), buf.String())
	}
	var rec struct {
		Level   string   `json:"level"`
		Msg     string   `json:"msg"`
		Full    int      `json:"full_bytes"`
		Limit   int      `json:"limit_bytes"`
		Dropped []string `json:"dropped"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Level != "WARN" || !strings.Contains(rec.Msg, "over the size limit") || rec.Full != len(d.encoded) ||
		rec.Full <= gossipwire.MaxSize || rec.Limit != gossipwire.MaxSize || !slices.Contains(rec.Dropped, "internal_url") {
		t.Fatalf("warning = %+v", rec)
	}
	// A record that fits logs nothing, and a later cut warns again.
	buf.Reset()
	small := newGossipDelegate("w2", "w2", "http://w2:21212", "w2", "", "https://10.0.0.2:7002", config.NodeRoleWorker, "", nil)
	small.logger = d.logger
	small.refreshMeta()
	if buf.Len() != 0 {
		t.Fatalf("a record that fits warned: %s", buf.String())
	}
	d.apiURL += strings.Repeat("x", 200)
	d.refreshMeta()
	if !strings.Contains(buf.String(), "over the size limit") {
		t.Fatalf("a different cut did not warn: %q", buf.String())
	}
}
