package cluster

import (
	"bytes"
	"encoding/json"
	"expvar"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/hashicorp/memberlist"
)

// "ck" never makes the size warning: a server whose record fits without it
// says nothing when the flag pushes it over, and one whose record was cut
// already is not warned twice when the flag is set at start.
func TestCAKeyFlagDoesNotWarn(t *testing.T) {
	server := func(n int) *gossipDelegate {
		host := strings.Repeat("h", n) + ".s.ns.svc"
		return newGossipDelegate("s1", "s1", "http://"+host+":21212", host, host+":7000", "https://"+host+":7002", config.NodeRoleServer, "", nil)
	}
	var fitsWithout, cut *gossipDelegate
	for n := 1; n < gossipwire.MaxSize && (fitsWithout == nil || cut == nil); n++ {
		d := server(n)
		without := len(d.encoded)
		d.caKeyHeld = new(bool)
		d.refreshMeta()
		switch {
		case fitsWithout == nil && without <= gossipwire.MaxSize && len(d.encoded) > gossipwire.MaxSize:
			fitsWithout = server(n)
		case cut == nil && without > gossipwire.MaxSize:
			cut = server(n)
		}
	}
	if fitsWithout == nil || cut == nil {
		t.Fatal("no host length puts the record at the limit")
	}
	for _, tc := range []struct {
		name  string
		d     *gossipDelegate
		warns int
	}{
		{name: "fits without ck", d: fitsWithout, warns: 0},
		{name: "cut already", d: cut, warns: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tc.d.logger = slog.New(slog.NewJSONHandler(&buf, nil))
			tc.d.refreshMeta()
			g := &gossipNode{delegate: tc.d}
			g.setCAKeyHeld(boolPtr(false))
			g.setCAKeyHeld(boolPtr(true))
			if got := strings.Count(buf.String(), "over the size limit"); got != tc.warns {
				t.Fatalf("%d warnings, want %d: %s", got, tc.warns, buf.String())
			}
			// What peers get is the record without ck, never a smaller copy.
			var meta nodeMeta
			if err := json.Unmarshal(tc.d.NodeMeta(gossipwire.MaxSize), &meta); err != nil {
				t.Fatal(err)
			}
			if meta.CAKeyHeld != nil || meta.InternalURL == "" {
				t.Fatalf("sent %+v", meta)
			}
		})
	}
}

// Who holds the cluster CA key (#2473): each server that signs with the
// cluster's own CA says 1 or 0 in aerolvm_cluster_ca_key_held and "ck" in
// its gossip record. Nothing else says anything.

func boolPtr(v bool) *bool { return &v }

// keepCAKeyHeldSource puts back the gauge's source when a test ends, so a
// test that moves it leaves the next one as it found it.
func keepCAKeyHeldSource(t *testing.T) {
	t.Helper()
	prev := caKeyHeldSource.Load()
	t.Cleanup(func() { caKeyHeldSource.Store(prev) })
}

func TestCAKeyHeldGauge(t *testing.T) {
	ca := mustCA(t)
	server := func(external bool, signer *ClusterCA) *Cluster {
		c := &Cluster{cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterExternalCA: external}}
		c.ca.set(signer)
		return c
	}
	for _, tc := range []struct {
		name string
		c    *Cluster
		want any
		text string
	}{
		{name: "cluster mode off: no Cluster", c: nil, want: nil, text: "null"},
		{name: "external CA: no node holds it", c: server(true, ca), want: nil, text: "null"},
		{name: "external CA, nothing loaded", c: server(true, nil), want: nil, text: "null"},
		{name: "own CA, key missing", c: server(false, nil), want: 0, text: "0"},
		{name: "own CA, key held", c: server(false, ca), want: 1, text: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := caKeyHeldGauge(tc.c); got != tc.want {
				t.Fatalf("gauge = %v, want %v", got, tc.want)
			}
			keepCAKeyHeldSource(t)
			caKeyHeldSource.Store(tc.c)
			v := expvar.Get("aerolvm_cluster_ca_key_held")
			if v == nil {
				t.Fatal("aerolvm_cluster_ca_key_held is not published")
			}
			if got := v.String(); got != tc.text {
				t.Fatalf("expvar = %s, want %s", got, tc.text)
			}
		})
	}
}

// publishCAKeyHeld points the gauge at a server with its own CA and puts
// "ck" in its record; an external-CA server does neither. Close drops the
// series only if this server is still the one the gauge reads.
func TestPublishCAKeyHeld(t *testing.T) {
	ca := mustCA(t)
	for _, tc := range []struct {
		name     string
		external bool
		signer   *ClusterCA
		wantVar  string
		wantMeta string // "" = no ck on the wire
	}{
		{name: "own CA, key held", signer: ca, wantVar: "1", wantMeta: `"ck":true`},
		{name: "own CA, key missing", wantVar: "0", wantMeta: `"ck":false`},
		{name: "external CA", external: true, signer: ca, wantVar: "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepCAKeyHeldSource(t)
			caKeyHeldSource.Store(nil)
			d := newGossipDelegate("s1", "", "http://s1", "", "10.0.0.1:7000", "https://s1:7002", config.NodeRoleServer, "", nil)
			before := string(d.NodeMeta(memberlist.MetaMaxSize))
			c := &Cluster{
				cfg:    config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterExternalCA: tc.external},
				gossip: &gossipNode{delegate: d},
			}
			c.ca.set(tc.signer)
			c.publishCAKeyHeld()
			c.publishCAKeyHeld() // no change: the record stays as it is
			if got := expvar.Get("aerolvm_cluster_ca_key_held").String(); got != tc.wantVar {
				t.Fatalf("expvar = %s, want %s", got, tc.wantVar)
			}
			meta := string(d.NodeMeta(memberlist.MetaMaxSize))
			if tc.wantMeta == "" {
				if meta != before {
					t.Fatalf("record changed to %s, want it as it was: %s", meta, before)
				}
				return
			}
			if !strings.Contains(meta, tc.wantMeta) {
				t.Fatalf("record %s lacks %s", meta, tc.wantMeta)
			}
			self := c.gossip.selfMember()
			if self.CAKeyHeld == nil || *self.CAKeyHeld != (tc.signer != nil) {
				t.Fatalf("selfMember CAKeyHeld = %v", self.CAKeyHeld)
			}

			// Another server's Close leaves this one's series alone; this
			// server's own Close drops it.
			(&Cluster{}).unpublishCAKeyHeld()
			if caKeyHeldSource.Load() != c {
				t.Fatal("another server's close dropped this server's gauge")
			}
			c.unpublishCAKeyHeld()
			if got := expvar.Get("aerolvm_cluster_ca_key_held").String(); got != "null" {
				t.Fatalf("after close expvar = %s, want null", got)
			}
		})
	}

	// adopt installs a key: the next publish turns 0 into 1.
	keepCAKeyHeldSource(t)
	d := newGossipDelegate("s2", "", "http://s2", "", "10.0.0.2:7000", "", config.NodeRoleServer, "", nil)
	c := &Cluster{cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, gossip: &gossipNode{delegate: d}}
	c.publishCAKeyHeld()
	c.ca.set(ca)
	c.publishCAKeyHeld()
	if got := expvar.Get("aerolvm_cluster_ca_key_held").String(); got != "1" || !strings.Contains(string(d.NodeMeta(memberlist.MetaMaxSize)), `"ck":true`) {
		t.Fatalf("after adopt expvar = %s, record = %s", got, d.NodeMeta(memberlist.MetaMaxSize))
	}
}

func TestSetCAKeyHeld(t *testing.T) {
	var nilNode *gossipNode
	if nilNode.setCAKeyHeld(boolPtr(true)) || (&gossipNode{}).setCAKeyHeld(boolPtr(true)) {
		t.Fatal("a node with no gossip reported a change")
	}
	if err := nilNode.announce(0); err != nil {
		t.Fatal(err)
	}
	if err := (&gossipNode{}).announce(0); err != nil {
		t.Fatal(err)
	}
	d := newGossipDelegate("s1", "", "http://s1", "", "10.0.0.1:7000", "", config.NodeRoleServer, "", nil)
	g := &gossipNode{delegate: d}
	for _, step := range []struct {
		set     *bool
		changed bool
		ck      *bool
	}{
		{set: nil, changed: false, ck: nil},
		{set: boolPtr(false), changed: true, ck: boolPtr(false)},
		{set: boolPtr(false), changed: false, ck: boolPtr(false)},
		{set: boolPtr(true), changed: true, ck: boolPtr(true)},
		{set: boolPtr(true), changed: false, ck: boolPtr(true)},
		{set: nil, changed: true, ck: nil},
	} {
		if got := g.setCAKeyHeld(step.set); got != step.changed {
			t.Fatalf("set %v: changed = %v, want %v", ptrString(step.set), got, step.changed)
		}
		var meta nodeMeta
		if err := json.Unmarshal(d.NodeMeta(memberlist.MetaMaxSize), &meta); err != nil {
			t.Fatal(err)
		}
		if ptrString(meta.CAKeyHeld) != ptrString(step.ck) {
			t.Fatalf("set %v: ck on the wire = %v", ptrString(step.set), ptrString(meta.CAKeyHeld))
		}
	}
	// The record keeps its own copy: the caller's value can change after.
	v := true
	g.setCAKeyHeld(&v)
	v = false
	d.refreshMeta()
	if !strings.Contains(string(d.NodeMeta(memberlist.MetaMaxSize)), `"ck":true`) {
		t.Fatalf("record follows the caller's variable: %s", d.NodeMeta(memberlist.MetaMaxSize))
	}
}

func ptrString(b *bool) string {
	switch {
	case b == nil:
		return "nil"
	case *b:
		return "true"
	}
	return "false"
}

// Peers decode "ck" into Member.CAKeyHeld: true, false, or nil when the
// record has none (a gateway or worker, external CA, an older build).
func TestMemberDecodesCAKeyHeld(t *testing.T) {
	for _, tc := range []struct {
		name string
		meta string
		want string
	}{
		{name: "held", meta: `{"node_id":"s1","api_url":"http://s1","role":"server","ck":true}`, want: "true"},
		{name: "missing", meta: `{"node_id":"s1","api_url":"http://s1","role":"server","ck":false}`, want: "false"},
		{name: "older build or not a server", meta: `{"node_id":"s1","api_url":"http://s1","role":"server","fv":23,"bv":"v0.7.14"}`, want: "nil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := memberFromMemberlistNode(&memberlist.Node{Name: "s1", Meta: []byte(tc.meta), State: memberlist.StateAlive})
			if got := ptrString(m.CAKeyHeld); got != tc.want {
				t.Fatalf("CAKeyHeld = %s, want %s", got, tc.want)
			}
			out, _ := json.Marshal(m)
			if has := strings.Contains(string(out), `"ca_key_held"`); has != (tc.want != "nil") {
				t.Fatalf("API member %s: ca_key_held present = %v", out, has)
			}
		})
	}
}

// A server says what its CA store held when it started (startJoinService),
// and its Close drops the series. Adopt's later change is covered in
// TestAdoptSeedThenFollower.
func TestCAKeyHeldAtStart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	for _, tc := range []struct {
		name  string
		caDir func(t *testing.T) string
		want  string
	}{
		{name: "CA store holds ca.key", caDir: writeSharedCAStore, want: "1"},
		{name: "no CA store", caDir: func(t *testing.T) string { return filepath.Join(t.TempDir(), "none") }, want: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepCAKeyHeldSource(t)
			c, cleanup := newJoinTestCluster(t, "ck-start", true, nil, joinClusterOpts{caDir: tc.caDir(t)})
			waitForLeader(t, c, 10*time.Second)
			if got := expvar.Get("aerolvm_cluster_ca_key_held").String(); got != tc.want {
				cleanup()
				t.Fatalf("expvar at start = %s, want %s", got, tc.want)
			}
			if self := c.gossip.selfMember(); ptrString(self.CAKeyHeld) != map[string]string{"1": "true", "0": "false"}[tc.want] {
				cleanup()
				t.Fatalf("selfMember CAKeyHeld = %s", ptrString(self.CAKeyHeld))
			}
			cleanup()
			if got := expvar.Get("aerolvm_cluster_ca_key_held").String(); got != "null" {
				t.Fatalf("after Close expvar = %s, want null", got)
			}
		})
	}
}
