package cluster

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/memberlist"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

// "jp" goes into the record once set, reaches a peer's view of the
// member and this server's own, and leaves the record as it was when
// empty; setting the same token again changes nothing.
func TestSetJoinProxy(t *testing.T) {
	var nilNode *gossipNode
	if nilNode.setJoinProxy("r:ef0c6a94f7e3c89b") || (&gossipNode{}).setJoinProxy("r:ef0c6a94f7e3c89b") {
		t.Fatal("a node with no gossip reported a change")
	}
	(&Cluster{}).publishJoinProxy("r:ef0c6a94f7e3c89b") // no gossip: nothing to send, no panic

	d := newGossipDelegate("s1", "", "http://s1", "", "10.0.0.1:7000", "https://s1:7002", config.NodeRoleServer, "", nil)
	before := string(d.NodeMeta(memberlist.MetaMaxSize))
	g := &gossipNode{delegate: d}
	if g.setJoinProxy("") || string(d.NodeMeta(memberlist.MetaMaxSize)) != before || strings.Contains(before, `"jp"`) {
		t.Fatalf("an empty token changed the record: %s", d.NodeMeta(memberlist.MetaMaxSize))
	}
	c := &Cluster{gossip: g}
	c.publishJoinProxy("o:ef0c6a94f7e3c89b")
	meta := d.NodeMeta(memberlist.MetaMaxSize)
	if !strings.Contains(string(meta), `"jp":"o:ef0c6a94f7e3c89b"`) {
		t.Fatalf("record %s lacks jp", meta)
	}
	if g.setJoinProxy("o:ef0c6a94f7e3c89b") {
		t.Fatal("the same token reported a change")
	}
	if got := g.selfMember().JoinProxy; got != "o:ef0c6a94f7e3c89b" {
		t.Fatalf("selfMember JoinProxy = %q", got)
	}
	if got := memberFromMemberlistNode(&memberlist.Node{Name: "s1", Meta: meta, State: memberlist.StateAlive}).JoinProxy; got != "o:ef0c6a94f7e3c89b" {
		t.Fatalf("a peer reads JoinProxy = %q", got)
	}
	// A record from an older build has no "jp": the member has none.
	if got := memberFromMemberlistNode(&memberlist.Node{Name: "s1", Meta: []byte(before), State: memberlist.StateAlive}).JoinProxy; got != "" {
		t.Fatalf("an older record reads JoinProxy = %q", got)
	}
}

// A server gossips the token of the listener it runs, and only once it
// runs: with trusted proxies and a mode, the token of both; with none,
// nothing; with its join port taken (no listener), nothing, though its
// settings name proxies.
func TestJoinListenerGossipsItsProxies(t *testing.T) {
	if testing.Short() {
		t.Skip("starts raft nodes")
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("10.40.102.16/28")}
	withProxies := func(header string) func(*config.Config) {
		return func(cfg *config.Config) {
			cfg.ClusterJoinTrustedProxies = trusted
			cfg.ClusterJoinProxyHeader = header
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"required", withProxies(config.JoinProxyHeaderRequired), joinproxy.Token(trusted, false)},
		{"optional", withProxies(config.JoinProxyHeaderOptional), joinproxy.Token(trusted, true)},
		{"no proxies", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cleanup := newJoinTestCluster(t, "jp-"+tc.name[:2], true, nil, joinClusterOpts{joinAddr: "127.0.0.1:0", mutate: tc.mutate})
			defer cleanup()
			if c.joinServer == nil {
				t.Fatal("no join listener")
			}
			if got := c.gossip.selfMember().JoinProxy; got != tc.want {
				t.Fatalf("JoinProxy = %q, want %q", got, tc.want)
			}
		})
	}
	if joinproxy.Token(trusted, false) != "r:ef0c6a94f7e3c89b" {
		t.Fatalf("token = %q", joinproxy.Token(trusted, false))
	}

	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	busy, cleanup := newJoinTestCluster(t, "jp-busy", true, nil, joinClusterOpts{joinAddr: hold.Addr().String(), mutate: withProxies(config.JoinProxyHeaderRequired)})
	defer cleanup()
	if busy.joinServer != nil {
		t.Fatal("the join listener claimed a taken port")
	}
	if got := busy.gossip.selfMember().JoinProxy; got != "" {
		t.Fatalf("a server with no listener says %q", got)
	}
}

// The first record carries the token only on a server that opens the
// join listener with trusted proxies.
func TestJoinProxyToken(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("10.40.102.16/28")}
	server := config.Config{NodeRole: config.NodeRoleServer, ClusterJoinListenAddr: ":7003", ClusterJoinTrustedProxies: trusted}
	for _, tc := range []struct {
		name string
		edit func(*config.Config)
		want string
	}{
		{"required", func(*config.Config) {}, "r:ef0c6a94f7e3c89b"},
		{"optional", func(c *config.Config) { c.ClusterJoinProxyHeader = config.JoinProxyHeaderOptional }, "o:ef0c6a94f7e3c89b"},
		{"no ranges", func(c *config.Config) { c.ClusterJoinTrustedProxies = nil }, ""},
		{"no listener", func(c *config.Config) { c.ClusterJoinListenAddr = "" }, ""},
		{"a worker", func(c *config.Config) { c.NodeRole = config.NodeRoleWorker }, ""},
		{"a mixed node", func(c *config.Config) { c.NodeRole = config.NodeRoleMixed }, "r:ef0c6a94f7e3c89b"},
	} {
		cfg := server
		tc.edit(&cfg)
		if got := joinProxyToken(cfg); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// "jp" is a fixed 18 bytes whatever the trusted list (a mode and a
// digest, never a range), so a server record stays under memberlist's
// 512 bytes with it: a typical Kubernetes server's record goes out whole
// with "jp", "ck" and "lk" beside everything else, and the largest
// realistic record is cut, as before, keeping "jp" over the display
// name, and public_host and the Raft identity always.
func TestJoinProxyMetaFits(t *testing.T) {
	sixteen := make([]netip.Prefix, 0, 16)
	for i := range 16 {
		sixteen = append(sixteen, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i)}), 64))
	}
	token := joinproxy.Token(sixteen, false)
	if len(token) != 18 || len(joinproxy.Token(sixteen[:1], true)) != 18 {
		t.Fatalf("token %q is not 18 bytes", token)
	}
	held := true
	typical := &gossipDelegate{
		nodeID: "prod-server-2", apiURL: "http://prod-server-2.prod-server.aerolvm.svc:21212",
		raftAddr: "prod-server-2.prod-server.aerolvm.svc:7000", internalURL: "https://10.244.13.207:7002", role: config.NodeRoleServer,
		buildVersion: "v0.8.3", arch: "amd64", linkServer: true, caKeyHeld: &held, joinProxy: token,
	}
	typical.refreshMeta()
	out := typical.NodeMeta(memberlist.MetaMaxSize)
	if len(gossipwireEncode(typical)) > memberlist.MetaMaxSize || !strings.Contains(string(out), `"jp":"`+token+`"`) || !strings.Contains(string(out), `"ck":true`) {
		t.Fatalf("a typical server's record is cut: %d bytes, %s", len(out), out)
	}

	label := strings.Repeat("n", 63)
	big := &gossipDelegate{
		nodeID: label, nodeName: label, apiURL: "https://" + label + ".example.com:21212", dataPlaneHost: label + ".example.com",
		raftAddr: "10.255.255.255:7000", internalURL: "https://" + label + ".example.com:7002", role: config.NodeRoleServer,
		publicHost: label + ".example.com", buildVersion: "v10.20.30-rc.10+g0123456789ab-dirty", arch: "riscv64",
		linkServer: true, caKeyHeld: &held, joinProxy: token,
	}
	big.refreshMeta()
	out = big.NodeMeta(memberlist.MetaMaxSize)
	var meta nodeMeta
	if len(out) > memberlist.MetaMaxSize || json.Unmarshal(out, &meta) != nil || meta.RaftAddr == "" || meta.FSMOpsVersion != fsmOpsVersion {
		t.Fatalf("largest record = %d bytes: %+v", len(out), meta)
	}
	// The cut trades the display name for "jp" before it drops it, and
	// keeps public_host.
	keep := nodeMeta{NodeID: label, APIURL: "https://" + label + ".example.com:21212", DataPlaneHost: label + ".example.com", PublicHost: label + ".example.com",
		RaftAddr: "10.255.255.255:7000", InternalURL: "https://" + label + ".example.com:7002", Role: config.NodeRoleServer,
		FSMOpsVersion: fsmOpsVersion, BuildVersion: "v10.20.30-rc.10+g0123456789ab-dirty", Arch: "riscv64", LinkServer: true, JoinProxy: token}
	if fits := len(gossipwire.Encode(keep)) <= memberlist.MetaMaxSize; fits != (meta.JoinProxy == token) {
		t.Fatalf("the copy that keeps jp is %d bytes, and the record sent has jp %q: %s", len(gossipwire.Encode(keep)), meta.JoinProxy, out)
	}
}

func gossipwireEncode(d *gossipDelegate) []byte {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.encoded
}

// Mixed versions: a build from before "jp" decodes a record with it (the
// key is unknown to it, and Go's decoder passes it over), and this build
// reads a record without it as a server that takes no PROXY header.
func TestJoinProxyMixedVersions(t *testing.T) {
	d := newGossipDelegate("s1", "", "http://s1", "", "10.0.0.1:7000", "https://s1:7002", config.NodeRoleServer, "", nil)
	(&gossipNode{delegate: d}).setJoinProxy("r:ef0c6a94f7e3c89b")
	newRecord := d.NodeMeta(memberlist.MetaMaxSize)
	// The record as the build before it declared it: every field but jp.
	var old struct {
		NodeID        string `json:"node_id"`
		NodeName      string `json:"node_name,omitempty"`
		APIURL        string `json:"api_url"`
		DataPlaneHost string `json:"data_plane_host,omitempty"`
		RaftAddr      string `json:"raft_addr,omitempty"`
		InternalURL   string `json:"internal_url,omitempty"`
		Role          string `json:"role,omitempty"`
		PublicHost    string `json:"public_host,omitempty"`
		FSMOpsVersion int    `json:"fv,omitempty"`
		PATScope      string `json:"ps,omitempty"`
		BuildVersion  string `json:"bv,omitempty"`
		Arch          string `json:"ar,omitempty"`
		Restarting    bool   `json:"rs,omitempty"`
		CellLinked    bool   `json:"cl,omitempty"`
		LinkServer    bool   `json:"lk,omitempty"`
		CAKeyHeld     *bool  `json:"ck,omitempty"`
	}
	if err := json.Unmarshal(newRecord, &old); err != nil || old.NodeID != "s1" || old.RaftAddr != "10.0.0.1:7000" || old.FSMOpsVersion != fsmOpsVersion {
		t.Fatalf("an older build reads %s as %+v, %v", newRecord, old, err)
	}
	oldRecord, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	m := memberFromMemberlistNode(&memberlist.Node{Name: "s1", Meta: oldRecord, State: memberlist.StateAlive})
	if m.JoinProxy != "" || m.RaftAddr != "10.0.0.1:7000" {
		t.Fatalf("an older record reads as %+v", m)
	}
}

// Record changes and sends at once ("ck", "jp", "rs" and "cl" each send
// from a goroutine of their own) run one at a time: memberlist does not
// guard two UpdateNode calls at once (-race caught the two a server sends
// at start when its join listener does not start), and two record
// rebuilds at once could store the older one last, losing "jp" (this
// test caught it under load).
func TestRecordSendsRunOneAtATime(t *testing.T) {
	g, err := setupGossip(gossipSetupConfig{NodeID: "s1", BindAddr: "127.0.0.1:0", APIURL: "http://s1:21212", Role: config.NodeRoleServer}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch i % 3 {
			case 0:
				_ = g.announce(time.Second)
			case 1:
				_ = g.setCellLinked(i%2 == 0)
			default:
				g.setJoinProxy(fmt.Sprintf("r:%016x", i))
				_ = g.announce(time.Second)
			}
		}()
	}
	wg.Wait()
	if got := g.selfMember().JoinProxy; !strings.HasPrefix(got, "r:") {
		t.Fatalf("JoinProxy = %q after the sends", got)
	}
}

// A rebuild of the record that read the fields before a change never
// stores after the rebuild that read them after it: refreshMu runs one at
// a time. The first rebuild is held between building and storing (with
// "jp" still empty) while "jp" is set and a second rebuild starts. Without
// refreshMu the second stores first and the held one overwrites it, so the
// record lacks "jp" for good (nothing rebuilds it on a timer). The test
// can only pass wrongly, never fail wrongly: if the second rebuild is slow
// to start, the held one stores first.
func TestRefreshMetaStoresTheNewest(t *testing.T) {
	d := newGossipDelegate("s1", "", "http://s1", "", "10.0.0.1:7000", "https://s1:7002", config.NodeRoleServer, "", nil)
	built, release := make(chan struct{}), make(chan struct{})
	// The first rebuild of d is held; any other passes straight through
	// (a sync.Once would hold the second until the first returns, and so
	// order them itself).
	var first atomic.Bool
	hook := func(of *gossipDelegate) {
		if of != d || !first.CompareAndSwap(false, true) {
			return
		}
		close(built)
		<-release
	}
	refreshMetaBuilt.Store(&hook)
	t.Cleanup(func() { refreshMetaBuilt.Store(nil) })

	held := make(chan struct{})
	go func() { defer close(held); d.refreshMeta() }()
	<-built
	d.mu.Lock()
	d.joinProxy = "r:ef0c6a94f7e3c89b"
	d.mu.Unlock()
	second := make(chan struct{})
	go func() { defer close(second); d.refreshMeta() }()
	select {
	case <-second: // no refreshMu: it stored while the first was held
	case <-time.After(200 * time.Millisecond): // refreshMu: it waits
	}
	close(release)
	<-held
	<-second
	if got := (&gossipNode{delegate: d}).selfMember().JoinProxy; got != "r:ef0c6a94f7e3c89b" {
		t.Fatalf("the record holds jp %q: an older rebuild stored last", got)
	}
}
