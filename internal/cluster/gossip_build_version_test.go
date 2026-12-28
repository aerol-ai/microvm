package cluster

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/hashicorp/memberlist"
)

// TestBuildVersionGossipRoundTrip: a node built with newGossipDelegate
// gossips its build as "bv", and a peer decodes it into Member.Version.
func TestBuildVersionGossipRoundTrip(t *testing.T) {
	d := newGossipDelegate("n1", "", "http://n1:21212", "", "n1:7000", "https://n1:7002", config.NodeRoleWorker, "", nil)
	enc := d.NodeMeta(memberlist.MetaMaxSize)
	if !strings.Contains(string(enc), `"bv":"`+version.Version+`"`) {
		t.Fatalf("meta = %s, want bv %q", enc, version.Version)
	}
	m := memberFromMemberlistNode(&memberlist.Node{Name: "n1", State: memberlist.StateAlive, Meta: enc})
	if m.Version != version.Version {
		t.Fatalf("decoded version = %q, want %q", m.Version, version.Version)
	}
	g := &gossipNode{delegate: d}
	if self := g.selfMember(); self.Version != version.Version {
		t.Fatalf("self version = %q", self.Version)
	}
}

// An older peer sends no bv: it reads as "", never as an error, and a meta
// built without a version is byte for byte what older builds gossip.
func TestBuildVersionOlderPeerReadsEmpty(t *testing.T) {
	old, err := json.Marshal(nodeMeta{NodeID: "old", APIURL: "http://old", RaftAddr: "old:7000", Role: config.NodeRoleServer, FSMOpsVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	m := memberFromMemberlistNode(&memberlist.Node{Name: "old", State: memberlist.StateAlive, Meta: old})
	if m.Version != "" || m.RaftAddr != "old:7000" || m.FSMOpsVersion != 3 {
		t.Fatalf("older peer decoded as %+v", m)
	}
	d := &gossipDelegate{nodeID: "x", apiURL: "http://x"}
	d.refreshMeta()
	if strings.Contains(string(d.encoded), `"bv"`) {
		t.Fatalf("a delegate without a build version gossips bv: %s", d.encoded)
	}
}

// TestNodeMetaWithBuildVersionFitsMetaSize is the 512-byte trap again, with
// bv, ar and the flags: the largest meta (63-character DNS labels
// everywhere, a long pre-release version, host PAT scope, an arch) fits
// memberlist's MetaMaxSize with each flag alone and together. Each case
// pins, by JSON key, the fields the sent copy lacks, read back from the
// bytes peers get. A flag or a longer field that moves a record to a
// smaller cut-down copy fails here. Every case keeps the flags, raft_addr
// (on a server), fv, the role, bv and ar.
//
// At this size a server already loses internal_url to one flag ("rs" or
// "lk"), so peers cannot forward to it. On Kubernetes the operator's name
// check (operator/internal/controller node_record.go RefuseLongNames)
// refuses names that would; elsewhere nothing does. A gateway's record is
// shorter (no Raft address) and keeps internal_url with "cl" and "rs".
func TestNodeMetaWithBuildVersionFitsMetaSize(t *testing.T) {
	label := strings.Repeat("n", 63)
	server := func() *gossipDelegate {
		return &gossipDelegate{
			nodeID:        label,
			nodeName:      label,
			apiURL:        "https://" + label + ".example.com:21212",
			dataPlaneHost: label + ".example.com",
			raftAddr:      "10.255.255.255:7000",
			internalURL:   "https://" + label + ".example.com:7002",
			role:          config.NodeRoleServer,
			publicHost:    label + ".example.com",
			buildVersion:  "v10.20.30-rc.10+g0123456789ab-dirty",
			arch:          "amd64",
		}
	}
	gateway := func() *gossipDelegate {
		d := server()
		d.raftAddr, d.role = "", config.NodeRoleIngress
		return d
	}
	firstCut := []string{"node_name", "public_host"}
	secondCut := []string{"node_name", "internal_url", "public_host"}
	for _, tc := range []struct {
		name       string
		node       func() *gossipDelegate
		rs, cl, lk bool
		dropped    []string
	}{
		{name: "server, no flag", node: server, dropped: firstCut},
		{name: "server restarting (rs)", node: server, rs: true, dropped: secondCut},
		{name: "server serving the link (lk)", node: server, lk: true, dropped: secondCut},
		{name: "server serving the link, restarting (lk+rs)", node: server, lk: true, rs: true, dropped: secondCut},
		{name: "gateway linked (cl)", node: gateway, cl: true, dropped: firstCut},
		{name: "gateway linked, restarting (cl+rs)", node: gateway, cl: true, rs: true, dropped: firstCut},
		{name: "every flag (cl+lk+rs)", node: server, cl: true, lk: true, rs: true, dropped: secondCut},
	} {
		// "ck" (#2473) is on every server that signs with the cluster's own
		// CA, false being the longer value. At this size it never fits, and
		// it never moves the record to a smaller copy: the same fields go,
		// plus ck.
		for _, ck := range []*bool{nil, new(bool)} {
			name, want := tc.name, tc.dropped
			if ck != nil {
				name, want = tc.name+", CA key flag (ck)", append(slices.Clone(tc.dropped), "ck")
			}
			t.Run(name, func(t *testing.T) {
				d := tc.node()
				d.patScope = "host"
				d.restarting, d.cellLinked, d.linkServer, d.caKeyHeld = tc.rs, tc.cl, tc.lk, ck
				d.refreshMeta()
				enc := d.NodeMeta(memberlist.MetaMaxSize)
				if len(enc) > memberlist.MetaMaxSize {
					t.Fatalf("meta is %d bytes", len(enc))
				}
				var meta nodeMeta
				if err := json.Unmarshal(enc, &meta); err != nil {
					t.Fatal(err)
				}
				if dropped := gossipwire.Dropped(d.selfMeta, meta); !slices.Equal(dropped, want) {
					t.Fatalf("sent %d of %d bytes without %q, want without %q", len(enc), len(d.encoded), dropped, want)
				}
				if meta.RaftAddr != d.raftAddr || meta.FSMOpsVersion != fsmOpsVersion || meta.Role != d.role ||
					meta.BuildVersion != d.buildVersion || meta.Arch != d.arch {
					t.Fatalf("decoded meta lost raft_addr, fv, the role, bv or ar: %+v", meta)
				}
				if meta.Restarting != tc.rs || meta.CellLinked != tc.cl || meta.LinkServer != tc.lk {
					t.Fatalf("decoded meta lost a flag: %+v", meta)
				}
			})
		}
	}
}

// Past every realistic size, the version goes before Raft identity does.
func TestNodeMetaDropsBuildVersionBeforeRaftAddr(t *testing.T) {
	huge := strings.Repeat("h", 300)
	d := &gossipDelegate{
		nodeID:       "n1",
		apiURL:       "https://" + huge,
		raftAddr:     "10.0.0.1:7000",
		internalURL:  "https://" + huge,
		role:         config.NodeRoleServer,
		buildVersion: strings.Repeat("v", 200),
	}
	d.refreshMeta()
	var meta nodeMeta
	if err := json.Unmarshal(d.NodeMeta(memberlist.MetaMaxSize), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.RaftAddr != "10.0.0.1:7000" || meta.BuildVersion != "" {
		t.Fatalf("fallback = %+v, want RaftAddr kept and bv dropped", meta)
	}
}
