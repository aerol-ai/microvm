package cluster

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// Tests for the rollout commands (rollout.go): input checks, the batch
// rule, node order, and the commands on a real one-node Raft cluster.

func TestParseRolloutBatch(t *testing.T) {
	cases := []struct {
		batch   string
		workers int
		want    int
		bad     bool
	}{
		{"", 25, 3, false}, {"10%", 25, 3, false}, {"10%", 5, 1, false}, {"10%", 0, 1, false},
		{"3", 25, 3, false}, {"100%", 7, 7, false}, {"50%", 3, 2, false}, {" 2 ", 9, 2, false},
		{"0", 5, 0, true}, {"0%", 5, 0, true}, {"150%", 5, 0, true}, {"-1", 5, 0, true}, {"x", 5, 0, true}, {"abc%", 5, 0, true},
	}
	for _, c := range cases {
		got, err := ParseRolloutBatch(c.batch, c.workers)
		if c.bad != (err != nil) || (!c.bad && got != c.want) {
			t.Fatalf("ParseRolloutBatch(%q, %d) = %d %v, want %d bad=%v", c.batch, c.workers, got, err, c.want, c.bad)
		}
	}
}

func TestOrderRolloutNodes(t *testing.T) {
	m := func(id, role, v string) rolloutMember {
		mm := Member{NodeID: id, Role: role, Version: v, Arch: "arm64"}
		return rolloutMember{Member: mm, tier: rolloutTierOf(mm, role == "server")}
	}
	members := []rolloutMember{m("s2", "server", "v1"), m("s1", "server", "v1"), m("i1", "ingress", "v1")}
	for i := 1; i <= 5; i++ {
		members = append(members, m("w"+string(rune('0'+i)), "worker", "v1"))
	}
	members = append(members, m("w9", "worker", "v2"))
	r := &RolloutRecord{TargetVersion: "v2", Batch: "2", PauseAfter: 1, Nodes: map[string]*RolloutNodeRecord{}}
	if err := orderRolloutNodes(r, members, "s1", false); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, n := range r.sortedNodes() {
		order = append(order, n.NodeID)
	}
	if strings.Join(order, ",") != "s2,s1,i1,w1,w2,w3,w4,w5,w9" {
		t.Fatalf("order = %v (the leader goes last among the servers)", order)
	}
	// --pause-after 1 cuts the first batch to 1, then batches of 2.
	batches := []int{r.Nodes["w1"].Batch, r.Nodes["w2"].Batch, r.Nodes["w3"].Batch, r.Nodes["w4"].Batch, r.Nodes["w5"].Batch}
	if batches[0] != 1 || batches[1] != 2 || batches[2] != 2 || batches[3] != 3 || batches[4] != 3 {
		t.Fatalf("batches = %v", batches)
	}
	if r.Nodes["w9"].State != upgradewire.NodeDone || r.Nodes["w1"].Arch != "arm64" || r.Nodes["s1"].Batch != 0 {
		t.Fatalf("w9 %+v w1 %+v", r.Nodes["w9"], r.Nodes["w1"])
	}
	// One voter: the server goes after every worker.
	r = &RolloutRecord{TargetVersion: "v2", Batch: "10%", Nodes: map[string]*RolloutNodeRecord{}}
	if err := orderRolloutNodes(r, members[1:3], "s1", true); err != nil {
		t.Fatal(err)
	}
	if r.Nodes["s1"].Order < r.Nodes["i1"].Order {
		t.Fatalf("one-voter order: %+v", r.sortedNodes())
	}
	if err := orderRolloutNodes(&RolloutRecord{Batch: "0", Nodes: map[string]*RolloutNodeRecord{}}, members, "s1", false); err == nil {
		t.Fatal("batch 0 accepted")
	}
	// Tiers: a Raft server; an ingress-only node; anything else.
	for _, c := range []struct {
		role   string
		server bool
		want   string
	}{{"worker", true, rolloutTierServer}, {"server", false, rolloutTierServer}, {"ingress", false, rolloutTierIngress}, {"worker,ingress", false, rolloutTierWorker}, {"", false, rolloutTierWorker}} {
		if got := rolloutTierOf(Member{Role: c.role}, c.server); got != c.want {
			t.Fatalf("tier of %q (server %v) = %s, want %s", c.role, c.server, got, c.want)
		}
	}
	if previousVersion([]rolloutMember{m("a", "worker", "v1"), m("b", "worker", "v1"), m("c", "worker", "v0"), m("d", "worker", "v2")}, "v2") != "v1" {
		t.Fatal("previous version is not the most common one")
	}
	if previousVersion(nil, version.Version) != "" || previousVersion(nil, "vX") != version.Version {
		t.Fatal("previous version fallback")
	}
}

// buildRollout takes its nodes from gossip and Raft together: a Raft
// server is a server whether it votes or not, one gossip has dropped is
// added as a server, and a deleted node is left out even while Raft still
// lists it (its Raft remove can fail and wait for a retry). The leader's
// test rig (rolloutRig.start) and `aerolvm upgrade plan` copy this step,
// so it is pinned here on the real code.
func TestBuildRolloutTakesEveryRaftServerButDeletedOnes(t *testing.T) {
	servers := []raft.Server{
		{ID: "srv-a", Address: "srv-a", Suffrage: raft.Voter},
		{ID: "srv-b", Address: "srv-b", Suffrage: raft.Voter},
		{ID: "srv-c", Address: "srv-c", Suffrage: raft.Voter},    // gossip has dropped it
		{ID: "mix-n", Address: "mix-n", Suffrage: raft.Nonvoter}, // a Raft server that does not vote
		{ID: "srv-x", Address: "srv-x", Suffrage: raft.Voter},    // deleted, still running
		{ID: "srv-y", Address: "srv-y", Suffrage: raft.Nonvoter}, // deleted, and gossip has dropped it
	}
	_, trans := raft.NewInmemTransport("srv-a")
	// A follower that never campaigns: buildRollout only reads the
	// configuration.
	r := newEgressInmemRaft(t, "srv-a", trans, servers, time.Hour)
	fsm := newPlacementFSM()
	for i, id := range []string{"srv-x", "srv-y"} {
		data, err := encodeCommand(command{Op: opDenyNode, StampUnixNano: int64(i + 1), NodeDeny: &NodeDenyRecord{NodeID: id}})
		if err != nil {
			t.Fatal(err)
		}
		if e, ok := fsm.Apply(&raft.Log{Index: uint64(i + 1), Data: data}).(error); ok {
			t.Fatal(e)
		}
	}
	index := newGossipMemberIndex()
	for _, m := range []Member{
		{NodeID: "srv-a", Role: "server"}, {NodeID: "srv-b", Role: "server"}, {NodeID: "mix-n", Role: "mixed"},
		{NodeID: "mix-w", Role: "mixed"}, {NodeID: "wkr-1", Role: "worker"}, {NodeID: "srv-x", Role: "server"},
	} {
		m.Alive, m.Version, m.Arch = true, "v1", "amd64"
		index.upsert(m)
	}
	c := &Cluster{nodeID: "srv-a", fsm: fsm, raft: &raftNode{raft: r}, gossip: &gossipNode{memberIndex: index}}
	rec, err := c.buildRollout("pat:op", &RolloutRecord{TargetVersion: "v2", Source: upgradewire.SourceImages, Batch: "1"}, upgradewire.ApplyRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Four voters (srv-x still votes), so the servers go first, the leader
	// last; mix-w is outside Raft, so it is a worker.
	if got, want := walkOrder(rec), "mix-n srv-b srv-c srv-a mix-w/1 wkr-1/2"; got != want {
		t.Fatalf("order:\n got  %s\n want %s", got, want)
	}
	for id, tier := range map[string]string{"mix-n": rolloutTierServer, "srv-c": rolloutTierServer, "mix-w": rolloutTierWorker} {
		if n := rec.Nodes[id]; n.Tier != tier {
			t.Errorf("%s is in tier %s, want %s", id, n.Tier, tier)
		}
	}
	if n := rec.Nodes["srv-c"]; n.Role != "server" || n.Version != "" {
		t.Errorf("srv-c = role %q version %q, want a server with no version", n.Role, n.Version)
	}
}

// A scoped rollout takes one half of the cluster: servers-only the server
// tier, data-plane the ingress and worker tiers, each with the previous
// version of its own half. A data-plane rollout restarts no server, so a
// one-voter cluster needs no allow_downtime for it; and the skew rule
// (checkScopeVersions) runs on every member, both halves.
func TestBuildRolloutTakesTheScopesHalf(t *testing.T) {
	servers := []raft.Server{{ID: "srv-a", Address: "srv-a", Suffrage: raft.Voter}}
	_, trans := raft.NewInmemTransport("srv-a")
	r := newEgressInmemRaft(t, "srv-a", trans, servers, time.Hour)
	index := newGossipMemberIndex()
	for _, m := range []Member{
		{NodeID: "srv-a", Role: "server", Version: "v0.8.0"}, {NodeID: "ing-1", Role: "ingress", Version: "v0.7.13"},
		{NodeID: "wkr-1", Role: "worker", Version: "v0.7.12"}, {NodeID: "wkr-2", Role: "worker", Version: "v0.7.13"},
	} {
		m.Alive, m.Arch = true, "amd64"
		index.upsert(m)
	}
	c := &Cluster{nodeID: "srv-a", fsm: newPlacementFSM(), raft: &raftNode{raft: r}, gossip: &gossipNode{memberIndex: index}}
	// The leader holds v0.8.1's release.json (an upload): it runs beside
	// v0.7.13 on, and wkr-1 runs v0.7.12.
	p := nodeupgrade.Paths{StateDir: filepath.Join(t.TempDir(), "upgrade")}
	c.upgrade = &upgradeNode{paths: func() (nodeupgrade.Paths, error) { return p, nil }}
	meta, err := release.Marshal(release.Metadata{
		Version: "v0.8.1", UpgradeFromMin: "v0.7.13", OneWayMigrations: []int{},
		HostSetupSHA256: strings.Repeat("a", 64), EgressGatewayProtocol: []int{1}, FSMOpsVersion: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := (nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(p.StateDir)}).Put(sumOf(meta), bytes.NewReader(meta)); err != nil {
		t.Fatal(err)
	}
	withMeta := map[string]string{release.FileName: sumOf(meta)}
	for _, tc := range []struct {
		name, scope, target string
		downtime            bool
		files               map[string]string
		floor               string // the request's upgrade_from_min
		wantCode            string
		wantNodes, wantPrev string
	}{
		// An images rollout's only floor is the request's: wkr-1 runs
		// v0.7.12.
		{name: "servers, the request's floor at the data plane", scope: upgradewire.ScopeServers, target: "v0.8.1", downtime: true, floor: "v0.7.12", wantNodes: "srv-a", wantPrev: "v0.8.0"},
		{name: "servers, the request's floor above the data plane", scope: upgradewire.ScopeServers, target: "v0.8.1", downtime: true, floor: "v0.7.13", wantCode: upgradewire.ErrCodeSkew},
		{name: "servers only, one voter, no downtime", scope: upgradewire.ScopeServers, target: "v0.8.1", wantCode: upgradewire.ErrCodeNeedsDowntime},
		{name: "servers only", scope: upgradewire.ScopeServers, target: "v0.8.1", downtime: true, wantNodes: "srv-a", wantPrev: "v0.8.0"},
		// Two minor releases past the data plane: a pinned data plane may
		// trail by two releases, and v0.9.0 is the second (no release.json
		// here, so nothing names a floor).
		{name: "servers two minors past the data plane", scope: upgradewire.ScopeServers, target: "v0.9.0", downtime: true, wantNodes: "srv-a", wantPrev: "v0.8.0"},
		{name: "servers past the target's upgrade_from_min", scope: upgradewire.ScopeServers, target: "v0.8.1", downtime: true, files: withMeta, wantCode: upgradewire.ErrCodeSkew},
		{name: "data plane: checkSkew checks its own nodes later", scope: upgradewire.ScopeDataPlane, target: "v0.8.0", files: withMeta, wantNodes: "ing-1 wkr-1/1 wkr-2/1", wantPrev: "v0.7.13"},
		{name: "data plane, no downtime needed", scope: upgradewire.ScopeDataPlane, target: "v0.8.0", wantNodes: "ing-1 wkr-1/1 wkr-2/1", wantPrev: "v0.7.13"},
		{name: "data plane past the servers", scope: upgradewire.ScopeDataPlane, target: "v0.8.1", wantCode: upgradewire.ErrCodeSkew},
		{name: "every node", target: "v0.8.1", downtime: true, wantNodes: "ing-1 wkr-1/1 wkr-2/1 srv-a", wantPrev: "v0.7.13"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &RolloutRecord{TargetVersion: tc.target, Source: upgradewire.SourceImages, Batch: "100%", Scope: tc.scope, Files: tc.files}
			rec, err := c.buildRollout("pat:op", spec, upgradewire.ApplyRequest{AllowDowntime: tc.downtime, UpgradeFromMin: tc.floor}, nil)
			if _, code := rolloutErrCode(err); code != tc.wantCode {
				t.Fatalf("code %q (%v), want %q", code, err, tc.wantCode)
			}
			if tc.wantCode != "" {
				return
			}
			if got := walkOrder(rec); got != tc.wantNodes || rec.PreviousVersion != tc.wantPrev || rec.Scope != tc.scope {
				t.Fatalf("nodes %s previous %s scope %q, want %s from %s", got, rec.PreviousVersion, rec.Scope, tc.wantNodes, tc.wantPrev)
			}
		})
	}
}

func TestNodeFilesPerArch(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	files := map[string]string{
		"sandboxd_linux_amd64": h("a"), "toolboxd_linux_amd64": h("b"),
		"sandboxd_linux_arm64": h("c"), "toolboxd_linux_arm64": h("d"),
		"caddy": h("e"), release.FileName: h("f"), "junk": h("0"),
	}
	amd := nodeFiles(files, "amd64")
	if len(amd) != 4 || amd["sandboxd_linux_amd64"] == "" || amd["caddy"] == "" || amd[release.FileName] == "" || amd["sandboxd_linux_arm64"] != "" {
		t.Fatalf("amd64 files = %v", amd)
	}
	if err := checkNodeFiles(files, "arm64"); err != nil {
		t.Fatal(err)
	}
	if err := checkNodeFiles(files, "riscv64"); err == nil || !strings.Contains(err.Error(), "no sandboxd") {
		t.Fatalf("missing arch = %v", err)
	}
	dup := map[string]string{"sandboxd": h("a"), "sandboxd_linux_amd64": h("b"), "toolboxd": h("c")}
	if err := checkNodeFiles(dup, "amd64"); err == nil || !strings.Contains(err.Error(), "two sandboxd") {
		t.Fatalf("duplicate = %v", err)
	}
}

// rolloutTestCluster is a one-node Raft cluster with its rollout loop
// stopped (the tests drive it) and its upgrade files in a temp dir.
func rolloutTestCluster(t *testing.T) (*Cluster, func()) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "ro-1", true, nil)
	waitForLeader(t, c, 10*time.Second)
	c.rolloutStop()
	dir := t.TempDir()
	p := nodeupgrade.Paths{StateDir: filepath.Join(dir, "upgrade"), DBPath: filepath.Join(dir, "state.db")}
	c.upgrade.paths = func() (nodeupgrade.Paths, error) { return p, nil }
	return c, cleanup
}

func goodApply() upgradewire.ApplyRequest {
	return upgradewire.ApplyRequest{
		Version: "v99.0.0", Source: upgradewire.SourceRelease, AllowDowntime: true,
		Files: map[string]string{"sandboxd": strings.Repeat("a", 64), "toolboxd": strings.Repeat("b", 64)},
	}
}

func rolloutErrCode(err error) (int, string) {
	var re *RolloutError
	if errors.As(err, &re) {
		return re.Status, re.Body.Error
	}
	return 0, ""
}

func TestApplyRolloutOnOneNodeCluster(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := c.GetRollout(ctx); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusNotFound }() {
		t.Fatalf("get with no rollout = %v", err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", RolloutStop); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusNotFound }() {
		t.Fatalf("stop with no rollout = %v", err)
	}
	bad := []func(*upgradewire.ApplyRequest){
		func(r *upgradewire.ApplyRequest) { r.Version = "" },
		func(r *upgradewire.ApplyRequest) { r.Version = "not-a-tag" },
		func(r *upgradewire.ApplyRequest) { r.Source = "ftp" },
		func(r *upgradewire.ApplyRequest) { r.Files = nil },
		func(r *upgradewire.ApplyRequest) { r.Files["sandboxd"] = "XYZ" },
		func(r *upgradewire.ApplyRequest) { r.Files["../etc"] = strings.Repeat("c", 64) },
		func(r *upgradewire.ApplyRequest) { r.Batch = "0" },
		func(r *upgradewire.ApplyRequest) { r.Batch = "0%" },
		func(r *upgradewire.ApplyRequest) { r.Batch = "150%" },
		func(r *upgradewire.ApplyRequest) { r.PauseAfter = -1 },
		func(r *upgradewire.ApplyRequest) { r.NodeTimeout = "soon" },
		func(r *upgradewire.ApplyRequest) { delete(r.Files, "toolboxd") },
	}
	for i, edit := range bad {
		req := goodApply()
		edit(&req)
		if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() {
			t.Fatalf("bad request %d = %v", i, err)
		}
	}
	req := goodApply()
	req.AllowDowntime = false
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeNeedsDowntime }() {
		t.Fatalf("one voter without allow_downtime = %v", err)
	}
	req = goodApply()
	req.Source = upgradewire.SourceUpload
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeFilesMissing }() {
		t.Fatalf("upload with no files = %v", err)
	}
	out, created, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if err != nil || !created || out.State != upgradewire.StateStaging || out.Caller != "pat:op" || out.Batch != "10%" || out.NodeTimeout != "10m0s" || len(out.Nodes) != 1 {
		t.Fatalf("apply = %+v %v %v", out, created, err)
	}
	again, created, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if err != nil || created || again.ID != out.ID {
		t.Fatalf("repeat apply = %+v %v %v", again, created, err)
	}
	other := goodApply()
	other.Files["sandboxd"] = strings.Repeat("9", 64)
	if _, _, err := c.ApplyRollout(ctx, "pat:op", other); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("same version, other files = %v", err)
	}
	other = goodApply()
	other.Version = "v100.0.0"
	if _, _, err := c.ApplyRollout(ctx, "pat:op", other); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("other target while staging = %v", err)
	}
	got, err := c.GetRollout(ctx)
	if err != nil || got.ID != out.ID {
		t.Fatalf("get = %+v %v", got, err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", "dance"); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() {
		t.Fatalf("unknown command = %v", err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", RolloutFinalize); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("finalize while staging = %v", err)
	}
	stopped, err := c.RolloutCommand(ctx, "pat:op", RolloutStop)
	if err != nil || stopped.State != upgradewire.StateStopped || !strings.Contains(stopped.Error, "pat:op") {
		t.Fatalf("stop = %+v %v", stopped, err)
	}
	if again, err := c.RolloutCommand(ctx, "pat:op", RolloutStop); err != nil || again.State != upgradewire.StateStopped {
		t.Fatalf("second stop = %+v %v", again, err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", RolloutResume); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("resume a stopped rollout = %v", err)
	}
	back, err := c.RolloutCommand(ctx, "pat:op", RolloutRollback)
	if err != nil || back.State != upgradewire.StateRollingBack || back.Direction != upgradewire.DirectionRollback {
		t.Fatalf("rollback = %+v %v", back, err)
	}
	// The leader writes rollouts; a raw forward of the op is refused.
	payload, _ := encodeCommand(eventCmd(out.ID, evStop, 1))
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errRolloutOpNotForwardable) {
		t.Fatalf("forwarded rollout op = %v", err)
	}
}

func TestFinalizeCommandMovesActiveVersion(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	req := goodApply()
	req.Version = version.Version // the node already runs it: done at once
	req.AllowUnversioned = true
	req.Hold = true
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); err != nil {
		t.Fatal(err)
	}
	r, _ := c.fsm.rolloutView()
	if r.Nodes["ro-1"].State != upgradewire.NodeDone {
		t.Fatalf("node on the target = %+v", r.Nodes["ro-1"])
	}
	if res, err := c.proposeRolloutCommand(ctx, RolloutCommand{Event: evAllStaged, RolloutID: r.ID}); err != nil || res.Rollout.State != upgradewire.StateRunning {
		t.Fatalf("all staged = %+v %v", res, err)
	}
	if res, _ := c.proposeRolloutCommand(ctx, RolloutCommand{Event: evAllDone, RolloutID: r.ID}); res.Rollout.State != upgradewire.StateDone {
		t.Fatalf("all done = %+v", res)
	}
	out, err := c.RolloutCommand(ctx, "pat:op", RolloutFinalize)
	if err != nil || out.State != upgradewire.StateFinalizing || out.ActiveFSMOpsVersion != fsmOpsVersion || out.ActiveVersion != version.Version {
		t.Fatalf("finalize = %+v %v", out, err)
	}
	if again, err := c.RolloutCommand(ctx, "pat:op", RolloutFinalize); err != nil || again.State != upgradewire.StateFinalizing {
		t.Fatalf("second finalize = %+v %v", again, err)
	}
	if a, ok := c.ActiveVersion(); !ok || a.FV != fsmOpsVersion || c.ActiveFSMOpsVersion() != fsmOpsVersion {
		t.Fatalf("active = %+v %v", a, ok)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", RolloutRollback); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("rollback after finalize = %v", err)
	}
	// The finalize step runs this node's one-way migrations.
	runs := 0
	c.AttachOneWayMigrator(func(context.Context) error { runs++; return nil }, false)
	if c.SchemaFinalized() {
		t.Fatal("finished before finalize ran")
	}
	c.driver.inline = true
	c.driver.tick(ctx)
	c.driver.tick(ctx)
	if runs != 1 || !c.SchemaFinalized() {
		t.Fatalf("migrations ran %d times", runs)
	}
	if r, _ := c.fsm.rolloutView(); r.State != upgradewire.StateFinalized {
		t.Fatalf("after finalize steps: %s", r.State)
	}
}

func TestActiveVersionFirstWriteAndGate(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	// Before the first write the per-server check stands.
	if err := c.raftServersSupport(fsmOpsVersion+1, "a future feature"); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("future feature before the first write = %v", err)
	}
	if err := c.raftServersSupport(joinFSMOpsVersion, "join tokens"); err != nil {
		t.Fatalf("a feature on today = %v", err)
	}
	c.reconcileActiveVersion(ctx)
	a, ok := c.ActiveVersion()
	if !ok || a.FV != fsmOpsVersion || a.Release != version.Version {
		t.Fatalf("first write = %+v %v", a, ok)
	}
	// Nothing that was on turns off; a newer feature waits for finalize.
	for _, v := range []int{egressProfileFSMOpsVersion, apiTokenFSMOpsVersion, nodeDenyFSMOpsVersion, joinFSMOpsVersion, rolloutFSMOpsVersion} {
		if err := c.raftServersSupport(v, "f"); err != nil {
			t.Fatalf("fv %d off after the first write: %v", v, err)
		}
	}
	if err := c.raftServersSupport(fsmOpsVersion+1, "a future feature"); !errors.Is(err, ErrClusterVersion) || !strings.Contains(err.Error(), "finalize") {
		t.Fatalf("future feature = %v", err)
	}
	// A repeat writes nothing; with no rollout the advance needs a higher fv.
	c.reconcileActiveVersion(ctx)
	if b, _ := c.ActiveVersion(); b != a {
		t.Fatalf("second reconcile moved it: %+v", b)
	}
	if c.memberObsolete(fsmOpsVersion) || !c.memberObsolete(fsmOpsVersion-1) || c.membersBelowActive() != 0 {
		t.Fatal("obsolete rule")
	}
	c.refreshRolloutGauges()
	if activeFSMOpsGauge.Value() != int64(fsmOpsVersion) {
		t.Fatalf("gauge = %d", activeFSMOpsGauge.Value())
	}
	if _, err := c.TransferLeadership(ctx, "ro-1"); err != nil {
		t.Fatalf("transfer to self = %v", err)
	}
	if _, err := c.TransferLeadership(ctx, "ghost"); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() {
		t.Fatalf("transfer to a non-voter = %v", err)
	}
	if _, err := c.TransferLeadership(ctx, ""); err == nil {
		t.Fatal("a one-voter cluster handed off leadership")
	}
}

// fakeTransferRaft is raft as a leadership transfer sees it (#2542). Its
// transfer future answers err at once. From its won-th leader read on, the
// target has won: it reports winner as the leader, in term 8, and this
// server is a follower. won 0 never hands over; lost makes this server,
// once asked to transfer, a follower that knows no leader, as in an
// election with no winner yet.
type fakeTransferRaft struct {
	mu     sync.Mutex
	err    error
	winner string
	won    int
	lost   bool
	asked  bool
	reads  int
}

type transferFuture struct{ err error }

func (f transferFuture) Error() error { return f.err }

func (f *fakeTransferRaft) hasWon() bool { return f.won > 0 && f.reads >= f.won }

func (f *fakeTransferRaft) hasLost() bool { return f.lost && f.asked }

func (f *fakeTransferRaft) transfer() raft.Future {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = true
	return transferFuture{f.err}
}

func (f *fakeTransferRaft) State() raft.RaftState {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hasLost() || f.hasWon() {
		return raft.Follower
	}
	return raft.Leader
}

func (f *fakeTransferRaft) LeadershipTransfer() raft.Future { return f.transfer() }

func (f *fakeTransferRaft) LeadershipTransferToServer(raft.ServerID, raft.ServerAddress) raft.Future {
	return f.transfer()
}

func (f *fakeTransferRaft) LeaderWithID() (raft.ServerAddress, raft.ServerID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	switch {
	case f.hasWon():
		return "10.0.0.2:7000", raft.ServerID(f.winner)
	case f.hasLost():
		return "", ""
	}
	return "10.0.0.1:7000", "srv-a"
}

func (f *fakeTransferRaft) CurrentTerm() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hasWon() {
		return 8
	}
	return 7
}

// #2542: raft gives up on a transfer after one election timeout, but the
// target can still win after it. The call waits for that, up to its
// deadline, and fails only if this server still leads then. "In progress"
// (another caller's transfer still runs) waits the same way. Any other
// error answers at once, as before.
func TestTransferLeadershipWaitsPastRaftsTimeout(t *testing.T) {
	timeout := errors.New(raftTransferTimeout)
	busy := raft.ErrLeadershipTransferInProgress
	const grace = 300 * time.Millisecond
	for _, tc := range []struct {
		name       string
		raft       *fakeTransferRaft
		wantLeader string
		wantStatus int
		wantReason string
		waits      bool // until the deadline
		reads      int  // leader reads before the answer; -1 skips the check
	}{
		{name: "the transfer works", raft: &fakeTransferRaft{winner: "srv-b", won: 1}, wantLeader: "srv-b", reads: 1},
		{name: "the target wins after raft's timeout", raft: &fakeTransferRaft{err: timeout, winner: "srv-b", won: 3}, wantLeader: "srv-b", reads: 3},
		{name: "the target never wins", raft: &fakeTransferRaft{err: timeout}, wantStatus: http.StatusConflict, wantReason: raftTransferTimeout, waits: true, reads: -1},
		{name: "no leader at the deadline after raft's timeout", raft: &fakeTransferRaft{err: timeout, lost: true}, wantStatus: http.StatusServiceUnavailable, wantReason: "no new leader was elected in time", waits: true, reads: -1},
		{name: "another error answers at once", raft: &fakeTransferRaft{err: errors.New("cannot find peer"), winner: "srv-b", won: 1}, wantStatus: http.StatusConflict, wantReason: "cannot find peer"},
		// Before, "in progress" answered 409 at once although the transfer
		// raft still ran then handed leadership over.
		{name: "another transfer still runs, and its target wins", raft: &fakeTransferRaft{err: busy, winner: "srv-b", won: 3}, wantLeader: "srv-b", reads: 3},
		{name: "another transfer still runs, and this server still leads at the deadline", raft: &fakeTransferRaft{err: busy}, wantStatus: http.StatusConflict, wantReason: busy.Error(), waits: true, reads: -1},
		// Raft's nil, and this server leads again at the deadline: 409, as for
		// its other answers, not "no new leader was elected".
		{name: "raft answers nil, and this server leads at the deadline", raft: &fakeTransferRaft{}, wantStatus: http.StatusConflict, wantReason: "leadership came back to this server", waits: true, reads: -1},
		{name: "raft answers nil, and no leader at the deadline", raft: &fakeTransferRaft{lost: true}, wantStatus: http.StatusServiceUnavailable, wantReason: "no new leader was elected in time", waits: true, reads: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{nodeID: "srv-a", transferRaftHook: tc.raft, transferGraceHook: grace, logger: quietLogger()}
			start := time.Now()
			out, err := c.TransferLeadership(context.Background(), "")
			took := time.Since(start)
			if tc.wantLeader != "" {
				if err != nil || out.Leader != tc.wantLeader || out.Term != 8 {
					t.Fatalf("transfer = %+v %v, want %s in term 8", out, err, tc.wantLeader)
				}
			} else {
				var re *RolloutError
				if !errors.As(err, &re) || re.Status != tc.wantStatus || re.Body.Error != "transfer_failed" || re.Body.Reason != tc.wantReason {
					t.Fatalf("transfer = %+v %v, want %d transfer_failed %q", out, err, tc.wantStatus, tc.wantReason)
				}
			}
			// The read count shows an early answer; only the wait has a
			// time bound, a lower one.
			if tc.waits && took < grace {
				t.Fatalf("answered after %s, before the %s deadline", took, grace)
			}
			tc.raft.mu.Lock()
			reads := tc.raft.reads
			tc.raft.mu.Unlock()
			if tc.reads >= 0 && reads != tc.reads {
				t.Fatalf("%d leader reads, want %d", reads, tc.reads)
			}
		})
	}
	// The caller's context still ends the wait.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := &Cluster{nodeID: "srv-a", transferRaftHook: &fakeTransferRaft{err: timeout}, transferGraceHook: time.Hour}
	if _, err := c.TransferLeadership(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled wait after raft's timeout = %v", err)
	}
}

// Raft answers a transfer nil once the old leader leaves its leader loop
// on the target's vote request, before the target has won ("lost
// leadership during transfer (expected)", raft.go leaderLoop). If the
// target's election then fails and this server wins again, the call
// waited out its deadline and answered 503 "no new leader was elected in
// time" though this server led. It answers 409: this server still leads.
//
// On real in-memory raft: the target's vote request reaches this server,
// which steps down, but its answer is lost, and the third server cannot
// win, so this server wins the next term (as in
// TestTransferWithRetryChecksRaftsNilMovedLeadership).
func TestTransferLeadershipAnswers409WhenLeadershipComesBack(t *testing.T) {
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	old := agreedWindowLeader(t, nodes)
	var target, third *windowNode
	for _, n := range nodes {
		switch {
		case n == old:
		case target == nil:
			target = n
		default:
			third = n
		}
	}
	startTerm := old.r.CurrentTerm()
	target.trans.setVotes(true, raft.ServerAddress(old.id))
	third.trans.setVotes(true, "")
	// The grace covers this server's new election many times over (150 ms
	// timers, newWindowClusterWith), so it leads again by the deadline.
	c := &Cluster{nodeID: old.id, raft: &raftNode{raft: old.r}, transferGraceHook: 5 * time.Second, logger: quietLogger()}
	out, err := c.TransferLeadership(context.Background(), target.id)
	var re *RolloutError
	if !errors.As(err, &re) || re.Status != http.StatusConflict || re.Body.Error != "transfer_failed" || re.Body.Reason != "leadership came back to this server" {
		t.Fatalf("transfer = %+v %v, want 409 transfer_failed %q", out, err, "leadership came back to this server")
	}
	if old.r.State() != raft.Leader || old.r.CurrentTerm() <= startTerm {
		t.Fatalf("%s is %s in term %d; the test wants it leading again after term %d", old.id, old.r.State(), old.r.CurrentTerm(), startTerm)
	}
}

func TestRolloutCommandsNeedTheLeader(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM()}
	if _, _, err := c.ApplyRollout(context.Background(), "x", goodApply()); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("apply on a non-leader = %v", err)
	}
	if _, err := c.RolloutCommand(context.Background(), "x", RolloutStop); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("stop on a non-leader = %v", err)
	}
	if _, err := c.TransferLeadership(context.Background(), ""); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("transfer on a non-leader = %v", err)
	}
	// A nil cluster runs no raft, so it has no leadership to hand over.
	if _, err := (*Cluster)(nil).TransferLeadership(context.Background(), "b"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("transfer on a nil cluster = %v", err)
	}
	if (&RolloutError{Body: upgradewire.ErrorResponse{Error: "e"}}).Error() != "e" {
		t.Fatal("error text")
	}
	if !sameFiles(map[string]string{"a": "1"}, map[string]string{"a": "1"}) || sameFiles(map[string]string{"a": "1"}, map[string]string{"a": "2"}) {
		t.Fatal("sameFiles")
	}
}

func TestCheckSkew(t *testing.T) {
	c := &Cluster{}
	r := &RolloutRecord{TargetVersion: "v0.6.12", Nodes: map[string]*RolloutNodeRecord{"a": {NodeID: "a", Version: "v0.6.11"}}}
	if err := c.checkSkew(r); err != nil {
		t.Fatalf("upgrade = %v", err)
	}
	r.Nodes["b"] = &RolloutNodeRecord{NodeID: "b", Version: "v0.7.0"}
	if err := c.checkSkew(r); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeSkew }() {
		t.Fatalf("downgrade = %v", err)
	}
	r.AllowUnversioned = true
	if err := c.checkSkew(r); err != nil {
		t.Fatalf("unversioned = %v", err)
	}
}

// The skew the servers support, held by the leader at apply
// (checkScopeVersions): servers-only goes as far past the data plane as
// the target's upgrade_from_min lets it, the request's copy and
// release.json's (two releases ahead, both a minor bump, is a pinned data
// plane), the data plane never passes the servers,
// and a rollout of every node waits while a scoped rollout left the
// servers ahead (its rollback would take them below a release they
// finalized).
func TestCheckScopeVersions(t *testing.T) {
	members := func(server, data string) []rolloutMember {
		return []rolloutMember{
			{Member: Member{NodeID: "srv-a", Version: server}, tier: rolloutTierServer},
			{Member: Member{NodeID: "srv-b"}, tier: rolloutTierServer}, // no version yet: passed over
			{Member: Member{NodeID: "ing-1", Version: data}, tier: rolloutTierIngress},
			{Member: Member{NodeID: "wkr-1", Version: data}, tier: rolloutTierWorker},
			{Member: Member{NodeID: "wkr-2", Version: "dev"}, tier: rolloutTierWorker}, // not a release tag
		}
	}
	scoped := &RolloutRecord{Scope: upgradewire.ScopeServers}
	whole := &RolloutRecord{}
	for _, tc := range []struct {
		name, scope, target, server, data string
		prev                              *RolloutRecord
		meta                              *release.Metadata
		floor                             string // the request's upgrade_from_min
		unversioned                       bool
		wantCode, wantNode, wantFrom      string
	}{
		// The request's floor, all an images rollout has (no release.json
		// at the leader): the same refusal as release.json's, and when
		// both are there the higher one holds.
		{name: "servers, the request's floor: data plane at it", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.5", floor: "v0.7.5"},
		{name: "servers, data plane below the request's floor", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.4", floor: "v0.7.5",
			wantCode: upgradewire.ErrCodeSkew, wantNode: "ing-1", wantFrom: "v0.7.5"},
		{name: "servers, release.json's floor above the request's", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.4", floor: "v0.7.3",
			meta: &release.Metadata{Version: "v0.8.0", UpgradeFromMin: "v0.7.5"}, wantCode: upgradewire.ErrCodeSkew, wantNode: "ing-1", wantFrom: "v0.7.5"},
		{name: "servers, the request's floor above release.json's", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.4", floor: "v0.7.5",
			meta: &release.Metadata{Version: "v0.8.0", UpgradeFromMin: "v0.7.3"}, wantCode: upgradewire.ErrCodeSkew, wantNode: "ing-1", wantFrom: "v0.7.5"},
		{name: "servers, no data-plane node runs a release tag", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "dev", floor: "v0.7.5"},
		{name: "servers one minor ahead", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.13"},
		{name: "servers a patch ahead in the same minor", scope: upgradewire.ScopeServers, target: "v0.8.3", server: "v0.8.1", data: "v0.8.0"},
		{name: "servers a patch past one minor", scope: upgradewire.ScopeServers, target: "v0.8.3", server: "v0.8.0", data: "v0.7.2"},
		{name: "servers two releases ahead, both a minor bump", scope: upgradewire.ScopeServers, target: "v0.9.0", server: "v0.8.0", data: "v0.7.13"},
		{name: "servers two releases ahead, the target lists the data plane", scope: upgradewire.ScopeServers, target: "v0.9.0", server: "v0.8.0", data: "v0.7.13",
			meta: &release.Metadata{Version: "v0.9.0", UpgradeFromMin: "v0.7.13"}},
		{name: "servers a major ahead, no release.json", scope: upgradewire.ScopeServers, target: "v1.0.0", server: "v0.9.0", data: "v0.9.0"},
		{name: "servers a major ahead, past the target's upgrade_from_min", scope: upgradewire.ScopeServers, target: "v1.0.0", server: "v0.9.0", data: "v0.9.0",
			meta: &release.Metadata{Version: "v1.0.0", UpgradeFromMin: "v0.9.5"}, wantCode: upgradewire.ErrCodeSkew, wantNode: "ing-1"},
		// The target's release.json: the data plane must be a release it
		// runs beside, as each rollout node must be (checkSkew).
		{name: "servers, data plane from upgrade_from_min on", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.5",
			meta: &release.Metadata{Version: "v0.8.0", UpgradeFromMin: "v0.7.5"}},
		{name: "servers, data plane below upgrade_from_min", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.13", data: "v0.7.4",
			meta: &release.Metadata{Version: "v0.8.0", UpgradeFromMin: "v0.7.5"}, wantCode: upgradewire.ErrCodeSkew, wantNode: "ing-1"},
		{name: "data plane, upgrade_from_min is checkSkew's", scope: upgradewire.ScopeDataPlane, target: "v0.8.0", server: "v0.8.0", data: "v0.7.4",
			meta: &release.Metadata{Version: "v0.8.0", UpgradeFromMin: "v0.7.5"}},
		{name: "servers behind a newer data plane", scope: upgradewire.ScopeServers, target: "v0.8.0", server: "v0.7.0", data: "v1.2.0"},
		{name: "a dev build is not ordered", scope: upgradewire.ScopeServers, target: "v0.9.0", server: "v0.8.0", data: "v0.7.0", unversioned: true},
		{name: "data plane up to the servers", scope: upgradewire.ScopeDataPlane, target: "v0.8.0", server: "v0.8.0", data: "v0.7.13"},
		{name: "data plane past the servers", scope: upgradewire.ScopeDataPlane, target: "v0.8.1", server: "v0.8.0", data: "v0.7.13",
			wantCode: upgradewire.ErrCodeSkew, wantNode: "srv-a"},
		{name: "every node, servers ahead after a scoped rollout", target: "v0.8.1", server: "v0.8.0", data: "v0.7.13", prev: scoped,
			wantCode: upgradewire.ErrCodeRolloutConflict, wantNode: "ing-1"},
		{name: "every node after a scoped rollout, both halves level", target: "v0.8.1", server: "v0.8.0", data: "v0.8.0", prev: scoped},
		{name: "every node, servers ahead after a whole rollout", target: "v0.8.1", server: "v0.8.0", data: "v0.7.13", prev: whole},
		{name: "every node, no rollout before", target: "v0.8.1", server: "v0.8.0", data: "v0.7.13"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &RolloutRecord{TargetVersion: tc.target, Scope: tc.scope, AllowUnversioned: tc.unversioned}
			err := checkScopeVersions(spec, members(tc.server, tc.data), tc.prev, tc.meta, tc.floor)
			_, code := rolloutErrCode(err)
			if code != tc.wantCode {
				t.Fatalf("code %q (%v), want %q", code, err, tc.wantCode)
			}
			var re *RolloutError
			if tc.wantNode != "" && (!errors.As(err, &re) || !reflect.DeepEqual(re.Body.Nodes, []string{tc.wantNode}) || re.Body.Hint == "") {
				t.Fatalf("refusal %+v, want node %s and a hint", err, tc.wantNode)
			}
			if tc.wantFrom != "" && (!strings.Contains(re.Body.Reason, "from "+tc.wantFrom+" on") || re.Body.Hint != "move the data plane first (a rollout with scope data-plane)") {
				t.Fatalf("refusal %q / %q, want the floor %s and the data-plane hint", re.Body.Reason, re.Body.Hint, tc.wantFrom)
			}
		})
	}
	if err := checkScopeVersions(&RolloutRecord{TargetVersion: "latest", Scope: upgradewire.ScopeServers}, members("v0.8.0", "v0.1.0"), nil, nil, "v0.7.0"); err != nil {
		t.Fatalf("a target that is not a release tag = %v", err)
	}
}

// finalizeActive is the version floor on the leader: a servers-only
// finalize commits no active version; any other commits finalizeTarget's.
func TestFinalizeActive(t *testing.T) {
	calls := 0
	target := func(r *RolloutRecord) (ActiveVersion, error) {
		calls++
		if r.TargetVersion == "bad" {
			return ActiveVersion{}, errors.New("a node is down")
		}
		return ActiveVersion{FV: 40, Release: r.TargetVersion}, nil
	}
	for _, scope := range []string{upgradewire.ScopeAll, upgradewire.ScopeDataPlane} {
		if a, err := finalizeActive(&RolloutRecord{TargetVersion: "v2", Scope: scope}, target); err != nil || a == nil || a.FV != 40 {
			t.Fatalf("scope %q: %+v %v", scope, a, err)
		}
	}
	if a, err := finalizeActive(&RolloutRecord{TargetVersion: "v2", Scope: upgradewire.ScopeServers}, target); err != nil || a != nil || calls != 2 {
		t.Fatalf("servers-only finalize = %+v %v after %d reads", a, err, calls)
	}
	if _, err := finalizeActive(&RolloutRecord{TargetVersion: "bad"}, target); err == nil {
		t.Fatal("finalizeTarget's error was dropped")
	}
}

// A data-plane finalize never commits a version past a Raft server: the
// servers are not in its rollout, and a server below the active version
// is taken out of Raft. A server gossip has no version for holds it.
func TestFinalizeTargetOfTheDataPlaneCountsTheServers(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	seedGossipView(t, c, []Member{c.gossip.selfMember(), {NodeID: "wkr-1", Role: "worker", Alive: true, FSMOpsVersion: fsmOpsVersion + 2}})
	r := &RolloutRecord{TargetVersion: "v2", Scope: upgradewire.ScopeDataPlane, Nodes: map[string]*RolloutNodeRecord{"wkr-1": {NodeID: "wkr-1"}}}
	a, err := c.finalizeTarget(r)
	if err != nil || a.FV != fsmOpsVersion || a.Release != "v2" {
		t.Fatalf("data-plane finalize = %+v %v, want the servers' %d", a, err, fsmOpsVersion)
	}
	r.Scope = upgradewire.ScopeAll
	if a, err := c.finalizeTarget(r); err != nil || a.FV != fsmOpsVersion+2 {
		t.Fatalf("a rollout of every node counts its own nodes = %+v %v", a, err)
	}
	addRaftServer(t, c, "srv-quiet")
	r.Scope = upgradewire.ScopeDataPlane
	if _, err := c.finalizeTarget(r); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() || !strings.Contains(err.Error(), "srv-quiet") {
		t.Fatalf("a server with no version = %v", err)
	}
}

// Aerol's operator reads upgradewire's copy of the scope version before a
// servers-only apply, since a leader from before scopes moves every node
// instead. A renumbered gate must move both.
func TestScopeVersionMatchesTheWire(t *testing.T) {
	if got, want := upgradewire.ScopeFSMOpsVersion, rolloutScopeFSMOpsVersion; got != want {
		t.Fatalf("upgradewire.ScopeFSMOpsVersion = %d, rolloutScopeFSMOpsVersion = %d", got, want)
	}
}

// Scoped rollouts on a real one-node cluster: refused until the active
// cluster version has scopes (one full wave first), then a servers-only
// rollout takes the server alone and its finalize leaves the active
// version as it was; a data-plane rollout with no data plane is refused.
func TestApplyScopedRolloutOnOneNodeCluster(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	req := goodApply()
	req.Scope = "workers"
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() {
		t.Fatalf("an unknown scope = %v", err)
	}
	// A servers-only apply carries the target's floor (checkApplyFloor).
	req.Scope, req.UpgradeFromMin = upgradewire.ScopeServers, "v98.0.0"
	setActive(t, c, 1, rolloutScopeFSMOpsVersion-1, 0, "")
	_, _, err := c.ApplyRollout(ctx, "pat:op", req)
	if _, code := rolloutErrCode(err); code != upgradewire.ErrCodeClusterVersion || !strings.Contains(err.Error(), "active cluster version") {
		t.Fatalf("a scope below the version = %v", err)
	}
	var re *RolloutError
	if !errors.As(err, &re) || !strings.Contains(re.Body.Hint, "no scope") {
		t.Fatalf("hint = %+v", re)
	}
	setActive(t, c, 2, rolloutScopeFSMOpsVersion, rolloutScopeFSMOpsVersion-1, "")
	// From a caller that never learned the floor: refused, nothing staged.
	noFloor := req
	noFloor.UpgradeFromMin = ""
	if _, _, err := c.ApplyRollout(ctx, "pat:op", noFloor); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() || !strings.Contains(err.Error(), "needs upgrade_from_min") {
		t.Fatalf("a servers-only apply without its floor = %v", err)
	}
	if r, _ := c.fsm.rolloutView(); r != nil {
		t.Fatalf("a refused apply wrote a rollout: %+v", r)
	}
	req.Scope, req.UpgradeFromMin = upgradewire.ScopeDataPlane, ""
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() || !strings.Contains(err.Error(), "data-plane") {
		t.Fatalf("a data-plane rollout with no data plane = %v", err)
	}
	req.Scope, req.UpgradeFromMin = upgradewire.ScopeServers, "v98.0.0"
	req.Version, req.AllowUnversioned, req.Hold = version.Version, true, true
	out, created, err := c.ApplyRollout(ctx, "pat:op", req)
	if err != nil || !created || out.Scope != upgradewire.ScopeServers || len(out.Nodes) != 1 || out.Nodes[0].NodeID != "ro-1" {
		t.Fatalf("servers-only apply = %+v %v %v", out, created, err)
	}
	// The same apply for every node is a rollout of another scope in
	// flight.
	req.Scope, req.UpgradeFromMin = upgradewire.ScopeAll, ""
	if _, _, err := c.ApplyRollout(ctx, "pat:op", req); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() || !strings.Contains(err.Error(), "servers-only") {
		t.Fatalf("an apply of every node during it = %v", err)
	}
	r, _ := c.fsm.rolloutView()
	for _, ev := range []string{evAllStaged, evAllDone} {
		if _, err := c.proposeRolloutCommand(ctx, RolloutCommand{Event: ev, RolloutID: r.ID}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := c.ActiveVersion()
	fin, err := c.RolloutCommand(ctx, "pat:op", RolloutFinalize)
	if err != nil || fin.State != upgradewire.StateFinalizing {
		t.Fatalf("finalize = %+v %v", fin, err)
	}
	// It marks the version as held for the data plane, and moves nothing.
	after, _ := c.ActiveVersion()
	if !after.Scoped || before.Scoped {
		t.Fatalf("a servers-only finalize: active %+v, was %+v; want it marked scoped", after, before)
	}
	if after.Scoped = false; after != before || after.RolloutID != "" {
		t.Fatalf("a servers-only finalize moved the active version: %+v, was %+v", after, before)
	}
	if entry := lastRolloutEntry(t, c, evFinalize); entry.Active != nil {
		t.Fatalf("finalize entry = %+v, want no active version", entry)
	}
}

// #2065: on a cell that takes links, the data plane is in the member list
// only once a gateway reports it. A server that just started has heard no
// gateway, so a servers-only apply would skip its upgrade_from_min check
// (no data-plane node to hold to it) and a data-plane apply would find no
// node. Both wait for the first report with a 503, and so does a rollout
// of every node after a scoped one, whose check that the servers are not
// ahead of the data plane needs a data-plane node too. A first rollout of
// every node does not wait. The check then reads the gateway's report
// itself, before that report reaches the member list, and holds the
// servers-only apply to the data plane's build. A retry of a rollout
// already made is answered while the server is unheard, as before.
func TestApplyWaitsForTheFirstGatewayReport(t *testing.T) {
	c, _ := activeVersionClusterWith(t, func(cfg *config.Config) { cfg.ClusterLinkListenAddr = "127.0.0.1:0" })
	setActive(t, c, 1, rolloutScopeFSMOpsVersion, 0, "")
	seedGossipView(t, c, []Member{c.gossip.selfMember()})
	ctx := context.Background()
	servers := goodApply()
	servers.Scope, servers.UpgradeFromMin = upgradewire.ScopeServers, "v98.0.0"
	dataPlane := goodApply()
	dataPlane.Scope = upgradewire.ScopeDataPlane
	for _, req := range []upgradewire.ApplyRequest{servers, dataPlane} {
		_, _, err := c.ApplyRollout(ctx, "pat:op", req)
		var re *RolloutError
		if !errors.As(err, &re) || re.Status != http.StatusServiceUnavailable || re.Body.Error != "retry" || !strings.Contains(re.Body.Hint, "gateways report every") {
			t.Fatalf("a %s apply before the first gateway report = %v, want a 503 to retry", scopeName(req.Scope), err)
		}
	}
	if r, _ := c.fsm.rolloutView(); r != nil {
		t.Fatalf("a held apply wrote a rollout: %+v", r)
	}
	// A rollout of every node with no scoped one before it is not held:
	// it goes on to the file check.
	all := goodApply()
	delete(all.Files, "toolboxd")
	if _, _, err := c.ApplyRollout(ctx, "pat:op", all); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() || !strings.Contains(err.Error(), "toolboxd") {
		t.Fatalf("a whole-cluster apply before the first report = %v, want the file check's 400", err)
	}
	// After a servers-only rollout it is held: with no data-plane node in
	// view it would move the servers only, and skip the check that they
	// are not ahead of the data plane.
	c.fsm.mu.Lock()
	c.fsm.rollout = &RolloutRecord{ID: "r-servers", TargetVersion: "v98.0.0", State: upgradewire.StateFinalized, Scope: upgradewire.ScopeServers}
	c.fsm.mu.Unlock()
	_, _, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if s, code := rolloutErrCode(err); s != http.StatusServiceUnavailable || code != "retry" || !strings.Contains(err.Error(), "r-servers") {
		t.Fatalf("a whole-cluster apply after a servers-only rollout, before the first report = %v, want a 503 to retry", err)
	}
	if r, _ := c.fsm.rolloutView(); r == nil || r.ID != "r-servers" {
		t.Fatalf("a held apply replaced the rollout: %+v", r)
	}
	c.fsm.mu.Lock()
	c.fsm.rollout = nil
	c.fsm.mu.Unlock()
	// A gateway reports its worker on v0.97.0, below the floor, straight
	// into the witness: the member list has not caught up.
	worker := func(v string) LinkReport {
		return LinkReport{Members: []LinkMember{{NodeID: "wkr-remote", Role: config.NodeRoleWorker, FSMOpsVersion: fsmOpsVersion, Version: v, Arch: "amd64"}}}
	}
	c.link.witness.record("gw-1", worker("v97.0.0"))
	if _, ok := c.gossip.lookupMember("wkr-remote"); ok {
		t.Fatal("the member list already holds the worker; this case needs it not to")
	}
	_, _, err = c.ApplyRollout(ctx, "pat:op", servers)
	var re *RolloutError
	if !errors.As(err, &re) || re.Body.Error != upgradewire.ErrCodeSkew || !reflect.DeepEqual(re.Body.Nodes, []string{"wkr-remote"}) {
		t.Fatalf("a servers-only apply past the reported data plane = %v, want version_skew on wkr-remote", err)
	}
	// The data plane moved to the floor: the same apply starts, and takes
	// the server alone.
	c.recordLinkReport("gw-1", worker("v98.0.0"))
	out, created, err := c.ApplyRollout(ctx, "pat:op", servers)
	if err != nil || !created || len(out.Nodes) != 1 || out.Nodes[0].NodeID != c.nodeID {
		t.Fatalf("servers-only apply after the report = %+v %v %v", out, created, err)
	}
	// As after a restart: no report yet. The retry of the rollout made
	// above builds nothing, so it is answered.
	c.link.witness.mu.Lock()
	c.link.witness.last = time.Time{}
	c.link.witness.mu.Unlock()
	again, created, err := c.ApplyRollout(ctx, "pat:op", servers)
	if err != nil || created || again.ID != out.ID {
		t.Fatalf("a retry while unheard = %+v %v %v, want rollout %s", again, created, err, out.ID)
	}
}

// The wait itself: only a scoped apply, only on a cell with a link, only
// before the first report.
func TestApplyWaitsForTheDataPlane(t *testing.T) {
	heard := newLinkWitness()
	heard.record("gw-1", LinkReport{})
	unheard := func() *orchestratorLink { return &orchestratorLink{witness: newLinkWitness()} }
	scoped := &RolloutRecord{ID: "r-servers", Scope: upgradewire.ScopeServers}
	for _, tc := range []struct {
		name  string
		link  *orchestratorLink
		scope string
		prev  *RolloutRecord
		held  bool
	}{
		{name: "no link, servers-only", scope: upgradewire.ScopeServers},
		{name: "no link, data plane", scope: upgradewire.ScopeDataPlane},
		{name: "no link, every node after a scoped rollout", scope: upgradewire.ScopeAll, prev: scoped},
		{name: "unheard, every node, first rollout", link: unheard(), scope: upgradewire.ScopeAll},
		{name: "unheard, every node after every node", link: unheard(), scope: upgradewire.ScopeAll, prev: &RolloutRecord{ID: "r-all"}},
		{name: "unheard, every node after servers-only", link: unheard(), scope: upgradewire.ScopeAll, prev: scoped, held: true},
		{name: "unheard, every node after data plane", link: unheard(), scope: upgradewire.ScopeAll, prev: &RolloutRecord{ID: "r-data", Scope: upgradewire.ScopeDataPlane}, held: true},
		{name: "unheard, servers-only", link: unheard(), scope: upgradewire.ScopeServers, held: true},
		{name: "unheard, data plane", link: unheard(), scope: upgradewire.ScopeDataPlane, held: true},
		// Any report counts, even one that names no node: the cell's
		// data plane may have no node yet.
		{name: "heard, servers-only", link: &orchestratorLink{witness: heard}, scope: upgradewire.ScopeServers},
		{name: "heard, data plane", link: &orchestratorLink{witness: heard}, scope: upgradewire.ScopeDataPlane},
		{name: "heard, every node after servers-only", link: &orchestratorLink{witness: heard}, scope: upgradewire.ScopeAll, prev: scoped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Cluster{link: tc.link}).applyWaitsForTheDataPlane(tc.scope, tc.prev)
			if status, _ := rolloutErrCode(err); (status == http.StatusServiceUnavailable) != tc.held || (err != nil) != tc.held {
				t.Fatalf("err = %v, want held %v", err, tc.held)
			}
		})
	}
}

// With the target's release.json in the leader's store (an upload), the
// leader refuses a node below its upgrade_from_min. A release.json it
// can't find or read is no reason to refuse: it checks the downgrade only.
func TestCheckSkewReadsTheTargetReleaseJSON(t *testing.T) {
	p := nodeupgrade.Paths{StateDir: filepath.Join(t.TempDir(), "upgrade")}
	c := &Cluster{upgrade: &upgradeNode{paths: func() (nodeupgrade.Paths, error) { return p, nil }}}
	store := nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(p.StateDir)}
	put := func(b []byte) string {
		t.Helper()
		if _, _, err := store.Put(sumOf(b), bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
		return sumOf(b)
	}
	meta, err := release.Marshal(release.Metadata{
		Version: "v0.7.0", UpgradeFromMin: "v0.6.12", OneWayMigrations: []int{},
		HostSetupSHA256: strings.Repeat("a", 64), EgressGatewayProtocol: []int{1}, FSMOpsVersion: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := func(releaseJSON, nodeVersion string) *RolloutRecord {
		return &RolloutRecord{TargetVersion: "v0.7.0", Files: map[string]string{release.FileName: releaseJSON},
			Nodes: map[string]*RolloutNodeRecord{"a": {NodeID: "a", Version: nodeVersion}}}
	}
	good := put(meta)
	if err := c.checkSkew(record(good, "v0.6.11")); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeSkew }() ||
		!strings.Contains(err.Error(), "v0.6.12") {
		t.Fatalf("a node below upgrade_from_min = %v", err)
	}
	if err := c.checkSkew(record(good, "v0.6.12")); err != nil {
		t.Fatalf("a node at upgrade_from_min = %v", err)
	}
	for name, tc := range map[string]struct {
		c   *Cluster
		sum string
	}{
		"no store paths":      {&Cluster{upgrade: &upgradeNode{paths: func() (nodeupgrade.Paths, error) { return p, errors.New("no env file (fake)") }}}, good},
		"no upgrade node":     {&Cluster{}, good},
		"not a hash":          {c, "not-a-hash"},
		"not in the store":    {c, strings.Repeat("e", 64)},
		"not a release.json":  {c, put([]byte("not json"))},
		"no release.json yet": {c, ""},
	} {
		if err := tc.c.checkSkew(record(tc.sum, "v0.6.11")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Issue #1795, the leader's half: the same apply after a rollback failed
// writes Forward only once the active cluster version carries it. Before
// that it answers what still works and writes nothing, since an entry
// without Forward would restage a rollback that stages nothing; a stopped
// upgrade still restages there, as it did.
func TestApplyRolloutAfterFailedRollback(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	out, _, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.writeActiveVersion(ctx, ActiveVersionCommand{FV: rolloutForwardFSMOpsVersion - 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RolloutCommand(ctx, "pat:op", RolloutStop); err != nil {
		t.Fatal(err)
	}
	if got, _, err := c.ApplyRollout(ctx, "pat:op", goodApply()); err != nil || got.State != upgradewire.StateStaging || got.Direction != upgradewire.DirectionUpgrade {
		t.Fatalf("apply after a stop, below the cluster version = %+v %v", got, err)
	}
	// A server on the previous build would drop Forward, so no entry
	// carries it below the version.
	if lastApplyEntry(t, c).Forward {
		t.Fatal("an apply below the cluster version carries Forward")
	}
	for _, cmd := range []string{RolloutStop, RolloutRollback} {
		if _, err := c.RolloutCommand(ctx, "pat:op", cmd); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if _, err := c.proposeRolloutNode(ctx, RolloutNodeUpdate{RolloutID: out.ID, NodeID: "ro-1", State: upgradewire.NodeFailed, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	if res, err := c.proposeRolloutCommand(ctx, RolloutCommand{Event: evNodeFailed, RolloutID: out.ID}); err != nil ||
		res.Rollout.State != upgradewire.StateFailed || res.Rollout.Direction != upgradewire.DirectionRollback {
		t.Fatalf("failed rollback = %+v %v", res, err)
	}
	failed, _ := c.fsm.rolloutView()

	_, _, err = c.ApplyRollout(ctx, "pat:op", goodApply())
	var re *RolloutError
	if !errors.As(err, &re) || re.Status != http.StatusConflict || re.Body.Error != "cluster_version" || !strings.Contains(re.Body.Hint, "aerolvm upgrade rollback") {
		t.Fatalf("apply below the cluster version = %v", err)
	}
	if r, _ := c.fsm.rolloutView(); !reflect.DeepEqual(r, failed) {
		t.Fatalf("a refused apply wrote: %+v", r)
	}

	if _, err := c.writeActiveVersion(ctx, ActiveVersionCommand{FV: rolloutForwardFSMOpsVersion, ExpectFV: rolloutForwardFSMOpsVersion - 1}); err != nil {
		t.Fatal(err)
	}
	got, created, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if err != nil || created || got.ID != out.ID || got.State != upgradewire.StateStaging || got.Direction != upgradewire.DirectionUpgrade ||
		len(got.Nodes) != 1 || got.Nodes[0].State != upgradewire.NodePending {
		t.Fatalf("apply after the rollback failed = %+v %v %v", got, created, err)
	}
	if !lastApplyEntry(t, c).Forward {
		t.Fatal("the apply that went forward carries no Forward")
	}
	// A retry (the answer was lost) is the same rollout.
	if again, _, err := c.ApplyRollout(ctx, "pat:op", goodApply()); err != nil || again.ID != out.ID || again.State != upgradewire.StateStaging || again.Direction != upgradewire.DirectionUpgrade {
		t.Fatalf("repeat = %+v %v", again, err)
	}
}

// Issue #1795 (final comment, item 2), on a real Raft node. The live
// host marks the rollout's own cordon writes, so from cluster version 29
// the FSM refuses the rollout's uncordon of a node the operator cordoned,
// and takes the operator's own uncordon.
func TestClusterRolloutHostKeepsOperatorCordon(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := c.writeActiveVersion(ctx, ActiveVersionCommand{FV: rolloutCordonFSMOpsVersion}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ApplyRollout(ctx, "pat:op", goodApply()); err != nil {
		t.Fatal(err)
	}
	h := clusterRolloutHost{c: c}
	if err := h.setDrain(ctx, "", true); err == nil {
		t.Fatal("a drain write with no node")
	}
	if err := c.SetNodeDrainState(ctx, "ro-1", true); err != nil { // aerolvm cordon ro-1
		t.Fatal(err)
	}
	if err := h.setDrain(ctx, "ro-1", false); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.fsm.rolloutView(); !c.fsm.isNodeDrained("ro-1") || !r.Nodes["ro-1"].WasCordoned || !lastDrainEntry(t, c).RolloutDrain {
		t.Fatalf("the rollout's uncordon took off the operator's cordon: cordoned %v, %+v", c.fsm.isNodeDrained("ro-1"), r.Nodes["ro-1"])
	}
	if err := c.SetNodeDrainState(ctx, "ro-1", false); err != nil { // aerolvm uncordon ro-1
		t.Fatal(err)
	}
	if err := h.setDrain(ctx, "ro-1", true); err != nil {
		t.Fatal(err)
	}
	if err := h.setDrain(ctx, "ro-1", false); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.fsm.rolloutView(); c.fsm.isNodeDrained("ro-1") || r.Nodes["ro-1"].WasCordoned {
		t.Fatalf("the rollout's own cordon stayed: cordoned %v, %+v", c.fsm.isNodeDrained("ro-1"), r.Nodes["ro-1"])
	}
}

// lastDrainEntry is the newest cordon write in c's Raft log.
func lastDrainEntry(t *testing.T, c *Cluster) command {
	t.Helper()
	for i := c.raft.raft.LastIndex(); i > 0; i-- {
		var l raft.Log
		if err := c.raft.logStore.GetLog(i, &l); err != nil {
			t.Fatalf("read log %d: %v", i, err)
		}
		if cmd, err := decodeCommand(l.Data); l.Type == raft.LogCommand && err == nil && cmd.Op == opSetNodeDrainState {
			return cmd
		}
	}
	t.Fatal("no cordon write in the log")
	return command{}
}

// lastApplyEntry is the newest rollout apply entry in c's Raft log: what
// the leader wrote, as every replica reads it.
func lastApplyEntry(t *testing.T, c *Cluster) RolloutCommand {
	t.Helper()
	return lastRolloutEntry(t, c, evApply)
}

// lastRolloutEntry is the newest rollout entry for event in c's Raft log.
func lastRolloutEntry(t *testing.T, c *Cluster, event string) RolloutCommand {
	t.Helper()
	for i := c.raft.raft.LastIndex(); i > 0; i-- {
		var l raft.Log
		if err := c.raft.logStore.GetLog(i, &l); err != nil {
			t.Fatalf("read log %d: %v", i, err)
		}
		if l.Type != raft.LogCommand {
			continue
		}
		if cmd, err := decodeCommand(l.Data); err == nil && cmd.Op == opRolloutCommand && cmd.RolloutCmd != nil && cmd.RolloutCmd.Event == event {
			return *cmd.RolloutCmd
		}
	}
	t.Fatalf("no %s entry in the log", event)
	return RolloutCommand{}
}
