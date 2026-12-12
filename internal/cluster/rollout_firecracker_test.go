package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// Regression tests for the KVM backend's files in a cluster rollout
// (CLAUDE.md rule 6): the leader takes them in their own apply field and
// keeps them in the record's one Files map, so the FSM is unchanged; each
// step sends them in fields of their own, so a node on an older release
// ignores them and does today's step; a node installs them only when it
// runs Firecracker on KVM; and a rollback never spreads one node's own
// build.

// fcFiles are the four Firecracker files for each arch, with made-up
// hashes.
func fcFiles(arches ...string) map[string]string {
	out := map[string]string{}
	for i, arch := range arches {
		for j, name := range []string{"firecracker", "jailer", "firecracker-kernel", "firecracker-kernel"} {
			n := name + "_linux_" + arch
			if j == 3 {
				n += ".config"
			}
			out[n] = strings.Repeat(string("0123456789abcdef"[(i*4+j)%16]), 64)
		}
	}
	return out
}

func TestValidateApplyFirecrackerFiles(t *testing.T) {
	c := &Cluster{}
	fc := fcFiles("amd64", "arm64")
	req := goodApply()
	req.FirecrackerFiles = fc
	spec, err := c.validateApply(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Files) != len(req.Files)+len(fc) || spec.Files["firecracker-kernel_linux_arm64.config"] != fc["firecracker-kernel_linux_arm64.config"] {
		t.Fatalf("record files = %v", spec.Files)
	}
	// The record keeps them in Files, where nodeFiles (an older leader's
	// rule too) passes them over.
	for name := range nodeFiles(spec.Files, "amd64") {
		if _, ok := fc[name]; ok {
			t.Fatalf("nodeFiles sends %s in Files", name)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(r *upgradewire.ApplyRequest)
		want string
	}{
		{"in files, as an older CLI never sends them", func(r *upgradewire.ApplyRequest) {
			r.Files["firecracker_linux_amd64"] = strings.Repeat("c", 64)
		}, "is not a release file"},
		{"half a pair", func(r *upgradewire.ApplyRequest) {
			r.FirecrackerFiles = map[string]string{"firecracker_linux_amd64": strings.Repeat("c", 64)}
		}, "the two go together"},
		{"another file", func(r *upgradewire.ApplyRequest) {
			r.FirecrackerFiles = map[string]string{"caddy_linux_amd64": strings.Repeat("c", 64)}
		}, "is not a Firecracker file"},
		{"a bad hash", func(r *upgradewire.ApplyRequest) {
			r.FirecrackerFiles = fcFiles("amd64")
			r.FirecrackerFiles["jailer_linux_amd64"] = "nope"
		}, "64 lower-case hex"},
		{"an images rollout", func(r *upgradewire.ApplyRequest) {
			r.Source, r.Files, r.FirecrackerFiles = upgradewire.SourceImages, nil, fcFiles("amd64")
		}, "SB_UPGRADE_DRIVER=operator"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := goodApply()
			tc.edit(&r)
			_, err := c.validateApply(r)
			if status, code := rolloutErrCode(err); status != 400 || code != "bad_request" || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateApply = %v, want 400 with %q", err, tc.want)
			}
		})
	}
	c.cfg.UpgradeDriver = config.UpgradeDriverOperator
	r := goodApply()
	r.Source, r.Files, r.FirecrackerFiles = upgradewire.SourceImages, nil, fcFiles("amd64")
	if _, err := c.validateApply(r); err == nil || !strings.Contains(err.Error(), "takes no files") {
		t.Fatalf("an images rollout with Firecracker files = %v", err)
	}
}

func TestSplitFirecrackerFiles(t *testing.T) {
	files := fcFiles("amd64", "arm64")
	files["sandboxd_linux_amd64"] = strings.Repeat("1", 64)
	files[release.FileName] = strings.Repeat("2", 64)
	rest, fc := splitFirecracker(files)
	if len(rest) != 2 || len(fc) != 8 || rest[release.FileName] == "" {
		t.Fatalf("rest %v, fc %v", rest, fc)
	}
	if got := nodeFirecrackerFiles(files, "arm64"); len(got) != 4 || got["jailer_linux_arm64"] == "" {
		t.Fatalf("arm64 = %v", got)
	}
	if nodeFirecrackerFiles(files, "riscv64") != nil || nodeFirecrackerFiles(rest, "amd64") != nil {
		t.Fatal("a CPU type without them got some")
	}
	if a, b := splitFirecracker(nil); a != nil || b != nil {
		t.Fatal("split of nothing")
	}
}

// recordingNodes keeps every step call. With installed set, each node
// reports it at staging in place of fakeNodes' own.
type recordingNodes struct {
	*fakeNodes
	mu        sync.Mutex
	reqs      map[string][]UpgradeStepRequest
	installed map[string]string
}

func (r *recordingNodes) Step(ctx context.Context, m Member, req UpgradeStepRequest) (UpgradeStepResponse, error) {
	r.mu.Lock()
	r.reqs[m.NodeID+"/"+req.Step] = append(r.reqs[m.NodeID+"/"+req.Step], req)
	installed := r.installed
	r.mu.Unlock()
	resp, err := r.fakeNodes.Step(ctx, m, req)
	if installed != nil && req.Step == UpgradeStepStage {
		resp.Installed = cloneStringMap(installed)
	}
	return resp, err
}

// oldStepRequest is UpgradeStepRequest as a release from before the
// Firecracker files decodes it.
type oldStepRequest struct {
	RolloutID  string            `json:"rollout_id"`
	Step       string            `json:"step"`
	Files      map[string]string `json:"files,omitempty"`
	CacheFiles map[string]string `json:"cache_files,omitempty"`
}

// The leader sends the Firecracker files only in their own fields: each
// node its CPU type's, each server every type's to keep. A node on an
// older release decodes the same call and sees exactly today's step. A
// new leader after a leader change reads the same record and sends the
// same files.
func TestRolloutStepsCarryFirecrackerFilesInTheirOwnFields(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	rec := &recordingNodes{fakeNodes: g.nodes, reqs: map[string][]UpgradeStepRequest{}}
	g.driver = newRolloutDriver(g.host, rec, nil)
	g.driver.inline, g.driver.applyResendAfter = true, time.Hour
	fc := fcFiles("amd64", "arm64")
	g.start(func(r *RolloutRecord) {
		r.AllowDowntime = true
		for k, v := range fc {
			r.Files[k] = v
		}
	})
	g.run(upgradewire.StateRunning)
	// The leader changes: a new driver over the same record.
	g.driver = newRolloutDriver(g.host, rec, nil)
	g.driver.inline, g.driver.applyResendAfter = true, time.Hour
	g.run(upgradewire.StateDone)

	own := nodeFirecrackerFiles(fc, "amd64")
	for _, id := range []string{"s1", "w1", "w2"} {
		for _, step := range []string{UpgradeStepStage, UpgradeStepApply} {
			calls := rec.reqs[id+"/"+step]
			if len(calls) == 0 {
				t.Fatalf("%s got no %s call", id, step)
			}
			for _, req := range calls {
				for _, set := range []map[string]string{req.Files, req.CacheFiles} {
					for name := range set {
						if _, ok := fc[name]; ok {
							t.Fatalf("%s %s sends %s in Files or CacheFiles", id, step, name)
						}
					}
				}
				if !sameFiles(req.FirecrackerFiles, own) {
					t.Fatalf("%s %s FirecrackerFiles = %v", id, step, req.FirecrackerFiles)
				}
				raw, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				var old oldStepRequest
				if err := json.Unmarshal(raw, &old); err != nil {
					t.Fatalf("an older node cannot decode the call: %v", err)
				}
				if !sameFiles(old.Files, req.Files) || !sameFiles(old.CacheFiles, req.CacheFiles) {
					t.Fatalf("an older node sees %v / %v", old.Files, old.CacheFiles)
				}
			}
		}
	}
	server := rec.reqs["s1/"+UpgradeStepStage][0]
	if !sameFiles(server.FirecrackerCacheFiles, fc) || len(server.CacheFiles) != 2 {
		t.Fatalf("server cache = %v / %v", server.CacheFiles, server.FirecrackerCacheFiles)
	}
	if w := rec.reqs["w1/"+UpgradeStepStage][0]; w.CacheFiles != nil || w.FirecrackerCacheFiles != nil {
		t.Fatalf("a worker was asked to cache %v / %v", w.CacheFiles, w.FirecrackerCacheFiles)
	}
}

// A node's Firecracker hashes at staging go into the record's PrevFiles
// when the target replaces those files (they come in the step's own
// field), so a rollback sends the pair back. A rollback with no binaries
// for a node sends it no Firecracker files either: the node puts back its
// own *.prev files, the pair among them.
func TestRolloutPrevFilesKeepTheFirecrackerPair(t *testing.T) {
	var pin nodeupgrade.FirecrackerPin
	for _, p := range nodeupgrade.FirecrackerPins() {
		if p.Arch == "amd64" {
			pin = p
		}
	}
	pair := map[string]string{"firecracker": pin.FirecrackerSHA256, "jailer": pin.JailerSHA256}
	rollback := func(t *testing.T, installed map[string]string) (*RolloutRecord, UpgradeStepRequest) {
		t.Helper()
		g := newRolloutRig(t, 1, 0, 1)
		rec := &recordingNodes{fakeNodes: g.nodes, reqs: map[string][]UpgradeStepRequest{}, installed: installed}
		g.driver = newRolloutDriver(g.host, rec, nil)
		g.driver.inline, g.driver.applyResendAfter = true, time.Hour
		g.start(func(r *RolloutRecord) {
			r.AllowDowntime, r.Hold = true, true
			for k, v := range fcFiles("amd64") {
				r.Files[k] = v
			}
		})
		staged := g.run(upgradewire.StateDone)
		g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
		g.run(upgradewire.StateRolledBack)
		for _, req := range rec.reqs["w1/"+UpgradeStepApply] {
			if req.Direction == upgradewire.DirectionRollback {
				return staged, req
			}
		}
		t.Fatal("w1 got no rollback apply")
		return nil, UpgradeStepRequest{}
	}
	t.Run("the pair is kept and sent back", func(t *testing.T) {
		installed := map[string]string{"sandboxd": "prev-sd", "toolboxd": "prev-tb"}
		for k, v := range pair {
			installed[k] = v
		}
		r, req := rollback(t, installed)
		want := map[string]string{"sandboxd_linux_amd64": "prev-sd", "toolboxd_linux_amd64": "prev-tb",
			"firecracker_linux_amd64": pin.FirecrackerSHA256, "jailer_linux_amd64": pin.JailerSHA256}
		if !sameFiles(r.PrevFiles, want) {
			t.Fatalf("PrevFiles = %v, want %v", r.PrevFiles, want)
		}
		if !sameFiles(req.FirecrackerFiles, map[string]string{"firecracker_linux_amd64": pin.FirecrackerSHA256, "jailer_linux_amd64": pin.JailerSHA256}) ||
			len(req.Files) != 2 {
			t.Fatalf("rollback apply = %v / %v", req.Files, req.FirecrackerFiles)
		}
	})
	t.Run("no binaries: no Firecracker files either", func(t *testing.T) {
		r, req := rollback(t, pair)
		if len(r.PrevFiles) != 2 {
			t.Fatalf("PrevFiles = %v", r.PrevFiles)
		}
		if req.Files != nil || req.FirecrackerFiles != nil {
			t.Fatalf("rollback apply = %v / %v", req.Files, req.FirecrackerFiles)
		}
	})
}

// Plan §7, B1, gap 1 (CLAUDE.md rule 6). Every node of a CPU type left
// the jailer out of its staging report (privilege mode split: sandboxd
// can't read it), so the record lacks the firecracker/jailer pair. A
// rollback's leader on this build, the rollout's target, fills it from
// the earlier pin before any node's rollback step, through the existing
// node-update merge: a new leader or a replay ends on the same record and
// writes nothing more. A leader whose build is not the target fills
// nothing (the node's upgrader puts the pair back itself, in
// internal/nodeupgrade).
func TestRollbackFillsTheFirecrackerPairNoNodeReported(t *testing.T) {
	var pin nodeupgrade.FirecrackerPin
	for _, p := range nodeupgrade.FirecrackerPins() {
		if p.Arch == "amd64" {
			pin = p
		}
	}
	earlier := nodeupgrade.FirecrackerRollbackFill("amd64", pin.Files(), nil)
	if len(earlier) != 4 || earlier["jailer_linux_amd64"] == pin.JailerSHA256 {
		t.Fatalf("this build has no earlier amd64 pin to roll back to: %v", earlier)
	}
	// What each node reports at staging with a root-only jailer: release
	// A's firecracker and kernel pair, no jailer.
	installed := map[string]string{"sandboxd": "prev-sd", "toolboxd": "prev-tb", "firecracker": earlier["firecracker_linux_amd64"],
		"kernel": earlier["firecracker-kernel_linux_amd64"], "kernel_config": earlier["firecracker-kernel_linux_amd64.config"]}
	kernelPair := map[string]string{"firecracker-kernel_linux_amd64": earlier["firecracker-kernel_linux_amd64"],
		"firecracker-kernel_linux_amd64.config": earlier["firecracker-kernel_linux_amd64.config"]}
	rollback := func(t *testing.T, files, prev map[string]string) (*rolloutRig, map[string]UpgradeStepRequest) {
		t.Helper()
		g := newRolloutRig(t, 1, 0, 1)
		rec := &recordingNodes{fakeNodes: g.nodes, reqs: map[string][]UpgradeStepRequest{}, installed: installed}
		g.driver = newRolloutDriver(g.host, rec, nil)
		g.driver.inline, g.driver.applyResendAfter = true, time.Hour
		g.start(func(r *RolloutRecord) {
			r.AllowDowntime, r.Hold = true, true
			for k, v := range files {
				r.Files[k] = v
			}
			// What a staging leader on release A records: its own pins'
			// kernel pair (nodeupgrade.FirecrackerPrevFiles).
			r.PrevFiles = cloneStringMap(prev)
		})
		g.run(upgradewire.StateDone)
		g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
		g.run(upgradewire.StateRolledBack)
		out := map[string]UpgradeStepRequest{}
		for _, id := range []string{"s1", "w1"} {
			for _, req := range rec.reqs[id+"/"+UpgradeStepApply] {
				if req.Direction == upgradewire.DirectionRollback {
					out[id] = req
				}
			}
			if _, ok := out[id]; !ok {
				t.Fatalf("%s got no rollback apply", id)
			}
		}
		return g, out
	}
	t.Run("the leader fills the pair from the earlier pin", func(t *testing.T) {
		g, reqs := rollback(t, pin.Files(), kernelPair)
		for id, req := range reqs {
			if !sameFiles(req.FirecrackerFiles, earlier) || len(req.Files) != 2 {
				t.Fatalf("%s rollback apply = %v / %v, want release A's four files", id, req.Files, req.FirecrackerFiles)
			}
		}
		r := g.host.rollout()
		// A new leader on this build reads the filled record and writes
		// nothing more.
		before := len(g.host.log)
		if newRolloutDriver(g.host, g.nodes, nil).fillRollbackFirecracker(context.Background(), r) || len(g.host.log) != before {
			t.Fatal("a second fill wrote again")
		}
		// Every server, an older one too, replays the same entries into the
		// same record.
		back := newPlacementFSM()
		for i, data := range g.host.log {
			back.Apply(&raft.Log{Index: uint64(i + 1), Data: data})
		}
		if got, _ := back.rolloutView(); !sameFiles(got.PrevFiles, r.PrevFiles) {
			t.Fatalf("replayed PrevFiles = %v, want %v", got.PrevFiles, r.PrevFiles)
		}
	})
	t.Run("no pair in the record at all", func(t *testing.T) {
		_, reqs := rollback(t, pin.Files(), nil)
		if req := reqs["w1"]; !sameFiles(req.FirecrackerFiles, earlier) {
			t.Fatalf("rollback apply = %v, want release A's four files", req.FirecrackerFiles)
		}
	})
	// The write never stamps a node whose stamp drives a timer or a gauge;
	// with no other node it waits a tick.
	t.Run("the write names a node whose stamp drives nothing", func(t *testing.T) {
		g := newRolloutRig(t, 1, 0, 1)
		g.start(func(r *RolloutRecord) {
			for k, v := range pin.Files() {
				r.Files[k] = v
			}
			r.PrevFiles = cloneStringMap(kernelPair)
		})
		r := g.host.rollout()
		r.Nodes["s1"].State = upgradewire.NodeUpgrading
		r.Nodes["w1"].State = upgradewire.NodeManual
		before := len(g.host.log)
		if g.driver.fillRollbackFirecracker(context.Background(), r) || len(g.host.log) != before {
			t.Fatal("the fill wrote with no node free to name")
		}
		r.Nodes["w1"].State = upgradewire.NodePending
		if !g.driver.fillRollbackFirecracker(context.Background(), r) {
			t.Fatal("the fill did not write")
		}
		cmd, err := decodeCommand(g.host.log[len(g.host.log)-1])
		if err != nil || cmd.RolloutNode == nil || cmd.RolloutNode.NodeID != "w1" || cmd.RolloutNode.State != "" {
			t.Fatalf("fill entry = %+v, %v; want one on w1 that moves no node", cmd.RolloutNode, err)
		}
		if got := g.host.rollout().PrevFiles; !sameFiles(got, earlier) {
			t.Fatalf("PrevFiles = %v, want release A's four files", got)
		}
	})
	t.Run("a target that is not this build's pins: nothing is filled", func(t *testing.T) {
		_, reqs := rollback(t, fcFiles("amd64"), kernelPair)
		if req := reqs["w1"]; !sameFiles(req.FirecrackerFiles, kernelPair) {
			t.Fatalf("rollback apply = %v, want only the recorded kernel pair", req.FirecrackerFiles)
		}
	})
}

// The record holds the Firecracker names in its one Files map, so every
// server applies, snapshots and replays the entry alike, an older one
// too: the FSM has no new field to drop.
func TestFSMRolloutFirecrackerFilesReplay(t *testing.T) {
	cmd := applyCmd("r1", "v2", twoNodes()...)
	for k, v := range fcFiles("amd64") {
		cmd.RolloutCmd.New.Files[k] = v
	}
	f := newPlacementFSM()
	if res := rolloutRes(t, applyDenyLogAt(t, f, 1, cmd)); res.Verdict.Outcome != outcomeNew {
		t.Fatalf("apply = %+v", res.Verdict)
	}
	if res := rolloutRes(t, applyDenyLogAt(t, f, 2, cmd)); res.Changed {
		t.Fatal("a replayed apply changed the record")
	}
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &memSnapshotSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	snap.Release()
	back := newPlacementFSM()
	if err := back.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatal(err)
	}
	r, _ := back.rolloutView()
	if !sameFiles(r.Files, cmd.RolloutCmd.New.Files) || len(r.Files) != 6 {
		t.Fatalf("restored files = %v", r.Files)
	}
	if !rolloutFileSet(r)[fcFiles("amd64")["firecracker-kernel_linux_amd64"]] {
		t.Fatal("the file store's prune would drop the kernel the rollout uses")
	}
}

// The node checks the Firecracker fields against the committed record like
// the others.
func TestCheckUpgradeFenceFirecrackerFiles(t *testing.T) {
	files := map[string]string{"sandboxd_linux_amd64": strings.Repeat("a", 64)}
	for k, v := range fcFiles("amd64") {
		files[k] = v
	}
	f := UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, files)}
	req := UpgradeStepRequest{RolloutID: "r1", Step: UpgradeStepStage, Direction: upgradewire.DirectionUpgrade, Version: "v2", Term: 1,
		Files: map[string]string{"sandboxd_linux_amd64": files["sandboxd_linux_amd64"]}, FirecrackerFiles: fcFiles("amd64"), FirecrackerCacheFiles: fcFiles("amd64")}
	if err := checkUpgradeFence("lead", "n1", req, f); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(r *UpgradeStepRequest){
		"install": func(r *UpgradeStepRequest) { r.FirecrackerFiles = fcFiles("arm64") },
		"to cache": func(r *UpgradeStepRequest) {
			r.FirecrackerCacheFiles = map[string]string{"jailer_linux_amd64": strings.Repeat("9", 64)}
		},
	} {
		r := req
		edit(&r)
		if err := checkUpgradeFence("lead", "n1", r, f); stepCode(err) != upgradeCodeNotInRecord {
			t.Fatalf("a Firecracker file %s outside the record = %v", name, err)
		}
	}
}

// withFirecracker lays out the rig node's Firecracker files at installed.
func (g *upgradeNodeRig) withFirecracker(t *testing.T, installed map[string][]byte) {
	t.Helper()
	dir := filepath.Dir(g.paths.Sandboxd)
	g.paths.Firecracker, g.paths.Jailer, g.paths.Kernel = filepath.Join(dir, "firecracker"), filepath.Join(dir, "jailer"), filepath.Join(dir, "vmlinux")
	p := g.paths
	g.u.paths = func() (nodeupgrade.Paths, error) { return p, nil }
	paths := map[string]string{"firecracker": p.Firecracker, "jailer": p.Jailer, "kernel": p.Kernel, "kernel_config": p.Kernel + ".config"}
	for role, b := range installed {
		if err := os.WriteFile(paths[role], b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// A node stages and installs its own CPU type's Firecracker files only
// when it runs Firecracker on KVM, and reports the ones it runs; a server
// keeps every type's for the others either way.
func TestUpgradeNodeStageAndApplyFirecrackerFiles(t *testing.T) {
	arch := runtime.GOARCH
	body := map[string][]byte{}
	fc := map[string]string{}
	for _, a := range []string{arch, "other"} {
		for _, name := range []string{"firecracker", "jailer", "firecracker-kernel"} {
			n := name + "_linux_" + a
			body[n] = []byte("new " + n)
			fc[n] = sumOf(body[n])
		}
		n := "firecracker-kernel_linux_" + a + ".config"
		body[n] = []byte("new " + n)
		fc[n] = sumOf(body[n])
	}
	sd := []byte("new sandboxd")
	base := map[string]string{"sandboxd_linux_" + arch: sumOf(sd)}
	all := cloneStringMap(base)
	for k, v := range fc {
		all[k] = v
	}
	stageReq := UpgradeStepRequest{RolloutID: "r1", Step: UpgradeStepStage, Direction: upgradewire.DirectionUpgrade, Version: "v2",
		Files: base, FirecrackerFiles: nodeFirecrackerFiles(fc, arch), Source: upgradewire.SourceRelease, Term: 1}
	serve := func(g *upgradeNodeRig) {
		g.host.fetch["https://releases.example/v2/sandboxd_linux_"+arch] = sd
		for n, b := range body {
			g.host.fetch["https://releases.example/v2/"+n] = b
		}
	}

	t.Run("a worker that runs Firecracker on KVM", func(t *testing.T) {
		g := newUpgradeNodeRig(t, false)
		g.withFirecracker(t, map[string][]byte{"firecracker": []byte("old fc"), "jailer": []byte("old jailer")})
		g.u.servers = func() []Member { return nil }
		store := nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(g.paths.StateDir)}
		for n, b := range body {
			if _, _, err := store.Put(fc[n], bytes.NewReader(b)); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := store.Put(sumOf(sd), bytes.NewReader(sd)); err != nil {
			t.Fatal(err)
		}
		g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, all)}
		resp, err := g.u.Step(context.Background(), "lead", stageReq)
		if err != nil || len(resp.Fetched) != 0 || len(resp.Installed) != 4 || resp.Installed["jailer"] != sumOf([]byte("old jailer")) {
			t.Fatalf("stage = %+v %v", resp, err)
		}
		g.fence.Rollout = stepRollout(upgradewire.StateRunning, upgradewire.NodeUpgrading, all)
		apply := stageReq
		apply.Step, apply.Op = UpgradeStepApply, stepOp
		if _, err := g.u.Step(context.Background(), "lead", apply); err != nil || len(g.launched) != 1 {
			t.Fatalf("apply = %v", err)
		}
		got := g.launched[0].SHA256
		if len(got) != 5 || got["firecracker-kernel_linux_"+arch+".config"] == "" || got["firecracker_linux_other"] != "" {
			t.Fatalf("the upgrader got %v", got)
		}
		if b, _ := os.ReadFile(filepath.Join(g.launched[0].From, "jailer_linux_"+arch)); !bytes.Equal(b, body["jailer_linux_"+arch]) {
			t.Fatal("the jailer was not handed to the upgrader")
		}
	})

	// A root-only jailer (privilege mode split) is no reason to fail a
	// stage: a step that names no Firecracker file never reads one, and
	// one that does leaves the unreadable file out of what it reports.
	t.Run("a worker whose jailer sandboxd cannot read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a file at mode 0000")
		}
		for _, tc := range []struct {
			name string
			fc   map[string]string
			want []string // roles reported
		}{
			{"a step with no Firecracker files", nil, []string{"sandboxd", "toolboxd"}},
			{"a step with them", nodeFirecrackerFiles(fc, arch), []string{"sandboxd", "toolboxd", "firecracker"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				g := newUpgradeNodeRig(t, false)
				g.withFirecracker(t, map[string][]byte{"firecracker": []byte("old fc"), "jailer": []byte("old jailer")})
				g.u.servers = func() []Member { return nil }
				store := nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(g.paths.StateDir)}
				for n, b := range body {
					if _, _, err := store.Put(fc[n], bytes.NewReader(b)); err != nil {
						t.Fatal(err)
					}
				}
				if _, _, err := store.Put(sumOf(sd), bytes.NewReader(sd)); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(g.paths.Jailer, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(g.paths.Jailer, 0o755) })
				req := stageReq
				req.FirecrackerFiles = tc.fc
				files := cloneStringMap(base)
				for k, v := range tc.fc {
					files[k] = v
				}
				g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, files)}
				resp, err := g.u.Step(context.Background(), "lead", req)
				if err != nil || resp.State != UpgradeNodeStaged {
					t.Fatalf("stage = %+v %v", resp, err)
				}
				var got []string
				for role := range resp.Installed {
					got = append(got, role)
				}
				slices.Sort(got)
				want := slices.Clone(tc.want)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Fatalf("reported %v, want %v", resp.Installed, want)
				}
			})
		}
		// Only the Firecracker files are left out: a toolboxd it can't
		// read still fails the stage, as before.
		t.Run("a toolboxd it cannot read", func(t *testing.T) {
			g := newUpgradeNodeRig(t, false)
			g.u.servers = func() []Member { return nil }
			store := nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(g.paths.StateDir)}
			if _, _, err := store.Put(sumOf(sd), bytes.NewReader(sd)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(g.paths.Toolboxd, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(g.paths.Toolboxd, 0o755) })
			req := stageReq
			req.FirecrackerFiles = nil
			g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, base)}
			if _, err := g.u.Step(context.Background(), "lead", req); err == nil || !strings.Contains(err.Error(), "toolboxd") {
				t.Fatalf("stage = %v", err)
			}
		})
	})

	t.Run("a server that runs no Firecracker", func(t *testing.T) {
		g := newUpgradeNodeRig(t, true)
		serve(g)
		req := stageReq
		req.CacheFiles, req.FirecrackerCacheFiles = base, fc
		g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, all)}
		resp, err := g.u.Step(context.Background(), "lead", req)
		if err != nil || len(resp.Fetched) != 9 {
			t.Fatalf("stage = %+v %v", resp, err)
		}
		if _, ok := resp.Installed["firecracker"]; ok {
			t.Fatalf("reported %v", resp.Installed)
		}
		g.fence.Rollout = stepRollout(upgradewire.StateRunning, upgradewire.NodeUpgrading, all)
		apply := stageReq
		apply.Step, apply.Op = UpgradeStepApply, stepOp
		if _, err := g.u.Step(context.Background(), "lead", apply); err != nil || len(g.launched) != 1 || len(g.launched[0].SHA256) != 1 {
			t.Fatalf("apply = %v %+v", err, g.launched)
		}
	})

	t.Run("a worker that runs no Firecracker downloads none", func(t *testing.T) {
		g := newUpgradeNodeRig(t, false)
		var mu sync.Mutex
		var asked []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sum := strings.TrimPrefix(r.URL.Path, PublicInternalUpgradeFilesPath)
			mu.Lock()
			asked = append(asked, sum)
			mu.Unlock()
			for n, b := range body {
				if fc[n] == sum {
					_, _ = w.Write(b)
					return
				}
			}
			_, _ = w.Write(sd)
		}))
		defer srv.Close()
		g.u.servers = func() []Member { return []Member{{NodeID: "s1", InternalURL: srv.URL}} }
		g.u.clientFor = func(string) *http.Client { return srv.Client() }
		g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, all)}
		resp, err := g.u.Step(context.Background(), "lead", stageReq)
		if err != nil || len(resp.Fetched) != 1 || resp.Fetched[0] != "sandboxd_linux_"+arch || len(asked) != 1 {
			t.Fatalf("stage = %+v %v (asked for %v)", resp, err, asked)
		}
	})
}

// A rollback takes back only whole pairs of the leader build's own pins:
// one node's own build never becomes the file every node gets.
func TestPrevFilesFirecracker(t *testing.T) {
	pin := nodeupgrade.FirecrackerPins()[0]
	target := map[string]string{"sandboxd_linux_" + pin.Arch: "x"}
	for name := range pin.Files() {
		target[name] = "x"
	}
	installed := map[string]string{
		"sandboxd": "s", "firecracker": pin.FirecrackerSHA256, "jailer": pin.JailerSHA256,
		"kernel": pin.KernelSHA256, "kernel_config": strings.Repeat("0", 64), // the node's own config
	}
	got := prevFiles(installed, pin.Arch, target)
	if len(got) != 3 || got["firecracker_linux_"+pin.Arch] != pin.FirecrackerSHA256 || got["sandboxd_linux_"+pin.Arch] != "s" ||
		got["firecracker-kernel_linux_"+pin.Arch] != "" {
		t.Fatalf("prevFiles = %v", got)
	}
	both := stepFiles(UpgradeStepRequest{FirecrackerFiles: map[string]string{"a": "1"}})
	if both["a"] != "1" || stepFiles(UpgradeStepRequest{}) != nil {
		t.Fatalf("stepFiles = %v", both)
	}
}

// A repeated apply is the same rollout when only one side names the
// Firecracker files: the first rollout into a release with them starts on
// an older leader, which keeps none, and "apply --wait" from the same CLI
// then reaches a newer one. Other hashes are still a conflict.
func TestRepeatApplyAcrossFirecrackerVersions(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	out, created, err := c.ApplyRollout(ctx, "pat:op", goodApply())
	if err != nil || !created {
		t.Fatalf("apply = %v %v", created, err)
	}
	withFC := goodApply()
	withFC.FirecrackerFiles = fcFiles("amd64")
	again, created, err := c.ApplyRollout(ctx, "pat:op", withFC)
	if err != nil || created || again.ID != out.ID {
		t.Fatalf("the same apply with the Firecracker files = %+v %v %v", again, created, err)
	}
	if cur, _ := c.fsm.rolloutView(); len(cur.Files) != 2 {
		t.Fatalf("the repeat changed the record's files: %v", cur.Files)
	}
	withFC.Files["sandboxd"] = strings.Repeat("9", 64)
	if _, _, err := c.ApplyRollout(ctx, "pat:op", withFC); func() bool { _, code := rolloutErrCode(err); return code != upgradewire.ErrCodeRolloutConflict }() {
		t.Fatalf("other sandboxd = %v", err)
	}

	base := map[string]string{"sandboxd": strings.Repeat("a", 64)}
	with := func(fc map[string]string) map[string]string {
		out := cloneStringMap(base)
		for k, v := range fc {
			out[k] = v
		}
		return out
	}
	for _, tc := range []struct {
		name      string
		cur, spec map[string]string
		want      bool
	}{
		{"neither names them", base, base, true},
		{"only the apply names them", base, with(fcFiles("amd64")), true},
		{"only the rollout names them", with(fcFiles("amd64")), base, true},
		{"both, the same", with(fcFiles("amd64")), with(fcFiles("amd64")), true},
		{"both, other hashes", with(fcFiles("amd64")), with(fcFiles("arm64", "amd64")), false},
		{"both, the same, other sandboxd", with(fcFiles("amd64")), func() map[string]string {
			out := with(fcFiles("amd64"))
			out["sandboxd"] = strings.Repeat("c", 64)
			return out
		}(), false},
		{"other base files", base, with(map[string]string{"toolboxd": strings.Repeat("b", 64)}), false},
	} {
		if got := sameRolloutFiles(tc.cur, tc.spec); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
}
