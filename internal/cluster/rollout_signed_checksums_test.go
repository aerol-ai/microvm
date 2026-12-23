package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Regression tests for the release's signed checksums in a cluster
// rollout (G9, CLAUDE.md rule 6). They follow the Firecracker files' path:
// the leader takes them in their own apply field and keeps them in the
// record's one Files map, so the FSM is unchanged and an older leader
// sends them to no node; each step sends them, the same for every CPU
// type, in a field of their own that an older node ignores; the node
// stages them with its files and hands them to its upgrader, which checks
// the signature before it trusts a hash; and a rollback sends none.

func signedSums() map[string]string {
	return map[string]string{"checksums.txt": strings.Repeat("5", 64), "checksums.txt.sig": strings.Repeat("6", 64)}
}

func TestValidateApplySignedChecksums(t *testing.T) {
	c := &Cluster{}
	req := goodApply()
	req.SignedChecksums = signedSums()
	spec, err := c.validateApply(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Files) != len(req.Files)+2 || spec.Files["checksums.txt.sig"] != signedSums()["checksums.txt.sig"] {
		t.Fatalf("record files = %v", spec.Files)
	}
	for name := range nodeFiles(spec.Files, "amd64") {
		if upgradewire.IsSignedChecksumsFile(name) {
			t.Fatalf("nodeFiles sends %s in Files, as an older leader would not", name)
		}
	}
	if !sameFiles(signedChecksumsOf(spec.Files), signedSums()) || signedChecksumsOf(req.Files) != nil {
		t.Fatalf("signedChecksumsOf = %v", signedChecksumsOf(spec.Files))
	}
	for _, tc := range []struct {
		name string
		edit func(r *upgradewire.ApplyRequest)
		want string
	}{
		{"in files", func(r *upgradewire.ApplyRequest) { r.Files["checksums.txt"] = strings.Repeat("c", 64) }, "is not a release file"},
		{"no signature", func(r *upgradewire.ApplyRequest) {
			r.SignedChecksums = map[string]string{"checksums.txt": strings.Repeat("c", 64)}
		}, "the two go together"},
		{"a bad hash", func(r *upgradewire.ApplyRequest) {
			r.SignedChecksums = signedSums()
			r.SignedChecksums["checksums.txt"] = "nope"
		}, "64 lower-case hex"},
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
	r.Source, r.Files, r.SignedChecksums = upgradewire.SourceImages, nil, signedSums()
	if _, err := c.validateApply(r); err == nil || !strings.Contains(err.Error(), "takes no files") {
		t.Fatalf("an images rollout with signed checksums = %v", err)
	}
}

// Every node, of each CPU type, gets the same signed checksums in their
// own field on both steps, and an older node decodes the call into
// today's step. A new leader after a leader change sends the same. A
// rollback sends none: the nodes put back their own files.
func TestRolloutStepsCarrySignedChecksumsInTheirOwnField(t *testing.T) {
	g := newRolloutRig(t, 1, 0, 2)
	rec := &recordingNodes{fakeNodes: g.nodes, reqs: map[string][]UpgradeStepRequest{}}
	g.driver = newRolloutDriver(g.host, rec, nil)
	g.driver.inline, g.driver.applyResendAfter = true, time.Hour
	g.start(func(r *RolloutRecord) {
		r.AllowDowntime, r.Hold = true, true
		for k, v := range signedSums() {
			r.Files[k] = v
		}
	})
	g.run(upgradewire.StateRunning)
	g.driver = newRolloutDriver(g.host, rec, nil)
	g.driver.inline, g.driver.applyResendAfter = true, time.Hour
	g.run(upgradewire.StateDone)

	for _, id := range []string{"s1", "w1", "w2"} {
		for _, step := range []string{UpgradeStepStage, UpgradeStepApply} {
			calls := rec.reqs[id+"/"+step]
			if len(calls) == 0 {
				t.Fatalf("%s got no %s call", id, step)
			}
			for _, req := range calls {
				if !sameFiles(req.SignedChecksums, signedSums()) {
					t.Fatalf("%s %s SignedChecksums = %v", id, step, req.SignedChecksums)
				}
				for name := range req.Files {
					if upgradewire.IsSignedChecksumsFile(name) {
						t.Fatalf("%s %s sends %s in Files", id, step, name)
					}
				}
				raw, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				var old oldStepRequest
				if err := json.Unmarshal(raw, &old); err != nil || !sameFiles(old.Files, req.Files) {
					t.Fatalf("an older node sees %v (%v)", old.Files, err)
				}
			}
		}
	}
	// A server keeps them for the others (an older server too: they are
	// in CacheFiles).
	if s := rec.reqs["s1/"+UpgradeStepStage][0]; s.CacheFiles["checksums.txt.sig"] == "" {
		t.Fatalf("server cache = %v", s.CacheFiles)
	}

	g.host.event(context.Background(), RolloutCommand{Event: evRollback, RolloutID: "r1"})
	g.run(upgradewire.StateRolledBack)
	var back int
	for _, req := range rec.reqs["w1/"+UpgradeStepApply] {
		if req.Direction == upgradewire.DirectionRollback {
			back++
			if req.SignedChecksums != nil {
				t.Fatalf("a rollback sends %v", req.SignedChecksums)
			}
		}
	}
	if back == 0 {
		t.Fatal("w1 got no rollback apply")
	}
}

// The node checks the signed checksums against the committed record like
// the other files.
func TestCheckUpgradeFenceSignedChecksums(t *testing.T) {
	files := map[string]string{"sandboxd_linux_amd64": strings.Repeat("a", 64)}
	for k, v := range signedSums() {
		files[k] = v
	}
	f := UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, files)}
	req := UpgradeStepRequest{RolloutID: "r1", Step: UpgradeStepStage, Direction: upgradewire.DirectionUpgrade, Version: "v2", Term: 1,
		Files: map[string]string{"sandboxd_linux_amd64": files["sandboxd_linux_amd64"]}, SignedChecksums: signedSums()}
	if err := checkUpgradeFence("lead", "n1", req, f); err != nil {
		t.Fatal(err)
	}
	req.SignedChecksums = map[string]string{"checksums.txt": strings.Repeat("9", 64), "checksums.txt.sig": strings.Repeat("6", 64)}
	if err := checkUpgradeFence("lead", "n1", req, f); stepCode(err) != upgradeCodeNotInRecord {
		t.Fatalf("a checksums.txt outside the record = %v", err)
	}
}

// A node stages the signed checksums with its files and hands both to its
// upgrader, in its --from folder and its hash list. A step with no files
// (a rollback to the node's own) stages and hands over none.
func TestUpgradeNodeStagesTheSignedChecksums(t *testing.T) {
	arch := runtime.GOARCH
	sd, sums, sig := []byte("new sandboxd"), []byte("the release's checksums\n"), []byte("its signature\n")
	signed := map[string]string{"checksums.txt": sumOf(sums), "checksums.txt.sig": sumOf(sig)}
	files := map[string]string{"sandboxd_linux_" + arch: sumOf(sd)}
	all := cloneStringMap(files)
	for k, v := range signed {
		all[k] = v
	}
	g := newUpgradeNodeRig(t, true)
	g.host.fetch["https://releases.example/v2/sandboxd_linux_"+arch] = sd
	g.host.fetch["https://releases.example/v2/checksums.txt"] = sums
	g.host.fetch["https://releases.example/v2/checksums.txt.sig"] = sig
	stage := UpgradeStepRequest{RolloutID: "r1", Step: UpgradeStepStage, Direction: upgradewire.DirectionUpgrade, Version: "v2",
		Files: files, SignedChecksums: signed, Source: upgradewire.SourceRelease, Term: 1}
	g.fence = UpgradeFence{Leader: "lead", Term: 1, Rollout: stepRollout(upgradewire.StateStaging, upgradewire.NodePending, all)}
	resp, err := g.u.Step(context.Background(), "lead", stage)
	if err != nil || len(resp.Fetched) != 3 {
		t.Fatalf("stage = %+v %v", resp, err)
	}
	g.fence.Rollout = stepRollout(upgradewire.StateRunning, upgradewire.NodeUpgrading, all)
	apply := stage
	apply.Step, apply.Op = UpgradeStepApply, stepOp
	if _, err := g.u.Step(context.Background(), "lead", apply); err != nil || len(g.launched) != 1 {
		t.Fatalf("apply = %v", err)
	}
	got := g.launched[0]
	if !sameFiles(got.SHA256, all) || got.AllowUnsigned {
		t.Fatalf("the upgrader got %+v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(got.From, "checksums.txt.sig")); !bytes.Equal(b, sig) {
		t.Fatal("the signature was not handed to the upgrader")
	}

	if got := installFiles(g.paths, UpgradeStepRequest{SignedChecksums: signed}); got != nil {
		t.Fatalf("a step with no files installs %v", got)
	}
	if !strings.Contains(manualCommand(apply), "--sha256 checksums.txt.sig="+sumOf(sig)) {
		t.Fatalf("manual command = %s", manualCommand(apply))
	}
	if strings.Contains(manualCommand(UpgradeStepRequest{Version: "v2", SignedChecksums: signed}), "checksums") {
		t.Fatal("a manual rollback names the signed checksums")
	}
}

// A repeated apply is the same rollout when only one side names the
// signed checksums: a CLI from before them repeating a newer one's apply,
// or the other way round. Other signed hashes are a conflict.
func TestRepeatApplyAcrossSignedChecksums(t *testing.T) {
	base := map[string]string{"sandboxd": strings.Repeat("a", 64)}
	with := func(extra map[string]string) map[string]string {
		out := cloneStringMap(base)
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	other := signedSums()
	other["checksums.txt.sig"] = strings.Repeat("7", 64)
	for _, tc := range []struct {
		name      string
		cur, spec map[string]string
		want      bool
	}{
		{"only the apply names them", base, with(signedSums()), true},
		{"only the rollout names them", with(signedSums()), base, true},
		{"both, the same", with(signedSums()), with(signedSums()), true},
		{"both, another signature", with(signedSums()), with(other), false},
		{"with Firecracker files on one side", with(signedSums()), with(fcFiles("amd64")), true},
	} {
		if got := sameRolloutFiles(tc.cur, tc.spec); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
}
