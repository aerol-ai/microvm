package cluster

import (
	"context"
	"errors"
	"expvar"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// operatorSkewCount reads one reason's refusal count.
func operatorSkewCount(reason string) int64 {
	if v, ok := operatorSkewRefusals.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// Both refusal series exist before any refusal, so Prometheus sees the
// first one as a rise from 0 (SandboxdRolloutOperatorTooOld; promtool case
// in setup/prometheus/testdata/sandboxd-operator-skew.test.yaml).
func TestOperatorSkewRefusalsSeeded(t *testing.T) {
	for _, reason := range []string{operatorSkewBehind, operatorSkewUnknown} {
		if _, ok := operatorSkewRefusals.Get(reason).(*expvar.Int); !ok {
			t.Errorf("no %q series before a refusal", reason)
		}
	}
}

// The customer's operator reads upgradewire's copy of the gate: it sends
// nothing while the rollout read's active version is under it, and sends
// on the first read at or above it. A renumbered gate must move both, or
// the operator stays quiet past the finalize and its rollouts are refused
// as "unknown".
func TestOperatorSkewVersionMatchesTheWire(t *testing.T) {
	if got, want := upgradewire.OperatorVersionFSMOpsVersion, operatorSkewFSMOpsVersion; got != want {
		t.Fatalf("upgradewire.OperatorVersionFSMOpsVersion = %d, operatorSkewFSMOpsVersion = %d", got, want)
	}
}

// The line: a target may lead the operator by one minor release. A newer
// major is always too far; an operator ahead of the target is fine.
func TestOperatorSkewVerdict(t *testing.T) {
	for _, tc := range []struct {
		target, operator string // operator "" is none reported
		want             string
	}{
		{"v0.9.0", "", operatorSkewUnknown},
		{"v0.9.0", "dev", operatorSkewUnknown},
		{"v0.9.0", "v0.9.0", ""},
		{"v0.9.3", "v0.8.0", ""},
		{"v0.10.0", "v0.8.7", operatorSkewBehind},
		{"v0.10.0-rc.1", "v0.8.0", operatorSkewBehind},
		{"v1.0.0", "v0.9.0", operatorSkewBehind},
		{"v1.3.0", "v1.2.0", ""},
		{"v0.8.0", "v0.9.0", ""},
		{"v0.8.0", "v1.0.0", ""},
	} {
		tgt, err := release.ParseVersion(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		var rec *OperatorVersionRecord
		if tc.operator != "" {
			rec = &OperatorVersionRecord{Version: tc.operator}
		}
		if got, words := operatorSkewVerdict(tgt, rec); got != tc.want || (got != "" && words == "") {
			t.Errorf("target %s, operator %q = %q %q, want %q", tc.target, tc.operator, got, words, tc.want)
		}
	}
}

// putEnrollmentToken stores a token with role enrollment, as a BYOC cell
// holds one.
func putEnrollmentToken(t *testing.T, f *placementFSM) {
	t.Helper()
	rec := newTokenRecord(t, "cell-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment)
	applyOperatorSkewCmd(t, f, command{Op: opPutAPIToken, APIToken: &rec})
}

func applyOperatorSkewCmd(t *testing.T, f *placementFSM, cmd command) any {
	t.Helper()
	if cmd.StampUnixNano == 0 {
		cmd.StampUnixNano = 1
	}
	data, err := encodeCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.RLock()
	idx := f.version + 1
	f.mu.RUnlock()
	return f.Apply(&raft.Log{Index: idx, Data: data})
}

// Which new rollouts the leader refuses for the customer's operator, and
// what it counts. A servers-only rollout never waits; neither does a cell
// below the version, a cell whose operator moves with it (no enrollment
// credential, no report), or a target that cannot be ordered.
func TestCheckOperatorSkew(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fv       int
		byoc     bool
		operator string // "" is none reported
		scope    string
		target   string
		want     string // refusal reason, "" for none
	}{
		{name: "servers only, nothing reported", fv: operatorSkewFSMOpsVersion, byoc: true, scope: upgradewire.ScopeServers, target: "v0.9.0"},
		{name: "servers only, far ahead", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "v0.1.0", scope: upgradewire.ScopeServers, target: "v0.9.0"},
		{name: "below the version", fv: operatorSkewFSMOpsVersion - 1, byoc: true, scope: upgradewire.ScopeDataPlane, target: "v0.9.0"},
		{name: "no enrollment credential, nothing reported", fv: operatorSkewFSMOpsVersion, scope: upgradewire.ScopeAll, target: "v0.9.0"},
		{name: "BYOC, nothing reported", fv: operatorSkewFSMOpsVersion, byoc: true, scope: upgradewire.ScopeDataPlane, target: "v0.9.0", want: operatorSkewUnknown},
		{name: "BYOC, a dev operator", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "dev", scope: upgradewire.ScopeDataPlane, target: "v0.9.0", want: operatorSkewUnknown},
		{name: "one minor ahead", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "v0.8.0", scope: upgradewire.ScopeDataPlane, target: "v0.9.3"},
		{name: "two minors ahead, data plane", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "v0.8.0", scope: upgradewire.ScopeDataPlane, target: "v0.10.0", want: operatorSkewBehind},
		{name: "two minors ahead, every node", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "v0.8.0", scope: upgradewire.ScopeAll, target: "v0.10.0", want: operatorSkewBehind},
		{name: "a report on a cell with no credential still counts", fv: operatorSkewFSMOpsVersion, operator: "v0.8.0", scope: upgradewire.ScopeAll, target: "v0.10.0", want: operatorSkewBehind},
		{name: "the operator ahead", fv: operatorSkewFSMOpsVersion, byoc: true, operator: "v0.10.0", scope: upgradewire.ScopeDataPlane, target: "v0.9.0"},
		{name: "a dev target", fv: operatorSkewFSMOpsVersion, byoc: true, scope: upgradewire.ScopeDataPlane, target: "dev-build"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{fsm: newPlacementFSM()}
			c.fsm.activeFV.Store(int64(tc.fv))
			if tc.byoc {
				putEnrollmentToken(t, c.fsm)
			}
			if tc.operator != "" {
				if err := asApplyErr(applyOperatorSkewCmd(t, c.fsm, command{Op: opSetOperatorVersion, OperatorVersion: &OperatorVersionRecord{Version: tc.operator}})); err != nil {
					t.Fatal(err)
				}
			}
			skew, unknown := operatorSkewCount(operatorSkewBehind), operatorSkewCount(operatorSkewUnknown)
			err := c.checkOperatorSkew(&RolloutRecord{TargetVersion: tc.target, Scope: tc.scope})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
			} else {
				var re *RolloutError
				if !errors.As(err, &re) || re.Status != http.StatusConflict || re.Body.Error != upgradewire.ErrCodeOperatorSkew {
					t.Fatalf("= %v, want a 409 %s", err, upgradewire.ErrCodeOperatorSkew)
				}
				if !strings.Contains(re.Body.Hint, "helm upgrade <release> oci://ghcr.io/aerol-ai/charts/aerolvm --version "+strings.TrimPrefix(tc.target, "v")+" --namespace <namespace> ") {
					t.Fatalf("hint names no chart upgrade to the target: %q", re.Body.Hint)
				}
				// The cell does not know the customer's release name or
				// namespace (#2074): the command names neither.
				if strings.Contains(re.Body.Hint, "helm upgrade aerolvm ") || strings.Contains(re.Body.Hint, "--namespace aerolvm-system") {
					t.Fatalf("hint names a fixed release or namespace: %q", re.Body.Hint)
				}
			}
			wantSkew, wantUnknown := skew, unknown
			switch tc.want {
			case operatorSkewBehind:
				wantSkew++
			case operatorSkewUnknown:
				wantUnknown++
			}
			if got, got2 := operatorSkewCount(operatorSkewBehind), operatorSkewCount(operatorSkewUnknown); got != wantSkew || got2 != wantUnknown {
				t.Fatalf("counts skew %d unknown %d, want %d %d", got, got2, wantSkew, wantUnknown)
			}
		})
	}
}

// The FSM keeps one record: the same version again changes nothing, a new
// one replaces it with the entry's stamp, and a bad entry is refused on
// every replica alike. The record rides in the snapshot, and an older
// snapshot restores none.
func TestFSMOperatorVersionRecord(t *testing.T) {
	f := newPlacementFSM()
	set := func(v string, stamp int64) (operatorVersionApplyResult, error) {
		t.Helper()
		out := applyOperatorSkewCmd(t, f, command{Op: opSetOperatorVersion, StampUnixNano: stamp, OperatorVersion: &OperatorVersionRecord{Version: v}})
		if err := asApplyErr(out); err != nil {
			return operatorVersionApplyResult{}, err
		}
		return out.(operatorVersionApplyResult), nil
	}
	if res, err := set("v0.8.0", 10); err != nil || !res.Changed || res.Record != (OperatorVersionRecord{Version: "v0.8.0", SetUnixNano: 10}) {
		t.Fatalf("first = %+v %v", res, err)
	}
	if res, err := set("v0.8.0", 20); err != nil || res.Changed || res.Record.SetUnixNano != 10 {
		t.Fatalf("same again = %+v %v", res, err)
	}
	if res, err := set("v0.9.1", 30); err != nil || !res.Changed || res.Record.Version != "v0.9.1" || res.Record.SetUnixNano != 30 {
		t.Fatalf("a new one = %+v %v", res, err)
	}
	for _, bad := range []*OperatorVersionRecord{nil, {Version: ""}, {Version: "v1 2"}, {Version: strings.Repeat("v", 65)}} {
		if err := asApplyErr(applyOperatorSkewCmd(t, f, command{Op: opSetOperatorVersion, OperatorVersion: bad})); err == nil {
			t.Fatalf("%+v applied", bad)
		}
	}
	if got := f.operatorVersionView(); got == nil || got.Version != "v0.9.1" {
		t.Fatalf("view = %+v", got)
	}
	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, f))); err != nil {
		t.Fatal(err)
	}
	if got := restored.operatorVersionView(); got == nil || *got != (OperatorVersionRecord{Version: "v0.9.1", SetUnixNano: 30}) {
		t.Fatalf("restored = %+v", got)
	}
	// A snapshot from before the record (none written) restores none, and
	// clears one the restoring FSM had.
	if err := restored.Restore(io.NopCloser(persistFSM(t, newPlacementFSM()))); err != nil {
		t.Fatal(err)
	}
	if got := restored.operatorVersionView(); got != nil {
		t.Fatalf("an old snapshot restored %+v", got)
	}
}

// On a live leader: a report is written once, a repeat writes no log
// entry, the rollout read carries it, and the leader refuses a rollout too
// far past it until the operator reports a newer release. A servers-only
// rollout never waits.
func TestReportOperatorVersionOnOneNodeCluster(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := (&Cluster{}).ReportOperatorVersion(ctx, "pat:op", "v1.0.0"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("off the leader = %v", err)
	}
	if _, err := c.ReportOperatorVersion(ctx, "pat:op", "v 1"); func() bool { s, _ := rolloutErrCode(err); return s != http.StatusBadRequest }() {
		t.Fatalf("a bad version = %v", err)
	}
	out, err := c.ReportOperatorVersion(ctx, "token:enroll", " v98.0.0 ")
	if err != nil || !out.Changed || out.Version != "v98.0.0" {
		t.Fatalf("first report = %+v %v", out, err)
	}
	last := c.raft.raft.LastIndex()
	if out, err := c.ReportOperatorVersion(ctx, "token:enroll", "v98.0.0"); err != nil || out.Changed || out.Version != "v98.0.0" {
		t.Fatalf("repeat = %+v %v", out, err)
	}
	if got := c.raft.raft.LastIndex(); got != last {
		t.Fatalf("a repeat wrote a log entry: index %d, was %d", got, last)
	}
	setActive(t, c, 1, operatorSkewFSMOpsVersion, 0, "seed")
	putEnrollmentTokenLive(t, c)

	// The target, v99.0.0, is a major release past the operator's v98.0.0.
	req := goodApply()
	_, _, err = c.ApplyRollout(ctx, "pat:op", req)
	var re *RolloutError
	if !errors.As(err, &re) || re.Body.Error != upgradewire.ErrCodeOperatorSkew || !strings.Contains(re.Body.Reason, "v98.0.0") || !strings.Contains(re.Body.Hint, "--version 99.0.0") {
		t.Fatalf("an apply two releases past the operator = %v", err)
	}
	if r, _ := c.fsm.rolloutView(); r != nil {
		t.Fatalf("a refused apply wrote a rollout: %+v", r)
	}
	// After the chart upgrade the operator reports again, and the same
	// apply starts.
	if out, err := c.ReportOperatorVersion(ctx, "token:enroll", "v99.0.0"); err != nil || !out.Changed {
		t.Fatalf("report after the chart upgrade = %+v %v", out, err)
	}
	ro, created, err := c.ApplyRollout(ctx, "pat:op", req)
	if err != nil || !created {
		t.Fatalf("apply after the report = %+v %v %v", ro, created, err)
	}
	got, err := c.GetRollout(ctx)
	if err != nil || got.OperatorVersion != "v99.0.0" {
		t.Fatalf("the rollout read = %+v %v", got, err)
	}
}

// putEnrollmentTokenLive writes an enrollment token through the leader.
func putEnrollmentTokenLive(t *testing.T, c *Cluster) {
	t.Helper()
	rec := newTokenRecord(t, "cell-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment)
	if _, err := c.WriteAPIToken(context.Background(), APITokenWriteRequest{Token: rec}); err != nil {
		t.Fatal(err)
	}
}

// A server on a build before the record holds the write back: its apply
// would fail an op it does not know.
func TestReportOperatorVersionWaitsForEveryServer(t *testing.T) {
	c, cleanup := rolloutTestCluster(t)
	defer cleanup()
	if err := c.raft.raft.AddNonvoter("ro-old", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "ro-old", Alive: true, FSMOpsVersion: operatorSkewFSMOpsVersion - 1})
	_, err := c.ReportOperatorVersion(context.Background(), "token:enroll", "v1.0.0")
	if _, code := rolloutErrCode(err); code != upgradewire.ErrCodeClusterVersion {
		t.Fatalf("with an older server = %v", err)
	}
	if got := c.fsm.operatorVersionView(); got != nil {
		t.Fatalf("written anyway: %+v", got)
	}
}
