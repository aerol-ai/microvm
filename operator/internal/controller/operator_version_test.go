package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/tools/record"

	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// drainRecorder returns the events recorded since the last call.
func drainRecorder(r *ClusterReconciler) []string {
	events := r.Recorder.(*record.FakeRecorder).Events
	var out []string
	for {
		select {
		case e := <-events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// The customer's operator sends its release only when the cell does not
// show it: every send is an admin write in the cell's action log. With no
// rollout to read it sends once per process; a send that did not land is
// tried again after operatorReportWait. Only a failure the cell would
// refuse a rollout for is a Warning.
func TestReportOperatorVersionSendsOnlyWhatTheCellLacks(t *testing.T) {
	old := operatorRelease
	operatorRelease = "v0.8.0"
	defer func() { operatorRelease = old }()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := bootstrapped(remoteCluster())
	r, api, _ := clusterRig(t, c)
	r.Now = func() time.Time { return now }
	read := func(v string) *upgradewire.Rollout {
		return &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0", OperatorVersion: v}
	}
	for _, step := range []struct {
		name    string
		advance time.Duration
		ro      *upgradewire.Rollout
		err     error
		sent    bool
		event   string // a reason the step records, "" for none
	}{
		{name: "no rollout yet: sent", sent: true},
		{name: "no rollout, sent already in this process", advance: time.Hour},
		{name: "the cell shows it", ro: read("v0.8.0")},
		{name: "the cell shows another, sent long ago", ro: read("v0.7.0"), sent: true},
		{name: "the read trails the send", advance: time.Minute, ro: read("v0.7.0")},
		{name: "still another after the wait", advance: operatorReportRetry, ro: read("v0.7.0"), err: &aerolapi.Error{Status: http.StatusInternalServerError, Reason: "boom"}, sent: true, event: "Warning OperatorVersionNotReported"},
		{name: "a failed send waits too", advance: 10 * time.Second, ro: read("v0.7.0")},
		{name: "a cell before the route", advance: operatorReportRetry, err: &aerolapi.Error{Status: http.StatusNotFound}, sent: true},
		{name: "after a failure, no rollout still sends", advance: operatorReportRetry, err: &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeClusterVersion}, sent: true},
		{name: "a network error", advance: operatorReportRetry, err: errors.New("dial tcp: refused"), sent: true, event: "Warning OperatorVersionNotReported"},
	} {
		now = now.Add(step.advance)
		api.opReportErr = step.err
		before := len(api.opReports)
		drainRecorder(r)
		r.reportOperatorVersion(context.Background(), c, api, step.ro)
		if sent := len(api.opReports) > before; sent != step.sent {
			t.Fatalf("%s: sent = %v, want %v", step.name, sent, step.sent)
		}
		if step.sent && api.opReports[len(api.opReports)-1] != "v0.8.0" {
			t.Fatalf("%s: sent %q", step.name, api.opReports[len(api.opReports)-1])
		}
		got := strings.Join(drainRecorder(r), "\n")
		if (step.event == "") != (got == "") || !strings.Contains(got, step.event) {
			t.Fatalf("%s: events %q, want %q", step.name, got, step.event)
		}
	}
}

// When this operator sends, as a table (#2074 item 1). gate is the active
// version from which the cell keeps the record.
func TestOperatorReportDue(t *testing.T) {
	const own = "v0.8.0"
	gate := upgradewire.OperatorVersionFSMOpsVersion
	read := func(v string, fv int) *upgradewire.Rollout {
		return &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, OperatorVersion: v, ActiveFSMOpsVersion: fv}
	}
	failed := func(fails, fv int) operatorReport {
		return operatorReport{version: own, fv: fv, fails: fails}
	}
	took := func(fv int) operatorReport { return operatorReport{version: own, ok: true, fv: fv} }
	for _, tc := range []struct {
		name  string
		ro    *upgradewire.Rollout
		last  operatorReport
		since time.Duration // from the last send
		want  bool
	}{
		{name: "never sent, no rollout", want: true},
		{name: "never sent, at the gate", ro: read("", gate), want: true},
		{name: "never sent, no active version yet", ro: read("", 0), want: true},
		{name: "never sent, below the gate", ro: read("", gate-1)},
		{name: "below the gate, a failed send long ago", ro: read("", gate-1), last: failed(1, 0), since: 24 * time.Hour},
		{name: "the cell shows it", ro: read(own, gate)},
		{name: "the cell shows it, no active version", ro: read(own, 0)},
		{name: "another release was sent", ro: read("v0.7.0", gate), last: operatorReport{version: "v0.7.0", ok: true, fv: gate}, since: time.Second, want: true},
		{name: "sent, no rollout to read", last: took(0), since: 24 * time.Hour},
		{name: "sent, the read trails", ro: read("v0.7.0", gate), last: took(gate), since: operatorReportRetry - time.Second},
		{name: "sent, the read still shows another after the wait", ro: read("v0.7.0", gate), last: took(gate), since: operatorReportRetry, want: true},
		{name: "sent, then a finalize moved the active version", ro: read("v0.7.0", gate+1), last: took(gate), since: time.Second, want: true},
		{name: "refused before any active version, the gate opened", ro: read("", gate), last: failed(9, 0), since: time.Second, want: true},
		{name: "refused at no read, the gate opened", ro: read("", gate), last: failed(9, 0), since: 0, want: true},
		{name: "failed at the gate, same read", ro: read("", gate), last: failed(9, gate), since: time.Minute},
		{name: "a lower read is not a move", ro: read("", 0), last: failed(9, gate), since: time.Minute},
		{name: "a lower read after a landed send is not a move", ro: read("v0.7.0", gate), last: took(gate + 1), since: time.Minute},
		{name: "one failure, inside the first wait", ro: read("", gate), last: failed(1, gate), since: operatorReportFirstRetry - time.Second},
		{name: "one failure, at the first wait", ro: read("", gate), last: failed(1, gate), since: operatorReportFirstRetry, want: true},
		{name: "two failures, inside the doubled wait", ro: read("", gate), last: failed(2, gate), since: 2*operatorReportFirstRetry - time.Second},
		{name: "two failures, at the doubled wait", ro: read("", gate), last: failed(2, gate), since: 2 * operatorReportFirstRetry, want: true},
		{name: "a cell that keeps refusing, inside the cap", last: failed(40, 0), since: operatorReportRetry - time.Second},
		{name: "a cell that keeps refusing, at the cap", last: failed(40, 0), since: operatorReportRetry, want: true},
		{name: "a failed send, no rollout, at the first wait", last: failed(1, 0), since: operatorReportFirstRetry, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			if tc.last.version != "" {
				tc.last.at = now.Add(-tc.since)
			}
			if got := operatorReportDue(own, tc.ro, tc.last, now); got != tc.want {
				t.Fatalf("due = %v, want %v", got, tc.want)
			}
		})
	}
}

// The wait after failed sends in a row: it starts short and doubles to
// operatorReportRetry, and never past it however long the run.
func TestOperatorReportWait(t *testing.T) {
	for _, tc := range []struct {
		fails int
		want  time.Duration
	}{
		{1, 30 * time.Second},
		{2, time.Minute},
		{3, 2 * time.Minute},
		{4, 4 * time.Minute},
		{5, 8 * time.Minute},
		{6, operatorReportRetry},
		{7, operatorReportRetry},
		{1000, operatorReportRetry},
	} {
		if got := operatorReportWait(tc.fails); got != tc.want {
			t.Errorf("operatorReportWait(%d) = %s, want %s", tc.fails, got, tc.want)
		}
	}
}

// Reads from servers that trail can go back and forth between two active
// versions. If each lower read reset what the operator saw, each higher
// one would count as a move and send at once with the failures reset: a
// send on every pass, 2880 a day per cell. Kept as the highest seen, the
// wait holds: the first send, one more for the rise to the higher
// version, then the usual waits of 30 s, 1, 2, 4 and 8 min, then 15 min.
// A day of passes each 30 s with every send failing gives 101 sends,
// against 96 a day at a flat 15 min.
func TestReportOperatorVersionBackoffHoldsOnAlternatingReads(t *testing.T) {
	old := operatorRelease
	operatorRelease = "v0.8.0"
	defer func() { operatorRelease = old }()
	gate := upgradewire.OperatorVersionFSMOpsVersion
	for _, tc := range []struct {
		name string
		fvs  [2]int // the even and the odd passes' active version
		want int
	}{
		{name: "no active version, then the gate", fvs: [2]int{0, gate}, want: 101},
		{name: "the gate, then one above", fvs: [2]int{gate, gate + 1}, want: 101},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			c := bootstrapped(remoteCluster())
			r, api, _ := clusterRig(t, c)
			r.Now = func() time.Time { return now }
			api.opReportErr = &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "no leader"}
			for i := 0; i < 2880; i++ {
				ro := &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, ActiveFSMOpsVersion: tc.fvs[i%2]}
				r.reportOperatorVersion(context.Background(), c, api, ro)
				drainRecorder(r)
				now = now.Add(30 * time.Second)
			}
			if got := len(api.opReports); got != tc.want {
				t.Fatalf("sends in a day = %d, want %d", got, tc.want)
			}
		})
	}
}

// #2074 item 1, end to end on one cell. A new cell's first rollout has no
// active version yet, so the cell refuses the sends and each wait grows.
// The finalize that brings the gate gets a send on the next pass, inside
// the last refusal's wait. A send lost at that moment goes again after
// the first short wait, not after the long one. A cell that sits below
// the gate gets no send at all, so its action log gets no refusals, and
// it gets one on the first pass after its finalize.
func TestReportOperatorVersionAfterTheGateOpens(t *testing.T) {
	old := operatorRelease
	operatorRelease = "v0.8.0"
	defer func() { operatorRelease = old }()
	gate := upgradewire.OperatorVersionFSMOpsVersion
	read := func(state string, fv int, v string) *upgradewire.Rollout {
		return &upgradewire.Rollout{ID: "r1", State: state, TargetVersion: "v0.8.0", ActiveFSMOpsVersion: fv, OperatorVersion: v}
	}
	running := func(fv int) *upgradewire.Rollout { return read(upgradewire.StateRunning, fv, "") }
	finalized := func(fv int) *upgradewire.Rollout { return read(upgradewire.StateFinalized, fv, "") }
	refused := &aerolapi.Error{Status: http.StatusConflict, Code: upgradewire.ErrCodeClusterVersion}
	type step struct {
		name    string
		advance time.Duration
		ro      *upgradewire.Rollout
		err     error
		sent    bool
		event   string
	}
	for _, sc := range []struct {
		name  string
		steps []step
	}{
		{name: "a new cell's first rollout", steps: []step{
			{name: "no active version yet: refused", ro: running(0), err: refused, sent: true},
			{name: "a refused send waits", advance: 10 * time.Second, ro: running(0)},
			{name: "and goes again after the first wait", advance: 20 * time.Second, ro: running(0), err: refused, sent: true},
			{name: "the second wait is longer", advance: 59 * time.Second, ro: running(0)},
			{name: "a third refusal", advance: time.Second, ro: running(0), err: refused, sent: true},
			{name: "its wait holds", advance: time.Minute, ro: running(0)},
			{name: "the finalize that brings the gate: sent on the next pass, lost", advance: time.Second, ro: finalized(gate),
				err: &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "no leader"}, sent: true, event: "tries again in 30s"},
			{name: "the lost send waits the first wait only", advance: 29 * time.Second, ro: finalized(gate)},
			{name: "and lands", advance: time.Second, ro: finalized(gate), sent: true},
			{name: "the read shows it", advance: time.Minute, ro: read(upgradewire.StateFinalized, gate, "v0.8.0")},
		}},
		{name: "a cell below the gate", steps: []step{
			{name: "nothing sent", ro: finalized(gate - 1)},
			{name: "a day later, nothing sent", advance: 24 * time.Hour, ro: finalized(gate - 1)},
			{name: "the rollout to the gate runs, still below", advance: time.Hour, ro: running(gate - 1)},
			{name: "its finalize: sent on the next pass", advance: 30 * time.Second, ro: finalized(gate), sent: true},
			{name: "the read shows it", advance: 30 * time.Second, ro: read(upgradewire.StateFinalized, gate, "v0.8.0")},
		}},
	} {
		t.Run(sc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			c := bootstrapped(remoteCluster())
			r, api, _ := clusterRig(t, c)
			r.Now = func() time.Time { return now }
			for _, st := range sc.steps {
				now = now.Add(st.advance)
				api.opReportErr = st.err
				before := len(api.opReports)
				drainRecorder(r)
				r.reportOperatorVersion(context.Background(), c, api, st.ro)
				if sent := len(api.opReports) > before; sent != st.sent {
					t.Fatalf("%s: sent = %v, want %v", st.name, sent, st.sent)
				}
				got := strings.Join(drainRecorder(r), "\n")
				if (st.event == "") != (got == "") || !strings.Contains(got, st.event) {
					t.Fatalf("%s: events %q, want %q", st.name, got, st.event)
				}
			}
		})
	}
}

// The upgrade step sends it on a remote cell only, and reads the record
// before it drops a servers-only rollout of Aerol's. It sends nothing
// while the read shows the cell below the gate.
func TestReconcileUpgradeReportsTheOperatorVersionOnARemoteCell(t *testing.T) {
	old := operatorRelease
	operatorRelease = "v0.8.0"
	defer func() { operatorRelease = old }()
	for _, tc := range []struct {
		name   string
		remote bool
		ro     *upgradewire.Rollout
		want   int
	}{
		{name: "a remote cell during Aerol's servers-only rollout", remote: true, want: 1,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade, TargetVersion: "v0.9.0", PreviousVersion: "v0.8.0", Scope: upgradewire.ScopeServers}},
		{name: "a remote cell that shows it", remote: true,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0", OperatorVersion: "v0.8.0"}},
		{name: "a cell of its own", ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0"}},
		{name: "a remote cell below the gate", remote: true,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0", ActiveFSMOpsVersion: upgradewire.OperatorVersionFSMOpsVersion - 1}},
		{name: "a remote cell at the gate", remote: true, want: 1,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0", ActiveFSMOpsVersion: upgradewire.OperatorVersionFSMOpsVersion}},
		{name: "Aerol's servers-only rollout below the gate", remote: true,
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade, TargetVersion: "v0.9.0", PreviousVersion: "v0.8.0", Scope: upgradewire.ScopeServers, ActiveFSMOpsVersion: upgradewire.OperatorVersionFSMOpsVersion - 1}},
		{name: "a cell of its own at the gate",
			ro: &upgradewire.Rollout{ID: "r1", State: upgradewire.StateFinalized, TargetVersion: "v0.8.0", ActiveFSMOpsVersion: upgradewire.OperatorVersionFSMOpsVersion}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			if tc.remote {
				c = bootstrapped(remoteCluster())
			}
			c.Spec.Version, c.Status.Version = "v0.8.0", "v0.8.0"
			r, api, _ := clusterRig(t, c)
			api.rollout = tc.ro
			if err := r.reconcileUpgrade(context.Background(), c, api, nil); err != nil {
				t.Fatal(err)
			}
			if len(api.opReports) != tc.want {
				t.Fatalf("reports = %v, want %d", api.opReports, tc.want)
			}
		})
	}
}
