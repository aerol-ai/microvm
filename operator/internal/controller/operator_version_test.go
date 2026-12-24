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
// tried again after operatorReportRetry. Only a failure the cell would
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
		{name: "a failed send waits too", advance: time.Minute, ro: read("v0.7.0")},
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

// The upgrade step sends it on a remote cell only, and reads the record
// before it drops a servers-only rollout of Aerol's.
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
