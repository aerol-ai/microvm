package upgradewire

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// A rollout gives the pre-step a quarter of its node timeout: 2m30s with
// the default 10 minutes.
func TestUpgradePrepareBudgetFor(t *testing.T) {
	for _, tc := range []struct {
		timeout, want time.Duration
	}{
		{0, 150 * time.Second},
		{-time.Second, 150 * time.Second},
		{DefaultNodeTimeout, 150 * time.Second},
		{4 * time.Minute, time.Minute},
		{40 * time.Minute, 10 * time.Minute},
	} {
		if got := UpgradePrepareBudgetFor(tc.timeout); got != tc.want {
			t.Errorf("UpgradePrepareBudgetFor(%s) = %s, want %s", tc.timeout, got, tc.want)
		}
	}
	if DefaultUpgradePrepareBudget != 150*time.Second {
		t.Fatalf("DefaultUpgradePrepareBudget = %s", DefaultUpgradePrepareBudget)
	}
}

func TestUpgradePrepareRequestCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		req     UpgradePrepareRequest
		want    time.Duration
		wantErr string
	}{
		{name: "empty is the default", req: UpgradePrepareRequest{}, want: DefaultUpgradePrepareBudget},
		{name: "a budget", req: UpgradePrepareRequest{Budget: " 90s ", Op: "swap-v0.7.12"}, want: 90 * time.Second},
		{name: "not a duration", req: UpgradePrepareRequest{Budget: "soon"}, wantErr: `budget "soon"`},
		{name: "zero", req: UpgradePrepareRequest{Budget: "0s"}, wantErr: "not a positive duration"},
		{name: "negative", req: UpgradePrepareRequest{Budget: "-1m"}, wantErr: "not a positive duration"},
		{name: "bad op", req: UpgradePrepareRequest{Op: "../x"}, wantErr: `op "../x"`},
		{name: "op too long", req: UpgradePrepareRequest{Op: strings.Repeat("a", 65)}, wantErr: "op"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.req.Check()
			if tc.wantErr != "" {
				if !errors.Is(err, ErrBadUpgradePrepareRequest) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Check = %s, %v; want %s", got, err, tc.want)
			}
		})
	}
}

// The JSON names are the contract between sandboxd, the upgrader, the CLI
// and the operator, which may run different builds.
func TestUpgradePrepareWireNames(t *testing.T) {
	b, err := json.Marshal(UpgradePrepareRequest{Budget: "2m30s", Op: "op-1"})
	if err != nil || string(b) != `{"budget":"2m30s","op":"op-1"}` {
		t.Fatalf("request JSON = %s, %v", b, err)
	}
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	st := UpgradePrepareStatus{Op: "op-1", State: PrepareDone, Budget: "2m30s", StartedAt: at, FinishedAt: &at,
		Found: 6, AlreadyTried: 3, Flushed: 1, Unflushed: 1, Skipped: 1, Failed: 1, Left: 2, LeftSandboxes: []string{"sb-3", "sb-4"}, BudgetEnded: true,
		RunError: "no list", Current: "sb-1",
		Failures: []UpgradePrepareFailure{{SandboxID: "sb-2", Error: "boom", Running: true}}}
	b, err = json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"op":"op-1","state":"done","budget":"2m30s","started_at":"2026-12-10T00:00:00Z","finished_at":"2026-12-10T00:00:00Z",` +
		`"found":6,"already_tried":3,"flushed":1,"unflushed":1,"skipped":1,"failed":1,"left":2,"left_sandboxes":["sb-3","sb-4"],"budget_ended":true,` +
		`"run_error":"no list","current":"sb-1","failures":[{"sandbox_id":"sb-2","error":"boom","running":true}]}`
	if string(b) != want {
		t.Fatalf("status JSON\n got %s\nwant %s", b, want)
	}
	if got := ClusterNodeUpgradePreparePath("wkr-1"); got != "/v1/cluster/nodes/wkr-1/upgrade-prepare" {
		t.Fatalf("cluster path = %s", got)
	}
}

func TestUpgradePrepareSummary(t *testing.T) {
	st := UpgradePrepareStatus{Budget: "2m30s", Found: 5, Flushed: 2, Unflushed: 1, Skipped: 0, Failed: 1, Left: 1}
	want := "5 stopped sandboxes needed a flush: 2 flushed, 1 still unflushed, 0 skipped, 1 failed, 1 left"
	if got := st.Summary(); got != want {
		t.Fatalf("Summary = %q", got)
	}
	st.BudgetEnded, st.AlreadyTried = true, 2
	if got := st.Summary(); got != want+"; 2 already tried (the 2m30s budget ran out)" {
		t.Fatalf("Summary = %q", got)
	}
	st = UpgradePrepareStatus{RunError: "read the placements: down"}
	if got := st.Summary(); !strings.HasSuffix(got, " (read the placements: down)") {
		t.Fatalf("Summary = %q", got)
	}
	// The sandboxes left are named; past the cap, counted.
	st = UpgradePrepareStatus{Budget: "30s", Found: 3, Flushed: 1, Left: 2, LeftSandboxes: []string{"sb-b", "sb-c"}, BudgetEnded: true}
	if got := st.Summary(); !strings.HasSuffix(got, "2 left; left: sb-b, sb-c (the 30s budget ran out)") {
		t.Fatalf("Summary = %q", got)
	}
	st.Left = 25
	if got := st.Summary(); !strings.Contains(got, "; left: sb-b, sb-c and 23 more (") {
		t.Fatalf("Summary = %q", got)
	}
}

// A done run is unfinished when it left sandboxes or could not run: the
// same op then starts a new run for the rest.
func TestUpgradePrepareUnfinished(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   UpgradePrepareStatus
		want bool
	}{
		{"done, every sandbox reached", UpgradePrepareStatus{State: PrepareDone, Found: 2, Flushed: 2}, false},
		{"done, some left", UpgradePrepareStatus{State: PrepareDone, Found: 2, Flushed: 1, Left: 1}, true},
		{"done, could not run", UpgradePrepareStatus{State: PrepareDone, RunError: "no list"}, true},
		{"running, some left so far", UpgradePrepareStatus{State: PrepareRunning, Left: 1}, false},
	} {
		if got := tc.st.Unfinished(); got != tc.want {
			t.Errorf("%s: Unfinished = %v, want %v", tc.name, got, tc.want)
		}
	}
}
