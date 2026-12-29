package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// The clients of nodes that hold sandboxes send the held list; Noop does
// not.
var (
	_ restoreHoldReportClient = (*cluster.Agent)(nil)
	_ restoreHoldReportClient = (*cluster.Cluster)(nil)
)

// reportCluster is a releaseCluster that also takes held lists.
type reportCluster struct {
	*releaseCluster
	rmu       sync.Mutex
	supported bool
	err       error
	sent      []cluster.RestoreHoldReport
}

func newReportCluster(gen string) *reportCluster {
	return &reportCluster{releaseCluster: newReleaseCluster(gen), supported: true}
}

func (c *reportCluster) RestoreHoldReportSupported() bool {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.supported
}

func (c *reportCluster) ReportRestoreHolds(_ context.Context, r cluster.RestoreHoldReport) error {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.sent = append(c.sent, r)
	return nil
}

func (c *reportCluster) reports() []cluster.RestoreHoldReport {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return append([]cluster.RestoreHoldReport(nil), c.sent...)
}

// TestRestoreHoldReportTick (plans/cell-generation-id.md, section 11.4): a
// node sends its whole list when it changed, and nothing while it did not;
// waits for the control plane's build; retries a failed send; sends an
// empty list once its holds end, and after a restart only if it ever held a
// row under the current id.
func TestRestoreHoldReportTick(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-1": "inc-1", "sb-2": "inc-2"})
	now := time.Now()
	c := newReportCluster(genB)
	var rep restoreHoldReporter

	c.supported = false
	version := restoreMetric(restoreHoldReports, "version")
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	if len(c.reports()) != 0 || restoreMetric(restoreHoldReports, "version") != version+1 {
		t.Fatal("a list went to a control plane that does not apply it")
	}
	if restoreHoldOldest.Value() < 0 {
		t.Fatalf("oldest = %d", restoreHoldOldest.Value())
	}

	c.supported = true
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	sent := c.reports()
	if len(sent) != 1 || sent[0].Generation != genB || sent[0].Total != 2 || len(sent[0].Rows) != 2 {
		t.Fatalf("sent %+v", sent)
	}
	r := sent[0].Rows[0]
	if r.SandboxID != "sb-1" || r.IncarnationID != "inc-1" || r.Reason != store.RestoreHoldPending ||
		r.GenerationFrom != genA || !r.Running || r.CreatedUnix == 0 || r.HeldUnix == 0 {
		t.Fatalf("row = %+v", r)
	}
	svc.restoreHoldReportTick(ctx, c, &rep, now.Add(time.Minute))
	if len(c.reports()) != 1 {
		t.Fatal("an unchanged list was sent again")
	}

	// The cell moved on to a newer restore this node has not confirmed:
	// its holds are under the older id, so they are not this id's list,
	// and the node never held a row under it (#2189 review, C8).
	newer := newReportCluster(genC)
	var other restoreHoldReporter
	svc.restoreHoldReportTick(ctx, newer, &other, now)
	if got := newer.reports(); len(got) != 0 {
		t.Fatalf("holds of an older id went out under the newer one: %+v", got)
	}

	// A new reason is a new list. A failed send retries on the next tick.
	if err := st.SetRestoreHoldReasons(ctx, genB, map[string]string{"sb-1": store.RestoreHoldUnplaced}); err != nil {
		t.Fatal(err)
	}
	c.err = errors.New("no leader")
	failed := restoreMetric(restoreHoldReports, "send")
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	if restoreMetric(restoreHoldReports, "send") != failed+1 || len(c.reports()) != 1 {
		t.Fatal("a failed send was not counted")
	}
	c.err = nil
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	if sent := c.reports(); len(sent) != 2 || sent[1].Rows[0].Reason != store.RestoreHoldUnplaced {
		t.Fatalf("the retry sent %+v", sent)
	}

	// Every hold ends: one empty list clears the node's in the cell.
	if _, err := st.ReleaseRestoreHolds(ctx, genB, map[string]string{"sb-1": store.RestoreHoldReleasedPlaced, "sb-2": store.RestoreHoldReleasedPlaced}); err != nil {
		t.Fatal(err)
	}
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	svc.restoreHoldReportTick(ctx, c, &rep, now)
	if sent := c.reports(); len(sent) != 3 || sent[2].Total != 0 || len(sent[2].Rows) != 0 {
		t.Fatalf("after the holds ended: %+v", sent)
	}
	if restoreHoldOldest.Value() != 0 {
		t.Fatalf("oldest with no holds = %d", restoreHoldOldest.Value())
	}

	// A restart: the node held rows under this id, so it sends one empty
	// list, in case one it sent before the restart is still in the cell.
	var restarted restoreHoldReporter
	svc.restoreHoldReportTick(ctx, c, &restarted, now)
	svc.restoreHoldReportTick(ctx, c, &restarted, now)
	if sent := c.reports(); len(sent) != 4 || sent[3].Total != 0 {
		t.Fatalf("after a restart: %d lists", len(sent))
	}
	// A node that never held a row under the id sends nothing.
	c.gen = genC
	svc.restoreHoldReportTick(ctx, c, &restarted, now)
	if len(c.reports()) != 4 || !restarted.known || restarted.gen != genC {
		t.Fatalf("a node with no holds under the id: %+v", restarted)
	}
	// No id: nothing.
	c.gen = ""
	svc.restoreHoldReportTick(ctx, c, &restoreHoldReporter{}, now)
	if len(c.reports()) != 4 {
		t.Fatal("a list with no id")
	}
	// A failed store read changes nothing.
	c.gen = genB
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	storeFails := restoreMetric(restoreHoldReports, "store")
	svc.restoreHoldReportTick(cancelled, c, &restoreHoldReporter{}, now)
	if restoreMetric(restoreHoldReports, "store") != storeFails+1 || len(c.reports()) != 4 {
		t.Fatal("a failed store read")
	}
}

// TestRestoreHoldReportReadsOnlyTheHeldRows (#2213): every tick with a hold
// open builds the list, so it reads the held sandboxes only, not every row
// on the node. Here a row made after the reset, so not held, cannot be
// decoded by a whole-table read (store.List); the list still goes out,
// with the held row's facts.
func TestRestoreHoldReportReadsOnlyTheHeldRows(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, dbPath, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-held": "inc-held"})
	seedReplayRow(t, st, "sb-later", "inc-later", time.Now())
	raw, err := sql.Open("sqlite3", dbPath+"?_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.ExecContext(ctx, `UPDATE sandboxes SET tags_json = 'not json' WHERE id = 'sb-later'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.List(ctx); err == nil {
		t.Fatal("precondition: a whole-table read must fail on sb-later")
	}
	c := newReportCluster(genB)
	var rep restoreHoldReporter
	storeFails := restoreMetric(restoreHoldReports, "store")
	svc.restoreHoldReportTick(ctx, c, &rep, time.Now())
	if n := restoreMetric(restoreHoldReports, "store") - storeFails; n != 0 {
		t.Fatalf("the tick failed %d store reads: it read more than the held rows", n)
	}
	sent := c.reports()
	if len(sent) != 1 || sent[0].Total != 1 || len(sent[0].Rows) != 1 {
		t.Fatalf("sent %+v", sent)
	}
	if r := sent[0].Rows[0]; r.SandboxID != "sb-held" || !r.Running || r.CreatedUnix == 0 {
		t.Fatalf("row = %+v", r)
	}
}

// TestRestoreHoldReportCapsTheList: past the cap the list carries the count
// and the first rows by sandbox id. A field over its bound is left out of
// the row, not the whole list.
// An unproven copy's hold (N1 point 1) goes in the node's held list like
// a restore's: under the cell id it was held for, with its own reason and
// no id it came from, so the admin sees it in aerolvm unplaced list.
func TestRestoreHoldReportCarriesAnUnprovenCopy(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	seedReplayRow(t, st, "sb-old", "inc-old", time.Now().Add(-2*time.Hour))
	if opened, err := st.HoldUnprovenCopy(ctx, "sb-old", "inc-old", genB, time.Now()); !opened || err != nil {
		t.Fatalf("hold = %v, %v", opened, err)
	}
	c := newReportCluster(genB)
	var rep restoreHoldReporter
	svc.restoreHoldReportTick(ctx, c, &rep, time.Now())
	sent := c.reports()
	if len(sent) != 1 || sent[0].Generation != genB || sent[0].Total != 1 || len(sent[0].Rows) != 1 {
		t.Fatalf("sent %+v", sent)
	}
	if r := sent[0].Rows[0]; r.SandboxID != "sb-old" || r.IncarnationID != "inc-old" || r.Reason != store.RestoreHoldUnproven ||
		r.GenerationFrom != "" || !r.Running || r.HeldUnix == 0 {
		t.Fatalf("row = %+v", r)
	}
}

func TestRestoreHoldReportCapsTheList(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	rows := map[string]string{}
	for i := range cluster.MaxRestoreHoldReportRows + 2 {
		rows[fmt.Sprintf("sb-%05d", i)] = fmt.Sprintf("inc-%d", i)
	}
	holdAfterReset(t, st, rows)
	holds, err := st.OpenRestoreHolds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	report, err := svc.restoreHoldReport(ctx, genB, holds, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != len(rows) || len(report.Rows) != cluster.MaxRestoreHoldReportRows || report.Rows[0].SandboxID != "sb-00000" {
		t.Fatalf("total %d, rows %d, first %q", report.Total, len(report.Rows), report.Rows[0].SandboxID)
	}
	if fitHoldField(strings.Repeat("x", cluster.MaxRestoreHoldField+1)) != "" || fitHoldField("acct-1") != "acct-1" {
		t.Fatal("fitHoldField")
	}
	// A hold whose sandbox row is gone still lists, with what the hold knows.
	report, err = svc.restoreHoldReport(ctx, genB, []store.RestoreHold{{SandboxID: "sb-gone", Reason: store.RestoreHoldUnplaced, HeldAt: time.Now()}}, time.Now())
	if err != nil || len(report.Rows) != 1 || report.Rows[0].Running || report.Rows[0].CreatedUnix != 0 {
		t.Fatalf("a hold with no row = %+v, %v", report, err)
	}
}

// TestStartRestoreHoldReport: the release pass's start starts the list's
// loop too, on a client that sends lists; it sends at once and stops with
// its context.
func TestStartRestoreHoldReport(t *testing.T) {
	prev := restoreHoldReportEvery
	t.Cleanup(func() { restoreHoldReportEvery = prev })
	restoreHoldReportEvery = 10 * time.Millisecond
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
	c := newReportCluster(genB)
	c.supported = false
	svc.cfg.EnableCluster = true
	svc.AttachCluster(c)
	version := restoreMetric(restoreHoldReports, "version")
	cancel := startRestoreHoldLoops(t, svc)
	waitRelease(t, func() bool { return restoreMetric(restoreHoldReports, "version") > version })
	c.rmu.Lock()
	c.supported = true
	c.rmu.Unlock()
	waitRelease(t, func() bool { return len(c.reports()) > 0 })
	if got := c.reports()[0]; got.Total != 1 || got.Rows[0].SandboxID != "sb-1" {
		t.Fatalf("sent %+v", got)
	}
	cancel()
	waitRestoreHoldLoops(t, svc)
}

// cancelGenCluster ends the tick's context when the tick reads the cell's
// id: every store read after that fails.
type cancelGenCluster struct {
	*reportCluster
	cancel context.CancelFunc
}

func (c *cancelGenCluster) CellGeneration() string {
	c.cancel()
	return c.reportCluster.CellGeneration()
}

// TestRestoreHoldReportStoreReads: a store read that fails after the
// holds are read sends nothing and leaves the digest, so the next tick
// tries again: with holds (the sandbox list) and without (the ever-held
// read).
func TestRestoreHoldReportStoreReads(t *testing.T) {
	for _, held := range []bool{true, false} {
		svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
		if held {
			holdAfterReset(t, st, map[string]string{"sb-1": "inc-1"})
		}
		ctx, cancel := context.WithCancel(context.Background())
		c := &cancelGenCluster{reportCluster: newReportCluster(genB), cancel: cancel}
		var rep restoreHoldReporter
		failed := restoreMetric(restoreHoldReports, "store")
		svc.restoreHoldReportTick(ctx, c, &rep, time.Now())
		if len(c.reports()) != 0 || rep.known || restoreMetric(restoreHoldReports, "store") != failed+1 {
			t.Fatalf("held=%v: sent %v, known %v, store failures %d", held, c.reports(), rep.known, restoreMetric(restoreHoldReports, "store")-failed)
		}
	}
}

// The unknown-incarnation reason (C1 review, P3-3) is set by the release
// pass for a row placed here with no incarnation to compare.
func TestRestoreHoldReleaseUnknownIncarnation(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	holdAfterReset(t, st, map[string]string{"sb-noinc-here": "", "sb-cell-noinc": "inc-1"})
	c := newReleaseCluster(genB)
	c.placed = map[string]cluster.Placement{
		"sb-noinc-here": {SandboxID: "sb-noinc-here", OwnerNodeID: "node-a", Version: 9},
		"sb-cell-noinc": {SandboxID: "sb-cell-noinc", OwnerNodeID: "node-a", Version: 10},
	}
	if svc.restoreHoldReleasePass(ctx, c) {
		t.Fatal("a pass with every row decided asks to go again")
	}
	requireHold(t, st, "sb-noinc-here", store.RestoreHoldOpen, store.RestoreHoldUnknownIncarnation)
	requireHold(t, st, "sb-cell-noinc", store.RestoreHoldOpen, store.RestoreHoldUnknownIncarnation)
	if v := restoreMetric(restoreHoldsGauge, store.RestoreHoldUnknownIncarnation); v != 2 {
		t.Fatalf("gauge{unknown_incarnation} = %d", v)
	}
}
