package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// proofConfirmCluster is a remote cell's node: the delete records in
// deleted, and the ones that wait for this node in rows, served a page at
// a time.
type proofConfirmCluster struct {
	*deletedLifecycleCluster
	awaits     bool
	rows       []cluster.DestroyedRow
	pageSize   int
	moreEmpty  bool
	readErr    error
	confirmErr error
	afters     []cluster.DestroyedRow
	confirmed  []cluster.DestroyedRow
	confirms   int
}

func (c *proofConfirmCluster) AwaitsDeleteConfirms() bool { return c.awaits }

func (c *proofConfirmCluster) DeleteProofsAwaiting(_ context.Context, after cluster.DestroyedRow, limit int) (cluster.DeleteProofsPage, error) {
	c.afters = append(c.afters, after)
	if c.readErr != nil {
		return cluster.DeleteProofsPage{}, c.readErr
	}
	if c.moreEmpty {
		return cluster.DeleteProofsPage{More: true}, nil
	}
	size := limit
	if c.pageSize > 0 {
		size = c.pageSize
	}
	start := 0
	if after != (cluster.DestroyedRow{}) {
		start = slices.Index(c.rows, after) + 1
	}
	end := min(start+size, len(c.rows))
	return cluster.DeleteProofsPage{Rows: slices.Clone(c.rows[start:end]), More: end < len(c.rows)}, nil
}

func (c *proofConfirmCluster) ConfirmDestroyed(_ context.Context, rows []cluster.DestroyedRow) error {
	c.confirms++
	if c.confirmErr != nil {
		return c.confirmErr
	}
	c.confirmed = append(c.confirmed, rows...)
	return nil
}

func destroyedRow(id string) cluster.DestroyedRow {
	return cluster.DestroyedRow{SandboxID: id, IncarnationID: "inc-" + id}
}

// confirmCounts reads the pass's counters, for deltas.
func confirmCounts() [3]int64 {
	return [3]int64{
		restoreMetric(clusterDeleteProofConfirms, deleteProofConfirmed),
		restoreMetric(clusterDeleteProofConfirms, deleteProofCopyHere),
		restoreMetric(clusterDeleteProofConfirms, deleteProofFailed),
	}
}

func confirmDelta(before [3]int64) [3]int64 {
	after := confirmCounts()
	return [3]int64{after[0] - before[0], after[1] - before[1], after[2] - before[2]}
}

// TestConfirmDeleteProofsPass: the pass confirms each record whose
// lifetime this node holds no copy of, keeps the ones it still holds,
// reads a page at a time, and changes nothing when a read or a confirm
// fails. Off a remote cell it never asks.
func TestConfirmDeleteProofsPass(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	now := time.Now().UTC()
	seedReplayRow(t, st, "sb-same", "inc-sb-same", now)
	seedReplayRow(t, st, "sb-other", "inc-of-a-new-lifetime", now)
	seedReplayRow(t, st, "sb-noinc", "", now)
	if err := st.Create(ctx, &models.Sandbox{ID: "sb-destroyed", Image: "alpine", Status: models.SandboxStatusDestroyed,
		Runtime: models.RuntimeDocker, AuditIncarnationID: "inc-sb-destroyed", CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
		t.Fatal(err)
	}
	all := []cluster.DestroyedRow{destroyedRow("sb-destroyed"), destroyedRow("sb-gone"), destroyedRow("sb-noinc"),
		destroyedRow("sb-other"), destroyedRow("sb-same")}

	c := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), awaits: true, rows: all, pageSize: 2}
	svc.AttachCluster(c)
	before := confirmCounts()
	if err := svc.confirmDeleteProofsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	wantConfirmed := []cluster.DestroyedRow{destroyedRow("sb-destroyed"), destroyedRow("sb-gone"), destroyedRow("sb-other")}
	if !slices.Equal(c.confirmed, wantConfirmed) {
		t.Fatalf("confirmed %v, want %v", c.confirmed, wantConfirmed)
	}
	if want := []cluster.DestroyedRow{{}, all[1], all[3]}; !slices.Equal(c.afters, want) {
		t.Fatalf("pages read after %v, want %v", c.afters, want)
	}
	// Page 2 holds sb-noinc and sb-other: one confirm. Page 3 holds only a
	// copy: no confirm.
	if c.confirms != 2 {
		t.Fatalf("%d confirms, want one per page with a row to confirm", c.confirms)
	}
	if d := confirmDelta(before); d != [3]int64{3, 2, 0} {
		t.Fatalf("counters moved by %v", d)
	}

	for _, tc := range []struct {
		name    string
		setup   func(c *proofConfirmCluster)
		reads   int
		wantErr bool
		failed  int64
	}{
		{name: "a read that fails", setup: func(c *proofConfirmCluster) { c.readErr = errors.New("no leader") }, reads: 1, wantErr: true, failed: 1},
		{name: "a confirm that fails", setup: func(c *proofConfirmCluster) { c.confirmErr = errors.New("no quorum") }, reads: 1, wantErr: true, failed: 1},
		{name: "more with an empty page ends the pass", setup: func(c *proofConfirmCluster) { c.moreEmpty = true }, reads: 1},
		{name: "a node no record waits for", setup: func(c *proofConfirmCluster) { c.awaits = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), awaits: true, rows: all}
			tc.setup(c)
			svc.AttachCluster(c)
			before := confirmCounts()
			if err := svc.confirmDeleteProofsOnce(ctx); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			svc.confirmDeleteProofs(ctx)
			if len(c.afters) != 2*tc.reads || len(c.confirmed) != 0 {
				t.Fatalf("read %d times, confirmed %v", len(c.afters), c.confirmed)
			}
			if d := confirmDelta(before); d[2] != tc.failed {
				t.Fatalf("failed counter moved by %d, want %d", d[2], tc.failed)
			}
		})
	}

	// A pass reads at most deleteProofConfirmMaxPages pages; the rest wait
	// for the next one.
	many := make([]cluster.DestroyedRow, deleteProofConfirmMaxPages+1)
	for i := range many {
		many[i] = destroyedRow(fmt.Sprintf("sb-many-%04d", i))
	}
	big := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), awaits: true, rows: many, pageSize: 1}
	svc.AttachCluster(big)
	if err := svc.confirmDeleteProofsOnce(ctx); err != nil || len(big.confirmed) != deleteProofConfirmMaxPages {
		t.Fatalf("confirmed %d (%v), want the page cap of %d", len(big.confirmed), err, deleteProofConfirmMaxPages)
	}

	// Cluster mode off, or a node whose client has no delete proofs: no
	// read at all.
	off := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), awaits: true, rows: all}
	svc.AttachCluster(off)
	svc.cfg.EnableCluster = false
	if err := svc.confirmDeleteProofsOnce(ctx); err != nil || len(off.afters) != 0 {
		t.Fatalf("cluster off: read %d times, %v", len(off.afters), err)
	}
	svc.cfg.EnableCluster = true
	svc.AttachCluster(cluster.NewNoop("self", "http://self", ""))
	if err := svc.confirmDeleteProofsOnce(ctx); err != nil {
		t.Fatalf("a client with no delete proofs: %v", err)
	}
}

// TestConfirmDeleteProofsStoreError: a local read that fails stops the
// pass before any confirm, so no proof ends on a guess.
func TestConfirmDeleteProofsStoreError(t *testing.T) {
	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	svc.cfg.EnableCluster = true
	c := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), awaits: true,
		rows: []cluster.DestroyedRow{destroyedRow("sb-1")}}
	svc.AttachCluster(c)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.confirmDeleteProofsOnce(context.Background()); err == nil || c.confirms != 0 {
		t.Fatalf("a failed local read: err %v, %d confirms", err, c.confirms)
	}
}

// TestWorkerCutOffTwoHoursDestroysDeletedSandboxes is N1's test (plan
// Phase 3 item 7): a worker cut off for 2 h comes back to a cell that
// passed its record cap and its grace while users deleted two of its
// sandboxes. The records wait for the worker, so its first Reconcile
// destroys both copies on proof, the young one included, and then tells
// the cell, which ends the wait. Without the record (what the cap and the
// grace leave today) the young copy would be placed again.
func TestWorkerCutOffTwoHoursDestroysDeletedSandboxes(t *testing.T) {
	run := func(t *testing.T, kept bool) (*proofConfirmCluster, *store.Store) {
		t.Helper()
		ctx := context.Background()
		svc, _, st := newCapacityHarness(t, map[string]*models.SandboxRuntimeState{
			"sb-young": {SandboxID: "sb-young", ContainerID: "ctr-sb-young", Status: models.SandboxStatusStarted},
			"sb-old":   {SandboxID: "sb-old", ContainerID: "ctr-sb-old", Status: models.SandboxStatusStarted},
		}, nil)
		svc.cfg.EnableCluster = true
		svc.cfg.AuditDeletedGrace = time.Hour
		svc.secretAudit = &memSecretAuditSink{}
		svc.secretAuditOnce.Do(func() {})
		deleted := map[string]string{}
		var waiting []cluster.DestroyedRow
		if kept {
			deleted = map[string]string{"sb-young": "inc-sb-young", "sb-old": "inc-sb-old"}
			waiting = []cluster.DestroyedRow{destroyedRow("sb-old"), destroyedRow("sb-young")}
		}
		c := &proofConfirmCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(deleted), awaits: true, rows: waiting}
		svc.AttachCluster(c)
		now := time.Now().UTC()
		// Created 10 min before the cut: younger than the grace.
		seedReplayRow(t, st, "sb-young", "inc-sb-young", now.Add(-10*time.Minute))
		seedReplayRow(t, st, "sb-old", "inc-sb-old", now.Add(-3*time.Hour))
		if err := svc.Reconcile(ctx); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		return c, st
	}

	c, st := run(t, true)
	for _, id := range []string{"sb-young", "sb-old"} {
		if _, err := st.Get(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s's copy is still here: %v", id, err)
		}
	}
	if ids := c.assertedIDs(); len(ids) != 0 {
		t.Fatalf("deleted sandboxes were placed again: %v", ids)
	}
	if want := []cluster.DestroyedRow{destroyedRow("sb-old"), destroyedRow("sb-young")}; !slices.Equal(c.confirmed, want) {
		t.Fatalf("confirmed %v, want %v", c.confirmed, want)
	}

	c, st = run(t, false)
	if ids := c.assertedIDs(); !slices.Equal(ids, []string{"sb-young"}) {
		t.Fatalf("with no record the young copy is %v, want placed again (the gap)", ids)
	}
	if _, err := st.Get(context.Background(), "sb-young"); err != nil {
		t.Fatalf("with no record the young copy was removed: %v", err)
	}
}

// deniedReleaseCluster is a server whose leader releases deleted nodes'
// waits (cluster.DeniedDeleteProofReleaser).
type deniedReleaseCluster struct {
	*deletedLifecycleCluster
	n   int
	err error
	// calls is atomic: the maintenance loop's goroutine counts, the test reads.
	calls atomic.Int32
}

func (c *deniedReleaseCluster) ReleaseDeniedDeleteProofs(context.Context) (int, error) {
	c.calls.Add(1)
	return c.n, c.err
}

// TestReleaseDeniedDeleteProofsTick: the maintenance tick asks the cluster
// to end deleted nodes' waits only in cluster mode, and only of a client
// that can; it logs what it released and a failure, and never stops.
func TestReleaseDeniedDeleteProofsTick(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))

	c := &deniedReleaseCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil), n: 3}
	svc.AttachCluster(c)
	svc.cfg.EnableCluster = false
	svc.releaseDeniedDeleteProofs(ctx)
	if c.calls.Load() != 0 {
		t.Fatalf("cluster mode off: %d calls", c.calls.Load())
	}
	svc.cfg.EnableCluster = true
	svc.releaseDeniedDeleteProofs(ctx)
	if c.calls.Load() != 1 || !strings.Contains(logs.String(), "ended the delete-record waits of deleted nodes") {
		t.Fatalf("calls %d, logs %q", c.calls.Load(), logs.String())
	}
	c.n, c.err = 1, errors.New("no leader")
	svc.releaseDeniedDeleteProofs(ctx)
	if c.calls.Load() != 2 || !strings.Contains(logs.String(), "could not end the delete-record waits") {
		t.Fatalf("calls %d, logs %q", c.calls.Load(), logs.String())
	}
	// A client that cannot release (a worker's agent) is not asked.
	svc.AttachCluster(newDeletedLifecycleCluster(nil))
	svc.releaseDeniedDeleteProofs(ctx)
	var nilSvc *Service
	nilSvc.releaseDeniedDeleteProofs(ctx)
}

// TestMaintenanceLoopReleasesDeniedDeleteProofs: the maintenance loop asks
// the leader to end deleted nodes' waits once at start and again on each
// prune tick (secretTombPruneInterval), whatever the grace is. synctest
// runs the ten minutes on a fake clock.
func TestMaintenanceLoopReleasesDeniedDeleteProofs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "state.db")
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		c := &deniedReleaseCluster{deletedLifecycleCluster: newDeletedLifecycleCluster(nil)}
		svc := &Service{
			cfg:     config.Config{DBPath: dbPath, EnableCluster: true, SecretTombRetentionDays: 1},
			store:   st,
			cluster: c,
			logger:  slog.New(slog.DiscardHandler),
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		svc.StartSecretDeleteOutboxReconcile(ctx)
		synctest.Wait()
		if c.calls.Load() != 1 {
			t.Fatalf("at start the loop asked %d times, want 1", c.calls.Load())
		}
		time.Sleep(secretTombPruneInterval + time.Second)
		synctest.Wait()
		if c.calls.Load() != 2 {
			t.Fatalf("after one prune tick the loop asked %d times, want 2", c.calls.Load())
		}
		cancel()
		synctest.Wait()
	})
}
