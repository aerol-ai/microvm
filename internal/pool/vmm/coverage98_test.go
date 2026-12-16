package vmm

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
)

func TestSetDepthIgnoresAnEmptyTemplate(t *testing.T) {
	p, _ := newTestPool(t)
	p.SetDepth("", 4)
	p.depthMu.Lock()
	defer p.depthMu.Unlock()
	if _, ok := p.depthByTemplate[""]; ok {
		t.Fatal("an empty template id was recorded")
	}
}

func TestRefillTemplateListFailure(t *testing.T) {
	// The tap pool is empty, so the capacity guard does not apply, and a
	// blank template id is refused by the list. The spawner must not run.
	p, _ := newTestPool(t)
	p.SetDefaultDepth(1)
	sp := &fakeSpawner{}
	p.refillTemplate(context.Background(), TemplateWarmInput{TemplateID: " "}, sp, time.Second)
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if len(sp.calls) != 0 {
		t.Fatalf("spawned %d slots after a list failure", len(sp.calls))
	}
}

// rowDeletingHandle removes the pool row during Shutdown, which is what a
// second reap observes: the list still had the row, the delete does not.
type rowDeletingHandle struct {
	st *store.Store
	id string
}

func (h *rowDeletingHandle) APISocket() string { return "/api" }
func (h *rowDeletingHandle) RunDir() string    { return "/dir" }
func (h *rowDeletingHandle) Pid() int          { return 0 }
func (h *rowDeletingHandle) Shutdown(context.Context, time.Duration) error {
	return h.st.DeleteFirecrackerVMMSlot(context.Background(), h.id)
}

func TestReapReleasedTreatsAMissingRowAsAlreadyGone(t *testing.T) {
	ctx := context.Background()
	p, st := newTestPool(t)
	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)
	if err := p.RecordSpawning(ctx, "vmms-gone", "tpl-a", old); err != nil {
		t.Fatal(err)
	}
	if err := p.RecordFailed(ctx, "vmms-gone", "boom", old); err != nil {
		t.Fatal(err)
	}
	p.registerHandle("vmms-gone", &rowDeletingHandle{st: st, id: "vmms-gone"})
	n, err := p.ReapReleased(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("deleted %d, want 0 (the row was already gone)", n)
	}
}
