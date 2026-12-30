package cluster_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogexport"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

// TestActionLogDeliveryEndToEnd is the whole delivery path on a real
// remote cell: the orchestrator's real API and service on its mTLS
// internal listener, the cell's real Raft leader, the real gateway agent
// over the link, the gateway's exporter and a file export. One pass puts
// every event in the export under its number, with the cell's hash, and
// the confirm empties the outbox. The confirm itself writes no event (a
// peer route logs nothing), so a second pass finds nothing to do, and a
// new event after it goes out on the next pass.
func TestActionLogDeliveryEndToEnd(t *testing.T) {
	orch, cfg, gw := cluster.RemoteCellAndGatewayForTest(t)
	actionLogServer(t, orch, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, a := range []string{"cordon", "drain"} {
		if err := orch.AppendActionLog(ctx, cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseOutcome, Action: a, Actor: "fleet", ActorKind: "fleet_ticket"}); err != nil {
			t.Fatalf("append %s: %v", a, err)
		}
	}
	before := orch.ActionLogSince(0, 0)
	if len(before.Events) < 3 {
		t.Fatalf("outbox holds %d events, want the started event and two more", len(before.Events))
	}

	dir := t.TempDir()
	backend, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(dir, "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	stream := backend.(auditexport.ActionLogStream)
	x, err := actionlogexport.New(actionlogexport.Config{Source: gw, Stream: stream, CursorPath: filepath.Join(dir, "action_log_export.json")})
	if err != nil {
		t.Fatal(err)
	}
	// The gateway's first pull can meet a server that is not ready yet
	// (503): the next pass goes on from the cursor, as Run's would.
	pass := func() {
		t.Helper()
		var err error
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if _, err = x.Pass(ctx); err == nil {
				return
			}
		}
		t.Fatalf("pass: %v", err)
	}
	pass()

	cell := gw.CellIDs()[0]
	for _, e := range before.Events {
		hash, ok, err := stream.ActionLogHash(ctx, cell, e.Seq)
		if err != nil || !ok || hash != e.Hash {
			t.Fatalf("event %d in the export: %q %v %v, want %q", e.Seq, hash, ok, err, e.Hash)
		}
	}
	after := orch.ActionLogSince(0, 0)
	if after.Confirmed != before.Last || after.Last != before.Last || len(after.Events) != 0 || !after.Exporting {
		t.Fatalf("outbox after the pass: confirmed %d last %d, %d events, exporting %v; want everything through %d confirmed and no new event",
			after.Confirmed, after.Last, len(after.Events), after.Exporting, before.Last)
	}

	pass()
	if again := orch.ActionLogSince(0, 0); again.Last != before.Last {
		t.Fatalf("a pass with nothing new wrote events: last %d, want %d", again.Last, before.Last)
	}
	if err := orch.AppendActionLog(ctx, cluster.ActionLogEvent{Phase: cluster.ActionLogPhaseOutcome, Action: "uncordon", Actor: "fleet", ActorKind: "fleet_ticket"}); err != nil {
		t.Fatal(err)
	}
	pass()
	next := orch.ActionLogSince(before.Last, 0)
	if next.Last != before.Last+1 {
		t.Fatalf("last %d after one more event, want %d", next.Last, before.Last+1)
	}
	if hash, ok, _ := stream.ActionLogHash(ctx, cell, next.Last); !ok || hash != next.Head {
		t.Fatalf("the new event in the export: %q %v, want %q", hash, ok, next.Head)
	}
}
