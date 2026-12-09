package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/secrets"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// insertStages is a create's row-write stages from timing, in order.
func insertStages(timing *createtiming.CreateTiming) ([]string, map[string]float64) {
	var order []string
	durs := map[string]float64{}
	for _, st := range timing.Stages() {
		if strings.HasPrefix(st.Name, "store_insert_") {
			order = append(order, st.Name)
			durs[st.Name] = st.DurMS
		}
	}
	return order, durs
}

// A timed create's row write is split into the wait for the one writer
// connection, the statements and the commit, in that order, on both ways a
// create writes its row (with and without a sealed env). Another writer
// holds the connection for heldFor first: the time it held it must land in
// store_insert_wait and in neither of the others, or the next live run
// would blame the wrong part (live run m2e-1209b: a warm KVM insert at 7.1
// ms, a cold one at 0.4 ms, with no stage saying which part). A commit
// made slow (a SQLite commit hook that sleeps) must land in
// store_insert_commit and in neither of the others: a mark for the
// statements placed after the commit would move it. Every commit writes
// the WAL, so its stage is never 0. An untimed create records nothing.
func TestCreateSplitsTheRowWrite(t *testing.T) {
	const heldFor = 300 * time.Millisecond
	const slowFor = 200 * time.Millisecond
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		sealed []byte
		held   bool
		slow   bool
	}{
		{name: "no env", sealed: nil},
		{name: "sealed env", sealed: []byte("sealed-blob")},
		{name: "no env, writer held", sealed: nil, held: true},
		{name: "sealed env, writer held", sealed: []byte("sealed-blob"), held: true},
		{name: "no env, slow commit", sealed: nil, slow: true},
		{name: "sealed env, slow commit", sealed: []byte("sealed-blob"), slow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			st.SetSecretCipher(cipher)
			sb := sampleSandbox("sb-insert-timing")
			sb.ToolboxToken = "tok"
			sb.AuditIncarnationID = "inc-1"
			ctx := context.Background()
			if tc.slow {
				// The writer pool's one connection: every commit on it
				// sleeps slowFor inside the commit.
				conn, err := st.db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.Raw(func(dc any) error {
					dc.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int { time.Sleep(slowFor); return 0 })
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			}
			if tc.held {
				// Another writer: a transaction on the writer pool that has
				// written, held open, then committed.
				tx, err := st.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET status = status WHERE id = 'none'`); err != nil {
					t.Fatal(err)
				}
				go func() {
					time.Sleep(heldFor)
					_ = tx.Commit()
				}()
			}
			tctx, timing := createtiming.With(ctx)
			if err := st.CreateWithSealedEnv(tctx, sb, tc.sealed); err != nil {
				t.Fatal(err)
			}
			order, durs := insertStages(timing)
			if got := strings.Join(order, " "); got != "store_insert_wait store_insert_exec store_insert_commit" {
				t.Fatalf("stages %q, want store_insert_wait store_insert_exec store_insert_commit", got)
			}
			held := float64(heldFor.Milliseconds())
			if tc.held {
				if durs["store_insert_wait"] < held*0.9 {
					t.Errorf("store_insert_wait %.3f ms, want the other writer's %v in it: %v", durs["store_insert_wait"], heldFor, durs)
				}
				for _, name := range []string{"store_insert_exec", "store_insert_commit"} {
					if durs[name] >= held*0.9 {
						t.Errorf("%s %.3f ms holds the wait for the writer: %v", name, durs[name], durs)
					}
				}
			}
			if durs["store_insert_commit"] <= 0 {
				t.Errorf("store_insert_commit %.3f ms: a commit writes the WAL, so it is never 0: %v", durs["store_insert_commit"], durs)
			}
			slow := float64(slowFor.Milliseconds())
			if tc.slow {
				if durs["store_insert_commit"] < slow*0.9 {
					t.Errorf("store_insert_commit %.3f ms, want the slow commit's %v in it: %v", durs["store_insert_commit"], slowFor, durs)
				}
				for _, name := range []string{"store_insert_wait", "store_insert_exec"} {
					if durs[name] >= slow*0.9 {
						t.Errorf("%s %.3f ms holds the commit: %v", name, durs[name], durs)
					}
				}
			}
			if _, err := st.Get(ctx, sb.ID); err != nil {
				t.Fatalf("row not written: %v", err)
			}
		})
	}

	// Untimed: no recorder, nothing recorded, the row still written.
	st := newTestStore(t)
	st.SetSecretCipher(cipher)
	sb := sampleSandbox("sb-insert-untimed")
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	if createtiming.From(context.Background()) != nil {
		t.Fatal("a plain context carries a recorder")
	}
}

// A create that fails before its commit records no commit stage: the
// stages say how far it got. A name taken by another sandbox fails in the
// statements.
func TestCreateFailureRecordsNoCommit(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	first := sampleSandbox("sb-first")
	first.Name = "taken"
	if err := st.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := sampleSandbox("taken")
	tctx, timing := createtiming.With(ctx)
	if err := st.Create(tctx, second); err == nil {
		t.Fatal("a create whose id is another sandbox's name succeeded")
	}
	order, _ := insertStages(timing)
	if got := strings.Join(order, " "); got != "store_insert_wait" {
		t.Fatalf("stages %q, want store_insert_wait only", got)
	}
}
