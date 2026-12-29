package service

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A pass whose store read or write fails is logged as the node's store
// failing, not the edge (#2622): the edge answered, so on-call should look
// at the database, not at Caddy. It is logged once per run, the edge's
// note stays clear, and the first pass after the store recovers finishes
// the step and says the store answers again.
func TestCustomDomainCertSweepLogsStoreFailures(t *testing.T) {
	const host = "a.acme.com"
	reopen := func(t *testing.T, h *certSweepHarness, path string) {
		t.Helper()
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		h.svc.store, h.st = st, st
	}
	for _, tc := range []struct {
		name string
		// spoil breaks the store and mend puts it right; both get the
		// database path.
		spoil, mend func(t *testing.T, h *certSweepHarness, path string)
		// wantErr is in the logged error.
		wantErr string
	}{
		{"the outcome write fails",
			func(t *testing.T, _ *certSweepHarness, path string) {
				cb96SQL(t, path, `CREATE TRIGGER sweep_fail BEFORE UPDATE ON sandbox_custom_domains BEGIN SELECT RAISE(ABORT, 'planted store failure'); END`)
			},
			func(t *testing.T, _ *certSweepHarness, path string) { cb96SQL(t, path, `DROP TRIGGER sweep_fail`) },
			"the node's store: record a.acme.com as ready: advance custom domain status: planted store failure"},
		{"the issuing list read fails",
			func(t *testing.T, h *certSweepHarness, _ string) { _ = h.st.Close() },
			reopen,
			"the node's store: list the issuing domains: list custom domains in status"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCertSweepHarness(t)
			// The same harness on a store whose file the test can reach.
			path := filepath.Join(t.TempDir(), "state.db")
			reopen(t, h, path)
			var logs bytes.Buffer
			h.svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
			h.attach(t, "sb-a", host)
			h.svc.CustomDomainIssuanceObserver().Started(host)
			h.pass(t)
			if st, _ := h.status(t, host); st != models.CustomDomainIssuing {
				t.Fatalf("status after the ask = %q, want issuing", st)
			}
			h.edge.set(func(e *certEdge) { e.stored[host] = true })

			tc.spoil(t, h, path)
			h.pass(t)
			h.pass(t) // still failing: nothing more is logged
			got := logs.String()
			if strings.Count(got, "the node's store failed") != 1 || !strings.Contains(got, tc.wantErr) {
				t.Fatalf("logged %q, want one store failure naming %q", got, tc.wantErr)
			}
			if strings.Contains(got, "cannot read the edge") || h.svc.customDomainCerts.failing.Load() {
				t.Fatalf("a store failure was put on the edge: logged %q, edge failing %v", got, h.svc.customDomainCerts.failing.Load())
			}

			logs.Reset()
			tc.mend(t, h, path)
			h.pass(t)
			if st, _ := h.status(t, host); st != models.CustomDomainReady {
				t.Fatalf("status once the store recovers = %q, want ready", st)
			}
			if got := logs.String(); !strings.Contains(got, "the node's store answers again") || strings.Contains(got, "the edge answers again") {
				t.Fatalf("logged %q after the store recovered, want only the store's recovery", got)
			}
		})
	}
}
