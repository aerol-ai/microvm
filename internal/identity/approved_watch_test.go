package identity

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustParse(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sourceInForce() string {
	for _, s := range []string{FileSourceHelm, FileSourceApproved} {
		if v, ok := identityFileSource.Get(s).(interface{ Value() int64 }); ok && v.Value() == 1 {
			return s
		}
	}
	return ""
}

// On a split cell's data node the watcher holds nothing in force until
// its source first answers; then the Helm file, or an approved version,
// which from then on replaces the Helm file for good.
func TestWatcherHoldsForTheFirstAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.yaml")
	writeIdentityFile(t, path, minimalIssuer)
	w := NewWatcher(path, nil)
	drained(w)
	var hooks atomic.Int32
	w.OnReload(func() { hooks.Add(1) })

	w.Hold()
	if w.Current() != nil || !w.Waiting() || identityWaiting.Value() != 1 || w.BootError() != nil {
		t.Fatalf("held: current %v waiting %v gauge %d boot %v", w.Current(), w.Waiting(), identityWaiting.Value(), w.BootError())
	}
	// An edit during the wait loads, but is not in force.
	edited := minimalIssuer + "deny_subjects: [\"okta:00u1\"]\n"
	writeIdentityFile(t, path, edited)
	if err := w.Reload(); err != nil {
		t.Fatal(err)
	}
	if w.Current() != nil || !w.LastGood().Denied("okta", "00u1") || drained(w) {
		t.Fatalf("an edit during the wait: current %v", w.Current())
	}
	hooks.Store(0)

	w.UsePathFile()
	w.UsePathFile() // a second answer changes nothing
	if c := w.Current(); c == nil || !c.Denied("okta", "00u1") || w.Waiting() || identityWaiting.Value() != 0 {
		t.Fatalf("after the answer: current %v waiting %v", c, w.Waiting())
	}
	if hooks.Load() != 1 || !drained(w) || sourceInForce() != FileSourceHelm || identityApprovedVersion.Value() != 0 {
		t.Fatalf("hook %d, source %q, version %d", hooks.Load(), sourceInForce(), identityApprovedVersion.Value())
	}

	approved := mustParse(t, minimalIssuer+"deny_subjects: [\"okta:00u2\"]\n")
	w.UseApproved(approved, 3)
	if w.Current() != approved || !w.Approved() || hooks.Load() != 2 || !drained(w) {
		t.Fatalf("approved: current %v approved %v hook %d", w.Current(), w.Approved(), hooks.Load())
	}
	if sourceInForce() != FileSourceApproved || identityApprovedVersion.Value() != 3 ||
		!strings.Contains(identityFileInfo.String(), approved.Hash()) {
		t.Fatalf("source %q version %d info %s", sourceInForce(), identityApprovedVersion.Value(), identityFileInfo.String())
	}

	// The Helm file is never used again: an edit and a SIGHUP change
	// nothing in force, and the SIGHUP still asks for the keys again.
	errs := identityFileLoadErrors.Value()
	writeIdentityFile(t, path, minimalIssuer+"bogus: 1\n")
	if err := w.Reload(); err != nil || w.Current() != approved || hooks.Load() != 3 || identityFileLoadErrors.Value() != errs {
		t.Fatalf("a Helm edit after approval: err %v current %v hook %d", err, w.Current(), hooks.Load())
	}
	w.Hold()
	w.UsePathFile()
	if w.Waiting() || w.Current() != approved {
		t.Fatal("Hold or UsePathFile moved an approved node off its version")
	}
	// The poll stops: it has nothing left to read.
	done := make(chan struct{})
	go func() { w.Run(context.Background(), time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll kept running with an approved version in force")
	}
}

// An approved version can be the first answer, with no Helm file in
// force at any point; and a node with no SB_IDENTITY_FILE reads nothing,
// counts no load error, and holds no file until one is approved.
func TestWatcherApprovedFirstAndNoPath(t *testing.T) {
	approved := mustParse(t, minimalIssuer)
	t.Run("approved first", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "identity.yaml")
		writeIdentityFile(t, path, minimalIssuer+"deny_subjects: [\"okta:00u3\"]\n")
		w := NewWatcher(path, nil)
		w.Hold()
		w.UseApproved(approved, 1)
		w.UsePathFile()
		if w.Current() != approved || w.Waiting() {
			t.Fatalf("current %v waiting %v", w.Current(), w.Waiting())
		}
	})
	t.Run("no path", func(t *testing.T) {
		errs := identityFileLoadErrors.Value()
		w := NewWatcher("", nil)
		if w.BootError() != nil || w.Current() != nil || identityFileLoadErrors.Value() != errs {
			t.Fatalf("boot %v current %v", w.BootError(), w.Current())
		}
		if err := w.Reload(); err != nil {
			t.Fatal(err)
		}
		w.Run(context.Background(), time.Millisecond) // returns at once
		w.Hold()
		w.UsePathFile()
		if w.Waiting() || w.Current() != nil || w.LastGood() != nil {
			t.Fatal("a node with no file has one in force")
		}
		w.UseApproved(approved, 2)
		if w.Current() != approved {
			t.Fatal("the approved version is not in force")
		}
	})
	t.Run("nil", func(t *testing.T) {
		var w *Watcher
		w.Hold()
		w.UsePathFile()
		w.UseApproved(approved, 1)
		if w.Waiting() || w.Approved() || w.LastGood() != nil || w.Current() != nil {
			t.Fatal("a nil watcher holds something")
		}
		NewWatcher("", nil).UseApproved(nil, 1)
	})
}

// The approved version in force is what identity_config records.
func TestRecordChangesApproved(t *testing.T) {
	w := NewWatcher("", nil)
	w.Hold()
	rec := &recorder{open: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RecordChanges(ctx, w, rec.record, 5*time.Millisecond); close(done) }()
	time.Sleep(20 * time.Millisecond)
	if rec.count() != 0 {
		t.Fatal("recorded while nothing was in force")
	}
	approved := mustParse(t, minimalIssuer)
	w.UseApproved(approved, 1)
	waitFor(t, "the approved version's record", func() bool { return rec.count() == 1 })
	rec.mu.Lock()
	got := rec.writes[0].Hash
	rec.mu.Unlock()
	if got != approved.Hash() {
		t.Fatalf("recorded %s, want %s", got, approved.Hash())
	}
	cancel()
	<-done
}
