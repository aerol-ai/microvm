package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// factsRuntime is a Firecracker driver that writes down fresh-boot facts:
// it records each call, answers outcome[id] (recorded by default) with
// errs[id], and runs during(id) inside the call.
type factsRuntime struct {
	*recordingRuntime

	mu      sync.Mutex
	calls   []string
	specs   map[string]runtime.StartSpec
	outcome map[string]runtime.FreshBootFactsOutcome
	errs    map[string]error
	during  func(id string)
}

func (r *factsRuntime) RecordFreshBootFacts(_ context.Context, id string, spec runtime.StartSpec) (runtime.FreshBootFactsOutcome, error) {
	if r.during != nil {
		r.during(id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, id)
	r.specs[id] = spec
	if o, ok := r.outcome[id]; ok {
		return o, r.errs[id]
	}
	return runtime.FreshBootFactsRecorded, nil
}

func (r *factsRuntime) called() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.calls)
	slices.Sort(out)
	return out
}

func newFactsHarness(t *testing.T) (*Service, *storepkg.Store, *factsRuntime, *bytes.Buffer) {
	t.Helper()
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), &recordingRuntime{})
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	rec := &factsRuntime{recordingRuntime: &recordingRuntime{}, specs: map[string]runtime.StartSpec{},
		outcome: map[string]runtime.FreshBootFactsOutcome{}, errs: map[string]error{}}
	svc.SetFirecrackerRuntime(rec)
	logs := &bytes.Buffer{}
	svc.logger = slog.New(slog.NewTextHandler(&lockedWriter{w: logs}, nil))
	return svc, st, rec, logs
}

// lockedWriter lets the back-fill's goroutines and the test share a buffer.
type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// templateSandbox is a KVM sandbox made from templateID, stopped unless
// status says otherwise.
func templateSandbox(id, templateID string, status models.SandboxStatus) *models.Sandbox {
	sb := stoppedForFlush(id)
	sb.TemplateID = templateID
	sb.Status = status
	sb.ContainerCommand = []string{"/bin/app", id}
	sb.CreatedAt = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	return sb
}

func factsCounts(sum FreshBootFactsSummary) map[runtime.FreshBootFactsOutcome]int {
	out := map[runtime.FreshBootFactsOutcome]int{}
	for k, v := range sum {
		if v != 0 {
			out[k] = v
		}
	}
	return out
}

// Which sandboxes it asks about: this node's KVM sandboxes made from a
// template, stopped or running, each once, with the spec a start hands the
// driver. An image's sandbox, a destroyed one and a container sandbox are
// left alone. Each outcome is counted, in the summary and the expvar map,
// and the summary names the sandboxes the row could no longer tell about.
func TestBackfillFreshBootFactsAsksForEachTemplateSandbox(t *testing.T) {
	svc, st, rec, logs := newFactsHarness(t)
	rows := []*models.Sandbox{
		templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped),
		templateSandbox("sb-b", "tpl-1", models.SandboxStatusStarted),
		templateSandbox("sb-c", "tpl-2", models.SandboxStatusStopped),
		templateSandbox("sb-d", "tpl-2", models.SandboxStatusStopped),
		templateSandbox("sb-e", "tpl-2", models.SandboxStatusStopped),
		templateSandbox("sb-img", "", models.SandboxStatusStopped),
		templateSandbox("sb-gone", "tpl-1", models.SandboxStatusDestroyed),
	}
	docker := templateSandbox("sb-docker", "tpl-1", models.SandboxStatusStopped)
	docker.Runtime = models.RuntimeDocker
	rows = append(rows, docker)
	for _, sb := range rows {
		createFlushRow(t, st, sb)
	}
	rec.outcome["sb-b"] = runtime.FreshBootFactsPresent
	rec.outcome["sb-c"], rec.errs["sb-c"] = runtime.FreshBootFactsUnknown, errors.New("its template's snapshot was saved again after the sandbox was made")
	rec.outcome["sb-d"], rec.errs["sb-d"] = runtime.FreshBootFactsFailed, errors.New("disk full")
	rec.outcome["sb-e"] = runtime.FreshBootFactsNotNeeded
	before := map[string]int64{}
	for _, k := range []string{"recorded", "present", "unknown", "failed", "not_needed"} {
		before[k] = expvarInt(freshBootFactsTotal, k)
	}

	sum := svc.BackfillFreshBootFactsAtStart(context.Background())
	if got, want := rec.called(), []string{"sb-a", "sb-b", "sb-c", "sb-d", "sb-e"}; !slices.Equal(got, want) {
		t.Fatalf("asked about %v, want %v", got, want)
	}
	want := map[runtime.FreshBootFactsOutcome]int{
		runtime.FreshBootFactsRecorded: 1, runtime.FreshBootFactsPresent: 1, runtime.FreshBootFactsUnknown: 1,
		runtime.FreshBootFactsFailed: 1, runtime.FreshBootFactsNotNeeded: 1,
	}
	if got := factsCounts(sum); !maps.Equal(got, want) {
		t.Fatalf("summary %v, want %v", got, want)
	}
	for k, n := range map[string]int64{"recorded": 1, "present": 1, "unknown": 1, "failed": 1, "not_needed": 1} {
		if got := expvarInt(freshBootFactsTotal, k) - before[k]; got != n {
			t.Fatalf("expvar %s moved by %d, want %d", k, got, n)
		}
	}
	for _, sb := range rows[:5] {
		spec := rec.specs[sb.ID]
		if spec.TemplateID != sb.TemplateID || !spec.CreatedAt.Equal(sb.CreatedAt) || spec.CPU != sb.CPU ||
			spec.MemoryMB != sb.MemoryMB || !slices.Equal(spec.ContainerCommand, sb.ContainerCommand) {
			t.Fatalf("%s: spec %+v; want the record's template, time, size and command", sb.ID, spec)
		}
	}
	out := logs.String()
	for _, want := range []string{"unknown_sandboxes=[sb-c]", "recorded=1", "failed=1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
	}
	// A failed sandbox gets one WARN line, naming it and the reason: on
	// Release A's first x86_64 start nothing retries it before the save.
	if warns := warnLinesFor(out, "sb-d"); len(warns) != 1 || !strings.Contains(warns[0], "disk full") {
		t.Fatalf("WARN lines for sb-d: %q; want one with its reason", warns)
	}
}

// warnLinesFor is the WARN lines of out that name sandbox id.
func warnLinesFor(out, id string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "sandbox_id="+id+" ") {
			lines = append(lines, line)
		}
	}
	return lines
}

// Nothing to do: no Firecracker driver, a driver that cannot write facts
// down, no template sandbox, or a list that cannot be read.
func TestBackfillFreshBootFactsNothingToDo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, svc *Service, st *storepkg.Store) context.Context
	}{
		{"no Firecracker driver", func(t *testing.T, svc *Service, st *storepkg.Store) context.Context {
			createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
			svc.SetFirecrackerRuntime(nil)
			return context.Background()
		}},
		{"a driver that cannot write them down", func(t *testing.T, svc *Service, st *storepkg.Store) context.Context {
			createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
			svc.SetFirecrackerRuntime(newFlushRuntime())
			return context.Background()
		}},
		{"no template sandbox", func(t *testing.T, _ *Service, st *storepkg.Store) context.Context {
			createFlushRow(t, st, templateSandbox("sb-img", "", models.SandboxStatusStopped))
			return context.Background()
		}},
		{"the list cannot be read", func(t *testing.T, _ *Service, st *storepkg.Store) context.Context {
			createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, rec, _ := newFactsHarness(t)
			ctx := tc.setup(t, svc, st)
			if sum := svc.BackfillFreshBootFactsAtStart(ctx); sum != nil {
				t.Fatalf("summary %v, want nil", sum)
			}
			if got := rec.called(); len(got) != 0 {
				t.Fatalf("asked about %v", got)
			}
		})
	}
}

// The back-fill and a save of a template never overlap. A save that comes
// while the template's sandboxes are done waits for all of them (it would
// move the row they are read from); a save that holds the lock already
// leaves that template's sandboxes as they are (busy), and the other
// templates are still done.
func TestBackfillFreshBootFactsAndATemplateSave(t *testing.T) {
	ctx := context.Background()
	t.Run("a save that comes later waits", func(t *testing.T) {
		svc, st, rec, _ := newFactsHarness(t)
		for _, id := range []string{"sb-a", "sb-b", "sb-c"} {
			createFlushRow(t, st, templateSandbox(id, "tpl-1", models.SandboxStatusStopped))
		}
		var mu sync.Mutex
		var events []string
		note := func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() }
		saved := make(chan struct{})
		var once sync.Once
		rec.during = func(id string) {
			once.Do(func() {
				go func() {
					defer close(saved)
					// The path every save takes: the queue's re-saves
					// (nested virtualization, format, a create's report)
					// and the health path's rebuild.
					_ = svc.withTemplateSnapshotLock("tpl-1", 5*time.Second, func(context.Context) error {
						note("save tpl-1")
						return nil
					})
				}()
				// Time for the save to run, were it not held off.
				time.Sleep(100 * time.Millisecond)
			})
			note("back-fill " + id)
		}
		sum := svc.BackfillFreshBootFactsAtStart(ctx)
		<-saved
		if sum[runtime.FreshBootFactsRecorded] != 3 {
			t.Fatalf("summary %v", sum)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(events) != 4 || events[3] != "save tpl-1" {
			t.Fatalf("events %v; want the save after every back-fill of its template", events)
		}
	})
	t.Run("a save running already makes it skip the template", func(t *testing.T) {
		svc, st, rec, logs := newFactsHarness(t)
		createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
		createFlushRow(t, st, templateSandbox("sb-b", "tpl-1", models.SandboxStatusStopped))
		createFlushRow(t, st, templateSandbox("sb-c", "tpl-2", models.SandboxStatusStopped))
		unlock := svc.lockTemplateSnapshot("tpl-1")
		before := expvarInt(freshBootFactsTotal, string(freshBootFactsBusy))
		sum := svc.BackfillFreshBootFactsAtStart(ctx)
		unlock()
		if got := rec.called(); !slices.Equal(got, []string{"sb-c"}) {
			t.Fatalf("asked about %v, want only tpl-2's sb-c", got)
		}
		if sum[freshBootFactsBusy] != 2 || sum[runtime.FreshBootFactsRecorded] != 1 {
			t.Fatalf("summary %v", sum)
		}
		if got := expvarInt(freshBootFactsTotal, string(freshBootFactsBusy)) - before; got != 2 {
			t.Fatalf("expvar busy moved by %d", got)
		}
		if !strings.Contains(logs.String(), "a save of the template is running") {
			t.Fatalf("log:\n%s", logs.String())
		}
		// The lock was handed back whole: a save takes it at once.
		done := make(chan struct{})
		go func() { svc.lockTemplateSnapshot("tpl-1")(); svc.lockTemplateSnapshot("tpl-2")(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a template's snapshot lock was left held")
		}

		// The next pass (the next start) asks about the sandboxes it
		// skipped, and finds the one it wrote down already there.
		rec.outcome["sb-c"] = runtime.FreshBootFactsPresent
		rec.mu.Lock()
		rec.calls = nil
		rec.mu.Unlock()
		again := svc.BackfillFreshBootFactsAtStart(ctx)
		if got := rec.called(); !slices.Equal(got, []string{"sb-a", "sb-b", "sb-c"}) {
			t.Fatalf("second pass asked about %v, want all three", got)
		}
		want := map[runtime.FreshBootFactsOutcome]int{runtime.FreshBootFactsRecorded: 2, runtime.FreshBootFactsPresent: 1}
		if got := factsCounts(again); !maps.Equal(got, want) {
			t.Fatalf("second pass %v, want %v", got, want)
		}
	})
}

// Each sandbox is done under its lifecycle lock, so no start, stop, move or
// delete changes its stop meanwhile. One that stays busy past the wait is
// left (busy); its row is read again under the lock, so one deleted or
// destroyed meanwhile is not asked about, and a row that cannot be read is
// a failure.
func TestBackfillFreshBootFactsUnderTheLifecycleLock(t *testing.T) {
	ctx := context.Background()
	t.Run("held while the driver writes", func(t *testing.T) {
		svc, st, rec, _ := newFactsHarness(t)
		createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
		held := false
		rec.during = func(id string) { held = svc.lifecycleLocks.held(id) }
		svc.BackfillFreshBootFactsAtStart(ctx)
		if !held {
			t.Fatal("the driver was asked without the sandbox's lifecycle lock")
		}
		if svc.lifecycleLocks.held("sb-a") {
			t.Fatal("the lifecycle lock was left held")
		}
	})
	t.Run("busy past the wait", func(t *testing.T) {
		old := freshBootFactsLockWait
		freshBootFactsLockWait = 50 * time.Millisecond
		t.Cleanup(func() { freshBootFactsLockWait = old })
		svc, st, rec, _ := newFactsHarness(t)
		createFlushRow(t, st, templateSandbox("sb-a", "tpl-1", models.SandboxStatusStopped))
		createFlushRow(t, st, templateSandbox("sb-b", "tpl-1", models.SandboxStatusStopped))
		unlock, err := svc.lifecycleLocks.lockCtx(ctx, "sb-a")
		if err != nil {
			t.Fatal(err)
		}
		sum := svc.BackfillFreshBootFactsAtStart(ctx)
		unlock()
		if got := rec.called(); !slices.Equal(got, []string{"sb-b"}) {
			t.Fatalf("asked about %v", got)
		}
		if sum[freshBootFactsBusy] != 1 || sum[runtime.FreshBootFactsRecorded] != 1 {
			t.Fatalf("summary %v", sum)
		}
	})
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, st *storepkg.Store, others []string)
		want   map[runtime.FreshBootFactsOutcome]int
	}{
		{"deleted or destroyed meanwhile", func(t *testing.T, st *storepkg.Store, others []string) {
			if err := st.Delete(ctx, others[0]); err != nil {
				t.Error(err)
			}
			if err := st.UpdateStatus(ctx, others[1], models.SandboxStatusDestroyed, ""); err != nil {
				t.Error(err)
			}
		}, map[runtime.FreshBootFactsOutcome]int{runtime.FreshBootFactsRecorded: 1, runtime.FreshBootFactsNotNeeded: 2}},
		{"rows that cannot be read", func(t *testing.T, st *storepkg.Store, _ []string) {
			if err := st.Close(); err != nil {
				t.Error(err)
			}
		}, map[runtime.FreshBootFactsOutcome]int{runtime.FreshBootFactsRecorded: 1, runtime.FreshBootFactsFailed: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, rec, logs := newFactsHarness(t)
			all := []string{"sb-a", "sb-b", "sb-c"}
			for _, id := range all {
				createFlushRow(t, st, templateSandbox(id, "tpl-1", models.SandboxStatusStopped))
			}
			var once sync.Once
			var others []string
			rec.during = func(first string) {
				once.Do(func() {
					others = slices.DeleteFunc(slices.Clone(all), func(id string) bool { return id == first })
					tc.change(t, st, others)
				})
			}
			sum := svc.BackfillFreshBootFactsAtStart(ctx)
			if got := rec.called(); len(got) != 1 {
				t.Fatalf("asked about %v, want only the first", got)
			}
			if got := factsCounts(sum); !maps.Equal(got, tc.want) {
				t.Fatalf("summary %v, want %v", got, tc.want)
			}
			// Each failed sandbox: one WARN line with its ID and reason.
			if tc.want[runtime.FreshBootFactsFailed] > 0 {
				for _, id := range others {
					if warns := warnLinesFor(logs.String(), id); len(warns) != 1 || !strings.Contains(warns[0], "read the sandbox's row") {
						t.Fatalf("WARN lines for %s: %q; want one with its reason", id, warns)
					}
				}
			}
		})
	}
}
