package codeinterp

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// hookLauncher runs hook inside Launch, after the kernel exists, so a test
// can change the context while a start is in flight.
type hookLauncher struct {
	hook func()
	last *fakeKernel
}

func (l *hookLauncher) Launch(ctx context.Context, spec Spec) (Kernel, error) {
	k := newFakeKernel(spec)
	l.last = k
	if l.hook != nil {
		l.hook()
	}
	return k, nil
}

// slotCtx reports Err as soon as Run has observed Done. Done stays unset so
// the select takes the free run slot, and the cancel check after it still
// sees a client that has gone.
type slotCtx struct{ context.Context }

func (slotCtx) Done() <-chan struct{} { return nil }
func (slotCtx) Err() error            { return context.Canceled }

func TestDefaultEdgePaths(t *testing.T) {
	m := NewManager(Options{Launcher: &fakeLauncher{}, Languages: []string{LangPython}})
	_, err := m.Default("r")
	if err == nil || !strings.Contains(err.Error(), "unsupported language: r") {
		t.Fatalf("default r = %v", err)
	}

	lim := NewLimit(1)
	if !lim.acquire() {
		t.Fatal("acquire")
	}
	capped := NewManager(Options{Launcher: &fakeLauncher{}, Limit: lim})
	if _, err := capped.Default("python"); !errors.Is(err, ErrLimit) {
		t.Fatalf("full limit = %v", err)
	}

	var closed *Manager
	closed = NewManager(Options{
		Launcher: &fakeLauncher{},
		DefaultID: func(string) string {
			// The insert has not happened yet; closing here makes it fail
			// and the slot taken above has to be given back.
			closed.Close()
			return "x"
		},
	})
	if _, err := closed.Default("python"); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed during Default = %v", err)
	}
}

func TestDefaultLosesTheInsertRace(t *testing.T) {
	// Once would make the second caller wait for the first, which is the
	// opposite of the race: the late id has to lose to one that registered
	// while it was blocked.
	var n atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	m := NewManager(Options{
		Launcher: &fakeLauncher{},
		Limit:    NewLimit(4),
		DefaultID: func(string) string {
			if n.Add(1) == 1 {
				close(entered)
				<-release
				return "late"
			}
			return "winner"
		},
	})
	t.Cleanup(m.Close)
	errc := make(chan error, 1)
	go func() {
		info, err := m.Default("python")
		if err != nil || info.ID != "winner" {
			errc <- errors.New("late caller did not keep the registered default")
			return
		}
		errc <- nil
	}()
	<-entered
	info, err := m.Default("python")
	if err != nil || info.ID != "winner" {
		t.Fatalf("second caller = %+v %v", info, err)
	}
	close(release)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestKernelForAndRestartSeeADeletedContext(t *testing.T) {
	ctx := context.Background()
	l := &hookLauncher{}
	m := NewManager(Options{Launcher: l, newID: func() string { return "c" }, DefaultCwd: "/home/user"})
	t.Cleanup(m.Close)

	info, err := m.Default("python")
	if err != nil {
		t.Fatal(err)
	}
	e, err := m.lookup(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.deleted = true
	e.mu.Unlock()
	if _, _, err := m.kernelFor(ctx, e); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kernelFor on a deleted context = %v", err)
	}
	e.mu.Lock()
	e.deleted = false
	e.mu.Unlock()

	l.hook = func() {
		e.mu.Lock()
		e.deleted = true
		e.mu.Unlock()
	}
	if _, _, err := m.kernelFor(ctx, e); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted during launch = %v", err)
	}
	select {
	case <-l.last.Done():
	default:
		t.Fatal("the kernel launched for a deleted context was kept")
	}

	// Restart needs a live context. Make a fresh one.
	l.hook = nil
	m2 := NewManager(Options{Launcher: l, newID: func() string { return "d" }})
	t.Cleanup(m2.Close)
	if _, err := m2.Create(ctx, "python", "/w"); err != nil {
		t.Fatal(err)
	}
	e2, _ := m2.lookup("d")
	l.hook = func() {
		e2.mu.Lock()
		e2.deleted = true
		e2.mu.Unlock()
	}
	if _, err := m2.Restart(ctx, "d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("restart of a deleted context = %v", err)
	}

	l.hook = nil
	m3 := NewManager(Options{Launcher: l, newID: func() string { return "e" }})
	t.Cleanup(m3.Close)
	if _, err := m3.Create(ctx, "python", "/w"); err != nil {
		t.Fatal(err)
	}
	e3, _ := m3.lookup("e")
	kept := newFakeKernel(Spec{})
	l.hook = func() {
		e3.mu.Lock()
		e3.kernel = kept
		e3.mu.Unlock()
	}
	got, err := m3.Restart(ctx, "e")
	if err != nil || !got.Active {
		t.Fatalf("restart that lost the install = %+v %v", got, err)
	}
	select {
	case <-l.last.Done():
	default:
		t.Fatal("restart kept both kernels")
	}
	select {
	case <-kept.Done():
		t.Fatal("restart closed the kernel installed while it launched")
	default:
	}
}

func TestRunNoticesAQuietDeathAndACanceledSlot(t *testing.T) {
	ctx := context.Background()
	l := &fakeLauncher{}
	m := newTestManager(t, l, nil)
	info, err := m.Create(ctx, "python", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Run(ctx, info.ID, Request{Code: "quiet-die"}, func(Event) {}, RunPolicy{})
	if err != nil || !res.Died {
		t.Fatalf("quiet death = %+v %v", res, err)
	}

	resCh := make(chan error, 1)
	go func() {
		_, err := m.Run(slotCtx{ctx}, info.ID, Request{Code: "x"}, func(Event) {}, RunPolicy{InterruptOnCancel: true})
		resCh <- err
	}()
	if err := <-resCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled client that took the slot = %v", err)
	}
}

func TestShortIdleReaperTicks(t *testing.T) {
	l := &fakeLauncher{}
	// IdleTTL under four seconds clamps the reaper's period to a second,
	// which is the only way that branch runs.
	m := NewManager(Options{
		Launcher: l,
		IdleTTL:  time.Millisecond,
		now:      func() time.Time { return time.Now().Add(time.Hour) },
		newID:    func() string { return "c" },
	})
	t.Cleanup(m.Close)
	if _, err := m.Create(context.Background(), "python", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Run(context.Background(), "c", Request{Code: "x"}, func(Event) {}, RunPolicy{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-l.launched[0].Done():
			return
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Fatal("reaper did not stop the idle kernel")
}

func TestTruncateLongFrameLength(t *testing.T) {
	// Longer than the 32 bytes truncate keeps, so the error names a prefix.
	_, _, err := NewFrameReader(strings.NewReader("OUT " + strings.Repeat("9", 40) + "\n")).Read()
	if !errors.Is(err, ErrBadFrame) || !strings.Contains(err.Error(), "...") {
		t.Fatalf("err = %v", err)
	}
}
