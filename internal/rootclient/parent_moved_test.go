package rootclient

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cntr "github.com/containerd/containerd/v2/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/aerol-ai/microvm/internal/rootd"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
)

// movedHook records what Config.OnCgroupParentMoved heard.
type movedHook struct {
	mu   sync.Mutex
	errs []error
}

func (h *movedHook) hear(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.errs = append(h.errs, err)
}

func (h *movedHook) heard() []error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]error(nil), h.errs...)
}

// heardOnce waits until the agent has heard the move once, and returns
// what it heard. The client tells the agent in a goroutine of its own (go
// c.onMoved in client.go), so the hook can run after the call that found
// the move has returned. A read at once, or after a fixed sleep alone,
// fails when the scheduler is slow to start that goroutine.
func (h *movedHook) heardOnce(t *testing.T) []error {
	t.Helper()
	var got []error
	eventually(t, func() error {
		if got = h.heard(); len(got) != 1 {
			return fmt.Errorf("the agent heard %v, want the move once", got)
		}
		return nil
	})
	// Then look for a late second call. A second one (a lost once latch,
	// or a later Ensure or typed call that tells the agent again) runs in
	// its own goroutine too, so it can come after the first was seen.
	time.Sleep(100 * time.Millisecond)
	if again := h.heard(); len(again) != 1 {
		t.Fatalf("the agent heard %v, want the move once", again)
	}
	return got
}

func parentClient(t *testing.T, sock, parent string, hook *movedHook) *Client {
	t.Helper()
	c := New(Config{Socket: sock, Timeout: 500 * time.Millisecond, AgentVersion: "agent-test", HelperUID: uint32(os.Getuid()),
		CgroupParent: parent, OnCgroupParentMoved: hook.hear})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestParentMovedAfterRestart ⭐: the runtime container starts again, and
// with it a helper whose sandboxes' cgroup parent is the new container's.
// The agent's containerd connection reconnects, shakes hands again first,
// and finds the parent moved: the dial fails as the helper being away
// does (ErrUnavailable, code Unavailable), so no container the agent sends
// reaches the gate to be refused; every typed call fails the same way, not
// tried again; and the agent hears it once, to start again.
func TestParentMovedAfterRestart(t *testing.T) {
	const before, after = "/kubepods/pod1/ctr-a/sandboxes", "/kubepods/pod1/ctr-b/sandboxes"
	sock := sockPath(t)
	first := realHelperWith(t, sock, func(c *rootd.Config) { c.Policy.CgroupParent = before }, nil)
	hook := &movedHook{}
	c := parentClient(t, sock, before, hook)
	ctr, err := cntr.New(c.Socket(), append(c.ContainerdOptions(), cntr.WithDefaultNamespace("aerolvm"))...)
	if err != nil {
		t.Fatal(err)
	}
	defer ctr.Close()
	if v, err := ctr.Version(ctxT(t)); err != nil || v.Version != "2.1.4" {
		t.Fatalf("containerd through the first helper = %v, %v", v, err)
	}
	if info, _ := c.Info(); info.CgroupParent != before {
		t.Fatalf("Info().CgroupParent = %q, want %q", info.CgroupParent, before)
	}

	// The runtime container started again: a new helper, a new parent.
	first.Shutdown(context.Background())
	realHelperWith(t, sock, func(c *rootd.Config) { c.Policy.CgroupParent = after }, nil)
	var pm *ParentMovedError
	eventually(t, func() error {
		_, err := ctr.Version(ctxT(t))
		if !errors.As(err, &pm) && !errors.Is(err, ErrUnavailable) {
			return errors.New("not refused yet")
		}
		if len(hook.heard()) == 0 {
			return errors.New("not heard yet")
		}
		return nil
	})
	if _, err := ctr.Version(ctxT(t)); !errors.Is(err, ErrUnavailable) || status.Code(err) != codes.Unavailable {
		t.Fatalf("containerd through a helper whose parent moved = %v, want ErrUnavailable with code Unavailable", err)
	}
	err = c.Ensure(ctxT(t))
	if !errors.As(err, &pm) || pm.Agent != before || pm.Helper != after || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Ensure = %v, want a ParentMovedError from %s to %s that matches ErrUnavailable", err, before, after)
	}
	start := time.Now()
	if _, err := c.EnsureHostFiles(ctxT(t), &rootdpb.EnsureHostFilesRequest{ContainerId: "sb-1"}); !errors.As(err, &pm) {
		t.Fatalf("a typed call = %v, want a ParentMovedError", err)
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("a typed call took %v: a moved parent is not waited out", d)
	}
	if got := hook.heardOnce(t); !errors.As(got[0], &pm) || pm.Helper != after {
		t.Fatalf("the agent heard %v, want the move to %s", got, after)
	}
}

// TestParentChecked: the handshake holds the helper's parent to the
// agent's, only when both say one.
func TestParentChecked(t *testing.T) {
	const mine = "/kubepods/pod1/ctr-a/sandboxes"
	for _, tc := range []struct {
		name   string
		agent  string
		helper *string
		moved  bool
	}{
		{"the same parent", mine, proto.String(mine), false},
		{"another parent", mine, proto.String("/kubepods/pod1/ctr-b/sandboxes"), true},
		{"containerd's own, on both sides", "/aerolvm", proto.String("/aerolvm"), false},
		{"a helper older than the field", mine, nil, false},
		{"an agent that checks none", "", proto.String("/elsewhere"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := sockPath(t)
			f := helperAt(rootdpb.APIVersion, rootdpb.FeatureEnsureHost)
			f.resp.CgroupParent = tc.helper
			serveFake(t, sock, f)
			hook := &movedHook{}
			c := parentClient(t, sock, tc.agent, hook)
			err := c.Ensure(ctxT(t))
			var pm *ParentMovedError
			if moved := errors.As(err, &pm); moved != tc.moved || (!tc.moved && err != nil) {
				t.Fatalf("Ensure = %v, want moved %v", err, tc.moved)
			}
			if tc.moved {
				// Not latched: each call asks again, and fails again.
				_ = c.Ensure(ctxT(t))
				if v, _ := f.counts(); v != 2 {
					t.Fatalf("%d handshakes after two Ensures, want 2", v)
				}
				hook.heardOnce(t)
				if pm.Error() == "" || !errors.Is(pm, ErrUnavailable) || errors.Is(pm, ErrUnsupported) {
					t.Fatalf("ParentMovedError %v", pm)
				}
			} else if len(hook.heard()) != 0 {
				t.Fatalf("heard %v", hook.heard())
			}
		})
	}
}

// TestContainerdRedialShakesHandsAgain: every containerd dial asks the
// helper again, the first one too, even when the client shook hands before
// it (a containerd client made after the helper changed). Calls on an open
// connection add none.
func TestContainerdRedialShakesHandsAgain(t *testing.T) {
	sock := sockPath(t)
	f := helperAt(rootdpb.APIVersion)
	serveFake(t, sock, f)
	c := newClient(t, sock)
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{2, 3, 4} {
		conn, err := c.DialContainerd(ctxT(t), "")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		if v, _ := f.counts(); v != want {
			t.Fatalf("dial %d: %d handshakes, want %d", i+1, v, want)
		}
	}
	// With no session, a recheck is a first handshake.
	_ = c.Close()
	c2 := newClient(t, sock)
	if err := c2.recheck(ctxT(t), 0); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.counts(); v != 5 {
		t.Fatalf("%d handshakes, want 5", v)
	}
}

// TestParentMovedFirstContainerdClient: the client shook hands with the
// helper before it restarted, and a containerd client is made for the
// first time after (the event monitor's, or the driver's first use). Its
// first connection shakes hands first, finds the parent moved, and no
// containerd call reaches the new helper's gate.
func TestParentMovedFirstContainerdClient(t *testing.T) {
	const before, after = "/kubepods/pod1/ctr-a/sandboxes", "/kubepods/pod1/ctr-b/sandboxes"
	sock := sockPath(t)
	first := realHelperWith(t, sock, func(c *rootd.Config) { c.Policy.CgroupParent = before }, nil)
	hook := &movedHook{}
	c := parentClient(t, sock, before, hook)
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	first.Shutdown(context.Background())
	var reached atomic.Int32
	realHelperWith(t, sock, func(c *rootd.Config) { c.Policy.CgroupParent = after }, func(o *rootd.Options) {
		o.Containerd = func(_ any, _ grpc.ServerStream) error {
			reached.Add(1)
			return status.Error(codes.PermissionDenied, "test gate: no call may reach it")
		}
	})
	ctr, err := cntr.New(c.Socket(), append(c.ContainerdOptions(), cntr.WithDefaultNamespace("aerolvm"))...)
	if err != nil {
		t.Fatal(err)
	}
	defer ctr.Close()
	var pm *ParentMovedError
	eventually(t, func() error {
		if _, err := ctr.Version(ctxT(t)); !errors.Is(err, ErrUnavailable) {
			return fmt.Errorf("containerd Version = %v, want ErrUnavailable", err)
		}
		if err := c.Ensure(ctxT(t)); !errors.As(err, &pm) {
			return fmt.Errorf("Ensure = %v, want a ParentMovedError", err)
		}
		return nil
	})
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate", n)
	}
	hook.heardOnce(t)
}

// switchSocket stands at the helper's socket path and passes each
// connection on to the helper it points at. Pointing it at another helper
// (to) ends every connection to the one before, as that helper's end
// would: the runtime container started again, with a new helper. Unlike a
// helper's own Shutdown, which waits for a connection that has not sent
// its first bytes, it can do so between a dial's two steps. It counts the
// connections still open, to show the client leaves none behind.
type switchSocket struct {
	path string
	open atomic.Int32 // connections passed on and not yet closed

	mu     sync.Mutex
	target string
	ends   map[net.Conn]string // both ends of each connection, and the helper it reached
}

func newSwitchSocket(t *testing.T, target string) *switchSocket {
	t.Helper()
	s := &switchSocket{path: sockPath(t), target: target, ends: map[net.Conn]string{}}
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for c := range s.ends {
			_ = c.Close()
		}
	})
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go s.pass(in)
		}
	}()
	return s
}

// pass connects in to the helper the socket points at now, under the lock,
// so a switch never misses a connection to the helper before.
func (s *switchSocket) pass(in net.Conn) {
	s.mu.Lock()
	out, err := net.Dial("unix", s.target)
	if err != nil {
		s.mu.Unlock()
		_ = in.Close()
		return
	}
	s.ends[in], s.ends[out] = s.target, s.target
	s.mu.Unlock()
	s.open.Add(1)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(out, in); done <- struct{}{} }()
	go func() { _, _ = io.Copy(in, out); done <- struct{}{} }()
	<-done
	_ = in.Close()
	_ = out.Close()
	<-done
	s.mu.Lock()
	delete(s.ends, in)
	delete(s.ends, out)
	s.mu.Unlock()
	s.open.Add(-1)
}

// to points the socket at target and ends every connection to another.
func (s *switchSocket) to(target string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.target = target
	for c, at := range s.ends {
		if at != target {
			_ = c.Close()
		}
	}
}

func (s *switchSocket) at() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.target
}

// refusalsCounted sums aerolvm_rootd_refusals_total: a containerd call
// the gate refused is counted there, and audited through the same call.
func refusalsCounted() int64 {
	var n int64
	refusalsTotal.Do(func(kv expvar.KeyValue) {
		if inner, ok := kv.Value.(*expvar.Map); ok {
			inner.Do(func(kv expvar.KeyValue) {
				if v, ok := kv.Value.(*expvar.Int); ok {
					n += v.Value()
				}
			})
		}
	})
	return n
}

// restartedHelpers serves a helper with the agent's cgroup parent, the
// one before the runtime container started again, and one with the new
// parent, whose gate refuses, counts and audits every containerd call that
// reaches it. The switch points at the first.
func restartedHelpers(t *testing.T) (sw *switchSocket, newSock string, reached *atomic.Int32) {
	t.Helper()
	const before, after = "/kubepods/pod1/ctr-a/sandboxes", "/kubepods/pod1/ctr-b/sandboxes"
	oldSock, newSock := sockPath(t), sockPath(t)
	realHelperWith(t, oldSock, func(c *rootd.Config) { c.Policy.CgroupParent = before }, nil)
	reached = &atomic.Int32{}
	realHelperWith(t, newSock, func(c *rootd.Config) { c.Policy.CgroupParent = after }, func(o *rootd.Options) {
		o.Containerd = func(_ any, _ grpc.ServerStream) error {
			reached.Add(1)
			return rootdpb.Refused(codes.InvalidArgument, "cgroup", "test gate: refused")
		}
	})
	return newSwitchSocket(t, oldSock), newSock, reached
}

// TestContainerdDialChecksTheHelperItReached ⭐ (#1992): the runtime
// container starts again between a containerd dial's two steps, and with
// it a helper whose sandboxes' cgroup parent moved. The handshake that
// lets the connection through must start after the dial, so it cannot get
// its answer from the helper before: no containerd call reaches the new
// helper's gate, and none is counted, or audited, as a refusal. Shaking
// hands first and dialing second let the first call through on the old
// helper's answer.
func TestContainerdDialChecksTheHelperItReached(t *testing.T) {
	sw, newSock, reached := restartedHelpers(t)
	hook := &movedHook{}
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", hook)
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	var restart sync.Once
	c.testDialStep = func(step string) {
		if step == "between" {
			restart.Do(func() { sw.to(newSock) })
		}
	}
	refusals := refusalsCounted()
	ctr, err := cntr.New(c.Socket(), append(c.ContainerdOptions(), cntr.WithDefaultNamespace("aerolvm"))...)
	if err != nil {
		t.Fatal(err)
	}
	defer ctr.Close()
	// The first call dials, and the container restarts between the steps.
	_, err = ctr.Version(ctxT(t))
	if sw.at() != newSock {
		t.Fatal("the restart never came: no containerd dial ran both steps")
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("containerd Version = %v, and %d calls reached the new helper's gate", err, n)
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("containerd Version = %v, want ErrUnavailable", err)
	}
	var pm *ParentMovedError
	eventually(t, func() error {
		if err := c.Ensure(ctxT(t)); !errors.As(err, &pm) {
			return fmt.Errorf("Ensure = %v, want a ParentMovedError", err)
		}
		return nil
	})
	if _, err := ctr.Version(ctxT(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("containerd Version after the move = %v, want ErrUnavailable", err)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate", n)
	}
	if got := refusalsCounted(); got != refusals {
		t.Fatalf("refusals counted went from %d to %d", refusals, got)
	}
	hook.heardOnce(t)
}

// TestStaleSessionAfterAFailedHandshake (#1992): a handshake fails (here
// the parent moved) and drops the session. A caller that loaded that
// session before the failure must shake hands again, not take the drop
// for a newer session another caller made, and pass with none.
func TestStaleSessionAfterAFailedHandshake(t *testing.T) {
	sw, newSock, _ := restartedHelpers(t)
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", &movedHook{})
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	stale := c.sess.Load()
	sw.to(newSock)
	var pm *ParentMovedError
	eventually(t, func() error {
		if err := c.recheck(ctxT(t), c.started.Load()); !errors.As(err, &pm) {
			return fmt.Errorf("a new handshake = %v, want a ParentMovedError", err)
		}
		return nil
	})
	if s := c.sess.Load(); s != nil {
		t.Fatal("a failed handshake kept its session")
	}
	before := c.started.Load()
	if err := c.handshake(ctxT(t), stale); !errors.As(err, &pm) {
		t.Fatalf("handshake on the dropped session = %v, want a ParentMovedError", err)
	}
	if n := c.started.Load() - before; n != 1 {
		t.Fatalf("%d handshakes started for the dropped session, want 1", n)
	}
}

// TestFailedContainerdDialLeavesNoConnection (#1992): a containerd dial
// whose handshake fails after it connected closes that connection; a
// helper whose parent moved is asked again on every redial, and each one
// would otherwise leave a socket open for as long as sandboxd runs.
func TestFailedContainerdDialLeavesNoConnection(t *testing.T) {
	sw, newSock, reached := restartedHelpers(t)
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", &movedHook{})
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	sw.to(newSock)
	var pm *ParentMovedError
	eventually(t, func() error {
		if err := c.recheck(ctxT(t), c.started.Load()); !errors.As(err, &pm) {
			return fmt.Errorf("a new handshake = %v, want a ParentMovedError", err)
		}
		if n := sw.open.Load(); n != 0 {
			return fmt.Errorf("%d connections open", n)
		}
		return nil
	})
	const dials = 5
	for i := range dials {
		conn, err := c.DialContainerd(ctxT(t), "")
		if !errors.As(err, &pm) || conn != nil {
			t.Fatalf("dial %d = %v, %v, want no connection and a ParentMovedError", i+1, conn, err)
		}
	}
	eventually(t, func() error {
		if n := sw.open.Load(); n != 0 {
			return fmt.Errorf("%d of %d failed dials left a connection open", n, dials)
		}
		return nil
	})
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate", n)
	}

	// sandboxd stops while a dial is between its steps: that dial closes
	// what it made, and a dial after the client closed connects to nothing
	// (it never comes between the steps, which only a connection does).
	var betweens atomic.Int32
	c.testDialStep = func(step string) {
		if step == "between" && betweens.Add(1) == 1 {
			_ = c.Close()
		}
	}
	if conn, err := c.DialContainerd(ctxT(t), ""); conn != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial while the client closed = %v, %v, want no connection and ErrUnavailable", conn, err)
	}
	if conn, err := c.DialContainerd(ctxT(t), ""); conn != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial on a closed client = %v, %v, want no connection and ErrUnavailable", conn, err)
	}
	if n := betweens.Load(); n != 1 {
		t.Fatalf("%d dials connected, want 1: the one the close came during (a closed client must not connect)", n)
	}
	eventually(t, func() error {
		if n := sw.open.Load(); n != 0 {
			return fmt.Errorf("%d connections open after the client closed", n)
		}
		return nil
	})
}

// TestConcurrentContainerdDialsDuringARestart (#1992): several containerd
// clients dial at once while the runtime container starts again. Each
// dial waits between its two steps until all of them have connected; then
// the old helper goes and the new one, whose parent moved, comes. Every
// dial needs a handshake that started after it connected, so none reaches
// the new helper's gate, and the refusal count stays where it was.
func TestConcurrentContainerdDialsDuringARestart(t *testing.T) {
	const clients = 8
	sw, newSock, reached := restartedHelpers(t)
	hook := &movedHook{}
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", hook)
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	var arrived atomic.Int32
	release := make(chan struct{})
	c.testDialStep = func(step string) {
		if step != "between" {
			return
		}
		if arrived.Add(1) == clients {
			sw.to(newSock)
			close(release)
		}
		select {
		case <-release:
		case <-time.After(5 * time.Second): // a dial that never came: the check below says so
		}
	}
	refusals := refusalsCounted()
	ctx := ctxT(t)
	errs := make([]error, clients)
	var wg sync.WaitGroup
	for i := range clients {
		ctr, err := cntr.New(c.Socket(), append(c.ContainerdOptions(), cntr.WithDefaultNamespace("aerolvm"))...)
		if err != nil {
			t.Fatal(err)
		}
		defer ctr.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = ctr.Version(ctx)
		}()
	}
	wg.Wait()
	if n := arrived.Load(); n < clients {
		t.Fatalf("%d of %d dials came between their two steps", n, clients)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate (Version errors: %v)", n, errs)
	}
	for i, err := range errs {
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("client %d: containerd Version = %v, want ErrUnavailable", i+1, err)
		}
	}
	var pm *ParentMovedError
	eventually(t, func() error {
		if err := c.Ensure(ctxT(t)); !errors.As(err, &pm) {
			return fmt.Errorf("Ensure = %v, want a ParentMovedError", err)
		}
		return nil
	})
	if got := refusalsCounted(); got != refusals {
		t.Fatalf("refusals counted went from %d to %d", refusals, got)
	}
	hook.heardOnce(t)
}

// TestHandshakeFromBeforeTheDialDoesNotVouchForIt (#1992): a handshake
// that started before a containerd dial connected is still running when
// the dial's check comes, and it answers yes: the helper before, now gone,
// answered it. The dial must not take that answer. It waits that
// handshake out and starts its own, which finds the parent moved. The test
// holds the early handshake open and ends it when the dial waits on it.
func TestHandshakeFromBeforeTheDialDoesNotVouchForIt(t *testing.T) {
	sw, newSock, reached := restartedHelpers(t)
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", &movedHook{})
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	sw.to(newSock)
	// Close ends an attempt through its connection: give it one that
	// never dials.
	idle, err := grpc.NewClient("passthrough:///early", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })
	c.mu.Lock()
	early := &attempt{done: make(chan struct{}), conn: idle, seq: c.started.Add(1)}
	c.inflight = early
	c.mu.Unlock()
	var waits atomic.Int32
	c.testDialStep = func(step string) {
		if step == "wait" && waits.Add(1) == 1 {
			c.mu.Lock()
			c.inflight = nil
			c.mu.Unlock()
			close(early.done) // early.err stays nil: the answer is yes
		}
	}
	conn, err := c.DialContainerd(ctxT(t), "")
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("the dial took the yes of a handshake that started before it connected (%d waits)", waits.Load())
	}
	var pm *ParentMovedError
	if !errors.As(err, &pm) && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial = %v, want a ParentMovedError or ErrUnavailable", err)
	}
	if n := waits.Load(); n < 2 {
		t.Fatalf("the dial waited on %d handshakes, want the early one and its own", n)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate", n)
	}

	// The early handshake hangs past the dial's deadline: the dial gives up
	// as the caller asked, with no connection left open, and the early one
	// is not cut short for the callers that share it.
	c.mu.Lock()
	hung := &attempt{done: make(chan struct{}), conn: idle, seq: c.started.Add(1)}
	c.inflight = hung
	c.mu.Unlock()
	c.testDialStep = nil
	short, cancel := context.WithTimeout(ctxT(t), 50*time.Millisecond)
	defer cancel()
	conn, err = c.DialContainerd(short, "")
	if conn != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial past its deadline = %v, %v, want no connection and ErrUnavailable", conn, err)
	}
	c.mu.Lock()
	still := c.inflight == hung
	c.inflight = nil
	c.mu.Unlock()
	close(hung.done)
	if !still {
		t.Fatal("the dial that gave up ended the handshake it was waiting out")
	}
	eventually(t, func() error {
		if n := sw.open.Load(); n != 0 {
			return fmt.Errorf("%d connections open after the dial gave up", n)
		}
		return nil
	})
}

// TestHandshakeStartedDuringTheDialDoesNotVouchForIt (#1992): a containerd
// dial reads its floor, the count of handshakes started, only once dial has
// returned, so it waits out every handshake that started before then and
// never takes its answer. Read before the dial, the floor would let a
// handshake that started while the dial was still connecting vouch for it.
// Sent to the helper before a restart, that handshake answers yes, and the
// connection, which reached the helper after it, would pass: #1992 again,
// in a smaller window. The test starts that handshake from the dial's peer
// check, the one step inside dial a test can reach, with the moved helper
// at the socket, and has it answer yes.
func TestHandshakeStartedDuringTheDialDoesNotVouchForIt(t *testing.T) {
	sw, newSock, reached := restartedHelpers(t)
	c := parentClient(t, sw.path, "/kubepods/pod1/ctr-a/sandboxes", &movedHook{})
	idle, err := grpc.NewClient("passthrough:///during", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })
	// The session's own dials run the peer check too, so it is wrapped
	// before the first one, and starts the handshake only once armed.
	var armed atomic.Bool
	var during atomic.Pointer[attempt]
	check := c.peer
	c.peer = func(conn net.Conn) error {
		if armed.CompareAndSwap(true, false) {
			c.mu.Lock()
			a := &attempt{done: make(chan struct{}), conn: idle, seq: c.started.Add(1)}
			c.inflight = a
			c.mu.Unlock()
			during.Store(a)
		}
		return check(conn)
	}
	if err := c.Ensure(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	sw.to(newSock)
	var waits atomic.Int32
	var ended atomic.Bool
	c.testDialStep = func(step string) {
		if step != "wait" {
			return
		}
		waits.Add(1)
		a := during.Load()
		if a == nil || !ended.CompareAndSwap(false, true) {
			return
		}
		c.mu.Lock()
		if c.inflight == a {
			c.inflight = nil
		}
		c.mu.Unlock()
		close(a.done) // a.err stays nil: the answer is yes
	}
	armed.Store(true)
	conn, err := c.DialContainerd(ctxT(t), "")
	if during.Load() == nil {
		t.Fatal("the dial's peer check started no handshake")
	}
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("the dial took the yes of a handshake that started while it was connecting (%d waits)", waits.Load())
	}
	var pm *ParentMovedError
	if !errors.As(err, &pm) && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("dial = %v, want a ParentMovedError or ErrUnavailable", err)
	}
	if n := waits.Load(); n < 2 {
		t.Fatalf("the dial waited on %d handshakes, want the one from its dial and its own", n)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d containerd calls reached the new helper's gate", n)
	}
}
