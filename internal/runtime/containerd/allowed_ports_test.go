package containerd

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeContainerToolboxd stands in for every container's toolboxd. It
// answers POST /admin/allowed-ports and counts every push: a push a test
// does not expect is one the driver should have skipped.
type fakeContainerToolboxd struct {
	mu     sync.Mutex
	status int
	bodies []string
	auths  []string
	srv    *httptest.Server
}

func newFakeContainerToolboxd(t *testing.T) *fakeContainerToolboxd {
	t.Helper()
	f := &fakeContainerToolboxd{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		status := f.status
		if r.Method == http.MethodPost && r.URL.Path == allowedports.Path {
			f.bodies = append(f.bodies, string(body))
			f.auths = append(f.auths, r.Header.Get("Authorization"))
		}
		f.mu.Unlock()
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeContainerToolboxd) wire(d *Driver) {
	addr := strings.TrimPrefix(f.srv.URL, "http://")
	d.toolboxAddr = func(string) string { return addr }
}

func (f *fakeContainerToolboxd) pushes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bodies)
}

func ctrCreate(t *testing.T, d *Driver, id, runtime string) string {
	t.Helper()
	state, err := d.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", Runtime: runtime, ContainerCommand: []string{"sleep", "inf"},
	}, id, "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return state.ContainerIP
}

func ctrSync(t *testing.T, d *Driver, ip string, ports []int) {
	t.Helper()
	if err := d.PushAllowedPorts(context.Background(), ip, "tok", ports); err != nil {
		t.Fatalf("PushAllowedPorts(%s, %v): %v", ip, ports, err)
	}
}

// TestContainerdNoPushWhenTheToolboxHoldsTheList is R1 on containerd: a
// create or a start of a sandbox with no exposed ports makes no HTTP call,
// runc and gVisor alike (one driver path, two shims).
func TestContainerdNoPushWhenTheToolboxHoldsTheList(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, d *Driver) string
	}{
		{name: "runc create", run: func(t *testing.T, d *Driver) string { return ctrCreate(t, d, "sb-runc", "") }},
		{name: "gVisor create", run: func(t *testing.T, d *Driver) string { return ctrCreate(t, d, "sb-gvisor", models.RuntimeGvisor) }},
		{
			name: "stop and start: the new task's toolboxd holds none",
			run: func(t *testing.T, d *Driver) string {
				grace := stopGraceTimeout
				stopGraceTimeout = 10 * time.Millisecond // the fake task ignores SIGTERM
				t.Cleanup(func() { stopGraceTimeout = grace })
				ip := ctrCreate(t, d, "sb-restart", "")
				ctrSync(t, d, ip, []int{8080})
				if err := d.Stop(context.Background(), "sb-restart"); err != nil {
					t.Fatalf("Stop: %v", err)
				}
				state, err := d.StartWithIdentity(context.Background(), "sb-restart", "sb-restart", "tok")
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				return state.ContainerIP
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubToolboxProbe(t)
			tb := newFakeContainerToolboxd(t)
			d := newTestDriver(t)
			tb.wire(d)
			ip := tc.run(t, d)
			before := len(tb.pushes())
			ctrSync(t, d, ip, nil)
			ctrSync(t, d, ip, []int{})
			if got := tb.pushes()[before:]; len(got) != 0 {
				t.Fatalf("%d pushes %v; a sandbox with no exposed ports must make none", len(got), got)
			}
		})
	}
}

func TestContainerdAllowedPortsLifecycle(t *testing.T) {
	t.Run("a push carries the list and the token, then the same list is skipped", func(t *testing.T) {
		stubToolboxProbe(t)
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		ip := ctrCreate(t, d, "sb-push", "")
		ctrSync(t, d, ip, []int{8080, 3000})
		ctrSync(t, d, ip, []int{3000, 8080})
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[3000,8080]}`}) {
			t.Fatalf("pushes = %v", got)
		}
		tb.mu.Lock()
		auths := slices.Clone(tb.auths)
		tb.mu.Unlock()
		if len(auths) != 1 || auths[0] != "Bearer tok" {
			t.Fatalf("auth = %v", auths)
		}
	})
	t.Run("a start that finds the task running keeps what its toolboxd holds", func(t *testing.T) {
		stubToolboxProbe(t)
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		ip := ctrCreate(t, d, "sb-running", "")
		ctrSync(t, d, ip, []int{8080})
		state, err := d.StartWithIdentity(context.Background(), "sb-running", "sb-running", "tok")
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		ctrSync(t, d, state.ContainerIP, []int{8080})
		ctrSync(t, d, state.ContainerIP, nil)
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[8080]}`, `{"ports":[]}`}) {
			t.Fatalf("pushes = %v; want the expose's, then the unexpose's, and nothing for the start", got)
		}
	})
	t.Run("a gVisor move's restore holds the source's list: the first sync pushes once", func(t *testing.T) {
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		state := &models.SandboxRuntimeState{ContainerIP: "10.88.0.9"}
		d.noteCreated(sbruntime.WithRestore(context.Background()), state, "tok")
		ctrSync(t, d, state.ContainerIP, nil)
		ctrSync(t, d, state.ContainerIP, nil)
		if got := tb.pushes(); len(got) != 1 {
			t.Fatalf("pushes = %v; want exactly one", got)
		}
		d.noteCreated(context.Background(), nil, "tok") // no state: nothing recorded
	})
	t.Run("a sandboxd restart: a running container pushes once", func(t *testing.T) {
		stubToolboxProbe(t)
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		ip := ctrCreate(t, d, "sb-adopted", "")
		d.allowed = allowedports.Known{}
		ctrSync(t, d, ip, nil)
		ctrSync(t, d, ip, nil)
		if got := tb.pushes(); len(got) != 1 {
			t.Fatalf("pushes = %v; want exactly one", got)
		}
	})
	t.Run("a destroy forgets the address", func(t *testing.T) {
		stubToolboxProbe(t)
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		ip := ctrCreate(t, d, "sb-gone", "")
		ctrSync(t, d, ip, []int{8080})
		_ = d.Destroy(context.Background(), &models.Sandbox{ID: "sb-gone", ContainerIP: ip})
		if _, known := d.allowed.Held(ip); known {
			t.Fatal("a destroyed sandbox's address is still known")
		}
	})
	t.Run("a failed push is an error, and the next sync sends again", func(t *testing.T) {
		stubToolboxProbe(t)
		tb := newFakeContainerToolboxd(t)
		d := newTestDriver(t)
		tb.wire(d)
		ip := ctrCreate(t, d, "sb-fail", "")
		tb.mu.Lock()
		tb.status = http.StatusInternalServerError
		tb.mu.Unlock()
		if err := d.PushAllowedPorts(context.Background(), ip, "tok", []int{80}); err == nil || errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("err = %v, want the refusal", err)
		}
		tb.mu.Lock()
		tb.status = http.StatusOK
		tb.mu.Unlock()
		ctrSync(t, d, ip, []int{80})
		if got := tb.pushes(); len(got) != 2 {
			t.Fatalf("pushes = %v", got)
		}
	})
	t.Run("no address is an error, not a push", func(t *testing.T) {
		d := newTestDriver(t)
		if err := d.PushAllowedPorts(context.Background(), " ", "tok", nil); err == nil {
			t.Fatal("a push with no address succeeded")
		}
	})
}

func TestContainerdToolboxAddr(t *testing.T) {
	d := newTestDriver(t)
	if got := d.toolboxAddrFor("10.88.0.9"); got != "10.88.0.9:2280" {
		t.Fatalf("addr = %q, want ContainerIP:ToolboxPort", got)
	}
}

// A start that replaces the task forgets the old toolboxd's list before the
// new task runs, so a start that fails after that leaves the sandbox
// unknown (the next sync pushes) instead of matched against the list the
// old toolboxd held (review of #1714).
func TestContainerdFailedStartForgetsTheOldList(t *testing.T) {
	stubToolboxProbe(t)
	grace := stopGraceTimeout
	stopGraceTimeout = 10 * time.Millisecond
	t.Cleanup(func() { stopGraceTimeout = grace })
	tb := newFakeContainerToolboxd(t)
	tr := newFakeTransport()
	d := newTestDriver(t)
	d.SetClient(NewTestClient("aerolvm", tr))
	tb.wire(d)
	ip := ctrCreate(t, d, "sb-failstart", "")
	ctrSync(t, d, ip, []int{8080})
	if err := d.Stop(context.Background(), "sb-failstart"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	tr.mu.Lock()
	tr.containers["sb-failstart"].newTaskErr = errors.New("task refused")
	tr.mu.Unlock()
	if _, err := d.StartWithIdentity(context.Background(), "sb-failstart", "sb-failstart", "tok"); err == nil {
		t.Fatal("the start succeeded")
	}
	if held, known := d.allowed.Held(ip); known {
		t.Fatalf("after a failed start the old list %v is still recorded", held)
	}
}

func TestKnownForgetTokenThroughTheDriver(t *testing.T) {
	d := newTestDriver(t)
	d.allowed.Set("10.88.0.9", "tok", []int{80})
	d.allowed.Set("10.88.0.10", "other", []int{81})
	d.allowed.ForgetToken("tok")
	d.allowed.ForgetToken("")
	if _, known := d.allowed.Held("10.88.0.9"); known {
		t.Fatal("the sandbox's entry is still known")
	}
	if _, known := d.allowed.Held("10.88.0.10"); !known {
		t.Fatal("another sandbox's entry was forgotten")
	}
}
