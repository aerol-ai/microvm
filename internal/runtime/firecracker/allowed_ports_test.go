package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeGuestToolboxd stands in for the agents of every guest a test makes.
// It answers POST /admin/allowed-ports as toolboxd does and counts every
// request: a request the test does not expect is a push R1 should have
// skipped.
type fakeGuestToolboxd struct {
	mu     sync.Mutex
	status int
	bodies []string
	auths  []string
	srv    *httptest.Server
}

func newFakeGuestToolboxd(t *testing.T) *fakeGuestToolboxd {
	t.Helper()
	f := &fakeGuestToolboxd{}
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

// wire points d's pushes at the fake, whatever the guest's address.
func (f *fakeGuestToolboxd) wire(d *Driver) {
	addr := strings.TrimPrefix(f.srv.URL, "http://")
	d.toolboxAddr = func(string) string { return addr }
}

func (f *fakeGuestToolboxd) pushes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bodies)
}

func (f *fakeGuestToolboxd) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.auths)
}

func (f *fakeGuestToolboxd) fail(status int) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

// kvmCreate makes a running KVM sandbox and returns its guest address.
func kvmCreate(t *testing.T, f *driverFixture, id string) string {
	t.Helper()
	state, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, OverlaySizeGB: 1,
	}, id, "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return state.ContainerIP
}

func kvmStopStart(t *testing.T, f *driverFixture, id string) string {
	t.Helper()
	if err := f.driver.Stop(context.Background(), id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	state, err := f.driver.StartWithIdentity(context.Background(), id, id, "tok")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return state.ContainerIP
}

func noEnvLoader(context.Context) (map[string]string, error) { return nil, nil }

// syncPorts is what Service.syncAllowedPorts does after a create, a start or a
// reconcile pass: hand the driver the sandbox's exposed ports.
func syncPorts(t *testing.T, d *Driver, ip string, ports []int) {
	t.Helper()
	if err := d.PushAllowedPorts(context.Background(), ip, "tok", ports); err != nil {
		t.Fatalf("PushAllowedPorts(%s, %v): %v", ip, ports, err)
	}
}

// TestNoPushWhenTheAgentHoldsTheList is R1: a create or a start of a
// sandbox with no exposed ports makes no HTTP call, on every path a
// Firecracker agent comes up on. The fake counts every request; each row
// expects none.
func TestNoPushWhenTheAgentHoldsTheList(t *testing.T) {
	for _, tc := range []struct {
		name string
		// run brings a sandbox up and returns the driver and the address
		// the service would sync, as it does after a create or a start.
		run func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string)
	}{
		{
			name: "cold create",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				return f.driver, kvmCreate(t, f, "sb-cold")
			},
		},
		{
			name: "warm claim",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				stageWarmFixture(t, f)
				stageWarmTemplate(t, f, false)
				state, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
					Image: "alpine:3.20", MemoryMB: 128, TemplateID: "tpl-warm",
				}, "sb-warm", "tok", nil)
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				return f.driver, state.ContainerIP
			},
		},
		{
			// SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT: a command create claims
			// a warm VM and starts its program over vsock; its agent holds
			// no list, as any warm claim's.
			name: "warm claim with a command, setting on",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				f.driver.cfg.CommandFromSnapshot = true
				stageWarmFixture(t, f)
				stageWarmTemplate(t, f, false)
				state, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
					Image: "alpine:3.20", MemoryMB: 128, TemplateID: "tpl-warm", ContainerCommand: []string{"sleep", "60"},
				}, "sb-warm-cmd", "tok", nil)
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				return f.driver, state.ContainerIP
			},
		},
		{
			name: "snapshot load with a command, setting on",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				f.driver.cfg.CommandFromSnapshot = true
				stageSnapshotTemplate(t, f, true)
				state, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
					Image: "alpine:3.20", MemoryMB: 128, TemplateID: "tpl-snap", ContainerCommand: []string{"sleep", "60"},
				}, "sb-load-cmd", "tok", nil)
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				if f.client.snapshotLoad == nil {
					t.Fatal("the create did not load the snapshot")
				}
				return f.driver, state.ContainerIP
			},
		},
		{
			name: "KVM stop and start",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				kvmCreate(t, f, "sb-ss")
				return f.driver, kvmStopStart(t, f, "sb-ss")
			},
		},
		{
			name: "KVM stop, sandboxd restart, start",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := newDriverFixture(t)
				tb.wire(f.driver)
				kvmCreate(t, f, "sb-restart")
				if err := f.driver.Stop(context.Background(), "sb-restart"); err != nil {
					t.Fatalf("Stop: %v", err)
				}
				// A restart loses the driver's memory; the stop's manifest
				// on disk keeps the list.
				f.driver.allowed = allowedports.Known{}
				state, err := f.driver.StartWithIdentity(context.Background(), "sb-restart", "sb-restart", "tok")
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				return f.driver, state.ContainerIP
			},
		},
		{
			name: "Nitro stop and start",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				f := nitroFixture(t, 4)
				tb.wire(f.driver)
				nitroStopped(t, f, "sb-nitro")
				state, err := f.driver.StartWithIdentityEnv(context.Background(), "sb-nitro", "sb-nitro", "tok", noEnvLoader)
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				return f.driver, state.ContainerIP
			},
		},
		{
			name: "KVM move to another worker",
			run: func(t *testing.T, tb *fakeGuestToolboxd) (*Driver, string) {
				a, b := newDriverFixture(t), newDriverFixture(t)
				tb.wire(a.driver)
				tb.wire(b.driver)
				kvmCreate(t, a, "sb-move")
				if err := a.driver.Stop(context.Background(), "sb-move"); err != nil {
					t.Fatalf("Stop on A: %v", err)
				}
				var bundle bytes.Buffer
				if err := a.driver.ExportSandboxSnapshot(context.Background(), "sb-move", &bundle); err != nil {
					t.Fatalf("export: %v", err)
				}
				if err := b.driver.ImportSandboxSnapshot(context.Background(), "sb-move", &bundle); err != nil {
					t.Fatalf("import on B: %v", err)
				}
				state, err := b.driver.StartWithIdentity(context.Background(), "sb-move", "sb-move", "tok")
				if err != nil {
					t.Fatalf("Start on B: %v", err)
				}
				return b.driver, state.ContainerIP
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb := newFakeGuestToolboxd(t)
			d, ip := tc.run(t, tb)
			if ip == "" {
				t.Fatal("no guest address")
			}
			syncPorts(t, d, ip, nil)
			syncPorts(t, d, ip, []int{})
			if got := tb.pushes(); len(got) != 0 {
				t.Fatalf("%d pushes %v; a sandbox with no exposed ports must make none", len(got), got)
			}
			// An expose then sends its list once; the same list again
			// sends nothing.
			syncPorts(t, d, ip, []int{8080})
			syncPorts(t, d, ip, []int{8080})
			if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[8080]}`}) {
				t.Fatalf("pushes after an expose = %v, want one of [8080]", got)
			}
		})
	}
}

// TestPushWhenTheAgentMayHoldAnotherList: the starts with no exposed ports
// that must push, exactly once.
func TestPushWhenTheAgentMayHoldAnotherList(t *testing.T) {
	t.Run("a port unexposed while the sandbox was stopped", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		ip := kvmCreate(t, f, "sb-unexposed")
		syncPorts(t, f.driver, ip, []int{8080}) // expose
		if err := f.driver.Stop(context.Background(), "sb-unexposed"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		manifest, err := f.driver.readSandboxSnapshotManifest("sb-unexposed")
		if err != nil || manifest.AllowedPorts == nil || !slices.Equal(*manifest.AllowedPorts, []int{8080}) {
			t.Fatalf("manifest allowed ports = %v, %v; want [8080]", manifest.AllowedPorts, err)
		}
		// The unexpose lands while the sandbox is stopped: the service
		// pushes nothing then. The restored agent still serves 8080.
		state, err := f.driver.StartWithIdentity(context.Background(), "sb-unexposed", "sb-unexposed", "tok")
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		syncPorts(t, f.driver, state.ContainerIP, nil)
		syncPorts(t, f.driver, state.ContainerIP, nil)
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[8080]}`, `{"ports":[]}`}) {
			t.Fatalf("pushes = %v; want the expose's, then exactly one empty list", got)
		}
	})
	t.Run("a sandbox stopped before the manifest recorded the list", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		kvmCreate(t, f, "sb-old")
		// As a stop by an older sandboxd: the driver did not know the list.
		f.driver.allowed = allowedports.Known{}
		if err := f.driver.Stop(context.Background(), "sb-old"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if manifest, err := f.driver.readSandboxSnapshotManifest("sb-old"); err != nil || manifest.AllowedPorts != nil {
			t.Fatalf("manifest allowed ports = %v, %v; want none", manifest.AllowedPorts, err)
		}
		state, err := f.driver.StartWithIdentity(context.Background(), "sb-old", "sb-old", "tok")
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		syncPorts(t, f.driver, state.ContainerIP, nil)
		syncPorts(t, f.driver, state.ContainerIP, nil)
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[]}`}) {
			t.Fatalf("pushes = %v; want exactly one", got)
		}
	})
}

// TestAllowedPortsAcrossLifecycle: the other cases the list goes through.
func TestAllowedPortsAcrossLifecycle(t *testing.T) {
	t.Run("ports kept across a KVM stop and start make no push", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		ip := kvmCreate(t, f, "sb-keep")
		syncPorts(t, f.driver, ip, []int{8080, 3000})
		syncPorts(t, f.driver, ip, []int{3000, 8080}) // reconcile: same list
		ip = kvmStopStart(t, f, "sb-keep")
		syncPorts(t, f.driver, ip, []int{8080, 3000})
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[3000,8080]}`}) {
			t.Fatalf("pushes = %v; want only the expose's", got)
		}
		if auths := tb.authHeaders(); len(auths) != 1 || auths[0] != "Bearer tok" {
			t.Fatalf("auth = %v", auths)
		}
	})
	t.Run("a Nitro start boots afresh, so its ports are sent again", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := nitroFixture(t, 4)
		tb.wire(f.driver)
		nitroRunning(t, f, "sb-nitro-ports")
		ip := "172.16.0.2"
		syncPorts(t, f.driver, ip, []int{8080})
		if err := f.driver.Stop(context.Background(), "sb-nitro-ports"); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		state, err := f.driver.StartWithIdentityEnv(context.Background(), "sb-nitro-ports", "sb-nitro-ports", "tok", noEnvLoader)
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		syncPorts(t, f.driver, state.ContainerIP, []int{8080})
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[8080]}`, `{"ports":[8080]}`}) {
			t.Fatalf("pushes = %v; want the expose's, then the same list to the fresh guest", got)
		}
	})
	t.Run("a failed push is sent again by the next sync", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		ip := kvmCreate(t, f, "sb-fail")
		tb.fail(http.StatusInternalServerError)
		err := f.driver.PushAllowedPorts(context.Background(), ip, "tok", []int{8080})
		if err == nil || errors.Is(err, models.ErrRuntimeNotImplemented) {
			t.Fatalf("err = %v, want the guest's refusal", err)
		}
		tb.fail(http.StatusOK)
		syncPorts(t, f.driver, ip, []int{8080})
		syncPorts(t, f.driver, ip, []int{8080})
		if got := tb.pushes(); len(got) != 2 {
			t.Fatalf("pushes = %v; want the failed one, then one that took", got)
		}
	})
	t.Run("a destroy forgets the address; the next sandbox there is fresh", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		ip := kvmCreate(t, f, "sb-gone")
		syncPorts(t, f.driver, ip, []int{8080})
		if err := f.driver.Destroy(context.Background(), &models.Sandbox{ID: "sb-gone", ContainerIP: ip}); err != nil {
			t.Fatalf("Destroy: %v", err)
		}
		if _, known := f.driver.allowed.Held(ip); known {
			t.Fatal("a destroyed sandbox's address is still known")
		}
		next := kvmCreate(t, f, "sb-next")
		syncPorts(t, f.driver, next, nil)
		if got := tb.pushes(); len(got) != 1 {
			t.Fatalf("pushes = %v; want only the first sandbox's", got)
		}
	})
	t.Run("a VM adopted after a sandboxd restart pushes once", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		f := newDriverFixture(t)
		tb.wire(f.driver)
		ip := kvmCreate(t, f, "sb-adopted")
		f.driver.allowed = allowedports.Known{}
		syncPorts(t, f.driver, ip, nil)
		syncPorts(t, f.driver, ip, nil)
		if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[]}`}) {
			t.Fatalf("pushes = %v; want exactly one", got)
		}
	})
	t.Run("no guest address is an error, not a push", func(t *testing.T) {
		tb := newFakeGuestToolboxd(t)
		d := New(Config{}, nil)
		tb.wire(d)
		if err := d.PushAllowedPorts(context.Background(), " ", "tok", []int{80}); err == nil {
			t.Fatal("a push with no address succeeded")
		}
		if got := tb.pushes(); len(got) != 0 {
			t.Fatalf("pushes = %v", got)
		}
	})
}

// pushOnFirstDial runs fn on the first vsock dial, then dials as next does.
// A KVM start's first dial is its handshake, just after the VM resumed:
// the moment a push from the service could land.
type pushOnFirstDial struct {
	next VsockDialer
	once sync.Once
	fn   func()
}

func (p *pushOnFirstDial) Dial(ctx context.Context, socketPath string, cid, port uint32) (io.ReadWriteCloser, error) {
	p.once.Do(p.fn)
	return p.next.Dial(ctx, socketPath, cid, port)
}

// A push that lands while a KVM start is still adopting the resumed agent is
// kept: the start records the saved list before the VM resumes, never after.
func TestPushDuringAKVMStartIsKept(t *testing.T) {
	tb := newFakeGuestToolboxd(t)
	f := newDriverFixture(t)
	tb.wire(f.driver)
	ip := kvmCreate(t, f, "sb-race")
	if err := f.driver.Stop(context.Background(), "sb-race"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	f.driver.SetVsockDialer(&pushOnFirstDial{next: f.vsock, fn: func() {
		// An expose of 8080 while the start runs.
		syncPorts(t, f.driver, ip, []int{8080})
	}})
	state, err := f.driver.StartWithIdentity(context.Background(), "sb-race", "sb-race", "tok")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	syncPorts(t, f.driver, state.ContainerIP, []int{8080}) // the start's own sync
	if got := tb.pushes(); !slices.Equal(got, []string{`{"ports":[8080]}`}) {
		t.Fatalf("pushes = %v; the start's saved list overwrote the push made during it", got)
	}
}

// A KVM start that fails after the list was recorded leaves the address
// unknown, so the next start's sync pushes.
func TestFailedKVMStartForgetsTheList(t *testing.T) {
	f := newDriverFixture(t)
	ip := kvmCreate(t, f, "sb-failstart")
	if err := f.driver.Stop(context.Background(), "sb-failstart"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	f.client.patchVMErr = errors.New("resume refused")
	if _, err := f.driver.StartWithIdentity(context.Background(), "sb-failstart", "sb-failstart", "tok"); err == nil {
		t.Fatal("the start succeeded")
	}
	if _, known := f.driver.allowed.Held(ip); known {
		t.Fatal("a failed start left the saved list recorded")
	}
}

// The manifest's key is part of the stop's file format: a stop by this
// sandboxd and a start by another must read it the same way.
func TestManifestAllowedPortsJSON(t *testing.T) {
	const head = `{"version":1,"sandbox_id":"sb-1","vsock_cid":3`
	for _, tc := range []struct {
		name  string
		json  string
		want  []int
		known bool
	}{
		{name: "no key: unknown (a stop by an older sandboxd)", json: head + `}`},
		{name: "an empty list: known, holds none", json: head + `,"allowed_ports":[]}`, want: []int{}, known: true},
		{name: "a list", json: head + `,"allowed_ports":[8080]}`, want: []int{8080}, known: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m sandboxSnapshotManifest
			if err := json.Unmarshal([]byte(tc.json), &m); err != nil {
				t.Fatal(err)
			}
			if (m.AllowedPorts != nil) != tc.known {
				t.Fatalf("AllowedPorts = %v, want known=%v", m.AllowedPorts, tc.known)
			}
			if tc.known && !slices.Equal(*m.AllowedPorts, tc.want) {
				t.Fatalf("AllowedPorts = %v, want %v", *m.AllowedPorts, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		ports *[]int
		want  string
	}{
		{ports: nil, want: ""},
		{ports: &[]int{}, want: `"allowed_ports":[]`},
		{ports: &[]int{3000, 8080}, want: `"allowed_ports":[3000,8080]`},
	} {
		raw, err := json.Marshal(sandboxSnapshotManifest{Version: 1, AllowedPorts: tc.ports})
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && strings.Contains(string(raw), "allowed_ports") || tc.want != "" && !strings.Contains(string(raw), tc.want) {
			t.Fatalf("manifest JSON %s, want %q", raw, tc.want)
		}
	}
}

func TestGuestToolboxAddr(t *testing.T) {
	d := New(Config{}, nil)
	if got := d.guestToolboxAddr("172.16.0.2"); got != "172.16.0.2:2280" {
		t.Fatalf("addr = %q, want the guest's toolbox port", got)
	}
}
