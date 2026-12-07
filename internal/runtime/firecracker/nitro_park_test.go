package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// --- fakes for the parked pool: one VM, one client and one TAP slot each ---

// parkVMM is a fake VM handle that can also end on its own (Exited).
type parkVMM struct {
	*fakeVMM
	mu     sync.Mutex
	exited bool
}

func (v *parkVMM) Exited() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.exited
}

// parkTapPool hands out a distinct slot per owner, up to cap (0: no cap),
// and moves and frees slots as the store does.
type parkTapPool struct {
	mu          sync.Mutex
	cap         int
	next        int
	owners      map[string]*TapSlot
	transferErr error
	prefixErr   error
	// allocErr fails the next Allocate; nilAlloc and nilTransfer make
	// Allocate or Transfer answer no slot and no error; relErr fails every
	// Release.
	allocErr    error
	nilAlloc    bool
	nilTransfer bool
	relErr      error
	// getErr fails every Get.
	getErr error
	// reuse hands a released slot out again before a new one, as the
	// store does; free holds them.
	reuse bool
	free  []*TapSlot
}

func newParkTapPool() *parkTapPool { return &parkTapPool{owners: map[string]*TapSlot{}} }

func (p *parkTapPool) Allocate(_ context.Context, id string, _ time.Time) (*TapSlot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.allocErr; err != nil {
		p.allocErr = nil
		return nil, err
	}
	if p.nilAlloc {
		return nil, nil
	}
	if s, ok := p.owners[id]; ok {
		return s, nil
	}
	if p.cap > 0 && len(p.owners) >= p.cap {
		return nil, capacity.NewSlotPoolExhausted("firecracker tap pool")
	}
	if p.reuse && len(p.free) > 0 {
		s := p.free[0]
		p.free = p.free[1:]
		p.owners[id] = s
		return s, nil
	}
	p.next++
	n := p.next
	s := &TapSlot{TapName: fmt.Sprintf("fctap%d", n), CIDR: fmt.Sprintf("172.16.%d.0/30", n),
		HostIP: fmt.Sprintf("172.16.%d.1", n), GuestIP: fmt.Sprintf("172.16.%d.2", n), VsockCID: uint32(2 + n)}
	p.owners[id] = s
	return s, nil
}

func (p *parkTapPool) Release(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relErr != nil {
		return p.relErr
	}
	if s, ok := p.owners[id]; ok && p.reuse {
		p.free = append(p.free, s)
	}
	delete(p.owners, id)
	return nil
}

func (p *parkTapPool) Get(_ context.Context, id string) (*TapSlot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.getErr != nil {
		return nil, p.getErr
	}
	return p.owners[id], nil
}

// ReleaseIfOwned frees id's slot only while id holds tapName, as the
// store does.
func (p *parkTapPool) ReleaseIfOwned(_ context.Context, id, tapName string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relErr != nil {
		return false, p.relErr
	}
	s, ok := p.owners[id]
	if !ok || s.TapName != tapName {
		return false, nil
	}
	if p.reuse {
		p.free = append(p.free, s)
	}
	delete(p.owners, id)
	return true, nil
}

func (p *parkTapPool) Transfer(_ context.Context, from, to string, _ time.Time) (*TapSlot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.transferErr != nil {
		return nil, p.transferErr
	}
	if p.nilTransfer {
		return nil, nil
	}
	if t, ok := p.owners[to]; ok {
		if p.owners[from] == t {
			return t, nil
		}
		return nil, fmt.Errorf("target %q already owns %s", to, t.TapName)
	}
	s, ok := p.owners[from]
	if !ok {
		return nil, errors.New("transfer source missing")
	}
	delete(p.owners, from)
	p.owners[to] = s
	return s, nil
}

func (p *parkTapPool) ListOwnerPrefix(_ context.Context, prefix string) (map[string]*TapSlot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.prefixErr != nil {
		return nil, p.prefixErr
	}
	out := map[string]*TapSlot{}
	for owner, s := range p.owners {
		if strings.HasPrefix(owner, prefix) {
			out[owner] = s
		}
	}
	return out, nil
}

// ownersWith lists the owners whose name starts with prefix.
func (p *parkTapPool) ownersWith(prefix string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for owner := range p.owners {
		if strings.HasPrefix(owner, prefix) {
			out = append(out, owner)
		}
	}
	slices.Sort(out)
	return out
}

// parkDialer is a guest agent per VM socket: it acks every op, except an op
// a test makes one guest refuse, and a dead guest refuses the dial. It keeps
// every op each guest got, in order, and the raw lines.
type parkDialer struct {
	mu     sync.Mutex
	dead   map[string]bool
	refuse map[string]string
	ops    map[string][]string
	raw    map[string][]string
	// failDial fails one socket's nth dial (1-based) only.
	failDial map[string]int
	dials    map[string]int
}

func newParkDialer() *parkDialer {
	return &parkDialer{dead: map[string]bool{}, refuse: map[string]string{}, ops: map[string][]string{}, raw: map[string][]string{},
		failDial: map[string]int{}, dials: map[string]int{}}
}

func (d *parkDialer) Dial(_ context.Context, socket string, _, _ uint32) (io.ReadWriteCloser, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dials[socket]++
	if d.dead[socket] || d.failDial[socket] == d.dials[socket] {
		return nil, errors.New("vsock: connection refused (fake)")
	}
	return &parkConn{d: d, socket: socket}, nil
}

func (d *parkDialer) opsOf(socket string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.ops[socket])
}

func (d *parkDialer) rawOf(socket string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.raw[socket], "")
}

type parkConn struct {
	d      *parkDialer
	socket string
	buf    []byte
	pos    int
}

func (c *parkConn) Write(p []byte) (int, error) {
	var msg struct {
		Op string `json:"op"`
	}
	_ = json.Unmarshal(bytes.TrimSpace(p), &msg)
	c.d.mu.Lock()
	c.d.ops[c.socket] = append(c.d.ops[c.socket], msg.Op)
	c.d.raw[c.socket] = append(c.d.raw[c.socket], string(p))
	refused := c.d.refuse[c.socket] == msg.Op
	c.d.mu.Unlock()
	c.buf = []byte(`{"ok":true}` + "\n")
	if refused {
		c.buf = []byte(`{"error":"refused (fake)"}` + "\n")
	}
	return len(p), nil
}

func (c *parkConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.buf) {
		return 0, io.EOF
	}
	n := copy(p, c.buf[c.pos:])
	c.pos += n
	return n, nil
}

func (c *parkConn) Close() error { return nil }

// parkRootfs records each build's request and can hold a build (hook).
type parkRootfs struct {
	*fakeRootfs
	mu   sync.Mutex
	reqs []RootfsBuildRequest
	hook func(ctx context.Context, req RootfsBuildRequest) error
}

func (r *parkRootfs) Build(ctx context.Context, req RootfsBuildRequest) (*RootfsResult, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	hook := r.hook
	r.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return nil, err
		}
	}
	return r.fakeRootfs.Build(ctx, req)
}

func (r *parkRootfs) builds() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

type parkFixture struct {
	d      *Driver
	tap    *parkTapPool
	host   *fakeTapHost
	dial   *parkDialer
	rootfs *parkRootfs
	// rules is the guest firewall; netErr is what the floor gate answers
	// (nil: the node's floor and guard are in).
	rules  *parkRules
	netMu  sync.Mutex
	netErr error

	mu      sync.Mutex
	vms     map[string]*parkVMM
	order   []string // VM ids in spawn order
	clients map[string]*fakeClient
	// vmErr is set on the next VM spawned (startErr, waitErr...).
	vmErr func(*fakeVMM)
	pid   int
}

const parkImage = "python:3.12-slim"

// parkedShape is the create a 1-vCPU, 512 MiB parked python VM serves.
func parkedShape(env map[string]string) models.CreateSandboxRequest {
	return models.CreateSandboxRequest{Image: parkImage, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512, Env: env}
}

func entry(count int) config.NitroParkedPoolEntry {
	return config.NitroParkedPoolEntry{Image: parkImage, VCPUs: 1, MemoryMB: 512, Count: count}
}

func newParkFixture(tb testing.TB, hostVcpus int) *parkFixture {
	tb.Helper()
	tmp := tb.TempDir()
	kernel := filepath.Join(tmp, "bzImage")
	runDir := filepath.Join(tmp, "run")
	if err := os.WriteFile(kernel, []byte{0}, 0o644); err != nil {
		tb.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		tb.Fatal(err)
	}
	d := New(Config{
		KernelImage: kernel, RunDir: runDir, OverlayEnabled: true, PostResumeTimeout: 20 * time.Millisecond,
		Backend: config.FirecrackerBackendNitro, ToolboxBinaryPath: filepath.Join(tmp, "toolboxd"),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.budget = budgetFor(hostVcpus, 0, 0)
	d.toolboxTCPProbe = func(context.Context, string, string, *TapSlot, bool) {}
	pf := &parkFixture{d: d, tap: newParkTapPool(), host: &fakeTapHost{}, dial: newParkDialer(),
		rootfs: &parkRootfs{fakeRootfs: &fakeRootfs{}}, vms: map[string]*parkVMM{}, clients: map[string]*fakeClient{},
		rules: newParkRules()}
	d.SetPool(pf.tap)
	d.SetTapHost(pf.host)
	d.SetVsockDialer(pf.dial)
	d.SetRootfsBuilder(pf.rootfs)
	d.SetNetRules(pf.rules)
	d.SetNitroParkGate(pf.netReady)
	d.SetSpawner(func(cfg Config, id string) (VMMHandle, error) {
		run := filepath.Join(cfg.RunDir, id)
		if err := os.MkdirAll(run, 0o755); err != nil {
			return nil, err
		}
		pf.mu.Lock()
		defer pf.mu.Unlock()
		v := &parkVMM{fakeVMM: &fakeVMM{id: id, runDir: run, apiSocket: filepath.Join(run, "api.sock"), pid: pf.pid}}
		if pf.vmErr != nil {
			pf.vmErr(v.fakeVMM)
			pf.vmErr = nil
		}
		pf.vms[id] = v
		pf.order = append(pf.order, id)
		return v, nil
	})
	d.SetClientFactory(func(socket string) VMMClient {
		pf.mu.Lock()
		defer pf.mu.Unlock()
		if c, ok := pf.clients[socket]; ok {
			return c
		}
		c := newFakeClient()
		pf.clients[socket] = c
		return c
	})
	return pf
}

// netReady is the fixture's floor gate (SetNitroParkGate); setNet flips it.
func (pf *parkFixture) netReady() error {
	pf.netMu.Lock()
	defer pf.netMu.Unlock()
	return pf.netErr
}

func (pf *parkFixture) setNet(err error) {
	pf.netMu.Lock()
	pf.netErr = err
	pf.netMu.Unlock()
}

// park builds the pool for entries and fills it synchronously.
func (pf *parkFixture) park(t testing.TB, entries ...config.NitroParkedPoolEntry) *nitroParkPool {
	t.Helper()
	p, err := pf.d.newNitroParkPool(entries, time.Hour)
	if err != nil {
		t.Fatalf("newNitroParkPool: %v", err)
	}
	pf.d.parked = p
	p.refill(context.Background())
	return p
}

func (pf *parkFixture) spawns() int {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return len(pf.order)
}

func (pf *parkFixture) vm(id string) *parkVMM {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	return pf.vms[id]
}

func (pf *parkFixture) socketOf(id string) string {
	return filepath.Join(pf.vm(id).runDir, hostVsockUDSName)
}

func (pf *parkFixture) create(t *testing.T, ctx context.Context, id string, req models.CreateSandboxRequest) (*models.SandboxRuntimeState, error) {
	t.Helper()
	return pf.d.Create(ctx, req, id, "tok-"+id, nil)
}

func (p *nitroParkPool) readyIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for _, q := range p.ready {
		for _, vm := range q {
			ids = append(ids, vm.id)
		}
	}
	slices.Sort(ids)
	return ids
}

func (p *nitroParkPool) bootingCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.booting)
}

// parkedSlotIP is the guest IP of the slot a parked VM holds now.
func (v *parkVMM) parkedSlotIP(pf *parkFixture) string {
	s, _ := pf.tap.Get(context.Background(), nitroParkedTapOwner(v.id))
	if s == nil {
		return ""
	}
	return s.GuestIP
}

// counter reads an expvar.Int; deltas keep tests independent.
func counter(v *expvar.Int) int64 { return v.Value() }

// --- tests ---

// Which creates a parked VM may serve: the same image (in any spelling the
// cold path pulls the same way) and shape, and nothing the cold path does
// before or during the boot (a credential, a snapshot, an overlay, a
// block-all or hostname egress policy). An address egress policy is served:
// the claim installs it.
func TestNitroParkKeyFor(t *testing.T) {
	base := models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1.5, MemoryMB: 512, DiskGB: 2}
	want := nitroParkKey{image: "docker://alpine:3.20", vcpus: 2, memMiB: 512, diskGB: 2}
	for _, tc := range []struct {
		name string
		edit func(*models.CreateSandboxRequest)
		ok   bool
	}{
		{"plain", func(*models.CreateSandboxRequest) {}, true},
		{"docker:// spelling and spaces", func(r *models.CreateSandboxRequest) { r.Image = " docker://alpine:3.20 " }, true},
		{"env does not matter", func(r *models.CreateSandboxRequest) { r.Env = map[string]string{"A": "1"} }, true},
		{"no image", func(r *models.CreateSandboxRequest) { r.Image = "" }, false},
		{"template", func(r *models.CreateSandboxRequest) { r.TemplateID = "tpl" }, false},
		{"pushed copy of a snapshot", func(r *models.CreateSandboxRequest) { r.ImageRegistryRef = "reg/x:1" }, false},
		{"registry credential", func(r *models.CreateSandboxRequest) { r.Registry = &models.RegistryAuth{Username: "u"} }, false},
		{"snapshot image", func(r *models.CreateSandboxRequest) { r.Image = "aerolvm-snapshot/abc:latest" }, false},
		{"overlay", func(r *models.CreateSandboxRequest) { r.OverlaySizeGB = 1 }, false},
		{"block all", func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true }, false},
		{"address allow list", func(r *models.CreateSandboxRequest) { r.NetworkAllowOut = []string{"1.1.1.1/32"} }, true},
		{"address deny list", func(r *models.CreateSandboxRequest) { r.NetworkDenyOut = []string{"10.0.0.0/8"} }, true},
		{"hostname allow list", func(r *models.CreateSandboxRequest) { r.NetworkAllowOut = []string{"example.com"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			tc.edit(&req)
			key, ok := nitroParkKeyFor(req)
			if ok != tc.ok || (ok && key != want) {
				t.Fatalf("key %+v ok %v, want %+v ok %v", key, ok, want, tc.ok)
			}
		})
	}
}

func TestIsNitroParkedID(t *testing.T) {
	id, err := newNitroParkedID()
	if err != nil || !isNitroParkedID(id) {
		t.Fatalf("a made ID %q (%v) is not recognised", id, err)
	}
	for _, s := range []string{"", "sb-0123456789abcdef", "nitropark-", "nitropark-0123456789abcde", "nitropark-0123456789abcdeF", "nitropark-0123456789abcdef0", "nitropark-0123456789abcdeg"} {
		if isNitroParkedID(s) {
			t.Errorf("%q taken for a parked ID", s)
		}
	}
	if nitroParkedTapOwner(id) != "nitro-parked:"+id || !strings.Contains(nitroParkedTapPrefix, ":") {
		t.Fatal("a parked TAP owner must hold a ':' (no sandbox ID can)")
	}
}

// The pool refuses, at start, what it could never serve, and a node that
// is not Nitro or lacks a seam or the agent binary.
func TestStartNitroParkedPoolRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*parkFixture)
		entries []config.NitroParkedPoolEntry
		want    string
	}{
		{name: "kvm node", edit: func(pf *parkFixture) { pf.d.cfg.Backend = config.FirecrackerBackendKVM }, entries: []config.NitroParkedPoolEntry{entry(1)}, want: "only a Nitro node"},
		{name: "no agent binary", edit: func(pf *parkFixture) { pf.d.cfg.ToolboxBinaryPath = "" }, entries: []config.NitroParkedPoolEntry{entry(1)}, want: "SB_TOOLBOX_BINARY_PATH"},
		{name: "no TAP pool", edit: func(pf *parkFixture) { pf.d.pool = nil }, entries: []config.NitroParkedPoolEntry{entry(1)}, want: "must be set first"},
		{name: "no guest firewall", edit: func(pf *parkFixture) { pf.d.netRules = nil }, entries: []config.NitroParkedPoolEntry{entry(1)}, want: "needs the guest firewall"},
		{name: "no floor gate", edit: func(pf *parkFixture) { pf.d.parkNetReady = nil }, entries: []config.NitroParkedPoolEntry{entry(1)}, want: "SetNitroParkGate"},
		{name: "a snapshot image", entries: []config.NitroParkedPoolEntry{{Image: "aerolvm-snapshot/abc:latest", VCPUs: 1, MemoryMB: 512, Count: 1}}, want: "belongs to one owner"},
		{name: "no vCPUs", entries: []config.NitroParkedPoolEntry{{Image: parkImage, MemoryMB: 512, Count: 1}}, want: "at least 1 vCPU"},
		{name: "memory under the floor", entries: []config.NitroParkedPoolEntry{{Image: parkImage, VCPUs: 1, MemoryMB: 128, Count: 1}}, want: "at least 256"},
		{name: "listed twice", entries: []config.NitroParkedPoolEntry{entry(1), {Image: "docker://" + parkImage, VCPUs: 1, MemoryMB: 512, Count: 2}}, want: "listed twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			if tc.edit != nil {
				tc.edit(pf)
			}
			err := pf.d.StartNitroParkedPool(context.Background(), tc.entries, time.Hour)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if pf.d.parked != nil {
				t.Fatal("a refused pool was installed")
			}
		})
	}
	pf := newParkFixture(t, 4)
	if err := pf.d.StartNitroParkedPool(context.Background(), nil, time.Hour); err != nil || pf.d.parked != nil {
		t.Fatalf("no entries: err %v, pool %v; want nothing started", err, pf.d.parked)
	}
	pf.park(t, entry(1))
	if err := pf.d.StartNitroParkedPool(context.Background(), []config.NitroParkedPoolEntry{entry(1)}, time.Hour); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Fatalf("second start: %v", err)
	}
}

// A parked VM carries no sandbox's identity: its disk's agent has no token
// and no env, its TAP slot and budget share are under its own parked
// names, it got nothing but a ping, and nothing lists it as a sandbox. Its
// share counts against the node's limits but is free for placement.
func TestNitroParkedVMsHaveNoIdentity(t *testing.T) {
	pf := newParkFixture(t, 2) // 10 sandbox vCPUs
	parkedBefore := counter(metricNitroParked)
	p := pf.park(t, entry(3))
	ids := p.readyIDs()
	if len(ids) != 3 || pf.spawns() != 3 {
		t.Fatalf("parked %v after %d spawns, want 3", ids, pf.spawns())
	}
	if got := counter(metricNitroParked) - parkedBefore; got != 3 {
		t.Fatalf("parked gauge +%d, want +3", got)
	}
	for _, req := range pf.rootfs.reqs {
		for _, f := range req.InjectFiles {
			if f.GuestPath == guestEnvPath && !strings.Contains(string(f.Content), "SB_TOOLBOX_TOKEN=''\n") {
				t.Fatalf("a parked disk carries a token: %q", f.Content)
			}
		}
		if req.ImageRef != "docker://"+parkImage || req.Auth != nil {
			t.Fatalf("built from %q with auth %v", req.ImageRef, req.Auth)
		}
	}
	for _, id := range ids {
		if !isNitroParkedID(id) {
			t.Fatalf("%q is not a parked ID", id)
		}
		if got := pf.tap.ownersWith(nitroParkedTapOwner(id)); len(got) != 1 {
			t.Fatalf("%s's TAP owner = %v", id, got)
		}
		if h, ok := pf.d.budget.holding(id); !ok || !h.parked || h.vcpus != 1 {
			t.Fatalf("%s's share = %+v %v, want 1 vCPU, parked", id, h, ok)
		}
		if ops := pf.dial.opsOf(pf.socketOf(id)); !slices.Equal(ops, []string{"ping"}) {
			t.Fatalf("%s got %v before any claim, want only a ping", id, ops)
		}
		if _, ok := readRecord(t, pf.d, id); ok {
			t.Fatalf("%s has a VM record a restart would adopt", id)
		}
	}
	if managed, _ := pf.d.ListManaged(context.Background()); len(managed) != 0 {
		t.Fatalf("parked VMs listed as sandboxes: %v", managed)
	}
	if st, _ := pf.d.Inspect(context.Background(), ids[0]); st != nil {
		t.Fatalf("a parked VM inspected as a sandbox: %+v", st)
	}
	if pool, _ := pf.d.NitroSlotPool(); pool.Free != pool.Total {
		t.Fatalf("placement sees %d of %d free; parked VMs give way, so all are free", pool.Free, pool.Total)
	}
	// A second pass with the pool full boots nothing.
	p.refill(context.Background())
	if pf.spawns() != 3 {
		t.Fatalf("a full pool booted more: %d", pf.spawns())
	}
}

// A create of the parked shape takes a parked VM: no disk build and no
// boot; the VM's slot and share move to the sandbox; the env goes in before
// the identity; the VM is the sandbox's from then on (record, Inspect,
// Destroy), and the refill is told to replace it.
func TestNitroParkedClaim(t *testing.T) {
	pf := newParkFixture(t, 2)
	p := pf.park(t, entry(2))
	first := p.readyIDs()
	vmID := pf.order[0] // the longest parked goes first
	builds, spawns := pf.rootfs.builds(), pf.spawns()
	hits := counter(metricNitroParkHits)
	ctx, timing := createtiming.With(context.Background())
	ctx, warm := scaleobs.WithWarmStart(ctx)

	state, err := pf.create(t, ctx, "sb-claimed", parkedShape(map[string]string{"SECRET": "s3"}))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	vm := pf.vm(vmID)
	if pf.rootfs.builds() != builds || pf.spawns() != spawns {
		t.Fatal("a parked hit built a disk or booted a VM")
	}
	if state.ContainerID != vm.apiSocket || state.Status != models.SandboxStatusStarted {
		t.Fatalf("state %+v is not parked VM %s", state, vmID)
	}
	slot, _ := pf.tap.Get(ctx, "sb-claimed")
	if slot == nil || state.ContainerIP != slot.GuestIP || len(pf.tap.ownersWith(nitroParkedTapOwner(vmID))) != 0 {
		t.Fatalf("the parked slot did not move to the sandbox: %+v, state %+v", slot, state)
	}
	if h, ok := pf.d.budget.holding("sb-claimed"); !ok || h.parked || h.vcpus != 1 {
		t.Fatalf("sandbox share %+v %v, want the parked VM's, unparked", h, ok)
	}
	if _, ok := pf.d.budget.holding(vmID); ok {
		t.Fatal("the parked ID still holds a share: counted twice")
	}
	ops := pf.dial.opsOf(pf.socketOf(vmID))
	if want := []string{"ping", "ping", "post_resume", "set_env", "adopt"}; !slices.Equal(ops, want) {
		t.Fatalf("claim ops %v, want %v (env before identity)", ops, want)
	}
	raw := pf.dial.rawOf(pf.socketOf(vmID))
	if !strings.Contains(raw, `"SECRET":"s3"`) || !strings.Contains(raw, `"sandbox_id":"sb-claimed"`) || !strings.Contains(raw, `"token":"tok-sb-claimed"`) {
		t.Fatalf("the claim did not hand over the env and identity: %s", raw)
	}
	if got := counter(metricNitroParkHits) - hits; got != 1 {
		t.Fatalf("hits +%d, want +1", got)
	}
	if !hasStage(timing, "fc_parked", "hit") {
		t.Fatalf("no fc_parked=hit stage: %+v", timing.Stages())
	}
	if !warm.Load() {
		t.Fatal("a parked hit was not marked warm")
	}
	select {
	case <-p.kick:
	default:
		t.Fatal("the claim did not start a refill")
	}
	if left := p.readyIDs(); len(left) != 1 || left[0] == vmID || !slices.Contains(first, left[0]) {
		t.Fatalf("ready after the claim: %v", left)
	}
	if st, err := pf.d.Inspect(ctx, "sb-claimed"); err != nil || st == nil {
		t.Fatalf("Inspect of the claimed sandbox: %+v %v", st, err)
	}
	if err := pf.d.Destroy(ctx, &models.Sandbox{ID: "sb-claimed", Runtime: models.RuntimeFirecrackerNitro}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !vm.shutdown || !vm.cleaned {
		t.Fatal("Destroy left the claimed VM or its run dir")
	}
	if s, _ := pf.tap.Get(ctx, "sb-claimed"); s != nil {
		t.Fatal("Destroy left the slot")
	}
	if _, ok := pf.d.budget.holding("sb-claimed"); ok {
		t.Fatal("Destroy left the share")
	}
}

func hasStage(timing *createtiming.CreateTiming, name, desc string) bool {
	for _, s := range timing.Stages() {
		if s.Name == name && (desc == "" || s.Desc == desc) {
			return true
		}
	}
	return false
}

// Every create a parked VM cannot serve boots cold, and leaves the pool as
// it was; only a create of a parked shape that finds none ready is a miss.
func TestNitroParkedMissesBootCold(t *testing.T) {
	for _, tc := range []struct {
		name     string
		req      models.CreateSandboxRequest
		empty    bool
		wantMiss int64
	}{
		{name: "another image", req: models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}},
		{name: "another vCPU count", req: models.CreateSandboxRequest{Image: parkImage, CPU: 2, MemoryMB: 512}},
		{name: "another memory size", req: models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 1024}},
		{name: "another disk", req: models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, DiskGB: 4}},
		{name: "an overlay", req: models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, OverlaySizeGB: 1}},
		{name: "a registry credential", req: models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, Registry: &models.RegistryAuth{Username: "u", Password: "p"}}},
		{name: "the parked shape, none ready", req: parkedShape(nil), empty: true, wantMiss: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			p := pf.park(t, entry(1))
			if tc.empty {
				p.take(p.targets[0].key)
			}
			ready := p.readyIDs()
			misses, spawns := counter(metricNitroParkMisses), pf.spawns()
			if _, err := pf.create(t, context.Background(), "sb-cold", tc.req); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if pf.spawns() != spawns+1 {
				t.Fatal("the create did not boot cold")
			}
			if got := p.readyIDs(); !slices.Equal(got, ready) {
				t.Fatalf("the pool changed: %v -> %v", ready, got)
			}
			if got := counter(metricNitroParkMisses) - misses; got != tc.wantMiss {
				t.Fatalf("misses +%d, want +%d", got, tc.wantMiss)
			}
		})
	}
}

// Concurrent creates of the parked shape: each parked VM goes to exactly
// one sandbox, and the creates past the pool boot cold. Run with -race.
func TestNitroParkedClaimRace(t *testing.T) {
	const parked, creates = 3, 8
	pf := newParkFixture(t, 4) // 20 sandbox vCPUs
	p := pf.park(t, entry(parked))
	parkedIDs := p.readyIDs()
	sockets := map[string]string{}
	for _, id := range parkedIDs {
		sockets[pf.vm(id).apiSocket] = id
	}
	spawns := pf.spawns()
	states := make([]*models.SandboxRuntimeState, creates)
	errs := make([]error, creates)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range creates {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			states[i], errs[i] = pf.d.Create(context.Background(), parkedShape(nil), fmt.Sprintf("sb-race-%d", i), fmt.Sprintf("tok-%d", i), nil)
		}()
	}
	close(start)
	wg.Wait()
	claimedBy := map[string]string{}
	for i, st := range states {
		if errs[i] != nil {
			t.Fatalf("create %d: %v", i, errs[i])
		}
		vmID, fromPool := sockets[st.ContainerID]
		if !fromPool {
			continue
		}
		if other, dup := claimedBy[vmID]; dup {
			t.Fatalf("parked VM %s went to %s and %s", vmID, other, st.SandboxID)
		}
		claimedBy[vmID] = st.SandboxID
		raw := pf.dial.rawOf(pf.socketOf(vmID))
		if strings.Count(raw, `"op":"adopt"`) != 1 || !strings.Contains(raw, `"sandbox_id":"`+st.SandboxID+`"`) {
			t.Fatalf("parked VM %s was adopted %d times: %s", vmID, strings.Count(raw, `"op":"adopt"`), raw)
		}
	}
	if len(claimedBy) != parked {
		t.Fatalf("%d parked VMs claimed, want all %d", len(claimedBy), parked)
	}
	if got := pf.spawns() - spawns; got != creates-parked {
		t.Fatalf("%d cold boots, want %d", got, creates-parked)
	}
	if len(p.readyIDs()) != 0 {
		t.Fatalf("left in the pool: %v", p.readyIDs())
	}
	for i := range creates {
		if h, ok := pf.d.budget.holding(fmt.Sprintf("sb-race-%d", i)); !ok || h.parked {
			t.Fatalf("sb-race-%d share %+v %v", i, h, ok)
		}
	}
}

// A claim that fails at any step ends its VM (it may hold part of an
// identity by then), gives the budget share and TAP slot back under
// whoever holds them at that step, and the create boots cold. Nothing
// leaks: afterwards the sandbox holds exactly one share and one slot, and
// no parked owner holds anything.
func TestNitroParkedClaimFailures(t *testing.T) {
	saved := nitroParkedClaimPing
	nitroParkedClaimPing = 50 * time.Millisecond
	t.Cleanup(func() { nitroParkedClaimPing = saved })
	type failCase struct {
		name string
		// setup breaks the parked VM vmID (its socket is sock) or the node.
		setup func(pf *parkFixture, vmID, sock string)
		env   map[string]string
		// coldFails makes the cold boot after the claim fail too.
		coldFails bool
	}
	cases := []failCase{
		{name: "the VM died (no answer)", setup: func(pf *parkFixture, _, sock string) { pf.dial.dead[sock] = true }},
		{name: "the sandbox holds a share already", setup: func(pf *parkFixture, _, _ string) {
			if _, err := pf.d.budget.reserve("sb-x", 1, 514); err != nil {
				panic(err)
			}
		}},
		{name: "the TAP slot cannot move", setup: func(pf *parkFixture, _, _ string) { pf.tap.transferErr = errors.New("store busy") }},
		{name: "the guest refuses the env", env: map[string]string{"K": "v"}, setup: func(pf *parkFixture, _, sock string) { pf.dial.refuse[sock] = "set_env" }},
		{name: "the guest refuses the identity", setup: func(pf *parkFixture, _, sock string) { pf.dial.refuse[sock] = "adopt" }},
	}
	for _, c := range slices.Clone(cases) {
		if c.name == "the sandbox holds a share already" {
			continue // its share is not the claim's to give back
		}
		c.name += ", then the cold boot fails"
		c.coldFails = true
		cases = append(cases, c)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			vm := pf.vm(vmID)
			tc.setup(pf, vmID, pf.socketOf(vmID))
			fails, spawns := counter(metricNitroParkClaimFails), pf.spawns()
			parkedIP := vm.parkedSlotIP(pf)
			if tc.coldFails {
				pf.rootfs.hook = func(context.Context, RootfsBuildRequest) error { return errors.New("pull failed") }
			}

			state, err := pf.create(t, context.Background(), "sb-x", parkedShape(tc.env))
			if tc.coldFails {
				if err == nil || !strings.Contains(err.Error(), "pull failed") {
					t.Fatalf("err = %v, want the cold boot's", err)
				}
				pf.d.budget.mu.Lock()
				held := len(pf.d.budget.held)
				pf.d.budget.mu.Unlock()
				if s, _ := pf.tap.Get(context.Background(), "sb-x"); s != nil || held != 0 || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
					t.Fatalf("a failed claim and a failed cold boot left a slot (%v) or %d shares", s, held)
				}
				if !vm.shutdown || !vm.cleaned {
					t.Fatal("the failed claim left its VM")
				}
				return
			}
			if err != nil {
				t.Fatalf("the create did not fall back to a cold boot: %v", err)
			}
			if pf.spawns() != spawns+1 || state.ContainerID == vm.apiSocket {
				t.Fatal("the create was not booted cold")
			}
			// The fake pool never hands a freed slot out again, so the cold
			// boot's slot being new shows the claim gave the parked one back.
			if state.ContainerIP == parkedIP {
				t.Fatal("the cold boot got the failed VM's slot: the claim kept it")
			}
			if !vm.shutdown || !vm.cleaned {
				t.Fatalf("the failed claim left its VM (shutdown %v, cleaned %v)", vm.shutdown, vm.cleaned)
			}
			if got := counter(metricNitroParkClaimFails) - fails; got != 1 {
				t.Fatalf("claim fails +%d, want +1", got)
			}
			if owners := pf.tap.ownersWith(nitroParkedTapPrefix); len(owners) != 0 {
				t.Fatalf("parked TAP slots left: %v", owners)
			}
			if s, _ := pf.tap.Get(context.Background(), "sb-x"); s == nil {
				t.Fatal("the sandbox has no slot")
			}
			if _, ok := pf.d.budget.holding(vmID); ok {
				t.Fatal("the failed VM's share was kept")
			}
			if h, ok := pf.d.budget.holding("sb-x"); !ok || h.parked {
				t.Fatalf("sandbox share %+v %v", h, ok)
			}
			pf.d.budget.mu.Lock()
			held := len(pf.d.budget.held)
			pf.d.budget.mu.Unlock()
			if held != 1 {
				t.Fatalf("%d shares held, want the sandbox's alone", held)
			}
			if len(p.readyIDs()) != 0 {
				t.Fatal("a failed VM went back into the pool")
			}
		})
	}
}

// Real creates come first: a create the node has no room for ends parked
// VMs (one at a time, only as many as it needs) and holds refills off; a
// create no parked share could make room for ends none.
func TestNitroParkedVMsGiveWayToRealCreates(t *testing.T) {
	pf := newParkFixture(t, 1) // 5 sandbox vCPUs
	p := pf.park(t, config.NitroParkedPoolEntry{Image: parkImage, VCPUs: 2, MemoryMB: 512, Count: 2})
	if len(p.readyIDs()) != 2 {
		t.Fatalf("parked %v", p.readyIDs())
	}
	evictions := counter(metricNitroParkEvictions)
	// 4 of 5 vCPUs are parked; a 6-vCPU create could never fit.
	refusedBy(t, func() error {
		_, err := pf.create(t, context.Background(), "sb-huge", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 6, MemoryMB: 512})
		return err
	}(), nitroVcpuPool)
	if len(p.readyIDs()) != 2 || counter(metricNitroParkEvictions) != evictions {
		t.Fatal("a create that could never fit ended parked VMs")
	}
	// A 3-vCPU create of another image needs one parked VM's 2 vCPUs.
	if _, err := pf.create(t, context.Background(), "sb-real", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 3, MemoryMB: 512}); err != nil {
		t.Fatalf("a real create was refused while parked VMs held the room: %v", err)
	}
	if len(p.readyIDs()) != 1 || counter(metricNitroParkEvictions)-evictions != 1 {
		t.Fatalf("ready %v, evictions +%d; want one parked VM ended", p.readyIDs(), counter(metricNitroParkEvictions)-evictions)
	}
	// Refills hold off, so the room is not taken straight back: not even
	// when the sandbox is gone and the parked VM would fit again.
	if err := pf.d.Destroy(context.Background(), &models.Sandbox{ID: "sb-real", Runtime: models.RuntimeFirecrackerNitro}); err != nil {
		t.Fatal(err)
	}
	spawns := pf.spawns()
	p.refill(context.Background())
	if pf.spawns() != spawns {
		t.Fatal("a refill ran right after a real create needed the room")
	}
	if _, err := pf.create(t, context.Background(), "sb-real", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 3, MemoryMB: 512}); err != nil {
		t.Fatal(err)
	}
	// Once the hold is over, a refill that does not fit stops quietly.
	p.mu.Lock()
	p.pressureUntil = time.Time{}
	p.mu.Unlock()
	fails := counter(metricNitroParkSpawnFails)
	p.refill(context.Background())
	if len(p.readyIDs()) != 1 || counter(metricNitroParkSpawnFails) != fails {
		t.Fatalf("a refill past the budget: ready %v, spawn fails +%d", p.readyIDs(), counter(metricNitroParkSpawnFails)-fails)
	}
	p.mu.Lock()
	backoff := len(p.retryAt)
	p.mu.Unlock()
	if backoff != 0 {
		t.Fatal("a full node backed the shape off as if its boots failed")
	}
}

// A boot in flight gives way too: the real create cancels it, waits for
// its share to come back, and boots. The cancelled VM is never parked,
// whether its boot stops on the cancel or finishes anyway.
func TestNitroParkedBootGivesWay(t *testing.T) {
	for _, tc := range []struct {
		name string
		pull func(ctx context.Context) error // the parked image's pull, once cancelled
	}{
		{"the pull stops on the cancel", func(ctx context.Context) error { return ctx.Err() }},
		{"the boot finishes anyway", func(context.Context) error { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 1) // 5 sandbox vCPUs
			p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{{Image: parkImage, VCPUs: 4, MemoryMB: 512, Count: 1}}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			pf.d.parked = p
			building := make(chan struct{})
			pf.rootfs.hook = func(ctx context.Context, req RootfsBuildRequest) error {
				if !strings.Contains(req.ImageRef, parkImage) {
					return nil
				}
				close(building)
				<-ctx.Done() // a long image pull, until the create cancels it
				return tc.pull(ctx)
			}
			refilled := make(chan struct{})
			go func() {
				p.refill(context.Background())
				close(refilled)
			}()
			<-building
			fails, evictions := counter(metricNitroParkSpawnFails), counter(metricNitroParkEvictions)
			if _, err := pf.create(t, context.Background(), "sb-real", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 3, MemoryMB: 512}); err != nil {
				t.Fatalf("the real create lost to a parked boot: %v", err)
			}
			<-refilled
			if got := counter(metricNitroParkEvictions) - evictions; got != 1 {
				t.Fatalf("%d evictions, want the one boot", got)
			}
			if len(p.readyIDs()) != 0 || p.bootingCount() != 0 {
				t.Fatalf("the cancelled boot was parked: %v", p.readyIDs())
			}
			if counter(metricNitroParkSpawnFails) != fails {
				t.Fatal("an eviction counted as a failed boot")
			}
			if owners := pf.tap.ownersWith(nitroParkedTapPrefix); len(owners) != 0 {
				t.Fatalf("the cancelled boot kept its slot: %v", owners)
			}
			if h, ok := pf.d.budget.holding(pf.order[0]); ok {
				t.Fatalf("the cancelled boot kept its share %+v", h)
			}
			if vm := pf.vm(pf.order[0]); !vm.cleaned {
				t.Fatal("the cancelled boot left its run dir")
			}
		})
	}
}

// When the TAP pool is out of slots, parked VMs give theirs to a real
// create; when none is parked, the create gets the pool's refusal.
func TestNitroParkedTapSlotsGiveWay(t *testing.T) {
	pf := newParkFixture(t, 4)
	pf.tap.cap = 2
	p := pf.park(t, entry(2))
	if len(p.readyIDs()) != 2 {
		t.Fatalf("parked %v", p.readyIDs())
	}
	if _, err := pf.create(t, context.Background(), "sb-real", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}); err != nil {
		t.Fatalf("a real create was refused a TAP slot parked VMs held: %v", err)
	}
	if len(p.readyIDs()) != 1 {
		t.Fatalf("ready %v, want one parked VM ended", p.readyIDs())
	}
	pf.tap.cap = 2 // sb-real and one parked VM
	if _, err := pf.create(t, context.Background(), "sb-real-2", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}); err != nil {
		t.Fatalf("second create: %v", err)
	}
	_, err := pf.create(t, context.Background(), "sb-real-3", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512})
	if _, full := capacity.SlotPoolExhausted(err); !full {
		t.Fatalf("with nothing parked the create gets the pool's refusal, got %v", err)
	}
	// A TAP error that is not exhaustion ends no parked VM.
	pf2 := newParkFixture(t, 4)
	p2 := pf2.park(t, entry(1))
	pf2.tap.allocErr = errors.New("database is locked")
	if _, err := pf2.create(t, context.Background(), "sb-err", models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}); err == nil || !strings.Contains(err.Error(), "database is locked") {
		t.Fatalf("err = %v, want the store's", err)
	}
	if len(p2.readyIDs()) != 1 {
		t.Fatal("a TAP error that is not exhaustion ended a parked VM")
	}
}

// A parked boot that fails anywhere gives back everything it took, counts
// as a failed spawn, and backs its shape off; a refusal by the Nitro System
// itself only stops the refill.
func TestNitroParkedBootFailures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(pf *parkFixture)
		started  bool
		capacity bool
	}{
		{name: "rootfs build", setup: func(pf *parkFixture) { pf.rootfs.nextErr = errors.New("pull failed") }},
		{name: "spawn handle", setup: func(pf *parkFixture) {
			pf.d.SetSpawner(func(Config, string) (VMMHandle, error) { return nil, errors.New("no jailer") })
		}},
		{name: "vmm start", setup: func(pf *parkFixture) { pf.vmErr = func(v *fakeVMM) { v.startErr = errors.New("exec") } }},
		{name: "api socket", started: true, setup: func(pf *parkFixture) { pf.vmErr = func(v *fakeVMM) { v.waitErr = errors.New("no socket") } }},
		{name: "tap ensure", setup: func(pf *parkFixture) { pf.host.ensureErr = errors.New("ip link") }},
		{name: "enclave", started: true, setup: func(pf *parkFixture) { pf.nextClient(func(c *fakeClient) { c.enclaveErr = errors.New("400") }) }},
		{name: "instance start", started: true, setup: func(pf *parkFixture) { pf.nextClient(func(c *fakeClient) { c.actionErr = errors.New("boot") }) }},
		{name: "no Nitro resources", started: true, capacity: true, setup: func(pf *parkFixture) {
			pf.nextClient(func(c *fakeClient) { c.actionErr = errors.New("Failed to create enclave VM: No space left on device") })
		}},
		{name: "handshake", started: true, setup: func(pf *parkFixture) { pf.dialAll(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(1)}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			pf.d.parked = p
			tc.setup(pf)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			fails := counter(metricNitroParkSpawnFails)
			p.refill(ctx)
			if len(p.readyIDs()) != 0 || p.bootingCount() != 0 {
				t.Fatal("a failed boot was parked")
			}
			if owners := pf.tap.ownersWith(nitroParkedTapPrefix); len(owners) != 0 {
				t.Fatalf("slots left: %v", owners)
			}
			pf.d.budget.mu.Lock()
			held := len(pf.d.budget.held)
			pf.d.budget.mu.Unlock()
			if held != 0 {
				t.Fatalf("%d shares left", held)
			}
			for _, id := range pf.order {
				vm := pf.vm(id)
				if vm.started && tc.started && !vm.shutdown {
					t.Fatalf("%s left running", id)
				}
				if !vm.cleaned {
					t.Fatalf("%s's run dir left", id)
				}
			}
			p.mu.Lock()
			retryAt := p.retryAt[p.targets[0].key]
			p.mu.Unlock()
			backingOff := !retryAt.IsZero()
			// The wait doubles with each failure: past one interval already.
			if backingOff && time.Until(retryAt) <= p.interval {
				t.Fatalf("backoff %s after a failure, want more than the %s interval", time.Until(retryAt), p.interval)
			}
			wantFails := int64(1)
			if tc.capacity {
				wantFails = 0
			}
			if got := counter(metricNitroParkSpawnFails) - fails; got != wantFails || backingOff == tc.capacity {
				t.Fatalf("spawn fails +%d (want +%d), backing off %v", got, wantFails, backingOff)
			}
			if !tc.capacity {
				// The shape waits out its backoff: the next pass boots nothing.
				spawns := pf.spawns()
				p.refill(context.Background())
				if pf.spawns() != spawns {
					t.Fatal("a failing shape was booted again at once")
				}
			}
		})
	}
}

// nextClient changes the client of the next VM to be configured.
func (pf *parkFixture) nextClient(edit func(*fakeClient)) {
	prev := pf.d.newClient
	pf.d.SetClientFactory(func(socket string) VMMClient {
		c := prev(socket).(*fakeClient)
		edit(c)
		return c
	})
}

// dialAll makes every guest dead (or alive).
func (pf *parkFixture) dialAll(dead bool) {
	prev := pf.d.vsockDial
	pf.d.SetVsockDialer(dialFunc(func(ctx context.Context, socket string, cid, port uint32) (io.ReadWriteCloser, error) {
		if dead {
			return nil, errors.New("vsock: connection refused (fake)")
		}
		return prev.Dial(ctx, socket, cid, port)
	}))
}

type dialFunc func(ctx context.Context, socket string, cid, port uint32) (io.ReadWriteCloser, error)

func (f dialFunc) Dial(ctx context.Context, socket string, cid, port uint32) (io.ReadWriteCloser, error) {
	return f(ctx, socket, cid, port)
}

// A parked VM that ends on its own is ended and replaced at the next
// refill, never handed to a create.
func TestNitroParkedDeadVMsAreReplaced(t *testing.T) {
	pf := newParkFixture(t, 4)
	p := pf.park(t, entry(1))
	dead := p.readyIDs()[0]
	pf.vm(dead).mu.Lock()
	pf.vm(dead).exited = true
	pf.vm(dead).mu.Unlock()
	p.refill(context.Background())
	ready := p.readyIDs()
	if len(ready) != 1 || ready[0] == dead {
		t.Fatalf("ready %v, want a new VM in place of %s", ready, dead)
	}
	if !pf.vm(dead).cleaned || len(pf.tap.ownersWith(nitroParkedTapOwner(dead))) != 0 {
		t.Fatal("the dead VM's run dir or slot was left")
	}
}

// The pool runs in the background: it fills, refills after a claim, and
// a stop ends every parked VM and boot; a VM already claimed is left alone
// and later creates boot cold.
func TestNitroParkedPoolStartStop(t *testing.T) {
	pf := newParkFixture(t, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pf.d.StartNitroParkedPool(ctx, []config.NitroParkedPoolEntry{entry(2)}, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	p := pf.d.parked
	waitFor(t, func() bool { return len(p.readyIDs()) == 2 })
	if _, err := pf.create(t, ctx, "sb-1", parkedShape(nil)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(p.readyIDs()) == 2 }) // refilled
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	if n := pf.d.StopNitroParkedPool(stopCtx); n != 2 {
		t.Fatalf("stop ended %d parked VMs, want 2", n)
	}
	if len(p.readyIDs()) != 0 || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
		t.Fatal("parked VMs or slots left after the stop")
	}
	if st, _ := pf.d.Inspect(ctx, "sb-1"); st == nil {
		t.Fatal("the stop touched a claimed VM")
	}
	spawns := pf.spawns()
	if _, err := pf.create(t, ctx, "sb-2", parkedShape(nil)); err != nil || pf.spawns() != spawns+1 {
		t.Fatalf("after the stop a create must boot cold: %v", err)
	}
	if n := pf.d.StopNitroParkedPool(stopCtx); n != 0 {
		t.Fatalf("a second stop ended %d", n)
	}
	if n := (&Driver{}).StopNitroParkedPool(stopCtx); n != 0 {
		t.Fatal("a driver without a pool stopped something")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Restart: a parked VM an earlier sandboxd left is killed at adoption even
// when the store cannot answer (it never belongs to a sandbox), and the
// sweep frees its TAP slot, its TAP device and its run dir; a claimed VM,
// which keeps its parked run dir, is adopted by its record and its run dir
// stays.
func TestNitroParkedRestart(t *testing.T) {
	host := stubVMMHost(t)
	pf := newParkFixture(t, 4)
	pf.d.cfg.FirecrackerBinary = "/usr/bin/firecracker"
	pf.pid = 401
	host.procs[401] = newFakeProcess(syscall.SIGKILL)
	// The earlier sandboxd: one VM claimed by sb-kept, one still parked.
	pf.park(t, entry(2))
	claimedVM, leftVM := pf.order[0], pf.order[1]
	if _, err := pf.create(t, context.Background(), "sb-kept", parkedShape(nil)); err != nil {
		t.Fatal(err)
	}
	if rec, ok := readRecord(t, pf.d, "sb-kept"); !ok || rec.RunDir != pf.vm(claimedVM).runDir || rec.NitroVcpus != 1 {
		t.Fatalf("the claimed VM's record %+v %v", rec, ok)
	}
	leftSlot := pf.tap.ownersWith(nitroParkedTapOwner(leftVM))
	if len(leftSlot) != 1 {
		t.Fatal("setup: the parked VM has no slot")
	}

	// The next sandboxd, on the same run dir and TAP pool.
	next := New(pf.d.cfg, nil)
	next.SetPool(pf.tap)
	next.SetNetRules(pf.rules) // the sweep frees a parked slot only once its address is clear
	removed := &fakeTapHost{}
	next.SetTapHost(removed)
	next.SetClientFactory(func(string) VMMClient { return newFakeClient() })
	host.cmdlines[402] = []string{"/firecracker", "--id", leftVM, "--", "--api-sock", "api.socket"}
	host.procs[402] = newFakeProcess(syscall.SIGKILL)
	host.cgroup = []int{401, 402}
	unknown := errors.New("store unreachable")
	n := next.AdoptRunningVMs(context.Background(), func(_ context.Context, id string) (bool, error) {
		if id == "sb-kept" {
			return true, nil
		}
		return false, unknown
	})
	if n != 1 {
		t.Fatalf("adopted %d VMs, want the claimed one alone", n)
	}
	if !slices.Contains(host.killed, 402) {
		t.Fatalf("the parked VM was not killed (killed %v)", host.killed)
	}
	if h, ok := next.budget.holding("sb-kept"); !ok || h.vcpus != 1 {
		t.Fatalf("the claimed VM's share was not taken back: %+v %v", h, ok)
	}
	orphans := counter(metricNitroParkOrphans)
	// A dir no parked ID names stays.
	keep := filepath.Join(pf.d.cfg.RunDir, "nitropark-not-a-vm")
	if err := os.MkdirAll(keep, 0o755); err != nil {
		t.Fatal(err)
	}
	if freed := next.SweepNitroParked(context.Background()); freed != 1 {
		t.Fatalf("swept %d, want the one parked VM", freed)
	}
	if counter(metricNitroParkOrphans)-orphans != 1 || removed.removeCalls != 1 {
		t.Fatalf("orphans +%d, TAP devices removed %d", counter(metricNitroParkOrphans)-orphans, removed.removeCalls)
	}
	if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
		t.Fatal("the parked slot was not freed")
	}
	if _, err := os.Stat(pf.vm(leftVM).runDir); !os.IsNotExist(err) {
		t.Fatalf("the parked VM's run dir is still there: %v", err)
	}
	for _, dir := range []string{pf.vm(claimedVM).runDir, keep} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("%s was swept: %v", dir, err)
		}
	}
	if s, _ := pf.tap.Get(context.Background(), "sb-kept"); s == nil {
		t.Fatal("the sweep freed the claimed sandbox's slot")
	}
	// Nothing left: the next sweep changes nothing.
	if freed := next.SweepNitroParked(context.Background()); freed != 0 {
		t.Fatalf("second sweep freed %d", freed)
	}
	// A pool without the sweep, or whose sweep fails, logs and goes on.
	pf.tap.prefixErr = errors.New("store busy")
	if freed := next.SweepNitroParked(context.Background()); freed != 0 {
		t.Fatalf("a failed sweep reported %d", freed)
	}
	next.SetPool(newFakePool())
	next.cfg.RunDir = ""
	if freed := next.SweepNitroParked(context.Background()); freed != 0 {
		t.Fatalf("a pool without the sweep reported %d", freed)
	}
}

// A jailed sandbox that claimed a parked VM keeps the parked VM's jail:
// its destroy removes that jail dir (named for the parked VM), as it does
// a sandbox's own; any other dir stays.
func TestRemoveJailDirOfAClaimedVM(t *testing.T) {
	base := t.TempDir()
	parkedID, _ := newNitroParkedID()
	for _, tc := range []struct {
		jail, id string
		removed  bool
	}{
		{"sb-1", "sb-1", true},
		{parkedID, "sb-1", true},
		{"sb-2", "sb-1", false},
		{"nitropark-x", "sb-1", false},
	} {
		jailDir := filepath.Join(base, "firecracker", tc.jail)
		if err := os.MkdirAll(filepath.Join(jailDir, "root"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(jailDir, "root"))
		removeJailDir(filepath.Join(jailDir, "root"), tc.id)
		_, err := os.Stat(jailDir)
		if gone := os.IsNotExist(err); gone != tc.removed {
			t.Fatalf("jail %s for %s: removed %v, want %v", tc.jail, tc.id, gone, tc.removed)
		}
	}
}

// vmm.Exited: false before a start and while running, true once the
// process ended.
func TestVMMExited(t *testing.T) {
	v := &vmm{}
	if v.Exited() {
		t.Fatal("a VM never started has not exited")
	}
	v.waitCh = make(chan struct{})
	if v.Exited() {
		t.Fatal("a running VM has not exited")
	}
	close(v.waitCh)
	if !v.Exited() {
		t.Fatal("an ended VM must say so")
	}
}

// The budget's parked shares: they count against the limits, are free for
// placement, move whole to a claiming sandbox, and fitsPastParked tells a
// create that ending them could make room from one that never fits.
func TestNitroBudgetParkedShares(t *testing.T) {
	b := budgetFor(1, 1024, 4) // 5 vCPUs, 1 GiB pool, 4 slots
	if _, err := b.reserveParked("p1", 2, 300); err != nil {
		t.Fatal(err)
	}
	if _, err := b.reserve("sb-a", 2, 300); err != nil {
		t.Fatal(err)
	}
	refusedBy(t, res(b, "sb-b", 2, 300), nitroVcpuPool)
	if pool := b.slotPool(); pool.Free != 3 {
		t.Fatalf("placement sees %d free, want 3 (the parked 2 count as free)", pool.Free)
	}
	for _, tc := range []struct {
		vcpus, mem int
		fits       bool
	}{
		{3, 300, true},  // only if the parked VM ends
		{4, 300, false}, // more than the node has left past sb-a
		{1, 800, false}, // the memory pool past sb-a
	} {
		if got := b.fitsPastParked(tc.vcpus, tc.mem); got != tc.fits {
			t.Errorf("fitsPastParked(%d, %d) = %v, want %v", tc.vcpus, tc.mem, got, tc.fits)
		}
	}
	if err := b.transfer("p1", "sb-a"); err == nil {
		t.Fatal("a share moved onto a sandbox that holds one")
	}
	if err := b.transfer("p-none", "sb-c"); err == nil {
		t.Fatal("a share that does not exist moved")
	}
	if err := b.transfer("p1", "sb-c"); err != nil {
		t.Fatal(err)
	}
	if h, ok := b.holding("sb-c"); !ok || h.parked || h.vcpus != 2 {
		t.Fatalf("moved share %+v %v", h, ok)
	}
	if _, ok := b.holding("p1"); ok || b.slotPool().Free != 1 {
		t.Fatalf("the parked share was counted twice (free %d)", b.slotPool().Free)
	}
	var nilBudget *nitroBudget
	if nilBudget.transfer("a", "b") != nil || !nilBudget.fitsPastParked(1, 1) {
		t.Fatal("a nil budget (KVM) must not refuse")
	}
	full := budgetFor(1, 0, 1)
	if _, err := full.reserve("sb-1", 1, 300); err != nil {
		t.Fatal(err)
	}
	if full.fitsPastParked(1, 300) {
		t.Fatal("past the machine's slots, ending parked VMs cannot help")
	}
}

// Boot-path cost of a parked claim against a cold boot, both through the
// test fakes (no real VM, disk or network): the claim skips the disk build,
// the TAP set-up, the VMM spawn and its configuration. The numbers say what
// the driver adds, not what a Nitro machine takes.
//
//	go test -run '^$' -bench BenchmarkNitroCreate -benchtime 300x ./internal/runtime/firecracker/
func BenchmarkNitroCreate(b *testing.B) {
	for _, parked := range []bool{false, true} {
		name := "cold"
		if parked {
			name = "parked"
		}
		b.Run(name, func(b *testing.B) {
			pf := newParkFixture(b, 1024)
			p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(1)}, time.Hour)
			if err != nil {
				b.Fatal(err)
			}
			pf.d.parked = p
			ctx := context.Background()
			b.ResetTimer()
			for i := range b.N {
				if parked {
					b.StopTimer()
					p.refill(ctx)
					b.StartTimer()
				}
				id := fmt.Sprintf("sb-bench-%d", i)
				if _, err := pf.d.Create(ctx, parkedShape(map[string]string{"K": "v"}), id, "tok", nil); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				_ = pf.d.Destroy(ctx, &models.Sandbox{ID: id, Runtime: models.RuntimeFirecrackerNitro})
				b.StartTimer()
			}
		})
	}
}

// Edges of the pool, each a step that must not stop it or leak.
func TestNitroParkedEdges(t *testing.T) {
	t.Run("a refill stops at the TAP pool", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		pf.tap.cap = 1
		fails := counter(metricNitroParkSpawnFails)
		p := pf.park(t, entry(2))
		if len(p.readyIDs()) != 1 || counter(metricNitroParkSpawnFails) != fails || len(p.retryAt) != 0 {
			t.Fatalf("ready %v; a full TAP pool must stop the refill quietly", p.readyIDs())
		}
		pf.d.budget.mu.Lock()
		held := len(pf.d.budget.held)
		pf.d.budget.mu.Unlock()
		if held != 1 {
			t.Fatalf("%d shares held, want the parked VM's alone", held)
		}
	})
	t.Run("the TAP pool answers no slot", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		pf.tap.nilAlloc = true
		if p := pf.park(t, entry(1)); len(p.readyIDs()) != 0 {
			t.Fatal("a VM was parked with no slot")
		}
	})
	t.Run("no VM ID", func(t *testing.T) {
		saved := newNitroParkedID
		newNitroParkedID = func() (string, error) { return "", errors.New("no entropy") }
		t.Cleanup(func() { newNitroParkedID = saved })
		pf := newParkFixture(t, 4)
		if p := pf.park(t, entry(1)); len(p.readyIDs()) != 0 || pf.spawns() != 0 {
			t.Fatal("a VM was booted without an ID")
		}
	})
	t.Run("the default refill interval", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(1)}, 0)
		if err != nil || p.interval != 5*time.Second {
			t.Fatalf("interval %v (%v), want 5s", p.interval, err)
		}
	})
	t.Run("a run dir that cannot be made", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		file := filepath.Join(t.TempDir(), "a-file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		pf.vmErr = func(v *fakeVMM) { v.runDir = filepath.Join(file, "run") }
		if p := pf.park(t, entry(1)); len(p.readyIDs()) != 0 || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
			t.Fatal("a VM without a run dir was parked, or its slot kept")
		}
	})
	t.Run("a failed boot whose every unwind step fails goes on", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		pf.vmErr = func(v *fakeVMM) { v.cleanupErr = errors.New("busy") }
		pf.dialAll(true)
		pf.host.removeErr = errors.New("EBUSY")
		pf.tap.relErr = errors.New("store busy")
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(1)}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		p.refill(ctx)
		for _, want := range []string{"tap remove after a failed boot", "cleanup after a failed boot", "tap release after a failed boot"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("no %q in %s", want, logs.String())
			}
		}
		if _, ok := pf.d.budget.holding(pf.order[0]); ok {
			t.Fatal("the share was kept")
		}
	})
	t.Run("ending a VM whose every cleanup step fails goes on", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		p := pf.park(t, entry(1))
		vm := p.take(p.targets[0].key)
		// It stops on the Kill after a failed Shutdown; every step after
		// that fails and is logged. (A VM that will not stop at all:
		// TestNitroParkedVMThatWillNotStop.)
		vm.handle = &fakeVMM{id: vm.id, shutdownErr: errors.New("timeout"), cleanupErr: errors.New("busy")}
		pf.host.removeErr = errors.New("EBUSY")
		pf.tap.relErr = errors.New("store busy")
		pf.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
		for _, want := range []string{"tap remove failed", "tap release failed", "run dir not removed"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("no %q in %s", want, logs.String())
			}
		}
		if _, ok := pf.d.budget.holding(vm.id); ok {
			t.Fatal("the share was kept")
		}
	})
	t.Run("a claim whose TAP move answers no slot", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p := pf.park(t, entry(1))
		vmID := p.readyIDs()[0]
		pf.tap.nilTransfer = true
		state, err := pf.create(t, context.Background(), "sb-x", parkedShape(nil))
		if err != nil || state.ContainerID == pf.vm(vmID).apiSocket {
			t.Fatalf("the create did not boot cold: %v", err)
		}
		if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || !pf.vm(vmID).cleaned {
			t.Fatal("the parked VM or its slot was kept")
		}
	})
	t.Run("a lost post_resume does not fail the claim", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p := pf.park(t, entry(1))
		vmID := p.readyIDs()[0]
		pf.dial.failDial[pf.socketOf(vmID)] = 3 // boot ping, claim ping, post_resume
		state, err := pf.create(t, context.Background(), "sb-x", parkedShape(nil))
		if err != nil || state.ContainerID != pf.vm(vmID).apiSocket {
			t.Fatalf("the claim failed on a best-effort post_resume: %v", err)
		}
	})
	t.Run("an eviction stops waiting when the create gives up", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(1)}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		building, release := make(chan struct{}), make(chan struct{})
		pf.rootfs.hook = func(context.Context, RootfsBuildRequest) error {
			close(building)
			<-release // a pull that does not notice the cancel
			return errors.New("pull failed")
		}
		refilled := make(chan struct{})
		go func() { p.refill(context.Background()); close(refilled) }()
		<-building
		evictions := counter(metricNitroParkEvictions)
		gone, cancel := context.WithCancel(context.Background())
		cancel()
		if p.evict(gone) {
			t.Fatal("an eviction reported room it did not wait for")
		}
		close(release)
		<-refilled
		// A second create that finds every boot already being cancelled
		// waits for that room instead of being refused.
		done := make(chan struct{})
		p.mu.Lock()
		p.booting["nitropark-0000000000000001"] = &parkedBoot{id: "nitropark-0000000000000001", evicted: true, cancel: func() {}, done: done}
		p.mu.Unlock()
		close(done)
		if !p.evict(context.Background()) {
			t.Fatal("a second create did not wait for the room the first eviction frees")
		}
		if got := counter(metricNitroParkEvictions) - evictions; got != 1 {
			t.Fatalf("%d evictions, want one boot cancelled once", got)
		}
	})
	t.Run("a stop ends a boot in flight", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		building := make(chan struct{})
		pf.rootfs.hook = func(ctx context.Context, _ RootfsBuildRequest) error {
			close(building)
			<-ctx.Done()
			return ctx.Err()
		}
		if err := pf.d.StartNitroParkedPool(context.Background(), []config.NitroParkedPoolEntry{entry(1)}, time.Hour); err != nil {
			t.Fatal(err)
		}
		<-building
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if n := pf.d.StopNitroParkedPool(ctx); n != 0 {
			t.Fatalf("stop ended %d parked VMs, want none (one was booting)", n)
		}
		if pf.d.parked.bootingCount() != 0 || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
			t.Fatal("the boot in flight was left")
		}
	})
	t.Run("a jailed node's sweep", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		base := t.TempDir()
		pf.d.cfg.UseJailer, pf.d.cfg.JailerChrootBase = true, base
		id, _ := newNitroParkedID()
		jail := filepath.Join(base, "firecracker", id)
		if err := os.MkdirAll(filepath.Join(jail, "root"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now()); err != nil {
			t.Fatal(err)
		}
		pf.host.removeErr = errors.New("EBUSY") // logged, the sweep goes on
		if n := pf.d.SweepNitroParked(context.Background()); n != 1 {
			t.Fatalf("swept %d", n)
		}
		if _, err := os.Stat(jail); !os.IsNotExist(err) {
			t.Fatalf("the parked VM's jail is still there: %v", err)
		}
		pf.d.SetTapHost(nil)
		if _, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now()); err != nil {
			t.Fatal(err)
		}
		if n := pf.d.SweepNitroParked(context.Background()); n != 1 {
			t.Fatalf("without a TAP host the sweep still frees the slot: %d", n)
		}
	})
}

// A start of a stopped sandbox comes before the parked pool, as a create
// does: with the node full of parked VMs, it ends as many as it needs and
// boots (review of #1525). Its disks are on this node, so it cannot go
// elsewhere.
func TestNitroStartEndsParkedVMsForRoom(t *testing.T) {
	pf := newParkFixture(t, 1) // 5 sandbox vCPUs
	ctx := context.Background()
	two := models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: models.RuntimeFirecrackerNitro, CPU: 2, MemoryMB: 512}
	if _, err := pf.create(t, ctx, "sb-a", two); err != nil {
		t.Fatalf("create sb-a: %v", err)
	}
	if err := pf.d.Stop(ctx, "sb-a"); err != nil {
		t.Fatalf("stop sb-a: %v", err)
	}
	pf.park(t, config.NitroParkedPoolEntry{Image: parkImage, VCPUs: 1, MemoryMB: 512, Count: 3})
	if got := len(pf.d.parked.readyIDs()); got != 3 {
		t.Fatalf("parked %d, want 3", got)
	}
	if _, err := pf.create(t, ctx, "sb-b", two); err != nil {
		t.Fatalf("create sb-b: %v", err)
	}
	// The node is full: sb-b's 2 vCPUs and 3 parked VMs.
	if _, err := pf.d.StartWithIdentityEnv(ctx, "sb-a", "sb-a", "tok-sb-a", func(context.Context) (map[string]string, error) { return nil, nil }); err != nil {
		t.Fatalf("start sb-a with parked VMs holding the room: %v", err)
	}
	if h, ok := pf.d.budget.holding("sb-a"); !ok || h.vcpus != 2 {
		t.Fatalf("started sandbox holds %+v, %v", h, ok)
	}
	if got := len(pf.d.parked.readyIDs()); got > 1 {
		t.Fatalf("%d parked VMs left; the start needed the room of 2", got)
	}
}
