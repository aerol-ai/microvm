package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// bootIP is where bootingFC's guest runs: recordingRuntime's create
// address, which a Firecracker sandbox keeps while it is stopped.
const bootIP = "10.0.0.2"

// bootingFC is the KMS node's driver as the egress path sees it. Like the
// real one, it shuts the guest's address when the request says block-all,
// reports the address, and, in the measured boot, asks for the sandbox's
// egress (runtime.OpenEgress) right before the guest calls STS and KMS.
// At that moment it records what the guest could reach.
type bootingFC struct {
	*releasingFC
	gw *fakeGateway

	emu     sync.Mutex
	blocked bool
	events  []string // "block", "lift", "boot", in order
	boots   []bootReach
	id      string
}

// bootReach is the guest's network when it called STS and KMS.
type bootReach struct {
	blocked  bool        // the driver's block-all was still on the address
	attached bool        // the gateway enforced the sandbox at the address
	spec     egress.Spec // what the gateway enforced
}

func newBootingFC(t *testing.T) (*Service, *bootingFC) {
	t.Helper()
	svc, rel, _ := newKMSHarness(t)
	gw, ok := svc.egressGateway().(*fakeGateway)
	if !ok {
		t.Fatal("the harness has no fake gateway")
	}
	b := &bootingFC{releasingFC: rel, gw: gw}
	svc.SetFirecrackerRuntime(b)
	return svc, b
}

func (b *bootingFC) note(ev string, blocked *bool) {
	b.emu.Lock()
	defer b.emu.Unlock()
	b.events = append(b.events, ev)
	if blocked != nil {
		b.blocked = *blocked
	}
}

func (b *bootingFC) ApplyNetworkBlockAll(ip string) error {
	if err := b.releasingFC.ApplyNetworkBlockAll(ip); err != nil {
		return err
	}
	if ip == bootIP {
		on := true
		b.note("block", &on)
	}
	return nil
}

func (b *bootingFC) ClearNetworkBlockEgress(ip string) error {
	if err := b.releasingFC.ClearNetworkBlockEgress(ip); err != nil {
		return err
	}
	if ip == bootIP {
		off := false
		b.note("lift", &off)
	}
	return nil
}

// boot is the measured boot's part that matters here.
func (b *bootingFC) boot(ctx context.Context, id string) error {
	if err := runtime.OpenEgress(ctx); err != nil {
		return err
	}
	b.gw.mu.Lock()
	spec, ok := b.gw.attached[id]
	b.gw.mu.Unlock()
	b.emu.Lock()
	b.boots = append(b.boots, bootReach{blocked: b.blocked, attached: ok && spec.IP.String() == bootIP, spec: spec})
	b.events = append(b.events, "boot")
	b.emu.Unlock()
	return nil
}

func (b *bootingFC) Create(ctx context.Context, req models.CreateSandboxRequest, id, tok string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	b.emu.Lock()
	b.id, b.blocked = id, req.NetworkBlockAll // the driver's create egress
	b.emu.Unlock()
	runtime.NotifyAddressKnown(ctx, bootIP)
	if err := b.boot(ctx, id); err != nil {
		runtime.NotifyReleasingAddress(ctx, bootIP)
		return nil, err
	}
	return b.releasingFC.Create(ctx, req, id, tok, binds)
}

func (b *bootingFC) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	runtime.NotifyAddressKnown(ctx, bootIP)
	if err := b.boot(ctx, ref); err != nil {
		return nil, err
	}
	state, err := b.releasingFC.Start(ctx, ref)
	if err != nil {
		return nil, err
	}
	state.ContainerIP = bootIP
	return state, nil
}

// lastReach is the last boot's reach and the events after it.
func (b *bootingFC) lastReach(t *testing.T) (bootReach, []string) {
	t.Helper()
	b.emu.Lock()
	defer b.emu.Unlock()
	if len(b.boots) == 0 {
		t.Fatal("no measured boot ran")
	}
	i := len(b.events) - 1
	for b.events[i] != "boot" {
		i--
	}
	return b.boots[len(b.boots)-1], slices.Clone(b.events[i+1:])
}

// The policies a KMS sandbox's guest boots behind the block-all with:
// each becomes gateway mode with STS and KMS in its allow list.
var kmsEgressShapes = []struct {
	name        string
	edit        func(*models.CreateSandboxRequest)
	allow, deny []string
}{
	{"block-all", func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true }, kmsHosts, nil},
	{"an allow list", func(r *models.CreateSandboxRequest) { r.NetworkAllowOut = []string{"api.example.com"} },
		append([]string{"api.example.com"}, kmsHosts...), nil},
	{"deny every address", func(r *models.CreateSandboxRequest) { r.NetworkDenyOut = []string{"0.0.0.0/0"} },
		kmsHosts, []string{"0.0.0.0/0"}},
	// A deny list goes through the gateway too, so a denied range never
	// cuts the guest off from STS and KMS.
	{"a deny list", func(r *models.CreateSandboxRequest) { r.NetworkDenyOut = []string{"203.0.113.0/24"} },
		kmsHosts, []string{"203.0.113.0/24"}},
}

// checkReach: when the guest called STS and KMS, the driver's block was
// off and the gateway enforced exactly the sandbox's policy, STS and KMS
// in it, at the guest's address.
func checkReach(t *testing.T, what string, r bootReach, allow, deny []string) {
	t.Helper()
	switch {
	case r.blocked:
		t.Fatalf("%s: the guest called STS and KMS behind the driver's block-all", what)
	case !r.attached:
		t.Fatalf("%s: the gateway did not enforce the sandbox at %s when the guest called out", what, bootIP)
	case r.spec.Blocked != 0 || !slices.Equal(r.spec.AllowOut, allow) || !slices.Equal(r.spec.DenyOut, deny):
		t.Fatalf("%s: the gateway enforced %+v, want allow %v, deny %v", what, r.spec, allow, deny)
	}
}

// A KMS create's guest reaches STS and KMS during its measured boot, inside
// the driver's Create, through the gateway with the sandbox's own policy:
// for block-all, an allow list and a deny of every address alike.
func TestConfidentialKMSCreateReachesSTSAndKMS(t *testing.T) {
	for _, tc := range kmsEgressShapes {
		t.Run(tc.name, func(t *testing.T) {
			svc, b := newBootingFC(t)
			req := kmsCreateRequest(b.f)
			tc.edit(&req)
			resp, err := svc.CreateSandbox(paymentsCtx(), req)
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			if !b.lastCreateReq.NetworkBlockAll {
				t.Fatalf("the driver got %+v: a gateway-mode guest boots behind the block-all", b.lastCreateReq)
			}
			reach, after := b.lastReach(t)
			checkReach(t, "create", reach, tc.allow, tc.deny)
			if slices.Contains(after, "block") {
				t.Fatalf("the guest was shut again after its boot: %v", after)
			}
			row, _ := svc.store.Get(context.Background(), resp.ID)
			if !slices.Equal(row.NetworkAllowOut, tc.allow) || !slices.Equal(row.NetworkDenyOut, tc.deny) {
				t.Fatalf("row: allow %v, deny %v", row.NetworkAllowOut, row.NetworkDenyOut)
			}
		})
	}
}

// A KMS start's guest, whose address the stop shut, reaches STS and KMS
// during the measured boot inside the driver's Start: the start attaches
// and lifts before the boot calls out, and does not shut it again after.
func TestConfidentialKMSStartReachesSTSAndKMS(t *testing.T) {
	for _, tc := range kmsEgressShapes {
		t.Run(tc.name, func(t *testing.T) {
			svc, b := newBootingFC(t)
			ctx := paymentsCtx()
			req := kmsCreateRequest(b.f)
			tc.edit(&req)
			resp, err := svc.CreateSandbox(ctx, req)
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
				t.Fatalf("stop: %v", err)
			}
			b.emu.Lock()
			shut := b.blocked
			b.emu.Unlock()
			if !shut {
				t.Fatal("the stop left the guest's address open")
			}
			if _, err := svc.StartSandbox(ctx, resp.ID); err != nil {
				t.Fatalf("start: %v", err)
			}
			reach, after := b.lastReach(t)
			checkReach(t, "start", reach, tc.allow, tc.deny)
			if slices.Contains(after, "block") {
				t.Fatalf("the started guest was shut again after its boot: %v", after)
			}
			if st, _ := statusOf(t, svc, resp.ID); st != models.SandboxStatusStarted {
				t.Fatalf("status %s", st)
			}
		})
	}
}

// A start whose boot cannot get the sandbox's egress in place fails before
// the guest calls out, and one whose boot fails after leaves the address
// shut again and the gateway without it: as the stop left them. A retry
// once the gateway answers starts it.
func TestConfidentialKMSStartEgressFails(t *testing.T) {
	svc, b := newBootingFC(t)
	ctx := paymentsCtx()
	req := kmsCreateRequest(b.f)
	req.NetworkBlockAll = true
	resp, err := svc.CreateSandbox(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	state := func() (bool, int, bool) {
		b.emu.Lock()
		defer b.emu.Unlock()
		return b.blocked, len(b.boots), b.gw.isAttached(resp.ID)
	}

	b.gw.mu.Lock()
	b.gw.attachErr = errors.New("gateway down")
	b.gw.mu.Unlock()
	_, err = svc.StartSandbox(ctx, resp.ID)
	if !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("a start whose guest could not reach STS and KMS: %v", err)
	}
	if shut, boots, _ := state(); !shut || boots != 1 {
		t.Fatalf("after the failed attach: shut %v, boots %d", shut, boots)
	}
	if st, _ := statusOf(t, svc, resp.ID); st != models.SandboxStatusStopped {
		t.Fatalf("status %s: a retry must be able to start it", st)
	}

	// The boot fails after its egress went in (the disk step).
	b.gw.mu.Lock()
	b.gw.attachErr = nil
	b.gw.mu.Unlock()
	b.startErr = errors.New("disk key: KMS said no")
	if _, err := svc.StartSandbox(ctx, resp.ID); err == nil {
		t.Fatal("a failed boot started")
	}
	if shut, boots, attached := state(); !shut || boots != 2 || attached {
		t.Fatalf("after a boot that failed past its egress: shut %v, boots %d, attached %v", shut, boots, attached)
	}

	b.startErr = nil
	if _, err := svc.StartSandbox(ctx, resp.ID); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	reach, _ := b.lastReach(t)
	checkReach(t, "the retry", reach, kmsHosts, nil)
}

// What a KMS create refuses up front, with 409 and the reason, before the
// driver: an ID too long for STS's session name, a role the guest's KMS
// settings do not take, and an operator ceiling that does not let STS and
// KMS out.
func TestConfidentialKMSCreateRefusesUpFront(t *testing.T) {
	t.Run("an ID over 64 characters", func(t *testing.T) {
		svc, b := newBootingFC(t)
		_, err := svc.CreateSandboxWithID(paymentsCtx(), kmsCreateRequest(b.f), "sb-"+strings.Repeat("a", 62))
		if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), "64") || b.createCalls != 0 {
			t.Fatalf("create = %v (%d driver creates)", err, b.createCalls)
		}
		// 64 is fine.
		if _, err := svc.CreateSandboxWithID(paymentsCtx(), kmsCreateRequest(b.f), "sb-"+strings.Repeat("a", 61)); err != nil {
			t.Fatalf("a 64-character ID: %v", err)
		}
	})
	// A role the identity check takes but the guest's KMS settings do not
	// (another partition: the guest calls the aws partition's endpoints)
	// is refused before the driver, the way the driver would refuse it.
	t.Run("a role the KMS settings refuse", func(t *testing.T) {
		svc, b := newBootingFC(t)
		req := kmsCreateRequest(b.f)
		req.Identity.AWSRoleARN = "arn:aws-cn:iam::111122223333:role/team-acme"
		_, kerr := confidential.NewKMS(req.Identity.AWSRoleARN, svc.cfg.ConfidentialKMSKeyARN, svc.cfg.IdentityIssuerURL)
		cerr := svc.RefuseConfidentialCreate(req)
		_, err := svc.CreateSandbox(paymentsCtx(), req)
		b.emu.Lock()
		driverRan := b.id != ""
		b.emu.Unlock()
		// Until pkg/confidential keeps to the aws partition, the settings
		// take it: then nothing refuses it up front, and the driver runs.
		switch {
		case kerr == nil && (cerr != nil || !driverRan):
			t.Fatalf("a role the KMS settings take was refused up front: create %v, cluster check %v", err, cerr)
		case kerr != nil && (!errors.Is(err, ErrConfidentialRefused) || !errors.Is(cerr, ErrConfidentialRefused) || driverRan):
			t.Fatalf("create = %v, cluster check %v (driver ran %v)", err, cerr, driverRan)
		}
	})
	t.Run("the operator ceiling", func(t *testing.T) {
		svc, b := newBootingFC(t)
		svc.SetEgressOperator(operatorWatcher(t, "version: 1\nceiling: {allow_out: [api.example.com]}\ndefault_policy: {mode: allowlist, allow_out: [api.example.com]}\n"))
		for _, edit := range []func(*models.CreateSandboxRequest){
			func(*models.CreateSandboxRequest) {}, // the operator's default
			func(r *models.CreateSandboxRequest) { r.NetworkEgressMode = models.NetworkEgressModeLearn },
		} {
			req := kmsCreateRequest(b.f)
			edit(&req)
			_, err := svc.CreateSandbox(paymentsCtx(), req)
			if !errors.Is(err, ErrConfidentialRefused) || !strings.Contains(err.Error(), kmsHosts[0]) || b.createCalls != 0 {
				t.Fatalf("create = %v (%d driver creates)", err, b.createCalls)
			}
			// A cluster create gets the same answer before it seals anything.
			if err := svc.RefuseConfidentialCreate(req); !errors.Is(err, ErrConfidentialRefused) {
				t.Fatalf("the cluster check = %v", err)
			}
		}
		// A ceiling that names them takes the create.
		svc.SetEgressOperator(operatorWatcher(t, "version: 1\nceiling: {allow_out: [api.example.com, \"*.eu-west-1.amazonaws.com\"]}\ndefault_policy: {mode: allowlist, allow_out: [api.example.com]}\n"))
		if _, err := svc.CreateSandbox(paymentsCtx(), kmsCreateRequest(b.f)); err != nil {
			t.Fatalf("under a ceiling with STS and KMS: %v", err)
		}
	})
}

// A confidential sandbox made before its node had KMS keeps its disk key
// only in the guest: on a node that has KMS now it still never stops. The
// sweep's idle stop and a fleet suspend leave it running instead of trying
// (and failing) every time, and a stop is refused with the reason.
func TestConfidentialPreKMSSandboxNeverStops(t *testing.T) {
	svc, b := newBootingFC(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := &models.Sandbox{ID: "sb-before-kms", Runtime: models.RuntimeFirecracker, Image: b.f.image, Status: models.SandboxStatusStarted,
		OwnerRef: "team:payments", ContainerIP: "10.0.0.9", CreatedAt: now, UpdatedAt: now, LastActiveAt: now.Add(-time.Hour)}
	if err := svc.store.Upsert(ctx, old); err != nil {
		t.Fatal(err)
	}
	row, err := svc.store.Get(ctx, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if act, _ := svc.sweepDecision(row, now, 30*time.Minute, time.Time{}); act != lifecycleNone {
		t.Fatalf("sweepDecision = %v, want no action", act)
	}
	if err := svc.StopByOwner(ctx, "team:payments"); err != nil {
		t.Fatal(err)
	}
	if st, suspended := statusOf(t, svc, old.ID); st != models.SandboxStatusStarted || suspended || len(b.stopRefs) != 0 {
		t.Fatalf("after a fleet suspend: %s, suspended %v, %d driver stops", st, suspended, len(b.stopRefs))
	}
	if _, err := svc.StopSandbox(paymentsCtx(), old.ID); !errors.Is(err, errConfidentialStopStart) {
		t.Fatalf("stop = %v", err)
	}
	if _, err := svc.PauseSandbox(paymentsCtx(), old.ID); !errors.Is(err, errConfidentialStopStart) {
		t.Fatalf("pause = %v", err)
	}
	// A KMS sandbox on the same node still stops.
	resp, err := svc.CreateSandbox(paymentsCtx(), kmsCreateRequest(b.f))
	if err != nil {
		t.Fatal(err)
	}
	kmsRow, _ := svc.store.Get(ctx, resp.ID)
	kmsRow.LastActiveAt = now.Add(-time.Hour)
	if act, _ := svc.sweepDecision(kmsRow, now, 30*time.Minute, time.Time{}); act != lifecycleStop {
		t.Fatalf("a KMS sandbox's sweepDecision = %v, want a stop", act)
	}
}

// The start gate's edges: a driver that asks before it reported the
// address gets an error and nothing is enforced; a second ask does the
// work once; the address is let go of only once the gate ran.
func TestKMSStartGateEdges(t *testing.T) {
	svc, b := newBootingFC(t)
	ctx := paymentsCtx()
	req := kmsCreateRequest(b.f)
	req.NetworkBlockAll = true
	resp, err := svc.CreateSandbox(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	row, err := svc.store.Get(context.Background(), resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	g := svc.kmsStartGateFor(ctx, b, row)
	if g == nil {
		t.Fatal("no gate for a confidential sandbox on a KMS node")
	}
	if err := g.OpenEgress(ctx); !errors.Is(err, ErrEgressGatewayUnavailable) || g.ran {
		t.Fatalf("an ask before the address = %v (ran %v)", err, g.ran)
	}
	detaches := func() int {
		b.gw.mu.Lock()
		defer b.gw.mu.Unlock()
		return len(b.gw.detached)
	}
	before := detaches()
	g.ReleasingAddress(bootIP) // not ran: nothing to let go of
	if detaches() != before {
		t.Fatal("a gate that never ran detached the sandbox")
	}
	g.AddressKnown(bootIP)
	for range 2 {
		if err := g.OpenEgress(ctx); err != nil {
			t.Fatal(err)
		}
	}
	b.emu.Lock()
	lifts := 0
	for _, ev := range b.events {
		if ev == "lift" {
			lifts++
		}
	}
	b.emu.Unlock()
	if !b.gw.isAttached(resp.ID) || lifts != 2 { // the create's, then the gate's
		t.Fatalf("attached %v, lifts %d", b.gw.isAttached(resp.ID), lifts)
	}
	g.ReleasingAddress(bootIP)
	if b.gw.isAttached(resp.ID) {
		t.Fatal("the gate kept the gateway after its address was released")
	}
	// A sandbox that is not confidential, or a node without KMS, gets none.
	if svc.kmsStartGateFor(ctx, b, &models.Sandbox{ID: "sb-plain", Runtime: models.RuntimeDocker}) != nil {
		t.Fatal("a gate for a container sandbox")
	}
}
