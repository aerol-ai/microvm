package service

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// specRecorder notes the start spec each runtime start carried.
type specRecorder struct {
	specs   []runtime.StartSpec
	missing int
	// note, when set, is the reason each start reports an unflushed fresh
	// boot with, as the Firecracker driver does after one.
	note string
}

func (r *specRecorder) see(ctx context.Context) {
	spec, ok := runtime.StartSpecFrom(ctx)
	if !ok {
		r.missing++
		return
	}
	r.specs = append(r.specs, spec)
	if r.note != "" && spec.UnflushedFreshBoot != nil {
		spec.UnflushedFreshBoot(r.note)
	}
}

// specStartRuntime is a runtime whose start carries the env, as the
// Firecracker driver's does, and records the spec.
type specStartRuntime struct {
	runtime.ContainerRuntime
	start func(context.Context, string) (*models.SandboxRuntimeState, error)
	rec   *specRecorder
}

func (r *specStartRuntime) StartWithIdentityEnv(ctx context.Context, ref, _, _ string, _ runtime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	r.rec.see(ctx)
	return r.start(ctx, ref)
}

// seedStopped writes a stopped sandbox made from a template with a command,
// so every spec field has a value to carry.
func seedStopped(t *testing.T, svc *Service, id string, created time.Time) *models.Sandbox {
	t.Helper()
	sb := &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStopped, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.70",
		Runtime: models.RuntimeDocker, ToolboxToken: "tok-" + id, CPU: 1.5, MemoryMB: 768, DiskGB: 10,
		TemplateID: "tpl-spec", ContainerCommand: []string{"python", "-m", "http.server"}, OwnerRef: "team:spec",
		CreatedAt: created, UpdatedAt: created, LastActiveAt: created, AuditIncarnationID: "inc-" + id,
	}
	if err := svc.store.Create(context.Background(), sb); err != nil {
		t.Fatalf("seed sandbox: %v", err)
	}
	return sb
}

func assertSpecOf(t *testing.T, rec *specRecorder, sb *models.Sandbox) {
	t.Helper()
	if rec.missing != 0 || len(rec.specs) != 1 {
		t.Fatalf("starts with a spec %d, without %d; want one with", len(rec.specs), rec.missing)
	}
	got := rec.specs[0]
	if got.CPU != sb.CPU || got.MemoryMB != sb.MemoryMB || got.TemplateID != sb.TemplateID ||
		!slices.Equal(got.ContainerCommand, sb.ContainerCommand) || !got.CreatedAt.Equal(sb.CreatedAt) || got.UnflushedFreshBoot == nil {
		t.Fatalf("spec = %+v, want the record's %+v", got, sb)
	}
}

// Every start hands its runtime the record's size, template, command and
// creation time: startSandboxLocked sets them once, so a user start and a
// resume (and every other caller, TestOnlyStartSandboxLockedStartsARuntime)
// carry them.
func TestStartCarriesTheStartSpec(t *testing.T) {
	created := time.Date(2026, 11, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		start func(svc *Service, id string) error
	}{
		{"StartSandbox", func(svc *Service, id string) error { _, err := svc.StartSandbox(context.Background(), id); return err }},
		{"ResumeSandbox", func(svc *Service, id string) error { _, err := svc.ResumeSandbox(context.Background(), id); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &recordingRuntime{startState: &models.SandboxRuntimeState{
				SandboxID: "sb-spec", ContainerID: "ctr-sb-spec", ContainerIP: "10.0.0.71", Status: models.SandboxStatusStarted,
			}}
			svc, _, _ := newServiceRuntimeHarness(t, base)
			rec := &specRecorder{}
			svc.docker = &specStartRuntime{ContainerRuntime: base, start: base.Start, rec: rec}
			sb := seedStopped(t, svc, "sb-spec", created)
			if err := tc.start(svc, sb.ID); err != nil {
				t.Fatalf("start: %v", err)
			}
			assertSpecOf(t, rec, sb)
		})
	}
}

// specPodDriver is the pod driver of the gateway tests, recording the spec.
type specPodDriver struct {
	*gatewayPodDriver
	rec *specRecorder
}

func (d *specPodDriver) StartWithIdentityEnv(ctx context.Context, ref, id, tok string, load runtime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	d.rec.see(ctx)
	return d.gatewayPodDriver.StartWithIdentityEnv(ctx, ref, id, tok, load)
}

// A start whose context also carries an address gate (a pod's, a KMS
// guest's) still carries the spec, and the gate still works.
func TestStartSpecRidesWithTheAddressGates(t *testing.T) {
	ctx := context.Background()
	t.Run("pod", func(t *testing.T) {
		svc, _, pod := newPodGatewayService(t, true)
		rec := &specRecorder{}
		svc.SetKubepodRuntime(&specPodDriver{gatewayPodDriver: pod, rec: rec})
		sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 256, NetworkAllowOut: []string{"pypi.org"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
			t.Fatal(err)
		}
		row, err := svc.store.Get(ctx, sb.ID)
		if err != nil {
			t.Fatal(err)
		}
		assertSpecOf(t, rec, row)
		if !pod.lastAtAdopt() {
			t.Fatal("the pod gate no longer attached the address before the command")
		}
	})
	t.Run("kms", func(t *testing.T) {
		svc, b := newBootingFC(t)
		rec := &specRecorder{}
		svc.SetFirecrackerRuntime(&specBootingFC{bootingFC: b, rec: rec})
		pctx := paymentsCtx()
		shape := kmsEgressShapes[0] // block-all
		req := kmsCreateRequest(b.f)
		shape.edit(&req)
		resp, err := svc.CreateSandbox(pctx, req)
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		if _, err := svc.StopSandbox(pctx, resp.ID); err != nil {
			t.Fatalf("stop: %v", err)
		}
		if _, err := svc.StartSandbox(pctx, resp.ID); err != nil {
			t.Fatalf("start: %v", err)
		}
		row, err := svc.store.Get(ctx, resp.ID)
		if err != nil {
			t.Fatal(err)
		}
		assertSpecOf(t, rec, row)
		// The gate still opened the guest's egress during its boot.
		reach, _ := b.lastReach(t)
		checkReach(t, "start", reach, shape.allow, shape.deny)
	})
}

// specBootingFC is the KMS tests' booting driver, recording the spec.
type specBootingFC struct {
	*bootingFC
	rec *specRecorder
}

func (b *specBootingFC) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	b.rec.see(ctx)
	return b.bootingFC.Start(ctx, ref)
}

// The plan's start callers (plans/firecracker-v1.18-kvm.md §4.2): a user
// start, a resume, a serverless wake (two), a restart on failure, a
// decommission's start and a moved-in start, and a drain's format
// conversion (A8: a fresh boot on purpose, which needs the same spec as any
// start, since its stop snapshot is one the node cannot load). Each goes
// through startSandboxLocked, which sets the start spec; nothing else in
// the package starts a runtime. A new caller fails this test until it is
// listed, so it is checked to need nothing more. A pod-mode lease restart
// (#2241) is one more: a kubepod sandbox, started from its kept pod spec as
// a restart on failure is, with no snapshot or VM spec to carry.
var reviewedStartSandboxLockedCallers = map[string]int{
	"Service.StartSandbox":      1,
	"Service.ResumeSandbox":     1,
	"Service.wakeSandbox":       2,
	"Service.restartIfDue":      1,
	"Service.resumeLapsedMove":  1,
	"Service.StartMoved":        1,
	"Service.convertSteps":      1,
	"Service.restartLeaseEnded": 1,
}

// Only startSandboxLocked starts a runtime, so every start carries the
// spec it sets.
func TestOnlyStartSandboxLockedStartsARuntime(t *testing.T) {
	callers, starts := scanStartCalls(t)
	var keys []string
	for k := range callers {
		keys = append(keys, k)
	}
	for k := range reviewedStartSandboxLockedCallers {
		if _, ok := callers[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if callers[k] != reviewedStartSandboxLockedCallers[k] {
			t.Errorf("%s calls startSandboxLocked %d time(s), reviewed for %d: check the start it makes needs nothing more than the spec startSandboxLocked sets, then update reviewedStartSandboxLockedCallers",
				k, callers[k], reviewedStartSandboxLockedCallers[k])
		}
	}
	if want := map[string]int{"Service.startSandboxLocked": 3}; !mapsEqualInt(starts, want) {
		t.Errorf("runtime starts by function = %v, want %v: a runtime start outside startSandboxLocked carries no start spec", starts, want)
	}
}

// scanStartCalls counts, per function of the package's non-test files, its
// calls of startSandboxLocked and its runtime starts: a call of
// StartWithIdentityEnv or StartWithIdentity, or of Start with two arguments
// the second of which is a runtime reference (s.runtimeRef(...)).
func scanStartCalls(t *testing.T) (callers, starts map[string]int) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	callers, starts = map[string]int{}, map[string]int{}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				key = receiverName(fn.Recv.List[0].Type) + "." + key
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "startSandboxLocked":
					callers[key]++
				case "StartWithIdentityEnv", "StartWithIdentity":
					starts[key]++
				case "Start":
					if len(call.Args) == 2 && isRuntimeRef(call.Args[1]) {
						starts[key]++
					}
				}
				return true
			})
		}
	}
	return callers, starts
}

func isRuntimeRef(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "runtimeRef"
}

func mapsEqualInt(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// D13: a start that booted fresh from disks its stop could not flush
// writes one record to the sandbox's own audit log, with the reason, its
// owner and its incarnation; a start that did not says nothing.
func TestUnflushedFreshBootWritesOneAuditRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		note string
		want int
	}{
		{"an unflushed fresh boot", "snapshot format v12.0.0, binary v9.0.0", 1},
		{"any other start", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &recordingRuntime{startState: &models.SandboxRuntimeState{
				SandboxID: "sb-d13", ContainerID: "ctr-sb-d13", ContainerIP: "10.0.0.72", Status: models.SandboxStatusStarted,
			}}
			svc, _, _ := newServiceRuntimeHarness(t, base)
			sink := &decomCaptureSink{}
			svc.secretAudit = sink
			svc.docker = &specStartRuntime{ContainerRuntime: base, start: base.Start, rec: &specRecorder{note: tc.note}}
			sb := seedStopped(t, svc, "sb-d13", time.Now().UTC())
			// The start's caller: the record names who started the sandbox.
			ctx := controlplane.ContextWithAccess(context.Background(), controlplane.OperatorAccess())
			if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
				t.Fatalf("start: %v", err)
			}
			var got []SecretAuditEvent
			for _, ev := range sink.evs {
				if ev.Kind == KindUnflushedFreshBoot {
					got = append(got, ev)
				}
			}
			if len(got) != tc.want {
				t.Fatalf("%d %s records, want %d (all: %+v)", len(got), KindUnflushedFreshBoot, tc.want, sink.evs)
			}
			if tc.want == 0 {
				return
			}
			ev := got[0]
			if ev.SandboxID != sb.ID || ev.OwnerRef != sb.OwnerRef || ev.Result != secretAuditResultSuccess || ev.EventID == "" ||
				!strings.Contains(ev.Reason, tc.note) || !strings.Contains(ev.Reason, "writes made just before it may be lost") {
				t.Fatalf("record = %+v", ev)
			}
			if want := AuditCallerFromContext(ctx); ev.Caller == nil || want == nil || *ev.Caller != *want {
				t.Fatalf("record caller = %+v, want the start's %+v", ev.Caller, want)
			}
		})
	}
	// No audit sink: nothing to write, and the start is unchanged.
	base := &recordingRuntime{startState: &models.SandboxRuntimeState{SandboxID: "sb-nosink", Status: models.SandboxStatusStarted}}
	svc, _, _ := newServiceRuntimeHarness(t, base)
	svc.secretAudit = nil
	svc.noteUnflushedFreshBoot(context.Background(), "sb-nosink", "", "reason")
}
