package daemon

import (
	"bytes"
	"context"
	"expvar"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	wasmruntime "github.com/aerol-ai/microvm/internal/runtime/wasm"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

type fakeWasmBootAdopter struct {
	report wasmruntime.AdoptReport
	calls  int
	// refresh gets the context of each audit capability refresh started.
	refresh chan context.Context
}

func (f *fakeWasmBootAdopter) AdoptWorkers(context.Context) wasmruntime.AdoptReport {
	f.calls++
	return f.report
}

func (f *fakeWasmBootAdopter) RunAuditCapabilityRefresh(ctx context.Context) {
	if f.refresh != nil {
		f.refresh <- ctx
	}
}

// TestWireIsolateRuntimeKeepsAStartedRow: a started isolate row waiting at
// boot is registered by the wiring (for a reload here, since no group host
// survived in a test) instead of being left for reconcile to delete.
func TestWireIsolateRuntimeKeepsAStartedRow(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{ID: "sb-iso-boot", Runtime: models.RuntimeIsolate,
		Status: models.SandboxStatusStarted, ModuleRef: "sha256:abc", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	svc := service.New(config.Config{EnableIsolate: true}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	var logged bytes.Buffer
	driver, err := wireIsolateRuntime(context.Background(), config.Config{
		IsolateWorkerdPath:      "/usr/local/bin/workerd",
		IsolateRunDir:           t.TempDir(),
		IsolateGroupGranularity: config.IsolateGroupPerTenant,
	}, slog.New(slog.NewTextHandler(&logged, nil)), svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := driver.Inspect(context.Background(), "sb-iso-boot"); state == nil {
		t.Fatal("the started isolate row was not registered at boot")
	}
	if !strings.Contains(logged.String(), "reloading=1") {
		t.Fatalf("log = %q", logged.String())
	}
}

// TestAdoptRunningWasmLogsWhatItTookOver: boot adoption runs the driver's
// worker pass, then the service's sandbox pass, and logs only when there
// was something to take over.
func TestAdoptRunningWasmLogsWhatItTookOver(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, nil))

	quiet := &fakeWasmBootAdopter{}
	adoptRunningWasm(context.Background(), quiet, svc, logger)
	if quiet.calls != 1 || logged.Len() != 0 {
		t.Fatalf("nothing to adopt: calls %d, log %q", quiet.calls, logged.String())
	}
	busy := &fakeWasmBootAdopter{report: wasmruntime.AdoptReport{ResidentHosts: 1, Workers: 2}}
	adoptRunningWasm(context.Background(), busy, svc, logger)
	if !strings.Contains(logged.String(), "running sandboxes taken over") || !strings.Contains(logged.String(), "resident_hosts=1") {
		t.Fatalf("log = %q", logged.String())
	}
}

// #2059: the audit capability refresh starts once boot adoption is done, so
// its first pass reaches every adopted sandbox, and it lives as long as the
// daemon's context.
func TestAdoptRunningWasmStartsTheAuditCapabilityRefresh(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	adopter := &fakeWasmBootAdopter{refresh: make(chan context.Context, 1)}
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "daemon")
	adoptRunningWasm(ctx, adopter, svc, testLogger())
	select {
	case got := <-adopter.refresh:
		if got.Value(key{}) != "daemon" {
			t.Fatal("the refresh does not run under the daemon's context")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("boot adoption never started the audit capability refresh")
	}
	if adopter.calls != 1 {
		t.Fatalf("AdoptWorkers calls = %d, want 1", adopter.calls)
	}
}

// fakeAuditCapabilities records the capability mint the wiring hands over.
type fakeAuditCapabilities struct {
	issuer func(string, time.Duration) (string, string, error)
}

func (f *fakeAuditCapabilities) SetAuditCapabilityIssuer(issuer func(string, time.Duration) (string, string, error)) {
	f.issuer = issuer
}
func (f *fakeAuditCapabilities) AuditCapabilityCounts() (int, int) { return 0, 0 }

// #2059: the wiring hands the driver the service's mint, which signs with
// the node's ingest key and keeps the lifetime the driver asks for (30 days
// for a current worker, 365 for an older one), and publishes the two
// gauges the SandboxdWasmAuditCapabilityExpiring alert and the runbook read.
func TestWireWasmAuditCapabilitiesUsesTheDriversLifetime(t *testing.T) {
	st := openTestStore(t)
	if err := st.Create(context.Background(), &models.Sandbox{ID: "sb-cap", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-cap"}); err != nil {
		t.Fatal(err)
	}
	svc := service.New(config.Config{EgressAttributionEnabled: true, AuditIngestToken: "wiring-test-ingest-key"}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	fake := &fakeAuditCapabilities{}
	wireWasmAuditCapabilities(fake, svc)
	if fake.issuer == nil {
		t.Fatal("no capability mint handed to the driver")
	}
	for _, ttl := range []time.Duration{wasmruntime.AuditCapabilityTTL, wasmruntime.AuditCapabilityLegacyTTL} {
		capability, incarnation, err := fake.issuer("sb-cap", ttl)
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		sb, inc, err := auditlog.ParseAndVerifyEgressCapability("wiring-test-ingest-key", capability, time.Now())
		if err != nil || sb != "sb-cap" || inc != "inc-cap" || incarnation != "inc-cap" {
			t.Fatalf("minted %q %q (%q) err=%v, want sb-cap's, signed by the ingest key", sb, inc, incarnation, err)
		}
		_, _, expiry, _ := auditlog.CapabilityFields(capability)
		if d := time.Until(expiry) - ttl; d > time.Minute || d < -time.Minute {
			t.Fatalf("asked %v, got a capability that ends in %v", ttl, time.Until(expiry))
		}
	}
	for _, name := range []string{"aerolvm_wasm_audit_capability_expiring", "aerolvm_wasm_audit_capability_legacy_workers"} {
		if v := expvar.Get(name); v == nil || v.String() != "0" {
			t.Fatalf("%s = %v, want a published 0", name, v)
		}
	}
}
