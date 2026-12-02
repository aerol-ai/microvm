package firecracker

import (
	"context"
	"errors"
	"strings"
	"testing"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Only a Nitro node in confidential mode reports its sandboxes as
// confidential; KVM and direct mode do not (R18: add-ons leave the other
// paths as they were).
func TestDriverReportsConfidentialOnlyInConfidentialMode(t *testing.T) {
	for _, tc := range []struct {
		backend, mode string
		want          bool
	}{
		{"", "", false},
		{"kvm", "confidential", false},
		{"nitro", "direct", false},
		{"nitro", "confidential", true},
	} {
		d := New(Config{Backend: tc.backend, NitroMode: tc.mode}, nil)
		if got := d.Confidential(); got != tc.want {
			t.Errorf("backend %q mode %q: Confidential = %v, want %v", tc.backend, tc.mode, got, tc.want)
		}
		if got := sbruntime.IsConfidential(d); got != tc.want {
			t.Errorf("backend %q mode %q: runtime.IsConfidential = %v, want %v", tc.backend, tc.mode, got, tc.want)
		}
	}
}

// The driver's own floor: set_env carries the values in the clear over a
// socket this machine owns, so a confidential guest never gets one. No
// vsock dial happens, and the error names no key and no value.
func TestDeliverGuestEnvRefusesAConfidentialGuest(t *testing.T) {
	f, vsock, _, logs := envFixture(t)
	f.driver.cfg.Backend, f.driver.cfg.NitroMode = "nitro", "confidential"
	err := f.driver.deliverGuestEnv(context.Background(), "/run/v.sock", 3, "sb-conf", bankEnv())
	if !errors.Is(err, errConfidentialEnv) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("deliverGuestEnv = %v, want the confidential refusal", err)
	}
	if vsock.dials != 0 {
		t.Fatalf("dialed the guest %d times; a confidential guest must get no set_env", vsock.dials)
	}
	for _, leak := range []string{envCanary, "BANK_SECRET"} {
		if strings.Contains(err.Error(), leak) || strings.Contains(logs.String(), leak) {
			t.Fatalf("the refusal or the log names %q: %v", leak, err)
		}
	}
	// No env, nothing to refuse: an env-less confidential boot goes on.
	if err := f.driver.deliverGuestEnv(context.Background(), "/run/v.sock", 3, "sb-conf", nil); err != nil {
		t.Fatalf("an empty env on a confidential guest: %v", err)
	}
	// Direct mode delivers as before.
	f.driver.cfg.NitroMode = "direct"
	if err := f.driver.deliverGuestEnv(context.Background(), "/run/v.sock", 3, "sb-direct", bankEnv()); err != nil {
		t.Fatalf("direct mode: %v", err)
	}
	if got := vsock.opList(); len(got) != 1 || got[0] != guestEnvOp {
		t.Fatalf("direct mode sent %v, want one %s", got, guestEnvOp)
	}
}

// A confidential create that reaches the driver with an env (a caller that
// skipped the service's refusal) fails after the measured boot, before any
// env is sent, and unwinds like any failed boot: nothing is left
// registered.
func TestCreate_NitroConfidentialRefusesAPlaintextEnv(t *testing.T) {
	init := &fakeInit{}
	f := confidentialFixture(t, init)
	ctx := sbruntime.WithCreateOwner(context.Background(), "team:acme")
	_, err := f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine@" + testDigest, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512,
		Env: bankEnv(),
	}, "sb-conf-env", "tok", nil)
	if !errors.Is(err, errConfidentialEnv) {
		t.Fatalf("Create = %v, want the confidential refusal", err)
	}
	if strings.Contains(err.Error(), envCanary) {
		t.Fatalf("the refusal names the secret: %v", err)
	}
	init.mu.Lock()
	boots := append([]guestBootConfig(nil), init.boots...)
	init.mu.Unlock()
	if len(boots) != 1 {
		t.Fatalf("the guest got %d BOOT lines, want 1 (the boot runs, the env does not)", len(boots))
	}
	for k, v := range boots[0].AgentEnv {
		if strings.Contains(k+v, envCanary) || k == "BANK_SECRET" {
			t.Fatal("the secret went into the BOOT line")
		}
	}
	if _, ok := f.driver.guestMeasureOf("sb-conf-env"); ok {
		t.Fatal("a refused create left its measure registered")
	}
	if st, _ := f.driver.Inspect(context.Background(), "sb-conf-env"); st != nil {
		t.Fatalf("a refused create left a VM: %+v", st)
	}
}
