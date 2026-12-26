package daemon

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
)

// wireIsolateRuntime must register the driver AND its bundle resolver +
// supervisor so an isolate create clears the service's driver-not-registered
// gate and reaches the real cold path. Here the bundle ref names a file that
// does not exist, so create fails at bundle resolution — proving the dispatch
// chain reached the driver's resolver, not a wiring hole.
func TestWireIsolateRuntime(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{EnableIsolate: true}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	driver, err := wireIsolateRuntime(context.Background(), config.Config{
		IsolateWorkerdPath:      "/usr/local/bin/workerd",
		IsolateRunDir:           t.TempDir(),
		IsolateGroupGranularity: config.IsolateGroupPerTenant,
	}, testLogger(), svc, nil)
	if err != nil {
		t.Fatalf("wireIsolateRuntime: %v", err)
	}
	if driver == nil {
		t.Fatal("wireIsolateRuntime returned nil driver")
	}

	_, err = svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{
		Runtime:   models.RuntimeIsolate,
		ModuleRef: "/nonexistent/handler.js",
	})
	if err == nil {
		t.Fatal("create with a missing bundle should fail")
	}
	// The wiring-hole messages must NOT appear — the driver + resolver are wired,
	// so the failure is a bundle-resolution error, not a missing dependency.
	for _, hole := range []string{"SetIsolateRuntime", "driver not registered", "resolver not registered", "supervisor not registered"} {
		if strings.Contains(err.Error(), hole) {
			t.Fatalf("create hit a wiring gate despite wiring (%q): %v", hole, err)
		}
	}
	if !strings.Contains(err.Error(), "resolve bundle") {
		t.Fatalf("create error = %v, want a bundle-resolution failure", err)
	}
}

// stubIsolateDropSafe stands in for the fs.suid_dumpable read, so a test
// does not depend on the host's sysctl, and counts the reads.
func stubIsolateDropSafe(t *testing.T, err error) *int {
	t.Helper()
	orig := isolateDropSafe
	t.Cleanup(func() { isolateDropSafe = orig })
	calls := new(int)
	isolateDropSafe = func() error { *calls++; return err }
	return calls
}

// A jailed workerd is not dumpable only while fs.suid_dumpable is 0 or 2
// (its binary is execute-only), so a jail fails boot on a host where it is
// 1 or cannot be read, in both privilege modes, and before anything else
// is built. With no jail the sysctl is not read: an unjailed workerd runs
// as sandboxd's own user.
func TestWireIsolateRuntimeRefusesADumpableJail(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{EnableIsolate: true}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	unsafe := fmt.Errorf("%w: set it to 0", hostproc.ErrSuidDumpable)
	for _, tc := range []struct {
		name    string
		jail    bool
		split   bool
		check   error
		reads   int
		refused bool
	}{
		{name: "single, jail on, 1", jail: true, check: unsafe, reads: 1, refused: true},
		{name: "split, 1", jail: true, split: true, check: unsafe, reads: 1, refused: true},
		{name: "split, jail off in the settings, 1", split: true, check: unsafe, reads: 1, refused: true},
		{name: "single, jail on, unreadable", jail: true, check: errors.New("cannot read /proc/sys/fs/suid_dumpable"), reads: 1, refused: true},
		{name: "split, 0 or 2", jail: true, split: true, reads: 1},
		{name: "single, jail off, 1", check: unsafe, reads: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := stubIsolateDropSafe(t, tc.check)
			var hosts hostHelper
			if tc.split {
				hosts = &fakeHostHelper{}
			}
			_, err := wireIsolateRuntime(context.Background(), config.Config{
				EnableIsolate: true, IsolateUseJail: tc.jail, IsolateRunDir: t.TempDir(),
				IsolateWorkerdPath: "/nonexistent/workerd", IsolateJailChrootBase: filepath.Join(t.TempDir(), "jail"),
				IsolateGroupGranularity: config.IsolateGroupPerTenant,
			}, testLogger(), svc, hosts)
			if *reads != tc.reads {
				t.Fatalf("fs.suid_dumpable read %d times, want %d", *reads, tc.reads)
			}
			if tc.refused {
				if err == nil || !strings.HasPrefix(err.Error(), "isolate jail: ") || !errors.Is(err, tc.check) {
					t.Fatalf("boot = %v, want it refused with the check's error", err)
				}
				return
			}
			if err != nil && errors.Is(err, hostproc.ErrSuidDumpable) {
				t.Fatalf("boot refused on the sysctl: %v", err)
			}
		})
	}
}

func TestIsolateDropSafeIsHostprocs(t *testing.T) {
	if reflect.ValueOf(isolateDropSafe).Pointer() != reflect.ValueOf(hostproc.CheckDropSafe).Pointer() {
		t.Fatal("isolateDropSafe is not hostproc.CheckDropSafe")
	}
}
