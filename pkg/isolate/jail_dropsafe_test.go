package isolate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// stubJailDropSafe makes jailDropSafe return err and counts its reads.
func stubJailDropSafe(t *testing.T, err error) *int {
	t.Helper()
	old := jailDropSafe
	reads := new(int)
	jailDropSafe = func() error { *reads++; return err }
	t.Cleanup(func() { jailDropSafe = old })
	return reads
}

func TestJailDropSafeIsHostprocs(t *testing.T) {
	if reflect.ValueOf(jailDropSafe).Pointer() != reflect.ValueOf(hostproc.CheckDropSafe).Pointer() {
		t.Fatal("jailDropSafe is not hostproc.CheckDropSafe")
	}
}

// TestStartRefusesADumpableJail: a jailed workerd takes fs.suid_dumpable as
// its dumpability for its whole life, so every start of a jailed group
// reads it, before anything is built, and a refusal names the sysctl, not
// the jail switch. An unjailed workerd runs as sandboxd's own user: no
// drop, no read.
func TestStartRefusesADumpableJail(t *testing.T) {
	dumpable := fmt.Errorf("%w: set it to 0", hostproc.ErrSuidDumpable)
	unreadable := errors.New("cannot read /proc/sys/fs/suid_dumpable")
	for _, tc := range []struct {
		name    string
		require bool
		err     error
	}{
		{"jailed, 1", true, dumpable},
		{"jailed, unreadable", true, unreadable},
		{"unjailed", false, dumpable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := stubJailDropSafe(t, tc.err)
			chroot := filepath.Join(shortRunDir(t), "g")
			run := filepath.Join(chroot, JailRunDirName)
			cfg := HostConfig{WorkerdPath: "/nonexistent-workerd", GroupKey: "g", RunDir: run, EgressPoolSize: 1,
				StartTimeout: 50 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			if tc.require {
				cfg.Jail = JailConfig{Require: true, ChrootDir: chroot, UID: 1001, GID: 1001, ShimPath: "/nonexistent-sandboxd"}
			}
			h, err := NewHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for start := 1; start <= 2; start++ {
				err := h.Start(context.Background())
				if err == nil {
					_ = h.Stop()
					t.Fatalf("start %d: started", start)
				}
				if !tc.require {
					if *reads != 0 || errors.Is(err, hostproc.ErrSuidDumpable) {
						t.Fatalf("unjailed start read the sysctl %d times: %v", *reads, err)
					}
					return
				}
				// Read at each start, not once: a change after boot counts.
				if *reads != start || !errors.Is(err, tc.err) || !strings.HasPrefix(err.Error(), "isolate jail: no V8 group starts: ") {
					t.Fatalf("start %d: %v after %d reads", start, err, *reads)
				}
				if strings.Contains(err.Error(), "SB_ISOLATE_USE_JAIL=false") {
					t.Fatalf("start %d: the refusal suggests turning the jail off: %v", start, err)
				}
				if _, err := os.Stat(chroot); !os.IsNotExist(err) {
					t.Fatalf("start %d: the refused start built the chroot: %v", start, err)
				}
			}
		})
	}
}
