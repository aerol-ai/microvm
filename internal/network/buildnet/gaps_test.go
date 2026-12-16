package buildnet

import (
	"context"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"golang.org/x/sys/unix"
)

func TestWriteResolvConfEdges(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "host.conf")
	if err := os.WriteFile(src, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A directory is not a resolv.conf the parser can scan.
	if err := writeResolvConf(Config{HostResolvConf: t.TempDir(), ResolvConf: filepath.Join(dir, "out.conf")}); err == nil {
		t.Fatal("a directory was read as resolv.conf")
	}
	// The empty destination is the path the unit bind-mounts. This test
	// is not root, so the write stops at the folder; the default is still
	// the path that was chosen.
	if os.Geteuid() != 0 {
		if err := writeResolvConf(Config{HostResolvConf: src}); err == nil {
			_ = os.Remove(DefaultResolvConf)
			t.Fatal("the default resolv.conf path was written")
		}
	}

	signal.Ignore(unix.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) })
	if err := writeResolvConf(Config{HostResolvConf: src, ResolvConf: filepath.Join(dir, "limited.conf")}); err == nil {
		t.Fatal("a write past the file-size limit succeeded")
	}
}

// chmod of the temp file is the step after the bytes are written. Setting
// the immutable flag once the file has those bytes is what makes chmod fail
// while the write itself succeeded. The flag is raced on because nothing
// in the write takes a hook.
func TestWriteResolvConfChmodRefused(t *testing.T) {
	if fileflag.Set(t.TempDir(), false) != nil {
		t.Skip("chmod is refused here by the user-immutable flag, which this OS does not have")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "host.conf")
	if err := os.WriteFile(src, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(dir, "out")
	if err := os.Mkdir(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				ents, _ := os.ReadDir(dstDir)
				for _, e := range ents {
					if !strings.HasPrefix(e.Name(), ".resolv.conf-") {
						continue
					}
					// The flag before the write returns makes the write fail.
					// After the bytes are there, the next call is chmod.
					info, err := e.Info()
					if err != nil || info.Size() == 0 {
						continue
					}
					_ = fileflag.Set(filepath.Join(dstDir, e.Name()), true)
				}
			}
		}
	}()
	// The flag can land after the assertion, and an immutable file makes
	// the temp dir's own cleanup fail. Stop the race, then clear it.
	t.Cleanup(func() {
		close(stop)
		<-done
		ents, _ := os.ReadDir(dstDir)
		for _, e := range ents {
			_ = fileflag.Set(filepath.Join(dstDir, e.Name()), false)
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		last = writeResolvConf(Config{HostResolvConf: src, ResolvConf: filepath.Join(dstDir, "resolv.conf")})
		ents, _ := os.ReadDir(dstDir)
		for _, e := range ents {
			p := filepath.Join(dstDir, e.Name())
			_ = fileflag.Set(p, false)
			if e.Name() != "resolv.conf" {
				_ = os.Remove(p)
			}
		}
		if last != nil && strings.Contains(last.Error(), "chmod") {
			return
		}
	}
	t.Fatalf("chmod was not refused, last error %v", last)
}

func TestApplyStepGuardUsesExecWhenRunIsUnset(t *testing.T) {
	cfg := guardConfig()
	// nil run is the real exec. nsenter is not on this machine, so the
	// first command fails before any sysctl or iptables runs.
	cfg.run = nil
	if err := ApplyStepGuard(context.Background(), cfg); err == nil {
		t.Fatal("a guard with no nsenter succeeded")
	}
}

func TestIPv4NonLoopbackSkipsAShortAddress(t *testing.T) {
	got := ipv4NonLoopback([]net.Addr{
		&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.IP{}, Mask: net.CIDRMask(32, 32)},
	})
	if len(got) != 0 {
		t.Fatalf("addresses %v", got)
	}
}
