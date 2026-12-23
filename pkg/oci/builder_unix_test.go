//go:build unix

package oci

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestInjectFiles_ReplaceExistingFIFO: a FIFO at /etc/resolv.conf is
// replaced by the new file. Opening it for writing would block until a
// reader came, which in a build never happens, so the create or template
// build would hang. The test fails after a few seconds instead of hanging.
func TestInjectFiles_ReplaceExistingFIFO(t *testing.T) {
	const body = "nameserver 10.0.0.2\n"
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := syscall.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(etc, "resolv.conf")
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- injectFiles(root, []InjectFile{
			{Content: []byte(body), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("injectFiles: %v", err)
		}
	case <-time.After(5 * time.Second):
		// The blocked open stays behind; the test binary exits anyway.
		t.Fatal("injectFiles blocked on the FIFO at /etc/resolv.conf")
	}
	assertInjectedResolvConf(t, path, body)
}
