//go:build !linux

package nsbuild

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Off Linux the namespace steps refuse plainly instead of pretending.
func TestStepsNeedLinux(t *testing.T) {
	for name, err := range map[string]error{
		"create":   CreateNamed(t.TempDir(), "sb-1"),
		"loopback": LoopbackUp("/run/netns/sb-1"),
		"delete":   DeleteNamed(t.TempDir(), "sb-1"),
	} {
		if !errors.Is(err, ErrNeedsLinux) {
			t.Errorf("%s: %v, want %v", name, err, ErrNeedsLinux)
		}
	}
}

// Off Linux no file is a namespace: a missing path is missing, a file is
// stale, and a link is an error, never a file to delete.
func TestPinAtOffLinux(t *testing.T) {
	root := t.TempDir()
	if pin, err := PinAt(filepath.Join(root, "none")); pin != PinMissing || err != nil {
		t.Fatalf("missing: %v %v", pin, err)
	}
	file := filepath.Join(root, "aerol-netns-0")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if pin, err := PinAt(file); pin != PinStale || err != nil {
		t.Fatalf("plain file: %v %v", pin, err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if pin, err := PinAt(link); pin != PinMissing || err == nil {
		t.Fatalf("link: %v %v, want an error", pin, err)
	}
	if _, err := PinAt(filepath.Join(file, "child")); err == nil {
		t.Fatal("a path through a file must fail")
	}
}
