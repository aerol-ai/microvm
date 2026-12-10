//go:build linux

package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A root sandboxd runs the describe as the jailer's user and group with no
// other group, and that user can read the staged copy of a state file in a
// folder only root can open. Only root can drop to another user, so this
// runs where the tests run as root (a privileged container); elsewhere
// TestDescribeThatCannotDropItsUserDoesNotRun covers the refusal.
func TestDescribeRunsAsTheJailerUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const nobody = "65534"
	// The binary must be reachable by the jailer user; the state is not.
	binDir := t.TempDir()
	for _, dir := range []string{filepath.Dir(binDir), binDir} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(binDir, "firecracker")
	script := "#!/bin/sh\n" +
		"[ \"$(/usr/bin/id -u)\" = " + nobody + " ] || { echo \"uid $(/usr/bin/id -u)\" >&2; exit 5; }\n" +
		"[ \"$(/usr/bin/id -g)\" = " + nobody + " ] || { echo \"gid $(/usr/bin/id -g)\" >&2; exit 6; }\n" +
		"[ \"$(/usr/bin/id -G)\" = " + nobody + " ] || { echo \"groups $(/usr/bin/id -G)\" >&2; exit 7; }\n" +
		"read -r line < \"$2\" || { echo \"cannot read $2\" >&2; exit 8; }\n" +
		"echo \"$line\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("v9.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(Config{FirecrackerBinary: bin, UseJailer: true, JailerUID: 65534, JailerGID: 65534}, nil)
	got, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
	if err != nil || got != "v9.0.0" {
		t.Fatalf("describe as the jailer user = %q, %v; want v9.0.0", got, err)
	}
}
