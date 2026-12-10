//go:build fcbinary

package firecracker

// These tests run a real Firecracker binary (plans/firecracker-v1.18-kvm.md
// §8). They need no KVM: --version, --snapshot-version and
// --describe-snapshot only read files. They sit behind the fcbinary build
// tag so `make test` never runs them, and skip without a binary:
//
//	AEROLVM_FIRECRACKER_BINARY=/usr/local/bin/firecracker \
//	  go test -tags fcbinary -run FirecrackerBinary ./internal/runtime/firecracker/
//
// The state files in testdata/snapshot-format come from throwaway
// sandboxes of the live run (§9): v9.state from v1.15.1, v12.state from
// v1.18.0. A missing one skips its case.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// knownFormats is the format each release writes (plan §3.1 fact 1).
var knownFormats = map[string]firecracker.SnapshotFormat{
	"v1.15.1": "v9.0.0",
	"v1.18.0": "v12.0.0",
}

func realFirecrackerDriver(t *testing.T) (*Driver, *firecrackerProbe) {
	t.Helper()
	bin := os.Getenv("AEROLVM_FIRECRACKER_BINARY")
	if bin == "" {
		t.Skip("AEROLVM_FIRECRACKER_BINARY is not set")
	}
	d := New(Config{FirecrackerBinary: bin, UseJailer: true, JailerUID: 65534, JailerGID: 65534}, nil)
	p, err := d.firecrackerProbeNow(context.Background())
	if err != nil {
		t.Fatalf("probe %s: %v", bin, err)
	}
	t.Logf("%s: Firecracker %s writes %s", bin, p.version(), p.format)
	return d, p
}

func TestFirecrackerBinaryProbe(t *testing.T) {
	_, p := realFirecrackerDriver(t)
	if want, ok := knownFormats[p.version()]; ok && p.format != want {
		t.Fatalf("Firecracker %s says it writes %s, want %s", p.version(), p.format, want)
	}
	if !p.format.CanLoad(p.format) {
		t.Fatalf("the rule says %s cannot load its own format", p.format)
	}
}

// The binary reads the files of a format it can load, and refuses (or
// names a format it cannot load) for the others. v1.18.0 refuses a v9
// file outright (fact 2). A file that is not a state file is refused.
func TestFirecrackerBinaryDescribesStateFiles(t *testing.T) {
	d, p := realFirecrackerDriver(t)
	ctx := context.Background()
	for _, tc := range []struct {
		file   string
		format firecracker.SnapshotFormat
	}{
		{"v9.state", "v9.0.0"},
		{"v12.state", "v12.0.0"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join("testdata", "snapshot-format", tc.file)
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				t.Skipf("%s is not checked in yet (it comes from the live run)", path)
			}
			got, err := d.describeSnapshotFormat(ctx, path, digestOf(t, path))
			var refused *describeRefusedError
			switch {
			case p.format.CanLoad(tc.format):
				if err != nil || got != tc.format {
					t.Fatalf("describe = %q, %v; want %s", got, err, tc.format)
				}
			case p.version() == "v1.18.0" && tc.format == "v9.0.0":
				if !errors.As(err, &refused) {
					t.Fatalf("v1.18.0 on a v9 file = %q, %v; want a refusal", got, err)
				}
			default:
				if !errors.As(err, &refused) && (err != nil || p.format.CanLoad(got)) {
					t.Fatalf("describe = %q, %v; want a refusal or a format %s cannot load", got, err, p.format)
				}
			}
		})
	}

	junk := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(junk, []byte("not a snapshot state file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := d.describeSnapshotFormat(ctx, junk, digestOf(t, junk))
	var refused *describeRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("describe of a junk file = %v, want a refusal", err)
	}
	// It opened the file and refused its content. As root this ran as the
	// jailer user, on the staged copy.
	if strings.Contains(refused.line, describeOpenFailed) || !strings.Contains(refused.line, "SnapshotVersion") {
		t.Fatalf("refusal %q: want one of the file's content, not of access", refused.line)
	}
	t.Logf("junk file refused: %v", refused)
}

// A file the binary cannot open (here the jailer user cannot reach the
// staged copy) is no answer, never "cannot load": Start retries instead of
// treating the snapshot as unloadable.
func TestFirecrackerBinaryCannotOpenIsNoAnswer(t *testing.T) {
	d, _ := realFirecrackerDriver(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root, to run the describe as the jailer user")
	}
	private := t.TempDir() // 0700 root: the jailer user cannot enter it
	t.Setenv("TMPDIR", private)
	state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("not a snapshot state file"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
	if !errors.Is(err, errSnapshotFormatUnchecked) || !strings.Contains(err.Error(), describeOpenFailed) {
		t.Fatalf("describe of a file it cannot open = %v, want no answer", err)
	}
	t.Logf("cannot open: %v", err)
}
