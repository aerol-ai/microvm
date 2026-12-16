package rootd

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
)

func TestCoverage98MoveAndReclaim(t *testing.T) {
	cfg := testConfig(t)
	base := t.TempDir()
	moves := filepath.Join(base, "moves")
	out := filepath.Join(moves, rootpolicy.MovesOut)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	// The folder opens, then its mode cannot be set.
	if err := fileflag.Set(out, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(out, false) })
	cfg.Policy.MovesDir = moves
	cfg.Moves = &MovesConfig{
		Runsc:          "/usr/local/bin/runsc",
		StateRoot:      "/run/containerd/runsc",
		MaxBundleBytes: 1,
		MaxStaged:      1,
	}
	opts := Options{Containerd: (&stubContainerd{}).handle, Peer: func(net.Conn) error { return nil },
		checkBinary: func(p string) (string, error) { return p, nil }}
	if _, err := New(cfg, opts, nil); err == nil {
		t.Fatal("moves folder cannot be chmodded")
	}

	scratch := filepath.Join(base, "scratch")
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(scratch, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(scratch, false) })
	rcfg := testConfig(t)
	rcfg.Reclaim = &ReclaimConfig{Export: rootpolicy.NFSExport{Server: "h", Export: "/e"}, ScratchDir: scratch}
	if _, err := newReclaimCalls(rcfg, &keyedLocks{}, nil); err == nil {
		t.Fatal("reclaim chmod")
	}
}
