package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/nodeops"
)

// sandboxd never starts on half a `sandboxd restore --bootstrap`: the
// marker in the state folder stops it before the store or Raft opens.
func TestRunRefusesAnUnfinishedBootstrap(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, nodeops.BootstrapMarker), []byte("2026-12-25T10:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_PAT_TOKEN", "test-token")
	t.Setenv("SB_PUBLIC_HOST", "localhost")
	t.Setenv("SB_DB_PATH", filepath.Join(state, "state.db"))
	err := Run(context.Background(), testLogger(), nil)
	if err == nil || !strings.Contains(err.Error(), "restore --bootstrap") {
		t.Fatalf("Run = %v, want the unfinished bootstrap refused", err)
	}
	if _, err := os.Stat(filepath.Join(state, "state.db")); !os.IsNotExist(err) {
		t.Errorf("the store was opened: %v", err)
	}
}
