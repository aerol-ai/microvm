package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// lockedBuffer is a log sink Run's goroutines may write to at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRunWarnsLabSwitchesAtStart: Run itself logs each lab switch's LAB
// ONLY line at start, not only the helpers that write it (#2662 review,
// plant K14: Run without the call passed every test). A node with neither
// switch logs no such line. Each case stops Run at the credential cipher,
// which comes after the warnings.
func TestRunWarnsLabSwitchesAtStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "a remote gateway with no role pins",
			env: map[string]string{
				"SB_ENABLE_CLUSTER": "true", "SB_NODE_ROLE": "ingress", "SB_CLUSTER_ORCHESTRATOR": "remote",
				"SB_CLUSTER_BOOTSTRAP": "false", "SB_BOOTSTRAP_PEERS": "127.0.0.1:19999",
				"SB_CLUSTER_INSECURE_CREDENTIALS": "true", "SB_CLUSTER_INSECURE_NO_ROLE_PINS": "true",
			},
			want: "LAB ONLY: SB_CLUSTER_INSECURE_NO_ROLE_PINS=true",
		},
		{
			name: "an orchestrator on one shared ring",
			env: map[string]string{
				"SB_ENABLE_CLUSTER": "true", "SB_NODE_ROLE": "server", "SB_CLUSTER_BOOTSTRAP": "true",
				// Never bound: Run stops before any listener. Config only
				// needs a port other than the API's (which is 0 here).
				"SB_CLUSTER_LINK_LISTEN": "127.0.0.1:17443", "SB_CLUSTER_SERVE_SANDBOX_ROUTES": "false",
				// The shared ring is the lab case where a plain key gets past
				// the key checks (config's TestLoadControlRing).
				"SB_CLUSTER_INSECURE_SHARED_RING": "true", "SB_CLUSTER_INSECURE_CREDENTIALS": "true",
			},
			want: "LAB ONLY: SB_CLUSTER_INSECURE_SHARED_RING=true",
		},
		{name: "a single node", env: map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setBaseRunEnv(t)
			if tc.env["SB_CLUSTER_ORCHESTRATOR"] == "remote" {
				orch := filepath.Join(t.TempDir(), "orchestrator.json")
				if err := os.WriteFile(orch, []byte(`{"endpoints":["link.orchestrator.example:443"]}`), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", orch)
			}
			if tc.env["SB_ENABLE_CLUSTER"] == "true" {
				t.Setenv("SB_GOSSIP_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "not-base64")
			var logs lockedBuffer
			err := Run(context.Background(), slog.New(slog.NewTextHandler(&logs, nil)), nil)
			if err == nil || !strings.Contains(err.Error(), "initialize credential cipher") {
				t.Fatalf("Run = %v, want it to stop at the credential cipher, after the warnings\n%s", err, logs.String())
			}
			out := logs.String()
			if tc.want == "" {
				if strings.Contains(out, "LAB ONLY") {
					t.Fatalf("a node with no lab switch logged a LAB ONLY line:\n%s", out)
				}
				return
			}
			if strings.Count(out, tc.want) != 1 {
				t.Fatalf("Run logged %q %d times, want once:\n%s", tc.want, strings.Count(out, tc.want), out)
			}
		})
	}
}
