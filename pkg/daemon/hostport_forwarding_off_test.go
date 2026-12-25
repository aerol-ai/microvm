package daemon

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// SB_HOSTPORT_FORWARDING=false (a Kubernetes gateway pod, no root, #1997):
// no forwarder is ever built, so iptables is never touched, whatever the
// flag and the marker say. A marker an earlier boot left (one whose commit
// failed at the iptables prune) then rolls back with no kernel step and is
// cleared, instead of failing on every boot.
func TestHostPortForwardingOffNeverBuildsAForwarder(t *testing.T) {
	for _, flag := range []bool{true, false} {
		for _, marker := range []bool{false, true} {
			cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), IngressProxyRouting: flag, HostPortForwardingOff: true}
			if marker {
				if err := os.WriteFile(ingressRoutingMarkerPath(cfg), []byte("true\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rec := &levelRecorder{}
			if fwd := hostPortForwarderFor(context.Background(), cfg, nil, slog.New(rec)); fwd != nil {
				t.Fatalf("flag %v marker %v: forwarder %T built", flag, marker, fwd)
			}
			if w := rec.at(slog.LevelWarn); len(w) != 0 {
				t.Fatalf("flag %v marker %v: warned %v (iptables was probed)", flag, marker, w)
			}
		}
	}

	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), HostPortForwardingOff: true}
	if err := os.WriteFile(ingressRoutingMarkerPath(cfg), []byte("true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := &fakeRoutingService{}
	b := startIngressRouting(context.Background(), cfg, svc, hostPortForwarderFor(context.Background(), cfg, nil, slog.New(&levelRecorder{})), slog.New(&levelRecorder{}))
	if b.engaged() || strings.Join(svc.calls, ",") != "rollback" {
		t.Fatalf("calls = %v engaged = %v, want one rollback", svc.calls, b.engaged())
	}
	if readBypassMarker(ingressRoutingMarkerPath(cfg)) {
		t.Fatal("the marker stayed after a rollback with no kernel step")
	}
}
