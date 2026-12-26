package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/internal/service"
	pkgisolate "github.com/aerol-ai/microvm/pkg/isolate"
)

// jsonLog is a logger whose records a test can read back.
func jsonLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func jitlessRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if msg, _ := rec["msg"].(string); strings.HasPrefix(msg, "isolate jitless mode is on") {
			out = append(out, rec)
		}
	}
	return out
}

// TestLogJitless: one line at boot that says Workers have no WebAssembly,
// and, when the workerd is older than jitless needs, that every group will
// fail at start (#2358).
func TestLogJitless(t *testing.T) {
	prev := isolateWorkerdVersion
	t.Cleanup(func() { isolateWorkerdVersion = prev })
	for _, tc := range []struct {
		name      string
		version   string
		err       error
		level     string
		says      []string
		saysNever string
	}{
		{"new enough", "2026-12-23", nil, "INFO", []string{"no WebAssembly", "interpreter"}, "fail"},
		{"too old", "2026-07-17", nil, "ERROR", []string{"every V8 group will fail at start", pkgisolate.JitlessMinWorkerd, "SB_ISOLATE_JITLESS=false"}, ""},
		{"unreadable", "", errors.New("exec: no such file"), "WARN", []string{"no WebAssembly", "could not be read", pkgisolate.JitlessMinWorkerd}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			isolateWorkerdVersion = func(ctx context.Context, path string) (string, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("workerd --version runs with no deadline")
				}
				gotPath = path
				return tc.version, tc.err
			}
			logger, buf := jsonLog()
			logJitless(context.Background(), logger, "/opt/workerd")
			recs := jitlessRecords(t, buf)
			if len(recs) != 1 {
				t.Fatalf("%d jitless lines, want 1: %s", len(recs), buf)
			}
			rec := recs[0]
			if gotPath != "/opt/workerd" || rec["level"] != tc.level || rec["workerd_path"] != "/opt/workerd" {
				t.Fatalf("path %q, record %v; want level %s", gotPath, rec, tc.level)
			}
			msg := rec["msg"].(string)
			for _, want := range tc.says {
				if !strings.Contains(msg, want) {
					t.Errorf("line %q does not say %q", msg, want)
				}
			}
			if tc.saysNever != "" && strings.Contains(msg, tc.saysNever) {
				t.Errorf("line %q says %q", msg, tc.saysNever)
			}
			if tc.version != "" && rec["workerd_version"] != tc.version {
				t.Errorf("workerd_version = %v, want %s", rec["workerd_version"], tc.version)
			}
		})
	}
}

// TestWireIsolateLogsJitlessOnlyWhenOn: boot reads the workerd version
// only in jitless mode, so a node without it pays nothing.
func TestWireIsolateLogsJitlessOnlyWhenOn(t *testing.T) {
	prev := isolateWorkerdVersion
	t.Cleanup(func() { isolateWorkerdVersion = prev })
	for _, jitless := range []bool{false, true} {
		calls := 0
		isolateWorkerdVersion = func(context.Context, string) (string, error) {
			calls++
			return "2026-12-23", nil
		}
		st := openTestStore(t)
		svc := service.New(config.Config{EnableIsolate: true}, testLogger(), st, nil, nil, nil, nil, nil, nil)
		logger, buf := jsonLog()
		if _, err := wireIsolateRuntime(context.Background(), config.Config{
			EnableIsolate: true, IsolateWorkerdPath: "/nonexistent-workerd", IsolateRunDir: t.TempDir(),
			IsolateJitless: jitless, IsolatePoolRefillInterval: time.Hour,
		}, logger, svc, nil); err != nil {
			t.Fatalf("jitless=%v: wireIsolateRuntime: %v", jitless, err)
		}
		want := map[bool]int{false: 0, true: 1}[jitless]
		if calls != want || len(jitlessRecords(t, buf)) != want {
			t.Fatalf("jitless=%v: %d version reads, %d jitless lines; want %d of each", jitless, calls, len(jitlessRecords(t, buf)), want)
		}
	}
}

// TestIsolatePoolSpawnerKeepsJitless: a warm blank runs the engine every
// group of the node runs, jailed or not, so a tenant that claims one does
// not get a JIT under SB_ISOLATE_JITLESS.
func TestIsolatePoolSpawnerKeepsJitless(t *testing.T) {
	rec := &recordingSupervisor{}
	for _, cfg := range []isolateruntime.Config{
		{UseJail: true, JailChrootBase: "/srv/jail", JailUID: 1001, JailGID: 1001, SeccompMode: "enforce", ShimPath: "/sandboxd", Jitless: true},
		{UseJail: false, JailChrootBase: "/srv/jail", JailUID: 1001, JailGID: 1001, Jitless: true}, // a valid identity: BuildJailSpec
		{UseJail: false, JailChrootBase: "/srv/jail", JailUID: 0, JailGID: 0, Jitless: true},       // no valid identity: the run-dir-only spec
	} {
		_, _ = (&poolSpawner{supervisor: rec, boot: 1, cfg: cfg}).Spawn(context.Background())
	}
	if len(rec.specs) != 3 {
		t.Fatalf("spawns = %d, want 3", len(rec.specs))
	}
	for i, spec := range rec.specs {
		if !spec.Jitless {
			t.Errorf("spawn %d: spec %+v dropped Jitless", i, spec)
		}
	}
}
