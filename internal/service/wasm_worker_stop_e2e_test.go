package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/wasmtestguest"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

const wasmStopChildEnv = "AEROL_SERVICE_WASM_STOP_CHILD"

// TestWasmStopChild is the worker half of
// TestStoppedWasmWorkerRecordsReachTheChain: worker.RunCLI, as sandboxd
// starts it (`sandboxd --wasm-worker <socket>`).
func TestWasmStopChild(t *testing.T) {
	sock := os.Getenv(wasmStopChildEnv)
	if sock == "" {
		t.Skip("child half of TestStoppedWasmWorkerRecordsReachTheChain")
	}
	err := worker.RunCLI([]string{sock})
	fmt.Fprintln(os.Stderr, "worker exited:", err)
	os.Exit(3)
}

// TestStoppedWasmWorkerRecordsReachTheChain (#2315), end to end: a real
// worker makes egress records while its ingest hangs, so they sit in its
// posters and their queue. Supervisor.Stop stops it; its last write puts
// them in its spill folder, and sandboxd's drain files every one in the
// chain under the sandbox. Before #2315, Stop killed the worker and they
// were lost with no mark.
func TestStoppedWasmWorkerRecordsReachTheChain(t *testing.T) {
	guest := wasmtestguest.Path(t, wasmtestguest.Stdio)
	auditDir := filepath.Join(t.TempDir(), "audit")
	folder := filepath.Join(auditDir, auditlog.WorkerSpillDirName, "sb-alpha")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	const key = "e2e-signing-key-0123456789abcdef"
	capability, err := auditlog.MintEgressCapability(key, "alpha", "inc-alpha", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	// An ingest that takes each post and never answers.
	ingest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ingest.Accept()
			if err != nil {
				return
			}
			held.Lock()
			conns = append(conns, c)
			held.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ingest.Close()
		held.Lock()
		defer held.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	port := strings.TrimPrefix(ingest.Addr().String(), "127.0.0.1:")
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// A Unix socket path must stay under 104 bytes on macOS.
	sockDir, err := os.MkdirTemp("", "wstop")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "w.sock")
	cache := t.TempDir()
	sup := worker.NewSupervisor(func(_ context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWasmStopChild$")
		cmd.Env = append(os.Environ(),
			wasmStopChildEnv+"="+socketPath,
			"SB_EGRESS_ATTRIBUTION_ENABLED=true",
			"SB_AUDIT_SPILL_DIR="+folder,
			"SB_AUDIT_INGEST_PORT="+port,
			"SB_NODE_ID=n-e2e",
			"AEROL_WASM_COMPILE_CACHE_DIR="+cache,
			// A -race child sleeps 1 s before it exits 0, past the stop's
			// 250 ms grace; this test wants the worker's own exit.
			"GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
		cmd.Stderr = os.Stderr
		return cmd, nil
	})
	// The worker drains and exits 0, so its end leaves no node mark
	// (#2335): its own records are in the spill, and a mark would count
	// the same end twice.
	sup.SetEndObserver(func(key string, end worker.WorkerEnd) {
		t.Errorf("the drained worker %s was noted as ended undrained (%s)", key, end)
	})
	t.Cleanup(func() { _ = sup.Stop("alpha") })
	if err := sup.Ensure(context.Background(), "alpha", sock); err != nil {
		t.Fatal(err)
	}
	client := worker.NewClient(sock)
	deadline := time.Now().Add(20 * time.Second)
	for client.Ping("alpha") != nil {
		if time.Now().After(deadline) {
			t.Fatal("the worker never answered")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := client.LoadModule("alpha", guest, 64); err != nil {
		t.Fatal(err)
	}
	caps := wasmengine.Capabilities{
		MemoryMB:         64,
		WASIListenPort:   wasmengine.WASIListenPortDisabled,
		AuditCapability:  capability,
		AuditIncarnation: "inc-alpha",
	}
	if err := client.Instantiate("alpha", caps); err != nil {
		t.Fatal(err)
	}
	// More dials than the worker has posters: some records wait in its
	// queue behind the hung posts.
	const dials = 20
	for range dials {
		c := caps
		c.Args = []string{"aerolstdio", "dial", backend.Addr().String()}
		if _, err := client.Exec("alpha", c, "_start"); err != nil {
			t.Fatal(err)
		}
	}
	if err := sup.Stop("alpha"); err != nil {
		t.Fatal(err)
	}
	// Before the sink starts: its loop's first drain lists the worker
	// folders at once and claims this file (#2628).
	spill := filepath.Join(folder, auditlog.SpillFileName)
	if _, err := os.Stat(spill); err != nil {
		t.Fatalf("the stopped worker wrote no spill file: %v", err)
	}

	sink, err := newFileAuditSinkFrom(auditDir, fileAuditSinkOptions{
		spillVerify: func(capability string, now time.Time) (string, string, error) {
			return auditlog.ParseAndVerifyEgressCapability(key, capability, now)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	deadline = time.Now().Add(10 * time.Second)
	for {
		for sink.drainSpill() {
		}
		if _, err := os.Stat(spill); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker's spill was not drained")
		}
		// Under spillMu, as drainSpill reads it: the sink's own loop
		// drains too.
		sink.spillMu.Lock()
		sink.workerScanAt = time.Time{}
		sink.spillMu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	filed, ids := 0, map[string]bool{}
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		switch {
		case ev.Kind == secretAuditKindEgress && ev.Destination == backend.Addr().String():
			if ev.SandboxID != "alpha" || ev.IncarnationID != "inc-alpha" || ids[ev.EventID] {
				t.Fatalf("record %s: want alpha's, once", line)
			}
			ids[ev.EventID] = true
			filed++
		case ev.Kind == secretAuditKindGap, ev.Kind == secretAuditKindEgress && ev.Dropped > 0:
			// A gap, or a sandbox's loss record. (egress_unverified also
			// has a count, of records kept without the node check.)
			t.Fatalf("a record was lost: %s", line)
		}
	}
	if filed != dials {
		t.Fatalf("%d of the %d records reached the chain:\n%s", filed, dials, raw)
	}
	if _, err := scanSecretAuditChain(sink.path); err != nil {
		t.Fatalf("the chain does not verify: %v", err)
	}
}
