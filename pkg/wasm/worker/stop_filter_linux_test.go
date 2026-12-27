//go:build linux

package worker

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

const stopFilterChildEnv = "AEROL_WASM_STOP_FILTER_CHILD"

// stopFilterRecords is how many records the child queues before its stop.
const stopFilterRecords = 300

// TestStopFilterChild is the worker half of TestStopDrainsUnderTheWorkerFilter.
// It queues records behind a hung ingest, installs its stop handler, then
// the worker's own syscall filter (workerSeccompProgram, as the drop
// does), and sends itself SIGTERM. Everything the stop does then runs
// under the filter: the refusal, the drain, the last write and its fsync,
// the exit. It drops no privileges, so it needs no root: no_new_privs is
// all an unprivileged filter needs.
func TestStopFilterChild(t *testing.T) {
	dir := os.Getenv(stopFilterChildEnv)
	if dir == "" {
		t.Skip("child half of TestStopDrainsUnderTheWorkerFilter")
	}
	fail := func(format string, args ...any) {
		fmt.Printf("child: "+format+"\n", args...)
		os.Exit(5)
	}
	_ = os.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	_ = os.Setenv("SB_AUDIT_SPILL_DIR", dir)
	_ = os.Setenv("SB_AUDIT_INGEST_PORT", os.Getenv(stopFilterChildEnv+"_PORT"))
	_ = os.Setenv("SB_NODE_ID", "n-filter")
	backend := os.Getenv(stopFilterChildEnv + "_DIAL")

	m := newNetMediator()
	installDefaultEgressObserver(m, func(string) (egressAuditBinding, bool) {
		return egressAuditBinding{capability: "cap-f", incarnationID: "inc-f"}, true
	})
	srv := &Server{}
	srv.net.Store(m)
	for i := range stopFilterRecords {
		m.egressObserver()("sb-f", "tcp", fmt.Sprintf("d%d.example:443", i))
	}
	deadline := time.Now().Add(20 * time.Second)
	for heldPosting() != workerEgressWorkers {
		if time.Now().After(deadline) {
			fail("the posters never all held a post")
		}
		time.Sleep(5 * time.Millisecond)
	}
	workerStopRefused = func(workerServer) {
		if _, err := m.DialContext(context.Background(), "sb-f", "tcp", backend); err == nil {
			fail("a dial after the stop went out")
		}
	}
	watchStopSignal(srv)

	// As applyConfinement does it, less the drop: one thread for
	// no_new_privs and the load, TSYNC for the rest.
	runtime.LockOSThread()
	prog, _, err := workerSeccompProgram()
	if err != nil {
		fail("filter: %v", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fail("no_new_privs: %v", err)
	}
	if err := hostproc.InstallSeccomp(prog); err != nil {
		fail("install: %v", err)
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		fail("status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			fmt.Println(strings.Join(strings.Fields(line), " "))
		}
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		fail("kill: %v", err)
	}
	time.Sleep(time.Minute)
	fail("the stop never exited")
}

// TestStopDrainsUnderTheWorkerFilter (#2315): the stop handler, the
// refusal, the drain and the last write need nothing the worker's filter
// refuses. A refused syscall would end the child with SIGSYS (a killed
// one) or fail its write (exit status workerStopUnwritten).
func TestStopDrainsUnderTheWorkerFilter(t *testing.T) {
	if hostproc.SeccompArch() == 0 {
		t.Skip("no worker filter for this architecture")
	}
	port := hungIngest(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var mu sync.Mutex
	accepted := 0
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted++
			mu.Unlock()
			_ = c.Close()
		}
	}()
	dir := filepath.Join(t.TempDir(), "spill")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStopFilterChild$")
	cmd.Env = noRaceExitSleep(append(os.Environ(),
		stopFilterChildEnv+"="+dir,
		stopFilterChildEnv+"_PORT="+port,
		stopFilterChildEnv+"_DIAL="+backend.Addr().String()))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child under the filter: %v (%v)\n%s", err, cmd.ProcessState, out)
	}
	if !strings.Contains(string(out), "Seccomp: 2") {
		t.Fatalf("the child ran without the filter:\n%s", out)
	}
	mu.Lock()
	if accepted != 0 {
		t.Fatalf("the backend saw %d connections after the stop", accepted)
	}
	mu.Unlock()
	var made, posted, refused int
	for _, rec := range readWorkerSpillRecords(t, dir) {
		switch {
		case rec.Kind == "egress" && rec.Result == "success" && rec.Capability == "cap-f":
			made++
			if rec.Posted {
				posted++
			}
		case rec.Kind == "egress" && rec.Reason == reasonWorkerStopping && rec.Destination == backend.Addr().String():
			refused++
		default:
			t.Fatalf("unexpected record %+v", rec)
		}
	}
	if made != stopFilterRecords || posted != workerEgressWorkers || refused != 1 {
		t.Fatalf("%d records (%d posted) and %d refusals; want %d (%d posted) and 1", made, posted, refused, stopFilterRecords, workerEgressWorkers)
	}
}
