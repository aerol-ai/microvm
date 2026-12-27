//go:build linux

package wasm

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// countingSocket listens at path and counts the connections made to it.
type countingSocket struct {
	path string
	n    atomic.Int32
}

func newCountingSocket(t *testing.T, path string) *countingSocket {
	t.Helper()
	ln := listenAt(t, path)
	c := &countingSocket{path: path}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.n.Add(1)
			_ = conn.Close()
		}
	}()
	return c
}

// connectionsBefore is how many connections reached the socket before
// this call: it connects once more and waits for that one, which the
// socket's queue hands out after any earlier one.
func (c *countingSocket) connectionsBefore(t *testing.T) int {
	t.Helper()
	conn, err := net.Dial("unix", c.path)
	if err != nil {
		t.Fatalf("connect to %s: %v", c.path, err)
	}
	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for c.n.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return int(c.n.Load()) - 1
}

// TestBootAdoptionConnectsOnlyToTheDriversOwnSockets: boot adoption with
// real processes, real command lines and the real worker.FindWorkers. The
// workers on the driver's own sockets (a sandbox's, a resident host's, a
// warm slot's) are still proved and taken back. Each other process names a
// socket the driver would not connect to: a link to a socket elsewhere at
// a sandbox socket's name, a socket outside the run dir, a warm slot path
// with a link in the middle, and the socket of a worker from before
// .sockets in a sandbox's /work. None of those sockets sees a connection,
// and each process is stopped as Claimed, its end the node's gap.
func TestBootAdoptionConnectsOnlyToTheDriversOwnSockets(t *testing.T) {
	dir := dialTestDir(t)
	runDir := filepath.Join(dir, "run")
	d := New(Config{RunDir: runDir, ModulesDir: dir, ResidentHostEnabled: true, DefaultMemoryMB: 128}, slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)))
	per, res := &keyedAdopter{}, &keyedAdopter{}
	d.SetWorkerSupervisor(per)
	d.SetResidentHostSupervisor(res)
	d.SetWorkerClientFactory(func(string) WorkerClient { return &socketClient{loaded: map[string]bool{"": true}} })

	bucket := residentBucketID("owner", "dig", 128)
	slot := wasmpool.NewSlotID()
	own := map[string]string{
		d.workerSocketPath("sb-a"):                               worker.WorkerFlag,
		d.residentSocketPath(bucket, 0):                          worker.ResidentHostFlag,
		filepath.Join(runDir, "pool", "ab", slot, "worker.sock"): worker.WorkerFlag,
	}
	for sock := range own {
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Sockets a command line may name that boot adoption must not touch.
	elsewhere := filepath.Join(dir, "elsewhere")
	target := newCountingSocket(t, filepath.Join(elsewhere, "t.sock"))
	linked := d.workerSocketPath("sb-b")
	if err := os.Symlink(target.path, linked); err != nil {
		t.Fatal(err)
	}
	inLinkedFolder := newCountingSocket(t, filepath.Join(elsewhere, "p", slot, "worker.sock"))
	if err := os.Symlink(filepath.Join(elsewhere, "p"), filepath.Join(runDir, "pool", "cd")); err != nil {
		t.Fatal(err)
	}
	legacy := newCountingSocket(t, d.legacyWorkerSocketPath("sb-c"))
	refused := map[string]*countingSocket{
		linked:      target,
		target.path: target,
		filepath.Join(runDir, "pool", "cd", slot, "worker.sock"): inLinkedFolder,
		legacy.path: legacy,
	}

	start := func(flag, sock string, listen bool) int {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAdoptStandInChild$", "--", flag, sock)
		env := adoptStandInEnv + "="
		if listen {
			env += sock
		}
		cmd.Env = append(os.Environ(), env)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = cmd.Wait()
		})
		if line, err := bufio.NewReader(stdout).ReadString('\n'); strings.TrimSpace(line) != "ready" {
			t.Fatalf("the stand-in did not start: %q, %v", line, err)
		}
		return cmd.Process.Pid
	}
	var procs []int
	proved := map[string]int{}
	for sock, flag := range own {
		pid := start(flag, sock, true)
		proved[sock] = pid
		procs = append(procs, pid)
	}
	var claimers []int
	for sock := range refused {
		pid := start(worker.WorkerFlag, sock, false)
		claimers = append(claimers, pid)
		procs = append(procs, pid)
	}

	cgRoot := filepath.Join(dir, "cg")
	if err := os.MkdirAll(filepath.Join(cgRoot, "aerolvm-wasm"), 0o755); err != nil {
		t.Fatal(err)
	}
	var list strings.Builder
	for _, pid := range procs {
		fmt.Fprintf(&list, "%d\n", pid)
	}
	if err := os.WriteFile(filepath.Join(cgRoot, "aerolvm-wasm", "cgroup.procs"), []byte(list.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	d.SetWorkerCgroup(hostproc.NewCgroup(nil, cgRoot, "aerolvm-wasm", "WASM workers"))
	var stopMu sync.Mutex
	var stopped []int
	prev := stopProcess
	stopProcess = func(p hostproc.Process) bool {
		stopMu.Lock()
		stopped = append(stopped, p.Pid())
		stopMu.Unlock()
		return true
	}
	t.Cleanup(func() { stopProcess = prev })
	marks := &gapMarks{}
	d.SetWorkerGapRecorder(marks.note)

	report := d.AdoptWorkers(context.Background())

	// The link and the outside name reach the same socket: read it once.
	for _, c := range []*countingSocket{target, inLinkedFolder, legacy} {
		if n := c.connectionsBefore(t); n != 0 {
			t.Errorf("boot adoption connected %d times to %s; want never", n, c.path)
		}
	}
	slices.Sort(stopped)
	slices.Sort(claimers)
	if !slices.Equal(stopped, claimers) {
		t.Fatalf("stopped %v (%+v); want exactly the processes naming a socket it does not connect to, %v", stopped, report, claimers)
	}
	if got := res.pids[d.residentHostKey(bucket, 0)]; report.ResidentHosts != 1 || got != proved[d.residentSocketPath(bucket, 0)] {
		t.Fatalf("resident host taken back as pid %d (%+v); want the one listening on its socket", got, report)
	}
	d.residentMu.Lock()
	held := map[string]int{}
	for sock, f := range d.pendingWorkers {
		held[sock] = f.PID
	}
	d.residentMu.Unlock()
	if report.Workers != 2 || held[d.workerSocketPath("sb-a")] != proved[d.workerSocketPath("sb-a")] ||
		held[filepath.Join(runDir, "pool", "ab", slot, "worker.sock")] != proved[filepath.Join(runDir, "pool", "ab", slot, "worker.sock")] {
		t.Fatalf("held %v (%+v); want the sandbox's worker and the warm slot's, each on its own socket", held, report)
	}
	want := slices.Repeat([]string{":killed"}, len(claimers))
	if got := marks.list(); !slices.Equal(got, want) {
		t.Fatalf("marks %v; want the node's gap for each stopped process, %v", got, want)
	}
}
