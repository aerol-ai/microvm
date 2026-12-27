//go:build linux

package wasm

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// adoptStandInEnv: TestAdoptStandInChild runs as a process whose command
// line ends like a worker's. With a socket in it, it listens there first,
// as a worker does.
const adoptStandInEnv = "AEROL_TEST_ADOPT_STAND_IN"

// TestAdoptStandInChild is the stand-in. It says "ready" and runs until
// its stdin closes.
func TestAdoptStandInChild(t *testing.T) {
	listen, ok := os.LookupEnv(adoptStandInEnv)
	if !ok {
		t.Skip("a child of TestAdoptionTakesNoWorkerByItsCommandLine")
	}
	if listen != "" {
		ln, err := net.Listen("unix", listen)
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		defer ln.Close()
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// keyedAdopter is a supervisor that, as worker.Supervisor does, holds one
// worker per key and refuses a second, and says whose process it holds.
type keyedAdopter struct {
	adoptingSupervisor
	pids map[string]int
}

func (s *keyedAdopter) Adopt(ctx context.Context, key, socket string, p hostproc.Process) bool {
	if _, held := s.pids[key]; held {
		return false
	}
	if s.pids == nil {
		s.pids = map[string]int{}
	}
	s.pids[key] = p.Pid()
	return s.adoptingSupervisor.Adopt(ctx, key, socket, p)
}

// TestAdoptionTakesNoWorkerByItsCommandLine: boot adoption with real
// processes and the real worker.FindWorkers. A process in the workers'
// group names, at the end of its command line, the socket another
// sandbox's worker or another owner's resident host listens on, and it is
// listed before that worker. Before, it was taken back on that socket: the
// resident host's real process was then refused as a second host on its
// key and stopped, and the sandbox's real worker was dropped from the
// workers held for its sandbox, left running with no one to stop it or
// mark its end. Now the one listening is taken back on its socket, and
// the other is stopped, its end the node's gap, never a mark under the
// sandbox or the owner whose socket it named.
func TestAdoptionTakesNoWorkerByItsCommandLine(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resident bool
	}{
		{name: "another owner's resident host", resident: true},
		{name: "another sandbox's worker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A short folder: a Unix socket's path has room for 107 bytes.
			dir, err := os.MkdirTemp("", "wadopt")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			runDir := filepath.Join(dir, "run")
			d := New(Config{RunDir: runDir, ModulesDir: dir, ResidentHostEnabled: true, DefaultMemoryMB: 128}, slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)))
			per, res := &keyedAdopter{}, &keyedAdopter{}
			d.SetWorkerSupervisor(per)
			d.SetResidentHostSupervisor(res)
			bucket := residentBucketID("other-owner", "dig", 128)
			sock, flag := d.workerSocketPath("sb-b"), worker.WorkerFlag
			if tc.resident {
				sock, flag = d.residentSocketPath(bucket, 0), worker.ResidentHostFlag
			}
			if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
				t.Fatal(err)
			}
			d.SetWorkerClientFactory(func(string) WorkerClient { return &socketClient{loaded: map[string]bool{"": true}} })

			start := func(listen bool) int {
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
			forger := start(false)
			listener := start(true)

			cgRoot := filepath.Join(dir, "cg")
			if err := os.MkdirAll(filepath.Join(cgRoot, "aerolvm-wasm"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cgRoot, "aerolvm-wasm", "cgroup.procs"), fmt.Appendf(nil, "%d\n%d\n", forger, listener), 0o644); err != nil {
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
			if report.Stopped != 1 || !slices.Equal(stopped, []int{forger}) {
				t.Fatalf("stopped %v (%+v); want only the process that does not listen on the socket, %d, and never the worker on it, %d", stopped, report, forger, listener)
			}
			if tc.resident {
				if got := res.pids[d.residentHostKey(bucket, 0)]; report.ResidentHosts != 1 || got != listener {
					t.Fatalf("resident host %s taken back as pid %d (%+v); want the one listening, %d", bucket, got, report, listener)
				}
			} else {
				d.residentMu.Lock()
				held := d.pendingWorkers[sock]
				d.residentMu.Unlock()
				if report.Workers != 1 || held.PID != listener {
					t.Fatalf("the worker held for sb-b is pid %d (%+v); want the one listening, %d", held.PID, report, listener)
				}
			}
			if got := marks.list(); !slices.Equal(got, []string{":killed"}) {
				t.Fatalf("marks %v; want the node's gap only, nothing under another sandbox", got)
			}
		})
	}
}
