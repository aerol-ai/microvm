//go:build linux

package worker

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// findWorkersChildEnv: TestFindWorkersChild runs as a stand-in process
// whose command line ends like a worker's. With a socket in it, it
// listens there first, as a worker does.
const findWorkersChildEnv = "AEROL_TEST_FIND_WORKERS_CHILD"

// TestFindWorkersChild is the stand-in. It says "ready" and runs until its
// stdin closes.
func TestFindWorkersChild(t *testing.T) {
	mode, ok := os.LookupEnv(findWorkersChildEnv)
	if !ok {
		t.Skip("a child of TestFindWorkersTakesNoSocketOnItsCommandLineAlone")
	}
	if mode != "" {
		ln, err := net.Listen("unix", mode)
		if err != nil {
			fmt.Println("listen:", err)
			os.Exit(1)
		}
		defer ln.Close()
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestFindWorkersTakesNoSocketOnItsCommandLineAlone: real processes, real
// command lines, the real check. A worker listens on its socket; two
// other processes name that socket at the end of their command lines,
// one as a per-sandbox worker and one as a resident host, as a process
// that rewrote its own command line could. Only the one listening gets
// the socket. The others are found with it Claimed, so boot adoption
// takes nothing of the worker's to them.
func TestFindWorkersTakesNoSocketOnItsCommandLineAlone(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "sb-a.sock")
	start := func(listen bool, flag string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestFindWorkersChild$", "--", flag, sock)
		env := findWorkersChildEnv + "="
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
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if strings.TrimSpace(line) != "ready" {
			t.Fatalf("the stand-in did not start: %q, %v", line, err)
		}
		return cmd
	}
	worker := start(true, WorkerFlag)
	asWorker := start(false, WorkerFlag)
	asResident := start(false, ResidentHostFlag)

	if got, err := listenerPID(sock); err != nil || got != worker.Process.Pid {
		t.Fatalf("listenerPID = %d, %v; want the worker, %d", got, err, worker.Process.Pid)
	}
	if _, err := listenerPID(filepath.Join(dir, "none.sock")); err == nil {
		t.Fatal("listenerPID read a listener off a socket that is not there")
	}

	root := t.TempDir()
	cg := filepath.Join(root, "aerolvm-wasm")
	if err := os.Mkdir(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	procs := fmt.Sprintf("%d\n%d\n%d\n", asWorker.Process.Pid, worker.Process.Pid, asResident.Process.Pid)
	if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(procs), 0o644); err != nil {
		t.Fatal(err)
	}
	found, err := FindWorkers(hostproc.NewCgroup(nil, root, "aerolvm-wasm", "WASM workers"), func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 3 {
		t.Fatalf("found %d, want 3: %+v", len(found), found)
	}
	for _, f := range found {
		_ = f.Proc.Close()
		want := FoundWorker{PID: f.PID, Claimed: sock}
		if f.PID == worker.Process.Pid {
			want = FoundWorker{PID: f.PID, Socket: sock}
		}
		if f.Socket != want.Socket || f.Claimed != want.Claimed || f.Resident {
			t.Fatalf("pid %d: socket %q, claimed %q, resident %v; want socket %q, claimed %q", f.PID, f.Socket, f.Claimed, f.Resident, want.Socket, want.Claimed)
		}
	}
}
