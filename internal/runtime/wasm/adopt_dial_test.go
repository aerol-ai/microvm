package wasm

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
)

// dialTestDir is a folder with a path short enough for the Unix sockets
// under it (at most 104 bytes on macOS, 107 on Linux).
func dialTestDir(t *testing.T) string {
	t.Helper()
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "wdial")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// listenAt makes a Unix socket at path, with its folders.
func listenAt(t *testing.T, path string) net.Listener {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no Unix socket here: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// TestDialableWorkerSocket: boot adoption connects only to the sockets
// the driver names its workers' in privilege mode single, in its own
// folders under the run dir, reached with no link, and only to a socket.
// Any other name a command line can give is never connected to.
func TestDialableWorkerSocket(t *testing.T) {
	dir := dialTestDir(t)
	runDir := filepath.Join(dir, "run")
	d := New(Config{RunDir: runDir, ModulesDir: dir, ResidentHostEnabled: true, DefaultMemoryMB: 128}, slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)))
	slot := wasmpool.NewSlotID()
	elsewhere := filepath.Join(dir, "elsewhere")
	target := filepath.Join(elsewhere, "t.sock")
	listenAt(t, target)
	link := func(path, to string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, path); err != nil {
			t.Fatal(err)
		}
	}

	sandboxSocket := d.workerSocketPath("sb-a")
	listenAt(t, sandboxSocket)
	residentSocket := d.residentSocketPath(residentBucketID("", "dd", 64), 0)
	listenAt(t, residentSocket)
	slotSocket := filepath.Join(runDir, "pool", "ab", slot, "worker.sock")
	listenAt(t, slotSocket)

	// A link where a sandbox's socket goes, to a socket elsewhere.
	linkedSocket := d.workerSocketPath("sb-b")
	link(linkedSocket, target)
	// A link in the middle: a digest prefix folder that is a link to a
	// folder elsewhere holding a slot's socket.
	listenAt(t, filepath.Join(elsewhere, "p", slot, "worker.sock"))
	link(filepath.Join(runDir, "pool", "cd"), filepath.Join(elsewhere, "p"))
	// A plain file where a sandbox's socket goes.
	plainFile := d.workerSocketPath("sb-c")
	if err := os.WriteFile(plainFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The socket a worker from before .sockets listened on, in the
	// sandbox's own dir (the guest's /work).
	legacySocket := d.legacyWorkerSocketPath("sb-d")
	listenAt(t, legacySocket)
	// A resident-dir socket whose name is not a resident host's.
	strayResident := filepath.Join(runDir, "resident", "other.sock")
	listenAt(t, strayResident)

	for _, tc := range []struct {
		name   string
		socket string
		want   bool
	}{
		{name: "a sandbox's worker socket", socket: sandboxSocket, want: true},
		{name: "a resident host's socket", socket: residentSocket, want: true},
		{name: "a warm slot's socket", socket: slotSocket, want: true},
		{name: "a link to a socket elsewhere, at a sandbox socket's name", socket: linkedSocket},
		{name: "a link in the middle of a warm slot's path", socket: filepath.Join(runDir, "pool", "cd", slot, "worker.sock")},
		{name: "a plain file at a sandbox socket's name", socket: plainFile},
		{name: "nothing at a sandbox socket's name", socket: d.workerSocketPath("sb-e")},
		{name: "the socket in a sandbox's /work, before .sockets", socket: legacySocket},
		{name: "a socket outside the run dir", socket: target},
		{name: "a resident-dir socket that is not a resident host's", socket: strayResident},
		{name: "a name in .sockets that is not a sandbox id", socket: filepath.Join(runDir, socketsDirName, ".x.sock")},
		{name: "a name in .sockets with no .sock", socket: filepath.Join(runDir, socketsDirName, "sb-a")},
		{name: "a path that is not clean", socket: filepath.Join(runDir, socketsDirName) + "/../" + socketsDirName + "/sb-a.sock"},
		{name: "the run dir itself", socket: runDir},
		{name: "a relative path", socket: "sb-a.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := d.dialableWorkerSocket(tc.socket); got != tc.want {
				t.Fatalf("dialableWorkerSocket(%s) = %v, want %v", tc.socket, got, tc.want)
			}
		})
	}

	// With no run dir the driver names no socket.
	none := New(Config{ModulesDir: dir}, slog.New(slog.NewTextHandler(new(bytes.Buffer), nil)))
	if none.dialableWorkerSocket(sandboxSocket) {
		t.Fatal("a driver with no run dir may dial a socket")
	}
}

// TestSocketWithNoLinkBelow covers the walk's own edges.
func TestSocketWithNoLinkBelow(t *testing.T) {
	dir := dialTestDir(t)
	sock := filepath.Join(dir, "a", "s.sock")
	listenAt(t, sock)
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		base, socket string
		want         bool
	}{
		{name: "a socket below base", base: dir, socket: sock, want: true},
		{name: "base itself", base: dir, socket: dir},
		{name: "the parent of base", base: filepath.Join(dir, "a"), socket: dir},
		{name: "outside base", base: filepath.Join(dir, "a"), socket: filepath.Join(dir, "b", "s.sock")},
		{name: "a file on the way", base: dir, socket: filepath.Join(dir, "f", "s.sock")},
		{name: "a folder at the last name", base: dir, socket: filepath.Join(dir, "a")},
		{name: "a relative path against an absolute base", base: dir, socket: "a/s.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := socketWithNoLinkBelow(tc.base, tc.socket); got != tc.want {
				t.Fatalf("socketWithNoLinkBelow(%s, %s) = %v, want %v", tc.base, tc.socket, got, tc.want)
			}
		})
	}
}
