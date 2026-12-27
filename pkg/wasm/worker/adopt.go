package worker

import (
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// FoundWorker is a process a previous sandboxd left in the workers' cgroup.
// Socket is empty when the process is not a worker (a stray) or did not
// prove the socket it names (Claimed); the caller stops it.
type FoundWorker struct {
	PID int
	// Resident is a resident-module host (--wasm-resident-host); otherwise
	// a per-sandbox worker (--wasm-worker).
	Resident bool
	// Socket is the socket the worker listens on: the one its command line
	// names, once the kernel says this process is the one listening there
	// (listensOn).
	Socket string
	// Claimed is a socket the command line names that this process was
	// not shown to listen on: another worker's, one that did not answer,
	// or one FindWorkers would not connect to (its dialable said no). A
	// process can rewrite its own command line, so the name alone proves
	// nothing, and taken back on it one worker would hold another's place.
	// The caller stops it and holds nothing that socket names to it.
	Claimed string
	Proc    hostproc.Process
}

// Host seams, replaced in tests.
var (
	openWorkerPID = func(pid int) (hostproc.Process, error) {
		p, _, err := hostproc.OpenPID(pid)
		return p, err
	}
	workerCmdline = hostproc.Cmdline
	// socketListener is the pid of the process listening on a socket
	// (listenerPID).
	socketListener = listenerPID
)

// FindWorkers lists the processes in cg and holds each by a pidfd. The
// cgroup is the proof a process is ours: only this package starts
// processes there. A worker is known by its last two arguments, the mode
// flag and its socket, which is all a restarted sandboxd needs to talk to
// it again, and the socket must be the one it listens on (Claimed). A
// process that exits while it is being listed is left out.
//
// To learn who listens on a socket, FindWorkers connects to it, as root.
// dialable says which names it may connect to: the caller's own sockets
// only, in folders only root writes, reached with no link. The command
// line is the process's, so it can name any path on the host, and a
// connect alone can start a socket-activated service. A name dialable
// refuses (or a nil dialable) is never connected to: the process is only
// Claimed.
func FindWorkers(cg *hostproc.Cgroup, dialable func(socket string) bool) ([]FoundWorker, error) {
	pids, err := cg.PIDs()
	if err != nil {
		return nil, err
	}
	out := make([]FoundWorker, 0, len(pids))
	for _, pid := range pids {
		argv, err := workerCmdline(pid)
		if err != nil {
			continue // gone
		}
		proc, err := openWorkerPID(pid)
		if err != nil {
			continue // gone, or its pid already names another process
		}
		found := FoundWorker{PID: pid, Proc: proc}
		if n := len(argv); n >= 3 && argv[n-1] != "" && (argv[n-2] == WorkerFlag || argv[n-2] == ResidentHostFlag) {
			if socket := argv[n-1]; dialable != nil && dialable(socket) && listensOn(socket, pid) {
				found.Resident, found.Socket = argv[n-2] == ResidentHostFlag, socket
			} else {
				found.Claimed = socket
			}
		}
		out = append(out, found)
	}
	return out, nil
}

// listensOn reports whether pid is the process listening on socket. A
// worker in privilege mode single binds and listens on its socket itself,
// before it drops its privileges (runWorker), and the kernel keeps the pid
// that called listen(2) with the socket, where nothing the process does
// later can change it. Split mode lists its workers from the root
// helper's records instead (pkg/daemon splitWasmWorkers), never from here.
func listensOn(socket string, pid int) bool {
	got, err := socketListener(socket)
	return err == nil && got == pid
}
