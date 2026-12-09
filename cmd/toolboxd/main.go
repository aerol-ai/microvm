package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/loginshell"
	"github.com/aerol-ai/microvm/cmd/toolboxd/sandboxenv"
	"github.com/aerol-ai/microvm/cmd/toolboxd/sessions"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/clonegen"
	"github.com/aerol-ai/microvm/pkg/models"
)

var userCommandPID atomic.Int64

// sandboxEnv is the sandbox env a Firecracker host pushes over vsock
// (set_env), or a containerd host sends in a warm-pool adopt frame
// (applyAdoptFrame). Empty on a container created cold, whose sandbox env is
// already in os.Environ(). Every child toolboxd starts for the user takes
// its environment from childEnviron, so the pushed env reaches the held-back
// image command, exec, sessions, terminals, SSH, envd and Daytona processes
// alike.
var sandboxEnv = &sandboxenv.Store{}

// childEnviron is the environment a user-facing child starts from: toolboxd's
// own (the image env, minus the toolbox token) with the sandbox env laid on
// top. Callers append a request's own env after it, so per-request env wins.
func childEnviron() []string {
	return sandboxEnv.Environ(os.Environ())
}

var (
	hostnameFn = os.Hostname
	statFn     = os.Stat
	lookPathFn = exec.LookPath
)

type vsockServerAPI interface {
	Serve(context.Context) error
	Close() error
}

var (
	sessionsNewFn            = sessions.New
	startReaperFn            = startReaper
	startUserCommandFn       = startUserCommand
	forwardShutdownSignalsFn = forwardShutdownSignals
	serveHTTPFn              = func(srv *http.Server, ln net.Listener) error { return srv.Serve(ln) }
	netListenFn              = func(network, addr string) (net.Listener, error) { return net.Listen(network, addr) }
	newVsockServerFn         = func(port uint32, handler VsockHandler, logger *slog.Logger) (vsockServerAPI, error) {
		return newVsockServer(port, handler, logger)
	}
)

type server struct {
	logger    *slog.Logger
	sandboxID string
	authToken string
	port      int

	mu           sync.RWMutex
	allowedPorts map[int]struct{}

	parkedMode  bool
	adopted     bool
	deferredCmd []string

	// heldCmd is a Firecracker guest's container_command, started once on
	// the host's start_command (held_command.go); heldErr says why the one
	// it was booted with could not be read.
	heldMu      sync.Mutex
	heldCmd     []string
	heldErr     error
	heldStarted bool

	sessions *sessions.Manager
	daytona  *daytonaCompat
	envd     *envdCompat
	cloneGen *clonegen.Generation

	// ptys is the Daytona SDK's terminals (plan E8), made on first use by
	// daytonaPTYs().
	ptyOnce sync.Once
	ptys    *daytonaPTYs

	// execLiveness overrides the exec-stream keepalive timings; the zero value
	// means defaultExecStreamLiveness. Only tests set it.
	execLiveness execStreamLiveness

	// e2bInterp serves E2B's Code Interpreter, made on first use by
	// e2bInterpreter().
	e2bInterpOnce sync.Once
	e2bInterp     http.Handler

	// interp is the code interpreter's shared state, made on first use by
	// codeInterp().
	interpOnce sync.Once
	interp     *codeInterpState
}

// servingRequests reports whether the agent may answer anything beyond
// /health. It needs a per-sandbox token: an agent without one (a Firecracker
// guest booted from a template, a template snapshot or the warm pool, before
// the host adopts it over vsock) fails closed instead of serving exec, files
// and sessions to whoever reaches its port. A parked container also waits
// for its adoption, because the token it booted with is its slot's bootstrap
// token, not a sandbox's.
func (s *server) servingRequests() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.authToken == "" {
		return false
	}
	return !s.parkedMode || s.adopted
}

func (s *server) adoptIdentity(sandboxID, token string) {
	s.mu.Lock()
	s.sandboxID = strings.TrimSpace(sandboxID)
	s.authToken = strings.TrimSpace(token)
	s.adopted = true
	s.mu.Unlock()
}

// errAdoptedElsewhere refuses a token other than the one the agent holds. A
// template clone or warm slot is adopted by exactly one sandbox; a second
// sandbox's identity must never replace the first's.
var errAdoptedElsewhere = errors.New("adopt: this agent already holds another sandbox's identity")

// adoptOverVsock gives the agent its sandbox identity from the host's vsock
// adopt op (Firecracker). The first token sticks: re-delivering it converges
// (a retry after a lost ack), any other token is refused. A token baked in at
// boot (a cold-booted guest's SB_TOOLBOX_TOKEN) counts as the first. Nothing
// here returns or logs the token.
func (s *server) adoptOverVsock(sandboxID, token string) (changed bool, err error) {
	sandboxID = strings.TrimSpace(sandboxID)
	token = strings.TrimSpace(token)
	if token == "" {
		return false, errors.New("adopt: a token is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parkedMode {
		// A parked container is adopted over its slot's ready socket, which
		// also starts its held-back command; vsock is the VM path only.
		return false, errors.New("adopt: a parked agent is adopted over its ready socket")
	}
	switch {
	case s.authToken == "":
		s.authToken = token
		changed = true
	case subtle.ConstantTimeCompare([]byte(s.authToken), []byte(token)) != 1:
		return false, errAdoptedElsewhere
	}
	if sandboxID != "" && sandboxID != s.sandboxID {
		s.sandboxID = sandboxID
		changed = true
	}
	return changed, nil
}

// identity returns the sandbox ID and token under the lock: adoption can
// land while requests are being served.
func (s *server) identity() (sandboxID, token string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sandboxID, s.authToken
}

func (s *server) setAllowedPorts(ports []int) {
	next := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			next[p] = struct{}{}
		}
	}
	s.mu.Lock()
	s.allowedPorts = next
	s.mu.Unlock()
}

func (s *server) portAllowed(port int) bool {
	s.mu.RLock()
	_, ok := s.allowedPorts[port]
	s.mu.RUnlock()
	return ok
}

func main() {
	// --version / -v must be handled before any server setup so deploy
	// tooling (or an operator) can probe an installed binary
	// without accidentally launching it as a daemon. Note: when toolboxd
	// runs inside a sandbox container, os.Args[1:] is the user's entry-point
	// command — there's no ambiguity here because a user command starting
	// with "--version" isn't a sensible sandbox entrypoint, and treating it
	// as a flag means we exit before binding the listener.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version", "-v", "version":
			fmt.Println(version.Version)
			return
		case "--install-to":
			// A pod-mode sandbox's init container (install_self.go).
			if err := installSelf(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "toolboxd:", err)
				os.Exit(1)
			}
			return
		case rootOverlayFlag:
			// A Firecracker template VM's init, before toolboxd itself
			// starts (root_overlay.go).
			if err := runRootOverlay(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "toolboxd:", err)
				os.Exit(1)
			}
			return
		}
	}

	// Never blocks on a stuck console (logsink.go).
	// Every exit from here on goes through exitAfterLogs, or the line that
	// says why toolboxd stopped is lost in the queue.
	logger, logs := newAgentLogger(os.Stdout)
	defer logs.Flush(logExitWait) // a normal return from main

	// The init of a snapshot export helper VM, not a sandbox's agent
	// (export_helper.go).
	if exportHelperRequested(os.Getpid(), os.Getenv) {
		exitAfterLogs(logs, runExportHelper(logger))
		return
	}

	// Pod mode (pod_mode.go): parked until its worker adopts it over mTLS.
	pod, err := loadPodModeFn()
	if err != nil {
		logger.Error("toolboxd cannot start in pod mode", "error", err)
		exitAfterLogs(logs, 1)
		return
	}
	scrubPodEnv()
	// The egress gateway's proxy env, for every process toolboxd starts.
	if err := applyPodEgress(pod, os.Setenv); err != nil {
		logger.Error("toolboxd cannot start in pod mode", "error", err)
		exitAfterLogs(logs, 1)
		return
	}

	srv := &server{
		logger:       logger,
		sandboxID:    readSandboxID(),
		authToken:    strings.TrimSpace(os.Getenv("SB_TOOLBOX_TOKEN")),
		port:         envInt("SB_TOOLBOX_PORT", 2280),
		allowedPorts: map[int]struct{}{},
		parkedMode:   parkedRequested(os.Getenv, pod),
		daytona:      newDaytonaCompat(),
		envd:         newEnvdCompat(),
		cloneGen:     clonegen.New(envString("SB_CLONE_GEN_PATH", clonegen.DefaultPath), logger),
	}
	readySocket := strings.TrimSpace(os.Getenv("SB_READY_SOCKET"))
	readyNonce := strings.TrimSpace(os.Getenv("SB_READY_NONCE"))
	bootstrapToken := srv.authToken
	// Evict the token from the process env table so child processes spawned
	// for the user command and /exec endpoints don't inherit it via os.Environ().
	os.Unsetenv("SB_TOOLBOX_TOKEN")
	mainUser = takeMainUser(os.Getenv, os.Unsetenv)
	if mainUser.err != nil {
		logger.Error("the sandbox's program will not start", "error", mainUser.err)
	}
	// A confidential guest's sealed env (sealed_env.go), loaded before any
	// child can start.
	if sealedEnvErr = takeSealedEnv(os.Getenv, os.Unsetenv, sandboxEnv); sealedEnvErr != nil {
		logger.Error("the sandbox's program will not start", "error", sealedEnvErr)
	} else if sandboxEnv.Len() > 0 {
		logger.Info("sealed env loaded", "keys", sandboxEnv.Len())
	}
	scrubReadyEnv()
	// A Firecracker guest's container_command, held until the host's
	// start_command (held_command.go). Taken out of the env before any
	// child can inherit it.
	srv.heldCmd, srv.heldErr = takeHeldCommand()
	if srv.heldErr != nil {
		logger.Error("the command this VM was booted with cannot be read; start_command will fail", "error", srv.heldErr)
	}
	applyGvisorPidsLimit(logger)
	prepareLoginShells(logger, loginshell.ProfileDir)

	startReaperFn(logger)
	buildEgressCABundle(logger, systemTrustStores)

	// The parked-mode handshake goroutine reads deferredCmd, so it must be
	// assigned before the announce below starts that goroutine.
	if len(os.Args) > 1 && srv.parkedMode {
		srv.deferredCmd = append([]string{}, os.Args[1:]...)
	}

	addr := fmt.Sprintf(":%d", srv.port)
	api := withTraceLog(logger, srv.routes())
	plain := api
	if pod != nil {
		// Pod mode: the API is on the mTLS listener; this port, /health only.
		plain = podPlainHandler(api)
	}
	httpServer := &http.Server{
		Handler:           plain,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Before the bind: readiness goes out right after it (see below), and
	// a stop can come as soon as the create returns.
	forwardShutdownSignalsFn(logger, httpServer)

	ln, err := netListenFn("tcp", addr)
	if err != nil {
		logger.Error("toolboxd listen failed", "error", err)
		exitAfterLogs(logs, 1)
		return
	}

	// Snapshot identity fields before the parked handshake goroutine exists:
	// adoptIdentity mutates them under srv.mu, and the sessions.Config read
	// below would otherwise race. Park-time ID is also the correct one for
	// the recordings dir — that matches the pre-reorder behavior, where the
	// session manager was constructed before adoption could happen.
	bootSandboxID := srv.sandboxID

	// Push readiness as soon as the port is bound. Connections arriving
	// before srv.Serve are held in the kernel accept backlog and served the
	// moment Serve starts, so a bound listener satisfies the same contract
	// as /health 200: a client that connects will get a response. Everything
	// between here and Serve (session dir mkdir, user-command fork/exec) is
	// deliberately kept off the time-to-ready path.
	switch {
	case pod != nil:
		// The lease's end (pod_lease.go) leaves through exitAfterLogs too,
		// so its "ending the sandbox" line is written first.
		pod.exit = func(code int) { exitAfterLogs(logs, code) }
		if _, err := startPodAdoptFn(logger, srv, pod, api); err != nil {
			logger.Error("toolboxd cannot start in pod mode", "error", err)
			exitAfterLogs(logs, 1)
			return
		}
	case srv.parkedMode:
		go runParkedReadyHandshake(logger, srv, readySocket, bootstrapToken, readyNonce)
	default:
		announceReady(logger, srv.sandboxID, srv.authToken, readyNonce, readySocket)
	}

	sessionsMgr, err := sessionsNewFn(logger, sessions.Config{
		SandboxID:          bootSandboxID,
		RecordingDir:       envString("SB_RECORDING_DIR", "/var/lib/toolboxd/recordings"),
		RecordingRetention: envDuration("SB_RECORDING_RETENTION", 7*24*time.Hour),
		BufferBytes:        envInt("SB_SESSION_BUFFER_BYTES", 1<<20),
		StartProcess:       startSessionProcess,
		BaseEnv:            childEnviron,
	})
	if err != nil {
		logger.Warn("session manager init failed; sessions disabled", "error", err)
	} else {
		srv.sessions = sessionsMgr
		defer sessionsMgr.Close()
	}

	if len(os.Args) > 1 && !srv.parkedMode {
		// At once, or, on a confidential guest with a cloud identity,
		// once its first token is written (first_token.go).
		startProgram(logger, os.Args[1:])
	}

	// Start the vsock listener alongside HTTP. On Linux guests with a
	// virtio-vsock device this binds (CID 3, port 1024) and accepts
	// control-plane signals from the host (pre-snapshot / post-resume).
	// On any other OS, or on a Linux host without AF_VSOCK support, the
	// listener constructor returns an error — we log it at WARN and keep
	// HTTP running. Vsock is additive; its absence does not block sandbox
	// operation, only the snapshot lifecycle hooks.
	//
	// Pass srv.sessions (may be nil if the manager failed to init above)
	// so the handler's pre_snapshot can fsync session recordings; nil
	// is treated as "no sessions to flush" by the handler.
	vsockHandler := newQuiesceHandler(logger, newSessionFlusher(srv.sessions), srv.cloneGen)
	vsockHandler.env = sandboxEnv
	vsockHandler.identity = srv
	vsockHandler.command = srv
	if vs, err := newVsockServerFn(defaultVsockPort, vsockHandler, logger); err != nil {
		logger.Warn("vsock listener disabled", "error", err)
	} else {
		go func() {
			if err := vs.Serve(context.Background()); err != nil {
				logger.Warn("vsock serve exited", "error", err)
			}
		}()
		defer vs.Close()
	}

	listeningID, _ := srv.identity()
	logger.Info("toolboxd listening", "addr", addr, "sandbox_id", listeningID, "version", version.Version)
	if err := serveHTTPFn(httpServer, ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("toolboxd failed", "error", err)
		exitAfterLogs(logs, 1)
	}
}

// sessionFlusherAdapter narrows *sessions.Manager down to the
// sessionFlusher interface the vsock quiesce handler expects. Nil
// manager → nil adapter (and the handler treats nil as "no sessions
// to flush"). Putting the adapter in main.go keeps the toolboxd
// cross-platform vsock.go file free of any sessions-package import,
// which matters because vsock.go is built on darwin too.
type sessionFlusherAdapter struct {
	mgr *sessions.Manager
}

func newSessionFlusher(mgr *sessions.Manager) sessionFlusher {
	if mgr == nil {
		return nil
	}
	return &sessionFlusherAdapter{mgr: mgr}
}

func (a *sessionFlusherAdapter) ListIDs() []string {
	ms := a.mgr.List()
	ids := make([]string, 0, len(ms))
	for _, s := range ms {
		ids = append(ids, s.ID)
	}
	return ids
}

func (a *sessionFlusherAdapter) FlushRecording(id string) error {
	return a.mgr.FlushRecording(id)
}

func startUserCommand(logger *slog.Logger, args []string) {
	startMainProgram(logger, args, childEnviron(), sandboxEnv.Len() > 0)
}

// startMainProgram starts args as the sandbox's main program with env.
// resolveOnChildPath looks a bare program name up on env's PATH rather
// than toolboxd's own.
func startMainProgram(logger *slog.Logger, args, env []string, resolveOnChildPath bool) {
	cmd := exec.Command(args[0], args[1:]...)
	if resolveOnChildPath && !strings.Contains(args[0], "/") {
		// exec.Command looked a bare name up on toolboxd's own PATH. On a
		// container created cold that is the sandbox env's PATH, which is
		// where the engine resolves an entrypoint too. A warm-pool
		// container got its env in the adopt frame, after toolboxd
		// started, so look the name up on the PATH the child gets, or a
		// create that sets PATH could run another binary (or none) warm
		// than it runs cold. A VM's held command is the same: its env
		// came over vsock, and toolboxd has no PATH (held_command.go).
		if path, code, _ := resolveArgvProgram(args[0], argvSearchPath(env, nil), ""); code == 0 {
			cmd.Path, cmd.Err = path, nil
		} else {
			cmd.Err = &exec.Error{Name: args[0], Err: exec.ErrNotFound}
		}
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := mainUser.apply(cmd.SysProcAttr); err != nil {
		cmd.Err = err // Start returns it: the program never runs as another user
	}
	if sealedEnvErr != nil {
		cmd.Err = sealedEnvErr // nor without the env its create sealed for it
	}
	// Held from fork until the pid is recorded: the reaper waits on it, so a
	// command that exits at once is still known as the main program.
	if !mainProgram.lockForStart() {
		logger.Info("user command not started: toolboxd is stopping", "args", len(args))
		return
	}
	if err := cmd.Start(); err != nil {
		mainProgram.failedToStart()
		logger.Error("failed to start user command", "args", len(args), "error", err)
		return
	}
	userCommandPID.Store(int64(cmd.Process.Pid))
	mainProgram.started(cmd.Process.Pid)
	if err := cmd.Process.Release(); err != nil {
		logger.Warn("failed to release user command handle", "error", err)
	}
	logger.Info("user command started", "pid", cmd.Process.Pid, "args", len(args))
}

// forwardShutdownSignals catches SIGTERM/SIGINT (sent by `docker stop` to PID 1)
// and propagates them to the user command's process group, then shuts the
// HTTP server down. Without this, the user command gets SIGKILLed after the
// docker stop grace period with no chance to clean up.
//
// It registers for the signals before it returns and waits on its own
// goroutine. main calls it before it binds the port, so the handler is set
// before readiness is pushed. The create returns on that push, and a stop
// can come at once; with no handler, SIGTERM would end toolboxd with
// nothing forwarded and no HTTP shutdown. A stop that lands before the user
// command starts is not lost: the command is then not started
// (markStopping).
func forwardShutdownSignals(logger *slog.Logger, srv *http.Server) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigs
		pid := mainProgram.markStopping()
		logger.Info("toolboxd received shutdown signal", "signal", sig.String())

		if pid > 0 {
			// Negative PID targets the process group, so children of the user
			// command also receive the signal.
			if err := syscall.Kill(-pid, sig.(syscall.Signal)); err != nil {
				logger.Warn("failed to forward signal to user command", "error", err)
			}
		}

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Warn("http shutdown error", "error", err)
		}
	}()
}

func startReaper(logger *slog.Logger) {
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, syscall.SIGCHLD)
	go func() {
		for range sigs {
			for {
				// Through execChildren, never a bare wait4(-1): an exec
				// child's status must reach its waiter (see child_table.go).
				pid, status, tracked, ok := execChildren.reap(-1)
				if !ok {
					break
				}
				switch {
				case tracked:
					logger.Debug("reaped exec child", "pid", pid)
				case mainProgram.noteExit(pid, status):
					// The main program's end is on /health from here on
					// (main_program.go).
					userCommandPID.CompareAndSwap(int64(pid), 0)
					if status.Signaled() {
						logger.Info("user command killed", "pid", pid, "signal", status.Signal())
					} else {
						logger.Info("user command exited", "pid", pid, "code", status.ExitStatus())
					}
				default:
					logger.Debug("reaped orphan", "pid", pid)
				}
			}
		}
	}()
}

func (s *server) routes() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = s.stripSandboxPrefix(r)

		// Before adoption only /health answers: the host's readiness poll
		// for a container, and nothing that runs a command or reads a file.
		// Everything else, including the routes that are open after
		// adoption (/, /version, /clone-generation, /proxy/), waits.
		if !s.servingRequests() && r.URL.Path != "/health" {
			writeError(w, http.StatusServiceUnavailable, "sandbox not adopted")
			return
		}
		// A sealed confidential guest serves only what the sandbox needs to
		// be reached and to get its token (confidential.go).
		if toolboxProfile == profileSealed && !sealedRoute(r) {
			writeError(w, http.StatusForbidden, errSealed)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			sandboxID, _ := s.identity()
			writeJSON(w, http.StatusOK, map[string]any{
				"sandbox_id": sandboxID,
				"version":    version.Version,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/health":
			writeJSON(w, http.StatusOK, map[string]any{
				"status":  "ok",
				"version": version.Version,
				// Readers still soaking up background jobs' exec output,
				// and whether new jobs lose their output (B2, ER3).
				"exec_drainers":        execDrainers.Load(),
				"exec_drainers_at_cap": execDrainersAtCap(),
				// The main program's state, exit code or signal and times
				// (L5): sandboxd reads it for destroyAfterExitFor.
				"main_program": mainProgram.snapshot(),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			writeJSON(w, http.StatusOK, map[string]any{"version": version.Version, "features": featureList()})
		case r.Method == http.MethodGet && r.URL.Path == "/clone-generation":
			// Unauthenticated like /health: the token is a non-sensitive
			// change-detector for snapshot clones, and external access is
			// gated by the auth'd v1 toolbox proxy. In-guest readers can use
			// this or the well-known file written by cloneGeneration.
			token, resumedAt := s.cloneGen.Current()
			writeJSON(w, http.StatusOK, map[string]any{"generation": token, "resumed_at": resumedAt})
		case strings.HasPrefix(r.URL.Path, "/proxy/"):
			s.handleProxy(w, r)
		case strings.HasPrefix(r.URL.Path, "/envd/"):
			if !s.requireAuth(w, r) {
				return
			}
			if !s.handleEnvdRoute(w, r) {
				markRouteMissing(w)
				writeEnvdError(w, http.StatusNotFound, "not found")
			}
		case r.Method == http.MethodPost && r.URL.Path == "/process/execute":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleExec(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/process/code-run":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaCodeRun(w, r)
		case strings.HasPrefix(r.URL.Path, "/process/interpreter/"):
			// Daytona's codeInterpreter (and the AerolVM SDKs' interpreter):
			// stateful contexts, one interpreter process each, started on
			// first use (plans/code-interpreter.md).
			if !s.requireAuth(w, r) {
				return
			}
			s.daytonaInterpreter().ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/process/session"):
			if !s.requireAuth(w, r) {
				return
			}
			if !s.handleDaytonaProcessRoute(w, r) {
				writeRouteNotFound(w)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/files/upload":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleUpload(w, r)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/files/download":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDownload(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/files":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaListFiles(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/files/info":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaFileInfo(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/files/move":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaMoveFile(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/files/copy":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleCopyFile(w, r)
		case r.Method == http.MethodDelete && r.URL.Path == "/files":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaDeleteFile(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/files/folder":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaCreateFolder(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/files/replace":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaReplaceInFiles(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/files/permissions":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaSetPermissions(w, r)
		case isDaytonaLSPPath(r.URL.Path):
			if !s.requireAuth(w, r) {
				return
			}
			writeError(w, http.StatusNotImplemented, errDaytonaLSPUnsupported)
		case isDaytonaPTYPath(r.URL.Path):
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaPTYRoute(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/files/search":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaSearchFiles(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/files/find":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleDaytonaFindInFiles(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/files/watch":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleFileWatch(w, r)
		case strings.HasPrefix(r.URL.Path, "/git/"):
			if !s.requireAuth(w, r) {
				return
			}
			if !s.handleDaytonaGitRoute(w, r) {
				writeRouteNotFound(w)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/admin/allowed-ports":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleSetAllowedPorts(w, r)
		case r.Method == http.MethodPut && r.URL.Path == "/admin/identity/token":
			if !s.requireAuth(w, r) {
				return
			}
			if confidentialGuest() {
				// Never in the clear: sealed to a key this agent made.
				writeError(w, http.StatusForbidden, errPlaintextToken)
				return
			}
			s.handleIdentityToken(w, r)
		case r.Method == http.MethodPost && r.URL.Path == attestPath:
			if !s.requireAuth(w, r) {
				return
			}
			s.handleAttest(w, r)
		case r.Method == http.MethodPost && r.URL.Path == sealedTokenPath:
			if !s.requireAuth(w, r) {
				return
			}
			s.handleSealedToken(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/process/exec/stream":
			if !s.requireAuth(w, r) {
				return
			}
			s.handleExecStream(w, r)
		case strings.HasPrefix(r.URL.Path, "/sessions"):
			if !s.requireAuth(w, r) {
				return
			}
			if !s.handleSessionsRoute(w, r) {
				writeRouteNotFound(w)
			}
		case strings.HasPrefix(r.URL.Path, e2bInterpPrefix+"/"):
			if !s.requireAuth(w, r) {
				return
			}
			s.e2bInterpreter().ServeHTTP(w, r)
		default:
			writeRouteNotFound(w)
		}
	})
}

// routeMissingHeader marks a 404 that means "toolboxd has no such route", as
// opposed to a route that answered 404 for a missing file or session. The
// facade route inventory test (plan X2) uses it to prove every path a facade
// forwards really exists here.
const routeMissingHeader = "X-Toolbox-Route"

func markRouteMissing(w http.ResponseWriter) {
	w.Header().Set(routeMissingHeader, "none")
}

func writeRouteNotFound(w http.ResponseWriter) {
	markRouteMissing(w)
	writeError(w, http.StatusNotFound, "not found")
}

func (s *server) stripSandboxPrefix(r *http.Request) *http.Request {
	sandboxID, _ := s.identity()
	r.URL.Path = normalizeSandboxPath(r.URL.Path, sandboxID)
	return r
}

func readSandboxID() string {
	if id := strings.TrimSpace(os.Getenv("SB_SANDBOX_ID")); id != "" {
		return id
	}
	hostname, err := hostnameFn()
	if err != nil {
		return ""
	}
	return normalizeSandboxID(hostname)
}

func normalizeSandboxID(hostname string) string {
	return strings.TrimSpace(hostname)
}

func normalizeSandboxPath(path, sandboxID string) string {
	if path == "" {
		return "/"
	}
	if path == envdPrefix || strings.HasPrefix(path, envdPrefix+"/") {
		return path
	}

	if sandboxID != "" {
		prefix := "/" + sandboxID
		if path == prefix || path == prefix+"/" {
			return "/"
		}
		if strings.HasPrefix(path, prefix+"/") {
			trimmed := strings.TrimPrefix(path, prefix)
			if trimmed == "" {
				return "/"
			}
			return trimmed
		}
	}

	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" {
		return "/"
	}

	first, rest, found := strings.Cut(trimmed, "/")
	if !found {
		if isKnownToolboxPath("/" + first) {
			return "/" + first
		}
		return "/"
	}

	if first == "" {
		return path
	}

	candidate := "/" + rest
	if isKnownToolboxPath(candidate) {
		return candidate
	}

	return path
}

func isKnownToolboxPath(path string) bool {
	switch {
	case path == "/":
		return true
	case path == "/health":
		return true
	case path == "/version":
		return true
	case path == "/clone-generation":
		return true
	case strings.HasPrefix(path, "/process/"):
		return true
	case path == "/files":
		return true
	case strings.HasPrefix(path, "/files/"):
		return true
	case strings.HasPrefix(path, "/git/"):
		return true
	case strings.HasPrefix(path, "/proxy/"):
		return true
	case strings.HasPrefix(path, "/envd/"):
		return true
	case path == "/sessions" || strings.HasPrefix(path, "/sessions/"):
		return true
	case strings.HasPrefix(path, e2bInterpPrefix+"/"):
		return true
	default:
		return false
	}
}

// requireAuth admits a request that carries this sandbox's token. An agent
// with no token admits nothing: the routes() gate already answers 503 before
// adoption, and this check fails closed on its own so no route can reach a
// handler unauthenticated however it is wired.
func (s *server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	_, token := s.identity()
	const prefix = "Bearer "
	authorization := r.Header.Get("Authorization")
	if token == "" || !strings.HasPrefix(authorization, prefix) ||
		subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(authorization, prefix)), []byte(token)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	return true
}

func (s *server) handleExec(w http.ResponseWriter, r *http.Request) {
	var req models.ExecRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if msg := validateArgvRequest(strings.TrimSpace(req.Command) != "", req.Argv); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if req.MaxStdoutBytes < 0 || req.MaxStderrBytes < 0 {
		writeError(w, http.StatusBadRequest, "max_stdout_bytes and max_stderr_bytes must be 0 (no cap) or more")
		return
	}

	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	start := time.Now()
	env := append(append(childEnviron(), envMapToSlice(req.Env)...), loginshell.EnvFor(req.Env)...)
	shell, shellErr := detectShell()
	var cmd *exec.Cmd
	direct := false
	switch {
	case len(req.Argv) == 0:
		if shellErr != nil {
			writeError(w, http.StatusInternalServerError, shellErr.Error())
			return
		}
		// A login shell, so profile setup applies; the image's PATH, which
		// /etc/profile resets, goes back in front before the command runs.
		cmd = exec.CommandContext(ctx, shell, "-lc", loginshell.Prefix(req.Command))
	case shellErr == nil:
		// The same login shell and PATH, with the arguments passed through
		// "$@" unparsed (E2).
		args := shellArgv(shell, true, req.Argv)
		cmd = exec.CommandContext(ctx, args[0], args[1:]...)
	default:
		path, code, stderr := resolveArgvProgram(req.Argv[0], argvSearchPath(env, req.Env), req.WorkDir)
		if code != 0 {
			writeJSON(w, http.StatusOK, models.ExecResult{Stderr: stderr, ExitCode: code, DurationMS: time.Since(start).Milliseconds()})
			return
		}
		cmd = exec.CommandContext(ctx, path, req.Argv[1:]...)
		cmd.Args[0] = req.Argv[0]
		direct = true
	}
	cmd.Env = env
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}

	// Own process group, so a timeout kills the background jobs the command
	// started, not just the shell (B2).
	prepareProcessGroup(cmd)

	out, err := runBufferedExecLimited(s.logger, cmd, execOutputLimits{stdout: req.MaxStdoutBytes, stderr: req.MaxStderrBytes})
	if err != nil {
		if direct {
			if code, stderr, ok := argvStartFailure(req.Argv[0], req.WorkDir, err); ok {
				writeJSON(w, http.StatusOK, models.ExecResult{Stderr: stderr, ExitCode: code, DurationMS: time.Since(start).Milliseconds()})
				return
			}
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	waitErr := out.waitErr

	result := models.ExecResult{
		Stdout:     out.stdout,
		Stderr:     out.stderr,
		DurationMS: time.Since(start).Milliseconds(),
		// Only the exec's own deadline counts; a caller that hung up is
		// not a timeout.
		TimedOut:        errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil,
		StdoutTruncated: out.stdoutTruncated,
		StderrTruncated: out.stderrTruncated,
	}

	result.ExitCode, _ = interpretWaitResult(waitErr)
	result.Signal = waitSignal(waitErr)
	result.Stderr = withWaitError(result.Stderr, waitErr)

	writeJSON(w, http.StatusOK, result)
}

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	targetPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if targetPath == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}

	// Stream from the file rather than reading it whole: a client that only
	// wants the head of a multi-GB file (the agent read_file tool reads one
	// window) must not make toolboxd allocate the entire file in the guest.
	// openFile: a named pipe is refused, never waited on.
	f, info, err := openFile(targetPath, os.O_RDONLY, 0)
	if err != nil {
		var kindErr *fileKindError
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, os.ErrNotExist):
			status = http.StatusNotFound
		case errors.As(err, &kindErr):
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	defer f.Close()
	if info.IsDir() {
		// Same status and text os.ReadFile produced for a directory.
		writeError(w, http.StatusInternalServerError, "read "+targetPath+": is a directory")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(targetPath)))
	if info.Mode().IsRegular() && info.Size() > 0 {
		// Range (206, 416 for a range past the end), HEAD, Last-Modified
		// and If-Modified-Since, from the standard library (plan F4).
		// ServeContent keeps the Content-Type set above.
		http.ServeContent(w, r, filepath.Base(targetPath), info.ModTime(), f)
		return
	}
	// A device, or a file whose size the kernel reports as 0 while it has
	// content (/proc): its length is unknown, so it streams to the end with
	// no Content-Length and no Range.
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, f)
	}
}

func (s *server) handleSetAllowedPorts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ports []int `json:"ports"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.setAllowedPorts(body.Ports)
	s.logger.Info("allowed ports updated", "ports", body.Ports)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "ports": body.Ports})
}

func (s *server) handleProxy(w http.ResponseWriter, r *http.Request) {
	segments := strings.Split(strings.TrimPrefix(r.URL.Path, "/proxy/"), "/")
	if len(segments) == 0 || strings.TrimSpace(segments[0]) == "" {
		writeError(w, http.StatusBadRequest, "port is required")
		return
	}

	port, err := strconv.Atoi(segments[0])
	if err != nil || port <= 0 || port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid port")
		return
	}

	if !s.portAllowed(port) {
		writeError(w, http.StatusForbidden, "port not exposed")
		return
	}

	host := "127.0.0.1"
	if toolboxProfile == profileSealed {
		// Never loopback in a sealed guest (confidential.go).
		if host, err = sealedProxyHost(); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
	}
	target, err := url.Parse("http://" + net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	rest := "/"
	if len(segments) > 1 {
		rest = "/" + strings.Join(segments[1:], "/")
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.URL.Path = rest
		req.Host = target.Host
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		writeError(w, http.StatusBadGateway, err.Error())
	}
	proxy.ServeHTTP(w, r)
}

// prepareLoginShells keeps the image's PATH in every login shell toolboxd
// starts (cmd/toolboxd/loginshell): it records the PATH for children, and
// installs the profile hook that terminals rely on. An image whose
// profile.d toolboxd can't write (non-root, read-only root) still gets the
// PATH in commands; only its interactive terminals keep the profile's.
func prepareLoginShells(logger *slog.Logger, profileDir string) {
	loginshell.Record()
	if _, err := loginshell.InstallProfileHook(profileDir); err != nil {
		logger.Info("login shell PATH hook not installed; terminals keep /etc/profile's PATH", "error", err)
	}
}

func detectShell() (string, error) {
	if _, err := statFn("/bin/sh"); err == nil {
		return "/bin/sh", nil
	}
	path, err := lookPathFn("sh")
	if err == nil {
		return path, nil
	}
	return "", sessions.ErrNoShell
}

func envMapToSlice(values map[string]string) []string {
	if len(values) == 0 {
		return nil
	}

	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

// writeMultipartFile is the plain upload: create or truncate path and copy
// file into it.
func writeMultipartFile(path string, file io.Reader) error {
	tmp, _, err := openFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	defer tmp.Close()
	_, err = io.Copy(tmp, file)
	return err
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func envInt64(key string, fallback int64) int64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func envString(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, models.ErrorResponse{Error: message})
}
