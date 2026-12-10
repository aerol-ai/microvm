package main

// vsock.go is the portable protocol layer for the toolbox-on-guest's
// virtio-vsock listener. The Linux socket binding lives in vsock_linux.go
// (and a stub in vsock_other.go for the darwin/CI build). This file
// contains the protocol shape and connection handler so the bulk of the
// logic is testable without AF_VSOCK on the host.
//
// Why vsock at all: when a Firecracker snapshot is taken and the VMM is
// later resumed (possibly as a clone, possibly minutes later), any
// host↔guest TCP connection tears — the TCP state on both sides
// disagrees about sequence numbers, source ports, even network paths.
// virtio-vsock is snapshot-safe: the virtio device is reset on resume
// and new connections work transparently. The toolbox in the guest
// listens on (CID 3, port 1024); the host's runtime driver dials
// (CID 2, port 1024) to deliver pre-snapshot and post-resume signals.
//
// What this channel does NOT carry: the regular HTTP toolbox API. That
// stays on TCP/eth0 — it's only used during the sandbox's running
// lifetime (no snapshots in flight), so the snapshot-tear problem
// doesn't apply. Vsock is reserved for host control-plane messages: the
// snapshot-lifecycle signals and, once per boot, the sandbox env
// (set_env) and the sandbox's identity (adopt). Both ride vsock rather than
// the TCP API because only the host can open this channel (Firecracker's
// Unix socket in the VMM's run directory), and because a template snapshot
// has no other way to receive a per-sandbox value.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sandboxenv"
	"github.com/aerol-ai/microvm/pkg/clonegen"
)

// defaultVsockPort is the in-guest port the toolbox listens on. The host
// runtime driver dials this. 1024 is the lowest non-privileged port on
// Linux and matches the value baked into the agent's snapshot
// boot-args; if you change it, update both ends together.
const defaultVsockPort uint32 = 1024

// VsockOp is the small set of ops the host can issue. Closed set on
// purpose — every op the host can trigger must be acknowledged here so
// a buggy host can't put the guest agent into an undefined state.
type VsockOp string

const (
	// OpPing is a liveness probe. Used by the runtime driver's
	// post-resume readiness check (it dials, sends Ping, expects an
	// ack within a few hundred ms — that's the canonical proof the
	// guest is up and the vsock channel survived the resume).
	OpPing VsockOp = "ping"
	// OpPreSnapshot tells the guest "host is about to take a snapshot.
	// Quiesce any state that would be stale on a clone." The agent flushes
	// session-manager buffers, closes TCP sockets it owns, and acks.
	// Failure to ack within the host's deadline still allows the snapshot
	// to proceed — quiesce is best-effort, not blocking.
	OpPreSnapshot VsockOp = "pre_snapshot"
	// OpPostResume is the inverse. The agent re-stamps log lines with a
	// "resumed at <ts>" marker (useful for triaging snapshot-related
	// bugs in production) and re-arms any wall-clock-sensitive watchers.
	OpPostResume VsockOp = "post_resume"
	// OpSetEnv delivers the sandbox's create-time env to a guest that
	// could not inherit it (Firecracker: the rootfs or template snapshot
	// never saw the create request). Data is {"env":{"KEY":"value"}}; the
	// agent replaces its sandbox env with exactly that map, so a retried or
	// repeated push converges instead of appending. Unlike post_resume it
	// is not best-effort: the host fails the create when it is not acked,
	// because a sandbox silently missing its secrets is the bug this op
	// exists to close. See cmd/toolboxd/sandboxenv.
	OpSetEnv VsockOp = "set_env"
	// OpAdopt gives a token-less agent its sandbox identity. Data is
	// {"sandbox_id":"...","token":"..."}. A guest booted from a template,
	// a template snapshot or the warm pool has no toolbox token (the
	// template's disk and memory must not carry one, or every clone would
	// share it) and serves nothing but /health until this op lands. Like
	// set_env it is mandatory: the host fails the create when it is not
	// acked. The first token sticks; see server.adoptOverVsock.
	OpAdopt VsockOp = "adopt"
	// OpFreezeFS flushes the root filesystem and holds every new write to it
	// until OpThawFS, so the host can copy a running VM's disk while nothing
	// changes it (CreateSnapshot of a running sandbox). Programs keep
	// running; only their writes to / wait. Data is {"thaw_after_ms":N}: the
	// agent thaws on its own after N ms, so a host that dies mid-copy cannot
	// leave the sandbox frozen. Stop sends it too, just before pausing the
	// VM, so the saved disk holds every write made before Stop; the VM then
	// resumes frozen, and post_resume thaws it. Optional like set_env: an
	// older agent answers "unknown op", and the host refuses to snapshot a
	// sandbox whose disk it could not freeze. On a writable overlay root,
	// which cannot be frozen, the agent syncs and then refuses, and its
	// answer says it synced (errRootOverlaySynced).
	OpFreezeFS VsockOp = "freeze_fs"
	// OpThawFS releases a freeze_fs. Thawing a filesystem that is not
	// frozen succeeds, so the host can always send it.
	OpThawFS VsockOp = "thaw_fs"
	// OpRootOverlay asks whether the root is the writable overlay
	// (root_overlay.go): ok if it is, an error if it is read-only. The host
	// asks a template's VM before saving its snapshot, to know whether the
	// snapshot's sandboxes get the overlay disk as their root's write
	// layer. An older agent answers "unknown op", which means read-only.
	OpRootOverlay VsockOp = "root_overlay"
	// OpStartCommand starts the container_command a Firecracker guest was
	// booted with, which the agent holds until then so that the command
	// gets the env set_env delivers (held_command.go). No data for a guest
	// booted with it; a guest that was not (a template snapshot clone or a
	// warm-pool VM, which booted before the create) gets it as data,
	// {"argv":[...]}. The agent starts it once; a repeat is acked and does
	// nothing. An agent with no command answers with an error, as an older
	// agent answers "unknown op": the host fails the create rather than run
	// nothing.
	OpStartCommand VsockOp = "start_command"
)

// VsockMessage is the request shape. Newline-delimited JSON, one
// message per line. Tiny and human-readable — useful when diagnosing
// with `socat - VSOCK-CONNECT:2:1024` from the host.
type VsockMessage struct {
	Op   VsockOp         `json:"op"`
	Data json.RawMessage `json:"data,omitempty"`
}

// VsockResponse is the ack shape. Either Ok=true or Error is set;
// callers never get both. Kept narrow so the wire shape can grow without
// breaking older hosts (json decode ignores unknown fields).
type VsockResponse struct {
	Ok    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
}

// VsockHandler is what the toolbox-on-guest implements. Each callback
// gets a context with a deadline derived from the host's per-op timeout
// (the protocol layer enforces one read deadline per message). Returning
// an error sends VsockResponse{Error: err.Error()}; nil sends Ok.
//
// Handlers should be fast (single-digit ms): they run on the agent's
// vsock goroutine and the host blocks on the ack.
type VsockHandler interface {
	OnPing(ctx context.Context) error
	OnPreSnapshot(ctx context.Context, raw json.RawMessage) error
	OnPostResume(ctx context.Context, raw json.RawMessage) error
}

// vsockEnvHandler is the optional set_env capability. Separate from
// VsockHandler so a handler without an env store answers set_env with
// "unknown op", the same answer a pre-set_env agent gives, and the host
// fails the create rather than booting a sandbox without its env.
type vsockEnvHandler interface {
	OnSetEnv(ctx context.Context, raw json.RawMessage) error
}

// vsockAdoptHandler is the optional adopt capability, separate for the same
// reason as vsockEnvHandler: a handler without it answers "unknown op".
type vsockAdoptHandler interface {
	OnAdopt(ctx context.Context, raw json.RawMessage) error
}

// vsockFreezeHandler is the optional freeze_fs / thaw_fs capability.
type vsockFreezeHandler interface {
	OnFreezeFS(ctx context.Context, raw json.RawMessage) error
	OnThawFS(ctx context.Context) error
}

// vsockRootOverlayHandler is the optional root_overlay capability.
type vsockRootOverlayHandler interface {
	OnRootOverlay(ctx context.Context) error
}

// vsockCommandHandler is the optional start_command capability.
type vsockCommandHandler interface {
	OnStartCommand(ctx context.Context, raw json.RawMessage) error
}

// identityAdopter is the part of the server the adopt op drives.
type identityAdopter interface {
	adoptOverVsock(sandboxID, token string) (changed bool, err error)
}

// vsockReadDeadline is the per-message read budget enforced by
// handleVsockConn. Generous — the host should send the op as soon as it
// dials and then wait for the ack. Tightening this risks aborting on a
// slow host but is otherwise harmless because the host retries.
const vsockReadDeadline = 5 * time.Second

// handleVsockConn drives one accepted connection through its message
// loop. Exported only via the linux serveVsock wrapper; broken out so
// vsock_test.go can drive it with an io.Pipe and skip the socket
// layer entirely.
//
// The loop reads newline-delimited JSON messages, dispatches each to
// the handler, writes the ack, and continues until the peer closes
// the connection or a decode error occurs. A decode error is fatal for
// the connection (we don't try to recover — the host should reconnect),
// because mid-line garbage could be the result of a snapshot
// race-condition we'd rather surface as "channel reset" than swallow.
func handleVsockConn(ctx context.Context, rw io.ReadWriter, handler VsockHandler, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	reader := bufio.NewReader(rw)
	encoder := json.NewEncoder(rw)

	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			if !errors.Is(err, io.EOF) {
				logger.Debug("vsock read", "error", err)
			}
			return
		}
		var msg VsockMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			_ = encoder.Encode(VsockResponse{Error: fmt.Sprintf("decode: %v", err)})
			return
		}
		opCtx, cancel := context.WithTimeout(ctx, vsockReadDeadline)
		err = dispatchVsock(opCtx, msg, handler)
		cancel()
		if err != nil {
			_ = encoder.Encode(VsockResponse{Error: err.Error()})
			// Per-op errors do not close the connection — the host may
			// follow up with a different op (e.g. Ping after a failed
			// pre_snapshot). Closing on error would force a reconnect
			// loop that masks the underlying error.
			continue
		}
		if err := encoder.Encode(VsockResponse{Ok: true}); err != nil {
			logger.Debug("vsock write", "error", err)
			return
		}
	}
}

// dispatchVsock maps a decoded message to a handler call. Unknown ops
// return an error so a host with a newer protocol gets a clear "no such
// op" rather than silent success.
func dispatchVsock(ctx context.Context, msg VsockMessage, handler VsockHandler) error {
	switch msg.Op {
	case OpPing:
		return handler.OnPing(ctx)
	case OpPreSnapshot:
		return handler.OnPreSnapshot(ctx, msg.Data)
	case OpPostResume:
		return handler.OnPostResume(ctx, msg.Data)
	case OpSetEnv:
		if h, ok := handler.(vsockEnvHandler); ok {
			return h.OnSetEnv(ctx, msg.Data)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case OpAdopt:
		if h, ok := handler.(vsockAdoptHandler); ok {
			return h.OnAdopt(ctx, msg.Data)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case OpFreezeFS:
		if h, ok := handler.(vsockFreezeHandler); ok {
			return h.OnFreezeFS(ctx, msg.Data)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case OpThawFS:
		if h, ok := handler.(vsockFreezeHandler); ok {
			return h.OnThawFS(ctx)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case OpRootOverlay:
		if h, ok := handler.(vsockRootOverlayHandler); ok {
			return h.OnRootOverlay(ctx)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case OpStartCommand:
		if h, ok := handler.(vsockCommandHandler); ok {
			return h.OnStartCommand(ctx, msg.Data)
		}
		return fmt.Errorf("unknown op %q", msg.Op)
	case "":
		return errors.New("missing op")
	default:
		return fmt.Errorf("unknown op %q", msg.Op)
	}
}

// quiesceOps is the host-kernel-state resync seam used by the
// post_resume handler. Linux gets a real implementation in
// quiesce_linux.go (RNDADDENTROPY ioctl + ClockSettime syscall);
// non-Linux build targets get the stub in quiesce_other.go that
// returns "linux-only" errors. Defined as an interface so tests can
// inject a recorder fake.
type quiesceOps interface {
	ReseedRandom() error
	SetWallclock(unixNs int64) error
	ConfigureNetwork(guestNetworkConfig) error
	// SyncFilesystems flushes every filesystem's dirty data and metadata
	// to its disk (sync(2)).
	SyncFilesystems() error
	// FreezeRoot flushes the root filesystem and blocks new writes to it
	// (FIFREEZE); ThawRoot releases it (FITHAW). ThawRoot on a filesystem
	// that is not frozen returns nil.
	FreezeRoot() error
	ThawRoot() error
}

type guestNetworkConfig struct {
	GuestIP   string `json:"guest_ip"`
	GatewayIP string `json:"gateway_ip"`
	Netmask   string `json:"netmask"`
	PrefixLen int    `json:"prefix_len"`
}

// sessionFlusher is the subset of behaviour the quiesce handler needs
// from the sessions package. Returning just the session IDs (rather
// than the full models.Session) keeps the interface narrow enough
// that vsock_test.go's fake is a few lines, and avoids importing the
// sessions package from vsock.go. main.go wires the real adapter.
type sessionFlusher interface {
	ListIDs() []string
	FlushRecording(id string) error
}

// quiesceHandler is the production VsockHandler. PR-A's
// loggingVsockHandler logged and acked; PR-B does real work:
//   - OnPreSnapshot best-effort fsyncs every active session
//     recording so a clone resumed from the snapshot observes a
//     recording that ends cleanly at the freeze point. Template
//     captures have no sessions so this is a no-op there.
//   - OnPostResume reseeds the kernel RNG (every clone resumes with
//     the template's entropy pool — a real crypto bug otherwise) and
//     resyncs CLOCK_REALTIME from the host's wall clock carried in
//     the message payload. Quiesce errors are logged at Warn and the
//     ack is still Ok=true — the clone is already serving requests,
//     telling the host to retry won't unbreak anything.
type quiesceHandler struct {
	logger   *slog.Logger
	sessions sessionFlusher
	quiesce  quiesceOps
	cloneGen *clonegen.Generation
	// env receives set_env pushes; nil answers set_env with an error.
	env *sandboxenv.Store
	// identity receives adopt; nil answers adopt with an error.
	identity identityAdopter
	// command receives start_command; nil answers it with an error.
	command heldCommandStarter

	// freeze tracks a freeze_fs in progress and its safety thaw.
	freeze freezeState
	// afterFunc schedules the safety thaw; tests replace it.
	afterFunc func(time.Duration, func()) thawTimer
}

// freezeState is the root filesystem's freeze, as freeze_fs left it. gen
// changes on every freeze and thaw, so a safety thaw scheduled for an
// earlier freeze cannot thaw a later one.
type freezeState struct {
	mu     sync.Mutex
	frozen bool
	gen    uint64
	timer  thawTimer
}

// thawTimer is the part of *time.Timer the safety thaw needs.
type thawTimer interface{ Stop() bool }

// Bounds on freeze_fs's thaw_after_ms. Below the minimum a slow copy would
// always be cut short; above the maximum a host that died would leave the
// sandbox unable to write for too long. Zero (an older host's request)
// gets the default.
const (
	minFreezeThawAfter     = time.Second
	defaultFreezeThawAfter = 10 * time.Minute
	maxFreezeThawAfter     = 30 * time.Minute
)

func clampFreezeThawAfter(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return defaultFreezeThawAfter
	case d < minFreezeThawAfter:
		return minFreezeThawAfter
	case d > maxFreezeThawAfter:
		return maxFreezeThawAfter
	}
	return d
}

func newQuiesceHandler(logger *slog.Logger, sessions sessionFlusher, cloneGen *clonegen.Generation) *quiesceHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &quiesceHandler{
		logger:   logger,
		sessions: sessions,
		quiesce:  newQuiesceOps(),
		cloneGen: cloneGen,
	}
}

func (h *quiesceHandler) OnPing(ctx context.Context) error {
	return nil
}

func (h *quiesceHandler) OnPreSnapshot(ctx context.Context, _ json.RawMessage) error {
	if h.sessions != nil {
		for _, id := range h.sessions.ListIDs() {
			if err := h.sessions.FlushRecording(id); err != nil {
				h.logger.Debug("vsock pre_snapshot: session flush failed",
					"session_id", id, "error", err)
			}
		}
	}
	h.logger.Info("vsock: pre_snapshot quiesce complete")
	return nil
}

// OnFreezeFS freezes the root filesystem so the host can copy the disk of a
// running VM. It flushes first, while writes still flow, so the freeze
// itself has little left to write and the pause the sandbox sees is mostly
// the host's copy. A repeated freeze_fs (a host retry) keeps the freeze and
// restarts the safety thaw.
func (h *quiesceHandler) OnFreezeFS(_ context.Context, raw json.RawMessage) error {
	var data struct {
		ThawAfterMS int64 `json:"thaw_after_ms"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &data); err != nil {
			return fmt.Errorf("freeze_fs: decode: %w", err)
		}
	}
	thawAfter := clampFreezeThawAfter(time.Duration(data.ThawAfterMS) * time.Millisecond)

	// An overlayfs cannot be frozen, and the host saves only the root
	// disk, which holds none of this sandbox's writes: say so plainly
	// (errRootOverlayFreeze), so the host can tell this from a failure.
	// Sync first, though, and say that it ran (errRootOverlaySynced): a
	// start that cannot restore this VM's memory boots fresh from the
	// kept disks (plans/firecracker-v1.18-kvm.md §4.2), and then only what
	// reached the overlay disk is left. The host runs sync itself for an
	// agent whose answer does not say so.
	if over, err := rootIsOverlayFn(); err == nil && over {
		if err := h.quiesce.SyncFilesystems(); err != nil {
			h.logger.Warn("vsock: freeze_fs on the overlay root: sync failed", "error", err)
			return errRootOverlayFreeze
		}
		return errRootOverlaySynced
	}

	h.freeze.mu.Lock()
	defer h.freeze.mu.Unlock()
	if !h.freeze.frozen {
		if err := h.quiesce.SyncFilesystems(); err != nil {
			h.logger.Warn("vsock: freeze_fs pre-flush failed; freezing anyway", "error", err)
		}
		if err := h.quiesce.FreezeRoot(); err != nil {
			return fmt.Errorf("freeze root filesystem: %w", err)
		}
		h.freeze.frozen = true
	}
	if h.freeze.timer != nil {
		h.freeze.timer.Stop()
	}
	h.freeze.gen++
	gen := h.freeze.gen
	h.freeze.timer = h.scheduleThaw(thawAfter, func() { h.safetyThaw(gen) })
	h.logger.Info("vsock: root filesystem frozen", "thaw_after", thawAfter)
	return nil
}

// errRootOverlayFreeze answers freeze_fs on a writable overlay root. The
// host matches its text (internal/runtime/firecracker rootOverlayRefusal).
var errRootOverlayFreeze = errors.New("freeze_fs: the root is a writable overlay; its changes are on the overlay disk")

// errRootOverlaySynced is errRootOverlayFreeze from an agent that synced
// its disks first. The host matches the added text
// (internal/runtime/firecracker rootOverlaySynced) and then skips its own
// sync; an older host reads it as the plain refusal.
var errRootOverlaySynced = errors.New(errRootOverlayFreeze.Error() + "; the guest synced its disks")

// OnRootOverlay answers root_overlay: nil when the root is the writable
// overlay.
func (h *quiesceHandler) OnRootOverlay(_ context.Context) error {
	over, err := rootIsOverlayFn()
	if err != nil {
		return err
	}
	if !over {
		return errNotOverlayRoot
	}
	return nil
}

// OnThawFS releases the freeze. It always asks the kernel, even when this
// agent did not record a freeze, so a host that lost track can still thaw.
func (h *quiesceHandler) OnThawFS(_ context.Context) error {
	h.freeze.mu.Lock()
	defer h.freeze.mu.Unlock()
	if h.freeze.timer != nil {
		h.freeze.timer.Stop()
		h.freeze.timer = nil
	}
	h.freeze.gen++
	if err := h.quiesce.ThawRoot(); err != nil {
		return fmt.Errorf("thaw root filesystem: %w", err)
	}
	h.freeze.frozen = false
	h.logger.Info("vsock: root filesystem thawed")
	return nil
}

// safetyThaw runs when the host never sent thaw_fs for freeze gen: the host
// died or lost the guest mid-copy. The sandbox must not stay unable to
// write; the host discards a copy that outlived its freeze.
func (h *quiesceHandler) safetyThaw(gen uint64) {
	h.freeze.mu.Lock()
	defer h.freeze.mu.Unlock()
	if !h.freeze.frozen || h.freeze.gen != gen {
		return
	}
	h.freeze.timer = nil
	if err := h.quiesce.ThawRoot(); err != nil {
		h.logger.Error("vsock: safety thaw failed", "error", err)
		return
	}
	h.freeze.frozen = false
	h.logger.Warn("vsock: root filesystem thawed by the safety timer; the host never sent thaw_fs")
}

// thawAfterResume lifts a freeze this agent holds. A failure is only
// logged: the host also sends thaw_fs after a resume, and the safety timer
// is still armed.
func (h *quiesceHandler) thawAfterResume() {
	h.freeze.mu.Lock()
	defer h.freeze.mu.Unlock()
	if !h.freeze.frozen {
		return
	}
	if err := h.quiesce.ThawRoot(); err != nil {
		h.logger.Warn("vsock post_resume: thaw failed", "error", err)
		return
	}
	if h.freeze.timer != nil {
		h.freeze.timer.Stop()
		h.freeze.timer = nil
	}
	h.freeze.gen++
	h.freeze.frozen = false
	h.logger.Info("vsock post_resume: root filesystem thawed")
}

func (h *quiesceHandler) scheduleThaw(d time.Duration, f func()) thawTimer {
	if h.afterFunc != nil {
		return h.afterFunc(d, f)
	}
	return time.AfterFunc(d, f)
}

func (h *quiesceHandler) OnPostResume(ctx context.Context, raw json.RawMessage) error {
	// A VM stopped frozen (Stop freezes the root filesystem so the saved
	// disk holds every write) resumes frozen. The host is done with that
	// disk, so the freeze goes first, before anything below writes.
	h.thawAfterResume()
	var data struct {
		WallclockUnixNs int64               `json:"wallclock_unix_ns"`
		Network         *guestNetworkConfig `json:"network,omitempty"`
	}
	if len(raw) > 0 {
		// Tolerate a missing/malformed payload — the RNG reseed is
		// still worth doing even without a wallclock signal.
		_ = json.Unmarshal(raw, &data)
	}
	if data.WallclockUnixNs > 0 {
		if err := h.quiesce.SetWallclock(data.WallclockUnixNs); err != nil {
			h.logger.Warn("vsock post_resume: clock resync failed", "error", err)
		}
	}
	networkConfigured := false
	if data.Network != nil {
		if err := h.quiesce.ConfigureNetwork(*data.Network); err != nil {
			h.logger.Warn("vsock post_resume: network reconfigure failed",
				"guest_ip", data.Network.GuestIP,
				"gateway_ip", data.Network.GatewayIP,
				"prefix_len", data.Network.PrefixLen,
				"error", err)
		} else {
			networkConfigured = true
		}
	}
	if err := h.quiesce.ReseedRandom(); err != nil {
		h.logger.Warn("vsock post_resume: rng reseed failed", "error", err)
	}
	// Bump the clone-generation token on every resume, regardless of the
	// reseed result above. The token is first a clone/migration *detector*
	// (the SDK cloneGeneration() reader and in-guest pollers), so it must
	// change even if the reseed failed — otherwise a clone goes undetected.
	// Ordered after ReseedRandom so that on the happy path an in-guest poller
	// reseeds its userspace PRNG from a kernel that already holds fresh
	// entropy. On the rare reseed failure the kernel may still hold the
	// snapshot's stale entropy, but reseeding userspace from it is no worse
	// than leaving the frozen seed in place — both duplicate across clones —
	// and that failure is logged loudly just above; vmgenid is the real
	// backstop. See TestQuiesceHandler_PostResume_BumpsGenerationEvenOnReseedFailure.
	if h.cloneGen != nil {
		h.cloneGen.Bump(data.WallclockUnixNs)
	}
	logFields := []any{
		"wallclock_set", data.WallclockUnixNs > 0,
		"network_requested", data.Network != nil,
		"network_configured", networkConfigured,
	}
	if data.Network != nil {
		logFields = append(logFields,
			"guest_ip", data.Network.GuestIP,
			"gateway_ip", data.Network.GatewayIP,
			"prefix_len", data.Network.PrefixLen)
	}
	h.logger.Info("vsock: post_resume complete", logFields...)
	return nil
}

// OnSetEnv replaces the sandbox env with the pushed map. The env carries
// secrets, so nothing here logs or returns a key or a value: the log line
// has the key count only, and a malformed payload is reported without the
// decoder's error (which can quote the offending input).
func (h *quiesceHandler) OnSetEnv(_ context.Context, raw json.RawMessage) error {
	if h.env == nil {
		return errors.New("set_env: this agent has no sandbox env store")
	}
	var data struct {
		Env map[string]string `json:"env"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &data) != nil {
		return errors.New("set_env: malformed payload; want {\"env\":{\"KEY\":\"value\"}}")
	}
	// The host's env would reach a confidential guest in the clear, and
	// could change what its programs do: sandboxd sends none (its driver
	// refuses it too), and the agent takes none. An empty push changes
	// nothing either: Replace would drop the sealed env the measured init
	// handed the agent (sealed_env.go).
	if confidentialGuest() {
		if len(data.Env) > 0 {
			return errors.New("set_env: a confidential sandbox takes no env from the host")
		}
		h.logger.Info("vsock: set_env ignored; a confidential sandbox keeps the env its init gave it")
		return nil
	}
	changed, err := h.env.Replace(data.Env)
	if err != nil {
		return fmt.Errorf("set_env: %w", err)
	}
	h.logger.Info("vsock: set_env applied", "keys", len(data.Env), "changed", changed)
	return nil
}

// OnAdopt hands the server the sandbox identity the host pushed. The token
// is the sandbox's credential, so it is never logged or echoed: a malformed
// payload is reported without the decoder's error, which can quote input.
func (h *quiesceHandler) OnAdopt(_ context.Context, raw json.RawMessage) error {
	if h.identity == nil {
		return errors.New("adopt: this agent cannot take an identity")
	}
	var data struct {
		SandboxID string `json:"sandbox_id"`
		Token     string `json:"token"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &data) != nil {
		return errors.New("adopt: malformed payload; want {\"sandbox_id\":\"...\",\"token\":\"...\"}")
	}
	changed, err := h.identity.adoptOverVsock(data.SandboxID, data.Token)
	if err != nil {
		h.logger.Warn("vsock: adopt refused", "sandbox_id", data.SandboxID, "error", err)
		return err
	}
	h.logger.Info("vsock: adopt applied", "sandbox_id", data.SandboxID, "changed", changed)
	return nil
}
