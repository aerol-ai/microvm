// Package rootd is the root helper's server (plans/security-gaps-m1-m4.md
// §3.3): one gRPC server on one Unix socket, carrying the helper's own
// versioned API (rootdpb) and, for every other call, containerd's API
// behind the gate (internal/rootd/gate).
//
// One listener means one peer check (eng review D3). On every connection
// the helper reads SO_PEERCRED and refuses any uid but the agent's, so the
// helper's calls and containerd's API cannot drift apart on who may use
// them. The socket is 0660 to root and the agent's group, so the
// filesystem turns everyone else away before that.
//
// Calls run in parallel, each on the goroutine gRPC gives it (eng review
// D11). Calls that name one object, a container's files or a network
// namespace, take that object's lock (keyedLocks), so calls for one
// sandbox run one at a time and in order; calls for different sandboxes
// never wait on each other, and what they share keeps only its own locks.
//
// Under the runtime supervisor the socket is the supervisor's, passed down
// (Options.Listener), and one helper hands it to the next on a signed swap
// (eng review D4). The handover is exclusive (outside review O6): Shutdown
// stops accepting and lets every call in flight finish, and the
// supervisor starts the next helper only once this one, and every process
// it started, has exited (its cgroup is empty, internal/supervisor
// HelperGroup), so two helpers never serve at once and a late call from
// the old one cannot undo the new one's work for the same sandbox.
//
// Nothing runs this yet: cmd/aerolvm-rootd is the binary, and the agent
// moves onto it in a later PR (task T4).
package rootd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/network/tap/taphost"
	"github.com/aerol-ai/microvm/internal/network/workerfence"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/internal/version"
)

// Refusal is one refused connection or call. It has the gate's shape
// (gate.Refusal converts to it), so one callback hears both.
type Refusal struct {
	// Method is the full gRPC method, or MethodConnect.
	Method string
	// Reason is a short, stable code, fit for a metric label.
	Reason string
	// Detail says what broke the rule.
	Detail string
}

// A connection the peer check refuses never gets as far as a call.
const (
	MethodConnect = "connect"
	ReasonPeer    = "peer_not_allowed"
)

// RefusalFunc hears every refusal. Calls arrive in parallel.
type RefusalFunc func(ctx context.Context, r Refusal)

// LogRefusal logs each refusal: the helper's own record of it. A refusal
// should never happen, since the agent only sends what its own code built,
// so each one means drift or a compromised agent (eng review D9).
//
// The agent records every refusal it is answered with (internal/rootclient:
// an audit event, and aerolvm_rootd_refusals_total, which the alert reads),
// but an agent someone controls can drop its own record, and answer its
// caller as it likes. This line it cannot touch: the helper writes it as
// root to its own output, which is the runtime container's log on
// Kubernetes (the supervisor starts the helper there and passes its output
// on) and the aerolvm-rootd unit's journal on a VM, both out of the
// agent's reach. It is also the only record of a peer refusal, a process
// other than the agent, which the agent never hears of.
// refusals_since_start lets the latest line alone say how many there were;
// there is no listener to read a counter from, on purpose (no new root
// surface).
func LogRefusal(log *slog.Logger) RefusalFunc {
	var count atomic.Uint64
	return func(_ context.Context, r Refusal) {
		log.Error("root helper refused", "call", rootdpb.CallName(r.Method), "method", r.Method, "reason", r.Reason,
			"detail", r.Detail, "refusals_since_start", count.Add(1))
	}
}

// Options are the parts of the server that are not config.
type Options struct {
	// Containerd serves every call that is not the helper's own: the gate.
	Containerd grpc.StreamHandler
	// ServerOptions go to the gRPC server first (the gate's message size
	// limits). The server's own unknown-service handler comes after them,
	// so it replaces any they set; it hands such calls to Containerd.
	ServerOptions []grpc.ServerOption
	// Peer vets each connection. Nil means egress.UnixPeerCheck for the
	// agent's uid and cgroup, which exists on Linux only.
	Peer egress.PeerCheck
	// OnRefusal hears every connection the peer check refuses. Nil logs it.
	OnRefusal RefusalFunc
	// Listener, when set, is the socket to serve: the supervisor's,
	// inherited (rootswap.InheritedListener). The server then neither
	// makes the socket nor removes it: the supervisor keeps it, and the
	// next helper serves it. Nil: the server makes its own (listen).
	Listener *net.UnixListener
	// Network does the network calls' kernel and CNI work. Nil: the
	// helper's own, opened from Config.Network on the first network call
	// (openNetwork); with no Config.Network either, the helper serves no
	// network call.
	Network NetworkHost
	// Firewall does the firewall calls' kernel work. Nil: the helper's
	// own, opened on the first firewall call (openFirewall). The firewall
	// needs the network: with none, the helper serves no firewall call.
	Firewall FirewallHost
	// GuestFirewall does the Firecracker guests' firewall's kernel work
	// (guestfw.go). Nil: the helper's own, opened on the first guest
	// firewall call (openGuestFirewall). It needs Firecracker in the
	// helper's settings, not the network.
	GuestFirewall FirewallHost
	// Egress does the hostname gateway's host side (egress.go). Nil: the
	// helper's own. Like the firewall, it needs the network.
	Egress EgressHost
	// HostPorts does raw-TCP host-port forwarding (hostports.go). Nil: the
	// helper's own, opened on the first call. It needs the network too.
	HostPorts HostPortHost
	// CgroupRoot and ProcRoot are the cgroup v2 mount and /proc the
	// cgroup part (cgroup.go) works in. Empty: the kernel's own. Tests
	// point them at a tree of plain files.
	CgroupRoot, ProcRoot string
	// Containers lists containerd's containers, for the sweep of gone
	// containers' files (sweep.go). Nil: no sweep.
	Containers ContainerLister
	// Snapshots reads containerd's snapshots for the image_user and
	// disk_quota parts (snapshot.go). Nil: the helper serves neither.
	Snapshots SnapshotReader
	// ReadImageFiles and Quota stand in for the kernel in tests
	// (imageuser.go, quota.go). Nil: the helper's own.
	ReadImageFiles ImageFileReader
	Quota          QuotaOps
	// Mounts does the external mounts (mounts.go). Nil: the helper's own,
	// from Config.Mounts; with neither, the helper serves no mount call.
	Mounts MountManager
	// HostKernel does the host-process calls' cgroup and process work
	// (hosts.go). Nil: the kernel's, under Config.Hosts.CgroupParent.
	HostKernel HostKernel
	// WorkerFence keeps the WASM worker user's fence (hosts_wasm.go). Nil:
	// the kernel's nft.
	WorkerFence workerfence.Backend
	// TapDevices makes and removes the Firecracker guests' TAPs (taps.go);
	// TapTables is their NAT's and isolation's iptables. Nil: the kernel's.
	TapDevices TapDevices
	TapTables  func() (taphost.IsolationBackend, error)
	// TapSysctls turns forwarding on before the first TAP. Nil:
	// hostnet.EnsureForwardingSysctls.
	TapSysctls func() error
	// hostLaunchers stand in for the kinds' own parts in tests.
	hostLaunchers map[rootpolicy.HostKind]hostLauncher
	// checkBinary stands in for checkRootBinaryFile in tests, whose
	// configs name programs this machine lacks. Nil: the real check.
	checkBinary func(path string) (string, error)
	// wasmOpenPoint and wasmLend stand in for the kernel and the WASM host
	// in GrantWasmMounts' tests (wasm_mounts.go).
	wasmOpenPoint func(root, sandboxID string, index int) (*os.File, error)
	wasmLend      func(ctx context.Context, socket, sandboxID string, paths []string, files []*os.File) error
	// reassertEvery paces both firewalls' re-assert timers. Zero:
	// defaultReassertEvery. Tests make it short; it is fixed once the
	// server is built, as each timer's goroutine reads it.
	reassertEvery time.Duration
}

// Server is the helper's socket and gRPC server.
type Server struct {
	cfg        Config
	log        *slog.Logger
	files      *files
	srv        *grpc.Server
	ln         *net.UnixListener
	sock       os.FileInfo // the socket file this server made; nil when inherited
	containerd grpc.StreamHandler
	onRefusal  RefusalFunc
	stopOnce   sync.Once
	// net serves the network calls and the gate's namespace check; nil
	// with no network configuration.
	net *network
	fw  *firewall
	// locks are the per-object locks every call takes (D11); stopSweep
	// ends the sweep of gone containers' files and waits for it, before
	// Shutdown closes the folders it works in.
	locks     *keyedLocks
	stopSweep func()
	// mounts serves the external mounts; nil when this helper has none.
	mounts *mountCalls
	// hosts serves the host-process calls; nil when the helper serves no
	// host kind.
	hosts *hostCalls
	// taps serves the Firecracker TAP calls, gf the guests' firewall;
	// each nil without Firecracker.
	taps *tapCalls
	gf   *guestFirewall
	// moves serves gVisor checkpoint moves; nil without them (moves.go).
	moves *moveCalls

	// endless are the cancels of calls in flight that only their caller
	// ends (endlessCalls); draining is set once Shutdown began.
	endlessMu sync.Mutex
	endless   map[*grpc.ServerStream]context.CancelFunc
	draining  bool
}

// New makes the socket and the server. Serve starts serving.
func New(cfg Config, opts Options, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.Containerd == nil {
		return nil, errors.New("root helper: a containerd handler (the gate) is required")
	}
	peer := opts.Peer
	if peer == nil {
		if !havePeerCred {
			// egress.UnixPeerCheck lets everyone in off Linux.
			return nil, errors.New("root helper: no SO_PEERCRED here; the helper runs on Linux only")
		}
		peer = egress.UnixPeerCheck([]uint32{cfg.AgentUID}, cfg.AgentCgroup)
	}
	s := &Server{cfg: cfg, log: log, containerd: opts.Containerd, onRefusal: opts.OnRefusal,
		endless: map[*grpc.ServerStream]context.CancelFunc{}}
	if s.onRefusal == nil {
		s.onRefusal = LogRefusal(log)
	}
	// The programs root runs, then the helper's folders, all before the
	// socket: a program or a layout someone else can change stops the
	// helper before any agent reaches it.
	checkBinary := opts.checkBinary
	if checkBinary == nil {
		checkBinary = checkRootBinaryFile
	}
	if err := checkRootBinaries(cfg, checkBinary); err != nil {
		return nil, err
	}
	f, err := openFiles(cfg)
	if err != nil {
		return nil, err
	}
	// The mount folders too: the Manager makes them and checks each is
	// the helper's own.
	locks := &keyedLocks{}
	mc, err := newMountCalls(cfg, opts, locks, log)
	if err != nil {
		f.close()
		return nil, err
	}
	rc, err := newReclaimCalls(cfg, locks, log)
	if err != nil {
		f.close()
		mc.close()
		return nil, err
	}
	mv, err := newMoveCalls(cfg, locks, log)
	if err != nil {
		f.close()
		mc.close()
		return nil, err
	}
	ln, sock := opts.Listener, os.FileInfo(nil)
	if ln == nil {
		if ln, sock, err = listen(cfg.Socket, cfg.SocketGID); err != nil {
			f.close()
			mc.close()
			mv.close()
			return nil, err
		}
	}
	s.files, s.ln, s.sock = f, ln, sock
	s.mounts, s.moves = mc, mv
	sopts := append(slices.Clone(opts.ServerOptions),
		grpc.MaxConcurrentStreams(maxStreams),
		grpc.Creds(peerCreds{check: peer, refused: s.peerRefused}),
		grpc.UnknownServiceHandler(s.route),
		grpc.ChainUnaryInterceptor(answeredUnary, knownFieldsOnly),
		grpc.ChainStreamInterceptor(answeredStream, s.endOnDrain))
	s.srv = grpc.NewServer(sopts...)
	s.locks, s.stopSweep = locks, func() {}
	s.net = newNetwork(cfg, opts.Network, locks)
	s.fw = newFirewall(cfg, s.net, opts.Firewall, locks, opts.reassertEvery)
	s.hosts = newHostCalls(cfg, opts, locks, log)
	if fc := cfg.Hosts.Firecracker; fc != nil {
		s.taps = newTapCalls(fc, opts, locks, log)
	}
	s.gf = newGuestFirewall(cfg, s.taps, opts.GuestFirewall, locks, opts.reassertEvery)
	rootdpb.RegisterRootHelperServer(s.srv, helper{log: log, files: f, onRefusal: s.onRefusal, locks: locks,
		net: s.net, fw: s.fw, eg: newEgressCalls(cfg, s.net, opts.Egress, locks), hp: newHostPortCalls(cfg, s.net, opts.HostPorts, locks),
		cg: newSandboxCgroups(cfg, opts, locks), ct: newContainerCalls(cfg, opts), mc: mc, rc: rc, hc: s.hosts, tc: s.taps, gf: s.gf,
		wm: newWasmMountCalls(cfg, opts, mc, s.hosts, log), mv: mv, cgroupParent: cfg.Policy.SandboxParent()})
	if opts.Containers != nil {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		s.stopSweep = func() { cancel(); <-done }
		go func() {
			defer close(done)
			s.sweepLoop(ctx, opts.Containers)
		}()
	}
	return s, nil
}

// NetnsBound is the containerd gate's namespace check (gate.NetnsBinding,
// PR 4 review): a container may join a named namespace only when the
// helper made it and it is still a sandbox's, by the same reading of the
// kernel the network calls make (an attached sandbox, or the helper's mark;
// NetworkHost.Inspect). So no spec puts a container in an operator's
// namespace, or in anything else in the folder that is not the helper's.
//
// Which of the helper's namespaces belongs to which sandbox is the agent's
// netns pool's to say, in its own store: a namespace is named after the
// warm slot that built it, not the sandbox that claims it, and the helper
// keeps no ledger of its own. A broken agent can still put one sandbox in
// another's namespace, which gains it no root: it reaches every sandbox
// on its node already (plans/security-gaps-m1-m4.md, R9).
func (s *Server) NetnsBound(ctx context.Context, name, _ string) (bool, error) {
	if s.net == nil {
		return false, errors.New("this helper has no sandbox network configuration")
	}
	path, err := s.net.path(name)
	if err != nil {
		return false, nil
	}
	h, err := s.net.opened()
	if err != nil {
		return false, err
	}
	unlock, err := s.net.locks.lock(ctx, netnsKey(name))
	if err != nil {
		return false, err
	}
	defer unlock()
	st, err := h.Inspect(path)
	if err != nil {
		return false, err
	}
	return st.Exists && st.Foreign == "", nil
}

// maxStreams bounds the calls one connection has open at once (PR 4
// review): past it the agent's gRPC client holds a call until one ends,
// so no connection grows the helper's goroutines without end. The agent
// has one connection for the helper's calls (the network calls are bounded
// further, maxNetworkCalls) and containerd's client one through the gate,
// where every create makes a few calls and the event subscription stays
// open. Far above what a node's creates hold open at once, which is the
// point: a bound, not a throttle.
const maxStreams = 1024

// Serve serves until Shutdown. It returns nil after a Shutdown, also one
// that came first.
func (s *Server) Serve() error {
	if err := s.srv.Serve(s.ln); !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// Shutdown stops taking connections and waits for calls in flight until
// ctx ends, then cuts the rest. Calls that only their caller ends
// (containerd's event subscription) are ended first, at once: waiting for
// them would hold every swap to its deadline while the agent's other
// calls wait for the next helper. It removes the socket if it is one this
// server made.
func (s *Server) Shutdown(ctx context.Context) {
	s.stopOnce.Do(func() {
		s.stopSweep()
		s.endEndless()
		done := make(chan struct{})
		go func() {
			s.srv.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			s.srv.Stop()
			<-done
		}
		_ = s.ln.Close() // Serve may never have run, and only it closes the listener
		if s.sock != nil {
			if cur, err := os.Lstat(s.cfg.Socket); err == nil && os.SameFile(cur, s.sock) {
				_ = os.Remove(s.cfg.Socket)
			}
		}
		// No call is left running to use the folders closed here: done
		// waits, in both cases above, for GracefulStop, which returns only
		// after every handler has.
		s.files.close()
		s.fw.close()
		s.mounts.close()
		s.hosts.close()
		s.taps.close()
		s.gf.close()
		s.moves.close()
	})
}

// endlessCalls end only when their caller ends them: the agent's
// containerd event subscription. Ending one is safe for the helper: it is
// a read, and the agent subscribes again, to the next helper. Unlike a
// containerd restart, containerd keeps sending events while the agent has
// no subscription, and none is replayed, so the agent must check its
// tasks' states once it has subscribed again (its split-mode wiring).
var endlessCalls = map[string]bool{"/containerd.services.events.v1.Events/Subscribe": true}

// endOnDrain gives each endless call a cancel that Shutdown uses, and
// turns one away once Shutdown has begun.
func (s *Server) endOnDrain(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	if !endlessCalls[info.FullMethod] {
		return h(srv, ss)
	}
	ctx, cancel := context.WithCancel(ss.Context())
	defer cancel()
	key := &ss
	s.endlessMu.Lock()
	if s.draining {
		s.endlessMu.Unlock()
		return status.Error(codes.Unavailable, "root helper is stopping")
	}
	s.endless[key] = cancel
	s.endlessMu.Unlock()
	defer func() {
		s.endlessMu.Lock()
		delete(s.endless, key)
		s.endlessMu.Unlock()
	}()
	return h(srv, contextStream{ServerStream: ss, ctx: ctx})
}

// endEndless ends every endless call in flight, and any that starts after.
func (s *Server) endEndless() {
	s.endlessMu.Lock()
	defer s.endlessMu.Unlock()
	s.draining = true
	for _, cancel := range s.endless {
		cancel()
	}
}

// contextStream is a stream with a context of the server's own.
type contextStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (c contextStream) Context() context.Context { return c.ctx }

// answered is the trailer that says this server handled the call
// (rootdpb.AnsweredTrailer), so the agent can tell containerd's own
// Unavailable, passed on by the gate, from a helper it could not reach.
var answered = metadata.Pairs(rootdpb.AnsweredTrailer, "1")

func answeredUnary(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	_ = grpc.SetTrailer(ctx, answered)
	return h(ctx, req)
}

// knownFieldsOnly refuses, for every call of the helper's own API, a
// request that carries a field this helper does not know (PR 5 review):
// protobuf keeps such a field and acts on nothing, so a newer agent's
// narrowing (a port on a policy, a source on a node port) would be dropped
// without a word and the call would do more than asked. Unimplemented is
// what the agent reads as "this helper is older". One interceptor, so a
// new call cannot forget it. Version is the exception: the handshake is a
// read, and is how a newer agent learns the helper is older.
func knownFieldsOnly(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	if m, ok := req.(proto.Message); ok && info.FullMethod != rootdpb.RootHelper_Version_FullMethodName {
		if err := noUnknownFields(m); err != nil {
			var fe *fileError
			if errors.As(err, &fe) {
				return nil, status.Error(fe.code, fe.msg)
			}
			return nil, err
		}
	}
	return h(ctx, req)
}

// answeredStream covers the gate too: gRPC runs stream interceptors for
// the unknown-service handler.
func answeredStream(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	ss.SetTrailer(answered)
	return h(srv, ss)
}

func (s *Server) peerRefused(err error) {
	s.onRefusal(context.Background(), Refusal{Method: MethodConnect, Reason: ReasonPeer, Detail: err.Error()})
}

// route takes every call no registered service has. One in the helper's
// own API is a call this helper is too old for: Unimplemented, which the
// agent reads as "the helper lacks this". Handing it to the gate instead
// would count a version skew as a hostile call and page someone.
func (s *Server) route(srv any, ss grpc.ServerStream) error {
	name, _ := grpc.MethodFromServerStream(ss)
	if strings.HasPrefix(name, rootdpb.ServicePrefix) {
		return status.Errorf(codes.Unimplemented, "root helper %s (API %d) has no call %s", version.Version, rootdpb.APIVersion, name)
	}
	return s.containerd(srv, ss)
}

// features is what this helper implements, as Version lists it. A call
// joins when it is built; until then the agent refuses it before asking.
var features = []string{
	rootdpb.FeatureEnsureHostFiles,
	rootdpb.FeatureEnsureTaskFIFOs,
	rootdpb.FeatureEnsureRunscConfig,
	rootdpb.FeatureEnsureReadySocket,
	rootdpb.FeatureRemoveContainerFiles,
}

// helper is the helper's own API.
type helper struct {
	rootdpb.UnimplementedRootHelperServer
	log       *slog.Logger
	files     *files
	onRefusal RefusalFunc
	locks     *keyedLocks
	// net serves the network calls; nil when this helper has no network
	// configuration (tests), and then it lists none of them. fw serves the
	// firewall calls and PrepareSandbox and ReleaseSandbox; nil with net.
	net *network
	fw  *firewall
	// eg serves the hostname gateway's calls, hp host-port forwarding;
	// each nil with net.
	eg *egressCalls
	hp *hostPortCalls
	// cg serves PrepareSandbox's cgroup part; nil when this helper has no
	// cgroup parent.
	cg *sandboxCgroups
	// ct serves the container's parts that read its snapshot.
	ct *containerCalls
	// mc serves the external mounts; nil when this helper has none.
	mc *mountCalls
	// rc serves platform volume reclaim on NFS; nil without that backend.
	rc *reclaimCalls
	// hc serves the host-process calls; nil when this helper serves no
	// host kind.
	hc *hostCalls
	// tc serves the Firecracker TAP calls, gf the guests' firewall; each
	// nil without Firecracker.
	tc *tapCalls
	gf *guestFirewall
	// wm lends WASM sandboxes' mount points to their hosts; nil unless the
	// helper serves both mounts and WASM hosts.
	wm *wasmMountCalls
	// mv serves gVisor checkpoint moves; nil without them.
	mv *moveCalls
	// cgroupParent is the parent the gate holds every sandbox's group to
	// (rootpolicy Policy.SandboxParent), which the handshake tells the
	// agent.
	cgroupParent string
}

func (h helper) Version(_ context.Context, req *rootdpb.VersionRequest) (*rootdpb.VersionResponse, error) {
	h.log.Info("root helper: agent handshake", "agent_version", req.GetAgentVersion(), "agent_api", req.GetAgentApi(),
		"helper_version", version.Version, "helper_api", rootdpb.APIVersion)
	served := slices.Clone(features)
	if h.net != nil {
		served = append(served, networkFeatures...)
	}
	if h.fw != nil {
		served = append(served, firewallFeatures...)
	}
	// Every helper serves the container's files part (M1 PR 7), so every
	// helper serves the two calls that carry parts.
	served = append(served, rootdpb.FeaturePrepareSandbox, rootdpb.FeatureReleaseSandbox)
	if h.eg != nil {
		served = append(served, egressFeatures...)
	}
	if h.hp != nil {
		served = append(served, hostPortFeatures...)
	}
	if h.mc != nil {
		served = append(served, mountFeatures...)
	}
	if h.rc != nil {
		served = append(served, rootdpb.FeatureReclaimVolume)
	}
	if h.hc != nil {
		served = append(served, hostFeatures...)
	}
	if h.tc != nil {
		served = append(served, tapFeatures...)
	}
	if h.gf != nil {
		served = append(served, guestFeatures...)
	}
	if h.hc.firecracker() != nil {
		served = append(served, firecrackerFileFeatures...)
	}
	if h.wm != nil {
		served = append(served, rootdpb.FeatureGrantWasmMounts)
	}
	if h.mv != nil {
		served = append(served, moveFeatures...)
	}
	// A helper that makes TAPs reads EnsureTapRequest.host_mac (taps.go).
	return &rootdpb.VersionResponse{HelperVersion: version.Version, Api: rootdpb.APIVersion, Features: served, Parts: h.servedParts(),
		Hosts: h.hc.servedKinds(), CgroupParent: proto.String(h.cgroupParent), TapHostMac: h.tc != nil,
		IsolateJitless: h.hc.isolateJitless()}, nil
}

// servedParts are the parts of PrepareSandbox and ReleaseSandbox this
// helper serves: the firewall's, the cgroup part with a cgroup parent, and
// the container's parts, which every helper serves.
func (h helper) servedParts() []string {
	parts := h.fw.servedParts()
	if h.cg != nil {
		parts = append(parts, rootdpb.PartCgroup)
	}
	return append(parts, h.ct.served()...)
}

// containerKey is the per-object lock key of a container's files (D11).
func containerKey(id string) string { return "container/" + id }

func (h helper) EnsureHost(ctx context.Context, _ *rootdpb.EnsureHostRequest) (*rootdpb.EnsureHostResponse, error) {
	if h.fw == nil {
		return nil, noNetwork(rootdpb.FeatureEnsureHost)
	}
	resp, err := h.fw.ensureHost(ctx)
	return answer(ctx, h, rootdpb.RootHelper_EnsureHost_FullMethodName, resp, err)
}

func (h helper) SetNodeGuard(ctx context.Context, req *rootdpb.SetNodeGuardRequest) (*rootdpb.SetNodeGuardResponse, error) {
	if h.fw == nil {
		return nil, noNetwork(rootdpb.FeatureSetNodeGuard)
	}
	resp, err := h.fw.setNodeGuard(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SetNodeGuard_FullMethodName, resp, err)
}

func (h helper) SetEgressFloor(ctx context.Context, req *rootdpb.SetEgressFloorRequest) (*rootdpb.SetEgressFloorResponse, error) {
	if h.fw == nil {
		return nil, noNetwork(rootdpb.FeatureSetEgressFloor)
	}
	resp, err := h.fw.setFloor(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SetEgressFloor_FullMethodName, resp, err)
}

func (h helper) SandboxRules(ctx context.Context, req *rootdpb.SandboxRulesRequest) (*rootdpb.SandboxRulesResponse, error) {
	if h.fw == nil {
		return nil, noNetwork(rootdpb.FeatureSandboxRules)
	}
	resp, err := h.fw.sandboxRules(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SandboxRules_FullMethodName, resp, err)
}

func (h helper) PrepareSandbox(ctx context.Context, req *rootdpb.PrepareSandboxRequest) (*rootdpb.PrepareSandboxResponse, error) {
	resp, err := h.prepareSandbox(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_PrepareSandbox_FullMethodName, resp, err)
}

// prepareSandbox hands a request with the cgroup part to its own handler,
// alone (cgroup.go), one with a container's parts to theirs (container.go),
// and every other to the firewall's.
func (h helper) prepareSandbox(ctx context.Context, req *rootdpb.PrepareSandboxRequest) (*rootdpb.PrepareSandboxResponse, error) {
	if hasContainerPart(req.GetParts()) && !slices.Contains(req.GetParts(), rootdpb.PartCgroup) {
		return h.prepareContainer(ctx, req)
	}
	if req.GetContainerId() != "" || req.GetSetup() != nil {
		if err := noUnknownFields(req); err != nil {
			return nil, err
		}
		return nil, badRequest("root helper: a container named without a container's part")
	}
	if !slices.Contains(req.GetParts(), rootdpb.PartCgroup) {
		if req.GetCgroup() != nil {
			return nil, badRequest("root helper: a cgroup sent without the cgroup part")
		}
		if h.fw == nil {
			return nil, errSkew("root helper: this helper has no network configuration, so it serves no netns or firewall part")
		}
		return h.fw.prepare(ctx, req)
	}
	if err := noUnknownFields(req); err != nil {
		return nil, err
	}
	if _, err := partsOf(req.GetParts(), h.servedParts()); err != nil {
		return nil, err
	}
	if len(req.GetParts()) > 1 {
		return nil, badRequest("root helper: the cgroup part comes alone: a sandbox's group is made with its task, after its namespace and rules")
	}
	return h.cg.prepare(ctx, req)
}

func (h helper) ReleaseSandbox(ctx context.Context, req *rootdpb.ReleaseSandboxRequest) (*rootdpb.ReleaseSandboxResponse, error) {
	resp, err := h.releaseSandbox(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_ReleaseSandbox_FullMethodName, resp, err)
}

// releaseSandbox hands the files part to its own handler (container.go),
// alone, and every other request to the firewall's.
func (h helper) releaseSandbox(ctx context.Context, req *rootdpb.ReleaseSandboxRequest) (*rootdpb.ReleaseSandboxResponse, error) {
	if slices.Contains(req.GetParts(), rootdpb.PartFiles) {
		return h.releaseContainer(ctx, req)
	}
	if req.GetContainerId() != "" {
		if err := noUnknownFields(req); err != nil {
			return nil, err
		}
		return nil, badRequest("root helper: a container named without the files part")
	}
	if h.fw == nil {
		if err := noUnknownFields(req); err != nil {
			return nil, err
		}
		return nil, errSkew("root helper: this helper serves ReleaseSandbox's files part only; it has no network configuration")
	}
	return h.fw.release(ctx, req)
}

func (h helper) BridgeProbe(ctx context.Context, req *rootdpb.BridgeProbeRequest) (*rootdpb.BridgeProbeResponse, error) {
	if h.eg == nil {
		return nil, noNetwork(rootdpb.FeatureBridgeProbe)
	}
	resp, err := h.eg.bridgeProbe(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_BridgeProbe_FullMethodName, resp, err)
}

func (h helper) MatchProcess(ctx context.Context, req *rootdpb.MatchProcessRequest) (*rootdpb.MatchProcessResponse, error) {
	if h.eg == nil {
		return nil, noNetwork(rootdpb.FeatureMatchProcess)
	}
	resp, err := h.eg.matchProcess(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_MatchProcess_FullMethodName, resp, err)
}

func (h helper) HostPort(ctx context.Context, req *rootdpb.HostPortRequest) (*rootdpb.HostPortResponse, error) {
	if h.hp == nil {
		return nil, noNetwork(rootdpb.FeatureHostPort)
	}
	resp, err := h.hp.hostPort(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_HostPort_FullMethodName, resp, err)
}

func (h helper) EnsureHostFiles(ctx context.Context, req *rootdpb.EnsureHostFilesRequest) (*rootdpb.EnsureHostFilesResponse, error) {
	unlock, err := h.locks.lock(ctx, containerKey(req.GetContainerId()))
	var resp *rootdpb.EnsureHostFilesResponse
	if err == nil {
		resp, err = h.files.ensureHostFiles(req)
		unlock()
	}
	return answer(ctx, h, rootdpb.RootHelper_EnsureHostFiles_FullMethodName, resp, err)
}

func (h helper) EnsureTaskFIFOs(ctx context.Context, req *rootdpb.EnsureTaskFIFOsRequest) (*rootdpb.EnsureTaskFIFOsResponse, error) {
	unlock, err := h.locks.lock(ctx, containerKey(req.GetContainerId()))
	var resp *rootdpb.EnsureTaskFIFOsResponse
	if err == nil {
		resp, err = h.files.ensureTaskFIFOs(req)
		unlock()
	}
	return answer(ctx, h, rootdpb.RootHelper_EnsureTaskFIFOs_FullMethodName, resp, err)
}

func (h helper) EnsureRunscConfig(ctx context.Context, req *rootdpb.EnsureRunscConfigRequest) (*rootdpb.EnsureRunscConfigResponse, error) {
	resp, err := h.files.ensureRunscConfig(req)
	return answer(ctx, h, rootdpb.RootHelper_EnsureRunscConfig_FullMethodName, resp, err)
}

func (h helper) EnsureReadySocket(ctx context.Context, req *rootdpb.EnsureReadySocketRequest) (*rootdpb.EnsureReadySocketResponse, error) {
	unlock, err := h.locks.lock(ctx, containerKey(req.GetContainerId()))
	var resp *rootdpb.EnsureReadySocketResponse
	if err == nil {
		resp, err = h.files.ensureReadySocket(req)
		unlock()
	}
	return answer(ctx, h, rootdpb.RootHelper_EnsureReadySocket_FullMethodName, resp, err)
}

func (h helper) RemoveContainerFiles(ctx context.Context, req *rootdpb.RemoveContainerFilesRequest) (*rootdpb.RemoveContainerFilesResponse, error) {
	unlock, err := h.locks.lock(ctx, containerKey(req.GetContainerId()))
	var resp *rootdpb.RemoveContainerFilesResponse
	if err == nil {
		resp, err = h.files.removeContainerFiles(req)
		unlock()
	}
	return answer(ctx, h, rootdpb.RootHelper_RemoveContainerFiles_FullMethodName, resp, err)
}

func (h helper) EnsureHostNetwork(ctx context.Context, _ *rootdpb.EnsureHostNetworkRequest) (*rootdpb.EnsureHostNetworkResponse, error) {
	if h.net == nil {
		return nil, noNetwork(rootdpb.FeatureEnsureHostNetwork)
	}
	resp, err := h.net.ensureHost()
	return answer(ctx, h, rootdpb.RootHelper_EnsureHostNetwork_FullMethodName, resp, err)
}

func (h helper) RealizeNetns(ctx context.Context, req *rootdpb.RealizeNetnsRequest) (*rootdpb.RealizeNetnsResponse, error) {
	if h.net == nil {
		return nil, noNetwork(rootdpb.FeatureRealizeNetns)
	}
	resp, err := h.net.realize(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_RealizeNetns_FullMethodName, resp, err)
}

func (h helper) RemoveNetns(ctx context.Context, req *rootdpb.RemoveNetnsRequest) (*rootdpb.RemoveNetnsResponse, error) {
	if h.net == nil {
		return nil, noNetwork(rootdpb.FeatureRemoveNetns)
	}
	resp, err := h.net.remove(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_RemoveNetns_FullMethodName, resp, err)
}

func (h helper) DisableNetnsIPv6(ctx context.Context, req *rootdpb.DisableNetnsIPv6Request) (*rootdpb.DisableNetnsIPv6Response, error) {
	if h.net == nil {
		return nil, noNetwork(rootdpb.FeatureDisableNetnsIPv6)
	}
	resp, err := h.net.disableIPv6(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_DisableNetnsIPv6_FullMethodName, resp, err)
}

func (h helper) NetnsAddrs(ctx context.Context, req *rootdpb.NetnsAddrsRequest) (*rootdpb.NetnsAddrsResponse, error) {
	if h.net == nil {
		return nil, noNetwork(rootdpb.FeatureNetnsAddrs)
	}
	resp, err := h.net.addrs(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_NetnsAddrs_FullMethodName, resp, err)
}

func (h helper) MountExternal(ctx context.Context, req *rootdpb.MountExternalRequest) (*rootdpb.MountExternalResponse, error) {
	if h.mc == nil {
		return nil, noMounts(rootdpb.FeatureMountExternal)
	}
	resp, err := h.mc.mountExternal(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_MountExternal_FullMethodName, resp, err)
}

func (h helper) UnmountExternal(ctx context.Context, req *rootdpb.UnmountExternalRequest) (*rootdpb.UnmountExternalResponse, error) {
	if h.mc == nil {
		return nil, noMounts(rootdpb.FeatureUnmountExternal)
	}
	resp, err := h.mc.unmountExternal(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_UnmountExternal_FullMethodName, resp, err)
}

func (h helper) SweepExternalMounts(ctx context.Context, req *rootdpb.SweepExternalMountsRequest) (*rootdpb.SweepExternalMountsResponse, error) {
	if h.mc == nil {
		return nil, noMounts(rootdpb.FeatureSweepExternalMounts)
	}
	resp, err := h.mc.sweep(req)
	return answer(ctx, h, rootdpb.RootHelper_SweepExternalMounts_FullMethodName, resp, err)
}

func (h helper) ReclaimVolume(ctx context.Context, req *rootdpb.ReclaimVolumeRequest) (*rootdpb.ReclaimVolumeResponse, error) {
	if h.rc == nil {
		return nil, status.Errorf(codes.Unimplemented, "root helper %s: ReclaimVolume needs platform volumes on NFS (SB_PLATFORM_VOLUMES_BACKEND=nfs) in its own settings", version.Version)
	}
	resp, err := h.rc.reclaim(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_ReclaimVolume_FullMethodName, resp, err)
}

// noMounts answers a mount call on a helper with no mount user, as one it
// lacks, which is what Version told the agent.
func noMounts(call string) error {
	return status.Errorf(codes.Unimplemented, "root helper %s: %s needs a mount user (SB_ROOTD_MOUNT_USER) this node does not have", version.Version, call)
}

func (h helper) PrepareHost(ctx context.Context, req *rootdpb.PrepareHostRequest) (*rootdpb.PrepareHostResponse, error) {
	if h.hc == nil {
		return nil, noHosts(rootdpb.FeaturePrepareHost)
	}
	resp, err := h.hc.prepareHost(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_PrepareHost_FullMethodName, resp, err)
}

func (h helper) SpawnHost(ctx context.Context, req *rootdpb.SpawnHostRequest) (*rootdpb.SpawnHostResponse, error) {
	if h.hc == nil {
		return nil, noHosts(rootdpb.FeatureSpawnHost)
	}
	resp, err := h.hc.spawnHost(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SpawnHost_FullMethodName, resp, err)
}

func (h helper) StopHost(ctx context.Context, req *rootdpb.StopHostRequest) (*rootdpb.StopHostResponse, error) {
	if h.hc == nil {
		return nil, noHosts(rootdpb.FeatureStopHost)
	}
	resp, err := h.hc.stopHost(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_StopHost_FullMethodName, resp, err)
}

func (h helper) ListHosts(ctx context.Context, req *rootdpb.ListHostsRequest) (*rootdpb.ListHostsResponse, error) {
	if h.hc == nil {
		return nil, noHosts(rootdpb.FeatureListHosts)
	}
	resp, err := h.hc.listHosts(req)
	return answer(ctx, h, rootdpb.RootHelper_ListHosts_FullMethodName, resp, err)
}

func (h helper) SetHostLimits(ctx context.Context, req *rootdpb.SetHostLimitsRequest) (*rootdpb.SetHostLimitsResponse, error) {
	if h.hc == nil {
		return nil, noHosts(rootdpb.FeatureSetHostLimits)
	}
	resp, err := h.hc.setHostLimits(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SetHostLimits_FullMethodName, resp, err)
}

func (h helper) EnsureTap(ctx context.Context, req *rootdpb.EnsureTapRequest) (*rootdpb.EnsureTapResponse, error) {
	if h.tc == nil {
		return nil, noFirecracker(rootdpb.FeatureEnsureTap)
	}
	resp, err := h.tc.ensureTap(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_EnsureTap_FullMethodName, resp, err)
}

func (h helper) RemoveTap(ctx context.Context, req *rootdpb.RemoveTapRequest) (*rootdpb.RemoveTapResponse, error) {
	if h.tc == nil {
		return nil, noFirecracker(rootdpb.FeatureRemoveTap)
	}
	resp, err := h.tc.removeTap(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_RemoveTap_FullMethodName, resp, err)
}

func (h helper) MakeFilesystem(ctx context.Context, req *rootdpb.MakeFilesystemRequest) (*rootdpb.MakeFilesystemResponse, error) {
	fc := h.hc.firecracker()
	if fc == nil {
		return nil, noFirecracker(rootdpb.FeatureMakeFilesystem)
	}
	resp, err := fc.makeFilesystem(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_MakeFilesystem_FullMethodName, resp, err)
}

func (h helper) EnsureGuestFirewall(ctx context.Context, _ *rootdpb.EnsureGuestFirewallRequest) (*rootdpb.EnsureGuestFirewallResponse, error) {
	if h.gf == nil {
		return nil, noFirecracker(rootdpb.FeatureEnsureGuestFirewall)
	}
	resp, err := h.gf.ensure(ctx)
	return answer(ctx, h, rootdpb.RootHelper_EnsureGuestFirewall_FullMethodName, resp, err)
}

func (h helper) SetGuestNodeGuard(ctx context.Context, req *rootdpb.SetNodeGuardRequest) (*rootdpb.SetNodeGuardResponse, error) {
	if h.gf == nil {
		return nil, noFirecracker(rootdpb.FeatureSetGuestNodeGuard)
	}
	resp, err := h.gf.setNodeGuard(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SetGuestNodeGuard_FullMethodName, resp, err)
}

func (h helper) SetGuestEgressFloor(ctx context.Context, req *rootdpb.SetEgressFloorRequest) (*rootdpb.SetEgressFloorResponse, error) {
	if h.gf == nil {
		return nil, noFirecracker(rootdpb.FeatureSetGuestEgressFloor)
	}
	resp, err := h.gf.setFloor(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_SetGuestEgressFloor_FullMethodName, resp, err)
}

func (h helper) GuestRules(ctx context.Context, req *rootdpb.GuestRulesRequest) (*rootdpb.GuestRulesResponse, error) {
	if h.gf == nil {
		return nil, noFirecracker(rootdpb.FeatureGuestRules)
	}
	resp, err := h.gf.rules(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_GuestRules_FullMethodName, resp, err)
}

func (h helper) ShareFirecrackerFiles(ctx context.Context, req *rootdpb.FirecrackerFilesRequest) (*rootdpb.FirecrackerFilesResponse, error) {
	if h.hc.firecracker() == nil {
		return nil, noFirecracker(rootdpb.FeatureShareFirecrackerFiles)
	}
	resp, err := h.hc.shareFirecrackerFiles(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_ShareFirecrackerFiles_FullMethodName, resp, err)
}

func (h helper) HandOutFirecrackerFiles(ctx context.Context, req *rootdpb.FirecrackerFilesRequest) (*rootdpb.FirecrackerFilesResponse, error) {
	if h.hc.firecracker() == nil {
		return nil, noFirecracker(rootdpb.FeatureHandOutFirecrackerFiles)
	}
	resp, err := h.hc.handOutFirecrackerFiles(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_HandOutFirecrackerFiles_FullMethodName, resp, err)
}

func (h helper) GrantWasmMounts(ctx context.Context, req *rootdpb.GrantWasmMountsRequest) (*rootdpb.GrantWasmMountsResponse, error) {
	if h.wm == nil {
		return nil, status.Errorf(codes.Unimplemented, "root helper %s: %s needs a mount user and WASM hosts in its own settings",
			version.Version, rootdpb.FeatureGrantWasmMounts)
	}
	resp, err := h.wm.grant(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_GrantWasmMounts_FullMethodName, resp, err)
}

func (h helper) CheckpointMove(ctx context.Context, req *rootdpb.CheckpointMoveRequest) (*rootdpb.CheckpointMoveResponse, error) {
	if h.mv == nil {
		return nil, noMoves(rootdpb.FeatureCheckpointMove)
	}
	resp, err := h.mv.checkpoint(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_CheckpointMove_FullMethodName, resp, err)
}

// ExportMove is a stream, which the unary interceptor's field check does
// not see: it checks its one request itself.
func (h helper) ExportMove(req *rootdpb.ExportMoveRequest, stream grpc.ServerStreamingServer[rootdpb.MoveChunk]) error {
	if h.mv == nil {
		return noMoves(rootdpb.FeatureExportMove)
	}
	ctx := stream.Context()
	err := noUnknownFields(req)
	if err == nil {
		err = h.mv.export(ctx, req, stream.Send)
	}
	_, err = answer(ctx, h, rootdpb.RootHelper_ExportMove_FullMethodName, struct{}{}, err)
	return err
}

func (h helper) ImportMove(stream grpc.ClientStreamingServer[rootdpb.ImportMoveRequest, rootdpb.ImportMoveResponse]) error {
	if h.mv == nil {
		return noMoves(rootdpb.FeatureImportMove)
	}
	ctx := stream.Context()
	resp, err := h.mv.importBundle(ctx, stream.Recv)
	if resp, err = answer(ctx, h, rootdpb.RootHelper_ImportMove_FullMethodName, resp, err); err != nil {
		return err
	}
	return stream.SendAndClose(resp)
}

func (h helper) StagedMove(ctx context.Context, req *rootdpb.StagedMoveRequest) (*rootdpb.StagedMoveResponse, error) {
	if h.mv == nil {
		return nil, noMoves(rootdpb.FeatureStagedMove)
	}
	resp, err := h.mv.staged(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_StagedMove_FullMethodName, resp, err)
}

func (h helper) DropMove(ctx context.Context, req *rootdpb.DropMoveRequest) (*rootdpb.DropMoveResponse, error) {
	if h.mv == nil {
		return nil, noMoves(rootdpb.FeatureDropMove)
	}
	resp, err := h.mv.drop(ctx, req)
	return answer(ctx, h, rootdpb.RootHelper_DropMove_FullMethodName, resp, err)
}

// noMoves answers a move call on a helper whose settings take no gVisor
// checkpoint moves, as one it lacks, which is what Version told the agent.
func noMoves(call string) error {
	return status.Errorf(codes.Unimplemented, "root helper %s: %s needs gVisor checkpoint moves (SB_GVISOR_CHECKPOINT_MOVES) in its own settings", version.Version, call)
}

// noFirecracker answers a Firecracker call on a helper whose settings run
// no Firecracker, as one it lacks, which is what Version told the agent.
func noFirecracker(call string) error {
	return status.Errorf(codes.Unimplemented, "root helper %s: %s needs Firecracker (SB_ENABLE_FIRECRACKER) in its own settings", version.Version, call)
}

// noNetwork answers a network call on a helper with no network
// configuration as one it lacks, which is what Version told the agent.
func noNetwork(call string) error {
	return status.Errorf(codes.Unimplemented, "root helper %s: %s needs a CNI configuration this helper was not given", version.Version, call)
}

// answer turns a call's error into its status. A refused request is
// reported (the agent only sends what its own code built, so each refusal
// means drift or a broken agent) and keeps its own code, with its reason
// as a rootdpb.HelperRefused detail for the agent to record; any other
// failure is the helper's, logged here and answered Internal.
func answer[T any](ctx context.Context, h helper, method string, resp T, err error) (T, error) {
	var zero T
	var fe *fileError
	switch {
	case err == nil:
		return resp, nil
	case errors.As(err, &fe):
		if fe.reason == "" {
			return zero, status.Error(fe.code, fe.msg)
		}
		h.onRefusal(ctx, Refusal{Method: method, Reason: fe.reason, Detail: fe.msg})
		return zero, rootdpb.Refused(fe.code, fe.reason, fe.msg)
	case ctx.Err() != nil:
		// Its caller gave up, or its deadline passed, and the call stopped
		// where it was (its child processes with it): not the helper's
		// failure. The agent cleans up after a call it gave up on.
		h.log.Warn("root helper: call ended by its caller", "call", method, "error", err)
		return zero, status.FromContextError(ctx.Err()).Err()
	}
	h.log.Error("root helper: call failed", "call", method, "error", err)
	return zero, status.Error(codes.Internal, err.Error())
}
