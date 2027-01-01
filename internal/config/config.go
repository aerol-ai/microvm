package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/hostuser"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/identitywire"

	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
)

// snapshotRetentionSuffixPattern validates SB_SNAPSHOT_PUSH_TAG_SUFFIX. It
// mirrors AOCR's reaper suffix grammar (`--(ttl|idle)-<dur>`); the duration
// token is left to the registry to accept or reject, so a typo fails at boot
// rather than silently pushing an un-reaped tag.
var snapshotRetentionSuffixPattern = regexp.MustCompile(`^--(ttl|idle)-[a-z0-9]+$`)

const (
	defaultToolboxPort           = 2280
	minEnterpriseCredentialBytes = 32
)

// DefaultAuditWasmSpillMaxBytes is SB_AUDIT_WASM_SPILL_MAX_BYTES's
// default: 1 GiB, room for 256 WASM workers each at its own 4 MiB cap
// (auditlog.WorkerSpillMaxBytes) while the audit ingest is out of reach.
const DefaultAuditWasmSpillMaxBytes int64 = 1 << 30

// DefaultContainerdRunDir is the single source of truth for the containerd
// per-sandbox host-file workdir default (resolv.conf, hosts, task logs).
// Referenced by both Load() and the containerd driver's FromDaemonConfig so
// the default cannot drift between the two layers.
const DefaultContainerdRunDir = "/var/lib/sandboxd/containerd"

// DefaultWasmWorkerID is the uid and gid WASM workers drop to by default:
// in the gap between what adduser hands out (to 59999) and systemd's
// dynamic users (from 61184), below container subordinate ids (from
// 100000), and not Kubernetes' 65532.
const DefaultWasmWorkerID = 61000

// DefaultIsolateJailID is the uid and gid a jailed workerd drops to by
// default: the next id after the WASM workers', in the same gap. It was
// 1000, the first login user on most cloud images ("ubuntu", "ec2-user",
// usually with sudo), who could then read a dumpable workerd's /proc
// files and memory, and whom an escaped workerd would run as.
const DefaultIsolateJailID = 61001

// DefaultJailerID is the uid and gid the Firecracker jailer runs every VM
// as when SB_JAILER_UID and SB_JAILER_GID are unset: the next id after the
// V8 jail's, in the same gap. It was 1000, the first login user on most
// cloud images (#2460). The installers write a user of their own,
// sandboxd-jailer, so this is for a node whose settings name none. A VM
// started under the old default keeps running as 1000 until it stops;
// every file a new VM reads is given to the jailer's ids when it is
// staged, so templates and snapshots made under 1000 start under this.
const DefaultJailerID = 61002

// MaxUnixID is the largest uid or gid a process can have: ids are 32 bits,
// and 4294967295 is (uid_t)-1, which setresuid and setresgid read as
// "leave this id as it is". A bigger id would load here and then fail at
// the first drop to it. An int64, so it builds where int is 32 bits.
const MaxUnixID int64 = 4294967294

// isolateUserFiles are the user and group files the jail user check reads
// (tests point it elsewhere).
var isolateUserFiles = hostuser.HostFiles()

// IsolateJailPeer is another user that runs code on this node: the WASM
// workers, or the jailer every Firecracker VM runs as. The V8 jail user
// shares neither its uid nor its gid with them, and the WASM workers none
// with the jailer (CheckWasmWorkerPeers). The same uid could signal the
// other's processes and read their files. The same gid reaches what each
// shares with its group: every V8 group's run folder is 0770 to the jail's
// gid (pkg/isolate RootJail), and each VM's files are 0640 to the
// jailer's gid. 0 is no such id: each side refuses root first.
type IsolateJailPeer struct {
	// Who names the user ("the WASM workers'"), Source the settings or
	// the pick its ids come from.
	Who, Source string
	// MoveUID and MoveGID say how to give the peer another uid or gid
	// ("set SB_WASM_WORKER_GID to another id"): the step when the jail is
	// already at its default, where moving the jail cannot help.
	MoveUID, MoveGID string
	UID, GID         int
}

// CheckIsolateJailPeers refuses a V8 jail uid or gid that one of peers
// has too, naming the first such peer. pkg/daemon calls it again once
// single mode has picked the jailer's user.
func CheckIsolateJailPeers(jailUID, jailGID int, peers ...IsolateJailPeer) error {
	return v8JailUser.checkPeers(jailUID, jailGID, peers)
}

// CheckWasmWorkerPeers refuses a WASM worker uid or gid that one of peers
// (the Firecracker jailer) has too (#2364). pkg/daemon calls it again once
// single mode has picked the jailer's user.
func CheckWasmWorkerPeers(workerUID, workerGID int, peers ...IsolateJailPeer) error {
	return wasmWorkerUser.checkPeers(workerUID, workerGID, peers)
}

// sandboxUser is a runtime's user that shares no id with its peers: its
// settings and their default, and words for the refusal.
type sandboxUser struct {
	uidSetting, gidSetting string
	def                    int
	sandbox                string // whose escape runs as it
	groupShares            string // what the two sides share with their groups
}

var (
	v8JailUser     = sandboxUser{"SB_ISOLATE_JAIL_UID", "SB_ISOLATE_JAIL_GID", DefaultIsolateJailID, "a V8 sandbox", "every V8 group's sockets or a VM's files"}
	wasmWorkerUser = sandboxUser{"SB_WASM_WORKER_UID", "SB_WASM_WORKER_GID", DefaultWasmWorkerID, "a WASM sandbox", "every VM's files"}
)

// checkPeers refuses uid or gid when one of peers has it too, naming the
// first such peer and the next step.
func (u sandboxUser) checkPeers(uid, gid int, peers []IsolateJailPeer) error {
	for _, p := range peers {
		if p.UID != 0 && p.UID == uid {
			return fmt.Errorf("%s=%d is %s uid (%s): an escape from %s or from them could signal the other's processes and read their files; %s",
				u.uidSetting, uid, p.Who, p.Source, u.sandbox, u.move(u.uidSetting, uid, p.MoveUID))
		}
		if p.GID != 0 && p.GID == gid {
			return fmt.Errorf("%s=%d is %s gid (%s): an escape from %s or from them could reach what the other shares with its group, such as %s; %s",
				u.gidSetting, gid, p.Who, p.Source, u.sandbox, u.groupShares, u.move(u.gidSetting, gid, p.MoveGID))
		}
	}
	return nil
}

// move is the next step for an id a peer has too: move setting back to its
// default or, when it is already there, the peer (move).
func (u sandboxUser) move(setting string, id int, move string) string {
	if id == u.def {
		return fmt.Sprintf("%s is at its default %d, so %s", setting, u.def, move)
	}
	return fmt.Sprintf("leave %s unset for its default %d, or %s", setting, u.def, move)
}

// FirecrackerJailerPeer is the jailer as SB_JAILER_UID/SB_JAILER_GID set
// it. pkg/daemon names its own pick in place of these.
func FirecrackerJailerPeer(cfg Config) IsolateJailPeer {
	return IsolateJailPeer{Who: "the Firecracker jailer's", Source: "SB_JAILER_UID/SB_JAILER_GID",
		MoveUID: "set SB_JAILER_UID to another id", MoveGID: "set SB_JAILER_GID to another id", UID: cfg.JailerUID, GID: cfg.JailerGID}
}

// checkIsolateJailUser refuses a jail user that shares an id with one of
// peers (CheckIsolateJailPeers), or that is not a system user of its own
// on this host (hostuser: root, a login shell, an admin group such as
// docker, a login user's group).
func checkIsolateJailUser(uid, gid int, peers ...IsolateJailPeer) error {
	if err := CheckIsolateJailPeers(uid, gid, peers...); err != nil {
		return err
	}
	db, err := hostuser.Read(isolateUserFiles)
	if err != nil {
		return fmt.Errorf("SB_ISOLATE_JAIL_UID=%d: cannot check that it is a system user of its own: %w", uid, err)
	}
	if why := db.Problems(uid, gid); len(why) > 0 {
		return fmt.Errorf("SB_ISOLATE_JAIL_UID=%d SB_ISOLATE_JAIL_GID=%d: %s. Every jailed workerd runs as this user, so whoever logs in as it, or has root through its groups, could read a jailed workerd's files and memory, and an escaped workerd would run as them. "+
			"It must be a system user of its own: not root, no login shell, in no group that gives root rights (%s), and no group of a user who can log in. "+
			"Use the sandboxd-isolate user install.sh --with-isolate makes, or leave SB_ISOLATE_JAIL_UID and SB_ISOLATE_JAIL_GID unset for their default %d",
			uid, gid, strings.Join(why, "; "), hostuser.AdminGroupList, DefaultIsolateJailID)
	}
	// Ids that pass the checks above can still be another system user's,
	// such as the egress gateway's aerolvm-egress: an escaped workerd
	// running as it could signal or trace the gateway and get past the
	// egress rules. A user in the jail's group could open every V8 group's
	// run folder. Allowed: no entry (the chart's ids), or the jail's own
	// name.
	if why, byUID := db.OtherNames(uid, gid, hostuser.V8JailName); len(why) > 0 {
		step := "Use the " + hostuser.V8JailName + " user install.sh --with-isolate makes (with ids of its own when " + strconv.Itoa(DefaultIsolateJailID) + " is taken)"
		if uid != DefaultIsolateJailID || gid != DefaultIsolateJailID {
			step += fmt.Sprintf(", or leave SB_ISOLATE_JAIL_UID and SB_ISOLATE_JAIL_GID unset for their default %d", DefaultIsolateJailID)
		}
		return fmt.Errorf("SB_ISOLATE_JAIL_UID=%d SB_ISOLATE_JAIL_GID=%d: %s. %s "+
			"The V8 jail's ids must be ones that no other user or group has, or %s's. %s", uid, gid, strings.Join(why, "; "), hostuser.OtherNamesHarm(byUID), hostuser.V8JailName, step)
	}
	return nil
}

// DefaultRootdSocket is the root helper's socket (internal/rootclient's
// DefaultSocket, which pkg/daemon's tests pin it to).
const DefaultRootdSocket = "/run/aerolvm-rootd/sock/root.sock"

// DefaultAuditDeletedAwaitMax is SB_AUDIT_DELETED_AWAIT_MAX's default: the
// most delete records a remote cell keeps for nodes that have not
// confirmed their destroy. Sized so the worst case, the records plus the
// copy a snapshot takes of them, stays under about 128 MiB of memory on
// each server (measured in temp-benchmark/delete-proof-mem; the PR that
// added it has the numbers).
const DefaultAuditDeletedAwaitMax = 100_000

// MaxAuditDeletedAwaitMax bounds SB_AUDIT_DELETED_AWAIT_MAX: ten times the
// default, over 1 GiB of memory on each server at the cap.
const MaxAuditDeletedAwaitMax = 1_000_000

// Build-context unpackers (internal/runtime/containerd, plans/
// security-gaps-m1-m4.md §3.4 Q3) each run as their own uid and gid, the
// same number, taken from BuildContextIDCount ids starting at
// SB_CONTAINERD_BUILD_CONTEXT_ID_BASE. A uid of its own is what keeps every
// other process on the host, other unpackers included, out of an unpacker's
// /proc entries; a shared uid (nobody, say) does not. The default sits in the
// range systemd leaves unused (above its container ranges, below 2^31), far
// from login users (1000+), nobody (65534), /etc/subuid ranges (100000+)
// and Kubernetes user-namespace pods. The ids need no account.
const (
	DefaultBuildContextIDBase = 2_000_000_000
	// BuildContextIDCount is also the most unpacks that run at once on a
	// node; more wait their turn. An unpack holds its id for milliseconds.
	BuildContextIDCount = 64
	// minBuildContextIDBase keeps the range above the 16-bit ids, where
	// host accounts and nobody live.
	minBuildContextIDBase = 65536
	// maxBuildContextID is the highest valid id ((uid_t)-1 is "no id").
	maxBuildContextID = math.MaxUint32 - 1
)

// Rootless BuildKit (plans/security-gaps-m1-m4.md §3.5 PR 10b, eng review
// D14). DefaultBuildKitRootlessAddr is where install.sh's rootless
// buildkit.service listens; DefaultBuildMaxImageBytes bounds the OCI archive
// one rootless build hands sandboxd.
const (
	DefaultBuildKitRootlessAddr       = "unix:///run/aerolvm-buildkit/buildkitd.sock"
	DefaultBuildMaxImageBytes   int64 = 16 << 30
)

// NodeRole values for SB_NODE_ROLE. The role partitions which components a
// cluster-mode daemon runs (Raft voter promotion, sandbox worker work, public
// ingress reconciler). Default is NodeRoleMixed — every node runs every
// component, matching pre-role behavior bit-for-bit. The split exists so a
// 200-worker cluster doesn't have 200 Raft voters and 200 nodes each holding
// a 10K-route public ingress table; see plans/data-plane-load-balancer.md.
//
// SB_NODE_ROLE accepts either a single token or a comma-separated combination
// of base roles, e.g. "worker,ingress" for a data-plane edge node or
// "server,ingress" for a control + ingress node. NodeRoleMixed remains the
// shorthand for "server,worker,ingress" and may not be combined with anything
// else. Runtime topology validation keeps mixed and hybrid-role nodes as a
// small-cluster convenience only; clusters above 10 live nodes must use
// dedicated server, worker, and ingress roles.
const (
	NodeRoleServer  = "server"
	NodeRoleWorker  = "worker"
	NodeRoleIngress = "ingress"
	NodeRoleMixed   = "mixed"
)

// Isolate-group granularity values (plans/isolate-runtime.md §2.1): the unit
// of sandboxes that shares one workerd OS process. per-tenant is the default
// security posture; per-sandbox is the hostile-code tier.
const (
	IsolateGroupPerTenant  = "per-tenant"
	IsolateGroupPerSandbox = "per-sandbox"
)

func validNodeRoles() []string {
	return []string{NodeRoleServer, NodeRoleWorker, NodeRoleIngress, NodeRoleMixed}
}

// parseNodeRoles splits raw on commas, lowercases and trims each segment,
// dedupes, and validates each token against the whitelist. It returns the
// sorted, deduped role set; an empty raw returns an empty slice (caller
// substitutes the default). The mixed token may not appear alongside any
// other role: it already means all three and combining it is almost always a
// misconfiguration, so we surface it at boot.
func parseNodeRoles(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[string]bool, len(parts))
	roles := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.ToLower(strings.TrimSpace(p))
		if tok == "" {
			return nil, fmt.Errorf("invalid SB_NODE_ROLE=%q: empty token (check for stray commas)", raw)
		}
		switch tok {
		case NodeRoleServer, NodeRoleWorker, NodeRoleIngress, NodeRoleMixed:
		default:
			return nil, fmt.Errorf("invalid SB_NODE_ROLE token %q in %q (allowed: %s)", tok, raw, strings.Join(validNodeRoles(), ", "))
		}
		if seen[tok] {
			continue
		}
		seen[tok] = true
		roles = append(roles, tok)
	}
	if seen[NodeRoleMixed] && len(roles) > 1 {
		return nil, fmt.Errorf("invalid SB_NODE_ROLE=%q: %q is shorthand for %q+%q+%q and may not be combined with other roles",
			raw, NodeRoleMixed, NodeRoleServer, NodeRoleWorker, NodeRoleIngress)
	}
	sort.Strings(roles)
	return roles, nil
}

// canonicalNodeRole renders a parsed role set back to its canonical wire
// form. Single tokens stay as-is (so "worker" stays "worker"). Multi-role
// sets become comma-separated and sorted ("ingress,worker"). The empty input
// is the caller's signal to apply the NodeRoleMixed default.
func canonicalNodeRole(roles []string) string {
	if len(roles) == 0 {
		return ""
	}
	if len(roles) == 1 {
		return roles[0]
	}
	return strings.Join(roles, ",")
}

type Config struct {
	// EnterpriseMode enables a fail-fast production profile. It validates that
	// secret sealing, audit durability, resource isolation, and cluster mTLS
	// cannot be accidentally disabled. SB_ENTERPRISE_MODE.
	EnterpriseMode bool
	// RemoteUpgrade is SB_REMOTE_UPGRADE: whether this node accepts upgrade
	// commands over the API. Default true, false in enterprise mode unless
	// set (remote_upgrade.go).
	RemoteUpgrade bool
	// UpgradeDriver is SB_UPGRADE_DRIVER: empty, or "operator" when the
	// Kubernetes operator upgrades this node (remote_upgrade.go).
	UpgradeDriver string
	// UpgradeServeMBPS is SB_UPGRADE_SERVE_MBPS: the cap, in MB/s, on the
	// release-file copies one server serves to other nodes during a
	// rollout (CEO D15). Default DefaultUpgradeServeMBPS.
	UpgradeServeMBPS   int
	PATToken           string
	APIHost            string
	APIPort            int
	Domain             string
	PublicHost         string
	CaddyAdminURL      string
	CaddyServerID      string
	DBPath             string
	DockerNetwork      string
	ToolboxBinaryPath  string
	ToolboxMountPath   string
	ToolboxPort        int
	IdleTimeoutMinutes int
	// DBWALSizeLimit is the database's (DBPath) PRAGMA journal_size_limit,
	// in bytes (SB_DB_WAL_SIZE_LIMIT): the WAL is cut back to it after a
	// checkpoint. nil (unset, the default) keeps SQLite's own: never cut
	// back. A pointer so the zero Config means unset, not 0. See
	// store.WithWALSizeLimit for when to set it.
	DBWALSizeLimit *int64
	// DefaultDestroyIfIdleFor and MaxAge are server-wide default destroy
	// timers (SB_DEFAULT_DESTROY_IF_IDLE_FOR, SB_MAX_AGE; 0 = off, at most
	// 30 days), so a client that crashes before cleaning up cannot leak
	// sandboxes forever (plans/agent-sandbox-feature-parity.md L4). Like
	// SB_IDLE_TIMEOUT_MIN they apply only to a sandbox created with no
	// lifecycle timers of its own, and never touch one that has its own.
	DefaultDestroyIfIdleFor time.Duration
	MaxAge                  time.Duration
	// EnablePprof serves Go's profiler (net/http/pprof) at /debug/pprof/
	// to fleet.admin callers (SB_ENABLE_PPROF, default false; plans/agent-
	// sandbox-feature-parity.md O2). Off by default: a profile shows the
	// daemon's goroutines, heap and command line, and taking one costs CPU.
	EnablePprof                 bool
	CreateSandboxTimeoutSeconds int
	ContainerPrivileged         bool
	ResourceLimitsOff           bool
	// SandboxPidsLimit caps the processes and threads of each container
	// sandbox (SB_SANDBOX_PIDS_LIMIT, default 4096; 0 is unlimited). Without
	// it one sandbox's fork bomb exhausts the node for every tenant. A gVisor
	// sandbox is capped inside its own kernel instead, at this or one task
	// per MiB of its memory if lower, and its host cgroup gets the room the
	// sentry needs at that cap (pkg/gvisorpids).
	SandboxPidsLimit int
	// SandboxInterconnect lets sandboxes on one node connect to each other
	// (SB_SANDBOX_INTERCONNECT, default false). Isolated by default: one
	// tenant's sandbox cannot reach another's listeners.
	SandboxInterconnect bool
	// SandboxNodePortsAllow are node ports every sandbox on this node may
	// reach on top of the node guard's own allowlist
	// (SB_SANDBOX_NODE_PORTS_ALLOW, default empty; refused in enterprise
	// mode). Sandboxes are default-denied from the node they run on.
	SandboxNodePortsAllow []SandboxNodePort
	// SandboxNodeIngressClosed keeps 80 and 443 closed to sandboxes on an
	// ingress node (SB_SANDBOX_NODE_INGRESS=false; default open). On a
	// server the internet reaches those ports on its own address anyway, so
	// a sandbox may too. In a Kubernetes pod the internet reaches them
	// through a Service, and a sandbox's own traffic to the public name
	// leaves the pod; a direct path would skip the private-range block when
	// that Service is internal (C24).
	SandboxNodeIngressClosed bool
	// TCPExposeOff refuses expose_port protocol=tcp (SB_EXPOSE_TCP=false;
	// default on). A raw-TCP exposure answers with a host port on the
	// ingress, so it needs an ingress that publishes the host-port range.
	// The Helm chart's gateway Service publishes 443 and SSH only, so there
	// the URL reached nothing. protocol=tls rides the SNI route on 443 and
	// keeps working.
	TCPExposeOff bool
	// TCPPublicURLOff leaves a raw-TCP exposure's public address out of
	// every answer: public_url and host are empty, host_port stays
	// (SB_TCP_PUBLIC_URL=false; default on). The Helm chart sets it when
	// edge.exposeTCP opens raw TCP for clients inside the cluster: no
	// Service publishes the host-port range, so tcp://<domain>:<host_port>
	// reached nothing, and a client dials the pod's address on host_port
	// instead (#2072).
	TCPPublicURLOff bool
	// DiskLimitCheckInterval is how often the disk watchdog checks each
	// container sandbox's writable layer against its DiskGB
	// (SB_DISK_LIMIT_CHECK_INTERVAL, default 15s; 0 turns it off). The
	// engines do not enforce DiskGB on a stock root filesystem, so without
	// it one sandbox can fill the node's disk for every tenant.
	DiskLimitCheckInterval time.Duration
	// Runtime is the host default container runtime for new sandboxes.
	// Per-sandbox CreateSandboxRequest.Runtime overrides it. Allowed values
	// are "docker" (default), "gvisor", or "kata"; validation lives in Load().
	Runtime string
	// ContainerEngine selects the host daemon that realizes OCI sandboxes
	// (dockerd vs native containerd), or pod mode (kubepod: each sandbox a
	// Kubernetes pod; Kubepod below). SB_CONTAINER_ENGINE; default docker.
	ContainerEngine string
	// Kubepod is pod mode's settings, read only with
	// SB_CONTAINER_ENGINE=kubepod (kubepod.go).
	Kubepod KubepodConfig
	// PrivilegeMode is single (sandboxd does its root work itself, as root)
	// or split (sandboxd runs with no rights and the root helper does it,
	// plans/security-gaps-m1-m4.md D22). SB_PRIVILEGE_MODE; absent is
	// single, so an agent upgraded in place onto a node set up before the
	// setting keeps today's mode (D5).
	PrivilegeMode privmode.Mode
	// RootdSocket is the root helper's socket in split mode
	// (SB_ROOTD_SOCKET, the name the helper reads too).
	RootdSocket string
	// RootdWasmSocketDir is the root helper's folder for the WASM hosts'
	// sockets in split mode (SB_ROOTD_WASM_SOCKET_DIR, the name the helper
	// reads too): sandboxd dials each host there.
	RootdWasmSocketDir string
	// ContainerdSocket is the containerd gRPC socket used when
	// ContainerEngine=containerd. SB_CONTAINERD_SOCKET.
	ContainerdSocket string
	// ContainerdNamespace is the containerd namespace for aerolvm-managed
	// workloads. SB_CONTAINERD_NAMESPACE; default aerolvm.
	ContainerdNamespace string
	// ContainerdRunDir is the host workdir for per-sandbox host files
	// (resolv.conf, hosts, task logs). SB_CONTAINERD_RUN_DIR.
	ContainerdRunDir string
	// ContainerdCgroupParent, when set, is the cgroup (a path under the
	// cgroup v2 root, e.g. a Kubernetes worker pod's own group) that every
	// containerd-engine sandbox's cgroup is made under, as <parent>/<id>.
	// Unset keeps containerd's default, /<namespace>/<id> at the root of the
	// machine's tree. Inside a Kubernetes pod that default puts sandboxes
	// outside the pod's CPU and memory box (plans/kubernetes-v2-architecture.md
	// §8.3, C7; seen live in Phase 0 spike S1). SB_CONTAINERD_CGROUP_PARENT.
	ContainerdCgroupParent string
	// ContainerdCgroupParentFile is the file a Kubernetes worker's runtime
	// container writes ContainerdCgroupParent to each time it starts (its
	// supervisor, before it starts containerd). The parent is inside that
	// container's own cgroup, so it is new after each restart, and sandboxd
	// read it once, at its own start. With this set, privilege mode single
	// reads the file again on each new connection to containerd and stops,
	// for the kubelet to start it again, once it names another parent
	// (containerd cgroup_parent_moved.go). Split learns the same from its
	// root helper's handshake. SB_CONTAINERD_CGROUP_PARENT_FILE.
	ContainerdCgroupParentFile string
	// HostProcessCgroupParent is the cgroup (a path under the cgroup v2
	// root) that the sandboxes sandboxd starts itself are made under: WASM
	// workers, V8-isolate group hosts and their jail, Firecracker VMs. They
	// go there to outlive sandboxd, and the next one takes them over. Unset,
	// they go at the root of the machine's tree, as on a VM. It defaults to
	// SB_CONTAINERD_CGROUP_PARENT: in a Kubernetes worker pod that is the
	// runtime container's sandboxes group, inside the pod's box and its
	// sandbox memory cap (F10), and outside the agent container, whose
	// restart would otherwise kill them (C14). With it set, a worker that
	// runs these sandboxes needs a process namespace its own container does
	// not own (CheckHostProcessesOutliveAgent). SB_HOST_PROCESS_CGROUP_PARENT.
	HostProcessCgroupParent string
	// ContainerdLogDir overrides per-task log file placement; defaults to
	// ${ContainerdRunDir}/logs. SB_CONTAINERD_LOG_DIR.
	ContainerdLogDir string
	// ContainerdNativeNetnsPoolEnabled gates the CNI-backed native netns pool
	// for containerd creates (Phase 2). Default off — dockerd path unchanged.
	ContainerdNativeNetnsPoolEnabled bool
	// ContainerdDiskQuota enforces each sandbox's DiskGB as an XFS project
	// quota on its writable layer (C27 in plans/kubernetes-v2-architecture.md,
	// proven by spike S8). containerd's snapshots must sit on XFS mounted with
	// prjquota, on a volume nothing else uses project IDs on: a sandbox's
	// project ID is its overlay snapshot's number. SB_CONTAINERD_DISK_QUOTA.
	ContainerdDiskQuota bool
	// GvisorCheckpointMoves lets a decommission move a running gVisor
	// sandbox to another worker with its memory (C21 in
	// plans/kubernetes-v2-architecture.md): the source saves it with runsc
	// checkpoint, the target restores it through aerolvm-runsc, which only
	// the Kubernetes worker's runtime image installs. Off here; the chart
	// turns it on for workers, and off again is the kill switch (D-1): the
	// sandbox then takes the next §10.5 row. SB_GVISOR_CHECKPOINT_MOVES.
	GvisorCheckpointMoves bool
	// MoveCarriesAuditRecords makes every snapshot move (KVM Firecracker,
	// gVisor checkpoint) carry the sandbox's evidence records to its target:
	// attestation, token release, secret opens and the rest of the list in
	// pkg/auditlog (IsCarriedKind), so they outlive this node without an
	// audit export. A confidential sandbox's disk move always carries them;
	// this turns it on for the others. It costs each move one more durable
	// write, a witness ship and a few KB of bundle. The source decides; a
	// target imports whatever a bundle carries. SB_MOVE_CARRIES_AUDIT_RECORDS.
	// Default false.
	MoveCarriesAuditRecords bool
	// ContainerdNetnsPoolDepth is the number of slots the refiller keeps
	// pre-realized (CNI ADD done) for a fast warm-hit create. It is the WARM
	// target, NOT the total capacity — see ContainerdNetnsPoolSize.
	// SB_CONTAINERD_NETNS_POOL_DEPTH.
	ContainerdNetnsPoolDepth int
	// ContainerdNetnsPoolSize is the TOTAL number of netns slots seeded at boot
	// and therefore the ceiling on concurrent containerd sandboxes per node. It
	// is decoupled from the warm depth exactly like the firecracker TAP pool
	// (FirecrackerTapPoolSize is decoupled from the warm VMM depth): cold creates
	// reserve+realize any free slot up to this size, while the refiller only
	// pre-realizes ContainerdNetnsPoolDepth of them. Conflating the two (seeding
	// only `depth` slots) capped every node at 4 concurrent sandboxes.
	// SB_CONTAINERD_NETNS_POOL_SIZE.
	ContainerdNetnsPoolSize int
	// ContainerdCNIPluginDir locates CNI plugin binaries (default /opt/cni/bin).
	ContainerdCNIPluginDir string
	// ContainerdCNIConfPath is the bridge conflist used for ADD/DEL.
	ContainerdCNIConfPath string
	// ContainerdBridgeSubnet is the IPv4 range containerd sandboxes get
	// their addresses from (C3: a bank network may already use 10.88.0.0/16).
	// SB_CONTAINERD_BRIDGE_SUBNET. Empty here means "not set"; the daemon
	// resolves it at boot against the conflist (resolveContainerdBridgeSubnet)
	// and every user reads the resolved value.
	ContainerdBridgeSubnet string
	// ContainerdBuildKitAddr is the buildkitd control socket used for image
	// builds on the containerd engine (buildctl --addr). The bootstrap installs
	// buildkitd at the default socket with a containerd worker on the aerolvm
	// namespace. SB_CONTAINERD_BUILDKIT_ADDR.
	ContainerdBuildKitAddr string
	// ContainerdBuildContextIDBase is the first of the BuildContextIDCount
	// uids (and gids) image builds unpack their context tars as: a root
	// sandboxd re-execs itself as one of them, with no rights, so a bug in
	// the unpacking cannot write to the host as root. Nothing else on the
	// host may run as these ids. SB_CONTAINERD_BUILD_CONTEXT_ID_BASE.
	ContainerdBuildContextIDBase int
	// ContainerdBuildKitRootless sends image builds to a rootless buildkitd
	// (BuildKit's rootless mode, OCI worker). The build is exported as an
	// OCI archive, which sandboxd imports into containerd itself: through
	// the root helper's gate in privilege mode split, so sandboxd holds no
	// root-level socket. Off is today's buildkitd, root, whose containerd
	// worker writes the image straight into the store.
	// SB_CONTAINERD_BUILDKIT_ROOTLESS; absent follows the privilege mode:
	// on in split, the only way split builds, and off in single (eng review
	// D22: single is today's mode). Split with it set false fails boot.
	// A rootless buildkitd sees none of containerd's images: every FROM
	// comes from its registry, so a build from an image only this node has
	// (a snapshot, an earlier build) needs the root buildkitd.
	ContainerdBuildKitRootless bool
	// ContainerdBuildMaxImageBytes bounds the OCI archive one rootless build
	// exports: sandboxd stops reading, and the build fails, past it.
	// SB_CONTAINERD_BUILD_MAX_IMAGE_BYTES; default 16 GiB.
	ContainerdBuildMaxImageBytes int64
	// ContainerdNetnsPoolRefillInterval is the native netns pool's refill
	// backstop tick. A claim from the warm queue wakes the refiller at
	// once; the tick covers freed slots, failed refills and the retry of
	// slots parked as releasing.
	ContainerdNetnsPoolRefillInterval time.Duration
	// ContainerdPoolEnabled gates the warm containerd task pool (Phase 3).
	// SB_CONTAINERD_POOL_ENABLED.
	ContainerdPoolEnabled bool
	// ContainerdPoolDepth is warm slots per image key. SB_CONTAINERD_POOL_DEPTH.
	ContainerdPoolDepth int
	// ContainerdPoolImages is a comma-separated list of pinned warm targets.
	// SB_CONTAINERD_POOL_IMAGES.
	ContainerdPoolImages []string
	// ContainerdPoolMaxImages caps miss-driven warm targets (LRU).
	// SB_CONTAINERD_POOL_MAX_IMAGES.
	ContainerdPoolMaxImages int
	// ContainerdPoolIdleTTL reaps idle self-warmed targets.
	// SB_CONTAINERD_POOL_IDLE_TTL.
	ContainerdPoolIdleTTL time.Duration
	// ContainerdPoolRefillInterval tops up the warm pool.
	// SB_CONTAINERD_POOL_REFILL_INTERVAL.
	ContainerdPoolRefillInterval time.Duration
	AutoReconcile                bool
	EnableCaddy                  bool
	EnableNetworkRules           bool
	// AllowUnenforcedNetworkPolicy lets a container sandbox keep a network
	// policy (block-all, address lists, hostname rules, byte caps) on a node
	// whose host firewall is off (SB_ENABLE_NETWORK_RULES=false, or not a
	// Linux host), where nothing enforces it. Off, those creates and updates
	// are refused (501): a control the API accepts but does not enforce is
	// worse than one it refuses. For local development only; enterprise mode
	// refuses it. SB_ALLOW_UNENFORCED_NETWORK_POLICY.
	AllowUnenforcedNetworkPolicy bool
	// NetrulesBackend selects the RuleBackend for DOCKER-USER rules:
	// "netlink" (default, google/nftables) or "exec" (go-iptables). See
	// plans/warm-create-latency-tier1.md Phase 1. SB_NETRULES_BACKEND.
	NetrulesBackend string
	// EgressFQDNEnabled turns on hostname egress filtering through the
	// egress-gateway process (plans/egress-domain-filtering.md, CEO D25).
	// Inert until a sandbox uses a hostname rule. Off means hostname
	// policies get 501. SB_EGRESS_FQDN_ENABLED.
	EgressFQDNEnabled bool
	// EgressGatewaySocket is the gateway's UDS (SB_EGRESS_GATEWAY_SOCKET).
	EgressGatewaySocket string
	// EgressProcidSocket is where sandboxd answers the gateway's executable
	// lookups for per-binary rules (SB_EGRESS_PROCID_SOCKET); empty turns
	// them off (the rules' flows are then refused).
	EgressProcidSocket string
	// EgressGatewayUser is the gateway's system user, the only peer the
	// lookup socket answers (SB_EGRESS_GATEWAY_USER): a name, or "uid" or
	// "uid:gid" where the gateway runs in a container of its own (C6).
	EgressGatewayUser string
	// EgressOperatorFile is the private-cloud operator policy (§5.10,
	// SB_EGRESS_OPERATOR_FILE). Empty keeps today's behavior.
	EgressOperatorFile string
	// EgressBlockPrivateByDefault gives a container, gVisor or Firecracker
	// create that sets no egress policy a deny list of the private and
	// link-local ranges (RFC 1918, 169.254/16), with the sandbox's own DNS
	// resolvers left open, instead of no filter at all
	// (SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT, plans/agent-sandbox-feature-parity.md
	// T4). A create that sets any policy keeps its own. Off by default.
	EgressBlockPrivateByDefault bool
	// EgressDenyFloorCIDRs are addresses no sandbox may reach, whatever its
	// policy or egress profile allows: they join the cloud metadata
	// endpoints on the deny floor of every runtime (the host firewall, the
	// egress gateway, and the WASM and isolate dial guards). On Kubernetes
	// the API server's addresses go here (SB_EGRESS_DENY_FLOOR_CIDRS,
	// plans/kubernetes-v2-architecture.md C24). Default empty.
	EgressDenyFloorCIDRs []netip.Prefix
	// EgressDenyFloorFile names a file of more deny-floor addresses that
	// may change while sandboxd runs (SB_EGRESS_DENY_FLOOR_FILE, review R4).
	// On Kubernetes the operator keeps the API server's current addresses
	// there, so a worker made before they changed refuses the new ones too.
	// Read at boot into EgressDenyFloorFileCIDRs, then watched. Default
	// empty.
	EgressDenyFloorFile      string
	EgressDenyFloorFileCIDRs []netip.Prefix
	// EgressPrivateDefaultCIDRs are ranges treated like RFC 1918: a sandbox
	// with no egress policy cannot reach them, and a policy opens one only
	// with an allow entry for it, so a bank can open one range on purpose.
	// On Kubernetes the cluster's pod, Service and node ranges go here; a
	// cluster may use ranges outside RFC 1918
	// (SB_EGRESS_PRIVATE_DEFAULT_CIDRS, C24). Needs
	// SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT. Default empty.
	EgressPrivateDefaultCIDRs []netip.Prefix
	// CreatePolicyFile is the operator's create policy
	// (SB_CREATE_POLICY_FILE, internal/createpolicy): allowed images,
	// registries and runtimes, size limits, non-root and GPU rules, checked
	// at create and resize. Empty keeps today's behavior.
	CreatePolicyFile string
	// EgressProfileApplyQPS bounds how many sandboxes per second this node
	// re-applies after an egress profile changes, so one profile edit can't
	// flood the gateway and firewall (SB_EGRESS_PROFILE_APPLY_QPS, D21).
	EgressProfileApplyQPS int
	// EgressDNSPort and EgressProxyPort are the egress gateway's listener
	// ports (SB_EGRESS_DNS_PORT, SB_EGRESS_PROXY_PORT, the same names and
	// defaults the gateway reads from egress-gateway.env). The node guard
	// opens them to sandboxes when the gateway runs here, until the gateway
	// reports the ports it really listens on.
	EgressDNSPort      int
	EgressProxyPort    int
	EnableEventMonitor bool
	EnableSSHGateway   bool
	// EnableServerless gates wake behavior for sandboxes created with
	// Lifecycle.Serverless=true. Defaults to true so the wake path is on out
	// of the box; flip to false on a per-host basis to opt that host out of
	// wake-aware control-plane proxying (the serverless flag is still
	// accepted at the API surface so SDK callers don't 4xx, but the runtime
	// never arms wake on stop and the control-plane proxies never call
	// EnsureSandboxAwakeForHTTP). Acts as a rollout gate, not a per-sandbox
	// toggle.
	EnableServerless bool
	// EnableCustomDomains gates the operator-attached public hostname
	// feature. False (default) makes the v1 custom-domain routes return 412
	// Precondition Failed and the install-time Caddy config push omit the
	// on-demand TLS policy. Acts as a rollout switch, not a per-sandbox
	// toggle — same shape as EnableServerless. Requires SB_DOMAIN to be
	// set; the validator rejects EnableCustomDomains=true in IP mode.
	EnableCustomDomains bool
	// CustomDomainsMaxPerSandbox caps how many custom hostnames a single
	// sandbox can carry. Bounds the Caddy host-list fan-out per route and
	// the ACME burst when a sandbox is started for the first time. Default
	// 25; the per-create-request cap (set in pkg/models) is stricter to
	// avoid bursting issuance from one API call.
	CustomDomainsMaxPerSandbox int
	// CustomDomainVerifyPrefix sets the DNS TXT record name prefix for
	// proving custom domain ownership. Defaults to "_aerol-verify".
	CustomDomainVerifyPrefix string
	// CustomDomainVerifyValuePrefix sets the required prefix value for
	// the TXT record, followed by the sandbox ID. Defaults to "aerol-verify=".
	CustomDomainVerifyValuePrefix string
	// TLSOnDemandBurst is the daemon-side on-demand TLS issuance budget burst.
	// It is enforced by the TLS ask handler before Caddy starts an ACME order.
	// Default 5.
	TLSOnDemandBurst int
	// TLSOnDemandInterval is the daemon-side on-demand TLS issuance budget
	// refill interval. Default 1m.
	TLSOnDemandInterval time.Duration
	// TLSACMECA is the ACME directory URL the on-demand TLS policy issues
	// from (SB_TLS_ACME_CA): a bank PKI or step-ca on a network with no
	// route to Let's Encrypt or ZeroSSL (plans/egress-domain-filtering.md
	// §5.10 PC-5). Empty keeps the public CAs.
	TLSACMECA string
	// TLSACMECARoot is a PEM file of roots Caddy trusts when it talks to
	// TLSACMECA (SB_TLS_ACME_CA_ROOT). Absolute path.
	TLSACMECARoot string
	// TLSIssuer selects the on-demand policy's issuer (SB_TLS_ISSUER):
	// "acme" (default) or "internal", Caddy's own CA, for labs.
	TLSIssuer string
	// TLSCertWatchFile is a certificate Caddy loads from a file, watched for
	// changes so Caddy reloads it (SB_TLS_CERT_WATCH_FILE). On Kubernetes,
	// cert-manager renews the sandbox-link wildcard into a mounted Secret
	// and Caddy does not watch files (C25). Empty: no watch.
	TLSCertWatchFile string
	// ACMEDaemonBudgetFraction is the high-water mark on the daemon-wide
	// ACME issuance bucket — when usage crosses this fraction of Let's
	// Encrypt's published `new-orders` limit (300 / 3h), TLSAsk returns
	// 429 with Retry-After. 0.8 leaves headroom for cert renewals already
	// in flight. A misbehaving tenant burning the quota gets logged with
	// `sandbox_id` so the operator can intervene. The bucket is per-node;
	// LE limits are per-account, and the certmagic-s3 distributed lock
	// already serialises issuance across nodes.
	ACMEDaemonBudgetFraction float64
	// ACMEDaemonBudgetWindow is the LE rolling window. Default 3h —
	// matches the public per-account `new-orders` cap. Exposed only so
	// staging Pebble runs (T1A) can tighten it for tests; do not change
	// in production without a corresponding ACME directory change.
	ACMEDaemonBudgetWindow time.Duration
	// ACMEDaemonBudgetCapacity is the LE per-account `new-orders` cap
	// applied to the bucket. Default 300 — the published LE limit. See
	// ACMEDaemonBudgetWindow note about overrides.
	ACMEDaemonBudgetCapacity int
	// InternalIngressAddr is the loopback-only listen address for the
	// wake-aware HTTP ingress proxy. Caddy dials this address from
	// wake-aware HTTP port routes; it must NOT be exposed publicly.
	InternalIngressAddr string
	// InternalL4WakeAddr is the loopback-only TCP listener Caddy dials from
	// wake-aware raw-TCP routes. Caddy sends PROXY protocol v1 so sandboxd can
	// recover the public host_port and map the connection to an exposure.
	InternalL4WakeAddr string
	// InternalL4WakeDir holds per-exposure Unix sockets for wake-aware TLS-SNI
	// routes. Caddy terminates TLS before proxying, so the socket path carries
	// the sandbox/port identity that plaintext TCP no longer contains.
	InternalL4WakeDir string
	// L4WakeMaxPendingPerSandbox bounds L4 connections waiting for a single
	// sandbox wake. Excess connections are closed before they wait on the
	// per-sandbox wake single-flight.
	L4WakeMaxPendingPerSandbox int
	// L4WakeMaxPendingGlobal bounds all L4 connections waiting for wake on this
	// node. It protects sandboxd from a fleet-wide cold-start burst.
	L4WakeMaxPendingGlobal int
	// L4WakeMaxActivePerSandbox bounds active L4 proxy connections per sandbox
	// through the wake proxy after the sandbox is running.
	L4WakeMaxActivePerSandbox int
	// L4WakeMaxActiveGlobal bounds active L4 proxy connections on this node.
	L4WakeMaxActiveGlobal int
	// HTTPWakeMaxBuffer caps the request body buffered while a cold-start
	// wake is in progress. Requests with bodies larger than this are
	// rejected with 413 — see plan D2.
	HTTPWakeMaxBuffer int64
	// HTTPWakeUpstreamReadyTimeout bounds how long the ingress proxy
	// holds a caller's request waiting for the in-container service to
	// bind its TCP port after wake. Defaults to 30s; raise for workloads
	// with slow startups (JVM, large Python imports).
	HTTPWakeUpstreamReadyTimeout time.Duration
	// HTTPWakeMaxPendingPerSandbox caps cold-start HTTP requests
	// simultaneously holding the wake + readiness window for ONE
	// sandbox. Counterpart of L4WakeMaxPendingPerSandbox. Excess is
	// rejected with 503 + Retry-After. Required > 0 when serverless
	// is on.
	HTTPWakeMaxPendingPerSandbox int
	// HTTPWakeMaxPendingGlobal caps cold-start HTTP requests
	// simultaneously holding the wake + readiness window across ALL
	// sandboxes on this node. Counterpart of L4WakeMaxPendingGlobal.
	HTTPWakeMaxPendingGlobal int
	// HTTPWakeMaxBufferBytesGlobal caps total bytes buffered across all
	// in-flight cold-start requests at any moment. Prevents a flood of
	// near-MaxBuffer cold POSTs from exhausting node memory (10k × 8 MiB
	// = 80 GB worst case without this). Required > 0 when serverless
	// is on.
	HTTPWakeMaxBufferBytesGlobal int64
	// HTTPWakeDirectBypassEnabled flips the serverless HTTP ingress
	// shape between today's "Caddy → sandboxd ingress proxy → container"
	// (false, default in v1) and the warm direct shape
	// "Caddy → container" (true). See plans/warm-direct-route-bypass.md.
	// When true, every warm serverless HTTP request skips sandboxd
	// entirely; the wake-aware route is only installed while a sandbox
	// is Stopped+armed. Required co-requisite: the netstats poller is
	// the activity-floor signal — Validate() rejects per-sandbox
	// StopIfIdleFor values smaller than
	// 2 × NetstatsPollInterval + ReconcileInterval when this is on.
	HTTPWakeDirectBypassEnabled bool
	// HTTPWakeDirectRouteRetryDuration is the Caddy
	// load_balancing.try_duration applied to direct-shape HTTP routes
	// when bypass is enabled. Absorbs the ~10ms window between
	// container exit and the docker die event firing — the next
	// request transparently retries instead of immediately 502-ing.
	// Default 2s; raise if running unusually slow-binding containers.
	HTTPWakeDirectRouteRetryDuration time.Duration
	// CaddyCoalesceInterval is the per-tick batching window for Caddy
	// admin writes. Doubling the route-write volume (wake↔direct on
	// every Start/Stop) regresses Caddy admin p99 under churn unless
	// rapid flips for the same (id, port) collapse into one admin call.
	// Default 250ms; lower bound is the per-write latency budget the
	// node can tolerate before reconcile starts looking stale.
	CaddyCoalesceInterval time.Duration
	// L4WakeDirectBypassEnabled is the Phase 2 sibling of
	// HTTPWakeDirectBypassEnabled — same shape decision applied to
	// TCP and TLS exposures. False (default) keeps today's behavior
	// where every warm L4 byte is proxied through sandboxd's
	// proxyL4WakeConn path; true flips warm sandboxes to a direct
	// Caddy → container route and lets sandboxd's L4 active-connection
	// accounting become a cold-path-only counter. Gated separately
	// from the HTTP flag so each protocol can be canaried independently
	// (per plan §Phase 2: TCP/TLS may ship only after HTTP has been
	// default-on for two cycles). When either flag is enabled, the
	// idle sweep's netstats activity floor and stale-poll fallback
	// (D3/D4) become active — netstats observes container interface
	// bytes regardless of protocol so the floor covers both layers
	// with one mechanism. See plans/warm-direct-route-bypass.md
	// §Phase 2.
	L4WakeDirectBypassEnabled bool
	// TLSWakeListenerCloseDelay is the grace window between PATCHing a
	// TLS-SNI route from wake-aware to direct and closing the per-
	// exposure Unix socket. D2 of the bypass plan: a TLS handshake that
	// started against the wake-aware route may still be in flight when
	// PATCH lands; closing the socket immediately drops that handshake
	// mid-stream. 5s is enough for any reasonable handshake to complete
	// while keeping the socket short-lived enough that a flap doesn't
	// stack up listener FDs. Only consulted when L4WakeDirectBypassEnabled.
	TLSWakeListenerCloseDelay time.Duration
	// WakeStartConcurrency caps concurrent StartSandbox invocations
	// initiated by the wake path across the whole node. Inside the global
	// HTTP+L4 pending caps, up to (HTTPWakeMaxPendingGlobal +
	// L4WakeMaxPendingGlobal) different sandboxes may be in their cold-
	// start window at once; without this cap they all hit Docker create /
	// start and Caddy admin upserts simultaneously, overwhelming both. Per-
	// sandbox single-flight (wakeFlights) prevents same-id duplication;
	// this protects against cross-id storms. Default 64 — Docker daemon
	// handles ~100 concurrent creates cleanly, Caddy admin API serializes
	// writes but doesn't fall over. Operator-initiated StartSandbox calls
	// (API surface) bypass this cap — only wake-driven starts are gated.
	// Required > 0 when serverless is on.
	WakeStartConcurrency        int
	SSHListenAddr               string
	SSHHostKeyPath              string
	CredentialEncryptionKey     string
	CredentialEncryptionKeyPath string
	// CredentialKeyCustody is how the server key is kept at rest: "file"
	// (default; plaintext in the env or the key file, today's behavior) or
	// "wrapped" (wrapped by SB_SECRET_PROVIDER and unwrapped at boot, so no
	// plaintext copy lives on disk; plans/customer-key-custody.md §3).
	// SB_CREDENTIAL_KEY_CUSTODY.
	CredentialKeyCustody string
	// CredentialKeyWrappedPath is the wrapped server-key file used when
	// CredentialKeyCustody=wrapped. SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH.
	CredentialKeyWrappedPath string
	// BackupRecipients are the keys a server encrypts its online backups
	// for, as it writes them (#2667): any one of them opens a backup alone.
	// None keeps backups plain. SB_BACKUP_RECIPIENTS, name=key pairs
	// (pkg/backupcrypt ParseRecipients).
	BackupRecipients []backupcrypt.Recipient
	// BackupRecipientsFile is where the recipients are read from at each
	// backup instead: the same name=key line, written by the Kubernetes
	// operator from the AerolCluster's spec.backup.recipients into a
	// ConfigMap the server mounts, so a change reaches a running server
	// with no restart. Set, it means encrypt or fail: a backup fails unless
	// the file names keys (a missing, unreadable or empty file fails it),
	// so it never goes plain. One source only: setting both stops the
	// server. SB_BACKUP_RECIPIENTS_FILE.
	BackupRecipientsFile string
	// CredentialKeyWrappedSource is the operator's copy of a remote node's
	// wrapped data ring on Kubernetes (its Secret, mounted read-only), with
	// the wrapping before the last rewrap next to it as <path>.prev. When
	// set, sandboxd starts from the first of the two that opens, takes a
	// later wrapping of the same ring from it, and never rewraps its key
	// file itself: the operator's rewrap Job does (Phase 4a.1, review
	// P2-2). SB_CREDENTIAL_KEY_WRAPPED_SOURCE.
	CredentialKeyWrappedSource string
	// CredentialKeyRingPath is custody=file's server-key ring, written by
	// `sandboxd key rotate` (plans/customer-key-custody.md §13).
	// SB_CREDENTIAL_KEY_RING_PATH; empty means KeyRingPath's default.
	CredentialKeyRingPath       string
	MountsRootPath              string
	MountsCredentialsRuntimeDir string
	MountWaitTimeout            time.Duration
	// MountsRuntimePIDFile names a file holding the pid of a process in the
	// mount namespace that builds sandboxes: in the Kubernetes worker pod,
	// the runtime container's supervisor writes it. Set, an external mount
	// is checked visible there before a create answers, and the create fails
	// otherwise (pkg/mounts, finding F13). Empty on a VM, where sandboxd and
	// the runtime share one mount namespace. SB_MOUNTS_RUNTIME_PID_FILE.
	MountsRuntimePIDFile string
	// MountsAllowNodeCredentials lets a mount use the node's own cloud
	// identity (models.MountToolPolicy.NodeCredentials): rclone's env_auth,
	// use_msi and use_az, an Oracle instance principal, and in privilege
	// mode split an s3 mount with no access keys. Off by default, so a
	// tenant's mount can never act as the node's IAM role. The root helper
	// reads the same name from its own environment, and both must say the
	// same. SB_MOUNTS_ALLOW_NODE_CREDENTIALS.
	MountsAllowNodeCredentials bool
	PlatformVolumes            PlatformVolumesConfig
	LogLevel                   string
	ShutdownTimeout            time.Duration
	HTTPClientTimeout          time.Duration
	DockerRuntimeWaitTimeout   time.Duration
	ToolboxWaitTimeout         time.Duration
	DockerReadySocketEnabled   bool
	DockerReadinessPollInitial time.Duration
	DockerReadinessPollMax     time.Duration
	// DockerPoolEnabled gates the warm Docker container pool (default off in v1).
	// SB_DOCKER_POOL_ENABLED.
	DockerPoolEnabled bool
	// DockerDisabled is true on a containerd-engine host with no Docker at
	// all, such as a Kubernetes worker pod (SB_DOCKER_ENABLED=false; the
	// default is enabled; Kubernetes v2 plan C2). Then sandboxd never
	// pings, lists, watches or firewalls Docker: /health reports it
	// "disabled" instead of degraded, reconcile and the egress floor leave
	// it out, and the event stream is containerd's alone. Only valid with
	// the containerd engine, and not with the Docker warm or
	// network-namespace pools. Named for the off state so a Config built in
	// code (tests) keeps Docker on.
	DockerDisabled bool
	// DockerPoolDepth is warm slots per image key. SB_DOCKER_POOL_DEPTH.
	DockerPoolDepth int
	// DockerPoolImages is a comma-separated list of pinned warm targets.
	// SB_DOCKER_POOL_IMAGES.
	DockerPoolImages []string
	// DockerPoolMaxImages caps miss-driven warm targets (LRU). SB_DOCKER_POOL_MAX_IMAGES.
	DockerPoolMaxImages int
	// DockerPoolIdleTTL reaps idle self-warmed targets. SB_DOCKER_POOL_IDLE_TTL.
	DockerPoolIdleTTL time.Duration
	// DockerPoolRefillInterval tops up the warm pool. SB_DOCKER_POOL_REFILL_INTERVAL.
	DockerPoolRefillInterval time.Duration
	// DockerNetnsPoolEnabled gates the image-agnostic pause-netns warm pool:
	// pre-started pause containers each hold a fully-built network namespace
	// (veth, bridge attach, IP, iptables), and a create of ANY image adopts
	// one via NetworkMode container:<id>, moving dockerd's per-container
	// network setup off the boot path. Complements — does not replace — the
	// per-image warm pool: this one helps every cold create regardless of
	// image spread. Default off. SB_DOCKER_NETNS_POOL_ENABLED.
	DockerNetnsPoolEnabled bool
	// DockerNetnsPoolDepth is the number of pre-built pause slots kept warm.
	// SB_DOCKER_NETNS_POOL_DEPTH.
	DockerNetnsPoolDepth int
	// DockerNetnsPoolPauseImage is the image for the netns-holding pause
	// containers. Pulled lazily by the refill loop, never on the create path.
	// SB_DOCKER_NETNS_POOL_PAUSE_IMAGE.
	DockerNetnsPoolPauseImage string
	// DockerNetnsPoolRefillInterval drives the refill/reap loop.
	// SB_DOCKER_NETNS_POOL_REFILL_INTERVAL.
	DockerNetnsPoolRefillInterval time.Duration
	// DockerBridgeSlots caps how many docker-engine sandboxes (and parked
	// warm containers) this node runs on its sandbox bridge; past it a
	// create is a 503 capacity refusal instead of dockerd failing the start
	// on a bridge whose 1,023 ports are all taken. 0 (the default) derives
	// it at boot from the network: min(1,023 bridge ports, the subnet's
	// usable addresses), minus headroom for what attaches without a
	// reservation and minus the pause-netns pool. A set value is clamped to
	// what the network holds. SB_DOCKER_BRIDGE_SLOTS.
	DockerBridgeSlots int
	// DockerToolboxLoopback publishes each Docker sandbox's toolbox port on
	// 127.0.0.1 (a Docker-assigned host port, nothing else published) and has
	// sandboxd reach toolboxd there instead of at ContainerIP:ToolboxPort.
	// For hosts where sandboxd cannot dial container IPs: on macOS the
	// engine runs in a Linux VM and Local Network privacy blocks a user
	// process from its addresses, but not from loopback. Single-node only.
	// Default off. SB_DOCKER_TOOLBOX_LOOPBACK.
	DockerToolboxLoopback bool
	ReconcileInterval     time.Duration
	NetstatsPollInterval  time.Duration
	UploadMaxBytes        int64
	// ExecOutputDefaultBytes is the per-stream output cap sandboxd writes
	// into a buffered exec (toolbox /process/execute) that sets none, and
	// ExecOutputMaxBytes the largest cap a caller may ask for; a larger or
	// missing one is lowered to it. sandboxd applies them on every path that
	// reaches the sandbox's exec (v1, Daytona, Runloop), so they hold on every
	// runtime and on agents already running (plan E1, ER5). An agent older
	// than the caps ignores them, as it ignores the caller's own. 0 = off:
	// no default cap and no maximum, only the agent's 64 MiB ceiling.
	// SB_EXEC_OUTPUT_DEFAULT_BYTES, SB_EXEC_OUTPUT_MAX_BYTES; the default
	// may not exceed the maximum.
	ExecOutputDefaultBytes int64
	ExecOutputMaxBytes     int64
	// ToolboxDeadPeerTimeout bounds how long a toolbox connection (an exec,
	// a file transfer, a session) lives on once its sandbox stops answering
	// without closing it, as a killed gVisor sandbox or Firecracker VM does.
	// A live sandbox's kernel answers the keepalive probes, so a long command
	// with no output is never cut. SB_TOOLBOX_DEAD_PEER_TIMEOUT, default 30s;
	// 0 = off (Go's keepalive, about 2.5 minutes); otherwise at least 6s.
	ToolboxDeadPeerTimeout time.Duration
	// OTELMetricsEnabled starts a native OTLP/HTTP metric exporter that bridges
	// the daemon's aerolvm_* expvars into OpenTelemetry observations. It is
	// also enabled automatically when SB_OTEL_METRICS_ENDPOINT is set.
	OTELMetricsEnabled  bool
	OTELMetricsEndpoint string
	OTELMetricsInterval time.Duration
	// AgentSandboxAPI turns on the Kubernetes agent-sandbox API (C17,
	// SB_AGENT_SANDBOX_API): gateways serve it, and every node that runs
	// sandboxes reports their run state through Raft so the API can show
	// it. Off by default: off, a cluster writes no run-state entries.
	AgentSandboxAPI bool
	// AgentSandboxAPIAddr is where a gateway serves it, over TLS
	// (SB_AGENT_SANDBOX_API_ADDR, default :9443); the Kubernetes
	// APIService points here.
	AgentSandboxAPIAddr string
	// AgentSandboxAPICertFile and AgentSandboxAPIKeyFile are its serving
	// pair (SB_AGENT_SANDBOX_API_TLS_CERT, SB_AGENT_SANDBOX_API_TLS_KEY),
	// reloaded when they change on disk (cert-manager renews them).
	AgentSandboxAPICertFile string
	AgentSandboxAPIKeyFile  string
	// AgentSandboxAPINamespaces maps namespaces to owners that are not
	// team:<namespace> (SB_AGENT_SANDBOX_API_NAMESPACES, "ns=owner,...").
	AgentSandboxAPINamespaces map[string]string
	// UsageMetricsEnabled adds per-owner usage counters to /v1/metrics
	// (plans/kubernetes-v2-architecture.md, C20): each running sandbox's CPU
	// and memory limit times the time it ran (the charge), and the CPU and
	// memory measured from its cgroup (shown, never billed). A bank's cost
	// tool sees one machine-sized worker pod; these counters let it split
	// that pod's cost by team. Off by default, because owner names become
	// label values, which an operator should choose to publish; the
	// Kubernetes chart turns it on. The counters stay on this node and are
	// sent nowhere. SB_USAGE_METRICS_ENABLED.
	UsageMetricsEnabled bool
	// OTELTracesEnabled starts a native OTLP/HTTP trace exporter for API
	// request spans. It is also enabled automatically when
	// SB_OTEL_TRACES_ENDPOINT is set.
	OTELTracesEnabled     bool
	OTELTracesEndpoint    string
	OTELTracesSampleRatio float64
	OTELServiceName       string

	// Admission control. Admission is purely resource-math: CPU/memory
	// reservation ratios plus a live memory floor. There is no fixed sandbox
	// count cap — the host runs as many sandboxes as the math allows.
	CPUReservationRatio    float64
	MemoryReservationRatio float64
	MemoryFloorRatio       float64
	// CPUOverProvisionFactor and MemoryOverProvisionFactor multiply the
	// reservation budgets above. Docker --cpus is a CFS cap (not a hard
	// reservation) and Linux lazy-allocates memory pages, so a host with
	// mostly-idle sandboxes can safely accept far more reservations than its
	// nominal capacity. The live MemoryFloorRatio check is the backstop that
	// catches real pressure when reservations and reality diverge. 0 or <1
	// is clamped to 1.0 (no overcommit) — operators that want strict packing
	// should lower the reservation ratios instead.
	CPUOverProvisionFactor    float64
	MemoryOverProvisionFactor float64
	HostCPUCoresOverride      int
	HostMemoryMBOverride      int
	// DiskReservationRatio gates total per-sandbox disk reservations against
	// HostDiskGB, or the auto-detected host disk size when HostDiskGB is not
	// set. 0 disables disk admission while still reporting disk observability.
	// HostDiskGB remains the operator override for a stricter Docker-volume
	// budget when the host filesystem is larger than the sandbox pool.
	DiskReservationRatio float64
	HostDiskGB           int
	// DiskFloorRatio refuses new creates (503 + Retry-After) while the
	// sandbox volume has less than this share of its space free, so one
	// sandbox filling the disk cannot take the images, the database and
	// every other sandbox down with it (C27 in
	// plans/kubernetes-v2-architecture.md). 0 turns it off. DiskFloorPath
	// names the volume; empty means the container engine's data folder.
	DiskFloorRatio float64
	DiskFloorPath  string
	// HostGPUCount and HostGPUVendor describe the GPU inventory wired into
	// Docker via nvidia-container-runtime / amdgpu / etc. Used by placement
	// scheduling so a GPU sandbox is never forwarded to a GPU-less peer.
	HostGPUCount  int
	HostGPUVendor string
	// HostSupportedRuntimes is a comma-separated SB_HOST_RUNTIMES list
	// declaring which OCI runtimes this host has installed. Empty falls
	// back to ["docker"] in capacity.New so existing single-runtime hosts
	// don't need new env to keep accepting placements.
	HostSupportedRuntimes []string

	// EnableFirecracker opts this host in to the native Firecracker runtime
	// (see plans/snapshot-clone-fast-boot.md). False (the default) makes
	// `sandboxd` behave exactly as it does today: the Docker driver is the
	// only registered runtime and create requests with runtime="firecracker"
	// are rejected at the service layer with ErrRuntimeNotImplemented.
	//
	// When true, the Firecracker driver is constructed alongside the Docker
	// driver and dispatched per-sandbox by request.Runtime. Both gates
	// (this flag AND request.Runtime=="firecracker") must be on for a
	// sandbox to land on the new path. Existing Docker/gVisor sandboxes
	// are untouched. SB_ENABLE_FIRECRACKER.
	EnableFirecracker bool
	// EnableWasm opts this host in to the WASM/WASI runtime
	// (plans/wasm-runtime.md). False (the default) keeps WASM creates at
	// ErrRuntimeNotImplemented unless the operator flips SB_ENABLE_WASM.
	// SB_ENABLE_WASM.
	EnableWasm bool
	// WasmRunDir holds per-sandbox runtime state (worker sockets, scratch).
	// Default /run/sandboxd/wasm. SB_WASM_RUN_DIR.
	WasmRunDir string
	// WasmModulesDir is the content-addressed module + checkpoint cache root.
	// Required when EnableWasm is true. SB_WASM_MODULES_DIR.
	WasmModulesDir string
	// WasmCacheDir holds oci:// pulled modules as <digest>.wasm, kept separate
	// from the checkpoint root so eviction never touches a sandbox's mem.snap.
	// Default WasmModulesDir/cache. SB_WASM_CACHE_DIR.
	WasmCacheDir string
	// WasmRegistryAllowlist is the set of registry hosts an oci:// module_ref
	// may pull from. Empty = deny all remote pulls (the SSRF-safe default).
	// Comma-separated. SB_WASM_REGISTRY_ALLOWLIST.
	WasmRegistryAllowlist []string
	// WasmPullTimeout bounds a single oci:// module pull so it cannot stall
	// sandbox boot. 0 = no timeout. SB_WASM_PULL_TIMEOUT.
	WasmPullTimeout time.Duration
	// WasmStandardModules maps reserved-keyword aliases to staged filenames
	// under WasmModulesDir (e.g. "python=python.wasm,javascript=quickjs.wasm").
	// Provisioned identically on every node by Ansible — the fleet-wide
	// standard-module contract, deliberately NOT DB-backed. SB_WASM_STANDARD_MODULES.
	WasmStandardModules map[string]string
	// WasmCodeRunModules maps a /process/code-run language to the module
	// that runs it on a WASM sandbox (e.g. "python=python,js=javascript").
	// Values are module refs, normally standard-module aliases. Parsed like
	// SB_WASM_STANDARD_MODULES; when unset it is derived from the standard
	// modules (python, javascript via QuickJS, ruby). SB_WASM_CODERUN_MODULES.
	WasmCodeRunModules map[string]string
	// WasmMaxStreamsPerSandbox caps the streaming runs (exec streams,
	// code-runs, session commands, interpreter contexts) one WASM sandbox
	// may have at once. Each is a guest instance in the sandbox's worker
	// that may use the sandbox's whole memory limit, so the cap also bounds
	// a sandbox's memory at (cap + 1) times its limit; past it the toolbox
	// answers HTTP 429. Values above the worker's ceiling (32) count as 32.
	// Default 4. SB_WASM_MAX_STREAMS_PER_SANDBOX.
	WasmMaxStreamsPerSandbox int
	// WasmGuestHTTPMaxInFlight caps the requests to one WASM sandbox's
	// exposed ports that sandboxd relays at once; past it the gateway
	// answers 503 at once. Each one holds a sandboxd goroutine and a
	// connection to the guest for as long as the guest takes to answer.
	// 0 or less means the default, 64. SB_WASM_GUEST_HTTP_MAX_INFLIGHT.
	WasmGuestHTTPMaxInFlight int
	// WasmStreamMaxMessageBytes caps one client message on a WASM exec
	// stream (a stdin chunk or a control frame). The stream is served by
	// sandboxd, which reads each message whole. Default 1 MiB.
	// SB_WASM_STREAM_MAX_MESSAGE_BYTES.
	WasmStreamMaxMessageBytes int64
	// Daytona-style process sessions on WASM keep their state in sandboxd's
	// heap, so each part is capped. WasmSessionLogBytes is the output kept
	// per stream per command, the newest bytes (default 1 MiB,
	// SB_WASM_SESSION_LOG_BYTES). WasmMaxSessionsPerSandbox caps sessions
	// (default 16, SB_WASM_MAX_SESSIONS_PER_SANDBOX). WasmSessionCommandsKept
	// is the finished commands a session keeps, oldest dropped first, and
	// the commands that may wait to run (default 64,
	// SB_WASM_SESSION_COMMANDS_KEPT). WasmSessionLogBudget caps all session
	// log storage of one sandbox; finished commands' logs are dropped,
	// oldest first, to stay under it (default 16 MiB,
	// SB_WASM_SESSION_LOG_BUDGET_BYTES).
	WasmSessionLogBytes       int
	WasmMaxSessionsPerSandbox int
	WasmSessionCommandsKept   int
	WasmSessionLogBudget      int64
	// WasmInterpMaxContexts caps code interpreter contexts per WASM sandbox,
	// the Daytona and E2B protocols together (plans/code-interpreter.md
	// D11). Each running context is a python.wasm instance in the sandbox's
	// worker and holds one of its streaming runs. Default 4.
	// SB_WASM_INTERP_MAX_CONTEXTS.
	WasmInterpMaxContexts int
	// WasmInterpIdleTTL stops a context's interpreter after this long with
	// no run, freeing its memory and its run slot; the context stays and
	// its next run starts an empty interpreter. Default 15m.
	// SB_WASM_INTERP_IDLE_TTL.
	WasmInterpIdleTTL time.Duration
	// WasmRegistryUsername is the AOCR login used for oci:// module pulls when
	// the create request carries no per-tenant credentials. SB_WASM_REGISTRY_USERNAME.
	WasmRegistryUsername string
	// WasmRegistryPATPath is the file holding the AOCR token for module pulls.
	// SB_WASM_REGISTRY_PAT_PATH.
	WasmRegistryPATPath string
	// WasmRegistryPushHost is the AOCR host the stateless module-push proxy
	// (POST /v1/wasm-modules/push) forwards uploads to. Empty disables the
	// proxy. The daemon never stores the bytes — it validates and forwards to
	// AOCR under the caller's own PAT. SB_WASM_REGISTRY_PUSH_HOST.
	WasmRegistryPushHost string
	// WasmEngine selects the guest engine backend (wazero or wasmtime). Default wazero.
	// wasmtime requires building sandboxd with -tags wasmtime. SB_WASM_ENGINE.
	WasmEngine string
	// WasmWasmtimeListenFallback moves a sandbox on the wasmtime engine to
	// wazero when it exposes a port and the engine cannot serve one itself.
	// The engine serves guest listeners from its own WASI socket layer on
	// Linux and macOS (#175), so this only applies to a module that exports
	// no memory, or another host OS. Off keeps the error. Default true.
	// SB_WASM_WASMTIME_LISTEN_FALLBACK.
	WasmWasmtimeListenFallback bool
	// WasmMaxInstances caps live WASM sandboxes on this host. 0 = unlimited.
	// SB_WASM_MAX_INSTANCES.
	WasmMaxInstances int
	// WasmDefaultMemoryMB is the guest linear-memory cap when a create omits memory_mb.
	// SB_WASM_DEFAULT_MEMORY_MB.
	WasmDefaultMemoryMB int
	// WasmDefaultTimeout is the default wall-clock budget for guest invocations.
	// SB_WASM_DEFAULT_TIMEOUT.
	WasmDefaultTimeout time.Duration
	// WasmPoolEnabled gates the in-memory warm-worker pool (Phase 5). Default on:
	// warm workers are the primary WASM create latency path; disable explicitly
	// on memory-constrained nodes via SB_WASM_POOL_ENABLED=false.
	// SB_WASM_POOL_ENABLED.
	WasmPoolEnabled bool
	// WasmPoolDepthDefault is the target number of warm workers per module digest.
	// SB_WASM_POOL_DEPTH_DEFAULT.
	WasmPoolDepthDefault int
	// WasmPoolRefillInterval is how often the refill loop tops up the pool.
	// SB_WASM_POOL_REFILL_INTERVAL.
	WasmPoolRefillInterval time.Duration
	// WasmModuleDigestMode controls per-resolve module hashing: once (default) or always.
	// SB_WASM_MODULE_DIGEST_MODE.
	WasmModuleDigestMode string
	// WasmCompileCacheDir is the shared wazero compilation cache directory.
	// Default <WasmCacheDir>/wazero-compile. Empty disables the cache.
	// SB_WASM_COMPILE_CACHE_DIR.
	WasmCompileCacheDir string
	// WasmResidentHostEnabled routes non-listen wasm creates to a resident
	// compile-once/instantiate-many host process per (ownerRef, module, memoryMB)
	// bucket instead of a fresh per-sandbox worker (plans/wasm-resident-module-host.md).
	// It collapses the ~2.8s cold CompileModule to a ~9ms Instantiate. It shares
	// one process across co-tenant sandboxes, so it went through eng-review +
	// per-instance egress isolation (owner-scoped buckets keep customers apart) +
	// a green live bench (July 2026) before the default flipped. DEFAULT ON since
	// a July 2026 release; set SB_WASM_RESIDENT_HOST_ENABLED=false to force the per-sandbox
	// worker path.
	WasmResidentHostEnabled bool
	// WasmResidentHostMaxInstances caps co-tenant instances per resident host
	// process; when full the driver spills to a second host (<bucket>-2.sock).
	// Default 32. SB_WASM_RESIDENT_HOST_MAX_INSTANCES.
	WasmResidentHostMaxInstances int
	// WasmResidentHostIdleTTL reaps a resident host process that has held zero
	// instances for this long, reclaiming its compiled-module + runtime RAM.
	// Pre-warmed standard-module hosts are pinned and never reaped. 0 disables
	// the reaper (hosts live until daemon exit). Default 5m.
	// SB_WASM_RESIDENT_HOST_IDLE_TTL.
	WasmResidentHostIdleTTL time.Duration
	// WasmDrainTimeout bounds graceful drain checkpoint per sandbox (§4.3).
	// SB_WASM_DRAIN_TIMEOUT.
	WasmDrainTimeout time.Duration
	// WasmCheckpointMaxParallel caps concurrent drain/periodic checkpoint IPC.
	// SB_WASM_CHECKPOINT_MAX_PARALLEL.
	WasmCheckpointMaxParallel int
	// WasmCheckpointInterval triggers periodic boundary checkpoints for live
	// passivatable/durable WASM sandboxes. 0 = off. SB_WASM_CHECKPOINT_INTERVAL.
	WasmCheckpointInterval time.Duration
	// WasmDurablePushInterval re-pushes durable checkpoints missing AOCR metadata.
	// 0 = off (push still happens at passivation). SB_WASM_DURABLE_PUSH_INTERVAL.
	WasmDurablePushInterval time.Duration
	// WasmCheckpointKeepLastN retains the newest N AOCR push records per sandbox.
	// 0 disables pruning. Default 3. SB_WASM_CHECKPOINT_KEEP_LAST_N.
	WasmCheckpointKeepLastN int
	// WasmStateKVWritesPerSec caps per-sandbox durable host-KV writes (Set/Delete).
	// Host-KV writes land synchronously on the single-writer SQLite store, so a
	// chatty durable guest can otherwise contend with the CreateSandbox boot path
	// (plans/wasm-runtime.md §4.6). 0 disables limiting. SB_WASM_STATEKV_WRITES_PER_SEC.
	WasmStateKVWritesPerSec float64
	// WasmStateKVBurst is the host-KV write token-bucket capacity (allowed burst
	// above the steady rate). Ignored when WasmStateKVWritesPerSec is 0.
	// SB_WASM_STATEKV_BURST.
	WasmStateKVBurst int
	// WasmModuleGCEnabled gates the wasm_modules catalogue janitor.
	// SB_WASM_MODULE_GC_ENABLED.
	WasmModuleGCEnabled bool
	// WasmModuleGCInterval is the wasm_modules sweep cadence. SB_WASM_MODULE_GC_INTERVAL.
	WasmModuleGCInterval time.Duration
	// WasmModuleGCTTL drops unreferenced catalogue rows older than this.
	// SB_WASM_MODULE_GC_TTL.
	WasmModuleGCTTL time.Duration
	// WasmCacheGCTTL evicts a content-addressed oci:// cache file
	// (CacheDir/<digest>.wasm) whose mtime is older than this AND that no
	// sandbox or catalogue row still references. Guards against unbounded disk
	// growth from pull-on-create modules that were never registered. 0 disables
	// TTL eviction. SB_WASM_CACHE_GC_TTL.
	WasmCacheGCTTL time.Duration
	// WasmCacheMaxBytes is a soft cap on the total size of the oci:// cache. When
	// the cache exceeds it, the janitor evicts unreferenced files oldest-first
	// until back under the cap, independent of TTL. 0 = unlimited.
	// SB_WASM_CACHE_MAX_BYTES.
	WasmCacheMaxBytes int64
	// EnableIsolate opts this host in to the V8-isolate (Workers-model)
	// runtime (plans/isolate-runtime.md). False (the default) keeps isolate
	// creates at ErrRuntimeNotImplemented unless the operator flips
	// SB_ENABLE_ISOLATE.
	EnableIsolate bool
	// IsolateWorkerdPath is the absolute path to the workerd binary that
	// hosts isolate groups. Required only when EnableIsolate is true;
	// distributed version-pinned + checksummed by scripts/install.sh (same
	// recipe as the runsc shim). Not stat()-ed at config load — the driver's
	// Ping() does that and /health surfaces the result, mirroring the
	// Firecracker binary handling. SB_ISOLATE_WORKERD_PATH.
	IsolateWorkerdPath string
	// IsolateRunDir holds per-group runtime state (workerd sockets, capnp
	// configs, per-sandbox egress UDS endpoints). Default
	// /run/sandboxd/isolate. SB_ISOLATE_RUN_DIR.
	IsolateRunDir string
	// IsolateGroupGranularity sets the isolate-group key granularity — the
	// unit that shares one workerd OS process (plans/isolate-runtime.md
	// §2.1). "per-tenant" (default) groups a tenant's sandboxes into one
	// process; "per-sandbox" gives every sandbox its own process (the
	// hostile-code tier: strongest boundary, lowest density). The OS-process
	// boundary between groups is the REQUIRED cross-tenant boundary, not
	// defense-in-depth garnish. SB_ISOLATE_GROUP_GRANULARITY.
	IsolateGroupGranularity string
	// IsolateUseJail wraps each workerd group process in the isolate jail
	// (chroot + cgroups + drop-priv + seccomp; internal/runtime/isolate/jail.go).
	// Default true — running workerd unjailed is a development-only posture,
	// mirroring SB_FIRECRACKER_USE_JAILER. SB_ISOLATE_USE_JAIL.
	IsolateUseJail bool
	// IsolateJailChrootBase is the parent directory for per-group chroots.
	// Default /srv/isolate-jail. SB_ISOLATE_JAIL_CHROOT_BASE.
	IsolateJailChrootBase string
	// IsolateJailUID / IsolateJailGID are the unprivileged uid/gid workerd
	// drops to inside the jail. SB_ISOLATE_JAIL_UID / SB_ISOLATE_JAIL_GID,
	// default DefaultIsolateJailID. Never root, the WASM workers' uid or a
	// uid a person logs in as (checkIsolateJailUser).
	IsolateJailUID int
	IsolateJailGID int
	// WasmWorkerDropPrivs makes every WASM worker and resident host drop to
	// WasmWorkerUID/GID, set no_new_privs and install a seccomp filter
	// before it runs a module, each in a PID namespace of its own
	// (pkg/wasm/worker/confine.go): an escape from the WASM engine is then
	// not root on the host. Default true. Applies only where sandboxd runs
	// as root on Linux; false is the escape hatch (workers then run as
	// sandboxd). SB_WASM_WORKER_DROP_PRIVS.
	WasmWorkerDropPrivs bool
	// WasmWorkerUID / WasmWorkerGID are what WASM workers drop to: a uid of
	// their own, outside the ranges useradd, systemd's dynamic users and
	// container subordinate ids hand out, and never the isolate jail's, so
	// no other process on the node shares it. SB_WASM_WORKER_UID /
	// SB_WASM_WORKER_GID.
	WasmWorkerUID int
	WasmWorkerGID int
	// IsolateJailCgroupRoot is the parent cgroup (v2) for per-group cgroups
	// (cpu.max / memory.max from the group's caps). SB_ISOLATE_JAIL_CGROUP_ROOT.
	IsolateJailCgroupRoot string
	// IsolateJailPidsMax is pids.max on each group cgroup. The jail enables
	// the pids controller and the seccomp profile allows clone/clone3, so
	// without a bound one tenant's thread/fork storm exhausts the host PID
	// space for every other tenant. 0 = unlimited, which enterprise mode
	// refuses. SB_ISOLATE_JAIL_PIDS_MAX.
	IsolateJailPidsMax int
	// IsolateSeccompMode selects how the jail's syscall filter behaves:
	// "enforce" kills the group process on an unlisted syscall (default);
	// "audit" logs it (kernel audit log) and allows it — for the first
	// real-host run against a new workerd build; "off" installs no filter
	// (only to isolate a suspected filter fault). Enterprise mode requires
	// enforce. SB_ISOLATE_SECCOMP_MODE.
	IsolateSeccompMode string
	// IsolateJitless launches workerd's V8 with --jitless (the generated
	// config's v8Flags): no executable pages and no WebAssembly, so the
	// seccomp allowlist can drop the W^X/JIT syscall surface at a large
	// throughput cost (plans/isolate-runtime.md §2.1). It needs workerd
	// v1.20261025.1 or newer: an older one aborts at every group start
	// under --jitless (#2358). In privilege mode split the root helper
	// reads the same setting for its filter. SB_ISOLATE_JITLESS.
	IsolateJitless bool
	// IsolateGroupIdleTTL is how long an isolate group may sit without
	// Create/Invoke before the idle reaper tears the workerd process down
	// (plans/isolate-runtime.md Phase 2 leftover / I22). Zero disables.
	// Default 5m. SB_ISOLATE_GROUP_IDLE_TTL.
	IsolateGroupIdleTTL time.Duration
	// IsolatePoolEnabled gates the blank-workerd warm pool (Phase 3).
	// Default true when EnableIsolate is on. SB_ISOLATE_POOL_ENABLED.
	IsolatePoolEnabled bool
	// IsolatePoolDepthDefault is the target number of blank warm hosts.
	// SB_ISOLATE_POOL_DEPTH_DEFAULT.
	IsolatePoolDepthDefault int
	// IsolatePoolRefillInterval is how often the refill loop tops up the pool.
	// SB_ISOLATE_POOL_REFILL_INTERVAL.
	IsolatePoolRefillInterval time.Duration
	// IsolateBundleGCInterval is how often unreferenced content-addressed
	// bundles are swept. Zero disables. Default 15m. SB_ISOLATE_BUNDLE_GC_INTERVAL.
	IsolateBundleGCInterval time.Duration
	// IsolateEgressPoolSize is the per-group egress-slot pool size (§4): the cap
	// on concurrently-egressing sandboxes in a group (block-all sandboxes cost no
	// slot). A sandbox beyond the pool falls back to deny-all egress (logged).
	// Default 64. SB_ISOLATE_EGRESS_POOL_SIZE.
	IsolateEgressPoolSize int
	// FirecrackerBinary is the absolute path to the `firecracker` VMM
	// binary on this host. Required only when EnableFirecracker is true.
	// Default /usr/local/bin/firecracker matches a typical install.
	// SB_FIRECRACKER_BINARY.
	FirecrackerBinary string
	// JailerBinary is the absolute path to the `jailer` helper that
	// chroots and cgroups the VMM process. Required only when
	// EnableFirecracker is true. SB_JAILER_BINARY.
	JailerBinary string
	// FirecrackerKernelImage is the absolute path to the uncompressed
	// guest kernel image (`vmlinux`) the Firecracker driver boots template
	// VMs with. One kernel per host is sufficient for Phase 1; future
	// phases may add per-template kernel selection. Required only when
	// EnableFirecracker is true. SB_FIRECRACKER_KERNEL.
	FirecrackerKernelImage string
	// FirecrackerRunDir is the parent directory that holds per-sandbox
	// runtime state (API sockets, jailer chroots, vsock UDS). Each
	// sandbox lives under <FirecrackerRunDir>/<sandbox-id>/. tmpfs is
	// recommended. Default /run/sandboxd/firecracker.
	// SB_FIRECRACKER_RUN_DIR.
	FirecrackerRunDir string
	// FirecrackerTemplatesDir is the parent directory where template
	// artifacts (kernel symlinks, rootfs.ext4, snapshot.memory,
	// snapshot.state, manifest.json) are persisted. Survives daemon
	// restarts. Default /var/lib/sandboxd/firecracker/templates.
	// SB_FIRECRACKER_TEMPLATES_DIR.
	FirecrackerTemplatesDir string
	// UseJailer wraps each Firecracker process in `jailer` for chroot +
	// cgroups + drop-priv. True is the only sane production setting; the
	// flag exists because the jailer needs root, a real user account
	// (JailerUID/GID), and a writable chroot tree — dev boxes and CI
	// without those bits boot Firecracker directly. Default true to make
	// "ship it" the path of least resistance; operators flip it off on
	// laptops. SB_FIRECRACKER_USE_JAILER.
	UseJailer bool
	// JailerChrootBase is the parent directory under which jailer creates
	// each sandbox's chroot (canonical layout: <base>/firecracker/<id>/root/).
	// Should be on a filesystem that supports the file types the guest
	// needs to see (no overlayfs underneath the rootfs.ext4 path). Default
	// /srv/jailer matches the jailer docs. SB_JAILER_CHROOT_BASE.
	JailerChrootBase string
	// JailerUID / JailerGID are the UID/GID the firecracker process drops
	// to inside the jail: every VM on the node runs as them. They should
	// be a system user of its own, sandboxd-jailer, which install.sh
	// --with-firecracker and Ansible's configure-ops.yml make and write
	// here. Under the jailer, root (0) is refused here. Unset, both are
	// DefaultJailerID; the Terraform bootstrap still writes 1000/1000 in
	// single, as a changed start script would replace the node. At start,
	// in single, sandboxd replaces a user with a login shell or in an
	// admin group (uid 1000 on many cloud images) with sandboxd-jailer,
	// making it if needed; in split it refuses such a user
	// (firecracker.EnsureJailerUser).
	// SB_JAILER_UID / SB_JAILER_GID.
	JailerUID int
	JailerGID int
	// FirecrackerTapBaseCIDR carves into /30 subnets, one per pool slot;
	// FirecrackerTapPoolSize is the number of /30s to lay out. Together
	// they cap concurrent Firecracker sandboxes on this host. Defaults
	// (172.16.0.0/20, 256) accommodate a ~256-sandbox host with room to
	// grow; production hosts override to match their networking plan.
	// See internal/network/tap.SeedConfig for the layout math.
	// SB_FIRECRACKER_TAP_BASE_CIDR / SB_FIRECRACKER_TAP_POOL_SIZE.
	FirecrackerTapBaseCIDR string
	FirecrackerTapPoolSize int
	// FirecrackerSkopeoBin / FirecrackerUmociBin / FirecrackerMkfs4Bin are
	// the absolute paths to the three subprocess binaries the OCI rootfs
	// builder shells out to. Required when EnableFirecracker is true;
	// pkg/oci.New stat-checks them at construction so a typo crashes the
	// daemon at boot rather than on first Create.
	// SB_FIRECRACKER_SKOPEO_BIN / SB_FIRECRACKER_UMOCI_BIN / SB_FIRECRACKER_MKFS_BIN.
	FirecrackerSkopeoBin string
	FirecrackerUmociBin  string
	FirecrackerMkfs4Bin  string
	// FirecrackerIPBinary is the path to the iproute2 `ip` binary. Empty
	// means "use $PATH" (the default works on every systemd host); set
	// this only when /usr/sbin is not in the daemon's PATH.
	// SB_FIRECRACKER_IP_BINARY.
	FirecrackerIPBinary string

	// FirecrackerTemplateGCEnabled gates the background sweep that drops
	// templates with no referencing sandbox and updated_at older than
	// FirecrackerTemplateGCTTL. Default true — disabling it means stale
	// templates accumulate on disk indefinitely, which is fine for dev
	// hosts but a footgun in production. SB_FIRECRACKER_TEMPLATE_GC_ENABLED.
	FirecrackerTemplateGCEnabled bool
	// FirecrackerTemplateGCInterval is the sweep cadence. Default 1h —
	// matches the order-of-magnitude of the TTL so the sweep runs ~7 times
	// per default TTL window. SB_FIRECRACKER_TEMPLATE_GC_INTERVAL.
	FirecrackerTemplateGCInterval time.Duration
	// FirecrackerTemplateGCTTL is the unreferenced-template grace window
	// before the sweep reclaims a template's row and on-disk artifacts.
	// Default 168h (7 days) per plans/snapshot-clone-fast-boot.md Phase 2.
	// Updated_at is the clock — building a sandbox from a template touches
	// nothing on the template row, so a template that is being used but
	// has no sandbox right now still ages out. Operators that want
	// long-lived templates should bump this. SB_FIRECRACKER_TEMPLATE_GC_TTL.
	FirecrackerTemplateGCTTL time.Duration

	// FirecrackerTemplateRotationInterval controls how often the rotation
	// reconciler sweeps for `ready` templates whose snapshot was last saved
	// more than FirecrackerTemplateMaxAge ago. It queues each on the
	// one-at-a-time re-save queue (service.QueueTemplateRotation): the
	// template stays ready on its old snapshot until the new one is
	// swapped in, and a failed save keeps the old one. Default 0 = rotation
	// disabled, here and on every node installed before #148, so an
	// upgrade starts no saves; install.sh writes 24h, with a 720h max age,
	// on a node's first Firecracker install.
	// SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL.
	FirecrackerTemplateRotationInterval time.Duration
	// FirecrackerTemplateMaxAge is the age threshold that turns a healthy
	// `ready` template into a rotation candidate. Default 0 = rotation
	// disabled. Setting Interval without MaxAge is operator error — the
	// reconciler would scan and find nothing to do, ticking forever; we
	// log a warning at boot in that case but don't refuse to start. 720h
	// (30 days) picks up a kernel or Firecracker upgrade; a new toolbox
	// needs the template made again, since a save reuses its disk.
	// SB_FIRECRACKER_TEMPLATE_MAX_AGE.
	FirecrackerTemplateMaxAge time.Duration

	// FirecrackerSnapshotEnabled gates the Phase 3 snapshot phase of the
	// template build pipeline. Default true. When false, templates stop
	// after rootfs.ext4 lands on disk and every Create uses the cold-boot
	// path. Useful for hosts where the snapshotter is misbehaving and
	// operators need to keep templates building.
	// SB_FIRECRACKER_SNAPSHOT_ENABLED.
	FirecrackerSnapshotEnabled bool
	// FirecrackerTemplateBuildTimeout caps the total wall-clock budget for
	// the async template build goroutine (rootfs build + optional snapshot
	// phase combined). Default 45 min — comfortably above every
	// real-world skopeo+umoci+mkfs+snapshot pipeline we've measured on
	// the fattest CUDA bases. The cap exists to bound stuck builds (a
	// wedged subprocess or a hung VMM), not to fail healthy ones.
	// SB_FIRECRACKER_TEMPLATE_BUILD_TIMEOUT.
	FirecrackerTemplateBuildTimeout time.Duration
	// FirecrackerTemplateMemoryMB / FirecrackerTemplateVCPU configure the
	// transient VMM used to capture a template snapshot. Defaults
	// 512 MiB / 1 vCPU keep snapshot.memory small — larger values
	// inflate the on-disk artifact without changing what a clone can
	// do (the clone's effective resources are pinned by the snapshot
	// state, which equals these). Treat as a tuning knob only flipped
	// when the template's init phase OOMs during the snapshot capture.
	// SB_FIRECRACKER_TEMPLATE_MEMORY_MB / SB_FIRECRACKER_TEMPLATE_VCPU.
	FirecrackerTemplateMemoryMB int
	FirecrackerTemplateVCPU     int
	// FirecrackerTemplateOverlayGB is the size, in GiB, of the writable
	// layer every sandbox made from a template gets for its root. A
	// template's root disk is shared read-only by all its sandboxes; its
	// snapshot VM formats an overlay disk of this size and mounts it over
	// the root, so each sandbox writes to its own sparse copy of that disk
	// (it takes host disk only where written). Fixed per template when it
	// is built. 0 keeps template sandboxes' roots read-only. Default 10.
	// SB_FIRECRACKER_TEMPLATE_OVERLAY_GB.
	FirecrackerTemplateOverlayGB int
	// FirecrackerSnapshotVerifyOnLoad gates SHA256 verification of
	// snapshot.memory + snapshot.state before each LoadSnapshot. Default
	// true — paying ~one-pass-over-the-file at boot is preferable to
	// resuming from a corrupted snapshot, which surfaces as silent guest
	// memory damage hours later. Bypass only for benchmarking the raw
	// load path. SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD.
	FirecrackerSnapshotVerifyOnLoad bool
	// FirecrackerSnapshotVerifyMode controls the load-time checksum
	// cadence when verification is enabled. "once" (default) verifies a
	// template once per daemon boot and file identity; "always" preserves
	// the previous per-create re-hash behavior for paranoid operators.
	// SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE.
	FirecrackerSnapshotVerifyMode string
	// FirecrackerSnapshotIOCgroup runs a KVM stop's, start's and template
	// build's file copies and hashes in a helper process started in a
	// cgroup of its own (aerolvm-snapshot-io, beside the VMs' cgroup)
	// instead of in sandboxd, so their page cache and hashing CPU are not
	// charged to sandboxd's cgroup. Each of those operations then waits
	// for one helper to start (about 50 ms), which is why it is off by
	// default. On, the free-memory probe of a Kubernetes worker counts the
	// sandboxes' cgroup's inactive page cache as free (the helper's page
	// cache lands there). Privilege mode split, cgroup v1 and kernels
	// before 5.7 keep the work in sandboxd.
	// SB_FIRECRACKER_SNAPSHOT_IO_CGROUP.
	FirecrackerSnapshotIOCgroup bool
	// FirecrackerSnapshotIOMemoryHighMB is that cgroup's memory.high in
	// MiB; 0, the default, sets none. The cgroup's page cache backs the
	// memory of VMs started from a snapshot and of templates, so a cap
	// below one stop and start of the largest guest (about 1.5 times its
	// memory) evicts pages those VMs map and slows the stop.
	// SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB.
	FirecrackerSnapshotIOMemoryHighMB int

	// FirecrackerOverlayEnabled is the daemon-wide opt-out for the
	// per-sandbox writable overlay drive (Phase 3 PR-B). Default true.
	// When false, CreateSandbox rejects any request with
	// OverlaySizeGB > 0 — a safety hatch for a host whose overlay
	// machinery (sparse alloc, mkfs, virtio-blk PATCH) is misbehaving.
	// Templates can still be built with the overlay placeholder in
	// their snapshot state; only the per-clone path is bypassed.
	// SB_FIRECRACKER_OVERLAY_ENABLED.
	FirecrackerOverlayEnabled bool
	// FirecrackerCommandFromSnapshot lets a KVM create with a
	// container_command take a template's warm-pool VM or its snapshot,
	// which send the command over vsock after the claim, instead of booting
	// the template's disks (about 1.5 s) to carry it on the kernel command
	// line. Such a create then runs with the template's CPU and memory, as a
	// create without a command does. Default false. The Nitro backend
	// ignores it. SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT.
	FirecrackerCommandFromSnapshot bool
	// FirecrackerNestedVirt lets Firecracker guests see the CPU's
	// virtualization extensions (Intel VMX, AMD SVM), so a sandbox can run
	// a VM of its own. Default false: every VM this node boots gets a CPU
	// config that hides them, which keeps KVM's nested-virtualization code
	// out of a guest's reach; almost no workload needs it. A node that
	// hides them loads only template snapshots saved the same way, and
	// rebuilds the rest; stopped sandboxes keep the CPU they started with.
	// x86_64 only (arm64 guests get no EL2 from Firecracker).
	// SB_FIRECRACKER_NESTED_VIRT.
	FirecrackerNestedVirt bool
	// FirecrackerBackend is what this node runs Firecracker VMs on: "kvm"
	// (the default; /dev/kvm on metal or with nested virtualization) or
	// "nitro" (Nitro Enclaves' direct mode on ordinary EC2 machines,
	// plans/security-gaps-m1-m4.md §4.3). Per node: a machine cannot have
	// both. A KVM node keeps today's whole fast path. A Nitro node offers
	// the firecracker-nitro runtime instead of firecracker
	// (FirecrackerRuntime). SB_FIRECRACKER_BACKEND.
	FirecrackerBackend string
	// FirecrackerNitroMode is how a Nitro node runs its VMs: "direct" (the
	// default; the host can still read the VM's memory) or "confidential"
	// (it cannot; the road to M3). Checked on every node so a typo fails at
	// start; only a Nitro node reads it. SB_FIRECRACKER_NITRO_MODE.
	FirecrackerNitroMode string
	// FirecrackerNitroEIF is the measured guest a Nitro node in
	// confidential mode boots for every VM, in place of
	// SB_FIRECRACKER_KERNEL: the EIF a release publishes with its PCRs
	// (packaging/guest-initrd). Only read in confidential mode.
	// SB_FIRECRACKER_NITRO_EIF.
	FirecrackerNitroEIF string
	// FirecrackerNitroProfile is the profile a confidential guest on this
	// node runs (PCR17): open or sealed (confidential.go).
	// SB_FIRECRACKER_NITRO_PROFILE.
	FirecrackerNitroProfile string
	// ConfidentialKMSKeyARN, ConfidentialAgentSHA256 and
	// ConfidentialProfiles are the confidential tier's release settings
	// (confidential.go).
	ConfidentialKMSKeyARN   string
	ConfidentialAgentSHA256 []string
	ConfidentialProfiles    []string
	// ConfidentialEnvKeyARN and ConfidentialEnvPublicKey are the
	// customer's env key, which a create's sealed env is sealed to, and its
	// public key (DER SubjectPublicKeyInfo); both or neither
	// (confidential.go).
	ConfidentialEnvKeyARN    string
	ConfidentialEnvPublicKey []byte
	// FirecrackerNitroParkedPool is a Nitro node's parked pool (eng review
	// D21): per image and VM shape, how many VMs to keep booted ahead of
	// time with the agent waiting inside, so a create of that image and
	// shape skips the boot. Parked VMs count toward the node's Nitro
	// limits; a real create always comes first. Empty (the default) is
	// off. A JSON list, e.g.
	// [{"image":"python:3.12-slim","vcpus":1,"memory_mb":512,"count":2}].
	// SB_FIRECRACKER_NITRO_PARKED_POOL.
	FirecrackerNitroParkedPool []NitroParkedPoolEntry
	// FirecrackerNitroParkedPoolRefillInterval is how often the parked pool
	// tops itself up. Default 5s. A claim also starts a refill at once.
	// SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL.
	FirecrackerNitroParkedPoolRefillInterval time.Duration
	// FirecrackerOverlayMkfs makes the host run `mkfs.ext4 -F` on each
	// per-sandbox overlay.ext4 right after the sparse allocation and
	// before PutDrive/PatchDrive. Default false — the guest is normally
	// expected to mkfs /dev/vdb itself on first boot. Enabling adds
	// ~50ms to every Create that requests an overlay (one mkfs.ext4
	// subprocess invocation) and reuses the existing FirecrackerMkfs4Bin
	// path. Off by default to keep the boot path lean per pr-review.md
	// §2. SB_FIRECRACKER_OVERLAY_MKFS.
	FirecrackerOverlayMkfs bool
	// FirecrackerSnapshotPostResumeTimeout bounds the best-effort
	// post_resume vsock send from the driver to the guest toolboxd
	// (carries the host wall clock so the guest can resync
	// CLOCK_REALTIME and reseed its RNG). Default 2s. A failure inside
	// the timeout is logged and does not fail Create — the clone is
	// already resumed and serving, the guest just inherits the
	// template's clock/entropy for a little longer.
	// SB_FIRECRACKER_SNAPSHOT_POST_RESUME_TIMEOUT.
	FirecrackerSnapshotPostResumeTimeout time.Duration
	// FirecrackerHandshakeTimeout is how long the driver waits for a VM's
	// guest agent to give its first answer over vsock (the handshake
	// after a boot, a start or a warm claim). Default 5s, the fixed bound
	// it had before. A server that runs inside another VM (nested KVM)
	// can boot a guest slower than that (issue #1499).
	// SB_FIRECRACKER_HANDSHAKE_TIMEOUT; loadFirecrackerHandshakeTimeout.
	FirecrackerHandshakeTimeout time.Duration

	// FirecrackerVMMPoolEnabled gates the Phase 4 warm-VMM pool. The pool
	// is fully wired: pkg/daemon constructs it, runs the refill goroutine,
	// and injects it via Driver.SetWarmPool; Driver.Create.tryAcquireWarm
	// consumes a warm VMM ahead of the cold-spawn fallback. Kept off by
	// default deliberately (ship-dark) — the warm path is code-complete but
	// none of the benchmark gates in plans/firecracker-create-latency.md
	// have been re-measured yet, so a daemon with the flag unset behaves
	// identically to today. Do NOT flip the default until those gates pass.
	// SB_FIRECRACKER_VMM_POOL_ENABLED.
	FirecrackerVMMPoolEnabled bool
	// FirecrackerVMMPoolDepthDefault is the warm-slot floor PR 4-B's
	// refill goroutine will use for any template without an explicit
	// per-template override. 0 (the default) means "do not warm any
	// template by default" — operators opt in per template once the
	// per-template knob arrives in PR 4-C or via a future
	// POST /v1/templates payload field. SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT.
	FirecrackerVMMPoolDepthDefault int
	// FirecrackerVMMPoolGCInterval is the cadence at which PR 4-B's
	// GC sweep walks the 'released' rows whose released_at is older
	// than FirecrackerVMMPoolGCTTL, tears the firecracker process
	// down (if still alive), and drops the row. Default 5m — slow
	// enough that an aggressive refresh doesn't churn SQLite, fast
	// enough that a steady-state stream of releases doesn't pile
	// stale rows up. SB_FIRECRACKER_VMM_POOL_GC_INTERVAL.
	FirecrackerVMMPoolGCInterval time.Duration
	// FirecrackerVMMPoolGCTTL is how long a slot stays in 'released'
	// before the GC sweep drops the row. The window exists so PR 4-B's
	// destroy path can observe a sandbox's release, finish tearing
	// down the VMM process, and update its in-memory bookkeeping
	// before the row disappears from under it. Default 1h.
	// SB_FIRECRACKER_VMM_POOL_GC_TTL.
	FirecrackerVMMPoolGCTTL time.Duration
	// FirecrackerVMMPoolRefillInterval is the cadence at which the
	// refill goroutine walks every warmable template and tops the
	// per-template slot count up to its configured depth. Default 5s —
	// short enough that a burst of Acquire-and-destroy churn refills
	// before the next request arrives, long enough that an idle daemon
	// isn't spawning serially. The first refill always fires at t=0
	// regardless of this value so the pool warms up promptly after
	// boot. SB_FIRECRACKER_VMM_POOL_REFILL_INTERVAL.
	FirecrackerVMMPoolRefillInterval time.Duration

	// FirecrackerRSSSamplerInterval is the cadence at which the Phase 5
	// per-VMM RSS sampler walks /proc/<pid>/statm for every registered
	// firecracker process and recomputes the aggregate admission reads.
	// Default 1s — matches the plan ("statm is fine at ~1Hz") and is
	// orders of magnitude cheaper than the firecracker spawn budget on
	// any host that can run them at all. Only consulted when
	// EnableFirecracker is true; the sampler is not constructed
	// otherwise. SB_FIRECRACKER_RSS_SAMPLER_INTERVAL.
	FirecrackerRSSSamplerInterval time.Duration
	// FirecrackerRSSWatermarkRatio is the Phase 5 effective-memory
	// safety floor as a fraction of host RAM. Admission refuses a new
	// create when (HostMem - sum-of-VMM-RSS - request) would drop below
	// this watermark. 0 disables the axis (the default) — operators opt
	// in by setting the env var. Typical setting is 0.10 (keep 10% of
	// RAM in reserve as RSS-spike headroom); higher means safer but less
	// dense, lower means denser but more sensitive to bursts. The check
	// is also gated on the sampler having produced at least one
	// observation, so a cold-start daemon falls back to nominal
	// accounting rather than admitting infinitely on the assumption that
	// "0 RSS" means "host is empty". SB_FIRECRACKER_RSS_WATERMARK_RATIO.
	FirecrackerRSSWatermarkRatio float64

	// L4PortRangeStart / L4PortRangeEnd bound the parent-host port pool that
	// raw-TCP sandbox exposures (caddy-l4) are allocated from. The allocator
	// picks a random candidate first; collisions fall back to a deterministic
	// scan. Both sides are inclusive.
	//
	// The default range [22000, 23000] sits ABOVE the Linux registered-ports
	// boundary (1024) and BELOW the default ephemeral-port range
	// (net.ipv4.ip_local_port_range, typically 32768-60999). Keeping the pool
	// out of the ephemeral range matters: if these ports overlapped, the
	// kernel could hand any of them to an unrelated outbound connection as a
	// source port, and the next L4 expose attempt to bind() that number would
	// race-fail with EADDRINUSE. 1000 slots is the deliberate concurrent-TCP-
	// exposure cap per host; raise it via the env vars if you need more, but
	// keep both bounds outside the host's ephemeral range.
	L4PortRangeStart int
	L4PortRangeEnd   int
	// L4TLSListen is the listen address for the shared TLS-SNI multiplexer.
	// Empty disables TLS-SNI exposure entirely (the daemon will reject
	// protocol="tls" requests). When set, caddy-l4 binds this address and
	// routes by SNI to per-sandbox subdomains.
	//
	// install.sh sets this to ":443" in domain mode (which always uses
	// DNS-01 wildcard issuance, so :443 is free of ACME traffic and caddy-l4
	// can own it). The HTTPS Caddy server is moved to 127.0.0.1:8443 in that
	// case. In IP/path mode (no --domain) this stays empty and caddy-l4
	// is never started.
	L4TLSListen string
	// L4TLSFallback is the local address caddy-l4 forwards a TLS connection
	// to when no per-sandbox SNI route matches — i.e. the regular HTTPS site
	// served by Caddy itself (sandbox API and the catch-all 404).
	// Required when L4TLSListen is non-empty; ignored otherwise. Default is
	// "127.0.0.1:8443" to match install.sh's relocated HTTPS listener.
	L4TLSFallback string

	// Cluster mode (Phase 1). When EnableCluster is false the daemon runs as
	// a standalone single-node sandbox runner — byte-identical to the legacy
	// behavior. When true, this node joins (or bootstraps) a Raft+gossip
	// cluster that owns the placement map (sandbox_id -> owner node). Each
	// sandbox is owned by exactly one node; the owner's local SQLite remains
	// the source of truth for sandbox state. Hot-path traffic (toolbox,
	// sessions, port forwards) is transparently reverse-proxied to the owner.
	EnableCluster bool
	// NodeRole partitions cluster-mode components across this daemon. Values
	// are one of NodeRoleServer / NodeRoleWorker / NodeRoleIngress /
	// NodeRoleMixed. Default NodeRoleMixed preserves pre-role behavior
	// (every component runs on every node). SB_NODE_ROLE. Ignored when
	// EnableCluster=false — single-node mode is implicitly "mixed".
	NodeRole string
	NodeID   string
	// CellID is the cell this node's sandboxes belong to, 1 to 255
	// (SB_CELL_ID, default 1). With CellIDKey set, new sandbox IDs carry it
	// in their first byte, masked so that only the cells can read it, and a
	// cell routes an ID without a lookup (plans/kubernetes-v2-architecture.md
	// §12.3-12.4, C12, C16). Every node of one cluster is one cell and must
	// share it.
	CellID int
	// CellIDKey masks the cell in new sandbox IDs (SB_CELL_ID_KEY, base64,
	// at least 32 bytes). Every cell of one federation shares it, and it
	// never rotates: an ID minted under one key is routed by it for life.
	// Unset, a single cell mints IDs with a random first byte: a fixed
	// first byte would itself show the cell scheme.
	CellIDKey []byte
	// CellEndpoints is every other cell's public API address, by cell
	// number (SB_CELL_ENDPOINTS, "2=https://cell2.example.com,3=..."). A
	// request for a sandbox of one of them is answered 421 with that
	// address, which the SDKs retry at (C16): cells never forward to each
	// other. Needs CellIDKey.
	CellEndpoints map[int]string
	// ReadyLeaderGrace is how long a cluster node may go without proof of a
	// working control plane before /ready answers 503 (SB_READY_LEADER_GRACE,
	// default 10 s: above a normal raft election, so one does not take a
	// node out of rotation). Kubernetes probes /ready to stop sending a
	// cut-off node traffic (Kubernetes v2 plan C1).
	ReadyLeaderGrace time.Duration
	// NodeName is the operator-friendly label gossiped to peers and shown on
	// the dashboard (e.g. "node1", "wrk2"). Display-only; raft/gossip identity
	// stays on NodeID. SB_NODE_NAME; empty falls back to NodeID at display
	// time so single-node and pre-existing deployments need no config change.
	NodeName string
	// NodeLabels are this node's placement labels: SB_NODE_LABELS ("k=v,k=v")
	// with SB_NODE_ZONE folded in under "zone". Validated at boot (Kubernetes
	// label syntax, at most 16, 63 characters each) and reported on the
	// capacity heartbeat for placement rules (plans/placement-rules.md).
	// nil = no labels; such a node never satisfies a rule.
	NodeLabels        map[string]string
	RaftBindAddr      string
	RaftAdvertiseAddr string
	RaftDataDir       string
	// RaftWALDir (SB_RAFT_WAL_DIR) puts the Raft log on a disk of its own,
	// away from the snapshots and recovery blobs in RaftDataDir: a commit
	// waits for two log writes, the leader's then a follower's
	// (internal/raftlogdir). "" keeps it in RaftDataDir/raft-wal.
	RaftWALDir          string
	GossipBindAddr      string
	GossipAdvertiseAddr string
	BootstrapPeers      []string
	ClusterBootstrap    bool
	SelfAPIAdvertiseURL string
	// DataPlaneAdvertiseHost is the host/IP other nodes use for sandbox
	// public ingress (HTTP/SNI passthrough and raw TCP proxying) when this
	// node owns a sandbox. It is intentionally separate from
	// SelfAPIAdvertiseURL: many deployments put API traffic behind a shared
	// load balancer or API-only DNS name that must not be used as the
	// owner-data-plane target. SB_DATA_PLANE_ADVERTISE_HOST.
	DataPlaneAdvertiseHost string
	// IngressAdvertiseHost is the *public* host the SDK and end users hit for
	// sandbox URLs in cluster mode. It is separate from PublicHost (which is
	// the local node's bind-or-NAT address) and from DataPlaneAdvertiseHost
	// (which is the peer-internal LAN address other nodes use). When set, the
	// Caddy client uses it as the hostname in composed sandbox URLs; when
	// empty, it falls back to PublicHost so single-node mode is unchanged.
	//
	// Operators point this at whatever the cluster's data-plane LB endpoint
	// is — a wildcard DNS record fronting the ingress nodes, a cloud NLB, a
	// MetalLB/BGP VIP, or DNS round-robin across ingress nodes. The build
	// itself does not run any load balancer; that's a deployment decision.
	// See plans/data-plane-load-balancer.md.
	// SB_INGRESS_ADVERTISE_HOST.
	IngressAdvertiseHost string
	// L4PublicHost is the host name clients dial for a raw-TCP exposure
	// (the L4 host-port pool). Empty keeps the old target: SB_DOMAIN, else
	// the public host. It exists for a domain that points at a load
	// balancer which cannot carry the pool: an AWS Network Load Balancer
	// has at most 50 listeners and the pool is 1,001 ports, so with
	// Terraform's api_load_balancer = "nlb" the domain reaches the
	// balancer and raw TCP keeps reaching the ingress nodes directly under
	// tcp.<domain>. Only the advertised URL and host change; the pool, the
	// allocator and the routes do not. SB_L4_PUBLIC_HOST.
	L4PublicHost string
	// ClusterShardAwareIngress confirms that the public ingress router is
	// shard-aware when the live ingress tier is larger than
	// cluster.MaxReplicatedIngressRouteNodes. Above that size, each ingress
	// node only owns a subset of sandbox routes; a random LB must not spray
	// sandbox traffic across every ingress node. SB_CLUSTER_SHARD_AWARE_INGRESS.
	ClusterShardAwareIngress bool
	// IngressProxyRouting enables routing without per-sandbox Caddy writes
	// (plans/ingress-proxy-routing.md): static Caddy routes, a sandboxd route
	// responder, and on ingress Agents a versioned placement delta feed
	// instead of the 5s full page-walk. Default on; per-node; rationale in
	// setup/config-defaults.md. SB_INGRESS_PROXY_ROUTING.
	//
	// Load clears it on a node it cannot apply to (no Caddy domain, see
	// IngressProxyRoutingApplies), so every reader sees it off there.
	IngressProxyRouting bool
	// ClusterOwnerCache turns on the owner cache on worker and ingress nodes
	// (internal/cluster/owner_cache.go, plan PR #1000 item E3a). Such a node
	// remembers which node owns a sandbox and forwards there without asking
	// the server tier first. The owner still checks every request and
	// answers 421 "not here" to a stale entry, so the cache changes where a
	// request goes, never the answer. Default on: every supported build
	// (v0.6.12 and later) answers "not here". It was off while an older
	// owner, which would serve or 404 a stale forward, could still be in a
	// cluster. Ignored on server-role nodes, which read their own placement
	// copy. Rationale in setup/config-defaults.md. SB_CLUSTER_OWNER_CACHE.
	ClusterOwnerCache bool
	// ClusterRouteRecheckOff turns off the F7 re-route on the node a client
	// called (pkg/api/clusterroute): a forward routed from a lookup carries no
	// route-hint token, and a call is never routed again from the raft
	// leader's copy, so a cache entry turned down is routed again from a
	// lookup, as before; and an owner whose lookup is older than the edge's
	// epoch does not ask the leader. The owner still answers "not here" to a
	// tokened forward for a sandbox it holds no row for. A rollback switch,
	// not a tuning knob: off, a call routed from a lagging reading can again
	// get the old owner's 404 for a sandbox running elsewhere.
	// SB_CLUSTER_ROUTE_RECHECK=false (default true).
	ClusterRouteRecheckOff bool
	// RouteDNSAddr is the loopback address of the sandboxd route responder
	// that the static Caddy routes query (plans/ingress-proxy-routing.md
	// §3.2). On ingress nodes the resolver routes *.rt.internal here.
	// SB_ROUTE_DNS_ADDR.
	RouteDNSAddr string
	// RouteDNSLinkAddr is a second responder listener, on the address of the
	// node's aerolvm-rt link, where the system resolver sends *.rt.internal.
	// systemd-resolved pins its socket for a link's DNS server to that link,
	// so a UDP query to the loopback address goes out the dummy link and is
	// dropped; resolved then stalls every lookup for about 20s while it falls
	// back to TCP, and does it again each time it re-probes. install.sh sets
	// it with --ingress-proxy-routing. Empty: no second listener.
	// SB_ROUTE_DNS_LINK_ADDR.
	RouteDNSLinkAddr string
	// HostPortRedirectPort is the sandboxd listener that raw-TCP host ports
	// are REDIRECTed to under ingress proxy routing when the kernel can't
	// DNAT them straight to the sandbox (stopped serverless sandboxes to
	// wake, WASM/isolate loopback mediators). Keep it outside the L4 port
	// pool. SB_HOSTPORT_REDIRECT_PORT.
	HostPortRedirectPort int
	// HostPortForwardingOff says this node writes no kernel host-port rules
	// (SB_HOSTPORT_FORWARDING=false; default on). A Kubernetes gateway pod
	// runs without root and without NET_ADMIN, so iptables cannot work there
	// (#1997). With it, ingress proxy routing engages with no forwarder:
	// iptables is never touched, nothing is pruned, and a rollback has no
	// kernel step. Only for a cluster node that runs no sandboxes (no
	// worker role): a node that runs them forwards their raw-TCP host ports
	// in the kernel.
	HostPortForwardingOff bool
	// IngressDial is how an ingress node's SNI route reaches the route
	// responder under ingress proxy routing (SB_INGRESS_DIAL). "auto"
	// (default): Caddy's aerolvm_route layer4 handler when Caddy has it,
	// else the system resolver's ~rt.internal route. "aerolvm_route": the
	// handler only, for a node with no such resolver route (a Kubernetes
	// pod). Routing then waits only for Caddy's admin API, and a Caddy that
	// answers without the handler refuses routing at once, with no 60 s
	// of resolver probes.
	IngressDial                   string
	ClusterRaftCommitTimeout      time.Duration
	ClusterCapacityGossipInterval time.Duration
	// ClusterMaxAutoVoters caps gossip-driven Raft voter promotion. Additional
	// nodes are added as non-voters so they still receive the placement log
	// without increasing quorum size. 0 means unlimited, preserving the old
	// behavior for tests or intentionally small fully-voting clusters.
	ClusterMaxAutoVoters int
	// ClusterCreateMaxPendingPerWorker caps reservation-stage creates per
	// worker. This is a leader-side queue guard: when a burst tries to send
	// more than this many not-yet-promoted creates to one worker, the leader
	// rejects with Retry-After instead of letting that worker absorb an
	// unbounded image-pull/docker-create storm. 0 disables the cap.
	// SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER.
	ClusterCreateMaxPendingPerWorker int
	// ClusterMaxSandboxes, ClusterMaxWorkers and ClusterTrial are the cell
	// limits (cell_limits.go): SB_CLUSTER_MAX_SANDBOXES,
	// SB_CLUSTER_MAX_WORKERS and SB_CLUSTER_TRIAL. 0 and false are off.
	ClusterMaxSandboxes int
	ClusterMaxWorkers   int
	ClusterTrial        bool
	// ClusterLimitsFile is SB_CLUSTER_LIMITS_FILE: a file whose caps take
	// the place of the two settings', read again when it changes
	// (internal/cluster/cell_limits_file.go). Empty: the settings alone.
	ClusterLimitsFile string
	// ClusterReserveApplyLimit bounds the create reservations the leader
	// applies at once (F28). Past it a create is turned away at once with
	// create backpressure (429, Retry-After) instead of queueing behind Raft
	// until its caller's deadline: at 512 creates at once, 122 timed out
	// that way. About 50 are in flight at 985 creates a second and over 100
	// at a cell's ceiling (G3), so the default 256 leaves room for both.
	// Only reservations are bounded, never heartbeats, deletes or repairs.
	// 0 disables the bound. SB_CLUSTER_RESERVE_APPLY_LIMIT.
	ClusterReserveApplyLimit int
	// ClusterOrphanRetryRate is how many orphaned recreate-policy sandboxes
	// the leader may move to a node with room each second, once room is
	// back after a loss (R14): each move is one Raft write, so the rate
	// bounds what recovery takes from creates. At the default 200, the
	// 33,000 sandboxes of a lost zone in a 100,000-sandbox cell wait under
	// 3 minutes for a node. SB_CLUSTER_ORPHAN_RETRY_RATE.
	ClusterOrphanRetryRate int
	// ClusterDeadOwnerGrace is how long the leader waits after memberlist marks
	// a node dead before orphaning its placements and removing it from the
	// raft configuration. Long enough to absorb transient gossip flap
	// (network blips, GC pauses) but short enough that operators don't have
	// to wait minutes to recover.
	ClusterDeadOwnerGrace time.Duration
	// ClusterRestartWindow is how long the leader waits for a node that
	// announced a restart on SIGTERM before it moves that node's sandboxes
	// (SB_CLUSTER_RESTART_WINDOW, default 120s). A planned restart is not a
	// death: without the notice a clean stop starts the dead-owner grace,
	// and an agent upgrade that takes longer than it moves every sandbox.
	// A crash sends no notice and still gets only the grace. 0 turns the
	// wait off; a window no longer than the grace changes nothing.
	ClusterRestartWindow time.Duration
	// ClusterBrake turns on the mass-death brake (brake.go): SB_CLUSTER_BRAKE,
	// on by default only on an orchestrator node with SB_CLUSTER_LINK_LISTEN.
	// ClusterBrakeShare is the share of workers that may die inside one
	// ClusterBrakeWindow before the leader holds every move and orphaning
	// it cannot confirm (SB_CLUSTER_BRAKE_SHARE, SB_CLUSTER_BRAKE_WINDOW).
	ClusterBrake       bool
	ClusterBrakeShare  float64
	ClusterBrakeWindow time.Duration
	// OwnershipLeaseFile is where a cluster worker writes its ownership lease
	// for the runtime supervisor to enforce with sandboxd down
	// (SB_OWNERSHIP_LEASE_FILE, internal/ownerlease; default empty: not
	// written). The Kubernetes worker pod sets it on a folder both the
	// agent and the runtime container mount.
	OwnershipLeaseFile string
	// ClusterGossipSecretKey, when non-empty, enables AES gossip encryption +
	// authentication. Accepts a base64-encoded 16/24/32-byte key (AES-128/192/256).
	// Required in cluster mode (Load() refuses to start otherwise). The escape
	// hatch is ClusterInsecureGossip below. SB_GOSSIP_SECRET_KEY.
	ClusterGossipSecretKey string
	// ClusterInsecureGossip explicitly opts out of the gossip-key requirement
	// when SB_ENABLE_CLUSTER=true. Only safe on a fully isolated network where
	// every peer that can reach gossip+raft ports is trusted. Default false —
	// the daemon refuses to boot in cluster mode without a gossip key. Use only
	// for ephemeral test setups. SB_CLUSTER_INSECURE_GOSSIP.
	ClusterInsecureGossip bool
	// ClusterInsecureCredentials opts out of the shared-credential-key
	// requirement in cluster mode. Without a key shared across nodes, sealed
	// registry passwords and per-mount credentials cannot be opened by a
	// failover owner even after recipient-set fan-out (local AES key still
	// must match). Default false: the daemon refuses to boot in cluster mode
	// unless either SB_CREDENTIAL_ENCRYPTION_KEY is set explicitly or a key
	// file already exists at SB_CREDENTIAL_ENCRYPTION_KEY_PATH. Set true only
	// for ephemeral test setups that don't use sealed creds.
	// SB_CLUSTER_INSECURE_CREDENTIALS.
	ClusterInsecureCredentials bool

	// SecretFanoutMinACKWait is how long SealAndDistribute waits synchronously
	// for at least one peer ACK before returning (rest of fan-out stays async).
	// Shrinks GAP-1 (owner death before any backup holds the blob). Default 2s
	// and must be positive in cluster mode.
	// SB_SECRET_FANOUT_MIN_ACK_WAIT.
	SecretFanoutMinACKWait time.Duration
	// SecretRecipientBackupCount is how many non-owner candidates join the
	// seal recipient set (N = owner + this many backups). Default 2 → 3 total.
	// Clusters smaller than N use every eligible SelectPlacement candidate.
	// SB_SECRET_RECIPIENT_BACKUP_COUNT.
	SecretRecipientBackupCount int

	// SecretProvider selects the secrets.Provider backend: "local" (default —
	// node-local AES key, never contacts a key store), "awskms", "vault" or
	// "pkcs11". The off-state is local, not "no provider". SB_SECRET_PROVIDER.
	SecretProvider string
	// SecretAWSkmsKeyID is the CMK id/arn/alias used when SecretProvider=awskms.
	// Set with another provider, the node still opens AWS KMS rows (step 1 of
	// a provider switch, plans/customer-key-custody.md §12).
	// SB_SECRET_AWS_KMS_KEY_ID.
	SecretAWSkmsKeyID string
	// SecretAWSkmsDecryptKeyIDs are other AWS KMS keys this node opens rows
	// with and never seals with, by key id or key ARN (an alias can point
	// elsewhere later): the new key, then the old one, while a cell moves
	// to another key. While one is set, rows name their key and the sweep
	// moves every row onto SecretAWSkmsKeyID (#1994).
	// SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS (comma-separated).
	SecretAWSkmsDecryptKeyIDs []string
	// Vault Transit / OpenBao settings for SecretProvider=vault
	// (plans/customer-key-custody.md §1). Set with another provider, the node
	// already opens vault rows. No Vault login code: TokenFile is written by
	// Vault Agent, or Addr points at Agent's local API proxy.
	// SB_SECRET_VAULT_ADDR, SB_SECRET_VAULT_TRANSIT_MOUNT (default transit),
	// SB_SECRET_VAULT_KEY_NAME, SB_SECRET_VAULT_TOKEN_FILE,
	// SB_SECRET_VAULT_NAMESPACE, SB_SECRET_VAULT_CACERT.
	SecretVaultAddr      string
	SecretVaultMount     string
	SecretVaultKeyName   string
	SecretVaultTokenFile string
	SecretVaultNamespace string
	SecretVaultCACert    string

	// PKCS#11 (HSM) settings for SecretProvider=pkcs11
	// (plans/customer-key-custody.md §2). The vendor module loads only in
	// the `sandboxd --pkcs11-helper` process. Set with another provider, the
	// node already opens p11 rows. SB_SECRET_PKCS11_MODULE,
	// SB_SECRET_PKCS11_TOKEN_LABEL, SB_SECRET_PKCS11_PIN_FILE (owner-only
	// mode), SB_SECRET_PKCS11_KEY_LABEL, SB_SECRET_PKCS11_DECRYPT_KEY_LABELS
	// (comma-separated, for rotation), SB_SECRET_PKCS11_GCM_IV
	// (auto|hsm|caller), SB_SECRET_PKCS11_RUN_DIR (the helper's socket).
	SecretPKCS11Module        string
	SecretPKCS11TokenLabel    string
	SecretPKCS11PINFile       string
	SecretPKCS11KeyLabel      string
	SecretPKCS11DecryptLabels []string
	SecretPKCS11GCMIV         string
	SecretPKCS11RunDir        string
	// SecretProviderStrictBoot fails daemon start when the boot canary
	// (wrap/unwrap) of any external provider fails. Default false = fail-open
	// with a warning (E4 lite). SB_SECRET_PROVIDER_STRICT_BOOT.
	SecretProviderStrictBoot bool
	// SecretProviderMaxInFlight caps foreground key-store calls per node, so
	// a restart storm cannot exceed what the customer's key store (an HSM
	// partition's session limit, one Vault active node) can take. One slot is
	// kept for creates and background work has its own 2 slots on top (eng
	// D13). Default 8, range 1-256. SB_SECRET_PROVIDER_MAX_INFLIGHT.
	SecretProviderMaxInFlight int
	// SecretProviderRecheckInterval is how often a node with wrapped
	// custody unwraps its server-key file again to notice a revoke, with
	// jitter; SecretProviderRevokeAfter consecutive revoked results stop the
	// node (about 15 minutes by default, eng D18).
	// SB_SECRET_PROVIDER_RECHECK_INTERVAL, SB_SECRET_PROVIDER_REVOKE_AFTER.
	SecretProviderRecheckInterval time.Duration
	SecretProviderRevokeAfter     int
	// SecretAuditRetentionDays is how long local secrets.jsonl events are kept
	// before PruneSecretAudit drops them. Default 30. SB_SECRET_AUDIT_RETENTION_DAYS.
	SecretAuditRetentionDays int
	// SecretAuditStrictBoot refuses daemon startup when the local audit writer
	// cannot be opened. Default true because silently running without an
	// evidence stream is not a safe production state. Tests and embedders with
	// no DBPath remain unaffected. SB_SECRET_AUDIT_STRICT_BOOT.
	SecretAuditStrictBoot bool
	// SecretAuditBootVerify selects how much of secrets.jsonl boot re-reads
	// before the writer opens. "full" (default) verifies every record, one
	// pass, O(1) memory: boot is O(retained volume). "checkpoint" verifies
	// from the writer's last fsynced checkpoint (secrets.verified) — O(bytes
	// since the last sync) — and re-verifies the whole chain in the
	// background right after boot; a failure there withholds local audit
	// reads (503) and fires the critical alert instead of refusing to start.
	// SB_SECRET_AUDIT_BOOT_VERIFY.
	SecretAuditBootVerify string
	// SecretAuditExternalWitness requires a non-noop control-plane Witness so
	// audit chain heads leave the node. Required when SB_ENTERPRISE_MODE=true
	// — local JSONL alone must not claim tamper-evidence. Managed builds wire
	// a real Witness; open-source enterprise boots fail closed without one.
	// SB_SECRET_AUDIT_EXTERNAL_WITNESS (default false; forced true in enterprise).
	SecretAuditExternalWitness bool
	// SecretAuditWitnessInterval is how often local hash-chain heads are shipped
	// to the configured Witness. Security parameter (detection granularity).
	// Default 30s. SB_SECRET_AUDIT_WITNESS_INTERVAL.
	SecretAuditWitnessInterval time.Duration
	// SecretTombRetentionDays bounds deletion tombstone growth after all peer
	// delete ACKs complete. Zero disables GC. Rows with a live sandbox, sealed
	// secret, or pending outbox are never eligible. Default 30.
	// SB_SECRET_TOMB_RETENTION_DAYS.
	SecretTombRetentionDays int
	// SecretOutboxStandaloneGrace is how long a node running WITHOUT cluster
	// mode keeps peer secret obligations (pending peer PUTs and DELETEs, and
	// sealed rows for sandboxes it no longer has) before retiring them. A
	// standalone node can never reach those peers, so the rows would otherwise
	// leak forever after a cluster→single-node downgrade; the grace covers a
	// brief cluster-off restart so a node that rejoins within it still holds
	// its obligations. Zero retires them on the first sweep. Default 1h.
	// SB_SECRET_OUTBOX_STANDALONE_GRACE.
	SecretOutboxStandaloneGrace time.Duration
	// EgressAttributionEnabled records host-mediated egress destinations
	// (wasm NetMediator + isolate proxy) into the secret-audit JSONL. Default
	// ON — observational, dial-path only, never on create. Escape hatch:
	// SB_EGRESS_ATTRIBUTION_ENABLED=false.
	EgressAttributionEnabled bool
	// AuditIngestPort is the loopback HTTP port wasm workers POST egress audit
	// events to (POST /internal/audit/egress). Default 0 (ephemeral) so multiple
	// local daemons do not collide. SB_AUDIT_INGEST_PORT.
	AuditIngestPort int
	// AuditIngestToken is the daemon-only signing key for scoped worker
	// capabilities. Empty at boot mints a random key. It is never exported to
	// worker subprocesses.
	// SB_AUDIT_INGEST_TOKEN.
	AuditIngestToken string
	// AuditIngestTokenPrevious is the ingest key before a rotation of
	// SB_AUDIT_INGEST_TOKEN: worker capabilities it signed are still
	// accepted for 24 hours after sandboxd starts, so a rotation loses no
	// record while running workers move to the new key (#2059). Held in
	// memory only, never written to disk. Empty is a hard cut: what the old
	// key signed is refused. SB_AUDIT_INGEST_TOKEN_PREVIOUS.
	AuditIngestTokenPrevious string
	// SecretAuditExportURL, when set, enables periodic HTTP POST of new JSONL
	// audit segments (off-node batch export). Empty means disk loss loses
	// events that were never witnessed/exported. SB_SECRET_AUDIT_EXPORT_URL.
	SecretAuditExportURL string
	// SecretAuditExportBearerToken authenticates the daemon to the HTTP audit
	// receiver. Required with SecretAuditExportURL in enterprise mode.
	// SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN.
	SecretAuditExportBearerToken string

	// Audit export connectors (plans/audit-export-connectors.md). Modeled on
	// kube-apiserver audit backends: the local JSONL is the buffer, a cursor
	// tailer ships batches, and the backend is pluggable. Raft never holds
	// history.
	//
	// AuditExportBackend selects noop|stdout|file|webhook|s3|bus. Empty
	// resolves to webhook when SecretAuditExportURL is set, else noop.
	// SB_AUDIT_EXPORT_BACKEND.
	AuditExportBackend string
	// AuditExportBatchMax bounds events per shipped batch. SB_AUDIT_EXPORT_BATCH_MAX.
	AuditExportBatchMax int
	// AuditExportFlushInterval is the tailer tick. SB_AUDIT_EXPORT_FLUSH_INTERVAL.
	AuditExportFlushInterval time.Duration
	// AuditExportMaxBackoff caps retry delay after a failed export.
	// SB_AUDIT_EXPORT_MAX_BACKOFF.
	AuditExportMaxBackoff time.Duration
	// AuditExportShutdownDrain bounds the last export a stopping node makes,
	// after its audit writer has closed: what the tailer had not shipped yet
	// goes then, or the node's disk is its only copy. 0 or less skips it.
	// The 3s default keeps the timed steps of a stop inside a Kubernetes
	// worker pod's 30s grace: the cluster step (up to 15s), the listener drain (up
	// to 10s), stopping the witness loop and the export loop (up to 0.25s
	// each: a pass in flight is cancelled), this drain (3s) and its
	// wind-down (up to 0.25s) add up to 28.75s.
	// SB_AUDIT_EXPORT_SHUTDOWN_DRAIN.
	AuditExportShutdownDrain time.Duration
	// AuditQueueMax is the bounded in-memory emit queue. 0 keeps the built-in
	// default (1024, 8192 in enterprise mode). SB_AUDIT_QUEUE_MAX.
	AuditQueueMax int
	// AuditOverflowPolicy is what a full queue does: "gap" drops and writes a
	// counted gap marker; "spill" durable-appends to a spill file. Empty
	// keeps the built-in default (gap; spill in enterprise mode).
	// SB_AUDIT_OVERFLOW_POLICY.
	AuditOverflowPolicy string
	// AuditEgressSandboxRate / AuditEgressSandboxBurst are the per-sandbox
	// egress evidence budget: a token bucket of egress records per second
	// with the given burst, applied at the audit writer on every path (worker
	// ingest, worker spill, in-process mediators). Records over budget are
	// coalesced into one rate_limited record per sandbox instead of written,
	// so a busy or compromised sandbox cannot grow the node-global evidence
	// file or starve other tenants' records. Rate 0 disables the budget
	// (refused in enterprise mode). SB_AUDIT_EGRESS_SANDBOX_RATE,
	// SB_AUDIT_EGRESS_SANDBOX_BURST.
	AuditEgressSandboxRate  float64
	AuditEgressSandboxBurst int
	// AuditWasmSpillMaxBytes caps all WASM worker audit spill folders on
	// the node together (<data dir>/audit/wasm-spill). Each worker keeps
	// its own file under auditlog.WorkerSpillMaxBytes; nothing else bounds
	// how many there are. sandboxd's audit drain sizes them every few
	// seconds and, past this, removes the largest unread, one gap each
	// (#2336). It cannot be below one worker's cap. Default 1 GiB.
	// SB_AUDIT_WASM_SPILL_MAX_BYTES.
	AuditWasmSpillMaxBytes int64
	// AuditExportFilePath is the file backend target ("-" = stdout).
	// SB_AUDIT_EXPORT_FILE_PATH.
	AuditExportFilePath string
	// AuditExportWebhookHMACKey signs webhook bodies (X-Aerol-Signature).
	// SB_AUDIT_EXPORT_WEBHOOK_HMAC_KEY.
	AuditExportWebhookHMACKey string
	// AuditExportWebhookCAFile / CertFile / KeyFile configure receiver
	// pinning and client-certificate (mTLS) authentication.
	// SB_AUDIT_EXPORT_WEBHOOK_{CA,CERT,KEY}_FILE.
	AuditExportWebhookCAFile   string
	AuditExportWebhookCertFile string
	AuditExportWebhookKeyFile  string
	// AuditExportS3* target any S3-compatible object store; credentials come
	// from the default AWS chain. SB_AUDIT_EXPORT_S3_{BUCKET,PREFIX,ENDPOINT,REGION,PATH_STYLE}.
	AuditExportS3Bucket    string
	AuditExportS3Prefix    string
	AuditExportS3Endpoint  string
	AuditExportS3Region    string
	AuditExportS3PathStyle bool
	// AuditExportBusBrokers / Topic feed a registered bus publisher.
	// SB_AUDIT_EXPORT_BUS_{BROKERS,TOPIC}.
	AuditExportBusBrokers string
	AuditExportBusTopic   string
	// AuditWitness* let the open-source build supply the off-node audit
	// witness enterprise mode requires: an S3 bucket with Object Lock
	// (plans/open-audit-witness.md). Empty backend = no witness from here,
	// and nothing talks to S3; a provider-supplied witness wins regardless.
	// Credentials come from the default AWS chain, as for the S3 exporter.
	// SB_AUDIT_WITNESS_{BACKEND,S3_BUCKET,S3_PREFIX,S3_ENDPOINT,S3_REGION,S3_PATH_STYLE}.
	AuditWitnessBackend     string
	AuditWitnessS3Bucket    string
	AuditWitnessS3Prefix    string
	AuditWitnessS3Endpoint  string
	AuditWitnessS3Region    string
	AuditWitnessS3PathStyle bool
	// AuditDeletedGrace bounds how long the Raft FSM keeps a routing stub
	// (owner_ref + evidence nodes) for a deleted sandbox so ingress can still
	// route a post-delete audit read. It is a short grace, never history: 0
	// disables the stub entirely and post-delete history is the export
	// backend's job. Default 1h, hard cap 24h. SB_AUDIT_DELETED_GRACE.
	AuditDeletedGrace time.Duration
	// AuditDeletedIndexMax hard-caps that stub index; the oldest entries are
	// evicted first. Bounds FSM memory and snapshot size regardless of delete
	// rate. Default 100000. SB_AUDIT_DELETED_INDEX_MAX.
	AuditDeletedIndexMax int
	// AuditDeletedAwaitMax caps the delete records a remote cell keeps for
	// the nodes that may still hold a copy (internal/cluster
	// delete_proof_await.go): those records sit outside the grace and
	// AuditDeletedIndexMax until their nodes confirm. Past the cap a delete
	// keeps an ordinary record. The leader stamps its value into each
	// delete, so every server applies the same cap. 0 is the default,
	// DefaultAuditDeletedAwaitMax. SB_AUDIT_DELETED_AWAIT_MAX.
	AuditDeletedAwaitMax int
	// AuditRateLimitIdentity is the per-OwnerRef token rate (req/s) for
	// GET /v1/sandboxes/{id}/audit. Security parameter (amplification bound).
	// SB_AUDIT_RATE_LIMIT_IDENTITY. Default 10.
	AuditRateLimitIdentity float64
	// AuditRateLimitOperator is the operator-PAT bucket rate (req/s). Generous
	// so incident response is not throttled like a tenant. Default 50.
	// SB_AUDIT_RATE_LIMIT_OPERATOR.
	AuditRateLimitOperator float64
	// AuditRateLimitNode is the global per-node ceiling (req/s) on audit
	// fan-out requests. Default 50. SB_AUDIT_RATE_LIMIT_NODE.
	AuditRateLimitNode float64
	// AuditIndexEnabled keeps a per-sandbox read index (secret_audit_index)
	// over the local audit JSONL so GET /v1/sandboxes/{id}/audit is O(page)
	// instead of a scan of every retained event. Derived data, rebuilt from
	// the file whenever they disagree. Off means every page scans the file.
	// SB_AUDIT_INDEX_ENABLED. Default true.
	AuditIndexEnabled bool
	// AuditAPIRecords is which API calls write a kind "api" chain record
	// (plans/identity-and-access.md §5.9): "mutations" (default) records
	// every non-GET call, every toolbox call, every refused call and token
	// listing; "all" adds plain GETs; "off" records none (refused in
	// enterprise mode). SB_AUDIT_API_RECORDS.
	AuditAPIRecords string
	// AuditAPIFloodControl is how a flood of api records is bounded (CEO
	// review D14): "budget" (default) is a token bucket per (sandbox,
	// caller), with calls over it counted into one rate_limited record;
	// "coalesce" merges identical calls made within one second; "both"
	// coalesces, then budgets. A node hosting sandboxes of more than one
	// owner always budgets, so "coalesce" runs as "both" there.
	// SB_AUDIT_API_FLOOD_CONTROL.
	AuditAPIFloodControl string
	// AuditAPIRate / AuditAPIBurst are that budget: records per second per
	// (sandbox, caller), and the burst. SB_AUDIT_API_RATE (20),
	// SB_AUDIT_API_BURST (100).
	AuditAPIRate  float64
	AuditAPIBurst int
	// AuditExecCommand is what an exec record says about the command:
	// "digest" (default) is a keyed digest of the request body only (an HMAC
	// under the server key, so a log reader cannot test guesses), because
	// commands carry secrets; "full" also records the argv, never the
	// environment. SB_AUDIT_EXEC_COMMAND.
	AuditExecCommand string
	// AuditAPIDurable makes token create, token revoke and sandbox delete
	// wait for their record to reach disk. Default false; true in enterprise
	// mode, which refuses false. SB_AUDIT_API_DURABLE.
	AuditAPIDurable bool

	// IdentityEnabled turns on sandboxd's own named credentials: scoped API
	// tokens (avm_…) and SSO through OIDC (plans/identity-and-access.md).
	// Off by default, and off is byte for byte the PAT-only server (L8).
	// With it on the daemon refuses to boot next to a provider that brings
	// its own token Validator. SB_IDENTITY_ENABLED.
	IdentityEnabled bool
	// IdentitySyncInterval is how often a cluster node without Raft state
	// polls the server tier for token changes (the token mirror). A poll
	// that finds nothing new is a 304 from an in-memory compare.
	// SB_IDENTITY_SYNC_INTERVAL. Default 5s.
	IdentitySyncInterval time.Duration
	// IdentityMaxStale is how long a token mirror may go without a sync
	// before the node refuses API tokens with 503 (metrics.read routes
	// excepted, CEO review D16). SB_IDENTITY_MAX_STALE. Default 60s; 6h
	// on a remote-mode node (DefaultRemoteIdentityMaxStale).
	IdentityMaxStale time.Duration
	// TokenMaxTTL caps an API token's lifetime: every token expires.
	// SB_TOKEN_MAX_TTL. Default 8760h (365 days); 2160h (90 days) in
	// enterprise mode, which refuses anything longer.
	TokenMaxTTL time.Duration
	// SandboxTokenMaxTTL caps a sandbox token's lifetime (pkg/sandboxtoken,
	// POST /v1/sandboxes/{id}/tokens). There is no per-token revocation
	// list, only a per-sandbox revoke, so this cap is how long a leaked
	// token works if nobody revokes its sandbox's tokens, and how long a
	// rotation must wait between promoting a server key and retiring the
	// old one.
	// SB_SANDBOX_TOKEN_MAX_TTL. Default 24h; at most 720h (30 days).
	SandboxTokenMaxTTL time.Duration
	// IdentityFile is the identity file (plans/identity-and-access.md
	// §5.5): the OIDC issuers this node trusts and the group-to-role
	// bindings. Empty with IdentityEnabled is tokens-only mode (avm_ tokens,
	// no SSO). It needs IdentityEnabled: Load refuses it alone, so an
	// operator never believes SSO and the deny list are on when they are
	// not. SB_IDENTITY_FILE.
	IdentityFile string
	// IdentityIssuerURL makes this deployment an OIDC issuer for sandbox
	// cloud identities (plans/sandbox-cloud-identity.md D1.1): the HTTPS
	// public URL of the API, with no path, that customers' clouds fetch
	// /.well-known/openid-configuration and the JWKS from. Empty turns the
	// feature off: create refuses `identity` and the documents 404. Every
	// node of a cluster must carry the same value. SB_IDENTITY_ISSUER_URL.
	IdentityIssuerURL string
	// IdentityIssuerBucket is the S3 bucket the issuer is, when it is one
	// (cloudidentity.S3IssuerRegion): a remote cell's signer gateways write
	// the discovery document and the JWKS there (internal/issuerbucket),
	// since nothing else serves them at that address. Empty: nothing is
	// written to S3. SB_IDENTITY_ISSUER_BUCKET, with SB_IDENTITY_ISSUER_URL
	// set to the bucket's regional address.
	IdentityIssuerBucket string
	// IdentityIssuerBucketRegion is the bucket's region, read from the
	// issuer URL.
	IdentityIssuerBucketRegion string
	// IdentityIssuerBucketRole is the IAM role the gateways write the
	// bucket as, taken with the pod's web identity token
	// (AWS_WEB_IDENTITY_TOKEN_FILE). On EKS the gateways' account has
	// another role already (AWS_ROLE_ARN), which the workers' account
	// shares, and no worker may write the JWKS. Empty: the default AWS
	// credential chain. SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN.
	IdentityIssuerBucketRole string
	// IdentityKeyLead is how long the next signing key is in the JWKS
	// before a rotation may make it sign, so caches and copies of the JWKS
	// hold it before any token names it. The node that adds the next key
	// stamps it with its own value, so set the same on every node. Longer
	// gives copies of the issuer documents that are made on a schedule time
	// to pick it up. SB_IDENTITY_KEY_LEAD, a duration from 6m to 24h
	// (cloudidentity.MinNextKeyLead, MaxNextKeyLead); default 15m.
	IdentityKeyLead time.Duration

	// PATTokenPrevious is also accepted as the PAT during a rotation, in
	// constant time; nodes always send PATToken. Set it on every node with
	// the new token as SB_PAT_TOKEN, restart in turn, then remove it.
	// SB_PAT_TOKEN_PREVIOUS (plans/identity-and-access.md §5.11).
	PATTokenPrevious string
	// PATTokenSHA256 holds the lowercase hex SHA-256 of the operator PAT,
	// and during a rotation of the previous one too. A worker or ingress
	// node that joined without the PAT holds these instead of it
	// (pat_verifier.go): it accepts a bearer whose hash is listed as the
	// PAT, and its own SB_PAT_TOKEN, which then does not match, works
	// only for local tools on this node. SB_PAT_TOKEN_SHA256, comma
	// separated.
	PATTokenSHA256 []string
	// PATScope is where the PAT is accepted: PATScopeAny (default, as
	// before) or PATScopeHost (a loopback TCP peer on the API listener and
	// mTLS cluster peers only). SB_PAT_SCOPE.
	PATScope string
	// NodeSelfCalls is what the API does with a node's call, as itself
	// and with no forward marker, to a customer route no node calls that
	// way (#2015), and with a node's forward of a call a tool on it made
	// with the node's own token, to a route no such forward may reach
	// (#2406): NodeSelfCallsEnforce (the default) refuses it,
	// NodeSelfCallsObserve counts and logs it and lets it through.
	// SB_NODE_SELF_CALLS.
	NodeSelfCalls string
	// PublicAPISocket is the Unix socket sandboxd opens for Caddy under
	// PATScopeHost: every request on it is public, so a PAT there is
	// refused. Unused under PATScopeAny. SB_PUBLIC_API_SOCKET.
	PublicAPISocket string
	// PublicAPISocketGroup is the group that may reach PublicAPISocket
	// (Caddy's): a name, or a numeric gid used as is. Default "caddy".
	// SB_PUBLIC_API_SOCKET_GROUP.
	PublicAPISocketGroup string
	// PATLocalListen, under PATScopeHost, is a loopback listener of its own
	// (127.0.0.1:<port> or [::1]:<port>) where the PAT is taken from this
	// host; the API port then counts no peer as this host, loopback
	// included. Empty: the API port's loopback peers count as this host,
	// as on a VM. SB_PAT_LOCAL_LISTEN.
	PATLocalListen string
	// LivenessSocket is the Unix socket sandboxd answers liveness on from
	// the first moment of its boot, for the install.sh watchdog. It does no
	// I/O and takes no lock, so a daemon busy serving the API still answers
	// it. Empty means off. SB_LIVENESS_SOCKET.
	LivenessSocket string
	// APIListMaxInflight bounds the cluster-wide sandbox lists (v1 and the
	// Daytona, E2B and Runloop facades) this node runs at once; past it a
	// list waits at most APIListQueueWait for a slot and is otherwise
	// answered 503 + Retry-After. 0 = no limit. SB_API_LIST_MAX_INFLIGHT,
	// SB_API_LIST_QUEUE_WAIT (api_admission.go).
	APIListMaxInflight int
	APIListQueueWait   time.Duration
	// APIListMaxInflightPerTenant is how many of those slots one tenant (the
	// owner a credential acts for; every unscoped caller is the one
	// "operator" tenant) may hold; past it the tenant's lists wait their
	// turn and are otherwise answered 429 + Retry-After. Resolved at load:
	// a quarter of APIListMaxInflight (at least 1) when unset, and
	// APIListMaxInflight itself (no share) for an explicit 0.
	// SB_API_LIST_MAX_INFLIGHT_PER_TENANT.
	APIListMaxInflightPerTenant int
	// OperatorVolumeScope pins the scope segment of the operator's platform
	// volumes. Empty keeps the legacy op-<hash(PAT)>, which a PAT rotation
	// would move (H2). SB_OPERATOR_VOLUME_SCOPE.
	OperatorVolumeScope string
	// L4FallbackProxyProtocol makes the caddy-l4 SNI fallback route send a
	// PROXY v2 header to the 8443 HTTPS site, so Caddy, and through its
	// X-AerolVM-Client-IP header sandboxd, see the real client address
	// (CEO review D12). On only together with the site's proxy_protocol
	// listener wrapper, which install.sh writes in the same step: on without
	// it, every public HTTPS handshake fails. Default false.
	// SB_L4_FALLBACK_PROXY_PROTOCOL.
	L4FallbackProxyProtocol bool

	// MCPEnabled mounts the remote MCP endpoint (/mcp) on the API server
	// (plans/mcp-server-and-agent-cli.md §5.7). Off by default: it is a new
	// public surface, and operators opt in like every other new listener
	// (setup/config-defaults.md). SB_MCP_ENABLED.
	MCPEnabled bool
	// MCPAllowedOrigins lists browser origins allowed to call /mcp; a
	// request carrying any other Origin is refused (DNS rebinding). MCP
	// clients outside a browser send none. Comma list, default empty.
	// SB_MCP_ALLOWED_ORIGINS.
	MCPAllowedOrigins []string
	// MCPAllowedHosts, when set, lists the Host values /mcp answers to.
	// Comma list, default empty (any host). SB_MCP_ALLOWED_HOSTS.
	MCPAllowedHosts []string
	// MCPRateLimit is the per-token request rate (req/s) on /mcp, burst
	// twice that. Default 20. SB_MCP_RATE_LIMIT.
	MCPRateLimit float64

	// Facade configuration read once here (not per request in the facades):
	// which image/template a tenant lands on through each compatibility API.
	// Each facade still parses its own format and applies its own defaults;
	// config only owns the env read so there is one place the deployment sets
	// them. DaytonaDefaultImage (SB_DAYTONA_DEFAULT_IMAGE) is the image a
	// Daytona create falls back to; E2BTemplateMapJSON (SB_E2B_TEMPLATE_MAP_JSON)
	// and RunloopBlueprintMapJSON (SB_RUNLOOP_BLUEPRINT_MAP_JSON) are the
	// template/blueprint→image maps; E2BClientID (SB_E2B_CLIENT_ID) is the
	// client id the E2B SDK echoes.
	DaytonaDefaultImage     string
	E2BTemplateMapJSON      string
	E2BClientID             string
	RunloopBlueprintMapJSON string

	// Cluster-internal mTLS. When enabled, leader-forwarded raft applies (and
	// any other future cluster-internal RPC) ride over a separate HTTPS listener
	// that requires a client certificate signed by the cluster CA. Without TLS
	// the same RPCs ride over the public API URL with only the shared PAT for
	// auth — fine on a private overlay, but a client-cert pin is the right
	// default for any internet-adjacent deployment.
	//
	// ClusterTLSDir holds ca.crt, node.crt, and node.key. The CA signing key
	// must not be distributed to joiners or retained in this daemon runtime
	// directory in enterprise mode. SB_CLUSTER_TLS_DIR.
	ClusterTLSDir string
	// ClusterExternalCA is the external-CA mode (C23, plan §15.2.1): the
	// TLS dir's ca.crt is the bank's CA and node.crt and node.key the
	// pod's certificate from cert-manager. No server holds a CA key, so a
	// token join, a new join token and a certificate renewal are refused; a
	// node joins by its certificate and cert-manager renews it.
	// SB_CLUSTER_EXTERNAL_CA.
	ClusterExternalCA bool
	// ClusterCAPinsFile is the pins file (ca_pins.go): which sub-CA of the
	// external CA may sign which role. Empty: the CA signs every role, as
	// before. SB_CLUSTER_CA_PINS_FILE.
	ClusterCAPinsFile string
	// ClusterInsecureNoRolePins lets a remote gateway or worker run with no
	// role pins: a lab on one machine only (ca_pins.go, checkRemoteRolePins).
	// SB_CLUSTER_INSECURE_NO_ROLE_PINS.
	ClusterInsecureNoRolePins bool
	// ClusterRaftRequireRole makes the Raft transport refuse a certificate
	// that names no role (a legacy one: cluster-sign-node.sh signs none),
	// and this node refuse to start unless its own certificate names
	// server. Off: a role-less certificate is taken as before, counted
	// (aerolvm_cluster_raft_legacy_cert_handshakes_total). A certificate that
	// names any role but server is refused either way.
	// SB_CLUSTER_RAFT_REQUIRE_ROLE.
	ClusterRaftRequireRole bool
	// ClusterInternalListenAddr is the bind address for the mTLS internal
	// listener. SB_CLUSTER_INTERNAL_LISTEN. Default 0.0.0.0:7002.
	ClusterInternalListenAddr string
	// ClusterInternalAdvertiseURL is the URL peers dial for cluster-internal
	// RPCs. Falls back to https://<derived-host>:<internal-port> when empty.
	// Must be HTTPS — plaintext defeats the purpose. SB_CLUSTER_INTERNAL_ADVERTISE.
	ClusterInternalAdvertiseURL string
	// BYOC link (link.go). ClusterLinkListenAddr is an orchestrator node's
	// link listener, SB_CLUSTER_LINK_LISTEN, empty for off.
	// ClusterOrchestratorRemote is SB_CLUSTER_ORCHESTRATOR=remote on
	// gateways and workers. ClusterOrchestratorFile is where a remote
	// gateway reads the orchestrator's link endpoints,
	// SB_CLUSTER_ORCHESTRATOR_FILE. ClusterLinkEntryListenAddr is a remote
	// gateway's entry for its workers, SB_CLUSTER_LINK_ENTRY_LISTEN.
	// ClusterLinkEndpoints, SB_CLUSTER_LINK_ENDPOINTS on an orchestrator
	// node, are the link addresses remote gateways dial, sent in a remote
	// join's answer.
	ClusterLinkListenAddr      string
	ClusterOrchestratorRemote  bool
	ClusterOrchestratorFile    string
	ClusterLinkEntryListenAddr string
	ClusterLinkEndpoints       []string
	// ClusterGatewaySignerSecret is the Secret, in the gateway's own
	// namespace, that a remote cell's gateways keep their token signing
	// state in (internal/gatewaysigner), SB_CLUSTER_GATEWAY_SIGNER_SECRET.
	// The chart makes it. Only a remote gateway takes the setting.
	ClusterGatewaySignerSecret string
	// ClusterGatewayIdentityConfigMap is the ConfigMap, in the gateway's
	// own namespace, that holds the customer's Helm identity file,
	// SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP. A signer gateway reads it
	// through the Kubernetes API, under the key SB_IDENTITY_FILE names, and
	// signs each change as the next approved version (Phase 4i, #2168).
	ClusterGatewayIdentityConfigMap string
	// ClusterGatewayRootConfigMap is the ConfigMap, in the gateway's own
	// namespace, that a signer gateway publishes the gateways' root to
	// (#2004, gatewaysigner RootMap), SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP.
	// The chart makes it and lets the gateways update it; the operator's
	// Role, which covers every ConfigMap in the namespace, can too.
	ClusterGatewayRootConfigMap string
	// ClusterGatewayRootNamespaces are the other namespaces the signer
	// gateway writes the same ConfigMap in, SB_CLUSTER_GATEWAY_ROOT_NAMESPACES
	// (a comma list): the workers' namespace. A pod mounts a ConfigMap of
	// its own namespace only, and the workers run in another one.
	ClusterGatewayRootNamespaces []string
	// GatewayRootFile is that ConfigMap's roots key as a remote cell's
	// gateway or worker mounts it, read-only, SB_GATEWAY_ROOT_FILE. It is
	// the only root a worker checks key-set entries with: with none, a
	// worker takes no entry and so checks no sandbox token.
	GatewayRootFile string
	// ClusterLinkLanes, SB_CLUSTER_LINK_LANES on an orchestrator node, is
	// how many link sessions one gateway may hold to it (1 to
	// MaxLinkLanes); 0 means the cluster package's default, 4.
	ClusterLinkLanes int
	// ClusterCutoffOptOut is SB_CLUSTER_CUTOFF_CREATES=false on a remote
	// cell's gateway: the customer turns cut-off creates off for it, so it
	// asks the cell for no share of the cut-off grant (the cut-off design
	// note, Q4). It can only lower what the cell grants. Stored the other
	// way round, so a Config built in code takes part, as the default does.
	ClusterCutoffOptOut bool
	// FleetCellID (SB_FLEET_CELL_ID) and FleetTicketKeys
	// (SB_FLEET_TICKET_KEY, then SB_FLEET_TICKET_KEY_NEXT) are a remote
	// cell's fleet ticket settings (fleet_ticket.go). No key: tickets off.
	FleetCellID     string
	FleetTicketKeys []ed25519.PublicKey
	// ClusterEdgeDomain (SB_CLUSTER_EDGE_DOMAIN), ClusterEdgeDenied
	// (SB_CLUSTER_EDGE_DENY) and ClusterEdgeHostZones
	// (SB_CLUSTER_EDGE_HOST_ZONES) are what a remote cell checks an edge
	// state report against (edge_state.go).
	ClusterEdgeDomain    string
	ClusterEdgeDenied    edgedns.Denied
	ClusterEdgeHostZones []string
	// ClusterEdgeAllowSharedCloudZone is
	// SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true: ClusterEdgeHostZones
	// may hold a zone a cloud runs for all its customers (#2207).
	ClusterEdgeAllowSharedCloudZone bool
	// ClusterEdgeReportFile is SB_CLUSTER_EDGE_REPORT_FILE: on a remote
	// data plane's gateway, the edge state report it sends the cell
	// (edge_state.go, #2268). Empty: it sends none.
	ClusterEdgeReportFile string
	// ClusterNoSandboxRoutes is SB_CLUSTER_SERVE_SANDBOX_ROUTES=false: an
	// orchestrator node that serves no sandbox route (D5). Stored the
	// other way round so a Config built in code serves them, as before.
	ClusterNoSandboxRoutes bool
	// ClusterInsecureSharedRing is SB_CLUSTER_INSECURE_SHARED_RING=true: a
	// lab's orchestrator node with a link listener keeps one shared key
	// ring instead of the control ring alone (key_rings.go). Never in
	// enterprise mode.
	ClusterInsecureSharedRing bool
	// ClusterJoinListenAddr is the join listener (plans/kubectl-style-
	// cluster-ops.md eng D3): TLS with this server's node cert, no client
	// cert, and only the three join paths. Server roles in cluster mode
	// default to 0.0.0.0:7003; workers and ingress nodes never open it, and
	// "off" turns it off on a server. 7002 keeps requiring a client cert.
	// SB_CLUSTER_JOIN_LISTEN_ADDR.
	ClusterJoinListenAddr string
	// ClusterJoinTrustedProxies are the ranges of the TLS-passthrough
	// proxies in front of the join listener (#2785), such as a managed
	// cell's link routers. A connection from them must start with a PROXY
	// protocol v2 header, whose source the listener's rate limit and audit
	// then key on; any other peer that sends one is refused. Empty (the
	// default): no header is read, and the TCP peer is the source, as
	// before. SB_CLUSTER_JOIN_TRUSTED_PROXIES; 0.0.0.0/0 and ::/0 are
	// refused.
	ClusterJoinTrustedProxies []netip.Prefix
	// ClusterJoinProxyHeader is whether a trusted proxy must send the
	// header (JoinProxyHeaderRequired, the default) or may
	// (JoinProxyHeaderOptional: without it, its own address is the
	// source), for a rollout with no moment when joins are refused.
	// SB_CLUSTER_JOIN_PROXY_HEADER.
	ClusterJoinProxyHeader string
	// ClusterCADir is the CA store on server nodes: ca.crt and ca.key, the
	// signer for joins and cert renewal (D5). Never SB_CLUSTER_TLS_DIR,
	// which enterprise mode keeps free of ca.key. A server without ca.key
	// here serves cluster-info but refuses to sign until `sandboxd adopt`
	// puts one there. SB_CLUSTER_CA_DIR, default /etc/sandboxd/cluster-ca
	// (where cluster-init.sh keeps it).
	ClusterCADir string
	// ClusterNodeCertTTL is how long a node cert signed by a join or a
	// renewal lasts. 90 days by default; shorter values (at least 5
	// minutes) exist to exercise renewal. Never longer than 90 days: the
	// deny tombstones assume no cert outlives that. SB_CLUSTER_NODE_CERT_TTL.
	ClusterNodeCertTTL time.Duration
	// ImageBuildContextEnabled is the operator opt-in for the contextHashes
	// upload path — image builds whose context includes caller-supplied
	// local files (COPY/ADD). Off by default because the resolution path
	// needs an object-store + registry combo to push the resulting layered
	// image somewhere the docker daemon can pull from on the next sandbox
	// start. With this disabled, builds that only RUN commands (no
	// caller-side context) still work — they execute against a tar
	// containing just the Dockerfile.
	//
	// NOTE: enabling this is necessary but not sufficient. The context
	// resolver itself is not yet wired, so requests with contextHashes will
	// still return HTTP 501 even when this flag is true. The flag exists
	// so operators can explicitly opt in to that codepath as soon as the
	// resolver lands, without a daemon redeploy.
	ImageBuildContextEnabled bool
	// ImageBuildTimeout caps a single `docker build` (or `docker push`)
	// call from any image-build path: the native POST /v1/images/build
	// handler and the Daytona facade's createSandbox build-on-create flow.
	// Build time is opaque (depends on the Dockerfile) so the default is
	// generous; we bound it only to keep a runaway build from permanently
	// parking the HTTP handler.
	ImageBuildTimeout time.Duration
	// ImageBuildGCEnabled toggles BOTH image janitors: the built-image
	// sweep (locally-built BuiltImageNamespace tags older than the TTL
	// with no active reference) and the pending-image sweep (entries in
	// the pending_image_gc ledger scheduled by sandbox destroy paths,
	// older than the TTL with no active reference). Without the former,
	// images produced by standalone POST /v1/images/build calls — or
	// builds whose followup CreateSandbox failed — accumulate forever.
	// Without the latter, every sandbox destroy leaks its image until
	// the daemon is restarted. Disabling both with one switch matches
	// how operators reason about "image GC" as a single subsystem.
	ImageBuildGCEnabled bool
	// ImageBuildGCInterval is how often each janitor ticker fires.
	// Default 10m: cheap enough (one filtered /images/json call + one
	// indexed store lookup per built-image match for one janitor; one
	// indexed range scan over pending_image_gc for the other) that
	// running more often would only matter under churn that itself
	// indicates an upstream problem.
	ImageBuildGCInterval time.Duration
	// ImageBuildGCTTL is the minimum age before an image becomes
	// eligible for removal: for built images, measured from the
	// daemon's LastTagTime; for pending images, from the destroy
	// timestamp recorded in pending_image_gc.scheduled_at (which is
	// also refreshed forward by the create path's
	// RefreshPendingImageGCIfExists, so the clock restarts on most
	// recent use, not first destroy). Default 24h: wide enough that a
	// destroy/recreate cycle measured in hours doesn't pay a fresh
	// registry pull, while still bounded so a build-only host
	// (sandboxes never recreated) eventually reclaims disk. Tighten via
	// SB_IMAGE_BUILD_GC_TTL when disk pressure outweighs warm-start
	// latency.
	ImageBuildGCTTL time.Duration
	// ImageGCWhitelist is a list of image repositories or refs the janitors
	// must never remove. Three match shapes are honored against the image
	// string the sandbox stored (the same string passed to docker pull):
	//   1. exact ref equality                 ("alpine:latest" == "alpine:latest")
	//   2. repo equality, tag/digest agnostic ("ubuntu" matches "ubuntu:22.04",
	//      "ubuntu@sha256:...")
	//   3. registry/org prefix when the entry ends in "/"
	//      ("ghcr.io/myorg/" matches every image under that path; useful for
	//      "always keep my private builds cached")
	// Loaded from SB_IMAGE_GC_WHITELIST as a comma-separated list. An empty
	// list (the default) preserves today's behavior — every image is
	// eligible for GC. Whitelisted images also short-circuit the
	// pending_image_gc ledger insert so the ledger doesn't accumulate rows
	// the janitor would only ever skip.
	ImageGCWhitelist []string
	// ImageDistributionAOCRHost is the registry host treated as the optional
	// managed AOCR image-distribution provider. Empty configs constructed in
	// tests fall back to the product default in the service layer.
	ImageDistributionAOCRHost string
	// ImagePullMaxConcurrent caps simultaneous Docker /images/create streams
	// per worker. Pulls for the same image/auth key are still deduplicated; this
	// cap protects the daemon and registry when many different cold images are
	// requested at once. 0 disables the cap.
	ImagePullMaxConcurrent int
	// ImagePullFailureBackoff suppresses immediate retries for the same
	// image/auth key after Docker or the registry returns an error. This keeps a
	// bad tag or rate-limit response from turning into a per-create retry storm.
	// A failure of the transport (timeout, refused or reset connection, 5xx)
	// backs off 2 s first, doubling while failures go on, up to this value;
	// a rate limit, a bad tag or a refused login gets this value at once
	// (pkg/docker PullBackoff, #2496).
	ImagePullFailureBackoff time.Duration

	// AutoImportEnabled gates the F21 post-pull auto-import path: after a
	// successful pull of a private upstream image, sandboxd asks AOCR to
	// re-mount the bytes under `cluster/<id>/_imported/...` so future
	// recreates on other nodes pull with the cluster PAT and survive an
	// upstream credential rotation. Off by default; flipping it on requires
	// AutoImportHooksBaseURL, AutoImportClusterID, and a non-empty PAT file.
	// SB_AUTO_IMPORT_ENABLED.
	AutoImportEnabled bool
	// AutoImportHooksBaseURL is the AOCR hooks service root (no trailing
	// slash). The importer appends `/v1/internal/imports`.
	// SB_AUTO_IMPORT_HOOKS_URL.
	AutoImportHooksBaseURL string
	// AutoImportClusterID identifies this sandboxd cluster to AOCR. Goes
	// into the import request body and constrains the cluster PAT's scope
	// on the AOCR side. SB_AUTO_IMPORT_CLUSTER_ID.
	AutoImportClusterID string
	// AutoImportClusterPATPath is the file path to the bearer token
	// presented to the AOCR ImportAPI. File-sourced (not env) so the secret
	// is rotatable without restarting and never appears in process listings.
	// SB_AUTO_IMPORT_CLUSTER_PAT_PATH.
	AutoImportClusterPATPath string
	// AutoImportRetentionSuffix is appended to the imported tag in the
	// cluster namespace (e.g. `--idle-90d`). Must match AOCR's suffix
	// pattern (ValidAutoImportRetentionSuffix); empty falls back to the
	// server-side default.
	// SB_AUTO_IMPORT_RETENTION_SUFFIX.
	AutoImportRetentionSuffix string
	// AutoImportRequestTimeout caps a single ImportAPI call. The mount-from-
	// repo flow is normally sub-second; the timeout guards against an
	// upstream that hangs on layer enumeration.
	// SB_AUTO_IMPORT_REQUEST_TIMEOUT.
	AutoImportRequestTimeout time.Duration
	// AutoImportReconcileInterval is the period between retry sweeps for
	// rows the post-pull path left flagged `auto_import_pending`. Too short
	// and a flapping AOCR causes a fan-out storm; too long and a transient
	// outage leaves the failover path on the F17 wrap-creds fallback for
	// longer than necessary. Default 5m.
	// SB_AUTO_IMPORT_RECONCILE_INTERVAL.
	AutoImportReconcileInterval time.Duration
	// AutoImportMaxInFlight bounds per-tick fan-out so a recovery storm
	// (everything pending at once after a long outage) cannot saturate
	// AOCR or the local Docker socket. Default 4.
	// SB_AUTO_IMPORT_MAX_IN_FLIGHT.
	AutoImportMaxInFlight int

	// MirrorHost is the AOCR pull-through mirror vhost
	// (e.g. `mirror.aocr.aerol.ai`). When non-empty AND at least one
	// upstream is configured, the docker client rewrites matching image
	// refs through this host before pulling. Empty disables rewriting and
	// pulls hit the upstream registry directly — the safety hatch for
	// nodes not running with AOCR mirror enabled. SB_MIRROR_HOST.
	MirrorHost string
	// MirrorPushHost is the AOCR push vhost (e.g. `aocr.aerol.ai`). Used
	// only for idempotency: a ref that already points at the push vhost
	// (e.g. a cluster snapshot or a previously-imported image) is not
	// re-rewritten. Optional. SB_MIRROR_PUSH_HOST.
	MirrorPushHost string
	// MirrorUpstreams is the comma-separated host=shortname mapping
	// (`ghcr.io=ghcr,gcr.io=gcr,quay.io=quay,registry.k8s.io=k8s`). Docker
	// Hub is intentionally absent — it's mirrored via the Docker daemon's
	// `registry-mirrors` daemon.json setting, not client-side rewriting.
	// SB_MIRROR_UPSTREAMS.
	MirrorUpstreams []MirrorUpstreamMapping
	// UpstreamWrapKeyPath is the file path to the per-cluster AES-GCM wrap
	// key used to seal docker `RegistryAuth` payloads before they reach
	// the mirror, so the mirror vhost never sees raw upstream PATs.
	// File-sourced (not env) with required mode 0400. When empty or
	// unreadable, the mirror falls back to anonymous pulls — fine for
	// public images, but private images will 401. SB_UPSTREAM_WRAP_KEY_PATH.
	UpstreamWrapKeyPath string

	// SnapshotPushEnabled gates the optional background push of sandbox
	// snapshots to the AOCR registry. When false (the default), snapshots
	// stay local-only — identical to pre-feature behavior. When true,
	// snapshots whose distribution mode is `local_only` (sandbox commits
	// and aerolvm-build/* tags) are pushed in the background to
	// `<MirrorPushHost|ImageDistributionAOCRHost>/cluster/<ClusterID>/snapshots/<name>`
	// (a tenant's under `snapshots/tenant-<owner hash>/<name>`), reusing
	// the cluster PAT as the registry password. Requires
	// AutoImportClusterID and AutoImportClusterPATPath to be set —
	// validated at startup. SB_SNAPSHOT_PUSH_ENABLED.
	SnapshotPushEnabled bool
	// SnapshotPushReconcileInterval is the tick period for the background
	// retry of failed snapshot pushes. Default 5m — shorter wastes credit
	// when a registry is flapping; longer leaves new snapshots stuck in
	// `pending` for longer than necessary on cold paths.
	// SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL.
	SnapshotPushReconcileInterval time.Duration
	// SnapshotPushMaxInFlight bounds per-tick fan-out so a burst of newly
	// created snapshots cannot saturate the local Docker daemon or the
	// AOCR registry. Default 2 — pushes are I/O-heavy per snapshot.
	// SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT.
	SnapshotPushMaxInFlight int
	// SnapshotPushTagSuffix is an optional AOCR retention suffix appended to
	// pushed snapshot tags (`latest<suffix>`), e.g. "--ttl-1h" or
	// "--idle-30d". Empty (the default) pushes a plain `latest` tag the reaper
	// keeps indefinitely — the right posture for durable failover snapshots.
	// Ephemeral clusters (integration tests) set it so their snapshots are
	// auto-reaped. Validated at startup against `--(ttl|idle)-<dur>`.
	// SB_SNAPSHOT_PUSH_TAG_SUFFIX.
	SnapshotPushTagSuffix string

	// FleetControlPlaneEnabled gates the optional managed control-plane
	// integration (caller-token validation + fleet usage telemetry +
	// standing-driven quota enforcement). False (the default) keeps sandboxd
	// in pure open-source behavior: the only accepted credential is the
	// operator PAT, no usage is reported, and no enforcement loop runs.
	// Everything else about the integration is pulled at runtime from the
	// managed contract API — only the three fields below live in local config.
	// SB_FLEET_ENABLED.
	FleetControlPlaneEnabled bool
	// FleetControlPlaneEndpoint is the managed control-plane base URL (no
	// trailing slash). Required when FleetControlPlaneEnabled is true. The
	// contract, validate, and standing paths are appended to it by the client.
	// SB_FLEET_ENDPOINT.
	FleetControlPlaneEndpoint string
	// FleetControlPlaneToken is the fleet credential (avm_<32hex>) the client
	// presents to the control plane. Treat as secret; never logged. Rendered
	// from config/secrets.yml like the cluster PAT, or supplied directly via
	// the env var. Required when FleetControlPlaneEnabled is true.
	// SB_FLEET_TOKEN.
	FleetControlPlaneToken string
	// FleetControlPlaneContractRefresh is the only locally-pinned cadence: how
	// often the managed contract (which carries every other tunable) is
	// re-fetched. Default 5m. SB_FLEET_CONTRACT_REFRESH.
	FleetControlPlaneContractRefresh time.Duration
	// FleetLiveSampleInterval is the cadence of the opt-in live CPU/memory
	// sampler. 0 (the default) disables it: only the reserved axes are emitted,
	// which is the right posture for most fleets. When > 0 it is clamped up to a
	// 1s floor (≤1 Hz) so an aggressive value can't hammer the Docker stats
	// endpoint. Only has any effect on a managed build with a usage reporter
	// wired; the open-source build emits nothing regardless. SB_FLEET_LIVE_SAMPLE_INTERVAL.
	FleetLiveSampleInterval time.Duration
}

// MirrorUpstreamMapping is a single host=shortname pair parsed from
// SB_MIRROR_UPSTREAMS. Kept here (not in pkg/docker) so the config layer
// has no dependency on the docker package — main.go translates to
// docker.MirrorUpstream at wiring time.
type MirrorUpstreamMapping struct {
	Host      string
	Shortname string
}

// PlatformVolumesConfig holds the operator-level shared-storage settings that
// back named persistent volumes. Unlike per-sandbox external mounts, the
// *operator* owns the bucket/export and credentials here; end users reference
// volumes only by name. When Enabled is false every volume API returns 412 and
// none of the backend fields are read. See plans/e2b-volume-mounts.md.
type PlatformVolumesConfig struct {
	Enabled bool
	// Backend selects the storage protocol: "s3" or "nfs". Both ship in v1.
	Backend string
	// MaxPerTenant caps how many distinct volumes a single tenant may create.
	// 0 means unlimited.
	MaxPerTenant int

	// ReclaimInterval is how often the backend-reclaim janitor drains the
	// pending_volume_deletions ledger (deleting the S3 prefix / NFS directory of
	// deleted volumes). 0 disables the worker, leaving the ledger for an external
	// reconciler — the metadata delete still succeeds, only byte reclaim pauses.
	ReclaimInterval time.Duration

	// ReclaimMountRoot is the root-owned scratch dir transient NFS reclaim mounts
	// are created under. Ignored for the S3 backend.
	ReclaimMountRoot string

	// ReclaimConcurrency bounds how many backend deletes a single reclaim tick
	// runs in parallel. Each delete is a serial CLI / mount round-trip, so some
	// parallelism keeps a burst-delete backlog draining without unbounded fanout
	// against the backend. <=1 means serial.
	ReclaimConcurrency int

	// S3 backend (Backend == "s3").
	S3Bucket          string
	S3Prefix          string
	S3Region          string
	S3Endpoint        string
	S3AccessKeyID     string
	S3SecretAccessKey string

	// NFS backend (Backend == "nfs"). NFS is a credential-free kernel mount;
	// NFSExport is the base export path under which per-tenant/per-name
	// directories live.
	NFSServer  string
	NFSExport  string
	NFSOptions string
}

// Backend protocol constants for PlatformVolumesConfig.Backend.
const (
	PlatformVolumesBackendS3  = "s3"
	PlatformVolumesBackendNFS = "nfs"
)

// Validate enforces the gating contract: when platform volumes are enabled the
// selected backend's required fields must be present, so the daemon fails fast
// at boot rather than 500-ing on the first volume request. A disabled config is
// always valid (the backend fields are ignored).
func (p PlatformVolumesConfig) Validate() error {
	if !p.Enabled {
		return nil
	}
	if p.MaxPerTenant < 0 {
		return errors.New("SB_PLATFORM_VOLUMES_MAX_PER_TENANT must be >= 0")
	}
	switch p.Backend {
	case PlatformVolumesBackendS3:
		if strings.TrimSpace(p.S3Bucket) == "" {
			return errors.New("SB_PLATFORM_VOLUMES_S3_BUCKET is required when platform volumes use the s3 backend")
		}
	case PlatformVolumesBackendNFS:
		if strings.TrimSpace(p.NFSServer) == "" {
			return errors.New("SB_PLATFORM_VOLUMES_NFS_SERVER is required when platform volumes use the nfs backend")
		}
		if strings.TrimSpace(p.NFSExport) == "" {
			return errors.New("SB_PLATFORM_VOLUMES_NFS_EXPORT is required when platform volumes use the nfs backend")
		}
	default:
		return fmt.Errorf("SB_PLATFORM_VOLUMES_BACKEND must be %q or %q, got %q",
			PlatformVolumesBackendS3, PlatformVolumesBackendNFS, p.Backend)
	}
	return p.validateMountOptions()
}

// validateMountOptions holds the options a platform volume's mount is built
// with to the same mount-tool allow lists as a caller's mount
// (models.MountSpec.ValidateToolOptions). They are checked here, once, so
// a bad value stops the daemon naming the setting, rather than failing
// every create with a 400 the caller cannot fix; the create path then
// skips platform volumes' mounts. Both backends' values are checked when
// set: a volume keeps the backend it was made on.
func (p PlatformVolumesConfig) validateMountOptions() error {
	for _, c := range []struct {
		env  string
		spec models.MountSpec
	}{
		{"SB_PLATFORM_VOLUMES_NFS_OPTIONS", models.MountSpec{Type: models.MountTypeNFS, Options: map[string]string{"opts": p.NFSOptions}}},
		{"SB_PLATFORM_VOLUMES_S3_REGION", models.MountSpec{Type: models.MountTypeS3, Options: map[string]string{"region": p.S3Region}}},
		{"SB_PLATFORM_VOLUMES_S3_ENDPOINT", models.MountSpec{Type: models.MountTypeS3, Options: map[string]string{"endpoint": p.S3Endpoint}}},
	} {
		if err := c.spec.ValidateToolOptions(); err != nil {
			return fmt.Errorf("%s: %w", c.env, err)
		}
	}
	return nil
}

// Token lifetime caps (plans/identity-and-access.md §5.4, §12 I10).
const (
	defaultTokenMaxTTL    = 365 * 24 * time.Hour
	enterpriseTokenMaxTTL = 90 * 24 * time.Hour
)

// Sandbox token lifetime caps (plans/agent-sandbox-feature-parity.md A1).
// The ceiling keeps a key rotation's promote-to-retire wait bounded: a
// retire must wait out the longest token the old key may have signed.
const (
	defaultSandboxTokenMaxTTL = 24 * time.Hour
	ceilingSandboxTokenMaxTTL = 30 * 24 * time.Hour
)

// validateSandboxTokens applies the sandbox token lifetime default and
// refuses a cap above the ceiling.
func validateSandboxTokens(cfg *Config) error {
	if cfg.SandboxTokenMaxTTL == 0 {
		cfg.SandboxTokenMaxTTL = defaultSandboxTokenMaxTTL
	}
	if cfg.SandboxTokenMaxTTL < 0 || cfg.SandboxTokenMaxTTL > ceilingSandboxTokenMaxTTL {
		return fmt.Errorf("SB_SANDBOX_TOKEN_MAX_TTL must be between 1s and %s", ceilingSandboxTokenMaxTTL)
	}
	return nil
}

// validateIdentity checks the identity settings. Enterprise mode lowers the
// token lifetime default to 90 days and refuses a longer cap.
func validateIdentity(cfg *Config) error {
	if cfg.IdentitySyncInterval <= 0 {
		return errors.New("SB_IDENTITY_SYNC_INTERVAL must be > 0")
	}
	if cfg.IdentityMaxStale < cfg.IdentitySyncInterval {
		return errors.New("SB_IDENTITY_MAX_STALE must be at least SB_IDENTITY_SYNC_INTERVAL: a mirror needs time for one poll before it counts as stale")
	}
	if cfg.TokenMaxTTL == 0 {
		cfg.TokenMaxTTL = defaultTokenMaxTTL
		if cfg.EnterpriseMode {
			cfg.TokenMaxTTL = enterpriseTokenMaxTTL
		}
	}
	if cfg.EnterpriseMode && cfg.TokenMaxTTL > enterpriseTokenMaxTTL {
		return fmt.Errorf("SB_TOKEN_MAX_TTL must be at most %s when SB_ENTERPRISE_MODE=true", enterpriseTokenMaxTTL)
	}
	return nil
}

// validateIdentityFile refuses SB_IDENTITY_FILE without SB_IDENTITY_ENABLED.
// The file names the issuers people sign in with and the emergency deny
// list; with identity off the daemon reads neither, and a deploy that set
// one without the other would believe SSO and the deny list were in force.
// The file's content is checked when it loads (an invalid file at boot
// keeps OIDC at 503, not the daemon down, as the egress operator file does).
func validateIdentityFile(cfg Config) error {
	if cfg.IdentityFile != "" && !cfg.IdentityEnabled {
		return errors.New("SB_IDENTITY_FILE needs SB_IDENTITY_ENABLED=true: with identity off the identity file is never read")
	}
	return nil
}

// validateIdentityIssuer canonicalises SB_IDENTITY_ISSUER_URL, refusing one
// the clouds could not use (not HTTPS, or with a path): a typo would
// otherwise surface only as an AssumeRoleWithWebIdentity failure in a
// customer's account.
func validateIdentityIssuer(cfg *Config) error {
	if cfg.IdentityIssuerURL == "" {
		if cfg.IdentityIssuerBucket != "" || cfg.IdentityIssuerBucketRole != "" {
			return errors.New("SB_IDENTITY_ISSUER_BUCKET and SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN need SB_IDENTITY_ISSUER_URL: the bucket holds that issuer's documents")
		}
		return nil
	}
	issuer, err := cloudidentity.ValidateIssuerURL(cfg.IdentityIssuerURL)
	if err != nil {
		return err
	}
	cfg.IdentityIssuerURL = issuer
	// A bucket the issuer does not name would take documents no cloud
	// reads, and the clouds would read none: refuse it at boot.
	if cfg.IdentityIssuerBucket != "" {
		region, err := cloudidentity.S3IssuerRegion(issuer, cfg.IdentityIssuerBucket)
		if err != nil {
			return err
		}
		cfg.IdentityIssuerBucketRegion = region
	}
	if role := cfg.IdentityIssuerBucketRole; role != "" {
		if cfg.IdentityIssuerBucket == "" {
			return errors.New("SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN needs SB_IDENTITY_ISSUER_BUCKET: it is the role that writes the bucket")
		}
		if !cloudidentity.ValidAWSRoleARN(role) {
			return fmt.Errorf("SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN %q is not an IAM role ARN", role)
		}
	}
	return nil
}

func Load() (Config, error) {
	return load(false)
}

// LoadForKeyTool is Load for `sandboxd key`, minus the cluster-mode check
// that the shared server key already exists: `sandboxd key wrap --generate`
// is what creates it on the seed.
func LoadForKeyTool() (Config, error) {
	return load(true)
}

func load(keyTool bool) (Config, error) {
	exe, _ := os.Executable()
	defaultToolboxPath := filepath.Join(filepath.Dir(exe), "toolboxd")
	// The settings that decide which runtimes this node offers, read the one
	// way the preflight and aerolvm k8s verify read them too (runtimeoffer).
	offer := runtimeoffer.FromEnv(os.Getenv)

	cfg := Config{
		EnterpriseMode:                    getEnvBool("SB_ENTERPRISE_MODE", false),
		PATToken:                          strings.TrimSpace(os.Getenv("SB_PAT_TOKEN")),
		APIHost:                           getEnv("SB_API_HOST", "0.0.0.0"),
		APIPort:                           getEnvInt("SB_API_PORT", 21212),
		Domain:                            normalizeHost(os.Getenv("SB_DOMAIN")),
		PublicHost:                        normalizeHost(getEnv("SB_PUBLIC_HOST", "127.0.0.1")),
		CaddyAdminURL:                     getEnv("SB_CADDY_ADMIN_URL", "http://127.0.0.1:2019"),
		CaddyServerID:                     getEnv("SB_CADDY_SERVER_ID", "srv0"),
		DBPath:                            getEnv("SB_DB_PATH", "/var/lib/sandboxd/state.db"),
		DockerNetwork:                     getEnv("SB_DOCKER_NETWORK", "bridge"),
		ToolboxBinaryPath:                 getEnv("SB_TOOLBOX_BINARY_PATH", defaultToolboxPath),
		ToolboxMountPath:                  getEnv("SB_TOOLBOX_MOUNT_PATH", "/usr/local/bin/toolboxd"),
		ToolboxPort:                       getEnvInt("SB_TOOLBOX_PORT", defaultToolboxPort),
		ToolboxDeadPeerTimeout:            getEnvDuration("SB_TOOLBOX_DEAD_PEER_TIMEOUT", toolboxhttp.DefaultDeadPeerTimeout),
		IdleTimeoutMinutes:                getEnvInt("SB_IDLE_TIMEOUT_MIN", 0),
		DefaultDestroyIfIdleFor:           getEnvDuration("SB_DEFAULT_DESTROY_IF_IDLE_FOR", 0),
		MaxAge:                            getEnvDuration("SB_MAX_AGE", 0),
		EnablePprof:                       getEnvBool("SB_ENABLE_PPROF", false),
		CreateSandboxTimeoutSeconds:       getEnvInt("SB_CREATE_TIMEOUT_SEC", 600),
		ContainerPrivileged:               getEnvBool("SB_CONTAINER_PRIVILEGED", false),
		ResourceLimitsOff:                 getEnvBool("SB_RESOURCE_LIMITS_DISABLED", false),
		SandboxPidsLimit:                  getEnvInt("SB_SANDBOX_PIDS_LIMIT", 4096),
		SandboxInterconnect:               getEnvBool("SB_SANDBOX_INTERCONNECT", false),
		SandboxNodeIngressClosed:          !getEnvBool("SB_SANDBOX_NODE_INGRESS", true),
		TCPExposeOff:                      !getEnvBool("SB_EXPOSE_TCP", true),
		TCPPublicURLOff:                   !getEnvBool("SB_TCP_PUBLIC_URL", true),
		DiskLimitCheckInterval:            getEnvDuration("SB_DISK_LIMIT_CHECK_INTERVAL", 15*time.Second),
		Runtime:                           offer.DefaultRuntime,
		ContainerEngine:                   getEnv("SB_CONTAINER_ENGINE", models.ContainerEngineDocker),
		RootdSocket:                       getEnv("SB_ROOTD_SOCKET", DefaultRootdSocket),
		RootdWasmSocketDir:                getEnv("SB_ROOTD_WASM_SOCKET_DIR", "/run/aerolvm-rootd/wasm"),
		ContainerdSocket:                  getEnv("SB_CONTAINERD_SOCKET", "/run/containerd/containerd.sock"),
		ContainerdNamespace:               getEnv("SB_CONTAINERD_NAMESPACE", "aerolvm"),
		ContainerdRunDir:                  getEnv("SB_CONTAINERD_RUN_DIR", DefaultContainerdRunDir),
		ContainerdCgroupParent:            strings.TrimSpace(os.Getenv("SB_CONTAINERD_CGROUP_PARENT")),
		ContainerdCgroupParentFile:        strings.TrimSpace(os.Getenv("SB_CONTAINERD_CGROUP_PARENT_FILE")),
		GvisorCheckpointMoves:             getEnvBool("SB_GVISOR_CHECKPOINT_MOVES", false),
		MoveCarriesAuditRecords:           getEnvBool("SB_MOVE_CARRIES_AUDIT_RECORDS", false),
		HostProcessCgroupParent:           strings.TrimSpace(os.Getenv("SB_HOST_PROCESS_CGROUP_PARENT")),
		ContainerdLogDir:                  strings.TrimSpace(os.Getenv("SB_CONTAINERD_LOG_DIR")),
		ContainerdNativeNetnsPoolEnabled:  getEnvBool("SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED", false),
		ContainerdNetnsPoolDepth:          getEnvInt("SB_CONTAINERD_NETNS_POOL_DEPTH", 4),
		ContainerdNetnsPoolSize:           getEnvInt("SB_CONTAINERD_NETNS_POOL_SIZE", 256),
		ContainerdCNIPluginDir:            getEnv("SB_CONTAINERD_CNI_PLUGIN_DIR", "/opt/cni/bin"),
		ContainerdCNIConfPath:             getEnv("SB_CONTAINERD_CNI_CONF_PATH", "/etc/cni/net.d/aerolvm.conflist"),
		ContainerdBridgeSubnet:            strings.TrimSpace(os.Getenv("SB_CONTAINERD_BRIDGE_SUBNET")),
		ContainerdBuildKitAddr:            getEnv("SB_CONTAINERD_BUILDKIT_ADDR", "unix:///run/buildkit/buildkitd.sock"),
		ContainerdBuildContextIDBase:      getEnvInt("SB_CONTAINERD_BUILD_CONTEXT_ID_BASE", DefaultBuildContextIDBase),
		ContainerdNetnsPoolRefillInterval: getEnvDuration("SB_CONTAINERD_NETNS_POOL_REFILL_INTERVAL", 2*time.Second),
		ContainerdPoolEnabled:             getEnvBool("SB_CONTAINERD_POOL_ENABLED", false),
		ContainerdPoolDepth:               getEnvInt("SB_CONTAINERD_POOL_DEPTH", 2),
		ContainerdPoolImages:              parseImageGCWhitelist(getEnv("SB_CONTAINERD_POOL_IMAGES", "")),
		ContainerdPoolMaxImages:           getEnvInt("SB_CONTAINERD_POOL_MAX_IMAGES", 8),
		ContainerdPoolIdleTTL:             getEnvDuration("SB_CONTAINERD_POOL_IDLE_TTL", 15*time.Minute),
		ContainerdPoolRefillInterval:      getEnvDuration("SB_CONTAINERD_POOL_REFILL_INTERVAL", 5*time.Second),
		AutoReconcile:                     getEnvBool("SB_AUTO_RECONCILE", true),
		EnableCaddy:                       getEnvBool("SB_ENABLE_CADDY", true),
		EnableNetworkRules:                getEnvBool("SB_ENABLE_NETWORK_RULES", true),
		AllowUnenforcedNetworkPolicy:      getEnvBool("SB_ALLOW_UNENFORCED_NETWORK_POLICY", false),
		NetrulesBackend:                   strings.ToLower(strings.TrimSpace(getEnv("SB_NETRULES_BACKEND", "netlink"))),
		EgressFQDNEnabled:                 getEnvBool("SB_EGRESS_FQDN_ENABLED", true),
		EgressGatewaySocket:               strings.TrimSpace(getEnv("SB_EGRESS_GATEWAY_SOCKET", "/run/aerolvm/egress-gateway.sock")),
		EgressProcidSocket:                strings.TrimSpace(getEnv("SB_EGRESS_PROCID_SOCKET", "/run/aerolvm/egress-procid.sock")),
		EgressGatewayUser:                 strings.TrimSpace(getEnv("SB_EGRESS_GATEWAY_USER", "aerolvm-egress")),
		EgressOperatorFile:                strings.TrimSpace(getEnv("SB_EGRESS_OPERATOR_FILE", "")),
		CreatePolicyFile:                  strings.TrimSpace(getEnv("SB_CREATE_POLICY_FILE", "")),
		EgressBlockPrivateByDefault:       getEnvBool("SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT", false),
		EgressProfileApplyQPS:             getEnvInt("SB_EGRESS_PROFILE_APPLY_QPS", 50),
		EgressDNSPort:                     getEnvInt("SB_EGRESS_DNS_PORT", 53054),
		EgressProxyPort:                   getEnvInt("SB_EGRESS_PROXY_PORT", 15080),
		EnableEventMonitor:                getEnvBool("SB_ENABLE_EVENT_MONITOR", true),
		EnableSSHGateway:                  getEnvBool("SB_ENABLE_SSH_GATEWAY", true),
		EnableServerless:                  getEnvBool("SB_ENABLE_SERVERLESS", true),
		EnableCustomDomains:               getEnvBool("SB_ENABLE_CUSTOM_DOMAINS", false),
		CustomDomainsMaxPerSandbox:        getEnvInt("SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX", models.MaxCustomDomainsPerSandbox),
		CustomDomainVerifyPrefix:          getEnv("SB_CUSTOM_DOMAIN_VERIFY_PREFIX", "_aerol-verify"),
		CustomDomainVerifyValuePrefix:     getEnv("SB_CUSTOM_DOMAIN_VERIFY_VALUE_PREFIX", "aerol-verify="),
		TLSOnDemandBurst:                  getEnvInt("SB_TLS_ON_DEMAND_BURST", 5),
		TLSOnDemandInterval:               getEnvDuration("SB_TLS_ON_DEMAND_INTERVAL", time.Minute),
		TLSACMECA:                         strings.TrimSpace(getEnv("SB_TLS_ACME_CA", "")),
		TLSACMECARoot:                     strings.TrimSpace(getEnv("SB_TLS_ACME_CA_ROOT", "")),
		TLSIssuer:                         strings.ToLower(strings.TrimSpace(getEnv("SB_TLS_ISSUER", TLSIssuerACME))),
		TLSCertWatchFile:                  strings.TrimSpace(os.Getenv("SB_TLS_CERT_WATCH_FILE")),
		ACMEDaemonBudgetFraction:          getEnvFloat("SB_ACME_DAEMON_BUDGET_FRACTION", 0.8),
		ACMEDaemonBudgetWindow:            getEnvDuration("SB_ACME_DAEMON_BUDGET_WINDOW", 3*time.Hour),
		ACMEDaemonBudgetCapacity:          getEnvInt("SB_ACME_DAEMON_BUDGET_CAPACITY", 300),
		InternalIngressAddr:               getEnv("SB_INTERNAL_INGRESS_ADDR", "127.0.0.1:21213"),
		InternalL4WakeAddr:                getEnv("SB_INTERNAL_L4_WAKE_ADDR", "127.0.0.1:21214"),
		InternalL4WakeDir:                 getEnv("SB_INTERNAL_L4_WAKE_DIR", "/run/sandboxd/l4wake"),
		L4WakeMaxPendingPerSandbox:        getEnvInt("SB_L4_WAKE_MAX_PENDING_PER_SANDBOX", 256),
		L4WakeMaxPendingGlobal:            getEnvInt("SB_L4_WAKE_MAX_PENDING_GLOBAL", 4096),
		L4WakeMaxActivePerSandbox:         getEnvInt("SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX", 4096),
		L4WakeMaxActiveGlobal:             getEnvInt("SB_L4_WAKE_MAX_ACTIVE_GLOBAL", 65536),
		HTTPWakeMaxBuffer:                 int64(getEnvInt("SB_HTTP_WAKE_MAX_BUFFER", 8*1024*1024)),
		HTTPWakeUpstreamReadyTimeout:      getEnvDuration("SB_HTTP_WAKE_UPSTREAM_READY_TIMEOUT", 30*time.Second),
		HTTPWakeMaxPendingPerSandbox:      getEnvInt("SB_HTTP_WAKE_MAX_PENDING_PER_SANDBOX", 256),
		HTTPWakeMaxPendingGlobal:          getEnvInt("SB_HTTP_WAKE_MAX_PENDING_GLOBAL", 4096),
		HTTPWakeMaxBufferBytesGlobal:      int64(getEnvInt("SB_HTTP_WAKE_MAX_BUFFER_GLOBAL", 1024*1024*1024)),
		WakeStartConcurrency:              getEnvInt("SB_WAKE_START_CONCURRENCY", 64),
		HTTPWakeDirectBypassEnabled:       getEnvBool("SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED", false),
		HTTPWakeDirectRouteRetryDuration:  getEnvDuration("SB_HTTP_WAKE_DIRECT_ROUTE_RETRY_DURATION", 2*time.Second),
		CaddyCoalesceInterval:             getEnvDuration("SB_CADDY_COALESCE_INTERVAL", 250*time.Millisecond),
		L4WakeDirectBypassEnabled:         getEnvBool("SB_L4_WAKE_DIRECT_BYPASS_ENABLED", false),
		TLSWakeListenerCloseDelay:         getEnvDuration("SB_TLS_WAKE_LISTENER_CLOSE_DELAY", 5*time.Second),
		SSHListenAddr:                     getEnv("SB_SSH_LISTEN_ADDR", "0.0.0.0:2220"),
		SSHHostKeyPath:                    getEnv("SB_SSH_HOST_KEY_PATH", "/var/lib/sandboxd/ssh_host_ed25519_key"),
		CredentialEncryptionKey:           strings.TrimSpace(os.Getenv("SB_CREDENTIAL_ENCRYPTION_KEY")),
		CredentialEncryptionKeyPath:       getEnv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", "/var/lib/sandboxd/credential_encryption.key"),
		CredentialKeyCustody:              strings.ToLower(strings.TrimSpace(getEnv("SB_CREDENTIAL_KEY_CUSTODY", "file"))),
		CredentialKeyWrappedPath:          getEnv("SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", "/var/lib/sandboxd/credential_encryption.key.wrapped"),
		CredentialKeyWrappedSource:        strings.TrimSpace(os.Getenv("SB_CREDENTIAL_KEY_WRAPPED_SOURCE")),
		CredentialKeyRingPath:             strings.TrimSpace(os.Getenv("SB_CREDENTIAL_KEY_RING_PATH")),
		MountsRootPath:                    getEnv("SB_MOUNTS_ROOT", "/var/lib/sandboxd/mounts"),
		MountsCredentialsRuntimeDir:       getEnv("SB_MOUNTS_CRED_DIR", "/run/sandboxd"),
		MountWaitTimeout:                  getEnvDuration("SB_MOUNT_WAIT_TIMEOUT", 30*time.Second),
		MountsRuntimePIDFile:              strings.TrimSpace(os.Getenv("SB_MOUNTS_RUNTIME_PID_FILE")),
		MountsAllowNodeCredentials:        getEnvBool("SB_MOUNTS_ALLOW_NODE_CREDENTIALS", false),
		PlatformVolumes: PlatformVolumesConfig{
			Enabled:            getEnvBool("SB_PLATFORM_VOLUMES_ENABLED", false),
			Backend:            strings.ToLower(strings.TrimSpace(getEnv("SB_PLATFORM_VOLUMES_BACKEND", PlatformVolumesBackendS3))),
			MaxPerTenant:       getEnvInt("SB_PLATFORM_VOLUMES_MAX_PER_TENANT", 0),
			ReclaimInterval:    getEnvDuration("SB_PLATFORM_VOLUMES_RECLAIM_INTERVAL", 5*time.Minute),
			ReclaimMountRoot:   strings.TrimSpace(getEnv("SB_PLATFORM_VOLUMES_RECLAIM_MOUNT_ROOT", "/var/lib/aerolvm/volume-reclaim")),
			ReclaimConcurrency: getEnvInt("SB_PLATFORM_VOLUMES_RECLAIM_CONCURRENCY", 8),
			S3Bucket:           strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_S3_BUCKET")),
			S3Prefix:           strings.TrimSpace(getEnv("SB_PLATFORM_VOLUMES_S3_PREFIX", "volumes")),
			S3Region:           strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_S3_REGION")),
			S3Endpoint:         strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_S3_ENDPOINT")),
			S3AccessKeyID:      strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_S3_ACCESS_KEY_ID")),
			S3SecretAccessKey:  strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_S3_SECRET_ACCESS_KEY")),
			NFSServer:          strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_NFS_SERVER")),
			NFSExport:          strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_NFS_EXPORT")),
			NFSOptions:         strings.TrimSpace(os.Getenv("SB_PLATFORM_VOLUMES_NFS_OPTIONS")),
		},
		LogLevel:                      strings.ToLower(getEnv("SB_LOG_LEVEL", "info")),
		ShutdownTimeout:               getEnvDuration("SB_SHUTDOWN_TIMEOUT", 10*time.Second),
		HTTPClientTimeout:             getEnvDuration("SB_HTTP_CLIENT_TIMEOUT", 180*time.Second),
		DockerRuntimeWaitTimeout:      getEnvDuration("SB_DOCKER_WAIT_TIMEOUT", 30*time.Second),
		ToolboxWaitTimeout:            getEnvDuration("SB_TOOLBOX_WAIT_TIMEOUT", 30*time.Second),
		DockerReadySocketEnabled:      getEnvBool("SB_DOCKER_READY_SOCKET_ENABLED", true),
		DockerReadinessPollInitial:    getEnvDuration("SB_DOCKER_READINESS_POLL_INITIAL", 20*time.Millisecond),
		DockerReadinessPollMax:        getEnvDuration("SB_DOCKER_READINESS_POLL_MAX", 300*time.Millisecond),
		DockerPoolEnabled:             getEnvBool("SB_DOCKER_POOL_ENABLED", false),
		DockerPoolDepth:               getEnvInt("SB_DOCKER_POOL_DEPTH", 2),
		DockerPoolImages:              parseImageGCWhitelist(getEnv("SB_DOCKER_POOL_IMAGES", "")),
		DockerPoolMaxImages:           getEnvInt("SB_DOCKER_POOL_MAX_IMAGES", 8),
		DockerPoolIdleTTL:             getEnvDuration("SB_DOCKER_POOL_IDLE_TTL", 15*time.Minute),
		DockerPoolRefillInterval:      getEnvDuration("SB_DOCKER_POOL_REFILL_INTERVAL", 5*time.Second),
		DockerNetnsPoolEnabled:        getEnvBool("SB_DOCKER_NETNS_POOL_ENABLED", false),
		DockerNetnsPoolDepth:          getEnvInt("SB_DOCKER_NETNS_POOL_DEPTH", 4),
		DockerNetnsPoolPauseImage:     getEnv("SB_DOCKER_NETNS_POOL_PAUSE_IMAGE", "registry.k8s.io/pause:3.10"),
		DockerNetnsPoolRefillInterval: getEnvDuration("SB_DOCKER_NETNS_POOL_REFILL_INTERVAL", 2*time.Second),
		DockerBridgeSlots:             getEnvInt("SB_DOCKER_BRIDGE_SLOTS", 0),
		DockerToolboxLoopback:         getEnvBool("SB_DOCKER_TOOLBOX_LOOPBACK", false),
		ReconcileInterval:             getEnvDuration("SB_RECONCILE_INTERVAL", 5*time.Minute),
		NetstatsPollInterval:          getEnvDuration("SB_NETSTATS_POLL_INTERVAL", 10*time.Second),
		UploadMaxBytes:                int64(getEnvInt("SB_UPLOAD_MAX_BYTES", 256*1024*1024)),
		ExecOutputDefaultBytes:        getEnvInt64("SB_EXEC_OUTPUT_DEFAULT_BYTES", 0),
		ExecOutputMaxBytes:            getEnvInt64("SB_EXEC_OUTPUT_MAX_BYTES", 0),
		OTELMetricsEnabled:            getEnvBool("SB_OTEL_METRICS_ENABLED", false),
		OTELMetricsEndpoint:           firstNonEmpty(os.Getenv("SB_OTEL_METRICS_ENDPOINT"), os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")),
		OTELMetricsInterval:           getEnvDuration("SB_OTEL_METRICS_INTERVAL", 30*time.Second),
		UsageMetricsEnabled:           getEnvBool("SB_USAGE_METRICS_ENABLED", false),
		AgentSandboxAPI:               getEnvBool("SB_AGENT_SANDBOX_API", false),
		AgentSandboxAPIAddr:           getEnv("SB_AGENT_SANDBOX_API_ADDR", ":9443"),
		AgentSandboxAPICertFile:       getEnv("SB_AGENT_SANDBOX_API_TLS_CERT", "/etc/aerolvm/agent-sandbox-api/tls.crt"),
		AgentSandboxAPIKeyFile:        getEnv("SB_AGENT_SANDBOX_API_TLS_KEY", "/etc/aerolvm/agent-sandbox-api/tls.key"),
		OTELTracesEnabled:             getEnvBool("SB_OTEL_TRACES_ENABLED", false),
		OTELTracesEndpoint:            firstNonEmpty(os.Getenv("SB_OTEL_TRACES_ENDPOINT"), os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")),
		OTELTracesSampleRatio:         getEnvFloat("SB_OTEL_TRACES_SAMPLE_RATIO", 0.05),
		OTELServiceName:               getEnv("OTEL_SERVICE_NAME", "sandboxd"),

		CPUReservationRatio:       getEnvFloat("SB_CPU_RESERVATION_RATIO", 0.9),
		MemoryReservationRatio:    getEnvFloat("SB_MEMORY_RESERVATION_RATIO", 0.85),
		MemoryFloorRatio:          getEnvFloat("SB_MEMORY_FLOOR_RATIO", 0.05),
		CPUOverProvisionFactor:    getEnvFloat("SB_CPU_OVERPROVISION_FACTOR", 10.0),
		MemoryOverProvisionFactor: getEnvFloat("SB_MEMORY_OVERPROVISION_FACTOR", 10.0),
		HostCPUCoresOverride:      getEnvInt("SB_HOST_CPU_CORES", 0),
		HostMemoryMBOverride:      getEnvInt("SB_HOST_MEMORY_MB", 0),
		DiskReservationRatio:      getEnvFloat("SB_DISK_RESERVATION_RATIO", 0),
		HostDiskGB:                getEnvInt("SB_HOST_DISK_GB", 0),
		DiskFloorPath:             strings.TrimSpace(os.Getenv("SB_DISK_FLOOR_PATH")),
		HostGPUCount:              getEnvInt("SB_HOST_GPU_COUNT", 0),
		HostGPUVendor:             strings.ToLower(strings.TrimSpace(os.Getenv("SB_HOST_GPU_VENDOR"))),
		HostSupportedRuntimes:     offer.Listed,

		L4PortRangeStart: getEnvInt("SB_L4_PORT_RANGE_START", 22000),
		L4PortRangeEnd:   getEnvInt("SB_L4_PORT_RANGE_END", 23000),
		L4TLSListen:      strings.TrimSpace(os.Getenv("SB_L4_TLS_LISTEN")),
		L4TLSFallback:    getEnv("SB_L4_TLS_FALLBACK", "127.0.0.1:8443"),

		EnableCluster:                    getEnvBool("SB_ENABLE_CLUSTER", false),
		NodeRole:                         offer.NodeRole,
		NodeID:                           strings.TrimSpace(os.Getenv("SB_NODE_ID")),
		NodeName:                         strings.TrimSpace(os.Getenv("SB_NODE_NAME")),
		RaftBindAddr:                     getEnv("SB_RAFT_BIND_ADDR", "0.0.0.0:7000"),
		RaftAdvertiseAddr:                strings.TrimSpace(os.Getenv("SB_RAFT_ADVERTISE_ADDR")),
		RaftDataDir:                      strings.TrimSpace(os.Getenv("SB_RAFT_DATA_DIR")),
		RaftWALDir:                       strings.TrimSpace(os.Getenv("SB_RAFT_WAL_DIR")),
		GossipBindAddr:                   getEnv("SB_GOSSIP_BIND_ADDR", "0.0.0.0:7001"),
		GossipAdvertiseAddr:              strings.TrimSpace(os.Getenv("SB_GOSSIP_ADVERTISE_ADDR")),
		BootstrapPeers:                   splitAndTrim(os.Getenv("SB_BOOTSTRAP_PEERS"), ","),
		ClusterBootstrap:                 getEnvBool("SB_CLUSTER_BOOTSTRAP", false),
		SelfAPIAdvertiseURL:              strings.TrimSpace(os.Getenv("SB_API_ADVERTISE_URL")),
		DataPlaneAdvertiseHost:           normalizeAdvertiseHost(os.Getenv("SB_DATA_PLANE_ADVERTISE_HOST")),
		IngressAdvertiseHost:             normalizeAdvertiseHost(os.Getenv("SB_INGRESS_ADVERTISE_HOST")),
		L4PublicHost:                     normalizeAdvertiseHost(os.Getenv("SB_L4_PUBLIC_HOST")),
		ClusterShardAwareIngress:         getEnvBool("SB_CLUSTER_SHARD_AWARE_INGRESS", false),
		IngressProxyRouting:              getEnvBool("SB_INGRESS_PROXY_ROUTING", true),
		ClusterOwnerCache:                getEnvBool("SB_CLUSTER_OWNER_CACHE", true),
		ClusterRouteRecheckOff:           !getEnvBool("SB_CLUSTER_ROUTE_RECHECK", true),
		RouteDNSAddr:                     getEnv("SB_ROUTE_DNS_ADDR", "127.0.0.1:53053"),
		RouteDNSLinkAddr:                 getEnv("SB_ROUTE_DNS_LINK_ADDR", ""),
		HostPortRedirectPort:             getEnvInt("SB_HOSTPORT_REDIRECT_PORT", 21215),
		HostPortForwardingOff:            !getEnvBool("SB_HOSTPORT_FORWARDING", true),
		IngressDial:                      getEnv("SB_INGRESS_DIAL", IngressDialAuto),
		ClusterRaftCommitTimeout:         getEnvDuration("SB_RAFT_COMMIT_TIMEOUT", 5*time.Second),
		ClusterCapacityGossipInterval:    getEnvDuration("SB_CAPACITY_GOSSIP_INTERVAL", 5*time.Second),
		ClusterMaxAutoVoters:             getEnvInt("SB_CLUSTER_MAX_AUTO_VOTERS", 5),
		ClusterCreateMaxPendingPerWorker: getEnvInt("SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER", 32),
		ClusterReserveApplyLimit:         getEnvInt("SB_CLUSTER_RESERVE_APPLY_LIMIT", 256),
		ClusterOrphanRetryRate:           getEnvInt("SB_CLUSTER_ORPHAN_RETRY_RATE", 200),
		ClusterDeadOwnerGrace:            getEnvDuration("SB_DEAD_OWNER_GRACE", 30*time.Second),
		ClusterRestartWindow:             getEnvDuration("SB_CLUSTER_RESTART_WINDOW", 120*time.Second),
		OwnershipLeaseFile:               strings.TrimSpace(os.Getenv("SB_OWNERSHIP_LEASE_FILE")),
		ClusterGossipSecretKey:           strings.TrimSpace(os.Getenv("SB_GOSSIP_SECRET_KEY")),
		ClusterInsecureGossip:            getEnvBool("SB_CLUSTER_INSECURE_GOSSIP", false),
		ClusterInsecureCredentials:       getEnvBool("SB_CLUSTER_INSECURE_CREDENTIALS", false),
		// Defect-fix flag: default ON (house pattern matches
		// SB_WASM_RESIDENT_HOST_ENABLED). See plans/secrets-hardening §3e / re-review.
		SecretFanoutMinACKWait:        getEnvDuration("SB_SECRET_FANOUT_MIN_ACK_WAIT", 2*time.Second),
		SecretRecipientBackupCount:    getEnvInt("SB_SECRET_RECIPIENT_BACKUP_COUNT", 2),
		SecretProvider:                strings.ToLower(strings.TrimSpace(getEnv("SB_SECRET_PROVIDER", "local"))),
		SecretAWSkmsKeyID:             strings.TrimSpace(os.Getenv("SB_SECRET_AWS_KMS_KEY_ID")),
		SecretAWSkmsDecryptKeyIDs:     splitEnvList("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS"),
		SecretVaultAddr:               strings.TrimSpace(os.Getenv("SB_SECRET_VAULT_ADDR")),
		SecretVaultMount:              getEnv("SB_SECRET_VAULT_TRANSIT_MOUNT", "transit"),
		SecretVaultKeyName:            strings.TrimSpace(os.Getenv("SB_SECRET_VAULT_KEY_NAME")),
		SecretVaultTokenFile:          strings.TrimSpace(os.Getenv("SB_SECRET_VAULT_TOKEN_FILE")),
		SecretVaultNamespace:          strings.TrimSpace(os.Getenv("SB_SECRET_VAULT_NAMESPACE")),
		SecretVaultCACert:             strings.TrimSpace(os.Getenv("SB_SECRET_VAULT_CACERT")),
		SecretPKCS11Module:            strings.TrimSpace(os.Getenv("SB_SECRET_PKCS11_MODULE")),
		SecretPKCS11TokenLabel:        os.Getenv("SB_SECRET_PKCS11_TOKEN_LABEL"),
		SecretPKCS11PINFile:           strings.TrimSpace(os.Getenv("SB_SECRET_PKCS11_PIN_FILE")),
		SecretPKCS11KeyLabel:          strings.TrimSpace(os.Getenv("SB_SECRET_PKCS11_KEY_LABEL")),
		SecretPKCS11DecryptLabels:     splitEnvList("SB_SECRET_PKCS11_DECRYPT_KEY_LABELS"),
		SecretPKCS11GCMIV:             strings.ToLower(strings.TrimSpace(getEnv("SB_SECRET_PKCS11_GCM_IV", "auto"))),
		SecretPKCS11RunDir:            getEnv("SB_SECRET_PKCS11_RUN_DIR", "/run/sandboxd/pkcs11"),
		SecretProviderStrictBoot:      getEnvBool("SB_SECRET_PROVIDER_STRICT_BOOT", false),
		SecretProviderMaxInFlight:     getEnvInt("SB_SECRET_PROVIDER_MAX_INFLIGHT", 8),
		SecretProviderRecheckInterval: getEnvDuration("SB_SECRET_PROVIDER_RECHECK_INTERVAL", 5*time.Minute),
		SecretProviderRevokeAfter:     getEnvInt("SB_SECRET_PROVIDER_REVOKE_AFTER", 3),
		SecretAuditRetentionDays:      getEnvInt("SB_SECRET_AUDIT_RETENTION_DAYS", 30),
		SecretAuditStrictBoot:         getEnvBool("SB_SECRET_AUDIT_STRICT_BOOT", true),
		SecretAuditBootVerify:         strings.ToLower(strings.TrimSpace(getEnv("SB_SECRET_AUDIT_BOOT_VERIFY", "full"))),
		SecretAuditExternalWitness:    getEnvBool("SB_SECRET_AUDIT_EXTERNAL_WITNESS", false),
		SecretAuditWitnessInterval:    getEnvDuration("SB_SECRET_AUDIT_WITNESS_INTERVAL", 30*time.Second),
		SecretTombRetentionDays:       getEnvInt("SB_SECRET_TOMB_RETENTION_DAYS", 30),
		SecretOutboxStandaloneGrace:   getEnvDuration("SB_SECRET_OUTBOX_STANDALONE_GRACE", time.Hour),
		EgressAttributionEnabled:      getEnvBool("SB_EGRESS_ATTRIBUTION_ENABLED", true),
		AuditIngestPort:               getEnvInt("SB_AUDIT_INGEST_PORT", 0),
		AuditIngestToken:              strings.TrimSpace(os.Getenv("SB_AUDIT_INGEST_TOKEN")),
		AuditIngestTokenPrevious:      strings.TrimSpace(os.Getenv("SB_AUDIT_INGEST_TOKEN_PREVIOUS")),
		SecretAuditExportURL:          strings.TrimSpace(os.Getenv("SB_SECRET_AUDIT_EXPORT_URL")),
		SecretAuditExportBearerToken:  strings.TrimSpace(os.Getenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN")),
		AuditExportBackend:            strings.ToLower(strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_BACKEND"))),
		AuditExportBatchMax:           getEnvInt("SB_AUDIT_EXPORT_BATCH_MAX", 4096),
		AuditExportFlushInterval:      getEnvDuration("SB_AUDIT_EXPORT_FLUSH_INTERVAL", time.Second),
		AuditExportMaxBackoff:         getEnvDuration("SB_AUDIT_EXPORT_MAX_BACKOFF", 5*time.Minute),
		AuditExportShutdownDrain:      getEnvDuration("SB_AUDIT_EXPORT_SHUTDOWN_DRAIN", 3*time.Second),
		AuditQueueMax:                 getEnvInt("SB_AUDIT_QUEUE_MAX", 0),
		AuditEgressSandboxRate:        getEnvFloat("SB_AUDIT_EGRESS_SANDBOX_RATE", 25),
		AuditEgressSandboxBurst:       getEnvInt("SB_AUDIT_EGRESS_SANDBOX_BURST", 250),
		AuditWasmSpillMaxBytes:        getEnvInt64("SB_AUDIT_WASM_SPILL_MAX_BYTES", DefaultAuditWasmSpillMaxBytes),
		AuditOverflowPolicy:           strings.ToLower(strings.TrimSpace(os.Getenv("SB_AUDIT_OVERFLOW_POLICY"))),
		AuditExportFilePath:           strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_FILE_PATH")),
		AuditExportWebhookHMACKey:     strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_HMAC_KEY")),
		AuditExportWebhookCAFile:      strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_CA_FILE")),
		AuditExportWebhookCertFile:    strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_CERT_FILE")),
		AuditExportWebhookKeyFile:     strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_KEY_FILE")),
		AuditExportS3Bucket:           strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_S3_BUCKET")),
		AuditExportS3Prefix:           strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_S3_PREFIX")),
		AuditExportS3Endpoint:         strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_S3_ENDPOINT")),
		AuditExportS3Region:           strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_S3_REGION")),
		AuditExportS3PathStyle:        getEnvBool("SB_AUDIT_EXPORT_S3_PATH_STYLE", false),
		AuditWitnessBackend:           strings.ToLower(strings.TrimSpace(os.Getenv("SB_AUDIT_WITNESS_BACKEND"))),
		AuditWitnessS3Bucket:          strings.TrimSpace(os.Getenv("SB_AUDIT_WITNESS_S3_BUCKET")),
		AuditWitnessS3Prefix:          getEnv("SB_AUDIT_WITNESS_S3_PREFIX", auditwitness.DefaultPrefix),
		AuditWitnessS3Endpoint:        strings.TrimSpace(os.Getenv("SB_AUDIT_WITNESS_S3_ENDPOINT")),
		AuditWitnessS3Region:          strings.TrimSpace(os.Getenv("SB_AUDIT_WITNESS_S3_REGION")),
		AuditWitnessS3PathStyle:       getEnvBool("SB_AUDIT_WITNESS_S3_PATH_STYLE", false),
		AuditExportBusBrokers:         strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_BUS_BROKERS")),
		AuditExportBusTopic:           strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_BUS_TOPIC")),
		AuditDeletedGrace:             getEnvDuration("SB_AUDIT_DELETED_GRACE", time.Hour),
		AuditDeletedIndexMax:          getEnvInt("SB_AUDIT_DELETED_INDEX_MAX", 100000),
		AuditDeletedAwaitMax:          getEnvInt("SB_AUDIT_DELETED_AWAIT_MAX", DefaultAuditDeletedAwaitMax),
		AuditRateLimitIdentity:        getEnvFloat("SB_AUDIT_RATE_LIMIT_IDENTITY", 10),
		AuditRateLimitOperator:        getEnvFloat("SB_AUDIT_RATE_LIMIT_OPERATOR", 50),
		AuditRateLimitNode:            getEnvFloat("SB_AUDIT_RATE_LIMIT_NODE", 50),
		AuditIndexEnabled:             getEnvBool("SB_AUDIT_INDEX_ENABLED", true),
		AuditAPIRecords:               strings.ToLower(strings.TrimSpace(getEnv("SB_AUDIT_API_RECORDS", AuditAPIRecordsMutations))),
		AuditAPIFloodControl:          strings.ToLower(strings.TrimSpace(getEnv("SB_AUDIT_API_FLOOD_CONTROL", AuditAPIFloodBudget))),
		AuditAPIRate:                  getEnvFloat("SB_AUDIT_API_RATE", 20),
		AuditAPIBurst:                 getEnvInt("SB_AUDIT_API_BURST", 100),
		AuditExecCommand:              strings.ToLower(strings.TrimSpace(getEnv("SB_AUDIT_EXEC_COMMAND", AuditExecCommandDigest))),
		IdentityEnabled:               getEnvBool("SB_IDENTITY_ENABLED", false),
		IdentitySyncInterval:          getEnvDuration("SB_IDENTITY_SYNC_INTERVAL", 5*time.Second),
		IdentityMaxStale:              getEnvDuration("SB_IDENTITY_MAX_STALE", 60*time.Second),
		IdentityFile:                  strings.TrimSpace(os.Getenv("SB_IDENTITY_FILE")),
		IdentityIssuerURL:             strings.TrimSpace(os.Getenv("SB_IDENTITY_ISSUER_URL")),
		IdentityIssuerBucket:          strings.TrimSpace(os.Getenv("SB_IDENTITY_ISSUER_BUCKET")),
		IdentityIssuerBucketRole:      strings.TrimSpace(os.Getenv("SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN")),
		MCPEnabled:                    getEnvBool("SB_MCP_ENABLED", false),
		MCPAllowedOrigins:             splitEnvList("SB_MCP_ALLOWED_ORIGINS"),
		MCPAllowedHosts:               splitEnvList("SB_MCP_ALLOWED_HOSTS"),
		MCPRateLimit:                  getEnvFloat("SB_MCP_RATE_LIMIT", 20),
		DaytonaDefaultImage:           strings.TrimSpace(os.Getenv("SB_DAYTONA_DEFAULT_IMAGE")),
		E2BTemplateMapJSON:            strings.TrimSpace(os.Getenv("SB_E2B_TEMPLATE_MAP_JSON")),
		E2BClientID:                   strings.TrimSpace(os.Getenv("SB_E2B_CLIENT_ID")),
		RunloopBlueprintMapJSON:       strings.TrimSpace(os.Getenv("SB_RUNLOOP_BLUEPRINT_MAP_JSON")),
		ClusterTLSDir:                 strings.TrimSpace(os.Getenv("SB_CLUSTER_TLS_DIR")),
		ClusterExternalCA:             getEnvBool("SB_CLUSTER_EXTERNAL_CA", false),
		ClusterRaftRequireRole:        getEnvBool("SB_CLUSTER_RAFT_REQUIRE_ROLE", false),
		ClusterInternalListenAddr:     getEnv("SB_CLUSTER_INTERNAL_LISTEN", "0.0.0.0:7002"),
		ClusterInternalAdvertiseURL:   strings.TrimSpace(os.Getenv("SB_CLUSTER_INTERNAL_ADVERTISE")),
		ClusterJoinListenAddr:         strings.TrimSpace(os.Getenv("SB_CLUSTER_JOIN_LISTEN_ADDR")),
		ClusterCADir:                  getEnv("SB_CLUSTER_CA_DIR", "/etc/sandboxd/cluster-ca"),
		ClusterNodeCertTTL:            getEnvDuration("SB_CLUSTER_NODE_CERT_TTL", maxClusterNodeCertTTL),
		ImageBuildContextEnabled:      getEnvBool("SB_IMAGE_BUILD_CONTEXT_ENABLED", false),
		ImageBuildTimeout:             getEnvDuration("SB_IMAGE_BUILD_TIMEOUT", 10*time.Minute),
		ImageBuildGCEnabled:           getEnvBool("SB_IMAGE_BUILD_GC_ENABLED", true),
		ImageBuildGCInterval:          getEnvDuration("SB_IMAGE_BUILD_GC_INTERVAL", 10*time.Minute),
		ImageBuildGCTTL:               getEnvDuration("SB_IMAGE_BUILD_GC_TTL", 24*time.Hour),
		ImageGCWhitelist:              parseImageGCWhitelist(os.Getenv("SB_IMAGE_GC_WHITELIST")),
		ImageDistributionAOCRHost:     strings.TrimSpace(getEnv("SB_IMAGE_DISTRIBUTION_AOCR_HOST", "aocr.aerol.ai")),
		ImagePullMaxConcurrent:        getEnvInt("SB_IMAGE_PULL_MAX_CONCURRENT", 4),
		ImagePullFailureBackoff:       getEnvDuration("SB_IMAGE_PULL_FAILURE_BACKOFF", 30*time.Second),
		AutoImportEnabled:             getEnvBool("SB_AUTO_IMPORT_ENABLED", false),
		AutoImportHooksBaseURL:        strings.TrimSpace(os.Getenv("SB_AUTO_IMPORT_HOOKS_URL")),
		AutoImportClusterID:           strings.TrimSpace(os.Getenv("SB_AUTO_IMPORT_CLUSTER_ID")),
		AutoImportClusterPATPath:      strings.TrimSpace(os.Getenv("SB_AUTO_IMPORT_CLUSTER_PAT_PATH")),
		AutoImportRetentionSuffix:     strings.TrimSpace(getEnv("SB_AUTO_IMPORT_RETENTION_SUFFIX", "--idle-90d")),
		AutoImportRequestTimeout:      getEnvDuration("SB_AUTO_IMPORT_REQUEST_TIMEOUT", 15*time.Second),
		AutoImportReconcileInterval:   getEnvDuration("SB_AUTO_IMPORT_RECONCILE_INTERVAL", 5*time.Minute),
		AutoImportMaxInFlight:         getEnvInt("SB_AUTO_IMPORT_MAX_IN_FLIGHT", 4),
		MirrorHost:                    strings.TrimSpace(os.Getenv("SB_MIRROR_HOST")),
		MirrorPushHost:                strings.TrimSpace(os.Getenv("SB_MIRROR_PUSH_HOST")),
		MirrorUpstreams:               parseMirrorUpstreams(getEnv("SB_MIRROR_UPSTREAMS", "ghcr.io=ghcr,gcr.io=gcr,quay.io=quay,registry.k8s.io=k8s")),
		UpstreamWrapKeyPath:           strings.TrimSpace(os.Getenv("SB_UPSTREAM_WRAP_KEY_PATH")),
		SnapshotPushEnabled:           getEnvBool("SB_SNAPSHOT_PUSH_ENABLED", false),
		SnapshotPushReconcileInterval: getEnvDuration("SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL", 5*time.Minute),
		SnapshotPushMaxInFlight:       getEnvInt("SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT", 2),
		SnapshotPushTagSuffix:         strings.TrimSpace(getEnv("SB_SNAPSHOT_PUSH_TAG_SUFFIX", "")),

		FleetControlPlaneEnabled:         getEnvBool("SB_FLEET_ENABLED", false),
		FleetControlPlaneEndpoint:        strings.TrimSpace(os.Getenv("SB_FLEET_ENDPOINT")),
		FleetControlPlaneToken:           strings.TrimSpace(os.Getenv("SB_FLEET_TOKEN")),
		FleetControlPlaneContractRefresh: getEnvDuration("SB_FLEET_CONTRACT_REFRESH", 5*time.Minute),
		FleetLiveSampleInterval:          getEnvDuration("SB_FLEET_LIVE_SAMPLE_INTERVAL", 0),

		EnableFirecracker:         offer.Firecracker,
		EnableWasm:                offer.Wasm,
		WasmRunDir:                getEnv("SB_WASM_RUN_DIR", "/run/sandboxd/wasm"),
		WasmModulesDir:            getEnv("SB_WASM_MODULES_DIR", "/var/lib/sandboxd/wasm/modules"),
		WasmCacheDir:              getEnv("SB_WASM_CACHE_DIR", ""),
		WasmRegistryAllowlist:     parseImageGCWhitelist(getEnv("SB_WASM_REGISTRY_ALLOWLIST", "")),
		WasmPullTimeout:           getEnvDuration("SB_WASM_PULL_TIMEOUT", 60*time.Second),
		WasmStandardModules:       parseWasmStandardModules(getEnv("SB_WASM_STANDARD_MODULES", "")),
		WasmMaxStreamsPerSandbox:  getEnvInt("SB_WASM_MAX_STREAMS_PER_SANDBOX", 4),
		WasmGuestHTTPMaxInFlight:  getEnvInt("SB_WASM_GUEST_HTTP_MAX_INFLIGHT", 64),
		WasmStreamMaxMessageBytes: getEnvInt64("SB_WASM_STREAM_MAX_MESSAGE_BYTES", 1<<20),
		WasmSessionLogBytes:       getEnvInt("SB_WASM_SESSION_LOG_BYTES", 1<<20),
		WasmMaxSessionsPerSandbox: getEnvInt("SB_WASM_MAX_SESSIONS_PER_SANDBOX", 16),
		WasmSessionCommandsKept:   getEnvInt("SB_WASM_SESSION_COMMANDS_KEPT", 64),
		WasmSessionLogBudget:      getEnvInt64("SB_WASM_SESSION_LOG_BUDGET_BYTES", 16<<20),
		WasmInterpMaxContexts:     getEnvInt("SB_WASM_INTERP_MAX_CONTEXTS", 4),
		WasmInterpIdleTTL:         getEnvDuration("SB_WASM_INTERP_IDLE_TTL", 15*time.Minute),
		WasmRegistryUsername:      getEnv("SB_WASM_REGISTRY_USERNAME", ""),
		WasmRegistryPATPath:       getEnv("SB_WASM_REGISTRY_PAT_PATH", ""),
		WasmRegistryPushHost:      getEnv("SB_WASM_REGISTRY_PUSH_HOST", ""),
		WasmEngine:                strings.ToLower(strings.TrimSpace(getEnv("SB_WASM_ENGINE", "wazero"))),
		WasmMaxInstances:          getEnvInt("SB_WASM_MAX_INSTANCES", 0),
		WasmDefaultMemoryMB:       getEnvInt("SB_WASM_DEFAULT_MEMORY_MB", 256),
		WasmDefaultTimeout:        getEnvDuration("SB_WASM_DEFAULT_TIMEOUT", 5*time.Minute),
		WasmDrainTimeout:          getEnvDuration("SB_WASM_DRAIN_TIMEOUT", 30*time.Second),
		WasmCheckpointMaxParallel: getEnvInt("SB_WASM_CHECKPOINT_MAX_PARALLEL", 64),
		WasmCheckpointInterval:    getEnvDuration("SB_WASM_CHECKPOINT_INTERVAL", 0),
		WasmDurablePushInterval:   getEnvDuration("SB_WASM_DURABLE_PUSH_INTERVAL", 0),
		WasmCheckpointKeepLastN:   getEnvInt("SB_WASM_CHECKPOINT_KEEP_LAST_N", 3),
		// Default is deliberately generous: the guard exists to stop a single
		// runaway guest (thousands of writes/sec hammering the single writer),
		// not to throttle normal durable workloads. Operators tune down for
		// stricter boot-path protection or set 0 to disable. WASM durable is new
		// in this release, so there are no existing guests this default can break.
		WasmStateKVWritesPerSec:      getEnvFloat("SB_WASM_STATEKV_WRITES_PER_SEC", 50),
		WasmStateKVBurst:             getEnvInt("SB_WASM_STATEKV_BURST", 100),
		WasmModuleGCEnabled:          getEnvBool("SB_WASM_MODULE_GC_ENABLED", true),
		WasmModuleGCInterval:         getEnvDuration("SB_WASM_MODULE_GC_INTERVAL", 15*time.Minute),
		WasmModuleGCTTL:              getEnvDuration("SB_WASM_MODULE_GC_TTL", 7*24*time.Hour),
		WasmCacheGCTTL:               getEnvDuration("SB_WASM_CACHE_GC_TTL", 24*time.Hour),
		WasmCacheMaxBytes:            getEnvInt64("SB_WASM_CACHE_MAX_BYTES", 0),
		WasmPoolEnabled:              getEnvBool("SB_WASM_POOL_ENABLED", true),
		WasmPoolDepthDefault:         getEnvInt("SB_WASM_POOL_DEPTH_DEFAULT", 2),
		WasmPoolRefillInterval:       getEnvDuration("SB_WASM_POOL_REFILL_INTERVAL", 5*time.Second),
		WasmModuleDigestMode:         strings.ToLower(getEnv("SB_WASM_MODULE_DIGEST_MODE", "once")),
		WasmCompileCacheDir:          getEnv("SB_WASM_COMPILE_CACHE_DIR", ""),
		WasmResidentHostEnabled:      getEnvBool("SB_WASM_RESIDENT_HOST_ENABLED", true),
		WasmResidentHostMaxInstances: getEnvInt("SB_WASM_RESIDENT_HOST_MAX_INSTANCES", 32),
		WasmResidentHostIdleTTL:      getEnvDuration("SB_WASM_RESIDENT_HOST_IDLE_TTL", 5*time.Minute),
		EnableIsolate:                offer.Isolate,
		IsolateWorkerdPath:           getEnv("SB_ISOLATE_WORKERD_PATH", "/usr/local/bin/workerd"),
		IsolateRunDir:                getEnv("SB_ISOLATE_RUN_DIR", "/run/sandboxd/isolate"),
		IsolateGroupGranularity:      strings.ToLower(strings.TrimSpace(getEnv("SB_ISOLATE_GROUP_GRANULARITY", IsolateGroupPerTenant))),
		IsolateUseJail:               getEnvBool("SB_ISOLATE_USE_JAIL", true),
		IsolateJailChrootBase:        getEnv("SB_ISOLATE_JAIL_CHROOT_BASE", "/srv/isolate-jail"),
		IsolateJailUID:               getEnvInt("SB_ISOLATE_JAIL_UID", DefaultIsolateJailID),
		IsolateJailGID:               getEnvInt("SB_ISOLATE_JAIL_GID", DefaultIsolateJailID),
		WasmWorkerDropPrivs:          getEnvBool("SB_WASM_WORKER_DROP_PRIVS", true),
		WasmWorkerUID:                getEnvInt("SB_WASM_WORKER_UID", DefaultWasmWorkerID),
		WasmWorkerGID:                getEnvInt("SB_WASM_WORKER_GID", DefaultWasmWorkerID),
		IsolateJitless:               getEnvBool("SB_ISOLATE_JITLESS", false),
		IsolateJailCgroupRoot:        getEnv("SB_ISOLATE_JAIL_CGROUP_ROOT", "/sys/fs/cgroup/aerolvm-isolate"),
		IsolateJailPidsMax:           getEnvInt("SB_ISOLATE_JAIL_PIDS_MAX", 512),
		IsolateSeccompMode:           strings.ToLower(strings.TrimSpace(getEnv("SB_ISOLATE_SECCOMP_MODE", "enforce"))),
		IsolateGroupIdleTTL:          getEnvDuration("SB_ISOLATE_GROUP_IDLE_TTL", 5*time.Minute),
		IsolatePoolEnabled:           getEnvBool("SB_ISOLATE_POOL_ENABLED", true),
		IsolatePoolDepthDefault:      getEnvInt("SB_ISOLATE_POOL_DEPTH_DEFAULT", 2),
		IsolatePoolRefillInterval:    getEnvDuration("SB_ISOLATE_POOL_REFILL_INTERVAL", 5*time.Second),
		IsolateBundleGCInterval:      getEnvDuration("SB_ISOLATE_BUNDLE_GC_INTERVAL", 15*time.Minute),
		IsolateEgressPoolSize:        getEnvInt("SB_ISOLATE_EGRESS_POOL_SIZE", 64),
		FirecrackerBinary:            getEnv("SB_FIRECRACKER_BINARY", "/usr/local/bin/firecracker"),
		JailerBinary:                 getEnv("SB_JAILER_BINARY", "/usr/local/bin/jailer"),
		FirecrackerKernelImage:       getEnv("SB_FIRECRACKER_KERNEL", "/var/lib/sandboxd/firecracker/vmlinux"),
		FirecrackerRunDir:            getEnv("SB_FIRECRACKER_RUN_DIR", "/run/sandboxd/firecracker"),
		FirecrackerTemplatesDir:      getEnv("SB_FIRECRACKER_TEMPLATES_DIR", "/var/lib/sandboxd/firecracker/templates"),
		UseJailer:                    getEnvBool("SB_FIRECRACKER_USE_JAILER", true),
		JailerChrootBase:             getEnv("SB_JAILER_CHROOT_BASE", "/srv/jailer"),
		JailerUID:                    getEnvInt("SB_JAILER_UID", DefaultJailerID),
		JailerGID:                    getEnvInt("SB_JAILER_GID", DefaultJailerID),
		FirecrackerTapBaseCIDR:       getEnv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.16.0.0/20"),
		FirecrackerTapPoolSize:       getEnvInt("SB_FIRECRACKER_TAP_POOL_SIZE", 256),
		FirecrackerSkopeoBin:         getEnv("SB_FIRECRACKER_SKOPEO_BIN", "/usr/bin/skopeo"),
		FirecrackerUmociBin:          getEnv("SB_FIRECRACKER_UMOCI_BIN", "/usr/bin/umoci"),
		FirecrackerMkfs4Bin:          getEnv("SB_FIRECRACKER_MKFS_BIN", "/sbin/mkfs.ext4"),
		FirecrackerIPBinary:          strings.TrimSpace(os.Getenv("SB_FIRECRACKER_IP_BINARY")),

		FirecrackerTemplateGCEnabled:  getEnvBool("SB_FIRECRACKER_TEMPLATE_GC_ENABLED", true),
		FirecrackerTemplateGCInterval: getEnvDuration("SB_FIRECRACKER_TEMPLATE_GC_INTERVAL", 1*time.Hour),
		FirecrackerTemplateGCTTL:      getEnvDuration("SB_FIRECRACKER_TEMPLATE_GC_TTL", 168*time.Hour),

		FirecrackerSnapshotEnabled:          getEnvBool("SB_FIRECRACKER_SNAPSHOT_ENABLED", true),
		FirecrackerTemplateBuildTimeout:     getEnvDuration("SB_FIRECRACKER_TEMPLATE_BUILD_TIMEOUT", 45*time.Minute),
		FirecrackerTemplateRotationInterval: getEnvDuration("SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL", 0),
		FirecrackerTemplateMaxAge:           getEnvDuration("SB_FIRECRACKER_TEMPLATE_MAX_AGE", 0),
		FirecrackerTemplateMemoryMB:         getEnvInt("SB_FIRECRACKER_TEMPLATE_MEMORY_MB", 512),
		FirecrackerTemplateVCPU:             getEnvInt("SB_FIRECRACKER_TEMPLATE_VCPU", 1),
		FirecrackerTemplateOverlayGB:        getEnvInt("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB", 10),
		FirecrackerSnapshotVerifyOnLoad:     getEnvBool("SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD", true),
		FirecrackerSnapshotVerifyMode:       strings.ToLower(getEnv("SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE", "once")),
		FirecrackerSnapshotIOCgroup:         getEnvBool("SB_FIRECRACKER_SNAPSHOT_IO_CGROUP", false),

		FirecrackerOverlayEnabled:                getEnvBool("SB_FIRECRACKER_OVERLAY_ENABLED", true),
		FirecrackerCommandFromSnapshot:           getEnvBool("SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT", false),
		FirecrackerNestedVirt:                    getEnvBool("SB_FIRECRACKER_NESTED_VIRT", false),
		FirecrackerBackend:                       offer.FirecrackerBackend,
		FirecrackerNitroMode:                     strings.ToLower(strings.TrimSpace(getEnv("SB_FIRECRACKER_NITRO_MODE", FirecrackerNitroModeDirect))),
		FirecrackerNitroEIF:                      getEnv("SB_FIRECRACKER_NITRO_EIF", "/var/lib/sandboxd/firecracker/nitro-guest.eif"),
		FirecrackerNitroParkedPoolRefillInterval: getEnvDuration("SB_FIRECRACKER_NITRO_PARKED_POOL_REFILL_INTERVAL", 5*time.Second),
		FirecrackerOverlayMkfs:                   getEnvBool("SB_FIRECRACKER_OVERLAY_MKFS", false),
		FirecrackerSnapshotPostResumeTimeout:     getEnvDuration("SB_FIRECRACKER_SNAPSHOT_POST_RESUME_TIMEOUT", 2*time.Second),

		// Phase 4 PR-A — warm-VMM pool. Inert in this commit: nothing
		// reads these knobs yet. They land here so PR 4-B's wiring is
		// a pure addition without schema or config churn.
		FirecrackerVMMPoolEnabled:        getEnvBool("SB_FIRECRACKER_VMM_POOL_ENABLED", false),
		FirecrackerVMMPoolDepthDefault:   getEnvInt("SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT", 0),
		FirecrackerVMMPoolGCInterval:     getEnvDuration("SB_FIRECRACKER_VMM_POOL_GC_INTERVAL", 5*time.Minute),
		FirecrackerVMMPoolGCTTL:          getEnvDuration("SB_FIRECRACKER_VMM_POOL_GC_TTL", 1*time.Hour),
		FirecrackerVMMPoolRefillInterval: getEnvDuration("SB_FIRECRACKER_VMM_POOL_REFILL_INTERVAL", 5*time.Second),
		FirecrackerRSSSamplerInterval:    getEnvDuration("SB_FIRECRACKER_RSS_SAMPLER_INTERVAL", 1*time.Second),
		FirecrackerRSSWatermarkRatio:     getEnvFloat("SB_FIRECRACKER_RSS_WATERMARK_RATIO", 0),
	}
	cfg.WasmWasmtimeListenFallback = getEnvBool("SB_WASM_WASMTIME_LISTEN_FALLBACK", true)
	if cfg.OTELMetricsEndpoint != "" || strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "" {
		cfg.OTELMetricsEnabled = true
	}
	if cfg.OTELTracesEndpoint != "" || strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "" {
		cfg.OTELTracesEnabled = true
	}

	// `sandboxd key` serves nothing: the operator's rewrap Job (Phase 4a.1)
	// runs it with the key store's settings alone.
	if cfg.PATToken == "" && !keyTool {
		return Config{}, errors.New("SB_PAT_TOKEN is required")
	}
	cfg.WasmCodeRunModules = wasmCodeRunModules(getEnv("SB_WASM_CODERUN_MODULES", ""), cfg.WasmStandardModules)
	if cfg.NodeID != "" && !models.ValidClusterNodeID(cfg.NodeID) {
		return Config{}, errors.New("SB_NODE_ID must start with an alphanumeric character and contain only alphanumerics, dot, underscore, or hyphen (maximum 128 characters)")
	}
	if err := cfg.validateAuditWitness(); err != nil {
		return Config{}, err
	}

	if err := cfg.PlatformVolumes.Validate(); err != nil {
		return Config{}, err
	}

	if cfg.DBPath == "" {
		return Config{}, errors.New("SB_DB_PATH is required")
	}
	if cfg.OTELMetricsEnabled && cfg.OTELMetricsInterval <= 0 {
		return Config{}, errors.New("SB_OTEL_METRICS_INTERVAL must be > 0 when OTEL metrics are enabled")
	}
	if cfg.OTELTracesEnabled && (cfg.OTELTracesSampleRatio < 0 || cfg.OTELTracesSampleRatio > 1) {
		return Config{}, errors.New("SB_OTEL_TRACES_SAMPLE_RATIO must be between 0 and 1 when OTEL traces are enabled")
	}
	// Unlike most numeric settings, a value that does not parse refuses the
	// boot instead of keeping the default: the default is "off", so a typo
	// such as "10MB" would silently remove the limit the operator meant.
	for _, name := range []string{"SB_EXEC_OUTPUT_DEFAULT_BYTES", "SB_EXEC_OUTPUT_MAX_BYTES"} {
		if raw := strings.TrimSpace(os.Getenv(name)); raw != "" {
			if _, err := strconv.ParseInt(raw, 10, 64); err != nil {
				return Config{}, fmt.Errorf("%s must be a whole number of bytes, got %q", name, raw)
			}
		}
	}
	if cfg.ExecOutputDefaultBytes < 0 || cfg.ExecOutputMaxBytes < 0 {
		return Config{}, errors.New("SB_EXEC_OUTPUT_DEFAULT_BYTES and SB_EXEC_OUTPUT_MAX_BYTES must be 0 (off) or more")
	}
	if cfg.ExecOutputMaxBytes > 0 && cfg.ExecOutputDefaultBytes > cfg.ExecOutputMaxBytes {
		return Config{}, fmt.Errorf("SB_EXEC_OUTPUT_DEFAULT_BYTES (%d) must not exceed SB_EXEC_OUTPUT_MAX_BYTES (%d)", cfg.ExecOutputDefaultBytes, cfg.ExecOutputMaxBytes)
	}
	diskFloorRatio, err := loadDiskFloorRatio()
	if err != nil {
		return Config{}, err
	}
	cfg.DiskFloorRatio = diskFloorRatio
	dbWALSizeLimit, err := loadDBWALSizeLimit()
	if err != nil {
		return Config{}, err
	}
	cfg.DBWALSizeLimit = dbWALSizeLimit
	if cfg.ToolboxDeadPeerTimeout < 0 || (cfg.ToolboxDeadPeerTimeout > 0 && cfg.ToolboxDeadPeerTimeout < toolboxhttp.MinDeadPeerTimeout) {
		return Config{}, fmt.Errorf("SB_TOOLBOX_DEAD_PEER_TIMEOUT must be 0 (off) or at least %s", toolboxhttp.MinDeadPeerTimeout)
	}
	if err := validateDefaultLifecycle(cfg); err != nil {
		return Config{}, err
	}
	if cfg.ImagePullMaxConcurrent < 0 {
		return Config{}, errors.New("SB_IMAGE_PULL_MAX_CONCURRENT must be >= 0")
	}
	if cfg.DockerBridgeSlots < 0 {
		return Config{}, errors.New("SB_DOCKER_BRIDGE_SLOTS must be >= 0 (0 derives it from the docker network)")
	}
	if cfg.ImagePullFailureBackoff < 0 {
		return Config{}, errors.New("SB_IMAGE_PULL_FAILURE_BACKOFF must be >= 0")
	}
	if cfg.FirecrackerSnapshotVerifyMode != "once" && cfg.FirecrackerSnapshotVerifyMode != "always" {
		return Config{}, errors.New("SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE must be either once or always")
	}
	if raw := strings.TrimSpace(os.Getenv("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return Config{}, errors.New("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB must be a whole number of MiB: 0 (no cap) or more")
		}
		cfg.FirecrackerSnapshotIOMemoryHighMB = n
	}
	if cfg.FirecrackerTemplateOverlayGB < 0 || cfg.FirecrackerTemplateOverlayGB > 1024 {
		return Config{}, errors.New("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB must be between 0 (template sandboxes keep a read-only root) and 1024")
	}
	if err := cfg.loadFirecrackerHandshakeTimeout(); err != nil {
		return Config{}, err
	}
	if err := validateFirecrackerBackend(cfg); err != nil {
		return Config{}, err
	}
	parked, err := parseNitroParkedPool(os.Getenv("SB_FIRECRACKER_NITRO_PARKED_POOL"))
	if err != nil {
		return Config{}, err
	}
	cfg.FirecrackerNitroParkedPool = parked
	if err := validateNitroParkedPool(cfg); err != nil {
		return Config{}, err
	}
	if cfg.AutoImportEnabled {
		if cfg.AutoImportHooksBaseURL == "" {
			return Config{}, errors.New("SB_AUTO_IMPORT_HOOKS_URL is required when SB_AUTO_IMPORT_ENABLED=true")
		}
		if cfg.AutoImportClusterID == "" {
			return Config{}, errors.New("SB_AUTO_IMPORT_CLUSTER_ID is required when SB_AUTO_IMPORT_ENABLED=true")
		}
		if cfg.AutoImportClusterPATPath == "" {
			return Config{}, errors.New("SB_AUTO_IMPORT_CLUSTER_PAT_PATH is required when SB_AUTO_IMPORT_ENABLED=true")
		}
		if cfg.AutoImportReconcileInterval <= 0 {
			return Config{}, errors.New("SB_AUTO_IMPORT_RECONCILE_INTERVAL must be > 0 when auto-import is enabled")
		}
		// The imported copy's ref starts with this host. With none (both
		// cleared on purpose) or one that is not a bare host, the importer
		// could not record any import.
		if host := cfg.AOCRRegistryHost(); host == "" {
			return Config{}, errors.New("SB_MIRROR_PUSH_HOST and SB_IMAGE_DISTRIBUTION_AOCR_HOST are both empty; one must name the AOCR registry host (like aocr.aerol.ai) when SB_AUTO_IMPORT_ENABLED=true")
		} else if strings.ContainsAny(host, "/ ") {
			from := "SB_IMAGE_DISTRIBUTION_AOCR_HOST"
			if strings.TrimSpace(cfg.MirrorPushHost) != "" {
				from = "SB_MIRROR_PUSH_HOST" // AOCRRegistryHost: the push host wins when set
			}
			return Config{}, fmt.Errorf("%s must be a bare AOCR registry host (like aocr.aerol.ai) when SB_AUTO_IMPORT_ENABLED=true, got %q", from, host)
		}
		if cfg.AutoImportRetentionSuffix != "" && !ValidAutoImportRetentionSuffix(cfg.AutoImportRetentionSuffix) {
			return Config{}, fmt.Errorf("SB_AUTO_IMPORT_RETENTION_SUFFIX must be `--` and then lowercase letters and digits, in words joined by single dashes, under %d characters (like --idle-90d), got %q", ImageTagMaxLen, cfg.AutoImportRetentionSuffix)
		}
	}

	if cfg.SnapshotPushEnabled {
		// Reuse the auto-import cluster identity + PAT. This is deliberate:
		// the AOCR registry endpoint accepts the same bearer the hooks API
		// does, so operators don't manage two credentials for the same
		// cluster. Push host falls back to ImageDistributionAOCRHost when
		// MirrorPushHost is unset — both have non-empty defaults so the
		// destination is always resolvable.
		if cfg.AutoImportClusterID == "" {
			return Config{}, errors.New("SB_AUTO_IMPORT_CLUSTER_ID is required when SB_SNAPSHOT_PUSH_ENABLED=true")
		}
		if cfg.AutoImportClusterPATPath == "" {
			return Config{}, errors.New("SB_AUTO_IMPORT_CLUSTER_PAT_PATH is required when SB_SNAPSHOT_PUSH_ENABLED=true")
		}
		if cfg.SnapshotPushReconcileInterval <= 0 {
			return Config{}, errors.New("SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL must be > 0 when snapshot push is enabled")
		}
		if cfg.SnapshotPushMaxInFlight <= 0 {
			return Config{}, errors.New("SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT must be > 0 when snapshot push is enabled")
		}
		if s := cfg.SnapshotPushTagSuffix; s != "" && !snapshotRetentionSuffixPattern.MatchString(s) {
			return Config{}, fmt.Errorf("SB_SNAPSHOT_PUSH_TAG_SUFFIX %q must be a retention suffix like --ttl-1h or --idle-30d", s)
		}
	}

	if cfg.FleetControlPlaneEnabled {
		// The control plane is contract-driven: only the reachability +
		// credential basics are validated locally, mirroring how auto-import
		// requires its hooks URL + cluster identity before it will boot.
		if cfg.FleetControlPlaneEndpoint == "" {
			return Config{}, errors.New("SB_FLEET_ENDPOINT is required when SB_FLEET_ENABLED=true")
		}
		if u, err := url.Parse(cfg.FleetControlPlaneEndpoint); err != nil || u.Scheme == "" || u.Host == "" {
			return Config{}, fmt.Errorf("SB_FLEET_ENDPOINT must be an absolute URL, got %q", cfg.FleetControlPlaneEndpoint)
		}
		if cfg.FleetControlPlaneToken == "" {
			return Config{}, errors.New("SB_FLEET_TOKEN is required when SB_FLEET_ENABLED=true")
		}
		if cfg.FleetControlPlaneContractRefresh <= 0 {
			return Config{}, errors.New("SB_FLEET_CONTRACT_REFRESH must be > 0 when SB_FLEET_ENABLED=true")
		}
	}

	if cfg.ToolboxMountPath == "" || !strings.HasPrefix(cfg.ToolboxMountPath, "/") {
		return Config{}, fmt.Errorf("SB_TOOLBOX_MOUNT_PATH must be an absolute path")
	}
	if cfg.DockerReadinessPollInitial <= 0 {
		return Config{}, errors.New("SB_DOCKER_READINESS_POLL_INITIAL must be > 0")
	}
	if cfg.DockerReadinessPollMax < cfg.DockerReadinessPollInitial {
		return Config{}, errors.New("SB_DOCKER_READINESS_POLL_MAX must be >= SB_DOCKER_READINESS_POLL_INITIAL")
	}
	if err := validateDockerToolboxLoopback(cfg); err != nil {
		return Config{}, err
	}

	if cfg.Domain == "" && cfg.PublicHost == "" {
		return Config{}, errors.New("SB_PUBLIC_HOST is required when SB_DOMAIN is empty")
	}

	// The private-range default is host firewall rules: on a node with the
	// firewall off every default create would get a policy nothing enforces
	// (refused with 501, or accepted unenforced), so refuse the pair at boot.
	if cfg.EgressBlockPrivateByDefault && !cfg.EnableNetworkRules {
		return Config{}, errors.New("SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT=true needs SB_ENABLE_NETWORK_RULES=true: the private-range default is enforced by the host firewall")
	}

	// SB_CONTAINER_RUNTIME must be one of the runtimes we know how to drive.
	// We reject "" here too: the caller substitutes the host default when a
	// per-sandbox value is empty, but the host default itself must always be
	// explicit. "kata" and "firecracker" are valid identifiers but the host
	// default cannot resolve to a runtime the daemon won't actually drive:
	// we reject those at the env layer so misconfiguration surfaces at boot
	// rather than on every create call. Operators wanting Firecracker keep
	// SB_CONTAINER_RUNTIME=docker as the host default and select Firecracker
	// per-sandbox via the API (see plans/snapshot-clone-fast-boot.md).
	if _, err := models.ValidRuntime(cfg.Runtime); err != nil || cfg.Runtime == "" {
		return Config{}, fmt.Errorf("invalid SB_CONTAINER_RUNTIME=%q (allowed: %s, %s, %s, %s)",
			cfg.Runtime, models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeKata, models.RuntimeFirecracker)
	}
	if cfg.Runtime == models.RuntimeFirecracker || cfg.Runtime == models.RuntimeFirecrackerNitro {
		return Config{}, fmt.Errorf("SB_CONTAINER_RUNTIME=%q is not allowed as the host default; keep the default at %q and select Firecracker per-sandbox via the API once SB_ENABLE_FIRECRACKER=true",
			cfg.Runtime, models.RuntimeDocker)
	}
	if cfg.Runtime == models.RuntimeWasm {
		return Config{}, fmt.Errorf("SB_CONTAINER_RUNTIME=%q is not allowed as the host default; keep the default at %q and select WASM per-sandbox via the API once SB_ENABLE_WASM=true",
			cfg.Runtime, models.RuntimeDocker)
	}
	if cfg.Runtime == models.RuntimeIsolate {
		return Config{}, fmt.Errorf("SB_CONTAINER_RUNTIME=%q is not allowed as the host default; keep the default at %q and select the isolate runtime per-sandbox via the API once SB_ENABLE_ISOLATE=true",
			cfg.Runtime, models.RuntimeDocker)
	}

	if cfg.PrivilegeMode, err = privmode.Parse(os.Getenv("SB_PRIVILEGE_MODE")); err != nil {
		return Config{}, err
	}
	if err := validateNitroPrivilege(cfg); err != nil {
		return Config{}, err
	}
	if err := resolveBuildKitMode(&cfg); err != nil {
		return Config{}, err
	}
	if !filepath.IsAbs(cfg.RootdWasmSocketDir) {
		return Config{}, fmt.Errorf("SB_ROOTD_WASM_SOCKET_DIR must be an absolute path, got %q", cfg.RootdWasmSocketDir)
	}
	if !filepath.IsAbs(cfg.RootdSocket) {
		return Config{}, fmt.Errorf("SB_ROOTD_SOCKET must be an absolute path, got %q", cfg.RootdSocket)
	}
	resolvedEngine, err := models.ResolveContainerEngine(cfg.ContainerEngine)
	if err != nil {
		return Config{}, fmt.Errorf("invalid SB_CONTAINER_ENGINE: %w", err)
	}
	cfg.ContainerEngine = resolvedEngine
	if cfg.ContainerdDiskQuota, err = loadContainerdDiskQuota(cfg.ContainerEngine); err != nil {
		return Config{}, err
	}
	if err := validateBridgeSubnet(cfg.ContainerdBridgeSubnet); err != nil {
		return Config{}, err
	}
	if cfg.ContainerEngine == models.ContainerEngineContainerd {
		if strings.TrimSpace(cfg.ContainerdSocket) == "" {
			return Config{}, errors.New("SB_CONTAINERD_SOCKET is required when SB_CONTAINER_ENGINE=containerd")
		}
		if strings.TrimSpace(cfg.ContainerdNamespace) == "" {
			return Config{}, errors.New("SB_CONTAINERD_NAMESPACE is required when SB_CONTAINER_ENGINE=containerd")
		}
		// Low ids are host accounts (root among them): an unpacker sharing
		// one is what the range exists to prevent. There is no opt-out.
		if base := int64(cfg.ContainerdBuildContextIDBase); base < minBuildContextIDBase || base+BuildContextIDCount-1 > maxBuildContextID {
			return Config{}, fmt.Errorf("SB_CONTAINERD_BUILD_CONTEXT_ID_BASE must be between %d and %d, so its %d ids sit above the host's accounts, got %d",
				minBuildContextIDBase, int64(maxBuildContextID-BuildContextIDCount+1), BuildContextIDCount, cfg.ContainerdBuildContextIDBase)
		}
	}
	if p := cfg.ContainerdCgroupParent; p != "" {
		// A relative or unclean path would be joined onto whatever the
		// runtime treats as its base; refuse it rather than guess.
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" {
			return Config{}, fmt.Errorf("SB_CONTAINERD_CGROUP_PARENT must be a clean absolute cgroup path below the root, got %q", p)
		}
		if cfg.ContainerEngine != models.ContainerEngineContainerd {
			return Config{}, errors.New("SB_CONTAINERD_CGROUP_PARENT needs SB_CONTAINER_ENGINE=containerd")
		}
	}
	if f := cfg.ContainerdCgroupParentFile; f != "" {
		if cfg.ContainerdCgroupParent == "" {
			return Config{}, errors.New("SB_CONTAINERD_CGROUP_PARENT_FILE needs SB_CONTAINERD_CGROUP_PARENT: it is read again to check that parent")
		}
		if !filepath.IsAbs(f) || filepath.Clean(f) != f {
			return Config{}, fmt.Errorf("SB_CONTAINERD_CGROUP_PARENT_FILE must be a clean absolute path, got %q", f)
		}
	}
	if cfg.HostProcessCgroupParent == "" {
		cfg.HostProcessCgroupParent = cfg.ContainerdCgroupParent
	}
	if p := cfg.HostProcessCgroupParent; p != "" {
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" {
			return Config{}, fmt.Errorf("SB_HOST_PROCESS_CGROUP_PARENT must be a clean absolute cgroup path below the root, got %q", p)
		}
		// The V8 jail's group cgroups follow the hosts into the parent,
		// unless the operator named their own place.
		if strings.TrimSpace(os.Getenv("SB_ISOLATE_JAIL_CGROUP_ROOT")) == "" {
			cfg.IsolateJailCgroupRoot = filepath.Join(cgroupV2Mount, p, "aerolvm-isolate")
		}
	}
	if p := cfg.MountsRuntimePIDFile; p != "" && !filepath.IsAbs(p) {
		return Config{}, fmt.Errorf("SB_MOUNTS_RUNTIME_PID_FILE must be an absolute path, got %q", p)
	}

	// Firecracker host-side wiring is opt-in. The flag exists to gate the
	// driver registration in cmd/sandboxd/main.go; when it's off the
	// service rejects firecracker creates with ErrRuntimeNotImplemented.
	// When it's on, the binaries and the kernel must actually exist so we
	// fail at boot rather than on the first create — same model as
	// EnableSSHGateway. The paths are not stat()-ed here on purpose: the
	// runtime driver's Ping() does that and the daemon surfaces the result
	// via /health, which is the right place for operators to look.
	if cfg.EnableFirecracker {
		if cfg.FirecrackerBinary == "" {
			return Config{}, errors.New("SB_FIRECRACKER_BINARY is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.JailerBinary == "" {
			return Config{}, errors.New("SB_JAILER_BINARY is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerKernelImage == "" {
			return Config{}, errors.New("SB_FIRECRACKER_KERNEL is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerRunDir == "" {
			return Config{}, errors.New("SB_FIRECRACKER_RUN_DIR is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerTemplatesDir == "" {
			return Config{}, errors.New("SB_FIRECRACKER_TEMPLATES_DIR is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.UseJailer {
			if cfg.JailerChrootBase == "" {
				return Config{}, errors.New("SB_JAILER_CHROOT_BASE is required when SB_FIRECRACKER_USE_JAILER=true")
			}
			if cfg.JailerUID < 0 || cfg.JailerGID < 0 {
				return Config{}, fmt.Errorf("SB_JAILER_UID/SB_JAILER_GID must be >= 0 (got %d/%d)", cfg.JailerUID, cfg.JailerGID)
			}
			// 0 is root: the jailer would drop no privilege, and every VM
			// would run as root.
			if cfg.JailerUID == 0 || cfg.JailerGID == 0 {
				return Config{}, fmt.Errorf("SB_JAILER_UID/SB_JAILER_GID must not be 0, root (got %d/%d): every VM runs as this user; "+
					"use a system user of its own, such as the sandboxd-jailer user install.sh --with-firecracker makes", cfg.JailerUID, cfg.JailerGID)
			}
			// Ids are 32 bits, and (uid_t)-1 means "leave the id": the
			// jailer's setuid refuses it with EINVAL. Loaded, it would start
			// sandboxd and fail every VM create.
			if int64(cfg.JailerUID) > MaxUnixID || int64(cfg.JailerGID) > MaxUnixID {
				return Config{}, fmt.Errorf("SB_JAILER_UID/SB_JAILER_GID must be at most %d (got %d/%d): no process can have a bigger id, so every VM would fail to start", MaxUnixID, cfg.JailerUID, cfg.JailerGID)
			}
		}
		if cfg.FirecrackerTapBaseCIDR == "" {
			return Config{}, errors.New("SB_FIRECRACKER_TAP_BASE_CIDR is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerTapPoolSize <= 0 {
			return Config{}, fmt.Errorf("SB_FIRECRACKER_TAP_POOL_SIZE must be > 0 (got %d)", cfg.FirecrackerTapPoolSize)
		}
		// The OCI rootfs builder requires three subprocess binaries.
		// Paths are validated by pkg/oci.New at construction time so
		// the daemon crashes at boot rather than on first Create — but
		// "empty path" is a config-shape error, not a runtime error;
		// catch it here so the env-var name is in the failure message.
		if cfg.FirecrackerSkopeoBin == "" {
			return Config{}, errors.New("SB_FIRECRACKER_SKOPEO_BIN is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerUmociBin == "" {
			return Config{}, errors.New("SB_FIRECRACKER_UMOCI_BIN is required when SB_ENABLE_FIRECRACKER=true")
		}
		if cfg.FirecrackerMkfs4Bin == "" {
			return Config{}, errors.New("SB_FIRECRACKER_MKFS_BIN is required when SB_ENABLE_FIRECRACKER=true")
		}
	}
	if cfg.EnableWasm {
		if cfg.WasmRunDir == "" {
			return Config{}, errors.New("SB_WASM_RUN_DIR is required when SB_ENABLE_WASM=true")
		}
		if cfg.WasmModulesDir == "" {
			return Config{}, errors.New("SB_WASM_MODULES_DIR is required when SB_ENABLE_WASM=true")
		}
		if cfg.WasmMaxInstances < 0 {
			return Config{}, errors.New("SB_WASM_MAX_INSTANCES must be >= 0")
		}
		if cfg.WasmDefaultMemoryMB < 0 {
			return Config{}, errors.New("SB_WASM_DEFAULT_MEMORY_MB must be >= 0")
		}
		if cfg.WasmWorkerDropPrivs {
			// Dropping to uid/gid 0 is not dropping privileges.
			if cfg.WasmWorkerUID <= 0 || cfg.WasmWorkerGID <= 0 {
				return Config{}, fmt.Errorf("SB_WASM_WORKER_UID/SB_WASM_WORKER_GID must be non-root (> 0) when SB_WASM_WORKER_DROP_PRIVS=true (got %d/%d)", cfg.WasmWorkerUID, cfg.WasmWorkerGID)
			}
			// A uid shared with workerd would let an escape from either
			// runtime signal or read the other's processes and files.
			if cfg.EnableIsolate && cfg.IsolateUseJail && cfg.WasmWorkerUID == cfg.IsolateJailUID {
				return Config{}, fmt.Errorf("SB_WASM_WORKER_UID must differ from SB_ISOLATE_JAIL_UID (both %d)", cfg.WasmWorkerUID)
			}
			// Nor any id with the jailer as set: each VM's files are 0640
			// to its group (#2364). In single mode sandboxd may pick another
			// user at start; pkg/daemon checks that one.
			if cfg.EnableFirecracker && cfg.UseJailer {
				if err := CheckWasmWorkerPeers(cfg.WasmWorkerUID, cfg.WasmWorkerGID, FirecrackerJailerPeer(cfg)); err != nil {
					return Config{}, err
				}
			}
		}
		if cfg.WasmCheckpointMaxParallel < 0 {
			return Config{}, errors.New("SB_WASM_CHECKPOINT_MAX_PARALLEL must be >= 0")
		}
		if cfg.WasmPoolDepthDefault < 0 {
			return Config{}, errors.New("SB_WASM_POOL_DEPTH_DEFAULT must be >= 0")
		}
		if cfg.WasmPoolEnabled && cfg.WasmPoolDepthDefault <= 0 {
			return Config{}, errors.New("SB_WASM_POOL_DEPTH_DEFAULT must be > 0 when SB_WASM_POOL_ENABLED=true")
		}
		switch cfg.WasmEngine {
		case "", "wazero", "wasmtime":
		default:
			return Config{}, fmt.Errorf("SB_WASM_ENGINE=%q: want wazero or wasmtime", cfg.WasmEngine)
		}
		if cfg.WasmModuleDigestMode != "once" && cfg.WasmModuleDigestMode != "always" {
			return Config{}, errors.New("SB_WASM_MODULE_DIGEST_MODE must be either once or always")
		}
	}
	// Isolate host-side wiring is opt-in, same model as EnableFirecracker /
	// EnableWasm: the flag gates driver registration in pkg/daemon; when off
	// the service rejects isolate creates with ErrRuntimeNotImplemented. The
	// workerd path is not stat()-ed here on purpose — the driver's Ping()
	// does that and /health surfaces the result.
	if cfg.EnableIsolate {
		if cfg.IsolateWorkerdPath == "" {
			return Config{}, errors.New("SB_ISOLATE_WORKERD_PATH is required when SB_ENABLE_ISOLATE=true")
		}
		if cfg.IsolateRunDir == "" {
			return Config{}, errors.New("SB_ISOLATE_RUN_DIR is required when SB_ENABLE_ISOLATE=true")
		}
		switch cfg.IsolateGroupGranularity {
		case IsolateGroupPerTenant, IsolateGroupPerSandbox:
		default:
			return Config{}, fmt.Errorf("SB_ISOLATE_GROUP_GRANULARITY=%q: want %s or %s",
				cfg.IsolateGroupGranularity, IsolateGroupPerTenant, IsolateGroupPerSandbox)
		}
		if cfg.IsolateUseJail {
			if cfg.IsolateJailChrootBase == "" {
				return Config{}, errors.New("SB_ISOLATE_JAIL_CHROOT_BASE is required when SB_ISOLATE_USE_JAIL=true")
			}
			if cfg.IsolateJailUID < 0 || cfg.IsolateJailGID < 0 {
				return Config{}, fmt.Errorf("SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be >= 0 (got %d/%d)", cfg.IsolateJailUID, cfg.IsolateJailGID)
			}
			// Dropping privileges to uid/gid 0 is not dropping privileges: a
			// jailed-but-root workerd defeats the point of the jail.
			if cfg.IsolateJailUID == 0 || cfg.IsolateJailGID == 0 {
				return Config{}, errors.New("SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be non-root (> 0) when SB_ISOLATE_USE_JAIL=true")
			}
			if int64(cfg.IsolateJailUID) > MaxUnixID || int64(cfg.IsolateJailGID) > MaxUnixID {
				return Config{}, fmt.Errorf("SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be at most %d (got %d/%d): no process can have a bigger id, so every V8 group would fail to start", MaxUnixID, cfg.IsolateJailUID, cfg.IsolateJailGID)
			}
			// The WASM workers whatever their drop setting: a worker started
			// before a change may still run as them.
			peers := []IsolateJailPeer{{Who: "the WASM workers'", Source: "SB_WASM_WORKER_UID/SB_WASM_WORKER_GID",
				MoveUID: "set SB_WASM_WORKER_UID to another id", MoveGID: "set SB_WASM_WORKER_GID to another id", UID: cfg.WasmWorkerUID, GID: cfg.WasmWorkerGID}}
			// The jailer as set. In single mode sandboxd may pick another
			// user at start; pkg/daemon checks that one.
			if cfg.EnableFirecracker && cfg.UseJailer {
				peers = append(peers, FirecrackerJailerPeer(cfg))
			}
			if err := checkIsolateJailUser(cfg.IsolateJailUID, cfg.IsolateJailGID, peers...); err != nil {
				return Config{}, err
			}
			if cfg.IsolateJailCgroupRoot == "" || !filepath.IsAbs(cfg.IsolateJailCgroupRoot) {
				return Config{}, fmt.Errorf("SB_ISOLATE_JAIL_CGROUP_ROOT must be an absolute path when SB_ISOLATE_USE_JAIL=true (got %q)", cfg.IsolateJailCgroupRoot)
			}
			if cfg.IsolateJailPidsMax < 0 {
				return Config{}, fmt.Errorf("SB_ISOLATE_JAIL_PIDS_MAX must be >= 0 (got %d)", cfg.IsolateJailPidsMax)
			}
			// Linux refuses a pids.max past PID_MAX_LIMIT (1<<22 on 64-bit)
			// with EINVAL, so a bigger value would start sandboxd and then
			// fail every jailed group. The root helper refuses the same
			// (internal/rootd maxKernelPids).
			if cfg.IsolateJailPidsMax > 1<<22 {
				return Config{}, fmt.Errorf("SB_ISOLATE_JAIL_PIDS_MAX must be at most %d, the kernel's pid limit (got %d)", 1<<22, cfg.IsolateJailPidsMax)
			}
		}
		switch cfg.IsolateSeccompMode {
		case "enforce", "audit", "off":
		default:
			return Config{}, fmt.Errorf("SB_ISOLATE_SECCOMP_MODE must be enforce, audit, or off (got %q)", cfg.IsolateSeccompMode)
		}
		if cfg.IsolatePoolEnabled && cfg.IsolatePoolDepthDefault <= 0 {
			return Config{}, errors.New("SB_ISOLATE_POOL_DEPTH_DEFAULT must be > 0 when SB_ISOLATE_POOL_ENABLED=true")
		}
	}

	// SB_INGRESS_PROXY_ROUTING is on by default, but it routes names under a
	// Caddy domain and nothing else. On a node without one (local mode, IP
	// mode, Caddy off) it is not applicable, so it is cleared here instead of
	// refused at boot: refusing logged an ERROR, and on a cluster ingress ran
	// 60 s of resolver probes, on every such node for a mode it can never
	// use. Clearing it in one place keeps every reader consistent: the
	// ingress placement feed, the node control-port guard, the redirect-port
	// check below. A node whose previous boot engaged still rolls back,
	// because the daemon keys that off its marker file, not this flag. Before
	// the redirect-port check, so an IP-mode node with a custom L4 range does
	// not start failing boot over a listener it will never open.
	if cfg.IngressProxyRouting && !cfg.IngressProxyRoutingApplies() {
		cfg.IngressProxyRouting = false
	}
	// L4 port pool sanity. Out-of-range or inverted bounds would silently
	// brick raw-TCP exposure later; surface it at boot instead.
	if cfg.IngressProxyRouting && (cfg.HostPortRedirectPort <= 0 || cfg.HostPortRedirectPort > 65535 ||
		(cfg.HostPortRedirectPort >= cfg.L4PortRangeStart && cfg.HostPortRedirectPort <= cfg.L4PortRangeEnd)) {
		return Config{}, fmt.Errorf("invalid SB_HOSTPORT_REDIRECT_PORT %d: require 1-65535 outside SB_L4_PORT_RANGE_START/END (%d-%d)",
			cfg.HostPortRedirectPort, cfg.L4PortRangeStart, cfg.L4PortRangeEnd)
	}
	if cfg.IngressDial != IngressDialAuto && cfg.IngressDial != IngressDialL4Route {
		return Config{}, fmt.Errorf("invalid SB_INGRESS_DIAL %q: require %q or %q", cfg.IngressDial, IngressDialAuto, IngressDialL4Route)
	}
	if cfg.HostPortForwardingOff && cfg.OwnsSandboxes() {
		return Config{}, errors.New("invalid SB_HOSTPORT_FORWARDING=false on a node that runs sandboxes: it forwards their raw-TCP host ports in the kernel; turn it off only on a cluster node without the worker role, such as a Kubernetes gateway")
	}
	if cfg.RouteDNSLinkAddr != "" {
		host, port, err := net.SplitHostPort(cfg.RouteDNSLinkAddr)
		if ip := net.ParseIP(host); err != nil || ip == nil || ip.IsUnspecified() || port == "" || port == "0" {
			// An address, not a wildcard: the responder answers a non-loopback
			// client only when it is the listener's own address.
			return Config{}, fmt.Errorf("invalid SB_ROUTE_DNS_LINK_ADDR %q: require ip:port with a specific IP", cfg.RouteDNSLinkAddr)
		}
	}
	if cfg.SandboxPidsLimit < 0 {
		return Config{}, fmt.Errorf("invalid SB_SANDBOX_PIDS_LIMIT %d: require 0 (unlimited) or more", cfg.SandboxPidsLimit)
	}
	nodePorts, perr := ParseSandboxNodePorts(os.Getenv("SB_SANDBOX_NODE_PORTS_ALLOW"))
	if perr != nil {
		return Config{}, perr
	}
	cfg.SandboxNodePortsAllow = nodePorts
	if err := validEgressGatewayPorts(cfg); err != nil {
		return Config{}, err
	}
	if err := validateSandboxNodePorts(cfg); err != nil {
		return Config{}, err
	}
	if err := loadEgressRanges(&cfg); err != nil {
		return Config{}, err
	}
	if cfg.L4PortRangeStart < 1024 || cfg.L4PortRangeEnd > 65535 || cfg.L4PortRangeStart >= cfg.L4PortRangeEnd {
		return Config{}, fmt.Errorf("invalid SB_L4_PORT_RANGE_START/END (%d-%d): require 1024 <= start < end <= 65535",
			cfg.L4PortRangeStart, cfg.L4PortRangeEnd)
	}

	// If TLS-SNI multiplexing is enabled, the fallback HTTPS address must be
	// set — otherwise non-sandbox SNI (the API itself, the catch-all 404)
	// would land nowhere. An operator who explicitly sets
	// SB_L4_TLS_FALLBACK="" while also setting SB_L4_TLS_LISTEN is
	// misconfigured; surface it at boot.
	if cfg.L4TLSListen != "" && cfg.L4TLSFallback == "" {
		return Config{}, errors.New("SB_L4_TLS_FALLBACK must be set when SB_L4_TLS_LISTEN is set (caddy-l4 needs a target for non-sandbox SNI)")
	}

	// NodeRole defaults to "mixed" and must be one of the known values when
	// set. The role only changes daemon behavior in cluster mode; in
	// single-node mode it stays at "mixed" implicitly (and an explicit
	// non-default value would be a misconfiguration, not a silent override).
	// Hybrid combinations like "worker,ingress" are allowed; parseNodeRoles
	// validates each token and rejects illegal combos.
	parsedRoles, err := parseNodeRoles(cfg.NodeRole)
	if err != nil {
		return Config{}, err
	}
	if len(parsedRoles) == 0 {
		cfg.NodeRole = NodeRoleMixed
	} else {
		cfg.NodeRole = canonicalNodeRole(parsedRoles)
	}
	if cfg.NodeRole != NodeRoleMixed && !cfg.EnableCluster {
		return Config{}, fmt.Errorf("SB_NODE_ROLE=%q requires SB_ENABLE_CLUSTER=true (single-node mode is implicitly %q)", cfg.NodeRole, NodeRoleMixed)
	}
	cfg.ClusterJoinListenAddr = resolveJoinListenAddr(cfg.ClusterJoinListenAddr, cfg.EnableCluster && cfg.IsServer())
	if proxies, perr := parseJoinTrustedProxies(os.Getenv("SB_CLUSTER_JOIN_TRUSTED_PROXIES")); perr != nil {
		return Config{}, perr
	} else if cfg.ClusterJoinListenAddr != "" {
		// Only a node with a join listener reads them; elsewhere they
		// would be a setting that does nothing.
		cfg.ClusterJoinTrustedProxies = proxies
	}
	if cfg.ClusterJoinProxyHeader, err = parseJoinProxyHeader(os.Getenv("SB_CLUSTER_JOIN_PROXY_HEADER")); err != nil {
		return Config{}, err
	}

	// Cluster-mode invariants. Single-node mode (EnableCluster=false) skips
	// all of this — defaults are non-load-bearing in that case.
	if cfg.EnableCluster {
		if cfg.RaftDataDir == "" {
			cfg.RaftDataDir = filepath.Join(filepath.Dir(cfg.DBPath), "raft")
		}
		if cfg.RaftWALDir != "" && !filepath.IsAbs(cfg.RaftWALDir) {
			return Config{}, fmt.Errorf("SB_RAFT_WAL_DIR=%q must be an absolute path", cfg.RaftWALDir)
		}
		if cfg.RaftAdvertiseAddr == "" {
			cfg.RaftAdvertiseAddr = cfg.RaftBindAddr
		}
		if cfg.GossipAdvertiseAddr == "" {
			cfg.GossipAdvertiseAddr = cfg.GossipBindAddr
		}
		if cfg.SelfAPIAdvertiseURL == "" {
			host, _ := os.Hostname()
			if host == "" {
				host = "127.0.0.1"
			}
			cfg.SelfAPIAdvertiseURL = fmt.Sprintf("http://%s:%d", host, cfg.APIPort)
		}
		if cfg.DataPlaneAdvertiseHost == "" {
			cfg.DataPlaneAdvertiseHost = normalizeAdvertiseHost(cfg.SelfAPIAdvertiseURL)
		}
		if cfg.DataPlaneAdvertiseHost == "" {
			return Config{}, errors.New("SB_DATA_PLANE_ADVERTISE_HOST could not be derived; set it to the host/IP peers use for sandbox ingress")
		}
		if cfg.ClusterMaxAutoVoters < 0 {
			return Config{}, errors.New("SB_CLUSTER_MAX_AUTO_VOTERS must be >= 0")
		}
		if cfg.ClusterCreateMaxPendingPerWorker < 0 {
			return Config{}, errors.New("SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER must be >= 0")
		}
		if cfg.ClusterOrphanRetryRate < 1 {
			return Config{}, errors.New("SB_CLUSTER_ORPHAN_RETRY_RATE must be >= 1")
		}
		if cfg.ClusterReserveApplyLimit < 0 {
			return Config{}, errors.New("SB_CLUSTER_RESERVE_APPLY_LIMIT must be >= 0")
		}
		// A remote data plane's first node has no peer yet: it gossips with
		// no one until a second node joins, and reaches the orchestrator
		// over the link, not gossip. It may not bootstrap either (Raft is
		// the orchestrator's), so without this it could never start
		// (BYOC M1 review P2-W2). Only a gateway can be that first node: a
		// worker finds the gateways it dials through gossip alone, so with
		// no peer it would start and never reach the cell.
		if !cfg.ClusterBootstrap && len(cfg.BootstrapPeers) == 0 && !(orchestratorRemoteEnv() && cfg.IsIngress()) {
			return Config{}, errors.New("SB_BOOTSTRAP_PEERS is required when SB_ENABLE_CLUSTER=true and SB_CLUSTER_BOOTSTRAP=false (only a remote gateway, SB_CLUSTER_ORCHESTRATOR=remote with the ingress role, may start with none)")
		}
		// Worker and ingress nodes never seed a fresh Raft cluster — only
		// roles that include "server" (or the "mixed" shorthand) do. Catching
		// this at boot avoids a confusing half-bootstrapped cluster where a
		// non-voter tried to be the first voter. Hybrid combos like
		// "server,worker" pass; "worker,ingress" is rejected here.
		if cfg.ClusterBootstrap && !cfg.IsServer() {
			return Config{}, fmt.Errorf("SB_CLUSTER_BOOTSTRAP=true is incompatible with SB_NODE_ROLE=%q (only roles containing %q, or the %q shorthand, may bootstrap a cluster)", cfg.NodeRole, NodeRoleServer, NodeRoleMixed)
		}
		// Gossip auth gates voter auto-promotion. Without it, any reachable peer
		// can join the raft configuration. Refusing at boot is the safest default
		// — operators who genuinely want plaintext gossip on a fully isolated
		// network can set SB_CLUSTER_INSECURE_GOSSIP=true. The escape hatch is
		// loud (separate variable, must be deliberate) rather than silently
		// permissive.
		if cfg.ClusterGossipSecretKey == "" && !cfg.ClusterInsecureGossip {
			return Config{}, errors.New("SB_GOSSIP_SECRET_KEY is required when SB_ENABLE_CLUSTER=true (set SB_CLUSTER_INSECURE_GOSSIP=true to opt out — only safe on a fully isolated network)")
		}
		// Sealed registry/mount credentials use this node-local AES key. A
		// shared key is necessary but not sufficient for HA failover: the
		// sealed row must also be fanned out to recipient peers (or a KMS
		// provider used). Refuse boot without a shared key unless the
		// operator opts out.
		if !cfg.ClusterInsecureCredentials && !keyTool {
			if err := checkClusterCredentialKey(cfg); err != nil {
				return Config{}, err
			}
		}
		if cfg.ClusterTLSDir == "" {
			return Config{}, errors.New("SB_CLUSTER_TLS_DIR is required when SB_ENABLE_CLUSTER=true")
		}
		if cfg.ClusterNodeCertTTL < minClusterNodeCertTTL || cfg.ClusterNodeCertTTL > maxClusterNodeCertTTL {
			return Config{}, fmt.Errorf("SB_CLUSTER_NODE_CERT_TTL must be between %s and %s (got %s)", minClusterNodeCertTTL, maxClusterNodeCertTTL, cfg.ClusterNodeCertTTL)
		}
		if cfg.SecretRecipientBackupCount < 1 {
			return Config{}, errors.New("SB_SECRET_RECIPIENT_BACKUP_COUNT must be >= 1 when SB_ENABLE_CLUSTER=true")
		}
		if cfg.SecretFanoutMinACKWait <= 0 {
			return Config{}, errors.New("SB_SECRET_FANOUT_MIN_ACK_WAIT must be > 0 when SB_ENABLE_CLUSTER=true")
		}
	}

	switch cfg.SecretProvider {
	case "", "local":
		cfg.SecretProvider = "local"
	case "awskms":
		if cfg.SecretAWSkmsKeyID == "" {
			return Config{}, errors.New("SB_SECRET_AWS_KMS_KEY_ID is required when SB_SECRET_PROVIDER=awskms")
		}
	case "vault":
		// NewVault below checks the settings.
	case "pkcs11":
		// checkPKCS11Settings below checks the settings.
	default:
		return Config{}, fmt.Errorf("SB_SECRET_PROVIDER must be local, awskms, vault, or pkcs11 (got %q)", cfg.SecretProvider)
	}
	if len(cfg.SecretAWSkmsDecryptKeyIDs) > 0 {
		if cfg.SecretAWSkmsKeyID == "" {
			return Config{}, errors.New("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS needs SB_SECRET_AWS_KMS_KEY_ID: a node with no AWS KMS key opens no AWS KMS rows")
		}
		for _, id := range cfg.SecretAWSkmsDecryptKeyIDs {
			// A decrypt-only key is one fixed key: an alias could point at
			// another one later, and the sweep names keys by key id.
			if _, ok := secrets.AWSKeyVersion(id); !ok {
				return Config{}, fmt.Errorf("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS: %q is not a key id or key ARN; name the key itself, not an alias", id)
			}
		}
	}
	if vault := cfg.SecretVaultOptions(); cfg.SecretProvider == "vault" || vault.Configured() {
		// The daemon's own validator: address scheme, key and mount names,
		// CA bundle. It makes no call to Vault.
		if _, err := secrets.NewVault(vault); err != nil {
			return Config{}, err
		}
	}
	if cfg.SecretProvider == "pkcs11" || cfg.PKCS11Configured() {
		if err := checkPKCS11Settings(cfg); err != nil {
			return Config{}, err
		}
	}
	if cfg.SecretProviderMaxInFlight < 1 || cfg.SecretProviderMaxInFlight > 256 {
		return Config{}, fmt.Errorf("SB_SECRET_PROVIDER_MAX_INFLIGHT must be between 1 and 256 (got %d)", cfg.SecretProviderMaxInFlight)
	}
	if cfg.SecretProviderRecheckInterval < 10*time.Second {
		return Config{}, fmt.Errorf("SB_SECRET_PROVIDER_RECHECK_INTERVAL must be at least 10s (got %s)", cfg.SecretProviderRecheckInterval)
	}
	if cfg.SecretProviderRevokeAfter < 1 {
		return Config{}, fmt.Errorf("SB_SECRET_PROVIDER_REVOKE_AFTER must be at least 1 (got %d)", cfg.SecretProviderRevokeAfter)
	}
	switch cfg.CredentialKeyCustody {
	case "", "file":
		cfg.CredentialKeyCustody = "file"
	case "wrapped":
		// The server key is wrapped by the same key store that wraps row DEKs:
		// one key store, one set of permissions, one log.
		if cfg.SecretProvider == "local" {
			return Config{}, errors.New("SB_CREDENTIAL_KEY_CUSTODY=wrapped needs an external SB_SECRET_PROVIDER (awskms, vault or pkcs11) to wrap the server key")
		}
	default:
		return Config{}, fmt.Errorf("SB_CREDENTIAL_KEY_CUSTODY must be file or wrapped (got %q)", cfg.CredentialKeyCustody)
	}
	// A key that does not parse stops the server: started, it would write
	// backups that recipient cannot open, or plain ones.
	backupRecipients, err := backupcrypt.ParseRecipients(getEnv("SB_BACKUP_RECIPIENTS", ""))
	if err != nil {
		return Config{}, fmt.Errorf("SB_BACKUP_RECIPIENTS: %w", err)
	}
	cfg.BackupRecipients = backupRecipients
	cfg.BackupRecipientsFile = strings.TrimSpace(getEnv("SB_BACKUP_RECIPIENTS_FILE", ""))
	switch {
	case cfg.BackupRecipientsFile != "" && len(backupRecipients) > 0:
		// Two sources would leave which keys a backup is for to the
		// order they are read in.
		return Config{}, errors.New("SB_BACKUP_RECIPIENTS and SB_BACKUP_RECIPIENTS_FILE are both set: set one (the env on a machine, the file on Kubernetes)")
	case cfg.BackupRecipientsFile != "" && !filepath.IsAbs(cfg.BackupRecipientsFile):
		return Config{}, fmt.Errorf("SB_BACKUP_RECIPIENTS_FILE must be an absolute path (got %q)", cfg.BackupRecipientsFile)
	}
	if cfg.SecretAuditRetentionDays < 0 {
		return Config{}, errors.New("SB_SECRET_AUDIT_RETENTION_DAYS must be >= 0")
	}
	if cfg.SecretAuditBootVerify != "full" && cfg.SecretAuditBootVerify != "checkpoint" {
		return Config{}, fmt.Errorf("SB_SECRET_AUDIT_BOOT_VERIFY must be full or checkpoint (got %q)", cfg.SecretAuditBootVerify)
	}
	if cfg.SecretTombRetentionDays < 0 {
		return Config{}, errors.New("SB_SECRET_TOMB_RETENTION_DAYS must be >= 0")
	}
	if cfg.SecretOutboxStandaloneGrace < 0 {
		return Config{}, errors.New("SB_SECRET_OUTBOX_STANDALONE_GRACE must be >= 0")
	}
	if cfg.AuditRateLimitIdentity <= 0 {
		return Config{}, errors.New("SB_AUDIT_RATE_LIMIT_IDENTITY must be > 0")
	}
	if cfg.MCPRateLimit < 0 {
		return Config{}, errors.New("SB_MCP_RATE_LIMIT must be >= 0 (0 disables the limit)")
	}
	if cfg.AuditRateLimitOperator <= 0 {
		return Config{}, errors.New("SB_AUDIT_RATE_LIMIT_OPERATOR must be > 0")
	}
	if cfg.AuditRateLimitNode <= 0 {
		return Config{}, errors.New("SB_AUDIT_RATE_LIMIT_NODE must be > 0")
	}
	// Aliases: the connector-era names win, the pre-connector names still work.
	if v := strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_URL")); v != "" {
		cfg.SecretAuditExportURL = v
	}
	if v := strings.TrimSpace(os.Getenv("SB_AUDIT_EXPORT_WEBHOOK_BEARER_TOKEN")); v != "" {
		cfg.SecretAuditExportBearerToken = v
	}
	cfg.AuditExportBackend = cfg.ResolvedAuditExportBackend()
	if err := cfg.AuditExportConfig().Validate(); err != nil {
		return Config{}, err
	}
	if cfg.AuditEgressSandboxRate < 0 {
		return Config{}, errors.New("SB_AUDIT_EGRESS_SANDBOX_RATE must be >= 0 (0 disables the per-sandbox egress evidence budget)")
	}
	if cfg.AuditEgressSandboxBurst < 1 {
		return Config{}, errors.New("SB_AUDIT_EGRESS_SANDBOX_BURST must be >= 1")
	}
	// A value that does not parse refuses the boot, as a value too small
	// does: keeping the default for "512MB" would hide that the operator's
	// cap is not the one in force.
	if raw := strings.TrimSpace(os.Getenv("SB_AUDIT_WASM_SPILL_MAX_BYTES")); raw != "" {
		if _, err := strconv.ParseInt(raw, 10, 64); err != nil {
			return Config{}, fmt.Errorf("SB_AUDIT_WASM_SPILL_MAX_BYTES must be a whole number of bytes, got %q", raw)
		}
	}
	if cfg.AuditWasmSpillMaxBytes < auditlog.WorkerSpillMaxBytes {
		return Config{}, fmt.Errorf("SB_AUDIT_WASM_SPILL_MAX_BYTES must be at least %d, one WASM worker's own spill cap: got %d", auditlog.WorkerSpillMaxBytes, cfg.AuditWasmSpillMaxBytes)
	}
	if cfg.AuditQueueMax < 0 {
		return Config{}, errors.New("SB_AUDIT_QUEUE_MAX must be >= 0")
	}
	switch cfg.AuditOverflowPolicy {
	case "", "gap", "spill":
	default:
		return Config{}, errors.New("SB_AUDIT_OVERFLOW_POLICY must be gap or spill")
	}
	if cfg.AuditDeletedGrace < 0 {
		return Config{}, errors.New("SB_AUDIT_DELETED_GRACE must be >= 0")
	}
	if cfg.AuditDeletedGrace > 24*time.Hour {
		return Config{}, errors.New("SB_AUDIT_DELETED_GRACE must be <= 24h: the Raft routing stub is a grace window, not audit history — use the export backend for longer retention")
	}
	if cfg.AuditDeletedIndexMax < 0 {
		return Config{}, errors.New("SB_AUDIT_DELETED_INDEX_MAX must be >= 0")
	}
	if cfg.AuditDeletedAwaitMax < 0 || cfg.AuditDeletedAwaitMax > MaxAuditDeletedAwaitMax {
		return Config{}, fmt.Errorf("SB_AUDIT_DELETED_AWAIT_MAX must be between 0 and %d", MaxAuditDeletedAwaitMax)
	}
	if raw := strings.TrimSpace(os.Getenv("SB_TOKEN_MAX_TTL")); raw != "" {
		// Parsed strictly (and with days, "90d"): a cap that silently fell
		// back to the default would mint year-long tokens.
		ttl, err := identitywire.ParseTokenTTL(raw)
		if err != nil {
			return Config{}, fmt.Errorf("SB_TOKEN_MAX_TTL: %w", err)
		}
		cfg.TokenMaxTTL = ttl
	}
	if raw := strings.TrimSpace(os.Getenv("SB_SANDBOX_TOKEN_MAX_TTL")); raw != "" {
		ttl, err := identitywire.ParseTokenTTL(raw)
		if err != nil {
			return Config{}, fmt.Errorf("SB_SANDBOX_TOKEN_MAX_TTL: %w", err)
		}
		cfg.SandboxTokenMaxTTL = ttl
	}
	if err := cfg.loadAuditAPIConfig(); err != nil {
		return Config{}, err
	}
	// The link's listeners first: the admin token listener's port check
	// (loadPATScopeConfig) must see them.
	if err := cfg.loadLinkConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadBrakeConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadFleetTicketConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadCellLimits(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadEdgeStateConfig(); err != nil {
		return Config{}, err
	}
	// After the link settings, which decide the ring (key_rings.go). Not
	// for `sandboxd key`, which is how a node's key is put right.
	if !keyTool {
		if err := checkControlRing(cfg); err != nil {
			return Config{}, err
		}
	}
	if err := checkManagedRing(cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.loadPATScopeConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadNodeSelfCallsConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadRemoteUpgradeConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadNodeLabelsConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadLivenessConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadAPIAdmissionConfig(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadCellID(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadCellRouting(); err != nil {
		return Config{}, err
	}
	// Not for `sandboxd key`: it never opens a cluster connection, and
	// init runs it where the pins file may not be (a pod's setup
	// container), so a node's key can be put right even with a bad file.
	if !keyTool {
		if err := cfg.loadCAPinsConfig(); err != nil {
			return Config{}, err
		}
		if err := cfg.checkRemoteRolePins(); err != nil {
			return Config{}, err
		}
		if err := cfg.checkEdgeStatePins(); err != nil {
			return Config{}, err
		}
	}
	if err := cfg.loadAgentSandboxAPINamespaces(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadReadyLeaderGrace(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadDockerEnabled(); err != nil {
		return Config{}, err
	}
	if err := cfg.loadKubepod(); err != nil {
		return Config{}, err
	}
	if err := validateSandboxTokens(&cfg); err != nil {
		return Config{}, err
	}
	if err := validateIdentity(&cfg); err != nil {
		return Config{}, err
	}
	if err := validateIdentityFile(cfg); err != nil {
		return Config{}, err
	}
	if err := validateIdentityIssuer(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.loadIdentityKeyLead(); err != nil {
		return Config{}, err
	}
	if err := loadConfidential(&cfg); err != nil {
		return Config{}, err
	}
	if cfg.EnterpriseMode {
		// Enterprise tamper-evidence requires both reconstructable event export
		// and an independently retained chain-head witness. Force the daemon's
		// provider validation even if an operator explicitly set the flag false;
		// a no-op/open-source control plane then fails closed during startup.
		cfg.SecretAuditExternalWitness = true
		if len([]byte(cfg.PATToken)) < minEnterpriseCredentialBytes {
			return Config{}, fmt.Errorf("SB_PAT_TOKEN must contain at least %d bytes when SB_ENTERPRISE_MODE=true", minEnterpriseCredentialBytes)
		}
		if token := strings.TrimSpace(cfg.AuditIngestToken); token != "" && len([]byte(token)) < minEnterpriseCredentialBytes {
			return Config{}, fmt.Errorf("SB_AUDIT_INGEST_TOKEN must contain at least %d bytes when SB_ENTERPRISE_MODE=true", minEnterpriseCredentialBytes)
		}
		if token := cfg.AuditIngestTokenPrevious; token != "" && len([]byte(token)) < minEnterpriseCredentialBytes {
			return Config{}, fmt.Errorf("SB_AUDIT_INGEST_TOKEN_PREVIOUS must contain at least %d bytes when SB_ENTERPRISE_MODE=true", minEnterpriseCredentialBytes)
		}
		if cfg.SecretAuditExportURL != "" && len([]byte(strings.TrimSpace(cfg.SecretAuditExportBearerToken))) < minEnterpriseCredentialBytes {
			return Config{}, fmt.Errorf("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN must contain at least %d bytes when SB_ENTERPRISE_MODE=true", minEnterpriseCredentialBytes)
		}
		if cfg.ContainerPrivileged {
			return Config{}, errors.New("SB_CONTAINER_PRIVILEGED must be false when SB_ENTERPRISE_MODE=true")
		}
		if cfg.ResourceLimitsOff {
			return Config{}, errors.New("SB_RESOURCE_LIMITS_DISABLED must be false when SB_ENTERPRISE_MODE=true")
		}
		if cfg.SandboxPidsLimit == 0 {
			return Config{}, errors.New("SB_SANDBOX_PIDS_LIMIT must be above 0 when SB_ENTERPRISE_MODE=true")
		}
		if cfg.SandboxInterconnect {
			return Config{}, errors.New("SB_SANDBOX_INTERCONNECT must be false when SB_ENTERPRISE_MODE=true")
		}
		if cfg.AllowUnenforcedNetworkPolicy {
			return Config{}, errors.New("SB_ALLOW_UNENFORCED_NETWORK_POLICY must be false when SB_ENTERPRISE_MODE=true (it accepts network policy the node does not enforce)")
		}
		if !cfg.SecretAuditStrictBoot {
			return Config{}, errors.New("SB_SECRET_AUDIT_STRICT_BOOT must be true when SB_ENTERPRISE_MODE=true")
		}
		// A key store this node cannot reach must stop the boot, whichever
		// one it is (plans/customer-key-custody.md §7).
		if secrets.IsExternalProvider(cfg.SecretProvider) && !cfg.SecretProviderStrictBoot {
			return Config{}, fmt.Errorf("SB_SECRET_PROVIDER_STRICT_BOOT must be true for %s when SB_ENTERPRISE_MODE=true", secrets.NormalizeProviderName(cfg.SecretProvider))
		}
		// With a customer key store the server key must be wrapped by it: a
		// plaintext key file would make the custody claim false (F2, Phase
		// 7; the release before warned). `sandboxd key` still loads, since
		// `sandboxd key wrap` is how a node gets there.
		if secrets.IsExternalProvider(cfg.SecretProvider) && cfg.CredentialKeyCustody != secrets.CustodyWrapped && !keyTool {
			return Config{}, fmt.Errorf("SB_CREDENTIAL_KEY_CUSTODY must be wrapped for %s when SB_ENTERPRISE_MODE=true: run `sandboxd key wrap`, set SB_CREDENTIAL_KEY_CUSTODY=wrapped and delete the plaintext key (plans/customer-key-custody.md §7)", secrets.NormalizeProviderName(cfg.SecretProvider))
		}
		if cfg.SecretAuditRetentionDays == 0 || cfg.SecretTombRetentionDays == 0 {
			return Config{}, errors.New("secret audit and tomb retention must be non-zero when SB_ENTERPRISE_MODE=true")
		}
		if cfg.AuditEgressSandboxRate <= 0 {
			return Config{}, errors.New("SB_AUDIT_EGRESS_SANDBOX_RATE must be > 0 when SB_ENTERPRISE_MODE=true (one tenant must not be able to grow the shared evidence file without bound)")
		}
		// Isolate's cross-tenant boundary is one workerd process per tenant
		// group; enterprise mode may run it only with that process fully
		// jailed (chroot + cgroup + privilege drop + enforcing seccomp). The
		// jail-off and audit/off filter modes exist for bring-up and
		// diagnosis, not for the hardened posture.
		// A WASM worker runs tenant modules; one that keeps root makes an
		// engine escape a host takeover.
		if cfg.EnableWasm && !cfg.WasmWorkerDropPrivs {
			return Config{}, errors.New("SB_WASM_WORKER_DROP_PRIVS must be true when SB_ENTERPRISE_MODE=true and SB_ENABLE_WASM=true (an escape from the WASM engine must not be root)")
		}
		if cfg.EnableIsolate && !cfg.IsolateUseJail {
			return Config{}, errors.New("SB_ISOLATE_USE_JAIL must be true when SB_ENTERPRISE_MODE=true and SB_ENABLE_ISOLATE=true (the workerd jail is the cross-tenant boundary)")
		}
		if cfg.EnableIsolate && cfg.IsolateSeccompMode != "enforce" {
			return Config{}, fmt.Errorf("SB_ISOLATE_SECCOMP_MODE must be enforce when SB_ENTERPRISE_MODE=true and SB_ENABLE_ISOLATE=true (got %q)", cfg.IsolateSeccompMode)
		}
		// An unbounded pids.max leaves clone/clone3 (allowed, pthread_create
		// needs them) able to exhaust the host PID space from inside one
		// tenant group — a cross-tenant denial of service through a boundary
		// the jail otherwise holds.
		if cfg.EnableIsolate && cfg.IsolateUseJail && cfg.IsolateJailPidsMax <= 0 {
			return Config{}, errors.New("SB_ISOLATE_JAIL_PIDS_MAX must be > 0 when SB_ENTERPRISE_MODE=true and SB_ENABLE_ISOLATE=true (an unbounded tenant cgroup can exhaust the host PID space)")
		}
		if cfg.EnableCluster {
			if cfg.ClusterInsecureGossip || cfg.ClusterInsecureCredentials || cfg.ClusterInsecureSharedRing || cfg.ClusterInsecureNoRolePins {
				return Config{}, errors.New("cluster insecure escape hatches are forbidden when SB_ENTERPRISE_MODE=true")
			}
			caKeyPath := filepath.Join(cfg.ClusterTLSDir, "ca.key")
			if _, err := os.Stat(caKeyPath); err == nil {
				return Config{}, fmt.Errorf("enterprise cluster refuses CA signing key in daemon TLS directory: move %s to an offline signer or HSM before startup", caKeyPath)
			} else if !os.IsNotExist(err) {
				return Config{}, fmt.Errorf("inspect enterprise cluster CA signing key path %s: %w", caKeyPath, err)
			}
			if cfg.SecretRecipientBackupCount < 2 {
				return Config{}, errors.New("secret recipient fan-out with at least two backups is required when SB_ENTERPRISE_MODE=true")
			}
		}
	}

	if cfg.EnableServerless {
		if strings.TrimSpace(cfg.InternalIngressAddr) == "" {
			return Config{}, errors.New("SB_INTERNAL_INGRESS_ADDR must be set when SB_ENABLE_SERVERLESS=true")
		}
		if err := requireLoopbackAddr("SB_INTERNAL_INGRESS_ADDR", cfg.InternalIngressAddr); err != nil {
			return Config{}, err
		}
		if strings.TrimSpace(cfg.InternalL4WakeAddr) == "" {
			return Config{}, errors.New("SB_INTERNAL_L4_WAKE_ADDR must be set when SB_ENABLE_SERVERLESS=true")
		}
		if err := requireLoopbackAddr("SB_INTERNAL_L4_WAKE_ADDR", cfg.InternalL4WakeAddr); err != nil {
			return Config{}, err
		}
		if strings.TrimSpace(cfg.InternalL4WakeDir) == "" {
			return Config{}, errors.New("SB_INTERNAL_L4_WAKE_DIR must be set when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.L4WakeMaxPendingPerSandbox <= 0 {
			return Config{}, errors.New("SB_L4_WAKE_MAX_PENDING_PER_SANDBOX must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.L4WakeMaxPendingGlobal <= 0 {
			return Config{}, errors.New("SB_L4_WAKE_MAX_PENDING_GLOBAL must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.L4WakeMaxActivePerSandbox <= 0 {
			return Config{}, errors.New("SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.L4WakeMaxActiveGlobal <= 0 {
			return Config{}, errors.New("SB_L4_WAKE_MAX_ACTIVE_GLOBAL must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.HTTPWakeMaxBuffer <= 0 {
			return Config{}, errors.New("SB_HTTP_WAKE_MAX_BUFFER must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.HTTPWakeMaxPendingPerSandbox <= 0 {
			return Config{}, errors.New("SB_HTTP_WAKE_MAX_PENDING_PER_SANDBOX must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.HTTPWakeMaxPendingGlobal <= 0 {
			return Config{}, errors.New("SB_HTTP_WAKE_MAX_PENDING_GLOBAL must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.HTTPWakeMaxBufferBytesGlobal <= 0 {
			return Config{}, errors.New("SB_HTTP_WAKE_MAX_BUFFER_GLOBAL must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.WakeStartConcurrency <= 0 {
			return Config{}, errors.New("SB_WAKE_START_CONCURRENCY must be > 0 when SB_ENABLE_SERVERLESS=true")
		}
		if cfg.HTTPWakeDirectBypassEnabled || cfg.L4WakeDirectBypassEnabled {
			if cfg.NetstatsPollInterval <= 0 {
				return Config{}, errors.New("SB_NETSTATS_POLL_INTERVAL must be > 0 when direct-route bypass is enabled")
			}
			if cfg.ReconcileInterval <= 0 {
				return Config{}, errors.New("SB_RECONCILE_INTERVAL must be > 0 when direct-route bypass is enabled")
			}
		}
	}

	if err := validateTLSIssuer(cfg); err != nil {
		return Config{}, err
	}
	if _, err := CaddyAdminSocket(cfg.CaddyAdminURL); err != nil {
		return Config{}, err
	}

	if cfg.EnableCustomDomains {
		// Custom-domain ingress relies on a wildcard cert under Domain and a
		// distinguishable apex to reject base-domain collisions. Without
		// Domain set, NormalizeCustomDomain can't enforce the "not under base"
		// rule and Caddy can't pick between wildcard vs on-demand TLS.
		if strings.TrimSpace(cfg.Domain) == "" {
			return Config{}, errors.New("SB_DOMAIN must be set when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		if cfg.CustomDomainsMaxPerSandbox <= 0 {
			return Config{}, errors.New("SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX must be > 0 when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		if cfg.TLSOnDemandBurst <= 0 {
			return Config{}, errors.New("SB_TLS_ON_DEMAND_BURST must be > 0 when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		if cfg.TLSOnDemandInterval <= 0 {
			return Config{}, errors.New("SB_TLS_ON_DEMAND_INTERVAL must be > 0 when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		// Budget bounds: a zero/negative fraction would mean "always refuse"
		// or "never refuse", neither of which is a useful operating mode. A
		// fraction >= 1 disables the safety margin against renewals already
		// in flight and risks hitting LE's hard limit. Capacity and window
		// must be positive or the bucket math divides by zero.
		if cfg.ACMEDaemonBudgetFraction <= 0 || cfg.ACMEDaemonBudgetFraction >= 1 {
			return Config{}, errors.New("SB_ACME_DAEMON_BUDGET_FRACTION must be in (0, 1) when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		if cfg.ACMEDaemonBudgetCapacity <= 0 {
			return Config{}, errors.New("SB_ACME_DAEMON_BUDGET_CAPACITY must be > 0 when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
		if cfg.ACMEDaemonBudgetWindow <= 0 {
			return Config{}, errors.New("SB_ACME_DAEMON_BUDGET_WINDOW must be > 0 when SB_ENABLE_CUSTOM_DOMAINS=true")
		}
	}

	return cfg, nil
}

func splitAndTrim(s, sep string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, sep)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// Bounds on SB_CLUSTER_NODE_CERT_TTL. The upper bound is the 90 days
// cluster-sign-node.sh always used.
const (
	minClusterNodeCertTTL = 5 * time.Minute
	maxClusterNodeCertTTL = 90 * 24 * time.Hour
)

// defaultClusterJoinListenAddr is the join port on server nodes (eng D3).
const defaultClusterJoinListenAddr = "0.0.0.0:7003"

// resolveJoinListenAddr applies SB_CLUSTER_JOIN_LISTEN_ADDR: unset means
// the default on a cluster server and off elsewhere; "off" (or false,
// disabled, none) means off. Only server roles ever listen: joins are
// signed by a CA key that workers never hold, so a worker never sees join
// traffic and there is no relay.
func resolveJoinListenAddr(raw string, clusterServer bool) string {
	if !clusterServer {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return defaultClusterJoinListenAddr
	case "off", "false", "disabled", "none", strings.ToLower(envClearSentinel):
		return ""
	}
	return strings.TrimSpace(raw)
}

// AOCRRegistryHost is the AOCR registry host the cluster's own artifacts
// live on: snapshots, template artifacts and auto-imported images. It is
// SB_MIRROR_PUSH_HOST, else SB_IMAGE_DISTRIBUTION_AOCR_HOST (default
// aocr.aerol.ai), the hosts the cluster pull credential is presented for.
// One rule, so a pushed and an imported ref name the same registry.
func (c Config) AOCRRegistryHost() string {
	if host := strings.TrimSpace(c.MirrorPushHost); host != "" {
		return host
	}
	return strings.TrimSpace(c.ImageDistributionAOCRHost)
}

// autoImportSuffixPattern is AOCR's SUFFIX_PATTERN (hooks ImportAPI.ts).
// AOCR answers 400 to an import with any other target_tag_suffix, so a
// suffix it refuses would fail every import, every sweep.
var autoImportSuffixPattern = regexp.MustCompile(`^--[a-z0-9]+(?:-[a-z0-9]+)*$`)

// ImageTagMaxLen is the longest tag a registry takes: the OCI distribution
// tag grammar allows 128 characters. An auto-imported copy's tag is the
// upstream tag plus SB_AUTO_IMPORT_RETENTION_SUFFIX.
const ImageTagMaxLen = 128

// ValidAutoImportRetentionSuffix reports whether AOCR takes suffix as an
// imported copy's tag suffix: it matches AOCR's pattern and leaves room for
// a tag of at least one character.
func ValidAutoImportRetentionSuffix(suffix string) bool {
	return len(suffix) < ImageTagMaxLen && autoImportSuffixPattern.MatchString(suffix)
}

// KeyRingPath is custody=file's server-key ring: SB_CREDENTIAL_KEY_RING_PATH,
// else the key file's path plus ".ring".
func (c Config) KeyRingPath() string {
	if c.CredentialKeyRingPath != "" {
		return c.CredentialKeyRingPath
	}
	return c.CredentialEncryptionKeyPath + ".ring"
}

// UploadSpoolDir is where multipart uploads too big for memory spill
// (internal/multipartspool): a folder of the daemon's own next to its
// database, never the host's shared temp folder. "" without a DBPath.
func (c Config) UploadSpoolDir() string {
	if strings.TrimSpace(c.DBPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.DBPath), "upload-spool")
}

func (c Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.APIHost, c.APIPort)
}

func (c Config) DomainMode() bool {
	return c.Domain != ""
}

// Roles returns the base-role set this daemon should run. NodeRoleMixed
// expands to [server, worker, ingress]; hybrid comma-separated values
// ("worker,ingress") are split into their constituent base roles. The empty
// string maps to mixed for safety (callers that reach here via the validated
// config never see an empty string, but consumers that build a Config{} by
// hand in tests get the same default Load() applies). The returned slice is
// sorted and deduped.
func (c Config) Roles() []string {
	raw := c.NodeRole
	if strings.TrimSpace(raw) == "" {
		raw = NodeRoleMixed
	}
	roles, err := parseNodeRoles(raw)
	if err != nil || len(roles) == 0 {
		// A Config that didn't go through Load() may carry an invalid string;
		// fall back to "mixed" so the predicates degrade to pre-role behavior
		// rather than silently turning every gate off.
		return []string{NodeRoleServer, NodeRoleWorker, NodeRoleIngress}
	}
	if len(roles) == 1 && roles[0] == NodeRoleMixed {
		return []string{NodeRoleServer, NodeRoleWorker, NodeRoleIngress}
	}
	return roles
}

// hasRole reports whether the expanded role set contains target. Used by the
// IsServer / IsWorker / IsIngress predicates so they share one parsing path
// and treat "mixed", single roles, and hybrid combinations identically.
func (c Config) hasRole(target string) bool {
	return slices.Contains(c.Roles(), target)
}

// IsServer reports whether this daemon should run server-only responsibilities
// (Raft voter promotion, FSM ownership). Mixed nodes and any hybrid that
// includes "server" return true; pure worker, pure ingress, and the
// worker+ingress combo return false.
func (c Config) IsServer() bool { return c.hasRole(NodeRoleServer) }

// IsWorker reports whether this daemon owns sandboxes locally (Docker,
// lifecycle sweep, image GC, reservation replay). Pure ingress/server nodes
// return false; mixed and any hybrid that includes "worker" return true.
func (c Config) IsWorker() bool { return c.hasRole(NodeRoleWorker) }

// OwnsSandboxes reports whether this daemon runs sandboxes itself: any
// single node, and a cluster node with the worker role. A cluster server or
// gateway refuses every create (createSandbox's no-placement-target gate),
// so its capacity gauge must not say it can admit one.
func (c Config) OwnsSandboxes() bool { return !c.EnableCluster || c.IsWorker() }

// cgroupV2Mount is where cgroup v2 is mounted.
const cgroupV2Mount = "/sys/fs/cgroup"

// HostProcessCgroupRoot is the directory the cgroups of the sandboxes
// sandboxd starts itself are made in: the HostProcessCgroupParent group,
// or "" for the root of the cgroup v2 mount.
func (c Config) HostProcessCgroupRoot() string {
	if c.HostProcessCgroupParent == "" {
		return ""
	}
	return filepath.Join(cgroupV2Mount, c.HostProcessCgroupParent)
}

// MountToolPolicy is the operator's settings the mount-tool allow lists
// read (models.MountToolPolicy).
func (c Config) MountToolPolicy() models.MountToolPolicy {
	return models.MountToolPolicy{NodeCredentials: c.MountsAllowNodeCredentials}
}

// RunsHostProcessSandboxes reports whether this node starts sandboxes as
// processes of its own (WASM, V8 isolates, Firecracker), which must outlive
// sandboxd.
func (c Config) RunsHostProcessSandboxes() bool {
	return c.IsWorker() && (c.EnableWasm || c.EnableIsolate || c.EnableFirecracker)
}

// IsIngress reports whether this daemon installs owner-aware Caddy routes for
// remote sandboxes. Pure server/worker nodes return false; mixed and any
// hybrid that includes "ingress" return true.
func (c Config) IsIngress() bool { return c.hasRole(NodeRoleIngress) }

// SB_INGRESS_DIAL values (Config.IngressDial).
const (
	IngressDialAuto    = "auto"
	IngressDialL4Route = "aerolvm_route"
)

// IngressDialL4RouteOnly reports SB_INGRESS_DIAL=aerolvm_route: the SNI route
// may use only Caddy's layer4 handler, never the system resolver.
func (c Config) IngressDialL4RouteOnly() bool { return c.IngressDial == IngressDialL4Route }

// IngressProxyRoutingApplies reports whether this node has what
// SB_INGRESS_PROXY_ROUTING routes: Caddy fronting sandboxes under a domain.
// The static routes match "*.<domain>" names and the responder answers
// under that domain; IP-mode path routes are still per-sandbox (TODOS.md,
// "IP mode on the ingress router").
func (c Config) IngressProxyRoutingApplies() bool { return c.EnableCaddy && c.Domain != "" }

// RunsSSHGateway reports whether this node binds the per-sandbox SSH gateway:
// SB_ENABLE_SSH_GATEWAY on a node whose role needs one. Workers run it
// because they own sandboxes locally. The ingress runs it too: the public SSH
// endpoint (SB_SSH_LISTEN_ADDR, default :2220) and the wildcard DNS both
// point at the ingress, so without a gateway there every
// `ssh sandbox.<domain>` lands on a closed port (cluster-hetero UC-43/67:
// "connection refused"). An ingress-hosted gateway bridges to the owning node
// via sshgateway.Config.RemoteAPIBaseURL exactly like the worker path. A
// server-only node owns no sandboxes and is not the public endpoint, so it
// never runs one.
//
// The daemon decides whether to start the gateway with this, and /health
// decides whether to probe it with this too. They used to disagree: health
// probed whenever the flag was on, so every server-only node of a
// role-split cluster reported "degraded" for a gateway it was never meant
// to run.
//
// Multi-ingress note: every ingress that binds the gateway must present the
// same SSH host key (SB_SSH_HOST_KEY_PATH material shared across ingress
// nodes) or clients see host-key churn as they round-robin between ingress
// IPs.
func (c Config) RunsSSHGateway() bool {
	return c.EnableSSHGateway && (c.IsWorker() || c.IsIngress())
}

// EffectivePublicHost returns the hostname or IP that should appear in
// SDK-facing sandbox URLs. In cluster mode, operators set
// SB_INGRESS_ADVERTISE_HOST to whatever fronts the ingress tier (cloud NLB,
// MetalLB VIP, wildcard DNS, etc.); single-node mode and clusters that
// haven't configured an ingress host fall back to PublicHost, matching the
// pre-cluster behavior.
func (c Config) EffectivePublicHost() string {
	if c.IngressAdvertiseHost != "" {
		return c.IngressAdvertiseHost
	}
	return c.PublicHost
}

// validateDefaultLifecycle holds the default destroy timers to the same
// bounds a sandbox's own lifecycle has (models.MaxLifecycleDuration), so a
// typo cannot stamp an out-of-range timer onto every new sandbox: the
// create would then fail its own lifecycle check.
func validateDefaultLifecycle(cfg Config) error {
	for _, d := range []struct {
		name string
		v    time.Duration
	}{
		{"SB_DEFAULT_DESTROY_IF_IDLE_FOR", cfg.DefaultDestroyIfIdleFor},
		{"SB_MAX_AGE", cfg.MaxAge},
	} {
		if d.v < 0 || d.v > models.MaxLifecycleDuration {
			return fmt.Errorf("%s must be between 0 (off) and %s, got %s", d.name, models.MaxLifecycleDuration, d.v)
		}
	}
	return nil
}

func (c Config) IdleTimeout() time.Duration {
	if c.IdleTimeoutMinutes <= 0 {
		return 0
	}
	return time.Duration(c.IdleTimeoutMinutes) * time.Minute
}

// CreateSandboxTimeout is the maximum wall-clock time allowed for a single
// createSandbox call (all runtimes). 0 means no limit. Configured via
// SB_CREATE_TIMEOUT_SEC (default 600s / 10 minutes).
func (c Config) CreateSandboxTimeout() time.Duration {
	if c.CreateSandboxTimeoutSeconds <= 0 {
		return 0
	}
	return time.Duration(c.CreateSandboxTimeoutSeconds) * time.Second
}

// validateDockerToolboxLoopback rejects the shapes a loopback-published
// toolbox cannot serve: Docker cannot publish ports on a container that joins
// another's netns (the warm pool's parked containers, the pause-netns pool)
// or on host networking, and cluster peers would have to reach a port bound
// to this node's 127.0.0.1.
func validateDockerToolboxLoopback(cfg Config) error {
	if !cfg.DockerToolboxLoopback {
		return nil
	}
	for _, conflict := range []struct {
		on   bool
		knob string
	}{
		{cfg.EnableCluster, "SB_ENABLE_CLUSTER"},
		{cfg.DockerPoolEnabled, "SB_DOCKER_POOL_ENABLED"},
		{cfg.DockerNetnsPoolEnabled, "SB_DOCKER_NETNS_POOL_ENABLED"},
		{cfg.DockerNetwork == "host", "SB_DOCKER_NETWORK=host"},
	} {
		if conflict.on {
			return fmt.Errorf("SB_DOCKER_TOOLBOX_LOOPBACK cannot be combined with %s", conflict.knob)
		}
	}
	return nil
}

// DockerReadySocketEffective is true when push-based readiness is active.
// Cluster hosts enable by default; single-node hosts enable when the docker
// warm pool is on (adoption depends on the held socket).
func (c Config) DockerReadySocketEffective() bool {
	return c.DockerReadySocketEnabled && (c.EnableCluster || c.DockerPoolEnabled)
}

// DockerPoolEffective is true when the warm pool should run.
func (c Config) DockerPoolEffective() bool {
	return c.DockerPoolEnabled && c.DockerReadySocketEnabled
}

// ContainerdPoolEffective is true when the containerd warm pool should run.
func (c Config) ContainerdPoolEffective() bool {
	return c.ContainerEngine == models.ContainerEngineContainerd &&
		c.ContainerdPoolEnabled && c.DockerReadySocketEnabled
}

// ContainerdReadySocketEffective is the containerd driver's ready-socket gate:
// the docker gate, widened by the containerd warm pool. Park and adopt both
// run over the held socket, so without the widening a single-node host that
// turns on only SB_CONTAINERD_POOL_ENABLED wires the pool but never parks a
// slot. It is a separate gate, not a change to DockerReadySocketEffective,
// so the docker client and its boot-time ready-dir sweep stay as they were.
func (c Config) ContainerdReadySocketEffective() bool {
	return c.DockerReadySocketEffective() || c.ContainerdPoolEffective()
}

// DockerReadySocketDir is the host directory for per-create readiness sockets.
func (c Config) DockerReadySocketDir() string {
	base := strings.TrimSpace(c.MountsCredentialsRuntimeDir)
	if base == "" {
		base = "/run/sandboxd"
	}
	return filepath.Join(base, "docker", "ready")
}

// envClearSentinel forces getEnv to return "" even when a non-empty fallback
// is configured. Unset and blank both map to the fallback (so clearEnv-style
// tests keep working); without a sentinel the required-when-enabled empty
// checks in Load are unreachable dead code.
const envClearSentinel = "__CLEAR__"

func getEnv(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	if value == envClearSentinel {
		return ""
	}
	return value
}

// checkClusterCredentialKey refuses cluster mode without a server key every
// node can share. With custody=file that is the env var or an already
// distributed key file. With custody=wrapped it is the wrapped file only: a
// plaintext copy is exactly what wrapped custody removes, so it does not
// count here.
//
// Each role is asked only for its own ring (key_rings.go): a remote
// gateway or worker for the data ring, wrapped; every other node for the
// ring it holds, as before. It runs before loadLinkConfig, so remote mode
// is read from the environment too.
func checkClusterCredentialKey(cfg Config) error {
	if cfg.ClusterOrchestratorRemote || orchestratorRemoteEnv() {
		return checkDataRing(cfg)
	}
	if cfg.CredentialKeyCustody == "wrapped" {
		if _, err := os.Stat(cfg.CredentialKeyWrappedPath); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("SB_CREDENTIAL_KEY_CUSTODY=wrapped needs the wrapped server key at %s when SB_ENABLE_CLUSTER=true (wrap it on the first node and copy the wrapped file to every node; set SB_CLUSTER_INSECURE_CREDENTIALS=true to opt out)", cfg.CredentialKeyWrappedPath)
			}
			return fmt.Errorf("stat %s: %w", cfg.CredentialKeyWrappedPath, err)
		}
		return nil
	}
	if cfg.CredentialEncryptionKey != "" {
		return nil
	}
	if _, err := os.Stat(cfg.KeyRingPath()); err == nil {
		// A rotated key: the ring holds every live key (§13).
		return nil
	}
	if _, err := os.Stat(cfg.CredentialEncryptionKeyPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("SB_CREDENTIAL_ENCRYPTION_KEY is required when SB_ENABLE_CLUSTER=true (or place a shared key at %s; set SB_CLUSTER_INSECURE_CREDENTIALS=true to opt out — a shared key alone does not make sealed creds survive failover; recipient-set sealing + async fan-out, or a KMS provider, is also required)", cfg.CredentialEncryptionKeyPath)
		}
		return fmt.Errorf("stat %s: %w", cfg.CredentialEncryptionKeyPath, err)
	}
	return nil
}

// loadCellID reads SB_CELL_ID strictly: a value that is not a number from
// 1 to 255 stops the boot. getEnvInt's quiet fall back to the default
// would put a node with a typo in cell 1, and its IDs in the wrong cell.
func (c *Config) loadCellID() error {
	c.CellID = 1
	v := strings.TrimSpace(os.Getenv("SB_CELL_ID"))
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 255 {
		return fmt.Errorf("SB_CELL_ID must be a cell number from 1 to 255, got %q", v)
	}
	c.CellID = n
	return nil
}

// loadCellRouting reads SB_CELL_ID_KEY and SB_CELL_ENDPOINTS strictly: a
// wrong key or address would route a federation's sandboxes to the wrong
// cell, and an address without a key could not be routed to at all.
func (c *Config) loadCellRouting() error {
	if v := strings.TrimSpace(os.Getenv("SB_CELL_ID_KEY")); v != "" {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) < 32 {
			return errors.New("SB_CELL_ID_KEY must be base64 of at least 32 bytes (openssl rand -base64 32)")
		}
		c.CellIDKey = key
	}
	v := strings.TrimSpace(os.Getenv("SB_CELL_ENDPOINTS"))
	if v == "" {
		return nil
	}
	if len(c.CellIDKey) == 0 {
		return errors.New("SB_CELL_ENDPOINTS needs SB_CELL_ID_KEY: without it no ID says which cell it belongs to")
	}
	c.CellEndpoints = map[int]string{}
	for _, part := range strings.Split(v, ",") {
		k, addr, ok := strings.Cut(strings.TrimSpace(part), "=")
		n, err := strconv.Atoi(strings.TrimSpace(k))
		u, uerr := url.Parse(strings.TrimSpace(addr))
		if !ok || err != nil || n < 1 || n > 255 || uerr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("SB_CELL_ENDPOINTS: %q is not <cell 1-255>=<http(s) address>", part)
		}
		if n == c.CellID {
			continue // this cell's own address is not a redirect
		}
		c.CellEndpoints[n] = strings.TrimRight(u.String(), "/")
	}
	return nil
}

// loadDockerEnabled reads SB_DOCKER_ENABLED strictly and refuses the
// settings that need Docker when it is off: the Docker engine itself, and
// the Docker warm and network-namespace pools.
func (c *Config) loadDockerEnabled() error {
	c.DockerDisabled = false
	v := strings.TrimSpace(os.Getenv("SB_DOCKER_ENABLED"))
	if v == "" {
		return nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("SB_DOCKER_ENABLED must be true or false, got %q", v)
	}
	c.DockerDisabled = !on
	if on {
		return nil
	}
	if eng := models.ResolveContainerEngineOrDocker(c.ContainerEngine); eng != models.ContainerEngineContainerd && eng != models.ContainerEngineKubepod {
		return errors.New("SB_DOCKER_ENABLED=false needs SB_CONTAINER_ENGINE=containerd or kubepod: the docker engine runs sandboxes in Docker")
	}
	for _, f := range []struct {
		on   bool
		name string
	}{
		{c.DockerPoolEnabled, "SB_DOCKER_POOL_ENABLED"},
		{c.DockerNetnsPoolEnabled, "SB_DOCKER_NETNS_POOL_ENABLED"},
	} {
		if f.on {
			return fmt.Errorf("%s=true needs Docker, and SB_DOCKER_ENABLED=false", f.name)
		}
	}
	return nil
}

func getEnvInt(key string, fallback int) int {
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

func getEnvInt64(key string, fallback int64) int64 {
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

func getEnvBool(key string, fallback bool) bool {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

// loadDiskFloorRatio reads SB_DISK_FLOOR_RATIO. Like the exec output limits,
// a value that does not parse refuses the boot instead of falling back to
// the default: the default is off, so a typo such as "10%" would silently
// drop the floor the operator asked for.
func loadDiskFloorRatio() (float64, error) {
	raw := strings.TrimSpace(os.Getenv("SB_DISK_FLOOR_RATIO"))
	if raw == "" {
		return 0, nil
	}
	ratio, err := strconv.ParseFloat(raw, 64)
	if err != nil || ratio < 0 || ratio >= 1 {
		return 0, fmt.Errorf("SB_DISK_FLOOR_RATIO must be 0 (off) or a fraction below 1 such as 0.10, got %q", raw)
	}
	return ratio, nil
}

// resolveBuildKitMode reads SB_CONTAINERD_BUILDKIT_ROOTLESS and
// SB_CONTAINERD_BUILD_MAX_IMAGE_BYTES against the privilege mode already
// parsed. Neither guesses at a value it cannot read: the first decides
// whether a root-level socket stays in sandboxd's hands. A rootless node
// whose SB_CONTAINERD_BUILDKIT_ADDR is unset talks to install.sh's rootless
// socket.
func resolveBuildKitMode(cfg *Config) error {
	raw := strings.TrimSpace(os.Getenv("SB_CONTAINERD_BUILDKIT_ROOTLESS"))
	if raw == "" {
		cfg.ContainerdBuildKitRootless = cfg.PrivilegeMode == privmode.Split
	} else {
		on, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("SB_CONTAINERD_BUILDKIT_ROOTLESS=%q: want true or false", raw)
		}
		if !on && cfg.PrivilegeMode == privmode.Split {
			return errors.New("SB_PRIVILEGE_MODE=split builds images only with rootless BuildKit " +
				"(SB_CONTAINERD_BUILDKIT_ROOTLESS=true): a root buildkitd writes into containerd past the root helper's gate")
		}
		cfg.ContainerdBuildKitRootless = on
	}
	if cfg.ContainerdBuildKitRootless && strings.TrimSpace(os.Getenv("SB_CONTAINERD_BUILDKIT_ADDR")) == "" {
		cfg.ContainerdBuildKitAddr = DefaultBuildKitRootlessAddr
	}
	cfg.ContainerdBuildMaxImageBytes = DefaultBuildMaxImageBytes
	if raw := strings.TrimSpace(os.Getenv("SB_CONTAINERD_BUILD_MAX_IMAGE_BYTES")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("SB_CONTAINERD_BUILD_MAX_IMAGE_BYTES must be a positive number of bytes, got %q", raw)
		}
		cfg.ContainerdBuildMaxImageBytes = n
	}
	return nil
}

// validateBridgeSubnet checks SB_CONTAINERD_BRIDGE_SUBNET when set: an IPv4
// network address (10.200.0.0/16, not 10.200.3.4/16, so the operator and
// the firewall mean the same range) between /8 and /24. A /24 still holds
// 253 sandboxes; anything smaller is a typo more often than a plan.
func validateBridgeSubnet(raw string) error {
	if raw == "" {
		return nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("SB_CONTAINERD_BRIDGE_SUBNET must be an IPv4 range such as 10.200.0.0/16, got %q", raw)
	}
	if p != p.Masked() {
		return fmt.Errorf("SB_CONTAINERD_BRIDGE_SUBNET %q is not a network address; did you mean %s?", raw, p.Masked())
	}
	if p.Bits() < 8 || p.Bits() > 24 {
		return fmt.Errorf("SB_CONTAINERD_BRIDGE_SUBNET %q must be between /8 and /24", raw)
	}
	return nil
}

func getEnvFloat(key string, fallback float64) float64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

// DefaultReadyLeaderGrace is ReadyLeaderGrace's default.
const DefaultReadyLeaderGrace = 10 * time.Second

// loadReadyLeaderGrace reads SB_READY_LEADER_GRACE strictly: a typo stops
// the boot, rather than quietly fall back to the default.
func (c *Config) loadReadyLeaderGrace() error {
	c.ReadyLeaderGrace = DefaultReadyLeaderGrace
	v := strings.TrimSpace(os.Getenv("SB_READY_LEADER_GRACE"))
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("SB_READY_LEADER_GRACE must be a positive duration such as 10s, got %q", v)
	}
	c.ReadyLeaderGrace = d
	return nil
}

// DefaultFirecrackerHandshakeTimeout is FirecrackerHandshakeTimeout's
// default: the fixed bound the handshake had before the setting, so a node
// that does not set it waits exactly as long as before.
const DefaultFirecrackerHandshakeTimeout = 5 * time.Second

// MinFirecrackerHandshakeTimeout is the least SB_FIRECRACKER_HANDSHAKE_TIMEOUT
// takes. A healthy KVM guest answers in under half a second, so a shorter
// wait leaves no room for a busy host and fails sound boots. The setting is
// there to give a slow host more time, not to fail sooner, so a value under
// a second is almost always a unit slip, such as 5ms for 5s.
const MinFirecrackerHandshakeTimeout = time.Second

// MaxFirecrackerHandshakeTimeout caps SB_FIRECRACKER_HANDSHAKE_TIMEOUT. Why
// two minutes: the daemon gives a whole restart of a failed sandbox two
// minutes (restartStartTimeout in internal/service), and that start runs
// the same handshake, so a longer wait could never finish there. A guest
// that has not answered in two minutes is stuck, not slow, and each second
// it waits holds the VM's memory and network slot while its caller waits
// too. The cap also catches a unit slip, such as 30m for 30s.
const MaxFirecrackerHandshakeTimeout = 2 * time.Minute

// loadFirecrackerHandshakeTimeout reads SB_FIRECRACKER_HANDSHAKE_TIMEOUT
// strictly. The lenient getEnvDuration would turn a typo into the 5 s
// default, so an operator who raised it for a slow host would still see
// every boot fail, with nothing to say why.
func (c *Config) loadFirecrackerHandshakeTimeout() error {
	c.FirecrackerHandshakeTimeout = DefaultFirecrackerHandshakeTimeout
	v := strings.TrimSpace(os.Getenv("SB_FIRECRACKER_HANDSHAKE_TIMEOUT"))
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < MinFirecrackerHandshakeTimeout || d > MaxFirecrackerHandshakeTimeout {
		return fmt.Errorf("SB_FIRECRACKER_HANDSHAKE_TIMEOUT must be a duration from %s to %s, such as 30s, got %q", MinFirecrackerHandshakeTimeout, MaxFirecrackerHandshakeTimeout, v)
	}
	c.FirecrackerHandshakeTimeout = d
	return nil
}

// loadIdentityKeyLead reads SB_IDENTITY_KEY_LEAD strictly: a typo, or a lead
// too short to cover the 30 s re-read and the 5 min JWKS cache, stops the
// boot rather than quietly let a new key sign before clouds can see it.
func (c *Config) loadIdentityKeyLead() error {
	c.IdentityKeyLead = cloudidentity.DefaultNextKeyLead
	v := strings.TrimSpace(os.Getenv("SB_IDENTITY_KEY_LEAD"))
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < cloudidentity.MinNextKeyLead || d > cloudidentity.MaxNextKeyLead {
		return fmt.Errorf("SB_IDENTITY_KEY_LEAD must be a duration from %s to %s, such as 15m, got %q", cloudidentity.MinNextKeyLead, cloudidentity.MaxNextKeyLead, v)
	}
	c.IdentityKeyLead = d
	return nil
}

// loadContainerdDiskQuota reads SB_CONTAINERD_DISK_QUOTA strictly: the
// default is off, so a typo must not silently leave every sandbox's disk
// unlimited, and only the containerd engine can enforce it.
func loadContainerdDiskQuota(engine string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv("SB_CONTAINERD_DISK_QUOTA"))
	if raw == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("SB_CONTAINERD_DISK_QUOTA must be true or false, got %q", raw)
	}
	if on && engine != models.ContainerEngineContainerd {
		return false, errors.New("SB_CONTAINERD_DISK_QUOTA=true needs SB_CONTAINER_ENGINE=containerd")
	}
	return on, nil
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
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

func normalizeHost(value string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(value, "https://"), "http://"))
}

// parseImageGCWhitelist splits a comma-separated SB_IMAGE_GC_WHITELIST into
// trimmed entries. Empty / blank entries are dropped so a stray trailing
// comma in the env file doesn't smuggle in an empty string that matches
// every image. Returns a non-nil zero-length slice on empty input so the
// service layer can range over it unconditionally.
func parseImageGCWhitelist(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if entry := strings.TrimSpace(part); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// parseWasmStandardModules parses the comma-separated alias=filename list for
// SB_WASM_STANDARD_MODULES into a reserved-keyword map. Aliases are lowercased
// (case-insensitive lookup). Malformed entries are skipped silently so one
// typo doesn't drop the rest. Returns a non-nil map for unconditional reads.
func parseWasmStandardModules(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		alias, filename, ok := strings.Cut(part, "=")
		alias = strings.ToLower(strings.TrimSpace(alias))
		filename = strings.TrimSpace(filename)
		if !ok || alias == "" || filename == "" {
			continue
		}
		out[alias] = filename
	}
	return out
}

// wasmCodeRunDefaults lists, per code-run language family, the request
// languages it answers to and the standard-module aliases that provide it,
// first match wins. The families are the ones the WASM driver knows how to
// hand code to (python -c, qjs -e, ruby -e).
var wasmCodeRunDefaults = []struct {
	languages []string
	aliases   []string
}{
	{languages: []string{"python", "python3", "py"}, aliases: []string{"python", "python3"}},
	{languages: []string{"javascript", "js", "node"}, aliases: []string{"javascript", "quickjs", "js"}},
	{languages: []string{"ruby", "rb"}, aliases: []string{"ruby"}},
}

// wasmCodeRunModules parses SB_WASM_CODERUN_MODULES, or derives the map from
// the standard modules when it is unset, so a node that stages python.wasm
// serves code-run for python with no extra setting.
func wasmCodeRunModules(raw string, standard map[string]string) map[string]string {
	if strings.TrimSpace(raw) != "" {
		return parseWasmStandardModules(raw)
	}
	out := map[string]string{}
	for _, family := range wasmCodeRunDefaults {
		for _, alias := range family.aliases {
			if _, ok := standard[alias]; !ok {
				continue
			}
			for _, lang := range family.languages {
				out[lang] = alias
			}
			break
		}
	}
	return out
}

// parseMirrorUpstreams parses the comma-separated host=shortname list for
// SB_MIRROR_UPSTREAMS. Tolerates surrounding whitespace and skips malformed
// entries silently — a typo in one entry shouldn't prevent the others from
// taking effect, and `MirrorConfig.Enabled()` already requires at least one
// valid entry. Empty input returns an empty (non-nil) slice so callers can
// range over it unconditionally.
func parseMirrorUpstreams(raw string) []MirrorUpstreamMapping {
	out := []MirrorUpstreamMapping{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, short, ok := strings.Cut(part, "=")
		host = strings.TrimSpace(host)
		short = strings.TrimSpace(short)
		if !ok || host == "" || short == "" {
			continue
		}
		out = append(out, MirrorUpstreamMapping{Host: host, Shortname: short})
	}
	return out
}

// requireLoopbackAddr rejects internal listen addrs that are not bound to a
// loopback interface. The wake-aware HTTP/L4 ingress proxies carry no auth —
// they trust that Caddy is the only client and assume reachability is limited
// to localhost. An operator who overrides SB_INTERNAL_INGRESS_ADDR /
// SB_INTERNAL_L4_WAKE_ADDR to 0.0.0.0 (or any routable interface) would
// silently publish an unauthenticated endpoint that can wake any sandbox by
// ID. Default values are loopback; this check enforces the field doc.
//
// Accepts: "localhost", any IPv4 127.0.0.0/8 address, "::1". Empty host
// (":21213" form) is treated as wildcard and rejected — be explicit.
func requireLoopbackAddr(envKey, value string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return fmt.Errorf("%s=%q must be host:port: %w", envKey, value, err)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return fmt.Errorf("%s=%q must bind to a loopback interface (got wildcard); use 127.0.0.1 or localhost", envKey, value)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%s=%q host %q must be a loopback IP or \"localhost\"", envKey, value, host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("%s=%q must bind to a loopback interface (got %s); the wake ingress carries no auth", envKey, value, ip)
	}
	return nil
}

func normalizeAdvertiseHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
		return strings.Trim(u.Hostname(), "[]")
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	trimmed := strings.Trim(value, "[]")
	if net.ParseIP(trimmed) != nil {
		return trimmed
	}
	if i := strings.LastIndex(value, ":"); i > -1 && !strings.Contains(value[i+1:], "/") && strings.Count(value, ":") == 1 {
		return strings.Trim(value[:i], "[]")
	}
	return trimmed
}

// validateAuditWitness rejects witness settings that would open a witness
// the backend would refuse later, at load time where the message names the
// setting.
//
// SB_NODE_ID is required with a backend because heads are stored per node
// id, and a single server without one witnesses as "standalone": two such
// servers sharing a bucket would overwrite each other's heads, both would
// keep "repairing" them, and whichever restarted next would refuse to boot
// (D3). Uniqueness across servers stays the operator's job.
func (c Config) validateAuditWitness() error {
	switch c.AuditWitnessBackend {
	case "":
		return nil
	case auditwitness.BackendS3:
	default:
		return fmt.Errorf("SB_AUDIT_WITNESS_BACKEND=%q is not supported; use %q or leave it empty", c.AuditWitnessBackend, auditwitness.BackendS3)
	}
	if c.AuditWitnessS3Bucket == "" {
		return errors.New("SB_AUDIT_WITNESS_S3_BUCKET is required when SB_AUDIT_WITNESS_BACKEND=s3")
	}
	if c.AuditWitnessS3Endpoint != "" {
		u, err := url.Parse(c.AuditWitnessS3Endpoint)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("SB_AUDIT_WITNESS_S3_ENDPOINT must be an absolute http(s) URL")
		}
		// Request signing does not cover responses: over plain http a man in
		// the middle could answer the boot read with any head it likes, and
		// the canary with any verdict. Enterprise holds the witness to the
		// same transport rule as the S3 exporter.
		if c.EnterpriseMode && u.Scheme != "https" {
			return errors.New("SB_AUDIT_WITNESS_S3_ENDPOINT must use https when SB_ENTERPRISE_MODE=true")
		}
	}
	if c.NodeID == "" || c.NodeID == auditwitness.StandaloneNodeID {
		return fmt.Errorf("SB_NODE_ID must be set, and not to %q, when SB_AUDIT_WITNESS_BACKEND is set: witness heads are stored per node id, so every server sharing the bucket needs its own", auditwitness.StandaloneNodeID)
	}
	return nil
}

// PKCS11Configured reports whether any PKCS#11 setting is present, which
// makes the node start the helper even when it seals with another provider.
func (c Config) PKCS11Configured() bool {
	return c.SecretPKCS11Module != "" || c.SecretPKCS11KeyLabel != ""
}

// checkPKCS11Settings fails boot on settings the helper would refuse anyway,
// so the error names the setting instead of a helper that will not start.
func checkPKCS11Settings(c Config) error {
	for _, s := range []struct{ name, value string }{
		{"SB_SECRET_PKCS11_MODULE", c.SecretPKCS11Module},
		{"SB_SECRET_PKCS11_TOKEN_LABEL", c.SecretPKCS11TokenLabel},
		{"SB_SECRET_PKCS11_PIN_FILE", c.SecretPKCS11PINFile},
		{"SB_SECRET_PKCS11_KEY_LABEL", c.SecretPKCS11KeyLabel},
	} {
		if strings.TrimSpace(s.value) == "" {
			return fmt.Errorf("%s is required for the pkcs11 provider", s.name)
		}
	}
	switch c.SecretPKCS11GCMIV {
	case "auto", "hsm", "caller":
	default:
		return fmt.Errorf("SB_SECRET_PKCS11_GCM_IV must be auto, hsm or caller (got %q)", c.SecretPKCS11GCMIV)
	}
	if err := secrets.RefuseGroupOtherBits(c.SecretPKCS11PINFile); err != nil {
		return fmt.Errorf("SB_SECRET_PKCS11_PIN_FILE: %w", err)
	}
	return nil
}

// SecretVaultOptions projects the Vault settings into the shape pkg/secrets
// opens. NodeID is filled in by the service, which knows the cluster id.
func (c Config) SecretVaultOptions() secrets.VaultOptions {
	return secrets.VaultOptions{
		Addr:      c.SecretVaultAddr,
		Mount:     c.SecretVaultMount,
		KeyName:   c.SecretVaultKeyName,
		TokenFile: c.SecretVaultTokenFile,
		Namespace: c.SecretVaultNamespace,
		CACert:    c.SecretVaultCACert,
	}
}

// AuditWitnessConfig projects the witness settings into the shape
// pkg/auditwitness opens. RetentionDays rides along because a witnessed
// head must stay locked at least as long as the records it vouches for.
func (c Config) AuditWitnessConfig() auditwitness.Config {
	return auditwitness.Config{
		Backend:       c.AuditWitnessBackend,
		NodeID:        c.NodeID,
		RetentionDays: c.SecretAuditRetentionDays,
		S3: auditexport.S3Config{
			Bucket:    c.AuditWitnessS3Bucket,
			Prefix:    c.AuditWitnessS3Prefix,
			Endpoint:  c.AuditWitnessS3Endpoint,
			Region:    c.AuditWitnessS3Region,
			PathStyle: c.AuditWitnessS3PathStyle,
		},
	}
}

// AuditExportConfig projects the audit connector settings into the
// backend-neutral shape pkg/auditexport validates and builds from.
func (c Config) AuditExportConfig() auditexport.Config {
	return auditexport.Config{
		Backend:       c.ResolvedAuditExportBackend(),
		BatchMax:      c.AuditExportBatchMax,
		FlushInterval: c.AuditExportFlushInterval,
		MaxBackoff:    c.AuditExportMaxBackoff,
		Enterprise:    c.EnterpriseMode,
		File:          auditexport.FileConfig{Path: c.AuditExportFilePath},
		Webhook: auditexport.WebhookConfig{
			URL:         c.SecretAuditExportURL,
			BearerToken: c.SecretAuditExportBearerToken,
			HMACKey:     c.AuditExportWebhookHMACKey,
			CAFile:      c.AuditExportWebhookCAFile,
			CertFile:    c.AuditExportWebhookCertFile,
			KeyFile:     c.AuditExportWebhookKeyFile,
		},
		S3: auditexport.S3Config{
			Bucket:    c.AuditExportS3Bucket,
			Prefix:    c.AuditExportS3Prefix,
			Endpoint:  c.AuditExportS3Endpoint,
			Region:    c.AuditExportS3Region,
			PathStyle: c.AuditExportS3PathStyle,
		},
		Bus: auditexport.BusConfig{Brokers: c.AuditExportBusBrokers, Topic: c.AuditExportBusTopic},
	}
}

// ResolvedAuditExportBackend applies the legacy alias: an unset backend with
// SB_SECRET_AUDIT_EXPORT_URL present means webhook, otherwise noop. Load
// stores the resolved value, but embedders that build Config directly get
// the same answer.
func (c Config) ResolvedAuditExportBackend() string {
	if b := strings.ToLower(strings.TrimSpace(c.AuditExportBackend)); b != "" {
		return b
	}
	if strings.TrimSpace(c.SecretAuditExportURL) != "" {
		return auditexport.BackendWebhook
	}
	return auditexport.BackendNoop
}

// AuditExportEnabled reports whether a non-noop connector is configured.
func (c Config) AuditExportEnabled() bool {
	return c.ResolvedAuditExportBackend() != auditexport.BackendNoop
}

// splitEnvList reads a comma-separated list, dropping blanks.
func splitEnvList(key string) []string {
	var out []string
	for part := range strings.SplitSeq(os.Getenv(key), ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// TLS issuers for the on-demand policy (SB_TLS_ISSUER).
const (
	TLSIssuerACME     = "acme"
	TLSIssuerInternal = "internal"
)

// validateTLSIssuer checks the on-demand issuer settings (§5.10 PC-5). The
// internal CA takes no ACME directory, and a directory must be an https URL:
// a typo would otherwise surface only as failed certificates.
func validateTLSIssuer(cfg Config) error {
	switch cfg.TLSIssuer {
	case TLSIssuerACME:
	case TLSIssuerInternal:
		if cfg.TLSACMECA != "" || cfg.TLSACMECARoot != "" {
			return errors.New("SB_TLS_ACME_CA and SB_TLS_ACME_CA_ROOT don't apply when SB_TLS_ISSUER=internal")
		}
		return nil
	default:
		return fmt.Errorf("SB_TLS_ISSUER must be %q or %q, got %q", TLSIssuerACME, TLSIssuerInternal, cfg.TLSIssuer)
	}
	if cfg.TLSACMECA != "" {
		u, err := url.Parse(cfg.TLSACMECA)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("SB_TLS_ACME_CA must be an https ACME directory URL, got %q", cfg.TLSACMECA)
		}
	}
	if cfg.TLSACMECARoot != "" && !filepath.IsAbs(cfg.TLSACMECARoot) {
		return fmt.Errorf("SB_TLS_ACME_CA_ROOT must be an absolute path, got %q", cfg.TLSACMECARoot)
	}
	return nil
}

// loadAgentSandboxAPINamespaces reads SB_AGENT_SANDBOX_API_NAMESPACES
// strictly: a wrong pair would show one owner's sandboxes in another's
// namespace.
func (c *Config) loadAgentSandboxAPINamespaces() error {
	v := strings.TrimSpace(os.Getenv("SB_AGENT_SANDBOX_API_NAMESPACES"))
	if v == "" {
		return nil
	}
	c.AgentSandboxAPINamespaces = map[string]string{}
	owners := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		ns, owner, ok := strings.Cut(strings.TrimSpace(part), "=")
		ns, owner = strings.TrimSpace(ns), strings.TrimSpace(owner)
		if !ok || ns == "" || owner == "" || len(ns) > 63 || !agentSandboxNamespace.MatchString(ns) {
			return fmt.Errorf("SB_AGENT_SANDBOX_API_NAMESPACES: %q is not <namespace>=<owner>", part)
		}
		if _, dup := c.AgentSandboxAPINamespaces[ns]; dup || owners[owner] {
			return fmt.Errorf("SB_AGENT_SANDBOX_API_NAMESPACES: %q maps a namespace or an owner twice", part)
		}
		c.AgentSandboxAPINamespaces[ns], owners[owner] = owner, true
	}
	return nil
}

var agentSandboxNamespace = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
