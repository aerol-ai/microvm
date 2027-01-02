// Package upgradewire holds the wire types of the upgrade API
// (plans/kubectl-style-cluster-ops.md §6). The server routes in pkg/api/v1
// and internal/cluster and the `aerolvm upgrade` / `aerolvm release` client
// in cmd/aerolvm both use these types, so the two sides cannot drift.
//
// Only the public, fleet.admin routes live here. The leader-to-node calls on
// the internal mTLS port (stage, apply, file copies between nodes) are
// cluster internals and keep their own types in internal/cluster.
package upgradewire

import (
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/aerol-ai/microvm/pkg/release"
)

// Public routes. All of them need fleet.admin and are audited.
const (
	// ClusterUpgradePath: GET reads the current rollout (404 when the
	// cluster never had one); POST starts one (ApplyRequest). A POST that
	// matches the current rollout returns it with 200, a new rollout
	// answers 201 (the table in §6.6 decides which).
	ClusterUpgradePath = "/v1/cluster/upgrade"
	// ClusterUpgradeStopPath, ...ResumePath, ...FinalizePath and
	// ...RollbackPath take an empty body and answer the rollout after the
	// command. A command the current state refuses answers 409 with an
	// ErrorResponse naming the state and the way out.
	ClusterUpgradeStopPath     = "/v1/cluster/upgrade/stop"
	ClusterUpgradeResumePath   = "/v1/cluster/upgrade/resume"
	ClusterUpgradeFinalizePath = "/v1/cluster/upgrade/finalize"
	ClusterUpgradeRollbackPath = "/v1/cluster/upgrade/rollback"
	// ClusterUpgradeFilesPath + "/{sha256}": PUT uploads one release file
	// to the leader for `apply --from` (body = the raw file, at most
	// MaxUploadBytes; the leader refuses a body whose SHA-256 is not the
	// path). 201 when stored, 200 when the leader already had it. HEAD
	// answers 200 when the leader has the file and 404 when not, so the
	// CLI uploads only what is missing.
	ClusterUpgradeFilesPath = "/v1/cluster/upgrade/files"
	// ClusterLeaderTransferPath: POST hands Raft leadership to another
	// voter (LeaderTransferRequest) and answers LeaderTransferResponse.
	ClusterLeaderTransferPath = "/v1/cluster/leader/transfer"
	// ClusterUpgradeSigningPath: GET answers ServerSigningStatus, whether
	// only servers sign sandbox tokens and cloud-identity tokens yet (from
	// cluster version 22). ...SigningStartPath starts it past members that
	// report an older version, or none; ...SigningEndOldTokensPath ends
	// every sandbox token signed before it, at once. Both take an empty
	// body, answer the status, and are recorded in the audit log.
	ClusterUpgradeSigningPath             = "/v1/cluster/upgrade/signing"
	ClusterUpgradeSigningStartPath        = "/v1/cluster/upgrade/signing/start"
	ClusterUpgradeSigningEndOldTokensPath = "/v1/cluster/upgrade/signing/end-old-tokens"
	// ClusterUpgradeOperatorPath: POST, the customer's operator on a
	// remote cell reports its own release (OperatorVersionReport) and
	// gets OperatorVersionReport back. The enrollment credential may call
	// it. The leader writes the version only when it changes, so a repeat
	// is cheap; the operator still sends it only when the rollout read's
	// OperatorVersion is not its own.
	ClusterUpgradeOperatorPath = "/v1/cluster/upgrade/operator"

	// NodeUpgradePath is the single-node route (no cluster mode): POST
	// starts an upgrade of this node (NodeUpgradeRequest) and answers 202
	// with NodeUpgradeResponse, or 200 when the node already runs the
	// version. GET answers the latest operation's NodeUpgradeResponse
	// (404 when there was none). In cluster mode both answer 409 with
	// ErrorResponse{Error: ErrCodeClusterMode}.
	NodeUpgradePath = "/v1/node/upgrade"
	// NodeUpgradeFilesPath + "/{sha256}": PUT/HEAD as for
	// ClusterUpgradeFilesPath, on the single node. 409 in cluster mode.
	NodeUpgradeFilesPath = "/v1/node/upgrade/files"
)

// MaxUploadBytes caps one uploaded release file (§6.6: 256 MiB per file;
// sandboxd is about 77 MiB).
const MaxUploadBytes int64 = 256 << 20

// MaxUploadTotalBytes caps what a node holds of uploads at once, on the
// cluster leader and on a single node alike (§8: 2 GiB in total, plus the
// hourly prune of uploads nothing used). A PUT past it answers 507 with
// ErrCodeUploadQuota.
const MaxUploadTotalBytes int64 = 2 << 30

// SHA256Re is the only accepted shape of a {sha256} path segment: 64
// lower-case hex digits. Anything else is a 400 before any file is touched.
var SHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Error codes in ErrorResponse.Error that clients branch on.
const (
	ErrCodeClusterMode           = "cluster_mode"            // single-node route called on a cluster
	ErrCodeNotClusterMode        = "not_cluster_mode"        // cluster route called on a single node
	ErrCodeRolloutConflict       = "rollout_conflict"        // the current rollout's state refuses the command
	ErrCodeRolloutEnded          = "rollout_ended"           // a start_only apply met a stopped, failed or rolled-back rollout of its target
	ErrCodeSkew                  = "version_skew"            // target below upgrade_from_min, or a downgrade
	ErrCodeRemoteUpgradeDisabled = "remote_upgrade_disabled" // SB_REMOTE_UPGRADE=false on the node
	ErrCodeOperatorDriven        = "operator_driven"         // SB_UPGRADE_DRIVER=operator on the node: the operator swaps its image
	ErrCodeKubernetesManaged     = "kubernetes_managed"      // apply or rollback on a cluster the operator upgrades
	ErrCodeNeedsDowntime         = "needs_allow_downtime"    // one or two voters and no AllowDowntime
	ErrCodeSkippedNodes          = "skipped_nodes"           // finalize while nodes are still skipped
	ErrCodeHashMismatch          = "hash_mismatch"           // upload body does not hash to its path
	ErrCodeFilesMissing          = "files_missing"           // source=upload but the leader lacks a file
	ErrCodeUpgradeRunning        = "upgrade_running"         // a local upgrade already holds the node's lock
	ErrCodeUploadQuota           = "upload_quota"            // the node holds MaxUploadTotalBytes of uploads already
	ErrCodeClusterVersion        = "cluster_version"         // the active cluster version is below what the request needs
	ErrCodeOperatorSkew          = "operator_skew"           // the customer's operator is too old for the target, or its version is unknown
)

// Scopes of a rollout: which nodes it moves. A managed cell upgrades its
// servers first and the customer's data plane later, in its own window
// (plans/managed-sandbox-plane.md Phase 7 item 1, R1): two rollouts, one
// per half, so a rollback of either half never moves the other.
const (
	// ScopeAll ("") moves every node of the cluster, as every rollout did
	// before scopes.
	ScopeAll = ""
	// ScopeServers moves the server tier only. Its finalize leaves the
	// active cluster version where the data plane holds it (the version
	// floor), and the servers may run ahead of a pinned data plane, as
	// far as the target's upgrade_from_min allows (the pin: up to 2
	// releases that change cluster state).
	ScopeServers = "servers"
	// ScopeDataPlane moves the workers and ingress nodes only, up to the
	// release the servers run.
	ScopeDataPlane = "data-plane"
)

// ScopeFSMOpsVersion is the active cluster version (its FSM op number)
// from which a leader takes a scope. Below it, a leader with scopes
// refuses one (ErrCodeClusterVersion), but a leader from before scopes
// drops the field and moves every node. So a caller that must not move
// the data plane reads the version first (ServerSigningStatus) and sends
// no scope below it. internal/cluster's rolloutScopeFSMOpsVersion is the
// same number, and a test there keeps the two equal.
const ScopeFSMOpsVersion = 32

// OperatorVersionFSMOpsVersion is the active cluster version (its FSM op
// number) from which a cell records the customer's operator's release
// (ClusterUpgradeOperatorPath) and refuses a data-plane rollout too far
// past it. Below it the cell answers the report with
// ErrCodeClusterVersion and refuses no rollout for the operator. So the
// operator sends nothing while the rollout read shows an active version
// under it, and sends on its first read at or above it.
// internal/cluster's operatorSkewFSMOpsVersion is the same number, and a
// test there keeps the two equal.
const OperatorVersionFSMOpsVersion = 33

// ErrorResponse is the body of every refusal on these routes.
type ErrorResponse struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
	// Hint is the one command the operator should run next, if any.
	Hint string `json:"hint,omitempty"`
	// Nodes names the nodes the refusal is about (skipped nodes, a down
	// server that blocks quorum).
	Nodes []string `json:"nodes,omitempty"`
}

// Sources of a rollout's files.
const (
	SourceRelease = "release" // servers download from SB_RELEASE_URL
	SourceUpload  = "upload"  // the CLI uploaded them to the leader (--from)
	// SourceImages: on Kubernetes the operator swaps each pod's images, so
	// no node fetches a release file and the apply names none (C13).
	SourceImages = "images"
)

// ApplyRequest is the body of POST ClusterUpgradePath.
type ApplyRequest struct {
	// Version is the target release, e.g. "v0.6.12".
	Version string `json:"version"`
	// Files maps each release asset name to its SHA-256, for every CPU
	// type the cluster runs: "sandboxd_linux_amd64": "<hex>",
	// "toolboxd_linux_arm64": "<hex>", "caddy_linux_amd64": "<hex>",
	// "release.json": "<hex>". The CLI reads them from checksums.txt (or
	// the bundle's) after checking them.
	Files map[string]string `json:"files"`
	// Source is SourceRelease or SourceUpload.
	Source string `json:"source"`
	// Hold keeps the rollout at "done" until POST ClusterUpgradeFinalizePath.
	Hold bool `json:"hold,omitempty"`
	// Batch is the worker batch size: "3" or "10%". Empty means 10%, at
	// least 1. "0", "0%" and anything above 100% are refused (400).
	Batch string `json:"batch,omitempty"`
	// PauseAfter cuts the first worker batch to at most N workers and
	// pauses once N workers are done (§6.7). 0 means no pause.
	PauseAfter int `json:"pause_after,omitempty"`
	// NodeTimeout is the per-node health deadline as a Go duration
	// ("10m"). Empty means DefaultNodeTimeout.
	NodeTimeout string `json:"node_timeout,omitempty"`
	// AllowDowntime lets a cluster with one voter upgrade it (eng D8).
	AllowDowntime bool `json:"allow_downtime,omitempty"`
	// AllowUnversioned lets dev and test builds whose versions are not
	// release tags be targets (they cannot be ordered, so no skew check).
	AllowUnversioned bool `json:"allow_unversioned,omitempty"`
	// FirecrackerFiles are the KVM backend's files (FirecrackerFileRe
	// names), for every CPU type in Files, when the target's release.json
	// says it ships them. They have a field of their own, not a place in
	// Files: a leader or node on a release from before them ignores a
	// field it does not know and upgrades exactly as it did, where the
	// same names in Files would be refused as unknown files.
	FirecrackerFiles map[string]string `json:"firecracker_files,omitempty"`
	// SignedChecksums are the release's checksums.txt and its signature
	// by SHA-256 (CheckSignedChecksums): the files a node upgrade checks
	// before it trusts any hash in Files (internal/nodeupgrade), carried
	// as the files are so a node with no route to the release URL gets
	// them. A field of their own for the reason FirecrackerFiles has one:
	// a leader or node from before them ignores it.
	SignedChecksums map[string]string `json:"signed_checksums,omitempty"`
	// Scope is ScopeAll, ScopeServers or ScopeDataPlane. A leader from
	// before scopes ignores the field and moves every node, so a caller
	// that must not move the data plane reads Scope back from the answer.
	Scope string `json:"scope,omitempty"`
	// UpgradeFromMin is the target's upgrade_from_min, from its
	// release.json: the oldest release its servers run beside. A
	// ScopeServers rollout must carry it, and the leader refuses one while
	// a data-plane node runs an older release. The leader holds no
	// release.json for an images rollout (Kubernetes), so this copy is
	// the only floor it has; a request without it is refused, so a caller
	// that never learned the floor cannot leave the data plane below it.
	// Other scopes take none: it would be checked nowhere.
	UpgradeFromMin string `json:"upgrade_from_min,omitempty"`
	// StartOnly makes the apply start a rollout or answer the live one of
	// its target, and nothing more (issue #2356). Without it, an apply to
	// a stopped or failed rollout's target restages that rollout, and one
	// to a rolled-back rollout's target starts a new one: that is how a
	// person goes on after a stop ("apply again"). Automation sets it, so
	// a retry that read the rollout before a person stopped it cannot
	// undo the stop; the leader answers 409 ErrCodeRolloutEnded instead.
	// A leader from before the field ignores it.
	StartOnly bool `json:"start_only,omitempty"`
	// RetryOf is the id of a rolled-back rollout a person chose to retry.
	// It implies StartOnly, with one exception: the current rollout is
	// that id and rolled back, so the apply starts a new rollout to the
	// target. A stopped or failed rollout cannot be named here: a restage
	// keeps its id, so the id would not tell a second stop from the first.
	RetryOf string `json:"retry_of,omitempty"`
}

// CheckScope accepts the three scopes and nothing else.
func CheckScope(scope string) error {
	switch scope {
	case ScopeAll, ScopeServers, ScopeDataPlane:
		return nil
	}
	return fmt.Errorf("scope: %q is not %q, %q or empty", scope, ScopeServers, ScopeDataPlane)
}

// CheckSignedChecksums checks a SignedChecksums map: empty, or exactly
// checksums.txt and checksums.txt.sig, each by a lower-case hex SHA-256.
func CheckSignedChecksums(files map[string]string) error {
	if len(files) == 0 {
		return nil
	}
	for _, name := range sortedNames(files) {
		if name != release.ChecksumsName && name != release.ChecksumsSigName {
			return fmt.Errorf("signed_checksums: %q is not %s or %s", name, release.ChecksumsName, release.ChecksumsSigName)
		}
		if !SHA256Re.MatchString(files[name]) {
			return fmt.Errorf("signed_checksums[%s]: %q is not 64 lower-case hex digits", name, files[name])
		}
	}
	if len(files) != 2 {
		return fmt.Errorf("signed_checksums names one of %s and %s: the two go together", release.ChecksumsName, release.ChecksumsSigName)
	}
	return nil
}

// IsSignedChecksumsFile says name is checksums.txt or its signature.
func IsSignedChecksumsFile(name string) bool {
	return name == release.ChecksumsName || name == release.ChecksumsSigName
}

// FirecrackerFileRe is a FirecrackerFiles name: firecracker, jailer, the
// guest kernel (firecracker-kernel) or the kernel's build config (the
// kernel's name plus ".config"), for one Linux CPU type.
var FirecrackerFileRe = regexp.MustCompile(`^(firecracker|jailer|firecracker-kernel)_linux_([a-z0-9]+)(\.config)?$`)

// FirecrackerFileArch is a FirecrackerFiles name's CPU type; ok is false
// for any other name (a .config is only the kernel's).
func FirecrackerFileArch(name string) (arch string, ok bool) {
	m := FirecrackerFileRe.FindStringSubmatch(name)
	if m == nil || (m[3] != "" && m[1] != "firecracker-kernel") {
		return "", false
	}
	return m[2], true
}

// firecrackerPartner is the other file of name's pair: firecracker goes
// with jailer, and the kernel with its config. The jailer runs the
// firecracker beside it, and a kernel cannot be checked without its own
// config, so an upgrade swaps both or neither.
func firecrackerPartner(name string) string {
	m := FirecrackerFileRe.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	suffix := "_linux_" + m[2]
	switch {
	case m[1] == "firecracker":
		return "jailer" + suffix
	case m[1] == "jailer":
		return "firecracker" + suffix
	case m[3] != "":
		return "firecracker-kernel" + suffix
	}
	return "firecracker-kernel" + suffix + ".config"
}

// CheckFirecrackerFiles checks a FirecrackerFiles map: each name is one
// of the four files for a Linux CPU type, each hash is lower-case hex, and
// each file comes with the other file of its pair.
func CheckFirecrackerFiles(files map[string]string) error {
	for _, name := range sortedNames(files) {
		if _, ok := FirecrackerFileArch(name); !ok {
			return fmt.Errorf("firecracker_files: %q is not a Firecracker file (firecracker, jailer, firecracker-kernel or its .config, each _linux_<arch>)", name)
		}
		if !SHA256Re.MatchString(files[name]) {
			return fmt.Errorf("firecracker_files[%s]: %q is not 64 lower-case hex digits", name, files[name])
		}
		if p := firecrackerPartner(name); files[p] == "" {
			return fmt.Errorf("firecracker_files names %s but not %s: the two go together", name, p)
		}
	}
	return nil
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DefaultNodeTimeout is the per-node health deadline (eng D6).
const DefaultNodeTimeout = 10 * time.Minute

// Rollout states (§6.6).
const (
	StateStaging     = "staging"
	StateRunning     = "running"
	StatePaused      = "paused"
	StateDone        = "done"
	StateFailed      = "failed"
	StateStopped     = "stopped"
	StateFinalizing  = "finalizing"
	StateFinalized   = "finalized"
	StateRollingBack = "rolling-back"
	StateRolledBack  = "rolled-back"
)

// Rollout directions.
const (
	DirectionUpgrade  = "upgrade"
	DirectionRollback = "rollback"
)

// Per-node states (§6.6).
const (
	NodePending   = "pending"
	NodeStaged    = "staged"
	NodeUpgrading = "upgrading"
	NodeDone      = "done"
	NodeFailed    = "failed"
	NodeManual    = "manual"
	NodeSkipped   = "skipped"
)

// Rollout is the record the leader keeps in Raft, as the API shows it.
// GET ClusterUpgradePath and every command route answer it.
type Rollout struct {
	ID              string `json:"id"`
	State           string `json:"state"`
	Direction       string `json:"direction"`
	TargetVersion   string `json:"target_version"`
	PreviousVersion string `json:"previous_version,omitempty"`
	Source          string `json:"source"`
	// Caller is the principal that ran apply, from the committed record.
	Caller        string    `json:"caller"`
	Hold          bool      `json:"hold,omitempty"`
	Batch         string    `json:"batch"`
	PauseAfter    int       `json:"pause_after,omitempty"`
	NodeTimeout   string    `json:"node_timeout"`
	AllowDowntime bool      `json:"allow_downtime,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// Error is why the rollout is failed or stopped, if it is.
	Error string `json:"error,omitempty"`
	// ActiveVersion is the cluster's active version (§6.5) when this was
	// read: the release it was committed for.
	ActiveVersion string `json:"active_version,omitempty"`
	// ActiveFSMOpsVersion is the active version's FSM op number, the one
	// cross-node writes gate on. It moves only when a new build's op set
	// is finalized, so two builds of one tree share it.
	ActiveFSMOpsVersion int `json:"active_fsm_ops_version,omitempty"`
	// KeepsOperatorCordons is true when the leader keeps a cordon the
	// operator adds while the rollout runs (cluster version 29 and up).
	// When false, it keeps only the cordons that were on when the rollout
	// began, and takes off one added later when it is done with the node.
	KeepsOperatorCordons bool `json:"keeps_operator_cordons,omitempty"`
	// Scope is the nodes the rollout moves: ScopeAll (no value),
	// ScopeServers or ScopeDataPlane. The apply's answer carries it too, so
	// a caller tells a servers-only rollout from the data plane's.
	Scope string `json:"scope,omitempty"`
	// OperatorVersion is the release the customer's operator last
	// reported on ClusterUpgradeOperatorPath; empty when none did. A
	// customer's operator that reads another value reports its own.
	OperatorVersion string        `json:"operator_version,omitempty"`
	Nodes           []RolloutNode `json:"nodes"`
}

// OperatorVersionReport is ClusterUpgradeOperatorPath's body and answer:
// the release of the customer's operator, as its build stamps it
// (internal/version), for example v0.8.0. Changed is true in the answer
// when this report moved the cell's record.
type OperatorVersionReport struct {
	Version string `json:"version"`
	Changed bool   `json:"changed,omitempty"`
}

// ServerSigningStatus is ClusterUpgradeSigningPath's answer.
type ServerSigningStatus struct {
	// On: only servers sign sandbox tokens and cloud-identity tokens.
	On bool `json:"on"`
	// Since is when a token signed the old way, if issued from then on,
	// stopped counting; one issued before counts until it expires, or
	// until OldTokensEnd.
	Since *time.Time `json:"since,omitempty"`
	// OldTokensEnd is when every token signed the old way stopped
	// counting (end-old-tokens), whenever it was issued.
	OldTokensEnd *time.Time `json:"old_tokens_end,omitempty"`
	// ActiveFSMOpsVersion is the active cluster version's op number;
	// NeedsFSMOpsVersion the one servers sign from.
	ActiveFSMOpsVersion int `json:"active_fsm_ops_version"`
	NeedsFSMOpsVersion  int `json:"needs_fsm_ops_version"`
	// Waiting names the live members that report an older version, or
	// none. Before servers sign they may hold it back (Blocked says when);
	// after, they still need upgrading.
	Waiting []string `json:"waiting,omitempty"`
	// Blocked is why the leader does not start it yet, when it does not.
	Blocked string `json:"blocked,omitempty"`
}

// RolloutNode is one node's progress.
type RolloutNode struct {
	NodeID  string `json:"node_id"`
	Role    string `json:"role"`
	Arch    string `json:"arch"`
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	// Order is the node's place in the rollout (servers, then ingress,
	// then workers in batches; the reverse for a rollback).
	Order int `json:"order"`
	// Batch is the worker batch number, from 1; 0 for servers and ingress.
	Batch int `json:"batch,omitempty"`
	// Error is why the node failed, or why it is manual or skipped.
	Error string `json:"error,omitempty"`
	// ManualCommand is the command to run on a manual node.
	ManualCommand string `json:"manual_command,omitempty"`
	// Migrated is true once the node ran its one-way schema migrations
	// at finalize (§6.5); finalized waits for every node.
	Migrated bool `json:"migrated,omitempty"`
	// Operator is true for a node the Kubernetes operator upgrades
	// (C13). While its state is "upgrading", the operator swaps the
	// node's agent image; the node is done once it reports the target.
	Operator  bool      `json:"operator,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LeaderTransferRequest is the body of POST ClusterLeaderTransferPath.
// An empty To lets Raft pick the most up-to-date voter. To is a request,
// not a promise: when Raft times the transfer out, or another caller's
// transfer is still running, the call waits for whichever voter wins.
type LeaderTransferRequest struct {
	To string `json:"to,omitempty"`
}

// LeaderTransferResponse names the leader after the transfer: who leads
// now, which need not be the request's To.
type LeaderTransferResponse struct {
	Leader string `json:"leader"`
	Term   uint64 `json:"term"`
}

// The states of a local operation that callers branch on (the others are
// progress).
const (
	NodeOpPending = "pending"
	NodeOpDone    = "done"
	NodeOpFailed  = "failed"
)

// NodeUpgradeRequest is the body of POST NodeUpgradePath.
type NodeUpgradeRequest struct {
	Version string `json:"version"`
	// Files maps release asset names to SHA-256 for this node's CPU type
	// (and "release.json"), as in ApplyRequest.Files.
	Files map[string]string `json:"files"`
	// Source is SourceRelease (the node downloads from its release URL) or
	// SourceUpload (every file was PUT to NodeUpgradeFilesPath first).
	Source string `json:"source"`
	// Rollback allows a downgrade; with no Files it puts back the *.prev
	// files of the last upgrade (§6.8).
	Rollback         bool   `json:"rollback,omitempty"`
	AllowUnversioned bool   `json:"allow_unversioned,omitempty"`
	HealthTimeout    string `json:"health_timeout,omitempty"`
	// FirecrackerFiles are the KVM backend's files, as in
	// ApplyRequest.FirecrackerFiles: a node too old to know them ignores
	// the field and upgrades as it did.
	FirecrackerFiles map[string]string `json:"firecracker_files,omitempty"`
	// SignedChecksums are as in ApplyRequest.SignedChecksums; with source
	// upload they are uploaded like the files.
	SignedChecksums map[string]string `json:"signed_checksums,omitempty"`
}

// NodeUpgradeResponse is one local upgrade operation.
type NodeUpgradeResponse struct {
	Op string `json:"op"`
	// State is the operation's phase: NodeOpPending while the upgrader is
	// launched but has written no record yet, then the upgrader's own
	// phases (staging, stopping, backup, swapping, host-apply, starting,
	// reverting), ending in NodeOpDone or NodeOpFailed.
	State   string `json:"state"`
	Version string `json:"version"`
	// From is the version the node ran before the operation.
	From string `json:"from,omitempty"`
	// Rollback is true when the operation was a rollback, so
	// `aerolvm upgrade rollback` run twice does not undo its own rollback.
	Rollback bool   `json:"rollback,omitempty"`
	Error    string `json:"error,omitempty"`
	// Kept names the installed Firecracker files the operation left as
	// they are: the node's own builds, which an upgrade never replaces, and
	// the other file of each one's pair.
	Kept      []string  `json:"kept,omitempty"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
