package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Snapshot moves during decommission (plans/kubernetes-v2-architecture.md
// §10.5, the "can be snapshotted" row): a Firecracker sandbox without the
// recreate policy moves with its memory, keeping its running programs.
// Without this it would be stopped at the drain deadline.
//
// The leader's pass, for one sandbox, keeps one executor (I1) as the
// recreate move does: nothing runs it on the target until the placement
// names the target.
//
//  1. release on the source, naming the target: the source stops the VM,
//     which writes its memory snapshot, and fences it (as a recreate move);
//  2. import on the target: the target pulls the sandbox's row and snapshot
//     from the source over the internal mTLS link (FetchMoveBundle), sealed
//     for this target and this incarnation, and puts them in place stopped,
//     held from its stale-ownership sweep;
//  3. one compare-and-swap on the source as owner moves the placement;
//  4. start on the target: the VM resumes from its memory.
//
// A failed import or swap drops the target's copy, and the source's fence
// lapses into a start from its own snapshot (resumeLapsedMove), so the
// sandbox loses nothing but the time the move took. When no swap of the
// move can follow (its import failed, so the pass proposes none, or the
// FSM refused the swap because its handoff was aborted), the leader tells
// the source at once (the resume action) instead of letting it wait out
// the fence: the source ends the fence and makes the same start, with the
// same proof, so the handoff still keeps it to one copy (N3). The resume
// names the move's handoff token, so it ends only that release's fence,
// never one a later pass set; and a start it brought forward goes ahead
// only on an abort that succeeded, else the fence comes back. The
// deadline's pass sends none: its stop follows. A failed start leaves the
// sandbox stopped on the target, where its next start restores it.
//
// A gVisor sandbox moves the same way (C21) between workers that both
// carry CheckpointMovesLabel: the source's stop saves it with runsc, and
// the target rebuilds it after the swap, restoring that checkpoint. Its
// steps before the swap get checkpointMoveBudget; a failed one lapses the
// source into a start from its image (its memory is lost, as before C21).
//
// A confidential Nitro sandbox whose disk key the customer's KMS key wraps
// moves the same way with its disk only (placementMovesDisk; plans/
// security-gaps-m1-m4.md D19): the source's stop keeps the encrypted disk
// and the wrapped key, the import carries both, and the start on the
// target boots the guest cold, which attests again, gets its token from a
// server that checks the document against the placement's confidential
// record, and asks KMS itself to unwrap the key. Nothing in the bundle is
// readable on either host, and no memory moves. The record rides the
// placement: the swap (opReassign) edits the placement in place, so it
// keeps the record, and no worker can write one (peerMayPropose). Its
// target must run confidential guests, the source's build, and the
// source's KMS key and issuer (snapshotTargetFits). Pause and a live move
// of a running VM stay refused: AWS gives a Nitro VM no memory snapshot.

const (
	// PublicInternalMovePath prefixes the source's per-sandbox bundle route.
	PublicInternalMovePath = "/v1/cluster/internal/move/"
	// MoveBundleMediaType is a sealed move bundle.
	MoveBundleMediaType = "application/vnd.aerolvm.move-bundle.v1"
	// importMoveTimeout bounds the target's pull of the bundle: a VM's
	// memory and disks, gigabytes on the internal network.
	importMoveTimeout = 15 * time.Minute
	// moveStartTimeout bounds the target's start after the swap: a restore
	// that copies the sandbox's disk into place first.
	moveStartTimeout = 5 * time.Minute
	// checkpointMoveBudget bounds a gVisor move's steps before the swap:
	// the save and the pull (plan C21: 60 s per sandbox, so a node's
	// decommission deadline fits its moves).
	checkpointMoveBudget = 60 * time.Second
	// CheckpointMovesLabel is the label a worker that moves gVisor
	// sandboxes with their memory carries (SB_GVISOR_CHECKPOINT_MOVES). Its
	// value is the worker's privilege mode: CheckpointMovesSingle or
	// CheckpointMovesSplit. runsc restores a checkpoint only into a spec
	// whose binds have the options the saved one had, and the two modes bind
	// a sandbox's ready socket differently (read-write in single, read-only
	// in split, as the root helper's gate requires), so a gVisor sandbox
	// moves only between workers of one mode (snapshotTargetFits). A
	// leader built before split mode reads a split worker as one that does
	// not move them.
	CheckpointMovesLabel  = "aerolvm.io/gvisor-checkpoint-moves"
	CheckpointMovesSingle = "true"
	CheckpointMovesSplit  = "split"
	// MoveNeedsConversionPrefix starts a source's answer to a KVM
	// sandbox's release when the target the release named cannot load the
	// sandbox's own snapshot format, followed by that format
	// (plans/firecracker-v1.18-kvm.md §4.5). The source stopped and fenced
	// nothing. The sandbox's format can be older than its node's: a VM that
	// still runs the Firecracker it started with, or a stop it made. A
	// leader from before reads it as an error and tries again.
	MoveNeedsConversionPrefix = "needs_conversion: "
	// MoveSnapshotFormatUnknown follows MoveNeedsConversionPrefix for a
	// stopped sandbox whose snapshot's format the source cannot tell: its
	// binary cannot read the state file, or the stop kept no checksum to
	// check the file against. No node can be shown to load it.
	MoveSnapshotFormatUnknown = "unknown"
)

// SnapshotMoveHandler is the worker's half of a snapshot move. It is
// optional: a MoveHandler without it never gets a snapshot move.
type SnapshotMoveHandler interface {
	// ReleaseForSnapshotMove is ReleaseForMove for one sandbox, naming the
	// only node that may pull its bundle. token is the move's handoff
	// token (MoveAction.MoveToken), kept with the fence for ResumeMove.
	// targetFormat is the snapshot format the target's Firecracker writes
	// (MoveAction.TargetSnapshotFormat; "" checks nothing): a KVM sandbox
	// whose own format it cannot load answers MoveNeedsConversionPrefix,
	// and nothing is stopped.
	ReleaseForSnapshotMove(ctx context.Context, id, target, lifetime, token, targetFormat string) string
	// ImportMove pulls id's bundle from source and puts it in place,
	// durably before it answers (a stopped row, or a stored row with rc for
	// a runtime that rebuilds), so a restart before the start loses nothing.
	ImportMove(ctx context.Context, id, source string, rc *MoveRecreate) error
	// DropMove undoes ImportMove when the move does not happen. lifetime
	// is the incarnation the leader moved ("" from an older leader): a
	// late drop must never remove another lifetime's sandbox.
	DropMove(ctx context.Context, id, lifetime string) error
	// StartMoved starts id once the placement names this node. lifetime is
	// the incarnation the leader moved ("" from an older leader): a late
	// start must never run an old import as a newer lifetime. rc is what
	// to rebuild it from, for a runtime that rebuilds rather than restarts.
	StartMoved(ctx context.Context, id, lifetime string, rc *MoveRecreate) error
}

// MoveResumer is the source's half of a snapshot move that failed before
// its swap. It is optional: a worker without it answers the resume action
// with an error, as a worker from before it does ("unknown move action"),
// and its fence lapses as before.
type MoveResumer interface {
	// ResumeMove ends id's move fence now, rather than when it lapses, and
	// starts it again the way a lapsed fence does: only once the leader
	// says this node still owns lifetime and the handoff is aborted. Only
	// the fence of the release that named token: a late resume from an
	// earlier pass never ends a later release's fence. It answers
	// MoveResuming, MoveRunning, or why it does neither.
	ResumeMove(ctx context.Context, id, lifetime, token string) string
}

// A source's answers to the resume action that mean the sandbox runs there
// again, or is about to: the leader then leaves it there for a while
// (moveHold). Any other answer leaves the move as it was before the resume
// action: the next pass tries again.
const (
	// MoveResuming: the fence ended, and the start is on its way.
	MoveResuming = "resuming"
	// MoveRunning: it already runs (a lapsed fence or an earlier resume
	// started it).
	MoveRunning = "running"
)

// moveResumedError is a snapshot move that failed before its swap, whose
// source runs the sandbox again (MoveResuming or MoveRunning).
type moveResumedError struct{ err error }

func (e *moveResumedError) Error() string {
	return e.err.Error() + "; it runs on its source again"
}

func (e *moveResumedError) Unwrap() error { return e.err }

// moveOtherKeysOnlyError is a KMS sandbox's snapshot move that found no
// target, where only workers with another KMS key or issuer than the
// source could take it (otherKMSKeyTakes). Not a failed try: the move
// released nothing, so the pass says it as not moved, and the next pass
// looks again.
type moveOtherKeysOnlyError struct{}

func (*moveOtherKeysOnlyError) Error() string {
	return "only workers with another KMS key or issuer than the source can take it now"
}

// moveNeedsConversionError is a KVM sandbox's snapshot move whose source
// answered MoveNeedsConversionPrefix: no worker that can take it now loads
// the sandbox's own snapshot format (format: "v9.0.0", or
// MoveSnapshotFormatUnknown). The source stopped nothing. Until the
// sandbox runs in a format some worker loads, it does not move: a fresh
// boot on its own node does that (D10, convertBeforeMove). why says why
// that was not done ("" before the leader judged it). Past the deadline
// it stops with the rest.
type moveNeedsConversionError struct {
	source, format, why string
}

func (e *moveNeedsConversionError) Error() string {
	msg := "its snapshot is in format " + e.format + ", which no worker that can take it now loads; it must boot again on " + e.source + " first"
	if e.format == MoveSnapshotFormatUnknown {
		msg = "its snapshot's format is unknown (" + e.source + " cannot read it), so no worker can be shown to load it; it must boot again on " + e.source + " first"
	}
	if e.why != "" {
		msg += ", which is not done: " + e.why
	}
	return msg
}

// moveNoEnvKeyError is a sealed-env sandbox's snapshot move that found no
// target, where no worker reports the env key its sealed env was sealed
// to (envKeyWorkerFor): none could open it, room or not. Like
// moveOtherKeysOnlyError it is not a failed try, as the move released
// nothing: the pass says it as not moved and counts it as not_moved, and
// the next pass looks again (an env key may be on its way to the
// workers). Past the deadline it stops with the rest.
type moveNoEnvKeyError struct{}

func (*moveNoEnvKeyError) Error() string { return "no worker opens its sealed env key" }

// MoveRecreate is RecreateInputs of a moved sandbox's placement, as the
// leader read it: what the target needs to rebuild the sandbox.
type MoveRecreate struct {
	Spec               models.CreateSandboxRequest `json:"spec"`
	Secrets            PlacementSecrets            `json:"secrets"`
	Ports              map[int]ExposedPortRoute    `json:"ports,omitempty"`
	OwnerSinceUnixNano int64                       `json:"owner_since_unix_nano,omitempty"`
}

// moveRecreateFor is p's MoveRecreate, or nil without a spec.
func moveRecreateFor(p Placement) *MoveRecreate {
	spec, sealed, ports, ok := RecreateInputs(p)
	if !ok {
		return nil
	}
	return &MoveRecreate{Spec: spec, Secrets: sealed, Ports: ports, OwnerSinceUnixNano: p.OwnerSinceUnixNano}
}

// MoveBundlePath is the source's route for id's bundle.
func MoveBundlePath(id string) string {
	return PublicInternalMovePath + url.PathEscape(id) + "/bundle"
}

// MoveBundleAAD binds a move bundle to its sandbox, incarnation and target,
// so one sealed for another node, or another incarnation, does not open.
func MoveBundleAAD(id, incarnationID, target string) []byte {
	return []byte("aerolvm-move-v1|" + id + "|" + incarnationID + "|" + target)
}

// placementWantsSnapshotMove reports whether p moves off source with its
// memory: a Firecracker sandbox, or a gVisor one on a source that moves
// those (checkpointMover), without the recreate policy, which decides
// first, and with no external-storage mounts, whose re-attach on the
// target is not designed (C21). A confidential Nitro sandbox moves the
// same way with its disk only (placementMovesDisk).
func placementWantsSnapshotMove(p Placement, source Member) bool {
	if p.IsDeleting() || p.Spec == nil || placementWantsFailoverRecreate(p) || len(p.Spec.Mounts) > 0 {
		return false
	}
	switch strings.TrimSpace(p.Spec.Runtime) {
	case models.RuntimeFirecracker:
		return true
	case models.RuntimeFirecrackerNitro:
		return placementMovesDisk(p)
	case models.RuntimeGvisor:
		return checkpointMover(source)
	}
	return false
}

// placementMovesDisk reports whether p, a Nitro sandbox, moves by its disk
// (plans/security-gaps-m1-m4.md D19): a server recorded it as confidential
// at create (fsm_confidential.go), which no worker can write, and it has
// an AWS role, which a confidential create takes only on a node whose KMS
// key wraps the disk key. Memory never moves: a Nitro VM has none to save.
// The workers check the rest before anything changes (the service's
// confidentialMoveRefusal, the driver's moveManifestRefusal), and a source
// whose sandbox cannot move refuses for good. A direct-mode Nitro sandbox
// has a record but no AWS role (its node refuses identity, and its disk
// key lives only in its guest), so it stays, as before.
func placementMovesDisk(p Placement) bool {
	return p.Confidential && p.Spec != nil && p.Spec.Identity != nil && strings.TrimSpace(p.Spec.Identity.AWSRoleARN) != ""
}

// heartbeatCapacity is m's capacity as its last heartbeat reported it (the
// placement view), or what m already carries when there is none.
func (c *Cluster) heartbeatCapacity(m Member) capacity.Snapshot {
	if got := c.membersWithCapacityFor([]string{m.NodeID}); len(got) == 1 && hasCapacitySnapshot(got[0].Capacity) {
		return got[0].Capacity
	}
	return m.Capacity
}

// checkpointMover reports whether m moves gVisor sandboxes with their
// memory: its capacity reports CheckpointMovesLabel. A worker with the
// switch off (or a build before C21) does not, and its gVisor sandboxes
// take the next §10.5 row.
func checkpointMover(m Member) bool {
	v := m.Capacity.Labels[CheckpointMovesLabel]
	return v == CheckpointMovesSingle || v == CheckpointMovesSplit
}

// checkpointMode is the privilege mode m saves and restores gVisor
// checkpoints in, by its CheckpointMovesLabel.
func checkpointMode(m Member) string {
	if m.Capacity.Labels[CheckpointMovesLabel] == CheckpointMovesSplit {
		return "split"
	}
	return "single"
}

// snapshotTargetFits reports why target cannot restore a VM snapshotted on
// source, or "" when it can: Firecracker restores a snapshot only on the
// same CPU type and Firecracker version, which the same build on the same
// architecture stands for here (a pool is one machine type). A
// confidential sandbox's disk goes only to a node that runs confidential
// guests, and of the same build too: the same build boots the same
// published guest image, whose PCR0 the customer's key policy names.
//
// A KMS sandbox's disk (placementMovesDisk: the sandbox's own record and
// role, never the nodes') goes only to a node with the source's KMS
// fingerprint: a start refuses a disk key wrapped for another key or
// issuer (the driver's confidentialStartMeasure), so any other target
// would cost a stop and a failed import for nothing. A node that reports
// none (an older build, or no KMS key) never matches, the source
// included: unknown is refused, as a refused target costs nothing. Any
// other sandbox ignores fingerprints.
//
// A KVM sandbox's memory goes only to a node whose Firecracker loads the
// source's snapshot format (snapshotFormatRefusal): the same build need not
// mean the same Firecracker (an upgrade that swapped it, an operator's own
// binary).
func snapshotTargetFits(p Placement, source, target Member) string {
	switch {
	case p.Confidential && !target.Capacity.ConfidentialGuests:
		return fmt.Sprintf("target %s runs no confidential guests", target.NodeID)
	case placementMovesDisk(p) && source.Capacity.ConfidentialKMS == "":
		return fmt.Sprintf("the source %s reports no KMS key fingerprint: an older build, or no KMS key", source.NodeID)
	case placementMovesDisk(p) && target.Capacity.ConfidentialKMS == "":
		return fmt.Sprintf("target %s reports no KMS key fingerprint: an older build, or no KMS key", target.NodeID)
	case placementMovesDisk(p) && target.Capacity.ConfidentialKMS != source.Capacity.ConfidentialKMS:
		return fmt.Sprintf("target %s uses another KMS key or issuer than the source", target.NodeID)
	case p.Spec != nil && strings.TrimSpace(p.Spec.Runtime) == models.RuntimeGvisor && !checkpointMover(target):
		return fmt.Sprintf("target %s does not restore gVisor checkpoints", target.NodeID)
	case p.Spec != nil && strings.TrimSpace(p.Spec.Runtime) == models.RuntimeGvisor && checkpointMode(target) != checkpointMode(source):
		return fmt.Sprintf("target %s restores gVisor checkpoints in privilege mode %s, the source saves them in %s", target.NodeID,
			checkpointMode(target), checkpointMode(source))
	case source.Arch != "" && target.Arch != source.Arch:
		return fmt.Sprintf("target %s is %s, the source %s", target.NodeID, target.Arch, source.Arch)
	case source.Version != "" && target.Version != source.Version:
		return fmt.Sprintf("target %s runs %s, the source %s", target.NodeID, target.Version, source.Version)
	}
	return snapshotFormatRefusal(p, source, target)
}

// movesFirecrackerMemory reports whether p's snapshot move carries a KVM
// VM's memory, whose snapshot format a target must load. A Nitro sandbox
// moves its disk only, and a gVisor one its runsc checkpoint.
func movesFirecrackerMemory(p Placement) bool {
	return p.Spec != nil && strings.TrimSpace(p.Spec.Runtime) == models.RuntimeFirecracker && !p.Confidential
}

// snapshotFormatRefusal is why target cannot load the snapshot format of
// p's memory move off source, or "". The format is the source's heartbeat's
// (capacity.Snapshot.FirecrackerSnapshotFormat), or the sandbox's own when
// its source said it is older (releaseSnapshot puts it in source). A target
// that reports none is refused when the source reports one: unknown is
// refused, as for KMS fingerprints, and a refused target costs nothing. A
// source that reports none (an older build, or its probe failed) refuses no
// target here: its own check of the sandbox's format at the release, and
// the target's at the import, decide. So two nodes of a build before the
// field still move between each other, as before.
func snapshotFormatRefusal(p Placement, source, target Member) string {
	if !movesFirecrackerMemory(p) {
		return ""
	}
	want := firecracker.SnapshotFormat(source.Capacity.FirecrackerSnapshotFormat)
	have := firecracker.SnapshotFormat(target.Capacity.FirecrackerSnapshotFormat)
	switch {
	case want == firecracker.SnapshotFormatUnknown:
		return ""
	case have == firecracker.SnapshotFormatUnknown:
		return fmt.Sprintf("target %s reports no Firecracker snapshot format: an older build, or its probe of the binary failed", target.NodeID)
	case !have.CanLoad(want):
		return fmt.Sprintf("target %s's Firecracker writes snapshot format %s and cannot load %s", target.NodeID, have, want)
	}
	return ""
}

// snapshotRestorers answers, for one decommission pass, whether any other
// worker can restore a snapshot taken on source: one that is alive, may own
// sandboxes and is neither drained nor deleted, and that snapshotTargetFits.
// A sandbox no worker can restore does not move (evacuationOf). Whether one
// fits depends only on the sandbox's runtime and whether it is
// confidential, so the fleet is read once per pass and the answer kept per
// pair; the next pass reads it again, and a worker that joined meanwhile
// makes the sandbox movable again.
type snapshotRestorers struct {
	c       *Cluster
	source  Member
	drained map[string]bool
	members []Member
	denied  map[string]bool
	loaded  bool
	why     map[string]string
}

// refusal is why no worker can restore p's snapshot, or "" when one can or
// may.
func (r *snapshotRestorers) refusal(p Placement) string {
	if p.Spec == nil {
		return ""
	}
	rt := strings.TrimSpace(p.Spec.Runtime)
	if p.Confidential {
		rt += "|confidential"
	}
	if placementMovesDisk(p) {
		// A KMS sandbox's answer also rests on the fingerprints, which a
		// confidential one without a role ignores.
		rt += "|kms"
	}
	if why, ok := r.why[rt]; ok {
		return why
	}
	if !r.loaded {
		r.members, r.denied, r.loaded = r.c.membersWithCapacity(), r.c.fsm.deniedNodeSet(), true
	}
	why := "no other worker can take it"
	for _, m := range r.members {
		if m.NodeID == r.source.NodeID || !m.Alive || !CanOwnSandboxRole(m.Role) || r.drained[m.NodeID] || r.denied[m.NodeID] {
			continue
		}
		if m.CapacityStale || !hasCapacitySnapshot(m.Capacity) {
			// Its labels ride its heartbeats, and none is fresh (a new
			// leader has none for its first seconds): judge it by what
			// gossip carries, as if it moved gVisor sandboxes in the
			// source's mode, ran confidential guests under the source's
			// KMS key and wrote the source's snapshot format, as the source
			// does. Never "cannot move" for want of a heartbeat: the move
			// itself checks the target's own.
			m.Capacity.Labels = map[string]string{CheckpointMovesLabel: r.source.Capacity.Labels[CheckpointMovesLabel]}
			m.Capacity.ConfidentialGuests = r.source.Capacity.ConfidentialGuests
			m.Capacity.ConfidentialKMS = r.source.Capacity.ConfidentialKMS
			m.Capacity.FirecrackerSnapshotFormat = r.source.Capacity.FirecrackerSnapshotFormat
		}
		w := snapshotTargetFits(p, r.source, m)
		if w == "" {
			why = ""
			break
		}
		if why == "no other worker can take it" {
			what := "memory"
			if p.Confidential {
				what = "disk"
			}
			why = "no other worker can restore its " + what + " (" + w + ")"
		}
	}
	if r.why == nil {
		r.why = make(map[string]string)
	}
	r.why[rt] = why
	return why
}

// pickSnapshotTarget is the target of p's snapshot move off source, and the
// member the move's actions go to, read with its own fresh capacity. It
// reads leader memory only: it releases, fences and starts nothing, so a
// pick that finds none costs a pass no move (pickMoves). It scans v, the
// pass's view, or the fleet read now when v is nil; the target's own
// check below is always a fresh read.
//
// A KVM sandbox's memory goes first to a worker of the source's own
// snapshot format, then, only when none of those can take it, to any
// worker whose format loads it (a newer minor format): a sandbox moved to
// a newer format writes that format at its next stop, which the source's
// format cannot load again. The second scan runs only when the first finds
// none, as otherKMSKeyTakes does, so a move that finds one pays nothing.
func (c *Cluster) pickSnapshotTarget(p Placement, source Member, v *evacuateView) (PlacementTarget, Member, error) {
	// Only a worker that can restore the snapshot: with any target, a fleet
	// of both gVisor privilege modes failed every move that drew the other
	// mode, though a worker of the source's mode had room.
	restores := func(m Member) bool { return snapshotTargetFits(p, source, m) == "" }
	zone := c.lastKnownZone(source.NodeID)
	format := firecracker.SnapshotFormat(source.Capacity.FirecrackerSnapshotFormat)
	sameFormatFirst := movesFirecrackerMemory(p) && format.CanLoad(format)
	first := restores
	if sameFormatFirst {
		// The same format both ways: each loads what the other writes (the
		// same major and minor; a patch apart is still the same format).
		first = func(m Member) bool {
			have := firecracker.SnapshotFormat(m.Capacity.FirecrackerSnapshotFormat)
			return format.CanLoad(have) && restores(m)
		}
	}
	target, err := c.selectRecreationTargetIn(v, p, zone, first, source.NodeID)
	if sameFormatFirst && errors.Is(err, ErrNoReassignTarget) {
		target, err = c.selectRecreationTargetIn(v, p, zone, restores, source.NodeID)
	}
	if errors.Is(err, ErrNoReassignTarget) && placementMovesDisk(p) && c.otherKMSKeyTakes(p, source, zone, v) {
		return PlacementTarget{}, Member{}, &moveOtherKeysOnlyError{}
	}
	if errors.Is(err, ErrNoReassignTarget) && hasSealedEnv(p.Spec) && !c.envKeyWorkerFor(p, source, v) {
		return PlacementTarget{}, Member{}, &moveNoEnvKeyError{}
	}
	if err != nil {
		return PlacementTarget{}, Member{}, err
	}
	tm, ok := c.gossip.lookupMember(target.NodeID)
	if target.IsSelf {
		tm, ok = c.gossip.selfMember(), true
	}
	if !ok {
		return PlacementTarget{}, Member{}, fmt.Errorf("target %s is not a member", target.NodeID)
	}
	tm.Capacity = c.heartbeatCapacity(tm)
	if why := snapshotTargetFits(p, source, tm); why != "" {
		return PlacementTarget{}, Member{}, errors.New("snapshot move: " + why)
	}
	if why := sealedEnvKeyRefusal(p, tm); why != "" {
		return PlacementTarget{}, Member{}, errors.New("snapshot move: " + why)
	}
	return target, tm, nil
}

// moveSnapshotOne moves pk's sandbox off source by snapshot, to the target
// pickSnapshotTarget picked. resume is whether a move that fails before
// its swap asks the source to start the sandbox again at once
// (resumeSource): not on the deadline's pass, whose stop follows and would
// stop it again.
func (c *Cluster) moveSnapshotOne(ctx context.Context, pk movePick, source Member, resume bool) error {
	p, target, tm := pk.e.p, pk.target, pk.tm
	importTimeout := importMoveTimeout
	pre := ctx
	if p.Spec != nil && strings.TrimSpace(p.Spec.Runtime) == models.RuntimeGvisor {
		var cancel context.CancelFunc
		pre, cancel = context.WithTimeout(ctx, checkpointMoveBudget)
		defer cancel()
		importTimeout = checkpointMoveBudget
	}
	// A sandbox this leader knows needs converting first (D10) skips the
	// handoff, a Raft write, and the release, which holds its lock on the
	// source while it reads the snapshot's format, until the conversion
	// is done (convertBeforeMove).
	if mark, ok := c.conversionMarkFor(source.NodeID, p, time.Now()); ok {
		if !c.ownFormatTargetNow(p, source, mark) {
			if err := c.convertBeforeMove(pre, pk, source, mark, !resume); err != nil {
				return err
			}
		}
		c.forgetConversion(source.NodeID, p)
	}
	// Opened before the release: from here on, a source that takes the
	// sandbox back (its fence lapsed during a slow import) makes the swap
	// below fail, instead of both copies running (N3).
	token, err := c.beginMoveHandoff(pre, p, source.NodeID)
	if err != nil {
		return fmt.Errorf("snapshot move: open the handoff: %w", err)
	}
	target, tm, err = c.releaseSnapshot(pre, p, source, target, tm, token)
	if mark, ok := conversionNeeded(err); ok && movesFirecrackerMemory(p) {
		c.markConversion(source.NodeID, p, mark)
		if err := c.convertBeforeMove(pre, pk, source, mark, !resume); err != nil {
			return err
		}
		// Converted: the sandbox's snapshot is now in its node's format,
		// which the picked target loads. Released toward it, under the
		// handoff already open (nothing aborts one but a source's start
		// of a released sandbox, and this one was not released).
		target, tm, err = c.releaseSnapshot(pre, p, source, pk.target, pk.tm, token)
	}
	if err != nil {
		return err
	}
	drop := func(why error) error {
		c.dropMovedCopy(ctx, tm, p)
		return why
	}
	failed := func(why error) error {
		if !resume {
			return why
		}
		return c.resumeSource(ctx, source, p, token, why)
	}
	ictx, cancel := context.WithTimeout(pre, importTimeout)
	// The recreate inputs go with the import too: a gVisor target stores
	// them with the row, and rebuilds from them itself if its agent
	// restarts before the start (N4). A worker from before ignores them.
	out, err := c.moveCall(ictx, tm, MoveAction{Action: "import", IDs: []string{p.SandboxID}, Source: source.NodeID, Recreate: moveRecreateFor(p)})
	cancel()
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	if err != nil {
		// No swap follows a failed import: this pass proposes none.
		return failed(drop(fmt.Errorf("import on %s: %w", tm.NodeID, err)))
	}
	// The source's word on what it handed off, against the target's on
	// what it took in: a target that took in other records fails the
	// import like any other (fsm_move_audit.go).
	carried, err := c.checkMoveAudit(pre, source, tm.NodeID, p, out.AuditHandoff)
	if err != nil {
		return failed(drop(fmt.Errorf("import on %s: %w", tm.NodeID, err)))
	}
	if err := c.applyCommand(ctx, command{
		Op:                     opReassign,
		SandboxID:              p.SandboxID,
		OwnerNodeID:            target.NodeID,
		OwnerAPIURL:            target.APIURL,
		OwnerDataPlaneHost:     target.DataPlaneHost,
		ExpectedIncarnationID:  strings.TrimSpace(p.IncarnationID),
		ExpectedOwnerNodeID:    source.NodeID,
		ExpectedOwnerNodeIDSet: true,
		ExpectedMoveToken:      token,
		ReassignCause:          reassignCauseFailover,
	}); err != nil {
		err = drop(err)
		if errors.Is(err, ErrMoveHandoffAborted) || errors.Is(err, ErrRestoredRowFrozen) {
			// The FSM refused the swap: its token is gone, or a restore
			// froze the row since the pass read it (restored_frozen.go), so
			// it can never land. Any other error may still commit (a lost
			// leadership): then the source waits out its fence, as before.
			return failed(err)
		}
		return err
	}
	// The move happened: record what it carried, as the source said.
	c.recordMoveAudit(ctx, p, carried)
	// After the swap: not cut short by a gVisor move's budget. The target
	// holds the sandbox durably from its import on (a stopped row, or a
	// stored checkpoint row), so a start that fails, the target's agent
	// restarting say, is tried again here. If every try fails, or this
	// leader dies first, the target starts it itself: its import armed a
	// check that does once the placement names it (Service.checkMovedIn).
	sctx, cancel := context.WithTimeout(ctx, moveStartTimeout)
	defer cancel()
	for attempt := 1; ; attempt++ {
		out, err = c.moveCall(sctx, tm, MoveAction{Action: "start-moved", IDs: []string{p.SandboxID}, Incarnations: moveLifetime(p), Recreate: moveRecreateFor(p)})
		if err == nil && out.Error != "" {
			err = errors.New(out.Error)
		}
		if err == nil {
			return nil
		}
		if attempt == moveStartAttempts || !waitOrDone(sctx, time.Duration(attempt)*moveStartRetryDelay) {
			break
		}
	}
	c.logger.Warn("cluster: snapshot move: moved, but the start on the target failed; the target's own check starts it", "sandbox_id", p.SandboxID, "target", tm.NodeID, "err", err)
	return nil
}

// releaseSnapshot releases p on source for its snapshot move to target (tm,
// read with its fresh capacity), and returns the target the release named.
// For a KVM sandbox the release names the target's snapshot format, and
// the source checks the sandbox's own format against it before it stops
// anything. A sandbox older than its node (a VM that still runs the
// Firecracker it started with, or a stop it made) may need a target of an
// older format: on MoveNeedsConversionPrefix with a format, the target is
// picked once more for that format, over the fleet as read now, and
// released toward. When none can take it, or the format is unknown, the
// move ends with moveNeedsConversionError, and nothing was stopped.
func (c *Cluster) releaseSnapshot(ctx context.Context, p Placement, source Member, target PlacementTarget, tm Member, token string) (PlacementTarget, Member, error) {
	for retargeted := false; ; retargeted = true {
		rctx, cancel := context.WithTimeout(ctx, moveStepTimeout)
		release := releaseAction("release-snapshot", p)
		release.Target = target.NodeID
		release.MoveToken = token
		if movesFirecrackerMemory(p) {
			release.TargetSnapshotFormat = tm.Capacity.FirecrackerSnapshotFormat
		}
		out, err := c.moveCall(rctx, source, release)
		cancel()
		if err != nil {
			return target, tm, err
		}
		r := out.Results[p.SandboxID]
		if r == "released" {
			return target, tm, nil
		}
		if r == MoveConverting {
			// A conversion runs there, or is part way through: it must
			// end first, whatever the target (moveSnapshotOne).
			return target, tm, &moveConvertingError{source: source.NodeID}
		}
		own, ok := strings.CutPrefix(r, MoveNeedsConversionPrefix)
		if !ok {
			return target, tm, releaseRefusal(source.NodeID, r)
		}
		own = strings.TrimSpace(own)
		needs := &moveNeedsConversionError{source: source.NodeID, format: own}
		if retargeted || own == "" || own == MoveSnapshotFormatUnknown {
			return target, tm, needs
		}
		// The sandbox's own format stands in for its node's, for this
		// sandbox only: a worker that loads it may load nothing else the
		// source writes.
		older := source
		older.Capacity.FirecrackerSnapshotFormat = own
		next, nm, err := c.pickSnapshotTarget(p, older, nil)
		if err != nil {
			c.logger.Info("cluster: snapshot move: no worker that can take the sandbox loads its own snapshot format",
				"sandbox_id", p.SandboxID, "source", source.NodeID, "snapshot_format", own, "err", err)
			return target, tm, needs
		}
		c.logger.Info("cluster: snapshot move: the sandbox's snapshot is older than its node; moving it to a worker that loads it",
			"sandbox_id", p.SandboxID, "source", source.NodeID, "snapshot_format", own, "first_target", target.NodeID, "target", next.NodeID)
		target, tm = next, nm
	}
}

// otherKMSKeyTakes reports whether a worker with another KMS fingerprint
// than the source's could take KMS sandbox p, were it not for that: the
// pick pickSnapshotTarget made, again, with only the fingerprint match left
// out, and only over workers that report a fingerprint (one that reports
// none may be an older build: its key is unknown, not another). Its answer
// only says why p does not move; it never becomes a target. Run only after
// the first pick found none, so a move that finds a target pays nothing
// for it. It scans the same view as that pick (nil: the fleet read now).
func (c *Cluster) otherKMSKeyTakes(p Placement, source Member, zone string, v *evacuateView) bool {
	other := func(m Member) bool {
		kms := m.Capacity.ConfidentialKMS
		if kms == "" || kms == source.Capacity.ConfidentialKMS {
			return false
		}
		m.Capacity.ConfidentialKMS = source.Capacity.ConfidentialKMS
		return snapshotTargetFits(p, source, m) == ""
	}
	_, err := c.selectRecreationTargetIn(v, p, zone, other, source.NodeID)
	return err == nil
}

// sealedEnvKeyRefusal is why target cannot open p's sealed env, or "": a
// sandbox whose spec has a sealed env goes only to a node that reports
// the fingerprint of the env key its box was sealed to
// (capacity.Snapshot.ConfidentialEnvKey). Such a node refuses a box
// sealed to another key when the manifest arrives, so any other target
// costs a stop and a cold start for nothing. A node that reports none (an
// older build) never matches, as for the KMS fingerprint
// (snapshotTargetFits). The move's scan keeps only such nodes already
// (confidentialFits), but it may read the pass's view (evacuateView).
// This checks the target as read fresh, so a heartbeat that came in after
// the view was read, with another key or none, is still caught. Not part
// of snapshotTargetFits: a sandbox no worker opens is still movable, and
// says so (moveNoEnvKeyError), not stopped as one no worker can restore.
func sealedEnvKeyRefusal(p Placement, target Member) string {
	if !hasSealedEnv(p.Spec) {
		return ""
	}
	want := capacity.ConfidentialEnvKeyFingerprint(p.Spec.SealedEnvKeyARN())
	switch {
	case want == "":
		// A header that does not parse: the scan named no key either,
		// and the target's own check refuses the box.
		return ""
	case target.Capacity.ConfidentialEnvKey == "":
		return fmt.Sprintf("target %s reports no env key fingerprint: an older build, or no env key", target.NodeID)
	case target.Capacity.ConfidentialEnvKey != want:
		return fmt.Sprintf("target %s opens env sealed to another env key", target.NodeID)
	}
	return ""
}

// envKeyWorkerFor reports whether some worker other than source may open
// p's sealed env: alive, may own sandboxes, neither drained nor denied,
// and reporting the env key its box was sealed to. One with no fresh
// heartbeat counts too: its key is unknown now, not another, so the pass
// does not say that none opens it. One that reports no fingerprint (an
// older build) does not count: placement never picks it. Run only after
// p's pick found no target, so a move that finds one pays nothing for it.
// It scans the same view as that pick, as otherKMSKeyTakes does (nil: the
// fleet read now): a pass then reads the members once, not once more per
// sealed-env sandbox no worker can take.
func (c *Cluster) envKeyWorkerFor(p Placement, source Member, v *evacuateView) bool {
	want := capacity.ConfidentialEnvKeyFingerprint(p.Spec.SealedEnvKeyARN())
	if want == "" {
		return true
	}
	var members []Member
	var drained, denied map[string]bool
	if v != nil {
		members, drained, denied = v.members, v.drained, v.denied
	} else {
		members, drained, denied = c.membersWithCapacity(), c.fsm.drainedNodesSnapshot(), c.fsm.deniedNodeSet()
	}
	for _, m := range members {
		if m.NodeID == source.NodeID || !m.Alive || !CanOwnSandboxRole(m.Role) || drained[m.NodeID] || denied[m.NodeID] {
			continue
		}
		if m.CapacityStale || !hasCapacitySnapshot(m.Capacity) || m.Capacity.ConfidentialEnvKey == want {
			return true
		}
	}
	return false
}

// dropMovedCopy asks the target tm to drop its copy of p after a snapshot
// move that failed; a drop that fails is logged. Its own time, but the
// pass's values: the drop carries the evacuate's call like every other
// move action (R2a), so the target's record of it matches the action log.
func (c *Cluster) dropMovedCopy(ctx context.Context, tm Member, p Placement) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), moveStepTimeout)
	defer cancel()
	if _, err := c.moveCall(dctx, tm, MoveAction{Action: "drop", IDs: []string{p.SandboxID}, Incarnations: moveLifetime(p)}); err != nil {
		c.logger.Warn("cluster: snapshot move: the target's copy was not dropped", "sandbox_id", p.SandboxID, "target", tm.NodeID, "err", err)
	}
}

// resumeSource asks source to start p again at once, after a snapshot move
// that failed (why) and can no longer swap, instead of when its fence
// lapses. Only for a move that opened a handoff (token): the resume names
// it, so the source ends only this release's fence, never a later pass's,
// and the source's start aborts it, so a swap of this move cannot land
// beside it (N3). Without a handoff the source's start would rest on the
// ownership read alone, so it waits out its fence as before.
// Best effort: a source that does not answer, or is older, lapses as
// before. why comes back wrapped in moveResumedError when the source runs
// the sandbox again.
func (c *Cluster) resumeSource(ctx context.Context, source Member, p Placement, token string, why error) error {
	if token == "" {
		return why
	}
	// Its own time: the pass's may be up, and the source answers before it
	// starts anything (the start runs on its own). The pass's values stay:
	// the resume carries the evacuate's call (R2a).
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), moveStepTimeout)
	defer cancel()
	out, err := c.moveCall(rctx, source, MoveAction{Action: "resume", IDs: []string{p.SandboxID}, Incarnations: moveLifetime(p), MoveToken: token})
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	answer := out.Results[p.SandboxID]
	if err == nil && (answer == MoveResuming || answer == MoveRunning) {
		c.logger.Info("cluster: snapshot move: failed before the swap; the source starts the sandbox again now", "sandbox_id", p.SandboxID, "source", source.NodeID, "answer", answer)
		return &moveResumedError{err: why}
	}
	c.logger.Info("cluster: snapshot move: failed before the swap; the source starts the sandbox again when its fence lapses", "sandbox_id", p.SandboxID, "source", source.NodeID, "answer", answer, "err", err)
	return why
}

// moveLifetime names the lifetime the leader is moving, for the target's
// drop and start (MoveAction.Incarnations): a target checks it against its
// import and the placement, so a late call from an old move cannot drop or
// start another lifetime with the same id. A worker from before ignores it.
func moveLifetime(p Placement) map[string]string {
	inc := strings.TrimSpace(p.IncarnationID)
	if inc == "" {
		return nil
	}
	return map[string]string{p.SandboxID: inc}
}

// waitOrDone waits d, or until ctx ends: false when ctx ended first.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// moveStartAttempts and moveStartRetryDelay space the leader's tries of a
// moved sandbox's start on its target (the delay grows by itself each
// try). A var for tests.
var (
	moveStartAttempts   = 3
	moveStartRetryDelay = 5 * time.Second
)

// runSnapshotMoveAction runs a snapshot move's actions on a worker whose
// MoveHandler has the snapshot half.
func runSnapshotMoveAction(ctx context.Context, h MoveHandler, a MoveAction) (MoveActionResult, error) {
	sh, ok := h.(SnapshotMoveHandler)
	if !ok {
		return MoveActionResult{}, errors.New("this node cannot move sandboxes by snapshot")
	}
	if len(a.IDs) != 1 || strings.TrimSpace(a.IDs[0]) == "" {
		return MoveActionResult{}, errors.New(a.Action + " takes one sandbox")
	}
	id := strings.TrimSpace(a.IDs[0])
	// The id becomes a host path on this worker (the runtime's state dir,
	// sockets, logs, a WASM checkpoint). The leader sends only ids it
	// placed, and each driver checks the id again before it builds a path,
	// but code scanning cannot see those hand-written checks
	// (go/path-injection): refuse a malformed id here, where it enters,
	// before any handler sees it.
	if err := models.ValidateSandboxID(id); err != nil {
		return MoveActionResult{}, fmt.Errorf("%s: %w", a.Action, err)
	}
	var err error
	switch a.Action {
	case "release-snapshot":
		if strings.TrimSpace(a.Target) == "" {
			return MoveActionResult{}, errors.New("release-snapshot needs the target")
		}
		return MoveActionResult{Results: map[string]string{id: sh.ReleaseForSnapshotMove(ctx, id, strings.TrimSpace(a.Target), a.Incarnations[id],
			strings.TrimSpace(a.MoveToken), strings.TrimSpace(a.TargetSnapshotFormat))}}, nil
	case "import":
		if strings.TrimSpace(a.Source) == "" {
			return MoveActionResult{}, errors.New("import needs the source")
		}
		err = sh.ImportMove(ctx, id, strings.TrimSpace(a.Source), a.Recreate)
		if err == nil {
			if r, ok := h.(MoveAuditReporter); ok {
				if got, known := r.ImportedAudit(id, strings.TrimSpace(a.Source)); known && got != nil {
					return MoveActionResult{AuditHandoff: got}, nil
				}
			}
		}
	case "drop":
		err = sh.DropMove(ctx, id, strings.TrimSpace(a.Incarnations[id]))
	case "start-moved":
		err = sh.StartMoved(ctx, id, strings.TrimSpace(a.Incarnations[id]), a.Recreate)
	case "audit-handoff":
		r, ok := h.(MoveAuditReporter)
		if !ok {
			return MoveActionResult{}, errors.New("this node cannot report its audit handoffs")
		}
		got, known := r.HandedOffAudit(id, strings.TrimSpace(a.Target), strings.TrimSpace(a.Incarnations[id]))
		if !known {
			// No word on this release: the leader records no summary, and
			// the move goes on, rather than compare against another export.
			return MoveActionResult{}, errors.New("this node has no word on that export")
		}
		return MoveActionResult{AuditHandoff: got}, nil
	case "resume":
		r, ok := h.(MoveResumer)
		if !ok {
			return MoveActionResult{}, errors.New("this node cannot resume a move")
		}
		return MoveActionResult{Results: map[string]string{id: r.ResumeMove(ctx, id, strings.TrimSpace(a.Incarnations[id]), strings.TrimSpace(a.MoveToken))}}, nil
	case "convert":
		cv, ok := h.(SnapshotFormatConverter)
		if !ok {
			return MoveActionResult{}, errors.New("this node cannot convert a snapshot's format")
		}
		return MoveActionResult{Results: map[string]string{id: cv.ConvertForMove(ctx, id, strings.TrimSpace(a.Incarnations[id]))}}, nil
	}
	if err != nil {
		return MoveActionResult{Error: err.Error()}, nil
	}
	return MoveActionResult{}, nil
}

// moveBundlePeer is what FetchMoveBundle needs of a cluster role.
type moveBundlePeer interface {
	LookupMember(id string) (Member, bool)
	PeerDialMember(m Member) (*http.Client, string, error)
	SelfNodeID() string
}

// FetchMoveBundle streams sandboxID's sealed move bundle from source into w.
func FetchMoveBundle(ctx context.Context, c Client, source, sandboxID string, w io.Writer) error {
	p, ok := c.(moveBundlePeer)
	if !ok {
		return ErrPeerInternalURLRequired
	}
	m, ok := p.LookupMember(source)
	if !ok || !m.Alive {
		return fmt.Errorf("cluster: move source %s is not a live member", source)
	}
	client, base, err := p.PeerDialMember(m)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+MoveBundlePath(sandboxID), nil)
	if err != nil {
		return err
	}
	SetPeerNodeIDHeader(req, p.SelfNodeID())
	if pat := wasmMigratePAT(c); pat != "" {
		setPeerPAT(req, pat)
	}
	// A VM's memory and disks take as long as ctx allows (importMoveTimeout,
	// or a gVisor move's budget), not the internal client's per-call limit,
	// which is for control-plane calls: with it, every Firecracker move's
	// pull was cut off mid-stream (F35, p5-move-5).
	streaming := *client
	streaming.Timeout = 0
	resp, err := DoPeer(&streaming, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return statusError{status: resp.StatusCode, message: strings.TrimSpace(string(msg))}
	}
	_, err = io.Copy(w, resp.Body)
	return err
}
