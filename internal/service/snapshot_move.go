package service

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Snapshot moves, the worker's half (plans/kubernetes-v2-architecture.md
// §10.5; the leader's half and the order of steps are in
// internal/cluster/snapshot_move.go). A Firecracker sandbox moves with its
// memory: the source stops it, which writes its snapshot, and the target
// pulls a bundle, the sandbox's row and that snapshot, sealed with the
// cluster's key for this target and this incarnation. The row carries what
// the restored VM still holds: its toolbox token, so the target can adopt
// the guest it resumes.
//
// A gVisor sandbox moves the same way (C21) where SB_GVISOR_CHECKPOINT_MOVES
// is on: the source's stop saves it with runsc checkpoint first, and the
// target, which has no container to start, stores the bundle's row (sealed,
// in moved_in_rows) until the swap and then rebuilds the sandbox as a
// failover recreate does, from the placement, with the row's identity and
// the runtime restoring the checkpoint instead of booting
// (startCheckpointMoved).
//
// What the target took in is durable from the moment it acknowledges the
// import (review N4): a Firecracker sandbox's stopped row, or a gVisor
// sandbox's stored row with the leader's recreate inputs. The import also
// arms a move-in check on this agent (checkMovedIn), and an agent restart
// arms it again at boot (resumeMovedIn): it starts the sandbox once the
// placement names this node, or drops the import once the move's time is
// up, so a leader that dies after the swap, or whose drop fails, leaves
// nothing stopped or staged for good. Before, the gVisor row lived only in
// memory, and a restart between the import and the start lost the sandbox
// while the leader still counted it as moved.

// snapshotMover is a runtime that can carry a stopped sandbox's memory to
// another worker: the Firecracker driver, and the containerd driver for
// gVisor sandboxes.
type snapshotMover interface {
	ExportSandboxSnapshot(ctx context.Context, sandboxID string, w io.Writer) error
	ImportSandboxSnapshot(ctx context.Context, sandboxID string, r io.Reader) error
	DropImportedSnapshot(ctx context.Context, sandboxID string) error
}

const (
	// moveBundleVersion 2 adds the audit section after the row
	// (audit_move_carry.go). Both ends of a move run one build
	// (snapshotTargetFits), and an older target refuses the bundle.
	moveBundleVersion = 2
	// statusReasonMovedIn is an imported row's reason until its start.
	statusReasonMovedIn = "moved"
	// maxMoveRow bounds the row at the head of a bundle.
	maxMoveRow = 1 << 20
)

// defaultMoveInFenceTTL holds an imported row from the stale-ownership
// sweep: the placement names the source until the swap, moments later.
// Past it, the move-in check (checkMovedIn) drops an import whose move
// never happened. A Service's own is moveTimings.inFence.
const defaultMoveInFenceTTL = 30 * time.Minute

var (
	// ErrMoveNotForThisNode: a bundle asked for by a node the move does not
	// name, or for a sandbox no move released.
	ErrMoveNotForThisNode = errors.New("no snapshot move of this sandbox names this node")
	// ErrNotSnapshotMovable: a sandbox a snapshot move does not take. A
	// release answers it as a refusal for good (runtime.ErrNotMovable): this
	// worker's runtimes and the sandbox's mounts do not change between the
	// leader's passes.
	ErrNotSnapshotMovable = runtime.NotMovable("only a Firecracker sandbox, or a gVisor one where checkpoint moves are on, without external-storage mounts moves with its memory")
)

// moveRow is the row a bundle carries: the API's view of the sandbox and
// the fields it does not show.
type moveRow struct {
	Version             int            `json:"version"`
	Sandbox             models.Sandbox `json:"sandbox"`
	ToolboxToken        string         `json:"toolbox_token"`
	CreateRequestDigest string         `json:"create_request_digest,omitempty"`
	AuditIncarnationID  string         `json:"audit_incarnation_id,omitempty"`
	TokensNotBefore     int64          `json:"tokens_not_before,omitempty"`
	OwnerRef            string         `json:"owner_ref,omitempty"`
}

// moveTargets is, per sandbox released for a snapshot move, the only node
// that may pull its bundle.
type moveTargets struct {
	mu     sync.Mutex
	target map[string]string
}

func (m *moveTargets) set(id, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.target == nil {
		m.target = make(map[string]string)
	}
	m.target[id] = target
}

func (m *moveTargets) get(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.target[id]
}

func (m *moveTargets) clear(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.target, id)
}

// take claims id's bundle for peer: true, and the target gone, only when
// peer is the target the release named. One lock for the check and the
// claim, so two pulls never both pass.
func (m *moveTargets) take(id, peer string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.target[id]; t == "" || t != peer {
		return false
	}
	delete(m.target, id)
	return true
}

// movedInRecord is what a gVisor checkpoint move's target stores from its
// import until the start after the swap: the row the bundle carried and the
// leader's recreate inputs (nil from a leader from before them), so a
// restarted agent can rebuild the sandbox itself (resumeMovedIn).
type movedInRecord struct {
	Row      moveRow               `json:"row"`
	Recreate *cluster.MoveRecreate `json:"recreate,omitempty"`
}

// movedInAAD binds a stored record to its sandbox.
func movedInAAD(id string) []byte { return []byte("aerolvm-moved-in-v1|" + id) }

// putMovedIn stores id's record, sealed: the row holds the toolbox token.
func (s *Service) putMovedIn(ctx context.Context, id string, rec movedInRecord) error {
	ring := s.dataRing()
	if ring == nil {
		return errors.New("no cluster key to seal the moved row with")
	}
	raw, err := json.Marshal(rec)
	var sealed []byte
	if err == nil {
		sealed, err = ring.EncryptWithAAD(raw, movedInAAD(id))
	}
	if err == nil {
		err = s.store.PutMovedInRow(ctx, id, sealed, time.Now())
	}
	return err
}

// loadMovedIn is id's stored record. ok is false when there is none; a
// record that does not open is an error.
func (s *Service) loadMovedIn(ctx context.Context, id string) (rec movedInRecord, importedAt time.Time, ok bool, err error) {
	stored, err := s.store.GetMovedInRow(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return movedInRecord{}, time.Time{}, false, nil
	}
	if err != nil {
		return movedInRecord{}, time.Time{}, false, err
	}
	ring := s.dataRing()
	if ring == nil {
		return movedInRecord{}, stored.ImportedAt, true, errors.New("no cluster key to open the moved row with")
	}
	raw, err := ring.DecryptWithAAD(stored.Sealed, movedInAAD(id))
	if err == nil {
		err = json.Unmarshal(raw, &rec)
	}
	if err != nil {
		return movedInRecord{}, stored.ImportedAt, true, fmt.Errorf("moved row of %s: %w", id, err)
	}
	return rec, stored.ImportedAt, true, nil
}

// awaitingMovedStart reports whether sb is a Firecracker row a move
// imported here that has not started yet: stopped as moved in (a start
// that failed leaves it so, start_failure.go), or in error, as an older
// build left it after a start that failed (the reason is kept).
func awaitingMovedStart(sb *models.Sandbox) bool {
	return sb != nil && sb.StatusReason == statusReasonMovedIn &&
		(sb.Status == models.SandboxStatusStopped || sb.Status == models.SandboxStatusError)
}

// movedInHeld reports whether sb, a row a snapshot move imported here, is
// held from the stale-ownership sweep: the placement names its source until
// the swap. This process's hold, or for a process that restarted since,
// the row's own (stopped, moved in, within the move's time).
func (s *Service) movedInHeld(sb *models.Sandbox, now time.Time) bool {
	if s.movesIn.held(sb.ID, now) {
		return true
	}
	return awaitingMovedStart(sb) &&
		now.Before(sb.UpdatedAt.Add(s.moveTimings.inFence()))
}

// dropImportEverywhere drops id's import from every runtime that takes
// one, for an import that failed before its row named the runtime.
func (s *Service) dropImportEverywhere(id string) {
	for _, rt := range []any{s.firecracker, s.docker} {
		if m, ok := rt.(snapshotMover); ok {
			_ = m.DropImportedSnapshot(context.Background(), id)
		}
	}
}

// isCheckpointMovable reports whether sb is a gVisor sandbox this worker
// moves with its memory.
func (s *Service) isCheckpointMovable(sb *models.Sandbox) bool {
	return sb != nil && s.cfg.GvisorCheckpointMoves && sb.Runtime == models.RuntimeGvisor
}

// snapshotMoverFor is the runtime that moves sb with its memory, or, for a
// confidential sandbox whose disk key KMS wraps, with its disk only.
func (s *Service) snapshotMoverFor(sb *models.Sandbox) (snapshotMover, error) {
	var rt any
	switch {
	// A Nitro VM has no memory snapshot to move; a confidential one moves
	// its stopped disk and the wrapped key (confidential.go). One whose key
	// lives only in its guest does not move.
	case s.isConfidentialSandbox(sb):
		if s.confidentialStopsOff(sb) {
			return nil, errConfidentialNotMovable
		}
		rt = s.firecracker
	// KVM only: a direct-mode Nitro VM does not move.
	case sb != nil && sb.Runtime == models.RuntimeFirecracker:
		if s.firecracker != nil {
			rt = s.firecracker
		}
	case s.isCheckpointMovable(sb):
		// The containerd driver; the Docker engine moves no gVisor
		// sandbox this way.
		if r, err := s.runtimeForSandbox(sb); err == nil {
			rt = r
		}
	}
	if m, ok := rt.(snapshotMover); ok {
		return m, nil
	}
	return nil, ErrNotSnapshotMovable
}

// ReleaseForSnapshotMove stops and fences id, as ReleaseForMove does, and
// names target as the only node that may pull its bundle. lifetime is the
// incarnation the leader chose to move, as for ReleaseForMove (R10). token
// is the move's handoff token: the fence keeps it, so only a resume for
// this release ends it early (ResumeMove). targetFormat is the snapshot
// format the target's Firecracker writes: a KVM sandbox whose own format
// it cannot load answers cluster.MoveNeedsConversionPrefix, and nothing is
// stopped or fenced (moveFormatAnswer).
func (s *Service) ReleaseForSnapshotMove(ctx context.Context, id, target, lifetime, token, targetFormat string) string {
	id, target = strings.TrimSpace(id), strings.TrimSpace(target)
	sb, err := s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return MoveGone
	}
	if err != nil {
		return "error: " + err.Error()
	}
	if _, err := s.snapshotMoverFor(sb); err != nil {
		return moveErrorAnswer(err)
	}
	// External-storage mounts are not re-attached on the target (as for C21).
	raw, err := s.store.GetMounts(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "error: " + err.Error()
	}
	if len(raw) > 0 && string(raw) != "null" && string(raw) != "[]" {
		return moveErrorAnswer(ErrNotSnapshotMovable)
	}
	// Before the stop: a disk move the target would refuse for want of the
	// server's record should not cost the sandbox a stop and a start. Only
	// the leader's "no record" is a refusal for good; the rest is retried.
	if s.isConfidentialSandbox(sb) {
		if err := s.confidentialMoveRefusal(ctx, id); err != nil {
			return moveErrorAnswer(err)
		}
	}
	if s.isCheckpointMovable(sb) {
		// Only a running gVisor sandbox has memory to save, unless an
		// earlier release saved it and still holds it.
		if sb.Status != models.SandboxStatusStarted && !s.moveFenced(id) {
			return "error: a stopped gVisor sandbox has no memory to move"
		}
		ctx = runtime.WithCheckpoint(ctx)
	}
	s.moveTargets.set(id, target)
	out := s.stopOne(ctx, id, lifetime, releaseForSnapshot, token, strings.TrimSpace(targetFormat))
	if out != MoveReleased {
		s.moveTargets.clear(id)
	}
	return out
}

// ExportMove writes id's bundle, sealed for peer, to w. Only the target the
// release named may have it, and only while the sandbox is released here.
func (s *Service) ExportMove(ctx context.Context, id, peer string, w io.Writer) error {
	id = strings.TrimSpace(id)
	target := strings.TrimSpace(peer)
	// A bundle goes out once, so the target is claimed here, before a byte
	// is written. Cleared at the end instead, the importer could finish
	// reading before the export returned, and a second pull right after it
	// still found the target and got the bundle again.
	if !s.moveFenced(id) || !s.moveTargets.take(id, target) {
		return ErrMoveNotForThisNode
	}
	inc, err := s.ownedIncarnation(ctx, id)
	if err != nil {
		return err
	}
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	sb, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if sb.Status != models.SandboxStatusStopped {
		// A state that can pass (its stop has not landed), not
		// ErrNotSnapshotMovable, which says the move can never happen.
		return fmt.Errorf("export %s: it is %s, not stopped for the move", id, sb.Status)
	}
	mover, err := s.snapshotMoverFor(sb)
	if err != nil {
		return fmt.Errorf("export %s: %w", id, err)
	}
	// After the stop, so the sandbox writes no more evidence here; once per
	// release, as the bundle goes out once (audit_move_carry.go).
	var audit moveAudit
	if s.moveCarriesAudit(sb) {
		if audit, err = s.handOffAudit(ctx, sb, inc, target); err != nil {
			return fmt.Errorf("export %s: hand off its audit records: %w", id, err)
		}
	} else {
		// Nothing carried, and the leader's compare must hear so for this
		// release, not what an earlier export of the sandbox handed off.
		s.moveAudits.handed(id, moveAuditEntry{peer: target, incarnation: inc})
	}
	// A move bundle carries a sandbox's disk and secrets from one worker to
	// another: both hold the data ring, and nothing between them opens it.
	sw, err := secrets.NewSealWriter(w, s.dataRing(), cluster.MoveBundleAAD(id, inc, target))
	if err != nil {
		return err
	}
	if err := writeMoveRow(sw, moveRow{
		Version: moveBundleVersion, Sandbox: *sb, ToolboxToken: sb.ToolboxToken,
		CreateRequestDigest: sb.CreateRequestDigest, AuditIncarnationID: sb.AuditIncarnationID,
		TokensNotBefore: sb.TokensNotBefore, OwnerRef: sb.OwnerRef,
	}); err != nil {
		return err
	}
	if err := writeMoveAudit(sw, audit); err != nil {
		return err
	}
	if err := mover.ExportSandboxSnapshot(ctx, id, sw); err != nil {
		return err
	}
	return sw.Close()
}

// ownedIncarnation is id's placement incarnation while this node owns it,
// read from the leader: a worker's own view lags a reassign, and the target
// asks just after one (StartMoved; p5-move-7 refused its own sandbox).
func (s *Service) ownedIncarnation(ctx context.Context, id string) (string, error) {
	c := s.Cluster()
	if c == nil {
		return "", errors.New("snapshot moves need cluster mode")
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return "", fmt.Errorf("%s: read its placement: %w", id, err)
	}
	p, ok := got[id]
	if !ok || strings.TrimSpace(p.OwnerNodeID) != c.SelfNodeID() {
		return "", fmt.Errorf("%s: this node does not own it", id)
	}
	return strings.TrimSpace(p.IncarnationID), nil
}

func writeMoveRow(w io.Writer, row moveRow) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(raw)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readMoveRow(r io.Reader) (moveRow, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return moveRow{}, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > maxMoveRow {
		return moveRow{}, errors.New("bad row length")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return moveRow{}, err
	}
	var row moveRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return moveRow{}, err
	}
	return row, nil
}

// ImportMove pulls id's bundle from source and puts the sandbox in place
// here, stopped, held from the stale-ownership sweep until the placement
// names this node, durably before it answers: a gVisor sandbox's row is
// stored with rc, the leader's recreate inputs (N4). Nothing stays behind
// when it fails.
func (s *Service) ImportMove(ctx context.Context, id, source string, rc *cluster.MoveRecreate) (err error) {
	id, source = strings.TrimSpace(id), strings.TrimSpace(source)
	var lifetime string
	defer func() {
		// The leader gets the error in its answer, but this node is where
		// the refusal happened, and its own log said nothing of it. Only
		// the ids and the error: never anything read from the bundle.
		if err != nil && s.logger != nil {
			s.logger.Warn("cluster: a sandbox moving here was not imported", "sandbox_id", id, "lifetime", lifetime, "source", source, "err", err)
		}
	}()
	c := s.Cluster()
	if c == nil {
		return errors.New("snapshot moves need cluster mode")
	}
	p, ok := c.PlacementOf(id)
	lifetime = strings.TrimSpace(p.IncarnationID)
	if !ok || strings.TrimSpace(p.OwnerNodeID) != source {
		return fmt.Errorf("import %s: the placement does not name %s", id, source)
	}
	if sb, gerr := s.store.Get(ctx, id); gerr == nil {
		if !s.movedInHeld(sb, time.Now()) {
			return fmt.Errorf("import %s: this node already has it", id)
		}
		// What an earlier import left: start again.
		if derr := s.DropMove(ctx, id, ""); derr != nil {
			return derr
		}
	}
	if _, gerr := s.store.GetMovedInRow(ctx, id); gerr == nil {
		// An earlier import of this move, never started: start again.
		if derr := s.DropMove(ctx, id, ""); derr != nil {
			return derr
		}
	}
	s.movesIn.set(id, time.Now().Add(s.moveTimings.inFence()), "")
	placed := false
	// The lifetime of the row this import wrote: its failure removes only
	// that row, never a later lifetime of the id (#1954).
	placedLifetime := ""
	var mover snapshotMover
	defer func() {
		if err == nil {
			// The leader's start, or its drop, may never come: it can die
			// after the swap, and its drop is best effort. This agent then
			// finishes the move itself, without waiting for a restart.
			s.armMovedInCheck(ctx, id, s.moveTimings.retry())
			return
		}
		if placed {
			_, _, _ = s.deleteRowOfLifetime(context.Background(), &models.Sandbox{ID: id, AuditIncarnationID: placedLifetime})
		}
		if mover != nil {
			_ = mover.DropImportedSnapshot(context.Background(), id)
		} else {
			// Failed before the row named its runtime.
			s.dropImportEverywhere(id)
		}
		s.movesIn.clear(id)
	}()

	pr, pw := io.Pipe()
	defer pr.Close()
	go func() { pw.CloseWithError(cluster.FetchMoveBundle(ctx, c, source, id, pw)) }()
	or, err := secrets.NewOpenReader(pr, s.dataRing(), cluster.MoveBundleAAD(id, strings.TrimSpace(p.IncarnationID), c.SelfNodeID()))
	if err != nil {
		return err
	}
	row, err := readMoveRow(or)
	if err != nil {
		return fmt.Errorf("import %s: row: %w", id, err)
	}
	if row.Version != moveBundleVersion || row.Sandbox.ID != id {
		return fmt.Errorf("import %s: the bundle is not this sandbox's", id)
	}
	audit, err := readMoveAudit(or)
	if err != nil {
		return fmt.Errorf("import %s: audit records: %w", id, err)
	}
	if mover, err = s.snapshotMoverFor(&row.Sandbox); err != nil {
		return fmt.Errorf("import %s: %w", id, err)
	}
	// Checked again here, not only on the source: this node's release is
	// the one that must read the server's record. On a worker this also
	// brings its copy of the signing feed up to date before the start, so
	// that release goes to a server.
	if s.isConfidentialSandbox(&row.Sandbox) {
		if err := s.confidentialMoveRefusal(ctx, id); err != nil {
			return fmt.Errorf("import %s: %w", id, err)
		}
	}
	if err := mover.ImportSandboxSnapshot(ctx, id, or); err != nil {
		return err
	}
	// The last chunk proves the stream whole.
	if _, err := io.Copy(io.Discard, or); err != nil {
		return fmt.Errorf("import %s: %w", id, err)
	}
	// Only now, from a stream proven whole: durable before this answers, so
	// the leader's swap comes after it. A refusal or a failed write fails
	// the import, and the move is tried again. A failure after this leaves
	// the copy in the chain, which is append-only; no read asks a node that
	// does not hold the sandbox.
	owner := strings.TrimSpace(p.OwnerRef)
	if owner == "" {
		owner = strings.TrimSpace(row.OwnerRef)
	}
	if err := s.importMoveAudit(ctx, id, strings.TrimSpace(p.IncarnationID), owner, source, audit, s.moveAuditPinLockWaitFor(&row.Sandbox)); err != nil {
		return fmt.Errorf("import %s: audit records: %w", id, err)
	}
	if s.isCheckpointMovable(&row.Sandbox) {
		// Rebuilt after the swap (startCheckpointMoved): no sandbox row
		// until then, so its bundle's row is stored before this answers.
		// The leader swaps on that answer; a restart after it finds the row
		// and finishes the move (resumeMovedIn).
		if err := s.putMovedIn(ctx, id, movedInRecord{Row: row, Recreate: rc}); err != nil {
			return fmt.Errorf("import %s: keep its row: %w", id, err)
		}
		s.prefetchMovedImage(mover, id, row.Sandbox.Image)
		return nil
	}
	sb := stoppedMovedRow(row, statusReasonMovedIn)
	if err := s.store.Create(ctx, &sb); err != nil {
		return fmt.Errorf("import %s: %w", id, err)
	}
	placed = true
	placedLifetime = sb.AuditIncarnationID
	if err := s.keepMovedIdentity(ctx, &sb); err != nil {
		return fmt.Errorf("import %s: its identity: %w", id, err)
	}
	return nil
}

// keepMovedIdentity writes the cloud identity a moved sandbox's row carries
// (the source's read attaches it) into this node's sandbox_identity, which
// lives on the sandbox's owner only (store identity.go): without it the
// sandbox would get no token here, and a confidential one would count as
// one that cannot stop or start (confidentialStopsOff). The token state
// starts empty; the start's push fills it. The row goes with the sandbox
// row (ON DELETE CASCADE), so a failed import or a drop removes it too. A
// gVisor sandbox is rebuilt by a create, which writes its own.
func (s *Service) keepMovedIdentity(ctx context.Context, sb *models.Sandbox) error {
	idv := sb.Identity
	if idv == nil {
		return nil
	}
	return s.store.PutSandboxIdentity(ctx, store.SandboxIdentity{
		SandboxID: sb.ID, OwnerRef: sb.OwnerRef, RoleTag: idv.RoleTag, Audience: idv.Audience,
		AWSRoleARN: idv.AWSRoleARN, AzureClientID: idv.AzureClientID, AzureTenantID: idv.AzureTenantID,
	})
}

// stoppedMovedRow is the local row of a sandbox a bundle's row describes,
// stopped with reason, and with the identity the row carries.
func stoppedMovedRow(row moveRow, reason string) models.Sandbox {
	sb := row.Sandbox
	sb.ToolboxToken = row.ToolboxToken
	sb.CreateRequestDigest = row.CreateRequestDigest
	sb.AuditIncarnationID = row.AuditIncarnationID
	sb.TokensNotBefore = row.TokensNotBefore
	sb.OwnerRef = row.OwnerRef
	sb.Status = models.SandboxStatusStopped
	sb.StatusReason = reason
	sb.ContainerID, sb.ContainerIP = "", ""
	sb.UpdatedAt = time.Now().UTC()
	return sb
}

// DropMove undoes ImportMove: the move did not happen. lifetime is the
// incarnation the leader moved (MoveAction.Incarnations), "" from a leader
// from before it or from this node's own move-in check of an older import.
//
// A drop can arrive late: the leader's best-effort drop after a swap it
// thought failed, or after this id was deleted and placed here again (a
// keyed create gets its id back). So it never trusts the cached placement
// (V2): under the lifecycle lock it reads the leader's placement, and
//   - refuses while that placement names this node with the import's
//     lifetime: the swap happened, and the import is the sandbox now;
//   - otherwise drops only an import still waiting for its start (a stored
//     gVisor row, or a Firecracker row stopped as moved in) of the named
//     lifetime. A started row, or one of another lifetime, is never touched.
func (s *Service) DropMove(ctx context.Context, id, lifetime string) error {
	id = strings.TrimSpace(id)
	c := s.Cluster()
	if c == nil {
		return errors.New("snapshot moves need cluster mode")
	}
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	local, here, err := s.localMoveLifetime(ctx, id)
	if err != nil || !here {
		return err
	}
	movedHere := func(got map[string]cluster.Placement) bool {
		p, ok := got[id]
		return ok && !p.IsDeleting() && strings.TrimSpace(p.OwnerNodeID) == c.SelfNodeID() && sameIncarnation(local, p.IncarnationID)
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return fmt.Errorf("drop %s: read its placement: %w", id, err)
	}
	if movedHere(got) {
		return fmt.Errorf("drop %s: it moved here", id)
	}
	if lifetime = strings.TrimSpace(lifetime); lifetime != "" && !sameIncarnation(lifetime, local) {
		// The import that drop names is not here any more.
		return nil
	}
	// The drop destroys the import, so "it did not move here" is confirmed
	// with a strict read: a leader replaced while paused still answers
	// from before the swap.
	if got, err = cluster.StrictPlacementsByIDs(ctx, c, []string{id}); err != nil {
		return fmt.Errorf("drop %s: confirm its placement: %w", id, err)
	}
	if movedHere(got) {
		return fmt.Errorf("drop %s: it moved here", id)
	}
	return s.dropImportLocked(ctx, id, local)
}

// localMoveLifetime is the lifetime of what this node holds for id: its
// stored gVisor import, else its sandbox row (any status). here is false
// when it holds neither. A stored row that does not open has no known
// lifetime ("").
func (s *Service) localMoveLifetime(ctx context.Context, id string) (lifetime string, here bool, err error) {
	rec, _, stored, err := s.loadMovedIn(ctx, id)
	if stored {
		return rec.Row.AuditIncarnationID, true, nil
	}
	if err != nil {
		return "", false, err
	}
	sb, err := s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return sb.AuditIncarnationID, true, nil
}

// dropImport drops id's import of lifetime under id's lifecycle lock
// (dropImportLocked).
func (s *Service) dropImport(ctx context.Context, id, lifetime string) error {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	return s.dropImportLocked(ctx, id, lifetime)
}

// dropImportLocked drops id's import; the caller holds id's lifecycle
// lock. A Firecracker row goes only while it is still an import waiting
// for its start (stopped, or in error, as moved in) and, with lifetime
// set, of that lifetime: a started row or one of another lifetime is never
// touched. The runtime's copy goes first in both cases, and the record
// that keeps the import pending (the stored row, or the sandbox row) only
// once that worked, so a drop that failed stays pending and its move-in
// check drops it again (V5).
func (s *Service) dropImportLocked(ctx context.Context, id, lifetime string) error {
	s.movesIn.clear(id)
	rec, _, stored, err := s.loadMovedIn(ctx, id)
	if stored {
		if err != nil {
			// A record that does not open names no runtime.
			s.dropImportEverywhere(id)
		} else if mover, merr := s.snapshotMoverFor(&rec.Row.Sandbox); merr != nil {
			return merr
		} else if derr := mover.DropImportedSnapshot(ctx, id); derr != nil {
			return derr
		}
		return s.store.DeleteMovedInRow(ctx, id)
	}
	if err != nil {
		return err
	}
	sb, err := s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		// Nothing imported, or a failed import already dropped it.
		return nil
	}
	if err != nil {
		return err
	}
	if !awaitingMovedStart(sb) || (lifetime != "" && sb.AuditIncarnationID != lifetime) {
		return nil
	}
	mover, err := s.snapshotMoverFor(sb)
	if err != nil {
		return err
	}
	if err := mover.DropImportedSnapshot(ctx, id); err != nil {
		return err
	}
	if _, _, err := s.deleteRowOfLifetime(ctx, sb); err != nil {
		return err
	}
	return nil
}

// StartMoved starts id, which moved here, from its memory. lifetime is the
// incarnation the leader moved (MoveAction.Incarnations), or the import's
// own for this node's move-in check; "" from a leader from before it. rc
// is the leader's recreate inputs for a gVisor rebuild; nil uses the ones
// stored at the import. Retryable: a gVisor sandbox's stored row goes only
// once it started, and a Firecracker sandbox's row stays stopped here on a
// failure.
//
// A start can arrive late, from an old move, after the id was deleted and
// placed here again for a new lifetime (V1). So under the lifecycle lock it
// checks the import against the leader's placement (movedStartAllowed):
// the import's lifetime must be the placement's, and the one the leader
// named. A leader that names none is checked the same way, minus that last
// comparison: the leader's current placement is the authority either way.
func (s *Service) StartMoved(ctx context.Context, id, lifetime string, rc *cluster.MoveRecreate) error {
	id = strings.TrimSpace(id)
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	s.movesIn.clear(id)
	rec, _, stored, err := s.loadMovedIn(ctx, id)
	if err != nil {
		return err
	}
	if stored {
		if rc == nil {
			rc = rec.Recreate
		}
		local := rec.Row.AuditIncarnationID
		if rc != nil && !sameIncarnation(local, rc.Secrets.IncarnationID) {
			return fmt.Errorf("start %s: %w: the import is %s, the recreate inputs %s", id, errMoveOtherLifetime, local, rc.Secrets.IncarnationID)
		}
		if _, err := s.movedStartAllowed(ctx, id, lifetime, local); err != nil {
			return err
		}
		// The rebuild takes the create lease and its own lifecycle locks,
		// and checks the placement again under that lease, against rc's
		// lifetime, which is the import's (above).
		locked = false
		unlock()
		if err := s.startCheckpointMoved(ctx, id, rec.Row, rc); err != nil {
			return err
		}
		// A row left behind is harmless: a later start (the move-in
		// check's, or the next agent start's) finds the sandbox already
		// here, and removes it then.
		_ = s.store.DeleteMovedInRow(ctx, id)
		return nil
	}
	sb, err := s.store.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("start %s: %w", id, err)
	}
	if _, err := s.movedStartAllowed(ctx, id, lifetime, sb.AuditIncarnationID); err != nil {
		return err
	}
	if _, err = s.startSandboxLocked(ctx, id, startForRestart); err != nil {
		return err
	}
	locked = false
	unlock()
	return s.replayMovedPorts(ctx, id, lifetime, sb.AuditIncarnationID)
}

// movedPortsFailed is the log line of a moved sandbox's port that failed
// to come back: the leader's tries of the start are all that replay it
// (moveStartAttempts). After them the sandbox runs here and the target's
// own move-in check is done with it, so nothing tries again.
const movedPortsFailed = "cluster: re-expose after a move failed; the leader tries the start up to 3 times; after that nothing replays it, so expose the port again"

// replayMovedPorts exposes again, on this node, the ports a Firecracker
// sandbox (KVM or Nitro) had where it moved from. Its import keeps only the
// sandbox row: the source's port rows, their Caddy routes and the agent's
// allow list stay behind, so the sandbox came up here with none of its
// public URLs. The leader's placement keeps every exposed port in cluster
// mode (recordClusterExposedPort), and a move runs only there, so its
// routes are the sandbox's ports, as the gVisor rebuild replays them from
// the leader's recreate inputs (startCheckpointMoved).
//
// It reads the placement here, after the start, and checks it again as the
// start did (movedStartAllowed): that read gives the ports to replay. From
// the swap on this node owns the sandbox, so the v1 routes send a user's
// expose and unexpose here, and UnexposePort removes the port from the
// leader's placement under the port's lock. So each port is then looked up
// again under that lock, and exposed in the same locked step
// (replayExposedPorts with a portRecord): an unexpose at any point of the
// replay lands before the look, and the port is skipped, or after the
// expose, and it removes the port again. One leader read per port, on a
// move only.
//
// Outside the lifecycle lock, as the gVisor rebuild does: each port goes
// through exposePortLocked, which writes its row and its route and pushes
// the allow list, with the source's host port as a TCP port's only choice
// (allocateHostPort: a taken one is ErrPreferredHostPortUnavailable, never
// another port, and the placement keeps its entry), and the visibility the
// placement records (a token-gated port stays gated). No port probe: the
// sandbox's programs may not be listening yet, and a Nitro guest boots
// fresh. Rollback rule: none is needed. Each exposure is its own unit with
// exposePort's own rollback (a port whose route fails leaves no row), and
// the sandbox is already started here, as the move decided. A port that
// fails makes this start return the error, so the leader tries the start
// again; the sandbox is running then, its start is a no-op, and exposePort
// returns the ports already exposed as they are, so a retry adds only the
// ones still missing. No ports, nothing to do.
func (s *Service) replayMovedPorts(ctx context.Context, id, lifetime, local string) error {
	p, err := s.movedStartAllowed(ctx, id, lifetime, local)
	if err != nil {
		return fmt.Errorf("start %s: its exposed ports: %w", id, err)
	}
	ports := cluster.ExposedPortRoutesForPlacement(p)
	if len(ports) == 0 {
		return nil
	}
	current := func(ctx context.Context, port int) (cluster.ExposedPortRoute, bool, error) {
		p, err := s.movedStartAllowed(ctx, id, lifetime, local)
		if err != nil {
			return cluster.ExposedPortRoute{}, false, err
		}
		route, ok := cluster.ExposedPortRoutesForPlacement(p)[port]
		return route, ok, nil
	}
	if err := s.replayExposedPorts(WithoutPortProbe(ctx), id, ports, movedPortsFailed, current); err != nil {
		return fmt.Errorf("start %s: its exposed ports: %w", id, err)
	}
	return nil
}

// errMoveOtherLifetime: a moved sandbox's start names, or finds, another
// lifetime than the import here.
var errMoveOtherLifetime = errors.New("another lifetime of this sandbox")

// errMoveStartUnsettled marks a moved sandbox's start that could not
// confirm the leader's placement: the read failed, or the placement no
// longer names this import here (another owner or lifetime, reserved, or
// being deleted) since the caller looked. The move-in check looks again a
// retry later instead of giving up: its next read decides between a start
// and a drop, and giving up would drop a gVisor import's staged checkpoint,
// or write a stopped row of an old lifetime, over a temporary state.
var errMoveStartUnsettled = errors.New("the placement could not be confirmed for this start")

// movedStartAllowed reports why id's import, of local lifetime, must not
// start now, or nil: this node must own id's placement in the leader's
// view, not reserved or being deleted, with the import's lifetime, and the
// lifetime the leader named, if it named one. The caller holds id's
// lifecycle lock, except replayMovedPorts' looks after the start.
// Every refusal wraps errMoveStartUnsettled.
func (s *Service) movedStartAllowed(ctx context.Context, id, expected, local string) (cluster.Placement, error) {
	p, err := s.movedStartRefusal(ctx, id, expected, local)
	if err != nil {
		return cluster.Placement{}, fmt.Errorf("%w: %w", errMoveStartUnsettled, err)
	}
	return p, nil
}

// movedStartRefusal is movedStartAllowed's check, unwrapped. It returns the
// leader's placement it checked.
func (s *Service) movedStartRefusal(ctx context.Context, id, expected, local string) (cluster.Placement, error) {
	c := s.Cluster()
	if c == nil {
		return cluster.Placement{}, errors.New("snapshot moves need cluster mode")
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return cluster.Placement{}, fmt.Errorf("%s: read its placement: %w", id, err)
	}
	p, ok := got[id]
	switch {
	case !ok || strings.TrimSpace(p.OwnerNodeID) != c.SelfNodeID():
		return cluster.Placement{}, fmt.Errorf("%s: this node does not own it", id)
	case p.IsDeleting() || p.IsReserved():
		return cluster.Placement{}, fmt.Errorf("%s: its placement is %s", id, p.State)
	case !sameIncarnation(local, p.IncarnationID):
		return cluster.Placement{}, fmt.Errorf("start %s: %w: the import is %s, the placement %s", id, errMoveOtherLifetime, local, p.IncarnationID)
	case strings.TrimSpace(expected) != "" && (!sameIncarnation(expected, local) || !sameIncarnation(expected, p.IncarnationID)):
		return cluster.Placement{}, fmt.Errorf("start %s: %w: the leader moved %s, the import is %s", id, errMoveOtherLifetime, expected, local)
	}
	return p, nil
}

// resumeMovedIn finishes, at an agent's start, the moves it took in before
// a restart (N4): each stored gVisor row and each Firecracker row still
// stopped as moved in gets its move-in check again (checkMovedIn), and is
// held from the stale-ownership sweep until the move's time is up.
func (s *Service) resumeMovedIn(ctx context.Context) {
	if s.Cluster() == nil {
		return
	}
	pending := map[string]time.Time{}
	stored, err := s.store.ListMovedInRows(ctx)
	if err != nil && s.logger != nil {
		s.logger.Warn("cluster: cannot list the moves taken in before this start", "error", err)
	}
	for _, r := range stored {
		pending[r.SandboxID] = r.ImportedAt
	}
	if rows, err := s.store.List(ctx); err == nil {
		for _, sb := range rows {
			if awaitingMovedStart(sb) {
				pending[sb.ID] = sb.UpdatedAt
			}
		}
	}
	now := time.Now()
	for id, at := range pending {
		if until := at.Add(s.moveTimings.inFence()); now.Before(until) {
			s.movesIn.set(id, until, "")
		}
		s.armMovedInCheck(ctx, id, 0)
	}
}

// moveInChecks is, per sandbox imported here, the generation of its live
// move-in check. Arming one retires the one before, so a sandbox has at
// most one, and a re-import never loses its check.
type moveInChecks struct {
	mu   sync.Mutex
	gen  map[string]uint64
	next uint64
}

func (m *moveInChecks) arm(id string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen == nil {
		m.gen = make(map[string]uint64)
	}
	m.next++
	m.gen[id] = m.next
	return m.next
}

// live reports whether g is still id's check.
func (m *moveInChecks) live(id string, g uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen[id] == g
}

// done retires id's check g, unless a later one replaced it.
func (m *moveInChecks) done(id string, g uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen[id] == g {
		delete(m.gen, id)
	}
}

// moveInCheck is one sandbox's move-in check: the sandbox, the generation
// it was armed as, and the move's time as its first step read it.
type moveInCheck struct {
	id  string
	gen uint64
	// until is read once: a Firecracker import's time is read from its
	// row's update time, which each failed start moves, so a deadline
	// read again at every step never came and a start that kept failing
	// was tried every retry for as long as the agent ran. A restart arms
	// a new check, which reads it again: one more move's time at most.
	until time.Time
}

// armMovedInCheck runs id's move-in check after d, in place of any before.
func (s *Service) armMovedInCheck(ctx context.Context, id string, d time.Duration) {
	s.scheduleMovedInCheck(context.WithoutCancel(ctx), moveInCheck{id: id, gen: s.moveInChecks.arm(id)}, d)
}

func (s *Service) scheduleMovedInCheck(ctx context.Context, ck moveInCheck, d time.Duration) {
	s.moveTimers.after(d, func() { s.checkMovedIn(ctx, ck) })
}

// movedInState is what a move-in check reads of an import here.
type movedInState struct {
	// pending: a stored gVisor row, or a Firecracker row still stopped as
	// moved in.
	pending bool
	// until is when the move's time is up.
	until time.Time
	// lifetime is the imported row's incarnation.
	lifetime string
	// unreadable: a stored row that does not open.
	unreadable bool
}

// movedInPending reads id's import from the store, at every check, so a
// check sees a re-import, and a start or a drop by anyone.
func (s *Service) movedInPending(ctx context.Context, id string) (movedInState, error) {
	ttl := s.moveTimings.inFence()
	rec, importedAt, stored, err := s.loadMovedIn(ctx, id)
	if stored {
		return movedInState{pending: true, until: importedAt.Add(ttl), lifetime: rec.Row.AuditIncarnationID, unreadable: err != nil}, nil
	}
	var sb *models.Sandbox
	if err == nil {
		sb, err = s.store.Get(ctx, id)
	}
	if errors.Is(err, store.ErrNotFound) {
		return movedInState{}, nil
	}
	if err != nil {
		return movedInState{}, err
	}
	pending := awaitingMovedStart(sb)
	return movedInState{pending: pending, until: sb.UpdatedAt.Add(ttl), lifetime: sb.AuditIncarnationID}, nil
}

// checkMovedIn is one step of a move-in check (N4). The import arms it on
// a live agent, and resumeMovedIn after a restart: the leader may die after
// the swap and before its start, and a new leader does not start a sandbox
// whose placement already names this node; its drop of a move that did not
// happen is best effort. Once the placement names this node, the check
// starts the sandbox (StartMoved is idempotent, so racing the leader's own
// start is safe). Past the move's time, with the placement elsewhere, it
// drops the import. Otherwise, or on any error, it looks again a retry
// later. It ends once the import is no longer pending, or a later check
// replaced it, and it is bounded (checkMovedInOnce, giveUpMovedIn).
//
// Only the move that produced an import can hand this node its placement,
// so the check does not tie its start to that move's handoff. A snapshot
// move takes only a sandbox with no failover-recreate policy
// (placementWantsSnapshotMove), and every other path that reassigns a
// placement to a new node takes only one with that policy: the dead-owner
// eviction, orphan recovery and the stuck-placement handoff, as the
// decommission's recreate move does. A WASM migrate moves only WASM. An
// orphaned sandbox with no recreate policy goes back only to the node it
// was orphaned from (opClaimOrphan): the source, not this target. A later
// snapshot move of the same sandbox to this node drops the earlier import
// before it takes the new one (ImportMove). What is left is a placement of
// another lifetime with the same id, placed here after a delete (a keyed
// create gets its id back): the check compares the incarnation, and drops
// an import of another lifetime instead of starting it.
func (s *Service) checkMovedIn(ctx context.Context, ck moveInCheck) {
	if !s.moveInChecks.live(ck.id, ck.gen) {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, moveInCheckTimeout)
	defer cancel()
	if err := s.checkMovedInOnce(rctx, &ck); err != nil {
		if s.logger != nil && !errors.Is(err, errMoveInWaiting) {
			s.logger.Warn("cluster: a move taken in here is not finished; checking again", "sandbox_id", ck.id, "err", err)
		}
		s.scheduleMovedInCheck(ctx, ck, s.moveTimings.retry())
		return
	}
	s.moveInChecks.done(ck.id, ck.gen)
}

// confirmOtherLifetimeHere returns nil when a strict read still says id is
// this node's under a lifetime other than the import's; an error (the check
// looks again) when it cannot read or says anything else.
func (s *Service) confirmOtherLifetimeHere(ctx context.Context, c cluster.Client, id, lifetime string) error {
	got, err := cluster.StrictPlacementsByIDs(ctx, c, []string{id})
	if err != nil {
		return fmt.Errorf("confirm its placement: %w", err)
	}
	if p, ok := got[id]; !ok || strings.TrimSpace(p.OwnerNodeID) != c.SelfNodeID() || sameIncarnation(lifetime, p.IncarnationID) {
		return errors.New("a strict read does not confirm another lifetime here")
	}
	return nil
}

// errMoveInWaiting: the placement still names the source, within the
// move's time.
var errMoveInWaiting = errors.New("the placement still names the move's source")

// checkMovedInOnce is checkMovedIn's step: nil once the import is started,
// dropped, given up on, or no longer pending. It is bounded: a start that
// can never work (a stored row that does not open, or one with no recreate
// inputs, from a leader older than its target) is given up on at once, one
// that keeps failing once the move's time is up (as the check's first step
// read it, moveInCheck), and a drop that keeps failing once that time has
// passed again.
func (s *Service) checkMovedInOnce(ctx context.Context, ck *moveInCheck) error {
	id := ck.id
	st, err := s.movedInPending(ctx, id)
	c := s.Cluster()
	if err != nil || !st.pending || c == nil {
		return err
	}
	if ck.until.IsZero() {
		ck.until = st.until
	}
	st.until = ck.until
	if st.unreadable {
		return s.giveUpMovedIn(ctx, id, errors.New("its stored row does not open"))
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil {
		return fmt.Errorf("read its placement: %w", err)
	}
	p, ok := got[id]
	switch {
	case ok && strings.TrimSpace(p.OwnerNodeID) == c.SelfNodeID() && !sameIncarnation(st.lifetime, p.IncarnationID):
		// Another lifetime with this id: never start this import as it.
		// The drop destroys the import, so a strict read confirms the
		// answer first (a stale leader can show an older lifetime).
		if err := s.confirmOtherLifetimeHere(ctx, c, id, st.lifetime); err != nil {
			return err
		}
		err = s.dropImport(ctx, id, st.lifetime)
	case ok && strings.TrimSpace(p.OwnerNodeID) == c.SelfNodeID():
		if err := s.StartMoved(ctx, id, st.lifetime, nil); err != nil {
			// A start that could not confirm the placement, its read failing
			// or the placement changing since this check's read, is looked at
			// again: only a start that itself failed is given up on.
			if !errors.Is(err, errMoveStartUnsettled) && (errors.Is(err, errMoveNoSpec) || !time.Now().Before(st.until)) {
				return s.giveUpMovedIn(ctx, id, err)
			}
			return fmt.Errorf("start: %w", err)
		}
		if s.logger != nil {
			s.logger.Info("cluster: started a sandbox moved here; the leader's start did not come", "sandbox_id", id)
		}
		return nil
	case time.Now().Before(st.until):
		return errMoveInWaiting
	default:
		// The move never happened: its time is up and the placement still
		// names another node. The source starts its own copy (its fence
		// lapsed long ago); this one goes.
		err = s.DropMove(ctx, id, st.lifetime)
	}
	if err != nil && time.Now().After(st.until.Add(s.moveTimings.inFence())) {
		if s.logger != nil {
			s.logger.Error("cluster: a move taken in here could not be dropped; giving up until the agent restarts", "sandbox_id", id, "err", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("drop: %w", err)
	}
	return nil
}

// sameIncarnation reports whether an import of lifetime belongs to a
// placement of incarnation; an unknown one on either side matches, as for
// a row from before incarnations.
func sameIncarnation(lifetime, incarnation string) bool {
	lifetime, incarnation = strings.TrimSpace(lifetime), strings.TrimSpace(incarnation)
	return lifetime == "" || incarnation == "" || lifetime == incarnation
}

// statusReasonMoveStartFailed is the reason a moved sandbox's row carries
// when the move-in check gave up on starting it.
const statusReasonMoveStartFailed = "move_start_failed"

// errMoveNoSpec: a moved gVisor sandbox's start has no recreate inputs,
// from the leader or stored with its import.
var errMoveNoSpec = errors.New("the leader sent no spec to rebuild it from")

// giveUpMovedIn ends a move-in check that cannot start its import, with one
// log line and a status a user can see: the sandbox's row stays stopped (or
// in error, with the start's error) with reason move_start_failed. A
// Firecracker sandbox keeps its row and its staged memory, so a user's
// start can try again. A gVisor sandbox gets
// a stopped row from its stored one; with nothing to rebuild it from, its
// staged checkpoint goes, and deleting the sandbox is what is left. A
// stored row that does not open goes with its checkpoint, from every
// runtime: nothing names the sandbox.
func (s *Service) giveUpMovedIn(ctx context.Context, id string, cause error) error {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	s.movesIn.clear(id)
	rec, _, stored, lerr := s.loadMovedIn(ctx, id)
	switch {
	case stored && lerr != nil:
		s.dropImportEverywhere(id)
	case stored:
		if _, gerr := s.store.Get(ctx, id); errors.Is(gerr, store.ErrNotFound) {
			sb := stoppedMovedRow(rec.Row, statusReasonMoveStartFailed)
			err = s.store.Create(ctx, &sb)
		}
		if mover, merr := s.snapshotMoverFor(&rec.Row.Sandbox); merr == nil && err == nil {
			_ = mover.DropImportedSnapshot(ctx, id)
		}
	default:
		// Under the lock, so a start cannot slip in: only a row still
		// awaiting its start gets the reason.
		var sb *models.Sandbox
		if sb, err = s.store.Get(ctx, id); err == nil && awaitingMovedStart(sb) {
			err = s.store.SetStatusReason(ctx, id, statusReasonMoveStartFailed, nil)
		}
	}
	if err == nil && stored {
		err = s.store.DeleteMovedInRow(ctx, id)
	}
	if err != nil {
		return err
	}
	if s.logger != nil {
		s.logger.Error("cluster: a sandbox moved here could not be started; it is left stopped", "sandbox_id", id, "status_reason", statusReasonMoveStartFailed, "err", cause)
	}
	return nil
}

// moveInCheckTimeout bounds one checkMovedIn step: a read and a start that
// may rebuild the sandbox from its checkpoint.
const moveInCheckTimeout = 5 * time.Minute

// movedIdentityKey carries a moved gVisor sandbox's source row into its
// recreate here.
type movedIdentityKey struct{}

func contextWithMovedIdentity(ctx context.Context, row moveRow) context.Context {
	return context.WithValue(ctx, movedIdentityKey{}, &row)
}

// movedIdentityFrom is the source row of a sandbox this create rebuilds
// after a move with its memory, or nil.
func movedIdentityFrom(ctx context.Context) *moveRow {
	if ctx == nil {
		return nil
	}
	row, _ := ctx.Value(movedIdentityKey{}).(*moveRow)
	return row
}

// startCheckpointMoved rebuilds a gVisor sandbox that moved here, once the
// leader has confirmed the placement names this node (StartMoved): the
// failover recreate's path (lease, ownership check, secrets, ports) from
// rc, the leader's read of the placement, with the source row's identity
// and the runtime restoring the staged checkpoint. If the restore fails,
// the sandbox starts from its image instead, with the same identity, as it
// would have without C21.
func (s *Service) startCheckpointMoved(ctx context.Context, id string, row moveRow, rc *cluster.MoveRecreate) error {
	mover, err := s.snapshotMoverFor(&row.Sandbox)
	if err != nil {
		return err
	}
	if rc == nil {
		_ = mover.DropImportedSnapshot(context.Background(), id)
		return fmt.Errorf("start %s: %w", id, errMoveNoSpec)
	}
	spec, secrets, ports := rc.Spec, rc.Secrets, rc.Ports
	ownerSince := rc.OwnerSinceUnixNano
	mctx := contextWithMovedIdentity(ctx, row)
	_, err = s.RecreateSandboxReport(runtime.WithRestore(mctx), id, spec, secrets, ports, ownerSince)
	if err == nil {
		// The restored toolboxd came back with the source's port list, which
		// the runtime cannot know, and a recreate with no ports to replay
		// sends none: sync once now, rather than at the next reconcile pass,
		// so a port the store no longer lists is not served meanwhile.
		s.touchAllowedPorts(ctx, id)
		return nil
	}
	_ = mover.DropImportedSnapshot(context.Background(), id)
	if _, gerr := s.store.Get(ctx, id); !errors.Is(gerr, store.ErrNotFound) {
		// It exists here: the rest of the recreate (its ports) failed,
		// not the restore.
		return err
	}
	s.logger.Warn("cluster: a moved gVisor sandbox did not restore; starting it from its image", "sandbox_id", id, "err", err)
	if _, cerr := s.RecreateSandboxReport(mctx, id, spec, secrets, ports, ownerSince); cerr != nil {
		return fmt.Errorf("start %s: restore: %v; from its image: %w", id, err, cerr)
	}
	return nil
}

// prefetchMovedImage starts pulling a moved sandbox's image here, so its
// rebuild after the swap finds it: the rebuild waits on the same pull, and
// the move's budget is not spent on it. Best effort: a private image needs
// the create's credentials, which the rebuild has.
func (s *Service) prefetchMovedImage(mover snapshotMover, id, image string) {
	p, ok := mover.(imagePreparer)
	if !ok || strings.TrimSpace(image) == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), checkpointPrefetchTimeout)
		defer cancel()
		if err := p.PrepareImage(ctx, image); err != nil && s.logger != nil {
			s.logger.Info("cluster: a moved sandbox's image was not pulled ahead; its rebuild pulls it", "sandbox_id", id, "err", err)
		}
	}()
}

// checkpointPrefetchTimeout bounds prefetchMovedImage's pull.
const checkpointPrefetchTimeout = 5 * time.Minute

// recordMovedIn is recordFailoverReason for a sandbox a move restored here.
func (s *Service) recordMovedIn(ctx context.Context, id string) {
	if err := s.store.SetStatusReason(ctx, id, statusReasonMovedIn, nil); err != nil && s.logger != nil {
		s.logger.Warn("cluster: record moved status reason failed", "sandbox_id", id, "err", err)
	}
	recordSandboxStart(startKindMoved)
	s.beginSystemActionReason(ctx, id, systemActionMoveRestored, statusReasonMovedIn)(nil)
}
