package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
)

// The create control (plans/managed-sandbox-plane.md Phase 3 item 6 and
// Phase 5 item 5; the cut-off design note, 2.1 and 2.5). One FSM record
// that an admin sets for the whole cell:
//
//   - The pause: refuse every new create, cluster-wide. The reserve apply
//     reads it (one field, checkReservationLocked), so it binds every
//     create that reserves, which is every cluster-mode create through the
//     API, on every surface; the leader also refuses one before it
//     proposes it (admitReservationCommand), so a paused cell under load
//     writes no log entries for them. A pause is allowed on any cluster,
//     so a self-hoster can freeze creates for maintenance. It refuses no
//     create already reserved, and no keyed retry of one that landed.
//   - The cut-off grant: the budget for creates a remote cell's gateways
//     may make while they are cut off from it. Nothing spends it yet; the
//     shares that do come later. A grant on a cell with no link is refused,
//     because no gateway there can be cut off from it.
//
// It is not the operator's create policy file (internal/createpolicy),
// which limits what one create may ask for, and not the mass-death brake
// (brake.go), which holds moves, not creates.
//
// One op writes it, opSetCreateControl, gated on createControlFSMOpsVersion
// and proposed only by the leader after the admin route's checks. Its
// apply reads only the command and the FSM, never a clock, and judges
// racing writes in log order: a write that changes nothing answers the
// current record whatever version it read; a write that read an older
// version is refused with the current record; any other write lands, and
// its Raft index becomes the version.

const (
	opSetCreateControl opCode = 64 // an admin's pause, resume or cut-off grant, compare-and-set

	// createControlFSMOpsVersion is the build that applies
	// opSetCreateControl.
	createControlFSMOpsVersion = 39

	// ActionLogCreateControlSet is the action-log name of a change.
	ActionLogCreateControlSet = "cluster.create-control.set"

	// CreatesPausedRetryAfterSeconds is the Retry-After of a create the
	// pause refuses: a person's action ends it, so a long back-off, like
	// InvalidTopologyRetryAfterSeconds but shorter, since a maintenance
	// pause is often minutes.
	CreatesPausedRetryAfterSeconds = 60

	maxCreateControlReasonLen = 1024
	maxCutoffGrantDataPlane   = 128
	maxCutoffGrantSandboxes   = 1_000_000
	maxCutoffGrantVCPU        = 1_000_000
	maxCutoffGrantMemoryMB    = 1 << 30 // 1 PiB; fits int on 32-bit builds
	minCutoffGrantLife        = 5 * time.Minute
	maxCutoffGrantLife        = 7 * 24 * time.Hour
)

var (
	// ErrCreatesPaused is a create refused while an admin pauses creates.
	// It names no reason: the caller may be any tenant, and the reason is
	// for the cell's admins (GET /v1/cluster/create-control).
	ErrCreatesPaused = errors.New("cluster: new creates are paused on this cluster by an admin")
	// ErrCreateControlInvalid is a change the rules refuse (a bad grant, a
	// pause with no reason, a reason with no pause).
	ErrCreateControlInvalid = errors.New("cluster: create control change refused")
	// ErrCreateControlVersion is a change that read an older version.
	ErrCreateControlVersion = errors.New("cluster: the create control changed since it was read")
	// ErrCreateControlNoLink is a cut-off grant on a cell with no link.
	ErrCreateControlNoLink = errors.New("cluster: a cut-off grant needs a cell with a link; this cell has none")
	// ErrCreateControlActorRequired is a change with no person's name.
	ErrCreateControlActorRequired = errors.New("cluster: a create control change needs the name of the person who asks")
	// errCreateControlOpNotForwardable refuses the op on the generic
	// forward path: only the leader's SetCreateControl proposes it.
	errCreateControlOpNotForwardable = errors.New("cluster: the create control is written only by the leader")

	// createsPausedGauge is 1 while this server's FSM says creates are
	// paused. Every server applies the same log, so any server answers.
	createsPausedGauge = expvar.NewInt("aerolvm_cluster_creates_paused")
	// createControlChanges counts the changes that landed, on the leader
	// that proposed them.
	createControlChanges = expvar.NewInt("aerolvm_cluster_create_control_changes_total")
)

// CutoffGrant is the budget for cut-off creates: how many sandboxes, how
// much vCPU and memory, and how long a share of it lives. DataPlane names
// what the grant is for in the fleet manager's records.
type CutoffGrant struct {
	DataPlane   string  `json:"data_plane"`
	Sandboxes   int     `json:"sandboxes"`
	VCPU        float64 `json:"vcpu"`
	MemoryMB    int     `json:"memory_mb"`
	LifeSeconds int     `json:"life_seconds"`
}

func (g CutoffGrant) validate() error {
	switch {
	case g.DataPlane == "" || len(g.DataPlane) > maxCutoffGrantDataPlane || strings.IndexFunc(g.DataPlane, unicode.IsControl) >= 0:
		return fmt.Errorf("%w: the grant's data_plane must be 1 to %d characters, no control characters", ErrCreateControlInvalid, maxCutoffGrantDataPlane)
	case g.Sandboxes < 1 || g.Sandboxes > maxCutoffGrantSandboxes:
		return fmt.Errorf("%w: the grant's sandboxes must be 1 to %d", ErrCreateControlInvalid, maxCutoffGrantSandboxes)
	case math.IsNaN(g.VCPU) || g.VCPU <= 0 || g.VCPU > maxCutoffGrantVCPU:
		return fmt.Errorf("%w: the grant's vcpu must be above 0 and at most %d", ErrCreateControlInvalid, maxCutoffGrantVCPU)
	case g.MemoryMB < 1 || g.MemoryMB > maxCutoffGrantMemoryMB:
		return fmt.Errorf("%w: the grant's memory_mb must be 1 to %d", ErrCreateControlInvalid, maxCutoffGrantMemoryMB)
	case g.LifeSeconds < int(minCutoffGrantLife/time.Second) || g.LifeSeconds > int(maxCutoffGrantLife/time.Second):
		return fmt.Errorf("%w: the grant's life_seconds must be %d to %d", ErrCreateControlInvalid, int(minCutoffGrantLife/time.Second), int(maxCutoffGrantLife/time.Second))
	}
	return nil
}

// CreateControl is the record as the FSM keeps it (snapshotted). Version
// is the Raft index of the last change, 0 before the first; GrantID the
// index of the change that set this grant, kept while later changes leave
// the grant as it is.
type CreateControl struct {
	Version     uint64       `json:"version"`
	Grant       *CutoffGrant `json:"grant,omitempty"`
	GrantID     uint64       `json:"grant_id,omitempty"`
	Paused      bool         `json:"paused"`
	PauseReason string       `json:"pause_reason,omitempty"`
	// By names the person behind the last change, "name (id)"; ByKind
	// and ByID are their credential's (BrakeActor).
	By     string    `json:"by,omitempty"`
	ByKind string    `json:"by_kind,omitempty"`
	ByID   string    `json:"by_id,omitempty"`
	At     time.Time `json:"at,omitzero"`
}

func (c CreateControl) clone() CreateControl {
	if c.Grant != nil {
		g := *c.Grant
		c.Grant = &g
	}
	return c
}

// sameState reports whether ch asks for the state c already has.
func (c CreateControl) sameState(ch CreateControlChange) bool {
	if c.Paused != ch.Paused || c.PauseReason != ch.PauseReason || (c.Grant == nil) != (ch.Grant == nil) {
		return false
	}
	return c.Grant == nil || *c.Grant == *ch.Grant
}

// CreateControlChange is a whole new state for the record: the PUT's body,
// and opSetCreateControl's payload once the leader stamps the person and
// the time. Version is the version the caller read (0: none yet).
type CreateControlChange struct {
	Version     uint64       `json:"version"`
	Grant       *CutoffGrant `json:"grant,omitempty"`
	Paused      bool         `json:"paused"`
	PauseReason string       `json:"pause_reason,omitempty"`
	By          string       `json:"by,omitempty"`
	ByKind      string       `json:"by_kind,omitempty"`
	ByID        string       `json:"by_id,omitempty"`
	At          time.Time    `json:"at,omitzero"`
}

func (ch *CreateControlChange) normalize() {
	ch.PauseReason = strings.TrimSpace(ch.PauseReason)
	if ch.Grant != nil {
		g := *ch.Grant
		g.DataPlane = strings.TrimSpace(g.DataPlane)
		ch.Grant = &g
	}
}

func (ch CreateControlChange) validate() error {
	switch {
	case ch.Paused && (ch.PauseReason == "" || len(ch.PauseReason) > maxCreateControlReasonLen):
		return fmt.Errorf("%w: a pause needs a reason of at most %d characters", ErrCreateControlInvalid, maxCreateControlReasonLen)
	case !ch.Paused && ch.PauseReason != "":
		return fmt.Errorf("%w: a pause_reason without paused: true", ErrCreateControlInvalid)
	case ch.Grant != nil:
		return ch.Grant.validate()
	}
	return nil
}

// CreateControlStatus is GET /v1/cluster/create-control's answer: the
// record, whether this cell has a link (a grant needs one), the leader
// that acts on a change, and the cut-off shares out of the grant and the
// window (fsm_cutoff_shares.go), when there are any.
type CreateControlStatus struct {
	CreateControl
	Link   bool   `json:"link"`
	Leader string `json:"leader,omitempty"`
	CutoffSharesStatus
	CutoffWindow *CutoffWindowStatus `json:"cutoff_window,omitempty"`
}

// CreateControlEvent is a change that landed, for the audit log.
type CreateControlEvent struct {
	Actor    BrakeActor
	By       string
	Previous CreateControl
	Next     CreateControl
}

// CreateControlRecorder writes a change's audit record (the service).
type CreateControlRecorder interface {
	RecordCreateControl(CreateControlEvent)
}

// CreateControlController is the admin route's view of a server.
type CreateControlController interface {
	CreateControlStatus() CreateControlStatus
	SetCreateControl(ctx context.Context, by BrakeActor, ch CreateControlChange) (CreateControlStatus, error)
}

// createControlApplyResult is opSetCreateControl's FSM answer: the record
// after the apply, and whether the change landed or read an old version.
type createControlApplyResult struct {
	Changed  bool
	Conflict bool
	Previous CreateControl
	Control  CreateControl
}

// CreateControlStatus is the record as this server's FSM has it.
func (c *Cluster) CreateControlStatus() CreateControlStatus {
	st := CreateControlStatus{CreateControl: c.fsm.createControlRecord(), Link: c.link != nil, Leader: c.Leader()}
	st.CutoffSharesStatus, st.CutoffWindow = c.fsm.cutoffStatus()
	return st
}

// SetCreateControl writes a whole new state (a PUT), as the person by. It
// runs on the leader; the API forwards a call that reaches another server.
// A change to the state the record has answers it and writes nothing; one
// that read an older version answers ErrCreateControlVersion with the
// current record.
func (c *Cluster) SetCreateControl(ctx context.Context, by BrakeActor, ch CreateControlChange) (CreateControlStatus, error) {
	by = BrakeActor{Kind: clip(strings.TrimSpace(by.Kind), maxBrakeByLen), ID: clip(strings.TrimSpace(by.ID), maxBrakeByLen),
		Name: clip(strings.TrimSpace(by.Name), maxBrakeByLen)}
	if by.Kind == "" || by.ID == "" {
		return CreateControlStatus{}, ErrCreateControlActorRequired
	}
	ch.normalize()
	if err := ch.validate(); err != nil {
		return CreateControlStatus{}, err
	}
	if !c.IsLeader() {
		return CreateControlStatus{}, ErrNotLeader
	}
	if err := c.raftServersSupport(createControlFSMOpsVersion, "the create control"); err != nil {
		return CreateControlStatus{}, err
	}
	if ch.Grant != nil && c.link == nil {
		return CreateControlStatus{}, ErrCreateControlNoLink
	}
	ch.By, ch.ByKind, ch.ByID, ch.At = clip(by.label(), maxBrakeByLen), by.Kind, by.ID, time.Now().UTC()
	// A change that lands writes its action-log event in its own apply,
	// which words the reason from the record before and after
	// (createControlApplyResult.actionLogReason). No stamp before every
	// server applies the action log.
	stamp := c.actionLogStamp(ActionLogEvent{Action: ActionLogCreateControlSet, Actor: ch.By, ActorKind: ch.ByKind, Target: "cluster"}, ch.At)
	res, err := c.applyLeaderOnlyOp(ctx, command{Op: opSetCreateControl, CreateControl: &ch, ActionLogStamp: stamp})
	if err != nil {
		return CreateControlStatus{}, err
	}
	r, ok := res.(createControlApplyResult)
	if !ok {
		return CreateControlStatus{}, fmt.Errorf("cluster: create control apply answered %T", res)
	}
	st := CreateControlStatus{CreateControl: r.Control, Link: c.link != nil, Leader: c.Leader()}
	st.CutoffSharesStatus, st.CutoffWindow = c.fsm.cutoffStatus()
	if r.Conflict {
		return st, ErrCreateControlVersion
	}
	if r.Changed {
		createControlChanges.Add(1)
		c.logger.Warn("cluster: create control changed", "by", ch.By, "by_kind", ch.ByKind, "paused", r.Control.Paused,
			"pause_reason", r.Control.PauseReason, "grant", r.Control.Grant != nil, "version", r.Control.Version)
		if rec, ok := c.currentRecreator().(CreateControlRecorder); ok {
			rec.RecordCreateControl(CreateControlEvent{Actor: by, By: ch.By, Previous: r.Previous, Next: r.Control})
		}
	}
	return st, nil
}

// applySetCreateControlLocked judges one change in log order (see the
// package comment above). A stamped change that lands writes its action-log
// event (recordStampedActionLocked); a change to the same state and a
// conflict write none.
func (f *placementFSM) applySetCreateControlLocked(cmd command, index uint64) any {
	ch := cmd.CreateControl
	if ch == nil || strings.TrimSpace(ch.By) == "" || ch.At.IsZero() {
		return fmt.Errorf("%w: no change, person or time", ErrCreateControlInvalid)
	}
	if err := ch.validate(); err != nil {
		return err
	}
	cur := f.createControl.clone()
	if cur.sameState(*ch) {
		return createControlApplyResult{Previous: cur, Control: cur}
	}
	if ch.Version != cur.Version {
		return createControlApplyResult{Conflict: true, Previous: cur, Control: cur}
	}
	next := CreateControl{Version: index, Paused: ch.Paused, PauseReason: ch.PauseReason,
		By: ch.By, ByKind: ch.ByKind, ByID: ch.ByID, At: ch.At}
	if ch.Grant != nil {
		g := *ch.Grant
		next.Grant, next.GrantID = &g, cur.GrantID
		if cur.Grant == nil || *cur.Grant != g {
			next.GrantID = index
		}
	}
	f.createControl = next
	f.createsPausedNow.Store(next.Paused)
	setCreatesPausedGauge(next.Paused)
	return createControlApplyResult{Changed: true, Previous: cur, Control: next.clone()}
}

// describeCreateControlChange is a change in one line, for the action log.
func describeCreateControlChange(prev, next CreateControl) string {
	var parts []string
	switch {
	case next.Paused && (!prev.Paused || prev.PauseReason != next.PauseReason):
		parts = append(parts, "pause: "+next.PauseReason)
	case !next.Paused && prev.Paused:
		parts = append(parts, "resume")
	}
	switch {
	case next.Grant == nil && prev.Grant != nil:
		parts = append(parts, "cut-off grant removed")
	case next.Grant != nil && (prev.Grant == nil || *prev.Grant != *next.Grant):
		g := next.Grant
		parts = append(parts, fmt.Sprintf("cut-off grant for %s: %d sandboxes, %g vCPU, %d MB, life %ds",
			g.DataPlane, g.Sandboxes, g.VCPU, g.MemoryMB, g.LifeSeconds))
	}
	return strings.Join(parts, "; ")
}

// checkCreatesPausedLocked is the pause's binding read, from the apply: the
// reserve of a new create, and the promote of a create that made no
// reservation (checkUnreservedPromotePausedLocked).
func (f *placementFSM) checkCreatesPausedLocked() error {
	if f.createControl.Paused {
		return ErrCreatesPaused
	}
	return nil
}

// checkUnreservedPromotePausedLocked refuses, while paused, a create that
// made no reservation. A local-only create (an image or snapshot only this
// node has, a built image, local_only distribution) boots first and writes
// one Raft entry, its promote: an opPlace the create marked QuotaAdmit, for
// a sandbox with no row. Without this read the pause never saw it. Only a
// marked promote with no row: a reserved create's promote has its row, and
// boot replay, orphan claims and failover moves are unmarked. The create
// path rolls the local sandbox back on the error.
func (f *placementFSM) checkUnreservedPromotePausedLocked(cmd command, exists bool) error {
	if exists || !cmd.QuotaAdmit {
		return nil
	}
	return f.checkCreatesPausedLocked()
}

// createsPaused is the pause for the leader's early refusals: no lock (see
// createsPausedNow). The apply's read is the binding one.
func (f *placementFSM) createsPaused() bool {
	return f.createsPausedNow.Load()
}

// refuseUnreservedPromoteWhilePaused is the leader's early answer for a
// create that made no reservation, as admitReservationCommand's is for one
// that did: a refused create proposes no log entry. Free while not paused.
func (c *Cluster) refuseUnreservedPromoteWhilePaused(cmd command) error {
	if cmd.Op != opPlace || !cmd.QuotaAdmit || c.fsm == nil || !c.fsm.createsPaused() {
		return nil
	}
	if _, ok := c.fsm.get(cmd.SandboxID); ok {
		return nil
	}
	return ErrCreatesPaused
}

func (f *placementFSM) createControlRecord() CreateControl {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.createControl.clone()
}

// createControlPayload is the record for a snapshot: nil for one never
// written, so a cell that never used it writes the snapshot it wrote
// before.
func (s *fsmSnapshot) createControlPayload() *CreateControl {
	if s.createControl.Version == 0 {
		return nil
	}
	c := s.createControl.clone()
	return &c
}

func (f *placementFSM) restoreCreateControlLocked(rec *CreateControl) {
	f.createControl = CreateControl{}
	if rec != nil {
		f.createControl = rec.clone()
	}
	f.createsPausedNow.Store(f.createControl.Paused)
	setCreatesPausedGauge(f.createControl.Paused)
}

func setCreatesPausedGauge(paused bool) {
	if paused {
		createsPausedGauge.Set(1)
		return
	}
	createsPausedGauge.Set(0)
}
