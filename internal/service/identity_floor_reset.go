package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// An operator's break-glass reset of a remote cell node's identity floor
// (#2228). It weakens a guard on purpose, so it is explicit (both ends
// named exactly, and a ticket), audited (every reset and every refusal),
// rate limited (one an hour per node, kept on disk) and never silent (a
// WARN line, and aerolvm_identity_floor_resets_total{key="done"} pages, as
// does {key="failed"}, a reset whose write may have landed: a gateway's
// signer Secret, or a worker's floor file).
//
// Only the node's own operator runs it: `sandboxd identity-floor` in the
// node's pod, over the local listener (pkg/api remoteAccess). The cell's
// PAT from anywhere else, a fleet ticket, an OIDC user and an API token
// are all refused: Aerol's side can never weaken the customer's guard.
//
// The floor is moved, never dropped while a source serves a version:
//
//   - A gateway whose signer Secret was put back from before the last
//     rotation holds floor M, which a key it holds signed, while the cell
//     serves N, which the key the restore lost signed. The reset rotates
//     the approval key and moves the floor to N in one write
//     (gatewaysigner ResetIdentityFloor). Then the customer's admin
//     approves N+1 over it (signInRecovery). The operator and the admin
//     are two roles, so no one person makes a node use a new file.
//   - A worker whose floor file holds N, after a restore of both the cell
//     and the Secret, refuses the W the gateways serve now (below_floor,
//     floor_hash). The reset moves the file to W, or to 0 only with an
//     explicit "0" when every gateway that answers says "no approved
//     file".

var (
	// ErrIdentityFloorResetOperatorOnly is any caller but the node's own
	// operator (403).
	ErrIdentityFloorResetOperatorOnly = errors.New("only this node's operator resets its identity floor: run `sandboxd identity-floor` in the node's pod")
	// ErrIdentityFloorResetNotHere is a node that keeps no identity floor
	// (409).
	ErrIdentityFloorResetNotHere = errors.New("this node keeps no identity floor: only a remote cell's gateways and workers do, with identity on")
	// ErrIdentityFloorResetInvalid is a malformed request (400).
	ErrIdentityFloorResetInvalid = errors.New("invalid identity floor reset")
	// ErrIdentityFloorResetRefused is a guard that does not hold (409):
	// nothing was reset.
	ErrIdentityFloorResetRefused = errors.New("identity floor reset refused")
	// ErrIdentityFloorResetUnavailable is a reset whose write did not
	// finish (503): a gateway's write of its signer Secret, or a worker's
	// floor file renamed into place whose folder fsync failed (#2299). The
	// write may have landed, so it never says nothing was reset: show
	// tells, and the same reset sent again answers Again if it landed.
	ErrIdentityFloorResetUnavailable = errors.New("this node's write of the reset did not finish, and the reset may have been written: run show, then send the same reset again")
)

const (
	// identityFloorResetName is the reset's rate-limit file, next to the
	// database, on gateways and workers alike.
	identityFloorResetName = "identity-floor-reset.json"
	// identityFloorResetEvery is one reset per node an hour.
	identityFloorResetEvery = time.Hour
	floorResetDone          = "done"
	floorResetRefusedKey    = "refused"
	// floorResetFailedKey is a reset whose write did not finish: it may
	// have been written, so it pages as done does.
	floorResetFailedKey = "failed"
)

// identityFloorResets counts resets done, refused, and failed (a write
// that did not finish, which may have landed). Any done or failed
// is paged on (SandboxdIdentityFloorReset): a guard was, or may have been,
// weakened on purpose.
var identityFloorResets = expvar.NewMap("aerolvm_identity_floor_resets_total")

// floorResetTicket is a ticket name: it goes into the audit record and a
// log line as is.
var floorResetTicket = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,127}$`)

// everyGatewayFeed reads the gateways' feed from each of them.
type everyGatewayFeed interface {
	FetchGatewayKeysFromEveryGateway(context.Context, cluster.GatewayKeysAsk) ([]cluster.GatewayKeysFrom, error)
}

var _ everyGatewayFeed = (*cluster.Agent)(nil)

// floorName is a floor: a version and the SHA-256 of its file, zero for
// none.
type floorName struct {
	version uint64
	sha     [32]byte
}

func (f floorName) String() string {
	if f.version == 0 {
		return "0"
	}
	return strconv.FormatUint(f.version, 10) + ":" + hex.EncodeToString(f.sha[:])
}

func parseFloorName(s string) (floorName, error) {
	s = strings.TrimSpace(s)
	if s == "0" {
		return floorName{}, nil
	}
	v, h, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(v, 10, 64)
	sum, hok := parseSHA256Hex(h)
	if !ok || err != nil || n == 0 || !hok {
		return floorName{}, fmt.Errorf("%w: %q is not <version>:<sha256 hex>, or 0", ErrIdentityFloorResetInvalid, s)
	}
	return floorName{version: n, sha: sum}, nil
}

func floorNameOf(version uint64, sum []byte) floorName {
	f := floorName{version: version}
	if version > 0 {
		copy(f.sha[:], sum)
	}
	return f
}

// servedName is a source's file as a floor, zero for "no approved file".
func servedName(f *cluster.SignInFile) floorName {
	if f == nil || f.Version == 0 {
		return floorName{}
	}
	return floorName{version: f.Version, sha: sha256.Sum256(f.Content)}
}

// floorResetAsk is a reset request, parsed as far as it goes.
type floorResetAsk struct {
	from, to *floorName
	ticket   string
	key      uint32
}

func parseFloorReset(req models.IdentityFloorResetRequest) (floorResetAsk, error) {
	var ask floorResetAsk
	var errs []error
	if f, err := parseFloorName(req.From); err == nil {
		ask.from = &f
	} else {
		errs = append(errs, fmt.Errorf("from: %w", err))
	}
	if f, err := parseFloorName(req.To); err == nil {
		ask.to = &f
	} else {
		errs = append(errs, fmt.Errorf("to: %w", err))
	}
	if t := strings.TrimSpace(req.Ticket); floorResetTicket.MatchString(t) {
		ask.ticket = t
	} else {
		errs = append(errs, fmt.Errorf("%w: ticket must be 1 to 128 of letters, digits and . _ : / # -, starting with a letter or digit", ErrIdentityFloorResetInvalid))
	}
	if k := strings.TrimSpace(req.RotateApprovalKey); k != "" {
		id, err := strconv.ParseUint(k, 10, 32)
		if err != nil || id == 0 {
			errs = append(errs, fmt.Errorf("%w: rotate_approval_key must name the approval key, as show gives it", ErrIdentityFloorResetInvalid))
		}
		ask.key = uint32(id)
	}
	return ask, errors.Join(errs...)
}

// floorResetRefusal is a guard that does not hold: the guard's short name
// (the audit reason's) and what to do.
type floorResetRefusal struct {
	guard, msg string
}

func (r *floorResetRefusal) Error() string {
	return ErrIdentityFloorResetRefused.Error() + " (" + r.guard + "): " + r.msg
}

func (r *floorResetRefusal) Unwrap() error { return ErrIdentityFloorResetRefused }

func refuseReset(guard, format string, args ...any) *floorResetRefusal {
	return &floorResetRefusal{guard: guard, msg: fmt.Sprintf(format, args...)}
}

// floorResetPlan is what the guards read: the node's floor, what its
// sources serve, and what a reset writes.
type floorResetPlan struct {
	gateway bool
	floor   floorName
	// served is what the sources serve; agreed when every source that
	// answered serves it.
	served  floorName
	agreed  bool
	sources []models.IdentityFloorSource
	// silent are the sources that did not answer.
	silent []string
	// Gateway only: the cell's file, its cell, and the current key.
	cellFile *cluster.SignInFile
	cell     string
	keyID    uint32
}

func floorResetOperator(ctx context.Context) bool {
	access, ok := controlplane.AccessFromContext(ctx)
	return ok && access.Principal.Kind == controlplane.PrincipalOperator
}

func (a *approvedIdentity) nodeKind() string {
	if a.floor != nil {
		return "gateway"
	}
	return "worker"
}

// IdentityFloor is the node's identity floor for its operator, what its
// sources serve now, and the reset that would be taken now, if any.
func (s *Service) IdentityFloor(ctx context.Context) (models.IdentityFloorView, error) {
	if !floorResetOperator(ctx) {
		return models.IdentityFloorView{}, ErrIdentityFloorResetOperatorOnly
	}
	a := s.gatewaySigning.approved.Load()
	if a == nil {
		return models.IdentityFloorView{}, ErrIdentityFloorResetNotHere
	}
	s.gatewaySigning.passMu.Lock()
	defer s.gatewaySigning.passMu.Unlock()
	view := models.IdentityFloorView{Node: a.nodeKind(), NodeID: s.auditActor(), Waiting: a.sink.Waiting(), InUse: a.files.HeldVersion()}
	plan, ref := s.floorResetCheck(ctx, a, nil, nil, 0)
	view.Floor, view.Sources = plan.floor.String(), plan.sources
	if plan.keyID != 0 {
		view.ApprovalKeyID = keyIDText(plan.keyID)
	}
	path := s.floorResetStampPath()
	stamp, err := readFloorResetStamp(path)
	switch {
	case err != nil:
		ref = stampRefusal(path, err)
	case stamp != nil:
		last := time.Unix(stamp.At, 0).UTC()
		next := last.Add(identityFloorResetEvery)
		view.LastResetAt = &last
		if s.signInNow().Before(next) {
			view.NextResetAt = &next
			// The reset checks the rate limit first, so show names it first.
			ref = refuseReset("rate limit", "a reset ran on this node at %s (ticket %s); the next is allowed from %s", last.Format(time.RFC3339), stamp.Ticket, next.Format(time.RFC3339))
		}
	case path == "":
		ref = refuseReset("rate limit", "this node keeps no state folder (SB_DB_PATH) to hold the reset's rate limit")
	}
	if ref != nil {
		view.Reason = ref.Error()
		return view, nil
	}
	view.ResetAllowed = true
	view.Command = fmt.Sprintf("sandboxd identity-floor reset --from %s --to %s --ticket <ticket> --yes", plan.floor, plan.served)
	if plan.gateway {
		view.Command += " --rotate-approval-key " + keyIDText(plan.keyID)
	}
	return view, nil
}

// ResetIdentityFloor is the operator's reset of this node's identity
// floor from req.From to req.To. The guards run first, read only; then
// the rate limit is written, before the reset, so a crash part way still
// counts; then the reset itself, a compare-and-swap on req.From. The same
// reset sent again within the hour (the CLI's retry after a lost answer)
// answers Again once it is done, or runs again if it was not.
func (s *Service) ResetIdentityFloor(ctx context.Context, req models.IdentityFloorResetRequest) (models.IdentityFloorResetResult, error) {
	ask, perr := parseFloorReset(req)
	a := s.gatewaySigning.approved.Load()
	kind := "node"
	if a != nil {
		kind = a.nodeKind()
	}
	if !floorResetOperator(ctx) {
		s.floorResetRefused(ctx, kind, ask, refuseReset("caller", "%s", ErrIdentityFloorResetOperatorOnly.Error()))
		return models.IdentityFloorResetResult{}, ErrIdentityFloorResetOperatorOnly
	}
	if perr != nil {
		return models.IdentityFloorResetResult{}, perr
	}
	if a == nil {
		return models.IdentityFloorResetResult{}, ErrIdentityFloorResetNotHere
	}
	switch {
	case a.floor != nil && ask.key == 0:
		return models.IdentityFloorResetResult{}, fmt.Errorf("%w: a gateway's reset also rotates the approval key: name the current one in rotate_approval_key", ErrIdentityFloorResetInvalid)
	case a.floor == nil && ask.key != 0:
		return models.IdentityFloorResetResult{}, fmt.Errorf("%w: only a gateway's reset rotates the approval key: leave rotate_approval_key out", ErrIdentityFloorResetInvalid)
	}
	from, to := *ask.from, *ask.to
	out := models.IdentityFloorResetResult{Node: kind, NodeID: s.auditActor(), From: from.String(), To: to.String(), Ticket: ask.ticket}
	s.gatewaySigning.passMu.Lock()
	defer s.gatewaySigning.passMu.Unlock()

	path := s.floorResetStampPath()
	if path == "" {
		return out, s.floorResetRefused(ctx, kind, ask, refuseReset("rate limit", "this node keeps no state folder (SB_DB_PATH) to hold the reset's rate limit"))
	}
	stamp, err := readFloorResetStamp(path)
	if err != nil {
		return out, s.floorResetRefused(ctx, kind, ask, stampRefusal(path, err))
	}
	now := s.signInNow()
	within := stamp != nil && now.Before(time.Unix(stamp.At, 0).Add(identityFloorResetEvery))
	retry := within && stamp.From == from.String() && stamp.To == to.String()
	if retry && s.floorIs(a, to) {
		// The earlier write may have moved the file but not synced it.
		if a.floor == nil {
			if err := a.workerFloor.settle(); err != nil {
				return out, s.floorResetUnclear(ctx, kind, "floor file", ask, fmt.Errorf("%s: %w", a.workerFloor.path, err))
			}
		}
		out.Again = true
		out.Message = fmt.Sprintf("the floor already is %s, from this reset at %s; nothing was written", to, time.Unix(stamp.At, 0).UTC().Format(time.RFC3339))
		return out, nil
	}
	if within && !retry {
		return out, s.floorResetRefused(ctx, kind, ask, refuseReset("rate limit", "a reset ran on this node at %s (ticket %s); the next is allowed from %s",
			time.Unix(stamp.At, 0).UTC().Format(time.RFC3339), stamp.Ticket, time.Unix(stamp.At, 0).Add(identityFloorResetEvery).UTC().Format(time.RFC3339)))
	}
	// The guards read the node's sources afresh: run them only once the
	// rate limit lets the reset through.
	plan, ref := s.floorResetCheck(ctx, a, &from, &to, ask.key)
	if ref != nil {
		return out, s.floorResetRefused(ctx, kind, ask, ref)
	}
	if !retry {
		if err := writeFloorResetStamp(path, floorResetStamp{At: now.Unix(), Ticket: ask.ticket, From: from.String(), To: to.String()}); err != nil {
			return out, s.floorResetRefused(ctx, kind, ask, refuseReset("rate limit file", "cannot write %s (%v): nothing was reset", path, err))
		}
	}
	out.NotAnswered = plan.silent
	if plan.gateway {
		return s.resetGatewayFloor(ctx, ask, plan, out)
	}
	return s.resetWorkerFloor(ctx, a, ask, out)
}

// floorIs reports whether the node's floor is f.
func (s *Service) floorIs(a *approvedIdentity, f floorName) bool {
	if a.floor != nil {
		g := s.gatewaySigner()
		if g == nil {
			return false
		}
		fl, read := g.IdentityFloor()
		return read && floorNameOf(fl.Version, fl.ContentSHA256) == f
	}
	if a.workerFloor == nil {
		return false
	}
	fl, read, _ := a.workerFloor.state()
	return read && floorNameOf(fl.Version, fl.ContentSHA256) == f
}

func (s *Service) resetGatewayFloor(ctx context.Context, ask floorResetAsk, plan floorResetPlan, out models.IdentityFloorResetResult) (models.IdentityFloorResetResult, error) {
	g := s.gatewaySigner()
	from, to := *ask.from, *ask.to
	done, err := g.ResetIdentityFloor(ctx, ask.key, gatewaysigner.FloorReset{
		Cell: plan.cell,
		From: gatewaysigner.CheckedIdentity{Version: from.version, ContentSHA256: bytes.Clone(from.sha[:])},
		To:   gatewaysigner.IdentityFloor{Version: to.version, ContentSHA256: bytes.Clone(to.sha[:]), Approval: bytes.Clone(plan.cellFile.Approval)},
	})
	switch {
	case errors.Is(err, gatewaysigner.ErrFloorResetMoved), errors.Is(err, gatewaysigner.ErrFloorResetRefused):
		return out, s.floorResetRefused(ctx, "gateway", ask, refuseReset("secret", "%v; nothing was reset", err))
	case err != nil:
		// A write that did not finish may have landed, its answer lost on
		// the way back: never "nothing was reset".
		return out, s.floorResetUnclear(ctx, "gateway", "signer Secret", ask, err)
	case done.Again:
		out.Again = true
		out.Message = fmt.Sprintf("the floor already is %s; nothing was written", to)
		return out, nil
	case !done.Rotation.Rotated:
		return out, s.floorResetRefused(ctx, "gateway", ask, refuseReset("key", "the current approval key is %s, not %d: read it again with show", keyIDText(done.Rotation.KeyID), ask.key))
	}
	// A rotation ends a pending reset of the signer Secret, as a plain
	// rotation does.
	gatewaySignerResetPending.Set(0)
	out.ApprovalKeyID, out.PreviousKeyID = keyIDText(done.Rotation.KeyID), keyIDText(done.Rotation.Previous)
	out.Message = fmt.Sprintf("the identity floor moved from version %d to the cell's version %d, and the approval key was rotated (%s replaced %s). "+
		"The gateways wait until the customer's admin approves version %d over it under the new key (aerolvm identity-file approve-helm, or a proposal)",
		from.version, to.version, out.ApprovalKeyID, out.PreviousKeyID, to.version+1)
	s.floorResetDoneTrace(ctx, "gateway", ask, fmt.Sprintf("old_key=%s new_key=%s", out.PreviousKeyID, out.ApprovalKeyID))
	return out, nil
}

func (s *Service) resetWorkerFloor(ctx context.Context, a *approvedIdentity, ask floorResetAsk, out models.IdentityFloorResetResult) (models.IdentityFloorResetResult, error) {
	from, to := *ask.from, *ask.to
	err := a.workerFloor.reset(identity.ApprovedFloor{Version: from.version, ContentSHA256: from.sha[:]},
		identity.ApprovedFloor{Version: to.version, ContentSHA256: shaOrNil(to)})
	switch {
	case errors.Is(err, errWorkerFloorMoved):
		return out, s.floorResetRefused(ctx, "worker", ask, refuseReset("from", "%v: read it again with show", err))
	case errors.Is(err, errRenamedNotSynced):
		// The file was renamed into place: it holds to now. Only its
		// folder's fsync failed, so a crash could still bring back from.
		// Never "nothing was reset".
		return out, s.floorResetUnclear(ctx, "worker", "floor file", ask, fmt.Errorf("%s: %w", a.workerFloor.path, err))
	case err != nil:
		return out, s.floorResetRefused(ctx, "worker", ask, refuseReset("floor file", "could not write %s (%v); nothing was reset", a.workerFloor.path, err))
	}
	if to.version == 0 {
		out.Message = fmt.Sprintf("the floor moved from version %d to 0: this worker takes \"no approved file\" from the gateways at its next pass, and uses its installed file", from.version)
	} else {
		out.Message = fmt.Sprintf("the floor moved from version %d to %d: this worker takes version %d from the gateways at its next pass", from.version, to.version, to.version)
	}
	extra := ""
	if len(out.NotAnswered) > 0 {
		extra = "not_answered=" + strings.Join(out.NotAnswered, ",")
	}
	s.floorResetDoneTrace(ctx, "worker", ask, extra)
	return out, nil
}

func shaOrNil(f floorName) []byte {
	if f.version == 0 {
		return nil
	}
	return bytes.Clone(f.sha[:])
}

// floorResetCheck reads the node's floor and its sources afresh, then runs
// the reset's guards for from → to (show passes nil for both: the floor
// and what the sources serve). It writes nothing. A source that did not
// answer never counts as stuck: a cut link never unlocks a reset.
func (s *Service) floorResetCheck(ctx context.Context, a *approvedIdentity, from, to *floorName, key uint32) (floorResetPlan, *floorResetRefusal) {
	var plan floorResetPlan
	var ref *floorResetRefusal
	if a.floor != nil {
		plan, ref = s.gatewayFloorRead(ctx, a)
	} else {
		plan, ref = s.workerFloorRead(ctx, a)
	}
	if ref != nil {
		return plan, ref
	}
	if from == nil {
		from = &plan.floor
	}
	if to == nil {
		to = &plan.served
	}
	switch {
	case a.files.HeldVersion() != 0:
		return plan, refuseReset("not stuck", "this node uses approved version %d: nothing is stuck", a.files.HeldVersion())
	case !a.sink.Waiting():
		return plan, refuseReset("not stuck", "this node does not wait for the approved identity file: nothing is stuck")
	case plan.floor != *from:
		return plan, refuseReset("from", "this node's floor is %s, not %s", plan.floor, *from)
	case plan.floor.version == 0:
		return plan, refuseReset("from", "this node's floor is 0: there is nothing to reset")
	case len(plan.silent) == len(plan.sources):
		return plan, refuseReset("no answer", "no source answered (%s): a reset needs their answer; retry when they answer", strings.Join(plan.silent, ", "))
	case !plan.agreed:
		return plan, refuseReset("to", "the gateways that answered do not serve the same file: retry when they agree")
	case plan.served != *to:
		return plan, refuseReset("to", "the sources serve %s, not %s", plan.served, *to)
	}
	if plan.gateway {
		return plan, s.gatewayResetGuards(a, plan, *from, *to, key)
	}
	return plan, workerResetGuards(plan, *to)
}

// gatewayFloorRead reads a gateway's floor (its signer Secret's) and the
// cell's file now.
func (s *Service) gatewayFloorRead(ctx context.Context, a *approvedIdentity) (floorResetPlan, *floorResetRefusal) {
	plan := floorResetPlan{gateway: true}
	g := s.gatewaySigner()
	cells := s.ownCellIDs()
	if g == nil || len(cells) == 0 {
		return plan, refuseReset("no read", "this gateway has no signer or no cell id yet; retry in a minute")
	}
	plan.cell = cells[0]
	fl, read := g.IdentityFloor()
	id, _, kerr := g.ApprovalKey()
	if !read || kerr != nil {
		return plan, refuseReset("no read", "this gateway has not read its signer Secret yet; retry in a minute")
	}
	plan.floor, plan.keyID = floorNameOf(fl.Version, fl.ContentSHA256), id
	src := models.IdentityFloorSource{Name: "cell"}
	cl, ok := s.Cluster().(signInApprovalCluster)
	var cur *cluster.SignInFile
	err := errors.New("this node reaches no cell")
	if ok {
		fctx, cancel := context.WithTimeout(ctx, gatewayKeysFetchTimeout)
		cur, err = cl.FetchSignInCurrent(fctx)
		cancel()
	}
	if err != nil {
		src.Error = err.Error()
		plan.sources, plan.silent = []models.IdentityFloorSource{src}, []string{"cell"}
		return plan, nil
	}
	plan.cellFile, plan.served, plan.agreed = cur, servedName(cur), true
	src.Serves = plan.served.String()
	if cur != nil && cur.Version > 0 {
		src.Refusal = a.files.Refusal(identity.ApprovedFile{Version: cur.Version, Content: cur.Content, Approval: cur.Approval}, nil)
	}
	plan.sources = []models.IdentityFloorSource{src}
	return plan, nil
}

// gatewayResetGuards are the gateway's own guards: the Secret's floor is
// one a key it holds approved, above it the cell serves a version whose
// key the restore lost, and the key to rotate is the current one.
func (s *Service) gatewayResetGuards(a *approvedIdentity, plan floorResetPlan, from, to floorName, key uint32) *floorResetRefusal {
	g := s.gatewaySigner()
	if _, ok := g.FloorApproval(plan.cell); !ok {
		return refuseReset("floor", "no key the signer Secret holds approved its floor, version %d: a plain rotation (sandboxd gateway-signer rotate-approval-key) drops it, with no reset", from.version)
	}
	if to.version <= from.version {
		return refuseReset("to", "the cell serves version %d, not above the floor, version %d: see the runbook's \"Identity approval unpublished\"", to.version, from.version)
	}
	if why := plan.sources[0].Refusal; why != identity.ApprovalRefusedUnknownKey {
		return refuseReset("not stuck", "the cell's version %d fails the check on %q, not unknown_key: a reset is only for a version whose approval key the restore lost", to.version, why)
	}
	if key != 0 && key != plan.keyID {
		return refuseReset("key", "the current approval key is %s, not %d: read it again with show", keyIDText(plan.keyID), key)
	}
	return nil
}

// workerFloorRead reads a worker's floor file and what every gateway
// serves now.
func (s *Service) workerFloorRead(ctx context.Context, a *approvedIdentity) (floorResetPlan, *floorResetRefusal) {
	var plan floorResetPlan
	if a.workerFloor == nil {
		return plan, refuseReset("floor file", "this worker keeps no floor file (no SB_DB_PATH): it has no floor to reset")
	}
	fl, read, err := a.workerFloor.current()
	if !read {
		return plan, refuseReset("floor file", "cannot read the floor file %s (%v): fix it, or remove it by hand (see the SandboxdIdentityWaiting runbook)", a.workerFloor.path, err)
	}
	plan.floor = floorNameOf(fl.Version, fl.ContentSHA256)
	feed, ok := s.Cluster().(everyGatewayFeed)
	if !ok {
		return plan, refuseReset("no answer", "this worker reaches no gateway")
	}
	fctx, cancel := context.WithTimeout(ctx, gatewayKeysFetchTimeout)
	answers, err := feed.FetchGatewayKeysFromEveryGateway(fctx, cluster.GatewayKeysAsk{SignIn: true})
	cancel()
	if err != nil {
		return plan, refuseReset("no answer", "no gateway answered (%v): a reset needs their answer; retry when they answer", err)
	}
	first := true
	plan.agreed = true
	for _, ans := range answers {
		src := models.IdentityFloorSource{Name: ans.NodeID}
		switch {
		case ans.Err != nil:
			src.Error = ans.Err.Error()
		case ans.Answer.SignIn == nil:
			src.Error = "it has not read the cell since it started"
		}
		if src.Error != "" {
			plan.sources, plan.silent = append(plan.sources, src), append(plan.silent, ans.NodeID)
			continue
		}
		f := ans.Answer.SignIn
		n := servedName(f)
		src.Serves = n.String()
		if n.version > 0 {
			src.Refusal = a.files.Refusal(identity.ApprovedFile{Version: f.Version, Content: f.Content, Approval: f.Approval}, nil)
		}
		if first {
			plan.served, first = n, false
		} else if n != plan.served {
			plan.agreed = false
		}
		plan.sources = append(plan.sources, src)
	}
	return plan, nil
}

// workerResetGuards are the worker's own: the gateways' version is
// refused only because of the floor, or every gateway that answered says
// "no approved file".
func workerResetGuards(plan floorResetPlan, to floorName) *floorResetRefusal {
	if to.version == 0 {
		return nil
	}
	for _, src := range plan.sources {
		if src.Error != "" {
			continue
		}
		if src.Refusal != identity.ApprovalRefusedBelowFloor && src.Refusal != identity.ApprovalRefusedFloorHash {
			return refuseReset("not stuck", "gateway %s serves version %d, which this worker refuses on %q, not below_floor or floor_hash: a reset does not fix that", src.Name, to.version, src.Refusal)
		}
	}
	return nil
}

// floorResetStamp is the rate-limit file: the last reset on this node.
type floorResetStamp struct {
	At     int64  `json:"at"`
	Ticket string `json:"ticket"`
	From   string `json:"from"`
	To     string `json:"to"`
}

func (s *Service) floorResetStampPath() string {
	dir := secretAuditDataDir(s.cfg.DBPath)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, identityFloorResetName)
}

// readFloorResetStamp is the last reset, nil for none. A file it cannot
// read or parse is an error: the reset is refused (stampRefusal), never
// let through.
func readFloorResetStamp(path string) (*floorResetStamp, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st floorResetStamp
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.At <= 0 {
		return nil, errors.New("it names no reset time")
	}
	return &st, nil
}

func writeFloorResetStamp(path string, st floorResetStamp) error {
	raw, _ := json.Marshal(st) // strings and an int: it always encodes
	return writeFileAtomicDurable(path, append(raw, '\n'), 0o600)
}

// stampRefusal names the rate-limit file that blocks the reset, and the
// way out: the operator checks it, and removes it by hand.
func stampRefusal(path string, err error) *floorResetRefusal {
	return refuseReset("rate limit file", "cannot read %s (%v): it holds this node's reset rate limit. Check it (the last reset and its ticket), then remove it by hand to reset again; see the runbook's \"Identity floor reset\"", path, err)
}

// floorResetRefused writes the refusal's audit record and log line, counts
// it, and returns it.
func (s *Service) floorResetRefused(ctx context.Context, kind string, ask floorResetAsk, ref *floorResetRefusal) error {
	identityFloorResets.Add(floorResetRefusedKey, 1)
	s.auditFloorReset(ctx, secretAuditResultFailure, "refused:floor reset ("+ref.guard+")", kind, ask, "")
	if s.logger != nil {
		s.logger.Warn("identity: an identity floor reset was refused; nothing was reset",
			"node", kind, "guard", ref.guard, "from", nameText(ask.from), "to", nameText(ask.to), "ticket", ask.ticket, "reason", ref.msg)
	}
	return ref
}

// floorResetUnclear is a reset whose write of what did not finish but may
// have landed. Like a reset done, it counts (key failed, which pages),
// writes an audit record (failed:floor reset) and a WARN line. It answers
// 503, which never says that nothing was reset.
func (s *Service) floorResetUnclear(ctx context.Context, kind, what string, ask floorResetAsk, err error) error {
	identityFloorResets.Add(floorResetFailedKey, 1)
	s.auditFloorReset(ctx, secretAuditResultFailure, "failed:floor reset", kind, ask, "")
	if s.logger != nil {
		s.logger.Warn("identity: the identity floor reset's write of the "+what+" did not finish; the reset may have been written: run show",
			"node", kind, "from", nameText(ask.from), "to", nameText(ask.to), "ticket", ask.ticket, "error", err)
	}
	return fmt.Errorf("%w: %s: %v", ErrIdentityFloorResetUnavailable, what, err)
}

// floorResetDoneTrace writes a reset's audit record and log line, and
// counts it: SandboxdIdentityFloorReset pages on it.
func (s *Service) floorResetDoneTrace(ctx context.Context, kind string, ask floorResetAsk, extra string) {
	identityFloorResets.Add(floorResetDone, 1)
	s.auditFloorReset(ctx, secretAuditResultSuccess, "floor:reset", kind, ask, extra)
	if s.logger != nil {
		s.logger.Warn("identity: the operator reset this node's identity floor, a guard weakened on purpose (break-glass)",
			"node", kind, "from", nameText(ask.from), "to", nameText(ask.to), "ticket", ask.ticket, "extra", extra)
	}
}

func nameText(f *floorName) string {
	if f == nil {
		return ""
	}
	return f.String()
}

// auditFloorReset writes one identity_approval record of a reset or a
// refused one: the node, the floors from and to with their SHA-256, the
// ticket and the caller.
func (s *Service) auditFloorReset(ctx context.Context, result, reason, kind string, ask floorResetAsk, extra string) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	actor := s.auditActor()
	ticket := ask.ticket
	if ticket == "" {
		ticket = "-"
	}
	ref := fmt.Sprintf("identity-floor node=%s/%s from=%s to=%s ticket=%s", kind, actor, nameOrDash(ask.from), nameOrDash(ask.to), ticket)
	by := AuditCallerFromContext(ctx)
	if by != nil {
		ref += " by_kind=" + by.Kind
		if by.Name != "" {
			ref += fmt.Sprintf(" by_name=%q", by.Name)
		}
	}
	if extra != "" {
		ref += " " + extra
	}
	ic := &auditlog.IdentityConfig{}
	if ask.to != nil && ask.to.version > 0 {
		ic.NewHash = hex.EncodeToString(ask.to.sha[:])
	}
	if ask.from != nil && ask.from.version > 0 {
		ic.OldHash = hex.EncodeToString(ask.from.sha[:])
	}
	ev := SecretAuditEvent{
		Time: s.signInNow().UTC(), Actor: actor, NodeID: actor, Result: result, Reason: reason,
		Kind: auditlog.KindIdentityApproval, Ref: ref, IdentityConfig: ic,
	}
	if s.auditCallerWritesAllowed() {
		ev.Caller = by
	}
	ensureSecretAuditEventID(&ev)
	if durable, ok := sink.(DurableSecretAuditSink); ok {
		if err := durable.EmitDurable(ev); err != nil && s.logger != nil {
			s.logger.Warn("identity_approval: record not written", "ref", ref, "error", err)
		}
		return
	}
	sink.Emit(ev)
}

func nameOrDash(f *floorName) string {
	if f == nil {
		return "-"
	}
	return f.String()
}
