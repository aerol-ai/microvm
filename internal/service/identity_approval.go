package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The customer approves a split cell's identity file at its own gateways
// (plans/managed-sandbox-plane.md Phase 4i part 2, #2168). The cell stores
// files and proposals; only a gateway holds the approval key, so only a
// gateway signs. Three kinds of approval, each the next version:
//
//	console  Aerol proposed a file (planned: Aerol sends none yet); the
//	         customer's admin read it here and approved it
//	         (ApproveSignInProposal)
//	helm     the customer changed their Helm ConfigMap; a gateway signs the
//	         new file on its next pass (helmPass)
//	rekey    the approval key changed; the version in force is approved
//	         again under the new key, the same bytes
//
// Every approval is made against the version this gateway checked and uses
// (approvalBase), never against the Secret's floor: a Secret put back from
// a backup can hold an older floor, and an approval on it would be one the
// cell refuses for good.
//
// Each write goes to the Secret first (gatewaysigner ApproveIdentity), then
// to the cell. A cell that does not answer loses nothing: every signing
// pass sends the floor again while the cell is behind it (republishFloor).
// A cell that refuses for good, while it still serves the approval's base
// (the proposal expired or was withdrawn meanwhile), gets the floor put
// back (takeBack): a floor above every version the cell can serve would
// keep every restarted gateway waiting. That is the rollback rule.
//
// Evidence: the cell's action log is written only by its servers, so a
// gateway records each approval and each refused one in its own audit chain
// (kind identity_approval): who (Caller, and by= in Ref), which version and
// base (Ref), and the hashes and lines that changed (IdentityConfig).

var (
	// ErrSignInApprovalsOff is an approval route on any node but a remote
	// cell's signer gateway with sign-in identity on (404).
	ErrSignInApprovalsOff = errors.New("identity-file approvals are made at a remote cell's gateways only, with sign-in identity on")
	// ErrSignInApproverCaller is an approval route called by anyone but
	// the customer's own admin (403).
	ErrSignInApproverCaller = errors.New("only the customer's own admin approves an identity file: sign in through your identity provider, or use an API token that is not an operator token")
	// ErrSignInApprovalUnavailable is an approval this gateway cannot make
	// now (503): nothing was approved.
	ErrSignInApprovalUnavailable = errors.New("this gateway cannot approve an identity file now; nothing was approved")
	// ErrSignInProposalNotFound is an approval of a proposal the cell does
	// not hold (404).
	ErrSignInProposalNotFound = errors.New("the cell holds no such sign-in proposal: never made, withdrawn, approved already, or expired")
	// ErrSignInApprovalChecks is an approval with a failed check (409):
	// the answer lists the checks, and nothing was approved.
	ErrSignInApprovalChecks = errors.New("a check failed; nothing was approved")
	// ErrSignInApprovalStale is an approval another one overtook (409).
	ErrSignInApprovalStale = errors.New("another identity-file version was approved since this one was read; nothing was approved: read it again")
	// ErrSignInApprovalRefused is an approval the cell refused for good
	// (409): the gateways took it back when the cell still served its base.
	ErrSignInApprovalRefused = errors.New("the cell refused the approval")
	// ErrSignInApprovalExpired is an approval whose proposal expired before
	// the cell took it (410).
	ErrSignInApprovalExpired = errors.New("the proposal expired before the cell took the approval: ask for it again")
	// ErrSignInApprovalInvalid is an approve body that does not name what
	// the admin read (400).
	ErrSignInApprovalInvalid = errors.New("base_version and content_sha256 (64 hex characters) must name the version and file you read")
	// ErrSignInRecoveryOnly is an admin's approval of the Helm file when
	// no wiped Secret calls for it (409): a gateway signs Helm changes by
	// itself.
	ErrSignInRecoveryOnly = errors.New("an admin approves the Helm file only after a wiped signer Secret, when the cell's version is one no gateway can check; a gateway signs each Helm change by itself")
)

const (
	// signInWriteTimeout bounds one publish to the cell: an approval call
	// answers 202 after it, and the pass sends the approval again.
	signInWriteTimeout = 10 * time.Second
	// signInApprovalLogEvery throttles each approval log line.
	signInApprovalLogEvery = 10 * time.Minute
	// auditSubsystemIdentityApproval names the Helm path's and the rekey's
	// audit caller: system:identity-approval.
	auditSubsystemIdentityApproval = "identity-approval"
)

// identityApprovalUnpublished is aerolvm_identity_approval_unpublished_seconds
// on a signer gateway: how long ago the gateways approved a version the
// cell has not taken, 0 when it has (alert:
// SandboxdIdentityApprovalUnpublished).
var identityApprovalUnpublished = expvar.NewInt("aerolvm_identity_approval_unpublished_seconds")

// signInApprovalCluster is a gateway's way to the cell's sign-in state
// (cluster.Agent).
type signInApprovalCluster interface {
	FetchSignIn(context.Context) (cluster.SignInState, error)
	FetchSignInCurrent(context.Context) (*cluster.SignInFile, error)
	PublishSignInApproval(context.Context, cluster.SignInApproveWrite) (*cluster.SignInFile, error)
}

var _ signInApprovalCluster = (*cluster.Agent)(nil)

// UseIdentityConfigMap makes this signer gateway read the customer's Helm
// identity file with read (pkg/daemon): through the Kubernetes API, never
// the pod's mount, which each pod updates at its own time. read reports
// false when the ConfigMap lacks the key.
func (s *Service) UseIdentityConfigMap(read func(context.Context) ([]byte, bool, error)) {
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	st.helm = read
}

func (s *Service) helmReader() func(context.Context) ([]byte, bool, error) {
	st := &s.gatewaySigning
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.helm
}

// signInApprover is the approval routes' gate: a signer gateway that takes
// approved files, and the customer's own caller.
func (s *Service) signInApprover(ctx context.Context) (*approvedIdentity, *gatewaysigner.Signer, signInApprovalCluster, error) {
	a := s.gatewaySigning.approved.Load()
	g := s.gatewaySigner()
	cl, ok := s.Cluster().(signInApprovalCluster)
	if a == nil || a.floor == nil || g == nil || !ok {
		return nil, nil, nil, ErrSignInApprovalsOff
	}
	if !gatewayTokenCaller(ctx) {
		return nil, nil, nil, ErrSignInApproverCaller
	}
	return a, g, cl, nil
}

// signInBase is what a new approval is made against.
type signInBase struct {
	version uint64
	sha     [32]byte
	// cfg is the base's file parsed, for the diff and the jwks_file rule;
	// nil when the gateway cannot check the base (recovery).
	cfg *identity.Config
	// recovery: the base is the cell's version, which no gateway can check
	// after a wiped signer Secret (coordinator's (b)).
	recovery bool
	// resetFloor: a recovery over the floor an operator's reset moved to
	// the cell's version (#2228), not over a wiped Secret. Its write
	// needs that floor exactly (FloorIs), not no floor (FloorBelow 1).
	resetFloor bool
}

// approvalBase is the base of an approval this gateway makes now: the
// version it checked and uses, 0 for the Helm file. A gateway that waits
// makes none, but for the recovery after a wiped Secret.
func (s *Service) approvalBase(a *approvedIdentity, g *gatewaysigner.Signer) (signInBase, error) {
	fl, read := g.IdentityFloor()
	if !read {
		return signInBase{}, fmt.Errorf("%w: it has not read its signer Secret yet; retry in a minute", ErrSignInApprovalUnavailable)
	}
	if a.sink.Waiting() {
		if b, ok := s.signInRecovery(a, g, fl); ok {
			return b, nil
		}
		return signInBase{}, fmt.Errorf("%w: it waits for the approved identity file (see the SandboxdIdentityWaiting runbook)", ErrSignInApprovalUnavailable)
	}
	// A floor above it is no refusal here: the Secret's write decides.
	// The same approval sent again (the admin's retry after a 202) is
	// answered as done; any other is stale there.
	b := signInBase{cfg: a.sink.LastGood()}
	if f, _, ok := a.files.Held(); ok {
		b.version, b.sha = f.Version, sha256.Sum256(f.Content)
	}
	return b, nil
}

// signInRecovery is the base of the admin's approval after a wiped signer
// Secret that no gateway could approve again (every gateway restarted, so
// none had checked the cell's version under the lost key). Allowed only
// while the Secret holds no floor, this gateway holds no version, and the
// cell's version fails the check on unknown_key and nothing else it can
// see: its approval names a key the Secret no longer holds.
//
// The same recovery is offered over a reset floor (#2228): the floor an
// operator's reset moved to the cell's version, which is exactly the
// cell's file and which no key the Secret holds approved. A floor that
// checks, or any other version or file, still refuses it.
func (s *Service) signInRecovery(a *approvedIdentity, g *gatewaysigner.Signer, fl gatewaysigner.IdentityFloor) (signInBase, bool) {
	seen := a.cell.Load()
	if seen == nil || seen.file == nil || a.files.HeldVersion() != 0 {
		return signInBase{}, false
	}
	f := seen.file
	sum := sha256.Sum256(f.Content)
	reset := false
	if fl.Version != 0 {
		cells := s.ownCellIDs()
		if fl.Version != f.Version || !bytes.Equal(fl.ContentSHA256, sum[:]) || len(cells) == 0 {
			return signInBase{}, false
		}
		if _, checks := g.FloorApproval(cells[0]); checks {
			return signInBase{}, false
		}
		reset = true
	}
	if a.files.Refusal(identity.ApprovedFile{Version: f.Version, Content: f.Content, Approval: f.Approval}, nil) != identity.ApprovalRefusedUnknownKey {
		return signInBase{}, false
	}
	return signInBase{version: f.Version, sha: sum, recovery: true, resetFloor: reset}, true
}

// guardRecovery sets the write's rule for a recovery: no floor at all
// after a wipe, or exactly the reset floor (#2228).
func (b signInBase) guardRecovery(ir *gatewaysigner.IdentityApproval) {
	switch {
	case b.resetFloor:
		ir.FloorIs = &gatewaysigner.CheckedIdentity{Version: b.version, ContentSHA256: bytes.Clone(b.sha[:])}
	case b.recovery:
		ir.FloorBelow = 1
	}
}

// ListSignInProposals is the cell's proposals as this gateway judges them,
// and the file it uses.
func (s *Service) ListSignInProposals(ctx context.Context) (models.SignInProposalList, error) {
	a, g, cl, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInProposalList{}, err
	}
	st, err := fetchSignIn(ctx, cl)
	if err != nil {
		return models.SignInProposalList{}, err
	}
	file := s.signInFileView(a, g)
	now := s.signInNow()
	out := models.SignInProposalList{Proposals: make([]models.SignInProposalView, 0, len(st.Proposals)), File: file}
	for _, p := range st.Proposals {
		out.Proposals = append(out.Proposals, proposalView(p, file, now))
	}
	return out, nil
}

// SignInProposal is one proposal against the file this gateway uses: its
// bytes, one line per change, and the checks an approval runs now.
func (s *Service) SignInProposal(ctx context.Context, id string) (models.SignInProposalDetail, error) {
	a, g, cl, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInProposalDetail{}, err
	}
	st, err := fetchSignIn(ctx, cl)
	if err != nil {
		return models.SignInProposalDetail{}, err
	}
	p, ok := findProposal(st, id)
	if !ok {
		return models.SignInProposalDetail{}, ErrSignInProposalNotFound
	}
	now := s.signInNow()
	out := models.SignInProposalDetail{SignInProposalView: proposalView(p, s.signInFileView(a, g), now), Content: string(p.Content)}
	b, err := s.approvalBase(a, g)
	if err != nil {
		out.Checks = []models.SignInCheck{{Text: err.Error()}}
		return out, nil
	}
	cfg, checks := proposalChecks(p, b, nil, now)
	out.Checks = checks
	if cfg != nil {
		out.Changes = changeLines(b.cfg, cfg)
	}
	return out, nil
}

// ApproveSignInProposal approves a console proposal: the admin names the
// base and the bytes they read, so only those are approved. It answers
// with Taken when the cell took it; Taken false (202) when the gateways
// hold the approval and the cell has not answered.
func (s *Service) ApproveSignInProposal(ctx context.Context, id string, req models.SignInApproveRequest) (models.SignInApproveResult, error) {
	a, g, cl, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInApproveResult{}, err
	}
	if _, ok := parseSHA256Hex(req.ContentSHA256); !ok {
		return models.SignInApproveResult{}, ErrSignInApprovalInvalid
	}
	cells := s.ownCellIDs()
	if len(cells) == 0 {
		return models.SignInApproveResult{}, fmt.Errorf("%w: this node has no cell id yet; retry in a minute", ErrSignInApprovalUnavailable)
	}
	st, err := fetchSignIn(ctx, cl)
	if err != nil {
		return models.SignInApproveResult{}, err
	}
	p, ok := findProposal(st, id)
	if !ok {
		return models.SignInApproveResult{}, ErrSignInProposalNotFound
	}
	b, err := s.approvalBase(a, g)
	if err != nil {
		return models.SignInApproveResult{}, err
	}
	if b.recovery && !servesBase(st.Current, b) {
		return models.SignInApproveResult{}, ErrSignInApprovalStale
	}
	now := s.signInNow()
	cfg, checks := proposalChecks(p, b, &req, now)
	if failed(checks) {
		return models.SignInApproveResult{Checks: checks, Message: ErrSignInApprovalChecks.Error()}, ErrSignInApprovalChecks
	}
	ap := identity.SignInApproval{
		Source: identity.SignInFromConsole, Cell: cells[0], ProposalID: p.ID,
		BaseVersion: b.version, Version: b.version + 1, ContentSHA256: sha256.Sum256(p.Content),
		Approver: apiTokenCreator(ctx),
	}
	if b.version > 0 {
		ap.BaseSHA256 = b.sha
	}
	ir := gatewaysigner.IdentityApproval{Approval: ap}
	b.guardRecovery(&ir)
	made, err := g.ApproveIdentity(ctx, ir)
	if err != nil {
		return models.SignInApproveResult{Checks: checks}, signInApproveError(err)
	}
	reason := "approved:console"
	if b.recovery {
		reason = "approved:recovery"
	}
	if !made.Again {
		s.auditIdentityApproval(ctx, secretAuditResultSuccess, reason, ap, b.cfg, cfg, "")
	}
	w := cluster.SignInApproveWrite{ProposalID: p.ID, Version: ap.Version, ContentSHA256: ap.ContentSHA256[:], Approval: made.Floor.Approval}
	if b.version > 0 {
		w.BaseSHA256 = b.sha[:]
	}
	return s.finishApproval(ctx, a, g, cl, w, made, b, ap, checks)
}

// SignInFile is the file this gateway uses, and where the approvals stand.
func (s *Service) SignInFile(ctx context.Context) (models.SignInFileView, error) {
	a, g, _, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInFileView{}, err
	}
	return s.signInFileView(a, g), nil
}

// SignInHelm is the customer's Helm identity file as this gateway reads it
// through the Kubernetes API, and what an approval of it would make.
func (s *Service) SignInHelm(ctx context.Context) (models.SignInHelmView, error) {
	a, g, _, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInHelmView{}, err
	}
	raw, err := s.readHelm(ctx)
	if err != nil {
		return models.SignInHelmView{}, err
	}
	sum := sha256.Sum256(raw)
	out := models.SignInHelmView{Content: string(raw), ContentSHA256: hex.EncodeToString(sum[:])}
	b, err := s.approvalBase(a, g)
	if err != nil {
		out.Checks = []models.SignInCheck{{Text: err.Error()}}
		return out, nil
	}
	cfg, checks, _ := helmChecks(raw, b, nil)
	out.BaseVersion, out.Checks = b.version, checks
	if b.version > 0 {
		out.BaseSHA256 = hex.EncodeToString(b.sha[:])
	}
	if cfg != nil {
		out.Changes = changeLines(b.cfg, cfg)
	}
	return out, nil
}

// ApproveSignInHelm is the admin's approval of the Helm file after a wiped
// signer Secret no gateway could approve again (coordinator's (b)): the
// nodes wait until it, since a gateway does not go back to the Helm file
// by itself, which could undo a console change. The admin names the
// cell's version and its hash, and the Helm file's hash, as the answer of
// SignInHelm shows them; it is signed as the cell's version + 1.
func (s *Service) ApproveSignInHelm(ctx context.Context, req models.SignInApproveRequest) (models.SignInApproveResult, error) {
	a, g, cl, err := s.signInApprover(ctx)
	if err != nil {
		return models.SignInApproveResult{}, err
	}
	want, ok := parseSHA256Hex(req.ContentSHA256)
	if !ok {
		return models.SignInApproveResult{}, ErrSignInApprovalInvalid
	}
	baseSum, ok := parseSHA256Hex(req.BaseSHA256)
	if !ok {
		return models.SignInApproveResult{}, fmt.Errorf("%w: base_sha256 must name the cell's version you read", ErrSignInApprovalInvalid)
	}
	cells := s.ownCellIDs()
	if len(cells) == 0 {
		return models.SignInApproveResult{}, fmt.Errorf("%w: this node has no cell id yet; retry in a minute", ErrSignInApprovalUnavailable)
	}
	fl, read := g.IdentityFloor()
	if !read {
		return models.SignInApproveResult{}, fmt.Errorf("%w: it has not read its signer Secret yet; retry in a minute", ErrSignInApprovalUnavailable)
	}
	b, ok := s.signInRecovery(a, g, fl)
	if !ok {
		return models.SignInApproveResult{}, ErrSignInRecoveryOnly
	}
	raw, err := s.readHelm(ctx)
	if err != nil {
		return models.SignInApproveResult{}, err
	}
	cfg, checks, _ := helmChecks(raw, b, &req)
	if b.version != req.BaseVersion || b.sha != baseSum {
		checks = append(checks, models.SignInCheck{Text: fmt.Sprintf("you read the cell's version %d (sha256 %s); the cell serves version %d (sha256 %s): read it again",
			req.BaseVersion, shortHex(baseSum[:]), b.version, shortHex(b.sha[:]))})
	}
	if failed(checks) {
		return models.SignInApproveResult{Checks: checks, Message: ErrSignInApprovalChecks.Error()}, ErrSignInApprovalChecks
	}
	ap := identity.SignInApproval{
		Source: identity.SignInFromHelm, Cell: cells[0], BaseVersion: b.version, BaseSHA256: b.sha,
		Version: b.version + 1, ContentSHA256: want, Approver: apiTokenCreator(ctx),
	}
	ir := gatewaysigner.IdentityApproval{Approval: ap, HelmSHA256: want[:]}
	b.guardRecovery(&ir)
	made, err := g.ApproveIdentity(ctx, ir)
	if err != nil {
		return models.SignInApproveResult{Checks: checks}, signInApproveError(err)
	}
	if !made.Again {
		s.auditIdentityApproval(ctx, secretAuditResultSuccess, "approved:recovery", ap, nil, cfg, "")
	}
	w := cluster.SignInApproveWrite{Content: raw, Version: ap.Version, BaseSHA256: b.sha[:], ContentSHA256: want[:], Approval: made.Floor.Approval}
	a.signed.Store(&w)
	return s.finishApproval(ctx, a, g, cl, w, made, b, ap, checks)
}

// finishApproval sends a signed approval to the cell and says how it
// ended: taken, held by the gateways only (the pass sends it again), or
// refused and taken back.
func (s *Service) finishApproval(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, w cluster.SignInApproveWrite,
	made gatewaysigner.IdentityApproved, b signInBase, ap identity.SignInApproval, checks []models.SignInCheck) (models.SignInApproveResult, error) {
	out := models.SignInApproveResult{Version: ap.Version, ContentSHA256: hex.EncodeToString(ap.ContentSHA256[:]), Checks: checks}
	if held, ok := g.FloorApproval(ap.Cell); ok && held.Version == ap.Version {
		at := held.ApprovedAt.UTC()
		out.ApprovedAt = &at
	}
	err := s.sendApproval(ctx, a, g, cl, w, made.Floor, b, ap)
	switch {
	case err == nil:
		out.Taken = true
		out.Message = fmt.Sprintf("approved; the cell took version %d", ap.Version)
		return out, nil
	case errors.Is(err, ErrSignInApprovalRefused), errors.Is(err, ErrSignInApprovalExpired):
		out.Message = err.Error()
		return out, err
	}
	out.Message = fmt.Sprintf("approved; the cell has not taken version %d yet. The gateways send it again every %s: check it with GET /v1/identity/signin/file", ap.Version, gatewaySignerPassEvery)
	return out, nil
}

// sendApproval publishes w, which the floor made holds, and offers the
// file the cell answers. A refusal for good takes the floor back while the
// cell still serves the base (takeBack).
func (s *Service) sendApproval(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, w cluster.SignInApproveWrite,
	made gatewaysigner.IdentityFloor, b signInBase, ap identity.SignInApproval) error {
	pctx, cancel := context.WithTimeout(ctx, signInWriteTimeout)
	cur, err := cl.PublishSignInApproval(pctx, w)
	cancel()
	if err == nil {
		identityApprovalUnpublished.Set(0)
		s.offerSignedFile(a, cur)
		return nil
	}
	if !refusedForGood(err) {
		return err
	}
	why := signInRefusalWord(err)
	// The cell's own words stay out of the record: Aerol's side wrote them.
	s.auditIdentityApproval(ctx, secretAuditResultFailure, "refused:"+why, ap, nil, nil, "")
	back := s.takeBack(ctx, a, g, cl, made, b, ap.Cell)
	msg := fmt.Sprintf("the cell refused version %d (%s)", ap.Version, why)
	if back {
		msg += "; the gateways took the approval back"
	}
	if errors.Is(err, cluster.ErrSignInExpired) {
		return fmt.Errorf("%w: %s", ErrSignInApprovalExpired, msg)
	}
	return fmt.Errorf("%w: %s", ErrSignInApprovalRefused, msg)
}

// takeBack puts the Secret's floor back below made when the cell, read
// again, still serves the approval's base: then the refusal is one no
// retry fixes (an expired or withdrawn proposal), and a floor above the
// cell would keep every restarted gateway waiting. A cell on another
// version keeps the floor: the next pass sends it, or the runbook takes
// over (a restored cell).
func (s *Service) takeBack(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, made gatewaysigner.IdentityFloor, b signInBase, cell string) bool {
	fctx, cancel := context.WithTimeout(ctx, gatewayKeysFetchTimeout)
	cur, err := cl.FetchSignInCurrent(fctx)
	cancel()
	if err != nil || !servesBase(cur, b) {
		return false
	}
	var was *gatewaysigner.IdentityFloor
	// The floor before it is the base, under a key the Secret holds
	// (RevertIdentity checks it), or none for base 0. A base that fails
	// on unknown_key was approved after a wipe (signInRecovery), which
	// left no floor: that one goes back to none.
	// A recovery over a reset floor (#2228) goes back to that floor, never
	// to none, so "no approved file" stays refused.
	switch {
	case b.resetFloor:
		was = &gatewaysigner.IdentityFloor{Version: b.version, ContentSHA256: bytes.Clone(b.sha[:]), Approval: cur.Approval, HelmSHA256: gatewaysigner.HelmUnread()}
	case b.version > 0 && a.files.Refusal(identity.ApprovedFile{Version: cur.Version, Content: cur.Content, Approval: cur.Approval}, nil) != identity.ApprovalRefusedUnknownKey:
		was = &gatewaysigner.IdentityFloor{Version: b.version, ContentSHA256: bytes.Clone(b.sha[:]), Approval: cur.Approval, HelmSHA256: made.HelmSHA256}
	}
	reverted, err := g.RevertIdentity(ctx, made, was, cell)
	if err != nil {
		s.logApproval("revert", "identity: the cell refused an approval for good, and the gateways could not take it back; restarted gateways wait until a new approval",
			"version", made.Version, "error", err)
		return false
	}
	return reverted
}

// servesBase reports whether cur, the cell's current file, is b.
func servesBase(cur *cluster.SignInFile, b signInBase) bool {
	if b.version == 0 {
		return cur == nil
	}
	return cur != nil && cur.Version == b.version && sha256.Sum256(cur.Content) == b.sha
}

// refusedForGood reports a cell refusal that a retry of the same write
// cannot change.
func refusedForGood(err error) bool {
	for _, e := range []error{cluster.ErrSignInExpired, cluster.ErrSignInUnknown, cluster.ErrSignInStale, cluster.ErrSignInMismatch, cluster.ErrSignInInvalid} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func signInRefusalWord(err error) string {
	switch {
	case errors.Is(err, cluster.ErrSignInExpired):
		return "expired"
	case errors.Is(err, cluster.ErrSignInUnknown):
		return "unknown_proposal"
	case errors.Is(err, cluster.ErrSignInStale):
		return "stale"
	case errors.Is(err, cluster.ErrSignInMismatch):
		return "mismatch"
	}
	return "invalid"
}

// offerSignedFile offers the file the cell took, so this gateway uses it
// now rather than at its next pass.
func (s *Service) offerSignedFile(a *approvedIdentity, f *cluster.SignInFile) {
	if f == nil || len(f.Approval) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg, ap, err := a.files.Offer(identity.ApprovedFile{Version: f.Version, Content: f.Content, Approval: f.Approval}, a.sink.LastGood())
	if err == nil && cfg != nil {
		a.sink.UseApproved(cfg, ap.Version)
	}
}

// signInApproveError is a signer's refusal as the route's.
func signInApproveError(err error) error {
	switch {
	case errors.Is(err, gatewaysigner.ErrIdentityStale), errors.Is(err, gatewaysigner.ErrIdentityFloorHeld):
		return fmt.Errorf("%w (%v)", ErrSignInApprovalStale, err)
	case errors.Is(err, gatewaysigner.ErrInvalid):
		return fmt.Errorf("%w: %v", ErrSignInApprovalInvalid, err)
	}
	return fmt.Errorf("%w: %v", ErrSignInApprovalUnavailable, err)
}

// gatewayIdentityPass is a signer gateway's part of the signing pass,
// after the read of the sources (approvedIdentityPass). In order, at most
// one write a pass:
//  1. the floor is above the cell's version: send it again;
//  2. this gateway uses a version above the floor that a key in the
//     Secret signed (a Secret put back from a backup): raise the floor to
//     it, nothing new signed;
//  3. it uses a version above the floor that a key the Secret no longer
//     holds signed (a wiped or put-back Secret): approve it again under
//     the current key (rekey after wipe);
//  4. otherwise a changed Helm file is signed as the next version.
func (s *Service) gatewayIdentityPass(ctx context.Context, a *approvedIdentity) {
	g := s.gatewaySigner()
	cl, ok := s.Cluster().(signInApprovalCluster)
	if a.floor == nil || g == nil || !ok {
		return
	}
	fl, read := g.IdentityFloor()
	seen := a.cell.Load()
	if !read || seen == nil {
		return
	}
	cells := s.ownCellIDs()
	if len(cells) == 0 {
		return
	}
	var cellVersion uint64
	if seen.file != nil {
		cellVersion = seen.file.Version
	}
	if fl.Version > cellVersion {
		s.republishFloor(ctx, a, g, cl, fl, cells[0])
		return
	}
	identityApprovalUnpublished.Set(0)
	if a.sink.Waiting() {
		return
	}
	held, _, ok := a.files.Held()
	if ok && fl.Version < held.Version {
		s.catchUpFloor(ctx, a, g, cl, held, fl, cells[0])
		return
	}
	if fl.Version == a.files.HeldVersion() && cellVersion == fl.Version {
		s.helmPass(ctx, a, g, cl, fl, cells[0])
	}
}

// republishFloor sends the floor to the cell again: an approval whose
// write the cell did not answer, here or on another gateway.
func (s *Service) republishFloor(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, fl gatewaysigner.IdentityFloor, cell string) {
	ap, ok := g.FloorApproval(cell)
	if !ok {
		s.logApproval("floor", "identity: the signer Secret's approved identity file does not check under its own approval keys, so it is not sent to the cell",
			"version", fl.Version)
		return
	}
	if !ap.ApprovedAt.IsZero() {
		identityApprovalUnpublished.Set(int64(s.signInNow().Sub(ap.ApprovedAt) / time.Second))
	}
	w := cluster.SignInApproveWrite{Version: fl.Version, ContentSHA256: bytes.Clone(fl.ContentSHA256), Approval: bytes.Clone(fl.Approval)}
	if ap.BaseVersion > 0 {
		w.BaseSHA256 = bytes.Clone(ap.BaseSHA256[:])
	}
	if ap.Source == identity.SignInFromConsole {
		w.ProposalID = ap.ProposalID
	} else if w.Content = s.floorContent(ctx, a, fl); w.Content == nil {
		s.logApproval("content", "identity: the gateways approved a version this gateway holds no copy of, so another gateway sends it to the cell",
			"version", fl.Version)
		return
	}
	b := signInBase{version: ap.BaseVersion, sha: ap.BaseSHA256}
	if err := s.sendApproval(ctx, a, g, cl, w, fl, b, ap); err != nil {
		s.logApproval("publish", "identity: the cell has not taken the gateways' approved identity file yet; sending it again each pass",
			"version", fl.Version, "error", err)
	}
}

// floorContent is the bytes of the floor's version from any copy this
// gateway has: what it signed, what it uses, what the cell serves, or the
// Helm file.
func (s *Service) floorContent(ctx context.Context, a *approvedIdentity, fl gatewaysigner.IdentityFloor) []byte {
	match := func(b []byte) bool {
		sum := sha256.Sum256(b)
		return len(b) > 0 && bytes.Equal(sum[:], fl.ContentSHA256)
	}
	if w := a.signed.Load(); w != nil && w.Version == fl.Version && match(w.Content) {
		return w.Content
	}
	if f, _, ok := a.files.Held(); ok && match(f.Content) {
		return f.Content
	}
	if seen := a.cell.Load(); seen != nil && seen.file != nil && match(seen.file.Content) {
		return seen.file.Content
	}
	if raw, err := s.readHelm(ctx); err == nil && match(raw) {
		return raw
	}
	return nil
}

// catchUpFloor handles a Secret whose floor is below the version this
// gateway checked and uses: put back from a backup, or wiped. It never
// signs over the older floor (the base rule): a key the Secret holds
// signed the version, so the floor is raised to it as it is; otherwise
// the version is approved again under the current key (rekey after wipe).
// Either way the Helm file of now counts as signed (or, while it cannot be
// read, the first one read later), so the Helm file of the backup is not
// signed over the version in force.
func (s *Service) catchUpFloor(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, held identity.ApprovedFile, fl gatewaysigner.IdentityFloor, cell string) {
	// What the floor takes is the checked version's own file, so the Helm
	// file is not needed for it: only for the Helm hash the floor counts
	// as signed. When it cannot be read the floor takes HelmUnread, and
	// the next pass that reads it counts it as signed (helmPass).
	helm, err := s.helmSum(ctx)
	if err != nil {
		s.logApproval("helm", "identity: the Helm identity file could not be read; the gateways' floor catches up anyway, and the Helm file read next counts as signed", "error", err)
		helm = gatewaysigner.HelmUnread()
	}
	sum := sha256.Sum256(held.Content)
	keyID := a.files.HeldKeyID()
	if heldBy(g, keyID) {
		raised, err := g.RaiseIdentityFloor(ctx, gatewaysigner.IdentityFloor{Version: held.Version, ContentSHA256: sum[:], Approval: held.Approval}, cell, helm)
		if err != nil {
			s.logApproval("raise", "identity: the signer Secret's approved floor is below the version in force and could not be raised", "version", held.Version, "error", err)
		} else if raised && s.logger != nil {
			// A Helm change the backup had not signed yet now counts as
			// signed: it may be an older file than the version in force,
			// and signing it could undo a console change. The customer
			// edits the ConfigMap again to sign it.
			s.logger.Warn("identity: the signer Secret's approved floor was below the version in force (a Secret put back from a backup?); raised it",
				"floor_was", fl.Version, "version", held.Version, "helm_file_counted_signed", !bytes.Equal(helm, fl.HelmSHA256),
				"helm_unread", gatewaysigner.IsHelmUnread(helm))
		}
		return
	}
	ap := identity.SignInApproval{
		Source: identity.SignInFromRekey, Cell: cell, BaseVersion: held.Version, BaseSHA256: sum,
		Version: held.Version + 1, ContentSHA256: sum, Approver: "node:" + s.auditActor(),
	}
	made, err := g.ApproveIdentity(ctx, gatewaysigner.IdentityApproval{Approval: ap, HelmSHA256: helm, FloorBelow: held.Version, NotSignedBy: keyID})
	if err != nil {
		s.logApproval("rekey", "identity: the version in force names an approval key the signer Secret lost, and could not be approved again", "version", held.Version, "error", err)
		return
	}
	// made.Again cannot happen: FloorBelow refuses any floor at or above the held version first.
	cctx := controlplane.ContextWithSystemCaller(ctx, auditSubsystemIdentityApproval)
	s.auditIdentityApproval(cctx, secretAuditResultSuccess, "approved:rekey after wipe", ap, nil, nil,
		fmt.Sprintf("rekeys=v%d old_key=%s new_key=%s", held.Version, keyID, keyIDText(made.KeyID)))
	if s.logger != nil {
		s.logger.Warn("identity: rekey after wipe: the signer Secret lost the approval key of the version in force, so it is approved again under the current key",
			"version", held.Version, "new_version", ap.Version, "old_key", keyID, "new_key", keyIDText(made.KeyID))
	}
	w := cluster.SignInApproveWrite{Content: held.Content, Version: ap.Version, BaseSHA256: sum[:], ContentSHA256: sum[:], Approval: made.Floor.Approval}
	a.signed.Store(&w)
	b := signInBase{version: held.Version, sha: sum}
	if err := s.sendApproval(ctx, a, g, cl, w, made.Floor, b, ap); err != nil {
		s.logApproval("publish", "identity: the cell has not taken the gateways' approved identity file yet; sending it again each pass",
			"version", ap.Version, "error", err)
	}
}

// heldBy reports whether the Secret this gateway read holds keyID.
func heldBy(g *gatewaysigner.Signer, keyID string) bool {
	for _, id := range g.ApprovalKeyIDs() {
		if id == keyID {
			return true
		}
	}
	return false
}

// helmPass signs a changed Helm file as the next version: the customer's
// change to their own ConfigMap is their approval. The base is the
// version this gateway uses, which the floor and the cell both hold
// (gatewayIdentityPass). A restart signs nothing: the hash matches the
// floor's HelmSHA256. The first pass after install signs the install-time
// file as version 1, so every version in force is an approved one.
func (s *Service) helmPass(ctx context.Context, a *approvedIdentity, g *gatewaysigner.Signer, cl signInApprovalCluster, fl gatewaysigner.IdentityFloor, cell string) {
	if s.helmReader() == nil {
		return
	}
	raw, err := s.readHelm(ctx)
	if err != nil {
		s.logApproval("helm", "identity: the Helm identity file could not be read through the Kubernetes API; a change to it waits", "error", err)
		return
	}
	sum := sha256.Sum256(raw)
	if bytes.Equal(sum[:], fl.HelmSHA256) {
		return
	}
	if gatewaysigner.IsHelmUnread(fl.HelmSHA256) {
		// The floor was caught up or rekeyed while the Helm file could not
		// be read: this file counts as signed, as a catch-up that reads it
		// counts it. Signing it could undo a console change.
		adopted, err := g.AdoptHelmFile(ctx, fl, sum[:])
		switch {
		case err != nil:
			s.logApproval("helm-adopt", "identity: the Helm identity file read after a catch-up could not be recorded as signed", "error", err)
		case adopted && s.logger != nil:
			s.logger.Warn("identity: the Helm identity file was read for the first time since the floor was caught up or rekeyed without it; it counts as signed and was not signed over the version in force: edit the ConfigMap again to sign a change made meanwhile",
				"version", fl.Version, "sha256", shortHex(sum[:]))
		}
		return
	}
	b := signInBase{cfg: a.sink.LastGood()}
	if f, _, ok := a.files.Held(); ok {
		b.version, b.sha = f.Version, sha256.Sum256(f.Content)
	}
	cfg, checks, reason := helmChecks(raw, b, nil)
	if reason != "" {
		// Counted each pass, logged at most every signInApprovalLogEvery:
		// the alert holds while the edit has not taken effect.
		identityHelmRefused.Add(reason, 1)
		s.logApproval("helm-check:"+hex.EncodeToString(sum[:]), "identity: the Helm identity file changed but is not signed: "+firstFail(checks),
			"sha256", shortHex(sum[:]), "reason", reason)
		return
	}
	ap := identity.SignInApproval{
		Source: identity.SignInFromHelm, Cell: cell, BaseVersion: b.version, Version: b.version + 1,
		ContentSHA256: sum, Approver: "node:" + s.auditActor(),
	}
	if b.version > 0 {
		ap.BaseSHA256 = b.sha
	}
	made, err := g.ApproveIdentity(ctx, gatewaysigner.IdentityApproval{Approval: ap, HelmSHA256: sum[:]})
	if err != nil {
		// Stale: another gateway signed first; the next pass reads it.
		if !errors.Is(err, gatewaysigner.ErrIdentityStale) {
			s.logApproval("helm-sign", "identity: the changed Helm identity file could not be signed", "error", err)
		}
		return
	}
	w := cluster.SignInApproveWrite{Content: raw, Version: ap.Version, ContentSHA256: sum[:], Approval: made.Floor.Approval}
	if b.version > 0 {
		w.BaseSHA256 = b.sha[:]
	}
	a.signed.Store(&w)
	if made.Again {
		return
	}
	cctx := controlplane.ContextWithSystemCaller(ctx, auditSubsystemIdentityApproval)
	s.auditIdentityApproval(cctx, secretAuditResultSuccess, "approved:helm", ap, b.cfg, cfg, "")
	if s.logger != nil {
		s.logger.Info("identity: signed the changed Helm identity file as the next approved version", "version", ap.Version, "sha256", shortHex(sum[:]))
	}
	if err := s.sendApproval(ctx, a, g, cl, w, made.Floor, b, ap); err != nil {
		s.logApproval("publish", "identity: the cell has not taken the gateways' approved identity file yet; sending it again each pass",
			"version", ap.Version, "error", err)
	}
}

// readHelm reads the Helm identity file through the Kubernetes API.
func (s *Service) readHelm(ctx context.Context) ([]byte, error) {
	read := s.helmReader()
	if read == nil {
		return nil, fmt.Errorf("%w: this gateway does not read the Helm identity file (SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP)", ErrSignInApprovalUnavailable)
	}
	rctx, cancel := context.WithTimeout(ctx, gatewayKeysFetchTimeout)
	defer cancel()
	raw, found, err := read(rctx)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: the Helm identity file: %v", ErrSignInApprovalUnavailable, err)
	case !found || len(raw) == 0:
		return nil, fmt.Errorf("%w: the Helm identity ConfigMap has no identity file under the key SB_IDENTITY_FILE names", ErrSignInApprovalUnavailable)
	}
	return raw, nil
}

// helmSum is the Helm file's hash, nil when this gateway reads none.
func (s *Service) helmSum(ctx context.Context) ([]byte, error) {
	if s.helmReader() == nil {
		return nil, nil
	}
	raw, err := s.readHelm(ctx)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// signInFileView is the file this gateway uses and where approvals stand.
func (s *Service) signInFileView(a *approvedIdentity, g *gatewaysigner.Signer) models.SignInFileView {
	out := models.SignInFileView{Source: "install", Waiting: a.sink.Waiting()}
	if f, ap, ok := a.files.Held(); ok {
		sum := sha256.Sum256(f.Content)
		at := ap.ApprovedAt.UTC()
		out.Version, out.ContentSHA256, out.Source = f.Version, hex.EncodeToString(sum[:]), ap.Source.String()
		out.ProposalID, out.Approver, out.ApprovedAt = ap.ProposalID, ap.Approver, &at
	}
	var cellVersion uint64
	if seen := a.cell.Load(); seen != nil {
		if seen.file != nil {
			cellVersion = seen.file.Version
		}
		v := cellVersion
		out.CellVersion = &v
	}
	cells := s.ownCellIDs()
	if fl, read := g.IdentityFloor(); read && len(cells) > 0 && fl.Version > cellVersion && fl.Version > out.Version {
		if ap, ok := g.FloorApproval(cells[0]); ok {
			at := ap.ApprovedAt.UTC()
			out.Pending = &models.SignInPendingView{Version: ap.Version, Source: ap.Source.String(), ProposalID: ap.ProposalID, Approver: ap.Approver, ApprovedAt: &at}
		}
	}
	if fl, read := g.IdentityFloor(); read {
		if b, ok := s.signInRecovery(a, g, fl); ok {
			out.Recovery = &models.SignInRecoveryView{CellVersion: b.version, CellSHA256: hex.EncodeToString(b.sha[:])}
		}
	}
	return out
}

// proposalView is one proposal with its status by this gateway's clock
// and the file it uses.
func proposalView(p cluster.SignInProposal, file models.SignInFileView, now time.Time) models.SignInProposalView {
	sum := sha256.Sum256(p.Content)
	out := models.SignInProposalView{
		ID: p.ID, BaseVersion: p.BaseVersion, ContentSHA256: hex.EncodeToString(sum[:]), Proposer: p.Proposer,
		CreatedAt: time.Unix(0, p.CreatedUnixNano).UTC(), ExpiresAt: time.Unix(0, p.ExpiresUnixNano).UTC(),
		Status: models.SignInProposalPending,
	}
	switch {
	case file.Pending != nil && file.Pending.ProposalID == p.ID:
		out.Status, out.ApprovedAt = models.SignInProposalApprovedNotTaken, file.Pending.ApprovedAt
	case !now.Before(out.ExpiresAt) || out.ExpiresAt.Sub(out.CreatedAt) > cluster.SignInProposalTTL:
		out.Status = models.SignInProposalExpired
	case file.Recovery != nil:
		if p.BaseVersion != file.Recovery.CellVersion {
			out.Status = models.SignInProposalStale
		}
	case p.BaseVersion != file.Version:
		out.Status = models.SignInProposalStale
	}
	return out
}

// proposalChecks runs an approval's checks on p against b, as words the
// CLI prints. want is what the admin read (nil for a read-only view). It
// returns p's file parsed, nil when it does not parse.
func proposalChecks(p cluster.SignInProposal, b signInBase, want *models.SignInApproveRequest, now time.Time) (*identity.Config, []models.SignInCheck) {
	var out []models.SignInCheck
	add := func(pass bool, format string, args ...any) {
		out = append(out, models.SignInCheck{Pass: pass, Text: fmt.Sprintf(format, args...)})
	}
	switch {
	case p.BaseVersion == b.version && b.recovery:
		add(true, "base version %d is the cell's version (sha256 %s), which no gateway can check after the signer Secret was wiped", b.version, shortHex(b.sha[:]))
	case p.BaseVersion == b.version:
		add(true, "base version %d is the version this gateway uses", b.version)
	default:
		add(false, "made against version %d; this gateway uses version %d: ask for a new proposal", p.BaseVersion, b.version)
	}
	sum := sha256.Sum256(p.Content)
	if want != nil {
		if want.BaseVersion == p.BaseVersion {
			add(true, "you read it against version %d", want.BaseVersion)
		} else {
			add(false, "you read it against version %d; it is made against version %d: read it again", want.BaseVersion, p.BaseVersion)
		}
		if got, ok := parseSHA256Hex(want.ContentSHA256); ok && got == sum {
			add(true, "the file is the one you read (sha256 %s)", shortHex(sum[:]))
		} else {
			add(false, "the file changed since you read it: sha256 %s now", shortHex(sum[:]))
		}
	}
	created, expires := time.Unix(0, p.CreatedUnixNano), time.Unix(0, p.ExpiresUnixNano)
	switch {
	case expires.Sub(created) > cluster.SignInProposalTTL:
		add(false, "its expiry is %s after it was made; the most is %s", expires.Sub(created).Round(time.Minute), cluster.SignInProposalTTL)
	case !now.Before(expires):
		add(false, "it expired at %s", expires.UTC().Format(time.RFC3339))
	default:
		add(true, "it expires in %s", expires.Sub(now).Round(time.Minute))
	}
	out = append(out, hiddenCheck(p.Content, false))
	cfg, err := identity.Parse(p.Content)
	if err != nil {
		add(false, "the file does not parse: %v", err)
		return nil, out
	}
	add(true, "the file parses: %d issuers, %d bindings", len(cfg.Issuers), len(cfg.Bindings))
	if names := identity.JWKSFileChanges(b.cfg, cfg); len(names) > 0 {
		add(false, "issuer %s adds or changes a jwks_file: a gateway cannot show which keys a file path holds, so only a Helm change sets one", strings.Join(names, ", "))
	} else {
		add(true, "no issuer adds or changes a jwks_file")
	}
	return cfg, out
}

// The reasons helmChecks refuses a Helm file, first FAIL first: the
// key of aerolvm_identity_helm_refused_total when helmPass does not sign
// a change (alert: SandboxdIdentityHelmChangeRefused).
const (
	helmRefusedChanged = "changed" // not the file the admin read (an approval only)
	helmRefusedSize    = "size"
	helmRefusedHidden  = "hidden"
	helmRefusedParse   = "parse"
)

// identityHelmRefused is aerolvm_identity_helm_refused_total{key=<reason>}
// on a signer gateway: each pass that reads a changed Helm file and does
// not sign it. A refused file stays refused, so it rises by one a pass
// until the Helm values are fixed: the customer's edit has not taken
// effect, and nodes keep the version they use (alert
// SandboxdIdentityHelmChangeRefused).
var identityHelmRefused = expvar.NewMap("aerolvm_identity_helm_refused_total")

// helmChecks runs the checks of a Helm file approval against b. reason is
// the first FAIL's (helmRefused*), "" when every check passes.
func helmChecks(raw []byte, b signInBase, want *models.SignInApproveRequest) (cfg *identity.Config, out []models.SignInCheck, reason string) {
	add := func(pass bool, why, format string, args ...any) {
		out = append(out, models.SignInCheck{Pass: pass, Text: fmt.Sprintf(format, args...)})
		if !pass && reason == "" {
			reason = why
		}
	}
	sum := sha256.Sum256(raw)
	if want != nil {
		if got, ok := parseSHA256Hex(want.ContentSHA256); ok && got == sum {
			add(true, "", "the Helm file is the one you read (sha256 %s)", shortHex(sum[:]))
		} else {
			add(false, helmRefusedChanged, "the Helm file changed since you read it: sha256 %s now", shortHex(sum[:]))
		}
	}
	if len(raw) > identity.MaxFileBytes {
		add(false, helmRefusedSize, "the file is %d bytes; the most is %d", len(raw), identity.MaxFileBytes)
		return nil, out, reason
	}
	hidden := hiddenCheck(raw, true)
	add(hidden.Pass, helmRefusedHidden, "%s", hidden.Text)
	cfg, err := identity.Parse(raw)
	if err != nil {
		add(false, helmRefusedParse, "the file does not parse: %v", err)
		return nil, out, reason
	}
	add(true, "", "the file parses: %d issuers, %d bindings", len(cfg.Issuers), len(cfg.Bindings))
	add(true, "", "it becomes version %d", b.version+1)
	return cfg, out, reason
}

// hiddenCheck FAILs a file that holds a rune an admin cannot see as it is
// (identity.HiddenRune): a terminal escape, a bidi control, an invisible
// character. What the admin reads must be the file that is approved. The
// words name the rune and never hold it. The customer's own Helm file may
// hold the two zero-width joiners (identity.HiddenRuneInHelmFile); a
// console proposal, which Aerol writes, may not.
func hiddenCheck(raw []byte, helm bool) models.SignInCheck {
	find, pass := identity.HiddenRune, "the file holds no control or invisible characters"
	if helm {
		find, pass = identity.HiddenRuneInHelmFile, "the file holds no control or invisible characters (it may hold U+200C and U+200D, which some scripts need)"
	}
	r, line, found := find(raw)
	switch {
	case !found:
		return models.SignInCheck{Pass: true, Text: pass}
	case r == utf8.RuneError:
		return models.SignInCheck{Text: fmt.Sprintf("line %d holds bytes that are not UTF-8: what you read could differ from the file, so it cannot be approved", line)}
	}
	return models.SignInCheck{Text: fmt.Sprintf("line %d holds %U, a control or invisible character: what you read could differ from the file, so it cannot be approved", line, r)}
}

// changeLines is one line per change from prev to next: issuers, bindings
// and deny subjects added (+) or removed (-), as identity.Diff writes them.
func changeLines(prev, next *identity.Config) []string {
	var old identity.Summary
	if prev != nil {
		old = prev.Summary()
	}
	d := identity.Diff(old, next.Summary())
	var out []string
	add := func(sign, kind string, lines []string) {
		for _, l := range lines {
			out = append(out, sign+" "+kind+" "+l)
		}
	}
	add("-", "issuer", d.IssuersRemoved)
	add("+", "issuer", d.IssuersAdded)
	add("-", "binding", d.BindingsRemoved)
	add("+", "binding", d.BindingsAdded)
	add("-", "deny", d.DenyRemoved)
	add("+", "deny", d.DenyAdded)
	if d.Reordered {
		out = append(out, "~ bindings reordered: the first binding that matches decides the role")
	}
	if d.Omitted > 0 {
		out = append(out, fmt.Sprintf("… %d more lines", d.Omitted))
	}
	return out
}

func failed(checks []models.SignInCheck) bool {
	return firstFail(checks) != ""
}

func firstFail(checks []models.SignInCheck) string {
	for _, c := range checks {
		if !c.Pass {
			return c.Text
		}
	}
	return ""
}

func findProposal(st cluster.SignInState, id string) (cluster.SignInProposal, bool) {
	for _, p := range st.Proposals {
		if p.ID == id {
			return p, true
		}
	}
	return cluster.SignInProposal{}, false
}

func fetchSignIn(ctx context.Context, cl signInApprovalCluster) (cluster.SignInState, error) {
	fctx, cancel := context.WithTimeout(ctx, signInWriteTimeout)
	defer cancel()
	st, err := cl.FetchSignIn(fctx)
	if err != nil {
		return cluster.SignInState{}, fmt.Errorf("%w: the cell did not answer: %v", ErrSignInApprovalUnavailable, err)
	}
	return st, nil
}

func parseSHA256Hex(s string) ([32]byte, bool) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != len(out) {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

func shortHex(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (s *Service) signInNow() time.Time {
	return s.gatewayMirror().clock()
}

// logApproval logs one approval line at most every signInApprovalLogEvery
// per key.
func (s *Service) logApproval(key, msg string, args ...any) {
	a := s.gatewaySigning.approved.Load()
	if s.logger == nil || a == nil {
		return
	}
	now := s.signInNow()
	a.logMu.Lock()
	if a.logged == nil {
		a.logged = map[string]time.Time{}
	}
	last, seen := a.logged[key]
	due := !seen || now.Sub(last) >= signInApprovalLogEvery
	if due {
		a.logged[key] = now
	}
	a.logMu.Unlock()
	if due {
		s.logger.Warn(msg, args...)
	}
}

// auditIdentityApproval writes one identity_approval record: who approved
// (or which approval the cell refused), the version and its base, and
// what changed. The cell's action log takes no gateway's writes, so this
// gateway's own audit chain holds the evidence.
func (s *Service) auditIdentityApproval(ctx context.Context, result, reason string, ap identity.SignInApproval, prev, next *identity.Config, extra string) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	ref := fmt.Sprintf("identity-file/v%d base=v%d source=%s by=%s", ap.Version, ap.BaseVersion, ap.Source, ap.Approver)
	// The principal's kind and name go in Ref too: Caller is written only
	// while every member can check it (the audit caller gate), and the
	// approver must be named either way. The name is cleaned of control
	// characters (callerFromAccess).
	by := AuditCallerFromContext(ctx)
	if by != nil {
		ref += " by_kind=" + by.Kind
		if by.Name != "" {
			ref += fmt.Sprintf(" by_name=%q", by.Name)
		}
	}
	if ap.ProposalID != "" {
		ref += " proposal=" + ap.ProposalID
	}
	if extra != "" {
		ref += " " + extra
	}
	ic := &auditlog.IdentityConfig{}
	if next != nil {
		var old identity.Summary
		if prev != nil {
			old = prev.Summary()
		}
		ic = identity.Diff(old, next.Summary())
	}
	ic.NewHash = hex.EncodeToString(ap.ContentSHA256[:])
	ic.OldHash = ""
	if ap.BaseVersion > 0 {
		ic.OldHash = hex.EncodeToString(ap.BaseSHA256[:])
	}
	actor := s.auditActor()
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
