package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// Sign-in changes on a split cell (plans/managed-sandbox-plane.md Phase
// 4i, CEO-D9). The identity file there changes from two places, and the
// customer approves each change:
//
//   - Aerol proposes a new file (opSignInProposal; Aerol's side that
//     sends proposals is planned, Phase 4i, and sends none yet). A customer
//     admin approves it at one of their gateways, which signs the approval
//     with the data plane's approval key, writes it to its own Secret
//     first, and then sends it here (opApproveSignIn);
//   - the customer changes their own Helm ConfigMap. A gateway signs that
//     file as the next version and sends it here the same way, with no
//     proposal.
//
// The cell stores what it is sent. It holds no data ring, so it cannot
// check an approval's signature: every data node checks it before it uses
// a file, and never uses a proposal. What the cell does decide, the same
// way on every replica, is the order: an approval names the version it was
// made against (the base), and is refused unless that is the current
// version. So an approval of an old proposal can never undo a newer
// change, here or on a data node.
//
// Rolling upgrade: an older server fails an op it does not know, so the
// leader proposes neither until every Raft server applies them
// (signInFSMOpsVersion). With cluster mode off, or in a flat cluster (no
// link), nothing writes them.
const (
	opSignInProposal opCode = 60 // put or withdraw one console proposal
	opApproveSignIn  opCode = 61 // make an approved identity file current
)

// signInFSMOpsVersion is the build that applies opSignInProposal and
// opApproveSignIn.
const signInFSMOpsVersion = 36

// The bounds below, identity.MaxFileBytes, signing.MaxSignedSize and
// fixedPrintable are checked in the apply and again on restore. Never tighten
// one without a new FSM gate: a restore would then drop what a replay
// keeps, and replicas would differ. A dropped current file also takes the
// version back to 0, where an old approval fits again.
const (
	// SignInProposalTTL is how long a proposal waits for approval. The
	// apply sets the expiry from the entry's stamp, so the console cannot
	// stretch it, and a gateway refuses one whose expiry is further from
	// its creation than this.
	SignInProposalTTL = 72 * time.Hour
	// MaxSignInProposals bounds the proposals that wait at once. Each may
	// hold a whole identity file (identity.MaxFileBytes), so this keeps the
	// FSM and its snapshot small.
	MaxSignInProposals = 8
	// maxSignInIDLen bounds a proposal id, which a gateway prints and puts
	// in a URL path.
	maxSignInIDLen = 64
	// maxSignInProposerLen bounds the proposer's principal id.
	maxSignInProposerLen = 1024
)

var (
	// ErrSignInInvalid is a write of the wrong shape (400).
	ErrSignInInvalid = errors.New("cluster: sign-in write refused")
	// ErrSignInProposalExists is a proposal whose id another proposal with
	// other content or another base holds: a proposal never changes (409).
	ErrSignInProposalExists = errors.New("cluster: a different sign-in proposal has this id")
	// ErrSignInTooMany is a proposal while MaxSignInProposals wait (409).
	ErrSignInTooMany = errors.New("cluster: too many sign-in proposals wait for approval")
	// ErrSignInUnknown is an approval of a proposal the cell does not hold:
	// never made, withdrawn, approved already, or expired (404).
	ErrSignInUnknown = errors.New("cluster: no such sign-in proposal")
	// ErrSignInExpired is an approval that reached the log after its
	// proposal's expiry (410).
	ErrSignInExpired = errors.New("cluster: the sign-in proposal expired")
	// ErrSignInStale is an approval made against a version that is no
	// longer the current one (409): the gateway reads the feed again.
	ErrSignInStale = errors.New("cluster: the sign-in approval was made against an older version")
	// ErrSignInMismatch is an approval whose version or content hash does
	// not follow from what it approves (409).
	ErrSignInMismatch = errors.New("cluster: the sign-in approval does not match what it approves")
	// ErrSignInOff is a write to a cell that serves no link (404).
	ErrSignInOff = errors.New("cluster: this cell serves no link, so it takes no sign-in changes")
	// errSignInNotForwardable refuses both ops on the generic leader
	// forward path (ApplyEncoded): each has its own route and checks.
	errSignInNotForwardable = errors.New("cluster: sign-in changes are written only by the leader's sign-in routes")
)

// SignInProposal is one console proposal as the cell holds it.
type SignInProposal struct {
	ID          string `json:"id"`
	BaseVersion uint64 `json:"base_version"`
	Content     []byte `json:"content"`
	// ContentSHA256 is set by the apply, from Content.
	ContentSHA256 []byte `json:"content_sha256"`
	// Proposer is who proposed it, as the cell's route names the caller:
	// for a fleet ticket the person at Aerol it names, never the ticket, so
	// a retry under a new ticket is the same proposal (sameSignInProposal).
	// Asserted by Aerol, so a gateway shows it as such.
	Proposer        string `json:"proposer"`
	CreatedUnixNano int64  `json:"created_unix_nano"`
	ExpiresUnixNano int64  `json:"expires_unix_nano"`
}

// SignInProposalWrite is opSignInProposal's payload: put a proposal, or
// withdraw one (only ID and IfExpired are read).
type SignInProposalWrite struct {
	ID          string `json:"id"`
	BaseVersion uint64 `json:"base_version,omitempty"`
	Content     []byte `json:"content,omitempty"`
	Proposer    string `json:"proposer,omitempty"`
	Withdraw    bool   `json:"withdraw,omitempty"`
	// IfExpired makes a withdraw drop only what has expired by the
	// entry's stamp, the named id included. The sweep sets it: it read
	// the id as expired, and a new proposal may have taken the id since,
	// which a withdraw by id alone would drop.
	IfExpired bool `json:"if_expired,omitempty"`
}

// SignInFile is the current approved identity file.
type SignInFile struct {
	Version       uint64 `json:"version"`
	Content       []byte `json:"content"`
	ContentSHA256 []byte `json:"content_sha256"`
	// Approval is the gateway's signed approval (internal/identity
	// SignInApproval in pkg/signing's form). The cell cannot check it; a
	// data node uses the file only once it does.
	Approval []byte `json:"approval"`
	// ProposalID is the console proposal it came from, "" for a Helm file.
	ProposalID      string `json:"proposal_id,omitempty"`
	AppliedUnixNano int64  `json:"applied_unix_nano"`
}

// SignInApproveWrite is opApproveSignIn's payload. It names a proposal
// (ProposalID) or carries a Helm file (Content), never both.
type SignInApproveWrite struct {
	ProposalID string `json:"proposal_id,omitempty"`
	Content    []byte `json:"content,omitempty"`
	Version    uint64 `json:"version"`
	// BaseSHA256 is the SHA-256 of the file the change was made against,
	// as the approval names it: empty for base 0 (the Helm file the cell
	// was installed with, which no approval covers). The apply checks it
	// is the current file's, so the cell never takes an approval made on
	// another line of versions, such as one a gateway made after its
	// Secret was restored from a backup.
	BaseSHA256    []byte `json:"base_sha256,omitempty"`
	ContentSHA256 []byte `json:"content_sha256"`
	Approval      []byte `json:"approval"`
}

// SignInState is the feed's answer: the current file, if any, and every
// proposal the cell holds, expired ones included (a gateway shows them as
// such).
type SignInState struct {
	Current   *SignInFile      `json:"current,omitempty"`
	Proposals []SignInProposal `json:"proposals"`
}

// signInState is the FSM's copy. nil fields until the first write.
type signInState struct {
	current   *SignInFile
	proposals map[string]*SignInProposal
}

type signInApplyResult struct {
	Proposal *SignInProposal
	Current  *SignInFile
	Changed  bool
}

func cloneSignInProposal(p *SignInProposal) *SignInProposal {
	if p == nil {
		return nil
	}
	out := *p
	out.Content = bytes.Clone(p.Content)
	out.ContentSHA256 = bytes.Clone(p.ContentSHA256)
	return &out
}

func cloneSignInFile(f *SignInFile) *SignInFile {
	if f == nil {
		return nil
	}
	out := *f
	out.Content = bytes.Clone(f.Content)
	out.ContentSHA256 = bytes.Clone(f.ContentSHA256)
	out.Approval = bytes.Clone(f.Approval)
	return &out
}

func validSignInID(id string) bool {
	if id == "" || len(id) > maxSignInIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validSignInContent(b []byte) bool { return len(b) > 0 && len(b) <= identity.MaxFileBytes }

// checkSignInProposal checks a put's or a withdraw's shape. The same rule
// runs before the proposal, in the apply and on restore, so it reads no
// Unicode table (fixedPrintable).
func checkSignInProposal(w *SignInProposalWrite) error {
	switch {
	case w == nil:
		return fmt.Errorf("%w: no proposal", ErrSignInInvalid)
	case !validSignInID(w.ID):
		return fmt.Errorf("%w: proposal id %q: 1 to %d of A-Z, a-z, 0-9, - and _", ErrSignInInvalid, w.ID, maxSignInIDLen)
	case w.Withdraw:
		return nil
	case !validSignInContent(w.Content):
		return fmt.Errorf("%w: a proposal of %d bytes, want 1 to %d", ErrSignInInvalid, len(w.Content), identity.MaxFileBytes)
	case w.Proposer == "" || len(w.Proposer) > maxSignInProposerLen || !fixedPrintable(w.Proposer):
		return fmt.Errorf("%w: proposer of %d bytes, want 1 to %d printable", ErrSignInInvalid, len(w.Proposer), maxSignInProposerLen)
	}
	return nil
}

// checkSignInApproval checks an approval's shape.
func checkSignInApproval(w *SignInApproveWrite) error {
	switch {
	case w == nil:
		return fmt.Errorf("%w: no approval", ErrSignInInvalid)
	case (w.ProposalID == "") == (len(w.Content) == 0):
		return fmt.Errorf("%w: an approval names a proposal or carries a Helm file, one of the two", ErrSignInInvalid)
	case w.ProposalID != "" && !validSignInID(w.ProposalID):
		return fmt.Errorf("%w: proposal id %q", ErrSignInInvalid, w.ProposalID)
	case len(w.Content) > 0 && !validSignInContent(w.Content):
		return fmt.Errorf("%w: a Helm file of %d bytes, want 1 to %d", ErrSignInInvalid, len(w.Content), identity.MaxFileBytes)
	case w.Version == 0:
		return fmt.Errorf("%w: version 0 is the file before any approval", ErrSignInInvalid)
	case len(w.ContentSHA256) != sha256.Size:
		return fmt.Errorf("%w: a content hash of %d bytes", ErrSignInInvalid, len(w.ContentSHA256))
	case len(w.BaseSHA256) != 0 && len(w.BaseSHA256) != sha256.Size:
		return fmt.Errorf("%w: a base hash of %d bytes", ErrSignInInvalid, len(w.BaseSHA256))
	case len(w.Approval) == 0 || len(w.Approval) > signing.MaxSignedSize:
		return fmt.Errorf("%w: an approval of %d bytes, want 1 to %d", ErrSignInInvalid, len(w.Approval), signing.MaxSignedSize)
	}
	return nil
}

func (f *placementFSM) signInLocked() *signInState {
	if f.signIn == nil {
		f.signIn = &signInState{proposals: map[string]*SignInProposal{}}
	}
	return f.signIn
}

// pruneExpiredLocked drops proposals past their expiry at stamp. It runs
// in the apply with the entry's own stamp, so every replica drops the
// same ones: no wall clock decides what the FSM holds.
func (s *signInState) pruneExpiredLocked(stamp int64) {
	for id, p := range s.proposals {
		if p.ExpiresUnixNano <= stamp {
			delete(s.proposals, id)
		}
	}
}

// proposalBehind refuses a proposal made against a version the cell has
// passed: an approval needs its base to be the current version, which
// only goes up, so it could never be approved. A retry of one stored
// before the cell moved on is answered before this runs.
func proposalBehind(w *SignInProposalWrite, cur uint64) error {
	if w.BaseVersion < cur {
		return fmt.Errorf("%w: proposal made against version %d, the current version is %d", ErrSignInStale, w.BaseVersion, cur)
	}
	return nil
}

func sameSignInProposal(p *SignInProposal, w *SignInProposalWrite) bool {
	return p.BaseVersion == w.BaseVersion && bytes.Equal(p.Content, w.Content) && p.Proposer == w.Proposer
}

func sameSignInApproval(cur *SignInFile, w *SignInApproveWrite) bool {
	return cur != nil && cur.Version == w.Version && cur.ProposalID == w.ProposalID &&
		bytes.Equal(cur.ContentSHA256, w.ContentSHA256) && bytes.Equal(cur.Approval, w.Approval)
}

func (s *signInState) currentVersion() uint64 {
	if s.current == nil {
		return 0
	}
	return s.current.Version
}

func (f *placementFSM) applySignInProposalLocked(cmd command) (any, error) {
	w := cmd.SignInProposal
	if err := checkSignInProposal(w); err != nil {
		return nil, err
	}
	s := f.signInLocked()
	if w.Withdraw {
		// A withdraw is idempotent: one already gone is no change. It
		// also drops every expired proposal, which is how the leader's
		// sweep (sweepSignInProposals) clears them in one entry.
		before := len(s.proposals)
		if !w.IfExpired {
			delete(s.proposals, w.ID)
		}
		s.pruneExpiredLocked(cmd.StampUnixNano)
		return signInApplyResult{Changed: len(s.proposals) != before}, nil
	}
	if old, ok := s.proposals[w.ID]; ok && old.ExpiresUnixNano > cmd.StampUnixNano {
		// A retry of the same proposal is answered with it as it stands;
		// anything else under its id is refused.
		if sameSignInProposal(old, w) {
			return signInApplyResult{Proposal: cloneSignInProposal(old)}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrSignInProposalExists, w.ID)
	}
	if cur := s.currentVersion(); w.BaseVersion > cur {
		// A base the cell never had could only be approved once some
		// other change reached it, so it is a mistake now.
		return nil, fmt.Errorf("%w: base version %d is past the current version %d", ErrSignInInvalid, w.BaseVersion, cur)
	}
	if err := proposalBehind(w, s.currentVersion()); err != nil {
		return nil, err
	}
	s.pruneExpiredLocked(cmd.StampUnixNano)
	sum := sha256.Sum256(w.Content)
	if len(s.proposals) >= MaxSignInProposals {
		return nil, fmt.Errorf("%w: %d wait; withdraw one first", ErrSignInTooMany, len(s.proposals))
	}
	p := &SignInProposal{
		ID: w.ID, BaseVersion: w.BaseVersion, Content: bytes.Clone(w.Content), ContentSHA256: sum[:],
		Proposer: w.Proposer, CreatedUnixNano: cmd.StampUnixNano, ExpiresUnixNano: cmd.StampUnixNano + int64(SignInProposalTTL),
	}
	s.proposals[p.ID] = p
	return signInApplyResult{Proposal: cloneSignInProposal(p), Changed: true}, nil
}

func (f *placementFSM) applyApproveSignInLocked(cmd command) (any, error) {
	w := cmd.SignInApprove
	if err := checkSignInApproval(w); err != nil {
		return nil, err
	}
	s := f.signInLocked()
	if cur := s.current; sameSignInApproval(cur, w) {
		// The same approval sent again (a retry, or a gateway sending
		// again what its Secret holds after a link cut): answered with
		// the file it made.
		return signInApplyResult{Current: cloneSignInFile(cur)}, nil
	}
	content, base := w.Content, w.Version-1
	if w.ProposalID != "" {
		p, ok := s.proposals[w.ProposalID]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrSignInUnknown, w.ProposalID)
		}
		if p.ExpiresUnixNano <= cmd.StampUnixNano {
			return nil, fmt.Errorf("%w: %s expired at %s", ErrSignInExpired, p.ID, time.Unix(0, p.ExpiresUnixNano).UTC().Format(time.RFC3339))
		}
		content, base = p.Content, p.BaseVersion
	}
	if cur := s.currentVersion(); base != cur {
		return nil, fmt.Errorf("%w: made against version %d, the current version is %d", ErrSignInStale, base, cur)
	}
	if w.Version != base+1 {
		return nil, fmt.Errorf("%w: version %d after base %d", ErrSignInMismatch, w.Version, base)
	}
	switch {
	case base == 0 && len(w.BaseSHA256) != 0:
		return nil, fmt.Errorf("%w: a base hash for base 0", ErrSignInMismatch)
	case base > 0 && len(w.BaseSHA256) == 0:
		return nil, fmt.Errorf("%w: no base hash for base %d", ErrSignInMismatch, base)
	case base > 0 && !bytes.Equal(w.BaseSHA256, s.current.ContentSHA256):
		// The same number, another file: the approval was made on another
		// line of versions. The gateway reads the feed again.
		return nil, fmt.Errorf("%w: made against another file at version %d", ErrSignInStale, base)
	}
	if sum := sha256.Sum256(content); !bytes.Equal(sum[:], w.ContentSHA256) {
		return nil, fmt.Errorf("%w: the content hash differs", ErrSignInMismatch)
	}
	s.current = &SignInFile{
		Version: w.Version, Content: bytes.Clone(content), ContentSHA256: bytes.Clone(w.ContentSHA256),
		Approval: bytes.Clone(w.Approval), ProposalID: w.ProposalID, AppliedUnixNano: cmd.StampUnixNano,
	}
	delete(s.proposals, w.ProposalID)
	s.pruneExpiredLocked(cmd.StampUnixNano)
	return signInApplyResult{Current: cloneSignInFile(s.current), Changed: true}, nil
}

// signInView returns a copy of the state, proposals sorted by id.
func (f *placementFSM) signInView() SignInState {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := SignInState{Proposals: []SignInProposal{}}
	if f.signIn == nil {
		return out
	}
	out.Current = cloneSignInFile(f.signIn.current)
	for _, p := range f.signIn.proposals {
		out.Proposals = append(out.Proposals, *cloneSignInProposal(p))
	}
	sort.Slice(out.Proposals, func(i, j int) bool { return out.Proposals[i].ID < out.Proposals[j].ID })
	return out
}

// signInSnapshotLocked is the state for a snapshot, nil when nothing was
// ever written.
func (f *placementFSM) signInSnapshotLocked() *SignInState {
	if f.signIn == nil || (f.signIn.current == nil && len(f.signIn.proposals) == 0) {
		return nil
	}
	out := &SignInState{Current: cloneSignInFile(f.signIn.current), Proposals: []SignInProposal{}}
	for _, p := range f.signIn.proposals {
		out.Proposals = append(out.Proposals, *cloneSignInProposal(p))
	}
	sort.Slice(out.Proposals, func(i, j int) bool { return out.Proposals[i].ID < out.Proposals[j].ID })
	return out
}

// restoreSignInLocked loads a snapshot's state. A snapshot from before it
// has none. A proposal or file the apply would not have made is dropped:
// a proposal is made again by the console, and a file is sent again by a
// gateway from its Secret. The checks must match the apply's on every
// build (see the bounds above): on one build the apply never makes what
// this drops.
func (f *placementFSM) restoreSignInLocked(st *SignInState) {
	f.signIn = nil
	if st == nil {
		return
	}
	s := f.signInLocked()
	if c := st.Current; c != nil {
		sum := sha256.Sum256(c.Content)
		if c.Version > 0 && validSignInContent(c.Content) && bytes.Equal(sum[:], c.ContentSHA256) &&
			len(c.Approval) > 0 && len(c.Approval) <= signing.MaxSignedSize {
			s.current = cloneSignInFile(c)
		}
	}
	for i := range st.Proposals {
		p := st.Proposals[i]
		w := SignInProposalWrite{ID: p.ID, Content: p.Content, Proposer: p.Proposer}
		sum := sha256.Sum256(p.Content)
		if checkSignInProposal(&w) != nil || !bytes.Equal(sum[:], p.ContentSHA256) || len(s.proposals) >= MaxSignInProposals {
			continue
		}
		s.proposals[p.ID] = cloneSignInProposal(&p)
	}
}

// SignIn is this server's copy of the sign-in state (the feed's answer).
func (c *Cluster) SignIn() SignInState {
	if c == nil || c.fsm == nil {
		return SignInState{Proposals: []SignInProposal{}}
	}
	return c.fsm.signInView()
}

// signInStanding answers a write that changes nothing from this server's
// copy: a retry of a proposal that still waits, or an approval already
// applied. The leader answers those with no log entry, so a gateway that
// sends its Secret's approval again after a link cut costs the cell
// nothing. Each answer stays true however far the copy lags: a proposal
// never changes under its id, and the current version only goes up.
//
// A withdraw is never answered from the copy. A new leader's copy can lag
// its own log, so "already gone" could be said of a proposal still to be
// applied there, which would then outlive the withdraw. It always takes
// an entry; withdraws are rare (the console, and the hourly sweep).
func (f *placementFSM) signInStanding(cmd command, now int64) (signInApplyResult, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var s signInState
	if f.signIn != nil {
		s = *f.signIn
	}
	switch {
	case cmd.SignInProposal != nil && cmd.SignInProposal.Withdraw:
		return signInApplyResult{}, false
	case cmd.SignInProposal != nil:
		p, ok := s.proposals[cmd.SignInProposal.ID]
		if ok && p.ExpiresUnixNano > now && sameSignInProposal(p, cmd.SignInProposal) {
			return signInApplyResult{Proposal: cloneSignInProposal(p)}, true
		}
	case sameSignInApproval(s.current, cmd.SignInApprove):
		return signInApplyResult{Current: cloneSignInFile(s.current)}, true
	}
	return signInApplyResult{}, false
}

// signInBehind refuses, with no log entry, a write made against a version
// this server's copy has passed, with the answer the apply would give:
// ErrSignInStale. Neither could ever apply, since the current version only
// goes up; a retry of what stands was answered before this runs. Two
// kinds:
//   - a proposal whose base is behind (proposalBehind), unless a live one
//     holds its id: the apply refuses that as taken first;
//   - a Helm file's approval whose base (its version - 1) is behind. It
//     carries the whole file, up to identity.MaxFileBytes, so a gateway
//     that sends a stale one again would cost the log that much each time.
//     A proposal's approval carries only hashes and is left to the apply,
//     which knows whether its proposal is still there.
//
// The copy may lag, which only lets more through; the apply refuses those
// the same way.
func (f *placementFSM) signInBehind(cmd command, now int64) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.signIn == nil {
		return nil
	}
	s := f.signIn
	cur := s.currentVersion()
	if w := cmd.SignInProposal; w != nil && !w.Withdraw {
		if p, ok := s.proposals[w.ID]; ok && p.ExpiresUnixNano > now {
			return nil
		}
		return proposalBehind(w, cur)
	}
	if w := cmd.SignInApprove; w != nil && w.ProposalID == "" && w.Version-1 < cur {
		return fmt.Errorf("%w: made against version %d, the current version is %d", ErrSignInStale, w.Version-1, cur)
	}
	return nil
}

// ProposeSignIn puts or withdraws a console proposal on this leader and
// answers the proposal as it then stands (none for a withdraw). The cell's
// console route checks the caller (a fleet ticket, plan Phase 4i); this
// checks the rest. The shape is checked before anything is proposed, so a
// refused write adds nothing to the log.
func (c *Cluster) ProposeSignIn(ctx context.Context, w SignInProposalWrite) (*SignInProposal, error) {
	shape := checkSignInProposal(&w)
	// This build's tables too (SafeToPrint): they may know format
	// characters newer than the apply's fixed rule. Only here, before the
	// log, where a refusal adds nothing to it.
	if !SafeToPrint(w.Proposer) {
		shape = fmt.Errorf("%w: the proposer is not printable text by this build's Unicode tables", ErrSignInInvalid)
	}
	res, err := c.writeSignIn(ctx, command{Op: opSignInProposal, SignInProposal: &w}, shape)
	return res.Proposal, err
}

// ApproveSignIn makes an approved file current on this leader and answers
// it. The route checked the caller is a gateway; the gateway wrote the
// approval to its Secret first, so a refused or lost write here is sent
// again from there.
func (c *Cluster) ApproveSignIn(ctx context.Context, w SignInApproveWrite) (*SignInFile, error) {
	res, err := c.writeSignIn(ctx, command{Op: opApproveSignIn, SignInApprove: &w}, checkSignInApproval(&w))
	return res.Current, err
}

// writeSignIn is both writes' path on the leader. The order matters: only
// a leader of a cell that serves the link answers at all (a follower's
// copy may lag, so it never answers from it); a malformed write and a
// retry need no log entry; only a write that adds one waits for every Raft
// server to apply the ops.
func (c *Cluster) writeSignIn(ctx context.Context, cmd command, shape error) (signInApplyResult, error) {
	if !c.ServesLink() {
		return signInApplyResult{}, ErrSignInOff
	}
	if c.raft == nil || c.raft.raft == nil || !c.IsLeader() {
		return signInApplyResult{}, ErrNotLeader
	}
	if shape != nil {
		return signInApplyResult{}, shape
	}
	now := time.Now().UnixNano()
	if res, ok := c.fsm.signInStanding(cmd, now); ok {
		return res, nil
	}
	if err := c.fsm.signInBehind(cmd, now); err != nil {
		return signInApplyResult{}, err
	}
	if err := c.raftServersSupport(signInFSMOpsVersion, "sign-in changes"); err != nil {
		return signInApplyResult{}, err
	}
	cmd.StampUnixNano = now
	payload, err := encodeCommand(cmd)
	if err != nil {
		return signInApplyResult{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	res, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return signInApplyResult{}, err
	}
	out, _ := res.(signInApplyResult)
	return out, nil
}

// signInSweepEvery is how often the leader looks for expired proposals.
// An expired one can never be approved (the apply checks the expiry with
// the entry's stamp), so the sweep only frees its room and its bytes.
const signInSweepEvery = time.Hour

// sweepSignInProposals withdraws expired proposals on the leader, all of
// them in one entry (a withdraw drops every expired one). It reports
// whether it wrote. Any other node, a cell with no link, or one with
// nothing expired writes nothing. A sweep a leader change cuts short is
// done by the next leader's. It names the id with IfExpired, so a
// new proposal that took the id after this read is kept.
func (c *Cluster) sweepSignInProposals(ctx context.Context, now time.Time) (bool, error) {
	if !c.ServesLink() || c.raft == nil || c.raft.raft == nil || !c.IsLeader() {
		return false, nil
	}
	var expired string
	for _, p := range c.fsm.signInView().Proposals {
		if p.ExpiresUnixNano <= now.UnixNano() {
			expired = p.ID
			break
		}
	}
	if expired == "" {
		return false, nil
	}
	if _, err := c.ProposeSignIn(ctx, SignInProposalWrite{ID: expired, Withdraw: true, IfExpired: true}); err != nil {
		return false, err
	}
	return true, nil
}
