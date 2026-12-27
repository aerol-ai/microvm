package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"expvar"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
)

// A split cell's gateways and workers use only an identity file the
// customer approved (plans/managed-sandbox-plane.md Phase 4i, #2168 part
// 3). Where each reads it:
//
//	gateway  the cell's current file (FetchSignInCurrent) on each signing
//	         pass, and the other gateways' feed; its Secret's floor bounds
//	         both from below
//	worker   the gateways' feed only (cluster.GatewayKeysAnswer.SignIn),
//	         never the cell, so the cell cannot move a worker on its own
//
// Neither source is trusted: identity.ApprovedFiles checks each version
// under the customer's approval keys before the watcher uses it.
//
// After a restart the node does not know whether the customer approved a
// version that replaced the Helm file (SB_IDENTITY_FILE), so nothing is in
// force until a source first answers (identity.Watcher.Hold): OIDC sign-in
// gets 503, and API tokens and the operator token work throughout. The
// answer "the cell holds no approved file" puts the Helm file in force; a
// gateway takes that answer only while its Secret's floor holds no
// approval either, and a worker only while its floor file names none
// (worker_identity_floor.go).

// ApprovedIdentitySink is the identity file in force on this node
// (identity.Watcher).
type ApprovedIdentitySink interface {
	LastGood() *identity.Config
	Waiting() bool
	UsePathFile()
	UseApproved(*identity.Config, uint64)
}

// signInCurrentCluster is a gateway's way to the cell's current file
// (cluster.Agent).
type signInCurrentCluster interface {
	FetchSignInCurrent(context.Context) (*cluster.SignInFile, error)
}

var _ signInCurrentCluster = (*cluster.Agent)(nil)

// approvedIdentityRetry is how often a node that waits for its first
// answer reads its sources again: OIDC sign-in is down meanwhile, so it
// does not wait for the next signing pass (30 s on a gateway, 60 s on a
// worker). A variable for the tests.
var approvedIdentityRetry = 5 * time.Second

// approvedWaitLogEvery throttles the line that says a node still waits.
const approvedWaitLogEvery = time.Minute

// approvedIdentity is a remote data node's side of it.
type approvedIdentity struct {
	// mu runs one pass at a time.
	mu    sync.Mutex
	files *identity.ApprovedFiles
	sink  ApprovedIdentitySink
	// floor is a gateway's Secret floor; nil on a worker. A non-nil floor
	// is what makes this node a gateway here.
	floor func() (identity.ApprovedFloor, bool)
	// workerFloor is a worker's floor file (worker_identity_floor.go);
	// nil on a gateway, and on a node with no database path.
	workerFloor *workerIdentityFloor
	// source names what the node reads, for the wait's log line.
	source string

	// lastErr is the last read's failure, for the wait's log line.
	lastErr    string
	waitSince  time.Time
	waitLogged time.Time
	// floorLogged throttles the line for a "none" a gateway cannot take.
	floorLogged time.Time
	// settleLogged throttles the line for a worker's floor file folder
	// that a pass still cannot sync (settleWorkerFloor).
	settleLogged time.Time
	// noneLogged throttles the line for a "none" heard while the node
	// uses an approved version.
	noneLogged time.Time

	// A gateway's side of the approvals (identity_approval.go). cell is
	// the cell's current file at the last read that answered, nil before
	// one did; signed is the last approval this gateway signed that
	// carries a file (Helm, rekey), kept to send again. Atomic, so an
	// approval call never waits on a pass's read of the cell.
	cell   atomic.Pointer[cellSeen]
	signed atomic.Pointer[cluster.SignInApproveWrite]
	// logged throttles the approvals' log lines, by line.
	logMu  sync.Mutex
	logged map[string]time.Time
}

// cellSeen is one answer of the cell: its current file, nil for none.
type cellSeen struct {
	file *cluster.SignInFile
}

// TakesApprovedIdentityFiles reports whether this node uses only identity
// files the customer approved: a split cell's gateway or worker with
// sign-in identity on (SB_IDENTITY_ENABLED; not IdentityEnabled, which is
// the cloud-identity issuer). Every other node, a single node and a flat
// cluster's included, uses SB_IDENTITY_FILE as before.
func (s *Service) TakesApprovedIdentityFiles() bool {
	return s.remoteDataNode() && s.cfg.IdentityEnabled
}

// UseApprovedIdentityFiles makes sink take this node's approved identity
// files from now on (pkg/daemon, once sink holds). It reads the sources
// at once and every approvedIdentityRetry while sink waits for its first
// answer, then on every signing pass. It reports false, and does
// nothing, on any node that does not take approved files, or when called
// again.
func (s *Service) UseApprovedIdentityFiles(ctx context.Context, sink ApprovedIdentitySink) bool {
	a := s.useApprovedIdentityFiles(sink)
	if a == nil {
		return false
	}
	go s.waitFirstApprovedAnswer(ctx, a)
	return true
}

// useApprovedIdentityFiles is UseApprovedIdentityFiles with no reads.
func (s *Service) useApprovedIdentityFiles(sink ApprovedIdentitySink) *approvedIdentity {
	if !s.TakesApprovedIdentityFiles() || sink == nil {
		return nil
	}
	a := &approvedIdentity{sink: sink, source: "the gateways"}
	// filesFloor is the floor the version check holds this node to.
	var filesFloor func() (identity.ApprovedFloor, bool)
	if g := s.gatewaySigner(); g != nil {
		a.source = "the cell and the other gateways"
		a.floor = func() (identity.ApprovedFloor, bool) {
			f, ok := g.IdentityFloor()
			return identity.ApprovedFloor{Version: f.Version, ContentSHA256: f.ContentSHA256}, ok
		}
		filesFloor = a.floor
	} else if path := s.workerIdentityFloorPath(); path != "" {
		a.workerFloor = openWorkerIdentityFloor(path)
		filesFloor = a.workerFloor.forVersions
	}
	a.files = identity.NewApprovedFiles(s.tokenRecordKeys(), filesFloor, s.logger)
	if !s.gatewaySigning.approved.CompareAndSwap(nil, a) {
		return nil
	}
	s.gatewayMirror().setSignInMark(a.files.HeldVersion)
	s.logWorkerFloor(a)
	return a
}

// waitFirstApprovedAnswer reads the sources until one answers, and says
// what the node waits on while it does.
func (s *Service) waitFirstApprovedAnswer(ctx context.Context, a *approvedIdentity) {
	a.waitSince = s.gatewayMirror().clock()
	t := time.NewTicker(approvedIdentityRetry)
	defer t.Stop()
	for {
		s.gatewayMirror().refresh()
		s.approvedIdentityPass(ctx, a)
		if !a.sink.Waiting() {
			return
		}
		s.logApprovedWait(a)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// logApprovedWait logs the wait at once and then every
// approvedWaitLogEvery, naming the source, so a long 503 has a reason in
// the log (and aerolvm_identity_waiting is 1).
func (s *Service) logApprovedWait(a *approvedIdentity) {
	a.mu.Lock()
	now := s.gatewayMirror().clock()
	due := a.waitLogged.IsZero() || now.Sub(a.waitLogged) >= approvedWaitLogEvery
	if due {
		a.waitLogged = now
	}
	waited, lastErr := now.Sub(a.waitSince), a.lastErr
	a.mu.Unlock()
	if !due || s.logger == nil {
		return
	}
	s.logger.Warn("identity: waiting for the first answer on the approved identity file; sign-in through an identity provider gets 503 until then (API tokens and the operator token still work)",
		"source", a.source, "waited", waited.Round(time.Second), "last_error", lastErr)
}

// approvedIdentityPass reads the node's sources once and offers what they
// serve: a version to check, or the answer that the cell holds none. The
// mirror's read is the caller's (the signing pass, or the wait).
func (s *Service) approvedIdentityPass(ctx context.Context, a *approvedIdentity) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var (
		files []*cluster.SignInFile
		// noneFrom names the sources that answered "the cell holds none".
		noneFrom []string
		errs     []string
	)
	if a.floor != nil {
		if cl, ok := s.Cluster().(signInCurrentCluster); ok {
			fctx, cancel := context.WithTimeout(ctx, gatewayKeysFetchTimeout)
			cur, err := cl.FetchSignInCurrent(fctx)
			cancel()
			if err == nil {
				a.cell.Store(&cellSeen{file: cur})
			}
			switch {
			case err != nil:
				errs = append(errs, "cell: "+err.Error())
			case cur == nil:
				noneFrom = append(noneFrom, "the cell")
			default:
				files = append(files, cur)
			}
		}
	}
	switch f := s.gatewayMirror().takeSignIn(); {
	case f == nil:
		errs = append(errs, "gateways: no answer from a gateway that knows")
	case f.Version == 0:
		noneFrom = append(noneFrom, "a gateway")
	case len(f.Approval) > 0:
		files = append(files, f)
	}
	a.lastErr = ""
	if len(errs) > 0 {
		a.lastErr = errs[0]
		if len(errs) > 1 {
			a.lastErr += "; " + errs[1]
		}
	}
	// Lowest first: the cell may be a version ahead of the gateway that
	// answered, and the newer one offered first would make the older one
	// a refusal (older), which pages as if a source served a bad file.
	slices.SortStableFunc(files, func(x, y *cluster.SignInFile) int { return cmp.Compare(x.Version, y.Version) })
	// A worker's floor file whose last write was not synced is synced
	// again on every pass until it is (#2326). Before the offers, so a
	// raise in this pass, which writes and syncs on its own, is not
	// followed by a second sync of the same write.
	s.settleWorkerFloor(a)
	for _, f := range files {
		cfg, ap, err := a.files.Offer(identity.ApprovedFile{Version: f.Version, Content: f.Content, Approval: f.Approval}, a.sink.LastGood())
		if err == nil && cfg != nil {
			a.sink.UseApproved(cfg, ap.Version)
			s.raiseWorkerFloor(a, ap)
		}
	}
	// "None" is not signed, so it never takes a node back from an approved
	// version to the Helm file: only a node that waits and holds no
	// version takes it.
	if len(noneFrom) == 0 {
		return
	}
	if held := a.files.HeldVersion(); held > 0 {
		s.noneWhileHeld(a, held, noneFrom)
		return
	}
	if a.sink.Waiting() && s.mayUsePathFile(a) {
		a.sink.UsePathFile()
	}
}

// identityNoneWhileHeld counts the answers "the cell holds no approved
// file" that a node ignored because it uses an approved version. A
// gateway that has not read the cell since that version came answers so
// for a pass or two, so it pages nothing; a count that keeps rising means
// a source went back (runbook: Identity approval refused).
var identityNoneWhileHeld = expvar.NewInt("aerolvm_identity_none_while_held_total")

// noneWhileHeld counts and logs a "none" the node ignores; the line at
// most once a minute.
func (s *Service) noneWhileHeld(a *approvedIdentity, held uint64, from []string) {
	identityNoneWhileHeld.Add(1)
	now := s.gatewayMirror().clock()
	if s.logger == nil || (!a.noneLogged.IsZero() && now.Sub(a.noneLogged) < approvedWaitLogEvery) {
		return
	}
	a.noneLogged = now
	s.logger.Warn("identity: a source answered that the cell holds no approved identity file, but this node uses an approved version; it keeps it",
		"version", held, "source", strings.Join(from, " and "),
		"hint", "a gateway that has not read the cell since this version came answers so for a pass; if aerolvm_identity_none_while_held_total keeps rising, see the Identity approval refused runbook")
}

// mayUsePathFile reports whether "the cell holds no approved file" ends
// the wait with the Helm file. A gateway takes it only while its Secret
// holds no approval either: a Secret that names one says the cell went
// back (a restore) or has not had it yet, and the Helm file is not it. A
// worker takes it from a gateway, which took it only when it could, and
// only while its own floor file names no version either
// (workerMayUsePathFile): one gateway alone could answer "none".
func (s *Service) mayUsePathFile(a *approvedIdentity) bool {
	if a.floor == nil {
		return s.workerMayUsePathFile(a)
	}
	f, ok := a.floor()
	if ok && f.Version == 0 {
		return true
	}
	if s.floorLogDue(a) {
		if !ok {
			s.logger.Warn("identity: the cell holds no approved identity file, but this gateway has not read its signing Secret yet; still waiting")
		} else {
			s.logger.Warn("identity: the cell holds no approved identity file, but the gateways' Secret names approved version; still waiting for it",
				"version", f.Version, "hint", "the cell went back, or has not taken the approval yet; see the SandboxdIdentityWaiting runbook")
		}
	}
	return false
}

// floorLogDue reports whether a "none" the node cannot take is due a log
// line: at once, then at most once a minute.
func (s *Service) floorLogDue(a *approvedIdentity) bool {
	return s.approvedLogDue(&a.floorLogged)
}

// approvedLogDue reports whether a line throttled by last is due: at
// once, then at most once a minute. The pass holds a.mu.
func (s *Service) approvedLogDue(last *time.Time) bool {
	now := s.gatewayMirror().clock()
	if s.logger == nil || (!last.IsZero() && now.Sub(*last) < approvedWaitLogEvery) {
		return false
	}
	*last = now
	return true
}

// approvedForFeed is what a gateway's feed carries for a reader that uses
// version above: the whole file when it uses a higher one, else its
// version alone (0 when the cell holds none). It carries nothing while
// this gateway waits for its own first answer, and nothing while it uses
// a version below its Secret's floor: a gateway that lags behind an
// approval would hand a restarted worker the Helm file ("none") or an
// older version, and a worker on a new disk has no floor of its own.
func (s *Service) approvedForFeed(above uint64) *cluster.SignInFile {
	a := s.gatewaySigning.approved.Load()
	if a == nil || a.sink.Waiting() {
		return nil
	}
	f, _, ok := a.files.Held()
	if a.floor != nil {
		// f.Version is 0 when ok is false: the Helm file.
		if fl, read := a.floor(); !read || f.Version < fl.Version {
			return nil
		}
	}
	if !ok {
		return &cluster.SignInFile{}
	}
	if f.Version <= above {
		return &cluster.SignInFile{Version: f.Version}
	}
	sum := sha256.Sum256(f.Content)
	return &cluster.SignInFile{Version: f.Version, Content: f.Content, ContentSHA256: sum[:], Approval: f.Approval}
}

// passApprovedIdentity is the signing pass's part, after the mirror's
// read: the sources, then on a signer gateway its approvals
// (identity_approval.go).
func (s *Service) passApprovedIdentity(ctx context.Context) {
	if a := s.gatewaySigning.approved.Load(); a != nil {
		s.approvedIdentityPass(ctx, a)
		s.gatewayIdentityPass(ctx, a)
	}
}
