package cluster

import (
	"context"
	"expvar"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The leader's side of the cut-off shares (the cut-off design note, 2.2):
// when it issues a share, asks for one back, acks a return, and expires a
// share whose holder went silent. It reads the ledger (fsm_cutoff_shares.go)
// and proposes its ops; the FSM checks every rule again in log order, so
// this side only decides when to ask. It answers in each holder's sync
// (cutoff_link.go), and only while all of these hold: this server leads,
// it has passed its term's first barrier (LeaderReadReady), and it holds
// no cell generation marker (rule 0 of 2.2). A follower answers nothing.
//
// Its memory (when it last answered each holder, the holders under each
// gateway) is per term. A new leader starts it empty, so a share's expiry
// clock starts again at the term's start: an expiry comes later, never
// earlier.
//
// After a restore (a cell generation that cuts a history, 10.1) the cell
// no longer counts the shares it issued after the backup, and gateways may
// still hold some. Two rules cover them. A share of another generation is
// asked back and acked with no FSM op (oldShareLocked). And no share is
// issued until every gateway has been heard holding none, or a share's
// life has run (restoreWaitOverLocked).

// The data-plane floor is the build every data-plane node, and the
// gateway, must report before the leader issues any share (P2-6, the #2030
// floor): with an older node in the data plane a cut-off create could reach
// a worker without the cut-off routes. It is the ledger's gate,
// cutoffSharesFSMOpsVersion, for now, since nothing spends a share yet; the
// worker's and the gateway's cut-off parts raise it to their own gates. It
// is named by its gate, not by an alias, so the gate check sees each use.

const (
	// cutoffExpireSlack is what the leader waits past a share's life
	// before it expires it: the record's create window (5 min) and clock
	// skew (2 min).
	cutoffExpireSlack = 7 * time.Minute
	// cutoffSilentAfter is when a holder with a share counts as silent
	// (aerolvm_cutoff_shares{key=issued_silent}): no sync for this long.
	cutoffSilentAfter = 60 * time.Second
	// cutoffHolderRecent is how recently a holder must have synced to
	// count as live under its gateway id (two pods under one node id).
	cutoffHolderRecent = 30 * time.Second
	// cutoffHolderForget drops a holder this leader holds no share for
	// and has not heard from in this long.
	cutoffHolderForget = 10 * time.Minute
	// cutoffLeaderTick is how often the leader looks for shares to expire.
	cutoffLeaderTick = 30 * time.Second
	// cutoffProposeTimeout bounds one proposal from the sync path.
	cutoffProposeTimeout = 10 * time.Second
	// cutoffLeaderReadyWait bounds the barrier a sync may wait on.
	cutoffLeaderReadyWait = 2 * time.Second
	// cutoffPlaneCache is how long the leader reuses a data-plane read.
	cutoffPlaneCache = 5 * time.Second
)

var (
	// cutoffSharesSilent is aerolvm_cutoff_shares{key=issued_silent}: the
	// sandboxes issued to holders with no sync for cutoffSilentAfter, on
	// the leader (a crashed pod; round 3, P2-2). 0 on other servers.
	cutoffSharesSilent = new(expvar.Int)
	// cutoffLinkProposals is aerolvm_cutoff_share_proposals_total{key}:
	// the share ops this leader proposed from the link, by op and result
	// ("issue", "ack", "expire", and "<op>_refused" or "<op>_failed"), and
	// the reports it answered with nothing: "report_refused" (malformed)
	// and "gateway_mismatch" (a holder id whose share is another
	// gateway's). Shares of another generation answered with no op count
	// as "old_generation_return", "old_generation_ack" and, once per
	// holder and term, "old_generation_kept" (one with creates).
	cutoffLinkProposals = expvar.NewMap("aerolvm_cutoff_share_proposals_total")
)

func init() {
	cutoffSharesGauge.Set("issued_silent", cutoffSharesSilent)
}

// cutoffHolderSeen is one holder as this leader heard it this term.
type cutoffHolderSeen struct {
	gatewayID string
	firstSeen time.Time
	lastSync  time.Time
	// lastShare is when this leader last answered it with its share: the
	// gateway refreshes its life only on such an answer (2.4).
	lastShare time.Time
	// oldShare: its last report held a share of another generation. Such
	// a holder blocks the issue wait after a restore, and is kept in
	// memory however long it is silent.
	oldShare bool
	// oldKept: it was counted under old_generation_kept this term.
	oldKept bool
}

// cutoffLinkLeader is the leader's share driver.
type cutoffLinkLeader struct {
	now     func() time.Time
	leading func() (bool, uint64)
	propose func(ctx context.Context, op opCode, sc CutoffShareCommand) (cutoffShareApplyResult, error)
	fsm     *placementFSM
	// dataPlane is every data-plane node the gateways report, alive or
	// not, until the witness forgets it (linkForgetAfter).
	dataPlane func() []Member
	logger    *slog.Logger

	mu        sync.Mutex
	term      uint64
	termStart time.Time
	holders   map[string]*cutoffHolderSeen
	// inflight is the op proposed for each holder that has not returned
	// yet: one op per holder at a time. An issue in flight is told to the
	// holder (LinkCutoffAnswer.IssuePending, #2157).
	inflight map[string]opCode
	// refusedAcks are returns the FSM refused this term (over_share,
	// record_known): not proposed again, so a bad return costs one entry,
	// not one per sync. The share stays counted until it expires.
	refusedAcks map[CutoffShareRef]bool
	// plane is the last data-plane read, at planeAt (planeLocked).
	plane   cutoffPlane
	planeAt time.Time
	wg      sync.WaitGroup
	stop    context.CancelFunc
}

// newCutoffLinkLeader is c's driver; nil without the link.
func (c *Cluster) newCutoffLinkLeader() *cutoffLinkLeader {
	if c.link == nil {
		return nil
	}
	return &cutoffLinkLeader{
		now: time.Now,
		leading: func() (bool, uint64) {
			if c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil) {
				return false, 0
			}
			return c.leaderTerm()
		},
		propose:   c.proposeCutoffShare,
		fsm:       c.fsm,
		dataPlane: func() []Member { return c.link.witness.members(linkInternalURL) },
		logger:    c.logger,
	}
}

// cutoffLinkAnswer is the sync handler's cut-off part (S1: only a leader
// past its barrier, with no generation marker, answers it).
func (c *Cluster) cutoffLinkAnswer(gw string, r *LinkCutoffReport) *LinkCutoffAnswer {
	l := c.cutoffLink
	if l == nil || r == nil || c.cellGenerationMarkerPending() {
		return nil
	}
	if leading, _ := l.leading(); !leading {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cutoffLeaderReadyWait)
	defer cancel()
	if c.LeaderReadReady(ctx) != nil {
		return nil
	}
	return l.answer(gw, *r)
}

// cutoffLinkView is what one answer reads from the FSM, in one read lock.
type cutoffLinkView struct {
	grant       *CutoffGrant
	grantID     uint64
	paused      bool
	share       *CutoffShare
	issued      []CutoffShare
	outstanding CutoffAmount
	generation  string
	// generationCuts: the current generation put a history back (a
	// restore or recover-quorum), so the issue wait applies.
	generationCuts bool
}

func (f *placementFSM) cutoffLinkView(holder string) cutoffLinkView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cc := f.createControl
	v := cutoffLinkView{grantID: cc.GrantID, paused: cc.Paused, outstanding: f.cutoff.outstanding}
	if cc.Grant != nil {
		g := *cc.Grant
		v.grant = &g
	}
	if holder != "" {
		if s, ok := f.cutoff.issued[holder]; ok {
			v.share = &s
		}
	} else {
		// Every share only for the tick: a sync reads its holder's alone.
		for _, s := range f.cutoff.issued {
			v.issued = append(v.issued, s)
		}
	}
	if g, ok := f.cellGenerationCurrentLocked(); ok {
		v.generation, v.generationCuts = g.ID, g.cuts()
	}
	return v
}

// newTermLocked starts this term's memory on the first look in a new term.
func (l *cutoffLinkLeader) newTermLocked(term uint64, now time.Time) {
	if l.holders != nil && l.term == term {
		return
	}
	l.term, l.termStart = term, now
	l.holders = map[string]*cutoffHolderSeen{}
	l.inflight = map[string]opCode{}
	l.refusedAcks = map[CutoffShareRef]bool{}
}

// answer is the leader's answer to one holder's report from gateway gw.
func (l *cutoffLinkLeader) answer(gw string, r LinkCutoffReport) *LinkCutoffAnswer {
	if err := r.validate(); err != nil {
		cutoffLinkProposals.Add("report_refused", 1)
		return nil
	}
	leading, term := l.leading()
	if !leading {
		return nil
	}
	now := l.now()
	v := l.fsm.cutoffLinkView(r.HolderID)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.newTermLocked(term, now)
	if v.share != nil && v.share.GatewayID != gw {
		// The share was issued to this holder id under another gateway. A
		// holder id is only a claim, so this session neither gets the share
		// nor returns it (an ack here could drop the other gateway's records
		// from U), and leaves that holder's sync times alone. The share
		// stays counted until it is returned on its own gateway's session,
		// or expires.
		cutoffLinkProposals.Add("gateway_mismatch", 1)
		return nil
	}
	seen := l.holders[r.HolderID]
	if seen == nil || seen.gatewayID != gw {
		seen = &cutoffHolderSeen{gatewayID: gw, firstSeen: now}
		l.holders[r.HolderID] = seen
	}
	seen.lastSync = now
	ans := &LinkCutoffAnswer{}
	held := r.Held
	// A share of another generation was issued before a restore (10.1).
	// It is checked first: its share_seq may equal the FSM's share's.
	seen.oldShare = held != nil && v.generation != "" && held.Generation != v.generation
	switch {
	case seen.oldShare:
		l.oldShareLocked(r, seen, ans)
	case held != nil && held.Returned:
		if v.share != nil && v.share.ShareSeq == held.ShareSeq {
			// Only a report with every record: a gateway whose view names
			// another leader sends none, and an ack without them would
			// drop its creates from U.
			if held.Records.Len() == held.Made {
				l.ackLocked(r)
			}
		} else if held.Generation == v.generation {
			// The cell counts the share as issued no longer: its return
			// committed, or it expired. The holder may forget it.
			ans.Acked = &CutoffShareRef{HolderID: r.HolderID, ShareSeq: held.ShareSeq, Generation: held.Generation}
		}
	case v.share != nil:
		s := *v.share
		out := &LinkCutoffShare{CutoffShare: s, Generation: v.generation, Paused: v.paused}
		if v.grant != nil {
			out.LifeSeconds = v.grant.LifeSeconds
		}
		if v.generation != "" {
			ans.Share = out
			seen.lastShare = now
		}
		if l.returnWantedLocked(gw, r, v, now) {
			ans.Return = &CutoffShareRef{HolderID: r.HolderID, ShareSeq: s.ShareSeq, Generation: v.generation}
		}
	case held != nil:
		// It holds a share the cell no longer counts as issued: one that
		// expired while it was cut off. Asked back, so it reports what it
		// made and gets its ack.
		if held.Generation == v.generation {
			ans.Return = &CutoffShareRef{HolderID: r.HolderID, ShareSeq: held.ShareSeq, Generation: held.Generation}
		}
	default:
		l.maybeIssueLocked(gw, r, v, now)
		// The holder holds no share and the FSM has none for it yet, but
		// one may be on its way: a stopping holder that read this answer
		// as "nothing to return" would exit before the issue applies, and
		// the share would stay counted until it expires (R5b, #2157).
		ans.IssuePending = l.inflight[r.HolderID] == opIssueCutoffShare
	}
	if ans.Share == nil && ans.Return == nil && ans.Acked == nil && !ans.IssuePending {
		return nil
	}
	return ans
}

// oldShareLocked answers a holder that holds a share of another cell
// generation (10.1). The cell was restored from a backup, so it may never
// have seen that share, and no FSM op touches it: the ack op matches
// share_seq alone, and after a restore that number can name a share of
// the new history. Every ref this sends names the old generation, so the
// holder never applies it to a newer share with the same number.
//
//   - No creates: asked back, and once returned, acked with no op. Nothing
//     was spent from it, so there is nothing for the cell to count.
//   - Creates: left with its gateway, which keeps it while it has records
//     (takeShareLocked), and not counted. The cell cannot account for such
//     a share yet, so no build writes a create to a share
//     (cutoffheld.Accounting). It is logged once per term.
func (l *cutoffLinkLeader) oldShareLocked(r LinkCutoffReport, seen *cutoffHolderSeen, ans *LinkCutoffAnswer) {
	held := r.Held
	ref := &CutoffShareRef{HolderID: r.HolderID, ShareSeq: held.ShareSeq, Generation: held.Generation}
	switch {
	case held.Made > 0 || held.Records.Len() > 0:
		if !seen.oldKept {
			seen.oldKept = true
			cutoffLinkProposals.Add("old_generation_kept", 1)
			if l.logger != nil {
				l.logger.Warn("cut-off share: a share from before a restore has creates; the cell cannot account for it",
					"holder", r.HolderID, "share_seq", held.ShareSeq, "generation", held.Generation, "made", held.Made)
			}
		}
	case held.Returned:
		ans.Acked = ref
		cutoffLinkProposals.Add("old_generation_ack", 1)
	default:
		ans.Return = ref
		cutoffLinkProposals.Add("old_generation_return", 1)
	}
}

// returnWantedLocked reports whether the holder should return the share
// it holds (2.2, "Return by ack"): the holder opted out or is stopping,
// the grant was deleted or changed, the holder made creates from it (a cut
// happened), its share is above the target now (a gateway was admitted),
// or a newer pod holds its gateway id (two pods under one node id, round 4
// P3-5). The FSM's ack takes the records whenever it comes, so asking
// early is only churn, never a loss.
func (l *cutoffLinkLeader) returnWantedLocked(gw string, r LinkCutoffReport, v cutoffLinkView, now time.Time) bool {
	s := v.share
	switch {
	case r.OptedOut:
		return true
	case v.grant == nil || s.GrantID != v.grantID:
		return true
	case r.Held != nil && r.Held.ShareSeq == s.ShareSeq && r.Held.Made > 0:
		return true
	case s.Amount.Sandboxes > l.targetLocked(*v.grant, now).Sandboxes:
		return true
	case !l.newestLocked(gw, r.HolderID, now):
		return true
	}
	return false
}

// newestLocked reports whether holder is the newest pod live under gw: no
// other holder that synced under gw lately was first heard after it.
func (l *cutoffLinkLeader) newestLocked(gw, holder string, now time.Time) bool {
	me := l.holders[holder]
	for id, h := range l.holders {
		if id != holder && h.gatewayID == gw && now.Sub(h.lastSync) <= cutoffHolderRecent && h.firstSeen.After(me.firstSeen) {
			return false
		}
	}
	return true
}

// cutoffPlane is what the leader reads from the data plane: how many
// gateways it has, and whether every node is at the floor.
type cutoffPlane struct {
	gateways int64
	// gatewayIDs are the gateways' node ids, for the issue wait after a
	// restore.
	gatewayIDs []string
	atFloor    bool
}

// planeLocked reads the data plane, at most once per cutoffPlaneCache: the
// witness builds every node's Member on a read, and each holder's sync
// asks for the target. The witness is itself a few syncs old, so a read
// this old changes nothing the rules rely on.
func (l *cutoffLinkLeader) planeLocked(now time.Time) cutoffPlane {
	if l.planeAt.IsZero() || now.Sub(l.planeAt) >= cutoffPlaneCache || now.Before(l.planeAt) {
		p := cutoffPlane{atFloor: true}
		for _, m := range l.dataPlane() {
			if !CanServeDataPlaneOnly(m.Role) {
				continue
			}
			// A node with no build reported counts as below the floor:
			// unknown is never trusted (P2-6).
			if m.FSMOpsVersion < cutoffSharesFSMOpsVersion {
				p.atFloor = false
			}
			if hasCutoffIngressRole(m.Role) {
				p.gateways++
				p.gatewayIDs = append(p.gatewayIDs, m.NodeID)
			}
		}
		l.plane, l.planeAt = p, now
	}
	return l.plane
}

// targetLocked is the grant split over the data plane's gateways: every
// gateway the witness holds, alive or not, so a flap does not move it
// (2.2, rule 4). Capped at maxCutoffLinkShareSandboxes, with vCPU and
// memory lowered by the same ratio, as the FSM's own cap does.
func (l *cutoffLinkLeader) targetLocked(g CutoffGrant, now time.Time) CutoffAmount {
	n := max(l.planeLocked(now).gateways, 1)
	total := grantAmount(g)
	t := CutoffAmount{Sandboxes: total.Sandboxes / n, MilliCPU: total.MilliCPU / n, MemoryMB: total.MemoryMB / n}
	if t.Sandboxes > maxCutoffLinkShareSandboxes {
		t = CutoffAmount{Sandboxes: maxCutoffLinkShareSandboxes,
			MilliCPU: t.MilliCPU * maxCutoffLinkShareSandboxes / t.Sandboxes,
			MemoryMB: t.MemoryMB * maxCutoffLinkShareSandboxes / t.Sandboxes}
	}
	return t
}

func hasCutoffIngressRole(role string) bool {
	for raw := range strings.SplitSeq(role, ",") {
		if strings.EqualFold(strings.TrimSpace(raw), config.NodeRoleIngress) {
			return true
		}
	}
	return false
}

// maybeIssueLocked proposes a share for a holder that holds none, when the
// rules of 2.2 hold: a live, unpaused grant; a holder that did not opt out
// and is the newest under its gateway id; a cell generation id to issue
// under; every data-plane node at the floor; after a restore, the issue
// wait (10.1); and room under the grant. Apply checks the grant, the pause
// and the room again.
func (l *cutoffLinkLeader) maybeIssueLocked(gw string, r LinkCutoffReport, v cutoffLinkView, now time.Time) {
	switch {
	case v.grant == nil || v.paused || r.OptedOut || v.generation == "",
		l.inflight[r.HolderID] != 0, !l.newestLocked(gw, r.HolderID, now),
		r.Build < cutoffSharesFSMOpsVersion, !l.planeLocked(now).atFloor,
		!l.restoreWaitOverLocked(v, now):
		return
	}
	amount := l.targetLocked(*v.grant, now)
	if !amount.min(grantAmount(*v.grant).sub(v.outstanding)).usable() {
		return
	}
	l.proposeLocked("issue", opIssueCutoffShare, CutoffShareCommand{HolderID: r.HolderID, GatewayID: gw,
		GrantID: v.grantID, Amount: amount})
}

// restoreWaitOverLocked reports whether the leader may issue under a
// generation that put a history back (10.1). The cell no longer counts
// the shares it issued after the backup, and a gateway may still hold
// one, so nothing is issued until either:
//   - every gateway of the data plane has a holder heard this term, and
//     no holder heard this term holds a share of another generation; or
//   - the grant's life and the slack have run since this term began.
//
// The FSM keeps no wall time for the change, so each new term waits
// again: a later first share is the safe side. "Every gateway" counts only
// from linkReportAlive into the term: the plane is this server's memory of
// the gateways' reports, and one it has not heard yet is not in it.
func (l *cutoffLinkLeader) restoreWaitOverLocked(v cutoffLinkView, now time.Time) bool {
	if !v.generationCuts {
		return true
	}
	waited := now.Sub(l.termStart)
	switch {
	case waited >= time.Duration(v.grant.LifeSeconds)*time.Second+cutoffExpireSlack:
		return true
	case waited < linkReportAlive:
		return false
	}
	heard := make(map[string]bool, len(l.holders))
	for _, h := range l.holders {
		if h.oldShare {
			return false
		}
		heard[h.gatewayID] = true
	}
	for _, gw := range l.planeLocked(now).gatewayIDs {
		if !heard[gw] {
			return false
		}
	}
	return true
}

// ackLocked proposes the ack of a returned share, with its records, once
// per term: a return the FSM refused is not proposed again.
func (l *cutoffLinkLeader) ackLocked(r LinkCutoffReport) {
	ref := CutoffShareRef{HolderID: r.HolderID, ShareSeq: r.Held.ShareSeq}
	if l.inflight[r.HolderID] != 0 || l.refusedAcks[ref] {
		return
	}
	l.proposeLocked("ack", opAckCutoffShare, CutoffShareCommand{HolderID: r.HolderID, ShareSeq: ref.ShareSeq,
		Records: r.Held.Records.Items()})
}

// proposeLocked proposes one op for a holder, in the background: a sync
// answers within its own deadline, and the next sync carries the result.
// One op per holder at a time.
func (l *cutoffLinkLeader) proposeLocked(what string, op opCode, sc CutoffShareCommand) {
	l.inflight[sc.HolderID] = op
	term := l.term
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), cutoffProposeTimeout)
		defer cancel()
		res, err := l.propose(ctx, op, sc)
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.term == term {
			delete(l.inflight, sc.HolderID)
		}
		switch {
		case err != nil:
			cutoffLinkProposals.Add(what+"_failed", 1)
			if l.logger != nil {
				l.logger.Warn("cut-off share: proposal failed", "op", what, "holder", sc.HolderID, "error", err)
			}
		case res.Refused != "":
			cutoffLinkProposals.Add(what+"_refused", 1)
			if op == opAckCutoffShare && l.term == term &&
				(res.Refused == cutoffRefusedOverShare || res.Refused == cutoffRefusedRecordKnown) {
				l.refusedAcks[CutoffShareRef{HolderID: sc.HolderID, ShareSeq: sc.ShareSeq}] = true
				if l.logger != nil {
					l.logger.Warn("cut-off share: return refused; the share stays counted until it expires",
						"holder", sc.HolderID, "share_seq", sc.ShareSeq, "reason", res.Refused)
				}
			}
		default:
			cutoffLinkProposals.Add(what, 1)
		}
	}()
}

// tick expires the shares whose holders went silent for their whole life
// and the slack, and sets issued_silent. Only the leader acts; on other
// servers the gauge reads 0.
func (l *cutoffLinkLeader) tick() {
	leading, term := l.leading()
	if !leading {
		cutoffSharesSilent.Set(0)
		return
	}
	now := l.now()
	v := l.fsm.cutoffLinkView("")
	l.mu.Lock()
	defer l.mu.Unlock()
	l.newTermLocked(term, now)
	var silent int64
	for _, s := range v.issued {
		// Clocks start no earlier than this term: a holder this leader
		// has not heard yet counts from the term's start.
		lastSync, lastShare := l.termStart, l.termStart
		if h := l.holders[s.HolderID]; h != nil {
			if h.lastSync.After(lastSync) {
				lastSync = h.lastSync
			}
			if h.lastShare.After(lastShare) {
				lastShare = h.lastShare
			}
		}
		if now.Sub(lastSync) > cutoffSilentAfter {
			silent += s.Amount.Sandboxes
		}
		if now.Sub(lastShare) > cutoffShareLife(s, v)+cutoffExpireSlack && l.inflight[s.HolderID] == 0 {
			l.proposeLocked("expire", opExpireCutoffShare, CutoffShareCommand{HolderID: s.HolderID, ShareSeq: s.ShareSeq})
		}
	}
	cutoffSharesSilent.Set(silent)
	for id, h := range l.holders {
		if now.Sub(h.lastSync) > cutoffHolderForget && !l.holdsShare(v, id) && !h.oldShare {
			delete(l.holders, id)
		}
	}
}

func (l *cutoffLinkLeader) holdsShare(v cutoffLinkView, holder string) bool {
	for _, s := range v.issued {
		if s.HolderID == holder {
			return true
		}
	}
	return false
}

// cutoffShareLife is the longest life the holder may have been told for
// s: its grant's, while the grant it was issued under is the current one,
// and the longest a grant may have once that grant is gone, since the
// life it was told then is no longer known. A gateway only ever lowers
// the life of a share it holds (cutoffHolder.takeShareLocked).
func cutoffShareLife(s CutoffShare, v cutoffLinkView) time.Duration {
	if v.grant != nil && s.GrantID == v.grantID {
		return time.Duration(v.grant.LifeSeconds) * time.Second
	}
	return maxCutoffGrantLife
}

// run ticks until ctx ends.
func (l *cutoffLinkLeader) run(ctx context.Context) {
	t := time.NewTicker(cutoffLeaderTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.tick()
		}
	}
}

// start runs the expiry loop until close.
func (l *cutoffLinkLeader) start() {
	if l == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.stop = cancel
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		l.run(ctx)
	}()
}

// close stops the loop and waits for proposals in flight.
func (l *cutoffLinkLeader) close() {
	if l == nil {
		return
	}
	if l.stop != nil {
		l.stop()
	}
	l.wg.Wait()
}
