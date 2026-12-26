package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// The gateway's cut-off holder (the cut-off design note, 2.2 and 2.3).
//
// A gateway holds at most one share of the cell's cut-off grant, under a
// holder key it makes on first start with an empty data dir. A replaced
// pod gets a new data dir, so a new holder id; a flapping link changes
// nothing. The share lives in cutoff-share.json next to the key, written
// with write, fsync, rename: not in SQLite, whose synchronous=NORMAL may
// lose the last commits on power loss.
//
// The holder takes a share only under invariant S1 (cutoff_link.go): from
// the leader, on this gateway's own session to it. It takes one only when
// it is higher than every share it took before, in the order (generation,
// grant_id, share_seq). So a share it has returned never comes back: a
// refused return leaves the share issued, and the leader's next answer
// names it again (round-1 review of #2105).
//
// Nothing spends from a share yet: the gateway's cut-off creates come in a
// later part, with the records and the life clock (2.3, 2.4). This part
// takes shares, reports them, returns them when asked and on shutdown.

const (
	cutoffHolderKeyFile = "cutoff-holder.key"
	cutoffShareFileName = "cutoff-share.json"

	// CutoffShutdownReturnWait bounds how long a gateway waits on SIGTERM
	// for the leader's ack of the share it returns (2.2, round 3 P2-2).
	// It runs inside the daemon's cluster shutdown step, which the gateway
	// pod's termination grace covers (TestCutoffReturnFitsClusterShutdownBudget).
	CutoffShutdownReturnWait = 10 * time.Second
	// cutoffShutdownResync is how often the shutdown return syncs with
	// the leader while it waits.
	cutoffShutdownResync = 500 * time.Millisecond
)

// cutoffShutdownReturns is aerolvm_cutoff_shutdown_return_total{key}: how
// each shutdown return ended. acked: the leader acked it; timeout: no ack
// within CutoffShutdownReturnWait, so the share stays counted until it
// expires; no_link: no leader session to send it on.
var cutoffShutdownReturns = expvar.NewMap("aerolvm_cutoff_shutdown_return_total")

// cutoffShareMark is a share's place in the order the holder takes shares.
type cutoffShareMark struct {
	Generation string `json:"generation"`
	GrantID    uint64 `json:"grant_id"`
	ShareSeq   uint64 `json:"share_seq"`
}

// cutoffShareState is cutoff-share.json.
type cutoffShareState struct {
	HolderID string           `json:"holder_id"`
	Share    *LinkCutoffShare `json:"share,omitempty"`
	// Returned: this gateway will never spend from Share again. It is
	// written before the return is reported.
	Returned bool `json:"returned,omitempty"`
	// Final marks a return on shutdown.
	Final bool `json:"final,omitempty"`
	// Records are the creates made from Share (none until cut-off creates
	// exist).
	Records []CutoffShareRecord `json:"records,omitempty"`
	// Last is the highest share this holder took. A share at or below it
	// is never taken again.
	Last *cutoffShareMark `json:"last,omitempty"`
}

// cutoffHolder is the gateway's holder: its key, its share, and the rules
// for both.
type cutoffHolder struct {
	dir      string
	id       string
	optedOut bool
	build    int
	// generation is the cell generation this node confirmed ("" for
	// none): a share from any other is not taken (10.1).
	generation func() string
	logger     *slog.Logger

	mu sync.Mutex
	st cutoffShareState
	// stopping is set when the shutdown return starts, and never cleared:
	// the sync loop runs on through the daemon's drain, so from then on the
	// report asks for no share, and a share that still arrives (an issue
	// that was in flight) is taken already returned. Memory only: a new
	// process is a new pod.
	stopping bool
	// acked is closed when a returned share's ack lands; a new channel
	// takes its place.
	acked chan struct{}
}

// openCutoffHolder loads, or makes on first start, the holder key in dir,
// and loads the share file. A key that cannot be read is replaced by a new
// one: the old holder's share stays counted until it expires, so a new
// holder id is always safe. A share file for another key, or one that
// cannot be read, is no share.
func openCutoffHolder(dir string, optedOut bool, generation func() string, logger *slog.Logger) (*cutoffHolder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cut-off holder: %w", err)
	}
	pub, err := loadCutoffHolderKey(dir, logger)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	h := &cutoffHolder{dir: dir, id: hex.EncodeToString(sum[:16]), optedOut: optedOut, build: fsmOpsVersion,
		generation: generation, logger: logger, acked: make(chan struct{})}
	h.st = cutoffShareState{HolderID: h.id}
	raw, err := os.ReadFile(filepath.Join(dir, cutoffShareFileName))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("cut-off holder: %w", err)
	default:
		var st cutoffShareState
		if err := json.Unmarshal(raw, &st); err != nil || st.HolderID != h.id {
			h.warn("cut-off holder: share file dropped; it holds no share of this holder", "error", err)
			break
		}
		h.st = st
	}
	return h, nil
}

func loadCutoffHolderKey(dir string, logger *slog.Logger) (ed25519.PublicKey, error) {
	path := filepath.Join(dir, cutoffHolderKeyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if k, perr := x509.ParsePKCS8PrivateKey(block.Bytes); perr == nil {
				if priv, ok := k.(ed25519.PrivateKey); ok {
					return priv.Public().(ed25519.PublicKey), nil
				}
			}
		}
		if logger != nil {
			logger.Warn("cut-off holder: key unreadable; making a new one (the old holder's share stays counted until it expires)", "path", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("cut-off holder: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cut-off holder: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cut-off holder: %w", err)
	}
	if err := writeCutoffFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, err
	}
	return pub, nil
}

// writeCutoffFile writes data with write, fsync, rename, then syncs the
// directory, so the file is on disk once it returns. Mode 0600.
func writeCutoffFile(path string, data []byte) error {
	if err := WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("cut-off holder: %w", err)
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("cut-off holder: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("cut-off holder: sync %s: %w", filepath.Dir(path), err)
	}
	return nil
}

func (h *cutoffHolder) warn(msg string, args ...any) {
	if h.logger != nil {
		h.logger.Warn(msg, args...)
	}
}

// saveLocked writes the state. A write that fails leaves the old file: the
// caller keeps its old in-memory state too, so memory never runs ahead of
// the disk.
func (h *cutoffHolder) saveLocked(st cutoffShareState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("cut-off holder: %w", err)
	}
	if err := writeCutoffFile(filepath.Join(h.dir, cutoffShareFileName), b); err != nil {
		return err
	}
	h.st = st
	return nil
}

// report is the cut-off part of a sync report. The records go only to the
// leader's session (toLeader), and only once the share is returned.
func (h *cutoffHolder) report(toLeader bool) *LinkCutoffReport {
	h.mu.Lock()
	defer h.mu.Unlock()
	// A stopping holder asks for no share as an opted-out one does, and
	// the leader asks back any share it still holds.
	r := &LinkCutoffReport{HolderID: h.id, OptedOut: h.optedOut || h.stopping, Build: h.build}
	if s := h.st.Share; s != nil {
		r.Held = &LinkCutoffHeld{Generation: s.Generation, GrantID: s.GrantID, ShareSeq: s.ShareSeq,
			Returned: h.st.Returned, Final: h.st.Final, Made: len(h.st.Records)}
		if toLeader && h.st.Returned {
			r.Held.Records = append([]CutoffShareRecord(nil), h.st.Records...)
		}
	}
	return r
}

// take reads a sync answer that came on this gateway's own session to
// peerID (S1's first condition: only the sync loop calls it). It acts on
// the cut-off part only when the answering node is the session's peer and
// names itself leader; anything else is dropped and counted, and the
// share already held stays.
func (h *cutoffHolder) take(peerID string, ans linkSessionAnswer) {
	cut := ans.Cutoff
	if cut == nil || (cut.Share == nil && cut.Return == nil && cut.Acked == nil) {
		return
	}
	switch {
	case ans.NodeID == "" || ans.NodeID != peerID:
		cutoffShareRefused("peer_mismatch")
		return
	case ans.LeaderID != ans.NodeID:
		cutoffShareRefused("not_leader")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if a := cut.Acked; a != nil {
		h.ackedLocked(*a)
	}
	if r := cut.Return; r != nil {
		h.returnLocked(*r, false)
	}
	if s := cut.Share; s != nil {
		h.takeShareLocked(*s)
	}
}

// takeShareLocked takes s if it is this holder's, from the generation
// this node confirmed, and higher than every share it took before. The
// share it replaces is one the cell no longer counts as issued: the FSM
// gives a holder one share at a time.
func (h *cutoffHolder) takeShareLocked(s LinkCutoffShare) {
	if s.HolderID != h.id {
		return
	}
	gen := ""
	if h.generation != nil {
		gen = h.generation()
	}
	if gen == "" || s.Generation != gen {
		cutoffShareRefused("generation")
		return
	}
	mark := cutoffShareMark{Generation: s.Generation, GrantID: s.GrantID, ShareSeq: s.ShareSeq}
	if cur := h.st.Share; cur != nil && cur.ShareSeq == s.ShareSeq && cur.Generation == s.Generation {
		// The same share, with the grant's current pause. Its life only
		// ever goes down: the leader expires a share by the longest life
		// it may have told (cutoffShareLife).
		life := min(cur.LifeSeconds, s.LifeSeconds)
		if !h.st.Returned && (cur.Paused != s.Paused || cur.LifeSeconds != life) {
			st := h.st
			cp := *cur
			cp.Paused, cp.LifeSeconds = s.Paused, life
			st.Share = &cp
			if err := h.saveLocked(st); err != nil {
				h.warn("cut-off holder: share not updated", "error", err)
			}
		}
		return
	}
	if !cutoffShareAbove(mark, h.st.Last) {
		return
	}
	if len(h.st.Records) > 0 {
		// Creates made from the share held are reported only with it:
		// it goes once its return is acked, never under a new share.
		return
	}
	cp := s
	st := cutoffShareState{HolderID: h.id, Share: &cp, Last: &mark}
	if h.stopping {
		// An issue that was in flight when the shutdown return began: taken
		// only to be handed back, so the cell stops counting it before
		// this pod exits.
		st.Returned, st.Final = true, true
	}
	if err := h.saveLocked(st); err != nil {
		h.warn("cut-off holder: share not taken", "error", err)
	}
}

// cutoffShareAbove reports whether m comes after last: the first share
// at all, one of another generation (only a confirmed one reaches here),
// or a higher (grant_id, share_seq) within one generation.
func cutoffShareAbove(m cutoffShareMark, last *cutoffShareMark) bool {
	if last == nil || m.Generation != last.Generation {
		return true
	}
	if m.GrantID != last.GrantID {
		return m.GrantID > last.GrantID
	}
	return m.ShareSeq > last.ShareSeq
}

// returnLocked writes "returned" for the named share when it is this
// holder's current one. A return names the holder: share_seq alone could
// match another pod's share (round-3 review P3-4).
func (h *cutoffHolder) returnLocked(r CutoffShareRef, final bool) bool {
	if !h.namesShareLocked(r) {
		return false
	}
	if h.st.Returned && (h.st.Final || !final) {
		return true
	}
	st := h.st
	st.Returned, st.Final = true, st.Final || final
	if err := h.saveLocked(st); err != nil {
		h.warn("cut-off holder: return not written; the share stays held", "error", err)
		return false
	}
	return true
}

// ackedLocked forgets a returned share once the leader says it no longer
// counts it as issued. Only a returned share is forgotten: an ack never
// takes away a share this gateway may still spend from.
func (h *cutoffHolder) ackedLocked(a CutoffShareRef) {
	if !h.namesShareLocked(a) || !h.st.Returned {
		return
	}
	st := cutoffShareState{HolderID: h.id, Last: h.st.Last}
	if err := h.saveLocked(st); err != nil {
		h.warn("cut-off holder: ack not written", "error", err)
		return
	}
	close(h.acked)
	h.acked = make(chan struct{})
}

// namesShareLocked reports whether ref names this holder's current share:
// its holder id, its share_seq, and, when the ref carries one, its
// generation. After a restore the same share_seq can name a share of the
// old history and one of the new, so a return or an ack meant for one
// never touches the other (10.1).
func (h *cutoffHolder) namesShareLocked(ref CutoffShareRef) bool {
	cur := h.st.Share
	return ref.HolderID == h.id && cur != nil && cur.ShareSeq == ref.ShareSeq &&
		(ref.Generation == "" || ref.Generation == cur.Generation)
}

// cutoffOldGenerationAccounting says the cell can account for creates
// made from a share of an older cell generation (10.1). With it, the FSM
// keeps such a share by (generation, holder, share_seq), counts its whole
// amount in unknown, and settles each record through the restore flow
// (the cut-off note, 14.2).
//
// It is false. This build's leader never acks an old-generation share
// that has creates: the gateway keeps it, and the cell does not count it
// (cutoffLinkLeader.oldShareLocked). That is safe only while no create is
// ever written to a held share. The gateway part (PR D) writes the first
// one, so it must build the accounting and turn this on.
// TestCutoffRecordsWaitForOldGenerationAccounting fails when this changes,
// and it fails if a create reaches a share any other way.
const cutoffOldGenerationAccounting = false

// errCutoffRecordsNeedAccounting refuses a create on a held share while
// the cell cannot account for one made under an older generation.
var errCutoffRecordsNeedAccounting = errors.New("cut-off holder: no create is written to a share before the cell accounts for old-generation shares (cut-off note 10.1, 14.2)")

// addRecordLocked is the one place a create made from the held share is
// written to it. It refuses every create until the old-generation
// accounting exists. PR D adds the spend rules (2.3) here.
func (h *cutoffHolder) addRecordLocked(rec CutoffShareRecord) error {
	if !cutoffOldGenerationAccounting {
		return errCutoffRecordsNeedAccounting
	}
	st := h.st
	st.Records = append(slices.Clone(st.Records), rec)
	return h.saveLocked(st)
}

// shutdownReturn returns the held share on SIGTERM and waits, at most
// CutoffShutdownReturnWait, for the leader's ack (2.2, round 3 P2-2).
// sync runs one exchange with the leader and reports whether it reached
// one; the answer goes through take as any sync answer does. It answers
// how the return ended, or "" when there was nothing to return.
//
// The holder stops first, held share or not: the sync loop runs on
// through the daemon's drain, and without the stop it would take a new
// share after the ack and exit holding it. With nothing held, one
// exchange still runs: it tells the leader the holder stops, and a share
// an issue in flight hands over is taken returned and waited on as a
// held one is.
func (h *cutoffHolder) shutdownReturn(ctx context.Context, sync func(ctx context.Context) bool) string {
	h.mu.Lock()
	h.stopping = true
	if cur := h.st.Share; cur != nil {
		// Written before anything is sent: from here this gateway never
		// spends from the share, even if it does not exit.
		if !h.returnLocked(CutoffShareRef{HolderID: h.id, ShareSeq: cur.ShareSeq}, true) {
			h.mu.Unlock()
			return ""
		}
	}
	held := h.st.Share != nil
	acked := h.acked
	h.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, CutoffShutdownReturnWait)
	defer cancel()
	t := time.NewTicker(cutoffShutdownResync)
	defer t.Stop()
	reached := false
	for {
		if sync(ctx) {
			reached = true
		}
		select {
		case <-acked:
			cutoffShutdownReturns.Add("acked", 1)
			return "acked"
		default:
		}
		if !held {
			h.mu.Lock()
			held = h.st.Share != nil
			h.mu.Unlock()
			if !held {
				return ""
			}
		}
		select {
		case <-acked:
			cutoffShutdownReturns.Add("acked", 1)
			return "acked"
		case <-ctx.Done():
			out := "timeout"
			if !reached {
				out = "no_link"
			}
			cutoffShutdownReturns.Add(out, 1)
			return out
		case <-t.C:
		}
	}
}
