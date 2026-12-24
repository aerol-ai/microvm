package identity

import (
	"bytes"
	"errors"
	"expvar"
	"log/slog"
	"sync"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// The data plane's check of a split cell's token records
// (plans/managed-sandbox-plane.md Phase 4i, CEO-D9). On a split cell the
// token list lives in the orchestrator's FSM, which Aerol runs, and every
// gateway and worker mirrors it (TokenMirror). A gateway signs each token
// record it makes with the customer's approval key, so a data node takes a
// record only when:
//
//	not revoked   the customer's gateways have not revoked its id: asked on
//	              every lookup, outside the cache, so no cached verdict
//	              outlives a revocation
//	signed        its signature checks under a live approval key that the
//	              data ring vouches for (RecordKeys.ApprovalKeys)
//	unchanged     the signature covers exactly the fields it holds
//	this cell     it names one of this node's own cell ids
//
// A record that fails is not found: the caller gets 401 unknown_or_revoked,
// as for a token that does not exist. A signature verdict is kept per
// token id until the record, or the key set, changes, so a lookup costs a
// signature check only once per record and key set.
//
// With no RecordKeys (a single node, a flat cluster, a Raft server) the
// mirror checks nothing and nothing changes.

// RecordKeys is what the check reads on a split cell's data node
// (internal/service builds it from the gateways' entries and the node's
// own CA pin).
type RecordKeys interface {
	// ApprovalKeys is the live approval keys that signed entries vouch for,
	// and a generation that changes whenever that set changes (a key
	// added, or one that ended). ok is false while it holds none.
	ApprovalKeys() (keys signing.KeySet, generation uint64, ok bool)
	// RefreshApprovalKeys reads the entries again when a record names a
	// key the set does not hold, at most once a short wait: a key made just
	// now checks at once, and a spray of records under unknown keys costs
	// one read a window.
	RefreshApprovalKeys()
	// Revoked reports whether the customer's gateways revoked id.
	Revoked(id string) bool
	// Cells is this node's cell ids (internal/cluster ClusterTLS.CellIDs):
	// one, or two during a CA rotation.
	Cells() []string
}

// The reasons a record is refused: aerolvm_token_record_refused_total{key}.
const (
	RecordRefusedRevoked    = "revoked"
	RecordRefusedUnsigned   = "unsigned"
	RecordRefusedUnknownKey = "unknown_key"
	RecordRefusedSignature  = "bad_signature"
	RecordRefusedChanged    = "changed"
	RecordRefusedOtherCell  = "other_cell"
	RecordRefusedNoCell     = "no_cell"
)

// recordRefused is aerolvm_token_record_refused_total{key=reason}: lookups
// a split cell's data node refused for the record the cell served. Every
// reason but revoked means the cell served a record no gateway signed as
// it stands, which only the orchestrator can do (alert
// SandboxdTokenRecordRefused).
var recordRefused = expvar.NewMap("aerolvm_token_record_refused_total")

// recordGate holds the verdicts. Its lock is its own: a lookup never waits
// on a poll, and the gate never takes the mirror's lock.
type recordGate struct {
	keys   RecordKeys
	logger *slog.Logger

	mu       sync.Mutex
	verdicts map[string]recordVerdict
}

// recordVerdict is what the gate knows of one token id.
type recordVerdict struct {
	// rec is the record checked; the verdict holds for that record only.
	rec TokenRecord
	// keyGen is the key set's generation at the check.
	keyGen uint64
	// checked: reason is a signature verdict ("" for good). An entry that
	// only notes a log line has none.
	checked bool
	reason  string
	// logged is the reason last logged for rec, so each record is logged
	// once per reason.
	logged string
}

func newRecordGate(keys RecordKeys, logger *slog.Logger) *recordGate {
	if keys == nil {
		return nil
	}
	return &recordGate{keys: keys, logger: logger, verdicts: map[string]recordVerdict{}}
}

// allow reports whether rec may be used now, counting and logging a
// refusal.
func (g *recordGate) allow(rec TokenRecord) bool {
	if g.keys.Revoked(rec.ID) {
		g.refuse(rec, RecordRefusedRevoked, nil)
		return false
	}
	set, gen, ok := g.keys.ApprovalKeys()
	g.mu.Lock()
	v, hit := g.verdicts[rec.ID]
	g.mu.Unlock()
	if hit && v.checked && ok && v.keyGen == gen && sameRecord(v.rec, rec) {
		if v.reason == "" {
			return true
		}
		g.refuse(rec, v.reason, nil)
		return false
	}
	reason, err := g.check(rec, set, ok)
	if reason == RecordRefusedUnknownKey {
		g.keys.RefreshApprovalKeys()
		var again bool
		if set, gen, again = g.keys.ApprovalKeys(); again {
			ok = true
			reason, err = g.check(rec, set, true)
		}
	}
	// A record under a key not held yet is checked again on its next
	// lookup, after the next read; every other verdict holds until the
	// record or the key set changes.
	if reason != RecordRefusedUnknownKey && ok {
		g.mu.Lock()
		prev := g.verdicts[rec.ID]
		g.verdicts[rec.ID] = recordVerdict{rec: rec.Clone(), keyGen: gen, checked: true, reason: reason, logged: loggedFor(prev, rec)}
		g.mu.Unlock()
	}
	if reason == "" {
		return true
	}
	g.refuse(rec, reason, err)
	return false
}

// check verifies rec under set for each of this node's cells, and returns
// the refusal reason, "" for a good record.
func (g *recordGate) check(rec TokenRecord, set signing.KeySet, haveKeys bool) (string, error) {
	if len(rec.Signed) == 0 {
		return RecordRefusedUnsigned, ErrTokenRecordUnsigned
	}
	if !haveKeys {
		return RecordRefusedUnknownKey, signing.ErrUnknownKey
	}
	cells := g.keys.Cells()
	if len(cells) == 0 {
		return RecordRefusedNoCell, errors.New("identity: this node has no cell id (no cluster CA)")
	}
	var err error
	for _, cell := range cells {
		if _, err = VerifyTokenRecord(set, cell, rec, rec.Signed); err == nil {
			return "", nil
		}
		if !errors.Is(err, ErrTokenRecordOtherCell) {
			break
		}
	}
	switch {
	case errors.Is(err, ErrTokenRecordOtherCell):
		return RecordRefusedOtherCell, err
	case errors.Is(err, ErrTokenRecordMismatch):
		return RecordRefusedChanged, err
	case errors.Is(err, signing.ErrUnknownKey):
		return RecordRefusedUnknownKey, err
	}
	return RecordRefusedSignature, err
}

// refuse counts one refused lookup, and logs the record's first refusal
// for this reason. The log holds the id, never the secret hash.
func (g *recordGate) refuse(rec TokenRecord, reason string, err error) {
	recordRefused.Add(reason, 1)
	g.mu.Lock()
	v, ok := g.verdicts[rec.ID]
	if ok && sameRecord(v.rec, rec) && v.logged == reason {
		g.mu.Unlock()
		return
	}
	if !ok || !sameRecord(v.rec, rec) {
		v = recordVerdict{rec: rec.Clone()}
	}
	v.logged = reason
	g.verdicts[rec.ID] = v
	g.mu.Unlock()
	if g.logger == nil {
		return
	}
	if reason == RecordRefusedRevoked {
		g.logger.Info("identity: refused a revoked API token that the cell still serves", "token_id", rec.ID, "version", rec.Version)
		return
	}
	g.logger.Warn("identity: refused an API token record the customer's gateways did not sign as it stands",
		"token_id", rec.ID, "version", rec.Version, "reason", reason, "error", err,
		"hint", "the orchestrator served a token record that no gateway signed; see the SandboxdTokenRecordRefused runbook")
}

// loggedFor keeps a record's logged reason across a new verdict for the
// same record.
func loggedFor(prev recordVerdict, rec TokenRecord) string {
	if sameRecord(prev.rec, rec) {
		return prev.logged
	}
	return ""
}

// forget drops the verdicts of ids the mirror no longer holds.
func (g *recordGate) forget(ids ...string) {
	if g == nil || len(ids) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, id := range ids {
		delete(g.verdicts, id)
	}
}

// retain keeps only the verdicts of ids in rows, after a page walk.
func (g *recordGate) retain(rows map[string]TokenRecord) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for id := range g.verdicts {
		if _, ok := rows[id]; !ok {
			delete(g.verdicts, id)
		}
	}
}

// sameRecord reports whether a and b hold the same fields, Version and
// signature included: a verdict is for one record as it stands.
func sameRecord(a, b TokenRecord) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Role == b.Role && a.OwnerRef == b.OwnerRef &&
		a.CreatedBy == b.CreatedBy && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.Version == b.Version && bytes.Equal(a.SecretHash, b.SecretHash) && bytes.Equal(a.Signed, b.Signed)
}
