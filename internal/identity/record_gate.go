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
//	signed        its signature checks under a live approval key that the
//	              gateways' root vouches for (RecordKeys.ApprovalKeys)
//	unchanged     the signature covers exactly the fields it holds
//	this cell     it names one of this node's own cell ids
//	not revoked   the customer's gateways have not revoked its id: asked
//	              last, on every lookup, outside the cache, so no cached
//	              verdict outlives a revocation and no key read the check
//	              made comes after it
//	list read     the node has verified a signed revoked list since it
//	              started: before that it cannot tell "nothing revoked"
//	              from "not read yet", so it refuses (fails closed)
//
// A record that fails is not found: the caller gets 401 unknown_or_revoked,
// as for a token that does not exist. A record the node could not check
// (no_keys, no_revoked_list: no approval key or no revoked list read yet,
// as on a remote cell's worker whose mount holds no gateway root yet) is
// not found and not fresh: the caller gets 503 and retries. It is still
// refused, but a token that may be good never reads as a bad one. A
// signature verdict is kept per token id until the record, or the key
// set, changes, so a lookup costs a signature check only once per record
// and key set.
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
	// key the set does not hold, or the node holds no key or no revoked
	// list yet, at most once a short wait: a key made just now checks at
	// once, and a spray of records under unknown keys costs one read a
	// window. The read brings the revoked list too.
	RefreshApprovalKeys()
	// Revoked reports whether the customer's gateways revoked id, and
	// whether the node has verified a revoked list since it started (one a
	// gateway signed, even an empty one). Until it has, revoked false says
	// nothing.
	Revoked(id string) (revoked, listRead bool)
	// Cells is this node's cell ids (internal/cluster ClusterTLS.CellIDs):
	// one, or two during a CA rotation.
	Cells() []string
}

// The reasons a record is refused: aerolvm_token_record_refused_total{key}.
// no_keys and no_revoked_list say the node could not check the record
// (its gateways' key feed has not answered since it started), not that
// the record is bad: they are paged as an outage
// (SandboxdTokenRecordsUnchecked), the others as the orchestrator serving
// a record no gateway signed (SandboxdTokenRecordRefused).
const (
	RecordRefusedRevoked       = "revoked"
	RecordRefusedUnsigned      = "unsigned"
	RecordRefusedUnknownKey    = "unknown_key"
	RecordRefusedSignature     = "bad_signature"
	RecordRefusedChanged       = "changed"
	RecordRefusedOtherCell     = "other_cell"
	RecordRefusedNoCell        = "no_cell"
	RecordRefusedNoKeys        = "no_keys"
	RecordRefusedNoRevokedList = "no_revoked_list"
)

// Why a record could not be checked: no approval key, or no revoked list,
// read since the node started.
var (
	errNoApprovalKeys = errors.New("identity: no approval key read from the gateways yet")
	errNoRevokedList  = errors.New("identity: no signed revoked-token list read from the gateways yet")
)

// recordRefused is aerolvm_token_record_refused_total{key=reason}: lookups
// a split cell's data node refused for the record the cell served.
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
// refusal. unchecked says a refusal is one the node could not check
// (uncheckedReason), not a verdict on the record.
//
// The revoked list is asked last, after any read the signature check
// made: one read brings the approval keys and the gateways' signed list
// together, so a node that just started, asked first, would take a
// revoked token's first lookup on keys that read just brought. A revoked
// record counts as revoked whatever else is wrong with it.
func (g *recordGate) allow(rec TokenRecord) (ok, unchecked bool) {
	reason, err := g.verdict(rec)
	revoked, listRead := g.keys.Revoked(rec.ID)
	if reason == "" && !revoked && !listRead {
		// Keys but no list: one read (at most once a short wait), as for
		// an unknown key, so a node that just started waits for its first
		// read instead of refusing.
		g.keys.RefreshApprovalKeys()
		revoked, listRead = g.keys.Revoked(rec.ID)
	}
	switch {
	case revoked:
		reason, err = RecordRefusedRevoked, nil
	case reason == "" && !listRead:
		reason, err = RecordRefusedNoRevokedList, errNoRevokedList
	case reason == "":
		return true, false
	}
	g.refuse(rec, reason, err)
	return false, uncheckedReason(reason)
}

// uncheckedReason reports whether a refusal reason says the node could not
// check the record (no approval key, or no revoked list, read yet) rather
// than that the record is bad. Such a lookup is answered not fresh (503,
// retry): the token may be good, and in a minute the node can tell.
func uncheckedReason(reason string) bool {
	return reason == RecordRefusedNoKeys || reason == RecordRefusedNoRevokedList
}

// verdict is rec's signature verdict, "" for a good record: the cached one
// when it holds for this record and key set, else a check, after one read
// when the node holds no key, or not the record's key.
func (g *recordGate) verdict(rec TokenRecord) (string, error) {
	set, gen, ok := g.keys.ApprovalKeys()
	g.mu.Lock()
	v, hit := g.verdicts[rec.ID]
	g.mu.Unlock()
	if hit && v.checked && ok && v.keyGen == gen && sameRecord(v.rec, rec) {
		return v.reason, nil
	}
	reason, err := g.check(rec, set, ok)
	if reason == RecordRefusedUnknownKey || reason == RecordRefusedNoKeys {
		g.keys.RefreshApprovalKeys()
		set, gen, ok = g.keys.ApprovalKeys()
		reason, err = g.check(rec, set, ok)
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
	return reason, err
}

// check verifies rec under set for each of this node's cells, and returns
// the refusal reason, "" for a good record.
func (g *recordGate) check(rec TokenRecord, set signing.KeySet, haveKeys bool) (string, error) {
	if len(rec.Signed) == 0 {
		return RecordRefusedUnsigned, ErrTokenRecordUnsigned
	}
	if !haveKeys {
		return RecordRefusedNoKeys, errNoApprovalKeys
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
	switch reason {
	case RecordRefusedRevoked:
		g.logger.Info("identity: refused a revoked API token that the cell still serves", "token_id", rec.ID, "version", rec.Version)
	case RecordRefusedNoKeys, RecordRefusedNoRevokedList:
		g.logger.Warn("identity: refused an API token record this node could not check yet; the caller gets 503 and may retry",
			"token_id", rec.ID, "version", rec.Version, "reason", reason, "error", err,
			"hint", "no gateway key feed has answered since this node started, or its mount of the gateway root ConfigMap holds no root yet; see the SandboxdTokenRecordsUnchecked runbook")
	default:
		g.logger.Warn("identity: refused an API token record the customer's gateways did not sign as it stands",
			"token_id", rec.ID, "version", rec.Version, "reason", reason, "error", err,
			"hint", "the orchestrator served a token record that no gateway signed; see the SandboxdTokenRecordRefused runbook")
	}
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
		a.Version == b.Version && bytes.Equal(a.SecretHash, b.SecretHash) && bytes.Equal(a.Signed, b.Signed) &&
		a.FirstUsedAt.Equal(b.FirstUsedAt) && a.RenewedFrom == b.RenewedFrom
}
