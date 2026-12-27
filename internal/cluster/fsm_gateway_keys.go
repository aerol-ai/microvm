package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The gateways' signed key entries (plans/managed-sandbox-plane.md Phase
// 4b). In a remote cell the customer's gateways hold the keys that sign
// sandbox tokens and cloud-identity tokens, in a Kubernetes Secret only
// they can read (internal/gatewaysigner). The rest of the cell needs only
// the public halves: one entry per key, each signed by the gateways' root,
// a key in that Secret alone (pkg/signedkey, #2004). The gateways publish
// the entries here, so every node can read them from the cell, and a
// worker checks each one before it trusts the key.
//
//	gateway ─► writes its Secret (compare-and-set), generation N
//	        ─► signs one entry per key, with generation N
//	        ─► POST gateway-keys {N, entries}: an ingress certificate,
//	           on a server that serves the link, to the leader
//	leader  ─► opPutGatewayKeys ─► every server holds generation N
//	workers ◄─ GET gateway-keys ◄─ any server
//
// The apply keeps the entries opaque, on purpose. The cell's servers do
// not pin the gateways' root, so they cannot check a signature; the
// workers do, and that check is what stops a key the cell adds. A rule on
// the entries' contents inside the apply would also bind every later
// build to replay old log entries under it. So the apply checks only
// their shape:
// 1 to maxGatewayKeyEntries entries, none empty, none longer than
// maxGatewayKeyEntrySize, no two the same. Raising a bound later is safe for
// replay; lowering one is not. It stores the entries sorted, so two
// gateways that publish one generation agree byte for byte, whatever
// order they sent.
//
// The generation orders writes. A higher one replaces the record. The same
// generation with the same entries changes nothing and answers the record:
// a retried POST, or a second gateway publishing what the first did. The
// same generation with other entries, or a lower one, is refused
// (ErrGatewayKeysStale), and the gateway reads its Secret again. This rule
// keeps the cell's copy from moving backwards when two gateways publish
// out of order. It is not what keeps a worker off an old key: a worker
// keeps the highest generation it has verified and never goes back.
//
// Only this leader's route path proposes the op (WriteGatewayKeys): a
// worker's or gateway's raw apply is refused like every op with a route
// of its own (peer_proposals.go), and a raw forward is refused from any
// peer (errGatewayKeysNotForwardable), so the ingress-certificate check on
// the route cannot be gone around.
//
// Rolling upgrade: an older server fails an op it does not know, so the
// leader proposes none until every Raft server applies it
// (gatewayKeysFSMOpsVersion). Until then the route answers 503 and the
// gateway tries again. With cluster mode off, or in a flat cluster (no
// link), nothing writes it.
const opPutGatewayKeys opCode = 59

// gatewayKeysFSMOpsVersion is the build that applies opPutGatewayKeys.
const gatewayKeysFSMOpsVersion = 34

// maxGatewayKeyEntries bounds one generation's entries. A cell has a few
// live keys per use (the current one, the next, one retiring), so 16 is
// room to spare; at maxGatewayKeyEntrySize each, the record stays under
// 80 KB.
const maxGatewayKeyEntries = 16

// MaxGatewayKeyEntries is maxGatewayKeyEntries for the gateway signer's
// tests: a full signer state must publish no more entries than the cell
// takes in one generation.
const MaxGatewayKeyEntries = maxGatewayKeyEntries

// maxGatewayKeyEntrySize bounds one entry: pkg/signing's MaxSignedSize when
// op 59 was added. It is the apply's own number, not that constant, so a
// later change to pkg/signing cannot change what replay accepts: lowering
// it would refuse log entries an older build took. TestGatewayKeyEntrySize
// fails if pkg/signing ever makes a signed object longer than this, so
// the bound is raised (safe for replay), never lowered.
const maxGatewayKeyEntrySize = 4189

// GatewayKeys is the record, opPutGatewayKeys' payload, and the feed's
// answer. Generation 0 with no entries is "none yet".
type GatewayKeys struct {
	Generation uint64   `json:"generation"`
	Entries    [][]byte `json:"entries,omitempty"`
}

func (k GatewayKeys) clone() GatewayKeys {
	out := GatewayKeys{Generation: k.Generation, Entries: make([][]byte, len(k.Entries))}
	for i, e := range k.Entries {
		out.Entries[i] = bytes.Clone(e)
	}
	return out
}

// same reports whether k and o hold one generation's same entries, both
// sorted.
func (k GatewayKeys) same(o GatewayKeys) bool {
	return k.Generation == o.Generation && slices.EqualFunc(k.Entries, o.Entries, bytes.Equal)
}

var (
	// ErrGatewayKeysInvalid is a write of the wrong shape: no generation,
	// no entries, too many, an empty or oversized one, or two the same.
	ErrGatewayKeysInvalid = errors.New("cluster: gateway key entries refused")
	// ErrGatewayKeysStale is a write below the record's generation, or of
	// the same generation with other entries. The gateway reads its Secret
	// again.
	ErrGatewayKeysStale = errors.New("cluster: a newer generation of gateway key entries is in place")
	// ErrGatewayKeysOff is a write to a cell that serves no link: only a
	// remote cell's gateways hold signing keys.
	ErrGatewayKeysOff = errors.New("cluster: this cell serves no link, so it takes no gateway key entries")
	// errGatewayKeysNotForwardable refuses the op on the generic
	// leader-forward apply path (ApplyEncoded).
	errGatewayKeysNotForwardable = errors.New("cluster: gateway key entries are written only by the leader's gateway-keys route")
)

type gatewayKeysApplyResult struct {
	Record  GatewayKeys
	Changed bool
}

// sortedGatewayKeys checks k's shape and returns a copy with its entries
// sorted. The same rule runs before the proposal and in the apply.
func sortedGatewayKeys(k *GatewayKeys) (GatewayKeys, error) {
	switch {
	case k == nil:
		return GatewayKeys{}, fmt.Errorf("%w: no record", ErrGatewayKeysInvalid)
	case k.Generation == 0:
		return GatewayKeys{}, fmt.Errorf("%w: generation 0", ErrGatewayKeysInvalid)
	case len(k.Entries) == 0:
		return GatewayKeys{}, fmt.Errorf("%w: no entries", ErrGatewayKeysInvalid)
	case len(k.Entries) > maxGatewayKeyEntries:
		return GatewayKeys{}, fmt.Errorf("%w: %d entries, at most %d", ErrGatewayKeysInvalid, len(k.Entries), maxGatewayKeyEntries)
	}
	out := k.clone()
	slices.SortFunc(out.Entries, bytes.Compare)
	for i, e := range out.Entries {
		switch {
		case len(e) == 0:
			return GatewayKeys{}, fmt.Errorf("%w: an empty entry", ErrGatewayKeysInvalid)
		case len(e) > maxGatewayKeyEntrySize:
			return GatewayKeys{}, fmt.Errorf("%w: an entry of %d bytes, at most %d", ErrGatewayKeysInvalid, len(e), maxGatewayKeyEntrySize)
		case i > 0 && bytes.Equal(e, out.Entries[i-1]):
			return GatewayKeys{}, fmt.Errorf("%w: the same entry twice", ErrGatewayKeysInvalid)
		}
	}
	return out, nil
}

// gatewayKeysVerdict is what a write of next does to cur: changed, or the
// record as it stands, or a refusal.
func gatewayKeysVerdict(cur *GatewayKeys, next GatewayKeys) (changed bool, err error) {
	switch {
	case cur == nil || next.Generation > cur.Generation:
		return true, nil
	case next.same(*cur):
		return false, nil
	case next.Generation == cur.Generation:
		return false, fmt.Errorf("%w: generation %d holds other entries", ErrGatewayKeysStale, cur.Generation)
	}
	return false, fmt.Errorf("%w: generation %d, the record is at %d", ErrGatewayKeysStale, next.Generation, cur.Generation)
}

// applyPutGatewayKeysLocked replaces the record with a higher generation.
func (f *placementFSM) applyPutGatewayKeysLocked(cmd command) (any, error) {
	next, err := sortedGatewayKeys(cmd.GatewayKeys)
	if err != nil {
		return nil, err
	}
	changed, err := gatewayKeysVerdict(f.gatewayKeys, next)
	if err != nil {
		return nil, err
	}
	if changed {
		f.gatewayKeys = &next
	}
	return gatewayKeysApplyResult{Record: f.gatewayKeys.clone(), Changed: changed}, nil
}

// gatewayKeysRecord returns a copy of the record.
func (f *placementFSM) gatewayKeysRecord() (GatewayKeys, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.gatewayKeys == nil {
		return GatewayKeys{}, false
	}
	return f.gatewayKeys.clone(), true
}

func (f *placementFSM) gatewayKeysSnapshotLocked() *GatewayKeys {
	if f.gatewayKeys == nil {
		return nil
	}
	rec := f.gatewayKeys.clone()
	return &rec
}

// restoreGatewayKeysLocked loads a snapshot's record. A snapshot from
// before it has none. One the apply would refuse is dropped like a
// missing one: the gateways publish again at their next start or
// rotation, and workers keep what they verified until then.
func (f *placementFSM) restoreGatewayKeysLocked(rec *GatewayKeys) {
	f.gatewayKeys = nil
	if rec == nil {
		return
	}
	if restored, err := sortedGatewayKeys(rec); err == nil {
		f.gatewayKeys = &restored
	}
}

// GatewayKeys is this server's copy of the record (the feed's answer).
// false while no gateway has published.
func (c *Cluster) GatewayKeys() (GatewayKeys, bool) {
	if c == nil || c.fsm == nil {
		return GatewayKeys{}, false
	}
	return c.fsm.gatewayKeysRecord()
}

// WriteGatewayKeys proposes k on this leader and answers the record as it
// then stands. The route checked the caller is a gateway (an ingress
// certificate); this checks the rest:
//   - the cell serves the link (a flat cluster's gateways hold no keys);
//   - this node is the leader (another server answers ErrNotLeader, and
//     the gateway tries the next);
//   - the shape, and the record as it stands, before proposing, so a
//     retry or a stale write adds nothing to the log;
//   - every Raft server applies the op.
func (c *Cluster) WriteGatewayKeys(ctx context.Context, k GatewayKeys) (GatewayKeys, error) {
	if !c.ServesLink() {
		return GatewayKeys{}, ErrGatewayKeysOff
	}
	if c.raft == nil || c.raft.raft == nil || !c.IsLeader() {
		return GatewayKeys{}, ErrNotLeader
	}
	next, err := sortedGatewayKeys(&k)
	if err != nil {
		return GatewayKeys{}, err
	}
	cur, ok := c.fsm.gatewayKeysRecord()
	var have *GatewayKeys
	if ok {
		have = &cur
	}
	if changed, err := gatewayKeysVerdict(have, next); err != nil || !changed {
		return cur, err
	}
	if err := c.raftServersSupport(gatewayKeysFSMOpsVersion, "gateway key entries"); err != nil {
		return GatewayKeys{}, err
	}
	payload, err := encodeCommand(command{Op: opPutGatewayKeys, StampUnixNano: time.Now().UnixNano(), GatewayKeys: &next})
	if err != nil {
		return GatewayKeys{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	res, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return GatewayKeys{}, err
	}
	out, _ := res.(gatewayKeysApplyResult)
	return out.Record, nil
}
