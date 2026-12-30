package gatewaysigner

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// The signer is one gateway's use of the state (plans/managed-sandbox-plane.md
// Phase 4b, conditions 3, 4 and 7, and #2006 review R1-P2-2). Every gateway
// runs one over the same Secret; the Secret's resourceVersion picks one
// winner when two write at once (Store.Save), and the loser reads the
// winner's state on its next try.
//
// Sync is one pass:
//
//	read fails            sign on with the last state read, for FreshFor
//	                      at most, then stop; never make a seed
//	empty, cell unknown   sign nothing: nothing says what generation the
//	                      cell holds, so a first state could fall below it
//	empty                 a first state above the published generation
//	                      (a reset when that generation is above 0)
//	older than published  a rotation above it (a reset): the Secret was
//	                      rolled back, and workers keep the newer set.
//	                      What this gateway read or wrote counts as
//	                      published here (floorLocked). The new key signs
//	                      at once; each restored key keeps at most the
//	                      end the published set gives it (boundRestored)
//	sealed by an old      a rotation: a new token key, the state sealed
//	ring key              again by the ring's new current key
//	otherwise             sign with what was read
//
// A gateway that keeps the cloud-identity keys also takes their step in
// each of these writes, and writes a state sealed by the current ring key
// for that step alone (identity.go).
//
// A read that shows an empty or older Secret takes effect at once: the
// gateway stops signing with the state it held before, and signs again
// only with the state it then writes. FreshFor covers reads that fail,
// never reads that succeed.
//
// The published generation is the highest one the gateway has verified,
// from the cell or from another gateway. It is a lower bound the Secret
// must stay above: the workers keep the highest generation they have
// verified and never go back, so a state below it would sign tokens no
// worker takes.
//
// Key ids. A key made by the write of generation N has the id
// TokenKeyIDBit | N. Generations only go up, so a key id is not used
// twice, even after a wiped Secret starts again above the published
// generation, as long as that generation is the lost Secret's or later.
// It can be lower only when every gateway restarted while the cell's
// copy was behind the lost Secret (a cut link, then a wipe); the restart
// can then make an id again with a new key. Workers that stayed up hold
// the lost, higher generation and ignore the new sets until a later
// rotation passes it, so until then tokens of the new keys fail on them
// too; at a generation they hold, a reused id with a new key is refused
// as a conflict (SandboxdGatewayKeysRefused). Both keys are gateway keys
// a root the workers pin signed: this costs tokens, never trust (#2033).

// FreshFor is how long a gateway signs with a state after its last good
// read of the Secret, while reads fail: a short API-server outage does not
// stop tokens, and a Secret changed during a longer one is followed once
// reads work again. A gateway that never read the Secret never signs.
const FreshFor = 2 * time.Minute

// SignLead is how long a new key waits after a rotation before it signs:
// the previous key signs meanwhile. Every node reads the entries at least
// once a minute (internal/service gateway_signing.go), so by the time a
// token carries the new key every node holds it, and none refuses the
// token or reads again to find it. A key on its way out ends SignLead
// later to match, so a token it signed in the lead keeps its whole
// lifetime. A state with no previous key (the first one, or one written
// over a wiped Secret) signs with its new key at once.
const SignLead = 2 * time.Minute

// syncTries bounds a pass's writes: each lost race reads the winner's state.
const syncTries = 3

// ErrNotSigning is a sign call on a gateway with no state to sign with.
var ErrNotSigning = errors.New("gateway signer: this gateway holds no signing state it may use")

// ErrNoRoot is a key-set signature asked of a state with no root (#2004): a
// build before the root wrote it, and the next pass adds one.
var ErrNoRoot = errors.New("gateway signer: the signing state holds no root yet")

// The cloud-identity refusals.
var (
	// ErrIdentityOff: an identity rotation on a gateway that does not keep
	// the cloud-identity keys (EnableIdentity was not called).
	ErrIdentityOff = errors.New("gateway signer: this gateway does not keep cloud-identity keys")
	// ErrNoIdentityKey: the state holds no cloud-identity key yet. A
	// gateway that keeps them makes the first one at its next pass.
	ErrNoIdentityKey = errors.New("gateway signer: the signing state holds no cloud-identity key yet")
)

// Phase is a gateway's signing state, as /health and the metric name it.
type Phase string

// The phases.
const (
	PhaseStarting       Phase = "starting"
	PhaseReady          Phase = "ready"
	PhaseNoSecret       Phase = "no-secret"
	PhaseDenied         Phase = "denied"
	PhaseUnreachable    Phase = "unreachable"
	PhaseUnreadable     Phase = "unreadable"
	PhaseWaitingForCell Phase = "waiting-for-cell"
)

// Phases is every phase, for a metric that names each one.
var Phases = []Phase{PhaseStarting, PhaseReady, PhaseNoSecret, PhaseDenied, PhaseUnreachable, PhaseUnreadable, PhaseWaitingForCell}

// Reset names a write that replaced a Secret that was not the one the
// cell published: wiped (empty) or rolled back (older). Tokens signed with
// the lost keys stop working.
type Reset string

// The resets.
const (
	ResetWiped      Reset = "wiped"
	ResetRolledBack Reset = "rolled-back"
)

// Status is what a gateway reports about its signing. It holds no key.
type Status struct {
	Phase Phase
	// Signing: the gateway signs now (a state read within FreshFor).
	Signing bool
	// Generation is the state it signs with, or last signed with.
	Generation uint64
	// Reset is the last reset this gateway wrote, and when.
	Reset   Reset
	ResetAt time.Time
	// ResetPending is the state's State.ResetPending: creates stop while
	// it is not 0.
	ResetPending uint64
	// RevokedPutBack and RevokedLost are the last reset's revoked API
	// tokens: the ones a rolled-back reset put back in the list from
	// Published.Revoked, and the ones it could not, because the list was
	// full (MaxListed). Nodes that were running still refuse the lost
	// ones; a node that starts later does not. Both are 0 after a wipe,
	// whose new approval key ends every earlier API token.
	RevokedPutBack, RevokedLost int
	// PendingPutBack and PendingLost are this gateway's passes while the
	// state's rolled-back reset is pending (ResetPending): the revoked API
	// tokens of its own Published.Revoked it put back in the list since
	// that reset, and the ones its last pass could not, because the list
	// was full (#2425). Both start again at 0 when ResetPending changes.
	PendingPutBack, PendingLost int
	// IdentityPromoteHeld is the next identity key this gateway's last
	// pass would have made active on its own (State.IdentityAutoPromote,
	// its lead passed), but held because the cloud's copy of the JWKS
	// lacks it (CheckIdentityPromote). Empty when nothing waits. Each
	// pass sets it afresh: planLocked clears it first, and only the
	// identity upkeep sets it, so a pass that ends before that step (a
	// failed read of the Secret, a Secret from a newer build, a later
	// ring key) leaves it empty, not the value of the pass before.
	IdentityPromoteHeld string
	// Err says why the phase is not ready.
	Err string
}

// Published is what a gateway verified of the key set the cell published,
// the set every worker holds: its generation, whether there was any word
// of it, and that generation's sandbox-token keys.
type Published struct {
	// Generation is the highest generation verified, from the cell or
	// another gateway.
	Generation uint64
	// Known: the cell answered, or some generation verified.
	Known bool
	// TokenKeys is Generation's sandbox-token keys by key id. nil when the
	// gateway holds no verified set. A rolled-back Secret's keys are
	// bounded by it (boundRestored).
	TokenKeys map[uint32]PublishedKey
	// Revoked is every revoked API token the gateway verified in a list
	// a pinned root signed, by its expiry: what its own signer and the
	// other gateways served it, kept even after a list named fewer. A
	// rolled-back Secret's reset puts back the ones the backup's list
	// lacks (keepRevoked, #2033).
	Revoked map[string]int64
}

// PublishedKey is one sandbox-token key of a published set.
type PublishedKey struct {
	Public ed25519.PublicKey
	// NotAfter is the key's end; zero for the current key, which has none.
	NotAfter time.Time
}

// Signer signs with the cell's state.
type Signer struct {
	store  *Store
	maxTTL time.Duration
	// Seams; nil in production.
	now    func() time.Time
	rand   io.Reader
	newRSA func() (*rsa.PrivateKey, error)

	// writeMu lets one write path run at a time: a pass, a change (made.go)
	// or an identity rotation. It is held across their Kubernetes calls,
	// so no write path reads the Secret while another one writes it. A
	// pass holds mu only to read or swap the state in memory, never while
	// a call runs, so signing does not wait on the API server (#2033).
	// Order: writeMu, then mu.
	writeMu sync.Mutex

	mu      sync.Mutex
	loaded  Loaded
	have    bool
	readAt  time.Time
	status  Status
	entries entryCache
	revoked revokedCache
	// identityLead is the next identity key's lead; 0 while the gateway
	// does not keep the identity keys (EnableIdentity).
	identityLead time.Duration
	// identityPromoteCheck must answer nil before a next identity key
	// becomes active (CheckIdentityPromote); nil: no check.
	identityPromoteCheck func(kid string) error
	// published is the last pass's published generation: a rotation
	// leaves a Secret below it to the pass, which replaces it.
	published uint64
	// cellKnown is the last pass's known: it had word of the cell's
	// generation. Until then published is 0 and says nothing, so a write
	// between passes (changeLocked) waits for one.
	cellKnown bool
	// high is the highest generation this gateway read from the Secret or
	// wrote to it since it started. The Secret must stay above it as well
	// as above published (floorLocked): this gateway's own write since the
	// last pass is above published, so a Secret restored to the generation
	// that pass read would otherwise look current, and a second write
	// would make that generation again with another key (#2119 review
	// P3-52).
	high uint64
	// identityKey is the active identity key, parsed once.
	identityKey struct {
		kid string
		key *rsa.PrivateKey
	}
}

type entryCache struct {
	gen    uint64
	live   int
	signed [][]byte
}

// NewSigner is a signer over store. maxTTL is the longest a sandbox token
// lives: a key on its way out keeps checking tokens that long after the
// rotation, so no token it signed ends early.
func NewSigner(store *Store, maxTTL time.Duration) (*Signer, error) {
	if store == nil || maxTTL <= 0 {
		return nil, errors.New("gateway signer: a signer needs a store and the token max lifetime")
	}
	return &Signer{store: store, maxTTL: maxTTL, status: Status{Phase: PhaseStarting}}, nil
}

// EnableIdentity has this gateway keep the cell's cloud-identity keys from
// its next pass on: it makes the first key, keeps a next key in the JWKS
// ahead of every rotation, and replaces the keys after a ring promote.
// lead is the next key's lead (SB_IDENTITY_KEY_LEAD), within
// cloudidentity's bounds. A gateway without it makes no identity key and
// carries the ones a state holds as they are.
func (g *Signer) EnableIdentity(lead time.Duration) error {
	if lead < cloudidentity.MinNextKeyLead || lead > cloudidentity.MaxNextKeyLead {
		return fmt.Errorf("gateway signer: identity key lead %s is outside %s to %s", lead, cloudidentity.MinNextKeyLead, cloudidentity.MaxNextKeyLead)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.identityLead = lead
	return nil
}

// CheckIdentityPromote sets the one check both ways a next identity key
// becomes active ask, with that key's id, after their own read of the
// Secret and just before the key would sign: the customer's rotation
// (RotateIdentity) and this gateway's own promote after a ring promote
// or a rolled-back Secret (State.IdentityAutoPromote, in a pass). A
// non-nil answer refuses the rotation with that error, and nothing is
// written; it holds the own promote, which every pass asks again, and
// Status names the key (IdentityPromoteHeld). The lead assumes the
// cloud's copy of the JWKS follows the Secret within it; where the cloud
// reads a copy that can fall behind (an S3 bucket the gateways write), a
// key that signs before the copy holds it fails every token. check runs
// under the signer's lock, so it must not call the signer. nil: no check.
func (g *Signer) CheckIdentityPromote(check func(kid string) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.identityPromoteCheck = check
}

// UseClock has the signer read the time from now; nil: the system clock.
// It is for a caller's tests, which cannot reach the signer's own clock:
// call it between passes, never during one.
func (g *Signer) UseClock(now func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = now
}

func (g *Signer) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *Signer) random() io.Reader {
	if g.rand != nil {
		return g.rand
	}
	return rand.Reader
}

// Status reports the gateway's signing now.
func (g *Signer) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.statusLocked()
}

func (g *Signer) statusLocked() Status {
	s := g.status
	s.Signing = g.signingLocked()
	return s
}

func (g *Signer) signingLocked() bool {
	return g.have && g.clock().Sub(g.readAt) <= FreshFor
}

// Sync is one pass (see the top of this file). published is the highest
// generation this gateway has verified from the cell or another gateway,
// and known says whether it has any word on it at all: the cell answered,
// or some generation was verified. It knows none of the published keys:
// a rolled-back Secret's restored keys all end at once (SyncPublished).
func (g *Signer) Sync(ctx context.Context, published uint64, known bool) (Status, error) {
	return g.SyncPublished(ctx, Published{Generation: published, Known: known})
}

// SyncPublished is Sync with the published set's keys, which bound the
// keys of a rolled-back Secret (boundRestored).
func (g *Signer) SyncPublished(ctx context.Context, p Published) (Status, error) {
	g.writeMu.Lock()
	defer g.writeMu.Unlock()
	var err error
	for range syncTries {
		var retry bool
		if retry, err = g.syncOnce(ctx, p); !retry {
			break
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.statusLocked(), err
}

// syncPlan is what a pass's read leaves to do: write next over the read,
// a reset when reset is set. putBack and lost are a rolled-back reset's
// revoked tokens (Status.RevokedPutBack, Status.RevokedLost), or, with
// pending, a pass's while that reset is pending (Status.PendingPutBack).
type syncPlan struct {
	write         bool
	next          State
	reset         Reset
	pending       bool
	putBack, lost int
}

// syncOnce reads once and writes at most once. retry is a lost race. The
// two Kubernetes calls run without mu: signing goes on with the state
// held while they wait, and the caller's writeMu keeps every other write
// out. mu is taken to apply the read (planLocked) and the write
// (wroteLocked), each a swap in memory.
func (g *Signer) syncOnce(ctx context.Context, p Published) (retry bool, err error) {
	l, err := g.store.Load(ctx)
	g.mu.Lock()
	plan, err := g.planLocked(l, err, p)
	g.mu.Unlock()
	if err != nil || !plan.write {
		return false, err
	}
	w, err := g.store.Save(ctx, l, plan.next)
	g.mu.Lock()
	defer g.mu.Unlock()
	retry, err = g.wroteLocked(w, err, plan.reset)
	switch {
	case err != nil:
	case plan.reset != "":
		g.status.RevokedPutBack, g.status.RevokedLost = plan.putBack, plan.lost
	case plan.pending:
		g.status.PendingPutBack += plan.putBack
	}
	return retry, err
}

// pendingRevokedLocked puts the revoked API tokens of p's union that
// next's list lacks into it, while next's rolled-back reset is pending
// (#2425). The gateway that wrote the reset put back its own union, but
// another gateway may have run across the restore and verified revokes
// that one never read: it started after the restore, or it won the race
// to write the reset. Those revokes are in no list until this gateway
// adds them, and a node that starts later would take the tokens.
//
// Only while the reset is pending: a pending reset means no approval-key
// rotation ran since the restore (a rotation clears it, and so does a
// wipe, whose new approval key ends every earlier token), and only a
// rotation drops tokens from the list on purpose (droppedRetired). So a
// token in the union and not in the list is one the restore lost, or one
// a rotation from before the backup dropped (droppedRetired, maybe in
// this same pass). Putting that one back holds room until it expires,
// and is needed when the backup is older than the rotation (keepRevoked).
// Once an operator rotates or acknowledges, nothing is added any more.
//
// It changes next only when it adds a token; lost is counted either way
// (Status.PendingLost).
func (g *Signer) pendingRevokedLocked(next State, p Published, now time.Time) (State, int, error) {
	if next.ResetPending == 0 {
		return next, 0, nil
	}
	kept, putBack, lost, err := keepRevoked(next, p.Revoked, now, g.revokedTag)
	if err != nil {
		return next, 0, err
	}
	g.status.PendingLost = lost
	if putBack == 0 {
		return next, 0, nil
	}
	return kept, putBack, nil
}

// floorLocked is the generation the Secret must not be below: the
// highest the cell or another gateway published, or this gateway read or
// wrote.
func (g *Signer) floorLocked() uint64 {
	return max(g.published, g.high)
}

// planLocked applies a pass's read (l, or the error that ended it) and
// says what to write. Signing follows the read at once: an empty or older
// Secret drops the state held, the Secret's own state is taken.
func (g *Signer) planLocked(l Loaded, err error, p Published) (syncPlan, error) {
	// Each pass says afresh whether this gateway's own promote is held.
	// Only upkeepIdentity names a held key, and a pass that never gets
	// there (a failed read, an empty Secret before the cell's word, a
	// newer build's Secret, a later ring key, or a rotation that rekeys
	// the identity keys) would leave the last pass's key named: a key a
	// second ring promote may have replaced, and a hold the alert blames
	// on the issuer bucket when the Secret is what failed.
	g.status.IdentityPromoteHeld = ""
	if err != nil {
		g.status.Phase, g.status.Err = phaseOf(err), err.Error()
		return syncPlan{}, err
	}
	now := g.clock()
	g.published, g.cellKnown = p.Generation, p.Known
	floor := g.floorLocked()
	switch {
	case l.Empty:
		g.drop()
		if !p.Known && p.Generation == 0 {
			g.status.Phase = PhaseWaitingForCell
			g.status.Err = "the signer Secret is empty and the cell has not said which generation it holds"
			return syncPlan{}, nil
		}
		next, err := firstState(floor+1, now, g.random())
		if err == nil {
			next, _, err = g.upkeepIdentity(next, now)
		}
		if err != nil {
			return syncPlan{}, g.failWrite(err)
		}
		reset := Reset("")
		if floor > 0 {
			reset = ResetWiped
		}
		return syncPlan{write: true, next: next, reset: reset}, nil
	case l.State.Generation < floor:
		g.drop()
		// The restored keys may be ones the cell had rotated away from
		// (#2033): none signs again, and none lives past the end the
		// published set gives it.
		restored := l.State.clone()
		restored.TokenKeys = boundRestored(restored.TokenKeys, p, l.State.Generation, now, g.maxTTL)
		next, err := g.rotate(restored, floor+1, now)
		if err != nil {
			return syncPlan{}, g.failWrite(err)
		}
		signsAtOnce(next.TokenKeys, now)
		// The backup's revoked list lacks every revoke made after it, and
		// the approval key that signed those tokens goes forward. The ones
		// this gateway verified go back in, so a node that starts after the
		// restore refuses them too (#2033).
		next, putBack, lost, err := keepRevoked(next, p.Revoked, now, g.revokedTag)
		if err != nil {
			return syncPlan{}, g.failWrite(err)
		}
		// The approval key goes forward, so the tokens made after the
		// backup still work and neither list counts them: creates wait for
		// the operator (State.ResetPending).
		next.ResetPending = next.Generation
		return syncPlan{write: true, next: next, reset: ResetRolledBack, putBack: putBack, lost: lost}, nil
	}
	// The Secret's own state: sign with it now, even before a rotation
	// below is written.
	g.take(l, now)
	cur := g.store.ring.CurrentKeyID()
	if l.RingKeyID == cur && l.State.Version <= StateVersion {
		if _, ok := l.State.CurrentApproval(); ok {
			// Sealed under this gateway's current key: nothing to rotate.
			// The identity keys may need a step, written as the next
			// generation with the same token keys.
			next, changed, err := g.upkeepIdentity(l.State.clone(), now)
			if err != nil {
				return syncPlan{}, g.failWrite(err)
			}
			next, dropped := next.droppedRetired(now)
			// A state with no root (a build before #2004 wrote it) gets
			// one, with the same keys: entries wait for it (ErrNoRoot).
			next, rooted, err := next.withRoot(now, g.random())
			if err != nil {
				return syncPlan{}, g.failWrite(err)
			}
			next, putBack, err := g.pendingRevokedLocked(next, p, now)
			if err != nil {
				return syncPlan{}, g.failWrite(err)
			}
			if !changed && !dropped && !rooted && putBack == 0 {
				return syncPlan{}, nil
			}
			next.Version, next.Generation = StateVersion, l.State.Generation+1
			return syncPlan{write: true, next: next, pending: next.ResetPending != 0, putBack: putBack}, nil
		}
		// A state with no approval key (a build before Phase 4i wrote it)
		// gets one by a rotation, the Secret first, as a ring promote
		// does. The ring key is the same, so no earlier ring key opens the
		// identity keys: they take their usual step, not a rekey.
		next, err := rotate(l.State, l.State.Generation+1, now, g.maxTTL, g.random())
		if err == nil {
			next, _, err = g.upkeepIdentity(next, now)
		}
		if err != nil {
			return syncPlan{}, g.failWrite(err)
		}
		return syncPlan{write: true, next: next}, nil
	}
	if l.State.Version > StateVersion || l.RingKeyID > cur {
		// A newer build's state is that build's to rotate (Store.Save
		// refuses to write over it). A Secret sealed under a later ring
		// key than this gateway's current one is a promote this gateway
		// has not re-read yet (each node takes it at its own ring
		// re-read, minutes apart): rotating it back under the older key
		// would start two gateways rotating against each other at every
		// pass, and each rotation drops the oldest key that signed live
		// tokens. A ring's current key id never goes lower, so the
		// later seal is the one to keep.
		return syncPlan{}, nil
	}
	next, err := g.rotate(l.State, l.State.Generation+1, now)
	if err != nil {
		return syncPlan{}, g.failWrite(err)
	}
	next, putBack, err := g.pendingRevokedLocked(next, p, now)
	if err != nil {
		return syncPlan{}, g.failWrite(err)
	}
	return syncPlan{write: true, next: next, pending: next.ResetPending != 0, putBack: putBack}, nil
}

// boundRestored gives each token key of a rolled-back state (restored at
// generation restoredGen) the end it may keep (#2033). The Secret may hold
// a key the cell had rotated away from, even one that leaked, so no
// restored key gets a lifetime the published set, which every worker
// holds, did not give it:
//
//	in the set with an end      that end
//	in the set with none        now + maxTTL + ClockSkew: the last token
//	                            a gateway could have signed with it; no
//	                            SignLead, since it signs no more
//	not in the set, another     now, so it is dropped: the cell had ended
//	key under its id, or no     it, or nothing says it had not. Its
//	set at or above restoredGen tokens fail, as the lost keys' do
//
// A key's own end, when it has one, is kept if it is earlier.
//
// A set at exactly restoredGen counts (#2419). Every write raises the
// generation (ErrGeneration), so that set was made from the backup's own
// state and gives its keys the ends they had. Before, such a restore (a
// revoke or an approval written after the backup, the Secret restored a
// pass later) ended every restored key at once. A key is matched by its
// public key too, so even a set from another history at the same
// generation (a wipe after every gateway restarted) gives no restored key
// an end: its keys were drawn afresh. The reset around this call runs as
// before, so keepRevoked still puts back the revokes made after the
// backup.
func boundRestored(keys []TokenKey, p Published, restoredGen uint64, now time.Time, maxTTL time.Duration) []TokenKey {
	trusted := p.TokenKeys != nil && p.Generation >= restoredGen
	out := make([]TokenKey, 0, len(keys))
	for _, k := range keys {
		end := now.Unix()
		if pk, ok := p.TokenKeys[k.ID]; trusted && ok && len(k.Seed) == ed25519.SeedSize &&
			pk.Public.Equal(ed25519.NewKeyFromSeed(k.Seed).Public()) {
			end = pk.NotAfter.Unix()
			if pk.NotAfter.IsZero() {
				end = now.Add(maxTTL + sandboxtoken.ClockSkew).Unix()
			}
		}
		if k.NotAfter != 0 {
			end = min(end, k.NotAfter)
		}
		k.NotAfter = end
		out = append(out, k)
	}
	return out
}

// signsAtOnce dates the current token key of keys back by SignLead and
// ClockSkew, so it signs at once (signingKeyOf), even on a gateway whose
// clock is a little behind: after a rollback no restored key signs again
// in the lead. Created is the field every build reads for the lead, so an
// older gateway reading the state signs with the new key too.
func signsAtOnce(keys []TokenKey, now time.Time) {
	for i := range keys {
		if keys[i].NotAfter == 0 {
			keys[i].Created = now.Add(-SignLead - sandboxtoken.ClockSkew).Unix()
		}
	}
}

// rotate is rotate with the identity keys' part of a ring promote or a
// rolled-back Secret (rekeyIdentity).
func (g *Signer) rotate(st State, gen uint64, now time.Time) (State, error) {
	next, err := rotate(st, gen, now, g.maxTTL, g.random())
	if err != nil {
		return State{}, err
	}
	return g.rekeyIdentity(next, now)
}

// write saves next over l and signs with it once it is stored, never
// before (condition 3: the Secret first, then signing and publishing). It
// holds mu across the call: a pass uses syncOnce instead.
func (g *Signer) write(ctx context.Context, l Loaded, next State, reset Reset) (bool, error) {
	w, err := g.store.Save(ctx, l, next)
	return g.wroteLocked(w, err, reset)
}

// wroteLocked applies a write's result: w, as stored, or the error.
func (g *Signer) wroteLocked(w Loaded, err error, reset Reset) (bool, error) {
	if errors.Is(err, ErrConflict) {
		return true, err
	}
	if err != nil {
		return false, g.failWrite(err)
	}
	now := g.clock()
	g.take(w, now)
	if reset != "" {
		g.status.Reset, g.status.ResetAt = reset, now
	}
	return false, nil
}

// failWrite records a write that failed. What the gateway signed with
// before stays as it was: a rotation that fails leaves the read state,
// which is still the Secret's, and a reset never had one.
func (g *Signer) failWrite(err error) error {
	g.status.Phase, g.status.Err = phaseOf(err), err.Error()
	return err
}

// take signs with l from now on.
func (g *Signer) take(l Loaded, now time.Time) {
	g.loaded, g.have, g.readAt = l, true, now
	g.high = max(g.high, l.State.Generation)
	g.status.Phase, g.status.Err, g.status.Generation = PhaseReady, "", l.State.Generation
	if g.status.ResetPending != l.State.ResetPending {
		g.status.PendingPutBack, g.status.PendingLost = 0, 0
	}
	g.status.ResetPending = l.State.ResetPending
}

// drop stops signing with what this gateway held: the Secret no longer
// holds it.
func (g *Signer) drop() {
	g.loaded, g.have = Loaded{}, false
	g.entries = entryCache{}
	g.identityKey.kid, g.identityKey.key = "", nil
}

// SealedWith is the data ring key that sealed the Secret's state at this
// gateway's last good read, and its generation, for a ring retire
// (internal/service key_rotation.go): the retire waits until no node holds
// anything sealed under the old key. sealed is false when that read found
// the Secret empty, with nothing in it. An error while the gateway has no
// good read to go by: the retire must wait rather than strand the state.
func (g *Signer) SealedWith() (ringKeyID uint32, gen uint64, sealed bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.status.Phase == PhaseWaitingForCell:
		return 0, 0, false, nil
	case g.signingLocked():
		return g.loaded.RingKeyID, g.loaded.State.Generation, true, nil
	}
	return 0, 0, false, fmt.Errorf("%w: the signer Secret was not read lately (%s)", ErrNotSigning, g.status.Phase)
}

// phaseOf names a failed read or write.
func phaseOf(err error) Phase {
	switch {
	case errors.Is(err, ErrNoSecret):
		return PhaseNoSecret
	case errors.Is(err, ErrDenied):
		return PhaseDenied
	case errors.Is(err, ErrUnreadable), errors.Is(err, ErrNewerState), errors.Is(err, ErrInvalid), errors.Is(err, ErrGeneration):
		return PhaseUnreadable
	}
	return PhaseUnreachable
}

// SandboxTokenSigner is the current key (sandboxtoken.Signer), while the
// gateway signs.
func (g *Signer) SandboxTokenSigner() (uint32, ed25519.PrivateKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.signingLocked() {
		return 0, nil, ErrNotSigning
	}
	k, ok := signingKey(g.loaded.State, g.clock())
	if !ok {
		return 0, nil, ErrNotSigning
	}
	return k.ID, ed25519.NewKeyFromSeed(k.Seed), nil
}

// Root is the public half of the root of the state this gateway holds,
// the one its entries are signed with (Entries): what the pass publishes
// to the root ConfigMap (RootMap), and what this gateway's own mirror
// checks its entries with. false while it holds no state, or one with no
// root yet.
func (g *Signer) Root() (ed25519.PublicKey, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.have || g.loaded.State.Root == nil {
		return nil, false
	}
	return g.loaded.State.Root.Public(), true
}

// signingKey is the token key that signs at now (signingKeyOf).
func signingKey(st State, now time.Time) (TokenKey, bool) {
	return signingKeyOf(st.TokenKeys, now)
}

// signingKeyOf is the key of keys that signs at now: the current key once
// it is SignLead old, before that the newest key on its way out that has
// not ended, and the current key when there is none. The lead gives every
// node time to read a new key's entry before anything it signed arrives.
func signingKeyOf(keys []TokenKey, now time.Time) (TokenKey, bool) {
	cur, ok := currentKey(keys)
	if !ok || now.Unix() >= cur.Created+int64(SignLead/time.Second) {
		return cur, ok
	}
	prev, found := TokenKey{}, false
	for _, k := range keys {
		if k.NotAfter != 0 && k.NotAfter > now.Unix() && (!found || k.Created > prev.Created) {
			prev, found = k, true
		}
	}
	if !found {
		return cur, true
	}
	return prev, true
}

// ApprovalSigner is the approval key that signs API token records and
// identity-file approvals now (Phase 4i), while the gateway signs, by the
// same lead rule as the token key. ErrNotSigning otherwise, and while the
// state holds no approval key.
func (g *Signer) ApprovalSigner() (uint32, ed25519.PrivateKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.signingLocked() {
		return 0, nil, ErrNotSigning
	}
	k, ok := signingKeyOf(g.loaded.State.ApprovalKeys, g.clock())
	if !ok {
		return 0, nil, ErrNotSigning
	}
	return k.ID, ed25519.NewKeyFromSeed(k.Seed), nil
}

// Sign signs c with the current key.
func (g *Signer) Sign(c sandboxtoken.Claims) (string, sandboxtoken.Claims, error) {
	return sandboxtoken.Sign(g, c)
}

// Entries returns the generation this gateway signs with and one entry per
// key of it that has not ended, token keys first, then approval keys
// (Phase 4i), then one per identity key the JWKS lists, each signed by the
// state's root (RootKey, pkg/signedkey) under its own use. They are
// public. ErrNotSigning while the gateway holds no state; ErrNoRoot while
// it holds one a build before #2004 wrote.
func (g *Signer) Entries() (uint64, [][]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entriesLocked()
}

// Feed is this gateway's whole answer to a reader that holds the revoked
// list's version after: Entries and RevokedSince, both from the one state
// it holds, read under one lock. A pass between two separate calls could
// pair one state's keys with another's list: an approval key a rotation
// ended with a list that, PruneGrace after the rotation, no longer names
// the tokens it made (droppedRetired). ErrNotSigning while the gateway
// holds no state.
func (g *Signer) Feed(after *RevokedMark) (gen uint64, entries [][]byte, l RevokedList, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if gen, entries, err = g.entriesLocked(); err != nil {
		return 0, nil, RevokedList{}, err
	}
	if l, err = g.revokedSinceLocked(after); err != nil {
		return 0, nil, RevokedList{}, err
	}
	return gen, entries, l, nil
}

func (g *Signer) entriesLocked() (uint64, [][]byte, error) {
	if !g.have {
		return 0, nil, ErrNotSigning
	}
	now := g.clock()
	st := g.loaded.State
	type useKey struct {
		use signedkey.Use
		key TokenKey
	}
	var live []useKey
	for _, set := range []struct {
		use  signedkey.Use
		keys []TokenKey
	}{{signedkey.UseSandboxToken, st.TokenKeys}, {signedkey.UseApproval, st.ApprovalKeys}} {
		for _, k := range set.keys {
			if k.NotAfter == 0 || now.Before(time.Unix(k.NotAfter, 0)) {
				live = append(live, useKey{set.use, k})
			}
		}
	}
	var identity []cloudidentity.KeyRecord
	if st.IdentityKeys != nil {
		identity = st.IdentityKeys.Published(now)
	}
	// The ring no longer signs entries, but a customer who revokes their
	// key store still stops the cell's gateways publishing (eng D12), as
	// they did when the ring signed.
	if err := g.ringRevoked(); err != nil {
		return 0, nil, err
	}
	// Within one generation keys only leave, so the count names the set;
	// the root is the state's, so one generation has one root.
	if c := g.entries; c.signed != nil && c.gen == st.Generation && c.live == len(live)+len(identity) {
		return st.Generation, cloneEntries(c.signed), nil
	}
	if st.Root == nil {
		// A state a build before #2004 wrote: the pass gives it a root
		// at its next write (withRoot). Until then there is nothing a
		// worker could check, so nothing is published.
		return 0, nil, ErrNoRoot
	}
	root := st.Root.signer()
	out := make([][]byte, 0, len(live))
	for _, uk := range live {
		k := uk.key
		e := signedkey.Entry{
			Use:        uk.use,
			KeyID:      strconv.FormatUint(uint64(k.ID), 10),
			Generation: st.Generation,
			Public:     ed25519.NewKeyFromSeed(k.Seed).Public(),
		}
		if k.NotAfter != 0 {
			e.NotAfter = time.Unix(k.NotAfter, 0)
		}
		signed, err := signedkey.Sign(root, e)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, signed)
	}
	// The identity keys the JWKS lists: a retired key's entry ends with
	// its JWKS window, when every token it signed has expired. The next
	// key's entry has no start (pkg/signedkey has none): only gateways
	// sign, and they sign with the active key.
	for _, k := range identity {
		pub, err := k.PublicKey()
		if err != nil {
			return 0, nil, err
		}
		e := signedkey.Entry{Use: signedkey.UseCloudIdentity, KeyID: k.ID, Generation: st.Generation, Public: pub}
		if k.RetiredUnixNano != 0 {
			e.NotAfter = time.Unix(0, k.RetiredUnixNano).Add(cloudidentity.RetiredKeyPublishedFor)
		}
		signed, err := signedkey.Sign(root, e)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, signed)
	}
	g.entries = entryCache{gen: st.Generation, live: len(out), signed: out}
	return st.Generation, cloneEntries(out), nil
}

// ringRevoked is secrets.ErrKeyRevoked while the data ring is revoked.
func (g *Signer) ringRevoked() error {
	if g.store.ring.Revoked() {
		return fmt.Errorf("gateway signer: %w", secrets.ErrKeyRevoked)
	}
	return nil
}

func cloneEntries(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i, e := range in {
		out[i] = slices.Clone(e)
	}
	return out
}

// keyIDFor is the id of the key the write of generation gen makes.
func keyIDFor(gen uint64) (uint32, error) {
	if gen == 0 || gen >= uint64(TokenKeyIDBit) {
		return 0, fmt.Errorf("%w: generation %d has no key id", ErrInvalid, gen)
	}
	return TokenKeyIDBit | uint32(gen), nil
}

func newKey(gen uint64, now time.Time, r io.Reader) (TokenKey, error) {
	id, err := keyIDFor(gen)
	if err != nil {
		return TokenKey{}, err
	}
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return TokenKey{}, fmt.Errorf("gateway signer: a new key: %w", err)
	}
	return TokenKey{ID: id, Seed: seed, Created: now.Unix()}, nil
}

// firstState is a state with one new token key, one new approval key and a
// new root, at generation gen. Both keys take the id the write of gen
// makes: they are filed by use (pkg/signedkey), so the two never meet in
// one set. A wiped Secret's first state has a new root too: the old one
// went with the Secret, and the pass publishes the new one (RootMap).
func firstState(gen uint64, now time.Time, r io.Reader) (State, error) {
	k, err := newKey(gen, now, r)
	if err != nil {
		return State{}, err
	}
	a, err := newKey(gen, now, r)
	if err != nil {
		return State{}, err
	}
	root, err := newRoot(now, r)
	if err != nil {
		return State{}, err
	}
	s := State{Version: StateVersion, Generation: gen, TokenKeys: []TokenKey{k}, ApprovalKeys: []ApprovalKey{a}, Root: root}
	return s, s.Validate()
}

// rotate is st at generation gen with a new current token key. The old
// current token key checks tokens until every token it signed has
// expired; keys whose end has passed are dropped, and when more than
// MaxTokenKeys would be left, the keys that end first go.
//
// Everything else in st is the customer's, not the ring's, and goes
// forward as it was: the approval keys (records and approvals they signed
// must keep checking), the identity floor, the revoked-token list and the
// identity keys (Signer.rotate rekeys those after it) and the root. A
// state with no current approval key (a build before Phase 4i wrote it)
// gets one here, under the same id rule as the token key, and one with no
// root (before #2004) gets one.
func rotate(st State, gen uint64, now time.Time, maxTTL time.Duration, r io.Reader) (State, error) {
	k, err := newKey(gen, now, r)
	if err != nil {
		return State{}, err
	}
	// It may still sign for SignLead, and its last token lives maxTTL.
	end := now.Add(SignLead + maxTTL + sandboxtoken.ClockSkew).Unix()
	var keep []TokenKey
	for _, old := range st.TokenKeys {
		switch {
		case old.ID == k.ID:
			return State{}, fmt.Errorf("%w: key id %d is already in the state", ErrInvalid, k.ID)
		case old.NotAfter == 0:
			old.NotAfter = end
			keep = append(keep, old)
		case old.NotAfter > now.Unix():
			keep = append(keep, old)
		}
	}
	slices.SortFunc(keep, func(a, b TokenKey) int { return cmp.Compare(b.NotAfter, a.NotAfter) })
	keep = keep[:min(len(keep), MaxTokenKeys-1)]
	next := st.clone()
	next.Version, next.Generation, next.TokenKeys = StateVersion, gen, append(keep, k)
	next.ApprovalKeys = next.ApprovalKeys[:0]
	for _, a := range st.ApprovalKeys {
		if a.NotAfter == 0 || a.NotAfter > now.Unix() {
			next.ApprovalKeys = append(next.ApprovalKeys, a)
		}
	}
	if _, ok := next.CurrentApproval(); !ok {
		a, err := newKey(gen, now, r)
		if err != nil {
			return State{}, err
		}
		next.ApprovalKeys = append(next.ApprovalKeys, a)
	}
	// The root goes forward as it is: a rotation is of the token keys. A
	// state a build before #2004 wrote gets its first root here.
	next, _, err = next.withRoot(now, r)
	if err != nil {
		return State{}, err
	}
	return next, next.Validate()
}
