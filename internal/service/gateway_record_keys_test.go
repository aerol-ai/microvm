package service

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// approvalEntryFor is k's approval entry at gen, ending at notAfter (zero
// for none), signed by root.
func approvalEntryFor(t *testing.T, root ed25519.PrivateKey, k otherKey, gen uint64, notAfter time.Time) []byte {
	t.Helper()
	raw, err := signedkey.Sign(root, signedkey.Entry{Use: signedkey.UseApproval, KeyID: strconv.FormatUint(uint64(k.kid), 10),
		Generation: gen, Public: k.priv.Public(), NotAfter: notAfter})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// checksUnder reports whether a message priv signs checks under ks.
func checksUnder(t *testing.T, ks signing.KeySet, priv ed25519.PrivateKey) bool {
	t.Helper()
	signed, err := signing.Sign(priv, signing.KindTokenRecord, []byte("a record"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = signing.Verify(ks, signing.KindTokenRecord, signed)
	return err == nil
}

// A sandbox-token key and an approval key may share a key id: each is
// filed under its own use, so neither replaces the other and no conflict
// is counted. The approval key set is the live approval keys alone, and
// its generation moves only when that set does: a key added, or one that
// ended.
func TestGatewayMirrorApprovalKeys(t *testing.T) {
	ring := newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, triedAt: now}
	offer := func(entries ...[]byte) uint64 { m.mu.Lock(); defer m.mu.Unlock(); return m.offerLocked(entries) }

	if _, gen, ok := m.approvalKeys(); ok || gen != 0 {
		t.Fatalf("an empty mirror: %d, %v", gen, ok)
	}
	tok := newOtherKey(signedkey.GatewayKeyIDBit | 1)
	ap := newOtherKey(tok.kid)
	conflicts := refusedCount("conflict")
	if got := offer(entryFor(t, testRoot(ring), tok, 2), approvalEntryFor(t, testRoot(ring), ap, 2, now.Add(time.Hour))); got != 2 {
		t.Fatalf("offer = %d", got)
	}
	if refusedCount("conflict") != conflicts {
		t.Fatal("a token key and an approval key under one id were counted as a conflict")
	}
	if pub, ok := m.key(tok.kid); !ok || !pub.Equal(tok.priv.Public()) {
		t.Fatal("the token key is not the sandbox-token key")
	}
	// The same approval entry again (from the cell and from a gateway) is
	// no conflict: both uses carry Ed25519 keys, compared whole.
	offer(approvalEntryFor(t, testRoot(ring), ap, 2, now.Add(time.Hour)))
	if refusedCount("conflict") != conflicts {
		t.Fatal("the same approval entry offered twice was counted as a conflict")
	}
	// A key id held only as an approval key is no sandbox-token key: a
	// sandbox token under it is refused, whoever signed it.
	onlyAp := newOtherKey(signedkey.GatewayKeyIDBit | 7)
	offer(approvalEntryFor(t, testRoot(ring), onlyAp, 2, time.Time{}))
	if _, ok := m.key(onlyAp.kid); ok {
		t.Fatal("an approval key answered as a sandbox-token key")
	}
	ks, g1, ok := m.approvalKeys()
	if !ok || !checksUnder(t, ks, ap.priv) || checksUnder(t, ks, tok.priv) {
		t.Fatalf("the approval set: ok %v", ok)
	}
	if _, again, _ := m.approvalKeys(); again != g1 {
		t.Fatalf("the generation moved with no change: %d then %d", g1, again)
	}

	ap2 := newOtherKey(signedkey.GatewayKeyIDBit | 2)
	offer(approvalEntryFor(t, testRoot(ring), ap2, 2, time.Time{}))
	ks, g2, _ := m.approvalKeys()
	if g2 == g1 || !checksUnder(t, ks, ap.priv) || !checksUnder(t, ks, ap2.priv) {
		t.Fatalf("a key added: generation %d then %d", g1, g2)
	}
	// Another public key under ap2's id, in the same generation: refused,
	// and the set keeps ap2.
	offer(approvalEntryFor(t, testRoot(ring), newOtherKey(ap2.kid), 2, time.Time{}))
	if refusedCount("conflict") != conflicts+1 {
		t.Fatal("an approval key conflict was not counted")
	}
	if ks, g, _ := m.approvalKeys(); g != g2 || !checksUnder(t, ks, ap2.priv) {
		t.Fatal("a conflicting approval key changed the set")
	}

	now = now.Add(time.Hour)
	ks, g3, ok := m.approvalKeys()
	if g3 == g2 || !ok || checksUnder(t, ks, ap.priv) || !checksUnder(t, ks, ap2.priv) {
		t.Fatalf("a key that ended: generation %d then %d", g2, g3)
	}
	// A newer generation with approval keys only is no state's (a state
	// always holds a current sandbox-token key): not taken, so the token
	// keys stay.
	if got := offer(approvalEntryFor(t, testRoot(ring), ap2, 3, time.Time{})); got != 0 {
		t.Fatalf("a generation with approval keys only = %d, want not taken", got)
	}
	if _, ok := m.key(tok.kid); !ok {
		t.Fatal("a generation with approval keys only dropped the token keys")
	}
	// A generation with no approval key: the set is empty.
	offer(entryFor(t, testRoot(ring), tok, 3))
	if ks, g4, ok := m.approvalKeys(); ok || g4 == g3 || checksUnder(t, ks, ap2.priv) {
		t.Fatalf("no approval key: ok %v, generation %d then %d", ok, g3, g4)
	}
}

// revokedFeed is a signer gateway's feed as a reader sees it: it sends its
// answer unless the reader names the gateway's head.
type revokedFeed struct {
	mu     sync.Mutex
	head   string
	list   map[string]int64
	signed []byte
	err    error
	afters []string
}

func (f *revokedFeed) set(head gatewaysigner.RevokedMark, list map[string]int64, signed []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.head, f.list, f.signed = head.String(), list, signed
}

func (f *revokedFeed) fetch(_ context.Context, ask cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
	after := ask.RevokedMark
	f.mu.Lock()
	defer f.mu.Unlock()
	f.afters = append(f.afters, after)
	if f.err != nil {
		return cluster.GatewayKeysAnswer{}, f.err
	}
	var out cluster.GatewayKeysAnswer
	if after != f.head {
		out.Revoked, out.RevokedSigned = f.list, f.signed
	}
	return out, nil
}

func (f *revokedFeed) lastAfter() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.afters[len(f.afters)-1]
}

// signRevoked is list signed as a by root.
func signRevoked(t *testing.T, root ed25519.PrivateKey, a gatewaysigner.RevokedAnswer, list map[string]int64) []byte {
	t.Helper()
	signed, err := gatewaysigner.SignRevoked(root, a, list)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// fullAt and changes are the two answers a gateway signs.
func fullAt(v, tag uint64) gatewaysigner.RevokedAnswer {
	return gatewaysigner.RevokedAnswer{Full: true, To: gatewaysigner.RevokedMark{Version: v, Tag: tag}}
}

func changes(from, to gatewaysigner.RevokedMark) gatewaysigner.RevokedAnswer {
	return gatewaysigner.RevokedAnswer{From: from, To: to}
}

// testTokenID is a token id made of n.
func testTokenID(n int) string { return fmt.Sprintf("tok_%012d", n) }

// The revoked lists: a node takes a list only when the data ring signed
// it, and changes only from the version it asked with; it keeps every
// token it was ever told of until that token expires (a restored or wiped
// Secret names fewer), and asks each gateway only for what came after the
// version it holds.
func TestGatewayMirrorRevokedUnion(t *testing.T) {
	ring := newTestCipher(t)
	other, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: key32(9), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0)
	feed := &revokedFeed{}
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, gateways: feed.fetch}
	a, b, c, d, e, f := testTokenID(1), testTokenID(2), testTokenID(3), testTokenID(4), testTokenID(5), testTokenID(6)
	exp := func(d time.Duration) int64 { return now.Add(d).Unix() }
	revoked := func(ids ...string) bool {
		for _, id := range ids {
			if !revokedIn(m, id) {
				return false
			}
		}
		return true
	}
	mark := func(v, tag uint64) gatewaysigner.RevokedMark { return gatewaysigner.RevokedMark{Version: v, Tag: tag} }
	h3 := mark(3, 33)

	list := map[string]int64{a: exp(time.Hour), b: exp(2 * time.Hour)}
	feed.set(h3, list, signRevoked(t, testRoot(ring), fullAt(3, 33), list))
	m.refresh()
	if !revoked(a, b) || feed.lastAfter() != "" {
		t.Fatalf("the first list: a %v b %v, revoked_mark %q", revokedIn(m, a), revokedIn(m, b), feed.lastAfter())
	}
	m.refresh()
	if feed.lastAfter() != "3.33" {
		t.Fatalf("revoked_mark %q, want 3.33", feed.lastAfter())
	}

	// Signed by another ring, at a far version: refused, and the reader's
	// version does not move.
	unverified := refusedCount("unverified")
	forged := map[string]int64{c: exp(time.Hour)}
	feed.set(mark(9, 99), forged, signRevoked(t, testRoot(other), fullAt(9, 99), forged))
	m.refresh()
	// The data ring's signature over a longer list, sent with one id
	// left out: refused too.
	full := map[string]int64{c: exp(time.Hour), d: exp(time.Hour)}
	feed.set(mark(9, 99), map[string]int64{c: exp(time.Hour)}, signRevoked(t, testRoot(ring), fullAt(9, 99), full))
	m.refresh()
	// Changes the data ring signed, from a version this node never held:
	// taking them would claim the revokes between 3 and 4 it never got.
	gap := map[string]int64{c: exp(time.Hour)}
	feed.set(mark(5, 55), gap, signRevoked(t, testRoot(ring), changes(mark(4, 44), mark(5, 55)), gap))
	m.refresh()
	if revokedIn(m, c) || refusedCount("unverified") != unverified+3 {
		t.Fatalf("a forged list: c %v, refused %d", revokedIn(m, c), refusedCount("unverified")-unverified)
	}
	m.refresh()
	if feed.lastAfter() != "3.33" {
		t.Fatalf("a refused list moved revoked_mark to %q", feed.lastAfter())
	}
	unverified = refusedCount("unverified")

	// The changes from the version it holds: taken, and it moves on.
	feed.set(mark(5, 55), gap, signRevoked(t, testRoot(ring), changes(h3, mark(5, 55)), gap))
	m.refresh()
	m.refresh()
	if !revoked(a, b, c) || feed.lastAfter() != "5.55" {
		t.Fatalf("changes from 3.33: c %v, revoked_mark %q", revokedIn(m, c), feed.lastAfter())
	}

	// A Secret restored from an older backup, then written again: version
	// 5 again on another line, naming b alone. The full list comes, and a
	// and c stay revoked here.
	restored := map[string]int64{b: exp(2 * time.Hour)}
	feed.set(mark(5, 66), restored, signRevoked(t, testRoot(ring), fullAt(5, 66), restored))
	m.refresh()
	m.refresh()
	if !revoked(a, b, c) || feed.lastAfter() != "5.66" {
		t.Fatalf("a restored Secret: a %v c %v, revoked_mark %q", revokedIn(m, a), revokedIn(m, c), feed.lastAfter())
	}
	// A token already past its expiry is not added.
	stale := map[string]int64{f: exp(-time.Second)}
	feed.set(mark(6, 6), stale, signRevoked(t, testRoot(ring), fullAt(6, 6), stale))
	m.refresh()
	m.mu.Lock()
	_, held := m.revoked[f]
	m.mu.Unlock()
	if revokedIn(m, f) || held {
		t.Fatal("an expired token was added")
	}

	// The signer's own list, on a signer gateway: asked with the version
	// the node holds, and nothing to check at its head.
	own := map[string]int64{e: exp(time.Hour)}
	var asked []string
	m.own = func(after *gatewaysigner.RevokedMark) (uint64, [][]byte, gatewaysigner.RevokedList, error) {
		asked = append(asked, revokedParam(after))
		if after != nil && *after == mark(7, 77) {
			return 0, nil, gatewaysigner.RevokedList{}, nil
		}
		return 0, nil, gatewaysigner.RevokedList{RevokedAnswer: changes(mark(6, 6), mark(7, 77)), Revoked: own,
			Signed: signRevoked(t, testRoot(ring), changes(mark(6, 6), mark(7, 77)), own)}, nil
	}
	m.refresh()
	if !revokedIn(m, e) || !slices.Equal(asked, []string{"6.6"}) {
		t.Fatalf("the signer's own list: e %v, asked %q", revokedIn(m, e), asked)
	}
	m.offerOwn()
	if refusedCount("unverified") != unverified || !slices.Equal(asked, []string{"6.6", "7.77"}) {
		t.Fatalf("at the own head: refused %d, asked %q", refusedCount("unverified")-unverified, asked)
	}
	m.own = func(*gatewaysigner.RevokedMark) (uint64, [][]byte, gatewaysigner.RevokedList, error) {
		return 0, nil, gatewaysigner.RevokedList{}, gatewaysigner.ErrNotSigning
	}
	m.offerOwn()
	m.own = nil
	m.offerOwn() // no signer: nothing is read

	// A token's revocation ends with the token.
	now = now.Add(time.Hour)
	if revokedIn(m, a) || !revokedIn(m, b) {
		t.Fatal("expiry: a should be past, b still revoked")
	}
	// A failed read changes nothing.
	feed.mu.Lock()
	feed.err = errors.New("no gateway")
	feed.mu.Unlock()
	m.refresh()
	if !revokedIn(m, b) {
		t.Fatal("a failed read dropped a revocation")
	}
}

// key32 is 32 bytes of b.
func key32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// The union holds two full Secret lists, the one before a wipe or a
// restore and the one after (2 x MaxListed). Past that the expired go
// first, then the ones that end soonest, counted.
func TestGatewayMirrorRevokedCap(t *testing.T) {
	ring := newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }}
	half := gatewaysigner.MaxListed
	list := func(from, n int, d time.Duration) map[string]int64 {
		out := make(map[string]int64, n)
		for i := from; i < from+n; i++ {
			out[testTokenID(i)] = now.Add(d).Unix()
		}
		return out
	}
	offer := func(gen uint64, l map[string]int64) {
		signed := signRevoked(t, testRoot(ring), fullAt(gen, gen), l)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.offerRevokedLocked(l, signed, nil)
	}
	offer(1, list(0, half, time.Hour))
	m.mu.Lock()
	// An expired revocation stays until the union fills.
	m.revoked[testTokenID(999_999)] = now.Unix() - 1
	m.mu.Unlock()
	overflow := refusedCount("revoked_overflow")
	offer(2, list(half, half, 2*time.Hour))
	m.mu.Lock()
	n := len(m.revoked)
	m.mu.Unlock()
	if n != maxMirrorRevoked || refusedCount("revoked_overflow") != overflow {
		t.Fatalf("one over with an expired one: %d held, %d dropped", n, refusedCount("revoked_overflow")-overflow)
	}
	offer(3, list(2*half, 1, 3*time.Hour))
	m.mu.Lock()
	n = len(m.revoked)
	m.mu.Unlock()
	if n != maxMirrorRevoked || refusedCount("revoked_overflow") != overflow+1 {
		t.Fatalf("one over: %d held, %d dropped", n, refusedCount("revoked_overflow")-overflow)
	}
	// The one dropped ends soonest (the first list's), lowest id first.
	if revokedIn(m, testTokenID(0)) || !revokedIn(m, testTokenID(1)) || !revokedIn(m, testTokenID(2*half)) {
		t.Fatal("the wrong revocation was dropped")
	}
}

// cellIDView is a cell view that knows this node's cell ids, as
// cluster.Agent does from its CA pin.
type cellIDView struct {
	*cellView
	cells []string
}

func (c *cellIDView) CellIDs() []string { return c.cells }

// With remote mode off nothing changes: only a remote cell's gateway or
// worker gets a record check, and its cell ids come from its own cluster.
func TestTokenRecordKeysOnlyOnARemoteDataNode(t *testing.T) {
	single, _, _ := testTokenService(t, time.Hour)
	flat, _, _ := testTokenService(t, time.Hour)
	flat.cfg = config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker}
	flat.AttachCluster(cluster.NewNoop("wkr-1", "http://wkr-1", ""))
	for name, s := range map[string]*Service{"a single node": single, "a flat cluster's worker": flat} {
		if k := s.tokenRecordKeys(); k != nil {
			t.Fatalf("%s checks records: %#v", name, k)
		}
	}
	rc := newRemoteCell(t)
	k := rc.worker.tokenRecordKeys()
	if k == nil || k.Cells() != nil {
		t.Fatalf("a remote worker with no CA pin: %#v", k)
	}
	rc.worker.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}, cells: []string{"cell-a"}})
	if got := rc.worker.tokenRecordKeys().Cells(); len(got) != 1 || got[0] != "cell-a" {
		t.Fatalf("Cells = %v", got)
	}
}

// End to end on a remote cell: a record the gateway's approval key signed
// checks under the keys a worker reads; a revocation in the Secret reaches
// the worker; and a Secret restored without it does not undo it.
func TestGatewayRecordKeysEndToEnd(t *testing.T) {
	rc := newRemoteCell(t)
	rc.worker.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}, cells: []string{"cell-a"}})
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	k := rc.worker.tokenRecordKeys()
	k.RefreshApprovalKeys()
	ks, _, ok := k.ApprovalKeys()
	if !ok {
		t.Fatal("the worker holds no approval key")
	}
	_, priv, err := gw.gatewaySigner().ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := identitywire.NewAPIToken(nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := tok.SecretHash()
	now := sandboxTokenNow().Truncate(time.Second)
	rec := identity.TokenRecord{ID: tok.ID, Name: "ci", Role: controlplane.RoleRunner, CreatedBy: "operator",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), SecretHash: hash[:]}
	signed, err := identity.SignTokenRecord(priv, k.Cells()[0], rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.VerifyTokenRecord(ks, "cell-a", rec, signed); err != nil {
		t.Fatalf("a gateway's record on the worker: %v", err)
	}

	// The customer revokes it at the gateway: the Secret names it first.
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(id string, exp int64) {
		t.Helper()
		if changed, err := gw.gatewaySigner().Revoke(ctx, map[string]int64{id: exp}); err != nil || !changed {
			t.Fatalf("Revoke(%s) = %v, %v", id, changed, err)
		}
		gw.gatewaySigningPass(ctx)
		rc.worker.gatewayMirror().refresh()
	}
	if r, read := k.Revoked(rec.ID); r || !read {
		t.Fatalf("before the revoke: revoked %v, a list read %v", r, read)
	}
	revoke(rec.ID, rec.ExpiresAt.Unix())
	if !revokedBy(k, rec.ID) || !revokedBy(gw.tokenRecordKeys(), rec.ID) {
		t.Fatal("the revocation did not reach the worker and the gateway")
	}
	// The next revoke reaches the worker as that change alone.
	other := testTokenID(7)
	revoke(other, rec.ExpiresAt.Unix())
	rc.st.mu.Lock()
	after, sent := rc.st.gatewayReads[len(rc.st.gatewayReads)-1], rc.st.gatewayRevoked[len(rc.st.gatewayRevoked)-1]
	rc.st.mu.Unlock()
	if !revokedBy(k, other) || after == "" || sent != 1 {
		t.Fatalf("the second revoke: revoked %v, asked after %q, %d tokens sent", revokedBy(k, other), after, sent)
	}
	// The Secret restored from a backup taken before the revokes.
	l, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := backup.State
	next.Generation = l.State.Generation + 1
	if _, err := store.Save(ctx, l, next); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(ctx)
	rc.worker.gatewayMirror().refresh()
	if !revokedBy(k, rec.ID) || !revokedBy(k, other) {
		t.Fatal("a restored Secret undid a revocation on the worker")
	}
}

// tokenPageFeed is the cell's token list as one page: what a mirror walks
// at its first sync, and no change after.
type tokenPageFeed struct{ recs []identity.TokenRecord }

func (f tokenPageFeed) FetchTokenChanges(context.Context, uint64) ([]byte, error) {
	return nil, identity.ErrTokensUnchanged
}

func (f tokenPageFeed) FetchTokenPage(context.Context, string, int) ([]byte, error) {
	return json.Marshal(identity.TokenPage{Tokens: f.recs, Version: uint64(len(f.recs))})
}

// #2004 lab, retry 1, end to end: on a new remote cell the gateways
// publish the root at once, but a worker's mount of the root ConfigMap
// catches up only at the kubelet's next refresh (a minute or two). Until
// then the worker reads no approval key, so it cannot check any token
// record. A good API token gets 503 (retry), on a direct call and on a
// call a gateway forwarded, never the 401 of a bad token, and the refusal
// is still counted for SandboxdTokenRecordsUnchecked. So is a record the
// cell changed: without a key nothing can tell it from a good one. An
// unsigned record is bad without any key: 401. Once the mount holds the
// root, the next read takes the keys: the good token is taken and the
// changed record gets 401.
func TestWorkerTokenRecordsBeforeTheRootAreRetryable(t *testing.T) {
	rc := newRemoteCell(t)
	rc.worker.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), st: rc.st}, cells: []string{"cell-a"}})
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true }) // the kubelet has not refreshed the worker's mount
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	if got := rc.workerRoots.roots(t); len(got) != 1 {
		t.Fatalf("the workers' ConfigMap lists %d roots", len(got))
	}
	_, approval, err := gw.gatewaySigner().ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := sandboxTokenNow().Truncate(time.Second)
	mk := func(name string, sign bool) (string, identity.TokenRecord) {
		t.Helper()
		tok, err := identitywire.NewAPIToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		hash := tok.SecretHash()
		rec := identity.TokenRecord{ID: tok.ID, Name: name, Role: controlplane.RoleRunner, CreatedBy: "operator",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), SecretHash: hash[:]}
		if sign {
			if rec.Signed, err = identity.SignTokenRecord(approval, "cell-a", rec); err != nil {
				t.Fatal(err)
			}
		}
		return tok.Plaintext(), rec
	}
	good, goodRec := mk("ci", true)
	changed, changedRec := mk("raised", true)
	changedRec.Role = controlplane.RoleAdmin // the cell raised it after the gateway signed
	unsigned, unsignedRec := mk("plain", false)
	for i, rec := range []*identity.TokenRecord{&goodRec, &changedRec, &unsignedRec} {
		rec.Version = uint64(i + 1)
	}
	m := identity.NewTokenMirror(tokenPageFeed{recs: []identity.TokenRecord{goodRec, changedRec, unsignedRec}},
		identity.MirrorConfig{Now: sandboxTokenNow, RecordKeys: rc.worker.tokenRecordKeys()})
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	a := identity.NewTokenAuthenticator(m, nil).CatchUpOnForward(func(r *http.Request) bool { return r.Header.Get("X-Test-Forwarded") == "1" })
	call := func(bearer string, forwarded bool) error {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r = r.WithContext(controlplane.ContextWithRoutePermission(r.Context(), controlplane.PermSandboxWrite))
		if forwarded {
			r.Header.Set("X-Test-Forwarded", "1")
		}
		_, matched, err := a.Authenticate(r, bearer)
		if !matched {
			t.Fatal("an avm_ bearer is always matched")
		}
		return err
	}
	refused := expvar.Get("aerolvm_token_record_refused_total").(*expvar.Map)
	unchecked := mapCount(refused, identity.RecordRefusedNoKeys)
	for _, tc := range []struct {
		name      string
		bearer    string
		forwarded bool
		stale     bool
	}{
		{"a good token", good, false, true},
		{"a good token a gateway forwarded", good, true, true},
		{"a record the cell changed", changed, false, true},
		{"an unsigned record", unsigned, false, false},
	} {
		err := call(tc.bearer, tc.forwarded)
		if got := errors.Is(err, controlplane.ErrIdentityStale); got != tc.stale {
			t.Fatalf("before the mount holds the root, %s: err = %v, want 503 %v", tc.name, err, tc.stale)
		}
		if !tc.stale {
			if ce, ok := controlplane.AsCredentialError(err); !ok || ce.Reason != controlplane.RejectUnknownOrRevoked {
				t.Fatalf("%s: err = %v, want 401 unknown_or_revoked", tc.name, err)
			}
		}
	}
	if got := mapCount(refused, identity.RecordRefusedNoKeys) - unchecked; got < 3 {
		t.Fatalf("no_keys counted %d times, want one per refused lookup (the alert reads it)", got)
	}

	rc.workerRoots.sync() // the kubelet's refresh
	rc.worker.gatewayMirror().refresh()
	if err := call(good, false); err != nil {
		t.Fatalf("the good token once the mount holds the root: %v", err)
	}
	if err := call(good, true); err != nil {
		t.Fatalf("the forwarded good token once the mount holds the root: %v", err)
	}
	if ce, ok := controlplane.AsCredentialError(call(changed, false)); !ok || ce.Reason != controlplane.RejectUnknownOrRevoked {
		t.Fatal("the changed record was not refused as bad once the node could check it")
	}
}

// #2033 end to end: an API token revoked after the signer Secret's backup
// stays refused once that backup is restored, on a gateway and a worker
// that both start after the restore. They know only what the Secret
// holds, and the backup's list lacks the revoke: the gateway that ran
// across the restore puts it back at the reset, from the lists it read.
// The token's record still checks under the approval key the restore
// kept, so the revoked list is all that refuses it.
func TestGatewayRestoreKeepsTheRevokes(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	_, priv, err := gw.gatewaySigner().ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := sandboxTokenNow().Truncate(time.Second)
	record := func(n int) (identity.TokenRecord, []byte) {
		t.Helper()
		rec := identity.TokenRecord{ID: testTokenID(n), Name: "ci", Role: controlplane.RoleRunner, CreatedBy: "operator",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), SecretHash: make([]byte, 32)}
		signed, err := identity.SignTokenRecord(priv, "cell-a", rec)
		if err != nil {
			t.Fatal(err)
		}
		return rec, signed
	}
	revoked, revokedSig := record(1)
	kept, keptSig := record(2)

	var backup map[string]any
	rc.secret.set(func(f *signerSecret) { backup = f.data })
	if changed, err := gw.gatewaySigner().Revoke(ctx, map[string]int64{revoked.ID: revoked.ExpiresAt.Unix()}); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err)
	}
	gw.gatewaySigningPass(ctx) // the cell takes the revoke's generation
	rc.secret.set(func(f *signerSecret) { f.data = backup })
	gw.gatewaySigningPass(ctx)
	if st := gw.gatewaySigner().Status(); st.Reset != gatewaysigner.ResetRolledBack || st.RevokedPutBack != 1 {
		t.Fatalf("the restore's pass: %+v", st)
	}
	if _, ok := rc.secretState().Revoked[revoked.ID]; !ok {
		t.Fatal("the reset did not put the revoke back in the Secret")
	}

	// gw-1 goes away; a gateway and a worker start.
	gw2 := rc.gateway("gw-2")
	rc.st.setGateways(gw2)
	gw2.gatewaySigningPass(ctx)
	worker, _, _ := testTokenService(t, time.Hour)
	worker.cfg = dataRingCfg()
	worker.cfg.GatewayRootFile = rc.workerRoots.mount // the worker pins the gateways' root (#2004)
	worker.cipher = rc.ring
	worker.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-2", "http://wkr-2", ""), st: rc.st}, cells: []string{"cell-a"}})
	for name, k := range map[string]identity.RecordKeys{"gateway": gw2.tokenRecordKeys(), "worker": worker.tokenRecordKeys()} {
		k.RefreshApprovalKeys()
		ks, _, ok := k.ApprovalKeys()
		if !ok {
			t.Fatalf("the new %s holds no approval key", name)
		}
		for _, tc := range []struct {
			rec    identity.TokenRecord
			signed []byte
			want   bool
		}{{revoked, revokedSig, true}, {kept, keptSig, false}} {
			if _, err := identity.VerifyTokenRecord(ks, "cell-a", tc.rec, tc.signed); err != nil {
				t.Fatalf("the new %s: %s's record: %v", name, tc.rec.ID, err)
			}
			if r, read := k.Revoked(tc.rec.ID); r != tc.want || !read {
				t.Errorf("the new %s: %s revoked %v (a list read %v), want %v", name, tc.rec.ID, r, read, tc.want)
			}
		}
	}
}

// #2425 end to end: the gateway that writes the reset started after the
// restore, so it never read the revoke made after the backup. A gateway
// that ran across the restore puts it back at its next pass, while the
// reset is pending. A gateway and a worker that start after that refuse
// the token; the other token still works, and creates still wait.
func TestGatewayPendingResetTakesAnOlderGatewaysRevokes(t *testing.T) {
	rc := newRemoteCell(t)
	gw1 := rc.gateway("gw-1")
	rc.st.setGateways(gw1)
	ctx := context.Background()
	gw1.gatewaySigningPass(ctx)
	_, priv, err := gw1.gatewaySigner().ApprovalSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := sandboxTokenNow().Truncate(time.Second)
	record := func(n int) (identity.TokenRecord, []byte) {
		t.Helper()
		rec := identity.TokenRecord{ID: testTokenID(n), Name: "ci", Role: controlplane.RoleRunner, CreatedBy: "operator",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), SecretHash: make([]byte, 32)}
		signed, err := identity.SignTokenRecord(priv, "cell-a", rec)
		if err != nil {
			t.Fatal(err)
		}
		return rec, signed
	}
	revoked, revokedSig := record(1)
	kept, keptSig := record(2)

	var backup map[string]any
	rc.secret.set(func(f *signerSecret) { backup = f.data })
	if changed, err := gw1.gatewaySigner().Revoke(ctx, map[string]int64{revoked.ID: revoked.ExpiresAt.Unix()}); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err)
	}
	gw1.gatewaySigningPass(ctx) // the cell takes the revoke's generation
	rc.secret.set(func(f *signerSecret) { f.data = backup })

	// gw-2 starts after the restore and passes first: its reset has no
	// revoke to put back.
	gw2 := rc.gateway("gw-2")
	rc.st.setGateways(gw2)
	gw2.gatewaySigningPass(ctx)
	if st := gw2.gatewaySigner().Status(); st.Reset != gatewaysigner.ResetRolledBack || st.RevokedPutBack != 0 || st.ResetPending == 0 {
		t.Fatalf("gw-2's reset: %+v", st)
	}
	if _, ok := rc.secretState().Revoked[revoked.ID]; ok {
		t.Fatal("gw-2's reset put back a revoke it never read")
	}
	rc.st.setGateways(gw1, gw2)
	gw1.gatewaySigningPass(ctx)
	if st := gw1.gatewaySigner().Status(); st.Reset != "" || st.PendingPutBack != 1 || st.ResetPending == 0 {
		t.Fatalf("gw-1's pass after the reset: %+v", st)
	}
	if st := rc.secretState(); st.Revoked[revoked.ID] == 0 || st.ResetPending == 0 {
		t.Fatalf("after gw-1's pass the Secret lists %v, reset pending %d", st.Revoked, st.ResetPending)
	}

	// gw-1 and gw-2 go away; a gateway and a worker start.
	gw3 := rc.gateway("gw-3")
	rc.st.setGateways(gw3)
	gw3.gatewaySigningPass(ctx)
	if err := gw3.gatewaySigner().AddMade(ctx, testTokenID(3), now.Add(time.Hour).Unix()); !errors.Is(err, gatewaysigner.ErrResetPending) {
		t.Fatalf("a create on gw-3: %v; want the reset still pending", err)
	}
	worker, _, _ := testTokenService(t, time.Hour)
	worker.cfg = dataRingCfg()
	worker.cfg.GatewayRootFile = rc.workerRoots.mount // the worker pins the gateways' root (#2004)
	worker.cipher = rc.ring
	worker.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("wkr-2", "http://wkr-2", ""), st: rc.st}, cells: []string{"cell-a"}})
	for name, k := range map[string]identity.RecordKeys{"gateway": gw3.tokenRecordKeys(), "worker": worker.tokenRecordKeys()} {
		k.RefreshApprovalKeys()
		ks, _, ok := k.ApprovalKeys()
		if !ok {
			t.Fatalf("the new %s holds no approval key", name)
		}
		for _, tc := range []struct {
			rec    identity.TokenRecord
			signed []byte
			want   bool
		}{{revoked, revokedSig, true}, {kept, keptSig, false}} {
			if _, err := identity.VerifyTokenRecord(ks, "cell-a", tc.rec, tc.signed); err != nil {
				t.Fatalf("the new %s: %s's record: %v", name, tc.rec.ID, err)
			}
			if r, read := k.Revoked(tc.rec.ID); r != tc.want || !read {
				t.Errorf("the new %s: %s revoked %v (a list read %v), want %v", name, tc.rec.ID, r, read, tc.want)
			}
		}
	}
}

// #2425: a pass while a reset is pending logs the revokes it put back,
// once each, and an error when a full list left some out, once per
// count. A new reset starts its counts again.
func TestGatewayPendingResetLogs(t *testing.T) {
	type step struct {
		pending, putBack, lost int
		// info and error are the put-back count and the left-out count
		// the step logs; 0 for no line.
		info, error int
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"one pass puts back", []step{{4, 2, 0, 2, 0}, {4, 2, 0, 0, 0}}},
		{"a later pass puts back more", []step{{4, 2, 0, 2, 0}, {4, 5, 0, 3, 0}}},
		{"the list is full", []step{{4, 0, 3, 0, 3}, {4, 0, 3, 0, 0}, {4, 0, 1, 0, 1}}},
		{"a new reset starts again", []step{{4, 5, 0, 5, 0}, {7, 1, 0, 1, 0}}},
		{"an acknowledged reset logs nothing", []step{{4, 2, 0, 2, 0}, {0, 0, 0, 0, 0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, logs := testTokenService(t, time.Hour)
			for i, sp := range tc.steps {
				logs.Reset()
				s.noteGatewaySigner(gatewaysigner.Status{Phase: gatewaysigner.PhaseReady, Signing: true, Generation: 9,
					ResetPending: uint64(sp.pending), PendingPutBack: sp.putBack, PendingLost: sp.lost})
				out := logs.String()
				info := strings.Contains(out, "level=INFO") && strings.Contains(out, fmt.Sprintf("revoked_put_back=%d ", sp.info))
				if strings.Contains(out, "put back API tokens") != (sp.info > 0) || sp.info > 0 && !info {
					t.Fatalf("step %d: want a put-back line with %d:\n%s", i, sp.info, out)
				}
				gotError := strings.Contains(out, fmt.Sprintf("not_put_back=%d ", sp.error))
				if strings.Contains(out, "level=ERROR") != (sp.error > 0) || sp.error > 0 && !gotError {
					t.Fatalf("step %d: want an error with not_put_back=%d:\n%s", i, sp.error, out)
				}
			}
		})
	}
}

// A reset's warning says how many revokes went back; an error names the
// ones a full list left out, and only then.
func TestGatewayResetLogsTheRevokesPutBack(t *testing.T) {
	for _, tc := range []struct {
		name          string
		putBack, lost int
		wantError     bool
	}{
		{"all went back", 3, 0, false},
		{"the list was full", 3, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, logs := testTokenService(t, time.Hour)
			s.noteGatewaySigner(gatewaysigner.Status{Phase: gatewaysigner.PhaseReady, Signing: true, Generation: 4,
				Reset: gatewaysigner.ResetRolledBack, ResetAt: time.Now(), RevokedPutBack: tc.putBack, RevokedLost: tc.lost})
			out := logs.String()
			if !strings.Contains(out, fmt.Sprintf("revoked_put_back=%d", tc.putBack)) {
				t.Fatalf("the reset's warning has no revoked_put_back=%d:\n%s", tc.putBack, out)
			}
			gotError := strings.Contains(out, "level=ERROR") && strings.Contains(out, fmt.Sprintf("not_put_back=%d", tc.lost))
			if gotError != tc.wantError || strings.Contains(out, "level=ERROR") != tc.wantError {
				t.Fatalf("an error with not_put_back=%d: %v, want %v:\n%s", tc.lost, gotError, tc.wantError, out)
			}
		})
	}
}

// A node has read a revoked list only once one the data ring signed came
// in, even an empty one: before that, and after only a list it could not
// verify, the record gate fails closed (no_revoked_list).
func TestGatewayMirrorListRead(t *testing.T) {
	ring := newTestCipher(t)
	other, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: key32(9), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0)
	feed := &revokedFeed{}
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, gateways: feed.fetch}
	id := testTokenID(1)
	if r, read := m.isRevoked(id); r || read {
		t.Fatalf("before any read: revoked %v, read %v", r, read)
	}
	forged := map[string]int64{id: now.Add(time.Hour).Unix()}
	feed.set(gatewaysigner.RevokedMark{Version: 2, Tag: 2}, forged, signRevoked(t, testRoot(other), fullAt(2, 2), forged))
	m.refresh()
	if r, read := m.isRevoked(id); r || read {
		t.Fatalf("after a list it could not verify: revoked %v, read %v", r, read)
	}
	// #2088 r1 P3-39: good changes, to a node that holds no mark. They say
	// nothing of the tokens revoked before their From, so they are refused,
	// and the node still holds no list.
	unverified := refusedCount("unverified")
	from, to := gatewaysigner.RevokedMark{Version: 1, Tag: 1}, gatewaysigner.RevokedMark{Version: 2, Tag: 2}
	feed.set(to, forged, signRevoked(t, testRoot(ring), changes(from, to), forged))
	m.refresh()
	if r, read := m.isRevoked(id); r || read || refusedCount("unverified") != unverified+1 {
		t.Fatalf("changes with no mark asked: revoked %v, read %v, %d unverified", r, read, refusedCount("unverified")-unverified)
	}
	feed.set(gatewaysigner.RevokedMark{Version: 3, Tag: 3}, map[string]int64{}, signRevoked(t, testRoot(ring), fullAt(3, 3), map[string]int64{}))
	m.refresh()
	if r, read := m.isRevoked(id); r || !read {
		t.Fatalf("after an empty signed list: revoked %v, read %v", r, read)
	}
}

// A worker whose gateway reads all fail holds no revoked list, and the
// record gate fails closed (no_revoked_list). That happened for good when
// the cell generation rule refused every gateway answer to a worker that
// had confirmed the cell's id before its first read (#2197), and it still
// happens while every gateway waits for the cell. The node is not stuck:
// a lookup asks again at most once a gatewayKeysRetryWait, and the first
// list the data ring signed is held with no restart. A lagging gateway's
// older list never takes back a revocation the node holds: the union
// keeps it, and the next read asks from the older version.
func TestGatewayMirrorListAfterRefusedGatewayReads(t *testing.T) {
	ring := newTestCipher(t)
	now := time.Unix(1_900_000_000, 0)
	feed := &revokedFeed{err: fmt.Errorf("%w: answer not taken", cluster.ErrNotLeader)}
	m := &gatewayKeyMirror{roots: rootsOf(ring), now: func() time.Time { return now }, gateways: feed.fetch}
	k := gatewayRecordKeys{m: m}
	a, b := testTokenID(1), testTokenID(2)
	exp := now.Add(time.Hour).Unix()
	reads := func() int {
		feed.mu.Lock()
		defer feed.mu.Unlock()
		return len(feed.afters)
	}
	mark := func(v, tag uint64) gatewaysigner.RevokedMark { return gatewaysigner.RevokedMark{Version: v, Tag: tag} }

	k.RefreshApprovalKeys()
	if r, read := k.Revoked(a); r || read || reads() != 1 {
		t.Fatalf("every gateway read refused: revoked %v, read %v, %d reads", r, read, reads())
	}
	k.RefreshApprovalKeys()
	if reads() != 1 {
		t.Fatalf("asked again at once: %d reads, want no new one before the wait", reads())
	}

	// A gateway answers now. The next lookup within the wait reads nothing;
	// the one after it reads, and the node holds the list.
	list := map[string]int64{a: exp}
	feed.mu.Lock()
	feed.err = nil
	feed.mu.Unlock()
	feed.set(mark(5, 55), list, signRevoked(t, testRoot(ring), fullAt(5, 55), list))
	k.RefreshApprovalKeys()
	if _, read := k.Revoked(a); read || reads() != 1 {
		t.Fatalf("within the wait: read %v, %d reads", read, reads())
	}
	now = now.Add(gatewayKeysRetryWait)
	k.RefreshApprovalKeys()
	if r, read := k.Revoked(a); !r || !read || reads() != 2 {
		t.Fatalf("after the wait: a revoked %v, read %v, %d reads", r, read, reads())
	}
	if r, _ := k.Revoked(b); r {
		t.Fatal("b is not in the list")
	}

	// A lagging gateway: a full list the data ring signed at an older
	// version, from before a was revoked.
	older := map[string]int64{b: exp}
	feed.set(mark(3, 33), older, signRevoked(t, testRoot(ring), fullAt(3, 33), older))
	m.refresh()
	if !revokedIn(m, a) || !revokedIn(m, b) {
		t.Fatalf("a lagging gateway's list: a %v b %v, want both revoked", revokedIn(m, a), revokedIn(m, b))
	}
	m.refresh()
	if feed.lastAfter() != "3.33" {
		t.Fatalf("revoked_mark %q after the older list, want 3.33", feed.lastAfter())
	}
}

// revokedIn is m's answer for id, without whether a list was read.
func revokedIn(m *gatewayKeyMirror, id string) bool {
	r, _ := m.isRevoked(id)
	return r
}

// revokedBy is k's answer for id, without whether a list was read.
func revokedBy(k identity.RecordKeys, id string) bool {
	r, _ := k.Revoked(id)
	return r
}

// The old approval key's drop, on the nodes (part 3b-4b). A node takes the
// rotation's key set in place of the one it held, so the old key's tokens
// get unknown_key there. A node cut off from before the rotation to after
// the drop keeps the old key and its own list: a revoked token of the old
// key never passes on it. Its first read after the cut is one answer with
// the new key and the list since its mark, which has no old-key token in
// it, so it drops the old key and keeps its revocations. A node that
// starts after the drop gets the short list, and the old key's tokens get
// unknown_key there too.
func TestGatewayOldKeyDropOnTheNodes(t *testing.T) {
	rc := newRemoteCell(t)
	gw, _ := tokenGateway(t, rc, "gw-1", "cell-a")
	ctx := context.Background()
	op := nodeOperatorCtx()
	var cutOff bool
	var mu sync.Mutex
	var got []cluster.GatewayKeysAnswer // the cut node's answers
	fetch := func(cut bool) func(context.Context, cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
		return func(_ context.Context, ask cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
			after := ask.RevokedMark
			mu.Lock()
			down := cut && cutOff
			mu.Unlock()
			if down {
				return cluster.GatewayKeysAnswer{}, errLinkDown
			}
			var mark *gatewaysigner.RevokedMark
			if after != "" {
				m, err := gatewaysigner.ParseRevokedMark(after)
				if err != nil {
					return cluster.GatewayKeysAnswer{}, err
				}
				mark = &m
			}
			a, _, err := gw.GatewayKeysFromSigner(mark, nil)
			if cut {
				mu.Lock()
				got = append(got, a)
				mu.Unlock()
			}
			return a, err
		}
	}
	node := func(cut bool) *gatewayKeyMirror {
		return &gatewayKeyMirror{roots: rc.worker.gatewayRoots, now: time.Now, gateways: fetch(cut)}
	}
	type token struct {
		rec    identity.TokenRecord
		signed []byte
	}
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	mint := func(n int) token {
		t.Helper()
		_, priv, err := gw.gatewaySigner().ApprovalSigner()
		if err != nil {
			t.Fatal(err)
		}
		rec := identity.TokenRecord{ID: testTokenID(n), Name: "ci", Role: controlplane.RoleRunner, CreatedBy: "operator",
			CreatedAt: exp.Add(-time.Hour), ExpiresAt: exp, SecretHash: make([]byte, 32)}
		signed, err := identity.SignTokenRecord(priv, "cell-a", rec)
		if err != nil {
			t.Fatal(err)
		}
		return token{rec, signed}
	}
	revoke := func(tok token) {
		t.Helper()
		if changed, err := gw.gatewaySigner().Revoke(ctx, map[string]int64{tok.rec.ID: exp.Unix()}); err != nil || !changed {
			t.Fatalf("Revoke(%s) = %v, %v", tok.rec.ID, changed, err)
		}
		gw.gatewaySigningPass(ctx)
	}
	// verdict is what the node's record gate decides: a revoked record is
	// refused whatever else is wrong with it.
	verdict := func(m *gatewayKeyMirror, tok token) string {
		if r, _ := m.isRevoked(tok.rec.ID); r {
			return identity.RecordRefusedRevoked
		}
		ks, _, ok := m.approvalKeys()
		if !ok {
			return identity.RecordRefusedNoKeys
		}
		if _, err := identity.VerifyTokenRecord(ks, "cell-a", tok.rec, tok.signed); errors.Is(err, signing.ErrUnknownKey) {
			return identity.RecordRefusedUnknownKey
		} else if err != nil {
			return err.Error()
		}
		return ""
	}
	want := func(step string, m *gatewayKeyMirror, verdicts map[*token]string) {
		t.Helper()
		for tok, v := range verdicts {
			if got := verdict(m, *tok); got != v {
				t.Errorf("%s: %s gets %q, want %q", step, tok.rec.ID, got, v)
			}
		}
	}

	// Two tokens of the old key, one revoked; both nodes read it all.
	oldRevoked, oldLive := mint(1), mint(2)
	revoke(oldRevoked)
	live, cut := node(false), node(true)
	live.refresh()
	cut.refresh()
	for name, m := range map[string]*gatewayKeyMirror{"live": live, "cut": cut} {
		want("before the rotation, "+name, m, map[*token]string{&oldRevoked: identity.RecordRefusedRevoked, &oldLive: ""})
	}
	mu.Lock()
	cutOff = true
	mu.Unlock()

	// The rotation, and a token of the new key revoked after it.
	cur, err := gw.GatewayApprovalKey(op)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := gw.RotateGatewayApprovalKey(op, cur.KeyID); err != nil || !out.Rotated {
		t.Fatalf("the rotation: %+v, %v", out, err)
	}
	newRevoked, newLive := mint(3), mint(4)
	revoke(newRevoked)
	live.refresh()
	want("the live node after the rotation", live, map[*token]string{&oldRevoked: identity.RecordRefusedRevoked,
		&oldLive: identity.RecordRefusedUnknownKey, &newRevoked: identity.RecordRefusedRevoked, &newLive: ""})
	want("the cut node, cut off", cut, map[*token]string{&oldRevoked: identity.RecordRefusedRevoked, &oldLive: ""})

	// PruneGrace on (the rotation's time moved back), a pass drops the old
	// key's tokens from the Secret's list.
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := l.State
	next.Generation++
	aged := *next.ApprovalRotated
	aged.At -= int64((gatewaysigner.PruneGrace + time.Second) / time.Second)
	next.ApprovalRotated = &aged
	if _, err := store.Save(ctx, l, next); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(ctx)
	st := rc.secretState()
	if _, listed := st.Revoked[oldRevoked.rec.ID]; listed || st.ApprovalRotated != nil {
		t.Fatalf("no drop: revoked %v, rotation %+v", st.Revoked, st.ApprovalRotated)
	}
	if _, listed := st.Revoked[newRevoked.rec.ID]; !listed {
		t.Fatalf("the drop took a token revoked after the rotation: %v", st.Revoked)
	}
	want("the cut node, still cut off", cut, map[*token]string{&oldRevoked: identity.RecordRefusedRevoked, &oldLive: ""})

	// The cut node reconnects: one answer brings the new key and the list.
	mu.Lock()
	cutOff, got = false, nil
	mu.Unlock()
	cut.refresh()
	mu.Lock()
	answers := got
	mu.Unlock()
	if len(answers) != 1 {
		t.Fatalf("the cut node read %d answers, want 1", len(answers))
	}
	a := answers[0]
	if _, has := a.Revoked[newRevoked.rec.ID]; !has || a.Generation != st.Generation {
		t.Fatalf("the answer at the reconnect: generation %d (want %d), revoked %v", a.Generation, st.Generation, a.Revoked)
	}
	if _, has := a.Revoked[oldRevoked.rec.ID]; has {
		t.Fatalf("the answer at the reconnect still lists the old key's token: %v", a.Revoked)
	}
	want("the cut node after the reconnect", cut, map[*token]string{&oldRevoked: identity.RecordRefusedRevoked,
		&oldLive: identity.RecordRefusedUnknownKey, &newRevoked: identity.RecordRefusedRevoked, &newLive: ""})

	// A node that starts now gets the short list and the new key alone.
	fresh := node(false)
	fresh.refresh()
	want("a node started after the drop", fresh, map[*token]string{&oldRevoked: identity.RecordRefusedUnknownKey,
		&oldLive: identity.RecordRefusedUnknownKey, &newRevoked: identity.RecordRefusedRevoked, &newLive: ""})
}
