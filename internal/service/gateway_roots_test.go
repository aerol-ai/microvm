package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// testRoots is one gateway root per test ring: a test that names one ring
// for its cell signs that cell's entries with one root, and a test that
// signs with another ring signs with another root. A root is never the
// ring's own signing key, so a check that took the ring's keys would fail
// (#2004).
var testRoots sync.Map // *secrets.Cipher -> ed25519.PrivateKey

// testRoot is ring's cell's gateway root.
func testRoot(ring *secrets.Cipher) ed25519.PrivateKey {
	if k, ok := testRoots.Load(ring); ok {
		return k.(ed25519.PrivateKey)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	k, _ := testRoots.LoadOrStore(ring, priv)
	return k.(ed25519.PrivateKey)
}

// rootsOf is the roots a node of ring's cell pins: that cell's root.
func rootsOf(ring *secrets.Cipher) func() []ed25519.PublicKey {
	return func() []ed25519.PublicKey { return []ed25519.PublicKey{testRoot(ring).Public().(ed25519.PublicKey)} }
}

// rootConfigMap is one of the cell's root ConfigMaps behind the Kubernetes
// API's two routes, and its read-only mount on the pods of its namespace:
// each write lands in the mount at once unless lag is set (kubelet's
// sync), which a test then ends with sync.
type rootConfigMap struct {
	mu      sync.Mutex
	ns      string
	value   string
	version int
	down    bool
	lag     bool
	mount   string
	writes  int
	// immutable is the API server's immutable mark: every update answers
	// 422, and the gateways cannot take it off.
	immutable bool
	// denyGet and denyUpdate answer 403 to that verb: someone took the
	// gateways' right away (#2440).
	denyGet, denyUpdate bool
}

func newRootConfigMap(t *testing.T, ns string) *rootConfigMap {
	t.Helper()
	f := &rootConfigMap{ns: ns, mount: t.TempDir() + "/roots"}
	if err := os.WriteFile(f.mount, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// rootConfigMaps is the API server for the cell's root ConfigMaps, by
// namespace: a ConfigMap of another namespace or name does not exist.
type rootConfigMaps []*rootConfigMap

func (fs rootConfigMaps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for _, f := range fs {
		if r.URL.Path == "/api/v1/namespaces/"+f.ns+"/configmaps/c-gateway-root" {
			f.ServeHTTP(w, r)
			return
		}
	}
	http.Error(w, "not found", http.StatusNotFound)
}

func (f *rootConfigMap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := func() map[string]any {
		return map[string]any{
			"metadata":  map[string]any{"name": "c-gateway-root", "namespace": f.ns, "resourceVersion": strconv.Itoa(f.version)},
			"data":      map[string]any{gatewaysigner.RootMapKey: f.value},
			"immutable": f.immutable,
		}
	}
	switch {
	case f.down:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case r.Method == http.MethodGet && f.denyGet, r.Method == http.MethodPut && f.denyUpdate:
		http.Error(w, `{"kind":"Status","code":403,"reason":"Forbidden"}`, http.StatusForbidden)
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(obj())
	case r.Method == http.MethodPut && f.immutable:
		http.Error(w, `{"kind":"Status","code":422}`, http.StatusUnprocessableEntity)
	case r.Method == http.MethodPut:
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		if md, _ := in["metadata"].(map[string]any); md["resourceVersion"] != strconv.Itoa(f.version) {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		data, _ := in["data"].(map[string]any)
		f.value, _ = data[gatewaysigner.RootMapKey].(string)
		f.version++
		f.writes++
		if !f.lag {
			f.syncLocked()
		}
		_ = json.NewEncoder(w).Encode(obj())
	}
}

func (f *rootConfigMap) syncLocked() { _ = os.WriteFile(f.mount, []byte(f.value), 0o600) }

// sync is kubelet catching the mount up.
func (f *rootConfigMap) sync() { f.mu.Lock(); defer f.mu.Unlock(); f.syncLocked() }

func (f *rootConfigMap) set(fn func(*rootConfigMap)) { f.mu.Lock(); defer f.mu.Unlock(); fn(f) }

// #2004: a worker holds the data ring, so it can sign an entry with the
// ring's key, a key of its own in it, and a revoked list that leaves a
// token out. Every node refuses all three: they check entries and lists
// with the gateways' root alone. A token signed with the worker's key
// works nowhere.
func TestWorkerSignedEntryRefused(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	good := rc.mustIssue()

	// The worker's forgery: what the data ring signed before #2004.
	ringKey, err := rc.ring.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	added := newOtherKey(signedkey.GatewayKeyIDBit | 9)
	rec := rc.st.published()
	rc.st.setRecord(cluster.GatewayKeys{Generation: rec.Generation + 1, Entries: append(rec.Entries, entryFor(t, ringKey, added, rec.Generation+1))})
	before := refusedCount("unverified")
	addedToken, _, err := sandboxtoken.Sign(added, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []*Service{rc.worker, gw} {
		svc.gatewayMirror().refresh()
		if _, err := svc.VerifySandboxToken(addedToken); !errors.Is(err, sandboxtoken.ErrInvalidSignature) {
			t.Fatalf("a token of the worker's key: %v", err)
		}
		if _, err := svc.VerifySandboxToken(good.Token); err != nil {
			t.Fatalf("the gateway's token after the forgery: %v", err)
		}
	}
	if refusedCount("unverified") <= before {
		t.Fatal("the forged entry was not counted")
	}
	// A revoked list the ring signed moves no node: it keeps the list
	// version it held, and counts the list.
	m := rc.worker.gatewayMirror()
	m.mu.Lock()
	head := m.revokedHead
	unverified := refusedCount("unverified")
	forged, err := gatewaysigner.SignRevoked(ringKey, gatewaysigner.RevokedAnswer{Full: true, To: gatewaysigner.RevokedMark{Version: head.Version + 9, Tag: 7}}, map[string]int64{})
	if err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.offerRevokedLocked(map[string]int64{}, forged, nil)
	moved := m.revokedHead != head
	m.mu.Unlock()
	if moved || refusedCount("unverified") != unverified+1 {
		t.Fatalf("a revoked list the ring signed moved the node to %+v", m.revokedHead)
	}
}

// A node that pins no root takes nothing and counts nothing: every entry
// would be refused for want of a root, which SandboxdGatewayRootMissing
// pages, not for a bad signature. Its token checks fail closed: it never
// falls back to the data ring. Once its mount holds the root, it takes the
// entries at its next read.
func TestNoRootPinnedTakesNothing(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true }) // the worker's mount is behind
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	for _, f := range []*rootConfigMap{rc.roots, rc.workerRoots} {
		if got := f.roots(t); len(got) != 1 {
			t.Fatalf("the ConfigMap in %s lists %d roots", f.ns, len(got))
		}
	}
	unverified := refusedCount("unverified")
	if _, err := rc.issue(); err == nil {
		t.Fatal("a token checked with no root pinned")
	}
	if gen, _ := rc.worker.gatewayMirror().highest(); gen != 0 {
		t.Fatalf("the worker took generation %d with no root", gen)
	}
	if refusedCount("unverified") != unverified {
		t.Fatal("entries refused for want of a root were counted as unverified")
	}
	if v := mapCount(gatewayRootsGauge, "pinned"); v != 0 {
		t.Fatalf("pinned = %d", v)
	}
	// A worker's forgery, signed with the data ring every worker holds, at
	// a higher generation: with no root pinned nothing falls back to the
	// ring, so the worker takes it no more than the gateways' entries.
	ringKey, err := rc.ring.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	added := newOtherKey(signedkey.GatewayKeyIDBit | 9)
	rec := rc.st.published()
	rc.st.setRecord(cluster.GatewayKeys{Generation: rec.Generation + 1, Entries: [][]byte{entryFor(t, ringKey, added, rec.Generation+1)}})
	addedToken, _, err := sandboxtoken.Sign(added, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	rc.worker.gatewaySigning.mirror = nil // a fresh read: no retry wait
	if _, err := rc.worker.VerifySandboxToken(addedToken); err == nil {
		t.Fatal("a token of the worker's key checked with no root pinned")
	}
	if gen, _ := rc.worker.gatewayMirror().highest(); gen != 0 {
		t.Fatalf("the worker took the ring-signed generation %d with no root", gen)
	}
	rc.st.setRecord(rec)
	// The gateway checks its own entries with its own root meanwhile.
	if gen, _ := gw.gatewayMirror().highest(); gen != 1 {
		t.Fatalf("the gateway's own mirror is at %d", gen)
	}
	rc.workerRoots.sync()
	rc.worker.gatewaySigning.mirror = nil // a fresh read: no retry wait
	if _, err := rc.issue(); err != nil {
		t.Fatalf("after the mount caught up: %v", err)
	}
	if v := mapCount(gatewayRootsGauge, "pinned"); v != 1 {
		t.Fatalf("pinned = %d", v)
	}
}

// The pass publishes the root once to each ConfigMap, the gateways' and
// the workers'; a pass with nothing new writes nothing. A wiped Secret's
// new root replaces the old one, which is dropped, not kept: a worker
// that restarts takes nothing the old root signed. A root someone else
// adds lasts one pass. Each replaced list is counted.
func TestRootPublishedOnThePass(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	both := []*rootConfigMap{rc.roots, rc.workerRoots}
	lists := func(want ed25519.PublicKey) bool {
		for _, f := range both {
			if got := f.roots(t); len(got) != 1 || !got[0].Equal(want) {
				return false
			}
		}
		return true
	}
	first, replaced := mapCount(gatewayRootChanges, "first"), mapCount(gatewayRootChanges, "replaced")
	gw.gatewaySigningPass(ctx)
	root := rc.cellRoot().Public().(ed25519.PublicKey)
	if !lists(root) {
		t.Fatal("the pass did not publish the Secret's root to both ConfigMaps")
	}
	if mapCount(gatewayRootChanges, "first") != first+2 || mapCount(gatewayRootChanges, "replaced") != replaced {
		t.Fatal("the first publishes were not counted as first")
	}
	writes := rc.roots.writes + rc.workerRoots.writes
	gw.gatewaySigningPass(ctx)
	if rc.roots.writes+rc.workerRoots.writes != writes {
		t.Fatal("a pass with the same root wrote a ConfigMap")
	}
	rc.mustIssue()

	// A root someone else adds to the workers' list: gone at the next pass.
	other := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{root, other})
		f.version++
		f.syncLocked()
	})
	gw.gatewaySigningPass(ctx)
	if !lists(root) || mapCount(gatewayRootChanges, "replaced") != replaced+1 {
		t.Fatal("a root someone else added was kept, or not counted")
	}

	// A wiped Secret: a new state, a new root, the old one dropped.
	rc.secret.set(func(f *signerSecret) { f.data = nil })
	gw.gatewaySigningPass(ctx)
	next := rc.cellRoot().Public().(ed25519.PublicKey)
	if next.Equal(root) || !lists(next) {
		t.Fatal("the new root is not the only one listed")
	}
	if mapCount(gatewayRootChanges, "replaced") != replaced+3 {
		t.Fatal("the root change was not counted once per ConfigMap")
	}
	// The worker's own mirror, not a fresh one: its next read drops the
	// set the old root signed and takes the new root's.
	dropped := gatewayKeysDropped.Value()
	rc.worker.gatewayMirror().refresh()
	if gatewayKeysDropped.Value() != dropped+1 {
		t.Fatal("the worker kept the keys the old root signed")
	}
	tok := rc.mustIssue()
	if _, err := rc.worker.VerifySandboxToken(tok.Token); err != nil {
		t.Fatalf("a token of the new root's key: %v", err)
	}
	// A restarted worker holds no root but the new one: the old set, which
	// the old root signed, checks no more.
	if roots := rc.worker.gatewayRoots(); len(roots) != 1 || !roots[0].Equal(next) {
		t.Fatalf("the worker pins %d roots after the change", len(roots))
	}
	// A second gateway on the same Secret pins the one root.
	gw2 := rc.gateway("gw-2")
	gw2.gatewaySigningPass(ctx)
	if roots := gw2.gatewayRoots(); len(roots) != 1 || !roots[0].Equal(next) {
		t.Fatalf("the second gateway pins %d roots", len(roots))
	}
}

// #2004 review (b): a worker pins every root its ConfigMap lists, up to
// MaxRoots. Someone who can write the workers' ConfigMap adds their own
// root F beside the gateways', and the cell serves entries F signed, at a
// generation far above the gateways'. Until the gateways write their root
// back, the worker takes F's keys: that is the window the alert pages on.
// After it, the worker drops every key F signed at its next read, and
// takes the gateways' lower generation again; it does not keep F's set
// until a restart, refusing every later generation of the gateways'.
func TestHeldKeysLeaveWithTheirRoot(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	good := rc.mustIssue()
	root := rc.cellRoot().Public().(ed25519.PublicKey)

	foreign := testRoot(newTestCipher(t))
	added := newOtherKey(signedkey.GatewayKeyIDBit | 77)
	rc.st.setRecord(cluster.GatewayKeys{Generation: 1000, Entries: [][]byte{entryFor(t, foreign, added, 1000)}})
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{root, foreign.Public().(ed25519.PublicKey)})
		f.version++
		f.syncLocked()
	})
	addedToken, _, err := sandboxtoken.Sign(added, tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	m := rc.worker.gatewayMirror()
	m.refresh()
	if gen, _ := m.highest(); gen != 1000 {
		t.Fatalf("with the foreign root listed the worker is at %d, want its 1000", gen)
	}
	if _, err := rc.worker.VerifySandboxToken(addedToken); err != nil {
		t.Fatalf("the window the alert pages on: %v", err)
	}

	// The gateways write their root back; the worker's mount catches up.
	gw.gatewaySigningPass(ctx)
	if got := rc.workerRoots.roots(t); len(got) != 1 || !got[0].Equal(root) {
		t.Fatal("the gateway did not write its root back")
	}
	dropped := gatewayKeysDropped.Value()
	m.refresh()
	if gatewayKeysDropped.Value() != dropped+1 {
		t.Fatal("the keys the foreign root signed were not dropped")
	}
	if _, err := rc.worker.VerifySandboxToken(addedToken); !errors.Is(err, sandboxtoken.ErrInvalidSignature) {
		t.Fatalf("a token of the foreign root's key after its root left: %v", err)
	}
	if gen, _ := m.highest(); gen != 1 {
		t.Fatalf("the worker is at %d, want the gateways' 1 again", gen)
	}
	if _, err := rc.worker.VerifySandboxToken(good.Token); err != nil {
		t.Fatalf("the gateways' token after the drop: %v", err)
	}
	// A read with the roots unchanged drops nothing.
	m.refresh()
	if gatewayKeysDropped.Value() != dropped+1 {
		t.Fatal("a read with the same roots dropped the keys again")
	}
	// No root at all: every held key goes, and nothing is taken.
	rc.workerRoots.set(func(f *rootConfigMap) { f.value = ""; f.syncLocked() })
	m.refresh()
	if gen, _ := m.highest(); gen != 0 || gatewayKeysDropped.Value() != dropped+2 {
		t.Fatalf("with no root the worker is at %d", gen)
	}
}

// #2004 review (a): a ConfigMap someone made immutable over a foreign list
// cannot be written back. The gateway reports it from what it read, not
// from what it wrote: aerolvm_gateway_roots{key="foreign"} stays up while
// the list stands, a read that fails keeps it, and nothing is counted as
// replaced until a write lands.
func TestForeignRootMapReported(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	if v := mapCount(gatewayRootsGauge, "foreign"); v != 0 {
		t.Fatalf("foreign = %d on a clean install", v)
	}
	root := rc.cellRoot().Public().(ed25519.PublicKey)
	other := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{root, other})
		f.version++
		f.immutable = true
		f.syncLocked()
	})
	replaced := mapCount(gatewayRootChanges, "replaced")
	gw.gatewaySigningPass(ctx)
	if v := mapCount(gatewayRootsGauge, "foreign"); v != 1 {
		t.Fatalf("foreign = %d with the list standing", v)
	}
	if mapCount(gatewayRootChanges, "replaced") != replaced {
		t.Fatal("a write that failed was counted as replaced")
	}
	if !strings.Contains(logs.String(), "holds something other than this gateway's root") {
		t.Fatalf("the log does not say the list stands:\n%s", logs.String())
	}
	// A read that fails says nothing new: the gauge stays up.
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = true })
	gw.gatewaySigningPass(ctx)
	if v := mapCount(gatewayRootsGauge, "foreign"); v != 1 {
		t.Fatalf("foreign = %d after a failed read", v)
	}
	// The operator makes the ConfigMap again: the next pass writes the
	// root, counts it, and the gauge comes down.
	rc.workerRoots.set(func(f *rootConfigMap) { f.down, f.immutable = false, false })
	gw.gatewaySigningPass(ctx)
	if v := mapCount(gatewayRootsGauge, "foreign"); v != 0 || mapCount(gatewayRootChanges, "replaced") != replaced+1 {
		t.Fatalf("foreign = %d after the write, replaced %d", v, mapCount(gatewayRootChanges, "replaced")-replaced)
	}
}

// #2440: someone with RBAC admin rights takes the gateways' get on a root
// ConfigMap. The publish then fails on every pass, the read that fails
// keeps the last foreign verdict, and before this only a Warn line said
// so. aerolvm_gateway_roots{key="denied"} counts the ConfigMaps whose last
// publish the API server refused, keeps its verdict through an error that
// says nothing about the right, and drops once a publish gets through.
func TestRootPublishDeniedReported(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ctx := context.Background()
	denied := func(want int64, when string) {
		t.Helper()
		if v := mapCount(gatewayRootsGauge, "denied"); v != want {
			t.Fatalf("denied = %d %s, want %d", v, when, want)
		}
	}
	gw.gatewaySigningPass(ctx)
	denied(0, "on a clean install")
	// The API server down says nothing about the right: no refusal counted.
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = true })
	gw.gatewaySigningPass(ctx)
	denied(0, "with the API server down on a clean install")
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = false })

	rc.workerRoots.set(func(f *rootConfigMap) { f.denyGet = true })
	gw.gatewaySigningPass(ctx)
	denied(1, "with the get taken in the workers' namespace")
	if !strings.Contains(logs.String(), "not allowed to use the root ConfigMap") {
		t.Fatalf("the log does not say the publish was refused:\n%s", logs.String())
	}
	gw.gatewaySigningPass(ctx)
	denied(1, "on the next pass")
	// Nor does it take a refusal back: the verdict stands.
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = true })
	gw.gatewaySigningPass(ctx)
	denied(1, "with the API server down")
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = false })
	rc.roots.set(func(f *rootConfigMap) { f.denyGet = true })
	gw.gatewaySigningPass(ctx)
	denied(2, "with the get taken in both namespaces")
	// The Role put back: the next pass gets through, and the gauge drops.
	for _, f := range []*rootConfigMap{rc.roots, rc.workerRoots} {
		f.set(func(f *rootConfigMap) { f.denyGet = false })
	}
	gw.gatewaySigningPass(ctx)
	denied(0, "with the Role put back")

	// The update taken alone: a ConfigMap that holds the root needs no
	// write, so nothing is refused. A root someone else then writes is
	// refused on the write back, and both gauges show it.
	rc.workerRoots.set(func(f *rootConfigMap) { f.denyUpdate = true })
	gw.gatewaySigningPass(ctx)
	denied(0, "with only the update taken and the root in place")
	root := rc.cellRoot().Public().(ed25519.PublicKey)
	other := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{root, other})
		f.version++
	})
	gw.gatewaySigningPass(ctx)
	denied(1, "with a foreign root it may not write back")
	if v := mapCount(gatewayRootsGauge, "foreign"); v != 1 {
		t.Fatalf("foreign = %d with a foreign root it may not write back", v)
	}
}

// #2459: aerolvm_token_record_gate says what a remote data node's token
// record gate can check now, with no caller: no approval key and no
// revoked list before its mount holds the root, both once a read under
// the root brought them, the keys gone (and back) when the root they came
// under leaves the mount, and the revoked list kept through that, as the
// gate keeps it.
func TestTokenRecordGateGauge(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true }) // the kubelet has not refreshed the worker's mount
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	gate := func(keys, list int64, when string) {
		t.Helper()
		rc.worker.gatewayKeysPass(ctx)
		if k, l := mapCount(tokenRecordGate, "approval_keys"), mapCount(tokenRecordGate, "revoked_list"); k != keys || l != list {
			t.Fatalf("%s: approval_keys %d, revoked_list %d; want %d, %d", when, k, l, keys, list)
		}
	}
	gate(0, 0, "before the worker's mount holds the root")
	rc.workerRoots.sync()
	gate(1, 1, "once the mount holds the root")
	root := rc.cellRoot().Public().(ed25519.PublicKey)
	other := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{other})
		f.syncLocked()
	})
	gate(0, 1, "with the gateways' root gone from the mount")
	rc.workerRoots.set(func(f *rootConfigMap) {
		f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{root})
		f.syncLocked()
	})
	gate(1, 1, "with the root back")
}

// #2004 review: a gateway whose Secret read fails signs on with the state
// it read last for a while, but publishes no root from it: after a wipe
// another gateway wrote a new root, and writing the old one back would
// make the root flap at every pass.
func TestNoRootPublishWithoutASecretRead(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	other := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	for _, f := range []*rootConfigMap{rc.roots, rc.workerRoots} {
		f.set(func(f *rootConfigMap) {
			f.value = gatewaysigner.FormatRoots([]ed25519.PublicKey{other})
			f.version++
			f.syncLocked()
		})
	}
	writes := rc.roots.writes + rc.workerRoots.writes
	rc.secret.set(func(f *signerSecret) { f.down = true })
	gw.gatewaySigningPass(ctx)
	if rc.roots.writes+rc.workerRoots.writes != writes {
		t.Fatal("a gateway that could not read its Secret wrote its old root")
	}
	rc.secret.set(func(f *signerSecret) { f.down = false })
	gw.gatewaySigningPass(ctx)
	root := rc.cellRoot().Public().(ed25519.PublicKey)
	for _, f := range []*rootConfigMap{rc.roots, rc.workerRoots} {
		if got := f.roots(t); len(got) != 1 || !got[0].Equal(root) {
			t.Fatalf("the ConfigMap in %s was not written once the read worked", f.ns)
		}
	}
}

// A publish that fails is logged once per error and window, and the
// gateway keeps checking its own entries with its own root. One ConfigMap
// it cannot reach holds the other back from nothing.
func TestRootPublishFails(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	var logs bytes.Buffer
	gw.logger = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Unix(1_900_000_000, 0)
	gw.serverSigning.now = func() time.Time { return now }
	rc.roots.set(func(f *rootConfigMap) { f.down = true })
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = true })
	ctx := context.Background()
	gw.gatewaySigningPass(ctx)
	gw.gatewaySigningPass(ctx)
	if n := strings.Count(logs.String(), "the root ConfigMap was not updated"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	if gen, _ := gw.gatewayMirror().highest(); gen != 1 {
		t.Fatalf("the gateway's own mirror is at %d", gen)
	}
	now = now.Add(gatewayRootLogEvery)
	gw.gatewaySigningPass(ctx)
	if n := strings.Count(logs.String(), "the root ConfigMap was not updated"); n != 2 {
		t.Fatalf("logged %d times after the window", n)
	}
	// The gateways' ConfigMap comes back first: it gets the root, and the
	// workers' failure alone is a new error, logged at once.
	rc.roots.set(func(f *rootConfigMap) { f.down = false })
	gw.gatewaySigningPass(ctx)
	if n := strings.Count(logs.String(), "the root ConfigMap was not updated"); n != 3 || !strings.Contains(logs.String(), "configmap=aerolvm/c-gateway-root") {
		t.Fatalf("logged %d times, with the gateways' ConfigMap back:\n%s", n, logs.String())
	}
	if len(rc.roots.roots(t)) != 1 || len(rc.workerRoots.roots(t)) != 0 {
		t.Fatal("the ConfigMap that came back was not written, or the one still down was")
	}
	rc.workerRoots.set(func(f *rootConfigMap) { f.down = false })
	gw.gatewaySigningPass(ctx)
	if !strings.Contains(logs.String(), "configmap=aerolvm-workers/c-gateway-root") || len(rc.workerRoots.roots(t)) != 1 {
		t.Fatalf("no publish after the workers' ConfigMap came back:\n%s", logs.String())
	}
	if gw.gatewayRoot.publishErr != "" {
		t.Fatalf("the error stayed: %s", gw.gatewayRoot.publishErr)
	}
	if err := gw.UseGatewayRootMap(nil, "x", "aerolvm"); err == nil {
		t.Fatal("a root map with no API")
	}
	if err := gw.UseGatewayRootMap(rc.rootKube, "x"); err == nil {
		t.Fatal("a root map with no namespace")
	}
}

// The root file: read whole or not at all, logged once per error and
// window; no root yet (a missing or empty file: a fresh install) logs as
// that, at Info, never as a file it cannot read; the gauge is set on a
// remote cell's nodes that mount the file only; the roots are each listed
// once.
func TestGatewayRootFile(t *testing.T) {
	dir := t.TempDir()
	a, b := testRoot(newTestCipher(t)).Public().(ed25519.PublicKey), testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)
	write := func(name, text string) string {
		t.Helper()
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var logs bytes.Buffer
	s := &Service{cfg: dataRingCfg(), logger: slog.New(slog.NewTextHandler(&logs, nil))}
	now := time.Unix(1_900_000_000, 0)
	s.serverSigning.now = func() time.Time { return now }
	const noRoot, unreadable = "no gateway root yet", "the root file is not readable"
	for name, tc := range map[string]struct {
		path string
		want int
		log  string
	}{
		"not set":     {"", 0, ""},
		"missing":     {dir + "/none", 0, noRoot},
		"empty":       {write("empty", ""), 0, noRoot},
		"blank":       {write("blank", "\n \n"), 0, noRoot},
		"one root":    {write("one", gatewaysigner.FormatRoots([]ed25519.PublicKey{a})), 1, ""},
		"two roots":   {write("two", gatewaysigner.FormatRoots([]ed25519.PublicKey{a, b})), 2, ""},
		"a bad line":  {write("bad", gatewaysigner.FormatRoots([]ed25519.PublicKey{a})+"ed25519:AAAA\n"), 0, unreadable},
		"three roots": {write("three", gatewaysigner.FormatRoots([]ed25519.PublicKey{a, b})+gatewaysigner.FormatRoots([]ed25519.PublicKey{testRoot(newTestCipher(t)).Public().(ed25519.PublicKey)})), 0, unreadable},
		"a directory": {dir, 0, unreadable},
	} {
		logs.Reset()
		s.gatewayRoot.fileErr = ""
		gatewayRootsGauge.Set("pinned", new(expvar.Int))
		gatewayRootsGauge.Add("pinned", -1)
		s.cfg.GatewayRootFile = tc.path
		if got := s.gatewayRoots(); len(got) != tc.want {
			t.Errorf("%s: %d roots, want %d", name, len(got), tc.want)
		}
		// Not set: no root file and no signer, as on a machine-install
		// remote cell, sets no gauge.
		wantGauge := int64(tc.want)
		if tc.path == "" {
			wantGauge = -1
		}
		if v := mapCount(gatewayRootsGauge, "pinned"); v != wantGauge {
			t.Errorf("%s: pinned = %d, want %d", name, v, wantGauge)
		}
		_, err := s.gatewayRootKeySet()
		if (err == nil) != (tc.want > 0) || (tc.want == 0 && !errors.Is(err, errNoGatewayRoot)) {
			t.Errorf("%s: key set %v", name, err)
		}
		for _, line := range []string{noRoot, unreadable} {
			if strings.Contains(logs.String(), line) != (line == tc.log) {
				t.Errorf("%s: logged %q", name, logs.String())
			}
		}
		if tc.log == noRoot && !strings.Contains(logs.String(), "level=INFO") {
			t.Errorf("%s: no root yet is not Info: %q", name, logs.String())
		}
	}
	// Each error is logged once a window, and again after the window.
	logged := func() int { return strings.Count(logs.String(), noRoot) }
	s.cfg.GatewayRootFile = dir + "/none"
	s.gatewayRoots()
	mid := logged()
	s.gatewayRoots()
	if logged() != mid {
		t.Fatal("the same error was logged again within the window")
	}
	now = now.Add(gatewayRootLogEvery)
	s.gatewayRoots()
	if logged() != mid+1 {
		t.Fatal("not logged again after the window")
	}
	// A good read clears it: the next error logs at once.
	s.cfg.GatewayRootFile = dir + "/one"
	s.gatewayRoots()
	s.cfg.GatewayRootFile = dir + "/none"
	s.gatewayRoots()
	if logged() != mid+2 {
		t.Fatal("an error after a good read was not logged")
	}
	// Off a remote cell, the gauge is left alone.
	gatewayRootsGauge.Set("pinned", new(expvar.Int))
	flat := &Service{cfg: config.Config{GatewayRootFile: write("flat", gatewaysigner.FormatRoots([]ed25519.PublicKey{a}))}}
	if got := flat.gatewayRoots(); len(got) != 1 || mapCount(gatewayRootsGauge, "pinned") != 0 {
		t.Fatal("a flat node set the gauge")
	}
	if rootKeyID(a) == "unknown" || rootKeyID(ed25519.PublicKey(make([]byte, 32))) != "unknown" {
		t.Fatal("rootKeyID")
	}
}

func (f *rootConfigMap) roots(t *testing.T) []ed25519.PublicKey {
	t.Helper()
	f.mu.Lock()
	v := f.value
	f.mu.Unlock()
	roots, err := gatewaysigner.ParseRoots(v)
	if err != nil {
		t.Fatal(err)
	}
	return roots
}
