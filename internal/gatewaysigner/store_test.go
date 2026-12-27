package gatewaysigner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// fakeAPI is the kube-apiserver for the one signer Secret: GET and a PUT
// that checks the resourceVersion, as the real one does.
type fakeAPI struct {
	mu      sync.Mutex
	data    map[string]any // the Secret's data; nil map with exists false: none
	exists  bool
	version int
	code    int // when set, every call answers it
	putCode int // when set, every PUT answers it
	onPut   func()
	// onCall runs first on every call, outside mu, so it may block (a
	// hung API server) without holding up the test's own f.set.
	onCall func(method string)
}

func (f *fakeAPI) object() map[string]any {
	obj := map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]any{
			"name": "t-gateway-signer", "namespace": "aerolvm", "resourceVersion": strconv.Itoa(f.version),
			"annotations": map[string]any{"helm.sh/resource-policy": "keep"},
		},
	}
	if f.data != nil {
		obj["data"] = f.data
	}
	return obj
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	onCall := f.onCall
	f.mu.Unlock()
	if onCall != nil {
		onCall(r.Method)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.code != 0:
		http.Error(w, "status", f.code)
	case r.URL.Path != "/api/v1/namespaces/aerolvm/secrets/t-gateway-signer" || !f.exists:
		http.Error(w, "not found", http.StatusNotFound)
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.object())
	case r.Method == http.MethodPut && f.putCode != 0:
		http.Error(w, "status", f.putCode)
	case r.Method == http.MethodPut:
		if f.onPut != nil {
			f.onPut()
		}
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
		md, _ := in["metadata"].(map[string]any)
		if md["resourceVersion"] != strconv.Itoa(f.version) {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		f.version++
		f.data, _ = in["data"].(map[string]any)
		_ = json.NewEncoder(w).Encode(f.object())
	}
}

func (f *fakeAPI) set(fn func(*fakeAPI)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// gateway is one gateway's store on the fake API with ring.
func gateway(t *testing.T, f *fakeAPI, ring *secrets.Cipher) *Store {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s, err := NewStore(&kubeapi.KubeClient{Host: srv.URL, Client: srv.Client()}, "aerolvm", "t-gateway-signer", ring)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func stateAt(gen uint64) State {
	s := goodState()
	s.Generation = gen
	return s
}

// Two gateways start at once on the empty Secret the chart made. Both read
// it empty and both write a first state: one wins, the other gets
// ErrConflict, reads again and finds the winner's state. A third gateway,
// started later (every first gateway replaced), reads the same state.
func TestStoreFirstWriteRace(t *testing.T) {
	ctx := context.Background()
	f := &fakeAPI{exists: true, version: 1}
	a, b := gateway(t, f, dataRing(t)), gateway(t, f, dataRing(t))

	la, err := a.Load(ctx)
	if err != nil || !la.Empty {
		t.Fatalf("a: Load = %+v, %v; want empty", la, err)
	}
	lb, err := b.Load(ctx)
	if err != nil || !lb.Empty {
		t.Fatalf("b: Load = %+v, %v; want empty", lb, err)
	}
	winner := stateAt(1)
	if _, err := a.Save(ctx, la, winner); err != nil {
		t.Fatalf("a: Save = %v", err)
	}
	loser := stateAt(1)
	loser.TokenKeys[1].Seed = key(9)
	if _, err := b.Save(ctx, lb, loser); !errors.Is(err, ErrConflict) {
		t.Fatalf("b: Save = %v, want ErrConflict", err)
	}
	again, err := b.Load(ctx)
	if err != nil || again.Empty || again.State.TokenKeys[1].Seed[0] != 8 {
		t.Fatalf("b: Load after the conflict = %+v, %v; want a's state", again, err)
	}

	later := gateway(t, f, dataRing(t))
	got, err := later.Load(ctx)
	if err != nil || got.State.Generation != 1 || got.State.TokenKeys[1].Seed[0] != 8 {
		t.Fatalf("a new gateway: Load = %+v, %v", got, err)
	}
}

// A rotation raises the generation; a write that does not is refused, and
// so is a second write from the same read.
func TestStoreRotation(t *testing.T) {
	ctx := context.Background()
	f := &fakeAPI{exists: true, version: 1}
	g := gateway(t, f, dataRing(t))
	l, err := g.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	l, err = g.Save(ctx, l, stateAt(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Save(ctx, l, stateAt(1)); !errors.Is(err, ErrGeneration) {
		t.Fatalf("same generation: %v, want ErrGeneration", err)
	}
	if _, err := g.Save(ctx, l, stateAt(5)); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if _, err := g.Save(ctx, l, stateAt(6)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second write from one read: %v, want ErrConflict", err)
	}
	now, err := g.Load(ctx)
	if err != nil || now.State.Generation != 5 {
		t.Fatalf("Load = %+v, %v", now.State, err)
	}
	if _, err := g.Save(ctx, Loaded{}, stateAt(9)); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("Save with no read: %v", err)
	}
	bad := stateAt(7)
	bad.TokenKeys = nil
	if _, err := g.Save(ctx, now, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Save of a bad state: %v", err)
	}
}

// What a gateway must never do: read a state it cannot open as "no state"
// and write a new one over the keys every worker trusts.
func TestStoreNeverReadsUnreadableAsEmpty(t *testing.T) {
	ctx := context.Background()
	f := &fakeAPI{exists: true, version: 1}
	owner := gateway(t, f, dataRing(t))
	l, err := owner.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Save(ctx, l, stateAt(1)); err != nil {
		t.Fatal(err)
	}

	stranger := gateway(t, f, ringOf(t, secrets.RingKey{ID: 0, Key: key(2), Current: true}))
	if l, err := stranger.Load(ctx); !errors.Is(err, ErrUnreadable) || l.Empty {
		t.Fatalf("another ring: Load = %+v, %v; want ErrUnreadable", l, err)
	}
	f.set(func(f *fakeAPI) { f.data = map[string]any{SecretDataKey: "%%%"} })
	if l, err := owner.Load(ctx); !errors.Is(err, ErrUnreadable) || l.Empty {
		t.Fatalf("not base64: Load = %+v, %v; want ErrUnreadable", l, err)
	}
	// An empty value is no state: a deliberate reset.
	f.set(func(f *fakeAPI) {
		f.data = map[string]any{SecretDataKey: "", "other": base64.StdEncoding.EncodeToString([]byte("x"))}
	})
	if l, err := owner.Load(ctx); err != nil || !l.Empty {
		t.Fatalf("empty value: Load = %+v, %v; want empty", l, err)
	}
}

// A newer build's state: read, never written over.
func TestStoreNewerState(t *testing.T) {
	ctx := context.Background()
	ring := dataRing(t)
	plain := fmt.Sprintf(`{"version":%d,"generation":3,"root":{"seed":"KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCg=","created":1800000000},"token_keys":[{"id":1073741826,"seed":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=","created":1800000000}],"future":{}}`, StateVersion+1)
	sealed, err := ring.EncryptWithAAD([]byte(plain), stateAAD("aerolvm/t-gateway-signer"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAPI{exists: true, version: 1, data: map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}}
	g := gateway(t, f, ring)
	l, err := g.Load(ctx)
	if err != nil || l.State.Version != StateVersion+1 {
		t.Fatalf("Load = %+v, %v", l, err)
	}
	if _, err := g.Save(ctx, l, stateAt(4)); !errors.Is(err, ErrNewerState) {
		t.Fatalf("Save over a newer state = %v, want ErrNewerState", err)
	}
}

// A state copied in from another Secret (another cell's, sealed by the
// same ring) does not open: Load says ErrUnreadable, never Empty, and the
// gateway does not sign with it.
func TestStoreRefusesACopiedState(t *testing.T) {
	ring := dataRing(t)
	for _, where := range []string{"aerolvm/other-gateway-signer", "other/t-gateway-signer"} {
		sealed, _, err := Seal(ring, where, stateAt(3))
		if err != nil {
			t.Fatal(err)
		}
		f := &fakeAPI{exists: true, version: 1, data: map[string]any{SecretDataKey: base64.StdEncoding.EncodeToString(sealed)}}
		if l, err := gateway(t, f, ring).Load(context.Background()); !errors.Is(err, ErrUnreadable) {
			t.Fatalf("a state sealed for %s: Load = %+v, %v; want ErrUnreadable", where, l, err)
		}
	}
}

// A ring rotation: the read says which ring key sealed the state, and a
// write seals it under the new current key.
func TestStoreReseal(t *testing.T) {
	ctx := context.Background()
	ring := dataRing(t)
	f := &fakeAPI{exists: true, version: 1}
	g := gateway(t, f, ring)
	l, _ := g.Load(ctx)
	if _, err := g.Save(ctx, l, stateAt(1)); err != nil {
		t.Fatal(err)
	}
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 2, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	l, err := g.Load(ctx)
	if err != nil || l.RingKeyID != 0 {
		t.Fatalf("after promote: RingKeyID %d, %v; want 0", l.RingKeyID, err)
	}
	w, err := g.Save(ctx, l, stateAt(2))
	if err != nil || w.RingKeyID != 2 {
		t.Fatalf("reseal: RingKeyID %d, %v; want 2", w.RingKeyID, err)
	}
	if l, err := g.Load(ctx); err != nil || l.RingKeyID != 2 {
		t.Fatalf("Load after reseal: %d, %v", l.RingKeyID, err)
	}

	// A promote while the write is on its way: the answer names the key
	// that sealed what was written (2), not the ring's new current key, so
	// the next write still seals it again under the new one.
	f.set(func(f *fakeAPI) {
		f.onPut = func() {
			if err := ring.SetRing([]secrets.RingKey{{ID: 2}, {ID: 3, Key: key(4), Current: true}}); err != nil {
				t.Error(err)
			}
		}
	})
	l, _ = g.Load(ctx)
	w, err = g.Save(ctx, l, stateAt(3))
	if err != nil || w.RingKeyID != 2 || ring.CurrentKeyID() != 3 {
		t.Fatalf("promote during the write: RingKeyID %d (current %d), %v; want 2", w.RingKeyID, ring.CurrentKeyID(), err)
	}
}

// The API's answers map to what a gateway acts on: no Secret, no right,
// and anything else passed on to try again.
func TestStoreErrors(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		code int
		want error
	}{
		{http.StatusNotFound, ErrNoSecret},
		{http.StatusForbidden, ErrDenied},
		{http.StatusUnauthorized, ErrDenied},
		{http.StatusConflict, ErrConflict},
		{http.StatusServiceUnavailable, nil},
	} {
		f := &fakeAPI{exists: true, version: 1}
		g := gateway(t, f, dataRing(t))
		l, err := g.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f.set(func(f *fakeAPI) { f.code = c.code })
		_, loadErr := g.Load(ctx)
		_, saveErr := g.Save(ctx, l, stateAt(1))
		for what, err := range map[string]error{"Load": loadErr, "Save": saveErr} {
			if err == nil {
				t.Errorf("%d: %s worked", c.code, what)
				continue
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("%d: %s = %v, want %v", c.code, what, err, c.want)
			}
			if c.want == nil && (errors.Is(err, ErrNoSecret) || errors.Is(err, ErrDenied) || errors.Is(err, ErrConflict)) {
				t.Errorf("%d: %s = %v, want it passed on", c.code, what, err)
			}
			if kubeapi.APIErrorCode(err) != c.code {
				t.Errorf("%d: %s lost the status: %v", c.code, what, err)
			}
		}
	}

	// No Secret at all: the chart did not make it.
	g := gateway(t, &fakeAPI{}, dataRing(t))
	if _, err := g.Load(ctx); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("no Secret: %v", err)
	}
	if _, err := NewStore(nil, "aerolvm", "x", dataRing(t)); err == nil {
		t.Fatal("a store with no API")
	}
	if _, err := NewStore(&kubeapi.KubeClient{}, "aerolvm", "", dataRing(t)); err == nil {
		t.Fatal("a store with no name")
	}
	if _, err := NewStore(&kubeapi.KubeClient{}, "aerolvm", "x", nil); err == nil {
		t.Fatal("a store with no ring")
	}
}
