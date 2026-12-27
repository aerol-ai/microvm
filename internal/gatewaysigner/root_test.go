package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// #2004: no code outside pkg/secrets signs or checks with the data ring's
// signing key. Every worker holds the data ring, so a key set it signed
// could come from any worker; the gateways' root signs them. Tests may
// still use it, to make the forgery a worker could.
func TestNoKeySetSignedByTheRing(t *testing.T) {
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(repo, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repo, path)
			if d.IsDir() {
				if rel == filepath.Join("pkg", "secrets") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			// The bare names: a method value (c.RingSigningKey passed as a
			// func) signs as much as a call does.
			for _, name := range []string{"RingSigningKey", "RingVerifyKeys"} {
				if bytes.Contains(src, []byte(name)) {
					found = append(found, rel+": "+name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) > 0 {
		t.Fatalf("the data ring signs or checks key sets again: %v", found)
	}
}

// rootOf is the public root of seed b (key(b)).
func rootOf(b byte) ed25519.PublicKey {
	return RootKey{Seed: key(b)}.Public()
}

func rootLine(r ed25519.PublicKey) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(r) + "\n"
}

// #2004: the root list is read whole or not at all. A worker that could
// take part of a list would trust a line nobody checked.
func TestParseRoots(t *testing.T) {
	a, b, c := rootOf(41), rootOf(42), rootOf(43)
	for name, tc := range map[string]struct {
		text string
		want []ed25519.PublicKey
		bad  bool
	}{
		"the chart's empty map": {text: "", want: nil},
		"only blanks":           {text: " \n\t", want: nil},
		"one root":              {text: rootLine(a), want: []ed25519.PublicKey{a}},
		"two roots, in order":   {text: rootLine(b) + rootLine(a), want: []ed25519.PublicKey{b, a}},
		"no last newline":       {text: strings.TrimSuffix(rootLine(a), "\n"), want: []ed25519.PublicKey{a}},
		"windows line ends":     {text: strings.ReplaceAll(rootLine(b)+rootLine(a), "\n", "\r\n"), want: []ed25519.PublicKey{b, a}},
		"three roots":           {text: rootLine(c) + rootLine(b) + rootLine(a), bad: true},
		"a root twice":          {text: rootLine(a) + rootLine(a), bad: true},
		"no prefix":             {text: base64.StdEncoding.EncodeToString(a), bad: true},
		"another algorithm":     {text: "ecdsa:" + base64.StdEncoding.EncodeToString(a), bad: true},
		"not base64":            {text: "ed25519:not base64!", bad: true},
		"loose base64":          {text: "ed25519:" + base64.RawStdEncoding.EncodeToString(a), bad: true},
		"a short key":           {text: "ed25519:" + base64.StdEncoding.EncodeToString(a[:31]), bad: true},
		"a key of small order":  {text: "ed25519:" + base64.StdEncoding.EncodeToString(make([]byte, 32)), bad: true},
		"a blank line between":  {text: rootLine(b) + "\n" + rootLine(a), bad: true},
		"a good and a bad line": {text: rootLine(a) + "ed25519:AAAA\n", bad: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRoots(tc.text)
			if tc.bad {
				if !errors.Is(err, ErrBadRoots) || got != nil {
					t.Fatalf("ParseRoots = %v, %v, want ErrBadRoots", got, err)
				}
				return
			}
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("ParseRoots = %v, %v", got, err)
			}
			for i := range got {
				if !got[i].Equal(tc.want[i]) {
					t.Fatalf("root %d differs", i)
				}
			}
			if len(got) > 0 && FormatRoots(got) != strings.ReplaceAll(strings.TrimSpace(tc.text), "\r", "")+"\n" {
				t.Fatalf("FormatRoots does not give the text back: %q", FormatRoots(got))
			}
		})
	}
}

// A node with no root checks nothing: the set refuses to exist, so no
// caller can fall back to some other key.
func TestRootKeySet(t *testing.T) {
	if _, err := RootKeySet(); err == nil {
		t.Fatal("a key set with no root")
	}
	if _, err := RootKeySet(ed25519.PublicKey(make([]byte, 32))); err == nil {
		t.Fatal("a key set over a small-order root")
	}
	a, b := RootKey{Seed: key(41)}, RootKey{Seed: key(42)}
	ks, err := RootKeySet(a.Public(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	e := signedkey.Entry{Use: signedkey.UseSandboxToken, KeyID: "1073741825", Generation: 1, Public: rootOf(9)}
	for _, root := range []RootKey{a, b} {
		signed, err := signedkey.Sign(root.signer(), e)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, signed); err != nil {
			t.Fatalf("an entry of a listed root: %v", err)
		}
	}
	other, err := signedkey.Sign(RootKey{Seed: key(43)}.signer(), e)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := signedkey.Verify(ks, signedkey.UseSandboxToken, other); !errors.Is(err, signing.ErrUnknownKey) {
		t.Fatalf("an entry of another root: %v", err)
	}
}

// fakeRootMap is the root ConfigMap's two routes, with the API server's
// resourceVersion rule, its immutable rule (an update answers 422), and its
// rule that data and binaryData share no key (422).
type fakeRootMap struct {
	mu        sync.Mutex
	value     any            // the "roots" value; nil: no data
	other     map[string]any // data keys beside it
	binary    map[string]any // binaryData
	immutable bool
	version   int
	code      int // every call answers it
	putCode   int // every PUT answers it
	onPut     func()
	puts      int
}

func (f *fakeRootMap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const path = "/api/v1/namespaces/aerolvm/configmaps/t-gateway-root"
	switch {
	case f.code != 0:
		http.Error(w, `{"kind":"Status"}`, f.code)
		return
	case r.URL.Path != path:
		http.Error(w, "no route", http.StatusNotFound)
		return
	}
	obj := func() map[string]any {
		o := map[string]any{"metadata": map[string]any{"name": "t-gateway-root", "resourceVersion": strings.Repeat("1", f.version+1)}}
		data := maps.Clone(f.other)
		if f.value != nil {
			if data == nil {
				data = map[string]any{}
			}
			data[RootMapKey] = f.value
		}
		if data != nil {
			o["data"] = data
		}
		if f.binary != nil {
			o["binaryData"] = f.binary
		}
		if f.immutable {
			o["immutable"] = true
		}
		return o
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPut:
		if f.putCode != 0 {
			http.Error(w, `{"kind":"Status"}`, f.putCode)
			return
		}
		if f.onPut != nil {
			f.onPut()
		}
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		md, _ := in["metadata"].(map[string]any)
		if md["resourceVersion"] != strings.Repeat("1", f.version+1) {
			http.Error(w, `{"kind":"Status","code":409}`, http.StatusConflict)
			return
		}
		data, _ := in["data"].(map[string]any)
		binary, _ := in["binaryData"].(map[string]any)
		for k := range binary {
			if _, dup := data[k]; dup {
				http.Error(w, `{"kind":"Status","code":422}`, http.StatusUnprocessableEntity)
				return
			}
		}
		if f.immutable {
			http.Error(w, `{"kind":"Status","code":422}`, http.StatusUnprocessableEntity)
			return
		}
		f.value, f.version = data[RootMapKey], f.version+1
		delete(data, RootMapKey)
		f.other, f.binary = nil, binary
		if len(data) > 0 {
			f.other = data
		}
		f.puts++
	default:
		http.Error(w, "no method", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(obj())
}

func (f *fakeRootMap) set(fn func(*fakeRootMap)) { f.mu.Lock(); defer f.mu.Unlock(); fn(f) }

func (f *fakeRootMap) roots(t *testing.T) []ed25519.PublicKey {
	t.Helper()
	f.mu.Lock()
	v, _ := f.value.(string)
	f.mu.Unlock()
	got, err := ParseRoots(v)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func rootMapOn(t *testing.T, f *fakeRootMap) *RootMap {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	m, err := NewRootMap(&kubeapi.KubeClient{Host: srv.URL, Client: srv.Client()}, "aerolvm", "t-gateway-root")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sameRoots(got, want []ed25519.PublicKey) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !got[i].Equal(want[i]) {
			return false
		}
	}
	return true
}

// #2004: a gateway makes the ConfigMap its root, listed alone, and nothing
// else. One that holds exactly that writes nothing: no change, no alert. A
// root someone else added beside it, the root before it, a list no node can
// read, another key and any binaryData are all written over and found
// foreign: the old root's keys went with the Secret, and what the gateways
// did not write is not theirs.
func TestRootMapPublish(t *testing.T) {
	a, b, c := rootOf(41), rootOf(42), rootOf(43)
	for name, tc := range map[string]struct {
		before  any
		other   map[string]any
		binary  map[string]any
		root    ed25519.PublicKey
		wrote   bool
		foreign bool
	}{
		"the chart's empty map":        {before: nil, root: a, wrote: true},
		"an empty value":               {before: "", root: a, wrote: true},
		"the same root":                {before: rootLine(a), root: a},
		"another root added after it":  {before: rootLine(a) + rootLine(b), root: a, wrote: true, foreign: true},
		"another root added before it": {before: rootLine(b) + rootLine(a), root: a, wrote: true, foreign: true},
		"a new root":                   {before: rootLine(a), root: b, wrote: true, foreign: true},
		"a new root over two":          {before: rootLine(b) + rootLine(a), root: c, wrote: true, foreign: true},
		"a list it cannot read":        {before: "garbage", root: a, wrote: true, foreign: true},
		"a list of more than MaxRoots": {before: rootLine(a) + rootLine(b) + rootLine(c), root: a, wrote: true, foreign: true},
		"a value that is not text":     {before: 7.0, root: a, wrote: true, foreign: true},
		"another key beside the root":  {before: rootLine(a), other: map[string]any{"more": "x"}, root: a, wrote: true, foreign: true},
		"another key alone":            {other: map[string]any{"more": "x"}, root: a, wrote: true, foreign: true},
		"binaryData beside the root":   {before: rootLine(a), binary: map[string]any{"more": "eA=="}, root: a, wrote: true, foreign: true},
		// The mount shows binaryData's "roots" as the roots file: a list
		// the data key does not hold.
		"binaryData roots": {binary: map[string]any{RootMapKey: base64.StdEncoding.EncodeToString([]byte(rootLine(b)))}, root: a, wrote: true, foreign: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRootMap{value: tc.before, other: tc.other, binary: tc.binary}
			got, err := rootMapOn(t, f).Publish(context.Background(), tc.root)
			if err != nil || got != (RootPublish{Read: true, Wrote: tc.wrote, Foreign: tc.foreign}) {
				t.Fatalf("Publish = %+v, %v", got, err)
			}
			if tc.wrote != (f.puts == 1) {
				t.Fatalf("%d writes", f.puts)
			}
			if !sameRoots(f.roots(t), []ed25519.PublicKey{tc.root}) || f.other != nil || f.binary != nil {
				t.Fatalf("the ConfigMap holds more than the root: %v, binaryData %v", f.other, f.binary)
			}
		})
	}
	m := rootMapOn(t, &fakeRootMap{})
	if m.String() != "aerolvm/t-gateway-root" {
		t.Fatalf("String = %q", m.String())
	}
}

// #2004 review: what Publish found is reported when its write fails too.
// A ConfigMap made immutable over a foreign list cannot be written back:
// Publish says Foreign, so the service keeps the alert raised while every
// node that mounts it takes what the foreign root signed. One made
// immutable over the right root is foreign too: no later root change could
// be written. A write that fails over the right list, or an empty one,
// reports nothing foreign.
func TestRootMapForeignWhenTheWriteFails(t *testing.T) {
	a, b := rootOf(41), rootOf(42)
	for name, tc := range map[string]struct {
		f       *fakeRootMap
		foreign bool
		want    error
	}{
		"immutable over a foreign list":    {f: &fakeRootMap{value: rootLine(a) + rootLine(b), immutable: true}, foreign: true},
		"immutable over the root":          {f: &fakeRootMap{value: rootLine(a), immutable: true}, foreign: true},
		"immutable and empty":              {f: &fakeRootMap{immutable: true}, foreign: true},
		"a write denied over a new root":   {f: &fakeRootMap{value: rootLine(b), putCode: http.StatusForbidden}, foreign: true, want: ErrRootMapDenied},
		"a lost race over a foreign list":  {f: &fakeRootMap{value: rootLine(a) + rootLine(b), putCode: http.StatusConflict}, foreign: true, want: ErrRootMapConflict},
		"a failed write over an empty map": {f: &fakeRootMap{putCode: http.StatusServiceUnavailable}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := rootMapOn(t, tc.f).Publish(context.Background(), a)
			if err == nil || got != (RootPublish{Read: true, Foreign: tc.foreign}) {
				t.Fatalf("Publish = %+v, %v", got, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Publish = %v, want %v", err, tc.want)
			}
			if tc.f.puts != 0 {
				t.Fatal("a refused write landed")
			}
		})
	}
}

func TestRootMapErrors(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		code, putCode int
		want          error
	}{
		"no ConfigMap":    {code: http.StatusNotFound, want: ErrNoRootMap},
		"a read denied":   {code: http.StatusForbidden, want: ErrRootMapDenied},
		"no credentials":  {code: http.StatusUnauthorized, want: ErrRootMapDenied},
		"a write denied":  {putCode: http.StatusForbidden, want: ErrRootMapDenied},
		"another gateway": {putCode: http.StatusConflict, want: ErrRootMapConflict},
		"a server error":  {code: http.StatusInternalServerError},
		"a failed write":  {putCode: http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRootMap{code: tc.code, putCode: tc.putCode}
			got, err := rootMapOn(t, f).Publish(ctx, rootOf(41))
			// A read that failed reports nothing; a write that failed
			// reports the read, here the chart's empty map.
			if err == nil || got != (RootPublish{Read: tc.code == 0}) {
				t.Fatalf("Publish = %+v, %v", got, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Publish = %v, want %v", err, tc.want)
			}
		})
	}
	// Two gateways read the same ConfigMap: one writes, the other's
	// update is refused, and its next pass finds the root in place.
	f := &fakeRootMap{}
	m := rootMapOn(t, f)
	f.set(func(f *fakeRootMap) {
		f.onPut = func() { f.version++; f.onPut = nil }
	})
	if _, err := m.Publish(ctx, rootOf(41)); !errors.Is(err, ErrRootMapConflict) {
		t.Fatalf("a lost race: %v", err)
	}
	if _, err := m.Publish(ctx, ed25519.PublicKey(make([]byte, 31))); !errors.Is(err, ErrBadRoots) {
		t.Fatalf("a short root: %v", err)
	}
	for _, bad := range []struct {
		api      ConfigMapAPI
		ns, name string
	}{{nil, "aerolvm", "x"}, {&kubeapi.KubeClient{}, "", "x"}, {&kubeapi.KubeClient{}, "aerolvm", ""}} {
		if _, err := NewRootMap(bad.api, bad.ns, bad.name); err == nil {
			t.Fatalf("NewRootMap(%v, %q, %q)", bad.api, bad.ns, bad.name)
		}
	}
}

// #2004: every state this build writes has a root; the root is the
// gateways' own and repeats no other key; an older state has none.
func TestValidateRoot(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*State)
		ok   bool
	}{
		"a good root":              {edit: func(*State) {}, ok: true},
		"version 4 with no root":   {edit: func(s *State) { s.Version, s.Root = 4, nil }, ok: true},
		"version 4 with a root":    {edit: func(s *State) { s.Version = 4 }},
		"no root":                  {edit: func(s *State) { s.Root = nil }},
		"a short seed":             {edit: func(s *State) { s.Root.Seed = s.Root.Seed[:31] }},
		"no seed":                  {edit: func(s *State) { s.Root.Seed = nil }},
		"no time":                  {edit: func(s *State) { s.Root.Created = 0 }},
		"a token key's seed":       {edit: func(s *State) { s.Root.Seed = key(8) }},
		"an approval key's seed":   {edit: func(s *State) { s.Root.Seed = key(10) }},
		"a newer version, a root":  {edit: func(s *State) { s.Version = StateVersion + 1 }, ok: true},
		"a newer version, no root": {edit: func(s *State) { s.Version, s.Root = StateVersion+1, nil }},
	} {
		t.Run(name, func(t *testing.T) {
			s := goodStateV2()
			tc.edit(&s)
			if err := s.Validate(); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("Validate = %v", err)
			}
		})
	}
}

// The root's seed never reaches a log line or a format verb.
func TestRootKeyHidesItsSeed(t *testing.T) {
	r := RootKey{Seed: key(0xab), Created: 1_800_000_000}
	s := goodState()
	s.Root = &r
	seen := r.String() + r.GoString() + r.LogValue().String() + s.LogValue().String()
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		seen += fmt.Sprintf(f, r) + fmt.Sprintf(f, &r) + fmt.Sprintf(f, s)
	}
	// The seed as %v, %x and base64 would show it.
	for _, leak := range []string{"171 171", "abababab", "q6urq6ur"} {
		if strings.Contains(seen, leak) {
			t.Fatalf("the seed shows: %s", seen)
		}
	}
	if !strings.Contains(seen, "1800000000") || !strings.Contains(s.LogValue().String(), "root=true") {
		t.Fatalf("the root's time or presence is missing: %s", seen)
	}
}

// withRoot adds a root only to a state with none, from the reader, and
// fails with it.
func TestWithRoot(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := goodState()
	if got, added, err := s.withRoot(now, bytes.NewReader(nil)); err != nil || added || got.Root != s.Root {
		t.Fatalf("a state with a root: %v, %v", added, err)
	}
	s.Root = nil
	if _, _, err := s.withRoot(now, bytes.NewReader(key(1)[:31])); err == nil {
		t.Fatal("a root from too few bytes")
	}
	got, added, err := s.withRoot(now, bytes.NewReader(key(44)))
	if err != nil || !added || !bytes.Equal(got.Root.Seed, key(44)) || got.Root.Created != now.Unix() || s.Root != nil {
		t.Fatalf("withRoot = %+v, %v, %v", got.Root, added, err)
	}
}

// #2004: the gateway names the root it signs with; the pass gives a state
// with none a root and nothing else; a ring promote keeps the root; a
// wiped Secret's first state has a new one.
func TestSignerRoot(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	if _, ok := g.Root(); ok {
		t.Fatal("a root before any pass")
	}
	mustSync(t, g, 0, true)
	first, ok := g.Root()
	if !ok {
		t.Fatal("no root after the first state")
	}
	if st := stored(t, f, ring); st.Root == nil || !st.Root.Public().Equal(first) {
		t.Fatal("the Secret does not hold the root the gateway names")
	}
	// A ring promote rotates the token keys and reseals; the root stays.
	if err := ring.SetRing([]secrets.RingKey{{ID: 0}, {ID: 1, Key: key(3), Current: true}}); err != nil {
		t.Fatal(err)
	}
	mustSync(t, g, 1, true)
	if r, _ := g.Root(); !r.Equal(first) || stored(t, f, ring).Generation != 2 {
		t.Fatal("a ring promote changed the root")
	}
	// A wiped Secret: the first state again, and a new root.
	f.set(func(f *fakeAPI) { f.data = nil })
	clock.add(FreshFor)
	_, _ = g.Sync(context.Background(), 2, true)
	mustSync(t, g, 2, true)
	if r, ok := g.Root(); !ok || r.Equal(first) {
		t.Fatal("a wiped Secret kept its root")
	}
}

// A state with no root (an older build wrote it, and the pass's write of
// the root failed) signs no entries and no revoked list: there is nothing
// a worker could check them with. The next pass that writes adds it.
func TestSignerNoRootSignsNoKeySet(t *testing.T) {
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	old := goodStateV2()
	old.Version, old.Root = 4, nil
	put(t, f, ring, old)
	g := signerOn(t, f, ring, clock)
	f.set(func(f *fakeAPI) { f.putCode = http.StatusInternalServerError })
	if _, err := g.Sync(context.Background(), old.Generation, true); err == nil {
		t.Fatal("a failed write passed")
	}
	if _, ok := g.Root(); ok {
		t.Fatal("a root the Secret does not hold")
	}
	if _, _, err := g.Entries(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("Entries = %v, want ErrNoRoot", err)
	}
	if l, err := g.RevokedSince(nil); !errors.Is(err, ErrNoRoot) || l.Signed != nil {
		t.Fatalf("RevokedSince = %+v, %v, want ErrNoRoot", l, err)
	}
	f.set(func(f *fakeAPI) { f.putCode = 0 })
	mustSync(t, g, old.Generation, true)
	if _, _, err := g.Entries(); err != nil {
		t.Fatalf("after the root's write: %v", err)
	}
}

// A change (a revoke) to a state with no root gives it one in the same
// write: a revoke never waits for a pass (made.go). An identity rotation
// does the same (identity.go); TestEveryWriteGivesARootOrNone covers both
// paths, and the passes'.
func TestChangeGivesAnOlderStateARoot(t *testing.T) {
	ctx := context.Background()
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	mustSync(t, g, 0, true)
	// A Secret put back from before the root, at a generation the gateway
	// may read: the next write gives it a new root.
	old := stored(t, f, ring)
	old.Version, old.Root, old.Generation = 4, nil, old.Generation+1
	put(t, f, ring, old)
	exp := clock.now().Unix() + 3600
	if changed, err := g.Revoke(ctx, map[string]int64{testID(1): exp}); err != nil || !changed {
		t.Fatalf("Revoke = %v, %v", changed, err)
	}
	if st := stored(t, f, ring); st.Root == nil || st.Version != StateVersion || st.Generation != old.Generation+1 {
		t.Fatalf("the revoke's write: %v", st.LogValue())
	}
}

// Every path that writes a state with no root (an empty Secret, or one an
// older build wrote) makes the root in that same write. With no randomness
// left for the root, it fails on the root itself and writes nothing, so no
// version 5 state without a root ever reaches the Secret. The same path
// with randomness then writes the root. bytes is what each path reads
// before the root (keys, the revoke's tag), so the failure is the root's
// and not an earlier read's, or a floor's refusal.
func TestEveryWriteGivesARootOrNone(t *testing.T) {
	ctx := context.Background()
	// rootless puts back what the Secret holds as a build before #2004
	// wrote it, a generation above, so no floor refuses it.
	rootless := func(t *testing.T, f *fakeAPI, ring *secrets.Cipher) {
		t.Helper()
		st := stored(t, f, ring)
		st.Version, st.Root, st.Generation = 4, nil, st.Generation+1
		put(t, f, ring, st)
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, g *Signer, f *fakeAPI, ring *secrets.Cipher, clock *testClock)
		bytes int
		act   func(g *Signer) error
	}{
		{"the first state of an empty Secret (firstState)",
			func(*testing.T, *Signer, *fakeAPI, *secrets.Cipher, *testClock) {},
			2 * SeedSize, // the token key, the approval key
			func(g *Signer) error { _, err := g.Sync(ctx, 0, true); return err }},
		{"a pass over an older build's state (planLocked)",
			func(t *testing.T, _ *Signer, f *fakeAPI, ring *secrets.Cipher, _ *testClock) {
				old := goodStateV2()
				old.Version, old.Root = 4, nil
				put(t, f, ring, old)
			},
			0,
			func(g *Signer) error { _, err := g.Sync(ctx, goodState().Generation, true); return err }},
		{"a pass that gives a state its first approval key (rotate)",
			func(t *testing.T, _ *Signer, f *fakeAPI, ring *secrets.Cipher, _ *testClock) {
				old := goodState()
				old.Version, old.Root = 1, nil
				put(t, f, ring, old)
			},
			2 * SeedSize, // the token key, the approval key
			func(g *Signer) error { _, err := g.Sync(ctx, goodState().Generation, true); return err }},
		{"a revoke (changeLocked)",
			func(t *testing.T, g *Signer, f *fakeAPI, ring *secrets.Cipher, _ *testClock) {
				mustSync(t, g, 0, true)
				rootless(t, f, ring)
			},
			8, // the revoked list's tag
			func(g *Signer) error {
				_, err := g.Revoke(ctx, map[string]int64{testID(1): g.clock().Unix() + 3600})
				return err
			}},
		{"an identity rotation (rotateIdentityLocked)",
			func(t *testing.T, g *Signer, f *fakeAPI, ring *secrets.Cipher, clock *testClock) {
				identityOn(t, g) // its RSA keys come from the pool, not g.rand
				mustSync(t, g, 0, true)
				rootless(t, f, ring)
				clock.add(testLead)
			},
			0,
			func(g *Signer) error { _, _, err := g.RotateIdentity(ctx, ""); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring, f, clock := dataRing(t), emptySecret(), newClock()
			g := signerOn(t, f, ring, clock)
			tc.setup(t, g, f, ring, clock)
			w := f.writes()
			seq := make([]byte, tc.bytes)
			for i := range seq {
				seq[i] = byte(i + 1)
			}
			g.rand = bytes.NewReader(seq)
			err := tc.act(g)
			if !errors.Is(err, io.EOF) || !strings.Contains(err.Error(), "new root") || f.writes() != w {
				t.Fatalf("no randomness for the root: %v, %d writes; want the root's io.EOF and no write", err, f.writes()-w)
			}
			g.rand = nil
			if err := tc.act(g); err != nil {
				t.Fatalf("with randomness: %v", err)
			}
			if st := stored(t, f, ring); f.writes() == w || st.Root == nil || st.Version != StateVersion {
				t.Fatalf("with randomness the write has no root: %d writes, %v", f.writes()-w, st.LogValue())
			}
		})
	}
}
