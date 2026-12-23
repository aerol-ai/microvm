package imagelist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/releasesig"
)

const (
	version = "v0.7.15"
	digA    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digB    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	digC    = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	digX    = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// signedList is version's list of the three images the operator records
// plus two it does not, and its signature by priv.
func signedList(t *testing.T, priv ed25519.PrivateKey, version string) (raw, sig []byte) {
	t.Helper()
	l, err := releasesig.NewImages(version, map[string]string{
		"aerolvm": digA, "aerolvm-edge": digB, "aerolvm-runtime": digC,
		"aerolvm-operator": digX, "aerolvm-netprobe": digX,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sig, err = releasesig.Sign(priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, sig
}

// files serves path -> body, counting each GET; a path it does not have is
// a 404.
type files struct {
	mu    sync.Mutex
	body  map[string][]byte
	gets  map[string]int
	codes map[string]int
}

func newFiles() *files {
	return &files{body: map[string][]byte{}, gets: map[string]int{}, codes: map[string]int{}}
}

func (f *files) put(path string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body[path] = b
}

func (f *files) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets[path]
}

func (f *files) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets[r.URL.EscapedPath()]++
	if code := f.codes[r.URL.EscapedPath()]; code != 0 {
		w.WriteHeader(code)
		return
	}
	b, ok := f.body[r.URL.EscapedPath()]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func image(name, digest string) string { return "ghcr.io/aerol-ai/" + name + "@" + digest }

func keysOf(k ...ed25519.PublicKey) func() ([]ed25519.PublicKey, error) {
	return func() ([]ed25519.PublicKey, error) { return k, nil }
}

func TestVerify(t *testing.T) {
	pub, priv := newKey(t)
	other, otherPriv := newKey(t)
	raw, sig := signedList(t, priv, version)
	otherRaw, otherSig := signedList(t, priv, "v0.7.16")
	_, badSig := signedList(t, otherPriv, version)
	listPath := "/" + version + "/" + releasesig.ImagesName
	sigPath := "/" + version + "/" + releasesig.ImagesSigName
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		codes map[string]int
		keys  func() ([]ed25519.PublicKey, error)
		image string
		want  string // "" is no error; else a part of the error
		// noList: the error is ErrNoList, which only a 404 for the list
		// itself is (the operator lets a version that ran before it keep
		// running on it); any other failure must not be.
		noList bool
	}{
		{name: "listed", image: image("aerolvm", digA)},
		{name: "edge", image: image("aerolvm-edge", digB)},
		{name: "runtime", image: image("aerolvm-runtime", digC)},
		{name: "tag beside the digest", image: "ghcr.io/aerol-ai/aerolvm:" + version + "@" + digA},
		{name: "mirror with a port", image: "mirror.example:5000/team/aerolvm@" + digA},
		{name: "no registry", image: "aerolvm@" + digA},
		{name: "second key signed", keys: keysOf(other, pub), image: image("aerolvm", digA)},
		{name: "other digest", image: image("aerolvm", digB),
			want: "aerolvm at v0.7.15 is " + digB + ", but the release's signed image list says " + digA},
		{name: "not on the list", image: image("aerolvm-gpu", digA),
			want: "aerolvm-gpu is not on v0.7.15's signed image list (it names aerolvm, aerolvm-edge, aerolvm-netprobe, aerolvm-operator, aerolvm-runtime)"},
		{name: "no digest", image: "ghcr.io/aerol-ai/aerolvm:" + version, want: "names no sha256 digest"},
		{name: "not sha256", image: "ghcr.io/aerol-ai/aerolvm@sha512:abc", want: "names no sha256 digest"},
		{name: "no name", image: "ghcr.io/aerol-ai/@" + digA, want: "names no image"},
		{name: "no list", files: map[string][]byte{sigPath: sig}, image: image("aerolvm", digA),
			want: "GET %s" + listPath + ": 404 Not Found (a release made before", noList: true},
		{name: "no signature", files: map[string][]byte{listPath: raw}, image: image("aerolvm", digA),
			want: "GET %s" + sigPath + ": 404 Not Found"},
		{name: "server error", codes: map[string]int{listPath: http.StatusBadGateway}, image: image("aerolvm", digA),
			want: "502 Bad Gateway"},
		{name: "other key", files: map[string][]byte{listPath: raw, sigPath: badSig}, image: image("aerolvm", digA),
			want: "v0.7.15's image list from %s/v0.7.15/: release-images.json: no release key signed it"},
		{name: "another release's list", files: map[string][]byte{listPath: otherRaw, sigPath: otherSig}, image: image("aerolvm", digA),
			want: "is v0.7.16's, not v0.7.15's"},
		{name: "list over the bound", files: map[string][]byte{listPath: bytes.Repeat([]byte(" "), releasesig.MaxImagesSize+1), sigPath: sig},
			image: image("aerolvm", digA), want: "over 65536 bytes"},
		{name: "signature over the bound", files: map[string][]byte{listPath: raw, sigPath: bytes.Repeat([]byte("A"), releasesig.MaxSigSize+1)},
			image: image("aerolvm", digA), want: "over 1024 bytes"},
		{name: "no key", keys: keysOf(), image: image("aerolvm", digA), want: "has no release key"},
		{name: "keys fail", keys: func() ([]ed25519.PublicKey, error) { return nil, errors.New("bad pem") },
			image: image("aerolvm", digA), want: "release keys: bad pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFiles()
			if tc.files == nil {
				tc.files = map[string][]byte{listPath: raw, sigPath: sig}
			}
			for p, b := range tc.files {
				f.put(p, b)
			}
			for p, c := range tc.codes {
				f.codes[p] = c
			}
			srv := httptest.NewServer(f)
			defer srv.Close()
			if tc.keys == nil {
				tc.keys = keysOf(pub)
			}
			v := &Verifier{BaseURL: srv.URL, Client: srv.Client(), Keys: tc.keys}
			err := v.Verify(context.Background(), tc.image, version, nil)
			want := strings.ReplaceAll(tc.want, "%s", srv.URL)
			if want == "" {
				if err != nil {
					t.Fatalf("Verify = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Verify = %v, want %q", err, want)
			}
			if got := errors.Is(err, ErrNoList); got != tc.noList {
				t.Fatalf("errors.Is(%v, ErrNoList) = %v, want %v", err, got, tc.noList)
			}
		})
	}
}

// The three images of one version cost one fetch of each file, and a
// failure is never kept: the list published later is read on the next try.
func TestVerifyCachesListsNotFailures(t *testing.T) {
	pub, priv := newKey(t)
	raw, sig := signedList(t, priv, version)
	listPath := "/" + version + "/" + releasesig.ImagesName
	sigPath := "/" + version + "/" + releasesig.ImagesSigName
	f := newFiles()
	srv := httptest.NewServer(f)
	defer srv.Close()
	// A trailing slash on the base is the same base.
	v := &Verifier{BaseURL: srv.URL + "/", Client: srv.Client(), Keys: keysOf(pub)}
	ctx := context.Background()
	if err := v.Verify(ctx, image("aerolvm", digA), version, nil); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("before the list is published: %v", err)
	}
	f.put(listPath, raw)
	f.put(sigPath, sig)
	for _, img := range []string{image("aerolvm", digA), image("aerolvm-edge", digB), image("aerolvm-runtime", digC)} {
		if err := v.Verify(ctx, img, version, nil); err != nil {
			t.Fatalf("%s: %v", img, err)
		}
	}
	if got := f.count(listPath); got != 2 {
		t.Fatalf("list fetched %d times, want 2 (one failure, then one for all three images)", got)
	}
	if got := f.count(sigPath); got != 1 {
		t.Fatalf("signature fetched %d times, want 1", got)
	}
	// A digest the list does not name fails from the cache, with no fetch.
	if err := v.Verify(ctx, image("aerolvm", digB), version, nil); err == nil {
		t.Fatal("a digest off the list passed")
	}
	if got := f.count(listPath); got != 2 {
		t.Fatalf("a cached version fetched again: %d", got)
	}
}

// Many reconcile passes at once: one list per version, no race (go test
// -race), and every caller sees the verified answer.
func TestVerifyConcurrent(t *testing.T) {
	pub, priv := newKey(t)
	f := newFiles()
	for _, ver := range []string{"v0.7.15", "v0.7.16"} {
		raw, sig := signedList(t, priv, ver)
		f.put("/"+ver+"/"+releasesig.ImagesName, raw)
		f.put("/"+ver+"/"+releasesig.ImagesSigName, sig)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	v := &Verifier{BaseURL: srv.URL, Client: srv.Client(), Keys: keysOf(pub)}
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ver := []string{"v0.7.15", "v0.7.16"}[i%2]
			if err := v.Verify(context.Background(), image("aerolvm-edge", digB), ver, nil); err != nil {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("%d concurrent checks failed", failed.Load())
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.lists) != 2 {
		t.Fatalf("cached %d lists, want 2", len(v.lists))
	}
}

// roundTrip answers every request with code and body and records its URL.
type roundTrip struct {
	urls []string
	code int
	body string
	err  error
}

func (r *roundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	r.urls = append(r.urls, req.URL.String())
	if r.err != nil {
		return nil, r.err
	}
	return &http.Response{StatusCode: r.code, Status: http.StatusText(r.code), Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

// The zero Verifier reads GitHub's release downloads, checked with the
// keys built into the binary, and escapes the version into one path part.
func TestVerifyDefaults(t *testing.T) {
	rt := &roundTrip{code: http.StatusNotFound}
	v := &Verifier{Client: &http.Client{Transport: rt}}
	err := v.Verify(context.Background(), image("aerolvm", digA), "v0.7.15/../../x", nil)
	if err == nil || len(rt.urls) != 1 {
		t.Fatalf("Verify = %v, requests %v", err, rt.urls)
	}
	if want := DefaultBaseURL + "/v0.7.15%2F..%2F..%2Fx/" + releasesig.ImagesName; rt.urls[0] != want {
		t.Fatalf("fetched %s, want %s", rt.urls[0], want)
	}
	// The built-in keys: a list a test key signed is refused.
	_, priv := newKey(t)
	raw, sig := signedList(t, priv, version)
	f := newFiles()
	f.put("/"+version+"/"+releasesig.ImagesName, raw)
	f.put("/"+version+"/"+releasesig.ImagesSigName, sig)
	srv := httptest.NewServer(f)
	defer srv.Close()
	// No Client: the shared default one (loopback is never proxied).
	v = &Verifier{BaseURL: srv.URL}
	if err := v.Verify(context.Background(), image("aerolvm", digA), version, nil); !errors.Is(err, releasesig.ErrBadSignature) {
		t.Fatalf("a list no release key signed: %v", err)
	}
}

func TestVerifyTransportErrors(t *testing.T) {
	ctx := context.Background()
	img := image("aerolvm", digA)
	// A base URL no request can be made of.
	v := &Verifier{BaseURL: "http://bad host", Keys: keysOf()}
	if err := v.Verify(ctx, img, version, nil); err == nil || !strings.Contains(err.Error(), "image list:") {
		t.Fatalf("bad base URL: %v", err)
	}
	// The network fails.
	v = &Verifier{Client: &http.Client{Transport: &roundTrip{err: errors.New("dial refused")}}, Keys: keysOf()}
	if err := v.Verify(ctx, img, version, nil); err == nil || !strings.Contains(err.Error(), "dial refused") {
		t.Fatalf("network error: %v", err)
	}
	// The body is cut short: a server that promised more than it sent.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	}))
	defer srv.Close()
	v = &Verifier{BaseURL: srv.URL, Client: srv.Client(), Keys: keysOf()}
	if err := v.Verify(ctx, img, version, nil); err == nil || !strings.Contains(err.Error(), "unexpected EOF") {
		t.Fatalf("short body: %v", err)
	}
	// A cancelled context stops the fetch.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	v = &Verifier{BaseURL: srv.URL, Client: srv.Client(), Keys: keysOf()}
	if err := v.Verify(cctx, img, version, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}
