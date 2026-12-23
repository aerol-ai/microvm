// Package imagelist checks a release image's digest against the release's
// signed image list (G9, plans/managed-sandbox-plane.md Phase 0), so the
// operator records a digest only when AerolVM's release workflow pushed it.
// Pinning by digest alone (controller/releaseimages.go) stops a tag that
// moves after the operator read it; it does not stop a tag that was already
// moved when it read it. The list closes that: the release workflow writes
// release-images.json (each image's name to the digest it pushed) and signs
// it with the release key that signs aerolvm-rootd, and a digest the list
// does not name is refused (fail closed: the version runs nowhere).
//
// The list is a release asset, fetched over HTTPS like any download, from
// GitHub or a customer's mirror of it. The transport carries no trust: the
// signature does, checked against the public keys built into this binary
// (internal/releasesig), so a mirror, a proxy or a redirect can withhold
// the list but never change it. No registry login, no transparency log and
// no cosign: a cluster that reaches only its own mirror over 443 can check.
package imagelist

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/releasesig"
	"github.com/aerol-ai/microvm/operator/internal/registry"
)

// DefaultBaseURL is where GitHub serves each release's assets, as
// <DefaultBaseURL>/<version>/<file>.
const DefaultBaseURL = "https://github.com/aerol-ai/microvm/releases/download"

// ErrNoList is a release that publishes no signed image list: GitHub (or
// the mirror) answers 404 for its release-images.json, as for every
// release from before the list. The operator lets a version it saw the
// cluster run before it checked lists keep running on that answer
// (controller ranBeforePinning); every other version is refused. A list
// that is there but whose signature is missing or bad is not this error.
var ErrNoList = errors.New("the release publishes no signed image list")

// statusError is a download answered with something other than 200.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// fetchTimeout bounds one file's download. The caller's context bounds the
// whole check (ImagePins.Timeout); this only stops one stalled server from
// using all of it.
const fetchTimeout = 30 * time.Second

// Verifier checks release images against their release's signed image
// list. Use it by pointer: it caches.
type Verifier struct {
	// BaseURL is where each release's files are, as
	// <BaseURL>/<version>/release-images.json; empty is DefaultBaseURL.
	BaseURL string
	// Client downloads the files; nil is one with a 30-second timeout that
	// goes through the environment's proxy (HTTPS_PROXY, NO_PROXY), as a
	// cluster with only outbound 443 through a proxy needs.
	Client *http.Client
	// Keys are the release public keys; nil is the ones built into this
	// binary. A test sets its own.
	Keys func() ([]ed25519.PublicKey, error)

	mu sync.Mutex
	// lists are the verified lists by version. A list is signed and names
	// its version, so it never changes and is never fetched twice; failures
	// are not kept, so a list published late (or a mirror fixed) is read on
	// the next pass. One entry per version the cluster ever ran, a few
	// hundred bytes each: never pruned.
	lists map[string]releasesig.Images
}

// Verify checks that image (registry/name@sha256:...) is the digest
// version's signed image list names for name. logins is unused: the list
// is a release asset, not a registry object.
func (v *Verifier) Verify(ctx context.Context, image, version string, _ registry.Logins) error {
	name, digest, err := splitImage(image)
	if err != nil {
		return err
	}
	list, err := v.list(ctx, version)
	if err != nil {
		return err
	}
	want, ok := list.Digests[name]
	if !ok {
		return fmt.Errorf("%s is not on %s's signed image list (it names %s)", name, version, strings.Join(slices.Sorted(maps.Keys(list.Digests)), ", "))
	}
	if digest != want {
		return fmt.Errorf("%s at %s is %s, but the release's signed image list says %s", name, version, digest, want)
	}
	return nil
}

// splitImage is image's name (the repository's last path part) and digest.
// A tag beside the digest is allowed and ignored: the digest is what runs.
func splitImage(image string) (name, digest string, err error) {
	repo, digest, ok := strings.Cut(image, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") {
		return "", "", fmt.Errorf("%s names no sha256 digest to check", image)
	}
	name = repo[strings.LastIndexByte(repo, '/')+1:]
	name, _, _ = strings.Cut(name, ":")
	if name == "" {
		return "", "", fmt.Errorf("%s names no image", image)
	}
	return name, digest, nil
}

// list is version's verified image list, from the cache or fetched. The
// lock is not held across the fetch: one slow mirror must not hold every
// other version's check behind it, and two passes that race fetch the same
// signed bytes, so the second store changes nothing.
func (v *Verifier) list(ctx context.Context, version string) (releasesig.Images, error) {
	v.mu.Lock()
	l, ok := v.lists[version]
	v.mu.Unlock()
	if ok {
		return l, nil
	}
	l, err := v.fetch(ctx, version)
	if err != nil {
		return releasesig.Images{}, err
	}
	v.mu.Lock()
	if v.lists == nil {
		v.lists = map[string]releasesig.Images{}
	}
	v.lists[version] = l
	v.mu.Unlock()
	return l, nil
}

// fetch downloads version's list and signature and verifies them. Only
// signed bytes are parsed (releasesig.VerifyImages), and the list must be
// version's own, so another release's genuine list never passes.
func (v *Verifier) fetch(ctx context.Context, version string) (releasesig.Images, error) {
	keysOf := v.Keys
	if keysOf == nil {
		keysOf = releasesig.ReleaseKeys
	}
	keys, err := keysOf()
	if err != nil {
		return releasesig.Images{}, fmt.Errorf("release keys: %w", err)
	}
	base := strings.TrimRight(v.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}
	// PathEscape: the version comes from the AerolCluster, and a "/" or
	// ".." in it must not reach another path on the server.
	dir := base + "/" + url.PathEscape(version) + "/"
	raw, err := v.get(ctx, dir+releasesig.ImagesName, releasesig.MaxImagesSize)
	if se := (*statusError)(nil); errors.As(err, &se) && se.code == http.StatusNotFound {
		return releasesig.Images{}, fmt.Errorf("%w: %v", ErrNoList, err)
	}
	if err != nil {
		return releasesig.Images{}, err
	}
	sig, err := v.get(ctx, dir+releasesig.ImagesSigName, releasesig.MaxSigSize)
	if err != nil {
		return releasesig.Images{}, err
	}
	l, err := releasesig.VerifyImages(keys, raw, sig, version)
	if err != nil {
		return releasesig.Images{}, fmt.Errorf("%s's image list from %s: %w", version, dir, err)
	}
	return l, nil
}

// get reads at most max bytes from u. Anything but 200 is an error naming
// the URL and status: a 404 is the common case (a release made before the
// list, or a mirror that has not copied it), so it says what to do.
func (v *Verifier) get(ctx context.Context, u string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("image list: %w", err)
	}
	resp, err := v.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("image list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if resp.StatusCode == http.StatusNotFound {
			hint = " (a release made before signed image lists has none; a mirror must host it beside the release's other files; --verify-image-signatures=false pins digests unchecked)"
		}
		return nil, &statusError{code: resp.StatusCode, msg: fmt.Sprintf("image list: GET %s: %s%s", u, resp.Status, hint)}
	}
	// One byte over the bound is read so an oversized file is refused, not
	// cut short into bytes no key signed.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("image list: GET %s: %w", u, err)
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("image list: GET %s: over %d bytes", u, max)
	}
	return raw, nil
}

// defaultClient is shared so its connections are reused. Its transport is
// http.DefaultTransport: the environment's proxy, dial and TLS timeouts.
// The redirect GitHub answers a release download with is followed: the
// signature, not the host, is what is trusted.
var defaultClient = &http.Client{Timeout: fetchTimeout}

func (v *Verifier) client() *http.Client {
	if v.Client != nil {
		return v.Client
	}
	return defaultClient
}
