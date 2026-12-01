package containerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A split create reaches containerd through the gate, so each containerd
// call it makes costs a hop more than in single mode. These tests pin the
// calls a split create no longer makes: the image's blobs read a second
// time for its layers, the image's blobs read again for an image it has
// created before, and a lease of the snapshot's own.

// countingProvider counts the blobs read through it.
type countingProvider struct {
	*memProvider
	mu    sync.Mutex
	reads int
}

func (c *countingProvider) ReaderAt(ctx context.Context, d ocispec.Descriptor) (content.ReaderAt, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.memProvider.ReaderAt(ctx, d)
}

func (c *countingProvider) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// noRootFSImage fails RootFS: a split create must take its layers from the
// config it read, never read the image again for them.
type noRootFSImage struct{ storeImage }

func (noRootFSImage) RootFS(context.Context) ([]digest.Digest, error) {
	return nil, errors.New("RootFS read the image again")
}

// layeredImage is an image whose config has cfg and these layers.
func layeredImage(t *testing.T, cfg ocispec.ImageConfig, diffIDs []digest.Digest) (*countingProvider, noRootFSImage) {
	t.Helper()
	return wholeImage(t, ocispec.Image{Config: cfg, RootFS: ocispec.RootFS{Type: "layers", DiffIDs: diffIDs}})
}

// wholeImage is an image whose config is full, as stored.
func wholeImage(t *testing.T, full ocispec.Image) (*countingProvider, noRootFSImage) {
	t.Helper()
	body, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	d := digest.FromBytes(body)
	p := &countingProvider{memProvider: &memProvider{blobs: map[digest.Digest][]byte{d: body}}}
	img := &configFakeImage{configDesc: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: d, Size: int64(len(body))},
		manifestDesc: ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("m" + string(body))}}
	return p, noRootFSImage{storeImage{img, memStore{p: p.memProvider}}}
}

// TestSplitSnapshotParentIsTheConfigsChain: the snapshot's parent is the
// chain ID of the layers in the config the create read, which is what
// image.RootFS answers; the image is not asked again.
func TestSplitSnapshotParentIsTheConfigsChain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layers []digest.Digest
	}{
		{"three layers", []digest.Digest{digest.FromString("l1"), digest.FromString("l2"), digest.FromString("l3")}},
		{"one layer", []digest.Digest{digest.FromString("only")}},
		{"no layer", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSplitCreateRig(t)
			r.tr.provider, r.tr.image = layeredImage(t, ocispec.ImageConfig{User: "app"}, tc.layers)
			if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err != nil {
				t.Fatal(err)
			}
			if want := identity.ChainID(tc.layers).String(); !slices.Equal(r.snap.parents, []string{want}) {
				t.Fatalf("parents %q, want %q", r.snap.parents, want)
			}
		})
	}
}

// TestSplitCreateReadsAnImageConfigOnce: the second create of an image
// reads none of its blobs, and gets the same config (command, env, user
// part of the helper call); an image with another target digest is read.
func TestSplitCreateReadsAnImageConfigOnce(t *testing.T) {
	r := newSplitCreateRig(t)
	provider, img := layeredImage(t, ocispec.ImageConfig{User: "app", Entrypoint: []string{"/entry"}, Cmd: []string{"serve"},
		Env: []string{"A=1"}}, []digest.Digest{digest.FromString("l1")})
	r.tr.provider, r.tr.image = provider, img
	for _, id := range []string{"sb-1", "sb-2", "sb-3"} {
		if err := r.create(t, id, models.CreateSandboxRequest{}); err != nil {
			t.Fatal(err)
		}
		spec := r.specs.last(t)
		if !slices.Equal(spec.Process.Args, []string{r.d.cfg.ToolboxMountPath, "/entry", "serve"}) || !slices.Contains(spec.Process.Env, "A=1") {
			t.Fatalf("%s: args %q env %q", id, spec.Process.Args, spec.Process.Env)
		}
	}
	if n := provider.count(); n != 1 {
		t.Fatalf("three creates of one image read %d blobs, want 1", n)
	}
	if !slices.Equal(r.snap.parents, slices.Repeat([]string{identity.ChainID([]digest.Digest{digest.FromString("l1")}).String()}, 3)) {
		t.Fatalf("parents %q", r.snap.parents)
	}
	// Another image (a moved tag names another target): read.
	other, img2 := layeredImage(t, ocispec.ImageConfig{User: "app", Cmd: []string{"other"}}, nil)
	r.tr.provider, r.tr.image = other, img2
	if err := r.create(t, "sb-4", models.CreateSandboxRequest{}); err != nil {
		t.Fatal(err)
	}
	if n := other.count(); n != 1 {
		t.Fatalf("a new image read %d blobs, want 1", n)
	}
	if got := r.specs.last(t).Process.Args; !slices.Equal(got, []string{r.d.cfg.ToolboxMountPath, "other"}) {
		t.Fatalf("the new image's args %q", got)
	}
}

// TestSplitImageConfigReadFailureIsNotCached: a config that could not be
// read is read again by the next create.
func TestSplitImageConfigReadFailureIsNotCached(t *testing.T) {
	r := newSplitCreateRig(t)
	provider, img := layeredImage(t, ocispec.ImageConfig{User: "app"}, nil)
	r.tr.provider, r.tr.image = provider, img
	blobs := provider.blobs
	provider.blobs = map[digest.Digest][]byte{}
	if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err == nil {
		t.Fatal("a create with no config blob passed")
	}
	provider.blobs = blobs
	if err := r.create(t, "sb-2", models.CreateSandboxRequest{}); err != nil {
		t.Fatal(err)
	}
	if n := provider.count(); n != 2 {
		t.Fatalf("read %d times, want 2", n)
	}
}

// TestImageConfigCacheBound: the cache clears when full, as the image user
// cache does, so it never holds more than maxImageConfigs entries.
func TestImageConfigCacheBound(t *testing.T) {
	var c imageConfigCache
	for i := range maxImageConfigs {
		c.put(digest.FromString(fmt.Sprint(i)), splitConfig{digest: fmt.Sprint(i)})
	}
	if v, ok := c.get(digest.FromString("0")); !ok || v.digest != "0" {
		t.Fatalf("got %+v %v", v, ok)
	}
	c.put(digest.FromString("one more"), splitConfig{digest: "one more"})
	if _, ok := c.get(digest.FromString("0")); ok || len(c.m) != 1 {
		t.Fatalf("the full cache was not cleared: %d entries", len(c.m))
	}
	if v, ok := c.get(digest.FromString("one more")); !ok || v.digest != "one more" {
		t.Fatalf("got %+v %v", v, ok)
	}
}

// TestWithImageConfigAnswerLeavesTheConfigAlone: the config is shared by
// every create of the image (the cache), so building a spec from it must
// not write into it, even where its Entrypoint has room to grow.
func TestWithImageConfigAnswerLeavesTheConfigAlone(t *testing.T) {
	entry := make([]string, 1, 4)
	entry[0] = "/entry"
	cfg := ocispec.Image{Config: ocispec.ImageConfig{Entrypoint: entry, Cmd: []string{"a", "b"}, Env: []string{"A=1"}}}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := &oci.Spec{Process: &specs.Process{Env: []string{"B=2"}}, Linux: &specs.Linux{}}
			if err := withImageConfigAnswer(cfg, &rootdpb.ImageUserAnswer{})(context.Background(), nil, &containers.Container{}, s); err != nil {
				t.Error(err)
				return
			}
			s.Process.Args[0], s.Process.Env[0] = "changed", "changed"
			if !slices.Equal(s.Process.Args, []string{"changed", "a", "b"}) {
				t.Errorf("args %q", s.Process.Args)
			}
		}()
	}
	wg.Wait()
	if !slices.Equal(entry[:cap(entry)], []string{"/entry", "", "", ""}) || !slices.Equal(cfg.Config.Env, []string{"A=1"}) {
		t.Fatalf("the shared config changed: entrypoint room %q, env %q", entry[:cap(entry)], cfg.Config.Env)
	}
}

// leaseSeenSnapshot records the lease each snapshot prepare ran under.
func leaseSeenSnapshot(t *testing.T, r *splitCreateRig) *[]string {
	t.Helper()
	var seen []string
	inner := prepareSplitSnapshotFn
	prepareSplitSnapshotFn = func(ctx context.Context, c *Client, key, parent string) (context.Context, func(context.Context) error, error) {
		id, _ := leases.FromContext(ctx)
		seen = append(seen, id)
		return inner(ctx, c, key, parent)
	}
	t.Cleanup(func() { prepareSplitSnapshotFn = inner })
	return &seen
}

func installLeases(t *testing.T, lm *fakeLeaseManager) {
	t.Helper()
	orig := leasesServiceFn
	leasesServiceFn = func(*Client) leaseManager { return lm }
	t.Cleanup(func() { leasesServiceFn = orig })
}

// TestSplitSnapshotUnderTheImageLease: a split create pins the image lease
// first and prepares its snapshot under it, so the snapshot needs no lease
// of its own; the container is made under it and labelled with it, as in
// single mode. Each failure path still deletes the lease; the AlreadyExists
// loser deletes its own lease and nothing of the winner's.
func TestSplitSnapshotUnderTheImageLease(t *testing.T) {
	t.Run("a create", func(t *testing.T) {
		r := newSplitCreateRig(t)
		lm := &fakeLeaseManager{}
		installLeases(t, lm)
		seen := leaseSeenSnapshot(t, r)
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err != nil {
			t.Fatal(err)
		}
		if len(lm.created) != 1 || !slices.Equal(*seen, lm.created) {
			t.Fatalf("leases made %v, snapshot prepared under %q", lm.created, *seen)
		}
		if id, _ := leases.FromContext(r.ctxs[0]); id != lm.created[0] || r.made[0].Labels[imageLeaseLabelKey] != lm.created[0] {
			t.Fatalf("container made under %q, labelled %q; the image lease is %q", id, r.made[0].Labels[imageLeaseLabelKey], lm.created[0])
		}
		if len(lm.deleted) != 0 {
			t.Fatalf("a created sandbox's lease was deleted: %v", lm.deleted)
		}
	})
	t.Run("the helper fails", func(t *testing.T) {
		r := newSplitCreateRig(t)
		lm := &fakeLeaseManager{}
		installLeases(t, lm)
		r.h.prepareErr = errors.New("root helper refused the call")
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err == nil {
			t.Fatal("no error")
		}
		if !slices.Equal(lm.deleted, lm.created) || !slices.Equal(r.removed.keys, []string{"sb-1"}) || len(r.made) != 0 {
			t.Fatalf("leases made %v deleted %v, snapshots removed %v", lm.created, lm.deleted, r.removed.keys)
		}
	})
	t.Run("the container cannot be made", func(t *testing.T) {
		r := newSplitCreateRig(t)
		lm := &fakeLeaseManager{}
		installLeases(t, lm)
		r.tr.newContainerFn = func(context.Context, string, ...cntr.NewContainerOpts) (cntr.Container, error) {
			return nil, errors.New("gate refused the call")
		}
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err == nil {
			t.Fatal("no error")
		}
		if !slices.Equal(lm.deleted, lm.created) || !slices.Equal(r.removed.keys, []string{"sb-1"}) {
			t.Fatalf("leases made %v deleted %v, snapshots removed %v", lm.created, lm.deleted, r.removed.keys)
		}
	})
	t.Run("another create's snapshot", func(t *testing.T) {
		r := newSplitCreateRig(t)
		lm := &fakeLeaseManager{}
		installLeases(t, lm)
		r.snap.err = errdefs.ErrAlreadyExists
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
			t.Fatalf("err %v", err)
		}
		if len(lm.created) != 1 || !slices.Equal(lm.deleted, lm.created) {
			t.Fatalf("the loser's own lease: made %v, deleted %v", lm.created, lm.deleted)
		}
		if len(r.removed.keys) != 0 || len(r.h.prepares) != 0 || len(r.h.released()) != 0 {
			t.Fatalf("the loser touched the winner's: removed %v, asked %d, released %v", r.removed.keys, len(r.h.prepares), r.h.released())
		}
	})
	t.Run("the lease cannot be made", func(t *testing.T) {
		r := newSplitCreateRig(t)
		installLeases(t, &fakeLeaseManager{createErr: errors.New("lease fail")})
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err == nil {
			t.Fatal("no error")
		}
		if len(r.snap.prepared) != 0 || len(r.h.prepares) != 0 {
			t.Fatalf("went on with no lease: snapshots %v, helper asked %d", r.snap.prepared, len(r.h.prepares))
		}
	})
	t.Run("no lease manager: the snapshot's own lease", func(t *testing.T) {
		r := newSplitCreateRig(t)
		seen := leaseSeenSnapshot(t, r)
		if err := r.create(t, "sb-1", models.CreateSandboxRequest{}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(*seen, []string{""}) || r.snap.ended != 1 {
			t.Fatalf("prepared under %q, own leases ended %d", *seen, r.snap.ended)
		}
	})
}

// bigHistory is image history of about n bytes: the image's author picks
// its size, and containerd does not limit a config's.
func bigHistory(n int) []ocispec.History {
	line := strings.Repeat("x", 1024)
	h := make([]ocispec.History, 0, n/1024+1)
	for len(h)*1024 < n {
		h = append(h, ocispec.History{CreatedBy: line})
	}
	return h
}

// TestSplitCreateDoesNotCacheABigConfig: a config stored larger than
// maxCachedConfigBytes is read on every create, as before the cache, and
// the creates still get its command, env and user.
func TestSplitCreateDoesNotCacheABigConfig(t *testing.T) {
	r := newSplitCreateRig(t)
	provider, img := wholeImage(t, ocispec.Image{
		Config:  ocispec.ImageConfig{User: "app", Entrypoint: []string{"/entry"}, Cmd: []string{"serve"}, Env: []string{"A=1"}},
		RootFS:  ocispec.RootFS{Type: "layers", DiffIDs: []digest.Digest{digest.FromString("l1")}},
		History: bigHistory(maxCachedConfigBytes + 1024),
	})
	if n := len(provider.blobs[img.configDesc.Digest]); n <= maxCachedConfigBytes {
		t.Fatalf("the fixture's config is %d bytes, not over the limit", n)
	}
	r.tr.provider, r.tr.image = provider, img
	for _, id := range []string{"sb-1", "sb-2"} {
		if err := r.create(t, id, models.CreateSandboxRequest{}); err != nil {
			t.Fatal(err)
		}
		spec := r.specs.last(t)
		if !slices.Equal(spec.Process.Args, []string{r.d.cfg.ToolboxMountPath, "/entry", "serve"}) || !slices.Contains(spec.Process.Env, "A=1") {
			t.Fatalf("%s: args %q env %q", id, spec.Process.Args, spec.Process.Env)
		}
	}
	if n := provider.count(); n != 2 {
		t.Fatalf("two creates of a big config read it %d times, want 2", n)
	}
	if len(r.d.imageConfigs.m) != 0 || r.d.imageConfigs.bytes != 0 {
		t.Fatalf("a big config was cached: %d entries, %d bytes", len(r.d.imageConfigs.m), r.d.imageConfigs.bytes)
	}
	if want := identity.ChainID([]digest.Digest{digest.FromString("l1")}).String(); !slices.Equal(r.snap.parents, []string{want, want}) {
		t.Fatalf("parents %q", r.snap.parents)
	}
}

// TestImageConfigCacheBytesBound: however large the entries, the cache
// never holds more than maxImageConfigCacheBytes, its count of bytes is
// the sum of its entries' sizes, and an entry put again is counted once.
func TestImageConfigCacheBytesBound(t *testing.T) {
	var c imageConfigCache
	check := func(when string) {
		t.Helper()
		sum := 0
		for _, v := range c.m {
			sum += v.size()
		}
		if c.bytes != sum || c.bytes > maxImageConfigCacheBytes || len(c.m) > maxImageConfigs {
			t.Fatalf("%s: counted %d bytes, entries hold %d, %d entries", when, c.bytes, sum, len(c.m))
		}
	}
	// Entries as large as an uncached config allows: one env of almost
	// maxCachedConfigBytes each.
	big := strings.Repeat("v", maxCachedConfigBytes-64)
	for i := range 3 * maxImageConfigCacheBytes / maxCachedConfigBytes {
		c.put(digest.FromString(fmt.Sprint(i)), splitConfig{digest: fmt.Sprint(i), config: ocispec.Image{Config: ocispec.ImageConfig{Env: []string{"A=" + big}}}})
		check(fmt.Sprintf("after put %d", i))
	}
	key := digest.FromString("again")
	for range 3 {
		c.put(key, splitConfig{digest: "again", config: ocispec.Image{Config: ocispec.ImageConfig{Env: []string{big}}}})
		check("after a put of the same key")
	}
	// One entry larger than the whole cache is never kept.
	c.put(digest.FromString("huge"), splitConfig{config: ocispec.Image{Config: ocispec.ImageConfig{Env: []string{strings.Repeat("v", maxImageConfigCacheBytes)}}}})
	if _, ok := c.get(digest.FromString("huge")); ok {
		t.Fatal("an entry larger than the cache was kept")
	}
	check("after a huge entry")
}

// TestTrimmedConfigAnswersAsTheWholeOne: a create gets the same spec,
// command, user and snapshot parent from the trimmed config as from the
// whole one; the trimmed one keeps no history or labels, and shares no
// slice with the config it came from.
func TestTrimmedConfigAnswersAsTheWholeOne(t *testing.T) {
	layers := []digest.Digest{digest.FromString("l1"), digest.FromString("l2")}
	for _, tc := range []struct {
		name string
		cfg  ocispec.ImageConfig
	}{
		{"all set", ocispec.ImageConfig{User: "1000:1000", Env: []string{"PATH=/bin", "A=1"}, Entrypoint: []string{"/entry", "-x"},
			Cmd: []string{"serve"}, WorkingDir: "/srv", Labels: map[string]string{"big": strings.Repeat("l", 4096)},
			ExposedPorts: map[string]struct{}{"80/tcp": {}}, StopSignal: "SIGTERM"}},
		{"nothing set", ocispec.ImageConfig{}},
		{"command only", ocispec.ImageConfig{Cmd: []string{"sh"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := ocispec.Image{Config: tc.cfg, RootFS: ocispec.RootFS{Type: "layers", DiffIDs: layers}, History: bigHistory(8 << 10)}
			trim := trimSplitConfig("sha256:cfg", full)
			if trim.parent != identity.ChainID(layers).String() || trim.digest != "sha256:cfg" {
				t.Fatalf("parent %q digest %q", trim.parent, trim.digest)
			}
			if trim.config.History != nil || trim.config.Config.Labels != nil || trim.config.Config.ExposedPorts != nil || trim.config.RootFS.DiffIDs != nil {
				t.Fatalf("the trimmed config kept more than a create uses: %+v", trim.config)
			}
			if trim.config.Config.User != tc.cfg.User || !slices.Equal(imageCommandOf(trim.config), imageCommandOf(full)) {
				t.Fatalf("user %q command %q", trim.config.Config.User, imageCommandOf(trim.config))
			}
			u := &rootdpb.ImageUserAnswer{Uid: 1000, Gid: 1000}
			spec := func(cfg ocispec.Image) *oci.Spec {
				s := &oci.Spec{Process: &specs.Process{Env: []string{"OWN=1"}}, Linux: &specs.Linux{}}
				if err := withImageConfigAnswer(cfg, u)(context.Background(), nil, &containers.Container{}, s); err != nil {
					t.Fatal(err)
				}
				return s
			}
			want, got := spec(full), spec(trim.config)
			if !slices.Equal(got.Process.Args, want.Process.Args) || !slices.Equal(got.Process.Env, want.Process.Env) ||
				got.Process.Cwd != want.Process.Cwd || got.Process.User.UID != want.Process.User.UID {
				t.Fatalf("trimmed spec %+v, whole %+v", got.Process, want.Process)
			}
			if len(tc.cfg.Env) > 0 {
				trim.config.Config.Env[0] = "changed"
				if tc.cfg.Env[0] == "changed" {
					t.Fatal("the trimmed config shares its env with the whole one")
				}
			}
		})
	}
}
