package containerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	runtimeoptions "github.com/containerd/containerd/api/types/runtimeoptions/v1"
	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/defaults"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
)

// A create in privilege mode split (M1 PR 7). Single mode's create does
// three things as root the agent cannot: it writes the container's files
// (split_files.go), it reads the image's /etc/passwd and /etc/group from
// the container's snapshot (oci.WithImageConfig, through a mount or
// containerd's in-process reader of the layer folders), and, with a disk
// limit, it puts the writable layer in an XFS project. Split mode has the
// root helper do all three in one call, the create's PrepareSandbox with
// the files, image_user and disk_quota parts, made just before the
// container:
//
//  1. the agent prepares the container's snapshot itself, through the
//     gate, on the layers of the config it read (prepareSplitSnapshotFn),
//     under the create's image lease until the container holds it, where
//     single mode's NewContainer prepares it under NewContainer's lease;
//  2. it binds the ready socket;
//  3. one call: the helper makes the files, limits the layer it finds
//     from the snapshot containerd names, and resolves the image's user
//     from the image's own layers;
//  4. the spec takes the image's env, command and working folder as
//     oci.WithImageConfig sets them, and the user the helper answered
//     (withImageConfigAnswer).
//
// The agent caches the image's user by the image config's digest and the
// USER string, so a create of an image it has created before sends no
// image_user part: the warm path reads no image file at all. It caches the
// image's config too, by the image's target digest (splitImageConfig), so
// such a create reads none of the image's blobs either. Each containerd
// call in split mode takes one more hop (agent, gate, containerd) than in
// single mode, so the calls a create does not make are what keep it close
// to single mode's time.

// splitSnapshotter is the snapshotter of a split create's snapshot:
// containerd's default, which the helper's policy requires (overlayfs), as
// cntr.WithNewSnapshot resolves it for a namespace with no default label
// (the gate refuses one).
const splitSnapshotter = defaults.DefaultSnapshotter

// errSplitSnapshotExists: a split create's snapshot was there already,
// another create of the same ID's.
var errSplitSnapshotExists = errors.New("the container's snapshot already exists")

// prepareSplitSnapshotFn prepares container key's snapshot on parent, the
// chain ID of the image's layers, as cntr.WithNewSnapshot does, under a
// lease that keeps containerd's collector off it until the container holds
// it: the lease ctx already carries (the create's image lease), or else one
// of its own. It returns the lease's context, which the container's create
// must use, and the lease's end (nothing to do for ctx's own lease). Tests
// replace it.
//
// A cold create makes no lease of its own here only because containerd's
// Client.WithLease (client/lease.go) returns ctx as it is, with a no-op end,
// when ctx already names a lease; with no lease on ctx it makes one, with a
// 24 hour expiry. A containerd client that stopped reusing the context's
// lease would bring the extra lease create and delete back, not break the
// create.
var prepareSplitSnapshotFn = func(ctx context.Context, client *Client, key, parent string) (context.Context, func(context.Context) error, error) {
	raw := client.Raw()
	if raw == nil {
		return nil, nil, errors.New("containerd: no client to prepare a snapshot with")
	}
	lctx, done, err := raw.WithLease(client.withNS(ctx))
	if err != nil {
		return nil, nil, fmt.Errorf("lease for the snapshot: %w", err)
	}
	_, err = raw.SnapshotService(splitSnapshotter).Prepare(lctx, key, parent)
	if err != nil {
		_ = done(context.WithoutCancel(lctx))
		return nil, nil, err
	}
	return lctx, done, nil
}

// withPreparedSnapshot names the snapshot a split create prepared as the
// container's root filesystem, as cntr.WithNewSnapshot would.
func withPreparedSnapshot(key string) cntr.NewContainerOpts {
	return func(_ context.Context, _ *cntr.Client, c *containers.Container) error {
		c.Snapshotter, c.SnapshotKey = splitSnapshotter, key
		return nil
	}
}

// splitCreate is what a split create's one helper call made for it.
type splitCreate struct {
	files *rootdpb.SandboxFilePaths
	user  *rootdpb.ImageUserAnswer
	// config is the image config as a split create uses it: only its user,
	// env, entrypoint, command and working folder (splitConfig).
	config ocispec.Image
	// ready is the agent's ready socket, bound before the call named it.
	ready *dockerpkg.ReadyListener
	// parkSocket is a warm-pool slot's park socket, named in the helper's
	// folder (createParts.Park); "" for any other create.
	parkSocket string
	// leaseCtx carries the lease the snapshot was prepared under, for the
	// container's create: the create's image lease, or one the prepare made
	// for the snapshot alone when ctx had none (a park). done ends that
	// lease once the container holds the snapshot; it does nothing for the
	// image lease, which the container keeps.
	leaseCtx context.Context
	done     func(context.Context) error
}

// release ends the lease the prepare made for the snapshot, if it made one
// (done); the container holds the snapshot by then, or the create's undo
// removes it. The image lease is the create's to keep or delete.
func (s *splitCreate) release(ctx context.Context) {
	if s != nil && s.done != nil {
		_ = s.done(context.WithoutCancel(ctx))
		s.done = nil
	}
}

// prepareSplitCreate does a split create's root work before its container
// (above). The snapshot is prepared under the lease ctx carries (a cold
// create's image lease), or under a lease of its own when ctx has none (a
// park). On error it leaves nothing behind: the snapshot it prepared, the
// lease it made for it if any, the ready socket and the helper's files go;
// a lease ctx carried is the caller's to delete. A snapshot that was there
// already is errSplitSnapshotExists, and stays: it is another create's.
func (d *Driver) prepareSplitCreate(ctx context.Context, client *Client, image cntr.Image, sandboxID, toolboxToken string,
	req createParts) (_ *splitCreate, err error) {
	// The four steps' own stages, back to back (containerd_split_prepare is
	// their sum). Boot-path (pr-review §2): a timer read and a RecordStage
	// per step, and nothing at all for a create nobody times (a park).
	clock := createtiming.StartClock(ctx)
	cfg, err := d.splitImageConfig(ctx, client, image)
	if err != nil {
		return nil, fmt.Errorf("read image config: %w", err)
	}
	clock.Mark("containerd_split_config")
	s := &splitCreate{config: cfg.config}
	if s.leaseCtx, s.done, err = prepareSplitSnapshotFn(ctx, client, sandboxID, cfg.parent); err != nil {
		if errdefs.IsAlreadyExists(err) {
			return nil, errSplitSnapshotExists
		}
		return nil, fmt.Errorf("prepare snapshot: %w", err)
	}
	clock.Mark("containerd_split_snapshot")
	called := false
	defer func() {
		if err == nil {
			return
		}
		uctx, cancel := undoContext(ctx)
		defer cancel()
		if s.ready != nil {
			_ = s.ready.Close()
			dockerpkg.RemoveReadySocketsForSandbox(d.cfg.ReadyDir, sandboxID)
		}
		if called {
			d.releaseHelperFiles(uctx, sandboxID)
		}
		if rerr := removeSnapshot(uctx, client, sandboxID); rerr != nil && d.logger != nil {
			d.logger.Warn("containerd: a failed split create's snapshot was not removed; the next create of the id meets it",
				"sandbox_id", sandboxID, "error", rerr)
		}
		s.release(uctx)
	}()
	var nonce string
	// A park's socket is the parked listener its caller bound already.
	if d.cfg.ReadyEnabled && !req.Park {
		if err = dockerpkg.EnsureReadyDir(d.cfg.ReadyDir); err != nil {
			return nil, err
		}
		if nonce, err = dockerpkg.MintReadyNonce(); err != nil {
			return nil, err
		}
		if s.ready, err = dockerpkg.NewReadyListener(d.cfg.ReadyDir, sandboxID, toolboxToken, nonce); err != nil {
			return nil, err
		}
	}
	clock.Mark("containerd_split_ready")
	user := cfg.config.Config.User
	cacheKey := cfg.digest + "\x00" + user
	cached, haveUser := d.imageUsers.get(cacheKey)
	called = true
	resp, err := d.containerCall(ctx, sandboxID, nonce, runscConfigFor(req.OCIRuntime, req.Restore), func(p *rootdpb.PrepareSandboxRequest) {
		if !haveUser {
			p.Parts = append(p.Parts, rootdpb.PartImageUser)
			p.ImageUser = &rootdpb.ImageUser{User: user}
		}
		if req.DiskBytes > 0 {
			p.Parts = append(p.Parts, rootdpb.PartDiskQuota)
			p.DiskQuota = &rootdpb.DiskQuota{Bytes: req.DiskBytes}
		}
	})
	if err != nil {
		return nil, err
	}
	clock.Mark("containerd_split_helper")
	s.files, s.user = resp.GetFiles(), cached
	if !haveUser {
		if s.user = resp.GetImageUser(); s.user == nil {
			return nil, errors.New("root helper: the answer lacks the image's user")
		}
		d.imageUsers.put(cacheKey, s.user)
	}
	if req.Park {
		// After the files part: its answer is checked first, and the undo
		// above removes this name with the container's other files.
		if s.parkSocket, err = d.parkSocketName(ctx, sandboxID); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// createParts is what of a create decides its helper parts.
type createParts struct {
	OCIRuntime string
	Restore    bool
	// DiskBytes is the disk limit, 0 for none.
	DiskBytes uint64
	// Park is a warm-pool slot's create (split_park.go): its ready socket
	// is the park socket its caller bound, which the helper names with no
	// nonce, after the files part.
	Park bool
}

// splitImageConfig is what a split create uses of image's config
// (splitConfig), through the agent's cache, by the image's target digest.
// An index or manifest is content-addressed, so the config it names for
// this client's platform never changes: a create of an image this agent
// has created before reads none of the image's blobs, which in split mode
// are six calls through the gate (the index, the manifest and the config,
// each an Info and a Read). A tag moved to another image has another
// target digest. A config stored larger than maxCachedConfigBytes is read
// on every create, as before the cache: the image's author picks its size
// (history and labels have no limit). Callers never change the config they
// get, which other creates share (withImageConfigAnswer, imageCommandOf).
func (d *Driver) splitImageConfig(ctx context.Context, client *Client, image cntr.Image) (splitConfig, error) {
	key := image.Target().Digest
	if c, ok := d.imageConfigs.get(key); ok {
		return c, nil
	}
	cfgDigest, cfg, stored, err := readSplitImageConfig(ctx, client, image)
	if err != nil {
		return splitConfig{}, err
	}
	c := trimSplitConfig(cfgDigest, cfg)
	if key != "" && stored <= maxCachedConfigBytes {
		d.imageConfigs.put(key, c)
	}
	return c, nil
}

// readSplitImageConfig reads image's config once, for the whole split
// create: its digest (the agent's image-user cache key), its USER, its
// layers' diff IDs (the snapshot's parent) and what withImageConfigAnswer
// sets; and the size of the stored config, in bytes.
func readSplitImageConfig(ctx context.Context, client *Client, image cntr.Image) (string, ocispec.Image, int, error) {
	var cfg ocispec.Image
	desc, err := image.Config(ctx)
	if err != nil {
		return "", cfg, 0, err
	}
	if !images.IsConfigType(desc.MediaType) {
		return "", cfg, 0, fmt.Errorf("unknown image config media type %s", desc.MediaType)
	}
	if client == nil || client.contentProvider() == nil {
		return "", cfg, 0, errors.New("content store unavailable")
	}
	body, err := content.ReadBlob(ctx, client.contentProvider(), desc)
	if err != nil {
		return "", cfg, 0, err
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return "", cfg, 0, err
	}
	return desc.Digest.String(), cfg, len(body), nil
}

// imageCommandOf is imageConfigCommand for a config already read.
func imageCommandOf(cfg ocispec.Image) []string {
	return append(append([]string{}, cfg.Config.Entrypoint...), cfg.Config.Cmd...)
}

// defaultUnixEnv is containerd's PATH for an image that sets no env
// (pkg/oci defaultUnixEnv); TestSplitImageConfigMatchesContainerd pins it.
var defaultUnixEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}

// withImageConfigAnswer is oci.WithImageConfig for privilege mode split:
// the image's env, command and working folder exactly as containerd sets
// them on a Linux spec, and the user the root helper resolved from the
// image's own files with containerd's own code.
func withImageConfigAnswer(cfg ocispec.Image, u *rootdpb.ImageUserAnswer) oci.SpecOpts {
	return func(ctx context.Context, client oci.Client, c *containers.Container, s *oci.Spec) error {
		if s.Process == nil {
			s.Process = &specs.Process{}
		}
		if s.Linux == nil {
			return errors.New("containerd: a split create's spec has no Linux section")
		}
		config := cfg.Config
		env := config.Env
		if len(env) == 0 {
			env = defaultUnixEnv
		}
		// containerd: the image's env first, the spec's own over it.
		own := s.Process.Env
		s.Process.Env = slices.Clone(env)
		if err := oci.WithEnv(own)(ctx, client, c, s); err != nil {
			return err
		}
		// Clipped: the config is shared with other creates (the agent's
		// cache), and append must never write into its Entrypoint's room.
		s.Process.Args = append(slices.Clip(config.Entrypoint), config.Cmd...)
		s.Process.Cwd = config.WorkingDir
		if s.Process.Cwd == "" {
			s.Process.Cwd = "/"
		}
		s.Process.User.UID, s.Process.User.GID = u.GetUid(), u.GetGid()
		s.Process.User.AdditionalGids = slices.Clone(u.GetAdditionalGids())
		return nil
	}
}

// imageUserCache is the agent's own cache of image users, by image config
// digest and USER (prepareSplitCreate): a fixed bound, cleared when full.
type imageUserCache struct {
	mu sync.Mutex
	m  map[string]*rootdpb.ImageUserAnswer
}

const maxImageUsers = 4096

func (c *imageUserCache) get(key string) (*rootdpb.ImageUserAnswer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.m[key]
	return a, ok
}

func (c *imageUserCache) put(key string, a *rootdpb.ImageUserAnswer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= maxImageUsers {
		c.m = map[string]*rootdpb.ImageUserAnswer{}
	}
	c.m[key] = a
}

// splitConfig is what a split create uses of an image's config, and
// nothing else: the config's digest (the image user cache's key), its
// layers' chain ID (the snapshot's parent; image.RootFS would read the
// same config again, through the gate, for the same answer, since
// containerd's images.RootFS is the config's rootfs.diff_ids), and its
// user, env, entrypoint, command and working folder (withImageConfigAnswer,
// imageCommandOf). History, labels and the rest of the config are not
// kept: their size is the image author's to pick.
type splitConfig struct {
	digest string
	parent string
	config ocispec.Image
}

// trimSplitConfig keeps what a split create uses of cfg, in slices of its
// own.
func trimSplitConfig(digest string, cfg ocispec.Image) splitConfig {
	c := cfg.Config
	return splitConfig{digest: digest, parent: identity.ChainID(cfg.RootFS.DiffIDs).String(),
		config: ocispec.Image{Config: ocispec.ImageConfig{User: c.User, WorkingDir: c.WorkingDir,
			Env: slices.Clone(c.Env), Entrypoint: slices.Clone(c.Entrypoint), Cmd: slices.Clone(c.Cmd)}}}
}

// size is about the bytes an entry holds: its strings, and a string header
// for each.
func (c splitConfig) size() int {
	n := len(c.digest) + len(c.parent) + len(c.config.Config.User) + len(c.config.Config.WorkingDir)
	for _, list := range [][]string{c.config.Config.Env, c.config.Config.Entrypoint, c.config.Config.Cmd} {
		for _, v := range list {
			n += len(v) + 16
		}
	}
	return n
}

// imageConfigCache is the agent's own cache of what split creates use of
// image configs, by image target digest (splitImageConfig). It never holds
// more than maxImageConfigs entries or maxImageConfigCacheBytes of them,
// and is cleared when the next entry would pass either; no entry comes
// from a config stored larger than maxCachedConfigBytes.
type imageConfigCache struct {
	mu    sync.Mutex
	m     map[digest.Digest]splitConfig
	bytes int
}

const (
	maxImageConfigs = 512
	// maxCachedConfigBytes: a config stored larger than this is read on
	// every create, never cached. Most images' configs are a few
	// kilobytes; ones with a long history or many labels are larger.
	maxCachedConfigBytes = 64 << 10
	// maxImageConfigCacheBytes bounds the whole cache.
	maxImageConfigCacheBytes = 4 << 20
)

func (c *imageConfigCache) get(key digest.Digest) (splitConfig, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *imageConfigCache) put(key digest.Digest, v splitConfig) {
	n := v.size()
	if n > maxImageConfigCacheBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.m[key]; ok {
		c.bytes -= old.size()
		delete(c.m, key)
	}
	if c.m == nil || len(c.m) >= maxImageConfigs || c.bytes+n > maxImageConfigCacheBytes {
		c.m, c.bytes = map[digest.Digest]splitConfig{}, 0
	}
	c.m[key] = v
	c.bytes += n
}

// helperHostFiles are the helper's host files as the spec builder takes
// them. Dir is empty: the folder is the helper's to remove.
func helperHostFiles(f *rootdpb.SandboxFilePaths) *sandboxHostFiles {
	return &sandboxHostFiles{ResolvConf: f.GetResolvConfPath(), Hosts: f.GetHostsPath(), Hostname: f.GetHostnamePath()}
}

// runscConfigFor names the runsc config a runtime uses: none for runc.
func runscConfigFor(ociRuntime string, restore bool) rootdpb.RunscConfig {
	switch {
	case ociRuntime != "runsc":
		return rootdpb.RunscConfig_RUNSC_CONFIG_UNSPECIFIED
	case restore:
		return rootdpb.RunscConfig_RUNSC_CONFIG_RESTORE
	}
	return rootdpb.RunscConfig_RUNSC_CONFIG_DEFAULT
}

// runtimeContainerOptAt is runtimeContainerOptFor with the runsc config the
// helper made, at configPath, in place of this process's own.
func runtimeContainerOptAt(ociRuntime, configPath string) cntr.NewContainerOpts {
	name := containerdRuntimeName(ociRuntime)
	if ociRuntime != "runsc" {
		if name == "" {
			return nil
		}
		return cntr.WithRuntime(name, nil)
	}
	return cntr.WithRuntime(name, &runtimeoptions.Options{TypeUrl: runscOptionsTypeUrl, ConfigPath: configPath})
}

// readyMount binds the ready socket's name in the helper's folder. Read
// only, as the gate requires of every file there: a socket still takes
// connections through a read-only bind.
func readyMount(source string) specs.Mount {
	return specs.Mount{Type: "bind", Source: source, Destination: dockerpkg.GuestReadySocketPath, Options: []string{"rbind", "ro"}}
}

// splitResizeDisk sets a resize's disk limit through the helper's
// disk_quota part, alone. The helper finds the layer from the container's
// own snapshot, whose key is the container's ID.
func (d *Driver) splitResizeDisk(ctx context.Context, container cntr.Container, snapshotKey string, diskGB int) error {
	if d.parts == nil {
		return errors.New("containerd: privilege mode split needs the root helper's container parts to set a disk limit")
	}
	if snapshotKey != container.ID() {
		return fmt.Errorf("containerd: container %s's snapshot is %q, not its own key; the helper limits only that", container.ID(), snapshotKey)
	}
	_, err := d.parts.PrepareSandbox(ctx, &rootdpb.PrepareSandboxRequest{Parts: []string{rootdpb.PartDiskQuota}, ContainerId: container.ID(),
		DiskQuota: &rootdpb.DiskQuota{Bytes: uint64(diskGB) << 30}})
	if err != nil {
		return fmt.Errorf("root helper: disk limit: %w", err)
	}
	return nil
}
