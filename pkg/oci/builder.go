// Package oci builds an ext4 root filesystem image from an OCI container
// reference. It is the input to the Firecracker driver's cold-boot path:
// given "docker://python:3.11", produce a single file rootfs.ext4 that a
// Firecracker drive entry can point at.
//
// The pipeline is three subprocesses chained on the host:
//
//  1. skopeo copy docker://<ref> oci:<staging-dir>:<tag>
//     Pull the image manifest + layer blobs into a local OCI-layout dir.
//     Stateless on success; failure leaves the staging dir partial and the
//     caller is expected to clean up via the Result's CleanupDir method.
//
//  2. umoci unpack --image <staging-dir>:<tag> <bundle-dir>
//     Materialize the layers into a runc-style bundle. The rootfs lives at
//     <bundle-dir>/rootfs/. config.json is written too but ignored — we
//     read the OCI config from the staging dir directly so layer ordering
//     is unambiguous.
//
//  3. mkfs.ext4 -d <bundle-dir>/rootfs/ -F <out.ext4> <size>
//     Build a single-file ext4 filesystem from the materialized rootfs.
//     The size is ALWAYS passed explicitly (mke2fs refuses to size a new
//     file from -d alone); it is derived from the unpacked rootfs plus
//     metadata/journal + guest headroom, floored by MinSizeMiB. See
//     ext4SizeMiB / runMkfs.
//
// What does NOT live here: the per-sandbox overlay file (that's the
// runtime driver's job; the overlay is a sparse file plus a writeback
// drive entry pointing at it). What lives here is only the base
// read-only rootfs.ext4 that overlay sits on top of.
//
// External-tool dependencies are intentional — reimplementing OCI unpack
// and ext4 in Go would be a project on its own. The tools are well-known,
// scriptable, and the test wraps them with a fake-binary shim so the
// package's own tests don't require them on the host. Production hosts
// install skopeo + umoci + e2fsprogs via Ansible.
package oci

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/aerol-ai/microvm/pkg/models"
)

// stderrTailCap caps how many bytes of subprocess stderr we hold in
// memory per stage. Head-keep — the first error from a misconfigured
// skopeo (e.g. "unauthorized: incorrect username or password") is what
// the operator needs to see; subsequent retries or noise add nothing.
const stderrTailCap = 16 << 10 // 16 KiB

// Config carries the absolute paths to the external tools, so the
// daemon's config can override them and tests can substitute fakes
// without an env-var dance. All three are required; New rejects an
// empty path rather than silently picking up something on $PATH (which
// would be a security smell on a daemon that pulls remote images).
type Config struct {
	// SkopeoBin: path to `skopeo`. Pulls the OCI image. Apt/yum/brew
	// install ship skopeo as a static binary; the daemon does NOT
	// expect a Skopeo daemon.
	SkopeoBin string
	// UmociBin: path to `umoci`. Unpacks OCI layout into a bundle.
	UmociBin string
	// Mkfs4Bin: path to `mkfs.ext4` (from e2fsprogs). Builds the
	// single-file ext4 image from the unpacked rootfs.
	Mkfs4Bin string
	// Mkfs, when set, makes the ext4 image in place of running Mkfs4Bin
	// here: source is the unpacked rootfs, out the image, sizeMiB its
	// size. Privilege mode split sets it (M1 PR 9b): sandboxd is not root,
	// so the root helper runs mkfs.ext4 as sandboxd's user seen as root, and
	// the image's files come out root's as they do here.
	Mkfs func(ctx context.Context, source, out string, sizeMiB int) error
	// WorkDir: the parent directory under which per-build staging trees
	// live. Each Builder.Build call creates a fresh subdirectory here.
	// Should be on a filesystem with at least 2x the largest image size
	// in free space (skopeo + umoci both materialize layers).
	WorkDir string
}

// Builder is a Config-bound handle for kicking off image builds. The
// zero value is not usable; construct via New.
type Builder struct {
	cfg Config
}

// New validates the config and returns a Builder. All three tool paths
// are required: a missing path at boot is preferable to a confusing
// "exec: <empty>: no such file or directory" at the first sandbox
// create.
func New(cfg Config) (*Builder, error) {
	if cfg.SkopeoBin == "" {
		return nil, errors.New("oci: SkopeoBin is required")
	}
	if cfg.UmociBin == "" {
		return nil, errors.New("oci: UmociBin is required")
	}
	if cfg.Mkfs4Bin == "" {
		return nil, errors.New("oci: Mkfs4Bin is required")
	}
	if cfg.WorkDir == "" {
		return nil, errors.New("oci: WorkDir is required")
	}
	return &Builder{cfg: cfg}, nil
}

// BuildRequest is one image build's inputs. ImageRef is a skopeo-style
// reference ("docker://python:3.11", "oci-archive:/path/foo.tar", etc.) —
// skopeo handles the transport prefix, so the daemon passes it through
// verbatim. OutPath is the destination rootfs.ext4 file; existing files
// are overwritten (mkfs.ext4 -F). MinSizeMiB rounds the image up so the
// guest has writable headroom on a sparse-but-fixed-size ext4; zero
// means "minimum size as computed by mkfs.ext4 -d".
type BuildRequest struct {
	ImageRef string
	// Auth is the credential for ImageRef's registry; nil (or no Username)
	// pulls anonymously. It reaches skopeo through an auth file in the
	// build's staging dir, mode 0600 and removed after the copy, never on
	// the command line, where any local user could read it.
	Auth       *models.RegistryAuth
	OutPath    string
	MinSizeMiB int
	// Tag is the OCI tag to apply inside the staging layout. Almost
	// always "latest" — kept as a knob because skopeo's docker://
	// transport sometimes needs the tag explicitly when the source ref
	// doesn't carry one.
	Tag string
	// InjectFiles are host-provided files written into the unpacked rootfs
	// AFTER umoci and BEFORE mkfs, so they become part of the ext4 image.
	// The Firecracker cold-boot path uses this to bake the in-guest agent
	// (toolboxd), its init shim, and the per-sandbox token into an
	// otherwise-stock OCI image — a plain image has no agent, so without
	// this the guest boots with nothing listening on vsock (see
	// internal/runtime/firecracker cold-boot agent injection). Empty for
	// template builds, which expect the operator's image to already carry
	// an init that brings the agent up.
	InjectFiles []InjectFile
}

// InjectFile is one file to write into the rootfs before mkfs. Exactly one
// of HostPath or Content supplies the bytes: HostPath copies an existing
// host file (e.g. the toolboxd binary), Content writes inline bytes (e.g. a
// generated init script or a per-sandbox env file). GuestPath is the
// absolute path inside the guest ("/usr/local/bin/toolboxd"); parent dirs
// are created. Mode is the file mode applied to the written file.
type InjectFile struct {
	HostPath  string
	Content   []byte
	GuestPath string
	Mode      os.FileMode
	// ReplaceExisting: whatever the image has at GuestPath is removed and a
	// new regular file is created there. That covers a symlink (removed,
	// never followed, so it cannot point the write at a host file), a
	// read-only file (a rootless build could not open it for writing), a
	// FIFO or device (opening one could block the build) and an empty
	// directory. A directory that is not empty fails the build. Without
	// it, a regular file there is written in place, and anything else (a
	// symlink, a FIFO, a socket, a device, a directory) fails the build
	// without being opened (#1944).
	// For /etc/resolv.conf, which images ship as a link to a stub resolver
	// the guest never runs, as a file of their own, or not at all.
	ReplaceExisting bool
}

// Result reports a finished build. RootfsPath is OutPath echoed back for
// the caller's convenience. StagingDir is the per-build temp tree;
// callers should CleanupDir after they have the rootfs in a permanent
// location. SizeBytes is the rootfs.ext4 file size after mkfs (NOT the
// unpacked-rootfs size — guests see this as the disk size).
type Result struct {
	RootfsPath string
	StagingDir string
	SizeBytes  int64
}

// CleanupDir removes the staging directory. Best-effort: a stale tree
// only costs disk, not correctness. The runtime driver calls this once
// it has hard-linked the rootfs into the per-template directory.
func (r Result) CleanupDir() error {
	if r.StagingDir == "" {
		return nil
	}
	return os.RemoveAll(r.StagingDir)
}

// Build runs the three-stage pipeline. Each stage's stderr tail is
// surfaced in the returned error on failure so the operator sees the
// real cause (most commonly "401 unauthorized" from skopeo or "no space
// left" from mkfs.ext4). On success the temp tree is preserved at
// Result.StagingDir until the caller cleans it up.
func (b *Builder) Build(ctx context.Context, req BuildRequest) (*Result, error) {
	if req.ImageRef == "" {
		return nil, errors.New("oci: ImageRef is required")
	}
	if req.OutPath == "" {
		return nil, errors.New("oci: OutPath is required")
	}
	if req.Tag == "" {
		req.Tag = "latest"
	}
	if err := os.MkdirAll(b.cfg.WorkDir, 0o755); err != nil {
		return nil, fmt.Errorf("oci: mkdir workdir: %w", err)
	}
	staging, err := os.MkdirTemp(b.cfg.WorkDir, "oci-build-*")
	if err != nil {
		return nil, fmt.Errorf("oci: mkdtemp: %w", err)
	}
	ociDir := filepath.Join(staging, "image")
	bundleDir := filepath.Join(staging, "bundle")

	// Stage 1: skopeo copy <ref> oci:<dir>:<tag>
	if err := b.runSkopeo(ctx, req.ImageRef, req.Auth, staging, ociDir, req.Tag); err != nil {
		_ = os.RemoveAll(staging)
		return nil, err
	}
	// Stage 2: umoci unpack --image <dir>:<tag> <bundle>
	if err := b.runUmoci(ctx, ociDir, req.Tag, bundleDir); err != nil {
		_ = os.RemoveAll(staging)
		return nil, err
	}
	// Stage 2.5: inject host-provided files (the in-guest agent + init)
	// into the unpacked rootfs so they land inside the ext4 image. Must
	// run after umoci (the tree exists) and before mkfs (the tree is
	// snapshotted into the image).
	rootfsSrc := filepath.Join(bundleDir, "rootfs")
	if err := injectFiles(rootfsSrc, req.InjectFiles); err != nil {
		_ = os.RemoveAll(staging)
		return nil, err
	}
	// Stage 3: mkfs.ext4 -d <bundle>/rootfs -F <out>
	if err := b.runMkfs(ctx, rootfsSrc, req.OutPath, req.MinSizeMiB); err != nil {
		_ = os.RemoveAll(staging)
		return nil, err
	}
	stat, err := os.Stat(req.OutPath)
	if err != nil {
		_ = os.RemoveAll(staging)
		return nil, fmt.Errorf("oci: stat output: %w", err)
	}
	return &Result{
		RootfsPath: req.OutPath,
		StagingDir: staging,
		SizeBytes:  stat.Size(),
	}, nil
}

// runSkopeo wraps stage 1. The "--insecure-policy" flag bypasses
// skopeo's host signature-policy file — production hosts ship a policy
// that allows-all (signature verification is upstream of this pipeline);
// the flag keeps the daemon working even when /etc/containers/policy.json
// is missing (common on minimal base images).
func (b *Builder) runSkopeo(ctx context.Context, ref string, auth *models.RegistryAuth, staging, ociDir, tag string) error {
	args := []string{"--insecure-policy", "copy"}
	if auth != nil && auth.Username != "" {
		authFile, err := writeSkopeoAuthFile(staging, ref, auth)
		if err != nil {
			return fmt.Errorf("oci: registry credential: %w", err)
		}
		defer os.Remove(authFile)
		args = append(args, "--src-authfile", authFile)
	}
	args = append(args, ref, "oci:"+ociDir+":"+tag)
	return runStage(ctx, "skopeo", b.cfg.SkopeoBin, args)
}

// writeSkopeoAuthFile writes auth as a containers-auth.json file (the format
// skopeo's --src-authfile reads) for the registry ref names, and returns its
// path. The registry key is auth.Server when set, else ref's host.
func writeSkopeoAuthFile(dir, ref string, auth *models.RegistryAuth) (string, error) {
	host := strings.TrimSpace(auth.Server)
	if host == "" {
		host = registryHost(ref)
	}
	body, err := json.Marshal(map[string]any{
		"auths": map[string]any{
			host: map[string]string{
				"auth": base64.StdEncoding.EncodeToString([]byte(auth.Username + ":" + auth.Password)),
			},
		},
	})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// registryHost is the registry a docker:// reference pulls from: its first
// path element when that looks like a host (a dot, a port or localhost),
// else Docker Hub.
func registryHost(ref string) string {
	ref = strings.TrimPrefix(ref, "docker://")
	first, _, found := strings.Cut(ref, "/")
	if found && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return first
	}
	return "docker.io"
}

// runUmoci wraps stage 2. --rootless lets the unpack work without
// elevated privileges (the daemon may or may not have CAP_CHOWN — running
// rootless means even root-owned files in the layer end up owned by the
// daemon's UID, which is fine for an immutable rootfs.ext4 image).
func (b *Builder) runUmoci(ctx context.Context, ociDir, tag, bundleDir string) error {
	args := []string{
		"unpack",
		"--rootless",
		"--image", ociDir + ":" + tag,
		bundleDir,
	}
	return runStage(ctx, "umoci", b.cfg.UmociBin, args)
}

// injectFiles writes each requested file into the unpacked rootfs at
// rootfsSrc. GuestPath is treated as absolute-in-guest, so it is joined
// under rootfsSrc after trimming the leading slash; parent directories
// are created without following symlinks. A GuestPath that escapes the
// rootfs via .. is clamped back under rootfs; existing symlinks in the
// destination path are rejected so an untrusted image cannot redirect an
// injected host file outside the unpacked rootfs tree.
func injectFiles(rootfsSrc string, files []InjectFile) error {
	if len(files) == 0 {
		return nil
	}
	root, err := os.OpenRoot(rootfsSrc)
	if err != nil {
		return fmt.Errorf("oci: inject rootfs %s: %w", rootfsSrc, err)
	}
	defer root.Close()
	for _, f := range files {
		if err := injectFile(root, rootfsSrc, f); err != nil {
			return err
		}
	}
	return nil
}

// injectFile writes one requested file. The folder it goes in stays open
// from the walk's check of it to the write, and every act goes through it.
func injectFile(root *os.Root, rootfsSrc string, f InjectFile) error {
	if f.GuestPath == "" {
		return errors.New("oci: inject file with empty GuestPath")
	}
	dst, dir, name, err := prepareInjectDestination(root, rootfsSrc, f.GuestPath, f.ReplaceExisting)
	if err != nil {
		return err
	}
	defer dir.Close()
	mode := f.Mode
	if mode == 0 {
		mode = 0o644
	}
	var data []byte
	if f.HostPath != "" {
		b, err := os.ReadFile(f.HostPath)
		if err != nil {
			return fmt.Errorf("oci: inject read %s: %w", f.HostPath, err)
		}
		data = b
	} else {
		data = f.Content
	}
	if err := writeInjectFile(dir, name, data, mode, f.ReplaceExisting); err != nil {
		return fmt.Errorf("oci: inject write %s: %w", dst, err)
	}
	return nil
}

// injectBeforeAct, set only by tests, runs between a check and the act it
// guards, and before each check of the walk: before an Lstat ("lstat"), a
// parent folder is made ("mkdir") or opened ("openroot"), an entry is
// removed ("remove"), or a file is opened for writing ("open"). rel is the
// path under the rootfs, except for "open", where it is the name
// writeInjectFile was given. A test uses it to change the tree at that
// moment.
var injectBeforeAct func(act, rel string)

func beforeInjectAct(act, rel string) {
	if injectBeforeAct != nil {
		injectBeforeAct(act, rel)
	}
}

// prepareInjectDestination vets guestPath's place in the rootfs. It returns
// dst, the full path, for errors; dir, the entry's parent folder, held
// open, which the caller closes; and name, the entry's name in dir, for
// writeInjectFile.
//
// The walk goes one folder at a time from root, and acts only through the
// folder it holds: each parent is checked with an Lstat in the folder above
// it, made there if missing, then opened (an os.Root on it) and compared
// with what the Lstat saw. So a folder swapped after its check changes
// nothing the walk does (#2438): the Lstats, the mkdir, the remove and the
// write all land in the folders that were checked. Everything goes through
// an os.Root, so nothing the walk does can leave the rootfs either (#2433).
func prepareInjectDestination(root *os.Root, rootfsSrc, guestPath string, replaceExisting bool) (dst string, dir *os.Root, name string, err error) {
	abs, err := filepath.Abs(rootfsSrc)
	if err != nil {
		return "", nil, "", fmt.Errorf("oci: inject rootfs path %s: %w", rootfsSrc, err)
	}
	rel := strings.TrimPrefix(filepath.Clean("/"+guestPath), "/")
	if rel == "." || rel == "" {
		return "", nil, "", fmt.Errorf("oci: inject path %q resolves to rootfs root", guestPath)
	}
	// The walk's own handle on the rootfs, so the caller closes dir
	// whatever depth the entry is at.
	cur, err := root.OpenRoot(".")
	if err != nil {
		return "", nil, "", fmt.Errorf("oci: inject rootfs %s: %w", abs, err)
	}
	defer func() {
		if err != nil {
			cur.Close()
		}
	}()
	parts := strings.Split(rel, string(os.PathSeparator))
	relDir := ""
	for _, part := range parts[:len(parts)-1] {
		relDir = filepath.Join(relDir, part)
		next, err := openInjectParent(cur, part, relDir, filepath.Join(abs, relDir))
		if err != nil {
			return "", nil, "", err
		}
		cur.Close()
		cur = next
	}
	dst = filepath.Join(abs, rel)
	name = parts[len(parts)-1]
	beforeInjectAct("lstat", rel)
	info, err := cur.Lstat(name)
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return "", nil, "", fmt.Errorf("oci: inject stat %s: %w", dst, err)
	case replaceExisting:
		// Remove removes the entry itself, never a link's target, and
		// removes a directory only when it is empty.
		beforeInjectAct("remove", rel)
		if err = cur.Remove(name); err != nil {
			if info.IsDir() {
				return "", nil, "", fmt.Errorf("oci: inject %s: the image has a directory there that is not empty", dst)
			}
			return "", nil, "", fmt.Errorf("oci: inject replace %s: %w", dst, err)
		}
	case !info.Mode().IsRegular():
		// Written in place, so only over a regular file. Anything else is
		// refused without being opened (#1944): an open for writing waits
		// on a FIFO until a reader comes, which in a build is never, and
		// the create would hold its TAP and admission slots for good; a
		// device node can name one of the host's own devices; a symlink
		// could point the write out of the rootfs.
		return "", nil, "", fmt.Errorf("oci: inject destination %s is %s, not a regular file", dst, entryKind(info.Mode()))
	}
	return dst, cur, name, nil
}

// openInjectParent opens the folder part in cur, making it when it is
// missing, and returns it held open. Only a real folder is taken: a symlink
// or anything else at the name is refused, whether the image had it there
// or it came after the Lstat (a mkdir that finds something there looks
// again, #2438). The folder opened must be the one the Lstat saw: OpenRoot
// follows a symlink that stays inside cur, so a swap between the two would
// otherwise move the walk to another folder.
func openInjectParent(cur *os.Root, part, relDir, dir string) (*os.Root, error) {
	beforeInjectAct("lstat", relDir)
	info, err := cur.Lstat(part)
	if os.IsNotExist(err) {
		beforeInjectAct("mkdir", relDir)
		if err := cur.Mkdir(part, 0o755); err != nil && !os.IsExist(err) {
			return nil, fmt.Errorf("oci: inject mkdir %s: %w", dir, err)
		}
		beforeInjectAct("lstat", relDir)
		info, err = cur.Lstat(part)
	}
	switch {
	case err != nil:
		return nil, fmt.Errorf("oci: inject stat %s: %w", dir, err)
	case info.Mode()&os.ModeSymlink != 0:
		return nil, fmt.Errorf("oci: inject parent %s is a symlink", dir)
	case !info.IsDir():
		return nil, fmt.Errorf("oci: inject parent %s is not a directory", dir)
	}
	beforeInjectAct("openroot", relDir)
	next, err := cur.OpenRoot(part)
	if err != nil {
		return nil, fmt.Errorf("oci: inject open %s: %w", dir, err)
	}
	got, err := next.Stat(".")
	if err == nil && !os.SameFile(info, got) {
		err = errors.New("changed between its check and its open")
	}
	if err != nil {
		next.Close()
		return nil, fmt.Errorf("oci: inject parent %s: %w", dir, err)
	}
	return next, nil
}

// entryKind names what an image has at a path, for the error that refuses
// it.
func entryKind(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "a symlink"
	case m.IsDir():
		return "a directory"
	case m&os.ModeNamedPipe != 0:
		return "a named pipe (FIFO)"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeCharDevice != 0:
		return "a character device"
	case m&os.ModeDevice != 0:
		return "a block device"
	}
	return "an irregular file"
}

// writeInjectFile writes data to rel under root: in a build, the folder the
// walk holds open and the entry's name in it. fresh:
// prepareInjectDestination removed whatever was there, so the file is
// created new, and O_EXCL fails on anything at rel. Otherwise rel is a
// regular file of the image's, or nothing.
//
// The open goes through root, so no name on the way, a parent folder that
// is a symlink included, can take it out of the rootfs. It never waits
// (injectOpenFlags: a FIFO with no reader fails at once instead of
// blocking). It opens only what its Lstat saw, so a change between the two
// cannot redirect the write (#2433). os.Root follows a symlink that stays
// inside it whatever the flags say, so:
//   - nothing there: O_EXCL, which fails on anything put there since and
//     never follows a symlink;
//   - a regular file: no O_CREATE, so the open makes nothing, and the open
//     file must be the one the Lstat saw (os.SameFile);
//   - anything else is refused unopened.
//
// What it opened must be a regular file with one name before it is cut
// short or written: a hard link shares its content with another name in
// the image, or with a file outside it, and an in-place write would change
// that too.
func writeInjectFile(root *os.Root, rel string, data []byte, mode os.FileMode, fresh bool) error {
	flags := os.O_WRONLY | os.O_CREATE | injectOpenFlags
	var seen os.FileInfo
	if fresh {
		flags |= os.O_EXCL
	} else {
		info, err := root.Lstat(rel)
		switch {
		case os.IsNotExist(err):
			flags |= os.O_EXCL
		case err != nil:
			return err
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s is %s, not a regular file", rel, entryKind(info.Mode()))
		default:
			flags &^= os.O_CREATE
			seen = info
		}
	}
	beforeInjectAct("open", rel)
	file, err := root.OpenFile(rel, flags, mode)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	switch {
	case err != nil:
	case !info.Mode().IsRegular():
		err = fmt.Errorf("%s is %s, not a regular file", rel, entryKind(info.Mode()))
	case seen != nil && !os.SameFile(seen, info):
		err = fmt.Errorf("%s changed between its check and its open", rel)
	case injectLinks(info) > 1:
		err = fmt.Errorf("%s is a hard link (%d names), not a file of its own", rel, injectLinks(info))
	}
	// Truncated here, not with O_TRUNC at the open: that would act before
	// the check above.
	if err == nil {
		err = file.Truncate(0)
	}
	if err == nil {
		_, err = file.Write(data)
	}
	// OpenFile honors umask; force the requested mode (the agent must be
	// executable regardless of the daemon's umask). Through the open file,
	// so the path is not looked up again.
	if err == nil {
		err = file.Chmod(mode)
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	return err
}

// runMkfs wraps stage 3. -d copies a directory in as the initial
// contents; -F overwrites without prompting.
//
// We ALWAYS pass an explicit size. Contrary to the older assumption that
// "mkfs.ext4 -d auto-sizes to the minimum", mke2fs (1.43+, including the
// 1.46.5 that ships on the production hosts) refuses to size a new file
// from -d alone — it exits with "The file <out> does not exist and no
// size was specified." That is exactly the template-build failure seen in
// single-node-fc (UC-47..50, UC-80) when MinSizeMiB came through as 0.
//
// The size is the larger of (a) a floor derived from the unpacked rootfs
// plus ext4 metadata/journal + guest write headroom, and (b) the caller's
// MinSizeMiB request. Computing (a) keeps zero-config template builds
// working without forcing every caller to pick a disk size.
func (b *Builder) runMkfs(ctx context.Context, rootfsSrc, outPath string, minSizeMiB int) error {
	sizeMiB, err := ext4SizeMiB(rootfsSrc, minSizeMiB)
	if err != nil {
		return fmt.Errorf("oci: size rootfs %s: %w", rootfsSrc, err)
	}
	if b.cfg.Mkfs != nil {
		if err := b.cfg.Mkfs(ctx, rootfsSrc, outPath, sizeMiB); err != nil {
			return fmt.Errorf("oci: mkfs.ext4: %w", err)
		}
		return nil
	}
	args := []string{
		"-d", rootfsSrc,
		"-F",
		// Pinning the UUID would make build output deterministic, but mkfs
		// doesn't accept a "-U <uuid>" option universally and the runtime
		// driver doesn't rely on the UUID — skip it.
		outPath,
		strconv.Itoa(sizeMiB) + "M",
	}
	return runStage(ctx, "mkfs.ext4", b.cfg.Mkfs4Bin, args)
}

// ext4 overhead constants used to turn the apparent size of the unpacked
// rootfs into an ext4 image size that (a) actually fits the files plus
// filesystem metadata + journal and (b) leaves the guest some room to
// write before it hits ENOSPC on first boot.
const (
	// ext4MetadataNumer/ext4MetadataDenom grow the payload by 50% to cover
	// inode tables, block bitmaps, the journal, and rounding slack. ext4 on
	// a directory-seeded image needs noticeably more than the apparent file
	// bytes; 1.5x is the conservative floor mke2fs itself trends toward.
	ext4MetadataNumer = 3
	ext4MetadataDenom = 2
	// ext4HeadroomMiB is a fixed floor added on top so even a tiny rootfs
	// (e.g. a scratch/alpine template) boots with writable space rather
	// than a filesystem sized to the byte.
	ext4HeadroomMiB = 128
)

// ext4SizeMiB computes the ext4 image size in MiB for the unpacked rootfs
// at src, never returning less than minSizeMiB. It walks the tree summing
// apparent file sizes, applies the metadata multiplier and fixed
// headroom, and rounds up to whole MiB. A symlink or special file
// contributes nothing (we follow nothing; only regular files hold bytes).
func ext4SizeMiB(src string, minSizeMiB int) (int, error) {
	var total int64
	err := filepath.Walk(src, func(_ string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	const miB = 1 << 20
	payloadMiB := int((total*ext4MetadataNumer/ext4MetadataDenom + miB - 1) / miB)
	return max(payloadMiB+ext4HeadroomMiB, minSizeMiB), nil
}

// runStage executes one subprocess with bounded stderr capture, returning
// an error that names the stage so failures in the chain are unambiguous
// from log lines alone.
func runStage(ctx context.Context, label, binary string, args []string) error {
	if binary == "" {
		return fmt.Errorf("oci: %s binary not configured", label)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	tail := newCappedBuffer(stderrTailCap)
	cmd.Stderr = tail
	cmd.Stdout = tail
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("oci: %s %s: %w (stderr: %s)",
			label, strings.Join(args, " "), err, tail.String())
	}
	return nil
}

// cappedBuffer is a head-keep, goroutine-safe writer. Same shape as the
// one in internal/runtime/firecracker/vmm.go but duplicated here so the
// oci package has no import cycle with the runtime package. Tiny; not
// worth a shared util.
type cappedBuffer struct {
	mu    sync.Mutex
	cap   int
	buf   []byte
	dropd int
}

func newCappedBuffer(cap int) *cappedBuffer { return &cappedBuffer{cap: cap} }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) >= b.cap {
		b.dropd += len(p)
		return len(p), nil
	}
	take := len(p)
	if len(b.buf)+take > b.cap {
		take = b.cap - len(b.buf)
		b.dropd += len(p) - take
	}
	b.buf = append(b.buf, p[:take]...)
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dropd == 0 {
		return string(b.buf)
	}
	return fmt.Sprintf("%s\n[... %d more bytes dropped ...]", string(b.buf), b.dropd)
}
