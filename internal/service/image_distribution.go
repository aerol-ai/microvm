package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const defaultAOCRRegistryHost = "aocr.aerol.ai"

// ImageDistributionProvider is the control-plane contract for image
// availability. Providers may verify digests or talk to an external registry
// cache, but the core daemon only needs the resulting placement metadata.
type ImageDistributionProvider interface {
	ClassifyImage(ctx context.Context, image string) (models.ImageDistributionMetadata, error)
}

type defaultImageDistributionProvider struct {
	aocrHost string
}

func newDefaultImageDistributionProvider(aocrHost string) ImageDistributionProvider {
	aocrHost = strings.ToLower(strings.TrimSpace(aocrHost))
	if aocrHost == "" {
		aocrHost = defaultAOCRRegistryHost
	}
	return defaultImageDistributionProvider{aocrHost: aocrHost}
}

func (p defaultImageDistributionProvider) ClassifyImage(_ context.Context, image string) (models.ImageDistributionMetadata, error) {
	image = strings.TrimSpace(image)
	if image == "" {
		return models.ImageDistributionMetadata{}, nil
	}
	if docker.IsLocalOnlyImageRef(image) {
		return models.ImageDistributionMetadata{
			Mode: models.ImageDistributionLocalOnly,
		}, nil
	}
	if host := imageRegistryHost(image); host != "" && host == p.aocrHost {
		return models.ImageDistributionMetadata{
			Mode:        models.ImageDistributionAOCR,
			RegistryRef: image,
		}, nil
	}
	return models.ImageDistributionMetadata{
		Mode:        models.ImageDistributionExternalRegistry,
		RegistryRef: image,
	}, nil
}

// authorizeTenantImageRef refuses the reference forms a user token could use
// to reach an image it does not own without naming it:
//
//   - an image id, which the engine resolves by content (a short prefix is
//     enough), so it reaches any image on the node whatever its name;
//   - a ref into a cluster's own registry paths (`cluster/<id>/...`) other
//     than the caller's own snapshot namespace. The node pulls every path
//     there with the cluster's pull credential, so the ref would fetch
//     another tenant's snapshot, an operator one, a template artifact, a
//     WASM checkpoint or a re-homed private image (auto-import) for anyone
//     who could spell it. Tenants name the original upstream ref; the
//     re-home is server-side only;
//   - a built image under another owner's namespace (Service.BuildImage
//     tags a tenant's builds with its own).
//
// Every check reads the registry name the way the engines and the pull
// credential do (docker.ParseRegistryRepo), so "docker://" in front, or an
// upper-case registry host, changes no answer. A ref with any other
// transport is no registry name and has no namespace to check: whether the
// caller may have it read off the host is a host power, which
// requireRegistryImage asks where the host read happens. All read as not
// found, the answer another owner's snapshot name gets. The equivalent
// spellings of a snapshot's name are covered by the lookup itself
// (docker.EquivalentImageNames). Operator and internal callers are not
// checked: they may start any image.
func authorizeTenantImageRef(owner string, refs ...string) error {
	namespace := snapshotOwnerNamespace(owner)
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		repo, registry := docker.ParseRegistryRepo(ref)
		if !registry {
			continue
		}
		_, name := docker.SplitImageTransport(ref)
		if docker.LooksLikeImageID(name) {
			return fmt.Errorf("%w: image %q (start a snapshot by its name)", store.ErrNotFound, ref)
		}
		if repo.Cluster != nil {
			// Only the caller's own snapshots were ever pushed to its
			// namespace, so that is the one place there its ref may point.
			if snapshotNamespace, snapshot := repo.SnapshotNamespace(); !snapshot || snapshotNamespace != namespace {
				return fmt.Errorf("%w: image %q", store.ErrNotFound, ref)
			}
		}
		if docker.IsBuiltImageRef(name) {
			if built := docker.BuiltImageOwnerNamespace(name); built != "" && built != namespace {
				return fmt.Errorf("%w: image %q", store.ErrNotFound, ref)
			}
		}
	}
	return nil
}

// requireRegistryImage refuses, for a caller without host powers, an image
// that is not pulled from a registry: any transport but the plain name or
// "docker://" ("oci-archive:<file>", "dir:" and the rest), or "docker://"
// around one. The Firecracker cold boot hands a reference to skopeo as
// written, and skopeo runs inside sandboxd, so such a ref reads a file on
// the host as sandboxd's user. Reading the host is a host power, so the
// gate is hostCapable, never scope: a runner bound to every team is
// unscoped and still refused, and so is a rebuild on another node
// (rebuildContext), as for a raw mount.
//
// It is asked where a ref is read off the host, of the ref that is read:
// the Firecracker cold boot's final image and registry ref, after every
// snapshot name is resolved (createFirecrackerSandbox), and a snapshot row
// a later create follows (RegisterSnapshot). A create whose image is
// pulled by its reference (pullsImageByRef) is also asked at intake, so a
// cluster router refuses it before placing it. It reads the ref with
// docker.IsRegistryImageRef alone, never as one of the equivalent
// spellings of a snapshot name: "oci-archive:app.tar" is also a valid
// image name, but skopeo reads it as a file. A WASM module ref
// ("oci://...") or a template's source image is never read this way, so
// those creates are not asked. The answer is not found, the one
// authorizeTenantImageRef gives.
func requireRegistryImage(ctx context.Context, refs ...string) error {
	if hostCapable(ctx) {
		return nil
	}
	for _, ref := range refs {
		if !docker.IsRegistryImageRef(ref) {
			return fmt.Errorf("%w: image %q", store.ErrNotFound, strings.TrimSpace(ref))
		}
	}
	return nil
}

// pullsImageByRef reports a create whose engine pulls its image by its
// reference: a container runtime (the node's default included) or a
// Firecracker cold boot. Not a WASM or isolate create, whose image carries
// a module or bundle ref ("oci://..." among them) its own runtime reads,
// nor a template create, which boots the template and takes the image only
// as the name it was built from.
func pullsImageByRef(req models.CreateSandboxRequest) bool {
	switch strings.TrimSpace(req.Runtime) {
	case models.RuntimeWasm, models.RuntimeIsolate:
		return false
	}
	return strings.TrimSpace(req.TemplateID) == ""
}

// maxSnapshotChain bounds how many snapshots one image reference may pass
// through. A registered snapshot's image may be another snapshot's name;
// eight hops is far past any real use, and the bound ends a loop.
const maxSnapshotChain = 8

// errSnapshotChain is a snapshot whose image names lead back to itself or
// through more than maxSnapshotChain snapshots. Nothing could start it.
var errSnapshotChain = errors.New("snapshot image chain loops or is too long")

// resolveSnapshotChain follows image through the snapshot catalog to the
// image the runtime would start. A name that is a snapshot's, in any
// spelling the engine treats as the same image, resolves to that snapshot's
// image, and that image may in turn be another snapshot's name. Every
// snapshot on the way must be visible to the caller, and for a user token
// every image on the way passes authorizeTenantImageRef. So the artifact
// that would run is authorized, not just the name the caller wrote, however
// many registered names lead to it.
//
// A snapshot's committed image (docker.SnapshotImageTag) named directly is
// reachable only through the snapshot it was committed for. Another
// account's snapshot with the caller's name does not stand in the way: its
// image lives under its own tag, so to this caller the name is an ordinary
// image. Only a snapshot committed before snapshots had tags of their own
// holds the name's tag itself, and that one still answers not found.
//
// It returns the last snapshot reached (nil when image names none) and the
// image to start. A catalog that cannot be read is an error, never "no
// snapshot": a failed lookup must not let a private snapshot's name pass as
// a plain image. stop is a snapshot name the chain must not reach — the one
// being registered — so registration cannot close a loop.
func (s *Service) resolveSnapshotChain(ctx context.Context, image, stop string) (*models.SandboxSnapshot, string, error) {
	owner, scoped := ownerScope(ctx)
	image = strings.TrimSpace(image)
	stopNames := map[string]bool{}
	if stop = strings.TrimSpace(stop); stop != "" {
		for _, name := range docker.EquivalentImageNames(stop) {
			stopNames[name] = true
		}
	}
	var last *models.SandboxSnapshot
	for hops := 0; ; hops++ {
		if scoped {
			if err := authorizeTenantImageRef(owner, image); err != nil {
				return nil, "", err
			}
		}
		names := docker.EquivalentImageNames(image)
		for _, name := range names {
			if stopNames[name] {
				return nil, "", fmt.Errorf("%w: %q leads back to %q", errSnapshotChain, image, stop)
			}
		}
		if scoped && docker.IsBuiltImageRef(image) && docker.BuiltImageOwnerNamespace(image) == "" {
			// A build with no owner in its tag — an operator's, or one
			// made before builds had owners — is anyone's who can guess its
			// Dockerfile, so a user token reaches it only through a
			// snapshot it can see that holds it.
			holders, err := s.store.GetSnapshotsByImage(ctx, names)
			if err != nil {
				return nil, "", err
			}
			if !slices.ContainsFunc(holders, func(holder *models.SandboxSnapshot) bool { return snapshotVisible(ctx, holder) }) {
				return nil, "", fmt.Errorf("%w: image %q", store.ErrNotFound, image)
			}
		}
		if docker.IsSnapshotImageRef(image) {
			snapshot, err := s.snapshotCommittedAs(ctx, names)
			switch {
			case err != nil:
				return nil, "", err
			case snapshot != nil && snapshotResolvableForCreate(ctx, snapshot):
				return snapshot, snapshot.Image, nil
			case snapshot != nil:
				// A committed snapshot the caller may not resolve owns this very
				// tag (a local image that is the owner's bytes). Returning it as
				// a plain image would start that owner's image, so answer
				// not-found — for an unscoped caller too, closing the hijack
				// where naming another tenant's committed tag boots its bytes.
				return nil, "", fmt.Errorf("%w: image %q", store.ErrNotFound, image)
			case scoped:
				return nil, "", fmt.Errorf("%w: image %q", store.ErrNotFound, image)
			}
			return last, image, nil
		}
		snapshot, err := s.store.GetSnapshotByNames(ctx, ownerRefForCreate(ctx), names)
		if errors.Is(err, store.ErrNotFound) {
			// The name is not the caller's snapshot. Before treating it as a
			// plain image, make sure it is not ANOTHER owner's committed-under-
			// its-name image (a legacy pre-tag commit whose Image == name):
			// running that local image would leak another tenant's bytes. The
			// owner-scoped lookup above cannot see that row, so this cross-owner
			// image check restores the guard. New commits use owner-scoped tags,
			// so this only matters for pre-existing legacy rows.
			holders, hErr := s.store.GetSnapshotsByImage(ctx, names)
			if hErr != nil {
				return nil, "", hErr
			}
			for _, h := range holders {
				if h.SourceSandboxID != "" && slices.Contains(names, strings.TrimSpace(h.Image)) && !snapshotResolvableForCreate(ctx, h) {
					return nil, "", fmt.Errorf("%w: image %q", store.ErrNotFound, image)
				}
			}
			return last, image, nil
		}
		if err != nil {
			return nil, "", err
		}
		if !snapshotResolvableForCreate(ctx, snapshot) {
			// An unscoped create must not adopt a tenant's snapshot by name
			// (the #7 hijack), and a user token must not adopt another
			// account's. If that snapshot owns the very image name asked for
			// (a pre-tag commit), answer not-found rather than leak it as a
			// plain image; otherwise treat the name as an ordinary image.
			if snapshot.SourceSandboxID != "" && slices.Contains(names, strings.TrimSpace(snapshot.Image)) {
				return nil, "", fmt.Errorf("%w: image %q", store.ErrNotFound, image)
			}
			return last, image, nil
		}
		if hops == maxSnapshotChain {
			return nil, "", fmt.Errorf("%w: %q", errSnapshotChain, image)
		}
		last = snapshot
		next := strings.TrimSpace(snapshot.Image)
		if next == "" || slices.Contains(docker.EquivalentImageNames(snapshot.Name), next) {
			// A snapshot committed before snapshots had tags of their
			// own, or one registered under its image's own name.
			if next == "" {
				next = image
			}
			return last, next, nil
		}
		image = next
	}
}

// snapshotCommittedAs returns the snapshot whose committed image is any of
// images (spellings of one docker.SnapshotImageTag), or nil. A tag is
// derived from one snapshot's name, so it has exactly one such snapshot;
// other rows naming the same image are registered aliases, which never
// authorize it.
func (s *Service) snapshotCommittedAs(ctx context.Context, images []string) (*models.SandboxSnapshot, error) {
	holders, err := s.store.GetSnapshotsByImage(ctx, images)
	if err != nil {
		return nil, err
	}
	for _, snapshot := range holders {
		if snapshotImageIsOwnedTag(snapshot) {
			return snapshot, nil
		}
	}
	return nil, nil
}

// HoldsCommittedSnapshotImage reports whether this node's catalogue holds the
// snapshot committed under image (a docker.SnapshotImageTag, any spelling). It
// answers for the node, not the caller: whether the caller may start that
// snapshot is still NormalizeCreateImageDistribution's call. The cluster
// create router asks it first so a create for a snapshot this node holds stays
// here, exactly as before, whatever the cluster's snapshot-home index says.
func (s *Service) HoldsCommittedSnapshotImage(ctx context.Context, image string) (bool, error) {
	if s == nil || s.store == nil || !docker.IsSnapshotImageRef(image) {
		return false, nil
	}
	snapshot, err := s.snapshotCommittedAs(ctx, docker.EquivalentImageNames(image))
	return snapshot != nil, err
}

// HoldsSnapshotNamed reports whether this node's catalogue has a snapshot of
// this name in the caller's namespace (any spelling). The cluster create
// router asks it before it sends a create by snapshot name to the snapshot's
// home, since a node holding the row resolves the name itself; the home asks
// it when that create arrives.
func (s *Service) HoldsSnapshotNamed(ctx context.Context, name string) (bool, error) {
	if s == nil || s.store == nil || strings.TrimSpace(name) == "" {
		return false, nil
	}
	_, err := s.getSnapshotAnySpelling(ctx, strings.TrimSpace(name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	default:
		return false, err
	}
}

// NormalizeCreateImageDistribution resolves snapshot aliases and fills the
// create request's image-distribution metadata before placement decisions are
// made. The method is intentionally side-effect free: it does not pull, push,
// or verify image contents; an image_digest is enforced by naming it in the
// image (pinImageDigest), so the runtime's pull checks it. Its result is a
// fixed point: a request it has
// already resolved resolves to itself, so callers that run it twice get the
// same answer and the same authorization.
func (s *Service) NormalizeCreateImageDistribution(ctx context.Context, req *models.CreateSandboxRequest) error {
	if req == nil {
		return nil
	}
	req.Image = strings.TrimSpace(req.Image)
	// A create whose engine pulls its image by reference: a Firecracker
	// cold boot hands these refs to skopeo, and a container engine refuses
	// a transport prefix anyway. Refuse early what the cold boot would
	// refuse, so a cluster router refuses it before placing it. The cold
	// boot still checks the image every snapshot name resolves to.
	if pullsImageByRef(*req) {
		if err := requireRegistryImage(ctx, req.Image, req.ImageRegistryRef); err != nil {
			return err
		}
	}
	// fromRegistry: a node without the snapshot starts its pushed
	// registry copy, so the image is resolved here, not replayed.
	fromRegistry := false

	if s != nil && s.store != nil && req.Image != "" {
		owner, scoped := ownerScope(ctx)
		if scoped {
			if err := authorizeTenantImageRef(owner, req.ImageRegistryRef); err != nil {
				return err
			}
		}
		// A snapshot with no owner (registered by an operator, or older
		// than ownership with its source already gone) is the operator's:
		// nothing records which tenant, if any, may use it.
		var snapshot *models.SandboxSnapshot
		image := req.Image
		var err error
		dist := req.ImageDistribution()
		pushed := dist.Mode == models.ImageDistributionAOCR && dist.RegistryRef != ""
		switch {
		case docker.IsSnapshotImageRef(req.Image):
			// A snapshot's committed image, named by its tag. The tag
			// names one snapshot only, so the snapshot is found by that
			// image, and the caller must be able to see it. A node that
			// does not hold the snapshot starts a pushed snapshot's
			// registry copy (the create was placed or failed over here);
			// a user token's registry ref was checked against its own
			// namespace above.
			snapshot, err = s.snapshotCommittedAs(ctx, docker.EquivalentImageNames(req.Image))
			switch {
			case err != nil:
			case snapshot != nil && !snapshotResolvableForCreate(ctx, snapshot):
				err = fmt.Errorf("%w: image %q", store.ErrNotFound, req.Image)
			case snapshot != nil:
				image = snapshot.Image
			case pushed:
				fromRegistry = true
			case scoped:
				err = fmt.Errorf("%w: image %q", store.ErrNotFound, req.Image)
			}
		case !isStoredSpecReplay(ctx):
			// A failover recreate replays an image its first create
			// already resolved, so names are not looked up again: on this
			// node a name may belong to a snapshot the sandbox never asked
			// for.
			snapshot, image, err = s.resolveSnapshotChain(ctx, req.Image, "")
		}
		switch {
		case err != nil:
			return err
		case fromRegistry:
			req.Image = dist.RegistryRef
		case snapshot != nil:
			// The last snapshot in the chain is the one whose image runs,
			// so its distribution metadata is the one that places it.
			req.Image = image
			if req.ImageDistribution().IsZero() {
				req.ApplyImageDistribution(snapshot.ImageDistribution())
			}
			if meta := req.ImageDistribution(); meta.Mode == models.ImageDistributionAOCR {
				ref := strings.TrimSpace(meta.RegistryRef)
				if ref == "" {
					ref = strings.TrimSpace(req.Image)
				}
				if ref != "" {
					if err := validateClusterArtifactRefArch(ref, hostSnapshotArch()); err != nil {
						return err
					}
				}
			}
		case s.snapshotPusher != nil:
			// Cross-node snapshot lookup: a peer node took the snapshot,
			// pushed it under the deterministic AOCR namespace, but the
			// local store has never seen the row (we don't replicate
			// snapshot rows through the FSM). Construct the canonical
			// AOCR ref and let the docker pull act as the existence
			// check. Only applies to bare identifiers — anything that
			// looks like a registry ref or a local-only build tag goes
			// through the normal classifier below.
			//
			// With no row there is no owner to check, so the ref itself
			// carries the authorization: a user token's ref is built in its
			// own owner's namespace, where only its own snapshots were ever
			// pushed. An operator or internal caller (a failover recreate
			// replaying a stored spec) trusts the AOCR ref the spec already
			// resolved, which can be in any namespace.
			// snapshotAOCRRef always appends `:latest`, so a cross-node
			// snapshot name must be a bare identifier with no tag/digest of
			// its own — otherwise we'd build a double-tagged ref like
			// `snapshots/alpine:3.20:latest` that Docker rejects as
			// "invalid reference format". A tagged ref (e.g. `alpine:3.20`)
			// is a plain base image, not a snapshot, so fall through to the
			// classifier below.
			//
			// The pull is also the only existence check, so a snapshot
			// deleted on its own node stays resolvable here until that
			// node's push worker retires the registry copy (DeleteSnapshot
			// records the obligation with the row delete; the worker
			// removes the manifest by digest, retrying every tick until it
			// lands). The window is bounded by that retry loop, not closed.
			if IsBareSnapshotName(req.Image) {
				dest := s.snapshotPusher.DestRefFor(owner, req.Image)
				if meta := req.ImageDistribution(); !scoped && meta.Mode == models.ImageDistributionAOCR && meta.RegistryRef != "" {
					dest = meta.RegistryRef
				}
				if dest != "" {
					if err := validateClusterArtifactRefArch(dest, hostSnapshotArch()); err != nil {
						return err
					}
					req.Image = dest
					if req.ImageDistribution().IsZero() {
						req.ApplyImageDistribution(models.ImageDistributionMetadata{
							Mode:        models.ImageDistributionAOCR,
							RegistryRef: dest,
						})
					}
				}
			}
		}
	}

	meta := req.ImageDistribution()
	if meta.IsZero() {
		classified, err := s.imageDistributionProvider().ClassifyImage(ctx, req.Image)
		if err != nil {
			return err
		}
		meta = classified
	}
	if meta.Mode == models.ImageDistributionAOCR && meta.RegistryRef != "" {
		if err := validateClusterArtifactRefArch(meta.RegistryRef, hostSnapshotArch()); err != nil {
			return err
		}
	}
	normalized, err := normalizeImageDistributionMetadata(req.Image, meta)
	if err != nil {
		return err
	}
	req.ApplyImageDistribution(normalized)
	// A failover recreate starts the image its first create stored. A spec
	// stored since digests were enforced already names its digest, so a
	// replay has nothing to pin; one stored before carries a caller's
	// digest nothing ever checked (an image id, another platform's
	// manifest), and pinning it now would fail the pull and lose a sandbox
	// that ran fine. The one image a replay resolves itself is a pushed
	// snapshot's registry copy, and its digest is the one AerolVM pushed
	// it under, so that copy is pinned.
	if isStoredSpecReplay(ctx) && !fromRegistry {
		return nil
	}
	// Last, so the registry ref above keeps the caller's tagged name and
	// the image the runtime pulls is the one the digest names.
	if err := pinImageDigest(req); err != nil {
		if !isStoredSpecReplay(ctx) {
			return err
		}
		// An intake rule: a replay is never refused for a digest that
		// cannot hold; the copy starts as the first create started it.
		if s != nil && s.logger != nil {
			s.logger.Warn("failover recreate: image_digest not applied", "image", req.Image, "error", err)
		}
	}
	return nil
}

func (s *Service) normalizeSnapshotImageDistribution(ctx context.Context, snapshot *models.SandboxSnapshot, forceLocal bool) error {
	if s != nil && s.testNormalizeSnapshotErr != nil {
		return s.testNormalizeSnapshotErr
	}
	if snapshot == nil {
		return nil
	}
	snapshot.Image = strings.TrimSpace(snapshot.Image)
	meta := snapshot.ImageDistribution()
	if forceLocal {
		meta.Mode = models.ImageDistributionLocalOnly
		meta.RegistryRef = ""
	}
	if meta.IsZero() {
		classified, err := s.imageDistributionProvider().ClassifyImage(ctx, snapshot.Image)
		if err != nil {
			return err
		}
		meta = classified
	}
	normalized, err := normalizeImageDistributionMetadata(snapshot.Image, meta)
	if err != nil {
		return err
	}
	snapshot.ApplyImageDistribution(normalized)
	return nil
}

func (s *Service) imageDistributionProvider() ImageDistributionProvider {
	if s != nil && s.images != nil {
		return s.images
	}
	return newDefaultImageDistributionProvider("")
}

func normalizeImageDistributionMetadata(image string, meta models.ImageDistributionMetadata) (models.ImageDistributionMetadata, error) {
	mode, err := models.NormalizeImageDistributionMode(meta.Mode)
	if err != nil {
		return models.ImageDistributionMetadata{}, err
	}
	meta.Mode = mode
	meta.Digest = strings.TrimSpace(meta.Digest)
	meta.RegistryRef = strings.TrimSpace(meta.RegistryRef)
	if meta.Mode == "" && strings.TrimSpace(image) != "" {
		meta.Mode = models.ImageDistributionExternalRegistry
	}
	if (meta.Mode == models.ImageDistributionExternalRegistry || meta.Mode == models.ImageDistributionAOCR) && meta.RegistryRef == "" {
		meta.RegistryRef = strings.TrimSpace(image)
	}
	return meta, nil
}

// ImageRequiresLocalPlacement reports a create that must run on the node
// receiving it, because its image exists only there. A pushed snapshot's
// committed image is the exception: a node without it starts the registry
// copy instead (see NormalizeCreateImageDistribution).
func ImageRequiresLocalPlacement(req models.CreateSandboxRequest) bool {
	if req.ImageDistributionMode == models.ImageDistributionLocalOnly {
		return true
	}
	if !docker.IsLocalOnlyImageRef(req.Image) {
		return false
	}
	pushed := req.ImageDistributionMode == models.ImageDistributionAOCR && strings.TrimSpace(req.ImageRegistryRef) != ""
	return !(pushed && docker.IsSnapshotImageRef(req.Image))
}

// IsBareSnapshotName reports an image that can only be a snapshot name a node
// without the snapshot's row resolves across the cluster: no registry host,
// no tag or digest, and not a local-only ref (a build or a committed snapshot
// tag, which the cluster create router routes by their own keys).
func IsBareSnapshotName(image string) bool {
	image = strings.TrimSpace(image)
	return image != "" && imageRegistryHost(image) == "" && !docker.IsLocalOnlyImageRef(image) && !imageRefHasTagOrDigest(image)
}

// imageRefHasTagOrDigest reports whether image carries an explicit `:tag` or
// `@digest`. It inspects only the final path component so a registry host port
// (e.g. `host:5000/repo`) is not mistaken for a tag.
func imageRefHasTagOrDigest(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return false
	}
	if strings.Contains(image, "@") {
		return true
	}
	last := image
	if idx := strings.LastIndex(image, "/"); idx >= 0 {
		last = image[idx+1:]
	}
	return strings.Contains(last, ":")
}

func imageRegistryHost(image string) string {
	image = strings.TrimSpace(image)
	if image == "" {
		return ""
	}
	if _, after, ok := strings.Cut(image, "://"); ok {
		image = after
	}
	first, _, ok := strings.Cut(image, "/")
	if !ok {
		return ""
	}
	first = strings.ToLower(strings.TrimSpace(first))
	if first == "localhost" || strings.Contains(first, ".") || strings.Contains(first, ":") {
		return first
	}
	return ""
}
