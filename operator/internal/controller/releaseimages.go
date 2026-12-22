package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/registry"
)

// Release images by digest (G9, plans/managed-sandbox-plane.md Phase 0).
// A pod that names an image by tag runs whatever the tag names when its
// machine pulls it, and the tag can move: a registry or mirror that was
// broken into, or a mistake, could point v0.7.3 at other code half way
// through a rollout, and every machine pulled it as it came to its turn.
// So the cluster controller reads each release image's tag once per
// version, records the digests in status.releaseImages, and every pod made
// or swapped to that version names tag and digest (registry/aerolvm:v0.7.3@
// sha256:...). The kubelet pulls by the digest; a moved tag changes
// nothing. A version with no record runs nowhere: its rollout does not
// start, and a pod for it waits (fail closed).
//
// The record is kept in status, which only the operator writes (its own
// subresource), and read again after a restart: a record is never resolved
// twice, so one rollout never mixes two digests for one tag. A Verifier,
// when one is set, checks each digest against the release before it is
// recorded: the operator's is internal/imagelist, which reads the
// release's image list signed with the release key, so a digest that tag
// names but the release never pushed is refused.
//
// A cluster whose images are pulled with pullPolicy Never is left on tags:
// its machines run what was loaded onto them (kind, dev builds), and the
// kubelet pulls from no registry whose tag could move.

// CondImagesPinned says whether every version the cluster runs or rolls
// out to has its release images recorded by digest.
const CondImagesPinned = "ImagesPinned"

// releaseImageNames are the release images a version's record holds: all
// three, so a record is whole or absent and no pod falls back to a tag for
// an image the record left out.
var releaseImageNames = []string{"aerolvm", "aerolvm-edge", "aerolvm-runtime"}

// ImageResolver reads which manifest a tag names.
type ImageResolver interface {
	// Digest returns the digest of the manifest ref (registry/name:tag)
	// names, logging in with logins.
	Digest(ctx context.Context, ref string, logins registry.Logins) (string, error)
}

// ImageVerifier checks a release image's signature.
type ImageVerifier interface {
	// Verify checks that image (registry/name@digest) is the one AerolVM's
	// release workflow pushed for version.
	Verify(ctx context.Context, image, version string, logins registry.Logins) error
}

// ImagePins pins the release images by digest.
type ImagePins struct {
	Resolver ImageResolver
	// Verifier checks each digest's signature before it is recorded; nil
	// records it unchecked.
	Verifier ImageVerifier
	// Timeout bounds one version's resolve and check; zero is a minute.
	Timeout time.Duration
}

// releaseRegistry is the cluster's image registry, as ReleaseImage writes it.
func releaseRegistry(c *v1.AerolCluster) string {
	r := strings.TrimRight(c.Spec.Images.Registry, "/")
	if r == "" {
		return defaultRegistry
	}
	return r
}

// pinsDigests says whether c's pods run release images by digest.
func pinsDigests(c *v1.AerolCluster) bool {
	return c.Spec.Images.PullPolicy != corev1.PullNever
}

// releaseRecord is version's record in c's registry, or nil.
func releaseRecord(c *v1.AerolCluster, version string) *v1.ReleaseImages {
	reg := releaseRegistry(c)
	for i := range c.Status.ReleaseImages {
		if r := &c.Status.ReleaseImages[i]; r.Version == version && r.Registry == reg {
			return r
		}
	}
	return nil
}

// clusterImage is name's image at version as c's pods run it: by digest
// when the version has a record.
func clusterImage(c *v1.AerolCluster, name, version string) string {
	digest := ""
	if rec := releaseRecord(c, version); rec != nil {
		digest = rec.Digests[name]
	}
	return ReleaseImage(c.Spec.Images.Registry, name, version, digest)
}

// sameRelease says two images are the same release image, whether either
// names a digest or not: a pod the operator made before it pinned digests
// runs the version already and is not restarted to pin it.
func sameRelease(a, b string) bool {
	strip := func(s string) string {
		if i := strings.IndexByte(s, '@'); i >= 0 {
			return s[:i]
		}
		return s
	}
	return strip(a) == strip(b)
}

// recordUsable says rec may be used as it is: it names every release image
// and, with a verifier, was checked.
func (p *ImagePins) recordUsable(rec *v1.ReleaseImages) bool {
	for _, name := range releaseImageNames {
		if !strings.HasPrefix(rec.Digests[name], "sha256:") {
			return false
		}
	}
	return p.Verifier == nil || rec.SignatureChecked
}

// pin reads version's tags in c's registry and checks each digest. A
// record already made but not checked (made before a verifier was set) has
// its digests checked, never read again: the record stays what the
// cluster's pods may already run.
func (p *ImagePins) pin(ctx context.Context, c *v1.AerolCluster, version string, have *v1.ReleaseImages, logins registry.Logins) (v1.ReleaseImages, error) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rec := v1.ReleaseImages{Version: version, Registry: releaseRegistry(c), Digests: map[string]string{}}
	for _, name := range releaseImageNames {
		d := ""
		if have != nil {
			d = have.Digests[name]
		}
		if !strings.HasPrefix(d, "sha256:") {
			var err error
			if d, err = p.Resolver.Digest(ctx, ReleaseImage(c.Spec.Images.Registry, name, version, ""), logins); err != nil {
				return rec, err
			}
			if !strings.HasPrefix(d, "sha256:") {
				return rec, fmt.Errorf("%s:%s resolved to %q, not a sha256 digest", name, version, d)
			}
		}
		rec.Digests[name] = d
	}
	if p.Verifier != nil {
		for _, name := range releaseImageNames {
			image := rec.Registry + "/" + name + "@" + rec.Digests[name]
			if err := p.Verifier.Verify(ctx, image, version, logins); err != nil {
				return rec, fmt.Errorf("%s: %w", image, err)
			}
		}
		rec.SignatureChecked = true
	}
	return rec, nil
}

// pinnedVersions are the versions c's pods may run: the spec's, the one
// every node runs, the rollout's, and each node's last rollout turn
// (AnnotationAgentVersion, which a pod made again keeps). Sorted, spec's
// first.
func pinnedVersions(c *v1.AerolCluster, nodes []v1.AerolNode) []string {
	set := map[string]bool{}
	add := func(v string) {
		if v != "" && v != c.Spec.Version {
			set[v] = true
		}
	}
	add(c.Status.Version)
	if c.Status.Rollout != nil {
		add(c.Status.Rollout.Target)
	}
	for _, n := range nodes {
		add(n.Annotations[AnnotationAgentVersion])
	}
	out := make([]string, 0, len(set)+1)
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	if c.Spec.Version != "" {
		out = append([]string{c.Spec.Version}, out...)
	}
	return out
}

// registryLogins are the credentials of c's pull secrets, in the cluster's
// namespace. A secret that is not there is skipped: the registry may let
// anyone read, and if it does not, its refusal says more than a missing
// secret would.
func (r *ClusterReconciler) registryLogins(ctx context.Context, c *v1.AerolCluster) (registry.Logins, error) {
	logins := registry.Logins{}
	for _, ref := range c.Spec.Images.PullSecrets {
		var s corev1.Secret
		err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: ref.Name}, &s)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		switch s.Type {
		case corev1.SecretTypeDockerConfigJson:
			err = logins.AddDockerConfig(s.Data[corev1.DockerConfigJsonKey], false)
		case corev1.SecretTypeDockercfg:
			err = logins.AddDockerConfig(s.Data[corev1.DockerConfigKey], true)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("pull secret %s: %w", ref.Name, err)
		}
	}
	return logins, nil
}

// pinReleaseImages records each version c's pods may run by digest, and
// drops the records of versions they no longer may. It sets
// CondImagesPinned; an error names the versions it could not pin, which
// then run nowhere until a later pass pins them.
func (r *ClusterReconciler) pinReleaseImages(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	if r.Pins == nil || !pinsDigests(c) {
		// Records left would still pin pods (clusterImage), to digests
		// nothing keeps current any more.
		had := c.Status.ReleaseImages
		c.Status.ReleaseImages = nil
		if len(had) > 0 || r.Pins != nil {
			r.setCondition(c, CondImagesPinned, metav1.ConditionFalse, "TagsOnly", "release images run by tag: the operator does not pin digests (--pin-image-digests=false) or images.pullPolicy is Never")
		}
		return nil
	}
	versions := pinnedVersions(c, nodes)
	keep := make([]v1.ReleaseImages, 0, len(versions))
	var logins registry.Logins
	var failed []error
	for _, version := range versions {
		have := releaseRecord(c, version)
		if have != nil && r.Pins.recordUsable(have) {
			keep = append(keep, *have)
			continue
		}
		if logins == nil {
			var err error
			if logins, err = r.registryLogins(ctx, c); err != nil {
				failed = append(failed, err)
				break
			}
		}
		rec, err := r.Pins.pin(ctx, c, version, have, logins)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", version, err))
			if have != nil {
				// Not usable, but what pods may already run: kept, so a
				// later check never reads the tag again.
				keep = append(keep, *have)
			}
			continue
		}
		keep = append(keep, rec)
		r.event(c, corev1.EventTypeNormal, "ImagesPinned", fmt.Sprintf("%s runs %s", version, digestList(rec)))
	}
	c.Status.ReleaseImages = keep
	if err := errors.Join(failed...); err != nil {
		msg := "release images not pinned by digest, so nothing runs them: " + err.Error()
		r.setCondition(c, CondImagesPinned, metav1.ConditionFalse, "NotPinned", msg)
		r.event(c, corev1.EventTypeWarning, "ImagesNotPinned", msg)
		return err
	}
	r.setCondition(c, CondImagesPinned, metav1.ConditionTrue, "Pinned", "release images run by digest: "+strings.Join(versions, ", "))
	return nil
}

func digestList(rec v1.ReleaseImages) string {
	parts := make([]string, 0, len(rec.Digests))
	for _, name := range releaseImageNames {
		parts = append(parts, name+"@"+rec.Digests[name])
	}
	return strings.Join(parts, ", ")
}

// awaitsDigests says a pod at version must wait: the operator pins
// digests, and version has no usable record yet.
func (r *NodeReconciler) awaitsDigests(c *v1.AerolCluster, version string) bool {
	if r.Pins == nil || !pinsDigests(c) {
		return false
	}
	rec := releaseRecord(c, version)
	return rec == nil || !r.Pins.recordUsable(rec)
}
