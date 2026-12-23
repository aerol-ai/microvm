package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/imagelist"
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
//
// A release from before the image list has none, so the Verifier refuses
// every digest of it. A cluster still running one when this operator first
// starts would then never make a pod at it again, not to replace a lost
// one, nor in a rollback to it. So the first pass with pinning on records
// the versions the cluster runs (status.ranBeforePinning), once: one of
// those whose release has no list (imagelist.ErrNoList, a 404, not a bad
// or missing signature) gets a record by the digests its tags name then,
// marked noImageList, with a Warning. No other version does: in a managed
// fleet spec.version is not the customer's to trust, and an old release
// set there must not get around the check.
//
// A version that fails is not tried again until a backoff ends (10 s,
// doubling to 5 min), and one pass spends at most Timeout on all of them,
// so a registry or mirror that is down does not hold each pass for a
// minute per version. The pass after the backoff tries again; the cluster
// controller passes every 30 s.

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

// ImagePins pins the release images by digest. Use it by pointer: it keeps
// the failures it backs off from.
type ImagePins struct {
	Resolver ImageResolver
	// Verifier checks each digest's signature before it is recorded; nil
	// records it unchecked.
	Verifier ImageVerifier
	// Timeout bounds one pass's resolves and checks, all versions
	// together; zero is a minute.
	Timeout time.Duration
	// Now is the clock the backoff reads; nil is time.Now.
	Now func() time.Time

	mu sync.Mutex
	// failures are the versions whose pin failed, by pinFailureKey, until
	// one succeeds or the cluster no longer needs the version.
	failures map[string]*pinFailure
}

// pinFailure is a version's last failed pin and when to try again.
type pinFailure struct {
	err   error
	delay time.Duration
	next  time.Time
}

const (
	pinRetryMin = 10 * time.Second
	pinRetryMax = 5 * time.Minute
)

func (p *ImagePins) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// pinFailureKey keys a failure by cluster, registry and version: another
// cluster's credentials, or another registry, may well succeed.
func pinFailureKey(c *v1.AerolCluster, version string) string {
	return c.Namespace + "/" + c.Name + " " + releaseRegistry(c) + " " + version
}

// backingOff is the last failure of key while its backoff runs.
func (p *ImagePins) backingOff(key string, now time.Time) (*pinFailure, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f, ok := p.failures[key]
	if !ok || !now.Before(f.next) {
		return nil, false
	}
	cp := *f
	return &cp, true
}

// failed notes a failed pin of key and starts or doubles its backoff.
func (p *ImagePins) failed(key string, err error, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failures == nil {
		p.failures = map[string]*pinFailure{}
	}
	f, ok := p.failures[key]
	if !ok {
		f = &pinFailure{}
		p.failures[key] = f
	}
	f.delay = min(max(2*f.delay, pinRetryMin), pinRetryMax)
	f.err, f.next = err, now.Add(f.delay)
}

// forget drops c's failures except those of keep's versions: a pin that
// succeeded, or a version the cluster no longer needs.
func (p *ImagePins) forget(c *v1.AerolCluster, keep map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prefix := c.Namespace + "/" + c.Name + " "
	for key := range p.failures {
		if strings.HasPrefix(key, prefix) && !keep[key] {
			delete(p.failures, key)
		}
	}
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

// recordUsable says rec may be used as it is in c: it names every release
// image and, with a verifier, was checked, or its release has no list and
// it names the digests c ran it by before the operator pinned.
func (p *ImagePins) recordUsable(c *v1.AerolCluster, rec *v1.ReleaseImages) bool {
	for _, name := range releaseImageNames {
		if !strings.HasPrefix(rec.Digests[name], "sha256:") {
			return false
		}
	}
	if p.Verifier == nil || rec.SignatureChecked {
		return true
	}
	saved := ranDigests(c, rec.Registry, rec.Version)
	return rec.NoImageList && saved != nil && maps.Equal(saved, rec.Digests)
}

// ranDigests are the digests saved in ranBeforePinning for version, which
// c ran from registry reg before the operator pinned; nil if none were
// saved.
func ranDigests(c *v1.AerolCluster, reg, version string) map[string]string {
	if !ranBeforePinning(c, reg, version) {
		return nil
	}
	for _, d := range c.Status.RanBeforePinning.Digests {
		if d.Version == version {
			return d.Digests
		}
	}
	return nil
}

// saveRanDigests saves rec's digests in ranBeforePinning, once, if rec's
// version and registry are there: the digests that version then runs by
// for good, whatever its tags name later. Called only while c runs the
// version, so they are the digests its tags named while it ran.
func saveRanDigests(c *v1.AerolCluster, rec v1.ReleaseImages) {
	if !ranBeforePinning(c, rec.Registry, rec.Version) || ranDigests(c, rec.Registry, rec.Version) != nil {
		return
	}
	seen := c.Status.RanBeforePinning
	seen.Digests = append(seen.Digests, v1.VersionDigests{Version: rec.Version, Digests: maps.Clone(rec.Digests)})
}

// ranBeforePinning says c ran version from registry reg when the operator
// first pinned. The registry matters as much as the version: a CR editor
// who points spec.images.registry at a registry of their own must not get
// an old version's unchecked exception there.
func ranBeforePinning(c *v1.AerolCluster, reg, version string) bool {
	seen := c.Status.RanBeforePinning
	return seen != nil && seen.Registry == reg && slices.Contains(seen.Versions, version)
}

// versionsRunning are the versions c runs now, as its status says:
// status.version and each node's status.version. Only the operator writes
// status (the API server drops it from a create). An AerolNode's
// annotations, which anyone who may edit AerolNodes can set, are never read
// here. Nor is a rollout's target: the operator copies it from the
// leader's rollout record, which a rollback (spec.version put back) or any
// holder of the admin token sets to another version before a node runs
// it. Counted as running, a pre-list version with no saved digests had its
// tag read and run, unchecked (review round 4, N1). A node that runs the
// target says so in its own status. The one target that counts is that of
// the rollout open when the operator first pinned, while it stays open
// (preListRolloutTarget).
func versionsRunning(c *v1.AerolCluster, nodes []v1.AerolNode) []string {
	return versionSet(nodes, c.Status.Version, preListRolloutTarget(c))
}

// The pre-list rollout exception. A rollout open on the operator's first
// pass with pinning on was ordered before the operator checked lists, and
// the node whose turn came waits for its target's digests: not counted, a
// target with no list stayed refused and the upgrade never ended (review
// round 5, R5-1). So its target counts as running, but only for that one
// stretch: from the first pass while the rollout stays open, with the
// same ID and target. The first pass that sees anything else ends it for
// good (endPreListRollout), so nothing the leader does later brings it
// back. Three rounds of review each found one more path that kept it
// alive (N1: a rollback's target; R6-1: a failed, stopped or restaged
// rollout), so it is a lifetime now, not a list of cases.
//
// What status.rollout can show, from the leader's state and command tables
// (internal/cluster/rollout_state.go), and what each does here:
//
//	staging, running, paused (open; same ID, target): counts
//	staging -> running (all staged), running <-> paused (pause, resume): counts
//	finalizing, finalizing -> finalizing (a migration failed): counts
//	running -> done (all done): ends; done is not open, every node runs it
//	done -> finalizing -> finalized (finalize, migrated): ended at done
//	staging/running -> failed (stage or node failed): ends
//	staging/running/paused -> stopped (stop): ends
//	done/failed/stopped/paused -> rolling-back (rollback): ends; the
//	  target is the previous version now
//	rolling-back -> rolled-back, rolling-back -> failed: ended
//	failed/stopped -> staging (apply the same target: a restage, same ID,
//	  and forward again after a failed rollback): ended, stays ended
//	rolled-back -> staging (apply the same target: a new ID): ends
//	finalized/rolled-back/none -> staging (apply another target: a new
//	  ID): ends
//	no rollout in status: ends. Only a status edit or a restore gets
//	  here: reconcileUpgrade never empties status.rollout, so a leader
//	  that answers with none (down, or new and not caught up) leaves it
//	  as it was, and the exception of a rollout still open stays.
//
// One gap stays, accepted: the operator sees status.rollout once a pass
// (30 s at most), so a fail and a restage between two of its passes are
// never seen, even with the operator up the whole time; nor are they if
// it is down while both happen. It then sees the same ID, target and an
// open state again, and the target still counts. Closing it needs the
// leader's restage count (Attempt), which the rollout API does not show;
// a cluster with this exception runs a leader from before image lists,
// so no change to that API would reach it.
func preListRolloutTarget(c *v1.AerolCluster) string {
	seen, ro := c.Status.RanBeforePinning, c.Status.Rollout
	if seen == nil || seen.RolloutID == "" || ro == nil || !rolloutActive(ro.State) ||
		ro.ID != seen.RolloutID || ro.Target != seen.RolloutTarget {
		return ""
	}
	return ro.Target
}

// endPreListRollout ends the pre-list rollout exception, for good, on the
// first pass where it does not hold: ranBeforePinning loses the rollout's
// ID and target, and nothing writes them again (recordRanBeforePinning
// writes once). Its target stays in the versions, so digests saved while
// it counted still serve a rollback to it.
func endPreListRollout(c *v1.AerolCluster) {
	if seen := c.Status.RanBeforePinning; seen != nil && seen.RolloutID != "" && preListRolloutTarget(c) == "" {
		seen.RolloutID, seen.RolloutTarget = "", ""
	}
}

// versionSet is the sorted set of versions, and of each node's
// status.version, with "" left out.
func versionSet(nodes []v1.AerolNode, versions ...string) []string {
	set := map[string]bool{}
	for _, v := range versions {
		if v != "" {
			set[v] = true
		}
	}
	for _, n := range nodes {
		if n.Status.Version != "" {
			set[n.Status.Version] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// recordRanBeforePinning notes, once, the versions c runs now and the
// registry it runs them from: what ranBeforePinning reads. Not the spec's
// version, unless it runs: an old release put there is not one the cluster
// ran. A cluster that has not run yet (not bootstrapped, no status.version)
// gets an empty record: whatever it runs later, it ran after the operator
// pinned, so it is checked. A rollout's target counts here, only on this
// first pass: the operator was not checking when it was ordered. An open
// rollout is noted too, by ID and target: while it lasts, its target
// counts as running (preListRolloutTarget), so its digests are saved.
func recordRanBeforePinning(c *v1.AerolCluster, nodes []v1.AerolNode, now time.Time) {
	if c.Status.RanBeforePinning != nil {
		return
	}
	seen := &v1.VersionsSeen{Registry: releaseRegistry(c), Time: metav1.NewTime(now)}
	if c.Status.Version != "" || meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) {
		var target string
		if ro := c.Status.Rollout; ro != nil {
			target = ro.Target
			if ro.ID != "" && ro.Target != "" && rolloutActive(ro.State) {
				seen.RolloutID, seen.RolloutTarget = ro.ID, ro.Target
			}
		}
		seen.Versions = versionSet(nodes, c.Status.Version, target)
	}
	c.Status.RanBeforePinning = seen
}

// pin finds version's digests in c's registry and checks each one. They
// come from, first to last: the digests saved in ranBeforePinning, a
// record already made but not checked (made before a verifier was set),
// and only then the tags. A saved or recorded digest is never read again:
// it is what the cluster's pods may already run. A release with no image
// list, of a version c ran from this registry before the operator pinned,
// is recorded unchecked (NoImageList): by its saved digests, or, while c
// still runs it (running), by what its tags name now, which
// pinReleaseImages then saves. Once c no longer runs such a version and
// none were saved, its tags are not trusted, and it is refused.
func (p *ImagePins) pin(ctx context.Context, c *v1.AerolCluster, version string, have *v1.ReleaseImages, logins registry.Logins, running bool) (v1.ReleaseImages, error) {
	rec := v1.ReleaseImages{Version: version, Registry: releaseRegistry(c), Digests: map[string]string{}}
	saved := ranDigests(c, rec.Registry, version)
	for _, name := range releaseImageNames {
		d := saved[name]
		if d == "" && have != nil {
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
			err := p.Verifier.Verify(ctx, image, version, logins)
			if errors.Is(err, imagelist.ErrNoList) && ranBeforePinning(c, rec.Registry, version) {
				if saved == nil && !running {
					return rec, errors.New("its release has no image list, and its digests were not saved while the cluster ran it, so what its tags name now is not trusted; to run it unchecked, set cluster.operator.verifyImageSignatures false")
				}
				rec.NoImageList = true
				return rec, nil
			}
			if err != nil {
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
	if r.Pins != nil {
		// Whether or not this cluster's images are pulled (pullPolicy
		// Never): what runs when the operator starts pinning is what it
		// ran before, and a later spec change must not add to it.
		recordRanBeforePinning(c, nodes, r.Pins.now())
	}
	// Every pass, pinning off too: a rollout that fails or stops while
	// the operator runs tags only must not count once it pins again.
	endPreListRollout(c)
	if r.Pins == nil || !pinsDigests(c) {
		// Records left would still pin pods (clusterImage), to digests
		// nothing keeps current any more. The digests saved in
		// ranBeforePinning stay: turned back on, a version that ran before
		// the operator pinned runs by them again, whatever its tags name.
		had := c.Status.ReleaseImages
		c.Status.ReleaseImages = nil
		if len(had) > 0 || r.Pins != nil {
			r.setCondition(c, CondImagesPinned, metav1.ConditionFalse, "TagsOnly", "release images run by tag: the operator does not pin digests (--pin-image-digests=false) or images.pullPolicy is Never")
		}
		return nil
	}
	versions := pinnedVersions(c, nodes)
	// A version that ran before the operator pinned has its digests saved
	// in ranBeforePinning, once, only while the cluster still runs it: so
	// they are what its tags named while it ran, never what they name by
	// a later rollback.
	running := versionsRunning(c, nodes)
	saveIfRunning := func(rec v1.ReleaseImages) {
		if slices.Contains(running, rec.Version) {
			saveRanDigests(c, rec)
		}
	}
	keep := make([]v1.ReleaseImages, 0, len(versions))
	var logins registry.Logins
	var failed []error
	var unchecked []string
	backoffs := map[string]bool{}
	timeout := r.Pins.Timeout
	if timeout <= 0 {
		timeout = time.Minute
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, version := range versions {
		have := releaseRecord(c, version)
		if have != nil && r.Pins.recordUsable(c, have) {
			saveIfRunning(*have)
			keep = append(keep, *have)
			if !have.SignatureChecked && have.NoImageList {
				unchecked = append(unchecked, version)
			}
			continue
		}
		if have != nil {
			// Not usable, but what pods may already run: kept, so a later
			// check never reads the tag again.
			keep = append(keep, *have)
		}
		key := pinFailureKey(c, version)
		now := r.Pins.now()
		if f, ok := r.Pins.backingOff(key, now); ok {
			backoffs[key] = true
			failed = append(failed, fmt.Errorf("%s: %w (next try in %s)", version, f.err, f.next.Sub(now).Round(time.Second)))
			continue
		}
		if logins == nil {
			var err error
			if logins, err = r.registryLogins(ctx, c); err != nil {
				failed = append(failed, err)
				break
			}
		}
		rec, err := r.Pins.pin(pctx, c, version, have, logins, slices.Contains(running, version))
		if err != nil {
			r.Pins.failed(key, err, r.Pins.now())
			backoffs[key] = true
			failed = append(failed, fmt.Errorf("%s: %w", version, err))
			continue
		}
		if have != nil {
			keep = keep[:len(keep)-1]
		}
		saveIfRunning(rec)
		keep = append(keep, rec)
		if rec.NoImageList {
			unchecked = append(unchecked, version)
			r.event(c, corev1.EventTypeWarning, "ImagesUnchecked", fmt.Sprintf("%s runs %s, unchecked: its release publishes no signed image list, and the cluster ran it before the operator checked lists", version, digestList(rec)))
		} else {
			r.event(c, corev1.EventTypeNormal, "ImagesPinned", fmt.Sprintf("%s runs %s", version, digestList(rec)))
		}
	}
	r.Pins.forget(c, backoffs)
	c.Status.ReleaseImages = keep
	if err := errors.Join(failed...); err != nil {
		msg := "release images not pinned by digest, so nothing runs them: " + err.Error()
		r.setCondition(c, CondImagesPinned, metav1.ConditionFalse, "NotPinned", msg)
		r.event(c, corev1.EventTypeWarning, "ImagesNotPinned", msg)
		return err
	}
	if len(unchecked) > 0 {
		r.setCondition(c, CondImagesPinned, metav1.ConditionTrue, "PinnedUnchecked", "release images run by digest: "+strings.Join(versions, ", ")+
			"; not checked against a signed image list, as their releases publish none: "+strings.Join(unchecked, ", ")+
			" (the cluster ran them, from this registry, before the operator checked lists; no other version or registry without a list runs)")
		return nil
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
	return rec == nil || !r.Pins.recordUsable(c, rec)
}
