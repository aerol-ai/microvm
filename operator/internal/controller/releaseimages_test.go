package controller

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/operator/internal/imagelist"
	"github.com/aerol-ai/microvm/operator/internal/registry"
)

// fakeDigest is a stable sha256 digest for s.
func fakeDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// fakeResolver answers Digest from tags (ref -> digest); a ref it lacks
// is not found.
type fakeResolver struct {
	mu     sync.Mutex
	tags   map[string]string
	calls  []string
	logins []registry.Logins
}

func (f *fakeResolver) Digest(_ context.Context, ref string, l registry.Logins) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ref)
	f.logins = append(f.logins, l)
	d, ok := f.tags[ref]
	if !ok {
		return "", fmt.Errorf("%s: not found", ref)
	}
	return d, nil
}

// tag points registry/name:version at a digest for every release image;
// salt stands for a tag moved to other bytes.
func (f *fakeResolver) tag(reg, version, salt string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tags == nil {
		f.tags = map[string]string{}
	}
	for _, name := range releaseImageNames {
		ref := reg + "/" + name + ":" + version
		f.tags[ref] = fakeDigest(ref + salt)
	}
}

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeVerifier fails the images in bad (registry/name@digest), and every
// image of a version in noList as a release with no image list does.
type fakeVerifier struct {
	calls  []string
	bad    map[string]bool
	noList map[string]bool
}

func (f *fakeVerifier) Verify(_ context.Context, image, version string, _ registry.Logins) error {
	f.calls = append(f.calls, image+" "+version)
	if f.noList[version] {
		return fmt.Errorf("%w: image list: GET https://example/%s/release-images.json: 404 Not Found", imagelist.ErrNoList, version)
	}
	if f.bad[image] {
		return errors.New("no signature by the release workflow at " + version)
	}
	return nil
}

// The operator's verifier is the one the cluster controller takes.
var _ ImageVerifier = (*imagelist.Verifier)(nil)

const testRegistry = "registry.example/aerol"

// testClock is a clock a test moves, for ImagePins.Now.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock { return &testClock{t: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)} }

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func pinnedRecord(version, salt string) v1.ReleaseImages {
	rec := v1.ReleaseImages{Version: version, Registry: testRegistry, Digests: map[string]string{}}
	for _, name := range releaseImageNames {
		ref := testRegistry + "/" + name + ":" + version
		rec.Digests[name] = fakeDigest(ref + salt)
	}
	return rec
}

func drainEvents(r record.EventRecorder) string {
	ch := r.(*record.FakeRecorder).Events
	var out []string
	for {
		select {
		case e := <-ch:
			out = append(out, e)
		default:
			return strings.Join(out, "\n")
		}
	}
}

// A version's tags are read once: every later pass, and every pod, uses
// what was recorded, so a tag moved after that changes nothing.
func TestPinReleaseImagesOncePerVersion(t *testing.T) {
	r, _, _ := clusterRig(t, bootstrapped(testCluster()))
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	r.Pins = &ImagePins{Resolver: res}
	c := reconcileCluster(t, r)
	want := []v1.ReleaseImages{pinnedRecord("v0.7.2", "")}
	if fmt.Sprint(c.Status.ReleaseImages) != fmt.Sprint(want) {
		t.Fatalf("records = %+v, want %+v", c.Status.ReleaseImages, want)
	}
	if res.count() != 3 || !slices.Contains(res.calls, testRegistry+"/aerolvm-runtime:v0.7.2") {
		t.Fatalf("resolved %v", res.calls)
	}
	if !meta.IsStatusConditionTrue(c.Status.Conditions, CondImagesPinned) {
		t.Fatalf("conditions = %+v", c.Status.Conditions)
	}
	if ev := drainEvents(r.Recorder); !strings.Contains(ev, "Normal ImagesPinned v0.7.2 runs aerolvm@sha256:") {
		t.Fatalf("events:\n%s", ev)
	}

	res.tag(testRegistry, "v0.7.2", "moved")
	c = reconcileCluster(t, r)
	if fmt.Sprint(c.Status.ReleaseImages) != fmt.Sprint(want) || res.count() != 3 {
		t.Fatalf("a moved tag was read again: records %+v, calls %v", c.Status.ReleaseImages, res.calls)
	}
}

// Fail closed: a version whose tags cannot be read gets no record, the
// condition says why, and its rollout does not start. Once they can be
// read, it does.
func TestUpgradeWaitsForPinnedImages(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	clk := newTestClock()
	r.Pins = &ImagePins{Resolver: res, Now: clk.now}
	reconcileCluster(t, r) // makes the nodes
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		list.Items[i].Status.State, list.Items[i].Status.Version = v1.StateServing, "v0.7.1"
		if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
	drainEvents(r.Recorder)
	got := reconcileCluster(t, r)
	if len(api.applied) != 0 {
		t.Fatalf("applied %v before v0.7.2 was pinned", api.applied)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "v0.7.2: ") {
		t.Fatalf("condition = %+v", cond)
	}
	ev := drainEvents(r.Recorder)
	for _, want := range []string{"Warning ImagesNotPinned", "Warning UpgradeNotStarted the upgrade from v0.7.1 to v0.7.2 waits until v0.7.2's release images are pinned by digest"} {
		if !strings.Contains(ev, want) {
			t.Fatalf("no %q in events:\n%s", want, ev)
		}
	}
	if releaseRecord(got, "v0.7.2") != nil {
		t.Fatal("a record for a version whose tags could not be read")
	}

	res.tag(testRegistry, "v0.7.2", "")
	clk.add(pinRetryMin) // the failure's backoff
	got = reconcileCluster(t, r)
	if strings.Join(api.applied, ",") != "v0.7.2" {
		t.Fatalf("applied = %v", api.applied)
	}
	if releaseRecord(got, "v0.7.2") == nil || releaseRecord(got, "v0.7.1") == nil {
		t.Fatalf("records = %+v", got.Status.ReleaseImages)
	}
	if !meta.IsStatusConditionTrue(got.Status.Conditions, CondImagesPinned) {
		t.Fatalf("conditions = %+v", got.Status.Conditions)
	}
}

// The running version fails the check (a bad signature, not a release with
// no list: TestClusterOnAPreListReleaseStillHeals), the target passes. The
// rollout needs only the target's record, so it starts, and the condition
// names the old version, which gets no record.
func TestUpgradeStartsWhenOnlyTheRunningVersionFailsTheCheck(t *testing.T) {
	c := bootstrapped(testCluster())
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	res.tag(testRegistry, "v0.7.2", "")
	ver := &fakeVerifier{bad: map[string]bool{testRegistry + "/aerolvm@" + pinnedRecord("v0.7.1", "").Digests["aerolvm"]: true}}
	r.Pins = &ImagePins{Resolver: res, Verifier: ver}
	reconcileCluster(t, r) // makes the nodes
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		list.Items[i].Status.State, list.Items[i].Status.Version = v1.StateServing, "v0.7.1"
		if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
	got := reconcileCluster(t, r)
	if strings.Join(api.applied, ",") != "v0.7.2" {
		t.Fatalf("applied = %v, want the rollout to v0.7.2 started", api.applied)
	}
	if releaseRecord(got, "v0.7.2") == nil || releaseRecord(got, "v0.7.1") != nil {
		t.Fatalf("records = %+v, want v0.7.2's only", got.Status.ReleaseImages)
	}
	// The pass after: the running version is in status, and fails.
	got = reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "v0.7.1: ") || strings.Contains(cond.Message, "v0.7.2: ") {
		t.Fatalf("condition = %+v, want False naming v0.7.1 only", cond)
	}
	if releaseRecord(got, "v0.7.2") == nil || releaseRecord(got, "v0.7.1") != nil {
		t.Fatalf("records = %+v, want v0.7.2's only", got.Status.ReleaseImages)
	}
}

// The versions held: the spec's first, then the running one, the
// rollout's and each node's last turn, once each.
func TestPinnedVersions(t *testing.T) {
	c := testCluster()
	c.Status.Version = "v0.7.1"
	c.Status.Rollout = &v1.RolloutStatus{Target: "v0.7.2"}
	n1, n2, n3 := *node("a", v1.RoleWorker, "general", "z-a"), *node("b", v1.RoleWorker, "general", "z-a"), *node("c", v1.RoleServer, "", "z-a")
	n1.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.0"}
	n2.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.1"}
	got := pinnedVersions(c, []v1.AerolNode{n1, n2, n3})
	if want := []string{"v0.7.2", "v0.7.0", "v0.7.1"}; !slices.Equal(got, want) {
		t.Fatalf("pinnedVersions = %v, want %v", got, want)
	}
	c.Spec.Version = ""
	if got := pinnedVersions(c, nil); !slices.Equal(got, []string{"v0.7.1", "v0.7.2"}) {
		t.Fatalf("no spec version: %v", got)
	}
}

// Records of versions no pod may run go, and so do those of a registry the
// cluster left: the new registry's tags are read afresh.
func TestPinReleaseImagesDropsWhatNothingRuns(t *testing.T) {
	c := bootstrapped(testCluster())
	stale := pinnedRecord("v0.6.9", "")
	other := pinnedRecord("v0.7.2", "")
	other.Registry = "old.example/aerol"
	c.Status.ReleaseImages = []v1.ReleaseImages{stale, other, pinnedRecord("v0.7.2", "")}
	r, _, cl := clusterRig(t, c)
	res := &fakeResolver{}
	r.Pins = &ImagePins{Resolver: res}
	got := reconcileCluster(t, r)
	if fmt.Sprint(got.Status.ReleaseImages) != fmt.Sprint([]v1.ReleaseImages{pinnedRecord("v0.7.2", "")}) || res.count() != 0 {
		t.Fatalf("records = %+v, calls %v", got.Status.ReleaseImages, res.calls)
	}

	got.Spec.Images.Registry = "mirror.bank.example/aerolvm/"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	res.tag("mirror.bank.example/aerolvm", "v0.7.2", "")
	got = reconcileCluster(t, r)
	if len(got.Status.ReleaseImages) != 1 || got.Status.ReleaseImages[0].Registry != "mirror.bank.example/aerolvm" || res.count() != 3 {
		t.Fatalf("records = %+v, calls %v", got.Status.ReleaseImages, res.calls)
	}
	if img := clusterImage(got, "aerolvm", "v0.7.2"); !strings.HasPrefix(img, "mirror.bank.example/aerolvm/aerolvm:v0.7.2@sha256:") {
		t.Fatalf("image = %s", img)
	}
}

// The registry is read with the cluster's pull secrets, as the kubelet
// pulls with them; one that is not there, or not a docker config, is
// passed over.
func TestPinReleaseImagesLogsInWithPullSecrets(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Images.PullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}, {Name: "gone"}, {Name: "opaque"}, {Name: "legacy"}}
	auth := base64.StdEncoding.EncodeToString([]byte("bank:s3cret"))
	secrets := []client.Object{
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "regcred", Namespace: testNS}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: []byte(`{"auths":{"registry.example":{"auth":"` + auth + `"}}}`)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "opaque", Namespace: testNS}, Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"x": []byte("y")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: testNS}, Type: corev1.SecretTypeDockercfg,
			Data: map[string][]byte{corev1.DockerConfigKey: []byte(`{"other.example":{"username":"u","password":"p"}}`)}},
	}
	r, _, cl := clusterRig(t, c, secrets...)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	r.Pins = &ImagePins{Resolver: res}
	reconcileCluster(t, r)
	want := registry.Logins{"registry.example": {Username: "bank", Password: "s3cret"}, "other.example": {Username: "u", Password: "p"}}
	if len(res.logins) == 0 || fmt.Sprint(res.logins[0]) != fmt.Sprint(want) {
		t.Fatalf("logins = %v, want %v", res.logins, want)
	}

	// A pull secret that cannot be read stops the pin, and says which.
	var s corev1.Secret
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "regcred"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data[corev1.DockerConfigJsonKey] = []byte(`{`)
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	got := reconcileCluster(t, r) // v0.7.2 stays pinned: its record is kept
	if releaseRecord(got, "v0.7.2") == nil {
		t.Fatal("a pinned version lost its record")
	}
	got.Spec.Version = "v0.7.3"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned); cond == nil || !strings.Contains(cond.Message, "pull secret regcred") {
		t.Fatalf("condition = %+v", cond)
	}
}

// A pull secret the API server will not give is an error, not a skip.
func TestRegistryLoginsReadError(t *testing.T) {
	c := testCluster()
	c.Spec.Images.PullSecrets = []corev1.LocalObjectReference{{Name: "regcred"}}
	cl := newFakeClientWith(t, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Secret); ok {
			return errors.New("forbidden")
		}
		return cl.Get(ctx, key, obj, opts...)
	}}, c)
	r := &ClusterReconciler{Client: cl, Recorder: record.NewFakeRecorder(10), Pins: &ImagePins{Resolver: &fakeResolver{}}}
	if err := r.pinReleaseImages(context.Background(), c, nil); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("pinReleaseImages = %v", err)
	}
	if releaseRecord(c, "v0.7.2") != nil {
		t.Fatal("pinned with no logins")
	}
}

// With a verifier, each digest's signature is checked before it is
// recorded, for the exact version; a record made before there was one is
// checked, never read from the tags again.
func TestPinReleaseImagesChecksSignatures(t *testing.T) {
	ver := &fakeVerifier{}
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	pins := &ImagePins{Resolver: res, Verifier: ver}
	r, _, _ := clusterRig(t, bootstrapped(testCluster()))
	r.Pins = pins
	c := reconcileCluster(t, r)
	rec := releaseRecord(c, "v0.7.2")
	if rec == nil || !rec.SignatureChecked || len(ver.calls) != 3 {
		t.Fatalf("record %+v, checks %v", rec, ver.calls)
	}
	if want := testRegistry + "/aerolvm-edge@" + rec.Digests["aerolvm-edge"] + " v0.7.2"; !slices.Contains(ver.calls, want) {
		t.Fatalf("checks %v, want %s", ver.calls, want)
	}

	// A record from before the verifier: its digests are checked as they
	// are, even with the tag moved since.
	old := bootstrapped(testCluster())
	old.Status.ReleaseImages = []v1.ReleaseImages{pinnedRecord("v0.7.2", "")}
	r, _, _ = clusterRig(t, old)
	res = &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "moved")
	ver = &fakeVerifier{bad: map[string]bool{testRegistry + "/aerolvm@" + pinnedRecord("v0.7.2", "").Digests["aerolvm"]: true}}
	clk := newTestClock()
	r.Pins = &ImagePins{Resolver: res, Verifier: ver, Now: clk.now}
	c = reconcileCluster(t, r)
	rec = releaseRecord(c, "v0.7.2")
	if rec == nil || rec.SignatureChecked || res.count() != 0 {
		t.Fatalf("record %+v, resolved %v", rec, res.calls)
	}
	if r.Pins.recordUsable(c, rec) {
		t.Fatal("a record whose check failed is usable")
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondImagesPinned); cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "no signature by the release workflow at v0.7.2") {
		t.Fatalf("condition = %+v", cond)
	}
	ver.bad = nil
	clk.add(pinRetryMin) // the failure's backoff
	c = reconcileCluster(t, r)
	if rec = releaseRecord(c, "v0.7.2"); rec == nil || !rec.SignatureChecked || rec.Digests["aerolvm"] != pinnedRecord("v0.7.2", "").Digests["aerolvm"] {
		t.Fatalf("record %+v", rec)
	}
}

// Pinning off, or images that are never pulled: pods run tags, and no
// record is left to pin them to stale digests.
func TestTagsOnly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pins   bool
		policy corev1.PullPolicy
	}{
		{"pull policy Never", true, corev1.PullNever},
		{"pinning off", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := bootstrapped(testCluster())
			c.Spec.Images.PullPolicy = tc.policy
			c.Status.ReleaseImages = []v1.ReleaseImages{pinnedRecord("v0.7.2", "")}
			r, _, _ := clusterRig(t, c)
			res := &fakeResolver{}
			if tc.pins {
				r.Pins = &ImagePins{Resolver: res}
			}
			got := reconcileCluster(t, r)
			if len(got.Status.ReleaseImages) != 0 || res.count() != 0 {
				t.Fatalf("records %+v, calls %v", got.Status.ReleaseImages, res.calls)
			}
			if cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned); cond == nil || cond.Reason != "TagsOnly" {
				t.Fatalf("condition = %+v", cond)
			}
			if img := clusterImage(got, "aerolvm", "v0.7.2"); img != testRegistry+"/aerolvm:v0.7.2" {
				t.Fatalf("image = %s", img)
			}
			if (&NodeReconciler{Pins: r.Pins}).awaitsDigests(got, "v0.7.2") {
				t.Fatal("a pod waits for digests that are never pinned")
			}
		})
	}
}

func TestPinRefusesWhatIsNotADigest(t *testing.T) {
	c := testCluster()
	res := &fakeResolver{tags: map[string]string{}}
	res.tag(testRegistry, "v0.7.2", "")
	res.tags[testRegistry+"/aerolvm-edge:v0.7.2"] = "md5:abc"
	if _, err := (&ImagePins{Resolver: res}).pin(context.Background(), c, "v0.7.2", nil, nil, false); err == nil || !strings.Contains(err.Error(), "not a sha256 digest") {
		t.Fatalf("pin = %v", err)
	}
}

func TestRecordUsableAndSameRelease(t *testing.T) {
	whole := pinnedRecord("v1", "")
	part := pinnedRecord("v1", "")
	delete(part.Digests, "aerolvm-runtime")
	checked := pinnedRecord("v1", "")
	checked.SignatureChecked = true
	noList := pinnedRecord("v1", "")
	noList.NoImageList = true
	ranV1 := testCluster()
	ranV1.Status.RanBeforePinning = &v1.VersionsSeen{Versions: []string{"v0", "v1"}, Registry: testRegistry,
		Digests: []v1.VersionDigests{{Version: "v1", Digests: maps.Clone(noList.Digests)}}}
	// v1 ran, but its digests were never saved (review round 3).
	ranUnsaved := testCluster()
	ranUnsaved.Status.RanBeforePinning = &v1.VersionsSeen{Versions: []string{"v1"}, Registry: testRegistry}
	// v1's tag moved: a record of what it names now is not what ran.
	moved := pinnedRecord("v1", "moved")
	moved.NoImageList = true
	ranOther := testCluster()
	ranOther.Status.RanBeforePinning = &v1.VersionsSeen{Versions: []string{"v0"}, Registry: testRegistry}
	// v1 ran, but from another registry (review P2-R2).
	ranElsewhere := testCluster()
	ranElsewhere.Status.RanBeforePinning = &v1.VersionsSeen{Versions: []string{"v1"}, Registry: "mirror.example/aerol"}
	for _, tc := range []struct {
		name     string
		rec      v1.ReleaseImages
		c        *v1.AerolCluster
		verifier bool
		want     bool
	}{
		{"whole, no verifier", whole, testCluster(), false, true},
		{"an image missing", part, testCluster(), false, false},
		{"unchecked, verifier", whole, testCluster(), true, false},
		{"checked, verifier", checked, testCluster(), true, true},
		// A release with no image list runs only where the cluster ran it
		// before the operator pinned.
		{"no list, ran before", noList, ranV1, true, true},
		{"no list, another version ran before", noList, ranOther, true, false},
		{"no list, nothing recorded", noList, testCluster(), true, false},
		{"no list, ran before from another registry", noList, ranElsewhere, true, false},
		{"no list, ran before, no digests saved", noList, ranUnsaved, true, false},
		{"no list, ran before, not the saved digests", moved, ranV1, true, false},
		// Ran before, but the record does not say its release has no list
		// (made before a verifier was set): checked like any other.
		{"unchecked, ran before", whole, ranV1, true, false},
	} {
		p := &ImagePins{}
		if tc.verifier {
			p.Verifier = &fakeVerifier{}
		}
		if got := p.recordUsable(tc.c, &tc.rec); got != tc.want {
			t.Errorf("%s: recordUsable = %v", tc.name, got)
		}
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"r/aerolvm:v1", "r/aerolvm:v1@sha256:ab", true},
		{"r/aerolvm:v1@sha256:cd", "r/aerolvm:v1@sha256:ab", true},
		{"r/aerolvm:v1", "r/aerolvm:v2@sha256:ab", false},
		{"other/aerolvm:v1", "r/aerolvm:v1", false},
	} {
		if got := sameRelease(tc.a, tc.b); got != tc.want {
			t.Errorf("sameRelease(%s, %s) = %v", tc.a, tc.b, got)
		}
	}
	if releaseRegistry(&v1.AerolCluster{}) != "ghcr.io/aerol-ai" {
		t.Fatal("default registry")
	}
}

// A pod is not made for a version whose images are not pinned; once they
// are, every release image in it names its digest.
func TestNodePodWaitsForPinnedImages(t *testing.T) {
	c := bootstrapped(testCluster())
	n := node("prod-general-wwwww", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.r.Pins = &ImagePins{Resolver: &fakeResolver{}}
	if res := g.reconcile(n.Name); res.RequeueAfter == 0 {
		t.Fatal("no requeue while waiting")
	}
	if g.pod(testWorkerNS, n.Name) != nil {
		t.Fatal("a pod made before its images were pinned")
	}
	if st := g.node(n.Name).Status; st.State != v1.StatePending || !strings.Contains(st.Reason, "pin v0.7.2's release images") {
		t.Fatalf("status = %s: %s", st.State, st.Reason)
	}
	pinVersions(t, g.cl, "v0.7.2")
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	if p == nil {
		t.Fatal("no pod once pinned")
	}
	rec := pinnedRecord("v0.7.2", "")
	for i, name := range []string{"aerolvm-runtime", "aerolvm", "aerolvm-edge"} {
		if want := testRegistry + "/" + name + ":v0.7.2@" + rec.Digests[name]; p.Spec.Containers[i].Image != want {
			t.Fatalf("container %d = %s, want %s", i, p.Spec.Containers[i].Image, want)
		}
	}
	for _, ic := range p.Spec.InitContainers {
		if strings.Contains(ic.Image, "/aerolvm:") && !strings.Contains(ic.Image, "@sha256:") {
			t.Fatalf("init container %s runs a tag: %s", ic.Name, ic.Image)
		}
	}
}

// pinVersions records versions in the cluster's status, as the cluster
// controller does.
func pinVersions(t *testing.T, cl client.Client, versions ...string) {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		c.Status.ReleaseImages = append(c.Status.ReleaseImages, pinnedRecord(v, ""))
	}
	if err := cl.Status().Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
}

// A swap waits for its version's digests, then pulls and runs them. A pod
// already on the version, by tag, is not restarted to pin it.
func TestNodeSwapRunsPinnedImages(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Status.ReleaseImages = []v1.ReleaseImages{pinnedRecord("v0.7.2", "")}
	n := node("prod-general-sssss", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.r.Pins = &ImagePins{Resolver: &fakeResolver{}}
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	g.running(p, "m1", true)
	g.api.nodes[n.Name] = aerolapi.Node{Alive: true}
	cur := g.node(n.Name)
	cur.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.3"}
	if err := g.cl.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}

	if res := g.reconcile(n.Name); res.RequeueAfter == 0 || res.RequeueAfter > prePullPoll {
		t.Fatalf("requeue %v while waiting for digests", res.RequeueAfter)
	}
	if len(g.pullPods(testWorkerNS, n.Name)) != 0 || !strings.HasSuffix(agentImage(g, n.Name), ":v0.7.2@"+pinnedRecord("v0.7.2", "").Digests["aerolvm"]) {
		t.Fatalf("moved before v0.7.3 was pinned: pulls %d, agent %s", len(g.pullPods(testWorkerNS, n.Name)), agentImage(g, n.Name))
	}

	pinVersions(t, g.cl, "v0.7.3")
	g.reconcile(n.Name)
	pulls := g.pullPods(testWorkerNS, n.Name)
	if len(pulls) != 1 {
		t.Fatalf("%d pull pods", len(pulls))
	}
	rec := pinnedRecord("v0.7.3", "")
	for _, ctr := range pulls[0].Spec.Containers {
		if !strings.Contains(ctr.Image, ":v0.7.3@sha256:") {
			t.Fatalf("pull pod pulls %s by tag", ctr.Image)
		}
	}
	g.pulled(testWorkerNS, n.Name)
	g.reconcile(n.Name)
	p = g.pod(testWorkerNS, n.Name)
	if p.Spec.Containers[1].Image != testRegistry+"/aerolvm:v0.7.3@"+rec.Digests["aerolvm"] ||
		p.Spec.Containers[2].Image != testRegistry+"/aerolvm-edge:v0.7.3@"+rec.Digests["aerolvm-edge"] {
		t.Fatalf("swapped to %s, %s", p.Spec.Containers[1].Image, p.Spec.Containers[2].Image)
	}

	// The pod made before the operator pinned digests: on its version by
	// tag, it stays as it is.
	p.Spec.Containers[1].Image = testRegistry + "/aerolvm:v0.7.3"
	if err := g.cl.Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	g.reconcile(n.Name)
	if got := agentImage(g, n.Name); got != testRegistry+"/aerolvm:v0.7.3" || len(g.pullPods(testWorkerNS, n.Name)) != 0 {
		t.Fatalf("a pod on its version was moved to pin it: %s", got)
	}
}
