package controller

import (
	"context"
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
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/registry"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// serveVersion puts every node of the cluster on version, as their agents
// report it.
func serveVersion(t *testing.T, cl client.Client, version string) {
	t.Helper()
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		list.Items[i].Status.State, list.Items[i].Status.Version = v1.StateServing, version
		if err := cl.Status().Update(context.Background(), &list.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
}

// setSpecVersion sets the cluster's spec.version, as a helm upgrade, a
// helm rollback or a managed fleet's control plane does.
func setSpecVersion(t *testing.T, cl client.Client, version string) {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Version = version
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
}

// A cluster on a release from before signed image lists (every cluster
// before this operator) takes the operator through a plain helm upgrade,
// with both checks on by default. Its version has no image list, but the
// cluster ran it before the operator checked lists: it gets a record by
// digest, unchecked, with a Warning, and a lost pod is made again. (The
// review's TestReviewClusterOnAPreListReleaseStillHeals, made real.)
func TestClusterOnAPreListReleaseStillHeals(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Status.Version = "v0.7.2" // running, and spec.version: a release with no list
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	ver := &fakeVerifier{noList: map[string]bool{"v0.7.2": true}}
	pins := &ImagePins{Resolver: res, Verifier: ver}
	r, _, _ := clusterRig(t, c)
	r.Pins = pins
	c = reconcileCluster(t, r)

	if got := c.Status.RanBeforePinning; got == nil || !slices.Equal(got.Versions, []string{"v0.7.2"}) {
		t.Fatalf("ranBeforePinning = %+v, want v0.7.2", got)
	}
	want := pinnedRecord("v0.7.2", "")
	want.NoImageList = true
	if rec := releaseRecord(c, "v0.7.2"); rec == nil || fmt.Sprint(*rec) != fmt.Sprint(want) {
		t.Fatalf("record = %+v, want %+v", rec, want)
	}
	cond := meta.FindStatusCondition(c.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "PinnedUnchecked" || !strings.Contains(cond.Message, "publish none: v0.7.2") {
		t.Fatalf("condition = %+v", cond)
	}
	if ev := drainEvents(r.Recorder); !strings.Contains(ev, "Warning ImagesUnchecked v0.7.2 runs aerolvm@sha256:") {
		t.Fatalf("events:\n%s", ev)
	}

	// A worker whose pod is gone (drained, reclaimed): the node controller
	// makes it again, by the recorded digests.
	n := node("prod-general-hhhhh", v1.RoleWorker, "general", "z-a")
	g := newNodeRig(t, c, n, machine("m1"))
	g.r.Pins = pins
	g.reconcile(n.Name)
	p := g.pod(testWorkerNS, n.Name)
	if p == nil {
		st := g.node(n.Name).Status
		t.Fatalf("a cluster already running v0.7.2 cannot replace a lost pod after the operator upgrade: %s: %s", st.State, st.Reason)
	}
	if img := testRegistry + "/aerolvm:v0.7.2@" + want.Digests["aerolvm"]; p.Spec.Containers[1].Image != img {
		t.Fatalf("agent image = %s, want %s", p.Spec.Containers[1].Image, img)
	}

	// The record is used as it is: no check again at each pass.
	calls := len(ver.calls)
	c = reconcileCluster(t, r)
	if len(ver.calls) != calls || res.count() != 3 {
		t.Fatalf("checked again: %d checks, %d resolves", len(ver.calls)-calls, res.count())
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondImagesPinned); cond == nil || cond.Reason != "PinnedUnchecked" {
		t.Fatalf("condition = %+v", cond)
	}
}

// Only a version the cluster ran before the operator checked lists may run
// without one. An old release put in spec.version later (in a managed
// fleet, by its control plane) is refused like any unsigned version: no
// record, no rollout, no pod. Its tags may name anything.
func TestAnOldReleaseNeverRunHereIsRefused(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2, which has a list
	c.Status.Version = "v0.7.2"
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	res.tag(testRegistry, "v0.7.0", "")
	ver := &fakeVerifier{noList: map[string]bool{"v0.7.0": true}}
	r.Pins = &ImagePins{Resolver: res, Verifier: ver}
	first := reconcileCluster(t, r) // makes the nodes
	seen := first.Status.RanBeforePinning
	if seen == nil || !slices.Equal(seen.Versions, []string{"v0.7.2"}) {
		t.Fatalf("ranBeforePinning = %+v", seen)
	}
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	drainEvents(r.Recorder)

	setSpecVersion(t, cl, "v0.7.0")
	got := reconcileCluster(t, r)
	if len(api.applied) != 0 {
		t.Fatalf("applied %v: a rollout to an old release the cluster never ran", api.applied)
	}
	if releaseRecord(got, "v0.7.0") != nil {
		t.Fatalf("records = %+v", got.Status.ReleaseImages)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "v0.7.0: ") || !strings.Contains(cond.Message, "publishes no signed image list") {
		t.Fatalf("condition = %+v", cond)
	}
	if ev := drainEvents(r.Recorder); !strings.Contains(ev, "Warning UpgradeNotStarted the upgrade from v0.7.2 to v0.7.0 waits") {
		t.Fatalf("events:\n%s", ev)
	}
	// Written once: the spec change did not add to it.
	if after := got.Status.RanBeforePinning; after == nil || !slices.Equal(after.Versions, seen.Versions) || !after.Time.Equal(&seen.Time) {
		t.Fatalf("ranBeforePinning changed: %+v, was %+v", after, seen)
	}
	// Nor does a pod at it get made.
	n := node("prod-general-ooooo", v1.RoleWorker, "general", "z-a")
	n.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.0"}
	g := newNodeRig(t, got, n, machine("m1"))
	g.r.Pins = r.Pins
	g.reconcile(n.Name)
	if g.pod(testWorkerNS, n.Name) != nil {
		t.Fatal("a pod made at an old release the cluster never ran")
	}
}

// The first upgrade from a release with no list, and the rollback to it:
// the target is checked, and the old version, which the cluster ran
// before, keeps its unchecked record, so the rollback can start.
func TestRollbackToAPreListReleaseTheClusterRan(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	c.Status.Version = "v0.7.1"      // running: a release with no list
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	res.tag(testRegistry, "v0.7.2", "")
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}}
	reconcileCluster(t, r) // makes the nodes
	serveVersion(t, cl, "v0.7.1")
	got := reconcileCluster(t, r)
	if !slices.Contains(api.applied, "v0.7.2") || slices.Contains(api.applied, "v0.7.1") {
		t.Fatalf("applied = %v, want the upgrade to v0.7.2", api.applied)
	}
	if rec := releaseRecord(got, "v0.7.2"); rec == nil || !rec.SignatureChecked {
		t.Fatalf("v0.7.2's record = %+v, want checked", rec)
	}
	if rec := releaseRecord(got, "v0.7.1"); rec == nil || !rec.NoImageList {
		t.Fatalf("v0.7.1's record = %+v, want unchecked (no list)", rec)
	}

	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	setSpecVersion(t, cl, "v0.7.1")
	reconcileCluster(t, r)
	if last := api.applied[len(api.applied)-1]; last != "v0.7.1" {
		t.Fatalf("applied = %v, want the rollback to v0.7.1", api.applied)
	}
}

// Review P2-R2, P3s round 3: a pre-list version runs by the digests its
// tags named while the cluster ran it, saved in ranBeforePinning. Once the
// upgrade off it finishes, its record goes, but the saved digests stay: a
// rollback after the old tag moved (the attack the check is about) runs
// them, and never reads the tag again.
func TestRollbackToAPreListReleaseUsesTheDigestsItRan(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	c.Status.Version = "v0.7.1"      // running: a release with no list
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	res.tag(testRegistry, "v0.7.2", "")
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}}
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.1")
	ran := releaseRecord(reconcileCluster(t, r), "v0.7.1")
	if ran == nil || !ran.NoImageList {
		t.Fatalf("v0.7.1's record = %+v, want unchecked (no list)", ran)
	}

	serveVersion(t, cl, "v0.7.2")
	// The rollout is done: every node's last turn is v0.7.2, so no node
	// and no status field names v0.7.1 any more.
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		n := &list.Items[i]
		if n.Annotations == nil {
			n.Annotations = map[string]string{}
		}
		n.Annotations[AnnotationAgentVersion] = "v0.7.2"
		if err := cl.Update(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	reconcileCluster(t, r)
	got := reconcileCluster(t, r)
	if v := pinnedVersions(got, list.Items); slices.Contains(v, "v0.7.1") {
		t.Fatalf("pinned versions %v still name v0.7.1: the test does not reach the drop", v)
	}
	if saved := ranDigests(got, testRegistry, "v0.7.1"); !maps.Equal(saved, ran.Digests) {
		t.Fatalf("after the upgrade, v0.7.1's saved digests = %v, want the ones it ran: %v", saved, ran.Digests)
	}

	res.tag(testRegistry, "v0.7.1", "moved") // someone moves the old tag
	calls := res.count()
	setSpecVersion(t, cl, "v0.7.1")
	got = reconcileCluster(t, r)
	if last := api.applied[len(api.applied)-1]; last != "v0.7.1" {
		t.Fatalf("applied = %v, want the rollback to v0.7.1", api.applied)
	}
	if rec := releaseRecord(got, "v0.7.1"); rec == nil || fmt.Sprint(*rec) != fmt.Sprint(*ran) {
		t.Fatalf("the rollback runs %+v, want the digests the cluster ran: %+v", rec, *ran)
	}
	if want := testRegistry + "/aerolvm:v0.7.1@" + ran.Digests["aerolvm"]; clusterImage(got, "aerolvm", "v0.7.1") != want {
		t.Fatalf("rollback image = %s, want %s", clusterImage(got, "aerolvm", "v0.7.1"), want)
	}
	if res.count() != calls {
		t.Fatalf("the rollback read tags again: %v", res.calls[calls:])
	}
}

// Review P2-R2: the pre-list exception is the registry's as much as the
// version's. A CR editor (in a managed fleet, the customer, whom
// spec.version is not trusted from either) who points spec.images.registry
// at a registry of their own gets no unchecked record for the old version
// there, so no pod runs what that registry's tag names. Back on the
// registry the cluster ran it from, the record it ran is still there.
func TestAnotherRegistryForAPreListVersionIsRefused(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.1"
	c.Status.Version = "v0.7.1" // running: a release with no list
	r, _, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	res.tag("evil.example/aerol", "v0.7.1", "evil")
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}}
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.1")
	ran := releaseRecord(reconcileCluster(t, r), "v0.7.1")
	if ran == nil || !ran.NoImageList {
		t.Fatalf("v0.7.1's record = %+v, want unchecked (no list)", ran)
	}

	setRegistry := func(reg string) *v1.AerolCluster {
		t.Helper()
		var cur v1.AerolCluster
		if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod"}, &cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Images.Registry = reg
		if err := cl.Update(context.Background(), &cur); err != nil {
			t.Fatal(err)
		}
		return reconcileCluster(t, r)
	}
	got := setRegistry("evil.example/aerol")
	if rec := releaseRecord(got, "v0.7.1"); rec != nil && r.Pins.recordUsable(got, rec) {
		t.Fatalf("v0.7.1 from a registry the cluster never ran it from is usable, unchecked: %s (noImageList=%v)", clusterImage(got, "aerolvm", "v0.7.1"), rec.NoImageList)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned); cond == nil || cond.Status != metav1.ConditionFalse {
		t.Fatalf("condition = %+v, want not pinned", cond)
	}

	got = setRegistry(testRegistry)
	if rec := releaseRecord(got, "v0.7.1"); rec == nil || fmt.Sprint(*rec) != fmt.Sprint(*ran) || !r.Pins.recordUsable(got, rec) {
		t.Fatalf("back on %s, v0.7.1's record = %+v, want the one it ran: %+v", testRegistry, rec, *ran)
	}
}

// updateCluster edits the cluster's spec, as a helm upgrade does.
func updateCluster(t *testing.T, cl client.Client, edit func(*v1.AerolCluster)) {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	edit(&c)
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
}

// finishRollout puts every node on version, as their agents report it,
// with version as each one's last rollout turn: no node or status field
// names the version before it any more.
func finishRollout(t *testing.T, cl client.Client, version string) {
	t.Helper()
	serveVersion(t, cl, version)
	var list v1.AerolNodeList
	if err := cl.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	for i := range list.Items {
		n := &list.Items[i]
		if n.Annotations == nil {
			n.Annotations = map[string]string{}
		}
		n.Annotations[AnnotationAgentVersion] = version
		if err := cl.Update(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
}

// Review round 3 (P3): the tags-only path (images.pullPolicy Never, or an
// operator run with --pin-image-digests=false) clears status.releaseImages.
// The digests a pre-list version ran by live in ranBeforePinning, which it
// does not clear: turned back on, a rollback after the old tag moved runs
// them.
func TestTagsOnlyForAWhileKeepsTheSavedDigests(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	c.Status.Version = "v0.7.1"      // running: a release with no list
	r, _, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.1", "")
	res.tag(testRegistry, "v0.7.2", "")
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}}
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.1")
	ran := releaseRecord(reconcileCluster(t, r), "v0.7.1")
	if ran == nil {
		t.Fatal("no v0.7.1 record")
	}
	finishRollout(t, cl, "v0.7.2")
	reconcileCluster(t, r)

	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Images.PullPolicy = corev1.PullNever })
	if got := reconcileCluster(t, r); len(got.Status.ReleaseImages) != 0 || ranDigests(got, testRegistry, "v0.7.1") == nil {
		t.Fatalf("tags only: records %v, saved digests %v; want no records, the saved digests kept", got.Status.ReleaseImages, got.Status.RanBeforePinning)
	}
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Images.PullPolicy = corev1.PullIfNotPresent })
	reconcileCluster(t, r)

	res.tag(testRegistry, "v0.7.1", "moved")
	calls := res.count()
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.1" })
	got := reconcileCluster(t, r)
	rec := releaseRecord(got, "v0.7.1")
	if rec == nil || !maps.Equal(rec.Digests, ran.Digests) || !r.Pins.recordUsable(got, rec) {
		t.Fatalf("after a tags-only spell, the rollback to v0.7.1 runs %+v, want the digests the cluster ran: %v", rec, ran.Digests)
	}
	if res.count() != calls {
		t.Fatalf("the rollback read tags again: %v", res.calls[calls:])
	}
}

// Review round 3 (P3): a version in ranBeforePinning whose digests were
// never saved (its first pin failed while it ran, then the cluster moved
// on) is refused at rollback, with a condition that says why and how to
// run it anyway. What its tag names by then is never trusted.
func TestNoSavedDigestsRefusesTheRollback(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	c.Status.Version = "v0.7.1"
	r, _, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "") // v0.7.1's tags cannot be read yet
	clk := newTestClock()
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}, Now: clk.now}
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.1")
	got := reconcileCluster(t, r)
	if releaseRecord(got, "v0.7.1") != nil {
		t.Fatal("v0.7.1 got a record; the test wants none")
	}
	finishRollout(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	clk.add(time.Hour) // past any backoff

	res.tag(testRegistry, "v0.7.1", "moved") // readable for the first time now
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.1" })
	got = reconcileCluster(t, r)
	if rec := releaseRecord(got, "v0.7.1"); rec != nil && r.Pins.recordUsable(got, rec) {
		t.Fatalf("v0.7.1, never pinned while it ran, is usable unchecked from its tag at rollback time: %s", clusterImage(got, "aerolvm", "v0.7.1"))
	}
	if ranDigests(got, testRegistry, "v0.7.1") != nil {
		t.Fatal("digests saved for v0.7.1 while the cluster did not run it")
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "v0.7.1: its release has no image list, and its digests were not saved while the cluster ran it") ||
		!strings.Contains(cond.Message, "verifyImageSignatures false") {
		t.Fatalf("condition = %+v", cond)
	}
}

// Review round 4 (N1): status.rollout.target is not "running". The
// operator copies it from the leader's rollout record, which a rollback
// (spec.version put back while the upgrade's rollout is open) sets to the
// previous version, and which any holder of the admin token can set too.
// Here every node runs v0.7.2, and v0.7.1 ran before pinning with no
// digests saved (its pins failed while it ran). A rollback record that
// names v0.7.1 must not get its tag read and run, unchecked.
func TestRollbackTargetIsNotARunningVersion(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.2"
	c.Status.Version = "v0.7.2"
	c.Status.RanBeforePinning = &v1.VersionsSeen{Versions: []string{"v0.7.1"}, Registry: testRegistry} // no digests saved
	r, api, cl := clusterRig(t, c)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	clk := newTestClock()
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}, Now: clk.now}
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)

	res.tag(testRegistry, "v0.7.1", "moved")
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.1" })
	api.rollout = &upgradewire.Rollout{ID: "ro-1", TargetVersion: "v0.7.2", PreviousVersion: "v0.7.1",
		Direction: upgradewire.DirectionRollback, State: upgradewire.StateRollingBack}
	reconcileCluster(t, r) // writes status.rollout.target = v0.7.1
	clk.add(time.Hour)     // past any backoff
	got := reconcileCluster(t, r)
	if got.Status.Rollout == nil || got.Status.Rollout.Target != "v0.7.1" {
		t.Fatalf("status.rollout = %+v, want the rollback's target v0.7.1", got.Status.Rollout)
	}
	if running := versionsRunning(got, nil); slices.Contains(running, "v0.7.1") {
		t.Fatalf("versionsRunning = %v counts the rollout target", running)
	}
	if rec := releaseRecord(got, "v0.7.1"); rec != nil && r.Pins.recordUsable(got, rec) {
		t.Fatalf("no node runs v0.7.1 and none of its digests were saved, yet the rollback record makes it run unchecked by its tag: %s", clusterImage(got, "aerolvm", "v0.7.1"))
	}
	if ranDigests(got, testRegistry, "v0.7.1") != nil {
		t.Fatal("digests saved for v0.7.1 from its moved tag")
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "v0.7.1: its release has no image list, and its digests were not saved while the cluster ran it") {
		t.Fatalf("condition = %+v", cond)
	}
}

// Review round 5 (R5-1): the operator is upgraded while a rollout the old
// operator started, to a release with no image list (every release before
// signed lists), is open and no node runs its target yet: the old operator
// marked the first node's turn but had not swapped its pod. With the target
// not counted as running and no digests saved, the version was refused,
// the node's pod waited for digests that never came, and the upgrade never
// ended. The open rollout, saved in ranBeforePinning on the first pass,
// counts while it lasts.
func TestInFlightPreListUpgradeOrderedBeforeTheOperatorUpgrade(t *testing.T) {
	ctx := context.Background()
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.2"
	r, api, cl := clusterRig(t, c) // the old operator: no pins
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.3" })
	reconcileCluster(t, r)
	if strings.Join(api.applied, ",") != "v0.7.3" {
		t.Fatalf("applied = %v, want v0.7.3", api.applied)
	}
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.3", PreviousVersion: "v0.7.2", Nodes: []upgradewire.RolloutNode{
			{NodeID: "prod-server-1", State: upgradewire.NodeUpgrading, Operator: true},
			{NodeID: "prod-server-2", State: upgradewire.NodeStaged, Operator: true},
		}}
	reconcileCluster(t, r) // status.rollout = r1 to v0.7.3; prod-server-1's turn marked

	// The operator upgrade: pinning and the list check on, by default.
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	res.tag(testRegistry, "v0.7.3", "")
	clk := newTestClock()
	pins := &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.2": true, "v0.7.3": true}}, Now: clk.now}
	r.Pins = pins
	got := reconcileCluster(t, r)
	seen := got.Status.RanBeforePinning
	if seen == nil || !slices.Contains(seen.Versions, "v0.7.3") || seen.RolloutID != "r1" || seen.RolloutTarget != "v0.7.3" {
		t.Fatalf("ranBeforePinning = %+v, want v0.7.3 and the open rollout r1 to it", seen)
	}
	rec := releaseRecord(got, "v0.7.3")
	if rec == nil || !rec.NoImageList || !pins.recordUsable(got, rec) {
		t.Fatalf("the open upgrade to v0.7.3 is stuck: record %+v; conditions %+v", rec, got.Status.Conditions)
	}
	if (&NodeReconciler{Pins: pins}).awaitsDigests(got, "v0.7.3") {
		t.Fatal("prod-server-1's pod waits for v0.7.3's digests")
	}
	if !maps.Equal(ranDigests(got, testRegistry, "v0.7.3"), rec.Digests) {
		t.Fatalf("v0.7.3's digests not saved while its rollout ran: %+v", got.Status.RanBeforePinning)
	}

	// A node reports v0.7.3: it runs, and still heals once the rollout
	// record is gone.
	var s1 v1.AerolNode
	if err := cl.Get(ctx, client.ObjectKey{Namespace: testNS, Name: "prod-server-1"}, &s1); err != nil {
		t.Fatal(err)
	}
	s1.Status.Version = "v0.7.3"
	if err := cl.Status().Update(ctx, &s1); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Hour)
	got = reconcileCluster(t, r)
	if rec := releaseRecord(got, "v0.7.3"); rec == nil || !pins.recordUsable(got, rec) {
		t.Fatalf("with a node on v0.7.3 it does not heal: %+v", rec)
	}
}

// The pre-list rollout exception's whole lifetime, over every state and
// move of the leader's rollout tables (internal/cluster/rollout_state.go;
// the list is next to preListRolloutTarget). Each case is the rollout the
// operator's first pass sees, then what later passes see, in order, each
// with whether the target counts. Once it stops counting it is ended for
// good: ranBeforePinning loses the rollout, and no later state, restage or
// reused ID brings it back.
func TestPreListRolloutLifetime(t *testing.T) {
	const up, back = "v0.7.3", "v0.7.2" // a rollback's target is the version before
	ro := func(id, state, target string) *v1.RolloutStatus {
		return &v1.RolloutStatus{ID: id, State: state, Target: target}
	}
	type step struct {
		ro     *v1.RolloutStatus
		counts bool
	}
	const (
		staging, running, paused, done = upgradewire.StateStaging, upgradewire.StateRunning, upgradewire.StatePaused, upgradewire.StateDone
		failed, stopped                = upgradewire.StateFailed, upgradewire.StateStopped
		finalizing, finalized          = upgradewire.StateFinalizing, upgradewire.StateFinalized
		rollingBack, rolledBack        = upgradewire.StateRollingBack, upgradewire.StateRolledBack
	)
	for _, tc := range []struct {
		name  string
		never bool // the cluster never ran: not bootstrapped, no status.version
		first *v1.RolloutStatus
		then  []step
	}{
		{"staging, then running (all staged)", false, ro("r1", staging, up),
			[]step{{ro("r1", running, up), true}}},
		{"pause and resume", false, ro("r1", running, up),
			[]step{{ro("r1", paused, up), true}, {ro("r1", running, up), true}}},
		{"an operator restart: the same status again", false, ro("r1", running, up),
			[]step{{ro("r1", running, up), true}, {ro("r1", running, up), true}}},
		{"all done, then finalize and migrated", false, ro("r1", running, up),
			[]step{{ro("r1", done, up), false}, {ro("r1", finalizing, up), false}, {ro("r1", finalized, up), false}}},
		{"finalizing on the first pass, a migration fails, then migrated", false, ro("r1", finalizing, up),
			[]step{{ro("r1", finalizing, up), true}, {ro("r1", finalized, up), false}}},
		{"stage failed, then restaged (apply the same target)", false, ro("r1", staging, up),
			[]step{{ro("r1", failed, up), false}, {ro("r1", staging, up), false}, {ro("r1", running, up), false}}},
		{"node failed, then restaged", false, ro("r1", running, up),
			[]step{{ro("r1", failed, up), false}, {ro("r1", staging, up), false}, {ro("r1", running, up), false}}},
		{"stopped while staging", false, ro("r1", staging, up),
			[]step{{ro("r1", stopped, up), false}, {ro("r1", staging, up), false}}},
		{"stopped while running, then restaged", false, ro("r1", running, up),
			[]step{{ro("r1", stopped, up), false}, {ro("r1", staging, up), false}}},
		{"rollback from paused, then rolled back", false, ro("r1", paused, up),
			[]step{{ro("r1", rollingBack, back), false}, {ro("r1", rolledBack, back), false}}},
		{"rollback from done", false, ro("r1", running, up),
			[]step{{ro("r1", done, up), false}, {ro("r1", rollingBack, back), false}}},
		{"failed, rollback fails too, restaged forward to the target", false, ro("r1", running, up),
			[]step{{ro("r1", failed, up), false}, {ro("r1", rollingBack, back), false}, {ro("r1", failed, back), false},
				{ro("r1", staging, up), false}, {ro("r1", running, up), false}}},
		{"rolled back, the same target applied again (a new ID)", false, ro("r1", running, up),
			[]step{{ro("r1", rollingBack, back), false}, {ro("r1", rolledBack, back), false}, {ro("r2", staging, up), false}}},
		{"finalized, then a new rollout to another target", false, ro("r1", running, up),
			[]step{{ro("r1", done, up), false}, {ro("r1", finalized, up), false}, {ro("r2", staging, "v0.7.4"), false}}},
		{"no rollout in status, then the same one again", false, ro("r1", running, up),
			[]step{{nil, false}, {ro("r1", running, up), false}}},
		{"a rollback open on the first pass", false, ro("r1", rollingBack, back),
			[]step{{ro("r1", rollingBack, back), true}, {ro("r1", rolledBack, back), false}}},
		{"failed on the first pass: never noted", false, ro("r1", failed, up),
			[]step{{ro("r1", staging, up), false}}},
		{"done on the first pass: never noted", false, ro("r1", done, up),
			[]step{{ro("r1", finalizing, up), false}}},
		{"a cluster that never ran: never noted", true, ro("r1", running, up),
			[]step{{ro("r1", running, up), false}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			if !tc.never {
				c.Status.Version = back
			}
			// One pass as pinReleaseImages runs it: record (first pass
			// only), end if it does not hold, then count.
			pass := func(r *v1.RolloutStatus) bool {
				c.Status.Rollout = r
				recordRanBeforePinning(c, nil, time.Now())
				endPreListRollout(c)
				return preListRolloutTarget(c) != ""
			}
			firstOpen := !tc.never && rolloutActive(tc.first.State)
			if got := pass(tc.first); got != firstOpen {
				t.Fatalf("first pass at %+v: counts = %v, want %v", *tc.first, got, firstOpen)
			}
			ended := !firstOpen
			for i, s := range tc.then {
				got := pass(s.ro)
				if got != s.counts {
					t.Fatalf("pass %d at %+v: counts = %v, want %v", i+2, s.ro, got, s.counts)
				}
				if ended && got {
					t.Fatalf("pass %d at %+v: counts again after it ended", i+2, s.ro)
				}
				if !got {
					ended = true
				}
				if seen := c.Status.RanBeforePinning; ended && (seen.RolloutID != "" || seen.RolloutTarget != "") {
					t.Fatalf("pass %d: ended, but ranBeforePinning still names the rollout: %+v", i+2, seen)
				}
			}
			if seen := c.Status.RanBeforePinning; !tc.never && !slices.Contains(seen.Versions, tc.first.Target) {
				t.Fatalf("the first rollout's target left ranBeforePinning's versions: %+v", seen)
			}
		})
	}
}

// Review round 6 (R6-1): a rollout open when the operator first pinned, to
// a release with no list, whose pins failed the whole time it was open (no
// pull secret yet, the mirror down), then failed at the leader's node
// timeout. It counted as running while it stayed the leader's last rollout,
// so weeks later the tag, read then, gave the digests saved for good,
// though no node ever ran that version. Now its first non-open pass ends
// the exception, and a restage of the same rollout does not bring it back.
func TestFailedInFlightRolloutNeverCountsAgain(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.2"
	r, api, cl := clusterRig(t, c) // the old operator: no pins
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.3" })
	reconcileCluster(t, r)
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.3", PreviousVersion: "v0.7.2", Nodes: []upgradewire.RolloutNode{
			{NodeID: "prod-server-1", State: upgradewire.NodeUpgrading, Operator: true},
		}}
	reconcileCluster(t, r)

	// The operator upgrade. v0.7.3's tag cannot be read yet.
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	clk := newTestClock()
	pins := &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.2": true, "v0.7.3": true}}, Now: clk.now}
	r.Pins = pins
	got := reconcileCluster(t, r)
	if seen := got.Status.RanBeforePinning; seen == nil || seen.RolloutID != "r1" || seen.RolloutTarget != "v0.7.3" {
		t.Fatalf("ranBeforePinning = %+v, want rollout r1 to v0.7.3", seen)
	}

	// The node's turn times out: the leader fails the rollout. No node ever
	// ran v0.7.3. The next pass sees it failed, the one after ends it.
	api.rollout.State = upgradewire.StateFailed
	api.rollout.Nodes[0].State = upgradewire.NodeFailed
	clk.add(time.Hour)
	reconcileCluster(t, r)
	got = reconcileCluster(t, r)
	if seen := got.Status.RanBeforePinning; seen.RolloutID != "" || seen.RolloutTarget != "" || !slices.Contains(seen.Versions, "v0.7.3") {
		t.Fatalf("after the failure, ranBeforePinning = %+v, want the rollout gone, v0.7.3 kept", seen)
	}

	// Weeks later the tag can be read; someone moved it meanwhile. Then
	// the same rollout is restaged (apply the same target again).
	clk.add(30 * 24 * time.Hour)
	res.tag(testRegistry, "v0.7.3", "moved")
	for _, state := range []string{upgradewire.StateFailed, upgradewire.StateStaging, upgradewire.StateRunning} {
		api.rollout.State = state
		clk.add(time.Hour)
		reconcileCluster(t, r)
		got = reconcileCluster(t, r)
		if got.Status.Rollout == nil || got.Status.Rollout.ID != "r1" || got.Status.Rollout.State != state {
			t.Fatalf("status.rollout = %+v, want r1 %s", got.Status.Rollout, state)
		}
		if running := versionsRunning(got, nil); slices.Contains(running, "v0.7.3") {
			t.Fatalf("r1 %s: a target no node ran counts as running: %v", state, running)
		}
		if rec := releaseRecord(got, "v0.7.3"); rec != nil && pins.recordUsable(got, rec) {
			t.Fatalf("r1 %s: v0.7.3 runs unchecked by the digests its moved tag names: %s", state, digestList(*rec))
		}
		if ranDigests(got, testRegistry, "v0.7.3") != nil {
			t.Fatalf("r1 %s: digests saved for v0.7.3 from its moved tag", state)
		}
	}
}

// The exception ends on passes that do not pin too. The operator restarts
// with --pin-image-digests=false while the pre-list rollout is open; the
// rollout fails and is restaged before pinning is on again. The failure,
// seen while pinning was off, ended the exception, so the restaged rollout
// does not count.
func TestPreListRolloutEndsWhilePinningIsOff(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.2"
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.3" })
	reconcileCluster(t, r)
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.3", PreviousVersion: "v0.7.2", Nodes: []upgradewire.RolloutNode{
			{NodeID: "prod-server-1", State: upgradewire.NodeUpgrading, Operator: true},
		}}
	reconcileCluster(t, r)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	pins := &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.2": true, "v0.7.3": true}}, Now: newTestClock().now}
	r.Pins = pins
	if got := reconcileCluster(t, r); got.Status.RanBeforePinning.RolloutID != "r1" {
		t.Fatalf("ranBeforePinning = %+v, want rollout r1", got.Status.RanBeforePinning)
	}

	r.Pins = nil // --pin-image-digests=false
	api.rollout.State = upgradewire.StateFailed
	reconcileCluster(t, r)
	got := reconcileCluster(t, r)
	if seen := got.Status.RanBeforePinning; seen.RolloutID != "" || seen.RolloutTarget != "" {
		t.Fatalf("pinning off, rollout failed: ranBeforePinning = %+v, want the rollout gone", seen)
	}

	api.rollout.State = upgradewire.StateRunning // restaged
	reconcileCluster(t, r)
	r.Pins = pins
	res.tag(testRegistry, "v0.7.3", "moved")
	got = reconcileCluster(t, r)
	if running := versionsRunning(got, nil); slices.Contains(running, "v0.7.3") {
		t.Fatalf("the restaged rollout counts again once pinning is back: %v", running)
	}
	if ranDigests(got, testRegistry, "v0.7.3") != nil {
		t.Fatalf("digests saved for v0.7.3 from its moved tag")
	}
}

// Review round 7: the "no rollout in status" row of preListRolloutTarget's
// list is reached only by a status edit or restore. A leader that cannot
// be reached, then one that answers with no rollout (a new leader not
// caught up), leaves status.rollout as it was, so the exception of an
// upgrade still under way stays. When the leader shows that rollout open
// again, its target pins once its tag can be read, and the node whose
// turn it is gets its pod.
func TestLeaderBlipKeepsThePreListRollout(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Version = "v0.7.2"
	r, api, cl := clusterRig(t, c)
	reconcileCluster(t, r)
	serveVersion(t, cl, "v0.7.2")
	reconcileCluster(t, r)
	updateCluster(t, cl, func(c *v1.AerolCluster) { c.Spec.Version = "v0.7.3" })
	reconcileCluster(t, r)
	api.rollout = &upgradewire.Rollout{ID: "r1", State: upgradewire.StateRunning, Direction: upgradewire.DirectionUpgrade,
		TargetVersion: "v0.7.3", PreviousVersion: "v0.7.2", Nodes: []upgradewire.RolloutNode{
			{NodeID: "prod-server-1", State: upgradewire.NodeUpgrading, Operator: true},
		}}
	reconcileCluster(t, r)
	res := &fakeResolver{}
	res.tag(testRegistry, "v0.7.2", "")
	clk := newTestClock()
	pins := &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.2": true, "v0.7.3": true}}, Now: clk.now}
	r.Pins = pins
	if got := reconcileCluster(t, r); got.Status.RanBeforePinning.RolloutID != "r1" {
		t.Fatalf("ranBeforePinning = %+v, want rollout r1", got.Status.RanBeforePinning)
	}

	// The leader is down for two passes (the pass fails, nothing is
	// saved), then answers with no rollout for two more.
	api.rolloutErr = errors.New("leader down")
	for range 2 {
		_, _ = r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}})
	}
	api.rolloutErr = nil
	open := api.rollout
	api.rollout = nil
	reconcileCluster(t, r)
	got := reconcileCluster(t, r)
	if got.Status.Rollout == nil || got.Status.Rollout.ID != "r1" || got.Status.Rollout.State != upgradewire.StateRunning {
		t.Fatalf("a leader with no rollout changed status.rollout: %+v", got.Status.Rollout)
	}
	if seen := got.Status.RanBeforePinning; seen.RolloutID != "r1" || seen.RolloutTarget != "v0.7.3" {
		t.Fatalf("a leader blip ended the exception: %+v", seen)
	}

	api.rollout = open
	res.tag(testRegistry, "v0.7.3", "")
	clk.add(time.Hour) // past the failed pin's retry wait
	reconcileCluster(t, r)
	got = reconcileCluster(t, r)
	if rec := releaseRecord(got, "v0.7.3"); rec == nil || !pins.recordUsable(got, rec) {
		t.Fatalf("after the blip, the open upgrade's target is not pinned: %+v; conditions %+v", rec, got.Status.Conditions)
	}
	if (&NodeReconciler{Pins: pins}).awaitsDigests(got, "v0.7.3") {
		t.Fatal("the node whose turn it is still waits for digests")
	}
}

// Review round 3 (P2): a brand-new cluster ran nothing. An AerolNode made
// for it ahead of time (anyone who may write AerolNodes can, with any
// annotation), plus spec.images.registry, must not give an old version the
// unchecked exception from that registry.
func TestNewClusterWithAPlantedNodeGetsNoException(t *testing.T) {
	c := testCluster() // new: not bootstrapped, no status.version
	c.Spec.Version = "v0.7.1"
	c.Spec.Images.Registry = "evil.example/aerol"
	planted := node("prod-general-zzzzz", v1.RoleWorker, "general", "z-a")
	planted.Labels = map[string]string{LabelCluster: "prod"}
	planted.Annotations = map[string]string{AnnotationAgentVersion: "v0.7.1"}
	r, _, _ := clusterRig(t, c, planted)
	res := &fakeResolver{}
	res.tag("evil.example/aerol", "v0.7.1", "evil")
	r.Pins = &ImagePins{Resolver: res, Verifier: &fakeVerifier{noList: map[string]bool{"v0.7.1": true}}}
	got := reconcileCluster(t, r)
	if seen := got.Status.RanBeforePinning; seen == nil || len(seen.Versions) != 0 {
		t.Fatalf("ranBeforePinning = %+v, want recorded and empty", seen)
	}
	if rec := releaseRecord(got, "v0.7.1"); rec != nil && r.Pins.recordUsable(got, rec) {
		t.Fatalf("a new cluster runs v0.7.1 from evil.example unchecked: %s", clusterImage(got, "aerolvm", "v0.7.1"))
	}
}

// What the cluster runs when the operator starts pinning, once, as its
// status says: the running version, a rollout's target and each node's
// reported version, not the spec's alone, and never a node's annotation
// (anyone who may edit AerolNodes sets those). Recorded with pullPolicy
// Never too, so a later policy change cannot add a version; not without
// pinning.
func TestRecordRanBeforePinning(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	c := testCluster()
	c.Spec.Version = "v0.6.0"
	c.Status.Version = "v0.7.1"
	c.Status.Rollout = &v1.RolloutStatus{Target: "v0.7.2"}
	n1, n2 := *node("a", v1.RoleWorker, "general", "z-a"), *node("b", v1.RoleServer, "", "z-a")
	n1.Status.Version = "v0.7.0"
	n2.Annotations = map[string]string{AnnotationAgentVersion: "v0.5.0"}
	recordRanBeforePinning(c, []v1.AerolNode{n1, n2}, now)
	want := []string{"v0.7.0", "v0.7.1", "v0.7.2"}
	if got := c.Status.RanBeforePinning; got == nil || !slices.Equal(got.Versions, want) || got.Registry != testRegistry || !got.Time.Time.Equal(now) {
		t.Fatalf("ranBeforePinning = %+v, want %v from %s at %v", got, want, testRegistry, now)
	}
	c.Status.Version = "v0.6.0"
	c.Spec.Images.Registry = "evil.example/aerol"
	recordRanBeforePinning(c, nil, now.Add(time.Hour))
	if got := c.Status.RanBeforePinning; !slices.Equal(got.Versions, want) || got.Registry != testRegistry || !got.Time.Time.Equal(now) {
		t.Fatalf("written again: %+v", got)
	}
	fresh := testCluster()
	recordRanBeforePinning(fresh, nil, now)
	if got := fresh.Status.RanBeforePinning; got == nil || len(got.Versions) != 0 {
		t.Fatalf("a new cluster: %+v, want recorded and empty", got)
	}
	// A cluster that never ran (not bootstrapped, no status.version)
	// records nothing, whatever its nodes say (review round 3).
	planted := testCluster()
	planted.Status.Rollout = &v1.RolloutStatus{Target: "v0.7.2"}
	pn := *node("p", v1.RoleWorker, "general", "z-a")
	pn.Status.Version = "v0.7.1"
	recordRanBeforePinning(planted, []v1.AerolNode{pn}, now)
	if got := planted.Status.RanBeforePinning; got == nil || len(got.Versions) != 0 {
		t.Fatalf("a cluster that never ran: %+v, want recorded and empty", got)
	}
	// Bootstrapped, though status.version is not set (nodes disagree
	// mid-rollout): what its status says runs.
	mid := bootstrapped(testCluster())
	mn := *node("m", v1.RoleWorker, "general", "z-a")
	mn.Status.Version = "v0.7.1"
	recordRanBeforePinning(mid, []v1.AerolNode{mn}, now)
	if got := mid.Status.RanBeforePinning; got == nil || !slices.Equal(got.Versions, []string{"v0.7.1"}) {
		t.Fatalf("bootstrapped, nodes on v0.7.1: %+v", got)
	}
	// The rollout open on the first pass is noted by ID and target (review
	// round 5); one that ended, or one in a cluster that never ran, is not.
	for _, tc := range []struct {
		name    string
		ran     bool
		state   string
		wantID  string
		wantVer []string
	}{
		{"open", true, upgradewire.StateRunning, "r1", []string{"v0.7.1", "v0.7.2"}},
		{"ended", true, upgradewire.StateFinalized, "", []string{"v0.7.1", "v0.7.2"}},
		{"never ran", false, upgradewire.StateRunning, "", nil},
	} {
		oc := testCluster()
		if tc.ran {
			oc.Status.Version = "v0.7.1"
		}
		oc.Status.Rollout = &v1.RolloutStatus{ID: "r1", State: tc.state, Target: "v0.7.2"}
		recordRanBeforePinning(oc, nil, now)
		got := oc.Status.RanBeforePinning
		wantTarget := ""
		if tc.wantID != "" {
			wantTarget = "v0.7.2"
		}
		if got == nil || got.RolloutID != tc.wantID || got.RolloutTarget != wantTarget || !slices.Equal(got.Versions, tc.wantVer) {
			t.Fatalf("%s rollout: %+v, want rollout %q to %q and versions %v", tc.name, got, tc.wantID, wantTarget, tc.wantVer)
		}
	}

	never := bootstrapped(testCluster())
	never.Status.Version = "v0.7.1"
	never.Spec.Images.PullPolicy = corev1.PullNever
	r, _, _ := clusterRig(t, never)
	r.Pins = &ImagePins{Resolver: &fakeResolver{}}
	if got := reconcileCluster(t, r).Status.RanBeforePinning; got == nil || !slices.Equal(got.Versions, []string{"v0.7.1"}) {
		t.Fatalf("pullPolicy Never: %+v", got)
	}
	off := bootstrapped(testCluster())
	off.Status.Version = "v0.7.1"
	r, _, _ = clusterRig(t, off)
	if got := reconcileCluster(t, r).Status.RanBeforePinning; got != nil {
		t.Fatalf("not pinning: %+v", got)
	}
}

// A version that fails to pin is not tried again until its backoff ends,
// which doubles to a cap; the condition says when. A success, or the
// cluster no longer needing the version, forgets it.
func TestFailedPinsBackOff(t *testing.T) {
	c := bootstrapped(testCluster()) // spec.version v0.7.2
	r, _, cl := clusterRig(t, c)
	res := &fakeResolver{} // no tags: every resolve fails
	clk := newTestClock()
	r.Pins = &ImagePins{Resolver: res, Now: clk.now}
	pass := func(after time.Duration, wantResolves int) *v1.AerolCluster {
		t.Helper()
		clk.add(after)
		got := reconcileCluster(t, r)
		if res.count() != wantResolves {
			t.Fatalf("after %s more: %d resolves, want %d: %v", after, res.count(), wantResolves, res.calls)
		}
		return got
	}
	pass(0, 1)
	got := pass(5*time.Second, 1)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondImagesPinned); cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "(next try in 5s)") {
		t.Fatalf("condition = %+v", cond)
	}
	pass(5*time.Second, 2)  // 10 s: the first backoff ended
	pass(19*time.Second, 2) // the second is 20 s
	pass(time.Second, 3)
	res.tag(testRegistry, "v0.7.2", "")
	got = pass(40*time.Second, 6)
	if releaseRecord(got, "v0.7.2") == nil || len(r.Pins.failures) != 0 {
		t.Fatalf("records %+v, failures %v", got.Status.ReleaseImages, r.Pins.failures)
	}

	setSpecVersion(t, cl, "v0.7.3") // never tagged
	pass(0, 7)
	if len(r.Pins.failures) != 1 {
		t.Fatalf("failures = %v", r.Pins.failures)
	}
	setSpecVersion(t, cl, "v0.7.2")
	pass(0, 10) // v0.7.2 again: its record went when nothing needed it
	if len(r.Pins.failures) != 0 {
		t.Fatalf("a version no longer needed was kept: %v", r.Pins.failures)
	}

	p := &ImagePins{}
	now := clk.now()
	for range 10 {
		p.failed("k", fmt.Errorf("down"), now)
	}
	if f := p.failures["k"]; f.delay != pinRetryMax || !f.next.Equal(now.Add(pinRetryMax)) {
		t.Fatalf("after 10 failures: %+v, want the %s cap", f, pinRetryMax)
	}
}

// deadlineResolver notes each call's deadline, then fails.
type deadlineResolver struct {
	mu        sync.Mutex
	deadlines []time.Time
}

func (d *deadlineResolver) Digest(ctx context.Context, _ string, _ registry.Logins) (string, error) {
	dl, _ := ctx.Deadline()
	d.mu.Lock()
	d.deadlines = append(d.deadlines, dl)
	d.mu.Unlock()
	return "", fmt.Errorf("registry down")
}

// One pass spends at most Timeout on every version together, so a
// registry that is down holds a pass once, not once per version.
func TestOnePassOneBudget(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Status.Version = "v0.7.1"
	c.Status.Rollout = &v1.RolloutStatus{Target: "v0.7.3"}
	r, _, _ := clusterRig(t, c)
	res := &deadlineResolver{}
	r.Pins = &ImagePins{Resolver: res, Timeout: time.Hour}
	start := time.Now()
	reconcileCluster(t, r)
	if len(res.deadlines) != 3 {
		t.Fatalf("%d resolves, want one per version", len(res.deadlines))
	}
	for _, dl := range res.deadlines {
		if !dl.Equal(res.deadlines[0]) || dl.Before(start.Add(time.Hour)) || dl.After(time.Now().Add(time.Hour)) {
			t.Fatalf("deadlines %v: want one an hour from the pass's start", res.deadlines)
		}
	}
}
