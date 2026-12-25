package controller

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/release"
)

// AerolVM's two CRDs are cluster-wide, so every cell in one Kubernetes
// cluster shares them, whatever release each cell runs
// (plans/managed-sandbox-plane.md Phase 5 item 2, "Shared CRDs", ER19 and
// ER20). Each CRD carries the release it came from (v1.AnnotationRelease).
// Two things read it:
//   - The chart's CRD upgrade hook (aerolvm-operator --apply-crds) never
//     replaces a CRD with one from an older release (CRDMayReplace). So a
//     cell still on an older chart cannot put the older CRDs back, which
//     would make the API server drop the newer fields on the next write.
//   - The running operator marks each CRD older than itself
//     (CRDReleaseCheck): its own writes lose the fields that CRD lacks. The
//     chart's alert AerolVMCRDsBehind fires on it. With upgradeCRDs on, the
//     hook brings the CRDs up before the new operator starts, so the alert
//     fires only when the CRDs are applied by hand and one was missed.

// AerolCRDs are the names of AerolVM's CRDs.
var AerolCRDs = []string{"aerolclusters." + v1.GroupVersion.Group, "aerolnodes." + v1.GroupVersion.Group}

var crdGVK = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

// CRDRelease is the release a CRD's annotations name. ok is false when they
// name none, or one that is not a release tag: such a CRD counts as the
// oldest.
func CRDRelease(annotations map[string]string) (release.Version, bool) {
	v, err := release.ParseVersion(annotations[v1.AnnotationRelease])
	return v, err == nil
}

// CRDMayReplace reports whether a CRD with the annotations want may replace
// the one on the cluster, which has have. It may not when have names a
// release and want names an older one, or none.
func CRDMayReplace(have, want map[string]string) bool {
	h, ok := CRDRelease(have)
	if !ok {
		return true
	}
	w, ok := CRDRelease(want)
	return ok && w.Compare(h) >= 0
}

// crdReleaseEvery is how often CRDReleaseCheck reads the CRDs again: they
// change only when someone applies them, and the alert waits 30 minutes.
var crdReleaseEvery = 10 * time.Minute

// CRDReleaseCheck reads only the two CRDs' metadata, by name.
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,resourceNames=aerolclusters.aerolvm.io;aerolnodes.aerolvm.io,verbs=get

// CRDReleaseCheck sets aerolvm_operator_crd_behind for each of AerolVM's
// CRDs, at start and then every crdReleaseEvery. A manager.Runnable, so it
// runs on the leader only.
type CRDReleaseCheck struct {
	// Reader reads the CRDs' metadata, uncached (the manager's API reader).
	Reader client.Reader
	// Release is this operator's release (internal/version, which
	// release.yml stamps). A build that is not a release checks nothing.
	Release string

	// last is each CRD's last state ("behind", "ok", "unread"), so a
	// state is logged when it changes, not every pass.
	last map[string]string
}

// Start checks until ctx ends.
func (k *CRDReleaseCheck) Start(ctx context.Context) error {
	own, err := release.ParseVersion(k.Release)
	if err != nil {
		log.FromContext(ctx).Info("not a release build, so the CRDs' release is not checked", "version", k.Release)
		return nil
	}
	t := time.NewTicker(crdReleaseEvery)
	defer t.Stop()
	for {
		k.check(ctx, own)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// check reads each CRD's release and sets its gauge. A CRD that cannot be
// read has no gauge: no answer is better than a stale one.
func (k *CRDReleaseCheck) check(ctx context.Context, own release.Version) {
	if k.last == nil {
		k.last = map[string]string{}
	}
	logger := log.FromContext(ctx)
	for _, name := range AerolCRDs {
		m := &metav1.PartialObjectMetadata{}
		m.SetGroupVersionKind(crdGVK)
		state, value := "unread", -1.0
		err := k.Reader.Get(ctx, client.ObjectKey{Name: name}, m)
		if err == nil {
			state, value = "ok", 0
			if have, ok := CRDRelease(m.Annotations); !ok || have.Compare(own) < 0 {
				state, value = "behind", 1
			}
		}
		if value < 0 {
			crdsBehind.DeleteLabelValues(name)
		} else {
			crdsBehind.WithLabelValues(name).Set(value)
		}
		if k.last[name] == state {
			continue
		}
		k.last[name] = state
		switch {
		case state == "behind":
			logger.Info("an AerolVM CRD is older than this operator, so the API server drops the fields it lacks from the operator's writes: apply the chart's CRDs",
				"crd", name, "crdRelease", m.Annotations[v1.AnnotationRelease], "operator", own.String())
		case err != nil && !errors.IsNotFound(err):
			logger.Error(err, "cannot read an AerolVM CRD's release", "crd", name)
		}
	}
}
