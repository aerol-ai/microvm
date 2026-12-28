package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/controller"
)

// applyCRDs brings AerolVM's CustomResourceDefinitions on the cluster up to
// the YAML files in dir, then the command exits. Helm installs a chart's
// crds/ on the first install and never updates them, so a `helm upgrade`
// left a cluster on its first CRDs, and the API server dropped every field
// added since (status.poolDecommission, spec.servers.logStorage, ...). The
// chart runs this as a pre-upgrade hook Job (templates/crd-upgrade.yaml)
// whose role may only get and update these two CRDs.
//
// Each CRD's spec is replaced by the file's; its other metadata stays. A
// CRD that is not on the cluster is skipped, not made: the first install
// makes it, the role cannot create, and Argo CD runs this hook before its
// first sync has created anything. A rollback runs no pre-upgrade hook, so
// a newer CRD stays in place; its fields are additive.
//
// The CRDs are cluster-wide, and cells on two releases may share them
// (plans/managed-sandbox-plane.md Phase 5 item 2, ER19 and ER20). So a CRD
// from a newer release is kept: an older chart's copy, or one that names
// no release, never replaces it (controller.CRDMayReplace). The hook then
// writes a Warning event about the CRD (warnKept), marks the CRD with this
// chart's release and the time (markKept), and still exits 0, so
// the older cell's upgrade goes on: the newer CRD's fields are additive,
// and an older operator never writes them.
func applyCRDs(ctx context.Context, c client.Client, dir string, out io.Writer) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no CRD files (*.yaml) in %s", dir)
	}
	// Every file is read and checked before anything is written: a bad
	// file leaves the cluster's CRDs as they were.
	want := make([]apiextensionsv1.CustomResourceDefinition, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if crd.Kind != "CustomResourceDefinition" || crd.Spec.Group != v1.GroupVersion.Group || crd.Name == "" {
			return fmt.Errorf("%s: not an %s CustomResourceDefinition", f, v1.GroupVersion.Group)
		}
		want = append(want, crd)
	}
	for _, crd := range want {
		var kept *apiextensionsv1.CustomResourceDefinition
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			kept = nil
			var have apiextensionsv1.CustomResourceDefinition
			if err := c.Get(ctx, client.ObjectKey{Name: crd.Name}, &have); err != nil {
				return err
			}
			if !controller.CRDMayReplace(have.Annotations, crd.Annotations) {
				kept = &have
				return nil
			}
			have.Spec = crd.Spec
			for k, v := range crd.Annotations {
				if have.Annotations == nil {
					have.Annotations = map[string]string{}
				}
				have.Annotations[k] = v
			}
			return c.Update(ctx, &have)
		})
		switch {
		case apierrors.IsNotFound(err):
			fmt.Fprintf(out, "%s is not installed yet; skipped (the install creates it)\n", crd.Name)
		case err != nil:
			return fmt.Errorf("update %s: %w", crd.Name, err)
		case kept != nil:
			msg := keptMessage(kept, crd)
			fmt.Fprintln(out, msg)
			warnKept(ctx, c, kept, msg, out)
			markKept(ctx, c, crd, out)
		default:
			fmt.Fprintf(out, "updated %s\n", crd.Name)
		}
	}
	return nil
}

// crdKeptReason is the reason of the Warning event about a kept CRD.
const crdKeptReason = "CRDKept"

// keptMessage says why have was kept over this chart's want, and what to do.
func keptMessage(have *apiextensionsv1.CustomResourceDefinition, want apiextensionsv1.CustomResourceDefinition) string {
	from := "names no release"
	if r, ok := controller.CRDRelease(want.Annotations); ok {
		from = "is from " + r.String() + ", an older release"
	}
	return fmt.Sprintf("kept %s from %s: this chart's copy %s, and would drop the newer fields. "+
		"Another AerolVM install in this cluster runs a newer release; this upgrade goes on with the newer CRD. "+
		"To replace it anyway, apply this chart's CRDs by hand (helm show crds, then kubectl apply)",
		have.Name, have.Annotations[v1.AnnotationRelease], from)
}

// crdEventNamespace is where an event about a CRD goes. The API server
// takes a core/v1 event about a cluster-scoped object only in "default"
// (its event validation), and client-go's recorders put such events there
// too, so `kubectl describe crd` shows it. Any other namespace, such as
// the release's, is refused.
const crdEventNamespace = metav1.NamespaceDefault

// warnKept writes a Warning event about the kept CRD. Best effort: the
// event is a notice (the API server keeps it about an hour), and the
// hook's output says the same.
func warnKept(ctx context.Context, c client.Client, crd *apiextensionsv1.CustomResourceDefinition, msg string, out io.Writer) {
	now := metav1.Now()
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{GenerateName: crd.Name + ".", Namespace: crdEventNamespace},
		InvolvedObject: corev1.ObjectReference{
			APIVersion: apiextensionsv1.SchemeGroupVersion.String(), Kind: "CustomResourceDefinition",
			Name: crd.Name, UID: crd.UID, ResourceVersion: crd.ResourceVersion,
		},
		Reason: crdKeptReason, Message: msg, Type: corev1.EventTypeWarning,
		Source:         corev1.EventSource{Component: "aerolvm-crd-upgrade"},
		FirstTimestamp: now, LastTimestamp: now, Count: 1,
	}
	if err := c.Create(ctx, ev); err != nil {
		fmt.Fprintf(out, "could not write the Warning event: %v\n", err)
	}
}

// markKept writes the lasting mark of a keep on the kept CRD
// (v1.AnnotationKeptOver): want's release, and now. The event and the
// hook's log are gone within the hour, and the AerolVMCRDsBehind alert
// fires only for a CRD older than an operator, not for an older operator
// under a newer CRD (#2075). Only the two annotations change: the kept
// CRD's spec and its own release stay. Best effort, as the event is: the
// keep is already the safe outcome, so a failed write is said in the
// output and the upgrade goes on.
func markKept(ctx context.Context, c client.Client, want apiextensionsv1.CustomResourceDefinition, out io.Writer) {
	release := want.Annotations[v1.AnnotationRelease]
	if release == "" {
		release = "none"
	}
	at := time.Now().UTC().Format(time.RFC3339)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var have apiextensionsv1.CustomResourceDefinition
		if err := c.Get(ctx, client.ObjectKey{Name: want.Name}, &have); err != nil {
			return err
		}
		if have.Annotations == nil {
			have.Annotations = map[string]string{}
		}
		have.Annotations[v1.AnnotationKeptOver] = release
		have.Annotations[v1.AnnotationKeptOverAt] = at
		return c.Update(ctx, &have)
	})
	if err != nil {
		fmt.Fprintf(out, "could not mark %s as kept (%s): %v\n", want.Name, v1.AnnotationKeptOver, err)
		return
	}
	fmt.Fprintf(out, "marked %s: %s=%s, %s=%s\n", want.Name, v1.AnnotationKeptOver, release, v1.AnnotationKeptOverAt, at)
}

// crdScheme knows the CustomResourceDefinition and Event types, for
// applyCRDs' client.
func crdScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(s); err != nil {
		panic(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		panic(err)
	}
	return s
}
