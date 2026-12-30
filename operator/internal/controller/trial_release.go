package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A shared operator's trial cells are each a Helm release of the chart
// (cluster.operator.enabled false), one to a namespace, and the releases
// need not share a name. The release names two things the operator uses:
// the pod-templates ConfigMap, <name>-pod-templates, and the account the
// cell's servers run as, <name>-node, where <name> is the chart's (the
// release name cut to 50 characters, less one trailing "-").
//
// So the operator reads each cell's release from the label
// aerolvm.io/trial-release on the cell's namespace, which whoever makes
// the cell sets with aerolvm.io/trial-cell. It reads it there only, never
// from the cell, whose spec a tenant may write. A namespace without the
// label gets no pod (NoTrialRelease), and neither does one whose
// ConfigMap is not there or is not that release's (NoPodTemplates): a
// ConfigMap of the name made by hand, or by another release, would
// choose the pods' image and account. The chart's fence
// (templates/operator.yaml) reads the same label for the pods' account.
// Both trust the namespace's labels, so a cluster must keep a tenant from
// changing them (the Kubernetes runbook's admission rule for the trial
// labels).

// TrialReleaseLabel names the Helm release of the trial cell in a
// namespace.
const TrialReleaseLabel = "aerolvm.io/trial-release"

// LabelInstance is the chart's label for the release an object is of.
const LabelInstance = "app.kubernetes.io/instance"

// The shared operator's reasons for a cell it has no pod templates for.
// Neither is written to the cell: what is missing is the namespace's or
// its release's, not the cell's. The metric and the logs name them.
const (
	ReasonNoTrialRelease = "NoTrialRelease"
	ReasonNoPodTemplates = "NoPodTemplates"
)

// chartName is the chart's name for its objects in release: trunc 50 |
// trimSuffix "-" (charts/aerolvm/templates/_helpers.tpl). Helm's
// trimSuffix takes off one "-", as strings.TrimSuffix does.
func chartName(release string) string {
	if len(release) > 50 {
		release = release[:50]
	}
	return strings.TrimSuffix(release, "-")
}

// PodTemplatesName is the pod-templates ConfigMap release renders.
func PodTemplatesName(release string) string { return chartName(release) + "-pod-templates" }

// templatesError says why a shared operator has no pod templates for a
// cell: reason is ReasonNoTrialRelease or ReasonNoPodTemplates.
type templatesError struct {
	reason, why string
}

func (e *templatesError) Error() string { return e.why }

// templatesRefusal is err's reason and message when it is a
// templatesError.
func templatesRefusal(err error) (reason, why string, ok bool) {
	te, ok := err.(*templatesError)
	if !ok {
		return "", "", false
	}
	return te.reason, te.why, true
}

// readPodTemplates reads the pod-templates ConfigMap of the cell in ns, and
// gives its name. fixed is the operator's --pod-templates, the name in
// every namespace, for an operator that is not shared; empty, it has
// none, and gives nil and no error. A shared operator (trialsOnly) takes
// the name from ns's release label, and the ConfigMap only if it is that
// release's: a *templatesError says why not. A ConfigMap that is not
// there gives the API's NotFound, as before, except to a shared operator,
// for which that is NoPodTemplates.
func readPodTemplates(ctx context.Context, rd client.Reader, trialsOnly bool, fixed, ns string) (*corev1.ConfigMap, string, error) {
	if !trialsOnly {
		if fixed == "" {
			return nil, "", nil
		}
		var cm corev1.ConfigMap
		if err := rd.Get(ctx, types.NamespacedName{Namespace: ns, Name: fixed}, &cm); err != nil {
			return nil, fixed, err
		}
		return &cm, fixed, nil
	}
	var n corev1.Namespace
	if err := rd.Get(ctx, types.NamespacedName{Name: ns}, &n); err != nil {
		return nil, "", client.IgnoreNotFound(err)
	}
	release := n.Labels[TrialReleaseLabel]
	if release == "" {
		return nil, "", &templatesError{ReasonNoTrialRelease, fmt.Sprintf("namespace %s does not carry %s, the Helm release of its trial cell: "+
			"this operator takes the cell's pod templates (<release>-pod-templates) and its servers' account (<release>-node) from it. "+
			"Label the namespace with the release the cell is installed as", ns, TrialReleaseLabel)}
	}
	name := PodTemplatesName(release)
	var cm corev1.ConfigMap
	if err := rd.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &cm); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return nil, name, err
		}
		return nil, name, &templatesError{ReasonNoPodTemplates, fmt.Sprintf("ConfigMap %s/%s is not there: namespace %s says its trial cell is release %s (%s), "+
			"whose chart makes it. Install the cell as that release, or fix the label", ns, name, ns, release, TrialReleaseLabel)}
	}
	if got := cm.Labels[LabelInstance]; got != release {
		return nil, name, &templatesError{ReasonNoPodTemplates, fmt.Sprintf("ConfigMap %s/%s is not release %s's (its %s is %q): "+
			"this operator makes pods only from the templates of the release namespace %s names (%s). "+
			"Delete the ConfigMap and install the cell as that release, or fix the label", ns, name, release, LabelInstance, got, ns, TrialReleaseLabel)}
	}
	return &cm, name, nil
}

// podTemplates is readPodTemplates for a cell of this operator's in ns.
func (r *ClusterReconciler) podTemplates(ctx context.Context, ns string) (*corev1.ConfigMap, string, error) {
	return readPodTemplates(ctx, r.Client, r.TrialsOnly, r.Templates, ns)
}

// podTemplates is readPodTemplates for a cell of this operator's in ns.
func (r *NodeReconciler) podTemplates(ctx context.Context, ns string) (*corev1.ConfigMap, string, error) {
	return readPodTemplates(ctx, r.Client, r.TrialsOnly, r.Templates, ns)
}

// ignoreNoTemplates is err, or nil when it says the ConfigMap is not
// there or not the release's: a reader that does without the templates
// then. A shared operator's gate refuses such a cell before these run, so
// only a ConfigMap that went since comes here.
func ignoreNoTemplates(err error) error {
	if _, _, ok := templatesRefusal(err); ok {
		return nil
	}
	return client.IgnoreNotFound(err)
}
