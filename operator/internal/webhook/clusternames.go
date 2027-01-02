package webhook

import (
	"context"
	"encoding/json"

	admissionv1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/controller"
)

// ClusterNames refuses a new AerolCluster whose names would give a gateway
// or a worker a gossip record over the size limit, or a server one whose
// first cut-down copy is over it too (controller.RefuseLongNames), with the
// sizes and what to shorten.
//
// Only a create is checked. An update is never refused for names, so an
// upgrade of a running cluster never stops on them. The chart registers it
// with failurePolicy: Ignore, like the pod guard: on a first install the
// operator is not up yet, and the cluster controller refuses the same
// names on the cluster's status before its first server starts.
type ClusterNames struct {
	// WorkerNamespace holds the worker pods; empty runs them beside the
	// servers, in the AerolCluster's namespace.
	WorkerNamespace string
}

// ClusterNamesPath is where the chart's ValidatingWebhookConfiguration
// points for AerolCluster creates.
const ClusterNamesPath = "/validate-aerolcluster-names"

// Handle decides one AerolCluster create.
func (h *ClusterNames) Handle(_ context.Context, req admission.Request) admission.Response {
	if req.Operation != admissionv1.Create {
		return admission.Allowed("")
	}
	var c v1.AerolCluster
	if err := json.Unmarshal(req.Object.Raw, &c); err != nil || c.Undecodable() != nil {
		// Unreadable (a stub decodes with no error: #2833): the API
		// server's own schema check answers it.
		return admission.Allowed("unreadable AerolCluster; names not checked")
	}
	if c.Namespace == "" {
		c.Namespace = req.Namespace
	}
	if why := controller.RefuseLongNames(&c, h.WorkerNamespace); why != "" {
		return admission.Denied(why)
	}
	return admission.Allowed("")
}

var _ admission.Handler = (*ClusterNames)(nil)
