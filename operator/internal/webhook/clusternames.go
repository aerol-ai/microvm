package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/controller"
)

// ClusterNames refuses a new AerolCluster whose names would give a gateway
// or a worker a gossip record over the size limit, or a server one whose
// first cut-down copy is over it too (controller.RefuseLongNames), with the
// sizes and what to shorten.
//
// Only a create is checked for names. An update is never refused for
// names, so an upgrade of a running cluster never stops on them. The chart
// registers it with failurePolicy: Ignore, like the pod guard: on a first
// install the operator is not up yet, and the cluster controller refuses
// the same names on the cluster's status before its first server starts.
//
// A create or an update the operator could not read is refused too, with
// the field (#2833): the operator would hold that cell. With a ratchet: an
// update of an AerolCluster it already cannot read is refused only if it
// changes the spec, so a change to its metadata alone (a finalizer taken
// off, a label) goes through. When the operator is down, nothing is
// checked (failurePolicy: Ignore), and the operator holds such a cell.
type ClusterNames struct {
	// WorkerNamespace holds the worker pods; empty runs them beside the
	// servers, in the AerolCluster's namespace.
	WorkerNamespace string
}

// ClusterNamesPath is where the chart's ValidatingWebhookConfiguration
// points for AerolCluster creates.
const ClusterNamesPath = "/validate-aerolcluster-names"

// Handle decides one AerolCluster create or update.
func (h *ClusterNames) Handle(_ context.Context, req admission.Request) admission.Response {
	if req.Operation != admissionv1.Create && req.Operation != admissionv1.Update {
		return admission.Allowed("")
	}
	var c v1.AerolCluster
	if err := json.Unmarshal(req.Object.Raw, &c); err != nil {
		// Its metadata does not read: the API server's own checks answer it.
		return admission.Allowed("unreadable AerolCluster; not checked")
	}
	// A value the operator cannot read decodes as a stub with its error
	// (#2833).
	if uerr := c.Undecodable(); uerr != nil {
		// Only the spec is this change's to fix: a status that does not
		// read comes with every update of the main resource (the API
		// server keeps the stored one), and only a write of the status
		// subresource changes it. The spec comes first in the field
		// search, so a field under status means the spec reads.
		if statusFault(uerr) {
			return admission.Allowed(fmt.Sprintf("the spec reads; %v: fix it with kubectl edit --subresource=status", uerr))
		}
		held := req.Operation == admissionv1.Update && !readBefore(req.OldObject.Raw)
		if held && sameSpec(req.OldObject.Raw, req.Object.Raw) {
			return admission.Allowed("the operator cannot read this AerolCluster, and could not before: a change that leaves its spec as it was goes through")
		}
		msg := fmt.Sprintf("%v. The operator cannot run a cell it cannot read: write the value as it reads it, such as a Go duration (72h, not 3d) or a quantity (500m, not 1e1.5)", uerr)
		if held {
			msg += ". This cell is held already: fix every such value in the same change (this names the first one left)"
		}
		return admission.Denied(msg)
	}
	if req.Operation != admissionv1.Create {
		return admission.Allowed("")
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

// readBefore reports whether the old AerolCluster's spec read: one the
// operator could run (a status that did not read aside).
func readBefore(raw []byte) bool {
	var old v1.AerolCluster
	if json.Unmarshal(raw, &old) != nil {
		return false
	}
	err := old.Undecodable()
	return err == nil || statusFault(err)
}

// statusFault reports an UndecodableError whose field is under status:
// the spec reads (the field search takes spec before status).
func statusFault(err error) bool {
	var u *v1.UndecodableError
	return errors.As(err, &u) && (u.Field == "status" || strings.HasPrefix(u.Field, "status."))
}

// sameSpec reports whether two AerolClusters' specs are the same JSON.
// Integers decode as int64 (utiljson), so two that differ above 2^53 do
// not compare equal as float64s would.
func sameSpec(a, b []byte) bool {
	var x, y struct {
		Spec any `json:"spec"`
	}
	if utiljson.Unmarshal(a, &x) != nil || utiljson.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x.Spec, y.Spec)
}
