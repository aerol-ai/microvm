// Package v1alpha1 holds the AerolVM operator's Kubernetes objects
// (plans/kubernetes-v2-architecture.md §10.1): AerolCluster, one per cell,
// which people write, and AerolNode, one per server, gateway or worker, which
// only the operator writes. There is no object per sandbox.
//
// +kubebuilder:object:generate=true
// +groupName=aerolvm.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the group and version of these objects.
	GroupVersion = schema.GroupVersion{Group: "aerolvm.io", Version: "v1alpha1"}

	// SchemeBuilder adds the objects to a scheme. Plain apimachinery, so
	// a client that only reads these objects needs no controller-runtime.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the objects in this group-version to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// AnnotationRelease is the AerolVM release a CustomResourceDefinition came
// from. release.yml writes it into the chart's CRDs when it packages a
// release. The CRDs are cluster-wide, so cells on two releases share them,
// and the generator's own annotation names no release. A CRD without it, or
// with one that is not a release tag, counts as the oldest.
const AnnotationRelease = "aerolvm.io/release"

// AnnotationKeptOver and AnnotationKeptOverAt mark a CustomResourceDefinition
// that an older chart's CRD upgrade hook kept, rather than replace it with
// its own older copy: the older chart's release ("none" for a copy that
// names none) and when, in RFC 3339. The hook's Warning event says the same
// but lasts about an hour (the API server's --event-ttl), and the hook's
// Job and log go once it succeeds. These stay. Each keep writes them again;
// a newer chart's copy leaves them, so they always name the last keep.
const (
	AnnotationKeptOver   = "aerolvm.io/kept-over"
	AnnotationKeptOverAt = "aerolvm.io/kept-over-at"
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &AerolCluster{}, &AerolClusterList{}, &AerolNode{}, &AerolNodeList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
