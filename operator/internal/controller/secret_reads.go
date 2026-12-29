package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A shared operator (one operator for all trial cells, Phase 6 item 6)
// watches every namespace. Its cache would then hold every Secret in the
// Kubernetes cluster, Helm's release Secrets included, against the
// operator's memory limit. So it caches only Secrets with AerolVM's name
// label (SharedSecretSelector), which every Secret the operator makes
// carries (clusterLabels) and the chart's carry too.
//
// Some Secrets the operator reads carry no such label: ones it reads but
// did not make (an enrollment Secret, a pull secret, a bank's CA), and
// ones an older operator made. So a Secret read the cache cannot answer
// goes to the API server (SecretsPastCache): every read stays right,
// whatever the Secret's labels, and none of the operator's reads has to
// know which kind it is. The cost is one API read for each Secret that is
// not in the cache, absent ones included; the counter
// aerolvm_operator_secret_reads_past_cache_total shows it.
//
// A steady pass must not pay that cost: every 30 s, for each cell, one
// API read for a Secret that is not there is about 33 a second for 1,000
// trials. So the few reads a steady pass makes of a Secret that may well
// be absent, and that only the operator makes, read the cache alone
// (cacheOnly). TestSharedSteadyPassReadsNoSecretPastCache keeps a steady
// pass at no reads past the cache.

// SharedSecretSelector is what a shared operator's cache selects Secrets by.
func SharedSecretSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{LabelName: "aerolvm"})
}

// Pods and ConfigMaps are cached the same way, for the same reason (every
// pod in the Kubernetes cluster, and every ConfigMap, kube-root-ca.crt in
// each namespace included), but with no read past the cache: the operator
// reads only ones that carry the label. Every pod it makes carries
// LabelManagedBy (Stamp, the restore and pre-pull pods, the rewrap Job's),
// and a joining pod is read past the cache anyway (JoinIssuer.Reader).
// Every ConfigMap it reads carries LabelName: the chart's pod templates
// (aerolvm.labels) and the ones it makes (clusterLabels).
// TestSharedCacheSelectsWhatTheOperatorReads keeps them so.

// SharedPodSelector is what a shared operator's cache selects pods by.
func SharedPodSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{LabelManagedBy: "aerolvm-operator"})
}

// SharedConfigMapSelector is what a shared operator's cache selects
// ConfigMaps by.
func SharedConfigMapSelector() labels.Selector {
	return labels.SelectorFromSet(labels.Set{LabelName: "aerolvm"})
}

// SecretsPastCache wraps the manager's client c: a Secret Get the cache
// answers with NotFound is asked again of api, past the cache, and a
// Secret List always goes to api (a list from a filtered cache would leave
// out the Secrets without the label, with no error). Everything else is
// c's.
func SecretsPastCache(c client.Client, api client.Reader) client.Client {
	return secretsPastCache{Client: c, api: api}
}

type secretsPastCache struct {
	client.Client
	api client.Reader
}

func (s secretsPastCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := s.Client.Get(ctx, key, obj, opts...)
	if _, ok := obj.(*corev1.Secret); ok && apierrors.IsNotFound(err) {
		secretReadsPastCache.Inc()
		return s.api.Get(ctx, key, obj, opts...)
	}
	return err
}

// cacheOnly is c without the read past the cache: for a Secret only the
// operator makes, always with clusterLabels (and so in a shared operator's
// cache whenever it exists). Its NotFound is then the answer. Any other
// reader is c itself.
func cacheOnly(c client.Reader) client.Reader {
	if s, ok := c.(secretsPastCache); ok {
		return s.Client
	}
	return c
}

func (s secretsPastCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.SecretList); ok {
		secretReadsPastCache.Inc()
		return s.api.List(ctx, list, opts...)
	}
	return s.Client.List(ctx, list, opts...)
}
