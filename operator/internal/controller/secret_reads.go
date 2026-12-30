package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A shared operator (one operator for all trial cells, Phase 6 item 6)
// reads Secrets only in trial namespaces, one informer each
// (secret_namespaces.go). Even there its cache would hold Helm's release
// Secrets and the tenant's own, against the operator's memory limit. So it
// caches only Secrets with AerolVM's name label (SharedSecretSelector),
// which every Secret the operator makes carries (clusterLabels) and the
// chart's carry too.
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

// SecretsByNamespace is SecretsPastCache with ns as the Secret cache, in
// place of c's: a shared operator's, whose Secret rights hold only in
// trial namespaces (secret_namespaces.go). c must not cache Secrets.
func SecretsByNamespace(c client.Client, api client.Reader, ns *NamespaceSecrets) client.Client {
	return secretsPastCache{Client: c, api: api, ns: ns}
}

// NamespaceSecretsOf is c's per-namespace Secret cache, or nil.
func NamespaceSecretsOf(c client.Client) *NamespaceSecrets {
	if s, ok := c.(secretsPastCache); ok {
		return s.ns
	}
	return nil
}

type secretsPastCache struct {
	client.Client
	api client.Reader
	ns  *NamespaceSecrets
}

func (s secretsPastCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	sec, ok := obj.(*corev1.Secret)
	if !ok {
		return s.Client.Get(ctx, key, obj, opts...)
	}
	err := s.cached(ctx, key, sec, opts...)
	if apierrors.IsNotFound(err) {
		secretReadsPastCache.Inc()
		return s.api.Get(ctx, key, obj, opts...)
	}
	return err
}

// cached reads a Secret from the cache alone.
func (s secretsPastCache) cached(ctx context.Context, key client.ObjectKey, sec *corev1.Secret, opts ...client.GetOption) error {
	if s.ns != nil {
		return s.ns.Get(ctx, key, sec)
	}
	return s.Client.Get(ctx, key, sec, opts...)
}

// secretsIn is nil when this operator may read Secrets in ns, and
// Forbidden when the API server refuses it: a shared operator's check
// before it runs a cell (sharedRefusalIn).
func (s secretsPastCache) secretsIn(ctx context.Context, ns string) error {
	if s.ns == nil {
		return nil
	}
	_, err := s.ns.ready(ctx, ns)
	return err
}

// forgetSecretsIn drops ns's Secret cache: a namespace no longer a trial's.
func (s secretsPastCache) forgetSecretsIn(ns string) {
	if s.ns != nil {
		s.ns.ForgetNamespace(ns)
	}
}

// secretAccess is a client that can say whether it may read Secrets in a
// namespace: a shared operator's.
type secretAccess interface {
	secretsIn(ctx context.Context, ns string) error
	forgetSecretsIn(ns string)
}

// cacheOnly is c without the read past the cache: for a Secret only the
// operator makes, always with clusterLabels (and so in a shared operator's
// cache whenever it exists). Its NotFound is then the answer. Any other
// reader is c itself.
func cacheOnly(c client.Reader) client.Reader {
	if s, ok := c.(secretsPastCache); ok {
		return secretsCacheOnly{s}
	}
	return c
}

// secretsCacheOnly reads Secrets from the cache alone, and the rest as the
// manager's client does.
type secretsCacheOnly struct{ s secretsPastCache }

func (r secretsCacheOnly) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if sec, ok := obj.(*corev1.Secret); ok {
		return r.s.cached(ctx, key, sec, opts...)
	}
	return r.s.Client.Get(ctx, key, obj, opts...)
}

func (r secretsCacheOnly) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.s.Client.List(ctx, list, opts...)
}

func (s secretsPastCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.SecretList); ok {
		secretReadsPastCache.Inc()
		return s.api.List(ctx, list, opts...)
	}
	return s.Client.List(ctx, list, opts...)
}
