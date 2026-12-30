package controller

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A shared operator's cache holds only Secrets with AerolVM's label; a
// Secret it does not have is read from the API server. The cache here is
// a client that holds what a label-filtered cache would.
func TestSecretsPastCache(t *testing.T) {
	ours := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-operator-token", Namespace: "trial-a", Labels: map[string]string{LabelName: "aerolvm"}}}
	theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "enrollment", Namespace: "trial-a"}}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "aerolvm-pod-templates", Namespace: "trial-a"}}
	if !SharedSecretSelector().Matches(labels.Set(ours.Labels)) || SharedSecretSelector().Matches(labels.Set(theirs.Labels)) {
		t.Fatal("the selector does not split AerolVM's Secrets from the rest")
	}
	cache := newFakeClient(t, ours.DeepCopy())
	api := newFakeClient(t, ours.DeepCopy(), theirs.DeepCopy(), cm.DeepCopy())
	c := SecretsPastCache(cache, api)
	ctx := context.Background()
	get := func(obj client.Object, name string) (error, float64) {
		before := testutilCounter(secretReadsPastCache)
		err := c.Get(ctx, types.NamespacedName{Namespace: "trial-a", Name: name}, obj)
		return err, testutilCounter(secretReadsPastCache) - before
	}
	if err, past := get(&corev1.Secret{}, ours.Name); err != nil || past != 0 {
		t.Fatalf("a cached Secret: %v, %v reads past the cache", err, past)
	}
	var s corev1.Secret
	if err, past := get(&s, theirs.Name); err != nil || past != 1 || s.Name != theirs.Name {
		t.Fatalf("a Secret without the label: %v, %v reads past the cache", err, past)
	}
	if err, past := get(&corev1.Secret{}, "none"); !apierrors.IsNotFound(err) || past != 1 {
		t.Fatalf("an absent Secret: %v, %v reads past the cache", err, past)
	}
	// Anything else is the cache's answer, NotFound included.
	if err, past := get(&corev1.ConfigMap{}, cm.Name); !apierrors.IsNotFound(err) || past != 0 {
		t.Fatalf("a ConfigMap: %v, %v reads past the cache", err, past)
	}
	// A Secret list always goes past the cache: a filtered one would leave
	// out the Secrets without the label, with no error.
	before := testutilCounter(secretReadsPastCache)
	var list corev1.SecretList
	if err := c.List(ctx, &list, client.InNamespace("trial-a")); err != nil || len(list.Items) != 2 || testutilCounter(secretReadsPastCache)-before != 1 {
		t.Fatalf("Secret list = %d items, %v", len(list.Items), err)
	}
	var cms corev1.ConfigMapList
	if err := c.List(ctx, &cms, client.InNamespace("trial-a")); err != nil || len(cms.Items) != 0 {
		t.Fatalf("a ConfigMap list is the cache's: %d items, %v", len(cms.Items), err)
	}
	// cacheOnly takes the cache's answer; any other reader is itself.
	before = testutilCounter(secretReadsPastCache)
	if err := cacheOnly(c).Get(ctx, types.NamespacedName{Namespace: "trial-a", Name: theirs.Name}, &corev1.Secret{}); !apierrors.IsNotFound(err) || testutilCounter(secretReadsPastCache) != before {
		t.Fatalf("cacheOnly: %v", err)
	}
	if cacheOnly(api) != api {
		t.Fatal("cacheOnly changed a reader that is not SecretsPastCache")
	}
}

// pastCacheLog is the API side of SecretsPastCache in a test: it names
// each Secret read that left the cache, and answers from the same fake.
type pastCacheLog struct {
	client.Reader
	mu   sync.Mutex
	keys []string
}

func (l *pastCacheLog) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	l.mu.Lock()
	l.keys = append(l.keys, key.String())
	l.mu.Unlock()
	return l.Reader.Get(ctx, key, obj, opts...)
}

func (l *pastCacheLog) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	l.mu.Lock()
	l.keys = append(l.keys, fmt.Sprintf("list %T", list))
	l.mu.Unlock()
	return l.Reader.List(ctx, list, opts...)
}

func (l *pastCacheLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.keys
	l.keys = nil
	return out
}

// A shared operator's steady pass over a serving trial cell reads no
// Secret past the cache. Every 30 s, for each cell, such a read would be
// one API call: 1,000 trials would send the API server about 33 a second
// for Secrets that are not there (a spent join token, an acme-dns account
// the cell never had).
func TestSharedSteadyPassReadsNoSecretPastCache(t *testing.T) {
	ctx := context.Background()
	const ns = "trial-a"
	fake := newFakeClient(t, append([]client.Object{trialIn(ns), templatesIn(t, ns), machine("m1")}, apiServerObjects()...)...)
	past := &pastCacheLog{Reader: fake}
	cl := SecretsPastCache(fake, past)
	api := newFakeAPI()
	cr := &ClusterReconciler{Client: cl, Scheme: fake.Scheme(), Recorder: record.NewFakeRecorder(1000), API: api.factory, Now: time.Now, TrialsOnly: true}
	nr := &NodeReconciler{Client: cl, Scheme: fake.Scheme(), Recorder: record.NewFakeRecorder(1000), API: api.factory,
		TrialsOnly: true, Templates: "aerolvm-pod-templates", Now: time.Now, JoinURL: testJoinURL, JoinCA: func() ([]byte, error) { return testJoinCA, nil }}
	cell := types.NamespacedName{Namespace: ns, Name: "prod"}
	server := types.NamespacedName{Namespace: ns, Name: "prod-server-0"}
	pass := func() {
		t.Helper()
		if _, err := cr.Reconcile(ctx, ctrl.Request{NamespacedName: cell}); err != nil {
			t.Fatalf("cell: %v", err)
		}
		if _, err := nr.Reconcile(ctx, ctrl.Request{NamespacedName: server}); err != nil && !apierrors.IsNotFound(err) {
			t.Fatalf("server: %v", err)
		}
	}
	pass()
	pass()
	var p corev1.Pod
	if err := fake.Get(ctx, server, &p); err != nil {
		t.Fatalf("no server pod: %v", err)
	}
	p.Spec.NodeName = "m1"
	if err := fake.Update(ctx, &p); err != nil {
		t.Fatal(err)
	}
	p.Status.Phase = corev1.PodRunning
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: AgentContainer, Ready: true, Image: p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Image, ImageID: "sha256:old"}}
	if err := fake.Status().Update(ctx, &p); err != nil {
		t.Fatal(err)
	}
	api.nodes["prod-server-0"] = aerolapi.Node{Alive: true, Version: "v0.7.2",
		Capacity: aerolapi.Capacity{CPUBudget: 4, MemoryBudgetMB: 4096}}
	pass()
	pass()
	var n v1.AerolNode
	if err := fake.Get(ctx, server, &n); err != nil || n.Status.State != v1.StateServing {
		t.Fatalf("server state %q, %v", n.Status.State, err)
	}
	past.take()
	pass()
	if keys := past.take(); len(keys) != 0 {
		t.Fatalf("a steady pass read %d Secrets past the cache: %v", len(keys), keys)
	}
}
