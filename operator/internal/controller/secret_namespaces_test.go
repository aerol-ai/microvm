package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// secretsAPI is a fake API server's Secrets, with a RoleBinding switch for
// each namespace: in a namespace refused, a list or watch of Secrets gets
// Forbidden, as from the API server with no RoleBinding there.
type secretsAPI struct {
	cs *k8sfake.Clientset

	mu      sync.Mutex
	refused map[string]bool
	// failing namespaces get a 500 on a list: not a refusal.
	failing map[string]bool
	lists   map[string]int
	watches map[string][]watch.Interface
}

func newSecretsAPI(objs ...runtime.Object) *secretsAPI {
	a := &secretsAPI{cs: k8sfake.NewClientset(objs...), refused: map[string]bool{}, failing: map[string]bool{},
		lists: map[string]int{}, watches: map[string][]watch.Interface{}}
	a.cs.PrependReactor("list", "secrets", func(act k8stesting.Action) (bool, runtime.Object, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		ns := act.GetNamespace()
		a.lists[ns]++
		switch {
		case a.refused[ns]:
			return true, nil, apierrors.NewForbidden(secretsResource, "", errors.New("no RoleBinding"))
		case a.failing[ns]:
			return true, nil, apierrors.NewInternalError(errors.New("etcd is down"))
		}
		return false, nil, nil
	})
	a.cs.PrependWatchReactor("secrets", func(act k8stesting.Action) (bool, watch.Interface, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		ns := act.GetNamespace()
		if a.refused[ns] {
			return true, nil, apierrors.NewForbidden(secretsResource, "", errors.New("no RoleBinding"))
		}
		w, err := a.cs.Tracker().Watch(act.GetResource(), ns)
		if err == nil {
			a.watches[ns] = append(a.watches[ns], w)
		}
		return true, w, err
	})
	return a
}

// refuse takes away (or gives back) the RoleBinding in ns, and ends the
// watches open there, as the API server does at a watch's timeout.
func (a *secretsAPI) refuse(ns string, refused bool) {
	a.mu.Lock()
	a.refused[ns] = refused
	open := a.watches[ns]
	a.watches[ns] = nil
	a.mu.Unlock()
	for _, w := range open {
		w.Stop()
	}
}

func (a *secretsAPI) listsIn(ns string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lists[ns]
}

func (a *secretsAPI) cache(t *testing.T) *NamespaceSecrets {
	t.Helper()
	s := NewNamespaceSecrets(a.cs, SharedSecretSelector())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.Start(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s
}

// labeledSecret is a Secret in ns that a shared operator's cache selects,
// or one it does not when labeled is false.
func labeledSecret(ns, name string, labeled bool) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Data: map[string][]byte{"k": []byte(name)}}
	if labeled {
		s.Labels = map[string]string{LabelName: "aerolvm"}
	}
	return s
}

// A namespace's Secrets come from one informer, started at the first read
// there and listed once: only the labeled ones, without managedFields.
func TestNamespaceSecretsReadsATrialNamespace(t *testing.T) {
	admin := labeledSecret("trial-a", "admin", true)
	admin.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "aerolvm-shared-operator"}}
	api := newSecretsAPI(admin, labeledSecret("trial-a", "pull", false), labeledSecret("trial-b", "admin", true))
	s := api.cache(t)
	ctx := context.Background()
	var got corev1.Secret
	if err := s.Get(ctx, client.ObjectKey{Namespace: "trial-a", Name: "admin"}, &got); err != nil || string(got.Data["k"]) != "admin" {
		t.Fatalf("a labeled Secret: %v, %v", err, got.Data)
	}
	if got.ManagedFields != nil {
		t.Errorf("the cache keeps managedFields %v", got.ManagedFields)
	}
	if err := s.Get(ctx, client.ObjectKey{Namespace: "trial-a", Name: "pull"}, &got); !apierrors.IsNotFound(err) {
		t.Fatalf("a Secret without the label: %v, want NotFound from the cache", err)
	}
	if err := s.Get(ctx, client.ObjectKey{Namespace: "trial-a", Name: "admin"}, &got); err != nil || api.listsIn("trial-a") != 1 {
		t.Fatalf("a second read: %v, %d lists; want the informer's one", err, api.listsIn("trial-a"))
	}
	if s.Namespaces() != 1 || api.listsIn("trial-b") != 0 {
		t.Fatalf("namespaces read %d, trial-b listed %d times: want trial-a alone", s.Namespaces(), api.listsIn("trial-b"))
	}
	// A Secret made later shows through the watch.
	if _, err := api.cs.CoreV1().Secrets("trial-a").Create(ctx, labeledSecret("trial-a", "token", true), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return s.Get(ctx, client.ObjectKey{Namespace: "trial-a", Name: "token"}, &got) == nil })
}

// A namespace with no RoleBinding (kube-system, say): Forbidden, and no
// informer kept. A RoleBinding added later is found at the next read.
func TestNamespaceSecretsRefusedNamespace(t *testing.T) {
	api := newSecretsAPI(labeledSecret("kube-system", "aws-creds", true))
	api.refuse("kube-system", true)
	s := api.cache(t)
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "kube-system", Name: "aws-creds"}
	var got corev1.Secret
	err := s.Get(ctx, key, &got)
	if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "namespace kube-system") || got.Data != nil {
		t.Fatalf("a namespace refused: %v, data %v; want Forbidden and nothing read", err, got.Data)
	}
	if s.Namespaces() != 0 {
		t.Fatalf("an informer kept for a namespace refused: %d", s.Namespaces())
	}
	api.refuse("kube-system", false)
	if err := s.Get(ctx, key, &got); err != nil {
		t.Fatalf("after a RoleBinding was added: %v", err)
	}
}

// A RoleBinding taken away: the watch's end, then the list refused, drop
// the namespace's informer, and the next read is Forbidden, not the
// Secrets it held.
func TestNamespaceSecretsRoleBindingTakenAway(t *testing.T) {
	api := newSecretsAPI(labeledSecret("trial-a", "admin", true))
	s := api.cache(t)
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "trial-a", Name: "admin"}
	var got corev1.Secret
	if err := s.Get(ctx, key, &got); err != nil {
		t.Fatal(err)
	}
	api.refuse("trial-a", true)
	eventually(t, func() bool { return apierrors.IsForbidden(s.Get(ctx, key, &corev1.Secret{})) })
}

// A namespace whose list fails for another reason: no refusal, and the
// read ends at the wait with that said.
func TestNamespaceSecretsListFails(t *testing.T) {
	api := newSecretsAPI()
	api.failing["trial-a"] = true
	s := api.cache(t)
	s.wait = 50 * time.Millisecond
	err := s.Get(context.Background(), client.ObjectKey{Namespace: "trial-a", Name: "admin"}, &corev1.Secret{})
	if err == nil || apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || !strings.Contains(err.Error(), "did not end") {
		t.Fatalf("a list that fails: %v", err)
	}
}

// A namespace that stops being a trial's drops its informer: by the gate
// (ForgetNamespace) or by the namespace informer's delete, the label taken
// off or the namespace deleted. Start's end stops every informer.
func TestNamespaceSecretsForgotten(t *testing.T) {
	api := newSecretsAPI(labeledSecret("trial-a", "admin", true), labeledSecret("trial-b", "admin", true), labeledSecret("trial-c", "admin", true))
	s := api.cache(t)
	ctx := context.Background()
	for _, ns := range []string{"trial-a", "trial-b", "trial-c"} {
		if err := s.Get(ctx, client.ObjectKey{Namespace: ns, Name: "admin"}, &corev1.Secret{}); err != nil {
			t.Fatal(err)
		}
	}
	s.ForgetNamespace("trial-a")
	s.ForgetNamespace("never-read")
	h := s.NamespaceHandler()
	h.OnDelete(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "trial-b"}})
	h.OnDelete(toolscache.DeletedFinalStateUnknown{Key: "trial-c", Obj: &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "trial-c"}}})
	h.OnDelete("not an object")
	if n := s.Namespaces(); n != 0 {
		t.Fatalf("%d namespaces still read", n)
	}
	if s.NeedLeaderElection() {
		t.Error("the Secret cache waits for the leader lease: reads before it would block")
	}
	// Start's end stops what is left.
	s2 := NewNamespaceSecrets(api.cs, SharedSecretSelector())
	ctx2, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s2.Start(ctx2)
		close(done)
	}()
	if err := s2.Get(ctx, client.ObjectKey{Namespace: "trial-a", Name: "admin"}, &corev1.Secret{}); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	if s2.Namespaces() != 0 {
		t.Fatal("informers left after Start ended")
	}
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("not within 10s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
