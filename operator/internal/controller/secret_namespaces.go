package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A shared operator holds no right to Secrets in its ClusterRole (#2670
// review, r3): a taken-over operator could otherwise read every Secret in
// the Kubernetes cluster, kube-system's, a paid cell's keys and the DNS
// token of whatever made the trials. Its Secret rights come from the
// chart's trial Secrets ClusterRole, bound by a RoleBinding in each trial
// namespace and nowhere else, so it can read a Secret only where a trial
// lives. Kubernetes cannot list or watch Secrets across namespaces with
// such rights, so the cache is one informer per trial namespace, started
// at the first read there (NamespaceSecrets), all on the operator's one
// rate limit (limitAPI). A steady pass then reads no Secret from the API
// server, as before (TestSharedSteadyPassReadsNoSecretPastCache).
//
// A namespace whose list or watch the API server refuses (no RoleBinding
// there, or one taken away) drops its informer: a cell there is refused
// (ReasonNoSecretAccess) and tried again a minute later. A namespace that
// loses its trial label drops its informer at once (ForgetNamespace),
// before the RoleBinding goes (Trial to paid). An open watch outlives a
// RoleBinding taken away until the API server ends it (5 to 10 minutes,
// client-go's watch timeout): what the hand-off's order, label first, is
// for.

// secretsResource names Secrets in the errors made here.
var secretsResource = schema.GroupResource{Resource: "secrets"}

// NamespaceSecrets is a shared operator's Secret cache: one informer for
// each trial namespace it reads a Secret in, holding the Secrets that
// carry the selector's labels. The zero value is not usable: see
// NewNamespaceSecrets.
type NamespaceSecrets struct {
	client   kubernetes.Interface
	selector string
	// wait bounds how long a read waits for a namespace's first list.
	wait time.Duration
	// base is every informer's parent: Start's end stops them all.
	base context.Context
	stop context.CancelFunc

	mu   sync.Mutex
	byNS map[string]*namespaceSecrets
}

type namespaceSecrets struct {
	inf  toolscache.SharedIndexInformer
	stop context.CancelFunc
	// refused is closed when the API server refuses the list or watch;
	// why says what it said.
	refused chan struct{}
	once    sync.Once
	why     error
}

func (n *namespaceSecrets) refuse(err error) {
	n.once.Do(func() {
		n.why = err
		close(n.refused)
	})
}

func (n *namespaceSecrets) isRefused() bool {
	select {
	case <-n.refused:
		return true
	default:
		return false
	}
}

// NewNamespaceSecrets is a cache of the Secrets sel selects, read through
// cs one namespace at a time.
func NewNamespaceSecrets(cs kubernetes.Interface, sel labels.Selector) *NamespaceSecrets {
	base, stop := context.WithCancel(context.Background())
	return &NamespaceSecrets{client: cs, selector: sel.String(), wait: 30 * time.Second, base: base, stop: stop,
		byNS: map[string]*namespaceSecrets{}}
}

// Start holds the informers until ctx ends, then stops them: the
// manager's runnable.
func (s *NamespaceSecrets) Start(ctx context.Context) error {
	<-ctx.Done()
	s.stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for ns, n := range s.byNS {
		n.stop()
		delete(s.byNS, ns)
	}
	return nil
}

// NeedLeaderElection is false: Start only holds what reads start.
func (s *NamespaceSecrets) NeedLeaderElection() bool { return false }

// Get reads the Secret key from its namespace's informer, starting it at
// the first read there. NotFound: the informer holds no such Secret.
// Forbidden: the API server refused this operator the namespace's Secrets.
func (s *NamespaceSecrets) Get(ctx context.Context, key client.ObjectKey, out *corev1.Secret) error {
	n, err := s.ready(ctx, key.Namespace)
	if err != nil {
		return err
	}
	item, ok, err := n.inf.GetStore().GetByKey(key.String())
	if err != nil {
		return err
	}
	if !ok {
		return apierrors.NewNotFound(secretsResource, key.Name)
	}
	item.(*corev1.Secret).DeepCopyInto(out)
	return nil
}

// Namespaces is how many namespaces the cache reads Secrets in now.
func (s *NamespaceSecrets) Namespaces() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byNS)
}

// ForgetNamespace stops ns's informer and drops what it holds: a namespace
// that is no longer a trial's.
func (s *NamespaceSecrets) ForgetNamespace(ns string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.byNS[ns]; n != nil {
		n.stop()
		delete(s.byNS, ns)
	}
}

// NamespaceHandler forgets a namespace's Secrets when the shared operator's
// namespace informer, which holds trial namespaces only, drops it: the
// label taken off (a hand-off), or the namespace deleted.
func (s *NamespaceSecrets) NamespaceHandler() toolscache.ResourceEventHandler {
	return toolscache.ResourceEventHandlerFuncs{DeleteFunc: func(obj any) {
		if d, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		if o, ok := obj.(client.Object); ok {
			s.ForgetNamespace(o.GetName())
		}
	}}
}

// ready is ns's informer once its first list is in. A refused one is
// dropped and started again, so a RoleBinding added later is found.
func (s *NamespaceSecrets) ready(ctx context.Context, ns string) (*namespaceSecrets, error) {
	s.mu.Lock()
	n := s.byNS[ns]
	if n != nil && n.isRefused() {
		n.stop()
		n = nil
	}
	if n == nil {
		n = s.start(ns)
		s.byNS[ns] = n
	}
	s.mu.Unlock()
	if n.inf.HasSynced() {
		return n, nil
	}
	wait, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-n.refused:
			s.drop(ns, n)
			return nil, apierrors.NewForbidden(secretsResource, "",
				fmt.Errorf("this operator may not read Secrets in namespace %s (no RoleBinding there to the trial Secrets ClusterRole): %w", ns, n.why))
		case <-wait.Done():
			return nil, fmt.Errorf("the Secrets of namespace %s: the first list did not end in %s: %w", ns, s.wait, wait.Err())
		case <-tick.C:
			if n.inf.HasSynced() {
				return n, nil
			}
		}
	}
}

// drop removes n, if it is still ns's informer.
func (s *NamespaceSecrets) drop(ns string, n *namespaceSecrets) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byNS[ns] == n {
		n.stop()
		delete(s.byNS, ns)
	}
}

func (s *NamespaceSecrets) start(ns string) *namespaceSecrets {
	ctx, cancel := context.WithCancel(s.base)
	n := &namespaceSecrets{stop: cancel, refused: make(chan struct{})}
	secrets := s.client.CoreV1().Secrets(ns)
	lw := &toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			o.LabelSelector = s.selector
			return secrets.List(ctx, o)
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			o.LabelSelector = s.selector
			return secrets.Watch(ctx, o)
		},
	}
	n.inf = toolscache.NewSharedIndexInformer(toolscache.ToListWatcherWithWatchListSemantics(lw, s.client), &corev1.Secret{}, 0, toolscache.Indexers{})
	_ = n.inf.SetTransform(func(o any) (any, error) {
		if m, ok := o.(metav1.Object); ok {
			m.SetManagedFields(nil)
		}
		return o, nil
	})
	_ = n.inf.SetWatchErrorHandlerWithContext(func(ctx context.Context, r *toolscache.Reflector, err error) {
		if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
			// No retry against a refusal: the next read starts again.
			n.refuse(err)
			cancel()
			return
		}
		toolscache.DefaultWatchErrorHandler(ctx, r, err)
	})
	go n.inf.RunWithContext(ctx)
	return n
}
