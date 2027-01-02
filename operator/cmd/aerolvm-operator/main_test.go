package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"github.com/aerol-ai/microvm/operator/internal/controller"
	"github.com/aerol-ai/microvm/operator/internal/imagelist"
	guard "github.com/aerol-ai/microvm/operator/internal/webhook"
)

func TestParse(t *testing.T) {
	if _, err := parse(nil); err == nil {
		t.Fatal("no namespace accepted")
	}
	o, err := parse([]string{"--namespace", "aerolvm-system", "--service-account", "aerolvm-operator"})
	if err != nil || o.workerNamespace != "aerolvm-system" || o.templates != "aerolvm-pod-templates" || !o.leaderElect {
		t.Fatalf("defaults = %+v %v", o, err)
	}
	if o.nodeConcurrency != controller.DefaultNodeConcurrency {
		t.Fatalf("node concurrency %d", o.nodeConcurrency)
	}
	// Release images run by digest, each checked against GitHub's signed
	// image list, unless the operator is told otherwise.
	if p := imagePins(o); !o.pinDigests || p == nil || p.Resolver == nil {
		t.Fatalf("pins = %+v (pin-image-digests %v)", p, o.pinDigests)
	} else if v, ok := p.Verifier.(*imagelist.Verifier); !ok || v.BaseURL != imagelist.DefaultBaseURL {
		t.Fatalf("verifier = %#v", p.Verifier)
	}
	for _, tc := range []struct {
		name     string
		args     []string
		pins     bool   // imagePins is not nil
		verifier string // the verifier's BaseURL; "" is no verifier
		bad      bool   // parse refuses it
	}{
		{name: "pinning off turns the check off", args: []string{"--pin-image-digests=false"}},
		{name: "pinning off, check left on", args: []string{"--pin-image-digests=false", "--verify-image-signatures=true"}},
		{name: "check off, still pinned", args: []string{"--verify-image-signatures=false"}, pins: true},
		{name: "mirror", args: []string{"--release-url", "https://mirror.example/aerolvm/releases/"}, pins: true, verifier: "https://mirror.example/aerolvm/releases"},
		{name: "plain http mirror", args: []string{"--release-url", "http://10.0.0.5:8080"}, pins: true, verifier: "http://10.0.0.5:8080"},
		{name: "upper-case scheme", args: []string{"--release-url", "HTTPS://mirror.example//"}, pins: true, verifier: "HTTPS://mirror.example"},
		{name: "empty", args: []string{"--release-url", ""}, bad: true},
		{name: "relative", args: []string{"--release-url", "mirror.example/releases"}, bad: true},
		{name: "no host", args: []string{"--release-url", "https:///releases"}, bad: true},
		{name: "other scheme", args: []string{"--release-url", "ftp://mirror.example/releases"}, bad: true},
		{name: "credentials", args: []string{"--release-url", "https://user:pass@mirror.example/releases"}, bad: true},
		{name: "query", args: []string{"--release-url", "https://mirror.example/releases?token=x"}, bad: true},
		{name: "fragment", args: []string{"--release-url", "https://mirror.example/releases#x"}, bad: true},
		{name: "not a URL", args: []string{"--release-url", "https://mirror example/%zz"}, bad: true},
		{name: "checked with verification off", args: []string{"--verify-image-signatures=false", "--release-url", "mirror"}, bad: true},
	} {
		o, err := parse(append([]string{"--namespace", "a"}, tc.args...))
		if tc.bad {
			if err == nil || !strings.Contains(err.Error(), "--release-url") {
				t.Errorf("%s: parse = %v, want a --release-url error", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: parse: %v", tc.name, err)
			continue
		}
		p := imagePins(o)
		if (p != nil) != tc.pins {
			t.Errorf("%s: pins = %+v, want pins %v", tc.name, p, tc.pins)
			continue
		}
		got := ""
		if p != nil && p.Verifier != nil {
			got = p.Verifier.(*imagelist.Verifier).BaseURL
		}
		if got != tc.verifier {
			t.Errorf("%s: verifier base %q, want %q", tc.name, got, tc.verifier)
		}
	}
	o, err = parse([]string{"--namespace", "a", "--worker-namespace", "b", "--leader-elect=false", "--node-concurrency", "4"})
	if err != nil || o.workerNamespace != "b" || o.leaderElect || o.nodeConcurrency != 4 {
		t.Fatalf("flags = %+v %v", o, err)
	}
	if _, err := parse([]string{"--namespace", "a", "--node-concurrency", "0"}); err == nil {
		t.Fatal("no node workers accepted")
	}
	if _, err := parse([]string{"--nope"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	// A joining pod's CA is the webhook certificate's, unless named.
	o, err = parse([]string{"--namespace", "a", "--webhook-cert-dir", "/certs", "--join-url", "https://op.a.svc/v1/join-token"})
	if err != nil || o.joinCAFile != "/certs/ca.crt" || o.joinURL != "https://op.a.svc/v1/join-token" {
		t.Fatalf("join flags = %+v %v", o, err)
	}
	if o, _ = parse([]string{"--namespace", "a", "--join-ca-file", "/x/ca.pem"}); o.joinCAFile != "/x/ca.pem" {
		t.Fatalf("join-ca-file = %q", o.joinCAFile)
	}
	// The sandbox namespace (pod mode) is a namespace of its own.
	if o, err = parse([]string{"--namespace", "a", "--worker-namespace", "b", "--sandbox-namespace", "c"}); err != nil || o.sandboxNamespace != "c" {
		t.Fatalf("sandbox-namespace = %+v %v", o, err)
	}
	for _, ns := range []string{"a", "b"} {
		if _, err := parse([]string{"--namespace", "a", "--worker-namespace", "b", "--sandbox-namespace", ns}); err == nil {
			t.Fatalf("--sandbox-namespace %s, a namespace of the operator's, accepted", ns)
		}
	}
	// The gateway policies live in the sandbox namespace: none without one.
	if o, err = parse([]string{"--namespace", "a", "--sandbox-namespace", "c", "--sandbox-gateway-policies"}); err != nil || !o.gatewayPolicies {
		t.Fatalf("sandbox-gateway-policies = %+v %v", o, err)
	}
	if _, err := parse([]string{"--namespace", "a", "--sandbox-gateway-policies"}); err == nil {
		t.Fatal("--sandbox-gateway-policies without --sandbox-namespace accepted")
	}
	if s := newScheme(); !s.IsGroupRegistered("aerolvm.io") {
		t.Fatal("scheme lacks the aerolvm.io group")
	}
}

// wire adds both controllers, the delete guard and the health checks to a
// manager without starting it, so no API server is needed. run's own error
// path is a config that does not parse.
func TestWire(t *testing.T) {
	o, err := parse([]string{"--namespace", "aerolvm-system", "--worker-namespace", "aerolvm-workers", "--service-account", "aerolvm-operator"})
	if err != nil {
		t.Fatal(err)
	}
	scheme := newScheme()
	// A mapper from the scheme: wiring asks for resource mappings, and the
	// default mapper would ask the (absent) API server.
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range scheme.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	// controller-runtime checks the controllers' names process-wide, so
	// with -count=2 the second run would find them taken.
	skip := true
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme: scheme,
		MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
			return mapper, nil
		},
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		WebhookServer:          webhook.NewServer(webhook.Options{Port: 0, CertDir: t.TempDir()}),
		Controller:             config.Controller{SkipNameValidation: &skip},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := wire(mgr, o, scheme); err != nil {
		t.Fatalf("wire: %v", err)
	}
	if err := followTrialSecrets(mgr); err != nil || controller.NamespaceSecretsOf(mgr.GetClient()) != nil {
		t.Fatalf("an operator of one cell follows trial Secrets: %v", err)
	}
	if code := guardAnswer(t, mgr); code == http.StatusNotFound {
		t.Fatal("an operator of one cell has no pod guard")
	}
	// Wired twice: the index is already there, and wire says so.
	if err := wire(mgr, o, scheme); err == nil {
		t.Fatal("a second wire of one manager returned nil")
	}
	// Two more managers that do check the names: the second finds them
	// taken by the first (or by a run before this one, with -count=N),
	// and wire says so. The first's answer depends on the runs before it.
	var errs []error
	for range 2 {
		mgrN, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
			Scheme: scheme,
			MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
				return mapper, nil
			},
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			WebhookServer:          webhook.NewServer(webhook.Options{Port: 0, CertDir: t.TempDir()}),
		})
		if err != nil {
			t.Fatal(err)
		}
		errs = append(errs, wire(mgrN, o, scheme))
	}
	if err := errs[1]; err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("a controller name used twice: %v", err)
	}
	if err := run([]string{"--nope"}); err == nil {
		t.Fatal("run accepted an unknown flag")
	}
}

// With no kubeconfig and no in-cluster settings run stops at the config.
func TestRunWithoutConfig(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("HOME", t.TempDir())
	if err := run([]string{"--namespace", "a"}); err == nil {
		t.Fatal("run with no config returned nil")
	}
}

// run with good flags gets as far as wiring, which needs the API server: a
// kubeconfig that points nowhere is an error, not an exit.
func TestRunWithoutAPIServer(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kc, []byte(`apiVersion: v1
kind: Config
clusters: [{name: x, cluster: {server: "http://127.0.0.1:1"}}]
contexts: [{name: x, context: {cluster: x, user: x}}]
users: [{name: x, user: {}}]
current-context: x
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)
	err := run([]string{"--namespace", "a", "--metrics-bind-address", "0", "--health-probe-bind-address", "0", "--leader-elect=false"})
	if err == nil {
		t.Fatal("run with no API server returned nil")
	}
}

// A shared operator (--watch-all-namespaces) runs control-only trials, which
// have no workers: it takes no worker or sandbox namespace. The cluster
// controller's workers and resync are settings for it, with today's
// values as the defaults.
func TestParseSharedOperator(t *testing.T) {
	o, err := parse([]string{"--namespace", "aerolvm-system"})
	if err != nil || o.watchAll || o.clusterConcurrency != 1 || o.clusterResync != controller.DefaultClusterResync {
		t.Fatalf("defaults = %+v %v", o, err)
	}
	o, err = parse([]string{"--namespace", "aerolvm-trials", "--watch-all-namespaces", "--cluster-concurrency", "8", "--cluster-resync", "2m"})
	// No one ConfigMap name: each cell's pod templates are its release's,
	// from its namespace's label.
	if err != nil || !o.watchAll || o.workerNamespace != "" || o.clusterConcurrency != 8 || o.clusterResync != 2*time.Minute || o.joinCAFile == "" || o.templates != "" {
		t.Fatalf("shared = %+v %v", o, err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"a worker namespace", []string{"--watch-all-namespaces", "--worker-namespace", "w"}, "no workers"},
		{"a sandbox namespace", []string{"--watch-all-namespaces", "--sandbox-namespace", "s"}, "no workers"},
		{"gateway policies", []string{"--watch-all-namespaces", "--sandbox-namespace", "s", "--sandbox-gateway-policies"}, "no workers"},
		{"one pod-templates name, shared", []string{"--watch-all-namespaces", "--pod-templates", "trial-pod-templates"}, "drop --pod-templates"},
		{"no cluster workers", []string{"--cluster-concurrency", "0"}, "--cluster-concurrency"},
		{"a resync too short", []string{"--cluster-resync", "1s"}, "--cluster-resync"},
		{"a bad release URL, shared", []string{"--watch-all-namespaces", "--release-url", "mirror"}, "--release-url"},
		{"a negative rate", []string{"--kube-api-qps", "-1"}, "--kube-api-qps"},
		{"a negative burst", []string{"--kube-api-qps", "50", "--kube-api-burst", "-1"}, "--kube-api-burst"},
		{"a burst with no rate", []string{"--kube-api-burst", "100"}, "a burst needs a rate"},
	} {
		if _, err := parse(append([]string{"--namespace", "a"}, tc.args...)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: parse = %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
}

// The cache sets the operator's reach. One operator per install: its own
// namespace and the worker namespace, every Secret in them cached. Shared:
// every namespace, Secrets cached only with AerolVM's label, and the
// client reads the rest past the cache.
func TestManagerOptions(t *testing.T) {
	scheme := newScheme()
	o, _ := parse([]string{"--namespace", "aerolvm-system", "--worker-namespace", "aerolvm-workers"})
	one := managerOptions(o, scheme, nil)
	if len(one.Cache.DefaultNamespaces) != 2 || one.Cache.ByObject != nil || one.NewClient == nil || one.LeaderElectionConfig != nil {
		t.Fatalf("one install: namespaces %v, by object %v, own client %v", one.Cache.DefaultNamespaces, one.Cache.ByObject, one.NewClient != nil)
	}
	// Its own client is the read seam (#2833): a Get of an object that
	// does not decode gives the error, not a stub.
	cl, err := one.NewClient(&rest.Config{Host: "https://api.example"}, client.Options{Scheme: scheme, Mapper: meta.NewDefaultRESTMapper(nil)})
	if err != nil || fmt.Sprintf("%T", cl) != "controller.tolerantClient" {
		t.Fatalf("one install's client %T, %v", cl, err)
	}
	o, _ = parse([]string{"--namespace", "aerolvm-trials", "--watch-all-namespaces"})
	// The leader election's own config, with no client limit (limitAPI).
	leader := &rest.Config{Host: "https://leader.example"}
	shared := managerOptions(o, scheme, leader)
	if len(shared.Cache.DefaultNamespaces) != 0 || shared.NewClient == nil || !shared.LeaderElection || shared.LeaderElectionConfig != leader {
		t.Fatalf("shared: namespaces %v, own client %v", shared.Cache.DefaultNamespaces, shared.NewClient != nil)
	}
	// Pods and ConfigMaps: only AerolVM's are cached. No Secrets (#2670
	// review, r3): the manager neither caches nor lists them across
	// namespaces, where the operator has no right to them.
	if !slices.ContainsFunc(shared.Client.Cache.DisableFor, func(o client.Object) bool { _, ok := o.(*corev1.Secret); return ok }) {
		t.Errorf("the shared client caches Secrets: disabled for %v", shared.Client.Cache.DisableFor)
	}
	sel := map[string]string{}
	for obj, by := range shared.Cache.ByObject {
		switch obj.(type) {
		case *corev1.Secret:
			sel["Secret"] = by.Label.String()
		case *corev1.Pod:
			sel["Pod"] = by.Label.String()
		case *corev1.ConfigMap:
			sel["ConfigMap"] = by.Label.String()
		case *corev1.Namespace:
			sel["Namespace"] = by.Label.String()
		}
	}
	for kind, want := range map[string]string{"Secret": "", "Pod": "app.kubernetes.io/managed-by=aerolvm-operator", "ConfigMap": "app.kubernetes.io/name=aerolvm",
		"Namespace": "aerolvm.io/trial-cell=true"} {
		if sel[kind] != want {
			t.Errorf("%ss cached by %q, want %q", kind, sel[kind], want)
		}
	}
	// Its client reads a Secret through its namespace's own cache (here
	// one that cannot list, so an error that is not NotFound); any other
	// kind gets the cache's NotFound.
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range scheme.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	c, err := shared.NewClient(&rest.Config{Host: "http://127.0.0.1:1"}, client.Options{Scheme: scheme, Mapper: mapper, Cache: &client.CacheOptions{Reader: emptyCache{}}})
	if err != nil {
		t.Fatalf("shared client: %v", err)
	}
	if controller.NamespaceSecretsOf(c) == nil {
		t.Fatal("the shared client has no per-namespace Secret cache")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	key := client.ObjectKey{Namespace: "trial-a", Name: "enrollment"}
	if err := c.Get(ctx, key, &corev1.Secret{}); err == nil || apierrors.IsNotFound(err) {
		t.Fatalf("a Secret with no namespace cache: %v, want the cache's error", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Get(ctx, key, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a ConfigMap not in the cache: %v, want the cache's NotFound", err)
	}
	if _, err := shared.NewClient(&rest.Config{Host: "http://127.0.0.1:1", TLSClientConfig: rest.TLSClientConfig{CAFile: filepath.Join(t.TempDir(), "missing-ca.crt")}}, client.Options{Scheme: scheme}); err == nil {
		t.Fatal("a config the client cannot use was taken")
	}
}

// A shared operator wires as one per install does.
func TestWireShared(t *testing.T) {
	o, err := parse([]string{"--namespace", "aerolvm-trials", "--watch-all-namespaces", "--service-account", "aerolvm-operator"})
	if err != nil {
		t.Fatal(err)
	}
	scheme := newScheme()
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range scheme.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	opts := managerOptions(o, scheme, nil)
	opts.MapperProvider = func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil }
	opts.Metrics, opts.HealthProbeBindAddress = metricsserver.Options{BindAddress: "0"}, "0"
	opts.WebhookServer = webhook.NewServer(webhook.Options{Port: 0, CertDir: t.TempDir()})
	opts.LeaderElection = false
	// controller-runtime checks the controllers' names process-wide, as in
	// TestWire.
	skip := true
	opts.Controller.SkipNameValidation = &skip
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire(mgr, o, scheme); err != nil {
		t.Fatalf("wire: %v", err)
	}
	if err := followTrialSecrets(mgr); err != nil || controller.NamespaceSecretsOf(mgr.GetClient()) == nil {
		t.Fatalf("follow the trial Secrets: %v", err)
	}
	// No worker-pod delete guard: a trial has no workers.
	if code := guardAnswer(t, mgr); code != http.StatusNotFound {
		t.Fatalf("a shared operator answers the pod guard's path with %d, want 404", code)
	}
}

// guardAnswer is what mgr's webhook server answers a pod guard call with.
func guardAnswer(t *testing.T, mgr ctrl.Manager) int {
	t.Helper()
	w := httptest.NewRecorder()
	mgr.GetWebhookServer().WebhookMux().ServeHTTP(w, httptest.NewRequest(http.MethodPost, guard.Path, strings.NewReader("{}")))
	return w.Code
}

// emptyCache is a cache that holds nothing.
type emptyCache struct{}

func (emptyCache) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(schema.GroupResource{Resource: "any"}, key.Name)
}

func (emptyCache) List(context.Context, client.ObjectList, ...client.ListOption) error { return nil }

// --kube-api-qps and --kube-api-burst set the client's limit; with neither,
// the config is left as controller-runtime made it (no client limit).
func TestLimitAPI(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		qps   float32
		burst int
	}{
		{"no flag", nil, -1, 0},
		{"a rate and a burst", []string{"--kube-api-qps", "50", "--kube-api-burst", "120"}, 50, 120},
		{"a rate alone: twice the rate", []string{"--kube-api-qps", "40"}, 40, 80},
		{"a rate under one: a burst of one", []string{"--kube-api-qps", "0.25"}, 0.25, 1},
	} {
		o, err := parse(append([]string{"--namespace", "a"}, tc.args...))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cfg := &rest.Config{QPS: -1}
		leader := limitAPI(cfg, o)
		if cfg.QPS != tc.qps || cfg.Burst != tc.burst {
			t.Errorf("%s: QPS %v burst %d, want %v and %d", tc.name, cfg.QPS, cfg.Burst, tc.qps, tc.burst)
		}
		if tc.qps < 0 {
			if cfg.RateLimiter != nil || leader != nil {
				t.Errorf("%s: a limiter %v or a leader config %v with no limit", tc.name, cfg.RateLimiter, leader)
			}
			continue
		}
		if cfg.RateLimiter == nil || cfg.RateLimiter.QPS() != tc.qps {
			t.Errorf("%s: limiter %v, want one of %v a second", tc.name, cfg.RateLimiter, tc.qps)
		}
		// The leader election's config: as before the limit.
		if leader == nil || leader.RateLimiter != nil || leader.QPS != -1 || leader == cfg {
			t.Errorf("%s: leader config %+v, want a copy with no limit", tc.name, leader)
		}
	}
}

// The limit is the operator's, not each kind's: controller-runtime makes a
// REST client for each kind, and every one takes from the same bucket.
// With a rate of 1 and a burst of 1, the first call of any kind takes the
// one token and the next, of another kind, finds none (#2670 review).
func TestLimitAPIIsOneBucketForEveryKind(t *testing.T) {
	o, err := parse([]string{"--namespace", "a", "--kube-api-qps", "1", "--kube-api-burst", "1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &rest.Config{Host: "https://127.0.0.1:1", QPS: -1}
	leader := limitAPI(cfg, o)
	codecs := serializer.NewCodecFactory(newScheme())
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var limiters []flowcontrol.RateLimiter
	for _, gvk := range []schema.GroupVersionKind{{Version: "v1", Kind: "Pod"}, {Version: "v1", Kind: "Secret"}, {Group: "aerolvm.io", Version: "v1alpha1", Kind: "AerolCluster"}} {
		c, err := apiutil.RESTClientForGVK(gvk, false, false, rest.CopyConfig(cfg), codecs, hc)
		if err != nil {
			t.Fatal(err)
		}
		limiters = append(limiters, c.GetRateLimiter())
	}
	if !limiters[0].TryAccept() {
		t.Fatal("the first call found no token")
	}
	for i, l := range limiters {
		if l != limiters[0] {
			t.Errorf("kind %d has a bucket of its own", i)
		}
		if l.TryAccept() {
			t.Errorf("kind %d took a second token in the same instant: each kind has its own limit", i)
		}
	}
	// The leader election's client takes from no bucket at all.
	lc, err := apiutil.RESTClientForGVK(schema.GroupVersionKind{Group: "coordination.k8s.io", Version: "v1", Kind: "Lease"}, false, false, leader, codecs, hc)
	if err != nil {
		t.Fatal(err)
	}
	if rl := lc.GetRateLimiter(); rl != nil {
		t.Errorf("the leader election's client has a limiter %v", rl)
	}
}

func TestSetMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want int64
	}{
		{"the pod's limit: 85% of it", map[string]string{memoryLimitEnv: "536870912"}, 456340265},
		{"GOMEMLIMIT wins", map[string]string{memoryLimitEnv: "536870912", "GOMEMLIMIT": "400MiB"}, -1},
		{"no limit", nil, -1},
		{"not a number", map[string]string{memoryLimitEnv: "512Mi"}, -1},
		{"zero", map[string]string{memoryLimitEnv: "0"}, -1},
	} {
		got := int64(-1)
		limit, ok := setMemoryLimit(func(k string) string { return tc.env[k] }, func(n int64) int64 { got = n; return 0 })
		if got != tc.want || ok != (tc.want >= 0) || (ok && limit != tc.want) {
			t.Errorf("%s: set %d (%d, %v), want %d", tc.name, got, limit, ok, tc.want)
		}
	}
}

// restConfig is the config the manager gets: the kubeconfig's, with the
// limit of --kube-api-qps. Without the flag, controller-runtime's (no
// client limit).
func TestRestConfig(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kc, []byte(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:6443"}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: x, context: {cluster: c, user: u}}]
current-context: x
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)
	o, _ := parse([]string{"--namespace", "a", "--kube-api-qps", "50", "--kube-api-burst", "100"})
	cfg, leader, err := restConfig(o)
	if err != nil || cfg.QPS != 50 || cfg.Burst != 100 || cfg.RateLimiter == nil || cfg.Host != "https://127.0.0.1:6443" {
		t.Fatalf("restConfig = %+v, %v; want the kubeconfig's server, QPS 50 and burst 100 in one bucket", cfg, err)
	}
	if leader == nil || leader.Host != cfg.Host || leader.QPS >= 0 || leader.RateLimiter != nil {
		t.Fatalf("leader config %+v; want the same server with no client limit", leader)
	}
	if cfg.UserAgent != "" {
		t.Errorf("one install's user agent %q, want none set (client-go's default)", cfg.UserAgent)
	}
	// A shared operator writes as its own field manager.
	o, _ = parse([]string{"--namespace", "a", "--watch-all-namespaces"})
	if cfg, _, err = restConfig(o); err != nil || !strings.HasPrefix(cfg.UserAgent, SharedUserAgent+"/") {
		t.Fatalf("shared user agent %q, %v; want %s/<version>", cfg.UserAgent, err, SharedUserAgent)
	}
	o, _ = parse([]string{"--namespace", "a"})
	if cfg, leader, err = restConfig(o); err != nil || cfg.QPS >= 0 || leader != nil {
		t.Fatalf("restConfig with no flag: QPS %v, leader %v, %v; want controller-runtime's (no client limit) for both", cfg.QPS, leader, err)
	}
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	if _, _, err := restConfig(o); err == nil {
		t.Error("restConfig with no kubeconfig: no error")
	}
}

// A shared operator's per-namespace Secret cache runs with the manager:
// a namespace the namespace informer drops (its trial label taken off, or
// deleted) loses its Secrets from memory at once, and the manager's end
// stops every informer left.
func TestFollowTrialSecrets(t *testing.T) {
	scheme := newScheme()
	cs := k8sfake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-admin", Namespace: "trial-a", Labels: map[string]string{"app.kubernetes.io/name": "aerolvm"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-admin", Namespace: "trial-b", Labels: map[string]string{"app.kubernetes.io/name": "aerolvm"}}})
	secrets := controller.NewNamespaceSecrets(cs, controller.SharedSecretSelector())
	informers := &informertest.FakeInformers{Scheme: scheme}
	mapper := meta.NewDefaultRESTMapper(nil)
	for gvk := range scheme.AllKnownTypes() {
		mapper.Add(gvk, meta.RESTScopeNamespace)
	}
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme:   scheme,
		NewCache: func(*rest.Config, cache.Options) (cache.Cache, error) { return informers, nil },
		NewClient: func(_ *rest.Config, co client.Options) (client.Client, error) {
			c, err := client.New(&rest.Config{Host: "http://127.0.0.1:1"}, client.Options{Scheme: scheme, Mapper: mapper})
			if err != nil {
				return nil, err
			}
			return controller.SecretsByNamespace(c, c, secrets), nil
		},
		MapperProvider:         func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil },
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := followTrialSecrets(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	for _, ns := range []string{"trial-a", "trial-b"} {
		if err := mgr.GetClient().Get(ctx, client.ObjectKey{Namespace: ns, Name: "prod-admin"}, &corev1.Secret{}); err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
	}
	nsInf, err := informers.FakeInformerFor(ctx, &corev1.Namespace{})
	if err != nil {
		t.Fatal(err)
	}
	nsInf.Delete(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "trial-a"}})
	if n := secrets.Namespaces(); n != 1 {
		t.Fatalf("after trial-a left the namespace cache: %d namespaces read, want trial-b alone", n)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for secrets.Namespaces() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d namespaces still read after the manager ended", secrets.Namespaces())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A shared operator's client and its Secret cache stop the manager's start
// when they cannot be made: a config whose CA file is not there, and a manager
// cache that cannot give the namespace informer.
func TestSharedClientFails(t *testing.T) {
	o := options{namespace: "aerolvm-system", workerNamespace: "aerolvm-workers", watchAll: true}
	shared := managerOptions(o, newScheme(), nil)
	bad := &rest.Config{Host: "https://127.0.0.1:1", TLSClientConfig: rest.TLSClientConfig{CAFile: "/no/such/ca.pem"}}
	if _, err := shared.NewClient(bad, client.Options{Scheme: newScheme()}); err == nil || !strings.Contains(err.Error(), "ca.pem") {
		t.Errorf("a client with no CA file: %v", err)
	}

	boom := errors.New("no informers here")
	scheme := newScheme()
	mapper := meta.NewDefaultRESTMapper(nil)
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme: scheme,
		NewCache: func(*rest.Config, cache.Options) (cache.Cache, error) {
			return &informertest.FakeInformers{Scheme: scheme, Error: boom}, nil
		},
		NewClient: func(*rest.Config, client.Options) (client.Client, error) {
			c, err := client.New(&rest.Config{Host: "http://127.0.0.1:1"}, client.Options{Scheme: scheme, Mapper: mapper})
			if err != nil {
				return nil, err
			}
			return controller.SecretsByNamespace(c, c, controller.NewNamespaceSecrets(k8sfake.NewClientset(), controller.SharedSecretSelector())), nil
		},
		MapperProvider:         func(*rest.Config, *http.Client) (meta.RESTMapper, error) { return mapper, nil },
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := followTrialSecrets(mgr); !errors.Is(err, boom) {
		t.Fatalf("followTrialSecrets: %v, want %v", err, boom)
	}
}
