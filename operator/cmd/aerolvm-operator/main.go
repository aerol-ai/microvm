// Command aerolvm-operator runs AerolVM on Kubernetes
// (plans/kubernetes-v2-architecture.md P2, §7.4): it turns an AerolCluster
// into servers, gateways and workers, carries out upgrades, decommissions
// workers before their machines go, and guards worker pods against a plain
// delete. Two replicas, one leader at a time.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/aerol-ai/microvm/internal/version"
	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/controller"
	"github.com/aerol-ai/microvm/operator/internal/imagelist"
	"github.com/aerol-ai/microvm/operator/internal/registry"
	guard "github.com/aerol-ai/microvm/operator/internal/webhook"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "aerolvm-operator:", err)
		os.Exit(1)
	}
}

type options struct {
	namespace        string
	workerNamespace  string
	sandboxNamespace string
	gatewayPolicies  bool
	templates        string
	metricsAddr      string
	probeAddr        string
	webhookPort      int
	certDir          string
	leaderElect      bool
	serviceAccount   string
	joinURL          string
	joinCAFile       string
	nodeConcurrency  int
	// watchAll makes this a shared operator: it watches every namespace
	// and runs control-only trial cells only (Phase 6 item 6).
	watchAll           bool
	clusterConcurrency int
	clusterResync      time.Duration
	// apiQPS and apiBurst limit the operator's own calls to the API
	// server; 0 leaves them unlimited, as controller-runtime does.
	apiQPS       float64
	apiBurst     int
	applyCRDs    string
	pinDigests   bool
	verifyImages bool
	releaseURL   string
}

func parse(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("aerolvm-operator", flag.ContinueOnError)
	fs.StringVar(&o.namespace, "namespace", os.Getenv("POD_NAMESPACE"), "namespace of the AerolClusters, servers and gateways")
	fs.StringVar(&o.workerNamespace, "worker-namespace", "", "namespace of the worker pods (default: --namespace)")
	fs.StringVar(&o.sandboxNamespace, "sandbox-namespace", "", "namespace of pod-mode workers' sandbox pods (install mode pod); empty: no pod mode")
	fs.BoolVar(&o.gatewayPolicies, "sandbox-gateway-policies", false, "make each pod-mode worker the NetworkPolicy that lets its sandbox pods reach its egress gateway (the chart sets it with networkPolicy.enabled); needs --sandbox-namespace")
	fs.StringVar(&o.templates, "pod-templates", "aerolvm-pod-templates", "ConfigMap with the server, gateway and worker pod templates")
	fs.StringVar(&o.metricsAddr, "metrics-bind-address", ":8080", "")
	fs.StringVar(&o.probeAddr, "health-probe-bind-address", ":8081", "")
	fs.IntVar(&o.webhookPort, "webhook-port", 9443, "")
	fs.StringVar(&o.certDir, "webhook-cert-dir", "/etc/aerolvm-operator/webhook", "")
	fs.BoolVar(&o.leaderElect, "leader-elect", true, "")
	fs.StringVar(&o.serviceAccount, "service-account", os.Getenv("POD_SERVICE_ACCOUNT"), "the operator's own service account, which the delete guard always allows")
	fs.StringVar(&o.joinURL, "join-url", "", "where a new pod asks the operator for its join token: https://<operator Service>.<namespace>.svc"+controller.JoinIssuePath)
	fs.StringVar(&o.joinCAFile, "join-ca-file", "", "the CA a joining pod trusts the operator by (default: ca.crt in --webhook-cert-dir)")
	fs.IntVar(&o.nodeConcurrency, "node-concurrency", controller.DefaultNodeConcurrency, "AerolNodes reconciled at once")
	fs.BoolVar(&o.watchAll, "watch-all-namespaces", false, "watch every namespace and run control-only trial cells only, one operator for all of them (the trial cluster); any other cell is refused (NotATrial). Each cell is then read in its own namespace. Needs no --worker-namespace or --sandbox-namespace: a trial has no workers")
	fs.IntVar(&o.clusterConcurrency, "cluster-concurrency", 1, "AerolClusters reconciled at once; one cell is never reconciled twice at once")
	fs.DurationVar(&o.clusterResync, "cluster-resync", controller.DefaultClusterResync, "how long a steady AerolCluster waits for its next pass; each wait is drawn up to a fifth longer, so cells spread out")
	fs.Float64Var(&o.apiQPS, "kube-api-qps", 0, "most calls a second to the Kubernetes API server, past a burst of --kube-api-burst; 0 (the default) sets no limit and leaves the API server's priority and fairness in charge, as controller-runtime does")
	fs.IntVar(&o.apiBurst, "kube-api-burst", 0, "calls the operator may make at once above --kube-api-qps; 0 is twice --kube-api-qps")
	fs.StringVar(&o.applyCRDs, "apply-crds", "", "update AerolVM's CustomResourceDefinitions from the YAML files in this folder, then exit (the chart's pre-upgrade hook)")
	fs.BoolVar(&o.pinDigests, "pin-image-digests", true, "run each release image by the digest its tag names when the operator first meets the version, read with the cluster's pull secrets; no pod is made or swapped to a version whose digests cannot be read. false runs tags")
	fs.BoolVar(&o.verifyImages, "verify-image-signatures", true, "before a version's digests are recorded, check each against the release's image list signed with the release key (release-images.json and .sig, from --release-url); a version whose list is missing, badly signed or names another digest runs nowhere. false pins digests unchecked (a release made before the list). Nothing to check with --pin-image-digests=false")
	fs.StringVar(&o.releaseURL, "release-url", imagelist.DefaultBaseURL, "where each release's files are, as <release-url>/<version>/release-images.json: GitHub's release downloads, or a mirror of them")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if o.nodeConcurrency < 1 {
		return o, fmt.Errorf("--node-concurrency must be at least 1")
	}
	if o.applyCRDs != "" {
		// A one-shot that runs no controllers: nothing else applies.
		return o, nil
	}
	if o.namespace == "" {
		return o, fmt.Errorf("--namespace (or POD_NAMESPACE) is required")
	}
	if o.clusterConcurrency < 1 {
		return o, fmt.Errorf("--cluster-concurrency must be at least 1")
	}
	if o.apiQPS < 0 || o.apiBurst < 0 || (o.apiBurst > 0 && o.apiQPS == 0) {
		return o, fmt.Errorf("--kube-api-qps and --kube-api-burst must be 0 or more, and a burst needs a rate")
	}
	if o.clusterResync < 5*time.Second {
		// Each pass polls the cell's servers; a shorter wait is load,
		// not freshness.
		return o, fmt.Errorf("--cluster-resync must be at least 5s")
	}
	if o.watchAll {
		// A shared operator runs control-only trials, which have no
		// workers: no worker or sandbox namespace, no pod mode. Its own
		// --namespace stays: its service account and its leader lease
		// are there.
		if o.workerNamespace != "" || o.sandboxNamespace != "" || o.gatewayPolicies {
			return o, fmt.Errorf("--watch-all-namespaces runs control-only trial cells only, which have no workers: drop --worker-namespace, --sandbox-namespace and --sandbox-gateway-policies")
		}
		// Each cell's pod templates are its own release's, named by its
		// namespace's label (controller/trial_release.go): one name for
		// every cell would be the wrong one for most.
		named := false
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "pod-templates" })
		if named {
			return o, fmt.Errorf("--watch-all-namespaces takes each cell's pod templates from its namespace's label %s (<release>-pod-templates): drop --pod-templates", controller.TrialReleaseLabel)
		}
		o.templates = ""
	} else if o.workerNamespace == "" {
		o.workerNamespace = o.namespace
	}
	if o.sandboxNamespace != "" && (o.sandboxNamespace == o.namespace || o.sandboxNamespace == o.workerNamespace) {
		// The operator deletes pods there by a label its own workers
		// also carry (aerolvm.io/node): never in a namespace of theirs.
		return o, fmt.Errorf("--sandbox-namespace %s must be a namespace of its own, not --namespace or --worker-namespace", o.sandboxNamespace)
	}
	if o.gatewayPolicies && o.sandboxNamespace == "" {
		return o, fmt.Errorf("--sandbox-gateway-policies needs --sandbox-namespace")
	}
	if o.joinCAFile == "" {
		o.joinCAFile = filepath.Join(o.certDir, "ca.crt")
	}
	// Checked even with verification off: a typo should fail at install,
	// not on the day someone turns the check back on. No credentials: the
	// URL is in the Deployment, and the check's errors (AerolCluster
	// conditions and events) name it.
	u, err := url.Parse(o.releaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return o, fmt.Errorf("--release-url %q must be an absolute http or https URL with no credentials, query or fragment", o.releaseURL)
	}
	o.releaseURL = strings.TrimRight(o.releaseURL, "/")
	return o, nil
}

// newCRDClient is --apply-crds' client; a test replaces it.
var newCRDClient = func() (client.Client, error) {
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return nil, err
	}
	return client.New(cfg, client.Options{Scheme: crdScheme()})
}

func newScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(v1.AddToScheme(s))
	return s
}

func run(args []string) error {
	o, err := parse(args)
	if err != nil {
		return err
	}
	if o.applyCRDs != "" {
		c, err := newCRDClient()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return applyCRDs(ctx, c, o.applyCRDs, os.Stdout)
	}
	ctrl.SetLogger(zap.New())
	scheme := newScheme()
	if limit, ok := setMemoryLimit(os.Getenv, debug.SetMemoryLimit); ok {
		ctrl.Log.Info("Go soft memory limit set from the pod's", "bytes", limit)
	}
	cfg, leader, err := restConfig(o)
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, managerOptions(o, scheme, leader))
	if err != nil {
		return err
	}
	if err := wire(mgr, o, scheme); err != nil {
		return err
	}
	if err := followTrialSecrets(mgr); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}

// managerOptions is the manager's setup. The cache is what sets the
// operator's reach: its own namespace and the worker namespace, or, for a
// shared operator (--watch-all-namespaces), every namespace, with Secrets,
// pods and ConfigMaps cached only when they carry AerolVM's labels, and
// every other Secret read sent past the cache (controller.SecretsPastCache).
// leader is the leader election's own config (restConfig), nil for the
// manager's.
func managerOptions(o options, scheme *runtime.Scheme, leader *rest.Config) ctrl.Options {
	opts := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: o.metricsAddr},
		HealthProbeBindAddress: o.probeAddr,
		WebhookServer:          webhook.NewServer(webhook.Options{Port: o.webhookPort, CertDir: o.certDir}),
		LeaderElection:         o.leaderElect,
		LeaderElectionID:       "aerolvm-operator.aerolvm.io",
		LeaderElectionConfig:   leader,
		Cache:                  cache.Options{DefaultNamespaces: map[string]cache.Config{o.namespace: {}, o.workerNamespace: {}}},
		// Karpenter's NodeClaims are read untyped (no Karpenter Go module
		// here); cached like everything else, so a worker pass reads the
		// informer, not the API server.
		Client: client.Options{Cache: &client.CacheOptions{Unstructured: true}},
		// The read seam (#2833): a Get of an AerolCluster or AerolNode whose
		// stored value does not decode gives its error, not a stub.
		NewClient: func(cfg *rest.Config, co client.Options) (client.Client, error) {
			c, err := client.New(cfg, co)
			if err != nil {
				return nil, err
			}
			return controller.TolerantClient(c), nil
		},
	}
	if !o.watchAll {
		return opts
	}
	// No Secrets: a shared operator may not list or watch them across
	// namespaces (no ClusterRole grants it Secrets). They are cached one
	// trial namespace at a time (controller.NamespaceSecrets), and the
	// manager's client never caches them, so no read starts an informer
	// the API server would refuse.
	opts.Cache = cache.Options{ByObject: map[client.Object]cache.ByObject{
		&corev1.Pod{}:       {Label: controller.SharedPodSelector()},
		&corev1.ConfigMap{}: {Label: controller.SharedConfigMapSelector()},
		// Trial namespaces only: any other reads as not found, and the
		// operator runs no cell there (sharedGate).
		&corev1.Namespace{}: {Label: controller.TrialNamespaceSelector()},
	}}
	opts.Client.Cache.DisableFor = []client.Object{&corev1.Secret{}}
	opts.NewClient = func(cfg *rest.Config, co client.Options) (client.Client, error) {
		cached, err := client.New(cfg, co)
		if err != nil {
			return nil, err
		}
		api, err := client.New(cfg, client.Options{Scheme: co.Scheme, Mapper: co.Mapper, HTTPClient: co.HTTPClient})
		if err != nil {
			return nil, err
		}
		// cfg carries the one rate limit (limitAPI): the Secret informers
		// share it with every other call.
		cs, err := kubernetes.NewForConfigAndClient(cfg, co.HTTPClient)
		if err != nil {
			return nil, err
		}
		return controller.SecretsByNamespace(controller.TolerantClient(cached), api, controller.NewNamespaceSecrets(cs, controller.SharedSecretSelector())), nil
	}
	return opts
}

// followTrialSecrets runs a shared operator's per-namespace Secret cache
// with the manager, and drops a namespace's Secrets when the namespace
// stops being a trial's. A no-op for an operator of one cell.
func followTrialSecrets(mgr ctrl.Manager) error {
	secrets := controller.NamespaceSecretsOf(mgr.GetClient())
	if secrets == nil {
		return nil
	}
	if err := mgr.Add(secrets); err != nil {
		return err
	}
	inf, err := mgr.GetCache().GetInformer(context.Background(), &corev1.Namespace{})
	if err != nil {
		return err
	}
	_, err = inf.AddEventHandler(secrets.NamespaceHandler())
	return err
}

// imagePins is the release-image pinning both controllers share, or nil
// with --pin-image-digests=false. Each digest is checked against the
// release's signed image list unless --verify-image-signatures=false, the
// off switch for a release made before the list or a mirror without it.
// Pinning off turns the check off too: with no digest there is nothing to
// check.
func imagePins(o options) *controller.ImagePins {
	if !o.pinDigests {
		return nil
	}
	p := &controller.ImagePins{Resolver: registry.Resolver{}}
	if o.verifyImages {
		p.Verifier = &imagelist.Verifier{BaseURL: o.releaseURL}
	}
	return p
}

// wire adds the controllers, the delete guard and the health checks to mgr.
// Apart from run so a test can wire a manager that never starts.
func wire(mgr ctrl.Manager, o options, scheme *runtime.Scheme) error {
	// Reads past the cache, with the same read seam as the manager's
	// client (#2833).
	apiReader := controller.TolerantReader(mgr.GetAPIReader())
	// The node controller finds the pods on a Kubernetes Node that changed.
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &corev1.Pod{}, "spec.nodeName", func(o client.Object) []string {
		return []string{o.(*corev1.Pod).Spec.NodeName}
	}); err != nil {
		return err
	}
	rec := mgr.GetEventRecorderFor("aerolvm-operator")
	pins := imagePins(o)
	forward, err := controller.NewPortForwarder(mgr.GetConfig())
	if err != nil {
		return err
	}
	// cellNS is the namespace the cells are read in: the operator's own,
	// or none for a shared operator, which reads each cell's objects in
	// that cell's namespace.
	cellNS := o.namespace
	if o.watchAll {
		cellNS = ""
	}
	if err := (&controller.ClusterReconciler{Client: mgr.GetClient(), Scheme: scheme, Recorder: rec, WorkerNamespace: o.workerNamespace,
		SandboxNamespace: o.sandboxNamespace, GatewayPolicies: o.gatewayPolicies,
		Templates: o.templates, Reader: apiReader, Forward: forward, Pins: pins,
		TrialsOnly: o.watchAll, MaxConcurrentReconciles: o.clusterConcurrency, Resync: o.clusterResync}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := (&controller.NodeReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Recorder: rec,
		Namespace: cellNS, TrialsOnly: o.watchAll, WorkerNamespace: o.workerNamespace, SandboxNamespace: o.sandboxNamespace, Templates: o.templates,
		Reader: apiReader, MaxConcurrentReconciles: o.nodeConcurrency, GatewayPolicies: o.gatewayPolicies,
		JoinURL: o.joinURL, JoinCA: func() ([]byte, error) { return os.ReadFile(o.joinCAFile) },
		Pins: pins,
	}).SetupWithManager(mgr); err != nil {
		return err
	}
	user := ""
	if o.serviceAccount != "" {
		user = "system:serviceaccount:" + o.namespace + ":" + o.serviceAccount
	}
	// The worker-pod delete guard, on an operator of one cell only. A
	// shared operator runs control-only trials, which have no workers: it
	// has nothing to guard, and the guard would read the AerolNode named
	// by any pod in a trial namespace, a tenant's own pods too. The chart
	// registers no guard for a shared operator; a call that still came
	// would get a 404, which the guard's failurePolicy Ignore lets through.
	if !o.watchAll {
		mgr.GetWebhookServer().Register(guard.Path, &webhook.Admission{Handler: &guard.PodGuard{
			Client: apiReader, OperatorUser: user, Namespace: o.namespace,
		}})
	}
	var _ admission.Handler = (*guard.PodGuard)(nil)
	mgr.GetWebhookServer().Register(guard.ClusterNamesPath, &webhook.Admission{Handler: &guard.ClusterNames{WorkerNamespace: o.workerNamespace}})
	// Node identity (§15.2): every replica answers a joining pod.
	mgr.GetWebhookServer().Register(controller.JoinIssuePath, &controller.JoinIssuer{
		Client: mgr.GetClient(), Reader: apiReader, Reviewer: controller.ClientTokenReviewer{Client: mgr.GetClient()},
		API: controller.DefaultAPIFactory, Namespace: cellNS, WorkerNamespace: o.workerNamespace,
		SandboxNamespace: o.sandboxNamespace, TrialsOnly: o.watchAll,
	})
	// Whether the shared CRDs are older than this operator (Phase 5 item 2,
	// ER20): the chart alert AerolVMCRDsBehind reads it.
	if err := mgr.Add(&controller.CRDReleaseCheck{Reader: apiReader, Release: version.Version}); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	return mgr.AddReadyzCheck("readyz", healthz.Ping)
}

// restConfig is the operator's client config: controller-runtime's, with
// the rate limit of --kube-api-qps and --kube-api-burst. leader is the
// leader election's own config, or nil for the same one (limitAPI).
func restConfig(o options) (cfg, leader *rest.Config, err error) {
	cfg, err = ctrl.GetConfig()
	if err != nil {
		return nil, nil, err
	}
	if o.watchAll {
		// The API server names a write's field manager after the user
		// agent: a shared operator's writes then show apart from a cell
		// operator's in each object's managedFields, so a cell handed off
		// shows that the shared operator wrote nothing to it after.
		cfg.UserAgent = SharedUserAgent + "/" + version.Version
	}
	return cfg, limitAPI(cfg, o), nil
}

// SharedUserAgent is a shared operator's user agent, and so its field
// manager.
const SharedUserAgent = "aerolvm-shared-operator"

// limitAPI sets the client's rate limit from --kube-api-qps and
// --kube-api-burst. A shared operator runs a thousand cells, and after a
// restart it makes every cell's objects at once: the limit keeps that
// from crowding out the rest of the API server's callers. With no flag,
// cfg is as controller-runtime made it (no client limit) and leader is
// nil.
//
// One bucket for the whole operator, set as cfg.RateLimiter: with QPS
// alone, client-go makes a bucket for each REST client, and
// controller-runtime makes a REST client for each kind, so the limit
// would hold for each kind and the operator could make many times the
// rate (#2670 review). Every copy of cfg keeps the one bucket.
//
// leader is a copy of cfg from before the limit: the leader election's
// lease renewals never wait behind the cells' writes, so a busy leader
// does not lose its lease to a queue of its own making.
func limitAPI(cfg *rest.Config, o options) (leader *rest.Config) {
	if o.apiQPS <= 0 {
		return nil
	}
	leader = rest.CopyConfig(cfg)
	cfg.QPS = float32(o.apiQPS)
	cfg.Burst = o.apiBurst
	if cfg.Burst == 0 {
		cfg.Burst = max(1, int(2*o.apiQPS))
	}
	cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	// How long the limit holds calls back: rest_client_rate_limiter_duration_seconds.
	crmetrics.RegisterRESTClientMetrics(crmetrics.MetricRateLimiterLatency)
	return leader
}

// memoryLimitEnv is the pod's memory limit in bytes. The chart sets it on
// a shared operator from the container's limits.memory (a
// resourceFieldRef).
const memoryLimitEnv = "AEROLVM_MEMORY_LIMIT"

// setMemoryLimit sets Go's soft memory limit to 85% of the pod's. A
// shared operator's cache grows with its cells, and a watch that breaks
// relists every cell's objects at once. Near the soft limit the garbage
// collector works harder; past the hard one the kernel kills the pod,
// which then relists everything again. The 15% left is for what Go does
// not count: thread stacks outside the heap and the kernel's buffers. A
// GOMEMLIMIT of the operator's own wins: Go read it at start. ok: a limit
// was set.
func setMemoryLimit(getenv func(string) string, set func(int64) int64) (limit int64, ok bool) {
	if getenv("GOMEMLIMIT") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(getenv(memoryLimitEnv), 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	limit = n / 100 * 85
	set(limit)
	return limit, true
}
