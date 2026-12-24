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
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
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
	applyCRDs        string
	pinDigests       bool
	verifyImages     bool
	releaseURL       string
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
	if o.workerNamespace == "" {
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
		return applyCRDs(ctx, c, o.applyCRDs, o.namespace, os.Stdout)
	}
	ctrl.SetLogger(zap.New())
	scheme := newScheme()
	namespaces := map[string]cache.Config{o.namespace: {}, o.workerNamespace: {}}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: o.metricsAddr},
		HealthProbeBindAddress: o.probeAddr,
		WebhookServer:          webhook.NewServer(webhook.Options{Port: o.webhookPort, CertDir: o.certDir}),
		LeaderElection:         o.leaderElect,
		LeaderElectionID:       "aerolvm-operator.aerolvm.io",
		Cache:                  cache.Options{DefaultNamespaces: namespaces},
		// Karpenter's NodeClaims are read untyped (no Karpenter Go module
		// here); cached like everything else, so a worker pass reads the
		// informer, not the API server.
		Client: client.Options{Cache: &client.CacheOptions{Unstructured: true}},
	})
	if err != nil {
		return err
	}
	if err := wire(mgr, o, scheme); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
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
	if err := (&controller.ClusterReconciler{Client: mgr.GetClient(), Scheme: scheme, Recorder: rec, WorkerNamespace: o.workerNamespace,
		SandboxNamespace: o.sandboxNamespace, GatewayPolicies: o.gatewayPolicies,
		Templates: o.templates, Reader: mgr.GetAPIReader(), Forward: forward, Pins: pins}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := (&controller.NodeReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Recorder: rec,
		Namespace: o.namespace, WorkerNamespace: o.workerNamespace, SandboxNamespace: o.sandboxNamespace, Templates: o.templates,
		Reader: mgr.GetAPIReader(), MaxConcurrentReconciles: o.nodeConcurrency, GatewayPolicies: o.gatewayPolicies,
		JoinURL: o.joinURL, JoinCA: func() ([]byte, error) { return os.ReadFile(o.joinCAFile) },
		Pins: pins,
	}).SetupWithManager(mgr); err != nil {
		return err
	}
	user := ""
	if o.serviceAccount != "" {
		user = "system:serviceaccount:" + o.namespace + ":" + o.serviceAccount
	}
	mgr.GetWebhookServer().Register(guard.Path, &webhook.Admission{Handler: &guard.PodGuard{
		Client: mgr.GetAPIReader(), OperatorUser: user, Namespace: o.namespace,
	}})
	var _ admission.Handler = (*guard.PodGuard)(nil)
	mgr.GetWebhookServer().Register(guard.ClusterNamesPath, &webhook.Admission{Handler: &guard.ClusterNames{WorkerNamespace: o.workerNamespace}})
	// Node identity (§15.2): every replica answers a joining pod.
	mgr.GetWebhookServer().Register(controller.JoinIssuePath, &controller.JoinIssuer{
		Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Reviewer: controller.ClientTokenReviewer{Client: mgr.GetClient()},
		API: controller.DefaultAPIFactory, Namespace: o.namespace, WorkerNamespace: o.workerNamespace,
		SandboxNamespace: o.sandboxNamespace,
	})
	// Whether the shared CRDs are older than this operator (Phase 5 item 2,
	// ER20): the chart alert AerolVMCRDsBehind reads it.
	if err := mgr.Add(&controller.CRDReleaseCheck{Reader: mgr.GetAPIReader(), Release: version.Version}); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	return mgr.AddReadyzCheck("readyz", healthz.Ping)
}
