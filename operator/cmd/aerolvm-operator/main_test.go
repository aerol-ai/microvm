package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"github.com/aerol-ai/microvm/operator/internal/controller"
	"github.com/aerol-ai/microvm/operator/internal/imagelist"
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
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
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
	if err := wire(mgr, o, scheme); err != nil {
		t.Fatalf("wire: %v", err)
	}
	// Wired twice: the index is already there, and wire says so.
	if err := wire(mgr, o, scheme); err == nil {
		t.Fatal("a second wire of one manager returned nil")
	}
	// A second manager in this process: its controllers' names are taken
	// (controller-runtime checks them process-wide), and wire says so.
	mgr2, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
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
	if err := wire(mgr2, o, scheme); err == nil || !strings.Contains(err.Error(), "already exists") {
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
