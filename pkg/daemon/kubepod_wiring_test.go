package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime/kubepod"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/models"
)

// writeTestPair writes a self-signed certificate and key, standing in for
// the worker's node certificate.
func writeTestPair(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "worker-0"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"node:worker-0"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func podModeConfig(t *testing.T) config.Config {
	t.Helper()
	certFile, keyFile := writeTestPair(t, t.TempDir())
	return config.Config{
		ContainerEngine: models.ContainerEngineKubepod,
		NodeID:          "worker-0",
		ToolboxPort:     2280,
		Kubepod: config.KubepodConfig{
			Namespace:         "aerolvm-sandboxes",
			RuntimeClasses:    map[string]string{models.RuntimeGvisor: "gvisor"},
			ToolboxImage:      "ghcr.io/aerol-ai/aerolvm:test",
			WorkerCAConfigMap: "aerolvm-worker-ca",
			ClientCertFile:    certFile,
			ClientKeyFile:     keyFile,
			SpecDir:           t.TempDir(),
		},
	}
}

// fakeKubeAPI answers every call 503: the driver's background watch only
// retries against it.
func fakeKubeAPI(t *testing.T) *kubepod.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not here", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	return kubepod.NewClient(srv.URL, func() (string, error) { return "sa-token", nil }, nil)
}

func TestWireKubepod(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var hooked bool
	withSeams := func(t *testing.T, client func() (*kubepod.Client, error)) *kubepod.Config {
		t.Helper()
		oldClient, oldNew, oldRead := kubepodClientFn, newKubepodFn, onReadFn
		t.Cleanup(func() { kubepodClientFn, newKubepodFn, onReadFn = oldClient, oldNew, oldRead })
		kubepodClientFn = client
		hooked = false
		onReadFn = func(svc *service.Service, fn func()) {
			hooked = fn != nil
			oldRead(svc, fn)
		}
		var got kubepod.Config
		newKubepodFn = func(c kubepod.Config, cl *kubepod.Client, l *slog.Logger) (*kubepod.Driver, error) {
			got = c
			return kubepod.New(c, cl, l)
		}
		return &got
	}

	t.Run("every other engine: nothing", func(t *testing.T) {
		got := withSeams(t, func() (*kubepod.Client, error) { t.Fatal("an API client was made"); return nil, nil })
		for _, engine := range []string{models.ContainerEngineDocker, models.ContainerEngineContainerd, ""} {
			d, err := wireKubepod(context.Background(), config.Config{ContainerEngine: engine}, logger, nil, nil)
			if d != nil || err != nil || got.Namespace != "" {
				t.Fatalf("engine %q: %v, %v", engine, d, err)
			}
		}
	})

	for _, tc := range []struct {
		name    string
		cluster bool
	}{{"single node: no lease fence", false}, {"cluster mode: the fence is the ownership lease", true}} {
		t.Run(tc.name, func(t *testing.T) {
			got := withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
			cfg := podModeConfig(t)
			cfg.EnableCluster = tc.cluster
			cfg.ClusterDeadOwnerGrace = 30 * time.Second
			svc := newTestServiceForWiring(t, cfg)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			d, err := wireKubepod(ctx, cfg, logger, svc, nil)
			if err != nil || d == nil {
				t.Fatalf("wireKubepod = %v, %v", d, err)
			}
			if got.WorkerID != "worker-0" || got.Namespace != "aerolvm-sandboxes" || got.ToolboxPort != 2280 {
				t.Fatalf("driver config = %+v", got)
			}
			if c, err := got.ClientCertificate(); err != nil || len(c.Certificate) == 0 {
				t.Fatalf("client certificate = %v, %v", c, err)
			}
			if hooked != tc.cluster {
				t.Fatalf("renewals hooked to the ownership read = %v, want %v", hooked, tc.cluster)
			}
			switch {
			case tc.cluster && (got.Lease != 15*time.Second || got.LeaseEnd == nil):
				t.Fatalf("cluster mode: lease %s, end %v; want the ownership lease and its end", got.Lease, got.LeaseEnd != nil)
			case !tc.cluster && (got.Lease != 0 || got.LeaseEnd != nil):
				t.Fatalf("single node: lease %s; want no fence", got.Lease)
			}
		})
	}

	t.Run("the egress gateway: every pod is pointed at it", func(t *testing.T) {
		got := withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
		var looked string
		oldAddr := gatewayAddrFn
		t.Cleanup(func() { gatewayAddrFn = oldAddr })
		gatewayAddrFn = func(host string, lookup func(context.Context, string) ([]netip.Addr, error)) func(context.Context) (netip.Addr, error) {
			looked = host
			return oldAddr("10.96.0.40", lookup)
		}
		cfg := podModeConfig(t)
		cfg.Kubepod.EgressService = "aerolvm-egress.aerolvm.svc"
		cfg.Kubepod.EgressProxyPort = 8128
		cfg.Kubepod.EgressEnforced = true
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		d, err := wireKubepod(ctx, cfg, logger, newTestServiceForWiring(t, cfg), nil)
		if err != nil || d == nil {
			t.Fatalf("wireKubepod = %v, %v", d, err)
		}
		if got.Egress == nil || looked != "aerolvm-egress.aerolvm.svc" || got.Egress.ProxyPort != 8128 || !got.Egress.Enforced || !d.NetRulesEnabled() {
			t.Fatalf("egress = %+v (looked up %q)", got.Egress, looked)
		}
		if a, err := got.Egress.Addr(ctx); err != nil || a.String() != "10.96.0.40" {
			t.Fatalf("gateway address = %v %v", a, err)
		}
	})

	t.Run("the worker's zone pins its sandbox pods (M4 PR 10)", func(t *testing.T) {
		got := withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
		cfg := podModeConfig(t)
		cfg.NodeLabels = map[string]string{models.PlacementZoneLabel: "eu-west-1b", "aerolvm.io/pool": "general"}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if _, err := wireKubepod(ctx, cfg, logger, newTestServiceForWiring(t, cfg), nil); err != nil || got.Zone != "eu-west-1b" {
			t.Fatalf("wireKubepod = %v, zone %q; want eu-west-1b", err, got.Zone)
		}
		cfg.NodeLabels = nil
		if _, err := wireKubepod(ctx, cfg, logger, newTestServiceForWiring(t, cfg), nil); err != nil || got.Zone != "" {
			t.Fatalf("no zone: %v, zone %q", err, got.Zone)
		}
	})

	t.Run("sandbox pods: where they run and the toolbox image", func(t *testing.T) {
		got := withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
		cfg := podModeConfig(t)
		secs := int64(30)
		cfg.Kubepod.SandboxNodeSelector = map[string]string{"aerolvm.io/pool": "sandboxes"}
		cfg.Kubepod.SandboxTolerations = []config.KubepodToleration{{Key: "aerolvm.io/sandboxes", Operator: "Exists", Effect: "NoExecute", TolerationSeconds: &secs}}
		cfg.Kubepod.ToolboxImageConfigured = "ghcr.io/aerol-ai/aerolvm:v0.7.6"
		var logs strings.Builder
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if _, err := wireKubepod(ctx, cfg, slog.New(slog.NewTextHandler(&logs, nil)), newTestServiceForWiring(t, cfg), nil); err != nil {
			t.Fatal(err)
		}
		want := []kubepod.Toleration{{Key: "aerolvm.io/sandboxes", Operator: "Exists", Effect: "NoExecute", TolerationSeconds: &secs}}
		if got.NodeSelector["aerolvm.io/pool"] != "sandboxes" || len(got.Tolerations) != 1 || got.Tolerations[0].Key != want[0].Key ||
			*got.Tolerations[0].TolerationSeconds != 30 {
			t.Fatalf("driver placement = %+v %+v", got.NodeSelector, got.Tolerations)
		}
		if !strings.Contains(logs.String(), "configured=ghcr.io/aerol-ai/aerolvm:v0.7.6") {
			t.Fatalf("no line says the toolbox image follows the worker:\n%s", logs.String())
		}
		if kubepodTolerations(nil) != nil {
			t.Fatal("no tolerations must stay nil")
		}
	})

	t.Run("no egress gateway: none in the driver", func(t *testing.T) {
		got := withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
		cfg := podModeConfig(t)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		d, err := wireKubepod(ctx, cfg, logger, newTestServiceForWiring(t, cfg), nil)
		if err != nil || got.Egress != nil || d.NetRulesEnabled() {
			t.Fatalf("wireKubepod = %v, egress %+v", err, got.Egress)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		withSeams(t, func() (*kubepod.Client, error) { return nil, errors.New("not in a pod") })
		cfg := podModeConfig(t)
		if _, err := wireKubepod(context.Background(), cfg, logger, nil, nil); err == nil || !strings.Contains(err.Error(), "not in a pod") {
			t.Fatalf("no API client = %v", err)
		}
		cfg.Kubepod.ClientCertFile = filepath.Join(t.TempDir(), "missing.crt")
		if _, err := wireKubepod(context.Background(), cfg, logger, nil, nil); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("no certificate = %v", err)
		}
		withSeams(t, func() (*kubepod.Client, error) { return fakeKubeAPI(t), nil })
		cfg = podModeConfig(t)
		cfg.Kubepod.Namespace = "Not_A_Namespace"
		if _, err := wireKubepod(context.Background(), cfg, logger, newTestServiceForWiring(t, cfg), nil); err == nil || !strings.Contains(err.Error(), "namespace") {
			t.Fatalf("a bad namespace = %v", err)
		}
	})
}

func TestMountsOffInPodMode(t *testing.T) {
	if got := mountsOffFor(config.Config{ContainerEngine: models.ContainerEngineKubepod}); !strings.Contains(got, "pod mode") {
		t.Fatalf("mountsOffFor(pod mode) = %q", got)
	}
	if got := mountsOffFor(config.Config{}); got != "" {
		t.Fatalf("mountsOffFor(default) = %q", got)
	}
}

func newTestServiceForWiring(t *testing.T, cfg config.Config) *service.Service {
	t.Helper()
	return service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
}

// The pod driver's read hook must be set before the ownership lease starts
// (StartOwnershipLease reads at once only with a hook): wireKubepod comes
// first in Run.
func TestRunWiresPodModeBeforeTheOwnershipLease(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	wire, lease := strings.Index(text, "wireKubepod(ctx"), strings.Index(text, "svc.StartOwnershipLease(ctx)")
	if wire < 0 || lease < 0 || wire > lease {
		t.Fatalf("wireKubepod at %d, StartOwnershipLease at %d: pod mode must be wired before the lease starts", wire, lease)
	}
}
