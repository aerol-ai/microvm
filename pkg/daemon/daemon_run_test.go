package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

type runTestPaths struct {
	rootDir           string
	dbPath            string
	keyPath           string
	mountsRoot        string
	mountCredDir      string
	sshKeyPath        string
	clusterPATPath    string
	firecrackerKernel string
	firecrackerRunDir string
	templatesDir      string
	bypassMarkerPath  string
	internalL4WakeDir string
	toolboxMountPath  string
	clusterTLSDir     string
}

func writeTestClusterTLS(t *testing.T, rootDir string) string {
	t.Helper()
	dir := filepath.Join(rootDir, "cluster-tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir cluster tls: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cluster tls key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "aerolvm-test-cluster"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"aerolvm-cluster-node", "node:aerolvm-test-cluster"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cluster tls cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal cluster tls key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for name, data := range map[string][]byte{
		"ca.crt": certPEM, "node.crt": certPEM, "node.key": keyPEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func setBaseRunEnv(t *testing.T) runTestPaths {
	t.Helper()

	rootDir := t.TempDir()
	dbDir := filepath.Join(rootDir, "db")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatalf("mkdir db dir: %v", err)
	}

	paths := runTestPaths{
		rootDir:           rootDir,
		dbPath:            filepath.Join(dbDir, "state.db"),
		keyPath:           filepath.Join(rootDir, "credential.key"),
		mountsRoot:        filepath.Join(rootDir, "mounts"),
		mountCredDir:      filepath.Join(rootDir, "mount-creds"),
		sshKeyPath:        filepath.Join(rootDir, "ssh_host_ed25519_key"),
		clusterPATPath:    filepath.Join(rootDir, "cluster.pat"),
		firecrackerKernel: filepath.Join(rootDir, "vmlinux"),
		firecrackerRunDir: filepath.Join(rootDir, "firecracker-run"),
		templatesDir:      filepath.Join(rootDir, "templates"),
		internalL4WakeDir: filepath.Join(rootDir, "l4wake"),
		toolboxMountPath:  "/usr/local/bin/toolboxd",
	}
	paths.clusterTLSDir = writeTestClusterTLS(t, rootDir)
	paths.bypassMarkerPath = filepath.Join(filepath.Dir(paths.dbPath), "bypass_last_enabled")

	if err := os.WriteFile(paths.clusterPATPath, []byte("cluster-pat-token\n"), 0o600); err != nil {
		t.Fatalf("write cluster pat: %v", err)
	}
	if err := os.WriteFile(paths.firecrackerKernel, []byte("fake kernel"), 0o600); err != nil {
		t.Fatalf("write firecracker kernel: %v", err)
	}

	t.Setenv("SB_PAT_TOKEN", "test-token")
	t.Setenv("SB_NODE_ID", "aerolvm-test-cluster")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_API_HOST", "127.0.0.1")
	t.Setenv("SB_API_PORT", "0")
	t.Setenv("SB_DB_PATH", paths.dbPath)
	t.Setenv("SB_TOOLBOX_BINARY_PATH", "/bin/true")
	t.Setenv("SB_TOOLBOX_MOUNT_PATH", paths.toolboxMountPath)
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", paths.keyPath)
	t.Setenv("SB_CLUSTER_TLS_DIR", paths.clusterTLSDir)
	t.Setenv("SB_MOUNTS_ROOT", paths.mountsRoot)
	t.Setenv("SB_MOUNTS_CRED_DIR", paths.mountCredDir)
	t.Setenv("SB_HTTP_CLIENT_TIMEOUT", "200ms")
	t.Setenv("SB_ENABLE_NETWORK_RULES", "false")
	t.Setenv("SB_AUTO_RECONCILE", "false")
	t.Setenv("SB_ENABLE_CADDY", "false")
	// Pinned off. It defaults on in domain mode, and the cases that turn
	// Caddy and a domain on for other reasons would then engage it: bind
	// the route responder (127.0.0.1:53053) and the :21215 redirect
	// listener on the test host, and on a host with iptables try to write
	// rules. Cases about routing set it themselves.
	t.Setenv("SB_INGRESS_PROXY_ROUTING", "false")
	t.Setenv("SB_ENABLE_EVENT_MONITOR", "false")
	t.Setenv("SB_ENABLE_SERVERLESS", "false")
	t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "false")
	t.Setenv("SB_ENABLE_SSH_GATEWAY", "false")
	t.Setenv("SB_ENABLE_FIRECRACKER", "false")
	t.Setenv("SB_IMAGE_BUILD_GC_ENABLED", "false")
	t.Setenv("SB_AUTO_IMPORT_ENABLED", "false")
	t.Setenv("SB_SNAPSHOT_PUSH_ENABLED", "false")
	t.Setenv("SB_DOMAIN", "")
	t.Setenv("SB_CADDY_ADMIN_URL", "http://127.0.0.1:2019")
	t.Setenv("SB_INTERNAL_INGRESS_ADDR", "127.0.0.1:0")
	t.Setenv("SB_INTERNAL_L4_WAKE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_INTERNAL_L4_WAKE_DIR", paths.internalL4WakeDir)
	t.Setenv("SB_SSH_LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("SB_SSH_HOST_KEY_PATH", paths.sshKeyPath)
	// The cluster's internal listener, which every cluster-mode Run here
	// starts (the cluster TLS above is loaded). Its default is the fixed
	// 0.0.0.0:7002: two Runs at once, from parallel test processes or a
	// second package's tests, could not both bind it, and the loser's Run
	// failed at cluster start (#1940's 12-copy load: 476 of 504 runs).
	// Port 0 lets the kernel pick a free one in the same bind, so there is
	// no window between choosing a port and binding it.
	t.Setenv("SB_CLUSTER_INTERNAL_LISTEN", "127.0.0.1:0")
	// The same for the join listener, which every cluster server role
	// starts: its default is the fixed 0.0.0.0:7003. A failed bind there is
	// only logged, so a clash failed no test, but the loser ran without a
	// join listener. The advertised join port is read from the bound one.
	t.Setenv("SB_CLUSTER_JOIN_LISTEN_ADDR", "127.0.0.1:0")

	return paths
}

// runWithAutoCancel runs Run and stops it once it reports serving on its
// liveness socket, and not before delay (at least 500 ms) has passed. The
// stop used to be the timer alone: on a loaded runner a boot slower than
// the timer was stopped mid-boot, which Run reports as a clean exit
// (bootStopped), so the test went on to find the boot's work half done.
// Waiting for serving ends that; the delay keeps a fast boot running as
// long as it always did. A boot that never serves is stopped after
// bootFailureSafetyNet and fails the test.
func runWithAutoCancel(t *testing.T, delay time.Duration, makeProvider ProviderFactory) error {
	t.Helper()
	_, err := runUntilServing(t, delay, makeProvider, nil)
	return err
}

// runUntilServing is runWithAutoCancel, and also reports whether the stop
// came after Run said serving. ready, when not nil, must also return nil
// before the stop: it is for work Run starts during boot but does not wait
// for before it serves (a pool's first refill, say). If it never does, its
// last error is the test's failure.
func runUntilServing(t *testing.T, delay time.Duration, makeProvider ProviderFactory, ready func() error) (served bool, err error) {
	t.Helper()
	return runUntilServingLogged(t, delay, testLogger(), makeProvider, ready)
}

// runUntilServingLogged is runUntilServing with the logger Run writes to,
// for a test that reads Run's log afterwards (runCapturingLogs).
func runUntilServingLogged(t *testing.T, delay time.Duration, logger *slog.Logger, makeProvider ProviderFactory, ready func() error) (served bool, err error) {
	t.Helper()
	if delay < 500*time.Millisecond {
		delay = 500 * time.Millisecond
	}
	sock := os.Getenv("SB_LIVENESS_SOCKET")
	if sock == "" || sock == config.LivenessSocketOff {
		sock = filepath.Join(shortDir(t), "live.sock")
		t.Setenv("SB_LIVENESS_SOCKET", sock)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	returned := make(chan struct{})
	var sawServing atomic.Bool
	var notReady atomic.Pointer[string] // why the safety net stopped Run
	go func() {
		select {
		case <-time.After(delay):
		case <-returned:
			return
		}
		deadline := time.Now().Add(bootFailureSafetyNet)
		for {
			why := notReadyReason(sock, ready)
			if why == "" {
				break
			}
			if time.Now().After(deadline) {
				notReady.Store(&why)
				cancel()
				return
			}
			select {
			case <-time.After(10 * time.Millisecond):
			case <-returned:
				return
			}
		}
		sawServing.Store(true)
		cancel()
	}()

	err = Run(ctx, logger, makeProvider)
	close(returned)
	if why := notReady.Load(); why != nil {
		t.Fatalf("Run was not ready within %s: %s (Run = %v)", bootFailureSafetyNet, *why, err)
	}
	return sawServing.Load(), err
}

// notReadyReason is why runUntilServing may not stop Run yet, or "" once
// it may.
func notReadyReason(sock string, ready func() error) string {
	if !livezServing(sock) {
		return "it did not report serving"
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err.Error()
		}
	}
	return ""
}

// A boot slower than the helper's delay is not stopped mid-boot: here the
// provider takes 700 ms to build, past the 500 ms delay that used to end
// Run whatever it was doing.
func TestRunWithAutoCancelWaitsOutASlowBoot(t *testing.T) {
	setBaseRunEnv(t)
	served, err := runUntilServing(t, 0, func(context.Context, FleetConfig) (controlplane.Provider, error) {
		time.Sleep(700 * time.Millisecond)
		return controlplane.Noop(), nil
	}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !served {
		t.Fatal("Run was stopped before it reported serving")
	}
}

// livezServing reports whether the liveness socket at path says serving.
func livezServing(path string) bool {
	resp, err := livezClient(path).Get("http://localhost" + livenessPath)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var got livenessAnswer
	return json.NewDecoder(resp.Body).Decode(&got) == nil && got.Phase == livenessPhaseName(livenessPhaseServing)
}

// bootFailureSafetyNet stops a runUntilBootFails Run that booted when it
// should have failed. Nothing waits for it on the normal path: a failing
// boot step returns at once.
const bootFailureSafetyNet = 30 * time.Second

// runUntilBootFails runs Run for a test that expects a boot step to fail, and
// returns that error. It does not stop Run on a short timer the way
// runWithAutoCancel does. A stop that lands mid-boot turns the failing step's
// error into a clean exit (bootStopped, by design), so on a loaded CI runner
// whose boot was slower than the timer the expected error came back as nil.
func runUntilBootFails(t *testing.T, makeProvider ProviderFactory) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	safety := time.AfterFunc(bootFailureSafetyNet, cancel)
	defer safety.Stop()
	err := Run(ctx, testLogger(), makeProvider)
	if ctx.Err() != nil {
		t.Fatalf("Run still running after %s: no boot step failed (Run = %v)", bootFailureSafetyNet, err)
	}
	return err
}

func TestRun_GracefulShutdownWithProviderAndSSH(t *testing.T) {
	paths := setBaseRunEnv(t)
	t.Setenv("SB_ENABLE_SSH_GATEWAY", "true")

	providerCalls := 0
	err := runWithAutoCancel(t, 150*time.Millisecond, func(ctx context.Context, fc FleetConfig) (controlplane.Provider, error) {
		providerCalls++
		if fc.Enabled {
			t.Fatalf("provider received Enabled=true, want false for default config")
		}
		if fc.Endpoint != "" || fc.Token != "" {
			t.Fatalf("provider received unexpected fleet config: %+v", fc)
		}
		return controlplane.Noop(), nil
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if providerCalls != 1 {
		t.Fatalf("provider calls = %d, want 1", providerCalls)
	}
	if _, err := os.Stat(paths.keyPath); err != nil {
		t.Fatalf("credential key not created: %v", err)
	}
	if _, err := os.Stat(paths.sshKeyPath); err != nil {
		t.Fatalf("ssh host key not created: %v", err)
	}
	if got := readBypassMarker(paths.bypassMarkerPath); got {
		t.Fatalf("bypass marker = true, want false on default boot")
	}
}

func TestRun_GracefulShutdownWithFirecrackerServerlessAndCustomDomains(t *testing.T) {
	paths := setBaseRunEnv(t)

	t.Setenv("SB_ENABLE_CADDY", "true")
	t.Setenv("SB_CADDY_ADMIN_URL", "http://127.0.0.1:1")
	t.Setenv("SB_ENABLE_SERVERLESS", "true")
	t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
	t.Setenv("SB_DOMAIN", "example.test")
	t.Setenv("SB_ENABLE_SSH_GATEWAY", "true")
	t.Setenv("SB_AUTO_RECONCILE", "true")
	t.Setenv("SB_AUTO_IMPORT_ENABLED", "true")
	t.Setenv("SB_AUTO_IMPORT_HOOKS_URL", "https://hooks.example")
	t.Setenv("SB_AUTO_IMPORT_CLUSTER_ID", "cluster-1")
	t.Setenv("SB_AUTO_IMPORT_CLUSTER_PAT_PATH", paths.clusterPATPath)
	t.Setenv("SB_AUTO_IMPORT_RECONCILE_INTERVAL", "5ms")
	t.Setenv("SB_AUTO_IMPORT_MAX_IN_FLIGHT", "1")
	t.Setenv("SB_SNAPSHOT_PUSH_ENABLED", "true")
	t.Setenv("SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL", "5ms")
	t.Setenv("SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT", "1")
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
	t.Setenv("SB_JAILER_BINARY", "/bin/true")
	t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
	t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
	t.Setenv("SB_FIRECRACKER_TEMPLATES_DIR", paths.templatesDir)
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
	t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
	t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "1")
	t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_ENABLED", "true")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT", "1")
	t.Setenv("SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL", "5ms")
	t.Setenv("SB_FIRECRACKER_TEMPLATE_MAX_AGE", "24h")

	if err := os.WriteFile(paths.bypassMarkerPath, []byte("true\n"), 0o644); err != nil {
		t.Fatalf("seed bypass marker: %v", err)
	}

	err := runWithAutoCancel(t, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if got := readBypassMarker(paths.bypassMarkerPath); got {
		t.Fatalf("bypass marker = true after rollback boot, want false")
	}
	if _, err := os.Stat(paths.keyPath); err != nil {
		t.Fatalf("credential key not created: %v", err)
	}
	if _, err := os.Stat(paths.sshKeyPath); err != nil {
		t.Fatalf("ssh host key not created: %v", err)
	}
}

func TestRun_GracefulShutdownWithOTELExporters(t *testing.T) {
	setBaseRunEnv(t)

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	t.Setenv("SB_OTEL_TRACES_ENABLED", "true")
	t.Setenv("SB_OTEL_TRACES_ENDPOINT", collector.URL)
	t.Setenv("SB_OTEL_TRACES_SAMPLE_RATIO", "1")
	t.Setenv("SB_OTEL_METRICS_ENABLED", "true")
	t.Setenv("SB_OTEL_METRICS_ENDPOINT", collector.URL)
	t.Setenv("SB_OTEL_METRICS_INTERVAL", "10ms")

	if err := runWithAutoCancel(t, 150*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_OTELErrorsAreNonFatal(t *testing.T) {
	setBaseRunEnv(t)

	badEndpoint := "http://[::1"
	t.Setenv("SB_OTEL_TRACES_ENABLED", "true")
	t.Setenv("SB_OTEL_TRACES_ENDPOINT", badEndpoint)
	t.Setenv("SB_OTEL_METRICS_ENABLED", "true")
	t.Setenv("SB_OTEL_METRICS_ENDPOINT", badEndpoint)

	if err := runWithAutoCancel(t, 100*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_CipherInitializationErrorReturnsWrappedError(t *testing.T) {
	setBaseRunEnv(t)
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "not-base64")

	err := Run(context.Background(), testLogger(), nil)
	if err == nil {
		t.Fatal("Run returned nil error, want credential cipher failure")
	}
	if !strings.Contains(err.Error(), "initialize credential cipher") {
		t.Fatalf("Run error = %v, want initialize credential cipher wrapper", err)
	}
}

func TestRun_MountManagerErrorReturnsWrappedError(t *testing.T) {
	setBaseRunEnv(t)
	t.Setenv("SB_MOUNTS_ROOT", "relative-mounts-root")

	err := Run(context.Background(), testLogger(), nil)
	if err == nil {
		t.Fatal("Run returned nil error, want mount manager failure")
	}
	if !strings.Contains(err.Error(), "initialize mount manager") {
		t.Fatalf("Run error = %v, want initialize mount manager wrapper", err)
	}
}

func TestRun_GracefulShutdownWithFleetEnabled(t *testing.T) {
	setBaseRunEnv(t)
	t.Setenv("SB_FLEET_ENABLED", "true")
	t.Setenv("SB_FLEET_ENDPOINT", "https://fleet.example")
	t.Setenv("SB_FLEET_TOKEN", "fleet-token")
	t.Setenv("SB_FLEET_LIVE_SAMPLE_INTERVAL", "10ms")

	err := runWithAutoCancel(t, 150*time.Millisecond, func(_ context.Context, fc FleetConfig) (controlplane.Provider, error) {
		if !fc.Enabled {
			t.Fatal("fleet config Enabled = false, want true")
		}
		if fc.Endpoint != "https://fleet.example" || fc.Token != "fleet-token" {
			t.Fatalf("unexpected fleet config: %+v", fc)
		}
		return controlplane.Noop(), nil
	})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_GracefulShutdownClusterServerIngress(t *testing.T) {
	setBaseRunEnv(t)

	t.Setenv("SB_NODE_ROLE", "server,ingress")
	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_GOSSIP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	t.Setenv("SB_RAFT_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_GOSSIP_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_ADVERTISE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_GOSSIP_ADVERTISE_ADDR", "127.0.0.1:0")
	// setBaseRunEnv binds the internal listener on a port the kernel picks.
	t.Setenv("SB_CLUSTER_INTERNAL_ADVERTISE", "https://127.0.0.1:21443")

	if err := runWithAutoCancel(t, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_GracefulShutdownWithHostCapacityOverrides(t *testing.T) {
	setBaseRunEnv(t)
	t.Setenv("SB_HOST_CPU_CORES", "8")
	t.Setenv("SB_HOST_MEMORY_MB", "16384")
	t.Setenv("SB_HOST_DISK_GB", "100")
	t.Setenv("SB_HOST_GPU_COUNT", "1")
	t.Setenv("SB_HOST_GPU_VENDOR", "nvidia")

	if err := runWithAutoCancel(t, 120*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_GracefulShutdownWithClusterBootstrap(t *testing.T) {
	paths := setBaseRunEnv(t)

	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_GOSSIP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	t.Setenv("SB_RAFT_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_ADVERTISE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_DATA_DIR", filepath.Join(paths.rootDir, "raft"))
	t.Setenv("SB_GOSSIP_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_GOSSIP_ADVERTISE_ADDR", "127.0.0.1:0")

	if err := runWithAutoCancel(t, 250*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_GracefulShutdownWithMirrorEnabled(t *testing.T) {
	paths := setBaseRunEnv(t)
	t.Setenv("SB_MIRROR_HOST", "mirror.example")
	t.Setenv("SB_MIRROR_UPSTREAMS", "docker.io:dockerhub")
	t.Setenv("SB_UPSTREAM_WRAP_KEY_PATH", writeWrapKeyFile(t))

	if err := runWithAutoCancel(t, 150*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	_ = paths
}

func TestRun_GracefulShutdownWithWasmEnabled(t *testing.T) {
	paths := setBaseRunEnv(t)

	wasmRunDir := filepath.Join(paths.rootDir, "wasm-run")
	wasmModulesDir := filepath.Join(paths.rootDir, "wasm-modules")
	if err := os.MkdirAll(wasmRunDir, 0o755); err != nil {
		t.Fatalf("mkdir wasm run: %v", err)
	}
	if err := os.MkdirAll(wasmModulesDir, 0o755); err != nil {
		t.Fatalf("mkdir wasm modules: %v", err)
	}

	t.Setenv("SB_ENABLE_WASM", "true")
	t.Setenv("SB_WASM_RUN_DIR", wasmRunDir)
	t.Setenv("SB_WASM_MODULES_DIR", wasmModulesDir)
	t.Setenv("SB_WASM_POOL_ENABLED", "true")
	t.Setenv("SB_WASM_POOL_DEPTH_DEFAULT", "1")
	t.Setenv("SB_WASM_POOL_REFILL_INTERVAL", "5ms")
	t.Setenv("SB_WASM_STATEKV_WRITES_PER_SEC", "10")
	t.Setenv("SB_WASM_STATEKV_BURST", "20")

	if err := runWithAutoCancel(t, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_NetstatsBootstrapErrorIsNonFatal(t *testing.T) {
	setBaseRunEnv(t)
	t.Setenv("SB_NETSTATS_POLL_INTERVAL", "0s")

	if err := runWithAutoCancel(t, 100*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_SSHGatewayWithCluster(t *testing.T) {
	paths := setBaseRunEnv(t)

	t.Setenv("SB_ENABLE_SSH_GATEWAY", "true")
	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_GOSSIP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	t.Setenv("SB_RAFT_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_ADVERTISE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_DATA_DIR", filepath.Join(paths.rootDir, "raft"))
	t.Setenv("SB_GOSSIP_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_GOSSIP_ADVERTISE_ADDR", "127.0.0.1:0")

	if err := runWithAutoCancel(t, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_ClusterWorkerWithFirecracker(t *testing.T) {
	paths := setBaseRunEnv(t)

	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_GOSSIP", "true")
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	t.Setenv("SB_RAFT_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_ADVERTISE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_RAFT_DATA_DIR", filepath.Join(paths.rootDir, "raft"))
	t.Setenv("SB_GOSSIP_BIND_ADDR", "127.0.0.1:0")
	t.Setenv("SB_GOSSIP_ADVERTISE_ADDR", "127.0.0.1:0")
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
	t.Setenv("SB_JAILER_BINARY", "/bin/true")
	t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
	t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
	t.Setenv("SB_FIRECRACKER_TEMPLATES_DIR", paths.templatesDir)
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
	t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
	t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "1")
	t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")

	if err := runWithAutoCancel(t, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

func TestRun_PlatformVolumesS3(t *testing.T) {
	paths := setBaseRunEnv(t)
	t.Setenv("SB_PLATFORM_VOLUMES_ENABLED", "true")
	t.Setenv("SB_PLATFORM_VOLUMES_BACKEND", "s3")
	t.Setenv("SB_PLATFORM_VOLUMES_S3_BUCKET", "test-bucket")
	t.Setenv("SB_PLATFORM_VOLUMES_RECLAIM_INTERVAL", "1h")
	t.Setenv("SB_PLATFORM_VOLUMES_RECLAIM_MOUNT_ROOT", filepath.Join(paths.rootDir, "volume-reclaim"))

	if err := runWithAutoCancel(t, 150*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}

// The binary is probed once at boot on a Firecracker node, before Run
// reports serving, and never on a node without Firecracker.
func TestRun_ProbesFirecrackerOnlyWhenEnabled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		want    int32
	}{
		{name: "firecracker on", enabled: true, want: 1},
		{name: "firecracker off", enabled: false, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := setBaseRunEnv(t)
			if tc.enabled {
				t.Setenv("SB_ENABLE_FIRECRACKER", "true")
				t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
				t.Setenv("SB_JAILER_BINARY", "/bin/true")
				t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
				t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
				t.Setenv("SB_FIRECRACKER_TEMPLATES_DIR", paths.templatesDir)
				t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
				t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
				t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "1")
				t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
				t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
				t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")
			}
			var calls atomic.Int32
			var servingInProbe atomic.Bool
			sock := filepath.Join(shortDir(t), "live.sock")
			t.Setenv("SB_LIVENESS_SOCKET", sock)
			old := probeFirecrackerAtBoot
			// A slow probe: Run must wait for it, so it reports serving
			// only after the probe returns. Serving seen at any point in
			// the probe means Run did not wait (it ran the probe on the
			// side, say).
			probeFirecrackerAtBoot = func(d *fcruntime.Driver, ctx context.Context) {
				calls.Add(1)
				old(d, ctx)
				for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
					if livezServing(sock) {
						servingInProbe.Store(true)
						return
					}
				}
			}
			t.Cleanup(func() { probeFirecrackerAtBoot = old })

			served, err := runUntilServing(t, 0, nil, nil)
			if err != nil || !served {
				t.Fatalf("Run = %v, served %v", err, served)
			}
			if got := calls.Load(); got != tc.want {
				t.Fatalf("the binary was probed %d times at boot, want %d", got, tc.want)
			}
			if servingInProbe.Load() {
				t.Fatal("Run reported serving before the probe returned")
			}
		})
	}
}

// A Firecracker node writes down its template sandboxes' fresh-boot facts
// once per start, before the start's template sweeps can save a template
// again and before Run reports serving (a create's report or a rebuild
// request could save one). A node without Firecracker does neither.
func TestRun_BackfillsFreshBootFactsBeforeAnyTemplateSave(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		want    []string
	}{
		{name: "firecracker on", enabled: true, want: []string{"back-fill", "sweeps"}},
		{name: "firecracker off", enabled: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths := setBaseRunEnv(t)
			if tc.enabled {
				t.Setenv("SB_ENABLE_FIRECRACKER", "true")
				t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
				t.Setenv("SB_JAILER_BINARY", "/bin/true")
				t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
				t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
				t.Setenv("SB_FIRECRACKER_TEMPLATES_DIR", paths.templatesDir)
				t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
				t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
				t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "1")
				t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
				t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
				t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")
			}
			sock := filepath.Join(shortDir(t), "live.sock")
			t.Setenv("SB_LIVENESS_SOCKET", sock)
			var mu sync.Mutex
			var events []string
			var servingFirst atomic.Bool
			note := func(e string) {
				if livezServing(sock) {
					servingFirst.Store(true)
				}
				mu.Lock()
				events = append(events, e)
				mu.Unlock()
			}
			oldBackfill, oldSweeps := backfillFreshBootFactsAtBoot, templateSweepsAtBoot
			backfillFreshBootFactsAtBoot = func(svc *service.Service, ctx context.Context) {
				note("back-fill")
				oldBackfill(svc, ctx)
			}
			templateSweepsAtBoot = func(svc *service.Service, ctx context.Context) {
				note("sweeps")
				oldSweeps(svc, ctx)
			}
			t.Cleanup(func() { backfillFreshBootFactsAtBoot, templateSweepsAtBoot = oldBackfill, oldSweeps })

			served, err := runUntilServing(t, 0, nil, nil)
			if err != nil || !served {
				t.Fatalf("Run = %v, served %v", err, served)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(events, tc.want) {
				t.Fatalf("boot ran %v, want %v", events, tc.want)
			}
			if servingFirst.Load() {
				t.Fatal("Run reported serving before the back-fill and the sweeps")
			}
		})
	}
}

func TestRun_FirecrackerTapSeedFailure(t *testing.T) {
	paths := setBaseRunEnv(t)
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	t.Setenv("SB_FIRECRACKER_BINARY", "/bin/true")
	t.Setenv("SB_JAILER_BINARY", "/bin/true")
	t.Setenv("SB_FIRECRACKER_KERNEL", paths.firecrackerKernel)
	t.Setenv("SB_FIRECRACKER_RUN_DIR", paths.firecrackerRunDir)
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
	t.Setenv("SB_FIRECRACKER_TAP_BASE_CIDR", "172.19.0.0/30")
	t.Setenv("SB_FIRECRACKER_TAP_POOL_SIZE", "999999")
	t.Setenv("SB_FIRECRACKER_SKOPEO_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_UMOCI_BIN", "/bin/true")
	t.Setenv("SB_FIRECRACKER_MKFS_BIN", "/bin/true")

	err := Run(context.Background(), testLogger(), nil)
	if err == nil {
		t.Fatal("Run returned nil error, want firecracker tap pool seed failure")
	}
	if !strings.Contains(err.Error(), "firecracker tap pool seed") {
		t.Fatalf("Run error = %v, want tap pool seed wrapper", err)
	}
}

func TestStartAutoImportReconciler_ImporterBuildError(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)
	patPath := filepath.Join(t.TempDir(), "cluster.pat")
	if err := os.WriteFile(patPath, []byte("cluster-pat\n"), 0o600); err != nil {
		t.Fatalf("write pat: %v", err)
	}

	startAutoImportReconciler(t.Context(), testLogger(), config.Config{
		AutoImportEnabled:         true,
		AutoImportClusterPATPath:  patPath,
		AutoImportHooksBaseURL:    "http://[::1",
		AutoImportClusterID:       "cluster-1",
		ImageDistributionAOCRHost: "aocr.example",
	}, st, svc)
}

func TestStartSnapshotPushReconciler_PusherBuildError(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	startSnapshotPushReconciler(t.Context(), testLogger(), config.Config{
		SnapshotPushEnabled:           true,
		MirrorPushHost:                "push.example",
		AutoImportClusterID:           "",
		AutoImportClusterPATPath:      "",
		SnapshotPushReconcileInterval: 5 * time.Millisecond,
	}, st, svc, nil, nil)
}

func TestStartTemplateArtifactPushReconciler_PusherBuildError(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	startTemplateArtifactPushReconciler(t.Context(), testLogger(), config.Config{
		EnableFirecracker:             true,
		SnapshotPushEnabled:           true,
		MirrorPushHost:                "push.example",
		AutoImportClusterID:           "",
		AutoImportClusterPATPath:      "",
		FirecrackerTemplatesDir:       t.TempDir(),
		SnapshotPushReconcileInterval: 5 * time.Millisecond,
	}, st, svc, nil)
}

func TestAttachTemplateArtifactPuller_BuildError(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	attachTemplateArtifactPuller(testLogger(), config.Config{
		EnableFirecracker:       true,
		FirecrackerTemplatesDir: t.TempDir(),
	}, svc, nil)
}

func TestStartTemplateRotationReconciler_EnabledSweep(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	now := time.Now().UTC()
	stale := now.Add(-48 * time.Hour)
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-rotate", Image: "docker://alpine:3.19",
		Status: models.TemplateStatusReady, ReadyAt: &stale,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	startTemplateRotationReconciler(t.Context(), testLogger(), config.Config{
		EnableFirecracker:                   true,
		FirecrackerTemplateRotationInterval: 5 * time.Millisecond,
		FirecrackerTemplateMaxAge:           time.Hour,
	}, st, svc)
	time.Sleep(25 * time.Millisecond)
}

func TestStartTemplateRotationReconciler_ReconcilerBuildError(t *testing.T) {
	st := openTestStore(t)
	startTemplateRotationReconciler(t.Context(), testLogger(), config.Config{
		EnableFirecracker:                   true,
		FirecrackerTemplateRotationInterval: time.Second,
		FirecrackerTemplateMaxAge:           time.Hour,
	}, st, nil)
}

func TestStartTemplateRotationReconciler_IntervalWithoutMaxAge(t *testing.T) {
	st := openTestStore(t)
	svc := service.New(config.Config{}, testLogger(), st, nil, nil, nil, nil, nil, nil)

	startTemplateRotationReconciler(t.Context(), testLogger(), config.Config{
		EnableFirecracker:                   true,
		FirecrackerTemplateRotationInterval: 5 * time.Millisecond,
		FirecrackerTemplateMaxAge:           0,
	}, st, svc)
}

// plans/customer-key-custody.md §3: with wrapped custody the key-store
// client starts first, the server key is opened through it, and only then
// is the store opened. A key store that refuses stops the boot at the
// cipher, before the database file exists.
func TestRun_WrappedCustodyOpensTheKeyBeforeTheStore(t *testing.T) {
	paths := setBaseRunEnv(t)
	var calls atomic.Int32
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
	}))
	t.Cleanup(vault.Close)
	t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", filepath.Join(paths.rootDir, "credential_encryption.key.wrapped"))
	t.Setenv("SB_SECRET_PROVIDER", "vault")
	t.Setenv("SB_SECRET_VAULT_ADDR", vault.URL)
	t.Setenv("SB_SECRET_VAULT_KEY_NAME", "aerolvm-kek")

	err := Run(context.Background(), testLogger(), nil)
	if err == nil || !strings.Contains(err.Error(), "initialize credential cipher") {
		t.Fatalf("Run = %v, want the boot to stop at the server key", err)
	}
	if calls.Load() == 0 {
		t.Fatal("the server key was not opened through the key store")
	}
	if _, err := os.Stat(paths.dbPath); !os.IsNotExist(err) {
		t.Fatalf("the store was opened before the server key: %v", err)
	}
	if _, err := os.Stat(paths.keyPath); !os.IsNotExist(err) {
		t.Fatalf("a plaintext server key was written: %v", err)
	}
}
