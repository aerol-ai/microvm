package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// wireGatewaySigner: nothing without the setting; a signer with it; boot
// fails when the pod has no Kubernetes API or no namespace file, since the
// setting cannot work there. Nothing reads the Secret at boot.
func TestWireGatewaySigner(t *testing.T) {
	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterGatewaySignerSecret: "c-gateway-signer"}
	newSvc := func() *service.Service {
		return service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ring, nil, nil)
	}
	nsFile := filepath.Join(t.TempDir(), "namespace")
	if err := os.WriteFile(nsFile, []byte("aerolvm\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldAPI, oldNS := newSignerSecretAPI, podNamespaceFile
	t.Cleanup(func() { newSignerSecretAPI, podNamespaceFile = oldAPI, oldNS })
	calls := 0
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) {
		calls++
		return &kubeapi.KubeClient{Host: "http://unused"}, nil
	}
	podNamespaceFile = nsFile

	off := cfg
	off.ClusterGatewaySignerSecret = ""
	svc := service.New(off, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ring, nil, nil)
	if err := wireGatewaySigner(off, svc); err != nil || calls != 0 || svc.GatewaySignerPhase() != "" {
		t.Fatalf("without the setting: %v, %d calls", err, calls)
	}
	svc = newSvc()
	if err := wireGatewaySigner(cfg, svc); err != nil || svc.GatewaySignerPhase() != string(gatewaysigner.PhaseStarting) {
		t.Fatalf("with the setting: %v, phase %q", err, svc.GatewaySignerPhase())
	}

	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return nil, errors.New("not in a pod") }
	if err := wireGatewaySigner(cfg, newSvc()); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_GATEWAY_SIGNER_SECRET") {
		t.Fatalf("no Kubernetes API: %v", err)
	}
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return &kubeapi.KubeClient{}, nil }
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "none"), "empty": filepath.Join(t.TempDir(), "empty")} {
		if name == "empty" {
			if err := os.WriteFile(path, []byte(" \n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		podNamespaceFile = path
		// The error names the file to fix, not only the store's refusal
		// of an empty namespace.
		if err := wireGatewaySigner(cfg, newSvc()); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("%s namespace file: %v", name, err)
		}
	}
	// A nil API is refused by the store.
	podNamespaceFile = nsFile
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return nil, nil }
	if err := wireGatewaySigner(cfg, newSvc()); err == nil {
		t.Fatal("a signer with no API")
	}

	// The Helm identity ConfigMap: read through the same client, so a
	// client that reads no ConfigMap fails boot.
	withCM := cfg
	withCM.ClusterGatewayIdentityConfigMap, withCM.IdentityFile = "corp-identity", "/etc/aerolvm/identity/sso.yaml"
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return &kubeapi.KubeClient{Host: "http://unused"}, nil }
	if err := wireGatewaySigner(withCM, newSvc()); err != nil {
		t.Fatalf("with the ConfigMap: %v", err)
	}
	// The reader the service gets asks for the mount's file name, in the
	// pod's namespace: the chart's ConfigMap holds the file under that key.
	oldUse := useIdentityConfigMap
	t.Cleanup(func() { useIdentityConfigMap = oldUse })
	var read func(context.Context) ([]byte, bool, error)
	useIdentityConfigMap = func(_ *service.Service, r func(context.Context) ([]byte, bool, error)) { read = r }
	cms := &fakeConfigMaps{}
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) {
		return withConfigMaps{KubeClient: &kubeapi.KubeClient{Host: "http://unused"}, cms: cms}, nil
	}
	if err := wireGatewaySigner(withCM, newSvc()); err != nil || read == nil {
		t.Fatalf("with the ConfigMap: %v (reader set: %v)", err, read != nil)
	}
	if raw, found, err := read(context.Background()); err != nil || !found || string(raw) != "version: 1\n" || len(cms.asked) != 1 || cms.asked[0] != "aerolvm/corp-identity/sso.yaml" {
		t.Fatalf("read %q, %v, %v; asked %v", raw, found, err, cms.asked)
	}
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return secretOnly{}, nil }
	if err := wireGatewaySigner(withCM, newSvc()); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP") {
		t.Fatalf("a client that reads no ConfigMap: %v", err)
	}

	// The root ConfigMap (#2004): through the same client, which must
	// update ConfigMaps.
	withRoot := cfg
	withRoot.ClusterGatewayRootConfigMap = "c-gateway-root"
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return &kubeapi.KubeClient{Host: "http://unused"}, nil }
	if err := wireGatewaySigner(withRoot, newSvc()); err != nil {
		t.Fatalf("with the root ConfigMap: %v", err)
	}
	newSignerSecretAPI = func() (gatewaysigner.SecretAPI, error) { return secretOnly{}, nil }
	if err := wireGatewaySigner(withRoot, newSvc()); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP") {
		t.Fatalf("a client that updates no ConfigMap: %v", err)
	}
}

// The root ConfigMap goes to the gateways' namespace and to each the
// setting lists (the workers'), each once: a namespace left out is one
// whose workers never get the root and take no gateway key (#2004).
func TestGatewayRootNamespaces(t *testing.T) {
	for name, tc := range map[string]struct {
		others []string
		want   []string
	}{
		"own only":         {nil, []string{"aerolvm"}},
		"and the workers'": {[]string{"aerolvm-workers"}, []string{"aerolvm", "aerolvm-workers"}},
		"own listed too":   {[]string{"aerolvm", "aerolvm-workers"}, []string{"aerolvm", "aerolvm-workers"}},
		"two others":       {[]string{"w1", "w2", "w1"}, []string{"aerolvm", "w1", "w2"}},
	} {
		if got := gatewayRootNamespaces("aerolvm", tc.others); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// secretOnly is a Secret API that reads no ConfigMap.
type secretOnly struct{ gatewaysigner.SecretAPI }

// withConfigMaps is the Kubernetes client with its ConfigMap read
// answered by cms.
type withConfigMaps struct {
	*kubeapi.KubeClient
	cms *fakeConfigMaps
}

func (w withConfigMaps) ConfigMapValue(ctx context.Context, ns, name, key string) (string, bool, error) {
	return w.cms.ConfigMapValue(ctx, ns, name, key)
}

type fakeConfigMaps struct{ asked []string }

func (f *fakeConfigMaps) ConfigMapValue(_ context.Context, ns, name, key string) (string, bool, error) {
	f.asked = append(f.asked, ns+"/"+name+"/"+key)
	if key != "sso.yaml" {
		return "", false, nil
	}
	return "version: 1\n", true, nil
}

// The reader asks for the pod's namespace, the ConfigMap and the mount's
// file name, and answers the text as bytes.
func TestIdentityConfigMapRead(t *testing.T) {
	f := &fakeConfigMaps{}
	raw, found, err := identityConfigMapRead(f, "aerolvm", "corp-identity", "sso.yaml")(context.Background())
	if err != nil || !found || string(raw) != "version: 1\n" || f.asked[0] != "aerolvm/corp-identity/sso.yaml" {
		t.Fatalf("read %q, %v, %v; asked %v", raw, found, err, f.asked)
	}
	if _, found, _ := identityConfigMapRead(f, "aerolvm", "corp-identity", "identity.yaml")(context.Background()); found {
		t.Fatal("a missing key read as found")
	}
}
