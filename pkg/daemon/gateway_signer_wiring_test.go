package daemon

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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
}
