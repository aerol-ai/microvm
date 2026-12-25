package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/service"
)

// The signer gateway's way to its Secret (plans/managed-sandbox-plane.md
// 4b): the pod's own service account, which the chart gives get and update
// on that one Secret and nothing else, and the namespace the chart mounts
// next to its token (charts/aerolvm _controlpod.tpl). Tests replace both,
// and catch the Helm identity file's reader to check the key it reads.
var (
	newSignerSecretAPI   = func() (gatewaysigner.SecretAPI, error) { return kubeapi.InClusterClient() }
	podNamespaceFile     = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	useIdentityConfigMap = (*service.Service).UseIdentityConfigMap
)

// wireGatewaySigner makes a remote cell's gateway sign sandbox tokens when
// SB_CLUSTER_GATEWAY_SIGNER_SECRET names its Secret (config allows the
// setting on a remote gateway only). It fails boot when the pod cannot
// reach the Kubernetes API at all: the setting cannot work there. The
// Secret itself is read by the first pass, after boot: an empty, wiped or
// unreadable Secret shows in the signer's phase and its alert, never as a
// failed boot or a failed readiness check.
func wireGatewaySigner(cfg config.Config, svc *service.Service) error {
	if cfg.ClusterGatewaySignerSecret == "" {
		return nil
	}
	api, err := newSignerSecretAPI()
	if err != nil {
		return fmt.Errorf("gateway signer (SB_CLUSTER_GATEWAY_SIGNER_SECRET): %w", err)
	}
	raw, err := os.ReadFile(podNamespaceFile)
	ns := strings.TrimSpace(string(raw))
	if err != nil || ns == "" {
		return fmt.Errorf("gateway signer: the pod's namespace is not in %s: %v", podNamespaceFile, err)
	}
	if err := svc.UseGatewaySignerSecret(api, ns, cfg.ClusterGatewaySignerSecret); err != nil {
		return fmt.Errorf("gateway signer: %w", err)
	}
	if cm := cfg.ClusterGatewayIdentityConfigMap; cm != "" {
		// The Helm identity file, read through the API under the key the
		// pod's mount names (SB_IDENTITY_FILE's file name): the chart
		// grants get on this one ConfigMap.
		cms, ok := api.(configMapReader)
		if !ok {
			return fmt.Errorf("gateway signer: SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP is set, but this client reads no ConfigMap")
		}
		useIdentityConfigMap(svc, identityConfigMapRead(cms, ns, cm, filepath.Base(cfg.IdentityFile)))
	}
	return nil
}

// identityConfigMapRead reads key of the ConfigMap name in ns.
func identityConfigMapRead(cms configMapReader, ns, name, key string) func(context.Context) ([]byte, bool, error) {
	return func(ctx context.Context) ([]byte, bool, error) {
		v, found, err := cms.ConfigMapValue(ctx, ns, name, key)
		return []byte(v), found, err
	}
}

// configMapReader is the Kubernetes client's ConfigMap read
// (kubeapi.KubeClient).
type configMapReader interface {
	ConfigMapValue(ctx context.Context, namespace, name, key string) (string, bool, error)
}

var _ configMapReader = (*kubeapi.KubeClient)(nil)
