package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/models"
)

// KubepodConfig is pod mode's settings (SB_CONTAINER_ENGINE=kubepod,
// plans/security-gaps-m1-m4.md M4): each sandbox is a Kubernetes pod of
// its own, made by this worker with only pod rights in one namespace
// (internal/runtime/kubepod). Pod mode is opt-in; with any other engine
// none of these is read.
type KubepodConfig struct {
	// Namespace holds the sandbox pods. SB_KUBEPOD_NAMESPACE.
	Namespace string
	// RuntimeClasses maps an AerolVM runtime name to the RuntimeClass its
	// pods get. SB_KUBEPOD_RUNTIME_CLASSES: "gvisor=gvisor,kata=kata-qemu".
	RuntimeClasses map[string]string
	// DefaultRuntime is the runtime of a create that names none; may be
	// empty with one RuntimeClass. SB_KUBEPOD_DEFAULT_RUNTIME.
	DefaultRuntime string
	// ToolboxImage holds toolboxd, which each pod's init container copies
	// in; ToolboxPath is where in that image (empty: the driver's
	// default). SB_KUBEPOD_TOOLBOX_IMAGE, SB_KUBEPOD_TOOLBOX_PATH.
	ToolboxImage string
	ToolboxPath  string
	// WorkerCAConfigMap is the ConfigMap in Namespace with the worker CA's
	// certificate, which each pod's toolboxd checks this worker against.
	// SB_KUBEPOD_WORKER_CA_CONFIGMAP.
	WorkerCAConfigMap string
	// ClientCertFile and ClientKeyFile are this worker's node certificate
	// (signed by that CA, naming SB_NODE_ID), read again when they change.
	// SB_KUBEPOD_CLIENT_CERT, SB_KUBEPOD_CLIENT_KEY; in cluster mode they
	// default to the cluster's node.crt and node.key.
	ClientCertFile string
	ClientKeyFile  string
	// SpecDir keeps each sandbox's pod spec, for a start after a stop.
	// SB_KUBEPOD_SPEC_DIR; default kubepod-specs next to the database.
	SpecDir string
	// StartTimeout bounds a pod's wait to run (scheduling and the image
	// pull). SB_KUBEPOD_START_TIMEOUT; zero: the driver's default.
	StartTimeout time.Duration
}

// podModeHostSettings need rights on the host, and a pod-mode worker has
// none (no privileged container, no host network, no Docker). Pod mode
// turns each off; one set to true on purpose is refused rather than
// silently dropped.
func (c *Config) podModeHostSettings() []struct {
	env string
	on  *bool
} {
	return []struct {
		env string
		on  *bool
	}{
		{"SB_ENABLE_NETWORK_RULES", &c.EnableNetworkRules},
		{"SB_INGRESS_PROXY_ROUTING", &c.IngressProxyRouting},
		{"SB_ENABLE_FIRECRACKER", &c.EnableFirecracker},
		{"SB_DOCKER_POOL_ENABLED", &c.DockerPoolEnabled},
		{"SB_DOCKER_NETNS_POOL_ENABLED", &c.DockerNetnsPoolEnabled},
		// The SSH gateway dials a sandbox's toolbox at its address in
		// clear; pod mode serves the toolbox only on the pinned link, and
		// the gateway is not wired to it yet.
		{"SB_ENABLE_SSH_GATEWAY", &c.EnableSSHGateway},
	}
}

// loadKubepod reads pod mode's settings when SB_CONTAINER_ENGINE=kubepod,
// and nothing otherwise: the other engines are unchanged.
func (c *Config) loadKubepod() error {
	if c.ContainerEngine != models.ContainerEngineKubepod {
		return nil
	}
	const mode = "pod mode (SB_CONTAINER_ENGINE=kubepod)"
	for _, f := range c.podModeHostSettings() {
		if on, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(f.env))); err == nil && on {
			return fmt.Errorf("%s=true cannot run in %s: it needs rights on the host, and a pod-mode worker has none", f.env, mode)
		}
		*f.on = false
	}
	if v := strings.TrimSpace(os.Getenv("SB_DOCKER_ENABLED")); v != "" {
		if on, err := strconv.ParseBool(v); err == nil && on {
			return fmt.Errorf("SB_DOCKER_ENABLED=true cannot run in %s: sandboxes are pods, and the worker has no Docker", mode)
		}
	}
	c.DockerDisabled = true
	switch {
	case c.EgressBlockPrivateByDefault:
		// Checked against the host firewall before pod mode turned it off
		// (config.go), so refused here: the cluster's NetworkPolicy keeps
		// pods off private addresses in pod mode.
		return fmt.Errorf("SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT=true cannot run in %s: it needs the host firewall", mode)
	case c.PrivilegeMode == privmode.Split:
		return fmt.Errorf("SB_PRIVILEGE_MODE=split cannot run in %s: there is no root helper to split off", mode)
	case c.OwnershipLeaseFile != "":
		return fmt.Errorf("SB_OWNERSHIP_LEASE_FILE cannot be set in %s: each pod holds its own lease (no runtime supervisor freezes it)", mode)
	case strings.TrimSpace(c.NodeID) == "":
		return fmt.Errorf("SB_NODE_ID is required in %s: it labels this worker's pods, and its certificate must name it", mode)
	}

	k := KubepodConfig{
		Namespace:         strings.TrimSpace(os.Getenv("SB_KUBEPOD_NAMESPACE")),
		DefaultRuntime:    strings.TrimSpace(os.Getenv("SB_KUBEPOD_DEFAULT_RUNTIME")),
		ToolboxImage:      strings.TrimSpace(os.Getenv("SB_KUBEPOD_TOOLBOX_IMAGE")),
		ToolboxPath:       strings.TrimSpace(os.Getenv("SB_KUBEPOD_TOOLBOX_PATH")),
		WorkerCAConfigMap: strings.TrimSpace(os.Getenv("SB_KUBEPOD_WORKER_CA_CONFIGMAP")),
		ClientCertFile:    strings.TrimSpace(os.Getenv("SB_KUBEPOD_CLIENT_CERT")),
		ClientKeyFile:     strings.TrimSpace(os.Getenv("SB_KUBEPOD_CLIENT_KEY")),
		SpecDir:           strings.TrimSpace(os.Getenv("SB_KUBEPOD_SPEC_DIR")),
	}
	for env, v := range map[string]string{
		"SB_KUBEPOD_NAMESPACE":           k.Namespace,
		"SB_KUBEPOD_TOOLBOX_IMAGE":       k.ToolboxImage,
		"SB_KUBEPOD_WORKER_CA_CONFIGMAP": k.WorkerCAConfigMap,
	} {
		if v == "" {
			return fmt.Errorf("%s is required in %s", env, mode)
		}
	}
	classes, err := parseRuntimeClasses(os.Getenv("SB_KUBEPOD_RUNTIME_CLASSES"))
	if err != nil {
		return err
	}
	k.RuntimeClasses = classes
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_START_TIMEOUT")); v != "" {
		if k.StartTimeout, err = time.ParseDuration(v); err != nil || k.StartTimeout <= 0 {
			return fmt.Errorf("SB_KUBEPOD_START_TIMEOUT must be a positive duration, got %q", v)
		}
	}
	switch {
	case (k.ClientCertFile == "") != (k.ClientKeyFile == ""):
		return errors.New("SB_KUBEPOD_CLIENT_CERT and SB_KUBEPOD_CLIENT_KEY are set together")
	case k.ClientCertFile == "" && c.EnableCluster && c.ClusterTLSDir != "":
		k.ClientCertFile = filepath.Join(c.ClusterTLSDir, "node.crt")
		k.ClientKeyFile = filepath.Join(c.ClusterTLSDir, "node.key")
	case k.ClientCertFile == "":
		return fmt.Errorf("SB_KUBEPOD_CLIENT_CERT and SB_KUBEPOD_CLIENT_KEY are required in %s outside cluster mode: each pod adopts only the worker its certificate names", mode)
	}
	for _, f := range []string{k.ClientCertFile, k.ClientKeyFile} {
		if !filepath.IsAbs(f) {
			return fmt.Errorf("the pod-mode worker certificate path %q must be absolute", f)
		}
	}
	if k.SpecDir == "" {
		k.SpecDir = filepath.Join(filepath.Dir(c.DBPath), "kubepod-specs")
	}
	if !filepath.IsAbs(k.SpecDir) {
		return fmt.Errorf("SB_KUBEPOD_SPEC_DIR must be an absolute path, got %q", k.SpecDir)
	}
	c.Kubepod = k
	return nil
}

// parseRuntimeClasses reads "runtime=class,runtime=class". The driver
// checks the names themselves (kubepod.New).
func parseRuntimeClasses(v string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		rt, class, ok := strings.Cut(part, "=")
		rt, class = strings.TrimSpace(rt), strings.TrimSpace(class)
		if !ok || rt == "" || class == "" {
			return nil, fmt.Errorf("SB_KUBEPOD_RUNTIME_CLASSES: %q is not <runtime>=<RuntimeClass>", part)
		}
		if _, dup := out[rt]; dup {
			return nil, fmt.Errorf("SB_KUBEPOD_RUNTIME_CLASSES names runtime %q twice", rt)
		}
		out[rt] = class
	}
	if len(out) == 0 {
		return nil, errors.New("SB_KUBEPOD_RUNTIME_CLASSES is required in pod mode: map at least one runtime to a RuntimeClass (gvisor=gvisor)")
	}
	return out, nil
}

// PodMode reports whether this worker runs sandboxes as Kubernetes pods.
func (c Config) PodMode() bool { return c.ContainerEngine == models.ContainerEngineKubepod }
