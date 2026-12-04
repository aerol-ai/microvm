package config

import (
	"errors"
	"fmt"
	"net/netip"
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
	// ToolboxImageConfigured is SB_KUBEPOD_TOOLBOX_IMAGE as set. With
	// SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION=true (the chart's default),
	// ToolboxImage is it with this worker's release version as its tag
	// (toolboxImageFor), so an in-place upgrade reaches new sandbox pods.
	ToolboxImageConfigured string
	// SandboxNodeSelector and SandboxTolerations go on every sandbox pod,
	// to keep sandboxes on machines of their own
	// (SB_KUBEPOD_SANDBOX_NODE_SELECTOR, a JSON object;
	// SB_KUBEPOD_SANDBOX_TOLERATIONS, a JSON list).
	SandboxNodeSelector map[string]string
	SandboxTolerations  []KubepodToleration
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
	// EgressService is the egress gateway's Service (SB_KUBEPOD_EGRESS_SERVICE):
	// a name the worker resolves to its cluster IP, or that IP. Set, every
	// sandbox pod gets that address as its proxy (toolboxd sets
	// HTTP_PROXY) and its DNS server, and sandboxd attaches each pod's
	// address to the gateway with its policy (plans/security-gaps-m1-m4.md
	// §6.3). Empty: sandbox pods use the cluster's DNS and network as they
	// are, and every network rule is refused.
	EgressService string
	// EgressProxyPort is the Service's proxy port
	// (SB_KUBEPOD_EGRESS_PROXY_PORT, default 3128).
	EgressProxyPort int
	// EgressEnforced says the sandbox namespace's NetworkPolicy is in force
	// (SB_KUBEPOD_EGRESS_ENFORCED): a sandbox pod reaches only the gateway,
	// so traffic that ignores the proxy goes nowhere, and per-sandbox
	// network rules hold. Without it they are refused (501
	// network_policy_unenforced), as on a node whose firewall is off.
	EgressEnforced bool
	// Pool is the warm pool (SB_KUBEPOD_POOL_*). Its zero value is off.
	Pool KubepodPool
	// QuotaCPU and QuotaMemoryMB are this worker's quota: the most CPU and
	// memory its sandbox pods may ask for, parked warm-pool pods included
	// (SB_KUBEPOD_QUOTA_CPU, whole cores; SB_KUBEPOD_QUOTA_MEMORY_MB). The
	// worker reports them as its capacity, so placement and the operator's
	// headroom count what the cluster lets it place, not the worker pod's
	// own machine, where no sandbox runs. Set together or not at all; zero:
	// no quota, and the machine's numbers as before (single-node pod mode).
	QuotaCPU      int
	QuotaMemoryMB int
}

// HasQuota reports whether the worker has a capacity quota.
func (k KubepodConfig) HasQuota() bool { return k.QuotaCPU > 0 && k.QuotaMemoryMB > 0 }

// KubepodPool is pod mode's warm pool (plans/security-gaps-m1-m4.md §6.2,
// "Warm pool"; internal/runtime/kubepod warm.go): sandbox pods made ahead
// of demand, per image, runtime and size, each one's toolboxd parked until
// a create adopts it with no Kubernetes write. Off by default. Every field
// is zero while it is off.
type KubepodPool struct {
	// Enabled turns it on. SB_KUBEPOD_POOL_ENABLED.
	Enabled bool
	// Depth is the parked pods kept per image, runtime and size.
	// SB_KUBEPOD_POOL_DEPTH, default 2.
	Depth int
	// Images are parked from the start, at the default size and runtime.
	// SB_KUBEPOD_POOL_IMAGES, comma-separated. Other images are learned
	// from creates that missed, up to MaxImages.
	Images []string
	// MaxImages caps the learned targets (least recently used goes).
	// SB_KUBEPOD_POOL_MAX_IMAGES, default 8.
	MaxImages int
	// IdleTTL drops a learned target no create has used for this long, and
	// its parked pods. SB_KUBEPOD_POOL_IDLE_TTL, default 15m; 0 never.
	IdleTTL time.Duration
	// RefillInterval is how often the pool parks what it lacks.
	// SB_KUBEPOD_POOL_REFILL_INTERVAL, default 5s.
	RefillInterval time.Duration
}

// maxKubepodPoolDepth bounds SB_KUBEPOD_POOL_DEPTH and _MAX_IMAGES: each
// parked pod is a pod in the cluster, holding its size until it is used.
const maxKubepodPoolDepth = 64

// DefaultEgressProxyPort is the egress gateway Service's proxy port.
const DefaultEgressProxyPort = 3128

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
		// (config.go), so refused here: in pod mode the egress gateway
		// refuses private addresses itself, behind the cluster's
		// NetworkPolicy.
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
	if err := c.loadKubepodEgress(&k); err != nil {
		return err
	}
	if err := loadKubepodSandboxPods(&k); err != nil {
		return err
	}
	pool, err := loadKubepodPool()
	if err != nil {
		return err
	}
	k.Pool = pool
	if err := c.loadKubepodQuota(&k); err != nil {
		return err
	}
	c.Kubepod = k
	return nil
}

// maxQuotaCPU and maxQuotaMemoryMB bound the quota to numbers a cluster can
// hold, so a typo (an extra zero, memory in bytes) is refused at boot.
const (
	maxQuotaCPU      = 100_000
	maxQuotaMemoryMB = 1 << 30 // 1 PiB
)

// loadKubepodQuota reads the worker's capacity quota, strictly: both values
// or neither, whole numbers above zero. With a quota the machine overrides
// (SB_HOST_CPU_CORES, SB_HOST_MEMORY_MB) are refused: two numbers for one
// capacity.
func (c *Config) loadKubepodQuota(k *KubepodConfig) error {
	cpu := strings.TrimSpace(os.Getenv("SB_KUBEPOD_QUOTA_CPU"))
	mem := strings.TrimSpace(os.Getenv("SB_KUBEPOD_QUOTA_MEMORY_MB"))
	if cpu == "" && mem == "" {
		return nil
	}
	if cpu == "" || mem == "" {
		return errors.New("SB_KUBEPOD_QUOTA_CPU and SB_KUBEPOD_QUOTA_MEMORY_MB are set together: the worker's quota is both")
	}
	n, err := strconv.Atoi(cpu)
	if err != nil || n < 1 || n > maxQuotaCPU {
		return fmt.Errorf("SB_KUBEPOD_QUOTA_CPU must be whole cores from 1 to %d, got %q", maxQuotaCPU, cpu)
	}
	m, err := strconv.Atoi(mem)
	if err != nil || m < 1 || m > maxQuotaMemoryMB {
		return fmt.Errorf("SB_KUBEPOD_QUOTA_MEMORY_MB must be a whole number of MiB from 1 to %d, got %q", maxQuotaMemoryMB, mem)
	}
	if c.HostCPUCoresOverride > 0 || c.HostMemoryMBOverride > 0 {
		return errors.New("SB_HOST_CPU_CORES and SB_HOST_MEMORY_MB cannot be set with SB_KUBEPOD_QUOTA_CPU and SB_KUBEPOD_QUOTA_MEMORY_MB: in pod mode the quota is the worker's capacity")
	}
	k.QuotaCPU, k.QuotaMemoryMB = n, m
	return nil
}

// loadKubepodPool reads the warm pool's settings, strictly: a value that
// does not parse is refused, never taken as its default.
func loadKubepodPool() (KubepodPool, error) {
	v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_POOL_ENABLED"))
	if v == "" {
		return KubepodPool{}, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return KubepodPool{}, fmt.Errorf("SB_KUBEPOD_POOL_ENABLED must be true or false, got %q", v)
	}
	if !on {
		return KubepodPool{}, nil
	}
	p := KubepodPool{
		Enabled: true, Depth: 2, MaxImages: 8, IdleTTL: 15 * time.Minute, RefillInterval: 5 * time.Second,
		Images: parseImageGCWhitelist(os.Getenv("SB_KUBEPOD_POOL_IMAGES")),
	}
	for env, n := range map[string]*int{"SB_KUBEPOD_POOL_DEPTH": &p.Depth, "SB_KUBEPOD_POOL_MAX_IMAGES": &p.MaxImages} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			got, err := strconv.Atoi(v)
			if err != nil || got < 1 || got > maxKubepodPoolDepth {
				return KubepodPool{}, fmt.Errorf("%s must be a whole number from 1 to %d, got %q", env, maxKubepodPoolDepth, v)
			}
			*n = got
		}
	}
	for env, d := range map[string]*time.Duration{"SB_KUBEPOD_POOL_IDLE_TTL": &p.IdleTTL, "SB_KUBEPOD_POOL_REFILL_INTERVAL": &p.RefillInterval} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			got, err := time.ParseDuration(v)
			if err != nil || got < 0 || got == 0 && env == "SB_KUBEPOD_POOL_REFILL_INTERVAL" {
				return KubepodPool{}, fmt.Errorf("%s must be a duration such as 5s (the refill interval above zero), got %q", env, v)
			}
			*d = got
		}
	}
	return p, nil
}

// loadKubepodEgress reads where sandbox pods' egress goes: the gateway's
// Service, its proxy port, and whether the NetworkPolicy holds it.
func (c *Config) loadKubepodEgress(k *KubepodConfig) error {
	k.EgressService = strings.TrimSpace(os.Getenv("SB_KUBEPOD_EGRESS_SERVICE"))
	k.EgressProxyPort = DefaultEgressProxyPort
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_EGRESS_PROXY_PORT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("SB_KUBEPOD_EGRESS_PROXY_PORT must be a port, got %q", v)
		}
		k.EgressProxyPort = n
	}
	if v := strings.TrimSpace(os.Getenv("SB_KUBEPOD_EGRESS_ENFORCED")); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("SB_KUBEPOD_EGRESS_ENFORCED must be true or false, got %q", v)
		}
		k.EgressEnforced = on
	}
	if k.EgressService == "" {
		if k.EgressEnforced {
			return errors.New("SB_KUBEPOD_EGRESS_ENFORCED=true needs SB_KUBEPOD_EGRESS_SERVICE: a NetworkPolicy that lets sandbox pods reach only the egress gateway needs the gateway's address")
		}
		return nil
	}
	if !validGatewayHost(k.EgressService) {
		return fmt.Errorf("SB_KUBEPOD_EGRESS_SERVICE %q is neither a DNS name nor an IPv4 address", k.EgressService)
	}
	if !c.EgressFQDNEnabled {
		return errors.New("SB_KUBEPOD_EGRESS_SERVICE needs SB_EGRESS_FQDN_ENABLED: sandboxd hands each sandbox pod's policy to the egress gateway")
	}
	return nil
}

// validGatewayHost accepts an IPv4 address or a DNS name of letters,
// digits, hyphens and dots.
func validGatewayHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Is4()
	}
	if len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// PodEgress reports whether pod-mode sandboxes go out through the egress
// gateway (SB_KUBEPOD_EGRESS_SERVICE set).
func (c Config) PodEgress() bool { return c.PodMode() && c.Kubepod.EgressService != "" }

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
