package kubepod

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Labels and annotations on every sandbox pod. The worker label is how a
// worker finds its own pods (ListManaged) and how it tells its pod from
// another worker's pod of the same name after a failover.
const (
	LabelName      = "app.kubernetes.io/name"
	LabelComponent = "app.kubernetes.io/component"
	LabelManagedBy = "app.kubernetes.io/managed-by"
	LabelWorker    = "aerolvm.io/node"
	// AnnotationSandboxID is the sandbox's own ID. The pod's name is made
	// from it (podName, or legacyPodName for a pod an earlier release
	// made) but is not it, so this is how a pod names its sandbox.
	AnnotationSandboxID = "aerolvm.io/sandbox-id"
	// AnnotationRuntime is the AerolVM runtime name the create asked for;
	// spec.runtimeClassName holds the RuntimeClass it maps to.
	AnnotationRuntime = "aerolvm.io/runtime"
	// AnnotationFailover is "recreate" on a failover.policy=recreate
	// sandbox's pod, so a start renders its lease fence again from the kept
	// spec (sandboxRequestOf).
	AnnotationFailover = "aerolvm.io/failover"
	// LabelWarmPool is "true" on a pod the warm pool made (warm.go). A claim
	// writes nothing to Kubernetes, so a claimed pod keeps it, and keeps
	// its pool name: which sandbox it serves is this worker's own record
	// (its kept spec), and the sandbox's container_id names the pod.
	LabelWarmPool = "aerolvm.io/warm-pool"
	// AnnotationDoNotDisrupt keeps Karpenter from taking a sandbox pod's
	// machine away to save cost (consolidation, drift): a sandbox pod is
	// not made again elsewhere, so its eviction ends the sandbox. It does
	// not stop a spot interruption, a machine failure, or a forced drain.
	// Parked pods carry it too: a claim writes nothing to Kubernetes, so a
	// claimed pod keeps what it was made with.
	AnnotationDoNotDisrupt = "karpenter.sh/do-not-disrupt"

	componentSandbox = "sandbox"
	managedByWorker  = "aerolvm-worker"
)

// Where toolboxd sits in a sandbox pod. The init container copies it into
// an emptyDir; the sandbox container mounts that read-only and runs it as
// PID 1, so it can end the sandbox's processes (the lease fence, plan D17).
const (
	toolboxVolume    = "aerolvm-toolbox"
	toolboxMountDir  = "/aerolvm/toolbox"
	toolboxBinary    = toolboxMountDir + "/toolboxd"
	initContainer    = "toolbox-install"
	sandboxContainer = "sandbox"
	// toolboxVolumeLimit holds one toolboxd binary with room to spare.
	toolboxVolumeLimit = "256Mi"
)

// initResources is the init container's requests and limits. They are
// equal (with the sandbox container's) so the pod is Guaranteed: the
// kubelet evicts it last under memory pressure. Copying one file needs
// little, and a pod's effective request is the larger of its init and
// regular containers', so this never adds to the sandbox's size.
var initResources = map[string]string{"cpu": "100m", "memory": "64Mi"}

// nobodyUID runs the init container: it only copies a file into the
// emptyDir, which needs no root.
const nobodyUID int64 = 65532

// sandboxCapabilities is what the sandbox container adds back after
// dropping every capability: the sandbox set of the default install
// (rootpolicy.SandboxCapabilities), in Kubernetes' spelling. An allow-list,
// so a container runtime whose default set is larger (or grows) gives a
// sandbox nothing more. Every one of them is in Pod Security "baseline"'s
// allowed list, so the sandbox namespace can enforce baseline.
func sandboxCapabilities() []string {
	out := make([]string, 0, len(rootpolicy.SandboxCapabilities()))
	for _, c := range rootpolicy.SandboxCapabilities() {
		out = append(out, strings.TrimPrefix(c, "CAP_"))
	}
	return out
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// hashedNamePrefix starts the name of a pod whose sandbox ID is not a DNS
// label. Generated IDs ("sb-" and 16 hex digits) never take this form.
const hashedNamePrefix = "sb-h-"

// podNameSuffix ends the name of every pod this driver makes: a sandbox's
// and a parked one's. The AWS VPC CNI's network policy agent keys a pod's
// policy state by its name without the last "-" part, plus its namespace
// (GetPodIdentifier in aws-network-policy-agent), and gives every pod of
// one key each policy that selects any of them. Without the suffix every
// sandbox pod ("sb-" and hex) shared the key "sb", so each one got every
// worker's gateway allow rule. With it, the part before the last "-" is
// the sandbox's own (or the pool slot's), and so is the key. AWS documents
// the rule and asks for exactly this
// (docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html).
const podNameSuffix = "-0"

// podName is the name of sandbox id's pod: the ID and podNameSuffix
// ("sb-0011223344556677-0"), or, for an ID that would not make a DNS label
// that way, its hashed name and the suffix. A name is a DNS label (63
// characters, lowercase letters, digits and hyphens). It is a pure
// function of the ID: a retried create, and another worker's create of the
// same sandbox, ask for the same name, and the API server keeps one pod per
// name (plan D17). A pod made by a release before the suffix has
// legacyPodName instead, for its life.
func podName(id string) string {
	if len(id)+len(podNameSuffix) <= 63 && dnsLabel.MatchString(id) {
		return id + podNameSuffix
	}
	return hashedName(id) + podNameSuffix
}

// legacyPodName is the name a release before podNameSuffix gave sandbox
// id's pod: the ID itself when it is a DNS label, else its hashed name. A
// sandbox made then keeps that name (its container_id) through stops and
// starts, so every lookup, the fence above all, also checks it. It is also
// the hostname of the pod podName names (podHostname), so the hostname a
// sandbox sees has not changed.
func legacyPodName(id string) string {
	if isPodName(id) {
		return id
	}
	return hashedName(id)
}

func hashedName(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hashedNamePrefix + hex.EncodeToString(sum[:16])
}

// reservedPodID reports a sandbox ID whose pod would share its policy key
// (podNameSuffix) with pods of other sandboxes: "sb", the key of every pod
// an earlier release named after a generated ID; "sb-h", the key of every
// hashed name; and any ID that starts with "sb-h-", the hashed names' own
// form. No public path mints one (generated and keyed IDs are "sb-" and 16
// hex); refusing them keeps every key a sandbox's own. Pod mode only: the
// rule is about pod names, so rootpolicy.ValidateID, which the root
// helper shares, is left as it is.
func reservedPodID(id string) bool {
	return id == "sb" || id == strings.TrimSuffix(hashedNamePrefix, "-") || strings.HasPrefix(id, hashedNamePrefix)
}

// isPodName reports whether ref can be a pod's name here (a DNS label).
// The service names a sandbox's pod by its container_id, which always is.
func isPodName(ref string) bool { return len(ref) <= 63 && dnsLabel.MatchString(ref) }

// podHostname is the hostname of sandboxID's pod named name (spec.hostname;
// the kubelet would take the name). A name with podNameSuffix gives the
// name without it, which is the hostname the pod had before the suffix:
// the sandbox's ID (legacyPodName), or a parked pod's pool name. Any other
// name, one an earlier release gave, is its own hostname, as it was.
func podHostname(sandboxID, name string) string {
	switch {
	case sandboxID != "" && name == podName(sandboxID):
		return legacyPodName(sandboxID)
	case isParkName(name) && strings.HasSuffix(name, podNameSuffix):
		return strings.TrimSuffix(name, podNameSuffix)
	}
	return name
}

// Refusals: what a pod-mode create cannot do (yet). Each is an error, never
// a silent drop, because dropping env or a mount would hand the caller a
// sandbox other than the one asked for (plan R18).
var (
	ErrHostMountsNotSupported   = errors.New("kubepod: a sandbox pod has no host paths, so host mounts are refused")
	ErrGPUsNotSupported         = errors.New("kubepod: GPUs are not offered in pod mode")
	ErrRegistryAuthNotSupported = errors.New("kubepod: per-create registry credentials are not taken in pod mode: they would need a Kubernetes Secret per sandbox")
	ErrRuntimeNotOffered        = errors.New("kubepod: this runtime has no RuntimeClass in this install")
	// ErrNetworkRulesNotSupported: a pod has no firewall, so the driver
	// holds none of a create's network rules. The egress gateway holds
	// them (egress.go): the service hands them to it and sends the driver
	// none, and a byte limit it cannot count is refused.
	ErrNetworkRulesNotSupported = errors.New("kubepod: the pod-mode driver takes no network rules (the egress gateway holds them)")
	ErrMountsNotSupported       = errors.New("kubepod: pod mode has no external storage or platform volumes yet")
	ErrImageDigestMismatch      = errors.New("kubepod: the image names another digest than the one the create pins")
	// ErrReservedPodID: an ID whose pod name would share its network
	// policy key with other sandboxes' pods (reservedPodID).
	ErrReservedPodID = errors.New(`kubepod: pod mode keeps the sandbox IDs "sb" and "sb-h", and IDs that start with "sb-h-", for its pod names`)
)

// networkRuleFields names the network settings of req, by their wire
// names: the host-firewall fields the service checks
// (internal/service firewallPolicyFields), the byte limits, and the env
// the egress gateway would inject.
func networkRuleFields(req models.CreateSandboxRequest) []string {
	var out []string
	add := func(on bool, name string) {
		if on {
			out = append(out, name)
		}
	}
	add(req.NetworkBlockAll, "network_block_all")
	add(len(req.NetworkAllowOut) > 0, "network_allow_out")
	add(len(req.NetworkDenyOut) > 0, "network_deny_out")
	add(len(req.EgressProfiles) > 0, "egress_profiles")
	add(req.NetworkEgressMode != "", "network_egress_mode")
	add(len(req.NetworkEgressRules) > 0, "network_egress_rules")
	add(len(req.EgressWithheldEnv) > 0, "egress_withheld_env")
	add(req.NetworkBytesInLimit > 0, "network_bytes_in_limit")
	add(req.NetworkBytesOutLimit > 0, "network_bytes_out_limit")
	return out
}

// pinnedImage returns image pinned to digest: the kubelet then pulls
// exactly that manifest. An image naming another digest is refused, as
// the default install refuses it.
func pinnedImage(image, pin string) (string, error) {
	if pin == "" {
		return image, nil
	}
	if _, err := digest.Parse(pin); err != nil {
		return "", fmt.Errorf("kubepod: image digest %q: %w", pin, err)
	}
	if _, has, ok := strings.Cut(image, "@"); ok {
		if has != pin {
			return "", fmt.Errorf("%w: %s, pinned %s", ErrImageDigestMismatch, has, pin)
		}
		return image, nil
	}
	return image + "@" + pin, nil
}

// renderPod builds the pod for a create. Nothing secret goes in it: the
// object is stored in etcd and anyone who may read pods in the namespace
// sees it (plan D8). So the toolbox token and env are not here; the worker
// hands them to toolboxd over its pinned mTLS channel after the pod starts
// and has proved itself (podlink.go). Every other create input is either
// put in the pod or refused here: none is dropped.
func (d *Driver) renderPod(req models.CreateSandboxRequest, sandboxID string) (*Pod, error) {
	return d.render(req, sandboxID, podName(sandboxID))
}

// render is renderPod for a pod named name. A sandboxID of "" renders a
// parked pod of the warm pool (warm.go): the same pod a create of req
// would get, but bound to no sandbox yet. toolboxd then takes the sandbox
// ID from the adopt that claims it (it waits for one either way), and the
// pod carries the warm-pool label instead of the sandbox ID annotation.
func (d *Driver) render(req models.CreateSandboxRequest, sandboxID, name string) (*Pod, error) {
	if req.GPUs != nil {
		return nil, ErrGPUsNotSupported
	}
	if req.Registry != nil {
		return nil, ErrRegistryAuthNotSupported
	}
	if fields := networkRuleFields(req); len(fields) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrNetworkRulesNotSupported, strings.Join(fields, ", "))
	}
	if len(req.Mounts) > 0 || len(req.PlatformVolumes) > 0 {
		return nil, ErrMountsNotSupported
	}
	image, err := pinnedImage(strings.TrimSpace(req.Image), strings.TrimSpace(req.ImageDigest))
	if err != nil {
		return nil, err
	}
	if image == "" {
		return nil, errors.New("kubepod: image is required")
	}
	runtimeName := strings.TrimSpace(req.Runtime)
	if runtimeName == "" {
		runtimeName = d.cfg.DefaultRuntime
	}
	class, ok := d.cfg.RuntimeClasses[runtimeName]
	if !ok {
		return nil, fmt.Errorf("%w: %q (offered: %s)", ErrRuntimeNotOffered, runtimeName, strings.Join(d.offeredRuntimes(), ", "))
	}

	limits := map[string]string{
		"cpu":    cpuQuantity(req.CPU),
		"memory": memoryQuantity(req.MemoryMB),
	}
	if req.DiskGB > 0 {
		// The kubelet evicts a pod past its ephemeral-storage limit: the
		// disk size a create asks for is enforced, writable layer and
		// emptyDirs together.
		limits["ephemeral-storage"] = strconv.Itoa(req.DiskGB) + "Gi"
	}
	// Every pod-mode setting toolboxd reads is set here, so the image's own
	// ENV (which a container spec's env overrides) cannot choose any of
	// them; the worker CA and the identity token are read from fixed paths
	// (podtrust), not named by env at all.
	var env []EnvVar
	if sandboxID != "" {
		env = append(env, EnvVar{Name: "SB_SANDBOX_ID", Value: sandboxID})
	}
	env = append(env, []EnvVar{
		{Name: "SB_POD_MODE", Value: "1"},
		{Name: "SB_POD_WORKER", Value: d.cfg.WorkerID},
		{Name: "SB_POD_ADOPT_PORT", Value: strconv.Itoa(d.cfg.AdoptPort)},
	}...)
	if d.cfg.ToolboxPort != defaultToolboxPort {
		env = append(env, EnvVar{Name: "SB_TOOLBOX_PORT", Value: strconv.Itoa(d.cfg.ToolboxPort)})
	}
	if d.fenced(req) {
		// The lease fence (lease.go): toolboxd ends the sandbox when the
		// lease its worker renews runs out.
		env = append(env, EnvVar{Name: podtrust.LeaseEnv, Value: strconv.FormatInt(d.cfg.Lease.Milliseconds(), 10)})
	}
	annotations := map[string]string{AnnotationRuntime: runtimeName, AnnotationDoNotDisrupt: "true"}
	labels := map[string]string{
		LabelName:      "aerolvm",
		LabelComponent: componentSandbox,
		LabelManagedBy: managedByWorker,
		LabelWorker:    d.cfg.WorkerID,
	}
	if sandboxID != "" {
		annotations[AnnotationSandboxID] = sandboxID
	} else {
		labels[LabelWarmPool] = "true"
	}
	if req.ShouldRecreateOnFailover() {
		annotations[AnnotationFailover] = models.FailoverPolicyRecreate
	}
	var affinity *Affinity
	if d.cfg.Zone != "" {
		// Required, not preferred: a sandbox in another zone than its
		// worker is cut off from its gateway when the worker's zone goes
		// (Config.Zone). A zone with no room leaves the pod unscheduled,
		// and the create fails at its start timeout, as on a full machine.
		affinity = &Affinity{NodeAffinity: &NodeAffinity{Required: &NodeSelector{Terms: []NodeSelectorTerm{{
			MatchExpressions: []NodeSelectorRequirement{{Key: LabelZone, Operator: "In", Values: []string{d.cfg.Zone}}},
		}}}}}
	}

	return &Pod{
		APIVersion: "v1",
		Kind:       "Pod",
		Metadata: ObjectMeta{
			Name:        name,
			Namespace:   d.cfg.Namespace,
			Labels:      labels,
			Annotations: annotations,
		},
		Spec: PodSpec{
			Hostname:         podHostname(sandboxID, name),
			RuntimeClassName: class,
			Affinity:         affinity,
			// toolboxd is PID 1. When it exits the sandbox has ended, and
			// the kubelet must not start a second copy behind the
			// worker's back (plan D17).
			RestartPolicy:                 "Never",
			AutomountServiceAccountToken:  boolPtr(false),
			EnableServiceLinks:            boolPtr(false),
			TerminationGracePeriodSeconds: int64Ptr(int64(d.cfg.StopGrace.Seconds())),
			NodeSelector:                  d.cfg.NodeSelector,
			Tolerations:                   d.cfg.Tolerations,
			SecurityContext: &PodSecurityContext{
				SeccompProfile: &SeccompProfile{Type: "RuntimeDefault"},
			},
			InitContainers: []Container{{
				Name:      initContainer,
				Image:     d.cfg.ToolboxImage,
				Command:   d.installCommand(),
				Resources: &Resources{Requests: initResources, Limits: initResources},
				VolumeMounts: []VolumeMount{{
					Name: toolboxVolume, MountPath: toolboxMountDir,
				}},
				SecurityContext: &SecurityContext{
					Privileged:               boolPtr(false),
					AllowPrivilegeEscalation: boolPtr(false),
					Capabilities:             &Capabilities{Drop: []string{"ALL"}},
					RunAsNonRoot:             boolPtr(true),
					RunAsUser:                int64Ptr(nobodyUID),
					RunAsGroup:               int64Ptr(nobodyUID),
					ReadOnlyRootFilesystem:   boolPtr(true),
				},
			}},
			Containers: []Container{{
				Name:    sandboxContainer,
				Image:   image,
				Command: []string{toolboxBinary},
				Args:    append([]string(nil), req.ContainerCommand...),
				Env:     env,
				// Requests equal limits: the sandbox gets what it asked for
				// and no more, and the pod is Guaranteed.
				Resources: &Resources{Requests: limits, Limits: limits},
				VolumeMounts: []VolumeMount{
					{Name: toolboxVolume, MountPath: toolboxMountDir, ReadOnly: true},
					{Name: workerCAVolume, MountPath: podtrust.WorkerCADir, ReadOnly: true},
					{Name: tokenVolume, MountPath: podtrust.TokenDir, ReadOnly: true},
				},
				SecurityContext: sandboxSecurity(req.RequireNonRootUser),
			}},
			Volumes: []Volume{
				{Name: toolboxVolume, EmptyDir: &EmptyDir{SizeLimit: toolboxVolumeLimit}},
				// Public: the CA's certificate, never its key.
				{Name: workerCAVolume, ConfigMap: &ConfigMapVolume{
					Name:        d.cfg.WorkerCAConfigMap,
					Items:       []KeyToPath{{Key: podtrust.WorkerCAFile, Path: podtrust.WorkerCAFile}},
					DefaultMode: int32Ptr(0o444),
				}},
				// The pod's proof of who it is: minted by the kubelet for
				// this pod, never stored in etcd, refreshed before it ends.
				// Readable by the image's user too (images may run as
				// non-root): it proves only "this pod", to the worker.
				{Name: tokenVolume, Projected: &ProjectedVolume{
					Sources: []ProjectedSource{{ServiceAccountToken: &ServiceAccountTokenProjection{
						Audience:          podtrust.TokenAudience,
						ExpirationSeconds: int64Ptr(identityTokenSeconds),
						Path:              podtrust.TokenFile,
					}}},
					DefaultMode: int32Ptr(0o444),
				}},
			},
		},
	}, nil
}

const (
	workerCAVolume = "aerolvm-worker-ca"
	tokenVolume    = "aerolvm-adopt-token"
	// identityTokenSeconds is the identity token's life: Kubernetes'
	// shortest (10 minutes); the kubelet refreshes it well before.
	identityTokenSeconds = 600
)

// fenced reports whether req's pod gets the lease fence: a sandbox the
// cluster may recreate on another worker (failover.policy=recreate), on a
// worker with the fence on (cluster mode).
func (d *Driver) fenced(req models.CreateSandboxRequest) bool {
	return d.cfg.Lease > 0 && req.ShouldRecreateOnFailover()
}

// leaseOf is the most one renewal gives p's lease, read from its sandbox
// container's spec (what its toolboxd enforces); zero for a pod with no
// fence.
func leaseOf(p *Pod) time.Duration {
	for _, c := range p.Spec.Containers {
		if c.Name != sandboxContainer {
			continue
		}
		for _, e := range c.Env {
			if e.Name != podtrust.LeaseEnv {
				continue
			}
			if n, err := strconv.ParseInt(e.Value, 10, 64); err == nil && n > 0 {
				return time.Duration(n) * time.Millisecond
			}
		}
	}
	return 0
}

// sandboxSecurity is the sandbox container's security settings. With
// nonRoot (the operator's create policy, RequireNonRootUser) the kubelet
// refuses to start an image that would run as root, and the create fails
// with CreateContainerConfigError (progress) instead of running it.
func sandboxSecurity(nonRoot bool) *SecurityContext {
	sc := &SecurityContext{
		Privileged: boolPtr(false),
		// The default install sets no_new_privs on every sandbox too.
		AllowPrivilegeEscalation: boolPtr(false),
		Capabilities:             &Capabilities{Drop: []string{"ALL"}, Add: sandboxCapabilities()},
	}
	if nonRoot {
		sc.RunAsNonRoot = boolPtr(true)
	}
	return sc
}

// installCommand is the init container's command: toolboxd copies itself
// into the toolbox volume (cmd/toolboxd install_self.go).
func (d *Driver) installCommand() []string {
	return []string{d.cfg.ToolboxPath, "--install-to", toolboxBinary}
}

// cpuQuantity is cores as millicores ("1500m"). Zero is the service's
// default size, which it normally fills in before the driver is called.
func cpuQuantity(cores float64) string {
	if cores <= 0 {
		cores = models.DefaultCPU
	}
	// Rounded, not rounded up: a start reads the size back from the kept
	// spec (sandboxRequestOf), and 2007m must render as 2007m again, where
	// 2.007*1000 is a hair over 2007 in floating point.
	m := int64(math.Round(cores * 1000))
	if m < 1 {
		m = 1
	}
	return strconv.FormatInt(m, 10) + "m"
}

// memoryQuantity is MiB as a quantity ("512Mi").
func memoryQuantity(mb int) string {
	if mb <= 0 {
		mb = models.DefaultMemoryMB
	}
	return strconv.Itoa(mb) + "Mi"
}
