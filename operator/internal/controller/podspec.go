package controller

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// Pods (plans/kubernetes-v2-architecture.md §7, §8). The chart renders one
// pod template per role into a ConfigMap, from the same Helm templates its
// single mode uses, so a pod's containers, volumes and security settings
// have one source. The operator only stamps what makes one pod this node:
// its name, labels, zone, size, images, settings and the setup container
// that gives it its cluster identity.

// Template keys in the pod-templates ConfigMap.
const (
	TemplateServer  = "server"
	TemplateGateway = "gateway"
	TemplateWorker  = "worker"
)

// Container and volume names the templates use.
const (
	// AgentContainer runs sandboxd in every role; an upgrade swaps its
	// image in place (§8.2).
	AgentContainer = "agent"
	// RuntimeContainer holds containerd and the sandboxes (workers only).
	RuntimeContainer = "runtime"
	// EgressContainer is a worker's egress gateway: sandboxd's own image,
	// swapped with the agent at an upgrade.
	EgressContainer = "egress"
	// SetupContainer is the init container the operator adds.
	SetupContainer = "setup"
	// PreflightContainer is the worker template's machine check (P10).
	PreflightContainer = "preflight"
	// EtcVolume holds /etc/sandboxd: sandboxd.env and the cluster files
	// init or join writes.
	EtcVolume = "etc"
	// StateVolume holds /var/lib/sandboxd.
	StateVolume = "state"
	// RaftLogVolume holds a server's Raft log when servers.logStorage gave
	// it a disk of its own.
	RaftLogVolume = "raft-log"
	// raftLogMount is where that disk is, outside /var/lib/sandboxd: a
	// mount inside the state volume would need its parent made by the
	// container runtime, as root, where sandboxd's user writes.
	raftLogMount = "/var/lib/aerolvm-raft-log"
	// raftLogDir is SB_RAFT_WAL_DIR: a folder on the disk, not its mount
	// point, so recover-quorum --rejoin can move the log aside.
	raftLogDir = raftLogMount + "/raft-wal"
	// JoinVolume held the pod's join token Secret, before §15.2's join:
	// a pod made by an older operator still has it.
	JoinVolume = "join"
	// JoinIdentityVolume holds the pod's own ServiceAccount token for
	// JoinAudience, which its setup shows the operator for a join token.
	JoinIdentityVolume = "join-identity"
	joinIdentityMount  = "/var/run/aerolvm-identity"
	// joinIdentityLife is the shortest life Kubernetes allows a projected
	// token; the kubelet renews it long before.
	joinIdentityLife = 600
	// JoinCAEnv carries the operator's CA, base64, to setup alone: setup
	// keeps SB_JOIN_ settings out of sandboxd.env.
	JoinCAEnv = "SB_JOIN_OPERATOR_CA"
	// RemoteJoinURLEnv carries a remote cell's orchestrator.remote.joinURL
	// to setup, which quotes it: the spec's text never becomes shell.
	RemoteJoinURLEnv = "SB_JOIN_REMOTE_URL"
	// CreatePolicyVolume holds the operator's create policy, when the
	// AerolCluster names one.
	CreatePolicyVolume = "create-policy"
	// CreatePolicyKey is the ConfigMap key that holds the policy file.
	CreatePolicyKey = "policy.yaml"
	// FederationKeyKey is the Secret key that holds the federation's ID
	// key (spec.federation.idKeySecret).
	FederationKeyKey = "key"
	createPolicyDir  = "/etc/aerolvm/create-policy"
)

// Labels the operator puts on every pod and object it makes.
const (
	LabelName      = "app.kubernetes.io/name"
	LabelComponent = "app.kubernetes.io/component"
	LabelManagedBy = "app.kubernetes.io/managed-by"
	LabelCluster   = "aerolvm.io/cluster"
	// LabelClusterNamespace is the AerolCluster's namespace, beside
	// LabelCluster on every per-cluster object (clusterLabels). A name is
	// unique only in its namespace: two cells of one name from two
	// namespaces that share a worker namespace are told apart by this
	// (aerolvm k8s uninstall; #2792).
	LabelClusterNamespace = "aerolvm.io/cluster-namespace"
	LabelNode             = "aerolvm.io/node"
	LabelPool             = "aerolvm.io/pool"
	// LabelZone is the well-known zone label every cloud sets on a Node.
	LabelZone = "topology.kubernetes.io/zone"
)

// ParsePodTemplate reads one role's template from the ConfigMap.
func ParsePodTemplate(raw string) (corev1.PodTemplateSpec, error) {
	var t corev1.PodTemplateSpec
	if strings.TrimSpace(raw) == "" {
		return t, fmt.Errorf("empty pod template")
	}
	if err := yaml.UnmarshalStrict([]byte(raw), &t); err != nil {
		return t, fmt.Errorf("pod template: %w", err)
	}
	if containerIndex(t.Spec.Containers, AgentContainer) < 0 {
		return t, fmt.Errorf("pod template has no %q container", AgentContainer)
	}
	return t, nil
}

// ServerName is server i's name, which is also its AerolVM node ID.
func ServerName(cluster string, i int) string { return fmt.Sprintf("%s-server-%d", cluster, i) }

// WorkerName is a new worker's name: a replaced worker is a new AerolVM
// node, so the suffix is fresh each time.
func WorkerName(cluster, pool, suffix string) string {
	return fmt.Sprintf("%s-%s-%s", cluster, pool, suffix)
}

// GatewayName is a new gateway's name; a replaced gateway is a new node too.
func GatewayName(cluster, suffix string) string { return cluster + "-gateway-" + suffix }

// nameSuffix is the length of the random part of a gateway's or worker's
// name (randomToken).
const nameSuffix = 5

// ServersService is the headless Service that gives each server a stable
// DNS name, which Raft advertises (C4).
func ServersService(cluster string) string { return cluster + "-servers" }

// GatewaysService and WorkersService give each gateway and each worker a
// stable DNS name, as ServersService does for servers. The cluster keeps a
// node's addresses where it placed a sandbox, so an address that changed
// when the machine restarted would leave those records pointing nowhere;
// a name follows the pod to its new IP. WorkersService is in the worker
// namespace, beside the worker pods.
func GatewaysService(cluster string) string { return cluster + "-gateways" }

// WorkersService: see GatewaysService.
func WorkersService(cluster string) string { return cluster + "-workers" }

// APIService is the ClusterIP Service in front of the servers' API.
func APIService(cluster string) string { return cluster + "-api" }

// GatewayService is the gateways' load balancer (§7.1).
func GatewayService(cluster string) string { return cluster + "-gateway" }

// AdminSecret holds the cluster's admin token.
func AdminSecret(cluster string) string { return cluster + "-admin" }

// JoinSecret is one pod's join token Secret, deleted once it joined.
func JoinSecret(node string) string { return node + "-join" }

// ServerDNS is server node's stable DNS name.
func ServerDNS(node, cluster, namespace string) string {
	return nodeDNS(node, ServersService(cluster), namespace)
}

// nodeDNS is a pod's name under a headless Service: the pod's hostname
// and subdomain, in namespace.
func nodeDNS(node, service, namespace string) string {
	return fmt.Sprintf("%s.%s.%s.svc", node, service, namespace)
}

// roleService is the headless Service that names role's pods.
func roleService(role, cluster string) string {
	switch role {
	case v1.RoleServer:
		return ServersService(cluster)
	case v1.RoleGateway:
		return GatewaysService(cluster)
	}
	return WorkersService(cluster)
}

// sandboxdRole maps an AerolNode role to SB_NODE_ROLE: the gateway is
// today's ingress role (C11).
func sandboxdRole(role string) string {
	if role == v1.RoleGateway {
		return "ingress"
	}
	return role
}

// imageNames are the release images the operator tags with the version.
var imageNames = map[string]bool{"aerolvm": true, "aerolvm-runtime": true, "aerolvm-edge": true}

// defaultRegistry holds the release images when the cluster names none.
const defaultRegistry = "ghcr.io/aerol-ai"

// ReleaseImage is name's image at version in registry, pinned to digest
// when one is given (releaseimages.go): the tag stays for people to read,
// and the kubelet pulls the digest.
func ReleaseImage(registry, name, version, digest string) string {
	if registry == "" {
		registry = defaultRegistry
	}
	image := strings.TrimRight(registry, "/") + "/" + name + ":" + version
	if digest != "" {
		image += "@" + digest
	}
	return image
}

// imageName is the repository's last path part, without tag or digest.
func imageName(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndex(image, "/"); i >= 0 {
		image = image[i+1:]
	}
	if i := strings.Index(image, ":"); i >= 0 {
		image = image[:i]
	}
	return image
}

// StampInput is what makes one pod this node.
type StampInput struct {
	Cluster   *v1.AerolCluster
	Node      *v1.AerolNode
	Namespace string
	// Version is the release the pod runs; the cluster's spec.version
	// unless an upgrade is part way.
	Version string
	// Bootstrap runs `sandboxd init` instead of join: server 0 of a new
	// cluster.
	Bootstrap bool
	// Maintenance holds a server for backup, restore or recover-quorum
	// (C22): its volume, no sandboxd.
	Maintenance bool
	// Pool is the worker's pool.
	Pool *v1.WorkerPoolSpec
	// PVC is a server's volume claim.
	PVC string
	// LogPVC is a server's Raft log claim, as its data claim names it
	// (AnnotationLogClaim); "" for none.
	LogPVC string
	// Addresses are the cluster's own, kept from sandboxes (C24): a
	// worker's only.
	Addresses clusterAddresses
	// JoinURL is where setup asks the operator for its join token, and
	// JoinCA (PEM) the CA it trusts the answer by: a joining pod's only.
	JoinURL string
	JoinCA  []byte
	// SharedOperator is set by a shared operator (TrialsOnly): its pods run
	// as default or the node account only (the trial-cells fence), so a
	// server never takes <cluster>-server for its backup key
	// (serverAccountForBackup).
	SharedOperator bool
}

// Stamp makes node's pod from its role's template.
func Stamp(t corev1.PodTemplateSpec, in StampInput) (*corev1.Pod, error) {
	c, n := in.Cluster, in.Node
	// A stub (#2833) has no spec: a pod made from it would lack every
	// setting the cell asks for.
	if c != nil {
		if err := c.Undecodable(); err != nil {
			return nil, err
		}
	}
	if n != nil {
		if err := n.Undecodable(); err != nil {
			return nil, err
		}
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        n.Name,
			Namespace:   in.Namespace,
			Labels:      map[string]string{},
			Annotations: map[string]string{},
		},
		Spec: *t.Spec.DeepCopy(),
	}
	for k, v := range t.Labels {
		pod.Labels[k] = v
	}
	for k, v := range t.Annotations {
		pod.Annotations[k] = v
	}
	pod.Labels[LabelName] = "aerolvm"
	pod.Labels[LabelComponent] = n.Spec.Role
	pod.Labels[LabelManagedBy] = "aerolvm-operator"
	pod.Labels[LabelCluster] = c.Name
	// A node pod is made once (createPod, when it is missing): a pod made
	// by an older operator keeps its labels, and the next one gets this.
	pod.Labels[LabelClusterNamespace] = c.Namespace
	pod.Labels[LabelNode] = n.Name
	if n.Spec.Pool != "" {
		pod.Labels[LabelPool] = n.Spec.Pool
	}
	if n.Spec.Zone != "" {
		// Dashboards and the headroom alert group by zone (P9).
		pod.Labels[LabelZone] = n.Spec.Zone
	}

	for i := range pod.Spec.Containers {
		setReleaseImage(&pod.Spec.Containers[i], c, in.Version)
	}
	for i := range pod.Spec.InitContainers {
		setReleaseImage(&pod.Spec.InitContainers[i], c, in.Version)
	}
	if c.Spec.Images.PullPolicy != "" {
		for i := range pod.Spec.Containers {
			pod.Spec.Containers[i].ImagePullPolicy = c.Spec.Images.PullPolicy
		}
	}
	pod.Spec.ImagePullSecrets = append(pod.Spec.ImagePullSecrets, c.Spec.Images.PullSecrets...)

	pinZone(&pod.Spec, n.Spec.Zone)
	switch n.Spec.Role {
	case v1.RoleServer:
		mergeSelector(&pod.Spec, c.Spec.Servers.NodeSelector)
		pod.Spec.Tolerations = append(pod.Spec.Tolerations, c.Spec.Servers.Tolerations...)
		setResources(&pod.Spec, AgentContainer, c.Spec.Servers.Resources)
		if in.PVC == "" {
			return nil, fmt.Errorf("server %s has no volume claim", n.Name)
		}
		usePVC(&pod.Spec, in.PVC)
		if in.LogPVC != "" {
			useLogPVC(&pod.Spec, in.LogPVC)
		}
		// The cell's backup recipients, read at each backup (#2667).
		useBackupRecipients(&pod.Spec, c)
	case v1.RoleGateway:
		mergeSelector(&pod.Spec, c.Spec.Gateways.NodeSelector)
		pod.Spec.Tolerations = append(pod.Spec.Tolerations, c.Spec.Gateways.Tolerations...)
		setResources(&pod.Spec, AgentContainer, c.Spec.Gateways.Resources)
	case v1.RoleWorker:
		if in.Pool == nil {
			return nil, fmt.Errorf("worker %s has no pool", n.Name)
		}
		mergeSelector(&pod.Spec, in.Pool.NodeSelector)
		pod.Spec.Tolerations = append(pod.Spec.Tolerations, in.Pool.Tolerations...)
		if PodModeWorker(&pod.Spec) {
			// Its sandboxes are pods of their own on other machines: the
			// worker pod keeps its template's small size and reports the
			// pool's quota as its capacity. agentCPU does not apply: it
			// trades the sandboxes' share of a machine for sandboxd's,
			// and a pod-mode worker has no such share (its agent keeps
			// worker.agent.resources).
			setPodQuota(&pod.Spec, in.Pool)
		} else {
			// Before sizeWorker, which gives the runtime container what
			// the agent's new limit leaves.
			if err := setAgentCPU(&pod.Spec, in.Pool.AgentCPU); err != nil {
				return nil, fmt.Errorf("worker pool %s: %w", in.Pool.Name, err)
			}
			if err := sizeWorker(&pod.Spec, in.Pool.Machine); err != nil {
				return nil, err
			}
		}
		// Karpenter must never take a worker's machine by itself: the
		// operator decommissions first (§10.6).
		pod.Annotations["karpenter.sh/do-not-disrupt"] = "true"
	default:
		return nil, fmt.Errorf("unknown role %q", n.Spec.Role)
	}
	// A stable DNS name under the role's headless Service (C4), which the
	// node advertises (advertise).
	pod.Spec.Hostname = n.Name
	pod.Spec.Subdomain = roleService(n.Spec.Role, c.Name)

	setEnv(&pod.Spec, AgentContainer, nodeEnv(in))
	addOrchestrator(&pod.Spec, in)
	useServerAccount(pod, in)
	if externalCA(c) {
		useNodeCert(&pod.Spec, n.Name, in.Maintenance)
		addCAPins(&pod.Spec, c, in.Maintenance)
	}
	addCreatePolicy(&pod.Spec, in.Cluster)
	addFederation(&pod.Spec, in.Cluster)
	if n.Spec.Role == v1.RoleWorker && in.Pool != nil {
		if err := setPoolRuntimes(&pod.Spec, in.Pool.Runtimes); err != nil {
			return nil, fmt.Errorf("worker pool %s: %w", in.Pool.Name, err)
		}
		mirrorOfferEnv(&pod.Spec)
		setEgressRanges(&pod.Spec, in.Addresses)
		useEgressFloorFile(&pod.Spec, c.Name)
	}
	if in.Maintenance {
		holdServer(&pod.Spec)
		pod.Labels[v1.AnnotationMaintenance] = "true"
		return pod, nil
	}
	if err := addSetup(&pod.Spec, in); err != nil {
		return nil, err
	}
	return pod, nil
}

// nodeEnv is the agent's settings that make it this node.
func nodeEnv(in StampInput) []corev1.EnvVar {
	n := in.Node
	env := []corev1.EnvVar{
		// The node id is the pod's name, which is the AerolNode's name
		// (Stamp). It must stay so on every server pod, in every mode:
		// a router that reads the servers' EndpointSlices maps each
		// endpoint's targetRef, a pod name, to the node id it routes to,
		// with no lookup in between. Any other value (a UID, the DNS
		// name, a prefix) breaks that map.
		// TestServerPodNodeIDIsThePodName pins it.
		{Name: "SB_NODE_ID", Value: n.Name},
		{Name: "SB_NODE_NAME", Value: n.Name},
		{Name: "SB_NODE_ROLE", Value: sandboxdRole(n.Spec.Role)},
		{Name: "SB_NODE_ZONE", Value: n.Spec.Zone},
		{Name: "SB_CELL_ID", Value: strconv.Itoa(int(max(in.Cluster.Spec.Cell, 1)))},
		// The operator upgrades it: the rollout waits for the operator
		// in order (C13), and on a server a manual apply is refused (D6).
		{Name: "SB_UPGRADE_DRIVER", Value: "operator"},
	}
	if n.Spec.Role == v1.RoleWorker && in.Pool != nil && len(in.Pool.Runtimes) > 0 {
		env = append(env, corev1.EnvVar{Name: "SB_NODE_LABELS", Value: "aerolvm.io/pool=" + in.Pool.Name})
	}
	// cluster.env keeps the node's DNS name (advertise), which its API and
	// data-plane addresses use: the cluster stores both with each sandbox
	// the node owns, so they must still lead to it after its machine
	// restarts and its pod IP changes. Gossip needs an IP: the kubelet's,
	// at every start, so a new pod never waits on its own DNS record and a
	// restarted one advertises where it is now. The pod's own setting
	// beats cluster.env.
	env = append(env, podIPEnv(), corev1.EnvVar{Name: "SB_GOSSIP_ADVERTISE_ADDR", Value: fmt.Sprintf("$(POD_IP):%d", GossipPort)})
	if n.Spec.Role != v1.RoleServer {
		// A gateway's or worker's cluster-internal URL is read only from
		// gossip, which carries the new one after each start, so it is the
		// pod IP too: peers forward to it with no DNS lookup, the gossiped
		// metadata stays far from memberlist's 512-byte limit (past it,
		// peers get a cut-down copy, which can lack this URL), and the
		// node-wide egress guard, which reads members' addresses as IPs,
		// still covers this node. Servers keep their name here, as before.
		env = append(env, corev1.EnvVar{Name: "SB_CLUSTER_INTERNAL_ADVERTISE", Value: fmt.Sprintf("https://$(POD_IP):%d", InternalPort)})
	}
	return env
}

func podIPEnv() corev1.EnvVar {
	return corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
		FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"},
	}}
}

// advertise is the address the node gives the cluster: its stable DNS
// name (C4), in the namespace its pod runs in.
func advertise(in StampInput) string {
	return nodeDNS(in.Node.Name, roleService(in.Node.Spec.Role, in.Cluster.Name), in.Namespace)
}

// setupScript writes sandboxd.env from the pod's own SB_ settings, then
// runs init or join with --files-only (F14): sandboxd loads both files at
// start, as systemd loads them on a VM. A re-run on a server whose volume
// already holds its files changes nothing, so a server pod that comes back
// keeps its identity.
//
// A gateway's or worker's pod holds no SB_PAT_TOKEN: its join writes a
// token of its own into sandboxd.env (joinPAT, internal/nodejoin/pat.go).
// When the machine restarts, the kubelet runs setup again on the same
// emptyDir, and setup stops at the cluster files: the operator makes one
// join token per pod, so the join does not run again. The rewrite would
// lose that token, and sandboxd would refuse to start. So the rewrite
// keeps the file's SB_PAT_TOKEN line when the pod sets none. A pod that
// sets one (a server) wins, so a rotated token still lands. The script
// never prints the value.
//
// A remote gateway or worker (addDataRing) gets its data ring, wrapped or a
// lab's plain one, a Vault token and the Vault CA bundle, copied out of the operator's
// <cell>-node-data-ring volume, owner-only (umask 077), at every start:
// the kubelet gives a Secret's files group bits, which sandboxd refuses on
// a key file, and the sandboxd container never mounts the volume. Before
// the cluster-files exit, so the ring the operator holds lands.
const setupScript = `set -eu
umask 077
keep="$(grep '^SB_PAT_TOKEN=.' /etc/sandboxd/sandboxd.env 2>/dev/null | tail -n 1 || true)"
env | grep '^SB_' | grep -v '^SB_JOIN_' > /etc/sandboxd/sandboxd.env
if [ -n "$keep" ] && ! grep -q '^SB_PAT_TOKEN=.' /etc/sandboxd/sandboxd.env; then
  printf '%s\n' "$keep" >> /etc/sandboxd/sandboxd.env
fi
if [ -r /etc/aerolvm/data-ring/wrapped ]; then
  cat /etc/aerolvm/data-ring/wrapped > /etc/sandboxd/data-ring.wrapped
fi
if [ -r /etc/aerolvm/data-ring/key ]; then
  cat /etc/aerolvm/data-ring/key > /etc/sandboxd/data-ring.key
fi
if [ -r /etc/aerolvm/data-ring/vault-token ]; then
  cat /etc/aerolvm/data-ring/vault-token > /etc/sandboxd/vault.token
fi
if [ -r /etc/aerolvm/data-ring/vault-ca.crt ]; then
  cat /etc/aerolvm/data-ring/vault-ca.crt > /etc/sandboxd/vault-ca.crt
fi
if [ -s /etc/sandboxd/cluster.env ]; then
  echo "cluster files already here"; exit 0
fi
`

func addSetup(spec *corev1.PodSpec, in StampInput) error {
	agent := spec.Containers[containerIndex(spec.Containers, AgentContainer)]
	n := in.Node
	role := sandboxdRole(n.Spec.Role)
	ext := externalCA(in.Cluster)
	var cmd string
	switch {
	case in.Bootstrap && ext:
		cmd = fmt.Sprintf(`exec sandboxd init --files-only --external-ca --role %s --node-id %s --advertise "%s"`, role, n.Name, advertise(in))
	case in.Bootstrap:
		cmd = fmt.Sprintf(`exec sandboxd init --files-only --role %s --node-id %s --advertise "%s"`, role, n.Name, advertise(in))
	case ext:
		// The certificate in the TLS dir is the credential: no token, no
		// CA hash (the bank's CA beside it is the trust). A remote cell's
		// node joins the orchestrator's join listener as this cluster
		// reaches it (RemoteJoinURLEnv); its gossip key and peers are
		// already in its settings (addOrchestrator).
		url := joinServiceURL(in.Cluster)
		if remoteOrchestrator(in.Cluster) != nil {
			url = `"$` + RemoteJoinURLEnv + `" --remote`
		}
		cmd = fmt.Sprintf(`exec sandboxd join %s --by-certificate --role %s --node-id %s --advertise "%s" --files-only`, url, role, n.Name, advertise(in))
	default:
		if in.JoinURL == "" || len(in.JoinCA) == 0 {
			return fmt.Errorf("pod %s joins, but the operator has no join URL and CA to give it", n.Name)
		}
		// Setup shows the operator its own token, which Kubernetes made for
		// this pod on this machine, and gets a single-use join token back
		// (§15.2). The token's audience is the operator's alone.
		cmd = fmt.Sprintf(`exec sandboxd join --from-operator %s --operator-ca "$%s" --identity-token %s/token --role %s --node-id %s --advertise "%s" --files-only`,
			in.JoinURL, JoinCAEnv, joinIdentityMount, role, n.Name, advertise(in))
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: JoinIdentityVolume, VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{DefaultMode: ptr(readMode(spec, setupSecurity(agent.SecurityContext), 0o440)), Sources: []corev1.VolumeProjection{{
				ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: JoinAudience, ExpirationSeconds: ptr[int64](joinIdentityLife), Path: "token"},
			}}},
		}})
	}
	setup := corev1.Container{
		Name:            SetupContainer,
		Image:           agent.Image,
		ImagePullPolicy: agent.ImagePullPolicy,
		Command:         []string{"/bin/sh", "-c", setupScript + cmd},
		Env:             setupEnv(agent.Env),
		EnvFrom:         agent.EnvFrom,
		VolumeMounts:    setupMounts(agent.VolumeMounts),
		SecurityContext: setupSecurity(agent.SecurityContext),
	}
	if !in.Bootstrap && !ext {
		setup.VolumeMounts = append(append([]corev1.VolumeMount{}, setup.VolumeMounts...),
			corev1.VolumeMount{Name: JoinIdentityVolume, MountPath: joinIdentityMount, ReadOnly: true})
		setup.Env = append(setup.Env, corev1.EnvVar{Name: JoinCAEnv, Value: base64.StdEncoding.EncodeToString(in.JoinCA)})
	}
	if ro := remoteOrchestrator(in.Cluster); ro != nil && ext && !in.Bootstrap {
		setup.Env = append(setup.Env, corev1.EnvVar{Name: RemoteJoinURLEnv, Value: strings.TrimRight(ro.JoinURL, "/")})
	}
	// The data ring and a Vault token (addDataRing): setup copies them;
	// the agent reads only the copies.
	if hasVolume(spec.Volumes, DataRingVolume) {
		setup.VolumeMounts = append(append([]corev1.VolumeMount{}, setup.VolumeMounts...),
			corev1.VolumeMount{Name: DataRingVolume, MountPath: dataRingDir, ReadOnly: true})
	}
	// After the template's own: a worker's preflight checks its machine
	// before setup spends the single-use join token on it.
	spec.InitContainers = append(spec.InitContainers, setup)
	return nil
}

// envValue is name's value in env (the last, as Kubernetes reads it).
func envValue(env []corev1.EnvVar, name string) string {
	v := ""
	for _, e := range env {
		if e.Name == name {
			v = e.Value
		}
	}
	return v
}

func hasVolume(vs []corev1.Volume, name string) bool {
	for _, v := range vs {
		if v.Name == name {
			return true
		}
	}
	return false
}

// setupMounts are the agent's folders setup writes: the node's settings and
// cluster files (etc), its state (a server's Raft folder, which init checks)
// and scratch space where the agent has its own. In external-CA mode, also
// the certificate setup joins with (read only). Never the sandbox
// machinery a worker's agent mounts (containerd's folders, the two-way
// netns mount, which only a privileged container may have).
func setupMounts(agent []corev1.VolumeMount) []corev1.VolumeMount {
	var out []corev1.VolumeMount
	for _, m := range agent {
		switch m.Name {
		case EtcVolume, StateVolume, TLSVolume, OrchestratorVolume, CAPinsVolume, "tmp":
			// A remote gateway's orchestrator file too: the join then
			// keeps it and writes none of its own. And the pins file: a
			// join by certificate checks the join port with it.
			out = append(out, m)
		}
	}
	return out
}

// setupSecurity is the agent's user with no rights at all: setup only
// writes files and calls the join port. A worker's agent is privileged;
// its setup must not be (aerolvm k8s verify allows privilege only in
// runtime and agent).
func setupSecurity(agent *corev1.SecurityContext) *corev1.SecurityContext {
	sc := &corev1.SecurityContext{}
	if agent != nil {
		sc = agent.DeepCopy()
	}
	sc.Privileged = ptr(false)
	sc.AllowPrivilegeEscalation = ptr(false)
	sc.ReadOnlyRootFilesystem = ptr(true)
	sc.Capabilities = &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}
	return sc
}

// readMode is the mode for a Secret or projected token volume read only
// by containers that run with sc: rootMode, plus the read bit for others
// when that reader is not root and the pod has no fsGroup. The kubelet
// then makes the files root's, in root's group: it gives a Secret's files
// to fsGroup alone, and a projected token to a user only when every
// container in the pod runs as that user. A split worker has neither: its
// containers run as root, 65531 and 65532, and a pod fsGroup would also
// change the group of the folders split-folders closes. So its setup
// (65531) could not read its join token (EKS drill m1d-1), nor the agent
// an external-CA certificate. The volume is mounted in its readers alone,
// so the bit opens the files to no other container. A root reader (single
// mode) and a pod with fsGroup (servers, gateways) keep rootMode.
func readMode(spec *corev1.PodSpec, sc *corev1.SecurityContext, rootMode int32) int32 {
	var uid *int64
	if pod := spec.SecurityContext; pod != nil {
		if pod.FSGroup != nil {
			return rootMode
		}
		uid = pod.RunAsUser
	}
	if sc != nil && sc.RunAsUser != nil {
		uid = sc.RunAsUser
	}
	if uid == nil || *uid == 0 {
		return rootMode
	}
	return rootMode | 0o004
}

// setupEnv is the agent's settings with POD_IP first, which the setup
// command and $(POD_IP) references need, once.
func setupEnv(agent []corev1.EnvVar) []corev1.EnvVar {
	env := []corev1.EnvVar{podIPEnv()}
	for _, e := range agent {
		// Setup writes every SB_ setting to a file on the node's disk; the
		// secrets it never needs stay in the agent's own environment.
		if e.Name != "POD_IP" && !agentOnlyEnv[e.Name] {
			env = append(env, e)
		}
	}
	return env
}

// agentOnlyEnv are secrets setup never reads: the federation key, and the
// audit collector's bearer token (the chart's audit.export.webhook).
var agentOnlyEnv = map[string]bool{"SB_CELL_ID_KEY": true, "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN": true}

// holdServer swaps sandboxd for a process that holds the pod (C22), so a
// person can `kubectl exec` into it and run backup, restore or
// recover-quorum on the server's own volume.
func holdServer(spec *corev1.PodSpec) {
	i := containerIndex(spec.Containers, AgentContainer)
	c := &spec.Containers[i]
	c.Command = []string{"/bin/sh", "-c", "trap 'exit 0' TERM; while :; do sleep 3600 & wait $!; done"}
	c.Args = nil
	c.ReadinessProbe = nil
	c.LivenessProbe = nil
	c.StartupProbe = nil
}

// PodModeWorker reports a worker template in pod mode (install.mode: pod,
// plans/security-gaps-m1-m4.md M4): its sandboxd runs every sandbox as a
// Kubernetes pod of its own (SB_CONTAINER_ENGINE=kubepod), and it has no
// runtime container.
func PodModeWorker(spec *corev1.PodSpec) bool {
	i := containerIndex(spec.Containers, AgentContainer)
	return i >= 0 && envValue(spec.Containers[i].Env, "SB_CONTAINER_ENGINE") == "kubepod"
}

// setPodQuota gives a pod-mode worker its pool's quota
// (SB_KUBEPOD_QUOTA_CPU, SB_KUBEPOD_QUOTA_MEMORY_MB): what its sandbox pods
// may ask for in all, which it reports as its capacity. With no quota set,
// one machine's worth, the pool's machine size.
func setPodQuota(spec *corev1.PodSpec, pool *v1.WorkerPoolSpec) {
	cpu, gib := pool.Machine.CPU, pool.Machine.MemoryGiB
	if q := pool.Quota; q != nil {
		cpu, gib = q.CPU, q.MemoryGiB
	}
	setEnv(spec, AgentContainer, []corev1.EnvVar{
		{Name: "SB_KUBEPOD_QUOTA_CPU", Value: strconv.Itoa(int(cpu))},
		{Name: "SB_KUBEPOD_QUOTA_MEMORY_MB", Value: strconv.Itoa(int(gib) * 1024)},
	})
}

// sizeWorker gives the worker pod nearly the whole machine (§8.1): request
// equals limit (Guaranteed), the runtime container taking all that the
// other containers do not. The runtime container holds every sandbox, so
// a machine that leaves it under minRuntimeMemoryMiB, or no CPU, is
// refused, with the machine figures that caused it.
func sizeWorker(spec *corev1.PodSpec, m v1.MachineSpec) error {
	cpu, mem := workerPodSize(m)
	i := containerIndex(spec.Containers, RuntimeContainer)
	if i < 0 {
		return fmt.Errorf("worker template has no %q container", RuntimeContainer)
	}
	for j := range spec.Containers {
		if j == i {
			continue
		}
		lim := spec.Containers[j].Resources.Limits
		cpu.Sub(lim[corev1.ResourceCPU])
		mem.Sub(lim[corev1.ResourceMemory])
	}
	if cpu.Sign() <= 0 || mem.Value() < minRuntimeMemoryMiB<<20 {
		from := fmt.Sprintf("memoryGiB %d", m.MemoryGiB)
		if m.AllocatableMemoryMiB > 0 {
			from = fmt.Sprintf("allocatableMemoryMiB %d", m.AllocatableMemoryMiB)
		}
		return fmt.Errorf("machine (cpu %d, %s) is too small for a worker pod: its runtime container, which holds the sandboxes, would get %s CPU and %d MiB, and needs more than 0 CPU and at least %d MiB; use a bigger machine or a larger machine.allocatableMemoryMiB",
			m.CPU, from, cpu.String(), mem.Value()>>20, minRuntimeMemoryMiB)
	}
	rl := corev1.ResourceList{corev1.ResourceCPU: cpu, corev1.ResourceMemory: mem}
	spec.Containers[i].Resources = corev1.ResourceRequirements{Requests: rl, Limits: rl.DeepCopy()}
	return nil
}

// setAgentCPU gives the agent container a pool's agentCPU as both its CPU
// request and limit (request equals limit keeps the pod Guaranteed, §8.1),
// leaving its memory as the template has it. Nil keeps the template's
// (worker.agent.resources). A value under minAgentCPU is refused: it would
// starve sandboxd (0 or less would leave it no CPU, or no limit at all).
func setAgentCPU(spec *corev1.PodSpec, cpu *resource.Quantity) error {
	if cpu == nil {
		return nil
	}
	if cpu.Cmp(minAgentCPU) < 0 {
		return fmt.Errorf("agentCPU %s is under %s, too little for sandboxd", cpu.String(), minAgentCPU.String())
	}
	i := containerIndex(spec.Containers, AgentContainer)
	if i < 0 {
		return fmt.Errorf("worker template has no %q container", AgentContainer)
	}
	a := &spec.Containers[i].Resources
	if a.Requests == nil {
		a.Requests = corev1.ResourceList{}
	}
	if a.Limits == nil {
		a.Limits = corev1.ResourceList{}
	}
	a.Requests[corev1.ResourceCPU] = cpu.DeepCopy()
	a.Limits[corev1.ResourceCPU] = cpu.DeepCopy()
	return nil
}

// minAgentCPU is the least CPU a pool's agentCPU may give sandboxd. The
// chart refuses less at install too (templates/cluster.yaml).
var minAgentCPU = resource.MustParse("100m")

// minRuntimeMemoryMiB is the least memory the runtime container may get:
// room for containerd, a gVisor sandbox's own overhead and a few small
// sandboxes. Less than that makes a worker that takes a machine and
// refuses nearly every create (a 2 CPU, 4 GiB machine would leave it about
// 340 MiB after the agent's 1 GiB and the egress container).
const minRuntimeMemoryMiB = 1024

// workerPodSize is what the worker pod asks for on machine m: the
// machine's allocatable CPU and memory less what the per-machine add-ons
// (DaemonSets) take, 0.5 CPU and 1 GiB, rounded down. CPU allocatable is
// about 97% of the machine (the kubelet's CPU reserve). Memory allocatable
// is m.AllocatableMemoryMiB when the pool sets it, else allocatableMiB's
// estimate. On 32 CPU and 128 GiB with nothing set that is 30.5 CPU and
// 114391 MiB (about 111.7 GiB).
func workerPodSize(m v1.MachineSpec) (resource.Quantity, resource.Quantity) {
	milli := int64(math.Floor(float64(m.CPU)*970-500)/100) * 100
	alloc := int64(m.AllocatableMemoryMiB)
	if alloc <= 0 {
		alloc = allocatableMiB(m.CPU, m.MemoryGiB)
	}
	mib := alloc - addOnMemoryMiB
	return *resource.NewMilliQuantity(max(milli, 0), resource.DecimalSI),
		*resource.NewQuantity(max(mib, 0)*1024*1024, resource.BinarySI)
}

// addOnMemoryMiB is the memory left on each machine for its DaemonSets.
const addOnMemoryMiB = 1024

// allocatableMiB is the memory a new machine of cpu vCPUs and gib GiB
// offers to pods on EKS, worked out the way the EKS AL2023 AMI (nodeadm)
// and Karpenter reserve it, so a worker pod sized from it is scheduled:
//
//   - 64 MiB that a Graviton (arm64) machine keeps for itself, which
//     Karpenter takes off before anything else (memory, in its
//     instancetype types.go). The size alone does not say the CPU, so it
//     comes off every machine;
//   - the operating system: Karpenter plans a type it has not launched yet
//     with 7.5% of the rest taken off (VM_MEMORY_OVERHEAD_PERCENT). The
//     real loss is smaller (a 16 GiB m7i or m8i reports 15705 MiB), so
//     this is the figure that decides whether Karpenter launches a
//     machine for the pod;
//   - the kubelet's reserve, 11 MiB per pod the node may hold plus 255
//     MiB, and 100 MiB for its hard eviction threshold (both nodeadm's and
//     Karpenter's defaults);
//   - the pods a node may hold: the most an EKS node of that many vCPUs
//     can have among the m, c and r families (eksMaxPods), since the
//     machine size alone does not say which family it is.
//
// Before, this was 92% of the machine, and live run m2e-1206a found it too
// much: an m8i.xlarge (16 GiB, 118 pods) offered 14052 MiB, and the worker
// asked for 14049 MiB before its DaemonSets. Here a 4 CPU, 16 GiB machine
// gives 13443 MiB, Karpenter's own figure for an m9g.xlarge (13502 for an
// m8i.xlarge). Other platforms reserve less (an EKS Auto Mode m6i.xlarge
// has offered 15524 MiB): set AllocatableMemoryMiB there to use it.
func allocatableMiB(cpu, gib int32) int64 {
	total := int64(gib)*1024 - gravitonReserveMiB
	osOverhead := (total*75 + 999) / 1000 // 7.5%, rounded up as Karpenter does
	pods := eksMaxPods(cpu)
	return total - osOverhead - (11*pods + 255) - 100
}

// gravitonReserveMiB is the memory Karpenter takes off an arm64 machine
// before its 7.5% ("Gravitons have an extra 64 MiB of cma reserved
// memory").
const gravitonReserveMiB = 64

// eksMaxPods is the most pods an EKS AL2023 node of cpu vCPUs may hold
// among the m, c and r families of generations 5 to 9 (Intel, AMD and
// Graviton, the n, d and z kinds included): nodeadm's max pods, the
// network interfaces times (IPv4 addresses per interface less one) plus
// two, from its instance-info.jsonl (awslabs/amazon-eks-ami, read on
// 2026-12-06). The kubelet reserves memory per pod, so more pods is more
// reserve; the largest keeps every type of that size safe.
func eksMaxPods(cpu int32) int64 {
	for _, b := range []struct {
		cpu  int32
		pods int64
	}{{2, 78}, {4, 118}, {8, 158}, {16, 394}, {32, 492}, {64, 1010}} {
		if cpu <= b.cpu {
			return b.pods
		}
	}
	return 1514
}

func setReleaseImage(ctr *corev1.Container, c *v1.AerolCluster, version string) {
	if version == "" {
		return
	}
	if name := imageName(ctr.Image); imageNames[name] {
		ctr.Image = clusterImage(c, name, version)
	}
}

// pinZone adds "in zone" to every required node-affinity term (or makes
// the one term), so the pod lands in its zone whatever else it asks for.
func pinZone(spec *corev1.PodSpec, zone string) {
	if zone == "" {
		return
	}
	req := corev1.NodeSelectorRequirement{Key: LabelZone, Operator: corev1.NodeSelectorOpIn, Values: []string{zone}}
	if spec.Affinity == nil {
		spec.Affinity = &corev1.Affinity{}
	}
	if spec.Affinity.NodeAffinity == nil {
		spec.Affinity.NodeAffinity = &corev1.NodeAffinity{}
	}
	na := spec.Affinity.NodeAffinity
	if na.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		na.RequiredDuringSchedulingIgnoredDuringExecution = &corev1.NodeSelector{}
	}
	terms := na.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) == 0 {
		terms = []corev1.NodeSelectorTerm{{}}
	}
	for i := range terms {
		terms[i].MatchExpressions = append(terms[i].MatchExpressions, req)
	}
	na.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms = terms
}

func mergeSelector(spec *corev1.PodSpec, sel map[string]string) {
	if len(sel) == 0 {
		return
	}
	if spec.NodeSelector == nil {
		spec.NodeSelector = map[string]string{}
	}
	for k, v := range sel {
		spec.NodeSelector[k] = v
	}
}

func setResources(spec *corev1.PodSpec, name string, r corev1.ResourceRequirements) {
	if len(r.Requests) == 0 && len(r.Limits) == 0 {
		return
	}
	if i := containerIndex(spec.Containers, name); i >= 0 {
		spec.Containers[i].Resources = r
	}
}

// addCreatePolicy gives the agent the AerolCluster's create policy
// (SB_CREATE_POLICY_FILE). Every role gets it: the node a create reaches
// checks it before placing, and the worker that runs it checks again. The
// volume is optional on purpose: sandboxd refuses every create while a
// named policy file is missing (fail closed) and loads it once the
// ConfigMap appears, so a pod never waits on it and never runs without it.
func addCreatePolicy(spec *corev1.PodSpec, c *v1.AerolCluster) {
	if c.Spec.Security.CreatePolicy == nil || c.Spec.Security.CreatePolicy.Name == "" {
		return
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: CreatePolicyVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: *c.Spec.Security.CreatePolicy,
			Items:                []corev1.KeyToPath{{Key: CreatePolicyKey, Path: CreatePolicyKey}},
			Optional:             ptr(true),
		},
	}})
	i := containerIndex(spec.Containers, AgentContainer)
	spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
		corev1.VolumeMount{Name: CreatePolicyVolume, MountPath: createPolicyDir, ReadOnly: true})
	setEnv(spec, AgentContainer, []corev1.EnvVar{{Name: "SB_CREATE_POLICY_FILE", Value: createPolicyDir + "/" + CreatePolicyKey}})
}

// addFederation gives the agent the federation's ID key and the other
// cells' addresses (C16). Every role gets them: any node may mint an ID,
// and the node a request reaches answers for another cell's sandbox.
func addFederation(spec *corev1.PodSpec, c *v1.AerolCluster) {
	f := c.Spec.Federation
	if f == nil || f.IDKeySecret.Name == "" {
		return
	}
	env := []corev1.EnvVar{{Name: "SB_CELL_ID_KEY", ValueFrom: &corev1.EnvVarSource{
		SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: f.IDKeySecret, Key: FederationKeyKey},
	}}}
	if len(f.Cells) > 0 {
		cells := make([]string, 0, len(f.Cells))
		for n, addr := range f.Cells {
			cells = append(cells, n+"="+addr)
		}
		slices.Sort(cells) // a stable pod spec
		env = append(env, corev1.EnvVar{Name: "SB_CELL_ENDPOINTS", Value: strings.Join(cells, ",")})
	}
	setEnv(spec, AgentContainer, env)
}

// setPoolRuntimes makes a worker's runtime list its pool's (SB_HOST_RUNTIMES),
// so placement never sends it a create that names a runtime the pool leaves
// out; a create that names none gets the worker's default, so a default the
// list leaves out becomes the list's first runtime that can be a default
// (runtimeoffer.PoolRuntimes). A gVisor-only pool then never runs a sandbox
// on runc, and a pool that lists firecracker first still starts: sandboxd
// refuses firecracker as a default. "runc" is the pool's word for sandboxd's
// "docker" runtime. The runtime switches (worker.firecracker, wasm, isolate)
// stay chart wide: a switched-on runtime is offered by every pool. The pool's
// values replace every copy of the two settings, worker.extraEnv's included:
// Kubernetes reads the last copy, and a pool's list must win.
func setPoolRuntimes(spec *corev1.PodSpec, runtimes []string) error {
	agent := &spec.Containers[containerIndex(spec.Containers, AgentContainer)]
	had := envValue(agent.Env, runtimeoffer.EnvDefaultRuntime)
	list, def, err := runtimeoffer.PoolRuntimes(runtimes, had)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return nil
	}
	env := []corev1.EnvVar{{Name: runtimeoffer.EnvHostRuntimes, Value: strings.Join(list, ",")}}
	// Set only when it changes: an unset default is docker already.
	if def != cmp.Or(had, models.RuntimeDocker) {
		env = append(env, corev1.EnvVar{Name: runtimeoffer.EnvDefaultRuntime, Value: def})
	}
	kept := agent.Env[:0:0]
	for _, e := range agent.Env {
		if !slices.ContainsFunc(env, func(set corev1.EnvVar) bool { return set.Name == e.Name }) {
			kept = append(kept, e)
		}
	}
	agent.Env = append(kept, env...)
	return nil
}

// offerEnv are the agent settings that decide which runtimes a worker
// offers (runtimeoffer.RuntimeEnv), which its preflight reads
// to end its report with them (plans/security-gaps-m1-m4.md §11).
var offerEnv = runtimeoffer.RuntimeEnv()

// mirrorOfferEnv gives the worker's preflight the agent's final offer
// settings, after setPoolRuntimes made them the pool's: the chart renders
// the chart-wide values, so without this a gVisor-only pool's preflight
// would report runc too. A template with no preflight (an older chart) is
// left as it is.
func mirrorOfferEnv(spec *corev1.PodSpec) {
	i := containerIndex(spec.InitContainers, PreflightContainer)
	if i < 0 {
		return
	}
	agent := spec.Containers[containerIndex(spec.Containers, AgentContainer)].Env
	pre := &spec.InitContainers[i]
	env := make([]corev1.EnvVar, 0, len(pre.Env))
	for _, e := range pre.Env {
		if !slices.Contains(offerEnv, e.Name) {
			env = append(env, e)
		}
	}
	for _, name := range offerEnv {
		if v := envValue(agent, name); v != "" {
			env = append(env, corev1.EnvVar{Name: name, Value: v})
		}
	}
	pre.Env = env
}

// setEnv sets each of env on container name, replacing a value the
// template set.
func setEnv(spec *corev1.PodSpec, name string, env []corev1.EnvVar) {
	i := containerIndex(spec.Containers, name)
	c := &spec.Containers[i]
	for _, e := range env {
		replaced := false
		for j := range c.Env {
			if c.Env[j].Name == e.Name {
				c.Env[j] = e
				replaced = true
				break
			}
		}
		if !replaced {
			c.Env = append(c.Env, e)
		}
	}
}

// The deny-floor file (review R4; egress.go): the API server's current
// addresses, which the cluster controller keeps in a ConfigMap in the worker
// namespace.
const (
	EgressFloorVolume = "egress-floor"
	egressFloorMount  = "/etc/aerolvm-egress-floor"
	// EgressFloorKey is the ConfigMap's key: one address per line.
	EgressFloorKey = "deny-floor"
	// envFloorFile is egresspolicy.FloorFileEnv.
	envFloorFile = "SB_EGRESS_DENY_FLOOR_FILE"
)

// EgressFloorConfigMap is cluster's deny-floor ConfigMap.
func EgressFloorConfigMap(cluster string) string { return cluster + "-egress-floor" }

// useEgressFloorFile mounts the deny-floor ConfigMap into the containers
// that guard sandbox traffic (readsEgressRanges: sandboxd, the egress
// gateway, and a split worker's runtime container when its root helper
// runs WASM hosts) and points them at the file. The whole volume, never a
// subPath: the kubelet updates only a volume mounted whole. Not optional: a
// worker pod waits for the ConfigMap rather than start without the floor.
func useEgressFloorFile(spec *corev1.PodSpec, cluster string) {
	if !usesEgressRanges(spec) {
		return
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: EgressFloorVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: EgressFloorConfigMap(cluster)}},
	}})
	for i := range spec.Containers {
		c := &spec.Containers[i]
		if !readsEgressRanges(c) {
			continue
		}
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: EgressFloorVolume, MountPath: egressFloorMount, ReadOnly: true})
		setEnv(spec, c.Name, []corev1.EnvVar{{Name: envFloorFile, Value: egressFloorMount + "/" + EgressFloorKey}})
	}
}

// useLogPVC mounts the server's Raft log claim into sandboxd's container,
// where maintenance runs its tools too (holdServer), and points sandboxd at
// it. The setup container does not need it: init and join write no log.
func useLogPVC(spec *corev1.PodSpec, claim string) {
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: RaftLogVolume, VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim},
	}})
	i := containerIndex(spec.Containers, AgentContainer)
	if i < 0 {
		return
	}
	c := &spec.Containers[i]
	c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: RaftLogVolume, MountPath: raftLogMount})
	setEnv(spec, AgentContainer, []corev1.EnvVar{{Name: "SB_RAFT_WAL_DIR", Value: raftLogDir}})
}

// usePVC puts the server's claim behind its etc and state volumes, so its
// cluster files and Raft log survive the pod.
func usePVC(spec *corev1.PodSpec, claim string) {
	src := corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim}}
	found := false
	for i := range spec.Volumes {
		switch spec.Volumes[i].Name {
		case StateVolume:
			spec.Volumes[i].VolumeSource = src
			found = true
		case EtcVolume:
			// One claim, two folders: etc lives at etc/ on it.
			spec.Volumes[i].VolumeSource = src
		}
	}
	if !found {
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: StateVolume, VolumeSource: src})
	}
	for _, list := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for i := range list {
			for j := range list[i].VolumeMounts {
				vm := &list[i].VolumeMounts[j]
				switch vm.Name {
				case EtcVolume:
					vm.SubPath = "etc"
				case StateVolume:
					vm.SubPath = "state"
				}
			}
		}
	}
}

func containerIndex(cs []corev1.Container, name string) int {
	for i := range cs {
		if cs[i].Name == name {
			return i
		}
	}
	return -1
}

func ptr[T any](v T) *T { return &v }
