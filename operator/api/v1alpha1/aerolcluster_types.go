package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// The rule on AerolClusterSpec keeps security.externalCA.rolePins.orchestrator
// non-empty at admission, unless the cell trades an enrollment token, which
// pins its orchestrator's sub-CA itself once the trade has it signed (#2167).
// The operator refuses the same cell (checkRolePins in internal/controller),
// and so does the chart at install; the rule refuses it at kubectl apply too,
// as MinItems did before the token. It reads no list item, only presence and
// one size(), so its cost does not grow with the lists. The chart needs
// Kubernetes 1.30 or newer, where CEL rules are GA.

// AerolClusterSpec is one AerolVM cell: its version, zones, servers,
// gateways and worker pools (plans/kubernetes-v2-architecture.md §10.1).
// +kubebuilder:validation:XValidation:rule="!has(self.security) || !has(self.security.externalCA) || !has(self.security.externalCA.rolePins) || (has(self.security.externalCA.rolePins.orchestrator) && size(self.security.externalCA.rolePins.orchestrator) > 0) || (has(self.orchestrator) && has(self.orchestrator.remote) && has(self.orchestrator.remote.enrollmentTokenSecret))",message="security.externalCA.rolePins.orchestrator is empty: list at least one CA, or set orchestrator.remote.enrollmentTokenSecret, whose trade pins the orchestrator's CA"
type AerolClusterSpec struct {
	// Version is the AerolVM release every node runs, such as v0.7.2. It is
	// the one place that sets the version on Kubernetes (eng review D6):
	// raising it starts an upgrade, lowering it rolls back.
	// +kubebuilder:validation:Pattern=`^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$`
	Version string `json:"version"`

	// Upgrade says what the operator does with its own rollout to
	// Version once that rollout fails. A rollout a person stopped
	// (aerolvm upgrade stop) always stays stopped, whatever this says.
	// +optional
	Upgrade UpgradeSpec `json:"upgrade,omitempty"`

	// Cell is this cluster's number, 1 to 255. It goes into every new
	// sandbox ID (C12), so it never changes after the cluster starts.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=255
	// +kubebuilder:default=1
	// +optional
	Cell int32 `json:"cell,omitempty"`

	// Zones the cluster spreads over, such as [eu-west-1a, eu-west-1b,
	// eu-west-1c]. Servers go one per zone; gateways and workers spread
	// across them.
	// +kubebuilder:validation:MinItems=1
	Zones []string `json:"zones"`

	// Images says where the images come from.
	// +optional
	Images ImageSpec `json:"images,omitempty"`

	// Servers are the Raft servers: three or five, one zone each. None
	// with orchestrator.remote.
	// +optional
	Servers ServerSpec `json:"servers,omitempty"`

	// Gateways serve the API, sandbox links, SSH and TLS ports (C11).
	// None with orchestrator.controlOnly.
	// +optional
	Gateways GatewaySpec `json:"gateways,omitempty"`

	// WorkerPools run the sandboxes, one worker pod per machine. At least
	// one, except with orchestrator.controlOnly, which has none.
	// +optional
	WorkerPools []WorkerPoolSpec `json:"workerPools,omitempty"`

	// Orchestrator says where the orchestrator runs, for BYOC: here only
	// (controlOnly), or elsewhere (remote). Unset: here, with gateways
	// and workers, as before.
	// +optional
	Orchestrator *OrchestratorSpec `json:"orchestrator,omitempty"`

	// Edge is the sandbox-link domain and its certificate (C25).
	// +optional
	Edge EdgeSpec `json:"edge,omitempty"`

	// Security holds node identity and secret settings.
	// +optional
	Security SecuritySpec `json:"security,omitempty"`

	// Federation makes this cell one of several (C16): each new sandbox
	// ID carries its cell, hidden by a key the cells share, and a request
	// for another cell's sandbox is answered with that cell's address,
	// which the SDKs follow. Set it before the first sandbox: IDs made
	// without the key are served only by the cell that made them.
	// +optional
	Federation *FederationSpec `json:"federation,omitempty"`

	// Backup takes an online backup of this cell's server 0, the server
	// servers.restoreFrom starts a new cell from, on a schedule. It stores
	// it in the region's backup bucket, under cells/<this namespace>/,
	// encrypted with the region's backup key (gap row R5). A CronJob in
	// this namespace runs `sandboxd backup-push` under the ServiceAccount
	// named here, whose S3 rights come from EKS Pod Identity only. Not for
	// a cell whose servers run elsewhere (orchestrator.remote): its
	// servers' own cell backs them up.
	// +optional
	Backup *BackupSpec `json:"backup,omitempty"`

	// PodTemplatesDigest is the chart's digest of its pod templates (the
	// <release>-pod-templates ConfigMap), so a template change bumps
	// metadata.generation. While it is set and differs from the
	// ConfigMap the operator reads, no roll makes a server again (#2803):
	// a half-applied upgrade, or a hand edit of the ConfigMap, then
	// reaches no running pod. It never starts a roll: the chart's image
	// is in it. Empty: no check.
	// +optional
	PodTemplatesDigest string `json:"podTemplatesDigest,omitempty"`

	// ChartSettingsRoll says, per role, what the operator does when a
	// running pod's chart settings differ from the chart's (#2803). Only
	// the settings on the role's list count.
	// +optional
	ChartSettingsRoll ChartSettingsRollSpec `json:"chartSettingsRoll,omitempty"`
}

// ChartSettingsRollSpec is, per role, report or roll (#2803).
type ChartSettingsRollSpec struct {
	// Servers: report (empty too) only says which servers differ, in the
	// ServerPodsCurrent condition. roll also makes each such server again,
	// one at a time, the leader last, in the servers' one roll
	// (CellLimitsInSync).
	// +kubebuilder:validation:Enum=report;roll
	// +optional
	Servers string `json:"servers,omitempty"`
	// Gateways: report (empty too) only says which gateways differ, in
	// the GatewayPodsCurrent condition. roll also replaces each such
	// gateway, one at a time: a new one first, then the old one goes, its
	// open connections cut after 45 s.
	// +kubebuilder:validation:Enum=report;roll
	// +optional
	Gateways string `json:"gateways,omitempty"`
	// Workers: report (empty too) only says which workers differ, in the
	// WorkerPodsCurrent condition. roll also retires each such worker by
	// a decommission (a drain window, then its sandboxes move), one per
	// zone at a time and only while no zone is short of room, as
	// maxMachineAge retires old machines.
	// +kubebuilder:validation:Enum=report;roll
	// +optional
	Workers string `json:"workers,omitempty"`
	// GatewayReplaceEvery is the least time between two gateway
	// replaces: 72h when unset, and never under 1h. A new gateway issues
	// again, on first use, the certificate of each custom domain it
	// serves, and the ACME CA limits how often one name gets one. A Go
	// duration: hours, minutes or seconds, such as 72h; no d.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^(0|([0-9]{1,6}(\.[0-9]{1,9})?h)?([0-9]{1,6}(\.[0-9]{1,9})?m)?([0-9]{1,6}(\.[0-9]{1,9})?s)?([0-9]{1,6}(\.[0-9]{1,9})?ms)?([0-9]{1,6}(\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\.[0-9]{1,9})?ns)?)$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="a Go duration that fits: hours, minutes, seconds, largest unit first, each once, up to 6 digits, such as 720h or 1h30m"
	GatewayReplaceEvery *metav1.Duration `json:"gatewayReplaceEvery,omitempty"`
	// GatewaySettle is how long a replacement serves before the gateway
	// it replaces goes: 60s when unset. A cloud load balancer's health
	// check takes 10 to 30 s to send to a new node. A Go duration.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^(0|([0-9]{1,6}(\.[0-9]{1,9})?h)?([0-9]{1,6}(\.[0-9]{1,9})?m)?([0-9]{1,6}(\.[0-9]{1,9})?s)?([0-9]{1,6}(\.[0-9]{1,9})?ms)?([0-9]{1,6}(\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\.[0-9]{1,9})?ns)?)$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="a Go duration that fits: hours, minutes, seconds, largest unit first, each once, up to 6 digits, such as 720h or 1h30m"
	GatewaySettle *metav1.Duration `json:"gatewaySettle,omitempty"`
}

// The values of ChartSettingsRollSpec's fields.
const (
	ChartSettingsReport = "report"
	ChartSettingsRoll   = "roll"
)

// UpgradeSpec is how the operator treats its own rollout that ended
// before its target (issue #2385).
type UpgradeSpec struct {
	// RetryFailed: true (the default) retries a failed rollout after a
	// wait, 1 minute at first and twice as long each time, up to 30
	// minutes. Each retry is a Normal event, and the RolloutHeld
	// condition names the next one. false leaves a failed rollout failed
	// until a person restarts it (the annotation aerolvm.io/restart-rollout)
	// or sets version back. Unset is true.
	// +kubebuilder:default=true
	// +optional
	RetryFailed *bool `json:"retryFailed,omitempty"`
}

// FederationSpec is this cell's place among the others.
type FederationSpec struct {
	// IDKeySecret names a Secret in this namespace whose key "key" holds
	// the federation's ID key (SB_CELL_ID_KEY): base64 of at least 32
	// random bytes (openssl rand -base64 32), the same in every cell, and
	// never changed. The operator copies it to the worker namespace.
	IDKeySecret corev1.LocalObjectReference `json:"idKeySecret"`
	// Cells is every other cell's public API address by its number, such
	// as {"2": "https://cell2.example.com"} (SB_CELL_ENDPOINTS).
	// +optional
	Cells map[string]string `json:"cells,omitempty"`
}

// ImageSpec names the image registry.
type ImageSpec struct {
	// Registry holds aerolvm, aerolvm-runtime and aerolvm-edge, tagged by
	// version. A bank's own registry mirrors them (`aerolvm release pull
	// --images`).
	// +kubebuilder:default="ghcr.io/aerol-ai"
	// +optional
	Registry string `json:"registry,omitempty"`
	// +optional
	PullPolicy corev1.PullPolicy `json:"pullPolicy,omitempty"`
	// +optional
	PullSecrets []corev1.LocalObjectReference `json:"pullSecrets,omitempty"`
}

// ServerSpec is the Raft server tier.
// +kubebuilder:validation:XValidation:rule="has(self.restoreFrom) == has(oldSelf.restoreFrom)",message="servers.restoreFrom is set only when the AerolCluster is made, and stays: a new restore uses a new AerolCluster"
type ServerSpec struct {
	// Count is 3 or 5. Three survive any one zone; five survive any one
	// zone or any two servers (§11). 0 only with orchestrator.remote; 1
	// only with orchestrator.controlOnly.trial, and it survives nothing:
	// a restart of the one server stops creates until it is back.
	// +kubebuilder:validation:Enum=0;1;3;5
	// +kubebuilder:default=3
	Count int32 `json:"count"`
	// Storage is each server's disk. It cannot move between zones, so each
	// server is pinned to its zone.
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// LogStorage, when set, is a second disk for each server that holds
	// only its Raft log (sandboxd's SB_RAFT_WAL_DIR). A commit waits for a
	// log write on the leader and then on a follower, so the log's disk
	// sets the commit time; on the cell bench, a log on a disk of its own
	// brought Raft apply p99 under 25 ms at 1,354 creates a second
	// (plans/kubernetes-v2-architecture.md §9.5). A server keeps the layout
	// it was made with: setting or clearing this changes only servers made
	// after it, because a new disk laid over a log would hide it.
	// +optional
	LogStorage *StorageSpec `json:"logStorage,omitempty"`
	// RestoreFrom starts this new cell from a backup of its server 0, as
	// `sandboxd backup` took it: server 0 runs `sandboxd restore
	// --bootstrap` in a restore pod instead of `sandboxd init`, and leads
	// alone with the backup's records; the other servers then join as new
	// ones. Only a new AerolCluster takes it, and it cannot change.
	// +optional
	RestoreFrom *RestoreSpec `json:"restoreFrom,omitempty"`
	// The CEL rule: see GatewaySpec.Resources.
	// +optional
	// +kubebuilder:validation:XValidation:rule="(!has(self.limits) || ['cpu', 'memory', 'ephemeral-storage'].all(k, !(k in self.limits) || isQuantity(string(self.limits[k])))) && (!has(self.requests) || ['cpu', 'memory', 'ephemeral-storage'].all(k, !(k in self.requests) || isQuantity(string(self.requests[k]))))",message="limits and requests of cpu, memory and ephemeral-storage are quantities, such as 500m or 2Gi"
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

// RestoreSpec is the backup a new cell starts from. The SHA-256 pins the
// file's bytes, so the volume it is in may change; nothing else may.
// +kubebuilder:validation:XValidation:rule="self.id == oldSelf.id && self.file == oldSelf.file && self.sha256 == oldSelf.sha256 && self.clusterID == oldSelf.clusterID && has(self.nodeCertSecret) == has(oldSelf.nodeCertSecret) && (!has(self.nodeCertSecret) || self.nodeCertSecret == oldSelf.nodeCertSecret)",message="servers.restoreFrom cannot change: a new restore uses a new AerolCluster"
type RestoreSpec struct {
	// ID names this restore: server 0's data claim and status.restore keep
	// it.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=40
	ID string `json:"id"`
	// Volume holds the backup file: a claim a job filled from the bucket,
	// a CSI volume, or any other volume source a pod takes. Only the
	// restore pod mounts it, read only. Its schema is left out of the CRD:
	// a volume source's is about 150 KB, which would take the CRD past what
	// a client-side `kubectl apply` stores (256 KB). The API server checks
	// it when the operator makes the restore pod, and the operator checks
	// that it names one source (refuseRestore). With no schema, the API
	// server stores any object here, so the Go type keeps it as raw JSON
	// and reads it as a volume source only for the restore (VolumeSource):
	// a value that is not one (defaultMode: "0644", a string) refuses
	// that restore, instead of failing the operator's read of every
	// AerolCluster in its scope (#2833).
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Volume runtime.RawExtension `json:"volume"`
	// File is the backup's path in Volume, relative, with no "..".
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	File string `json:"file"`
	// SHA256 is the file's SHA-256 in hex, as the fleet manager recorded
	// it. A file with other bytes is refused before anything is written.
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{64}$`
	SHA256 string `json:"sha256"`
	// ClusterID is this cell's cluster ID, sha256:<64 hex> (the hash of
	// its CA's public key). The backup must be of this cluster: another
	// customer's backup never lands in this cell.
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	ClusterID string `json:"clusterID"`
	// NodeCertSecret names a Secret in this namespace that holds server
	// 0's certificate and key as the backup's node-tls/ has them (ca.crt,
	// tls.crt, tls.key). Required with security.externalCA: the restored
	// cluster records only that key for server 0, so the operator writes
	// this Secret as server 0's certificate Secret after the restore. Not
	// allowed without an external CA, where the key is in the backup.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	NodeCertSecret string `json:"nodeCertSecret,omitempty"`
}

// StorageSpec is one persistent volume.
type StorageSpec struct {
	// A quantity's pattern takes a decimal exponent (1e1.5) that
	// resource.ParseQuantity refuses: stored, it would fail the operator's
	// read of every AerolCluster in its scope (#2833). The rule parses it.
	// +kubebuilder:default="20Gi"
	// +kubebuilder:validation:XValidation:rule="isQuantity(string(self))",message="a quantity, such as 20Gi"
	Size resource.Quantity `json:"size"`
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`
}

// GatewaySpec is the stateless gateway tier.
type GatewaySpec struct {
	// MinReplicas is how many gateways the cluster keeps, at least one per
	// zone. Lowering it retires the surplus. 0 only with
	// orchestrator.controlOnly.
	// +kubebuilder:validation:Minimum=0
	// +optional
	// +kubebuilder:validation:Maximum=2147483647
	MinReplicas int32 `json:"minReplicas,omitempty"`
	// MaxReplicas caps the gateways. The operator refuses a cap below
	// minReplicas or below one per zone. Zero: no cap.
	// +optional
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	MaxReplicas int32 `json:"maxReplicas,omitempty"`
	// Service is the gateways' own load balancer. Ignored with GatewayRef.
	// +optional
	Service GatewayServiceSpec `json:"service,omitempty"`
	// GatewayRef puts the gateways behind the bank's own Gateway API
	// Gateway instead of a load balancer (§7.1).
	// +optional
	GatewayRef *GatewayRef `json:"gatewayRef,omitempty"`
	// Resources' quantities have only the pattern, which takes a decimal
	// exponent (1e1.5) that resource.ParseQuantity refuses (#2833). The
	// rule parses the keys the operator's pods use, by name: a rule over
	// every key of maps with no size bound would cost more than the API
	// server allows.
	// +optional
	// +kubebuilder:validation:XValidation:rule="(!has(self.limits) || ['cpu', 'memory', 'ephemeral-storage'].all(k, !(k in self.limits) || isQuantity(string(self.limits[k])))) && (!has(self.requests) || ['cpu', 'memory', 'ephemeral-storage'].all(k, !(k in self.requests) || isQuantity(string(self.requests[k]))))",message="limits and requests of cpu, memory and ephemeral-storage are quantities, such as 500m or 2Gi"
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

// GatewayServiceSpec shapes the gateways' Service.
type GatewayServiceSpec struct {
	// +kubebuilder:default=LoadBalancer
	// +optional
	Type corev1.ServiceType `json:"type,omitempty"`
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// AllocateLoadBalancerNodePorts is copied to the Service's
	// spec.allocateLoadBalancerNodePorts when it is a LoadBalancer; any other
	// type ignores it. false gives the Service no NodePort for its ports, and
	// frees the ones it has, for a load balancer that sends traffic straight
	// to the pods (the AWS Load Balancer Controller's ip targets): no port is
	// left open on every machine. With a load balancer that sends to
	// NodePorts (instance targets, most clouds' default), false leaves it
	// nothing to send to, and every connection fails. Kubernetes still gives
	// the Service a health check NodePort while its externalTrafficPolicy is
	// Local. Unset keeps the Kubernetes default (true). The operator owns the
	// field: a hand edit of the Service is undone on its next pass.
	// +optional
	AllocateLoadBalancerNodePorts *bool `json:"allocateLoadBalancerNodePorts,omitempty"`
}

// GatewayRef names a Gateway API Gateway.
type GatewayRef struct {
	Name string `json:"name"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
	// ReadAddresses lets the operator read this Gateway's status.addresses
	// and report them as the edge's (edge.records: aerol), so Aerol points
	// the cell's name at them. Off: the report names no address,
	// and the records are added by hand (edge.records: manual). On needs
	// the right to get this one Gateway in its namespace, which the chart
	// grants only then.
	// +optional
	ReadAddresses bool `json:"readAddresses,omitempty"`
}

// WorkerPoolSpec is one kind of worker machine.
type WorkerPoolSpec struct {
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=40
	Name string `json:"name"`
	// Runtimes this pool's workers list, such as runc and gvisor: a create
	// that names a runtime the list leaves out never lands here, so
	// [gvisor] never runs a sandbox on runc. The chart's runtime switches
	// (worker.firecracker, wasm, isolate) apply to every pool, so a
	// switched-on runtime is offered here too. The list needs runc or
	// gvisor, for the default a create that names none gets. Empty: what
	// the chart's worker settings allow.
	// +optional
	Runtimes []string `json:"runtimes,omitempty"`
	// NodeSelector picks the pool's machines, such as
	// {aerolvm.io/pool: gvisor-general}.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// Machine is the size of one machine; the worker pod asks for nearly
	// all of it (§8.1).
	Machine MachineSpec `json:"machine"`
	// Quota is what one pod-mode worker of the pool may place (install
	// mode pod, plans/security-gaps-m1-m4.md M4): the CPU and memory its
	// sandbox pods may ask for in all, parked warm-pool pods included. A
	// pod-mode worker runs no sandbox on its own machine, so it reports
	// this as its capacity, and the cluster's scheduler finds the machines.
	// Empty: one machine's worth (Machine). Ignored outside pod mode.
	// +optional
	Quota *QuotaSpec `json:"quota,omitempty"`
	// AgentCPU is the CPU of each worker's agent container (sandboxd) in
	// this pool, as both its request and its limit, so the pod stays
	// Guaranteed. It takes the place of worker.agent.resources' CPU (500m
	// by default) for this pool only; the agent's memory is unchanged. The
	// runtime container, which holds the sandboxes, gets that much less of
	// the machine (sizeWorker). For Firecracker KVM pools, whose agent
	// can run short of CPU at 500m (docs: kubernetes/node-pools). At least
	// 100m. Ignored in pod mode, which has no sandbox share to give up.
	// Empty: the chart's value.
	// No isQuantity rule, unlike StorageSpec.Size: checked once per pool
	// (workerPools has no length limit) on a value with no length limit
	// (controller-gen takes no maxLength on a quantity), its cost is over
	// the API server's budget. The operator's tolerant read (#2833) holds
	// a bad one to its cell.
	// +optional
	AgentCPU *resource.Quantity `json:"agentCPU,omitempty"`
	// MinWorkers is the floor, spread across the zones.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=2147483647
	MinWorkers int32 `json:"minWorkers"`
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=2147483647
	MaxWorkers int32 `json:"maxWorkers"`
	// HeadroomPercent is how much of each zone's room is kept free; the
	// operator adds a worker when a zone has less (§10.4).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=90
	// +optional
	HeadroomPercent int32 `json:"headroomPercent,omitempty"`
	// ZoneLossReservePercent is extra room per zone, so more of a lost
	// zone's recreate sandboxes come back quickly (RQ15).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=90
	// +optional
	ZoneLossReservePercent int32 `json:"zoneLossReservePercent,omitempty"`
	// Images are pulled before a new worker says it is ready.
	// +optional
	Images []string `json:"images,omitempty"`
	// Provisioner says who brings machines and sets the decommission
	// deadline: karpenter, nap, eks-managed, aks-pool or none.
	// +kubebuilder:validation:Enum=karpenter;nap;eks-managed;aks-pool;none
	// +kubebuilder:default=none
	// +optional
	Provisioner string `json:"provisioner,omitempty"`
	// +optional
	Decommission DecommissionSpec `json:"decommission,omitempty"`
	// MaxMachineAge retires a worker whose machine is older, by
	// decommission: one per zone at a time, and only while no zone is
	// short of room. Worker NodePools set Karpenter's expireAfter to Never
	// (§10.6), so this is how their machines still get patched. Empty:
	// never. A Go duration, such as 720h: hours, minutes or seconds, no d.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^(0|([0-9]{1,6}(\.[0-9]{1,9})?h)?([0-9]{1,6}(\.[0-9]{1,9})?m)?([0-9]{1,6}(\.[0-9]{1,9})?s)?([0-9]{1,6}(\.[0-9]{1,9})?ms)?([0-9]{1,6}(\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\.[0-9]{1,9})?ns)?)$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="a Go duration that fits: hours, minutes, seconds, largest unit first, each once, up to 6 digits, such as 720h or 1h30m"
	MaxMachineAge *metav1.Duration `json:"maxMachineAge,omitempty"`
}

// MachineSpec is one machine's size.
type MachineSpec struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2147483647
	CPU int32 `json:"cpu"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2147483647
	MemoryGiB int32 `json:"memoryGiB"`
	// AllocatableMemoryMiB is the memory, in MiB, a new machine of this
	// pool offers to pods (a node's allocatable memory). The worker pod
	// asks for it less 1 GiB for the machine's add-ons (its DaemonSets).
	// Take it from a machine of the pool (kubectl get node, field
	// status.allocatable.memory, in Ki: divide by 1024), and no more than
	// Karpenter expects a new machine to offer (docs: kubernetes/node-pools).
	// Take off any memory the machine keeps for something else, such as a
	// Nitro memory pool, unless the node already leaves it out (as
	// hugepages: the node lists hugepages-2Mi or hugepages-1Gi capacity).
	// The chart needs it set for Firecracker on Nitro.
	// At most memoryGiB x 1024. Empty: worked out from cpu and memoryGiB to
	// fit any EKS m, c or r machine of that size (workerPodSize).
	// +optional
	// +kubebuilder:validation:Minimum=1025
	// +kubebuilder:validation:Maximum=2147483647
	AllocatableMemoryMiB int32 `json:"allocatableMemoryMiB,omitempty"`
}

// QuotaSpec is one pod-mode worker's quota. The maximums are sandboxd's
// (SB_KUBEPOD_QUOTA_CPU and SB_KUBEPOD_QUOTA_MEMORY_MB): a larger quota is
// refused here, not by a worker that never starts.
type QuotaSpec struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100000
	CPU int32 `json:"cpu"`
	// MemoryGiB is at most 1 PiB.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1048576
	MemoryGiB int32 `json:"memoryGiB"`
}

// DecommissionSpec times a worker's decommission (§10.5).
type DecommissionSpec struct {
	// DrainWindow is the time sandboxes get to end by themselves before
	// the moves start. Default 15m (5m on eks-managed pools, §10.6).
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^(0|([0-9]{1,6}(\.[0-9]{1,9})?h)?([0-9]{1,6}(\.[0-9]{1,9})?m)?([0-9]{1,6}(\.[0-9]{1,9})?s)?([0-9]{1,6}(\.[0-9]{1,9})?ms)?([0-9]{1,6}(\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\.[0-9]{1,9})?ns)?)$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="a Go duration that fits: hours, minutes, seconds, largest unit first, each once, up to 6 digits, such as 720h or 1h30m"
	DrainWindow *metav1.Duration `json:"drainWindow,omitempty"`
	// Deadline is when what could not move is stopped, counted from the
	// start. Default 45m. On eks-managed pools the deadline and the drain
	// window are at most 14m: a managed node group gives up evicting after
	// 15 minutes.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^(0|([0-9]{1,6}(\.[0-9]{1,9})?h)?([0-9]{1,6}(\.[0-9]{1,9})?m)?([0-9]{1,6}(\.[0-9]{1,9})?s)?([0-9]{1,6}(\.[0-9]{1,9})?ms)?([0-9]{1,6}(\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\.[0-9]{1,9})?ns)?)$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="a Go duration that fits: hours, minutes, seconds, largest unit first, each once, up to 6 digits, such as 720h or 1h30m"
	Deadline *metav1.Duration `json:"deadline,omitempty"`
}

// EdgeSpec is the sandbox-link domain (C25).
type EdgeSpec struct {
	// Domain is the wildcard's base: links are <id>-<port>.<domain>.
	// +optional
	Domain string `json:"domain,omitempty"`
	// IssuerRef is the cert-manager issuer of the wildcard certificate.
	// +optional
	IssuerRef *IssuerRef `json:"issuerRef,omitempty"`
	// TLSSecret holds the wildcard certificate in the AerolCluster's
	// namespace. The operator keeps a copy, its certificate and key only,
	// in the worker namespace, where worker pods mount it: a Secret volume
	// is namespaced, and a second Certificate would be a second issuance.
	// +optional
	TLSSecret string `json:"tlsSecret,omitempty"`
	// Records says who writes <domain> and *.<domain>, as the chart's
	// edge.records: manual (the default) or externalDNS, which the
	// operator only checks, or aerol, a name under an Aerol zone. With
	// aerol, in a remote cell (orchestrator.remote), the operator reports
	// its edge to the orchestrator, for Aerol's fleet manager to write the
	// records from.
	// +kubebuilder:validation:Enum=manual;externalDNS;aerol
	// +optional
	Records string `json:"records,omitempty"`
}

// EdgeRecordsAerol is EdgeSpec.Records for a name Aerol's fleet manager
// writes.
const EdgeRecordsAerol = "aerol"

// IssuerRef names a cert-manager issuer.
type IssuerRef struct {
	// +kubebuilder:validation:Enum=Issuer;ClusterIssuer
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// SecuritySpec holds identity and secret settings.
type SecuritySpec struct {
	// ExternalCA gets every pod's node certificate from the bank's issuer
	// through cert-manager instead of a join token (R2, C23), so no CA key
	// is in the cluster. Set it before the cluster starts: once server 0
	// has started it, turning it on or off is refused. A changed issuerRef
	// applies to new nodes only, and its issuer must sign with the same CA.
	// +optional
	ExternalCA *ExternalCASpec `json:"externalCA,omitempty"`
	// CreatePolicy names a ConfigMap in this namespace whose key
	// policy.yaml is the create policy (SB_CREATE_POLICY_FILE) on every
	// node; the operator copies it to the worker namespace. While it is
	// missing, every create is refused.
	// +optional
	CreatePolicy *corev1.LocalObjectReference `json:"createPolicy,omitempty"`
}

// ExternalCASpec names the bank's issuer. It must return its CA as the
// Secret's ca.crt: that CA is every node's trust.
type ExternalCASpec struct {
	IssuerRef IssuerRef `json:"issuerRef"`
	// RolePins says which CA under the root in ca.crt may sign which
	// role (SB_CLUSTER_CA_PINS_FILE), on every node. A remote cell needs
	// it: the root signs a CA for Aerol's orchestrator and one the
	// customer keeps for its gateways and workers, and without pins the
	// orchestrator's CA could sign a worker. Only a remote or a
	// control-only cell takes it: one issuer signs every node of a cell,
	// and no CA is on both lists. A change to the lists reaches every
	// running node, with no restart (the take-home swap).
	// +optional
	RolePins *RolePinsSpec `json:"rolePins,omitempty"`
}

// RolePinsSpec lists CAs by the hash of their public key:
// "sha256:<hex>", as `openssl x509 -pubkey -noout | openssl pkey -pubin
// -outform der | sha256sum` gives it.
type RolePinsSpec struct {
	// Orchestrator lists the CAs that may sign a server. Empty only on a
	// remote cell that trades an enrollment token
	// (orchestrator.remote.enrollmentTokenSecret): the operator adds the
	// sub-CA it had signed (status.enrollment.orchestratorPin). A rule on
	// the spec refuses it empty anywhere else.
	// +kubebuilder:validation:items:Pattern=`^sha256:[0-9a-f]{64}$`
	// +listType=set
	// +optional
	Orchestrator []string `json:"orchestrator,omitempty"`
	// DataPlane lists the CAs that may sign a gateway or a worker.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^sha256:[0-9a-f]{64}$`
	// +listType=set
	DataPlane []string `json:"dataPlane"`
}

// AerolClusterStatus is what the operator saw last.
type AerolClusterStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is Bootstrapping, Ready, Upgrading or Degraded.
	// +optional
	Phase string `json:"phase,omitempty"`
	// Version is the version every node runs, once they all agree.
	// +optional
	Version string `json:"version,omitempty"`
	// +optional
	Servers TierStatus `json:"servers,omitempty"`
	// +optional
	Gateways TierStatus `json:"gateways,omitempty"`
	// +optional
	Workers TierStatus `json:"workers,omitempty"`
	// Rollout is AerolVM's own upgrade record, when one exists.
	// +optional
	Rollout *RolloutStatus `json:"rollout,omitempty"`
	// RolloutRetry is the operator's retries of its own failed rollout
	// (spec.upgrade.retryFailed). It is kept here, not in memory, so an
	// operator restart does not start the waits again from the shortest.
	// It goes once that rollout is done, finalized, rolled back or
	// replaced, or a person restarts it.
	// +optional
	RolloutRetry *RolloutRetryStatus `json:"rolloutRetry,omitempty"`
	// ReleaseImages are the release images by digest, for each version
	// the cluster runs or rolls out to. The operator resolves a version's
	// tags once and every pod it makes or swaps to that version runs these
	// digests, so a tag moved mid-rollout changes nothing.
	// +optional
	ReleaseImages []ReleaseImages `json:"releaseImages,omitempty"`
	// RanBeforePinning are the versions the cluster ran when the operator
	// first pinned release images, as its status says: status.version,
	// each node's status.version, and a rollout's target. Empty for a
	// cluster that had not run yet. The operator writes the versions once
	// and never changes them. A version here whose release has no signed
	// image list (a release from before the list) may still run, from
	// this registry only, unchecked, by the digests saved here: so the
	// cluster can replace its pods and roll back to it. No other version
	// or registry can, so setting spec.version to an old release, or
	// spec.images.registry to another registry, does not get around the
	// check.
	// +optional
	RanBeforePinning *VersionsSeen `json:"ranBeforePinning,omitempty"`
	// PoolDecommission is each worker pool's decommission settings as the
	// operator last saw them in the spec. A pool removed from the spec still
	// has workers to decommission, and they keep its settings, the
	// eks-managed cap included. A removed pool's entry goes once no worker
	// of it is left.
	// +optional
	PoolDecommission []PoolDecommission `json:"poolDecommission,omitempty"`
	// DataRing is the data ring a remote cell's gateways and workers
	// hold, recorded before the first of them gets it. Once the cell has
	// started, the operator gives the nodes no other ring.
	// +optional
	DataRing *DataRingStatus `json:"dataRing,omitempty"`
	// InsecureSharedRing is whether a control-only cell's servers keep one
	// shared key ring (the lab annotation aerolvm.io/insecure-shared-ring).
	// It follows the annotation until the cell starts and is kept after:
	// a later change of the annotation is refused, since the servers,
	// restarted one at a time, would hold different key rings. A server
	// pod is made with the ring recorded here.
	// +optional
	InsecureSharedRing *bool `json:"insecureSharedRing,omitempty"`
	// ControlRing is the custody a control-only cell's servers keep their
	// ring in. It follows spec.orchestrator.controlOnly.keyStore until the
	// cell starts and is kept after: a later change of the spec is
	// refused, since the servers, restarted one at a time, would hold
	// rings of two kinds. A server pod is made with the custody recorded
	// here.
	// +optional
	ControlRing *ControlRingStatus `json:"controlRing,omitempty"`
	// CellLimitsRoll is the last server pod the operator ended because its
	// cell limits (orchestrator.controlOnly.trial), or its edge or fleet
	// settings, differed from the spec. A pod made again that still
	// differs is not ended again for the same want: the cell says Stuck
	// instead.
	// +optional
	CellLimitsRoll *CellLimitsRollStatus `json:"cellLimitsRoll,omitempty"`
	// JoinProxy is the join settings every live server runs behind
	// trusted proxies (orchestrator.controlOnly.join, #2785), read from the
	// servers' pods and confirmed by each running server (its gossiped
	// join listener). Set only while every live server serves, runs the
	// same ranges and mode, and says its listener takes the PROXY header;
	// empty otherwise, and on a cell with no trusted range. An older CRD
	// drops it: absent means not ready.
	// +optional
	JoinProxy *JoinProxyStatus `json:"joinProxy,omitempty"`
	// JoinProxyTarget is the join settings the operator gives the servers
	// now: orchestrator.controlOnly.join, or a step on the way to it. A
	// pod made again for any reason (the roll, an eviction, a drain, a
	// person) and the roll's want both come from it, so no server runs a
	// step early: required only once the link routers have sent the
	// header for a grace, and fewer ranges only once they have stopped.
	// CellLimitsInSync says Waiting, with why, while it is not the spec's.
	// +optional
	JoinProxyTarget *JoinProxySettings `json:"joinProxyTarget,omitempty"`
	// JoinProxyHeaderOffAt is when the operator took the join proxy label
	// off the link Service while servers still trusted the proxies: the
	// routers stop sending the PROXY header, and joinProxyTarget narrows
	// the servers' trust only a grace after it. Cleared once no server
	// trusts more than the spec asks.
	// +optional
	JoinProxyHeaderOffAt *metav1.Time `json:"joinProxyHeaderOffAt,omitempty"`
	// JoinProxyHeaderOnAt is when the operator put the join proxy label on
	// the link Service (or first found it on). Cleared when the label
	// comes off.
	// +optional
	JoinProxyHeaderOnAt *metav1.Time `json:"joinProxyHeaderOnAt,omitempty"`
	// JoinProxyHeaderRequiredAt is when the join proxy label's value became
	// required (or was first found so). joinProxyTarget says required only
	// a grace after it, or while a server runs required already: a router
	// may send the header to an optional cell only while its own switch is
	// on, but always to a required one, so the grace counts from the value,
	// not from when the label came on. Cleared when the value leaves
	// required.
	// +optional
	JoinProxyHeaderRequiredAt *metav1.Time `json:"joinProxyHeaderRequiredAt,omitempty"`
	// Enrollment is where a remote cell's enrollment token trade stands
	// (orchestrator.remote.enrollmentTokenSecret).
	// +optional
	Enrollment *EnrollmentStatus `json:"enrollment,omitempty"`
	// Restore is how the restore from servers.restoreFrom goes.
	// +optional
	Restore *RestoreStatus `json:"restore,omitempty"`
	// Backup is what the backup schedule (spec.backup) last did.
	// +optional
	Backup *BackupStatus `json:"backup,omitempty"`
	// TrustAnchor is the last move of the cell's root certificate to a copy
	// renewed on the same key (#2797): a record of a change of trust, on
	// whose word. Unset until one moves.
	// +optional
	TrustAnchor *TrustAnchorStatus `json:"trustAnchor,omitempty"`
	// AnchorNotAfter is when the copy of the customer's root that this
	// control-only cell's CA issuer holds (its ca.crt) runs out (#2797).
	// The operator writes it only when it changes. A fleet that runs many
	// cells with the chart's monitoring off reads it from the AerolCluster
	// list instead of scraping each operator.
	// +optional
	AnchorNotAfter *metav1.Time `json:"anchorNotAfter,omitempty"`
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// TrustAnchorStatus is one move of the root certificate the cell trusts to
// a renewed copy on the same key.
type TrustAnchorStatus struct {
	// NotAfter is when the copy now in use ends.
	NotAfter metav1.Time `json:"notAfter"`
	// PreviousNotAfter is when the copy it replaced ended.
	// +optional
	PreviousNotAfter *metav1.Time `json:"previousNotAfter,omitempty"`
	// SHA256 is the hex SHA-256 of the copy now in use (its DER).
	SHA256 string `json:"sha256"`
	// Key is the root's key hash (sha256:<hex> of its public key): the
	// cell's id, the same before and after.
	Key string `json:"key"`
	// MovedAt is when this operator moved it.
	MovedAt metav1.Time `json:"movedAt"`
	// Source says on whose word: renewal/<ID> (the customer's root on a
	// sub-CA renewal), person: Secret <name> rv <resourceVersion>, manager
	// <field manager> (the anchor.pem path), chain-secret or node-secret
	// <name> (the customer's own side).
	Source string `json:"source"`
}

// The phases of a restore (RestoreStatus.Phase). Each is written before
// the step that acts on it, so a pass that stops picks up where the last
// one did.
const (
	// RestorePhaseRestoring: the operator's checks passed; the restore pod
	// fills server 0's new disk.
	RestorePhaseRestoring = "Restoring"
	// RestorePhaseSecretWritten: the restore pod finished. Server 0's
	// certificate Secret is written (external CA), then its pod made.
	RestorePhaseSecretWritten = "SecretWritten"
	// RestorePhaseRestored: server 0 leads alone with the backup's
	// records. The old servers' records are listed (OldServers).
	RestorePhaseRestored = "Restored"
	// RestorePhaseGrowing: the old servers' records are deleted, then the
	// other servers made, with new disks and keys.
	RestorePhaseGrowing = "Growing"
	// RestorePhaseDone: the cell has all its servers.
	RestorePhaseDone = "Done"
	// RestorePhaseFailed: refused before anything was written. Fix the
	// input and make a new AerolCluster.
	RestorePhaseFailed = "Failed"
)

// RestoreStatus is the restore from servers.restoreFrom.
type RestoreStatus struct {
	// ID is restoreFrom.id.
	ID string `json:"id"`
	// Phase is where the restore is (RestorePhase*).
	Phase string `json:"phase"`
	// Reason is why it failed: a refusal code of `sandboxd restore
	// --bootstrap`, or one of the operator's own checks.
	// +optional
	Reason string `json:"reason,omitempty"`
	// Message says what to do.
	// +optional
	Message string `json:"message,omitempty"`
	// OldServers are the servers other than server 0 that the restored
	// records name: the backup's cell had them. Read once from the cell
	// when server 0 leads, and never again, so a server made after the
	// restore is never on it.
	// +listType=set
	// +optional
	OldServers []string `json:"oldServers,omitempty"`
	// Deleted are the old servers whose records the operator deleted. One
	// on it is never deleted again.
	// +listType=set
	// +optional
	Deleted []string `json:"deleted,omitempty"`
	// StartedAt is when the operator's checks passed.
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// FinishedAt is when it failed, or when the cell had all its servers.
	// +optional
	FinishedAt *metav1.Time `json:"finishedAt,omitempty"`
}

// CellLimitsRollStatus is one server pod ended for its cell limits.
type CellLimitsRollStatus struct {
	// Node is the server.
	Node string `json:"node"`
	// PodUID is the pod that was ended.
	PodUID string `json:"podUID"`
	// Want is what it was ended for: the limits as NAME=value pairs, then
	// a digest of the edge and fleet settings (settings=sha256:...), never
	// their values.
	Want string `json:"want"`
	// At is when.
	At metav1.Time `json:"at"`
}

// JoinProxySettings is a set of join settings the servers run.
type JoinProxySettings struct {
	// TrustedProxies are the ranges.
	// +optional
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// ProxyHeader is required or optional.
	// +optional
	ProxyHeader string `json:"proxyHeader,omitempty"`
}

// JoinProxyStatus is the join settings every live server runs.
type JoinProxyStatus struct {
	// TrustedProxies are the ranges, as the servers' pods list them.
	TrustedProxies []string `json:"trustedProxies"`
	// ProxyHeader is required or optional.
	ProxyHeader string `json:"proxyHeader"`
	// ObservedGeneration is the cell's generation when this was read.
	ObservedGeneration int64 `json:"observedGeneration"`
}

// PoolDecommission is one worker pool's decommission settings.
type PoolDecommission struct {
	Name string `json:"name"`
	// +optional
	Provisioner string `json:"provisioner,omitempty"`
	// +optional
	Decommission DecommissionSpec `json:"decommission,omitempty"`
}

// TierStatus counts one tier's nodes.
type TierStatus struct {
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	Ready int32 `json:"ready"`
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	Desired int32 `json:"desired"`
}

// ReleaseImages is one version's release images in one registry, by
// digest.
type ReleaseImages struct {
	Version  string `json:"version"`
	Registry string `json:"registry"`
	// Digests maps each release image (aerolvm, aerolvm-edge,
	// aerolvm-runtime) to the digest (sha256:...) its tag named when the
	// operator resolved it.
	Digests map[string]string `json:"digests"`
	// SignatureChecked says the operator checked each digest's release
	// signature before it recorded them.
	// +optional
	SignatureChecked bool `json:"signatureChecked,omitempty"`
	// NoImageList says the version's release publishes no signed image
	// list, so the digests were recorded unchecked. Only a version in
	// status.ranBeforePinning, in its registry, gets such a record, with
	// the digests saved there.
	// +optional
	NoImageList bool `json:"noImageList,omitempty"`
}

// VersionsSeen are versions the operator saw the cluster run, the registry
// it ran them from, and when.
type VersionsSeen struct {
	// +optional
	Versions []string `json:"versions,omitempty"`
	// Registry is spec.images.registry then, or the default registry.
	// +optional
	Registry string `json:"registry,omitempty"`
	// Digests are, for each version above whose release has no image
	// list, the digests its tags named the first time the operator read
	// them, while the cluster ran that version. Saved once and never
	// changed: a rollback, or a pass after a time of running by tag, uses
	// them and never reads the tags again. A version with none here does
	// not run unchecked once the cluster no longer runs it.
	// +optional
	Digests []VersionDigests `json:"digests,omitempty"`
	// RolloutID and RolloutTarget name the rollout open then, if any: one
	// ordered before the operator checked lists. Its target counts as a
	// version the cluster runs while status.rollout shows this same
	// rollout and target, still open, so the node whose turn came can
	// move to it. The first pass that shows anything else (done, failed,
	// stopped, a rollback, another rollout, none) clears both for good: a
	// restage of the same rollout does not count again.
	// +optional
	RolloutID string `json:"rolloutID,omitempty"`
	// +optional
	RolloutTarget string      `json:"rolloutTarget,omitempty"`
	Time          metav1.Time `json:"time"`
}

// VersionDigests are one version's release image digests, by image name.
type VersionDigests struct {
	Version string            `json:"version"`
	Digests map[string]string `json:"digests"`
}

// RolloutStatus mirrors the leader's rollout record.
type RolloutStatus struct {
	ID     string `json:"id,omitempty"`
	State  string `json:"state,omitempty"`
	Target string `json:"target,omitempty"`
	// Scope is the nodes the rollout moves: "servers" (the servers only),
	// "data-plane" (the gateways and workers only) or "all" (every node).
	// Without it, a second servers-only rollout to the data plane's target
	// reads the same as the data plane's own (issue #2356). It is empty
	// only in a status an operator from before the field wrote.
	// +optional
	Scope string `json:"scope,omitempty"`
}

// RolloutRetryStatus counts the operator's retries of one failed rollout.
type RolloutRetryStatus struct {
	// RolloutID is the rollout. A retry restages it and keeps its id, so
	// the count goes on across its failures.
	RolloutID string `json:"rolloutID"`
	// Target is the version the rollout goes to: its target, or the
	// version a rollback goes back to. A rollback of the same rollout
	// keeps the id, so the count starts again when this changes.
	Target string `json:"target"`
	// Attempts is how many retries the operator has sent for it.
	// +optional
	// +kubebuilder:validation:Minimum=-2147483648
	// +kubebuilder:validation:Maximum=2147483647
	Attempts int32 `json:"attempts,omitempty"`
	// NextTry is when the operator sends the next retry. It is empty from
	// a retry until the operator sees the rollout fail again: the wait
	// starts at the failure, not at the retry.
	// +optional
	NextTry *metav1.Time `json:"nextTry,omitempty"`
}

// RolloutScopeAll is RolloutStatus.Scope for a rollout of every node. The
// leader's record names that scope with no value (upgradewire.ScopeAll),
// and an empty status field already means an operator from before Scope.
const RolloutScopeAll = "all"

// AerolCluster is one AerolVM cell.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ac
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="Running",type=string,JSONPath=`.status.version`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Servers",type=integer,JSONPath=`.status.servers.ready`
// +kubebuilder:printcolumn:name="Workers",type=integer,JSONPath=`.status.workers.ready`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type AerolCluster struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AerolClusterSpec   `json:"spec,omitempty"`
	Status AerolClusterStatus `json:"status,omitempty"`
}

// AerolClusterList is a list of AerolClusters.
//
// +kubebuilder:object:root=true
type AerolClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AerolCluster `json:"items"`
}

// BackupSpec is a cell's backup schedule, and where its backups go. The
// bucket, region and key come from Aerol's hosting side: one bucket and
// one key per region, and one writer role per hosting cluster whose
// session tags keep each cell to its own prefix. The writer never
// deletes: the bucket's lifecycle rule ends a backup after its days.
//
// S3 takes a KMS key only from the bucket's own region, so a key in
// another region is refused here, at the edit, not at the first run
// (backup-push refuses it too). The size check keeps a value the Pattern
// refuses from erring here as well.
// +kubebuilder:validation:XValidation:rule="self.kmsKeyID.split(':').size() < 4 || self.kmsKeyID.split(':')[3] == self.region",message="kmsKeyID is a key in another region than region: S3 takes a KMS key only from the bucket's own region"
type BackupSpec struct {
	// Schedule is a cron schedule, in UTC: every 15 minutes for a paid
	// cell ("*/15 * * * *"), every hour for a trial ("0 * * * *").
	// +kubebuilder:validation:MinLength=9
	// +kubebuilder:validation:MaxLength=100
	Schedule string `json:"schedule"`
	// Bucket is the region's backup bucket.
	// +kubebuilder:validation:Pattern=`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`
	Bucket string `json:"bucket"`
	// Region is the bucket's AWS region, such as eu-west-1.
	// +kubebuilder:validation:Pattern=`^[a-z]{2}(-[a-z]+)+-[0-9]+$`
	// +kubebuilder:validation:MaxLength=32
	Region string `json:"region"`
	// KMSKeyID is the region's backup key, by its key ARN
	// (arn:aws:kms:<region>:<account>:key/<id>), in Region. Every upload
	// names it, and the bucket's policy refuses any other key. It compares
	// ARNs, so an alias or a bare key id is refused here.
	// +kubebuilder:validation:Pattern=`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$`
	// +kubebuilder:validation:MaxLength=256
	KMSKeyID string `json:"kmsKeyID"`
	// ServiceAccount runs the job, in this namespace. Its EKS Pod Identity
	// association gives it the writer role; the job takes no other AWS
	// credentials. Unset is aerolvm-backup.
	// +kubebuilder:default=aerolvm-backup
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=253
	// +optional
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// Suspend stops new runs; a running one finishes.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
	// Recipients are the keys every backup of this cell is encrypted for,
	// as its servers write it (#2667): any one of them opens a backup
	// alone. The plan is the customer's age post-quantum key and the
	// operator's AWS KMS key. The operator writes them to the
	// <cell>-backup-recipients ConfigMap its servers read at each backup,
	// and the backup job refuses a backup that is not encrypted for exactly
	// these. Unset keeps backups plain. With only a KMS key the cell says
	// so (condition BackupCustomerKey).
	// +kubebuilder:validation:MaxItems=4
	// +listType=map
	// +listMapKey=name
	// +optional
	Recipients []BackupRecipient `json:"recipients,omitempty"`
}

// BackupRecipient is one key a cell's backups are encrypted for.
type BackupRecipient struct {
	// Name says whose key it is: customer, operator.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9-]{0,31}$`
	Name string `json:"name"`
	// Key is an age public key (age1pq1... post-quantum, recommended; or
	// age1... X25519), or the operator's AWS KMS key by its ARN
	// (awskms:arn:aws:kms:<region>:<account>:key/<key id>). A public key
	// only: never a secret.
	// +kubebuilder:validation:Pattern=`^(age1[02-9ac-hj-np-z]{50,}|age1pq1[02-9ac-hj-np-z]{50,}|awskms:arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+)$`
	// +kubebuilder:validation:MaxLength=4096
	Key string `json:"key"`
}

// BackupStatus is what the backup schedule last did.
type BackupStatus struct {
	// CronJob is the schedule's CronJob, in this namespace.
	CronJob string `json:"cronJob"`
	// Since is when the schedule was made: the alert on a stale backup
	// counts from here until the first backup is stored.
	// +optional
	Since *metav1.Time `json:"since,omitempty"`
	// LastSuccess is the newest backup stored.
	// +optional
	LastSuccess *BackupRun `json:"lastSuccess,omitempty"`
	// LastFailure is the newest run that stored nothing.
	// +optional
	LastFailure *BackupRun `json:"lastFailure,omitempty"`
}

// BackupRun is one run of the backup job.
type BackupRun struct {
	// Job is the run's Job.
	Job string `json:"job"`
	// Finished is when it ended.
	Finished metav1.Time `json:"finished"`
	// Key is the stored backup's object key in the bucket.
	// +optional
	Key string `json:"key,omitempty"`
	// SHA256 is the stored archive's SHA-256: `sandboxd restore
	// --bootstrap --sha256` takes it, and the object's x-amz-meta-sha256
	// holds it too.
	// +optional
	SHA256 string `json:"sha256,omitempty"`
	// Bytes is the archive's size.
	// +optional
	Bytes int64 `json:"bytes,omitempty"`
	// Node is the server the backup is of.
	// +optional
	Node string `json:"node,omitempty"`
	// RaftIndex is the newest record the backup holds.
	// +optional
	RaftIndex int64 `json:"raftIndex,omitempty"`
	// Message is why a failed run stored nothing.
	// +optional
	Message string `json:"message,omitempty"`
	// NotSupported names the servers that answered 404 to the backup
	// route in a failed run: they run a release without online backup
	// (condition BackupNotSupported). The next run asks again.
	// +optional
	// +listType=atomic
	NotSupported []string `json:"notSupported,omitempty"`
}
