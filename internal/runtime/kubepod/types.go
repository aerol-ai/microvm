package kubepod

import "time"

// The few Kubernetes pod fields the driver writes or reads. The driver
// only creates and deletes pods; it never sends back a pod it read, so a
// field missing here is never lost on the server (there is no
// read-modify-write). Optional booleans are pointers because false must be
// sent: automountServiceAccountToken left out means true.

// Pod is a core/v1 Pod.
type Pod struct {
	APIVersion string     `json:"apiVersion,omitempty"`
	Kind       string     `json:"kind,omitempty"`
	Metadata   ObjectMeta `json:"metadata"`
	Spec       PodSpec    `json:"spec"`
	Status     *PodStatus `json:"status,omitempty"`
}

// ObjectMeta is the part of metav1.ObjectMeta the driver uses.
type ObjectMeta struct {
	Name              string            `json:"name,omitempty"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp,omitempty"`
	// CreationTimestamp is when the API server stored the pod: the start
	// of the kube_* create stages (create_stages.go). Never set on a pod
	// the driver sends.
	CreationTimestamp *time.Time `json:"creationTimestamp,omitempty"`
	// DeletionGracePeriodSeconds is the grace the delete gave: the API
	// server sets DeletionTimestamp to the time the delete was asked for
	// plus this.
	DeletionGracePeriodSeconds *int64 `json:"deletionGracePeriodSeconds,omitempty"`
}

// PodSpec is the part of core/v1 PodSpec the driver sets.
type PodSpec struct {
	// Hostname is the pod's hostname (podHostname). Set, the kubelet uses
	// it instead of the pod's name.
	Hostname                      string              `json:"hostname,omitempty"`
	RuntimeClassName              string              `json:"runtimeClassName,omitempty"`
	RestartPolicy                 string              `json:"restartPolicy,omitempty"`
	AutomountServiceAccountToken  *bool               `json:"automountServiceAccountToken,omitempty"`
	EnableServiceLinks            *bool               `json:"enableServiceLinks,omitempty"`
	TerminationGracePeriodSeconds *int64              `json:"terminationGracePeriodSeconds,omitempty"`
	SecurityContext               *PodSecurityContext `json:"securityContext,omitempty"`
	InitContainers                []Container         `json:"initContainers,omitempty"`
	Containers                    []Container         `json:"containers"`
	Volumes                       []Volume            `json:"volumes,omitempty"`
	NodeName                      string              `json:"nodeName,omitempty"`
	NodeSelector                  map[string]string   `json:"nodeSelector,omitempty"`
	Tolerations                   []Toleration        `json:"tolerations,omitempty"`
	DNSPolicy                     string              `json:"dnsPolicy,omitempty"`
	DNSConfig                     *PodDNSConfig       `json:"dnsConfig,omitempty"`
	Affinity                      *Affinity           `json:"affinity,omitempty"`
}

// Affinity holds the pod's node affinity; the driver uses only the
// required kind, to keep a sandbox pod in its worker's zone.
type Affinity struct {
	NodeAffinity *NodeAffinity `json:"nodeAffinity,omitempty"`
}

// NodeAffinity is core/v1 NodeAffinity, required terms only.
type NodeAffinity struct {
	Required *NodeSelector `json:"requiredDuringSchedulingIgnoredDuringExecution,omitempty"`
}

// NodeSelector is core/v1 NodeSelector: a node must match one term.
type NodeSelector struct {
	Terms []NodeSelectorTerm `json:"nodeSelectorTerms"`
}

// NodeSelectorTerm is core/v1 NodeSelectorTerm: every expression must hold.
type NodeSelectorTerm struct {
	MatchExpressions []NodeSelectorRequirement `json:"matchExpressions,omitempty"`
}

// NodeSelectorRequirement is one label check, such as zone In [eu-west-1a].
type NodeSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

// Toleration is core/v1 Toleration.
type Toleration struct {
	Key               string `json:"key,omitempty"`
	Operator          string `json:"operator,omitempty"`
	Value             string `json:"value,omitempty"`
	Effect            string `json:"effect,omitempty"`
	TolerationSeconds *int64 `json:"tolerationSeconds,omitempty"`
}

// PodDNSConfig is the pod's resolver settings (with DNSPolicy "None", the
// whole of its resolv.conf).
type PodDNSConfig struct {
	Nameservers []string `json:"nameservers,omitempty"`
}

// PodSecurityContext is the pod-wide security settings.
type PodSecurityContext struct {
	SeccompProfile *SeccompProfile `json:"seccompProfile,omitempty"`
}

// SeccompProfile names a seccomp profile.
type SeccompProfile struct {
	Type string `json:"type"`
}

// Container is the part of core/v1 Container the driver sets.
type Container struct {
	Name            string           `json:"name"`
	Image           string           `json:"image"`
	Command         []string         `json:"command,omitempty"`
	Args            []string         `json:"args,omitempty"`
	Env             []EnvVar         `json:"env,omitempty"`
	Resources       *Resources       `json:"resources,omitempty"`
	VolumeMounts    []VolumeMount    `json:"volumeMounts,omitempty"`
	SecurityContext *SecurityContext `json:"securityContext,omitempty"`
}

// EnvVar is a plain name and value. The driver never puts a secret in one.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Resources holds requests and limits as Kubernetes quantity strings.
type Resources struct {
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
}

// VolumeMount mounts a pod volume into a container.
type VolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

// SecurityContext is one container's security settings.
type SecurityContext struct {
	Privileged               *bool         `json:"privileged,omitempty"`
	AllowPrivilegeEscalation *bool         `json:"allowPrivilegeEscalation,omitempty"`
	Capabilities             *Capabilities `json:"capabilities,omitempty"`
	RunAsNonRoot             *bool         `json:"runAsNonRoot,omitempty"`
	RunAsUser                *int64        `json:"runAsUser,omitempty"`
	RunAsGroup               *int64        `json:"runAsGroup,omitempty"`
	ReadOnlyRootFilesystem   *bool         `json:"readOnlyRootFilesystem,omitempty"`
}

// Capabilities adds and drops Linux capabilities.
type Capabilities struct {
	Add  []string `json:"add,omitempty"`
	Drop []string `json:"drop,omitempty"`
}

// Volume is a pod volume. Sandbox pods use an emptyDir (toolboxd), a
// ConfigMap (the worker CA) and a projected service-account token: never a
// host path.
type Volume struct {
	Name      string           `json:"name"`
	EmptyDir  *EmptyDir        `json:"emptyDir,omitempty"`
	ConfigMap *ConfigMapVolume `json:"configMap,omitempty"`
	Projected *ProjectedVolume `json:"projected,omitempty"`
}

// ConfigMapVolume mounts chosen keys of a ConfigMap as files.
type ConfigMapVolume struct {
	Name        string      `json:"name"`
	Items       []KeyToPath `json:"items,omitempty"`
	DefaultMode *int32      `json:"defaultMode,omitempty"`
}

// KeyToPath is one ConfigMap key and the file it becomes.
type KeyToPath struct {
	Key  string `json:"key"`
	Path string `json:"path"`
}

// ProjectedVolume holds projected sources; the sandbox pod uses one, its
// service-account token.
type ProjectedVolume struct {
	Sources     []ProjectedSource `json:"sources"`
	DefaultMode *int32            `json:"defaultMode,omitempty"`
}

// ProjectedSource is one source of a projected volume.
type ProjectedSource struct {
	ServiceAccountToken *ServiceAccountTokenProjection `json:"serviceAccountToken,omitempty"`
}

// ServiceAccountTokenProjection is a short-lived token the kubelet mints
// for the pod (bound to it) and refreshes before it expires.
type ServiceAccountTokenProjection struct {
	Audience          string `json:"audience"`
	ExpirationSeconds *int64 `json:"expirationSeconds,omitempty"`
	Path              string `json:"path"`
}

func int32Ptr(n int32) *int32 { return &n }

// EmptyDir is a volume that lives and dies with the pod.
type EmptyDir struct {
	SizeLimit string `json:"sizeLimit,omitempty"`
}

// PodStatus is the part of core/v1 PodStatus the driver reads.
type PodStatus struct {
	Phase                 string            `json:"phase,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	Message               string            `json:"message,omitempty"`
	PodIP                 string            `json:"podIP,omitempty"`
	Conditions            []PodCondition    `json:"conditions,omitempty"`
	InitContainerStatuses []ContainerStatus `json:"initContainerStatuses,omitempty"`
	ContainerStatuses     []ContainerStatus `json:"containerStatuses,omitempty"`
}

// PodCondition is one of a pod's conditions, such as PodScheduled.
type PodCondition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	// LastTransitionTime is when Status last changed, in whole seconds
	// (Kubernetes writes no finer time here).
	LastTransitionTime *time.Time `json:"lastTransitionTime,omitempty"`
}

// ContainerStatus is one container's state as the kubelet reports it.
type ContainerStatus struct {
	Name  string         `json:"name"`
	State ContainerState `json:"state"`
}

// ContainerState holds at most one of its three states.
type ContainerState struct {
	Waiting    *StateWaiting    `json:"waiting,omitempty"`
	Running    *StateRunning    `json:"running,omitempty"`
	Terminated *StateTerminated `json:"terminated,omitempty"`
}

// StateWaiting is a container not running yet.
type StateWaiting struct {
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// StateRunning is a running container.
type StateRunning struct {
	StartedAt *time.Time `json:"startedAt,omitempty"`
}

// StateTerminated is a container that ended.
type StateTerminated struct {
	ExitCode   int32      `json:"exitCode"`
	Reason     string     `json:"reason,omitempty"`
	Message    string     `json:"message,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

// Pod phases (core/v1 PodPhase).
const (
	PhasePending   = "Pending"
	PhaseRunning   = "Running"
	PhaseSucceeded = "Succeeded"
	PhaseFailed    = "Failed"
)

func boolPtr(b bool) *bool    { return &b }
func int64Ptr(n int64) *int64 { return &n }
