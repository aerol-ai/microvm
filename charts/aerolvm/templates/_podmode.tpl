{{- /*
Pod mode (install.mode: pod; plans/security-gaps-m1-m4.md §6, M4): no
privileged pod anywhere. Each sandbox is a Kubernetes pod of its own, with a
RuntimeClass, in a namespace of its own (podMode.sandboxNamespace). The worker
is sandboxd alone, in a pod that passes Pod Security "restricted", whose only
Kubernetes rights are pods create, delete, get, list and watch in that
namespace (internal/runtime/kubepod). Every other install renders as before:
each template here is gated on install.mode.
*/ -}}

{{- /* install.mode: "default" (the worker pod holds containerd and every
sandbox) or "pod". */ -}}
{{- define "aerolvm.installMode" -}}
{{- $mode := toString ((.Values.install | default dict).mode | default "default") -}}
{{- if not (has $mode (list "default" "pod")) -}}
{{- fail (printf "install.mode is default or pod, got %q" $mode) -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{- /* The pod-mode worker's node ID (SB_NODE_ID): it labels the worker's
sandbox pods, and its certificate names it (node:<id>). The StatefulSet's one
pod, so it is known when the chart renders the certificate. */ -}}
{{- define "aerolvm.podWorkerID" -}}
{{- printf "%s-0" (include "aerolvm.name" .) -}}
{{- end -}}

{{- /* The egress gateway's Service (plans/security-gaps-m1-m4.md §6.3): each
sandbox pod's proxy and DNS server. sandboxd looks its name up (cluster DNS)
for the address it puts in each pod. */ -}}
{{- define "aerolvm.podEgressService" -}}
{{- printf "%s-egress" (include "aerolvm.name" .) -}}
{{- end -}}

{{- /* The egress operator file's ConfigMap (podMode.egressOperatorFile),
next to the worker pod. */ -}}
{{- define "aerolvm.podEgressOperatorConfigMap" -}}
{{- printf "%s-egress-operator" (include "aerolvm.name" .) -}}
{{- end -}}

{{- define "aerolvm.podWorkerServiceAccount" -}}
{{- printf "%s-worker" (include "aerolvm.name" .) -}}
{{- end -}}

{{- /* The worker certificate's Secret (tls.crt, tls.key) and the worker CA's
ConfigMap (ca.crt, in the sandbox namespace): the operator's own, or the
chart's. */ -}}
{{- define "aerolvm.podWorkerCertSecret" -}}
{{- (((.Values.podMode | default dict).workerCertificate | default dict).existingSecret) | default (printf "%s-worker-cert" (include "aerolvm.name" .)) -}}
{{- end -}}

{{- define "aerolvm.podWorkerCAConfigMap" -}}
{{- (((.Values.podMode | default dict).workerCertificate | default dict).existingCAConfigMap) | default (printf "%s-worker-ca" (include "aerolvm.name" .)) -}}
{{- end -}}

{{- /* The runtime a create that names none gets: worker.defaultRuntime, or
gvisor when it is offered, or the one runtime offered. */ -}}
{{- define "aerolvm.podDefaultRuntime" -}}
{{- $classes := (.Values.podMode | default dict).runtimeClasses | default dict -}}
{{- $def := toString (.Values.worker.defaultRuntime | default "") | trim -}}
{{- if and (not $def) (hasKey $classes "gvisor") -}}
{{- $def = "gvisor" -}}
{{- else if and (not $def) (eq (len $classes) 1) -}}
{{- $def = first (keys $classes) -}}
{{- end -}}
{{- $def -}}
{{- end -}}

{{- /* SB_KUBEPOD_RUNTIME_CLASSES: runtime=RuntimeClass, sorted. */ -}}
{{- define "aerolvm.podRuntimeClassesEnv" -}}
{{- $classes := (.Values.podMode | default dict).runtimeClasses | default dict -}}
{{- $pairs := list -}}
{{- range $rt := keys $classes | sortAlpha -}}
{{- $pairs = append $pairs (printf "%s=%s" $rt (index $classes $rt)) -}}
{{- end -}}
{{- join "," $pairs -}}
{{- end -}}

{{- /* The RuntimeClasses sandbox pods may name, sorted, for the admission
policy. */ -}}
{{- define "aerolvm.podAllowedClasses" -}}
{{- $classes := (.Values.podMode | default dict).runtimeClasses | default dict -}}
{{- $out := list -}}
{{- range $rt := keys $classes -}}
{{- $out = append $out (toString (index $classes $rt)) -}}
{{- end -}}
{{- $out | uniq | sortAlpha | toJson -}}
{{- end -}}

{{- /*
What pod mode cannot run, refused at helm install with what to do instead,
as sandboxd would refuse it at boot (internal/config/kubepod.go loadKubepod)
or as it could not work in a pod with no rights. pkg/daemon's
chart_podmode_test.go checks each against sandboxd.
*/ -}}
{{- define "aerolvm.podModeChecks" -}}
{{- $p := .Values.podMode | default dict }}
{{- $in := "in pod mode (install.mode: pod)" }}
{{- if eq .Values.mode "cluster" }}
{{- /* Cluster mode (M4 PR 10): the operator makes each worker from the
template in cluster.yaml; its certificate is its cluster node certificate,
and the operator publishes the cell's CA in the sandbox namespace. */}}
{{- $cert := $p.workerCertificate | default dict }}
{{- if or $cert.existingSecret $cert.existingCAConfigMap }}
{{- fail (printf "podMode.workerCertificate cannot be set %s in cluster mode: each worker's certificate is its cluster node certificate, and the operator publishes the cell's CA in the sandbox namespace (%s-worker-ca). Leave podMode.workerCertificate empty." $in .Values.cluster.name) }}
{{- end }}
{{- if eq (toString ($p.sandboxNamespace | default "")) (toString .Values.cluster.workerNamespace) }}
{{- fail (printf "podMode.sandboxNamespace cannot be cluster.workerNamespace %s in pod mode: the worker namespace enforces Pod Security restricted for the workers, and the sandbox pods need baseline and an admission policy of their own." .Values.cluster.workerNamespace) }}
{{- end }}
{{- end }}
{{- if eq (toString .Values.privilegeMode) "split" }}
{{- fail (printf "privilegeMode=split cannot run %s: split hands the default install's root work to a helper, and a pod-mode worker has no root work at all. Leave privilegeMode at single or auto; pod mode ignores it." $in) }}
{{- end }}
{{- if .Values.edge.enabled }}
{{- fail (printf "edge.enabled cannot run %s yet: Caddy cannot reach a pod-mode sandbox's toolbox, which answers only on the worker's pinned mTLS link, so every sandbox link would answer 503. Reach the API through the Service (service.type)." $in) }}
{{- end }}
{{- range $what, $on := dict "worker.wasm.enabled" .Values.worker.wasm.enabled "worker.isolate.enabled" .Values.worker.isolate.enabled "worker.firecracker.enabled" .Values.worker.firecracker.enabled }}
{{- if $on }}
{{- fail (printf "%s cannot run %s: these sandboxes run on the worker's own machine, as its processes, and a pod-mode worker has no rights there. Pod mode runs each sandbox as a pod with a RuntimeClass (podMode.runtimeClasses)." $what $in) }}
{{- end }}
{{- end }}
{{- with .Values.networkPolicy.extraEgressCIDRs }}
{{- fail (printf "networkPolicy.extraEgressCIDRs cannot be set %s: sandbox pods reach only the egress gateway, which applies each sandbox's own rules. Open a range to a sandbox with its network_allow_out (or an egress profile); the worker pod has no egress NetworkPolicy in pod mode." $in) }}
{{- end }}
{{- with .Values.networkPolicy.extraEgressPeers }}
{{- fail (printf "networkPolicy.extraEgressPeers cannot be set %s: the worker pod has no egress NetworkPolicy in pod mode, so there is nothing to open; sandbox pods reach only the egress gateway." $in) }}
{{- end }}
{{- if eq (toString .Values.worker.externalStorage.enabled) "true" }}
{{- fail (printf "worker.externalStorage.enabled cannot run %s: each mount needs rights on the worker's machine, and sandboxd answers every create with mounts 501 in pod mode. Leave it empty or false." $in) }}
{{- end }}
{{- if eq (toString .Values.worker.gvisor.checkpointMoves) "true" }}
{{- fail (printf "worker.gvisor.checkpointMoves cannot run %s: a sandbox pod is not moved with its memory; a stop deletes the pod and a start makes a new one. Leave it empty or false." $in) }}
{{- end }}
{{- if (.Values.worker.stateVolume | default dict).hostPath }}
{{- fail (printf "worker.stateVolume.hostPath cannot run %s: the worker pod passes Pod Security restricted, which allows no host path. Use an emptyDir or a persistentVolumeClaim." $in) }}
{{- end }}
{{- if not .Values.networkPolicy.enabled }}
{{- if .Values.worker.blockPrivateByDefault }}
{{- fail (printf "worker.blockPrivateByDefault=true needs networkPolicy.enabled=true %s: the egress gateway refuses private addresses, and with no firewall on the worker the sandbox namespace's NetworkPolicy is what keeps sandbox traffic on the gateway. Turn networkPolicy.enabled on, or set worker.blockPrivateByDefault=false to let sandboxes go around the gateway to private addresses." $in) }}
{{- end }}
{{- if or .Values.worker.egressDenyFloor .Values.worker.egressPrivateRanges }}
{{- fail (printf "worker.egressDenyFloor and worker.egressPrivateRanges need networkPolicy.enabled=true %s: the egress gateway holds them, and only the sandbox namespace's NetworkPolicy keeps sandbox traffic on the gateway." $in) }}
{{- end }}
{{- end }}
{{- /* The egress gateway refuses private addresses, whatever a sandbox's
rules say, and that NetworkPolicy is what keeps sandbox traffic on the
gateway in pod mode (sandboxd refuses its own firewall there). A network
plugin that does not enforce NetworkPolicy ignores it without a word: the
cloud metadata address, the VPC, every pod and Service, the worker's API
and the kubelet would all be open past the gateway. The chart cannot see
the plugin, so the operator says it: podMode.networkPolicyEnforced. */}}
{{- $enforced := $p.networkPolicyEnforced }}
{{- if not (kindIs "bool" $enforced) }}
{{- fail (printf "podMode.networkPolicyEnforced is true or false, got %v (pod mode)." $enforced) }}
{{- end }}
{{- if and (or .Values.worker.blockPrivateByDefault .Values.worker.egressDenyFloor .Values.worker.egressPrivateRanges) (not $enforced) }}
{{- fail (printf "worker.blockPrivateByDefault, worker.egressDenyFloor and worker.egressPrivateRanges need podMode.networkPolicyEnforced=true %s: the sandbox namespace's NetworkPolicy is the only thing that keeps sandbox traffic on the egress gateway, which refuses private addresses (the cloud metadata address, the VPC, every pod and Service, the worker and the kubelet), and a network plugin that does not enforce NetworkPolicy ignores it silently. Calico, Cilium, and the AWS VPC CNI with enableNetworkPolicy=true enforce it; the VPC CNI on its defaults and flannel do not. Set podMode.networkPolicyEnforced=true once your plugin enforces NetworkPolicy, or set worker.blockPrivateByDefault=false (and no egress ranges) to let sandboxes reach private addresses on purpose." $in) }}
{{- end }}
{{- /* worker.extraEnv: what sandboxd refuses in pod mode, what the chart
sets itself, and what the NetworkPolicy does instead. A switch is refused
only when on (strconv.ParseBool's true, as sandboxd reads it). */}}
{{- $true := list "1" "t" "T" "TRUE" "true" "True" }}
{{- $host := "it needs rights on the worker's machine, and a pod-mode worker has none" }}
{{- $noDocker := "there is no Docker in pod mode: each sandbox is a pod" }}
{{- $hostRuntime := "these sandboxes run on the worker's own machine, as its processes; pod mode runs each sandbox as a pod" }}
{{- $switches := dict
  "SB_ENABLE_NETWORK_RULES" (printf "%s; the egress gateway refuses private addresses instead, and the sandbox namespace's NetworkPolicy keeps sandbox traffic on it (networkPolicy.enabled)" $host)
  "SB_INGRESS_PROXY_ROUTING" $host
  "SB_ENABLE_FIRECRACKER" $hostRuntime
  "SB_DOCKER_ENABLED" $noDocker
  "SB_DOCKER_POOL_ENABLED" $noDocker
  "SB_DOCKER_NETNS_POOL_ENABLED" $noDocker
  "SB_ENABLE_SSH_GATEWAY" "the SSH gateway reaches a sandbox's toolbox in clear, and in pod mode the toolbox answers only on the worker's pinned mTLS link"
  "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT" "it needs the worker's firewall; in pod mode the egress gateway refuses private addresses itself (worker.blockPrivateByDefault)"
  "SB_ENABLE_WASM" $hostRuntime
  "SB_ENABLE_ISOLATE" $hostRuntime }}
{{- $any := dict
  "SB_PRIVILEGE_MODE" "privilege modes split the default install's root work, and a pod-mode worker has none"
  "SB_OWNERSHIP_LEASE_FILE" "each sandbox pod holds its own lease, which the worker renews; no supervisor reads a lease file"
  "SB_EGRESS_DENY_FLOOR_CIDRS" "set worker.egressDenyFloor: the chart gives it to the egress gateway"
  "SB_EGRESS_DENY_FLOOR_FILE" "set worker.egressDenyFloor: the chart gives it to the egress gateway"
  "SB_EGRESS_PRIVATE_DEFAULT_CIDRS" "set worker.egressPrivateRanges: the chart gives it to the egress gateway"
  "SB_TOOLBOX_PORT" "the sandbox namespace's NetworkPolicy lets the worker reach toolboxd on ports 2280 and 2281 only"
  "SB_CONTAINER_ENGINE" "the chart sets it to kubepod"
  "SB_NODE_ID" "the chart sets it to the worker pod's name, which its certificate names"
  "SB_CONTAINER_RUNTIME" "the chart sets it from worker.defaultRuntime"
  "SB_HOST_RUNTIMES" "the chart sets it from podMode.runtimeClasses"
  "SB_EGRESS_FQDN_ENABLED" "every sandbox pod's egress goes through the egress gateway, which needs it on"
  "SB_EGRESS_GATEWAY_SOCKET" "the chart sets the egress gateway's control socket"
  "SB_EGRESS_GATEWAY_MODE" "the chart runs the egress gateway in explicit mode: a pod has no firewall to redirect it"
  "SB_EGRESS_PROXY_PORT" "the chart sets the egress gateway's ports, which its Service and the NetworkPolicy name"
  "SB_EGRESS_DNS_PORT" "the chart sets the egress gateway's ports, which its Service and the NetworkPolicy name"
  "SB_EGRESS_LISTEN_ADDR" "the egress gateway listens on the worker pod's address, which its Service reaches"
  "SB_EGRESS_OPERATOR_FILE" "set podMode.egressOperatorFile: the chart mounts it in sandboxd and in the egress gateway, which both read it" }}
{{- $env := .Values.worker.extraEnv | default dict }}
{{- range $k := keys $env | sortAlpha }}
{{- $v := index $env $k | toString | trim }}
{{- if and (hasKey $switches $k) (has $v $true) }}
{{- fail (printf "worker.extraEnv.%s=%s cannot run %s: %s." $k $v $in (index $switches $k)) }}
{{- end }}
{{- if hasKey $any $k }}
{{- fail (printf "worker.extraEnv.%s cannot be set %s: %s. Remove it." $k $in (index $any $k)) }}
{{- end }}
{{- if hasPrefix "SB_KUBEPOD_" $k }}
{{- fail (printf "worker.extraEnv.%s cannot be set %s: the chart sets every SB_KUBEPOD_ setting from podMode. Remove it." $k $in) }}
{{- end }}
{{- end }}
{{- /* The RuntimeClasses. sandboxd names runtimes docker (runc) and gvisor
in pod mode; kata is reserved, and every create of it is refused. */}}
{{- $classes := $p.runtimeClasses | default dict }}
{{- if not $classes }}
{{- fail (printf "podMode.runtimeClasses is empty %s: map at least one runtime to the RuntimeClass its sandbox pods get, such as gvisor: gvisor." $in) }}
{{- end }}
{{- range $rt := keys $classes | sortAlpha }}
{{- $class := toString (index $classes $rt) }}
{{- if not (has $rt (list "docker" "gvisor")) }}
{{- fail (printf "podMode.runtimeClasses.%s cannot run %s: sandboxd offers the runtimes docker and gvisor there (kata is reserved). Map one of them to the RuntimeClass you want, such as gvisor: kata-qemu." $rt $in) }}
{{- end }}
{{- if or (gt (len $class) 253) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$" $class)) }}
{{- fail (printf "podMode.runtimeClasses.%s=%q is not a RuntimeClass name (pod mode)." $rt $class) }}
{{- end }}
{{- if and (or (eq $rt "docker") (eq $class "runc")) (not $p.allowRunc) }}
{{- fail (printf "podMode.runtimeClasses.%s=%s is plain runc, which pod mode refuses unless podMode.allowRunc=true: it shares the machine's kernel with the sandbox. Allow it only for code you trust, or map gvisor to an isolating RuntimeClass." $rt $class) }}
{{- end }}
{{- end }}
{{- $def := include "aerolvm.podDefaultRuntime" . }}
{{- if not (hasKey $classes $def) }}
{{- fail (printf "worker.defaultRuntime=%q has no RuntimeClass %s: set it to one of podMode.runtimeClasses (%s)." $def $in (keys $classes | sortAlpha | join ", ")) }}
{{- end }}
{{- with $p.startTimeout }}
{{- if not (regexMatch "^([0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h))+$" (toString .)) }}
{{- fail (printf "podMode.startTimeout %q is not a duration sandboxd reads in pod mode, such as 2m." (toString .)) }}
{{- end }}
{{- end }}
{{- /* The warm pool: what sandboxd reads (internal/config kubepod.go
loadKubepodPool), refused here first. */}}
{{- $wp := $p.warmPool | default dict }}
{{- if not (kindIs "bool" ($wp.enabled | default false)) }}
{{- fail (printf "podMode.warmPool.enabled is true or false, got %v (pod mode)." $wp.enabled) }}
{{- end }}
{{- if $wp.enabled }}
{{- range $k := list "depth" "maxImages" }}
{{- $n := index $wp $k }}
{{- if or (not (or (kindIs "int" $n) (kindIs "int64" $n) (kindIs "float64" $n))) (lt (float64 $n) 1.0) (gt (float64 $n) 64.0) (ne (float64 $n) (float64 (int $n))) }}
{{- fail (printf "podMode.warmPool.%s is a whole number from 1 to 64, got %v (pod mode): each parked pod is a pod in the cluster." $k $n) }}
{{- end }}
{{- end }}
{{- range $k := list "idleTTL" "refillInterval" }}
{{- /* Go's time.ParseDuration, which sandboxd reads them with: a bare 0 too. */}}
{{- if not (regexMatch "^(0|([0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h))+)$" (toString (index $wp $k))) }}
{{- fail (printf "podMode.warmPool.%s %q is not a duration sandboxd reads in pod mode, such as 5s." $k (toString (index $wp $k))) }}
{{- end }}
{{- end }}
{{- if regexMatch "^(0|(0+(\\.0+)?(ns|us|ms|s|m|h))+)$" (toString $wp.refillInterval) }}
{{- fail "podMode.warmPool.refillInterval must be above zero (pod mode)." }}
{{- end }}
{{- if not (kindIs "slice" ($wp.images | default list)) }}
{{- fail "podMode.warmPool.images is a list of images (pod mode)." }}
{{- end }}
{{- range $i := $wp.images | default list }}
{{- if or (not (kindIs "string" $i)) (contains "," (toString $i)) (not (trim (toString $i))) }}
{{- fail (printf "podMode.warmPool.images: %v is not one image reference (pod mode)." $i) }}
{{- end }}
{{- end }}
{{- end }}
{{- /* The egress operator file: its contents, which sandboxd and the
egress gateway check in full (internal/egress/operator). Here only what
the chart itself must know: a map, the one version, and no file the chart
does not mount. */}}
{{- $op := $p.egressOperatorFile | default dict }}
{{- if not (kindIs "map" $op) }}
{{- fail "podMode.egressOperatorFile is the egress operator file's contents as a map, such as {version: 1, internal_zone: {cidrs: [10.20.0.0/16], pod_mode: true}} (pod mode)." }}
{{- end }}
{{- if $op }}
{{- if ne (toString $op.version) "1" }}
{{- fail (printf "podMode.egressOperatorFile.version is 1, got %v (pod mode): the file format sandboxd and the egress gateway read." $op.version) }}
{{- end }}
{{- if dig "upstream_proxy" "auth_file" "" $op }}
{{- fail "podMode.egressOperatorFile.upstream_proxy.auth_file cannot be set (pod mode): the chart does not mount a credentials file for the upstream proxy yet. Use a proxy that needs no login from the cluster, or leave upstream_proxy out." }}
{{- end }}
{{- end }}
{{- /* Where sandbox pods run: what sandboxd reads (internal/config
kubepod_sandbox_pods.go), checked in full there. */}}
{{- $sp := $p.sandboxPods | default dict }}
{{- if not (kindIs "map" ($sp.nodeSelector | default dict)) }}
{{- fail "podMode.sandboxPods.nodeSelector is a map of node labels (pod mode)." }}
{{- end }}
{{- if not (kindIs "slice" ($sp.tolerations | default list)) }}
{{- fail "podMode.sandboxPods.tolerations is a list of tolerations (pod mode)." }}
{{- end }}
{{- $ns := toString ($p.sandboxNamespace | default "") }}
{{- if or (gt (len $ns) 63) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $ns)) }}
{{- fail (printf "podMode.sandboxNamespace %q is not a namespace name (pod mode)." $ns) }}
{{- end }}
{{- if or (eq $ns "default") (hasPrefix "kube-" $ns) }}
{{- fail (printf "podMode.sandboxNamespace cannot be %s in pod mode: the chart puts the sandbox NetworkPolicy, the admission policy and the worker's pod rights on it, which would cut off or take over the cluster's own pods there (cluster DNS among them). Use a namespace of its own." $ns) }}
{{- end }}
{{- if eq $ns .Release.Namespace }}
{{- fail (printf "podMode.sandboxNamespace cannot be the release namespace %s in pod mode: sandbox pods get Pod Security baseline and an admission policy there, and the worker must not run beside them." $ns) }}
{{- end }}
{{- $cert := $p.workerCertificate | default dict }}
{{- if ne (not $cert.existingSecret) (not $cert.existingCAConfigMap) }}
{{- fail "podMode.workerCertificate.existingSecret and existingCAConfigMap are set together in pod mode: the worker's certificate, and the CA that signed it, which every sandbox pod checks the worker against." }}
{{- end }}
{{- /* Against a cluster Helm knows each kind it serves; helm template knows
only API groups, and is not checked. */}}
{{- $live := .Capabilities.APIVersions.Has "apps/v1/StatefulSet" }}
{{- if and $live (not (.Capabilities.APIVersions.Has "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy")) }}
{{- fail "pod mode needs Kubernetes 1.30 or later: a ValidatingAdmissionPolicy (admissionregistration.k8s.io/v1) refuses every sandbox pod without an allowed RuntimeClass, and this cluster does not serve one." }}
{{- end }}
{{- end -}}

{{- /*
The pod-mode worker pod: sandboxd and its egress gateway, with no rights on
the machine. It passes Pod Security "restricted": not root, no
capabilities, no privilege escalation, a read-only root disk, the runtime's
seccomp profile, and no host path. Its service account may only manage pods
in the sandbox namespace (podmode.yaml). Called with root (the chart) and
cluster: false for single mode's StatefulSet, true for the template the
operator stamps per worker in cluster mode (cluster.yaml).

In cluster mode (M4 PR 10) the operator names the worker (SB_NODE_ID),
gives it its pool's quota, and its setup container writes the node's
settings and cluster files, which the agent loads before sandboxd starts;
its certificate is the cluster's node certificate. Each sandbox pod reaches
this worker's own egress gateway at the worker pod's address: a cluster
frees no pod address while its pod lives, and the operator never makes a
second pod for a worker, so the address holds for the worker's life. The
gateway serves DNS on port 53 there (a pod's resolver takes no port), which
a non-root process may bind once the pod sets the namespaced sysctl
net.ipv4.ip_unprivileged_port_start, one Pod Security counts as safe and
allows under restricted. Single mode keeps its gateway Service: its worker
pod is made again under the same name, at a new address.
*/ -}}
{{- define "aerolvm.podWorkerPodSpec" -}}
{{- $root := .root -}}
{{- $cluster := .cluster -}}
{{- $p := $root.Values.podMode | default dict }}
{{- $toolbox := $p.toolbox | default dict -}}
serviceAccountName: {{ include "aerolvm.podWorkerServiceAccount" $root }}
# The driver's API client reads this token: it may only create, delete,
# get, list and watch pods in {{ $p.sandboxNamespace }}.
automountServiceAccountToken: true
enableServiceLinks: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65531
  runAsGroup: 65531
  # The state volume becomes the agent's group's, so sandboxd can write it.
  fsGroup: 65531
  seccompProfile:
    type: RuntimeDefault
  {{- if $cluster }}
  # The egress gateway answers each sandbox pod's DNS on port 53 of this
  # pod's address.
  sysctls:
    - { name: net.ipv4.ip_unprivileged_port_start, value: "53" }
  {{- end }}
terminationGracePeriodSeconds: 30
{{- if $cluster }}
# Its loss sends its sandboxes to the failover: the last pod the kubelet
# removes under pressure, as the default install's worker (cluster.yaml).
priorityClassName: {{ include "aerolvm.name" $root }}-worker
{{- end }}
{{- with $root.Values.worker.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $root.Values.worker.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $root.Values.worker.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
containers:
  - name: agent
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    {{- if $cluster }}
    command: ["/bin/bash", "-c"]
    args:
      - |
        set -eu
        # This node's settings and the cluster files its setup container
        # wrote, loaded as systemd loads them on a VM. The pod's own
        # settings beat both files, as sandboxd's own loader has it.
        pod_env="$(export -p)"
        set -a
        . /etc/sandboxd/sandboxd.env
        [ -s /etc/sandboxd/cluster.env ] && . /etc/sandboxd/cluster.env
        set +a
        eval "$pod_env"
        exec /usr/local/bin/sandboxd
    {{- else }}
    command: ["/usr/local/bin/sandboxd"]
    {{- end }}
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    env:
      {{- if not $cluster }}
      - name: SB_PAT_TOKEN
        valueFrom:
          secretKeyRef:
            name: {{ include "aerolvm.tokenSecret" $root }}
            key: SB_PAT_TOKEN
      {{- end }}
      - name: SB_NODE_NAME
        valueFrom:
          fieldRef:
            fieldPath: metadata.name
      {{- /* A remote cell's proxy: the operator's setup copies this env,
      for the join, as it does a privileged worker's (_workerpod.tpl). */}}
      {{- with include "aerolvm.remoteProxyEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- if $cluster }}
      # This pod's address: the egress gateway's, for its sandbox pods.
      - name: POD_IP
        valueFrom:
          fieldRef:
            fieldPath: status.podIP
      {{- else }}
      # This worker, as its sandbox pods' label and its certificate name it.
      - { name: SB_NODE_ID, value: {{ include "aerolvm.podWorkerID" $root | quote }} }
      {{- end }}
      - { name: SB_API_HOST, value: "0.0.0.0" }
      - { name: SB_API_PORT, value: "21212" }
      # A folder of the state volume's: sandboxd makes it, owner only, and
      # the volume's own top stays root's (sandboxd runs as 65531, which
      # may not change its mode). The kept pod specs go next to the
      # database, and the server key with them.
      - { name: SB_DB_PATH, value: /var/lib/sandboxd/state/state.db }
      - { name: SB_CREDENTIAL_ENCRYPTION_KEY_PATH, value: /var/lib/sandboxd/state/credential_encryption.key }
      # Pod mode (internal/config/kubepod.go): each sandbox is a pod in
      # SB_KUBEPOD_NAMESPACE. sandboxd turns off every setting that needs
      # rights on the machine, and refuses one set on.
      - { name: SB_CONTAINER_ENGINE, value: kubepod }
      - { name: SB_DOCKER_ENABLED, value: "false" }
      - { name: SB_ENABLE_CADDY, value: "false" }
      - { name: SB_KUBEPOD_NAMESPACE, value: {{ $p.sandboxNamespace | quote }} }
      - { name: SB_KUBEPOD_RUNTIME_CLASSES, value: {{ include "aerolvm.podRuntimeClassesEnv" $root | quote }} }
      - { name: SB_KUBEPOD_DEFAULT_RUNTIME, value: {{ include "aerolvm.podDefaultRuntime" $root | quote }} }
      # The runtime a create that names none gets, and the runtimes this
      # worker offers (GET /v1/runtimes).
      - { name: SB_CONTAINER_RUNTIME, value: {{ include "aerolvm.podDefaultRuntime" $root | quote }} }
      - { name: SB_HOST_RUNTIMES, value: {{ keys ($p.runtimeClasses | default dict) | sortAlpha | join "," | quote }} }
      # Each sandbox pod's first container copies toolboxd from this image.
      - { name: SB_KUBEPOD_TOOLBOX_IMAGE, value: {{ $toolbox.image | default (include "aerolvm.image" (dict "root" $root "name" "aerolvm")) | quote }} }
      - { name: SB_KUBEPOD_TOOLBOX_PATH, value: {{ $toolbox.path | default "/usr/local/bin/toolboxd" | quote }} }
      {{- if not $toolbox.image }}
      # An upgrade changes this container's image in place, never this
      # env: sandboxd puts its own release version in the image's tag, so
      # new sandbox pods get the toolboxd of the release that runs. The
      # chart's digest (image.digests) names this release's image, so it
      # is dropped with the tag once the worker runs another release.
      - { name: SB_KUBEPOD_TOOLBOX_FOLLOW_VERSION, value: "true" }
      {{- end }}
      {{- $sp := $p.sandboxPods | default dict }}
      {{- with $sp.nodeSelector }}
      # Where sandbox pods run (podMode.sandboxPods).
      - { name: SB_KUBEPOD_SANDBOX_NODE_SELECTOR, value: {{ toJson . | quote }} }
      {{- end }}
      {{- with $sp.tolerations }}
      - { name: SB_KUBEPOD_SANDBOX_TOLERATIONS, value: {{ toJson . | quote }} }
      {{- end }}
      {{- if $p.egressOperatorFile }}
      - { name: SB_EGRESS_OPERATOR_FILE, value: /etc/aerolvm/egress-operator/operator.yaml }
      {{- end }}
      {{- if $cluster }}
      # The cell's CA, which every sandbox pod checks this worker against:
      # the operator publishes it in the sandbox namespace. The worker's
      # certificate is its cluster node certificate (node:<id>).
      - { name: SB_KUBEPOD_WORKER_CA_CONFIGMAP, value: {{ printf "%s-worker-ca" $root.Values.cluster.name | quote }} }
      {{- else }}
      # The CA every sandbox pod checks this worker against (public), and
      # this worker's certificate, read again when it is renewed.
      - { name: SB_KUBEPOD_WORKER_CA_CONFIGMAP, value: {{ include "aerolvm.podWorkerCAConfigMap" $root | quote }} }
      - { name: SB_KUBEPOD_CLIENT_CERT, value: /etc/aerolvm/worker-cert/tls.crt }
      - { name: SB_KUBEPOD_CLIENT_KEY, value: /etc/aerolvm/worker-cert/tls.key }
      {{- end }}
      # Sandbox egress (plans/security-gaps-m1-m4.md §6.3): every sandbox
      # pod is pointed at the egress gateway (its proxy and its DNS
      # server), and the gateway, the egress container below, gets each
      # pod's policy over its control socket. With the NetworkPolicy in
      # force a pod reaches nothing else, so per-sandbox rules hold.
      {{- if $cluster }}
      # This worker's own gateway, at this pod's address: a sandbox pod
      # reaches no other worker's (M4 PR 10).
      - { name: SB_KUBEPOD_EGRESS_SERVICE, value: "$(POD_IP)" }
      - { name: SB_KUBEPOD_EGRESS_PROXY_PORT, value: "15080" }
      {{- else }}
      - { name: SB_KUBEPOD_EGRESS_SERVICE, value: {{ printf "%s.%s.svc" (include "aerolvm.podEgressService" $root) $root.Release.Namespace | quote }} }
      - { name: SB_KUBEPOD_EGRESS_PROXY_PORT, value: "3128" }
      {{- end }}
      - { name: SB_KUBEPOD_EGRESS_ENFORCED, value: {{ and $root.Values.networkPolicy.enabled $p.networkPolicyEnforced | toString | quote }} }
      - { name: SB_EGRESS_GATEWAY_SOCKET, value: /run/aerolvm-egress/gw/egress-gateway.sock }
      {{- with $p.startTimeout }}
      - { name: SB_KUBEPOD_START_TIMEOUT, value: {{ toString . | quote }} }
      {{- end }}
      {{- $wp := $p.warmPool | default dict }}
      {{- if $wp.enabled }}
      # The warm pool: parked sandbox pods a create takes with no
      # Kubernetes call (podMode.warmPool).
      - { name: SB_KUBEPOD_POOL_ENABLED, value: "true" }
      - { name: SB_KUBEPOD_POOL_DEPTH, value: {{ int $wp.depth | toString | quote }} }
      - { name: SB_KUBEPOD_POOL_MAX_IMAGES, value: {{ int $wp.maxImages | toString | quote }} }
      - { name: SB_KUBEPOD_POOL_IMAGES, value: {{ join "," ($wp.images | default list) | quote }} }
      - { name: SB_KUBEPOD_POOL_IDLE_TTL, value: {{ toString $wp.idleTTL | quote }} }
      - { name: SB_KUBEPOD_POOL_REFILL_INTERVAL, value: {{ toString $wp.refillInterval | quote }} }
      {{- end }}
      {{- with $root.Values.worker.registryCA.existingConfigMap }}
      - { name: SSL_CERT_DIR, value: "/etc/ssl/certs:/etc/aerolvm/registry-ca" }
      {{- end }}
      {{- with include "aerolvm.identityEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.gatewayRootEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- range $k, $v := $root.Values.worker.extraEnv }}
      - { name: {{ $k }}, value: {{ $v | quote }} }
      {{- end }}
    ports:
      - { name: api, containerPort: 21212 }
    readinessProbe:
      httpGet: { path: /ready, port: api }
      periodSeconds: 5
    resources:
      {{- toYaml $root.Values.worker.agent.resources | nindent 6 }}
    volumeMounts:
      {{- if $cluster }}
      - { name: etc, mountPath: /etc/sandboxd }
      {{- end }}
      - { name: state, mountPath: /var/lib/sandboxd }
      # Its root disk is read only: a writable /tmp and run folder.
      - { name: run-sandboxd, mountPath: /run/sandboxd }
      - { name: tmp, mountPath: /tmp }
      {{- if not $cluster }}
      - { name: worker-cert, mountPath: /etc/aerolvm/worker-cert, readOnly: true }
      {{- end }}
      # The egress gateway's control socket, in the egress container's
      # folder, which this container reads only.
      - { name: run-egress, mountPath: /run/aerolvm-egress, readOnly: true }
      {{- if $root.Values.worker.registryCA.existingConfigMap }}
      - { name: registry-ca, mountPath: /etc/aerolvm/registry-ca, readOnly: true }
      {{- end }}
      {{- if $p.egressOperatorFile }}
      - { name: egress-operator, mountPath: /etc/aerolvm/egress-operator, readOnly: true }
      {{- end }}
      {{- with include "aerolvm.identityFileMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.gatewayRootMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditMount" $root }}{{ . | nindent 6 }}{{ end }}
  # The egress gateway, explicit mode: sandbox pods name its proxy
  # (toolboxd sets HTTP_PROXY) and use it as their DNS server, and it
  # decides each connection and query on the sandbox's own rules, by the
  # pod's address. No kernel table, so no rights: not root, no
  # capability. Its own process, so a restart of sandboxd keeps sandbox
  # traffic flowing. It dials for sandboxes from this pod, so it refuses
  # what sandboxd would: the private ranges, the cloud metadata address,
  # worker.egressDenyFloor and worker.egressPrivateRanges.
  - name: egress
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["/usr/local/bin/sandboxd", "egress-gateway"]
    securityContext:
      runAsNonRoot: true
      runAsUser: 65532
      runAsGroup: 65532
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    env:
      - { name: SB_EGRESS_GATEWAY_MODE, value: explicit }
      # The socket in a folder of its own, which it makes and keeps others
      # from writing; only sandboxd's user (65531) may use it.
      - { name: SB_EGRESS_GATEWAY_SOCKET, value: /run/aerolvm-egress/gw/egress-gateway.sock }
      - { name: SB_EGRESS_PEER_UIDS, value: "65531" }
      - { name: SB_EGRESS_PEER_CGROUP, value: none }
      - { name: SB_EGRESS_STATE_DIR, value: /var/lib/aerolvm-egress }
      - { name: SB_EGRESS_PROXY_PORT, value: "15080" }
      {{- if $cluster }}
      # Port 53 of the pod's address, which sandbox pods use as their DNS
      # server with no Service in between (the pod's sysctl lets it bind).
      - { name: SB_EGRESS_DNS_PORT, value: "53" }
      {{- else }}
      - { name: SB_EGRESS_DNS_PORT, value: "53054" }
      {{- end }}
      {{- include "aerolvm.egressRangeEnv" $root | nindent 6 }}
      {{- if $p.egressOperatorFile }}
      # The internal zone (with pod_mode: true), the deny list and the
      # upstream proxy are the gateway's to apply.
      - { name: SB_EGRESS_OPERATOR_FILE, value: /etc/aerolvm/egress-operator/operator.yaml }
      {{- end }}
    ports:
      - { name: egress-proxy, containerPort: 15080, protocol: TCP }
      {{- if $cluster }}
      - { name: egress-dns, containerPort: 53, protocol: UDP }
      - { name: egress-dns-tcp, containerPort: 53, protocol: TCP }
      {{- else }}
      - { name: egress-dns, containerPort: 53054, protocol: UDP }
      - { name: egress-dns-tcp, containerPort: 53054, protocol: TCP }
      {{- end }}
    resources:
      {{- toYaml $root.Values.worker.egress.resources | nindent 6 }}
    volumeMounts:
      - { name: run-egress, mountPath: /run/aerolvm-egress }
      - { name: egress-state, mountPath: /var/lib/aerolvm-egress }
      {{- if $p.egressOperatorFile }}
      - { name: egress-operator, mountPath: /etc/aerolvm/egress-operator, readOnly: true }
      {{- end }}
volumes:
  {{- with include "aerolvm.identityFileVolume" $root }}{{ . | nindent 2 }}{{ end }}
  {{- with include "aerolvm.gatewayRootVolume" $root }}{{ . | nindent 2 }}{{ end }}
  {{- with include "aerolvm.auditVolume" $root }}{{ . | nindent 2 }}{{ end }}
  # sandboxd's database and each sandbox's kept pod spec. On a
  # PersistentVolume, a new worker pod finds its sandboxes again; on an
  # emptyDir, deleting the pod loses them, and the next worker removes
  # their pods.
  - name: state
    {{- toYaml $root.Values.worker.stateVolume | nindent 4 }}
  - { name: run-sandboxd, emptyDir: {} }
  - { name: tmp, emptyDir: {} }
  # The egress gateway's control socket folder, and its snapshot: a
  # restarted gateway keeps every sandbox shut until sandboxd syncs it.
  - { name: run-egress, emptyDir: {} }
  - { name: egress-state, emptyDir: {} }
  {{- if $cluster }}
  # /etc/sandboxd: the node's settings and cluster files, written by the
  # setup container the operator adds.
  - { name: etc, emptyDir: {} }
  {{- else }}
  # By key: the certificate and its key, nothing else the Secret holds.
  # 0440 (288), and the pod's group (fsGroup): the agent alone reads them.
  - name: worker-cert
    secret:
      secretName: {{ include "aerolvm.podWorkerCertSecret" $root }}
      defaultMode: 288
      items:
        - { key: tls.crt, path: tls.crt }
        - { key: tls.key, path: tls.key }
  {{- end }}
  {{- with $root.Values.worker.registryCA.existingConfigMap }}
  - name: registry-ca
    configMap:
      name: {{ . }}
      items:
        - { key: {{ $root.Values.worker.registryCA.key | default "ca.crt" | quote }}, path: registry-ca.crt }
  {{- end }}
  {{- if $p.egressOperatorFile }}
  # The egress operator file (podmode.yaml). Not optional: a worker that
  # was told to follow a file must not start without it.
  - name: egress-operator
    configMap:
      name: {{ include "aerolvm.podEgressOperatorConfigMap" $root }}
      items:
        - { key: operator.yaml, path: operator.yaml }
  {{- end }}
{{- end -}}
