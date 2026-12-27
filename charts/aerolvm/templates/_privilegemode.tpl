{{- /*
Privilege mode (plans/security-gaps-m1-m4.md M1, eng review D5 and D22): the
chart value privilegeMode, rendered into the worker as SB_PRIVILEGE_MODE.

  single  the agent container (sandboxd) is privileged and does its root
          work itself. Every worker made before the value.
  split   the agent runs with no rights; the root helper, aerolvm-rootd,
          does the root work in the runtime container (_workerpod.tpl).
  auto    the default from 0.7.9 (T4): a new install gets split, unless a
          value below needs single; an upgrade keeps the mode its worker
          template has now (D22), so an install made before 0.7.9, whose
          default was single, stays single.

A pod takes its mode when it is made. A chart upgrade changes the template;
running workers keep the mode they started with until the operator
replaces them (decommission), node by node. A worker made before this
value has no SB_PRIVILEGE_MODE, so an agent upgraded in place onto it runs
single, as before (D5).
*/ -}}

{{- /* aerolvm.privilegeMode is the mode the worker template renders:
"single" or "split". It refuses a value it does not know, and split with
any value split cannot run yet (aerolvm.splitGaps). No value at all is
single, not auto: helm upgrade --reuse-values renders with the old chart's
values, and a chart from before this value had none. */ -}}
{{- define "aerolvm.privilegeMode" -}}
{{- $mode := .Values.privilegeMode | default "single" | toString | trim -}}
{{- if not (has $mode (list "single" "split" "auto")) -}}
{{- fail (printf "privilegeMode is single, split or auto, got %q" $mode) -}}
{{- end -}}
{{- if hasKey (.Values.worker.extraEnv | default dict) "SB_PRIVILEGE_MODE" -}}
{{- fail "worker.extraEnv.SB_PRIVILEGE_MODE: set privilegeMode instead. The worker pod's shape follows it, and a split agent in a single pod has no root helper to talk to." -}}
{{- end -}}
{{- $gaps := include "aerolvm.splitGaps" . | trim -}}
{{- if eq $mode "auto" -}}
{{- $mode = include "aerolvm.autoPrivilegeMode" (dict "root" . "gaps" $gaps) -}}
{{- end -}}
{{- if and (eq $mode "split") $gaps -}}
{{- fail (printf "privilegeMode split cannot run with these values yet:\n%s\nChange them, or keep privilegeMode single." $gaps) -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{- /* aerolvm.autoPrivilegeMode resolves auto. An upgrade keeps what the
worker template says now; an upgrade whose template cannot be read (helm
upgrade --dry-run=client) keeps single, the mode of every install made
before this value. A new install gets split unless a value needs single.
A render that cannot see the cluster is single too: helm template, so Argo
CD, renders every sync as an install, and an install made before 0.7.9
would turn split as its pods are made again. helm install and upgrade (the
CLI, Flux's helm-controller) see the cluster and tell a new install from
one that exists. A new install over a state volume that may hold an older
worker's database is single too (aerolvm.keptState). */ -}}
{{- define "aerolvm.autoPrivilegeMode" -}}
{{- $previous := include "aerolvm.previousPrivilegeMode" .root -}}
{{- if $previous -}}
{{- $previous -}}
{{- else if or .root.Release.IsUpgrade .gaps (not (include "aerolvm.seesCluster" .root)) (include "aerolvm.keptState" .root) -}}
single
{{- else -}}
split
{{- end -}}
{{- end -}}

{{- /* aerolvm.keptState says why worker.stateVolume may hold a database an
older worker wrote, or is "" when it cannot. It is install.sh's rule (any
sandboxd state on the machine is a node that exists) for a release with no
worker template to read: helm uninstall leaves a claim the user made, and
a new install over it has none. A single agent writes its database as
root, mode 0600. A split agent runs as uid 65531 with no rights, and the
split-folders init container gives it the folder, not the files in it, so
split could not open that database. An emptyDir or an ephemeral volume is
new with each pod. A claim that does not exist yet is new; one that exists
may hold a database. That holds for a claim no pod has used yet too (phase
Pending, no volumeName, dataSource or selector): Kubernetes still binds
it to a volume made before it, at its first pod to an Available volume of
its class an admin made, or within seconds to one whose claimRef reserves
it, and either may hold an old database. Telling those apart needs a read
of every PersistentVolume, a cluster-wide right an install may not have,
and a lookup the API refuses fails the install
(TestChartAutoKeepsSingleOverAKeptStateVolume). Any other source, such as
a host path or NFS, this render cannot look into, so it counts as kept.
Only a claim is looked up, so an install with the default emptyDir needs
no right to read claims. */ -}}
{{- define "aerolvm.keptState" -}}
{{- $src := .Values.worker.stateVolume | default dict -}}
{{- $kinds := without (keys $src | sortAlpha) "emptyDir" "ephemeral" -}}
{{- $claim := (($src.persistentVolumeClaim | default dict).claimName | default "") | toString -}}
{{- $ns := ternary .Values.cluster.workerNamespace .Release.Namespace (eq (toString .Values.mode) "cluster") -}}
{{- if $claim -}}
{{- if lookup "v1" "PersistentVolumeClaim" $ns $claim -}}
worker.stateVolume names the claim {{ $claim }}, which exists already.
{{- end -}}
{{- else if $kinds -}}
worker.stateVolume is a {{ first $kinds }} volume, which this render cannot look into.
{{- end -}}
{{- end -}}

{{- /* aerolvm.seesCluster is "true" when this render reads a live cluster,
"" when lookup answers nothing (helm template, --dry-run=client). Every
namespace has the ConfigMap kube-root-ca.crt (Kubernetes 1.21 and later),
and reading a ConfigMap in the release's namespace is a right the
pod-templates lookup needs already, so a user whose rights stop at that
namespace installs as before. helm install --create-namespace renders
before it makes the namespace, so then the kube-system Namespace answers:
whoever may make a namespace may read one. */ -}}
{{- define "aerolvm.seesCluster" -}}
{{- if lookup "v1" "ConfigMap" .Release.Namespace "kube-root-ca.crt" -}}
true
{{- else if lookup "v1" "Namespace" "" "kube-system" -}}
true
{{- end -}}
{{- end -}}

{{- /* aerolvm.previousPrivilegeMode is the mode of the worker template this
release has in the cluster now, or "" when there is none to read: the
single-mode StatefulSet's agent, or cluster mode's pod-templates
ConfigMap, whichever exists. A template with no SB_PRIVILEGE_MODE is
single. */ -}}
{{- define "aerolvm.previousPrivilegeMode" -}}
{{- $name := include "aerolvm.name" . -}}
{{- $mode := "" -}}
{{- with lookup "apps/v1" "StatefulSet" .Release.Namespace $name -}}
{{- $mode = "single" -}}
{{- range ((((.spec | default dict).template | default dict).spec | default dict).containers | default list) -}}
{{- if eq .name "agent" -}}
{{- range (.env | default list) -}}
{{- if and (eq .name "SB_PRIVILEGE_MODE") (eq (toString .value) "split") -}}
{{- $mode = "split" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- with lookup "v1" "ConfigMap" .Release.Namespace (printf "%s-pod-templates" $name) -}}
{{- with (.data | default dict).worker -}}
{{- $mode = ternary "split" "single" (contains "{ name: SB_PRIVILEGE_MODE, value: split }" .) -}}
{{- end -}}
{{- end -}}
{{- $mode -}}
{{- end -}}

{{- /* aerolvm.splitGaps lists the values split cannot run with yet, one
line each, naming the value and what to change; empty when split can run.

The daemon's: each is a setting pkg/daemon/privilege_mode.go refuses at
start in split (checkPrivilegeMode), so a bad combination fails at helm
install, not as a pod that restarts forever. The Kubernetes ones are worker
pod wiring this chart does not have yet. pkg/daemon's
TestChartRefusesWhatSplitRefuses keeps this list and the daemon's in step. */ -}}
{{- define "aerolvm.splitGaps" -}}
{{- $w := .Values.worker -}}
{{- $env := $w.extraEnv | default dict -}}
{{- /* strconv.ParseBool's words, which sandboxd reads switches with. */ -}}
{{- $true := list "1" "t" "T" "TRUE" "true" "True" -}}
{{- $false := list "0" "f" "F" "FALSE" "false" "False" -}}
{{- /* Firecracker: sandboxd runs it in split, its VM pool and disk images
too (M1 PR 18), but this chart does not wire it into a split worker pod
yet, and no live run has proven it there. */}}
{{- if $w.firecracker.enabled }}
- worker.firecracker.enabled is true: this chart does not run Firecracker in a split worker pod yet. Set it to false.
{{- end }}
{{- /* gVisor moves, and the containerd warm pool that
cluster.agentSandboxAPI's warm pools park in, are the root helper's from
M1 PR 13: no refusal. So are WASM and V8 isolates (worker.wasm.enabled,
worker.isolate.enabled): the root helper starts their hosts in the runtime
container, which _workerpod.tpl wires for them. */}}
{{- if and (hasKey $env "SB_ENABLE_FIRECRACKER") (has (index $env "SB_ENABLE_FIRECRACKER" | toString | trim) $true) }}
- worker.extraEnv.SB_ENABLE_FIRECRACKER turns on what split does not run yet. Remove it.
{{- end }}
{{- /* Turned on in extraEnv, they would get none of the pod's wiring for
them: no socket folder the two containers share, no jail folder, no
worker group. */}}
{{- range $k, $value := dict "SB_ENABLE_WASM" "worker.wasm.enabled" "SB_ENABLE_ISOLATE" "worker.isolate.enabled" }}
{{- if and (hasKey $env $k) (has (index $env $k | toString | trim) $true) }}
- worker.extraEnv.{{ $k }}: in split the worker pod needs the chart's wiring for it. Remove it and set {{ $value }}=true.
{{- end }}
{{- end }}
{{- range $k := list "SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED" "SB_CONTAINERD_BUILDKIT_ROOTLESS" }}
{{- if and (hasKey $env $k) (has (index $env $k | toString | trim) $false) }}
- worker.extraEnv.{{ $k }} is false: split needs it on. Remove it.
{{- end }}
{{- end }}
{{- if and (hasKey $env "SB_CONTAINER_ENGINE") (ne (index $env "SB_CONTAINER_ENGINE" | toString | trim | lower) "containerd") }}
- worker.extraEnv.SB_CONTAINER_ENGINE names another engine: split runs the containerd engine only. Remove it.
{{- end }}
{{- /* The WASM workers' audit spill root is SB_DB_PATH's folder's
audit/wasm-spill, for sandboxd and the root helper alike. The chart makes
it (the spill-root init container) and mounts it in the runtime container
in /var/lib/sandboxd only, so SB_DB_PATH in another folder would move the
root where neither reaches (#2273). */}}
{{- if and $w.wasm.enabled (hasKey $env "SB_DB_PATH") (ne (index $env "SB_DB_PATH" | toString | trim | dir) "/var/lib/sandboxd") }}
- worker.extraEnv.SB_DB_PATH: with worker.wasm.enabled, the WASM workers' audit spill folder is in the database's folder, and the chart makes and mounts it in /var/lib/sandboxd only. Remove it, or keep the database in /var/lib/sandboxd.
{{- end }}
{{- /* The helper's limits are the exception: its move limits and its V8
jail limit. The chart does not set them, and worker.extraEnv reaches the
helper's container too. */}}
{{- range $k, $_ := $env }}
{{- if and (or (hasPrefix "SB_ROOTD_" $k) (eq $k "SB_MOUNTS_CRED_DIR")) (not (has $k (list "SB_ROOTD_MOVE_MAX_BYTES" "SB_ROOTD_MOVE_MAX_STAGED" "SB_ROOTD_ISOLATE_MAX_JAILS"))) }}
- worker.extraEnv.{{ $k }}: the chart sets it in split, where the agent and the root helper share folders. Remove it.
{{- end }}
{{- end }}
{{- end -}}

{{- /* aerolvm.privilegeModeNotes is NOTES.txt's part: the mode a split or
auto install runs, and what to do after an upgrade that changed it. The
worker template still in the cluster while helm upgrade renders the notes
is the previous release's (aerolvm.previousPrivilegeMode). A single install
that stays single gets no line, and pod mode none: it has no root work to
split and ignores the value. */ -}}
{{- define "aerolvm.privilegeModeNotes" -}}
{{- if ne (include "aerolvm.installMode" .) "pod" -}}
{{- $mode := include "aerolvm.privilegeMode" . -}}
{{- $previous := "" -}}
{{- if .Release.IsUpgrade }}{{ $previous = include "aerolvm.previousPrivilegeMode" . }}{{ end -}}
{{- if and (eq (toString .Values.privilegeMode) "auto") (eq $mode "single") (not .Release.IsUpgrade) }}
{{- if include "aerolvm.splitGaps" . | trim }}

privilegeMode auto chose single, because split cannot run with these values yet:
{{ include "aerolvm.splitGaps" . | trim | indent 2 }}
{{- else if not (include "aerolvm.seesCluster" .) }}

privilegeMode auto chose single: this render cannot read the cluster, so it
cannot tell a new install from one made before 0.7.9. For split, set
privilegeMode: split.
{{- else if include "aerolvm.keptState" . }}

privilegeMode auto chose single: {{ include "aerolvm.keptState" . }}
It may hold a database a single worker wrote, as root, and a split worker
could not open it. If the volume is new, or a split worker's, set
privilegeMode: split.
{{- end }}
{{- end }}
{{- if eq $mode "split" }}

Privilege mode split: each worker's agent container runs as uid 65531 with no
rights, and a signed root helper in its runtime container does the root work.
`aerolvm k8s verify` reports each worker pool's mode.
{{- end }}
{{- if and $previous (ne $previous $mode) }}

This upgrade changed privilegeMode from {{ $previous }} to {{ $mode }}. A pod gets its
mode when it is made: running workers keep {{ $previous }}, and new ones get {{ $mode }}.
{{- if eq .Values.mode "cluster" }}
Move the workers over one at a time by replacing each worker's machine
(kubectl cordon <node>): the operator decommissions that worker first. Wait
until its replacement says Serving before the next. Workers in the two
modes run side by side meanwhile.
{{- else }}
Delete pod {{ include "aerolvm.name" . }}-0 when no sandbox is running: it is made again
in {{ $mode }} mode, and deleting it ends every sandbox on it.
{{- end }}
{{- end }}
{{- end }}
{{- end -}}
