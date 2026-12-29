{{- /*
The worker pod (plans/kubernetes-v2-architecture.md §8.2): runtime holds
containerd and every sandbox and changes only with containerd or gVisor;
agent is sandboxd; egress is the hostname-filtering gateway (C6); edge is
Caddy when sandbox links are on. The containers hand each other folders at
the same path. One definition for both modes: single mode's StatefulSet,
and cluster mode's pod template, which the operator stamps per worker
(P2): its name, zone, size, identity and setup container.
*/ -}}
{{- define "aerolvm.workerPodSpec" -}}
{{- $root := .root -}}
{{- $cluster := .cluster -}}
# No Kubernetes API rights (plan §8.7, wall 4).
automountServiceAccountToken: false
{{- with include "aerolvm.nodeServiceAccountName" $root }}
# The audit store's credentials (IRSA): no Kubernetes rights either.
serviceAccountName: {{ . }}
{{- end }}
enableServiceLinks: false
{{- $externalStorage := $root.Values.worker.externalStorage.enabled }}
{{- /* privilegeMode (_privilegemode.tpl). In split the agent has no
rights and the root helper in the runtime container does the root work:
external storage is the helper's (on unless set false), and none of single
mode's F13 pieces below are rendered. A split worker uses no two-way mount
and no shared process namespace. */}}
{{- $split := eq (include "aerolvm.privilegeMode" $root) "split" }}
{{- $splitMounts := and $split (ne (toString $externalStorage) "false") }}
{{- $moves := $root.Values.worker.gvisor.checkpointMoves }}
{{- if kindIs "invalid" $moves }}{{ $moves = not $split }}{{ end }}
{{- if $split }}{{ $externalStorage = false }}{{ end }}
{{- $wasm := $root.Values.worker.wasm.enabled }}
{{- $isolate := $root.Values.worker.isolate.enabled }}
{{- $fcBackend := toString ($root.Values.worker.firecracker.backend | default "kvm") }}
{{- if not (has $fcBackend (list "kvm" "nitro")) }}
{{- fail (printf "worker.firecracker.backend is kvm or nitro, got %q" $fcBackend) }}
{{- end }}
{{- $nitroMode := toString ($root.Values.worker.firecracker.nitroMode | default "direct") }}
{{- if not (has $nitroMode (list "direct" "confidential")) }}
{{- fail (printf "worker.firecracker.nitroMode is direct or confidential, got %q" $nitroMode) }}
{{- end }}
{{- $nitro := and $root.Values.worker.firecracker.enabled (eq $fcBackend "nitro") }}
{{- /* The snapshot I/O cgroup is for KVM pauses and resumes. (Split mode
refuses worker.firecracker.enabled whole.) */}}
{{- if and $root.Values.worker.firecracker.snapshotIOCgroup (or (not $root.Values.worker.firecracker.enabled) $nitro) }}
{{- fail "worker.firecracker.snapshotIOCgroup needs worker.firecracker.enabled: true and backend: kvm" }}
{{- end }}
{{- /* The Nitro parked pool (eng review D21): booted VMs kept per image and
shape. Only a Nitro pool parks VMs; the chart's camelCase keys become the
JSON SB_FIRECRACKER_NITRO_PARKED_POOL reads (sandboxd checks the values). */}}
{{- $parked := list }}
{{- range ($root.Values.worker.firecracker.nitroParkedPool | default list) }}
{{- $parked = append $parked (dict "image" (toString (.image | default "")) "vcpus" (int .vcpus) "memory_mb" (int .memoryMB) "disk_gb" (int (.diskGB | default 0)) "count" (int .count)) }}
{{- end }}
{{- if and $parked (not $nitro) }}
{{- fail "worker.firecracker.nitroParkedPool needs worker.firecracker.enabled and backend: nitro" }}
{{- end }}
{{- /* A confidential VM measures its sandbox as it boots (the measured
guest), and a parked VM has none yet: sandboxd refuses the two together. */}}
{{- if and $parked (eq $nitroMode "confidential") }}
{{- fail "worker.firecracker.nitroParkedPool cannot work with nitroMode: confidential: a confidential VM measures its sandbox as it boots, and a parked VM has none yet" }}
{{- end }}
{{- /* The V8 jail's chroots. In split the root helper links, mounts and
removes in them, so they sit outside every folder the agent writes (the
helper refuses a base inside one): /srv/isolate-jail, the base sandboxd
and the helper use on a VM. */}}
{{- $jailBase := "/var/lib/sandboxd/isolate-jail" }}
{{- if $split }}{{ $jailBase = "/srv/isolate-jail" }}{{ end }}
{{- /* In split the root helper starts WASM and V8 hosts in the runtime
container, so they outlive an agent restart with no process namespace
shared (C14). */}}
{{- if and (not $split) (or $externalStorage $wasm $isolate $root.Values.worker.firecracker.enabled) }}
# One process namespace for the pod, only when something needs it: WASM,
# V8-isolate and Firecracker sandboxes, and external-storage mount helpers,
# are processes sandboxd starts in the runtime container's group. With the
# namespace shared they outlive an agent restart and the next agent takes
# them over (C14, F13); with the agent owning its own, its end kills every
# one of them. sandboxd refuses these runtimes, and every mount, without it.
# The cost: every container in the pod, the edge among them, can list the
# pod's processes and read their command lines, so it stays off otherwise.
shareProcessNamespace: true
{{- end }}
{{- if $root.Values.edge.enabled }}
# The edge container is not root, and Kubernetes gives a non-root
# container no ambient capabilities, so port 443 is opened to every
# user in the pod's network instead (a namespaced sysctl Kubernetes
# counts as safe).
securityContext:
  sysctls:
    - { name: net.ipv4.ip_unprivileged_port_start, value: "0" }
{{- end }}
{{- $enterprise := ($root.Values.enterprise | default dict).enabled }}
{{- /* The WASM workers' group (SB_WASM_WORKER_GID, 61000) is not set here:
a split agent shares each WASM sandbox's files with its worker by group,
and the agent image puts its uid, 65531, in that group itself
(packaging/images/aerolvm.Dockerfile). The container runtime gives a
container the groups its image lists for its user, so the agent alone gets
it, not every container in the pod. */}}
{{- if and $split $enterprise }}
{{- if not $root.Values.edge.enabled }}
securityContext:
{{- end }}
  supplementalGroups:
    # Enterprise mode: sandboxd gives the edge its public API socket by
    # group (SB_PUBLIC_API_SOCKET_GROUP), and a split agent, not root, can
    # hand a file only to a group it is in.
    - 65532
{{- end }}
terminationGracePeriodSeconds: 30
{{- if $cluster }}
# The worker is the last pod the kubelet removes (§8.1). Its machine,
# zone and size come from its pool, which the operator stamps.
priorityClassName: {{ include "aerolvm.name" $root }}-worker
{{- else }}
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
{{- end }}
initContainers:
  # Checks the machine this pod landed on before anything starts (P10):
  # cgroup v2, the kernel version and br_netfilter. Every machine is
  # checked, a machine added later included. A failure stops the pod
  # here, its last log line naming each problem and its fix; the
  # kubelet keeps that line as the termination message, and the
  # operator shows it on the worker's AerolNode. Needs no rights.
  - name: preflight
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["sandboxd", "preflight", "--pod"{{ if $root.Values.worker.firecracker.enabled }}, {{ ternary "--nitro" "--kvm" $nitro | quote }}{{ end }}]
    terminationMessagePolicy: FallbackToLogsOnError
    # The agent's settings that decide which runtimes it offers, so the
    # report ends with what this worker will offer (_runtimes.tpl).
    # Settings only, no secret.
    env:
      {{- include "aerolvm.workerOfferEnv" $root | nindent 6 }}
    securityContext:
      runAsUser: 65532
      runAsGroup: 65532
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    # Requests equal limits, as in every container here: the pod stays
    # Guaranteed (S3).
    resources:
      requests: { cpu: 100m, memory: 64Mi }
      limits: { cpu: 100m, memory: 64Mi }
  {{- if $split }}
  # Privilege mode split: the folders root and the agent share get their
  # owners before either runs, so no root process later acts in a folder
  # the agent can write. The kubelet makes an emptyDir open to everyone, and
  # the root helper trusts a folder only when no one else can write it
  # (internal/rootfolder): the shared folder becomes root's, open to the
  # agent's group, with one folder of the agent's own inside; the CNI
  # records' folder, the helper's moves folder and the supervisor's own
  # folder become root's alone; sandboxd's state volume becomes the
  # agent's; the egress gateway's
  # socket folder becomes the gateway user's alone (0755: the agent may
  # dial the socket, not write there). As root with one right, CAP_CHOWN,
  # and nothing else: root owns a folder while it sets the mode, so each
  # step also runs again on a pod restart.
  - name: split-folders
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm-runtime") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["/bin/sh", "-c"]
    args:
      - |
        set -eu
        chown 0:65531 /run/aerolvm-rootd/shared
        chmod 0750 /run/aerolvm-rootd/shared
        install -d -o 65531 -g 65531 -m 0700 /run/aerolvm-rootd/shared/agent
        chmod 0755 /var/lib/cni
        chown 0:0 /var/lib/aerolvm-rootd-moves
        chmod 0700 /var/lib/aerolvm-rootd-moves
        chown 0:0 /var/lib/aerolvm-supervisor
        chmod 0700 /var/lib/aerolvm-supervisor
        chown 65531:65531 /var/lib/sandboxd
        chown 0:0 /run/aerolvm-egress
        chmod 0755 /run/aerolvm-egress
        chown 65532:65532 /run/aerolvm-egress
        {{- if $root.Values.edge.enabled }}
        chown 0:0 {{ include "aerolvm.caddyAdminDir" $root }}
        chmod 0750 {{ include "aerolvm.caddyAdminDir" $root }}
        chown 65532:65532 {{ include "aerolvm.caddyAdminDir" $root }}
        {{- end }}
        {{- if $isolate }}
        chown 0:0 {{ $jailBase }}
        chmod 0755 {{ $jailBase }}
        {{- end }}
    securityContext:
      runAsUser: 0
      runAsNonRoot: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
        add: ["CHOWN"]
      seccompProfile:
        type: RuntimeDefault
    resources:
      requests: { cpu: 100m, memory: 64Mi }
      limits: { cpu: 100m, memory: 64Mi }
    volumeMounts:
      - { name: rootd-shared, mountPath: /run/aerolvm-rootd/shared }
      - { name: cni-state, mountPath: /var/lib/cni }
      - { name: containerd, mountPath: /var/lib/aerolvm-rootd-moves, subPath: aerolvm-rootd-moves }
      - { name: supervisor-state, mountPath: /var/lib/aerolvm-supervisor }
      - { name: state, mountPath: /var/lib/sandboxd }
      - { name: run-egress, mountPath: /run/aerolvm-egress }
      {{- if $root.Values.edge.enabled }}
      - { name: caddy-admin, mountPath: {{ include "aerolvm.caddyAdminDir" $root }} }
      {{- end }}
      {{- if $isolate }}
      - { name: isolate-jail, mountPath: {{ $jailBase }} }
      {{- end }}
  {{- if $wasm }}
  # The WASM workers' audit spill root (#2273): sandboxd's audit folder and
  # its wasm-spill folder, each the agent's alone (0700), as sandboxd makes
  # them. The runtime container mounts that one folder, where the root
  # helper hands each worker its own spill folder; made here first, as the
  # agent, since the kubelet would make a missing one as root. It follows
  # no link, and a folder there that is not the agent's alone stops the pod
  # with what is wrong (sandboxd spill-root). As the agent, with no rights,
  # after split-folders gave the agent the volume's top.
  - name: spill-root
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["sandboxd", "spill-root", "/var/lib/sandboxd"]
    terminationMessagePolicy: FallbackToLogsOnError
    securityContext:
      runAsUser: 65531
      runAsGroup: 65531
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
    resources:
      requests: { cpu: 100m, memory: 64Mi }
      limits: { cpu: 100m, memory: 64Mi }
    volumeMounts:
      - { name: state, mountPath: /var/lib/sandboxd }
  {{- end }}
  {{- if $isolate }}
  # workerd for the V8 jail, from this release's agent image, into a folder
  # of root's that only the runtime container mounts, read only: the root
  # helper reads its libraries (ldd) and copies it into each jail's base, so
  # it must come from no folder the agent can write. As root with no
  # capability at all: it writes only its own volume, whose top the kubelet
  # made root's. An agent image swapped in place leaves this copy as it is
  # until the pod is made again, as the runtime image's tools are.
  - name: workerd
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["/bin/sh", "-c"]
    args:
      - |
        set -eu
        install -m 0755 /usr/local/bin/workerd /opt/aerolvm-workerd/.workerd.new
        mv -f /opt/aerolvm-workerd/.workerd.new /opt/aerolvm-workerd/workerd
        chmod 0755 /opt/aerolvm-workerd
    securityContext:
      runAsUser: 0
      runAsNonRoot: false
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
    resources:
      requests: { cpu: 100m, memory: 128Mi }
      limits: { cpu: 100m, memory: 128Mi }
    volumeMounts:
      - { name: workerd, mountPath: /opt/aerolvm-workerd }
  {{- end }}
  {{- end }}
containers:
  - name: runtime
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm-runtime") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    # Privileged: it builds sandboxes (cgroups, namespaces, gVisor).
    # No liveness probe: restarting this container ends every sandbox.
    securityContext:
      privileged: true
    {{- if $split }}
    # Privilege mode split: the supervisor also runs the root helper (the
    # split-folders init container set the shared folders up). The mount
    # tools' user is made here, in this container's own files, when
    # external storage is on: the helper serves mounts only when that user
    # exists.
    command: ["/bin/sh", "-c"]
    args:
      - |
        set -eu
        {{- if $splitMounts }}
        if ! getent passwd aerolvm-mounts >/dev/null; then
          groupadd --system --gid 65530 aerolvm-mounts
          useradd --system --uid 65530 --gid 65530 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin aerolvm-mounts
        fi
        {{- end }}
        exec /usr/local/bin/aerolvm-supervisor
    {{- end }}
    resources:
      {{- toYaml $root.Values.worker.runtime.resources | nindent 6 }}
    env:
      {{- if $externalStorage }}
      # Sandboxes' external storage, unmounted when the pod ends (as netns,
      # F8), and the pid sandboxd checks a mount through: a mount is only
      # served once it shows here, where the sandbox is built (F13).
      - { name: SB_MOUNTS_DIR, value: /var/lib/sandboxd/mounts }
      - { name: SB_RUNTIME_PID_FILE, value: /run/aerolvm/runtime.pid }
      {{- end }}
      {{- if $cluster }}
      # sandboxd's ownership lease (C7). When it runs out the supervisor
      # freezes the sandboxes it fences, even with sandboxd down; that is
      # what lets a machine the operator says is gone fail over at its
      # lease limit instead of after the grace (C19).
      - { name: SB_OWNERSHIP_LEASE_FILE, value: /run/aerolvm/ownership-lease }
      {{- end }}
      {{- if $isolate }}
      # The V8 jail's mounts, unmounted when the pod ends (as netns, F8).
      - { name: SB_ISOLATE_JAIL_DIR, value: {{ $jailBase }} }
      {{- end }}
      {{- if $split }}
      # The root helper (privilege mode split; internal/supervisor
      # helper.go). The supervisor runs it only from a copy of what the
      # agent stages, signed by a release key built into the supervisor,
      # and passes it the socket. The folders the agent opens (the socket's,
      # ready sockets, task output) are on the shared folder; its others
      # are its own, in this container, where the agent cannot reach.
      - { name: SB_ROOTD_STAGE_DIR, value: /run/aerolvm-rootd-stage }
      # The sandboxes' cgroup parent, which the supervisor writes, goes to
      # a folder of this container's that the agent reads only: no root
      # process here writes in a folder the agent can write.
      - { name: SB_CGROUP_PARENT_FILE, value: /run/aerolvm-runtime/cgroup-parent }
      - { name: SB_ROOTD_SOCKET, value: /run/aerolvm-rootd/shared/sock/root.sock }
      - { name: SB_ROOTD_SOCKET_GROUP, value: "65531" }
      - { name: SB_ROOTD_AGENT_UID, value: "65531" }
      - { name: SB_ROOTD_READY_DIR, value: /run/aerolvm-rootd/shared/ready }
      - { name: SB_ROOTD_FIFO_DIR, value: /run/aerolvm-rootd/shared/fifo }
      # toolboxd comes from the agent's image, which matches the agent's
      # version: the helper keeps a copy of its own and specs bind that.
      - { name: SB_ROOTD_TOOLBOX_SOURCE, value: /opt/aerolvm/toolbox/toolboxd }
      {{- if $splitMounts }}
      - { name: SB_ROOTD_MOUNT_USER, value: aerolvm-mounts }
      {{- end }}
      - { name: SB_CONTAINERD_CNI_PLUGIN_DIR, value: /opt/aerolvm/cni }
      # Settings sandboxd reads too, with the same value: the helper checks
      # what the agent asks for against its own copy.
      - { name: SB_MOUNTS_CRED_DIR, value: /run/aerolvm-rootd/shared/agent }
      - { name: SB_MOUNTS_ROOT, value: /var/lib/sandboxd/mounts }
      - { name: SB_DB_PATH, value: /var/lib/sandboxd/state.db }
      - { name: SB_CONTAINERD_SOCKET, value: /run/containerd/containerd.sock }
      - { name: SB_CONTAINERD_NAMESPACE, value: aerolvm }
      - { name: SB_ENABLE_NETWORK_RULES, value: "true" }
      - { name: SB_EGRESS_GATEWAY_USER, value: "65532" }
      # The helper takes gVisor checkpoints for moves only with this on in
      # its own environment (M1 PR 13).
      - { name: SB_GVISOR_CHECKPOINT_MOVES, value: {{ $moves | quote }} }
      {{- if $wasm }}
      # WASM hosts (C14), as on a VM: the helper starts each worker and
      # resident host as the worker user and serves its socket in a folder
      # of its own on the shared folder, which only root and the agent's
      # group can enter. The compile cache is the agent's, in the agent's
      # own folder there (the state volume is not mounted here); the helper
      # hands each host its cache open.
      - { name: SB_ENABLE_WASM, value: "true" }
      - { name: SB_ROOTD_WASM_SOCKET_DIR, value: /run/aerolvm-rootd/shared/wasm }
      - { name: SB_WASM_COMPILE_CACHE_DIR, value: /run/aerolvm-rootd/shared/agent/wasm-compile }
      {{- end }}
      {{- if $isolate }}
      # V8 groups, as on a VM: the helper builds each group's jail in the
      # jail base and runs workerd in it, never unjailed. workerd is the copy
      # the workerd init container made.
      - { name: SB_ENABLE_ISOLATE, value: "true" }
      - { name: SB_ISOLATE_USE_JAIL, value: "true" }
      - { name: SB_ISOLATE_JAIL_CHROOT_BASE, value: {{ $jailBase }} }
      - { name: SB_ISOLATE_JAIL_UID, value: {{ include "aerolvm.isolateJailUID" $root | quote }} }
      - { name: SB_ISOLATE_JAIL_GID, value: {{ include "aerolvm.isolateJailUID" $root | quote }} }
      - { name: SB_ISOLATE_WORKERD_PATH, value: /opt/aerolvm-workerd/workerd }
      {{- end }}
      {{- if $root.Values.edge.enabled }}
      - { name: SB_ENABLE_CADDY, value: "true" }
      - { name: SB_SANDBOX_NODE_INGRESS, value: "false" }
      {{- else }}
      - { name: SB_ENABLE_CADDY, value: "false" }
      {{- end }}
      {{- if ($root.Values.enterprise | default dict).enabled }}
      - { name: SB_ENTERPRISE_MODE, value: "true" }
      {{- end }}
      {{- with include "aerolvm.egressRangeEnv" $root | trim }}{{ . | nindent 6 }}{{ end }}
      {{- range $k, $v := $root.Values.worker.extraEnv }}
      - { name: {{ $k }}, value: {{ $v | quote }} }
      {{- end }}
      {{- end }}
    volumeMounts:
      - { name: containerd, mountPath: /var/lib/containerd }
      {{- if $split }}
      # Privilege mode split: every folder the agent writes is read only
      # here (its run folder, where it writes the ownership lease the
      # supervisor reads, and the folder it copies toolboxd to), or not
      # mounted at all (its state volume). The one exception is the shared
      # folder below, whose top is root's: the agent writes only in its own
      # folder there, which root never writes in.
      - { name: run-containerd, mountPath: /run/containerd }
      - { name: run-aerolvm, mountPath: /run/aerolvm, readOnly: true }
      - { name: run-runtime, mountPath: /run/aerolvm-runtime }
      - { name: toolbox, mountPath: /opt/aerolvm/toolbox, readOnly: true }
      {{- else }}
      - { name: state, mountPath: /var/lib/sandboxd }
      - { name: run-containerd, mountPath: /run/containerd }
      - { name: run-aerolvm, mountPath: /run/aerolvm }
      - { name: run-sandboxd, mountPath: /run/sandboxd }
      - { name: toolbox, mountPath: /opt/aerolvm/toolbox }
      {{- end }}
      {{- if $split }}
      # The helper's socket, ready sockets and task output, which the agent
      # opens, and the agent's own run folder, on one filesystem: the
      # helper links each ready socket the agent makes, and a link cannot
      # cross mounts. The folder the agent stages the helper in, read here
      # only. The CNI plugins' address records, which outlive a helper
      # restart (one lost would give a running sandbox's address again).
      # Namespaces and mounts the helper makes stay in this container's
      # own mounts: no two-way propagation, so none reaches the machine.
      - { name: rootd-shared, mountPath: /run/aerolvm-rootd/shared }
      - { name: rootd-stage, mountPath: /run/aerolvm-rootd-stage, readOnly: true }
      - { name: cni-state, mountPath: /var/lib/cni }
      # The helper's gVisor moves: a checkpoint or a staged bundle is about
      # a sandbox's memory in size, so it goes on the sandboxes' own disk,
      # where the agent's disk floor counts it, not on this container's.
      # A folder of containerd's volume, root's alone (split-folders).
      - { name: containerd, mountPath: /var/lib/aerolvm-rootd/moves, subPath: aerolvm-rootd-moves }
      # The supervisor's own folder: the verified copies of the helper it
      # runs, and the version of the one that ran last, which no older
      # helper may undercut. On a volume of its own, root's alone
      # (split-folders) and mounted by no other container, so it outlives
      # a restart of this container, which forgets the rest, and ends with
      # the pod (internal/rootswap floor.go).
      - { name: supervisor-state, mountPath: /var/lib/aerolvm-supervisor }
      {{- if $wasm }}
      # The WASM workers' audit spill root, the one folder of the agent's
      # state volume mounted here (#2273), at the path sandboxd uses: the
      # helper opens each worker's folder in it with no link followed, and
      # only while the root is the agent's alone and the folder the
      # agent's, in the workers' group (internal/rootd openSpillFolder).
      # The drain then moves a segment into the audit folder with one
      # rename, on the agent's side, where both are one volume. The
      # spill-root init container made it, as the agent.
      - { name: state, mountPath: /var/lib/sandboxd/audit/wasm-spill, subPath: audit/wasm-spill }
      {{- end }}
      {{- else }}
      # The network namespaces the agent makes, where containerd starts
      # sandboxes in them. Bidirectional, so the supervisor's unmount
      # when the pod ends reaches the machine; left mounted there, they
      # keep the pod in Terminating (finding F8).
      - { name: netns, mountPath: /run/netns, mountPropagation: Bidirectional }
      {{- end }}
      {{- if and $isolate $split }}
      # The V8 jail's chroots, which the root helper makes here. Each
      # group's run folder is a tmpfs the helper mounts; the agent writes
      # workerd's config and binds its sockets there, so the mount must
      # reach the agent: two-way, the one such mount of a split pod, from
      # this container only (the agent's side takes mounts in, never sends
      # them). That puts the jails' mounts in the machine's mount table,
      # and the supervisor unmounts them when the pod ends (as netns, F8).
      - { name: isolate-jail, mountPath: {{ $jailBase }}, mountPropagation: Bidirectional }
      # workerd, read only: the workerd init container's copy.
      - { name: workerd, mountPath: /opt/aerolvm-workerd, readOnly: true }
      {{- else if $isolate }}
      # The V8 jail's chroots, here only to unmount their tmpfs mounts
      # when the pod ends.
      - { name: isolate-jail, mountPath: /var/lib/sandboxd/isolate-jail, mountPropagation: Bidirectional }
      {{- end }}
      {{- if $externalStorage }}
      # Sandboxes' external storage (FUSE and NFS): the agent's mount
      # helpers mount below it, and runsc binds it into the sandbox. A
      # mount reaches this container only through two-way propagation on
      # both sides; without it the sandbox got the empty folder underneath
      # and wrote to local disk (finding F13).
      - { name: mounts, mountPath: /var/lib/sandboxd/mounts, mountPropagation: Bidirectional }
      {{- end }}
  - name: agent
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    securityContext:
      {{- if $split }}
      # Privilege mode split (plans/security-gaps-m1-m4.md §3.3): no rights
      # at all. 65531 is the agent's own uid: the root helper lets in only
      # that uid, and refuses 65532, which edge, egress and the operator
      # share (review H3). Writes go to its volumes alone.
      runAsUser: 65531
      runAsGroup: 65531
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
      {{- else }}
      privileged: true
      {{- end }}
    command: ["/bin/bash", "-c"]
    args:
      - |
        set -eu
        {{- if $split }}
        # The cgroup the runtime container set up for sandboxes, in its
        # folder this container reads only. containerd is reached only
        # through the root helper's socket.
        for _ in $(seq 1 120); do
          [ -s /run/aerolvm-runtime/cgroup-parent ] && break
          sleep 1
        done
        [ -s /run/aerolvm-runtime/cgroup-parent ] || { echo "agent: the runtime container did not start" >&2; exit 1; }
        SB_CONTAINERD_CGROUP_PARENT="$(cat /run/aerolvm-runtime/cgroup-parent)"
        export SB_CONTAINERD_CGROUP_PARENT
        # The root helper from this image, staged for the runtime
        # container's supervisor. It runs a helper only when a release
        # key built into it signed the helper, and never an older one
        # (internal/rootswap): what is staged here is trusted by nothing.
        # Each file is written whole under another name, then renamed.
        stage=/run/aerolvm-rootd-stage
        for f in aerolvm-rootd aerolvm-rootd.sig aerolvm-rootd.manifest; do
          [ -f "/opt/aerolvm/rootd/$f" ] || { echo "agent: privilege mode split needs a signed root helper, and this image has no /opt/aerolvm/rootd/$f" >&2; exit 1; }
          cp "/opt/aerolvm/rootd/$f" "$stage/.$f.new"
        done
        for f in aerolvm-rootd aerolvm-rootd.sig aerolvm-rootd.manifest; do
          mv -f "$stage/.$f.new" "$stage/$f"
        done
        {{- else }}
        # The runtime container's containerd socket and the cgroup it
        # set up for sandboxes, both on shared folders.
        for _ in $(seq 1 120); do
          [ -S /run/containerd/containerd.sock ] && [ -s /run/aerolvm/cgroup-parent ] && break
          sleep 1
        done
        [ -s /run/aerolvm/cgroup-parent ] || { echo "agent: the runtime container did not start" >&2; exit 1; }
        SB_CONTAINERD_CGROUP_PARENT="$(cat /run/aerolvm/cgroup-parent)"
        export SB_CONTAINERD_CGROUP_PARENT
        {{- end }}
        # containerd bind-mounts toolboxd into each sandbox from the
        # runtime container, so it must be on a shared folder. Replaced
        # by rename: running sandboxes keep the copy they started with.
        cp /usr/local/bin/toolboxd /opt/aerolvm/toolbox/.toolboxd.new
        mv -f /opt/aerolvm/toolbox/.toolboxd.new /opt/aerolvm/toolbox/toolboxd
        {{- if $split }}
        # /run/sandboxd is the volume's own folder, root's; only this
        # container mounts it in split.
        mkdir -p /var/lib/sandboxd/mounts
        chmod 0700 /var/lib/sandboxd/mounts
        {{- else }}
        mkdir -p /var/lib/sandboxd/mounts /run/sandboxd
        chmod 0700 /var/lib/sandboxd/mounts /run/sandboxd
        {{- if $root.Values.edge.enabled }}
        # Caddy's admin socket folder, open to everyone as the kubelet
        # makes an emptyDir: Caddy's, and closed to every other user, before
        # sandboxd starts a WASM worker in this container. Owner first:
        # Caddy may be making its socket there now.
        chown 65532:65532 {{ include "aerolvm.caddyAdminDir" $root }}
        chmod 0750 {{ include "aerolvm.caddyAdminDir" $root }}
        {{- end }}
        {{- end }}
        {{- if $root.Values.edge.enabled }}
        # Caddy's admin API first, as systemd orders the two on a VM:
        # sandboxd sets caddy-l4 up on :443 when it starts, and after a
        # failure tries again only on the first TCP exposure, so an
        # install that exposes only HTTP ports would never serve :443
        # (finding F15).
        for _ in $(seq 1 60); do
          {{ include "aerolvm.caddyAdminUp" $root }} && break
          sleep 1
        done
        {{- end }}
        {{- if $cluster }}
        # This node's settings and the cluster files its setup container
        # wrote (join --files-only, F14), loaded as systemd loads them on
        # a VM.
        # The pod's own settings beat both files, as sandboxd's own loader
        # has it: the operator sets some per start (a server's gossip
        # address is its pod IP now, where cluster.env keeps its DNS name).
        pod_env="$(export -p)"
        set -a
        . /etc/sandboxd/sandboxd.env
        [ -s /etc/sandboxd/cluster.env ] && . /etc/sandboxd/cluster.env
        set +a
        eval "$pod_env"
        {{- end }}
        exec sandboxd
    env:
      {{- if and $cluster $root.Values.cluster.agentSandboxAPI.enabled }}
      {{- /* Workers report their sandboxes' run state for the agent-sandbox
      API (C17). */}}
      {{- include "aerolvm.agentSandboxEnv" $root | nindent 6 }}
      # The API's warm pools keep sandboxes ready in this pool (C17). Depth
      # 0 parks only what is configured (those pools and /v1 warm pools),
      # never every image a worker has seen.
      - { name: SB_CONTAINERD_POOL_ENABLED, value: "true" }
      - { name: SB_CONTAINERD_POOL_DEPTH, value: "0" }
      {{- end }}
      {{- /* In cluster mode a worker holds no admin token: its join gives
      it only the token's fingerprint, to check callers with. */}}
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
      {{- /* A remote cell's proxy: the setup container copies it, for the
      join. */}}
      {{- with include "aerolvm.remoteProxyEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- if $cluster }}
      # Written after each ownership answer from the leader, for the
      # runtime container's supervisor (C7, C19).
      - { name: SB_OWNERSHIP_LEASE_FILE, value: /run/aerolvm/ownership-lease }
      {{- end }}
      - { name: SB_API_HOST, value: "0.0.0.0" }
      - { name: SB_API_PORT, value: "21212" }
      - { name: SB_DB_PATH, value: /var/lib/sandboxd/state.db }
      - { name: SB_TOOLBOX_BINARY_PATH, value: /opt/aerolvm/toolbox/toolboxd }
      - { name: SB_TOOLBOX_MOUNT_PATH, value: /usr/local/bin/toolboxd }
      - { name: SB_TOOLBOX_PORT, value: "2280" }
      {{- with $root.Values.worker.registryCA.existingConfigMap }}
      # worker.registryCA: Go reads the CAs in these folders beside the
      # image's own bundle, so image pulls trust the registry's CA.
      - { name: SSL_CERT_DIR, value: "/etc/ssl/certs:/etc/aerolvm/registry-ca" }
      {{- end }}
      - { name: SB_ENABLE_NETWORK_RULES, value: "true" }
      - { name: SB_MOUNTS_ROOT, value: /var/lib/sandboxd/mounts }
      {{- if $split }}
      # Privilege mode split: sandboxd's run folder, where it makes each
      # sandbox's ready socket, sits on the folder it shares with the root
      # helper, which links the socket into a folder of its own (a link
      # stays on one filesystem). The helper is reached on its socket
      # there, and containerd through it.
      - { name: SB_MOUNTS_CRED_DIR, value: /run/aerolvm-rootd/shared/agent }
      - { name: SB_PRIVILEGE_MODE, value: split }
      - { name: SB_ROOTD_SOCKET, value: /run/aerolvm-rootd/shared/sock/root.sock }
      # The disk floor reads the sandbox volume's free space through an
      # empty folder on it: containerd's root is not mounted here.
      - { name: SB_DISK_FLOOR_PATH, value: /var/lib/aerolvm-disk }
      # The egress gateway's control socket, in the egress container's
      # own folder, which this container reads only.
      - { name: SB_EGRESS_GATEWAY_SOCKET, value: /run/aerolvm-egress/egress-gateway.sock }
      {{- else }}
      - { name: SB_MOUNTS_CRED_DIR, value: /run/sandboxd }
      # Where the runtime container writes the sandboxes' cgroup parent
      # each time it starts. A restart of the runtime container alone
      # moves the parent; sandboxd reads this again on each new connection
      # to containerd and starts again to follow it. Split hears the same
      # from its root helper.
      - { name: SB_CONTAINERD_CGROUP_PARENT_FILE, value: /run/aerolvm/cgroup-parent }
      {{- end }}
      {{- if $externalStorage }}
      # The runtime container's pid: a create answers only once each
      # external mount shows there, where runsc builds the sandbox (F13).
      # Mount helpers run under the runtime container's group (the
      # containerd parent), so an agent restart leaves them serving.
      # Without it, sandboxd refuses every mount (501 mounts_unavailable).
      - { name: SB_MOUNTS_RUNTIME_PID_FILE, value: /run/aerolvm/runtime.pid }
      # rclone's write cache on the pod's state volume, not this
      # container's own disk, which the kubelet deletes after a restart
      # while the helper still writes there.
      - { name: RCLONE_CACHE_DIR, value: /var/lib/sandboxd/rclone-cache }
      {{- end }}
      - { name: SB_HOST_RUNTIMES, value: {{ include "aerolvm.workerRuntimes" $root | quote }} }
      {{- if $wasm }}
      # WASM workers start under the runtime container's sandboxes group
      # (SB_HOST_PROCESS_CGROUP_PARENT defaults to the containerd parent).
      - { name: SB_ENABLE_WASM, value: "true" }
      {{- if $split }}
      # Started by the root helper, which serves each one's socket here
      # (the runtime container's settings say why).
      - { name: SB_ROOTD_WASM_SOCKET_DIR, value: /run/aerolvm-rootd/shared/wasm }
      - { name: SB_WASM_COMPILE_CACHE_DIR, value: /run/aerolvm-rootd/shared/agent/wasm-compile }
      {{- end }}
      {{- end }}
      {{- if $isolate }}
      # workerd ships in this image; its group hosts and their jail's
      # cgroups go under the sandboxes group too. The jail's chroots are on
      # their own volume (isolate-jail, below), which outlives an agent
      # restart, so a host the next agent takes over still has its root.
      - { name: SB_ENABLE_ISOLATE, value: "true" }
      {{- if $split }}
      # In split the root helper builds the jails and runs workerd, always
      # jailed.
      - { name: SB_ISOLATE_USE_JAIL, value: "true" }
      {{- end }}
      - { name: SB_ISOLATE_JAIL_CHROOT_BASE, value: {{ $jailBase }} }
      # The user each jailed workerd runs as; adoption at a restart stops a
      # group recorded with another.
      - { name: SB_ISOLATE_JAIL_UID, value: {{ include "aerolvm.isolateJailUID" $root | quote }} }
      - { name: SB_ISOLATE_JAIL_GID, value: {{ include "aerolvm.isolateJailUID" $root | quote }} }
      {{- end }}
      {{- if $root.Values.worker.firecracker.enabled }}
      # The image's guest kernel; the templates, the jailer's chroots and
      # the run dir sit on the pod's volumes, so a VM the next agent takes
      # over keeps its files. Each VM runs as jailerUID.
      - { name: SB_ENABLE_FIRECRACKER, value: "true" }
      {{- if $nitro }}
      # The Nitro backend's own Firecracker (v1.18), jailer and EFI guest
      # kernel, which the image keeps apart from the KVM ones.
      - { name: SB_FIRECRACKER_BACKEND, value: nitro }
      - { name: SB_FIRECRACKER_NITRO_MODE, value: {{ $nitroMode | quote }} }
      - { name: SB_FIRECRACKER_BINARY, value: /opt/aerolvm/firecracker-nitro/firecracker }
      - { name: SB_JAILER_BINARY, value: /opt/aerolvm/firecracker-nitro/jailer }
      - { name: SB_FIRECRACKER_KERNEL, value: /opt/aerolvm/firecracker-nitro/bzImage }
      {{- if eq $nitroMode "confidential" }}
      # The measured guest every confidential VM boots: the EIF the
      # release publishes with its PCRs, in place of the kernel above.
      - { name: SB_FIRECRACKER_NITRO_EIF, value: /opt/aerolvm/firecracker-nitro/nitro-guest.eif }
      {{- end }}
      {{- if $parked }}
      # VMs booted ahead per image and shape; a create of one takes it.
      - { name: SB_FIRECRACKER_NITRO_PARKED_POOL, value: {{ toJson $parked | quote }} }
      {{- end }}
      {{- else }}
      - { name: SB_FIRECRACKER_KERNEL, value: /opt/aerolvm/firecracker/vmlinux }
      {{- if $root.Values.worker.firecracker.snapshotIOCgroup }}
      # A pause's, resume's and template build's file copies and hashes run
      # in a helper in a cgroup of its own, beside the VMs', not in this
      # container's.
      - { name: SB_FIRECRACKER_SNAPSHOT_IO_CGROUP, value: "true" }
      {{- end }}
      {{- end }}
      - { name: SB_JAILER_CHROOT_BASE, value: /var/lib/sandboxd/jailer }
      {{- include "aerolvm.checkJailerUID" $root }}
      - { name: SB_JAILER_UID, value: {{ include "aerolvm.jailerUID" $root | quote }} }
      - { name: SB_JAILER_GID, value: {{ include "aerolvm.jailerUID" $root | quote }} }
      {{- end }}
      {{- with include "aerolvm.firecrackerWarmPoolEnv" $root }}{{ . | nindent 6 }}{{ end }}
      # The runtime image's aerolvm-runsc restores a moved gVisor sandbox.
      - { name: SB_GVISOR_CHECKPOINT_MOVES, value: {{ $moves | quote }} }
      - { name: SB_CONTAINER_ENGINE, value: containerd }
      - { name: SB_CONTAINERD_SOCKET, value: /run/containerd/containerd.sock }
      - { name: SB_CONTAINERD_NAMESPACE, value: aerolvm }
      - { name: SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED, value: "true" }
      # No Docker in the pod (C2).
      - { name: SB_DOCKER_ENABLED, value: "false" }
      - { name: SB_DISK_FLOOR_RATIO, value: {{ $root.Values.worker.diskFloorRatio | quote }} }
      {{- with include "aerolvm.dbWALSizeLimitEnv" $root }}{{ . | nindent 6 }}{{ end }}
      - { name: SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT, value: {{ $root.Values.worker.blockPrivateByDefault | quote }} }
      # Per-owner usage counters on /v1/metrics (C20), read from each
      # sandbox's cgroup under SB_CONTAINERD_CGROUP_PARENT.
      - { name: SB_USAGE_METRICS_ENABLED, value: {{ $root.Values.worker.usageMetrics.enabled | quote }} }
      {{- include "aerolvm.egressRangeEnv" $root | nindent 6 }}
      # The egress container's user, by number (C6).
      - { name: SB_EGRESS_GATEWAY_USER, value: "65532" }
      # No Service publishes the host-port range (the gateways publish 443
      # and SSH), so a protocol=tcp expose answers with a URL that reaches
      # nothing from outside: refuse it, unless edge.exposeTCP opens it for
      # clients inside the cluster. http and tls go through 443.
      - { name: SB_EXPOSE_TCP, value: {{ ternary "true" "false" (and $root.Values.edge.enabled $root.Values.edge.exposeTCP) | quote }} }
      {{- if and $root.Values.edge.enabled $root.Values.edge.exposeTCP }}
      # Opened, the answer carries no public address: tcp://<domain> would
      # reach nothing. host_port alone says where, on the pod's address (#2072).
      - { name: SB_TCP_PUBLIC_URL, value: "false" }
      {{- end }}
      {{- with $root.Values.worker.defaultRuntime }}
      - { name: SB_CONTAINER_RUNTIME, value: {{ . | quote }} }
      {{- end }}
      {{- if $root.Values.edge.enabled }}
      # A domain install's settings (scripts/install.sh), with the
      # certificate from a file Caddy loads and sandboxd watches (C25).
      - { name: SB_ENABLE_CADDY, value: "true" }
      - { name: SB_DOMAIN, value: {{ $root.Values.edge.domain | quote }} }
      - { name: SB_PUBLIC_HOST, value: {{ $root.Values.edge.domain | quote }} }
      - { name: SB_CADDY_ADMIN_URL, value: "unix://{{ include "aerolvm.caddyAdminSocket" $root }}" }
      - { name: SB_CADDY_SERVER_ID, value: srv0 }
      - { name: SB_L4_TLS_LISTEN, value: ":443" }
      - { name: SB_L4_TLS_FALLBACK, value: "127.0.0.1:8443" }
      - { name: SB_TLS_CERT_WATCH_FILE, value: /etc/aerolvm/tls/tls.crt }
      # The internet reaches 443 through the edge Service, and
      # so does a sandbox's traffic to the public name; the pod's own
      # ports stay closed to sandboxes (C24).
      - { name: SB_SANDBOX_NODE_INGRESS, value: "false" }
      {{- else }}
      - { name: SB_ENABLE_CADDY, value: "false" }
      {{- end }}
      {{- with include "aerolvm.identityEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.gatewayRootEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- range $k, $v := $root.Values.worker.extraEnv }}
      - { name: {{ $k }}, value: {{ $v | quote }} }
      {{- end }}
    ports:
      - { name: api, containerPort: 21212 }
    # Ready while sandboxd can serve (C1). No liveness probe: a
    # restart of this container is safe but never needed for health.
    readinessProbe:
      httpGet: { path: /ready, port: api }
      periodSeconds: 5
    resources:
      {{- toYaml $root.Values.worker.agent.resources | nindent 6 }}
    volumeMounts:
      {{- if $split }}
      # Privilege mode split: no containerd root, no containerd socket, no
      # network namespace folder. The root helper reads an image's users
      # (ResolveImageUser) and makes namespaces; containerd is reached
      # through the helper's gate. Of containerd's volume, one empty folder,
      # read only, so the disk floor can see how full it is.
      - { name: containerd, mountPath: /var/lib/aerolvm-disk, subPath: aerolvm-disk-floor, readOnly: true }
      - { name: state, mountPath: /var/lib/sandboxd }
      {{- else }}
      # containerd's root too: containerd's client library, inside
      # sandboxd, mounts an image's snapshot to read its users (S2).
      - { name: containerd, mountPath: /var/lib/containerd }
      - { name: state, mountPath: /var/lib/sandboxd }
      - { name: run-containerd, mountPath: /run/containerd }
      {{- end }}
      - { name: run-aerolvm, mountPath: /run/aerolvm }
      - { name: run-sandboxd, mountPath: /run/sandboxd }
      - { name: toolbox, mountPath: /opt/aerolvm/toolbox }
      {{- if $root.Values.worker.registryCA.existingConfigMap }}
      - { name: registry-ca, mountPath: /etc/aerolvm/registry-ca, readOnly: true }
      {{- end }}
      {{- if $cluster }}
      - { name: etc, mountPath: /etc/sandboxd }
      {{- end }}
      {{- with include "aerolvm.identityFileMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.gatewayRootMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- if $split }}
      # The folder sandboxd shares with the root helper (the helper's
      # socket, ready sockets, task output), the folder it stages the
      # helper in, and a writable /tmp: its own disk is read only. The
      # runtime container's folder for the cgroup parent, and the egress
      # container's for its control socket, read only: a socket on a
      # read-only mount can still be dialed.
      - { name: rootd-shared, mountPath: /run/aerolvm-rootd/shared }
      - { name: rootd-stage, mountPath: /run/aerolvm-rootd-stage }
      - { name: tmp, mountPath: /tmp }
      - { name: run-runtime, mountPath: /run/aerolvm-runtime, readOnly: true }
      - { name: run-egress, mountPath: /run/aerolvm-egress, readOnly: true }
      # The machine's cgroup tree, read only: sandboxd sizes its capacity
      # from the sandboxes' cgroup and reads each one's usage (C7, C20).
      # Its own cgroup namespace shows only its own group. It cannot
      # write here (cgroup files are root's), and changes go through the
      # helper, which writes each sandbox's settings.
      - { name: host-cgroup, mountPath: /sys/fs/cgroup, readOnly: true }
      {{- else }}
      # The CNI host-local plugin's record of the addresses it gave
      # out. In the container's own filesystem it was lost on an agent
      # restart, and the next warm slot got a running sandbox's
      # address again, cutting that sandbox off (found on kind).
      - { name: cni-state, mountPath: /var/lib/cni }
      # Kubernetes allows Bidirectional only in privileged containers.
      - { name: netns, mountPath: /run/netns, mountPropagation: Bidirectional }
      {{- end }}
      {{- if and $isolate $split }}
      # The V8 jail's chroots, which the root helper makes: read only, and
      # the top is root's. Each group's run folder is the helper's tmpfs,
      # owned by this container's user, where it writes workerd's config
      # and binds the sockets workerd dials. HostToContainer takes those
      # mounts in from the runtime container, a restarted agent's too, so it
      # takes a running group over (C14); it sends none out.
      - { name: isolate-jail, mountPath: {{ $jailBase }}, readOnly: true, mountPropagation: HostToContainer }
      {{- else if $isolate }}
      # The V8 jail's chroots. Each group's run and tmp folders get a
      # tmpfs; Bidirectional, so a restarted agent finds them and takes
      # the group over (C14) as it would on a VM.
      - { name: isolate-jail, mountPath: /var/lib/sandboxd/isolate-jail, mountPropagation: Bidirectional }
      {{- end }}
      {{- if $externalStorage }}
      # Sandboxes' external storage: the mount helpers mount below it.
      # Bidirectional, so each mount reaches the runtime container, where
      # runsc binds it into the sandbox (finding F13), and a restarted
      # agent still sees the mounts its helpers keep serving.
      - { name: mounts, mountPath: /var/lib/sandboxd/mounts, mountPropagation: Bidirectional }
      {{- end }}
      {{- if $root.Values.edge.enabled }}
      # The certificate alone, to see it change: sandboxd never
      # needs the key.
      - { name: edge-cert, mountPath: /etc/aerolvm/tls, readOnly: true }
      # Caddy's admin socket. sandboxd only connects to it, which a
      # read-only mount allows. In split, split-folders (root) has set the
      # folder, so the agent mounts it read only: no root process writes in
      # a folder the agent writes. In single the agent sets it itself.
      - { name: caddy-admin, mountPath: {{ include "aerolvm.caddyAdminDir" $root }}{{ if $split }}, readOnly: true{{ end }} }
      {{- end }}
  {{- if $root.Values.edge.enabled }}
  - name: edge
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm-edge") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    # AerolVM's Caddy for sandbox links and the API over HTTPS. Its
    # own container, so a sandboxd restart never cuts an open
    # connection. Non-root, no rights, read-only root disk.
    args: ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
    # The Caddyfile takes its admin address from this (edge-config.yaml).
    env:
      - { name: AEROL_CADDY_ADMIN, value: {{ include "aerolvm.caddyAdminListen" $root | quote }} }
    securityContext:
      runAsUser: 65532
      runAsGroup: 65532
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    ports:
      - { name: https, containerPort: 443 }
    resources:
      {{- toYaml $root.Values.edge.resources | nindent 6 }}
    volumeMounts:
      - { name: edge-config, mountPath: /etc/caddy, readOnly: true }
      - { name: edge-tls, mountPath: /etc/aerolvm/tls, readOnly: true }
      - { name: edge-data, mountPath: /data }
      - { name: edge-state, mountPath: /config }
      - { name: caddy-admin, mountPath: {{ include "aerolvm.caddyAdminDir" $root }} }
      {{- with include "aerolvm.publicSocketMount" $root }}{{ . | nindent 6 }}{{ end }}
  {{- end }}
  - name: egress
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    # The hostname-filtering gateway without systemd (C6): its own
    # process in the pod's network, as uid 65532 with two rights. A
    # container that starts as that user would get neither: Kubernetes
    # puts added capabilities in the bounding set only, never ambient.
    # So it starts as root with just enough to hand itself over, and
    # setpriv drops to 65532 keeping exactly NET_ADMIN and
    # NET_BIND_SERVICE, as the systemd unit's AmbientCapabilities does.
    command:
      - setpriv
      - --reuid=65532
      - --regid=65532
      - --clear-groups
      - --inh-caps=-all,+net_admin,+net_bind_service
      - --ambient-caps=-all,+net_admin,+net_bind_service
      - --bounding-set=-all,+net_admin,+net_bind_service
      - /usr/local/bin/sandboxd
      - egress-gateway
    env:
      - { name: SB_EGRESS_PEER_CGROUP, value: none }
      {{- if $split }}
      # sandboxd's uid in privilege mode split: only it may use the
      # gateway's control socket (root is no longer sandboxd). The socket
      # is made in this container's own folder: the agent writes
      # /run/aerolvm, and the gateway makes the socket and sets its mode
      # by name. The gateway refuses a folder another user can write.
      - { name: SB_EGRESS_PEER_UIDS, value: "65531" }
      - { name: SB_EGRESS_GATEWAY_SOCKET, value: /run/aerolvm-egress/egress-gateway.sock }
      {{- end }}
      - { name: SB_EGRESS_STATE_DIR, value: /var/lib/aerolvm-egress }
      # The gateway dials for sandboxes itself, so it must refuse the
      # same addresses sandboxd's firewall does (C24).
      {{- include "aerolvm.egressRangeEnv" $root | nindent 6 }}
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
        add: ["NET_ADMIN", "NET_BIND_SERVICE", "SETUID", "SETGID", "SETPCAP"]
    resources:
      {{- toYaml $root.Values.worker.egress.resources | nindent 6 }}
    volumeMounts:
      {{- if $split }}
      # sandboxd's executable-lookup socket, dialed here only; and the
      # folder for the control socket, which split-folders gave to 65532.
      - { name: run-aerolvm, mountPath: /run/aerolvm, readOnly: true }
      - { name: run-egress, mountPath: /run/aerolvm-egress }
      {{- else }}
      - { name: run-aerolvm, mountPath: /run/aerolvm }
      {{- end }}
      - { name: egress-state, mountPath: /var/lib/aerolvm-egress }
volumes:
  {{- with include "aerolvm.identityFileVolume" $root }}{{ . | nindent 2 }}{{ end }}
  {{- with include "aerolvm.gatewayRootVolume" $root }}{{ . | nindent 2 }}{{ end }}
  {{- with include "aerolvm.auditVolume" $root }}{{ . | nindent 2 }}{{ end }}
  - name: containerd
    {{- toYaml $root.Values.worker.containerdVolume | nindent 4 }}
  - name: state
    {{- toYaml $root.Values.worker.stateVolume | nindent 4 }}
  - { name: run-containerd, emptyDir: {} }
  - { name: run-aerolvm, emptyDir: {} }
  - { name: run-sandboxd, emptyDir: {} }
  - { name: toolbox, emptyDir: {} }
  {{- with $root.Values.worker.registryCA.existingConfigMap }}
  # Only the CA key: anything else the ConfigMap holds stays out.
  - name: registry-ca
    configMap:
      name: {{ . }}
      items:
        - { key: {{ $root.Values.worker.registryCA.key | default "ca.crt" | quote }}, path: registry-ca.crt }
  {{- end }}
  - { name: cni-state, emptyDir: {} }
  {{- if $split }}
  - { name: rootd-shared, emptyDir: {} }
  - { name: run-runtime, emptyDir: {} }
  - { name: rootd-stage, emptyDir: {} }
  - { name: supervisor-state, emptyDir: {} }
  - { name: tmp, emptyDir: {} }
  - { name: run-egress, emptyDir: {} }
  - name: host-cgroup
    hostPath: { path: /sys/fs/cgroup, type: Directory }
  {{- else }}
  - { name: netns, emptyDir: {} }
  {{- end }}
  {{- if $externalStorage }}
  - { name: mounts, emptyDir: {} }
  {{- end }}
  {{- if $isolate }}
  - { name: isolate-jail, emptyDir: {} }
  {{- if $split }}
  - { name: workerd, emptyDir: {} }
  {{- end }}
  {{- end }}
  - { name: egress-state, emptyDir: {} }
  {{- if $cluster }}
  # /etc/sandboxd: the node's settings and cluster files, written by the
  # setup container the operator adds.
  - { name: etc, emptyDir: {} }
  {{- end }}
  {{- if $root.Values.edge.enabled }}
  - name: edge-config
    configMap:
      name: {{ include "aerolvm.name" $root }}-edge
  # Mounted by key, so a Secret that gains other keys (a DNS token)
  # never reaches a pod; aerolvm k8s verify checks this (C25).
  - name: edge-tls
    secret:
      secretName: {{ include "aerolvm.edgeTLSSecret" $root }}
      items:
        - { key: tls.crt, path: tls.crt }
        - { key: tls.key, path: tls.key }
  - name: edge-cert
    secret:
      secretName: {{ include "aerolvm.edgeTLSSecret" $root }}
      items:
        - { key: tls.crt, path: tls.crt }
  - { name: edge-data, emptyDir: {} }
  - { name: edge-state, emptyDir: {} }
  # Caddy's admin socket (aerolvm.caddyAdminDir): the edge and the agent
  # mount it, no other container.
  - { name: caddy-admin, emptyDir: {} }
  {{- end }}
{{- end -}}
