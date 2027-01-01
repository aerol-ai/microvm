{{- /*
Server and gateway pods (plans/kubernetes-v2-architecture.md §7.1, §7.2):
sandboxd alone (and, on a gateway, the edge), under `restricted` pod
security: uid 65532, no capabilities, no privilege escalation, a read-only
root disk (C5, measured on kind with integration-tests/k8s/c5.sh). They hold
no Kubernetes API rights. The operator stamps each pod: its name, zone,
volume (a server's disk), settings and the setup container that writes its
cluster files (init or join --files-only, F14).
*/ -}}
{{- /* The install's default runtime, the SB_CONTAINER_RUNTIME its workers
get: pod mode's (worker.defaultRuntime, else gvisor when mapped, else the
one runtime), or worker.defaultRuntime, which worker.extraEnv overrides as
it does on the worker. Empty: sandboxd's own default, docker, on every
node alike. */ -}}
{{- define "aerolvm.installDefaultRuntime" -}}
{{- if eq (include "aerolvm.installMode" .) "pod" -}}
{{- include "aerolvm.podDefaultRuntime" . -}}
{{- else -}}
{{- $extra := .Values.worker.extraEnv | default dict -}}
{{- toString (index $extra "SB_CONTAINER_RUNTIME" | default .Values.worker.defaultRuntime | default "") | trim -}}
{{- end -}}
{{- end -}}

{{- define "aerolvm.controlPodSpec" -}}
{{- $root := .root -}}
{{- $role := .role -}}
{{- $gateway := eq $role "gateway" -}}
{{- $edge := and $gateway $root.Values.edge.enabled -}}
{{- $kubeAPI := $root.Values.cluster.agentSandboxAPI.enabled -}}
{{- $signer := and $gateway (include "aerolvm.remoteCell" $root) -}}
{{- if $signer }}
# A remote cell's gateway keeps its token signing state in one Secret
# (gateway-signer.yaml), through its own service account. The account's
# token reaches the agent container only (the gateway-api-token volume),
# not the edge or setup containers, which have no use for it.
serviceAccountName: {{ $root.Values.cluster.name }}-gateway
automountServiceAccountToken: false
{{- $anti := $root.Values.cluster.gateways.workerAntiAffinity | default "preferred" }}
{{- if not (has $anti (list "preferred" "required" "none")) }}
{{- fail (printf "cluster.gateways.workerAntiAffinity is preferred, required or none, got %q" $anti) }}
{{- end }}
{{- if ne $anti "none" }}
{{- $terms := list (dict "topologyKey" "kubernetes.io/hostname" "namespaces" (uniq (list $root.Release.Namespace $root.Values.cluster.workerNamespace)) "labelSelector" (dict "matchLabels" (dict "aerolvm.io/cluster" $root.Values.cluster.name "app.kubernetes.io/component" "worker"))) }}
{{- if eq $root.Values.install.mode "pod" }}
{{- /* In pod mode each sandbox is a pod of its own, in the sandbox namespace, with no cluster label (internal/runtime/kubepod podspec.go). */}}
{{- $terms = append $terms (dict "topologyKey" "kubernetes.io/hostname" "namespaces" (list $root.Values.podMode.sandboxNamespace) "labelSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" "aerolvm" "app.kubernetes.io/component" "sandbox"))) }}
{{- end }}
# Not on a machine that runs sandboxes (a worker's, and in pod mode a
# sandbox pod's): the account's token on this machine reaches the signing
# keys. Separate node pools for gateways and workers make it certain
# (cluster.gateways.nodeSelector).
affinity:
  podAntiAffinity:
    {{- if eq $anti "required" }}
    requiredDuringSchedulingIgnoredDuringExecution:
      {{- toYaml $terms | nindent 6 }}
    {{- else }}
    preferredDuringSchedulingIgnoredDuringExecution:
      {{- range $terms }}
      - weight: 100
        podAffinityTerm:
          {{- toYaml . | nindent 10 }}
      {{- end }}
    {{- end }}
{{- end }}
{{- else if and $gateway $kubeAPI }}
# The agent-sandbox API (C17) asks Kubernetes who may do what
# (SubjectAccessReview) and reads the front-proxy CA: the one Kubernetes
# right a gateway holds, through its own service account.
serviceAccountName: {{ $root.Values.cluster.name }}-gateway
automountServiceAccountToken: true
{{- else }}
{{- with include "aerolvm.nodeServiceAccountName" $root }}
# The audit store's credentials (IRSA): no Kubernetes rights, and no
# Kubernetes API token in the pod.
serviceAccountName: {{ . }}
{{- end }}
automountServiceAccountToken: false
{{- end }}
enableServiceLinks: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: { type: RuntimeDefault }
  {{- if $edge }}
  # The edge binds 443 as a non-root user: a namespaced sysctl
  # Kubernetes counts as safe, allowed under `restricted`.
  sysctls:
    - { name: net.ipv4.ip_unprivileged_port_start, value: "0" }
  {{- end }}
# A server hands off Raft leadership and a gateway drains on SIGTERM (C8).
terminationGracePeriodSeconds: 45
containers:
  - name: agent
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    command: ["/bin/bash", "-c"]
    args:
      - |
        set -eu
        # This node's settings and the cluster files its setup container
        # wrote, loaded as systemd loads them on a VM.
        # The pod's own settings beat both files, as sandboxd's own loader
        # has it: the operator sets some per start (a server's gossip
        # address is its pod IP now, where cluster.env keeps its DNS name).
        pod_env="$(export -p)"
        set -a
        . /etc/sandboxd/sandboxd.env
        [ -s /etc/sandboxd/cluster.env ] && . /etc/sandboxd/cluster.env
        set +a
        eval "$pod_env"
        # sandboxd cannot change the mode of a volume's own root (C5), so
        # its database lives one folder down.
        mkdir -p /var/lib/sandboxd/db
        {{- if $edge }}
        # Caddy's admin API first, as on the worker (finding F15).
        for _ in $(seq 1 60); do
          {{ include "aerolvm.caddyAdminUp" $root }} && break
          sleep 1
        done
        {{- end }}
        exec sandboxd
    env:
      {{- if eq $role "server" }}
      # A server holds the admin token: `sandboxd init` writes the admin
      # login from it, and peers check it. The operator made it.
      - name: SB_PAT_TOKEN
        valueFrom:
          secretKeyRef:
            name: {{ $root.Values.cluster.name }}-admin
            key: token
      {{- end }}
      - { name: SB_API_HOST, value: "0.0.0.0" }
      - { name: SB_API_PORT, value: "21212" }
      - { name: SB_DB_PATH, value: /var/lib/sandboxd/db/state.db }
      - { name: SB_CREDENTIAL_ENCRYPTION_KEY_PATH, value: /var/lib/sandboxd/credential_encryption.key }
      - { name: SB_TOOLBOX_BINARY_PATH, value: /usr/local/bin/toolboxd }
      - { name: SB_MOUNTS_ROOT, value: /var/lib/sandboxd/mounts }
      - { name: SB_MOUNTS_CRED_DIR, value: /run/sandboxd }
      # It runs no sandbox: no engine to reach, no firewall to write (C2).
      - { name: SB_CONTAINER_ENGINE, value: containerd }
      - { name: SB_DOCKER_ENABLED, value: "false" }
      - { name: SB_ENABLE_NETWORK_RULES, value: "false" }
      {{- with include "aerolvm.installDefaultRuntime" $root }}
      # The runtime a create that names none gets, as the workers have it.
      # A gateway or server places such a create only on a worker whose own
      # default is never weaker than this one, so runc never stands in for
      # gVisor (internal/cluster runtimeFor); it runs no sandbox itself.
      - { name: SB_CONTAINER_RUNTIME, value: {{ . | quote }} }
      {{- end }}
      # Asking a server for the owner on every routed request costs the
      # servers by traffic; the cache costs them by sandbox (E3).
      - { name: SB_CLUSTER_OWNER_CACHE, value: "true" }
      {{- /* The join listener behind trusted proxies (#2785), on a cell
      that runs its own servers. A control-only cell's go in its
      AerolCluster (orchestrator.controlOnly.join) instead, where the
      operator restarts each server for a change; here a server takes a
      change when its pod is made again (docs: cluster/security). */}}
      {{- if and (eq $role "server") (not $root.Values.cluster.orchestrator.controlOnly.enabled) (include "aerolvm.joinTrustedProxies" $root) }}
      - { name: SB_CLUSTER_JOIN_TRUSTED_PROXIES, value: {{ include "aerolvm.joinTrustedProxies" $root | quote }} }
      - { name: SB_CLUSTER_JOIN_PROXY_HEADER, value: {{ include "aerolvm.joinProxyHeader" $root | quote }} }
      {{- end }}
      # As on the workers (edge.exposeTCP).
      - { name: SB_EXPOSE_TCP, value: {{ ternary "true" "false" (and $root.Values.edge.enabled $root.Values.edge.exposeTCP) | quote }} }
      {{- if and $root.Values.edge.enabled $root.Values.edge.exposeTCP }}
      - { name: SB_TCP_PUBLIC_URL, value: "false" }
      {{- end }}
      {{- if $gateway }}
      # The gateway serves sandbox links by SNI with no per-sandbox Caddy
      # writes (C11, plans/ingress-proxy-routing.md), and SSH. Its SNI route
      # asks the route responder through the edge's aerolvm_route layer4
      # handler: a pod has no resolver route for *.rt.internal, so routing
      # turns on only when the edge has the handler, and is refused at once
      # otherwise (the gateway then keeps per-sandbox Caddy routes, #1997).
      # The pod runs without root, so it writes no kernel host-port rules;
      # no Service publishes the host-port range anyway.
      - { name: SB_INGRESS_PROXY_ROUTING, value: "true" }
      - { name: SB_INGRESS_DIAL, value: aerolvm_route }
      - { name: SB_HOSTPORT_FORWARDING, value: "false" }
      - { name: SB_ENABLE_SSH_GATEWAY, value: "true" }
      {{- end }}
      {{- if $signer }}
      - { name: SB_CLUSTER_GATEWAY_SIGNER_SECRET, value: {{ include "aerolvm.gatewaySignerSecret" $root | quote }} }
      # The root ConfigMap it publishes the gateways' root to (#2004),
      # here and in the workers' namespace, where the workers mount it.
      - { name: SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP, value: {{ include "aerolvm.gatewayRootConfigMap" $root | quote }} }
      - { name: SB_CLUSTER_GATEWAY_ROOT_NAMESPACES, value: {{ $root.Values.cluster.workerNamespace | quote }} }
      {{- if include "aerolvm.identityFileOn" $root }}
      - { name: SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP, value: {{ include "aerolvm.identityFileConfigMap" $root | quote }} }
      {{- end }}
      {{- end }}
      {{- if $edge }}
      - { name: SB_ENABLE_CADDY, value: "true" }
      - { name: SB_DOMAIN, value: {{ $root.Values.edge.domain | quote }} }
      - { name: SB_PUBLIC_HOST, value: {{ $root.Values.edge.domain | quote }} }
      - { name: SB_INGRESS_ADVERTISE_HOST, value: {{ $root.Values.edge.domain | quote }} }
      - { name: SB_CADDY_ADMIN_URL, value: "unix://{{ include "aerolvm.caddyAdminSocket" $root }}" }
      - { name: SB_CADDY_SERVER_ID, value: srv0 }
      - { name: SB_L4_TLS_LISTEN, value: ":443" }
      - { name: SB_L4_TLS_FALLBACK, value: "127.0.0.1:8443" }
      - { name: SB_TLS_CERT_WATCH_FILE, value: /etc/aerolvm/tls/tls.crt }
      {{- else }}
      - { name: SB_ENABLE_CADDY, value: "false" }
      {{- end }}
      {{- if $kubeAPI }}
      {{- include "aerolvm.agentSandboxEnv" $root | nindent 6 }}
      {{- end }}
      {{- /* API tokens, as on the workers: a gateway or server without
      them refuses a token the workers take. Never the admin token on a
      gateway: that stays a server's alone (above). */}}
      {{- with include "aerolvm.identityEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with and $gateway (include "aerolvm.gatewayRootEnv" $root) }}{{ . | nindent 6 }}{{ end }}
      {{- /* A remote cell's proxy: the link and the join take it. */}}
      {{- with and $gateway (include "aerolvm.remoteProxyEnv" $root) }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditEnv" $root }}{{ . | nindent 6 }}{{ end }}
      {{- range $k, $v := $root.Values.worker.extraEnv }}
      {{- /* A server makes a platform volume's record, from the same
      settings the workers mount it with; a gateway needs none.
      SB_CONFIDENTIAL_* goes to servers and gateways by its prefix, not a
      list, so a new one needs no change here. The prefix also means a new
      SB_CONFIDENTIAL_* setting must never name a worker-only file or
      device that sandboxd checks at start: control pods have neither, so
      they would not start. A server checks each confidential guest's
      release against the KMS key, profiles and agents (internal/service
      confidential_release.go). A gateway takes the public API
      (edge-config.yaml). With the sealed env (#1600), GET
      /v1/confidential is never forwarded: the gateway answers it from
      its own settings, so the sealed env key it names
      (SB_CONFIDENTIAL_ENV_KEY_ARN, SB_CONFIDENTIAL_ENV_PUBLIC_KEY) must be
      the gateway's too. Neither runs a guest: the settings make no node a
      confidential host (pkg/daemon confidentialHost needs
      firecracker-nitro). SB_LOG_LEVEL goes to every node, so debug can
      be turned on where a runbook looks: a gateway's 421 lines, for one
      (setup/runbooks/byoc-route-wall.md). SB_NODE_SELF_CALLS goes to
      every node too: a node's own call can land on a node of any role,
      so its observe mode must reach them all
      (setup/runbooks/node-self-calls.md). */}}
      {{- if or (hasPrefix "SB_CLUSTER_" $k) (eq $k "SB_DEAD_OWNER_GRACE") (eq $k "SB_LOG_LEVEL") (eq $k "SB_NODE_SELF_CALLS") (hasPrefix "SB_CONFIDENTIAL_" $k) (and (not $gateway) (hasPrefix "SB_PLATFORM_VOLUMES_" $k)) }}
      - { name: {{ $k }}, value: {{ $v | quote }} }
      {{- end }}
      {{- end }}
    ports:
      - { name: api, containerPort: 21212 }
      - { name: raft, containerPort: 7000 }
      - { name: gossip, containerPort: 7001 }
      - { name: gossip-udp, containerPort: 7001, protocol: UDP }
      - { name: internal, containerPort: 7002 }
      - { name: join, containerPort: 7003 }
      {{- if $gateway }}
      - { name: ssh, containerPort: 2220 }
      {{- end }}
      {{- if and $gateway $kubeAPI }}
      - { name: agent-sandbox, containerPort: 9443 }
      {{- end }}
    readinessProbe:
      httpGet: { path: /ready, port: api }
      periodSeconds: 5
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: { drop: ["ALL"] }
    volumeMounts:
      - { name: etc, mountPath: /etc/sandboxd }
      - { name: state, mountPath: /var/lib/sandboxd }
      - { name: run, mountPath: /run/sandboxd }
      - { name: tmp, mountPath: /tmp }
      {{- if $edge }}
      - { name: edge-cert, mountPath: /etc/aerolvm/tls, readOnly: true }
      - { name: caddy-admin, mountPath: {{ include "aerolvm.caddyAdminDir" $root }} }
      {{- end }}
      {{- if and $gateway $kubeAPI }}
      - { name: agent-sandbox-tls, mountPath: /etc/aerolvm/agent-sandbox-api, readOnly: true }
      {{- end }}
      {{- if $signer }}
      - { name: gateway-api-token, mountPath: /var/run/secrets/kubernetes.io/serviceaccount, readOnly: true }
      {{- end }}
      {{- with include "aerolvm.identityFileMount" $root }}{{ . | nindent 6 }}{{ end }}
      {{- with and $gateway (include "aerolvm.gatewayRootMount" $root) }}{{ . | nindent 6 }}{{ end }}
      {{- with include "aerolvm.auditMount" $root }}{{ . | nindent 6 }}{{ end }}
  {{- if $edge }}
  - name: edge
    image: {{ include "aerolvm.image" (dict "root" $root "name" "aerolvm-edge") }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    args: ["run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
    # The Caddyfile takes its admin address from this (edge-config.yaml).
    env:
      - { name: AEROL_CADDY_ADMIN, value: {{ include "aerolvm.caddyAdminListen" $root | quote }} }
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: { drop: ["ALL"] }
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
volumes:
  {{- with include "aerolvm.identityFileVolume" $root }}{{ . | nindent 2 }}{{ end }}
  {{- with and $gateway (include "aerolvm.gatewayRootVolume" $root) }}{{ . | nindent 2 }}{{ end }}
  {{- with include "aerolvm.auditVolume" $root }}{{ . | nindent 2 }}{{ end }}
  - { name: etc, emptyDir: {} }
  - { name: state, emptyDir: {} }
  - { name: run, emptyDir: {} }
  - { name: tmp, emptyDir: {} }
  {{- if and $gateway $kubeAPI }}
  - name: agent-sandbox-tls
    secret:
      secretName: {{ $root.Values.cluster.name }}-agent-sandbox-api-tls
      items:
        - { key: tls.crt, path: tls.crt }
        - { key: tls.key, path: tls.key }
  {{- end }}
  {{- if $signer }}
  # What automountServiceAccountToken would give every container, given to
  # the agent alone: a token the kubelet renews, the cluster CA and the
  # namespace.
  - name: gateway-api-token
    projected:
      sources:
        - serviceAccountToken: { path: token, expirationSeconds: 3607 }
        - configMap: { name: kube-root-ca.crt, items: [{ key: ca.crt, path: ca.crt }] }
        - downwardAPI: { items: [{ path: namespace, fieldRef: { apiVersion: v1, fieldPath: metadata.namespace } }] }
  {{- end }}
  {{- if $edge }}
  - name: edge-config
    configMap:
      name: {{ include "aerolvm.name" $root }}-edge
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
  # mount it, both uid 65532, and this pod runs no sandbox, so the folder
  # stays as the kubelet makes it.
  - { name: caddy-admin, emptyDir: {} }
  {{- end }}
{{- end -}}
