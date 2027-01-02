{{- define "aerolvm.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}

{{- define "aerolvm.labels" -}}
app.kubernetes.io/name: aerolvm
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "aerolvm.selector" -}}
app.kubernetes.io/name: aerolvm
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: worker
{{- end -}}

{{- /* An image by name. The Azure Marketplace package names each image
under global.azure.images (packaging/marketplace/azure): registry, image and
digest, which it rewrites to its own registry; without it, the chart's
registry and tag. */ -}}
{{- define "aerolvm.image" -}}
{{- $az := dig "azure" "images" .name dict (.root.Values.global | default dict) -}}
{{- if and $az.registry $az.image $az.digest -}}
{{- printf "%s/%s@%s" $az.registry $az.image $az.digest -}}
{{- else -}}
{{- $tag := .root.Values.image.tag | default .root.Chart.AppVersion -}}
{{- /* The digests the release stamped (values.yaml image.digests): only for
its own registry and tag, which are what they name. */ -}}
{{- $digest := "" -}}
{{- if and (not .root.Values.image.tag) (eq .root.Values.image.registry "ghcr.io/aerol-ai") -}}
{{- $digest = dig .name "" (.root.Values.image.digests | default dict) -}}
{{- end -}}
{{- if $digest -}}
{{- printf "%s/%s:%s@%s" .root.Values.image.registry .name $tag $digest -}}
{{- else -}}
{{- printf "%s/%s:%s" .root.Values.image.registry .name $tag -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "aerolvm.edgeTLSSecret" -}}
{{- .Values.edge.existingTLSSecret | default (printf "%s-edge-tls" (include "aerolvm.name" .)) -}}
{{- end -}}

{{- /* Who writes the edge's two DNS records (ER15): manual, externalDNS or
aerol. Read with dig: an upgrade with --reuse-values keeps the old values,
which have no edge.records. */ -}}
{{- define "aerolvm.edgeRecords" -}}
{{- dig "records" "manual" .Values.edge | default "manual" -}}
{{- end -}}

{{- /* "true" when the chart makes the acme-dns Issuer for the edge
certificate: edge.acmeDNS.host is set and no certificate is brought. */ -}}
{{- define "aerolvm.edgeACMEDNS" -}}
{{- if and .Values.edge.enabled (dig "acmeDNS" "host" "" .Values.edge) (not .Values.edge.existingTLSSecret) -}}
true
{{- end -}}
{{- end -}}

{{- /* ExternalDNS's annotation for the edge's Service: both names, so one
Service carries the API host and every sandbox link. */ -}}
{{- define "aerolvm.edgeExternalDNS" -}}
{{- if and .Values.edge.enabled (eq (include "aerolvm.edgeRecords" .) "externalDNS") -}}
{{- dict "external-dns.alpha.kubernetes.io/hostname" (printf "%s,*.%s" .Values.edge.domain .Values.edge.domain) | toJson -}}
{{- else -}}
{}
{{- end -}}
{{- end -}}

{{- /* An address or a CIDR as a CIDR: a bare address is one host. */ -}}
{{- define "aerolvm.cidr" -}}
{{- if contains "/" . -}}
{{- . -}}
{{- else if contains ":" . -}}
{{- printf "%s/128" . -}}
{{- else -}}
{{- printf "%s/32" . -}}
{{- end -}}
{{- end -}}

{{- /* The cluster's own addresses (C24), for every container that guards
sandbox traffic: sandboxd and the egress gateway read the same lists. */ -}}
{{- define "aerolvm.egressRangeEnv" -}}
{{- with .Values.worker.egressDenyFloor }}
- { name: SB_EGRESS_DENY_FLOOR_CIDRS, value: {{ join "," . | quote }} }
{{- end }}
{{- with .Values.worker.egressPrivateRanges }}
- { name: SB_EGRESS_PRIVATE_DEFAULT_CIDRS, value: {{ join "," . | quote }} }
{{- end }}
{{- end -}}

{{- define "aerolvm.tokenSecret" -}}
{{- .Values.apiToken.existingSecret | default (printf "%s-api-token" (include "aerolvm.name" .)) -}}
{{- end -}}

{{- /* NetworkPolicy peers: every pod of this install, the release
namespace's (servers, gateways, the operator) and the workers. */ -}}
{{- define "aerolvm.installPeers" -}}
- namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ .Release.Namespace }}
  podSelector:
    matchLabels:
      app.kubernetes.io/name: aerolvm
      app.kubernetes.io/instance: {{ .Release.Name }}
- namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ .Values.cluster.workerNamespace }}
  podSelector:
    matchLabels:
      {{- include "aerolvm.selector" . | nindent 6 }}
{{- end -}}

{{/*
API tokens and the settings that go with them, on every node of the install
alike: identity.enabled, identity.tokenMaxTTL, identity.file and
enterprise.enabled; and cloudIdentity.issuerURL, which the servers sign
sandbox tokens for and the gateways serve the public keys of (or write to
cloudIdentity.issuerBucket). A node with tokens off refuses every token, so a cluster
that had them on its workers alone (worker.extraEnv, the only way before)
answered a scrape token 401 on its servers and gateways (issue #1343), and a
cap or an identity file there bound workers only, which take no token write.
worker.extraEnv may not set any of them in cluster mode (a false value of a
switch turns nothing on and passes), nor beside its chart value.
*/}}
{{- define "aerolvm.identityEnv" -}}
{{- $identity := .Values.identity | default dict }}
{{- $enterprise := .Values.enterprise | default dict }}
{{- $file := $identity.file | default dict }}
{{- $fileOn := or $file.content $file.existingConfigMap }}
{{- $env := .Values.worker.extraEnv | default dict }}
{{- $cloudIdentity := .Values.cloudIdentity | default dict }}
{{- $issuer := $cloudIdentity.issuerURL | default "" | toString | trim }}
{{- $bucket := $cloudIdentity.issuerBucket | default "" | toString | trim }}
{{- $bucketRole := $cloudIdentity.issuerBucketRoleARN | default "" | toString | trim }}
{{- $values := dict "SB_IDENTITY_ENABLED" "identity.enabled" "SB_TOKEN_MAX_TTL" "identity.tokenMaxTTL" "SB_IDENTITY_FILE" "identity.file" "SB_ENTERPRISE_MODE" "enterprise.enabled" "SB_IDENTITY_ISSUER_URL" "cloudIdentity.issuerURL" "SB_IDENTITY_ISSUER_BUCKET" "cloudIdentity.issuerBucket" "SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN" "cloudIdentity.issuerBucketRoleARN" }}
{{- $set := dict "SB_IDENTITY_ENABLED" $identity.enabled "SB_TOKEN_MAX_TTL" $identity.tokenMaxTTL "SB_IDENTITY_FILE" $fileOn "SB_ENTERPRISE_MODE" $enterprise.enabled "SB_IDENTITY_ISSUER_URL" $issuer "SB_IDENTITY_ISSUER_BUCKET" $bucket "SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN" $bucketRole }}
{{- range $key, $value := $values }}
{{- if hasKey $env $key }}
{{- $given := index $env $key | toString | trim }}
{{- /* A false value (strconv.ParseBool's, which sandboxd reads with) of a
switch, or an empty issuer, turns nothing on, so cluster mode lets it be. */}}
{{- $off := or (and (has $key (list "SB_IDENTITY_ENABLED" "SB_ENTERPRISE_MODE")) (has $given (list "false" "False" "FALSE" "0" "f" "F"))) (and (has $key (list "SB_IDENTITY_ISSUER_URL" "SB_IDENTITY_ISSUER_BUCKET" "SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN")) (eq $given "")) }}
{{- if and (not $off) (ne $.Values.mode "single") }}
{{- fail (printf "worker.extraEnv.%s (%s) reaches workers only, so servers and gateways would not match it: in cluster mode it is set for every node with %s. Remove it, and set %s." $key $given $value $value) }}
{{- end }}
{{- if index $set $key }}
{{- fail (printf "%s is set twice: keep %s and remove worker.extraEnv.%s." $key $value $key) }}
{{- end }}
{{- end }}
{{- end }}
{{- /* sandboxd refuses at boot an issuer that is not an HTTPS address
with no path (cloudidentity.ValidateIssuerURL): every pod would crash. */}}
{{- if and $issuer (not (regexMatch "^https://[^/?#@[:space:]]+/?$" $issuer)) }}
{{- fail (printf "cloudIdentity.issuerURL %q is not an HTTPS address with no path, such as https://api.example.com: every node would refuse to start." $issuer) }}
{{- end }}
{{- /* sandboxd refuses at boot a bucket that is not the one the issuer
names (cloudidentity.S3IssuerRegion), and a write role with no bucket. */}}
{{- if $bucket }}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$" $bucket) }}
{{- fail (printf "cloudIdentity.issuerBucket %q is not an S3 bucket name with no dot: every node would refuse to start." $bucket) }}
{{- end }}
{{- if not (regexMatch (printf "^https://%s\\.s3\\.[a-z]{2}(-[a-z]+)+-[0-9]+\\.amazonaws\\.com(\\.cn)?/?$" $bucket) (lower $issuer)) }}
{{- fail (printf "cloudIdentity.issuerBucket %q needs cloudIdentity.issuerURL set to the bucket's regional address, https://%s.s3.<region>.amazonaws.com: every node would refuse to start." $bucket $bucket) }}
{{- end }}
{{- /* Only a remote cell's signer gateways write the bucket. Anywhere else
it would stay empty, and AWS STS would refuse every sandbox's token. */}}
{{- if not (include "aerolvm.remoteCell" $) }}
{{- fail "cloudIdentity.issuerBucket is for a remote cell (cluster.orchestrator.remote.apiURL) only: its gateways write the bucket. Anywhere else nothing writes it, and AWS STS would refuse every sandbox's token. Leave it empty, and set cloudIdentity.issuerURL to your API's address." }}
{{- end }}
{{- end }}
{{- if and $bucketRole (not $bucket) }}
{{- fail "cloudIdentity.issuerBucketRoleARN needs cloudIdentity.issuerBucket: it is the role that writes the bucket." }}
{{- end }}
{{- if and $bucketRole (not (regexMatch "^arn:aws(-cn|-us-gov|-iso|-iso-b)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$" $bucketRole)) }}
{{- fail (printf "cloudIdentity.issuerBucketRoleARN %q is not an IAM role ARN: every node would refuse to start." $bucketRole) }}
{{- end }}
{{- /* sandboxd refuses at boot a KMS key with no issuer
(config.validateConfidential): a confidential guest gets its disk key as the
sandbox's role, with the sandbox's OIDC token. The key reaches every pod
(worker.extraEnv, and SB_CONFIDENTIAL_* on servers and gateways), so every
pod would crash. worker.extraEnv's issuer counts in single mode only: cluster
mode refuses it above. */}}
{{- $kmsKey := index $env "SB_CONFIDENTIAL_KMS_KEY_ARN" | default "" | toString | trim }}
{{- $envIssuer := index $env "SB_IDENTITY_ISSUER_URL" | default "" | toString | trim }}
{{- if and $kmsKey (not $issuer) (not $envIssuer) }}
{{- fail "worker.extraEnv.SB_CONFIDENTIAL_KMS_KEY_ARN needs cloudIdentity.issuerURL: every node with a KMS key refuses to start without the cloud identity issuer, which a confidential sandbox's guest uses to get its key. Set cloudIdentity.issuerURL to your API's HTTPS address, such as https://api.example.com." }}
{{- end }}
{{- if and $fileOn (not $identity.enabled) }}
{{- fail "identity.file needs identity.enabled=true: with API tokens off, sandboxd never reads the identity file." }}
{{- end }}
{{- if and $enterprise.enabled (not $identity.enabled) }}
{{- fail "enterprise.enabled needs identity.enabled=true: enterprise mode refuses to start without named credentials." }}
{{- end }}
{{- /* Enterprise mode refuses SB_TOKEN_MAX_TTL over 90 days at boot, so
refuse it here: every pod would crash. The duration in seconds, summed from
its Go units. */}}
{{- if and $enterprise.enabled $identity.tokenMaxTTL }}
{{- $secs := 0.0 }}
{{- $units := dict "ns" 0.000000001 "us" 0.000001 "ms" 0.001 "s" 1.0 "m" 60.0 "h" 3600.0 }}
{{- range regexFindAll "[0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h)" (toString $identity.tokenMaxTTL) -1 }}
{{- $num := regexFind "^[0-9]+(\\.[0-9]+)?" . | float64 }}
{{- $secs = addf $secs (mulf $num (get $units (regexReplaceAll "^[0-9]+(\\.[0-9]+)?" . ""))) }}
{{- end }}
{{- if gt $secs 7776000.0 }}
{{- fail (printf "identity.tokenMaxTTL %s is longer than enterprise mode allows (2160h, 90 days): every node would refuse to start. Lower it, or leave it empty for enterprise mode's 90 days." (toString $identity.tokenMaxTTL)) }}
{{- end }}
{{- end }}
{{- with $identity.tokenMaxTTL }}
{{- if not (regexMatch "^([0-9]+(\\.[0-9]+)?(ns|us|ms|s|m|h))+$" (toString .)) }}
{{- fail (printf "identity.tokenMaxTTL %q is not a duration sandboxd reads: write hours, such as 2160h for 90 days" (toString .)) }}
{{- end }}
{{- end }}
{{- if $identity.enabled }}
- { name: SB_IDENTITY_ENABLED, value: "true" }
{{- end }}
{{- with $identity.tokenMaxTTL }}
- { name: SB_TOKEN_MAX_TTL, value: {{ toString . | quote }} }
{{- end }}
{{- if $fileOn }}
- { name: SB_IDENTITY_FILE, value: {{ printf "/etc/aerolvm/identity/%s" ($file.key | default "identity.yaml") | quote }} }
{{- end }}
{{- if $enterprise.enabled }}
- { name: SB_ENTERPRISE_MODE, value: "true" }
{{- end }}
{{- with $issuer }}
- { name: SB_IDENTITY_ISSUER_URL, value: {{ . | quote }} }
{{- end }}
{{- with $bucket }}
- { name: SB_IDENTITY_ISSUER_BUCKET, value: {{ . | quote }} }
{{- end }}
{{- with $bucketRole }}
- { name: SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN, value: {{ . | quote }} }
{{- end }}
{{- end -}}

{{/*
The lifetime of the scrape token the notes and the scrape-token refusal tell
you to make: identity.tokenMaxTTL when set (every node allows it), else 90d,
which every default cap allows. Every token needs one (expires_in is
required).
*/}}
{{- define "aerolvm.scrapeTokenExpiresIn" -}}
{{- (.Values.identity | default dict).tokenMaxTTL | default "90d" -}}
{{- end -}}

{{/*
The identity file's ConfigMap: the chart's own (identity.file.content) or
the one named in identity.file.existingConfigMap. A whole folder, so an
edit reaches the running node and jwks_file can name another key.
*/}}
{{- define "aerolvm.identityFileConfigMap" -}}
{{- $file := (.Values.identity | default dict).file | default dict }}
{{- $file.existingConfigMap | default (printf "%s-identity" (include "aerolvm.name" .)) -}}
{{- end -}}

{{/*
"true" when the install has an identity file (identity.file.content or
existingConfigMap). On a remote cell its signer gateways read it through the
Kubernetes API too, and sign each change as an approved version (Phase 4i,
#2168): a pod's mount catches up at its own time, the API does not.
*/}}
{{- define "aerolvm.identityFileOn" -}}
{{- $file := (.Values.identity | default dict).file | default dict }}
{{- if or $file.content $file.existingConfigMap }}true{{ end -}}
{{- end -}}

{{- define "aerolvm.identityFileMount" -}}
{{- $file := (.Values.identity | default dict).file | default dict }}
{{- if or $file.content $file.existingConfigMap }}
- { name: identity-file, mountPath: /etc/aerolvm/identity, readOnly: true }
{{- end }}
{{- end -}}

{{- define "aerolvm.identityFileVolume" -}}
{{- $file := (.Values.identity | default dict).file | default dict }}
{{- if or $file.content $file.existingConfigMap }}
- name: identity-file
  configMap:
    name: {{ include "aerolvm.identityFileConfigMap" . }}
{{- end }}
{{- end -}}

{{/*
The agent-sandbox API's settings (C17), on every node: gateways serve it,
nodes with sandboxes report their run state.
*/}}
{{- define "aerolvm.agentSandboxEnv" -}}
- { name: SB_AGENT_SANDBOX_API, value: "true" }
{{- with .Values.cluster.agentSandboxAPI.namespaces }}
{{- $pairs := list }}
{{- range $ns, $owner := . }}
{{- $pairs = append $pairs (printf "%s=%s" $ns $owner) }}
{{- end }}
- { name: SB_AGENT_SANDBOX_API_NAMESPACES, value: {{ join "," $pairs | quote }} }
{{- end }}
{{- end -}}

{{/*
Enterprise mode's admin-token rule and the audit evidence settings, on every
node of a cluster alike (issue #1349). Each check fails the render where
sandboxd would refuse to start, so a mistake shows at `helm install`, not as
crash-looping pods.
*/}}
{{- define "aerolvm.publicSocketDir" -}}/run/sandboxd-public{{- end -}}
{{- /* Caddy's admin API, on a unix socket in a volume only the edge and the
agent mount (as scripts/install.sh does on a VM): on loopback every process
in the pod's network could reach it. Caddy, uid 65532, makes the socket
with mode 0220; the agent opens it as 65532 on a server or gateway, as
root in privilege mode single, and as 65531 in split, which the agent
image lists in group 65532 (packaging/images/aerolvm.Dockerfile). */ -}}
{{- define "aerolvm.caddyAdminDir" -}}/run/aerolvm-caddy{{- end -}}
{{- define "aerolvm.caddyAdminSocket" -}}{{ include "aerolvm.caddyAdminDir" . }}/admin.sock{{- end -}}
{{- /* Caddy's admin listen address for the socket. The edge container's
AEROL_CADDY_ADMIN carries it, not the Caddyfile: the Caddyfile is a shared
ConfigMap, which the kubelet also writes into pods an older chart made, and
those pods have no socket folder (edge-config.yaml). */ -}}
{{- define "aerolvm.caddyAdminListen" -}}unix/{{ include "aerolvm.caddyAdminSocket" . }}|0220{{- end -}}
{{- /* Upgrade notes for the move of Caddy's admin API to the socket: a pod
an older chart made keeps the TCP address (aerolvm.caddyAdminListen) until
it is made again, and a chart upgrade makes no pod again. */ -}}
{{- define "aerolvm.caddyAdminNotes" -}}
{{- if and .Release.IsUpgrade .Values.edge.enabled }}

Caddy's admin API listens on a Unix socket only in pods made by this chart
version or a later one. A pod an older chart made keeps it on 127.0.0.1:2019,
and keeps working, until the pod is made again:
{{- if eq .Values.mode "cluster" }} a gateway or server pod when you
replace it, a worker when its machine is replaced (kubectl cordon <node>).
{{- else }} the worker pod when you delete it,
which ends every sandbox on it.
{{- end }}
{{- end }}
{{- end -}}
{{- /* The agent's wait for Caddy's admin API (finding F15): a connect, not
[ -S ]. A Caddy that was killed leaves its socket file in the emptyDir,
and a test for the file would pass before the new Caddy listens. */ -}}
{{- define "aerolvm.caddyAdminUp" -}}perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => shift) or exit 1' {{ include "aerolvm.caddyAdminSocket" . }} 2>/dev/null{{- end -}}
{{- /* One folder down: the volume's own root belongs to root, and sandboxd,
not root on a server or gateway, sets its socket folder's owner and mode. */ -}}
{{- define "aerolvm.publicSocket" -}}{{ include "aerolvm.publicSocketDir" . }}/api/api.sock{{- end -}}

{{- define "aerolvm.nodeServiceAccount" -}}
{{- printf "%s-node" (include "aerolvm.name" .) -}}
{{- end -}}

{{- define "aerolvm.auditEnv" -}}
{{- $enterprise := (.Values.enterprise | default dict).enabled }}
{{- $audit := .Values.audit | default dict }}
{{- $w := $audit.witness | default dict }}
{{- $x := $audit.export | default dict }}
{{- $xs3 := $x.s3 | default dict }}
{{- $hook := $x.webhook | default dict }}
{{- $creds := $audit.credentials | default dict }}
{{- $ca := $creds.caBundle | default dict }}
{{- $backend := $x.backend | default "" | lower | trim }}
{{- if $enterprise }}
{{- if ne .Values.mode "cluster" }}
{{- fail "enterprise.enabled needs mode=cluster: on Kubernetes enterprise mode runs in cluster mode only." }}
{{- end }}
{{- if not $w.bucket }}
{{- fail "enterprise.enabled needs audit.witness.bucket: enterprise mode refuses to start without an S3 Object Lock audit witness." }}
{{- end }}
{{- if not (has $backend (list "s3" "webhook")) }}
{{- fail "enterprise.enabled needs audit.export.backend s3 or webhook: enterprise mode refuses to start while audit records stay on the node." }}
{{- end }}
{{- /* Enterprise mode refuses to start past 10 live gateways unless the
traffic in front of them is shard-aware (SB_CLUSTER_SHARD_AWARE_INGRESS,
which worker.extraEnv gives every node). The operator keeps minReplicas
gateways, or one per zone if that is more. */}}
{{- $gateways := max (int .Values.cluster.gateways.minReplicas) (len .Values.cluster.zones) }}
{{- /* sandboxd reads it with strconv.ParseBool. */}}
{{- $shardAware := has (toString (index (.Values.worker.extraEnv | default dict) "SB_CLUSTER_SHARD_AWARE_INGRESS" | default "") | trim) (list "1" "t" "T" "true" "TRUE" "True") }}
{{- if and (gt (int $gateways) 10) (not $shardAware) }}
{{- fail (printf "enterprise.enabled with %d gateways: enterprise mode refuses to start past 10 unless the traffic in front of them is shard-aware. Keep cluster.gateways.minReplicas at 10 or fewer, or, if your router uses /v1/cluster/ingress-route/{id}, set worker.extraEnv.SB_CLUSTER_SHARD_AWARE_INGRESS=\"true\" (it reaches every node)." (int $gateways)) }}
{{- end }}
{{- $endpoints := dict "audit.witness.endpoint" $w.endpoint }}
{{- if eq $backend "s3" }}{{ $_ := set $endpoints "audit.export.s3.endpoint" $xs3.endpoint }}{{ end }}
{{- if eq $backend "webhook" }}{{ $_ := set $endpoints "audit.export.webhook.url" $hook.url }}{{ end }}
{{- range $what, $endpoint := $endpoints }}
{{- if and $endpoint (not (hasPrefix "https://" (lower (toString $endpoint)))) }}
{{- fail (printf "%s %s must be https in enterprise mode: every node refuses to start otherwise." $what $endpoint) }}
{{- end }}
{{- end }}
{{- end }}
{{- if not (has $backend (list "" "s3" "webhook")) }}
{{- fail (printf "audit.export.backend %q: the chart sets s3 or webhook (or leave it empty)." $backend) }}
{{- end }}
{{- if and (eq $backend "s3") (not $xs3.bucket) }}
{{- fail "audit.export.backend s3 needs audit.export.s3.bucket." }}
{{- end }}
{{- if and (eq $backend "webhook") (not $hook.url) }}
{{- fail "audit.export.backend webhook needs audit.export.webhook.url." }}
{{- end }}
{{- if and (eq $backend "webhook") $enterprise (not $hook.bearerTokenSecret) }}
{{- fail "audit.export.webhook in enterprise mode needs bearerTokenSecret: every node refuses an unauthenticated collector." }}
{{- end }}
{{- $keys := list }}
{{- if $enterprise }}
{{- $keys = concat $keys (list "SB_PAT_SCOPE" "SB_PUBLIC_API_SOCKET" "SB_PUBLIC_API_SOCKET_GROUP" "SB_PAT_LOCAL_LISTEN") }}
{{- end }}
{{- if $creds.existingSecret }}
{{- $keys = concat $keys (list "AWS_ACCESS_KEY_ID" "AWS_SECRET_ACCESS_KEY") }}
{{- end }}
{{- if $ca.existingConfigMap }}
{{- $keys = append $keys "AWS_CA_BUNDLE" }}
{{- end }}
{{- if $audit.moveCarriesRecords }}
{{- $keys = append $keys "SB_MOVE_CARRIES_AUDIT_RECORDS" }}
{{- end }}
{{- if $w.bucket }}
{{- $keys = concat $keys (list "SB_AUDIT_WITNESS_BACKEND" "SB_AUDIT_WITNESS_S3_BUCKET" "SB_AUDIT_WITNESS_S3_PREFIX" "SB_AUDIT_WITNESS_S3_REGION" "SB_AUDIT_WITNESS_S3_ENDPOINT" "SB_AUDIT_WITNESS_S3_PATH_STYLE") }}
{{- end }}
{{- if $backend }}
{{- $keys = concat $keys (list "SB_AUDIT_EXPORT_BACKEND" "SB_AUDIT_EXPORT_S3_BUCKET" "SB_AUDIT_EXPORT_S3_PREFIX" "SB_AUDIT_EXPORT_S3_REGION" "SB_AUDIT_EXPORT_S3_ENDPOINT" "SB_AUDIT_EXPORT_S3_PATH_STYLE" "SB_SECRET_AUDIT_EXPORT_URL" "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN") }}
{{- end }}
{{- range $k := $keys }}
{{- if hasKey ($.Values.worker.extraEnv | default dict) $k }}
{{- fail (printf "%s is set twice: the chart sets it from enterprise and audit; remove worker.extraEnv.%s." $k $k) }}
{{- end }}
{{- end }}
{{- if $enterprise }}
# The admin token works only from this pod itself and the cluster's own
# nodes: the edge reaches sandboxd on the public socket, where it is
# refused, and the operator calls with an API token of its own.
- { name: SB_PAT_SCOPE, value: host }
- { name: SB_PUBLIC_API_SOCKET, value: {{ include "aerolvm.publicSocket" . | quote }} }
# The edge's group: a number, which the image names no group for.
- { name: SB_PUBLIC_API_SOCKET_GROUP, value: "65532" }
# The admin token works on this loopback listener only, never on the API
# port: a mesh sidecar would deliver outside callers there from loopback.
# The operator and `kubectl port-forward` reach it inside the pod.
- { name: SB_PAT_LOCAL_LISTEN, value: "127.0.0.1:21219" }
{{- end }}
{{- with $w.bucket }}
- { name: SB_AUDIT_WITNESS_BACKEND, value: s3 }
- { name: SB_AUDIT_WITNESS_S3_BUCKET, value: {{ . | quote }} }
{{- with $w.prefix }}
- { name: SB_AUDIT_WITNESS_S3_PREFIX, value: {{ . | quote }} }
{{- end }}
{{- with $w.region }}
- { name: SB_AUDIT_WITNESS_S3_REGION, value: {{ . | quote }} }
{{- end }}
{{- with $w.endpoint }}
- { name: SB_AUDIT_WITNESS_S3_ENDPOINT, value: {{ . | quote }} }
{{- end }}
{{- if $w.pathStyle }}
- { name: SB_AUDIT_WITNESS_S3_PATH_STYLE, value: "true" }
{{- end }}
{{- end }}
{{- if eq $backend "s3" }}
- { name: SB_AUDIT_EXPORT_BACKEND, value: s3 }
- { name: SB_AUDIT_EXPORT_S3_BUCKET, value: {{ $xs3.bucket | quote }} }
{{- with $xs3.prefix }}
- { name: SB_AUDIT_EXPORT_S3_PREFIX, value: {{ . | quote }} }
{{- end }}
{{- with $xs3.region }}
- { name: SB_AUDIT_EXPORT_S3_REGION, value: {{ . | quote }} }
{{- end }}
{{- with $xs3.endpoint }}
- { name: SB_AUDIT_EXPORT_S3_ENDPOINT, value: {{ . | quote }} }
{{- end }}
{{- if $xs3.pathStyle }}
- { name: SB_AUDIT_EXPORT_S3_PATH_STYLE, value: "true" }
{{- end }}
{{- else if eq $backend "webhook" }}
- { name: SB_AUDIT_EXPORT_BACKEND, value: webhook }
- { name: SB_SECRET_AUDIT_EXPORT_URL, value: {{ $hook.url | quote }} }
{{- with $hook.bearerTokenSecret }}
- name: SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN
  valueFrom:
    secretKeyRef: { name: {{ . | quote }}, key: {{ $hook.bearerTokenKey | default "token" | quote }} }
{{- end }}
{{- end }}
{{- with $creds.existingSecret }}
- name: AWS_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef: { name: {{ . | quote }}, key: AWS_ACCESS_KEY_ID }
- name: AWS_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef: { name: {{ . | quote }}, key: AWS_SECRET_ACCESS_KEY }
{{- end }}
{{- with $ca.existingConfigMap }}
- { name: AWS_CA_BUNDLE, value: {{ printf "/etc/aerolvm/aws-ca/%s" ($ca.key | default "ca.crt") | quote }} }
{{- end }}
{{- if $audit.moveCarriesRecords }}
- { name: SB_MOVE_CARRIES_AUDIT_RECORDS, value: "true" }
{{- end }}
{{- end -}}

{{- /* A warning in the install's notes, never a failure: confidential
sandboxes are on (a Nitro confidential worker, or any SB_CONFIDENTIAL_*
setting in worker.extraEnv) and no audit export ships records off the
nodes. A worker writes each guest's attestation and each token release to
its own disk, which goes with its pod: on the default emptyDir in single
mode, and in cluster mode whenever a decommission returns the machine. The
backends are the ones sandboxd counts as off the node (stdout and file keep
records on it). */ -}}
{{- define "aerolvm.auditExportNotes" -}}
{{- $w := .Values.worker -}}
{{- $x := $w.extraEnv | default dict -}}
{{- $fc := $w.firecracker | default dict -}}
{{- $on := list "1" "t" "T" "TRUE" "true" "True" -}}
{{- $fcOn := $fc.enabled -}}
{{- if hasKey $x "SB_ENABLE_FIRECRACKER" }}{{ $fcOn = has (trim (toString (index $x "SB_ENABLE_FIRECRACKER"))) $on }}{{ end -}}
{{- $backend := lower (toString ($fc.backend | default "kvm")) -}}
{{- if hasKey $x "SB_FIRECRACKER_BACKEND" }}{{ $backend = lower (trim (toString (index $x "SB_FIRECRACKER_BACKEND"))) }}{{ end -}}
{{- $mode := lower (toString ($fc.nitroMode | default "direct")) -}}
{{- if hasKey $x "SB_FIRECRACKER_NITRO_MODE" }}{{ $mode = lower (trim (toString (index $x "SB_FIRECRACKER_NITRO_MODE"))) }}{{ end -}}
{{- $confidential := and $fcOn (eq $backend "nitro") (eq $mode "confidential") -}}
{{- range $k, $v := $x }}{{ if and (hasPrefix "SB_CONFIDENTIAL_" $k) (trim (toString $v)) }}{{ $confidential = true }}{{ end }}{{ end -}}
{{- $offNode := has (lower (trim (toString (((.Values.audit | default dict).export | default dict).backend | default "")))) (list "s3" "webhook") -}}
{{- $xb := lower (trim (toString (index $x "SB_AUDIT_EXPORT_BACKEND" | default ""))) -}}
{{- if has $xb (list "s3" "webhook" "bus") }}{{ $offNode = true }}{{ end -}}
{{- $url := or (trim (toString (index $x "SB_SECRET_AUDIT_EXPORT_URL" | default ""))) (trim (toString (index $x "SB_AUDIT_EXPORT_WEBHOOK_URL" | default ""))) -}}
{{- if and (eq $xb "") $url }}{{ $offNode = true }}{{ end -}}
{{- $podGoes := or (eq .Values.mode "cluster") (hasKey ($w.stateVolume | default dict) "emptyDir") -}}
{{- if and $confidential (not $offNode) $podGoes }}

Warning: confidential sandboxes are on, and no audit export is set
(audit.export). Each worker keeps its audit records on its own disk: the
attestation of each guest it boots and each token it releases. That disk
goes with the worker pod. When a worker pod goes away, for example when its
machine is replaced, the records on it are lost. A move carries a sandbox's
attestation, token and secret records to its new worker, so those outlive
the old one. Its other records, such as egress and API calls, and the
records of a sandbox that did not move, are still lost. To keep them, set
audit.export.backend to s3 or webhook.
{{- end -}}
{{- end -}}

{{- /* The public socket's folder (enterprise mode), for sandboxd and the edge. */ -}}
{{- define "aerolvm.publicSocketMount" -}}
{{- if (.Values.enterprise | default dict).enabled }}
- { name: public-api, mountPath: {{ include "aerolvm.publicSocketDir" . }} }
{{- end }}
{{- end -}}

{{- define "aerolvm.auditMount" -}}
{{- include "aerolvm.publicSocketMount" . }}
{{- with ((.Values.audit | default dict).credentials | default dict).caBundle }}
{{- if .existingConfigMap }}
- { name: aws-ca, mountPath: /etc/aerolvm/aws-ca, readOnly: true }
{{- end }}
{{- end }}
{{- end -}}

{{- define "aerolvm.auditVolume" -}}
{{- if (.Values.enterprise | default dict).enabled }}
- { name: public-api, emptyDir: {} }
{{- end }}
{{- with ((.Values.audit | default dict).credentials | default dict).caBundle }}
{{- if .existingConfigMap }}
- name: aws-ca
  configMap:
    name: {{ .existingConfigMap }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* The node service account (audit.credentials.serviceAccount), when the
chart makes one. */ -}}
{{- define "aerolvm.nodeServiceAccountName" -}}
{{- $sa := ((.Values.audit | default dict).credentials | default dict).serviceAccount | default dict }}
{{- if $sa.create }}{{ include "aerolvm.nodeServiceAccount" . }}{{ end }}
{{- end -}}

{{/*
The annotations of a node pod, if any (callers trim the result and leave
the annotations key out when it is empty). In enterprise mode, no service
mesh sidecar (review S3): a sidecar delivers outside callers to sandboxd
from loopback, where they would count as the pod itself, and its own mTLS
would sit between nodes that already speak mTLS. Off, the pods are as
before. With IRSA (audit.credentials.serviceAccount), the audit store's
role reaches the agent container only (review S4).
*/}}
{{- define "aerolvm.nodePodAnnotations" -}}
{{- $sa := ((.root.Values.audit | default dict).credentials | default dict).serviceAccount | default dict }}
{{- if (.root.Values.enterprise | default dict).enabled }}
sidecar.istio.io/inject: "false"
linkerd.io/inject: disabled
{{- end }}
{{- if $sa.create }}
eks.amazonaws.com/skip-containers: {{ get (dict "server" "setup" "gateway" "edge,setup" "worker" "runtime,edge,egress,preflight,setup") .role | quote }}
{{- end }}
{{- /* The worker.extraEnv keys this control role's agent takes
(aerolvm.controlPassesExtraEnv). The operator compares only these, not
every SB_CLUSTER_* name: the chart's own fixed SB_CLUSTER_* settings are
not a value anyone set (#2803). Each pod keeps the list it was made with,
so a key taken out is seen too. */}}
{{- if ne .role "worker" }}
{{- $keys := list }}
{{- range $k, $v := (.root.Values.worker.extraEnv | default dict) }}
{{- if include "aerolvm.controlPassesExtraEnv" (dict "k" $k "gateway" (eq $.role "gateway")) }}
{{- $keys = append $keys $k }}
{{- end }}
{{- end }}
{{- with $keys }}
aerolvm.io/extra-env-keys: {{ join "," . | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* Whether a server's or gateway's agent takes the worker.extraEnv key
.k (.gateway: the role is gateway). One place, so the env and the
aerolvm.io/extra-env-keys annotation always agree. */ -}}
{{- define "aerolvm.controlPassesExtraEnv" -}}
{{- $k := .k }}
{{- if or (hasPrefix "SB_CLUSTER_" $k) (eq $k "SB_DEAD_OWNER_GRACE") (eq $k "SB_LOG_LEVEL") (eq $k "SB_NODE_SELF_CALLS") (hasPrefix "SB_CONFIDENTIAL_" $k) (and (not .gateway) (hasPrefix "SB_PLATFORM_VOLUMES_" $k)) -}}
true
{{- end -}}
{{- end -}}

{{- /* One role's pod template, as the pod-templates ConfigMap stores it
(trimmed: the ConfigMap's block adds one newline). The operator stamps
each node's pod from it. */ -}}
{{- define "aerolvm.podTemplate" -}}
{{- $root := .root -}}
metadata:
  labels:
    app.kubernetes.io/instance: {{ $root.Release.Name }}
  {{- with include "aerolvm.nodePodAnnotations" (dict "root" $root "role" .role) | trim }}
  annotations:
    {{- . | nindent 4 }}
  {{- end }}
spec:
  {{- if ne .role "worker" }}
  {{- include "aerolvm.controlPodSpec" (dict "root" $root "role" .role) | nindent 2 }}
  {{- else if eq (include "aerolvm.installMode" $root) "pod" }}
  {{- /* Pod mode: sandboxd and its egress gateway, each sandbox a pod of
  its own (_podmode.tpl). The operator stamps one per worker. */}}
  {{- include "aerolvm.podWorkerPodSpec" (dict "root" $root "cluster" true) | nindent 2 }}
  {{- else }}
  {{- include "aerolvm.workerPodSpec" (dict "root" $root "cluster" true) | nindent 2 }}
  {{- end }}
{{- end -}}

{{- /* spec.podTemplatesDigest (#2803): sha256 of "server:<h>\ngateway:<h>\n
worker:<h>\n", each <h> the sha256 of that role's string as the ConfigMap
stores it. The string is taken after a YAML parse of the same |- block the
ConfigMap writes (fromYaml), not from the text before it, so the two
cannot drift apart: a digest that differed from the stored string would
hold every roll (TestRenderedPodTemplatesDigest). The operator computes
the same from the ConfigMap it reads (podTemplatesDigest in
operator/internal/controller). */ -}}
{{- define "aerolvm.podTemplatesDigest" -}}
{{- $out := "" -}}
{{- range $role := list "server" "gateway" "worker" -}}
{{- $block := printf "v: |-%s\n" (include "aerolvm.podTemplate" (dict "root" $ "role" $role) | nindent 2) -}}
{{- $stored := get (fromYaml $block) "v" -}}
{{- $out = printf "%s%s:%s\n" $out $role ($stored | sha256sum) -}}
{{- end -}}
{{- $out | sha256sum -}}
{{- end -}}

{{- /* The Firecracker warm VM pool (worker.firecracker.warmPool.depth): the
agent's settings that turn it on, or nothing at 0. Its own block, so a
worker that leaves it at 0 renders as before. */ -}}
{{- define "aerolvm.firecrackerWarmPoolEnv" -}}
{{- $fc := .Values.worker.firecracker }}
{{- $depth := toString (($fc.warmPool | default dict).depth | default 0) }}
{{- if not (regexMatch "^[0-9]+$" $depth) }}
{{- fail (printf "worker.firecracker.warmPool.depth is a whole number, 0 or more, got %q" $depth) }}
{{- end }}
{{- if gt (int $depth) 0 }}
{{- if not $fc.enabled }}
{{- fail "worker.firecracker.warmPool.depth needs worker.firecracker.enabled: true" }}
{{- end -}}
{{- if eq (toString ($fc.backend | default "kvm")) "nitro" }}
{{- fail "worker.firecracker.warmPool.depth is the KVM warm pool, which restores snapshots; a Nitro pool (backend: nitro) has none. Use worker.firecracker.nitroParkedPool instead" }}
{{- end -}}
# VMs booted ahead from each template's snapshot, per template. sandboxd
# caps the depth at an eighth of its TAP slots.
- { name: SB_FIRECRACKER_VMM_POOL_ENABLED, value: "true" }
- { name: SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT, value: {{ int $depth | toString | quote }} }
{{- end }}
{{- end -}}

{{- /* worker.isolate.jailUID, the uid and gid each jailed workerd runs as.
In a pod sandboxd checks the image's user file, not the machine's, so it
cannot see that an id is a login user on the machine: the chart refuses
the ids machine images give login users, 1000 to 60000 (UID_MIN and
UID_MAX in /etc/login.defs on Debian, Ubuntu, Amazon Linux and Fedora),
and root's 0. It also refuses an id another process in the pod or on the
node runs as: the WASM workers' 61000 (config.DefaultWasmWorkerID, which
sandboxd refuses even with WASM off), sandboxd's own 65531 in privilege
mode split (rootd.DefaultAgentUID; the root helper refuses it too, and
the chart refuses it in every mode so a change of mode cannot make it
clash), Kubernetes' nonroot 65532 and nobody's 65534 (other pods run as
them), and worker.firecracker.jailerUID
when Firecracker is on (every VM runs as it). And an id no process can
have: past 4294967294 ((uid_t)-1 is "leave the id"). The id is read as
aerolvm.wholeID reads it, and anything that is not a whole number is
refused. */ -}}
{{- define "aerolvm.isolateJailUID" -}}
{{- $v := .Values.worker.isolate.jailUID }}
{{- $s := include "aerolvm.wholeID" $v }}
{{- if not (regexMatch "^[0-9]{1,10}$" $s) }}
{{- fail (printf "worker.isolate.jailUID is a whole number, got %q" (include "aerolvm.idText" $v)) }}
{{- end }}
{{- $n := int64 $s }}
{{- if eq $n 0 }}
{{- fail "worker.isolate.jailUID cannot be 0: every V8 sandbox's workerd would run as root" }}
{{- end }}
{{- if gt $n 4294967294 }}
{{- fail (printf "worker.isolate.jailUID %s is past 4294967294, the largest id a process can have: every V8 group would fail to start" $s) }}
{{- end }}
{{- if and (ge $n 1000) (le $n 60000) }}
{{- fail (printf "worker.isolate.jailUID %s is in 1000 to 60000, the ids machine images give login users: whoever logs in as it on the node could read every V8 sandbox's open files and memory. Use an id above 60000 that no one on the node uses, such as the default 61001" $s) }}
{{- end }}
{{- if eq $n 61000 }}
{{- fail "worker.isolate.jailUID 61000 is the WASM workers' uid, which sandboxd refuses for the V8 jail even with WASM off: an escape from either runtime could read the other's processes. Use another id, such as the default 61001" }}
{{- end }}
{{- if eq $n 65531 }}
{{- fail "worker.isolate.jailUID 65531 is the user sandboxd runs as in privilege mode split: an escaped workerd would run as sandboxd, and could read every file it keeps. Use another id, such as the default 61001" }}
{{- end }}
{{- if or (eq $n 65532) (eq $n 65534) }}
{{- fail (printf "worker.isolate.jailUID %s is %s, which other pods' processes run as: they could read every V8 sandbox's open files. Use an id no one on the node uses, such as the default 61001" $s (ternary "Kubernetes' nonroot user" "nobody" (eq $n 65532))) }}
{{- end }}
{{- /* The jailer's ids as sandboxd reads them: worker.extraEnv's
SB_JAILER_UID/GID win over worker.firecracker.jailerUID. Only with the
jailer on: sandboxd compares the two only then. */}}
{{- if include "aerolvm.jailerOn" . }}
{{- $j := include "aerolvm.jailerUID" . }}
{{- $x := .Values.worker.extraEnv | default dict }}
{{- range $side := list "UID" "GID" }}
{{- $key := printf "SB_JAILER_%s" $side }}
{{- if eq (include "aerolvm.envID" (dict "root" $ "key" $key "def" $j "fallback" "61002")) $s }}
{{- $from := ternary (printf "worker.extraEnv.%s" $key) "worker.firecracker.jailerUID" (hasKey $x $key) }}
{{- $harm := ternary "an escape from a V8 sandbox or a VM could signal the other's processes and read their files" "an escape from a V8 sandbox could read every VM's group-readable files" (eq $side "UID") }}
{{- fail (printf "worker.isolate.jailUID %s is %s, the %s every Firecracker VM runs as: %s. Use another id, such as the default 61001" $s $from (ternary "user" "group" (eq $side "UID")) $harm) }}
{{- end }}
{{- end }}
{{- end }}
{{- $s }}
{{- end -}}

{{- /* "true" when sandboxd runs every Firecracker VM under the jailer:
worker.firecracker.enabled, unless worker.extraEnv turns the jailer off
with SB_FIRECRACKER_USE_JAILER. Read as sandboxd's getEnvBool reads it
(strconv.ParseBool): a value it cannot read keeps the default, on.
sandboxd checks the jailer's ids, alone and against the V8 jail's and the
WASM workers', only then. */ -}}
{{- define "aerolvm.jailerOn" -}}
{{- $x := .Values.worker.extraEnv | default dict }}
{{- $off := has (trim (toString (index $x "SB_FIRECRACKER_USE_JAILER"))) (list "0" "f" "F" "FALSE" "false" "False") }}
{{- if and .Values.worker.firecracker.enabled (not $off) }}true{{ end }}
{{- end -}}

{{- /* An id from values or worker.extraEnv as sandboxd reads it (getEnvInt:
strconv.Atoi, base 10), printed whole, or nothing when it is not a whole
number. A number from a values file is a float64 to Helm, which toString
prints as 4e+06 from a million up: it is printed whole first. Leading
zeros are dropped: sandboxd reads 061000 as 61000, but Helm's int64 reads
it as octal, and a text compare as another id. So is a leading +, which
Atoi takes too: sandboxd reads +61000 as 61000. */ -}}
{{- define "aerolvm.wholeID" -}}
{{- $s := trim (include "aerolvm.idText" .) }}
{{- if regexMatch "^\\+?[0-9]+$" $s }}{{ regexReplaceAll "^\\+?0*([0-9])" $s "${1}" }}{{ end }}
{{- end -}}

{{- /* An id as the user wrote it, for an error: a whole float64 printed
whole, anything else as toString prints it. */ -}}
{{- define "aerolvm.idText" -}}
{{- $s := toString . }}
{{- if kindIs "float64" . }}
{{- $whole := printf "%.0f" . }}
{{- if eq (float64 $whole) . }}{{ $s = $whole }}{{ end }}
{{- end }}
{{- $s }}
{{- end -}}

{{- /* worker.firecracker.jailerUID, the uid and the gid every Firecracker VM
runs as, printed whole (aerolvm.wholeID). Anything that is not a whole
number is refused: sandboxd would not read it, and would run every VM as
its default 61002 (config.DefaultJailerID), not the id asked for. With the
jailer on, the ids sandboxd reads (worker.extraEnv's SB_JAILER_UID/GID
win) are refused as sandboxd refuses them at start: 0, root, and past
4294967294, the largest id a process can have ((uid_t)-1 is "leave the
id", and the jailer's setuid refuses it). The cap is not 2147483647: the
jailer's ids feed no securityContext. */ -}}
{{- define "aerolvm.jailerUID" -}}
{{- $v := .Values.worker.firecracker.jailerUID }}
{{- $s := include "aerolvm.wholeID" $v }}
{{- if not (regexMatch "^[0-9]{1,10}$" $s) }}
{{- fail (printf "worker.firecracker.jailerUID is a whole number, got %q" (include "aerolvm.idText" $v)) }}
{{- end }}
{{- if include "aerolvm.jailerOn" . }}
{{- $x := .Values.worker.extraEnv | default dict }}
{{- range $side := list "UID" "GID" }}
{{- $key := printf "SB_JAILER_%s" $side }}
{{- $id := include "aerolvm.envID" (dict "root" $ "key" $key "def" $s "fallback" "61002") }}
{{- $from := ternary (printf "worker.extraEnv.%s" $key) "worker.firecracker.jailerUID" (hasKey $x $key) }}
{{- if eq $id "0" }}
{{- fail (printf "%s cannot be 0: every Firecracker VM would run as root, and sandboxd refuses it at start. Use a system user of its own, such as the default 990" $from) }}
{{- end }}
{{- if or (gt (len $id) 10) (gt (int64 $id) 4294967294) }}
{{- fail (printf "%s %s is past 4294967294, the largest id a process can have: sandboxd refuses it at start, as every VM create would fail" $from $id) }}
{{- end }}
{{- end }}
{{- end }}
{{- $s }}
{{- end -}}

{{- /* The id sandboxd reads for .key: worker.extraEnv's when it sets one
(it comes last in the agent's env and wins), or .def when it sets none.
getEnvInt falls back to sandboxd's default (.fallback) for a value it
cannot read. Takes a dict: root, key, def, fallback. */ -}}
{{- define "aerolvm.envID" -}}
{{- $x := .root.Values.worker.extraEnv | default dict }}
{{- if hasKey $x .key }}{{ include "aerolvm.wholeID" (index $x .key) | default .fallback }}{{ else }}{{ .def }}{{ end }}
{{- end -}}

{{- /* The jailer shares no uid and no gid with the WASM workers when they
drop privileges (sandboxd's CheckWasmWorkerPeers, #2364): the root helper
shares each VM's files with the jailer's group, so a worker in it could
read them, and sandboxd refuses that at start. Refused here, at install,
instead of a pod that never starts. The chart sets no WASM worker ids, so
they are sandboxd's 61000 (config.DefaultWasmWorkerID). Each setting is
read as sandboxd reads it: worker.extraEnv may turn WASM on
(SB_ENABLE_WASM), stop the drop (SB_WASM_WORKER_DROP_PRIVS), or set either
side's ids, and wins over the chart. Prints nothing. */ -}}
{{- define "aerolvm.checkJailerUID" -}}
{{- $x := .Values.worker.extraEnv | default dict }}
{{- $wasm := .Values.worker.wasm.enabled }}
{{- if hasKey $x "SB_ENABLE_WASM" }}{{ $wasm = has (trim (toString (index $x "SB_ENABLE_WASM"))) (list "1" "t" "T" "TRUE" "true" "True") }}{{ end }}
{{- $drop := not (has (trim (toString (index $x "SB_WASM_WORKER_DROP_PRIVS"))) (list "0" "f" "F" "FALSE" "false" "False")) }}
{{- /* With the jailer off there is no jailer user, and sandboxd compares
nothing. */}}
{{- if and $wasm $drop (include "aerolvm.jailerOn" .) }}
{{- $j := include "aerolvm.jailerUID" . }}
{{- range $side := list "UID" "GID" }}
{{- $jKey := printf "SB_JAILER_%s" $side }}
{{- $wKey := printf "SB_WASM_WORKER_%s" $side }}
{{- $jailer := include "aerolvm.envID" (dict "root" $ "key" $jKey "def" $j "fallback" "61002") }}
{{- $worker := include "aerolvm.envID" (dict "root" $ "key" $wKey "def" "61000" "fallback" "61000") }}
{{- if eq $jailer $worker }}
{{- $jFrom := ternary (printf "worker.extraEnv.%s" $jKey) "worker.firecracker.jailerUID" (hasKey $x $jKey) }}
{{- $wFrom := ternary (printf "worker.extraEnv.%s" $wKey) "sandboxd's default" (hasKey $x $wKey) }}
{{- $harm := ternary "an escape from a VM or a WASM sandbox could signal the other's processes and read their files" "a WASM worker in the jailer's group could read every VM's files" (eq $side "UID") }}
{{- fail (printf "the Firecracker jailer's %s (%s) and the WASM workers' %s (%s) are both %s: %s, and sandboxd refuses it at start. Change one of them; the jailer's default is 990" (lower $side) $jFrom (lower $side) $wFrom $jailer $harm) }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* The database's WAL size limit (worker.database.walSizeLimit): the
agent's SB_DB_WAL_SIZE_LIMIT, or nothing when it is empty, so a worker that
leaves it alone renders as before. 0 is a value (cut the WAL back after
each checkpoint), not "off". A number from a values file is a float64 to
Helm, and toString would print 4194304 as 4.194304e+06: it is printed as a
whole number first, and anything that is not one is refused, as is one of
more than 18 digits: sandboxd reads it as an int64 and would refuse to
start on every worker. */ -}}
{{- define "aerolvm.dbWALSizeLimitEnv" -}}
{{- $v := (.Values.worker.database | default dict).walSizeLimit }}
{{- if not (kindIs "invalid" $v) }}
{{- $s := toString $v }}
{{- if kindIs "float64" $v }}
{{- $whole := printf "%.0f" $v }}
{{- if eq (float64 $whole) $v }}{{ $s = $whole }}{{ end }}
{{- end }}
{{- if ne $s "" }}
{{- if not (regexMatch "^[0-9]{1,18}$" $s) }}
{{- fail (printf "worker.database.walSizeLimit is a whole number of bytes, 0 or more, at most 18 digits, got %q" (toString $v)) }}
{{- end }}
{{- /* The extraEnv copy would come later on the pod and win, without a
word. */}}
{{- if hasKey (.Values.worker.extraEnv | default dict) "SB_DB_WAL_SIZE_LIMIT" }}
{{- fail "SB_DB_WAL_SIZE_LIMIT is set twice: keep worker.database.walSizeLimit and remove worker.extraEnv.SB_DB_WAL_SIZE_LIMIT." }}
{{- end -}}
# The WAL is cut back to this size after each checkpoint, so a commit
# writes new pages instead of reading old ones back from disk first.
- { name: SB_DB_WAL_SIZE_LIMIT, value: {{ $s | quote }} }
{{- end }}
{{- end }}
{{- end -}}

{{- /* "true" for a remote cell's install (cluster.orchestrator.remote):
its gateways and workers, with the orchestrator elsewhere. */ -}}
{{- define "aerolvm.remoteCell" -}}
{{- if and (eq .Values.mode "cluster") (ne ((.Values.cluster.orchestrator.remote | default dict).apiURL | default "") "") }}true{{ end }}
{{- end -}}

{{- /* A remote cell's way out through an HTTP CONNECT proxy
(cluster.orchestrator.remote.proxy, #2128), as env entries: HTTPS_PROXY and
NO_PROXY, for the gateways' and workers' agent (setup copies its env, for
the join) and for the operator. sandboxd takes the proxy for the link and a
remote join only; every dial inside the cell stays direct. NO_PROXY keeps
the cluster's own names and the Kubernetes API off it: Kubernetes fills
in $(KUBERNETES_SERVICE_HOST), the API's address, from the pod's service
environment, which every pod has. Empty outside a remote cell or with no
url. The url is never echoed: it may hold the proxy's password. */ -}}
{{- define "aerolvm.remoteProxyEnv" -}}
{{- if include "aerolvm.remoteCell" . }}
{{- $p := .Values.cluster.orchestrator.remote.proxy | default dict }}
{{- with $p.url }}
{{- if not (regexMatch "^https?://[^/?#\\s]+/?$" .) }}
{{- fail "cluster.orchestrator.remote.proxy.url is the proxy's http:// or https:// URL, a host and port and nothing after them, such as http://proxy.example.com:3128" }}
{{- end }}
{{- range $k, $_ := ($.Values.worker.extraEnv | default dict) }}
{{- if has (upper $k) (list "HTTPS_PROXY" "NO_PROXY") }}
{{- fail (printf "%s is set twice: cluster.orchestrator.remote.proxy sets it; remove worker.extraEnv.%s." (upper $k) $k) }}
{{- end }}
{{- end }}
{{- $no := list "$(KUBERNETES_SERVICE_HOST)" "localhost" "127.0.0.1" ".svc" ".cluster.local" }}
{{- range splitList "," ($p.noProxy | default "") }}
{{- with trim . }}{{ $no = append $no . }}{{ end }}
{{- end }}
- { name: HTTPS_PROXY, value: {{ . | quote }} }
- { name: NO_PROXY, value: {{ join "," $no | quote }} }
{{- end }}
{{- end }}
{{- end -}}

{{- /* The Secret a remote cell's gateways keep their token signing state
in (gateway-signer.yaml). */ -}}
{{- define "aerolvm.gatewaySignerSecret" -}}
{{ .Values.cluster.name }}-gateway-signer
{{- end -}}

{{- /* The ConfigMap a remote cell's gateways publish their root to
(#2004, gateway-signer.yaml), in their namespace and the workers'. */ -}}
{{- define "aerolvm.gatewayRootConfigMap" -}}
{{ .Values.cluster.name }}-gateway-root
{{- end -}}

{{- /* "true" when a remote cell's gateways and workers mount the root
ConfigMap and check every key the gateways hand them with it alone
(cluster.orchestrator.remote.gatewayRootPin, on by default). Off, they
take no gateway key at all: the emergency stop, never a way to run. */ -}}
{{- define "aerolvm.gatewayRootPinned" -}}
{{- if and (include "aerolvm.remoteCell" .) (ne (toString (.Values.cluster.orchestrator.remote | default dict).gatewayRootPin) "false") }}true{{ end -}}
{{- end -}}

{{- define "aerolvm.gatewayRootEnv" -}}
{{- if include "aerolvm.gatewayRootPinned" . }}
- { name: SB_GATEWAY_ROOT_FILE, value: /etc/aerolvm/gateway-root/roots }
{{- end }}
{{- end -}}

{{- /* The whole ConfigMap as a folder, not a subPath: kubelet updates a
folder mount when the gateways write a new root, and never a subPath. */ -}}
{{- define "aerolvm.gatewayRootMount" -}}
{{- if include "aerolvm.gatewayRootPinned" . }}
- { name: gateway-root, mountPath: /etc/aerolvm/gateway-root, readOnly: true }
{{- end }}
{{- end -}}

{{- define "aerolvm.gatewayRootVolume" -}}
{{- if include "aerolvm.gatewayRootPinned" . }}
- name: gateway-root
  configMap:
    name: {{ include "aerolvm.gatewayRootConfigMap" . }}
{{- end }}
{{- end -}}

{{- /* The operator's shape (cluster.operator.enabled and scope; #1900,
Phase 6 item 6). A key the values lack counts as its default, so a `helm
upgrade --reuse-values` from a release before these keys keeps its operator
as it was. */ -}}
{{- define "aerolvm.operatorEnabled" -}}
{{- $op := .Values.cluster.operator | default dict -}}
{{- if or (not (hasKey $op "enabled")) $op.enabled }}true{{ end -}}
{{- end -}}

{{- /* "namespace" (the operator runs this release's cell) or "cluster" (one
shared operator for every trial cell in the Kubernetes cluster, and no cell
here). */ -}}
{{- define "aerolvm.operatorScope" -}}
{{- $scope := toString ((.Values.cluster.operator | default dict).scope | default "namespace") -}}
{{- if not (has $scope (list "namespace" "cluster")) -}}
{{- fail (printf "cluster.operator.scope is namespace or cluster, got %q" $scope) -}}
{{- end -}}
{{- $scope -}}
{{- end -}}

{{- /* sharedOperator: this release is a shared operator (scope cluster). */ -}}
{{- define "aerolvm.sharedOperator" -}}
{{- if and (eq .Values.mode "cluster") (eq (include "aerolvm.operatorScope" .) "cluster") }}true{{ end -}}
{{- end -}}

{{- /* The label that marks a trial cell's namespace for a shared operator's
webhooks. The script that makes the namespace sets it. */ -}}
{{- define "aerolvm.trialCellLabel" -}}aerolvm.io/trial-cell{{- end -}}

{{- /* hostedCell: a cell of a Kubernetes cluster that a shared operator
serves (cluster.operator.sharedNamespace set). The shared operator runs it
(enabled false), or, after trial to paid, an operator of its own. Such
cells may be releases of one name, or of names that run into each
other's namespaces, so nothing a cell renders outside its namespace may
take a name another cell would use (outsideName).
It is control-only: its workers are in the customer's cell, so it has no
worker namespace here. */ -}}
{{- define "aerolvm.hostedCell" -}}
{{- if and (eq .Values.mode "cluster") (not (include "aerolvm.sharedOperator" .)) (.Values.cluster.operator | default dict).sharedNamespace }}true{{ end -}}
{{- end -}}

{{- /* outsideName: the name of an object outside the release namespace
(cluster-scoped, or in default), from (list $ name). A hosted cell adds
its namespace after a dot; any other install keeps name. A namespace has
no dot, so the last dot splits the two parts, and no two cells get one
name. A dash would not: release x in namespace y-operator-z and release
x-operator-y in namespace z would both give x-operator-y-operator-z. Every
object that takes this name (RBAC objects and a
ValidatingWebhookConfiguration) allows a dot in it. */ -}}
{{- define "aerolvm.outsideName" -}}
{{- $root := index . 0 -}}
{{- if include "aerolvm.hostedCell" $root -}}
{{- printf "%s.%s" (index . 1) $root.Release.Namespace -}}
{{- else -}}
{{- index . 1 -}}
{{- end -}}
{{- end -}}

{{- /*
aerolvm.joinTrustedProxies is cluster.join.trustedProxies as one value,
comma-separated, for the AerolCluster's orchestrator.controlOnly.join
(#2785), after checking each entry: a CIDR range, never one of every
address (0.0.0.0/0, ::/0), which would let any caller say whose join it
carries. The CRD's schema, the operator and sandboxd check the ranges
again; a failure here names the value to fix.
*/}}
{{- define "aerolvm.joinTrustedProxies" -}}
{{- $list := dig "join" "trustedProxies" list (.Values.cluster | default dict) }}
{{- if not (kindIs "slice" $list) }}
{{- fail "cluster.join.trustedProxies is a list of CIDR ranges, such as [10.0.0.0/28]" }}
{{- end }}
{{- if gt (len $list) 16 }}
{{- fail (printf "cluster.join.trustedProxies takes at most 16 ranges, got %d: name the proxies' subnets, one per zone" (len $list)) }}
{{- end }}
{{- $out := list }}
{{- range $i, $c := $list }}
{{- $s := toString $c }}
{{- $v4 := regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$" $s }}
{{- $v6 := regexMatch "^[0-9a-fA-F:]*:[0-9a-fA-F:]*(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$" $s }}
{{- if not (or $v4 $v6) }}
{{- fail (printf "cluster.join.trustedProxies[%d]: %q is not an address or a CIDR range, such as 10.0.0.0/28" $i $s) }}
{{- end }}
{{- if hasSuffix "/0" $s }}
{{- fail (printf "cluster.join.trustedProxies[%d]: %q trusts every address; name the proxies' own ranges" $i $s) }}
{{- end }}
{{- /* The widest range is /16 for IPv4, /48 for IPv6: a wider one would
take in pod, node or client addresses, whose headers would be believed. */}}
{{- if contains "/" $s }}
{{- $bits := atoi (last (splitList "/" $s)) }}
{{- $min := ternary 16 48 $v4 }}
{{- if lt $bits $min }}
{{- fail (printf "cluster.join.trustedProxies[%d]: %q is wider than /%d; name the proxies' own subnets only, never pod, node or client ranges" $i $s $min) }}
{{- end }}
{{- end }}
{{- $out = append $out $s }}
{{- end }}
{{- join "," $out }}
{{- end }}

{{- /*
aerolvm.joinProxyHeader is cluster.join.proxyHeader, checked: required
(the default) or optional, the servers' SB_CLUSTER_JOIN_PROXY_HEADER.
*/}}
{{- define "aerolvm.joinProxyHeader" -}}
{{- $v := dig "join" "proxyHeader" "required" (.Values.cluster | default dict) | toString }}
{{- if not (has $v (list "required" "optional")) }}
{{- fail (printf "cluster.join.proxyHeader is required or optional, got %q" $v) }}
{{- end }}
{{- $v }}
{{- end }}

{{- /* aerolvm.checkDuration fails the render when .value is set and is not
a Go duration (hours, minutes or seconds, largest unit first, each once,
up to 6 digits: never past Go's limit, about 2,562,047h; no d), the
AerolCluster CRD's own pattern (#2825). .name is the value's name, for the message. */ -}}
{{- define "aerolvm.checkDuration" -}}
{{- if not (kindIs "invalid" .value) }}
{{- /* A bare YAML number (drainWindow: 0, or --set ...=0) renders as a
number, which the CRD's type: string refuses with a type error; say how
to write it instead. */}}
{{- if not (kindIs "string" .value) }}
{{- fail (printf "%s is %v, not a string: a Go duration is a string, so quote it, such as \"0\", \"15m\" or \"720h\"" .name .value) }}
{{- end }}
{{- $v := toString .value }}
{{- if or (lt (len $v) 1) (gt (len $v) 64) (not (regexMatch "^(0|([0-9]{1,6}(\\.[0-9]{1,9})?h)?([0-9]{1,6}(\\.[0-9]{1,9})?m)?([0-9]{1,6}(\\.[0-9]{1,9})?s)?([0-9]{1,6}(\\.[0-9]{1,9})?ms)?([0-9]{1,6}(\\.[0-9]{1,9})?(us|µs))?([0-9]{1,6}(\\.[0-9]{1,9})?ns)?)$" $v)) }}
{{- fail (printf "%s is a Go duration in hours, minutes or seconds, largest unit first, each unit once, up to 6 digits, such as 720h, 1h30m or 15m, got %q (no d: write 72h for 3 days)" .name $v) }}
{{- end }}
{{- end }}
{{- end -}}
