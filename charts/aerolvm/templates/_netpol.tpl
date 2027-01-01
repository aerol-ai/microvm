{{- /*
aerolvm.extraEgressPeers renders networkPolicy.extraEgressPeers as egress
rules of the worker pod's policy (networkpolicy.yaml), one rule per entry,
after checking each (#2780). A pod is opened by its labels: some network
plugins (Cilium by default) never match a CIDR rule to a pod they manage,
so extraEgressCIDRs cannot admit an in-cluster key store.

The checks keep the wall a wall. The worker pod is privileged and carries
every sandbox's traffic, so a peer must name both a namespace and pods in
it, each by a label value it lists: matchLabels, or matchExpressions with
the In operator only. Exists, DoesNotExist and NotIn select every object
but a few, so they are refused (#2794 review). A namespaceSelector names
namespaces by kubernetes.io/metadata.name alone: matchLabels with that one
key, or one matchExpressions entry with that key, operator In and the names
listed. Any other label (pod-security.kubernetes.io/enforce, a team's) can
pick the cell's own namespaces, and then so could a podSelector on the
cell's pods. With names alone, the last check is complete: a peer may not
name the cell's own namespaces (the release's and the worker namespace),
where its servers and workers are. Every entry names its ports.
*/}}
{{- define "aerolvm.extraEgressPeers" }}
{{- $own := list .Release.Namespace }}
{{- if eq .Values.mode "cluster" }}
{{- $own = append $own .Values.cluster.workerNamespace }}
{{- end }}
{{- range $i, $r := .Values.networkPolicy.extraEgressPeers }}
{{- $at := printf "networkPolicy.extraEgressPeers[%d]" $i }}
{{- if not (kindIs "map" $r) }}
{{- fail (printf "%s: each entry is a map with to (the peers) and ports" $at) }}
{{- end }}
{{- range $k, $_ := $r }}
{{- if not (has $k (list "to" "ports")) }}
{{- fail (printf "%s: %s is not a field of an entry; an entry takes to and ports" $at $k) }}
{{- end }}
{{- end }}
{{- if or (not (kindIs "slice" $r.to)) (empty $r.to) }}
{{- fail (printf "%s.to: list at least one peer (a namespaceSelector and a podSelector)" $at) }}
{{- end }}
{{- if or (not (kindIs "slice" $r.ports)) (empty $r.ports) }}
{{- fail (printf "%s.ports: list the ports to open, such as { protocol: TCP, port: 8200 }; a rule with no ports opens every port of the pods" $at) }}
{{- end }}
{{- range $j, $p := $r.to }}
{{- $pat := printf "%s.to[%d]" $at $j }}
{{- if not (kindIs "map" $p) }}
{{- fail (printf "%s: each peer is a map with a namespaceSelector and a podSelector" $pat) }}
{{- end }}
{{- if hasKey $p "ipBlock" }}
{{- fail (printf "%s: an ipBlock goes in networkPolicy.extraEgressCIDRs; this list opens pods by their labels" $pat) }}
{{- end }}
{{- range $k, $_ := $p }}
{{- if not (has $k (list "namespaceSelector" "podSelector")) }}
{{- fail (printf "%s: %s is not a field of a peer; a peer takes namespaceSelector and podSelector" $pat $k) }}
{{- end }}
{{- end }}
{{- range $sel := list "namespaceSelector" "podSelector" }}
{{- $s := index $p $sel }}
{{- $sat := printf "%s.%s" $pat $sel }}
{{- if not (kindIs "map" $s) }}
{{- fail (printf "%s: name the key store's %s by a label: a peer with no %s opens %s" $sat (ternary "namespace" "pods" (eq $sel "namespaceSelector")) $sel (ternary "the worker's own namespace" "every pod of the namespace" (eq $sel "namespaceSelector"))) }}
{{- end }}
{{- range $k, $_ := $s }}
{{- if not (has $k (list "matchLabels" "matchExpressions")) }}
{{- fail (printf "%s: %s is not a field of a selector; a selector takes matchLabels and matchExpressions" $sat $k) }}
{{- end }}
{{- end }}
{{- $listed := false }}
{{- range $k, $v := ($s.matchLabels | default dict) }}
{{- $listed = true }}
{{- if and (eq $sel "namespaceSelector") (eq $k "kubernetes.io/metadata.name") (has (toString $v) $own) }}
{{- fail (printf "%s names namespace %s, one of this cell's own (%s): its servers and workers are there. Name the key store's namespace" $sat (toString $v) (join ", " $own)) }}
{{- end }}
{{- end }}
{{- range $e := ($s.matchExpressions | default list) }}
{{- if not (kindIs "map" $e) }}
{{- fail (printf "%s: each matchExpressions entry is a map with key, operator In and values" $sat) }}
{{- end }}
{{- if or (ne (toString $e.operator) "In") (empty $e.values) }}
{{- fail (printf "%s: each matchExpressions entry must be operator In with its values listed; Exists, DoesNotExist and NotIn select almost everything" $sat) }}
{{- end }}
{{- $listed = true }}
{{- if and (eq $sel "namespaceSelector") (eq (toString $e.key) "kubernetes.io/metadata.name") }}
{{- range $v := $e.values }}
{{- if has (toString $v) $own }}
{{- fail (printf "%s names namespace %s, one of this cell's own (%s): its servers and workers are there. Name the key store's namespace" $sat (toString $v) (join ", " $own)) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- if not $listed }}
{{- fail (printf "%s selects everything: name the key store's %s by a label value (matchLabels, or matchExpressions with In)" $sat (ternary "namespace" "pods" (eq $sel "namespaceSelector"))) }}
{{- end }}
{{- if eq $sel "namespaceSelector" }}
{{- $ml := $s.matchLabels | default dict }}
{{- $me := $s.matchExpressions | default list }}
{{- $byName := false }}
{{- if and (eq (len $ml) 1) (empty $me) (hasKey $ml "kubernetes.io/metadata.name") }}
{{- $byName = true }}
{{- else if and (empty $ml) (eq (len $me) 1) }}
{{- if eq (toString (index $me 0).key) "kubernetes.io/metadata.name" }}
{{- $byName = true }}
{{- end }}
{{- end }}
{{- if not $byName }}
{{- fail (printf "%s may name namespaces by kubernetes.io/metadata.name alone: matchLabels with that one key, or one matchExpressions entry with that key, operator In and the names listed. Another label (pod-security.kubernetes.io/enforce, say) can pick this cell's own namespaces (%s), where its servers and workers are" $sat (join ", " $own)) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
    # Pods opened on purpose (networkPolicy.extraEgressPeers[{{ $i }}]).
    - to:
        {{- toYaml $r.to | nindent 8 }}
      ports:
        {{- toYaml $r.ports | nindent 8 }}
{{- end }}
{{- end }}
