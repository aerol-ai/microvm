{{- /*
aerolvm.extraEgressPeers renders networkPolicy.extraEgressPeers as egress
rules of the worker pod's policy (networkpolicy.yaml), one rule per entry,
after checking each (#2780). A pod is opened by its labels: some network
plugins (Cilium by default) never match a CIDR rule to a pod they manage,
so extraEgressCIDRs cannot admit an in-cluster key store. The checks keep
the wall a wall: every entry names its ports, and no peer selects every pod
(a rule `aerolvm k8s verify` would fail, as it fails a whole private range).
*/}}
{{- define "aerolvm.extraEgressPeers" }}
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
{{- fail (printf "%s.to: list at least one peer (a namespaceSelector and/or a podSelector)" $at) }}
{{- end }}
{{- if or (not (kindIs "slice" $r.ports)) (empty $r.ports) }}
{{- fail (printf "%s.ports: list the ports to open, such as { protocol: TCP, port: 8200 }; a rule with no ports opens every port of the pods" $at) }}
{{- end }}
{{- range $j, $p := $r.to }}
{{- $pat := printf "%s.to[%d]" $at $j }}
{{- if not (kindIs "map" $p) }}
{{- fail (printf "%s: each peer is a map with a namespaceSelector and/or a podSelector" $pat) }}
{{- end }}
{{- if hasKey $p "ipBlock" }}
{{- fail (printf "%s: an ipBlock goes in networkPolicy.extraEgressCIDRs; this list opens pods by their labels" $pat) }}
{{- end }}
{{- range $k, $_ := $p }}
{{- if not (has $k (list "namespaceSelector" "podSelector")) }}
{{- fail (printf "%s: %s is not a field of a peer; a peer takes namespaceSelector and podSelector" $pat $k) }}
{{- end }}
{{- end }}
{{- $ns := $p.namespaceSelector | default dict }}
{{- $pod := $p.podSelector | default dict }}
{{- if not (or $ns.matchLabels $ns.matchExpressions $pod.matchLabels $pod.matchExpressions) }}
{{- fail (printf "%s selects every pod: name the key store's namespace (namespaceSelector) or its pods (podSelector) by label" $pat) }}
{{- end }}
{{- end }}
    # Pods opened on purpose (networkPolicy.extraEgressPeers[{{ $i }}]).
    - to:
        {{- toYaml $r.to | nindent 8 }}
      ports:
        {{- toYaml $r.ports | nindent 8 }}
{{- end }}
{{- end }}
