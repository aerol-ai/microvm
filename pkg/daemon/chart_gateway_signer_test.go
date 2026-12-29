package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A remote cell's gateways keep their token signing state in one Secret
// (plans/managed-sandbox-plane.md Phase 4b; gateway-signer.yaml,
// internal/gatewaysigner). The gateway pods now carry a Kubernetes API
// token, so what that token may do is held here, exactly: get and update on
// that one Secret name, nothing else, and only the agent container holds
// the token.

// remoteCellFlags render a remote cell: gateways and workers, with the
// orchestrator elsewhere. The chart refuses a remote cell without role
// pins on its own CA (4h review), so these set the pinned form a real
// install uses.
var remoteCellFlags = append(slices.Clone(chartClusterFlags),
	"--set", "cluster.externalCA.issuerRef.name=data-plane-ca",
	"--set", "cluster.externalCA.rolePins.orchestrator={sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
	"--set", "cluster.externalCA.rolePins.dataPlane={sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd}",
	"--set", "cluster.orchestrator.remote.apiURL=https://orchestrator.example",
	"--set", "cluster.orchestrator.remote.joinURL=https://join.orchestrator.example:443",
	"--set", "cluster.orchestrator.remote.endpoints={link.orchestrator.example:443}",
	"--set", "cluster.orchestrator.remote.enrollmentSecret=enrollment",
	"--set", "cluster.orchestrator.remote.insecureDataRing=true",
	"--set", "identity.enabled=true")

const (
	signerSecret  = "aerolvm-gateway-signer"
	gatewayAcct   = "aerolvm-gateway"
	signerEnv     = "SB_CLUSTER_GATEWAY_SIGNER_SECRET"
	signerTokenVo = "gateway-api-token"
	rootMap       = "aerolvm-gateway-root"
	rootVolume    = "gateway-root"
	workerNS      = "aerolvm-workers"
)

// signerRules are the gateways' rules in their own namespace: the signer
// Secret, the root ConfigMap (#2004), and with an identity file its
// ConfigMap, read only.
func signerRules(identityConfigMap string) []any {
	rules := []any{
		map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "resourceNames": []any{signerSecret}, "verbs": []any{"get", "update"}},
		map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "resourceNames": []any{rootMap}, "verbs": []any{"get", "update"}},
	}
	if identityConfigMap != "" {
		rules = append(rules, map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "resourceNames": []any{identityConfigMap}, "verbs": []any{"get"}})
	}
	return rules
}

// gatewayRights checks the gateways' account is bound to the signer Role
// and the workers' root Role, and nothing else.
func gatewayRights(t *testing.T, docs []map[string]any) {
	t.Helper()
	got := rulesGrantedTo(docs, gatewayAcct)
	if len(got) != 2 || got["Role/"+signerSecret] == nil || got["Role/"+rootMap] == nil {
		t.Fatalf("the gateway account is bound to %v, want the signer Role and the workers' root Role alone", got)
	}
}

// podTemplate is the operator's pod template for role in a render.
func podTemplate(t *testing.T, rendered, role string) map[string]any {
	t.Helper()
	for _, doc := range chartDocs(t, rendered) {
		name, _ := dig(doc, "metadata")["name"].(string)
		body, _ := dig(doc, "data")[role].(string)
		if doc["kind"] != "ConfigMap" || !strings.HasSuffix(name, "-pod-templates") || body == "" {
			continue
		}
		var tmpl map[string]any
		if err := yaml.Unmarshal([]byte(body), &tmpl); err != nil {
			t.Fatal(err)
		}
		return dig(tmpl, "spec")
	}
	t.Fatalf("no %s pod template", role)
	return nil
}

// containersMounting lists the containers (init ones too) of spec that
// mount volume.
func containersMounting(spec map[string]any, volume string) []string {
	var out []string
	for _, key := range []string{"initContainers", "containers"} {
		list, _ := spec[key].([]any)
		for _, c := range list {
			m, _ := c.(map[string]any)
			mounts, _ := m["volumeMounts"].([]any)
			for _, v := range mounts {
				if vm, _ := v.(map[string]any); vm["name"] == volume {
					out = append(out, fmt.Sprint(m["name"]))
				}
			}
		}
	}
	return out
}

func hasEnv(spec map[string]any, name string) bool {
	list, _ := spec["containers"].([]any)
	for _, c := range list {
		m, _ := c.(map[string]any)
		env, _ := m["env"].([]any)
		for _, e := range env {
			if kv, _ := e.(map[string]any); kv["name"] == name {
				return true
			}
		}
	}
	return false
}

// rulesGrantedTo is every RBAC rule the render binds to the service
// account name, by the role that holds it.
func rulesGrantedTo(docs []map[string]any, account string) map[string][]any {
	out := map[string][]any{}
	for _, b := range docs {
		if b["kind"] != "RoleBinding" && b["kind"] != "ClusterRoleBinding" {
			continue
		}
		subjects, _ := b["subjects"].([]any)
		bound := false
		for _, s := range subjects {
			if m, _ := s.(map[string]any); m["kind"] == "ServiceAccount" && m["name"] == account {
				bound = true
			}
		}
		if !bound {
			continue
		}
		ref := dig(b, "roleRef")
		role := chartObject(docs, fmt.Sprint(ref["kind"]), fmt.Sprint(ref["name"]))
		if role == nil {
			// A role the chart does not make (system:auth-delegator, say).
			out[fmt.Sprint(ref["kind"], "/", ref["name"])] = nil
			continue
		}
		rules, _ := role["rules"].([]any)
		out[fmt.Sprint(ref["kind"], "/", ref["name"])] = rules
	}
	return out
}

func TestChartGatewaySigner(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, remoteCellFlags...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)

	t.Run("the Secret is made empty and kept", func(t *testing.T) {
		s := chartObject(docs, "Secret", signerSecret)
		if s == nil {
			t.Fatal("no signer Secret")
		}
		if s["type"] != "Opaque" || s["data"] != nil || s["stringData"] != nil {
			t.Fatalf("the chart writes the signer Secret's data: type %v, data %v, stringData %v", s["type"], s["data"], s["stringData"])
		}
		if dig(s, "metadata", "annotations")["helm.sh/resource-policy"] != "keep" {
			t.Fatal("an uninstall would drop the signing state: no keep policy")
		}
	})

	t.Run("the Role grants get and update on that one Secret and the root ConfigMap, nothing else", func(t *testing.T) {
		role := chartObject(docs, "Role", signerSecret)
		if role == nil {
			t.Fatal("no signer Role")
		}
		if want := signerRules(""); !reflect.DeepEqual(role["rules"], want) {
			t.Fatalf("signer Role rules = %v, want exactly %v", role["rules"], want)
		}
		rb := chartObject(docs, "RoleBinding", signerSecret)
		wantRef := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": signerSecret}
		wantSubjects := []any{map[string]any{"kind": "ServiceAccount", "name": gatewayAcct, "namespace": "aerolvm-system"}}
		if rb == nil || !reflect.DeepEqual(rb["roleRef"], wantRef) || !reflect.DeepEqual(rb["subjects"], wantSubjects) {
			t.Fatalf("signer RoleBinding = %v", rb)
		}
		// Every right the gateways' account has in this render: the signer
		// Role and the workers' root Role, so the token reaches no other
		// Secret.
		gatewayRights(t, docs)
		// No other account may touch the Secret.
		for _, d := range chartKinds(docs, "RoleBinding") {
			if dig(d, "roleRef")["name"] == signerSecret && d["metadata"].(map[string]any)["name"] != signerSecret {
				t.Fatalf("another binding to the signer Role: %v", d["metadata"])
			}
		}
	})

	t.Run("one gateway account", func(t *testing.T) {
		n := 0
		for _, sa := range chartKinds(docs, "ServiceAccount") {
			if dig(sa, "metadata")["name"] == gatewayAcct {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%d %s accounts, want 1", n, gatewayAcct)
		}
	})

	gw := podTemplate(t, out, "gateway")
	t.Run("the gateway's token reaches its agent container alone", func(t *testing.T) {
		if gw["serviceAccountName"] != gatewayAcct || gw["automountServiceAccountToken"] != false {
			t.Fatalf("gateway account %v, automount %v; want %s and false", gw["serviceAccountName"], gw["automountServiceAccountToken"], gatewayAcct)
		}
		if got := containersMounting(gw, signerTokenVo); !slices.Equal(got, []string{"agent"}) {
			t.Fatalf("the token is mounted in %v, want the agent only", got)
		}
		vol := volumeOf(gw, signerTokenVo)
		sources, _ := dig(vol, "projected")["sources"].([]any)
		var kinds []string
		for _, s := range sources {
			for k := range s.(map[string]any) {
				kinds = append(kinds, k)
			}
		}
		slices.Sort(kinds)
		if !slices.Equal(kinds, []string{"configMap", "downwardAPI", "serviceAccountToken"}) {
			t.Fatalf("token volume sources %v", kinds)
		}
		if mounts := mountsOf(t, gw, "agent"); mounts[signerTokenVo] != "/var/run/secrets/kubernetes.io/serviceaccount:true" {
			t.Fatalf("token mounted at %q, want read only where sandboxd's in-cluster client reads it", mounts[signerTokenVo])
		}
		if env := controlEnv(t, out, "gateway"); env[signerEnv] != signerSecret {
			t.Fatalf("%s = %q, want %s", signerEnv, env[signerEnv], signerSecret)
		}
	})

	t.Run("gateways stay off workers' machines by default", func(t *testing.T) {
		terms, _ := dig(gw, "affinity", "podAntiAffinity")["preferredDuringSchedulingIgnoredDuringExecution"].([]any)
		if len(terms) != 1 {
			t.Fatalf("anti-affinity %v", dig(gw, "affinity"))
		}
		term := dig(terms[0].(map[string]any), "podAffinityTerm")
		labels := dig(term, "labelSelector", "matchLabels")
		if term["topologyKey"] != "kubernetes.io/hostname" || labels["app.kubernetes.io/component"] != "worker" || labels["aerolvm.io/cluster"] != "aerolvm" {
			t.Fatalf("anti-affinity term %v", term)
		}
		if ns := fmt.Sprint(term["namespaces"]); ns != "[aerolvm-system aerolvm-workers]" {
			t.Fatalf("anti-affinity namespaces %s, want the gateways' and the workers'", ns)
		}
	})

	t.Run("a worker gets none of it", func(t *testing.T) {
		wk := podTemplate(t, out, "worker")
		if wk["serviceAccountName"] == gatewayAcct || hasEnv(wk, signerEnv) || volumeOf(wk, signerTokenVo) != nil {
			t.Fatalf("a worker pod has the gateway's account, setting or token: %v", wk["serviceAccountName"])
		}
	})
}

// With an identity file, the signer gateways read its ConfigMap through
// the API (#2168 Q3): one more rule, get on that one ConfigMap by name,
// and the setting that names it, on the gateways only. sandboxd boots with
// what the chart sets. Without a file, neither.
func TestChartGatewaySignerIdentityConfigMap(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		cm    string
	}{
		{"the chart's own file", []string{"--set", "identity.file.content=version: 1"}, "t-identity"},
		{"an existing ConfigMap", []string{"--set", "identity.file.existingConfigMap=corp-identity", "--set", "identity.file.key=sso.yaml"}, "corp-identity"},
		{"no file", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(remoteCellFlags), tc.flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			docs := chartDocs(t, out)
			want := signerRules(tc.cm)
			if role := chartObject(docs, "Role", signerSecret); role == nil || !reflect.DeepEqual(role["rules"], want) {
				t.Fatalf("signer Role rules = %v, want exactly %v", role["rules"], want)
			}
			gatewayRights(t, docs)
			const cmEnv = "SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP"
			if env := controlEnv(t, out, "gateway"); env[cmEnv] != tc.cm {
				t.Fatalf("%s = %q, want %q", cmEnv, env[cmEnv], tc.cm)
			}
			if hasEnv(podTemplate(t, out, "worker"), cmEnv) {
				t.Fatalf("a worker has %s", cmEnv)
			}
			// What the operator adds on a remote cell's gateway, as in
			// TestChartGatewaySignerReachesSandboxd.
			orch := filepath.Join(t.TempDir(), "orchestrator.json")
			if err := os.WriteFile(orch, []byte(`{"endpoints":["link.orchestrator.example:443"]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
			t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", orch)
			t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
			setRemoteCellPins(t)
			cfg, err := controlEnvLoad(t, out, "gateway")
			if err != nil {
				t.Fatalf("sandboxd refuses the gateway's settings: %v", err)
			}
			if cfg.ClusterGatewayIdentityConfigMap != tc.cm {
				t.Fatalf("sandboxd reads the ConfigMap %q, want %q", cfg.ClusterGatewayIdentityConfigMap, tc.cm)
			}
		})
	}
}

// workerAntiAffinity: required makes it a rule, none drops it, and
// anything else fails the install.
func TestChartGatewaySignerAntiAffinity(t *testing.T) {
	helm := chartHelm(t)
	render := func(v string) (map[string]any, error) {
		out, err := renderChart(helm, append(slices.Clone(remoteCellFlags), "--set", "cluster.gateways.workerAntiAffinity="+v)...)
		if err != nil {
			return nil, err
		}
		return podTemplate(t, out, "gateway"), nil
	}
	gw, err := render("required")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := dig(gw, "affinity", "podAntiAffinity")["requiredDuringSchedulingIgnoredDuringExecution"].([]any)
	if len(req) != 1 || dig(req[0].(map[string]any))["topologyKey"] != "kubernetes.io/hostname" {
		t.Fatalf("required anti-affinity %v", dig(gw, "affinity"))
	}
	gw, err = render("none")
	if err != nil {
		t.Fatal(err)
	}
	if gw["affinity"] != nil {
		t.Fatalf("none still sets %v", gw["affinity"])
	}

	// In pod mode the sandboxes are pods of their own, in the sandbox
	// namespace, with no cluster label: a second term keeps gateways off
	// their machines too, in both forms.
	sandboxTerm := map[string]any{
		"topologyKey": "kubernetes.io/hostname",
		"namespaces":  []any{"aerolvm-sandboxes"},
		"labelSelector": map[string]any{"matchLabels": map[string]any{
			"app.kubernetes.io/name": "aerolvm", "app.kubernetes.io/component": "sandbox"}},
	}
	for _, v := range []string{"required", "preferred"} {
		out, err := renderChart(helm, append(slices.Clone(remoteCellFlags), "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true",
			"--set", "cluster.workerPools[0].quota.cpu=4", "--set", "cluster.workerPools[0].quota.memoryGiB=8",
			"--set", "cluster.gateways.workerAntiAffinity="+v)...)
		if err != nil {
			t.Fatalf("%s, pod mode: %v", v, err)
		}
		anti := dig(podTemplate(t, out, "gateway"), "affinity", "podAntiAffinity")
		var terms []any
		if v == "required" {
			terms, _ = anti["requiredDuringSchedulingIgnoredDuringExecution"].([]any)
		} else {
			weighted, _ := anti["preferredDuringSchedulingIgnoredDuringExecution"].([]any)
			for _, w := range weighted {
				terms = append(terms, dig(w.(map[string]any), "podAffinityTerm"))
			}
		}
		if len(terms) != 2 || !reflect.DeepEqual(terms[1], sandboxTerm) {
			t.Fatalf("%s, pod mode: %v", v, anti)
		}
		if worker, _ := terms[0].(map[string]any); dig(worker, "labelSelector", "matchLabels")["app.kubernetes.io/component"] != "worker" {
			t.Fatalf("%s, pod mode: the worker term is gone: %v", v, terms[0])
		}
	}
	if _, err := render("sometimes"); err == nil || !strings.Contains(err.Error(), "workerAntiAffinity is preferred, required or none") {
		t.Fatalf("a bad value = %v", err)
	}
}

// With the agent-sandbox API on too, its template makes the account and
// the signer adds only its Role: one account, two sets of rights.
func TestChartGatewaySignerWithAgentSandboxAPI(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(remoteCellFlags), "--set", "cluster.agentSandboxAPI.enabled=true")...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	n := 0
	for _, sa := range chartKinds(docs, "ServiceAccount") {
		if dig(sa, "metadata")["name"] == gatewayAcct {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d gateway accounts", n)
	}
	got := rulesGrantedTo(docs, gatewayAcct)
	if got["Role/"+signerSecret] == nil {
		t.Fatalf("the gateway account lost the signer Role: %v", got)
	}
	for role, rules := range got {
		if role == "Role/"+signerSecret {
			continue
		}
		for _, r := range rules {
			if res := fmt.Sprint(r.(map[string]any)["resources"]); strings.Contains(res, "secrets") {
				t.Fatalf("%s also grants secrets: %v", role, r)
			}
		}
	}
	gw := podTemplate(t, out, "gateway")
	if gw["automountServiceAccountToken"] != false || !slices.Equal(containersMounting(gw, signerTokenVo), []string{"agent"}) {
		t.Fatalf("with the agent-sandbox API on, the token reaches %v (automount %v)", containersMounting(gw, signerTokenVo), gw["automountServiceAccountToken"])
	}
}

// A cell that is not remote (a flat cluster) renders none of it: its
// servers sign.
func TestChartGatewaySignerOnlyInARemoteCell(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	for _, kind := range []string{"Secret", "Role", "RoleBinding"} {
		if chartObject(docs, kind, signerSecret) != nil {
			t.Fatalf("a flat cluster renders the signer %s", kind)
		}
	}
	if gw := podTemplate(t, out, "gateway"); hasEnv(gw, signerEnv) || volumeOf(gw, signerTokenVo) != nil {
		t.Fatal("a flat cluster's gateway gets the signer setting or token")
	}
	for _, kind := range []string{"ConfigMap", "Role", "RoleBinding"} {
		if chartObject(docs, kind, rootMap) != nil {
			t.Fatalf("a flat cluster renders the root %s", kind)
		}
	}
	for _, role := range []string{"gateway", "worker"} {
		if spec := podTemplate(t, out, role); hasEnv(spec, "SB_GATEWAY_ROOT_FILE") || volumeOf(spec, rootVolume) != nil {
			t.Fatalf("a flat cluster's %s mounts the root", role)
		}
	}
}

// #2004: the gateways' root. The chart makes the root ConfigMap empty and
// kept, in the gateways' namespace and the workers', so every pod starts
// before a gateway publishes. Each signer gateway is told both; every
// gateway and worker mounts its own namespace's ConfigMap read only, as a
// folder kubelet updates, in sandboxd's container alone, in host mode and
// pod mode. gatewayRootPin=false, the emergency stop, removes the mounts
// and nothing else.
func TestChartGatewayRoot(t *testing.T) {
	helm := chartHelm(t)
	podMode := append(slices.Clone(remoteCellFlags), "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true",
		"--set", "cluster.workerPools[0].quota.cpu=4", "--set", "cluster.workerPools[0].quota.memoryGiB=8")
	for _, tc := range []struct {
		name  string
		flags []string
		pin   bool
	}{
		{"host mode", remoteCellFlags, true},
		{"pod mode", podMode, true},
		{"the emergency stop", append(slices.Clone(remoteCellFlags), "--set", "cluster.orchestrator.remote.gatewayRootPin=false"), false},
		{"the emergency stop, pod mode", append(slices.Clone(podMode), "--set", "cluster.orchestrator.remote.gatewayRootPin=false"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			docs := chartDocs(t, out)
			var namespaces []string
			for _, cm := range chartKinds(docs, "ConfigMap") {
				md := dig(cm, "metadata")
				if md["name"] != rootMap {
					continue
				}
				namespaces = append(namespaces, fmt.Sprint(md["namespace"]))
				if cm["data"] != nil || cm["binaryData"] != nil {
					t.Fatalf("the chart writes the root ConfigMap's data: %v", cm["data"])
				}
				if dig(cm, "metadata", "annotations")["helm.sh/resource-policy"] != "keep" {
					t.Fatal("an uninstall would drop the root: no keep policy")
				}
			}
			if !slices.Equal(namespaces, []string{"aerolvm-system", workerNS}) {
				t.Fatalf("root ConfigMaps in %v, want the gateways' namespace and the workers'", namespaces)
			}
			role := chartObject(docs, "Role", rootMap)
			wantRules := []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"configmaps"}, "resourceNames": []any{rootMap}, "verbs": []any{"get", "update"}}}
			if role == nil || dig(role, "metadata")["namespace"] != workerNS || !reflect.DeepEqual(role["rules"], wantRules) {
				t.Fatalf("the workers' root Role = %v", role)
			}
			rb := chartObject(docs, "RoleBinding", rootMap)
			wantSubjects := []any{map[string]any{"kind": "ServiceAccount", "name": gatewayAcct, "namespace": "aerolvm-system"}}
			if rb == nil || dig(rb, "metadata")["namespace"] != workerNS || dig(rb, "roleRef")["name"] != rootMap || !reflect.DeepEqual(rb["subjects"], wantSubjects) {
				t.Fatalf("the workers' root RoleBinding = %v", rb)
			}
			gatewayRights(t, docs)

			// Every signer gateway publishes to both, pinned or not, so
			// turning the pin back on finds the root there.
			env := controlEnv(t, out, "gateway")
			if env["SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP"] != rootMap || env["SB_CLUSTER_GATEWAY_ROOT_NAMESPACES"] != workerNS {
				t.Fatalf("gateway root settings %q in %q", env["SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP"], env["SB_CLUSTER_GATEWAY_ROOT_NAMESPACES"])
			}
			// A server checks no gateway key: the control-pod template
			// gives the root to its gateways alone.
			if spec := podTemplate(t, out, "server"); hasEnv(spec, "SB_GATEWAY_ROOT_FILE") || volumeOf(spec, rootVolume) != nil || len(containersMounting(spec, rootVolume)) > 0 {
				t.Fatal("the server pod template carries the gateway root")
			}
			for _, role := range []string{"gateway", "worker"} {
				spec := podTemplate(t, out, role)
				vol := volumeOf(spec, rootVolume)
				mounted := containersMounting(spec, rootVolume)
				if !tc.pin {
					if hasEnv(spec, "SB_GATEWAY_ROOT_FILE") || vol != nil || len(mounted) > 0 {
						t.Fatalf("the stop leaves the %s's root mount", role)
					}
					continue
				}
				if dig(vol, "configMap")["name"] != rootMap || dig(vol, "configMap")["items"] != nil {
					t.Fatalf("the %s's root volume %v, want the whole ConfigMap", role, vol)
				}
				if !slices.Equal(mounted, []string{"agent"}) || mountsOf(t, spec, "agent")[rootVolume] != "/etc/aerolvm/gateway-root:true" {
					t.Fatalf("the %s mounts the root in %v at %q", role, mounted, mountsOf(t, spec, "agent")[rootVolume])
				}
				var file string
				for _, c := range spec["containers"].([]any) {
					cm := c.(map[string]any)
					if cm["name"] != "agent" {
						continue
					}
					for _, e := range cm["env"].([]any) {
						if kv := e.(map[string]any); kv["name"] == "SB_GATEWAY_ROOT_FILE" {
							file = fmt.Sprint(kv["value"])
						}
					}
				}
				if file != "/etc/aerolvm/gateway-root/roots" {
					t.Fatalf("the %s's SB_GATEWAY_ROOT_FILE = %q", role, file)
				}
				if hasEnv(spec, "SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP") != (role == "gateway") {
					t.Fatalf("the %s's root ConfigMap setting", role)
				}
			}
		})
	}
}

// builtinClusterRoles are the Kubernetes ClusterRoles the chart binds
// without making them, with the rules Kubernetes gives them (the API
// server's bootstrap policy): no ConfigMap in either.
var builtinClusterRoles = map[string]map[string]any{
	"system:auth-delegator": {"rules": []any{
		map[string]any{"apiGroups": []any{"authentication.k8s.io"}, "resources": []any{"tokenreviews"}, "verbs": []any{"create"}},
		map[string]any{"apiGroups": []any{"authorization.k8s.io"}, "resources": []any{"subjectaccessreviews"}, "verbs": []any{"create"}},
	}},
	"system:service-account-issuer-discovery": {"rules": []any{
		map[string]any{"nonResourceURLs": []any{"/.well-known/openid-configuration", "/openid/v1/jwks"}, "verbs": []any{"get"}},
	}},
}

// #2004: the pin is only as strong as the weakest right to write the root
// ConfigMap. In the workers' namespace and in the gateways' own, no
// subject the chart binds may create, update, patch or delete a ConfigMap
// but the gateways' account (that one name) and the operator's. The
// operator may only create ConfigMaps there, which Kubernetes cannot limit
// by name: it updates only its own, by name, so not the root (#2463). It
// is trusted already: it writes every pod spec, so it could point a worker
// at any file, and it holds the data ring's copy. A worker, a
// sandbox pod, a server, or any other account gets none, in host mode and
// in pod mode, and no cluster-wide binding gives one.
func TestChartGatewayRootOnlyGatewaysWrite(t *testing.T) {
	helm := chartHelm(t)
	operatorAcct := "t-operator"
	writes := func(rule map[string]any) bool {
		match := func(key string, want ...string) bool {
			list, _ := rule[key].([]any)
			for _, v := range list {
				if s := fmt.Sprint(v); s == "*" || slices.Contains(want, s) {
					return true
				}
			}
			return false
		}
		if !match("apiGroups", "") || !match("resources", "configmaps") || !match("verbs", "create", "update", "patch", "delete", "deletecollection") {
			return false
		}
		names, _ := rule["resourceNames"].([]any)
		return len(names) == 0 || slices.Contains(names, any(rootMap))
	}
	for name, flags := range map[string][]string{
		"host mode": remoteCellFlags,
		"pod mode": append(slices.Clone(remoteCellFlags), "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true",
			"--set", "cluster.workerPools[0].quota.cpu=4", "--set", "cluster.workerPools[0].quota.memoryGiB=8"),
		"with the agent-sandbox API": append(slices.Clone(remoteCellFlags), "--set", "cluster.agentSandboxAPI.enabled=true"),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderChart(helm, flags...)
			if err != nil {
				t.Fatal(err)
			}
			docs := chartDocs(t, out)
			for _, ns := range []string{"aerolvm-system", workerNS} {
				onlyGatewaysWrite(t, docs, ns, writes, operatorAcct)
			}
		})
	}
}

// onlyGatewaysWrite fails t unless exactly the gateways' account (get and
// update on the root ConfigMap alone) and operatorAcct (create alone) may
// write the root ConfigMap in ns, through a RoleBinding there or a
// ClusterRoleBinding.
func onlyGatewaysWrite(t *testing.T, docs []map[string]any, ns string, writes func(map[string]any) bool, operatorAcct string) {
	t.Helper()
	checked := 0
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		for _, b := range chartKinds(docs, kind) {
			if kind == "RoleBinding" && dig(b, "metadata")["namespace"] != ns {
				continue
			}
			ref := dig(b, "roleRef")
			role := chartObject(docs, fmt.Sprint(ref["kind"]), fmt.Sprint(ref["name"]))
			if builtin, ok := builtinClusterRoles[fmt.Sprint(ref["name"])]; ok && ref["kind"] == "ClusterRole" {
				role = builtin
			}
			if role == nil {
				t.Fatalf("%s %v binds %s %s, which the chart does not make: its rights cannot be checked", kind, dig(b, "metadata")["name"], ref["kind"], ref["name"])
			}
			rules, _ := role["rules"].([]any)
			subjects, _ := b["subjects"].([]any)
			for _, r := range rules {
				rule := r.(map[string]any)
				if !writes(rule) {
					continue
				}
				for _, s := range subjects {
					sub := s.(map[string]any)
					checked++
					switch {
					case sub["kind"] == "ServiceAccount" && sub["name"] == operatorAcct && sub["namespace"] == "aerolvm-system":
						if rootWrites := writeVerbs(rule); !reflect.DeepEqual(rootWrites, []string{"create"}) {
							t.Errorf("%s %v lets the operator %v the root ConfigMap in %s, want create alone (#2463): %v", kind, dig(b, "metadata")["name"], rootWrites, ns, rule)
						}
					case sub["kind"] == "ServiceAccount" && sub["name"] == gatewayAcct && sub["namespace"] == "aerolvm-system" &&
						reflect.DeepEqual(rule["resourceNames"], []any{rootMap}) && reflect.DeepEqual(rule["verbs"], []any{"get", "update"}):
					default:
						t.Errorf("%s %v lets %v write ConfigMaps in %s: %v", kind, dig(b, "metadata")["name"], sub, ns, rule)
					}
				}
			}
		}
	}
	// The two writers above, and nothing hid them from the check.
	if checked != 2 {
		t.Fatalf("%d subjects may write the root ConfigMap in %s, want the gateways' and the operator's", checked, ns)
	}
}

// sandboxd starts as the gateway the operator makes from the remote
// render, and takes the signer setting.
func TestChartGatewaySignerReachesSandboxd(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, remoteCellFlags...)
	if err != nil {
		t.Fatal(err)
	}
	orch := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(orch, []byte(`{"endpoints":["link.orchestrator.example:443"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// What the operator adds on a remote cell's gateway (orchestrator.go),
	// with the lab's plain data ring (insecureDataRing).
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
	t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", orch)
	t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
	setRemoteCellPins(t)
	cfg, err := controlEnvLoad(t, out, "gateway")
	if err != nil {
		t.Fatalf("sandboxd refuses the remote gateway: %v", err)
	}
	if cfg.ClusterGatewaySignerSecret != signerSecret || !cfg.ClusterOrchestratorRemote {
		t.Fatalf("signer Secret %q, remote %v", cfg.ClusterGatewaySignerSecret, cfg.ClusterOrchestratorRemote)
	}
	if cfg.ClusterGatewayRootConfigMap != rootMap || !slices.Equal(cfg.ClusterGatewayRootNamespaces, []string{workerNS}) || cfg.GatewayRootFile != "/etc/aerolvm/gateway-root/roots" {
		t.Fatalf("root ConfigMap %q in %v, root file %q", cfg.ClusterGatewayRootConfigMap, cfg.ClusterGatewayRootNamespaces, cfg.GatewayRootFile)
	}
}

// With IRSA for the audit store, a remote cell's gateway runs under its
// own account, so that account gets the role's annotations too: the
// gateways still reach the audit store.
func TestChartGatewaySignerAccountGetsTheAuditRole(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(remoteCellFlags), "--set", "audit.witness.bucket=w", "--set", "audit.credentials.serviceAccount.create=true",
		"--set", "audit.credentials.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::1:role/r")...)
	if err != nil {
		t.Fatal(err)
	}
	sa := chartObject(chartDocs(t, out), "ServiceAccount", gatewayAcct)
	if sa == nil || dig(sa, "metadata", "annotations")["eks.amazonaws.com/role-arn"] != "arn:aws:iam::1:role/r" {
		t.Fatalf("the gateway account lacks the audit role: %v", sa)
	}
}

// writeVerbs are the verbs of rule that write: create, update, patch,
// delete, deletecollection, or all of them for "*".
func writeVerbs(rule map[string]any) []string {
	verbs, _ := rule["verbs"].([]any)
	var out []string
	for _, v := range verbs {
		switch s := fmt.Sprint(v); s {
		case "*":
			return []string{"*"}
		case "create", "update", "patch", "delete", "deletecollection":
			out = append(out, s)
		}
	}
	return out
}

// setRemoteCellPins is what a pinned remote cell's gateway starts with
// besides the template's env: external-CA mode (its join by certificate
// writes it) and the pins file the operator mounts from remoteCellFlags'
// rolePins. A remote node starts only with pins (config.checkRemoteRolePins).
func setRemoteCellPins(t *testing.T) {
	t.Helper()
	pins := filepath.Join(t.TempDir(), "pins.json")
	body := `{"orchestrator":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],` +
		`"data_plane":["sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"]}`
	if err := os.WriteFile(pins, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_CLUSTER_EXTERNAL_CA", "true")
	t.Setenv("SB_CLUSTER_CA_PINS_FILE", pins)
}
