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
)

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

	t.Run("the Role grants get and update on that one Secret, nothing else", func(t *testing.T) {
		role := chartObject(docs, "Role", signerSecret)
		if role == nil {
			t.Fatal("no signer Role")
		}
		want := []any{map[string]any{
			"apiGroups":     []any{""},
			"resources":     []any{"secrets"},
			"resourceNames": []any{signerSecret},
			"verbs":         []any{"get", "update"},
		}}
		if !reflect.DeepEqual(role["rules"], want) {
			t.Fatalf("signer Role rules = %v, want exactly %v", role["rules"], want)
		}
		rb := chartObject(docs, "RoleBinding", signerSecret)
		wantRef := map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": signerSecret}
		wantSubjects := []any{map[string]any{"kind": "ServiceAccount", "name": gatewayAcct, "namespace": "aerolvm-system"}}
		if rb == nil || !reflect.DeepEqual(rb["roleRef"], wantRef) || !reflect.DeepEqual(rb["subjects"], wantSubjects) {
			t.Fatalf("signer RoleBinding = %v", rb)
		}
		// Every right the gateways' account has in this render: the signer
		// Role is its only one, so the token reaches no other Secret.
		got := rulesGrantedTo(docs, gatewayAcct)
		if len(got) != 1 || got["Role/"+signerSecret] == nil {
			t.Fatalf("the gateway account is bound to %v, want the signer Role alone", got)
		}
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
			want := []any{map[string]any{
				"apiGroups": []any{""}, "resources": []any{"secrets"},
				"resourceNames": []any{signerSecret}, "verbs": []any{"get", "update"},
			}}
			if tc.cm != "" {
				want = append(want, map[string]any{
					"apiGroups": []any{""}, "resources": []any{"configmaps"},
					"resourceNames": []any{tc.cm}, "verbs": []any{"get"},
				})
			}
			if role := chartObject(docs, "Role", signerSecret); role == nil || !reflect.DeepEqual(role["rules"], want) {
				t.Fatalf("signer Role rules = %v, want exactly %v", role["rules"], want)
			}
			if got := rulesGrantedTo(docs, gatewayAcct); len(got) != 1 || got["Role/"+signerSecret] == nil {
				t.Fatalf("the gateway account is bound to %v, want the signer Role alone", got)
			}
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
	cfg, err := controlEnvLoad(t, out, "gateway")
	if err != nil {
		t.Fatalf("sandboxd refuses the remote gateway: %v", err)
	}
	if cfg.ClusterGatewaySignerSecret != signerSecret || !cfg.ClusterOrchestratorRemote {
		t.Fatalf("signer Secret %q, remote %v", cfg.ClusterGatewaySignerSecret, cfg.ClusterOrchestratorRemote)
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
