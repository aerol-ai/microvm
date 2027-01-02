package v1alpha1

import (
	"context"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"
)

// specSchema is the generated CRD's spec schema, as the API server holds
// it: structural, with its x-kubernetes-validations.
func specSchema(t *testing.T) *structuralschema.Structural {
	t.Helper()
	raw, err := os.ReadFile("../../config/crd/aerolvm.io_aerolclusters.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Schema == nil {
		t.Fatalf("CRD: %v", err)
	}
	var internal apiextensions.JSONSchemaProps
	if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(crd.Spec.Versions[0].Schema.OpenAPIV3Schema, &internal, nil); err != nil {
		t.Fatal(err)
	}
	s, err := structuralschema.NewStructural(&internal)
	if err != nil {
		t.Fatal(err)
	}
	spec, ok := s.Properties["spec"]
	if !ok {
		t.Fatal("the CRD has no spec")
	}
	return &spec
}

// celRules counts the x-kubernetes-validations rules in s.
func celRules(s *structuralschema.Structural) int {
	if s == nil {
		return 0
	}
	n := len(s.XValidations)
	for _, p := range s.Properties {
		n += celRules(&p)
	}
	if s.Items != nil {
		n += celRules(s.Items)
	}
	if s.AdditionalProperties != nil {
		n += celRules(s.AdditionalProperties.Structural)
	}
	return n
}

// TestCELRules runs the CRD's CEL rules through the API server's own CEL
// validator, on the spec the generated CRD holds: a wrong index or field
// in a marker fails here, not only in the chart's renders checksum.
func TestCELRules(t *testing.T) {
	s := specSchema(t)
	if n := celRules(s); n != 15 {
		t.Fatalf("the spec has %d CEL rules; this test covers 15: add the new one here", n)
	}
	// chartSettingsRoll's durations as the API server decodes them: a
	// string the Go types cannot hold, such as one past Go's limit.
	roll := func(field, value string) func(u map[string]any) {
		return func(u map[string]any) { u["chartSettingsRoll"] = map[string]any{field: value} }
	}
	// set puts value at path in the spec as the API server decodes it,
	// making the maps on the way.
	set := func(value any, path ...string) func(u map[string]any) {
		return func(u map[string]any) {
			m := u
			for _, k := range path[:len(path)-1] {
				next, ok := m[k].(map[string]any)
				if !ok {
					next = map[string]any{}
					m[k] = next
				}
				m = next
			}
			m[path[len(path)-1]] = value
		}
	}
	setPool := func(field string, value any) func(u map[string]any) {
		return func(u map[string]any) { u["workerPools"].([]any)[0].(map[string]any)[field] = value }
	}
	// A worker pool with durations set as the API server decodes them: a
	// string the Go types cannot hold, such as one past Go's limit.
	pool := func(field, value string) func(u map[string]any) {
		return func(u map[string]any) {
			p := u["workerPools"].([]any)[0].(map[string]any)
			if field == "maxMachineAge" {
				p[field] = value
				return
			}
			p["decommission"] = map[string]any{field: value}
		}
	}
	pools := AerolClusterSpec{WorkerPools: []WorkerPoolSpec{{Name: "general"}}}
	join := func(ranges ...string) AerolClusterSpec {
		return AerolClusterSpec{Orchestrator: &OrchestratorSpec{ControlOnly: &ControlOnlySpec{Join: &ControlOnlyJoinSpec{TrustedProxies: ranges}}}}
	}
	v := cel.NewValidator(s, false, celconfig.PerCallLimit)
	if v == nil {
		t.Fatal("no validator: the spec has no CEL rules")
	}
	backup := func(region, key string) *BackupSpec {
		return &BackupSpec{Schedule: "*/15 * * * *", Bucket: "aerol-backups", Region: region, KMSKeyID: key}
	}
	restore := func(edit func(r *RestoreSpec)) *RestoreSpec {
		r := &RestoreSpec{ID: "r1", File: "cell-server-0.tar.gz", SHA256: strings.Repeat("a", 64), ClusterID: "sha256:" + strings.Repeat("b", 64), NodeCertSecret: "cell-tls"}
		if edit != nil {
			edit(r)
		}
		return r
	}
	pins := func(orchestrator ...string) SecuritySpec {
		return SecuritySpec{ExternalCA: &ExternalCASpec{RolePins: &RolePinsSpec{Orchestrator: orchestrator}}}
	}
	for _, tc := range []struct {
		name     string
		obj, old AerolClusterSpec
		update   bool
		// edit changes the object as the API server decodes it, for what
		// the Go types cannot say, such as an empty list.
		edit func(u map[string]any)
		want string // "" passes
	}{
		// spec.backup: the key's region is the bucket's.
		{name: "a key in the bucket's region", obj: AerolClusterSpec{Backup: backup("eu-west-1", "arn:aws:kms:eu-west-1:111122223333:key/k")}},
		{name: "a GovCloud key in its region", obj: AerolClusterSpec{Backup: backup("us-gov-west-1", "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/k")}},
		{name: "a key in another region", obj: AerolClusterSpec{Backup: backup("eu-west-1", "arn:aws:kms:us-east-1:111122223333:key/k")},
			want: "kmsKeyID is a key in another region than region"},
		{name: "a value the pattern refuses: no CEL error", obj: AerolClusterSpec{Backup: backup("eu-west-1", "alias/backup")}},

		// security.externalCA.rolePins: the orchestrator's CA is pinned.
		{name: "pins with an orchestrator CA", obj: AerolClusterSpec{Security: pins("sha256:" + strings.Repeat("c", 64))}},
		{name: "pins with none", obj: AerolClusterSpec{Security: pins()}, want: "security.externalCA.rolePins.orchestrator is empty"},
		{name: "pins with an empty list", obj: AerolClusterSpec{Security: pins()}, edit: func(u map[string]any) {
			u["security"].(map[string]any)["externalCA"].(map[string]any)["rolePins"].(map[string]any)["orchestrator"] = []any{}
		}, want: "security.externalCA.rolePins.orchestrator is empty"},
		{name: "pins with none, and an enrollment token to trade", obj: AerolClusterSpec{Security: pins(),
			Orchestrator: &OrchestratorSpec{Remote: &RemoteOrchestratorSpec{EnrollmentTokenSecret: &corev1.LocalObjectReference{Name: "enroll"}}}}},
		{name: "no pins", obj: AerolClusterSpec{}},

		// servers.restoreFrom: set at create, and never changed.
		{name: "a restore at create", obj: AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}}},
		{name: "a restore kept", update: true, obj: AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}}, old: AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}}},
		{name: "a restore added", update: true, obj: AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}},
			want: "servers.restoreFrom is set only when the AerolCluster is made"},
		{name: "a restore taken off", update: true, old: AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}},
			want: "servers.restoreFrom is set only when the AerolCluster is made"},

		// orchestrator.controlOnly.join.trustedProxies: no IPv4-mapped
		// range, in any spelling, which the pattern lets through.
		{name: "join ranges", obj: join("10.40.102.0/28", "2001:db8::/48", "fd00::ffff:1/128")},
		{name: "join: an IPv4-mapped range", obj: join("10.40.102.0/28", "::ffff:a28:6600/120"), want: "holds an IPv4-mapped range"},
		{name: "join: an IPv4-mapped address, spelled out", obj: join("0:0:0:0:0:FFFF:a28:6604"), want: "holds an IPv4-mapped range"},
		// chartSettingsRoll's durations (#2803, #2825): CEL parses them, so
		// one past Go's limit is refused, here even without the pattern.
		{name: "gatewayReplaceEvery 72h", edit: roll("gatewayReplaceEvery", "72h")},
		{name: "gatewaySettle 1h30m", edit: roll("gatewaySettle", "1h30m")},
		{name: "gatewaySettle 0", edit: roll("gatewaySettle", "0")},
		{name: "gatewayReplaceEvery 100000000000h", edit: roll("gatewayReplaceEvery", "100000000000h"), want: "chartSettingsRoll.gatewayReplaceEvery"},
		{name: "gatewaySettle 2562048h", edit: roll("gatewaySettle", "2562048h"), want: "chartSettingsRoll.gatewaySettle"},
		{name: "gatewayReplaceEvery three parts past the limit", edit: roll("gatewayReplaceEvery", "999999h999999h999999h"), want: "chartSettingsRoll.gatewayReplaceEvery"},
		// The worker pools' durations (#2825): CEL parses them, so one past
		// Go's limit, or not a duration, is refused, here even without the
		// pattern.
		{name: "maxMachineAge 720h", obj: pools, edit: pool("maxMachineAge", "720h")},
		{name: "drainWindow 1h30m", obj: pools, edit: pool("drainWindow", "1h30m")},
		{name: "deadline 45m", obj: pools, edit: pool("deadline", "45m")},
		{name: "drainWindow 0", obj: pools, edit: pool("drainWindow", "0")},
		{name: "maxMachineAge 100000000000h", obj: pools, edit: pool("maxMachineAge", "100000000000h"), want: "workerPools[0].maxMachineAge"},
		{name: "drainWindow 2562048h", obj: pools, edit: pool("drainWindow", "2562048h"), want: "workerPools[0].decommission.drainWindow"},
		{name: "deadline three parts past the limit", obj: pools, edit: pool("deadline", "999999h999999h999999h"), want: "workerPools[0].decommission.deadline"},
		{name: "maxMachineAge 3d", obj: pools, edit: pool("maxMachineAge", "3d"), want: "workerPools[0].maxMachineAge"},
		// Quantities (#2833): the pattern takes a decimal exponent that
		// resource.ParseQuantity refuses; the rules parse the value.
		{name: "storage 20Gi", edit: set("20Gi", "servers", "storage", "size")},
		{name: "storage as a number", edit: set(int64(21474836480), "servers", "storage", "size")},
		{name: "storage 1e1.5", edit: set("1e1.5", "servers", "storage", "size"), want: "servers.storage.size"},
		{name: "log storage 1e1.5", edit: set("1e1.5", "servers", "logStorage", "size"), want: "servers.logStorage.size"},
		{name: "agentCPU 500m", obj: pools, edit: setPool("agentCPU", "500m")},
		{name: "agentCPU 1e1.5", obj: pools, edit: setPool("agentCPU", "1e1.5"), want: "workerPools[0].agentCPU"},
		{name: "server resources", edit: set(map[string]any{"cpu": "2", "memory": "4Gi", "nvidia.com/gpu": int64(1)}, "servers", "resources", "limits")},
		{name: "server cpu limit 1e1.5", edit: set(map[string]any{"cpu": "1e1.5"}, "servers", "resources", "limits"), want: "servers.resources"},
		{name: "gateway memory request 1e1.5", edit: set(map[string]any{"memory": "1e1.5"}, "gateways", "resources", "requests"), want: "gateways.resources"},
		{name: "gateway ephemeral-storage limit 2Gi", edit: set(map[string]any{"ephemeral-storage": "2Gi"}, "gateways", "resources", "limits")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := toUnstructured(t, tc.obj)
			if tc.edit != nil {
				tc.edit(obj)
			}
			var old any
			if tc.update {
				old = toUnstructured(t, tc.old)
			}
			errs, _ := v.Validate(context.Background(), field.NewPath("spec"), s, obj, old, celconfig.RuntimeCELCostBudget)
			if tc.want == "" {
				if len(errs) != 0 {
					t.Fatalf("refused: %v", errs.ToAggregate())
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), tc.want) {
				t.Fatalf("errors %v; want one with %q", errs.ToAggregate(), tc.want)
			}
		})
	}
	// Each field of a restore is fixed once made.
	for name, edit := range map[string]func(r *RestoreSpec){
		"id":                func(r *RestoreSpec) { r.ID = "r2" },
		"file":              func(r *RestoreSpec) { r.File = "other.tar.gz" },
		"sha256":            func(r *RestoreSpec) { r.SHA256 = strings.Repeat("c", 64) },
		"clusterID":         func(r *RestoreSpec) { r.ClusterID = "sha256:" + strings.Repeat("d", 64) },
		"nodeCertSecret":    func(r *RestoreSpec) { r.NodeCertSecret = "other-tls" },
		"no nodeCertSecret": func(r *RestoreSpec) { r.NodeCertSecret = "" },
	} {
		obj := toUnstructured(t, AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(edit)}})
		old := toUnstructured(t, AerolClusterSpec{Servers: ServerSpec{RestoreFrom: restore(nil)}})
		errs, _ := v.Validate(context.Background(), field.NewPath("spec"), s, obj, old, celconfig.RuntimeCELCostBudget)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "servers.restoreFrom cannot change") {
			t.Errorf("%s changed: %v", name, errs.ToAggregate())
		}
	}
}

// toUnstructured is spec as the API server decodes it: integers as int64.
func toUnstructured(t *testing.T, spec AerolClusterSpec) map[string]any {
	t.Helper()
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&spec)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
