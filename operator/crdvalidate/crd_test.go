package crdvalidate

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/validation"
	"sigs.k8s.io/yaml"
)

// Every CRD the operator and the chart install passes the API server's
// own create validation: the same steps kube-apiserver runs on a CRD
// create (the v1 defaults, the conversion to the internal type, the
// create strategy's stored version, then
// validation.ValidateCustomResourceDefinition). That validation compiles
// each schema's pattern with Go's regexp, whose repeat count stops at
// 1000, checks CEL rules and their cost, and the structural schema. A
// pattern of {50,4000} passed controller-gen and every unit test, and
// only the kind install refused it (#2667).
func TestCRDsPassTheAPIServersValidation(t *testing.T) {
	gen, err := filepath.Glob("../config/crd/*.yaml")
	if err != nil || len(gen) == 0 {
		t.Fatalf("no generated CRDs: %v", err)
	}
	chart, _ := filepath.Glob("../../charts/aerolvm/crds/*.yaml")
	if len(chart) == 0 {
		t.Fatal("no chart CRDs")
	}
	for _, path := range append(gen, chart...) {
		t.Run(filepath.Base(filepath.Dir(path))+"-"+filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if errs := apiServerCreate(t, raw); len(errs) > 0 {
				t.Fatalf("the API server refuses %s: %v", path, errs)
			}
			// Each pattern compiles as Go's regexp: the check the
			// validation runs, named here so a failure says which.
			var doc map[string]any
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			n := 0
			walkPatterns(doc, func(p string) {
				n++
				if _, err := regexp.Compile(p); err != nil {
					t.Errorf("pattern %q: %v", p, err)
				}
			})
			if n == 0 {
				t.Logf("%s has no pattern", path)
			}
		})
	}
}

// A pattern Go's regexp refuses is refused here, as the kind install
// refused it.
func TestCRDValidationRefusesABadPattern(t *testing.T) {
	raw, err := os.ReadFile("../config/crd/aerolvm.io_aerolclusters.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`\{50,\}`).ReplaceAll(raw, []byte("{50,4000}"))
	if string(bad) == string(raw) {
		t.Fatal("the recipients key pattern is not in the CRD")
	}
	if errs := apiServerCreate(t, bad); len(errs) == 0 {
		t.Fatal("a pattern with {50,4000} passed: the API server refuses it")
	}
}

// apiServerCreate runs a CRD's YAML through what kube-apiserver does on a
// create, and returns its refusals.
func apiServerCreate(t *testing.T, raw []byte) []error {
	t.Helper()
	var v1crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(raw, &v1crd); err != nil {
		t.Fatal(err)
	}
	apiextensionsv1.SetObjectDefaults_CustomResourceDefinition(&v1crd)
	var crd apiextensions.CustomResourceDefinition
	if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(&v1crd, &crd, nil); err != nil {
		t.Fatal(err)
	}
	// The create strategy (registry/customresourcedefinition, PrepareForCreate).
	crd.Status = apiextensions.CustomResourceDefinitionStatus{}
	crd.Generation = 1
	for _, v := range crd.Spec.Versions {
		if v.Storage {
			crd.Status.StoredVersions = append(crd.Status.StoredVersions, v.Name)
			break
		}
	}
	var out []error
	for _, e := range validation.ValidateCustomResourceDefinition(context.Background(), &crd) {
		out = append(out, e)
	}
	return out
}

// walkPatterns calls f with every "pattern" string in a decoded YAML tree.
func walkPatterns(v any, f func(string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if s, ok := c.(string); ok && k == "pattern" {
				f(s)
				continue
			}
			walkPatterns(c, f)
		}
	case []any:
		for _, c := range x {
			walkPatterns(c, f)
		}
	}
}

// The recipients key pattern has no upper bound ({50,}: Go's regexp
// stops repeats at 1000, and a post-quantum key is about 1950
// characters), so maxLength is what bounds the field. In both CRD copies.
func TestRecipientKeyIsBounded(t *testing.T) {
	for _, path := range []string{"../config/crd/aerolvm.io_aerolclusters.yaml", "../../charts/aerolvm/crds/aerolvm.io_aerolclusters.yaml"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Schema == nil {
			t.Fatalf("%s: %v", path, err)
		}
		s := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
		for _, step := range []string{"spec", "backup", "recipients", "[]", "key"} {
			if s == nil {
				break
			}
			if step == "[]" {
				if s.Items == nil {
					s = nil
					break
				}
				s = s.Items.Schema
				continue
			}
			next, ok := s.Properties[step]
			if !ok {
				s = nil
				break
			}
			s = &next
		}
		if s == nil {
			t.Fatalf("%s: no spec.backup.recipients[].key", path)
		}
		if s.MaxLength == nil {
			t.Fatalf("%s: spec.backup.recipients[].key has no maxLength, want 4096: the pattern sets no upper bound", path)
		}
		if *s.MaxLength != 4096 {
			t.Fatalf("%s: spec.backup.recipients[].key maxLength = %d, want 4096: the pattern sets no upper bound", path, *s.MaxLength)
		}
		if s.Pattern == "" {
			t.Fatalf("%s: spec.backup.recipients[].key has no pattern", path)
		}
	}
}

// The AerolCluster's durations take Go durations only (#2825), in both CRD
// copies: 3d and 72 (no unit) are refused, as the API server's pattern
// check (Go's regexp) refuses them, and the usual forms pass.
func TestDurationFieldsTakeGoDurationsOnly(t *testing.T) {
	paths := [][]string{
		{"spec", "workerPools", "[]", "maxMachineAge"},
		{"spec", "workerPools", "[]", "decommission", "drainWindow"},
		{"spec", "workerPools", "[]", "decommission", "deadline"},
		// The gateway roll's two (#2803): the same pattern, length and
		// CEL rule as the pools'.
		{"spec", "chartSettingsRoll", "gatewayReplaceEvery"},
		{"spec", "chartSettingsRoll", "gatewaySettle"},
	}
	for _, file := range []string{"../config/crd/aerolvm.io_aerolclusters.yaml", "../../charts/aerolvm/crds/aerolvm.io_aerolclusters.yaml"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Schema == nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, path := range paths {
			s := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
			for _, step := range path {
				if s == nil {
					break
				}
				if step == "[]" {
					if s.Items == nil {
						s = nil
						break
					}
					s = s.Items.Schema
					continue
				}
				next, ok := s.Properties[step]
				if !ok {
					s = nil
					break
				}
				s = &next
			}
			if s == nil || s.Pattern == "" || s.MaxLength == nil || *s.MaxLength != 64 || s.MinLength == nil || *s.MinLength != 1 || len(s.XValidations) != 1 {
				t.Fatalf("%s: %v has no pattern, maxLength 64, minLength 1 and one CEL rule", file, path)
			}
			re := regexp.MustCompile(s.Pattern)
			takes := func(v string) bool {
				return re.MatchString(v) && int64(len(v)) >= *s.MinLength && int64(len(v)) <= *s.MaxLength
			}
			for _, v := range []string{"720h", "15m", "90s", "1h30m", "1.5h", "500ms", "0"} {
				if !takes(v) {
					t.Errorf("%s %v: %q refused", file, path, v)
				}
			}
			// 100000000000h and 2562048h overflow Go's duration, and so does
			// the sum of three parts each in bounds.
			for _, v := range []string{"3d", "72", "", "00", "1w", "-5m", "15 m", "h", "100000000000h", "2562048h", "999999h999999h999999h"} {
				if takes(v) {
					t.Errorf("%s %v: %q passed", file, path, v)
				}
			}
		}
	}
}

// Every int32 property in the generated CRDs is bounded inside int32 (or
// an enum): an API server that does not check format: int32 (1.30 to
// about 1.34) would store a larger number, and the operator's typed
// decode would then fail its read of every AerolCluster or AerolNode in
// its scope (#2833).
func TestInt32PropertiesAreBounded(t *testing.T) {
	for _, file := range []string{
		"../config/crd/aerolvm.io_aerolclusters.yaml", "../config/crd/aerolvm.io_aerolnodes.yaml",
		"../../charts/aerolvm/crds/aerolvm.io_aerolclusters.yaml", "../../charts/aerolvm/crds/aerolvm.io_aerolnodes.yaml",
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var crd apiextensionsv1.CustomResourceDefinition
		if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Schema == nil {
			t.Fatalf("%s: %v", file, err)
		}
		found := 0
		var walk func(path string, s *apiextensionsv1.JSONSchemaProps)
		walk = func(path string, s *apiextensionsv1.JSONSchemaProps) {
			if s == nil {
				return
			}
			if s.Type == "integer" && s.Format == "int32" {
				found++
				if len(s.Enum) == 0 && (s.Maximum == nil || *s.Maximum > 2147483647 || s.Minimum == nil || *s.Minimum < -2147483648) {
					t.Errorf("%s: %s is an int32 with no bounds inside int32", file, path)
				}
			}
			for name, p := range s.Properties {
				walk(path+"."+name, &p)
			}
			if s.Items != nil {
				walk(path+"[]", s.Items.Schema)
			}
			if s.AdditionalProperties != nil {
				walk(path+"{}", s.AdditionalProperties.Schema)
			}
			for i := range s.AnyOf {
				walk(path, &s.AnyOf[i])
			}
		}
		walk("", crd.Spec.Versions[0].Schema.OpenAPIV3Schema)
		if found == 0 {
			t.Fatalf("%s: no int32 property: the walk is wrong", file)
		}
	}
}
