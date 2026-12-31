package v1alpha1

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
	gen, err := filepath.Glob("../../config/crd/*.yaml")
	if err != nil || len(gen) == 0 {
		t.Fatalf("no generated CRDs: %v", err)
	}
	chart, _ := filepath.Glob("../../../charts/aerolvm/crds/*.yaml")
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
	raw, err := os.ReadFile("../../config/crd/aerolvm.io_aerolclusters.yaml")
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
