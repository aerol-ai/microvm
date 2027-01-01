package v1alpha1

import (
	"os"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/yaml"
)

// keyStoreSchema is the generated CRD's schema for
// spec.orchestrator.controlOnly.keyStore, as the API server converts it.
func keyStoreSchema(t *testing.T) *apiextensions.JSONSchemaProps {
	t.Helper()
	return controlOnlyFieldSchema(t, "keyStore")
}

// controlOnlyFieldSchema is the generated CRD's schema for
// spec.orchestrator.controlOnly.<name>, as the API server converts it.
func controlOnlyFieldSchema(t *testing.T, name string) *apiextensions.JSONSchemaProps {
	t.Helper()
	raw, err := os.ReadFile("../../config/crd/aerolvm.io_aerolclusters.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 || crd.Spec.Versions[0].Schema == nil {
		t.Fatalf("CRD: %v", err)
	}
	var s apiextensions.JSONSchemaProps
	if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(crd.Spec.Versions[0].Schema.OpenAPIV3Schema, &s, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"spec", "orchestrator", "controlOnly", name} {
		next, ok := s.Properties[name]
		if !ok {
			t.Fatalf("the CRD has no %s", name)
		}
		s = next
	}
	return &s
}

// The key of the control ring's key store must be a KMS key or alias ARN:
// the servers call KMS in its region, and a bare key id or alias name
// names none (#2660). The API server's own schema validator, on the
// generated CRD, refuses every other form at admission, so a pattern
// loosened in the marker fails here (the operator's refuseKeyStore and
// the chart check the same, apart).
func TestKeyStoreKeyPattern(t *testing.T) {
	v, _, err := validation.NewSchemaValidator(keyStoreSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key string
		ok        bool
	}{
		{"a key ARN", "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", true},
		{"an alias ARN", "arn:aws:kms:us-east-1:111122223333:alias/control-ring", true},
		{"a GovCloud key ARN", "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/k", true},
		{"a bare key id", "1234abcd-12ab-34cd-56ef-1234567890ab", false},
		{"an alias name", "alias/control-ring", false},
		{"an IAM ARN", "arn:aws:iam::111122223333:role/servers", false},
		{"a key ARN with no region", "arn:aws:kms::111122223333:key/k", false},
		{"a key ARN with a space", "arn:aws:kms:eu-west-1:111122223333:key/a b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := map[string]any{"provider": "awskms", "awsKMSKeyID": tc.key}
			errs := validation.ValidateCustomResource(field.NewPath("keyStore"), obj, v)
			if tc.ok {
				if len(errs) != 0 {
					t.Fatalf("refused: %v", errs.ToAggregate())
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "keyStore.awsKMSKeyID") || errs[0].Type != field.ErrorTypeInvalid {
				t.Fatalf("errors %v, want one invalid awsKMSKeyID", errs.ToAggregate())
			}
		})
	}
}
