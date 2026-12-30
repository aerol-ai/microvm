package daemon

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// Issue #2660. cluster.orchestrator.controlOnly.keyStore reaches the
// AerolCluster, whose operator wraps the servers' control ring with it and
// runs them as <cluster>-server. Unset, the AerolCluster renders as
// before. With the audit store's IRSA account on, the servers leave it for
// their own, so their account gets its annotations too, as <cluster>-gateway
// does; the key store's own win. A setting every server would fail on
// fails the install.
func TestChartControlOnlyKeyStore(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	const key = "arn:aws:kms:eu-west-1:111122223333:key/control-ring"
	keyStore := []string{"--set", "cluster.orchestrator.controlOnly.keyStore.provider=awskms",
		"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=" + key}
	auditIRSA := []string{"--set", "audit.witness.bucket=w", "--set", "audit.credentials.serviceAccount.create=true",
		"--set", "audit.credentials.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=audit-role",
		"--set", "audit.credentials.serviceAccount.annotations.other=audit"}
	keyStoreRole := []string{"--set", "cluster.orchestrator.controlOnly.keyStore.serviceAccountAnnotations.eks\\.amazonaws\\.com/role-arn=servers-role"}
	render := func(t *testing.T, flags ...string) (map[string]any, error) {
		t.Helper()
		out, err := renderChart(helm, append(slices.Concat(chartClusterFlags, flags), "--show-only", "templates/cluster.yaml")...)
		if err != nil {
			return nil, err
		}
		for _, d := range chartDocs(t, out) {
			if d["kind"] == "AerolCluster" {
				return dig(d, "spec", "orchestrator", "controlOnly"), nil
			}
		}
		t.Fatal("the render has no AerolCluster")
		return nil, nil
	}
	strs := func(m map[string]any) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			s, _ := v.(string)
			out[k] = s
		}
		return out
	}

	for _, tc := range []struct {
		name  string
		flags []string
		want  map[string]string // the keyStore's annotations; nil: no keyStore
	}{
		{name: "unset", flags: controlOnly},
		{name: "unset, with the audit account", flags: slices.Concat(controlOnly, auditIRSA)},
		{name: "a key store", flags: slices.Concat(controlOnly, keyStore), want: map[string]string{}},
		{name: "a key store with its own role", flags: slices.Concat(controlOnly, keyStore, keyStoreRole),
			want: map[string]string{"eks.amazonaws.com/role-arn": "servers-role"}},
		{name: "a key store with the audit account", flags: slices.Concat(controlOnly, keyStore, auditIRSA),
			want: map[string]string{"eks.amazonaws.com/role-arn": "audit-role", "other": "audit"}},
		{name: "both: the key store's own win", flags: slices.Concat(controlOnly, keyStore, auditIRSA, keyStoreRole),
			want: map[string]string{"eks.amazonaws.com/role-arn": "servers-role", "other": "audit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			co, err := render(t, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			ks := dig(co, "keyStore")
			if tc.want == nil {
				if ks != nil {
					t.Fatalf("keyStore rendered with none set: %v", ks)
				}
				return
			}
			if ks["provider"] != "awskms" || ks["awsKMSKeyID"] != key {
				t.Fatalf("keyStore %v", ks)
			}
			if got := strs(dig(ks, "serviceAccountAnnotations")); !maps.Equal(got, tc.want) {
				t.Fatalf("serviceAccountAnnotations %v, want %v", got, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"keyStore without controlOnly", keyStore, "cluster.orchestrator.controlOnly.keyStore is for a control-only cell"},
		{"a key alone", slices.Concat(controlOnly, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=" + key}),
			`keyStore.provider must be awskms, the only key store for now, got ""`},
		{"another provider", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.provider=vault"}),
			`keyStore.provider must be awskms, the only key store for now, got "vault"`},
		{"no key", slices.Concat(controlOnly, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.provider=awskms"}),
			"keyStore.awsKMSKeyID must be the key's ARN or an alias ARN"},
		{"a key with a space", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=arn:aws:kms:eu-west-1:111122223333:alias/a b"}),
			"keyStore.awsKMSKeyID must be the key's ARN or an alias ARN"},
		{"a key too long", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=" + key + strings.Repeat("k", 2049)}),
			"keyStore.awsKMSKeyID must be the key's ARN or an alias ARN"},
		{"a bare key id", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=1234abcd-12ab-34cd-56ef-1234567890ab"}),
			`keyStore.awsKMSKeyID must be the key's ARN or an alias ARN (arn:aws:kms:<region>:<account>:key/<id> or :alias/<name>), got "1234abcd-12ab-34cd-56ef-1234567890ab"`},
		{"an alias name", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=alias/control-ring"}),
			"keyStore.awsKMSKeyID must be the key's ARN or an alias ARN"},
		{"another service's ARN", slices.Concat(controlOnly, keyStore, []string{"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=arn:aws:iam::111122223333:role/servers"}),
			"keyStore.awsKMSKeyID must be the key's ARN or an alias ARN"},
		{"a trial cell the shared operator runs", slices.Concat(hostedTrialFlags, keyStore),
			"keyStore needs an operator of the cell's own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := render(t, tc.flags...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// An alias ARN names its region too, so the chart takes it as it takes a
// key ARN.
func TestChartControlOnlyKeyStoreAliasARN(t *testing.T) {
	helm := chartHelm(t)
	const alias = "arn:aws:kms:eu-west-1:111122223333:alias/control-ring"
	out, err := renderChart(helm, append(slices.Concat(chartClusterFlags, []string{
		"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true",
		"--set", "cluster.orchestrator.controlOnly.keyStore.provider=awskms",
		"--set", "cluster.orchestrator.controlOnly.keyStore.awsKMSKeyID=" + alias,
	}), "--show-only", "templates/cluster.yaml")...)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range chartDocs(t, out) {
		if d["kind"] == "AerolCluster" {
			if got := dig(d, "spec", "orchestrator", "controlOnly", "keyStore")["awsKMSKeyID"]; got != alias {
				t.Fatalf("awsKMSKeyID %v, want %s", got, alias)
			}
			return
		}
	}
	t.Fatal("the render has no AerolCluster")
}
