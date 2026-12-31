package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Vault behind a private CA: --vault-ca-file puts the CA in its own
// Secret, the values name it (dataRing.vaultCASecret), and the ring pod
// trusts it; the dry run says so without the CA's bytes. A chart whose
// values have no dataRing.vaultCASecret (its operator cannot give the
// pods the CA) is refused before anything is written; the chart's
// values decide, not its appVersion, so a chart from main (v0.8.1 until
// the bump) and a release candidate are taken.
func TestK8sInstallVaultCA(t *testing.T) {
	instPinStubs(t)
	ca := pfB64Raw(pfCA("Bank Vault CA", nil, false).cert)
	const hasValue = "cluster:\n  orchestrator:\n    remote:\n      dataRing:\n        vaultCASecret: \"\"\n"
	for _, tc := range []struct {
		name   string
		app    string
		values string
		dry    bool
		want   string
		has    []string
		lacks  []string
	}{
		{name: "installed, with a chart from main", app: "v0.8.1", values: hasValue, has: []string{
			"create secret generic aerolvm-vault-ca --from-file=ca.crt=/dev/stdin",
			"vaultTokenSecret: aerolvm-vault-token\n        vaultCASecret: aerolvm-vault-ca\n",
			"- { name: SB_SECRET_VAULT_CACERT, value: /vault-ca/ca.crt }",
			"{ name: vault-ca, mountPath: /vault-ca, readOnly: true }",
			"{ name: vault-ca, secret: { secretName: aerolvm-vault-ca } }"}},
		{name: "the dry run, with a release candidate", app: "v0.8.2-rc.1", values: hasValue, dry: true, has: []string{
			"would write Secret aerolvm-system/aerolvm-vault-ca, key ca.crt (",
			"vaultCASecret: aerolvm-vault-ca",
			"SB_SECRET_VAULT_CACERT"}, lacks: []string{"BEGIN CERTIFICATE"}},
		{name: "a chart before the operator takes it", app: "v0.8.1",
			want: "has no cluster.orchestrator.remote.dataRing.vaultCASecret", lacks: []string{"apply", "aerolvm-vault-ca"}},
		{name: "a newer chart without the value", app: "v0.9.0",
			want: "has no cluster.orchestrator.remote.dataRing.vaultCASecret", lacks: []string{"apply", "aerolvm-vault-ca"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := instK3s(t)
			f.helmOut["show chart"] = "apiVersion: v2\nname: aerolvm\nversion: 0.8.2\nappVersion: " + tc.app + "\n"
			f.helmOut["show values"] += tc.values
			o := instOptions(f)
			o.vaultCA, o.dryRun = ca, tc.dry
			plan, notes, err := instRun(t, f, o)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, notes)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			out := f.record() + plan
			for _, w := range tc.has {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q", w)
				}
			}
			for _, w := range tc.lacks {
				if strings.Contains(out, w) && !(w == "apply" && !strings.Contains(f.record(), " apply ")) {
					t.Errorf("has %q", w)
				}
			}
			if tc.want == "" && !tc.dry && string(f.secrets[k8sVaultCASecret]) != string(ca) {
				t.Errorf("Secret %s holds %q", k8sVaultCASecret, f.secrets[k8sVaultCASecret])
			}
		})
	}
	// Without the flag: no CA Secret, no value, no mount.
	f := instK3s(t)
	if _, notes, err := instRun(t, f, instOptions(f)); err != nil || strings.Contains(f.record(), "vault-ca") || strings.Contains(f.record(), "VAULT_CACERT") {
		t.Fatalf("%v %s", err, notes)
	}
}

// --vault-ca-file through the command: certificates only.
func TestK8sReadVaultCA(t *testing.T) {
	dir := t.TempDir()
	ca := pfB64Raw(pfCA("Bank Vault CA", nil, false).cert)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name, file, want string
	}{
		{"a CA", write("ca.pem", string(ca)), ""},
		// Text around the certificate is not kept: the Secret gets the
		// certificate alone.
		{"a CA with text around it", write("notes.pem", "Bank Vault CA, from the PKI team\n"+string(ca)+"-----END OF FILE\n"), ""},
		{"none", filepath.Join(dir, "none"), "no such file"},
		{"not PEM", write("text", "hello\n"), "no PEM certificate"},
		{"a key in it", write("key.pem", string(ca)+"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), "holds a PRIVATE KEY"},
		{"a broken certificate", write("bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "does not parse"},
		{"too big", write("big.pem", string(ca)+strings.Repeat("#", 1<<20)), "over 1 MiB"},
	} {
		raw, err := k8sReadVaultCA(tc.file)
		switch {
		case tc.want == "" && (err != nil || string(raw) != string(ca)):
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.want)
		}
	}
}
