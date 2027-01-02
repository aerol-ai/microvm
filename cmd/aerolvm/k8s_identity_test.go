package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// instIdentityFile is an identity file a remote cell can use: an issuer to
// sign in with and an admin binding to make the first API token.
const instIdentityFile = `version: 1
issuers:
  - name: corp
    display_name: Example SSO
    url: https://sso.example.com
    audiences: [aerolvm-cli]
    clients: { cli: aerolvm-cli }
    claims: { username: email, groups: groups }
bindings:
  - { issuer: corp, group: aerolvm-admins, role: admin, team: "*" }
  - { issuer: corp, group: payments-devs, role: runner, team: payments }
`

// The install refuses an identity file sandboxd would refuse, and one that
// leaves the cell with nobody who can sign in or make its first token.
func TestK8sCheckIdentityFile(t *testing.T) {
	issuer := "issuers:\n  - { name: corp, url: %s }\n"
	for _, tc := range []struct {
		name, file, want string
	}{
		{"an issuer and an admin", instIdentityFile, "1 issuer(s), 2 binding(s), 1 of them admin"},
		{"admin with no team is on every team", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1) + "bindings:\n  - { issuer: corp, group: a, role: admin }\n", "1 issuer(s), 1 binding(s), 1 of them admin"},
		{"admin on one team", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1) + "bindings:\n  - { issuer: corp, group: a, role: admin, team: payments }\n", "error: bindings[0]: team: role admin is bound to every team"},
		{"empty", "", "error: empty"},
		{"another version", "version: 2\n", "error: version 2, want 1"},
		{"no issuers", "version: 1\nbindings:\n  - { issuer: corp, group: a, role: admin }\n", "error: no issuers: nobody could sign in"},
		{"an issuer with no name", "version: 1\nissuers:\n  - { url: https://sso.example.com }\n", "error: issuers[0]: no name"},
		{"plain http issuer", "version: 1\n" + strings.Replace(issuer, "%s", "http://sso.example.com", 1), "error: issuer corp: url \"http://sso.example.com\": want an https URL"},
		{"issuer with a query", "version: 1\n" + strings.Replace(issuer, "%s", "\"https://sso.example.com/?x=1\"", 1), "want an https URL with no user, query or fragment"},
		{"issuer with no host", "version: 1\n" + strings.Replace(issuer, "%s", "https://", 1), "want an https URL"},
		{"an issuer URL that does not parse", "version: 1\n" + strings.Replace(issuer, "%s", "\"https://sso.example.com/%zz\"", 1), "error: issuer corp: url \"https://sso.example.com/%zz\": parse"},
		{"binding to an unknown issuer", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1) + "bindings:\n  - { issuer: other, group: a, role: admin }\n", "error: bindings[0]: unknown issuer \"other\""},
		{"no admin binding", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1) + "bindings:\n  - { issuer: corp, group: a, role: runner, team: payments }\n", "error: no binding gives the admin role"},
		{"no bindings at all", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1), "error: no binding gives the admin role"},
		{"a role sandboxd refuses", "version: 1\n" + strings.Replace(issuer, "%s", "https://sso.example.com", 1) + "bindings:\n  - { issuer: corp, group: a, role: owner }\n", "error: bindings[0]: role \"owner\""},
		{"not a document", "version: [1", "error: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := k8sCheckIdentityFile([]byte(tc.file))
			if err != nil {
				got = "error: " + err.Error()
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want %q in it", got, tc.want)
			}
		})
	}
}

func TestK8sReadIdentityFile(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "identity.yaml"), filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(good, []byte(instIdentityFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, summary, err := k8sReadIdentityFile(good)
	if err != nil || string(raw) != instIdentityFile || summary != "1 issuer(s), 2 binding(s), 1 of them admin" {
		t.Fatalf("good file: %q %q %v", raw, summary, err)
	}
	for path, want := range map[string]string{bad: bad + ": no issuers", filepath.Join(dir, "none"): "no such file", dir: "is a directory"} {
		if _, _, err := k8sReadIdentityFile(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	// Larger than sandboxd reads.
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, []byte(strings.Repeat("#", maxIdentityFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := k8sReadIdentityFile(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file over the limit: %v", err)
	}
}

// --identity-file goes in the chart values as one quoted scalar, so helm
// reads back exactly the file; the install says what it holds.
func TestK8sInstallIdentityFile(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	o := instOptions(f)
	o.identityFile, o.identitySummary = []byte(instIdentityFile), "1 issuer(s), 2 binding(s), 1 of them admin"
	_, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if !strings.Contains(notes, "identity file (--identity-file): 1 issuer(s), 2 binding(s), 1 of them admin") {
		t.Errorf("notes lack the identity file: %s", notes)
	}
	if strings.Contains(notes, "nobody can sign in") {
		t.Errorf("warned with an identity file: %s", notes)
	}
	i := &k8sInstaller{o: o}
	var values map[string]any
	if err := yaml.Unmarshal([]byte(i.managedValues()), &values); err != nil {
		t.Fatal(err)
	}
	if got := k8sDigStr(values, "identity", "file", "content"); got != instIdentityFile {
		t.Fatalf("identity.file.content = %q", got)
	}
	if k8sDig(values, "identity", "enabled") != true {
		t.Fatal("identity.enabled is not true")
	}
}

// No identity file: the install goes on, and says twice, at its check and
// at its end, that nobody can sign in.
func TestK8sInstallNoIdentityFileWarns(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	_, notes, err := instRun(t, f, instOptions(f))
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if n := strings.Count(notes, "warning: "+k8sNoIdentityWarning); n != 2 {
		t.Fatalf("the warning shows %d time(s), want 2:\n%s", n, notes)
	}
	if strings.Contains((&k8sInstaller{o: instOptions(f)}).managedValues(), "file:") {
		t.Fatal("values name an identity file that was not given")
	}
}

// Your values may give the file instead: the install checks its content,
// says it cannot read a ConfigMap you name, and refuses the file given
// twice.
func TestK8sInstallIdentityFromValues(t *testing.T) {
	indent := func(s string) string {
		return "      " + strings.ReplaceAll(strings.TrimSuffix(s, "\n"), "\n", "\n      ")
	}
	for _, tc := range []struct {
		name, values string
		flag         bool
		want, refuse string
	}{
		{name: "content", values: "identity:\n  file:\n    content: |\n" + indent(instIdentityFile) + "\n",
			want: "identity file (identity.file.content in your values): 1 issuer(s), 2 binding(s), 1 of them admin"},
		{name: "bad content", values: "identity:\n  file:\n    content: |\n      version: 1\n", refuse: "identity.file.content in your values: no issuers"},
		{name: "a ConfigMap", values: "identity:\n  file:\n    existingConfigMap: corp-identity\n",
			want: "identity file: ConfigMap corp-identity, named in your values (identity.file.existingConfigMap); the install does not read it"},
		{name: "given twice", values: "identity:\n  file:\n    existingConfigMap: corp-identity\n", flag: true, refuse: "give it once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instPinStubs(t)
			f := instK3s(t)
			o := instOptions(f)
			path := filepath.Join(f.work, "mine.yaml")
			if err := os.WriteFile(path, []byte(tc.values), 0o600); err != nil {
				t.Fatal(err)
			}
			o.values = k8sValueFiles{path}
			if tc.flag {
				o.identityFile, o.identitySummary = []byte(instIdentityFile), "x"
			}
			_, notes, err := instRun(t, f, o)
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refuse) {
					t.Fatalf("err %v, want %q", err, tc.refuse)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, notes)
			}
			if !strings.Contains(notes, tc.want) || strings.Contains(notes, "nobody can sign in") {
				t.Fatalf("notes:\n%s\nwant %q and no warning", notes, tc.want)
			}
		})
	}
}

// verify says what the install says, for a running remote cell: a gateway
// with API tokens on and no identity file is a warning; one that reads a
// file passes; one whose setting it cannot read is not proven. A cell
// that is not remote, or has tokens off, has no such rule.
func TestK8sVerifyIdentitySignIn(t *testing.T) {
	const signer = `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}]`
	with := func(env string) func(f *fakeK8s) {
		return func(f *fakeK8s) {
			if !strings.Contains(f.pods, signer) {
				panic("fixture has no signer gateway env")
			}
			f.pods = strings.Replace(f.pods, signer, `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}`+env+`]`, 1)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(f *fakeK8s)
		want  string // "" = no rule
	}{
		{"tokens on, no file", with(`,{"name":"SB_IDENTITY_ENABLED","value":"true"}`), "warn: prod-gateway-abc: made with no identity file, so " + k8sNoSignIn},
		{"tokens on, a file", with(`,{"name":"SB_IDENTITY_ENABLED","value":"true"},{"name":"SB_IDENTITY_FILE","value":"/etc/aerolvm/identity/identity.yaml"}`), "pass: prod-gateway-abc"},
		{"the file from a Secret", with(`,{"name":"SB_IDENTITY_ENABLED","value":"true"},{"name":"SB_IDENTITY_FILE","valueFrom":{"configMapKeyRef":{"name":"x","key":"y"}}}`), "skip: not proven: prod-gateway-abc"},
		{"tokens off", with(`,{"name":"SB_IDENTITY_ENABLED","value":"false"}`), ""},
		{"no tokens setting", func(*fakeK8s) {}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := remoteCellK8s()
			tc.setup(f)
			got, ok := k8sResults(k8sVerify(context.Background(), f.env(), k8sClusterOpts))[k8sRuleIdentity]
			switch {
			case tc.want == "" && ok:
				t.Fatalf("rule reported: %q", got)
			case tc.want != "" && !strings.HasPrefix(got, tc.want):
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	// A cell with no remote-cell gateway has no such rule.
	if _, ok := k8sResults(k8sVerify(context.Background(), clusterK8s().env(), k8sClusterOpts))[k8sRuleIdentity]; ok {
		t.Fatal("a cell that is not remote reports the sign-in rule")
	}
}

// Gateways made before the identity file was added, beside one made with
// it: people sign in through all of them (the new one signs the file, and
// the old ones take that version), but only the new one signs a change,
// so the old ones are named with the step that makes them read it. With
// no gateway made with the file, the same step follows the "nobody can
// sign in" warning.
func TestK8sIdentitySignInGatewaysMadeBeforeTheFile(t *testing.T) {
	gateway := func(name string, file bool) k8sPod {
		env := `{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"},{"name":"SB_IDENTITY_ENABLED","value":"true"}`
		if file {
			env += `,{"name":"SB_IDENTITY_FILE","value":"/etc/aerolvm/identity/identity.yaml"}`
		}
		var p k8sPod
		raw := `{"metadata":{"name":"` + name + `","labels":{"` + k8sComponent + `":"gateway"}},"spec":{"containers":[{"name":"agent","env":[` + env + `]}]}}`
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name string
		pods []k8sPod
		want []string
	}{
		{"one made again, two not yet", []k8sPod{gateway("gw-old-1", false), gateway("gw-new", true), gateway("gw-old-2", false)},
			[]string{"gw-old-1, gw-old-2: made before the identity file", "(the other gateways can)", k8sIdentityRemake}},
		{"none made with it", []k8sPod{gateway("gw-old-1", false), gateway("gw-old-2", false)},
			[]string{"gw-old-1, gw-old-2: made with no identity file, so " + k8sNoSignIn, "--identity-file <file>. Then " + k8sIdentityRemake}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := k8sIdentitySignIn(tc.pods)
			if len(got) != 1 || got[0].Name != k8sRuleIdentity || got[0].Result != k8sWarn {
				t.Fatalf("got %+v, want one warning", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got[0].Detail, w) {
					t.Errorf("detail %q\nlacks %q", got[0].Detail, w)
				}
			}
			if strings.Contains(got[0].Detail, "gw-new") {
				t.Errorf("the gateway made with the file is named: %q", got[0].Detail)
			}
		})
	}
	if got := k8sIdentitySignIn([]k8sPod{gateway("gw-new-1", true), gateway("gw-new-2", true)}); len(got) != 1 || got[0].Result != k8sPass {
		t.Fatalf("every gateway made with the file: %+v, want a pass", got)
	}
}
