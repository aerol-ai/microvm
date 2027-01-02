package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/identity"
)

// k8sIdentityRichFile uses every part of the identity file, so a one-line
// change to it reaches every rule.
const k8sIdentityRichFile = `version: 1
issuers:
  - name: corp
    display_name: Example SSO
    kind: oidc
    url: https://sso.example.com
    jwks_file: /etc/aerolvm/identity/jwks.json
    audiences: [aerolvm-cli, aerolvm-ui]
    mcp_audiences: [api://aerolvm-mcp]
    clients: { cli: aerolvm-cli, dashboard: aerolvm-ui }
    claims: { username: email, groups: groups, roles: roles }
    max_token_lifetime: 12h
    mcp: true
  - name: google
    kind: google
    url: https://accounts.google.com
    audiences: [google-client]
  - name: gh
    url: https://token.actions.githubusercontent.com
    audiences: [aerolvm]
bindings:
  - { issuer: corp, group: aerolvm-admins, role: admin, team: "*" }
  - { issuer: corp, app_role: AerolVM.Auditor, role: auditor }
  - { issuer: google, group: devs, role: runner, team: payments }
  - { issuer: gh, claim: { repository: acme/api, ref: refs/heads/main }, role: runner, team: api }
deny_subjects: ["corp:user-1", "gh:repo:acme/old"]
mcp:
  resource: https://api.example.com/mcp
  scopes: [aerolvm.mcp, openid]
`

// k8sIdentityParseCases are files each rule of sandboxd's parser refuses,
// or takes, by name: the review's probe of #2822 found install and
// sandboxd apart on these.
func k8sIdentityParseCases() map[string]string {
	base := "version: 1\nissuers:\n  - { name: corp, url: https://sso.example.com, audiences: [a] }\nbindings:\n  - { issuer: corp, group: g, role: admin }\n"
	rep := func(old, new string) string { return strings.Replace(base, old, new, 1) }
	rich := func(old, new string) string {
		if !strings.Contains(k8sIdentityRichFile, old) {
			panic("not in the rich file: " + old)
		}
		return strings.Replace(k8sIdentityRichFile, old, new, 1)
	}
	return map[string]string{
		"the base":                       base,
		"the rich file":                  k8sIdentityRichFile,
		"empty":                          "",
		"only a comment":                 "# nothing\n",
		"not YAML":                       "version: [1",
		"a second document":              base + "---\nversion: 1\n",
		"an empty second document":       base + "---\n",
		"version 2":                      rep("version: 1", "version: 2"),
		"no version":                     rep("version: 1\n", ""),
		"a quoted version":               rep("version: 1", `version: "1"`),
		"no issuers":                     "version: 1\nbindings: []\n",
		"an unknown top-level key":       rep("bindings:", "bindngs:"),
		"an unknown issuer key":          rep("audiences: [a]", "audience: [a]"),
		"an unknown binding key":         rep("role: admin", "rol: admin"),
		"a duplicate key":                rep("version: 1\n", "version: 1\nversion: 1\n"),
		"no audiences":                   rep(", audiences: [a]", ""),
		"an empty audience":              rep("audiences: [a]", `audiences: [a, " "]`),
		"an audience twice":              rep("audiences: [a]", "audiences: [a, a]"),
		"mcp audience in audiences":      rich("mcp_audiences: [api://aerolvm-mcp]", "mcp_audiences: [aerolvm-cli]"),
		"an empty mcp audience":          rich("mcp_audiences: [api://aerolvm-mcp]", `mcp_audiences: [""]`),
		"an mcp audience twice":          rich("mcp_audiences: [api://aerolvm-mcp]", "mcp_audiences: [x, x]"),
		"cli client not in audiences":    rich("cli: aerolvm-cli", "cli: other"),
		"dashboard not in audiences":     rich("dashboard: aerolvm-ui", "dashboard: other"),
		"an upper-case issuer name":      rep("name: corp", "name: Corp"),
		"an issuer name with _":          rep("name: corp", "name: corp_1"),
		"a 64-character issuer name":     strings.ReplaceAll(base, "corp", strings.Repeat("c", 64)),
		"a 63-character issuer name":     strings.ReplaceAll(base, "corp", strings.Repeat("c", 63)),
		"an issuer name twice":           rep("bindings:", "  - { name: corp, url: https://other.example.com, audiences: [a] }\nbindings:"),
		"an issuer url twice":            rep("bindings:", "  - { name: other, url: https://sso.example.com, audiences: [a] }\nbindings:"),
		"an http issuer":                 rep("https://sso", "http://sso"),
		"an issuer url with a fragment":  rep("https://sso.example.com", `"https://sso.example.com/#x"`),
		"an issuer url with a user":      rep("https://sso.example.com", "https://me@sso.example.com"),
		"a kind of saml":                 rep("name: corp,", "name: corp, kind: saml,"),
		"a kind of google":               rep("name: corp,", "name: corp, kind: google,"),
		"a lifetime of 0s":               rep("name: corp,", "name: corp, max_token_lifetime: 0s,"),
		"a lifetime over a year":         rep("name: corp,", "name: corp, max_token_lifetime: 9000h,"),
		"a lifetime that is no duration": rep("name: corp,", "name: corp, max_token_lifetime: soon,"),
		"a display name of 41":           rep("name: corp,", "name: corp, display_name: "+strings.Repeat("d", 41)+","),
		"a display name of 40":           rep("name: corp,", "name: corp, display_name: "+strings.Repeat("d", 40)+","),
		"a display name of control only": rep("name: corp,", `name: corp, display_name: "\t\n",`),
		"mcp on google":                  rich("name: google\n    kind: google\n", "name: google\n    kind: google\n    mcp: true\n    mcp_audiences: [gm]\n"),
		"mcp with no mcp audiences":      rich("    mcp_audiences: [api://aerolvm-mcp]\n", ""),
		"mcp with no resource":           rich("  resource: https://api.example.com/mcp\n  scopes: [aerolvm.mcp, openid]\n", "  scopes: []\n"),
		"an mcp resource not at /mcp":    rich("https://api.example.com/mcp", "https://api.example.com/other"),
		"an http mcp resource":           rich("https://api.example.com/mcp", "http://api.example.com/mcp"),
		"mcp scopes with no resource":    rich("  resource: https://api.example.com/mcp\n", ""),
		"an mcp scope with a space":      rich("[aerolvm.mcp, openid]", `["aerolvm mcp"]`),
		"an mcp scope twice":             rich("[aerolvm.mcp, openid]", "[openid, openid]"),
		"an empty mcp scope":             rich("[aerolvm.mcp, openid]", `[""]`),
		"an mcp scope of 257 bytes":      rich("[aerolvm.mcp, openid]", "["+strings.Repeat("s", 257)+"]"),
		"an mcp scope of 256 bytes":      rich("[aerolvm.mcp, openid]", "["+strings.Repeat("s", 256)+"]"),
		"17 mcp scopes":                  rich("[aerolvm.mcp, openid]", "["+strings.TrimSuffix(strings.Repeat("s,", 16), ",")+", t]"),
		"an unknown mcp key":             rich("  scopes:", "  scope:"),
		"a binding to an unknown issuer": rep("issuer: corp, group", "issuer: other, group"),
		"a binding with two matchers":    rep("group: g,", "group: g, app_role: r,"),
		"a binding with no matcher":      rep("group: g, ", ""),
		"a claim with no value":          rep("group: g,", `claim: { repo: "" },`),
		"a claim with no name":           rep("group: g,", `claim: { " ": x },`),
		"a role of owner":                rep("role: admin", "role: owner"),
		"runner with no team":            rep("role: admin", "role: runner"),
		"runner on every team":           rep("role: admin", `role: runner, team: "*"`),
		"an upper-case team":             rep("role: admin", "role: runner, team: Payments"),
		"a 64-character team":            rep("role: admin", "role: runner, team: "+strings.Repeat("t", 64)),
		"admin on one team":              rep("role: admin", "role: admin, team: payments"),
		"auditor with no team":           rep("role: admin", "role: auditor"),
		"a deny subject of no issuer":    base + "deny_subjects: [nobody]\n",
		"a deny subject of no sub":       base + "deny_subjects: [\"corp:\"]\n",
		"a deny subject, unknown issuer": base + "deny_subjects: [\"other:x\"]\n",
		"a deny subject":                 base + "deny_subjects: [\" corp:x \"]\n",
		"over 1 MiB":                     base + "#" + strings.Repeat("x", maxIdentityFileBytes) + "\n",
	}
}

// TestK8sIdentityFileMatchesTheServerParser: the install's parser takes
// exactly the files sandboxd's takes. Each case, and every file made from
// the rich one by deleting or doubling one of its lines, goes through
// both; any file one takes and the other refuses fails the test. The
// import is test-only: the CLI binary never links internal/identity
// (TestDependencyGuard builds it without).
func TestK8sIdentityFileMatchesTheServerParser(t *testing.T) {
	cases := k8sIdentityParseCases()
	lines := strings.SplitAfter(k8sIdentityRichFile, "\n")
	for i := range lines {
		cases[fmt.Sprintf("the rich file without line %d", i+1)] = strings.Join(lines[:i], "") + strings.Join(lines[i+1:], "")
		cases[fmt.Sprintf("the rich file with line %d twice", i+1)] = strings.Join(lines[:i+1], "") + strings.Join(lines[i:], "")
	}
	took, refused := 0, 0
	for name, doc := range cases {
		_, serverErr := identity.Parse([]byte(doc))
		_, cliErr := k8sParseIdentityFile([]byte(doc))
		switch {
		case serverErr == nil && cliErr != nil:
			t.Errorf("%s: sandboxd takes it, the install refuses it: %v\n%s", name, cliErr, doc)
		case serverErr != nil && cliErr == nil:
			t.Errorf("%s: sandboxd refuses it (%v), the install takes it\n%s", name, serverErr, doc)
		case serverErr == nil:
			took++
		default:
			refused++
		}
	}
	// Both kinds, or the table proves nothing.
	if took < 10 || refused < 50 {
		t.Fatalf("%d files taken, %d refused: the table no longer reaches both sides", took, refused)
	}
}

// FuzzK8sIdentityFileMatchesTheServerParser is the same rule for any file:
// go test -fuzz=FuzzK8sIdentityFileMatchesTheServerParser ./cmd/aerolvm/.
// A plain go test runs the seeds.
func FuzzK8sIdentityFileMatchesTheServerParser(f *testing.F) {
	for _, doc := range k8sIdentityParseCases() {
		if len(doc) <= 4096 {
			f.Add(doc)
		}
	}
	f.Fuzz(func(t *testing.T, doc string) {
		_, serverErr := identity.Parse([]byte(doc))
		_, cliErr := k8sParseIdentityFile([]byte(doc))
		if (serverErr == nil) != (cliErr == nil) {
			t.Fatalf("sandboxd: %v; the install: %v\n%q", serverErr, cliErr, doc)
		}
	})
}
