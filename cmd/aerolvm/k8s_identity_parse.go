package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// k8sParseIdentityFile is sandboxd's identity file parser
// (internal/identity.Parse), rule for rule, for the install: a file the
// install takes is a file every node of the cell loads. One it let through
// and sandboxd refused would leave every node at ErrInvalidAtBoot, with
// sign-in through the identity provider at 503: nobody could sign in, the
// thing the check is there to stop (#2819).
//
// The CLI does not import internal/identity: it is the server's half
// (its package doc), registers server metrics when loaded, and brings the
// token verifier's JOSE libraries. So the rules are copied here, and
// TestK8sIdentityFileMatchesTheServerParser runs this and the server's
// parser over a table of files, and their one-line mutations, and fails
// on any file that one takes and the other refuses. Two more tests catch
// what that table cannot: TestK8sIdentityFileKeysMatchTheServer fails on a
// key sandboxd adds, drops or retypes, and TestK8sIdentityRulesArePinned
// on any change to sandboxd's rules (a hash of their tokens). A rule
// changed in internal/identity/identityfile.go must change here too.

// k8sIdentityFileDoc is internal/identity.File, field for field: the same
// types, so the same YAML decodes, or fails, the same way.
type k8sIdentityFileDoc struct {
	Version      int                  `yaml:"version"`
	Issuers      []k8sIdentityIssuer  `yaml:"issuers"`
	Bindings     []k8sIdentityBinding `yaml:"bindings"`
	DenySubjects []string             `yaml:"deny_subjects"`
	MCP          *k8sIdentityMCP      `yaml:"mcp"`
}

type k8sIdentityIssuer struct {
	Name         string   `yaml:"name"`
	DisplayName  string   `yaml:"display_name"`
	Kind         string   `yaml:"kind"`
	URL          string   `yaml:"url"`
	JWKSFile     string   `yaml:"jwks_file"`
	Audiences    []string `yaml:"audiences"`
	MCPAudiences []string `yaml:"mcp_audiences"`
	Clients      struct {
		CLI       string `yaml:"cli"`
		Dashboard string `yaml:"dashboard"`
	} `yaml:"clients"`
	Claims struct {
		Username string `yaml:"username"`
		Groups   string `yaml:"groups"`
		Roles    string `yaml:"roles"`
	} `yaml:"claims"`
	MaxTokenLifetime string `yaml:"max_token_lifetime"`
	MCP              bool   `yaml:"mcp"`
}

type k8sIdentityBinding struct {
	Issuer  string            `yaml:"issuer"`
	Group   string            `yaml:"group"`
	AppRole string            `yaml:"app_role"`
	Claim   map[string]string `yaml:"claim"`
	Role    string            `yaml:"role"`
	Team    string            `yaml:"team"`
}

type k8sIdentityMCP struct {
	Resource string   `yaml:"resource"`
	Scopes   []string `yaml:"scopes"`
}

// k8sIdentityParsed is what the install reads of a file that loads: each
// issuer's name and CLI client, and each binding's role and team.
type k8sIdentityParsed struct {
	issuers  []k8sParsedIssuer
	bindings []k8sParsedBinding
}

type k8sParsedIssuer struct{ name, cli string }

type k8sParsedBinding struct {
	role controlplane.Role
	team string
}

// sandboxd's caps and defaults (internal/identity/identityfile.go).
const (
	k8sIdentityFileVersion    = 1
	k8sMaxDisplayNameRunes    = 40
	k8sMaxIssuerNameLen       = 63
	k8sMaxTeamNameLen         = 63
	k8sMaxMaxTokenLifetime    = 365 * 24 * time.Hour
	k8sMCPPath                = "/mcp"
	k8sMaxMCPScopes           = 16
	k8sMaxMCPScopeBytes       = 256
	k8sIdentityFileNoIssuers  = "no issuers: nobody could sign in"
	k8sIdentityFileEmptyError = "empty: an identity file needs at least one issuer"
)

func k8sParseIdentityFile(raw []byte) (*k8sIdentityParsed, error) {
	if len(raw) > maxIdentityFileBytes {
		return nil, fmt.Errorf("larger than %d bytes, sandboxd's limit", maxIdentityFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var f k8sIdentityFileDoc
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New(k8sIdentityFileEmptyError)
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("holds more than one YAML document")
	}
	if f.Version != k8sIdentityFileVersion {
		return nil, fmt.Errorf("version %d, want %d", f.Version, k8sIdentityFileVersion)
	}
	if len(f.Issuers) == 0 {
		return nil, errors.New(k8sIdentityFileNoIssuers)
	}
	mcpResource := ""
	if f.MCP != nil {
		res, err := k8sIdentityMCPResource(f.MCP)
		if err != nil {
			return nil, err
		}
		mcpResource = res
	}
	out := &k8sIdentityParsed{}
	byName, byURL := map[string]bool{}, map[string]string{}
	for i, fi := range f.Issuers {
		iss, u, err := k8sIdentityIssuerOf(fi, mcpResource)
		if err != nil {
			return nil, fmt.Errorf("issuers[%d]: %w", i, err)
		}
		if byName[iss.name] {
			return nil, fmt.Errorf("issuers[%d]: name %q is used twice", i, iss.name)
		}
		if other, dup := byURL[u]; dup {
			return nil, fmt.Errorf("issuers[%d]: url %s is already issuer %q; a token's iss must name one issuer", i, u, other)
		}
		byName[iss.name], byURL[u] = true, iss.name
		out.issuers = append(out.issuers, iss)
	}
	for i, fb := range f.Bindings {
		b, err := k8sIdentityBindingOf(fb, byName)
		if err != nil {
			return nil, fmt.Errorf("bindings[%d]: %w", i, err)
		}
		out.bindings = append(out.bindings, b)
	}
	for i, raw := range f.DenySubjects {
		issuer, sub, ok := strings.Cut(strings.TrimSpace(raw), ":")
		if !ok || sub == "" {
			return nil, fmt.Errorf("deny_subjects[%d]: %q is not <issuer>:<sub>", i, raw)
		}
		if !byName[issuer] {
			return nil, fmt.Errorf("deny_subjects[%d]: unknown issuer %q", i, issuer)
		}
	}
	return out, nil
}

// k8sIdentityMCPResource is parseMCP.
func k8sIdentityMCPResource(fm *k8sIdentityMCP) (string, error) {
	res := strings.TrimSpace(fm.Resource)
	if res != "" {
		if err := k8sIssuerURL(res); err != nil {
			return "", fmt.Errorf("mcp.resource: %w", err)
		}
		if u, _ := url.Parse(res); u.Path != k8sMCPPath {
			return "", fmt.Errorf("mcp.resource %q: the path must be %s, where sandboxd serves remote MCP", res, k8sMCPPath)
		}
	}
	if len(fm.Scopes) == 0 {
		return res, nil
	}
	if res == "" {
		return "", errors.New("mcp.scopes: needs mcp.resource")
	}
	if len(fm.Scopes) > k8sMaxMCPScopes {
		return "", fmt.Errorf("mcp.scopes: %d scopes, at most %d", len(fm.Scopes), k8sMaxMCPScopes)
	}
	seen := map[string]bool{}
	for _, raw := range fm.Scopes {
		scope := strings.TrimSpace(raw)
		if !k8sValidScope(scope) {
			return "", fmt.Errorf("mcp.scopes: %q: want 1 to %d printable characters with no space, quote or backslash", raw, k8sMaxMCPScopeBytes)
		}
		if seen[scope] {
			return "", fmt.Errorf("mcp.scopes: %q is listed twice", scope)
		}
		seen[scope] = true
	}
	return res, nil
}

func k8sValidScope(s string) bool {
	if s == "" || len(s) > k8sMaxMCPScopeBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// k8sIdentityIssuerOf is parseIssuer. It returns the issuer and its URL as
// sandboxd keeps it.
func k8sIdentityIssuerOf(fi k8sIdentityIssuer, mcpResource string) (k8sParsedIssuer, string, error) {
	name, kind := strings.TrimSpace(fi.Name), strings.TrimSpace(fi.Kind)
	u := strings.TrimSpace(fi.URL)
	iss := k8sParsedIssuer{name: name, cli: strings.TrimSpace(fi.Clients.CLI)}
	if !k8sValidSlug(name, k8sMaxIssuerNameLen) {
		return iss, "", fmt.Errorf("name %q: want 1 to %d characters of a-z, 0-9 and -", fi.Name, k8sMaxIssuerNameLen)
	}
	if err := k8sDisplayName(fi.DisplayName); err != nil {
		return iss, "", fmt.Errorf("issuer %s: display_name: %w", name, err)
	}
	switch kind {
	case "", identitywire.IssuerKindOIDC, identitywire.IssuerKindGoogle:
	default:
		return iss, "", fmt.Errorf("issuer %s: kind %q: want oidc or google", name, kind)
	}
	if err := k8sIssuerURL(u); err != nil {
		return iss, "", fmt.Errorf("issuer %s: url %w", name, err)
	}
	if len(fi.Audiences) == 0 {
		return iss, "", fmt.Errorf("issuer %s: audiences: at least one is required", name)
	}
	audiences := map[string]bool{}
	for _, a := range fi.Audiences {
		a = strings.TrimSpace(a)
		if a == "" {
			return iss, "", fmt.Errorf("issuer %s: audiences: an audience is empty", name)
		}
		if audiences[a] {
			return iss, "", fmt.Errorf("issuer %s: audiences: %q is listed twice", name, a)
		}
		audiences[a] = true
	}
	mcpAudiences := map[string]bool{}
	for _, a := range fi.MCPAudiences {
		a = strings.TrimSpace(a)
		if a == "" {
			return iss, "", fmt.Errorf("issuer %s: mcp_audiences: an audience is empty", name)
		}
		if audiences[a] {
			return iss, "", fmt.Errorf("issuer %s: mcp_audiences: %q is also in audiences; the two must not overlap", name, a)
		}
		if mcpAudiences[a] {
			return iss, "", fmt.Errorf("issuer %s: mcp_audiences: %q is listed twice", name, a)
		}
		mcpAudiences[a] = true
	}
	if fi.MCP {
		switch {
		case kind == identitywire.IssuerKindGoogle:
			return iss, "", fmt.Errorf("issuer %s: mcp: Google access tokens are opaque and cannot be checked offline", name)
		case len(mcpAudiences) == 0:
			return iss, "", fmt.Errorf("issuer %s: mcp: true needs mcp_audiences", name)
		case mcpResource == "":
			return iss, "", fmt.Errorf("issuer %s: mcp: true needs the top-level mcp.resource", name)
		}
	}
	for _, client := range []struct{ name, id string }{{"clients.cli", iss.cli}, {"clients.dashboard", strings.TrimSpace(fi.Clients.Dashboard)}} {
		if client.id != "" && !audiences[client.id] {
			return iss, "", fmt.Errorf("issuer %s: %s %q is not in audiences; its ID tokens would be refused", name, client.name, client.id)
		}
	}
	if s := strings.TrimSpace(fi.MaxTokenLifetime); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 || d > k8sMaxMaxTokenLifetime {
			return iss, "", fmt.Errorf("issuer %s: max_token_lifetime %q: want a duration between 1s and 8760h", name, s)
		}
	}
	return iss, u, nil
}

// k8sIdentityBindingOf is parseBinding.
func k8sIdentityBindingOf(fb k8sIdentityBinding, issuers map[string]bool) (k8sParsedBinding, error) {
	b := k8sParsedBinding{role: controlplane.Role(strings.TrimSpace(fb.Role)), team: strings.TrimSpace(fb.Team)}
	if !issuers[strings.TrimSpace(fb.Issuer)] {
		return b, fmt.Errorf("unknown issuer %q", fb.Issuer)
	}
	matchers := 0
	if strings.TrimSpace(fb.Group) != "" {
		matchers++
	}
	if strings.TrimSpace(fb.AppRole) != "" {
		matchers++
	}
	if len(fb.Claim) > 0 {
		matchers++
		for k, v := range fb.Claim {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return b, errors.New("claim: every claim needs a name and a value")
			}
		}
	}
	if matchers != 1 {
		return b, errors.New("set exactly one of group, app_role or claim")
	}
	if !b.role.Valid() {
		return b, fmt.Errorf("role %q: want viewer, runner, auditor or admin", fb.Role)
	}
	switch {
	case b.team == "" && b.role.RequiresFleet():
		b.team = controlplane.FleetTeam
	case b.team == "":
		return b, fmt.Errorf("team: role %s needs a team, or * for every team", b.role)
	case b.team == controlplane.FleetTeam:
	case !k8sValidSlug(b.team, k8sMaxTeamNameLen):
		return b, fmt.Errorf("team %q: want 1 to %d characters of a-z, 0-9 and -, or *", fb.Team, k8sMaxTeamNameLen)
	case b.role.RequiresFleet():
		return b, fmt.Errorf("team: role %s is bound to every team; use team: * or leave it out", b.role)
	}
	return b, nil
}

// k8sDisplayName is displayName: control characters dropped, then 1 to 40
// characters, or empty.
func k8sDisplayName(raw string) error {
	if raw == "" {
		return nil
	}
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsControl(r) || r == utf8.RuneError {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return errors.New("has no printable characters")
	}
	if n := utf8.RuneCountInString(out); n > k8sMaxDisplayNameRunes {
		return fmt.Errorf("%d characters, at most %d", n, k8sMaxDisplayNameRunes)
	}
	return nil
}

// k8sValidSlug is validSlug: 1 to max characters of a-z, 0-9 and -.
func k8sValidSlug(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
