package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A remote cell's sign-in (#2819). People sign in with the customer's own
// identity provider, and every node checks the provider's token itself
// against the issuers in the identity file (SB_IDENTITY_FILE). On a remote
// cell that file comes from the customer's Helm values, and only the
// customer's gateways make API tokens: for someone who signed in, or who
// has a token already, never for the admin token. So a cell with no
// identity file has nobody who can sign in, and no way to make its first
// API token. The install takes the file (--identity-file) or finds it in
// your values, checks it the way sandboxd would refuse it, and warns when
// there is none; k8s verify says the same of a running cell.

// k8sNoSignIn is what a cell with no identity file lacks.
const k8sNoSignIn = "nobody can sign in to this cell: it has no identity provider to sign in with, and no gateway will make its first API token (a gateway makes tokens only for someone who signed in, or who has a token already)"

// k8sIdentityRemake is the step after a running cell is given an identity
// file: a gateway reads the Helm file only if its pod was made with it
// (the chart's SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP), and the operator
// does not make running pods again for a settings change (#2803). The
// first gateway made again signs the file; the other gateways and the
// workers then take that version as they are, so they need nothing
// (service TestHelmFileAddedAfterAnInstallWithNone).
const k8sIdentityRemake = "delete the gateway pods one at a time, each after the last one's replacement says Serving in kubectl get aerolnodes: a gateway reads the identity file only when its pod is made"

// k8sNoIdentityWarning is what the install says about a cell it installs
// with no identity file.
const k8sNoIdentityWarning = k8sNoSignIn + ". Give it an identity file: aerolvm k8s install --managed --identity-file <file>, or identity.file in your values. On a running cell, then " + k8sIdentityRemake

// k8sRuleIdentity is verify's rule for a remote cell's sign-in.
const k8sRuleIdentity = "a remote cell's gateways have an identity file, so people can sign in"

// k8sIdentityIssuersDoc is the part of the identity file the install checks
// beyond what parseIdentityFile reads: each issuer's URL.
type k8sIdentityIssuersDoc struct {
	Issuers []struct {
		Name string `yaml:"name"`
		URL  string `yaml:"url"`
	} `yaml:"issuers"`
}

// k8sCheckIdentityFile checks an identity file for a remote cell: what
// sandboxd refuses about its format, bindings and issuer URLs, plus the
// two things a cell needs to be used at all: an issuer to sign in with,
// and an admin to make the first API token. It returns a one-line summary.
func k8sCheckIdentityFile(raw []byte) (string, error) {
	file, err := parseIdentityFile(raw)
	if err != nil {
		return "", err
	}
	var doc k8sIdentityIssuersDoc
	// parseIdentityFile decoded these same bytes, so this decode cannot
	// fail; it only reads the issuers' URLs, which that one does not keep.
	_ = yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc)
	if len(doc.Issuers) == 0 {
		return "", errors.New("no issuers: nobody could sign in")
	}
	names := map[string]bool{}
	for i, iss := range doc.Issuers {
		name := strings.TrimSpace(iss.Name)
		if name == "" {
			return "", fmt.Errorf("issuers[%d]: no name", i)
		}
		if err := k8sIssuerURL(iss.URL); err != nil {
			return "", fmt.Errorf("issuer %s: url %w", name, err)
		}
		names[name] = true
	}
	admins := 0
	for _, b := range file.Bindings {
		if !names[b.Issuer] {
			return "", fmt.Errorf("bindings[%d]: unknown issuer %q", b.Index-1, b.Issuer)
		}
		role := controlplane.Role(b.Role)
		if role.RequiresFleet() && b.Team != controlplane.FleetTeam {
			return "", fmt.Errorf("bindings[%d]: team: role %s is bound to every team; use team: * or leave it out", b.Index-1, b.Role)
		}
		if role == controlplane.RoleAdmin {
			admins++
		}
	}
	if admins == 0 {
		return "", errors.New("no binding gives the admin role: nobody who signs in could make the cell's first API token")
	}
	return fmt.Sprintf("%d issuer(s), %d binding(s), %d of them admin", len(doc.Issuers), len(file.Bindings), admins), nil
}

// k8sIssuerURL is sandboxd's rule for an issuer URL: https, a host, and no
// user, query or fragment.
func k8sIssuerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q: want an https URL with no user, query or fragment", raw)
	}
	return nil
}

// k8sReadIdentityFile reads --identity-file and checks it.
func k8sReadIdentityFile(path string) ([]byte, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentityFileBytes+1))
	if err != nil {
		return nil, "", err
	}
	summary, err := k8sCheckIdentityFile(raw)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return raw, summary, nil
}

// planIdentity decides where the cell's identity file comes from: the
// flag, or identity.file in your values, never both. A file the install
// can read is checked; a ConfigMap your values name is not. With none, it
// warns, and the install warns again at its end.
func (i *k8sInstaller) planIdentity(cust map[string]any) error {
	content := k8sDigStr(cust, "identity", "file", "content")
	existing := k8sDigStr(cust, "identity", "file", "existingConfigMap")
	switch {
	case len(i.o.identityFile) > 0 && (content != "" || existing != ""):
		return errors.New("--identity-file and identity.file in your values both give the identity file: give it once")
	case len(i.o.identityFile) > 0:
		i.step("identity file (--identity-file): %s; it goes in the chart values (identity.file.content)", i.o.identitySummary)
	case content != "":
		summary, err := k8sCheckIdentityFile([]byte(content))
		if err != nil {
			return fmt.Errorf("identity.file.content in your values: %w", err)
		}
		i.step("identity file (identity.file.content in your values): %s", summary)
	case existing != "":
		i.step("identity file: ConfigMap %s, named in your values (identity.file.existingConfigMap); the install does not read it, so check that it names an issuer and an admin binding", existing)
	default:
		i.noIdentity = true
		i.step("warning: %s", k8sNoIdentityWarning)
	}
	return nil
}

// k8sIdentitySignIn is verify's check of a remote cell's sign-in: each of
// its gateways that has API tokens on (SB_IDENTITY_ENABLED) must read an
// identity file (SB_IDENTITY_FILE). A cell that is not remote, or whose
// gateways have tokens off, is not checked. Gateways made before a file was
// added say how to make them read it (k8sIdentityRemake).
func k8sIdentitySignIn(pods []k8sPod) []k8sCheck {
	var with, without, unknown []string
	for _, p := range pods {
		if p.signerSecret() == "" || p.agentEnv("SB_IDENTITY_ENABLED") != "true" {
			continue
		}
		file, known := p.k8sAgentSettingRead("SB_IDENTITY_FILE")
		switch {
		case !known:
			unknown = append(unknown, p.Metadata.Name)
		case strings.TrimSpace(file) == "":
			without = append(without, p.Metadata.Name)
		default:
			with = append(with, p.Metadata.Name)
		}
	}
	switch {
	case len(without) > 0 && len(with) > 0:
		// Made before the file was added: a gateway made with it signs it,
		// and these take that version, so people sign in through them too.
		// Only a gateway made with the file signs a change to it.
		return []k8sCheck{{Name: k8sRuleIdentity, Result: k8sWarn, Detail: strings.Join(without, ", ") +
			": made before the identity file, so they cannot sign a change to it (the other gateways can). To make them read it, " + k8sIdentityRemake}}
	case len(without) > 0:
		return []k8sCheck{{Name: k8sRuleIdentity, Result: k8sWarn, Detail: strings.Join(without, ", ") +
			": made with no identity file, so " + k8sNoSignIn + ". If your values have none, give one: aerolvm k8s install --managed --identity-file <file>. Then " + k8sIdentityRemake}}
	case len(unknown) > 0:
		return []k8sCheck{{Name: k8sRuleIdentity, Result: k8sSkip, Detail: "not proven: " + strings.Join(unknown, ", ") + " take SB_IDENTITY_FILE from a Secret, a ConfigMap or envFrom, which verify cannot read"}}
	case len(with) > 0:
		return []k8sCheck{{Name: k8sRuleIdentity, Result: k8sPass, Detail: strings.Join(with, ", ")}}
	}
	return nil
}
