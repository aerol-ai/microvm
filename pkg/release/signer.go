package release

import (
	"fmt"
	"regexp"
)

// Who signs a release. Every image, the Helm chart and the release files'
// provenance are signed keyless by release.yml, so the Fulcio certificate
// on each names that workflow at the release tag (RELEASE-VERIFICATION.md).
// `aerolvm k8s verify`, the Kyverno example and anything that checks what
// an upgrade installs share these, so a change to the rule is made once.
const (
	// SignerIssuer is the OIDC issuer of the workflow's token.
	SignerIssuer = "https://token.actions.githubusercontent.com"
	// SignerIdentityPrefix is the certificate identity up to the tag: the
	// workflow file at refs/tags/.
	SignerIdentityPrefix = "https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/"
	// SignerIdentityRegexp is cosign's --certificate-identity-regexp: the
	// workflow at any release tag. Written as the docs and the Kyverno
	// example print it (its dots match any character); CheckSigner also
	// requires the exact prefix, so they cannot widen what it accepts.
	SignerIdentityRegexp = `^https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/v`
)

var signerIdentityRe = regexp.MustCompile(SignerIdentityRegexp)

// SignerIdentity is the certificate identity release.yml signs version
// with.
func SignerIdentity(version string) string { return SignerIdentityPrefix + version }

// CheckSigner checks a signing certificate's identity (its SAN) and OIDC
// issuer against the release rule. With a version it requires that exact
// tag, not only some release: the signature of an older release's image is
// as valid as the new one's, so a tag moved back to it (a downgrade) passes
// the bare rule. Empty version checks the bare rule, which is all a check of
// a running image whose version it does not know can ask.
func CheckSigner(identity, issuer, version string) error {
	if issuer != SignerIssuer {
		return fmt.Errorf("signed by issuer %q, not the release workflow's %s", issuer, SignerIssuer)
	}
	if len(identity) <= len(SignerIdentityPrefix) || identity[:len(SignerIdentityPrefix)] != SignerIdentityPrefix || !signerIdentityRe.MatchString(identity) {
		return fmt.Errorf("signed by %q, not AerolVM's release workflow (%s<tag>)", identity, SignerIdentityPrefix)
	}
	if version != "" && identity != SignerIdentity(version) {
		return fmt.Errorf("signed by the release workflow at %s, not at %s", identity[len(SignerIdentityPrefix):], version)
	}
	return nil
}
