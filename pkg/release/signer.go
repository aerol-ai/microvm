package release

// Who signs a release. Every image, the Helm chart and the release files'
// provenance are signed keyless by release.yml, so the Fulcio certificate
// on each names that workflow at the release tag (RELEASE-VERIFICATION.md).
// `aerolvm k8s verify` passes these to cosign, and the docs and the Kyverno
// example print them (TestSignerRuleMatchesTheDocs), so a change to the
// rule is made once.
const (
	// SignerIssuer is the OIDC issuer of the workflow's token.
	SignerIssuer = "https://token.actions.githubusercontent.com"
	// SignerIdentityRegexp is cosign's --certificate-identity-regexp: the
	// workflow at any release tag. Written as the docs and the Kyverno
	// example print it, so its dots match any character; cosign checks the
	// issuer too, and only GitHub's issuer names this repository's
	// workflows.
	SignerIdentityRegexp = `^https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/v`
)
