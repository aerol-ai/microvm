package safety

import (
	"regexp"
	"strings"
	"testing"
)

// The stack's install check is `aerolvm k8s verify`, and one of verify's
// rules is that every AerolVM pod runs an image AerolVM's release workflow
// signed (G9, plans/managed-sandbox-plane.md Phase 0). The stack used to
// pass --skip-signatures, for want of cosign in CodeBuild, so a stack's
// InstallCheck could read "passed" with images nobody checked. It now
// fetches cosign, pinned like helm and kubectl, and never skips the rule.
func TestEKSStackVerifiesImageSignatures(t *testing.T) {
	script := eksInstallerScript(t, eksStack(t))
	if strings.Contains(script, "--skip-signatures") {
		t.Error("the installer passes --skip-signatures: verify must check the images' signatures")
	}

	pin := func(name string) string {
		m := regexp.MustCompile(`(?m)^\s*` + name + `=(\S+)\s*$`).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("the installer pins no %s", name)
		}
		return m[1]
	}
	// cosign v2 finds no signature in the bundle format the release signs
	// with (cmd/aerolvm cosignFailure).
	if v := pin("COSIGN_VERSION"); !regexp.MustCompile(`^v3\.[0-9]+\.[0-9]+$`).MatchString(v) {
		t.Errorf("COSIGN_VERSION=%s, want a cosign v3 release (vX.Y.Z)", v)
	}
	if sum := pin("COSIGN_SHA256"); !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sum) {
		t.Errorf("COSIGN_SHA256=%s is not a hex SHA-256", sum)
	}

	// The download is checked before it is installed, and cosign is in
	// place before verify runs.
	body := regexp.MustCompile(`(?s)\n\s*cosign_tool\(\) \{\n(.*?)\n\s*\}\n`).FindStringSubmatch(script)
	if body == nil {
		t.Fatal("the installer has no cosign_tool function")
	}
	for _, want := range []string{
		`fetch /tmp/cosign "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64"`,
		`checksum "$COSIGN_SHA256" /tmp/cosign`,
		`install -m 0755 /tmp/cosign /usr/local/bin/cosign`,
	} {
		if !strings.Contains(body[1], want) {
			t.Errorf("cosign_tool does not run %q", want)
		}
	}
	if fetch, check := strings.Index(body[1], "fetch /tmp/cosign"), strings.Index(body[1], `checksum "$COSIGN_SHA256"`); check < fetch {
		t.Error("cosign_tool checks the checksum before it fetches")
	}
	if check, inst := strings.Index(body[1], `checksum "$COSIGN_SHA256"`), strings.Index(body[1], "install -m 0755 /tmp/cosign"); inst < check {
		t.Error("cosign_tool installs cosign before it checks the checksum")
	}
	call := regexp.MustCompile(`\n\s*cosign_tool \|\| warn `).FindStringIndex(script)
	verify := strings.Index(script, "aerolvm k8s verify --namespace")
	if call == nil || verify < 0 || call[0] > verify {
		t.Error("the install path does not run cosign_tool before aerolvm k8s verify")
	}
}
