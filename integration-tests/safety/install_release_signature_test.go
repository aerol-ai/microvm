package safety

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// install.sh checks the release key's signature over checksums.txt
// (checksums.txt.sig) before it trusts a hash in it, as every sandboxd does
// before an upgrade (internal/nodeupgrade signature.go). It needs OpenSSL 3
// for ed25519; without it, or for a release with no signature, it warns
// and installs as before. A signature no release key made stops the
// install. The signature is left beside checksums.txt, which is how the
// upgrader hand-off gets it (pkg/caddy TestInstallHandsBinariesToTheUpgrader).

// The keys install.sh checks with are the ones every sandboxd has built in:
// one release key, one list.
func TestInstallShReleaseKeysMatchTheNodes(t *testing.T) {
	m := regexp.MustCompile(`(?s)\nRELEASE_PUBLIC_KEYS='(.*?)'\n`).FindStringSubmatch(installShSource(t))
	if m == nil {
		t.Fatal("install.sh has no RELEASE_PUBLIC_KEYS")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "rootswap", "release-keys.pub"))
	if err != nil {
		t.Fatal(err)
	}
	got, want := publicKeyBlocks(t, []byte(m[1])), publicKeyBlocks(t, raw)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("install.sh's RELEASE_PUBLIC_KEYS = %q, internal/rootswap/release-keys.pub = %q", got, want)
	}
}

func publicKeyBlocks(t *testing.T, raw []byte) []string {
	t.Helper()
	var out []string
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return out
		}
		if b.Type != "PUBLIC KEY" {
			t.Fatalf("a %s block among the public keys", b.Type)
		}
		out = append(out, base64.StdEncoding.EncodeToString(b.Bytes))
	}
}

// openssl3 says the test machine's openssl can check ed25519, as the CI
// runner's (Ubuntu's OpenSSL 3) can.
func openssl3(t *testing.T) bool {
	t.Helper()
	out, err := exec.Command("openssl", "version").Output()
	return err == nil && regexp.MustCompile(`^OpenSSL ([3-9]|[1-9][0-9]+)\.`).Match(out)
}

func pemPublicKey(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
}

func TestInstallChecksTheChecksumsSignature(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available")
	}
	funcs := installShFunction(t, installShSource(t), "download_mirror_on", "mirror_url_for", "release_mirror_path",
		"fetch_checksums_signature", "openssl_checks_ed25519", "checksums_signature_note", "check_checksums_signature")
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	checksums := []byte(strings.Repeat("a", 64) + "  sandboxd_linux_amd64\n" + strings.Repeat("a", 64) + "  v0.7.14_sandboxd_linux_amd64\n")
	sig := func(priv ed25519.PrivateKey, data []byte) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n"
	}
	const oldOpenSSL = `openssl() { [[ "${1:-}" == version ]] && echo "LibreSSL 3.3.6"; }` + "\n"
	cases := []struct {
		name     string
		keys     string // RELEASE_PUBLIC_KEYS
		sig      string // checksums.txt.sig the release serves; "" none
		edited   bool   // checksums.txt changed after it was signed
		query    bool   // a presigned checksums URL
		stubs    string
		needs3   bool
		wantPass bool
		wantErr  string
		wantWarn string
		wantSig  bool // left beside checksums.txt
		curls    int  // fetches over the two checks
	}{
		{name: "signed by the release key", keys: pemPublicKey(t, pubA), sig: sig(privA, checksums), needs3: true,
			wantPass: true, wantSig: true, curls: 2},
		{name: "signed by the second of two keys", keys: pemPublicKey(t, pubB) + "\n" + pemPublicKey(t, pubA), sig: sig(privA, checksums), needs3: true,
			wantPass: true, wantSig: true, curls: 2},
		{name: "signed by another key", keys: pemPublicKey(t, pubA), sig: sig(privB, checksums), needs3: true,
			wantErr: "checksums.txt is not signed by an AerolVM release key", curls: 2},
		{name: "checksums.txt changed after signing", keys: pemPublicKey(t, pubA), sig: sig(privA, checksums), edited: true, needs3: true,
			wantErr: "checksums.txt is not signed by an AerolVM release key", curls: 2},
		{name: "not base64", keys: pemPublicKey(t, pubA), sig: "not a signature\n", needs3: true,
			wantErr: "checksums.txt is not signed by an AerolVM release key", curls: 2},
		// A release from before signed checksums: one fetch for the whole
		// run, one warning, and the install goes on as before.
		{name: "no signature", keys: pemPublicKey(t, pubA), wantPass: true,
			wantWarn: "the release publishes no checksums.txt.sig", curls: 1},
		{name: "a presigned checksums URL", keys: pemPublicKey(t, pubA), sig: sig(privA, checksums), query: true, wantPass: true,
			wantWarn: "the release publishes no checksums.txt.sig", curls: 0},
		{name: "no OpenSSL 3", keys: pemPublicKey(t, pubA), sig: sig(privB, checksums), stubs: oldOpenSSL, wantPass: true,
			wantWarn: "OpenSSL 3 or newer is not installed", wantSig: true, curls: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needs3 && !openssl3(t) {
				t.Skip("this machine's openssl cannot check ed25519 (OpenSSL 3 or newer)")
			}
			dir := t.TempDir()
			rel, work := filepath.Join(dir, "rel"), filepath.Join(dir, "work")
			for _, d := range []string{rel, work} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			mustWrite(t, filepath.Join(rel, "checksums.txt"), string(checksums))
			if tc.sig != "" {
				mustWrite(t, filepath.Join(rel, "checksums.txt.sig"), tc.sig)
			}
			got := string(checksums)
			if tc.edited {
				got += strings.Repeat("b", 64) + "  extra\n"
			}
			mustWrite(t, filepath.Join(work, "checksums.txt"), got)
			url := "file://" + filepath.Join(rel, "checksums.txt")
			if tc.query {
				url += "?X-Amz-Signature=abc"
			}
			log := filepath.Join(dir, "calls.log")
			script := "set -euo pipefail\n" +
				"LOG='" + log + "'\nDOWNLOAD_CONNECT_TIMEOUT=5\nDOWNLOAD_MIRROR=off\nMIRROR_LATEST_TAG=\n" +
				"CHECKSUMS_SIG_STATE=\nCHECKSUMS_SIG_NOTED=false\n" +
				"CHECKSUMS_URL='" + url + "'\nRELEASE_PUBLIC_KEYS='" + tc.keys + "'\n" +
				`curl() { echo curl >>"$LOG"; command curl "$@"; }` + "\n" + tc.stubs + funcs +
				"for i in 1 2; do\n\tif check_checksums_signature '" + work + "'; then echo \"pass $i\"; else echo \"refused $i\"; fi\ndone\n"
			cmd := exec.Command(bash, "-c", script)
			var out, errOut strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errOut
			if err := cmd.Run(); err != nil {
				t.Fatalf("exited %v\nstdout: %s\nstderr: %s", err, out.String(), errOut.String())
			}
			want := "refused 1\nrefused 2\n"
			if tc.wantPass {
				want = "pass 1\npass 2\n"
			}
			if out.String() != want {
				t.Fatalf("stdout = %q, want %q\nstderr: %s", out.String(), want, errOut.String())
			}
			if tc.wantErr != "" && !strings.Contains(errOut.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want %q", errOut.String(), tc.wantErr)
			}
			if tc.wantWarn != "" && strings.Count(errOut.String(), tc.wantWarn) != 1 {
				t.Fatalf("stderr = %q, want %q once", errOut.String(), tc.wantWarn)
			}
			if tc.wantErr == "" && tc.wantWarn == "" && errOut.String() != "" {
				t.Fatalf("stderr = %q, want nothing", errOut.String())
			}
			_, statErr := os.Stat(filepath.Join(work, "checksums.txt.sig"))
			if left := statErr == nil; left != tc.wantSig && tc.wantErr == "" {
				t.Fatalf("checksums.txt.sig left beside checksums.txt = %v, want %v", left, tc.wantSig)
			}
			raw, _ := os.ReadFile(log)
			if n := strings.Count(string(raw), "curl"); n != tc.curls {
				t.Fatalf("%d fetches, want %d", n, tc.curls)
			}
		})
	}
}
