package safety

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// Terraform clusters (one_line_join = false) get their node certificates
// from cluster-sign-node.sh on the seed. It stamped no role, so these
// clusters could not turn on SB_CLUSTER_RAFT_REQUIRE_ROLE (#2017). With
// --role the certificate names the node's join role as the cluster's own
// signing does, and the server's reader (cluster.ExtractPeerRole) finds it.
func TestClusterSignNodeStampsTheRole(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not on PATH")
	}
	caDir, csr := signingFixture(t)
	for _, tc := range []struct {
		name, role string
		// fails: the script refuses the role.
		fails bool
	}{
		{name: "server", role: "server"},
		{name: "worker", role: "worker"},
		{name: "ingress", role: "ingress"},
		{name: "no role: the old form, with a warning"},
		{name: "not a join role", role: "mixed", fails: true},
		{name: "not a role", role: "admin", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "node.crt")
			args := []string{clusterScript(t, "cluster-sign-node.sh"), "--csr", csr, "--node-id", "itest-worker-1", "--out", out, "--ca-dir", caDir}
			if tc.role != "" {
				args = append(args, "--role", tc.role)
			}
			var stderr bytes.Buffer
			cmd := exec.Command("bash", args...)
			cmd.Stderr = &stderr
			err := cmd.Run()
			if tc.fails {
				if err == nil || !strings.Contains(stderr.String(), "--role must be server, worker or ingress") {
					t.Fatalf("--role %s: err %v, stderr %q; want a refusal", tc.role, err, stderr.String())
				}
				if _, statErr := os.Stat(out); statErr == nil {
					t.Fatal("a refused role still wrote a certificate")
				}
				return
			}
			if err != nil {
				t.Fatalf("cluster-sign-node.sh: %v\n%s", err, stderr.String())
			}
			cert := readCert(t, out)
			if !slices.Contains(cert.DNSNames, "node:itest-worker-1") || !slices.Contains(cert.DNSNames, "aerolvm-cluster-node") {
				t.Fatalf("DNS names %v: the node and cluster names are missing", cert.DNSNames)
			}
			if got := cluster.ExtractPeerRole(cert); got != tc.role {
				t.Fatalf("the server reads role %q from DNS names %v, want %q", got, cert.DNSNames, tc.role)
			}
			warned := strings.Contains(stderr.String(), "no --role: the cert for node:itest-worker-1 names no role")
			if warned != (tc.role == "") {
				t.Fatalf("warning printed = %v, want %v: stderr %q", warned, tc.role == "", stderr.String())
			}
		})
	}
}

// With sign_node_role, the seed's CSR signer loop
// (Terraform/templates/bootstrap.sh.tftpl) takes the role from
// node-roles/<ident>, an object only Terraform writes, as it takes the node
// id from nodes/<ident>, and passes it as --role (#2017). Run here with a
// stand-in aws CLI over a folder and a stand-in cluster-sign-node.sh that
// records its arguments.
func TestCSRSignerPassesTheTerraformRole(t *testing.T) {
	const ident = "AROAEXAMPLE:i-0abc"
	for _, tc := range []struct {
		name string
		// off renders the signer with sign_node_role = false.
		off bool
		// role is node-roles/<ident>'s content; "" writes no such object.
		role string
		// oldScript stands in for a cluster-sign-node.sh from before --role.
		oldScript bool
		wantArgs  string
		wantLog   string
	}{
		{name: "the role Terraform wrote", role: "worker\n", wantArgs: "--csr CSR --node-id c-w1 --role worker --out CRT", wantLog: "signed node:c-w1 --role worker for " + ident},
		{name: "a server", role: "server", wantArgs: "--csr CSR --node-id c-w1 --role server --out CRT", wantLog: "signed node:c-w1 --role server for " + ident},
		{name: "no node-roles object", wantArgs: "--csr CSR --node-id c-w1 --out CRT", wantLog: "no node-roles/" + ident + "; node:c-w1 gets a cert with no role"},
		{name: "a script from before --role", role: "worker", oldScript: true, wantArgs: "--csr CSR --node-id c-w1 --out CRT", wantLog: "cluster-sign-node.sh takes no --role"},
		{name: "sign_node_role off: as before", off: true, role: "worker", wantArgs: "--csr CSR --node-id c-w1 --out CRT", wantLog: "signed node:c-w1 for " + ident},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bucket := filepath.Join(dir, "bucket")
			bin := filepath.Join(dir, "bin")
			for _, d := range []string{filepath.Join(bucket, "csr", ident), filepath.Join(bucket, "nodes"), filepath.Join(bucket, "node-roles"), filepath.Join(bucket, "crt"), bin} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			writeSignFile(t, filepath.Join(bucket, "csr", ident, "node.csr"), "CSR", 0o644)
			writeSignFile(t, filepath.Join(bucket, "nodes", ident), "c-w1\n", 0o644)
			if tc.role != "" {
				writeSignFile(t, filepath.Join(bucket, "node-roles", ident), tc.role, 0o644)
			}
			// aws: just the calls the loop makes, over the bucket folder.
			writeSignFile(t, filepath.Join(bin, "aws"), `#!/usr/bin/env bash
shift 2 # --region R
b="$FAKE_BUCKET"
case "$1 $2" in
"s3 ls") for d in "$b"/csr/*/; do d="${d%/}"; echo "                           PRE ${d##*/}/"; done ;;
"s3api head-object") [ -f "$b/$6" ] ;;
"s3 cp")
	case "$3" in
	s3://*) k="${3#s3://*/}"; [ -f "$b/$k" ] && cp "$b/$k" "$4" ;;
	*) k="${4#s3://*/}"; mkdir -p "$(dirname "$b/$k")"; cp "$3" "$b/$k" ;;
	esac ;;
*) exit 1 ;;
esac
`, 0o755)
			// The loop runs passes until `date +%s` reaches its deadline and
			// sleeps 5 s between them. These stand-ins give it exactly one
			// pass, however slow the machine: date says 0 the first time
			// and far past the deadline after that, and sleep returns at
			// once. No real clock, so no wait and no timing.
			writeSignFile(t, filepath.Join(bin, "date"), `#!/usr/bin/env bash
if [ -e "$FAKE_DATE_SEEN" ]; then echo 9999999999; else : > "$FAKE_DATE_SEEN"; echo 0; fi
`, 0o755)
			writeSignFile(t, filepath.Join(bin, "sleep"), "#!/usr/bin/env bash\nexit 0\n", 0o755)
			// No quote marks: the stand-in echoes this inside single quotes.
			help := "  --role <role>      The join role of the node"
			if tc.oldScript {
				help = "  --days <n>         Certificate lifetime"
			}
			script := filepath.Join(dir, "cluster-sign-node.sh")
			writeSignFile(t, script, `#!/usr/bin/env bash
if [ "$1" = --help ]; then echo '`+help+`'; exit 0; fi
args="$*"
args="${args//$2/CSR}"
out=""
while [ $# -gt 0 ]; do [ "$1" = --out ] && out="$2"; shift; done
args="${args//$out/CRT}"
echo "$args" >> "$FAKE_ARGS"
echo signed > "$out"
`, 0o755)
			body := strings.ReplaceAll(signerLoop(t, !tc.off), "/usr/local/bin/cluster-sign-node.sh", script)
			loop := filepath.Join(dir, "signer.sh")
			writeSignFile(t, loop, body, 0o755)

			argsFile := filepath.Join(dir, "args.txt")
			cmd := exec.Command("bash", loop, "test-bucket", "us-east-1", "1")
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "FAKE_BUCKET="+bucket, "FAKE_ARGS="+argsFile,
				"FAKE_DATE_SEEN="+filepath.Join(dir, "date-seen"))
			log, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("signer loop: %v\n%s", err, log)
			}
			got, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatalf("cluster-sign-node.sh never ran: %v\nlog:\n%s", err, log)
			}
			// Signed once, in the one pass.
			if strings.TrimSpace(string(got)) != tc.wantArgs {
				t.Fatalf("cluster-sign-node.sh got %q, want %q\nlog:\n%s", strings.TrimSpace(string(got)), tc.wantArgs, log)
			}
			if !strings.Contains(string(log), tc.wantLog) {
				t.Fatalf("log missing %q:\n%s", tc.wantLog, log)
			}
			if tc.off && strings.Contains(string(log), "role") {
				t.Fatalf("with sign_node_role off the signer still speaks of a role:\n%s", log)
			}
			if _, err := os.Stat(filepath.Join(bucket, "crt", ident+".crt")); err != nil {
				t.Fatalf("no crt/%s.crt uploaded: %v", ident, err)
			}
		})
	}
}

// With sign_node_role and the old join, Terraform writes each joiner's role
// in node-roles/<ident>, from the same join role its one-line join token
// carries, and writes it before nodes/<ident>: the seed signs as soon as
// nodes/<ident> is there. Off, it writes nothing, so an existing cluster
// plans no change.
func TestTerraformWritesTheJoinerRoleFirst(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "Terraform", "nodes.tf"))
	if err != nil {
		t.Fatal(err)
	}
	tf := string(raw)
	block := func(name string) string {
		t.Helper()
		_, rest, ok := strings.Cut(tf, `resource "aws_s3_object" "`+name+`" {`)
		if !ok {
			t.Fatalf("nodes.tf has no aws_s3_object.%s", name)
		}
		body, _, _ := strings.Cut(rest, "\n}\n")
		return body
	}
	role := block("joiner_role")
	for _, want := range []string{
		`for_each = var.sign_node_role && !var.one_line_join ? local.joiner_nodes : {}`,
		`"node-roles/${aws_iam_role.joiner.unique_id}:${aws_instance.joiner[each.key].id}"`,
		`content                = local.node_join_role[each.key]`,
	} {
		if !strings.Contains(role, want) {
			t.Errorf("aws_s3_object.joiner_role is missing %q", want)
		}
	}
	if id := block("joiner_identity"); !strings.Contains(id, "depends_on = [aws_s3_object.joiner_role]") {
		t.Error("aws_s3_object.joiner_identity does not wait for joiner_role: the seed could sign a cert with no role")
	}
}

// cluster-join.sh's hand-signing path prints the cluster-sign-node.sh line
// to run on the seed. It names the node's join role, mapped as Terraform's
// node_join_role and a join command map it, so a copied line does not sign
// a cert with no role.
func TestClusterJoinPrintsTheSignRole(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	raw, err := os.ReadFile(clusterScript(t, "cluster-join.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if !strings.Contains(script, `--node-id ${NODE_ID} --role $(sign_role_of "$NODE_ROLE") --out`) {
		t.Error("cluster-join.sh's sign line does not pass --role")
	}
	_, rest, ok := strings.Cut(script, "\nsign_role_of() {\n")
	if !ok {
		t.Fatal("cluster-join.sh has no sign_role_of")
	}
	body, _, _ := strings.Cut(rest, "\n}\n")
	fn := "sign_role_of() {\n" + body + "\n}\n"
	for in, want := range map[string]string{
		"":                      "server",
		"mixed":                 "server",
		"server":                "server",
		"Server, Worker":        "server",
		"server,worker,ingress": "server",
		"worker":                "worker",
		"worker,ingress":        "worker",
		" ingress , worker ":    "worker",
		"ingress":               "ingress",
	} {
		out, err := exec.Command("bash", "-c", fn+`sign_role_of "$1"`, "sh", in).CombinedOutput()
		if err != nil {
			t.Fatalf("sign_role_of %q: %v\n%s", in, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("sign_role_of %q = %q, want %q", in, got, want)
		}
	}
}

// signNodeRoleIf matches the template's only directive in the signer:
// %{ if sign_node_role }...%{ endif }, with no strip markers.
var signNodeRoleIf = regexp.MustCompile(`(?s)%\{ if sign_node_role \}(.*?)%\{ endif \}`)

// signerLoop is the seed's CSR signer script, as the template embeds it in
// a quoted heredoc, rendered for sign_node_role as Terraform would: its one
// directive is the only template syntax there, which the test checks, so no
// terraform is needed.
func signerLoop(t *testing.T, signNodeRole bool) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "Terraform", "templates", "bootstrap.sh.tftpl"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "<<'SIGNER'\n")
	if !ok {
		t.Fatal("the template has no SIGNER heredoc")
	}
	body, _, ok := strings.Cut(rest, "\nSIGNER\n")
	if !ok {
		t.Fatal("the SIGNER heredoc does not end")
	}
	keep := ""
	if signNodeRole {
		keep = "$1"
	}
	body = signNodeRoleIf.ReplaceAllString(body, keep)
	if strings.Contains(body, "${") || strings.Contains(body, "%{") {
		t.Fatal("the signer has other template syntax now: render it with terraform instead of reading the template")
	}
	return body + "\n"
}

// oldSigner is the SHA-256 of the seed's CSR signer before #2017, the same
// in every release from v0.6.13 to v0.7.14:
//
//	git show v0.7.14:Terraform/templates/bootstrap.sh.tftpl |
//	  awk "/<<'SIGNER'\$/{f=1;next} /^SIGNER\$/{f=0} f" | shasum -a 256
//
// Never recompute it from today's template. Off, sign_node_role must leave it byte for byte the
// same: the seed's whole rendered script is its user_data, and
// user_data_replace_on_change replaces the seed on any change, and every
// joiner with it (replace_triggered_by). TestBootstrapOldJoinPathRendersLikeV0613
// pins the whole render, but needs terraform; this needs nothing.
const oldSigner = "aee5f1406a3d7520d1f6866f3285424bdfdf654b7fed126c287dd6840f120948"

func TestCSRSignerRendersAsBeforeWithoutSignNodeRole(t *testing.T) {
	sum := sha256.Sum256([]byte(signerLoop(t, false)))
	if got := hex.EncodeToString(sum[:]); got != oldSigner {
		t.Fatalf("with sign_node_role = false the CSR signer renders differently (sha256 %s, want %s): "+
			"the next apply would replace the seed and every joiner of an old-join cluster. "+
			"Put the change behind %%{ if sign_node_role } at a line end, as the role lines are", got, oldSigner)
	}
}

// Terraform renders the seed's signer as signerLoop does, for both values of
// sign_node_role, so the tests above run what a seed would; on, the signer
// is still valid bash. The output is added here, not in the fixture: the
// fixture's renders are pinned to main's template
// (TestBootstrapSingleRendersArePinned).
func TestCSRSignerRendersTheRoleWithSignNodeRole(t *testing.T) {
	const extra = `
output "seed_sign_node_role" {
  value = templatefile("__TEMPLATE__", merge(local.base, { is_seed = true, sign_node_role = true }))
}
`
	rendered := renderBootstrapWith(t, bootstrapTemplatePath(t), extra, "seed", "seed_sign_node_role")
	for output, on := range map[string]bool{"seed": false, "seed_sign_node_role": true} {
		signer, ok := embeddedHeredocs(rendered[output])["SIGNER"]
		if !ok {
			t.Fatalf("%s: no SIGNER heredoc in the render", output)
		}
		if signer+"\n" != signerLoop(t, on) {
			t.Errorf("%s: terraform renders the signer differently from signerLoop(%v):\n%s", output, on, signer)
		}
		file := filepath.Join(t.TempDir(), "signer.sh")
		writeSignFile(t, file, signer+"\n", 0o644)
		if lint, err := exec.Command("bash", "-n", file).CombinedOutput(); err != nil {
			t.Errorf("%s: the signer is not valid bash: %v\n%s", output, err, lint)
		}
	}
	for _, want := range []string{"node-roles/$ident", `set -- --role "$role"`, `--node-id "$node_id" "$@" --out`} {
		if !strings.Contains(rendered["seed_sign_node_role"], want) {
			t.Errorf("with sign_node_role the seed's render is missing %q", want)
		}
	}
	if strings.Contains(rendered["seed"], "node-roles/") {
		t.Error("with sign_node_role off the seed's render reads node-roles/")
	}
}

// signingFixture writes a seed CA (ca.crt, ca.key) and a node CSR, as the
// seed and a joiner have them.
func signingFixture(t *testing.T) (caDir, csrPath string) {
	t.Helper()
	caDir = t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aerolvm test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	writeSignFile(t, filepath.Join(caDir, "ca.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), 0o644)
	writeSignFile(t, filepath.Join(caDir, "ca.key"), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})), 0o600)

	nodeKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "itest-worker-1"}}, nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPath = filepath.Join(t.TempDir(), "node.csr")
	writeSignFile(t, csrPath, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})), 0o644)
	return caDir, csrPath
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s holds no PEM", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func writeSignFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}
