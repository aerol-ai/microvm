package safety

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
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

// The seed's CSR signer loop (Terraform/templates/bootstrap.sh.tftpl) takes
// the role from node-roles/<ident>, an object only Terraform writes, as it
// takes the node id from nodes/<ident>, and passes it as --role (#2017).
// Run here with a stand-in aws CLI over a folder and a stand-in
// cluster-sign-node.sh that records its arguments.
func TestCSRSignerPassesTheTerraformRole(t *testing.T) {
	signer := signerLoop(t)
	const ident = "AROAEXAMPLE:i-0abc"
	for _, tc := range []struct {
		name string
		// role is node-roles/<ident>'s content; "" writes no such object.
		role string
		// oldScript stands in for a cluster-sign-node.sh from before --role.
		oldScript bool
		wantArgs  string
		wantLog   string
	}{
		{name: "the role Terraform wrote", role: "worker\n", wantArgs: "--csr CSR --node-id c-w1 --role worker --out CRT", wantLog: "signed node:c-w1 --role worker for " + ident},
		{name: "a server", role: "server", wantArgs: "--csr CSR --node-id c-w1 --role server --out CRT", wantLog: "signed node:c-w1 --role server for " + ident},
		{name: "a module from before #2017 writes no role", wantArgs: "--csr CSR --node-id c-w1 --out CRT", wantLog: "no node-roles/" + ident + "; node:c-w1 gets a cert with no role"},
		{name: "a script from before --role", role: "worker", oldScript: true, wantArgs: "--csr CSR --node-id c-w1 --out CRT", wantLog: "cluster-sign-node.sh takes no --role"},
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
			body := strings.ReplaceAll(signer, "/usr/local/bin/cluster-sign-node.sh", script)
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
			if _, err := os.Stat(filepath.Join(bucket, "crt", ident+".crt")); err != nil {
				t.Fatalf("no crt/%s.crt uploaded: %v", ident, err)
			}
		})
	}
}

// Terraform writes each joiner's role in node-roles/<ident>, from the same
// join role its one-line join token carries, and writes it before
// nodes/<ident>: the seed signs as soon as nodes/<ident> is there.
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
		`for_each = local.joiner_nodes`,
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

// signerLoop is the seed's CSR signer script, as the template embeds it in
// a quoted heredoc. It has no template interpolation, so the template's
// text is what Terraform renders; the test checks that stays true.
func signerLoop(t *testing.T) string {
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
	if strings.Contains(body, "${") || strings.Contains(body, "%{") {
		t.Fatal("the signer has template interpolation now: render it with terraform instead of reading the template")
	}
	return body + "\n"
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
