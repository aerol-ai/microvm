package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// The managed install's root: a self-signed CA with path length 1, ten
// years, named for the cell; a renewal keeps the old name byte for byte.
func TestK8sRootCert(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	der, err := k8sRootCert(key, nil, "k3s-lab", now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 1 || c.MaxPathLenZero || c.Subject.CommonName != "AerolVM k3s-lab root" ||
		c.KeyUsage&x509.KeyUsageCertSign == 0 || !c.NotAfter.Equal(now.Add(k8sRootLife)) || c.CheckSignatureFrom(c) != nil || !key.PublicKey.Equal(c.PublicKey) {
		t.Fatalf("root %+v", c)
	}
	again, err := k8sRootCert(key, c.RawSubject, "", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := x509.ParseCertificate(again)
	if !bytes.Equal(c2.RawSubject, c.RawSubject) || !bytes.Equal(c2.RawIssuer, c.RawSubject) || c2.SerialNumber.Cmp(c.SerialNumber) == 0 {
		t.Fatalf("renewal: subject %q issuer %q serial %v", c2.Subject, c2.Issuer, c2.SerialNumber)
	}
}

// What path length 1 on the root proves, as Go's verifier (and every
// other) checks it: the sub-CA cert-manager signs (no path length of its
// own) still verifies a leaf, but a CA under the sub-CA verifies nowhere.
// Under a root with no limit, as cert-manager's SelfSigned issuer made
// them before #2783, that CA verifies.
func TestK8sRootLimitsTheSubCA(t *testing.T) {
	now := time.Now()
	mk := func(tmpl *x509.Certificate, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		tmpl.SerialNumber = big.NewInt(now.UnixNano())
		tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, key
	}
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	leafT := func() *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: "node"}, DNSNames: []string{"node"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	}
	verify := func(root, leaf *x509.Certificate, inter ...*x509.Certificate) error {
		roots, ims := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		for _, c := range inter {
			ims.AddCert(c)
		}
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: ims, CurrentTime: now})
		return err
	}
	for _, tc := range []struct {
		name         string
		rootPathLen  int
		underSubCAOK bool
	}{
		{"the install's root (path length 1)", 1, false},
		{"a root with no limit (before #2783)", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootT := ca("root")
			rootT.MaxPathLen = tc.rootPathLen
			root, rootKey := mk(rootT, nil, nil)
			sub, subKey := mk(ca("sub-CA"), root, rootKey)
			leaf, _ := mk(leafT(), sub, subKey)
			if err := verify(root, leaf, sub); err != nil {
				t.Fatalf("a leaf under the sub-CA: %v", err)
			}
			under, underKey := mk(ca("a CA the sub-CA signed"), sub, subKey)
			leaf2, _ := mk(leafT(), under, underKey)
			err := verify(root, leaf2, sub, under)
			if (err == nil) != tc.underSubCAOK {
				t.Fatalf("a leaf under a CA the sub-CA signed: err %v, want ok %v", err, tc.underSubCAOK)
			}
		})
	}
}

// k3sRootDoc is the one root Secret document a run sent, parsed.
type k3sRootDoc struct {
	Metadata struct {
		Name, Namespace, ResourceVersion string
		Labels                           map[string]string
	}
	Type string
	Data map[string][]byte
}

func parseRootDoc(t *testing.T, f *instFake) k3sRootDoc {
	t.Helper()
	if len(f.rootDocs) != 1 {
		t.Fatalf("%d root Secret documents sent, want 1", len(f.rootDocs))
	}
	var d k3sRootDoc
	if err := json.Unmarshal(f.rootDocs[0], &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// A new cell's root is made here with path length 1 and sent once, create
// only, on kubectl's stdin: no root Certificate or SelfSigned issuer for
// cert-manager, the data-plane CA alone approved, the record saying the
// install made the root, and the key in no call, note or plan (#2783).
func TestK8sInstallMakesTheRoot(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	plan, notes, err := instRun(t, f, instOptions(f))
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	d := parseRootDoc(t, f)
	if d.Metadata.Name != k8sRootSecret || d.Metadata.Namespace != "cert-manager" || d.Type != "kubernetes.io/tls" ||
		d.Metadata.Labels["app.kubernetes.io/managed-by"] != "aerolvm-install" || d.Metadata.ResourceVersion != "" {
		t.Fatalf("document %+v", d.Metadata)
	}
	certs, err := k8sPEMCerts(d.Data["tls.crt"])
	if err != nil || len(certs) != 1 || !bytes.Equal(d.Data["ca.crt"], d.Data["tls.crt"]) {
		t.Fatalf("tls.crt %v %d, ca.crt the same %v", err, len(certs), bytes.Equal(d.Data["ca.crt"], d.Data["tls.crt"]))
	}
	root := certs[0]
	block, _ := pem.Decode(d.Data["tls.key"])
	key, err := k8sParseECKey(block.Bytes)
	if err != nil || !key.PublicKey.Equal(root.PublicKey) || root.MaxPathLen != 1 || root.Subject.CommonName != "AerolVM k3s-lab root" {
		t.Fatalf("key %v, root %+v", err, root.Subject)
	}
	rec := f.record()
	for _, w := range []string{
		"kubectl -n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name",
		"kubectl create -f - <<< (a Secret with a private key, not shown)",
		`root: "aerolvm-install"`,
		"kubectl -n cert-manager wait certificate/aerolvm-data-plane-ca --for=condition=Ready",
	} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	for _, no := range []string{"aerolvm-selfsigned", "name: aerolvm-root, namespace", "certificaterequest aerolvm-root-1", "certificate/aerolvm-root "} {
		if strings.Contains(rec, no) {
			t.Errorf("the calls hold %q: cert-manager made a root too", no)
		}
	}
	noKey(t, d.Data["tls.key"], rec, plan, notes)
}

// noKey fails when any of outs holds the key's PEM, a line of it, or its
// base64.
func noKey(t *testing.T, keyPEM []byte, outs ...string) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString(keyPEM)
	for _, out := range outs {
		if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, b64) {
			t.Errorf("the key is in an output: %.200q", out)
		}
		for _, line := range strings.Split(string(keyPEM), "\n") {
			if len(line) >= 16 && strings.Contains(out, line) {
				t.Errorf("a line of the key is in an output: %q", line)
			}
		}
	}
}

// A cell that has a root keeps it: one cert-manager made (an install
// before #2783) stays cert-manager's, with today's manifest and both CAs
// approved, so cert-manager keeps renewing it; a root Secret that is
// there, whoever made it, is used as it is. Neither gets a new root, nor
// the record's root key.
func TestK8sInstallKeepsAnExistingRoot(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "certificate.cert-manager.io/aerolvm-root")
	f.set("-n cert-manager get secret aerolvm-root-ca --ignore-not-found -o name", "secret/aerolvm-root-ca")
	if _, notes, err := instRun(t, f, instOptions(f)); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	if len(f.rootDocs) != 0 || strings.Contains(rec, `root: "aerolvm-install"`) {
		t.Fatalf("a cert-manager root was replaced: %d documents", len(f.rootDocs))
	}
	for _, w := range []string{"metadata: { name: aerolvm-selfsigned }", "metadata: { name: aerolvm-root, namespace: cert-manager }",
		"patch certificaterequest aerolvm-root-1 ", "wait certificate/aerolvm-root certificate/aerolvm-data-plane-ca"} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}

	f = instK3s(t)
	f.set("-n cert-manager get secret aerolvm-root-ca --ignore-not-found -o name", "secret/aerolvm-root-ca")
	if _, notes, err := instRun(t, f, instOptions(f)); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec = f.record()
	if len(f.rootDocs) != 0 || strings.Contains(rec, `root: "aerolvm-install"`) || strings.Contains(rec, "aerolvm-selfsigned") ||
		!strings.Contains(rec, "spec: { ca: { secretName: aerolvm-root-ca } }") {
		t.Fatalf("a root Secret that was there: documents %d\n%s", len(f.rootDocs), rec)
	}
}

// Create only: a root Secret made between the look and the create (a
// race, or another run) stays, and this run's root goes nowhere: nothing
// replaces or applies over it.
func TestK8sInstallRootRace(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.set("create -f -", `!Error from server (AlreadyExists): error when creating "STDIN": secrets "aerolvm-root-ca" already exists`, "")
	f.set(rootSecretLook, "", "secret/aerolvm-root-ca")
	_, notes, err := instRun(t, f, instOptions(f))
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if !strings.Contains(notes, "Secret cert-manager/aerolvm-root-ca was made meanwhile: the cell keeps that root") {
		t.Errorf("notes %s", notes)
	}
	rec := f.record()
	if strings.Count(rec, "<<< (a Secret with a private key, not shown)") != 1 || strings.Contains(rec, "replace -f -") {
		t.Fatalf("the root was written again:\n%s", rec)
	}
	if strings.Count(rec, "get secret aerolvm-root-ca --ignore-not-found -o name") != 2 {
		t.Fatalf("the Secret was not looked at again after AlreadyExists:\n%s", rec)
	}
}

// rootSecretLook is the install's look for the root's Secret.
const rootSecretLook = "-n cert-manager get secret aerolvm-root-ca --ignore-not-found -o name"

// The class comes from kubectl's own prefix alone, never from the
// server's message after it, which a webhook writes (#2799 review):
//   - a denial whose text says "(AlreadyExists)" is Forbidden, and the
//     install stops: it must not keep a root that is not there;
//   - an AlreadyExists with no Secret there when looked at again stops
//     the install too, with the reason, not a wait on a Certificate
//     nothing can sign;
//   - on renew, a denial whose text says "(Conflict)" is Forbidden, not
//     "changed since it was read".
func TestK8sRootClassFromKubectlsPrefixOnly(t *testing.T) {
	webhook := func(inner string) string {
		return `!Error from server (Forbidden): error when creating "STDIN": admission webhook "policy.example" denied the request: ` + inner
	}
	for _, tc := range []struct {
		name, answer, look, want string
	}{
		{"a webhook's text says AlreadyExists", webhook(`Error from server (AlreadyExists): secrets "aerolvm-root-ca" already exists`), "",
			"creating Secret cert-manager/aerolvm-root-ca, the cell's root CA: Forbidden"},
		{"AlreadyExists, but no Secret", `!Error from server (AlreadyExists): error when creating "STDIN": secrets "aerolvm-root-ca" already exists`, "",
			"the API server said AlreadyExists, but the Secret is not there: run the install again"},
		{"AlreadyExists, and the second look fails", `!Error from server (AlreadyExists): error when creating "STDIN": secrets "aerolvm-root-ca" already exists`, "!forbidden",
			"the API server said AlreadyExists, and looking again failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			instPinStubs(t)
			f := instK3s(t)
			f.set("create -f -", tc.answer)
			f.set(rootSecretLook, "", tc.look)
			_, notes, err := instRun(t, f, instOptions(f))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q\n%s", err, tc.want, notes)
			}
			if strings.Contains(notes, "made meanwhile") {
				t.Errorf("kept a root: %s", notes)
			}
		})
	}

	f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
	f.set("replace -f -", `!Error from server (Forbidden): error when replacing "STDIN": admission webhook "policy.example" denied the request: Error from server (Conflict): the object has been modified`)
	out, notes, err := rootRenew(t, f, false)
	if err == nil || err.Error() != "writing Secret cert-manager/aerolvm-root-ca: Forbidden" {
		t.Fatalf("renew: err %v", err)
	}
	noKey(t, keyPEM, err.Error(), out, notes, f.record())

	// Warnings before the error line are passed over; a line that is not
	// kubectl's prefix ends the search.
	for _, tc := range []struct {
		stderr, want string
	}{
		{"Warning: policy says (AlreadyExists)\nError from server (Conflict): error when replacing \"STDIN\": x", k8sFailConflict},
		{"error: something else\nError from server (AlreadyExists): y", "kubectl failed (exit 1; its message is not shown, as the call carried the root's key)"},
		{"Error from server: admission webhook denied: (NotFound)\nError from server (AlreadyExists): z", "kubectl failed (exit 1; its message is not shown, as the call carried the root's key)"},
	} {
		if got := k8sKubectlReason(&kubectlError{code: 1, stderr: tc.stderr, msg: "kubectl create -f -: " + tc.stderr}); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.stderr, got, tc.want)
		}
	}
}

// A create that fails, even through a kubectl that quotes what it was
// sent, whole or a cut piece of it, shows no trace of the key: not in the
// error, the notes or the plan. The error names the failure's class, and
// none of kubectl's words.
func TestK8sInstallRootKeyNeverShown(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{
		{"!ECHO-STDIN", "kubectl failed (exit 0; its message is not shown, as the call carried the root's key)"},
		{"!ECHO-KEY-PREFIX", "kubectl failed (exit 1; its message is not shown, as the call carried the root's key)"},
		{"!Error from server (Forbidden): secrets is forbidden: User \"ci\" cannot create resource", "the cell's root CA: Forbidden"},
	} {
		t.Run(tc.answer[:min(20, len(tc.answer))], func(t *testing.T) {
			instPinStubs(t)
			f := instK3s(t)
			f.set("create -f -", tc.answer)
			plan, notes, err := instRun(t, f, instOptions(f))
			if err == nil || !strings.Contains(err.Error(), "creating Secret cert-manager/aerolvm-root-ca, the cell's root CA: ") || !strings.HasSuffix(err.Error(), tc.want) {
				t.Fatalf("err %v, want it to end %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "webhook") || strings.Contains(err.Error(), "parsing STDIN") || strings.Contains(err.Error(), `User "ci"`) {
				t.Errorf("kubectl's words are in the error: %v", err)
			}
			d := parseRootDoc(t, f)
			noKey(t, d.Data["tls.key"], err.Error(), plan, notes, f.record())
			noKeyPiece(t, d.Data["tls.key"], err.Error(), plan, notes, f.record())
		})
	}
}

// noKeyPiece fails if any output holds the first 40 characters of the
// key's base64: the piece a webhook may quote.
func noKeyPiece(t *testing.T, keyPEM []byte, outs ...string) {
	t.Helper()
	piece := base64.StdEncoding.EncodeToString(keyPEM)[:40]
	for _, out := range outs {
		if strings.Contains(out, piece) {
			t.Errorf("a piece of the key's base64 is in an output: %.200q", out)
		}
	}
}

// k8sKubectlReason names each class, and the exit code of any other
// failure, and never kubectl's words.
func TestK8sKubectlReason(t *testing.T) {
	kerr := func(code int, verb, stderr string) error {
		return &kubectlError{code: code, stderr: stderr, msg: "kubectl " + verb + " -f -: " + stderr}
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{kerr(1, "create", `Error from server (AlreadyExists): error when creating "STDIN": secrets "aerolvm-root-ca" already exists`), k8sFailAlreadyExists},
		{kerr(1, "replace", `Error from server (Conflict): error when replacing "STDIN": Operation cannot be fulfilled on secrets "aerolvm-root-ca": the object has been modified`), k8sFailConflict},
		{kerr(1, "create", `Error from server (Forbidden): error when creating "STDIN": secrets is forbidden: User "x" cannot create resource "secrets"`), k8sFailForbidden},
		{kerr(1, "replace", `Error from server (NotFound): error when replacing "STDIN": secrets "aerolvm-root-ca" not found`), k8sFailNotFound},
		{kerr(1, "create", `Error from server (NotFound): error when creating "STDIN": namespaces "cert-manager" not found`), k8sFailNotFound},
		{kerr(7, "create", `Error from server: admission webhook "w" denied the request: LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t`), "kubectl failed (exit 7; its message is not shown, as the call carried the root's key)"},
		// The class is in the message, not in kubectl's prefix: none.
		{kerr(1, "create", `Error from server: x (AlreadyExists): y`), "kubectl failed (exit 1; its message is not shown, as the call carried the root's key)"},
		{errors.New("exec: kubectl: not found in PATH LS0tLS1CRUdJTiBF"), "kubectl did not run (its message is not shown, as the call carried the root's key)"},
	} {
		if got := k8sKubectlReason(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}

// kubectlRun puts kubectl's stderr in its error, never what it sent on
// stdin: a failed create of the root's Secret names the failure only.
func TestKubectlRunKeepsStdinOut(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\ncat >/dev/null\necho 'Error from server (Forbidden): secrets is forbidden' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	doc := []byte(`{"kind":"Secret","data":{"tls.key":"LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tU0VDUkVU"}}`)
	_, err := kubectlRun(context.Background(), "k3s", doc, []string{"create", "-f", "-"})
	if err == nil || !strings.Contains(err.Error(), "secrets is forbidden") || strings.Contains(err.Error(), "LS0tLS1") || strings.Contains(err.Error(), "tls.key") {
		t.Fatalf("err %v", err)
	}
}

// k8sScrub takes a secret out of a text in each form it may take there.
func TestK8sScrub(t *testing.T) {
	key := []byte("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBexample0123456789abcdefghijklmnop\n-----END EC PRIVATE KEY-----\n")
	for _, msg := range []string{string(key), base64.StdEncoding.EncodeToString(key), "line 3: MHcCAQEEIBexample0123456789abcdefghijklmnop: bad"} {
		if got := k8sScrub(msg, key); strings.Contains(got, "MHcCAQEEIB") || strings.Contains(got, "LS0tLS1CRUdJTiBFQyBQUklWQVRF") || !strings.Contains(got, "[not shown]") {
			t.Errorf("%q -> %q", msg, got)
		}
	}
	if got := k8sScrub("nothing here", nil, key); got != "nothing here" {
		t.Errorf("%q", got)
	}
}

// rootRenewFake is a cell whose root this install made: the record, the
// root's Secret (tls.crt alone, and whole as JSON), and the data-plane CA.
func rootRenewFake(t *testing.T, notAfterIn time.Duration) (*instFake, *ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	f := newInstFake(t)
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, err := k8sRootCert(key, nil, "k3s-lab", time.Now().Add(notAfterIn-k8sRootLife))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := x509.ParseCertificate(der)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager","root":"aerolvm-install","cell-name":"k3s-lab"}}`)
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "")
	f.set(rootLabelGet, "aerolvm-install")
	f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, base64.StdEncoding.EncodeToString(certPEM))
	doc := k8sRootSecretDoc("cert-manager", "", certPEM, keyPEM)
	var m map[string]any
	_ = json.Unmarshal(doc, &m)
	m["metadata"].(map[string]any)["resourceVersion"] = "4711"
	whole, _ := json.Marshal(m)
	f.set("-n cert-manager get secret aerolvm-root-ca -o json", string(whole))
	dp := pfCA("AerolVM test data plane", nil, false)
	f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, pfB64(dp))
	// The data-plane CA carries the old root until cert-manager issues it
	// again; then the root renew just wrote (#2797).
	f.set(dpCAGet, base64.StdEncoding.EncodeToString(certPEM), "!ROOT-CA-B64")
	f.set(dpIssuingGet, "False")
	f.set("replace -f -", "")
	return f, key, old, keyPEM
}

// dpCAGet and dpIssuingGet are renew's reads of the data-plane CA's
// Secret (ca.crt) and of its Certificate's Issuing condition.
const (
	dpCAGet      = `-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.ca\.crt}`
	dpIssuingGet = `-n cert-manager get certificates.cert-manager.io aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type=="Issuing")].status}`
)

// rootLabelGet is renew's read of the root Secret's managed-by label.
const rootLabelGet = `-n cert-manager get secret aerolvm-root-ca -o jsonpath={.metadata.labels.app\.kubernetes\.io/managed-by}`

// A root Secret without the install's label is not renewed, by a dry run
// or a real one, though the record says the install made it: a create
// that failed leaves that record, and a Secret of the name made by hand
// then would be re-signed (#2799 review). Neither run reads the key. A
// label gone between the two reads stops the real run before the write.
func TestK8sRootRenewWantsTheLabel(t *testing.T) {
	const want = "has no label app.kubernetes.io/managed-by=aerolvm-install, which the install writes on the root it makes"
	for _, label := range []string{"", "someone-else"} {
		for _, dry := range []bool{true, false} {
			f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
			f.set(rootLabelGet, label)
			out, notes, err := rootRenew(t, f, dry)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("label %q, dry run %v: err %v", label, dry, err)
			}
			rec := f.record()
			if strings.Contains(rec, "get secret aerolvm-root-ca -o json\n") || strings.Contains(rec, "jsonpath={.data.tls") || strings.Contains(rec, "replace -f -") {
				t.Errorf("label %q, dry run %v: read or wrote on:\n%s", label, dry, rec)
			}
			noKey(t, keyPEM, err.Error(), out, notes, rec)
		}
	}

	f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
	whole := f.answers["-n cert-manager get secret aerolvm-root-ca -o json"][0]
	f.set("-n cert-manager get secret aerolvm-root-ca -o json", strings.Replace(whole, `"labels":{"app.kubernetes.io/managed-by":"aerolvm-install"}`, `"labels":{}`, 1))
	out, notes, err := rootRenew(t, f, false)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("the label gone between the reads: err %v", err)
	}
	if rec := f.record(); strings.Contains(rec, "replace -f -") {
		t.Errorf("written:\n%s", rec)
	}
	if _, wrote := f.secrets[k8sChainSecret]; wrote {
		t.Error("the chain Secret was written")
	}
	noKey(t, keyPEM, err.Error(), out, notes, f.record())
}

func rootRenew(t *testing.T, f *instFake, dryRun bool) (string, string, error) {
	t.Helper()
	var out, notes strings.Builder
	err := k8sRootRenew(context.Background(), f.env(), k8sRootOptions{kubeContext: "k3s", namespace: "aerolvm-system", release: "aerolvm", dryRun: dryRun},
		func(format string, args ...any) {
			notes.WriteString(strings.TrimSpace(fmt.Sprintf(format, args...)) + "\n")
		}, &out)
	return out.String(), notes.String(), err
}

// root renew re-signs the same key for ten more years, writes it with the
// resourceVersion it read, and puts the new root in the chain Secret after
// the data-plane CA. The key is in no output.
func TestK8sRootRenew(t *testing.T) {
	f, key, old, keyPEM := rootRenewFake(t, 200*24*time.Hour)
	out, notes, err := rootRenew(t, f, false)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	d := parseRootDoc(t, f)
	if d.Metadata.ResourceVersion != "4711" || !bytes.Equal(d.Data["tls.key"], keyPEM) || !bytes.Equal(d.Data["ca.crt"], d.Data["tls.crt"]) {
		t.Fatalf("document rv %q, the key kept %v", d.Metadata.ResourceVersion, bytes.Equal(d.Data["tls.key"], keyPEM))
	}
	certs, _ := k8sPEMCerts(d.Data["tls.crt"])
	fresh := certs[0]
	if !key.PublicKey.Equal(fresh.PublicKey) || !bytes.Equal(fresh.RawSubject, old.RawSubject) || fresh.MaxPathLen != 1 ||
		!fresh.NotAfter.After(old.NotAfter.Add(9*365*24*time.Hour)) {
		t.Fatalf("renewed root %v, not after %v (old %v)", fresh.Subject, fresh.NotAfter, old.NotAfter)
	}
	chain, err := k8sPEMCerts(f.secrets[k8sChainSecret])
	if err != nil || len(chain) != 2 || chain[0].Subject.CommonName != "AerolVM test data plane" || !chain[1].Equal(fresh) {
		t.Fatalf("chain %v %d", err, len(chain))
	}
	rec := f.record()
	if !strings.Contains(rec, "kubectl replace -f - <<< (a Secret with a private key, not shown)") || !strings.Contains(notes, "re-signed the root") {
		t.Fatalf("calls:\n%s\nnotes %s", rec, notes)
	}
	noKey(t, keyPEM, rec, out, notes)
}

// A dry run reads the certificate only, never the key (no -o json of the
// Secret), says when it expires, and to renew with less than a year left.
func TestK8sRootRenewDryRun(t *testing.T) {
	f, _, old, _ := rootRenewFake(t, 200*24*time.Hour)
	out, _, err := rootRenew(t, f, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := f.record()
	if strings.Contains(rec, "get secret aerolvm-root-ca -o json\n") || strings.Contains(rec, "replace") || len(f.rootDocs) != 0 {
		t.Fatalf("a dry run read the key or wrote:\n%s", rec)
	}
	for _, w := range []string{"root \"AerolVM k3s-lab root\" in Secret cert-manager/aerolvm-root-ca expires " + old.NotAfter.UTC().Format(time.RFC3339),
		"less than 2 years left: renew it now", "would re-sign it with its own key",
		"would then ask cert-manager to issue Certificate cert-manager/aerolvm-data-plane-ca again under it"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	f, _, _, _ = rootRenewFake(t, 3000*24*time.Hour)
	if out, _, _ := rootRenew(t, f, true); strings.Contains(out, "renew it now") {
		t.Errorf("eight years left, and it says to renew: %s", out)
	}
}

// What root renew refuses, before it reads the key: a root cert-manager
// owns, one the record does not say the install made, CAs you brought; and
// while it writes: a Secret changed since it was read (a conflict), or one
// whose certificate moved between the two reads. A failed write shows no
// key, even through a kubectl that quotes its stdin.
func TestK8sRootRenewRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *instFake)
		want string
		read bool // the key was read
	}{
		{"no record of the root", func(f *instFake) {
			f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager"}}`)
		}, "does not say this install made Secret cert-manager/aerolvm-root-ca", false},
		{"your own CAs", func(f *instFake) { f.set(unMarkerGet, `{"data":{"cas":"existing"}}`) }, "a root you brought (--ca existing) is yours to renew", false},
		{"no record at all", func(f *instFake) { f.set(unMarkerGet, "") }, "does not say this install made the cell's CAs", false},
		{"a conflict", func(f *instFake) {
			f.set("replace -f -", `!Error from server (Conflict): Operation cannot be fulfilled on secrets "aerolvm-root-ca": the object has been modified; please apply your changes to the latest version and try again`)
		}, "changed since it was read: nothing was written", true},
		{"a kubectl that quotes its stdin", func(f *instFake) { f.set("replace -f -", "!ECHO-STDIN") }, "writing Secret cert-manager/aerolvm-root-ca: kubectl failed (exit 0; its message is not shown", true},
		{"a webhook that quotes a piece of the key", func(f *instFake) { f.set("replace -f -", "!ECHO-KEY-PREFIX") }, "writing Secret cert-manager/aerolvm-root-ca: kubectl failed (exit 1; its message is not shown", true},
		{"a forbidden write", func(f *instFake) {
			f.set("replace -f -", `!Error from server (Forbidden): secrets "aerolvm-root-ca" is forbidden: User "ci" cannot update resource`)
		}, "writing Secret cert-manager/aerolvm-root-ca: Forbidden", true},
		{"a certificate that moved", func(f *instFake) {
			other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			// Older than a day: a root signed that recently is not signed
			// again (k8sRootFresh).
			der, _ := k8sRootCert(other, nil, "other", instNow.Add(-48*time.Hour))
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
		}, "changed while it was read: nothing was written", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
			tc.edit(f)
			out, notes, err := rootRenew(t, f, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			rec := f.record()
			if read := strings.Contains(rec, "get secret aerolvm-root-ca -o json\n"); read != tc.read {
				t.Errorf("the key read: %v, want %v", read, tc.read)
			}
			if _, wrote := f.secrets[k8sChainSecret]; wrote {
				t.Error("the chain Secret was written after a failure")
			}
			noKey(t, keyPEM, err.Error(), out, notes, rec)
			noKeyPiece(t, keyPEM, err.Error(), out, notes, rec)
			if strings.Contains(err.Error(), "webhook") || strings.Contains(err.Error(), "parsing STDIN") || strings.Contains(err.Error(), `User "ci"`) {
				t.Errorf("kubectl's words are in the error: %v", err)
			}
		})
	}
}

// The command's own refusals.
func TestK8sRootCommand(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"k8s", "root"}, "expected: aerolvm k8s root renew"},
		{[]string{"k8s", "root", "rotate"}, "expected: aerolvm k8s root renew"},
		{[]string{"k8s", "root", "renew"}, "--kube-context is required"},
		{[]string{"k8s", "root", "renew", "--kube-context", "k", "x"}, "unexpected argument"},
		{[]string{"k8s", "root", "renew", "--kube-context", "k", "--namespace", "Bad_NS"}, "is not a Kubernetes name"},
		{[]string{"k8s", "root", "renew", "--nope"}, "nope"},
	} {
		if code := h.run(tc.args...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, h.stderr.String())
		}
	}
	f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "root", "renew", "--kube-context", "k3s", "--dry-run"); code != exitOK || !strings.Contains(h.stdout.String(), "would re-sign it") {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	// A root cert-manager made is now renewed through cert-manager
	// (#2797): the command goes on to its Certificate, which this fake
	// cannot answer.
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "certificate.cert-manager.io/aerolvm-root")
	if code := h.run("k8s", "root", "renew", "--kube-context", "k3s"); code != exitError || !strings.Contains(h.stderr.String(), "reading Certificate cert-manager/aerolvm-root") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
}

// The helpers' edges: a key as PKCS #8 reads too, an RSA key or junk
// does not; a field that is not base64, or holds no certificate, fails.
func TestK8sRootHelpers(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(ec)
	if k, err := k8sParseECKey(p8); err != nil || !k.PublicKey.Equal(&ec.PublicKey) {
		t.Fatalf("PKCS #8: %v", err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rp8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	for _, der := range [][]byte{rp8, []byte("junk")} {
		if _, err := k8sParseECKey(der); err == nil || !strings.Contains(err.Error(), "not an ECDSA key") {
			t.Errorf("%q: %v", der[:4], err)
		}
	}
	for _, b64 := range []string{"%%%", base64.StdEncoding.EncodeToString([]byte("no PEM here")),
		base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}))} {
		if _, err := k8sOneCert([]byte(b64)); err == nil {
			t.Errorf("%q parsed", b64)
		}
	}
}

// Every way root renew's reads and writes can fail stops it with the
// failure named, and no key in the output.
func TestK8sRootRenewFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(f *instFake)
		want string
	}{
		{"the record cannot be read", func(f *instFake) { f.set(unMarkerGet, "!forbidden") }, "reading ConfigMap kube-system/aerolvm-install.aerolvm-system.aerolvm"},
		{"the Certificate cannot be read", func(f *instFake) {
			f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "!forbidden")
		}, "reading Certificate cert-manager/aerolvm-root"},
		{"the label cannot be read", func(f *instFake) { f.set(rootLabelGet, "!forbidden") }, "reading Secret cert-manager/aerolvm-root-ca: forbidden"},
		{"the certificate cannot be read", func(f *instFake) {
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, "!forbidden")
		}, "reading Secret cert-manager/aerolvm-root-ca"},
		{"the certificate is not one", func(f *instFake) {
			f.set(`-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`, "bm90IGEgY2VydA==")
		}, "Secret cert-manager/aerolvm-root-ca, tls.crt"},
		{"the Secret cannot be read whole", func(f *instFake) { f.set("-n cert-manager get secret aerolvm-root-ca -o json", "!forbidden") }, "reading Secret cert-manager/aerolvm-root-ca: "},
		{"the Secret is not JSON", func(f *instFake) { f.set("-n cert-manager get secret aerolvm-root-ca -o json", "{") }, "not a Secret"},
		{"no resourceVersion", func(f *instFake) {
			f.set("-n cert-manager get secret aerolvm-root-ca -o json", strings.Replace(f.answers["-n cert-manager get secret aerolvm-root-ca -o json"][0], `"resourceVersion":"4711"`, `"resourceVersion":""`, 1))
		}, "has no resourceVersion"},
		{"the key is not PEM", func(f *instFake) {
			var m map[string]any
			_ = json.Unmarshal([]byte(f.answers["-n cert-manager get secret aerolvm-root-ca -o json"][0]), &m)
			m["data"].(map[string]any)["tls.key"] = base64.StdEncoding.EncodeToString([]byte("not a key"))
			b, _ := json.Marshal(m)
			f.set("-n cert-manager get secret aerolvm-root-ca -o json", string(b))
		}, "tls.key: not a PEM key"},
		{"the key is not ECDSA", func(f *instFake) {
			var m map[string]any
			_ = json.Unmarshal([]byte(f.answers["-n cert-manager get secret aerolvm-root-ca -o json"][0]), &m)
			m["data"].(map[string]any)["tls.key"] = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}))
			b, _ := json.Marshal(m)
			f.set("-n cert-manager get secret aerolvm-root-ca -o json", string(b))
		}, "tls.key: not an ECDSA key"},
		{"the key is another one", func(f *instFake) {
			other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			der, _ := x509.MarshalECPrivateKey(other)
			var m map[string]any
			_ = json.Unmarshal([]byte(f.answers["-n cert-manager get secret aerolvm-root-ca -o json"][0]), &m)
			m["data"].(map[string]any)["tls.key"] = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
			b, _ := json.Marshal(m)
			f.set("-n cert-manager get secret aerolvm-root-ca -o json", string(b))
		}, "not on the old root's key: nothing was written"},
		{"the write fails", func(f *instFake) { f.set("replace -f -", "!Error from server (Forbidden): secrets is forbidden") }, "writing Secret cert-manager/aerolvm-root-ca: "},
		{"the data-plane CA cannot be read", func(f *instFake) {
			f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, "!forbidden")
		}, "the root is renewed, but reading Secret cert-manager/aerolvm-data-plane-ca: forbidden"},
		{"the data-plane CA is not one", func(f *instFake) {
			f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, "bm90IGEgY2VydA==")
		}, "the root is renewed, but reading Secret cert-manager/aerolvm-data-plane-ca: tls.crt holds no certificate"},
		{"the chain cannot be written", func(f *instFake) {
			f.set(rootChainMake, "!forbidden")
		}, "the root is renewed, but writing Secret aerolvm-system/aerolvm-data-plane-ca-chain failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
			tc.edit(f)
			out, notes, err := rootRenew(t, f, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			noKey(t, keyPEM, err.Error(), out, notes, f.record())
			noKeyPiece(t, keyPEM, err.Error(), out, notes, f.record())
			// After the root's write, a failure says what is done and to
			// run renew again; before it, nothing was written.
			replaced := strings.Contains(notes, "re-signed the root")
			partial := strings.HasPrefix(tc.want, "the root is renewed")
			if replaced != partial || partial != strings.Contains(err.Error(), "run renew again") {
				t.Errorf("root written %v, a partial renew %v: %v", replaced, partial, err)
			}
		})
	}
}

// A root that cannot be made (here, no random serial) stops the install
// before anything is sent, and a renewal before anything is written.
func TestK8sRootCannotBeMade(t *testing.T) {
	fail := func(t *testing.T) {
		was := k8sSerialRand
		k8sSerialRand = iotest.ErrReader(errors.New("no entropy"))
		t.Cleanup(func() { k8sSerialRand = was })
	}

	t.Run("install", func(t *testing.T) {
		instPinStubs(t)
		f := instK3s(t)
		fail(t)
		_, notes, err := instRun(t, f, instOptions(f))
		if err == nil || !strings.Contains(err.Error(), "making the cell's root CA: no entropy") {
			t.Fatalf("err %v\n%s", err, notes)
		}
		if len(f.rootDocs) != 0 || strings.Contains(f.record(), "create -f -") {
			t.Fatalf("a root was sent:\n%s", f.record())
		}
	})

	t.Run("renew", func(t *testing.T) {
		f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
		fail(t)
		out, notes, err := rootRenew(t, f, false)
		if err == nil || !strings.Contains(err.Error(), "re-signing the root: no entropy: nothing was written") {
			t.Fatalf("err %v\n%s", err, notes)
		}
		if strings.Contains(f.record(), "replace -f -") {
			t.Fatalf("written:\n%s", f.record())
		}
		noKey(t, keyPEM, err.Error(), out, notes, f.record())
	})
}

// rootChainMake is renew's build of the chain Secret.
const rootChainMake = "-n aerolvm-system create secret generic aerolvm-data-plane-ca-chain --from-file=ca.crt=/dev/stdin --dry-run=client -o yaml"

// A renew that stops after the root's write (the chain Secret failed)
// says to run renew again, and the run again ends with the chain Secret
// holding the root the last run wrote: the two converge.
func TestK8sRootRenewPartialThenAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
		fail string
	}{
		{"the chain Secret's write", rootChainMake, "!forbidden"},
		{"the data-plane CA's read", `-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, "!forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
			good, had := f.answers[tc.key]
			f.set(tc.key, tc.fail)
			_, notes, err := rootRenew(t, f, false)
			if err == nil || !strings.Contains(err.Error(), "the root is renewed, but") || !strings.Contains(err.Error(), "run renew again") || !strings.Contains(notes, "re-signed the root") {
				t.Fatalf("first run: %v\n%s", err, notes)
			}
			if had {
				f.answers[tc.key] = good
			} else {
				delete(f.answers, tc.key)
			}
			out, notes, err := rootRenew(t, f, false)
			if err != nil {
				t.Fatalf("again: %v\n%s", err, notes)
			}
			last := f.rootDocs[len(f.rootDocs)-1]
			var d struct {
				Data map[string][]byte `json:"data"`
			}
			if err := json.Unmarshal(last, &d); err != nil {
				t.Fatal(err)
			}
			root, _ := k8sPEMCerts(d.Data["tls.crt"])
			chain, err := k8sPEMCerts(f.secrets[k8sChainSecret])
			if err != nil || len(chain) != 2 || len(root) != 1 || !chain[1].Equal(root[0]) {
				t.Fatalf("the chain Secret does not hold the root last written: %v %d", err, len(chain))
			}
			if !strings.Contains(notes, "updated Secret aerolvm-system/aerolvm-data-plane-ca-chain with the renewed root") {
				t.Errorf("notes %s", notes)
			}
			noKey(t, keyPEM, out, notes, f.record())
		})
	}
}
