package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The cell's root CA, as the managed install makes it (#2783).
//
// cert-manager writes no path length on any CA it signs, its SelfSigned
// issuer's roots included, so the sub-CA the customer's root signs for
// the orchestrator cannot carry the path length 0 its CSR asks for. The
// limit goes on the root instead: path length 1 lets a CA sign the two
// CAs under it (the orchestrator's sub-CA and the data-plane CA), and
// lets neither of those sign a CA that any verifier takes. cert-manager's
// CA ClusterIssuer aerolvm-root signs with this root as before, and
// renews the CAs under it.
//
// The key is made here, on the machine that runs the install, and goes
// to the cluster once: as a Secret document on kubectl's stdin, never in
// an argument, a file, the environment, a log or a dry run's plan. The
// installer is a cluster admin: whoever can run it can read the root's
// Secret in cert-manager's namespace, as with the root cert-manager made
// before. Renewal (aerolvm k8s root renew) reads the key back the same
// way and re-signs it: the key never changes, as the cell's id is its
// hash.
const (
	k8sRootSecret = "aerolvm-root-ca"
	// k8sRootOwn is the install record's "root" value for a root this
	// install made: only such a root is renewed by aerolvm k8s root renew.
	k8sRootOwn = "aerolvm-install"
	// k8sRootLabel is the label the install writes on the root's Secret,
	// with value k8sRootOwn. renew wants it as well as the record's root
	// key: the record says "ours" from before the create, so a create that
	// failed, then a Secret of that name made by hand, would otherwise be
	// re-signed as if this install had made it.
	k8sRootLabel      = "app.kubernetes.io/managed-by"
	k8sRootMaxPathLen = 1
	k8sRootLife       = 87600 * time.Hour
	// k8sRootRenewWithin is when renew --dry-run says to renew now: two
	// years, so the cell's copies (the orchestrator side's on its next
	// sub-CA renewal, #2797) move long before the old root ends.
	k8sRootRenewWithin = 2 * 365 * 24 * time.Hour
	// k8sRootFresh: a root signed this recently is not signed again, so a
	// renew that stopped after the root goes on at the data-plane CA.
	k8sRootFresh = 24 * time.Hour
)

// k8sSerialRand is where a root's serial number comes from. A test swaps
// in a reader that fails, to take the paths a failed root takes: since Go
// 1.26 the crypto calls themselves ignore the reader they are given.
var k8sSerialRand io.Reader = rand.Reader

// k8sRootCert self-signs a new root CA for cell on key: path length 1,
// ten years from an hour ago. subject, when set, is a raw subject to use
// as is. A renewal is k8sRootRenewal: the old root's own limits.
func k8sRootCert(key *ecdsa.PrivateKey, subject []byte, cell string, now time.Time) ([]byte, error) {
	serial, err := rand.Int(k8sSerialRand, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "AerolVM " + cell + " root"},
		RawSubject:   subject,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(k8sRootLife),
		IsCA:         true, BasicConstraintsValid: true, MaxPathLen: k8sRootMaxPathLen,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
}

// k8sRootRenewal self-signs old again on key, ten years from an hour ago:
// the same name, key id and limits, with a new serial and new dates. A
// renewal is the same root with new dates, so the limits come from old,
// not from today's k8sRootCert: a root an older install made keeps its
// own, and every running process that trusts old takes the renewal
// (subcawire.SameLimits). The limit extensions (basic constraints, key
// usage, extended key usage, name constraints) are copied byte for byte:
// the fields alone, encoded again, need not give the same bytes.
func k8sRootRenewal(old *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	serial, err := rand.Int(k8sSerialRand, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		RawSubject:   old.RawSubject,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(k8sRootLife),
		SubjectKeyId: old.SubjectKeyId,
		// As old has them, for crypto/x509's own checks; the extensions
		// below are what the certificate carries.
		IsCA: old.IsCA, BasicConstraintsValid: old.BasicConstraintsValid,
		MaxPathLen: old.MaxPathLen, MaxPathLenZero: old.MaxPathLenZero,
		KeyUsage: old.KeyUsage, ExtKeyUsage: old.ExtKeyUsage, UnknownExtKeyUsage: old.UnknownExtKeyUsage,
	}
	for _, e := range old.Extensions {
		for _, id := range k8sRootLimitExtensions {
			if e.Id.Equal(id) {
				tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
			}
		}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
}

// k8sRootLimitExtensions are the extensions that set what a root may sign
// (as subcawire.SameLimits compares them).
var k8sRootLimitExtensions = []asn1.ObjectIdentifier{{2, 5, 29, 19}, {2, 5, 29, 15}, {2, 5, 29, 37}, {2, 5, 29, 30}}

// k8sRootSecretDoc is the root's Secret as JSON, for kubectl create (or,
// with rv, replace) -f -. It is built in a byte buffer, not from strings,
// so the caller can clear it (k8sWipe).
func k8sRootSecretDoc(ns, rv string, certPEM, keyPEM []byte) []byte {
	var b bytes.Buffer
	meta, _ := json.Marshal(map[string]any{"name": k8sRootSecret, "namespace": ns,
		"labels": map[string]string{k8sRootLabel: k8sRootOwn}})
	if rv != "" {
		meta, _ = json.Marshal(map[string]any{"name": k8sRootSecret, "namespace": ns, "resourceVersion": rv,
			"labels": map[string]string{k8sRootLabel: k8sRootOwn}})
	}
	b.WriteString(`{"apiVersion":"v1","kind":"Secret","metadata":`)
	b.Write(meta)
	b.WriteString(`,"type":"kubernetes.io/tls","data":{`)
	for i, kv := range []struct {
		k string
		v []byte
	}{{"ca.crt", certPEM}, {"tls.crt", certPEM}, {"tls.key", keyPEM}} {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + kv.k + `":"`)
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(kv.v)))
		base64.StdEncoding.Encode(enc, kv.v)
		b.Write(enc)
		k8sWipe(enc)
		b.WriteByte('"')
	}
	b.WriteString("}}")
	return b.Bytes()
}

// k8sWipe zeroes each buffer that held key material. Best effort only:
// Go may have copied the bytes (a slice that grew, a string made from
// them, the garbage collector moving nothing but keeping old backing
// arrays until reused), and the key's big.Int is not cleared. It shortens
// how long the key sits in this process's memory; it promises nothing.
func k8sWipe(bufs ...[]byte) {
	for _, b := range bufs {
		clear(b)
	}
}

// k8sScrub takes every trace of the secrets out of msg: each as it is and
// base64-encoded, whole or per line (kubectl may quote a document line).
// An error that carries kubectl's stderr passes through here before it is
// shown, so a kubectl that echoed its stdin still shows no key.
func k8sScrub(msg string, secrets ...[]byte) string {
	for _, s := range secrets {
		if len(s) == 0 {
			continue
		}
		for _, form := range [][]byte{s, []byte(base64.StdEncoding.EncodeToString(s))} {
			msg = strings.ReplaceAll(msg, string(form), "[not shown]")
			for _, line := range bytes.Split(form, []byte("\n")) {
				if len(bytes.TrimSpace(line)) >= 16 {
					msg = strings.ReplaceAll(msg, string(line), "[not shown]")
				}
			}
		}
	}
	return msg
}

// k8sRootMadeHere refuses a root Secret without the label the install
// writes (k8sRootLabel=k8sRootOwn): by is the label's value.
func k8sRootMadeHere(caNS, by string) error {
	if strings.TrimSpace(by) == k8sRootOwn {
		return nil
	}
	return fmt.Errorf("Secret %s/%s has no label %s=%s, which the install writes on the root it makes: this install did not make it, so it is not renewed here (the install record may say so only because a create failed)",
		caNS, k8sRootSecret, k8sRootLabel, k8sRootOwn)
}

// The classes a failed write of the root's Secret is named by.
const (
	k8sFailAlreadyExists = "AlreadyExists"
	k8sFailConflict      = "Conflict"
	k8sFailForbidden     = "Forbidden"
	k8sFailNotFound      = "NotFound"
)

// k8sKubectlReason names a failed kubectl call that carried the root's
// key on its stdin by its class only: AlreadyExists, Conflict, Forbidden,
// NotFound, or "failed (exit N)". kubectl's own words are never shown. An
// admission webhook or an API error may quote a piece of what it was
// sent, a part of the key's base64 that no scrub of whole forms would
// find; the words are read here to pick the class, and dropped. Callers
// still pass the result through k8sScrub, a second layer.
//
// The class is read from the API server's status reason, in kubectl's own
// prefix on the first line of stderr that is not a warning ("Error from
// server (Conflict): "), and from nothing after it. The rest of the line
// is the server's message, which a webhook writes: a webhook that denies
// with "(AlreadyExists)" in its text must read as Forbidden, not as a
// root made meanwhile (#2799 review). Warnings come first, one a line,
// from headers that hold no line break. "not found" alone is also how a
// missing kubectl binary reads, so it counts for nothing.
func k8sKubectlReason(err error) string {
	stderr := err.Error()
	var kerr *kubectlError
	if errors.As(err, &kerr) {
		stderr = kerr.stderr
	}
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "Warning: ") {
			continue
		}
		if m := k8sStatusLine.FindStringSubmatch(line); m != nil {
			return m[1]
		}
		break
	}
	if kerr != nil {
		return fmt.Sprintf("kubectl failed (exit %d; its message is not shown, as the call carried the root's key)", kerr.code)
	}
	return "kubectl did not run (its message is not shown, as the call carried the root's key)"
}

// k8sStatusLine is kubectl's prefix for an API status error with a reason.
var k8sStatusLine = regexp.MustCompile(`^Error from server \((AlreadyExists|Conflict|Forbidden|NotFound)\): `)

// rootThere reads whether the cell has a root in caNS already: a
// cert-manager Certificate aerolvm-root (an install from before #2783,
// which cert-manager renews), or the Secret, whoever made it.
func (i *k8sInstaller) rootThere(ctx context.Context, caNS string) (certManager, secret bool, err error) {
	raw, err := i.env.kubectl(ctx, "-n", caNS, "get", "certificates.cert-manager.io", "aerolvm-root", "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, false, fmt.Errorf("reading Certificate %s/aerolvm-root: %w", caNS, err)
	}
	certManager = strings.TrimSpace(string(raw)) != ""
	raw, err = i.env.kubectl(ctx, "-n", caNS, "get", "secret", k8sRootSecret, "--ignore-not-found", "-o", "name")
	if err != nil {
		return false, false, fmt.Errorf("reading Secret %s/%s: %w", caNS, k8sRootSecret, err)
	}
	return certManager, strings.TrimSpace(string(raw)) != "", nil
}

// makeRoot makes the cell's root and writes its Secret, create only: a
// root that is there (made by a run that raced this one) is kept, never
// overwritten.
func (i *k8sInstaller) makeRoot(ctx context.Context, caNS string) error {
	if i.o.dryRun {
		fmt.Fprintf(i.plan, "would make a new root CA on this machine (ECDSA P-384, path length %d, %s) and create Secret %s/%s with it, create only (the key is not shown)\n",
			k8sRootMaxPathLen, "10 years", caNS, k8sRootSecret)
		return nil
	}
	// One failure path for the three steps: none fails on a working
	// machine, and none has anything to undo.
	var der, keyDER []byte
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err == nil {
		der, err = k8sRootCert(key, nil, i.o.cellName, i.now())
	}
	if err == nil {
		keyDER, err = x509.MarshalECPrivateKey(key)
	}
	if err != nil {
		return fmt.Errorf("making the cell's root CA: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	doc := k8sRootSecretDoc(caNS, "", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM)
	defer k8sWipe(keyDER, keyPEM, doc)
	i.step("making the cell's root CA on this machine (path length %d) and sending it to Secret %s/%s, create only", k8sRootMaxPathLen, caNS, k8sRootSecret)
	_, err = i.env.kubectlIn(ctx, doc, "create", "-f", "-")
	if err == nil {
		return nil
	}
	reason := k8sScrub(k8sKubectlReason(err), keyPEM, keyDER, doc)
	if reason == k8sFailAlreadyExists {
		// Made between the look and the create: that root stays, and this
		// one goes nowhere. Looked at again first: kept on kubectl's word
		// alone, a Secret that is not there would leave the install
		// waiting on a Certificate nothing can sign, on every run.
		_, there, lerr := i.rootThere(ctx, caNS)
		if lerr != nil {
			return fmt.Errorf("creating Secret %s/%s, the cell's root CA: the API server said AlreadyExists, and looking again failed: %w", caNS, k8sRootSecret, lerr)
		}
		if !there {
			return fmt.Errorf("creating Secret %s/%s, the cell's root CA: the API server said AlreadyExists, but the Secret is not there: run the install again", caNS, k8sRootSecret)
		}
		i.step("Secret %s/%s was made meanwhile: the cell keeps that root", caNS, k8sRootSecret)
		return nil
	}
	return fmt.Errorf("creating Secret %s/%s, the cell's root CA: %s", caNS, k8sRootSecret, reason)
}

// k8sRootOptions are aerolvm k8s root renew's flags.
type k8sRootOptions struct {
	kubeContext, namespace, release string
	dryRun                          bool
}

// runK8sRoot is aerolvm k8s root renew.
func runK8sRoot(ctx context.Context, a *app, args []string) int {
	if len(args) == 0 || args[0] != "renew" {
		_, c := a.newFlagSet("k8s root")
		return a.usageError(c, "k8s", "expected: aerolvm k8s root renew")
	}
	fs, c := a.newFlagSet("k8s root renew")
	o := k8sRootOptions{}
	fs.StringVar(&o.kubeContext, "kube-context", "", "")
	fs.StringVar(&o.namespace, "namespace", "aerolvm-system", "")
	fs.StringVar(&o.release, "release", "aerolvm", "")
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	pos, _, err := parseArgs(fs, args[1:])
	if err != nil {
		return a.flagError(c, "k8s", err)
	}
	switch {
	case len(pos) > 0:
		return a.usageError(c, "k8s", "unexpected argument %q", pos[0])
	case o.kubeContext == "":
		return a.usageError(c, "k8s", "--kube-context is required: name the cluster the cell runs in, as kubectl config get-contexts lists it")
	}
	if err := k8sCheckNames(map[string]string{"--namespace": o.namespace, "--release": o.release}, k8sDNSLabel,
		"a Kubernetes name (lower case letters, digits and -, at most 63)"); err != nil {
		return a.usageError(c, "k8s", "%v", err)
	}
	env := k8sEnvFor(a, c, o.kubeContext)
	if err := k8sRootRenew(ctx, env, o, a.note, a.stdout); err != nil {
		a.note("aerolvm: k8s root renew: %v", err)
		return exitError
	}
	return exitOK
}

// k8sRootRenew re-signs the cell's root with its own key for ten more
// years, and updates the two places the install keeps its certificate:
// the root's Secret (tls.crt and ca.crt) and the chain Secret
// (aerolvm-data-plane-ca-chain) the operator sends with the signed
// sub-CA. Only a root this install made (the record's root key) and that
// no cert-manager Certificate owns. The key is read over kubectl's stdout
// and goes back on its stdin; the write carries the resourceVersion read,
// so a Secret changed in between stops it. A dry run reads only the
// certificate.
func k8sRootRenew(ctx context.Context, env k8sEnv, o k8sRootOptions, say func(string, ...any), out io.Writer) error {
	mark, err := k8sReadMarker(ctx, env, o.namespace, o.release)
	if err != nil {
		return fmt.Errorf("reading ConfigMap %s/%s: %w", k8sMarkerNS, k8sMarkerName(o.namespace, o.release), err)
	}
	if mark.data["cas"] != "new" {
		return fmt.Errorf("the install record (%s/%s) does not say this install made the cell's CAs: a root you brought (--ca existing) is yours to renew", k8sMarkerNS, mark.name)
	}
	caNS := cmpOrStr(mark.data["ca-namespace"], "cert-manager")
	raw, err := env.kubectl(ctx, "-n", caNS, "get", "certificates.cert-manager.io", "aerolvm-root", "--ignore-not-found", "-o", "name")
	if err != nil {
		return fmt.Errorf("reading Certificate %s/aerolvm-root: %w", caNS, err)
	}
	// A root cert-manager made (installs before v0.8.3) is renewed by
	// cert-manager, at two thirds of its life or when renew asks; either
	// way the data-plane CA and the chain Secret keep the old copy until
	// renew moves them (#2797).
	managed := strings.TrimSpace(string(raw)) != ""
	if !managed {
		if mark.data["root"] != k8sRootOwn {
			return fmt.Errorf("the install record (%s/%s) does not say this install made Secret %s/%s: it is not renewed here", k8sMarkerNS, mark.name, caNS, k8sRootSecret)
		}
		by, err := env.kubectl(ctx, "-n", caNS, "get", "secret", k8sRootSecret, "-o", `jsonpath={.metadata.labels.app\.kubernetes\.io/managed-by}`)
		if err != nil {
			return fmt.Errorf("reading Secret %s/%s: %w", caNS, k8sRootSecret, err)
		}
		if err := k8sRootMadeHere(caNS, string(by)); err != nil {
			return err
		}
	}
	certB64, err := env.kubectl(ctx, "-n", caNS, "get", "secret", k8sRootSecret, "-o", `jsonpath={.data.tls\.crt}`)
	if err != nil {
		return fmt.Errorf("reading Secret %s/%s: %w", caNS, k8sRootSecret, err)
	}
	old, err := k8sOneCert(certB64)
	if err != nil {
		return fmt.Errorf("Secret %s/%s, tls.crt: %v", caNS, k8sRootSecret, err)
	}
	now := time.Now()
	if env.now != nil {
		now = env.now()
	}
	left := old.NotAfter.Sub(now)
	fmt.Fprintf(out, "root %q in Secret %s/%s expires %s (%d days left)\n", old.Subject.CommonName, caNS, k8sRootSecret,
		old.NotAfter.UTC().Format(time.RFC3339), int(left.Hours()/24))
	if o.dryRun {
		if left < k8sRootRenewWithin {
			fmt.Fprintln(out, "less than 2 years left: renew it now")
		}
		switch {
		case now.Sub(old.NotBefore) < k8sRootFresh:
			fmt.Fprintf(out, "it was signed within the last day: would not sign it again\n")
		case managed:
			fmt.Fprintf(out, "would ask cert-manager to issue Certificate %s/aerolvm-root again, on the same key, and update Secret %s/%s\n", caNS, caNS, k8sRootSecret)
		default:
			fmt.Fprintf(out, "would re-sign it with its own key for 10 more years, and update Secret %s/%s (tls.crt, ca.crt)\n", caNS, k8sRootSecret)
		}
		fmt.Fprintf(out, "would then ask cert-manager to issue Certificate %s/aerolvm-data-plane-ca again under it, wait for it, and update Secret %s/%s (ca.crt)\n",
			caNS, o.namespace, k8sChainSecret)
		return nil
	}

	// 1. The root, on its own key. One signed within the last day is not
	// signed again: a renew that stopped after this step goes on.
	fresh, how := old, "unchanged"
	switch {
	case now.Sub(old.NotBefore) < k8sRootFresh:
		say("aerolvm: the root in Secret %s/%s was signed %s: not signed again", caNS, k8sRootSecret, old.NotBefore.UTC().Format(time.RFC3339))
	case managed:
		if fresh, err = k8sRootByCertManager(ctx, env, caNS, old, now, say); err != nil {
			return err
		}
		how = "cert-manager"
	default:
		if fresh, err = k8sRootResign(ctx, env, caNS, old, now, say); err != nil {
			return err
		}
		how = "re-signed"
	}

	// 2. The data-plane CA, signed again under the renewed root: the
	// gateways' and workers' certificates take their ca.crt from its
	// Secret, so until it moves, a node issued after the renewal still
	// gets the old copy.
	dp, err := k8sDataPlaneCAUnder(ctx, env, caNS, fresh, now, say)
	if err != nil {
		return fmt.Errorf("the root is renewed, but %v: run renew again", err)
	}

	// 3. The chain Secret: the data-plane CA, then the root (certificates
	// only), as the install wrote it. Last, so the operator, which has the
	// nodes' certificates issued again once it sees a newer root here, never
	// asks before the data-plane CA carries it.
	var chain bytes.Buffer
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: dp.Raw})
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: fresh.Raw})
	i := &k8sInstaller{env: env, o: &k8sInstallOptions{kubeContext: o.kubeContext, namespace: o.namespace, release: o.release, fieldManager: "aerolvm-install"},
		say: say, plan: out}
	if err := i.secret(ctx, o.namespace, k8sChainSecret, "ca.crt", chain.Bytes(), false); err != nil {
		return fmt.Errorf("the root is renewed, but writing Secret %s/%s failed (%v): run renew again", o.namespace, k8sChainSecret, err)
	}
	say("aerolvm: updated Secret %s/%s with the renewed root", o.namespace, k8sChainSecret)

	// 4. The record: on the install record, what moved and when.
	if err := k8sRecordRootRenewal(ctx, env, mark.name, mark.data, old, fresh, how, now); err != nil {
		return fmt.Errorf("every copy moved, but writing the record on ConfigMap %s/%s failed (%v): run renew again", k8sMarkerNS, mark.name, err)
	}
	return nil
}

// k8sRootResign re-signs the root this install made with its own key, for
// ten more years, and writes it to the root's Secret (tls.crt and ca.crt)
// with the resourceVersion it read, so a Secret changed in between stops
// it. The key is read over kubectl's stdout and goes back on its stdin.
// The new certificate must be a renewal of the old one
// (subcawire.CheckAnchorCopy: the same key, name and key id, no wider, so
// the path length 1 is never lifted) before anything is written.
func k8sRootResign(ctx context.Context, env k8sEnv, caNS string, old *x509.Certificate, now time.Time, say func(string, ...any)) (*x509.Certificate, error) {
	// The key, over stdout only: cleared (best effort) once used.
	doc, err := env.kubectl(ctx, "-n", caNS, "get", "secret", k8sRootSecret, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("reading Secret %s/%s: %s", caNS, k8sRootSecret, k8sScrub(err.Error(), doc))
	}
	defer k8sWipe(doc)
	var s struct {
		Metadata struct {
			ResourceVersion string            `json:"resourceVersion"`
			Labels          map[string]string `json:"labels"`
		} `json:"metadata"`
		Data map[string][]byte `json:"data"`
	}
	if err := json.Unmarshal(doc, &s); err != nil {
		return nil, fmt.Errorf("reading Secret %s/%s: not a Secret", caNS, k8sRootSecret)
	}
	defer func() {
		for _, v := range s.Data {
			k8sWipe(v)
		}
	}()
	if s.Metadata.ResourceVersion == "" {
		return nil, fmt.Errorf("the Secret %s/%s has no resourceVersion: not written", caNS, k8sRootSecret)
	}
	// Again on the copy the write is fenced on: the label may have gone
	// since the first read.
	if err := k8sRootMadeHere(caNS, s.Metadata.Labels[k8sRootLabel]); err != nil {
		return nil, err
	}
	held, err := k8sPEMCerts(s.Data["tls.crt"])
	if err != nil || len(held) == 0 || !held[0].Equal(old) {
		return nil, fmt.Errorf("the Secret %s/%s changed while it was read: nothing was written; run renew again", caNS, k8sRootSecret)
	}
	keyPEM := s.Data["tls.key"]
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("the Secret %s/%s, tls.key: not a PEM key", caNS, k8sRootSecret)
	}
	defer k8sWipe(block.Bytes)
	key, err := k8sParseECKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the Secret %s/%s, tls.key: %v", caNS, k8sRootSecret, err)
	}
	var fresh *x509.Certificate
	der, err := k8sRootRenewal(old, key, now)
	if err == nil {
		fresh, err = x509.ParseCertificate(der)
	}
	if err != nil {
		return nil, fmt.Errorf("re-signing the root: %v: nothing was written", err)
	}
	// The cell's id is the root key's hash: a renewal that changed the key
	// would be another cell.
	if !bytes.Equal(fresh.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo) || !key.PublicKey.Equal(old.PublicKey) {
		return nil, fmt.Errorf("the re-signed root is not on the old root's key: nothing was written")
	}
	if err := subcawire.CheckAnchorCopy(old, fresh, now); err != nil {
		return nil, fmt.Errorf("the re-signed root is not a renewal of the old one (%v): nothing was written", err)
	}
	// The rule each running node and sandbox takes a renewed root by
	// (subcawire.CheckAnchorBundle): k8sRootRenewal keeps the limits, so
	// this only stops a root it could not copy them for.
	if err := subcawire.SameLimits(old, fresh); err != nil {
		return nil, fmt.Errorf("the re-signed root does not keep the old one's limits (%v): nothing was written. Running nodes would refuse it until a restart", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	next := k8sRootSecretDoc(caNS, s.Metadata.ResourceVersion, certPEM, keyPEM)
	defer k8sWipe(next)
	if _, err := env.kubectlIn(ctx, next, "replace", "-f", "-"); err != nil {
		reason := k8sScrub(k8sKubectlReason(err), keyPEM, block.Bytes, doc, next)
		if reason == k8sFailConflict {
			return nil, fmt.Errorf("the Secret %s/%s changed since it was read: nothing was written; run renew again", caNS, k8sRootSecret)
		}
		return nil, fmt.Errorf("writing Secret %s/%s: %s", caNS, k8sRootSecret, reason)
	}
	say("aerolvm: re-signed the root in Secret %s/%s: it now expires %s", caNS, k8sRootSecret, fresh.NotAfter.UTC().Format(time.RFC3339))
	return fresh, nil
}

// k8sOneCert is the first certificate of a base64 PEM field.
func k8sOneCert(b64 []byte) (*x509.Certificate, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		return nil, err
	}
	certs, err := k8sPEMCerts(raw)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	return certs[0], nil
}

// k8sParseECKey reads an ECDSA key as SEC 1 (what the install writes) or
// PKCS #8.
func k8sParseECKey(der []byte) (*ecdsa.PrivateKey, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("not an ECDSA key")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ec, nil
}
