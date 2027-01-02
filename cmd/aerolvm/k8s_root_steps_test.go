package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// cmRoot is a root as cert-manager's SelfSigned issuer makes it (installs
// before v0.8.3): no path length, on key, from notBefore for life.
func cmRoot(t *testing.T, key *ecdsa.PrivateKey, serial int64, notBefore time.Time, life time.Duration) (*x509.Certificate, string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "AerolVM k3s-lab root"},
		NotBefore: notBefore, NotAfter: notBefore.Add(life),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

const rootCrtGet = `-n cert-manager get secret aerolvm-root-ca -o jsonpath={.data.tls\.crt}`

// instNow is the install fake's clock (instFake.env's now): renew's "now".
var instNow = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

// calls is the record's lines that contain all of want.
func callsWith(rec string, want ...string) []string {
	var out []string
	for _, l := range strings.Split(rec, "\n") {
		ok := true
		for _, w := range want {
			ok = ok && strings.Contains(l, w)
		}
		if ok {
			out = append(out, l)
		}
	}
	return out
}

// After re-signing the root, renew has cert-manager issue the data-plane
// CA again, waits for it to carry the renewed root, and only then writes
// the chain Secret; it keeps a record of the renewal on the install
// record.
func TestK8sRootRenewMovesTheDataPlaneCA(t *testing.T) {
	f, _, old, _ := rootRenewFake(t, 200*24*time.Hour)
	_, notes, err := rootRenew(t, f, false)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	issuing := callsWith(rec, "patch certificates.cert-manager.io aerolvm-data-plane-ca --subresource=status", `"reason":"ManuallyTriggered"`)
	if len(issuing) != 1 {
		t.Fatalf("the data-plane CA was not asked for again:\n%s", rec)
	}
	if ri, ci := strings.Index(rec, issuing[0]), strings.Index(rec, "aerolvm-data-plane-ca-chain"); ri < 0 || ci < ri {
		t.Fatalf("the chain Secret was written before the data-plane CA moved:\n%s", rec)
	}
	d := parseRootDoc(t, f)
	certs, _ := k8sPEMCerts(d.Data["tls.crt"])
	fresh := certs[0]
	patch := callsWith(rec, "patch configmap aerolvm-install.aerolvm-system.aerolvm --type=merge")
	if len(patch) != 1 || !strings.Contains(patch[0], `"root-renewed-how":"re-signed"`) ||
		!strings.Contains(patch[0], `"root-not-after":"`+fresh.NotAfter.UTC().Format(time.RFC3339)+`"`) ||
		!strings.Contains(patch[0], `"root-previous-not-after":"`+old.NotAfter.UTC().Format(time.RFC3339)+`"`) {
		t.Fatalf("the record of the renewal:\n%s", strings.Join(patch, "\n"))
	}
	if !strings.Contains(notes, "now carries the renewed root") {
		t.Errorf("notes:\n%s", notes)
	}
}

// A root cert-manager made is renewed by cert-manager, when renew asks:
// renew never reads or writes its key, waits for the renewed copy, checks
// it is a renewal on the same key, then moves the data-plane CA and the
// chain Secret. One on another key stops everything after the root.
func TestK8sRootRenewCertManagerRoot(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, oldB64 := cmRoot(t, key, 1, instNow.Add(-7*365*24*time.Hour), 10*365*24*time.Hour)
	renewed, renewedB64 := cmRoot(t, key, 2, instNow.Add(-time.Minute), 10*365*24*time.Hour)
	setup := func(next string) *instFake {
		f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
		f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager","cell-name":"k3s-lab"}}`)
		f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "certificate.cert-manager.io/aerolvm-root")
		f.set(`-n cert-manager get certificates.cert-manager.io aerolvm-root -o jsonpath={.status.conditions[?(@.type=="Issuing")].status}`, "")
		// The first read finds the old root, the wait's first look too,
		// then cert-manager's new copy.
		f.set(rootCrtGet, oldB64, oldB64, next)
		f.set(dpCAGet, oldB64, next)
		return f
	}
	f := setup(renewedB64)
	out, notes, err := rootRenew(t, f, false)
	if err != nil {
		t.Fatalf("%v\n%s%s", err, out, notes)
	}
	rec := f.record()
	if strings.Contains(rec, "get secret aerolvm-root-ca -o json\n") || strings.Contains(rec, "replace -f -") || strings.Contains(rec, "managed-by") {
		t.Fatalf("renew read or wrote the key of a root cert-manager made, or asked for the install's label:\n%s", rec)
	}
	if len(callsWith(rec, "patch certificates.cert-manager.io aerolvm-root --subresource=status")) != 1 {
		t.Fatalf("cert-manager was not asked to issue the root again:\n%s", rec)
	}
	chain, err := k8sPEMCerts(f.secrets[k8sChainSecret])
	if err != nil || len(chain) != 2 || !chain[1].Equal(renewed) {
		t.Fatalf("chain: %v %d", err, len(chain))
	}
	if p := callsWith(rec, "patch configmap", `"root-renewed-how":"cert-manager"`); len(p) != 1 {
		t.Fatalf("the record:\n%s", rec)
	}

	// cert-manager made a root on another key: nothing after it moves.
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, otherB64 := cmRoot(t, other, 3, instNow.Add(-time.Minute), 10*365*24*time.Hour)
	f = setup(otherB64)
	if _, _, err := rootRenew(t, f, false); err == nil || !strings.Contains(err.Error(), "is not a renewal of the old one") || !strings.Contains(err.Error(), "another cell") {
		t.Fatalf("a root on another key: %v", err)
	}
	if rec := f.record(); strings.Contains(rec, "aerolvm-data-plane-ca --subresource") || strings.Contains(rec, "patch configmap") {
		t.Fatalf("moved something after a root on another key:\n%s", rec)
	}
	if _, wrote := f.secrets[k8sChainSecret]; wrote {
		t.Fatal("the chain Secret was written")
	}

	// A dry run says what it would ask.
	f = setup(renewedB64)
	out, _, err = rootRenew(t, f, true)
	if err != nil || !strings.Contains(out, "would ask cert-manager to issue Certificate cert-manager/aerolvm-root again, on the same key") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
}

// Run again after it finished (or stopped after the root): a root signed
// within the day is not signed again, a data-plane CA that carries it is
// not issued again, and the chain Secret and the record are written as
// they are.
func TestK8sRootRenewAgainMovesNothing(t *testing.T) {
	f, key, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
	der, err := k8sRootCert(key, nil, "k3s-lab", instNow)
	if err != nil {
		t.Fatal(err)
	}
	freshB64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f.set(rootCrtGet, freshB64)
	f.set(dpCAGet, freshB64)
	out, notes, err := rootRenew(t, f, false)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	if strings.Contains(rec, "replace -f -") || strings.Contains(rec, "get secret aerolvm-root-ca -o json\n") || strings.Contains(rec, "--subresource=status") {
		t.Fatalf("a second run signed, read the key or asked for a CA again:\n%s", rec)
	}
	if _, wrote := f.secrets[k8sChainSecret]; !wrote || len(callsWith(rec, "patch configmap", `"root-renewed-how":"unchanged"`)) != 1 {
		t.Fatalf("the chain Secret and the record:\n%s", rec)
	}
	if !strings.Contains(notes, "not signed again") || !strings.Contains(notes, "already carries the renewed root") {
		t.Errorf("notes:\n%s", notes)
	}
	noKey(t, keyPEM, rec, out, notes)
	out, _, err = rootRenew(t, f, true)
	if err != nil || !strings.Contains(out, "it was signed within the last day: would not sign it again") {
		t.Fatalf("dry run of a fresh root: %v\n%s", err, out)
	}
}

// The data-plane CA's step stops, with nothing after it written: a ca.crt
// that is not an older copy of this root; a CA issued again on another
// key; one that never comes. One already issuing is not asked again.
func TestK8sRootRenewDataPlaneCAFailures(t *testing.T) {
	prev := k8sRenewWait
	k8sRenewWait = 0
	t.Cleanup(func() { k8sRenewWait = prev })
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, otherRootB64 := cmRoot(t, otherKey, 9, instNow.Add(-time.Hour), 10*365*24*time.Hour)
	for _, tc := range []struct {
		name string
		edit func(f *instFake)
		want string
	}{
		{"a ca.crt of another root", func(f *instFake) { f.set(dpCAGet, otherRootB64) }, "is not an older copy of this root"},
		{"a ca.crt that never moves", func(f *instFake) { f.set(dpCAGet, f.answers[dpCAGet][0]) }, "waiting for the data-plane CA"},
		{"a data-plane CA on another key", func(f *instFake) {
			f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, pfB64(pfCA("AerolVM test data plane", nil, false)), pfB64(pfCA("AerolVM test data plane", nil, false)))
		}, "is on another key"},
		{"a Secret that cannot be read", func(f *instFake) { f.set(dpCAGet, "!forbidden") }, "reading Secret cert-manager/aerolvm-data-plane-ca"},
		{"a Certificate that cannot be read", func(f *instFake) { f.set(dpIssuingGet, "!forbidden") }, "reading Certificate cert-manager/aerolvm-data-plane-ca"},
		{"a ca.crt that is not base64", func(f *instFake) { f.set(dpCAGet, "%%%") }, "ca.crt"},
		{"a ca.crt with no certificate", func(f *instFake) { f.set(dpCAGet, base64.StdEncoding.EncodeToString([]byte("none"))) }, "holds no certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
			tc.edit(f)
			_, _, err := rootRenew(t, f, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "run renew again") {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if _, wrote := f.secrets[k8sChainSecret]; wrote {
				t.Fatal("the chain Secret was written")
			}
		})
	}
	t.Run("already issuing", func(t *testing.T) {
		f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
		f.set(dpIssuingGet, "True")
		if _, _, err := rootRenew(t, f, false); err != nil {
			t.Fatal(err)
		}
		if rec := f.record(); strings.Contains(rec, "aerolvm-data-plane-ca --subresource=status") {
			t.Fatalf("asked again while it was issuing:\n%s", rec)
		}
	})
	t.Run("the record cannot be written", func(t *testing.T) {
		f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
		env := f.env()
		inner := env.kubectl
		// Its patch holds the new root's hash, so it is failed by its verb.
		env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), "patch configmap") {
				return nil, errors.New("forbidden")
			}
			return inner(ctx, args...)
		}
		var out strings.Builder
		err := k8sRootRenew(context.Background(), env, k8sRootOptions{kubeContext: "k3s", namespace: "aerolvm-system", release: "aerolvm"},
			func(string, ...any) {}, &out)
		if err == nil || !strings.Contains(err.Error(), "every copy moved, but writing the record") {
			t.Fatalf("err %v", err)
		}
	})
}
