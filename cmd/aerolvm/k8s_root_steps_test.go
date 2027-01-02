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
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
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

// cmCertJSON is a CA Certificate of cert-manager's as kubectl get -o json
// prints it: resourceVersion 7, revision 3, rotationPolicy policy, and
// conditions given as "Type=Status" or "Type=Status=message".
func cmCertJSON(policy string, conds ...string) string {
	cs := []map[string]string{}
	for _, c := range conds {
		parts := strings.SplitN(c, "=", 3)
		m := map[string]string{"type": parts[0], "status": parts[1], "reason": "Before"}
		if len(parts) == 3 {
			m["message"] = parts[2]
		}
		cs = append(cs, m)
	}
	b, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{"name": "c", "resourceVersion": "7"},
		"spec":     map[string]any{"isCA": true, "privateKey": map[string]any{"rotationPolicy": policy}},
		"status":   map[string]any{"revision": 3, "conditions": cs},
	})
	return string(b)
}

// cmRequest is a CertificateRequest of cert-manager's, as kubectl get -o
// json lists it; edit changes it from the one renew caused for the
// data-plane CA (revision 4, on key).
func cmRequest(t *testing.T, key *ecdsa.PrivateKey, edit func(m map[string]any)) string {
	t.Helper()
	return cmRequestNamed(t, key, "AerolVM test data plane", edit)
}

// cmRequestNamed is cmRequest with its CSR for the name cn.
func cmRequestNamed(t *testing.T, key *ecdsa.PrivateKey, cn string, edit func(m map[string]any)) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"metadata": map[string]any{
			"name": "aerolvm-data-plane-ca-4", "resourceVersion": "55",
			"annotations":     map[string]any{"cert-manager.io/certificate-name": k8sDataPlaneCA, "cert-manager.io/certificate-revision": "4"},
			"ownerReferences": []any{map[string]any{"kind": "Certificate", "name": k8sDataPlaneCA}},
		},
		"spec": map[string]any{
			"username": "system:serviceaccount:cert-manager:cert-manager", "isCA": true,
			"request":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			"issuerRef": map[string]any{"name": "aerolvm-root", "kind": "ClusterIssuer"},
		},
		"status": map[string]any{"conditions": []any{}},
	}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(map[string]any{"items": []any{m}})
	return string(b)
}

const (
	crListGet   = "-n cert-manager get certificaterequests -o json"
	cmDeployGet = "get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"
)

// The pinned cert-manager approves nothing itself: renew approves the
// CertificateRequest it caused for the data-plane CA, after the checks the
// install makes and the key, and says what it approved. A request that
// fails a check, or that renew did not cause, stops renew with the
// command that approves it; a denied one stops it too.
func TestK8sRootRenewApprovesItsOwnRequest(t *testing.T) {
	dpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AerolVM test data plane"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &dpKey.PublicKey, dpKey)
	dpB64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	set := func(path ...string) func(m map[string]any) {
		return func(m map[string]any) {
			cur := m
			for _, p := range path[:len(path)-2] {
				cur = cur[p].(map[string]any)
			}
			cur[path[len(path)-2]] = path[len(path)-1]
		}
	}
	for _, tc := range []struct {
		name     string
		req      string
		issuing  string // the data-plane CA's Certificate, when not the fake's
		want     string // the error; "" when renew finishes
		approved bool
	}{
		{name: "its own request", req: cmRequest(t, dpKey, nil), approved: true},
		{name: "approved already", req: cmRequest(t, dpKey, func(m map[string]any) {
			m["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Approved", "status": "True"}}}
		})},
		{name: "another revision: not this ask's", req: cmRequest(t, dpKey, func(m map[string]any) {
			m["metadata"].(map[string]any)["annotations"] = map[string]any{"cert-manager.io/certificate-name": k8sDataPlaneCA, "cert-manager.io/certificate-revision": "9"}
		}), want: "not there after"},
		{name: "asked by another account", req: cmRequest(t, dpKey, set("spec", "username", "system:serviceaccount:default:someone")), want: `was asked by "system:serviceaccount:default:someone"`},
		{name: "not for a CA", req: cmRequest(t, dpKey, func(m map[string]any) { m["spec"].(map[string]any)["isCA"] = false }), want: "is not for a CA"},
		{name: "another issuer", req: cmRequest(t, dpKey, func(m map[string]any) {
			m["spec"].(map[string]any)["issuerRef"] = map[string]any{"name": "someone-elses", "kind": "ClusterIssuer"}
		}), want: `names issuer ClusterIssuer "someone-elses"`},
		{name: "not owned by the Certificate", req: cmRequest(t, dpKey, func(m map[string]any) { m["metadata"].(map[string]any)["ownerReferences"] = []any{} }), want: "is not owned by the Certificate"},
		{name: "on another key", req: cmRequest(t, other, nil), want: "asks for another key than the CA's"},
		// The Certificate edited between renew's ask and cert-manager's
		// request: on the CA's key, for another name.
		{name: "for another name", req: cmRequestNamed(t, dpKey, "someone else's CA", nil), want: `asks for another name ("CN=someone else's CA") than the CA's`},
		{name: "denied", req: cmRequest(t, dpKey, func(m map[string]any) {
			m["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Denied", "status": "True"}}}
		}), want: "was denied"},
		{name: "issuing already, not for renew", req: cmRequest(t, dpKey, nil), issuing: cmCertJSON("Never", "Ready=True", "Issuing=True"),
			want: "was asked while the Certificate was issuing already, not by renew"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
			f.set(`-n cert-manager get secret aerolvm-data-plane-ca -o jsonpath={.data.tls\.crt}`, dpB64)
			old := f.answers[dpCAGet][0]
			// The first look still finds the old root; cert-manager issues
			// once the request is approved.
			f.set(dpCAGet, old, old, "!ROOT-CA-B64")
			if tc.want != "" {
				f.set(dpCAGet, old, old)
			}
			if tc.issuing != "" {
				f.set(dpIssuingGet, tc.issuing)
			}
			f.set(crListGet, tc.req)
			f.set(cmDeployGet, `{"items":[]}`)
			_, notes, err := rootRenew(t, f, false)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err %v, want %q\n%s", err, tc.want, notes)
			}
			if tc.want != "" && tc.want != "not there after" && !strings.Contains(err.Error(), "cmctl approve -n cert-manager aerolvm-data-plane-ca-4") && tc.name != "denied" {
				t.Errorf("the stop does not give the command: %v", err)
			}
			patches := callsWith(f.record(), "-n cert-manager patch certificaterequest aerolvm-data-plane-ca-4 --subresource=status --type=merge -p ")
			if (len(patches) == 1) != tc.approved || len(patches) > 1 {
				t.Fatalf("approvals:\n%s", strings.Join(patches, "\n"))
			}
			if !tc.approved {
				return
			}
			if !strings.Contains(patches[0], `"resourceVersion":"55"`) || !strings.Contains(patches[0], `"type":"Approved"`) || !strings.Contains(notes, "approved CertificateRequest cert-manager/aerolvm-data-plane-ca-4") {
				t.Fatalf("approval %s\nnotes:\n%s", patches[0], notes)
			}
		})
	}
}

// The approver's own failures stop renew, with the command that approves
// the request by hand where there is one: a list it cannot read or parse,
// cert-manager's controller it cannot tell, an approval it cannot write.
func TestK8sApproverStops(t *testing.T) {
	dpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&dpKey.PublicKey)
	subject, _ := asn1.Marshal(pkix.Name{CommonName: "AerolVM test data plane"}.ToRDNSequence())
	for _, tc := range []struct {
		name, fail, list, want string
		command                bool
	}{
		{"the list", "get certificaterequests", "", "listing the CertificateRequests in cert-manager, to approve", false},
		{"a list that does not parse", "", "{", "listing the CertificateRequests in cert-manager", false},
		{"cert-manager's controller", "get deployments", "", "renew cannot tell cert-manager's controller", true},
		{"the approval", "patch certificaterequest", "", "approving it failed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstFake(t)
			list := tc.list
			if list == "" {
				list = cmRequest(t, dpKey, nil)
			}
			f.set(crListGet, list)
			f.set(cmDeployGet, `{"items":[]}`)
			env := f.env()
			inner := env.kubectl
			env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
				if tc.fail != "" && strings.Contains(strings.Join(args, " "), tc.fail) {
					return nil, errors.New("forbidden")
				}
				return inner(ctx, args...)
			}
			a := &k8sApprover{env: env, asked: &k8sAsked{ns: "cert-manager", name: k8sDataPlaneCA, rev: 4, ours: true, key: spki, subject: subject}, say: func(string, ...any) {}}
			err := a.round(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) || tc.command != strings.Contains(err.Error(), "cmctl approve -n cert-manager aerolvm-data-plane-ca-4") {
				t.Fatalf("err %v; want %q, the command %v", err, tc.want, tc.command)
			}
		})
	}
}

// k8sReissue writes the whole condition list, with one Issuing, True. An
// Issuing False that cert-manager kept after a failed issuance is
// replaced, not added to: the list is keyed by type, and the API server
// refuses a second entry of one. The other conditions stay, and the
// read's resourceVersion goes with the write. One already issuing is left
// alone, and a Certificate that would get a new key is refused.
func TestK8sReissue(t *testing.T) {
	const get = "-n ns get certificates.cert-manager.io c -o json"
	notCA := strings.Replace(cmCertJSON("Never"), `"isCA":true`, `"isCA":false`, 1)
	for _, tc := range []struct {
		name, cert, want string
		others           int  // conditions other than Issuing the write keeps
		ours             bool // the request it makes is renew's to approve
	}{
		{"an Issuing False kept from a failed issuance", cmCertJSON("Never", "Ready=False", "Issuing=False"), "", 1, true},
		{"no conditions yet", cmCertJSON("Never"), "", 0, true},
		{"already issuing for cert-manager", cmCertJSON("Never", "Ready=True", "Issuing=True"), "", -1, false},
		{"already issuing for a renew that stopped", cmCertJSON("Never", "Ready=True", "Issuing=True=aerolvm root renew: under the renewed root"), "", -1, true},
		{"not a CA", notCA, "is not a CA (spec.isCA)", -1, false},
		{"no rotation policy", cmCertJSON("", "Ready=True"), `does not keep its key (spec.privateKey.rotationPolicy is "", not Never)`, -1, false},
		{"a new key each time", cmCertJSON("Always", "Ready=True"), `rotationPolicy is "Always"`, -1, false},
		{"not JSON", "{", "reading Certificate ns/c", -1, false},
		{"cannot be read", "!forbidden", "reading Certificate ns/c: forbidden", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstFake(t)
			f.set(get, tc.cert)
			asked, err := k8sReissue(context.Background(), f.env(), "ns", "c", "aerolvm root renew: why")
			if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if err == nil && (asked.rev != 4 || asked.ours != tc.ours || asked.ns != "ns" || asked.name != "c") {
				t.Fatalf("asked = %+v; want revision 4, ours %v", asked, tc.ours)
			}
			patches := callsWith(f.record(), "-n ns patch certificates.cert-manager.io c --subresource=status --type=merge -p ")
			if tc.others < 0 {
				if len(patches) != 0 {
					t.Fatalf("patched:\n%s", strings.Join(patches, "\n"))
				}
				return
			}
			if len(patches) != 1 {
				t.Fatalf("patches:\n%s", strings.Join(patches, "\n"))
			}
			_, body, _ := strings.Cut(patches[0], " -p ")
			var p struct {
				Metadata struct {
					ResourceVersion string `json:"resourceVersion"`
				} `json:"metadata"`
				Status struct {
					Conditions []map[string]string `json:"conditions"`
				} `json:"status"`
			}
			if err := json.Unmarshal([]byte(body), &p); err != nil {
				t.Fatalf("%v: %s", err, body)
			}
			issuing, others := 0, 0
			for _, c := range p.Status.Conditions {
				if c["type"] != "Issuing" {
					others++
					continue
				}
				issuing++
				if c["status"] != "True" || c["reason"] != "ManuallyTriggered" || c["message"] != "aerolvm root renew: why" {
					t.Errorf("Issuing = %v", c)
				}
			}
			if issuing != 1 || others != tc.others || p.Metadata.ResourceVersion != "7" {
				t.Fatalf("Issuing entries %d, others %d (want %d), resourceVersion %q: %s", issuing, others, tc.others, p.Metadata.ResourceVersion, body)
			}
		})
	}
	t.Run("the write fails", func(t *testing.T) {
		f := newInstFake(t)
		f.set(get, cmCertJSON("Never"))
		env := f.env()
		inner := env.kubectl
		env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
			if strings.Contains(strings.Join(args, " "), " patch ") {
				return nil, errors.New("the object has been modified")
			}
			return inner(ctx, args...)
		}
		if _, err := k8sReissue(context.Background(), env, "ns", "c", "why"); err == nil || !strings.Contains(err.Error(), "asking cert-manager to issue Certificate ns/c again: the object has been modified") {
			t.Fatalf("err %v", err)
		}
	})
}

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
		f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root -o json", cmCertJSON("Never", "Ready=True"))
		// The first read finds the old root, the wait's first look too,
		// then cert-manager's new copy.
		f.set(rootCrtGet, oldB64, oldB64, next)
		f.set(dpCAGet, oldB64, next)
		// No request listed yet at the look in between: nothing to approve.
		f.set(crListGet, `{"items":[]}`)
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

	// A root Certificate that would get a new key when issued again:
	// renew stops before it asks, and nothing moves.
	f = setup(renewedB64)
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root -o json", cmCertJSON("", "Ready=True"))
	if _, _, err := rootRenew(t, f, false); err == nil || !strings.Contains(err.Error(), "does not keep its key") {
		t.Fatalf("a root Certificate without rotationPolicy Never: %v", err)
	}
	if rec := f.record(); strings.Contains(rec, "--subresource=status") || strings.Contains(rec, "patch configmap") {
		t.Fatalf("asked or moved something for a root that would get a new key:\n%s", rec)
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

// A root cert-manager made: renew approves the root's own
// CertificateRequest (revision 4, from ClusterIssuer aerolvm-selfsigned,
// on the root's key) only when it asks for the root's own name. One for
// another name, on the same key, stops renew with the command that
// approves it, and nothing is approved.
func TestK8sRootRenewApprovesTheRootsRequest(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, oldB64 := cmRoot(t, key, 1, instNow.Add(-7*365*24*time.Hour), 10*365*24*time.Hour)
	_, renewedB64 := cmRoot(t, key, 2, instNow.Add(-time.Minute), 10*365*24*time.Hour)
	rootReq := func(cn string) string {
		return cmRequestNamed(t, key, cn, func(m map[string]any) {
			md := m["metadata"].(map[string]any)
			md["name"] = "aerolvm-root-4"
			md["annotations"] = map[string]any{"cert-manager.io/certificate-name": k8sRootCertificate, "cert-manager.io/certificate-revision": "4"}
			md["ownerReferences"] = []any{map[string]any{"kind": "Certificate", "name": k8sRootCertificate}}
			m["spec"].(map[string]any)["issuerRef"] = map[string]any{"name": "aerolvm-selfsigned", "kind": "ClusterIssuer"}
		})
	}
	const approve = "-n cert-manager patch certificaterequest aerolvm-root-4 --subresource=status --type=merge -p "
	for _, tc := range []struct {
		name, cn, want string
	}{
		{name: "the root's own name", cn: "AerolVM k3s-lab root"},
		{name: "another name", cn: "someone else's root", want: `asks for another name ("CN=someone else's root") than the CA's`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
			f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager","cell-name":"k3s-lab"}}`)
			f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "certificate.cert-manager.io/aerolvm-root")
			f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root -o json", cmCertJSON("Never", "Ready=True"))
			f.set(rootCrtGet, oldB64, oldB64, renewedB64)
			f.set(dpCAGet, oldB64, renewedB64)
			f.set(crListGet, rootReq(tc.cn))
			f.set(cmDeployGet, `{"items":[]}`)
			_, notes, err := rootRenew(t, f, false)
			approvals := callsWith(f.record(), approve)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("%v\n%s", err, notes)
				}
				if len(approvals) != 1 || !strings.Contains(approvals[0], `"resourceVersion":"55"`) || !strings.Contains(notes, "approved CertificateRequest cert-manager/aerolvm-root-4") {
					t.Fatalf("the root's request was not approved once:\n%s\nnotes:\n%s", strings.Join(approvals, "\n"), notes)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "cmctl approve -n cert-manager aerolvm-root-4") {
				t.Fatalf("err %v, want %q and the command", err, tc.want)
			}
			if len(approvals) != 0 {
				t.Fatalf("approved a request for another name:\n%s", strings.Join(approvals, "\n"))
			}
			if _, wrote := f.secrets[k8sChainSecret]; wrote {
				t.Fatal("the chain Secret was written")
			}
		})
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
	// It has no previous end of its own (old is the renewed copy): it
	// writes none over the one the record may hold.
	if p := callsWith(rec, "patch configmap"); len(p) != 1 || strings.Contains(p[0], "root-previous-not-after") {
		t.Fatalf("a run that found the root renewed wrote a previous end:\n%s", strings.Join(p, "\n"))
	}
	if !strings.Contains(notes, "not signed again") || !strings.Contains(notes, "already carries the renewed root") {
		t.Errorf("notes:\n%s", notes)
	}
	noKey(t, keyPEM, rec, out, notes)
	out, _, err = rootRenew(t, f, true)
	if err != nil || !strings.Contains(out, "it was signed within the last day: would not sign it again") {
		t.Fatalf("dry run of a fresh root: %v\n%s", err, out)
	}

	// The record names this copy already (the run that renewed it wrote
	// it, then a later step stopped): how and when it was renewed stay.
	fresh, _ := x509.ParseCertificate(der)
	f, _, _, _ = rootRenewFake(t, 200*24*time.Hour)
	f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager","root":"aerolvm-install","cell-name":"k3s-lab","root-renewed-how":"re-signed","root-previous-not-after":"2027-01-01T00:00:00Z","root-not-after":"`+fresh.NotAfter.UTC().Format(time.RFC3339)+`"}}`)
	f.set(rootCrtGet, freshB64)
	f.set(dpCAGet, freshB64)
	if _, notes, err := rootRenew(t, f, false); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if p := callsWith(f.record(), "patch configmap"); len(p) != 1 || strings.Contains(p[0], "root-renewed-how") || strings.Contains(p[0], "root-previous-not-after") || strings.Contains(p[0], "root-renewed-at") {
		t.Fatalf("a re-run overwrote the record of the renewal it found:\n%s", strings.Join(p, "\n"))
	}
}

// A renewal keeps the root's own limits, whatever today's template says
// (k8sRootCert: path length 1, three key usages, no name limits): a root
// an older install made with path length 2, cert signing only, an
// extended key usage, name limits and its own key id is signed again with
// each of them, byte for byte. Only the serial and the dates move, so a
// running node takes it (subcawire.SameLimits).
func TestK8sRootRenewKeepsTheRootsLimits(t *testing.T) {
	f, key, _, keyPEM := rootRenewFake(t, 200*24*time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "AerolVM k3s-lab root", Organization: []string{"an older install"}},
		NotBefore: instNow.Add(-9 * 365 * 24 * time.Hour), NotAfter: instNow.Add(200 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 2,
		KeyUsage:            x509.KeyUsageCertSign,
		ExtKeyUsage:         []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		PermittedDNSDomains: []string{"cell.example"},
		SubjectKeyId:        []byte{9, 9, 9, 9},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := x509.ParseCertificate(der)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	var m map[string]any
	_ = json.Unmarshal(k8sRootSecretDoc("cert-manager", "", certPEM, keyPEM), &m)
	m["metadata"].(map[string]any)["resourceVersion"] = "4711"
	whole, _ := json.Marshal(m)
	f.set("-n cert-manager get secret aerolvm-root-ca -o json", string(whole))
	f.set(rootCrtGet, base64.StdEncoding.EncodeToString(certPEM))
	f.set(dpCAGet, base64.StdEncoding.EncodeToString(certPEM), "!ROOT-CA-B64")
	if _, notes, err := rootRenew(t, f, false); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	d := parseRootDoc(t, f)
	certs, err := k8sPEMCerts(d.Data["tls.crt"])
	if err != nil || len(certs) != 1 {
		t.Fatalf("the renewed root: %v", err)
	}
	fresh := certs[0]
	if err := subcawire.SameLimits(old, fresh); err != nil {
		t.Fatalf("the renewal changed the root's limits: %v", err)
	}
	if fresh.MaxPathLen != 2 || fresh.KeyUsage != x509.KeyUsageCertSign || len(fresh.ExtKeyUsage) != 2 || !slices.Equal(fresh.PermittedDNSDomains, []string{"cell.example"}) ||
		!bytes.Equal(fresh.SubjectKeyId, old.SubjectKeyId) || !bytes.Equal(fresh.RawSubject, old.RawSubject) {
		t.Fatalf("the renewal is not the old root with new dates: %+v", fresh)
	}
	if fresh.SerialNumber.Cmp(old.SerialNumber) == 0 || !fresh.NotAfter.After(old.NotAfter) {
		t.Fatal("the renewal did not move the serial and the end")
	}
}

// cert-manager's path has the same backstop: a root it issued again on the
// same key with other limits (narrower here, so a renewal by
// CheckAnchorCopy) stops renew before anything else moves.
func TestK8sRootRenewCertManagerRootWithOtherLimits(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, oldB64 := cmRoot(t, key, 1, instNow.Add(-7*365*24*time.Hour), 10*365*24*time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "AerolVM k3s-lab root"},
		NotBefore: instNow.Add(-time.Minute), NotAfter: instNow.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	narrowB64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
	f.set(unMarkerGet, `{"data":{"cas":"new","ca-namespace":"cert-manager","cell-name":"k3s-lab"}}`)
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root --ignore-not-found -o name", "certificate.cert-manager.io/aerolvm-root")
	f.set("-n cert-manager get certificates.cert-manager.io aerolvm-root -o json", cmCertJSON("Never", "Ready=True"))
	f.set(rootCrtGet, oldB64, oldB64, narrowB64)
	f.set(crListGet, `{"items":[]}`)
	if _, _, err := rootRenew(t, f, false); err == nil || !strings.Contains(err.Error(), "does not keep the old one's limits") {
		t.Fatalf("a renewed root with other limits: %v", err)
	}
	if rec := f.record(); strings.Contains(rec, "aerolvm-data-plane-ca --subresource") || strings.Contains(rec, "patch configmap") {
		t.Fatalf("moved something after a root with other limits:\n%s", rec)
	}
}

// The dry run says when to renew: with less than two years left (here
// about one and a half), and not with more (about two and a half).
func TestK8sRootRenewDryRunSaysWhenToRenew(t *testing.T) {
	for _, tc := range []struct {
		left time.Duration
		want bool
	}{{550 * 24 * time.Hour, true}, {900 * 24 * time.Hour, false}} {
		f, _, _, _ := rootRenewFake(t, tc.left)
		out, _, err := rootRenew(t, f, true)
		if err != nil || strings.Contains(out, "less than 2 years left: renew it now") != tc.want {
			t.Fatalf("%d days left: %v; says renew now %v, want %v\n%s", int(tc.left.Hours()/24), err, !tc.want, tc.want, out)
		}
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
	// The wait ends on the renewed copy's bytes, not on its key: another
	// copy of the root on the same key is not the one renew wrote.
	t.Run("a ca.crt that moves to another copy on the same key", func(t *testing.T) {
		f, key, _, _ := rootRenewFake(t, 200*24*time.Hour)
		// It ends later than the renewed one: a wait by date, or by key,
		// would take it.
		der, err := k8sRootCert(key, nil, "k3s-lab", instNow.Add(48*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		f.set(dpCAGet, f.answers[dpCAGet][0], base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
		if _, _, err := rootRenew(t, f, false); err == nil || !strings.Contains(err.Error(), "waiting for the data-plane CA") {
			t.Fatalf("err %v; want the wait to go on past another copy", err)
		}
	})
	t.Run("already issuing", func(t *testing.T) {
		f, _, _, _ := rootRenewFake(t, 200*24*time.Hour)
		f.set(dpIssuingGet, cmCertJSON("Never", "Ready=True", "Issuing=True"))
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
