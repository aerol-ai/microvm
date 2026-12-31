package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// preflightKube is a fake kubectl for preflight: each answer by its
// arguments, joined by spaces. An answer that starts with "!" is that
// error; a call with no answer fails as kubectl does for a missing object.
type preflightKube map[string]string

func (f preflightKube) run(_ context.Context, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	out, ok := f[key]
	switch {
	case !ok:
		return nil, fmt.Errorf("kubectl %s: Error from server (NotFound): not found", key)
	case strings.HasPrefix(out, "!"):
		return nil, errors.New(out[1:])
	}
	return []byte(out), nil
}

func pfSecret(name string) string {
	return "get secret " + name + " -n aerolvm -o " + k8sSecretKeysTemplate
}

// kubectl's go-template output is Go's text/template, so the template
// runs here on a Secret: it prints the key names and never a value. The
// fake kubectl above answers by the template's text, so only this test
// would see a template that printed a value.
func TestK8sSecretKeysTemplatePrintsOnlyNames(t *testing.T) {
	const value = "c2VjcmV0LXZhbHVl"
	tmpl, ok := strings.CutPrefix(k8sSecretKeysTemplate, "go-template=")
	if !ok {
		t.Fatalf("k8sSecretKeysTemplate %q is not a go-template", k8sSecretKeysTemplate)
	}
	var out bytes.Buffer
	secret := map[string]any{"data": map[string]any{"VAULT_TOKEN": value, "SB_SECRET_PROVIDER": value}}
	if err := template.Must(template.New("k").Parse(tmpl)).Execute(&out, secret); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, value) || got != "SB_SECRET_PROVIDER\nVAULT_TOKEN\n" {
		t.Fatalf("the template printed %q, want the key names only", got)
	}
}

func pfClusterIssuer(name string) string {
	return "get clusterissuers.cert-manager.io " + name + " -o json"
}

func pfIssuer(spec string, ready bool) string {
	status := "False"
	if ready {
		status = "True"
	}
	return `{"spec":` + spec + `,"status":{"conditions":[{"type":"Ready","status":"` + status + `","message":"secret ca-key not found"}]}}`
}

// pfRemote is a remote cell, as the chart renders one: the default
// install mode, an edge from an issuer of yours, an external CA, and the
// sub-CA issuer bank-root.
const pfRemote = `
apiVersion: aerolvm.io/v1
kind: AerolCluster
metadata:
  name: cell-b
spec:
  servers: {count: 0}
  zones: [zone-a]
  orchestrator:
    remote:
      apiURL: https://api.a.example
      joinURL: https://join.a.example:443
      endpoints: ["link.a.example:443"]
      enrollmentSecret: {name: enroll}
      caBundleSecret: {name: bundle}
      dataRing:
        wrappedKeySecret: {name: ring}
        keyStoreSecret: {name: keystore}
        provider: awskms
      subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}
  edge: {domain: byoc.example, tlsSecret: cell-b-edge-tls}
  security:
    externalCA:
      issuerRef: {kind: ClusterIssuer, name: data-plane-ca}
---
# a comment-only document
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: cell-b-edge}
spec:
  secretName: cell-b-edge-tls
  issuerRef: {name: edge-ca, kind: ClusterIssuer, group: cert-manager.io}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cell-b-operator
  labels: {app.kubernetes.io/component: operator}
spec:
  template:
    spec:
      serviceAccountName: cell-b-operator
`

const pfAPIResources = `certificaterequests   cr,crs   cert-manager.io/v1   true   CertificateRequest
certificates   cert,certs   cert-manager.io/v1   true   Certificate
clusterissuers   cert-manager.io/v1   false   ClusterIssuer
issuers   cert-manager.io/v1   true   Issuer
statefulsets   sts   apps/v1   true   StatefulSet
validatingadmissionpolicies   admissionregistration.k8s.io/v1   false   ValidatingAdmissionPolicy
`

const pfOperatorSA = "system:serviceaccount:aerolvm:cell-b-operator"

// pfGood is a cluster where every row for pfRemote passes, but the
// sub-CA issuer's path length (cert-manager's CA issuer), which warns.
func pfGood() preflightKube {
	return preflightKube{
		"version -o json":            `{"serverVersion":{"major":"1","minor":"31","gitVersion":"v1.31.2"}}`,
		"api-resources --no-headers": pfAPIResources,
		"get validatingwebhookconfigurations -o json": `{"items":[{"webhooks":[{"clientConfig":{"service":{"namespace":"cert-manager","name":"cert-manager-webhook"}},
			"rules":[{"apiGroups":["cert-manager.io","acme.cert-manager.io"]}]}]}]}`,
		"get endpointslices -n cert-manager -l kubernetes.io/service-name=cert-manager-webhook -o json": `{"items":[{"endpoints":[{"conditions":{"ready":true}},{"conditions":{}}]}]}`,
		pfSecret("ring"):                 "wrapped\n",
		pfSecret("keystore"):             "AWS_REGION\nSB_SECRET_AWS_KMS_KEY_ID\nSB_SECRET_PROVIDER\n",
		pfSecret("enroll"):               "token\n",
		pfSecret("bundle"):               "ca.crt\n",
		pfClusterIssuer("edge-ca"):       pfIssuer(`{"acme":{}}`, true),
		pfClusterIssuer("data-plane-ca"): pfIssuer(`{"ca":{"secretName":"dp"}}`, true),
		pfClusterIssuer("bank-root"):     pfIssuer(`{"ca":{"secretName":"root"}}`, true),
		pfCASecret("dp", "tls"):          pfB64(pfCA("data plane", nil, false)),
		pfCASecret("dp", "ca"):           "",
		pfCASecret("root", "tls"):        pfB64(pfCA("bank root", nil, false)),
		pfCASecret("root", "ca"):         "",
		// As cert-manager's own chart writes it: the cluster resource
		// namespace is $(POD_NAMESPACE), from a fieldRef.
		"get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json": pfCertManager,
		"get certificaterequestpolicies.policy.cert-manager.io -o json": `{"items":[
			{"metadata":{"name":"sub-ca"},"spec":{"allowed":{"isCA":true},"selector":{"issuerRef":{"name":"bank-root","kind":"ClusterIssuer","group":"cert-manager.io"}}}},
			{"metadata":{"name":"nodes"},"spec":{"allowed":{"dnsNames":{"values":["*"]}},"selector":{"issuerRef":{"name":"*"}}}},
			{"metadata":{"name":"other-issuer"},"spec":{"allowed":{"isCA":true},"selector":{"issuerRef":{"name":"edge-*"}}}}]}`,
		"get clusterroles -o json": `{"items":[
			{"metadata":{"name":"sub-ca-use"},"rules":[{"apiGroups":["policy.cert-manager.io"],"resources":["certificaterequestpolicies"],"verbs":["use"],"resourceNames":["sub-ca"]}]},
			{"metadata":{"name":"nodes-use"},"rules":[{"apiGroups":["policy.cert-manager.io"],"resources":["certificaterequestpolicies"],"verbs":["use"],"resourceNames":["nodes"]}]},
			{"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`,
		"get roles -A -o json": `{"items":[]}`,
		"get clusterrolebindings -o json": `{"items":[
			{"metadata":{"name":"sub-ca-use"},"roleRef":{"kind":"ClusterRole","name":"sub-ca-use"},"subjects":[{"kind":"ServiceAccount","name":"cell-b-operator","namespace":"aerolvm"}]},
			{"metadata":{"name":"nodes-use"},"roleRef":{"kind":"ClusterRole","name":"nodes-use"},"subjects":[{"kind":"ServiceAccount","name":"cert-manager","namespace":"cert-manager"}]},
			{"metadata":{"name":"admins"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:masters"}]}]}`,
		"get rolebindings -A -o json": `{"items":[]}`,
		"get nodes -o json":           pfNodes,
	}
}

// pfNodes is one node in pfRemote's zone.
const pfNodes = `{"items":[{"metadata":{"name":"node-a","labels":{"topology.kubernetes.io/zone":"zone-a"}},
	"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"memory":"31Gi"}}}]}`

// pfPinDataPlane puts the CAs' keys on security.externalCA.rolePins.dataPlane.
func pfPinDataPlane(f *pfFixture, cas ...*pfKeyedCA) {
	var pins []string
	for _, c := range cas {
		pins = append(pins, `"`+subcawire.KeyHash(c.cert.RawSubjectPublicKeyInfo)+`"`)
	}
	const ref = "      issuerRef: {kind: ClusterIssuer, name: data-plane-ca}\n"
	f.render = strings.Replace(f.render, ref, ref+"      rolePins: {dataPlane: ["+strings.Join(pins, ", ")+"]}\n", 1)
}

// pfSubCAOn makes subCAIssuerRef ClusterIssuer other-root, a CA issuer on
// Secret secret.
func pfSubCAOn(secret string) func(*testing.T, *pfFixture) {
	return func(_ *testing.T, f *pfFixture) {
		f.render = strings.Replace(f.render, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {kind: ClusterIssuer, name: other-root}", 1)
		f.kube[pfClusterIssuer("other-root")] = pfIssuer(`{"ca":{"secretName":"`+secret+`"}}`, true)
	}
}

// pfSwap changes old to new in the rendered values. It fails when old is
// not there, so a fixture that moved cannot turn a row into a no-op.
func pfSwap(t *testing.T, f *pfFixture, old, new string) {
	t.Helper()
	if !strings.Contains(f.render, old) {
		t.Fatalf("no %q in the rendered values", old)
	}
	f.render = strings.Replace(f.render, old, new, 1)
}

// pfMoveCAs changes old to new in cert-manager's controller Deployment,
// and moves the CA issuers' Secrets from cert-manager to namespace to
// (nowhere when to is "").
func pfMoveCAs(old, new, to string) func(*testing.T, *pfFixture) {
	return func(t *testing.T, f *pfFixture) {
		key := "get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"
		if !strings.Contains(f.kube[key], old) {
			t.Fatalf("no %q in the cert-manager fixture", old)
		}
		f.kube[key] = strings.Replace(f.kube[key], old, new, 1)
		for _, n := range []string{"dp", "root"} {
			for _, k := range []string{"tls", "ca"} {
				if to != "" {
					f.kube[strings.Replace(pfCASecret(n, k), "-n cert-manager", "-n "+to, 1)] = f.kube[pfCASecret(n, k)]
				}
				delete(f.kube, pfCASecret(n, k))
			}
		}
	}
}

// pfCertManager is cert-manager's controller Deployment as its v1.21 chart
// makes it, the part preflight reads.
const pfCertManager = `{"items":[{"metadata":{"namespace":"cert-manager"},"spec":{"template":{"spec":{"serviceAccountName":"cert-manager","containers":[{
  "args":["--v=2","--cluster-resource-namespace=$(POD_NAMESPACE)","--leader-election-namespace=kube-system","--controllers=*,-certificaterequests-approver"],
  "env":[{"name":"POD_NAMESPACE","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.namespace"}}}]}]}}}}]}`

// pfCASecret is the kubectl call that reads key (tls or ca) of a CA
// issuer's Secret in cert-manager's namespace.
func pfCASecret(name, key string) string {
	return "get secret " + name + " -n cert-manager -o jsonpath={.data." + key + `\.crt}`
}

// pfCA is a CA certificate signed by parent (nil: self-signed), with name
// limits when limits is set. It panics on a crypto error, so pfGood can
// call it.
func pfCA(name string, parent *pfKeyedCA, limits bool) *pfKeyedCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if limits {
		tmpl.PermittedDNSDomains = []string{"bank.example"}
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &pfKeyedCA{cert: c, key: key}
}

// pfOddRoot is a CA named name whose issuer is issuer. ownKey: its own
// key signs it, else another key does. Each case fails one half of a
// root (its issuer is its subject; its own key signs it).
func pfOddRoot(name, issuer string, ownKey bool) *pfKeyedCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signKey := key
	if !ownKey {
		if signKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: issuer}, PublicKey: &signKey.PublicKey}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signKey)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &pfKeyedCA{cert: c, key: key}
}

// pfRenamed is a self-signed CA named name on ca's key.
func pfRenamed(ca *pfKeyedCA, name string) *pfKeyedCA {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.key.PublicKey, ca.key)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &pfKeyedCA{cert: c, key: ca.key}
}

// pfCrossSigned is one CA, named name with one key, signed by each parent
// in turn: a cross-signed CA, one certificate per parent.
func pfCrossSigned(name string, parents ...*pfKeyedCA) []*pfKeyedCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	var out []*pfKeyedCA
	for i, p := range parents {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
		if err != nil {
			panic(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		out = append(out, &pfKeyedCA{cert: c, key: key})
	}
	return out
}

type pfKeyedCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// pfB64 is the CAs as kubectl's jsonpath prints a Secret's PEM key.
func pfB64(cas ...*pfKeyedCA) string {
	var b bytes.Buffer
	for _, c := range cas {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

type pfFixture struct {
	kube   preflightKube
	render string
	helm   error
	o      k8sPreflightOptions
	// helmArgs is the last helm call's arguments.
	helmArgs []string
	// calls is every kubectl call, its arguments joined by spaces.
	mu    sync.Mutex
	calls []string
}

func newPF() *pfFixture {
	return &pfFixture{kube: pfGood(), render: pfRemote, o: k8sPreflightOptions{namespace: "aerolvm", release: "aerolvm", chart: k8sPreflightChart, noProbes: true}}
}

func (f *pfFixture) env() k8sEnv {
	kubectl := func(ctx context.Context, args ...string) ([]byte, error) {
		f.mu.Lock()
		f.calls = append(f.calls, strings.Join(args, " "))
		f.mu.Unlock()
		return f.kube.run(ctx, args...)
	}
	return k8sEnv{kubectl: kubectl, helm: func(_ context.Context, args ...string) ([]byte, error) {
		f.helmArgs = args
		if f.helm != nil {
			return nil, f.helm
		}
		return []byte(f.render), nil
	}}
}

func (f *pfFixture) run() []k8sCheck {
	return k8sPreflight(context.Background(), f.env(), f.o)
}

func pfRow(checks []k8sCheck, name string) *k8sCheck {
	for i := range checks {
		if checks[i].Name == name {
			return &checks[i]
		}
	}
	return nil
}

func pfNames(checks []k8sCheck) []string {
	var out []string
	for _, c := range checks {
		out = append(out, c.Result+" "+c.Name)
	}
	return out
}

// pfRootCA is a root CA certificate with path length n (-1: none).
func pfRootCA(t *testing.T, n int) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), MaxPathLen: n, MaxPathLenZero: n == 0}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestK8sPreflightRemoteCellPasses(t *testing.T) {
	f := newPF()
	checks := f.run()
	want := []string{
		"pass " + k8sPreVersion, "pass " + k8sPreRender, "pass " + k8sPreCertManager, "pass " + k8sPreKeyStore, "pass " + k8sPreSecrets,
		"pass " + k8sPreEdgeCert, "pass " + k8sPreDataPlaneCA, "warn " + k8sPreSubCA, "pass " + k8sPreSubCAUse, "pass " + k8sPreZones, "info " + k8sPreRegistry,
		// --no-probes: the NetworkPolicy probe does not run, and says so.
		"skip " + k8sRuleNetpol,
	}
	if got := pfNames(checks); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range checks {
		if c.Result == k8sFail || c.Detail == "" {
			t.Errorf("%+v", c)
		}
	}
	if d := pfRow(checks, k8sPreRender).Detail; d != "3 objects; cluster mode, remote cell" {
		t.Errorf("render detail %q", d)
	}
	if d := pfRow(checks, k8sPreSubCAUse).Detail; !strings.Contains(d, "only "+pfOperatorSA+" may use CertificateRequestPolicy sub-ca") {
		t.Errorf("sub-CA use detail %q", d)
	}
	if d := pfRow(checks, k8sPreCertManager).Detail; d != "webhook cert-manager/cert-manager-webhook, 2 ready endpoint(s)" {
		t.Errorf("cert-manager detail %q", d)
	}
	// helm renders the release with the cluster's version and every kind
	// it serves, so the chart's live guards run.
	args := strings.Join(f.helmArgs, " ")
	for _, part := range []string{"template aerolvm " + k8sPreflightChart + " --namespace aerolvm", "--kube-version v1.31.2",
		"admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy", "apps/v1/StatefulSet", "cert-manager.io/v1,"} {
		if !strings.Contains(args, part) {
			t.Errorf("helm args %q lack %q", args, part)
		}
	}
}

// Each row's red results, one cause each: a fake that breaks one thing,
// the row it must turn, and the words its fix must say.
func TestK8sPreflightRows(t *testing.T) {
	ca := func(n int) func(*testing.T, *pfFixture) {
		return func(t *testing.T, f *pfFixture) { f.o.rootCA = pfRootCA(t, n) }
	}
	set := func(key, value string) func(*testing.T, *pfFixture) {
		return func(_ *testing.T, f *pfFixture) { f.kube[key] = value }
	}
	render := func(old, repl string) func(*testing.T, *pfFixture) {
		return func(t *testing.T, f *pfFixture) {
			if !strings.Contains(f.render, old) {
				t.Fatalf("the render has no %q", old)
			}
			f.render = strings.Replace(f.render, old, repl, 1)
		}
	}
	pca := func(template string) func(*testing.T, *pfFixture) {
		return func(t *testing.T, f *pfFixture) {
			render("{kind: ClusterIssuer, name: bank-root}", "{kind: AWSPCAClusterIssuer, name: pca-root}")(t, f)
			spec := `{"arn":"arn:aws:acm-pca:eu-west-1:1:certificate-authority/x"}`
			if template != "" {
				spec = `{"pcaTemplate":{"defaultTemplateName":"` + template + `"}}`
			}
			f.kube["get awspcaclusterissuers.awspca.cert-manager.io pca-root -o json"] = pfIssuer(spec, true)
		}
	}
	cases := []struct {
		name   string
		break_ func(*testing.T, *pfFixture)
		row    string
		result string
		detail string
	}{
		{"old Kubernetes", set("version -o json", `{"serverVersion":{"major":"1","minor":"29","gitVersion":"v1.29.4"}}`),
			k8sPreVersion, k8sFail, "Kubernetes 1.29 (v1.29.4); AerolVM needs 1.30 or later"},
		{"managed minor with a plus", set("version -o json", `{"serverVersion":{"major":"1","minor":"30+","gitVersion":"v1.30.1-eks-1"}}`),
			k8sPreVersion, k8sPass, "v1.30.1-eks-1"},
		{"no server", set("version -o json", `{"clientVersion":{}}`), k8sPreVersion, k8sFail, "check that your kubeconfig reaches the cluster"},
		{"kubectl fails", set("version -o json", "!kubectl version: connection refused"), k8sPreVersion, k8sFail, "connection refused"},
		{"api list partly fails", set("api-resources --no-headers", "!kubectl api-resources: metrics.k8s.io/v1beta1: the server is currently unable to handle the request"),
			k8sPreRender, k8sWarn, "the chart's checks against the API the cluster serves did not run"},
		{"api list fails: cert-manager unknown", set("api-resources --no-headers", "!boom"), k8sPreCertManager, k8sWarn, "could not list the API"},
		{"chart guard", func(_ *testing.T, f *pfFixture) {
			f.helm = errors.New("helm template: Error: execution error at (aerolvm/templates/cluster.yaml:53:4): cluster.orchestrator.remote.dataRing.provider pkcs11 is not supported by the operator yet: use awskms or vault")
		}, k8sPreRender, k8sFail, "^cluster.orchestrator.remote.dataRing.provider pkcs11 is not supported by the operator yet: use awskms or vault$"},
		{"helm missing", func(_ *testing.T, f *pfFixture) { f.helm = errors.New("helm is not installed") }, k8sPreRender, k8sFail, "^helm is not installed$"},
		{"bad render", render("kind: Deployment", "kind: [Deployment"), k8sPreRender, k8sFail, "helm template output"},
		{"no cert-manager", set("api-resources --no-headers", "statefulsets   sts   apps/v1   true   StatefulSet\n"),
			k8sPreCertManager, k8sFail, "cert-manager is not installed: the API has no cert-manager.io/v1 Certificate, CertificateRequest, Issuer, ClusterIssuer"},
		{"no webhook", set("get validatingwebhookconfigurations -o json", `{"items":[{"webhooks":[{"clientConfig":{"service":{"namespace":"x","name":"y"}},"rules":[{"apiGroups":["apps"]}]}]}]}`),
			k8sPreCertManager, k8sFail, "cert-manager's webhook is not installed"},
		{"webhook down", set("get endpointslices -n cert-manager -l kubernetes.io/service-name=cert-manager-webhook -o json", `{"items":[{"endpoints":[{"conditions":{"ready":false}}]}]}`),
			k8sPreCertManager, k8sFail, "has no ready endpoint"},
		{"no wrapped key", set(pfSecret("ring"), "other\n"), k8sPreKeyStore, k8sFail, "secret aerolvm/ring has no key wrapped (run `sandboxd key wrap --generate --seed`"},
		{"no key store", set(pfSecret("keystore"), "!Error from server (NotFound): secrets \"keystore\" not found"), k8sPreKeyStore, k8sFail, "secret aerolvm/keystore not found: make it before you install"},
		{"key store holds a credential", set(pfSecret("keystore"), "AWS_SECRET_ACCESS_KEY\nSB_SECRET_AWS_KMS_KEY_ID\nSB_SECRET_PROVIDER\nVAULT_TOKEN\n"),
			k8sPreKeyStore, k8sFail, "has AWS_SECRET_ACCESS_KEY: a credential, which the operator refuses"},
		{"key store holds a token", set(pfSecret("keystore"), "SB_SECRET_AWS_KMS_KEY_ID\nSB_SECRET_PROVIDER\nVAULT_TOKEN\n"),
			k8sPreKeyStore, k8sFail, "has VAULT_TOKEN: only SB_SECRET_* and AWS_* settings go here"},
		{"key store asks for pkcs11", set(pfSecret("keystore"), "SB_SECRET_AWS_KMS_KEY_ID\nSB_SECRET_PKCS11_MODULE\nSB_SECRET_PROVIDER\n"),
			k8sPreKeyStore, k8sFail, "pkcs11 is not supported on a remote cell yet"},
		{"no provider setting", set(pfSecret("keystore"), "SB_SECRET_AWS_KMS_KEY_ID\n"), k8sPreKeyStore, k8sFail, "has no SB_SECRET_PROVIDER (provider awskms)"},
		{"vault settings", func(t *testing.T, f *pfFixture) {
			render("provider: awskms", "provider: vault\n        vaultTokenSecret: {name: vault-token}")(t, f)
			f.kube[pfSecret("keystore")] = "SB_SECRET_PROVIDER\nSB_SECRET_VAULT_TOKEN_FILE\n"
		}, k8sPreKeyStore, k8sFail, "has no SB_SECRET_VAULT_ADDR (provider vault); secret aerolvm/keystore has SB_SECRET_VAULT_TOKEN_FILE: the operator sets it for dataRing.vaultTokenSecret; set one or the other; secret aerolvm/vault-token not found"},
		{"no enrollment token", set(pfSecret("enroll"), "tok\n"), k8sPreSecrets, k8sFail, "has no key token (an API token made on the orchestrator: aerolvm token create --role enrollment)"},
		{"no CA bundle key", set(pfSecret("bundle"), "tls.crt\n"), k8sPreSecrets, k8sFail, "secret aerolvm/bundle has no key ca.crt"},
		{"edge issuer not ready", set(pfClusterIssuer("edge-ca"), pfIssuer(`{"acme":{}}`, false)), k8sPreEdgeCert, k8sFail, "ClusterIssuer edge-ca is not Ready: secret ca-key not found (edge.certManager.issuerRef)"},
		{"edge issuer missing", set(pfClusterIssuer("edge-ca"), "!Error from server (NotFound): clusterissuers.cert-manager.io \"edge-ca\" not found"),
			k8sPreEdgeCert, k8sFail, "ClusterIssuer edge-ca not found"},
		{"edge issuer with no condition", set(pfClusterIssuer("edge-ca"), `{"spec":{}}`), k8sPreEdgeCert, k8sFail, "it has no Ready condition yet"},
		{"data plane CA missing", set(pfClusterIssuer("data-plane-ca"), "!Error from server (NotFound): x"), k8sPreDataPlaneCA, k8sFail,
			"ClusterIssuer data-plane-ca not found: the operator gets each gateway's and worker's certificate from it"},
		{"sub-CA issuer not ready", set(pfClusterIssuer("bank-root"), pfIssuer(`{"ca":{}}`, false)), k8sPreSubCA, k8sFail, "ClusterIssuer bank-root is not Ready"},
		{"CA issuer and a root with path length 1", ca(1), k8sPreSubCA, k8sPass, "the CA that signs the sub-CA has path length 1 (--root-ca), so no CA can sit below the sub-CA"},
		{"CA issuer and a root with path length 0", ca(0), k8sPreSubCA, k8sFail, "it can sign no CA"},
		{"CA issuer and a root with no path length", ca(-1), k8sPreSubCA, k8sWarn, "drops the request's path length 0"},
		{"CA issuer and a root with path length 2", ca(2), k8sPreSubCA, k8sWarn, "--root-ca <that CA's certificate> checks it"},
		{"self-signed sub-CA issuer", set(pfClusterIssuer("bank-root"), pfIssuer(`{"selfSigned":{}}`, true)), k8sPreSubCA, k8sFail, "would not be under your root"},
		{"ACME sub-CA issuer", set(pfClusterIssuer("bank-root"), pfIssuer(`{"acme":{}}`, true)), k8sPreSubCA, k8sFail, "cannot sign a CA"},
		{"Vault sub-CA issuer", set(pfClusterIssuer("bank-root"), pfIssuer(`{"vault":{}}`, true)), k8sPreSubCA, k8sWarn, "Vault decides the sub-CA's path length"},
		{"other cert-manager issuer", set(pfClusterIssuer("bank-root"), pfIssuer(`{"venafi":{}}`, true)), k8sPreSubCA, k8sWarn, "cannot tell from here"},
		{"external issuer kind", func(t *testing.T, f *pfFixture) {
			render("{kind: ClusterIssuer, name: bank-root}", "{kind: StepClusterIssuer, name: step}")(t, f)
			f.kube["get stepclusterissuer step -o json"] = pfIssuer(`{}`, true)
		}, k8sPreSubCA, k8sWarn, "StepClusterIssuer step: cannot tell from here"},
		{"AWS PCA with its default template", pca(""), k8sPreSubCA, k8sFail,
			"signs a CA with template SubordinateCACertificate_PathLen0/V1, which takes only the subject and names from the request and sets no extended key usage"},
		// Preflight cannot read an AWS PCA's certificate: without --root-ca
		// its name limits go unchecked, so the row is no pass.
		{"AWS PCA, passthrough", pca(k8sPCAPassthrough), k8sPreSubCA, k8sWarn,
			"sets key usage digital signature, certificate sign and CRL sign whatever the request asks, so a renewal of a sub-CA without digital signature comes back wider, and a person signs it. Its CA's name limits were not checked: preflight reads the certificates of a cert-manager CA issuer's Secret only; --root-ca <the certificate of the CA that signs the sub-CA> checks them"},
		{"AWS PCA, passthrough, --root-ca", func(t *testing.T, f *pfFixture) {
			pca(k8sPCAPassthrough)(t, f)
			f.o.rootCA = pfRootCA(t, 1)
		}, k8sPreSubCA, k8sPass, "^AWSPCAClusterIssuer pca-root: template SubordinateCACertificate_PathLen0_CSRPassthrough/V1 gives path length 0 and keeps the request's extended key usage. It sets key usage digital signature, certificate sign and CRL sign whatever the request asks, so a renewal of a sub-CA without digital signature comes back wider, and a person signs it$"},
		{"AWS PCA, blank passthrough", pca("BlankSubordinateCACertificate_PathLen0_APICSRPassthrough/V1"), k8sPreSubCA, k8sWarn, "path length 0"},
		{"AWS PCA, path length 1", pca("SubordinateCACertificate_PathLen1_CSRPassthrough/V1"), k8sPreSubCA, k8sWarn, "gives the sub-CA path length 1"},
		{"AWS PCA, an end-entity template", pca("EndEntityCertificate/V1"), k8sPreSubCA, k8sFail,
			"which does not make a CA certificate: set spec.pcaTemplate.defaultTemplateName: SubordinateCACertificate_PathLen0_CSRPassthrough/V1"},
		{"namespaced sub-CA issuer", func(t *testing.T, f *pfFixture) {
			render("{kind: ClusterIssuer, name: bank-root}", "{kind: Issuer, name: ns-root}")(t, f)
			f.kube["get issuers.cert-manager.io ns-root -o json -n aerolvm"] = pfIssuer(`{"ca":{}}`, true)
		}, k8sPreSubCA, k8sWarn, "Issuer ns-root: cert-manager's CA issuer"},
		{"no sub-CA issuer", render("      subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}\n", ""), k8sPreSubCA, k8sInfo, "a person signs the orchestrator's sub-CA"},
		{"cert-manager approves everything", set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
			`{"items":[{"spec":{"template":{"spec":{"containers":[{"args":["--v=2"]}]}}}}]}`),
			k8sPreSubCAUse, k8sWarn, "cert-manager approves every CertificateRequest itself, so anyone who may create one for ClusterIssuer bank-root gets a CA under your root. Turn off cert-manager's own approval (disableAutoApproval: true"},
		// Another controller turned off is not the approver turned off.
		{"--controllers turns off another controller", set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json",
			`{"items":[{"spec":{"template":{"spec":{"containers":[{"args":["--controllers=*,-certificatesigningrequests-issuer-ca,-certificaterequests-approver-x"]}]}}}}]}`),
			k8sPreSubCAUse, k8sWarn, "cert-manager approves every CertificateRequest itself"},
		{"no cert-manager controller found", set("get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", `{"items":[]}`),
			k8sPreSubCAUse, k8sWarn, "found no cert-manager controller Deployment"},
		{"no approver-policy", set("get certificaterequestpolicies.policy.cert-manager.io -o json", "!error: the server doesn't have a resource type \"certificaterequestpolicies\""),
			k8sPreSubCAUse, k8sPass, "a person approves each one (cmctl approve)"},
		{"policies unreadable", set("get certificaterequestpolicies.policy.cert-manager.io -o json", "!forbidden"), k8sPreSubCAUse, k8sWarn, "forbidden. Turn off"},
		{"a user may use the CA policy too", set("get rolebindings -A -o json", `{"items":[
			{"metadata":{"name":"dev","namespace":"team-a"},"roleRef":{"kind":"ClusterRole","name":"sub-ca-use"},"subjects":[{"kind":"User","name":"alice"},{"kind":"ServiceAccount","name":"ci"}]}]}`),
			k8sPreSubCAUse, k8sWarn, "system:serviceaccount:team-a:ci, user alice may also use CertificateRequestPolicy sub-ca"},
		{"a role in a namespace", func(_ *testing.T, f *pfFixture) {
			f.kube["get roles -A -o json"] = `{"items":[{"metadata":{"name":"all-policies","namespace":"team-b"},"rules":[{"apiGroups":["policy.cert-manager.io"],"resources":["*"],"verbs":["*"]}]}]}`
			f.kube["get rolebindings -A -o json"] = `{"items":[{"metadata":{"name":"b","namespace":"team-b"},"roleRef":{"kind":"Role","name":"all-policies"},"subjects":[{"kind":"Group","name":"devs"}]}]}`
		}, k8sPreSubCAUse, k8sWarn, "group devs may also use"},
		{"RBAC unreadable", set("get clusterroles -o json", "!forbidden"), k8sPreSubCAUse, k8sWarn, "could not read who may use CertificateRequestPolicy sub-ca: forbidden"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPF()
			tc.break_(t, f)
			checks := f.run()
			c := pfRow(checks, tc.row)
			if c == nil {
				t.Fatalf("no row %q in %v", tc.row, pfNames(checks))
			}
			match := strings.Contains(c.Detail, tc.detail)
			if strings.HasPrefix(tc.detail, "^") {
				match = c.Detail == strings.Trim(tc.detail, "^$")
			}
			if c.Result != tc.result || !match {
				t.Fatalf("%s: %s %q, want %s with %q", tc.row, c.Result, c.Detail, tc.result, tc.detail)
			}
		})
	}
}

// pfToken turns f's cell into one installed from Aerol's console: a
// one-time token, an enrollment URL, the data-plane CA's chain in a
// Secret, and the data-plane pin only. It returns the chain.
func pfToken(t *testing.T, f *pfFixture) (root, dp *pfKeyedCA) {
	t.Helper()
	root = pfCA("bank root", nil, false)
	dp = pfCA("bank data plane", root, false)
	old := "      enrollmentSecret: {name: enroll}\n"
	if !strings.Contains(f.render, old) {
		t.Fatal("the render has no enrollmentSecret")
	}
	f.render = strings.Replace(f.render, old, "      enrollmentTokenSecret: {name: enroll-token}\n      enrollURL: https://enroll.aerol.example/\n      dataPlaneCASecret: {name: data-plane-chain}\n", 1)
	f.render = strings.Replace(f.render, "      issuerRef: {kind: ClusterIssuer, name: data-plane-ca}\n",
		"      issuerRef: {kind: ClusterIssuer, name: data-plane-ca}\n      rolePins: {dataPlane: [\""+subcawire.KeyHash(dp.cert.RawSubjectPublicKeyInfo)+"\"]}\n", 1)
	f.kube[pfSecret("enroll-token")] = "token\n"
	f.kube[`get secret data-plane-chain -n aerolvm -o jsonpath={.data.ca\.crt}`] = pfB64(dp, root)
	return root, dp
}

// A cell installed from Aerol's console: its Secrets are the token and
// the data-plane CA's chain, checked as the operator reads them before
// the sign-back.
func TestK8sPreflightTokenSecrets(t *testing.T) {
	chain := `get secret data-plane-chain -n aerolvm -o jsonpath={.data.ca\.crt}`
	cases := []struct {
		name   string
		break_ func(*testing.T, *pfFixture, *pfKeyedCA, *pfKeyedCA)
		result string
		detail string
	}{
		{"passes", func(*testing.T, *pfFixture, *pfKeyedCA, *pfKeyedCA) {}, k8sPass, "^enroll-token, data-plane-chain, bundle$"},
		{"no token", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) { f.kube[pfSecret("enroll-token")] = "other\n" }, k8sFail,
			"has no key token (the one-time enrollment token from Aerol's console)"},
		{"no chain Secret", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) { delete(f.kube, chain) }, k8sFail,
			"Secret data-plane-chain (orchestrator.remote.dataPlaneCASecret) is missing"},
		{"chain unreadable", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) { f.kube[chain] = "!forbidden" }, k8sFail,
			"cannot read Secret data-plane-chain (orchestrator.remote.dataPlaneCASecret): forbidden"},
		{"no ca.crt", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) { f.kube[chain] = "" }, k8sFail, "has no key ca.crt"},
		{"not base64", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) { f.kube[chain] = "%%%" }, k8sFail, "key ca.crt: illegal base64"},
		{"not PEM", func(_ *testing.T, f *pfFixture, _, _ *pfKeyedCA) {
			f.kube[chain] = base64.StdEncoding.EncodeToString([]byte("junk"))
		}, k8sFail, "key ca.crt:"},
		{"the CA alone", func(_ *testing.T, f *pfFixture, _, dp *pfKeyedCA) { f.kube[chain] = pfB64(dp) }, k8sFail,
			"holds 1 certificate; it needs your data-plane CA first and your root last"},
		{"root first", func(_ *testing.T, f *pfFixture, root, dp *pfKeyedCA) { f.kube[chain] = pfB64(root, dp) }, k8sFail,
			"the first certificate in Secret data-plane-chain (orchestrator.remote.dataPlaneCASecret) (\"CN=bank root\""},
		{"no root last", func(_ *testing.T, f *pfFixture, root, dp *pfKeyedCA) {
			f.kube[chain] = pfB64(dp, pfCA("bank intermediate", root, false))
		}, k8sFail, "(\"CN=bank intermediate\") is not a root (it is not self-signed): put your root last"},
		{"last signs itself under another name", func(_ *testing.T, f *pfFixture, _, dp *pfKeyedCA) {
			f.kube[chain] = pfB64(dp, pfOddRoot("bank odd root", "someone else", true))
		}, k8sFail, "(\"CN=bank odd root\") is not a root (it is not self-signed): put your root last"},
		{"last names itself, another key signs it", func(_ *testing.T, f *pfFixture, _, dp *pfKeyedCA) {
			f.kube[chain] = pfB64(dp, pfOddRoot("bank odd root", "bank odd root", false))
		}, k8sFail, "(\"CN=bank odd root\") is not a root (it is not self-signed): put your root last"},
		{"name limits", func(t *testing.T, f *pfFixture, root, _ *pfKeyedCA) {
			limited := pfCA("bank data plane", root, true)
			f.render = strings.Replace(f.render, "rolePins: {dataPlane: [", "rolePins: {dataPlane: [\""+subcawire.KeyHash(limited.cert.RawSubjectPublicKeyInfo)+"\", ", 1)
			f.kube[chain] = pfB64(limited, root)
		}, k8sFail, "\"CN=bank data plane\" in Secret data-plane-chain (orchestrator.remote.dataPlaneCASecret) carries name limits: Go refuses"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPF()
			root, dp := pfToken(t, f)
			tc.break_(t, f, root, dp)
			checks := f.run()
			c := pfRow(checks, k8sPreSecrets)
			if c == nil {
				t.Fatalf("no row in %v", pfNames(checks))
			}
			match := strings.Contains(c.Detail, tc.detail)
			if strings.HasPrefix(tc.detail, "^") {
				match = c.Detail == strings.Trim(tc.detail, "^$")
			}
			if c.Result != tc.result || !match {
				t.Fatalf("%s %q, want %s with %q", c.Result, c.Detail, tc.result, tc.detail)
			}
			// A token cell has no credential Secret yet: the trade makes
			// it. The token's Secret is read for its key names only.
			var token bool
			for _, c := range f.calls {
				if strings.HasPrefix(c, "get secret enroll ") {
					t.Fatalf("read the credential Secret of a token cell: kubectl %s", c)
				}
				if strings.HasPrefix(c, "get secret enroll-token ") {
					token = true
					if c != "get secret enroll-token -n aerolvm -o "+k8sSecretKeysTemplate {
						t.Fatalf("read the token's Secret for more than its key names: kubectl %s", c)
					}
				}
			}
			if !token {
				t.Fatalf("never read the token's Secret: %q", f.calls)
			}
		})
	}
}

// The issuers' CAs: a chain with name limits fails (every node would
// refuse every other); the sub-CA issuer may not be the data plane's.
func TestK8sPreflightIssuerChains(t *testing.T) {
	limited := func(name string) func(*testing.T, *pfFixture) {
		return func(_ *testing.T, f *pfFixture) {
			root := pfCA("bank root", nil, false)
			f.kube[pfCASecret(name, "tls")] = pfB64(pfCA("bank ca", root, true))
			f.kube[pfCASecret(name, "ca")] = pfB64(root)
		}
	}
	cases := []struct {
		name   string
		break_ func(*testing.T, *pfFixture)
		row    string
		result string
		detail string
	}{
		{"data plane CA with name limits", limited("dp"), k8sPreDataPlaneCA, k8sFail,
			`ClusterIssuer data-plane-ca: "CN=bank ca" in its chain (Secret cert-manager/dp) carries name limits. Go refuses`},
		{"data plane CA's root with name limits", func(_ *testing.T, f *pfFixture) {
			root := pfCA("limited root", nil, true)
			f.kube[pfCASecret("dp", "tls")], f.kube[pfCASecret("dp", "ca")] = pfB64(pfCA("data plane", root, false)), pfB64(root)
		}, k8sPreDataPlaneCA, k8sFail, `"CN=limited root" in its chain`},
		// ca.crt may be a trust bundle: a CA in it above none of the
		// issuer's own is in no node's chain.
		{"an unrelated CA with name limits in the bundle", func(_ *testing.T, f *pfFixture) {
			root := pfCA("bank root", nil, false)
			f.kube[pfCASecret("dp", "tls")] = pfB64(pfCA("data plane", root, false))
			f.kube[pfCASecret("dp", "ca")] = pfB64(pfCA("gov root", nil, true), root)
		}, k8sPreDataPlaneCA, k8sPass, "^ClusterIssuer data-plane-ca is Ready$"},
		{"data plane CA unreadable", func(_ *testing.T, f *pfFixture) { f.kube[pfCASecret("dp", "tls")] = "!forbidden" },
			k8sPreDataPlaneCA, k8sWarn, "cannot read its CA's certificates (Secret cert-manager/dp): forbidden. Check that no CA in its chain carries name limits"},
		{"data plane CA not base64", func(_ *testing.T, f *pfFixture) { f.kube[pfCASecret("dp", "tls")] = "%%%" },
			k8sPreDataPlaneCA, k8sWarn, "illegal base64"},
		{"data plane CA not PEM", func(_ *testing.T, f *pfFixture) {
			f.kube[pfCASecret("dp", "tls")] = base64.StdEncoding.EncodeToString([]byte("junk"))
		}, k8sPreDataPlaneCA, k8sWarn, "cannot read its CA's certificates"},
		// The fixture's own controller is the chart's: $(POD_NAMESPACE)
		// from a fieldRef, its Deployment's namespace.
		{"cert-manager's namespace through a fieldRef", func(*testing.T, *pfFixture) {}, k8sPreDataPlaneCA, k8sPass, "^ClusterIssuer data-plane-ca is Ready$"},
		{"cert-manager's namespace given as a name", pfMoveCAs("--cluster-resource-namespace=$(POD_NAMESPACE)", "--cluster-resource-namespace=pki", "pki"),
			k8sPreDataPlaneCA, k8sPass, "^ClusterIssuer data-plane-ca is Ready$"},
		{"cert-manager's namespace not given: its default", pfMoveCAs(`"--cluster-resource-namespace=$(POD_NAMESPACE)",`, "", "kube-system"),
			k8sPreDataPlaneCA, k8sPass, "^ClusterIssuer data-plane-ca is Ready$"},
		// Never a namespace named "$(...)": the row says what it could not
		// resolve, as the flag is written.
		{"cert-manager's namespace from a variable preflight cannot read", pfMoveCAs("$(POD_NAMESPACE)", "$(CM_NS)", ""),
			k8sPreDataPlaneCA, k8sWarn, "cannot read its CA's certificates (Secret dp in cert-manager's cluster resource namespace): cert-manager's controller has --cluster-resource-namespace=$(CM_NS), which preflight cannot resolve: its env sets that variable from neither a value nor metadata.namespace. Check that no CA"},
		{"no cert-manager controller to read", func(_ *testing.T, f *pfFixture) {
			f.kube["get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"] = `{"items":[]}`
		}, k8sPreDataPlaneCA, k8sWarn, "cert-manager's cluster resource namespace): found no cert-manager controller Deployment"},
		{"an Issuer reads its own namespace", func(_ *testing.T, f *pfFixture) {
			f.render = strings.Replace(f.render, "issuerRef: {kind: ClusterIssuer, name: data-plane-ca}", "issuerRef: {kind: Issuer, name: data-plane-ca}", 1)
			f.kube["get issuers.cert-manager.io data-plane-ca -o json -n aerolvm"] = pfIssuer(`{"ca":{"secretName":"dp"}}`, true)
			root := pfCA("bank root", nil, false)
			f.kube["get secret dp -n aerolvm -o jsonpath={.data.tls\\.crt}"] = pfB64(pfCA("bank ca", root, true))
			f.kube["get secret dp -n aerolvm -o jsonpath={.data.ca\\.crt}"] = ""
		}, k8sPreDataPlaneCA, k8sFail, "Issuer data-plane-ca: \"CN=bank ca\" in its chain (Secret aerolvm/dp) carries name limits"},
		{"a Vault data plane issuer is not read", func(_ *testing.T, f *pfFixture) {
			f.kube[pfClusterIssuer("data-plane-ca")] = pfIssuer(`{"vault":{}}`, true)
			delete(f.kube, pfCASecret("dp", "tls"))
		}, k8sPreDataPlaneCA, k8sPass, "is Ready"},
		{"sub-CA issuer with name limits", limited("root"), k8sPreSubCA, k8sFail,
			`ClusterIssuer bank-root: "CN=bank ca" in its chain (Secret cert-manager/root) carries name limits`},
		{"sub-CA issuer unreadable still judged by kind", func(_ *testing.T, f *pfFixture) { f.kube[pfCASecret("root", "tls")] = "!forbidden" },
			k8sPreSubCA, k8sWarn, "cert-manager's CA issuer drops the request's path length 0"},
		{"--root-ca with name limits", func(_ *testing.T, f *pfFixture) { f.o.rootCA = pfCA("limited root", nil, true).cert },
			k8sPreSubCA, k8sFail, `the CA that signs the sub-CA (--root-ca, "CN=limited root") carries name limits`},
		{"the sub-CA issuer is the data plane's", func(_ *testing.T, f *pfFixture) {
			f.render = strings.Replace(f.render, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {kind: ClusterIssuer, name: data-plane-ca}", 1)
		}, k8sPreSubCA, k8sFail, "subCAIssuerRef is ClusterIssuer data-plane-ca, the data plane's issuer (security.externalCA.issuerRef): the orchestrator's sub-CA would sit under your data-plane CA"},
		{"the same name, another kind", func(_ *testing.T, f *pfFixture) {
			f.render = strings.Replace(f.render, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {kind: Issuer, name: data-plane-ca}", 1)
			f.kube["get issuers.cert-manager.io data-plane-ca -o json -n aerolvm"] = pfIssuer(`{"ca":{"secretName":"other"}}`, true)
			f.kube["get secret other -n aerolvm -o jsonpath={.data.tls\\.crt}"] = pfB64(pfCA("other", nil, false))
			f.kube["get secret other -n aerolvm -o jsonpath={.data.ca\\.crt}"] = ""
		}, k8sPreSubCA, k8sWarn, "Issuer data-plane-ca: cert-manager's CA issuer drops"},
		// A ref with no kind is a ClusterIssuer, on either side.
		{"the data plane's issuer has no kind", func(t *testing.T, f *pfFixture) {
			pfSwap(t, f, "issuerRef: {kind: ClusterIssuer, name: data-plane-ca}", "issuerRef: {name: data-plane-ca}")
			pfSwap(t, f, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {kind: ClusterIssuer, name: data-plane-ca}")
		}, k8sPreSubCA, k8sFail, "subCAIssuerRef is ClusterIssuer data-plane-ca, the data plane's issuer (security.externalCA.issuerRef)"},
		{"the sub-CA issuer has no kind", func(t *testing.T, f *pfFixture) {
			pfSwap(t, f, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {name: data-plane-ca}")
		}, k8sPreSubCA, k8sFail, "subCAIssuerRef is ClusterIssuer data-plane-ca, the data plane's issuer (security.externalCA.issuerRef)"},
		{"the data plane's issuer has no kind, the sub-CA on its Secret", func(t *testing.T, f *pfFixture) {
			pfSwap(t, f, "issuerRef: {kind: ClusterIssuer, name: data-plane-ca}", "issuerRef: {name: data-plane-ca}")
			pfSubCAOn("dp")(t, f)
		}, k8sPreSubCA, k8sFail, "which signs with Secret cert-manager/dp, the CA of the data plane's issuer ClusterIssuer data-plane-ca"},
		// No pass stands for name limits nobody read.
		{"sub-CA issuer unreadable, a root of path length 1", func(t *testing.T, f *pfFixture) {
			f.kube[pfCASecret("root", "tls")] = "!forbidden"
			f.o.rootCA = pfRootCA(t, 1)
		}, k8sPreSubCA, k8sWarn, "so no CA can sit below the sub-CA. Its CA's name limits were not checked: ClusterIssuer bank-root: cannot read its CA's certificates (Secret cert-manager/root): forbidden. Check that no CA"},
		{"sub-CA issuer from a variable preflight cannot read", pfMoveCAs("$(POD_NAMESPACE)", "$(CM_NS)", ""), k8sPreSubCA, k8sWarn,
			"Its CA's name limits were not checked: ClusterIssuer bank-root: cannot read its CA's certificates (Secret root in cert-manager's cluster resource namespace): cert-manager's controller has --cluster-resource-namespace=$(CM_NS)"},
		// Another issuer on the data plane's CA is the data plane's issuer
		// under another name: by its Secret, or by a copy of it.
		{"the sub-CA issuer signs with the data plane's CA Secret", pfSubCAOn("dp"), k8sPreSubCA, k8sFail,
			"subCAIssuerRef is ClusterIssuer other-root, which signs with Secret cert-manager/dp, the CA of the data plane's issuer ClusterIssuer data-plane-ca (security.externalCA.issuerRef): the orchestrator's sub-CA would sit under your data-plane CA"},
		{"the sub-CA issuer signs with a copy of the data plane's CA", func(t *testing.T, f *pfFixture) {
			pfSubCAOn("dp-copy")(t, f)
			f.kube[pfCASecret("dp-copy", "tls")], f.kube[pfCASecret("dp-copy", "ca")] = f.kube[pfCASecret("dp", "tls")], f.kube[pfCASecret("dp", "ca")]
		}, k8sPreSubCA, k8sFail,
			`subCAIssuerRef is ClusterIssuer other-root, which signs with "CN=data plane" in Secret cert-manager/dp-copy, which has the key of "CN=data plane" in Secret cert-manager/dp, the CA of the data plane's issuer ClusterIssuer data-plane-ca`},
		// A CA under the data plane's CA, directly or one more down.
		{"the sub-CA issuer's CA is under the data plane's", func(t *testing.T, f *pfFixture) {
			dp := pfCA("data plane", nil, false)
			f.kube[pfCASecret("dp", "tls")] = pfB64(dp)
			pfSubCAOn("under")(t, f)
			f.kube[pfCASecret("under", "tls")], f.kube[pfCASecret("under", "ca")] = pfB64(pfCA("orchestrator ca", dp, false)), ""
		}, k8sPreSubCA, k8sFail,
			`subCAIssuerRef is ClusterIssuer other-root, which signs with "CN=orchestrator ca" in Secret cert-manager/under, which sits under "CN=data plane" in Secret cert-manager/dp, the CA of the data plane's issuer ClusterIssuer data-plane-ca (security.externalCA.issuerRef): the orchestrator's sub-CA would sit under your data-plane CA`},
		{"the sub-CA issuer's CA is two under the data plane's", func(t *testing.T, f *pfFixture) {
			dp := pfCA("data plane", nil, false)
			mid := pfCA("mid", dp, false)
			f.kube[pfCASecret("dp", "tls")] = pfB64(dp)
			pfSubCAOn("under")(t, f)
			f.kube[pfCASecret("under", "tls")], f.kube[pfCASecret("under", "ca")] = pfB64(pfCA("orchestrator ca", mid, false)), pfB64(mid)
		}, k8sPreSubCA, k8sFail, `which signs with "CN=orchestrator ca" in Secret cert-manager/under, which sits under "CN=data plane"`},
		// A CA the data plane's roles are pinned to, in the sub-CA issuer's
		// chain or as --root-ca, whatever issuer brought it.
		{"the sub-CA issuer's chain holds a data-plane pin", func(t *testing.T, f *pfFixture) {
			pinned := pfCA("bank pinned", nil, false)
			f.kube[pfCASecret("root", "tls")], f.kube[pfCASecret("root", "ca")] = pfB64(pfCA("orchestrator ca", pinned, false)), pfB64(pinned)
			pfPinDataPlane(f, pinned)
		}, k8sPreSubCA, k8sFail, `subCAIssuerRef is ClusterIssuer bank-root, whose chain holds "CN=bank pinned" (Secret cert-manager/root), a CA on security.externalCA.rolePins.dataPlane (sha256:`},
		{"--root-ca is a data-plane pin", func(t *testing.T, f *pfFixture) {
			pinned := pfCA("bank pinned", nil, false)
			f.o.rootCA = pinned.cert
			pfPinDataPlane(f, pinned)
		}, k8sPreSubCA, k8sFail, `the CA that signs the sub-CA (--root-ca, "CN=bank pinned") is on security.externalCA.rolePins.dataPlane: the orchestrator's sub-CA would sit under your data-plane CA`},
		{"a data-plane pin elsewhere", func(t *testing.T, f *pfFixture) { pfPinDataPlane(f, pfCA("bank pinned", nil, false)) },
			k8sPreSubCA, k8sWarn, "ClusterIssuer bank-root: cert-manager's CA issuer drops"},
		// Only the sub-CA issuer's own chain counts: the data plane's CA as
		// a stray CA in a ca.crt trust bundle is no finding; a chain
		// through it is.
		{"the data plane's CA as a stray in the sub-CA issuer's bundle", func(t *testing.T, f *pfFixture) {
			dp := pfCA("data plane", nil, false)
			signer := pfCA("orchestrator signer", nil, false)
			f.kube[pfCASecret("dp", "tls")] = pfB64(dp)
			f.kube[pfCASecret("root", "tls")], f.kube[pfCASecret("root", "ca")] = pfB64(signer), pfB64(signer, dp, pfCA("public root", nil, false))
			pfPinDataPlane(f, dp)
			f.o.rootCA = pfRootCA(t, 1)
		}, k8sPreSubCA, k8sPass, "^ClusterIssuer bank-root: cert-manager's CA issuer drops the request's path length 0, so the sub-CA has no path length; the CA that signs the sub-CA has path length 1 (--root-ca), so no CA can sit below the sub-CA$"},
		{"a chain through the data plane's CA in the sub-CA issuer's bundle", func(t *testing.T, f *pfFixture) {
			dp := pfCA("data plane", nil, false)
			f.kube[pfCASecret("dp", "tls")] = pfB64(dp)
			f.kube[pfCASecret("root", "tls")], f.kube[pfCASecret("root", "ca")] = pfB64(pfCA("orchestrator signer", dp, false)), pfB64(pfCA("public root", nil, false), dp)
			pfPinDataPlane(f, dp)
			f.o.rootCA = pfRootCA(t, 1)
		}, k8sPreSubCA, k8sFail, `subCAIssuerRef is ClusterIssuer bank-root, which signs with "CN=orchestrator signer" in Secret cert-manager/root, which sits under "CN=data plane"`},
		// A CA counts by name and signature: one with the right name and
		// another key signs nothing here.
		{"a pinned CA with the issuer's name but another key", func(t *testing.T, f *pfFixture) {
			parent := pfCA("bank root", nil, false)
			impostor := pfCA("bank root", nil, false)
			f.kube[pfCASecret("root", "tls")], f.kube[pfCASecret("root", "ca")] = pfB64(pfCA("orchestrator signer", parent, false)), pfB64(impostor, parent)
			pfPinDataPlane(f, impostor)
		}, k8sPreSubCA, k8sWarn, "ClusterIssuer bank-root: cert-manager's CA issuer drops"},
		// And one with the right key and another name is no parent: Go's
		// verifier looks a parent up by its name.
		{"a pinned CA with the issuer's key but another name", func(t *testing.T, f *pfFixture) {
			parent := pfCA("bank root", nil, false)
			alias := pfRenamed(parent, "bank alias")
			f.kube[pfCASecret("root", "tls")], f.kube[pfCASecret("root", "ca")] = pfB64(pfCA("orchestrator signer", parent, false)), pfB64(alias)
			pfPinDataPlane(f, alias)
		}, k8sPreSubCA, k8sWarn, "ClusterIssuer bank-root: cert-manager's CA issuer drops"},
		// Both parents of a cross-signed CA are above it.
		{"a pinned second parent of a cross-signed CA", func(t *testing.T, f *pfFixture) {
			rootX, rootY := pfCA("root x", nil, false), pfCA("root y", nil, false)
			inter := pfCrossSigned("inter", rootX, rootY)
			f.kube[pfCASecret("root", "tls")] = pfB64(pfCA("orchestrator signer", inter[0], false))
			f.kube[pfCASecret("root", "ca")] = pfB64(inter[0], rootX, inter[1], rootY)
			pfPinDataPlane(f, rootY)
		}, k8sPreSubCA, k8sFail, `whose chain holds "CN=root y" (Secret cert-manager/root), a CA on security.externalCA.rolePins.dataPlane`},
		// Beside it under one root, as the docs ask, is no finding.
		{"the sub-CA issuer's CA beside the data plane's", func(t *testing.T, f *pfFixture) {
			root := pfCA("bank root", nil, false)
			f.kube[pfCASecret("dp", "tls")], f.kube[pfCASecret("dp", "ca")] = pfB64(pfCA("data plane", root, false)), pfB64(root)
			pfSubCAOn("beside")(t, f)
			f.kube[pfCASecret("beside", "tls")], f.kube[pfCASecret("beside", "ca")] = pfB64(pfCA("orchestrator ca", root, false)), pfB64(root)
		}, k8sPreSubCA, k8sWarn, "ClusterIssuer other-root: cert-manager's CA issuer drops"},
		{"the data plane's Secret name in another namespace", func(_ *testing.T, f *pfFixture) {
			f.render = strings.Replace(f.render, "subCAIssuerRef: {kind: ClusterIssuer, name: bank-root}", "subCAIssuerRef: {kind: Issuer, name: ns-root}", 1)
			f.kube["get issuers.cert-manager.io ns-root -o json -n aerolvm"] = pfIssuer(`{"ca":{"secretName":"dp"}}`, true)
			f.kube["get secret dp -n aerolvm -o jsonpath={.data.tls\\.crt}"] = pfB64(pfCA("bank sub-CA signer", nil, false))
			f.kube["get secret dp -n aerolvm -o jsonpath={.data.ca\\.crt}"] = ""
		}, k8sPreSubCA, k8sWarn, "^Issuer ns-root: cert-manager's CA issuer drops the request's path length 0, so the sub-CA has no path length. The role pins still hold. To close it, sign the sub-CA with a CA of path length 1, or use an issuer that sets path length 0; --root-ca <that CA's certificate> checks it$"},
		{"the data plane's issuer is not a CA issuer", func(_ *testing.T, f *pfFixture) {
			f.kube[pfClusterIssuer("data-plane-ca")] = pfIssuer(`{"vault":{}}`, true)
			pfSubCAOn("dp")(nil, f)
		}, k8sPreSubCA, k8sWarn, "ClusterIssuer other-root: cert-manager's CA issuer drops"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPF()
			tc.break_(t, f)
			checks := f.run()
			c := pfRow(checks, tc.row)
			if c == nil {
				t.Fatalf("no row %q in %v", tc.row, pfNames(checks))
			}
			match := strings.Contains(c.Detail, tc.detail)
			if strings.HasPrefix(tc.detail, "^") {
				match = c.Detail == strings.Trim(tc.detail, "^$")
			}
			if c.Result != tc.result || !match {
				t.Fatalf("%s: %s %q, want %s with %q", tc.row, c.Result, c.Detail, tc.result, tc.detail)
			}
			// Each CA Secret is read once: the rows share one reader.
			seen := map[string]bool{}
			for _, c := range f.calls {
				if strings.HasPrefix(c, "get secret ") && strings.Contains(c, `jsonpath={.data.tls\.crt}`) {
					if seen[c] {
						t.Fatalf("read twice: kubectl %s", c)
					}
					seen[c] = true
				}
			}
		})
	}
}

// Rows that do not apply are left out, not skipped: a skip would warn.
func TestK8sPreflightShapes(t *testing.T) {
	f := newPF()
	f.render = `
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: aerolvm}
`
	checks := f.run()
	if got := strings.Join(pfNames(checks), "|"); got != "pass "+k8sPreVersion+"|pass "+k8sPreRender {
		t.Fatalf("single mode without cert-manager: %s", got)
	}
	if d := checks[1].Detail; d != "1 objects; single mode" {
		t.Fatalf("render detail %q", d)
	}

	// A version check that fails still renders, without --kube-version.
	f.kube["version -o json"] = "!down"
	f.run()
	if strings.Contains(strings.Join(f.helmArgs, " "), "--kube-version") {
		t.Fatalf("helm args %v", f.helmArgs)
	}
	// A render that fails ends the run after it.
	f.helm = errors.New("x")
	if got := f.run(); len(got) != 2 {
		t.Fatalf("after a failed render: %v", pfNames(got))
	}
}

func TestK8sPreflightPodMode(t *testing.T) {
	f := newPF()
	f.render = `
apiVersion: aerolvm.io/v1
kind: AerolCluster
metadata: {name: cell-b}
spec:
  orchestrator: {controlOnly: {}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cell-b-pod-templates}
data:
  worker: |
    spec:
      containers:
        - name: sandboxd
          env:
            - { name: SB_KUBEPOD_RUNTIME_CLASSES, value: "docker=runc,gvisor=gvisor" }
  other: "not: [yaml"
`
	f.kube["get runtimeclass gvisor -o name"] = "runtimeclass.node.k8s.io/gvisor"
	checks := f.run()
	want := "pass " + k8sPreVersion + "|pass " + k8sPreRender + "|pass " + k8sPreCertManager + "|fail " + k8sPreRuntimeClass + "|info " + k8sPreRegistry + "|info " + k8sPrePodMode
	if got := strings.Join(pfNames(checks), "|"); got != want {
		t.Fatalf("rows %s\nwant %s", got, want)
	}
	if d := pfRow(checks, k8sPreRender).Detail; !strings.HasSuffix(d, "cluster mode, orchestrator only, pod mode") {
		t.Fatalf("render detail %q", d)
	}
	if d := pfRow(checks, k8sPreRuntimeClass).Detail; d != "RuntimeClass runc not found: install its handler (gVisor, Kata) on the nodes and make the RuntimeClass, or change podMode.runtimeClasses" {
		t.Fatalf("runtime class detail %q", d)
	}
	if d := pfRow(checks, k8sPrePodMode).Detail; !strings.Contains(d, "reach the API through your own ingress") || !strings.Contains(d, "60 s on a remote cell") {
		t.Fatalf("pod mode detail %q", d)
	}
	f.kube["get runtimeclass runc -o name"] = "!Unable to connect to the server"
	if d := pfRow(f.run(), k8sPreRuntimeClass).Detail; !strings.Contains(d, "RuntimeClass runc: Unable to connect") {
		t.Fatalf("runtime class detail %q", d)
	}
	f.kube["get runtimeclass runc -o name"] = "runtimeclass.node.k8s.io/runc"
	if c := pfRow(f.run(), k8sPreRuntimeClass); c.Result != k8sPass || c.Detail != "RuntimeClass gvisor, runc" {
		t.Fatalf("%+v", c)
	}

	// Single mode in pod mode: no lease, so no lease sentence.
	f.render = strings.Replace(f.render, "kind: AerolCluster", "kind: NotACluster", 1)
	if d := pfRow(f.run(), k8sPrePodMode).Detail; strings.Contains(d, "lease") {
		t.Fatalf("single pod mode detail %q", d)
	}
}

func TestK8sPreflightEdgeSources(t *testing.T) {
	acme := strings.Replace(pfRemote, "issuerRef: {name: edge-ca, kind: ClusterIssuer, group: cert-manager.io}", "issuerRef: {name: cell-b-edge, kind: Issuer, group: cert-manager.io}", 1) + `---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: cell-b-edge}
`
	acme = strings.Replace(acme, "metadata:\n  name: cell-b\n", "metadata:\n  name: cell-b\n  annotations: {aerolvm.io/edge-acme-dns-login: acme-login}\n", 1)
	brought := strings.Replace(pfRemote, "kind: Certificate\n", "kind: NotACertificate\n", 1)
	brought = strings.Replace(brought, "tlsSecret: cell-b-edge-tls", "tlsSecret: my-edge", 1)
	tlsKey := "get secret my-edge -n aerolvm -o jsonpath={.data.tls\\.crt}"
	cases := []struct {
		name, render, key, value, result, detail string
	}{
		{"acme-dns login", acme, pfSecret("acme-login"), "fulldomain\npassword\nsubdomain\nusername\n", k8sPass, "acme-dns: the chart makes Issuer cell-b-edge, and Secret acme-login has the login"},
		{"acme-dns login short", acme, pfSecret("acme-login"), "password\nusername\n", k8sFail, "acme-dns: secret aerolvm/acme-login has no key subdomain, fulldomain"},
		{"brought, good", brought, tlsKey, "", k8sPass, "covers byoc.example and *.byoc.example"},
		{"brought, missing", brought, tlsKey, "!Error from server (NotFound): secrets \"my-edge\" not found", k8sFail, "secret aerolvm/my-edge not found: make it before you install (edge.existingTLSSecret)"},
		{"brought, unreadable", brought, tlsKey, "!forbidden", k8sFail, "forbidden"},
		{"brought, not a certificate", brought, tlsKey, "bm90IGEgY2VydA==", k8sFail, "tls.crt: no CERTIFICATE block"},
		{"brought, wrong names", brought, tlsKey, "names:other.example", k8sFail, "does not cover byoc.example and *.byoc.example; it names other.example"},
		{"brought, apex only", brought, tlsKey, "names:byoc.example", k8sFail, "does not cover *.byoc.example"},
		{"brought, ending soon", brought, tlsKey, "days:20", k8sWarn, "nothing renews a certificate you bring"},
		// The 30-day line: under it warns, over it passes.
		{"brought, 25 days", brought, tlsKey, "days:25", k8sWarn, "nothing renews a certificate you bring"},
		{"brought, 35 days", brought, tlsKey, "days:35", k8sPass, "covers byoc.example and *.byoc.example"},
		{"brought, ending now", brought, tlsKey, "days:5", k8sFail, "put a new certificate in it first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPF()
			f.render = tc.render
			value := tc.value
			switch {
			case value == "":
				value = edgeCertB64(t, time.Now().Add(90*24*time.Hour), "byoc.example", "*.byoc.example")
			case strings.HasPrefix(value, "names:"):
				value = edgeCertB64(t, time.Now().Add(90*24*time.Hour), strings.TrimPrefix(value, "names:"))
			case strings.HasPrefix(value, "days:"):
				var d int
				fmt.Sscanf(strings.TrimPrefix(value, "days:"), "%d", &d)
				value = edgeCertB64(t, time.Now().Add(time.Duration(d)*24*time.Hour), "byoc.example", "*.byoc.example")
			}
			f.kube[tc.key] = value
			c := pfRow(f.run(), k8sPreEdgeCert)
			if c == nil || c.Result != tc.result || !strings.Contains(c.Detail, tc.detail) {
				t.Fatalf("%+v, want %s with %q", c, tc.result, tc.detail)
			}
		})
	}
	// No edge: no row.
	f := newPF()
	f.render = strings.Replace(strings.Replace(pfRemote, "kind: Certificate\n", "kind: X\n", 1), "  edge: {domain: byoc.example, tlsSecret: cell-b-edge-tls}\n", "", 1)
	if c := pfRow(f.run(), k8sPreEdgeCert); c != nil {
		t.Fatalf("no edge, yet %+v", c)
	}
}

func TestK8sPreflightStorage(t *testing.T) {
	selfRun := strings.Replace(pfRemote, "servers: {count: 0}", "servers: {count: 3, storage: {size: 10Gi, storageClassName: gp3}}", 1)
	defaultClass := strings.Replace(selfRun, ", storageClassName: gp3", "", 1)
	list := func(items ...string) string { return `{"items":[` + strings.Join(items, ",") + `]}` }
	cls := func(name, mode string, def bool) string {
		ann := ""
		if def {
			ann = `,"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}`
		}
		return `{"metadata":{"name":"` + name + `"` + ann + `},"volumeBindingMode":"` + mode + `"}`
	}
	cases := []struct {
		name, render, key, value, result, detail string
	}{
		{"named, zonal", selfRun, "get storageclass gp3 -o json", cls("gp3", "WaitForFirstConsumer", false), k8sPass, "StorageClass gp3, WaitForFirstConsumer"},
		{"named, immediate", selfRun, "get storageclass gp3 -o json", cls("gp3", "", false), k8sWarn, "StorageClass gp3 binds Immediate"},
		{"named, missing", selfRun, "get storageclass gp3 -o json", "!Error from server (NotFound): x", k8sFail, "StorageClass gp3 not found (cluster.servers.storage.storageClassName)"},
		{"named, unreadable", selfRun, "get storageclass gp3 -o json", "!forbidden", k8sFail, "forbidden"},
		{"named, bad output", selfRun, "get storageclass gp3 -o json", "{", k8sFail, "kubectl output"},
		{"default", defaultClass, "get storageclass -o json", list(cls("slow", "Immediate", false), cls("zonal", "WaitForFirstConsumer", true)), k8sPass, "StorageClass zonal"},
		{"no default", defaultClass, "get storageclass -o json", list(cls("slow", "Immediate", false)), k8sFail, "the cluster has no default StorageClass"},
		{"list unreadable", defaultClass, "get storageclass -o json", "!forbidden", k8sFail, "forbidden"},
		{"list bad output", defaultClass, "get storageclass -o json", "[", k8sFail, "kubectl output"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPF()
			f.render = tc.render
			f.kube[tc.key] = tc.value
			c := pfRow(f.run(), k8sPreStorage)
			if c == nil || c.Result != tc.result || !strings.Contains(c.Detail, tc.detail) {
				t.Fatalf("%+v, want %s with %q", c, tc.result, tc.detail)
			}
		})
	}
}

// kubectl answers that do not parse fail their row, never the run.
func TestK8sPreflightBadKubectlOutput(t *testing.T) {
	cases := []struct{ key, row string }{
		{"get validatingwebhookconfigurations -o json", k8sPreCertManager},
		{"get endpointslices -n cert-manager -l kubernetes.io/service-name=cert-manager-webhook -o json", k8sPreCertManager},
		{pfClusterIssuer("edge-ca"), k8sPreEdgeCert},
		{"get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json", k8sPreSubCAUse},
		{"get certificaterequestpolicies.policy.cert-manager.io -o json", k8sPreSubCAUse},
		{"get clusterroles -o json", k8sPreSubCAUse},
		{"get roles -A -o json", k8sPreSubCAUse},
		{"get clusterrolebindings -o json", k8sPreSubCAUse},
		{"get rolebindings -A -o json", k8sPreSubCAUse},
	}
	for _, tc := range cases {
		for _, bad := range []string{"{", "!no rights"} {
			f := newPF()
			f.kube[tc.key] = bad
			c := pfRow(f.run(), tc.row)
			if c == nil || c.Result == k8sPass || c.Detail == "" {
				t.Errorf("%s = %q: %+v", tc.key, bad, c)
			}
		}
	}
}

func TestK8sChartMessage(t *testing.T) {
	for in, want := range map[string]string{
		"helm template: Error: execution error at (aerolvm/templates/a.yaml:1:2): the words": "the words",
		"helm template: Error: execution error at (no end":                                   "helm template: Error: execution error at (no end",
		"helm template: Error: chart not found":                                              "helm template: Error: chart not found",
	} {
		if got := k8sChartMessage(errors.New(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestK8sReadRootCA(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, blocks ...*pem.Block) string {
		var b []byte
		for _, bl := range blocks {
			b = append(b, pem.EncodeToMemory(bl)...)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	root := pfRootCA(t, 1)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	good := write("root.pem", &pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}, &pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	if c, err := k8sReadRootCA(good); err != nil || c.MaxPathLen != 1 {
		t.Fatalf("%v %v", c, err)
	}
	for file, want := range map[string]string{
		write("leaf.pem", &pem.Block{Type: "CERTIFICATE", Bytes: leafDER}):     "not a CA",
		write("junk.pem", &pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}): "x509",
		write("none.pem"):                 "no CERTIFICATE block",
		filepath.Join(dir, "missing.pem"): "no such file",
	} {
		if _, err := k8sReadRootCA(file); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", filepath.Base(file), err, want)
		}
	}
}

func TestK8sPreflightCommand(t *testing.T) {
	h := newHarness(t)
	f := newPF()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	var real k8sEnv
	k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
		if kubeContext != "kind-b" {
			t.Errorf("kube context %q, want kind-b", kubeContext)
		}
		real = orig(a, c, kubeContext)
		return f.env()
	}
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pfRootCA(t, 1).Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := h.run("k8s", "preflight", "--kube-context", "kind-b", "-f", "a.yaml", "--values", "b.yaml", "--chart", "./charts/aerolvm",
		"--version", "0.8.0", "--namespace", "aerolvm", "--release", "cell-b", "--root-ca", root, "--no-probes", "--json"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	var out struct {
		OK     bool       `json:"ok"`
		Checks []k8sCheck `json:"checks"`
	}
	h.jsonOut(&out)
	if !out.OK || len(out.Checks) != 12 || pfRow(out.Checks, k8sPreSubCA).Result != k8sPass {
		t.Fatalf("%+v", out)
	}
	if got := strings.Join(f.helmArgs[:13], " "); got != "template cell-b ./charts/aerolvm --namespace aerolvm --version 0.8.0 -f a.yaml -f b.yaml --kube-version v1.31.2" {
		t.Fatalf("helm args %q", got)
	}
	if real.helm == nil {
		t.Fatal("the real environment has no helm")
	}

	// A warning goes to stderr; a failure exits 1 and says so.
	f.kube[pfSecret("enroll")] = "x\n"
	if code := h.run("k8s", "preflight", "--kube-context", "kind-b"); code != exitError {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.stdout.String(), "FAIL") || !strings.Contains(h.stdout.String(), "INFO") ||
		!strings.Contains(h.stderr.String(), "aerolvm: warning: "+k8sPreSubCA) || !strings.Contains(h.stderr.String(), "1 check(s) failed: fix them before you install") {
		t.Fatalf("stdout %q stderr %q", h.stdout.String(), h.stderr.String())
	}

	for _, args := range [][]string{{"k8s", "preflight", "extra"}, {"k8s", "preflight", "--nope"}, {"k8s", "preflight", "--root-ca", filepath.Join(t.TempDir(), "none.pem")}} {
		if code := h.run(args...); code != exitUsage {
			t.Errorf("%v exited %d, want %d", args, code, exitUsage)
		}
	}
	if code := h.run("k8s", "nope"); code != exitUsage || !strings.Contains(h.stderr.String(), "aerolvm k8s preflight") {
		t.Errorf("k8s nope: %d %q", code, h.stderr.String())
	}
}

// The real helm runner: a missing helm is named, and a failed run carries
// helm's stderr but not its arguments (hundreds of API kinds).
func TestK8sHelmRunner(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if _, err := helmRunner(context.Background(), "template", "x"); err == nil || !strings.Contains(err.Error(), "helm is not installed") {
		t.Fatalf("no helm: %v", err)
	}
	script := "#!/bin/sh\nif [ \"$1\" = template ] && [ \"$2\" = ok ]; then echo rendered; exit 0; fi\necho 'Error: execution error at (c/t.yaml:1:2): no' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "helm"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := helmRunner(context.Background(), "template", "ok")
	if err != nil || strings.TrimSpace(string(out)) != "rendered" {
		t.Fatalf("%q %v", out, err)
	}
	_, err = helmRunner(context.Background(), "template", "bad", "--api-versions", "a/v1/Secret")
	if err == nil || err.Error() != "helm template: Error: execution error at (c/t.yaml:1:2): no" {
		t.Fatalf("%v", err)
	}
}

// TestChartPreflightReadsTheRender renders the real chart and reads it as
// preflight does, so a chart change that moves what a row reads (the
// AerolCluster's fields, the edge Certificate, the operator's account,
// the pod-mode RuntimeClasses) fails here. It needs Helm 3.8 or later,
// as pkg/daemon's chart tests do (HELM, AEROLVM_CHART_TOOLS=require).
func TestChartPreflightReadsTheRender(t *testing.T) {
	helm := preflightChartHelm(t)
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(pfChartValues), 0o600); err != nil {
		t.Fatal(err)
	}
	kinds := "--api-versions=apps/v1/StatefulSet,admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy"
	render := func(extra ...string) *k8sRendered {
		t.Helper()
		args := append([]string{"template", "aerolvm", filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm",
			"-f", values, "--kube-version", "v1.31.0", kinds}, extra...)
		raw, err := exec.Command(helm, args...).Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				t.Fatalf("helm template: %s", ee.Stderr)
			}
			t.Fatal(err)
		}
		r, err := k8sParseRendered(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	r := render()
	remote := r.remote()
	if r.shape() != "cluster mode, remote cell" || r.operatorSA != "aerolvm-operator" || !r.certManager {
		t.Fatalf("shape %q, operator %q, cert-manager %v", r.shape(), r.operatorSA, r.certManager)
	}
	for keys, want := range map[string]string{
		"enrollmentSecret name":          "enroll",
		"caBundleSecret name":            "bundle",
		"dataRing wrappedKeySecret name": "ring",
		"dataRing keyStoreSecret name":   "keystore",
		"dataRing provider":              "awskms",
		"subCAIssuerRef kind":            "ClusterIssuer",
		"subCAIssuerRef name":            "bank-root",
	} {
		if got := k8sDigStr(remote, strings.Fields(keys)...); got != want {
			t.Errorf("remote %s = %q, want %q", keys, got, want)
		}
	}
	if got := k8sDigStr(r.cluster, "security", "externalCA", "issuerRef", "name"); got != "data-plane-ca" {
		t.Errorf("externalCA issuer %q", got)
	}
	if k8sDigStr(r.edgeIssuer, "name") != "edge-ca" || k8sDigStr(r.edgeIssuer, "kind") != "ClusterIssuer" || k8sDigStr(r.cluster, "edge", "domain") != "byoc.example" {
		t.Errorf("edge issuer %v, edge %v", r.edgeIssuer, k8sDig(r.cluster, "edge"))
	}
	if r.podMode {
		t.Error("the default install mode read as pod mode")
	}
	// The probes' plan from the real render: the worker's own preflight
	// container, its namespace's Pod Security labels, the chart's image.
	image := k8sProbeImage(r)
	if r.workerNS != "aerolvm-workers" || r.namespaces["aerolvm-workers"]["pod-security.kubernetes.io/enforce"] != "privileged" ||
		k8sTemplateContainer(r.workerTemplate, "containers", "runtime") == nil || !strings.HasPrefix(image, "ghcr.io/aerol-ai/aerolvm:") {
		t.Errorf("probes read worker namespace %q (labels %v), image %q, template %v", r.workerNS, r.namespaces, image, r.workerTemplate != nil)
	}
	plan := k8sPlanProbes(r, image, true)
	var planned []string
	for _, p := range plan {
		for _, c := range p.containers {
			planned = append(planned, p.name+"/"+c["name"].(string)+" "+strings.Join(k8sStrings(c["command"]), " "))
		}
	}
	if got := strings.Join(planned, "\n"); got != strings.Join([]string{
		"gateways/link sandboxd preflight --dial link.a.example:443 --server-name aerolvm-cluster-node --insecure -o json",
		"gateways/join sandboxd preflight --dial join.a.example:443 --server-name aerolvm-cluster-node --insecure -o json",
		"operator/api sandboxd preflight --dial api.a.example:443 -o json --ca-file /ca/ca.crt",
		"pool-general/machine sandboxd preflight --pod -o json",
		"pool-general/join sandboxd preflight --dial join.a.example:443 --server-name aerolvm-cluster-node --insecure -o json",
	}, "\n") {
		t.Errorf("probe plan:\n%s", got)
	}
	// Each probe goes where the chart puts its part.
	r = render("--set", "cluster.gateways.nodeSelector.pool=gw", "--set", "cluster.operator.nodeSelector.pool=sys",
		"--set", "cluster.workerPools[0].nodeSelector.pool=general", "--set", "cluster.workerPools[0].name=general",
		"--set", "cluster.workerPools[0].runtimes[0]=gvisor", "--set", "cluster.workerPools[0].machine.cpu=4",
		"--set", "cluster.workerPools[0].machine.memoryGiB=8", "--set", "cluster.workerPools[0].minWorkers=1", "--set", "cluster.workerPools[0].maxWorkers=2")
	plan = k8sPlanProbes(r, image, false)
	for i, want := range []string{"gw", "sys", "general"} {
		if got := k8sDigStr(plan[i].place.nodeSelector, "pool"); got != want {
			t.Errorf("%s placed on pool=%q, want %q", plan[i].name, got, want)
		}
	}
	// The worker egress policy, as the chart renders it: public addresses,
	// and the ranges networkPolicy.extraEgressCIDRs opens; IPv6 stays shut.
	r = render("--set", "networkPolicy.extraEgressCIDRs[0]=10.20.0.0/16")
	if r.workerEgress == nil {
		t.Fatal("no worker egress policy read from the render")
	}
	for addr, want := range map[string]bool{"203.0.113.7:443": true, "10.20.1.1:443": true, "10.1.1.1:443": false, "192.168.1.1:443": false, "[2001:db8::1]:443": false} {
		if got := r.workerEgress.allows(netip.MustParseAddrPort(addr)); got != want {
			t.Errorf("the chart's worker egress policy allows %s: %v, want %v", addr, got, want)
		}
	}
	if r = render("--set", "networkPolicy.enabled=false"); r.workerEgress != nil {
		t.Error("a worker egress policy with networkPolicy.enabled=false")
	}

	// A certificate you bring: no Certificate, the AerolCluster names it.
	r = render("--set", "edge.certManager.issuerRef.name=", "--set", "edge.existingTLSSecret=my-edge")
	if r.edgeIssuer != nil || k8sDigStr(r.cluster, "edge", "tlsSecret") != "my-edge" {
		t.Errorf("brought certificate: issuer %v, edge %v", r.edgeIssuer, k8sDig(r.cluster, "edge"))
	}

	// acme-dns: the chart's own Issuer, and the login's name on the
	// AerolCluster.
	r = render("--set", "edge.certManager.issuerRef.name=", "--set", "edge.acmeDNS.host=https://auth.acme-dns.example", "--set", "edge.acmeDNS.loginSecret=acme-login")
	kind, name := k8sDigStr(r.edgeIssuer, "kind"), k8sDigStr(r.edgeIssuer, "name")
	if !r.chartIssuers[kind+"/"+name] || k8sDigStr(r.clusterAnn, "aerolvm.io/edge-acme-dns-login") != "acme-login" {
		t.Errorf("acme-dns: issuer %s/%s (chart's %v), annotations %v", kind, name, r.chartIssuers, r.clusterAnn)
	}

	// Pod mode: the RuntimeClasses the workers name.
	r = render("--set", "edge.enabled=false", "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true", "--set", "podMode.runtimeClasses.gvisor=gvisor")
	if !r.podMode || strings.Join(r.podClasses, ",") != "gvisor" || !strings.HasSuffix(r.shape(), ", pod mode") {
		t.Errorf("pod mode %v, classes %v, shape %q", r.podMode, r.podClasses, r.shape())
	}
	if plan := k8sPlanProbes(r, k8sProbeImage(r), false); len(plan) != 4 || plan[3].runtimeClass != "gvisor" || len(plan[2].containers) != 1 || k8sProbeImage(r) == "" {
		t.Errorf("pod mode probes %+v", plan)
	}

	// A self-run cell with servers: their StorageClass.
	r = render("--set", "cluster.orchestrator.remote=null", "--set", "cluster.externalCA.rolePins=null", "--set", "cluster.servers.count=3", "--set", "cluster.servers.storage.storageClassName=gp3")
	if n, _ := k8sDig(r.cluster, "servers", "count").(int); n != 3 || k8sDigStr(r.cluster, "servers", "storage", "storageClassName") != "gp3" || r.remote() != nil {
		t.Errorf("servers %v", k8sDig(r.cluster, "servers"))
	}
}

const pfChartValues = `mode: cluster
cluster:
  name: cell-b
  zones: [z-a]
  workerPools:
    - name: general
      runtimes: [gvisor]
      machine: { cpu: 4, memoryGiB: 8 }
      minWorkers: 1
      maxWorkers: 2
  orchestrator:
    remote:
      apiURL: https://api.a.example
      joinURL: https://join.a.example:443
      endpoints: ["link.a.example:443"]
      enrollmentSecret: enroll
      caBundleSecret: bundle
      dataRing: { wrappedKeySecret: ring, keyStoreSecret: keystore, provider: awskms }
      subCAIssuerRef: { kind: ClusterIssuer, name: bank-root }
  externalCA:
    issuerRef: { kind: ClusterIssuer, name: data-plane-ca }
    rolePins:
      orchestrator: ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
      dataPlane: ["sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
edge:
  enabled: true
  domain: byoc.example
  certManager: { issuerRef: { kind: ClusterIssuer, name: edge-ca } }
`

// preflightChartHelm is pkg/daemon's chartHelm: HELM or helm on PATH, 3.8
// or later, else a skip (a failure with AEROLVM_CHART_TOOLS=require).
func preflightChartHelm(t *testing.T) string {
	t.Helper()
	path := os.Getenv("HELM")
	if path == "" {
		path, _ = exec.LookPath("helm")
	}
	fail := t.Skipf
	if os.Getenv("AEROLVM_CHART_TOOLS") == "require" {
		fail = t.Fatalf
	}
	if path == "" {
		fail("helm not found; set HELM or AEROLVM_CHART_TOOLS=require")
		return ""
	}
	out, err := exec.Command(path, "version", "--template", "{{.Version}}").Output()
	var major, minor int
	if _, serr := fmt.Sscanf(strings.TrimSpace(string(out)), "v%d.%d", &major, &minor); err != nil || serr != nil || major != 3 || minor < 8 {
		fail("helm %q is not 3.8 or later; set HELM", strings.TrimSpace(string(out)))
	}
	return path
}

// cert-manager's cluster resource namespace, as its controller sees it:
// $(VAR) expanded the kubelet's way, never a namespace named "$(...)".
func TestK8sCertManagerClusterNS(t *testing.T) {
	deploy := func(ns, args, env string) string {
		return `{"items":[{"metadata":{"namespace":"` + ns + `"},"spec":{"template":{"spec":{"containers":[{"args":[` + args + `],"env":[` + env + `]}]}}}}]}`
	}
	fieldRef := `{"name":"POD_NAMESPACE","valueFrom":{"fieldRef":{"fieldPath":"metadata.namespace"}}}`
	for _, tc := range []struct {
		name, deployments, want, err string
	}{
		{"the chart's: $(POD_NAMESPACE) from a fieldRef", pfCertManager, "cert-manager", ""},
		{"a name", deploy("cm", `"--cluster-resource-namespace=pki"`, ""), "pki", ""},
		{"a name as the next argument", deploy("cm", `"--cluster-resource-namespace","pki"`, ""), "pki", ""},
		{"the last one wins", deploy("cm", `"--cluster-resource-namespace=pki","--cluster-resource-namespace=$(POD_NAMESPACE)"`, fieldRef), "cm", ""},
		{"not given: cert-manager's default", deploy("cm", `"--v=2"`, ""), "kube-system", ""},
		{"a variable with a value", deploy("cm", `"--cluster-resource-namespace=$(NS)"`, `{"name":"NS","value":"pki"}`), "pki", ""},
		{"a value made of an earlier variable", deploy("cm", `"--cluster-resource-namespace=$(NS)"`, fieldRef+`,{"name":"NS","value":"$(POD_NAMESPACE)-pki"}`), "cm-pki", ""},
		{"a variable from elsewhere", deploy("cm", `"--cluster-resource-namespace=$(NS)"`, `{"name":"NS","valueFrom":{"configMapKeyRef":{"name":"x","key":"ns"}}}`), "",
			"cert-manager's controller has --cluster-resource-namespace=$(NS), which preflight cannot resolve: its env sets that variable from neither a value nor metadata.namespace"},
		{"a variable set later from elsewhere", deploy("cm", `"--cluster-resource-namespace=$(POD_NAMESPACE)"`, fieldRef+`,{"name":"POD_NAMESPACE","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}`), "",
			"--cluster-resource-namespace=$(POD_NAMESPACE), which preflight cannot resolve"},
		{"a variable not set at all", deploy("cm", `"--cluster-resource-namespace=$(POD_NAMESPACE)"`, ""), "", "--cluster-resource-namespace=$(POD_NAMESPACE), which preflight cannot resolve"},
		// $$ is the kubelet's escape: the namespace is "$(NS)" as written.
		{"an escaped variable", deploy("cm", `"--cluster-resource-namespace=$$(NS)"`, `{"name":"NS","value":"pki"}`), "", "--cluster-resource-namespace=$(NS), which preflight cannot resolve"},
		{"empty", deploy("cm", `"--cluster-resource-namespace="`, ""), "", "cert-manager's controller has an empty --cluster-resource-namespace"},
		{"a config file and no flag", deploy("cm", `"--config=/var/cert-manager/config/config.yaml"`, ""), "",
			"cert-manager's controller has no --cluster-resource-namespace and reads a config file (--config=/var/cert-manager/config/config.yaml), which may set it and which preflight does not read"},
		{"a config file and the flag", deploy("cm", `"--config","/c.yaml","--cluster-resource-namespace=pki"`, ""), "pki", ""},
		{"no controller", `{"items":[]}`, "", "found no cert-manager controller Deployment"},
		{"not JSON", `{`, "", "kubectl output: unexpected end of JSON input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kube := preflightKube{"get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json": tc.deployments}
			got, err := k8sCertManagerClusterNS(context.Background(), k8sEnv{kubectl: kube.run})
			if got != tc.want || (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("%q, %v; want %q, %q", got, err, tc.want, tc.err)
			}
		})
	}
	if _, err := k8sCertManagerClusterNS(context.Background(), k8sEnv{kubectl: preflightKube{}.run}); err == nil {
		t.Fatal("no error when the Deployments cannot be listed")
	}
}

// The kubelet's expansion (k8s.io/kubernetes third_party/forked/golang/expansion).
func TestK8sExpandVars(t *testing.T) {
	vars := map[string]string{"A": "x", "EMPTY": ""}
	for in, want := range map[string]string{
		"$(A)":       "x",
		"a$(A)b$(A)": "axbx",
		"$(EMPTY)-":  "-",
		"$(B)":       "$(B)",
		"$$(A)":      "$(A)",
		"$$":         "$",
		"$(A":        "$(A",
		"$x":         "$x",
		"a$":         "a$",
		"$":          "$",
		"":           "",
	} {
		if got := k8sExpandVars(in, vars); got != want {
			t.Errorf("k8sExpandVars(%q) = %q, want %q", in, got, want)
		}
	}
}

// A CA issuer's own CA and those above it, each once, in the order found.
func TestK8sCAAncestry(t *testing.T) {
	root := pfCA("root", nil, false)
	mid := pfCA("mid", root, false)
	own := pfCA("own", mid, false)
	stray := pfCA("stray", nil, false)
	names := func(cs []*x509.Certificate) string {
		var n []string
		for _, c := range cs {
			n = append(n, c.Subject.CommonName)
		}
		return strings.Join(n, ",")
	}
	for _, tc := range []struct {
		certs []*x509.Certificate
		want  string
	}{
		{nil, ""},
		{[]*x509.Certificate{own.cert}, "own"},
		// ca.crt listed out of order, with a stray and the root twice.
		{[]*x509.Certificate{own.cert, root.cert, stray.cert, mid.cert, root.cert}, "own,mid,root"},
		{[]*x509.Certificate{root.cert, root.cert}, "root"},
	} {
		if got := names(k8sCAAncestry(tc.certs)); got != tc.want {
			t.Errorf("%s: got %s, want %s", names(tc.certs), got, tc.want)
		}
	}
}
