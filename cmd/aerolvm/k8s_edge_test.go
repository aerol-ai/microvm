package main

import (
	"cmp"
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
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

const (
	edgeTestDomain = "sbx.example.com"
	edgeTestLB     = "k8s-prod-gw-1.elb.eu-west-1.amazonaws.com"
)

// edgeDNS is a DNS server in a map, as the edge check asks it (rooted
// names): a name in cnames has that canonical name, a name in hosts those
// addresses, and any other name does not exist. A name under the domain
// that starts with "aerolvm-dns-check-" is the wildcard's test name,
// answered from "*.<domain>".
type edgeDNS struct {
	hosts  map[string][]string
	cnames map[string]string
	err    error
}

func (d edgeDNS) name(h string) string {
	h = strings.TrimSuffix(h, ".")
	if first, rest, ok := strings.Cut(h, "."); ok && strings.HasPrefix(first, "aerolvm-dns-check-") {
		return "*." + rest
	}
	return h
}

func (d edgeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if d.err != nil {
		return nil, d.err
	}
	h = d.name(h)
	if c, ok := d.cnames[h]; ok {
		h = c
	}
	if ips, ok := d.hosts[h]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (d edgeDNS) LookupCNAME(_ context.Context, h string) (string, error) {
	if d.err != nil {
		return "", d.err
	}
	h = d.name(h)
	if c, ok := d.cnames[h]; ok {
		return c + ".", nil
	}
	return h + ".", nil
}

// edgeCertB64 is a certificate for names that expires at notAfter, then a
// chain certificate, as PEM in base64: a Secret's tls.crt as kubectl's
// jsonpath prints it.
func edgeCertB64(t *testing.T, notAfter time.Time, names ...string) string {
	t.Helper()
	var out []byte
	for i, ns := range [][]string{names, {"chain.example"}} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "R11"}, DNSNames: ns,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter.Add(time.Duration(i) * 365 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return base64.StdEncoding.EncodeToString(out)
}

// edgeWorkers is the cluster fixture's worker with the edge on: its agent
// serves the domain, and it mounts the certificate the operator copied.
var edgeWorkers = strings.Replace(strings.Replace(k8sClusterWorkers,
	`{"name":"SB_NODE_ROLE","value":"worker"}`, `{"name":"SB_NODE_ROLE","value":"worker"},{"name":"SB_DOMAIN","value":"`+edgeTestDomain+`"}`, 1),
	`"volumes":[`, `"volumes":[{"name":"edge-tls","secret":{"secretName":"prod-edge-tls","items":[{"key":"tls.crt","path":"tls.crt"},{"key":"tls.key","path":"tls.key"}]}},`, 1)

func lbService(typ, ingress string) string {
	return `{"spec":{"type":"` + typ + `"},"status":{"loadBalancer":{"ingress":[` + ingress + `]}}}`
}

// edgeClusterK8s is a clean cluster-mode install with the edge on, behind
// its own load balancer: both edge rules pass.
func edgeClusterK8s(t *testing.T) *fakeK8s {
	f := clusterK8s()
	f.routes = nil
	f.workerPods = edgeWorkers
	f.edgeSvcs = map[string]string{"prod-gateway": lbService("LoadBalancer", `{"hostname":"`+edgeTestLB+`"}`)}
	f.secrets = map[string]string{k8sWorkerNS + "/prod-edge-tls": edgeCertB64(t, time.Now().Add(60*24*time.Hour), edgeTestDomain, "*."+edgeTestDomain)}
	f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}},
		cnames: map[string]string{edgeTestDomain: edgeTestLB, "*." + edgeTestDomain: edgeTestLB, "_acme-challenge." + edgeTestDomain: edgeTestFull}}
	// The cluster gets its certificate through acme-dns: the AerolCluster
	// names the login, whose fulldomain the _acme-challenge CNAME names.
	f.aerolClusters = map[string]string{"aerolvm-system/prod": `{"aerolvm.io/edge-acme-dns-login":"edge-acme-dns-login"}`}
	f.secrets["aerolvm-system/edge-acme-dns-login"] = base64.StdEncoding.EncodeToString([]byte(edgeTestFull))
	return f
}

const edgeTestFull = "d420c923-bbd7-4056-ab64-c3ca54c9b3cf.auth.acme-dns.example"

// The edge rules (ER15), each way the records, the load balancer and the
// certificate can stand.
func TestK8sVerifyEdge(t *testing.T) {
	soon := time.Now().Add(5*24*time.Hour + time.Hour)
	for _, tc := range []struct {
		name     string
		edit     func(t *testing.T, f *fakeK8s)
		opts     *k8sVerifyOptions
		wrap     func(k8sEnv) k8sEnv // changes the env f makes
		dns, crt string              // "result: detail" prefixes; "" = not reported
		chall    string              // the same for the _acme-challenge rule; "" = "pass: "
	}{
		{name: "records and certificate in order",
			dns:   "pass: " + edgeTestDomain + " and *." + edgeTestDomain + " point at the edge's load balancer (CNAME " + edgeTestLB + ")",
			crt:   "pass: Secret aerolvm-workers/prod-edge-tls, issued by R11, expires on ",
			chall: "pass: _acme-challenge." + edgeTestDomain + " points at " + edgeTestFull + ", the acme-dns account"},
		{name: "no _acme-challenge CNAME",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}},
					cnames: map[string]string{edgeTestDomain: edgeTestLB, "*." + edgeTestDomain: edgeTestLB}}
			},
			dns: "pass: ", crt: "pass: ",
			chall: "fail: _acme-challenge." + edgeTestDomain + " has no CNAME; point _acme-challenge." + edgeTestDomain + " (CNAME) at " + edgeTestFull},
		{name: "_acme-challenge names an old account",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}},
					cnames: map[string]string{edgeTestDomain: edgeTestLB, "*." + edgeTestDomain: edgeTestLB, "_acme-challenge." + edgeTestDomain: "0ld.auth.acme-dns.example"}}
			},
			dns: "pass: ", crt: "pass: ",
			chall: "fail: _acme-challenge." + edgeTestDomain + " points at 0ld.auth.acme-dns.example, not at the acme-dns account"},
		{name: "no acme-dns: the rule does not run",
			edit: func(t *testing.T, f *fakeK8s) { f.aerolClusters["aerolvm-system/prod"] = "" },
			dns:  "pass: ", crt: "pass: ",
			chall: "-"},
		{name: "an AerolCluster verify may not read",
			edit: func(t *testing.T, f *fakeK8s) { f.aerolClusters = nil },
			dns:  "pass: " + edgeTestDomain + " and *." + edgeTestDomain + " point at the edge's load balancer (CNAME " + edgeTestLB + "); cannot read AerolCluster aerolvm-system/prod: ", crt: "pass: ",
			chall: `skip: cannot read AerolCluster aerolvm-system/prod: Error from server (NotFound)`},
		{name: "the login is gone",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secretErrs = map[string]error{"aerolvm-system/edge-acme-dns-login": errors.New(`Error from server (NotFound): secrets "edge-acme-dns-login" not found`)}
			},
			dns: "pass: ", crt: "pass: ",
			chall: "fail: Secret aerolvm-system/edge-acme-dns-login, the acme-dns login, does not exist"},
		{name: "a login verify may not read",
			edit: func(t *testing.T, f *fakeK8s) { delete(f.secrets, "aerolvm-system/edge-acme-dns-login") },
			dns:  "pass: ", crt: "pass: ",
			chall: "skip: cannot read Secret aerolvm-system/edge-acme-dns-login: forbidden"},
		{name: "a login without its fulldomain",
			edit: func(t *testing.T, f *fakeK8s) { f.secrets["aerolvm-system/edge-acme-dns-login"] = " " }, // kubectl prints nothing for a missing key
			dns:  "pass: ", crt: "pass: ",
			chall: "fail: Secret aerolvm-system/edge-acme-dns-login has no fulldomain"},
		{name: "a fulldomain that is not base64",
			edit: func(t *testing.T, f *fakeK8s) { f.secrets["aerolvm-system/edge-acme-dns-login"] = "%%%" },
			dns:  "pass: ", crt: "pass: ",
			chall: "fail: Secret aerolvm-system/edge-acme-dns-login has no fulldomain"},
		{name: "single mode, a load balancer with an address",
			edit: func(t *testing.T, f *fakeK8s) {
				*f = *goodK8s()
				f.pods = strings.Replace(k8sGoodPods, `{"name":"SB_ROUTE_DNS_ADDR","value":"127.0.0.1:53053"}`,
					`{"name":"SB_ROUTE_DNS_ADDR","value":"127.0.0.1:53053"},{"name":"SB_DOMAIN","value":"`+edgeTestDomain+`."}`, 1)
				f.edgeSvcs = map[string]string{"aerolvm-edge": lbService("LoadBalancer", `{"ip":"203.0.113.5"}`)}
				f.secrets = map[string]string{"aerolvm/aerolvm-edge-tls": edgeCertB64(t, time.Now().Add(80*24*time.Hour), edgeTestDomain, "*."+edgeTestDomain)}
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestDomain: {"203.0.113.5"}, "*." + edgeTestDomain: {"203.0.113.5"}}}
			},
			opts: &k8sOpts,
			dns:  "pass: " + edgeTestDomain + " and *." + edgeTestDomain + " point at the edge's load balancer (A/AAAA 203.0.113.5)",
			crt:  "pass: Secret aerolvm/aerolvm-edge-tls, issued by R11"},
		{name: "an old load balancer's address",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}, edgeTestDomain: {"203.0.113.9"}},
					cnames: map[string]string{"*." + edgeTestDomain: edgeTestLB, "_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "fail: " + edgeTestDomain + " resolves to 203.0.113.9; expected the edge's load balancer, CNAME " + edgeTestLB + " (198.51.100.10). If those addresses are not the edge", crt: "pass: "},
		{name: "no records yet",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}}, cnames: map[string]string{"_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "fail: no record for " + edgeTestDomain + " and *." + edgeTestDomain, crt: "pass: "},
		{name: "a DNS that does not answer",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
			},
			dns: "skip: ", crt: "pass: "},
		{name: "a load balancer with no address yet",
			edit: func(t *testing.T, f *fakeK8s) { f.edgeSvcs["prod-gateway"] = lbService("LoadBalancer", "") },
			dns:  "skip: the edge's load balancer has no address yet", crt: "pass: "},
		{name: "behind the bank's Gateway",
			edit: func(t *testing.T, f *fakeK8s) { f.edgeSvcs["prod-gateway"] = lbService("ClusterIP", "") },
			dns:  "skip: Service prod-gateway is ClusterIP, not a load balancer", crt: "pass: "},
		{name: "kubectl output that is not a Service",
			edit: func(t *testing.T, f *fakeK8s) { f.edgeSvcs = nil },
			dns:  "skip: Service prod-gateway: kubectl output", crt: "pass: "},
		{name: "a Service verify may not read",
			wrap: func(env k8sEnv) k8sEnv {
				kubectl := env.kubectl
				env.kubectl = func(ctx context.Context, args ...string) ([]byte, error) {
					if len(args) > 2 && args[1] == "svc" && args[2] == "prod-gateway" {
						return nil, errors.New("forbidden")
					}
					return kubectl(ctx, args...)
				}
				return env
			},
			dns: "skip: cannot read Service prod-gateway: forbidden", crt: "pass: "},
		{name: "a certificate with 5 days left",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secrets[k8sWorkerNS+"/prod-edge-tls"] = edgeCertB64(t, soon, edgeTestDomain, "*."+edgeTestDomain)
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls expires on " + soon.UTC().Format(time.DateOnly) + ", in 5 days: renewals are failing"},
		{name: "an expired certificate",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secrets[k8sWorkerNS+"/prod-edge-tls"] = edgeCertB64(t, time.Now().Add(-time.Minute), edgeTestDomain, "*."+edgeTestDomain)
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls expired on "},
		{name: "a certificate without the wildcard",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secrets[k8sWorkerNS+"/prod-edge-tls"] = edgeCertB64(t, time.Now().Add(60*24*time.Hour), edgeTestDomain, "api."+edgeTestDomain)
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls does not cover *." + edgeTestDomain + "; it names " + edgeTestDomain + ", api." + edgeTestDomain},
		{name: "a certificate for another domain",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secrets[k8sWorkerNS+"/prod-edge-tls"] = edgeCertB64(t, time.Now().Add(60*24*time.Hour), "other.example", "*.other.example")
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls does not cover *." + edgeTestDomain + " and " + edgeTestDomain},
		{name: "a certificate never issued",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secretErrs = map[string]error{k8sWorkerNS + "/prod-edge-tls": errors.New(`Error from server (NotFound): secrets "prod-edge-tls" not found`)}
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls does not exist: the certificate was never issued"},
		{name: "a Secret verify may not read",
			edit: func(t *testing.T, f *fakeK8s) { f.secrets = nil },
			dns:  "pass: ", crt: "skip: cannot read Secret aerolvm-workers/prod-edge-tls: forbidden",
			chall: "skip: cannot read Secret aerolvm-system/edge-acme-dns-login: forbidden"},
		{name: "a tls.crt that is not a certificate",
			edit: func(t *testing.T, f *fakeK8s) {
				f.secrets[k8sWorkerNS+"/prod-edge-tls"] = base64.StdEncoding.EncodeToString([]byte("not a certificate"))
			},
			dns: "pass: ", crt: "fail: Secret aerolvm-workers/prod-edge-tls: tls.crt: no CERTIFICATE block"},
		{name: "an edge with no certificate mounted",
			edit: func(t *testing.T, f *fakeK8s) {
				f.workerPods = strings.Replace(edgeWorkers, `"name":"edge-tls"`, `"name":"other"`, 1)
			},
			dns: "pass: ", crt: "fail: pod prod-worker-a serves " + edgeTestDomain + " but mounts no edge-tls Secret"},
		// Review of #1940, P2-1: what the edge serves is compared with the
		// Secret when the edge answers from here.
		{name: "the edge serves the Secret's certificate",
			edit: func(t *testing.T, f *fakeK8s) {
				leaf := secretLeaf(t, f)
				f.served = func(addr, sni string) (*x509.Certificate, error) {
					if addr != "198.51.100.10:443" || sni != edgeTestDomain {
						return nil, fmt.Errorf("dialled %s for %s", addr, sni)
					}
					return leaf, nil
				}
			},
			dns: "pass: ", crt: "pass: Secret aerolvm-workers/prod-edge-tls, issued by R11, expires on "},
		{name: "the edge serves the certificate before (a refused reload)",
			edit: func(t *testing.T, f *fakeK8s) {
				old, err := k8sLeafCert([]byte(edgeCertB64(t, soon, edgeTestDomain, "*."+edgeTestDomain)))
				if err != nil {
					t.Fatal(err)
				}
				f.served = func(string, string) (*x509.Certificate, error) { return old, nil }
			},
			dns: "pass: ",
			crt: "fail: " + edgeTestDomain + ":443 serves another certificate than Secret aerolvm-workers/prod-edge-tls: it expires on " + soon.UTC().Format(time.DateOnly) + ", the Secret's on "},
		{name: "the edge does not answer from here",
			edit: func(t *testing.T, f *fakeK8s) {
				f.served = func(string, string) (*x509.Certificate, error) { return nil, errors.New("connection refused") }
			},
			dns: "pass: ", crt: "pass: Secret aerolvm-workers/prod-edge-tls, issued by R11"},
		{name: "the domain does not resolve for the TLS check",
			edit: func(t *testing.T, f *fakeK8s) {
				f.served = func(string, string) (*x509.Certificate, error) { t.Error("dialled with no address"); return nil, nil }
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}}, cnames: map[string]string{"_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "fail: no record for ", crt: "pass: Secret aerolvm-workers/prod-edge-tls, issued by R11"},
		// Review of #1940, P2-2: the AerolCluster's edge.dnsCheck settings.
		{name: "a private zone the AerolCluster accepts",
			edit: func(t *testing.T, f *fakeK8s) {
				f.aerolClusters["aerolvm-system/prod"] = `{"aerolvm.io/edge-acme-dns-login":"edge-acme-dns-login","aerolvm.io/edge-dns-also-accept":"10.0.0.0/8"}`
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}, edgeTestDomain: {"10.1.2.3"}, "*." + edgeTestDomain: {"10.1.2.3"}},
					cnames: map[string]string{"_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "pass: " + edgeTestDomain + " and *." + edgeTestDomain + " point at the edge's load balancer", crt: "pass: "},
		{name: "a private zone the AerolCluster does not accept",
			edit: func(t *testing.T, f *fakeK8s) {
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}, edgeTestDomain: {"10.1.2.3"}, "*." + edgeTestDomain: {"10.1.2.3"}},
					cnames: map[string]string{"_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "skip: " + edgeTestDomain + " resolves to 10.1.2.3", crt: "pass: "},
		{name: "DNS64 under a prefix the AerolCluster names",
			edit: func(t *testing.T, f *fakeK8s) {
				f.aerolClusters["aerolvm-system/prod"] = `{"aerolvm.io/edge-acme-dns-login":"edge-acme-dns-login","aerolvm.io/edge-dns-nat64-prefixes":"2001:db8:64::/96"}`
				f.resolver = edgeDNS{hosts: map[string][]string{edgeTestLB: {"198.51.100.10"}, edgeTestDomain: {"2001:db8:64::c633:640a"}, "*." + edgeTestDomain: {"2001:db8:64::c633:640a"}},
					cnames: map[string]string{"_acme-challenge." + edgeTestDomain: edgeTestFull}}
			},
			dns: "pass: ", crt: "pass: "},
		{name: "a dnsCheck setting that does not parse",
			edit: func(t *testing.T, f *fakeK8s) {
				f.aerolClusters["aerolvm-system/prod"] = `{"aerolvm.io/edge-acme-dns-login":"edge-acme-dns-login","aerolvm.io/edge-dns-nat64-prefixes":"64:ff9b::"}`
			},
			dns: `skip: AerolCluster aerolvm-system/prod: aerolvm.io/edge-dns-nat64-prefixes: "64:ff9b::" is not an IPv6 prefix`, crt: "pass: "},
		{name: "AerolCluster annotations that are not JSON",
			edit: func(t *testing.T, f *fakeK8s) { f.aerolClusters["aerolvm-system/prod"] = "map[a:b]" },
			dns:  "pass: " + edgeTestDomain + " and *." + edgeTestDomain + " point at the edge's load balancer (CNAME " + edgeTestLB + "); AerolCluster aerolvm-system/prod: annotations: ",
			crt:  "pass: ", chall: "skip: AerolCluster aerolvm-system/prod: annotations: "},
		{name: "no edge: neither rule runs",
			edit: func(t *testing.T, f *fakeK8s) { f.workerPods = k8sClusterWorkers }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := edgeClusterK8s(t)
			if tc.edit != nil {
				tc.edit(t, f)
			}
			opts := k8sClusterOpts
			if tc.opts != nil {
				opts = *tc.opts
			}
			env := f.env()
			if tc.wrap != nil {
				env = tc.wrap(env)
			}
			got := k8sResults(k8sVerify(context.Background(), env, opts))
			// Single mode and no edge have no acme-dns; a DNS that does not
			// answer skips this rule as it skips the records'.
			chall := cmp.Or(tc.chall, "pass: ")
			switch {
			case tc.chall == "-" || tc.opts != nil || tc.dns == "":
				chall = ""
			case tc.dns == "skip: " && tc.chall == "":
				chall = "skip: cannot look up _acme-challenge." + edgeTestDomain
			}
			for rule, want := range map[string]string{k8sRuleEdgeDNS: tc.dns, k8sRuleEdgeCert: tc.crt, k8sRuleEdgeChallenge: chall} {
				switch g, ok := got[rule]; {
				case want == "" && ok:
					t.Errorf("%s reported: %s", rule, g)
				case want != "" && !strings.HasPrefix(g, want):
					t.Errorf("%s = %q, want %q…", rule, g, want)
				}
			}
		})
	}
}

// The edge's Service is named as the chart names it: the gateways' in
// cluster mode, else the release cut to 50 characters, less a trailing
// dash, then -edge.
func TestK8sEdgeService(t *testing.T) {
	single := []k8sPod{{}}
	cluster := []k8sPod{{}}
	cluster[0].Metadata.Labels = map[string]string{"aerolvm.io/cluster": "prod"}
	long := strings.Repeat("a", 49) + "-b"
	for _, tc := range []struct {
		pods          []k8sPod
		release, want string
	}{
		{single, "aerolvm", "aerolvm-edge"},
		{single, long, strings.Repeat("a", 49) + "-edge"},
		{cluster, "aerolvm", "prod-gateway"},
	} {
		if got := k8sEdgeService(tc.pods, k8sVerifyOptions{release: tc.release, cluster: "prod"}); got != tc.want {
			t.Errorf("k8sEdgeService(%s) = %q, want %q", tc.release, got, tc.want)
		}
	}
}

func TestK8sLeafCert(t *testing.T) {
	good := edgeCertB64(t, time.Now().Add(time.Hour), edgeTestDomain)
	raw, _ := base64.StdEncoding.DecodeString(good)
	withKeyFirst := base64.StdEncoding.EncodeToString(append([]byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"), raw...))
	for _, tc := range []struct {
		name, in, err string
	}{
		{"the leaf of a chain", good + "\n", ""},
		{"a key block before it", withKeyFirst, ""},
		{"not base64", "%%%", "not base64"},
		{"no certificate", base64.StdEncoding.EncodeToString([]byte("hello")), "no CERTIFICATE block"},
		{"a bad certificate", base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")), "x509"},
	} {
		cert, err := k8sLeafCert([]byte(tc.in))
		switch {
		case tc.err == "" && (err != nil || cert.DNSNames[0] != edgeTestDomain):
			t.Errorf("%s: %v", tc.name, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.err)
		}
	}
}

// secretLeaf is the leaf of the fixture's edge Secret.
func secretLeaf(t *testing.T, f *fakeK8s) *x509.Certificate {
	t.Helper()
	leaf, err := k8sLeafCert([]byte(f.secrets[k8sWorkerNS+"/prod-edge-tls"]))
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// The edge checks ask --dns-server's servers when given, else this
// machine's resolver; a test's own resolver wins over both. A
// --dns-server verify cannot use is a usage error.
func TestK8sResolver(t *testing.T) {
	if r := k8sResolver(k8sEnv{}, k8sVerifyOptions{}); r != net.DefaultResolver {
		t.Fatalf("no --dns-server: %v", r)
	}
	r := k8sResolver(k8sEnv{}, k8sVerifyOptions{dnsServers: []string{"192.0.2.53"}})
	want, err := edgedns.NewResolver([]string{"192.0.2.53"})
	if err != nil {
		t.Fatal(err)
	}
	if r == nil || r == edgedns.Resolver(net.DefaultResolver) || fmt.Sprintf("%T", r) != fmt.Sprintf("%T", want) {
		t.Fatalf("--dns-server: %#v; want edgedns.NewResolver's %T", r, want)
	}
	if r := k8sResolver(k8sEnv{}, k8sVerifyOptions{dnsServers: []string{"a b"}}); r != net.DefaultResolver {
		t.Fatalf("a server runK8s refuses: %v", r)
	}
	own := &edgeDNS{}
	if r := k8sResolver(k8sEnv{resolver: own}, k8sVerifyOptions{dnsServers: []string{"192.0.2.53"}}); r != edgedns.Resolver(own) {
		t.Fatalf("the env's resolver lost: %v", r)
	}

	h := newHarness(t)
	if code := h.run("k8s", "verify", "--dns-server", "1.1.1.1,a b"); code != exitUsage || !strings.Contains(h.stderr.String(), `--dns-server: DNS server "a b": not an address`) {
		t.Fatalf("exit %d, stderr %s", code, h.stderr.String())
	}
	for in, want := range map[string]string{"": "", " 192.0.2.53 , tcp://127.0.0.1:5353,": "192.0.2.53|tcp://127.0.0.1:5353"} {
		if got, err := k8sDNSServers(in); err != nil || strings.Join(got, "|") != want {
			t.Errorf("k8sDNSServers(%q) = %q, %v", in, got, err)
		}
	}
}
