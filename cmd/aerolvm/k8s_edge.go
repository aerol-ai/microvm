package main

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge's two DNS records and its certificate (plans/managed-sandbox-
// plane.md Phase 6 item 2, ER15). AerolVM writes no record and calls no DNS
// provider; verify reads what is there, as a client sees it, whoever wrote
// it. Both checks run only when the install has an edge (an agent with
// SB_DOMAIN).
const (
	k8sRuleEdgeDNS  = "the edge domain and its wildcard point at the edge's load balancer"
	k8sRuleEdgeCert = "the edge certificate covers the domain and its wildcard, with 14 days or more left"
	// Warns, never fails (k8sEdgeChain).
	k8sRuleEdgeChain = "the edge certificate's chain leads to a root this machine trusts"
	// Only with acme-dns (cluster mode, edge.acmeDNS).
	k8sRuleEdgeChallenge = "the _acme-challenge record points at the edge's acme-dns account"
)

// k8sEdgeCertMinLeft is the least time left verify passes, the same as
// the edge certificate alerts': cert-manager renews with 30 days left, so
// less than 14 means renewals have failed for two weeks.
const k8sEdgeCertMinLeft = 14 * 24 * time.Hour

// k8sEdgeDNSTimeout bounds the DNS lookups, so a resolver that does not
// answer holds verify up this long at most.
const k8sEdgeDNSTimeout = 10 * time.Second

// k8sAnnotationACMEDNSLogin is the AerolCluster annotation that names the
// acme-dns login Secret (the chart's edge.acmeDNS.loginSecret; the
// operator's AnnotationEdgeACMEDNSLogin).
const k8sAnnotationACMEDNSLogin = "aerolvm.io/edge-acme-dns-login"

// k8sEdgeChecks checks the edge's records and certificate, or returns nil
// when the install has no edge.
func k8sEdgeChecks(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions) []k8sCheck {
	pod, domain := k8sEdgePod(pods)
	if domain == "" {
		return nil
	}
	if !k8sIsCluster(pods) {
		return append([]k8sCheck{k8sEdgeDNS(ctx, env, pods, o, domain, nil, nil)}, k8sEdgeCert(ctx, env, o, pod, domain)...)
	}
	// Cluster mode: the AerolCluster carries the DNS check's settings
	// (edge.dnsCheck) and names the acme-dns login (edge.acmeDNS).
	ann, annErr := k8sAerolClusterAnnotations(ctx, env, o)
	checks := append([]k8sCheck{k8sEdgeDNS(ctx, env, pods, o, domain, ann, annErr)}, k8sEdgeCert(ctx, env, o, pod, domain)...)
	return append(checks, k8sEdgeChallenge(ctx, env, o, domain, ann, annErr)...)
}

// k8sAerolClusterAnnotations reads the AerolCluster's annotations.
func k8sAerolClusterAnnotations(ctx context.Context, env k8sEnv, o k8sVerifyOptions) (map[string]string, error) {
	raw, err := env.kubectl(ctx, "get", "aerolcluster", o.cluster, "-n", o.namespace, "-o", "jsonpath={.metadata.annotations}")
	if err != nil {
		return nil, fmt.Errorf("cannot read AerolCluster %s/%s: %w", o.namespace, o.cluster, err)
	}
	ann := map[string]string{}
	if s := strings.TrimSpace(string(raw)); s != "" {
		if err := json.Unmarshal([]byte(s), &ann); err != nil {
			return nil, fmt.Errorf("AerolCluster %s/%s: annotations: %w", o.namespace, o.cluster, err)
		}
	}
	return ann, nil
}

// k8sEdgePod is the first pod whose agent serves the edge, and its domain.
func k8sEdgePod(pods []k8sPod) (k8sPod, string) {
	for _, p := range pods {
		if d := strings.TrimSuffix(p.k8sAgentSetting("SB_DOMAIN"), "."); d != "" {
			return p, d
		}
	}
	return k8sPod{}, ""
}

// k8sEdgeService is the Service in front of the edge: the gateways' in
// cluster mode (its pods carry the AerolCluster's label), else single
// mode's <release>-edge, named as the chart's aerolvm.name names it.
func k8sEdgeService(pods []k8sPod, o k8sVerifyOptions) string {
	if k8sIsCluster(pods) {
		return o.cluster + "-gateway"
	}
	return k8sChartName(o.release) + "-edge"
}

// k8sChartName is the chart's aerolvm.name for a release
// (charts/aerolvm/templates/_helpers.tpl): its first 50 characters, less
// a trailing "-". The chart's own object names start with it.
func k8sChartName(release string) string {
	if len(release) > 50 {
		release = release[:50]
	}
	return strings.TrimSuffix(release, "-")
}

// k8sNodeServiceAccount is the account the chart makes for the nodes, in
// the release's namespace and the worker namespace, when
// audit.credentials.serviceAccount.create is set (aerolvm.nodeServiceAccount).
func k8sNodeServiceAccount(release string) string {
	return k8sChartName(release) + "-node"
}

// k8sIsCluster reports a cluster-mode install: its pods carry the
// AerolCluster's label.
func k8sIsCluster(pods []k8sPod) bool {
	for _, p := range pods {
		if p.Metadata.Labels["aerolvm.io/cluster"] != "" {
			return true
		}
	}
	return false
}

// k8sService is the part of a Service verify reads.
type k8sService struct {
	Spec struct {
		Type string `json:"type"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// k8sEdgeDNS checks that domain and a random name under it resolve to the
// edge Service's load balancer, with this machine's resolver (or
// --dns-server's): what a client sees. A proxy in front fails on purpose
// (edgedns.Check). In cluster mode, ann (the AerolCluster's annotations)
// adds the addresses edge.dnsCheck.alsoAccept accepts and its NAT64
// prefixes; edge.dnsCheck.nameservers is the operator's, often reachable
// only from inside the cluster, so verify keeps to --dns-server.
func k8sEdgeDNS(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions, domain string, ann map[string]string, annErr error) k8sCheck {
	const name = k8sRuleEdgeDNS
	// An AerolCluster verify may not read still leaves the records to
	// check, without the settings: say so with the result.
	var settings edgedns.Settings
	note := ""
	if annErr != nil {
		note = "; " + annErr.Error() + ", so its edge.dnsCheck.alsoAccept and nat64Prefixes were not used"
	} else if s, err := edgedns.SettingsFrom(ann); err != nil {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("AerolCluster %s/%s: %v", o.namespace, o.cluster, err)}
	} else {
		settings = s
	}
	svcName := k8sEdgeService(pods, o)
	raw, err := env.kubectl(ctx, "get", "svc", svcName, "-n", o.namespace, "-o", "json")
	if err != nil {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("cannot read Service %s: %v", svcName, err)}
	}
	var svc k8sService
	if err := json.Unmarshal(raw, &svc); err != nil {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("Service %s: kubectl output: %v", svcName, err)}
	}
	if svc.Spec.Type != "LoadBalancer" {
		return k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("Service %s is %s, not a load balancer: point %s and *.%s at what fronts it (behind your own Gateway, the route checks cover it)",
			svcName, svc.Spec.Type, domain, domain)}
	}
	var edge []string
	for _, in := range svc.Status.LoadBalancer.Ingress {
		edge = append(edge, in.Hostname, in.IP)
	}
	lctx, cancel := context.WithTimeout(ctx, k8sEdgeDNSTimeout)
	defer cancel()
	res := edgedns.Check(lctx, k8sResolver(env, o), domain, edge, edgedns.ProbeLabel(), settings.Options)
	switch {
	case res.OK:
		return k8sCheck{Name: name, Result: k8sPass, Detail: res.Message + note}
	case res.Known:
		return k8sCheck{Name: name, Result: k8sFail, Detail: res.Message + note}
	}
	return k8sCheck{Name: name, Result: k8sSkip, Detail: res.Message + note}
}

// k8sDNSServers is --dns-server's comma-separated list, each entry one
// edgedns.NewResolver takes.
func k8sDNSServers(list string) ([]string, error) {
	var out []string
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	if _, err := edgedns.NewResolver(out); err != nil {
		return nil, err
	}
	return out, nil
}

// k8sResolver is the DNS the edge checks ask: env's (tests), else
// --dns-server's, else this machine's. runK8s has already refused a
// --dns-server NewResolver cannot use.
func k8sResolver(env k8sEnv, o k8sVerifyOptions) edgedns.Resolver {
	if env.resolver != nil {
		return env.resolver
	}
	r, err := edgedns.NewResolver(o.dnsServers)
	if err != nil {
		return net.DefaultResolver
	}
	return r
}

// k8sEdgeChallenge checks, when the AerolCluster gets its certificate
// through acme-dns (the chart's edge.acmeDNS), that _acme-challenge.domain
// is a CNAME to the account's fulldomain. Without it the first issue or
// the next renewal fails. It asks kubectl for the login Secret's
// fulldomain key alone (jsonpath): kubectl receives the whole Secret, the
// password included, but prints only that key, so the password never
// reaches this process. It returns nil when the cluster does not use
// acme-dns.
func k8sEdgeChallenge(ctx context.Context, env k8sEnv, o k8sVerifyOptions, domain string, ann map[string]string, annErr error) []k8sCheck {
	const name = k8sRuleEdgeChallenge
	if annErr != nil {
		return []k8sCheck{{Name: name, Result: k8sSkip, Detail: annErr.Error()}}
	}
	login := strings.TrimSpace(ann[k8sAnnotationACMEDNSLogin])
	if login == "" {
		return nil
	}
	where := fmt.Sprintf("Secret %s/%s", o.namespace, login)
	raw, err := env.kubectl(ctx, "get", "secret", login, "-n", o.namespace, "-o", "jsonpath={.data.fulldomain}")
	switch {
	case err != nil && strings.Contains(err.Error(), "NotFound"):
		return []k8sCheck{{Name: name, Result: k8sFail, Detail: where + ", the acme-dns login, does not exist: cert-manager cannot answer a challenge"}}
	case err != nil:
		return []k8sCheck{{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("cannot read %s: %v", where, err)}}
	}
	full, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || strings.TrimSpace(string(full)) == "" {
		return []k8sCheck{{Name: name, Result: k8sFail, Detail: where + " has no fulldomain: it needs acme-dns's /register answer"}}
	}
	lctx, cancel := context.WithTimeout(ctx, k8sEdgeDNSTimeout)
	defer cancel()
	res := edgedns.CheckChallenge(lctx, k8sResolver(env, o), domain, string(full))
	switch {
	case res.OK:
		return []k8sCheck{{Name: name, Result: k8sPass, Detail: res.Message}}
	case res.Known:
		return []k8sCheck{{Name: name, Result: k8sFail, Detail: res.Message}}
	}
	return []k8sCheck{{Name: name, Result: k8sSkip, Detail: res.Message}}
}

// k8sEdgeCert checks the certificate in the Secret the edge pod mounts as
// edge-tls, and returns two checks. k8sRuleEdgeCert: it names domain and
// *.domain, and has 14 days or more left. Then, when domain:443 answers
// from this machine, the certificate the edge serves must be the Secret's:
// Caddy keeps serving the one before when it refuses a reload (review of
// #1940, P2-1). k8sRuleEdgeChain: k8sEdgeChain. It asks kubectl for
// tls.crt alone (jsonpath): kubectl receives the whole Secret, tls.key
// included, but prints only tls.crt, so the key never reaches this
// process.
func k8sEdgeCert(ctx context.Context, env k8sEnv, o k8sVerifyOptions, pod k8sPod, domain string) []k8sCheck {
	certs, where, failed := k8sEdgeSecretCerts(ctx, env, pod, domain)
	if failed != nil {
		return []k8sCheck{*failed, {Name: k8sRuleEdgeChain, Result: k8sSkip, Detail: "no certificate to check: " + failed.Detail}}
	}
	return []k8sCheck{k8sEdgeLeaf(ctx, env, o, domain, where, certs[0]), k8sEdgeChain(env, where, certs)}
}

// k8sEdgeSecretCerts reads the certificates in the edge pod's edge-tls
// Secret, leaf first, and names the Secret. When it cannot, failed is
// k8sRuleEdgeCert's check that says why.
func k8sEdgeSecretCerts(ctx context.Context, env k8sEnv, pod k8sPod, domain string) (certs []*x509.Certificate, where string, failed *k8sCheck) {
	const name = k8sRuleEdgeCert
	secret := ""
	for _, v := range pod.Spec.Volumes {
		if v.Name == "edge-tls" && v.Secret != nil {
			secret = v.Secret.SecretName
		}
	}
	if secret == "" {
		return nil, "", &k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("pod %s serves %s but mounts no edge-tls Secret", pod.Metadata.Name, domain)}
	}
	where = fmt.Sprintf("Secret %s/%s", pod.Metadata.Namespace, secret)
	raw, err := env.kubectl(ctx, "get", "secret", secret, "-n", pod.Metadata.Namespace, "-o", `jsonpath={.data.tls\.crt}`)
	switch {
	case err != nil && strings.Contains(err.Error(), "NotFound"):
		return nil, where, &k8sCheck{Name: name, Result: k8sFail, Detail: where + " does not exist: the certificate was never issued (with cert-manager, read the Certificate's events)"}
	case err != nil:
		return nil, where, &k8sCheck{Name: name, Result: k8sSkip, Detail: fmt.Sprintf("cannot read %s: %v", where, err)}
	}
	certs, err = k8sCertChain(raw)
	if err != nil {
		return nil, where, &k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s: tls.crt: %v", where, err)}
	}
	return certs, where, nil
}

// k8sEdgeLeaf is k8sRuleEdgeCert's check of cert, the leaf in where.
func k8sEdgeLeaf(ctx context.Context, env k8sEnv, o k8sVerifyOptions, domain, where string, cert *x509.Certificate) k8sCheck {
	const name = k8sRuleEdgeCert
	// A random name stands for *.domain: a certificate that lists only
	// some sandbox names does not cover the next one.
	var uncovered []string
	for shown, host := range map[string]string{domain: domain, "*." + domain: edgedns.ProbeLabel() + "." + domain} {
		if cert.VerifyHostname(host) != nil {
			uncovered = append(uncovered, shown)
		}
	}
	if len(uncovered) > 0 {
		slices.Sort(uncovered)
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s does not cover %s; it names %s", where, strings.Join(uncovered, " and "), strings.Join(cert.DNSNames, ", "))}
	}
	left := time.Until(cert.NotAfter)
	expires := cert.NotAfter.UTC().Format(time.DateOnly)
	switch {
	case left <= 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s expired on %s: the API host and every sandbox link fail TLS", where, expires)}
	case left < k8sEdgeCertMinLeft:
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s expires on %s, in %d days: renewals are failing, or nothing renews a certificate you brought", where, expires, int(left.Hours()/24))}
	}
	detail := fmt.Sprintf("%s, issued by %s, expires on %s (%d days)", where, k8sIssuer(cert), expires, int(left.Hours()/24))
	served, err := k8sServedCert(ctx, env, o, domain)
	switch {
	case err != nil:
		return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%s; what the edge serves was not compared: %v", detail, err)}
	case !served.Equal(cert):
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("%s:443 serves another certificate than %s: it expires on %s, the Secret's on %s. The edge has not taken the Secret's: its pods' logs say why (\"did not reload\"). Right after a renewal, wait two minutes and run verify again",
			domain, where, served.NotAfter.UTC().Format(time.DateOnly), expires)}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: detail + "; " + domain + ":443 serves it"}
}

// k8sEdgeChain warns, and never fails, when the Secret's certificates do
// not lead to a root this machine trusts (review of #1940, P3-R2-6). A
// tls.crt without its intermediate certificate, a certificate from a
// staging CA, or a self-signed one is served like any other: sandboxd's
// handshake reads it without checking whom it trusts, so the edge metrics
// and the other rules stay quiet while every client that does not trust
// the issuer fails. A warning, not a failure: a private CA that this
// machine does not trust may be right for the clients that use the edge.
//
// The roots are this machine's (env.roots in tests). On Linux,
// SSL_CERT_FILE and SSL_CERT_DIR choose them. On macOS and Windows the
// system verifier decides, and it may fetch a missing intermediate that
// other clients would not.
func k8sEdgeChain(env k8sEnv, where string, certs []*x509.Certificate) k8sCheck {
	const name = k8sRuleEdgeChain
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	chains, err := certs[0].Verify(x509.VerifyOptions{Roots: env.roots, Intermediates: intermediates})
	if err != nil {
		return k8sCheck{Name: name, Result: k8sWarn, Detail: fmt.Sprintf("%s, issued by %s, does not lead to a root this machine trusts (%v). Clients that do not trust %s fail TLS. Put the intermediate certificates after yours in tls.crt. With a private CA that your clients trust, this warning is expected",
			where, k8sIssuer(certs[0]), err, k8sIssuer(certs[0]))}
	}
	chain := chains[0]
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("%s leads to %s in %d certificates", where, k8sSubject(chain[len(chain)-1]), len(chain))}
}

// k8sIssuer names who issued cert, as people know it.
func k8sIssuer(cert *x509.Certificate) string {
	return cmp.Or(cert.Issuer.CommonName, cert.Issuer.String(), "an issuer with no name")
}

// k8sSubject names cert, as people know it.
func k8sSubject(cert *x509.Certificate) string {
	return cmp.Or(cert.Subject.CommonName, cert.Subject.String(), "a root with no name")
}

// k8sServedCert reads the leaf certificate domain:443 serves, reached at
// the first address the edge checks' resolver gives.
func k8sServedCert(ctx context.Context, env k8sEnv, o k8sVerifyOptions, domain string) (*x509.Certificate, error) {
	if env.servedCert == nil {
		return nil, errors.New("no TLS client")
	}
	lctx, cancel := context.WithTimeout(ctx, k8sEdgeDNSTimeout)
	defer cancel()
	addrs, err := k8sResolver(env, o).LookupHost(lctx, domain)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("%s does not resolve from here (%v)", domain, err)
	}
	cert, err := env.servedCert(lctx, net.JoinHostPort(addrs[0], "443"), domain)
	if err != nil {
		return nil, fmt.Errorf("%s:443 did not answer from here: %w", domain, err)
	}
	return cert, nil
}

// k8sCertChain is the certificates of a base64 PEM file, as kubectl prints
// a Secret's tls.crt: the leaf first, then its chain. Blocks of another
// type are skipped. A chain certificate that does not parse is left out,
// and the chain rule then finds the chain incomplete; a leaf that does not
// parse is an error.
func k8sCertChain(b64 []byte) ([]*x509.Certificate, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		return nil, fmt.Errorf("not base64: %w", err)
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		switch {
		case err != nil && len(certs) == 0:
			return nil, err
		case err == nil:
			certs = append(certs, cert)
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no CERTIFICATE block")
	}
	return certs, nil
}
