package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// edgeCertPEM is a certificate that expires at notAfter.
func edgeCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.acme.aerol.cloud"}, NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// edgeCluster is a bootstrapped remote cell with an Aerol name, its
// gateways' load balancer, its edge certificate, and EdgeDNS True.
func edgeCluster(t *testing.T, notAfter time.Time) (*v1.AerolCluster, *corev1.Service, *corev1.Secret) {
	t.Helper()
	c := bootstrapped(remoteCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: "acme.aerol.cloud", TLSSecret: "edge-tls", Records: v1.EdgeRecordsAerol}
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: CondEdgeDNS, Status: metav1.ConditionTrue, Reason: "Pointed", Message: "acme.aerol.cloud and *.acme.aerol.cloud point at the edge"})
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: GatewayService(c.Name), Namespace: c.Namespace},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{
			{Hostname: "lb.example.net"}, {IP: "34.120.7.10"}, {IP: "34.120.7.10"},
		}}},
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "edge-tls", Namespace: c.Namespace},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: edgeCertPEM(t, notAfter), corev1.TLSPrivateKeyKey: []byte("k")},
	}
	return c, svc, sec
}

// The report goes when it changes and every edgeReportEvery; a cell that
// takes none is asked again after edgeReportIdle; a refused report is one
// Warning event per report; any other failure is tried again after
// edgeReportRetry.
func TestReportEdgeStateWhenDue(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	c, svc, sec := edgeCluster(t, notAfter)
	r, api, cl := clusterRig(t, c, svc, sec)
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	ctx := context.Background()
	refused := &aerolapi.Error{Status: http.StatusBadRequest, Code: edgedns.ErrCodeInvalidReport, Reason: "address 10.0.0.5 is not a public address"}
	moveLB := func(ip string) {
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip}}
		if err := cl.Status().Update(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}
	renewed := notAfter.Add(60 * 24 * time.Hour)
	renewCert := func() {
		sec.Data[corev1.TLSCertKey] = edgeCertPEM(t, renewed)
		if err := cl.Update(ctx, sec); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		name    string
		advance time.Duration
		edit    func()
		err     error
		sent    bool
		event   string
		// certNotAfter, when set, is the expiry the post must carry.
		certNotAfter time.Time
	}{
		{name: "the first pass", sent: true},
		{name: "unchanged, a minute later", advance: time.Minute},
		{name: "unchanged, edgeReportEvery later", advance: edgeReportEvery - time.Minute, sent: true},
		{name: "the load balancer moved", advance: time.Second, edit: func() { moveLB("34.120.7.11") }, sent: true},
		// A renewed certificate reaches the cell at once, not at the next
		// edgeReportEvery post.
		{name: "only the certificate renewed", advance: time.Second, edit: renewCert, sent: true, certNotAfter: renewed},
		{name: "a leader change", advance: time.Second, edit: func() { moveLB("34.120.7.12") }, err: &aerolapi.Error{Status: http.StatusServiceUnavailable, Code: edgedns.ErrCodeNotLeader}, sent: true},
		{name: "before edgeReportRetry", advance: 10 * time.Second},
		{name: "after edgeReportRetry", advance: edgeReportRetry, err: errors.New("dial tcp: refused"), sent: true},
		{name: "after edgeReportRetry again", advance: edgeReportRetry, err: &aerolapi.Error{Status: http.StatusConflict, Code: edgedns.ErrCodeNoRecordedDomain}, sent: true},
		{name: "no recorded domain: not before edgeReportIdle", advance: edgeReportEvery, edit: func() { moveLB("34.120.7.13") }},
		{name: "a cell before the route", advance: edgeReportIdle, err: &aerolapi.Error{Status: http.StatusNotFound}, sent: true},
		{name: "before the route: not before edgeReportIdle", advance: edgeReportEvery},
		{name: "after it, edgeReportIdle again", advance: edgeReportIdle - edgeReportEvery, err: refused, sent: true, event: "Warning EdgeStateRefused"},
		{name: "the same report refused again", advance: edgeReportEvery, err: refused, sent: true},
		{name: "a new report refused", advance: time.Second, edit: func() { moveLB("10.0.0.5") }, err: refused, sent: true, event: "Warning EdgeStateRefused"},
		{name: "not the operator's credential", advance: time.Second, edit: func() { moveLB("34.120.7.14") }, err: &aerolapi.Error{Status: http.StatusForbidden, Code: edgedns.ErrCodeNotOperator}, sent: true, event: "Warning EdgeStateRefused"},
		{name: "taken again", advance: edgeReportEvery, sent: true},
	} {
		now = now.Add(step.advance)
		if step.edit != nil {
			step.edit()
		}
		api.edgeReportErr = step.err
		before := len(api.edgeReports)
		drainRecorder(r)
		r.reportEdgeState(ctx, c, api)
		if sent := len(api.edgeReports) > before; sent != step.sent {
			t.Fatalf("%s: sent = %v, want %v", step.name, sent, step.sent)
		}
		if !step.certNotAfter.IsZero() {
			if got := api.edgeReports[len(api.edgeReports)-1].CertNotAfterUnix; got != step.certNotAfter.Unix() {
				t.Fatalf("%s: the post says the certificate ends at %d, want %d", step.name, got, step.certNotAfter.Unix())
			}
		}
		got := strings.Join(drainRecorder(r), "\n")
		if (step.event == "") != (got == "") || !strings.Contains(got, step.event) {
			t.Fatalf("%s: events %q, want %q", step.name, got, step.event)
		}
	}
	first := api.edgeReports[0]
	want := edgedns.Report{
		Domain: "acme.aerol.cloud", Addresses: []string{"34.120.7.10", "lb.example.net"},
		DNS:              edgedns.DNSState{Status: edgedns.DNSStatusTrue, Reason: "Pointed", Message: "acme.aerol.cloud and *.acme.aerol.cloud point at the edge"},
		CertNotAfterUnix: notAfter.Unix(),
	}
	if !sameEdgeReport(first, want) {
		t.Fatalf("first report = %+v, want %+v", first, want)
	}
	if _, err := first.Check(edgedns.Rules{Domain: "acme.aerol.cloud", HostZones: []string{"example.net"}}); err != nil {
		t.Fatalf("the cell would refuse the report: %v", err)
	}

	// A deleted cluster's memory goes with it.
	r.forgetEdge(types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
	if _, ok := r.edgeReported[types.NamespacedName{Namespace: c.Namespace, Name: c.Name}]; ok {
		t.Fatal("forgetEdge kept the last report")
	}
}

// Only a data plane whose orchestrator is a remote cell, with an Aerol
// name (records: aerol, the opt-in) and an edge domain, reports, and only
// once it can read its gateways' Service. Each row takes one of those
// away from an edge that reports.
func TestReportEdgeStateOnlyOnARemoteCellWithAnAerolName(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(c *v1.AerolCluster)
		noService bool
		sent      bool
	}{
		{name: "all of them", sent: true},
		{name: "a cell of its own", edit: func(c *v1.AerolCluster) { c.Spec.Orchestrator = nil }},
		{name: "no edge domain", edit: func(c *v1.AerolCluster) { c.Spec.Edge.Domain = "" }},
		// An install that keeps the chart's default, or uses ExternalDNS,
		// has its own name.
		{name: "records manual (the default)", edit: func(c *v1.AerolCluster) { c.Spec.Edge.Records = "" }},
		{name: "records externalDNS", edit: func(c *v1.AerolCluster) { c.Spec.Edge.Records = "externalDNS" }},
		{name: "no gateways' Service to read yet", noService: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, svc, sec := edgeCluster(t, time.Now().Add(time.Hour))
			if tc.edit != nil {
				tc.edit(c)
			}
			objs := []client.Object{sec}
			if !tc.noService {
				objs = append(objs, svc)
			}
			r, api, _ := clusterRig(t, c, objs...)
			r.reportEdgeState(context.Background(), c, api)
			if sent := len(api.edgeReports) == 1; sent != tc.sent {
				t.Fatalf("sent = %v, want %v: %+v", sent, tc.sent, api.edgeReports)
			}
		})
	}
}

// What the report says when the edge is not plain: behind the bank's
// Gateway, no load balancer, more addresses than a report takes, no DNS
// check yet, and no certificate that can be read.
func TestEdgeReportContents(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("the gateways' Service not there yet", func(t *testing.T) {
		c, _, sec := edgeCluster(t, notAfter)
		r, _, _ := clusterRig(t, c, sec)
		if _, _, ok := r.edgeReport(ctx, c); ok {
			t.Fatal("a report with no Service to read")
		}
	})
	t.Run("behind the bank's Gateway", func(t *testing.T) {
		c, _, sec := edgeCluster(t, notAfter)
		c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"}
		r, _, _ := clusterRig(t, c, sec)
		rep, _, ok := r.edgeReport(ctx, c)
		if !ok || len(rep.Addresses) != 0 || rep.CertNotAfterUnix != notAfter.Unix() {
			t.Fatalf("report = %+v %v, want no addresses", rep, ok)
		}
	})
	t.Run("not a load balancer", func(t *testing.T) {
		c, svc, sec := edgeCluster(t, notAfter)
		svc.Spec.Type = corev1.ServiceTypeClusterIP
		r, _, _ := clusterRig(t, c, svc, sec)
		if rep, _, ok := r.edgeReport(ctx, c); !ok || len(rep.Addresses) != 0 {
			t.Fatalf("report = %+v %v, want no addresses", rep, ok)
		}
	})
	t.Run("more addresses than a report takes", func(t *testing.T) {
		c, svc, sec := edgeCluster(t, notAfter)
		svc.Status.LoadBalancer.Ingress = nil
		for _, ip := range []string{"34.120.7.19", "34.120.7.18", "34.120.7.17", "34.120.7.16", "34.120.7.15", "34.120.7.14", "34.120.7.13", "34.120.7.12", "34.120.7.11", "34.120.7.10"} {
			svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, corev1.LoadBalancerIngress{IP: ip})
		}
		r, _, _ := clusterRig(t, c, svc, sec)
		rep, why, _ := r.edgeReport(ctx, c)
		if len(rep.Addresses) != edgedns.MaxReportAddresses || rep.Addresses[0] != "34.120.7.10" || !slices.IsSorted(rep.Addresses) {
			t.Fatalf("addresses = %v, want the first %d in order", rep.Addresses, edgedns.MaxReportAddresses)
		}
		// The cut is said, once per change (reportEdgeState).
		if !strings.Contains(why, "has 10 addresses, and a report takes at most 8: it leaves out 34.120.7.18, 34.120.7.19,") {
			t.Fatalf("why = %q, want it to name the 2 addresses left out", why)
		}
	})
	t.Run("no DNS check yet", func(t *testing.T) {
		c, svc, sec := edgeCluster(t, notAfter)
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeDNS)
		r, _, _ := clusterRig(t, c, svc, sec)
		if rep, _, _ := r.edgeReport(ctx, c); rep.DNS.Status != edgedns.DNSStatusUnknown || rep.DNS.Reason != "NotChecked" {
			t.Fatalf("DNS = %+v, want Unknown NotChecked", rep.DNS)
		}
	})
	for name, edit := range map[string]func(c *v1.AerolCluster, sec *corev1.Secret){
		"no TLS Secret named":   func(c *v1.AerolCluster, _ *corev1.Secret) { c.Spec.Edge.TLSSecret = "" },
		"the Secret not issued": func(c *v1.AerolCluster, _ *corev1.Secret) { c.Spec.Edge.TLSSecret = "not-yet" },
		"no PEM":                func(_ *v1.AerolCluster, sec *corev1.Secret) { sec.Data[corev1.TLSCertKey] = []byte("not pem") },
		// A good certificate's bytes, in a block that is not one.
		"a key, not certificate": func(_ *v1.AerolCluster, sec *corev1.Secret) {
			block, _ := pem.Decode(sec.Data[corev1.TLSCertKey])
			sec.Data[corev1.TLSCertKey] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block.Bytes})
		},
		"a broken certificate": func(_ *v1.AerolCluster, sec *corev1.Secret) {
			sec.Data[corev1.TLSCertKey] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2}})
		},
		"expiry before 1970": func(_ *v1.AerolCluster, sec *corev1.Secret) {
			sec.Data[corev1.TLSCertKey] = edgeCertPEM(t, time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC))
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, svc, sec := edgeCluster(t, notAfter)
			edit(c, sec)
			r, _, _ := clusterRig(t, c, svc, sec)
			if rep, _, ok := r.edgeReport(ctx, c); !ok || rep.CertNotAfterUnix != 0 {
				t.Fatalf("report = %+v %v, want no certificate time", rep, ok)
			}
		})
	}
}
