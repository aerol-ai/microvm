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
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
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

// edgeFile is the report in the cluster's edge-report ConfigMap and the
// ConfigMap's resourceVersion; ok is false while there is none.
func edgeFile(t *testing.T, cl client.Client, c *v1.AerolCluster) (rep edgedns.Report, rv string, ok bool) {
	t.Helper()
	var cm corev1.ConfigMap
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: c.Namespace, Name: EdgeReportConfigMap(c.Name)}, &cm); err != nil {
		return edgedns.Report{}, "", false
	}
	rep, err := edgedns.DecodeReport([]byte(cm.Data[EdgeReportKey]))
	if err != nil {
		t.Fatalf("the edge report file does not read as a report: %v: %q", err, cm.Data[EdgeReportKey])
	}
	return rep, cm.ResourceVersion, true
}

// The report is written to the ConfigMap the gateways mount when it
// changes, and only then: the gateways send it again every 5 minutes
// themselves. A renewed certificate reaches the file at once. The file is
// the cluster's, with its labels, and reads as the cell will check it.
func TestReportEdgeStateWritesTheFile(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	c, svc, sec := edgeCluster(t, notAfter)
	r, _, cl := clusterRig(t, c, svc, sec)
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	ctx := context.Background()
	moveLB := func(ip string) {
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip}}
		if err := cl.Status().Update(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}
	renewed := notAfter.Add(60 * 24 * time.Hour)
	var lastRV string
	var lastGen uint64
	for _, step := range []struct {
		name    string
		advance time.Duration
		edit    func()
		written bool
		addrs   []string
		expiry  time.Time
	}{
		{name: "the first pass", written: true, addrs: []string{"34.120.7.10", "lb.example.net"}, expiry: notAfter},
		{name: "unchanged, a minute later", advance: time.Minute, addrs: []string{"34.120.7.10", "lb.example.net"}, expiry: notAfter},
		{name: "unchanged, edgeReportEvery later", advance: edgeReportEvery, addrs: []string{"34.120.7.10", "lb.example.net"}, expiry: notAfter},
		{name: "the load balancer moved", advance: time.Second, edit: func() { moveLB("34.120.7.11") }, written: true, addrs: []string{"34.120.7.11"}, expiry: notAfter},
		{name: "only the certificate renewed", advance: time.Second, edit: func() {
			sec.Data[corev1.TLSCertKey] = edgeCertPEM(t, renewed)
			if err := cl.Update(ctx, sec); err != nil {
				t.Fatal(err)
			}
		}, written: true, addrs: []string{"34.120.7.11"}, expiry: renewed},
	} {
		now = now.Add(step.advance)
		if step.edit != nil {
			step.edit()
		}
		drainRecorder(r)
		r.reportEdgeState(ctx, c)
		rep, rv, ok := edgeFile(t, cl, c)
		if !ok || (rv != lastRV) != step.written {
			t.Fatalf("%s: written = %v (file there %v), want %v", step.name, rv != lastRV, ok, step.written)
		}
		lastRV = rv
		if step.written != (rep.Generation > lastGen) || (step.written && rep.Generation < uint64(now.Unix())) {
			t.Fatalf("%s: generation %d after %d at %d, written %v", step.name, rep.Generation, lastGen, now.Unix(), step.written)
		}
		lastGen = rep.Generation
		if !slices.Equal(rep.Addresses, step.addrs) || rep.CertNotAfterUnix != step.expiry.Unix() {
			t.Fatalf("%s: the file says %+v, want %q and expiry %d", step.name, rep, step.addrs, step.expiry.Unix())
		}
		if got := drainRecorder(r); len(got) != 0 {
			t.Fatalf("%s: events %q", step.name, got)
		}
	}
	rep, _, _ := edgeFile(t, cl, c)
	want := edgedns.Report{
		Domain: "acme.aerol.cloud", Addresses: []string{"34.120.7.11"},
		DNS:              edgedns.DNSState{Status: edgedns.DNSStatusTrue, Reason: "Pointed", Message: "acme.aerol.cloud and *.acme.aerol.cloud point at the edge"},
		CertNotAfterUnix: renewed.Unix(),
	}
	if !sameEdgeReport(rep, want) {
		t.Fatalf("file = %+v, want %+v", rep, want)
	}
	if _, err := rep.Check(edgedns.Rules{Domain: "acme.aerol.cloud", HostZones: []string{"example.net"}}); err != nil {
		t.Fatalf("the cell would refuse the report: %v", err)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EdgeReportConfigMap(c.Name)}, &cm); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(&cm, c) || cm.Labels[LabelCluster] != c.Name || len(cm.Data) != 1 {
		t.Fatalf("the ConfigMap = %+v, want the cluster's, with one key", cm.ObjectMeta)
	}

	// A deleted cluster's memory goes with it.
	r.forgetEdge(types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
	if _, ok := r.edgeReported[types.NamespacedName{Namespace: c.Namespace, Name: c.Name}]; ok {
		t.Fatal("forgetEdge kept the last report")
	}
}

// Only a data plane whose orchestrator is a remote cell, with an Aerol
// name (records: aerol, the opt-in) and an edge domain, writes the report,
// and only once it can read its gateways' Service. Each row takes one of
// those away from an edge that reports.
func TestReportEdgeStateOnlyOnARemoteCellWithAnAerolName(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(c *v1.AerolCluster)
		noService bool
		written   bool
	}{
		{name: "all of them", written: true},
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
			r, _, cl := clusterRig(t, c, objs...)
			r.PodEdgeReport = func(context.Context, *corev1.Pod) (*models.EdgeReportStatus, error) {
				t.Fatal("probed a gateway with no report written")
				return nil, nil
			}
			r.reportEdgeState(context.Background(), c)
			if _, _, written := edgeFile(t, cl, c); written != tc.written {
				t.Fatalf("written = %v, want %v", written, tc.written)
			}
		})
	}
}

func sameEdgeReport(a, b edgedns.Report) bool {
	return a.Domain == b.Domain && slices.Equal(a.Addresses, b.Addresses) && a.DNS == b.DNS && a.CertNotAfterUnix == b.CertNotAfterUnix
}

// edgeGateway is a gateway pod of c: running, with an address, unless
// edit says otherwise.
func edgeGateway(c *v1.AerolCluster, name, ip string, edit ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: map[string]string{LabelCluster: c.Name, LabelComponent: v1.RoleGateway}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
	for _, e := range edit {
		e(p)
	}
	return p
}

// What the cell made of the report, as the gateways' /health says it: a
// refusal of the report this operator wrote is one Warning for each
// report and code; an outcome for another report, a taken one, or a
// gateway that does not answer says nothing; no gateway that sends the
// report at all is one EdgeStateNotSent for each report. The gateways are
// read once every edgeProbeEvery, and only running ones with an address.
func TestReportEdgeStateReadsTheGateways(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	c, svc, sec := edgeCluster(t, notAfter)
	pods := []client.Object{
		edgeGateway(c, "gw-a", "10.0.0.1"), edgeGateway(c, "gw-b", "10.0.0.2"), edgeGateway(c, "gw-c", "10.0.0.3"),
		edgeGateway(c, "gw-pending", "10.0.0.4", func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending }),
		edgeGateway(c, "gw-no-ip", ""),
		// Another cluster's gateway, and this cluster's worker.
		edgeGateway(c, "other-gw", "10.0.0.5", func(p *corev1.Pod) { p.Labels[LabelCluster] = "other" }),
		edgeGateway(c, "wkr", "10.0.0.6", func(p *corev1.Pod) { p.Labels[LabelComponent] = v1.RoleWorker }),
	}
	r, _, cl := clusterRig(t, c, append([]client.Object{svc, sec}, pods...)...)
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	ctx := context.Background()
	var (
		mu      sync.Mutex
		answers map[string]*models.EdgeReportStatus
		probed  []string
	)
	r.PodEdgeReport = func(_ context.Context, p *corev1.Pod) (*models.EdgeReportStatus, error) {
		mu.Lock()
		defer mu.Unlock()
		probed = append(probed, p.Name)
		st, ok := answers[p.Name]
		if !ok {
			return nil, errors.New("connection refused")
		}
		return st, nil
	}
	moveLB := func(ip string) {
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: ip}}
		if err := cl.Status().Update(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}
	digest := func() string {
		var cm corev1.ConfigMap
		if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EdgeReportConfigMap(c.Name)}, &cm); err != nil {
			t.Fatal(err)
		}
		return edgedns.ReportDigest([]byte(cm.Data[EdgeReportKey]))
	}
	fileNow := func() string {
		var cm corev1.ConfigMap
		if err := cl.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EdgeReportConfigMap(c.Name)}, &cm); err != nil {
			return ""
		}
		return cm.Data[EdgeReportKey]
	}
	st := func(state, code, report string) *models.EdgeReportStatus {
		return &models.EdgeReportStatus{State: state, Code: code, Report: report}
	}
	const current = "current"
	for _, step := range []struct {
		name    string
		advance time.Duration
		edit    func()
		// answers, with "current" for the digest of the file now.
		answers map[string]*models.EdgeReportStatus
		probed  bool
		event   string
		// says is in the event, when set: the wait it gives (#2311).
		says string
	}{
		{name: "taken everywhere", answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportTaken, "", current), "gw-b": st(edgedns.GatewayReportTaken, "", current), "gw-c": st(edgedns.GatewayReportTaken, "", current)},
			probed: true},
		{name: "refused, but read before edgeProbeEvery", advance: edgeProbeEvery - time.Second, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, current)}},
		{name: "refused by one, the others do not answer", advance: time.Second, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, current)},
			probed: true, event: "Warning EdgeStateRefused", says: "send it again when it changes, and every 5m0s."},
		{name: "the same refusal again", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, current), "gw-b": st(edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, current)},
			probed: true},
		{name: "another code for the same report", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeNoRolePins, current), "gw-b": st(edgedns.GatewayReportTaken, "", current)},
			probed: true, event: "Warning EdgeStateRefused"},
		// A cell with no edge domain: asked again every hour; the other
		// gateways' refusal waits 5 minutes. Each wait is said once.
		{name: "no edge domain on the cell", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeNoRecordedDomain, current), "gw-b": st(edgedns.GatewayReportRefused, edgedns.ErrCodeNoRolePins, current), "gw-c": st(edgedns.GatewayReportRefused, edgedns.ErrCodeNoRolePins, current)},
			probed: true, event: "Warning EdgeStateRefused", says: "no edge domain set; the gateways ask again every 1h0m0s. The gateways send it again when it changes, and every 5m0s."},
		// A new file: the gateways still show the old one's outcome.
		{name: "a new report, the old one's refusal", advance: edgeProbeEvery, edit: func() { moveLB("34.120.7.12") }, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportRefused, edgedns.ErrCodeNoRolePins, "old")},
			probed: true},
		{name: "a gateway cannot read the file", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportBadFile, edgedns.GatewayCodeNotAReport, current)},
			probed: true, event: "Warning EdgeStateRefused", says: "A gateway that cannot read the file sends nothing until it changes."},
		{name: "failed, not refused: the gateways try again", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{
			"gw-a": st(edgedns.GatewayReportFailed, edgedns.GatewayCodeUnreachable, current), "gw-b": st(edgedns.GatewayReportWaiting, "", "")},
			probed: true},
		{name: "no gateway sends it", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{"gw-a": nil, "gw-b": nil},
			probed: true, event: "Warning EdgeStateNotSent"},
		{name: "still none", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{"gw-a": nil, "gw-b": nil, "gw-c": nil},
			probed: true},
		{name: "one sends it", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{"gw-a": nil, "gw-b": st(edgedns.GatewayReportTaken, "", current)},
			probed: true},
		{name: "a new report none sends", advance: edgeProbeEvery, edit: func() { moveLB("34.120.7.13") }, answers: map[string]*models.EdgeReportStatus{"gw-a": nil},
			probed: true, event: "Warning EdgeStateNotSent"},
		{name: "no gateway answers", advance: edgeProbeEvery, answers: map[string]*models.EdgeReportStatus{}, probed: true},
	} {
		now = now.Add(step.advance)
		if step.edit != nil {
			step.edit()
		}
		// The answers name the digest of the file this pass writes.
		rep, _, _ := r.edgeReport(ctx, c)
		d := edgedns.ReportDigest([]byte(edgeReportBody(fileNow(), rep, now)))
		mu.Lock()
		answers, probed = map[string]*models.EdgeReportStatus{}, nil
		for k, v := range step.answers {
			if v != nil && v.Report == current {
				cp := *v
				cp.Report = d
				v = &cp
			}
			answers[k] = v
		}
		mu.Unlock()
		drainRecorder(r)
		r.reportEdgeState(ctx, c)
		if got := digest(); got != d {
			t.Fatalf("%s: the file's digest %s, want %s", step.name, got, d)
		}
		slices.Sort(probed)
		if got := len(probed) > 0; got != step.probed {
			t.Fatalf("%s: probed %v, want %v", step.name, probed, step.probed)
		}
		if step.probed && !slices.Equal(probed, []string{"gw-a", "gw-b", "gw-c"}) {
			t.Fatalf("%s: probed %v, want the three running gateways", step.name, probed)
		}
		got := strings.Join(drainRecorder(r), "\n")
		if (step.event == "") != (got == "") || !strings.Contains(got, step.event) {
			t.Fatalf("%s: events %q, want %q", step.name, got, step.event)
		}
		if !strings.Contains(got, step.says) {
			t.Fatalf("%s: events %q, want one that says %q", step.name, got, step.says)
		}
		if strings.Contains(got, "10.0.0") || strings.Contains(got, "34.120.7") {
			t.Fatalf("%s: an event names an address: %q", step.name, got)
		}
	}
}

// The file over the one there now (#2311): the same report keeps the
// file as it is, so nothing is written; a change counts the generation
// up, to at least the time in Unix seconds.
func TestEdgeReportBody(t *testing.T) {
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	rep := edgedns.Report{Domain: "acme.aerol.cloud", Addresses: []string{"34.120.7.10"}, DNS: edgedns.DNSState{Status: edgedns.DNSStatusTrue}}
	with := func(r edgedns.Report, g uint64) edgedns.Report {
		r.Generation = g
		return r
	}
	moved := rep
	moved.Addresses = []string{"34.120.7.11"}
	for _, tc := range []struct {
		name string
		old  string
		rep  edgedns.Report
		want uint64
		same bool // the old file, byte for byte
	}{
		{name: "no file yet", rep: rep, want: uint64(now.Unix())},
		{name: "a file that is not a report", old: "{", rep: rep, want: uint64(now.Unix())},
		{name: "the same report", old: edgeReportFile(with(rep, 41)), rep: rep, want: 41, same: true},
		{name: "the same report, from an operator before generations", old: edgeReportFile(rep), rep: rep, want: 0, same: true},
		{name: "a change, over a generation ahead of the clock", old: edgeReportFile(with(rep, uint64(now.Unix())+100)), rep: moved, want: uint64(now.Unix()) + 101},
		{name: "a change, over a small generation", old: edgeReportFile(with(rep, 3)), rep: moved, want: uint64(now.Unix())},
	} {
		got := edgeReportBody(tc.old, tc.rep, now)
		if tc.same != (got == tc.old) {
			t.Fatalf("%s: kept the old file %v, want %v", tc.name, got == tc.old, tc.same)
		}
		r, err := edgedns.DecodeReport([]byte(got))
		if err != nil || r.Generation != tc.want || !slices.Equal(r.Addresses, tc.rep.Addresses) {
			t.Fatalf("%s: %+v, %v; want generation %d and %q", tc.name, r, err, tc.want, tc.rep.Addresses)
		}
	}
	// A clock before 1970 still counts up from the file.
	if r, _ := edgedns.DecodeReport([]byte(edgeReportBody(edgeReportFile(with(rep, 7)), moved, time.Unix(-5, 0)))); r.Generation != 8 {
		t.Fatalf("a clock before 1970: generation %d, want 8", r.Generation)
	}
}

// The gateways' report mount: only with an Aerol name on a remote cell's
// gateway, a whole-directory mount of the optional ConfigMap, read-only,
// and sandboxd pointed at the file. A worker gets none.
func TestAddEdgeReport(t *testing.T) {
	tpls := templates(t)
	stamp := func(c *v1.AerolCluster, n *v1.AerolNode, tmpl string) *corev1.Pod {
		t.Helper()
		tm, err := ParsePodTemplate(tpls.Data[tmpl])
		if err != nil {
			t.Fatal(err)
		}
		in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: testNS, Version: "v0.7.2", PVC: "data-x"}
		if tmpl == TemplateWorker {
			in.Pool, in.Namespace = &c.Spec.WorkerPools[0], testWorkerNS
		}
		pod, err := Stamp(tm, in)
		if err != nil {
			t.Fatal(err)
		}
		return pod
	}
	reportEnv := func(p *corev1.Pod) (string, bool) {
		for _, e := range p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)].Env {
			if e.Name == "SB_CLUSTER_EDGE_REPORT_FILE" {
				return e.Value, true
			}
		}
		return "", false
	}
	c, _, _ := edgeCluster(t, time.Now().Add(time.Hour))
	gw := stamp(c, node("prod-gateway-0", v1.RoleGateway, "", "z-a"), TemplateGateway)
	wk := stamp(c, node("prod-worker-0", v1.RoleWorker, "", "z-a"), TemplateWorker)
	if f, _ := reportEnv(gw); f != "/etc/aerolvm/edge-report/report.json" {
		t.Fatal("the gateway is not pointed at the report")
	}
	var vol *corev1.Volume
	for i := range gw.Spec.Volumes {
		if gw.Spec.Volumes[i].Name == EdgeReportVolume {
			vol = &gw.Spec.Volumes[i]
		}
	}
	if vol == nil || vol.ConfigMap == nil || vol.ConfigMap.Name != EdgeReportConfigMap(c.Name) || vol.ConfigMap.Optional == nil || !*vol.ConfigMap.Optional ||
		len(vol.ConfigMap.Items) != 1 || vol.ConfigMap.Items[0].Key != EdgeReportKey {
		t.Fatalf("the report volume = %+v", vol)
	}
	agent := gw.Spec.Containers[containerIndex(gw.Spec.Containers, AgentContainer)]
	mounted := false
	for _, m := range agent.VolumeMounts {
		if m.Name == EdgeReportVolume {
			mounted = m.MountPath == "/etc/aerolvm/edge-report" && m.ReadOnly && m.SubPath == ""
		}
	}
	if !mounted {
		t.Fatalf("the agent's mounts = %+v", agent.VolumeMounts)
	}
	if _, ok := reportEnv(wk); ok {
		t.Fatal("a worker is pointed at the report")
	}
	for _, edit := range []func(*v1.AerolCluster){
		func(c *v1.AerolCluster) { c.Spec.Edge.Records = "" },
		func(c *v1.AerolCluster) { c.Spec.Edge.Domain = "" },
	} {
		cc := c.DeepCopy()
		edit(cc)
		g := stamp(cc, node("prod-gateway-0", v1.RoleGateway, "", "z-a"), TemplateGateway)
		if _, ok := reportEnv(g); ok {
			t.Fatalf("records %q, domain %q: the gateway is pointed at a report", cc.Spec.Edge.Records, cc.Spec.Edge.Domain)
		}
		for _, v := range g.Spec.Volumes {
			if v.Name == EdgeReportVolume {
				t.Fatalf("records %q, domain %q: the gateway mounts the report", cc.Spec.Edge.Records, cc.Spec.Edge.Domain)
			}
		}
	}
}

// podEdgeReport reads edge_report from /health, and none when the field
// is not there.
func TestFetchEdgeReport(t *testing.T) {
	for _, tc := range []struct {
		body string
		want *models.EdgeReportStatus
	}{
		{`{"status":"ok","edge_report":{"state":"refused","code":"not_gateway","report":"abc"}}`, &models.EdgeReportStatus{State: "refused", Code: "not_gateway", Report: "abc"}},
		{`{"status":"ok"}`, nil},
	} {
		// podEdgeReport dials the pod's API port; the same read through
		// fetchHealth, which it calls.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
		var h struct {
			EdgeReport *models.EdgeReportStatus `json:"edge_report"`
		}
		err := fetchHealth(context.Background(), srv.Client(), srv.URL+"/health", &h)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if (h.EdgeReport == nil) != (tc.want == nil) || (tc.want != nil && *h.EdgeReport != *tc.want) {
			t.Fatalf("%s: edge_report = %+v, want %+v", tc.body, h.EdgeReport, tc.want)
		}
	}
	if _, err := podEdgeReport(context.Background(), &corev1.Pod{Status: corev1.PodStatus{PodIP: "not an ip"}}); err == nil {
		t.Fatal("a pod with no usable address answered")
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
