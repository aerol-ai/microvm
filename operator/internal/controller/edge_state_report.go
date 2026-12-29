package controller

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The edge state report (plans/managed-sandbox-plane.md Phase 6 item 2,
// errata E-3; pkg/edgedns report.go and gateway_report.go). On a data
// plane whose orchestrator is a remote cell, with an Aerol name
// (edge.records: aerol, the opt-in), the cell must know what the edge
// looks like: the gateways' load balancer addresses (on AWS, the Network
// Load Balancer's, which this operator looks up: edgeReport), the EdgeDNS
// condition, and when the edge certificate expires. Aerol's fleet manager
// reads the report on the cell to point an Aerol name at the edge. AerolVM
// still calls no DNS provider: this only says what the edge is.
//
// The cell takes the report only from the data plane's own gateways, each
// as itself over its link (#2268): whoever holds the enrollment credential
// is not proven to be the data plane, while a gateway's certificate, under
// the cell's role pins, is. So this operator writes the report to the
// ConfigMap <cluster>-edge-report (reportsEdgeState, addEdgeReport mounts
// it in every gateway), and the gateways send it: on each change, when the
// cell has a new leader or a new term, and every 5 minutes. Each change
// has a higher generation than the last (edgeReportBody), so the cell's
// leader can drop a report a gateway still has from before it: the
// kubelet gives each gateway the new file at its own time (#2311).
// Kubernetes RBAC on that one ConfigMap guards the hand-off: only this
// operator writes ConfigMaps in the cell's namespace, and those who can
// change it can change the gateways too.
//
// What the cell made of it shows on each gateway's /health (edge_report:
// a state, a code, and which report). This operator reads that every
// edgeProbeEvery. A report the cell refuses, or a file a gateway cannot
// read, is a Warning event EdgeStateRefused, once for each report and
// code. When no gateway's /health has edge_report, no gateway sends the
// report (a sandboxd from before #2268): a Warning EdgeStateNotSent, once
// for each report.

const (
	// EdgeReportVolume holds a gateway's edge state report file.
	EdgeReportVolume = "edge-report"
	// edgeReportDir is where it is mounted. A whole-directory mount, never
	// subPath: the kubelet swaps a ConfigMap's files in place only in a
	// directory mount, and the gateway re-reads the file every 5 seconds.
	edgeReportDir = "/etc/aerolvm/edge-report"
	// EdgeReportKey is the ConfigMap key and the file's name.
	EdgeReportKey = "report.json"
	// edgeProbeEvery is how often the gateways' /health is read for what
	// the cell made of the report. The kubelet takes up to a minute or so
	// to swap a changed file in, and a gateway sends it within 5 seconds
	// of that.
	edgeProbeEvery = time.Minute
)

// EdgeReportConfigMap holds a remote data plane's edge state report.
func EdgeReportConfigMap(cluster string) string { return cluster + "-edge-report" }

// reportsEdgeState: a data plane whose orchestrator is a remote cell, with
// an Aerol name. Only it writes the report, and only its gateways mount
// it, so the default (records: manual) changes nothing.
func reportsEdgeState(c *v1.AerolCluster) bool {
	return remoteOrchestrator(c) != nil && c.Spec.Edge.Domain != "" && c.Spec.Edge.Records == v1.EdgeRecordsAerol
}

// addEdgeReport mounts the report in a gateway and points sandboxd at it
// (SB_CLUSTER_EDGE_REPORT_FILE). Optional: the operator writes it once
// the gateways' load balancer has addresses, after the gateways start,
// and the kubelet fills the volume in when it is made.
func addEdgeReport(spec *corev1.PodSpec, c *v1.AerolCluster) []corev1.EnvVar {
	if !reportsEdgeState(c) {
		return nil
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: EdgeReportVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: EdgeReportConfigMap(c.Name)},
			Items:                []corev1.KeyToPath{{Key: EdgeReportKey, Path: EdgeReportKey}},
			Optional:             ptr(true),
		},
	}})
	i := containerIndex(spec.Containers, AgentContainer)
	spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
		corev1.VolumeMount{Name: EdgeReportVolume, MountPath: edgeReportDir, ReadOnly: true})
	return []corev1.EnvVar{{Name: "SB_CLUSTER_EDGE_REPORT_FILE", Value: edgeReportDir + "/" + EdgeReportKey}}
}

// edgeReportSent is what this operator keeps of one cluster's report.
type edgeReportSent struct {
	// digest names the report file last written (edgedns.ReportDigest).
	digest string
	// why is set when this operator left load balancer addresses out of
	// the report itself (edgeReport): its Warning event goes once for each
	// reason.
	why string
	// probedAt is when the gateways' /health was last read.
	probedAt time.Time
	// refused is the last report, state and code an EdgeStateRefused
	// event named; notSent the last report an EdgeStateNotSent named.
	refused, notSent string
}

// edgeReportFile is the report as the gateways read it. A Report is
// strings and numbers, so Marshal does not fail.
func edgeReportFile(rep edgedns.Report) string {
	raw, _ := json.Marshal(rep)
	return string(raw) + "\n"
}

// edgeReportBody is the file to write over old, the one there now. The
// same report keeps old as it is, generation and all, so a pass that
// changes nothing writes nothing. A change gets a generation above old's,
// and at least now in Unix seconds, so a ConfigMap made again from nothing
// still counts up. The cell's leader drops a report older than the one it
// took a few minutes ago: the kubelet gives each gateway the new file at
// its own time (#2311).
func edgeReportBody(old string, rep edgedns.Report, now time.Time) string {
	prev, err := edgedns.DecodeReport([]byte(old))
	if err == nil {
		rep.Generation = prev.Generation
		if edgeReportFile(rep) == old {
			return old
		}
	}
	rep.Generation = max(prev.Generation+1, uint64(max(now.Unix(), 0)))
	return edgeReportFile(rep)
}

// reportEdgeState writes the edge state report and reads what the cell
// made of it. A failure stops nothing here: the report only tells Aerol
// what the edge is.
func (r *ClusterReconciler) reportEdgeState(ctx context.Context, c *v1.AerolCluster) {
	if !reportsEdgeState(c) {
		return
	}
	rep, why, ok := r.edgeReport(ctx, c)
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	r.edgeReportMu.Lock()
	if r.edgeReported == nil {
		r.edgeReported = map[types.NamespacedName]edgeReportSent{}
	}
	last := r.edgeReported[name]
	r.edgeReportMu.Unlock()
	if ok {
		if why != "" && last.why != why {
			r.event(c, corev1.EventTypeWarning, "EdgeStateRefused", why)
		}
		last.why = why
		var body string
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: EdgeReportConfigMap(c.Name), Namespace: c.Namespace}}
		err := r.apply(ctx, c, cm, func() {
			cm.Labels = clusterLabels(c)
			body = edgeReportBody(cm.Data[EdgeReportKey], rep, r.now())
			cm.Data = map[string]string{EdgeReportKey: body}
		})
		if err != nil {
			log.FromContext(ctx).Info("edge state report not written; trying again next pass", "err", err.Error())
		} else {
			last.digest = edgedns.ReportDigest([]byte(body))
		}
	}
	// No report written yet in this operator's life: nothing to compare
	// the gateways' outcome with.
	if now := r.now(); last.digest != "" && now.Sub(last.probedAt) >= edgeProbeEvery {
		last.probedAt = now
		r.readEdgeOutcome(ctx, c, &last, rep.Domain)
	}
	r.edgeReportMu.Lock()
	r.edgeReported[name] = last
	r.edgeReportMu.Unlock()
}

// readEdgeOutcome reads every running gateway's edge_report and says what
// needs the admins: a refusal of the report this operator wrote, or no
// gateway that sends it.
func (r *ClusterReconciler) readEdgeOutcome(ctx context.Context, c *v1.AerolCluster, last *edgeReportSent, domain string) {
	if domain == "" {
		domain = c.Spec.Edge.Domain
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(c.Namespace), client.MatchingLabels{LabelCluster: c.Name, LabelComponent: v1.RoleGateway}); err != nil {
		return
	}
	probe := r.PodEdgeReport
	if probe == nil {
		probe = podEdgeReport
	}
	pctx, cancel := context.WithTimeout(ctx, countDeadline)
	defer cancel()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		answers []*models.EdgeReportStatus
		slots   = make(chan struct{}, probeConcurrency)
	)
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp != nil || p.Status.PodIP == "" || p.Status.Phase != corev1.PodRunning {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			// A gateway that does not answer says nothing either way.
			if st, err := probe(pctx, p); err == nil {
				mu.Lock()
				answers = append(answers, st)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(answers) == 0 {
		return
	}
	sends := false
	var refused []string
	for _, st := range answers {
		if st == nil {
			continue
		}
		sends = true
		if st.Report != last.digest {
			// A file the kubelet has not swapped in yet, or the outcome
			// of an older one.
			continue
		}
		if st.State == edgedns.GatewayReportRefused || st.State == edgedns.GatewayReportBadFile {
			refused = append(refused, st.State+"/"+st.Code)
		}
	}
	if !sends {
		if last.notSent != last.digest {
			last.notSent = last.digest
			r.event(c, corev1.EventTypeWarning, "EdgeStateNotSent", fmt.Sprintf(
				"no gateway sends the edge state report: the %d that answered have no edge_report on /health, so they run a sandboxd from before the gateways sent it, or a pod made before this operator. Aerol cannot point %s at the edge until one does: upgrade the gateways", len(answers), domain))
		}
		return
	}
	slices.Sort(refused)
	refused = slices.Compact(refused)
	if len(refused) == 0 {
		return
	}
	key := last.digest + " " + strings.Join(refused, ",")
	if key == last.refused {
		return
	}
	last.refused = key
	r.event(c, corev1.EventTypeWarning, "EdgeStateRefused", fmt.Sprintf(
		"the orchestrator has not taken this data plane's edge state report (%s; the gateways' logs have the reason). Aerol cannot point %s at the edge until it takes one. %s",
		strings.Join(refused, ", "), domain, edgeRefusedWaits(refused)))
}

// How long a gateway waits before it sends a report again
// (internal/cluster agent_edge_report.go): the events name them.
const (
	// edgeReportEvery: an unchanged report the cell refused.
	edgeReportEvery = 5 * time.Minute
	// edgeReportIdle: a cell with no edge domain (no_recorded_domain).
	edgeReportIdle = time.Hour
)

// edgeRefusedWaits says when each refusal in refused ("state/code") goes
// again, once for each kind (#2311).
func edgeRefusedWaits(refused []string) string {
	var waits []string
	for _, s := range refused {
		w := fmt.Sprintf("The gateways send it again when it changes, and every %s.", edgeReportEvery)
		switch state, code, _ := strings.Cut(s, "/"); {
		case state == edgedns.GatewayReportBadFile:
			w = "A gateway that cannot read the file sends nothing until it changes."
		case code == edgedns.ErrCodeNoRecordedDomain:
			w = fmt.Sprintf("The orchestrator has no edge domain set; the gateways ask again every %s.", edgeReportIdle)
		}
		if !slices.Contains(waits, w) {
			waits = append(waits, w)
		}
	}
	return strings.Join(waits, " ")
}

// podEdgeReport reads edge_report from a gateway's GET /health on the API
// port: a state, a code and a digest, nothing secret. nil: the gateway
// sends no report.
func podEdgeReport(ctx context.Context, p *corev1.Pod) (*models.EdgeReportStatus, error) {
	var h struct {
		EdgeReport *models.EdgeReportStatus `json:"edge_report"`
	}
	err := fetchHealth(ctx, http.DefaultClient, "http://"+net.JoinHostPort(p.Status.PodIP, strconv.Itoa(APIPort))+"/health", &h)
	return h.EdgeReport, err
}

// edgeReport is the report as this pass sees the edge. ok is false while
// the gateways' Service cannot be read yet, while the bank's Gateway
// cannot be read (gatewayAddresses), and while an AWS Network Load
// Balancer's name has no answer yet or its last lookup failed (a timeout,
// SERVFAIL): nothing is posted, so the cell keeps the last report, and a
// later pass reports.
//
// An address the Service publishes (Azure, GKE) goes in plain form. On
// AWS the Service publishes a name only, so the report gives the cell the
// Network Load Balancer's addresses (edgedns.LoadBalancerAddresses), which
// the cell checks against its deny list on every report. The lookup runs
// on EdgeDNSChecker, off the reconcile worker. A name that does not exist
// any more, or a Service with no load balancer, reports no address: the
// cell drops the records, and none is left pointing at an address the
// load balancer gave up. A Classic or Application Load Balancer's
// addresses change while it runs, so this operator reports none for it
// and says why (why): Aerol's record could point at an address another
// AWS account now holds. An NLB name's answers that are not public
// (an internal NLB, or a DNS firewall's) are left out too, with a why:
// no public report names them. A Service's own IP addresses go as
// plainIP writes them, and the cell refuses one that is not public. A name
// from any other cloud goes as it is, and the cell's host zones decide.
// The bank's Gateway's addresses take the same road as the Service's.
func (r *ClusterReconciler) edgeReport(ctx context.Context, c *v1.AerolCluster) (rep edgedns.Report, why string, ok bool) {
	rep = edgedns.Report{Domain: c.Spec.Edge.Domain, Addresses: []string{}}
	key := dnsJobKey{types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, dnsJobLBAddresses}
	var nlbs []string
	// The edge's addresses: the gateways' own Service's, or behind the
	// bank's Gateway that Gateway's (gatewayAddresses). Either way an
	// address goes through the same checks below.
	var ingress []corev1.LoadBalancerIngress
	if ref := c.Spec.Gateways.GatewayRef; ref == nil {
		var svc corev1.Service
		if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayService(c.Name)}, &svc); err != nil {
			return edgedns.Report{}, "", false
		}
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
			ingress = svc.Status.LoadBalancer.Ingress
		}
	} else {
		var known bool
		ingress, why, known = r.gatewayAddresses(ctx, c, ref)
		if !known {
			return edgedns.Report{}, "", false
		}
	}
	for _, in := range ingress {
		if in.IP != "" {
			rep.Addresses = append(rep.Addresses, plainIP(in.IP))
		}
		switch h := in.Hostname; {
		case h == "":
		case edgedns.AWSLoadBalancerKindOf(h) == edgedns.AWSNetworkLoadBalancer:
			nlbs = append(nlbs, h)
		case edgedns.AWSLoadBalancerKindOf(h) == edgedns.AWSOtherLoadBalancer:
			if why == "" {
				why = fmt.Sprintf("the gateways' load balancer %s is not an AWS Network Load Balancer, so this operator reports no address for it. A Classic or Application Load Balancer's addresses change while it runs, and one it gives up can go to another AWS account. Use a Network Load Balancer: see \"DNS and certificates\" in the AerolVM docs", h)
			}
		default:
			rep.Addresses = append(rep.Addresses, h)
		}
	}
	switch {
	case why != "":
		rep.Addresses = []string{}
		r.dns().drop(key)
	case len(nlbs) > 0:
		slices.Sort(nlbs)
		nlbs = slices.Compact(nlbs)
		// The edge DNS check's nameservers, when they are usable: a DNS
		// firewall in front of the cluster's own DNS hides public names.
		var nameservers []string
		if s, err := edgedns.SettingsFrom(c.Annotations); err == nil {
			nameservers = s.Nameservers
		}
		res, have := r.dns().want(key, strings.Join(nlbs, ",")+"|"+strings.Join(nameservers, ","), nameservers,
			func(ctx context.Context, rv edgedns.Resolver) edgedns.Result {
				return edgedns.LoadBalancerAddresses(ctx, rv, nlbs)
			})
		if !have || !res.Known {
			log.FromContext(ctx).V(1).Info("edge state report waits for the load balancer's addresses; the last report stands", "names", nlbs, "reason", res.Reason, "message", res.Message)
			return edgedns.Report{}, "", false
		}
		rep.Addresses = append(rep.Addresses, res.Addresses...)
		switch res.Reason {
		case edgedns.LoadBalancerNotPublic:
			why = res.Message + ". An internal load balancer cannot serve a public name: give the NLB the scheme internet-facing. If the cluster's DNS answers for public names itself (a DNS firewall), list servers that see the public zone in edge.dnsCheck.nameservers"
		case edgedns.LoadBalancerOnlyNAT64:
			why = res.Message + ". The cluster's DNS is a DNS64 resolver that does not pass on the load balancer's IPv4 addresses: list servers that give them in edge.dnsCheck.nameservers"
		}
	default:
		r.dns().drop(key)
	}
	edgedns.SortAddresses(rep.Addresses)
	rep.Addresses = slices.Compact(rep.Addresses)
	// The cell refuses a report with more (edgedns.Report.Check). An NLB
	// in 5 zones with IPv6 has 10. The cut keeps IPv4 addresses first, so
	// IPv4-only clients reach every zone (#2234). It is the same on every
	// pass (the order is total), and the Warning says what it left out.
	if n := len(rep.Addresses); n > edgedns.MaxReportAddresses {
		cut := fmt.Sprintf("the gateways' load balancer has %d addresses, and a report takes at most %d: it leaves out %s, so Aerol's records do not point at them", n, edgedns.MaxReportAddresses, strings.Join(rep.Addresses[edgedns.MaxReportAddresses:], ", "))
		why = strings.Join(slices.DeleteFunc([]string{why, cut}, func(s string) bool { return s == "" }), "; ")
		rep.Addresses = rep.Addresses[:edgedns.MaxReportAddresses]
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS); cond != nil {
		rep.DNS = edgedns.NewDNSState(string(cond.Status), cond.Reason, cond.Message)
	} else {
		rep.DNS = edgedns.NewDNSState(edgedns.DNSStatusUnknown, "NotChecked", "the operator has not checked the edge's DNS records yet")
	}
	rep.CertNotAfterUnix = r.edgeCertNotAfter(ctx, c)
	return rep, why, true
}

// gatewayGVK is the Gateway API Gateway, read unstructured: the operator
// takes no Gateway API client library for one read.
var gatewayGVK = schema.GroupVersionKind{Group: "gateway.networking.k8s.io", Version: "v1", Kind: "Gateway"}

// gatewayAddresses is the edge's addresses behind the bank's own Gateway
// (#2173): the Gateway's status.addresses, as a Service's load balancer
// would list them, an IPAddress as an IP and a Hostname as a host name.
// With readAddresses off the report names none, as before: EdgeDNS says
// BehindGateway, and the bank adds the records by hand (edge.records:
// manual). On, it reads the one Gateway past the cache, with the get
// right the chart grants on it by name in its namespace: a cached read
// could start a watch on every Gateway in the cluster. checkEdgeDNS then
// checks the records against the same addresses.
//
// A Gateway that is not there, or no Gateway API in the cluster, reports no
// address, with a why: the Gateway gave its addresses up, so the cell
// drops the records, as for a deleted load balancer. Any other failed
// read (the API server, a timeout, a read it forbids) gives known false:
// nothing is posted, and the last report stands, so a right taken away by
// mistake does not take the cell's name down with it. A forbidden read
// says so in the log on every pass. A Gateway with no address yet reports
// none.
func (r *ClusterReconciler) gatewayAddresses(ctx context.Context, c *v1.AerolCluster, ref *v1.GatewayRef) (ingress []corev1.LoadBalancerIngress, why string, known bool) {
	if !ref.ReadAddresses {
		return nil, "", true
	}
	// refNamespace: never another tenant's namespace on a shared operator.
	ns := r.refNamespace(c, ref.Namespace)
	gw := &unstructured.Unstructured{}
	gw.SetGroupVersionKind(gatewayGVK)
	switch err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: ns, Name: ref.Name}, gw); {
	case apierrors.IsNotFound(err):
		return nil, fmt.Sprintf("the Gateway %s/%s that gatewayRef names is not there, so this operator reports no address for the edge", ns, ref.Name), true
	case meta.IsNoMatchError(err):
		return nil, fmt.Sprintf("this cluster has no Gateway API Gateways, so this operator reports no address for the edge behind %s/%s", ns, ref.Name), true
	case apierrors.IsForbidden(err):
		log.FromContext(ctx).Info("edge state report cannot read the Gateway's addresses; the last report stands. Set cluster.gateways.gatewayRef.readAddresses in the chart: it grants get on this Gateway", "gateway", ns+"/"+ref.Name, "error", err.Error())
		return nil, "", false
	case err != nil:
		log.FromContext(ctx).V(1).Info("edge state report waits for the Gateway's addresses; the last report stands", "gateway", ns+"/"+ref.Name, "error", err.Error())
		return nil, "", false
	}
	addrs, _, _ := unstructured.NestedSlice(gw.Object, "status", "addresses")
	for _, a := range addrs {
		m, _ := a.(map[string]any)
		value, _ := m["value"].(string)
		switch typ, _ := m["type"].(string); {
		case value == "":
		case typ == "" || typ == "IPAddress":
			ingress = append(ingress, corev1.LoadBalancerIngress{IP: value})
		case typ == "Hostname":
			ingress = append(ingress, corev1.LoadBalancerIngress{Hostname: value})
		case why == "":
			// An implementation's own address type: nothing here can tell
			// what it names. As for a Classic Load Balancer, the report
			// then names no address (edgeReport drops them all on a why).
			why = fmt.Sprintf("the Gateway %s/%s gives an address of type %s, which this operator cannot check, so it reports no address for the edge", ns, ref.Name, typ)
		}
	}
	return ingress, why, true
}

// plainIP writes a Service's IP address the way the NLB path writes its
// own (edgedns.LoadBalancerAddresses): an IPv4-mapped address as IPv4,
// and IPv6 in short, lower-case form. Otherwise "3.4.5.6" and
// "::ffff:3.4.5.6" both pass slices.Compact and take two of the report's
// slots, though the cell keeps one (#2311). What does not parse goes as
// it is, and the cell refuses it.
func plainIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	return a.Unmap().String()
}

// edgeCertNotAfter is when the edge certificate expires, from the TLS
// Secret's first certificate: 0 (not reported) while it is not issued or
// cannot be read.
func (r *ClusterReconciler) edgeCertNotAfter(ctx context.Context, c *v1.AerolCluster) int64 {
	if c.Spec.Edge.TLSSecret == "" {
		return 0
	}
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Spec.Edge.TLSSecret}, &s); err != nil {
		return 0
	}
	block, _ := pem.Decode(s.Data[corev1.TLSCertKey])
	if block == nil || block.Type != "CERTIFICATE" {
		return 0
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.NotAfter.Unix() < 0 {
		return 0
	}
	return cert.NotAfter.Unix()
}
