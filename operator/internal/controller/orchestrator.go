package controller

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

// BYOC shapes of a cell (plans/managed-sandbox-plane.md Phase 2 items 2
// and 3). Aerol runs the orchestrator; the customer's cluster runs the
// gateways and workers, which open connections out on 443 only.
//
//	Aerol's cluster: orchestrator.controlOnly
//	  servers (SB_CLUSTER_LINK_LISTEN, SB_CLUSTER_SERVE_SANDBOX_ROUTES=false)
//	  link Service :443 -> :7443
//	  no gateways, no workers
//
//	customer's cluster: orchestrator.remote
//	  no servers, no bootstrap, no admin token of its own
//	  operator -> remote apiURL with the enrollment credential:
//	              join tokens, members, rollout reads (never Start or
//	              Rollback: the remote cell starts and rolls back)
//	  gateways  SB_CLUSTER_ORCHESTRATOR=remote, orchestrator file from
//	            the <cell>-orchestrator ConfigMap (reloaded, no restart)
//	  workers   SB_CLUSTER_ORCHESTRATOR=remote, reach it through a gateway
//	  both      the data plane's own gossip key (<cell>-gossip) and peers
//	            (the gateways' names), never the orchestrator's
//	  both      the data plane's own key ring (Phase 4a): wrapped by the
//	            customer's key store (orchestrator.remote.dataRing), or
//	            for a lab a plain one (<cell>-data-ring), given to the
//	            nodes only through the operator's own Secrets and only
//	            while it is the ring the cell started with (data_ring.go).
//	            A remote join's answer carries no key ring.
//
// A cell keeps the shape it started in (refuseModeChange).

const (
	// LinkPort is a control-only server's link listener
	// (SB_CLUSTER_LINK_LISTEN); the link Service takes 443 to it.
	LinkPort = 7443
	// AnnotationInsecureOrchestratorAPI lets orchestrator.remote.apiURL
	// be http://, for a lab on one machine only.
	AnnotationInsecureOrchestratorAPI = "aerolvm.io/insecure-orchestrator-api"
	// CondOrchestrator records the shape the cell started in.
	CondOrchestrator = "Orchestrator"
	// CondOrchestratorReachable says whether a remote cell's operator
	// reaches its orchestrator with its enrollment credential.
	CondOrchestratorReachable = "OrchestratorReachable"
	// CondDataRing says whether a remote cell's data ring is there:
	// Wrapped (the customer's key store) or Insecure (a lab's plain key).
	CondDataRing = "DataRing"
	// OrchestratorVolume holds a remote gateway's orchestrator file.
	OrchestratorVolume = "orchestrator"
	// orchestratorDir is where it is mounted. A whole-directory mount,
	// never subPath: the kubelet swaps a ConfigMap's files in place only
	// in a directory mount, and the gateway re-reads the file
	// (internal/cluster/link_reload.go).
	orchestratorDir = "/etc/aerolvm/orchestrator"
	// OrchestratorFileKey is the ConfigMap key and the file's name.
	OrchestratorFileKey = "orchestrator.json"
	// RemotePATLocalListen is the admin token's own loopback listener on a
	// remote cell's nodes, and PublicAPIVolume and publicAPISocketDir the
	// folder of the public socket that SB_PAT_SCOPE=host, which it needs,
	// opens. All three as the chart's enterprise mode has them
	// (charts/aerolvm/templates/_helpers.tpl), so the two never disagree.
	RemotePATLocalListen = "127.0.0.1:21219"
	PublicAPIVolume      = "public-api"
	publicAPISocketDir   = "/run/sandboxd-public"
	// GossipKeyKey is the key of the data plane's gossip key Secret.
	GossipKeyKey = "key"
	// EnrollmentTokenKey and CABundleKey are the keys of the Secrets
	// orchestrator.remote names.
	EnrollmentTokenKey = "token"
	CABundleKey        = "ca.crt"
	// AnnotationInsecureDataRing gives a remote cell a plain data ring the
	// operator makes, with no key store: a lab only.
	AnnotationInsecureDataRing = "aerolvm.io/insecure-data-ring"
	// AnnotationInsecureSharedRing keeps one shared key ring on a
	// control-only cell's servers instead of the control ring alone: a lab
	// only. sandboxd warns at start and shows it on /health.
	AnnotationInsecureSharedRing = "aerolvm.io/insecure-shared-ring"
	// WrappedDataRingKey is the key of orchestrator.remote.dataRing's
	// wrappedKeySecret, and DataRingKey the key of a lab's plain ring.
	WrappedDataRingKey = "wrapped"
	DataRingKey        = "key"
	// DataRingVolume holds <cell>-node-data-ring, read only by setup: the
	// kubelet gives a Secret's files group bits (fsGroup), and sandboxd
	// refuses a key file anyone but its owner can read, so setup copies
	// the ring to dataRingFile (or labRingFile) and a Vault token to
	// vaultTokenFile (umask 077), and sandboxd reads those.
	DataRingVolume = "data-ring"
	dataRingDir    = "/etc/aerolvm/data-ring"
	dataRingFile   = "/etc/sandboxd/data-ring.wrapped"
)

// Orchestrator shapes, as CondOrchestrator's reason records them.
const (
	shapeLocal       = "Local"
	shapeRemote      = "Remote"
	shapeControlOnly = "ControlOnly"
)

// OrchestratorConfigMap holds a remote cell's orchestrator file.
func OrchestratorConfigMap(cluster string) string { return cluster + "-orchestrator" }

// GossipSecret holds a remote cell's data-plane gossip key.
func GossipSecret(cluster string) string { return cluster + "-gossip" }

// DataRingSecret holds a lab remote cell's plain data ring.
func DataRingSecret(cluster string) string { return cluster + "-data-ring" }

// insecureDataRing: a lab remote cell, whose data ring is a plain key.
func insecureDataRing(c *v1.AerolCluster) bool {
	return c.Annotations[AnnotationInsecureDataRing] == "true"
}

// insecureSharedRing: a lab control-only cell, whose servers keep one
// shared key ring (SB_CLUSTER_INSECURE_SHARED_RING).
func insecureSharedRing(c *v1.AerolCluster) bool {
	return c.Annotations[AnnotationInsecureSharedRing] == "true"
}

// syncSharedRing keeps status.insecureSharedRing (#2199) and names what is
// wrong, or "". Until the cell starts, the record follows the annotation.
// Once it has started, the record is the ring its servers hold, and a
// change of the annotation is refused, never restarted into: one server
// at a time, the servers would hold different key rings partway through,
// and a server that holds a plain key refuses to start as a control-only
// server (checkControlRing in internal/config). So nothing is restarted.
// A cell that started before the record existed takes it from its server
// pods first (ringFromPods), since before #2247 the annotation could
// change under running servers and need not match them. Only a started
// cell with no server pod left records the annotation as it is.
func syncSharedRing(c *v1.AerolCluster, nodes []v1.AerolNode) string {
	if !controlOnly(c) {
		return ""
	}
	want := insecureSharedRing(c)
	if rec := c.Status.InsecureSharedRing; rec != nil && ringStarted(c, nodes) {
		if *rec == want {
			return ""
		}
		started := "the control ring alone (no annotation)"
		if *rec {
			started = `one shared key ring (the annotation set to "true")`
		}
		return fmt.Sprintf("the annotation %s cannot change on a cell that has started: restarted one at a time, its servers would hold different key rings. The cell started with %s; put the annotation back as it was. Nothing was restarted", AnnotationInsecureSharedRing, started)
	}
	c.Status.InsecureSharedRing = &want
	return ""
}

// sameRing is whether two shared-ring records are the same: both unset,
// or both set to the same value.
func sameRing(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// sharedRing is whether a control-only cell's server pods are made with
// one shared key ring: the record once there is one, so a pod made again
// after a refused change (a lost node, an eviction) still holds the ring
// the other servers hold. The annotation only before the first record.
func sharedRing(c *v1.AerolCluster) bool {
	if rec := c.Status.InsecureSharedRing; rec != nil {
		return *rec
	}
	return insecureSharedRing(c)
}

// refuseLabRingInEnterprise (#1955 review R2-P3-1): sandboxd in enterprise
// mode refuses both lab ring switches at start, so a cell with one, whose
// chart templates run enterprise mode, would make pods that crash-loop.
// Refused before any pod instead. The switch's own nodes say: the
// servers' template for the shared ring, the gateways' and workers' for
// the data ring. The shared ring counts when either the record or the
// annotation says so. The record: an enterprise cell that started with
// the shared ring would otherwise pass once the annotation is taken off,
// and its servers, still made with the ring, would crash-loop with no
// word of enterprise mode. The annotation: this runs before
// syncSharedRing, so on a cell that has not started the record can still
// be an earlier pass's "false" while the annotation is on; that pass
// would record "true" and make the nodes, and the cell would start with
// the ring frozen in.
func (r *ClusterReconciler) refuseLabRingInEnterprise(ctx context.Context, c *v1.AerolCluster) (string, error) {
	what, roles := "", []string(nil)
	switch {
	case sharedRing(c) || insecureSharedRing(c):
		what, roles = AnnotationInsecureSharedRing, []string{TemplateServer}
	case insecureDataRing(c):
		what, roles = AnnotationInsecureDataRing, []string{TemplateGateway, TemplateWorker}
	}
	lab, fix := "the annotation "+what+" is a lab switch", "Take the annotation off, or turn enterprise mode off for the lab"
	if what == AnnotationInsecureSharedRing && !insecureSharedRing(c) {
		lab = "this cell's servers started with one shared key ring (status.insecureSharedRing), a lab switch"
		fix = "A started cell keeps its ring: turn enterprise mode off, or make a new AerolCluster for enterprise mode"
	}
	if roles == nil {
		return "", nil
	}
	cm, _, err := r.podTemplates(ctx, c.Namespace)
	if err != nil || cm == nil {
		return "", ignoreNoTemplates(err)
	}
	for _, role := range roles {
		tpl, err := ParsePodTemplate(cm.Data[role])
		if err != nil {
			continue
		}
		if on, err := strconv.ParseBool(strings.TrimSpace(agentEnvValue(&tpl.Spec, "SB_ENTERPRISE_MODE"))); err == nil && on {
			return fmt.Sprintf("%s, and the chart's %s template runs sandboxd in enterprise mode (SB_ENTERPRISE_MODE), which refuses it at start: every %s pod would crash-loop. %s", lab, role, role, fix), nil
		}
	}
	return "", nil
}

// LinkService is a control-only cell's link listener Service.
func LinkService(cluster string) string { return cluster + "-link" }

func remoteOrchestrator(c *v1.AerolCluster) *v1.RemoteOrchestratorSpec {
	if c.Spec.Orchestrator == nil {
		return nil
	}
	return c.Spec.Orchestrator.Remote
}

// newNodeVersion is the version a node with no rollout turn takes when its
// pod is made: spec.version in a cell of its own. A remote cell's version
// is set on the orchestrator's side (reconcileUpgrade follows it), so a
// new or replaced node there takes the version the cell's last rollout
// took its nodes to, else the one version this cell's nodes run, and
// spec.version only before either is known. With spec.version, every
// autoscaled or replaced worker came up on the customer's older version
// after Aerol's upgrade, and once the FSM op set had moved the join
// refused it for good (BYOC M1 review P1-W1).
func newNodeVersion(c *v1.AerolCluster) string {
	if remoteOrchestrator(c) == nil {
		return c.Spec.Version
	}
	if ro := c.Status.Rollout; ro != nil && ro.Target != "" {
		return ro.Target
	}
	if c.Status.Version != "" {
		return c.Status.Version
	}
	return c.Spec.Version
}

func controlOnly(c *v1.AerolCluster) bool {
	return c.Spec.Orchestrator != nil && c.Spec.Orchestrator.ControlOnly != nil
}

func orchestratorShape(c *v1.AerolCluster) string {
	switch {
	case remoteOrchestrator(c) != nil:
		return shapeRemote
	case controlOnly(c):
		return shapeControlOnly
	}
	return shapeLocal
}

// refuseOrchestrator names what is wrong with the orchestrator settings
// and the tiers they decide, or "".
func refuseOrchestrator(c *v1.AerolCluster) string {
	o, s := c.Spec.Orchestrator, c.Spec
	if o != nil && o.Remote != nil && o.ControlOnly != nil {
		return "orchestrator.remote and orchestrator.controlOnly are both set: a cell either runs its orchestrator elsewhere or is only one"
	}
	// Each lab key switch on its own shape only: a data ring is never
	// given to an orchestrator node, and the shared-ring opt-out is only
	// for one.
	if insecureDataRing(c) && orchestratorShape(c) != shapeRemote {
		return "the annotation " + AnnotationInsecureDataRing + " is for orchestrator.remote only: no other cell's nodes hold a data ring"
	}
	if insecureSharedRing(c) && orchestratorShape(c) != shapeControlOnly {
		return "the annotation " + AnnotationInsecureSharedRing + " is for orchestrator.controlOnly only"
	}
	if insecureNoRolePins(c) && orchestratorShape(c) != shapeRemote {
		return "the annotation " + AnnotationInsecureNoRolePins + " is for orchestrator.remote only: no other cell needs role pins"
	}
	// One issuer signs every node of a cell (nodeCertificate), and no CA
	// may be on both lists: a cell with servers and gateways or workers
	// would have every node refuse to start (4h review L1).
	if rolePins(c) != nil && orchestratorShape(c) == shapeLocal {
		return "security.externalCA.rolePins is for an orchestrator.remote or orchestrator.controlOnly cell: this cell's servers, gateways and workers all get their certificates from the one issuer, and no CA may be on both lists"
	}
	switch orchestratorShape(c) {
	case shapeRemote:
		r := o.Remote
		if s.Servers.Count != 0 {
			return "servers.count must be 0 with orchestrator.remote: the orchestrator runs elsewhere"
		}
		if why := checkRemoteAPIURL(c, r.APIURL); why != "" {
			return why
		}
		if u, err := url.Parse(r.JoinURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Sprintf("orchestrator.remote.joinURL %q is not an https:// address", r.JoinURL)
		}
		if why := checkLinkEndpoints("orchestrator.remote.endpoints", r.Endpoints, true); why != "" {
			return why
		}
		if why := checkEnrollment(c, r); why != "" {
			return why
		}
		if r.CABundleSecret != nil && r.CABundleSecret.Name == "" {
			return "orchestrator.remote.caBundleSecret.name is empty"
		}
		if why := checkDataRing(c, r.DataRing); why != "" {
			return why
		}
		if why := checkRemotePins(c); why != "" {
			return why
		}
	case shapeControlOnly:
		if s.Gateways.MinReplicas != 0 || len(s.WorkerPools) != 0 {
			return "orchestrator.controlOnly runs no gateways or workers: set gateways.minReplicas to 0 and leave workerPools empty"
		}
		if why := checkLinkEndpoints("orchestrator.controlOnly.linkEndpoints", o.ControlOnly.LinkEndpoints, false); why != "" {
			return why
		}
		if why := refuseTrial(c); why != "" {
			return why
		}
		if why := checkEdgeSettings(o.ControlOnly); why != "" {
			return why
		}
		// sandboxd refuses SB_CLUSTER_EDGE_DOMAIN without
		// SB_CLUSTER_CA_PINS_FILE (#2268): the cell takes the report only
		// from its data plane's gateways, which only the pins tell apart.
		if o.ControlOnly.EdgeDomain != "" && rolePins(c) == nil {
			return "orchestrator.controlOnly.edgeDomain needs security.externalCA.rolePins: the cell takes the edge state report only from its data plane's gateways, and only role pins tell the data plane's CA from any other"
		}
		if why := checkFleetSettings(o.ControlOnly.Fleet); why != "" {
			return why
		}
		if why := checkJoinSettings(o.ControlOnly.Join); why != "" {
			return why
		}
	}
	if orchestratorShape(c) != shapeRemote && s.Servers.Count != 3 && s.Servers.Count != 5 && (s.Servers.Count != 1 || trialOf(c) == nil) {
		if s.Servers.Count == 1 {
			return "servers.count 1 is only for orchestrator.controlOnly.trial: a cell of one server stops at any restart of it"
		}
		return "servers.count must be 3 or 5"
	}
	if s.Servers.Count > 0 && s.Servers.Storage.Size.IsZero() {
		return "servers.storage.size is empty"
	}
	if !controlOnly(c) {
		if s.Gateways.MinReplicas < 1 {
			return "gateways.minReplicas must be at least 1"
		}
		if len(s.WorkerPools) == 0 {
			return "workerPools is empty"
		}
	}
	return ""
}

func checkRemoteAPIURL(c *v1.AerolCluster, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Sprintf("orchestrator.remote.apiURL %q is not an http(s) address", raw)
	}
	if u.Scheme == "http" && c.Annotations[AnnotationInsecureOrchestratorAPI] != "true" {
		return "orchestrator.remote.apiURL is http://: the enrollment credential would cross the network in the clear; use https://, or for a lab on one machine set the annotation " + AnnotationInsecureOrchestratorAPI + `: "true"`
	}
	return ""
}

// checkDataRing mirrors sandboxd's check (internal/config/key_rings.go): a
// remote gateway or worker starts only with its own wrapped data ring, or
// with the lab opt-out.
func checkDataRing(c *v1.AerolCluster, d *v1.DataRingSpec) string {
	switch {
	case d != nil && insecureDataRing(c):
		return "orchestrator.remote.dataRing and the annotation " + AnnotationInsecureDataRing + " are both set: use one"
	case d == nil && !insecureDataRing(c):
		return "orchestrator.remote.dataRing is empty: the gateways and workers need the data plane's own key ring, wrapped by your key store (a remote join never sends one); for a lab on one machine set the annotation " + AnnotationInsecureDataRing + `: "true"`
	case d == nil:
		return ""
	case d.WrappedKeySecret.Name == "":
		return "orchestrator.remote.dataRing.wrappedKeySecret.name is empty"
	case d.KeyStoreSecret.Name == "":
		return "orchestrator.remote.dataRing.keyStoreSecret.name is empty"
	}
	if why := checkDataRingProvider(d); why != "" {
		return why
	}
	for _, name := range dataRingSecretNames(d) {
		// Always: the four the operator has refused from the start. The
		// rest of the Secrets it writes are refused only before the cell's
		// first node (refuseReservedRing, #2788), so an upgrade never sets
		// a running cell Refused.
		switch name {
		case GossipSecret(c.Name), DataRingSecret(c.Name), NodeDataRingSecret(c.Name), NodeKeyStoreSecret(c.Name):
			return fmt.Sprintf("orchestrator.remote.dataRing names %s, a Secret the operator makes: use another name", name)
		}
	}
	return ""
}

// checkLinkEndpoints mirrors sandboxd's check (internal/config/link.go),
// so a bad address is named on the AerolCluster, not in a crash-looping
// pod.
func checkLinkEndpoints(field string, eps []string, required bool) string {
	if len(eps) == 0 {
		if required {
			return field + " is empty"
		}
		return ""
	}
	seen := map[string]bool{}
	for _, ep := range eps {
		host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
		n, perr := strconv.Atoi(port)
		if err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return fmt.Sprintf("%s: %q is not host:port", field, ep)
		}
		// sandboxd refuses an endpoint listed twice too.
		if seen[strings.TrimSpace(ep)] {
			return fmt.Sprintf("%s: %q is listed twice", field, ep)
		}
		seen[strings.TrimSpace(ep)] = true
	}
	return ""
}

// checkEdgeSettings mirrors sandboxd's check of SB_CLUSTER_EDGE_DOMAIN,
// SB_CLUSTER_EDGE_DENY, SB_CLUSTER_EDGE_HOST_ZONES and
// SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE (internal/config
// edge_state.go), so a bad setting is named on the AerolCluster, not in a
// crash-looping server.
func checkEdgeSettings(co *v1.ControlOnlySpec) string {
	if co.EdgeDomain != "" {
		if err := edgedns.ValidDomain(co.EdgeDomain); err != nil {
			return "orchestrator.controlOnly.edgeDomain: " + err.Error()
		}
	}
	// The servers read each as one comma-separated list: an entry with a
	// comma would quietly become two.
	for _, d := range co.EdgeDeny {
		if strings.Contains(d, ",") || strings.TrimSpace(d) == "" {
			return fmt.Sprintf("orchestrator.controlOnly.edgeDeny: %q is not one range, address or zone", d)
		}
	}
	denied, err := edgedns.ParseDenied("orchestrator.controlOnly.edgeDeny", strings.Join(co.EdgeDeny, ","))
	if err != nil {
		return err.Error()
	}
	for _, z := range co.EdgeHostZones {
		if strings.Contains(z, ",") || strings.TrimSpace(z) == "" {
			return fmt.Sprintf("orchestrator.controlOnly.edgeHostZones: %q is not one DNS zone", z)
		}
	}
	zones, err := edgedns.ParseHostZones("orchestrator.controlOnly.edgeHostZones", strings.Join(co.EdgeHostZones, ","))
	if err != nil {
		return err.Error()
	}
	if err := edgedns.CheckHostZones(edgedns.HostZoneSettings{Zones: "orchestrator.controlOnly.edgeHostZones", Deny: "orchestrator.controlOnly.edgeDeny",
		AllowShared: "orchestrator.controlOnly.allowSharedCloudZone"}, zones, denied, co.AllowSharedCloudZone); err != nil {
		return err.Error()
	}
	return ""
}

// CondEdgeHostZoneRisk (#2207) is True while a control-only cell takes
// report host names under a zone where the deny list is the only guard:
// a zone a cloud runs for all its customers (reason SharedCloudZone, on
// allowSharedCloudZone), or a customer's own zone (reason OwnZone), whose
// owner can point a name somewhere else after the check. The servers log
// the same at start. Gone when the cell lists no such zone.
const CondEdgeHostZoneRisk = "EdgeHostZoneRisk"

// syncEdgeHostZoneRisk keeps CondEdgeHostZoneRisk on a spec that passed
// checkEdgeSettings.
func (r *ClusterReconciler) syncEdgeHostZoneRisk(c *v1.AerolCluster) {
	var shared, own []string
	if controlOnly(c) {
		// The zones as the servers read them: the spec may say
		// "ELB.us-east-1.amazonaws.com." (the CRD has no pattern), which
		// the check takes but which no zone kind matches as written. The
		// spec passed checkEdgeSettings, so the parse cannot fail.
		zones, _ := edgedns.ParseHostZones("", strings.Join(c.Spec.Orchestrator.ControlOnly.EdgeHostZones, ","))
		shared, own = edgedns.SplitHostZones(zones)
	}
	switch {
	case len(shared) > 0:
		msg := "edge reports may name a load balancer under " + strings.Join(shared, ", ") + ", zones a cloud runs for all its customers (allowSharedCloudZone): other tenants' load balancers and Aerol's own are there too, and edgeDeny is the only guard against them"
		if len(own) > 0 {
			msg += "; and under " + strings.Join(own, ", ") + ", whose owner can point a name somewhere else after the check"
		}
		r.setCondition(c, CondEdgeHostZoneRisk, metav1.ConditionTrue, "SharedCloudZone", msg)
	case len(own) > 0:
		r.setCondition(c, CondEdgeHostZoneRisk, metav1.ConditionTrue, "OwnZone", "edge reports may name a host under "+strings.Join(own, ", ")+": its owner can point the name somewhere else after the check, and edgeDeny sees only the name")
	default:
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeHostZoneRisk)
	}
}

// checkFleetSettings mirrors sandboxd's check of SB_FLEET_CELL_ID,
// SB_FLEET_TICKET_KEY and SB_FLEET_TICKET_KEY_NEXT (internal/config
// fleet_ticket.go), with the same functions, so a bad setting is named on
// the AerolCluster, not in a crash-looping server.
func checkFleetSettings(f *v1.FleetTicketSpec) string {
	if f == nil {
		return ""
	}
	if !fleetticket.ValidCell(f.CellID) {
		return fmt.Sprintf("orchestrator.controlOnly.fleet.cellID must be 1 to %d of a-z, 0-9 and '-' (the cell's name in the fleet), got %q", fleetticket.MaxCellLen, f.CellID)
	}
	if f.TicketKey == "" && f.TicketKeyNext == "" {
		return "orchestrator.controlOnly.fleet needs ticketKey: with no key, no ticket can be checked"
	}
	for _, k := range []struct{ field, raw string }{{"ticketKey", f.TicketKey}, {"ticketKeyNext", f.TicketKeyNext}} {
		if k.raw == "" {
			continue
		}
		if _, err := fleetticket.ParseKey(k.raw); err != nil {
			return "orchestrator.controlOnly.fleet." + k.field + ": " + err.Error()
		}
	}
	return ""
}

// refuseShapeChange keeps a started cell in the shape it started in: a
// remote cell's nodes trust the remote orchestrator's CA, and a local
// cell's state is on its own servers. A cell started before the shape
// existed has no record and was local.
func refuseShapeChange(c *v1.AerolCluster) string {
	if !meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) {
		return ""
	}
	was := shapeLocal
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondOrchestrator); cond != nil {
		was = cond.Reason
	}
	if now := orchestratorShape(c); now != was {
		return fmt.Sprintf("the cell started with its orchestrator %s and cannot change to %s", shapeWords(was), shapeWords(now))
	}
	return ""
}

func shapeWords(shape string) string {
	switch shape {
	case shapeRemote:
		return "elsewhere (orchestrator.remote)"
	case shapeControlOnly:
		return "only (orchestrator.controlOnly)"
	}
	return "here (no orchestrator settings)"
}

// recordShape notes the shape the cell started in.
func (r *ClusterReconciler) recordShape(c *v1.AerolCluster) {
	r.setCondition(c, CondOrchestrator, metav1.ConditionTrue, orchestratorShape(c), "the orchestrator runs "+shapeWords(orchestratorShape(c)))
}

// remoteCredentials is the operator's enrollment credential on the remote
// cell, and the CA bundle it trusts the cell's API by.
//
// A cell that traded an enrollment token reads both from the Secret the
// trade wrote (EnrollmentCredentialSecret); a caBundleSecret given in the
// spec still wins for the bundle. A cell given its credential in
// enrollmentSecret reads the operator's copy of it once a renewal wrote
// one (credential_copy.go).
func remoteCredentials(ctx context.Context, rd client.Reader, c *v1.AerolCluster) (Credentials, error) {
	cred, _, err := remoteCredential(ctx, rd, c)
	return cred, err
}

// remoteCredential is remoteCredentials, and where the credential came
// from, for the renewal step.
func remoteCredential(ctx context.Context, rd client.Reader, c *v1.AerolCluster) (Credentials, credSource, error) {
	ro := remoteOrchestrator(c)
	name := ro.EnrollmentSecret.Name
	if enrollmentMode(c) {
		name = EnrollmentCredentialSecret(c.Name)
	}
	var s corev1.Secret
	err := rd.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	tok := ""
	if err == nil {
		tok = strings.TrimSpace(string(s.Data[EnrollmentTokenKey]))
	}
	var src credSource
	if !enrollmentMode(c) {
		if own, ok := copiedToken(ctx, rd, c); ok {
			// The copy stands in for a person's Secret that is missing.
			tok, src = chooseCredential(tok, own)
			err = nil
		}
	}
	if err != nil {
		if enrollmentMode(c) && apierrors.IsNotFound(err) && c.Status.Enrollment != nil && c.Status.Enrollment.State == string(enrollwire.StateLinked) {
			// Linked: the token is spent and no trade brings it back.
			return Credentials{}, src, fmt.Errorf("the enrollment credential: %w. The enrollment token it was traded for is spent: restore Secret %s from your backup, or ask Aerol for a new enrollment credential and put it there under key %q", err, name, EnrollmentTokenKey)
		}
		return Credentials{}, src, fmt.Errorf("the enrollment credential: %w", err)
	}
	if tok == "" {
		return Credentials{}, src, fmt.Errorf("secret %s has no %q", name, EnrollmentTokenKey)
	}
	cred := Credentials{Token: tok}
	if enrollmentMode(c) && ro.CABundleSecret == nil && len(s.Data[CABundleKey]) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(s.Data[CABundleKey]) {
			return Credentials{}, src, fmt.Errorf("secret %s holds no PEM certificate under %q", name, CABundleKey)
		}
		cred.CABundle = string(s.Data[CABundleKey])
	}
	if ref := ro.CABundleSecret; ref != nil {
		var ca corev1.Secret
		if err := rd.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: ref.Name}, &ca); err != nil {
			return Credentials{}, src, fmt.Errorf("the orchestrator's CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca.Data[CABundleKey]) {
			return Credentials{}, src, fmt.Errorf("secret %s holds no PEM certificate under %q", ref.Name, CABundleKey)
		}
		cred.CABundle = string(ca.Data[CABundleKey])
	}
	return cred, src, nil
}

// orchestratorFile is a remote gateway's orchestrator file, as sandboxd
// reads it (config.ParseOrchestratorFile).
func orchestratorFile(ro *v1.RemoteOrchestratorSpec) (string, error) {
	eps := make([]string, 0, len(ro.Endpoints))
	for _, ep := range ro.Endpoints {
		eps = append(eps, strings.TrimSpace(ep))
	}
	raw, err := json.MarshalIndent(struct {
		Endpoints []string `json:"endpoints"`
	}{eps}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}

// ensureRemoteObjects makes what a remote cell's pods mount, apart from
// the data ring (syncDataRing): the gateways' orchestrator file, rewritten
// when the endpoints change, and the data plane's gossip key, made once
// and copied to the worker namespace. Neither leaves this cluster: a
// remote join's answer carries no gossip key.
func (r *ClusterReconciler) ensureRemoteObjects(ctx context.Context, c *v1.AerolCluster) error {
	ro := remoteOrchestrator(c)
	if ro == nil {
		return nil
	}
	body, err := orchestratorFile(ro)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorConfigMap(c.Name), Namespace: c.Namespace}}
	if err := r.apply(ctx, c, cm, func() {
		cm.Labels = clusterLabels(c)
		cm.Data = map[string]string{OrchestratorFileKey: body}
	}); err != nil {
		return err
	}
	key, err := r.ensureMadeKey(ctx, c, GossipSecret(c.Name), GossipKeyKey)
	if err != nil {
		return err
	}
	if r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return nil
	}
	return r.writeNodeSecret(ctx, c, r.WorkerNamespace, GossipSecret(c.Name), map[string][]byte{GossipKeyKey: key})
}

// ensureMadeKey reads a key the operator made for the data plane, or makes
// it: 32 random bytes, base64, as SB_GOSSIP_SECRET_KEY and
// SB_CREDENTIAL_ENCRYPTION_KEY take them. Never changed once made: every
// gateway and worker gossips under the gossip key, and a lab's data ring
// seals what they keep.
func (r *ClusterReconciler) ensureMadeKey(ctx context.Context, c *v1.AerolCluster, name, dataKey string) ([]byte, error) {
	var s corev1.Secret
	key := types.NamespacedName{Namespace: c.Namespace, Name: name}
	err := r.Get(ctx, key, &s)
	if err == nil {
		if k := s.Data[dataKey]; len(k) > 0 {
			return k, nil
		}
		return nil, fmt.Errorf("secret %s has no %q", key.Name, dataKey)
	}
	if !apierrors.IsNotFound(err) {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	k := []byte(base64.StdEncoding.EncodeToString(raw))
	s = corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: c.Namespace, Labels: clusterLabels(c)},
		Data:       map[string][]byte{dataKey: k},
	}
	if err := controllerutil.SetControllerReference(c, &s, r.Scheme); err != nil {
		return nil, err
	}
	return k, r.Create(ctx, &s)
}

// ensureLinkService fronts a control-only cell's servers' link listeners:
// remote gateways dial it on 443. The link runs its own mTLS end to end,
// so whatever is in front passes TCP through.
func (r *ClusterReconciler) ensureLinkService(ctx context.Context, c *v1.AerolCluster) error {
	if !controlOnly(c) {
		return nil
	}
	spec := c.Spec.Orchestrator.ControlOnly.LinkService
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: LinkService(c.Name), Namespace: c.Namespace}}
	return r.apply(ctx, c, svc, func() {
		// The join proxy label is syncJoinProxy's alone: kept as it is.
		join, hasJoin := svc.Labels[LabelJoinProxyHeader]
		svc.Labels = clusterLabels(c)
		if hasJoin {
			svc.Labels[LabelJoinProxyHeader] = join
		}
		svc.Annotations = spec.Annotations
		typ := spec.Type
		if typ == "" {
			typ = corev1.ServiceTypeLoadBalancer
		}
		svc.Spec.Type = typ
		// As the gateways' Service does (#2684): false frees the link's
		// NodePort for a load balancer that sends to the servers' pods.
		svc.Spec.AllocateLoadBalancerNodePorts = lbNodePorts(typ, spec, svc.Spec.AllocateLoadBalancerNodePorts)
		svc.Spec.Selector = map[string]string{LabelCluster: c.Name, LabelComponent: v1.RoleServer}
		p := port("link", LinkPort)
		p.Port = 443
		svc.Spec.Ports = keepNodePorts(svc.Spec.Ports, []corev1.ServicePort{p}, typ, svc.Spec.AllocateLoadBalancerNodePorts)
	})
}

// addOrchestrator gives a pod the settings of its cell's shape: a
// control-only server listens for links and serves no sandbox route; a
// remote cell's gateway or worker reaches the orchestrator only that way.
func addOrchestrator(spec *corev1.PodSpec, in StampInput) {
	c, role := in.Cluster, in.Node.Spec.Role
	switch {
	case controlOnly(c) && role == v1.RoleServer:
		env := []corev1.EnvVar{
			{Name: "SB_CLUSTER_LINK_LISTEN", Value: fmt.Sprintf("0.0.0.0:%d", LinkPort)},
			{Name: "SB_CLUSTER_SERVE_SANDBOX_ROUTES", Value: "false"},
		}
		// The link endpoints, the edge state report (Phase 6 item 2, errata
		// E-3) and the fleet tickets (setup/runbooks/byoc-fleet-tickets.md),
		// each only when set; syncCellLimits keeps running servers in line
		// when they change (cell_limits.go).
		env = append(env, serverSettingsEnv(c)...)
		// Only from the lab annotation: a server with a link listener
		// otherwise holds the control ring alone (config.KeyRing). Read
		// through the cell's record (sharedRing), not the annotation alone.
		if sharedRing(c) {
			env = append(env, corev1.EnvVar{Name: envSharedRing, Value: "true"})
		}
		// A trial's limits (cell_limits.go): in env, the caps it starts
		// with; and, for a version that reads it, the limits file, which
		// changes them live (cell_limits_file.go). syncCellLimits restarts a
		// server whose env differs, leaving out the caps of one that reads
		// the file.
		env = append(env, cellLimitsEnv(c)...)
		env = append(env, addCellLimitsFile(spec, in)...)
		// The control ring's custody (#2660), read through the cell's
		// record (controlRing), as the shared ring is. Setup copies these
		// to init (setupEnv), which writes the ring wrapped on the first
		// server; a join copies the wrapped file. Stamp gives the pod its
		// account (useServerAccount).
		env = append(env, controlRingEnv(controlRing(c))...)
		setEnv(spec, AgentContainer, env)
	case remoteOrchestrator(c) != nil && role != v1.RoleServer:
		env := []corev1.EnvVar{
			{Name: "SB_CLUSTER_ORCHESTRATOR", Value: "remote"},
			{Name: "SB_GOSSIP_SECRET_KEY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: GossipSecret(c.Name)}, Key: GossipKeyKey,
			}}},
			// The gateways are the data plane's fixed points; a worker
			// that comes up first retries until one does.
			{Name: "SB_BOOTSTRAP_PEERS", Value: fmt.Sprintf("%s.%s.svc:%d", GatewaysService(c.Name), c.Namespace, GossipPort)},
		}
		// A remote node starts only with role pins or this lab switch
		// (sandboxd config.checkRemoteRolePins); checkRemotePins lets a
		// cell have no pins only with the lab annotation.
		if insecureNoRolePins(c) {
			env = append(env, corev1.EnvVar{Name: envInsecureNoRolePins, Value: "true"})
		}
		if role == v1.RoleGateway {
			env = append(env, corev1.EnvVar{Name: "SB_CLUSTER_ORCHESTRATOR_FILE", Value: orchestratorDir + "/" + OrchestratorFileKey})
			spec.Volumes = append(spec.Volumes, corev1.Volume{Name: OrchestratorVolume, VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: OrchestratorConfigMap(c.Name)}},
			}})
			i := containerIndex(spec.Containers, AgentContainer)
			spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
				corev1.VolumeMount{Name: OrchestratorVolume, MountPath: orchestratorDir, ReadOnly: true})
			// The edge state report it sends the cell, with an Aerol name
			// (edge_state_report.go).
			env = append(env, addEdgeReport(spec, c)...)
		}
		env = append(env, remotePATListener(spec)...)
		setEnv(spec, AgentContainer, append(env, addDataRing(spec, c)...))
	}
}

// addDataRing gives a remote gateway or worker the data plane's key ring
// (Phase 4a) and returns its settings. Everything comes from the
// operator's own Secrets (syncDataRing), which hold only the ring the cell
// started with. The ring, and a Vault token, are in a volume only setup
// mounts (addSetup); setup copies them owner-only where sandboxd reads
// them (setupScript), and the sandboxd container never mounts it: it
// mounts only the ring's ciphertext files, live (LiveRingVolume). The key
// store's settings come as environment from <cell>-node-key-store. A
// lab's plain ring is a file too, never environment, so it is in neither
// the pod spec nor sandboxd.env; with it, the opt-out sandboxd needs to
// take a plain key on a remote node.
func addDataRing(spec *corev1.PodSpec, c *v1.AerolCluster) []corev1.EnvVar {
	d := remoteOrchestrator(c).DataRing
	agent := &spec.Containers[containerIndex(spec.Containers, AgentContainer)]
	// refuseOrchestrator lets a remote cell have no dataRing only with
	// the lab annotation.
	items := []corev1.KeyToPath{{Key: DataRingKey, Path: DataRingKey}}
	env := []corev1.EnvVar{
		{Name: "SB_CLUSTER_INSECURE_CREDENTIALS", Value: "true"},
		{Name: "SB_CREDENTIAL_ENCRYPTION_KEY_PATH", Value: labRingFile},
	}
	if d != nil {
		agent.EnvFrom = append(agent.EnvFrom, corev1.EnvFromSource{SecretRef: &corev1.SecretEnvSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: NodeKeyStoreSecret(c.Name)},
		}})
		items = []corev1.KeyToPath{{Key: WrappedDataRingKey, Path: WrappedDataRingKey}}
		env = []corev1.EnvVar{
			{Name: "SB_CREDENTIAL_KEY_CUSTODY", Value: "wrapped"},
			{Name: "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", Value: dataRingFile},
		}
		if d.VaultTokenSecret != nil {
			items = append(items, corev1.KeyToPath{Key: nodeVaultTokenKey, Path: nodeVaultTokenKey})
			env = append(env, corev1.EnvVar{Name: "SB_SECRET_VAULT_TOKEN_FILE", Value: vaultTokenFile})
		}
		if d.VaultCASecret != nil {
			items = append(items, corev1.KeyToPath{Key: nodeVaultCAKey, Path: nodeVaultCAKey})
			env = append(env, corev1.EnvVar{Name: "SB_SECRET_VAULT_CACERT", Value: vaultCAFile})
		}
		// The ring's two files again, live, for sandboxd itself (Phase
		// 4a.1): it starts from them, the newest that opens, and takes a
		// rewrap from them while it runs. Ciphertext only, never the Vault
		// token; optional, since wrapped.prev comes only with a rewrap.
		spec.Volumes = append(spec.Volumes, corev1.Volume{Name: LiveRingVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName:  NodeDataRingSecret(c.Name),
			Items:       []corev1.KeyToPath{{Key: WrappedDataRingKey, Path: WrappedDataRingKey}, {Key: WrappedDataRingPrevKey, Path: WrappedDataRingPrevKey}},
			DefaultMode: ptr(readMode(spec, agent.SecurityContext, 0o440)),
			Optional:    ptr(true),
		}}})
		agent.VolumeMounts = append(agent.VolumeMounts, corev1.VolumeMount{Name: LiveRingVolume, MountPath: liveRingDir, ReadOnly: true})
		env = append(env, corev1.EnvVar{Name: "SB_CREDENTIAL_KEY_WRAPPED_SOURCE", Value: liveRingDir + "/" + WrappedDataRingKey})
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: DataRingVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
		SecretName:  NodeDataRingSecret(c.Name),
		Items:       items,
		DefaultMode: ptr(readMode(spec, setupSecurity(agent.SecurityContext), 0o400)),
	}}})
	return env
}

// remotePATListener gives a remote cell's node the admin token's own
// loopback listener (SB_PAT_LOCAL_LISTEN). In remote mode a node takes the
// admin token only from a tool on the node (pkg/api remoteAccess), and on
// the API port a loopback caller is not always one: a mesh sidecar
// delivers outside callers there from loopback, so the cell's token would
// pass. With the listener the API port takes it from no one. A template
// that already has one (enterprise mode) is left as it is. The listener
// needs SB_PAT_SCOPE=host, which opens the public socket: unless the
// template names its own, the pod gets the chart's, its folder on a volume
// of its own (the root filesystem is read-only) and a numeric group (the
// image names none).
func remotePATListener(spec *corev1.PodSpec) []corev1.EnvVar {
	if strings.TrimSpace(agentEnvValue(spec, "SB_PAT_LOCAL_LISTEN")) != "" {
		return nil
	}
	env := []corev1.EnvVar{
		{Name: "SB_PAT_SCOPE", Value: "host"},
		{Name: "SB_PAT_LOCAL_LISTEN", Value: RemotePATLocalListen},
	}
	if strings.TrimSpace(agentEnvValue(spec, "SB_PUBLIC_API_SOCKET")) != "" {
		return env
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: PublicAPIVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
	i := containerIndex(spec.Containers, AgentContainer)
	spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
		corev1.VolumeMount{Name: PublicAPIVolume, MountPath: publicAPISocketDir})
	return append(env,
		corev1.EnvVar{Name: "SB_PUBLIC_API_SOCKET", Value: publicAPISocketDir + "/api/api.sock"},
		corev1.EnvVar{Name: "SB_PUBLIC_API_SOCKET_GROUP", Value: "65532"})
}

// warnRemoteVersion says once, where kubectl describe shows it, that a
// remote cell's spec.version starts no upgrade: the cell's side starts
// it, and this operator swaps its nodes when their turn comes.
func (r *ClusterReconciler) warnRemoteVersion(c *v1.AerolCluster, want string) {
	if !r.firstTime(c, "remote\x00"+want+"\x00"+c.Status.Version) {
		return
	}
	r.event(c, corev1.EventTypeWarning, "UpgradeIsRemote", fmt.Sprintf(
		"spec.version is %s and the nodes run %s: with orchestrator.remote, upgrades start on the orchestrator's side, and this cell follows them", want, c.Status.Version))
}
