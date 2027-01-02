package controller

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The cluster controller (plans/kubernetes-v2-architecture.md §10): one
// AerolCluster becomes its admin token, its Services, and one AerolNode per
// server, gateway and worker. The node controller turns each AerolNode into
// its pod. Upgrades are AerolVM's own rollout, started and carried out here
// (§13): the leader decides the order, the operator swaps images.

// Ports sandboxd listens on (the chart's templates use the same).
const (
	APIPort      = 21212
	RaftPort     = 7000
	GossipPort   = 7001
	InternalPort = 7002
	JoinPort     = 7003
)

// Conditions on an AerolCluster.
const (
	// CondBootstrapped is set once server 0 started the cluster. From then
	// on no server ever runs init again: a server that lost its volume
	// joins, so a lost disk can never start a second cluster.
	CondBootstrapped = "Bootstrapped"
	CondReady        = "Ready"
	CondRefused      = "Refused"
)

// AnnotationAgentVersion on an AerolNode asks the node controller to swap
// the node's agent to that version: its turn in the rollout came (C13).
const AnnotationAgentVersion = "aerolvm.io/agent-version"

// ClusterReconciler reconciles AerolClusters.
type ClusterReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	API      APIFactory
	// WorkerNamespace holds the worker pods.
	WorkerNamespace string
	// Templates is the chart's pod-templates ConfigMap, in the cluster's
	// namespace: the worker template says whether workers take the deny
	// floor, and their sandbox range.
	Templates string
	// SandboxNamespace holds pod-mode workers' sandbox pods (empty: no pod
	// mode), and GatewayPolicies says the chart's sandbox policy is on, so
	// each worker needs its gateway policy (podmode.go).
	SandboxNamespace string
	GatewayPolicies  bool
	// Reader reads past the manager's cache: the API server's Service and
	// addresses live in default (syncEgressFloor), and a pass that adds or
	// removes workers counts them from it (ensureWorkers). Nil uses the
	// client.
	Reader client.Reader
	// Forward opens a port-forward to a pod (portforward.go), for the
	// operator's first API token in enterprise mode (operator_token.go).
	Forward PortForwarder
	// PodWrapping reads the data ring wrapping a gateway or worker shows
	// on GET /health (rewrap.go); nil uses HTTP. Tests replace it.
	PodWrapping func(context.Context, *corev1.Pod) (string, error)
	// PodEdgeReport reads the edge_report a gateway shows on GET /health
	// (edge_state_report.go); nil is podEdgeReport. A field for the tests.
	PodEdgeReport func(context.Context, *corev1.Pod) (*models.EdgeReportStatus, error)
	// Pins pins the release images by digest (releaseimages.go); nil
	// leaves every pod on tags. The node controller must get the same.
	Pins *ImagePins
	// Now is the clock; tests replace it.
	Now func() time.Time
	// Enroll makes the enrollment service client (enroll.go); nil calls
	// it over HTTPS. Tests replace it.
	Enroll EnrollFactory
	// TrialsOnly is set on a shared operator, one that watches every
	// namespace and runs all trial cells (Phase 6 item 6). Its rights
	// cover every namespace, so it refuses any cell that is not a
	// control-only trial (NotATrial) and makes nothing for it.
	TrialsOnly bool
	// MaxConcurrentReconciles is how many AerolClusters are reconciled at
	// once (one when zero, as before). A shared operator runs many cells:
	// one slow cell must not hold up the rest. One cell is never
	// reconciled twice at once.
	MaxConcurrentReconciles int
	// Resync is how long a steady cell waits for its next pass
	// (DefaultClusterResync when zero). Each wait is drawn between Resync
	// and Resync plus a fifth, so cells that started together (an
	// operator restart lists them all at once) spread out over time.
	Resync time.Duration
	// Jitter draws a number in [0, n) for the wait; nil is math/rand.
	// Tests replace it.
	Jitter func(n int64) int64

	// gauges sums the node gauges over every cell (cellGauges).
	gauges cellGauges
	// refusals is what a shared operator last wrote on the cells it
	// refuses (shared_cells.go).
	refusals refusedCells

	// Each cluster's enrollment memory (enroll.go): when it may trade
	// next, and the last event it told.
	enrollMu  sync.Mutex
	enrollMem map[types.NamespacedName]*enrollMemory

	// When each cluster's operator tokens were last swept
	// (sweepOperatorTokens).
	sweepMu sync.Mutex
	sweptAt map[types.UID]time.Time

	// The VersionBehind warning each cluster last got: its rollout and
	// nodes (warnVersionBehind).
	lagMu     sync.Mutex
	lagWarned map[types.UID]string

	// The release each remote cell last got from this operator, and when
	// (reportOperatorVersion).
	opReportMu sync.Mutex
	opReported map[types.UID]operatorReport
	// edgeReported is what this operator keeps of each cluster's edge
	// state report (edge_state_report.go).
	edgeReportMu sync.Mutex
	edgeReported map[types.NamespacedName]edgeReportSent

	// Resolver answers the edge DNS check (edge_dns.go); nil is the pod's
	// own DNS. DNS runs the edge's lookups off this worker; nil makes
	// one, which SetupWithManager starts.
	Resolver edgedns.Resolver
	DNS      *EdgeDNSChecker
	dnsOnce  sync.Once

	// The sub-CA renewal's memory of each cluster (subca_renewal.go),
	// dropped with the cluster (forgetSubCA).
	subCAMu  sync.Mutex
	subCAMem map[types.NamespacedName]*subCAMemory

	// The enrollment credential renewal's memory of each remote cell
	// (credential_renewal.go), dropped with the cluster
	// (forgetCredential).
	credMu  sync.Mutex
	credMem map[types.NamespacedName]*credMemory

	// The last refusal each cluster's new acme-dns login told
	// (edge_acme_dns_next.go), dropped with the cluster (forgetNextLogin).
	nextLoginMu      sync.Mutex
	nextLoginRefused map[types.NamespacedName]string

	// unreadableCells are the cells held because their stored value does
	// not decode (holdUnreadable).
	unreadableCells unreadableSet

	// wantKeys holds each cell's key for the chart settings' want, by
	// the cell's UID (settingsWantKey): read from its Secret once per
	// operator run.
	wantKeys sync.Map
}

func (r *ClusterReconciler) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

// apiReader reads straight from the API server (see Reader).
func (r *ClusterReconciler) apiReader() client.Reader { return pastCache(r.Reader, r.Client) }

// The operator makes and deletes AerolNodes; AerolClusters only change.
// +kubebuilder:rbac:groups=aerolvm.io,resources=aerolnodes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=aerolvm.io,resources=aerolclusters,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=aerolvm.io,resources=aerolclusters/status;aerolnodes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=secrets;services;persistentvolumeclaims,verbs=get;list;watch;create;update;patch;delete
// ConfigMaps: the operator updates its own by name (the chart names them,
// #2463), and never patches or deletes one.
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// A control-only cell's server account, with wrapped custody
// (control_ring.go): read past the cache, so no list or watch, and never
// deleted (its owner reference does that).
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;create;update
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;delete
// Pod mode: each worker's gateway policy in the sandbox namespace (podmode.go).
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;create;update;delete
// In enterprise mode only: the operator's first API token (operator_token.go).
// +kubebuilder:rbac:groups="",resources=pods/portforward,verbs=create
// The orchestrator sub-CA's renewal (subca_renewal.go): a control-only cell
// reads its CA Issuer (also for the Secret it makes the sub-CA's first key
// in, subca_issue.go), and once the sub-CA is renewed asks cert-manager to
// sign its servers' certificates again (the Issuing condition, as cmctl
// renew sets it); a remote cell asks its sub-CA issuer for one certificate
// per renewal.
// +kubebuilder:rbac:groups=cert-manager.io,resources=issuers,verbs=get
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates/status,verbs=update
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests,verbs=list;create

// Reconcile brings one AerolCluster's objects to its spec.
//
// On a shared operator, a cell's next pass, after a wait or an error, goes
// into the queue at low priority: the priority a cell the operator has
// not looked at yet has (the initial list's). controller-runtime's queue
// keeps a cell's priority across its requeues, and a change to a cell or
// its objects raises it to normal. So without this, every cell looked at
// once keeps normal priority for good, and while those cells need more
// passes than the workers make (cells whose servers do not answer come
// round every 1 to 5 s), cells never looked at wait behind them without
// end. The 1,000-cell kind run (integration-tests/k8s/trial-cells.sh) had
// half its cells waiting so. A change still goes first. A pass that asks
// for no next pass (a cell refused or handed off) keeps the zero result:
// the queue reads the priority only when it adds the cell again.
func (r *ClusterReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	res, err := r.reconcile(ctx, req)
	if u, ok := asNodeUndecodable(err); ok {
		// One of the cell's AerolNodes does not decode (listNodes): the
		// cell holds, with the condition; it is not an error to retry.
		res, err = r.holdForNode(ctx, req.NamespacedName, u)
	}
	if r.TrialsOnly && (err != nil || !res.IsZero()) {
		low := handler.LowPriority
		res.Priority = &low
	}
	return res, err
}

func (r *ClusterReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	var c v1.AerolCluster
	if err := r.Get(ctx, req.NamespacedName, &c); err != nil {
		if v1.IsUndecodable(err) {
			// Its stored value does not decode: this cell holds, the
			// others go on. Not forgotten: it still runs (#2833).
			return r.holdUnreadable(ctx, &c, err)
		}
		if apierrors.IsNotFound(err) {
			r.forgetCell(req.NamespacedName)
			r.forgetSharedRefusal(req.NamespacedName)
			r.unreadableCells.drop("AerolCluster", req.NamespacedName)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if err := c.Undecodable(); err != nil {
		// A stub that came past the read seam: held the same way.
		return r.holdUnreadable(ctx, &c, err)
	}
	r.unreadableCells.drop("AerolCluster", req.NamespacedName)
	// Read again: the pass's status write clears a condition a held pass
	// (or one of its AerolNodes, holdForNode) left.
	meta.RemoveStatusCondition(&c.Status.Conditions, CondSpecReadable)
	if c.DeletionTimestamp != nil {
		r.forgetCell(req.NamespacedName)
		r.forgetSharedRefusal(req.NamespacedName)
		return ctrl.Result{}, nil
	}
	if r.TrialsOnly {
		// First, before any read of the cell's pods or Secrets and before
		// any write: a shared operator does nothing for a cell it does not
		// run (shared_cells.go).
		if done, after, err := r.sharedGate(ctx, &c); done {
			return ctrl.Result{RequeueAfter: after}, err
		}
	}
	// A pass that ends before syncBackup (a refused spec, an error in an
	// earlier step) still reads the finished backup runs into the metrics
	// the backup alerts read: the CronJob runs on meanwhile.
	backupSynced := false
	defer func() {
		if !backupSynced {
			r.observeBackup(ctx, &c)
		}
	}()
	// The shared-ring record as stored, before this pass changes it: a
	// pass that changes it stores it before making any node (below).
	// ringFromPods and syncSharedRing set a new record; neither writes
	// through this one.
	storedRing := c.Status.InsecureSharedRing
	// The control ring's custody record (#2660) the same way.
	storedCustody := c.Status.ControlRing
	// The checks below read the cell's nodes; listed once, only if one of
	// them runs.
	var nodes []v1.AerolNode
	nodesRead := false
	readNodes := func() error {
		if nodesRead {
			return nil
		}
		var err error
		nodes, err = listNodes(ctx, r.Client, &c)
		nodesRead = err == nil
		return err
	}
	// #2801: the node controller makes no server pod while the spec asks
	// for trusted proxies and status.joinProxyTarget is unset (a new cell,
	// or a status wiped): a pod made without it would take no header. The
	// target is stored first, and the nodes wait for the next pass, which
	// reads the informer cache the node controller reads too; so the roll
	// never ends a pod in the pass that sets it either. Before every
	// refusal and every other step: it reads only the pods and the link
	// Service, and a pass that stops later (a refused spec) must not stop
	// a lost server pod from being made again.
	if joinTargetPending(&c) {
		if err := readNodes(); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.seedJoinTarget(ctx, &c, nodes); err != nil {
			return ctrl.Result{}, err
		}
		r.updateStatus(ctx, &c, nodes)
		dropped := meta.FindStatusCondition(c.Status.Conditions, CondJoinProxyTargetStored)
		meta.RemoveStatusCondition(&c.Status.Conditions, CondJoinProxyTargetStored)
		if err := r.Status().Update(ctx, &c); err != nil {
			return ctrl.Result{}, err
		}
		if c.Status.JoinProxyTarget == nil {
			// The write went through and the target did not come back: the
			// API server dropped it, as a CRD without the field does (one
			// older than the operator). Every server pod waits for it, so
			// say so, and try again each minute, not each second.
			if dropped == nil {
				r.event(&c, corev1.EventTypeWarning, "JoinProxyTargetDropped", joinProxyTargetDroppedWords)
			}
			r.setCondition(&c, CondJoinProxyTargetStored, metav1.ConditionFalse, "FieldDropped", joinProxyTargetDroppedWords)
			return ctrl.Result{RequeueAfter: time.Minute}, r.Status().Update(ctx, &c)
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	// A started control-only cell with no shared-ring record takes it from
	// its server pods (#2256), on every pass, refused or not, and before
	// refuseLabRingInEnterprise, which reads the record (ringFromPods).
	// "Started" is the cached list's, the same nodes the re-list below
	// starts from: a cached "started" holds (ringStarted is never false
	// again), and a stale "not started" reads no pod here and takes the
	// re-list's wait instead, with nothing written.
	ringMixed := ""
	if controlOnly(&c) && c.Status.InsecureSharedRing == nil {
		if err := readNodes(); err != nil {
			return ctrl.Result{}, err
		}
		if ringStarted(&c, nodes) {
			var err error
			if ringMixed, err = r.ringFromPods(ctx, &c, nodes); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	why, reason := refuseSpec(&c), "Unsupported"
	if why == "" && r.TrialsOnly {
		why = sharedKeyStore(&c)
	}
	if why == "" {
		var err error
		if why, err = r.refuseLabRingInEnterprise(ctx, &c); err != nil {
			return ctrl.Result{}, err
		}
	}
	if why == "" && trialOf(&c) != nil {
		// servers.count 3 to 1: a trial on a cell with more servers.
		if err := readNodes(); err != nil {
			return ctrl.Result{}, err
		}
		why = refuseTrialServers(&c, nodes)
	}
	if controlOnly(&c) {
		// On every pass, refused or not: the record is what the server
		// pods are made with (sharedRing), so it is taken at the first
		// pass, not at the first pass with no other refusal.
		if err := readNodes(); err != nil {
			return ctrl.Result{}, err
		}
		// #2256: the record is about to move because the cache says the
		// cell has not started. The cache can lag one pass behind the
		// API server: server 0, made in the pass before, may not be in
		// it yet, while the node controller is already making its pod
		// from the record as it was. Moving the record now would name a
		// ring that pod does not hold, and nothing would refuse. So the
		// nodes are listed again past the cache, only on this pass; if
		// one exists, the pass waits for the cache, writing nothing.
		// The control ring's record (#2660) moves the same way, so the
		// same wait holds for it.
		ringMoves := func() bool {
			rec := c.Status.InsecureSharedRing
			return rec == nil || *rec != insecureSharedRing(&c)
		}
		custodyMoves := func() bool {
			rec := c.Status.ControlRing
			return rec == nil || *rec != wantControlRing(&c)
		}
		if !ringStarted(&c, nodes) && (ringMoves() || custodyMoves()) {
			fresh, err := listNodes(ctx, r.apiReader(), &c)
			if err != nil {
				return ctrl.Result{}, err
			}
			if len(fresh) > 0 {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
		}
		// Servers that hold different rings: no record, so not
		// syncSharedRing either, which would record the annotation.
		if ringMixed != "" {
			if why == "" {
				why, reason = ringMixed, "SharedRingMixed"
			}
		} else if ring := syncSharedRing(&c, nodes); why == "" && ring != "" {
			why, reason = ring, "SharedRingChanged"
		}
		// The control ring's custody (#2660), on every pass as the shared
		// ring is. A started cell with no record reads it from its server
		// pods first, as ringFromPods does.
		mixed := ""
		if c.Status.ControlRing == nil && ringStarted(&c, nodes) {
			var err error
			if mixed, err = r.controlRingFromPods(ctx, &c, nodes); err != nil {
				return ctrl.Result{}, err
			}
		}
		// Servers in two custodies: no record, so not syncControlRing
		// either, which would record the spec.
		if mixed != "" {
			if why == "" {
				why, reason = mixed, "ControlRingMixed"
			}
		} else if custody := syncControlRing(&c, nodes); why == "" && custody != "" {
			why, reason = custody, "ControlRingChanged"
		}
	}
	if why == "" && !meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) {
		// The webhook refuses these names at create; this holds when it
		// could not: on a first install the operator is not up to answer
		// it, and its failure policy lets the create through. Only while
		// the cluster has no nodes, so nothing runs that a refusal would
		// stop: not the Bootstrapped condition alone, which a status that
		// was lost (a restore) or a pool added before server 0 answered
		// also leaves unset, and a refusal then would stop a running
		// cluster's reconcile until someone renamed it.
		if err := readNodes(); err != nil {
			return ctrl.Result{}, err
		}
		if len(nodes) == 0 {
			why, reason = RefuseLongNames(&c, r.WorkerNamespace), "NamesTooLong"
			if why == "" {
				// The Secrets the operator writes, past the four checkDataRing
				// always refuses (#2788): only before the first node, as for
				// the names, so an upgrade never stops a running cell.
				why, reason = refuseReservedRing(&c), "Unsupported"
			}
		}
	}
	if why != "" {
		r.setCondition(&c, CondRefused, metav1.ConditionTrue, reason, why)
		c.Status.Phase = "Refused"
		return ctrl.Result{}, r.Status().Update(ctx, &c)
	}
	// Fixed: the status update at the end of this pass clears it.
	meta.RemoveStatusCondition(&c.Status.Conditions, CondRefused)
	// The spec passed checkEdgeSettings: say what its host zones rest on.
	r.syncEdgeHostZoneRisk(&c)
	if !ringStarted(&c, nodes) && (!sameRing(storedRing, c.Status.InsecureSharedRing) || !sameCustody(storedCustody, c.Status.ControlRing)) {
		// #2256: the node controller makes a server's pod from the stored
		// record, or from the annotation while there is none. A record set
		// only in memory, in the pass that makes the first node, is lost
		// if the status update at the end fails (a conflict from an edit
		// of the annotation itself). The next pass then sees a started
		// cell with no record and records the edited annotation, which
		// the first pod does not hold, and nothing refuses. So it is
		// stored first, and the nodes wait for the next pass. That pass
		// reads the cell from the informer cache the node controller
		// reads too, so the node controller sees the record by then. A
		// failed write makes no node: the error retries the pass. Only
		// on a pass that is not refused: a refused pass writes the record
		// with its Refused condition, in the same update, below. After
		// syncEdgeHostZoneRisk, so this write carries its condition as
		// the pass's last write would.
		r.updateStatus(ctx, &c, nodes)
		return ctrl.Result{RequeueAfter: time.Second}, r.Status().Update(ctx, &c)
	}
	remote := remoteOrchestrator(&c) != nil
	if !remote {
		// A cell that is not remote (or no longer) has no enrollment
		// credential to renew: no gauge of one may page.
		r.forgetCredential(req.NamespacedName)
		// A remote cell's servers are elsewhere: nothing here runs init.
		if _, err := r.ensureAdminSecret(ctx, &c); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := r.ensureServices(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.ensureRemoteObjects(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	// Before ensureServers: a server pod made with wrapped custody runs as
	// this account, and the API server refuses a pod whose account does
	// not exist.
	if err := r.ensureServerAccount(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.syncEdgeSecret(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	r.syncEdgeACMEDNS(ctx, &c)
	r.checkEdgeDNS(ctx, &c)
	if err := r.syncCreatePolicy(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	// Before any node: a pinned pod waits for its pins file.
	if err := r.syncCAPins(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.syncFederationKey(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.syncEgressFloor(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	nodes, err := listNodes(ctx, r.Client, &c)
	if err != nil {
		return ctrl.Result{}, err
	}
	// Before any node is made: its pod waits for its version's digests.
	// A failure holds only the versions it names (CondImagesPinned); the
	// rest of the pass goes on. A remote cell too: its workers' pods are
	// made here.
	if err := r.pinReleaseImages(ctx, &c, nodes); err != nil {
		logger.Info("pinning release images by digest failed; retrying", "err", err.Error())
	}
	var cred Credentials
	var credSrc credSource
	if remote && enrollmentMode(&c) {
		// The token trade comes first: until it gives the credential,
		// nothing below can run.
		pin := enrolledPin(&c)
		ready, after := r.reconcileEnrollment(ctx, &c)
		if enrolledPin(&c) != pin {
			// The sub-CA just signed is the orchestrator's pin from now
			// on: write the pins file now, not a pass later.
			if err := r.syncCAPins(ctx, &c); err != nil {
				return ctrl.Result{}, err
			}
		}
		if !ready {
			r.updateStatus(ctx, &c, nodes)
			return ctrl.Result{RequeueAfter: max(after, time.Second)}, r.Status().Update(ctx, &c)
		}
	}
	if remote {
		if cred, credSrc, err = remoteCredential(ctx, r.Client, &c); err != nil {
			// Not there yet, most likely: the enrollment Secret comes with
			// the customer's install. Say why on the cell.
			r.setCondition(&c, CondOrchestratorReachable, metav1.ConditionFalse, "NoEnrollmentCredential", err.Error())
			r.updateStatus(ctx, &c, nodes)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, r.Status().Update(ctx, &c)
		}
		// The same for the data ring, which the customer makes: no
		// gateway or worker starts without it. Once the cell has started,
		// a ring that is wrong or another one stops nothing else: the
		// nodes keep the ring in the operator's own Secrets, which
		// syncDataRing left as they were, and the cell says why.
		if err := r.syncDataRing(ctx, &c, nodes); err != nil {
			f, ok := isRefusal(err)
			if !ok {
				return ctrl.Result{}, err
			}
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondOrchestratorReachable); cond != nil && cond.Reason == "NoEnrollmentCredential" {
				meta.RemoveStatusCondition(&c.Status.Conditions, CondOrchestratorReachable)
			}
			// An event once per refusal, not once per pass.
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondDataRing); cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != f.reason || cond.Message != f.why {
				// One fixed reason: a support bundle copies only the
				// reasons it lists (cmd/aerolvm supportEventReasons), and
				// the condition carries f.reason.
				r.event(&c, corev1.EventTypeWarning, "DataRingRefused", f.reason+": "+f.why)
			}
			r.setCondition(&c, CondDataRing, metav1.ConditionFalse, f.reason, f.why)
			if !ringStarted(&c, nodes) {
				r.updateStatus(ctx, &c, nodes)
				return ctrl.Result{RequeueAfter: 10 * time.Second}, r.Status().Update(ctx, &c)
			}
		} else {
			r.setCondition(&c, CondDataRing, metav1.ConditionTrue, c.Status.DataRing.Kind, "the gateways and workers hold the data plane's own key ring "+c.Status.DataRing.Fingerprint)
		}
	} else {
		// A restore fills server 0's disk before any server is made.
		stop, err := r.reconcileRestore(ctx, &c)
		if err != nil {
			return ctrl.Result{}, err
		}
		if stop {
			r.updateStatus(ctx, &c, nodes)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, r.Status().Update(ctx, &c)
		}
		// A control-only cell's sub-CA key and CSR, before its first
		// server: that server's certificate waits for the CA this makes.
		r.reconcileFirstSubCA(ctx, &c)
		if err := r.ensureServers(ctx, &c, nodes); err != nil {
			return ctrl.Result{}, err
		}
		// Before any call: in enterprise mode the servers refuse the admin
		// token over the API Service. A failure is retried. The calls below
		// use the token it returns, not a re-read of the cache, which may
		// not show a token just stored.
		held, err := r.ensureOperatorToken(ctx, &c)
		if err != nil {
			logger.Info("the operator's API token is not ready; retrying", "err", err.Error())
		}
		if cred, err = credentialsFor(ctx, r.Client, &c, r.now(), held); err != nil {
			return ctrl.Result{}, err
		}
	}
	api := r.API(apiURL(&c), cred)
	bootstrapped := meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped)
	if !bootstrapped && remote {
		// The remote cell started itself: this cell starts when it answers.
		if api.Ready(ctx) {
			r.setCondition(&c, CondOrchestratorReachable, metav1.ConditionTrue, "Answered", "the remote orchestrator at "+apiURL(&c)+" answered")
			r.setCondition(&c, CondBootstrapped, metav1.ConditionTrue, "RemoteOrchestrator", "the remote orchestrator at "+apiURL(&c)+" answered")
			r.recordMode(&c)
			r.recordShape(&c)
			r.event(&c, corev1.EventTypeNormal, "Bootstrapped", "the remote orchestrator answered")
			bootstrapped = true
		} else {
			r.setCondition(&c, CondOrchestratorReachable, metav1.ConditionFalse, "Unreachable", "the remote orchestrator at "+apiURL(&c)+" does not answer")
		}
	}
	if !bootstrapped {
		// The rest needs a running control plane: join tokens come from it.
		if !remote && api.Ready(ctx) {
			if err := api.Adopt(ctx); err != nil {
				logger.Info("adopt on the first server failed; retrying", "err", err)
				return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
			}
			reason, msg := r.restoredBootstrap(&c)
			r.setCondition(&c, CondBootstrapped, metav1.ConditionTrue, reason, msg)
			r.recordMode(&c)
			r.recordShape(&c)
			if reason == eventRestored {
				r.event(&c, corev1.EventTypeNormal, eventRestored, msg)
			} else {
				r.event(&c, corev1.EventTypeNormal, "Bootstrapped", msg)
			}
		}
		r.updateStatus(ctx, &c, nodes)
		return ctrl.Result{RequeueAfter: 5 * time.Second}, r.Status().Update(ctx, &c)
	}
	if err := r.ensureGateways(ctx, &c, nodes); err != nil {
		return ctrl.Result{}, err
	}
	members, merr := api.Members(ctx)
	if merr != nil {
		logger.Info("reading members failed; scaling waits", "err", merr)
	}
	r.restoreOldServers(ctx, &c, api, nodes, members, merr)
	if remote {
		// Every pass reads the members: that read says whether the remote
		// orchestrator answers, with no call of its own.
		if merr != nil {
			r.setCondition(&c, CondOrchestratorReachable, metav1.ConditionFalse, "Unreachable", "reading the members: "+merr.Error())
		} else {
			r.setCondition(&c, CondOrchestratorReachable, metav1.ConditionTrue, "Answered", "the remote orchestrator at "+apiURL(&c)+" answers")
		}
	}
	if err := r.ensureWorkers(ctx, &c, nodes, members, merr == nil); err != nil {
		return ctrl.Result{}, err
	}
	nodes, err = listNodes(ctx, r.Client, &c)
	if err != nil {
		return ctrl.Result{}, err
	}
	r.syncSandboxNamespace(ctx, &c, nodes)
	// The running version first: the upgrade decision reads it.
	r.updateStatus(ctx, &c, nodes)
	upErr := r.reconcileUpgrade(ctx, &c, api, nodes)
	if upErr != nil {
		logger.Info("upgrade step failed; retrying", "err", upErr)
		upgradeStepFailures.Inc()
	}
	// A trial's caps, live: the servers read the file again when it
	// changes (cell_limits_file.go).
	var limitsErr error
	// notWrittenSince: when the file last could not be written, if this
	// pass begins so. Copied now: syncCellLimits may set the condition
	// True in between, and the pass must not move its time (review r2,
	// P3-1).
	var notWrittenSince *metav1.Time
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync); cond != nil && cond.Reason == ReasonFileNotWritten {
		since := cond.LastTransitionTime
		notWrittenSince = &since
	}
	if controlOnly(&c) {
		if limitsErr = r.syncLimitsFile(ctx, &c); limitsErr != nil {
			logger.Info("writing the cell limits file failed; retrying", "err", limitsErr)
		}
	}
	// After the upgrade step: it reads the rollout this one waits for.
	if err := r.syncCellLimits(ctx, &c, api, nodes, members, merr == nil, upErr == nil); err != nil {
		logger.Info("keeping the servers' cell limits failed; retrying", "err", err)
	}
	// The gateways' chart settings (#2803): reported, and replaced one at
	// a time in roll mode, after the upgrade step, whose rollout it reads.
	if err := r.syncGatewaySettings(ctx, &c, nodes, upErr == nil); err != nil {
		logger.Info("keeping the gateways' chart settings failed; retrying", "err", err)
	}
	if limitsErr != nil && trialOf(&c) != nil {
		// Last: the pods may all match, but a server that reads the file
		// runs the file's caps, and the file is not the spec's.
		r.limitsFileNotWritten(&c, limitsErr, notWrittenSince)
	}
	r.reconcileSubCARenewal(ctx, &c, api)
	if remote {
		r.reconcileNextACMEDNSLogin(ctx, &c, api)
		// Last of the calls: a renewal writes the successor in the
		// Secret, and the next pass is the first to use it.
		r.reconcileCredentialRenewal(ctx, &c, api, cred, credSrc, aerolapi.IsStatus(merr, http.StatusUnauthorized))
	}
	r.reportEdgeState(ctx, &c)
	backupSynced = true
	if err := r.syncBackup(ctx, &c); err != nil {
		logger.Info("keeping the backup schedule failed; retrying", "err", err.Error())
	}
	r.updateStatus(ctx, &c, nodes)
	return r.writeStatusCheckingJoin(ctx, &c, ctrl.Result{RequeueAfter: r.resync()})
}

// DefaultClusterResync is a steady cell's wait for its next pass. The pass
// polls sandboxd (members, upgrades, the sub-CA), which sends no
// Kubernetes events, so the wait cannot be events only.
const DefaultClusterResync = 30 * time.Second

// resync draws a steady cell's wait: Resync plus up to a fifth more.
func (r *ClusterReconciler) resync() time.Duration {
	base := r.Resync
	if base <= 0 {
		base = DefaultClusterResync
	}
	spread := int64(base / 5)
	if spread <= 0 {
		return base
	}
	draw := mrand.Int64N
	if r.Jitter != nil {
		draw = r.Jitter
	}
	return base + time.Duration(draw(spread))
}

// refuseSpec names what this build cannot do yet.
func refuseSpec(c *v1.AerolCluster) string {
	if why := refuseModeChange(c); why != "" {
		return why
	}
	if why := refuseShapeChange(c); why != "" {
		return why
	}
	if ca := c.Spec.Security.ExternalCA; ca != nil && ca.IssuerRef.Name == "" {
		return "security.externalCA.issuerRef.name is empty"
	}
	if why := checkRolePins(rolePins(c), enrollmentMode(c)); why != "" {
		return why
	}
	if len(c.Spec.Zones) == 0 {
		return "zones is empty"
	}
	if why := refuseOrchestrator(c); why != "" {
		return why
	}
	if why := refuseKeyStore(c); why != "" {
		return why
	}
	if why := refuseRestore(c); why != "" {
		return why
	}
	if g := c.Spec.Gateways; g.MaxReplicas > 0 && int(g.MaxReplicas) < wantedGateways(c) {
		return fmt.Sprintf("gateways.maxReplicas (%d) is below the %d gateways the cluster keeps: minReplicas, and at least one per zone", g.MaxReplicas, wantedGateways(c))
	}
	seen := map[string]bool{}
	for _, p := range c.Spec.WorkerPools {
		if seen[p.Name] {
			return "worker pool " + p.Name + " is named twice"
		}
		seen[p.Name] = true
		if p.MaxWorkers > 0 && p.MinWorkers > p.MaxWorkers {
			return "worker pool " + p.Name + ": minWorkers is above maxWorkers"
		}
		// A machine cannot offer more than it has. kubectl shows a node's
		// allocatable memory in Ki, so a figure above memoryGiB is most
		// likely Ki, and a worker pod that big would never be scheduled.
		if m := p.Machine; int64(m.AllocatableMemoryMiB) > int64(m.MemoryGiB)*1024 {
			return fmt.Sprintf("worker pool %s: machine.allocatableMemoryMiB (%d) is more than memoryGiB (%d GiB, %d MiB); give MiB, a node's allocatable Ki divided by 1024",
				p.Name, m.AllocatableMemoryMiB, m.MemoryGiB, int64(m.MemoryGiB)*1024)
		}
		// sandboxd refuses a default runtime a create must ask for by name
		// (firecracker, wasm, isolate), so such a pool's workers would never
		// start; say so here instead of in crash-looping pods.
		if _, _, err := runtimeoffer.PoolRuntimes(p.Runtimes, ""); err != nil {
			return "worker pool " + p.Name + ": " + err.Error()
		}
	}
	if f := c.Spec.Federation; f != nil {
		// sandboxd refuses the same values at start; refusing them here
		// says why on the AerolCluster instead of in crash-looping pods.
		if f.IDKeySecret.Name == "" {
			return "federation.idKeySecret.name is empty"
		}
		for k, addr := range f.Cells {
			n, err := strconv.Atoi(k)
			u, uerr := url.Parse(addr)
			if err != nil || n < 1 || n > 255 {
				return "federation.cells: " + k + " is not a cell number from 1 to 255"
			}
			if n == int(max(c.Spec.Cell, 1)) {
				return "federation.cells: " + k + " is this cell"
			}
			if uerr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return "federation.cells: " + k + " is not an http(s) address"
			}
		}
	}
	return ""
}

// apiURL is the cell's API: its own servers' Service, or a remote
// cell's address (orchestrator.remote.apiURL).
func apiURL(c *v1.AerolCluster) string {
	if ro := remoteOrchestrator(c); ro != nil {
		return strings.TrimRight(ro.APIURL, "/")
	}
	return fmt.Sprintf("http://%s.%s.svc:%d", APIService(c.Name), c.Namespace, APIPort)
}

// ensureAdminSecret makes the cluster's admin token once. The operator
// holds it and puts it in every server's settings, where `sandboxd init`
// reads it (C23); it never leaves the operator's namespace.
func (r *ClusterReconciler) ensureAdminSecret(ctx context.Context, c *v1.AerolCluster) (string, error) {
	var s corev1.Secret
	key := types.NamespacedName{Namespace: c.Namespace, Name: AdminSecret(c.Name)}
	err := r.Get(ctx, key, &s)
	if err == nil {
		if tok := string(s.Data["token"]); tok != "" {
			return tok, nil
		}
		return "", fmt.Errorf("secret %s has no token", key.Name)
	}
	if !apierrors.IsNotFound(err) {
		return "", err
	}
	tok, err := randomToken(40)
	if err != nil {
		return "", err
	}
	s = corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: c.Namespace, Labels: clusterLabels(c)},
		Data:       map[string][]byte{"token": []byte(tok)},
	}
	if err := controllerutil.SetControllerReference(c, &s, r.Scheme); err != nil {
		return "", err
	}
	return tok, r.Create(ctx, &s)
}

func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf))[:n], nil
}

// clusterLabels are the labels of every object the operator makes for c
// (its node pods get the same two cluster labels in Stamp). The cluster's
// namespace rides with its name: copies in the worker namespace have no
// owner reference to say whose they are (#2792).
func clusterLabels(c *v1.AerolCluster) map[string]string {
	return map[string]string{LabelName: "aerolvm", LabelCluster: c.Name, LabelClusterNamespace: c.Namespace, LabelManagedBy: "aerolvm-operator"}
}

// ensureServices makes the headless Services that give servers, gateways
// and workers stable DNS names (published before ready: Raft needs its
// peers first, and a node joins with its name before it is ready), the API
// Service in front of the servers, and the gateways' load balancer.
func (r *ClusterReconciler) ensureServices(ctx context.Context, c *v1.AerolCluster) error {
	if remoteOrchestrator(c) != nil {
		// No servers here: only the names of the gateways and workers,
		// and the gateways' load balancer.
		return r.ensureEdgeServices(ctx, c)
	}
	servers := map[string]string{LabelCluster: c.Name, LabelComponent: v1.RoleServer}
	headless := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: ServersService(c.Name), Namespace: c.Namespace}}
	if err := r.apply(ctx, c, headless, func() {
		headless.Labels = clusterLabels(c)
		headless.Spec.ClusterIP = corev1.ClusterIPNone
		headless.Spec.PublishNotReadyAddresses = true
		headless.Spec.Selector = servers
		headless.Spec.Ports = []corev1.ServicePort{
			port("raft", RaftPort), port("gossip", GossipPort), port("internal", InternalPort), port("join", JoinPort), port("api", APIPort),
		}
	}); err != nil {
		return err
	}
	api := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: APIService(c.Name), Namespace: c.Namespace}}
	if err := r.apply(ctx, c, api, func() {
		api.Labels = clusterLabels(c)
		api.Spec.Selector = servers
		api.Spec.Ports = []corev1.ServicePort{port("api", APIPort)}
	}); err != nil {
		return err
	}
	if controlOnly(c) {
		// No gateways or workers here: the link Service instead.
		return r.ensureLinkService(ctx, c)
	}
	return r.ensureEdgeServices(ctx, c)
}

// ensureEdgeServices makes the gateways' and workers' name Services and
// the gateways' load balancer.
func (r *ClusterReconciler) ensureEdgeServices(ctx context.Context, c *v1.AerolCluster) error {
	if err := r.ensureNamesService(ctx, c, GatewaysService(c.Name), c.Namespace, v1.RoleGateway); err != nil {
		return err
	}
	workerNS := r.WorkerNamespace
	if workerNS == "" {
		workerNS = c.Namespace
	}
	if err := r.ensureNamesService(ctx, c, WorkersService(c.Name), workerNS, v1.RoleWorker); err != nil {
		return err
	}
	gw := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: GatewayService(c.Name), Namespace: c.Namespace}}
	return r.apply(ctx, c, gw, func() {
		gw.Labels = clusterLabels(c)
		gw.Annotations = c.Spec.Gateways.Service.Annotations
		typ := c.Spec.Gateways.Service.Type
		switch {
		case c.Spec.Gateways.GatewayRef != nil:
			// The bank's Gateway fronts the gateways through a plain
			// Service; the chart writes the routes (§7.1).
			typ = corev1.ServiceTypeClusterIP
		case typ == "":
			typ = corev1.ServiceTypeLoadBalancer
		}
		gw.Spec.Type = typ
		gw.Spec.AllocateLoadBalancerNodePorts = lbNodePorts(typ, c.Spec.Gateways.Service, gw.Spec.AllocateLoadBalancerNodePorts)
		if typ == corev1.ServiceTypeLoadBalancer {
			// Clients' addresses reach the gateways, and no hop through
			// another machine sits in the way (§7.1).
			gw.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
		}
		gw.Spec.Selector = map[string]string{LabelCluster: c.Name, LabelComponent: v1.RoleGateway}
		// With the edge, the gateways' Caddy serves the API and the
		// sandbox links on 443 only: like a domain install on a VM, it
		// sends no redirect from 80, so a port 80 here would lead nowhere
		// and fail a load balancer's health checks. Without the edge
		// nothing listens on 443, so the Service carries sandboxd's own
		// API port instead, for in-cluster clients and a port-forward.
		// Setting the whole list also drops 80 from a Service an older
		// operator made.
		want := []corev1.ServicePort{port("api", APIPort), port("ssh", 2220)}
		if c.Spec.Edge.Domain != "" {
			want = []corev1.ServicePort{port("https", 443), port("ssh", 2220)}
		}
		gw.Spec.Ports = keepNodePorts(gw.Spec.Ports, want, typ, gw.Spec.AllocateLoadBalancerNodePorts)
	})
}

// ensureNamesService makes the headless Service that names role's pods in
// ns (GatewaysService, WorkersService). It only gives each pod its DNS
// name; nothing connects through it. In the cluster's own namespace the
// AerolCluster owns it, as the servers' Service. In a worker namespace of
// its own an owner reference cannot point across namespaces, so it carries
// the cluster's labels, as the other copies kept there do.
func (r *ClusterReconciler) ensureNamesService(ctx context.Context, c *v1.AerolCluster, name, ns, role string) error {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	mutate := func() {
		svc.Labels = clusterLabels(c)
		svc.Spec.ClusterIP = corev1.ClusterIPNone
		svc.Spec.PublishNotReadyAddresses = true
		svc.Spec.Selector = map[string]string{LabelCluster: c.Name, LabelComponent: role}
		svc.Spec.Ports = []corev1.ServicePort{port("gossip", GossipPort), port("internal", InternalPort), port("api", APIPort)}
	}
	if ns == c.Namespace {
		return r.apply(ctx, c, svc, mutate)
	}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		mutate()
		return nil
	})
	return err
}

func port(name string, p int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: p, TargetPort: intstr.FromInt32(p), Protocol: corev1.ProtocolTCP}
}

// lbNodePorts is a Service's allocateLoadBalancerNodePorts (#2684), given
// live, the value stored now: nil on any type but LoadBalancer, which the
// API server refuses it on; the spec's, copied, when set. Unset, the
// Kubernetes default: the API server stores true for nil, so the stored
// true is kept, or every pass would differ from it and write the Service
// again. Only a stored false goes back to nil, which turns the ports on.
func lbNodePorts(typ corev1.ServiceType, spec v1.GatewayServiceSpec, live *bool) *bool {
	switch {
	case typ != corev1.ServiceTypeLoadBalancer:
		return nil
	case spec.AllocateLoadBalancerNodePorts != nil:
		return ptr(*spec.AllocateLoadBalancerNodePorts)
	case live != nil && !*live:
		return nil
	}
	return live
}

// keepNodePorts gives each port of want the node port the API server gave
// the port of the same name and number in have, the Service as stored, when
// the Service has node ports (LoadBalancer or NodePort). Without them, the
// Service a pass builds always differs from the stored one, so
// CreateOrUpdate sent it again on every pass, a write for nothing: for the
// link Service of 1,000 trial cells under one operator, about 30 a second.
// alloc is the Service's allocateLoadBalancerNodePorts: a LoadBalancer with
// it false keeps none, since Kubernetes frees a port's NodePort only when
// an update leaves it empty. Once freed, the stored ports have none either,
// so the next pass writes nothing.
func keepNodePorts(have, want []corev1.ServicePort, typ corev1.ServiceType, alloc *bool) []corev1.ServicePort {
	if typ != corev1.ServiceTypeLoadBalancer && typ != corev1.ServiceTypeNodePort {
		return want
	}
	if typ == corev1.ServiceTypeLoadBalancer && alloc != nil && !*alloc {
		return want
	}
	for i := range want {
		for _, h := range have {
			if h.Name == want[i].Name && h.Port == want[i].Port && h.Protocol == want[i].Protocol {
				want[i].NodePort = h.NodePort
			}
		}
	}
	return want
}

// apply creates or updates obj, owned by c.
func (r *ClusterReconciler) apply(ctx context.Context, c *v1.AerolCluster, obj client.Object, mutate func()) error {
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, obj, func() error {
		mutate()
		return controllerutil.SetControllerReference(c, obj, r.Scheme)
	})
	return err
}

// listNodes lists the cluster's AerolNodes, by name.
func listNodes(ctx context.Context, cl client.Reader, c *v1.AerolCluster) ([]v1.AerolNode, error) {
	var list v1.AerolNodeList
	if err := cl.List(ctx, &list, client.InNamespace(c.Namespace), client.MatchingLabels{LabelCluster: c.Name}); err != nil {
		return nil, err
	}
	// Fail closed on a node that does not decode (#2833): every count
	// and the servers' roll read this list. A gateway or worker left out
	// would read as missing, and the cell would add one; a server left out
	// would drop out of "every other server serves", and the roll could
	// end a server while that one is down.
	for i := range list.Items {
		if err := list.Items[i].Undecodable(); err != nil {
			return nil, err
		}
	}
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })
	return list.Items, nil
}

// ensureServers makes count servers, one zone each in turn, each with its
// own volume (§7.2). The first one alone until the cluster started: the
// others join it.
func (r *ClusterReconciler) ensureServers(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	have := map[string]bool{}
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleServer {
			have[n.Name] = true
		}
	}
	count := int(c.Spec.Servers.Count)
	if !meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped) || restoreHolds(c) {
		count = 1
	}
	// A lost server is not replaced while any server is in maintenance:
	// recover-quorum needs every survivor held (C22).
	if anyMaintenance(nodes) {
		return nil
	}
	for i := 0; i < count; i++ {
		name := ServerName(c.Name, i)
		if have[name] {
			continue
		}
		zone := c.Spec.Zones[i%len(c.Spec.Zones)]
		if err := r.ensurePVC(ctx, c, name, nil); err != nil {
			return err
		}
		if err := r.createNode(ctx, c, name, v1.RoleServer, "", zone); err != nil {
			return err
		}
	}
	return nil
}

func anyMaintenance(nodes []v1.AerolNode) bool {
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleServer && n.Annotations[v1.AnnotationMaintenance] == "true" {
			return true
		}
	}
	return false
}

// PVCName is server node's volume claim.
func PVCName(node string) string { return "data-" + node }

// LogPVCName is server node's Raft log claim (servers.logStorage).
func LogPVCName(node string) string { return "raftlog-" + node }

// AnnotationLogClaim, on a server's data claim, names its Raft log claim.
// It is written once, with the data claim, and the server's pods mount what
// it names from then on, whatever servers.logStorage says later: a log
// claim laid over a log already on the data disk would hide it, and
// dropping one would hide the log on it. sandboxd refuses either too
// (internal/raftlogdir); this keeps a server from ever being asked to.
const AnnotationLogClaim = "aerolvm.io/raft-log-claim"

// ensurePVC makes server node's volume, and its Raft log volume when
// servers.logStorage asks for one. They land in the server's zone because
// the server pod is pinned there and the storage class binds on first use
// (WaitForFirstConsumer, which the chart's docs require). A data claim that
// exists already keeps the layout it was made with.
//
// The data claim is made first, naming its log claim, and the log claim
// after: a log claim with no data claim can then only be a server's old
// log, kept when a person deleted the data claim to start the server
// afresh. A new server must not take it, and the operator never deletes a
// disk, so that is refused. A data claim whose log claim was not made yet
// (the operator stopped in between) gets it on the next pass.
//
// A new data claim gets the annotations given (AnnotationRestoreID).
func (r *ClusterReconciler) ensurePVC(ctx context.Context, c *v1.AerolCluster, node string, annotations map[string]string) error {
	ls := c.Spec.Servers.LogStorage
	var pvc corev1.PersistentVolumeClaim
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: PVCName(node)}, &pvc)
	switch {
	case err == nil:
		name := pvc.Annotations[AnnotationLogClaim]
		if name == "" {
			return nil
		}
		return r.ensureLogPVC(ctx, c, node, name)
	case !apierrors.IsNotFound(err):
		return err
	}
	pvc = serverClaim(c, PVCName(node), c.Spec.Servers.Storage)
	pvc.Annotations = maps.Clone(annotations)
	if ls != nil {
		var old corev1.PersistentVolumeClaim
		err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: LogPVCName(node)}, &old)
		if err == nil {
			return fmt.Errorf("server %s: claim %s holds an old Raft log and %s is gone; delete %s too to make the server afresh", node, LogPVCName(node), PVCName(node), LogPVCName(node))
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		if pvc.Annotations == nil {
			pvc.Annotations = map[string]string{}
		}
		pvc.Annotations[AnnotationLogClaim] = LogPVCName(node)
	}
	if err := r.Create(ctx, &pvc); err != nil {
		return err
	}
	if ls == nil {
		return nil
	}
	return r.ensureLogPVC(ctx, c, node, LogPVCName(node))
}

// ensureLogPVC makes the log claim a server's data claim names, if it is
// not there. Its size and class come from servers.logStorage; with that
// cleared, a missing one cannot be made, and the server waits for it.
func (r *ClusterReconciler) ensureLogPVC(ctx context.Context, c *v1.AerolCluster, node, name string) error {
	var pvc corev1.PersistentVolumeClaim
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &pvc)
	if err == nil || !apierrors.IsNotFound(err) {
		return err
	}
	ls := c.Spec.Servers.LogStorage
	if ls == nil {
		return fmt.Errorf("server %s: its data claim names Raft log claim %s, which is gone, and servers.logStorage is not set to make it again", node, name)
	}
	pvc = serverClaim(c, name, *ls)
	if err := r.Create(ctx, &pvc); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// serverClaim is one of a server's claims. No owner reference: a server's
// disk outlives everything but a person deleting it, deleting the
// AerolCluster included.
func serverClaim(c *v1.AerolCluster, name string, s v1.StorageSpec) corev1.PersistentVolumeClaim {
	return corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: clusterLabels(c)},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: s.StorageClassName,
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: s.Size},
			},
		},
	}
}

func (r *ClusterReconciler) createNode(ctx context.Context, c *v1.AerolCluster, name, role, pool, zone string) error {
	n := &v1.AerolNode{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: clusterLabels(c)},
		Spec:       v1.AerolNodeSpec{Cluster: c.Name, Role: role, Pool: pool, Zone: zone},
	}
	n.Labels[LabelComponent] = role
	if pool != "" {
		n.Labels[LabelPool] = pool
	}
	if err := controllerutil.SetControllerReference(c, n, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, n); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	r.event(c, corev1.EventTypeNormal, "NodeAdded", fmt.Sprintf("%s %s in %s", role, name, zone))
	return nil
}

// keepPoolDecommission records each worker pool's decommission settings in
// the status. A pool removed from the spec still has workers to
// decommission (retireRemovedPools), and the spec no longer says how: they
// took the defaults, a 15-minute drain window and a 45-minute deadline,
// even on an eks-managed pool, whose node group gives up evicting after 15
// minutes. So a removed pool's settings stay here until no worker of it is
// left. It rides the status write every pass makes already.
func keepPoolDecommission(c *v1.AerolCluster, nodes []v1.AerolNode) {
	left := map[string]bool{}
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleWorker {
			left[n.Spec.Pool] = true
		}
	}
	out := make([]v1.PoolDecommission, 0, len(c.Spec.WorkerPools))
	for _, p := range c.Spec.WorkerPools {
		out = append(out, v1.PoolDecommission{Name: p.Name, Provisioner: p.Provisioner, Decommission: *p.Decommission.DeepCopy()})
	}
	for _, k := range c.Status.PoolDecommission {
		if poolOf(c, k.Name) == nil && left[k.Name] {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) == 0 {
		out = nil
	}
	c.Status.PoolDecommission = out
}

// wantedGateways is how many gateways the cluster keeps: minReplicas, and
// at least one per zone. maxReplicas caps it (refuseSpec refuses a cap
// below it); nothing scales gateways past it.
func wantedGateways(c *v1.AerolCluster) int {
	if controlOnly(c) {
		return 0
	}
	return int(max(c.Spec.Gateways.MinReplicas, int32(len(c.Spec.Zones))))
}

// ensureGateways keeps wantedGateways gateways, spread across the zones. A
// gateway that ended is replaced by a new one (a new node: gateways hold
// no state). A surplus, left when minReplicas went down, is retired
// (review R7): the node controller deletes each one's pod and takes it out
// of the cluster (retireGateway).
func (r *ClusterReconciler) ensureGateways(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	perZone := map[string]int{}
	var live []v1.AerolNode
	for _, n := range nodes {
		// A gateway the chart-settings roll replaces (AnnotationReplace)
		// is not live: its replacement is made first, and it is never a
		// surplus to retire (gateway_settings.go retires it).
		if n.Spec.Role == v1.RoleGateway && !ended(n) && n.Annotations[v1.AnnotationDecommission] != "true" && n.Annotations[AnnotationReplace] == "" {
			perZone[n.Spec.Zone]++
			live = append(live, n)
		}
	}
	want := wantedGateways(c)
	for have := len(live); have < want; have++ {
		zone := leastZone(c.Spec.Zones, perZone)
		suffix, err := randomToken(nameSuffix)
		if err != nil {
			return err
		}
		if err := r.createNode(ctx, c, GatewayName(c.Name, suffix), v1.RoleGateway, "", zone); err != nil {
			return err
		}
		perZone[zone]++
	}
	why := fmt.Sprintf("scale-down: the cluster keeps %d gateways", want)
	for len(live) > want {
		i := surplusGateway(c.Spec.Zones, perZone, live)
		if err := r.markDecommission(ctx, c, live[i].Name, why); err != nil {
			return err
		}
		perZone[live[i].Spec.Zone]--
		live = append(live[:i], live[i+1:]...)
	}
	return nil
}

// surplusGateway picks the gateway to retire first: one in a zone no
// longer in the spec, then one not serving, then one from the zone with the
// most gateways, so every zone keeps its own. Ties go to the last name.
func surplusGateway(zones []string, perZone map[string]int, live []v1.AerolNode) int {
	inSpec := map[string]bool{}
	for _, z := range zones {
		inSpec[z] = true
	}
	rank := func(n v1.AerolNode) (bool, bool, int) {
		return !inSpec[n.Spec.Zone], n.Status.State != v1.StateServing, perZone[n.Spec.Zone]
	}
	best := 0
	for i := 1; i < len(live); i++ {
		ao, an, ac := rank(live[i])
		bo, bn, bc := rank(live[best])
		switch {
		case ao != bo:
			if ao {
				best = i
			}
		case an != bn:
			if an {
				best = i
			}
		case ac != bc:
			if ac > bc {
				best = i
			}
		case live[i].Name > live[best].Name:
			best = i
		}
	}
	return best
}

// ended reports a node whose pod is gone for good: removed, dead, or a
// failed start.
func ended(n v1.AerolNode) bool {
	switch n.Status.State {
	case v1.StateRemoved, v1.StateDead, v1.StateFailed:
		return true
	}
	return n.DeletionTimestamp != nil
}

// leastZone is the zone with the fewest, first in spec order on a tie.
func leastZone(zones []string, count map[string]int) string {
	best := zones[0]
	for _, z := range zones[1:] {
		if count[z] < count[best] {
			best = z
		}
	}
	return best
}

func (r *ClusterReconciler) setCondition(c *v1.AerolCluster, typ string, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{
		Type: typ, Status: status, Reason: reason, Message: msg, ObservedGeneration: c.Generation,
	})
}

func (r *ClusterReconciler) event(obj runtime.Object, typ, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Event(obj, typ, reason, msg)
	}
}

// updateStatus counts each tier and reports the version every node runs.
func (r *ClusterReconciler) updateStatus(_ context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) {
	c.Status.ObservedGeneration = c.Generation
	keepPoolDecommission(c, nodes)
	var servers, gateways, workers v1.TierStatus
	versions := map[string]int{}
	for _, n := range nodes {
		if ended(n) {
			continue
		}
		ready := n.Status.State == v1.StateServing
		var t *v1.TierStatus
		switch n.Spec.Role {
		case v1.RoleServer:
			t = &servers
		case v1.RoleGateway:
			t = &gateways
		default:
			t = &workers
		}
		t.Desired++
		if ready {
			t.Ready++
		}
		if n.Status.Version != "" {
			versions[n.Status.Version]++
		}
	}
	servers.Desired = c.Spec.Servers.Count
	c.Status.Servers, c.Status.Gateways, c.Status.Workers = servers, gateways, workers
	if len(versions) == 1 {
		for v := range versions {
			c.Status.Version = v
		}
	}
	switch {
	case !meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped):
		c.Status.Phase = "Bootstrapping"
	case c.Status.Rollout != nil && c.Status.Rollout.State != "" && c.Status.Rollout.State != upgradewire.StateDone && c.Status.Rollout.State != upgradewire.StateFinalized:
		c.Status.Phase = "Upgrading"
	case servers.Ready < servers.Desired || (gateways.Ready == 0 && !controlOnly(c)):
		// An orchestrator-only cell has no gateways of its own: its
		// gateways are in the data plane's cluster.
		c.Status.Phase = "Degraded"
	default:
		c.Status.Phase = "Ready"
	}
	ready := metav1.ConditionFalse
	if c.Status.Phase == "Ready" {
		ready = metav1.ConditionTrue
	}
	r.setCondition(c, CondReady, ready, c.Status.Phase, fmt.Sprintf("servers %d/%d, gateways %d, workers %d/%d",
		servers.Ready, servers.Desired, gateways.Ready, workers.Ready, workers.Desired))
	r.gauges.set(types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, nodes)
}

// cellGauges keeps each cell's part of the node gauges, so the gauges are
// the sum over every cell this operator runs. Setting them from one cell's
// pass alone was right for an operator of one cell; a shared operator's
// gauges would then show only the cell reconciled last.
type cellGauges struct {
	mu    sync.Mutex
	cells map[types.NamespacedName]cellNodeCounts
	// published is what publishLocked set last.
	published map[[2]string]int
}

type cellNodeCounts struct {
	// states counts the cell's AerolNodes by state and role.
	states map[[2]string]int
	// pending counts those waiting for the bank's issuer.
	pending int
}

func (g *cellGauges) set(cell types.NamespacedName, nodes []v1.AerolNode) {
	counts := cellNodeCounts{states: map[[2]string]int{}}
	for _, n := range nodes {
		counts.states[[2]string{n.Status.State, n.Spec.Role}]++
		if meta.IsStatusConditionTrue(n.Status.Conditions, CondCertificatePending) {
			counts.pending++
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cells == nil {
		g.cells = map[types.NamespacedName]cellNodeCounts{}
	}
	g.cells[cell] = counts
	g.publishLocked()
}

// forget drops a cell that is gone, or that a shared operator refuses.
func (g *cellGauges) forget(cell types.NamespacedName) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.cells[cell]; !ok {
		return
	}
	delete(g.cells, cell)
	g.publishLocked()
}

// publishLocked writes the sums. Under g.mu, so two passes never write
// the gauges at once. Each series is set, not reset and added, so a
// scrape never sees a half-written sum; a state no node is in any more
// is dropped.
func (g *cellGauges) publishLocked() {
	sums := map[[2]string]int{}
	pending := 0
	for _, counts := range g.cells {
		for k, v := range counts.states {
			sums[k] += v
		}
		pending += counts.pending
	}
	for k := range g.published {
		if _, ok := sums[k]; !ok {
			nodeStates.DeleteLabelValues(k[0], k[1])
		}
	}
	for k, v := range sums {
		nodeStates.WithLabelValues(k[0], k[1]).Set(float64(v))
	}
	g.published = sums
	nodeCertsPending.Set(float64(pending))
}

// SetupWithManager registers the controller.
func (r *ClusterReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.API == nil {
		r.API = DefaultAPIFactory
	}
	if err := mgr.Add(r.dns()); err != nil {
		return err
	}
	b := ctrl.NewControllerManagedBy(mgr).
		For(&v1.AerolCluster{}).
		Owns(&v1.AerolNode{}).
		Owns(&corev1.Service{})
	if !r.TrialsOnly {
		// The cell's own ConfigMaps: one changed or deleted by someone
		// else, such as the backup recipients (backup_recipients.go), is
		// written again at once, not at the next resync. The operator
		// reads them through this cache already. A shared operator writes
		// no such ConfigMap, and caches only labelled ones.
		b = b.Owns(&corev1.ConfigMap{})
	}
	if r.TrialsOnly {
		// A namespace that gains or loses aerolvm.io/trial-cell=true starts
		// or stops its cells (sharedGate). The cache holds only labeled
		// namespaces, so losing the label reads as a delete.
		b = b.Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.namespaceCells))
	}
	return b.WithOptions(crcontroller.Options{MaxConcurrentReconciles: max(r.MaxConcurrentReconciles, 1)}).
		Named("aerolcluster").
		Complete(r)
}

// namespaceCells wakes the AerolClusters in namespace o.
func (r *ClusterReconciler) namespaceCells(ctx context.Context, o client.Object) []reconcile.Request {
	var list v1.AerolClusterList
	if err := r.List(ctx, &list, client.InNamespace(o.GetName())); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0, len(list.Items))
	for _, c := range list.Items {
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: c.Namespace, Name: c.Name}})
	}
	return out
}

// syncCreatePolicy keeps a copy of the create policy's ConfigMap in the
// worker namespace, where worker pods mount it: a ConfigMap volume is
// namespaced. Only the policy key is copied.
func (r *ClusterReconciler) syncCreatePolicy(ctx context.Context, c *v1.AerolCluster) error {
	ref := c.Spec.Security.CreatePolicy
	if ref == nil || ref.Name == "" || r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return nil
	}
	var src corev1.ConfigMap
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: ref.Name}, &src); err != nil {
		// Not there yet: workers refuse creates until it is (fail closed).
		return client.IgnoreNotFound(err)
	}
	dst := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ref.Name, Namespace: r.WorkerNamespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		dst.Labels = clusterLabels(c)
		dst.Data = map[string]string{CreatePolicyKey: src.Data[CreatePolicyKey]}
		return nil
	})
	return err
}

// syncEdgeSecret copies the sandbox-link certificate, its certificate and
// key only, into the worker namespace (C25). A renewal reaches the copy on
// the next pass; sandboxd reloads it from the file.
func (r *ClusterReconciler) syncEdgeSecret(ctx context.Context, c *v1.AerolCluster) error {
	name := c.Spec.Edge.TLSSecret
	if name == "" || r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return nil
	}
	var src corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &src); err != nil {
		// Not issued yet: worker pods wait for it, as a single-mode pod
		// waits for its Secret.
		return client.IgnoreNotFound(err)
	}
	dst := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.WorkerNamespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		dst.Labels = clusterLabels(c)
		dst.Type = corev1.SecretTypeTLS
		dst.Data = map[string][]byte{
			corev1.TLSCertKey:       src.Data[corev1.TLSCertKey],
			corev1.TLSPrivateKeyKey: src.Data[corev1.TLSPrivateKeyKey],
		}
		return nil
	})
	return err
}

// syncFederationKey copies the federation's ID key, that key only, into the
// worker namespace, where worker pods read it: a Secret reference is
// namespaced. Until the Secret exists the pods that need it wait
// (CreateContainerConfigError), so no node mints IDs without the key.
func (r *ClusterReconciler) syncFederationKey(ctx context.Context, c *v1.AerolCluster) error {
	f := c.Spec.Federation
	if f == nil || f.IDKeySecret.Name == "" || r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return nil
	}
	var src corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: f.IDKeySecret.Name}, &src); err != nil {
		return client.IgnoreNotFound(err)
	}
	dst := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: f.IDKeySecret.Name, Namespace: r.WorkerNamespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		dst.Labels = clusterLabels(c)
		dst.Data = map[string][]byte{FederationKeyKey: src.Data[FederationKeyKey]}
		return nil
	})
	return err
}

// syncEgressFloor keeps the API server's current addresses in the worker
// namespace's deny-floor ConfigMap, which every worker pod mounts and
// sandboxd watches (review R4; egress.go). One read past the cache per pass,
// and a write only when the addresses changed. A read that fails changes
// nothing: the last good addresses stay on every worker's floor, and while
// there are none yet, new worker pods wait for the ConfigMap.
func (r *ClusterReconciler) syncEgressFloor(ctx context.Context, c *v1.AerolCluster) error {
	ns := r.WorkerNamespace
	if ns == "" {
		ns = c.Namespace
	}
	cm, _, err := r.podTemplates(ctx, c.Namespace)
	if err != nil || cm == nil {
		return ignoreNoTemplates(err)
	}
	tpl, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil || !usesEgressRanges(&tpl.Spec) {
		// No worker template to read, or workers without the host
		// firewall: no worker mounts the file (useEgressFloorFile).
		return nil
	}
	found, err := readDenyFloor(ctx, r.apiReader())
	if err != nil {
		egressFloorReadErrors.Inc()
		log.FromContext(ctx).Info("cannot read the API server's addresses; the workers keep the last ones", "error", err.Error())
		return nil
	}
	// The chart's own floor (worker.egressDenyFloor) goes in the file too:
	// a range added to the values reaches running workers at once, with no
	// roll (#2803). A range taken out stays in an older worker's env until
	// it is made again: the file only adds.
	for _, s := range strings.Split(agentEnvValue(&tpl.Spec, envDenyFloor), ",") {
		if s = strings.TrimSpace(s); s != "" {
			found = append(found, s)
		}
	}
	body := strings.Join(floorFor(&tpl.Spec, found), "\n") + "\n"
	dst := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: EgressFloorConfigMap(c.Name), Namespace: ns}}
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		dst.Labels = clusterLabels(c)
		dst.Data = map[string]string{EgressFloorKey: body}
		return nil
	})
	return err
}
