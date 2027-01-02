package controller

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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
)

// The node controller (plans/kubernetes-v2-architecture.md §10.2): one
// AerolNode becomes its pod and follows it through its life. Servers keep
// their name and volume across pods. A gateway or worker is one pod's life:
// when its pod ends for good the node is removed and the cluster controller
// makes a new one, so a replaced worker is a new AerolVM node with a fresh
// identity, never a second copy of an old one.

// Timing.
const (
	// statusEvery spaces the counters' writes (G4: a few writes per
	// machine per minute at most).
	statusEvery = time.Minute
	// failAfter is how long a setup container may crash before the node
	// counts as Failed.
	failAfter            = 5 * time.Minute
	defaultDrainWindow   = 15 * time.Minute
	eksManagedDrain      = 5 * time.Minute
	defaultDecomDeadline = 45 * time.Minute
	// lostFailoverBound is how long a lost gateway or worker that gossip
	// sees dead may go on owning sandboxes before lost() deletes it anyway.
	// The leader's dead-owner failover starts SB_DEAD_OWNER_GRACE (30 s by
	// default) after it sees the node dead, or SB_CLUSTER_RESTART_WINDOW
	// (2 min by default) after a node that announced a restart left, and
	// then moves or orphans each sandbox. 10 minutes is five times the
	// longer default, with room for a slow hand-off of a full worker. What
	// the node still owns then, the failover will not move: a placement in
	// the deleting state with no lifetime ID cannot take the exact delete,
	// and only a deleted node's delete finishes it (finishDeletedNodeDelete).
	// Waiting for it kept the AerolNode Dead for good, holding a slot of
	// its pool (#1887 review). The delete is not forced: the server allows
	// it for a node that is not alive, and it hands over the rest as the
	// failover would, as lost() did on the 404 of a server from before
	// #1880. The pod is gone, so the node is not coming back.
	lostFailoverBound = 10 * time.Minute
	// deletedReadAfter is how long the pod of a gateway or worker may be
	// not ready before observe asks the cluster whether it deleted the
	// node, and deletedReadEvery spaces the asks (retireDeleted). An agent
	// restart, an upgrade's swap included, is mostly ready again inside
	// it; one that is not is only read, and retired only if the cluster
	// deleted it.
	deletedReadAfter = 2 * time.Minute
	deletedReadEvery = time.Minute
	// deletedReadTimeout bounds that read, below the API client's own
	// bound: with servers that hang, a cell of not-ready pods would
	// otherwise hold the node controller's workers on reads that only
	// look for a delete.
	deletedReadTimeout = 5 * time.Second
)

// NodeReconciler reconciles AerolNodes.
type NodeReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder
	API      APIFactory
	// Namespace holds the AerolClusters, AerolNodes, servers and gateways.
	// Empty for a shared operator that watches every namespace (one
	// operator for all trial cells, Phase 6 item 6): each read then takes
	// the namespace of the object it is for, so one cell's pod is never
	// looked up in, or mapped to, another cell's namespace.
	Namespace string
	// TrialsOnly is set on a shared operator: it makes no pod for a cell
	// that is not a control-only trial (the cluster controller refuses
	// such a cell, NotATrial).
	TrialsOnly bool
	// WorkerNamespace holds the worker pods: the one namespace where a
	// privileged pod is allowed (§8.7).
	WorkerNamespace string
	// SandboxNamespace holds pod-mode workers' sandbox pods (install mode
	// pod): the operator publishes the cell's CA there and removes the
	// pods of a worker that left the cluster (podmode.go). Empty: no pod
	// mode, and nothing of it runs.
	SandboxNamespace string
	// GatewayPolicies says the chart's sandbox policy is on: a pod-mode
	// worker's sandbox pods then reach its gateway only through the policy
	// made before its pod (workerGatewayPolicy).
	GatewayPolicies bool
	// Templates is the chart's pod-templates ConfigMap.
	Templates string
	Now       func() time.Time
	// Reader reads past the manager's cache, which holds only AerolVM's
	// namespaces (a shared operator's holds every namespace, but only
	// AerolVM's Secrets): the API server's Service and addresses in
	// default, and the ServiceCIDRs (C24). Nil uses the client.
	Reader client.Reader
	// JoinURL is the operator's JoinIssuePath, where a new pod's setup
	// asks for its join token (§15.2), and JoinCA the CA it trusts that
	// answer by: read at each pod made, so a renewed CA reaches new pods.
	JoinURL string
	JoinCA  func() ([]byte, error)
	// MaxConcurrentReconciles is how many AerolNodes are reconciled at once
	// (DefaultNodeConcurrency when zero). controller-runtime's default is
	// one: a cell's 2,000 nodes behind one worker, where one server that
	// stopped answering held them all (review R3). One node is never
	// reconciled twice at once.
	MaxConcurrentReconciles int
	// EvacuateWait is how long a reconcile waits for a decommission pass it
	// started before it comes back for the result (defaultEvacuateWait
	// when zero).
	EvacuateWait time.Duration
	// Pins is the cluster controller's digest pinning (releaseimages.go):
	// set, no pod is made or swapped to a version before its release
	// images are pinned. Nil runs tags.
	Pins *ImagePins

	evacOnce sync.Once
	evacs    *evacuations

	// auditWaitOnce / waits: the audit export waits (decommission.go).
	auditWaitOnce sync.Once
	waits         *auditWaitNotes

	// rejects counts the pull pods each node's kubelet refused
	// (prepull.go).
	rejects pullRejects

	// deletedReads spaces observe's reads of nodes not ready for a while
	// (deletedReadDue).
	deletedReads deletedReads

	// unreadableNodes are the AerolNodes held because their stored value
	// does not decode (holdUnreadableNode).
	unreadableNodes unreadableSet
}

// DefaultNodeConcurrency is the node controller's workers. Each pass makes
// a few quick admin API calls (each bounded by aerolapi.DefaultCallTimeout)
// and evacuate passes run in the background, so 16 keep a 2,000-node cell's
// 30-second passes going with servers slow to answer.
const DefaultNodeConcurrency = 16

// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch
// +kubebuilder:rbac:groups=karpenter.sh,resources=nodeclaims,verbs=get;list;watch;delete
// +kubebuilder:rbac:groups="",namespace=default,resources=services,resourceNames=kubernetes,verbs=get
// +kubebuilder:rbac:groups=discovery.k8s.io,namespace=default,resources=endpointslices,resourceNames=kubernetes,verbs=get
// +kubebuilder:rbac:groups=networking.k8s.io,resources=servicecidrs,verbs=list
// The operator's client caches unstructured reads (main.go), so reading a
// Certificate starts an informer: list and watch, in its two namespaces.
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;delete

// cellNamespace is where a cell's AerolNodes, servers and gateways are:
// the operator's one namespace, or, for a shared operator (Namespace
// empty), objNS, the namespace of the object at hand. A shared operator
// runs only control-only trials, which have no worker namespace, so the
// object's own namespace is always its cell's.
func (r *NodeReconciler) cellNamespace(objNS string) string {
	if r.Namespace != "" {
		return r.Namespace
	}
	return objNS
}

func (r *NodeReconciler) podNamespace(n *v1.AerolNode) string {
	if n.Spec.Role == v1.RoleWorker && r.WorkerNamespace != "" {
		return r.WorkerNamespace
	}
	return r.cellNamespace(n.Namespace)
}

// Reconcile follows one AerolNode.
func (r *NodeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, err error) {
	defer func() {
		if err != nil {
			reconcileErrors.WithLabelValues("aerolnode").Inc()
		}
	}()
	var n v1.AerolNode
	if err := r.Get(ctx, req.NamespacedName, &n); err != nil {
		if v1.IsUndecodable(err) {
			// Its stored value does not decode: held (#2833).
			return r.holdUnreadableNode(&n, err)
		}
		if apierrors.IsNotFound(err) {
			r.unreadableNodes.drop("AerolNode", req.NamespacedName)
			return ctrl.Result{}, r.sweepGone(ctx, req.NamespacedName)
		}
		return ctrl.Result{}, err
	}
	if err := n.Undecodable(); err != nil {
		// A stub that came past the read seam: held the same way.
		return r.holdUnreadableNode(&n, err)
	}
	r.unreadableNodes.drop("AerolNode", req.NamespacedName)
	if n.DeletionTimestamp != nil {
		return ctrl.Result{}, r.cleanup(ctx, &n)
	}
	var c v1.AerolCluster
	if err := r.Get(ctx, types.NamespacedName{Namespace: n.Namespace, Name: n.Spec.Cluster}, &c); err != nil {
		if v1.IsUndecodable(err) {
			// Its cell is held; this controller does not watch
			// AerolClusters, so it looks again in a minute.
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if c.Undecodable() != nil {
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	if r.TrialsOnly {
		// A shared operator holds rights over every namespace, so it runs
		// trial cells only, in trial namespaces only, and none handed to
		// an operator of its own (shared_cells.go): no write here. A
		// minute's requeue picks the node up again if the cell is run here
		// again: this controller does not watch AerolClusters.
		no, err := runsNoPart(ctx, r.Client, &c)
		if err != nil {
			return ctrl.Result{}, err
		}
		if no {
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
	}
	if n.Status.State == v1.StateRemoved {
		// Nothing left: the object goes too, which also tells the cluster
		// controller the slot is free. Every way a node leaves comes
		// here, so its certificate goes here too: the next node gets a
		// new name and a new certificate. A pod-mode worker's sandbox
		// pods go first: it left the cluster for good (lost and failed
		// over, or decommissioned), and what it left behind has no worker.
		if n.Spec.Role == v1.RoleWorker {
			if _, err := r.sweepSandboxPods(ctx, n.Name); err != nil {
				return ctrl.Result{}, err
			}
		}
		if externalCA(&c) {
			if err := r.removeNodeCert(ctx, r.podNamespace(&n), n.Name); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, client.IgnoreNotFound(r.Delete(ctx, &n))
	}
	cred, err := apiCredentials(ctx, r.Client, &c, r.now())
	if err != nil {
		return ctrl.Result{}, err
	}
	api := r.API(apiURL(&c), cred)
	before := n.Status.DeepCopy()
	defer func() {
		if err == nil && !statusEqual(before, &n.Status) {
			err = r.Status().Update(ctx, &n)
		}
	}()

	pod, err := r.pod(ctx, &n)
	if err != nil {
		return ctrl.Result{}, err
	}
	if n.Spec.Role == v1.RoleGateway && n.Annotations[v1.AnnotationDecommission] == "true" {
		return r.retireGateway(ctx, &n, pod, api)
	}
	if pod != nil && podEnded(pod) {
		return r.retireEndedPod(ctx, &n, pod)
	}

	if n.Spec.Role == v1.RoleServer {
		if res, done, err := r.maintenance(ctx, &c, &n, pod); done || err != nil {
			return res, err
		}
	}
	if n.Spec.Role == v1.RoleWorker {
		if res, done, err := r.decommissionTriggers(ctx, &c, &n, pod); done || err != nil {
			return res, err
		}
		if n.Annotations[v1.AnnotationDecommission] == "true" {
			return r.decommission(ctx, &c, &n, pod, api)
		}
	}
	if pod != nil {
		if gone, err := r.machineGone(ctx, &n, pod, api); err != nil || gone {
			return ctrl.Result{RequeueAfter: 10 * time.Second}, err
		}
	}
	if pod == nil && n.Status.PodName != "" && n.Spec.Role != v1.RoleServer {
		return r.lost(ctx, &n, api)
	}
	if pod == nil {
		return r.createPod(ctx, &c, &n, api)
	}
	pulling := false
	if want := n.Annotations[AnnotationAgentVersion]; want != "" && r.awaitsDigests(&c, want) {
		// No swap to an image the operator has not pinned by digest
		// (releaseimages.go): the cluster controller pins it, and this
		// node is polled meanwhile, as for a pull.
		pulling = true
	} else if want != "" {
		// The node's upgrade pre-step first (upgrade_prepare.go), polled
		// as the pull is while it runs.
		pulling = r.upgradePrepare(ctx, &c, &n, pod, want, api)
	}
	if want := n.Annotations[AnnotationAgentVersion]; want != "" && !pulling {
		// The new images on the machine first (prepull.go): the agent is
		// then down for its restart alone, not for a pull.
		ready, err := r.prePull(ctx, &c, &n, pod, want)
		if err != nil {
			upgradeStepFailures.Inc()
			return ctrl.Result{}, err
		}
		if pulling = !ready; ready {
			if err := r.swapAgent(ctx, &c, &n, pod, want); err != nil {
				upgradeStepFailures.Inc()
				return ctrl.Result{}, err
			}
		}
	}
	res, err = r.observe(ctx, &c, &n, pod, api)
	if pulling && err == nil && (res.RequeueAfter == 0 || res.RequeueAfter > prePullPoll) {
		res.RequeueAfter = prePullPoll
	}
	return res, err
}

func statusEqual(a, b *v1.AerolNodeStatus) bool {
	return a.State == b.State && a.Reason == b.Reason && a.PodName == b.PodName && a.NodeName == b.NodeName &&
		a.Version == b.Version && a.Sandboxes == b.Sandboxes && a.FreeCPU == b.FreeCPU && a.FreeMemory == b.FreeMemory &&
		a.AgentImage == b.AgentImage && a.AgentImageID == b.AgentImageID && a.LastUpdated.Equal(&b.LastUpdated) &&
		decomEqual(a.Decommission, b.Decommission) && conditionsEqual(a.Conditions, b.Conditions)
}

// conditionsEqual compares what a person reads in a condition: a changed
// reason, message or transition time is written. SetStatusCondition keeps
// the time while the status stands, so nothing refreshes it at each pass;
// a time changed alone is one the operator moved on purpose, which must
// outlive a restart (a disagreement's start, evacuateRefused, #1889).
func conditionsEqual(a, b []metav1.Condition) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type || a[i].Status != b[i].Status || a[i].Reason != b[i].Reason || a[i].Message != b[i].Message ||
			!a[i].LastTransitionTime.Equal(&b[i].LastTransitionTime) {
			return false
		}
	}
	return true
}

func decomEqual(a, b *v1.DecommissionStatus) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (r *NodeReconciler) pod(ctx context.Context, n *v1.AerolNode) (*corev1.Pod, error) {
	var p corev1.Pod
	err := r.Get(ctx, types.NamespacedName{Namespace: r.podNamespace(n), Name: n.Name}, &p)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *NodeReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// setState records a state change, with an Event.
func (r *NodeReconciler) setState(n *v1.AerolNode, state, reason string) {
	if n.Status.State != state && r.Recorder != nil {
		msg := state
		if reason != "" {
			msg += ": " + reason
		}
		r.Recorder.Event(n, corev1.EventTypeNormal, state, msg)
	}
	n.Status.State, n.Status.Reason = state, reason
}

// createPod makes the node's pod from its role's template. In external-CA
// mode its certificate comes first (C23). Otherwise its setup asks the
// operator for a join token once it runs (§15.2): no token is made before
// the pod is on a machine and proves who it is.
func (r *NodeReconciler) createPod(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, api AerolAPI) (ctrl.Result, error) {
	bootstrap := n.Spec.Role == v1.RoleServer && n.Name == ServerName(c.Name, 0) &&
		!meta.IsStatusConditionTrue(c.Status.Conditions, CondBootstrapped)
	ns := r.podNamespace(n)
	maint := n.Spec.Role == v1.RoleServer && n.Annotations[v1.AnnotationMaintenance] == "true"
	var joinCA []byte
	// A maintenance pod runs no setup, so it needs no token: it is how a
	// cluster that lost quorum is repaired, when no token can be made.
	switch {
	case externalCA(c) && !maint:
		// Every pod, server 0 too, starts with its certificate in place:
		// init and join read it, and nothing else can make one.
		why, err := r.ensureNodeCert(ctx, c, n, ns)
		if err != nil {
			return ctrl.Result{}, err
		}
		if why != "" {
			r.certificatePending(n, why)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		meta.RemoveStatusCondition(&n.Status.Conditions, CondCertificatePending)
	case externalCA(c):
		// A maintenance pod runs no sandboxd: it mounts the certificate
		// if it is there and never waits for the issuer.
	case !bootstrap && !maint:
		ca, err := r.joinCA()
		if err != nil {
			r.setState(n, v1.StatePending, "waiting for the operator's CA, which a joining pod trusts it by: "+err.Error())
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		joinCA = ca
	}
	if n.Spec.Role == v1.RoleServer && !maint && joinTargetPending(c) {
		// A server takes the join settings the cluster pass says it is to
		// run now (status.joinProxyTarget), never the spec's: without a
		// target it would take no PROXY header. The pass sets it first
		// (seedJoinTarget), so this waits seconds. A maintenance pod runs
		// no sandboxd and serves no join.
		r.setState(n, v1.StatePending, "waiting for the AerolCluster's join target (status.joinProxyTarget), which its next pass sets: a server made without it would take no join PROXY header")
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}
	t, err := r.template(ctx, r.cellNamespace(n.Namespace), n.Spec.Role)
	if err != nil {
		r.setState(n, v1.StateFailed, err.Error())
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	// The version last ordered for this node (its rollout turn), else the
	// cluster's: a pod made again during an upgrade, before its turn, keeps
	// its version, so swapAgent never moves it back down and the leader's
	// order holds. A node new to the cluster has no turn and takes the
	// target (newNodeVersion: in a remote cell, the cell's own version).
	version := newNodeVersion(c)
	if v := n.Annotations[AnnotationAgentVersion]; v != "" {
		version = v
	}
	if r.awaitsDigests(c, version) {
		// Fail closed (releaseimages.go): no pod names a release image the
		// operator has not pinned by digest. This controller does not watch
		// the AerolCluster, and a new cluster's first nodes are made in the
		// pass that pins: polled, so they wait seconds, not a resync.
		r.setState(n, v1.StatePending, "waiting for the operator to pin "+version+"'s release images by digest (AerolCluster condition "+CondImagesPinned+")")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	in := StampInput{Cluster: c, Node: n, Namespace: ns, Version: version, Bootstrap: bootstrap, Maintenance: maint,
		JoinURL: r.JoinURL, JoinCA: joinCA, SharedOperator: r.TrialsOnly}
	if n.Spec.Role == v1.RoleServer {
		in.PVC = PVCName(n.Name)
		// The data claim says whether this server has a log claim
		// (AnnotationLogClaim). Read past the cache: a server pod made
		// before its claim showed would put the log on the data disk, and
		// every pod after would lay the log claim over it.
		var data corev1.PersistentVolumeClaim
		if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: in.PVC}, &data); err != nil {
			if apierrors.IsNotFound(err) {
				r.setState(n, v1.StatePending, "waiting for volume claim "+in.PVC)
				return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
			}
			return ctrl.Result{}, err
		}
		in.LogPVC = data.Annotations[AnnotationLogClaim]
	}
	if n.Spec.Role == v1.RoleWorker {
		in.Pool = poolOf(c, n.Spec.Pool)
		if in.Pool == nil {
			r.setState(n, v1.StateFailed, "pool "+n.Spec.Pool+" is not in the AerolCluster")
			return ctrl.Result{}, nil
		}
		in.Addresses = readClusterAddresses(ctx, r.apiReader(), r.Client)
	}
	pod, err := Stamp(t, in)
	if err != nil {
		r.setState(n, v1.StateFailed, err.Error())
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	if n.Spec.Role == v1.RoleWorker && externalCA(c) && PodModeWorker(&pod.Spec) && r.SandboxNamespace != "" {
		// Its sandbox pods check it against the issuer's CA: in place
		// before the worker can make one (token mode publishes it when
		// the worker's join token is made, identity.go).
		if err := r.publishExternalWorkerCA(ctx, c, ns, n.Name); err != nil {
			r.setState(n, v1.StatePending, "waiting to publish the cell's CA for its sandbox pods: "+err.Error())
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
	}
	if n.Spec.Role == v1.RoleWorker && r.GatewayPolicies && r.SandboxNamespace != "" && PodModeWorker(&pod.Spec) {
		// Its sandbox pods reach its gateway only through this policy: in
		// place before the worker can make one.
		want, err := workerGatewayPolicy(r.SandboxNamespace, ns, c.Name, n.Name, &pod.Spec)
		if err != nil {
			r.setState(n, v1.StateFailed, err.Error())
			return ctrl.Result{RequeueAfter: time.Minute}, nil
		}
		if err := ensureGatewayPolicy(ctx, r.Client, r.apiReader(), want); err != nil {
			r.setState(n, v1.StatePending, "waiting to make its sandbox pods' gateway policy: "+err.Error())
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
	}
	if n.Spec.Role == v1.RoleWorker && usesEgressRanges(&pod.Spec) && in.Addresses.FloorErr != nil {
		// Fail closed (review R4): a worker made now would start without
		// the API server on its deny floor.
		r.setState(n, v1.StatePending, "waiting to read the API server's addresses for the deny floor: "+in.Addresses.FloorErr.Error())
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	if ns == n.Namespace {
		if err := controllerutil.SetControllerReference(n, pod, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := r.Create(ctx, pod); err != nil && !apierrors.IsAlreadyExists(err) {
		return ctrl.Result{}, err
	}
	n.Status.PodName = pod.Name
	r.setState(n, v1.StatePending, "pod made")
	return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
}

func poolOf(c *v1.AerolCluster, name string) *v1.WorkerPoolSpec {
	for i := range c.Spec.WorkerPools {
		if c.Spec.WorkerPools[i].Name == name {
			return &c.Spec.WorkerPools[i]
		}
	}
	return nil
}

// template reads the chart's pod template for role from the ConfigMap in
// ns, the cell's namespace: a shared operator's cells each install their
// own (cluster.operator.enabled: false still renders it).
func (r *NodeReconciler) template(ctx context.Context, ns, role string) (corev1.PodTemplateSpec, error) {
	cm, name, err := r.podTemplates(ctx, ns)
	if err == nil && cm == nil {
		err = fmt.Errorf("this operator has no pod templates for namespace %s", ns)
	}
	if err != nil {
		return corev1.PodTemplateSpec{}, fmt.Errorf("pod templates %s: %w", orNone(name), err)
	}
	return ParsePodTemplate(cm.Data[role])
}

// cannotAskForToken says why a pod's setup can never get its join token,
// or "": a pod an operator before §15.2 made waits for a join Secret no
// operator makes now, and a pod stamped with a CA the operator no longer
// serves under cannot trust its answer.
func (r *NodeReconciler) cannotAskForToken(pod *corev1.Pod) string {
	if hasVolume(pod.Spec.Volumes, JoinVolume) {
		return "its setup waits for a join Secret; made again to ask the operator for its token"
	}
	i := containerIndex(pod.Spec.InitContainers, SetupContainer)
	if i < 0 {
		return ""
	}
	stamped := envValue(pod.Spec.InitContainers[i].Env, JoinCAEnv)
	if stamped == "" {
		return ""
	}
	ca, err := r.joinCA()
	if err != nil || base64.StdEncoding.EncodeToString(ca) == stamped {
		return ""
	}
	return "its setup trusts a CA the operator no longer serves under; made again with the current one"
}

func (r *NodeReconciler) joinCA() ([]byte, error) {
	if r.JoinURL == "" || r.JoinCA == nil {
		return nil, errors.New("the operator was started without --join-url")
	}
	raw, err := r.JoinCA()
	if err != nil {
		return nil, err
	}
	return ReadJoinCA(raw)
}

// observe sets the node's state from its pod and from AerolVM.
func (r *NodeReconciler) observe(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, api AerolAPI) (ctrl.Result, error) {
	n.Status.PodName, n.Status.NodeName = pod.Name, pod.Spec.NodeName
	if n.Spec.Role == v1.RoleServer && setupHasFailed(pod) {
		// A server pod is never replaced for a failing setup (it keeps its
		// disk and its name), so one that cannot ask the operator for its
		// token is made again here. A gateway or worker is replaced anyway.
		if why := r.cannotAskForToken(pod); why != "" {
			return ctrl.Result{RequeueAfter: 10 * time.Second}, r.endPod(ctx, n, pod, why)
		}
	}
	identityDenied(n, pod)
	if why := preflightFailed(pod); why != "" {
		// The machine is wrong, not the pod: a new pod would only land on
		// a machine like it. This one stays, holding its machine out of
		// service with the reason, and its slot is free for a worker on
		// another machine. The kubelet retries the check, so a machine
		// fixed in place joins by itself.
		r.setState(n, v1.StateFailed, why)
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	if why := setupFailing(pod, r.now()); why != "" {
		r.setState(n, v1.StateFailed, why)
		if n.Spec.Role != v1.RoleServer {
			// A gateway or worker that cannot join is replaced by a new
			// node with a new token.
			return ctrl.Result{}, r.endPod(ctx, n, pod, "it never joined: "+why)
		}
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}
	if pod.Spec.NodeName == "" {
		r.setState(n, v1.StatePending, waitingForMachine(pod))
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	if !agentReady(pod) {
		if r.deletedReadDue(n, pod) {
			rctx, cancel := context.WithTimeout(ctx, deletedReadTimeout)
			_, err := api.GetNode(rctx, n.Name)
			cancel()
			if aerolapi.IsNodeDeleted(err) {
				if res, done, err := r.retireDeleted(ctx, n, api); done || err != nil {
					return res, err
				}
			}
		}
		state := v1.StateJoining
		if n.Status.State == v1.StateServing || n.Status.State == v1.StateRestarting {
			state = v1.StateRestarting
		}
		r.setState(n, state, "")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	node, err := api.GetNode(ctx, n.Name)
	if aerolapi.IsNodeDeleted(err) {
		if res, done, rerr := r.retireDeleted(ctx, n, api); done || rerr != nil {
			return res, rerr
		}
	}
	switch {
	case aerolapi.IsStatus(err, http.StatusNotFound):
		r.setState(n, v1.StateJoining, "not a cluster member yet")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	case err != nil:
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	switch {
	case !node.Alive:
		r.setState(n, v1.StateSuspect, "gossip does not see it")
	case node.Restarting:
		r.setState(n, v1.StateRestarting, "")
	case node.Drained && n.Spec.Role == v1.RoleWorker:
		r.setState(n, v1.StateDraining, "cordoned")
	default:
		r.setState(n, v1.StateServing, "")
	}
	if n.Status.State == v1.StateServing {
		// The token was single use and is spent. Deleted once: the cached
		// read keeps every later pass, on every serving node, from sending
		// the API server a delete that only finds nothing. The cache
		// alone (cacheOnly), for a shared operator too: no operator since
		// v0.7.14 makes a join Secret, so a trial cell has none.
		var s corev1.Secret
		if err := cacheOnly(r.Client).Get(ctx, types.NamespacedName{Name: JoinSecret(n.Name), Namespace: r.podNamespace(n)}, &s); err == nil {
			_ = client.IgnoreNotFound(r.Delete(ctx, &s))
		}
	}
	r.recordCounters(n, pod, node)
	return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
}

// recordCounters writes what the cluster answered for the node into its
// status, at most once per statusEvery (G4). LastUpdated set is the
// operator's record that it saw the node in the cluster, and a decommission
// reads a zero as "never joined, owns nothing" (movesEnded). So only an
// answer that shows the node was a member comes here: observe's, and a
// decommission's own read of a node it shows joined, since a worker marked
// before its first observe pass never reaches observe (#1880).
// sawInCluster is the one other writer.
//
// observe takes every answer, as it always did. Since #1880 a server also
// answers for a node gossip does not list when the FSM has a drain mark of
// it, which alone does not show it joined; but the operator cordons a
// worker only in its decommission, which never returns to observe, so only
// a hand-made `aerolvm cordon` of a worker that never joined gets here.
//
// A node gossip dropped is answered from the FSM alone, with no version: the
// last one stays, as it did while such a node was a 404.
func (r *NodeReconciler) recordCounters(n *v1.AerolNode, pod *corev1.Pod, node aerolapi.Node) {
	if r.now().Sub(n.Status.LastUpdated.Time) < statusEvery {
		return
	}
	if node.Version != "" {
		n.Status.Version = node.Version
	}
	n.Status.Sandboxes = int32(node.SandboxesRunning)
	n.Status.FreeCPU = fmt.Sprintf("%.1f", node.Capacity.FreeCPU())
	n.Status.FreeMemory = fmt.Sprintf("%dMi", node.Capacity.FreeMemoryMB())
	if pod != nil {
		n.Status.AgentImage, n.Status.AgentImageID = containerImage(pod, AgentContainer)
	}
	n.Status.LastUpdated = metav1.NewTime(r.now())
}

func agentReady(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name == AgentContainer {
			return cs.Ready
		}
	}
	return false
}

// deletedReadDue says whether observe reads a gateway or worker whose agent
// is not ready, to find out whether the cluster deleted it (retireDeleted).
// Without the read such a node was never retired: its agent fails /ready,
// which needs the servers, and observe read only nodes whose agent is
// ready. Only a pod not ready for deletedReadAfter is read, and once per
// deletedReadEvery at most: half of what a serving node already costs (a
// read every 30 s), so even a cell whose every worker is not ready at once
// (the servers out of reach) reads less than it does serving. A pod the
// kubelet has not reported on yet is not read. A server keeps its name and
// its disk, so it is never retired this way.
func (r *NodeReconciler) deletedReadDue(n *v1.AerolNode, pod *corev1.Pod) bool {
	if n.Spec.Role == v1.RoleServer {
		return false
	}
	since, now := notReadySince(pod), r.now()
	if since.IsZero() || now.Sub(since) < deletedReadAfter {
		return false
	}
	return r.deletedReads.due(evacKey(n), now)
}

// notReadySince is when the pod's Ready condition turned false: zero while
// it is true, or before the kubelet reports it.
func notReadySince(pod *corev1.Pod) time.Time {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status != corev1.ConditionTrue {
			return c.LastTransitionTime.Time
		}
	}
	return time.Time{}
}

// deletedReads is when observe last read each not-ready node (by evacKey).
// Only in memory: an operator that restarts reads each such node once more
// at most. Notes older than ten reads' spacing go at each read: their
// AerolNode is ready again or gone.
type deletedReads struct {
	mu sync.Mutex
	m  map[string]time.Time
}

// due reports whether key's read is due at now, and if so notes it.
func (d *deletedReads) due(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if last, ok := d.m[key]; ok && now.Sub(last) < deletedReadEvery {
		return false
	}
	if d.m == nil {
		d.m = map[string]time.Time{}
	}
	pruneNotes(d.m, now, 10*deletedReadEvery, noteTime)
	d.m[key] = now
	return true
}

func (d *deletedReads) forget(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, key)
}

// retireDeleted retires a gateway or worker the cluster deleted (`aerolvm
// delete node`) outside a decommission, as lost() retires one whose pod
// ended: the node can never serve again. The delete wrote its deny record
// (every member refuses it, and only a fresh join with a new token takes
// it back, which a joined pod never gets) and handed what it owned to the
// rest of the cluster. Its pod went on holding a slot of the pool,
// Restarting or Joining for good. The answer comes only from a server that
// applied the deny record, a committed Raft entry, so it is never early.
//
// The delete is sent again first: on a deleted node it answers at once and
// runs the hand-off again, so whatever an earlier delete left half done is
// handed over; should it fail, nothing has changed and a later read tries
// again. Then the AerolNode is marked Removed. Its pod is not deleted here:
// the Removed pass deletes the AerolNode, and its pod goes with it (the
// worker namespace's sweep, sweepGone, or the owner reference of a
// gateway's pod), as every removed node's pod does. So the AerolNode is
// Removed before its pod is gone: should the status write fail, the next
// pass finds the pod and reads again, and lost() never takes it for a pod
// that ended without a decommission.
//
// It is not counted as a lost worker (AerolVMWorkerPodLost pages): a node
// delete is a person's act, in the audit log, that reassigned or orphaned
// what the node owned, and the runbook itself asks for it (a node an
// upgrade skipped). A server is never retired here: it keeps its name and
// its disk, so making it again is a person's call; done is false, and the
// caller goes on as before.
func (r *NodeReconciler) retireDeleted(ctx context.Context, n *v1.AerolNode, api AerolAPI) (res ctrl.Result, done bool, err error) {
	if n.Spec.Role == v1.RoleServer {
		return ctrl.Result{}, false, nil
	}
	if err := api.DeleteNode(ctx, n.Name, false); err != nil {
		return ctrl.Result{RequeueAfter: 30 * time.Second}, true, nil
	}
	_ = client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: JoinSecret(n.Name), Namespace: r.podNamespace(n)}}))
	r.deletedReads.forget(evacKey(n))
	r.setState(n, v1.StateRemoved, "the cluster deleted it (aerolvm delete node); replaced")
	return ctrl.Result{Requeue: true}, true, nil
}

func containerImage(pod *corev1.Pod, name string) (string, string) {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name == name {
			return cs.Image, cs.ImageID
		}
	}
	return "", ""
}

// preflightFailed is the worker preflight's reason when its last run
// failed: the last line of its termination message, which names each
// failed check and its fix (sandboxd preflight --pod).
// waitingForMachine is a Pending node's reason: the scheduler's own word
// when it found no machine (a server that does not fit its zone's node
// says "Insufficient cpu" here, on `kubectl get aerolnodes`, instead of
// only in the pod's events).
func waitingForMachine(pod *corev1.Pod) string {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && c.Reason == corev1.PodReasonUnschedulable && c.Message != "" {
			msg := c.Message
			if len(msg) > 240 {
				msg = msg[:240] + "..."
			}
			return "waiting for a machine: " + msg
		}
	}
	return "waiting for a machine"
}

func preflightFailed(pod *corev1.Pod) string {
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.Name != PreflightContainer {
			continue
		}
		t := cs.State.Terminated
		if t == nil {
			t = cs.LastTerminationState.Terminated
		}
		if t == nil || t.ExitCode == 0 || cs.State.Running != nil {
			return ""
		}
		msg := strings.TrimSpace(t.Message)
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = strings.TrimSpace(msg[i+1:])
		}
		if msg == "" {
			msg = fmt.Sprintf("preflight failed (exit %d)", t.ExitCode)
		}
		const max = 1024
		if len(msg) > max {
			msg = msg[:max]
		}
		return msg
	}
	return ""
}

// setupHasFailed reports that the pod's setup container has exited with
// an error at least once.
func setupHasFailed(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.Name != SetupContainer {
			continue
		}
		for _, t := range []*corev1.ContainerStateTerminated{cs.State.Terminated, cs.LastTerminationState.Terminated} {
			if t != nil && t.ExitCode != 0 {
				return true
			}
		}
	}
	return false
}

// setupFailing names why the pod cannot start, past failAfter: an init
// container keeps failing, or an image cannot be pulled. Any init
// container: the setup container, and in privilege mode split the
// split-folders, spill-root and workerd containers, which run before the
// runtime container, so the pod never starts while one fails. A crash loop in a
// main container is not setup; agentReady sees it.
func setupFailing(pod *corev1.Pod, now time.Time) string {
	if now.Sub(pod.CreationTimestamp.Time) < failAfter {
		return ""
	}
	for i, list := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses} {
		for _, cs := range list {
			w := cs.State.Waiting
			if w == nil {
				continue
			}
			switch w.Reason {
			case "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "InvalidImageName":
				if i == 0 || w.Reason != "CrashLoopBackOff" {
					return strings.TrimSpace(fmt.Sprintf("%s: %s%s %s", cs.Name, w.Reason, lastExit(cs), strings.TrimSpace(w.Message)))
				}
			}
		}
	}
	return ""
}

// lastExit is " (exit N)" for a container whose last run failed, with the
// last line of what it left as its termination message, if any; "" when
// none failed.
func lastExit(cs corev1.ContainerStatus) string {
	t := cs.LastTerminationState.Terminated
	if t == nil || t.ExitCode == 0 {
		return ""
	}
	msg := strings.TrimSpace(t.Message)
	if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
		msg = strings.TrimSpace(msg[i+1:])
	}
	const max = 240
	if len(msg) > max {
		msg = msg[:max]
	}
	if msg == "" {
		return fmt.Sprintf(" (exit %d)", t.ExitCode)
	}
	return fmt.Sprintf(" (exit %d: %s)", t.ExitCode, msg)
}

// swapAgent changes the agent container's image in place when the rollout
// reached this node (C13): only that container restarts, sandboxes keep
// running (§8.2). The edge container, when the pod has one, moves with it.
// The swap is done once the kubelet reports a new image ID (eng review
// SC-1); the leader marks the node done once it reports the new version.
func (r *NodeReconciler) swapAgent(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, version string) error {
	want := clusterImage(c, "aerolvm", version)
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 || sameRelease(pod.Spec.Containers[i].Image, want) {
		return nil
	}
	_, oldID := containerImage(pod, AgentContainer)
	patch := client.MergeFrom(pod.DeepCopy())
	pod.Spec.Containers[i].Image = want
	if j := containerIndex(pod.Spec.Containers, "edge"); j >= 0 {
		pod.Spec.Containers[j].Image = clusterImage(c, "aerolvm-edge", version)
	}
	// The egress gateway is sandboxd's own image too (sandboxd
	// egress-gateway): left behind, it never got a release's fixes, and
	// spoke to a newer sandboxd than its own over the control socket. Its
	// restart holds sandbox traffic shut for a moment, until sandboxd syncs
	// it again, as at any gateway restart.
	if j := containerIndex(pod.Spec.Containers, EgressContainer); j >= 0 {
		pod.Spec.Containers[j].Image = want
	}
	if err := r.Patch(ctx, pod, patch); err != nil {
		return err
	}
	n.Status.AgentImage, n.Status.AgentImageID = want, oldID
	r.setState(n, v1.StateRestarting, "agent to "+version)
	return nil
}

// maintenance holds a server for backup, restore or recover-quorum (C22):
// with the annotation set, its pod is made again with its volume and a
// holding process in place of sandboxd; without it, as a server again.
func (r *NodeReconciler) maintenance(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod) (ctrl.Result, bool, error) {
	want := n.Annotations[v1.AnnotationMaintenance] == "true"
	if pod == nil {
		return ctrl.Result{}, false, nil
	}
	has := pod.Labels[v1.AnnotationMaintenance] == "true"
	if want == has {
		if want {
			r.setState(n, v1.StateMaintenance, "held for backup, restore or recover-quorum")
			return ctrl.Result{RequeueAfter: time.Minute}, true, nil
		}
		return ctrl.Result{}, false, nil
	}
	if err := r.Delete(ctx, pod); err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, true, err
	}
	if want {
		r.setState(n, v1.StateMaintenance, "pod made again in maintenance mode")
	} else {
		r.setState(n, v1.StateJoining, "back from maintenance")
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, true, nil
}

// machineGone reports a pod whose machine left (its Node object was
// deleted) and tells the leader (C19). The leader may then fail the node
// over at its ownership lease limit, never sooner.
func (r *NodeReconciler) machineGone(ctx context.Context, n *v1.AerolNode, pod *corev1.Pod, api AerolAPI) (bool, error) {
	if pod.Spec.NodeName == "" || n.Spec.Role == v1.RoleServer {
		return false, nil
	}
	var node corev1.Node
	err := r.Get(ctx, types.NamespacedName{Name: pod.Spec.NodeName}, &node)
	if !apierrors.IsNotFound(err) {
		return false, client.IgnoreNotFound(err)
	}
	if err := api.Gone(ctx, n.Name); err != nil {
		log.FromContext(ctx).Info("telling the leader the machine is gone failed; retrying", "node", n.Name, "err", err)
	}
	if !meta.IsStatusConditionTrue(n.Status.Conditions, "MachineGone") {
		meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{Type: "MachineGone", Status: metav1.ConditionTrue,
			Reason: "NodeDeleted", Message: "the Kubernetes Node " + pod.Spec.NodeName + " was deleted"})
		r.setState(n, v1.StateSuspect, "its machine is gone")
		if n.Annotations[v1.AnnotationDecommission] != "true" {
			r.countLost(n, "its machine is gone")
		}
	}
	// The pod object goes with its Node; lost() takes it from there.
	return true, nil
}

// lost handles a gateway or worker whose pod ended without a decommission:
// its sandboxes are the dead-owner failover's. Once gossip sees the node
// dead and it owns nothing, or the failover has had lostFailoverBound, it
// leaves the cluster and the AerolNode is removed; the cluster controller
// makes a replacement. A gateway leaves as soon as its pod is gone at the
// API server, alive or not (#2029).
func (r *NodeReconciler) lost(ctx context.Context, n *v1.AerolNode, api AerolAPI) (ctrl.Result, error) {
	leaving := n.Annotations[v1.AnnotationDecommission] == "true"
	if n.Status.State != v1.StateDead && n.Status.State != v1.StateSuspect {
		// A leaving worker is counted below, from what it owned: this
		// first-visit test does not hold for it, as decommission() sets it
		// Decommissioning at every pass before it hands it here.
		if !leaving {
			r.countLost(n, "its pod is gone without a decommission")
		}
		r.setState(n, v1.StateSuspect, "its pod is gone")
	}
	_ = api.Gone(ctx, n.Name)
	node, err := api.GetNode(ctx, n.Name)
	if leaving && ((err == nil && !node.Alive) || aerolapi.IsStatus(err, http.StatusNotFound)) {
		// decommission() hands a leaving worker here once its pod is gone
		// and the leader refuses its evacuate as not alive. One that owned
		// nothing is a planned removal (live run fu2: two such workers
		// would have paged AerolVMWorkerPodLost). One that still owned
		// sandboxes lost them as any lost worker does: the failover
		// rebuilds only failover.policy=recreate ones. Owned is also the
		// decommission's own last read (Remaining): read after gossip saw
		// it dead, the leader's count may already be shrinking under the
		// failover, and a server from before #1880 answers 404 with none.
		owned := node.SandboxesOwned
		if d := n.Status.Decommission; d != nil {
			owned = max(owned, int(d.Remaining))
		}
		if owned > 0 {
			r.countLost(n, fmt.Sprintf("its pod ended during its decommission while it still owned %d sandboxes", owned))
		}
	}
	switch {
	case aerolapi.IsStatus(err, http.StatusNotFound):
		// No trace of it left in the cluster. A server from before #1880
		// also answers 404 for a dead node that still owns sandboxes (gossip
		// drops it within about 5 s; the FSM keeps them), and the delete
		// below then hands them over as the failover would, a little
		// sooner. Its pod is gone, so it is not coming back. A newer server
		// answers that node not alive with its count: the case below.
	case err != nil:
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	case node.Alive && n.Spec.Role == v1.RoleGateway:
		// A gateway does not wait for "not alive": that answer may never
		// come (#2029). A remote cell's servers judge its data plane only by
		// the gateways' own reports, so with every gateway gone their last
		// word, alive, stands. That freeze must stay: it keeps placement,
		// ingress routes and the version gates still through a link cut.
		// A gateway owns no sandboxes, so there is no failover to wait for.
		// The member delete below writes the deny record, which fences its
		// identity (its sessions end, a new one is refused), and only then
		// is it Removed and replaced by a new node. This holds whatever
		// version the servers run, so the fix lives here. The pod must be
		// gone at the API server, not only in the cache, which can be behind.
		if gone, err := r.podGoneAtAPI(ctx, n); err != nil || !gone {
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		if r.Recorder != nil {
			r.Recorder.Event(n, corev1.EventTypeNormal, "GatewayLeaving",
				"its pod is gone and the cluster still lists it alive; a gateway owns nothing, so it leaves the cluster now")
		}
	case node.Alive:
		// Its machine still runs it (a partition): nothing to remove. Should
		// it die again, the failover gets its whole bound again.
		meta.RemoveStatusCondition(&n.Status.Conditions, CondAwaitingFailover)
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	case node.SandboxesOwned > 0:
		if left := r.awaitFailover(n, node.SandboxesOwned); left > 0 {
			return ctrl.Result{RequeueAfter: min(15*time.Second, left)}, nil
		}
		if r.Recorder != nil {
			r.Recorder.Eventf(n, corev1.EventTypeWarning, "FailoverIncomplete",
				"dead for %s and still owns %d sandboxes the failover did not move; leaving the cluster hands them over", lostFailoverBound, node.SandboxesOwned)
		}
	}
	if err := api.DeleteNode(ctx, n.Name, false); err != nil {
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	_ = client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: JoinSecret(n.Name), Namespace: r.podNamespace(n)}}))
	why := "its pod ended; replaced"
	if n.Annotations[v1.AnnotationDecommission] == "true" {
		// Reached from its decommission (an evacuate refused "not alive"
		// once its pod is gone). Nothing is made for it now: a leaving
		// worker holds no place in its zone's floor, so the scaler made any
		// replacement its zone needed when the decommission started.
		// "replaced" here sent a reader looking for a second one (live,
		// EKS, run fu2, 2026-12-18).
		why = "its pod ended while it was being decommissioned"
	}
	r.setState(n, v1.StateRemoved, why)
	return ctrl.Result{Requeue: true}, nil
}

// podGoneAtAPI reports whether the API server, past the cache, holds no pod
// for n.
func (r *NodeReconciler) podGoneAtAPI(ctx context.Context, n *v1.AerolNode) (bool, error) {
	var p corev1.Pod
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: r.podNamespace(n), Name: n.Name}, &p)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	return false, err
}

// CondAwaitingFailover is on a lost gateway or worker while gossip sees it
// dead and it still owns sandboxes: lost() waits for the leader's
// dead-owner failover to move them. Its LastTransitionTime is when lost()
// first saw that, which starts lostFailoverBound; in status, it outlives an
// operator restart.
const CondAwaitingFailover = "AwaitingFailover"

// CondPodLost is on a worker counted in workerPodsLost, which pages
// AerolVMWorkerPodLost: it makes the count once per worker. The state
// cannot be that mark on every path: decommission() sets a leaving worker
// Decommissioning at every pass before it hands it to lost(), so a
// first-visit test there counted it once a pass. In status, it outlives an
// operator restart; a status write lost to a conflict can count it again.
const CondPodLost = "PodLost"

// countLost counts a worker whose pod ended with its sandboxes, once.
func (r *NodeReconciler) countLost(n *v1.AerolNode, why string) {
	if n.Spec.Role != v1.RoleWorker || meta.FindStatusCondition(n.Status.Conditions, CondPodLost) != nil {
		return
	}
	workerPodsLost.Inc()
	meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{Type: CondPodLost, Status: metav1.ConditionTrue,
		Reason: "Counted", ObservedGeneration: n.Generation, LastTransitionTime: metav1.NewTime(r.now()), Message: why})
}

// awaitFailover records lost()'s wait for the dead-owner failover of a node
// that owns sandboxes, and says how much of lostFailoverBound is left.
func (r *NodeReconciler) awaitFailover(n *v1.AerolNode, owned int) time.Duration {
	now := r.now()
	since := now
	if c := meta.FindStatusCondition(n.Status.Conditions, CondAwaitingFailover); c != nil && !c.LastTransitionTime.IsZero() {
		since = c.LastTransitionTime.Time
	}
	until := since.Add(lostFailoverBound)
	meta.SetStatusCondition(&n.Status.Conditions, metav1.Condition{Type: CondAwaitingFailover, Status: metav1.ConditionTrue,
		Reason: "OwnsSandboxes", ObservedGeneration: n.Generation, LastTransitionTime: metav1.NewTime(since),
		Message: fmt.Sprintf("gossip sees it dead with %d sandboxes, which the dead-owner failover moves; it leaves the cluster at %s with any it has not moved",
			owned, until.UTC().Format(time.RFC3339))})
	r.setState(n, v1.StateDead, fmt.Sprintf("failover moving its %d sandboxes", owned))
	return until.Sub(now)
}

// podEnded reports a pod that will never run again: Failed or Succeeded.
// A pod the kubelet evicted (disk or memory pressure), or stopped in a
// machine's graceful shutdown, stays in the API this way until the pod
// garbage collector reaches it, which by default keeps 12,500 of them.
// Its agent is never ready again, so observe alone would call it Joining
// forever while it held its slot.
func podEnded(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded
}

// retireEndedPod deletes a pod that ended for good, so the node goes on as
// if its pod were gone:
//
//   - a server keeps its name and its disk, so its next pod (createPod, on
//     the next pass) is the same Raft member with the same log, as after a
//     lost pod or a maintenance swap: membership does not change;
//   - a decommissioning worker's decommission goes on without a pod;
//   - any other gateway or worker is lost: the dead-owner failover takes
//     its sandboxes, it leaves the cluster, and the cluster controller makes
//     a replacement with a new identity (lost).
func (r *NodeReconciler) retireEndedPod(ctx context.Context, n *v1.AerolNode, pod *corev1.Pod) (ctrl.Result, error) {
	why := "its pod ended: " + string(pod.Status.Phase)
	if pod.Status.Reason != "" {
		why += " (" + pod.Status.Reason + ")"
	}
	switch {
	case n.Spec.Role == v1.RoleServer:
		r.setState(n, v1.StateRestarting, why+"; making it again with its volume")
	case n.Annotations[v1.AnnotationDecommission] == "true":
	case n.Status.State != v1.StateDead && n.Status.State != v1.StateSuspect:
		// Counted here, not in lost: Suspect keeps lost from counting it
		// again, and so does CondPodLost.
		r.countLost(n, why)
		r.setState(n, v1.StateSuspect, why)
	}
	if err := r.endPod(ctx, n, pod, why); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
}

// retireGateway removes a gateway the cluster no longer keeps (review R7).
// A gateway holds no sandboxes, so nothing moves: its pod goes first, which
// takes it out of the gateways' Service and gives its open connections the
// pod's termination grace to finish; then, once gossip sees it gone, it
// leaves the cluster and the AerolNode is removed.
func (r *NodeReconciler) retireGateway(ctx context.Context, n *v1.AerolNode, pod *corev1.Pod, api AerolAPI) (ctrl.Result, error) {
	if pod != nil {
		r.setState(n, v1.StateDecommissioning, "scale-down: its pod is going")
		if pod.DeletionTimestamp == nil {
			if err := r.Delete(ctx, pod); err != nil && !apierrors.IsNotFound(err) {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	node, err := api.GetNode(ctx, n.Name)
	switch {
	case aerolapi.IsStatus(err, http.StatusNotFound):
	case err != nil:
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	case node.Alive:
		r.setState(n, v1.StateDecommissioning, "scale-down: waiting for the cluster to see it gone")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	if err := api.DeleteNode(ctx, n.Name, false); err != nil {
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}
	r.setState(n, v1.StateRemoved, "scale-down")
	return ctrl.Result{Requeue: true}, nil
}

// endPod deletes a pod the operator gave up on; the node is then lost.
func (r *NodeReconciler) endPod(ctx context.Context, n *v1.AerolNode, pod *corev1.Pod, why string) error {
	if r.Recorder != nil {
		r.Recorder.Event(n, corev1.EventTypeWarning, "PodEnded", why)
	}
	return client.IgnoreNotFound(r.Delete(ctx, pod))
}

// cleanup deletes what lives outside the AerolNode's namespace: a worker's
// pod, join token and certificate in the worker namespace, which no owner
// reference can reach across namespaces.
func (r *NodeReconciler) cleanup(ctx context.Context, n *v1.AerolNode) error {
	r.rejects.forgetNode(r.podNamespace(n), n.Name)
	if r.podNamespace(n) == n.Namespace {
		return nil
	}
	ns := r.podNamespace(n)
	if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: n.Name, Namespace: ns}})); err != nil {
		return err
	}
	if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: JoinSecret(n.Name), Namespace: ns}})); err != nil {
		return err
	}
	if err := r.sweepPrePulls(ctx, ns, n.Name, "", ""); err != nil {
		return err
	}
	return r.sweepCert(ctx, ns, n.Name)
}

// sweepCert removes a worker's certificate from the worker namespace when
// its Secret is there (read from the cache, so a token-mode cluster makes
// no API call for it).
func (r *NodeReconciler) sweepCert(ctx context.Context, ns, name string) error {
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeCert(name)}, &s); err != nil {
		return client.IgnoreNotFound(err)
	}
	return r.removeNodeCert(ctx, ns, name)
}

// sweepGone removes a deleted worker AerolNode's pod, join Secret and
// certificate. They live in the worker namespace, where no owner reference
// reaches (an owner must share its namespace), so the garbage collector
// never takes them.
// No finalizer: helm uninstall deletes the operator and the AerolCluster at
// once, and a finalizer would then hold every AerolNode's deletion forever.
// The pod watch maps each worker pod back here when the operator starts,
// so a node deleted while it was down is swept then. key is the AerolNode's.
func (r *NodeReconciler) sweepGone(ctx context.Context, key types.NamespacedName) error {
	name := key.Name
	cellNS := r.cellNamespace(key.Namespace)
	r.rejects.forgetNode(cellNS, name)
	if r.WorkerNamespace != "" && r.WorkerNamespace != cellNS {
		r.rejects.forgetNode(r.WorkerNamespace, name)
	}
	if r.SandboxNamespace != "" {
		// Its sandbox pods (pod mode), if a node was deleted before its
		// Removed pass swept them: only when the API server, not the
		// cache, says the node is gone.
		var n v1.AerolNode
		if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: cellNS, Name: name}, &n); apierrors.IsNotFound(err) {
			if _, err := r.sweepSandboxPods(ctx, name); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	ns := r.WorkerNamespace
	if ns == "" || ns == cellNS {
		return nil // owner references take them
	}
	var pod corev1.Pod
	podLeft := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &pod) == nil &&
		pod.Labels[LabelNode] == name && pod.DeletionTimestamp == nil
	var secret, cert corev1.Secret
	secretLeft := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: JoinSecret(name)}, &secret) == nil
	certLeft := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: NodeCert(name)}, &cert) == nil &&
		cert.Labels[LabelNode] == name
	if !podLeft && !secretLeft && !certLeft {
		return nil // the usual case: costs no API call
	}
	// The cache can be behind: only the API server may say the node is gone.
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: cellNS, Name: name}, &v1.AerolNode{}); !apierrors.IsNotFound(err) {
		return err
	}
	if podLeft {
		uid := pod.UID
		if err := client.IgnoreNotFound(r.Delete(ctx, &pod, client.Preconditions{UID: &uid})); err != nil {
			return err
		}
		log.FromContext(ctx).Info("removed the pod of a deleted AerolNode", "pod", ns+"/"+name)
	}
	if secretLeft {
		if err := client.IgnoreNotFound(r.Delete(ctx, &secret)); err != nil {
			return err
		}
	}
	if certLeft {
		return r.removeNodeCert(ctx, ns, name)
	}
	return nil
}

// apiReader reads straight from the API server (see Reader).
func (r *NodeReconciler) apiReader() client.Reader { return pastCache(r.Reader, r.Client) }

// pastCache is a reconciler's read past the manager's cache: reader
// (mgr.GetAPIReader() in main.go), else the client itself, as in tests.
func pastCache(reader client.Reader, cl client.Client) client.Reader {
	if reader != nil {
		return reader
	}
	return cl
}

// SetupWithManager registers the controller and maps pods and Nodes back
// to their AerolNodes.
func (r *NodeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.API == nil {
		r.API = DefaultAPIFactory
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1.AerolNode{}).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.podToAerolNode)).
		Watches(&corev1.Node{}, handler.EnqueueRequestsFromMapFunc(r.nodeToAerolNodes)).
		WithOptions(crcontroller.Options{MaxConcurrentReconciles: r.concurrency()}).
		Named("aerolnode").
		Complete(r)
}

// podToAerolNode wakes the AerolNode a pod is for: in the operator's one
// namespace, or a shared operator's pod's own. A shared operator does not
// follow the pods of a cell handed to an operator of its own: that
// operator does. A Kubernetes Node's change still wakes their AerolNodes
// (nodeToAerolNodes), whose passes then end at once.
func (r *NodeReconciler) podToAerolNode(ctx context.Context, o client.Object) []reconcile.Request {
	name := o.GetLabels()[LabelNode]
	if name == "" || (r.TrialsOnly && podHandedOff(ctx, r.Client, o)) {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: r.cellNamespace(o.GetNamespace()), Name: name}}}
}

func (r *NodeReconciler) concurrency() int {
	if r.MaxConcurrentReconciles > 0 {
		return r.MaxConcurrentReconciles
	}
	return DefaultNodeConcurrency
}

// nodeToAerolNodes wakes the AerolNodes whose pods run on a Kubernetes Node
// that changed: cordoned, drifted or deleted.
func (r *NodeReconciler) nodeToAerolNodes(ctx context.Context, o client.Object) []reconcile.Request {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.MatchingLabels{LabelName: "aerolvm"}, client.MatchingFields{"spec.nodeName": o.GetName()}); err != nil {
		return nil
	}
	var out []reconcile.Request
	for _, p := range pods.Items {
		if name := p.Labels[LabelNode]; name != "" {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: r.cellNamespace(p.Namespace), Name: name}})
		}
	}
	return out
}
