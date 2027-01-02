package controller

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	dto "github.com/prometheus/client_model/go"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// fakeAPI is the admin API with every answer set by the test.
type fakeAPI struct {
	mu         sync.Mutex
	ready      bool
	adoptErr   error
	adopted    int
	mintErr    error
	minted     []string
	nodes      map[string]aerolapi.Node
	members    []aerolapi.Node
	membersErr error
	cordoned   []string
	evacuate   func(id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error)
	gone       []string
	deleted    []string
	deleteErr  error
	rollout    *upgradewire.Rollout
	rolloutErr error
	applyErr   error
	applied    []string
	rolledBack int
	// reqs is every apply's request, in order. leader, when set, answers
	// applies and rollbacks the way a leader's command table does, on
	// rollout (upgrade_hold_test.go); rollbackErr refuses rollbacks.
	reqs        []upgradewire.ApplyRequest
	leader      *fakeLeader
	rollbackErr error
	// transfers counts TransferLeadership calls; transferErr refuses them.
	transfers   int
	transferErr error
	// scopes is the scope of each apply, in order, and floors its
	// upgrade_from_min, downtimes its allow_downtime. activeFV answers
	// ActiveFSMOpsVersion (the scope version by default), activeFVErr
	// refuses it.
	scopes      []string
	floors      []string
	downtimes   []bool
	activeFV    int
	activeFVErr error
	// opReports is each ReportOperatorVersion call's version, in order;
	// opReportErr refuses them.
	opReports   []string
	opReportErr error

	// subCA is the cell's sub-CA renewal record, which the calls move as
	// the leader does; subCAErr refuses every call, and subCACalls names
	// each call in order.
	subCA      *subcawire.Renewal
	subCAErr   error
	subCACalls []string
	// subCAKeeps: the leader keeps an open renewal a request would
	// replace (a server on an older build). subCAInstalledErr refuses
	// only the installed call (the operator stopped before it).
	subCAKeeps        bool
	subCAInstalledErr error

	// auditExport answers AuditExport by node; auditExportErr answers a
	// node it lacks (nil: a 404).
	// next is the new acme-dns login the cell offers, nextErr refuses the
	// read, acks is every ack in order (the cell takes each, as a leader
	// would, into next.Ack), and ackErr refuses them.
	next    edgedns.NextLogin
	nextErr error
	acks    []edgedns.NextLoginAck
	ackErr  error

	auditExport      map[string]aerolapi.AuditExport
	auditExportErr   error
	auditExportReads int

	// prepare answers UpgradePrepare; nil answers a 404, as a server
	// from before the route does. prepareCalls are the calls, by node.
	// prepareStatus answers UpgradePrepareStatus the same way; nil is a
	// 404, as a node with no run yet answers. prepareReads count its calls.
	prepare       func(id string, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error)
	prepareCalls  []string
	prepareStatus func(id string) (upgradewire.UpgradePrepareStatus, error)
	prepareReads  int

	// The token routes (operator_token.go): every call with the base URL
	// and credential its client was made with.
	tokenCalls []tokenCall
	createErr  error
	revokeErr  error
	// whoami answers GET /v1/whoami for a credential; nil takes any.
	whoami  func(Credentials) error
	tokSeq  int
	tokNow  func() time.Time
	clients []tokenCall
	// liveTokens are the tokens ListTokens returns, by id, with their names.
	liveTokens map[string]string
	// liveCreated is a listed token's created_at, by id, when a test sets
	// one (the servers send it; names alone carry the operator's).
	liveCreated map[string]time.Time
	// liveCreatedBy is a listed token's created_by, by id, as the servers
	// record it: identitywire.AdminTokenCreator for the admin token, else
	// the id of the token that made it. CreateToken fills it.
	liveCreatedBy map[string]string
	// secretIDs is each token secret's id, so CreateToken can name the
	// token that made the next. CreateToken fills it; a test adds the
	// tokens it seeds.
	secretIDs map[string]string
	listErr   error

	// nodeErr, when set, answers every GetNode: a server that cannot be
	// reached, or a leader change.
	nodeErr error
	// denied are nodes `aerolvm delete node` removed from the cluster:
	// GetNode answers each as a server does, a 404 with the node_deleted
	// code.
	denied map[string]bool
	// deleteForced is each DeleteNode's force, in the order of deleted.
	deleteForced []bool
	// nodeReads counts GetNode calls; nodeDeadline is the last one's
	// context deadline (zero: none).
	nodeReads    int
	nodeDeadline time.Time

	// cell answers the enrollment credential's own routes (Self,
	// RenewToken; credential_renewal_test.go); nil answers them 404, as a
	// cell from before them.
	cell *fakeCell
}

// tokenCall is one token-route call, or one client made (op "client").
type tokenCall struct {
	op, base, name, expiresIn, id string
	cred                          Credentials
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{ready: true, nodes: map[string]aerolapi.Node{}, activeFV: upgradewire.ScopeFSMOpsVersion}
}

func (f *fakeAPI) factory(base string, cred Credentials) AerolAPI {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clients = append(f.clients, tokenCall{op: "client", base: base, cred: cred})
	return &fakeBound{fakeAPI: f, base: base, cred: cred}
}

// fakeBound is the fake API as one client sees it: its base URL and
// credential, which the token routes record.
type fakeBound struct {
	*fakeAPI
	base string
	cred Credentials
}

func (b *fakeBound) CreateToken(_ context.Context, name, role, team, expiresIn string) (aerolapi.CreatedAPIToken, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenCalls = append(b.tokenCalls, tokenCall{op: "create", base: b.base, name: name, expiresIn: expiresIn, cred: b.cred})
	if b.createErr != nil {
		return aerolapi.CreatedAPIToken{}, b.createErr
	}
	if role != "admin" || team != "*" {
		return aerolapi.CreatedAPIToken{}, &aerolapi.Error{Status: http.StatusBadRequest, Reason: "want an admin token for every team"}
	}
	life, err := time.ParseDuration(expiresIn)
	if err != nil {
		return aerolapi.CreatedAPIToken{}, &aerolapi.Error{Status: http.StatusBadRequest, Reason: err.Error()}
	}
	now := time.Now()
	if b.tokNow != nil {
		now = b.tokNow()
	}
	b.tokSeq++
	if b.liveTokens == nil {
		b.liveTokens = map[string]string{}
	}
	id, secret := "tok_"+strconv.Itoa(b.tokSeq), "avm_secret_"+strconv.Itoa(b.tokSeq)
	b.liveTokens[id] = name
	createdBy := b.secretIDs[b.cred.Token]
	if b.cred.Token == string(adminSecret().Data["token"]) {
		createdBy = identitywire.AdminTokenCreator
	}
	if b.liveCreatedBy == nil {
		b.liveCreatedBy = map[string]string{}
	}
	if b.secretIDs == nil {
		b.secretIDs = map[string]string{}
	}
	b.liveCreatedBy[id], b.secretIDs[secret] = createdBy, id
	return aerolapi.CreatedAPIToken{
		APIToken: aerolapi.APIToken{ID: id, Name: name, Role: role, Team: team, CreatedBy: createdBy,
			CreatedAt: now.Truncate(time.Second), ExpiresAt: now.Truncate(time.Second).Add(life)},
		Token: secret,
	}, nil
}

func (b *fakeBound) RevokeToken(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenCalls = append(b.tokenCalls, tokenCall{op: "revoke", base: b.base, id: id, cred: b.cred})
	if b.revokeErr == nil {
		delete(b.liveTokens, id)
	}
	return b.revokeErr
}

// ListTokens lists the tokens this fake made and has not revoked, and any a
// test put in liveTokens itself.
func (b *fakeBound) ListTokens(context.Context) ([]aerolapi.APIToken, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenCalls = append(b.tokenCalls, tokenCall{op: "list", base: b.base, cred: b.cred})
	if b.listErr != nil {
		return nil, b.listErr
	}
	var out []aerolapi.APIToken
	for id, name := range b.liveTokens {
		out = append(out, aerolapi.APIToken{ID: id, Name: name, CreatedAt: b.liveCreated[id], CreatedBy: b.liveCreatedBy[id]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (b *fakeBound) WhoAmI(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenCalls = append(b.tokenCalls, tokenCall{op: "whoami", base: b.base, cred: b.cred})
	if b.whoami != nil {
		return b.whoami(b.cred)
	}
	return nil
}

// fakeAPI's own token routes, for a client used without the factory.
func (f *fakeAPI) CreateToken(ctx context.Context, name, role, team, expiresIn string) (aerolapi.CreatedAPIToken, error) {
	return (&fakeBound{fakeAPI: f}).CreateToken(ctx, name, role, team, expiresIn)
}
func (f *fakeAPI) RevokeToken(ctx context.Context, id string) error {
	return (&fakeBound{fakeAPI: f}).RevokeToken(ctx, id)
}
func (f *fakeAPI) WhoAmI(ctx context.Context) error { return (&fakeBound{fakeAPI: f}).WhoAmI(ctx) }
func (f *fakeAPI) ListTokens(ctx context.Context) ([]aerolapi.APIToken, error) {
	return (&fakeBound{fakeAPI: f}).ListTokens(ctx)
}

func (f *fakeAPI) Ready(context.Context) bool { return f.ready }
func (f *fakeAPI) Adopt(context.Context) error {
	f.adopted++
	return f.adoptErr
}
func (f *fakeAPI) MintJoinToken(_ context.Context, role, _, by string) (aerolapi.JoinToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mintErr != nil {
		return aerolapi.JoinToken{}, f.mintErr
	}
	f.minted = append(f.minted, role+":"+by)
	return aerolapi.JoinToken{Token: "tok-" + role, CACertHash: "sha256:abc", JoinURLs: []string{"https://s0:7003"}}, nil
}
func (f *fakeAPI) GetNode(ctx context.Context, id string) (aerolapi.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodeReads++
	f.nodeDeadline, _ = ctx.Deadline()
	if f.nodeErr != nil {
		return aerolapi.Node{}, f.nodeErr
	}
	if f.denied[id] {
		return aerolapi.Node{}, &aerolapi.Error{Status: http.StatusNotFound, Code: models.ErrorCodeNodeDeleted, Reason: "cluster: unknown node: it was deleted"}
	}
	n, ok := f.nodes[id]
	if !ok {
		return aerolapi.Node{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "unknown node"}
	}
	return n, nil
}
func (f *fakeAPI) Members(context.Context) ([]aerolapi.Node, error) { return f.members, f.membersErr }
func (f *fakeAPI) Cordon(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cordoned = append(f.cordoned, id)
	return nil
}
func (f *fakeAPI) Uncordon(context.Context, string) error { return nil }
func (f *fakeAPI) Evacuate(_ context.Context, id string, req aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
	if f.evacuate == nil {
		return aerolapi.EvacuateResult{Done: true}, nil
	}
	return f.evacuate(id, req)
}

// evacuateLikeTheServer makes Evacuate answer as the leader's EvacuateNode
// does: 409 "not alive" for a node gossip does not know or sees dead. The
// default above answers Done for any node, which hid a decommission that
// retried that 409 forever (live, EKS, 2026-12-16).
func (f *fakeAPI) evacuateLikeTheServer() {
	f.evacuate = func(id string, _ aerolapi.EvacuateRequest) (aerolapi.EvacuateResult, error) {
		f.mu.Lock()
		n, ok := f.nodes[id]
		f.mu.Unlock()
		if !ok || !n.Alive {
			return aerolapi.EvacuateResult{}, &aerolapi.Error{Status: http.StatusConflict, Reason: "cluster: the node is not alive; the dead-owner failover handles its sandboxes"}
		}
		return aerolapi.EvacuateResult{Done: true}, nil
	}
}

func (f *fakeAPI) Gone(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone = append(f.gone, id)
	return nil
}
func (f *fakeAPI) DeleteNode(_ context.Context, id string, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, id)
	f.deleteForced = append(f.deleteForced, force)
	return f.deleteErr
}

// AuditExport answers from auditExport, else from auditExportErr; with
// neither, a 404, as a server from before the route answers.
func (f *fakeAPI) AuditExport(_ context.Context, id string) (aerolapi.AuditExport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auditExportReads++
	if st, ok := f.auditExport[id]; ok {
		return st, nil
	}
	if f.auditExportErr != nil {
		return aerolapi.AuditExport{}, f.auditExportErr
	}
	return aerolapi.AuditExport{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "404 page not found"}
}
func (f *fakeAPI) UpgradePrepare(_ context.Context, id string, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, error) {
	f.mu.Lock()
	f.prepareCalls = append(f.prepareCalls, id+" "+req.Op)
	answer := f.prepare
	f.mu.Unlock()
	if answer == nil {
		return upgradewire.UpgradePrepareStatus{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "404 page not found"}
	}
	return answer(id, req)
}
func (f *fakeAPI) UpgradePrepareStatus(_ context.Context, id string) (upgradewire.UpgradePrepareStatus, error) {
	f.mu.Lock()
	f.prepareReads++
	answer := f.prepareStatus
	f.mu.Unlock()
	if answer == nil {
		return upgradewire.UpgradePrepareStatus{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "not_found"}
	}
	return answer(id)
}
func (f *fakeAPI) Rollout(context.Context) (*upgradewire.Rollout, error) {
	return f.rollout, f.rolloutErr
}
func (f *fakeAPI) ApplyImages(_ context.Context, v string, req upgradewire.ApplyRequest) (*upgradewire.Rollout, error) {
	f.applied = append(f.applied, v)
	f.scopes = append(f.scopes, req.Scope)
	f.floors = append(f.floors, req.UpgradeFromMin)
	f.downtimes = append(f.downtimes, req.AllowDowntime)
	f.reqs = append(f.reqs, req)
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	if f.leader != nil {
		return f.leader.apply(f, v, req)
	}
	// The leader's checkApplyFloor, before its cluster version check: a
	// servers-only apply needs a floor, and no other scope takes one.
	if (req.Scope == upgradewire.ScopeServers) != (req.UpgradeFromMin != "") {
		return nil, &aerolapi.Error{Status: http.StatusBadRequest, Code: "bad_request", Reason: "a servers-only rollout needs upgrade_from_min, and no other scope takes one"}
	}
	return &upgradewire.Rollout{TargetVersion: v, State: upgradewire.StateRunning, Scope: req.Scope}, nil
}
func (f *fakeAPI) ActiveFSMOpsVersion(context.Context) (int, error) {
	return f.activeFV, f.activeFVErr
}
func (f *fakeAPI) ReportOperatorVersion(_ context.Context, v string) (upgradewire.OperatorVersionReport, error) {
	f.opReports = append(f.opReports, v)
	if f.opReportErr != nil {
		return upgradewire.OperatorVersionReport{}, f.opReportErr
	}
	return upgradewire.OperatorVersionReport{Version: v, Changed: true}, nil
}
func (f *fakeAPI) SubCARenewal(context.Context) (*subcawire.Renewal, error) {
	f.subCACalls = append(f.subCACalls, "read")
	if f.subCAErr != nil {
		return nil, f.subCAErr
	}
	if f.subCA == nil {
		return nil, nil
	}
	cp := *f.subCA
	return &cp, nil
}
func (f *fakeAPI) RequestSubCARenewal(_ context.Context, req subcawire.RequestBody) (subcawire.Renewal, error) {
	f.subCACalls = append(f.subCACalls, "request")
	if f.subCAErr != nil {
		return subcawire.Renewal{}, f.subCAErr
	}
	csr, err := subcawire.ParseCSR(req.CSR)
	if err != nil {
		return subcawire.Renewal{}, err
	}
	current, err := subcawire.ParseChain(req.Current)
	if err != nil {
		return subcawire.Renewal{}, err
	}
	// As the leader: an open renewal, or the installed one's own request
	// again, is answered as it is; anything else opens a new one. An open
	// one that cannot be installed over this current one
	// (subcawire.Stranded) is replaced, unless subCAKeeps (a server on an
	// older build).
	id := subcawire.RenewalID(csr, current[0])
	if f.subCA == nil || f.subCA.State() == subcawire.StateInstalled && f.subCA.ID != id ||
		f.subCA.ID != id && !f.subCAKeeps && subcawire.Stranded(*f.subCA, current[0]) {
		f.subCA = &subcawire.Renewal{ID: id, CSR: req.CSR, Current: req.Current, RequestedAt: 1}
	}
	return *f.subCA, nil
}

func (f *fakeAPI) SignSubCARenewal(_ context.Context, req subcawire.CertificateBody) (subcawire.Renewal, error) {
	f.subCACalls = append(f.subCACalls, "sign")
	if f.subCAErr != nil {
		return subcawire.Renewal{}, f.subCAErr
	}
	if f.subCA == nil || f.subCA.ID != req.ID {
		return subcawire.Renewal{}, &aerolapi.Error{Status: http.StatusNotFound}
	}
	f.subCA.Certificate, f.subCA.SignedAt = req.Certificate, 2
	return *f.subCA, nil
}
func (f *fakeAPI) SubCARenewalInstalled(_ context.Context, id string) (subcawire.Renewal, error) {
	f.subCACalls = append(f.subCACalls, "installed")
	if f.subCAErr != nil || f.subCAInstalledErr != nil {
		return subcawire.Renewal{}, errors.Join(f.subCAErr, f.subCAInstalledErr)
	}
	if f.subCA == nil || f.subCA.ID != id {
		return subcawire.Renewal{}, &aerolapi.Error{Status: http.StatusNotFound}
	}
	// Stamped by the leader's clock, as the FSM does (unix nanoseconds):
	// a cell reads it to hold a renewal for the root alone back.
	if f.subCA.InstalledAt == 0 {
		f.subCA.InstalledAt = time.Now().UnixNano()
	}
	return *f.subCA, nil
}
func (f *fakeAPI) Rollback(context.Context) error {
	f.rolledBack++
	if f.rollbackErr != nil {
		return f.rollbackErr
	}
	if f.leader != nil {
		return f.leader.rollback(f)
	}
	return nil
}

// TransferLeadership moves the members' leader mark to the first other
// voter, as Raft would to the most up-to-date one.
func (f *fakeAPI) TransferLeadership(context.Context) (upgradewire.LeaderTransferResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transfers++
	if f.transferErr != nil {
		return upgradewire.LeaderTransferResponse{}, f.transferErr
	}
	from, to := -1, -1
	for i, m := range f.members {
		switch {
		case m.Leader:
			from = i
		case m.Voter && to < 0:
			to = i
		}
	}
	if from < 0 || to < 0 {
		return upgradewire.LeaderTransferResponse{}, &aerolapi.Error{Status: http.StatusConflict, Code: "transfer_failed", Reason: "no other voter"}
	}
	f.members[from].Leader, f.members[to].Leader = false, true
	return upgradewire.LeaderTransferResponse{Leader: f.members[to].NodeID, Term: 2}, nil
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(s))
	utilruntime.Must(v1.AddToScheme(s))
	// cert-manager's Certificate, which the operator reads and writes
	// unstructured (external-CA mode, C23).
	s.AddKnownTypeWithName(certificateGVK, &unstructured.Unstructured{})
	s.AddKnownTypeWithName(certificateGVK.GroupVersion().WithKind("CertificateList"), &unstructured.UnstructuredList{})
	// The sub-CA renewal's (subca_renewal.go), and the bank's Gateway the
	// edge report reads (edge_state_report.go).
	for _, gvk := range []schema.GroupVersionKind{issuerGVK, certificateRequestGVK, gatewayGVK} {
		s.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		s.AddKnownTypeWithName(gvk.GroupVersion().WithKind(gvk.Kind+"List"), &unstructured.UnstructuredList{})
	}
	return s
}

const (
	testNS       = "aerolvm-system"
	testWorkerNS = "aerolvm-workers"
)

func testCluster() *v1.AerolCluster {
	return &v1.AerolCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "prod", Namespace: testNS, UID: "uid-prod", Generation: 1},
		Spec: v1.AerolClusterSpec{
			Version: "v0.7.2", Cell: 3, Zones: []string{"z-a", "z-b", "z-c"},
			Images:   v1.ImageSpec{Registry: "registry.example/aerol"},
			Servers:  v1.ServerSpec{Count: 3, Storage: v1.StorageSpec{Size: resource.MustParse("20Gi")}},
			Gateways: v1.GatewaySpec{MinReplicas: 3},
			WorkerPools: []v1.WorkerPoolSpec{{
				Name: "general", Runtimes: []string{"gvisor"}, NodeSelector: map[string]string{"aerolvm.io/pool": "general"},
				Machine: v1.MachineSpec{CPU: 32, MemoryGiB: 128}, MinWorkers: 3, MaxWorkers: 9, HeadroomPercent: 15,
			}},
		},
	}
}

// templates is the pod-templates ConfigMap, the shape the chart renders.
func templates(t *testing.T) *corev1.ConfigMap {
	t.Helper()
	agent := corev1.Container{
		Name: AgentContainer, Image: "ghcr.io/aerol-ai/aerolvm:v0.7.1",
		Env: []corev1.EnvVar{{Name: "SB_API_PORT", Value: "21212"}, {Name: "SB_NODE_ROLE", Value: "single"},
			{Name: "SB_ENABLE_NETWORK_RULES", Value: "true"}, {Name: "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT", Value: "true"}},
		VolumeMounts: []corev1.VolumeMount{{Name: EtcVolume, MountPath: "/etc/sandboxd"}, {Name: StateVolume, MountPath: "/var/lib/sandboxd"}},
		Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("1"), corev1.ResourceMemory: resource.MustParse("1Gi")}},
	}
	vols := []corev1.Volume{{Name: EtcVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{Name: StateVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	enc := func(spec corev1.PodSpec) string {
		raw, err := yaml.Marshal(corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"t": "1"}}, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	worker := corev1.PodSpec{Containers: []corev1.Container{
		{Name: RuntimeContainer, Image: "ghcr.io/aerol-ai/aerolvm-runtime:v0.7.1"},
		agent,
		{Name: "edge", Image: "ghcr.io/aerol-ai/aerolvm-edge:v0.7.1", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("500m"), corev1.ResourceMemory: resource.MustParse("512Mi")}}},
	}, Volumes: vols}
	return &corev1.ConfigMap{
		// The chart's labels (aerolvm.labels): the shared cache's and the
		// release's.
		ObjectMeta: metav1.ObjectMeta{Name: "aerolvm-pod-templates", Namespace: testNS,
			Labels: map[string]string{LabelName: "aerolvm", LabelInstance: testRelease}},
		Data: map[string]string{
			TemplateServer:  enc(corev1.PodSpec{Containers: []corev1.Container{agent}, Volumes: vols}),
			TemplateGateway: enc(corev1.PodSpec{Containers: []corev1.Container{agent}, Volumes: vols}),
			TemplateWorker:  enc(worker),
		},
	}
}

func adminSecret() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: AdminSecret("prod"), Namespace: testNS},
		Data: map[string][]byte{"token": []byte("admin-token")}}
}

// newFakeClient holds objs, and a Namespace for each namespace they name
// that objs hold none of, labeled as a trial cell's: a shared operator
// runs a cell only in such a namespace (shared_cells.go), and an operator
// of one cell never reads one. A test of an unlabeled namespace passes
// its own Namespace.
func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(withTrialNamespaces(objs)...).
		WithStatusSubresource(&v1.AerolCluster{}, &v1.AerolNode{}).
		WithIndex(&corev1.Pod{}, "spec.nodeName", func(o client.Object) []string { return []string{o.(*corev1.Pod).Spec.NodeName} }).
		Build()
}

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

var _ = record.NewFakeRecorder

func metavCond(typ string) metav1.Condition {
	return metav1.Condition{Type: typ, Status: metav1.ConditionTrue, Reason: "Test", Message: "test"}
}

// testutilCounter reads a counter's value.
func testutilCounter(c interface{ Write(*dto.Metric) error }) float64 {
	var m dto.Metric
	_ = c.Write(&m)
	return m.GetCounter().GetValue()
}

// newFakeClientWith is newFakeClient with calls intercepted, for failures.
func newFakeClientWith(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
}

// withTrialNamespaces is objs with a labeled Namespace for each namespace
// they name and do not hold.
func withTrialNamespaces(objs []client.Object) []client.Object {
	have := map[string]bool{}
	for _, o := range objs {
		if _, ok := o.(*corev1.Namespace); ok {
			have[o.GetName()] = true
		}
	}
	out := slices.Clone(objs)
	for _, o := range objs {
		if ns := o.GetNamespace(); ns != "" && !have[ns] {
			have[ns] = true
			out = append(out, trialNamespace(ns))
		}
	}
	return out
}

// testRelease is the Helm release the test cells are installed as: its
// pod-templates ConfigMap is templates(t)'s, aerolvm-pod-templates.
const testRelease = "aerolvm"

// trialNamespace is ns labeled as a trial cell's, of release testRelease.
func trialNamespace(ns string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: map[string]string{TrialCellLabel: "true", TrialReleaseLabel: testRelease}}}
}

func (f *fakeAPI) NextACMEDNSLogin(context.Context) (edgedns.NextLogin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nextErr != nil {
		return edgedns.NextLogin{}, f.nextErr
	}
	out := f.next
	if out.Login != nil {
		l := *out.Login
		out.Login = &l
	}
	return out, nil
}

func (f *fakeAPI) AckNextACMEDNSLogin(_ context.Context, a edgedns.NextLoginAck) (edgedns.NextLoginStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acks = append(f.acks, a)
	if f.ackErr != nil {
		return edgedns.NextLoginStatus{}, f.ackErr
	}
	if f.next.Login == nil || !edgedns.SameFullDomain(f.next.Login.FullDomain, a.FullDomain) {
		return edgedns.NextLoginStatus{}, &aerolapi.Error{Status: 409, Code: edgedns.ErrCodeOtherLogin}
	}
	if edgedns.AckRank(a.State) > edgedns.AckRank(f.next.Ack) {
		f.next.Ack = a.State
	}
	return edgedns.NextLoginStatus{FullDomain: f.next.Login.FullDomain, Ack: f.next.Ack}, nil
}
