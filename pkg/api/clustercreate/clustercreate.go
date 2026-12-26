package clustercreate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	HeaderTarget = "X-Cluster-Create-Target"
	HeaderID     = "X-Cluster-Create-ID"

	// HeaderIdempotencyKey is the client-supplied create idempotency key the
	// v1 and Daytona surfaces honor. It is opt-in: a create without it keeps
	// the default mint-fresh-every-call behaviour, so two deliberate identical
	// POSTs still make two sandboxes (unlike E2B, which is content-addressed).
	HeaderIdempotencyKey = "Idempotency-Key"

	ReservationTTL = 120 * time.Second
)

// DeterministicSandboxID derives a stable sandbox id from an owner reference
// and a caller-supplied idempotency key, so a retried create (same owner, same
// key) resolves to the same id and is deduplicated by the reservation /
// CreateSandboxWithID fast path instead of minting a second sandbox. It returns
// "" when key is blank — the caller then mints a fresh random id and the create
// is not idempotent, which keeps the mechanism opt-in. The owner is mixed in so
// two tenants that happen to choose the same key never collide, and so a
// derived id satisfies CreateSandboxWithID's owner check on replay. The shape
// ("sb-" + 16 hex) matches Service.NewSandboxID, so the id is a valid
// container name and is indistinguishable downstream from a random one. In a
// federation of cells its first byte is this cell's, masked as a minted id's
// (Service.IDInCell): the SDKs send a key with every create, so without it
// most sandboxes could not be routed to their cell. A nil svc (tests) leaves
// the digest as it is.
func DeterministicSandboxID(svc *service.Service, ownerRef, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(ownerRef) + "\x00" + key))
	return svc.IDInCell("sb-" + hex.EncodeToString(sum[:8]))
}

// ErrorWriter renders one error in the calling facade's envelope. code is
// models.ErrorResponse.Code for surfaces that carry it (v1, Daytona); E2B and
// Runloop ignore it and render their own shapes (and Runloop's x-should-retry).
type ErrorWriter func(w http.ResponseWriter, status int, code, message string)

type Decision struct {
	ReservationID string
	// request is the request the create goes on with when AfterReserve
	// gave one (Request).
	request *http.Request
	// reserveStages is how long the router took to pick this node and to
	// write the reservation, both before the create's create;dur starts.
	// Set only when Prepare reserved on this node itself.
	reserveStages []reserveStage
}

// reserveStage is one router-side step of a reservation-first create.
type reserveStage struct {
	name string
	d    time.Duration
}

// RecordReserveStages adds the router's cluster_place and cluster_reserve
// stages to the local create's recorder, so its Server-Timing covers the
// time before create;dur started. Nil-safe; a Decision from a forwarded
// create carries none (the router reports its own, see
// forwardReservedCreate).
// Request is the request the local create goes on with: the one
// AfterReserve returned, or r.
func (d Decision) Request(r *http.Request) *http.Request {
	if d.request != nil {
		return d.request
	}
	return r
}

func (d Decision) RecordReserveStages(timing *createtiming.CreateTiming) {
	for _, st := range d.reserveStages {
		timing.RecordStage(st.name, st.d)
	}
}

type PrepareOptions struct {
	PreferredSandboxID string
	// Normalize runs after the shared create normalizations and before
	// placement. v1 uses it to settle runtime/template_id, which decides
	// which workers are even eligible. Facades translate their own wire
	// shape first and pass nil.
	Normalize func(*models.CreateSandboxRequest) error
	// OwnerRef is the tenant account recorded on the reservation's secret
	// handle. Empty takes the caller's owner (service.OwnerRefForCreate), so
	// a team's reservation always counts against its quota.
	OwnerRef string
	// SyncBody re-marshals the normalized request into r.Body so a forwarded
	// create carries the normalizations the router applied. Native v1 sets
	// this because the peer re-decodes the same CreateSandboxRequest shape;
	// facades must NOT, because they forward their own wire body and
	// re-translate it on the target.
	SyncBody bool
	// MetricPrefix labels idempotency-conflict metrics. Defaults to
	// "cluster.create" when empty.
	MetricPrefix string
	// OnForwardStale fires when a forwarded create lands on the wrong node.
	OnForwardStale func()
	// AfterReserve, when set, runs once the reservation is written and
	// before the create goes to its node, with the reservation's id and
	// incarnation (v1 binds a create's custom hostnames there). It returns
	// the request to go on with; false means it wrote the answer, and the
	// reservation is cancelled. A create that takes no reservation (an
	// image only one node holds) and goes to another node is refused when
	// it carries custom_domains: there is no reservation to bind them to.
	AfterReserve func(w http.ResponseWriter, r *http.Request, sandboxID, incarnationID string) (*http.Request, bool)
	// Logger, when set, records placement decisions worth tracing.
	Logger *slog.Logger
}

func (o PrepareOptions) metric(suffix string) string {
	prefix := strings.TrimSpace(o.MetricPrefix)
	if prefix == "" {
		prefix = "cluster.create"
	}
	return prefix + "." + suffix
}

// unforwardedCreateRefused counts the creates Prepare refused because they
// came with no forward marker: from a node acting as itself (node_create),
// or naming a create target (create_target).
var unforwardedCreateRefused = expvar.NewMap("aerolvm_cluster_create_unforwarded_refused_total")

func Prepare(w http.ResponseWriter, r *http.Request, svc *service.Service, req models.CreateSandboxRequest, writeError ErrorWriter, opts PrepareOptions) (Decision, bool) {
	if writeError == nil {
		writeError = func(w http.ResponseWriter, status int, _, message string) {
			http.Error(w, message, status)
		}
	}
	// writeMsg is the common no-code path; the two coded cases below call
	// writeError directly so a surface that carries a code keeps it.
	writeMsg := func(w http.ResponseWriter, status int, message string) {
		writeError(w, status, "", message)
	}
	if svc == nil {
		return Decision{}, true
	}
	c := svc.Cluster()
	if c == nil {
		return Decision{}, true
	}

	// Who runs a create is decided on the forward, never on a call a node
	// makes as itself. Every forward sets the marker (ForwardHTTP), so a
	// node principal with none is a node calling for itself, and no node
	// creates a user's sandbox that way: it would run with a node's host
	// powers and no user behind it. The create target pair names the
	// reservation another server made for its caller, so it too counts only
	// on a forward. Both are refused before anything is read or reserved.
	if r.Header.Get(cluster.HeaderForwarded) != "1" {
		if access, ok := controlplane.AccessFromContext(r.Context()); ok && access.Principal.Kind == controlplane.PrincipalNode {
			unforwardedCreateRefused.Add("node_create", 1)
			writeMsg(w, http.StatusForbidden, "cluster: a node does not create sandboxes as itself")
			return Decision{}, false
		}
		if strings.TrimSpace(r.Header.Get(HeaderTarget)) != "" || strings.TrimSpace(r.Header.Get(HeaderID)) != "" {
			unforwardedCreateRefused.Add("create_target", 1)
			writeMsg(w, http.StatusBadRequest, "cluster: a create target is taken only from a forwarded create")
			return Decision{}, false
		}
	}

	if targetNodeID := strings.TrimSpace(r.Header.Get(HeaderTarget)); targetNodeID != "" {
		if targetNodeID != c.SelfNodeID() {
			if opts.OnForwardStale != nil {
				opts.OnForwardStale()
			}
			service.RecordFacadeIdempotencyConflict(opts.metric("forward"))
			writeMsg(w, http.StatusMisdirectedRequest, "cluster: forwarded create reached wrong target")
			return Decision{}, false
		}
		if service.ImageRequiresLocalPlacement(req) {
			return Decision{}, true
		}
		sandboxID := strings.TrimSpace(r.Header.Get(HeaderID))
		if sandboxID == "" {
			// A create by the name of a snapshot this node holds, sent here
			// by snapshotNameHome because the image is only here: serve it
			// like a create sent here directly.
			if held, err := svc.HoldsSnapshotNamed(r.Context(), req.Image); err == nil && held {
				return Decision{}, true
			}
			writeMsg(w, http.StatusBadRequest, "cluster: forwarded create missing "+HeaderID)
			return Decision{}, false
		}
		// The forward header is honored on the same handler the public listener
		// serves (daemon mounts it on both), so reject a non-delimiter-safe id
		// here rather than let it reach the mount manager as a host path.
		if err := models.ValidateSandboxID(sandboxID); err != nil {
			writeMsg(w, http.StatusBadRequest, "cluster: "+err.Error())
			return Decision{}, false
		}
		return Decision{ReservationID: sandboxID}, true
	}

	// The host powers a create asks for are checked here, against the
	// caller this node authenticated, before any reservation or forward.
	// The node that runs the create checks them again.
	if err := service.CheckCreateHostPowers(r.Context(), req); err != nil {
		cl := apihttp.Classify(err)
		writeError(w, cl.Status, cl.Code, cl.Message)
		return Decision{}, false
	}

	// A worker or gateway sends a create that names a platform volume to a
	// server, which makes the volume rows (service
	// platform_volumes_servers.go). A server such a node sent a create on to
	// is that create's edge: the forward marker would make it refuse to send
	// the create on to its node (a loop).
	if svc.CreateVolumeRowsGoToServers(req) {
		sendCreateToServer(w, r, c, writeMsg)
		return Decision{}, false
	}
	if svc.IsClusterServer() && cluster.SentOnByNonServer(c, r) {
		r.Header.Del(cluster.HeaderForwarded)
	}

	// A create naming a snapshot's committed tag that another node holds goes
	// to that node: only its catalogue row can resolve and authorize the tag.
	// This node skips the image normalization it cannot do (it would answer a
	// tenant not-found and send an operator to pull the tag from Docker Hub),
	// and the failover check that depends on its result; the home node runs
	// both when the forward arrives.
	snapshotHome, err := snapshotTagHome(r.Context(), svc, c, req)
	if err != nil {
		// Fixed words, as WrapSnapshot answers the same lookup: the error
		// can name a server's internal URL.
		w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
		clusterroute.WriteLookupFailed(w, writeMsg, opts.Logger, clusterroute.SnapshotHomeLookup, req.Image, err)
		return Decision{}, false
	}
	if snapshotHome == "" {
		// The same for a create by the name of a snapshot that is not in
		// the registry yet: its image is only on its home.
		snapshotHome = snapshotNameHome(r.Context(), svc, c, req)
	}
	if snapshotHome == "" {
		if err := svc.NormalizeCreateImageDistribution(r.Context(), &req); err != nil {
			writeMsg(w, http.StatusBadRequest, err.Error())
			return Decision{}, false
		}
		if err := service.NormalizeCreateFailover(&req); err != nil {
			writeMsg(w, http.StatusBadRequest, err.Error())
			return Decision{}, false
		}
	}
	svc.NormalizeCreateEgressDefault(&req)
	if opts.Normalize != nil {
		if err := opts.Normalize(&req); err != nil {
			writeMsg(w, http.StatusBadRequest, err.Error())
			return Decision{}, false
		}
	}
	// A confidential create is checked and its runtime settled before
	// placement reads it, and before SyncBody, so the target gets the
	// runtime the router placed on. A facade never sets the field: its
	// request is untouched. In memory only.
	if err := models.NormalizeConfidentialCreate(&req); err != nil {
		writeConfidentialCreateError(w, err, writeError)
		return Decision{}, false
	}
	// A sealed env for another owner than the caller's: its guest would
	// refuse it at boot. The target checks it again, with the owner its
	// sandbox gets.
	if err := models.CheckSealedEnvOwner(&req, service.OwnerRefForCreate(r.Context())); err != nil {
		writeConfidentialCreateError(w, err, writeError)
		return Decision{}, false
	}
	// The rule is validated and made canonical before placement reads it,
	// and before SyncBody, so the target and the replicated spec carry the
	// same rule the router filtered on.
	placement, err := models.NormalizePlacementRule(req.Placement)
	if err != nil {
		writeMsg(w, http.StatusBadRequest, err.Error())
		return Decision{}, false
	}
	req.Placement = placement
	// The operator's create policy before placement: a create too big for
	// every node must be refused for the rule it breaks (403), not answered
	// 503 because no node has room for it. The owner checks again.
	if err := svc.CheckCreatePolicy(req); err != nil {
		switch {
		case errors.Is(err, models.ErrCreatePolicyDenied):
			writeError(w, http.StatusForbidden, models.ErrorCodeCreatePolicyDenied, err.Error())
		case errors.Is(err, service.ErrCreatePolicyInvalid):
			writeError(w, http.StatusServiceUnavailable, models.ErrorCodeCreatePolicyInvalid, service.ErrCreatePolicyInvalid.Error())
		default:
			writeMsg(w, http.StatusInternalServerError, err.Error())
		}
		return Decision{}, false
	}
	// Reject reserved names before the reservation claims the name in Raft;
	// the target node's create applies the same rule again.
	if err := models.ValidateSandboxName(req.Name); err != nil {
		writeMsg(w, http.StatusBadRequest, err.Error())
		return Decision{}, false
	}
	if svc.ClusterEnabled() {
		if err := service.ValidateClusterIsolateBundleRef(req); err != nil {
			writeMsg(w, http.StatusBadRequest, err.Error())
			return Decision{}, false
		}
	}
	// A command a KVM Firecracker VM cannot carry is refused before the
	// reservation and the forward, not by the target's driver after them.
	// An empty runtime is the target's default, checked there. A create
	// with the confidential field had its command checked above
	// (models.NormalizeConfidentialCreate).
	if err := models.ValidateFirecrackerCommand(req.Runtime, req.TemplateID, req.ContainerCommand); err != nil {
		writeMsg(w, http.StatusBadRequest, err.Error())
		return Decision{}, false
	}
	// A firecracker-nitro create without the field goes only to a node in
	// direct mode, whose guest starts no command: one with a command would
	// answer 201 and never run it, so it is refused here, with its code.
	if err := models.RefuseNitroDirectCommand(&req); err != nil {
		writeError(w, http.StatusBadRequest, models.ErrorCodeContainerCommandUnsupported, err.Error())
		return Decision{}, false
	}
	// Publish the normalized spec on the wire before any forward so the
	// target acts on the same request the router placed.
	if opts.SyncBody {
		normalized, err := json.Marshal(req)
		if err != nil {
			writeMsg(w, http.StatusInternalServerError, "cluster: normalize create body: "+err.Error())
			return Decision{}, false
		}
		r.Body = io.NopCloser(bytes.NewReader(normalized))
		r.ContentLength = int64(len(normalized))
	}
	if snapshotHome != "" || service.ImageRequiresLocalPlacement(req) {
		requiredNodeID, nodeBound := docker.BuiltImagePlacementNode(req.Image)
		if snapshotHome != "" {
			requiredNodeID, nodeBound = snapshotHome, true
		}
		if clusterCreateSelfCanOwnSandbox(c) && (!nodeBound || requiredNodeID == c.SelfNodeID()) {
			if c.IsNodeDrained(c.SelfNodeID()) {
				writeMsg(w, http.StatusServiceUnavailable, cluster.ErrNoPlacementTarget.Error())
				return Decision{}, false
			}
			return Decision{}, true
		}
		placementReq := placementRequest(svc, req)
		if snapshotHome != "" {
			// The snapshot's image is only on its home: a home that is gone
			// fails as ErrArtifactNodeUnavailable below, like a built image's.
			placementReq.RequiredNodeID = snapshotHome
		}
		target, err := c.SelectPlacement(placementReq)
		if err != nil {
			err = svc.ExplainRuntimeRefusal(req.Runtime, err)
			if writeNoEgressGateway(w, err, writeError) || writePlacementUnsatisfiable(w, err, writeError) {
				return Decision{}, false
			}
			if errors.Is(err, cluster.ErrArtifactNodeUnavailable) {
				// The artifact went with its node; no Retry-After, the client
				// must re-create it (re-upload the bundle / rebuild the image).
				writeError(w, http.StatusServiceUnavailable, models.ErrorCodeArtifactNodeUnavailable, err.Error())
				return Decision{}, false
			}
			if errors.Is(err, cluster.ErrNoPlacementTarget) || errors.Is(err, cluster.ErrInvalidTopology) {
				if errors.Is(err, cluster.ErrInvalidTopology) {
					w.Header().Set("Retry-After", "300")
				} else {
					w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
				}
				writeMsg(w, http.StatusServiceUnavailable, err.Error())
				return Decision{}, false
			}
			if writeOrchestratorUnreachable(w, err, writeError, opts.Logger) {
				return Decision{}, false
			}
			writeMsg(w, http.StatusInternalServerError, "placement: "+err.Error())
			return Decision{}, false
		}
		if target.IsSelf {
			if c.IsNodeDrained(c.SelfNodeID()) {
				writeMsg(w, http.StatusServiceUnavailable, cluster.ErrNoPlacementTarget.Error())
				return Decision{}, false
			}
			return Decision{}, true
		}
		if target.APIURL == "" && target.InternalURL == "" {
			writeMsg(w, http.StatusServiceUnavailable, cluster.ErrNoPlacementTarget.Error())
			return Decision{}, false
		}
		if opts.Logger != nil && snapshotHome != "" {
			opts.Logger.Info("cluster create: forwarding snapshot image to the node holding the snapshot",
				"image", req.Image, "target", target.NodeID)
		} else if opts.Logger != nil && strings.HasPrefix(strings.TrimSpace(req.Image), docker.BuiltImageNamespace+"/") {
			opts.Logger.Info("cluster create: forwarding built local image to selected worker",
				"image", req.Image, "target", target.NodeID)
		}
		if opts.AfterReserve != nil && len(req.CustomDomains) > 0 {
			// The answer names no node (tenants never see node names); the
			// log does.
			if opts.Logger != nil {
				opts.Logger.Info("cluster create: custom_domains refused: the image is held by one node",
					"image", req.Image, "target", target.NodeID)
			}
			writeMsg(w, http.StatusBadRequest, "custom_domains: this create's image is held by one node, which creates it "+
				"without a reservation to bind the domains to: create the sandbox, then add each domain")
			return Decision{}, false
		}
		r.Header.Set(HeaderTarget, target.NodeID)
		r.Header.Del(HeaderID)
		forwardWithVolumeRows(w, r, svc, req, writeError, func(fw http.ResponseWriter) {
			c.ForwardHTTP(cluster.Endpoint{NodeID: target.NodeID, InternalURL: target.InternalURL, APIURL: target.APIURL}, fw, r)
		})
		return Decision{}, false
	}

	// Resolve the id before placement: the control plane needs it to pick the
	// seal recipients on its side, which is what keeps a create's answer
	// bounded instead of O(fleet) (one Member per eligible worker).
	sandboxID := strings.TrimSpace(opts.PreferredSandboxID)
	if sandboxID == "" {
		generated, genErr := svc.NewSandboxID()
		if genErr != nil {
			writeMsg(w, http.StatusInternalServerError, "cluster: generate sandbox id: "+genErr.Error())
			return Decision{}, false
		}
		sandboxID = generated
	}
	recipientBackups := 0
	if svc.WantsSecretRecipientFanout(req) {
		recipientBackups = svc.SecretRecipientBackupCount()
	}
	// cluster_place and cluster_reserve: the two router steps before any
	// create;dur starts (plan PR #1000 item L1). Boot-path (pr-review §2):
	// three timer reads per cluster create, no other work.
	placeStart := time.Now()
	target, recipients, err := c.SelectPlacementForCreate(placementRequest(svc, req), sandboxID, recipientBackups)
	placeDur := time.Since(placeStart)
	if err != nil {
		// A runtime no worker offers is refused as before, and the refusal
		// names the runtimes that are offered (§11, R18). Refusal path only.
		err = svc.ExplainRuntimeRefusal(req.Runtime, err)
		if writeNoEgressGateway(w, err, writeError) || writePlacementUnsatisfiable(w, err, writeError) {
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrArtifactNodeUnavailable) {
			// A node-bound js-bundle whose worker is gone: the client must
			// re-upload, so no Retry-After — waiting changes nothing.
			writeError(w, http.StatusServiceUnavailable, models.ErrorCodeArtifactNodeUnavailable, err.Error())
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrNoPlacementTarget) || errors.Is(err, cluster.ErrInvalidTopology) {
			if errors.Is(err, cluster.ErrInvalidTopology) {
				w.Header().Set("Retry-After", "300")
			} else {
				w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
			}
			writeMsg(w, http.StatusServiceUnavailable, err.Error())
			return Decision{}, false
		}
		if writeOrchestratorUnreachable(w, err, writeError, opts.Logger) {
			return Decision{}, false
		}
		writeMsg(w, http.StatusInternalServerError, "placement: "+err.Error())
		return Decision{}, false
	}
	// Names are unique per owner: the reservation claims the caller's
	// owner-qualified key (internal/cluster/name_key.go). The owner comes
	// from the request, the same owner the reservation records below. The
	// promote re-qualifies idempotently.
	redacted := service.RedactClusterSecrets(req)
	redacted.Name = cluster.QualifiedSandboxName(service.OwnerRefForCreate(r.Context()), redacted.Name)
	// The reservation names its owner even for a facade, whose handle used
	// to stay untenanted until the promote: the leader counts a team's
	// quota from the rows, and a reservation without its owner would let
	// two facade creates both pass for the team's last slot (plan item P2).
	reserveOwner := strings.TrimSpace(opts.OwnerRef)
	if reserveOwner == "" {
		reserveOwner = service.OwnerRefForCreate(r.Context())
	}
	reserveSecrets := cluster.PlacementSecrets{Recipients: recipients, OwnerRef: reserveOwner}
	if opts.AfterReserve != nil {
		// Minted here rather than by ReserveOnTarget so AfterReserve can
		// name the reservation's incarnation, which this node's copy of
		// the FSM may not show yet.
		inc, err := cluster.MintIncarnationID()
		if err != nil {
			writeMsg(w, http.StatusInternalServerError, "cluster: mint incarnation: "+err.Error())
			return Decision{}, false
		}
		reserveSecrets.IncarnationID = inc
	}
	commitCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	reserveStart := time.Now()
	err = c.ReserveOnTarget(commitCtx, sandboxID, target, &redacted, reserveSecrets, ReservationTTL)
	cancel()
	stages := []reserveStage{{"cluster_place", placeDur}, {"cluster_reserve", time.Since(reserveStart)}}
	if err != nil {
		// A keyed retry that finds its id reserved goes to the reservation's
		// node, which replays the sandbox, or holds the retry until the create
		// running there settles and then replays it (service create_lease.go).
		// The FSM answers a re-reserve of an unexpired reservation for the
		// same target with ErrIncarnationConflict, since every ReserveOnTarget
		// mints a fresh incarnation, and another target with
		// ErrReservationConflict: both mean "this id's create is pending".
		// The first used to fall through to a bare 503 the SDK gave up on
		// while the create it was retrying was still running.
		if opts.PreferredSandboxID != "" && (errors.Is(err, cluster.ErrReservationConflict) || errors.Is(err, cluster.ErrIncarnationConflict)) {
			service.RecordFacadeIdempotencyConflict(opts.metric("reservation"))
			// The verdict came from the leader, which holds the reservation.
			// On a raft voter the owner read below is this node's own FSM
			// copy, which can trail the leader by an apply, so give it a
			// moment to show the reservation (UC-367 on cluster-3-mixed: a
			// voter ingress read no owner yet and answered 409).
			awaitOwner(r.Context(), c, sandboxID, ownerCatchUpWait)
			handled, local := routeExistingPlacement(w, r, c, sandboxID, writeError, opts.Logger)
			if local {
				return Decision{ReservationID: sandboxID}, true
			}
			if handled {
				return Decision{}, false
			}
			// Still no owner: the same key's create settled between the
			// reserve and the read (it failed, or its reservation expired),
			// or this node's copy is further behind. Either way the next
			// retry of this key replays or reserves afresh; a 409 would
			// tell the client its retry can never succeed.
			w.Header().Set("Retry-After", "1")
			writeMsg(w, http.StatusServiceUnavailable, "cluster: the sandbox's pending create settled while this retry was routed; retry")
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrNameConflict) {
			service.RecordFacadeIdempotencyConflict(opts.metric("name"))
			writeMsg(w, http.StatusConflict, "sandbox name already in use cluster-wide")
			return Decision{}, false
		}
		// The leader re-checks the rule against the target's heartbeat; a
		// refusal there is the same 409 the router would have given.
		if writePlacementUnsatisfiable(w, err, writeError) {
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrReservationConflict) {
			service.RecordFacadeIdempotencyConflict(opts.metric("reservation"))
			writeMsg(w, http.StatusConflict, "cluster: reservation conflict on sandbox id")
			return Decision{}, false
		}
		// A team at its quota: 429 with a code and no Retry-After, since
		// only a delete or a raised quota frees the room.
		if errors.Is(err, cluster.ErrTeamQuotaExceeded) {
			writeError(w, http.StatusTooManyRequests, models.ErrorCodeTeamQuotaExceeded, err.Error())
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrCreateBackpressure) {
			w.Header().Set("Retry-After", strconv.Itoa(cluster.CreateBackpressureRetryAfterSeconds))
			writeMsg(w, http.StatusTooManyRequests, err.Error())
			return Decision{}, false
		}
		if errors.Is(err, cluster.ErrCapacityExceeded) || errors.Is(err, cluster.ErrNoPlacementTarget) {
			w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
			writeMsg(w, http.StatusServiceUnavailable, err.Error())
			return Decision{}, false
		}
		// Oversized specs are a caller problem, not a cluster problem: the
		// recovery payload rides inline in the raft entry and has a hard size
		// cap with no fallback delivery path.
		if errors.Is(err, cluster.ErrRecoveryPayloadTooLarge) {
			writeMsg(w, http.StatusBadRequest, "sandbox spec too large to replicate across the cluster: "+err.Error())
			return Decision{}, false
		}
		// A reserve whose call between nodes failed, whether it never
		// reached the other node or its answer was lost, or whose deadline
		// ended during one, is a 503 with Retry-After, ahead of the API
		// table (which answers a lost reply with a 502 or a 504): no create
		// has run yet, and a reservation the call may have written expires
		// by its TTL, or is the one a retry with the same id refreshes.
		// Any other error the API table knows (a leader change, a cluster
		// TLS failure, ...) gets that table's answer, as on every other
		// route: its status, Retry-After and fixed words. Those words
		// matter here: a leader-forward error names the leader's internal
		// address, and a TLS one the certificate's host names.
		if WritePeerCallFailure(w, err, "reserve placement", writeError, opts.Logger) ||
			WriteClassifiedError(w, err, writeError, opts.Logger) {
			return Decision{}, false
		}
		writeReserveFailed(w, writeMsg, opts.Logger, sandboxID, err)
		return Decision{}, false
	}
	r.Header.Set(HeaderTarget, target.NodeID)
	r.Header.Set(HeaderID, sandboxID)
	var after *http.Request
	if opts.AfterReserve != nil {
		next, ok := opts.AfterReserve(w, r, sandboxID, reserveSecrets.IncarnationID)
		if !ok {
			cancelReservation(context.WithoutCancel(r.Context()), c, opts.Logger, sandboxID)
			return Decision{}, false
		}
		r, after = next, next
	}
	if target.IsSelf {
		service.RecordCreateReservationState("reserve_local")
		return Decision{ReservationID: sandboxID, request: after, reserveStages: stages}, true
	}
	service.RecordCreateReservationState("reserve_remote")
	if !forwardWithVolumeRows(w, r, svc, req, writeError, func(fw http.ResponseWriter) {
		forwardReservedCreate(fw, r, c, cluster.Endpoint{NodeID: target.NodeID, InternalURL: target.InternalURL, APIURL: target.APIURL},
			sandboxID, opts.PreferredSandboxID == "", opts.Logger, stages)
	}) {
		cancelReservation(context.WithoutCancel(r.Context()), c, opts.Logger, sandboxID)
	}
	return Decision{}, false
}

// onceServerForwarder is a worker's or gateway's way to a server
// (cluster.Agent): ForwardToServerOnce for a create that may not run twice,
// ForwardToServer for a keyed one, which replays on a retry.
type onceServerForwarder interface {
	ForwardToServer(http.ResponseWriter, *http.Request)
	ForwardToServerOnce(http.ResponseWriter, *http.Request)
}

// sendCreateToServer sends r, with the caller's own credential, to a
// server. A call that carries none is refused here, never sent as this
// node.
func sendCreateToServer(w http.ResponseWriter, r *http.Request, c cluster.Client, writeMsg func(http.ResponseWriter, int, string)) {
	scheme, cred, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	bearer := strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(cred) != ""
	if !bearer && strings.TrimSpace(r.Header.Get("X-API-KEY")) == "" {
		writeMsg(w, http.StatusBadRequest, "this node sends a create that names a platform volume on to a server with your own credential, and the call carries none: send it with your API key, or to a server")
		return
	}
	fw, ok := c.(onceServerForwarder)
	if !ok {
		writeMsg(w, http.StatusServiceUnavailable, cluster.ErrNoServerForward.Error())
		return
	}
	if strings.TrimSpace(r.Header.Get(HeaderIdempotencyKey)) != "" {
		fw.ForwardToServer(w, r)
		return
	}
	fw.ForwardToServerOnce(w, r)
}

// writeOrchestratorUnreachable answers a create step that needed the
// control cell while this remote-mode node cannot reach it: 503
// orchestrator_unreachable with Retry-After, not the 500 an unknown
// placement error gets. Nothing was reserved, so a retry is safe.
func writeOrchestratorUnreachable(w http.ResponseWriter, err error, writeError ErrorWriter, logger *slog.Logger) bool {
	return errors.Is(err, cluster.ErrOrchestratorUnreachable) && WriteClassifiedError(w, err, writeError, logger)
}

// WriteClassifiedError answers err with apihttp.Classify's answer when the
// table knows it, and reports whether it did. An error that only reaches
// Classify's catch-all is left to the caller, which keeps its own answer
// (a create path's 503, not the catch-all's 400).
func WriteClassifiedError(w http.ResponseWriter, err error, writeError ErrorWriter, logger *slog.Logger) bool {
	cl := apihttp.Classify(err)
	if cl.Kind == apihttp.ErrKindUnclassified {
		return false
	}
	cl.Apply(logger, err)
	cl.SetRetryAfter(w)
	writeError(w, cl.Status, cl.Code, cl.Message)
	return true
}

// WritePeerCallFailure answers a create step (what: "reserve placement",
// "placement commit", "secret seal") that failed in a call between cluster
// nodes (cluster.DoPeer's ErrPeerUnavailable or ErrPeerReplyLost), or
// whose deadline ended during one or during a Raft apply on this node, and
// reports whether it did. It logs the whole error and sends fixed words
// with a short Retry-After: the next try can reach a healthy leader. The
// reserve calls it first, as nothing has run yet. The steps after the local
// create call it after the API table, which answers a lost reply with a
// 502 or a 504, so here they meet only a deadline on this node, after the
// local create is rolled back.
func WritePeerCallFailure(w http.ResponseWriter, err error, what string, writeError ErrorWriter, logger *slog.Logger) bool {
	if !errors.Is(err, cluster.ErrPeerUnavailable) && !errors.Is(err, cluster.ErrPeerReplyLost) && !errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, cluster.ErrOrchestratorUnreachable) {
		// A cut link wraps the failed dial: WriteClassifiedError answers it
		// with its code (orchestrator_unreachable).
		return false
	}
	if logger != nil {
		logger.Warn("cluster create: a call between cluster nodes failed", "step", what, "error", err)
	}
	w.Header().Set("Retry-After", strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds))
	writeError(w, http.StatusServiceUnavailable, "", "cluster: "+what+" failed: a call between cluster nodes failed; retry shortly")
	return true
}

// reserveFailedLog spaces out writeReserveFailed's lines: a caller can send
// creates as fast as it likes, and a reserve that fails the same way for
// each would otherwise leave one line per create.
var reserveFailedLog apihttp.LogLimiter

// reserveFailedMessage answers a reserve whose error no table knows.
const reserveFailedMessage = "cluster: reserve placement failed; retry shortly"

// writeReserveFailed answers a reserve that failed with an error neither
// WritePeerCallFailure nor the API table knows: a 503 with no Retry-After,
// as before, now in fixed words. Tenants never see node names, and an
// error no table knows can carry one (a new cluster error, a leader's own
// text), so the answer no longer quotes it. The sandbox id and the whole
// error go to this node's log.
func writeReserveFailed(w http.ResponseWriter, writeMsg func(http.ResponseWriter, int, string), logger *slog.Logger, sandboxID string, err error) {
	reserveFailedLog.Warn(logger, sandboxID, "cluster create: reserve placement failed", "sandbox_id", sandboxID, "error", err)
	writeMsg(w, http.StatusServiceUnavailable, reserveFailedMessage)
}

// forwardWithVolumeRows runs forward, the create's send to another node,
// after this server made the rows the create's platform volumes need, and
// removes the rows it made if that node refuses or fails the create. ok is
// false when it answered an error and forward did not run.
func forwardWithVolumeRows(w http.ResponseWriter, r *http.Request, svc *service.Service, req models.CreateSandboxRequest, writeError ErrorWriter, forward func(http.ResponseWriter)) bool {
	undo, err := svc.MakeCreateVolumeRows(r.Context(), req)
	if err != nil {
		cl := apihttp.Classify(err)
		cl.SetRetryAfter(w)
		writeError(w, cl.Status, cl.Code, cl.Message)
		return false
	}
	if undo == nil {
		forward(w)
		return true
	}
	answer := &answerStatus{ResponseWriter: w}
	forward(answer)
	if answer.refused() {
		undo()
	}
	return true
}

// answerStatus records the status a forwarded create was answered with,
// as set by WriteHeader. A body with no WriteHeader is the implicit 200 and
// leaves status 0, which keeps the rows as no answer does: only an error
// answer undoes them. The body goes straight to the embedded writer;
// nothing here reads or copies it.
type answerStatus struct {
	http.ResponseWriter
	status int
}

func (a *answerStatus) WriteHeader(code int) {
	if a.status == 0 {
		a.status = code
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *answerStatus) Flush() {
	if f, ok := a.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// refused reports a definite failure: the node answered the create with an
// error (a 4xx, or a 5xx such as 500 or 501, after which it rolled the
// create back). No answer, or 502 to 504, is unknown: the create may have
// landed, or not reached the node at all. Status 0 is no answer or the
// implicit 200.
func (a *answerStatus) refused() bool {
	switch a.status {
	case 0, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return false
	}
	return a.status >= 400
}

// snapshotTagHome returns the node a create is forwarded to because its image
// is a snapshot's committed tag (docker.SnapshotImageTagForOwner) held by
// another node. The tag exists only in that node's image store, and only that
// node's catalogue row says who may start it, so the home node runs the whole
// create, ownership checks included; this lookup routes and never authorizes.
//
// "" keeps today's path: the image is not a snapshot tag; the caller also named
// the pushed registry copy, which any node can start; this node holds the
// snapshot, whatever the index says; or no home is registered (single-node,
// the Noop client, or a home that left the cluster and took the snapshot with
// it). The local catalogue is read first so a create on the home node never
// waits on the index, which on an agent-role node is a control-plane call.
func snapshotTagHome(ctx context.Context, svc *service.Service, c cluster.Client, req models.CreateSandboxRequest) (string, error) {
	if !service.ImageRequiresLocalPlacement(req) || !docker.IsSnapshotImageRef(req.Image) {
		return "", nil
	}
	held, err := svc.HoldsCommittedSnapshotImage(ctx, req.Image)
	if err != nil || held {
		// A catalogue read error is NormalizeCreateImageDistribution's to
		// report: it makes the same read next.
		return "", nil
	}
	node, ok, err := c.SnapshotHomeNode(ctx, cluster.SnapshotImageHomeKey(req.Image))
	if err != nil {
		return "", err
	}
	if !ok || node == c.SelfNodeID() {
		return "", nil
	}
	return node, nil
}

// snapshotNameHome returns the node a create is sent to because its image
// names a snapshot whose image exists only on that node: the snapshot's push
// to the registry has not landed (pending, running or failing), or the
// cluster does not push snapshots. This node would build the registry ref and
// place the create anywhere, and the target would fail to pull a copy that is
// not there (UC-459: the pull ran 170 ms before the push finished). The home
// resolves the name through its own row, with the caller's token. Once the
// push lands the home drops the key and creates by name spread again.
//
// "" keeps today's path: the image is not a bare name; this node holds a
// snapshot of that name (it resolves the name itself); the caller named a
// registry copy; no local-only key is registered (pushed, or made before the
// key existed); the key names this node; or the read failed. Most bare names
// are plain images, so a failed read must not fail their creates.
func snapshotNameHome(ctx context.Context, svc *service.Service, c cluster.Client, req models.CreateSandboxRequest) string {
	if service.ImageRequiresLocalPlacement(req) || !service.IsBareSnapshotName(req.Image) {
		return ""
	}
	if dist := req.ImageDistribution(); dist.Mode == models.ImageDistributionAOCR && strings.TrimSpace(dist.RegistryRef) != "" {
		return ""
	}
	if held, err := svc.HoldsSnapshotNamed(ctx, req.Image); err != nil || held {
		return ""
	}
	node, ok, err := c.SnapshotHomeNode(ctx, cluster.SnapshotLocalOnlyKey(service.OwnerRefForCreate(ctx), strings.TrimSpace(req.Image)))
	if err != nil || !ok || node == c.SelfNodeID() {
		return ""
	}
	return node
}

// forwardReservedCreate forwards a create this router just reserved and, when
// the target refuses it with a 4xx, releases the reservation before the
// refusal reaches the client.
//
// A 4xx other than 409 means the target never made the sandbox: it refused
// the request (validation, an auth 401 on a worker whose token mirror is one
// poll behind, a stale target's 421, a rate limit) or failed the create and
// retracted it. Keeping the reservation until ReservationTTL then only turns
// the client's corrected retry into "409 sandbox name already in use
// cluster-wide" for two minutes. The target already cancels after a failed
// create leg; this also covers the refusals that never reach its create, and
// is a no-op when the target cancelled first. The refusal is held until the
// cancel commits, so a retry sent the moment the client reads the 4xx cannot
// race it. A 409 is excluded and keeps today's behavior (see
// rejectionHold.rejected).
//
// An Idempotency-Key id is shared by every replay of the key, and a replay
// routes to the standing reservation (routeExistingPlacement) and may be
// creating under it on the target right now. Its reservation is released
// only on a refusal of the request itself (rejectionHold.refusedForEveryReplay),
// which that replay, carrying the same request, would have met too before its
// create began; a refusal of this attempt alone keeps it for the replay.
// ReserveOnTarget succeeding means this request made the reservation: a
// re-reserve of a standing one fails (ErrIncarnationConflict or
// ErrReservationConflict) and never reaches here.
//
// A 5xx, a transport failure or a timeout keeps the reservation, as before:
// the target may still be creating, and cancelling under a live create would
// leave an untracked sandbox. The expiry sweep stays the safety net there.
func forwardReservedCreate(w http.ResponseWriter, r *http.Request, c cluster.Client, target cluster.Endpoint, sandboxID string, freshID bool, logger *slog.Logger, stages []reserveStage) {
	hold := &rejectionHold{ResponseWriter: w, routerStages: stages, forwardStart: time.Now()}
	defer hold.release()
	c.ForwardHTTP(target, hold, r)
	if !hold.rejected() || (!freshID && !hold.refusedForEveryReplay()) {
		return
	}
	if freshID {
		service.RecordCreateReservationState("release_rejected")
	} else {
		service.RecordCreateReservationState("release_rejected_keyed")
	}
	// WithoutCancel: a client that hangs up on the 4xx must not leave its
	// name held for two minutes.
	cancelReservation(context.WithoutCancel(r.Context()), c, logger, sandboxID)
}

// maxHeldRejectionBytes bounds the refusal body rejectionHold buffers. A
// create's 4xx is a short JSON error; a larger one is let through rather than
// held, and the release then still runs, only not ahead of the client.
const maxHeldRejectionBytes = 64 << 10

// rejectionHold passes a forwarded response through untouched unless its
// status is a refusal (rejected), in which case it holds the status and body
// until release.
type rejectionHold struct {
	http.ResponseWriter
	status int
	held   bool
	body   bytes.Buffer

	// routerStages and forwardStart are the router's side of the create's
	// Server-Timing; addRouterTiming writes them onto the response.
	routerStages []reserveStage
	forwardStart time.Time
}

func (h *rejectionHold) WriteHeader(status int) {
	if status < http.StatusOK {
		// 1xx informational responses precede the final one.
		h.ResponseWriter.WriteHeader(status)
		return
	}
	if h.status != 0 {
		return
	}
	h.addRouterTiming()
	h.status = status
	if h.rejected() {
		h.held = true
		return
	}
	h.ResponseWriter.WriteHeader(status)
}

func (h *rejectionHold) Write(p []byte) (int, error) {
	if h.status == 0 {
		h.WriteHeader(http.StatusOK)
	}
	if !h.held {
		return h.ResponseWriter.Write(p)
	}
	if h.body.Len()+len(p) > maxHeldRejectionBytes {
		h.release()
		return h.ResponseWriter.Write(p)
	}
	return h.body.Write(p)
}

// addRouterTiming appends the router's stages (cluster_place,
// cluster_reserve, and cluster_forward: the forwarded round trip as the
// router saw it, the target's create;dur included) to the target's
// Server-Timing. The reverse proxy has copied the target's headers by the
// time it writes the status, and the result is set as ONE header line: a
// reader that takes only the first Server-Timing value (Header.Get) then
// still sees create;dur and the router's stages together.
func (h *rejectionHold) addRouterTiming() {
	if len(h.routerStages) == 0 {
		return
	}
	timing := &createtiming.CreateTiming{}
	for _, st := range h.routerStages {
		timing.RecordStage(st.name, st.d)
	}
	timing.RecordStage("cluster_forward", time.Since(h.forwardStart))
	header := h.Header()
	parts := header.Values("Server-Timing")
	for _, st := range timing.Stages() {
		parts = append(parts, createtiming.FormatStage(st))
	}
	header.Set("Server-Timing", strings.Join(parts, ", "))
}

// Flush forwards a proxy flush, except while a refusal is held.
func (h *rejectionHold) Flush() {
	if h.held {
		return
	}
	if f, ok := h.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (h *rejectionHold) Unwrap() http.ResponseWriter { return h.ResponseWriter }

// rejected reports a 4xx other than 409. A target's 409 can follow a create
// that succeeded: the promote lost a name race (OverlapPhasePromote) and, if
// retractFailedPromote's destroy then failed, the sandbox is still live under
// the Reserved row. Cancelling that row is the "local sandbox outlives its
// reservation" case retractReservedCreate refuses to cause, since ownership
// replay would resurrect it. A real name conflict is a legitimate 409 anyway,
// so a 409 keeps today's behavior.
func (h *rejectionHold) rejected() bool {
	return h.status >= http.StatusBadRequest && h.status < http.StatusInternalServerError &&
		h.status != http.StatusConflict
}

// refusedForEveryReplay reports a refusal of the request itself, which every
// replay of an Idempotency-Key carrying the same request meets too, so none
// can be creating under the reservation. A refusal of this attempt alone is
// not one: 401 (a worker whose token mirror is a poll behind), 407, 408 and
// 425 (timing), 421 (a stale target) and 429 (a rate limit) — the SDK
// retries those with the same key, and the retry needs the reservation. Nor
// is 422 idempotency_key_reused: the key's reservation is then the create
// of the request that used it first, which the target is running.
func (h *rejectionHold) refusedForEveryReplay() bool {
	if !h.rejected() {
		return false
	}
	switch h.status {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired, http.StatusRequestTimeout,
		http.StatusMisdirectedRequest, http.StatusUnprocessableEntity, http.StatusTooEarly,
		http.StatusTooManyRequests:
		return false
	}
	return true
}

// release sends a held refusal. Safe to call more than once.
func (h *rejectionHold) release() {
	if !h.held {
		return
	}
	h.held = false
	h.ResponseWriter.WriteHeader(h.status)
	_, _ = h.ResponseWriter.Write(h.body.Bytes())
	h.body.Reset()
}

// ownerCatchUpWait bounds how long a keyed reservation conflict waits for this
// node's FSM copy to show the reservation the leader just reported. An apply
// reaches a voter's copy within a heartbeat or two; a variable so tests can
// shorten it.
var ownerCatchUpWait = 2 * time.Second

// awaitOwner returns once sandboxID has an owner in this node's view, or the
// budget or ctx runs out. It backs off from 10ms to 200ms between reads: on a
// non-voter OwnerOf is a control-plane request, and its first read already
// sees the leader's state.
func awaitOwner(ctx context.Context, c cluster.Client, sandboxID string, budget time.Duration) {
	deadline := time.Now().Add(budget)
	pause := 10 * time.Millisecond
	for {
		if _, err := c.OwnerOf(sandboxID); err == nil {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return
		}
		if pause > remaining {
			pause = remaining
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if pause *= 2; pause > 200*time.Millisecond {
			pause = 200 * time.Millisecond
		}
	}
}

func routeExistingPlacement(w http.ResponseWriter, r *http.Request, c cluster.Client, sandboxID string, writeError ErrorWriter, logger *slog.Logger) (handled bool, local bool) {
	writeMsg := func(w http.ResponseWriter, status int, message string) {
		writeError(w, status, "", message)
	}
	owner, err := c.OwnerOf(sandboxID)
	if err != nil {
		return false, false
	}
	r.Header.Set(HeaderTarget, owner.NodeID)
	r.Header.Set(HeaderID, sandboxID)
	if owner.IsSelf {
		return false, true
	}
	if owner.APIURL == "" && owner.InternalURL == "" {
		clusterroute.WriteOwnerAddressUnknown(w, writeMsg, logger, sandboxID, owner.NodeID)
		return true, false
	}
	c.ForwardHTTP(cluster.Endpoint{NodeID: owner.NodeID, InternalURL: owner.InternalURL, APIURL: owner.APIURL}, w, r)
	return true, false
}

type CreateOptions struct {
	PromoteWithSpec bool
	// SandboxID is the id an UNRESERVED create uses. Prepare deliberately
	// returns no reservation for local-only images (local snapshots, mapped
	// built images), so a facade that derives a retry-stable id must not
	// pass that id as reservationID — no reservation exists under it and
	// the reserved path would refuse the create. Empty generates an id.
	SandboxID string
}

func CreateOnSelectedNode(ctx context.Context, svc *service.Service, logger *slog.Logger, req models.CreateSandboxRequest, reservationID string, opts CreateOptions) (*models.CreateSandboxResponse, error) {
	// A confidential node refuses a create that would hand the guest a
	// secret in the clear, or ask it to stop: here, before the secrets are
	// sealed and sent to peers, not only in the local create after.
	if err := svc.RefuseConfidentialCreate(req); err != nil {
		return nil, err
	}
	if err := svc.NormalizeOwnerCreate(ctx, &req, time.Now().UTC()); err != nil {
		return nil, err
	}
	c := svc.Cluster()

	// Reserved path: overlap CreateSandboxWithID with the secrets seal, then
	// promote after both legs join (the row must stay Reserved during the
	// create — see OverlapCreateAndPromote, which also resolves platform
	// volumes for the promoted spec without stripping them from the create)
	// (plans/warm-create-latency-tier1.5-seal-promote-overlap.md).
	if reservationID != "" {
		service.RecordCreateReservationState("promote_local")
		return OverlapCreateAndPromote(ctx, svc, logger, req, reservationID, OverlapOptions{
			PromoteWithSpec: opts.PromoteWithSpec,
		})
	}

	service.RecordCreateReservationState("self_local")
	// An id the caller names (an Idempotency-Key, a Runloop request id) holds
	// its create lease (service create_lease.go) across the create AND the
	// seal and promote below, so a retry arriving meanwhile waits for all
	// three, then replays (resp.Replayed) or, after a rollback, creates
	// afresh. A replay is never sealed, promoted or rolled back again. A
	// generated id needs no lease.
	id := strings.TrimSpace(opts.SandboxID)
	ctx, release, err := svc.BeginSandboxCreate(ctx, id, req.CreateRequestDigests)
	if err != nil {
		return nil, err
	}
	defer release()
	// The create stays marked as running through the seal and promote, so
	// the reconcile pass cannot place it unmarked in between (CreateHold).
	ctx, hold := service.WithCreateHold(ctx)
	defer hold.Release()
	if err := svc.RefuseLocalOnlyCreateWhilePaused(ctx, id); err != nil {
		return nil, err
	}
	var resp *models.CreateSandboxResponse
	if id != "" {
		resp, err = svc.CreateSandboxWithID(ctx, req, id)
	} else {
		resp, err = svc.CreateSandbox(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	if c == nil || resp.Replayed {
		// No cluster client (embedded/test wiring): nothing to seal or
		// promote, the same as OverlapCreateAndPromote's nil-cluster leg.
		// A replay was sealed and promoted by the create that made it, and
		// is never this request's to roll back.
		return resp, nil
	}
	if err := svc.ResolvePlatformVolumesForReplication(ctx, &req); err != nil {
		RollbackLocalCreate(context.Background(), svc, logger, resp.Sandbox.ID)
		return nil, err
	}

	commitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	secrets, sealErr := svc.SealAndDistribute(commitCtx, resp.Sandbox.ID, req, svc.SecretRecipientsForSeal(resp.Sandbox.ID))
	if sealErr != nil {
		RollbackLocalCreate(context.Background(), svc, logger, resp.Sandbox.ID)
		return nil, sealErr
	}
	if secrets.IncarnationID == "" {
		secrets.IncarnationID = resp.Sandbox.AuditIncarnationID
	}
	secrets.OwnerRef = resp.Sandbox.OwnerRef
	redacted := service.RedactClusterSecrets(req)
	SetRanRuntime(&redacted, resp)
	// No reservation came first, so the promote is this create's team-quota
	// admission: the leader checks it like a reservation (plan item P2).
	if promoteErr := c.RecordPlacement(cluster.WithTeamQuotaAdmission(commitCtx), resp.Sandbox.ID, &redacted, secrets); promoteErr != nil {
		RollbackLocalCreate(context.Background(), svc, logger, resp.Sandbox.ID)
		return nil, promoteErr
	}
	return resp, nil
}

// SetRanRuntime writes into a spec about to be promoted the runtime its
// create ran, when the create named none: the default this node filled in.
// The replicated spec then says what runs, so a failover, a move or an
// evacuation replays that runtime on a node that offers it, instead of
// whatever default the next node has (which could be a weaker wall). A
// spec that names a runtime, or a create with no answer, is left as it is.
// In memory only; the forwarded body was never changed (pr-review §7).
func SetRanRuntime(spec *models.CreateSandboxRequest, resp *models.CreateSandboxResponse) {
	if spec == nil || resp == nil || strings.TrimSpace(spec.Runtime) != "" {
		return
	}
	spec.Runtime = resp.Sandbox.Runtime
}

func CancelReservationBestEffort(ctx context.Context, svc *service.Service, logger *slog.Logger, sandboxID string) {
	if svc == nil || sandboxID == "" {
		return
	}
	c := svc.Cluster()
	if c == nil {
		return
	}
	cancelReservation(ctx, c, logger, sandboxID)
}

// writeNoEgressGateway answers a gateway-mode create that no node with a
// ready egress gateway could take (plans/egress-domain-filtering.md CEO D20):
// 503 with a code and Retry-After, since a gateway coming back re-advertises
// within seconds. Reports whether it wrote.
func writeNoEgressGateway(w http.ResponseWriter, err error, writeError ErrorWriter) bool {
	if !errors.Is(err, cluster.ErrNoEgressGatewayTarget) {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
	writeError(w, http.StatusServiceUnavailable, models.ErrorCodeEgressGatewayUnavailable, err.Error())
	return true
}

// CapacityRequestFromCreate is the placement request for a create, the same
// mapping as the cluster's capacityRequestFromSpec. A create that names no
// runtime keeps Runtime empty: the node that runs it fills in its own
// default, so placement judges each node by that default, not as docker
// (internal/cluster runtimeFor). placementRequest adds the floor.
func CapacityRequestFromCreate(req models.CreateSandboxRequest) capacity.Request {
	cpu := req.CPU
	mem := req.MemoryMB
	disk := req.DiskGB
	if cpu <= 0 {
		cpu = models.DefaultCPU
	}
	if mem <= 0 {
		mem = models.DefaultMemoryMB
	}
	if disk <= 0 {
		disk = models.DefaultDiskGB
	}
	runtimeName := strings.TrimSpace(req.Runtime)
	templateID := strings.TrimSpace(req.TemplateID)
	if templateID != "" && runtimeName == "" {
		runtimeName = models.RuntimeFirecracker
	}
	out := capacity.Request{
		CPU:        cpu,
		MemoryMB:   mem,
		DiskGB:     diskGBForCapacity(disk, runtimeName, req.OverlaySizeGB),
		Runtime:    runtimeName,
		TemplateID: templateID,
		ModuleRef:  models.ModuleRefForCreate(req),
	}
	if nodeID, ok := docker.BuiltImagePlacementNode(req.Image); ok {
		out.RequiredNodeID = nodeID
	}
	if runtimeName == models.RuntimeIsolate {
		if nodeID, _, ok := models.ParseJSBundleNodeRef(out.ModuleRef); ok {
			out.RequiredNodeID = nodeID
		}
	}
	if runtimeName == models.RuntimeWasm {
		out.MemoryMB += 8
	}
	out.NeedsEgressGateway = models.RuntimeUsesEgressGateway(runtimeName) &&
		egresspolicy.NeedsGatewayWith(req.NetworkAllowOut, req.NetworkDenyOut, req.NetworkBlockAll,
			req.NetworkEgressMode == models.NetworkEgressModeLearn, len(req.EgressProfiles))
	// A KMS create on a confidential node gets STS and KMS names in its
	// policy there, which only the gateway enforces.
	out.NeedsEgressGatewayIfConfidential = models.IsFirecracker(runtimeName) && models.ConfidentialKMSNeedsGateway(&req)
	// WASM and isolate filter in their own mediators, which an older peer
	// lacks: it would store the policy and ignore it (review finding 10).
	out.NeedsMediatedEgress = models.RuntimeMediatesEgress(runtimeName) && models.CreateHasEgress(&req)
	// A confidential create goes only to a node that runs confidential
	// guests on a build that takes the field (no unknown-allow rule).
	out.NeedsConfidential, out.ConfidentialProfile = req.ConfidentialPlacement()
	out.NeedsSealedEnv = req.SealedEnvPlacement()
	// And to a node with the env key its sealed env was sealed to.
	out.SealedEnvKey = capacity.ConfidentialEnvKeyFingerprint(req.SealedEnvKeyARN())
	if req.GPUs != nil {
		want := req.GPUs.Count
		if want <= 0 {
			want = 1
		}
		out.GPUs = want
		out.GPUVendor = string(req.GPUs.Vendor)
	}
	out.Labels = req.Placement.RequiredLabels()
	return out
}

// placementRequest is CapacityRequestFromCreate with, for a create that
// names no runtime, this node's default as the floor (DefaultRuntimeFloor):
// the create goes only to a node whose own default meets it, the one a
// single node would fill in, never a weaker wall. The forwarded body keeps
// runtime empty and the chosen node fills in its default (pr-review §7).
func placementRequest(svc *service.Service, req models.CreateSandboxRequest) capacity.Request {
	out := CapacityRequestFromCreate(req)
	if out.Runtime == "" {
		out.DefaultRuntimeFloor = svc.DefaultRuntime()
	}
	return out
}

// writePlacementUnsatisfiable answers a create whose placement rule no node
// satisfies: 409 with a code and no Retry-After, since waiting does not give
// a node a label (plans/placement-rules.md P1.4). A confidential create no
// node can take is answered the same way, with its own code. Reports
// whether it wrote.
func writePlacementUnsatisfiable(w http.ResponseWriter, err error, writeError ErrorWriter) bool {
	switch {
	case errors.Is(err, cluster.ErrPlacementUnsatisfiable):
		writeError(w, http.StatusConflict, models.ErrorCodePlacementUnsatisfiable, err.Error())
	case errors.Is(err, cluster.ErrConfidentialUnavailable):
		writeError(w, http.StatusConflict, models.ErrorCodeConfidentialUnavailable, err.Error())
	// A create that names no runtime, bound to one node (a built image, a
	// snapshot only it holds) whose default is weaker than this node's:
	// waiting does not change it, and the message says which runtime to
	// name to run there.
	case errors.Is(err, models.ErrDefaultRuntimeTooWeak):
		writeError(w, http.StatusConflict, models.ErrorCodeDefaultRuntimeTooWeak, err.Error())
	default:
		return false
	}
	return true
}

// writeConfidentialCreateError answers a confidential create the field's
// own checks refused (models.NormalizeConfidentialCreate): 409
// confidential_refused for plain env, 400 for the rest.
func writeConfidentialCreateError(w http.ResponseWriter, err error, writeError ErrorWriter) {
	if errors.Is(err, models.ErrConfidentialRefused) {
		writeError(w, http.StatusConflict, models.ErrorCodeConfidentialRefused, err.Error())
		return
	}
	writeError(w, http.StatusBadRequest, "", err.Error())
}

func diskGBForCapacity(base int, runtimeName string, overlaySizeGB int) int {
	if models.IsFirecracker(runtimeName) && overlaySizeGB > 0 {
		return base + overlaySizeGB
	}
	return base
}

func clusterCreateSelfCanOwnSandbox(c cluster.Client) bool {
	if c == nil {
		return true
	}
	selfID := c.SelfNodeID()
	for _, m := range c.Members() {
		if m.NodeID == selfID {
			return cluster.CanOwnSandboxRole(m.Role)
		}
	}
	return true
}

// RollbackLocalCreate retracts a non-reserved local create. Placement release
// is conditional on complete local destruction: retaining the row and its
// lifecycle identity is safer than creating an untracked live runtime when a
// runtime, secret, or store finalizer fails.
//
// The retained row is marked rollback-pending first, so the ownership replay
// does not place it (here there is no placement at all, so the replay would
// create one) and reconcile finishes the destroy (markRollbackPending).
func RollbackLocalCreate(ctx context.Context, svc *service.Service, logger *slog.Logger, sandboxID string) {
	if svc == nil || strings.TrimSpace(sandboxID) == "" {
		return
	}
	rbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	markRollbackPending(rbCtx, svc, logger, sandboxID)
	if err := svc.DestroySandbox(rbCtx, sandboxID); err != nil {
		if logger != nil {
			logger.Error("cluster: rollback destroy failed; retaining placement for reconciliation",
				"sandbox_id", sandboxID, "err", err)
		}
		return
	}
}

func cancelReservation(ctx context.Context, c cluster.Client, logger *slog.Logger, sandboxID string) {
	commitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.CancelReservation(commitCtx, sandboxID); err != nil && logger != nil {
		logger.Warn("cluster: cancel reservation failed", "sandbox_id", sandboxID, "err", err)
	}
}
