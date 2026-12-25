package cluster

import (
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// capacityRequestFromSpec normalizes a replicated CreateSandboxRequest into the
// capacity.Request placement scoring expects. Centralized so the failover-
// recreate paths (dead_owner.go, owner_watcher.go) and the create-time
// placement path (cluster_handler.go capacityRequestFromCreate) cannot drift —
// a recreated sandbox that requests fewer resources than the original would
// silently lose its disk/GPU/runtime gating.
//
// A spec that names no runtime keeps Runtime empty: the node that runs it
// fills in its own default, so placement judges each node by that default
// (runtimeFor), never as docker. A docker guess sent such a create only to
// runc nodes, which on a cluster of gVisor-only pools is none at all and on
// a cluster with a runc pool is a weaker wall than the operator's default.
// Every derived field below reads the same for an empty runtime as for any
// container runtime, the only kind a node's default can be.
func capacityRequestFromSpec(spec *models.CreateSandboxRequest) capacity.Request {
	if spec == nil {
		return capacity.Request{CPU: models.DefaultCPU, MemoryMB: models.DefaultMemoryMB, DiskGB: models.DefaultDiskGB}
	}
	cpu := spec.CPU
	mem := spec.MemoryMB
	disk := spec.DiskGB
	if cpu <= 0 {
		cpu = models.DefaultCPU
	}
	if mem <= 0 {
		mem = models.DefaultMemoryMB
	}
	if disk <= 0 {
		disk = models.DefaultDiskGB
	}
	runtimeName := strings.TrimSpace(spec.Runtime)
	templateID := strings.TrimSpace(spec.TemplateID)
	if templateID != "" && runtimeName == "" {
		runtimeName = models.RuntimeFirecracker
	}
	out := capacity.Request{
		CPU:        cpu,
		MemoryMB:   mem,
		DiskGB:     diskGBForCapacity(disk, runtimeName, spec.OverlaySizeGB),
		Runtime:    runtimeName,
		TemplateID: templateID,
		ModuleRef:  models.ModuleRefForCreate(*spec),
	}
	if nodeID, ok := docker.BuiltImagePlacementNode(spec.Image); ok {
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
	// A recreate of a hostname-filtered sandbox needs a gateway as much as
	// its first create did: failover must not land it on a node that can
	// only answer 501.
	out.NeedsEgressGateway = models.RuntimeUsesEgressGateway(runtimeName) &&
		egresspolicy.NeedsGatewayWith(spec.NetworkAllowOut, spec.NetworkDenyOut, spec.NetworkBlockAll,
			spec.NetworkEgressMode == models.NetworkEgressModeLearn, len(spec.EgressProfiles))
	// So does a KMS create's, and a move of one, on a confidential node.
	out.NeedsEgressGatewayIfConfidential = models.IsFirecracker(runtimeName) && models.ConfidentialKMSNeedsGateway(spec)
	// WASM and isolate filter in their own mediators, which an older peer
	// lacks: it would store the policy and ignore it (review finding 10).
	out.NeedsMediatedEgress = models.RuntimeMediatesEgress(runtimeName) && models.CreateHasEgress(spec)
	// A create that asked for a confidential sandbox goes only to a node
	// that runs confidential guests, and so does its recreate: the field
	// rides the replicated spec.
	out.NeedsConfidential, out.ConfidentialProfile = spec.ConfidentialPlacement()
	out.NeedsSealedEnv = spec.SealedEnvPlacement()
	// And to one with its box's env key, the move of one too: the box
	// rides the replicated spec.
	out.SealedEnvKey = capacity.ConfidentialEnvKeyFingerprint(spec.SealedEnvKeyARN())
	if spec.GPUs != nil {
		want := spec.GPUs.Count
		if want <= 0 {
			want = 1
		}
		out.GPUs = want
		out.GPUVendor = string(spec.GPUs.Vendor)
	}
	// The placement rule rides the replicated spec, so a failover recreate
	// filters on the same labels the first create did (P1.5).
	out.Labels = spec.Placement.RequiredLabels()
	return out
}

func diskGBForCapacity(base int, runtimeName string, overlaySizeGB int) int {
	if models.IsFirecracker(runtimeName) && overlaySizeGB > 0 {
		return base + overlaySizeGB
	}
	return base
}

// SelectPlacement chooses an owner node for a new sandbox using power-of-two-
// choices. The algorithm samples up to 2 random alive members (including self)
// and picks the one with the most CPU+memory headroom relative to the
// requested resources. This gives near-optimal load balancing without any
// global coordination — at scale it converges to within a small constant
// factor of the truly-optimal choice while costing O(1) per placement.
//
// Falls back to self if no alive members are visible yet (just-bootstrapped
// node) or if no other member can satisfy req. Self always loses ties because
// "place locally" is the existing single-node behavior; we only forward when
// a peer is genuinely better.
func (c *Cluster) SelectPlacement(req capacity.Request) (PlacementTarget, error) {
	target, _, err := c.SelectPlacementWithCandidates(req)
	return target, err
}

// SelectPlacementWithCandidates is SelectPlacement plus the filtered candidate
// slice the router uses to record the secret recipient set at reserve time
// (plans/secrets-hardening §3d-1). The target is always one of candidates.
func (c *Cluster) SelectPlacementWithCandidates(req capacity.Request) (PlacementTarget, []Member, error) {
	return c.selectPlacement(req, placementOpts{})
}

// placementOpts are placement inputs that are not part of the request.
type placementOpts struct {
	// avoidZone is the zone of the node a failover moves the sandbox off
	// (C10). Candidates there are used only when no other zone has room.
	avoidZone string
}

func (c *Cluster) selectPlacement(req capacity.Request, opts placementOpts) (PlacementTarget, []Member, error) {
	// Subtract still-in-flight reservations (router wrote opReserve but the
	// target hasn't yet promoted via opPlace, so the gossip ledger doesn't
	// reflect them) from each peer's headroom. Without this, two creates that
	// arrive between gossip ticks both pick the same "best" node and double-
	// book it. The FSM serializes opReserve through raft, so the second
	// SelectPlacement on the same leader sees the first reservation here.
	// Promoted and failed-over sandboxes the heartbeat does not show yet are
	// counted too: that window is the same double-booking one step later.
	//
	// Drained nodes are excluded from the candidate set entirely. Cheaper and
	// clearer than threading the flag through nodeFits — drain is a hard
	// admission rule (operator says "don't put more work here"), not a
	// soft-scoring penalty. Self can be drained too; that's the intended way
	// to roll a node out of rotation without restarting it.
	//
	// A deleted node is out of the gossip view within one refresh; until
	// then the deny record keeps it out of the candidates.
	//
	// A member below the active cluster version missed a finalize while it
	// was down: it stays out of placement until it is upgraded (§6.5).
	// Zero (never written) excludes nobody.
	f := placementFilter{
		c: c, req: req,
		drained:         c.fsm.drainedNodesSnapshot(),
		denied:          c.fsm.deniedNodeSet(),
		activeFV:        c.fsm.activeFVValue(),
		runcDefaultOnly: wantsRuncDefault(req) && !c.runcDefaults.noneRecently(time.Now()),
	}
	if target, candidates, ok := c.selectPlacementSampled(f, opts); ok {
		return target, candidates, nil
	}
	placementFullScans.Add(1)
	all := c.withCatalogueTemplateHolders(c.membersWithCapacity(), req.TemplateID)
	if err := LargeClusterTopologyError(all); err != nil {
		recordSchedulerDecision("invalid_topology", 0, map[string]int64{"topology": 1})
		return PlacementTarget{}, nil, err
	}
	f.pending = c.pendingLoadCovering(time.Now().Unix(), all)
	r := f.scan(all)
	if len(r.candidates) == 0 && f.runcDefaultOnly && !r.runcDefaultSeen {
		// No worker that could run it gives runc by default: one with a
		// stronger default takes it, from the same scan. Only when the
		// fleet itself has no runc worker do the next creates skip the
		// narrow pass for a while (runcDefaultMemo); when this create's own
		// rules excluded them, the fallback is this create's alone.
		if !r.runcDefaultInFleet {
			c.runcDefaults.markNone(time.Now())
		}
		r.candidates = r.stronger
	}
	if len(r.candidates) == 0 {
		recordSchedulerDecision("no_target", 0, r.rejects)
		err := noPlacementTargetError(req, r)
		c.logBoundNodeRefusal(req, r, err)
		return PlacementTarget{}, nil, err
	}
	return c.choosePlacement(f, opts, r)
}

// choosePlacement is the decision once the candidates are known: zone rules,
// then the power of two choices. Shared by the full scan and the sampled
// path (placement_sampled.go).
func (c *Cluster) choosePlacement(f placementFilter, opts placementOpts, r candidateScan) (PlacementTarget, []Member, error) {
	candidates := r.candidates
	self := PlacementTarget{NodeID: c.nodeID, APIURL: c.apiURL, DataPlaneHost: c.dataPlaneHost, InternalURL: c.internalURL, IsSelf: true}
	score := func(m Member) float64 {
		extra, byRuntime := f.pending.of(m.NodeID)
		return placementScore(m, f.req, extra, byRuntime)
	}
	// Zone rules (C10), on a pool so the full candidate set still goes back
	// for the secret recipients: off the failed zone when another has
	// room, then one zone chosen by free room.
	pool := spreadByZone(withoutZone(candidates, opts.avoidZone), score)

	// Power-of-two-choices.
	a, b := pickTwo(pool)
	winner := a
	if !sameNode(a, b) && score(b) > score(a) {
		winner = b
	}

	if winner.NodeID == c.nodeID {
		recordSchedulerDecision("self", len(candidates), r.rejects)
		return self, candidates, nil
	}
	recordSchedulerDecision("remote", len(candidates), r.rejects)
	return PlacementTarget{
		NodeID:        winner.NodeID,
		APIURL:        winner.APIURL,
		DataPlaneHost: winner.DataPlaneHost,
		InternalURL:   winner.InternalURL,
		IsSelf:        false,
	}, candidates, nil
}

// placementFilter is what one placement decision reads once and judges
// every member against.
type placementFilter struct {
	c        *Cluster
	req      capacity.Request
	pending  pendingLoad
	drained  map[string]bool
	denied   map[string]bool
	activeFV int
	// runcDefaultOnly keeps a create that names no runtime, placed under a
	// runc floor, on workers whose own default is runc (wantsRuncDefault).
	runcDefaultOnly bool
}

// wantsRuncDefault reports whether req is a create that names no runtime,
// placed under a runc floor (docker, or none), and free to go to any node.
// Any default meets that floor, but a gVisor default changes what the same
// call can do (a binaries egress rule, GPUs and checkpoint snapshots are
// refused there), so such a create goes to a worker whose own default is
// runc, the default the operator kept, and to a stronger default only when
// no worker that could run it gives runc. A create bound to one node is
// judged on that node alone.
func wantsRuncDefault(req capacity.Request) bool {
	floor := req.DefaultRuntimeFloor
	return req.Runtime == "" && req.RequiredNodeID == "" && (floor == "" || floor == models.RuntimeDocker)
}

// runcDefaultWorker reports whether a worker that reports cap gives runc to
// a create that names no runtime (its default, or an older build's docker
// guess, WorkerDefaultRuntime) and offers it.
func runcDefaultWorker(cap capacity.Snapshot) bool {
	rt, _ := runtimeFor(capacity.Request{}, cap)
	return rt == models.RuntimeDocker && offersRuntime(cap, rt)
}

// takesCreates reports whether m passes the placement checks that do not
// depend on the request, beyond the alive, role and heartbeat ones scan
// makes first: not deleted, not drained, not below the active cluster
// version. No side effects (scan counts a deleted node's hits itself).
func (f placementFilter) takesCreates(m Member) bool {
	return !f.denied[m.NodeID] && !f.drained[m.NodeID] &&
		!(f.activeFV > 0 && m.FSMOpsVersion > 0 && m.FSMOpsVersion < f.activeFV)
}

// runcDefaultMemoTTL is how long a placement remembers that the fleet has
// no worker that gives runc by default (candidateScan.runcDefaultInFleet:
// judged on the checks every create shares, never on one create's labels
// or egress, so one create cannot turn the preference off for the rest).
// Within it, a create skips the pass that looks for one, which on a
// cluster of gVisor pools would cost a full fleet scan per create; a runc
// worker that joins meanwhile waits at most this long to be preferred, and
// a create meanwhile gets a stronger default, never a weaker one.
const runcDefaultMemoTTL = 10 * time.Second

// runcDefaultMemo is when that answer goes stale, in Unix nanoseconds; the
// zero value remembers nothing.
type runcDefaultMemo struct{ until atomic.Int64 }

func (m *runcDefaultMemo) noneRecently(now time.Time) bool {
	return m != nil && now.UnixNano() < m.until.Load()
}

func (m *runcDefaultMemo) markNone(now time.Time) {
	if m != nil {
		m.until.Store(now.Add(runcDefaultMemoTTL).UnixNano())
	}
}

// candidateScan is what scan found: the members that can take the request,
// why the others could not, and what an empty result means.
type candidateScan struct {
	candidates []Member
	rejects    map[string]int64
	// requiredReachable records whether the artifact-bound node, if any, was
	// seen as a live capacity-reporting member. If it was and still produced
	// no candidate, the failure is ordinary (capacity, drain); if it was not,
	// the artifact itself is out of reach and the client must re-create it.
	requiredReachable bool
	// full records that a live, eligible worker able to run the request was
	// turned away only for room (CPU, memory, disk, live memory, or a full
	// network-slot pool). An empty candidate set with one is a cluster at
	// capacity — ErrClusterAtCapacity — not an unexplained "no target".
	full bool
	// labelMatched records that some live, role-eligible worker's last-known
	// heartbeat carries every label the rule asks for. Without one the rule
	// is unsatisfiable (409), not a capacity wait (503): no amount of waiting
	// gives a node a label its operator did not set.
	labelMatched bool
	// confidentialSeen records that some live, role-eligible worker runs
	// confidential guests on a build that takes the create field, and
	// confidentialMatched that one runs the profile asked for. Without a
	// match a confidential create is refused (409 confidential_unavailable),
	// and the two say what is missing.
	confidentialSeen    bool
	confidentialMatched bool
	// confidentialOnlySeen records that some live, role-eligible worker
	// turned a plain firecracker-nitro create away because its guests are
	// confidential (plainNitroOnConfidential), and directNitroSeen that
	// one runs the runtime in direct mode, busy, drained or stale
	// included. With the first and not the second the create is refused
	// (409 placement_unsatisfiable): it never goes to a confidential node.
	confidentialOnlySeen bool
	directNitroSeen      bool
	// profileMatched: some node runs the profile, whether or not it opens
	// a sealed env, so a create with one names the sealed env as missing.
	profileMatched bool
	// sealedEnvMatched: some node runs the profile and opens sealed env,
	// whatever its env key, so a create sealed to a key none of them opens
	// names the key as missing.
	sealedEnvMatched bool
	// runcDefaultSeen: some worker that could run this create (every rule
	// of the request passed), if it had room, gives runc by default.
	// Without one, a create under a runc floor takes a stronger default
	// (wantsRuncDefault): one of stronger.
	runcDefaultSeen bool
	// runcDefaultInFleet: some worker gives runc by default and passed the
	// checks that do not depend on the request (alive, role, heartbeat,
	// deny, drain, version). Only without one does the fleet have none,
	// which every create may remember (runcDefaultMemo); a create whose own
	// rules (labels, confidential, gateway, mediated egress) excluded the
	// runc workers falls back alone.
	runcDefaultInFleet bool
	// stronger are the workers that could run a create under a runc floor
	// but give a stronger default, kept aside while runcDefaultOnly: they
	// take it when no runc worker could, with no second scan.
	stronger []Member
	// requiredDefault is the default of the node a create that names no
	// runtime is bound to (RequiredNodeID), when that default is weaker
	// than the floor: the create is refused for good (409), never a wait.
	requiredDefault string
}

// confidentialFits reports whether m can take a create with the
// confidential field: the profile, and a sealed env when the create has
// one, with the env key its box was sealed to. No unknown-allow rule: a
// node that omits the profile or the sealed env flag (an older build)
// would drop the field, or the env, and one that omits its env key's
// fingerprint may open env sealed to another key: as for the KMS
// fingerprint (snapshotTargetFits), unknown is refused. A request that
// names no key (an older requester) checks the flag only.
func confidentialFits(req capacity.Request, m Member) bool {
	return models.ConfidentialFits(req.ConfidentialProfile, m.Capacity.ConfidentialProfile) &&
		(!req.NeedsSealedEnv || m.Capacity.SealedEnv) &&
		(!req.NeedsSealedEnv || req.SealedEnvKey == "" || m.Capacity.ConfidentialEnvKey == req.SealedEnvKey)
}

// plainNitroOnConfidential reports a firecracker-nitro create without the
// confidential field that m must not take: m's Nitro guests are
// confidential (Snapshot.ConfidentialGuests, which an older build that
// runs them reports too). A confidential node takes only confidential
// creates (owner decision, 9 Dec 2026). Before, a plain create landed on
// either kind of Nitro node: on a confidential one it became a
// confidential sandbox, which refuses plain env and a tagged image, and on
// a direct-mode one its guest ran no command, and the caller could not
// tell ahead of time which it got. Such a create names its runtime: a
// node's default is never firecracker-nitro. A recreate or a move follows
// its spec the same way: no released build made a confidential sandbox
// without the field, so none needs another rule.
func plainNitroOnConfidential(req capacity.Request, m Member) bool {
	return plainNitroRequest(req) && m.Capacity.ConfidentialGuests
}

// plainNitroRequest reports a firecracker-nitro request that must run on a
// node in direct mode (plainNitroOnConfidential).
func plainNitroRequest(req capacity.Request) bool {
	return !req.NeedsConfidential && req.Runtime == models.RuntimeFirecrackerNitro
}

// noteDirectNitro records a node in direct mode for a plain
// firecracker-nitro create: it offers the runtime and its guests are not
// confidential.
func (r *candidateScan) noteDirectNitro(req capacity.Request, m Member) {
	if plainNitroRequest(req) && !m.Capacity.ConfidentialGuests && offersRuntime(m.Capacity, models.RuntimeFirecrackerNitro) {
		r.directNitroSeen = true
	}
}

// noteConfidential records what m says for a confidential create.
func (r *candidateScan) noteConfidential(req capacity.Request, m Member) {
	if m.Capacity.ConfidentialProfile != "" {
		r.confidentialSeen = true
	}
	if models.ConfidentialFits(req.ConfidentialProfile, m.Capacity.ConfidentialProfile) {
		r.profileMatched = true
		if m.Capacity.SealedEnv {
			r.sealedEnvMatched = true
		}
	}
	if confidentialFits(req, m) {
		r.confidentialMatched = true
	}
}

// scan judges members against the request: every hard rule, then room.
func (f placementFilter) scan(members []Member) candidateScan {
	r := candidateScan{candidates: make([]Member, 0, len(members)), rejects: make(map[string]int64)}
	for _, m := range members {
		if !m.Alive {
			r.rejects["dead"]++
			continue
		}
		// It announced a restart on SIGTERM (C8) and is about to leave: a
		// create forwarded there now would fail or be lost in the restart.
		if m.Restarting {
			r.rejects["restarting"]++
			continue
		}
		if !CanOwnSandboxRole(m.Role) {
			r.rejects["role"]++
			continue
		}
		if f.req.RequiredNodeID != "" && m.NodeID != f.req.RequiredNodeID {
			r.rejects["artifact_affinity"]++
			continue
		}
		// Only consider members that have advertised an APIURL — others may
		// be partially-joined and forwarding to them would 502.
		if m.APIURL == "" && m.NodeID != f.c.nodeID {
			r.rejects["missing_api_url"]++
			continue
		}
		if m.CapacityStale || !hasCapacitySnapshot(m.Capacity) {
			// A stale lease still says what the node is: if its labels
			// match, the rule is satisfiable and this is a heartbeat wait.
			if len(f.req.Labels) > 0 && hasCapacitySnapshot(m.Capacity) && models.LabelsSatisfy(m.Capacity.Labels, f.req.Labels) {
				r.labelMatched = true
			}
			// The same for a confidential node: a heartbeat wait, not a
			// refusal.
			if f.req.NeedsConfidential && hasCapacitySnapshot(m.Capacity) {
				r.noteConfidential(f.req, m)
			}
			// And a node in direct mode, for a plain Nitro create.
			if hasCapacitySnapshot(m.Capacity) {
				r.noteDirectNitro(f.req, m)
			}
			r.rejects["capacity_heartbeat"]++
			continue
		}
		if f.req.RequiredNodeID != "" && m.NodeID == f.req.RequiredNodeID {
			r.requiredReachable = true
		}
		// Before this request's own rules, so whether the fleet has a runc
		// worker never depends on one create's labels or egress
		// (runcDefaultMemo).
		if f.runcDefaultOnly && !r.runcDefaultInFleet && f.takesCreates(m) && runcDefaultWorker(m.Capacity) {
			r.runcDefaultInFleet = true
		}
		// Placement rules filter BEFORE power-of-two-choices (P1.4), and
		// before drain and capacity so an empty set can tell "no node has
		// these labels" from "the nodes that have them are busy".
		if len(f.req.Labels) > 0 {
			if !models.LabelsSatisfy(m.Capacity.Labels, f.req.Labels) {
				r.rejects["placement_rule"]++
				continue
			}
			r.labelMatched = true
		}
		// A confidential create, like a rule, filters before drain and room,
		// so an empty set tells "no node runs confidential guests" (409)
		// from "the ones that do are busy" (503).
		if f.req.NeedsConfidential {
			r.noteConfidential(f.req, m)
			if !confidentialFits(f.req, m) {
				r.rejects["confidential"]++
				continue
			}
		}
		// The other side of the split, at the same point: a plain Nitro
		// create goes only to a node in direct mode, so an empty set tells
		// "no node runs it in direct mode" (409) from "they are busy" (503).
		if plainNitroOnConfidential(f.req, m) {
			r.confidentialOnlySeen = true
			r.rejects["confidential_only"]++
			continue
		}
		r.noteDirectNitro(f.req, m)
		if f.denied[m.NodeID] {
			r.rejects["denied"]++
			f.c.denyHits.hit(denyHitPlacement, m.NodeID)
			continue
		}
		if f.drained[m.NodeID] {
			r.rejects["drained"]++
			continue
		}
		if f.activeFV > 0 && m.FSMOpsVersion > 0 && m.FSMOpsVersion < f.activeFV {
			r.rejects["below_active_version"]++
			continue
		}
		// A hard capability rule like drain, kept out of nodeFits so the
		// empty-set error can name it: "no gateway" is not "cluster full".
		if gatewayMissing(f.req, m) {
			r.rejects["egress_gateway"]++
			continue
		}
		if f.req.NeedsMediatedEgress && !m.Capacity.MediatedEgress {
			r.rejects["mediated_egress"]++
			continue
		}
		// A create that names no runtime runs this worker's own default:
		// one it offers, never weaker than the floor. Kept out of nodeFits
		// so a refusal for the default is counted as one, not as a full
		// cluster, and so an empty set can say which (requiredDefault,
		// runcDefaultSeen). Under runcDefaultOnly a worker with a stronger
		// default is judged for room too, and kept aside (stronger).
		stronger := false
		if f.req.Runtime == "" {
			rt, meets := runtimeFor(f.req, m.Capacity)
			offered := offersRuntime(m.Capacity, rt)
			switch {
			case !meets || !offered:
				if offered && f.req.RequiredNodeID != "" && m.NodeID == f.req.RequiredNodeID {
					r.requiredDefault = rt
				}
				r.rejects["default_runtime"]++
				continue
			case rt == models.RuntimeDocker:
				r.runcDefaultSeen = true
			case f.runcDefaultOnly:
				stronger = true
			}
		}
		extra, extraByRuntime := f.pending.of(m.NodeID)
		switch nodeFitVerdict(m, f.req, extra) {
		case fitIncompatible:
			r.rejects["capacity"]++
			continue
		case fitNoRoom:
			r.rejects["capacity"]++
			r.full = true
			continue
		}
		// A node with CPU and memory to spare is still full for this
		// runtime when its network-slot pool is: the create would fail
		// there with "no free slot" (bank density run, 2026-11-01).
		if !slotsFit(m, f.req, extraByRuntime) {
			r.rejects["network_slots"]++
			r.full = true
			continue
		}
		if stronger {
			r.stronger = append(r.stronger, m)
			continue
		}
		r.candidates = append(r.candidates, m)
	}

	return r
}

func normalizeSecretRecipientIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func sameSecretRecipientSet(a, b []string) bool {
	a = normalizeSecretRecipientIDs(a)
	b = normalizeSecretRecipientIDs(b)
	if len(a) != len(b) {
		return false
	}
	want := make(map[string]struct{}, len(a))
	for _, id := range a {
		want[id] = struct{}{}
	}
	for _, id := range b {
		if _, ok := want[id]; !ok {
			return false
		}
	}
	return true
}

// SelectSecretRecipients builds the seal recipient set: owner first, then up
// to maxBackups other candidates chosen by deterministic rendezvous hashing
// over (sandboxID, nodeID). Sorting by NodeID alone hotspot-loads the
// lexicographically first workers; HRW spreads backup rows evenly while
// remaining stable for a given sandbox.
// When the cluster is smaller than owner+maxBackups, every eligible candidate
// is included. Empty ownerID or candidates yields nil.
//
// Zones (C10): backups go to zones other than the owner's first, one per
// zone before a second in any, then to nodes whose zone is unknown, and to
// the owner's own zone last. A zone loss then cannot take the owner and
// every backup together. HRW order holds inside each step, so the set stays
// stable for a sandbox, and a cluster without zones gets exactly the set it
// got before. A build without this rule picks a different set for a zoned
// cluster, so during a rolling upgrade old and new nodes disagree; that is
// safe only because the set is chosen once, when the create is reserved,
// and recorded with the placement, never chosen again by another node.
func SelectSecretRecipients(sandboxID string, candidates []Member, ownerID string, maxBackups int) []string {
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" || len(candidates) == 0 {
		return nil
	}
	if maxBackups < 0 {
		maxBackups = 0
	}
	ownerZone := ""
	for _, m := range candidates {
		if strings.TrimSpace(m.NodeID) == ownerID {
			ownerZone = memberZone(m)
			break
		}
	}
	seen := map[string]struct{}{ownerID: {}}
	out := []string{ownerID}
	type scored struct {
		id    string
		zone  string
		score uint64
	}
	rest := make([]scored, 0, len(candidates))
	for _, m := range candidates {
		id := strings.TrimSpace(m.NodeID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		rest = append(rest, scored{id: id, zone: memberZone(m), score: secretRecipientScore(sandboxID, id)})
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if rest[i].score != rest[j].score {
			return rest[i].score > rest[j].score
		}
		return rest[i].id < rest[j].id
	})
	if maxBackups > len(rest) {
		maxBackups = len(rest)
	}
	// rank: 0 another known zone, 1 unknown zone, 2 the owner's zone. With
	// no zones anywhere every node ranks the same and HRW order stands.
	rank := func(z string) int {
		switch {
		case z == ownerZone:
			return 2
		case z == "":
			return 1
		default:
			return 0
		}
	}
	// No size hint: maxBackups comes from the request, and the map only
	// ever holds the few backups picked.
	picked := make(map[string]bool)
	take := func(c scored) {
		out = append(out, c.id)
		picked[c.id] = true
	}
	// First, the best node of each other zone, so two backups land in two
	// zones when there are two to use.
	usedZone := map[string]bool{}
	for _, c := range rest {
		if len(out)-1 == maxBackups {
			break
		}
		if rank(c.zone) == 0 && !usedZone[c.zone] {
			usedZone[c.zone] = true
			take(c)
		}
	}
	for r := 0; r <= 2 && len(out)-1 < maxBackups; r++ {
		for _, c := range rest {
			if len(out)-1 == maxBackups {
				break
			}
			if !picked[c.id] && rank(c.zone) == r {
				take(c)
			}
		}
	}
	return out
}

// secretRecipientScore is highest-random-weight (rendezvous) hashing so each
// sandbox picks a stable, evenly distributed backup set. FNV alone can
// correlate on sequential IDs; a splitmix-style finalizer removes that skew.
func secretRecipientScore(sandboxID, nodeID string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.TrimSpace(sandboxID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(nodeID)))
	x := h.Sum64()
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// fitVerdict is nodeFitVerdict's answer. The two refusals are told apart so
// an empty candidate set can say "at capacity" only when some worker that can
// run the request is merely full, never when none can run it at all.
type fitVerdict int

const (
	fitOK fitVerdict = iota
	// fitIncompatible: the peer can never run req (runtime, GPU inventory,
	// template or module not here), or has no fresh heartbeat.
	fitIncompatible
	// fitNoRoom: the peer can run req but its budgets are spent right now.
	fitNoRoom
)

// nodeFits returns true if the member could plausibly accept req based on its
// latest capacity heartbeat. We use the budget numbers (post-overcommit)
// because that's what the remote admitter will check. extraReserved is the sum
// of in-flight reservations the cluster has against this node but the
// heartbeat doesn't yet reflect (zero value when none).
//
// Parked warm-pool slots are left out of the reserved side: the worker's
// admitter reclaims them for a real sandbox, so counting them made a node the
// pool had filled look full to every create it could have served. A peer that
// does not report Parked* reads as zero, which is the old accounting.
// headroomScore still counts them, so a node with genuinely free room wins
// before warm slots are given up.
//
// Network slots are a separate check (slotsFit): they are counted per pool,
// not as one aggregate, so they need the per-runtime pending counts.
func nodeFits(m Member, req capacity.Request, extraReserved capacity.Request) bool {
	return nodeFitVerdict(m, req, extraReserved) == fitOK
}

// nodeFitVerdict is nodeFits with the reason. The static checks run first, so
// a peer that cannot run req reads as incompatible even when it is also full.
func nodeFitVerdict(m Member, req capacity.Request, extraReserved capacity.Request) fitVerdict {
	cap := m.Capacity
	if m.CapacityStale || !hasCapacitySnapshot(cap) {
		return fitIncompatible
	}
	// GPU and runtime are physical attributes — a peer that lacks them can
	// never satisfy the request, so we don't even forward. We only enforce
	// when the snapshot positively reports an inventory: an empty
	// SupportedRuntimes list (legacy peer) means "unknown, allow," matching
	// the rolling-upgrade behaviour the admitter uses on its own host.
	if req.GPUs > 0 {
		if cap.GPUCount < req.GPUs {
			return fitIncompatible
		}
		if req.GPUVendor != "" && cap.GPUVendor != "" && req.GPUVendor != cap.GPUVendor {
			return fitIncompatible
		}
	}
	// A node without the rule's labels can never run the request. Callers
	// that need to name the rule check it first; this keeps every other
	// caller (failover scoring, reservation re-admission) from forgetting.
	if !models.LabelsSatisfy(cap.Labels, req.Labels) {
		return fitIncompatible
	}
	// Nor can a node whose Nitro guests are confidential run a plain Nitro
	// create, for the same callers (the recreate scan's own loop included).
	if plainNitroOnConfidential(req, m) {
		return fitIncompatible
	}
	// A create that names no runtime runs the peer's own default; it must
	// meet the placing node's default and be one the peer offers, like a
	// named runtime.
	runtimeName, ok := runtimeFor(req, cap)
	if !ok {
		return fitIncompatible
	}
	if runtimeName != "" && len(cap.SupportedRuntimes) > 0 {
		supported := false
		for _, r := range cap.SupportedRuntimes {
			if r == runtimeName {
				supported = true
				break
			}
		}
		if !supported {
			return fitIncompatible
		}
	}
	// Phase 6 PR-D template-aware placement. A create that names a
	// template prefers a node that already has the artifacts cached —
	// the consumer-side puller (PR 6-B.2) can recover when placement
	// misses, but a hit avoids paying the docker-pull-from-AOCR window
	// on cold boot, preserving the <100ms boot property the runtime
	// exists to deliver.
	//
	// Unknown-allow rule (mirrors SupportedRuntimes above): a peer with
	// LocalTemplateInventoryKnown=false is legacy or just-joined and we
	// don't gate. Once LocalTemplateInventoryKnown=true, an empty list is
	// an authoritative "no templates here" and a non-empty list missing
	// the requested template is an authoritative "no" for that template.
	if req.TemplateID != "" && cap.LocalTemplateInventoryKnown {
		hit := false
		for _, t := range cap.LocalTemplateIDs {
			if t == req.TemplateID {
				hit = true
				break
			}
		}
		if !hit {
			return fitIncompatible
		}
	}
	if req.Runtime == models.RuntimeWasm && req.ModuleRef != "" && cap.LocalWasmModuleInventoryKnown {
		hit := false
		for _, ref := range cap.LocalWasmModuleIDs {
			if ref == req.ModuleRef {
				hit = true
				break
			}
		}
		if !hit {
			return fitIncompatible
		}
	}
	if !cap.CanAdmit && len(cap.Reasons) > 0 {
		return fitNoRoom
	}
	reservedCPU := max(cap.ReservedCPU-cap.ParkedCPU, 0)
	reservedMemMB := max(cap.ReservedMemoryMB-cap.ParkedMemoryMB, 0)
	reservedDiskGB := max(cap.ReservedDiskGB-cap.ParkedDiskGB, 0)
	if cap.CPUBudget > 0 && reservedCPU+extraReserved.CPU+req.CPU > cap.CPUBudget {
		return fitNoRoom
	}
	if cap.MemoryBudgetMB > 0 && reservedMemMB+extraReserved.MemoryMB+req.MemoryMB > cap.MemoryBudgetMB {
		return fitNoRoom
	}
	if cap.DiskBudgetGB > 0 && reservedDiskGB+extraReserved.DiskGB+req.DiskGB > cap.DiskBudgetGB {
		return fitNoRoom
	}
	return fitOK
}

// runtimeFor is the runtime req runs as on a peer that reports cap, and
// whether the peer may take req at all. A named runtime is itself. A create
// that names none runs the peer's own default (Snapshot.DefaultRuntime),
// which must meet req.DefaultRuntimeFloor (models.DefaultRuntimeMeetsFloor),
// so it never gets a weaker wall than the placing node's default. Whether
// the peer offers the runtime is the caller's check (nodeFitVerdict), the
// same as for a named one.
//
// A peer that reports no default runs a build from before the field, which
// a rolling upgrade leaves in place longest: it walks servers, then
// gateways, then workers in batches, so upgraded gateways place onto old
// workers for most of the walk. Refusing old workers there refused every
// create that named no runtime until enough of them were upgraded, then
// piled them onto the few that were. So an old worker is judged by what it
// offers (olderWorkerDefault): one that offers a single runtime that can be
// a default runs it, held to the floor like a reported default (a gVisor
// pool's worker takes the create, a runc pool's does not); one that offers
// both docker and gvisor keeps the guess placement made before this field
// (docker, with no floor) until it reports its default, which places the
// create exactly as before the upgrade. The guess goes away by itself: once
// every worker reports its default, no peer takes this branch.
func runtimeFor(req capacity.Request, cap capacity.Snapshot) (string, bool) {
	if req.Runtime != "" {
		return req.Runtime, true
	}
	def, guessed := WorkerDefaultRuntime(cap)
	if def == "" {
		return models.RuntimeDocker, false
	}
	if guessed {
		return def, true
	}
	return def, models.DefaultRuntimeMeetsFloor(def, req.DefaultRuntimeFloor)
}

// WorkerDefaultRuntime is the default a worker that reports cap gives a
// create that names no runtime, as placement judges it (runtimeFor): the
// default it reports, or, for an older build that reports none, the one its
// offered runtimes tell (olderWorkerDefault). guessed says it is the docker
// guess for an older worker that offers docker, which takes such a create
// under any floor until it reports its default. def is "" for an older
// worker that offers no runtime that can be a default. The service reads it
// to say why such a create found no worker, with the same answer.
func WorkerDefaultRuntime(cap capacity.Snapshot) (def string, guessed bool) {
	if cap.DefaultRuntime != "" {
		return cap.DefaultRuntime, false
	}
	return olderWorkerDefault(cap.SupportedRuntimes)
}

// olderWorkerDefault is the default a worker that reports none (an older
// build) fills in, as far as what it offers tells. Its default is one it
// offers (a node whose default is gvisor offers gvisor,
// runtimeoffer.Settings.Runtimes; one whose default it does not offer
// refuses every such create in its own admitter) and one that can be a
// default (runtimeoffer.CanBeDefault, the rule sandboxd checks at start).
// So a worker that offers exactly one such runtime runs it: a runc pool's
// docker, a gVisor pool's gvisor. One that offers both docker and gvisor,
// or reports no list (a still older build), may run either: def is docker,
// the guess placement made before workers reported their defaults, and
// guessed is true. def is "" when it offers none that can be a default (a
// WASM- or Firecracker-only node).
func olderWorkerDefault(offered []string) (def string, guessed bool) {
	if len(offered) == 0 {
		return models.RuntimeDocker, true
	}
	n := 0
	for _, r := range offered {
		if runtimeoffer.CanBeDefault(r) {
			if n == 0 {
				def = r
			}
			n++
		}
	}
	if n > 1 {
		return models.RuntimeDocker, true
	}
	return def, false
}

// offersRuntime reports whether cap offers runtimeName; an empty list (a
// legacy peer) offers any, as nodeFitVerdict reads it.
func offersRuntime(cap capacity.Snapshot, runtimeName string) bool {
	return len(cap.SupportedRuntimes) == 0 || slices.Contains(cap.SupportedRuntimes, runtimeName)
}

// freeSlotsAfterPending returns how many slots m's pool for the runtime req
// runs as there (runtimeFor) has left once the reservations in flight to m
// are counted, and the pool's size. Every runtime the pool serves counts: on
// a containerd node a pending gVisor create takes a netns a docker create
// could have had. A reservation in flight that named no runtime (counted
// under "") runs m's default, so it counts against the pool that serves
// that. ok=false when m reports no pool for the runtime.
func freeSlotsAfterPending(m Member, req capacity.Request, pendingByRuntime map[string]int) (free, total int, ok bool) {
	runtimeName, _ := runtimeFor(req, m.Capacity)
	pool, ok := m.Capacity.SlotPoolFor(runtimeName)
	if !ok {
		return 0, 0, false
	}
	free = pool.Free
	for _, rt := range pool.Runtimes {
		free -= pendingByRuntime[rt]
	}
	if def, _ := runtimeFor(capacity.Request{}, m.Capacity); pool.Serves(def) {
		free -= pendingByRuntime[""]
	}
	return free, pool.Total, true
}

// slotsFit reports whether m has a network slot for req after its in-flight
// reservations. A peer that reports no pool for the runtime — an older build,
// or a runtime with no bounded pool — is not gated ("unknown, allow", like an
// empty SupportedRuntimes), so a rolling upgrade places exactly as before.
//
// The heartbeat can lag a create that has already been promoted (the pending
// claim is gone, the next pull has not run). pendingByRuntime carries those
// creates too until a heartbeat requested after the promote is stored
// (capacity_unreported.go), so the window that remains is a failover recreate
// the new owner has not started yet. There the worker refuses with its pool's
// capacity error (503 + Retry-After), the same as for CPU and memory.
func slotsFit(m Member, req capacity.Request, pendingByRuntime map[string]int) bool {
	free, _, ok := freeSlotsAfterPending(m, req, pendingByRuntime)
	return !ok || free >= 1
}

// headroomScore is the metric power-of-two-choices compares. Larger is better.
// We combine CPU, memory, and (when reported) disk headroom (each as fraction
// of budget remaining) with equal weight; this produces a node that's "least
// full" along every axis the operator opted into. Disk only contributes when
// the peer advertises a budget so single-axis (CPU/memory) clusters keep their
// existing scoring behaviour.
func headroomScore(m Member, req capacity.Request, extraReserved capacity.Request) float64 {
	sum, axes, known := headroomAxes(m, req, extraReserved)
	if !known {
		// Unknown capacity — neutral score so it ties with peers that have
		// reported, slightly preferred over fully-loaded ones.
		return 0.5
	}
	return sum / float64(axes)
}

// headroomAxes returns the sum of headroomScore's per-axis fractions and how
// many axes it summed; known=false for a peer that reported no host size.
func headroomAxes(m Member, req capacity.Request, extraReserved capacity.Request) (sum float64, axes int, known bool) {
	cap := m.Capacity
	if cap.HostCPUCores == 0 && cap.HostMemoryTotalMB == 0 {
		return 0, 0, false
	}
	cpuScore := 1.0
	if cap.CPUBudget > 0 {
		cpuScore = (cap.CPUBudget - cap.ReservedCPU - extraReserved.CPU - req.CPU) / cap.CPUBudget
	}
	memScore := 1.0
	if cap.MemoryBudgetMB > 0 {
		memScore = float64(cap.MemoryBudgetMB-cap.ReservedMemoryMB-extraReserved.MemoryMB-req.MemoryMB) / float64(cap.MemoryBudgetMB)
	}
	sum, axes = cpuScore+memScore, 2
	if cap.DiskBudgetGB > 0 {
		sum += float64(cap.DiskBudgetGB-cap.ReservedDiskGB-extraReserved.DiskGB-req.DiskGB) / float64(cap.DiskBudgetGB)
		axes++
	}
	return sum, axes, true
}

// placementScore is headroomScore with the request's network-slot pool as one
// more equal axis when the peer reports one. Without it a big host keeps
// winning on CPU and memory until its pool is empty, and the fleet's last
// slots are all spent on the node whose heartbeat is most likely to lag; with
// it, a host whose pool is nearly spent gives way to one with slots left.
func placementScore(m Member, req capacity.Request, extraReserved capacity.Request, pendingByRuntime map[string]int) float64 {
	sum, axes, known := headroomAxes(m, req, extraReserved)
	if !known {
		return headroomScore(m, req, extraReserved)
	}
	if free, total, ok := freeSlotsAfterPending(m, req, pendingByRuntime); ok && total > 0 {
		sum += float64(free-1) / float64(total)
		axes++
	}
	return sum / float64(axes)
}

// pickTwo returns two distinct candidates if possible, else duplicates the
// only available one. Uses math/rand — Phase 1 is single-tenant operator-
// owned so adversarial placement bias is not in the threat model.
func pickTwo(c []Member) (Member, Member) {
	if len(c) == 1 {
		return c[0], c[0]
	}
	i := rand.Intn(len(c))
	j := rand.Intn(len(c) - 1)
	if j >= i {
		j++
	}
	return c[i], c[j]
}

func sameNode(a, b Member) bool { return a.NodeID == b.NodeID }

// reservationRetryAdmitMargin is how long a reservation must still have to
// live for admission to treat a resend of it as a refresh. Admission reads
// the leader's clock; the FSM decides by the time the same leader stamps on
// the entry a moment later. Inside this margin the FSM may find the row
// expired and reserve afresh, which needs a normal admission.
const reservationRetryAdmitMargin = 5 // seconds

// withoutLiveReservationRetries drops the reservations the FSM will apply as
// a TTL refresh of a live reservation: same sandbox, same owner, same
// incarnation (reservePlacementLocked's retry branch). Their load is already
// in the pending index, so admitting them again counted one sandbox twice: a
// create whose first answer was lost in a leader change, resent to the next
// server, was refused on a full worker while its reservation kept the slot
// until the TTL sweep. Found by the offline fault harness (PR #1017, Bug A).
// A resend that changed its incarnation is admitted as usual; the FSM
// refuses it anyway.
func withoutLiveReservationRetries(fsm *placementFSM, reservations []reservationCommand, now int64) []reservationCommand {
	var kept []reservationCommand
	for i, r := range reservations {
		if !isLiveReservationRetry(fsm, r, now) {
			if kept != nil {
				kept = append(kept, r)
			}
			continue
		}
		if kept == nil {
			kept = append(make([]reservationCommand, 0, len(reservations)), reservations[:i]...)
		}
	}
	if kept == nil {
		return reservations
	}
	return kept
}

func isLiveReservationRetry(fsm *placementFSM, r reservationCommand, now int64) bool {
	incarnation := strings.TrimSpace(r.IncarnationID)
	if fsm == nil || r.SandboxID == "" || incarnation == "" {
		return false
	}
	p, ok := fsm.get(r.SandboxID)
	return ok && p.IsReserved() &&
		strings.TrimSpace(p.OwnerNodeID) == strings.TrimSpace(r.OwnerNodeID) &&
		strings.TrimSpace(p.IncarnationID) == incarnation &&
		now+reservationRetryAdmitMargin <= p.ExpiresUnix
}

// admitReservationCommand is the leader's capacity answer for a reservation
// command. It runs under reservationAdmissionMu and counts, besides the
// owner's heartbeat, the committed pending load plus every reservation the
// leader has admitted but not yet seen applied (admission_ledger.go). A
// resend of a create still in flight is not counted again.
func (c *Cluster) admitReservationCommand(cmd command) error {
	// Two kinds of resend add no load: one of a reservation the FSM already
	// holds live (Bug A, PR #1021), and one of a create still in flight on
	// this leader (the ledger, PR #1024).
	reservations := withoutLiveReservationRetries(c.fsm, reservationCommands(cmd), time.Now().Unix())
	reservations = c.admission.withoutHeldResends(reservations)
	if len(reservations) == 0 {
		return nil
	}
	// An admin's pause, before the entry is proposed: a paused cell under
	// create load writes no log entry per refused create. Only a sandbox
	// with no row at all: one with a row gets the apply's verdict, so a
	// keyed retry of a create that landed still replays it
	// (checkReservationLocked).
	if c.fsm.createsPaused() {
		for _, r := range reservations {
			if _, ok := c.fsm.get(r.SandboxID); !ok {
				return ErrCreatesPaused
			}
		}
	}
	// A router with a stale view may still pick a node deleted since; the
	// leader refuses it here, so the create retries elsewhere.
	if denied := c.fsm.deniedNodeSet(); len(denied) > 0 {
		for _, r := range reservations {
			if denied[r.OwnerNodeID] {
				c.denyHits.hit(denyHitPlacement, r.OwnerNodeID)
				err := refuseOnWorker(reservationRefusedNodeDeleted, r, capacityRequestFromSpec(r.Spec).Labels,
					fmt.Errorf("%w: the chosen worker was deleted from the cluster", ErrNoPlacementTarget))
				c.reportReservationRefusal(err)
				return err
			}
		}
	}
	// A cordoned node takes no new create. Placement skips it, but a
	// router may have picked it just before the cordon applied; the leader
	// refuses that one here, so the create retries on another worker (503,
	// Retry-After). This runs under the admission lock, which a
	// decommission pass's count of the creates on their way to the node
	// takes too (createsInFlight): every create is held or applied when it
	// counts, or refused, and the node is not deleted under one. A resend
	// of a create reserved before the cordon was dropped above: it is the
	// same create, already counted. One FSM read lock per reservation.
	for _, r := range reservations {
		if c.fsm.isNodeDrained(r.OwnerNodeID) {
			err := refuseOnWorker(reservationRefusedNodeCordoned, r, capacityRequestFromSpec(r.Spec).Labels,
				fmt.Errorf("%w: the chosen worker is cordoned", ErrNoPlacementTarget))
			c.reportReservationRefusal(err)
			return err
		}
	}
	templateIDs := make([]string, 0, len(reservations))
	for _, r := range reservations {
		if r.Spec != nil {
			templateIDs = append(templateIDs, r.Spec.TemplateID)
		}
	}
	owners := make([]string, 0, len(reservations))
	for _, r := range reservations {
		owners = append(owners, r.OwnerNodeID)
	}
	// Heartbeats before pending lookups, as pendingLoadByNode requires (C7).
	// Only the owners': the check reads no other member.
	members := c.withCatalogueTemplateHolders(c.membersWithCapacityFor(owners), templateIDs...)
	now := time.Now().Unix()
	// Committed pending load plus the ledger's in-flight holds (E2), then the
	// load promoted or failed over since the owner's last heartbeat (C7).
	// What each owner's heartbeat lists as admitting is counted there only
	// (capacity_admitting.go).
	admitting := admittingByNode(members)
	reserved, reservedRuntimes, pendingCounts, claimed := c.fsm.admissionPendingLoad(now, owners, c.admission.heldReservations(), admitting)
	load := pendingLoad{reserved: reserved, runtimes: reservedRuntimes, admitting: admitting, claimed: claimed}
	if c.capacityLeases != nil {
		load.unreported = c.capacityLeases.unreported
	}
	pending := make(map[string]capacity.Request, len(reservations))
	pendingRuntimes := make(map[string]map[string]int, len(reservations))
	for _, r := range reservations {
		if _, ok := pending[r.OwnerNodeID]; !ok {
			pending[r.OwnerNodeID], pendingRuntimes[r.OwnerNodeID] = load.of(r.OwnerNodeID)
		}
	}
	err := admitReservationCommands(members, pending, pendingRuntimes, pendingCounts, c.cfg.ClusterCreateMaxPendingPerWorker, reservations)
	var onConfidential *plainNitroOwnerError
	if errors.As(err, &onConfidential) {
		return c.plainNitroOwnerRefusal(onConfidential)
	}
	c.reportReservationRefusal(err)
	return err
}

// plainNitroOwnerError is admitReservationCommands' refusal of a plain
// firecracker-nitro create reserved on a worker whose Nitro guests are
// confidential: a router on an older build of main picked it.
type plainNitroOwnerError struct{ worker string }

// Error names no worker: the leader's refusal reaches the tenant (Classify
// answers ErrNoPlacementTarget with its text), and tenants never see node
// names. plainNitroOwnerRefusal logs the worker.
func (e *plainNitroOwnerError) Error() string {
	return "the reserved worker runs firecracker-nitro only as confidential guests"
}

// plainNitroOwnerRefusal is the leader's answer to a plainNitroOwnerError.
// With a node in direct mode in the fleet, the create could run there, so
// it is a retryable no-target (503): the router places it again. With none
// it is the 409 placement gives, since waiting does not change a node's
// mode. One fleet read, on this refusal only.
func (c *Cluster) plainNitroOwnerRefusal(e *plainNitroOwnerError) error {
	if c.logger != nil {
		c.logger.Warn("cluster: a plain firecracker-nitro create was reserved on a worker that runs only confidential guests",
			"worker", e.worker)
	}
	for _, m := range c.membersWithCapacity() {
		if m.Alive && CanOwnSandboxRole(m.Role) && hasCapacitySnapshot(m.Capacity) && !m.Capacity.ConfidentialGuests &&
			offersRuntime(m.Capacity, models.RuntimeFirecrackerNitro) {
			return fmt.Errorf("%w: %v; a node in direct mode can take the create: retry", ErrNoPlacementTarget, e)
		}
	}
	return models.NitroDirectUnavailableError(false)
}

// withCatalogueTemplateHolders adds each templateID to the ready-template
// inventory of every member the replicated artifact catalogue says holds it.
//
// The template filter in nodeFits trusts LocalTemplateIDs, which is gossiped
// on the capacity heartbeat. So for up to a heartbeat after a template
// becomes ready, every node reads as an authoritative "no" and a create from
// it fails with ErrNoPlacementTarget. T19's S5 re-run hit exactly that on
// UC-80: the template GET (#498) worked, and the create straight after found
// no target. The catalogue is published before CreateTemplate answers (#496),
// so it names the holder without waiting for gossip. Readiness stays the
// owner's call: its CreateSandbox reads the template row locally, so a holder
// whose build is still running refuses the create with a real error instead
// of the fleet reporting "no capacity".
//
// Members are returned as copies with fresh slices. Gossip snapshots are
// shared, and appending in place would leak the addition into them.
func (c *Cluster) withCatalogueTemplateHolders(members []Member, templateIDs ...string) []Member {
	if c == nil || c.fsm == nil || len(members) == 0 {
		return members
	}
	add := make(map[string][]string)
	seen := make(map[string]bool, len(templateIDs))
	for _, id := range templateIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		for _, nodeID := range c.fsm.artifactCatalogHolders(ArtifactKindTemplate, "", id) {
			add[nodeID] = append(add[nodeID], id)
		}
	}
	if len(add) == 0 {
		return members
	}
	out := make([]Member, len(members))
	copy(out, members)
	for i := range out {
		ids := add[out[i].NodeID]
		// An unknown inventory already admits every template ("unknown,
		// allow"); only an authoritative list can wrongly exclude.
		if len(ids) == 0 || !out[i].Capacity.LocalTemplateInventoryKnown {
			continue
		}
		have := make(map[string]bool, len(out[i].Capacity.LocalTemplateIDs))
		for _, t := range out[i].Capacity.LocalTemplateIDs {
			have[t] = true
		}
		merged := append([]string(nil), out[i].Capacity.LocalTemplateIDs...)
		for _, id := range ids {
			if !have[id] {
				merged = append(merged, id)
			}
		}
		out[i].Capacity.LocalTemplateIDs = merged
	}
	return out
}

// admitReservationCommands re-checks each reservation in a command against
// its owner's fresh heartbeat plus everything already pending there,
// including earlier reservations in the same batch. pendingRuntimes is the
// FSM's per-owner, per-runtime pending count (network slots are per pool).
func admitReservationCommands(members []Member, pending map[string]capacity.Request, pendingRuntimes map[string]map[string]int, pendingCounts map[string]int, maxPendingPerWorker int, reservations []reservationCommand) error {
	byID := make(map[string]Member, len(members))
	for _, m := range members {
		if m.NodeID != "" {
			byID[m.NodeID] = m
		}
	}
	batchPending := make(map[string]capacity.Request)
	batchCounts := make(map[string]int)
	batchRuntimes := make(map[string]map[string]int)
	for _, r := range reservations {
		if r.SandboxID == "" || r.OwnerNodeID == "" {
			return fmt.Errorf("%w: reservation missing sandbox_id or owner_node_id", ErrReservationConflict)
		}
		// Every refusal below names "the chosen worker", never its name: the
		// text reaches tenants, and the leader logs the worker instead
		// (reservation_refusal.go).
		req := capacityRequestFromSpec(r.Spec)
		m, ok := byID[r.OwnerNodeID]
		if !ok || !m.Alive || !CanOwnSandboxRole(m.Role) {
			return refuseOnWorker(reservationRefusedNotAlive, r, req.Labels,
				fmt.Errorf("%w: the chosen worker is not an alive placement target", ErrNoPlacementTarget))
		}
		if m.CapacityStale || !hasCapacitySnapshot(m.Capacity) {
			return refuseOnWorker(reservationRefusedNoHeartbeat, r, req.Labels,
				fmt.Errorf("%w: the chosen worker has no fresh capacity heartbeat", ErrNoPlacementTarget))
		}
		if maxPendingPerWorker > 0 && pendingCounts[r.OwnerNodeID]+batchCounts[r.OwnerNodeID] >= maxPendingPerWorker {
			return refuseOnWorker(reservationRefusedPendingCap, r, req.Labels,
				fmt.Errorf("%w: the chosen worker has %d pending creates (cap %d)",
					ErrCreateBackpressure, pendingCounts[r.OwnerNodeID]+batchCounts[r.OwnerNodeID], maxPendingPerWorker))
		}
		// The router filtered on labels, but a router on an older build did
		// not: the leader refuses a reservation onto a node the rule
		// excludes, so a mixed-version cluster fails closed.
		if !models.LabelsSatisfy(m.Capacity.Labels, req.Labels) {
			return refuseOnWorker(reservationRefusedPlacementRule, r, req.Labels, models.PlacementUnsatisfiableError(req.Labels))
		}
		// The same for a plain Nitro create on a node whose guests are
		// confidential, which a router on an older build of main may still
		// pick. The leader decides 503 or 409 (plainNitroOwnerRefusal).
		if plainNitroOnConfidential(req, m) {
			return &plainNitroOwnerError{worker: r.OwnerNodeID}
		}
		extra := pending[r.OwnerNodeID]
		batchExtra := batchPending[r.OwnerNodeID]
		extra.CPU += batchExtra.CPU
		extra.MemoryMB += batchExtra.MemoryMB
		extra.DiskGB += batchExtra.DiskGB
		extra.GPUs += batchExtra.GPUs
		if !nodeFits(m, req, extra) {
			return refuseOnWorker(reservationRefusedCapacity, r, req.Labels,
				fmt.Errorf("%w: the chosen worker cannot fit sandbox %s", ErrCapacityExceeded, r.SandboxID))
		}
		byRuntime := batchRuntimes[r.OwnerNodeID]
		if byRuntime == nil {
			byRuntime = make(map[string]int)
			for rt, n := range pendingRuntimes[r.OwnerNodeID] {
				byRuntime[rt] = n
			}
			batchRuntimes[r.OwnerNodeID] = byRuntime
		}
		if !slotsFit(m, req, byRuntime) {
			// A create that named no runtime runs the worker's default.
			rt, _ := runtimeFor(req, m.Capacity)
			return refuseOnWorker(reservationRefusedNetworkSlots, r, req.Labels,
				fmt.Errorf("%w: the chosen worker has no free network slot for %s sandbox %s", ErrCapacityExceeded, rt, r.SandboxID))
		}
		byRuntime[req.Runtime]++
		batchExtra.CPU += req.CPU
		batchExtra.MemoryMB += req.MemoryMB
		batchExtra.DiskGB += req.DiskGB
		batchExtra.GPUs += req.GPUs
		batchPending[r.OwnerNodeID] = batchExtra
		batchCounts[r.OwnerNodeID]++
	}
	return nil
}

// CanOwnSandboxRole reports whether a gossiped node role may own sandboxes.
// Empty is treated as worker-capable for rolling upgrades from builds that
// did not advertise role metadata.
func CanOwnSandboxRole(role string) bool {
	trimmed := strings.TrimSpace(role)
	if trimmed == "" {
		return true
	}
	for raw := range strings.SplitSeq(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleWorker, config.NodeRoleMixed:
			return true
		}
	}
	return false
}

// CanServeControlPlaneRole reports whether a gossiped node role may host the
// authoritative Raft/FSM control plane. Empty is treated as server-capable for
// rolling upgrades from builds that did not advertise role metadata.
func CanServeControlPlaneRole(role string) bool {
	trimmed := strings.TrimSpace(role)
	if trimmed == "" {
		return true
	}
	for raw := range strings.SplitSeq(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleServer, config.NodeRoleMixed:
			return true
		}
	}
	return false
}

// CanServeIngressRole reports whether a gossiped node role may host public
// ingress routes. Empty is treated as ingress-capable for rolling upgrades
// from builds that did not advertise role metadata.
func CanServeIngressRole(role string) bool {
	trimmed := strings.TrimSpace(role)
	if trimmed == "" {
		return true
	}
	for raw := range strings.SplitSeq(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleIngress, config.NodeRoleMixed:
			return true
		}
	}
	return false
}

// SelectPlacement on Noop is in noop.go.

// Sanity: the package-level SelectPlacement signature matches the Client interface.
// Invoked at init so the assignments stay covered (empty func bodies otherwise
// show as 0% under go cover's statement mode).
var _ = func() error {
	var _ Client = (*Cluster)(nil)
	var _ Client = (*Agent)(nil)
	var _ Client = (*Noop)(nil)
	return errors.New("type assertion only, never returned")
}()

// gatewayMissing reports whether req needs an egress gateway on m that m
// does not report ready: a hostname-filtered create on any node, and a KMS
// create on a node that runs confidential guests, which adds STS and KMS
// names to its policy (capacity.Request.NeedsEgressGatewayIfConfidential).
// A peer that omits EgressGatewayReady is not ready (no unknown-allow
// rule, as for NeedsEgressGateway).
func gatewayMissing(req capacity.Request, m Member) bool {
	needs := req.NeedsEgressGateway || (req.NeedsEgressGatewayIfConfidential && m.Capacity.ConfidentialGuests)
	return needs && !m.Capacity.EgressGatewayReady
}

// noPlacementTargetError picks the sentinel for an empty candidate set. A
// request bound to one node by an artifact fails as ErrArtifactNodeUnavailable
// when that node was not a live capacity-reporting member — the artifact is
// gone with it, and waiting will not bring it back.
//
// A gateway-mode create that lost at least one peer only to the gateway rule
// fails as ErrNoEgressGatewayTarget so the client is told why: some node may
// have had room, none could filter hostnames.
//
// A request with a placement rule that no live worker's labels satisfy fails
// as ErrPlacementUnsatisfiable naming the rule: a 409, because waiting does
// not change a node's labels, and never a fallback to an unlabelled node.
//
// A confidential create that no live worker can take (none runs
// confidential guests on a build that takes the field, or none runs the
// profile) fails the same way, as ErrConfidentialUnavailable naming what is
// missing: never a fallback to an ordinary node. A plain firecracker-nitro
// create that only confidential nodes turned away, with no node in direct
// mode seen, is the mirror case: ErrPlacementUnsatisfiable
// (models.NitroDirectUnavailableError), never a confidential node.
//
// A create that names no runtime and is bound to one node (a built image,
// a snapshot only it holds) whose own default is weaker than the floor
// fails as models.ErrDefaultRuntimeTooWeak naming that default: a 409, since
// waiting does not change a node's default, and never the weaker runtime.
//
// Otherwise, when a worker that could run the request was turned away only
// for room (full), the cluster is at capacity: ErrClusterAtCapacity says so,
// and stays an ErrNoPlacementTarget for every existing 503 mapping.
//
// Neither refusal for a node-bound create names the node: the text reaches
// tenants. SelectPlacement logs the node (logBoundNodeRefusal).
func noPlacementTargetError(req capacity.Request, r candidateScan) error {
	if req.RequiredNodeID != "" && !r.requiredReachable {
		return ErrArtifactNodeUnavailable
	}
	// Set only under a floor a default can fall below, never runc or none.
	if r.requiredDefault != "" {
		return models.DefaultRuntimeTooWeakError(r.requiredDefault, req.DefaultRuntimeFloor)
	}
	if len(req.Labels) > 0 && !r.labelMatched {
		return models.PlacementUnsatisfiableError(req.Labels)
	}
	if req.NeedsConfidential && !r.confidentialMatched {
		if req.NeedsSealedEnv && r.sealedEnvMatched {
			return models.SealedEnvKeyUnavailableError()
		}
		if req.NeedsSealedEnv && r.profileMatched {
			return models.SealedEnvUnavailableError()
		}
		return models.ConfidentialUnavailableError(req.ConfidentialProfile, r.confidentialSeen)
	}
	if r.confidentialOnlySeen && !r.directNitroSeen {
		return models.NitroDirectUnavailableError(false)
	}
	if (req.NeedsEgressGateway || req.NeedsEgressGatewayIfConfidential) && r.rejects["egress_gateway"] > 0 {
		return ErrNoEgressGatewayTarget
	}
	if r.full {
		return ErrClusterAtCapacity
	}
	return ErrNoPlacementTarget
}
