package service

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/envbox"
	"github.com/aerol-ai/microvm/pkg/models"
	"golang.org/x/sync/singleflight"
)

// runtimeOffersTTL bounds how stale a cluster's runtime offers may be. On a
// worker or gateway, Members() is one control-plane call that carries every
// member's capacity (about 850 bytes a member, so ~1.7 MB at 2,000 nodes).
// The cache makes that at most one call per node per TTL, however many
// callers list runtimes. A runtime appears or goes away only when an
// operator changes a node, so a few seconds of lag costs nothing.
const runtimeOffersTTL = 5 * time.Second

// fleetOffers is what the nodes that take sandboxes offer now, read in one
// pass over them: runtime names, and confidential guests.
type fleetOffers struct {
	// runtimes counts, per runtime name, the nodes that offer it.
	runtimes map[string]int
	// confidentialNodes counts the nodes whose Firecracker guests are
	// confidential (capacity.Snapshot.ConfidentialGuests).
	confidentialNodes int
	// profiles holds the profile of each such node on a build that takes
	// the create's confidential field (Snapshot.ConfidentialProfile): the
	// nodes a confidential create can be placed on.
	profiles []string
	// sealedEnvNodes counts those that open a create's sealed env
	// (Snapshot.SealedEnv).
	sealedEnvNodes int
	// defaults counts, per default runtime, the nodes that would run a
	// create that names none on it, as placement judges them
	// (cluster.WorkerDefaultRuntime): a default they offer. An older build
	// that offers docker keeps placement's old guess and counts under "",
	// which takes such a create under any floor.
	defaults map[string]int
	// podNodes counts, per runtime name, the nodes that offer it in pod
	// mode (Snapshot.PrivilegeMode "pod"): GET /v1/runtimes clears what pod
	// mode cannot do from a runtime only pod-mode nodes offer.
	podNodes map[string]int
	// free is the free room per runtime name and node pool, read in the
	// same pass from the same members, for fleet admins. Nil on a single
	// node, where ListRuntimes reads its own capacity, and only for an
	// admin.
	free map[string][]models.RuntimeFree
}

// clone is a copy no caller can change the cache through.
func (o fleetOffers) clone() fleetOffers {
	out := fleetOffers{runtimes: maps.Clone(o.runtimes), confidentialNodes: o.confidentialNodes, profiles: slices.Clone(o.profiles),
		sealedEnvNodes: o.sealedEnvNodes, defaults: maps.Clone(o.defaults), podNodes: maps.Clone(o.podNodes)}
	if o.free != nil {
		// The entries' Nitro pointers are never written once built (AddNitro*
		// replaces them), so cloning the slices is enough.
		out.free = make(map[string][]models.RuntimeFree, len(o.free))
		for name, pools := range o.free {
			out.free[name] = slices.Clone(pools)
		}
	}
	return out
}

// defaultMeets reports whether some node would take a create that names no
// runtime under floor, as placement judges it (cluster runtimeFor): its own
// default meets floor, or it is an older build still on the docker guess.
func (o fleetOffers) defaultMeets(floor string) bool {
	for def, n := range o.defaults {
		if n > 0 && (def == "" || models.DefaultRuntimeMeetsFloor(def, floor)) {
			return true
		}
	}
	return false
}

// runtimeOffersCache holds the last cluster answer and makes concurrent
// misses share one Members() read.
type runtimeOffersCache struct {
	mu      sync.Mutex
	offers  fleetOffers
	loaded  bool
	expires time.Time
	group   singleflight.Group
	// now is the clock; nil is time.Now. Tests set it.
	now func() time.Time
}

func (c *runtimeOffersCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *runtimeOffersCache) fresh() (fleetOffers, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded || !c.clock().Before(c.expires) {
		return fleetOffers{}, false
	}
	return c.offers, true
}

// get returns the cached offers or loads them once for every waiting caller.
// The result is a copy: one caller cannot change what the next one reads.
func (c *runtimeOffersCache) get(load func() fleetOffers) fleetOffers {
	if offers, ok := c.fresh(); ok {
		return offers.clone()
	}
	v, _, _ := c.group.Do("offers", func() (any, error) {
		if offers, ok := c.fresh(); ok {
			return offers, nil
		}
		offers := load()
		c.mu.Lock()
		c.offers, c.loaded, c.expires = offers, true, c.clock().Add(runtimeOffersTTL)
		c.mu.Unlock()
		return offers, nil
	})
	return v.(fleetOffers).clone()
}

// RuntimeOffers reports, per runtime name, how many nodes offer it now: the
// names each node advertises (capacity.Snapshot.SupportedRuntimes, the list
// placement filters on). It reads only what this node already holds, and
// asks no worker: a single node reads its own admitter; a cluster node reads
// the members' last capacity heartbeats. Read-only; safe to call any number
// of times.
func (s *Service) RuntimeOffers() map[string]int {
	return s.offers().runtimes
}

// ListRuntimes is the body of GET /v1/runtimes: the runtime table joined
// with RuntimeOffers, and firecracker-nitro marked confidential while some
// node runs confidential guests. withNodes adds the node counts (fleet
// admins). Reads what RuntimeOffers reads, once.
//
// Two more marks come from the same read. A runtime that only pod-mode
// nodes offer loses snapshots, pause and moves (MarkPodMode), for every
// caller. withNodes also adds each runtime's free room per node pool
// (SetFree): on a cluster node from the members it already holds, cached
// with the rest; on a single node from its own capacity, read only for
// such a caller.
func (s *Service) ListRuntimes(withNodes bool) models.ListRuntimesResponse {
	offers := s.offers()
	out := models.ListRuntimes(offers.runtimes, withNodes)
	out.MarkConfidential(offers.confidentialNodes > 0)
	out.MarkPodMode(offers.podOnly())
	if withNodes {
		free := offers.free
		if free == nil {
			free = s.localFree(offers.runtimes)
		}
		out.SetFree(free)
	}
	return out
}

// podOnly is the runtimes that some node offers and every node that offers
// them serves in pod mode. While a pool switches, a runtime some non-pod
// node still offers keeps its features: a create may land there.
func (o fleetOffers) podOnly() map[string]bool {
	var out map[string]bool
	for name, n := range o.podNodes {
		if n > 0 && n >= o.runtimes[name] {
			if out == nil {
				out = map[string]bool{}
			}
			out[name] = true
		}
	}
	return out
}

// localFree is a single node's free room under each runtime it offers,
// from its own capacity (Service.Capacity, what /v1/capacity serves).
func (s *Service) localFree(runtimes map[string]int) map[string][]models.RuntimeFree {
	snap := s.Capacity()
	free := freeByRuntime{}
	for name, n := range runtimes {
		if n > 0 {
			free.add(name, snap)
		}
	}
	return free.list()
}

// freeByRuntime adds up free room per runtime name and node pool.
type freeByRuntime map[string]map[string]*freeEntry

// freeEntry is one pool's sum, with how many of its nodes reported each
// Nitro figure: list keeps a figure only when all of them did, so a pool
// where some node reports none (an older build; a server-and-worker node,
// whose own view comes from its lease) never reads as having only the
// room the others report.
type freeEntry struct {
	models.RuntimeFree
	nitroVCPUNodes, nitroMemNodes int
}

// add counts one node that offers runtime: its admitter's free CPU and
// memory and, for firecracker-nitro, its free Nitro vCPUs and pool memory
// when it reports them. The pool is the node's NodePoolLabel.
func (f freeByRuntime) add(runtime string, snap capacity.Snapshot) {
	pool := snap.Labels[models.NodePoolLabel]
	byPool := f[runtime]
	if byPool == nil {
		byPool = map[string]*freeEntry{}
		f[runtime] = byPool
	}
	e := byPool[pool]
	if e == nil {
		e = &freeEntry{RuntimeFree: models.RuntimeFree{Pool: pool}}
		byPool[pool] = e
	}
	e.Nodes++
	e.CPU += max(snap.AvailableCPU, 0)
	e.MemoryMB += max(snap.AvailableMemoryMB, 0)
	if runtime != models.RuntimeFirecrackerNitro {
		return
	}
	for _, p := range snap.SlotPools {
		if p.Name == capacity.SlotPoolNitroVcpus {
			e.AddNitroVCPUs(p.Free)
			e.nitroVCPUNodes++
			break
		}
	}
	if snap.NitroMemoryFreeMB != nil {
		e.AddNitroMemoryMB(*snap.NitroMemoryFreeMB)
		e.nitroMemNodes++
	}
}

// list is the entries per runtime, CPU rounded to hundredths so sums of
// fractions read cleanly, and each Nitro figure kept only when every node
// in the entry reported it. Never nil: a cluster with no member has no
// free room, which is not the same as not having read it.
func (f freeByRuntime) list() map[string][]models.RuntimeFree {
	out := make(map[string][]models.RuntimeFree, len(f))
	for name, byPool := range f {
		for _, e := range byPool {
			free := e.RuntimeFree
			free.CPU = math.Round(free.CPU*100) / 100
			if e.nitroVCPUNodes < free.Nodes {
				free.NitroVCPUs = nil
			}
			if e.nitroMemNodes < free.Nodes {
				free.NitroMemoryMB = nil
			}
			out[name] = append(out[name], free)
		}
	}
	return out
}

// ConfidentialInfo is the body of GET /v1/confidential: whether a create
// with the confidential field can be placed now, and the profiles it can
// ask for. It reads what RuntimeOffers reads (a cluster node: the members'
// last heartbeats, at most once per runtimeOffersTTL) and names no node.
// Read-only.
//
// For a sealed env it adds what a client seals to: the caller's owner, as
// the sandbox's guest will measure it, and, while some node opens a sealed
// env, the customer's env key. The key is this node's own setting
// (SB_CONFIDENTIAL_ENV_KEY_ARN, SB_CONFIDENTIAL_ENV_PUBLIC_KEY), so every
// node that answers the API (servers, and on Kubernetes the gateways) must
// carry the workers' key: a node without it names none, and a client then
// has nothing to seal to; a node with another key names one no worker
// opens, and the worker refuses the create (409 confidential_unavailable).
// Only a public key: nothing here opens a box.
func (s *Service) ConfidentialInfo(ctx context.Context) models.ConfidentialInfo {
	offers := s.offers()
	out := models.NewConfidentialInfo(offers.profiles)
	out.Owner = OwnerRefForCreate(ctx)
	if key := strings.TrimSpace(s.cfg.ConfidentialEnvKeyARN); offers.sealedEnvNodes > 0 && key != "" && len(s.cfg.ConfidentialEnvPublicKey) > 0 {
		out.EnvKey = &models.ConfidentialEnvKey{KeyARN: key, PublicKey: slices.Clone(s.cfg.ConfidentialEnvPublicKey), Alg: envbox.Version}
	}
	return out
}

// offers is what the nodes that take sandboxes offer now: this node's own
// on a single node, the members' on a cluster node.
func (s *Service) offers() fleetOffers {
	if !s.ClusterEnabled() {
		return s.localOffers()
	}
	c := s.Cluster()
	if c == nil {
		return s.localOffers()
	}
	return s.runtimeOffers.get(func() fleetOffers { return clusterOffers(c) })
}

// DefaultRuntime is the runtime this node gives a create that names none
// (SB_CONTAINER_RUNTIME), the same one CreateSandbox fills in. On a cluster
// node that places a create it is the floor: placement sends a create that
// names no runtime only to a node whose own default meets it.
func (s *Service) DefaultRuntime() string {
	if s == nil {
		return ""
	}
	return s.cfg.Runtime
}

// ExplainRuntimeRefusal names the runtimes this deployment offers on a
// refused create that asked for one it does not offer
// (plans/security-gaps-m1-m4.md §11, R18). The create still fails as it
// did: the result unwraps to err, so its HTTP status and every errors.Is
// check are unchanged, and nothing is swapped for the runtime asked for.
// The names come from RuntimeOffers, the data GET /v1/runtimes reads, and
// are names only: never a node or a count.
//
// It runs only after a create has failed, so a create that succeeds does
// no extra work. A refusal of a runtime that is offered (a full cluster, a
// bad image) is returned as it is. On a cluster node RuntimeOffers is one
// cached Members() read at most every runtimeOffersTTL.
func (s *Service) ExplainRuntimeRefusal(runtime string, err error) error {
	runtime = strings.TrimSpace(runtime)
	if err == nil {
		return err
	}
	if runtime == "" {
		return s.explainDefaultRuntimeRefusal(err)
	}
	var explained *models.RuntimeNotOfferedError
	if errors.As(err, &explained) {
		return err
	}
	offered := models.OfferedRuntimes(s.RuntimeOffers())
	if slices.Contains(offered, runtime) {
		return err
	}
	return &models.RuntimeNotOfferedError{Runtime: runtime, Offered: offered, Err: err}
}

// explainDefaultRuntimeRefusal is ExplainRuntimeRefusal for a create that
// named no runtime: a cluster placement refusal, on a cluster where no node
// that takes sandboxes runs a default that meets this node's
// (DefaultRuntime), names this node's default and the runtimes offered, so
// the caller can name one. Without it the refusal read like a full cluster.
// Every other refusal, and every refusal on a single node (which fills in
// its own default and places nothing), is returned as it is. Refusal path
// only; it reads what RuntimeOffers reads.
func (s *Service) explainDefaultRuntimeRefusal(err error) error {
	if !s.ClusterEnabled() || s.Cluster() == nil || !errors.Is(err, cluster.ErrNoPlacementTarget) {
		return err
	}
	var explained *models.DefaultRuntimeNotOfferedError
	if errors.As(err, &explained) {
		return err
	}
	offers := s.offers()
	floor := s.DefaultRuntime()
	if offers.defaultMeets(floor) {
		return err
	}
	return &models.DefaultRuntimeNotOfferedError{Default: floor, Offered: models.OfferedRuntimes(offers.runtimes), Err: err}
}

// localOffers is a single node's offers: what its admitter admits, and its
// own Firecracker driver for confidential guests. No admitter (tests)
// offers no runtime.
func (s *Service) localOffers() fleetOffers {
	offers := fleetOffers{runtimes: map[string]int{}}
	if s.admitter != nil {
		for _, name := range s.admitter.SupportedRuntimes() {
			offers.runtimes[name] = 1
		}
	}
	// A pod-mode node offers each of its runtimes in pod mode (the daemon
	// reports the same in its capacity, hostPrivilegeMode).
	if s.cfg.ContainerEngine == models.ContainerEngineKubepod {
		offers.podNodes = maps.Clone(offers.runtimes)
	}
	if profile, ok := s.confidentialProfile(); ok {
		offers.confidentialNodes = 1
		offers.profiles = []string{profile}
	}
	if s.confidentialSealedEnv() {
		offers.sealedEnvNodes = 1
	}
	return offers
}

// clusterOffers counts, per runtime name, the members a create could
// be placed on now as far as the runtime goes: the static checks placement
// makes before it looks at free room (placementFilter.scan in
// internal/cluster). A member that is full still counts: it offers the
// runtime, and room comes and goes by the second.
//
// The drained set is read once, and only from a client that holds it in one
// read (cluster.DrainedNodesReader). Asking IsNodeDrained per member would
// be one control-plane call per member on a worker.
//
// The same pass reads each member's confidential guests: placement sends a
// confidential create only to a member that reports a profile, so only
// those make it available.
func clusterOffers(c cluster.Client) fleetOffers {
	var drained map[string]bool
	if reader, ok := c.(cluster.DrainedNodesReader); ok {
		drained = reader.DrainedNodes()
	}
	denied, _ := c.(cluster.DeniedNodeChecker)
	offers := fleetOffers{runtimes: map[string]int{}, defaults: map[string]int{}, podNodes: map[string]int{}}
	free := freeByRuntime{}
	for _, m := range c.Members() {
		if !memberTakesSandboxes(m) || drained[m.NodeID] || (denied != nil && denied.IsNodeDenied(m.NodeID)) {
			continue
		}
		seen := make(map[string]bool, len(m.Capacity.SupportedRuntimes))
		for _, name := range m.Capacity.SupportedRuntimes {
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			offers.runtimes[name]++
			if m.Capacity.PrivilegeMode == models.PrivilegeModePod {
				offers.podNodes[name]++
			}
			free.add(name, m.Capacity)
		}
		// The default it would fill in, as placement judges it, when it
		// offers it (placement refuses it otherwise). An older build still
		// on the docker guess counts under "".
		switch def, guessed := cluster.WorkerDefaultRuntime(m.Capacity); {
		case guessed:
			offers.defaults[""]++
		case def != "" && (len(seen) == 0 || seen[def]):
			offers.defaults[def]++
		}
		if m.Capacity.ConfidentialGuests {
			offers.confidentialNodes++
			if p := m.Capacity.ConfidentialProfile; p != "" {
				offers.profiles = append(offers.profiles, p)
				// Placement's own rule for a sealed env (cluster
				// confidentialFits): a profile and the flag.
				if m.Capacity.SealedEnv {
					offers.sealedEnvNodes++
				}
			}
		}
	}
	offers.free = free.list()
	// A sealed env needs cluster version ConfidentialEnvFSMOpsVersion on
	// every server: below it a server refuses the create (Cluster
	// confidentialRecord). So a cluster below it, or one whose version
	// this client cannot read, offers no sealed env, and GET
	// /v1/confidential names no env key for a create to seal to. Read only
	// when some member opens one: on a worker or gateway it is a
	// control-plane call (cluster.Agent, cached).
	if offers.sealedEnvNodes > 0 {
		if v, ok := c.(activeVersionReader); !ok || v.ActiveFSMOpsVersion() < cluster.ConfidentialEnvFSMOpsVersion {
			offers.sealedEnvNodes = 0
		}
	}
	return offers
}

// activeVersionReader is a cluster client that reads the active cluster
// version: a server from its FSM (cluster.Cluster), a worker or gateway
// from a server (cluster.Agent).
type activeVersionReader interface{ ActiveFSMOpsVersion() int }

// memberTakesSandboxes reports whether placement would consider m at all:
// alive, not restarting, a role that runs sandboxes, and a fresh capacity
// heartbeat (the same test as cluster's hasCapacitySnapshot). A member with
// an empty runtime list is a build older than the field; placement lets it
// take any runtime, but this list claims only what a node reports.
func memberTakesSandboxes(m cluster.Member) bool {
	return m.Alive && !m.Restarting && cluster.CanOwnSandboxRole(m.Role) &&
		!m.CapacityStale && (m.Capacity.HostCPUCores > 0 || m.Capacity.HostMemoryTotalMB > 0)
}
