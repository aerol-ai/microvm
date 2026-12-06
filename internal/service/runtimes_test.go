package service

import (
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// runtimeOffersCluster is a cluster client that holds members' capacity the
// way a server's lease overlay (or a worker's control-plane answer) does.
// It counts Members() reads: on a worker each one is a control-plane call.
type runtimeOffersCluster struct {
	*cluster.Noop
	members []cluster.Member
	reads   atomic.Int32
	// fv is the active cluster version the client reads; fvReads counts
	// the reads (on a worker or gateway, each is a control-plane call).
	fv      int
	fvReads atomic.Int32
}

func (c *runtimeOffersCluster) ActiveFSMOpsVersion() int {
	c.fvReads.Add(1)
	return c.fv
}

func (c *runtimeOffersCluster) Members() []cluster.Member {
	c.reads.Add(1)
	return c.members
}

// runtimeOffersServer adds the one-read drained set and the deny list a
// server and an agent both have.
type runtimeOffersServer struct {
	*runtimeOffersCluster
	drained map[string]bool
	denied  map[string]bool
}

func (c *runtimeOffersServer) DrainedNodes() map[string]bool { return c.drained }
func (c *runtimeOffersServer) IsNodeDenied(id string) bool   { return c.denied[id] }

// IsNodeDrained must never be asked per member: on a worker each answer is
// a control-plane round trip.
func (c *runtimeOffersServer) IsNodeDrained(string) bool {
	panic("RuntimeOffers asked IsNodeDrained per member")
}

func offerMember(id, role string, runtimes ...string) cluster.Member {
	return cluster.Member{NodeID: id, Role: role, Alive: true,
		Capacity: capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, SupportedRuntimes: runtimes}}
}

func TestRuntimeOffersSingleNode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		admitter *capacity.Admitter
		want     map[string]int
	}{
		{"no admitter", nil, map[string]int{}},
		{"default docker", capacity.New(capacity.HostInfo{CPUCores: 4, MemoryTotalMB: 8192}, capacity.Limits{}, nil),
			map[string]int{models.RuntimeDocker: 1}},
		{"declared", capacity.New(capacity.HostInfo{CPUCores: 4, MemoryTotalMB: 8192,
			SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeGvisor, models.RuntimeFirecracker}}, capacity.Limits{}, nil),
			map[string]int{models.RuntimeDocker: 1, models.RuntimeGvisor: 1, models.RuntimeFirecracker: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{}, admitter: tc.admitter}
			if got := svc.RuntimeOffers(); !maps.Equal(got, tc.want) {
				t.Fatalf("offers = %v, want %v", got, tc.want)
			}
		})
	}
	// Cluster mode with no client attached falls back to this node's own.
	svc := &Service{cfg: config.Config{EnableCluster: true},
		admitter: capacity.New(capacity.HostInfo{CPUCores: 4, MemoryTotalMB: 8192}, capacity.Limits{}, nil)}
	if got := svc.RuntimeOffers(); !maps.Equal(got, map[string]int{models.RuntimeDocker: 1}) {
		t.Fatalf("cluster without a client = %v", got)
	}
}

// TestRuntimeOffersCluster: a member counts when placement would consider
// it at all (alive, not restarting, a sandbox-owning role, a fresh capacity
// heartbeat, not drained, not deleted), whether or not it has room. Each
// member counts a name once.
func TestRuntimeOffersCluster(t *testing.T) {
	stale := offerMember("stale", "worker", models.RuntimeIsolate)
	stale.CapacityStale = true
	dead := offerMember("dead", "worker", models.RuntimeIsolate)
	dead.Alive = false
	restarting := offerMember("restarting", "worker", models.RuntimeIsolate)
	restarting.Restarting = true
	noHeartbeat := offerMember("no-heartbeat", "worker", models.RuntimeIsolate)
	noHeartbeat.Capacity.HostCPUCores, noHeartbeat.Capacity.HostMemoryTotalMB = 0, 0
	full := offerMember("full", "worker", models.RuntimeWasm)
	full.Capacity.CanAdmit = false
	full.Capacity.Reasons = []string{"memory"}
	members := []cluster.Member{
		offerMember("w1", "worker", models.RuntimeDocker, models.RuntimeFirecracker),
		offerMember("w2", "worker", models.RuntimeDocker, models.RuntimeDocker, ""),
		offerMember("mixed", "", models.RuntimeGvisor), // a pre-role build reads as mixed
		offerMember("legacy", "worker"),                // pre-field: claims nothing
		offerMember("srv", "server", models.RuntimeIsolate),
		offerMember("gw", "ingress", models.RuntimeIsolate),
		offerMember("drained", "worker", models.RuntimeIsolate),
		offerMember("deleted", "worker", models.RuntimeIsolate),
		stale, dead, restarting, noHeartbeat, full,
	}
	base := &runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""), members: members}
	for _, tc := range []struct {
		name   string
		client cluster.Client
		want   map[string]int
	}{
		{"server", &runtimeOffersServer{runtimeOffersCluster: base,
			drained: map[string]bool{"drained": true}, denied: map[string]bool{"deleted": true}},
			map[string]int{models.RuntimeDocker: 2, models.RuntimeFirecracker: 1, models.RuntimeGvisor: 1, models.RuntimeWasm: 1}},
		// A client with no one-read drained set and no deny list: drained
		// and deleted members count, rather than one call per member.
		{"client without the sets", base,
			map[string]int{models.RuntimeDocker: 2, models.RuntimeFirecracker: 1, models.RuntimeGvisor: 1, models.RuntimeWasm: 1, models.RuntimeIsolate: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{EnableCluster: true}}
			svc.AttachCluster(tc.client)
			if got := svc.RuntimeOffers(); !maps.Equal(got, tc.want) {
				t.Fatalf("offers = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRuntimeOffersCache: in a cluster the answer is read once per TTL, so
// a burst of callers on a worker makes one control-plane call, and no
// caller can change what the next one reads.
func TestRuntimeOffersCache(t *testing.T) {
	stub := &runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""),
		members: []cluster.Member{offerMember("w1", "worker", models.RuntimeDocker)}}
	svc := &Service{cfg: config.Config{EnableCluster: true}}
	svc.AttachCluster(stub)
	now := time.Unix(1_700_000_000, 0)
	svc.runtimeOffers.now = func() time.Time { return now }

	first := svc.RuntimeOffers()
	first[models.RuntimeDocker] = 99
	stub.members = append(stub.members, offerMember("w2", "worker", models.RuntimeDocker))
	now = now.Add(runtimeOffersTTL - time.Millisecond)
	if got := svc.RuntimeOffers(); got[models.RuntimeDocker] != 1 || stub.reads.Load() != 1 {
		t.Fatalf("inside the TTL: offers %v after %d reads, want the cached {docker:1} after 1", got, stub.reads.Load())
	}
	now = now.Add(time.Millisecond)
	if got := svc.RuntimeOffers(); got[models.RuntimeDocker] != 2 || stub.reads.Load() != 2 {
		t.Fatalf("after the TTL: offers %v after %d reads, want {docker:2} after 2", got, stub.reads.Load())
	}
}

// fleetMember is a worker with free room, a pool label and a privilege
// mode, as its capacity heartbeat reports them.
func fleetMember(id, pool, mode string, cpu float64, memMB int, runtimes ...string) cluster.Member {
	m := offerMember(id, "worker", runtimes...)
	m.Capacity.AvailableCPU, m.Capacity.AvailableMemoryMB, m.Capacity.PrivilegeMode = cpu, memMB, mode
	if pool != "" {
		m.Capacity.Labels = map[string]string{models.NodePoolLabel: pool, "tier": "pci"}
	}
	return m
}

// TestListRuntimesFreeAndPodMode: fleet admins get each runtime's free
// room per node pool, from the members the cache already holds; nobody
// else does. A runtime only pod-mode nodes offer loses snapshots, pause
// and moves for everyone; one a non-pod node still offers keeps them.
func TestListRuntimesFreeAndPodMode(t *testing.T) {
	nitro1 := fleetMember("n1", "nitro", "single", 2, 8192, models.RuntimeGvisor, models.RuntimeFirecrackerNitro)
	nitro1.Capacity.SlotPools = []capacity.SlotPool{{Name: capacity.SlotPoolNitroVcpus, Runtimes: []string{models.RuntimeFirecrackerNitro}, Total: 20, Free: 15}}
	nitro1.Capacity.NitroMemoryFreeMB = intPtr(4096)
	nitro2 := fleetMember("n2", "nitro", "single", 1.255, 1024, models.RuntimeGvisor, models.RuntimeFirecrackerNitro) // an older build: no Nitro figures
	// A newer pool: n3 reports both Nitro figures, n4 only its vCPUs (a
	// server-and-worker node: its own lease has no pool memory).
	nitro3 := fleetMember("n3", "nitro-new", "single", 4, 4096, models.RuntimeFirecrackerNitro)
	nitro3.Capacity.SlotPools = []capacity.SlotPool{{Name: capacity.SlotPoolNitroVcpus, Runtimes: []string{models.RuntimeFirecrackerNitro}, Total: 20, Free: 10}}
	nitro3.Capacity.NitroMemoryFreeMB = intPtr(2048)
	nitro4 := fleetMember("n4", "nitro-new", "single", 1, 512, models.RuntimeFirecrackerNitro)
	nitro4.Capacity.SlotPools = nitro3.Capacity.SlotPools
	members := []cluster.Member{
		nitro1, nitro2, nitro3, nitro4,
		fleetMember("p1", "pods", "pod", 24, 98304, models.RuntimeGvisor, models.RuntimeDocker),
		fleetMember("p2", "pods", "pod", 20, 65536, models.RuntimeDocker),
		fleetMember("vm", "", "", 3.5, 2048, models.RuntimeWasm),
	}
	client := &runtimeOffersCluster{Noop: cluster.NewNoop("srv", "http://srv", ""), members: members}
	svc := &Service{cfg: config.Config{EnableCluster: true}}
	svc.AttachCluster(client)

	admin := svc.ListRuntimes(true)
	byName := map[string]models.RuntimeListEntry{}
	for _, e := range admin.Runtimes {
		byName[e.Name] = e
	}
	for _, tc := range []struct {
		runtime string
		want    []models.RuntimeFree
	}{
		// A Nitro figure shows only when every node in the pool reported it:
		// "nitro" has an older build (neither), "nitro-new" a node with no
		// pool memory (vCPUs only).
		{models.RuntimeFirecrackerNitro, []models.RuntimeFree{{Pool: "nitro", Nodes: 2, CPU: 3.26, MemoryMB: 9216},
			{Pool: "nitro-new", Nodes: 2, CPU: 5, MemoryMB: 4608, NitroVCPUs: intPtr(20)}}},
		// gVisor is on Nitro and pod-mode nodes: one entry per pool, sorted.
		{models.RuntimeGvisor, []models.RuntimeFree{{Pool: "nitro", Nodes: 2, CPU: 3.26, MemoryMB: 9216}, {Pool: "pods", Nodes: 1, CPU: 24, MemoryMB: 98304}}},
		{models.RuntimeDocker, []models.RuntimeFree{{Pool: "pods", Nodes: 2, CPU: 44, MemoryMB: 163840}}},
		{models.RuntimeWasm, []models.RuntimeFree{{Nodes: 1, CPU: 3.5, MemoryMB: 2048}}},
		{models.RuntimeIsolate, nil},
	} {
		got := byName[tc.runtime].Free
		if len(got) != len(tc.want) {
			t.Fatalf("%s free = %+v, want %+v", tc.runtime, got, tc.want)
		}
		for i := range tc.want {
			g, w := got[i], tc.want[i]
			if g.Pool != w.Pool || g.Nodes != w.Nodes || g.CPU != w.CPU || g.MemoryMB != w.MemoryMB ||
				!sameOptional(g.NitroVCPUs, w.NitroVCPUs) || !sameOptional(g.NitroMemoryMB, w.NitroMemoryMB) {
				t.Errorf("%s free[%d] = %+v, want %+v", tc.runtime, i, g, w)
			}
		}
	}
	// docker: only pod-mode nodes offer it, so pod mode's limits show.
	// gvisor: a Nitro node offers it too, so it keeps its own row.
	table := map[string]models.RuntimeFeatures{}
	for _, row := range models.RuntimeTable() {
		table[row.Name] = row.Features
	}
	if f := byName[models.RuntimeDocker].Features; f.Snapshots || f.Pause || f.Moves != models.MovesNone || f.WarmPool != models.WarmPoolKindParked {
		t.Errorf("docker on pod-mode nodes only = %+v, want no snapshots, pause or moves, and the warm pool kept", f)
	}
	if f := byName[models.RuntimeGvisor].Features; f != table[models.RuntimeGvisor] {
		t.Errorf("gvisor, offered by a non-pod node too = %+v, want the table's %+v", f, table[models.RuntimeGvisor])
	}

	tenant := svc.ListRuntimes(false)
	for _, e := range tenant.Runtimes {
		if e.Free != nil || e.Nodes != nil {
			t.Errorf("%s: a non-admin sees free room or node counts: %+v", e.Name, e)
		}
		if e.Name == models.RuntimeDocker && e.Features.Snapshots {
			t.Errorf("a non-admin sees docker snapshots on a pod-mode fleet")
		}
	}
	// One Members() read served both callers (the shared 5 s cache), and
	// what one caller got cannot change the next answer.
	if n := client.reads.Load(); n != 1 {
		t.Fatalf("Members() read %d times, want 1", n)
	}
	// The cache hands out copies: an in-package reader of offers() cannot
	// change what the next one gets either.
	o := svc.offers()
	o.free[models.RuntimeDocker][0].Nodes = 99
	o.podNodes[models.RuntimeDocker] = 0
	if again := svc.offers(); again.free[models.RuntimeDocker][0].Nodes != 2 || again.podNodes[models.RuntimeDocker] != 2 {
		t.Fatalf("a reader changed the cached offers: %+v %+v", again.free[models.RuntimeDocker], again.podNodes)
	}
	admin.Runtimes[0].Free = nil
	byName[models.RuntimeFirecrackerNitro].Free[0].Nodes = 99
	again := svc.ListRuntimes(true)
	for _, e := range again.Runtimes {
		if e.Name == models.RuntimeFirecrackerNitro && e.Free[0].Nodes != 2 {
			t.Fatalf("a caller changed the cached free room: %+v", e.Free)
		}
	}
}

func sameOptional(a, b *int) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// TestListRuntimesSingleNodeFree: a single node reads its own capacity,
// Nitro figures included, only for a fleet admin; a pod-mode node clears
// pod mode's features from each runtime it offers.
func TestListRuntimesSingleNodeFree(t *testing.T) {
	host := capacity.HostInfo{CPUCores: 4, MemoryTotalMB: 8192, SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecrackerNitro}}
	for _, tc := range []struct {
		name   string
		cfg    config.Config
		fc     *nitroPoolRuntime
		nitro  *models.RuntimeFree
		podRow bool
	}{
		{name: "nitro node", cfg: config.Config{},
			fc: &nitroPoolRuntime{ok: true, pool: capacity.SlotPool{Name: capacity.SlotPoolNitroVcpus, Runtimes: []string{models.RuntimeFirecrackerNitro}, Total: 20, Free: 12},
				memOK: true, memFree: 3000},
			nitro: &models.RuntimeFree{Nodes: 1, NitroVCPUs: intPtr(12), NitroMemoryMB: intPtr(3000)}},
		{name: "device reports no pool", cfg: config.Config{}, fc: &nitroPoolRuntime{},
			nitro: &models.RuntimeFree{Nodes: 1}},
		{name: "pod mode", cfg: config.Config{ContainerEngine: models.ContainerEngineKubepod}, podRow: true,
			nitro: &models.RuntimeFree{Nodes: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: tc.cfg, admitter: capacity.New(host, capacity.Limits{}, nil)}
			if tc.fc != nil {
				svc.firecracker = *tc.fc
			}
			snap := svc.Capacity()
			if tc.fc != nil && tc.fc.memOK && (snap.NitroMemoryFreeMB == nil || *snap.NitroMemoryFreeMB != tc.fc.memFree) {
				t.Fatalf("Capacity().NitroMemoryFreeMB = %v, want %d", snap.NitroMemoryFreeMB, tc.fc.memFree)
			}
			if (tc.fc == nil || !tc.fc.memOK) && snap.NitroMemoryFreeMB != nil {
				t.Fatalf("Capacity().NitroMemoryFreeMB = %d with no pool reported", *snap.NitroMemoryFreeMB)
			}
			for _, e := range svc.ListRuntimes(false).Runtimes {
				if e.Free != nil {
					t.Fatalf("%s: a non-admin sees free room", e.Name)
				}
			}
			for _, e := range svc.ListRuntimes(true).Runtimes {
				switch e.Name {
				case models.RuntimeFirecrackerNitro:
					if len(e.Free) != 1 || e.Free[0].Nodes != 1 || e.Free[0].CPU != snap.AvailableCPU || e.Free[0].MemoryMB != snap.AvailableMemoryMB ||
						!sameOptional(e.Free[0].NitroVCPUs, tc.nitro.NitroVCPUs) || !sameOptional(e.Free[0].NitroMemoryMB, tc.nitro.NitroMemoryMB) {
						t.Fatalf("nitro free = %+v, want %+v with the node's CPU and memory", e.Free, tc.nitro)
					}
				case models.RuntimeDocker:
					if len(e.Free) != 1 || e.Free[0].NitroVCPUs != nil {
						t.Fatalf("docker free = %+v, want one entry with no Nitro figures", e.Free)
					}
					if e.Features.Snapshots == tc.podRow {
						t.Fatalf("docker snapshots = %v on a node with pod mode %v", e.Features.Snapshots, tc.podRow)
					}
				case models.RuntimeGvisor:
					if e.Free != nil {
						t.Fatalf("gvisor is not offered here but has free room %+v", e.Free)
					}
				}
			}
		})
	}
}
