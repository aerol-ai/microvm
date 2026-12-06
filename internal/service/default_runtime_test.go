package service

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A single node fills in its own default (SB_CONTAINER_RUNTIME) for a
// create that names no runtime, as it always did: the cluster fix places by
// that same rule and changes nothing here.
func TestSingleNodeNoRuntimeCreateGetsTheHostDefault(t *testing.T) {
	for _, def := range []string{models.RuntimeDocker, models.RuntimeGvisor} {
		t.Run(def, func(t *testing.T) {
			rt := &recordingRuntime{}
			svc, _, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.Runtime = def
			svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384,
				SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeGvisor}, DefaultRuntime: def},
				capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			if svc.DefaultRuntime() != def {
				t.Fatalf("DefaultRuntime() = %q, want %q", svc.DefaultRuntime(), def)
			}
			resp, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-default")
			if err != nil {
				t.Fatalf("CreateSandboxWithID: %v", err)
			}
			if rt.lastCreateReq.Runtime != def || resp.Runtime != def {
				t.Fatalf("runtime asked of the driver = %q, sandbox runtime = %q, want %q", rt.lastCreateReq.Runtime, resp.Runtime, def)
			}
			// A single node places nothing: a refused create that named no
			// runtime is returned as it was, with no cluster client and with
			// the single-node Noop the daemon attaches.
			if got := svc.ExplainRuntimeRefusal("", cluster.ErrNoPlacementTarget); got != cluster.ErrNoPlacementTarget {
				t.Fatalf("single node explained a no-runtime refusal: %v", got)
			}
			svc.AttachCluster(cluster.NewNoop("single", "http://single", ""))
			if got := svc.ExplainRuntimeRefusal("", cluster.ErrNoPlacementTarget); got != cluster.ErrNoPlacementTarget {
				t.Fatalf("single node with the Noop client explained a no-runtime refusal: %v", got)
			}
		})
	}
	if (*Service)(nil).DefaultRuntime() != "" {
		t.Fatal("a nil service has no default")
	}
}

func defaultMember(nodeID, def string, offered ...string) cluster.Member {
	return cluster.Member{NodeID: nodeID, Alive: true, Role: config.NodeRoleWorker,
		Capacity: capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 8192, SupportedRuntimes: offered, DefaultRuntime: def}}
}

// On a cluster, a placement refusal of a create that named no runtime names
// this node's default and the runtimes offered, but only when no node that
// takes sandboxes runs a default that meets it (as placement judges it:
// one it offers; an older build by what it offers, cluster
// WorkerDefaultRuntime). Every other refusal is returned as it was, and the
// status-deciding sentinel is kept.
func TestExplainDefaultRuntimeRefusalOnACluster(t *testing.T) {
	runc := defaultMember("runc-a", models.RuntimeDocker, models.RuntimeDocker)
	gvisor := defaultMember("gvisor-a", models.RuntimeGvisor, models.RuntimeGvisor)
	notOffered := defaultMember("odd-a", models.RuntimeDocker, models.RuntimeGvisor)
	olderBoth := defaultMember("old-a", "", models.RuntimeDocker, models.RuntimeGvisor)
	olderRunc := defaultMember("old-r", "", models.RuntimeDocker)
	olderGvisor := defaultMember("old-g", "", models.RuntimeGvisor)
	pullErr := errors.New("image pull failed")
	for _, tc := range []struct {
		name      string
		floor     string
		members   []cluster.Member
		err       error
		explained bool
	}{
		{"runc pool only, gVisor default", models.RuntimeGvisor, []cluster.Member{runc}, cluster.ErrNoPlacementTarget, true},
		{"older runc-only build, gVisor default", models.RuntimeGvisor, []cluster.Member{olderRunc}, cluster.ErrNoPlacementTarget, true},
		{"a default not offered, runc default", models.RuntimeDocker, []cluster.Member{notOffered}, cluster.ErrNoPlacementTarget, true},
		{"a gVisor pool exists", models.RuntimeGvisor, []cluster.Member{runc, gvisor}, cluster.ErrNoPlacementTarget, false},
		{"runc default, any pool", models.RuntimeDocker, []cluster.Member{gvisor}, cluster.ErrNoPlacementTarget, false},
		// Mid-upgrade, placement takes these, so the refusal was room.
		{"older build offering both, gVisor default", models.RuntimeGvisor, []cluster.Member{olderBoth}, cluster.ErrNoPlacementTarget, false},
		{"older gVisor-only build, gVisor default", models.RuntimeGvisor, []cluster.Member{olderGvisor}, cluster.ErrNoPlacementTarget, false},
		{"older build offering both, runc default", models.RuntimeDocker, []cluster.Member{olderBoth}, cluster.ErrNoPlacementTarget, false},
		{"not a placement refusal", models.RuntimeGvisor, []cluster.Member{runc}, pullErr, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := New(config.Config{EnableCluster: true, Runtime: tc.floor}, nil, nil, nil, nil, nil, nil, nil, nil)
			svc.AttachCluster(membersOnly{Noop: cluster.NewNoop("gw", "http://gw", ""), members: tc.members})
			got := svc.ExplainRuntimeRefusal("", tc.err)
			var notOfferedErr *models.DefaultRuntimeNotOfferedError
			if !tc.explained {
				if got != tc.err {
					t.Fatalf("ExplainRuntimeRefusal = %v, want %v unchanged", got, tc.err)
				}
				return
			}
			if !errors.As(got, &notOfferedErr) || notOfferedErr.Default != tc.floor || !errors.Is(got, cluster.ErrNoPlacementTarget) {
				t.Fatalf("ExplainRuntimeRefusal = %#v, want a DefaultRuntimeNotOfferedError for %q that is still a no-target", got, tc.floor)
			}
			if again := svc.ExplainRuntimeRefusal("", got); again != got {
				t.Fatalf("explained twice: %v", again)
			}
		})
	}
	svc := New(config.Config{EnableCluster: true, Runtime: models.RuntimeGvisor}, nil, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(membersOnly{Noop: cluster.NewNoop("gw", "http://gw", ""), members: []cluster.Member{runc}})
	var e *models.DefaultRuntimeNotOfferedError
	if !errors.As(svc.ExplainRuntimeRefusal("", cluster.ErrNoPlacementTarget), &e) || !slices.Equal(e.Offered, []string{models.RuntimeDocker}) {
		t.Fatalf("offered = %+v, want docker", e)
	}
}
