package clustercreate

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// defaultRuntimeService is a cluster router whose own default is def.
func defaultRuntimeService(c cluster.Client, def string) *service.Service {
	svc := service.New(config.Config{EnableCluster: true, Runtime: def}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	return svc
}

func defaultRuntimeMember(nodeID, def string, offered ...string) cluster.Member {
	return cluster.Member{NodeID: nodeID, APIURL: "http://" + nodeID, Alive: true, Role: config.NodeRoleWorker,
		Capacity: capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 8192, SupportedRuntimes: offered, DefaultRuntime: def}}
}

// Every create surface (native v1, and the Daytona, E2B and Runloop
// facades, which name no runtime unless they map to WASM) places through
// Prepare. A create that names no runtime asks placement for each node's own
// default, held to this node's default; the reservation and the forwarded
// body keep runtime empty, so the chosen node fills in its default
// (pr-review §7). A named runtime, or a template, carries no floor.
func TestPrepareHoldsNoRuntimeCreatesToThisNodesDefault(t *testing.T) {
	for _, tc := range []struct {
		name        string
		req         models.CreateSandboxRequest
		wantRuntime string
		wantFloor   string
	}{
		{"no runtime", models.CreateSandboxRequest{Image: "alpine:3.20"}, "", models.RuntimeGvisor},
		{"docker named", models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: models.RuntimeDocker}, models.RuntimeDocker, ""},
		{"template", models.CreateSandboxRequest{Image: "alpine:3.20", TemplateID: "tpl-1"}, models.RuntimeFirecracker, ""},
		{"daytona WASM", models.CreateSandboxRequest{Image: "python", Runtime: models.RuntimeWasm}, models.RuntimeWasm, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{
				Noop:         cluster.NewNoop("node-a", "http://node-a", ""),
				selectTarget: cluster.PlacementTarget{NodeID: "node-a", APIURL: "http://node-a", IsSelf: true},
			}
			svc := defaultRuntimeService(stub, models.RuntimeGvisor)
			if _, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, tc.req, nil, PrepareOptions{PreferredSandboxID: "sb-1"}); !ok {
				t.Fatal("Prepare ok=false")
			}
			if len(stub.selectReqs) != 1 {
				t.Fatalf("placement calls = %d, want 1", len(stub.selectReqs))
			}
			if got := stub.selectReqs[0]; got.Runtime != tc.wantRuntime || got.DefaultRuntimeFloor != tc.wantFloor {
				t.Fatalf("placement request runtime=%q floor=%q, want %q/%q", got.Runtime, got.DefaultRuntimeFloor, tc.wantRuntime, tc.wantFloor)
			}
			if len(stub.reserveCalls) != 1 || stub.reserveCalls[0].redacted.Runtime != tc.req.Runtime {
				t.Fatalf("reserved spec runtime = %+v, want the request's own %q", stub.reserveCalls, tc.req.Runtime)
			}
		})
	}
}

// A create that names no runtime and that no node can take because none
// runs a default as strong as this node's is refused with this node's
// default and what is offered named, not read as a full cluster. A refusal
// on a cluster where some node's default qualifies (it is only busy) is
// left as it was.
func TestPrepareExplainsANoRuntimeRefusal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		members  []cluster.Member
		err      error
		want     []string
		wantNot  string
		wantCode int
	}{
		{"only runc defaults under a gVisor default",
			[]cluster.Member{defaultRuntimeMember("runc-a", models.RuntimeDocker, models.RuntimeDocker)},
			cluster.ErrNoPlacementTarget, []string{`no node uses "gvisor" as its default runtime`, "offered: docker"}, "", http.StatusServiceUnavailable},
		{"a gVisor default exists, it is only full",
			[]cluster.Member{defaultRuntimeMember("gvisor-a", models.RuntimeGvisor, models.RuntimeGvisor)},
			cluster.ErrClusterAtCapacity, []string{cluster.ErrNoPlacementTarget.Error()}, "no runtime named", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""), selectErr: tc.err, members: tc.members}
			svc := defaultRuntimeService(stub, models.RuntimeGvisor)
			w := httptest.NewRecorder()
			if _, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{Image: "alpine:3.20"}, nil, PrepareOptions{}); ok {
				t.Fatal("Prepare ok=true on a refused placement")
			}
			body := w.Body.String()
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, body)
			}
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("body %q does not name %q", body, want)
				}
			}
			if tc.wantNot != "" && strings.Contains(body, tc.wantNot) {
				t.Errorf("body %q explains a refusal that was only room", body)
			}
		})
	}
}

// The node that runs a create that named no runtime writes the runtime it
// ran (its own default) into the spec it promotes, on the reserved path and
// on the unreserved one, so a failover replays it instead of the next node's
// default. A named runtime is promoted as it was named.
func TestCreateOnSelectedNodeRecordsTheRuntimeItRan(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reservation string
		runtime     string
		want        string
	}{
		{"reserved, no runtime", "sb-res", "", models.RuntimeGvisor},
		{"unreserved, no runtime", "", "", models.RuntimeGvisor},
		{"reserved, docker named", "sb-res", models.RuntimeDocker, models.RuntimeDocker},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clusterStub{
				Noop: cluster.NewNoop("node-a", "http://node-a", ""),
				placements: map[string]cluster.Placement{
					"sb-res": {SandboxID: "sb-res", OwnerNodeID: "node-a", IncarnationID: "inc-sb-res", State: cluster.PlacementStateReserved},
				},
			}
			svc, _ := newCreateServiceWithConfig(t, stub, newFakeRuntime(), true, func(cfg *config.Config) { cfg.Runtime = models.RuntimeGvisor })
			req := models.CreateSandboxRequest{Image: "alpine:3.20", Runtime: tc.runtime}
			resp, err := CreateOnSelectedNode(context.Background(), svc, nil, req, tc.reservation, CreateOptions{PromoteWithSpec: true})
			if err != nil {
				t.Fatalf("CreateOnSelectedNode: %v", err)
			}
			if resp.Sandbox.Runtime != tc.want {
				t.Fatalf("sandbox runtime = %q, want %q", resp.Sandbox.Runtime, tc.want)
			}
			if len(stub.recordCalls) != 1 || stub.recordCalls[0].spec == nil || stub.recordCalls[0].spec.Runtime != tc.want {
				t.Fatalf("promoted spec = %+v, want runtime %q", stub.recordCalls, tc.want)
			}
		})
	}
}

func TestSetRanRuntime(t *testing.T) {
	ran := &models.CreateSandboxResponse{Sandbox: models.Sandbox{Runtime: models.RuntimeGvisor}}
	spec := models.CreateSandboxRequest{}
	SetRanRuntime(&spec, ran)
	if spec.Runtime != models.RuntimeGvisor {
		t.Fatalf("no runtime named: %q, want the one it ran", spec.Runtime)
	}
	named := models.CreateSandboxRequest{Runtime: models.RuntimeDocker}
	SetRanRuntime(&named, ran)
	if named.Runtime != models.RuntimeDocker {
		t.Fatalf("a named runtime changed to %q", named.Runtime)
	}
	none := models.CreateSandboxRequest{}
	SetRanRuntime(&none, nil)
	SetRanRuntime(nil, ran)
	if none.Runtime != "" {
		t.Fatalf("no answer, no runtime: %q", none.Runtime)
	}
}

// A create from an image built on one worker (builds pick any docker
// worker) that names no runtime is placed with this node's default as the
// floor on that worker too, never as a create with no floor: on a worker
// whose default is weaker it is refused for good, with a 409 that names
// the worker's default and the runtime to name, not a retried 503.
func TestPrepareBuiltImageCreateKeepsTheFloor(t *testing.T) {
	image := docker.BuildTagForNode("FROM alpine", nil, "runc-a")
	stub := &clusterStub{
		Noop:         cluster.NewNoop("gw", "http://gw", ""),
		selectTarget: cluster.PlacementTarget{NodeID: "runc-a", APIURL: "http://runc-a"},
		members: []cluster.Member{
			{NodeID: "gw", APIURL: "http://gw", Alive: true, Role: config.NodeRoleIngress},
			defaultRuntimeMember("runc-a", models.RuntimeDocker, models.RuntimeDocker),
		},
	}
	svc := defaultRuntimeService(stub, models.RuntimeGvisor)
	if _, ok := Prepare(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{Image: image}, nil, PrepareOptions{}); ok {
		t.Fatal("Prepare kept a create of an image another node holds")
	}
	if len(stub.selectReqs) != 1 || stub.selectReqs[0].RequiredNodeID != "runc-a" || stub.selectReqs[0].DefaultRuntimeFloor != models.RuntimeGvisor || stub.selectReqs[0].Runtime != "" {
		t.Fatalf("placement request = %+v, want no runtime, bound to runc-a, with the gvisor floor", stub.selectReqs)
	}

	stub.selectReqs = nil
	stub.selectErr = models.DefaultRuntimeTooWeakError(models.RuntimeDocker, models.RuntimeGvisor)
	w := httptest.NewRecorder()
	if _, ok := Prepare(w, httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil), svc, models.CreateSandboxRequest{Image: image}, apihttpWriteErrorCode, PrepareOptions{}); ok {
		t.Fatal("Prepare ok on a refusal")
	}
	if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), models.ErrorCodeDefaultRuntimeTooWeak) ||
		!strings.Contains(w.Body.String(), `runtime: \"docker\"`) {
		t.Fatalf("refusal = %d (Retry-After %q) %s, want 409 default_runtime_too_weak naming runtime: docker, no Retry-After", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	// The tenant's text names no node; the create was bound to runc-a.
	if strings.Contains(w.Body.String(), "runc-a") {
		t.Fatalf("refusal %s names the node", w.Body.String())
	}
}

// apihttpWriteErrorCode writes status, code and message as JSON, as the
// v1 handlers' writer does, so a test can read the code.
func apihttpWriteErrorCode(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "error": message})
}
