package v1

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestSetCreateServerTiming_FirecrackerStages is the Phase 0 regression
// (plans/firecracker-create-latency.md): fc_* stages recorded on the
// context recorder must surface as Server-Timing entries, absent stages
// must be omitted, and the pre-existing docker fields must render
// exactly as before — the UC-96 readiness assertions and the bench's
// create;dur= parser both depend on that stability.
func TestSetCreateServerTiming_FirecrackerStages(t *testing.T) {
	t.Run("fc_stages_render_in_order", func(t *testing.T) {
		_, timing := docker.WithCreateTiming(t.Context())
		timing.RecordStage("fc_verify", 1650*time.Millisecond)
		timing.RecordStage("fc_spawn", 95*time.Millisecond)
		timing.RecordStageDesc("fc_warm", 142*time.Millisecond, "hit")
		timing.RecordStage("fc_driver", 3120*time.Millisecond)

		rr := httptest.NewRecorder()
		setCreateServerTiming(rr, time.Now(), timing, "")
		st := rr.Header().Get("Server-Timing")

		for _, want := range []string{
			"create;dur=",
			"fc_verify;dur=1650.0",
			"fc_spawn;dur=95.0",
			"fc_warm;dur=142.0;desc=hit",
			"fc_driver;dur=3120.0",
		} {
			if !strings.Contains(st, want) {
				t.Fatalf("Server-Timing = %q, missing %q", st, want)
			}
		}
		// Stages render in record order so the header reads as the boot
		// sequence, not map-iteration noise.
		if strings.Index(st, "fc_verify") > strings.Index(st, "fc_driver") {
			t.Fatalf("Server-Timing = %q, stages out of record order", st)
		}
	})

	t.Run("absent_stages_omitted", func(t *testing.T) {
		_, timing := docker.WithCreateTiming(t.Context())
		rr := httptest.NewRecorder()
		setCreateServerTiming(rr, time.Now(), timing, "")
		st := rr.Header().Get("Server-Timing")
		if strings.Contains(st, "fc_") {
			t.Fatalf("Server-Timing = %q, must carry no fc_ entries when none recorded", st)
		}
		if !strings.HasPrefix(st, "create;dur=") {
			t.Fatalf("Server-Timing = %q, want the bare create;dur= header", st)
		}
	})

	t.Run("docker_fields_unchanged", func(t *testing.T) {
		_, timing := docker.WithCreateTiming(t.Context())
		timing.RecordDockerWaits(120*time.Millisecond, 88*time.Millisecond, "socket")
		timing.RecordStage("fc_driver", 300*time.Millisecond)

		rr := httptest.NewRecorder()
		setCreateServerTiming(rr, time.Now(), timing, "")
		st := rr.Header().Get("Server-Timing")
		for _, want := range []string{
			"runtime_wait;dur=120.0",
			"toolbox_wait;dur=88.0",
			"readiness;desc=socket",
			"fc_driver;dur=300.0",
		} {
			if !strings.Contains(st, want) {
				t.Fatalf("Server-Timing = %q, missing %q", st, want)
			}
		}
	})

	t.Run("nil_recorder_still_writes_create", func(t *testing.T) {
		rr := httptest.NewRecorder()
		setCreateServerTiming(rr, time.Now(), nil, "")
		if st := rr.Header().Get("Server-Timing"); !strings.HasPrefix(st, "create;dur=") {
			t.Fatalf("Server-Timing = %q, want create;dur= with nil recorder", st)
		}
	})

	t.Run("engine_tag_rendered", func(t *testing.T) {
		rr := httptest.NewRecorder()
		setCreateServerTiming(rr, time.Now(), nil, models.ContainerEngineContainerd)
		st := rr.Header().Get("Server-Timing")
		if !strings.Contains(st, "engine;desc=containerd") {
			t.Fatalf("Server-Timing = %q, want engine tag", st)
		}
	})
}

// Compile-time proof the docker alias and the neutral package share one
// type: a recorder built by either constructor is usable with both.
var _ *docker.CreateTiming = (*createtiming.CreateTiming)(nil)

// A Firecracker create through the v1 handler carries svc_persist's parts
// in its Server-Timing, in order and before svc_persist: the SP-A bench
// reads each create's stages from the header (M2 (a): a warm KVM create
// spent ~10 ms in svc_persist with sandboxd at 500m, and no stage said
// which part).
func TestCreateSandboxServerTimingSplitsPersist(t *testing.T) {
	rt := &apiRecordingRuntime{}
	h, _ := newClusterCreateHarnessWithConfig(t, rt, cluster.NewNoop("node-a", "http://node-a", ""), func(c *config.Config) {
		c.EnableFirecracker = true
	})
	h.deps.Service.SetFirecrackerRuntime(rt)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"runtime":"firecracker","image":"docker://alpine"}`))
	h.createSandbox(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rr.Code, rr.Body.String())
	}
	st := rr.Header().Get("Server-Timing")
	last := -1
	for _, name := range []string{"svc_persist_insert", "svc_persist_row", "svc_persist_domains", "svc_persist_egress", "svc_persist_log", "svc_persist_read", "svc_persist"} {
		i := strings.Index(st, ", "+name+";dur=")
		if i < 0 {
			t.Fatalf("Server-Timing = %q, missing %s", st, name)
		}
		if i <= last {
			t.Fatalf("Server-Timing = %q, %s out of order", st, name)
		}
		last = i
	}
}
