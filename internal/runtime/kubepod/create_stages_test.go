package kubepod

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

// steppingKubelet walks each pod through a cold start one step a call, as
// a kubelet reports it: on a machine (PodScheduled), then its pod sandbox
// up and its init container done (Initialized), then running with an
// address and Ready. Its times are whole seconds from t0, as Kubernetes
// writes them: created and scheduled at 0, sandbox up at 1, the init
// container from 1 to 2, Initialized at 3, the sandbox container started
// at 4, Ready at 5.
func steppingKubelet(t0 time.Time, ip string) func(*Pod) {
	sec := func(n int) *time.Time {
		v := t0.Add(time.Duration(n) * time.Second)
		return &v
	}
	cond := func(typ string, n int) PodCondition {
		return PodCondition{Type: typ, Status: "True", LastTransitionTime: sec(n)}
	}
	return func(p *Pod) {
		switch {
		case p.Metadata.CreationTimestamp == nil:
			p.Metadata.CreationTimestamp = sec(0)
			p.Spec.NodeName = "node-1"
			p.Status = &PodStatus{Phase: PhasePending, Conditions: []PodCondition{cond("PodScheduled", 0)}}
		case conditionTrue(p, "Initialized") == nil:
			p.Status.Conditions = append(slices.Clone(p.Status.Conditions), cond("PodReadyToStartContainers", 1), cond("Initialized", 3))
			p.Status.InitContainerStatuses = []ContainerStatus{{Name: initContainer, State: ContainerState{
				Terminated: &StateTerminated{Reason: "Completed", StartedAt: sec(1), FinishedAt: sec(2)},
			}}}
		case p.Status.Phase == PhasePending:
			p.Status.Phase, p.Status.PodIP = PhaseRunning, ip
			p.Status.ContainerStatuses = []ContainerStatus{{Name: sandboxContainer, State: ContainerState{
				Running: &StateRunning{StartedAt: sec(4)},
			}}}
			p.Status.Conditions = append(slices.Clone(p.Status.Conditions), cond("ContainersReady", 5), cond("Ready", 5))
		}
	}
}

func stageNames(timing *createtiming.CreateTiming) []string {
	var out []string
	for _, st := range timing.Stages() {
		out = append(out, st.Name)
	}
	return out
}

func stageMS(timing *createtiming.CreateTiming) map[string]float64 {
	out := map[string]float64{}
	for _, st := range timing.Stages() {
		out[st.Name] += st.DurMS
	}
	return out
}

// coldStages is every stage of a cold create that is not fenced, in the
// order it records them.
var coldStages = []string{
	"kubepod_spec", "kubepod_egress_addr", "kubepod_fence", "kubepod_keep", "kubepod_api_create",
	"kubepod_wait_schedule", "kubepod_wait_init", "kubepod_wait_run", "kubepod_wait",
	"kube_schedule", "kube_sandbox", "kube_init_start", "kube_init_run", "kube_init_done", "kube_start", "kube_ready", "kube_pod",
	"kubepod_address", "kubepod_listen", "kubepod_prove", "kubepod_adopt", "kubepod_handover", "kubepod_driver",
}

// A cold create times every step it takes, each once, in its order, with
// the real hand-over (a proof and an adopt, and for a fenced pod its first
// lease grant). The pod's own times split Kubernetes' part, and the parts
// of the wait and of the whole create never add up to more than they do.
func TestColdCreateTimesEveryStepOnce(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		watch bool
		fence bool
	}{
		{"reads", false, false},
		{"the watch", true, false},
		{"fenced", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var h *harness
			req := testReq
			want := coldStages
			if c.fence {
				wl := &workerLease{}
				wl.set(time.Now().Add(10*time.Second), true)
				h = newLeaseHarness(t, 15*time.Second, wl)
				req = fencedReq()
				i := slices.Index(want, "kubepod_adopt")
				want = slices.Concat(want[:i], []string{"kubepod_lease"}, want[i:])
			} else {
				h = newHarness(t)
			}
			h.f.setKubelet(steppingKubelet(t0, "127.0.0.1"))
			if c.watch {
				h.f.runKubelet(time.Millisecond)
				startWatch(t, h.d)
			}
			gate := &recGate{}
			ctx, timing := createtiming.With(sbruntime.WithAddressObserver(context.Background(), gate))
			if _, err := h.d.Create(ctx, req, testID, secretToken, nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if got := stageNames(timing); !slices.Equal(got, want) {
				t.Fatalf("stages\n got %v\nwant %v", got, want)
			}
			ms := stageMS(timing)
			for name, sec := range map[string]float64{
				"kube_schedule": 0, "kube_sandbox": 1, "kube_init_start": 0, "kube_init_run": 1,
				"kube_init_done": 1, "kube_start": 1, "kube_ready": 1, "kube_pod": 5,
			} {
				if ms[name] != sec*1000 {
					t.Errorf("%s = %.1f ms, want %.0f s", name, ms[name], sec)
				}
			}
			if parts := ms["kubepod_wait_schedule"] + ms["kubepod_wait_init"] + ms["kubepod_wait_run"]; parts > ms["kubepod_wait"]+0.01 {
				t.Errorf("the wait's parts add up to %.3f ms, more than kubepod_wait %.3f ms", parts, ms["kubepod_wait"])
			}
			if !c.watch && (ms["kubepod_wait_init"] == 0 || ms["kubepod_wait_run"] == 0) {
				// One read a step: each part saw its own step.
				t.Errorf("a part of the wait is 0 with one read a step: %v", ms)
			}
			top := 0.0
			for _, name := range []string{"kubepod_spec", "kubepod_egress_addr", "kubepod_fence", "kubepod_keep",
				"kubepod_api_create", "kubepod_wait", "kubepod_address", "kubepod_handover"} {
				top += ms[name]
			}
			if top > ms["kubepod_driver"]+0.01 {
				t.Errorf("the steps add up to %.3f ms, more than kubepod_driver %.3f ms", top, ms["kubepod_driver"])
			}
			hand := ms["kubepod_listen"] + ms["kubepod_prove"] + ms["kubepod_lease"] + ms["kubepod_adopt"]
			if hand > ms["kubepod_handover"]+0.01 {
				t.Errorf("the hand-over's parts add up to %.3f ms, more than kubepod_handover %.3f ms", hand, ms["kubepod_handover"])
			}
		})
	}
}

// A create that nothing times records nothing and works as before.
func TestUntimedCreateRecordsNothing(t *testing.T) {
	h := newHarness(t)
	h.f.setKubelet(steppingKubelet(time.Now(), "127.0.0.1"))
	if err := h.create(t); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if stages := startCreateStages(context.Background()); stages != nil || stages.waitSeen() != nil {
		t.Fatal("an untimed create has stages to record")
	}
	// Every method of the nil value is a no-op.
	var s *createStages
	s.mark("x")
	s.restart()
	s.waited(nil)
	s.done()
	var seen *podSeen
	seen.note(&Pod{})
}

// A create that fails records no stage of the step that failed, nor of
// any after it: each is recorded only once its step succeeded. Nor
// kubepod_driver, the whole of a create that worked.
func TestFailedCreateRecordsNoStageOfItsFailedStep(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	upTo := func(last string) []string {
		if last == "" {
			return nil
		}
		return slices.Clone(coldStages[:slices.Index(coldStages, last)+1])
	}
	for _, c := range []struct {
		name string
		// edit sets the failure up on the harness; req edits the request.
		edit func(t *testing.T, h *harness, gate *recGate)
		req  func(*models.CreateSandboxRequest)
		want []string
	}{
		{"the spec", nil, func(r *models.CreateSandboxRequest) { r.Runtime = "nope" }, upTo("")},
		{"the gateway's address", func(_ *testing.T, h *harness, _ *recGate) {
			h.d.cfg.Egress = gatewayAt("", errors.New("no such host"))
		}, nil, upTo("kubepod_spec")},
		{"made here before", func(t *testing.T, h *harness, _ *recGate) { keepSpec(t, h.d, testID) }, nil, upTo("kubepod_egress_addr")},
		{"the earlier name's read", func(_ *testing.T, h *harness, _ *recGate) {
			h.f.setFail("GET /api/v1/namespaces/"+testNS+"/pods/"+testID+"$", 500, false)
		}, nil, upTo("kubepod_egress_addr")},
		{"the spec's keep", func(t *testing.T, h *harness, _ *recGate) {
			h.d.specs.dir = t.TempDir() + "/gone"
		}, nil, upTo("kubepod_fence")},
		{"the API create", func(_ *testing.T, h *harness, _ *recGate) { h.f.setFail("POST ", 403, false) }, nil, upTo("kubepod_keep")},
		{"the wait", func(_ *testing.T, h *harness, _ *recGate) {
			h.f.setKubelet(func(p *Pod) { p.Status = &PodStatus{Phase: PhaseFailed, Reason: "Evicted"} })
		}, nil, upTo("kubepod_api_create")},
		{"the gateway's attach", func(_ *testing.T, _ *harness, gate *recGate) { gate.readyErr = errors.New("gateway down") },
			nil, upTo("kube_pod")},
		{"the proof", func(_ *testing.T, h *harness, _ *recGate) {
			h.tb.identity = func() string { return h.tokenFor("uid-other", nil) }
		}, nil, upTo("kubepod_address")},
		{"the adopt", func(_ *testing.T, h *harness, _ *recGate) {
			h.tb.ack = func(a *readyproto.ReadySignal) { a.Token = "another" }
		}, nil, upTo("kubepod_prove")},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.f.setKubelet(steppingKubelet(t0, "127.0.0.1"))
			gate := &recGate{}
			if c.edit != nil {
				c.edit(t, h, gate)
			}
			req := testReq
			if c.req != nil {
				c.req(&req)
			}
			ctx, timing := createtiming.With(sbruntime.WithAddressObserver(context.Background(), gate))
			if _, err := h.d.Create(ctx, req, testID, secretToken, nil); err == nil {
				t.Fatal("Create worked")
			}
			if got := stageNames(timing); !slices.Equal(got, c.want) {
				t.Fatalf("stages\n got %v\nwant %v", got, c.want)
			}
		})
	}

	// A fenced pod whose lease grant fails: proved, never leased, never
	// adopted.
	wl := &workerLease{}
	wl.set(time.Now().Add(10*time.Second), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	h.f.setKubelet(steppingKubelet(t0, "127.0.0.1"))
	h.tb.mu.Lock()
	h.tb.leaseStatus = 500
	h.tb.mu.Unlock()
	ctx, timing := createtiming.With(context.Background())
	if _, err := h.d.Create(ctx, fencedReq(), testID, secretToken, nil); err == nil {
		t.Fatal("Create with the lease refused worked")
	}
	if got, want := stageNames(timing), upTo("kubepod_prove"); !slices.Equal(got, want) {
		t.Fatalf("lease refused: stages\n got %v\nwant %v", got, want)
	}
}

// The pod's own timestamps make the kube_* stages: each only when both
// its times are there and the condition holds, in Kubernetes' whole
// seconds, and a gap below zero (two clocks apart) recorded as 0.
func TestKubeletGaps(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	full := &Pod{Status: &PodStatus{Phase: PhasePending}}
	kubelet := steppingKubelet(t0, "10.0.0.9")
	for range 3 {
		kubelet(full)
	}
	edited := func(edit func(p *Pod)) *Pod {
		p := clonePod(full)
		edit(p)
		return p
	}
	sec := func(n int) time.Duration { return time.Duration(n) * time.Second }
	for _, c := range []struct {
		name string
		pod  *Pod
		want []kubeGap
	}{
		{"a full start", full, []kubeGap{
			{"kube_schedule", 0}, {"kube_sandbox", sec(1)}, {"kube_init_start", 0}, {"kube_init_run", sec(1)},
			{"kube_init_done", sec(1)}, {"kube_start", sec(1)}, {"kube_ready", sec(1)}, {"kube_pod", sec(5)},
		}},
		{"no PodReadyToStartContainers (an older cluster)", edited(func(p *Pod) {
			p.Status.Conditions = slices.DeleteFunc(p.Status.Conditions, func(c PodCondition) bool { return c.Type == "PodReadyToStartContainers" })
		}), []kubeGap{
			{"kube_schedule", 0}, {"kube_init_run", sec(1)}, {"kube_init_done", sec(1)},
			{"kube_start", sec(1)}, {"kube_ready", sec(1)}, {"kube_pod", sec(5)},
		}},
		{"Ready not True", edited(func(p *Pod) {
			for i := range p.Status.Conditions {
				if p.Status.Conditions[i].Type == "Ready" {
					p.Status.Conditions[i].Status = "False"
				}
			}
		}), []kubeGap{
			{"kube_schedule", 0}, {"kube_sandbox", sec(1)}, {"kube_init_start", 0}, {"kube_init_run", sec(1)},
			{"kube_init_done", sec(1)}, {"kube_start", sec(1)},
		}},
		{"the API server's clock ahead of the node's", edited(func(p *Pod) {
			later := t0.Add(sec(2))
			p.Metadata.CreationTimestamp = &later
			p.Status.Conditions[0].LastTransitionTime = &later
		}), []kubeGap{
			{"kube_schedule", 0}, {"kube_sandbox", -sec(1)}, {"kube_init_start", 0}, {"kube_init_run", sec(1)},
			{"kube_init_done", sec(1)}, {"kube_start", sec(1)}, {"kube_ready", sec(1)}, {"kube_pod", sec(3)},
		}},
		{"no container reported yet", edited(func(p *Pod) {
			p.Status.InitContainerStatuses, p.Status.ContainerStatuses = nil, nil
		}), []kubeGap{{"kube_schedule", 0}, {"kube_sandbox", sec(1)}, {"kube_pod", sec(5)}}},
		{"no status", &Pod{}, nil},
		{"no pod", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := kubeletGaps(c.pod); !slices.Equal(got, c.want) {
				t.Fatalf("gaps\n got %v\nwant %v", got, c.want)
			}
		})
	}
	// A gap below zero is recorded as 0.
	_, timing := createtiming.With(context.Background())
	for _, g := range kubeletGaps(edited(func(p *Pod) {
		later := t0.Add(sec(2))
		p.Status.Conditions[0].LastTransitionTime = &later
	})) {
		timing.RecordStage(g.name, g.d)
	}
	if ms := stageMS(timing); ms["kube_sandbox"] != 0 {
		t.Fatalf("kube_sandbox below zero recorded as %.1f ms", ms["kube_sandbox"])
	}
}

// The wait's parts: a part the wait never saw on its own is 0, and the
// three add up to the whole wait.
func TestPodSeenParts(t *testing.T) {
	start := time.Now()
	end := start.Add(90 * time.Millisecond)
	scheduled := &Pod{Spec: PodSpec{NodeName: "node-1"}, Status: &PodStatus{Phase: PhasePending}}
	initialized := &Pod{Spec: PodSpec{NodeName: "node-1"}, Status: &PodStatus{Phase: PhasePending,
		Conditions: []PodCondition{{Type: "Initialized", Status: "True"}}}}
	pending := &Pod{Status: &PodStatus{Phase: PhasePending, Conditions: []PodCondition{{Type: "PodScheduled", Status: "False"}}}}
	for _, c := range []struct {
		name  string
		reads []*Pod
		zero  []string
	}{
		{"each step seen", []*Pod{pending, scheduled, initialized}, nil},
		{"seen initialized at once", []*Pod{initialized}, []string{"kubepod_wait_init"}},
		// The parts still add up when the read says nothing of a machine.
		{"initialized, no machine named", []*Pod{pending, {Status: &PodStatus{Phase: PhasePending,
			Conditions: []PodCondition{{Type: "Initialized", Status: "True"}}}}}, []string{"kubepod_wait_init"}},
		{"never seen scheduled", []*Pod{{}, pending, pending}, []string{"kubepod_wait_init", "kubepod_wait_run"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &podSeen{start: start}
			s.note(nil)
			for _, p := range c.reads {
				time.Sleep(2 * time.Millisecond)
				s.note(p)
			}
			if s.pod != c.reads[len(c.reads)-1] {
				t.Fatal("the last read pod is not kept")
			}
			_, timing := createtiming.With(context.Background())
			s.recordWait(timing, end)
			ms := stageMS(timing)
			if got := ms["kubepod_wait_schedule"] + ms["kubepod_wait_init"] + ms["kubepod_wait_run"]; got < 89.9 || got > 90.1 {
				t.Fatalf("parts add up to %.3f ms, want 90 (%v)", got, ms)
			}
			for _, name := range []string{"kubepod_wait_schedule", "kubepod_wait_init", "kubepod_wait_run"} {
				if zero := slices.Contains(c.zero, name); (ms[name] == 0) != zero {
					t.Errorf("%s = %.3f ms, want zero: %v", name, ms[name], zero)
				}
			}
		})
	}
}

// A refused dial before toolboxd listens is kubepod_listen, apart from the
// proof that worked.
func TestProofTimesTheWaitToListen(t *testing.T) {
	h := newHarness(t)
	h.f.setKubelet(steppingKubelet(time.Now(), "127.0.0.1"))
	h.tb.stop()
	// toolboxd listens 150 ms after the hand-over starts, not after the
	// create does: on a busy machine the create can take longer than that
	// to reach the hand-over, and toolboxd would listen already (review of
	// #1694: 4 of 10 runs failed under -race at load 30). The pod create
	// answers 200 ms late, as on that busy machine, so a timer started
	// before the create would fire before the hand-over every time.
	h.f.setCreateDelay(200 * time.Millisecond)
	h.d.handOverFn = func(ctx context.Context, p *Pod, ip, sandboxID, token string, env map[string]string) error {
		go func() {
			time.Sleep(150 * time.Millisecond)
			h.tb.serve(h.pool)
		}()
		return h.d.handOver(ctx, p, ip, sandboxID, token, env)
	}
	ctx, timing := createtiming.With(context.Background())
	if _, err := h.d.Create(ctx, testReq, testID, secretToken, nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	ms := stageMS(timing)
	if ms["kubepod_listen"] < 100 {
		t.Fatalf("kubepod_listen = %.1f ms, want the ~150 ms toolboxd took to listen", ms["kubepod_listen"])
	}
	if ms["kubepod_prove"] >= ms["kubepod_listen"] {
		t.Fatalf("kubepod_prove %.1f ms holds the wait to listen (kubepod_listen %.1f ms)", ms["kubepod_prove"], ms["kubepod_listen"])
	}
	if !strings.Contains(strings.Join(stageNames(timing), " "), "kubepod_listen kubepod_prove kubepod_adopt") {
		t.Fatalf("stages %v", stageNames(timing))
	}
}
