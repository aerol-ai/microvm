package kubepod

import (
	"context"
	"time"

	"github.com/aerol-ai/microvm/pkg/createtiming"
)

// A create's Server-Timing stages (pkg/createtiming), so a slow pod-mode
// create says where its time went: in Kubernetes, or in AerolVM. On EKS a
// cold create took ~5.5 s at p50 (runs m4p-1205c to f), and before these
// stages no part of the driver's time had a name.
//
// AerolVM's own steps, on the worker's clock, in the order a cold create
// records them (Create, handOver, proveWhenListening). Each is recorded
// only once its step succeeded; a create that fails records none after it.
//
//	kubepod_spec           render the pod spec
//	kubepod_egress_addr    the egress gateway's address, for the spec
//	kubepod_fence          the lease grant and the API read of the
//	                       sandbox's earlier pod name (earlierNameTaken)
//	kubepod_keep           the spec kept on the state volume (one fsync)
//	kubepod_api_create     the pod create call
//	kubepod_wait_schedule  until the wait saw the pod on a machine
//	kubepod_wait_init      until it saw the init container done
//	kubepod_wait_run       until it saw the pod running with an address
//	kubepod_wait           the three above together (waitRunning)
//	kubepod_address        the egress gateway taking the address
//	                       (runtime.NotifyAddressReady)
//	kubepod_listen         toolboxd not listening yet: refused dials
//	kubepod_prove          the proof of who the pod is (TLS, token check)
//	kubepod_lease          the first lease grant (fenced pods only)
//	kubepod_adopt          the adopt: sandbox ID, token and env
//	kubepod_handover       listen, prove, lease and adopt together
//	kubepod_driver         the whole Create
//
// The local checks between kubepod_egress_addr and kubepod_fence (kept
// specs, the warm pool's miss) take microseconds and are in no stage; a
// claim the pool tried times itself (kubepod_pool, warm.go). A warm hit
// records kubepod_spec, kubepod_egress_addr, kubepod_adopt (inside its
// kubepod_pool), kubepod_pool and kubepod_driver.
//
// Kubernetes' own steps, from the pod's timestamps (kubeletGaps). Nothing
// is read for them: they come from the pod the wait already saw running.
//
//	kube_schedule    created, to PodScheduled
//	kube_sandbox     to PodReadyToStartContainers: the pod sandbox and
//	                 its network
//	kube_init_start  to the init container's start: the toolbox image
//	                 (pulled if not on the machine) and the container
//	kube_init_run    the init container's run: toolboxd copied in
//	kube_init_done   to Initialized: the kubelet seeing it end
//	kube_start       to the sandbox container's start: its image and
//	                 the container
//	kube_ready       to Ready: the kubelet seeing it run
//	kube_pod         created, to Ready: the pod's whole start
//
// Kubernetes writes these times in whole seconds, so each kube_* stage is
// a whole number of seconds: read their mean over many creates, not one.
// creationTimestamp and PodScheduled are the API server's clock, the rest
// the node's. A stage whose two times are not both there is left out (an
// older cluster reports no PodReadyToStartContainers).
//
// Boot path (pr-review §2): no I/O, no API call and no lock but the
// recorder's own. A timed cold create adds two dozen RecordStage calls and
// a clock read per watch event its wait sees. An untimed one (no recorder
// on ctx) pays only the nil checks, a context lookup at each step that
// asks for the recorder, and a clock read per proof try: about 0.1 to
// 0.4 us in all (temp-benchmark/kubepod-create-stages).

// createStages times one Create: back-to-back steps on a createtiming
// Clock, and kubepod_driver at the end. nil when nothing times the create,
// and then every method is free.
type createStages struct {
	ctx    context.Context
	timing *createtiming.CreateTiming
	clock  *createtiming.Clock
	began  time.Time
}

func startCreateStages(ctx context.Context) *createStages {
	timing := createtiming.From(ctx)
	if timing == nil {
		return nil
	}
	return &createStages{ctx: ctx, timing: timing, clock: createtiming.StartClock(ctx), began: time.Now()}
}

// mark records the time since the last mark as stage name.
func (s *createStages) mark(name string) {
	if s != nil {
		s.clock.Mark(name)
	}
}

// restart starts the next step now: the time since the last mark is in a
// stage of its own already (kubepod_pool) or in none.
func (s *createStages) restart() {
	if s != nil {
		s.clock = createtiming.StartClock(s.ctx)
	}
}

// waitSeen is what the wait for the pod notes for the stages (podSeen).
func (s *createStages) waitSeen() *podSeen {
	if s == nil {
		return nil
	}
	return &podSeen{start: time.Now()}
}

// waited records the wait: its three parts, kubepod_wait, then the pod's
// own kube_* stages. The parts' end is read before kubepod_wait's mark, so
// they never add up to more than it.
func (s *createStages) waited(seen *podSeen) {
	if s == nil || seen == nil {
		return
	}
	seen.recordWait(s.timing, time.Now())
	s.clock.Mark("kubepod_wait")
	for _, g := range kubeletGaps(seen.pod) {
		s.timing.RecordStage(g.name, g.d)
	}
}

// done records kubepod_driver: the whole Create, which succeeded.
func (s *createStages) done() {
	if s != nil {
		s.timing.RecordStage("kubepod_driver", time.Since(s.began))
	}
}

// podSeen is what a timed create's wait saw of its pod (waitRunningSeen):
// when it first saw the pod scheduled and its init container done, on the
// worker's clock, and the pod as it last read it. nil for a start, a park
// or an untimed create: note is then free.
type podSeen struct {
	start, scheduled, initialized time.Time
	pod                           *Pod
}

// note takes one read of the pod.
func (s *podSeen) note(p *Pod) {
	if s == nil || p == nil {
		return
	}
	s.pod = p
	if !s.initialized.IsZero() {
		return
	}
	now := time.Now()
	if s.scheduled.IsZero() && (p.Spec.NodeName != "" || conditionTrue(p, "PodScheduled") != nil) {
		s.scheduled = now
	}
	if conditionTrue(p, "Initialized") != nil {
		s.initialized = now
		if s.scheduled.IsZero() {
			s.scheduled = now
		}
	}
}

// recordWait records the wait's three parts, which add up to end minus
// start. A part the wait never saw on its own (one read found the pod
// further on) is 0, and its time is in the next part.
func (s *podSeen) recordWait(t *createtiming.CreateTiming, end time.Time) {
	scheduled, initialized := s.scheduled, s.initialized
	if scheduled.IsZero() {
		scheduled = end
	}
	if initialized.IsZero() {
		initialized = end
	}
	t.RecordStage("kubepod_wait_schedule", scheduled.Sub(s.start))
	t.RecordStage("kubepod_wait_init", initialized.Sub(scheduled))
	t.RecordStage("kubepod_wait_run", end.Sub(initialized))
}

// kubeGap is one kube_* stage: the time between two of the pod's own
// timestamps.
type kubeGap struct {
	name string
	d    time.Duration
}

// kubeletGaps is p's kube_* stages, in order, each only when both of its
// times are there. A gap below zero (two clocks a little apart) is 0
// (RecordStage clamps it).
func kubeletGaps(p *Pod) []kubeGap {
	if p == nil || p.Status == nil {
		return nil
	}
	at := func(c *PodCondition) *time.Time {
		if c == nil {
			return nil
		}
		return c.LastTransitionTime
	}
	created := p.Metadata.CreationTimestamp
	scheduled := at(conditionTrue(p, "PodScheduled"))
	sandbox := at(conditionTrue(p, "PodReadyToStartContainers"))
	initialized := at(conditionTrue(p, "Initialized"))
	ready := at(conditionTrue(p, "Ready"))
	var initStarted, initFinished, started *time.Time
	if cs := statusOf(p.Status.InitContainerStatuses, initContainer); cs != nil && cs.State.Terminated != nil {
		initStarted, initFinished = cs.State.Terminated.StartedAt, cs.State.Terminated.FinishedAt
	}
	if cs := statusOf(p.Status.ContainerStatuses, sandboxContainer); cs != nil && cs.State.Running != nil {
		started = cs.State.Running.StartedAt
	}
	var out []kubeGap
	for _, g := range []struct {
		name     string
		from, to *time.Time
	}{
		{"kube_schedule", created, scheduled},
		{"kube_sandbox", scheduled, sandbox},
		{"kube_init_start", sandbox, initStarted},
		{"kube_init_run", initStarted, initFinished},
		{"kube_init_done", initFinished, initialized},
		{"kube_start", initialized, started},
		{"kube_ready", started, ready},
		{"kube_pod", created, ready},
	} {
		if g.from != nil && g.to != nil {
			out = append(out, kubeGap{name: g.name, d: g.to.Sub(*g.from)})
		}
	}
	return out
}

// conditionTrue is p's condition of type typ when its status is True.
func conditionTrue(p *Pod, typ string) *PodCondition {
	if p.Status == nil {
		return nil
	}
	for i := range p.Status.Conditions {
		if c := &p.Status.Conditions[i]; c.Type == typ && c.Status == "True" {
			return c
		}
	}
	return nil
}

// statusOf is the status of the container named name in statuses.
func statusOf(statuses []ContainerStatus, name string) *ContainerStatus {
	for i := range statuses {
		if statuses[i].Name == name {
			return &statuses[i]
		}
	}
	return nil
}
