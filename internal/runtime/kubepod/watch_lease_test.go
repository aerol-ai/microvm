package kubepod

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/pkg/models"
)

// leasedPodOf is podOf with the lease fence on, as a recreate-policy
// sandbox's pod is made in a cluster.
func leasedPodOf(worker, id string) *Pod {
	p := podOf(worker, id)
	p.Spec.Containers = []Container{{Name: sandboxContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "60000"}}}}
	return p
}

// endedByLease tells toolboxd's end of a pod whose lease ran out from the
// sandbox's own exit: only that is started again by the worker once the
// leader proves it still owns the sandbox (#2241).
func TestEndedByLease(t *testing.T) {
	leased, plain := leasedPodOf("worker-0", testID), podOf("worker-0", testID)
	cases := []struct {
		name string
		pod  *Pod
		end  *StateTerminated
		want bool
	}{
		{name: "toolboxd's lease end", pod: leased, end: &StateTerminated{ExitCode: 75, Reason: "Error", Message: podtrust.LeaseEndMessage}, want: true},
		{name: "the same message with a trailing newline", pod: leased, end: &StateTerminated{ExitCode: 75, Message: podtrust.LeaseEndMessage + "\n"}, want: true},
		{name: "exit 75 from the image's own program", pod: leased, end: &StateTerminated{ExitCode: 75, Reason: "Error"}},
		{name: "another exit with the message", pod: leased, end: &StateTerminated{ExitCode: 1, Message: podtrust.LeaseEndMessage}},
		{name: "another message", pod: leased, end: &StateTerminated{ExitCode: 75, Message: "aerolvm: something else"}},
		{name: "a pod with no lease", pod: plain, end: &StateTerminated{ExitCode: 75, Message: podtrust.LeaseEndMessage}},
		{name: "no end", pod: leased},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := endedByLease(tc.pod, tc.end); got != tc.want {
				t.Fatalf("endedByLease = %v, want %v", got, tc.want)
			}
		})
	}
}

// The watch marks the die of a pod its lease ended, and only that one.
func TestWatchMarksALeaseEnd(t *testing.T) {
	for _, tc := range []struct {
		name    string
		exit    int32
		message string
		want    bool
	}{
		{name: "lease end", exit: 75, message: podtrust.LeaseEndMessage, want: true},
		{name: "a crash", exit: 75},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			startWatch(t, d)
			events := streamEvents(t, d)
			f.put(leasedPodOf("worker-0", testID))
			if ev := nextEvent(t, events); ev.Action != "start" || ev.LeaseEnded {
				t.Fatalf("event = %+v, want a start", ev)
			}
			finished := time.Date(2026, 12, 25, 23, 53, 53, 0, time.UTC)
			f.change(testNS, testPod, func(p *Pod) {
				p.Status.Phase = PhaseFailed
				p.Status.ContainerStatuses[0].State = ContainerState{Terminated: &StateTerminated{ExitCode: tc.exit, Reason: "Error", Message: tc.message, FinishedAt: &finished}}
			})
			ev := nextEvent(t, events)
			if ev.Action != "die" || ev.ExitCode != int(tc.exit) || ev.SandboxID != testID || ev.LeaseEnded != tc.want {
				t.Fatalf("event = %+v, want die %d with LeaseEnded %v", ev, tc.exit, tc.want)
			}
		})
	}
}

// A worker that was down when its lease ended a pod never sees the die
// event. Its reconcile reads the same end off the pod (#2249): the list
// and an inspect mark it, and only it.
func TestStateMarksALeaseEnd(t *testing.T) {
	finished := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	ended := func(exit int32, message string) func(*Pod) {
		return func(p *Pod) {
			p.Status.Phase = PhaseFailed
			p.Status.ContainerStatuses[0].State = ContainerState{Terminated: &StateTerminated{ExitCode: exit, Reason: "Error", Message: message, FinishedAt: &finished}}
		}
	}
	cases := []struct {
		name       string
		pod        *Pod
		end        func(*Pod)
		wantStatus models.SandboxStatus
		want       bool
	}{
		{name: "ended by its lease", pod: leasedPodOf("worker-0", testID), end: ended(75, podtrust.LeaseEndMessage),
			wantStatus: models.SandboxStatusStopped, want: true},
		{name: "a crash with exit 75", pod: leasedPodOf("worker-0", testID), end: ended(75, ""),
			wantStatus: models.SandboxStatusStopped},
		{name: "a pod with no lease", pod: podOf("worker-0", testID), end: ended(75, podtrust.LeaseEndMessage),
			wantStatus: models.SandboxStatusStopped},
		{name: "still running", pod: leasedPodOf("worker-0", testID),
			wantStatus: models.SandboxStatusStarted},
		{name: "failed with no container status", pod: leasedPodOf("worker-0", testID),
			end:        func(p *Pod) { p.Status.Phase, p.Status.ContainerStatuses = PhaseFailed, nil },
			wantStatus: models.SandboxStatusStopped},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			if tc.end != nil {
				tc.end(tc.pod)
			}
			f.put(tc.pod)
			listed, err := d.ListManaged(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			st := listed[testID]
			if st == nil || st.Status != tc.wantStatus || st.LeaseEnded != tc.want {
				t.Fatalf("listed %+v, want %s with LeaseEnded %v", st, tc.wantStatus, tc.want)
			}
			got, err := d.Inspect(context.Background(), testPod)
			if err != nil || got.Status != tc.wantStatus || got.LeaseEnded != tc.want {
				t.Fatalf("inspect = %+v, %v; want %s with LeaseEnded %v", got, err, tc.wantStatus, tc.want)
			}
		})
	}
}
