package kubepod

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
)

// allowedPushes is every push the fake toolboxd got, body then token.
func allowedPushes(h *harness) []string {
	calls, _, bodies := h.tb.snapshot()
	var out []string
	for i, c := range calls {
		if c == allowedports.Path {
			out = append(out, bodies[i])
		}
	}
	return out
}

func podSync(t *testing.T, h *harness, ports []int) {
	t.Helper()
	if err := h.d.PushSandboxAllowedPorts(context.Background(), testPod, secretToken, ports); err != nil {
		t.Fatalf("PushSandboxAllowedPorts(%v): %v", ports, err)
	}
}

// TestPodNoPushWhenTheToolboxHoldsTheList is R1 in pod mode: the list goes on
// the pod's pinned link with the token, only when it changes, and a pod made
// again (a start) holds none.
func TestPodNoPushWhenTheToolboxHoldsTheList(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatalf("Create: %v", err)
	}
	podSync(t, h, nil) // a create with no ports: nothing to send
	if got := allowedPushes(h); len(got) != 0 {
		t.Fatalf("pushes after a create with no ports = %v, want none", got)
	}
	podSync(t, h, []int{8080})
	podSync(t, h, []int{8080}) // a reconcile pass: the same list
	got := allowedPushes(h)
	if len(got) != 1 || !strings.HasPrefix(got[0], `{"ports":[8080]}`) || !strings.HasSuffix(got[0], "Bearer "+secretToken) {
		t.Fatalf("pushes = %v; want one, with the list and the token", got)
	}

	// A start makes a new pod, whose toolboxd holds no list.
	if err := h.d.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	if _, known := h.d.allowed.Held(testPod); known {
		t.Fatal("a stopped pod's list is still known")
	}
	if _, err := h.d.StartWithIdentity(context.Background(), testPod, testID, secretToken); err != nil {
		t.Fatalf("Start: %v", err)
	}
	podSync(t, h, nil) // a start with no ports: nothing to send
	if got := allowedPushes(h); len(got) != 1 {
		t.Fatalf("pushes after a start with no ports = %v, want still one", got)
	}
	podSync(t, h, []int{8080}) // a start with a port: the new pod gets it
	if got := allowedPushes(h); len(got) != 2 {
		t.Fatalf("pushes = %v; the new pod must get the list", got)
	}
}

func TestPodAllowedPortsFailures(t *testing.T) {
	t.Run("a refused push is an error and stays unknown", func(t *testing.T) {
		h := newHarness(t)
		if err := h.create(t); err != nil {
			t.Fatal(err)
		}
		// The fake answers 401 to any other token.
		if err := h.d.PushSandboxAllowedPorts(context.Background(), testPod, "wrong", []int{8080}); err == nil {
			t.Fatal("a refused push succeeded")
		}
		if _, known := h.d.allowed.Held(testPod); known {
			t.Fatal("a refused push left the list known")
		}
	})
	t.Run("no running pod: an error, nothing sent", func(t *testing.T) {
		h := newHarness(t)
		if err := h.d.PushSandboxAllowedPorts(context.Background(), testPod, secretToken, []int{8080}); err == nil {
			t.Fatal("a push to no pod succeeded")
		}
		if got := allowedPushes(h); len(got) != 0 {
			t.Fatalf("pushes = %v", got)
		}
	})
	t.Run("a failed hand-over records nothing", func(t *testing.T) {
		h := newHarness(t)
		h.tb.identity = func() string { return "" }
		if err := h.create(t); err == nil {
			t.Fatal("want the refused proof")
		}
		if _, known := h.d.allowed.Held(testPod); known {
			t.Fatal("a pod never handed over is recorded")
		}
	})
}

// A start that finds the pod still running hands it over again, and its
// toolboxd keeps its list: the record stays, so a later unexpose is sent.
// Before, the start recorded "holds none", the unexpose was skipped, and
// the port stayed served (review of #1714, P1).
func TestPodStartOfARunningPodKeepsItsList(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatalf("Create: %v", err)
	}
	podSync(t, h, []int{8080}) // expose
	if _, err := h.d.StartWithIdentity(context.Background(), testPod, testID, secretToken); err != nil {
		t.Fatalf("Start of the running pod: %v", err)
	}
	if held, known := h.d.allowed.Held(testPod); !known || len(held) != 1 || held[0] != 8080 {
		t.Fatalf("after the start the record is %v (known=%v), want [8080]", held, known)
	}
	podSync(t, h, nil) // unexpose
	got := allowedPushes(h)
	if len(got) != 2 || !strings.HasPrefix(got[1], `{"ports":[]}`) {
		t.Fatalf("pushes = %v; want the expose's, then the unexpose's", got)
	}
}

// A warm-pool claim hands a parked pod over, whose toolboxd was never sent
// a list: the record is "holds none", and a sync with no ports sends
// nothing (it would need the pod's link, which this test's driver has not).
func TestPodWarmClaimHoldsNone(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	f.runKubelet(time.Millisecond)
	startWatch(t, d)
	slot := park(t, d, pool, defaultKey(d))
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if held, known := d.allowed.Held(slot.ContainerID); !known || len(held) != 0 {
		t.Fatalf("after a warm claim the record is %v (known=%v), want holds none", held, known)
	}
	if err := d.PushSandboxAllowedPorts(context.Background(), testID, "tok", nil); err != nil {
		t.Fatalf("a sync with no ports after a warm claim tried to push: %v", err)
	}
}
