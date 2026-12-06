package kubepod

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Review of #1522, note 3: a start that left its pod running handed over
// to it only after a second read of the pod, and when that read failed it
// returned the error with the pod running and not adopted. Now the start
// hands over to the pod it started, with no second read; a hand-over that
// fails stops that pod by its UID.
func TestStartHandsOverToThePodItStarted(t *testing.T) {
	for _, running := range []bool{false, true} {
		name := map[bool]string{false: "a stopped sandbox", true: "a pod still running"}[running]
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			keepSpec(t, d, testID)
			if running {
				f.put(podOf("worker-0", testID))
			}
			// Once the start has read the pod as running (its last read:
			// the second for a pod that was already running), every later
			// read of it fails.
			reads, last := 0, map[bool]int{false: 1, true: 2}[running]
			f.setKubelet(func(p *Pod) {
				runningKubelet(p)
				if reads++; reads >= last {
					f.fail[podURL] = 500
				}
			})
			var handed *Pod
			d.handOverFn = func(_ context.Context, p *Pod, ip, _, _ string, _ map[string]string) error {
				handed = p
				return nil
			}
			st, err := d.StartWithIdentityEnv(context.Background(), testPod, testID, "tok", nil)
			if err != nil {
				t.Fatalf("StartWithIdentityEnv = %v; a read after the start must not be needed", err)
			}
			if handed == nil || handed.Metadata.Name != testPod || handed.Metadata.UID == "" || st.ContainerIP == "" {
				t.Fatalf("handed over to %+v, state %+v", handed, st)
			}
		})
	}
	t.Run("a failed hand-over stops the pod it started, by its UID", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		d := newTestDriver(t, f, nil)
		keepSpec(t, d, testID)
		var uid string
		d.handOverFn = func(_ context.Context, p *Pod, _, _, _ string, _ map[string]string) error {
			uid = p.Metadata.UID
			return errors.New("the pod did not take the adopt")
		}
		if _, err := d.StartWithIdentityEnv(context.Background(), testPod, testID, "tok", nil); err == nil {
			t.Fatal("want the hand-over's error")
		}
		dc := f.deleteCalls()
		if len(dc) != 1 || dc[0].uid != uid || f.get(testNS, testPod) != nil || !hasSpec(d, testID) {
			t.Fatalf("deletes %+v (uid %s); want the started pod stopped by UID and the spec kept", dc, uid)
		}
	})
}

// Review of #1522, note 4: a pod's cached link is dropped when Stop or
// Destroy finds no pod of this worker's, and the link's transport closes
// idle connections.
func TestStopAndDestroyForgetAStaleLink(t *testing.T) {
	cases := []struct {
		name string
		put  *Pod
		call func(d *Driver) error
	}{
		{"stop, no pod", nil, func(d *Driver) error { return d.Stop(context.Background(), testPod) }},
		{"stop, another worker's pod", podOf("worker-7", testID), func(d *Driver) error { return d.Stop(context.Background(), testPod) }},
		{"destroy, no pod", nil, func(d *Driver) error { return d.Destroy(context.Background(), sandboxOf(testID)) }},
		{"destroy, another worker's pod", podOf("worker-7", testID), func(d *Driver) error {
			return d.Destroy(context.Background(), sandboxOf(testID))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			if tc.put != nil {
				f.put(tc.put)
			}
			d.links[testPod] = &podLink{uid: "uid-gone", base: "https://10.0.0.1:2281", client: &http.Client{Transport: httpsOnly{next: &http.Transport{}}}}
			if err := tc.call(d); err != nil {
				t.Fatal(err)
			}
			if _, kept := d.links[testPod]; kept {
				t.Fatal("the stale link is still cached")
			}
		})
	}
}

func TestPodLinkTransport(t *testing.T) {
	h := newHarness(t)
	if err := h.create(t); err != nil {
		t.Fatal(err)
	}
	l := h.d.links[testPod]
	tr, ok := l.client.Transport.(httpsOnly)
	if !ok || tr.next.IdleConnTimeout != linkIdleTimeout || linkIdleTimeout <= 0 {
		t.Fatalf("link transport = %T: want the https-only pinned transport with an idle timeout", l.client.Transport)
	}

	base, rt, err := h.d.ToolboxChannel(context.Background(), testPod)
	if err != nil || !strings.HasPrefix(base, "https://") {
		t.Fatalf("ToolboxChannel = %q, %v", base, err)
	}
	var _ runtime.ToolboxChannel = h.d
	// A call over the channel, with the token, works; the same call as
	// http:// never leaves the worker.
	req, _ := http.NewRequest(http.MethodGet, base+"/", nil)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("https over the channel = %v, %v", resp, err)
	}
	resp.Body.Close()
	before, _, _ := h.tb.snapshot()
	plain := "http://" + strings.TrimPrefix(base, "https://") + "/files"
	body := &closeRecorder{Reader: strings.NewReader(`{"secret":1}`)}
	req, _ = http.NewRequest(http.MethodPost, plain, body)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	if _, err := rt.RoundTrip(req); !errors.Is(err, ErrPlainToolboxCall) || !body.closed {
		t.Fatalf("http:// over the channel = %v (body closed %v); want ErrPlainToolboxCall", err, body.closed)
	}
	if after, _, _ := h.tb.snapshot(); len(after) != len(before) {
		t.Fatal("a plain call reached the pod")
	}
	if _, err := rt.RoundTrip(&http.Request{}); !errors.Is(err, ErrPlainToolboxCall) {
		t.Fatalf("a request with no URL = %v", err)
	}

	// Proving the pod again (a new UID) replaces the link.
	h.d.links[testPod].uid = "uid-older"
	if _, err := h.d.link(context.Background(), testPod, h.currentUID(), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if calls, _, _ := h.tb.snapshot(); countOf(calls, podtrust.IdentityPath) != 2 {
		t.Fatalf("calls = %v: the new link proves the pod again", calls)
	}

	if _, _, err := h.d.ToolboxChannel(context.Background(), "sb-ffffffffffffffff"); err == nil {
		t.Fatal("a channel to a pod that is not there")
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error { c.closed = true; return nil }

func sandboxOf(id string) *models.Sandbox { return &models.Sandbox{ID: id} }

// The kubelet reports a pod running as soon as its container starts, a
// moment before toolboxd listens: the first dial is refused. The proof is
// tried again while the port refuses, so the create goes through (found
// running sandboxd in pod mode on kind). Any other failure is not retried.
func TestProofWaitsForToolboxdToListen(t *testing.T) {
	h := newHarness(t)
	h.tb.stop()
	go func() {
		time.Sleep(300 * time.Millisecond)
		h.tb.serve(h.pool)
	}()
	if err := h.create(t); err != nil {
		t.Fatalf("Create while toolboxd was still starting = %v", err)
	}
	if _, frames, _ := h.tb.snapshot(); len(frames) != 1 {
		t.Fatalf("adopts = %d", len(frames))
	}

	// A pod that never listens: the wait is bounded, by the caller's
	// context or by listenWait, whichever ends first, and fails.
	h2 := newHarness(t)
	h2.tb.stop()
	addr := "127.0.0.1:" + strconv.Itoa(h2.tb.port)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h2.d.proveWhenListening(ctx, addr, testPod, "uid-1"); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a pod that never listens = %v after %s", err, time.Since(start))
	}
	start = time.Now()
	if _, err := h2.d.proveWhenListening(context.Background(), addr, testPod, "uid-1"); !errors.Is(err, syscall.ECONNREFUSED) || time.Since(start) > h2.d.listenWait+5*time.Second {
		t.Fatalf("listenWait %s: %v after %s; want the refusal, once the wait is over", h2.d.listenWait, err, time.Since(start))
	}
}

// Review of #1531: a running fenced pod's lease is renewed over its link,
// so the link must not be dropped while the pod runs. A stop or a clean-up
// whose delete does not land keeps it; two callers proving the same pod at
// once share one link; and a link that is gone is proved again, with the
// cluster's keys already known, even with the API server down.
func TestARunningPodKeepsItsLink(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Now().Add(10*time.Second), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	link := func() *podLink {
		h.d.linkMu.Lock()
		defer h.d.linkMu.Unlock()
		return h.d.links[testPod]
	}
	l := link()
	h.f.setFail("DELETE ", 503, false)
	if err := h.d.Stop(context.Background(), testPod); err == nil {
		t.Fatal("Stop with the delete refused succeeded")
	}
	h.d.undo(context.Background(), testPod, h.currentUID(), false)
	if link() != l {
		t.Fatal("a failed stop or clean-up dropped the running pod's link")
	}
	h.f.setFail("DELETE ", 0, false)

	// Two callers prove the same pod at once: one link wins and both use it.
	h.d.forgetLink(testPod)
	var wg sync.WaitGroup
	got := make([]*podLink, 4)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i], _ = h.d.link(context.Background(), testPod, h.currentUID(), "127.0.0.1")
		}(i)
	}
	wg.Wait()
	for i := range got {
		if got[i] == nil || got[i] != link() {
			t.Fatalf("caller %d got link %p, the cached one is %p", i, got[i], link())
		}
	}

	// The link is gone and the API server is down: the renewal proves the
	// pod again with the keys it already holds, and grants.
	h.d.renewAll(context.Background(), 5*time.Second)() // a list, while the API server is up
	h.d.forgetLink(testPod)
	h.f.setFail("GET ", 503, false)
	grants := len(h.tb.grants())
	h.d.renewAll(context.Background(), 5*time.Second)()
	if len(h.tb.grants()) <= grants || link() == nil {
		t.Fatalf("grants %d → %d, link %v: the pod was not proved again and renewed", grants, len(h.tb.grants()), link() != nil)
	}
}

// Only a refused connection is tried again: a pod that answers but fails
// its proof is asked once.
func TestAFailedProofIsNotRetried(t *testing.T) {
	h := newHarness(t)
	h.tb.identity = func() string {
		return h.tokenFor(h.currentUID(), func(c map[string]any) {
			c["kubernetes.io"].(map[string]any)["pod"] = map[string]any{"name": "sb-ffffffffffffffff", "uid": "uid-x"}
		})
	}
	h.d.listenWait = 5 * time.Second
	start := time.Now()
	_, err := h.d.proveWhenListening(context.Background(), "127.0.0.1:"+strconv.Itoa(h.tb.port), testPod, "uid-1")
	if !errors.Is(err, ErrNotThisPod) || time.Since(start) > 2*time.Second {
		t.Fatalf("a failed proof = %v after %s; want ErrNotThisPod at once", err, time.Since(start))
	}
	if calls, _, _ := h.tb.snapshot(); countOf(calls, podtrust.IdentityPath) != 1 {
		t.Fatalf("identity asked %d times, want once", countOf(calls, podtrust.IdentityPath))
	}
}
