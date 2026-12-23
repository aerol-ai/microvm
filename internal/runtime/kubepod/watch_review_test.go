package kubepod

// Tests for the review of #1487 (M4 PR 2). Each one fails on the code
// before its fix.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/docker"
)

// Bug 1: while a new watch is being opened, the view must not answer. The
// reviewer's case: the watch fails (500), the next one never answers, and
// the pod is deleted meanwhile. Inspect must ask the API server (404, gone),
// not the old view (which still says started).
func TestViewNotLiveUntilTheWatchAnswers(t *testing.T) {
	f := newFakeAPI(t)
	d := newTestDriver(t, f, nil)
	f.put(podOf("worker-0", testID))
	startWatch(t, d)
	if st, err := d.Inspect(context.Background(), testID); err != nil || st.ContainerIP == "" {
		t.Fatalf("Inspect while live = %+v, %v", st, err)
	}

	f.setFailWatch(http.StatusInternalServerError)
	f.cutWatches()
	waitLive(t, d, false)
	before := f.watchCount()
	f.setHangWatch(true)
	f.setFailWatch(0)
	for f.watchCount() <= before {
		time.Sleep(time.Millisecond) // a watch is now open and unanswered
	}
	f.forceRemove(testNS, testPod)

	st, err := d.Inspect(context.Background(), testID)
	if !sbruntime.InstanceGone(st, err) {
		t.Fatalf("Inspect during an unanswered watch = %+v, %v; want gone (the API server's answer), not the old view's", st, err)
	}
	if _, live := d.cache.changes(); live {
		t.Fatal("the view is live while no watch has answered")
	}
	f.setHangWatch(false)
	f.cutWatches()
}

// Bug 1, second half: opening a watch cannot hang past its header timeout.
func TestWatchHeaderTimeout(t *testing.T) {
	f := newFakeAPI(t)
	f.setHangWatch(true)
	c := f.client()
	c.watchHTTP = &http.Client{Transport: watchTransport(nil, 50*time.Millisecond)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	opened := false
	err := c.WatchPods(ctx, testNS, "", "", func() { opened = true }, func(WatchEvent) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "timeout") || opened {
		t.Fatalf("WatchPods against a server that never answers = %v (opened %v); want a header timeout", err, opened)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s: the header timeout did not apply", took)
	}
}

func TestWatchTransport(t *testing.T) {
	tr, ok := watchTransport(nil, time.Second).(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout != time.Second || tr.TLSHandshakeTimeout == 0 || tr.DialContext == nil {
		t.Fatalf("default = %+v", tr)
	}
	if tr == http.DefaultTransport {
		t.Fatal("the default transport itself was changed")
	}
	bare, ok := watchTransport(&http.Transport{}, 2*time.Second).(*http.Transport)
	if !ok || bare.ResponseHeaderTimeout != 2*time.Second || bare.TLSHandshakeTimeout != watchConnectTimeout || bare.DialContext == nil {
		t.Fatalf("bare transport = %+v: want every bound set", bare)
	}
	other := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, net.ErrClosed })
	if got := watchTransport(other, time.Second); got == nil {
		t.Fatal("another round tripper must be kept")
	}
	if c := NewClient("https://x", nil, nil); c.watchHTTP.Timeout != 0 {
		t.Fatal("the watch client has an overall timeout")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Bug 3: a server that ends every watch at once, empty, must not get a
// request storm. Before the fix: thousands of watches in half a second.
func TestShortWatchesBackOff(t *testing.T) {
	f := newFakeAPI(t)
	f.setEndWatch(true)
	d := newTestDriver(t, f, nil)
	d.retryMin, d.retryMax = 10*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	d.RunWatch(ctx)
	if n := f.watchCount(); n > 20 {
		t.Fatalf("%d watches in 500 ms against a server that ends each at once; want a backoff (a handful)", n)
	}
	if n := f.watchCount(); n < 2 {
		t.Fatalf("%d watches: it must still try again", n)
	}

	// A watch that lasted past shortWatch, or carried events, is the
	// server's normal end: resumed at once, with no wait.
	f2 := newFakeAPI(t)
	d2 := newTestDriver(t, f2, nil)
	d2.retryMin, d2.retryMax, d2.shortWatch = time.Hour, time.Hour, time.Nanosecond
	f2.setEndWatch(true)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	d2.RunWatch(ctx2)
	if n := f2.watchCount(); n < 3 {
		t.Fatalf("%d watches: a watch that lasted its normal length must be resumed at once, not after the hour-long backoff", n)
	}
}

// A watch that is answered and then goes silent (an API server of an HA
// control plane that went away, or a network that cut the open stream but
// takes new ones) must not keep the view live. Before the fix nothing ended
// it until the 330 s read deadline: the view stayed live and stale, and a
// create waited out its StartTimeout for a pod the watch never showed.
func TestSilentWatchIsReplaced(t *testing.T) {
	const idle = 200 * time.Millisecond
	t.Run("the view stops being live and a new watch opens", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setSilentWatch(true)
		d := newTestDriver(t, f, nil)
		d.client.watchIdle = idle
		began := time.Now()
		startWatch(t, d) // live on the silent watch's 200
		// The next watch is opened but not answered, so the view stays not
		// live long enough to be seen so.
		f.setHangWatch(true)
		waitLive(t, d, false)
		if took := time.Since(began); took < idle {
			t.Fatalf("the view stopped being live after %s, inside the idle limit: something else ended the watch", took)
		}
		for f.watchCount() < 2 {
			if time.Since(began) > idle+5*time.Second {
				t.Fatal("no new watch was opened after the idle limit")
			}
			time.Sleep(time.Millisecond)
		}
		f.setHangWatch(false)
		f.setSilentWatch(false)
		f.cutWatches()
		waitLive(t, d, true)
	})
	t.Run("a create waiting on a silent watch finishes", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		f.runKubelet(2 * time.Millisecond)
		f.setSilentWatch(true)
		d := newTestDriver(t, f, func(c *Config) { c.StartTimeout = 20 * time.Second })
		d.client.watchIdle = idle
		startWatch(t, d)
		f.setSilentWatch(false) // the open stream stays silent; the next one works
		began := time.Now()
		if st := mustCreate(t, d); st.ContainerIP == "" {
			t.Fatalf("create = %+v", st)
		}
		if took := time.Since(began); took > 10*time.Second {
			t.Errorf("create took %s: it waited on the silent stream", took)
		}
		// The create may finish on the API server's answer before the next
		// watch arrives; that one comes all the same.
		for f.watchCount() < 2 {
			if time.Since(began) > 10*time.Second {
				t.Fatal("the silent watch was never replaced")
			}
			time.Sleep(time.Millisecond)
		}
	})
}

// Every event re-arms the idle limit, bookmarks too: a stream that sends
// only bookmarks for longer than the limit stays open, and ends once it
// sends nothing for the limit.
func TestWatchPodsIdleLimit(t *testing.T) {
	const bookmarks = 40
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		fl.Flush()
		for i := 1; i <= bookmarks; i++ {
			time.Sleep(10 * time.Millisecond)
			_, _ = fmt.Fprintf(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"%d"}}}`+"\n", i)
			fl.Flush()
		}
		<-r.Context().Done() // then nothing, until the client gives up
	}))
	defer srv.Close()
	c := NewClient(srv.URL, nil, nil)
	if c.watchIdle != watchIdleTimeout {
		t.Fatalf("default idle limit = %s, want %s", c.watchIdle, watchIdleTimeout)
	}
	c.watchIdle = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, opened := 0, false
	err := c.WatchPods(ctx, "ns", "", "", func() { opened = true }, func(ev WatchEvent) error {
		if ev.Type == "BOOKMARK" {
			got++
		}
		return nil
	})
	if !errors.Is(err, errWatchIdle) || !opened {
		t.Fatalf("WatchPods = %v (opened %v); want the idle limit to end it", err, opened)
	}
	if got != bookmarks {
		t.Fatalf("%d bookmarks before the stream was ended, want all %d: each must re-arm the limit", got, bookmarks)
	}
	if ctx.Err() != nil {
		t.Fatal("the caller's context ended it, not the idle limit")
	}
}

// drain returns the events already published to ch.
func drain(ch <-chan docker.DockerEvent) []docker.DockerEvent {
	var out []docker.DockerEvent
	for {
		select {
		case ev := <-ch:
			out = append(out, ev)
		default:
			return out
		}
	}
}

func runningPod(uid string) Pod {
	p := *podOf("worker-0", testID)
	p.Metadata.UID = uid
	return p
}

// A lost pod's exit must not land on a newer run of its sandbox. The
// service drops an exit stamped before the current run's start
// (internal/service/run_starts.go), but handles one with no time against
// the current run. Before the fix, a relist that found the sandbox's new
// pod published the old pod's exit, with no time, after the new one's
// start: the service would mark the new run stopped.
func TestLostExitOfAnOlderRun(t *testing.T) {
	t.Run("a relist finds a newer pod of the name", func(t *testing.T) {
		c := newPodCache()
		c.replace([]Pod{runningPod("uid-1")}, "1")
		ch, _ := c.subscribe()
		c.replace([]Pod{runningPod("uid-2")}, "2")
		if got := drain(ch); len(got) != 1 || got[0].Action != "start" {
			t.Fatalf("events = %+v, want only the new pod's start", got)
		}
		// With no newer pod, the lost one's exit is published, as before.
		c.replace(nil, "3")
		if got := drain(ch); len(got) != 1 || got[0].Action != "die" || got[0].ExitCode != ExitLost {
			t.Fatalf("events = %+v, want the lost pod's exit", got)
		}
	})
	t.Run("after an outage, through the watch", func(t *testing.T) {
		f := newFakeAPI(t)
		d := newTestDriver(t, f, nil)
		f.put(podOf("worker-0", testID))
		startWatch(t, d)
		events := streamEvents(t, d)
		f.setFailWatch(http.StatusInternalServerError)
		f.cutWatches()
		waitLive(t, d, false)
		// Meanwhile the pod is removed and the sandbox started again (as
		// the service does through Stop and Start): a new pod of the same
		// name. The API server forgets the history, so the watch lists.
		f.forceRemove(testNS, testPod)
		f.put(podOf("worker-0", testID))
		f.compact()
		f.setFailWatch(0)
		if ev := nextEvent(t, events); ev.Action != "start" || ev.SandboxID != testID {
			t.Fatalf("event = %+v, want the new pod's start", ev)
		}
		noEvent(t, events)
	})
}

// A lost pod's exit is stamped with the time its delete was asked for, not
// DeletionTimestamp: that is the time plus the grace period, by which the
// pod is due to be gone. A pod that stops at once goes long before it, a
// new pod of its sandbox can start in between, and an exit stamped after
// that start would be taken for the new run's.
func TestLostExitIsStampedWhenTheDeleteWasAsked(t *testing.T) {
	t.Run("from the pod's deletion fields", func(t *testing.T) {
		c := newPodCache()
		c.replace([]Pod{runningPod("uid-1")}, "1")
		ch, _ := c.subscribe()
		asked := time.Date(2026, 11, 26, 11, 0, 0, 0, time.UTC)
		due, grace := asked.Add(10*time.Second), int64(10)
		p := runningPod("uid-1")
		p.Metadata.DeletionTimestamp, p.Metadata.DeletionGracePeriodSeconds = &due, &grace
		if err := c.apply(WatchEvent{Type: "DELETED", Object: p}); err != nil {
			t.Fatal(err)
		}
		if got := drain(ch); len(got) != 1 || got[0].Action != "die" || !got[0].Time.Equal(asked) {
			t.Fatalf("events = %+v, want one die at %s", got, asked)
		}
	})
	// A pod that went between two lists was never seen being deleted. Its
	// exit had no time, and the service handled it against the sandbox's
	// current run: after a destroy and a create of the same ID (#1890), a
	// new pod of the same name, it stopped the new sandbox. It is stamped
	// with the time the view found the pod gone: after its exit, and before
	// any newer pod of its name started (the list held none).
	t.Run("gone between two lists: when the view found it gone", func(t *testing.T) {
		c := newPodCache()
		seen := time.Date(2026, 12, 23, 9, 30, 0, 0, time.FixedZone("IST", 5*3600+1800))
		c.now = func() time.Time { return seen }
		c.replace([]Pod{runningPod("uid-1")}, "1")
		ch, _ := c.subscribe()
		c.replace(nil, "2")
		got := drain(ch)
		if len(got) != 1 || got[0].Action != "die" || got[0].ExitCode != ExitLost || !got[0].Time.Equal(seen) || got[0].Time.Location() != time.UTC {
			t.Fatalf("events = %+v, want one lost exit at %s, in UTC", got, seen.UTC())
		}
	})
	t.Run("a stop through the watch", func(t *testing.T) {
		// The fake's kubelet never reports the container's end, so the
		// stopped pod's exit is a lost one.
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		f.setGoneAfter(2)
		f.runKubelet(2 * time.Millisecond)
		d := newTestDriver(t, f, nil) // StopGrace: 10 s
		startWatch(t, d)
		events := streamEvents(t, d)
		mustCreate(t, d)
		if ev := nextEvent(t, events); ev.Action != "start" {
			t.Fatalf("event = %+v, want start", ev)
		}
		asked := time.Now()
		if err := d.Stop(context.Background(), testPod); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		ev := nextEvent(t, events)
		if ev.Action != "die" || ev.ExitCode != ExitLost {
			t.Fatalf("event = %+v, want the lost exit", ev)
		}
		if ev.Time.Before(asked.Add(-time.Second)) || ev.Time.After(time.Now()) {
			t.Fatalf("die at %s; want when the stop asked for the delete (%s), not the grace period later", ev.Time, asked)
		}
	})
}

// Relists after a 410 back off as reconnects do. Before the fix each one
// waited retryMin: a server that answers every watch with 410 got a list
// and a watch every retryMin from every worker.
func TestRelistsBackOff(t *testing.T) {
	f := newFakeAPI(t)
	f.mu.Lock()
	f.compacted = 1 << 30 // every watch is too old: 410
	f.mu.Unlock()
	d := newTestDriver(t, f, nil)
	d.retryMin, d.retryMax = 10*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	d.RunWatch(ctx)
	if n := lists(f); n > 12 {
		t.Fatalf("%d lists in 500 ms against a server that answers every watch with 410; want a backoff (about 6)", n)
	}
	if n := lists(f); n < 3 {
		t.Fatalf("%d lists: it must still list again", n)
	}
}
