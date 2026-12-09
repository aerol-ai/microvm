package allowedports

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeToolboxd answers POST /admin/allowed-ports as toolboxd does, with the
// status the test gives, and records every request.
type fakeToolboxd struct {
	mu     sync.Mutex
	status int
	reqs   []fakeRequest
}

type fakeRequest struct {
	method, path, auth, contentType, body string
}

func (f *fakeToolboxd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, fakeRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(body)})
	status := f.status
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

func (f *fakeToolboxd) requests() []fakeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func TestPush(t *testing.T) {
	for _, tc := range []struct {
		name     string
		token    string
		ports    []int
		status   int
		wantBody string
		wantAuth string
		wantErr  string
	}{
		{name: "ports, sorted and once", token: "tok", ports: []int{3000, 8080, 3000}, wantBody: `{"ports":[3000,8080]}`, wantAuth: "Bearer tok"},
		{name: "none is an empty list, never null", token: "tok", ports: nil, wantBody: `{"ports":[]}`, wantAuth: "Bearer tok"},
		{name: "invalid ports are dropped", token: "tok", ports: []int{0, -1, 65536, 22}, wantBody: `{"ports":[22]}`, wantAuth: "Bearer tok"},
		{name: "no token sends no header", token: "", ports: []int{80}, wantBody: `{"ports":[80]}`, wantAuth: ""},
		{name: "401 is an error", token: "tok", ports: []int{80}, status: http.StatusUnauthorized, wantBody: `{"ports":[80]}`, wantAuth: "Bearer tok", wantErr: "answered 401"},
		{name: "403 is an error", token: "tok", ports: []int{80}, status: http.StatusForbidden, wantBody: `{"ports":[80]}`, wantAuth: "Bearer tok", wantErr: "answered 403"},
		{name: "500 is an error", token: "tok", ports: []int{80}, status: http.StatusInternalServerError, wantBody: `{"ports":[80]}`, wantAuth: "Bearer tok", wantErr: "answered 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeToolboxd{status: tc.status}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			err := Push(context.Background(), srv.Client(), strings.TrimPrefix(srv.URL, "http://"), tc.token, tc.ports)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Push: %v", err)
			}
			reqs := fake.requests()
			if len(reqs) != 1 {
				t.Fatalf("%d requests, want 1", len(reqs))
			}
			got := reqs[0]
			if got.method != http.MethodPost || got.path != Path || got.contentType != "application/json" {
				t.Fatalf("request = %+v, want POST %s as JSON", got, Path)
			}
			if got.body != tc.wantBody || got.auth != tc.wantAuth {
				t.Fatalf("body %q auth %q, want %q and %q", got.body, got.auth, tc.wantBody, tc.wantAuth)
			}
		})
	}
}

func TestPushTransportFailures(t *testing.T) {
	t.Run("no address", func(t *testing.T) {
		if err := Push(context.Background(), http.DefaultClient, " ", "tok", nil); err == nil || !strings.Contains(err.Error(), "no toolbox address") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("nothing listening", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		addr := strings.TrimPrefix(srv.URL, "http://")
		srv.Close()
		if err := Push(context.Background(), srv.Client(), addr, "tok", nil); err == nil {
			t.Fatal("a push to a closed port succeeded")
		}
	})
	t.Run("a guest that does not answer is bounded by ctx", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := Push(ctx, srv.Client(), strings.TrimPrefix(srv.URL, "http://"), "tok", nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the deadline", err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("took %v", took)
		}
	})
	t.Run("a bad address is refused before any I/O", func(t *testing.T) {
		if err := Push(context.Background(), http.DefaultClient, "a b", "tok", nil); err == nil {
			t.Fatal("a bad address was accepted")
		}
	})
}

// PushURL takes a whole base URL: a pod's pinned https link, with or
// without a trailing slash.
func TestPushURL(t *testing.T) {
	fake := &fakeToolboxd{}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	for _, base := range []string{srv.URL, srv.URL + "/"} {
		if err := PushURL(context.Background(), srv.Client(), base, "tok", []int{443}); err != nil {
			t.Fatalf("PushURL(%q): %v", base, err)
		}
	}
	reqs := fake.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests, want 2", len(reqs))
	}
	for _, r := range reqs {
		if r.path != Path || r.body != `{"ports":[443]}` || r.auth != "Bearer tok" {
			t.Fatalf("request = %+v", r)
		}
	}
	if err := PushURL(context.Background(), srv.Client(), "http://%zz", "tok", nil); err == nil {
		t.Fatal("a bad base URL was accepted")
	}
}

// Sync is PushIfChanged over the toolbox transport, bounded by Timeout.
func TestKnownSync(t *testing.T) {
	fake := &fakeToolboxd{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	var k Known
	k.Fresh("10.0.0.2", "tok")
	for _, ports := range [][]int{nil, {8080}, {8080}, {}} {
		if err := k.Sync(context.Background(), "10.0.0.2", "tok", addr, ports); err != nil {
			t.Fatalf("Sync(%v): %v", ports, err)
		}
	}
	got := fake.requests()
	if len(got) != 2 || got[0].body != `{"ports":[8080]}` || got[1].body != `{"ports":[]}` {
		t.Fatalf("requests = %+v; want the change to [8080], then back to []", got)
	}
	fake.mu.Lock()
	fake.status = http.StatusUnauthorized
	fake.mu.Unlock()
	if err := k.Sync(context.Background(), "10.0.0.2", "tok", addr, []int{22}); err == nil || !strings.Contains(err.Error(), "answered 401") {
		t.Fatalf("err = %v, want the refusal", err)
	}
	if _, known := k.Held("10.0.0.2"); known {
		t.Fatal("a refused push left the list known")
	}
	if Timeout <= 0 || client.Timeout != Timeout || client.Transport == nil {
		t.Fatalf("client = %+v, want the toolbox transport bounded by Timeout", client)
	}
}

func TestCanonical(t *testing.T) {
	for _, tc := range []struct {
		in, want []int
	}{
		{in: nil, want: []int{}},
		{in: []int{8080, 22, 8080, 0, 70000}, want: []int{22, 8080}},
		{in: []int{1, 65535}, want: []int{1, 65535}},
	} {
		got := Canonical(tc.in)
		if got == nil || !slices.Equal(got, tc.want) {
			t.Fatalf("Canonical(%v) = %v, want %v", tc.in, got, tc.want)
		}
		raw, _ := json.Marshal(got)
		if string(raw) == "null" {
			t.Fatalf("Canonical(%v) marshals as null", tc.in)
		}
	}
}

// TestKnownPushIfChanged: a push goes out only when the list differs from
// the one the agent is known to hold.
func TestKnownPushIfChanged(t *testing.T) {
	type call struct {
		ip, token string
		ports     []int
		fail      bool
		wantPush  bool
	}
	for _, tc := range []struct {
		name  string
		setup func(k *Known)
		calls []call
	}{
		{
			name:  "fresh agent, no ports: no push",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "tok") },
			calls: []call{{ip: "10.0.0.2", token: "tok", ports: nil}},
		},
		{
			name:  "fresh agent, an empty list (not nil): no push",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "tok") },
			calls: []call{{ip: "10.0.0.2", token: "tok", ports: []int{}}},
		},
		{
			name:  "unknown address pushes once, then holds",
			setup: func(*Known) {},
			calls: []call{{ip: "10.0.0.2", token: "tok", wantPush: true}, {ip: "10.0.0.2", token: "tok"}},
		},
		{
			name:  "a new list pushes; the same list again does not, in any order",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "tok") },
			calls: []call{
				{ip: "10.0.0.2", token: "tok", ports: []int{8080, 3000}, wantPush: true},
				{ip: "10.0.0.2", token: "tok", ports: []int{3000, 8080}},
				{ip: "10.0.0.2", token: "tok", ports: nil, wantPush: true},
			},
		},
		{
			name:  "a failed push leaves it unknown, so the same call pushes again",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "tok") },
			calls: []call{
				{ip: "10.0.0.2", token: "tok", ports: []int{80}, fail: true, wantPush: true},
				{ip: "10.0.0.2", token: "tok", ports: []int{80}, wantPush: true},
				{ip: "10.0.0.2", token: "tok", ports: []int{80}},
			},
		},
		{
			name:  "another sandbox's token on a reused address pushes",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "old") },
			calls: []call{{ip: "10.0.0.2", token: "new", wantPush: true}},
		},
		{
			name:  "forgotten address pushes",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "tok"); k.Forget("10.0.0.2") },
			calls: []call{{ip: "10.0.0.2", token: "tok", wantPush: true}},
		},
		{
			name:  "addresses are apart",
			setup: func(k *Known) { k.Fresh("10.0.0.2", "a") },
			calls: []call{{ip: "10.0.0.3", token: "b", wantPush: true}, {ip: "10.0.0.2", token: "a"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var k Known
			tc.setup(&k)
			for i, c := range tc.calls {
				sent := 0
				pushed, err := k.PushIfChanged(context.Background(), c.ip, c.token, c.ports, func(_ context.Context, ports []int) error {
					sent++
					if ports == nil {
						t.Fatal("push got a nil list")
					}
					if c.fail {
						return errors.New("down")
					}
					return nil
				})
				if pushed != c.wantPush || (sent == 1) != c.wantPush {
					t.Fatalf("call %d: pushed=%v sent=%d, want %v", i, pushed, sent, c.wantPush)
				}
				if (err != nil) != c.fail {
					t.Fatalf("call %d: err = %v", i, err)
				}
			}
		})
	}
}

// While a push is out the address is unknown: a stop that reads the list
// then records nothing, since the agent may have taken the new list.
func TestKnownUnknownWhilePushing(t *testing.T) {
	var k Known
	k.Set("10.0.0.2", "tok", []int{80})
	_, _ = k.PushIfChanged(context.Background(), "10.0.0.2", "tok", []int{443}, func(context.Context, []int) error {
		if _, known := k.Held("10.0.0.2"); known {
			t.Fatal("the list is known while the push is out")
		}
		return errors.New("ack lost")
	})
	if _, known := k.Held("10.0.0.2"); known {
		t.Fatal("a failed push left a list known")
	}
}

func TestKnownHeldAndSet(t *testing.T) {
	var k Known
	if _, known := k.Held("10.0.0.2"); known {
		t.Fatal("zero value knows an address")
	}
	k.Set("", "tok", []int{1})
	k.Set("10.0.0.9", "", []int{1})
	if _, known := k.Held(""); known {
		t.Fatal("an empty address was recorded")
	}
	if _, known := k.Held("10.0.0.9"); known {
		t.Fatal("an entry without a token was recorded")
	}
	k.Set("10.0.0.2", "tok", []int{8080, 22})
	got, known := k.Held("10.0.0.2")
	if !known || !slices.Equal(got, []int{22, 8080}) {
		t.Fatalf("Held = %v, %v", got, known)
	}
	got[0] = 1 // a copy: the caller cannot change the entry
	if again, _ := k.Held("10.0.0.2"); again[0] != 22 {
		t.Fatal("Held returned the entry's own slice")
	}
	k.Fresh("10.0.0.2", "tok")
	if got, known := k.Held("10.0.0.2"); !known || got == nil || len(got) != 0 {
		t.Fatalf("after Fresh, Held = %v, %v; want an empty, known list", got, known)
	}
}

func TestKnownForgetToken(t *testing.T) {
	var k Known
	k.Set("10.0.0.2", "a", []int{80})
	k.Set("10.0.0.3", "a", []int{81})
	k.Set("10.0.0.4", "b", []int{82})
	k.ForgetToken("")
	k.ForgetToken("a")
	for ip, want := range map[string]bool{"10.0.0.2": false, "10.0.0.3": false, "10.0.0.4": true} {
		if _, known := k.Held(ip); known != want {
			t.Fatalf("%s known = %v, want %v", ip, known, want)
		}
	}
}
