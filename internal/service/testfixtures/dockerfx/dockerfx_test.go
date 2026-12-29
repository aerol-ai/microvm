//go:build e2e

package dockerfx

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDaemon serves the two image calls ensureImage makes on a Unix
// socket, the way Docker does, so the test needs no Docker. have lists the
// images the daemon has; pullStatus is the pull's HTTP status, and the
// pull streams its progress for pullTakes. It returns a client of it and
// the calls it got, as "METHOD path?query".
func fakeDaemon(t *testing.T, have []string, pullStatus int, pullTakes time.Duration) (*Client, func() []string) {
	t.Helper()
	// Not t.TempDir: a Unix socket path must fit in 104 bytes on macOS,
	// and t.TempDir's paths there are longer.
	dir, err := os.MkdirTemp("", "dfx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := r.Method + " " + r.URL.Path
		if r.URL.RawQuery != "" {
			call += "?" + r.URL.RawQuery
		}
		mu.Lock()
		calls = append(calls, call)
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/images/"), "/json")
			for _, h := range have {
				if h == name {
					w.Write([]byte(`{"Id":"sha256:1"}`))
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"No such image: ` + name + `"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/images/create":
			w.WriteHeader(pullStatus)
			w.Write([]byte(`{"status":"Pulling"}`))
			w.(http.Flusher).Flush()
			time.Sleep(pullTakes)
			w.Write([]byte(`{"status":"Downloaded newer image"}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return newClient(socket), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), calls...)
	}
}

func TestEnsureImagePullsOnlyWhenMissing(t *testing.T) {
	const image = "ghcr.io/letsencrypt/pebble:2.5.1"
	inspect := "GET /images/" + image + "/json"
	pull := "POST /images/create?fromImage=ghcr.io%2Fletsencrypt%2Fpebble%3A2.5.1"
	for _, tc := range []struct {
		name       string
		have       []string
		pullStatus int
		wantErr    string
		wantCalls  []string
	}{
		// The image is there: no pull, so a registry that is down or
		// refuses cannot fail the test.
		{name: "present", have: []string{image}, pullStatus: http.StatusInternalServerError, wantCalls: []string{inspect}},
		{name: "missing, pulled", pullStatus: http.StatusOK, wantCalls: []string{inspect, pull}},
		{name: "missing, pull refused", pullStatus: http.StatusInternalServerError, wantErr: "pull returned 500", wantCalls: []string{inspect, pull}},
		// Another image under a similar name does not count.
		{name: "other tag present", have: []string{"ghcr.io/letsencrypt/pebble:2.5.0"}, pullStatus: http.StatusOK, wantCalls: []string{inspect, pull}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, calls := fakeDaemon(t, tc.have, tc.pullStatus, 0)
			err := c.ensureImage(context.Background(), image)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("ensureImage: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("ensureImage error = %v, want one with %q", err, tc.wantErr)
			}
			if got := calls(); !reflect.DeepEqual(got, tc.wantCalls) {
				t.Fatalf("daemon calls = %q, want %q", got, tc.wantCalls)
			}
		})
	}
}

// A pull is bounded by its context, not by the API client's timeout: a
// first pull of a large image streams its progress for minutes. Here the
// client's timeout is cut to 100 ms and the pull takes 400 ms.
func TestEnsureImagePullOutlastsTheAPITimeout(t *testing.T) {
	c, _ := fakeDaemon(t, nil, http.StatusOK, 400*time.Millisecond)
	if c.http.Timeout != apiTimeout {
		t.Fatalf("API client timeout = %s, want apiTimeout %s", c.http.Timeout, apiTimeout)
	}
	c.http.Timeout = 100 * time.Millisecond
	if err := c.ensureImage(context.Background(), "localstack/localstack:3.4"); err != nil {
		t.Fatalf("ensureImage with a pull longer than the API timeout: %v", err)
	}
	// The context still ends a pull that takes too long.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := c.ensureImage(ctx, "localstack/localstack:3.4"); err == nil {
		t.Fatal("ensureImage outlived its context")
	}
}
