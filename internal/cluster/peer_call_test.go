package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// peerAddress matches an IPv4 address or a port in an error's text.
var peerAddress = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|:\d{2,5}\b|\[[0-9a-fA-F:]+\]`)

// abortHandler drops the connection after the request arrived: the peer
// got the call and gave no answer (a reset, a crash mid-call).
var abortHandler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })

// DoPeer names every transport failure without the request's URL, keeps
// the transport error inside, and returns an answered call as is. It tells
// a call that never reached the peer (ErrPeerUnavailable, a 503 an SDK may
// send again) from one the peer may have run (ErrPeerReplyLost, a 502 or a
// 504): a peer that ran the call and then dropped the connection is never
// "unavailable", or a create with no name would be made twice.
func TestDoPeerNamesTheFailureWithoutTheURL(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedURL := "http://" + closed.Addr().String() + "/internal/apply"
	_ = closed.Close()

	var ran atomic.Int32
	ranThenDropped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ran.Add(1) // the peer did the work (made the sandbox) ...
		panic(http.ErrAbortHandler)
	}))
	defer ranThenDropped.Close()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release) // before Close, which waits for the handler
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()

	for _, tc := range []struct {
		name         string
		client       *http.Client
		url          string
		ctx          func() (context.Context, context.CancelFunc)
		want         error
		wantTimedOut bool
		check        func(t *testing.T, err error)
	}{
		{name: "refused dial", client: &http.Client{}, url: refusedURL, want: ErrPeerUnavailable, check: func(t *testing.T, err error) {
			if !neverReachedPeer(err) {
				t.Fatalf("%v: the dial error is gone; the agent would stop trying the next server", err)
			}
			// The text names no address, but the error inside keeps it,
			// and so does the log's text.
			var op *net.OpError
			if !errors.As(err, &op) || op.Addr == nil || !strings.Contains(peerCallDetail(err), closed.Addr().String()) {
				t.Fatalf("%v: the real error is gone (detail %q)", err, peerCallDetail(err))
			}
			if !strings.Contains(err.Error(), "dial tcp: connection refused") {
				t.Fatalf("%q: want the operation and the reason", err)
			}
		}},
		{name: "deadline before a connection", client: &http.Client{}, url: slow.URL + "/internal/apply", want: ErrPeerUnavailable,
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			}, check: func(t *testing.T, err error) {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%v: lost the context error", err)
				}
			}},
		{name: "the peer ran it, then dropped the connection", client: &http.Client{}, url: ranThenDropped.URL + "/internal/apply", want: ErrPeerReplyLost, check: func(t *testing.T, err error) {
			if ran.Load() != 1 {
				t.Fatalf("the peer ran the call %d times, want 1", ran.Load())
			}
			if neverReachedPeer(err) {
				t.Fatalf("%v counted as never sent; the agent would run a write twice", err)
			}
		}},
		{name: "client timeout", client: &http.Client{Timeout: 100 * time.Millisecond}, url: slow.URL + "/internal/apply", want: ErrPeerReplyLost, wantTimedOut: true, check: func(t *testing.T, err error) {}},
		{name: "caller deadline", client: &http.Client{}, url: slow.URL + "/internal/apply", want: ErrPeerReplyLost, wantTimedOut: true,
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 100*time.Millisecond)
			}, check: func(t *testing.T, err error) {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%v: lost the context error", err)
				}
			}},
		{name: "TLS no retry fixes", client: &http.Client{Timeout: 5 * time.Second}, url: tlsSrv.URL + "/internal/apply", want: ErrClusterTLS, check: func(t *testing.T, err error) {
			var verifyErr *tls.CertificateVerificationError
			if errors.Is(err, ErrPeerUnavailable) || errors.Is(err, ErrPeerReplyLost) || !errors.As(err, &verifyErr) {
				t.Fatalf("%v: want only ErrClusterTLS, with the TLS error inside", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if tc.ctx != nil {
				ctx, cancel = tc.ctx()
			}
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := DoPeer(tc.client, req)
			if resp != nil || !errors.Is(err, tc.want) {
				t.Fatalf("DoPeer = %v, %v; want %v", resp, err, tc.want)
			}
			if tc.want != ErrClusterTLS && errors.Is(err, ErrPeerUnavailable) == errors.Is(err, ErrPeerReplyLost) {
				t.Fatalf("DoPeer = %v; want exactly one of never reached and may have run", err)
			}
			if got := PeerCallTimedOut(err); got != tc.wantTimedOut {
				t.Fatalf("PeerCallTimedOut(%v) = %v, want %v", err, got, tc.wantTimedOut)
			}
			var ue *url.Error
			if errors.As(err, &ue) || strings.Contains(err.Error(), "http://") || strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "/internal/apply") {
				t.Fatalf("DoPeer = %q still carries the URL", err)
			}
			// Nor an IP or a port: the transport error inside a *url.Error
			// names both ends of the connection ("read tcp 10.0.3.5:51234->
			// 10.0.3.17:7443: ..."), and callers put the text in answers.
			if peerAddress.MatchString(err.Error()) {
				t.Fatalf("DoPeer = %q names an address", err)
			}
			tc.check(t, err)
		})
	}

	answered := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer answered.Close()
	req, _ := http.NewRequest(http.MethodGet, answered.URL, nil)
	resp, err := DoPeer(answered.Client(), req)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("an answered call = %v, %v; want its 503 as is", resp, err)
	}
	resp.Body.Close()
}

// The agent's promote (RecordPlacement) and its read before the secret seal
// (AuthoritativePlacementsByIDs) are the legs a facade create on a worker
// or an ingress node meets. A server that takes the call and drops it may
// have run it: ErrPeerReplyLost without the URL, which the API answers as a
// 502 (never a 503, which an SDK would send again). It used to be the raw
// *url.Error, a 400 naming the server.
func TestAgentPromoteAndSealReadNameNoURL(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, abortHandler)
	for name, call := range map[string]func() error{
		"promote": func() error {
			return agent.RecordPlacement(context.Background(), "sb-1", teamSpec(1, 1), PlacementSecrets{IncarnationID: "inc"})
		},
		"pre-seal read": func() error {
			_, err := agent.AuthoritativePlacementsByIDs(context.Background(), []string{"sb-1"})
			return err
		},
	} {
		err := call()
		if !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) || IsLeaderUnavailable(err) {
			t.Fatalf("%s over a dropped call = %v, want ErrPeerReplyLost only", name, err)
		}
		if strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "/internal") {
			t.Fatalf("%s = %q still carries the URL", name, err)
		}
	}
}

// The agent's server selection is unchanged: a server it could not dial is
// skipped for the next one, and a server that got the call and dropped it
// is final (it may have applied it), whatever order the servers come in.
func TestAgentServerSelectionUnchangedByPeerErrors(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "https://" + closed.Addr().String()
	_ = closed.Close()
	down := Member{NodeID: "server-0", APIURL: gone, InternalURL: gone, Alive: true, Role: config.NodeRoleServer}

	var served atomic.Int32
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	for i := 0; i < 8; i++ { // the agent shuffles its servers
		agent := newAgentControlPlaneHarness(t, ok, down)
		if err := agent.applyEncodedToControlPlane(context.Background(), []byte("x")); err != nil {
			t.Fatalf("try %d: a dial failure did not move to the next server: %v", i, err)
		}
	}
	if served.Load() != 8 {
		t.Fatalf("served %d calls, want 8", served.Load())
	}

	var dropped atomic.Int32
	drop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		dropped.Add(1)
		panic(http.ErrAbortHandler)
	})
	// Two servers under one cluster CA, both dropping the call.
	dirs := writeTestClusterTLSDirs(t, "worker-self", "server-1", "server-2")
	first, client := newNodeBoundForwardServerWithDirs(t, dirs, "worker-self", "server-1", drop)
	second, _ := newNodeBoundForwardServerWithDirs(t, dirs, "worker-self", "server-2", drop)
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "server-1", APIURL: first.URL, InternalURL: first.URL, Alive: true, Role: config.NodeRoleServer})
	index.upsert(Member{NodeID: "server-2", APIURL: second.URL, InternalURL: second.URL, Alive: true, Role: config.NodeRoleServer})
	for i := 0; i < 4; i++ {
		dropped.Store(0)
		agent := &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), nodeID: "worker-self", internalClient: client, gossip: &gossipNode{memberIndex: index}}
		err = agent.applyEncodedToControlPlane(context.Background(), []byte("x"))
		if !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) || dropped.Load() != 1 {
			t.Fatalf("try %d: a dropped write = %v after %d calls, want ErrPeerReplyLost after 1 (never sent twice)", i, err, dropped.Load())
		}
	}
}

// Most peer calls reuse a pooled keep-alive connection. A call on a reused
// connection that the peer ran and then dropped is ErrPeerReplyLost, never
// ErrPeerUnavailable: GotConn fires for a reused connection too, before any
// byte is written. A check that waited for a new connection (ConnectDone),
// or skipped reused ones, would call this "never reached", and a create the
// peer made would be made again.
func TestDoPeerReusedConnectionDroppedIsReplyLost(t *testing.T) {
	var calls, ran atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusNoContent) // warms a keep-alive connection
			return
		}
		ran.Add(1)
		panic(http.ErrAbortHandler)
	}))
	defer srv.Close()
	client := srv.Client()
	var reused atomic.Bool
	call := func() error {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/internal/apply", bytes.NewReader([]byte("x")))
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }}
		resp, err := DoPeer(client, req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return err
	}
	if err := call(); err != nil {
		t.Fatal(err)
	}
	err := call()
	if !reused.Load() {
		t.Fatal("the second call did not reuse the connection; the test proves nothing")
	}
	if ran.Load() != 1 || !errors.Is(err, ErrPeerReplyLost) || errors.Is(err, ErrPeerUnavailable) {
		t.Fatalf("reused connection, the peer ran the call (%d) and dropped it: err = %v, want ErrPeerReplyLost", ran.Load(), err)
	}
}

// Every HTTP call a node makes to another node goes through DoPeer, so
// none returns net/http's raw error, with the peer's URL and address. The
// guard reads this package and the API packages that call other nodes
// (pkg/api/v1: image and template builds, list fan-outs; pkg/api/clusterlist:
// the list merge), and fails on an HTTP client call outside DoPeer: Do and
// RoundTrip, and Get, Head, Post and PostForm on a client or the http
// package, called or taken as a method value (do := client.Do). It reads
// syntax, not types: Do with one function literal (sync.Once) or with two
// arguments (singleflight) is not an HTTP call, and Get on anything but a
// client is a header or a map.
func TestPeerCallsGoThroughDoPeer(t *testing.T) {
	for _, dir := range []string{".", "../../pkg/api/v1", "../../pkg/api/clusterlist"} {
		for _, bad := range httpCallsOutsideDoPeer(t, dir) {
			t.Errorf("%s: an HTTP client call outside DoPeer; send peer calls through cluster.DoPeer", bad)
		}
	}
}

// httpCallsOutsideDoPeer lists the positions of HTTP client calls in dir's
// non-test files, outside the DoPeer function.
func httpCallsOutsideDoPeer(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	fset := token.NewFileSet()
	var out []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "DoPeer" && fn.Recv == nil {
				continue
			}
			called := map[*ast.SelectorExpr]*ast.CallExpr{}
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						called[sel] = call
					}
				}
				return true
			})
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if ok && isHTTPClientCall(sel, called[sel]) {
					out = append(out, fset.Position(sel.Pos()).String())
				}
				return true
			})
		}
	}
	return out
}

// isHTTPClientCall reports whether sel, called by call (nil for a method
// value), is an HTTP client call.
func isHTTPClientCall(sel *ast.SelectorExpr, call *ast.CallExpr) bool {
	args := -1
	if call != nil {
		args = len(call.Args)
	}
	switch sel.Sel.Name {
	case "Do":
		if call == nil {
			return true
		}
		if args != 1 {
			return false // singleflight's Do(key, fn)
		}
		_, isFunc := call.Args[0].(*ast.FuncLit)
		return !isFunc // sync.Once.Do(func() {...})
	case "RoundTrip":
		return args == -1 || args == 1
	case "Get", "Head", "Post", "PostForm":
		want := map[string]int{"Get": 1, "Head": 1, "Post": 3, "PostForm": 2}[sel.Sel.Name]
		if args != -1 && args != want {
			return false
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" {
			return true // http.Get and friends: the default client
		}
		var recv strings.Builder
		_ = printer.Fprint(&recv, token.NewFileSet(), sel.X)
		return strings.Contains(strings.ToLower(recv.String()), "client")
	}
	return false
}

// The guard itself: it catches each kind of HTTP client call it is meant to
// catch, and leaves the look-alikes alone.
func TestHTTPCallsOutsideDoPeerGuard(t *testing.T) {
	dir := t.TempDir()
	src := `package x

import (
	"net/http"
	"sync"
)

func calls(client *http.Client, rt http.RoundTripper, req *http.Request, once *sync.Once, h http.Header) {
	client.Do(req)
	do := client.Do
	_ = do
	rt.RoundTrip(req)
	client.Get("u")
	client.Head("u")
	client.Post("u", "t", nil)
	client.PostForm("u", nil)
	http.Get("u")
	get := client.Get
	_ = get
	once.Do(func() {})
	h.Get("k")
	group.Do("k", func() (any, error) { return nil, nil })
}

func DoPeer(client *http.Client, req *http.Request) { client.Do(req) }
`
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, pos := range httpCallsOutsideDoPeer(t, dir) {
		parts := strings.Split(pos, ":")
		lines = append(lines, parts[len(parts)-2])
	}
	// Do, a Do method value, RoundTrip, Get, Head, Post, PostForm, http.Get
	// and a Get method value; not once.Do, h.Get, group.Do or DoPeer itself.
	if want := []string{"9", "10", "12", "13", "14", "15", "16", "17", "18"}; strings.Join(lines, ",") != strings.Join(want, ",") {
		t.Fatalf("flagged lines %v, want %v", lines, want)
	}
}

// The leader forward keeps its meanings: a leader that does not answer,
// while the caller still waits, is a leader change (ErrNotLeader, retried),
// whether the dial failed or the leader dropped the call. That is main's
// rule (a leader that stops answering is a leader change, not a 400), and
// it carries a Raft entry, not a create's work. The caller's deadline
// ending during the forward is ErrPeerReplyLost around the context error
// (a 504: the leader may have applied it). None carries the leader's URL.
func TestLeaderForwardMeaningsUnchanged(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "http://" + closed.Addr().String() + InternalAPIPath
	_ = closed.Close()
	c := &Cluster{nodeID: "fol"}
	err = c.doLeaderApply(context.Background(), &http.Client{}, gone, []byte("x"))
	if !IsLeaderUnavailable(err) || errors.Is(err, ErrPeerUnavailable) || errors.Is(err, ErrPeerReplyLost) || strings.Contains(err.Error(), "http://") {
		t.Fatalf("a gone leader = %v, want ErrNotLeader only, with no URL", err)
	}
	dropping := httptest.NewServer(abortHandler)
	defer dropping.Close()
	err = c.doLeaderApply(context.Background(), dropping.Client(), dropping.URL+InternalAPIPath, []byte("x"))
	if !IsLeaderUnavailable(err) || errors.Is(err, ErrPeerReplyLost) || strings.Contains(err.Error(), "http://") {
		t.Fatalf("a leader that dropped the call = %v, want ErrNotLeader only, with no URL", err)
	}

	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = c.doLeaderApply(ctx, slow.Client(), slow.URL+InternalAPIPath, []byte("x"))
	if !errors.Is(err, ErrPeerReplyLost) || !PeerCallTimedOut(err) || !errors.Is(err, context.DeadlineExceeded) || IsLeaderUnavailable(err) || strings.Contains(err.Error(), "http://") {
		t.Fatalf("a slow leader = %v, want ErrPeerReplyLost around the deadline, with no URL", err)
	}
}

// A forward to the sandbox's node that fails in transport answers in fixed
// words: never the peer's internal URL or the raw transport error, which go
// to this node's log (one line per gap, however many forwards fail). A
// forward that never left this node is a 503 with Retry-After, safe to
// retry for any call; one the peer may have run stays a 502.
func TestForwardFailureNamesNoAddress(t *testing.T) {
	dropped, client := newNodeBoundForwardServer(t, "edge-1", "owner-1", abortHandler)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "https://" + closed.Addr().String()
	_ = closed.Close()

	var logs bytes.Buffer
	lw := &lockedWriter{w: &logs}
	c := newForwardingCluster(t, client.Transport)
	c.mtlsProxies = newProxyCache(slog.New(slog.NewTextHandler(lw, nil)))
	for _, tc := range []struct {
		name       string
		target     Endpoint
		want       int
		retryAfter string
	}{
		{"the dial failed", Endpoint{NodeID: "owner-1", InternalURL: gone}, http.StatusServiceUnavailable, strconv.Itoa(LeaderChangeRetryAfterSeconds)},
		{"the peer dropped the call", Endpoint{NodeID: "owner-1", InternalURL: dropped.URL}, http.StatusBadGateway, ""},
		{"the peer's certificate is another node's", Endpoint{NodeID: "owner-2", InternalURL: dropped.URL}, http.StatusBadGateway, ""},
	} {
		rr := httptest.NewRecorder()
		c.ForwardHTTP(tc.target, rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-1/exec", nil))
		if rr.Code != tc.want || rr.Header().Get("Retry-After") != tc.retryAfter {
			t.Fatalf("%s: answer = %d (Retry-After %q), want %d (%q)", tc.name, rr.Code, rr.Header().Get("Retry-After"), tc.want, tc.retryAfter)
		}
		if body := rr.Body.String(); strings.Contains(body, "127.0.0.1") || strings.Contains(body, "https://") || strings.Contains(body, "owner-") {
			t.Fatalf("%s: answer %q names the peer", tc.name, body)
		}
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if n := strings.Count(logs.String(), "a forward to another node failed"); n != 1 || !strings.Contains(logs.String(), gone) {
		t.Fatalf("log = %q, want one line with the peer's URL", logs.String())
	}
}

// A forward whose own caller went away (its context ended) is not a peer
// failure: it still gets an answer, but leaves no log line, so a client that
// hangs up cannot fill the log or hide a real failure behind the spacing.
func TestForwardFailureSkipsTheLogWhenTheCallerLeft(t *testing.T) {
	_, client := newNodeBoundForwardServer(t, "edge-1", "owner-1", abortHandler)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "https://" + closed.Addr().String()
	_ = closed.Close()
	var logs bytes.Buffer
	lw := &lockedWriter{w: &logs}
	c := newForwardingCluster(t, client.Transport)
	c.mtlsProxies = newProxyCache(slog.New(slog.NewTextHandler(lw, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rr := httptest.NewRecorder()
	c.ForwardHTTP(Endpoint{NodeID: "owner-1", InternalURL: gone}, rr, httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-1/exec", nil).WithContext(ctx))
	if rr.Code < 500 || strings.Contains(rr.Body.String(), "127.0.0.1") {
		t.Fatalf("answer = %d %q, want a fixed failure", rr.Code, rr.Body.String())
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	if logs.Len() != 0 {
		t.Fatalf("log = %q, want nothing for a caller that left", logs.String())
	}
}

// servePeerProxy's answer when it cannot build a proxy for the peer is
// fixed words: the cause can quote the peer's internal URL. The error goes
// back to the caller, which records it.
func TestServePeerProxyFailureNamesNoAddress(t *testing.T) {
	for _, tc := range []struct {
		name, nodeID string
		transport    http.RoundTripper
	}{
		{"no node id", "", http.DefaultTransport},
		{"no transport", "owner-1", nil},
	} {
		rr := httptest.NewRecorder()
		err := servePeerProxy(newProxyCache(nil), tc.nodeID, "https://10.0.3.17:7443", tc.transport, rr, httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-1", nil))
		if err == nil || rr.Code != http.StatusBadGateway || strings.TrimSpace(rr.Body.String()) != "cluster: another cluster node's internal address is invalid" {
			t.Fatalf("%s: err = %v, answer = %d %q, want the fixed 502", tc.name, err, rr.Code, rr.Body.String())
		}
	}
}

// The text of each kind of transport failure names what failed and no
// place: a failed name lookup names no host, an OS timeout no address, an
// unknown error is "transport failure". peerCallDetail keeps the real text
// for the log.
func TestPeerTransportErrorText(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.3.17"), Port: 7443}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"name lookup", &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "node-7.internal", Server: "10.0.0.2:53"}}, "dial tcp: name lookup failed"},
		{"os timeout", &net.OpError{Op: "read", Net: "tcp", Addr: addr, Err: os.ErrDeadlineExceeded}, "read tcp: i/o timeout"},
		{"no network named", &net.OpError{Op: "proxyconnect", Addr: addr, Err: errors.New("bad answer from 10.0.3.17:7443")}, "proxyconnect: transport failure"},
		{"no operation", errors.New("bad answer from 10.0.3.17:7443"), "transport failure"},
		{"canceled", context.Canceled, "context canceled"},
		{"cut short", io.ErrUnexpectedEOF, "unexpected EOF"},
	} {
		err := fmt.Errorf("%w: %w", ErrPeerReplyLost, &peerTransportError{err: tc.err})
		if got := err.Error(); got != ErrPeerReplyLost.Error()+": "+tc.want || peerAddress.MatchString(got) || strings.Contains(got, "node-7") {
			t.Fatalf("%s: text = %q, want %q and no place", tc.name, got, tc.want)
		}
		if !errors.Is(err, tc.err) {
			t.Fatalf("%s: the real error is gone", tc.name)
		}
		if detail := peerCallDetail(err); detail != ErrPeerReplyLost.Error()+": "+tc.err.Error() {
			t.Fatalf("%s: detail = %q, want the real text", tc.name, detail)
		}
	}
	if peerCallDetail(nil) != "" || peerCallDetail(io.EOF) != "EOF" {
		t.Fatal("peerCallDetail of nil or of an error from no peer call changed it")
	}
}
