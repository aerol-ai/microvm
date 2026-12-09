package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// abortHandler drops the connection after the request arrived: the peer
// got the call and gave no answer (a reset, a crash mid-call).
var abortHandler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })

// doPeer names every transport failure without the request's URL, keeps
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
			resp, err := doPeer(tc.client, req)
			if resp != nil || !errors.Is(err, tc.want) {
				t.Fatalf("doPeer = %v, %v; want %v", resp, err, tc.want)
			}
			if tc.want != ErrClusterTLS && errors.Is(err, ErrPeerUnavailable) == errors.Is(err, ErrPeerReplyLost) {
				t.Fatalf("doPeer = %v; want exactly one of never reached and may have run", err)
			}
			if got := PeerCallTimedOut(err); got != tc.wantTimedOut {
				t.Fatalf("PeerCallTimedOut(%v) = %v, want %v", err, got, tc.wantTimedOut)
			}
			var ue *url.Error
			if errors.As(err, &ue) || strings.Contains(err.Error(), "http://") || strings.Contains(err.Error(), "https://") || strings.Contains(err.Error(), "/internal/apply") {
				t.Fatalf("doPeer = %q still carries the URL", err)
			}
			tc.check(t, err)
		})
	}

	answered := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer answered.Close()
	req, _ := http.NewRequest(http.MethodGet, answered.URL, nil)
	resp, err := doPeer(answered.Client(), req)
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

// Every HTTP call this package makes to another node goes through doPeer,
// so none returns the raw *url.Error with the peer's URL. A new peer call
// that calls Do on its client fails here.
func TestPeerCallsGoThroughDoPeer(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Name.Name == "doPeer" && fn.Recv == nil {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 1 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Do" {
					return true
				}
				if _, isFunc := call.Args[0].(*ast.FuncLit); isFunc {
					return true // sync.Once.Do
				}
				t.Errorf("%s: an HTTP Do outside doPeer; send peer calls through doPeer", fset.Position(call.Pos()))
				return true
			})
		}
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
