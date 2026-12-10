package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// A secret push to a backup node that fails names no node in its text: a
// create's seal can answer with it, and tenants never see node names. The
// peer's own message is left out too (it can name nodes). The error inside
// is kept, so a call between nodes that failed is still ErrPeerUnavailable
// or ErrPeerReplyLost (the API's 503, 502 or 504), and a missing address
// still ErrPeerInternalURLRequired. The node and the whole cause go to the
// log instead.
func TestSecretFanoutErrorNamesNoNode(t *testing.T) {
	const node = "worker-7f3"
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + closed.Addr().String()
	_ = closed.Close()
	dropped := httptest.NewServer(abortHandler)
	defer dropped.Close()
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "store: sandbox sb-1 is held on "+node+" (10.0.3.17)", http.StatusInternalServerError)
	}))
	defer refusing.Close()
	dialTo := func(url string) peerMemberDialer {
		return func(Member) (*http.Client, string, error) { return &http.Client{}, url, nil }
	}
	alive := Member{NodeID: node, Alive: true, InternalURL: "https://10.0.3.17:7443"}

	for _, tc := range []struct {
		name   string
		member Member
		known  bool
		dial   peerMemberDialer
		reason string
		is     error
	}{
		{name: "unknown", reason: "recipient unknown"},
		{name: "not alive", member: Member{NodeID: node, InternalURL: alive.InternalURL}, known: true, reason: "recipient not alive"},
		{name: "no address", member: Member{NodeID: node, Alive: true}, known: true, reason: "no internal address", is: ErrPeerInternalURLRequired},
		{name: "no client", member: alive, known: true, dial: func(Member) (*http.Client, string, error) {
			return nil, "", fmt.Errorf("cluster: no mTLS client for %s at %s", node, alive.InternalURL)
		}, reason: "no usable internal address"},
		{name: "no dial path", member: alive, known: true, dial: func(Member) (*http.Client, string, error) { return nil, "", nil }, reason: "no usable internal address"},
		{name: "refused", member: alive, known: true, dial: dialTo(refused), reason: "the push failed", is: ErrPeerUnavailable},
		{name: "dropped", member: alive, known: true, dial: dialTo(dropped.URL), reason: "the push failed", is: ErrPeerReplyLost},
		{name: "the peer refused it", member: alive, known: true, dial: dialTo(refusing.URL), reason: "the push failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(string) (Member, bool) { return tc.member, tc.known }
			dial := tc.dial
			if dial == nil {
				dial = dialTo(refused)
			}
			blob := secrets.SecretBlob{Ref: "r", SandboxID: "sb-1", SealedPayload: []byte("sealed")}
			_, err := pushSecretBlobToPeersLookupDialUntil(context.Background(), lookup, nil, dial, "pat", "self", blob, []string{node}, false)
			if want := "fanout secret to a backup node: " + tc.reason; err == nil || err.Error() != want {
				t.Fatalf("push = %v, want %q", err, want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("push = %v lost %v", err, tc.is)
			}
			if tc.is == nil && (errors.Is(err, ErrPeerUnavailable) || errors.Is(err, ErrPeerReplyLost)) {
				t.Fatalf("push = %v; want no call-between-nodes class", err)
			}

			var logs bytes.Buffer
			var limiter loglimit.Limiter
			logSecretFanoutFailure(slog.New(slog.NewTextHandler(&logs, nil)), &limiter, "sb-1", err)
			for _, want := range []string{"node=" + node, "sandbox_id=sb-1", tc.reason} {
				if !strings.Contains(logs.String(), want) {
					t.Fatalf("log %q lacks %q", logs.String(), want)
				}
			}
			switch tc.name {
			case "no client":
				if !strings.Contains(logs.String(), "no mTLS client") {
					t.Fatalf("log %q lacks the dial error", logs.String())
				}
			case "refused":
				// The log keeps the address the error's text leaves out.
				if !strings.Contains(logs.String(), closed.Addr().String()) {
					t.Fatalf("log %q lacks the peer's address", logs.String())
				}
			case "the peer refused it":
				if !strings.Contains(logs.String(), "is held on") {
					t.Fatalf("log %q lacks the peer's message", logs.String())
				}
			}
		})
	}

	// An error that is not a fan-out's (the context's, or nothing) leaves
	// no line.
	var logs bytes.Buffer
	var limiter loglimit.Limiter
	logSecretFanoutFailure(slog.New(slog.NewTextHandler(&logs, nil)), &limiter, "sb-1", context.Canceled)
	logSecretFanoutFailure(slog.New(slog.NewTextHandler(&logs, nil)), &limiter, "sb-1", nil)
	if logs.Len() != 0 {
		t.Fatalf("log = %q, want nothing", logs.String())
	}
}

// A backup node that is down fails every HA create's push and every put-
// outbox retry until it is back: the Cluster's and the Agent's pushes each
// log one line per gap, and the line after the gap names the nodes it held
// back. The error the caller gets names no node either way.
func TestSecretFanoutFailureLogIsSpaced(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs}, nil))
	index := newGossipMemberIndex()
	for _, id := range []string{"worker-a", "worker-b", "worker-c", "worker-d"} {
		index.upsert(Member{NodeID: id, InternalURL: "https://" + id + ":7443"}) // not alive
	}
	c := &Cluster{nodeID: "self", logger: logger, internalClient: &http.Client{}, gossip: &gossipNode{memberIndex: index}}
	a := &Agent{nodeID: "self", logger: logger, internalClient: &http.Client{}, gossip: &gossipNode{memberIndex: index}}
	blob := secrets.SecretBlob{Ref: "r", SandboxID: "sb-1", SealedPayload: []byte("sealed")}
	for name, tc := range map[string]struct {
		push  func(context.Context, secrets.SecretBlob, []string) ([]string, error)
		reset func()
	}{
		"cluster all":   {c.PushSecretBlobToPeers, c.secretFanoutLog.Reset},
		"cluster first": {c.PushSecretBlobToAnyPeer, c.secretFanoutLog.Reset},
		"agent all":     {a.PushSecretBlobToPeers, a.secretFanoutLog.Reset},
		"agent first":   {a.PushSecretBlobToAnyPeer, a.secretFanoutLog.Reset},
	} {
		tc.reset()
		logs.Reset()
		for _, id := range []string{"worker-a", "worker-b", "worker-c"} {
			_, err := tc.push(context.Background(), blob, []string{id})
			if err == nil || strings.Contains(err.Error(), "worker-") {
				t.Fatalf("%s: push to %s = %v; want an error naming no node", name, id, err)
			}
		}
		if n := strings.Count(logs.String(), "secret fan-out to a backup node failed"); n != 1 || !strings.Contains(logs.String(), "node=worker-a") {
			t.Fatalf("%s: log = %q, want one line, for worker-a", name, logs.String())
		}
		tc.reset()
		logs.Reset()
		if _, err := tc.push(context.Background(), blob, []string{"worker-d"}); err == nil {
			t.Fatalf("%s: push to a node that is not alive succeeded", name)
		}
		if !strings.Contains(logs.String(), "suppressed=2") || !strings.Contains(logs.String(), "held_back=worker-b,worker-c") {
			t.Fatalf("%s: line after the gap = %q, want suppressed=2 held_back=worker-b,worker-c", name, logs.String())
		}
	}
}
