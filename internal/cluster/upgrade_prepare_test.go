package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// A server sends the pre-step's call to a live peer over the peer's mTLS
// route, as itself (its node id and token): POST with the request, GET to
// read. A node gossip does not know or knows as dead is ErrUnknownMember;
// the call carries no sandbox IDs, so the node acts on its own sandboxes.
func TestUpgradePrepareOnPeer(t *testing.T) {
	run := upgradewire.UpgradePrepareStatus{Op: "op-1", State: upgradewire.PrepareRunning, Budget: "2m30s", Found: 3}
	var gotBody string
	srv, internalClient := newNodeBoundForwardServer(t, "caller", "peer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat" || r.Header.Get(PeerNodeIDHeader) != "caller" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != PublicInternalUpgradePreparePath {
			http.Error(w, "bad path "+r.URL.Path, http.StatusBadRequest)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		gotBody = r.Method + " " + string(raw)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
		}
		_ = json.NewEncoder(w).Encode(run)
	}))
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "peer", APIURL: srv.URL, InternalURL: srv.URL, Alive: true})
	index.upsert(Member{NodeID: "dead", APIURL: srv.URL, InternalURL: srv.URL, Alive: false})
	index.upsert(Member{NodeID: "no-url", APIURL: srv.URL, Alive: true})
	c := &Cluster{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}

	ans, err := c.UpgradePrepareOnPeer(context.Background(), " peer ", &upgradewire.UpgradePrepareRequest{Op: "op-1", Budget: "2m30s"})
	if err != nil || ans.Code != http.StatusAccepted || ans.Status.Op != "op-1" || ans.Status.Found != 3 {
		t.Fatalf("POST = %+v, %v", ans, err)
	}
	if gotBody != `POST {"budget":"2m30s","op":"op-1"}` {
		t.Fatalf("the peer got %q", gotBody)
	}
	ans, err = c.UpgradePrepareOnPeer(context.Background(), "peer", nil)
	if err != nil || ans.Code != http.StatusOK || ans.Status.State != upgradewire.PrepareRunning || gotBody != "GET " {
		t.Fatalf("GET = %+v, %v (peer got %q)", ans, err, gotBody)
	}
	for _, id := range []string{"dead", "gone"} {
		if _, err := c.UpgradePrepareOnPeer(context.Background(), id, nil); !errors.Is(err, ErrUnknownMember) {
			t.Fatalf("%s: err = %v, want ErrUnknownMember", id, err)
		}
	}
	// A live member with no mTLS address is never asked over the public one.
	if _, err := c.UpgradePrepareOnPeer(context.Background(), "no-url", nil); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("no internal URL: err = %v, want ErrPeerInternalURLRequired", err)
	}
	if _, err := (&Cluster{}).UpgradePrepareOnPeer(context.Background(), "peer", nil); err == nil {
		t.Fatal("a cluster with no internal client asked a peer")
	}
	var nilCluster *Cluster
	if _, err := nilCluster.UpgradePrepareOnPeer(context.Background(), "peer", nil); err == nil {
		t.Fatal("a nil cluster asked a peer")
	}
}

// The peer's answers: a refusal of its own is passed back as it is (no
// run yet, a bad request, shutting down); a 404 that is not one is a node
// from before the route; anything else is an error.
func TestUpgradePrepareOnPeerAnswers(t *testing.T) {
	refusal := func(code, reason string) string {
		raw, _ := json.Marshal(upgradewire.ErrorResponse{Error: code, Reason: reason})
		return string(raw)
	}
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		wantCode int
		wantErr  string
		is       error
	}{
		{name: "no run yet", status: http.StatusNotFound, body: refusal("not_found", "none"), wantCode: http.StatusNotFound},
		{name: "bad request", status: http.StatusBadRequest, body: refusal("invalid_request", "budget"), wantCode: http.StatusBadRequest},
		{name: "older peer", status: http.StatusNotFound, body: "404 page not found", is: ErrUpgradePrepareUnsupported},
		{name: "peer error", status: http.StatusInternalServerError, body: "disk", wantErr: "returned 500: disk"},
		{name: "bad body", status: http.StatusOK, body: "{", wantErr: "decode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			ans, err := upgradePrepareOnPeer(context.Background(), srv.Client(), "", "self", srv.URL+"/", nil)
			switch {
			case tc.is != nil:
				if !errors.Is(err, tc.is) {
					t.Fatalf("err = %v, want %v", err, tc.is)
				}
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			default:
				if err != nil || ans.Code != tc.wantCode || ans.Refusal.Error == "" {
					t.Fatalf("answer = %+v, %v", ans, err)
				}
			}
		})
	}
	if _, err := upgradePrepareOnPeer(context.Background(), nil, "", "self", "http://x", nil); err == nil {
		t.Fatal("a nil client asked")
	}
	if _, err := upgradePrepareOnPeer(context.Background(), http.DefaultClient, "", "self", " ", nil); err == nil {
		t.Fatal("an empty URL was asked")
	}
	if _, err := upgradePrepareOnPeer(context.Background(), http.DefaultClient, "", "self", "http://\x7f", nil); err == nil {
		t.Fatal("a bad URL was asked")
	}
}
