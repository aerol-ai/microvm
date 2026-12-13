package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFetchSandboxAuditFromPeerOK(t *testing.T) {
	srv, internalClient := newNodeBoundForwardServer(t, "caller", "peer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != PublicInternalSandboxAuditPath+"sb-1/audit" {
			http.Error(w, "bad path "+r.URL.Path, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(AuditPeerPage{
			Events: []AuditEventDTO{{
				Time: time.Unix(1, 0).UTC(), SandboxID: "sb-1", Result: "success", Actor: "peer",
			}},
			NextCursor: "cursor",
		})
	}))

	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "peer", APIURL: srv.URL, InternalURL: srv.URL, Alive: true})
	c := &Cluster{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	page, err := c.FetchSandboxAuditFromPeer(context.Background(), "peer", "sb-1", 10, "", "", "", "")
	if err != nil {
		t.Fatalf("FetchSandboxAuditFromPeer: %v", err)
	}
	if len(page.Events) != 1 || page.NextCursor != "cursor" {
		t.Fatalf("page = %+v", page)
	}

	a := &Agent{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	if _, err := a.FetchSandboxAuditFromPeer(context.Background(), "peer", "sb-1", 10, "", "", "", ""); err != nil {
		t.Fatalf("Agent fetch: %v", err)
	}

	if _, err := NewNoop("n", "", "").FetchSandboxAuditFromPeer(context.Background(), "peer", "sb-1", 10, "", "", "", ""); err == nil {
		t.Fatal("expected Noop fetch error")
	}
}

func TestFetchSandboxAuditFromPeerErrorStatus(t *testing.T) {
	srv, internalClient := newNodeBoundForwardServer(t, "caller", "peer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusServiceUnavailable)
	}))
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "peer", APIURL: srv.URL, InternalURL: srv.URL, Alive: true})
	c := &Cluster{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	if _, err := c.FetchSandboxAuditFromPeer(context.Background(), "peer", "sb-1", 10, "", "", "", ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchSandboxAuditFromPeerValidationAndResponseVariants(t *testing.T) {
	if _, err := fetchSandboxAuditFromPeer(context.Background(), nil, "", "self", "https://peer", "sb", 0, "", "", "", "", false); err == nil {
		t.Fatal("expected nil-client error")
	}
	if _, err := fetchSandboxAuditFromPeer(context.Background(), http.DefaultClient, "", "self", "https://peer", " ", 0, "", "", "", "", false); err == nil {
		t.Fatal("expected empty-sandbox error")
	}
	if _, err := fetchSandboxAuditFromPeer(context.Background(), http.DefaultClient, "", "self", " ", "sb", 0, "", "", "", "", false); err == nil {
		t.Fatal("expected empty-peer-url error")
	}

	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		if r.Header.Get(PeerNodeIDHeader) != "self" || r.Header.Get("Authorization") != "Bearer pat" {
			http.Error(w, "headers", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	page, err := fetchSandboxAuditFromPeer(context.Background(), srv.Client(), "pat", "self", srv.URL, "sb/a", 25, "cursor/value", "egress", "inc-1", "tok_ana", false)
	if err != nil {
		t.Fatalf("empty success response: %v", err)
	}
	if len(page.Events) != 0 || page.NextCursor != "" {
		t.Fatalf("empty page = %+v", page)
	}
	for _, want := range []string{"limit=25", "cursor=cursor%2Fvalue", "kind=egress", "incarnation_id=inc-1", "caller=tok_ana"} {
		if !strings.Contains(gotQuery, want) {
			t.Fatalf("query %q missing %q", gotQuery, want)
		}
	}

	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{"))
	}))
	defer badJSON.Close()
	if _, err := fetchSandboxAuditFromPeer(context.Background(), badJSON.Client(), "", "self", badJSON.URL, "sb", 0, "", "", "", "", false); err == nil || !strings.Contains(err.Error(), "peer audit decode") {
		t.Fatalf("decode error = %v", err)
	}
}

// The audit read asks a peer which deleted nodes' records a move carried
// onto it: one record's page with carried=1, the answer's carried_from.
// Agent and Cluster ask the same way; an unknown or dead peer, or a node
// with no client, fails, and Noop does not ask at all.
func TestFetchSandboxAuditCarriedFromPeer(t *testing.T) {
	var gotQuery string
	srv, internalClient := newNodeBoundForwardServer(t, "caller", "peer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(AuditPeerPage{CarriedFrom: []AuditCarriedSource{{NodeID: "old", Complete: true}}})
	}))
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "peer", APIURL: srv.URL, InternalURL: srv.URL, Alive: true})
	index.upsert(Member{NodeID: "dead", APIURL: srv.URL, InternalURL: srv.URL})
	c := &Cluster{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	a := &Agent{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}
	for name, f := range map[string]AuditCarriedFetcher{"cluster": c, "agent": a} {
		from, err := f.FetchSandboxAuditCarriedFromPeer(context.Background(), "peer", "sb-1", "inc-1")
		if err != nil || len(from) != 1 || from[0].NodeID != "old" || !from[0].Complete {
			t.Fatalf("%s: carried from = %+v, %v", name, from, err)
		}
		for _, want := range []string{"carried=1", "limit=1", "incarnation_id=inc-1"} {
			if !strings.Contains(gotQuery, want) {
				t.Fatalf("%s: query %q lacks %q", name, gotQuery, want)
			}
		}
		for _, peer := range []string{"dead", "nobody"} {
			if _, err := f.FetchSandboxAuditCarriedFromPeer(context.Background(), peer, "sb-1", "inc-1"); err == nil {
				t.Fatalf("%s: asked %s", name, peer)
			}
		}
	}
	if _, err := (&Cluster{}).FetchSandboxAuditCarriedFromPeer(context.Background(), "peer", "sb-1", ""); err == nil {
		t.Fatal("a cluster with no client asked")
	}
	if _, err := (&Agent{}).FetchSandboxAuditCarriedFromPeer(context.Background(), "peer", "sb-1", ""); err == nil {
		t.Fatal("an agent with no client asked")
	}
	if _, ok := any(NewNoop("n", "", "")).(AuditCarriedFetcher); ok {
		t.Fatal("single-node mode asks peers")
	}
	// A plain page read never asks.
	if _, err := c.FetchSandboxAuditFromPeer(context.Background(), "peer", "sb-1", 10, "", "", "", ""); err != nil || strings.Contains(gotQuery, "carried") {
		t.Fatalf("a page read asked for carried: %q, %v", gotQuery, err)
	}
}

// A peer with no internal address cannot be asked, and neither can one
// that does not answer: each is an error, which keeps the deleted node in
// coverage.removed.
func TestFetchSandboxAuditCarriedFromPeerFailures(t *testing.T) {
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "no-url", Alive: true})
	c := &Cluster{nodeID: "caller", internalClient: http.DefaultClient, gossip: &gossipNode{memberIndex: index}}
	a := &Agent{nodeID: "caller", internalClient: http.DefaultClient, gossip: &gossipNode{memberIndex: index}}
	for name, f := range map[string]AuditCarriedFetcher{"cluster": c, "agent": a} {
		if _, err := f.FetchSandboxAuditCarriedFromPeer(context.Background(), "no-url", "sb", ""); !errors.Is(err, ErrPeerInternalURLRequired) {
			t.Fatalf("%s: a peer with no address = %v", name, err)
		}
	}
	// downAddr, not a freed port: a server that took the port would
	// answer, and this would test a status error.
	if _, err := fetchSandboxAuditFromPeer(context.Background(), http.DefaultClient, "", "self", "http://"+downAddr, "sb", 1, "", "", "", "", true); !errors.Is(err, ErrPeerUnavailable) || !neverReachedPeer(err) || strings.Contains(fmt.Sprint(err), "peer returned") {
		t.Fatalf("a peer that is down = %v, want a dial error", err)
	}
	if _, err := fetchSandboxAuditFromPeer(context.Background(), http.DefaultClient, "", "self", "http://bad\x7fhost", "sb", 1, "", "", "", "", true); err == nil {
		t.Fatal("a peer address that is not a URL was asked")
	}
}

// Single-node mode has no shard view, and the lease-serve counter counts.
func TestNoopShardViewAndLeaseServeCounter(t *testing.T) {
	if got, version := NewNoop("n", "", "").PlacementViewForShards(PlacementShardFilter{}); got != nil || version != 0 {
		t.Fatalf("view = %v %d", got, version)
	}
	before := ownerLeaseServes.Value()
	RecordOwnerLeaseServe()
	if ownerLeaseServes.Value() != before+1 {
		t.Fatal("a lease serve was not counted")
	}
}
