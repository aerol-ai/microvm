package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A server asks a live peer for its audit export status over the peer's
// mTLS route, as itself (its node id and token). A node gossip does not
// know or knows as dead is ErrUnknownMember, and a peer from before the
// route (404) is ErrAuditExportStatusUnsupported: neither is worth a wait.
func TestFetchAuditExportStatusFromPeer(t *testing.T) {
	want := AuditExportStatus{Configured: true, Backend: "s3", LagBytes: 77}
	srv, internalClient := newNodeBoundForwardServer(t, "caller", "peer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat" || r.Header.Get(PeerNodeIDHeader) != "caller" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != PublicInternalAuditExportPath {
			http.Error(w, "bad request "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(want)
	}))
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "peer", APIURL: srv.URL, InternalURL: srv.URL, Alive: true})
	index.upsert(Member{NodeID: "dead", APIURL: srv.URL, InternalURL: srv.URL, Alive: false})
	index.upsert(Member{NodeID: "no-url", APIURL: srv.URL, Alive: true})
	c := &Cluster{nodeID: "caller", internalClient: internalClient, patToken: "pat", gossip: &gossipNode{memberIndex: index}}

	got, err := c.FetchAuditExportStatusFromPeer(context.Background(), " peer ")
	if err != nil || got != want {
		t.Fatalf("status = %+v, %v; want %+v", got, err, want)
	}
	for _, id := range []string{"dead", "gone"} {
		if _, err := c.FetchAuditExportStatusFromPeer(context.Background(), id); !errors.Is(err, ErrUnknownMember) {
			t.Fatalf("%s: err = %v, want ErrUnknownMember", id, err)
		}
	}
	// A live member with no mTLS address is never asked over the public one.
	if _, err := c.FetchAuditExportStatusFromPeer(context.Background(), "no-url"); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("no internal URL: err = %v, want ErrPeerInternalURLRequired", err)
	}
	if _, err := (&Cluster{}).FetchAuditExportStatusFromPeer(context.Background(), "peer"); err == nil {
		t.Fatal("a cluster with no internal client asked a peer")
	}
	var nilCluster *Cluster
	if _, err := nilCluster.FetchAuditExportStatusFromPeer(context.Background(), "peer"); err == nil {
		t.Fatal("a nil cluster asked a peer")
	}
}

func TestFetchAuditExportStatusFromPeerAnswers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		wantErr string
		is      error
	}{
		{name: "older peer", status: http.StatusNotFound, body: "404 page not found", is: ErrAuditExportStatusUnsupported},
		{name: "peer error", status: http.StatusInternalServerError, body: "disk", wantErr: "returned 500: disk"},
		{name: "bad body", status: http.StatusOK, body: "{", wantErr: "decode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := fetchAuditExportStatusFromPeer(context.Background(), srv.Client(), "", "self", srv.URL+"/")
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
	if _, err := fetchAuditExportStatusFromPeer(context.Background(), nil, "", "self", "https://peer"); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := fetchAuditExportStatusFromPeer(context.Background(), http.DefaultClient, "", "self", " "); err == nil {
		t.Fatal("empty peer url accepted")
	}
	if _, err := fetchAuditExportStatusFromPeer(context.Background(), http.DefaultClient, "", "self", "http://\x7f"); err == nil {
		t.Fatal("bad url accepted")
	}
	if _, err := fetchAuditExportStatusFromPeer(context.Background(), http.DefaultClient, "", "self", "http://127.0.0.1:1"); err == nil {
		t.Fatal("nothing listens there")
	}
}
