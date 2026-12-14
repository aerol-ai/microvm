package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestAgentDelegatesSnapshotHomeToControlPlane proves an agent-role node (no FSM)
// writes the snapshot-home index through the apply channel and reads it back via
// the internal snapshot-node endpoint the server answers from its FSM.
func TestAgentDelegatesSnapshotHomeToControlPlane(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft/memberlist sockets")
	}
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("api listen: %v", err)
	}
	serverAPIURL := "http://" + apiListener.Addr().String()
	server, cleanupServer := newTestClusterWithAPI(t, "srv-agent-snap", true, nil, serverAPIURL)
	defer cleanupServer()
	waitForLeader(t, server, 10*time.Second)

	srv := startAgentControlPlaneServerWithSnapshots(t, server, apiListener)
	defer srv.Close()

	agent, cleanupAgent := newTestAgentWithRole(t, "wkr-agent-snap", config.NodeRoleWorker,
		[]string{server.gossip.ml.LocalNode().Address()})
	defer cleanupAgent()
	waitForGossipMember(t, server, "wkr-agent-snap", 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, found, err := agent.SnapshotHomeNode(ctx, "snap-agent"); err != nil || found {
		t.Fatalf("home before register = found=%v err=%v, want not-found", found, err)
	}
	// Node certificates get only what their role needs: a worker names
	// only itself as a snapshot's home.
	if err := agent.RegisterSnapshotNode(ctx, "snap-agent", "node-x"); err == nil || !strings.Contains(err.Error(), "may not propose") {
		t.Fatalf("a worker naming another node a snapshot's home = %v", err)
	}
	if err := agent.RegisterSnapshotNode(ctx, "snap-agent", "wkr-agent-snap"); err != nil {
		t.Fatalf("agent RegisterSnapshotNode: %v", err)
	}
	var node string
	var found bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if node, found, err = agent.SnapshotHomeNode(ctx, "snap-agent"); err == nil && found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found || node != "wkr-agent-snap" {
		t.Fatalf("agent SnapshotHomeNode after register = %q,%v, want wkr-agent-snap/true", node, found)
	}
	// The index read goes to a server too, with the cursor and limit.
	// "snap-agent" is an owner-less name key: a snapshot of owner "", in the
	// fleet page, and not tenant-x's.
	if err := agent.RegisterSnapshotNode(ctx, SnapshotHomeKey("tenant-x", "b-web"), "wkr-agent-snap"); err != nil {
		t.Fatalf("agent RegisterSnapshotNode(tenant-x): %v", err)
	}
	for _, tc := range []struct {
		owner string
		all   bool
		after string
		limit int
		want  []string
	}{
		{owner: "", limit: 10, want: []string{"/snap-agent@wkr-agent-snap"}},
		{owner: "tenant-x", all: true, limit: 10, want: []string{"tenant-x/b-web@wkr-agent-snap", "/snap-agent@wkr-agent-snap"}},
		{owner: "tenant-x", all: true, after: "b-web", limit: 10, want: []string{"/snap-agent@wkr-agent-snap"}},
		{owner: "tenant-x", all: true, limit: 1, want: []string{"tenant-x/b-web@wkr-agent-snap"}},
		{owner: "tenant-x", limit: 10, want: []string{"tenant-x/b-web@wkr-agent-snap"}},
		{owner: "tenant-y", limit: 10, want: []string{}},
	} {
		entries, ready, err := agent.SnapshotIndexPage(ctx, tc.owner, tc.all, tc.after, tc.limit)
		if got := entryStrings(entries); err != nil || !ready || !slices.Equal(got, tc.want) {
			t.Fatalf("agent SnapshotIndexPage(%q, all=%v, after=%q, limit=%d) = %v,%v,%v, want %v,true,nil", tc.owner, tc.all, tc.after, tc.limit, got, ready, err, tc.want)
		}
	}
	// A server that cannot answer (the test mux answers 503 for "busy", as a
	// server still catching up does) is an error with ready=false: the list
	// is then marked partial, never shown as whole.
	if entries, ready, err := agent.SnapshotIndexPage(ctx, "busy", false, "", 10); err == nil || ready || entries != nil {
		t.Fatalf("agent SnapshotIndexPage(busy) = %v,%v,%v, want nil,false,error", entries, ready, err)
	}
	if err := agent.ForgetSnapshotNode(ctx, SnapshotHomeKey("tenant-x", "b-web")); err != nil {
		t.Fatalf("agent ForgetSnapshotNode(tenant-x): %v", err)
	}
	if err := agent.ForgetSnapshotNode(ctx, "snap-agent"); err != nil {
		t.Fatalf("agent ForgetSnapshotNode: %v", err)
	}
	// The local-only key carries NULs; it survives the apply channel and the
	// query string both ways, as a worker's push worker and an ingress router
	// use it.
	localKey := SnapshotLocalOnlyKey("tenant-a", "snap-agent")
	if err := agent.RegisterSnapshotNode(ctx, localKey, "wkr-agent-snap"); err != nil {
		t.Fatalf("agent RegisterSnapshotNode(local-only): %v", err)
	}
	found = false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if node, found, err = agent.SnapshotHomeNode(ctx, localKey); err == nil && found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found || node != "wkr-agent-snap" {
		t.Fatalf("agent SnapshotHomeNode(local-only) = %q,%v, want node-y/true", node, found)
	}
	if err := agent.ForgetSnapshotNode(ctx, localKey); err != nil {
		t.Fatalf("agent ForgetSnapshotNode(local-only): %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, found, err = agent.SnapshotHomeNode(ctx, localKey); err == nil && !found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if found {
		t.Fatal("local-only key still found after the agent forgot it")
	}
	// Empty name is a local no-op on the agent (no control-plane hop).
	if _, found, err := agent.SnapshotHomeNode(ctx, ""); err != nil || found {
		t.Fatalf("empty name = found=%v err=%v, want not-found/nil", found, err)
	}
	// A 404 from the control plane reads as "no home" (serve locally); a 500 is
	// surfaced as an error. The server below answers these for reserved names.
	if node, found, err := agent.SnapshotHomeNode(ctx, "snap-404"); err != nil || found || node != "" {
		t.Fatalf("404 name = %q,%v,%v, want not-found/nil", node, found, err)
	}
	if _, _, err := agent.SnapshotHomeNode(ctx, "snap-500"); err == nil {
		t.Fatal("500 name should surface an error")
	}
}

func TestAgentSnapshotNodeValidation(t *testing.T) {
	a := &Agent{}
	ctx := context.Background()
	if err := a.RegisterSnapshotNode(ctx, "", "node-x"); err == nil {
		t.Fatal("RegisterSnapshotNode with empty name should error")
	}
	if err := a.RegisterSnapshotNode(ctx, "snap", ""); err == nil {
		t.Fatal("RegisterSnapshotNode with empty node should error")
	}
	if err := a.ForgetSnapshotNode(ctx, "   "); err != nil {
		t.Fatalf("ForgetSnapshotNode with blank name should be a no-op, got %v", err)
	}
	if _, found, err := a.SnapshotHomeNode(ctx, ""); err != nil || found {
		t.Fatalf("SnapshotHomeNode empty = found=%v err=%v, want not-found/nil", found, err)
	}
}

func startAgentControlPlaneServerWithSnapshots(t *testing.T, c *Cluster, ln net.Listener) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(PublicInternalApplyPath, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c.ApplyEncoded(r.Context(), body); err != nil {
			if err == ErrNotLeader {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc(PublicInternalSnapshotNodePath, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "snap-404":
			http.Error(w, "no home entry", http.StatusNotFound)
			return
		case "snap-500":
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		node, found, err := c.SnapshotHomeNode(r.Context(), r.URL.Query().Get("name"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(SnapshotNodeQueryResponse{NodeID: node, Found: found})
	})
	mux.HandleFunc(PublicInternalSnapshotIndexPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("owner") == "busy" {
			http.Error(w, "catching up", http.StatusServiceUnavailable)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		entries, _, err := c.SnapshotIndexPage(r.Context(), q.Get("owner"), q.Get("all") == "1", q.Get("after"), limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(SnapshotIndexQueryResponse{Entries: entries})
	})
	c.AttachInternalHandler(mux)
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux}}
	srv.Start()
	return srv
}
