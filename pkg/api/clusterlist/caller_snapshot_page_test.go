package clusterlist

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// callerIndexCluster records the index reads a caller's page makes and
// routes node "n1" to one TLS peer.
type callerIndexCluster struct {
	*cluster.Noop
	entries []cluster.SnapshotIndexEntry
	peerURL string
	client  *http.Client

	mu    sync.Mutex
	asked []string
}

func (c *callerIndexCluster) SnapshotIndexPage(_ context.Context, owner string, all bool, after string, limit int) ([]cluster.SnapshotIndexEntry, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, fmt.Sprintf("%s|%v|%s|%d", owner, all, after, limit))
	return c.entries, true, nil
}

func (c *callerIndexCluster) LookupMember(id string) (cluster.Member, bool) {
	if id != "n1" {
		return cluster.Member{}, false
	}
	return cluster.Member{NodeID: "n1", Alive: true, InternalURL: c.peerURL}, true
}

func (c *callerIndexCluster) ClientForPeer(string) *http.Client { return c.client }

// PeerInternalHTTPClient is there because a list never dials a peer
// without one (dialPeer); ClientForPeer's client is the one used.
func (c *callerIndexCluster) PeerInternalHTTPClient() *http.Client { return http.DefaultClient }

// CallerSnapshotPage reads the index in the caller's scope (a tenant its
// own entries, the fleet token and a caller with no access every owner's)
// and asks peers on SnapshotListPath unless the caller names a path.
func TestCallerSnapshotPage(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"snapshots": []*models.SandboxSnapshot{{Name: "b", OwnerRef: "team-a"}},
			"has_more":  false,
		})
	}))
	defer srv.Close()
	tenant := controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Identity: controlplane.Identity{ExternalID: "user-a", OwnerRef: " team-a "},
	})
	fleet := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Fleet: true})
	for _, tc := range []struct {
		name      string
		ctx       context.Context
		path      string
		wantAsked string
		wantPath  string
	}{
		{"a tenant reads its own entries", tenant, "", "team-a|false||3", SnapshotListPath},
		{"the fleet token reads every owner's", fleet, "", "|true||3", SnapshotListPath},
		{"no access reads every owner's", context.Background(), "", "|true||3", SnapshotListPath},
		{"a named path is kept", tenant, "/v1/other", "team-a|false||3", "/v1/other"},
	} {
		c := &callerIndexCluster{
			Noop:    cluster.NewNoop("self", "", ""),
			entries: []cluster.SnapshotIndexEntry{{Owner: "team-a", Name: "a", Node: "self"}, {Owner: "team-a", Name: "b", Node: "n1"}},
			peerURL: srv.URL,
			client:  srv.Client(),
		}
		paths = nil
		local := []*models.SandboxSnapshot{{Name: "a", OwnerRef: "team-a"}}
		page := CallerSnapshotPage(tc.ctx, c, local, SnapshotPageOptions{Path: tc.path, Limit: 2})
		var names []string
		for _, s := range page.Snapshots {
			names = append(names, s.Name)
		}
		if !slices.Equal(names, []string{"a", "b"}) || page.HasMore || page.Coverage.Partial {
			t.Fatalf("%s: page %v more=%v partial=%v", tc.name, names, page.HasMore, page.Coverage.Partial)
		}
		if !slices.Equal(c.asked, []string{tc.wantAsked}) || !slices.Equal(paths, []string{tc.wantPath}) {
			t.Fatalf("%s: index reads %v, peer paths %v; want %q and %q", tc.name, c.asked, paths, tc.wantAsked, tc.wantPath)
		}
	}
}
