package v1

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// deleteProofsStubCluster is a server: it records what each read asked.
type deleteProofsStubCluster struct {
	*cluster.Noop
	node  string
	after cluster.DestroyedRow
	limit int
}

func (c *deleteProofsStubCluster) DeleteProofsAwaitingFor(node string, after cluster.DestroyedRow, limit int) cluster.DeleteProofsPage {
	c.node, c.after, c.limit = node, after, limit
	return cluster.DeleteProofsPage{Rows: []cluster.DestroyedRow{{SandboxID: "sb-1", IncarnationID: "inc-1"}}, More: true}
}

// TestClusterInternalDeleteProofs: a node reads its own records, named by
// its mTLS identity and never by a parameter; a bad limit is refused; a
// node that holds no records answers 404.
func TestClusterInternalDeleteProofs(t *testing.T) {
	stub := &deleteProofsStubCluster{Noop: cluster.NewNoop("srv", "", "")}
	h := placementChangesHandlers(t, stub)
	call := func(h *handlers, query, peer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, cluster.PublicInternalDeleteProofsPath+query, nil)
		if peer != "" {
			r = r.WithContext(context.WithValue(r.Context(), clusterPeerNodeIDContextKey{}, peer))
		}
		rr := httptest.NewRecorder()
		h.clusterInternalDeleteProofs(rr, r)
		return rr
	}

	rr := call(h, "?limit=7&after_sandbox_id=sb-0&after_incarnation_id=inc-0&node=w-other", "w-1")
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
	}
	if stub.node != "w-1" || stub.limit != 7 || stub.after != (cluster.DestroyedRow{SandboxID: "sb-0", IncarnationID: "inc-0"}) {
		t.Fatalf("the server was asked for node %q after %+v limit %d", stub.node, stub.after, stub.limit)
	}
	var page cluster.DeleteProofsPage
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil || !page.More || len(page.Rows) != 1 || page.Rows[0].IncarnationID != "inc-1" {
		t.Fatalf("page %+v, %v", page, err)
	}
	if rr := call(h, "", "w-1"); rr.Code != http.StatusOK || stub.limit != cluster.MaxDestroyedConfirmRows || stub.after != (cluster.DestroyedRow{}) {
		t.Fatalf("no query: %d, limit %d after %+v", rr.Code, stub.limit, stub.after)
	}
	// However the caller names another node, the answer is for its own
	// mTLS identity: a node never reads another node's records.
	for _, q := range []string{"?node=w-other", "?node_id=w-other", "?nodeID=w-other", "?peer=w-other", "?node_id=w-other&node=w-other"} {
		stub.node = ""
		if rr := call(h, q, "w-1"); rr.Code != http.StatusOK || stub.node != "w-1" {
			t.Fatalf("%s from w-1: status %d, the server was asked for %q", q, rr.Code, stub.node)
		}
	}

	for _, tc := range []struct {
		name  string
		h     *handlers
		query string
		peer  string
		want  int
	}{
		{"no mTLS identity", h, "", "", http.StatusForbidden},
		{"a limit of 0", h, "?limit=0", "w-1", http.StatusBadRequest},
		{"a limit past a page", h, "?limit=501", "w-1", http.StatusBadRequest},
		{"a limit that is not a number", h, "?limit=x", "w-1", http.StatusBadRequest},
		{"a node with no records", placementChangesHandlers(t, cluster.NewNoop("w", "", "")), "", "w-1", http.StatusNotFound},
		{"no service", &handlers{}, "", "w-1", http.StatusNotFound},
	} {
		if rr := call(tc.h, tc.query, tc.peer); rr.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rr.Code, tc.want)
		}
	}
}
