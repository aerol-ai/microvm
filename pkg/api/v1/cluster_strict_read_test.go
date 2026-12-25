package v1

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
)

// strictLeaderStubCluster is a leading server whose strict-read barrier
// (cluster.StrictLeaderReadGate) answers strictErr and counts its runs.
type strictLeaderStubCluster struct {
	leaderStubCluster
	strictErr error
	asked     int
}

func (c *strictLeaderStubCluster) StrictLeaderRead(context.Context) error {
	c.asked++
	return c.strictErr
}

// PlacementsByIDs is the leader's copy across the end of an apply stall:
// node-x (the owner before a failover's move) until a strict barrier has
// passed, node-n after it. So a strict answer read before its barrier names
// node-x.
func (c *strictLeaderStubCluster) PlacementsByIDs(ids []string) map[string]cluster.Placement {
	owner := "node-x"
	if c.asked > 0 && c.strictErr == nil {
		owner = "node-n"
	}
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		out[id] = cluster.Placement{SandboxID: id, OwnerNodeID: owner}
	}
	return out
}

// A strict read (cluster.StrictLeaderReadQuery) is the one a node destroys
// on. The leader runs the read's own barrier before it reads its copy, and
// says so in the answer; a barrier that fails is a 503 with Retry-After,
// never an answer. A leader read without the query is answered as before,
// with no barrier.
func TestClusterInternalPlacementsByIDsStrictRead(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name       string
		query      string
		strictErr  error
		noGate     bool
		wantStatus int
		wantStrict bool
		wantAsked  int
	}{
		{name: "a strict read", query: "?" + cluster.LeaderReadQuery + "&" + cluster.StrictLeaderReadQuery, wantStatus: http.StatusOK, wantStrict: true, wantAsked: 1},
		{name: "R1: the barrier outlives the read", query: "?" + cluster.LeaderReadQuery + "&" + cluster.StrictLeaderReadQuery,
			strictErr: cluster.ErrStrictReadNotReady, wantStatus: http.StatusServiceUnavailable, wantAsked: 1},
		{name: "R2: VerifyLeader finds another leader", query: "?" + cluster.LeaderReadQuery + "&" + cluster.StrictLeaderReadQuery,
			strictErr: errors.Join(cluster.ErrStrictReadNotReady, cluster.ErrNotLeader), wantStatus: http.StatusServiceUnavailable, wantAsked: 1},
		{name: "a server that cannot run the barrier", query: "?" + cluster.LeaderReadQuery + "&" + cluster.StrictLeaderReadQuery,
			noGate: true, wantStatus: http.StatusServiceUnavailable},
		{name: "a leader read", query: "?" + cluster.LeaderReadQuery, wantStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
			stub := &strictLeaderStubCluster{leaderStubCluster: leaderStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", ""), leader: "node-a"}, strictErr: tc.strictErr}
			if tc.noGate {
				svc.AttachCluster(&stub.leaderStubCluster)
			} else {
				svc.AttachCluster(stub)
			}
			h := &handlers{deps: Deps{Service: svc, Logger: logger}}
			rr := httptest.NewRecorder()
			h.clusterInternalPlacementsByIDs(rr, httptest.NewRequest(http.MethodPost, cluster.PublicInternalPlacementsByIDsPath+tc.query, strings.NewReader(`{"ids":["sb-x"]}`)))

			if rr.Code != tc.wantStatus {
				t.Fatalf("status %d (%s), want %d", rr.Code, rr.Body.String(), tc.wantStatus)
			}
			if stub.asked != tc.wantAsked {
				t.Fatalf("strict barriers = %d, want %d", stub.asked, tc.wantAsked)
			}
			if rr.Code == http.StatusServiceUnavailable {
				if rr.Header().Get("Retry-After") != strconv.Itoa(cluster.LeaderChangeRetryAfterSeconds) {
					t.Fatalf("a refused strict read has Retry-After %q", rr.Header().Get("Retry-After"))
				}
				return
			}
			var strict cluster.StrictPlacementsResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &strict); err != nil {
				t.Fatal(err)
			}
			if strict.Strict != tc.wantStrict {
				t.Fatalf("answer %s: strict = %v, want %v", rr.Body.String(), strict.Strict, tc.wantStrict)
			}
			if tc.wantStrict && strict.Placements["sb-x"].OwnerNodeID != "node-n" {
				t.Fatalf("a strict answer not read after its barrier: %s", rr.Body.String())
			}
		})
	}
}
