package cluster_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
)

// Route-wall review round 2 P0-A over the real link: the list sweep
// behind GET /v1/sandboxes, the snapshot pages, runloop devboxes and the
// facade lists (clusterlist.Merge) dialed peers around the gateway's own
// peer dial, so the cell could name itself as an owner (with role "",
// which CanOwnSandboxRole lets pass) and get the user's bearer, or aim
// the sweep at any host in the customer's network. Through
// TransportFromCluster it now dials only the gateway's own workers, at the
// address its gossip has; the worker still answers.
func TestRemoteGatewayListSweepStaysInItsNetwork(t *testing.T) {
	var workerCalls atomic.Int32
	gw, cellCalls := cluster.RemoteGatewayForTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		workerCalls.Add(1)
		_, _ = io.WriteString(w, "[]")
	}))
	aimed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aimed.Close() })
	var aimedConns atomic.Int32
	go func() {
		for {
			c, err := aimed.Accept()
			if err != nil {
				return
			}
			aimedConns.Add(1)
			_ = c.Close()
		}
	}()

	cellNode, ok := gw.LookupMember("orch-1")
	if !ok {
		t.Fatal("the gateway has no view of orch-1")
	}
	// A hostile cell writes its own role in the link view.
	cellNode.Role = ""
	sweep := func(owners ...cluster.Member) clusterlist.Coverage {
		return clusterlist.Merge(context.Background(), owners, clusterlist.Options{
			AuthHeader: "Bearer avm_customer_user_token",
			Path:       "/v1/sandboxes",
			Transport:  clusterlist.TransportFromCluster(gw),
			SelfNodeID: gw.SelfNodeID(),
		}).Coverage
	}
	cov := sweep(cellNode, cluster.Member{NodeID: "w-1", Role: "worker", Alive: true, InternalURL: "https://" + aimed.Addr().String()})
	if got := cellCalls(); len(got) != 0 {
		t.Fatalf("the cell got the gateway's list sweep: %q", got)
	}
	if n := aimedConns.Load(); n != 0 {
		t.Fatalf("the host the cell picked saw %d connection(s)", n)
	}
	if workerCalls.Load() != 0 || !slices.Contains(cov.Missing, "orch-1") || !slices.Contains(cov.Missing, "w-1") || !cov.Partial {
		t.Fatalf("coverage %+v after %d worker calls; want both owners missing and the page partial", cov, workerCalls.Load())
	}
	// The same worker as an honest cell names it (its link address) is
	// asked, at the address the gateway's own gossip has.
	if cov := sweep(cluster.Member{NodeID: "w-1", Role: "worker", Alive: true, InternalURL: cluster.LinkInternalURLForTest("w-1")}); workerCalls.Load() != 1 || !slices.Contains(cov.Answered, "w-1") {
		t.Fatalf("coverage %+v after %d worker calls; want w-1 answered", cov, workerCalls.Load())
	}
}
