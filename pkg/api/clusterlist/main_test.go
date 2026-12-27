package clusterlist

import (
	"fmt"
	"os"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// TestMain fails a passing run in which any test sent a peer a node's own
// call to a customer route that no node calls as itself: the peer refuses
// it (internal/cluster node_self_calls.go, #2015), so a new self-call is
// caught where it is written. Forward the caller's request
// (cluster.StampForward), or add the route to the self-call rows in
// internal/routetable.
func TestMain(m *testing.M) {
	code := m.Run()
	if hits := cluster.UnlistedNodeCalls(); len(hits) > 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "FAIL: tests sent peers a node's own call to a customer route no node calls as itself: %v\n", hits)
		code = 1
	}
	os.Exit(code)
}
