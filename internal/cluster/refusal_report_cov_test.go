package cluster

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestCov98RefusalReport covers the refused-rebuild record. It lives in a
// file that runs after TestDeadOwnerOrphansHostOnlySandbox: that test
// treats an already-present host-only counter as "nothing was counted",
// because the counter's String is the live value, read twice.
func TestCov98RefusalReport(t *testing.T) {
	reason := errors.New(strings.Repeat("x", 250))
	(rebuildRefusalReport{logger: discardLog(), selfNodeID: "n", runStates: covRunStates{}}).report(context.Background(), "sb", Placement{}, reason)
}
