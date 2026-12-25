package service

import (
	"context"
	"strings"
	"testing"
)

// "The cell holds none" is not signed, so it never takes a node back
// from an approved version to the Helm file. A worker hears it from a
// gateway that has not read the cell since the version came; a gateway
// hears it from a cell that went back. Each keeps its version, counts the
// answer (aerolvm_identity_none_while_held_total, which pages nothing)
// and logs it at most once a minute. A node on the Helm file hears its
// own state: nothing is counted.
func TestApprovedIdentityKeepsTheFileOnNone(t *testing.T) {
	ctx := context.Background()
	rc := newRemoteCell(t)
	behind := rc.approvedGateway("gw-0")
	rc.st.setGateways(behind.svc)
	behind.pass(ctx) // the cell holds none yet
	if inForce(behind) != "Helm" {
		t.Fatalf("before any approval: %q", inForce(behind))
	}
	gw := rc.approvedGateway("gw-1")
	rc.st.setGateways(gw.svc)
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
	gw.pass(ctx)
	wk := rc.approvedWorker()
	wk.pass(ctx)
	if inForce(gw) != "One" || inForce(wk) != "One" {
		t.Fatalf("version 1: gateway %q, worker %q", inForce(gw), inForce(wk))
	}
	before := identityNoneWhileHeld.Value()

	// The worker reaches the gateway that has not read the cell since.
	rc.st.setGateways(behind.svc)
	if f := behind.svc.approvedForFeed(1); f == nil || f.Version != 0 {
		t.Fatalf("the lagging gateway answers %+v, want none", f)
	}
	wk.pass(ctx)
	if inForce(wk) != "One" || identityNoneWhileHeld.Value() != before+1 {
		t.Fatalf("after a gateway's none: worker %q, counted %d", inForce(wk), identityNoneWhileHeld.Value()-before)
	}
	if !strings.Contains(wk.logs.String(), "it keeps it") || !strings.Contains(wk.logs.String(), `source="a gateway"`) || !strings.Contains(wk.logs.String(), "version=1") {
		t.Fatalf("the worker's log:\n%s", wk.logs.String())
	}
	wk.pass(ctx)
	if inForce(wk) != "One" || identityNoneWhileHeld.Value() != before+2 || strings.Count(wk.logs.String(), "it keeps it") != 1 {
		t.Fatalf("a second none: worker %q, counted %d, %d log lines", inForce(wk), identityNoneWhileHeld.Value()-before, strings.Count(wk.logs.String(), "it keeps it"))
	}

	// The cell goes back to none: the gateway keeps version 1 too.
	rc.st.setSignIn(nil)
	gw.pass(ctx)
	if inForce(gw) != "One" || identityNoneWhileHeld.Value() != before+3 || !strings.Contains(gw.logs.String(), `source="the cell and a gateway"`) {
		t.Fatalf("after the cell's none: gateway %q, counted %d, log:\n%s", inForce(gw), identityNoneWhileHeld.Value()-before, gw.logs.String())
	}

	// The node on the Helm file: "none" is its own state.
	behind.pass(ctx)
	if inForce(behind) != "Helm" || identityNoneWhileHeld.Value() != before+3 || strings.Contains(behind.logs.String(), "it keeps it") {
		t.Fatalf("the Helm node: %q, counted %d", inForce(behind), identityNoneWhileHeld.Value()-before)
	}
}
