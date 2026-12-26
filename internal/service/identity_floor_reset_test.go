package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// FetchGatewayKeysFromEveryGateway is the worker's read of every gateway
// for its floor reset: each gateway of the cell answers from its signer,
// or does not.
func (c *cellView) FetchGatewayKeysFromEveryGateway(_ context.Context, ask cluster.GatewayKeysAsk) ([]cluster.GatewayKeysFrom, error) {
	c.st.mu.Lock()
	gs := c.st.gateways
	c.st.mu.Unlock()
	if len(gs) == 0 {
		return nil, cluster.ErrNoGateway
	}
	var out []cluster.GatewayKeysFrom
	for _, g := range gs {
		v := ask.SignInVersion
		rec, signer, err := g.GatewayKeysFromSigner(nil, &v)
		if !signer && err == nil {
			err = errors.New("no signer")
		}
		out = append(out, cluster.GatewayKeysFrom{NodeID: g.Cluster().SelfNodeID(), Answer: rec, Err: err})
	}
	return out, nil
}

// resetsCounted is aerolvm_identity_floor_resets_total{key}.
func resetsCounted(key string) int64 {
	if v, ok := identityFloorResets.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// floorResetRecords are the node's identity_approval records of resets.
func floorResetRecords(sink *approvalSink) []SecretAuditEvent {
	var out []SecretAuditEvent
	for _, ev := range sink.approvals() {
		if strings.HasPrefix(ev.Ref, "identity-floor ") {
			out = append(out, ev)
		}
	}
	return out
}

// stuckGateway is #2228's case (TestRev4ibRestoreOlderThanTheLastRotation
// in the #2220 review): the signer Secret is put back from before the
// last rotation, so it holds key K1 and floor 1, while the cell serves
// version 2 under K2, which the restore lost. Every gateway restarted:
// only gw-2 runs, and it waits. gw-2 has a database folder.
func stuckGateway(t *testing.T) (*remoteCell, *approver) {
	t.Helper()
	ctx := context.Background()
	rc := newRemoteCell(t)
	helm := &helmFile{raw: []byte(helmIdentityFile)}
	gw := started(t, rc, "gw-1", helm)
	gw.signingPass() // version 1, the install file, under K1
	var backup map[string]any
	rc.secret.set(func(s *signerSecret) { backup = maps.Clone(s.data) })
	id, _, err := gw.svc.gatewaySigner().ApprovalKey()
	if err != nil {
		t.Fatal(err)
	}
	if view, err := gw.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id)); err != nil || !view.Rotated {
		t.Fatalf("rotation = %+v, %v", view, err)
	}
	gw.signingPass() // the cell takes version 2 under K2
	if cur := rc.st.current(); cur == nil || cur.Version != 2 {
		t.Fatalf("precondition: the cell holds %+v, want version 2", cur)
	}
	rc.secret.set(func(s *signerSecret) { s.data = backup })
	g2 := rc.approver("gw-2", helm)
	g2.svc.cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	rc.st.setGateways(g2.svc)
	for range 3 {
		g2.signingPass()
		g2.pass(ctx)
	}
	if !g2.w.Waiting() || g2.floor(t).Version != 1 {
		t.Fatalf("precondition: gw-2 waits %v on floor %d", g2.w.Waiting(), g2.floor(t).Version)
	}
	return rc, g2
}

// stuckReset is the reset gw-2's show offers.
func stuckReset(t *testing.T, g *approver) (models.IdentityFloorView, models.IdentityFloorResetRequest) {
	t.Helper()
	view, err := g.svc.IdentityFloor(gatewayOperatorCtx())
	if err != nil || !view.ResetAllowed || len(view.Sources) != 1 {
		t.Fatalf("show = %+v, %v", view, err)
	}
	return view, models.IdentityFloorResetRequest{From: view.Floor, To: view.Sources[0].Serves, Ticket: "INC-2228", RotateApprovalKey: view.ApprovalKeyID}
}

// #2228: after the restore, both ways out of #2220 are refused. The
// operator's reset rotates the approval key and moves the floor to the
// cell's version 2, in one write, signing nothing; "no approved file"
// stays refused; the admin's recovery then approves version 3 under the
// new key, and the gateway uses it. The reset is audited (ticket, both
// floors with their SHA-256, node and caller), logged, counted, and its
// rate limit is on disk. A retry of the same reset writes nothing.
func TestIdentityFloorResetAfterARestoreOlderThanTheLastRotation(t *testing.T) {
	ctx := context.Background()
	rc, g2 := stuckGateway(t)
	admin := oidcCtx("oidc:corp:alice")
	old, _, _ := g2.svc.gatewaySigner().ApprovalKey()
	if _, err := g2.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(old)); !errors.Is(err, ErrApprovalKeyIdentityUnchecked) {
		t.Fatalf("the plain rotation = %v, want ErrApprovalKeyIdentityUnchecked", err)
	}
	if file, _ := g2.svc.SignInFile(admin); file.Recovery != nil {
		t.Fatalf("a recovery offered over the restored floor: %+v", file.Recovery)
	}
	cell := rc.st.current()
	view, req := stuckReset(t, g2)
	if view.Node != "gateway" || view.NodeID != "gw-2" || !view.Waiting || view.Floor != "1:"+sumHex([]byte(helmIdentityFile)) ||
		view.Sources[0].Serves != "2:"+sumHex(cell.Content) || view.Sources[0].Refusal != identity.ApprovalRefusedUnknownKey ||
		view.ApprovalKeyID != keyIDText(old) || !strings.Contains(view.Command, "--from "+view.Floor+" --to "+req.To) || !strings.Contains(view.Command, "--rotate-approval-key "+view.ApprovalKeyID) {
		t.Fatalf("show = %+v", view)
	}
	done, refused := resetsCounted(floorResetDone), resetsCounted(floorResetRefusedKey)
	out, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
	if err != nil || out.Again || out.PreviousKeyID != keyIDText(old) || out.ApprovalKeyID == keyIDText(old) || out.From != req.From || out.To != req.To {
		t.Fatalf("reset = %+v, %v", out, err)
	}
	st := rc.secretState()
	if len(st.ApprovalKeys) != 1 || keyIDText(st.ApprovalKeys[0].ID) != out.ApprovalKeyID {
		t.Fatalf("approval keys after the reset: %+v", st.ApprovalKeys)
	}
	if fl := st.Identity; fl == nil || fl.Version != 2 || !gatewaysigner.IsHelmUnread(fl.HelmSHA256) || string(fl.Approval) != string(cell.Approval) {
		t.Fatalf("the floor after the reset: %+v", fl)
	}
	if resetsCounted(floorResetDone) != done+1 || resetsCounted(floorResetRefusedKey) != refused {
		t.Fatal("the reset is not counted once as done")
	}
	recs := floorResetRecords(g2.sink)
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0]
	for _, want := range []string{"identity-floor node=gateway/gw-2", "from=" + req.From, "to=" + req.To, "ticket=INC-2228", "by_kind=",
		"old_key=" + keyIDText(old), "new_key=" + out.ApprovalKeyID} {
		if !strings.Contains(r.Ref, want) {
			t.Fatalf("the record's ref %q has no %q", r.Ref, want)
		}
	}
	if r.Reason != "floor:reset" || r.Result != secretAuditResultSuccess || r.NodeID != "gw-2" || r.IdentityConfig.OldHash != sumHex([]byte(helmIdentityFile)) || r.IdentityConfig.NewHash != sumHex(cell.Content) {
		t.Fatalf("the record: %+v", r)
	}
	if line := logLineWith(g2.logs.String(), "break-glass"); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "INC-2228") {
		t.Fatalf("no WARN line for the reset:\n%s", g2.logs.String())
	}
	var stamp floorResetStamp
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(g2.svc.cfg.DBPath), identityFloorResetName))
	if err != nil || json.Unmarshal(raw, &stamp) != nil || stamp.Ticket != "INC-2228" || stamp.From != req.From || stamp.To != req.To || stamp.At != g2.now.Unix() {
		t.Fatalf("the rate-limit file: %s, %v", raw, err)
	}

	// The CLI's retry after a lost answer: the same reset, Again.
	w := rc.secretWrites()
	again, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
	if err != nil || !again.Again || rc.secretWrites() != w || resetsCounted(floorResetDone) != done+1 || len(floorResetRecords(g2.sink)) != 1 {
		t.Fatalf("the retry = %+v, %v", again, err)
	}

	// "No approved file" stays refused: a gateway that starts while the
	// cell answers none waits, on the floor of 2.
	rc.st.setSignIn(nil)
	g3 := rc.approver("gw-3", &helmFile{raw: []byte(helmIdentityFile)})
	for range 2 {
		g3.signingPass()
		g3.pass(ctx)
	}
	if !g3.w.Waiting() || inForce(g3.approvedNode) != "" {
		t.Fatalf("a gateway took none over the reset floor: %q", inForce(g3.approvedNode))
	}
	rc.st.setSignIn(cell)

	// The admin's recovery over the reset floor, under the new key.
	file, err := g2.svc.SignInFile(admin)
	if err != nil || file.Recovery == nil || file.Recovery.CellVersion != 2 || file.Recovery.CellSHA256 != sumHex(cell.Content) {
		t.Fatalf("file view after the reset: %+v, %v", file, err)
	}
	three := identityDoc("Three")
	g2.helm.set(three)
	approved, err := g2.svc.ApproveSignInHelm(admin, models.SignInApproveRequest{BaseVersion: 2, BaseSHA256: sumHex(cell.Content), ContentSHA256: sumHex(three)})
	if err != nil || !approved.Taken || approved.Version != 3 {
		t.Fatalf("the recovery = %+v, %v", approved, err)
	}
	g2.signingPass()
	g2.pass(ctx)
	if g2.w.Waiting() || inForce(g2.approvedNode) != "Three" || g2.floor(t).Version != 3 {
		t.Fatalf("after the recovery: waiting %v, %q in force, floor %d", g2.w.Waiting(), inForce(g2.approvedNode), g2.floor(t).Version)
	}
}

// Only the node's own operator resets its floor, or reads it: the cell's
// PAT sent from a peer (a node principal), a fleet ticket, an OIDC user,
// an API token (an operator-named one too), and no caller at all are all
// refused, audited and counted, and nothing is written. The operator
// token over the remote listener never gets this far: pkg/api refuses it
// (TestIdentityFloorResetOnlyFromALocalTool).
func TestIdentityFloorResetCallers(t *testing.T) {
	rc, g2 := stuckGateway(t)
	_, req := stuckReset(t, g2)
	with := func(a controlplane.Access) context.Context {
		return controlplane.ContextWithAccess(context.Background(), a)
	}
	admin := controlplane.RoleAdmin
	for name, ctx := range map[string]context.Context{
		"no caller":               context.Background(),
		"the cell's PAT, a peer":  with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalNode, ID: "node:srv-1"}}),
		"a fleet ticket":          with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "ticket:1"}}),
		"an OIDC user":            oidcCtx("oidc:corp:alice"),
		"an API token":            with(controlplane.Access{Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "ci"}}),
		"an operator-named token": with(controlplane.Access{Fleet: true, Role: admin, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_op", Name: identitywire.OperatorTokenPrefix + "cell-a"}}),
	} {
		t.Run(name, func(t *testing.T) {
			w, refused, recs := rc.secretWrites(), resetsCounted(floorResetRefusedKey), len(floorResetRecords(g2.sink))
			if _, err := g2.svc.IdentityFloor(ctx); !errors.Is(err, ErrIdentityFloorResetOperatorOnly) {
				t.Fatalf("show = %v", err)
			}
			if _, err := g2.svc.ResetIdentityFloor(ctx, req); !errors.Is(err, ErrIdentityFloorResetOperatorOnly) {
				t.Fatalf("reset = %v", err)
			}
			got := floorResetRecords(g2.sink)
			if rc.secretWrites() != w || resetsCounted(floorResetRefusedKey) != refused+1 || len(got) != recs+1 ||
				got[recs].Reason != "refused:floor reset (caller)" || !strings.Contains(got[recs].Ref, "ticket=INC-2228") {
				t.Fatalf("writes %d, records %+v", rc.secretWrites()-w, got)
			}
		})
	}
	if g2.floor(t).Version != 1 {
		t.Fatal("a refused caller moved the floor")
	}
}

// Each guard of a gateway's reset, from the stuck state: a malformed
// request is a 400; every other refusal is a 409 that names its guard,
// is audited and counted, and writes nothing. The rate-limit file that
// cannot be read names itself and the way out (remove it by hand), and
// once removed the reset runs.
func TestIdentityFloorResetGatewayGuards(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(rc *remoteCell, g *approver, req *models.IdentityFloorResetRequest)
		guard string
		// invalid: a 400, not a refusal.
		invalid bool
	}{
		{name: "the floor named is another file", guard: "from", edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.From = "1:" + sumHex(identityDoc("Other"))
		}},
		{name: "the version named is not the cell's", guard: "to", edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.To = "3:" + sumHex(identityDoc("Other"))
		}},
		{name: "the cell does not answer", guard: "no answer", edit: func(rc *remoteCell, _ *approver, _ *models.IdentityFloorResetRequest) {
			rc.st.setLinkDown(true)
		}},
		{name: "another approval key", guard: "key", edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.RotateApprovalKey = "7"
		}},
		{name: "a reset within the hour", guard: "rate limit", edit: func(_ *remoteCell, g *approver, _ *models.IdentityFloorResetRequest) {
			writeStamp(g.svc, floorResetStamp{At: g.now.Add(-time.Minute).Unix(), Ticket: "INC-1", From: "2:" + sumHex(identityDoc("A")), To: "1:" + sumHex(identityDoc("B"))})
		}},
		{name: "a rate-limit file it cannot read", guard: "rate limit file", edit: func(_ *remoteCell, g *approver, _ *models.IdentityFloorResetRequest) {
			if err := os.WriteFile(g.svc.floorResetStampPath(), []byte("{not json"), 0o600); err != nil {
				panic(err)
			}
		}},
		{name: "no state folder", guard: "rate limit", edit: func(_ *remoteCell, g *approver, _ *models.IdentityFloorResetRequest) {
			g.svc.cfg.DBPath = ""
		}},
		{name: "no approval key named", invalid: true, edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.RotateApprovalKey = ""
		}},
		{name: "a ticket with a space", invalid: true, edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.Ticket = "INC 1"
		}},
		{name: "no ticket", invalid: true, edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.Ticket = ""
		}},
		{name: "a floor that is not a floor", invalid: true, edit: func(_ *remoteCell, _ *approver, req *models.IdentityFloorResetRequest) {
			req.From = "1"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, g2 := stuckGateway(t)
			_, req := stuckReset(t, g2)
			tc.edit(rc, g2, &req)
			w, refused, recs := rc.secretWrites(), resetsCounted(floorResetRefusedKey), len(floorResetRecords(g2.sink))
			stamp, serr := os.ReadFile(g2.svc.floorResetStampPath())
			_, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
			// A refusal writes nothing: not the Secret, not the rate-limit
			// file. The key is checked by the node and again by the signer;
			// the node's check refuses before the rate-limit file is written.
			after, aerr := os.ReadFile(g2.svc.floorResetStampPath())
			if rc.secretWrites() != w || g2.floor(t).Version != 1 || !bytes.Equal(stamp, after) || (serr == nil) != (aerr == nil) {
				t.Fatalf("a refused reset wrote: %v", err)
			}
			if tc.invalid {
				if !errors.Is(err, ErrIdentityFloorResetInvalid) || resetsCounted(floorResetRefusedKey) != refused {
					t.Fatalf("reset = %v, want ErrIdentityFloorResetInvalid and nothing counted", err)
				}
				return
			}
			got := floorResetRecords(g2.sink)
			if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "("+tc.guard+")") ||
				resetsCounted(floorResetRefusedKey) != refused+1 || len(got) != recs+1 || got[recs].Reason != "refused:floor reset ("+tc.guard+")" {
				t.Fatalf("reset = %v; records %+v", err, got)
			}
			if tc.guard == "rate limit file" {
				path := g2.svc.floorResetStampPath()
				if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "remove it by hand") {
					t.Fatalf("the refusal does not name the file and the way out: %v", err)
				}
				if view, _ := g2.svc.IdentityFloor(gatewayOperatorCtx()); view.ResetAllowed || !strings.Contains(view.Reason, path) {
					t.Fatalf("show = %+v", view)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if _, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
					t.Fatalf("the reset once the file is removed: %v", err)
				}
			}
		})
	}
	t.Run("the cell's version names another cell", func(t *testing.T) {
		// The cell serves the version a key the Secret holds approved for
		// another cell: the gateways refuse it on other_cell, which no
		// reset fixes.
		rc, g2 := stuckGateway(t)
		_, req := stuckReset(t, g2)
		cur := rc.st.current()
		rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, g2.svc), "cell-other", 1, []byte(helmIdentityFile), 2, cur.Content))
		w := rc.secretWrites()
		_, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
		if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(not stuck)") || !strings.Contains(err.Error(), "other_cell") || rc.secretWrites() != w {
			t.Fatalf("reset = %v", err)
		}
	})
	t.Run("a gateway that uses its version", func(t *testing.T) {
		rc := newRemoteCell(t)
		gw := started(t, rc, "gw-1", &helmFile{raw: []byte(helmIdentityFile)})
		gw.svc.cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
		gw.signingPass()
		gw.pass(context.Background())
		view, err := gw.svc.IdentityFloor(gatewayOperatorCtx())
		if err != nil || view.ResetAllowed || !strings.Contains(view.Reason, "(not stuck)") {
			t.Fatalf("show = %+v, %v", view, err)
		}
		req := models.IdentityFloorResetRequest{From: view.Floor, To: "2:" + sumHex(identityDoc("Two")), Ticket: "INC-1", RotateApprovalKey: view.ApprovalKeyID}
		if _, err := gw.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(not stuck)") || !strings.Contains(err.Error(), "uses approved version") {
			t.Fatalf("reset = %v", err)
		}
	})
}

func writeStamp(s *Service, st floorResetStamp) {
	if err := writeFloorResetStamp(s.floorResetStampPath(), st); err != nil {
		panic(err)
	}
}

// The rate limit is on disk, so a restart, or a crash loop, does not
// reset it, on a gateway as on a worker: after a reset, the node
// restarted with the same folder refuses another reset within the hour,
// and allows one after it.
func TestIdentityFloorResetRateLimitSurvivesARestart(t *testing.T) {
	t.Run("gateway", func(t *testing.T) {
		rc, g2 := stuckGateway(t)
		_, req := stuckReset(t, g2)
		if _, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
			t.Fatal(err)
		}
		// gw-2 restarts on the same folder: a new process.
		again := rc.approver("gw-2", g2.helm)
		again.now = g2.now.Add(30 * time.Minute)
		again.svc.cfg.DBPath = g2.svc.cfg.DBPath
		other := req
		other.From, other.To = req.To, "3:"+sumHex(identityDoc("Three"))
		other.RotateApprovalKey = "1"
		_, err := again.svc.ResetIdentityFloor(gatewayOperatorCtx(), other)
		if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(rate limit)") || !strings.Contains(err.Error(), "INC-2228") {
			t.Fatalf("a second reset after the restart = %v, want the rate limit", err)
		}
		if view, _ := again.svc.IdentityFloor(gatewayOperatorCtx()); view.NextResetAt == nil || !view.NextResetAt.Equal(time.Unix(g2.now.Unix(), 0).Add(time.Hour)) {
			t.Fatalf("show after the restart = %+v", view)
		}
		again.now = g2.now.Add(61 * time.Minute)
		if _, err := again.svc.ResetIdentityFloor(gatewayOperatorCtx(), other); errors.Is(err, ErrIdentityFloorResetRefused) && strings.Contains(err.Error(), "(rate limit)") {
			t.Fatalf("after the hour = %v, want no rate limit", err)
		}
	})
	t.Run("worker", func(t *testing.T) {
		rc, wk, _, path := stuckWorker(t)
		req := workerReset(t, rc, wk)
		if _, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
			t.Fatal(err)
		}
		if readFloorFile(t, path) != 1 {
			t.Fatal("the floor file did not move")
		}
		// The worker restarts; its floor is back at 2 by hand, and it is
		// stuck again.
		if err := os.WriteFile(path, floorJSON(2, identityDoc("Two")), 0o600); err != nil {
			t.Fatal(err)
		}
		wk = rc.approvedWorker()
		rc.worker.secretAudit = &approvalSink{}
		wk.pass(context.Background())
		if _, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
			// The same reset again within the hour is the retry: it runs.
			t.Fatalf("the same reset after the restart = %v", err)
		}
		if err := os.WriteFile(path, floorJSON(3, identityDoc("Three")), 0o600); err != nil {
			t.Fatal(err)
		}
		wk = rc.approvedWorker()
		wk.pass(context.Background())
		other := req
		other.From = "3:" + sumHex(identityDoc("Three"))
		if _, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), other); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(rate limit)") {
			t.Fatalf("another reset after the restart = %v, want the rate limit", err)
		}
	})
}

// stuckWorker is a worker restarted after a restore of both the cell and
// the Secret: its floor file holds version 2, which it took before; the
// gateway serves version 1, below it.
func stuckWorker(t *testing.T) (*remoteCell, *approvedNode, *approvedNode, string) {
	t.Helper()
	ctx := context.Background()
	rc := newRemoteCell(t)
	path := rc.withWorkerDisk()
	gw := rc.approvedGateway("gw-1")
	rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
	gw.pass(ctx)
	rc.st.setGateways(gw.svc)
	if err := os.WriteFile(path, floorJSON(2, identityDoc("Two")), 0o600); err != nil {
		t.Fatal(err)
	}
	wk := rc.approvedWorker()
	rc.worker.secretAudit = &approvalSink{}
	for range 2 {
		wk.pass(ctx)
	}
	if !wk.w.Waiting() {
		t.Fatalf("precondition: the worker uses %q", inForce(wk))
	}
	return rc, wk, gw, path
}

// workerReset is the reset the worker's show offers.
func workerReset(t *testing.T, rc *remoteCell, wk *approvedNode) models.IdentityFloorResetRequest {
	t.Helper()
	view, err := rc.worker.IdentityFloor(gatewayOperatorCtx())
	if err != nil || !view.ResetAllowed {
		t.Fatalf("show = %+v, %v", view, err)
	}
	return models.IdentityFloorResetRequest{From: view.Floor, To: view.Sources[0].Serves, Ticket: "CHG-7"}
}

// A worker's reset (#2224's floor file, after a restore of both the cell
// and the Secret): the file moves to the version every gateway serves,
// which the worker then takes; to 0 only with "0" typed and every gateway
// that answers saying "no approved file". Gateways that disagree, a
// version refused for another reason than the floor, and a gateway key
// named on a worker are refused.
func TestIdentityFloorResetWorker(t *testing.T) {
	ctx := context.Background()
	one := "1:" + sumHex(identityDoc("One"))
	t.Run("to the version the gateways serve", func(t *testing.T) {
		rc, wk, _, path := stuckWorker(t)
		view, err := rc.worker.IdentityFloor(gatewayOperatorCtx())
		if err != nil || view.Node != "worker" || view.Floor != "2:"+sumHex(identityDoc("Two")) || len(view.Sources) != 1 ||
			view.Sources[0].Name != "gw-1" || view.Sources[0].Serves != one || view.Sources[0].Refusal != identity.ApprovalRefusedBelowFloor ||
			view.ApprovalKeyID != "" || strings.Contains(view.Command, "rotate") {
			t.Fatalf("show = %+v, %v", view, err)
		}
		req := workerReset(t, rc, wk)
		bad := req
		bad.RotateApprovalKey = "7"
		if _, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), bad); !errors.Is(err, ErrIdentityFloorResetInvalid) {
			t.Fatalf("a worker's reset that names a key = %v", err)
		}
		out, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
		if err != nil || out.Node != "worker" || out.To != one || readFloorFile(t, path) != 1 {
			t.Fatalf("reset = %+v, %v; floor file %d", out, err, readFloorFile(t, path))
		}
		recs := floorResetRecords(rc.worker.secretAudit.(*approvalSink))
		if len(recs) != 1 || recs[0].Reason != "floor:reset" || !strings.Contains(recs[0].Ref, "node=worker/wkr-1") || !strings.Contains(recs[0].Ref, "ticket=CHG-7") {
			t.Fatalf("records %+v", recs)
		}
		wk.pass(ctx)
		if wk.w.Waiting() || inForce(wk) != "One" {
			t.Fatalf("after the reset the worker uses %q", inForce(wk))
		}
	})
	t.Run("to none", func(t *testing.T) {
		rc := newRemoteCell(t)
		path := rc.withWorkerDisk()
		behind := rc.approvedGateway("gw-0")
		behind.pass(ctx) // the cell holds none
		silent := rc.gateway("gw-9")
		rc.st.setGateways(behind.svc, silent)
		if err := os.WriteFile(path, floorJSON(1, identityDoc("One")), 0o600); err != nil {
			t.Fatal(err)
		}
		wk := rc.approvedWorker()
		rc.worker.secretAudit = &approvalSink{}
		wk.pass(ctx)
		req := models.IdentityFloorResetRequest{From: "1:" + sumHex(identityDoc("One")), To: "0", Ticket: "CHG-8"}
		out, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
		if err != nil || out.To != "0" || fmt.Sprint(out.NotAnswered) != "[gw-9]" || readFloorFile(t, path) != 0 {
			t.Fatalf("reset = %+v, %v", out, err)
		}
		if recs := floorResetRecords(rc.worker.secretAudit.(*approvalSink)); len(recs) != 1 || !strings.Contains(recs[0].Ref, "not_answered=gw-9") {
			t.Fatalf("records %+v", recs)
		}
		wk.pass(ctx)
		if wk.w.Waiting() {
			t.Fatal("the worker still waits after its floor moved to 0")
		}
	})
	// #2299: the reset's write of the floor file renamed it into place,
	// and only the folder's fsync failed. The file moved, so the answer is
	// the 503 that says the reset may have been written, never "nothing
	// was reset"; show gives the new floor; it counts as failed, which
	// pages, with its record and WARN line. The same reset sent again
	// answers Again and writes nothing.
	t.Run("the rename lands, the folder fsync fails", func(t *testing.T) {
		rc, wk, _, path := stuckWorker(t)
		req := workerReset(t, rc, wk)
		a := rc.worker.gatewaySigning.approved.Load()
		a.workerFloor.syncDir = func(*os.File) error { return errors.New("the folder's fsync failed") }
		failed, refused, done := resetsCounted(floorResetFailedKey), resetsCounted(floorResetRefusedKey), resetsCounted(floorResetDone)
		_, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
		recs := floorResetRecords(rc.worker.secretAudit.(*approvalSink))
		unclearWrite(t, err, recs)
		if !strings.Contains(err.Error(), path) || !strings.Contains(recs[len(recs)-1].Ref, "node=worker/wkr-1") {
			t.Fatalf("reset = %v; records %+v", err, recs)
		}
		unclearWriteLogged(t, wk.logs.String(), "floor file", req.Ticket)
		if readFloorFile(t, path) != 1 {
			t.Fatalf("the floor file names %d, want 1: the rename landed", readFloorFile(t, path))
		}
		if view, err := rc.worker.IdentityFloor(gatewayOperatorCtx()); err != nil || view.Floor != one {
			t.Fatalf("show = %+v, %v; want the floor %s, as the file", view, err, one)
		}
		if resetsCounted(floorResetFailedKey) != failed+1 || resetsCounted(floorResetRefusedKey) != refused || resetsCounted(floorResetDone) != done {
			t.Fatalf("failed +%d, refused +%d, done +%d; want +1, 0, 0", resetsCounted(floorResetFailedKey)-failed,
				resetsCounted(floorResetRefusedKey)-refused, resetsCounted(floorResetDone)-done)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		// The same reset again syncs the folder before it says Again: a
		// sync that fails is still unclear, and one that works is Again.
		var calls int
		a.workerFloor.syncDir = syncFailsOnce(&calls)
		_, err = rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
		if !errors.Is(err, ErrIdentityFloorResetUnavailable) || !strings.Contains(err.Error(), "fsync failed again") || calls != 1 || resetsCounted(floorResetFailedKey) != failed+2 {
			t.Fatalf("the same reset again, its sync failing = %v after %d syncs, failed +%d; want unclear, 1, +2", err, calls, resetsCounted(floorResetFailedKey)-failed)
		}
		for i := range 2 {
			out, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
			if err != nil || !out.Again || calls != 2 || resetsCounted(floorResetDone) != done || resetsCounted(floorResetFailedKey) != failed+2 {
				t.Fatalf("the same reset again (%d) = %+v, %v after %d syncs; want Again after 2", i, out, err, calls)
			}
		}
		if _, _, err := a.workerFloor.state(); err != nil {
			t.Fatalf("after the sync worked the floor still says %v", err)
		}
		if again, err := os.Stat(path); err != nil || !os.SameFile(info, again) {
			t.Fatal("the same reset again wrote the file")
		}
		wk.pass(ctx)
		if wk.w.Waiting() || inForce(wk) != "One" {
			t.Fatalf("after the reset the worker uses %q", inForce(wk))
		}
	})
	// A write that fails before the rename wrote nothing: 409 (floor
	// file), "nothing was reset", counted as refused, not failed.
	t.Run("the temp file cannot be written", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		rc, wk, _, path := stuckWorker(t)
		req := workerReset(t, rc, wk)
		a := rc.worker.gatewaySigning.approved.Load()
		// The floor file in a folder of its own, made read-only: the
		// rate-limit file, next to the database, is still written.
		dir := t.TempDir()
		moved := filepath.Join(dir, workerIdentityFloorName)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(moved, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		a.workerFloor = openWorkerIdentityFloor(moved)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		failed, refused := resetsCounted(floorResetFailedKey), resetsCounted(floorResetRefusedKey)
		_, err = rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req)
		if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(floor file)") || !strings.Contains(err.Error(), "nothing was reset") {
			t.Fatalf("reset = %v, want refused on the floor file", err)
		}
		if readFloorFile(t, moved) != 2 || resetsCounted(floorResetRefusedKey) != refused+1 || resetsCounted(floorResetFailedKey) != failed {
			t.Fatalf("the file names %d; refused +%d, failed +%d", readFloorFile(t, moved), resetsCounted(floorResetRefusedKey)-refused, resetsCounted(floorResetFailedKey)-failed)
		}
		if view, err := rc.worker.IdentityFloor(gatewayOperatorCtx()); err != nil || view.Floor != "2:"+sumHex(identityDoc("Two")) {
			t.Fatalf("show = %+v, %v; want the floor as it was", view, err)
		}
	})
	t.Run("gateways that disagree", func(t *testing.T) {
		rc := newRemoteCell(t)
		path := rc.withWorkerDisk()
		behind := rc.approvedGateway("gw-0")
		behind.pass(ctx)
		gw := rc.approvedGateway("gw-1")
		rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
		gw.pass(ctx)
		rc.st.setGateways(behind.svc, gw.svc)
		if err := os.WriteFile(path, floorJSON(2, identityDoc("Two")), 0o600); err != nil {
			t.Fatal(err)
		}
		wk := rc.approvedWorker()
		rc.worker.secretAudit = &approvalSink{}
		wk.pass(ctx)
		for _, to := range []string{"0", one} {
			req := models.IdentityFloorResetRequest{From: "2:" + sumHex(identityDoc("Two")), To: to, Ticket: "CHG-9"}
			if _, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), req); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(to)") {
				t.Fatalf("to %s = %v, want refused on to", to, err)
			}
		}
		if readFloorFile(t, path) != 2 {
			t.Fatal("a refused reset moved the floor")
		}
	})
	t.Run("a version refused for another reason", func(t *testing.T) {
		// A version the worker refuses for anything but its floor (a key
		// it does not hold, another cell): no reset fixes that.
		one := floorName{version: 1}
		for _, tc := range []struct {
			refusals []string
			to       floorName
			want     bool
		}{
			{[]string{identity.ApprovalRefusedBelowFloor, identity.ApprovalRefusedFloorHash}, one, true},
			{[]string{identity.ApprovalRefusedBelowFloor, identity.ApprovalRefusedUnknownKey}, one, false},
			{[]string{identity.ApprovalRefusedOtherCell}, one, false},
			{[]string{""}, floorName{}, true},
		} {
			var plan floorResetPlan
			for i, r := range tc.refusals {
				plan.sources = append(plan.sources, models.IdentityFloorSource{Name: fmt.Sprintf("gw-%d", i), Refusal: r})
			}
			plan.sources = append(plan.sources, models.IdentityFloorSource{Name: "gw-silent", Error: "no answer"})
			ref := workerResetGuards(plan, tc.to)
			if (ref == nil) != tc.want || (ref != nil && ref.guard != "not stuck") {
				t.Fatalf("%v to %s = %v", tc.refusals, tc.to, ref)
			}
		}
	})
}

// The signer Secret changes between the guards and the write (another
// gateway's write, or a second restore): the reset's compare-and-swap
// writes nothing, and the refusal or failure is audited. A write that
// does not finish may have landed: the 503 says so, and the same reset
// sent again runs, or answers Again if it landed.
func TestIdentityFloorResetSecretChangedUnderIt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(rc *remoteCell)
		check func(t *testing.T, err error, recs []SecretAuditEvent)
		// floor is the Secret's floor version after the reset; 0 is 1,
		// where it was.
		floor uint64
		// retry, when set, sends the same reset again after a write that
		// did not finish.
		retry func(t *testing.T, rc *remoteCell, g2 *approver, req models.IdentityFloorResetRequest)
	}{
		{name: "the floor moved", edit: func(rc *remoteCell) {
			store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
			if err != nil {
				panic(err)
			}
			l, err := store.Load(context.Background())
			if err != nil {
				panic(err)
			}
			next := l.State
			next.Generation++
			fl := *next.Identity
			fl.ContentSHA256 = sum256(identityDoc("Other"))
			next.Identity = &fl
			if _, err := store.Save(context.Background(), l, next); err != nil {
				panic(err)
			}
		}, check: func(t *testing.T, err error, recs []SecretAuditEvent) {
			if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(secret)") || recs[len(recs)-1].Reason != "refused:floor reset (secret)" {
				t.Fatalf("reset = %v; records %+v", err, recs)
			}
		}},
		{name: "the Secret cannot be written", edit: func(rc *remoteCell) {
			rc.secret.set(func(s *signerSecret) { s.putDown = true })
		}, check: unclearWrite, retry: func(t *testing.T, rc *remoteCell, g2 *approver, req models.IdentityFloorResetRequest) {
			// The write works again: the same reset sent again runs. It is
			// not taken for a retry of one that was written (#2289 review S10).
			rc.secret.set(func(s *signerSecret) { s.putDown = false })
			w, done := rc.secretWrites(), resetsCounted(floorResetDone)
			out, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
			if err != nil || out.Again || rc.secretWrites() != w+1 || resetsCounted(floorResetDone) != done+1 {
				t.Fatalf("the reset again = %+v, %v; Secret writes +%d, done +%d; want it run: +1, +1",
					out, err, rc.secretWrites()-w, resetsCounted(floorResetDone)-done)
			}
			if fl := rc.secretState().Identity; fl == nil || fl.Version != 2 {
				t.Fatalf("the Secret's floor after the reset ran: %+v", fl)
			}
		}},
		{name: "the write lands but its answer is lost", floor: 2, edit: func(rc *remoteCell) {
			rc.secret.set(func(s *signerSecret) { s.putLost = true })
		}, check: unclearWrite, retry: func(t *testing.T, rc *remoteCell, g2 *approver, req models.IdentityFloorResetRequest) {
			// It did land: the same reset sent again answers Again and
			// writes nothing.
			rc.secret.set(func(s *signerSecret) { s.putLost = false })
			w, done := rc.secretWrites(), resetsCounted(floorResetDone)
			out, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
			if err != nil || !out.Again || rc.secretWrites() != w || resetsCounted(floorResetDone) != done {
				t.Fatalf("the reset again = %+v, %v; Secret writes +%d, done +%d; want Again, no write", out, err, rc.secretWrites()-w, resetsCounted(floorResetDone)-done)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, g2 := stuckGateway(t)
			_, req := stuckReset(t, g2)
			tc.edit(rc)
			failed := resetsCounted(floorResetFailedKey)
			_, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
			tc.check(t, err, floorResetRecords(g2.sink))
			want := uint64(1)
			if tc.floor != 0 {
				want = tc.floor
			}
			if fl := rc.secretState().Identity; fl == nil || fl.Version != want {
				t.Fatalf("the Secret's floor after the reset failed: %+v, want version %d", fl, want)
			}
			if tc.retry != nil {
				if resetsCounted(floorResetFailedKey) != failed+1 {
					t.Fatalf("failed resets +%d, want +1", resetsCounted(floorResetFailedKey)-failed)
				}
				unclearWriteLogged(t, g2.logs.String(), "signer Secret", req.Ticket)
				tc.retry(t, rc, g2, req)
			} else if resetsCounted(floorResetFailedKey) != failed {
				t.Fatal("a refused reset was counted as failed")
			}
		})
	}
}

// unclearWriteLogged checks the node's WARN line of a reset whose write
// of what (the signer Secret, the floor file) did not finish: it says the
// reset may have been written and names the ticket, never that nothing
// was reset (#2303).
func unclearWriteLogged(t *testing.T, logs, what, ticket string) {
	t.Helper()
	line := logLineWith(logs, "identity floor reset")
	if !strings.Contains(line, what) || !strings.Contains(line, "level=WARN") || !strings.Contains(line, "may have been written") ||
		!strings.Contains(line, "run show") || !strings.Contains(line, "ticket="+ticket) || strings.Contains(line, "nothing was reset") {
		t.Fatalf("the reset's log line is %q, want a WARN that the reset of the %s may have been written:\n%s", line, what, logs)
	}
}

// unclearWrite checks a reset whose write did not finish: a 503 that says
// the reset may have been written, never that nothing was.
func unclearWrite(t *testing.T, err error, recs []SecretAuditEvent) {
	t.Helper()
	if !errors.Is(err, ErrIdentityFloorResetUnavailable) || recs[len(recs)-1].Reason != "failed:floor reset" {
		t.Fatalf("reset = %v; records %+v", err, recs)
	}
	if msg := err.Error(); !strings.Contains(msg, "may have been written") || !strings.Contains(msg, "run show") || strings.Contains(msg, "nothing was") {
		t.Fatalf("the 503 says %q", msg)
	}
}

// A recovery over a reset floor that the cell refuses for good, while it
// still serves the base, is taken back to the reset floor, never to no
// floor: "no approved file" stays refused, and the admin can approve
// again.
func TestRecoveryOverAResetFloorTakenBack(t *testing.T) {
	rc, g2 := stuckGateway(t)
	_, req := stuckReset(t, g2)
	if _, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
		t.Fatal(err)
	}
	cell := rc.st.current()
	admin := oidcCtx("oidc:corp:alice")
	three := identityDoc("Three")
	g2.helm.set(three)
	rc.st.setSignInPublishErr(cluster.ErrSignInMismatch)
	ask := models.SignInApproveRequest{BaseVersion: 2, BaseSHA256: sumHex(cell.Content), ContentSHA256: sumHex(three)}
	if _, err := g2.svc.ApproveSignInHelm(admin, ask); !errors.Is(err, ErrSignInApprovalRefused) {
		t.Fatalf("the refused recovery = %v", err)
	}
	fl := rc.secretState().Identity
	if fl == nil || fl.Version != 2 || string(fl.Approval) != string(cell.Approval) || !gatewaysigner.IsHelmUnread(fl.HelmSHA256) {
		t.Fatalf("the floor after the take-back: %+v, want the reset floor", fl)
	}
	rc.st.setSignInPublishErr(nil)
	g2.signingPass()
	if out, err := g2.svc.ApproveSignInHelm(admin, ask); err != nil || !out.Taken || out.Version != 3 {
		t.Fatalf("the recovery again = %+v, %v", out, err)
	}
}

func lostKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Guards that a later guard, or the signer, would also stop, each alone:
// the state leaves only that guard to refuse, and the refusal names it
// and its reason, before anything is written, the rate-limit file
// included.
func TestIdentityFloorResetEachGuardAlone(t *testing.T) {
	ctx := context.Background()
	gatewayTry := func(rc *remoteCell, g *approver, req models.IdentityFloorResetRequest) (bool, error) {
		w := rc.secretWrites()
		_, err := g.svc.ResetIdentityFloor(gatewayOperatorCtx(), req)
		_, serr := os.Stat(g.svc.floorResetStampPath())
		return rc.secretWrites() != w || serr == nil, err
	}
	keyOf := func(t *testing.T, g *approver) string {
		id, _, err := g.svc.gatewaySigner().ApprovalKey()
		if err != nil {
			t.Fatal(err)
		}
		return keyIDText(id)
	}
	for _, tc := range []struct {
		name, guard, msg string
		try              func(t *testing.T) (bool, error)
	}{
		{name: "a gateway whose floor is 0 (a wiped Secret)", guard: "from", msg: "floor is 0", try: func(t *testing.T) (bool, error) {
			rc := newRemoteCell(t)
			g := rc.approver("gw-1", &helmFile{raw: []byte(helmIdentityFile)})
			g.svc.cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
			one, two := identityDoc("One"), identityDoc("Two")
			rc.st.setSignIn(approvedFile(t, lostKey(t), approvedTestCell, 1, one, 2, two))
			rc.st.setGateways(g.svc)
			g.pass(ctx)
			if !g.w.Waiting() || g.floor(t).Version != 0 {
				t.Fatalf("precondition: waits %v on floor %d", g.w.Waiting(), g.floor(t).Version)
			}
			return gatewayTry(rc, g, models.IdentityFloorResetRequest{From: "0", To: "2:" + sumHex(two), Ticket: "INC-1", RotateApprovalKey: keyOf(t, g)})
		}},
		{name: "the cell serves the floor's version with other bytes", guard: "to", msg: "not above the floor", try: func(t *testing.T) (bool, error) {
			rc, g2 := stuckGateway(t)
			_, req := stuckReset(t, g2)
			other := identityDoc("Other")
			rc.st.setSignIn(approvedFile(t, lostKey(t), approvedTestCell, 0, nil, 1, other))
			g2.pass(ctx)
			req.To = "1:" + sumHex(other)
			return gatewayTry(rc, g2, req)
		}},
		{name: "a floor no key the Secret holds approved", guard: "floor", msg: "no key the signer Secret holds approved its floor", try: func(t *testing.T) (bool, error) {
			// After a reset, before the admin's recovery, the cell serves
			// a newer version under another lost key: the reset floor
			// does not check, so a plain rotation drops it; no reset.
			rc, g2 := stuckGateway(t)
			_, req := stuckReset(t, g2)
			if _, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
				t.Fatal(err)
			}
			cur := rc.st.current()
			three := identityDoc("Three")
			rc.st.setSignIn(approvedFile(t, lostKey(t), approvedTestCell, 2, cur.Content, 3, three))
			g2.pass(ctx)
			if err := os.Remove(g2.svc.floorResetStampPath()); err != nil {
				t.Fatal(err)
			}
			// Nor is a recovery offered over the reset floor while the
			// cell serves another file.
			if file, err := g2.svc.SignInFile(oidcCtx("oidc:corp:alice")); err != nil || file.Recovery != nil {
				t.Fatalf("the file view: recovery %+v, %v", file.Recovery, err)
			}
			return gatewayTry(rc, g2, models.IdentityFloorResetRequest{From: "2:" + sumHex(cur.Content), To: "3:" + sumHex(three), Ticket: "INC-2", RotateApprovalKey: keyOf(t, g2)})
		}},
		{name: "a worker on the Helm file", guard: "not stuck", msg: "does not wait", try: func(t *testing.T) (bool, error) {
			rc := newRemoteCell(t)
			path := rc.withWorkerDisk()
			gw := rc.approvedGateway("gw-1")
			gw.pass(ctx)
			rc.st.setGateways(gw.svc)
			wk := rc.approvedWorker()
			rc.worker.secretAudit = &approvalSink{}
			for range 2 {
				wk.pass(ctx)
			}
			if wk.w.Waiting() {
				t.Fatal("precondition: the worker waits")
			}
			before, berr := os.ReadFile(path)
			_, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), models.IdentityFloorResetRequest{From: "1:" + sumHex(identityDoc("One")), To: "0", Ticket: "CHG-1"})
			after, aerr := os.ReadFile(path)
			_, serr := os.Stat(rc.worker.floorResetStampPath())
			return !bytes.Equal(before, after) || (berr == nil) != (aerr == nil) || serr == nil, err
		}},
		{name: "a worker's reset to 0 that no gateway answers", guard: "no answer", msg: "no source answered", try: func(t *testing.T) (bool, error) {
			// To 0 needs every gateway that answers to say "no approved
			// file". With none answering, no other guard stops it: only
			// this one keeps a cut link from dropping the floor (#2289
			// review S12).
			rc, _, _, path := stuckWorker(t)
			silent := rc.approvedGateway("gw-8") // it has not read the cell: it answers with an error
			rc.st.setGateways(silent.svc)
			_, err := rc.worker.ResetIdentityFloor(gatewayOperatorCtx(), models.IdentityFloorResetRequest{From: "2:" + sumHex(identityDoc("Two")), To: "0", Ticket: "CHG-1"})
			_, serr := os.Stat(rc.worker.floorResetStampPath())
			return readFloorFile(t, path) != 2 || serr == nil, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrote, err := tc.try(t)
			if !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "("+tc.guard+")") || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("reset = %v, want refused on %s: %q", err, tc.guard, tc.msg)
			}
			if wrote {
				t.Fatal("a refused reset wrote")
			}
		})
	}
}

// A gateway whose floor a key the Secret holds approved, while the cell
// serves that same version under a key the restore lost: the gateway
// waits, and no recovery is offered over that floor (only over the
// floor a reset wrote, which no held key approved).
func TestNoRecoveryOverAFloorThatChecks(t *testing.T) {
	rc := newRemoteCell(t)
	g := rc.approver("gw-1", &helmFile{raw: []byte(helmIdentityFile)})
	one := identityDoc("One")
	rc.setSecretFloor(g.approvedNode, approvedFile(t, approvalKeyOf(t, g.svc), approvedTestCell, 0, nil, 1, one))
	rc.st.setSignIn(approvedFile(t, lostKey(t), approvedTestCell, 0, nil, 1, one))
	rc.st.setGateways(g.svc)
	g.pass(context.Background())
	if !g.w.Waiting() {
		t.Fatal("precondition: the gateway took a version no key it holds approved")
	}
	if file, err := g.svc.SignInFile(oidcCtx("oidc:corp:alice")); err != nil || file.Recovery != nil {
		t.Fatalf("the file view: recovery %+v, %v", file.Recovery, err)
	}
}

// The floor file's own compare-and-swap: a reset that names a floor the
// file no longer holds writes nothing; one that names it moves the file,
// down and to 0; a file it cannot read is refused, naming its path.
func TestWorkerIdentityFloorReset(t *testing.T) {
	fl := func(v uint64, s string) identity.ApprovedFloor {
		if v == 0 {
			return identity.ApprovedFloor{}
		}
		sum := sha256.Sum256([]byte(s))
		return identity.ApprovedFloor{Version: v, ContentSHA256: sum[:]}
	}
	path := filepath.Join(t.TempDir(), workerIdentityFloorName)
	f := openWorkerIdentityFloor(path)
	if err := f.raise(2, sha256.Sum256([]byte("two"))); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name     string
		from, to identity.ApprovedFloor
		err      error
		want     uint64
	}{
		{name: "another version named", from: fl(1, "one"), to: fl(1, "x"), err: errWorkerFloorMoved, want: 2},
		{name: "other bytes at the version", from: fl(2, "other"), to: fl(1, "one"), err: errWorkerFloorMoved, want: 2},
		{name: "the floor named", from: fl(2, "two"), to: fl(1, "one"), want: 1},
		{name: "to 0", from: fl(1, "one"), to: fl(0, ""), want: 0},
	} {
		if err := f.reset(step.from, step.to); !errors.Is(err, step.err) {
			t.Fatalf("%s: reset = %v, want %v", step.name, err, step.err)
		}
		got, read, _ := f.current()
		if file := readFloorFile(t, path); file != step.want || !read || got.Version != step.want {
			t.Fatalf("%s: the file names %d, the node %d, want %d", step.name, file, got.Version, step.want)
		}
	}
	bad := filepath.Join(t.TempDir(), workerIdentityFloorName)
	if err := os.Mkdir(bad, 0o700); err != nil { // a folder: it cannot read it
		t.Fatal(err)
	}
	if err := openWorkerIdentityFloor(bad).reset(fl(1, "one"), fl(0, "")); err == nil || !strings.Contains(err.Error(), bad) {
		t.Fatalf("reset of a file it cannot read = %v", err)
	}

	// #2299: a write whose rename landed moved the file, and the floor
	// follows it; one that failed before the rename moved neither.
	if err := f.raise(2, sha256.Sum256([]byte("two"))); err != nil {
		t.Fatal(err)
	}
	f.syncDir = func(*os.File) error { return errors.New("the folder's fsync failed") }
	if err := f.reset(fl(2, "two"), fl(1, "one")); !errors.Is(err, errRenamedNotSynced) {
		t.Fatalf("reset with the folder's fsync failing = %v, want errRenamedNotSynced", err)
	}
	if got, read, _ := f.current(); readFloorFile(t, path) != 1 || !read || got.Version != 1 || !bytes.Equal(got.ContentSHA256, fl(1, "one").ContentSHA256) {
		t.Fatalf("after the rename landed: the file names %d, the node %+v", readFloorFile(t, path), got)
	}
	f.syncDir = nil
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := f.reset(fl(1, "one"), fl(0, "")); err == nil || errors.Is(err, errRenamedNotSynced) {
		t.Fatalf("reset that cannot make its temp file = %v, want an error before the rename", err)
	}
	if got, _, _ := f.current(); readFloorFile(t, path) != 1 || got.Version != 1 {
		t.Fatalf("a write that failed before the rename moved the floor: the file %d, the node %d", readFloorFile(t, path), got.Version)
	}
}

// The window a reset's recovery can lose. The admin's recovery reads the
// reset floor as its base; before its write, an operator on another
// gateway runs a plain rotation, which drops that floor (no key the
// Secret holds approved it). The recovery is pinned to the floor it read
// (FloorIs), so it is refused as stale and nothing moves: the Secret keeps
// what the rotation wrote, the cell keeps version 2, and no approval is
// recorded. The Helm read sits between the two, so the test opens the
// window there.
func TestRecoveryOverAResetFloorLosesARaceToARotation(t *testing.T) {
	rc, g2 := stuckGateway(t)
	_, req := stuckReset(t, g2)
	if _, err := g2.svc.ResetIdentityFloor(gatewayOperatorCtx(), req); err != nil {
		t.Fatal(err)
	}
	g3 := rc.approver("gw-3", nil)
	g3.signingPass()
	cell := rc.st.current()
	three := identityDoc("Three")
	g2.helm.set(three)
	var writes int
	rotated := false
	g2.svc.UseIdentityConfigMap(func(ctx context.Context) ([]byte, bool, error) {
		if !rotated {
			rotated = true
			id, _, err := g3.svc.gatewaySigner().ApprovalKey()
			if err != nil {
				t.Error(err)
			}
			if view, err := g3.svc.RotateGatewayApprovalKey(gatewayOperatorCtx(), keyIDText(id)); err != nil || !view.Rotated {
				t.Errorf("gw-3's rotation = %+v, %v", view, err)
			}
			writes = rc.secretWrites()
		}
		return g2.helm.read(ctx)
	})
	if fl := rc.secretState().Identity; fl == nil || fl.Version != 2 {
		t.Fatalf("precondition: the Secret's floor is %+v, want the reset floor", fl)
	}
	ask := models.SignInApproveRequest{BaseVersion: 2, BaseSHA256: sumHex(cell.Content), ContentSHA256: sumHex(three)}
	_, err := g2.svc.ApproveSignInHelm(oidcCtx("oidc:corp:alice"), ask)
	if !rotated {
		t.Fatal("the recovery never read the Helm file: the window was not opened")
	}
	if !errors.Is(err, ErrSignInApprovalStale) {
		t.Fatalf("the recovery after the rotation = %v, want ErrSignInApprovalStale", err)
	}
	if rc.secretWrites() != writes || rc.secretState().Identity != nil {
		t.Fatalf("after the refused recovery: %d writes, floor %+v; want only the rotation's, which dropped the floor", rc.secretWrites()-writes, rc.secretState().Identity)
	}
	if cur := rc.st.current(); cur.Version != 2 {
		t.Fatalf("the cell holds version %d, want 2", cur.Version)
	}
	for _, ev := range g2.sink.approvals() {
		if ev.Reason == "approved:recovery" {
			t.Fatalf("an approval was recorded: %+v", ev)
		}
	}
}

// The rate-limit file: none (or no state folder) is no reset; a file it
// cannot read, or that does not parse or names no time, is an error,
// never "no reset"; a write into a folder that is not there fails.
func TestFloorResetStampFile(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	folder := filepath.Join(dir, "a-folder")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		at         int64
		err        bool
	}{
		{name: "no state folder", path: ""},
		{name: "no file", path: filepath.Join(dir, "absent.json")},
		{name: "a folder", path: folder, err: true},
		{name: "not JSON", path: file("bad.json", "{not json"), err: true},
		{name: "no time", path: file("zero.json", `{"at":0,"ticket":"INC-1"}`), err: true},
		{name: "a reset", path: file("ok.json", `{"at":1800000000,"ticket":"INC-1","from":"1:aa","to":"2:bb"}`), at: 1_800_000_000},
	} {
		st, err := readFloorResetStamp(tc.path)
		if (err != nil) != tc.err || (tc.at == 0) != (st == nil) || (st != nil && (st.At != tc.at || st.Ticket != "INC-1")) {
			t.Fatalf("%s: %+v, %v", tc.name, st, err)
		}
	}
	if err := writeFloorResetStamp(filepath.Join(dir, "not-there", identityFloorResetName), floorResetStamp{At: 1}); err == nil {
		t.Fatal("a write into a folder that is not there")
	}
}

// The paths no state reaches in the end-to-end tests, each called
// directly: a node that is no remote cell node, a floor read with no
// signer or no read, the signer's own Again and key refusal, a worker's
// file that moved or cannot be written, a worker with no floor file, no
// gateway, or a gateway that has not read the cell, and the audit record
// through a durable sink.
func TestIdentityFloorResetDirectPaths(t *testing.T) {
	ctx := context.Background()
	op := gatewayOperatorCtx()
	t.Run("not a remote cell node", func(t *testing.T) {
		rc := newRemoteCell(t)
		if _, err := rc.worker.IdentityFloor(op); !errors.Is(err, ErrIdentityFloorResetNotHere) {
			t.Fatalf("show = %v", err)
		}
		req := models.IdentityFloorResetRequest{From: "1:" + sumHex(identityDoc("One")), To: "0", Ticket: "CHG-1"}
		if _, err := rc.worker.ResetIdentityFloor(op, req); !errors.Is(err, ErrIdentityFloorResetNotHere) {
			t.Fatalf("reset = %v", err)
		}
	})
	t.Run("invalid floors and key", func(t *testing.T) {
		_, err := parseFloorReset(models.IdentityFloorResetRequest{From: "1:" + sumHex(identityDoc("One")), To: "two", Ticket: "INC-1", RotateApprovalKey: "k1"})
		if !errors.Is(err, ErrIdentityFloorResetInvalid) || !strings.Contains(err.Error(), "to:") || !strings.Contains(err.Error(), "rotate_approval_key") {
			t.Fatalf("parse = %v", err)
		}
	})
	t.Run("floorIs with nothing to read", func(t *testing.T) {
		s := &Service{}
		gateway := &approvedIdentity{floor: func() (identity.ApprovedFloor, bool) { return identity.ApprovedFloor{}, true }}
		if s.floorIs(gateway, floorName{}) || s.floorIs(&approvedIdentity{}, floorName{}) {
			t.Fatal("a node with no signer, or no floor file, has a floor")
		}
	})
	t.Run("a gateway floor read with no signer, then no read", func(t *testing.T) {
		rc := newRemoteCell(t)
		if _, ref := rc.worker.gatewayFloorRead(ctx, &approvedIdentity{}); ref == nil || ref.guard != "no read" {
			t.Fatalf("no signer: %v", ref)
		}
		g := rc.gateway("gw-7")
		g.AttachCluster(&cellIDView{cellView: &cellView{Noop: cluster.NewNoop("gw-7", "http://gw-7", ""), st: rc.st}, cells: []string{approvedTestCell}})
		if _, ref := g.gatewayFloorRead(ctx, &approvedIdentity{}); ref == nil || ref.guard != "no read" || !strings.Contains(ref.msg, "not read its signer Secret") {
			t.Fatalf("not read: %v", ref)
		}
	})
	t.Run("the signer answers Again, or names another key", func(t *testing.T) {
		rc, g2 := stuckGateway(t)
		_, req := stuckReset(t, g2)
		a := g2.svc.gatewaySigning.approved.Load()
		ask, err := parseFloorReset(req)
		if err != nil {
			t.Fatal(err)
		}
		plan, ref := g2.svc.floorResetCheck(ctx, a, ask.from, ask.to, ask.key)
		if ref != nil {
			t.Fatal(ref)
		}
		wrong := ask
		wrong.key++
		w := rc.secretWrites()
		if _, err := g2.svc.resetGatewayFloor(op, wrong, plan, models.IdentityFloorResetResult{}); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(key)") || rc.secretWrites() != w {
			t.Fatalf("another key = %v", err)
		}
		if out, err := g2.svc.resetGatewayFloor(op, ask, plan, models.IdentityFloorResetResult{}); err != nil || out.Again {
			t.Fatalf("the reset = %+v, %v", out, err)
		}
		w = rc.secretWrites()
		if out, err := g2.svc.resetGatewayFloor(op, ask, plan, models.IdentityFloorResetResult{}); err != nil || !out.Again || rc.secretWrites() != w {
			t.Fatalf("the same reset again = %+v, %v", out, err)
		}
	})
	t.Run("a worker's file moved, or cannot be written", func(t *testing.T) {
		rc, wk, _, path := stuckWorker(t)
		req := workerReset(t, rc, wk)
		a := rc.worker.gatewaySigning.approved.Load()
		ask, err := parseFloorReset(req)
		if err != nil {
			t.Fatal(err)
		}
		moved := ask
		other := floorName{version: 2, sha: sha256.Sum256(identityDoc("Other"))}
		moved.from = &other
		if _, err := rc.worker.resetWorkerFloor(op, a, moved, models.IdentityFloorResetResult{}); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(from)") {
			t.Fatalf("a moved file = %v", err)
		}
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, err := rc.worker.resetWorkerFloor(op, a, ask, models.IdentityFloorResetResult{}); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(floor file)") {
			t.Fatalf("a file it cannot write = %v", err)
		}
		if readFloorFile(t, path) != 2 {
			t.Fatal("the floor file changed")
		}
	})
	t.Run("a worker with no floor file, an unreadable one, no gateway, or a gateway that has not read the cell", func(t *testing.T) {
		rc := newRemoteCell(t)
		gw := rc.approvedGateway("gw-1")
		rc.st.setSignIn(approvedFile(t, approvalKeyOf(t, gw.svc), approvedTestCell, 0, nil, 1, identityDoc("One")))
		gw.pass(ctx)
		rc.st.setGateways(gw.svc)
		rc.approvedWorker()
		a := rc.worker.gatewaySigning.approved.Load()
		if _, ref := rc.worker.workerFloorRead(ctx, a); ref == nil || ref.guard != "floor file" || !strings.Contains(ref.msg, "no floor file") {
			t.Fatalf("no floor file: %v", ref)
		}
		rc2, _, gw0, path := stuckWorker(t)
		a2 := rc2.worker.gatewaySigning.approved.Load()
		fresh := rc2.approvedGateway("gw-8") // has not read the cell
		rc2.st.setGateways(fresh.svc)
		plan, ref := rc2.worker.workerFloorRead(ctx, a2)
		if ref != nil || len(plan.silent) != 1 || plan.sources[0].Error == "" {
			t.Fatalf("a gateway that has not read the cell: %+v, %v", plan, ref)
		}
		rc2.st.setGateways()
		if _, ref := rc2.worker.workerFloorRead(ctx, a2); ref == nil || ref.guard != "no answer" {
			t.Fatalf("no gateway: %v", ref)
		}
		folder := filepath.Join(filepath.Dir(path), "a-folder")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		bad := openWorkerIdentityFloor(folder)
		a2.workerFloor = bad
		if _, ref := rc2.worker.workerFloorRead(ctx, a2); ref == nil || ref.guard != "floor file" || !strings.Contains(ref.msg, bad.path) {
			t.Fatalf("an unreadable floor file: %v", ref)
		}
		rc2.st.setGateways(gw0.svc)
		req := models.IdentityFloorResetRequest{From: "2:" + sumHex(identityDoc("Two")), To: "1:" + sumHex(identityDoc("One")), Ticket: "CHG-1"}
		if _, err := rc2.worker.ResetIdentityFloor(op, req); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(floor file)") || !strings.Contains(err.Error(), bad.path) {
			t.Fatalf("a reset over an unreadable floor file = %v", err)
		}
	})
	t.Run("no state folder in show, and a rate-limit file it cannot write", func(t *testing.T) {
		rc, g2 := stuckGateway(t)
		_, req := stuckReset(t, g2)
		db := g2.svc.cfg.DBPath
		g2.svc.cfg.DBPath = ""
		if view, err := g2.svc.IdentityFloor(op); err != nil || view.ResetAllowed || !strings.Contains(view.Reason, "no state folder") {
			t.Fatalf("show with no state folder = %+v, %v", view, err)
		}
		g2.svc.cfg.DBPath = db
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		dir := filepath.Dir(db)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		w := rc.secretWrites()
		if _, err := g2.svc.ResetIdentityFloor(op, req); !errors.Is(err, ErrIdentityFloorResetRefused) || !strings.Contains(err.Error(), "(rate limit file)") || !strings.Contains(err.Error(), "cannot write") || rc.secretWrites() != w {
			t.Fatalf("a rate-limit file it cannot write = %v", err)
		}
	})
	t.Run("the audit record through a durable sink", func(t *testing.T) {
		var logs bytes.Buffer
		sink := &cb96Sink{durableErr: errors.New("disk full")}
		s := &Service{secretAudit: sink, logger: slog.New(slog.NewTextHandler(&logs, nil))}
		by := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Role: controlplane.RoleAdmin, Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "ci"}})
		s.auditFloorReset(by, secretAuditResultFailure, "refused:floor reset (caller)", "worker", floorResetAsk{}, "")
		if !strings.Contains(logs.String(), "record not written") {
			t.Fatalf("a durable write that fails is not logged:\n%s", logs.String())
		}
		sink.durableErr = nil
		_ = s.floorResetRefused(by, "worker", floorResetAsk{}, refuseReset("caller", "%s", ErrIdentityFloorResetOperatorOnly.Error()))
		if len(sink.events) != 1 || !strings.Contains(sink.events[0].Ref, "from=- to=- ticket=-") || sink.events[0].Caller == nil {
			t.Fatalf("the record: %+v", sink.events)
		}
	})
}
