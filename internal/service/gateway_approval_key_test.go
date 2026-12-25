package service

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// nodeOperatorCtx is the node's own operator: its token, from this host.
func nodeOperatorCtx() context.Context {
	return controlplane.ContextWithAccess(context.Background(), controlplane.OperatorAccess())
}

// The approval key on a remote cell's signer gateway, for its operator.
// The read names the key; a rotate that names it puts a new one in, the
// Secret's made list goes, and a token made after signs with the new key.
// A retry naming the old key changes nothing. Anyone but the operator, any
// node but a signer gateway, a key that is not named, a Secret that is
// down, and an approved identity file are refused, with nothing written.
func TestGatewayApprovalKeyRotation(t *testing.T) {
	rc := newRemoteCell(t)
	gw, _ := tokenGateway(t, rc, "gw-1", "cell-a")
	op := nodeOperatorCtx()
	customer := oidcCtx("oidc:corp:alice")
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); err != nil {
		t.Fatal(err)
	}
	cur, err := gw.GatewayApprovalKey(op)
	if err != nil || cur.KeyID == "" || cur.Generation == 0 {
		t.Fatalf("the read: %+v, %v", cur, err)
	}
	notGateway, _, _ := testTokenService(t, 0)
	for name, tc := range map[string]struct {
		svc  *Service
		ctx  context.Context
		key  string
		want error
	}{
		"a customer admin":       {gw, customer, cur.KeyID, ErrApprovalKeyOperatorOnly},
		"a fleet admin":          {gw, operatorCtx(), cur.KeyID, ErrApprovalKeyOperatorOnly},
		"no caller":              {gw, context.Background(), cur.KeyID, ErrApprovalKeyOperatorOnly},
		"a node that keeps none": {notGateway, op, cur.KeyID, ErrApprovalKeyAtGateway},
		"no key named":           {gw, op, "", ErrApprovalKeyInvalid},
		"not a key id":           {gw, op, "key-1", ErrApprovalKeyInvalid},
		"key 0":                  {gw, op, "0", ErrApprovalKeyInvalid},
	} {
		writes := rc.secretWrites()
		if _, err := tc.svc.RotateGatewayApprovalKey(tc.ctx, tc.key); !errors.Is(err, tc.want) || rc.secretWrites() != writes {
			t.Errorf("%s: %v, %d Secret writes", name, err, rc.secretWrites()-writes)
		}
		if tc.want == ErrApprovalKeyInvalid {
			continue
		}
		if _, err := tc.svc.GatewayApprovalKey(tc.ctx); !errors.Is(err, tc.want) {
			t.Errorf("%s, the read: %v", name, err)
		}
	}
	out, err := gw.RotateGatewayApprovalKey(op, cur.KeyID)
	if err != nil || !out.Rotated || out.PreviousKeyID != cur.KeyID || out.KeyID == cur.KeyID || out.Generation != cur.Generation+1 {
		t.Fatalf("a rotation: %+v, %v", out, err)
	}
	if st := rc.secretState(); len(st.Made) != 0 || len(st.ApprovalKeys) != 1 {
		t.Fatalf("the Secret after: %d made, %d approval keys", len(st.Made), len(st.ApprovalKeys))
	}
	if now, err := gw.GatewayApprovalKey(op); err != nil || now.KeyID != out.KeyID || now.Rotated {
		t.Fatalf("the read after: %+v, %v", now, err)
	}
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); err != nil || len(rc.secretState().Made) != 1 {
		t.Fatalf("a create after: %v", err)
	}
	writes := rc.secretWrites()
	if again, err := gw.RotateGatewayApprovalKey(op, cur.KeyID); err != nil || again.Rotated || again.KeyID != out.KeyID || rc.secretWrites() != writes {
		t.Fatalf("a retry: %+v, %v, %d writes", again, err, rc.secretWrites()-writes)
	}
	rc.secret.mu.Lock()
	rc.secret.down = true
	rc.secret.mu.Unlock()
	if _, err := gw.RotateGatewayApprovalKey(op, out.KeyID); !errors.Is(err, ErrApprovalKeyUnavailable) {
		t.Fatalf("the Secret down: %v", err)
	}
	rc.secret.mu.Lock()
	rc.secret.down = false
	rc.secret.mu.Unlock()
	// A gateway that has not read the Secret yet cannot say which key.
	if _, err := rc.gateway("gw-2").GatewayApprovalKey(op); !errors.Is(err, ErrApprovalKeyUnavailable) {
		t.Fatalf("a gateway before its first read: %v", err)
	}
	// An approved identity file: the key signed it.
	store, err := gatewaysigner.NewStore(rc.kube, "aerolvm", "c-gateway-signer", rc.ring)
	if err != nil {
		t.Fatal(err)
	}
	l, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := l.State
	next.Generation++
	next.Identity = &gatewaysigner.IdentityFloor{Version: 1, ContentSHA256: make([]byte, 32), Approval: []byte("signed approval")}
	if _, err := store.Save(context.Background(), l, next); err != nil {
		t.Fatal(err)
	}
	// The rotation approves that file again under the new key only when
	// its approval checks under the key going out; this one is not an
	// approval at all, so the rotation runs and drops it rather than sign
	// it (identity_approval_helm_test.go has the rekey of a real one).
	rot, err := gw.RotateGatewayApprovalKey(op, out.KeyID)
	if err != nil || !rot.Rotated || rot.IdentityVersion != 0 {
		t.Fatalf("an unchecked identity floor: %+v, %v", rot, err)
	}
	if st := rc.secretState(); st.Identity != nil {
		t.Fatalf("the rotation kept a floor no key approved: %+v", st.Identity)
	}
}

// A Secret put back from an older backup (design 21c): the pass resets
// it, the gauge and the read name the reset, and a create gets
// ErrAPITokenResetPending, counted, with nothing written or sent. Only
// the operator acknowledges it, naming it: 0 is invalid, another
// generation is refused (409), a Secret that is down is 503, all with
// nothing written. The ack clears it once, and the gauge with it; a
// retry writes nothing; creates work again. A later rollback is cleared
// by a rotation, which also clears the gauge.
func TestGatewaySignerResetPending(t *testing.T) {
	rc := newRemoteCell(t)
	gw, cell := tokenGateway(t, rc, "gw-1", "cell-a")
	op := nodeOperatorCtx()
	customer := oidcCtx("oidc:corp:alice")
	ctx := context.Background()
	backup := func() map[string]any {
		rc.secret.mu.Lock()
		defer rc.secret.mu.Unlock()
		return maps.Clone(rc.secret.data)
	}
	restore := func(data map[string]any) { rc.secret.set(func(f *signerSecret) { f.data = maps.Clone(data) }) }
	old := backup()
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); err != nil {
		t.Fatal(err)
	}
	gw.gatewaySigningPass(ctx)
	if gatewaySignerResetPending.Value() != 0 {
		t.Fatalf("a reset pending before any restore: %d", gatewaySignerResetPending.Value())
	}
	restore(old)
	gw.gatewaySigningPass(ctx)
	pending := rc.secretState().ResetPending
	if pending == 0 || gatewaySignerResetPending.Value() != int64(pending) {
		t.Fatalf("after the restore: Secret %d, gauge %d", pending, gatewaySignerResetPending.Value())
	}
	if view, err := gw.GatewayApprovalKey(op); err != nil || view.ResetPending != pending {
		t.Fatalf("the read: %+v, %v", view, err)
	}
	writes, sent, refused := rc.secretWrites(), len(cell.sent()), mapCount(gatewayTokenCreatesRefused, "reset_pending")
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); !errors.Is(err, ErrAPITokenResetPending) ||
		rc.secretWrites() != writes || len(cell.sent()) != sent || mapCount(gatewayTokenCreatesRefused, "reset_pending") != refused+1 {
		t.Fatalf("a create: %v, %d writes, %d sent", err, rc.secretWrites()-writes, len(cell.sent())-sent)
	}
	for name, tc := range map[string]struct {
		ctx  context.Context
		gen  uint64
		down bool
		want error
	}{
		"a customer admin":   {customer, pending, false, ErrApprovalKeyOperatorOnly},
		"a fleet admin":      {operatorCtx(), pending, false, ErrApprovalKeyOperatorOnly},
		"no reset named":     {op, 0, false, ErrGatewayResetInvalid},
		"an earlier reset":   {op, pending - 1, false, ErrGatewayResetOther},
		"a later reset":      {op, pending + 1, false, ErrGatewayResetOther},
		"the Secret is down": {op, pending, true, ErrGatewayResetUnavailable},
	} {
		rc.secret.set(func(f *signerSecret) { f.down = tc.down })
		writes := rc.secretWrites()
		if _, err := gw.AckGatewaySignerReset(tc.ctx, tc.gen); !errors.Is(err, tc.want) || rc.secretWrites() != writes {
			t.Errorf("%s: %v, %d writes", name, err, rc.secretWrites()-writes)
		}
	}
	rc.secret.set(func(f *signerSecret) { f.down = false })
	if _, err := rc.gateway("gw-2").AckGatewaySignerReset(op, pending); !errors.Is(err, ErrGatewayResetUnavailable) {
		t.Fatalf("a gateway before its first read: %v", err)
	}
	writes = rc.secretWrites()
	out, err := gw.AckGatewaySignerReset(op, pending)
	if err != nil || !out.Acked || out.ResetPending != 0 || out.Generation != pending+1 || rc.secretWrites() != writes+1 ||
		rc.secretState().ResetPending != 0 || gatewaySignerResetPending.Value() != 0 {
		t.Fatalf("the ack: %+v, %v, %d writes", out, err, rc.secretWrites()-writes)
	}
	writes = rc.secretWrites()
	if again, err := gw.AckGatewaySignerReset(op, pending); err != nil || again.Acked || again.ResetPending != 0 || rc.secretWrites() != writes {
		t.Fatalf("a retry: %+v, %v, %d writes", again, err, rc.secretWrites()-writes)
	}
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); err != nil {
		t.Fatalf("a create after the ack: %v", err)
	}

	// Another restore, ended by a rotation.
	restore(old)
	gw.gatewaySigningPass(ctx)
	if gatewaySignerResetPending.Value() == 0 {
		t.Fatal("the second restore set no reset")
	}
	cur, err := gw.GatewayApprovalKey(op)
	if err != nil {
		t.Fatal(err)
	}
	if rot, err := gw.RotateGatewayApprovalKey(op, cur.KeyID); err != nil || !rot.Rotated || gatewaySignerResetPending.Value() != 0 || rc.secretState().ResetPending != 0 {
		t.Fatalf("the rotation: %+v, %v, gauge %d", rot, err, gatewaySignerResetPending.Value())
	}
	if _, err := gw.CreateAPIToken(customer, gatewayTokenRequest()); err != nil {
		t.Fatalf("a create after the rotation: %v", err)
	}
}
