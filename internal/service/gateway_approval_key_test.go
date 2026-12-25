package service

import (
	"context"
	"errors"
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
	writes = rc.secretWrites()
	if _, err := gw.RotateGatewayApprovalKey(op, out.KeyID); !errors.Is(err, ErrApprovalKeyIdentityApproved) || rc.secretWrites() != writes {
		t.Fatalf("an approved identity file: %v, %d writes", err, rc.secretWrites()-writes)
	}
}
