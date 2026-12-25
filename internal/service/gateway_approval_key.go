package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The approval key's rotation on a remote cell (gatewaysigner approval.go
// says what it does to tokens). It runs on the gateway that takes it,
// through that gateway's signer: the signer knows the generation the cell
// published, and a Secret below it is the next pass's to rotate first. A
// tool that wrote the Secret by itself would not know it, and over a
// rolled-back Secret could write the generation the workers already hold,
// with other keys.
//
// Only this node's own operator calls it: `sandboxd gateway-signer`, run in
// the gateway's pod, with the node's token on its local listener. On a
// remote node that token works only from this host (pkg/api remoteAccess),
// so neither Aerol's cell nor a caller on the network can end every API
// token the customer made.

var (
	// ErrApprovalKeyOperatorOnly is an approval key call by anyone but this
	// node's operator (403).
	ErrApprovalKeyOperatorOnly = errors.New("only this node's operator rotates the approval key or acknowledges a reset: run `sandboxd gateway-signer` in a gateway's pod")
	// ErrApprovalKeyAtGateway is an approval key call on a node that is not
	// a remote cell's signer gateway (409).
	ErrApprovalKeyAtGateway = errors.New("only a remote cell's gateways keep the approval key: run this on a gateway")
	// ErrApprovalKeyUnavailable is an approval key call on a gateway that
	// cannot use its signer Secret now (503): nothing was rotated.
	ErrApprovalKeyUnavailable = errors.New("this gateway cannot use its signer Secret now; nothing was rotated: retry in a minute, or use another gateway")
	// ErrApprovalKeyInvalid is a rotate that names no key, or not a key id
	// (400).
	ErrApprovalKeyInvalid = errors.New("if_current must name the approval key to replace, as GET /v1/cluster/gateway-signer/approval-key gives it")
	// ErrApprovalKeyIdentityApproved is a rotate while the signing state
	// holds an approved identity file, on a gateway with no cell id yet to
	// approve it again for (409).
	ErrApprovalKeyIdentityApproved = errors.New("the approval key signed the approved identity file, and this gateway has no cell id yet to approve it again under the new key: the approval key is not rotated; retry in a minute")
	// ErrApprovalKeyIdentityUnchecked is a rotate on a gateway that has
	// not checked the approved identity file the signer Secret holds: it
	// waits for its first answer, or uses an older version. A rotation
	// approves again only the version the gateway checked (409).
	ErrApprovalKeyIdentityUnchecked = errors.New("this gateway has not checked the approved identity file the signer Secret holds, and a rotation approves again only the version the gateway checked: the approval key is not rotated; retry after the gateway's next pass (30 seconds), or on a gateway that uses the Secret's version")
	// ErrGatewayResetInvalid is an acknowledgement that names no reset
	// (400).
	ErrGatewayResetInvalid = errors.New("generation must name the reset to acknowledge, as GET /v1/cluster/gateway-signer/approval-key gives it in reset_pending")
	// ErrGatewayResetOther is an acknowledgement of a reset that is not
	// the one pending (409): a later reset overtook it. Nothing changed.
	ErrGatewayResetOther = errors.New("another reset is pending: read it with `sandboxd gateway-signer approval-key` and find what changed the signer Secret before you acknowledge it; nothing was acknowledged")
	// ErrGatewayResetUnavailable is an acknowledgement on a gateway that
	// cannot use its signer Secret now (503): nothing was acknowledged.
	ErrGatewayResetUnavailable = errors.New("this gateway cannot use its signer Secret now; nothing was acknowledged: retry in a minute, or use another gateway")
)

// approvalKeySigner is this node's signer, for its operator.
func (s *Service) approvalKeySigner(ctx context.Context) (*gatewaysigner.Signer, error) {
	access, ok := controlplane.AccessFromContext(ctx)
	if !ok || access.Principal.Kind != controlplane.PrincipalOperator {
		return nil, ErrApprovalKeyOperatorOnly
	}
	// Only a remote cell's gateway holds a signer (config allows
	// SB_CLUSTER_GATEWAY_SIGNER_SECRET nowhere else).
	g := s.gatewaySigner()
	if g == nil {
		return nil, ErrApprovalKeyAtGateway
	}
	return g, nil
}

// GatewayApprovalKey is the approval key this gateway signs with now.
func (s *Service) GatewayApprovalKey(ctx context.Context) (models.GatewayApprovalKey, error) {
	g, err := s.approvalKeySigner(ctx)
	if err != nil {
		return models.GatewayApprovalKey{}, err
	}
	id, gen, err := g.ApprovalKey()
	if err != nil {
		return models.GatewayApprovalKey{}, fmt.Errorf("%w: %v", ErrApprovalKeyUnavailable, err)
	}
	pending, err := g.ResetPending()
	if err != nil {
		return models.GatewayApprovalKey{}, fmt.Errorf("%w: %v", ErrApprovalKeyUnavailable, err)
	}
	return models.GatewayApprovalKey{KeyID: keyIDText(id), Generation: gen, ResetPending: pending}, nil
}

// AckGatewaySignerReset acknowledges the rolled-back Secret's reset of
// generation gen (gatewaysigner reset.go): the operator knows which API
// tokens were made after the backup, and API token creates start again.
// Only the reset named is cleared, so a retry, or a reset that came after
// the operator read this one, clears nothing it did not name.
func (s *Service) AckGatewaySignerReset(ctx context.Context, gen uint64) (models.GatewaySignerResetAck, error) {
	g, err := s.approvalKeySigner(ctx)
	if err != nil {
		return models.GatewaySignerResetAck{}, err
	}
	if gen == 0 {
		return models.GatewaySignerResetAck{}, ErrGatewayResetInvalid
	}
	out, err := g.AckReset(ctx, gen)
	if err != nil {
		return models.GatewaySignerResetAck{}, fmt.Errorf("%w: %v", ErrGatewayResetUnavailable, err)
	}
	if out.Pending != 0 && !out.Acked {
		return models.GatewaySignerResetAck{}, fmt.Errorf("%w (generation %d is pending, not %d)", ErrGatewayResetOther, out.Pending, gen)
	}
	if out.Acked {
		gatewaySignerResetPending.Set(0)
	}
	if out.Acked && s.logger != nil {
		s.logger.Warn("gateway signer reset acknowledged: API token creates start again; tokens made after the restored backup still work, and the gateways do not count them",
			"reset_generation", gen, "generation", out.Generation)
	}
	return models.GatewaySignerResetAck{Acked: out.Acked, ResetPending: out.Pending, Generation: out.Generation}, nil
}

// RotateGatewayApprovalKey replaces the approval key ifCurrent. Every API
// token record the old key signed stops checking on every node, so every
// token the gateways made before stops working.
func (s *Service) RotateGatewayApprovalKey(ctx context.Context, ifCurrent string) (models.GatewayApprovalKey, error) {
	g, err := s.approvalKeySigner(ctx)
	if err != nil {
		return models.GatewayApprovalKey{}, err
	}
	want, err := strconv.ParseUint(strings.TrimSpace(ifCurrent), 10, 32)
	if err != nil || want == 0 {
		return models.GatewayApprovalKey{}, ErrApprovalKeyInvalid
	}
	// The rotation runs between two passes, never inside one: a pass reads
	// the Secret (the keys) and then catches its identity floor up (the
	// identity file), and a rotation between the two would see a floor
	// the pass is about to lift.
	s.gatewaySigning.passMu.Lock()
	defer s.gatewaySigning.passMu.Unlock()
	// The identity-file version this gateway checked is approved again
	// under the new key in the same write (rekey), for this node's cell:
	// the old key goes at once, and the rotation does not wait on the file.
	var rekey gatewaysigner.IdentityRekey
	if cells := s.ownCellIDs(); len(cells) > 0 {
		rekey = gatewaysigner.IdentityRekey{Cell: cells[0], Approver: "node:" + s.auditActor()}
		rekey.Checked, rekey.Helm = s.rotationRekeyBase(ctx, g)
	}
	out, err := g.RotateApprovalKey(ctx, uint32(want), rekey)
	switch {
	case errors.Is(err, gatewaysigner.ErrIdentityApproved):
		return models.GatewayApprovalKey{}, ErrApprovalKeyIdentityApproved
	case errors.Is(err, gatewaysigner.ErrIdentityUnchecked):
		s.auditRotationRefused(ctx, g, rekey, err)
		return models.GatewayApprovalKey{}, fmt.Errorf("%w (%s)", ErrApprovalKeyIdentityUnchecked, strings.TrimPrefix(err.Error(), gatewaysigner.ErrIdentityUnchecked.Error()+": "))
	case err != nil:
		return models.GatewayApprovalKey{}, fmt.Errorf("%w: %v", ErrApprovalKeyUnavailable, err)
	}
	view := models.GatewayApprovalKey{KeyID: keyIDText(out.KeyID), Generation: out.Generation, Rotated: out.Rotated}
	if out.Rotated {
		// A rotation ends a pending reset: the alert clears now, not at
		// the next pass.
		gatewaySignerResetPending.Set(0)
		view.PreviousKeyID = keyIDText(out.Previous)
		if s.logger != nil {
			s.logger.Warn("gateway approval key rotated: every API token the gateways made before stops working",
				"approval_key_id", view.KeyID, "previous_key_id", view.PreviousKeyID, "generation", view.Generation)
		}
		if f := out.Identity; f != nil {
			view.IdentityVersion = f.Version
			s.rekeyedIdentity(ctx, g, rekey, out)
		}
		if out.IdentityDropped && s.logger != nil {
			s.logger.Warn("identity: the signer Secret's approved identity file did not check under the approval key going out, so the rotation dropped it rather than sign it; a gateway that uses that version approves it again",
				"version", out.IdentityWas)
		}
	}
	return view, nil
}

// rotationRekeyBase is what a rotation approves again: the identity-file
// version this gateway checked and uses (nil while it waits or uses
// none), and the Helm hash the new floor takes when the Secret's floor is
// not that version (a Secret put back from a backup, or wiped). The Helm
// file is read only then; when that read fails the floor takes
// HelmUnread, and the next pass that reads it counts it as signed. A
// rotation never waits on the Helm file.
func (s *Service) rotationRekeyBase(ctx context.Context, g *gatewaysigner.Signer) (*gatewaysigner.CheckedIdentity, []byte) {
	a := s.gatewaySigning.approved.Load()
	if a == nil || a.sink.Waiting() {
		return nil, nil
	}
	f, _, ok := a.files.Held()
	if !ok || f.Version == 0 {
		return nil, nil
	}
	sum := sha256.Sum256(f.Content)
	checked := &gatewaysigner.CheckedIdentity{Version: f.Version, ContentSHA256: sum[:]}
	if fl, read := g.IdentityFloor(); read && fl.Version == f.Version && bytes.Equal(fl.ContentSHA256, sum[:]) {
		return checked, nil
	}
	helm, err := s.helmSum(ctx)
	if err != nil {
		s.logApproval("helm", "identity: the Helm identity file could not be read for the rotation's floor; the next read counts as signed", "error", err)
		helm = gatewaysigner.HelmUnread()
	}
	return checked, helm
}

// auditRotationRefused writes the audit line of a rotation refused
// because this gateway has not checked the Secret's approved identity
// file (ErrIdentityUnchecked), and logs it.
func (s *Service) auditRotationRefused(ctx context.Context, g *gatewaysigner.Signer, rekey gatewaysigner.IdentityRekey, err error) {
	ap := identity.SignInApproval{Source: identity.SignInFromRekey, Cell: rekey.Cell, Approver: rekey.Approver}
	if fl, read := g.IdentityFloor(); read {
		ap.Version = fl.Version
		copy(ap.ContentSHA256[:], fl.ContentSHA256)
	}
	if c := rekey.Checked; c != nil {
		ap.BaseVersion = c.Version
		copy(ap.BaseSHA256[:], c.ContentSHA256)
	}
	s.auditIdentityApproval(ctx, secretAuditResultFailure, "refused:rotation not checked", ap, nil, nil,
		fmt.Sprintf("floor=v%d checked=v%d", ap.Version, ap.BaseVersion))
	if s.logger != nil {
		s.logger.Warn("gateway approval key not rotated: this gateway has not checked the approved identity file the signer Secret holds",
			"floor", ap.Version, "checked", ap.BaseVersion, "error", err)
	}
}

// rekeyedIdentity records the identity file a rotation approved again,
// and sends it to the cell. A cell that does not answer gets it from the
// next signing pass; nodes keep the version they use meanwhile.
func (s *Service) rekeyedIdentity(ctx context.Context, g *gatewaysigner.Signer, rekey gatewaysigner.IdentityRekey, out gatewaysigner.ApprovalRotation) {
	f := *out.Identity
	ap, ok := g.FloorApproval(rekey.Cell)
	if !ok {
		return
	}
	cctx := controlplane.ContextWithSystemCaller(ctx, auditSubsystemIdentityApproval)
	extra := fmt.Sprintf("rekeys=v%d old_key=%s new_key=%s", out.IdentityWas, keyIDText(out.Previous), keyIDText(out.KeyID))
	if out.FloorWas != out.IdentityWas {
		// A Secret put back from a backup (or wiped): the rotation lifted
		// its floor to the version this gateway checked.
		extra += fmt.Sprintf(" floor_was=v%d", out.FloorWas)
	}
	s.auditIdentityApproval(cctx, secretAuditResultSuccess, "approved:rekey", ap, nil, nil, extra)
	if s.logger != nil {
		s.logger.Warn("identity: the approved identity file was approved again under the new approval key",
			"version", out.IdentityWas, "new_version", f.Version, "floor_was", out.FloorWas,
			"helm_unread", gatewaysigner.IsHelmUnread(f.HelmSHA256))
	}
	a := s.gatewaySigning.approved.Load()
	cl, ok := s.Cluster().(signInApprovalCluster)
	if a == nil || !ok {
		return
	}
	s.republishFloor(ctx, a, g, cl, f, rekey.Cell)
}

// keyIDText is a gateway key id as the published entries write it.
func keyIDText(id uint32) string { return strconv.FormatUint(uint64(id), 10) }
