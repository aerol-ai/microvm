package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/gatewaysigner"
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
	ErrApprovalKeyOperatorOnly = errors.New("only this node's operator rotates the approval key: run `sandboxd gateway-signer` in a gateway's pod")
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
	// holds an approved identity file the key signed (409).
	ErrApprovalKeyIdentityApproved = errors.New("the approval key signed the approved identity file, and this build cannot sign it again: the approval key is not rotated")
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
	return models.GatewayApprovalKey{KeyID: keyIDText(id), Generation: gen}, nil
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
	out, err := g.RotateApprovalKey(ctx, uint32(want))
	switch {
	case errors.Is(err, gatewaysigner.ErrIdentityApproved):
		return models.GatewayApprovalKey{}, ErrApprovalKeyIdentityApproved
	case err != nil:
		return models.GatewayApprovalKey{}, fmt.Errorf("%w: %v", ErrApprovalKeyUnavailable, err)
	}
	view := models.GatewayApprovalKey{KeyID: keyIDText(out.KeyID), Generation: out.Generation, Rotated: out.Rotated}
	if out.Rotated {
		view.PreviousKeyID = keyIDText(out.Previous)
		if s.logger != nil {
			s.logger.Warn("gateway approval key rotated: every API token the gateways made before stops working",
				"approval_key_id", view.KeyID, "previous_key_id", view.PreviousKeyID, "generation", view.Generation)
		}
	}
	return view, nil
}

// keyIDText is a gateway key id as the published entries write it.
func keyIDText(id uint32) string { return strconv.FormatUint(uint64(id), 10) }
