package cluster

import (
	"context"
	"fmt"
	"net/http"
)

// PublicInternalGatewayKeysPath is the route of a remote cell's gateways'
// signed key entries (fsm_gateway_keys.go), on the cell's servers: GET is
// the feed every node reads, POST a gateway's write (pkg/api/v1
// gateway_keys.go).
const PublicInternalGatewayKeysPath = "/v1/cluster/internal/gateway-keys"

// GatewayKeysAnswer is a signer gateway's answer on the feed route: its
// entries and, when the reader holds an older one (RevokedAfterParam), the
// revoked API tokens of its Secret (Phase 4i: token id to the token's
// expiry, Unix seconds) with the data ring's signature over them and the
// Secret's generation (internal/gatewaysigner SignRevoked). A server
// answers GatewayKeys alone: the revoked list never enters the FSM record,
// so the cell, which Aerol runs, neither holds nor serves it.
type GatewayKeysAnswer struct {
	GatewayKeys
	Revoked       map[string]int64 `json:"revoked,omitempty"`
	RevokedSigned []byte           `json:"revoked_signed,omitempty"`
}

// RevokedAfterParam is the feed's query parameter: the highest Secret
// generation whose revoked list the reader holds. A signer gateway sends
// its list only when its own generation is above it, so a steady cell
// sends none (the list can hold 20,000 ids and every node reads the feed
// each minute). Every Secret write raises the generation, so a new
// revocation always is. The list's signature names its generation, so no
// one without the data ring can move a reader past a list it never saw.
const RevokedAfterParam = "revoked_after"

// PublishGatewayKeys has the leader write k: a remote gateway's call,
// after it wrote its signing Secret. It goes only to servers that prove
// their role (doServerJSON), and is tried on the next server until the
// leader takes it. It answers the record as it then stands, or
// ErrGatewayKeysStale when a newer generation stands, ErrGatewayKeysOff
// from a cell with no link, ErrGatewayKeysInvalid for entries of the
// wrong shape, so the sentinels survive the hop.
func (a *Agent) PublishGatewayKeys(ctx context.Context, k GatewayKeys) (GatewayKeys, error) {
	var out GatewayKeys
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalGatewayKeysPath, k, &out)
	switch {
	case err == nil:
		return out, nil
	case isStatus(err, http.StatusConflict):
		return GatewayKeys{}, fmt.Errorf("%w: %v", ErrGatewayKeysStale, err)
	case isStatus(err, http.StatusNotFound):
		return GatewayKeys{}, fmt.Errorf("%w: %v", ErrGatewayKeysOff, err)
	case isStatus(err, http.StatusBadRequest):
		return GatewayKeys{}, fmt.Errorf("%w: %v", ErrGatewayKeysInvalid, err)
	}
	return GatewayKeys{}, err
}

// FetchGatewayKeys reads the feed from the first server that answers. A
// server that lags a little may hold an older generation; that is safe,
// because a node keeps the highest generation it has verified, from any
// source, and never goes back.
func (a *Agent) FetchGatewayKeys(ctx context.Context) (GatewayKeys, error) {
	var out GatewayKeys
	if err := a.doServerJSON(ctx, http.MethodGet, PublicInternalGatewayKeysPath, nil, &out); err != nil {
		return GatewayKeys{}, err
	}
	return out, nil
}
