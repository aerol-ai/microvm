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
