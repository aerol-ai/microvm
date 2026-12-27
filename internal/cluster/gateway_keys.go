package cluster

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// PublicInternalGatewayKeysPath is the route of a remote cell's gateways'
// signed key entries (fsm_gateway_keys.go), on the cell's servers: GET is
// the feed every node reads, POST a gateway's write (pkg/api/v1
// gateway_keys.go).
const PublicInternalGatewayKeysPath = "/v1/cluster/internal/gateway-keys"

// GatewayKeysAnswer is a signer gateway's answer on the feed route: its
// entries and, when the reader does not hold its revoked list's version
// (RevokedMarkParam), the revoked API tokens it needs (Phase 4i: token
// id to the token's expiry, Unix seconds): the full list, or the ones
// added since the version the reader names. The gateways' root signs them
// with both versions (internal/gatewaysigner SignRevoked). A server answers
// GatewayKeys alone: the revoked list never enters the FSM record, so the
// cell, which Aerol runs, neither holds nor serves it.
type GatewayKeysAnswer struct {
	GatewayKeys
	Revoked       map[string]int64 `json:"revoked,omitempty"`
	RevokedSigned []byte           `json:"revoked_signed,omitempty"`
	// SignIn is the approved identity file the gateway uses (Phase 4i,
	// #2168), for a reader that asked (SignInVersionParam): the whole
	// file when its version is above the reader's, else its version
	// alone, 0 when the cell holds none. Absent while the gateway has not
	// had its own first answer since it started, so a reader never takes
	// "none" from a gateway that does not know yet. A worker reads it only
	// here, never from the cell, and uses it only once the approval checks
	// under the customer's keys.
	SignIn *SignInFile `json:"signin,omitempty"`
}

// SignInVersionParam is the feed's query parameter for the approved
// identity file: the version the reader uses, 0 for none. A reader that
// sends none (a build before #2168) gets no file.
const SignInVersionParam = "signin_version"

// GatewayKeysAsk is what a reader of the gateways' feed holds, so a
// gateway sends only what it lacks.
type GatewayKeysAsk struct {
	// RevokedMark is the revoked list's version it holds
	// (RevokedMarkParam), "" for none.
	RevokedMark string
	// SignIn asks for the approved identity file above SignInVersion.
	SignIn        bool
	SignInVersion uint64
}

// query is the ask as the feed's query string, "" for none.
func (q GatewayKeysAsk) query() string {
	v := url.Values{}
	if q.RevokedMark != "" {
		v.Set(RevokedMarkParam, q.RevokedMark)
	}
	if q.SignIn {
		v.Set(SignInVersionParam, strconv.FormatUint(q.SignInVersion, 10))
	}
	return v.Encode()
}

// RevokedMarkParam is the feed's query parameter: the revoked list's
// version the reader holds, as <version>.<tag> (internal/gatewaysigner
// RevokedMark); none from a reader that holds no list. The list has its
// own version, moved only by a write that revokes, so a steady cell and a
// token create send none (the list can hold 20,000 ids and every node
// reads the feed each minute), and a revoke sends the tokens it added.
// The answer's signature names both versions, so no one without the data
// ring can move a reader past a revocation it never saw.
//
// It replaced revoked_after, a Secret generation, which no build reads
// now. The new name keeps a node and a gateway on the two builds from
// answering each other 400: each ignores the other's parameter, so key
// entries still pass between them (a revoked list in the other's format
// is refused and counted).
const RevokedMarkParam = "revoked_mark"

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
