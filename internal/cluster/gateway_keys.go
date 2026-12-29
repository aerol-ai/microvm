package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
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
	// EntriesUnchanged is a gateway's "not modified" for the entries
	// (GatewayKeysTagParam): Entries is empty, and the reader's entries
	// of the tag it sent are current. The revoked list and the identity
	// file are answered as before.
	EntriesUnchanged bool `json:"entries_unchanged,omitempty"`
}

// GatewayKeysTagParam is the feed's query parameter for a conditional read
// (#2104): the tag (GatewayKeysTag) of the entries in the reader's last
// full answer from that kind of source. A server whose record has that
// tag answers 304 with no body. A signer gateway sends no entries and sets
// EntriesUnchanged. A build before #2104 ignores the parameter and answers
// in full, which a reader on this build takes as before. A reader that
// sends none gets a full answer.
const GatewayKeysTagParam = "entries_tag"

// GatewayKeysTag is the tag of k for a conditional read: a hash of its
// generation and its entries, in sorted order. Equal tags mean the same
// entries, not only the same generation. The FSM keeps one generation's
// entries fixed (gatewayKeysVerdict), but a signer gateway's own answer is
// not that record, and a cell put back by a restore holds an older one; a
// tag of the content needs neither to keep that rule.
func GatewayKeysTag(k GatewayKeys) string {
	entries := slices.Clone(k.Entries)
	slices.SortFunc(entries, bytes.Compare)
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], k.Generation)
	h.Write(n[:])
	for _, e := range entries {
		binary.BigEndian.PutUint64(n[:], uint64(len(e)))
		h.Write(n[:])
		h.Write(e)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// errGatewayKeysUnasked is a gateway's EntriesUnchanged to a read that
// sent no tag: there are no entries it could mean.
var errGatewayKeysUnasked = errors.New("cluster agent: a gateway answered the key entries unchanged to a read that held none")

// gatewayKeyReads is an agent's side of the feed's conditional read
// (#2104). Every remote data node reads the cell and a gateway each
// minute, and the entries change only on a rotation, so a full answer
// is almost always the one it already has. It keeps the last full
// answer from each kind of source, sends its tag, and on "not modified"
// returns that answer again. The caller then takes it exactly as it
// takes a full answer: it checks every entry under the roots it pins
// now. A tag pairs with the answer it was made of, read together, so a
// read that ran meanwhile cannot pair a "not modified" with other
// entries.
type gatewayKeyReads struct {
	mu      sync.Mutex
	cell    gatewayKeyRead
	gateway gatewayKeyRead
}

// gatewayKeyRead is one source's last full answer and its tag; tag "" for
// none yet.
type gatewayKeyRead struct {
	keys GatewayKeys
	tag  string
}

func (r *gatewayKeyReads) held(src *gatewayKeyRead) gatewayKeyRead {
	r.mu.Lock()
	defer r.mu.Unlock()
	return *src
}

func (r *gatewayKeyReads) keep(src *gatewayKeyRead, k GatewayKeys) {
	kept := gatewayKeyRead{keys: k.clone(), tag: GatewayKeysTag(k)}
	r.mu.Lock()
	defer r.mu.Unlock()
	*src = kept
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

// values is the ask as the feed's query parameters.
func (q GatewayKeysAsk) values() url.Values {
	v := url.Values{}
	if q.RevokedMark != "" {
		v.Set(RevokedMarkParam, q.RevokedMark)
	}
	if q.SignIn {
		v.Set(SignInVersionParam, strconv.FormatUint(q.SignInVersion, 10))
	}
	return v
}

// gatewayKeysPath is the feed's path with v as its query.
func gatewayKeysPath(v url.Values) string {
	if q := v.Encode(); q != "" {
		return PublicInternalGatewayKeysPath + "?" + q
	}
	return PublicInternalGatewayKeysPath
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
// source, and never goes back. It is a conditional read (gatewayKeyReads):
// a 304 returns the last full answer again.
func (a *Agent) FetchGatewayKeys(ctx context.Context) (GatewayKeys, error) {
	held := a.gatewayKeyReads.held(&a.gatewayKeyReads.cell)
	v := url.Values{}
	if held.tag != "" {
		v.Set(GatewayKeysTagParam, held.tag)
	}
	var out GatewayKeys
	err := a.doServerJSON(ctx, http.MethodGet, gatewayKeysPath(v), nil, &out)
	if held.tag != "" && isStatus(err, http.StatusNotModified) {
		return held.keys.clone(), nil
	}
	if err != nil {
		return GatewayKeys{}, err
	}
	a.gatewayKeyReads.keep(&a.gatewayKeyReads.cell, out)
	return out, nil
}
