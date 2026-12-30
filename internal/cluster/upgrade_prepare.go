package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// PublicInternalUpgradePreparePath is where a node takes a server's call
// to start, or read, its upgrade pre-step (plans/firecracker-v1.18-kvm.md
// §4.3): POST starts a run (upgradewire.UpgradePrepareRequest), GET reads
// the latest. Auth is every /v1/cluster/internal/... route's, a live peer
// over mTLS, and the node answers only a server's certificate: only a
// server sends an operator's call on.
const PublicInternalUpgradePreparePath = "/v1/cluster/internal/upgrade-prepare"

// ErrUpgradePrepareUnsupported is a peer with no pre-step route: a build
// from before it. Nothing runs there, and the caller goes on (D13).
var ErrUpgradePrepareUnsupported = errors.New("cluster: peer has no upgrade pre-step")

// upgradePreparePeerTimeout bounds one call. The node answers at once: a
// run goes on in the background, and the caller polls it.
const upgradePreparePeerTimeout = 15 * time.Second

// UpgradePrepareAnswer is a node's answer, sent back to the operator as it
// came: its HTTP status, and its run (2xx) or its refusal (otherwise).
type UpgradePrepareAnswer struct {
	Code    int
	Status  upgradewire.UpgradePrepareStatus
	Refusal upgradewire.ErrorResponse
}

// UpgradePrepareForwarder sends the pre-step's call to a node. Only a
// server (Cluster) does: a worker or gateway sends the operator's call on
// to a server (pkg/api/v1 viaServers), and single-node mode has no peers.
type UpgradePrepareForwarder interface {
	// UpgradePrepareOnPeer starts a run on nodeID (req non-nil, POST) or
	// reads its latest (req nil, GET).
	UpgradePrepareOnPeer(ctx context.Context, nodeID string, req *upgradewire.UpgradePrepareRequest) (UpgradePrepareAnswer, error)
}

var _ UpgradePrepareForwarder = (*Cluster)(nil)

// UpgradePrepareOnPeer sends the call to nodeID over its mTLS route, as
// this server. A node gossip does not know, or knows as not alive, is
// ErrUnknownMember: it is not running, so there is nothing to prepare.
func (c *Cluster) UpgradePrepareOnPeer(ctx context.Context, nodeID string, req *upgradewire.UpgradePrepareRequest) (UpgradePrepareAnswer, error) {
	if c == nil || c.currentInternalClient() == nil || c.gossip == nil {
		return UpgradePrepareAnswer{}, errors.New("cluster: upgrade pre-step forwarding unavailable")
	}
	nodeID = strings.TrimSpace(nodeID)
	m, ok := c.gossip.lookupMember(nodeID)
	if !ok || !m.Alive {
		return UpgradePrepareAnswer{}, fmt.Errorf("%w: %q is not a live member", ErrUnknownMember, nodeID)
	}
	client, endpoint, err := c.PeerDialMember(m)
	if err != nil {
		return UpgradePrepareAnswer{}, err
	}
	method := http.MethodGet
	if req != nil {
		method = http.MethodPost
	}
	return upgradePrepareOnPeer(c.commandContext(ctx, m, method), client, c.patToken, c.nodeID, endpoint, req)
}

func upgradePrepareOnPeer(ctx context.Context, client *http.Client, pat, selfID, apiURL string, req *upgradewire.UpgradePrepareRequest) (UpgradePrepareAnswer, error) {
	if client == nil {
		return UpgradePrepareAnswer{}, errors.New("cluster: nil http client")
	}
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if base == "" {
		return UpgradePrepareAnswer{}, errors.New("cluster: empty peer api url")
	}
	method, body := http.MethodGet, io.Reader(nil)
	if req != nil {
		raw, err := json.Marshal(req)
		if err != nil {
			return UpgradePrepareAnswer{}, err
		}
		method, body = http.MethodPost, bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, upgradePreparePeerTimeout)
	defer cancel()
	hreq, err := http.NewRequestWithContext(reqCtx, method, base+PublicInternalUpgradePreparePath, body)
	if err != nil {
		return UpgradePrepareAnswer{}, err
	}
	if req != nil {
		hreq.Header.Set("Content-Type", "application/json")
	}
	SetPeerNodeIDHeader(hreq, selfID)
	if pat != "" {
		setPeerPAT(hreq, pat)
	}
	// The admin call this pre-step runs for, or the mark that it runs for
	// none (Cluster.commandContext, action_log_command_call.go).
	setActionLogCallHeader(ctx, hreq.Header)
	resp, err := DoPeer(client, hreq)
	if err != nil {
		return UpgradePrepareAnswer{}, err
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if readErr != nil {
		// A body that broke off is a lost answer (ErrPeerReplyLost from
		// DoPeer's body), not half a status.
		return UpgradePrepareAnswer{}, fmt.Errorf("peer upgrade pre-step: %w", readErr)
	}
	ans := UpgradePrepareAnswer{Code: resp.StatusCode}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, &ans.Status); err != nil {
			return UpgradePrepareAnswer{}, fmt.Errorf("peer upgrade pre-step decode: %w", err)
		}
		return ans, nil
	}
	// A refusal of the node's own (a bad budget, a node shutting down, no
	// run yet) comes as upgradewire.ErrorResponse; a 404 that is not one
	// is a node with no such route.
	if err := json.Unmarshal(raw, &ans.Refusal); err != nil || ans.Refusal.Error == "" {
		if resp.StatusCode == http.StatusNotFound {
			return UpgradePrepareAnswer{}, ErrUpgradePrepareUnsupported
		}
		return UpgradePrepareAnswer{}, fmt.Errorf("peer upgrade pre-step returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return ans, nil
}
