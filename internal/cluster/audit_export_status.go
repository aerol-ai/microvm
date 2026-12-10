package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// PublicInternalAuditExportPath is where a node answers a server's question
// "how far behind is your audit export?" (AuditExportStatus). Auth is the
// same as every /v1/cluster/internal/... route: a live peer over mTLS.
const PublicInternalAuditExportPath = "/v1/cluster/internal/audit-export"

// ErrAuditExportStatusUnsupported is a peer that has no audit export route:
// a build from before it. It cannot be asked, so nobody should wait on it.
var ErrAuditExportStatusUnsupported = errors.New("cluster: peer does not report its audit export")

// AuditExportStatus is one node's audit export, read now. A node writes its
// audit records to its own disk; the export is the copy that outlives the
// node. On Kubernetes a worker's disk goes with its pod, so the operator
// reads this before it deletes one and waits while LagBytes is above zero.
type AuditExportStatus struct {
	// Configured is false when no exporter is set up: the node's disk is
	// the only copy, and there is nothing to wait for.
	Configured bool `json:"configured"`
	// Backend names the connector (s3, webhook, ...), when it is one of
	// the built-in ones.
	Backend string `json:"backend,omitempty"`
	// LagBytes is how much of the node's audit file the export has not
	// shipped yet.
	LagBytes int64 `json:"lag_bytes"`
	// CaughtUp is LagBytes == 0.
	CaughtUp bool `json:"caught_up"`
}

// AuditExportStatusFetcher reads a peer's AuditExportStatus. Only a server
// (Cluster) asks: a worker or gateway sends the operator's question on to
// a server (pkg/api/v1 viaServers), and single-node mode has no peers.
type AuditExportStatusFetcher interface {
	FetchAuditExportStatusFromPeer(ctx context.Context, nodeID string) (AuditExportStatus, error)
}

var _ AuditExportStatusFetcher = (*Cluster)(nil)

// FetchAuditExportStatusFromPeer asks nodeID for its audit export status. A
// node gossip does not know, or knows as not alive, is ErrUnknownMember: it
// is not running, so it ships nothing more, and waiting cannot help.
func (c *Cluster) FetchAuditExportStatusFromPeer(ctx context.Context, nodeID string) (AuditExportStatus, error) {
	if c == nil || c.currentInternalClient() == nil || c.gossip == nil {
		return AuditExportStatus{}, errors.New("cluster: audit export status unavailable")
	}
	nodeID = strings.TrimSpace(nodeID)
	m, ok := c.gossip.lookupMember(nodeID)
	if !ok || !m.Alive {
		return AuditExportStatus{}, fmt.Errorf("%w: %q is not a live member", ErrUnknownMember, nodeID)
	}
	client, endpoint, err := c.PeerDialMember(m)
	if err != nil {
		return AuditExportStatus{}, err
	}
	return fetchAuditExportStatusFromPeer(ctx, client, c.patToken, c.nodeID, endpoint)
}

func fetchAuditExportStatusFromPeer(ctx context.Context, client *http.Client, pat, selfID, apiURL string) (AuditExportStatus, error) {
	if client == nil {
		return AuditExportStatus{}, errors.New("cluster: nil http client")
	}
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if base == "" {
		return AuditExportStatus{}, errors.New("cluster: empty peer api url")
	}
	reqCtx, cancel := context.WithTimeout(ctx, auditPeerFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+PublicInternalAuditExportPath, nil)
	if err != nil {
		return AuditExportStatus{}, err
	}
	SetPeerNodeIDHeader(req, selfID)
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return AuditExportStatus{}, err
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return AuditExportStatus{}, ErrAuditExportStatusUnsupported
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		// The status is the peer's answer; a message cut short is only
		// shorter.
		return AuditExportStatus{}, fmt.Errorf("peer audit export status returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	case readErr != nil:
		// A 2xx whose body broke off is a lost answer (ErrPeerReplyLost,
		// from DoPeer's body), not a decode error of half a status.
		return AuditExportStatus{}, fmt.Errorf("peer audit export status: %w", readErr)
	}
	var st AuditExportStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return AuditExportStatus{}, fmt.Errorf("peer audit export status decode: %w", err)
	}
	return st, nil
}
