package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

const auditPeerFetchTimeout = 5 * time.Second

// AuditEventDTO is the wire shape of one secret-audit event on the peer
// internal endpoint. Kept in cluster to avoid an import cycle with service.
type AuditEventDTO = auditlog.Event

// AuditPeerPage is the JSON body returned by the internal audit endpoint.
type AuditPeerPage struct {
	Events     []AuditEventDTO `json:"events"`
	NextCursor string          `json:"next_cursor,omitempty"`
	// CarriedFrom answers a request with carried=1 only: the nodes whose
	// records of the sandbox a move carried onto the peer (the audit read's
	// coverage.removed rule). A peer from before it sends none, which keeps
	// the read's answer as it was.
	CarriedFrom []AuditCarriedSource `json:"carried_from,omitempty"`
}

// AuditCarriedSource is one node a peer holds carried records from.
// Complete is true when the newest carry from it left nothing of the
// carried kinds behind.
type AuditCarriedSource struct {
	NodeID   string `json:"node_id"`
	Complete bool   `json:"complete"`
	// Handoffs are the hashes of the source's handoffs the peer holds an
	// import of: the read checks the moves the cluster recorded against
	// them (Placement.AuditHandoffs).
	Handoffs []string `json:"handoffs,omitempty"`
}

// AuditCarriedFetcher asks a peer which nodes' records of a sandbox a move
// carried onto it. Optional next to AuditPeerFetcher: the read asks only
// when a node that holds the sandbox's records was deleted.
type AuditCarriedFetcher interface {
	FetchSandboxAuditCarriedFromPeer(ctx context.Context, nodeID, sandboxID, incarnationID string) ([]AuditCarriedSource, error)
}

// AuditPeerFetcher is the narrow seam Service uses for audit fan-out so tests
// can inject a fake without a full Cluster.
type AuditPeerFetcher interface {
	FetchSandboxAuditFromPeer(ctx context.Context, nodeID, sandboxID string, limit int, cursor, kind, incarnationID, caller string) (AuditPeerPage, error)
}

// FetchSandboxAuditFromPeer GETs a peer's local audit slice for sandboxID.
func (c *Cluster) FetchSandboxAuditFromPeer(ctx context.Context, nodeID, sandboxID string, limit int, cursor, kind, incarnationID, caller string) (AuditPeerPage, error) {
	if c == nil || c.currentInternalClient() == nil || c.gossip == nil {
		return AuditPeerPage{}, fmt.Errorf("cluster: audit fetch unavailable")
	}
	m, ok := c.gossip.lookupMember(strings.TrimSpace(nodeID))
	if !ok || !m.Alive {
		return AuditPeerPage{}, fmt.Errorf("cluster: audit peer %q is unavailable", nodeID)
	}
	client, endpoint, err := c.PeerDialMember(m)
	if err != nil {
		return AuditPeerPage{}, err
	}
	return fetchSandboxAuditFromPeer(ctx, client, c.patToken, c.nodeID, endpoint, sandboxID, limit, cursor, kind, incarnationID, caller, false)
}

// FetchSandboxAuditFromPeer GETs a peer's local audit slice (worker agent).
func (a *Agent) FetchSandboxAuditFromPeer(ctx context.Context, nodeID, sandboxID string, limit int, cursor, kind, incarnationID, caller string) (AuditPeerPage, error) {
	if a == nil || a.internalClient == nil || a.gossip == nil {
		return AuditPeerPage{}, fmt.Errorf("cluster: audit fetch unavailable")
	}
	m, ok := a.gossip.lookupMember(strings.TrimSpace(nodeID))
	if !ok || !m.Alive {
		return AuditPeerPage{}, fmt.Errorf("cluster: audit peer %q is unavailable", nodeID)
	}
	client, endpoint, err := a.PeerDialMember(m)
	if err != nil {
		return AuditPeerPage{}, err
	}
	return fetchSandboxAuditFromPeer(ctx, client, a.patToken, a.nodeID, endpoint, sandboxID, limit, cursor, kind, incarnationID, caller, false)
}

// FetchSandboxAuditCarriedFromPeer asks nodeID which nodes' records of the
// sandbox a move carried onto it: one page request of one record, with
// carried=1, whose answer carries the list.
func (c *Cluster) FetchSandboxAuditCarriedFromPeer(ctx context.Context, nodeID, sandboxID, incarnationID string) ([]AuditCarriedSource, error) {
	if c == nil || c.currentInternalClient() == nil || c.gossip == nil {
		return nil, fmt.Errorf("cluster: audit fetch unavailable")
	}
	m, ok := c.gossip.lookupMember(strings.TrimSpace(nodeID))
	if !ok || !m.Alive {
		return nil, fmt.Errorf("cluster: audit peer %q is unavailable", nodeID)
	}
	client, endpoint, err := c.PeerDialMember(m)
	if err != nil {
		return nil, err
	}
	page, err := fetchSandboxAuditFromPeer(ctx, client, c.patToken, c.nodeID, endpoint, sandboxID, 1, "", "", incarnationID, "", true)
	return page.CarriedFrom, err
}

// FetchSandboxAuditCarriedFromPeer is the worker agent's.
func (a *Agent) FetchSandboxAuditCarriedFromPeer(ctx context.Context, nodeID, sandboxID, incarnationID string) ([]AuditCarriedSource, error) {
	if a == nil || a.internalClient == nil || a.gossip == nil {
		return nil, fmt.Errorf("cluster: audit fetch unavailable")
	}
	m, ok := a.gossip.lookupMember(strings.TrimSpace(nodeID))
	if !ok || !m.Alive {
		return nil, fmt.Errorf("cluster: audit peer %q is unavailable", nodeID)
	}
	client, endpoint, err := a.PeerDialMember(m)
	if err != nil {
		return nil, err
	}
	page, err := fetchSandboxAuditFromPeer(ctx, client, a.patToken, a.nodeID, endpoint, sandboxID, 1, "", "", incarnationID, "", true)
	return page.CarriedFrom, err
}

// FetchSandboxAuditFromPeer on Noop always fails — single-node mode has no peers.
func (n *Noop) FetchSandboxAuditFromPeer(context.Context, string, string, int, string, string, string, string) (AuditPeerPage, error) {
	return AuditPeerPage{}, fmt.Errorf("cluster: no peer audit fetch in single-node mode")
}

// caller is the api-record caller filter (plans/identity-and-access.md
// §5.10). A peer older than that filter ignores the parameter and returns
// every caller's records; the asking node filters again either way.
func fetchSandboxAuditFromPeer(ctx context.Context, client *http.Client, pat, selfID, apiURL, sandboxID string, limit int, cursor, kind, incarnationID, caller string, carried bool) (AuditPeerPage, error) {
	if client == nil {
		return AuditPeerPage{}, fmt.Errorf("cluster: nil http client")
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return AuditPeerPage{}, fmt.Errorf("cluster: empty sandbox id")
	}
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	if base == "" {
		return AuditPeerPage{}, fmt.Errorf("cluster: empty peer api url")
	}
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if strings.TrimSpace(cursor) != "" {
		q.Set("cursor", cursor)
	}
	if strings.TrimSpace(kind) != "" {
		q.Set("kind", strings.TrimSpace(kind))
	}
	if strings.TrimSpace(incarnationID) != "" {
		q.Set("incarnation_id", strings.TrimSpace(incarnationID))
	}
	if strings.TrimSpace(caller) != "" {
		q.Set("caller", strings.TrimSpace(caller))
	}
	if carried {
		q.Set("carried", "1")
	}
	endpoint := base + PublicInternalSandboxAuditPath + url.PathEscape(sandboxID) + "/audit"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	reqCtx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, auditPeerFetchTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AuditPeerPage{}, err
	}
	SetPeerNodeIDHeader(req, selfID)
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return AuditPeerPage{}, err
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return AuditPeerPage{}, fmt.Errorf("peer returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if readErr != nil {
		// A 2xx whose body broke off is a lost answer (ErrPeerReplyLost,
		// from DoPeer's body). Read as a page it was worse than a decode
		// error: a body cut before its first byte was an empty page, as if
		// the peer held no events.
		return AuditPeerPage{}, fmt.Errorf("peer audit: %w", readErr)
	}
	var page AuditPeerPage
	if len(body) == 0 {
		return page, nil
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return AuditPeerPage{}, fmt.Errorf("peer audit decode: %w", err)
	}
	return page, nil
}
