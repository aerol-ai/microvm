package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// secretFanoutMaxAttempts bounds peer pushes and deletes. HA create may wait
// for the first backup under its own deadline; remaining fan-out is async.
const secretFanoutMaxAttempts = 4

type peerMemberDialer func(Member) (*http.Client, string, error)

// secretFanoutError is a secret push to one backup node that failed. A
// create's seal can answer with its text (FormatSealError's 500 on v1, the
// API table's catch-all on the facades), and tenants never see node names,
// so the text is fixed words: what failed, never on which node. A peer's
// own message is left out too, since it can name nodes. The node and the
// cause's whole text go to this node's log (logSecretFanoutFailure).
// Unwrap gives the cause, so errors.Is and errors.As still find a call
// between nodes that failed (the API's 503, 502 or 504),
// ErrPeerInternalURLRequired and a context error.
type secretFanoutError struct {
	node   string
	reason string
	err    error
}

func (e *secretFanoutError) Error() string { return "fanout secret to a backup node: " + e.reason }

func (e *secretFanoutError) Unwrap() error { return e.err }

// logSecretFanoutFailure logs the backup node and the cause that a failed
// secret push's error leaves out of its text. A backup node that is down
// fails every HA create's push and every put-outbox retry until it is back,
// so the lines are spaced out (limiter), and the line after a gap names
// the other nodes it held back.
func logSecretFanoutFailure(logger *slog.Logger, limiter *loglimit.Limiter, sandboxID string, err error) {
	var failure *secretFanoutError
	if !errors.As(err, &failure) {
		return
	}
	limiter.Warn(logger, failure.node, "cluster: a secret fan-out to a backup node failed",
		"sandbox_id", sandboxID, "node", failure.node, "reason", failure.reason, "error", peerCallDetail(failure.err))
}

// PushSecretBlobToPeers POSTs the sealed blob to each non-self recipient that
// is alive and advertises a reachable internal mTLS URL. Best-effort with
// bounded backoff; returns the
// node IDs that ACK'd (callers intersect with live membership for
// failover_ready). Missing cluster transport is reported for any remote target;
// self-only single-node calls remain a no-op.
func (c *Cluster) PushSecretBlobToPeers(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error) {
	if c == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if c.gossip == nil {
		if hasRemoteSecretRecipient(recipients, c.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	acked, err := pushSecretBlobToPeersLookupDial(ctx, c.gossip.lookupMember, c.currentInternalClient(), c.PeerDialMember, c.patToken, c.nodeID, blob, recipients)
	logSecretFanoutFailure(c.logger, &c.secretFanoutLog, blob.SandboxID, err)
	return acked, err
}

// PushSecretBlobToAnyPeer races all eligible recipients and returns as soon as
// one authenticated peer ACKs. The create path uses this narrow minimum-ACK
// operation so an unreachable recipient cannot spend the entire ACK window
// before a healthy backup is attempted. Full convergence continues through
// PushSecretBlobToPeers and the durable put outbox.
func (c *Cluster) PushSecretBlobToAnyPeer(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error) {
	if c == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if c.gossip == nil {
		if hasRemoteSecretRecipient(recipients, c.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	acked, err := pushSecretBlobToPeersLookupDialUntil(ctx, c.gossip.lookupMember, c.currentInternalClient(), c.PeerDialMember, c.patToken, c.nodeID, blob, recipients, true)
	logSecretFanoutFailure(c.logger, &c.secretFanoutLog, blob.SandboxID, err)
	return acked, err
}

// DeleteSecretOnPeers DELETEs the sandbox's cluster_secrets rows on peers that
// may hold a fan-out copy. It returns only authenticated acknowledgements;
// callers derive pending recipients from requested minus acknowledged so an
// incomplete transport response can never erase a durable delete obligation.
func (c *Cluster) DeleteSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error) {
	if c == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if c.gossip == nil {
		if hasRemoteSecretRecipient(recipients, c.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	return deleteSecretOnPeersLookupDial(ctx, c.gossip.lookupMember, c.currentInternalClient(), c.PeerDialMember, c.patToken, c.nodeID, sandboxID, incarnationID, recipients, generation)
}

// ProbeSecretOnPeers HEADs peer secret rows and returns nodes that currently
// hold seal_generation >= minGeneration (authoritative possession, not ACK memory).
func (c *Cluster) ProbeSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, minGeneration int64) (holding []string, err error) {
	if c == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if c.gossip == nil {
		if hasRemoteSecretRecipient(recipients, c.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	return probeSecretOnPeersLookupDial(ctx, c.gossip.lookupMember, c.currentInternalClient(), c.PeerDialMember, c.patToken, c.nodeID, sandboxID, incarnationID, recipients, minGeneration)
}

// Agent mirrors for worker nodes that seal locally and need to fan out.
func (a *Agent) PushSecretBlobToPeers(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error) {
	if a == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if a.gossip == nil {
		if hasRemoteSecretRecipient(recipients, a.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	acked, err := pushSecretBlobToPeersLookupDial(ctx, a.gossip.lookupMember, a.internalClient, a.PeerDialMember, a.patToken, a.nodeID, blob, recipients)
	logSecretFanoutFailure(a.logger, &a.secretFanoutLog, blob.SandboxID, err)
	return acked, err
}

func (a *Agent) PushSecretBlobToAnyPeer(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error) {
	if a == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if a.gossip == nil {
		if hasRemoteSecretRecipient(recipients, a.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	acked, err := pushSecretBlobToPeersLookupDialUntil(ctx, a.gossip.lookupMember, a.internalClient, a.PeerDialMember, a.patToken, a.nodeID, blob, recipients, true)
	logSecretFanoutFailure(a.logger, &a.secretFanoutLog, blob.SandboxID, err)
	return acked, err
}

func (a *Agent) DeleteSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error) {
	if a == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if a.gossip == nil {
		if hasRemoteSecretRecipient(recipients, a.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	return deleteSecretOnPeersLookupDial(ctx, a.gossip.lookupMember, a.internalClient, a.PeerDialMember, a.patToken, a.nodeID, sandboxID, incarnationID, recipients, generation)
}

func (a *Agent) ProbeSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, minGeneration int64) (holding []string, err error) {
	if a == nil {
		if hasRemoteSecretRecipient(recipients, "") {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	if a.gossip == nil {
		if hasRemoteSecretRecipient(recipients, a.nodeID) {
			return nil, ErrPeerInternalURLRequired
		}
		return nil, nil
	}
	return probeSecretOnPeersLookupDial(ctx, a.gossip.lookupMember, a.internalClient, a.PeerDialMember, a.patToken, a.nodeID, sandboxID, incarnationID, recipients, minGeneration)
}

// SecretPeerPusher is the narrow seam Service uses for async fan-out so tests
// can inject a fake without a full Cluster.
type SecretPeerPusher interface {
	PushSecretBlobToPeers(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error)
	DeleteSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error)
	ProbeSecretOnPeers(ctx context.Context, sandboxID, incarnationID string, recipients []string, minGeneration int64) (holding []string, err error)
}

// SecretPeerMinACKPusher is implemented by the production cluster clients.
// Keeping it separate preserves the small full-fanout test seam while letting
// the synchronous HA-create path stop immediately after its first backup ACK.
type SecretPeerMinACKPusher interface {
	PushSecretBlobToAnyPeer(ctx context.Context, blob secrets.SecretBlob, recipients []string) (ackedNodes []string, err error)
}

func hasRemoteSecretRecipient(recipients []string, selfID string) bool {
	selfID = strings.TrimSpace(selfID)
	for _, id := range recipients {
		id = strings.TrimSpace(id)
		if id != "" && id != selfID {
			return true
		}
	}
	return false
}

func pushSecretBlobToPeers(ctx context.Context, members []Member, internalClient *http.Client, pat, selfID string, blob secrets.SecretBlob, recipients []string) ([]string, error) {
	byID := make(map[string]Member, len(members))
	for _, m := range members {
		if m.NodeID != "" {
			byID[m.NodeID] = m
		}
	}
	return pushSecretBlobToPeersLookup(ctx, func(id string) (Member, bool) {
		m, ok := byID[id]
		return m, ok
	}, internalClient, pat, selfID, blob, recipients)
}

func pushSecretBlobToPeersLookup(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, pat, selfID string, blob secrets.SecretBlob, recipients []string) ([]string, error) {
	return pushSecretBlobToPeersLookupDial(ctx, lookup, internalClient, nil, pat, selfID, blob, recipients)
}

func pushSecretBlobToPeersLookupDial(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, dial peerMemberDialer, pat, selfID string, blob secrets.SecretBlob, recipients []string) ([]string, error) {
	return pushSecretBlobToPeersLookupDialUntil(ctx, lookup, internalClient, dial, pat, selfID, blob, recipients, false)
}

type secretPushTarget struct {
	nodeID   string
	client   *http.Client
	endpoint string
}

type secretPushResult struct {
	nodeID string
	err    error
}

func pushSecretBlobToPeersLookupDialUntil(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, dial peerMemberDialer, pat, selfID string, blob secrets.SecretBlob, recipients []string, firstACK bool) ([]string, error) {
	if len(recipients) == 0 || lookup == nil {
		return nil, nil
	}
	if internalClient == nil && dial == nil {
		return nil, ErrPeerInternalURLRequired
	}
	body, err := json.Marshal(blob)
	if err != nil {
		return nil, fmt.Errorf("cluster: marshal secret blob: %w", err)
	}
	var firstErr error
	expected := 0
	seen := make(map[string]struct{}, len(recipients))
	targets := make([]secretPushTarget, 0, len(recipients))
	for _, id := range recipients {
		id = strings.TrimSpace(id)
		if id == "" || id == selfID {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		expected++
		m, ok := lookup(id)
		if !ok || !m.Alive {
			// Mirror delete-path pending semantics: dead/missing peers are
			// incomplete, never silent success. Callers must keep put-outbox.
			if firstErr == nil {
				if !ok {
					firstErr = &secretFanoutError{node: id, reason: "recipient unknown"}
				} else {
					firstErr = &secretFanoutError{node: id, reason: "recipient not alive"}
				}
			}
			continue
		}
		// A member without an internal URL is not an ACK candidate. In
		// particular, do not let it occupy the first serial retry window before
		// a healthy mTLS recipient is attempted.
		if strings.TrimSpace(m.InternalURL) == "" {
			if firstErr == nil {
				firstErr = &secretFanoutError{node: id, reason: "no internal address", err: ErrPeerInternalURLRequired}
			}
			continue
		}
		var client *http.Client
		var base string
		var dialErr error
		if dial != nil {
			client, base, dialErr = dial(m)
		} else {
			client, base, dialErr = PeerDial(m, internalClient)
		}
		endpoint := strings.TrimRight(base, "/") + PublicInternalSecretPath
		if dialErr != nil || client == nil || endpoint == "" {
			if firstErr == nil {
				if dialErr != nil {
					firstErr = &secretFanoutError{node: id, reason: "no usable internal address", err: dialErr}
				} else {
					firstErr = &secretFanoutError{node: id, reason: "no usable internal address"}
				}
			}
			continue
		}
		targets = append(targets, secretPushTarget{nodeID: m.NodeID, client: client, endpoint: endpoint})
	}
	if len(targets) == 0 {
		if expected > 0 && firstErr == nil {
			firstErr = fmt.Errorf("cluster: secret fan-out has no eligible peer")
		}
		return nil, firstErr
	}

	pushCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan secretPushResult, len(targets))
	for _, target := range targets {
		target := target
		go func() {
			err := withSecretFanoutBackoff(pushCtx, func() error {
				return postSecretBlob(pushCtx, target.client, target.endpoint, pat, selfID, body)
			})
			results <- secretPushResult{nodeID: target.nodeID, err: err}
		}()
	}

	acked := make([]string, 0, len(targets))
	for completed := 0; completed < len(targets); completed++ {
		select {
		case result := <-results:
			if result.err == nil {
				acked = append(acked, result.nodeID)
				if firstACK {
					cancel()
					return acked, nil
				}
				continue
			}
			if firstErr == nil {
				firstErr = &secretFanoutError{node: result.nodeID, reason: "the push failed", err: result.err}
			}
		case <-ctx.Done():
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			completed = len(targets)
		}
	}
	sort.Strings(acked)
	if len(acked) < expected && firstErr == nil {
		firstErr = fmt.Errorf("cluster: secret fan-out incomplete: acked %d/%d", len(acked), expected)
	}
	return acked, firstErr
}

func deleteSecretOnPeers(ctx context.Context, members []Member, client *http.Client, pat, selfID, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error) {
	byID := make(map[string]Member, len(members))
	for _, m := range members {
		if m.NodeID != "" {
			byID[m.NodeID] = m
		}
	}
	return deleteSecretOnPeersLookup(ctx, func(id string) (Member, bool) {
		m, ok := byID[id]
		return m, ok
	}, client, pat, selfID, sandboxID, incarnationID, recipients, generation)
}

func deleteSecretOnPeersLookup(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, pat, selfID, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error) {
	return deleteSecretOnPeersLookupDial(ctx, lookup, internalClient, nil, pat, selfID, sandboxID, incarnationID, recipients, generation)
}

func deleteSecretOnPeersLookupDial(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, dial peerMemberDialer, pat, selfID, sandboxID, incarnationID string, recipients []string, generation int64) (acked []string, err error) {
	if strings.TrimSpace(sandboxID) == "" || lookup == nil {
		return nil, nil
	}
	if internalClient == nil && dial == nil {
		return nil, ErrPeerInternalURLRequired
	}
	if generation <= 0 {
		return nil, errors.New("cluster: secret delete generation must be positive")
	}
	incarnationID = strings.TrimSpace(incarnationID)
	if incarnationID == "" {
		return nil, errors.New("cluster: secret delete incarnation_id is required")
	}
	path := PublicInternalSecretPath + "/" + url.PathEscape(sandboxID)
	var firstErr error
	expected := 0
	for _, id := range recipients {
		id = strings.TrimSpace(id)
		if id == "" || id == selfID {
			continue
		}
		expected++
		m, ok := lookup(id)
		if !ok || !m.Alive {
			if firstErr == nil {
				if !ok {
					firstErr = fmt.Errorf("delete secret on %s: recipient unknown", id)
				} else {
					firstErr = fmt.Errorf("delete secret on %s: recipient not alive", id)
				}
			}
			continue
		}
		var client *http.Client
		var base string
		var dialErr error
		if dial != nil {
			client, base, dialErr = dial(m)
		} else {
			client, base, dialErr = PeerDial(m, internalClient)
		}
		endpoint := strings.TrimRight(base, "/") + path
		if dialErr != nil || client == nil || endpoint == "" {
			if firstErr == nil {
				if dialErr != nil {
					firstErr = fmt.Errorf("delete secret on %s: %w", id, dialErr)
				} else {
					firstErr = fmt.Errorf("delete secret on %s: no dial path", id)
				}
			}
			continue
		}
		query := url.Values{}
		query.Set("generation", strconv.FormatInt(generation, 10))
		query.Set("incarnation_id", incarnationID)
		endpoint += "?" + query.Encode()
		if delErr := withSecretFanoutBackoff(ctx, func() error {
			return deleteSecretBlob(ctx, client, endpoint, pat, selfID)
		}); delErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("delete secret on %s: %w", id, delErr)
			}
			continue
		}
		acked = append(acked, id)
	}
	if len(acked) < expected && firstErr == nil {
		firstErr = fmt.Errorf("cluster: secret delete incomplete: acked %d/%d", len(acked), expected)
	}
	return acked, firstErr
}

func probeSecretOnPeers(ctx context.Context, members []Member, client *http.Client, pat, selfID, sandboxID, incarnationID string, recipients []string, minGeneration int64) ([]string, error) {
	byID := make(map[string]Member, len(members))
	for _, m := range members {
		if m.NodeID != "" {
			byID[m.NodeID] = m
		}
	}
	return probeSecretOnPeersLookup(ctx, func(id string) (Member, bool) {
		m, ok := byID[id]
		return m, ok
	}, client, pat, selfID, sandboxID, incarnationID, recipients, minGeneration)
}

func probeSecretOnPeersLookup(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, pat, selfID, sandboxID, incarnationID string, recipients []string, minGeneration int64) ([]string, error) {
	return probeSecretOnPeersLookupDial(ctx, lookup, internalClient, nil, pat, selfID, sandboxID, incarnationID, recipients, minGeneration)
}

func probeSecretOnPeersLookupDial(ctx context.Context, lookup func(string) (Member, bool), internalClient *http.Client, dial peerMemberDialer, pat, selfID, sandboxID, incarnationID string, recipients []string, minGeneration int64) ([]string, error) {
	if strings.TrimSpace(sandboxID) == "" || lookup == nil {
		return nil, nil
	}
	if internalClient == nil && dial == nil {
		return nil, ErrPeerInternalURLRequired
	}
	if minGeneration <= 0 {
		return nil, errors.New("cluster: secret probe generation must be positive")
	}
	incarnationID = strings.TrimSpace(incarnationID)
	if incarnationID == "" {
		return nil, errors.New("cluster: secret probe incarnation id is required")
	}
	path := PublicInternalSecretPath + "/" + url.PathEscape(sandboxID)
	var holding []string
	var firstErr error
	for _, id := range recipients {
		id = strings.TrimSpace(id)
		if id == "" || id == selfID {
			continue
		}
		m, ok := lookup(id)
		if !ok || !m.Alive {
			continue
		}
		var client *http.Client
		var base string
		var dialErr error
		if dial != nil {
			client, base, dialErr = dial(m)
		} else {
			client, base, dialErr = PeerDial(m, internalClient)
		}
		endpoint := strings.TrimRight(base, "/") + path
		if dialErr != nil || client == nil || endpoint == "" {
			if firstErr == nil && dialErr != nil {
				firstErr = fmt.Errorf("probe secret on %s: %w", id, dialErr)
			}
			continue
		}
		query := url.Values{}
		query.Set("incarnation_id", incarnationID)
		query.Set("min_generation", strconv.FormatInt(minGeneration, 10))
		endpoint += "?" + query.Encode()
		okHold, err := headSecretBlob(ctx, client, endpoint, pat, selfID)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("probe secret on %s: %w", id, err)
			}
			continue
		}
		if okHold {
			holding = append(holding, id)
		}
	}
	return holding, firstErr
}

func headSecretBlob(ctx context.Context, client *http.Client, endpoint, pat, selfID string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return false, err
	}
	SetPeerNodeIDHeader(req, selfID)
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("peer returned %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
}

func withSecretFanoutBackoff(ctx context.Context, fn func() error) error {
	var last error
	backoff := 50 * time.Millisecond
	for attempt := 0; attempt < secretFanoutMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		last = fn()
		if last == nil {
			return nil
		}
		if attempt == secretFanoutMaxAttempts-1 {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
	}
	return last
}

func postSecretBlob(ctx context.Context, client *http.Client, endpoint, pat, selfID string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	SetPeerNodeIDHeader(req, selfID)
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("peer returned %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func deleteSecretBlob(ctx context.Context, client *http.Client, endpoint, pat, selfID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	SetPeerNodeIDHeader(req, selfID)
	if pat != "" {
		req.Header.Set("Authorization", "Bearer "+pat)
	}
	resp, err := DoPeer(client, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 404 is success — peer never held the row (partial fan-out / race).
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("peer returned %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
