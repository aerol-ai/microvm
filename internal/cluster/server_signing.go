package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// Routes for signing that only servers do (least privilege): the feed of
// public keys every node verifies sandbox tokens with, and the two calls a
// sandbox's owner makes to have a server sign for it.
const (
	PublicInternalSigningKeysPath       = "/v1/cluster/internal/signing-keys"
	PublicInternalSandboxTokenSignPath  = "/v1/cluster/internal/sandbox-tokens/sign"
	PublicInternalIdentityTokenSignPath = "/v1/cluster/internal/identity/sign"
	// PublicInternalGuestReleaseNoncePath and PublicInternalGuestReleasePath
	// are the two calls of a confidential guest's release (eng review D7,
	// D12, D13): a nonce for the guest to attest on, then its document, for
	// the sandbox's token sealed to the guest's own key.
	PublicInternalGuestReleaseNoncePath = "/v1/cluster/internal/identity/release-nonce"
	PublicInternalGuestReleasePath      = "/v1/cluster/internal/identity/release"
)

// SigningKeys is the feed: when the server keys took over, and the public
// sandbox token keys by id. Since is 0 while there is no server signing
// record: every node still signs and verifies with the server key ring.
type SigningKeys struct {
	SinceUnixNano int64             `json:"since_unix_nano"`
	TokenKeys     map[uint32][]byte `json:"token_keys,omitempty"`
	// OldTokensEndUnixNano is the record's (ServerSigning): once set, no
	// token signed the old way counts.
	OldTokensEndUnixNano int64 `json:"old_tokens_end_unix_nano,omitempty"`
}

// SandboxTokenSignRequest is a token's claims, as the sandbox's owner made
// them, for a server to check and sign. Claims is pkg/sandboxtoken.Claims
// in its JSON form.
type SandboxTokenSignRequest struct {
	Claims json.RawMessage `json:"claims"`
}

// SandboxTokenSignResponse is the signed token.
type SandboxTokenSignResponse struct {
	Token string `json:"token"`
	KeyID uint32 `json:"key_id"`
}

// IdentityTokenSignRequest names the sandbox a cloud-identity token is for.
// A server builds every claim itself from the sandbox's placement.
type IdentityTokenSignRequest struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id,omitempty"`
}

// GuestReleaseNonceRequest asks a server for the nonce a confidential
// guest attests on.
type GuestReleaseNonceRequest struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id,omitempty"`
}

// GuestReleaseNonceResponse is the nonce: a server made it and only a
// server can tell it is fresh.
type GuestReleaseNonceResponse struct {
	Nonce []byte `json:"nonce"`
}

// GuestReleaseRequest is a confidential guest's attestation: the NSM's
// answer (Document) on Nonce, with the guest's own public key in it.
type GuestReleaseRequest struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id,omitempty"`
	Nonce         []byte `json:"nonce"`
	Document      []byte `json:"document"`
}

// GuestReleaseResponse is the sandbox's token sealed to the guest's key
// (pkg/attestbox): the worker carries it and cannot read it. Claims are
// the token's, for the owner's audit record; they hold no secret.
type GuestReleaseResponse struct {
	Sealed []byte               `json:"sealed"`
	KeyID  string               `json:"key_id"`
	Claims cloudidentity.Claims `json:"claims"`
}

// IdentityTokenSignResponse is the signed token and its claims, which the
// owner records in its audit log. A remote cell's gateway also sends
// KeyEntry: the signing key's entry, signed by the gateways' root
// (pkg/signedkey, #2004), which the worker checks the token with. A
// server sends none.
type IdentityTokenSignResponse struct {
	Token    string               `json:"token"`
	KeyID    string               `json:"key_id"`
	Claims   cloudidentity.Claims `json:"claims"`
	KeyEntry []byte               `json:"key_entry,omitempty"`
}

// ServerSigningRecord is this server's copy of the record (fsm_server_signing.go).
func (c *Cluster) ServerSigningRecord() (ServerSigning, bool) {
	if c == nil || c.fsm == nil {
		return ServerSigning{}, false
	}
	return c.fsm.serverSigningRecord()
}

// ServerSigningGate is whether the leader may write the record, and why
// not; once it may, Waiting is for the operator to see.
type ServerSigningGate struct {
	// ActiveFV is the active cluster version's fv (0: never written).
	ActiveFV int
	// FirstWrite: the active version is its first write, which counted
	// only the servers (active_version.go).
	FirstWrite bool
	// Waiting names the live members that report a version below the one
	// servers sign from, or none at all (0: their meta is not seen).
	Waiting []string
	// RolesInCertificates is whether this server's certificate names its
	// role: in a cluster signed before roles, no peer can prove it is a
	// server, so servers never take over.
	RolesInCertificates bool
	// ServersAtVersion: every Raft server runs a build at the version
	// servers sign from, so each one applies the record. RolloutInFlight:
	// a rollout is under way, whose finalize moves the active version.
	ServersAtVersion bool
	RolloutInFlight  bool
	// Allowed and, when not, Reason.
	Allowed bool
	Reason  string
}

// Held reports whether the record waits on something only the operator
// can resolve: the active version allows it, or every server runs the
// build with no rollout to move the active version, and still the gate
// is shut (the gauge aerolvm_server_signing_held, its alert, and the
// leader's log).
func (g ServerSigningGate) Held() bool {
	return !g.Allowed && (g.ActiveFV >= serverSigningFSMOpsVersion || g.ServersAtVersion && !g.RolloutInFlight)
}

// ServerSigningGate reads the gate. The record is written once the active
// cluster version reaches serverSigningFSMOpsVersion: Raft-backed and
// forward-only, it moves there only when a rollout that brought every
// member is finalized, or once every live member reports it (no rollout),
// so every member verifies what servers sign. Gossip, each member's own
// word, does not hold it then; its laggards are listed (Waiting) and
// alerted on (membersBelowActive). The one exception is the active
// version's first write, which counts only the servers: then every live
// member must report the version too, or the operator starts it anyway
// (force; aerolvm upgrade signing start).
//
// Below the version, an upgrade with no rollout (install.sh, sandboxd
// upgrade node) moves the active version only once every live member
// reports the new build, so one member on an older build, or one that
// reports none, keeps it there. Once every Raft server runs the build,
// each applies the record, so the operator may start it anyway then too.
func (c *Cluster) ServerSigningGate(force bool) ServerSigningGate {
	var g ServerSigningGate
	if c == nil || c.fsm == nil {
		g.Reason = "no cluster"
		return g
	}
	g.ActiveFV = c.fsm.activeFVValue()
	if av, ok := c.fsm.activeVersionView(); ok {
		g.FirstWrite = av.FromFV == 0 && strings.TrimSpace(av.RolloutID) == ""
	}
	g.Waiting = c.membersBelow(serverSigningFSMOpsVersion)
	if g.ActiveFV < serverSigningFSMOpsVersion {
		g.ServersAtVersion = c.raftServersRunAtLeast(serverSigningFSMOpsVersion, "server signing") == nil
		r, _ := c.fsm.rolloutView()
		g.RolloutInFlight = !rolloutTerminal(r)
	}
	switch {
	case g.ActiveFV < serverSigningFSMOpsVersion && !g.ServersAtVersion:
		g.Reason = fmt.Sprintf("the active cluster version is %d and servers sign from %d: upgrade every server first", g.ActiveFV, serverSigningFSMOpsVersion)
	case g.ActiveFV < serverSigningFSMOpsVersion && g.RolloutInFlight && !force:
		g.Reason = fmt.Sprintf("the active cluster version is %d and servers sign from %d: finish the upgrade (aerolvm upgrade finalize)", g.ActiveFV, serverSigningFSMOpsVersion)
	case g.ActiveFV < serverSigningFSMOpsVersion && !force:
		g.Reason = fmt.Sprintf("the active cluster version is %d and servers sign from %d: it moves there once every live member runs the new build, and these report an older version, or none: %s; upgrade them, or start server signing anyway (aerolvm upgrade signing start)",
			g.ActiveFV, serverSigningFSMOpsVersion, strings.Join(g.Waiting, ", "))
	case g.FirstWrite && len(g.Waiting) > 0 && !force:
		g.Reason = fmt.Sprintf("these members report a version below %d, or none: %s; upgrade them, or start server signing anyway (aerolvm upgrade signing start)",
			serverSigningFSMOpsVersion, strings.Join(g.Waiting, ", "))
	default:
		// Last, as it reads every server's certificate.
		var why string
		if g.RolesInCertificates, why = c.serverCertsNameRole(); g.RolesInCertificates {
			g.Allowed = true
		} else {
			g.Reason = why
		}
	}
	return g
}

// ServerSigningAllowed reports whether the record may be written now.
func (c *Cluster) ServerSigningAllowed() bool {
	return c.ServerSigningGate(false).Allowed
}

// certNamesServerRole reports whether this node's certificate names the
// server role. A cluster with no TLS (tests) counts as one that does.
func (c *Cluster) certNamesServerRole() bool {
	if c == nil {
		return false
	}
	if c.selfCertRole != nil {
		return c.selfCertRole() == JoinRoleServer
	}
	return c.tls == nil || c.tls.SelfRole() == JoinRoleServer
}

// serverCertCheckEvery is how long a reading of the servers' certificates
// stands: the gate is read on every upkeep pass and gauge refresh until
// the record exists.
const serverCertCheckEvery = 30 * time.Second

// serverCertsNameRole reports whether every Raft server's certificate,
// this one's included, names the server role, and why not. A worker or
// gateway reads the feed only from a server that proves its role, and
// reads "servers do not sign" when every server it reaches proves none
// (FetchSigningKeys): with one Raft server whose certificate names no
// role, as part way through moving a cluster from before roles onto them
// (adopt, then each certificate's renewal gives it its role), such a
// server could be all a node reaches. So servers sign only once each one
// proves its role. Read by a TLS handshake with each server, as adopt
// reads keys (peerLeaf).
func (c *Cluster) serverCertsNameRole() (bool, string) {
	if !c.certNamesServerRole() {
		return false, "this server's certificate names no role, so no node can prove a server is one: tokens are signed as before"
	}
	if c.raft == nil || c.raft.raft == nil {
		return true, ""
	}
	cc := &c.serverCertCheck
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if !cc.at.IsZero() && time.Since(cc.at) < serverCertCheckEvery {
		return cc.ok, cc.why
	}
	cc.ok, cc.why = c.readServerCertRoles()
	cc.at = time.Now()
	return cc.ok, cc.why
}

func (c *Cluster) readServerCertRoles() (bool, string) {
	future := c.raft.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return false, fmt.Sprintf("the Raft configuration could not be read: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), joinDialTimeout)
	defer cancel()
	for _, srv := range future.Configuration().Servers {
		id := string(srv.ID)
		if id == c.nodeID {
			continue
		}
		role, err := c.peerCertRole(ctx, id)
		if err != nil {
			return false, fmt.Sprintf("server %s's certificate could not be read (%v): servers sign once every server's certificate names its role", id, err)
		}
		if role != JoinRoleServer {
			return false, fmt.Sprintf("server %s's certificate names %q, not the server role: servers sign once it does (a renewal gives a certificate its role) or the server leaves Raft", id, role)
		}
	}
	return true, ""
}

// peerCertRole is the role Raft server id's certificate names.
func (c *Cluster) peerCertRole(ctx context.Context, id string) (string, error) {
	m, ok := c.memberRecord(id)
	if !ok {
		return "", errors.New("not in this server's member view")
	}
	if c.peerCertRoleHook != nil {
		return c.peerCertRoleHook(m)
	}
	leaf, err := c.peerLeaf(ctx, m)
	if err != nil {
		return "", err
	}
	return ExtractPeerRole(leaf), nil
}

// membersBelow names the live members that report an fv below v, or none
// (0), sorted.
func (c *Cluster) membersBelow(v int) []string {
	if c == nil || c.gossip == nil {
		return nil
	}
	var out []string
	for _, m := range c.gossip.members() {
		if m.Alive && m.NodeID != c.nodeID && m.FSMOpsVersion < v {
			out = append(out, m.NodeID)
		}
	}
	sort.Strings(out)
	return out
}

// WriteServerSigning proposes a write of the record on this leader: the
// first write, or a reseal. Only the leader writes it; another server
// answers ErrNotLeader and the caller retries on its next pass.
func (c *Cluster) WriteServerSigning(ctx context.Context, w ServerSigningWrite, force bool) (ServerSigning, error) {
	if !c.IsLeader() {
		return ServerSigning{}, ErrNotLeader
	}
	if len(w.Expect) == 0 && !w.EndOldTokens {
		if g := c.ServerSigningGate(force); !g.Allowed {
			return ServerSigning{}, fmt.Errorf("%w: %s", ErrClusterVersion, g.Reason)
		}
	}
	payload, err := encodeCommand(command{Op: opPutServerSigning, StampUnixNano: time.Now().UnixNano(), ServerSigning: &w})
	if err != nil {
		return ServerSigning{}, err
	}
	res, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return ServerSigning{}, err
	}
	out, _ := res.(serverSigningApplyResult)
	return out.Record, nil
}

// The feed and the two sign calls go only to a peer whose certificate
// names the server role (ServerClientForPeer): the feed says which keys
// this node takes tokens signed with, so it is never read from a member
// that only says it is a server in gossip. In a cluster whose servers'
// certificates name no role (signed by cluster-sign-node.sh), no server
// proves it, and no server can sign either: the leader writes the record
// only once every Raft server's certificate names its role
// (Cluster.ServerSigningGate).
// So when every server answers with a certificate that names no role at
// all, the feed's answer is that there is no record, as on a server tier
// from before the feed, and tokens are signed as before. This node's own
// certificate does not decide it: a node joined with a role, in a cluster
// whose servers still hold certificates from before roles, reads the
// same, and one from before roles, among servers that prove theirs,
// follows them.

// doServerJSON is doControlPlaneJSON to the server-role members that prove
// it. A peer that does not, or cannot be reached, is skipped for the next:
// the handshake fails before the request is sent.
func (a *Agent) doServerJSON(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	members := a.controlPlaneMembers()
	if len(members) == 0 {
		a.logNoControlPlaneMembers(method, path, path)
		if a.link != nil {
			return fmt.Errorf("%w: no cell node in view", ErrOrchestratorUnreachable)
		}
		return errors.New("cluster agent: no live server-role control-plane members")
	}
	var firstErr error
	roleLess := true
	// reached is doControlPlaneBytes's rule: a remote-mode call that got
	// to no cell node at all is ErrOrchestratorUnreachable (a sandbox
	// token minted in a cut answers 503 orchestrator_unreachable, not a
	// 400); one that may have got there keeps its own error.
	reached := false
	for _, m := range members {
		err := a.tryServerMember(ctx, m, method, path, body, out)
		if err == nil {
			a.contact.record(time.Now())
			return nil
		}
		roleLess = roleLess && errors.Is(err, ErrPeerCertNamesNoRole)
		if firstErr == nil || errors.Is(firstErr, ErrPeerCertNotServer) {
			firstErr = err
		}
		if !neverReachedPeer(err) {
			reached = true
		}
		if errors.Is(err, ErrPeerCertNotServer) || isStatus(err, http.StatusServiceUnavailable) || errors.Is(err, ErrNotLeader) || neverReachedPeer(err) {
			continue
		}
		return err
	}
	if a.link != nil && !reached {
		return fmt.Errorf("%w: %w", ErrOrchestratorUnreachable, firstErr)
	}
	if roleLess {
		return fmt.Errorf("%w: %v", ErrServersNameNoRole, firstErr)
	}
	return firstErr
}

// ErrServersNameNoRole is a server-only call no server could take because
// every one answered with a certificate that names no role (doServerJSON).
var ErrServersNameNoRole = errors.New("cluster agent: every server's certificate names no role")

func (a *Agent) tryServerMember(ctx context.Context, m Member, method, path string, body []byte, out any) error {
	if a.internalClient == nil || strings.TrimSpace(m.InternalURL) == "" {
		return ErrPeerInternalURLRequired
	}
	client := a.serverClients.getWith(a.internalClient, m.NodeID, ServerClientForPeer)
	if client == nil || client == a.internalClient {
		return fmt.Errorf("%w: no pinned client for node:%s", ErrPeerCertNotServer, m.NodeID)
	}
	return a.doHTTPRequest(ctx, client, strings.TrimRight(m.InternalURL, "/")+path, method, body, out)
}

// FetchSigningKeys asks the server tier for the feed. A record from any
// server wins: one server's "no record" (Since 0, or a 404 from a build
// before the feed, such as a server that was down when the others
// switched and came back on its old build) never hides another's, so the
// servers are read until one reports it. The answer is "no record" only
// when no reachable server reports one and at least one answered so; or,
// for a server tier that cannot sign, when every server's certificate
// names no role (see above), unless one has ever proven its role to this
// node. A server that answers anything else (503, or a body that is not
// a feed) is passed over.
func (a *Agent) FetchSigningKeys(ctx context.Context) (SigningKeys, error) {
	members := a.controlPlaneMembers()
	if len(members) == 0 {
		a.logNoControlPlaneMembers(http.MethodGet, PublicInternalSigningKeysPath, PublicInternalSigningKeysPath)
		return SigningKeys{}, errors.New("cluster agent: no live server-role control-plane members")
	}
	var firstErr error
	noRecord, roleLess := false, true
	for _, m := range members {
		var out SigningKeys
		err := a.tryServerMember(ctx, m, http.MethodGet, PublicInternalSigningKeysPath, nil, &out)
		switch {
		case err == nil && out.SinceUnixNano > 0:
			a.contact.record(time.Now())
			a.serverProven.Store(true)
			return out, nil
		case err == nil:
			a.serverProven.Store(true)
			noRecord, roleLess = true, false
		case isStatus(err, http.StatusNotFound):
			noRecord, roleLess = true, false
		default:
			roleLess = roleLess && errors.Is(err, ErrPeerCertNamesNoRole)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if noRecord || roleLess && !a.serverProven.Load() {
		a.contact.record(time.Now())
		return SigningKeys{}, nil
	}
	if roleLess {
		return SigningKeys{}, fmt.Errorf("%w: and a server proved its role before: %v", ErrServersNameNoRole, firstErr)
	}
	return SigningKeys{}, firstErr
}

// SignSandboxToken has a server sign claims for a sandbox this node owns.
func (a *Agent) SignSandboxToken(ctx context.Context, req SandboxTokenSignRequest) (SandboxTokenSignResponse, error) {
	var out SandboxTokenSignResponse
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalSandboxTokenSignPath, req, &out)
	return out, err
}

// ErrIdentityRoleGone is a server's refusal to sign for a role tag no
// longer on the owner's allow list (410).
var ErrIdentityRoleGone = errors.New("cluster: the role tag is no longer allowed")

// GuestReleaseNonce has a server make the nonce a confidential guest of a
// sandbox this node owns attests on.
func (a *Agent) GuestReleaseNonce(ctx context.Context, req GuestReleaseNonceRequest) (GuestReleaseNonceResponse, error) {
	var out GuestReleaseNonceResponse
	req.SandboxID = strings.TrimSpace(req.SandboxID)
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalGuestReleaseNoncePath, req, &out)
	return out, err
}

// ReleaseGuestToken has a server check a confidential guest's attestation
// and release its sandbox's token, sealed to the guest's key.
func (a *Agent) ReleaseGuestToken(ctx context.Context, req GuestReleaseRequest) (GuestReleaseResponse, error) {
	var out GuestReleaseResponse
	req.SandboxID = strings.TrimSpace(req.SandboxID)
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalGuestReleasePath, req, &out)
	if isStatus(err, http.StatusGone) {
		return out, fmt.Errorf("%w: %v", ErrIdentityRoleGone, err)
	}
	return out, err
}

// SignIdentityToken has a server sign a cloud-identity token for a sandbox
// this node owns.
func (a *Agent) SignIdentityToken(ctx context.Context, req IdentityTokenSignRequest) (IdentityTokenSignResponse, error) {
	var out IdentityTokenSignResponse
	req.SandboxID = strings.TrimSpace(req.SandboxID)
	err := a.doServerJSON(ctx, http.MethodPost, PublicInternalIdentityTokenSignPath, req, &out)
	if isStatus(err, http.StatusGone) {
		return out, fmt.Errorf("%w: %v", ErrIdentityRoleGone, err)
	}
	return out, err
}
