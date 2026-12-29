package nodejoin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Remote joins (plans/managed-sandbox-plane.md Phase 1 item 5). A BYOC
// gateway or worker (SB_CLUSTER_ORCHESTRATOR=remote) joins an orchestrator
// it reaches only over outbound 443, so the join differs in five ways:
//
//   - no dial-back: the orchestrator never dials this node, so no listener
//     is opened for it, and the join says "remote" (cluster.joinReach);
//   - the data plane's own gossip: its key (--gossip-key) and peers
//     (--peers), never the orchestrator's, which the answer leaves out;
//   - a gateway's orchestrator file, from the link endpoints the answer
//     names, unless the node already has one;
//   - the data plane's own data ring, wrapped, which the node already
//     has: the answer carries no key ring (Phase 4a), and the join writes
//     none, so it never replaces the node's;
//   - the wait ends when the orchestrator, through a gateway, lists this
//     node alive: the first link or gateway report is the remote node's
//     real admission.

// remoteJoin is one join's remote settings.
type remoteJoin struct {
	on        bool
	gossipKey string
	peers     []string
}

// orchestratorRemote reports whether the node's settings already say
// SB_CLUSTER_ORCHESTRATOR=remote (the installer or the chart wrote it).
func (e nodeEnv) orchestratorRemote() bool {
	return strings.EqualFold(e.get("SB_CLUSTER_ORCHESTRATOR"), "remote")
}

// remoteJoinFor reads o's remote settings against env. The remote-only
// flags are refused on a join to an orchestrator on this side: that join's
// answer carries the cluster's own gossip key and peers.
func remoteJoinFor(o JoinOptions, env nodeEnv) (remoteJoin, error) {
	rj := remoteJoin{on: o.Remote || env.orchestratorRemote(), gossipKey: strings.TrimSpace(o.GossipKey)}
	for _, p := range o.Peers {
		if p = strings.TrimSpace(p); p != "" {
			rj.peers = append(rj.peers, p)
		}
	}
	if !rj.on {
		if rj.gossipKey != "" || len(rj.peers) > 0 {
			return remoteJoin{}, errors.New("--gossip-key and --peers are for --remote joins: any other join takes the cluster's own gossip key and peers")
		}
		return rj, nil
	}
	if rj.gossipKey != "" {
		if err := checkGossipKey(rj.gossipKey); err != nil {
			return remoteJoin{}, err
		}
	}
	for _, p := range rj.peers {
		if host, port, err := net.SplitHostPort(p); err != nil || host == "" || port == "" {
			return remoteJoin{}, fmt.Errorf("--peers wants host:port, got %q", p)
		}
	}
	return rj, nil
}

// gossipKeyCheck: a remote data plane gossips under a key of its own,
// which the join answer never carries (Phase 4h keeps it on the
// customer's side), so the node must have it before it joins.
func (rj remoteJoin) gossipKeyCheck(env nodeEnv) Check {
	c := Check{Name: "gossip key", Status: StatusOK, Detail: "the data plane's own key, from --gossip-key"}
	if rj.gossipKey != "" {
		return c
	}
	if env.get("SB_GOSSIP_SECRET_KEY") != "" {
		c.Detail = "the data plane's own key, from SB_GOSSIP_SECRET_KEY"
		return c
	}
	c.Status, c.Detail = StatusFail, "a remote node's join answer carries no gossip key, and this node has none"
	c.Fix = "give --gossip-key: the same key on every node of this data plane (make one with: openssl rand -base64 32)"
	return c
}

// dataRingCheck: a remote node's join answer carries no key ring either
// (Phase 4a, D6). The data plane's data ring is wrapped by a key store the
// customer holds and made once on the customer's side, so the node must
// have it before it joins, as sandboxd's own boot check asks
// (config.checkDataRing). SB_CLUSTER_INSECURE_CREDENTIALS=true is that
// check's lab opt-out, and passes here too.
func dataRingCheck(env nodeEnv) Check {
	c := Check{Name: "data ring", Status: StatusOK}
	if strings.EqualFold(env.get("SB_CLUSTER_INSECURE_CREDENTIALS"), "true") {
		c.Detail = "not checked: SB_CLUSTER_INSECURE_CREDENTIALS=true (a lab only)"
		return c
	}
	wrapped := env.wrappedKeyPath()
	fix := "make the data ring once with the customer's key store settings: sandboxd key wrap --generate --seed; then give the same wrapped file to every gateway and worker, with SB_CREDENTIAL_KEY_CUSTODY=wrapped"
	if !strings.EqualFold(env.get("SB_CREDENTIAL_KEY_CUSTODY"), "wrapped") {
		c.Status, c.Detail, c.Fix = StatusFail, "a remote node's join answer carries no key ring, and this node's key is not wrapped (SB_CREDENTIAL_KEY_CUSTODY)", fix
		return c
	}
	// The file sandboxd will read, checked as its boot checks it, before
	// the single-use token is spent (Phase 4a review P3-1).
	_, err := secrets.CheckWrappedKeyFile(wrapped)
	switch {
	case errors.Is(err, os.ErrNotExist):
		c.Status, c.Detail, c.Fix = StatusFail, "a remote node's join answer carries no key ring, and this node has no wrapped data ring at "+wrapped, fix
	case err != nil:
		c.Status, c.Detail, c.Fix = StatusFail, "this node's wrapped data ring cannot be used: "+err.Error(), "copy the data ring made with sandboxd key wrap --generate --seed again, unchanged, as a regular file with mode 0600"
	default:
		c.Detail = "the data plane's own ring, wrapped by " + env.get("SB_SECRET_PROVIDER") + ", at " + wrapped
	}
	return c
}

// rolePinsCheck: a remote node starts only with role pins, or with the
// lab switch (config.checkRemoteRolePins), so the join checks it first:
// a node it set up would not start, after the single-use token is spent.
// A token join is never pinned, whatever sandboxd.env says: the cell that
// signs the node's certificate holds the CA, so pins on that node would
// pin the orchestrator's own CA, or refuse the node's own certificate. A
// join by certificate is in external-CA mode (it writes
// SB_CLUSTER_EXTERNAL_CA=true), so it needs only the pins file.
func rolePinsCheck(env nodeEnv, byCertificate bool) Check {
	c := Check{Name: "role pins", Status: StatusOK}
	const fix = "join by certificate from your own CA, with a pins file (sandboxd join --by-certificate, with SB_CLUSTER_CA_PINS_FILE in sandboxd.env); see the docs page cluster/security, \"Pin which CA signs which role\""
	// Read as sandboxd reads it (strconv.ParseBool), so the join and the
	// boot agree on "1" or "TRUE", and refuse the same bad values.
	const labKey = "SB_CLUSTER_INSECURE_NO_ROLE_PINS"
	lab := false
	if raw := strings.TrimSpace(env.get(labKey)); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			c.Status, c.Detail = StatusFail, fmt.Sprintf("%s must be true or false, got %q", labKey, raw)
			c.Fix = "set " + labKey + "=true in sandboxd.env for a lab on one machine, or remove it"
			return c
		}
		lab = v
	}
	pinsFile := env.get("SB_CLUSTER_CA_PINS_FILE")
	switch {
	case lab && pinsFile != "":
		c.Status, c.Detail = StatusFail, "SB_CLUSTER_CA_PINS_FILE and SB_CLUSTER_INSECURE_NO_ROLE_PINS are both set: use one"
		c.Fix = "remove SB_CLUSTER_INSECURE_NO_ROLE_PINS from sandboxd.env: the pins are what a real data plane runs with"
	case lab:
		c.Detail = "not checked: SB_CLUSTER_INSECURE_NO_ROLE_PINS=true (a lab on one machine only)"
	case !byCertificate && (pinsFile != "" || envTrue(env, "SB_CLUSTER_EXTERNAL_CA")):
		c.Status, c.Detail, c.Fix = StatusFail, "a join with a token is never pinned: the orchestrator signs this node's certificate with its own CA. Join by certificate from your own CA", fix
	case !byCertificate || pinsFile == "":
		c.Status, c.Detail, c.Fix = StatusFail, config.RemoteNeedsRolePinsMessage, fix
	default:
		c.Detail = "the data plane's CA is pinned, from " + pinsFile
	}
	return c
}

// envTrue reads a switch as sandboxd does (strconv.ParseBool); a bad value
// is off.
func envTrue(env nodeEnv, key string) bool {
	v, err := strconv.ParseBool(strings.TrimSpace(env.get(key)))
	return err == nil && v
}

// peersCheck: a remote worker reaches the cell only through a gateway
// of its data plane, and it finds the gateways through gossip, so it
// needs a peer to gossip with. A gateway may be the data plane's first
// node and start with none.
func (rj remoteJoin) peersCheck(nodeRole string, env nodeEnv) Check {
	c := Check{Name: "gossip peers", Status: StatusOK, Detail: "the data plane's own peers, from --peers"}
	switch {
	case len(rj.peers) > 0:
		return c
	case env.get("SB_BOOTSTRAP_PEERS") != "":
		c.Detail = "the data plane's own peers, from SB_BOOTSTRAP_PEERS"
		return c
	case cluster.CanServeIngressRole(nodeRole):
		c.Detail = "none: a gateway may be its data plane's first node"
		return c
	}
	c.Status, c.Detail = StatusFail, "a remote worker finds its data plane's gateways through gossip, and this node has no peer"
	c.Fix = "give --peers: the gossip host:port of a gateway or node of this data plane"
	return c
}

// remotePorts are the TCP ports a remote node listens on: its role's, and
// on a gateway the entry its workers dial (SB_CLUSTER_LINK_ENTRY_LISTEN).
func remotePorts(role string, env nodeEnv) []portSpec {
	out := rolePorts(role, false)
	if !cluster.CanServeIngressRole(role) {
		return out
	}
	_, port, err := net.SplitHostPort(env.getOr("SB_CLUSTER_LINK_ENTRY_LISTEN", config.DefaultLinkEntryListenAddr))
	if n, perr := strconv.Atoi(port); err == nil && perr == nil && n > 0 {
		out = append(out, portSpec{"link entry", n})
	}
	return out
}

// orchestratorFilePath is where a join writes a gateway's orchestrator
// file: next to cluster.env.
func (p Paths) orchestratorFilePath() string {
	return filepath.Join(filepath.Dir(p.ClusterEnv), "orchestrator.json")
}

// remoteSettings puts a remote node's settings in set. Its gossip key and
// peers are the data plane's: the answer's are empty, and no address of
// the join server is a gossip peer. A gateway that has no orchestrator
// file gets one from the answer's link endpoints.
func (j *Joiner) remoteSettings(jr *fileJournal, set *envSet, env nodeEnv, resp cluster.JoinResponse, nodeRole string, rj remoteJoin) error {
	set.set("SB_CLUSTER_ORCHESTRATOR", "remote")
	if rj.gossipKey != "" {
		set.set("SB_GOSSIP_SECRET_KEY", rj.gossipKey)
	}
	if len(rj.peers) > 0 {
		set.set("SB_BOOTSTRAP_PEERS", strings.Join(rj.peers, ","))
	}
	if !cluster.CanServeIngressRole(nodeRole) || env.get("SB_CLUSTER_ORCHESTRATOR_FILE") != "" {
		return nil
	}
	if len(resp.LinkEndpoints) == 0 {
		return errors.New("the orchestrator named no link endpoints (its SB_CLUSTER_LINK_ENDPOINTS), and this gateway has no SB_CLUSTER_ORCHESTRATOR_FILE: write that file and set it in sandboxd.env, then run join again")
	}
	f := config.OrchestratorFile{Endpoints: resp.LinkEndpoints}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if _, err := config.ParseOrchestratorFile(raw); err != nil {
		return fmt.Errorf("the link endpoints in the join answer: %w", err)
	}
	path := j.Paths.orchestratorFilePath()
	if err := jr.write(path, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	set.set("SB_CLUSTER_ORCHESTRATOR_FILE", path)
	return nil
}
