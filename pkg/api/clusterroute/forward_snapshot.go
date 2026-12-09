package clusterroute

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
)

// WrapSnapshot routes a snapshot-by-id request to the node that holds the
// snapshot's image, serving it locally when this node holds it, there is no
// cluster, or no home entry is registered. A snapshot lives in per-node SQLite
// with no node column, so — unlike Wrap, which forwards by the sandbox owner —
// this forwards by the replicated snapshot name → node index (a snapshot
// outlives its source sandbox, so OwnerOf cannot answer for it).
//
// Each facade's snapshot id shape differs (Daytona's is the name; E2B's is a
// derived id), so the caller supplies a name resolver that maps its request to
// the snapshot's canonical name without a local store read. A resolver that
// returns "" (an id this node cannot map, e.g. a custom alias whose row is not
// local) falls through to local serving — the pre-index behaviour, no regression.
//
// Its refusals name no node (tenants never see node names); logger, when
// set, gets the node.
func WrapSnapshot(svc *service.Service, name func(*http.Request) string, write ErrorWriter, local http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			local.ServeHTTP(w, r)
			return
		}
		c := svc.Cluster()
		if c == nil {
			local.ServeHTTP(w, r)
			return
		}
		snapshotName := strings.TrimSpace(name(r))
		if snapshotName == "" {
			local.ServeHTTP(w, r)
			return
		}
		// Route by the OWNER-qualified home key: a snapshot name is unique per
		// owner, and keying the lookup by the caller's owner stops one tenant's
		// registration from redirecting another tenant's same-named snapshot
		// (#11). Operator/unscoped callers use the bare name (owner "").
		homeKey := cluster.SnapshotHomeKey(service.OwnerRefForCreate(r.Context()), snapshotName)
		node, ok, err := c.SnapshotHomeNode(r.Context(), homeKey)
		if err != nil {
			// The error can name a server's internal address: the log
			// gets it, the answer fixed words.
			if logger != nil {
				logger.Warn("cluster: snapshot home lookup failed", "error", err)
			}
			write(w, http.StatusServiceUnavailable, "cluster: snapshot home lookup failed; retry shortly")
			return
		}
		if !ok && !cluster.CaughtUp(c) {
			// No entry in a view still catching up after a restart is not
			// "no such snapshot": its registration may not be applied yet.
			WriteNotCaughtUp(w, write)
			return
		}
		if !ok || node == c.SelfNodeID() {
			// No entry (single-node, pre-index, or node gone) or we hold it:
			// serve locally. The local handler decides 404 vs a local row.
			local.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Cluster-Forwarded") == "1" {
			cluster.RecordOwnerForwardStale()
			write(w, http.StatusMisdirectedRequest, "cluster: forwarding loop detected")
			return
		}
		for _, m := range c.Members() {
			if m.NodeID != node {
				continue
			}
			if !m.Alive || (m.APIURL == "" && m.InternalURL == "") {
				service.RecordRouteMiss()
				if logger != nil {
					logger.Warn("cluster: the node holding a snapshot is unavailable", "node", node)
				}
				write(w, http.StatusServiceUnavailable, "cluster: the node holding this snapshot is unavailable")
				return
			}
			c.ForwardHTTP(cluster.Endpoint{NodeID: m.NodeID, InternalURL: m.InternalURL, APIURL: m.APIURL}, w, r)
			return
		}
		// The holding node left the cluster between the index read and the
		// member lookup: its snapshot went with it, so retrying changes nothing.
		if logger != nil {
			logger.Warn("cluster: the node holding a snapshot left the cluster", "node", node)
		}
		w.Header().Set("x-should-retry", "false")
		write(w, http.StatusServiceUnavailable, "cluster: the node holding this snapshot has left the cluster")
	})
}
