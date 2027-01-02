// Package gossipwire holds the record each cluster node gossips about
// itself, and the rule that cuts it down to fit memberlist's size limit.
// internal/cluster sends it; the Kubernetes operator builds the same record
// for the names it is about to give a node, and refuses names whose record
// would not fit. Both use this code, so the operator's answer is the one
// gossip gives.
package gossipwire

import (
	"encoding/json"
	"reflect"
	"strings"
)

// MaxSize is memberlist's MetaMaxSize, fixed at 512 bytes and not
// configurable. internal/cluster pins the two equal (a test), so the
// operator needs no memberlist import to check a record.
const MaxSize = 512

// NodeMeta is the per-node identity broadcast through memberlist. It must
// stay small: see MaxSize. Capacity used to live here but pushed the
// encoded blob past 512 bytes, which triggered the cut-down path (Fit) and
// stripped RaftAddr from peers' view, breaking voter auto-join entirely
// (internal/cluster voter_autojoin.go gates on peerRaftAddr != ""). Capacity
// now travels as authenticated /v1/capacity heartbeats into
// capacityLeaseCache; placement rejects worker candidates without a fresh
// heartbeat.
type NodeMeta struct {
	NodeID string `json:"node_id"`
	// NodeName is the operator-friendly label (SB_NODE_NAME). Empty for
	// peers running pre-NodeName builds; consumers fall back to NodeID for
	// display.
	NodeName      string `json:"node_name,omitempty"`
	APIURL        string `json:"api_url"`
	DataPlaneHost string `json:"data_plane_host,omitempty"`
	RaftAddr      string `json:"raft_addr,omitempty"`
	// InternalURL is this node's required cluster-internal mTLS endpoint.
	InternalURL string `json:"internal_url,omitempty"`
	// Role is the gossiped SB_NODE_ROLE — the leader's voter-promotion code
	// uses this to decline to AddVoter a peer that announced itself as
	// worker/ingress. Empty (older builds) is treated as "mixed" to preserve
	// rolling-upgrade compatibility.
	Role string `json:"role,omitempty"`
	// PublicHost is the operator-configured public address users point DNS at
	// — SB_INGRESS_ADVERTISE_HOST in cluster mode, SB_PUBLIC_HOST single-node
	// (see config.EffectivePublicHost). Aggregated across live ingress nodes
	// by Cluster.IngressTargets so the DNS-helper API can return the actual
	// CNAME / A targets without separate operator config. Empty for peers
	// running pre-PublicHost builds or with no public host set (IP-mode
	// deployments where custom domains are disabled anyway).
	PublicHost string `json:"public_host,omitempty"`
	// FSMOpsVersion is the FSM op set this build applies (fsmOpsVersion). A
	// missing field, an older build, reads as 0. Leaders gate writes that
	// need newer ops on every Raft server reporting it (D19), so it rides
	// every cut-down copy that keeps RaftAddr: dropping it would block those
	// writes, never allow them early.
	FSMOpsVersion int `json:"fv,omitempty"`
	// PATScope is the gossiped SB_PAT_SCOPE: "host", or empty for the
	// default "any". Empty is omitted, so a default node's meta is byte for
	// byte what it was. Peers compare it with their own for the
	// aerolvm_pat_scope_drift gauge; it grants nothing, since an owner under
	// host scope checks each forwarded PAT's origin itself.
	PATScope string `json:"ps,omitempty"`
	// BuildVersion is this node's sandboxd build (internal/version), so
	// `aerolvm get nodes` can show every node's version without asking each
	// one (plans/kubectl-style-cluster-ops.md §6.5). Display only in this
	// release: nothing gates on it. A short key, because the 512-byte cap
	// is shared with fields that carry Raft identity; an older peer sends
	// none and reads as "". It rides only the first three cut-down copies
	// (the first is the whole record without "ck"), so a meta near the cap
	// loses the version before it loses RaftAddr.
	BuildVersion string `json:"bv,omitempty"`
	// Arch is this node's CPU type (GOARCH: "amd64", "arm64"), so a rollout
	// knows which release files each node needs, a down node's included,
	// and servers cache every type the fleet runs (§6.3, Codex eng finding
	// 6). It rides the same copies as bv; an older peer sends none.
	Arch string `json:"ar,omitempty"`
	// Restarting is set on SIGTERM, just before the node leaves (C8): it
	// is going down to come back, so peers wait the restart window
	// (SB_CLUSTER_RESTART_WINDOW) before moving its sandboxes, and
	// placement sends it nothing new meanwhile. It rides the same copies
	// as bv; a peer that never sees it treats the leave as before,
	// which only fails over sooner. Omitted while false, so a running
	// node's meta is byte for byte what it was.
	Restarting bool `json:"rs,omitempty"`
	// CellLinked is set on a remote-mode gateway (SB_CLUSTER_ORCHESTRATOR=
	// remote) while it holds a link to its control cell. A gateway whose
	// own link has been down past SB_READY_LEADER_GRACE while another
	// gateway says "cl" is not ready, so the load balancer stops sending
	// it calls it could only answer 503 (plans/managed-sandbox-plane.md
	// Phase 3 item 4). Omitted while false: flat nodes, workers, cell
	// nodes and every node on an older build never set it, so none of
	// them ever counts as a linked peer. It rides the same copies as rs.
	CellLinked bool `json:"cl,omitempty"`
	// LinkServer says this server serves the BYOC link (SB_CLUSTER_LINK_LISTEN):
	// the cell is a remote one. A server without it cannot hear the data
	// plane, so on a remote cell it holds every death it cannot hear and
	// peers raise a condition (aerolvm_cluster_link_servers_missing). It
	// rides the same copies as rs; omitted while false, so a flat
	// node's meta is byte for byte what it was.
	LinkServer bool `json:"lk,omitempty"`
	// CAKeyHeld says whether this server holds the cluster CA key, which
	// signs every join and certificate renewal (#2473). A server that
	// joined the old CSR way never got it, so on such a cluster the seed
	// can be the only holder, and losing it stops joins and renewals.
	// True or false on a server that signs with the cluster's own CA; nil,
	// so omitted, on a gateway or worker, in external-CA mode and on an
	// older build. `aerolvm describe node` shows it; nothing gates on it.
	// It goes first: the first cut-down copy is the whole record without
	// it, so a record that fit before this field is sent as it was.
	CAKeyHeld *bool `json:"ck,omitempty"`
	// JoinProxy is the join listener this server runs behind trusted
	// proxies (#2785): joinproxy.Token of its ranges and mode, such as
	// "r:ef0c6a94f7e3c89b". Empty, so omitted, with no trusted range, on
	// a gateway or worker, and on a build without the listener's PROXY
	// layer, so every such record is byte for byte what it was. The
	// Kubernetes operator reads it through the members API: it turns on
	// the link routers' PROXY header only once every server reports one
	// (status.joinProxy). A record that must shrink keeps it over the
	// display name (node_name), never over public_host, which peers read
	// (a mixed node serves ingress and may run the join listener), and
	// loses it before any field the cut without it would have kept: so it
	// costs a record at most its display name. The operator says
	// NamesTooLong for a server whose record would lose it, and never
	// takes the routers' header away from servers that run required
	// because one of them lost it.
	JoinProxy string `json:"jp,omitempty"`
}

// cutDowns are the smaller copies Fit tries, in order. A truncated record
// is worse than a small one, because peers cannot decode partial JSON, so
// whole fields go: display and convenience fields first, Raft identity
// last. PublicHost goes first: the DNS-helper feature degrades cleanly
// (the node just doesn't show up as a target), whereas Raft or identity
// loss breaks voter join and cross-node routing. PATScope rides the first
// three copies: dropping it only raises a false drift alert, never widens
// access. CAKeyHeld rides none: the first copy is the record without it,
// so adding it moved no record that fit before onto a smaller copy.
// JoinProxy rides the first copy, then one that trades node_name for it;
// then one keeps node_name without it, one keeps everything else without
// either, and none after carries it: so a record that fit before it
// keeps every field but node_name (and "ck"), public_host and the
// internal URL included, and keeps node_name where the room allows.
func cutDowns(m NodeMeta) []NodeMeta {
	whole := m
	whole.CAKeyHeld = nil
	copies := []NodeMeta{whole}
	if m.JoinProxy != "" {
		keep := whole
		keep.NodeName = ""
		named := whole
		named.JoinProxy = ""
		without := keep
		without.JoinProxy = ""
		copies = append(copies, keep, named, without)
	}
	return append(copies,
		NodeMeta{NodeID: m.NodeID, APIURL: m.APIURL, DataPlaneHost: m.DataPlaneHost, RaftAddr: m.RaftAddr, InternalURL: m.InternalURL, Role: m.Role, FSMOpsVersion: m.FSMOpsVersion, PATScope: m.PATScope, BuildVersion: m.BuildVersion, Arch: m.Arch, Restarting: m.Restarting, CellLinked: m.CellLinked, LinkServer: m.LinkServer},
		NodeMeta{NodeID: m.NodeID, APIURL: m.APIURL, DataPlaneHost: m.DataPlaneHost, RaftAddr: m.RaftAddr, Role: m.Role, FSMOpsVersion: m.FSMOpsVersion, PATScope: m.PATScope, BuildVersion: m.BuildVersion, Arch: m.Arch, Restarting: m.Restarting, CellLinked: m.CellLinked, LinkServer: m.LinkServer},
		NodeMeta{NodeID: m.NodeID, APIURL: m.APIURL, RaftAddr: m.RaftAddr, Role: m.Role, FSMOpsVersion: m.FSMOpsVersion},
		NodeMeta{NodeID: m.NodeID, RaftAddr: m.RaftAddr, Role: m.Role, FSMOpsVersion: m.FSMOpsVersion},
		NodeMeta{NodeID: m.NodeID, RaftAddr: m.RaftAddr, FSMOpsVersion: m.FSMOpsVersion},
		NodeMeta{NodeID: m.NodeID},
	)
}

// Encode is the record as peers get it whole.
func Encode(m NodeMeta) []byte {
	// Only strings, an int, bools and a *bool: Marshal cannot fail.
	b, _ := json.Marshal(m)
	return b
}

// Fit is the record as peers get it under limit: whole when it fits, else
// the first cut-down copy that does, else "{}". dropped names, by JSON key,
// the fields peers then miss.
func Fit(m NodeMeta, limit int) (enc []byte, dropped []string) {
	if full := Encode(m); len(full) <= limit {
		return full, nil
	}
	for _, c := range cutDowns(m) {
		if enc := Encode(c); len(enc) <= limit {
			return enc, Dropped(m, c)
		}
	}
	return []byte("{}"), Dropped(m, NodeMeta{})
}

// Dropped names, by JSON key, the fields set in full and empty in kept.
func Dropped(full, kept NodeMeta) []string {
	fv, kv := reflect.ValueOf(full), reflect.ValueOf(kept)
	var out []string
	for i := range fv.NumField() {
		if !fv.Field(i).IsZero() && kv.Field(i).IsZero() {
			key, _, _ := strings.Cut(fv.Type().Field(i).Tag.Get("json"), ",")
			out = append(out, key)
		}
	}
	return out
}
