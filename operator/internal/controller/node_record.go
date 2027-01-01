package controller

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aerol-ai/microvm/pkg/gossipwire"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// Every node gossips a record about itself (pkg/gossipwire), and gossip
// caps it at gossipwire.MaxSize bytes. Past that, peers get a cut-down
// copy: first without the node's display name and public host, then
// without its internal URL, which they forward requests over. A gateway's
// or worker's DNS name, <node>.<cluster>-gateways|workers.<namespace>.svc,
// is in its record twice (API URL and data-plane host), so its names fill
// most of it. Names whose gateway or worker record would not fit whole are
// refused when a cluster is created: by the webhook, and by the cluster
// controller while the cluster has no nodes yet. A cluster with nodes is
// never refused for its names, so an upgrade never stops on them.
//
// A server's name is in its record four times (API URL, data-plane host,
// Raft address and internal URL), so servers get a looser check: a
// whole-record check would refuse clusters that start today. Losing the
// first cut-down's fields costs a server nothing (the display name is the
// node ID again on Kubernetes, and servers take no ingress), but losing
// its internal URL stops other nodes forwarding to it. So server names are
// refused only when even the first cut-down copy does not fit.

// The values a node puts in its record that the cluster's spec does not
// fix, each at its largest, so names that pass fit on every node.
const (
	// recordPodIP: a gateway's or worker's internal URL is its pod's IPv4
	// address (nodeEnv). This is the longest one.
	recordPodIP = "255.255.255.255"
	// recordVersionRoom is the room kept for the build version: this many
	// characters (v10.10.10-rc.10 is 15), or the spec's version if longer,
	// so the record still fits after an upgrade.
	recordVersionRoom = 16
	// recordFSMOps keeps room for a three-digit FSM op set number (23
	// today).
	recordFSMOps = 999
	// recordArch: release images are built for amd64 and arm64, both five
	// characters.
	recordArch = "arm64"
	// recordJoinProxy: a join proxy token (pkg/joinproxy Token) is always
	// this long.
	recordJoinProxy = "r:0123456789abcdef"
)

// NodeRecord is the largest record a node named name sends from a pod in
// namespace: its addresses as Stamp and the setup script give them, and the
// largest values above for the rest. Host PAT scope and the restart notice
// are counted too: any node may send them. So is a server's CA key flag,
// unless an external CA signs. So are the link flags, where
// the cell's shape (addOrchestrator) makes a node send one: "lk" on a
// control-only cell's server, which serves the link, and "cl" on a remote
// cell's gateway, which holds it (internal/cluster gossip.go). Without
// them a name could pass here and still lose fields once its node is
// linked. A cell's shape cannot change after it starts, so a flat cell,
// whose nodes send neither, is measured without them. A server's internal
// URL and Raft address are its name; a gateway's or worker's internal URL
// is its pod IP, and it has no Raft address.
func NodeRecord(c *v1.AerolCluster, role, name, namespace string) gossipwire.NodeMeta {
	host := nodeDNS(name, roleService(role, c.Name), namespace)
	version := newNodeVersion(c)
	if len(version) < recordVersionRoom {
		version += strings.Repeat("x", recordVersionRoom-len(version))
	}
	m := gossipwire.NodeMeta{
		NodeID: name, NodeName: name, Role: sandboxdRole(role),
		APIURL: fmt.Sprintf("http://%s:%d", host, APIPort), DataPlaneHost: host,
		InternalURL: fmt.Sprintf("https://%s:%d", recordPodIP, InternalPort),
		PublicHost:  c.Spec.Edge.Domain, FSMOpsVersion: recordFSMOps, PATScope: "host",
		BuildVersion: version, Arch: recordArch, Restarting: true,
		CellLinked: role == v1.RoleGateway && remoteOrchestrator(c) != nil,
	}
	if role == v1.RoleServer {
		m.InternalURL = fmt.Sprintf("https://%s:%d", host, InternalPort)
		m.RaftAddr = fmt.Sprintf("%s:%d", host, RaftPort)
		m.LinkServer = controlOnly(c)
		// "ck" (#2473): a server that signs with the cluster's own CA says
		// whether it holds the key; false is the longer value. Under an
		// external CA no node sends it. It is the first field a cut drops,
		// so it never costs a server its internal URL.
		if !externalCA(c) {
			m.CAKeyHeld = new(bool)
		}
		// "jp" (#2785): any server behind trusted join proxies says which
		// listener it runs, in a token of fixed length. A cut trades only
		// the display name for it and drops it before any other field, so
		// it never moves the bound this check finds (joinProxyNamesTooLong
		// says when a server would lose it).
		m.JoinProxy = recordJoinProxy
	}
	return m
}

// RefuseLongNames says why a node of c would gossip a record over the
// limit, or "": a gateway or worker whose record would not fit whole, or a
// server whose first cut-down copy would not fit either. Workers run in
// workerNamespace (empty: beside the servers).
func RefuseLongNames(c *v1.AerolCluster, workerNamespace string) string {
	if workerNamespace == "" {
		workerNamespace = c.Namespace
	}
	// The last server's name is the longest: its index has the most digits.
	last := ServerName(c.Name, max(int(c.Spec.Servers.Count)-1, 0))
	rec := NodeRecord(c, v1.RoleServer, last, c.Namespace)
	if _, dropped := gossipwire.Fit(rec, gossipwire.MaxSize); slices.Contains(dropped, "internal_url") {
		return fmt.Sprintf("names too long: a server would gossip a %d-byte node record, and even its cut-down copy is over "+
			"the %d-byte limit, so other nodes would lose the internal URL they forward requests to it over. "+
			"Shorten the cluster name (%d characters) or namespace %s (%d)",
			len(gossipwire.Encode(rec)), gossipwire.MaxSize, len(c.Name), c.Namespace, len(c.Namespace))
	}
	suffix := strings.Repeat("x", nameSuffix)
	type node struct{ what, role, name, namespace, pool string }
	nodes := []node{{"a gateway", v1.RoleGateway, GatewayName(c.Name, suffix), c.Namespace, ""}}
	for _, p := range c.Spec.WorkerPools {
		nodes = append(nodes, node{"a worker in pool " + p.Name, v1.RoleWorker, WorkerName(c.Name, p.Name, suffix), workerNamespace, p.Name})
	}
	for _, n := range nodes {
		size := len(gossipwire.Encode(NodeRecord(c, n.role, n.name, n.namespace)))
		if size <= gossipwire.MaxSize {
			continue
		}
		names := []string{fmt.Sprintf("the cluster name (%d characters)", len(c.Name))}
		if n.pool != "" {
			names = append(names, fmt.Sprintf("the pool name (%d)", len(n.pool)))
		}
		names = append(names, fmt.Sprintf("namespace %s (%d)", n.namespace, len(n.namespace)))
		if d := c.Spec.Edge.Domain; d != "" {
			names = append(names, fmt.Sprintf("edge.domain (%d)", len(d)))
		}
		last := len(names) - 1
		return fmt.Sprintf("names too long: %s would gossip a %d-byte node record, over the %d-byte limit, and other nodes "+
			"would get a cut-down copy. Shorten %s or %s", n.what, size, gossipwire.MaxSize, strings.Join(names[:last], ", "), names[last])
	}
	return ""
}
