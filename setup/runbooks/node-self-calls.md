# Runbook: node calls as itself (`SandboxdNodeSelfCallRefused` and others)

In cluster mode every node holds a certificate the cluster signed. A node
uses it in two ways:

- **To forward a caller's request.** A user's call that lands on one node
  but belongs on another (the sandbox's owner, or the leader) goes on with
  a forward marker and the caller's own credential. The node that runs it
  checks the caller's rights, not the forwarding node's.
- **To call a few routes for itself.** No caller is behind these. There
  are six, and only six:

  | Route | Who calls it, and why |
  |---|---|
  | `GET /v1/cluster/members` | any node: who is in the cluster |
  | `GET /v1/cluster/leader` | any node: which server leads |
  | `GET /v1/capacity` | a server: each owner's free room |
  | `GET /v1/cluster/nodes/{id}` | any node: its own record |
  | `DELETE /v1/cluster/nodes/{id}` | a server: a node delete, sent on to the leader |
  | `DELETE /v1/cluster/members/{id}` | a node leaving; a server sending a member remove on to the leader |

Every other customer route refuses a node's call that has no forward
marker: `403` with "may not make this call as itself" (#2015). Nothing on
the route runs. The cluster's internal routes (`/v1/cluster/internal/...`)
are not changed. A single node has no node callers, so none of this applies
there. The list is the rows marked `selfCall` in
`internal/routetable/routetable.go`.

The refusal happens after the route's own role check, so it only ever
narrows what a node could do before. Each node logs and counts what it
does:

| Metric | On | Means |
|---|---|---|
| `aerolvm_api_node_unforwarded_refused_total{key="<route>"}` | the node called | a node's own call on `<route>` was refused |
| `aerolvm_api_node_unforwarded_observed_total{key="<route>"}` | the node called | the same call let through, because of observe mode |
| `aerolvm_api_node_self_calls_observe` | every node | 1 when `SB_NODE_SELF_CALLS=observe`, else 0 |
| `aerolvm_cluster_node_unlisted_calls_total{key="<route>"}` | the calling node | this node sent a peer a call that peers refuse |

The calling node never stops its own call: it only counts and logs it. The
node it calls decides.

## Node call refused (`SandboxdNodeSelfCallRefused`)

A node called `key` with its own certificate and no caller behind it, and
the node that got the call refused it.

1. Find the refusing node's log line (at most one each 15 seconds, with a
   count of the lines it held back):

   ```
   refused a node's call to a route no node calls as itself node=node:<id> node_role=<role> route=<route> path=<path>
   ```

   `node` is the node that made the call.
2. Read `aerolvm_cluster_node_unlisted_calls_total` on that node (its
   `/debug/vars`, or the `SandboxdNodeUnlistedCallSent` alert):
   - **It counted the same route.** sandboxd's own code made the call. It is
     a bug in that release. If a feature is broken now, use
     [observe mode](#turn-on-observe-mode-fix-forward) as a short fix
     forward, and report the route.
   - **It counted nothing, and the node runs this release or a later one.**
     Something other than sandboxd's own peer client used that node's
     certificate. Treat it as a security incident: drain and remove the
     node (`aerolvm drain`, then `aerolvm delete node`), and find how its
     certificate left it. Do not turn on observe mode for this.
   - **The node runs an older release.** Older releases do not count. Check
     which feature the route belongs to and whether that release is meant
     to call it. Finish the upgrade; if a feature is broken until then, use
     observe mode.

## Node call let through (`SandboxdNodeSelfCallObserved`)

The node runs with `SB_NODE_SELF_CALLS=observe` and let a node's own call
on `key` through. Under `enforce` it would be refused.

Find the calling node as in step 1 above. The log line reads `a node called
a route no node calls as itself; SB_NODE_SELF_CALLS=observe let it
through`. Then follow step 2. Go back to enforce only when this alert has
stayed quiet across the flows that needed observe.

## Observe mode left on (`SandboxdNodeSelfCallsObserveOn`)

The node has run with `SB_NODE_SELF_CALLS=observe` for an hour. In this
mode every node can call every customer route as itself. It is a short
fix-forward tool, not a setting to keep. Fix the release that needed it,
then go [back to enforce](#back-to-enforce).

## Node sends a call peers refuse (`SandboxdNodeUnlistedCallSent`)

This node sent a peer a call on `key` as itself, which peers on this
release refuse. Peers on an older release still serve it, so the call
starts to fail when they upgrade.

It is a bug in the release. Report it with the route, the node's role and
the time. Before you upgrade the other nodes, check whether the feature
that sends the call matters to you now; if it does, plan observe mode for
the upgrade.

## Turn on observe mode (fix forward)

Observe mode counts and logs the calls it would refuse and lets them
through. Turn it on only on the nodes that refuse a call you need, and only
until the fixed release is out.

- **Hosts (systemd).** Add `SB_NODE_SELF_CALLS=observe` to
  `/etc/sandboxd/sandboxd.env` on each node, then restart sandboxd on it.
- **Kubernetes (Helm chart).** Set `worker.extraEnv.SB_NODE_SELF_CALLS:
  observe`. The chart passes this one to servers and gateways too.

On boot sandboxd logs a warning that names this runbook, and
`aerolvm_api_node_self_calls_observe` reads 1. `SandboxdNodeSelfCallObserved`
then fires for each call that enforce would refuse, so you can see what
still needs it.

## Back to enforce

Remove `SB_NODE_SELF_CALLS` (enforce is the default), or set it to
`enforce`, and restart the node. `aerolvm_api_node_self_calls_observe`
reads 0 and the boot warning is gone. Watch `SandboxdNodeSelfCallRefused`
for the next hour.
