# Runbook: node calls as itself (`SandboxdNodeSelfCallRefused` and others)

In cluster mode every node holds a certificate the cluster signed. A node
uses it in two ways:

- **To forward a caller's request.** A user's call that lands on one node
  but belongs on another (the sandbox's owner, or the leader) goes on with
  a forward marker and the caller's own credential. The node that runs it
  checks the caller's rights, not the forwarding node's.
- **To call a few routes for itself.** No caller is behind these. Six
  are customer routes, and no other customer route takes a node's own
  call:

  | Route | Who calls it, and why |
  |---|---|
  | `GET /v1/cluster/members` | any node: who is in the cluster |
  | `GET /v1/cluster/leader` | any node: which server leads |
  | `GET /v1/capacity` | a server: each owner's free room |
  | `GET /v1/cluster/nodes/{id}` | any node: its own record |
  | `DELETE /v1/cluster/nodes/{id}` | a server: a node delete, sent on to the leader |
  | `DELETE /v1/cluster/members/{id}` | a node leaving; a server sending a member remove on to the leader |

  A node also calls the cluster's internal routes as itself. They are
  not customer routes: no user or admin token reaches them, and the rule
  skips them (their permission is `cluster.internal`). They are every
  route under `/v1/cluster/internal/...` and four under
  `/v1/cluster/nodes/{id}/`. Among them are seven commands a server sends
  to one node, which are also the only routes Aerol's cell may call on a
  remote cell's nodes:

  | Route | Who calls it, and why |
  |---|---|
  | `POST /v1/cluster/nodes/{id}/upgrade` | the leader: a rollout step on this node |
  | `GET /v1/cluster/nodes/{id}/upgrade` | the leader: this node's upgrade state |
  | `POST /v1/cluster/nodes/{id}/move` | the leader: an evacuate move on this node |
  | `POST /v1/cluster/nodes/{id}/restore-holds` | the leader: the admin's keep or delete of a copy this node holds after a restore |
  | `POST /v1/cluster/internal/upgrade-prepare` | a server: start this node's upgrade pre-step |
  | `GET /v1/cluster/internal/upgrade-prepare` | a server: this node's pre-step state |
  | `GET /v1/cluster/internal/audit-export` | a server: how far this node's audit export has got |

Every other customer route refuses a node's call that has no forward
marker: `403` with "may not make this call as itself" (#2015). Nothing on
the route runs. A single node has no node callers, so it refuses nothing
(only the [observe-mode alert](#observe-mode-left-on-sandboxdnodeselfcallsobserveon)
can fire there). The six are the rows marked `selfCall` in
`internal/routetable/routetable.go`, and the seven the rows marked
`command`. `TestNodeSelfCallsRunbookListsTheRows` in
`internal/routetable` fails when either table here differs from those
rows.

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
2. Read `aerolvm_cluster_node_unlisted_calls_total` for that node in
   Prometheus, over the time of the refusal (or look for a
   `SandboxdNodeUnlistedCallSent` alert then). Do not read only its
   `/debug/vars` now: the counter lives in the process, and a restart since
   the refusal set it back to zero.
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

This alert catches a node certificate used for the node's own calls only.
Someone who holds a node's certificate and also sends the forward headers
(`X-Cluster-Forwarded: 1` with `X-Cluster-Caller: node`) gets the node's
access: the rule skips every call with the forward marker, so this alert
never sees that call. Limiting that path is a later change (#2406). So a
quiet alert does not show that no certificate has leaked.

## Node call let through (`SandboxdNodeSelfCallObserved`)

The node runs with `SB_NODE_SELF_CALLS=observe` and let a node's own call
on `key` through. Under `enforce` it would be refused.

Find the calling node as in step 1 above. The log line reads `a node called
a route no node calls as itself; SB_NODE_SELF_CALLS=observe let it
through`. Then follow step 2. Go back to enforce only when this alert has
stayed quiet across the flows that needed observe.

## Observe mode left on (`SandboxdNodeSelfCallsObserveOn`)

The node has run with `SB_NODE_SELF_CALLS=observe` for an hour. In this
mode another node can call, as itself, any customer route its role allows,
not only the six on the list. The role checks still run. It is a short
fix-forward tool, not a setting to keep. Fix the release that needed it,
then go [back to enforce](#back-to-enforce).

On a single node (no cluster mode) this alert fires too. There observe
changes nothing, because no other node calls it, but the setting is still
on: take it out.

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
