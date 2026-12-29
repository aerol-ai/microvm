# Runbook: node calls as itself (`SandboxdNodeSelfCallRefused` and others)

In cluster mode every node holds a certificate the cluster signed. A node
uses it in three ways:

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
- **To send on a call a tool on the node made.** A worker or ingress node
  holds no admin token. Its `SB_PAT_TOKEN` is a token of its own, which
  works for tools on that machine only. No other node knows it, so when
  such a call must go to another node, the node sends it with its
  certificate and says it speaks for the call itself
  (`X-Cluster-Forwarded: 1` with `X-Cluster-Caller: node`). The node that
  gets it takes only the routes in the two tables above and these three,
  the SSH gateway's calls for a sandbox another node runs (#2406):

  | Route | Who calls it, and why |
  |---|---|
  | `GET /v1/sandboxes/{id}` | the SSH gateway: the sandbox's key, never with `include_env` |
  | `/v1/sandboxes/{id}/sessions` | the SSH gateway: the session it opens for the sandbox's key holder |
  | `/v1/sandboxes/{id}/sessions/{path...}` | the SSH gateway: that session's input and output |

  The sending node checks first and keeps any other such call. The tool
  gets `403` with "this node's own token works on this node only", and
  the name of the node to run it on. So `aerolvm` run on a worker or
  ingress node with that node's own token works only for the sandboxes
  that node runs. For the others, use the admin token or `aerolvm login`.

Every other customer route refuses a node's call that has no forward
marker: `403` with "may not make this call as itself" (#2015). Nothing on
the route runs. A single node has no node callers, so it refuses nothing
(only the [observe-mode alert](#observe-mode-left-on-sandboxdnodeselfcallsobserveon)
can fire there). The six are the rows marked `selfCall` in
`internal/routetable/routetable.go`, the seven the rows marked `command`,
and the three the rows marked `localTool`.
`TestNodeSelfCallsRunbookListsTheRows` in `internal/routetable` fails when
a table here differs from those rows.

The refusal happens after the route's own role check, so it only ever
narrows what a node could do before. Each node logs and counts what it
does:

| Metric | On | Means |
|---|---|---|
| `aerolvm_api_node_unforwarded_refused_total{key="<route>"}` | the node called | a node's own call on `<route>` was refused |
| `aerolvm_api_node_unforwarded_observed_total{key="<route>"}` | the node called | the same call let through, because of observe mode |
| `aerolvm_api_node_self_calls_observe` | every node | 1 when `SB_NODE_SELF_CALLS=observe`, else 0 |
| `aerolvm_cluster_node_unlisted_calls_total{key="<route>"}` | the calling node | this node sent a peer a call that peers refuse |
| `aerolvm_api_node_forward_refused_total{key="<route>"}` | the node called | a node's forward of a call its own tool made was refused on `<route>` |
| `aerolvm_api_node_forward_observed_total{key="<route>"}` | the node called | the same forward let through, because of observe mode |
| `aerolvm_cluster_local_tool_forward_refused_total{key="<route>"}` | the sending node | a tool on this node used its own token for a call on `<route>` that goes to another node; it was kept here |
| `aerolvm_cluster_local_tool_forward_observed_total{key="<route>"}` | the sending node | the same call sent on, because of observe mode |

For a node's own call, the calling node never stops it: it only counts
and logs it, and the node it calls decides. For a call a tool on the node
made, the sending node keeps it and answers the tool itself, and the node
it would go to refuses it too.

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
(`X-Cluster-Forwarded: 1` with `X-Cluster-Caller: node`) is refused by the
node-forward rule instead, on every route but the ones in the tables
above: [`SandboxdNodeForwardRefused`](#node-forward-refused-sandboxdnodeforwardrefused)
fires for that. On those routes the call gets the node's access, as the
node's own calls do. So a quiet alert does not show that no certificate
has leaked.

## Node call let through (`SandboxdNodeSelfCallObserved`)

The node runs with `SB_NODE_SELF_CALLS=observe` and let a node's own call
on `key` through. Under `enforce` it would be refused.

Find the calling node as in step 1 above. The log line reads `a node called
a route no node calls as itself; SB_NODE_SELF_CALLS=observe let it
through`. Then follow step 2. Go back to enforce only when this alert has
stayed quiet across the flows that needed observe.

## Node forward refused (`SandboxdNodeForwardRefused`)

A node sent `key` on, said it spoke for the call itself, and the node that
got it refused it: a node's own token works on that node only (#2406).
Nothing ran.

1. Find the refusing node's log line (at most one each 15 seconds):

   ```
   refused a node's forward of a call its own tool made: that token works on the node only node=node:<id> node_role=<role> route=<route> path=<path>
   ```

   `node` is the node that sent it. `node_role` is `server`: only a
   server's forward reaches this check. A worker's or gateway's forward is
   refused by its role first, with the node's usual 403, and is not
   counted here. So an older worker or gateway in a rolling upgrade never
   fires this alert.
2. Check the sending server. A server holds the admin token, so the tools
   on it send the admin token, not this marker, on every release.
   - **Its `/etc/sandboxd/cluster.env` has `SB_PAT_TOKEN_SHA256`, and its
     `SB_PAT_TOKEN` is not the admin token.** The server joined a cluster
     whose servers hold no admin token, or someone set the hash by hand,
     so its tools use a token of its own. A release from before this
     rule sends their calls on; this release keeps them on the server.
     Nothing ran. Give the server the admin token: set
     `SB_PAT_TOKEN` to it in `/etc/sandboxd/sandboxd.env`, remove
     `SB_PAT_TOKEN_SHA256`, and restart it. Then finish the upgrade.
   - **It holds the admin token.** Its tools never send this marker.
     Something other than sandboxd used that server's certificate. Treat
     it as a security incident, as in
     [step 2 of the node call alert](#node-call-refused-sandboxdnodeselfcallrefused).
     Do not turn on observe mode for this.

## Node forward let through (`SandboxdNodeForwardObserved`)

The node runs with `SB_NODE_SELF_CALLS=observe` and let a node's forward
of a call its own tool made on `key` through. Under `enforce` it would be
refused. Find the sending node as in step 1 above. The log line ends with
`SB_NODE_SELF_CALLS=observe let it through`. Then find the tool that made
the call: if it needs to run on another node's sandboxes, give it the
admin token or a login. Go back to enforce once this alert has stayed
quiet.

## A tool on a node gets "this node's own token works on this node only"

This is not an alert. A tool on a worker or ingress node used the node's
own `SB_PAT_TOKEN` (for example `aerolvm` run on that node), and the call
had to go to another node: the node that runs the sandbox, the server
that places a create, the servers for a token or a drain, or every node
for a list. The node kept the call and answered `403`, with the node to
run it on. `aerolvm_cluster_local_tool_forward_refused_total` counts it.
A list answers with this node's own items only.

Run the command on the node the answer names, or use the admin token or
`aerolvm login` from any machine. Observe mode lets these calls through
too, but it is not the fix: it is for a release bug, not for a tool that
needs another node.

## Observe mode left on (`SandboxdNodeSelfCallsObserveOn`)

The node has run with `SB_NODE_SELF_CALLS=observe` for an hour. In this
mode another node can call, as itself or for a tool on it, any customer
route its role allows, not only the ones in the tables above. The role checks still run. It is a short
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
through: a node's own calls, a node's forwards of its tools' calls, and,
on the sending node, those tools' calls. Turn it on only on the nodes that refuse a call you need, and only
until the fixed release is out.

- **Hosts (systemd).** Add `SB_NODE_SELF_CALLS=observe` to
  `/etc/sandboxd/sandboxd.env` on each node, then restart sandboxd on it.
- **Kubernetes (Helm chart).** Set `worker.extraEnv.SB_NODE_SELF_CALLS:
  observe`. The chart passes this one to servers and gateways too.

On boot sandboxd logs a warning that names this runbook, and
`aerolvm_api_node_self_calls_observe` reads 1. `SandboxdNodeSelfCallObserved`
and `SandboxdNodeForwardObserved` then fire for each call that enforce
would refuse, so you can see what still needs it.

## Back to enforce

Remove `SB_NODE_SELF_CALLS` (enforce is the default), or set it to
`enforce`, and restart the node. `aerolvm_api_node_self_calls_observe`
reads 0 and the boot warning is gone. Watch `SandboxdNodeSelfCallRefused`
and `SandboxdNodeForwardRefused` for the next hour.
