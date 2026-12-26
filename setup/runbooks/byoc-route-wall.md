# Runbook: BYOC data-route wall (`SandboxdOrchestratorCallRefused` and others)

In BYOC remote mode (`SB_CLUSTER_ORCHESTRATOR=remote`) the orchestrator cell
runs outside your network, and it must never reach sandbox data. Two rules
keep it out:

- **The wall.** A gateway or worker serves an orchestrator node only a short
  allow-list of commands: rollout steps, upgrade prepare, evacuate moves,
  audit-export status, and your admin's keep or delete of a sandbox the
  node holds after a restore (`aerolvm unplaced keep|delete`). Every other
  route answers `421` to it, whatever token the call carries. The node tells an orchestrator node by the role in the
  certificate it presented, never by a token or a header. The one route
  table is `internal/routetable/routetable.go`.
- **Own workers only.** A gateway or worker sends a user's call, a create or
  a peer read only to a worker its own gossip sees alive, at the address that
  gossip has. The cell's answer picks which worker; it never picks where the
  bytes go. The cell's operator token (PAT) works on your nodes only for a
  tool on the same host.

Every refusal is counted. With remote mode off none of these counters moves.

What the commands let the cell do to your sandboxes, at most: stop or
release one for a move (evacuate), and, after a restore, delete a copy
your node holds that the cell says is not placed there. The node acts on a
keep or delete only for its own open hold of that copy under the cell's
current id, reads the cell again before a delete, and writes its own log
line for every such call, refused ones too: `cluster: restore hold action
asked by the cell`, with the call id, the cell id, the sandbox, its copy,
the outcome and the admin the cell names. That line is your record of what
the cell asked, apart from the cell's action log.

## Orchestrator call refused (`SandboxdOrchestratorCallRefused`)

`aerolvm_cluster_orchestrator_calls_refused_total{key="orchestrator"}` rose:
a node with the server role (or any role but worker and gateway) called a
route the wall refuses. `key2` is the route. Nothing reached the route.

1. Read `key2`. A sandbox data route (toolbox, files, sessions, exec, logs,
   snapshots), create, audit reads or token admin is the case the wall
   exists for: treat it as a security incident and raise it with Aerol with
   the time and the route.
2. Any other route is most likely a cell flow that still calls a customer
   node directly. Report it to Aerol too: the fix is on the cell's side, and
   the wall stays.
3. Never turn remote mode off to stop the alert. That opens every route to
   the cell.

## Peer certificate without role (`SandboxdPeerCertificateWithoutRole`)

`aerolvm_cluster_orchestrator_calls_refused_total{key="no_role"}` rose: a
peer's certificate names no node role, so the wall treats it as it treats the
cell. It is most often one of your own nodes whose certificate came from an
external CA that left out the `aerolvm-role` URI. `key2` is the route.

1. Find the calling node in this node's log (`cluster:` lines near the alert
   time) or in your CA's issue records.
2. Reissue its certificate with the `aerolvm-role:worker` or
   `aerolvm-role:ingress` URI, and restart it.

## Remote forward refused (`SandboxdRemoteForwardRefused`)

`aerolvm_cluster_remote_forward_refusals_total{key="role"|"address"}` rose:
the orchestrator named an owner or a create target that is not a worker in
this network (`role`), or named a worker at an address that is not its own
(`address`). The gateway sent nothing and answered `502`. An honest cell
does not do this.

1. Read the log line `refused to send a call where the orchestrator pointed`
   on the node: it names the node id and the reason.
2. If the node id is an orchestrator node or a gateway, treat it as a
   security incident and raise it with Aerol.
3. `address` with one of your workers' ids can also mean that worker gossips
   a link address (`*.link.invalid`): check its `SB_CLUSTER_INTERNAL_LISTEN`
   and advertise settings.

## Remote forward to the orchestrator (`SandboxdRemoteForwardToCell`)

`aerolvm_cluster_remote_forward_refusals_total{key="cell_target"}` rose: the
orchestrator named one of its own nodes as a sandbox's owner or as a
create's target, the place where the sandbox's data would go. The gateway
sent nothing and answered `501` with the code `remote_mode_unsupported`. An
honest cell never does this: its nodes run no sandboxes. A server with
`SB_CLUSTER_LINK_LISTEN` does not start unless it also has
`SB_CLUSTER_SERVE_SANDBOX_ROUTES=false` and only the server role.

1. Read the log line `refused to send a call where the orchestrator pointed`
   with `reason=cell_target` on the node: it names the orchestrator node.
2. Treat it as a security incident and raise it with Aerol, with the time,
   the node id and the sandbox or create it was for.

## Remote forward worker unseen (`SandboxdRemoteForwardWorkerUnseen`)

`aerolvm_cluster_remote_forward_refusals_total{key="unknown"|"dead"}` keeps
rising: the orchestrator names workers that this gateway's own gossip does
not hold alive. Callers get `503` with `Retry-After`. A few during a worker
join or loss are normal.

1. Find the worker in the node's log line `refused to send a call where the
   orchestrator pointed`, and check that it is up.
2. A worker that is up but unseen is usually a gossip port blocked between
   it and the gateway (`SB_GOSSIP_BIND_ADDR`, port 7001 by default), or a
   worker in another network segment.

## Owner not placed (`SandboxdIngressOwnerUnplaced`)

`aerolvm_ingress_owner_unplaced_total` keeps rising on a gateway: preview
requests for a sandbox get `503` "sandbox is moving; retry", because the
sandbox's owner, a worker, has no usable address in this gateway's own
gossip. The worker is not in its view, is not a live worker there, or has
no address (no data-plane host and no API URL). A move or a worker
restart causes a few seconds of it.

1. List the workers as the cell sees them: `aerolvm get nodes`. Look for a
   worker that is not `Ready`.
2. For each worker, `aerolvm describe node <name>` shows its
   `Data plane host` and `API URL`. A worker with neither cannot get
   previews from any gateway: set one of them on it.
3. Check that this gateway sees each worker in its own gossip. A worker
   that is up and `Ready` in the cell but unseen by the gateway is usually
   a gossip port blocked between the two (`SB_GOSSIP_BIND_ADDR`, port 7001
   by default).

## A preview answers 421 on every try (no alert)

A preview URL answers `421` "misdirected request; reconnect" each time,
and `aerolvm_ingress_misdirected_total` rises on a gateway with each try.
A `421` asks the client to open a new connection, and the gateway sends
the new connection to the sandbox's worker. When the count rises with
each try, the new connections reach this gateway's own site again.

- `key="owned_elsewhere"`: the gateway's index says another node holds
  the sandbox.
- `key="not_held"`: a node with no index got a host it does not hold.

1. Check how the client reaches the gateway. A connection that arrives
   on the gateway pod's loopback, as one through `kubectl port-forward`
   does, always goes to the gateway's own site, never to a worker. Test
   from a pod in the cluster, at the gateway Service, instead.
2. Turn on debug logs on the gateway. sandboxd reads `SB_LOG_LEVEL`
   only when it starts.
   - On Kubernetes, set `worker.extraEnv.SB_LOG_LEVEL: debug` in the
     chart's values and upgrade. This one setting also reaches the
     servers and gateways. A pod reads it only when it is made, and the
     upgrade replaces no pod. So delete the gateway pods one at a time,
     each after the last one's replacement says `Serving`; the operator
     makes each again with debug on. Other pods keep their level until
     they are replaced.
   - On a host, put `SB_LOG_LEVEL=debug` in `/etc/sandboxd/sandboxd.env`
     and restart sandboxd.
   - On a managed build, see microvm-billing#34.

   Each `421` then logs `ingress host answered 421` with the host and the
   owner node the index gave. Check that the owner node the line names is
   alive in the gateway's own gossip (see the section above). At debug
   level, outside traffic gets one log line per `421`, so set the level
   back to `info` when you are done, the same way.

## Served only by the orchestrator (no alert)

A caller got `501` with the code `remote_mode_unsupported`, and
`aerolvm_cluster_remote_forward_refusals_total{key="cell"}` rose. The call
is one that only the orchestrator serves, and a node in remote mode never
sends a user's call or credential to the orchestrator. The node read and
sent nothing. The answer is final: SDKs do not retry a `501`.

These calls include changes to tokens, identity roles, team quotas, egress
profiles and warm pools; custom domains, and creates that use custom
domains, cloud identity or platform volumes; node drain, cordon and
upgrade; join tokens; evacuate; and removing a cluster member. Make them
on the orchestrator's own API instead.

This is not an alert, because a user can cause it with an ordinary call.
Find the call in the node's log: `refused a call that only the orchestrator
serves`, with the method and path.

A `501` can also come from the orchestrator naming one of its own nodes as a
sandbox's owner or a create's target. That one is counted under
`cell_target`, not `cell`, and pages: see `SandboxdRemoteForwardToCell`.

## Link relay refused (`SandboxdLinkRelayRefused`)

`aerolvm_cluster_link_relay_refusals_total{key="role"|"address"|"port"}` keeps
rising on a gateway: the orchestrator asked it to relay to a node that is not
a worker (`role`), to a worker with no usable internal address (`address`),
or to one whose internal port differs from the gateway's (`port`). The relay
reaches only workers, on the gateway's own internal port.

1. `role` for a while after a gateway restart is the orchestrator trying
   another gateway's session; it stops once the gateway relinks.
2. `address` or `port`: make every worker's internal listener use the same
   port as the gateways', at an address the gateways can reach.

## Sandbox route refused (`SandboxdSandboxRouteRefused`)

`aerolvm_api_sandbox_routes_refused_total` keeps rising on a server with
`SB_CLUSTER_SERVE_SANDBOX_ROUTES=false`: clients send sandbox calls to an
orchestrator node, which answers `421`.

1. Find what points at the server: a DNS name, a load balancer target group,
   or an SDK's base URL.
2. Point it at the gateways instead.

## Node change answered `404` (no alert)

The remote operator's enrollment credential may cordon, evacuate, mark as
gone, prepare or delete only a gateway or worker the orchestrator already
knows. A change to any other node ID answers `404`, and the operator reads
that as "not there" and goes on. A server ID answers `403`. A server that
has just restarted and not yet caught up with the cluster answers `503`
with `Retry-After` instead of `404`, because it may not know the node yet;
the operator retries. A server that is not the Raft leader and does not
know the node asks the leader before it answers `404`, because its own
copy can be a little behind. If it cannot reach the leader (an election,
a network split), it answers `503` with `Retry-After` and the operator
retries.

One case is expected. The operator cordons a worker it is taking away
before that worker has joined (a scale-down racing a new pod). The cordon
answers `404`, so no drain mark is written ahead of the join, and the
operator removes the worker as one that never joined. If the worker joins
in those few seconds, nothing stops it taking new sandboxes: it was never
cordoned. The decommission then goes on as for any joined worker, or, if
its pod is already going, the dead-owner failover takes what it holds. A
join token does not name the node it is for, so the orchestrator cannot
tell this worker from a made-up ID. Nothing needs fixing.

A `404` on a node that has joined is not expected: check
`aerolvm get nodes` on the orchestrator and the operator's log.

## Server join token refused (no alert)

On an orchestrator node that takes links (`SB_CLUSTER_LINK_LISTEN`), a
server join token answers `403` unless the call came straight to the
orchestrator with the admin token, a server's certificate, the
Kubernetes operator's own API token (`aerolvm-operator-...`), or a fleet
ticket for `cluster.server-join-token` that names this exact call
(`byoc-fleet-tickets.md`). A call over a link, a sign-in (SSO or another
identity provider), a Kubernetes user, a managed provider's caller and
every other API token are refused, an admin token for team `*` included.
A fleet ticket that asks for a worker or ingress token is refused too
("a fleet ticket makes a server join token only"): sign a new ticket for
a server token. Make server join tokens with the admin token on the
orchestrator itself, or with a ticket from the fleet manager.
