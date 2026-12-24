# Runbook: BYOC data-route wall (`SandboxdOrchestratorCallRefused` and others)

In BYOC remote mode (`SB_CLUSTER_ORCHESTRATOR=remote`) the orchestrator cell
runs outside your network, and it must never reach sandbox data. Two rules
keep it out:

- **The wall.** A gateway or worker serves an orchestrator node only a short
  allow-list of commands: rollout steps, upgrade prepare, evacuate moves and
  audit-export status. Every other route answers `421` to it, whatever token
  the call carries. The node tells an orchestrator node by the role in the
  certificate it presented, never by a token or a header. The one route
  table is `internal/routetable/routetable.go`.
- **Own workers only.** A gateway or worker sends a user's call, a create or
  a peer read only to a worker its own gossip sees alive, at the address that
  gossip has. The cell's answer picks which worker; it never picks where the
  bytes go. The cell's operator token (PAT) works on your nodes only for a
  tool on the same host.

Every refusal is counted. With remote mode off none of these counters moves.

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
