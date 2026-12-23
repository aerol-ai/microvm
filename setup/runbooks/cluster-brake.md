# Mass-death brake and liveness reports

This runbook covers the `sandboxd.cluster-brake` alerts. They come from
the leader's dead-owner loop (`internal/cluster/brake.go`,
`internal/cluster/liveness.go`).

When a node dies, the leader waits out the grace (`SB_DEAD_OWNER_GRACE`),
then moves the node's sandboxes. A `failover.policy="recreate"` sandbox
starts again on another node. The rest are orphaned, so their owners can
see them. The brake stops this when many nodes look dead at once, because
a cut network link looks the same as a dead fleet. Moving every sandbox
off a fleet that is only cut off costs more than waiting.

The brake holds a node's move when:

- more than a share of the workers died inside one window
  (`SB_CLUSTER_BRAKE_SHARE`, 50% by default, and
  `SB_CLUSTER_BRAKE_WINDOW`, 5 minutes or twice the grace). This is the
  share rule. It is on by default on a remote cell's orchestrator nodes
  (`SB_CLUSTER_LINK_LISTEN` set) and off on a flat cluster unless
  `SB_CLUSTER_BRAKE=true`. Workers with no sandboxes count too, for one
  window after they die. Nodes you deleted (`aerolvm delete node`) or
  called gone do not count.
- on a remote cell, the cluster cannot hear whether the node died: no
  gateway that saw it still reports. The brake always holds these, share
  rule or not.

It does not hold:

- a death the gateways confirm. The node's own link (its gateway session,
  or its capacity pushes) is gone, and a gateway that used to name the
  node now sends reports without it. That gateway must have reported
  without a gap for at least 30 seconds, so a gateway that just came back
  cannot confirm a death. That move goes ahead even while the brake
  holds.
- a node an operator deleted (`aerolvm delete node`) or called gone
  (`POST /v1/cluster/nodes/{id}/gone`).

Read the brake first, every time:

```bash
aerolvm brake            # GET /v1/cluster/brake on the leader
```

It shows whether the brake holds and why (`share` or `unheard`), the
workers the leader counts, the dead and unheard among them, the nodes it
holds, how many gateways report, and the last manual release.

## SandboxdClusterBrakeHeld

The brake has held for 5 minutes. The sandboxes on the held nodes are not
running anywhere else, so they are down until the nodes come back or you
release the brake.

1. Run `aerolvm brake` and read the reason.
   - `unheard`: the cell's gateways stopped reporting. Check the gateways
     and the link to them first (`aerolvm get nodes`, the gateways'
     `journalctl -u sandboxd`). When a gateway reports again, the leader
     judges each node afresh: live ones are kept, and deaths the gateways
     confirm move.
   - `share`: more than the share of workers died at once. Check whether
     they are really gone (the cloud console, the zone's status) or only
     cut off from the servers.
2. If the nodes will come back (a network cut, a zone that is
   recovering), wait. The brake frees itself once the leader's count has
   stayed under the share, with nothing unheard, for 30 seconds.
3. If the nodes are really gone, release the brake:

   ```bash
   aerolvm brake release --reason "zone eu-1a is lost; move its sandboxes"
   ```

   This needs an admin (`fleet.admin`); a node certificate is refused. The
   reason is required. It goes in the audit log (kind `cluster_brake`) and
   in the cell's action log. For one window the leader moves every held
   node. After the window the brake holds again if the deaths are still
   there, so a new cut is caught. A second release inside the window
   changes nothing.
4. If many sandboxes are recreated at once, watch capacity: the moves
   need room on the nodes that are left.

A leader change does not free the brake. The hold is in Raft, so the new
leader starts held, and frees it only after its own count has stayed
under the share for 30 seconds. A release is in Raft too, so it lasts its
whole window across a leader change.

While a server runs an older build (a rollout in progress), the leader
holds the brake in its memory only, and a release answers `409`: finish
the rollout first, or wait for the nodes.

## SandboxdClusterLivenessViewsDisagree

For 15 minutes the leader has seen a worker that the gateways' liveness
reports no longer name, while the worker's own capacity pushes still
reach the cell. The leader keeps the worker; it is not dead. But the
gateways' gossip cannot see it, so its sandboxes may not be reachable
through them.

1. Find the worker: `aerolvm get nodes` shows it alive. The gateways'
   logs show it leaving their gossip.
2. Check the network between the gateways and that worker (security
   groups, the gossip port, the worker's own firewall).
3. If the worker is broken, cordon and drain it (`aerolvm drain`).

## SandboxdClusterLivenessReportsRefused

Orchestrator nodes keep refusing the gateways' liveness reports. A
gateway sends only the changes, or only a hash, of a list the
orchestrator node does not hold. Each refusal makes the gateway send its
full list on the next sync, so the cell still works. But the two sides
keep failing to agree, and each sync costs a full list.

1. Check that gateways and orchestrator nodes run builds of one release
   (`aerolvm cluster-info`).
2. Look at `aerolvm_cluster_liveness_reports_total` by `key`: `full`,
   `same`, `changes` and `refused`. After an orchestrator node restarts,
   a few refusals are normal: each gateway's first short report is
   refused once.
3. If one orchestrator node refuses every report, restart it.

## Failover time on a remote cell

On a remote cell (BYOC), `SB_DEAD_OWNER_GRACE` defaults to 120 seconds,
not 30, and a worker's ownership lease (half the grace) is 60 seconds.
Both ends of the link take the longer values. The sandboxes of a worker
that dies start to move about 135 to 145 seconds later. This is worked
out from the settings below; it has not been measured on a live cell.

1. About 15 to 20 seconds until both views lose the worker and the
   leader marks it dead. Its last capacity push stops counting after 15
   seconds. The gateways' gossip drops it in a few seconds; it is left
   out of their next report (every 2 seconds) and stops counting 6
   seconds after the last report that named it. The leader checks every
   5 seconds.
2. The 120-second grace.
3. Up to one more 5-second tick of the leader's loop.

Set `SB_DEAD_OWNER_GRACE` to change step 2. A death the cell cannot hear
(no gateway reports) is not moved until it is heard or an admin releases
the brake.

## Metrics

| Metric | Meaning |
|---|---|
| `aerolvm_cluster_brake_held` | 1 on the leader while the brake holds; 0 everywhere else. |
| `aerolvm_cluster_brake_refusals_total{key}` | Nodes whose move the brake held, once per node per hold, by reason (`share`, `unheard`). |
| `aerolvm_cluster_brake_confirmed_total` | Gateway-confirmed deaths moved while the brake held. |
| `aerolvm_cluster_brake_releases_total` | Manual releases. |
| `aerolvm_cluster_liveness_reports_total{key}` | Liveness reports an orchestrator node took: `full`, `same`, `changes`, or `refused`. |
| `aerolvm_cluster_link_reports_sent_total{key}` | Reports a gateway sent: `full`, `same` or `changes`. |
| `aerolvm_cluster_liveness_views_disagree_total` | Checks that found a worker the gateways lost while its own link still reaches the cell. |
