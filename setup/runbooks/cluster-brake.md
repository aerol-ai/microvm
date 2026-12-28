# Mass-death brake and liveness reports

This runbook covers the `sandboxd.cluster-brake` alerts. They come from
the leader's dead-owner loop (`internal/cluster/brake.go`,
`internal/cluster/liveness.go`). The Helm chart carries the same alerts
(`charts/aerolvm/monitoring/rules.yaml`). Each alert has an
`aerolvm_cluster` label, so one Prometheus can watch many cells.

When a node dies, the leader waits out the grace (`SB_DEAD_OWNER_GRACE`),
then moves the node's sandboxes. A `failover.policy="recreate"` sandbox
starts again on another node. The rest are orphaned, so their owners can
see them. A sandbox must never run on two nodes at once. A cut network
link looks the same as a dead fleet, so the leader moves a node's
sandboxes only when it has proof that the node died.

## The rule

The default is to hold. On a remote cell (BYOC), a node is moved only on
proof of death. There are two kinds of proof:

- **The gateways.** Every gateway that named the node in the last 5
  minutes still reports, has reported with no gap for at least 30
  seconds, and no longer names it. A gateway that reconnects, or sends a
  list that is empty or leaves itself out, starts its 30 seconds again.
  So does a gateway whose list drops more than half of the other nodes
  it named, all at once: from one gateway, that looks the same as the
  gateway losing its view. So a cell whose gateway reports its only
  worker gone waits 30 s before the cluster acts.
  One gateway that named the node and went quiet is enough to hold it.
  So when a zone is cut off, a gateway on the other side of the cut
  cannot move the cut-off nodes alone. A gateway you deleted or called
  gone no longer counts. A node that is both a worker and a gateway is
  no witness for itself: when it dies, the other gateways decide.
- **An operator.** You deleted the node (`aerolvm delete node`) or called
  it gone (`POST /v1/cluster/nodes/{id}/gone`). On Kubernetes, the AerolVM
  operator does both for you, with the cell's enrollment credential, but
  only on what Kubernetes shows: it calls a node gone when its Kubernetes
  Node or its pod is gone, and deletes a node it is removing (a
  decommission or a scale-down) or one whose pod is gone. A node the cell
  only lost the link to is never one of them. The brake never holds such
  a node. Its sandboxes move once the grace is over (for a gone node,
  once its own lease is over, and never while gossip sees it alive).

The gateways' proof wins over the node's own link. A node the gateways
lost is dead even while its capacity pushes still reach the cell. It
can no longer renew its ownership lease, so it stops its own sandboxes
when the lease ends, and the leader moves them after the grace. The
check that lets a node renew its lease reads the same verdict as the
leader, so the two always agree.

Otherwise, a node whose own link is up is alive. A node whose own link
is down (no gateway session and no capacity pushes), with no proof, is
**unheard**:

- no gateway ever named it, or a gateway that named it went quiet;
- the leader has heard the cell's gateways for less than 5 minutes (it
  just started, or its link to the gateways just came back). Every
  server hears the reports, so a follower that becomes leader has them.
  A leader confirms nothing until it has a whole window of reports;
- the leader forgot the node: a gateway stops naming a node, and an hour
  later the leader drops it. Losing that memory is not proof of death.

A gateway that names the node keeps it alive, even if the node's own link
is down. That is the **gateway veto**. The node is not moved. If the
gateway is wrong, the `SandboxdClusterGatewayVeto` alert fires after 10
minutes.

On top of that, the share rule holds deaths that are not confirmed when
more than a share of the workers died inside one window
(`SB_CLUSTER_BRAKE_SHARE`, 50% by default, and `SB_CLUSTER_BRAKE_WINDOW`,
5 minutes or twice the grace). It is on by default on a remote cell and
off on a flat cluster unless `SB_CLUSTER_BRAKE=true`. Workers with no
sandboxes count too, for one window after they die. Nodes you deleted or
called gone do not count. A flat cluster with the brake off fails over as
before.

The leader, the brake count, the held nodes, `aerolvm brake` and the
gauges all read one verdict for each node, so they always agree.

Read the brake first, every time:

```bash
aerolvm brake            # GET /v1/cluster/brake on the leader
```

It shows whether the brake holds and why (`share` or `unheard`), the
workers the leader counts, the dead and unheard among them, each node it
holds and since when, how many gateways report, the grace the leader
uses, and the last manual release. That grace is the least a node waits.
A held node that told the cell a longer ownership lease waits twice that
lease, and shows its own grace next to its name.

## SandboxdClusterBrakeHeld

The leader has held the failover of at least one node for 5 minutes. The
sandboxes on those nodes are not running anywhere else, so they are down
until the nodes come back or a person decides.

1. Run `aerolvm brake` and read each held node's reason.
   - `unheard`: the cell cannot prove the node died. Check the gateways
     and the link to them first (`aerolvm get nodes`, the gateways'
     `journalctl -u sandboxd`). When the gateways report again, the
     leader judges each node afresh.
   - `share`: more than the share of workers died at once. Check whether
     they are really gone (the cloud console, the zone's status) or only
     cut off from the servers.
2. If the nodes will come back (a network cut, a zone that is
   recovering), wait. The brake frees itself once the leader's count has
   stayed under the share, with nothing unheard, for 30 seconds.
3. If a node is really gone, the best fix is to delete it:

   ```bash
   aerolvm delete node <id> --force
   ```

   That is proof of death. The brake lets the node go, so its sandboxes
   move at the leader's next check, and the node can never come back
   with them.
4. If many nodes are gone and you cannot delete them one by one yet,
   release the brake:

   ```bash
   aerolvm brake release --reason "zone eu-1a is lost; move its sandboxes"
   ```

   The command reads the held nodes, prints them, and releases only
   those. To release exactly the nodes you looked at, name them:
   `--nodes w-1,w-2`, as `aerolvm brake` showed them. If the brake holds
   other nodes when the release lands (the cut grew), nothing is released:
   the command exits 1 and says which nodes are held now (`409`). Look
   again, then release again.

   This releases **the nodes held at that moment, by ID**. The release
   records them. Any node cut off after it is held again at once, so a
   second, unrelated cut is never moved by your release. A release frees
   only the cut it was for: a released node that is heard again and then
   cut off again is held again too. When the brake frees itself, every
   release ends. Run `aerolvm brake` again and release again if you mean
   the new cut too.

   A release needs a named person: an API token (`avm_...`) or single
   sign-on, with `fleet.admin`, or on a remote cell Aerol's fleet manager
   with a fleet ticket for `cluster.brake-release` (D23), which names one
   person at Aerol. A ticket binds the request body, so a release that
   names the held nodes it saw (`expect` in the body) frees only those.
   The shared operator token and node or server certificates are
   refused (`403`). The reason is required. Both
   go in the audit log (kind `cluster_brake`) and in the cell's action
   log. For one window the leader moves the released nodes. Releasing the
   same nodes again inside the window changes nothing and writes no
   second record. If leadership moves while you release, the call answers
   `503`; run it again.
5. If many sandboxes are recreated at once, watch capacity: the moves
   need room on the nodes that are left.

A leader change does not free the brake. The hold is in Raft, so the new
leader starts held, and frees it only after it has watched the cell for a
whole window and its own count has stayed under the share for 30 seconds.
A release is in Raft too, so it lasts its whole window across a leader
change. A release written by a leader whose clock ran far ahead frees
nothing on a server with the right clock.

While a server runs an older build (a rollout in progress), the leader
holds the brake in its memory only, and a release answers `409`: finish
the rollout first, or wait for the nodes.

**Scaling in.** To remove workers from a remote cell, delete them
(`aerolvm drain`, then `aerolvm delete node`). Workers that just stop
count as dead for one window. If more than the share stop at once, the
brake holds for about 5.5 minutes. Nothing is moved by mistake (idle
workers own nothing), but a death the cell has not confirmed in that time
is held too.

## SandboxdClusterNodeUnheardTooLong

A node has been unheard for more than 15 minutes. Its own link is down,
and no gateway proves it died. Its sandboxes are held, and they are down.
The leader never moves it on its own.

1. Run `aerolvm brake` to find the node and its `since`.
2. Find out whether it still runs. Check the machine in the cloud
   console, and the gateways that used to name it.
3. If it is gone for good, delete it (`aerolvm delete node <id> --force`).
   If its site is only cut off, fix the link; the node is kept.

A cell with one gateway is the common case: when that gateway's site is
cut off (or the gateway itself dies), every node behind it is unheard.
The cell cannot tell a dead site from a cut one, so it waits for you.

## SandboxdClusterGatewayVeto

For 10 minutes a gateway has named a worker alive while the worker's own
link to the cell is down. The gateway's word keeps the worker: it is not
moved. If the gateway is right, the worker runs but cannot reach the
servers. If the gateway is wrong (its gossip is stale), the worker's
sandboxes are down with nothing else to say so.

1. `aerolvm get nodes`: find the worker.
2. Check the worker's link (its gateway session and capacity pushes) and
   the machine itself.
3. If the worker is gone, delete it (`aerolvm delete node <id> --force`).

## SandboxdClusterLivenessViewsDisagree

For 15 minutes the leader has seen a worker that the gateways' liveness
reports no longer name, while the worker's own capacity pushes still
reach the cell. The gateways win: the leader judges the worker dead. The
worker cannot renew its ownership lease, so it stops its own sandboxes
when the lease ends, and the leader moves them after the grace. The
machine itself still runs, but the gateways' gossip cannot see it.

1. Find the worker: the gateways' logs show it leaving their gossip.
2. Check the network between the gateways and that worker (security
   groups, the gossip port, the worker's own firewall).
3. Once the gateways name it again, it is alive and takes new sandboxes.
   If the worker is broken, delete it (`aerolvm delete node <id> --force`).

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

## SandboxdClusterGraceBelowWorkerLease

A worker runs its sandboxes until its ownership lease ends, even when it
cannot reach the cell. Its lease is half its own `SB_DEAD_OWNER_GRACE`.
If the servers moved its sandboxes before that lease ended, a sandbox
could run twice. So each worker sends its lease with its capacity
pushes, and the leader waits at least twice that worker's own lease
before it moves the worker's sandboxes. For a worker it holds no lease
for, it waits twice the longest lease a worker reported in the last
hour. A lease of a node you deleted or called gone does not count.

This alert says the servers' `SB_DEAD_OWNER_GRACE` is shorter than twice
a lease reported in the last hour. Nothing runs twice: the leader already
waits the longer time for each worker (`aerolvm brake` shows the longest
as the grace). But failover is slower than the setting says.

Fix: set the same `SB_DEAD_OWNER_GRACE` on servers and workers. Never
lower it on the servers alone. To go back to a shorter failover, lower it
on the workers first, then on the servers. The alert clears once those
workers report the shorter lease, are deleted, or have not reported for
an hour.

## SandboxdClusterLinkServersMissing

In a cell with remote workers, every server must set
`SB_CLUSTER_LINK_LISTEN`. A server without it cannot hear the gateways'
reports. If it becomes leader, it holds every node behind the link as
unheard (the safe side), so no remote worker fails over. The leader
counts such servers in `aerolvm_cluster_link_servers_missing`.

Fix: set `SB_CLUSTER_LINK_LISTEN` on every server of the cell, with
`SB_CLUSTER_SERVE_SANDBOX_ROUTES=false` (a server that serves the link
runs no sandboxes; boot refuses the pair otherwise), and restart them
one at a time.

## Failover time on a remote cell

On a remote cell (BYOC), `SB_DEAD_OWNER_GRACE` defaults to 120 seconds,
not 30, and a worker's ownership lease (half the grace) is 60 seconds.
Both ends of the link take the longer values. These times are worked out
from the settings; they have not been measured on a live cell.

| Cell size | A dead worker's sandboxes start to move |
|---|---|
| A small cell (tens of workers) | about 135 to 145 seconds after it dies |
| 2,000 workers, typical | about 145 to 155 seconds |
| 2,000 workers, worst case | about 210 seconds |

1. The time until the gateways' gossip drops the worker. memberlist waits
   about `4 × log10(N)` seconds before it calls a node dead: a few
   seconds in a small cell, about 13 seconds at 2,000 nodes, and up to
   about 79 seconds when no other node confirms it. Then the next report
   (every 2 seconds) leaves the worker out, and its last sighting stops
   counting 6 seconds later. Its last capacity push stops counting after
   15 seconds. The leader checks every 5 seconds. In all: about 15 to 20
   seconds in a small cell, about 21 to 30 seconds at 2,000 workers.
2. The 120-second grace, or twice the worker's own lease, if that is
   longer.
3. Up to one more 5-second tick of the leader's loop.

A death the cell cannot prove (an unheard node) is not moved until it is
heard, deleted or released. A leader that has heard the gateways for
less than 5 minutes confirms no death.

## Metrics

| Metric | Meaning |
|---|---|
| `aerolvm_cluster_brake_held` | 1 on the leader while the brake holds; 0 everywhere else. |
| `aerolvm_cluster_brake_held_nodes` | On the leader, the nodes whose move is held now (unheard or by the share rule). |
| `aerolvm_cluster_brake_oldest_unheard_seconds` | On the leader, how long the oldest unheard node has been held. |
| `aerolvm_cluster_brake_refusals_total{key}` | Nodes whose move the brake held, once per node per hold, by reason (`share`, `unheard`). |
| `aerolvm_cluster_brake_confirmed_total` | Confirmed deaths moved while the brake held. |
| `aerolvm_cluster_brake_releases_total` | Manual releases that freed a node. |
| `aerolvm_cluster_liveness_veto_oldest_seconds` | On the leader, how long the oldest gateway veto has lasted. |
| `aerolvm_cluster_dead_owner_grace_seconds` | On the leader, the longest grace it waits before a move: `SB_DEAD_OWNER_GRACE`, or twice the longest lease a worker reported in the last hour. |
| `aerolvm_cluster_dead_owner_grace_raised` | 1 on the leader when a worker reported, in the last hour, a lease that makes it wait longer than `SB_DEAD_OWNER_GRACE`. |
| `aerolvm_cluster_link_servers_missing` | On the leader of a remote cell, the servers without `SB_CLUSTER_LINK_LISTEN`. |
| `aerolvm_cluster_liveness_reports_total{key}` | Liveness reports an orchestrator node took: `full`, `same`, `changes`, or `refused`. |
| `aerolvm_cluster_link_reports_sent_total{key}` | Reports a gateway sent: `full`, `same` or `changes`. |
| `aerolvm_cluster_liveness_views_disagree_total` | Checks that found a worker the gateways lost while its own link still reaches the cell. The gateways win: the worker is judged dead. |
