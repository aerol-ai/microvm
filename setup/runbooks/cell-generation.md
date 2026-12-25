# Runbook: cell generation id (`SandboxdCellGenerationPending` and others)

A cell's servers keep a **generation id** in their Raft state. The id
changes only when the servers' history is put back: a `sandboxd restore`
of a server's Raft state, or `sandboxd recover-quorum`. Workers and gateways
keep the id they last confirmed in their own database, and send it with
every call to a server. That is how a node tells the restored history from
the one it saw before.

What happens after a restore of the cell:

1. The restored server writes a marker file at boot,
   `<raft dir>/cell-generation.marker`. It does this only when the restored
   Raft configuration lists one voter, and that voter is this server.
2. Until the new id commits, the server answers `503` to every node call and
   adds or removes no Raft member. Once it leads, it writes the new id and
   removes the marker. This takes about one Raft round trip.
3. Each worker and gateway then gets a `503` that names the new id. No
   handler ran for that call. The node asks the leader once
   (`GET /internal/cell-generation`), writes the new id to its database, and
   goes on. A call that waited on the first new id is sent again once; a
   call after a restore fails with `503` and the caller tries again.
4. After a restore (not after the first id), each worker and gateway resets
   its copies of cell state:
   - **Deleted nodes.** It takes the restored cell's list, even though its
     version is lower. It keeps refusing the node certificates it refused
     before the restore, until they expire, so a node delete that the
     backup does not hold still keeps that node out.
   - **Placements, on every node that runs the placement feed.** That is
     every worker and gateway with a Caddy domain, since
     `SB_INGRESS_PROXY_ROUTING` is on by default, and any gateway that
     serves the agent-sandbox API or runs in remote mode. It reads every
     placement page again, after a short random wait (at most 30 seconds)
     so that all nodes do not read at once. Until then, sandboxes that fail over by recreate
     answer `503` with `Retry-After`; the rest keep their routes.
   - **Route lag.** `aerolvm_ingress_placement_version_max` and the route
     lag start again from the restored history.

**Kubernetes API clients.** After a restore, restart the clients of the
agent-sandbox API: your own controllers, the customer's controllers, and
anything else that watches sandboxes. Restart them once
`aerolvm_cluster_generation_resetting{key="placements"}` is `0` on every
node that runs the placement feed, so they list the restored view, not the
old one. Each gateway ends every open watch with `410`, so a client lists
again. But a client that resumes a watch after a network drop, with a
`resourceVersion` from before the restore, can miss changes: the restored
history reuses those numbers. A restart clears a `resourceVersion` held in
memory. A client that saves its `resourceVersion` to disk keeps it across a
restart, so it stays exposed until the fix lands; clear that saved value
too. Issue #2081 tracks the fix.

A node sends no id when it runs an older build. The servers answer it as
before, so a cell in the middle of a rollout keeps working.

The metrics:

| Metric | Where | Meaning |
|---|---|---|
| `aerolvm_cluster_generation_marker_pending` | server | 1 while this server holds a marker. |
| `aerolvm_cluster_generation_marker_skipped_total{key}` | server | No new id: a restore (`live_quorum`) or a quorum recovery (`multi_voter`) kept more than one voter, or a marker was dropped because the history it names is gone (`stale`). |
| `aerolvm_cluster_generation_proposals_total{key}` | server | Ids this server wrote, by reason (`bootstrap`, `restore`, `recover-quorum`), and `lost_race` when another write got there first. |
| `aerolvm_cluster_generation_mismatch_total{key}` | server | Node calls this server refused, by rule (`not_ready`, `follower_503`, `leader_503`, ...). |
| `aerolvm_cluster_generation_confirms_total{key}` | node | Ids this node confirmed: `adopt` (the first id), `reset` (after a restore), `match`. |
| `aerolvm_cluster_generation_refused_total{key}` | node | Answers this node did not take; `old_id` means the cell went back. |
| `aerolvm_cluster_generation_unconfirmed` | node, server | 1 while this node saw an id it has not confirmed; on a server, while its database id is not its Raft copy's, or a marker is pending. |
| `aerolvm_cluster_generation_resets_total{key}` | node | Copies of cell state this node reset after a restore: `denied` (deleted nodes), `placements` (this node's placement view). |
| `aerolvm_cluster_generation_resetting{key}` | node | 1 from the restore until this node's placement read lands (`placements`). |

## Generation pending (`SandboxdCellGenerationPending`)

`aerolvm_cluster_generation_marker_pending` has been 1 on a server for 15
minutes. Workers and gateways get `503` from it, and no server can join it.

1. Check that this server leads: `aerolvm cluster-info`. It is the only
   voter, so it should lead within seconds of its start. If it does not,
   read its log for Raft errors.
2. Check the cell's active version: `aerolvm upgrade status`. The new id
   needs the version that added it. If you restored a backup taken in the
   middle of a rollout, finish it (`aerolvm upgrade finalize`) or roll it
   back (`aerolvm upgrade rollback`). The id commits within 5 seconds after.
3. Read the server's log for `cell generation:` lines. A proposal that
   failed says why.

Do not delete the marker file. Without it the cell keeps its old id, and
nodes cannot tell the restored history from the one they saw.

## Generation went back (`SandboxdCellGenerationWentBack`)

A node got an id it held before. A cell's ids only move forward, so the
servers this node reaches are not the ones it confirmed with. There are two
causes:

- **Two cells answer.** Some servers were recovered on their own while
  others still run (split brain). Check `aerolvm cluster-info` against every
  server. Stop the servers that are not in the cell you mean to keep.
- **Servers restored without `sandboxd restore`.** Raft files copied back
  by hand carry no marker, so no new id was written. Restore the server
  again with `sandboxd restore`, which asks the next boot for a new id.

The node keeps its id and takes no answer from the cell meanwhile, so it
deletes nothing on the cell's word. Its calls fail with `503` until the
cell is fixed. The alert clears 5 minutes after the last refusal.

## Generation unconfirmed (`SandboxdCellGenerationUnconfirmed`)

A node saw a new id 15 minutes ago, and its question to the leader keeps
failing. Its calls to the cell get `503`, and the paths that would delete
sandboxes on the cell's word wait.

On a server it means the id in the server's database is still not the id
in its Raft copy: the self-confirm keeps failing. The server's log shows
`cell generation: self-confirm failed` with the error. A server with a
pending marker does not fire this alert; `SandboxdCellGenerationPending`
covers it.

1. Check that the cell has a leader: `aerolvm cluster-info`.
2. Check this node's link to the servers: the node's log shows the failed
   `GET /internal/cell-generation` calls and their errors.
3. If `SandboxdCellGenerationPending` also fires, fix that first.

## Marker skipped (`SandboxdCellGenerationMarkerSkipped`)

A server restored or recovered Raft state and the cell got no new id.
Most often the configuration lists more than one voter, or not this server
alone: a restored history with live peers is not one this server can name
on its own, so it wrote no marker. Or a marker was dropped as too old
(`stale`). Either way the cell keeps its id, and nodes cannot tell the
restored history from the one they saw, as with builds before the
generation id.

`key` says which case:

- `live_quorum`: `sandboxd restore` of a server whose backup lists other
  voters. If you meant to restore the whole cell, follow
  [lost-quorum-recovery.md](lost-quorum-recovery.md): it recovers one server
  as the only voter, then rejoins the rest.
- `multi_voter`: a quorum recovery from a `peers.json` that lists more than
  one voter. Use `sandboxd recover-quorum`, which keeps one voter.
- `stale`: a marker named a cut older than the 8 ids the cell keeps, so
  the server could not name its parent and dropped it. The cell had moved
  on 8 times since the backup. Treat the restore as one with no new id.

If the restore stands as it is, restart the gateways and then the workers
after you re-apply any revocations made after the backup, as the restore
steps for older builds say.
