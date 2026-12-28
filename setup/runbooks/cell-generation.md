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
   - **API tokens.** It reads the whole token list again. A gateway waits
     at most 3 seconds first. A worker waits a random part of a window the
     leader sends: 30 seconds to 5 minutes, longer for more workers and
     more tokens, so the servers are not read by every worker at once. A
     node that held no list yet (a new pod) reads at once. Until the list
     lands, the node answers API calls with `503`, never from the old list.
     Metrics reads are the one exception, as in any outage of the token
     list: they are served from the old list. When the list lands:
     - Tokens made after the backup are gone, so they are refused.
     - Tokens this node saw revoked after the backup stay refused, even
       though the restored list holds them again. This is the **carry**.
       It lives in the node's database, so it survives a restart. A token
       the node never saw revoked (a pod started after the revoke) is not
       carried: revoke such tokens again, as
       [backup-restore.md](backup-restore.md) says.
     - To let a carried token work again, run
       `aerolvm token uncarry <tok_id>` (or `--all`). Every node of this
       generation lifts it within seconds. It works only if the restored
       list holds it.

**Kubernetes API clients.** The clients of the agent-sandbox API (your
controllers, the customer's, `kubectl`) need nothing after a restore. Each
gateway ends every open watch with `410`, and every `resourceVersion` it
hands out names the cell generation (`<generation>.<index>`). A watch, a
list or a page token from before the restore is answered `410`, even after
a network drop, or from a value saved to disk, so the client lists again
and gets the restored view. The restored history reuses the old numbers,
and the generation is what tells them apart.

Two cases still need a restart:

- **A bare number after a restore.** A gateway on a build before this
  change wrote bare numbers (`<index>`, no generation). A gateway takes a
  bare number as its own generation's until it sees another id, and it
  keeps that fact in memory only: a gateway that restarted after the
  restore takes a bare number from before it. So after a restore, if any
  gateway restarted since the restore, restart the clients that may still
  hold a bare number: one that was offline since the upgrade to this
  build, or one that saves its `resourceVersion` to disk. Restart them
  once `aerolvm_cluster_generation_resetting{key="placements"}` is `0` on
  every node that runs the placement feed.
- **After a rollback to a build before this change.** An older gateway
  reads only bare numbers, and answers `400` to `<generation>.<index>`.
  client-go keeps its last `resourceVersion` on a `400` (it drops it only
  on `410`), so a client that lists and then watches retries the same
  value until it restarts. Restart those clients after the rollback. A
  client on client-go's watch-list (on by default since client-go 1.35)
  recovers alone, because the older build ignores the value on that call.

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
| `aerolvm_cluster_generation_resets_total{key}` | node | Copies of cell state this node reset after a restore: `denied` (deleted nodes), `placements` (this node's placement view), `tokens` (this node's token list). |
| `aerolvm_cluster_generation_resetting{key}` | node | 1 from the restore until this node's read lands: `placements`, `tokens`. |
| `aerolvm_cluster_generation_carried_tokens` | node | Tokens this node refuses because it saw them revoked after the backup. |
| `aerolvm_cluster_generation_carryover_skipped_total` | node | Token reloads that carried nothing, because the node could not tell where the backup was cut. |
| `aerolvm_cluster_generation_carry_overflow_total` | node | Revoked tokens not carried because the carry was full (100,000). |
| `aerolvm_cluster_generation_uncarried_tokens_total` | node | Carried tokens this node let work again after `aerolvm token uncarry`. |
| `aerolvm_cluster_token_page_busy_total` | server | Token list pages refused with `503` because 32 were already being read; the node tries another server. |
| `aerolvm_cluster_restore_holds{key}` | worker | Sandboxes this worker holds after a restore, by reason; `unproven` counts the ones it holds because the cell cannot prove them deleted. |
| `aerolvm_cluster_restore_hold_oldest_seconds` | worker | Age of the oldest hold on this worker; 0 with none. |
| `aerolvm_cluster_restore_hold_reports_total{key}` | worker | Held lists this worker sent to the cell (`sent`), and the ones it did not send: `store` (it could not read its holds), `version` (the cell is too old to keep them), `send` (the send failed; it tries again in 30 seconds). |
| `aerolvm_cluster_restored_frozen_rows{key}` | server | The cell's rows from before the restore that do not fail over: `owner_gone` (their node is dead, removed or denied) and `frozen` (their node is alive). |
| `aerolvm_cluster_restored_frozen_oldest_seconds` | server | How long this server has counted frozen rows under the current id; 0 with none. |
| `aerolvm_cluster_failover_recovery_frozen` | server | Frozen rows in the failover backlog: orphans the backup already had. `aerolvm_cluster_failover_recovery_backlog` and its oldest age count them too, and they do not move until their wait ends. |

The **D12 Data Plane** dashboard (`setup/grafana/d12-data-plane.json`) has
a **Cell generation (after a restore)** row with the reload, carry and
page-read metrics.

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

## Answers refused (`SandboxdCellGenerationAnswersRefused`)

`aerolvm_cluster_generation_refused_total{key="no_header"}` has risen for
15 minutes. The node holds the cell's id, and it takes a server's answer
only when the answer names that id. The node sends the call to the next
server, so calls still work while one good server answers. An answer with
no id has three causes:

- **A server outside the cell's Raft:** an old server that was never
  removed, or a server restored without `sandboxd restore`.
- **A server rolled back to a build from before cell generation ids**
  (v0.7.x) after the cell took its id. That build stamps no answer.
- **A node that runs ahead of its servers** in an upgrade between two
  builds that both have ids. A server answers a route it does not know
  with `404`, and that answer carries no id. Upgrade the servers before
  the gateways and workers. `aerolvm upgrade apply` and the Kubernetes
  operator already do: servers first, then gateways, then workers.
  [#2223](https://github.com/aerol-ai/microvm/issues/2223) tracks putting
  the id on those answers too, which ends this cause.

An upgrade from a build before ids does not fire this alert. The cell
takes its first id only when every server runs a build that stamps it,
and until then no node holds an id, so every answer is taken.

Calls to gateways skip this rule on purpose. A gateway holds no Raft state
and names no id. If this build or a later one sends gateway calls through
the rule again, every gateway answer is refused: workers get no sandbox
token signed (`503` "sandbox tokens are unavailable"), and a worker that
had read no revoked list refuses every API token (`401`
`unknown_or_revoked`).

1. Find the peer in the node's log: the failed call names the server.
2. If it is a server, check that it is a member of the cell:
   `aerolvm cluster-info`. Remove a server that is not.
3. Check each server's build: `aerolvm upgrade status`. Bring a server
   that runs an older build than the nodes up to theirs.
4. If the failed calls are the node's calls to gateways (key reads, token
   signing), this is a bug in the build: report it with the node's log.

## Reset stuck (`SandboxdCellGenerationResetStuck`)

A worker or gateway reset a copy of cell state after a restore and has not
reloaded it for 15 minutes. `key` says which copy:

- `tokens`: the node answers API calls with `503` (metrics reads
  excepted) until its token list lands.
- `placements`: sandboxes that fail over by recreate answer `503` through
  this node; the rest keep their routes.

The wait before the reload is at most 5 minutes, so the reload itself keeps
failing. Check, on that node:

1. Its log for "token mirror sync failed" or "placement feed resync
   failed", and the error they name.
2. That it reaches a server: the `SandboxdCellGenerationUnconfirmed` alert
   fires for a node whose calls to the servers keep failing.
3. On the servers, `aerolvm_cluster_token_page_busy_total`. If it climbs
   fast, many nodes read the token list at once; each tries another server
   and gets through.

Restarting the node is safe: a token carry it already wrote is kept in its
database, and the reload starts again.

## Token carry incomplete (`SandboxdCellGenerationTokenCarryIncomplete`)

A node reloaded its token list after a restore but did not keep refusing
every token it saw revoked after the backup:

- `aerolvm_cluster_generation_carryover_skipped_total` rose: the node could
  not tell where the backup was cut (the cell no longer knows the id the
  node held before), so it carried nothing.
- `aerolvm_cluster_generation_carry_overflow_total` rose: the carry was full
  (100,000 tokens), and the rest were not carried.

A token revoked after the backup can work again on this node if the
restored list holds it. Revoke those tokens again now: follow "Re-apply
Revocations" in [backup-restore.md](backup-restore.md). A revoke you make
now reaches every node within seconds.

## Restore holds waiting (`SandboxdRestoreHoldsWaiting`)

After a restore, the cell may not know about sandboxes made, moved or
deleted after the backup. It does not guess, so these sandboxes wait for a
person:

- **Held on a worker.** The worker has the sandbox, and the restored cell
  does not place it there with the same copy. The sandbox keeps running
  and keeps its capacity. Nothing starts, stops, moves or deletes it on the
  cell's word, and a gateway does not route to it unless the cell places
  it on that worker.
- **Frozen in the cell.** The cell has a row from before the restore, and
  its node is dead or has not listed it. The row does not fail over: the
  sandbox may still run on its node, and a second copy must never start.

Most holds end on their own within minutes, when the worker proves that
nothing changed since the backup. The rest wait. No timeout ends them,
because the cell cannot know which choice is safe. The warning fires when
one has waited an hour, on the worker that holds it (`instance`), or for
the cell (no `instance`) when frozen rows wait. The critical alert
(`SandboxdRestoreHoldsWaitingWeek`) fires at seven days.

1. List them:

   ```
   aerolvm unplaced list
   ```

   Each line is one sandbox: the node that has it, why it waits, who
   reported it (`node` or `cell`), where the cell places it, its team,
   whether it runs, and how long it has waited. `--node` and `--reason`
   narrow the list, and `--json` prints all of it. A node with more than
   1,000 holds lists the first 1,000 and says how many more it holds.

   | Reason | What it means |
   |---|---|
   | `pending` | The worker has not checked it against the restored cell yet. Wait a few minutes. |
   | `unplaced` | The worker runs it, and the restored cell has no row for it: it was made after the backup, or deleted after the backup. |
   | `placed_elsewhere` | The worker runs it, and the cell places it on another node. |
   | `other_incarnation` | The worker runs a different copy than the one the cell names. |
   | `unknown_incarnation` | The cell places it on this worker, but one side has no copy id to compare. |
   | `owner_gone` | Only the cell has it, and its node is dead, removed or denied. |
   | `not_held` | Only the cell has it, and its node is alive but does not list it. |
   | `unproven` | Not from a restore: see [Unproven copies held](#unproven-copies-held-sandboxdunprovencopiesheld). |

2. Ask the sandbox's owner (its team) whether they still need it. A
   sandbox made after the backup may hold work that exists nowhere else.

3. End each wait. Keep or delete it:

   ```
   aerolvm unplaced keep <sandbox>...
   aerolvm unplaced delete <sandbox>...
   ```

   `--node` and `--reason` in place of names act on every line they
   match. Both ask first (`--yes` skips the question) and need an admin
   who is a named person: an API token or single sign-on, not the
   operator token.

   | Line | `keep` | `delete` |
   |---|---|---|
   | `node` | The cell places this copy on that node; the node ends its hold. The sandbox runs on as it was. | The node destroys its copy. A cell row of another copy stays. |
   | `cell` | The row's freeze ends: the normal failover takes it from here, as for any dead node. | The cell deletes the row and its lifetime. |

   Each line prints its outcome. `kept`, `released`, `deleted`,
   `destroyed`, `already_gone` and `not_frozen` mean done; running the
   same command again answers these too. The others:

   | Outcome | What to do |
   |---|---|
   | `row_changed`, `generation_changed` | The line changed after the list was read. List again, then decide again. |
   | `two_copies` | Two nodes hold the sandbox. Delete one copy, then keep the other. |
   | `pending` | The node has not checked it yet. Wait a few minutes. |
   | `kept_hold_open` | The cell keeps it, but the node did not end its hold yet. Keep it again. |
   | `holder_unreachable` | The node did not answer, or runs an older release. Nothing changed on it. Try again when it is back. |
   | `no_incarnation` | The copy has no lifetime id, so the cell cannot adopt it and no delete can keep its audit record. Ask the owner. |
   | `lifetime_deleted`, `other_tenant`, `deleting` | The cell refuses the keep: that lifetime was deleted, the id is another tenant's, or a delete is under way. Delete the copy instead. |
   | `busy` | Another keep or delete of the sandbox is running. List again when it ends. |

   Every line goes in the cluster's action log (`cluster.unplaced.keep`,
   `cluster.unplaced.delete`) with the sandbox, the node, the outcome and
   your name, also when nothing changed. The node that holds the copy logs
   each call too (`cluster: restore hold action asked by the cell`), with
   the call id, so the node's own logs show what was asked of it.

   These also end a hold on a worker:
   - The owner deletes the sandbox. That is their decision.
   - The sandbox's own lifetime timer ends it.
   - Its runtime is gone on the worker: the hold keeps nothing then.

   A frozen row also ends when its node confirms that it runs that copy,
   or when the owner deletes the sandbox. Deleting a dead node does not end
   its rows' freeze: the cell still cannot prove the sandbox is gone.

4. Check that the list is shorter. A worker sends its list within 30
   seconds of a change. A server counts frozen rows once a minute.

While you clear holds you may pause new creates on the whole cell, so
nothing new lands while you decide: `aerolvm create-control pause
--reason "<why>"`, then `aerolvm create-control resume`.

The rows a worker holds are in its database, so they survive a restart, a
reboot and an upgrade. Config changed after the backup (ports, domains,
env) is lost for every sandbox the cell keeps: re-apply it.

## Unproven copies held (`SandboxdUnprovenCopiesHeld`)

This applies only to a remote cell. A worker came back to the cell with
sandboxes the cell has no placement for and no record of deleting, and
each is older than `SB_AUDIT_DELETED_GRACE` (any age when it is `0`).
Nothing proves whether such a sandbox was deleted while the worker was
away. A flat cluster destroys it, or with `SB_AUDIT_DELETED_GRACE=0`
keeps it without telling anyone. A remote cell holds it for you instead,
because there the record of a delete waits for every node that may have
a copy (see the next section), so a missing record almost always means
the sandbox was not deleted.

The cases that are left:

- The cell was at its cap of waiting records (`SB_AUDIT_DELETED_AWAIT_MAX`)
  when the sandbox was deleted, and the record expired.
- The sandbox was deleted before the cell kept records for its nodes.
- A create on the worker never finished.

Each held sandbox keeps running and keeps its capacity. Nothing starts,
moves or deletes it on the cell's word, and a gateway does not route to it.
The one exception is a sandbox the cell has a record of deleting, below:
the worker stops it.

1. List them:

   ```
   aerolvm unplaced list --reason unproven
   ```

2. Ask the sandbox's team whether they still need it.

3. Keep or delete each one, as in
   [Restore holds waiting](#restore-holds-waiting-sandboxdrestoreholdswaiting):

   ```
   aerolvm unplaced keep <sandbox>...
   aerolvm unplaced delete <sandbox>...
   ```

   If the cell places this copy on this worker by now (a create that
   finished late, for example), keep ends the hold at once: the worker
   checks the placement with a strict read and closes the hold.

   The worker also checks each unproven hold again on every reconcile
   pass (`SB_RECONCILE_INTERVAL`, 5 minutes by default). When a strict
   read shows the cell now places this very copy on this worker, the
   worker ends the hold itself, and the sandbox leaves the list.

   If the cell has a record that it deleted this very copy (its exact
   lifetime), the worker stops the copy on the next pass. A deleted
   sandbox must not keep running with its credentials and its network.
   The worker keeps its disk and its hold, and the list shows it with
   `RUNNING` `no`. Its status reason is `lifetime_deleted`, and a request
   does not wake it. The stop is an ordinary stop: it does not cut the
   sandbox's egress or revoke its tokens. The audit log records it as
   `SYSTEM cluster.lifetime_deleted_stop`. The hold still waits for you:
   keep answers `lifetime_deleted`, and delete destroys the copy.

   Two kinds of sandbox are not stopped, because a stop would lose their
   files: a confidential sandbox whose disk key lives only in its guest
   (no KMS key on the worker), and a pod-mode sandbox. They keep running,
   and the worker logs a warning on each pass. Decide them first.

   The sandbox's own lifetime timer also ends the hold. The owner's
   delete does not reach it: the owner calls a gateway, the gateway routes
   by placement, and this copy has none.

If the alert fires on many workers at once, check whether the cell is at
its cap (`SandboxdDeleteProofsAtCap`).

## Delete records waiting for nodes (`SandboxdDeleteProofsHigh`)

This covers `SandboxdDeleteProofsHigh` (warning) and
`SandboxdDeleteProofsAtCap` (critical). Both apply only to a remote cell:
one whose servers serve the link (`SB_CLUSTER_LINK_LISTEN`).

When a sandbox is deleted, the cell keeps a record of the delete. A node
that was away during the delete needs that record when it comes back. With
it, the node destroys its copy. Without it, the node could put the deleted
sandbox back.

In a remote cell, the record waits for each node that may still have a
copy: the sandbox's owner, a node it moved away from, and a node that lost
it in a failover. The record stays until each of those nodes says the copy
is gone. `SB_AUDIT_DELETED_GRACE` and `SB_AUDIT_DELETED_INDEX_MAX` do not
remove it while it waits. A flat cluster keeps today's rule.

Each node asks for its records on every reconcile pass
(`SB_RECONCILE_INTERVAL`, 5 minutes by default), and confirms the ones it
has no copy of. So while the nodes are up, the count
(`aerolvm_cluster_delete_proofs_awaiting`) stays near 0. It grows when a
node is away and does not come back.

The cell keeps at most `SB_AUDIT_DELETED_AWAIT_MAX` such records (100,000
by default, at most 1,000,000; `aerolvm_cluster_delete_proofs_awaiting_cap`).
Each one costs a server about 1 KiB of memory, and a snapshot copies them
while it runs. Every server holds every waiting record, and the cap that
applies is the leader's: it writes its value into each delete. So set the
same value on every server, and raise it only when all of them have memory
to spare. The cap metric and its two alerts read each server's own value:
on a server set differently they fire too early or too late. Past the
cap, a new delete keeps an ordinary record, which the grace and the index
cap remove. A node that is away longer than that holds the sandbox for you
when it returns (see
[Unproven copies held](#unproven-copies-held-sandboxdunprovencopiesheld)),
and one whose sandbox is younger than the grace can put it back. The
warning fires at half the cap, the critical alert at the cap.

1. Find the nodes that are away:

   ```
   aerolvm get nodes
   ```

2. Delete each node that is gone for good:

   ```
   aerolvm delete node <id>
   ```

   The cell then denies the node, so the node can never come back with a
   copy. Its first 1,000 records stop waiting for it in the same Raft
   write. The leader releases the rest at its next maintenance pass (at
   most 10 minutes later), up to 100,000 a pass.

3. A node that is only down for a while needs nothing: when it comes back,
   it destroys its deleted sandboxes and confirms. Check that the count
   falls within one reconcile pass after the node is back.

If the count stays high and no node is away, a node's confirms are
failing: see the next section.

## Delete confirm failing (`SandboxdDeleteProofConfirmFailing`)

A node has failed to read or confirm its delete records for over an hour.
Nothing is lost. The records keep waiting, and the node still destroys the
sandboxes they name. But they keep counting toward the cap (`SB_AUDIT_DELETED_AWAIT_MAX`).

1. Read the node's log for
   `cluster: could not tell the cell which deleted sandboxes this node no longer holds`.
   The error says which step failed: the read, a local database read, or
   the confirm.
2. A failed read or confirm means the node cannot reach a server, or the
   cell has no leader. Fix that first; the next pass tries again.
3. A failed local database read means the node's own database has a
   problem. See [backup-restore.md](backup-restore.md).

`aerolvm_cluster_delete_proof_confirms_total` counts each outcome per node:
`confirmed`, `copy_here` (the node still has that copy; its replay destroys
it and the next pass confirms), and `failed`.

