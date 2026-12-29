# Runbook: Aerol's action log on a remote cell (`SandboxdActionLog*`)

On a remote cell (BYOC), the cell's servers write an **action log**: events
for the admin actions on the cell (`event.phase` says which step of an
action each one is). Each event has a number (`seq`, 1, 2, 3 and so on)
and a hash. The hash covers the event and the hash of the event before
it, so a changed or missing event breaks the chain.

How the log reaches the customer:

1. The servers keep new events in an **outbox** in their Raft state. It
   holds at most 10,000 events or 4 MiB.
2. Every gateway of the cell runs an **exporter**. Every 5 seconds it pulls
   the events after its cursor from any server of the cell.
3. It checks each event's hash against the event before it, then writes
   the event to the customer's audit export (the backend in
   `SB_AUDIT_EXPORT_BACKEND`). Each event is its own object:
   `<prefix>/action-log/cell=<cell id>/<seq>.json`, with the seq padded to
   20 digits. A key is written once. A second write of the same event
   changes nothing, so two gateways never write an event twice.
4. Then it **confirms**: it tells the cell the last number the export
   holds, with its hash, at most every 10 seconds (or at once when 1,000
   events wait). The cell drops those events from the outbox, but only if
   the hash is its own. It keeps the cursor in
   `<data dir>/audit/action_log_export.json`, so a restart goes on from
   there.

The exporter runs only on a remote cell's gateway with an audit export
set. With no audit export, the gateway logs "no audit export is set" once,
and the outbox keeps the newest 10,000 events. Older events roll off, and
no alert fires: nothing was ever exported. After the first confirm the
outbox is **exporting**. From then on, when the cap is reached, the
events that never reached the export become one **gap marker**.

An s3 export needs `s3:PutObject` and `s3:GetObject` on
`<prefix>/action-log/*`. The exporter reads each key back to find out
whether it is taken. Without `s3:GetObject`, a write that finds the key
taken fails, and its error names that permission.

## Check that it works

- **The export.** List `<prefix>/action-log/cell=<cell id>/` in the
  bucket (or the folder of the file backend's path). The newest object's
  number should be close to the cell's newest event.
- **The gateway's metrics.** `aerolvm_action_log_export_running` is 1.
  `aerolvm_action_log_export_last_pass_unix` moves every few seconds.
  `aerolvm_action_log_export_cursor` is the last number this gateway
  wrote. `aerolvm_action_log_export_lag_events` is how many events the
  export does not hold yet. It should be 0 most of the time.
- **The cell's outbox** (on any server, and on each gateway after a pull).
  `aerolvm_action_log_outbox_exporting` is 1 once the first confirm is
  done. `aerolvm_action_log_outbox_events` stays small.
  `aerolvm_action_log_gap_total` and `aerolvm_action_log_fork_total` do
  not move.
- **The gateway's log.** "action-log export: pass failed" says what
  failed. It is logged once for each new error, not on every pass.

## Outbox filling (`SandboxdActionLogOutboxFilling`)

**What it means.** The outbox has held half of either cap (5,000 events
or 2 MiB) for 10 minutes while exporting. The gateways are not confirming.
At the cap, the events the export does not hold become a gap
(`SandboxdActionLogGap`). Admin calls are not blocked.

**What to check.**

1. Do the gateways run, and is their link to the cell up
   (`SandboxdCellLinkDown`)?
2. Does any gateway fire `SandboxdActionLogExportStalled`? Its log says
   why.
3. Does the audit export work? The credentials, the bucket policy
   (`s3:PutObject` and `s3:GetObject` on `<prefix>/action-log/*`), the
   receiver of a webhook.

When a gateway can export again, it writes the waiting events and
confirms, and the alert clears.

## Gap (`SandboxdActionLogGap`)

**What it means.** The outbox reached its cap while exporting, and events
the export never held were dropped. One gap marker stands for them. The
gateways write the marker into the export like any event: its object has
a `gap_to`, the last number it stands for. The chain goes on after it.

**What to do.**

1. Fix the export first (the steps under
   [Outbox filling](#outbox-filling-sandboxdactionlogoutboxfilling)).
2. Find the gap in the export: the object whose `event.phase` is `gap`.
   Its `seq` and `event.gap_to` are the numbers it covers.
3. Tell the customer which numbers the gap covers and when. Those events
   are gone from the action log.

## Fork (`SandboxdActionLogFork`)

**What it means.** The cell's history is not the one the export holds.
Either a gateway found another event under a number the export already
holds, or a gateway confirmed a hash the cell does not have. The usual
cause is a restore of the cell from an older backup: the cell writes
numbers again that the export already holds.

Nothing is lost. The first object stays where it is. The new event goes
to `<prefix>/action-log/cell=<cell id>/forks/<cell generation>/<seq>-<first 16 characters of its hash>.json`.
The gateway goes back to the cell's last confirm and pulls again, so
every event of the restored history reaches the export. A run of forks
counts once.

**What to do.**

1. Was the cell restored, or did it recover quorum
   ([cell-generation.md](cell-generation.md))? Then the fork is expected.
   Tell the customer: the objects under `forks/` are the history after the
   restore.
2. If nobody restored the cell, treat it as a security incident. Something
   wrote events the cell does not have, or changed the cell's state.

## Chain break (`SandboxdActionLogChainBreak`)

**What it means.** A gateway pulled an event whose hash does not follow
from the event before it, and no restore explains it. Either an event was
changed or left out between the cell and the gateway, or the export holds
a different event just before it. The gateway still exported the event,
so the export has it.

**What to do.**

1. Treat it as a security incident until you know why.
2. The gateway's log has the event's `seq`, its `hash` and the
   `prev_hash` it expected. Compare the objects at `seq` and `seq - 1` in
   the export.
3. Check `SandboxdActionLogFork` and the cell's generation
   ([cell-generation.md](cell-generation.md)): a restore makes forks, not
   chain breaks. A chain break with no restore needs an explanation.

## Export stalled (`SandboxdActionLogExportStalled`)

**What it means.** A gateway runs the exporter but has not finished a pass
for 20 minutes, while its link to the cell is up. A pass ends when its
writes, its cursor and any confirm it owes are done. A cell whose servers
run a build from before the pull counts as a finished pass: there is
nothing to export yet.

**What to check.** The gateway's log line "action-log export: pass failed"
names the step:

- `pull after N`: the cell's servers do not answer. Check the link and
  the servers.
- `write event N` or `write the fork copy`: the audit export. Check its
  credentials and the bucket policy, and the receiver of a webhook.
- `save the cursor`: the gateway's data folder. Check the disk.
- `confirm N`: the cell has no leader, or a server refused. Check
  `aerolvm get nodes` on the cell.

Other gateways may still export. When none does, `SandboxdActionLogOutboxFilling`
fires.
