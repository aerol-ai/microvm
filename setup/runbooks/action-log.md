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
3. It checks each event's hash against the event before it (see
   [How a gateway checks the cell](#how-a-gateway-checks-the-cell)), then
   writes the event to the customer's audit export (the backend in
   `SB_AUDIT_EXPORT_BACKEND`). Each event is its own object. The key
   depends on the backend, with the seq padded to 20 digits:
   - **s3 and file**: `<prefix>/action-log/cell=<cell id>/<seq>.json`.
     The gateway reads the key first and writes it only when it is free.
     A second write of the same event changes nothing, so the export
     holds each event once.
   - **webhook and bus**: `<prefix>/action-log/cell=<cell id>/<seq>-<first 16 characters of the hash>.json`.
     This key is the webhook's `Idempotency-Key` and the bus message's
     key. These backends cannot be read back. A retry, or two gateways,
     can send the same event twice, with the same key: the receiver
     should drop the second copy by its key (a compacted Kafka topic keeps
     one message per key). Another event under the same number has
     another key, so a receiver never drops it as a copy.
4. Then it **confirms**: it tells the cell the last number it wrote, with
   its hash, at most every 10 seconds (or at once when 1,000 events
   wait). The cell drops those events from the outbox, but only if the
   hash is its own. The gateway keeps its cursor (the last number it
   exported and its hash) in `<data dir>/audit/action_log_export.json`. It
   saves the cursor before it confirms, so a restart goes on from there
   and checks the next event against that hash.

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

## How a gateway checks the cell

The gateway does not trust the cell's answer. It checks each event
against the last event it exported, on every backend:

- The next event must chain to the hash in the gateway's cursor.
- The cell may leave numbers out only when the gateway can see why:
  another gateway confirmed them (the number before the event is at or
  below the cell's confirm), or the gateway starts with no cursor on a
  cell that has never exported (older events rolled off before any
  export), or a **gap marker** stands for them.
- An event must be one the cell's code can write. A normal event has no
  `gap_to`. A gap marker does not end before it starts. Its fields are
  within the cell's bounds, and its object is at most 1 MiB.

When a check fails, the gateway **holds**:

- **An event that does not chain** where nothing explains it: the
  gateway still writes it and the events after it, so the export has
  them. It counts a chain break.
- **A hole** (numbers with no event and no gap marker that no gateway
  confirmed), or **an event it refuses**: the gateway writes nothing from
  that number on. It counts a chain break, and a hole also counts gap
  events.
- **A rewind it cannot check**: the cell went back to a number whose hash
  this gateway cannot learn (another gateway confirmed it, and the export
  cannot be read back). The gateway writes the events, and counts a chain
  break.

A held gateway confirms nothing, so the cell keeps every event from
there on. `aerolvm_action_log_export_held` is 1, `SandboxdActionLogChainBreak`
fires, and no pass counts as finished, so `SandboxdActionLogExportStalled`
fires too. The hold is saved in the cursor file, so a restart keeps it.
The gateway's log line "action-log export: stopping" or "an event does not
chain" names the number and why.

### Release a hold

Only release a hold after you know why it happened (see
[Chain break](#chain-break-sandboxdactionlogchainbreak)). On the gateway
that holds, write the held number to the release file, next to the
cursor file:

```sh
echo <held number> > <data dir>/audit/action_log_export.json.release
```

The held number is in the log line and in the cursor file (`held.seq`).
On its next pass the gateway removes the file and goes on:

- After a hole, it writes its own gap marker for the missing numbers
  (`event.actor` is `gateway`, with a `note` that says why), and goes on.
- After a refused event, it writes a stub object at that number with the
  cell's hash and a `note`, and goes on.
- After any other hold, it starts to confirm again.

A file that names another number is ignored and logged.

## Check that it works

- **The export.** List `<prefix>/action-log/cell=<cell id>/` in the
  bucket (or the folder of the file backend's path). The newest object's
  number should be close to the cell's newest event.
- **The gateway's metrics.** `aerolvm_action_log_export_running` is 1.
  `aerolvm_action_log_export_last_pass_unix` moves every few seconds.
  `aerolvm_action_log_export_cursor` is the last number this gateway
  wrote. `aerolvm_action_log_export_lag_events` is how many events the
  export does not hold yet. It should be 0 most of the time.
  `aerolvm_action_log_export_held` is 0.
  `aerolvm_action_log_export_chain_breaks_total`,
  `aerolvm_action_log_export_gap_events_total`,
  `aerolvm_action_log_export_forks_total` and
  `aerolvm_action_log_export_rewinds_total` do not move.
- **The cell's outbox** (on any server, and on each gateway after a pull).
  `aerolvm_action_log_outbox_exporting` is 1 once the first confirm is
  done. `aerolvm_action_log_outbox_events` stays small.
  `aerolvm_action_log_gap_total` and `aerolvm_action_log_fork_total` do
  not move.
- **The gateway's log.** "action-log export: pass failed" says what
  failed. It is logged once for each new error, not on every pass.
- **Each node's record of the cell's commands** (on every worker and
  gateway). `aerolvm_action_log_commands_recorded_total` counts the
  commands the cell sent the node. `aerolvm_action_log_commands_pending`
  is how many wait to be checked. It stays small: a command is checked 5
  minutes after it came. `aerolvm_action_log_commands_unlogged_total`
  stays at 0.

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

**What it means.** One of two things:

- The outbox reached its cap while exporting, and events the export
  never held were dropped. One gap marker stands for them. The gateways
  write the marker into the export like any event: its object has a
  `gap_to`, the last number it stands for. The chain goes on after it.
  The cell counts it in `aerolvm_action_log_gap_total`, and each gateway
  that writes the marker counts its numbers in
  `aerolvm_action_log_export_gap_events_total`.
- A gateway found a hole: numbers with no event and no gap marker, that
  no gateway confirmed. It counts them in
  `aerolvm_action_log_export_gap_events_total` and holds (see
  [How a gateway checks the cell](#how-a-gateway-checks-the-cell)).
  `SandboxdActionLogChainBreak` fires too.

**What to do.**

1. Fix the export first (the steps under
   [Outbox filling](#outbox-filling-sandboxdactionlogoutboxfilling)).
2. Find the gap in the export: the object whose `event.phase` is `gap`.
   Its `seq` and `event.gap_to` are the numbers it covers. For a hole,
   the gateway's log line "action-log export: stopping" names the
   numbers.
3. A hole is a chain break until you know why: follow
   [Chain break](#chain-break-sandboxdactionlogchainbreak) before you
   release it.
4. Tell the customer which numbers are missing and when. Those events
   are gone from the action log.

## Fork (`SandboxdActionLogFork`)

**What it means.** The cell's history is not the one the export holds.
Either a gateway found another event under a number the export already
holds, or a gateway confirmed a hash the cell does not have. The usual
cause is a restore of the cell from an older backup: the cell writes
numbers again that the export already holds.

On an **s3 or file** export nothing is lost. The first object stays
where it is. The new event goes to
`<prefix>/action-log/cell=<cell id>/forks/<cell generation>/<seq>-<first 16 characters of its hash>.json`.
The gateway goes back to the cell's last confirm and pulls again, so
every event of the restored history reaches the export. A run of forks
counts once.

A **webhook or bus** export cannot be read back, so a gateway finds no
fork there, and this alert fires only from the cell's own count. Each
event goes under its number and its hash, so the receiver keeps both
histories, and neither is dropped as a copy. A file export is on each
gateway's own disk, so it holds only the events that gateway wrote.
`SandboxdActionLogExportRewound` fires when the cell's history goes back
under a gateway, on every backend.

**What to do.**

1. Was the cell restored, or did it recover quorum
   ([cell-generation.md](cell-generation.md))? Then the fork is expected.
   Tell the customer: the objects under `forks/` are the history after the
   restore.
2. If nobody restored the cell, treat it as a security incident. Something
   wrote events the cell does not have, or changed the cell's state.

## Chain break (`SandboxdActionLogChainBreak`)

**What it means.** A gateway holds (see
[How a gateway checks the cell](#how-a-gateway-checks-the-cell)). It
pulled an event whose hash does not follow from the event before it,
found a hole, refused an event the cell's code never writes, or went
back to a number whose hash it cannot learn. No restore explains it.
Either an event was changed or left out between the cell and the
gateway, or the export holds a different event just before it. The alert
stays on while `aerolvm_action_log_export_held` is 1.

**What to do.**

1. Treat it as a security incident until you know why.
2. The gateway's log has the number and why. For an event that does not
   chain, it has the event's `seq`, its `hash` and the `prev_hash` it
   expected: compare the objects at `seq` and `seq - 1` in the export.
3. Check `SandboxdActionLogFork`, `SandboxdActionLogExportRewound` and the
   cell's generation ([cell-generation.md](cell-generation.md)): a restore
   makes forks and rewinds. A chain break with no restore needs an
   explanation.
4. When you know why, [release the hold](#release-a-hold). Until then the
   cell keeps every event after it. At the outbox cap the oldest become a
   gap.

## Export rewound (`SandboxdActionLogExportRewound`)

**What it means.** A gateway found that the cell's history is not the one
it exported: the cell's newest event went below the gateway's cursor on
two pulls in a row, or the next event did not chain to the last one the
gateway exported. The gateway went back to the cell's last confirm and
pulled again from there. The usual cause is a restore of the cell from an
older backup. On a webhook or bus export this is the only alert a restore
makes: those backends cannot find a fork.

The gateway checks the first event after the rewind against the hash it
knows at that number: its own last confirm, or the export's object. When
it knows neither, it holds (`SandboxdActionLogChainBreak`).

**What to do.**

1. Was the cell restored, or did it recover quorum
   ([cell-generation.md](cell-generation.md))? Then the rewind is
   expected. Tell the customer: the events after the cell's last confirm
   may be in the export twice, from two histories, under different keys.
2. If nobody restored the cell, treat it as a security incident.

## Export stalled (`SandboxdActionLogExportStalled`)

**What it means.** A gateway runs the exporter but has not finished a pass
for 20 minutes, while its link to the cell is up. A pass ends when its
writes, its cursor and any confirm it owes are done. A held gateway never
finishes a pass. Every server of the cell answering 404 counts as a
finished pass only before this gateway's first page from the cell, and
for 24 hours at most: that is a cell whose servers run a build from
before the pull, with nothing to export yet. After the first page, a 404
is a stall.

**What to check.** The gateway's log names the step, in "action-log
export: pass failed" or "holding the confirm":

- `holds its confirm`: see
  [Chain break](#chain-break-sandboxdactionlogchainbreak).
- `pull after N`: the cell's servers do not answer, or answer 404. Check
  the link (`SandboxdCellLinkDown`).
- `write event N` or `write the fork copy`: the audit export. Check its
  credentials and the bucket policy, and the receiver of a webhook.
- `save the cursor`: the gateway's data folder. Check the disk.
- `confirm N`: the cell has no leader, or it refused the confirm twice
  with no other gateway's confirm past it. This is on the cell's side:
  tell the cell's operator (Aerol, for a managed cell), with the log
  line.

Other gateways may still export. When none does, `SandboxdActionLogOutboxFilling`
fires.

## Command unlogged (`SandboxdActionLogCommandUnlogged`)

**What it means.** The cell made one of your nodes run a command, and
Aerol's action log does not show it. The cell sends a worker or gateway
four kinds of command: an evacuate's moves, an upgrade's step and
pre-step, and a restore-hold keep or delete. Each one names the admin
call it belongs to, by its call id.

Each node keeps its own record of every command the cell's servers sent
it. Five minutes later it asks a gateway: does an event in the log carry
this call id, from a call that makes this kind of command? A gateway
knows the call id and the route of each event it exported. The calls
that make each command:

| Command | Made by |
| --- | --- |
| upgrade step | start, stop, resume, roll back or finish a rollout |
| move | evacuate the node |
| upgrade pre-step | the node's upgrade-prepare call |
| restore-hold | keep or delete an unplaced sandbox |

So a call id copied from some other logged call does not pass. The alert
fires when:

- the gateway holds every event from well before the command (an hour
  before; a week before for an upgrade step) to 2 minutes after it, and
  none carries the call id from a call of the right kind; or
- the command named no call id, though every server of the cell sends
  one. A server says "no call" on such a command once every server of
  the cell runs v0.8.0. So the node knows even while it still sees an
  older server.

A node takes the call id only from a command sent with a server's
certificate. A command from any other node counts as one with no call
id, so it fires the alert. The check does not compare
times: a command's event can be days older than the command (a long
rollout).

The cell writes the log itself, so a changed cell could leave an event
out. This check is how you find out.

**What to do.**

1. Treat it as a security incident until you know why. The cell did
   something on your node that it did not log.
2. The node's log line "its action log does not show" has the route, the
   path, the call id and the time the node got the command.
3. Look for the call id in the export (`event.call_id`). If the node's
   log line also names `event_route`, an event has the call id but comes
   from a call that does not make this command: treat that as a forged
   call id. If an event of the right kind has it, the gateway missed it:
   report it to Aerol as a bug. If no event has it, ask Aerol what the
   command was and who sent it.
4. Check `SandboxdActionLogGap`. A gap can hide the event, and then this
   check cannot tell.

**One false alarm to know.** A rollout started before every server ran
v0.8.0 has no call id. If nobody paused, resumed or rolled it back since,
its upgrade steps come with no call id, and each one fires this alert.
Pause and resume the rollout: from then on its steps carry the resume's
call id.

**What the check needs.** At least one gateway with an audit export. With
none, no gateway can answer, and a command waits. After 30 days it counts
as unverified (`aerolvm_action_log_commands_unverified_total`), not as
unlogged. With an S3 or file export, a gateway reads back the events
another gateway exported first. With a webhook or a bus it cannot, so it
answers "missing" less often, and more commands wait.
