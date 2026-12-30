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
fires too. The hold is saved in the cursor file, so a container restart
keeps it. A pod replaced on Kubernetes loses it, because the gateway's
state is on an `emptyDir`. The new pod starts with no cursor. It counts
that in `aerolvm_action_log_export_cursor_missing_total` and logs
"starts with no cursor". The `key` label is the export's kind. The
`key2` label is `yes` if the export can be read back and `no` if it
cannot, as the backend answers. The cell still holds every event after
the last confirm, so the new pod pulls and checks the same events, and
a break among them holds it again. The first of them chains to the last
confirmed event. An S3 export can read that one back to check it. So
can a file export, but only if its disk outlived the pod: a file on the
lost disk has nothing to read. A webhook, a bus or stdout cannot read
back at all. On those (`key2="no"`), `SandboxdActionLogExportCursorLost`
warns; see
[Export cursor lost](#export-cursor-lost-sandboxdactionlogexportcursorlost).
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
  minutes after it came, so `aerolvm_action_log_commands_oldest_pending_seconds`
  stays under a few minutes. `aerolvm_action_log_commands_unlogged_total`
  stays at 0, and `aerolvm_action_log_commands_unverified_total` rarely
  moves.
- **Each gateway's index of calls.**
  `aerolvm_action_log_index_jump_restarts_total` does not move.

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
  with no other gateway's confirm past it. From the first refusal, no
  pass counts as done until a pull shows another gateway's confirm past
  it, so a cell that refuses every confirm stalls the gateway, even
  between its confirms. This is on the cell's side: tell the cell's
  operator (Aerol, for a managed cell), with the log line.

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

So a call id copied from some other logged call does not pass.

**The call's time.** A call id also holds the time the call began. The
edge writes it when the admin call comes in (`call_` and 12 hex digits
of Unix milliseconds, then 24 random hex digits). Ids made before
cluster version 55 have no time. A node uses the time two ways: it
checks the time is sane, and it asks a gateway for events from 2
minutes before that time.

**When it fires.** The node's log line has a `why` field. It is one of:

| `why` | What the node saw |
| --- | --- |
| a gateway that read every event from before the call to after the command found none for it | A gateway's index reaches back to 2 minutes before the call began, and the gateway read the cell to 2 minutes after the command came. No event carries the call id. For an id with no time, the index must reach back an hour before the command. |
| the call is logged, but as a call that makes no such command | An event has the call id, from another kind of call. The line names `event_route`. |
| the command named no call, though every server sends one | No call id, while every server of the cell sends one (the `CommandCallsStamped` gate). A server says "no call" on such a command, so the node knows even while it still sees an older server. |
| the call names no start time, though every server makes timed calls | A command whose call id has no time, while every server makes timed ids (the `CommandCallsTimed` gate). |
| the call began after the command came | The id's time is more than 2 minutes after the node got the command. |
| the call began more than an hour before a command its request sends at once | A move, an upgrade pre-step or a restore-hold command whose id's time is more than an hour before the command. The admin call sends these while it runs: an evacuate's moves end within its 5 minutes. |
| the call began longer before the rollout step than any rollout runs on its own | An upgrade step whose id's time is more than 30 days before the command. No rollout runs that long on its own. |
| every gateway lost the call from its index after it began, though one indexed the cell before it | Every gateway said "uncovered" (see below), and the oldest index started before the call. So a gateway held the call's event once, and every gateway lost it since. |

A gate the node has seen on for its cell stays on, even when the cell's
servers report an older version later (see "Cell versions down" below).

A node takes the call id only from a command sent with a server's
certificate. A command from any other node counts as one with no call
id.

The cell writes the log itself, so a changed cell could leave an event
out. This check is how you find out.

**What to do.**

1. Treat it as a security incident until you know why. The cell did
   something on your node that it did not log.
2. The node's log line "its action log does not show" has the route, the
   path, the call id, the time the node got the command and `why`.
3. Look for the call id in the export (`event.call_id`). If the node's
   log line also names `event_route`, an event has the call id but comes
   from a call that does not make this command: treat that as a forged
   call id. If an event of the right kind has it, the gateway missed it:
   report it to Aerol as a bug. If no event has it, ask Aerol what the
   command was and who sent it.
4. Check `SandboxdActionLogGap` and `SandboxdActionLogIndexRestarted`. A
   gap, or an index that started again on every gateway, can hide the
   event.

**False alarms to know.**

- A rollout started before every server sent calls has no call id. A
  rollout started before every server made timed ids has an id with no
  time. If nobody paused, resumed or rolled it back since, each of its
  upgrade steps fires this alert. Pause and resume the rollout: from
  then on its steps carry the resume's call id, with its time.
- A rollout left to run more than 30 days with nobody pausing or
  resuming it fires on each step after that. Pause and resume it.
- While the last server of the cell upgrades to version 55, an admin
  call that began on it just before can still send a command (a move)
  with an id that has no time. That command fires once. Check the
  call id in the export: an event of the right kind with it means no
  harm.

**What the check needs.** At least one gateway with an audit export. With
none, no gateway can answer, and a command waits
(`SandboxdActionLogCommandCheckStuck` after 2 hours). After 30 days it
counts as unverified, not as unlogged. With an S3 or file export, a
gateway reads back the events another gateway exported first. With a
webhook or a bus it cannot, so its index starts again more often
(`SandboxdActionLogIndexRestarted`).

**What a gateway answers.** A node asks one gateway at a time, and asks
the next one only about what is still open:

- **found**: an event of the right kind has the call id. Matched.
- **missing**: the gateway's index covers the call and the command, and
  no event has the call id. Unlogged: this alert.
- **uncovered**: the gateway read the cell past the command, but its
  index does not reach back to the call. It started later (its first
  pass, a new cell, or the 40-day prune), or it started again after a
  hole. The node asks the next gateway.
- **unknown**: the gateway has not read the cell to 2 minutes after the
  command yet. The node asks again 30 seconds later.

When every gateway says "uncovered", the command is unverified
(`SandboxdActionLogCommandUnverified`), unless the oldest index started
before the call. Then it is unlogged: see the last row of the table.

If a gateway could not be reached, or failed, the node does not decide
from the others' answers. A gateway it could not ask may hold the call.
Every command that no gateway found or called missing waits, as
"unknown", and the node asks again on its next pass. A gateway that
stays broken shows as `SandboxdActionLogCommandCheckStuck`. A gateway
with no index yet (it answers 503) or with an older build (404) is
passed over: it cannot hold the call.

A gateway's index keeps 40 days. A rollout step's call can be up to 30
days old, so a gateway whose index is older than that call can always
check it. The known limit: when every gateway is newer than the call
(all were added, or all lost their index, after the rollout's last
pause, resume or start), they all say "uncovered". A made-up call there
is only unverified, a warning, not this alert.

## Command unverified (`SandboxdActionLogCommandUnverified`)

**What it means.** The cell made one of your nodes run a command, and
nothing could check it against the action log. A warning: the cell may
have done nothing wrong, but the check did not happen. It is one of:

- every gateway that answered said "uncovered": the call began before
  any gateway's index starts;
- no gateway answered for 30 days;
- the command had no call id, and not every server of the cell sends
  one yet (during the upgrade of the cell's servers).

**What to check.**

1. The node's log line "nothing can check a command" has the route, the
   path, the call id and the time.
2. Look for the call id in the export (`event.call_id`) yourself. The
   export keeps events longer than a gateway's index.
3. Did the gateways' indexes start again (`SandboxdActionLogIndexRestarted`)?
   Was a gateway pod replaced on `emptyDir` storage? Each starts that
   gateway's index again.
4. During an upgrade of the cell's servers, a few of these are expected.
   They stop once every server sends calls.

## Command check stuck (`SandboxdActionLogCommandCheckStuck`)

**What it means.** A node has a command from the cell that it has not
checked for 2 hours (`aerolvm_action_log_commands_oldest_pending_seconds`).
It checks a command 5 minutes after it came, so the gateways have not
answered for it all that time. After 30 days the command counts as
unverified.

**What to check.**

1. Does any gateway run an audit export? With none, no gateway answers.
2. Does a gateway fire `SandboxdActionLogExportStalled`? A gateway that
   is not caught up with the cell answers "unknown".
3. Can the node reach a gateway? Its log line "action-log match: check
   failed" says what failed
   (`aerolvm_action_log_command_check_failures_total`).

When a gateway catches up, the node checks the waiting commands, and the
alert clears.

## Command not recorded (`SandboxdActionLogCommandNotRecorded`)

**What it means.** A node ran a command from the cell, but could not
write its record. That command is never checked. It is one of:

- the node's store failed (`aerolvm_action_log_command_record_failures_total`);
- the node already holds 100,000 records
  (`aerolvm_action_log_command_records_dropped_total`). A record stays
  at least 30 days after it is checked, so this needs far more commands
  than any rollout or evacuate sends, or records that are never checked.

**What to check.**

1. The node's log line "the cell's command is not recorded" says which,
   with the route and the call id.
2. For a store failure: the node's disk and its other store errors.
3. For a full store: does `SandboxdActionLogCommandCheckStuck` fire? If
   no gateway answers, records pile up. If many commands came, find out
   from the cell's operator why.

## Index restarted (`SandboxdActionLogIndexRestarted`)

**What it means.** A gateway keeps an index of the call ids in the
events it exports. Another gateway confirmed events this one never
pulled, and this one could not read them back from the export. So its
index started again from there (`aerolvm_action_log_index_jump_restarts_total`).
Commands whose calls were in those events are checked by the other
gateways only. When every gateway lost a call, the node pages
(`SandboxdActionLogCommandUnlogged`); when only some did, it does not.

**What to check.**

1. The gateway's log line "the index starts again" has `why`: the
   export cannot read calls back (a webhook or a bus), the jump is
   longer than a gateway reads back, a read failed, or the export holds
   no event for a number another gateway confirmed.
2. For a failed read: the credentials and the bucket policy
   (`s3:GetObject` on `<prefix>/action-log/*`).
3. For an event the export does not hold: check the export for the
   numbers in the log line. Another gateway confirmed them, so it
   should have written them.

## Cell versions down (`SandboxdActionLogCellVersionsDown`)

**What it means.** A node is strict with a command from the cell when
every server of the cell sends the admin call (the `CommandCallsStamped`
gate, cluster version 53) or makes call ids with their start time (the
`CommandCallsTimed` gate, version 55). Both gates read the versions the
cell's own servers report. So a changed cell could report an older
version to turn a page into a warning.

Once a node has seen a gate on for its cell, it keeps the gate on. It
stores that in its own database, one row per cell and gate, so a restart
does not forget it. The cell is the node's own CA pin, so a node moved to
another cell does not carry it. When the cell's reported versions go
down below a gate the node keeps, the node still checks every command as
strictly as before. It writes a warning, "the cell's reported versions
went down", and counts each command it checked that way
(`aerolvm_action_log_command_gate_held_total`, by gate). This alert
fires while that count goes up.

**What to check.**

1. The node's log line names the gate, its version, the cell and the
   lowest version the cell's servers report now (`cell_versions_from`).
2. Run `sudo sandboxd action-log-gate show` on the node (in a pod:
   `kubectl -n <namespace> exec <pod> -c agent -- sandboxd
   action-log-gate show`). A gate marked `HELD` is one the cell now
   reports off.
3. Ask the cell's operator whether the cell's servers were rolled back
   on purpose, and to which release. The cell's upgrade history shows
   it (`aerolvm upgrade status` on the cell).

**What to do.**

- **No rollback on purpose:** treat it as a security incident. The cell
  reports versions its servers do not run. Keep the gate: the node goes
  on checking every command as strictly as before.
- **A rollback on purpose, below the gate's version:** the rolled-back
  servers send commands with no call, or call ids with no time, so the
  node pages on each one (`SandboxdActionLogCommandUnlogged`). Lower the
  gate on each customer node:

  ```bash
  sudo sandboxd action-log-gate lower --gate CommandCallsStamped --ticket CHG-1234 --yes
  ```

  Only the node's own operator can lower a gate, over the node's local
  listener. Each lowering writes an `action_log_command_gate` audit
  record with the gate, the node's cells, the ticket and the caller, and
  a WARN log line. A gate the cell reports on again latches again on the
  next command.

## Export cursor lost (`SandboxdActionLogExportCursorLost`)

A gateway on an export that cannot be read back (a webhook, a bus or
stdout) started with no cursor while the cell already exports. This
warning only asks a person to check.

**Expected once per replaced gateway pod.** Every rollout or eviction of
a gateway pod on such an export fires it once for the new pod. There is
nothing to do if the old instance shows no `SandboxdActionLogChainBreak`
and no `SandboxdActionLogExportRewound`. The gateway cannot tell a new
pod from one that lost a hold: both start with an empty state folder at
the cell's last confirm. So the alert does not skip new pods.

**Why it matters.** The cursor file holds a hold (see
[How a gateway checks the cell](#how-a-gateway-checks-the-cell)). A pod
replaced on Kubernetes loses the file. The new pod pulls the same events
and holds again on a break among them. But it cannot check the first
event against the export, because the export cannot be read back. So a
hold on that first event can be lost.

**What to check.**

1. Did the old gateway hold? Look for `SandboxdActionLogChainBreak` or
   `SandboxdActionLogExportRewound` on the old pod's `instance` before
   the new one started, or for "does not chain" or "stopping" in its log.
2. If it did not, there is nothing to do. The new pod goes on from the
   cell's last confirm. It may send some events again; a repeat has the
   same key (`X-Aerol-Action-Log-Key`), so the receiver can drop it.
3. If it did, treat the cause as the alert that fired says, as before a
   [release](#release-a-hold). Compare the receiver's copy of the
   event at that number with the cell's.

A new gateway on a cell that already exports (one added on purpose)
fires this too. Check its log line: it names the cell's last confirm.
