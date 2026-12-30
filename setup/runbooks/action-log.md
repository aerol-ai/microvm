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
