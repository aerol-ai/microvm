# Cell generation id

Part of the managed sandbox plane plan (PR #1900, item ER20; BYOC
Phase 3 item 7). It covers the generation id (sections 1 to 10) and the
restore hold (section 11). The cut-off lane keeps the cut-off journal and
its registration; section 6 says how it uses the same id. "The cut-off
note" below is that lane's design note, which goes with its own PRs.

- **Status.** PR A builds sections 1, 2.1 to 2.3 and 3, and the PR A
  tests in section 4. PR B builds 2.4, 5 and 10. PR C builds 11. N1
  builds 12.
- **Where this note and the code differ, the code is right.** The
  differences known when PR A was written are marked "Implementation"
  in place.
- **Finding codes** such as P2-1 or C3-1 come from the design review.
  They are kept so that the code comments that cite them still lead
  here; each one's point is in the text where it is cited.
- Line numbers in file references are from main at
  `00fb33deb6f2641739615a7cd23ae67324d385c5` and drift. Search for the
  name instead.

## 0. The short version

- **The problem.** After a control cell is restored from a backup, or
  recovered with `recover-quorum`, its Raft index goes back. Every node
  that polls with a `since` cursor gets "unchanged" until the cell passes
  the old cursor. It keeps its old token list, deny set and placement
  rows, and misses every revoke and ownership change made after the
  restore. Workers also destroy every sandbox made after the backup
  within about 5 minutes (the #2053 finding).
- **The fix.** Each cell holds a generation id in its FSM. A new one is
  written at bootstrap, and after a restore or `recover-quorum` that
  leaves this node as the only voter. Every answer to a gateway or
  worker carries the id, and the node sends the last one it confirmed.
  A different id means the cell went back. The node holds every local
  sandbox, drops its cursors and reloads. While it reloads it is not
  fresh (503), never the old copy.
- **What makes it safe.**
  - Only the leader, after its term's read barrier, can say "reset". A
    follower with another id answers 503, and the node tries the next
    server.
  - A server that may still hold the old history (a pending marker, not
    caught up, or no id while the node holds one) answers 503, never the
    old id.
  - An old server sends no id and an old node sends none, so a mixed cell
    never resets. Below the FSM gate nothing changes.
  - A new node with no id says so (`none`). The leader tells it to adopt
    the id when no restore happened since the first id, and to reset
    otherwise. So the first id costs nothing, and a node that lost its id
    still holds its sandboxes.
  - The node keeps its id in its own database, so a backup and a restore
    of the node keep the id and the rows together.
- **Nothing is lost on the node's side.** Revokes it saw are kept
  (section 2.4), and sandboxes the restored cell forgot are held for the
  admin (section 11), never destroyed by the cell's word alone.

## 1. Where the id lives

### 1.1 FSM state and the op

- New FSM state:
  - `current`: `cellGeneration{ID, From, CutIndex, Nonce, Reason, Index}`.
  - `history`: the last 8 `cellGeneration` records, `current` included.
- Fields:
  - `ID`: 128 random bits, hex. The proposer picks it, never Apply.
  - `From`: the id this one replaced; empty for the first id.
  - `CutIndex`: the last Raft index of the history that was put back.
    Every entry at or below it is from the old history; every entry of
    the new history is above it. 0 for the first id, which cuts nothing:
    its history goes on unbroken, so the tree walk in 2.4 skips it.
  - `Nonce`: from the marker, for "already done" checks and logs.
  - `Reason`: `bootstrap`, `restore` or `recover-quorum`.
  - `Index`: the op's own log index, set at Apply.
- Both are in every FSM snapshot. A restart, a snapshot install and a
  rejoin all hold the same id. `restoreSnapshot` swaps the id and the rows
  together, under `f.mu`.
- New op `opSetCellGeneration{ID, From, CutIndex, Nonce, Reason}`, gated
  with `raftServersSupport(cellGenerationFSMOpsVersion, ...)` at the next
  free version. Implementation: PR A uses opcode 65 and the next free
  version on main; both are placeholders, because other PRs in flight
  hold opcodes 59 to 64 and nearby versions, and the numbers are checked
  again at each rebase. "The gate version" below means that version.
- **Apply is a compare-and-set (P2-2).** If `current.ID != From`, nothing
  changes. Otherwise set `current`, with `Index` from the log, and push it
  on `history` (oldest dropped past 8). Apply reads only the command and
  the FSM: no clock, no random source. Replay gives the same result.
- **Below the gate (P3-1).** The op is refused below the gate version, on the
  `raftServersSupport` path and on the legacy `raftServersRunAtLeast` path
  (active version 0). Implementation: `TestCellGenerationLoopMarker`
  closes the gate through the active version; the legacy path is the
  shared `raftServersRunAtLeast` check that every gated op uses.

### 1.2 Who proposes

One loop per server, with the `atomic.Bool` latch + `sync.Mutex`
single-flight pattern (`EnsureLayer4Ready`). It retries on a ticker and
on every leadership event, and proposes on the leader's own Raft. Only
the leader's own loop proposes: the raw apply route that peers use
refuses the op from anyone (`errCellGenerationOpNotForwardable`, P3-10),
and a test checks it. A forced reset is a fleet-wide 503 window, so this
door stays shut.

- **First id.** When this server leads, the gate is open, the FSM has no
  id and this server holds no marker, it proposes `From: ""`,
  `Reason: bootstrap`. A new cluster gets its id after the first
  election. An upgraded cluster gets one when the rollout finalizes.
  - **A marker beats the first id.** With one voter both
    loops run on the same server, so while a marker is pending the
    first-id loop waits. The compare-and-set would give one change
    anyway; this keeps `Reason: restore` and the marker's `CutIndex` in the
    record, which the admin's report and the tree walk read.
- **A marker** (1.3). When this server leads and has applied past the
  marker's `CutIndex` (its term's read barrier gives that):
  - a `history` record with the marker's nonce: the op already committed;
    delete the marker;
  - otherwise `From` is the id in effect at `CutIndex`: the newest
    `history` record with `Index <= CutIndex`, or `""` if there is none.
    Propose a new id with that `From`, the marker's `CutIndex`, nonce and
    reason. Delete the marker once the op has committed, whether the
    compare-and-set took it or not;
  - if `history` is full and every record is newer than `CutIndex`, the
    marker is stale (8 changes since it was written). Delete it, log, and
    count it. It never proposes.
- **No membership change while a marker is pending (C3-1).**
  The marker server is the only Raft server, and it must stay so until
  the op commits. Otherwise a server that joins in the gap installs the
  rewound history, closes its catch-up latch (set once, `client.go:353`,
  `:495`), and serves the backup's id. Every node that held that id (no
  change between the backup and the loss) would then take the rewound
  data: the rewind this id exists to catch. In flat mode, that server's
  own boot replay sees FSM id = stored id, holds nothing, and destroys its
  unplaced rows. So, while a marker is pending:
  - `handleMemberJoin` (`voter_autojoin.go:64`) and `reconcileVoters`
    (`client.go:197`, every 5 s) return early;
  - the join port answers every join (server, worker, gateway) with 503
    and `Retry-After`;
  - the marker's op is proposed as soon as this server becomes leader (on
    the leadership event), not only on the ticker, so the window is one
    barrier.
  A test checks that a gossip join and a manual join while a marker is
  pending change no Raft configuration, and that both go through once
  the op commits.
- **Gate closed.** The marker stays. `aerolvm_cluster_generation_marker_pending`
  is 1 on that server, and `SandboxdCellGenerationPending` fires after
  15 minutes. Runbook: finalize or roll back the restored rollout. Until
  then agents get 503 (2.2), so they fail closed.

### 1.3 Who writes a marker (P1-1)

Both writers decide at boot, inside `setupRaft` (`internal/cluster/raft.go`),
where the log, stable and snapshot stores are already open, before
`raft.NewRaft`. One rule for both: **a marker only when the configuration
that will run has exactly one voter, and it is this node.**

- **`recover-quorum`.** `maybeRecoverRaftClusterFromPeersFile`
  (`raft_recovery.go:26`) reads `peers.json`. Before `raft.RecoverCluster`
  it reads the log's last index (or the latest snapshot's, if higher).
  That is `CutIndex`. If the peers file has one voter and it is this
  node, it writes the marker. `sandboxd recover-quorum` always writes such
  a file (`nodeops/quorum.go`).
- **A restore.** `nodeops.Restore` (`internal/nodeops/restore.go:74`)
  writes a request file, `<raft dir>/cell-generation.restored`, only when
  the archive put a Raft directory back. A worker's restore has no Raft
  directory and writes none (P3-9). At boot, `setupRaft` reads the
  restored configuration: the latest snapshot's `Configuration`, then any
  configuration entries in the log after it.
  - One voter, this node: write the marker, with `CutIndex` the larger of
    the log's last index and the latest snapshot's index, as for
    `recover-quorum`. A one-server cell (the trial pod) is
    this case.
  - More than one voter: this is a server restored into a live cell. The
    cell's history never went back. Write no marker, log "restored into a
    live cell: no new generation", and count
    `aerolvm_cluster_generation_marker_skipped_total{key=live_quorum}`.
  - Either way, delete the request.
  - `Restore` prints which case applies, so the operator sees it before
    starting sandboxd.
- **A hand-written `peers.json` with several voters** (the HashiCorp
  guide shows one): no marker, counted with `key=multi_voter`. The
  runbook says to use `sandboxd recover-quorum`, which writes one voter.
- **Why one voter.**
  - A restore into a live quorum (backup-restore.md's SEV-2 case) must
    never reset anyone.
  - With one voter, this server leads the new history and no other server
    writes to it first. Other servers rejoin with their Raft directory
    moved aside. So every new-history entry is above `CutIndex` and every
    entry at or below it is the old one. The carry-over (2.4) depends on
    that.
- **Not covered.** Raft files copied by hand, without `sandboxd restore`
  or `peers.json`. Nothing can see that. The runbook says to use the
  tools.
- **A one-voter backup restored into a cell that has since grown (P3-11).**
  The restored configuration has one voter, so the node
  elects itself next to the live servers. That split brain exists today;
  with this note the marker also gives it a new id. `sandboxd restore`
  compares the node's settings with the archive: when the settings name
  other servers to join and the archive's Raft configuration has one
  voter, it prints a loud warning before it changes anything, and the
  marker log line repeats it. It does not refuse (decided, Q5 in section
  9): `--force` is already required and the restore hold guards the
  data. A refusal behind a new flag is a follow-up option.

### 1.4 How many changes (P2-2)

| Case | Result |
|---|---|
| Restore of a backup from before the gate version: the first-id loop and the marker race | Both would send `From: ""`, but a pending marker keeps the first-id loop from proposing (1.2), so the marker's op is the one change, with `Reason: restore` and its cut. If the loop proposed anyway, the compare-and-set would still give one change. |
| A stale marker (its op committed, then a crash before the delete) | Its nonce is in `history`: deleted, no op. Or `From` no longer matches: no change. |
| A one-server cell restored twice from the same backup | Each restore is a real rollback, and the second cuts back before the first's op. So `From` is the backup's id both times, and each restore gives one change. Nodes that took the first id reset again, which is right. The two new ids are siblings (`B{From A, cut c}`, `C{From A, cut c}`): the generations form a tree, and the cut is walked on it (2.4, P2-2), so a `B` holder gets `cut = c`. |
| A restore of a backup from before the first id | The marker's `From` is `""` (no id at `CutIndex`), so the new id is a second child of the root, beside the old first id. Its record is `Reason: restore`, never `bootstrap` (1.2), so a node with no id is told to reset, not to adopt (2.2). |
| Several survivors with a hand-written `peers.json` | No marker (1.3). |

## 2. The wire

### 2.1 Headers, on every agent answer (P2-4, P3-12)

- **The server** adds `X-Aerolvm-Cell-Generation: <id>` to every answer on
  every route a gateway or worker can call: the three feeds, the two page
  walks, ownership and lease reads, the cut-off register batch and the
  rest. That includes 304 and 503. No header while the FSM has no id.
  - **Which routes.** The list comes from the internal
    listener's agent-reachable mux and the peer-role allow list, not from
    the `PublicInternal*` names. It includes the raw apply route
    (`InternalAPIPath`), which agents use to propose. Implementation: the
    wrapper is in the internal server's `route` helper, which registers
    every route on that listener, the catch-all included, so no route
    can be added without it.
  - The wrapper is the outermost layer on that mux, so an answer refused
    before the handler (an auth refusal, a rate limit) carries the header
    too. A node that holds an id never takes an answer without one (2.3).
  - The id that stamps an answer is the one read when the request
    arrives, under `f.mu` (rule 6 in 2.2 says why that is safe; P2-3,
    P3-12).
  - The probe's reset answer (2.2 rule 5) also carries
    `X-Aerolvm-Cell-Generation-Cut: <n|unknown>` (2.4); PR B adds the
    spread to use (section 10). An adopt answer carries
    `X-Aerolvm-Cell-Generation-Adopt: 1` instead (rule 5, P1-1).
  - Both also carry `X-Aerolvm-Cell-Generation-Root-Cut: <n|none>`: the
    smallest cut on the current id's walk to the root, or `none` if that
    walk has no cut (P3-1; 2.4).
  - **Outside the wrapper, on purpose (P3-6).** The join port
    (`join_server.go`: `/v1/join`, join by certificate, preflight, cluster
    info) and the link session routes (`link_sync.go`) are not on the
    agent mux, and the join client does not use `doControlPlaneBytes`.
    A joining node has no sandboxes and no copy to protect, and the link
    session is covered in section 6. They live on another listener, so
    the internal listener's `route` helper never sees them.
- **The node** sends `X-Aerolvm-Cell-Generation-Seen: <id>`, its confirmed
  id (2.3), on every call, or `X-Aerolvm-Cell-Generation-Seen: none` when
  it holds no id (P1-1). Implementation: it is set, and the answer's
  stamp checked, in the agent's `doHTTPRequest`, which every
  control-plane call goes through (`doControlPlaneBytes` and the calls
  outside it). Only an old build sends no `Seen` header at all.
- Headers keep the 304 path, and old clients' JSON, unchanged.

### 2.2 The server's rule

One wrapper around every agent route. In order:

0. **Not safe to answer (P1-2, P3-17).** This server holds a marker, or
   `PlacementViewCaughtUp()` is false (`catch_up.go:105`): answer 503 with
   `Retry-After: 1`, **unstamped** (implementation): this server's id may
   be behind or the history being put back, so it is no verdict, and a
   node must not read it as a mismatch and arm its hold; it asks the
   next server. Covers the three feeds, the page walks, ownership
   reads and the cut-off register batch. Without the last one, the
   leader's `restore_hold` backstop would see the backup's own id as
   current and register old-generation rows into the rewound cell.
   Implementation: a server catching up reads the leader's index, and
   the leader's read-index answer carries `cell_generation_pending` while
   it holds a marker. A server catching up does not latch on that answer,
   so a non-voter (which `onlyVoterIs` does not count, so it holds no
   marker of its own) stays at rule 0 until the marker's op commits.
   The flag rides a 200, not a 503: an upgrade fence reads the same
   index, and a rollout that upgrades an older server (to open the gate
   that clears the marker) must not wait on the marker.
   The wrapper's outer stamp, which also covers a refusal before the
   rules (the peer check, the walls), leaves the answer unstamped too
   while this server is not ready (review P3-6 on #2079). A node does not
   read a not-ready server's id as a mismatch, arm its hold and probe for
   nothing.
1. No `Seen` header at all (an old build): answer as today. A new build
   always sends one (2.1), so this rule is for old builds only (P1-1).
   Implementation: rule 1 runs before rule 0. A server calling a server
   sends no `Seen` header, and it is answered as before even while this
   server is not ready; the read index above is the one such call that
   needs to know about the marker, and it carries the flag.
2. A seen id or `none`, and no id in this FSM: as today for `none` (the
   cell has no id yet, and neither has the node). For a seen id: 503. The
   cell went back to before its first id, or its gate is closed (1.2).
   Counted with `aerolvm_cluster_generation_mismatch_total{key=no_server_id}`.
3. The seen id equals this server's id: answer as today.
4. Different (`none` counts as different once this FSM has an id), and
   this server does not lead: 503 with `Retry-After: 1`, never a 401 and
   never an empty answer. `doControlPlaneBytes` already moves to the next
   member on a 503 (`agent.go:1944`).
5. Different, and this server leads: wait for `LeaderReadReady`
   (`internal/cluster/leader_read_ready.go`, #2048's per-term barrier;
   P3-16), then read the id again. One barrier latch per term, shared with
   the cut-off note's S1.
   - The barrier failed or timed out (`ErrLeaderReadNotReady`): 503. Never
     a reset, never "as today" (P3-2).
   - Equal now: answer as in rule 3. This leader had not applied the op.
   - Still different: **no handler runs (P2-1).** Every route
     but one answers 503 with `Retry-After: 1`, stamped with the current
     id. A write never commits for a node that has not confirmed the id,
     so a create's place op cannot commit while the node is told it
     failed (no phantom row), and a confirm proved under an old id cannot
     land in a new one. This holds for `none` too, at the first id.
   - **The one route that answers a mismatch: the generation probe**,
     `GET /internal/cell-generation` (`InternalCellGenerationPath`, a
     leader call on the internal listener, a `peer` row in
     `internal/routetable`; the admit step answers it, never a
     handler). It
     carries no data, only the verdict. The leader walks the tree from
     the seen id (or from the root for `none`) to the current id (2.4):
     - **the path has no cut** (P1-1): only the first id lies between
       them, so this is `none` at the upgrade, or a new pod. It answers
       **adopt** (`X-Aerolvm-Cell-Generation-Adopt: 1`). The node writes
       the id, with no holds and no walk;
     - **the path has a cut, or is `unknown`:** a restore happened that
       this node has not confirmed. It answers **reset**, with the cut
       and the root cut (2.1, 2.4).
     - The feeds need no reset mode of their own: the node's followers
       reset when the confirmed id changes (2.4, `SubscribeCellGeneration`),
       and their next poll sends the new id and matches.
6. **The id read at the start stamps the answer (P2-3; C3-1 and C3-2).**
   The wrapper reads the id under `f.mu` when the request
   arrives and stamps the answer with that id, even if the FSM changed
   while the handler ran. For `none` against a cell with no id at the
   start, that means no header: "no news", which a node with no id takes
   (2.3). **Invariant: an answer whose handler ran is never turned into a
   503.** A 503 makes `doControlPlaneBytes` try the next member
   (`agent.go:1944`), so a converted write would run twice. The
   invariant is safe because a serving server can see only one id change
   mid-request, the first id (`""` → a first id), and that is the same
   history:
   - rule 0 cannot turn true mid-request: a marker is written only at
     boot, before the listener serves (1.3);
   - a restore's op commits while its server is the only Raft server and
     answers 503 to every agent call (rule 0), and no server joins while a
     marker is pending (1.2, C3-1). So no other server has the restored
     history before the new id.
   - As a guard, the route checks the id again once the handler returns
     (`checkCellGenerationStraddle`; implementation: after the handler,
     not a `ResponseWriter` wrapper, so no write path is touched). If it
     sees any change other than `""` → a first id, it does not convert
     the answer: it counts
     `aerolvm_cluster_generation_mismatch_total{key=straddle}` and logs at
     error. A test plants that case and checks that the answer keeps its
     status and its start-id stamp.
   - A parked long-poll (`placementChanges`) is the one case that reads
     after a wait. Implementation: the handler checks the id after its
     read returns and before it writes the answer
     (`cluster.CellGenerationMoved`), and answers 503 with key
     `moved_under_read` if the id moved. It only read, so a 503 changes
     nothing and the invariant (about handlers that may have written)
     holds.

Counted on the server with
`aerolvm_cluster_generation_mismatch_total{key=not_ready|no_server_id|follower_503|leader_503|leader_reset|leader_adopt|leader_caught_up|barrier_failed|straddle|moved_under_read}`
(`leader_503` is rule 5's refusal; `leader_adopt` and `leader_reset` are
the probe's answers).

**Why followers answer 503 to `none`.** A follower that lags may not
have the latest record, and the adopt-or-reset choice must be made on the
latest history. Sending every `none` to the leader costs one probe per
node per id: a node adopts on its first probe and then sends its id. At
the first id after an upgrade, every node sends one probe to the leader;
a probe carries no data, so 2,000 probes cost about one normal poll round
[estimated]. A follower that answers after its own read index is the
same later option as in 2.3.

### 2.3 The node's rule

The node keeps a **confirmed** id and the last 4 ids it held **in its own
database** (`state.db`, a one-row `cell_generation` table), not in a file
(P2-3). It is read into memory at store open, before the first
Reconcile or replay pass, and `doControlPlaneBytes` reads the in-memory
copy.

- **Why the database.** A node backup copies `state.db` with
  `VACUUM INTO` (`internal/nodeops/backup.go`), so the id goes into the
  archive with the rows, at the same instant. `nodeops.Restore` puts the
  database back whole (`restore.go`), so a restored node always holds the
  id its rows were last checked against: nothing to add to the archive,
  nothing extra to move aside. A file next to it would need both, and
  could still disagree with the rows. The holds (section 11) are in the
  same database, so the holds and the id are written in one transaction
  (11.1). The table is added with the `/add-store-column` rules
  (idempotent `CREATE`, a regression test).
- **A node with no id** (a new pod, an upgraded node, a database from
  before this build) sends `Seen: none` (2.1). It takes the id from the
  leader's adopt or reset answer to the probe (next points), never from
  any other answer. Any other answer that carries an id is an unconfirmed
  mismatch (below).

- **An answer with the confirmed id:** normal. Implementation: "the
  confirmed id" is the one the request carried, read once for the Seen
  header and the check. Another call's probe can confirm a new id while
  a call is in flight. Judged against the id held when the answer lands,
  a 503 that ran nothing would look like a plain refusal (never sent
  again), and a 2xx that ran would look like a lagging server's (sent to
  the next server, so it runs twice). A 2xx under the id held now is
  taken too: this build's servers run no handler under an id the request
  did not name.
- **An answer with no header:**
  - to a node with no id: no news. This is an old server, or a cell with
    no id yet;
  - to a node that holds an id: **not taken (P3-10).** The call
    moves to the next member, as on a 503, counted with
    `aerolvm_cluster_generation_refused_total{key=no_header}`. Once the
    cell has an id, every server in Raft runs a build that sends the
    header (the op's gate), and the wrapper is outermost (2.1). So an
    answer with no header comes from a server that is out of Raft: an
    obsolete one (`removeObsoleteServers`, `active_version.go:389`),
    whose FSM is stale. `controlPlaneMembers` (`agent.go:2203`) does not
    leave those out today: the gossip index keeps every live server with
    an internal URL (`gossip.go:246-256`), and an Agent does not know the
    active version. The node-side rule covers flat and remote mode with
    no new member data. Implementation: this holds for a refusal too
    (review P3-2 on #2079). Any non-2xx with no header but a 503 (a 304,
    404, 409 or 410 among them), to a node that holds an id, is not
    taken: a frozen copy's "unchanged" or "gone" says nothing about this
    cell. A 503 with no header (rule 0, rule 2) already moves to the next
    member.
- **During a reset walk (P3-3):** a page must carry the new id. A page with
  no header or another id is retried on the next server, never merged.
  (With P2-1, a server whose id differs answers 503 anyway.)
- **The probe's adopt answer, from the leader (P1-1):** only to `none`.
  The node writes the id and its root cut, and changes nothing else: no
  holds, no walk, no carry. Its data came from the same history.
- **The probe's reset answer, from the leader:** with adopt, the only way
  the confirmed id changes.
  - If the new id is one of the last 4 ids it held, refuse it: a real
    history never goes back to an old id (P2-2), so this is split brain
    (P3-11). Keep the confirmed id, count
    `aerolvm_cluster_generation_refused_total{key=old_id}`, alert
    (`SandboxdCellGenerationWentBack`), and fail closed: the mirrors stay
    not fresh while the cell answers with an id the node will not take.
    Implementation: the same check runs on adopt answers and on a
    server's self-confirm (its FSM on an id its database held before).
    When the whole cell went back, every server answers with an old id,
    so no call ever sees a mismatch: an answer with an id in the last 4
    (counted `stale_server`, not taken; a lagging follower is normal and
    arms nothing) starts a background probe at most once per 5 seconds
    (`kickStale`), and that probe finds it.
  - Otherwise, in this order: one store transaction writes the restore
    holds (section 11), the token mirror's carry base (2.4) and the new
    id; then the followers reset (2.4). A crash before the transaction
    leaves the old id: at restart the node's first call sees the mismatch
    again, which arms the node-wide hold, and it confirms again. No cell
    decision acts in between, because every cell answer it could act on
    is that mismatch. A crash after it leaves the holds, the base and the new
    id, so the restart computes the carry from the base (P3-15).
    Implementation: in PR A the transaction writes the id alone
    (`ConfirmCellGeneration`) and publishes the change
    (`SubscribeCellGeneration`); PR B adds the base and the followers'
    reset, and PR C the holds, to the same transaction.
  - A node with no id that gets a reset (`none` after a restore) does the
    same, with the old id empty. A node that holds nothing (a fresh pod:
    no local sandboxes, no synced copy) writes no holds and no base, so
    its reset is its normal first load.
- **Any other answer with another id:** an unconfirmed mismatch. After
  P2-1 the server sends it only as a 503 that ran no handler,
  so nothing changed in the cell. `doControlPlaneBytes` then:
  1. arms the node-wide hold (section 6);
  2. runs the probe at once, single-flight: one probe per node however
     many calls see the mismatch, and never from inside the probe;
  3. on **adopt**, writes the id and retries the call once. At the first
     id after an upgrade, a create's place op is refused with 503,
     commits nothing, and then commits on the retry: the caller sees one
     slow call, not an error, and the cell never lists a phantom row;
  4. on **reset**, confirms as above and returns
     `ErrCellGenerationUnconfirmed` for this call; the caller retries
     after the followers reset;
  5. if the probe fails (no leader, a 503), returns
     `ErrCellGenerationUnconfirmed`. It never changes the confirmed id.

  Implementation notes:
  - The member loop stops at the first stamped 503 with another id and
    goes straight to the probe: the id is the cell's, so every other
    server would answer the same.
  - A caller that waited behind another's probe reuses its verdict: after
    a reset it does not retry either. The verdict kept is the one that
    changed the id (review P3-3 on #2079): a later probe that only
    matches (`kickStale`, another caller) does not overwrite it, so a call
    sent under the old id that lands after it still reads the reset.
  - Calls outside `doControlPlaneBytes` (the capacity push, the signing
    keys) send `Seen` and check the answer too; when one arms the hold,
    it starts the probe in the background, one at a time (`kick`), so an
    idle node still confirms.
  - A 2xx with an id the node never held is not sent again anywhere (its
    handler may have run in a history the node has not confirmed) and
    arms the hold; this build's servers never send one. The caller gets
    a 502, "it may have run" (`ErrPeerReplyLost`), never a 503, which
    tells a client that nothing ran (the SDKs send even a non-idempotent
    call such as exec again after a 503, never after a 502).
  - A node with no id asks the probe at start, again with backoff (250 ms
    doubling up to 30 s, each wait spread over 80 to 120 %) until a
    server answers, and stops at `Close`. The spread keeps nodes that
    started together from asking in step.
  - A probe round ends at the leader's answer. Every rules 503 carries
    its key in `X-Aerolvm-Cell-Generation-Refused`; `no_server_id` and
    `barrier_failed` on the probe come only from the leader, so the node
    asks no other server that round (followers answer `follower_503` to
    the probe). Without it, a cell with no id yet (a long mixed-version
    rollout) would get one probe per server per node per round: about
    333 a second from 2,000 nodes and 5 servers at the 30 s cap.
- **Callers retry, never fail hard (P3-4).** A 503 from the rule
  is only correct if the caller retries it. Every startup path (the first
  feed polls, the first ownership read, joining as a worker or gateway)
  treats 503 and `ErrCellGenerationUnconfirmed` as "retry with backoff"
  (the existing control-plane backoff), never as fatal, so a new pod at
  the first-id upgrade does not crash-loop. A node with `none`, or one
  whose first call is a mismatch, runs the probe before its other
  startup calls. Implementation: `ErrCellGenerationUnconfirmed` wraps
  `ErrNotLeader`, so every caller already treats it as a leader change:
  the API answers 503 with `Retry-After`, the boot ownership replay and
  secret re-fanout retry on a ticker, and the feeds and watchers are
  loops. The start probe runs in the background from `NewAgent`.
- A gateway with no session to the leader cannot confirm a reset: every
  follower answers 503. It goes not fresh until a session returns.
  Implementation: counted with
  `aerolvm_cluster_generation_refused_total{key=probe_failed}`.
  A later option is a follower that answers after its own read index,
  with a fresh read index on each mismatch and never one cached per term
  (P3-5).

### 2.4 What each follower does on a reset

- **TokenMirror** (`internal/identity/mirror.go`):
  - drop the cursor, set `synced = false`, and page-walk. `LookupToken` is
    then not fresh, and API calls get the existing 503 "stale", never the
    old copy. The wait before the walk is in section 10. A node with no
    synced copy (a new pod) walks at once: its walk is its first load, and
    the spread is for nodes that hold a copy;
  - **keep refusing what it saw revoked, by index (P2-1).** Let `H` be the
    old synced copy's cursor and `cut` the reset answer's cut. Before the
    swap, keep the ids that are in the new list, absent from the old copy,
    and have `Version <= min(H, cut)`. A token's `Version` is the Raft
    index of the write that made it (`internal/identity/token.go:32-34`).
    - A new-history token has `Version > cut`: never refused.
    - A token at or below `H` that is absent from a copy at `H` was
      deleted by `H`. If it is still in the restored list with
      `Version <= cut`, that delete came after the cut: it was revoked
      after the backup.
    - No clocks are compared, so follower lag, a clock that is off, and a
      token made in the P1-2 window are all handled.
  - **The cut over several changes: a tree, not a chain (P2-2).**
    A marker's `From` is the id in effect at its `CutIndex`, so a
    restore that cuts back before an earlier change branches from an
    older id, and the records form a tree whose root is "no id". The
    leader computes `cut` for seen `S` and current `X` from `history`:
    1. walk `From` links up from `X` to the root, marking each record;
    2. walk up from `S` (nothing for `none`) until a marked record or the
       root: that is the lowest common ancestor (LCA);
    3. `cut` is the smallest `CutIndex` of the records on both walks
       below the LCA, skipping first-id records (they cut nothing, 1.1).
       No such record means no cut. That happens only for `none` against
       a cell whose current id is its first id: the adopt case (2.2
       rule 5);
    4. if `S`, or any record a walk needs, is not in `history`: `unknown`.
    - **Why both sides.** `S`'s history kept the LCA's history up to the
      smallest cut on `S`'s side, and `X`'s history up to the smallest
      cut on its side. They share only what both kept.
    - Examples. One backup restored twice (1.4): `B{From A, cut c}` and
      `C{From A, cut c}`; a `B` holder walks to `A`, so `cut = c`. A
      plain chain `A → B(c1) → C(c2)` with a `B` holder: LCA `B`,
      `cut = c2`. Two siblings with different cuts `S{From A, c_S}`,
      `X{From P, c_X}`, `P{From A, c_P}`: `cut = min(c_S, c_P, c_X)`, the
      true common prefix, never higher.
    - With `unknown` the node carries nothing, logs it, counts
      `aerolvm_cluster_generation_carryover_skipped_total`, and the
      restore runbook's re-apply step covers it. `history` holds 8
      records; a node away for 8 changes is rare.
    - **The root cut, when the seen id has left `history` (P3-1).**
      Every adopt and reset answer carries the new id's root cut:
      the smallest cut on its walk to the root, or `none`. The node
      stores it with the id (2.3). On a later reset where the seen id is
      not in `history` but the current id's walk reaches the root, the
      leader sends `cut = unknown` and the current id's root cut, and the
      node uses the smaller of its stored root cut and that one. Each
      root cut covers its side of the path and the part above the LCA,
      so their minimum is never above the true cut: it can only carry
      less, the safe side. The common early case is exact: a cell
      restored from a backup taken before its first id `A` has
      `history = [R{From "", restore, cut c}]`; an `A` holder's stored
      root cut is `none` (`A` cuts nothing), so it carries with `c`.
      PR A puts the root cut on the wire and in the `cell_generation`
      table; PR B uses it.
  - **The carried ids persist (P3-4)** in the node's database
    (`cell_generation_carry`, beside the id, 2.3), so a node that
    restarts in the reset window still refuses them. At most 100,000 ids
    [estimated]; past that it keeps the first 100,000, counts the rest
    and alerts. An id leaves the set when the admin re-applies its revoke
    and it leaves the list. A revoke is forever (ids are random and never
    reused), so holding one longer is never wrong.
  - **The carry base.** The carry needs the old copy, which is in memory.
    So the confirm transaction (2.3) also stores the old copy's token ids
    and `H` (`cell_generation_carry_base`; 16 bytes an id, 1.6 MB at
    100,000 tokens [estimated]). The walk computes the carry from the
    base and writes it while the base is still stored, and drops the base
    once the walk lands. A crash in between recomputes the same carry at
    restart, so a crash never loses a carried revoke.
  - **The escape hatch (P2-2, PR B).** A restore that was meant to undo a
    revoke must be able to bring the token back. The admin runs
    `aerolvm token uncarry <tok_id>` or `aerolvm token uncarry --all`
    (customer's admin only, audited). It writes a release record in the
    FSM, tied to the current generation id: a list of ids (at most
    1,000) or "all". The token feed carries it, and each node drops
    those ids from its carried set. A new generation id ends the record,
    because the next reset computes a new carry.
  - *Implementation note (PR B2).*
    - The confirm stores the base in the same transaction as the id
      (`ConfirmCellGenerationWithCarryBase`). A second reset before the
      walk lands keeps the older copy and the smaller cut (`unknown`
      wins), so the carry is never computed from a copy the first reset
      already replaced.
    - The mirror counts its resets. A walk that a reset overtakes is
      dropped, checked before the carry and again under the lock where the
      copy is swapped.
    - The base is keyed by the generation id it was confirmed with
      (review P2-A on #2117). A second reset confirms its id and moves the
      base before its event moves the mirror's count, so the count alone
      does not stop the older walk. The walk takes its generation id when
      it starts, and reads, commits under and drops only that id's base.
      The commit checks in its own transaction that the base is still
      there. A walk whose base a newer reset moved finds nothing and
      stops. A reset on a node with no copy (it restarted before its walk
      landed) stores the cut alone, which moves a stored base to the new
      id with the smaller cut.
    - The drop after the walk is cleanup only (review P2-C on #2117). The
      mirror's copy names the generation id its walk started under, and
      the confirm passes it with the copy. A stored base of that same id is
      one whose walk landed (its drop failed, or had not run yet): its
      carry is committed and the copy is newer, so the confirm replaces the
      base, copy and cut. Otherwise the stored base is still the older
      copy, and it is kept with the smaller cut as above.
    - A node keeps the uncarry index per generation id (review P2-B):
      after a second restore the new history's indexes can be below an
      uncarry of the one before.
    - A carried token that leaves the restored list (its revoke applied
      again) leaves the carry at the next walk.
    - The uncarry is `opUncarryAPITokens`. A second uncarry of the same
      generation adds its ids, and "all" stays "all"; one of a new
      generation replaces the record. The apply refuses a record of
      another generation, so a generation change between the proposal
      and the apply releases nothing.
    - The record rides every change answer past its index and every first
      page. A node applies a record of the id it confirmed, once per
      index, and releases the ids in its database first.
    - The route is `POST /v1/cluster/tokens/uncarry` (fleet.admin). It is
      not in the SDKs, like the other `/v1/cluster` admin routes. It is
      recorded like every `/v1` write, and its route row is the customer
      admin's alone: no fleet ticket opens it, since it lets revoked tokens
      work again. An uncarry before the cell's id settles is a 409.
    - The opcode and its FSM ops version are placeholders, set when B2
      lands.
- **Placement feed** (`internal/cluster/agent_placement_feed.go`):
  - on the confirm event, drop the cursor and resync, as on `Resnapshot`
    (C1-1: the server no longer asks for it);
  - until the walk lands, hand out the view the age limit already uses
    (`staleViewPlacement`): recreate rows in flux (503 + Retry-After),
    every other row keeps its route;
  - reset the ingress high-water marks: `Agent.placementVersion`,
    `walkVersion` and `ingressPlacementVersionMax`. They only move up
    (`raiseVersion`), so after a restore `SetIngressRouteLag` reads 0 or
    wrong until the new history passes them (P3-6). Not only metrics: the
    placements endpoint's `node_installed_version` reads the last one, so
    it would say a route is in place that the new history never installed.
    - *Implementation note (PR B1).* The Agent's marks drop to 0 under the
      feed's `transitionMu`, which every apply and the walk's landing
      hold, so no answer of the old history raises them after the reset.
      A page walk that began before the reset does not raise `walkVersion`.
      `ingressPlacementVersionMax` lives in `internal/service`: the
      Agent counts the view resets it has finished
      (`PlacementViewResets`, at the walk's landing, or at the event
      without the feed), the reconcile reads the count before its view,
      and the first pass under a new count sets the value instead of
      raising it.
  - the agent-sandbox API's view (`internal/kubeview`) gets the walk's view
    marked `Reset`: it moves its position and floor down to it, and ends
    every watch with 410. Its resourceVersions carry the generation id
    (`<generation>.<index>`, issue #2081): one of the old history is 410
    wherever its index falls, and a bare number is taken only while the
    gateway has seen no other id since it started.
- **Every follower starts its own reset on the confirm event (C1-1).**
  With no feed reset mode (2.2 rule 5), no server tells a
  feed to reset; each follower reads `SubscribeCellGeneration` and acts on
  its own.
- **Deny mirror** (`internal/cluster/agent_deny_mirror.go`):
  - on the confirm event: keep the revoked keys it holds (the carry, Q4),
    set its version to 0, and poll with `since=0`. It takes that one
    answer whatever its `Version`. Without this it would never catch up:
    the feed answers 304 while `since >= version`
    (`fsm_node_deny.go:208`), and the mirror drops any answer with
    `Version <= m.version` (`agent_deny_mirror.go:90`). After a restore
    the cell's version is lower than the node's, so the node would miss
    every new deny until the new history passed its old version;
  - **P3-8, answered.** `opDenyNode` tombstones the admitted key and the
    previous key in grace (`fsm_node_deny.go` → `fsm_join.go`), and every
    join path and adopt writes an admitted record. So carrying the keys
    covers a deleted node. The gap is a node that was denied but never
    admitted: only its plain deny id covers it, and Q4 drops that. The gap
    is accepted and written down: a node never admitted has no admitted
    certificate, so the deny guards nothing it could use. Its join token
    comes back with the restore, and the restore runbook already says to
    revoke join tokens again.
- **Metrics and logs:**
  - `aerolvm_cluster_generation_resets_total{key=tokens|placements|denied}`
    on the node;
  - `aerolvm_cluster_generation_resetting{key=tokens|placements}`: 1 from
    the confirm until the walk lands (D12 panel in PR B);
  - the server and node counters above;
  - one log line per reset, with the old id, the new id and the follower.

## 3. Mixed versions

| Server | Node | What happens |
|---|---|---|
| Old (no op, no header) | New | No header, so no news. Never resets. The same as main. |
| New, gate closed, no id | New, no id held | No header. Same as main. |
| New, no id (restored to before its first id, or gate closed) | New, holds an id | 503 (rule 2) until the first id or the marker commits. Pending gauge and alert (1.2). |
| New, id set | New, no id (`none`: a new pod, an upgraded node) | A follower answers 503; the leader answers adopt (no restore since the first id) or a reset (2.2 rule 5). |
| Old, out of Raft (obsolete), still in gossip | New, holds an id | Its answers have no header, so the node does not take them and moves on (2.3, P3-10). |
| New, id set | Old (sends no seen id) | Rule 1: answers as today. After a restore the old node keeps its copy until the cell passes its cursor, as on main. The interim runbook steps (restart gateways, then workers, after the revocations are re-applied; #2053) stay for older builds. |
| New, id set | New | The rules above. |
| A cell rolled back below the gate version (P3-1) | any | Not reachable once the gate is open: the active version only moves forward, and an obsolete server is kept out of Raft (`active_version.go`). The op is refused below the gate version on both gate paths, with a test. If it ever happened, the server whose snapshot lost the field would differ from the others, and nodes would flip on each leader change. So it is refused, not "harmless". |

Below the gate nothing is proposed, nothing is sent, and no node changes
what it does.

## 4. No false resets, and the tests

| Case | Why nothing resets |
|---|---|
| A lagging follower | It has the same id, or it answers 503 (rule 4). |
| A follower that has not caught up after a restart or rejoin | 503 (rule 0). |
| A non-voter that restarts while the one voter holds a marker | 503 (rule 0): the leader's read index carries `cell_generation_pending`, and it does not latch until the op commits (`TestNonVoterWaitsForTheLeadersMarker`). |
| Leader change | The new leader waits for its read barrier (rule 5). |
| Server restart, snapshot install | The snapshot carries the id. |
| A server restored into a live cell | No marker (1.3). |
| `recover-quorum --rejoin` of the other servers | They get the leader's snapshot. One new id for the cell, not one per server. |
| The first id after an upgrade | Every node sends `none`. Its first call that reaches a server with the id gets 503 and runs no handler (P2-1). The node runs the probe at once; the leader says adopt; the node writes the id with no holds and no walk (P1-1) and retries the call once. So each node sees one slow call, no error and no phantom row. The node-wide hold is armed for that moment; it destroys nothing and holds nothing durable. |
| A new or replaced pod | It sends `none`. Adopt if no restore since the first id; otherwise a reset, which for an empty pod is its first load (2.3). |
| A gateway or worker restart | It reloads everything anyway, and starts with the id from its database. |
| A server restarts during a quorum loss (P3-5) | It cannot catch up with no leader, so rule 0 answers 503 to agents. Today it serves its stale copy. Mirrors that were fresh stay usable until max-stale, then go not fresh. This is a change, and it fails closed; PR A's call-out names it. |
| Single node (cluster on, one server) | The same code. The id changes only on its own restore. |
| Cluster mode off | `Noop` has no feeds and no FSM. Nothing runs. |

Tests (offline, table style next to each file). This is the plan for the
whole series; PR A has the ones its description names, and PR B and PR C
add the rest:

- `fsm_cell_generation_test.go`: apply, the compare-and-set, `history` at
  8, replay, snapshot round trip, the gate below its version on both paths.
- **Markers (P1-1):** a restore whose configuration has 3 voters writes no
  marker; one with 1 voter (this node) writes one; a worker's restore
  writes none; a multi-voter `peers.json` writes none; `recover-quorum`
  writes one with `CutIndex` = the last index before recovery; a restore
  whose snapshot index is above the log's last index uses the snapshot's
  (P3-2); a pending marker keeps the first-id loop from proposing (P3-1);
  a one-voter archive restored onto a node whose settings name other
  servers prints the warning (P3-11).
- **Changes (P2-2):** the first-id and marker race gives one change; two
  restores from one backup give one change each; a stale marker after a
  later change gives none.
- **Not ready (P1-2):** a pending marker gives 503 on the feeds, the page
  walks, an ownership read and the cut-off register batch; a rejoining
  server before catch-up gives 503; a node holding an id gets 503 from a
  server with none.
- **Server rule:** match; follower mismatch (503); leader mismatch before
  and after the barrier; a failed barrier (503, P3-2); no seen id.
- **No id yet (P1-1):** a fresh pod after the first id adopts,
  with no 503 after one leader answer; an upgraded worker with sandboxes
  adopts the first id and writes no holds; a worker whose database was
  wiped, against a cell restored since its first id, gets a reset and
  writes holds; an old-build node (no `Seen` header) is served as today;
  a follower answers 503 to `none`; a non-feed answer never adopts.
- **Tree cut (P2-2):** one backup restored twice (a `B` holder
  gets `cut = c`); a three-restore tree (the cut equals the true common
  prefix); a chain; a missing path record gives `unknown`; `none` against
  a restored cell gets the cut of the root's path; the first-id record
  never lowers a cut.
- **Routes (P3-6):** every route an agent can
  reach on the internal listener, and every route in the peer-role allow
  list, is wrapped; an auth refusal carries the header; the join port and
  the link session routes are listed as allowed to be unwrapped.
- **No handler on a mismatch (P2-1):**
  - a create at the first-id upgrade: the `none` node's place op at the
    leader gets 503 and commits nothing (no placement row, no rollback
    op); the node probes, adopts, retries, and the place op commits once.
    The cell never lists a sandbox the node rolled back;
  - an apply from a node on B to a leader on C commits nothing;
  - a confirm op sent with generation B is skipped in C's Apply;
  - the probe answers adopt or reset on the leader and 503 on a follower;
  - an answer is stamped with the id read at the start: a `none` write
    that straddles the first id answers with no header and the node takes
    it, with no probe and no second run (C3-2);
  - an answer whose handler ran is never turned into 503: a planted id
    change under a write is counted as `straddle` and the answer keeps its
    status; a parked long-poll woken by an id change answers 503 before
    it reads;
  - while a marker is pending, a gossip join, the 5 s reconcile and a
    manual join change no Raft configuration, and the join port answers
    503; the op is proposed on the leadership event; after it commits,
    the joins go through (C3-1).
- **Startup (P3-4):** a new pod starts cleanly against a cell
  with an id: its startup calls retry 503 and
  `ErrCellGenerationUnconfirmed` with backoff, and it probes first. The
  start waits double to the cap and stay within 80 to 120 %
  (`TestCellGenerationStartWait`); a probe round ends at the leader's
  answer and goes on past a follower or a server not ready
  (`TestCellGenerationProbeRoundEndsAtTheLeader`).
- **Root cut (P3-1):** a cell restored from a backup taken before
  its first id: an `A` holder gets the cut of `R`, not `unknown`; the root
  cut is stored with the id; the minimum of two root cuts is never above
  the tree cut (a table over the tree cases).
- **No header (P3-10):** a node that holds an id moves past an
  answer with no header, a refusal included (review P3-2);
  a node with no id takes it.
- **Review follow-ups on #2079 (PR B1):** a later match does not overwrite
  the reset a waiting call reads (P3-3); a not-ready server's peer-check
  refusal carries no id (P3-6); a server's hold sets the unconfirmed
  gauge (P3-8); the loop wakes on a leadership event; the leader history
  refuses on a follower and before the barrier; the member loop stops at
  the first mismatch; a stale answer starts the background probe (P3-7).
- **The id in the database (P2-3):** a backup and restore of a
  node keeps the id with the rows; the confirm writes the holds, the base
  and the id in one transaction; a crash after it computes the carry
  from the base at restart.
- **Long-poll (P2-3):** a parked poll, then the op applies, then the poll
  answers 503 within one wake.
- **Carry-over (P2-1):** one case each for follower lag at the last poll;
  a node clock 30 s ahead; a token made in the P1-2 window (accepted after
  the walk); an old copy that was stale before the backup (`H < cut`); a
  chain of two changes; an unknown chain (nothing carried, counted); the
  carried set survives a restart.
- **Node rule:** a page with no header during a reset walk is retried, not
  merged (P3-3); an old id is refused (P3-11); an unconfirmed mismatch on
  an ownership read becomes an error and arms the hold.
- **Proposals (P3-10):** a worker or gateway cannot propose the op.
- **Deny mirror:** a lower-version full set is taken on a new id; a revoked
  key held before the reset still refuses after it.
- **Placement feed:** a new id gives a resync; recreate rows are in flux
  until it lands; the high-water marks go back (P3-6); an answer or a walk
  of the old history is dropped; the agent-sandbox view's position goes
  back with it.
- **Planted breaks:** rule 4 answers a reset; rule 0 answers the old id;
  the node takes an id from a page; the carry-over uses `H` alone; Apply
  ignores `From`; Apply reads a clock; the leader adopts a `none` after a
  restore; the tree walk follows one side only; the first-id record
  counts as a cut; a node with an id takes a no-header answer; rule 5
  runs the handler of a route that is not the probe (P2-1); the
  guard turns a ran answer into 503; a straddle answer is stamped with
  the new id; `handleMemberJoin` ignores a pending marker; a startup path
  treats the 503 as fatal.

## 5. Every cursor follower, and the verdict

| Follower | What it keeps | Can it serve stale security or ownership data after a restore? | Verdict |
|---|---|---|---|
| TokenMirror (`internal/identity/mirror.go`), on every gateway and worker | tokens, `since` cursor | yes: misses new revokes; keeps old revokes by accident | **fix** (2.4) |
| Deny mirror (`internal/cluster/agent_deny_mirror.go`), on workers and ingress | denied node ids, revoked keys, a version | yes: drops every answer with `Version <= m.version` | **fix** (2.4) |
| Placement feed (`internal/cluster/agent_placement_feed.go`), on every node that runs it (`placementFeedWanted`: by default every worker and gateway with a Caddy domain, as `SB_INGRESS_PROXY_ROUTING` is on) | placement rows, `since` cursor | yes: routes by old owners; the server parks its poll | **fix** (2.4) |
| Ingress high-water marks (`Agent.placementVersion`, `walkVersion`, `ingressPlacementVersionMax`) | the highest version seen | metrics only: route lag reads wrong | **fix** (2.4, P3-6) |
| Gateway keys feed (#2013, `gateway_keys.go`) | the highest gateway-key generation verified | no: the truth is the customer's Secret, and the gateway publishes again above the restored record (the cell refuses only a lower one) | **leave, and a reset must not clear it** (P3-7). PR B checks that #2031's gatewaysigner publishes again when the cell's record is below its Secret. |
| Signing key mirror (`internal/service/server_signing.go`) | server token-signing public keys | no cursor: each read replaces the keys | **leave** |
| Warm pool sync (`internal/service/warm_pools.go`) | pools, `Since` cursor | config, not security. It already moves back after `warmPoolBehindPolls` | **leave** |
| Agent owner watcher (`internal/cluster/agent_owner_watcher.go`) | page token within one tick | no cursor across generations, but it starts restored rows the node does not hold | **leave the cursor**; section 11.6 pauses the start |
| Link sync reports (`internal/cluster/link_sync.go`) | liveness against the cell node's memory | not Raft-indexed | **leave** |
| Artifact catalog epoch (`internal/service/artifact_catalog.go`) | per-process publish fence | the authority refuses an old epoch | **leave** |
| Forward epoch recheck (`pkg/api/clusterroute/forward.go`) | per request | a leader read on each disagreement | **leave** |
| Data ring copy (operator Secret) | ring state | the customer's side, not cell state | **leave** |
| Ingress route caches (routedns, ingress intents) | built from the placement feed | a reset sends watchers a full view | **covered** |
| Agent-sandbox API view (`internal/kubeview/hub.go`, C17), on gateways | rows, a position that only moved up, Raft indexes as resourceVersions | yes: lists handed out the old history's high, and a watch from it missed every new change at or below it | **fix** (2.4): the reset's view moves the position and floor down and ends every watch with 410. Each resourceVersion carries the generation id (issue #2081), so a watch, list or continue token from the old history is 410 wherever its index falls, and the client lists again. A bare number (a build before #2081) is taken only while the gateway has seen no other id since it started. |

## 6. How the cut-off lane uses the same id

- **One place to read it.** `CellGeneration()` returns the confirmed id,
  and `SubscribeCellGeneration()` tells subscribers when it changes. Both
  are on the cluster interface the service holds: the Agent's comes from
  a leader's adopt or reset answer (2.3), a server's from its own confirm
  (11.0), `Noop`'s is empty. No other read changes it, so a lagging
  follower cannot flip it. It is in the node's database (2.3).
- **The node-wide hold, one method.** `CellGenerationUnconfirmed()` on the
  same interface: on an Agent, armed by an unconfirmed mismatch (below);
  on a server, true while its FSM's id differs from its stored id
  (11.0, P2-4); on `Noop`, always false. `cellHeld` (11.2) reads it.
- **The hold, per answer, in one place (P2-4).** `doControlPlaneBytes`
  sends the confirmed id on every agent call and checks every answer's id
  (2.3).
  - An answer with another id becomes an error, so no destroy path acts
    on it, and the node-wide hold is armed until the probe confirms or
    clears it.
  - While armed, the shared predicate (section 11.2) is true for every
    local sandbox that existed when it was armed.
  - This covers every path in the cut-off note's 9.6 table (13 paths),
    with no work in each path, and
    the gap between a reconnect and the first probe. The link hello
    is not needed.
- **Shares (cut-off P1-2).** Order by `(generation, grant_id, share_seq)`.
  Take a lower `(grant_id, share_seq)` only when the share's generation
  equals the newly confirmed id, never from an unconfirmed one. "No
  header" stays "no news", and so does "no share field".
- **Registration (cutoff note 9).** A journal row from an old generation
  never registers on its own (decided for both lanes, cut-off note
  10.1). Nothing registers it automatically, and the worker's copy does
  not win.
  - The worker compares each open row's generation with
    `CellGeneration()` ("One place to read it" above). It does not
    put an old-generation row in a register batch.
  - The row stays held (`cellHeld` stays true, so no destroy path above
    acts on it), keeps running, and goes into the put-back report. The
    customer's admin keeps or deletes it.
  - If an old-generation row reaches the leader anyway, the leader answers
    `restore_hold`. The FSM does not change and no outcome is stored. The
    worker then moves the row to the put-back report.
  - While a marker is pending, the register batch gets 503 (2.2 rule 0),
    so the backstop never runs against the backup's own id.
- **The link's share while a marker is pending.** The link
  sync stream (`link_sync.go`) is a session route, not an agent route, so
  rule 0 does not wrap it. That is right: gateways keep seeing the leader,
  so a restore does not push them into cut-off mode. But the cut-off share
  rides that answer (cut-off note 2.2, `linkSessionAnswer`). While this
  server holds a marker, it sends no share, and a gateway does not refresh
  its life clock from an answer with no share. The share resumes once the
  op commits, under the new id. Agreed with the cut-off lane.

## 7. PR shape

1. **PR A (cluster, fragile area).**
   - FSM state, the op at the gate version, the snapshot fields, apply and
     replay tests;
   - the two marker writers in `setupRaft` and the request file from
     `nodeops.Restore`; the proposer loop;
   - the server wrapper (2.2) on every agent-reachable route, outermost,
     with `LeaderReadReady`, the tree walk (2.4), no handler on a
     mismatch, the generation probe with its adopt and reset answers and
     root cut, the start-id stamp with its guard (P2-1, P3-1,
     C3-2);
   - no membership change while a marker is pending, and the op proposed
     on the leadership event (C3-1);
   - the header plumbing in `doControlPlaneBytes`, `Seen: none`, the
     `cell_generation` table (id, last 4 ids, root cut), the node rule
     (2.3: no-header refusal, the single-flight probe and the one retry
     after adopt) and `CellGenerationUnconfirmed()` for Agents and
     servers;
   - startup paths that retry 503 and `ErrCellGenerationUnconfirmed`
     with backoff, and probe first (P3-4);
   - the server's self-confirm, which writes the id (PR C adds the holds
     to the same transaction), and the restore warning (P3-11). With PR A
     alone, sandboxes after a restore fare as on main today.
   - Cluster call-out: replay, leader change, single node, mixed versions,
     split brain (P3-11), and the quorum-loss change (P3-5).
2. **PR B (followers).** The token, deny and placement resets (on the
   confirm event), the index carry-over with the root cut, its table and
   its base, the `uncarry` escape hatch, the high-water marks, the
   metrics, the D12 panel, the section 10 bounds (with the release pass's
   short spread, decided), and the tests in section 4.
3. **PR C (restore hold, section 11).** The durable holds (in the same
   transaction as the id), the second source of the shared predicate, the
   server's node-wide hold in `cellHeld`, the release pass and the owner's
   confirm op, the frozen-row rule on the leader and in the owner watcher,
   the report, the `aerolvm unplaced` command with its compare-and-set and
   its bulk form, drain listing frozen rows, the alerts, and the runbook
   on the failover pause (decided).
   - It depends on the cut-off lane's PR A, which builds the predicate,
     its three layers and the source-tagged set. PR C adds the
     `restore_holds` source and touches no path.
   - PR B must not ship in a release without PR C. PR B makes nodes act
     faster on the new history; without the hold, workers would still
     destroy the forgotten sandboxes, as on main today.

Then the runbook line in #2053's follow-up: "expect worker API 503s for up
to N minutes; gateways recover in seconds", and the gateway and worker
restarts become "for builds before this one".

## 8. Scope decisions

- **Flat and remote clusters, both.** The trigger is a restore or a
  recovery in a cluster, not BYOC mode. A restore that destroys
  post-backup sandboxes is as bad on a self-hosted cluster. It stays a
  no-op on a single node and with cluster mode off, with a test for each
  (11.0).
- **A sandbox moved after the backup is held for the admin.** One rule:
  the admin decides. Never an automatic "the copy a worker holds wins":
  it can duplicate or bring back a sandbox, and it contradicts the
  old-generation rule (11.3).
- **The brake is its own item, not PR C.** No cluster brake engages on
  its own on a restore: the hold already protects the sandboxes, and
  braking a whole cell on every restore is too blunt. PR C's runbook
  says an operator may pause new creates with the cut-off lane's create
  policy while clearing holds (11.5).
- **The predicate is `cellHeld`.** It covers cut-off grants and restore
  holds, so `cutoffHeld` would be too narrow. Its doc comment lists both
  sources (11.2). The cut-off lane uses the same name.

## 9. Decisions

- The design and the PR split (section 7) are approved. The FSM version
  is whatever is free at PR time.
- **The carry-over of refused tokens** goes in PR B, with the reset. It
  uses the index rule in 2.4, with no clock skew allowance.
- **Spreads.** 0 to 3 s for gateways, a 0 to 30 s floor for workers'
  token walks, and no extra spread for the deny feed (section 10).
- **Carry revoked keys only,** not plain denied node ids. The gap is in
  2.4 (P3-8).
- **A non-leader's mismatch answer is a 503 with `Retry-After`,** never a
  401 or an empty answer. A gateway whose every server answers 503 goes
  not fresh only in the existing stale window, not before.
- **A node with no id** sends `none`, and the leader answers adopt or
  reset (P1-1), with the upgrade and new-pod tests. The cut walks the
  tree (P2-2).
- **The id goes with the node's database** (P2-3). On a server, an FSM id
  that differs from the stored id is the hold.
- **Frozen restored rows are per row,** not a brake. The sole-server
  shortcut change is per row too.
- **No handler runs on any mismatch** (P2-1): the 503 is stamped, and the
  confirm and report ops carry the confirmed id. A test shows that a
  create at the first-id upgrade gets 503 and leaves no phantom row.
  Callers retry the 503 with backoff (P3-4), and the root cut (P3-1)
  goes with it, in PR A and B.
- **The freeze after a restore stays,** with three aids: a bulk keep and
  delete (PR C), a short bounded spread for the release pass (PR B), and
  the runbook on the pause (PR C).
- **A one-voter backup restored onto a node that lists peers: a warning,
  not a refusal** (P3-11). `--force` is already required, and the restore
  hold is the real data guard. The runbook's restore command does not
  change. A refusal behind a new `--single-voter` flag stays a follow-up
  option.
- **A user delete or a spec update ends the freeze; a user move gets 409
  while frozen** (P2-1). Both are explicit decisions, which is what ends
  a hold. A move starts the sandbox on another node, which is the one
  thing the freeze stops. PR C has a test for each.

## 10. Load of the token walks at 2,000 workers

What one walk costs, from the code on main:

- A page holds at most 2,000 tokens (`defaultPageLimit`), within an 8 MiB
  budget (`apiTokenPageByteBudget`). A token is about 410 bytes encoded:
  320 fixed (`apiTokenEncodedSize`) plus its id, name, owner, creator
  and role. So the page limit binds first, and a full page is about
  820 KB.
- A walk is one head poll, one request per page, and one replay poll:
  2 + ceil(N / 2,000) requests for N tokens.
- Each page call collects and sorts every id after the cursor
  (`apiTokenState.page`). So a page costs a sort of the rest of the list,
  not of one page.
- Every worker reads the pages from the cell's servers. In flat mode the
  members are shuffled per call, so the load spreads over the servers
  (3 below). In remote mode the reads also cross the link to the cell.
- 2,000 workers, spread evenly over 30 s, start about 67 walks a second.

| | 1,000 tokens (realistic) | 50,000 tokens (large) |
|---|---|---|
| Pages per walk | 1 | 25 |
| Requests per walk | 3 | 27 |
| Requests over 30 s, all servers | 6,000 (200/s) | 54,000 (1,800/s) |
| Per server (3 servers) | about 67/s | about 600/s |
| Bytes per walk | about 410 KB | about 20.5 MB |
| Bytes over 30 s | about 820 MB (about 27 MB/s, 220 Mbit/s) | about 41 GB (about 1.4 GB/s, 11 Gbit/s) |
| Sort work over 30 s | about 2×10^7 compares | about 2×10^10 compares |
| Verdict | fine | too heavy, mostly the bytes, and over the link in remote mode |

These are estimates from the constants above, not measurements. PR B
measures the page cost with a benchmark in `temp-benchmark/` (not
committed) and puts the numbers in its body.

What bounds the large case (PR B):

1. **Pages cost one page, not one sort of the rest.** The server keeps the
   sorted id list for its current token version and reuses it for every
   page read at that version (one sort per write, not per read). This
   also helps today's ring-overflow resnapshot, which has the same shape.
2. **A per-server limit on walks in flight.** Above it, a page read gets
   503 with `Retry-After`, and the worker retries inside its spread. It
   never gets an empty page or a 401.
3. **A spread that grows with the walk.** The leader's reset answer
   carries the spread to use. The leader computes it from the number of
   nodes that will walk and the token bytes, so that all walks stay under
   a byte budget (proposed 200 MB/s for the cell), with 30 s as the floor
   and 5 minutes as the cap.
   - At 1,000 tokens it stays 30 s.
   - At 50,000 tokens it is about 41 GB / 200 MB/s, about 3.5 minutes.
   - The cost: a worker's token checks fail closed (503) for up to that
     long after a restore. A restore is rare and run by an operator, and
     the cell was down before it. Accepting a revoked token would be
     worse than a 503.
   - **It counts linked gateways as well as workers (P3-13).** The leader
     counts every node that will walk: the workers and the gateways of
     this cell. Under the managed sandbox plane plan's decision D2 (PR
     #1900), each customer data plane has its own control cell, so no
     cell is shared by several data planes; the count is one data
     plane's workers and gateways.
4. **The large case needs gateway-served walks (P3-14).** In remote mode
   the 41 GB case crosses the link even at the 5 minute cap (about
   137 MB/s). The fix is gateways serving the workers' walks: a gateway
   that has finished its own reset holds the new list, and workers on the
   same new id walk from it, so the bytes stay in the customer's network.
   That changes who a worker trusts for its token list, so it is a
   follow-up, needed before any customer has more than about 10,000
   tokens.

The restore runbook gets the number in the follow-up to #2053 once PR B
merges: "expect worker API 503s for up to N minutes; gateways recover in
seconds". N comes from the measured page cost and the spread cap.

`aerolvm_cluster_generation_resetting{key=tokens|placements}` is 1 from
seeing the new id until the walk lands, 0 otherwise. The D12 dashboard
gets a panel for it in PR B. The deny feed has no walk, so it has no
series.

*Implementation note (PR B2).*
- The bound counts page reads in flight, not walks: 32 per server
  (`BeginAPITokenPageRead`). A walk holds no slot between its pages, so a
  slow node cannot hold one.
- Past the bound the node gets `503` with `Retry-After: 2`, and tries the
  next server.
- The sorted id list is kept until the next token write, so a page costs a
  binary search and the page itself. Box numbers, median of 5:
  - a 50,000-token walk took 187.9 ms before and 60.5 ms after;
  - a page read near the start took 10.9 ms before and 2.4 ms after.
- The leader keeps the encoded size of the tokens as they change, so the
  spread costs no pass over the table.
- The spread counts the alive members that are not servers.
- The node's window:
  - a gateway (ingress and not worker): 3 s;
  - a worker: the leader's spread, never under the 30 s floor (an older
    leader sends none);
  - a node with no copy yet: it walks at once.

Tests (PR B): a walk at 50,000 tokens reads 25 pages and stops; the page
read cost does not grow with the cursor (the sorted list is reused at one
version); over the limit, a page read is a 503 with `Retry-After`; the
spread in a reset answer is 30 s at the floor, grows with the token bytes
and stops at the cap.

**The release pass and the confirm op (P3-7).** Right after the
confirm, every worker reads the placement of every held id
(`AuthoritativePlacementsByIDs`, leader calls), then proposes the owner's
confirm op for the rows it proved (11.3). At 2,000 workers that would hit
the leader within seconds. So:

- the release pass starts after its own spread, shorter than the token
  walk's and bounded (0-5 s of jitter, never the walk's 30 s floor or
  5 minute cap; decided), because it is cheaper and it gives
  failover back: every restored row is frozen until its owner confirms
  (11.6). It runs in batches of 500 ids;
- the leader counts release reads in the same per-server in-flight limit
  as walks, and answers 503 past it;
- the confirm op carries at most 500 rows; one worker sends one at a
  time. 100,000 held rows are 200 Raft writes [estimated], spread with
  the pass.
- **The confirm's feed deltas (P3-3).** Each confirmed row gets a
  new `Version`, so every gateway's placement feed gets one delta per
  row, right after its own resync: up to the cell's row count once per
  restore, in batches of 500 as the confirms commit. The feed already
  pages deltas; this is one extra full pass per restore, and it is
  counted in the byte budget above.
- **The report (P3-3)** sends changes only, at most once every
  30 s per node, capped per node (10,000 rows [estimated]; past that it
  sends a count and the first rows), and the FSM drops a node's list
  when it is empty.

## 11. The restore hold (the put-back's destroy side)

**Today.** After a restore, each worker's next Reconcile (every
`SB_RECONCILE_INTERVAL`, 5 minutes) destroys every local sandbox the cell
has no placement for that is older than `SB_AUDIT_DELETED_GRACE` less
1 minute (`settleUnplacedRow`, cut-off 9.6 row 1), restart or not. A
worker's `PlacementOf` is a live read and an Agent is always "caught up".
A sandbox that moved after the backup is destroyed by the stale-owner path
(row 3). On Kubernetes nothing buys time after the fact: the grace is read
at start, and a new pod ends its sandboxes (#2053).

### 11.0 Where it runs (decided)

- **Every cluster, flat or remote.** The trigger is a generation change
  (a restore or `recover-quorum`), not BYOC mode.
- **Every node that holds sandboxes:**
  - gateways and workers (Agents) confirm a new id through a leader's
    reset answer (2.3);
  - a server that hosts sandboxes (flat mode) confirms from its own FSM.
    Once it has caught up (`PlacementViewCaughtUp`), an FSM id that differs
    from its stored id is a committed change, because an FSM holds only
    committed entries. It needs no leader answer. This covers the
    servers that rejoin after `recover-quorum`: they keep their own
    database, and without the hold they would destroy their unplaced
    rows (`SoleRaftServer` is false on them).
- **The server's window (P2-4).** Nothing arms the Agent's
  node-wide hold on a server: it reads its own FSM, never through
  `doControlPlaneBytes`. A server that rejoins after `recover-quorum`
  catches up from the leader's snapshot with the FSM id B and the stored
  id A. Ownership replay and Reconcile are gated only on `CaughtUp`
  (`clusterLifecycleDeleted`, `cluster_ownership.go:114`), so they could
  run before the self-confirm. So:
  - on a server, `CellGenerationUnconfirmed()` (section 6) is true while
    the FSM's id differs from the stored id (or the FSM has an id and the
    store none, or the reverse). It is a read of one field under the FSM
    lock against an in-memory copy of the stored id, so `cellHeld` costs
    nothing more, and it covers every 9.6 path with no work in each;
  - the self-confirm runs from one single-flight loop (the `atomic.Bool`
    latch + `sync.Mutex` pattern), woken whenever the FSM's id changes
    (the op's apply, a snapshot install) and once at boot after catch-up.
    It never runs inside Apply. It writes the holds and the id in one
    transaction (11.1), which closes the window;
  - at the first id, the window lasts one wake of the loop. The hold
    destroys nothing and holds nothing durable, and the loop adopts.
- **A node with no stored id (P1-1, P2-3)** uses the adopt rule
  on both sides: an Agent asks the leader with `none` (2.2); a server
  walks its own FSM's tree from the root (2.4). Adopt, with no hold, only
  when the path from the root has no cut: the cell's only change is its
  first id. Otherwise it holds, and 11.3 releases by proof. "No id on
  disk" alone never means "nothing was forgotten".
- **A restored node itself (P2-3).** The id is in `state.db`
  (2.3), so `nodeops.Restore` puts back the id the restored rows were
  last checked against.
  - A SEV-2 restore into a live cell with no change since the backup:
    the ids are equal, so no hold, as today.
  - A SEV-1 restore of several nodes, each from its own archive. The
    cell's history comes from the chosen server's archive, at time t1.
    Server S2 is restored from its own archive, at t2. If t2 is later, S2
    has rows for sandboxes made between t1 and t2 that the cell has no
    placement for. S2's stored id is the old history's; the cell's is the
    marker's new id. So S2 holds every row, 11.3 releases at once the
    ones the cell still places on it with the same incarnation, and only
    the extra rows stay held for the admin.
  - A node whose archive has no id (a backup from before this build)
    uses the adopt rule above.
- **The one-server shortcut, per row (P3-12).**
  `unplacedRowPlaceable` places every unplaced row on a sole Raft server,
  because "nothing commits without it". After `recover-quorum` that is
  false: the lost servers may have committed deletes the survivor never
  saw. So **a held row is never placed by the shortcut.** A row that is
  not held keeps today's rule, even on a node that holds other rows: an
  unplaced row from a create after the confirm on a `recover-quorum`
  survivor is still placed by the shortcut. This is a change: after
  `recover-quorum`, a survivor's unplaced sandboxes from before the loss
  are held for the admin instead of placed again.
  - The cost is small: a survivor's unplaced rows are
    rows whose placement its FSM never applied, almost only creates in
    flight at the loss. Rows placed on itself are released by 11.3 at
    once.
  - A single node turned into a cluster seed (`setup/cluster.md`) gets
    its first id by the adopt rule, with no hold, so the shortcut still
    places its rows as today.
- **No-op with cluster mode off** (a single node, `Noop`): no FSM, no
  feeds, no id, no hold. A test checks it, and another checks that a
  one-server cluster with no generation change behaves as today.

### 11.1 When the hold starts

On a confirmed reset (2.3, or a server's own confirm in 11.0), before any
follower resets, **one store transaction** writes a `restore_holds` row
for every local sandbox row that is not destroyed and not
rollback-pending, **and** the new id (2.3):

- columns: sandbox id (primary key), incarnation id, `generation_from`
  (the old confirmed id, empty for `none`), `generation_to` (the new id),
  `held_at`, `reason` (`pending` until 11.3 sets it), `reported_at`;
- the rows go into the in-memory set the predicate reads, after the
  commit and before the node-wide hold is cleared.

The id and the holds now share the node's database (P2-3), so
there is no order to get wrong: a crash leaves both or neither. Neither
means the old id: the node sees the mismatch again and confirms again
(the writes are idempotent by primary key).

Before the confirm, the node-wide hold covers the window: on an Agent,
armed by the unconfirmed mismatch (section 6); on a server, the FSM's id
differing from its stored id (11.0, P2-4).

**A local destroy already in flight (P3-9).** A user delete or a
TTL that passed the teardown gate before the hold existed must finish,
not stop half done because the store guard now refuses its row delete.
So a local decision carries the act token from its start, held or not
(11.2). The same rule is in the cut-off lane's 9.6.

A rollback-pending row is not held: the client was told that create
failed, and destroying it is the node's own decision, not the cell's
(9.6 row 8).

### 11.2 One predicate (the decided rule)

- The predicate is `Service.cellHeld(id)` (decided; the cut-off
  note's 9.6 predicate under its new name). It reads one in-memory set.
  The cut-off lane's PR A builds that set with a source tag on each entry
  (`cutoff_journal`). PR C adds a second source, `restore_holds`, and
  touches no path. There is no second check. Its doc comment lists both
  sources:

  ```go
  // cellHeld reports whether id must not be destroyed, stopped, retired
  // or placed because of what the cell says. Two sources hold an id:
  //   - cutoff_journal: a sandbox made in a cut whose register op has
  //     not answered (cut-off note 9.6);
  //   - restore_holds: a sandbox this node held when the cell's
  //     generation changed, until the admin or a local fact ends it
  //     (plans/cell-generation-id.md, section 11).
  ```
- The same three layers apply, as the cut-off note has them:
  the teardown gate in the four teardown orchestrators
  (`destroySandboxLocked`, `finalizeStaleLocalSandboxRemoved`,
  `reapGoneSandbox`, `destroyEventTeardown`), the store guard in
  `Store.DeleteLifetime` and the two secret deletes, and the quiet skip in
  each 9.6 helper. Rows 1 to 7 and 12 hold a restore-held sandbox exactly
  as they hold a journal row.
- **The leader's move actions ask it too.** Release for a recreate,
  release for a snapshot and the stop at the deadline all reach
  `stopOne`, which skips a held id (`move_release` in the skip counter)
  before any fence or stop, and answers an error. The leader tries any
  answer but released, gone or refused again on its next pass, so the
  move waits for the hold to end (review R2-3 on #2079). Past the move
  deadline, a last try that meets a hold counts as failed: the sandbox is
  given up and gets the deadline stop with the rest, and that stop also
  waits for the hold to end (review of #2094).
- **The same act-token rule, with no source distinction.** Cell decisions
  are skipped or refused. Local decisions act on a held id with the token
  and close its hold in the same transaction (11.5). No refusal ends a
  Reconcile or sweep pass.
- **Local decisions take the token at their start (P3-9),**
  whether the id is held then or not, so a hold written while one is in
  flight does not strand it half destroyed.
- **The node-wide hold.** `cellHeld(id)` is also true while
  `CellGenerationUnconfirmed()` (section 6) is true, for every local row
  that existed when it turned true. On an Agent that is the mismatch
  flag; on a server, the FSM-vs-store check (11.0, P2-4).
- The atomic "nothing held" flag stays, so the predicate costs nothing
  when there is no journal row, no hold and no unconfirmed id.

### 11.3 The release pass: automatic only with proof that nothing changed

After the confirm, the node reads the placement of every held id with an
authoritative read on the new id (`AuthoritativePlacementsByIDs`, in
batches):

| The restored cell says | Meaning | What happens |
|---|---|---|
| Placed on this node, same incarnation | existed before the backup and did not move | **release** the hold: today's paths run, as before the restore |
| A delete record for this exact incarnation | proof of a delete | **release**: the normal path destroys it, as today ("destroy only with proof") |
| No placement (`unplaced`) | made after the backup, or a cut-off row | **held**, listed |
| Placed on another node (`placed_elsewhere`) | moved after the backup | **held**, listed. Never re-pointed on its own (decided: one rule, the admin decides; an automatic "copy wins" can duplicate or bring back a sandbox) |
| Placed on this node, another incarnation (`other_incarnation`) | recreated or moved back after the backup | **held**, listed |

A failed read changes nothing: the hold stays. The pass runs again until
every row has a reason. It runs after the walk spread, in batches, inside
the leader's in-flight limit (section 10, P3-7).

- **The owner's confirm.** For each row released as
  "placed on this node, same incarnation", the worker proposes
  `opConfirmRestoredPlacements{NodeID, Generation, Rows: [{SandboxID,
  IncarnationID, Version}]}` (at most 500 rows). `Generation` is the
  id the node confirmed when it proved the rows; Apply skips the whole op
  when it differs from `current.ID`, so a confirm proved under B never
  ends a freeze in C (P2-1). Apply reads only the command and the
  FSM, so replay stays deterministic. `peerMayPropose` lets a node send it
  only for its own node id, with a test. Apply rewrites each row whose
  owner, incarnation and version still match (a compare-and-set), which
  moves its `Version` above the cut. A row that changed is skipped. That
  ends the row's freeze (11.6), so it gets failover back. A server that
  hosts sandboxes sends the same op through `applyCommand`. It is gated
  at PR C's FSM version.
- *Implementation note (PR C1).*
  - The holds are store migration 24 (`restore_holds`). A reset's
    confirm writes them, the token carry base and the id in one
    transaction (`ConfirmCellGenerationReset`). A second reset reopens
    every live row under its own id, and a hold still open keeps its
    first `generation_from` and `held_at`.
  - `opConfirmRestoredPlacements` is opcode 72 and gate 44 on the branch,
    both placeholders set at the PR's merge turn. The leader refuses it
    while a Raft server runs an older build, and the pass waits, holding,
    until every control-plane member reports the gate
    (`RestoredConfirmSupported`).
  - The pass reads only pending holds of the node's current id. A hold
    of an older id waits for the newer confirm, which writes it again.
  - A confirm that commits but skips a row still ends that row's hold.
    Each skip is a write above the cut (the row is not the restored copy)
    or a newer reset, which holds every row again.
  - The release read is the by-ids read with `restore_release=true`. A
    server counts it in the token walks' slots and answers 503 past them.
  - Metrics: `aerolvm_cluster_restore_holds{key=reason}`,
    `aerolvm_cluster_restore_holds_released_total{key=proof}`,
    `aerolvm_cluster_restore_release_failures_total{key=cause}` and
    `aerolvm_cluster_restore_release_busy_total`.
- **Config after the backup is lost (P3-8).** A released row
  follows the restored spec. Ports, domains or env changed after the
  backup go back to the backup's values. That is what a restore means,
  and the restore runbook says it: "config changes made after the backup
  are lost; re-apply them".

### 11.4 The report

- Each worker sends its held list to the cell through the link (a new
  agent route, gated like the op). Fields: sandbox id, incarnation id,
  owner ref and team, created at, the worker's node id, reason, the two
  generations, held at, and whether it is running.
- The cell keeps the latest list per node in the FSM, set by an op that a
  worker may propose only for its own node id (a `peerMayPropose` rule,
  with a test that it cannot write another node's list). The op carries
  the node's confirmed id, and Apply skips it when that differs from
  `current.ID` (P2-1). It sends changes only, on a minimum
  interval, with a cap (section 10, P3-3).
- The admin lists them with `aerolvm unplaced list` (plan item 7, next to
  `cmd/aerolvm/nodes.go`), on a cluster admin route that needs the
  customer's admin, never a fleet ticket. Cut-off journal rows from an
  old generation are in the same list with reason `cutoff_old_generation`.
  Frozen rows no worker reports (11.6) are added by the leader from its
  FSM, with reason `owner_gone` or `frozen`.
- Metrics: `aerolvm_cluster_restore_holds` on the worker, one series per
  reason, in the `key` label as for every expvar map
  (`internal/observability/expvar.go:64`): `key="pending"`, `"unplaced"`,
  `"placed_elsewhere"`, `"other_incarnation"`, `"not_held"`,
  `"cutoff_old_generation"`. The cut-off lane drops its
  `aerolvm_cutoff_restore_holds`; its rows are the
  `key="cutoff_old_generation"` series here (agreed with the cut-off lane). The
  leader exports `aerolvm_cluster_restored_frozen_rows` (a gauge, with
  `key="owner_gone"|"frozen"`).

*Implementation note (PR C3a).*

- The list op is `opReportRestoreHolds`, opcode 74 and gate 48 on the
  branch, both placeholders set at the PR's merge turn
  (`restore_hold_reports.go`). The FSM keeps one list per node. A node
  may propose only its own (`peerMayPropose`). Apply skips a list of
  another id than the cell's, drops the lists of other ids and of denied
  nodes, and deletes a node's entry on an empty list.
- **The cap is 1,000 rows, not 10,000** (section 10 estimated 10,000): the
  apply listener reads at most 1 MiB a call, and 1,000 rows at their
  field cap fit with room (`TestRestoreHoldReportFitsTheApplyBody`). Past
  it the node sends the count (`Total`), and the list says how many it
  did not show.
- The node sends its list every 30 s, only when it changed since the cell
  took it (a digest), and once after a start if it ever held a row under
  the current id, so a list it sent before a crash cannot outlive its
  holds.
- **The leader's part of the list** reads only the FSM: rows a node did
  not list are `owner_gone` (owner dead, removed, denied, or an orphan) or
  `not_held` (owner alive). Reservations and deletes in flight are left
  out: each has its own op that ends it.
- **The age gauges.** The node exports the age of its oldest hold. The FSM
  keeps no wall time, so each server exports how long it has counted
  frozen rows under the current id, and the alert takes the largest.
- **`unknown_incarnation` (C1 review, P3-3)**: a row the cell places on
  this node with no incarnation on one side was labeled
  `other_incarnation`, which says it is another copy.
- **Review follow-ups.** A WASM move refuses a frozen or held sandbox up
  front (C2 review, P3-2). The failover backlog's frozen orphans are
  counted (`aerolvm_cluster_failover_recovery_frozen`, C2 review, P3-4).
  The release pass's delete-record reads take the server's release
  slots, and the first failure ends the batch (C1 review, P3-2).
- Keep and delete are C3b: the keep through the cut-off register's keep
  (#2131), and the end of a freeze with no holder through a new admin op.
- **C3b as built** (`internal/cluster/unplaced_decide.go`, the holder in
  `internal/service/restore_hold_decide.go`). A cell row's keep or delete
  is `opAdminEndFreeze` (op 75, its own gate `adminEndFreezeFSMOpsVersion`):
  a compare-and-set on the list's id, `Version` and incarnation, honored
  only at that active version, and refused on every forward path. Its
  delete is `opDelete`'s own apply in the same entry, so no failover moves
  the row in between. A node row goes to its holder over an internal
  route: the holder checks its open hold and reads the cell strictly
  before it acts. Changes from 11.5:
  - **No cell delete record for a held copy** (coordinator, keep/delete
    calls). A tombstone for an id the cell never had is state for
    nothing. The bank's record is the leader's action-log event, one per
    row: the sandbox, the node, the outcome (`destroyed`, `already_gone`,
    `holder_unreachable`, ...) and the person. A copy the cell places
    elsewhere goes as a stale local copy; the cell's row stays.
  - **A stale row answers per row, not 409.** The call answers 200 with
    each row's outcome (`row_changed`, `generation_changed`), and the
    CLI exits 1 while any row is not done.
  - **One call per sandbox at a time on the leader** (`busy`): a keep and
    a delete of one sandbox at once could both act.
  - **`no_incarnation`**: a copy with no lifetime id is neither kept (the
    cell cannot adopt it) nor deleted (no destroy can keep its audit
    record).
  - **The holder's route is a cell-to-node command** (coordinator, B): on
    a remote cell the leader is an orchestrator node, so a `peer` row
    would leave node rows there with no way to clear them. The node acts
    only on its own open hold under the cell's id, reads the cell
    strictly before a delete, answers only the hold's record and the
    spec the cell keeps for every placed sandbox, and logs every call
    with the call id and the admin the cell names. At most, a cell could
    delete a held copy it claims is not placed: the power move release
    already has.

### 11.5 How a hold ends: the admin or a local fact, never the cell or a timeout

The cell's word never ends a hold. The admin, the owner or a fact on the
worker itself does. Each of these acts with the act token and closes the
hold in the same transaction, the same as for a cut-off row (cut-off note,
section 9.6). The report shows how each hold ended.

- **Keep** (`aerolvm unplaced keep <id>`): registers the sandbox through the
  register op (item 6), which adopts its incarnation id. For
  `placed_elsewhere`, the row is pointed at this worker, with one audit
  event. If two workers hold different copies, keep is refused and both
  are listed. Shown as `admin_keep`.
  - **Keep is a compare-and-set on what the admin saw.**
    The command sends the generation id and the restored placement's
    `Version` and incarnation from the list it showed. The leader refuses
    the keep (409, "changed since the list; list again") if any of the
    three changed, so a stale list cannot re-point a row that moved
    since. The `placed_elsewhere` re-point checks the same three values.
    For a frozen row with no holder (`owner_gone`, 11.6), keep releases
    it to the leader's normal failover.
- **In bulk (decided with P3-2).** `aerolvm unplaced keep|delete`
  also takes a filter (`--node <id>`, `--reason <r>`) and acts on every
  listed row that matches, in one call. Each row is still its own
  compare-and-set: a row that changed since the list gets 409 and is
  reported, and the others go ahead. After a SEV-1, node churn is high,
  so this is how an admin clears a dead node's frozen rows at once.
- **Delete** (`aerolvm unplaced delete <id>`): destroys it on its worker
  through the teardown gate, and writes a delete record. Shown as
  `admin_delete`.
- **A user delete** (`DestroySandbox`) that reaches the worker: the owner's
  own decision now. Shown as `user_delete`.
- **Its own lifecycle timer** (a TTL the owner set): the owner's decision,
  made earlier. Shown as `timer`.
- **A runtime that is definitively gone** (Reconcile's reap) or **the
  runtime-removed event**: facts on the worker, read from its own runtime,
  not from the cell. The sandbox is already dead, so holding its row keeps
  nothing. Shown as `runtime_gone`.
- **No timeout.** Both things a timeout could do are decisions the cell
  cannot make safely after a restore:
  - destroying it loses work that the restored cell forgot and that may
    exist nowhere else;
  - placing it could bring back a sandbox that was deleted after the
    backup, because the restored cell forgot the delete. It would also
    break the decided rule that old-generation rows never register on their
    own.
- **What waiting costs.** A held sandbox keeps running and keeps its share
  of the worker's capacity. Gateways cannot route to an unplaced one
  until it is kept. No new holds appear without a new generation, so the
  set only shrinks.
- **Alerts:** `SandboxdRestoreHoldsWaiting` when any hold or frozen row is
  older than 1 hour (warning), and again at 7 days (critical), as the
  plan's 7-day re-alert says. The restore runbook gets the steps.
- **No brake (decided).** No cluster brake engages on its own on a
  restore: the hold already protects the sandboxes, and braking a whole
  cell on every restore is too blunt. The brake during a put-back is its
  own item. PR C's runbook says an operator may pause new creates with
  the cut-off lane's create policy while clearing holds.
- The hold rows are durable, so they survive a sandboxd restart, a node
  reboot and an upgrade. The predicate reloads them at store open, before
  the first Reconcile or replay pass.

### 11.6 The other side: restored rows the worker does not hold

A sandbox deleted after the backup comes back as a placement on a worker
that no longer holds it. Today the owner watcher starts it again. And the
leader can move such a row to another node, which then starts it:
the dead-owner pass recreates a recreate-policy
row whose owner died or was removed after the backup (`dead_owner.go`),
and a worker whose start fails asks the leader to move the row
(reassign-stuck, `agent_owner_watcher.go:199`). A sandbox deleted after
the backup then comes back, and one moved after the backup runs twice.

**One predicate: a frozen row.** `restoredFrozen(p)` is true when the
cell's current generation is not a first id and `p.Version <=
current.CutIndex`: the row's last write is from the history that was put
back. It is computed under `f.mu` from the FSM alone.

- **Why the current `CutIndex`, not the node's path cut.** In this FSM,
  every row at or below the current cut came from the
  backup, and every row above it was written in the new history. That is
  true whichever branch any node was on, so it is the right test for
  "the cell cannot prove this row's state". The current cut need not be
  at least every earlier restore's: a restore from an older backup
  breaks that, and the rule does not need it.
- **What it costs: failover pauses for the restored rows (P3-2, decided).**
  Right after a restore every row is frozen, so failover is
  off for every pre-restore sandbox until its owner confirms it: the
  release pass's short spread plus a few batches, so minutes [estimated].
  A worker that dies in that window, or a Kubernetes worker pod that is
  replaced (a new pod holds nothing), leaves its recreate rows
  `owner_gone` or `not_held` for the admin. That is on purpose: the cell
  does not fail over a row whose true state it cannot prove after a
  restore. The freeze stays (decided), with three aids:
  - the bulk keep and delete (11.5, PR C);
  - the release pass's short spread (section 10, PR B);
  - the restore runbook (PR C): "failover is paused for sandboxes from
    before the restore until their workers confirm them, about minutes;
    clear what is left with `aerolvm unplaced keep|delete --node`; pause
    new creates with the create policy if you need to".
- **Drain and decommission** list frozen rows in their status ("frozen
  after a restore: N rows, see `aerolvm unplaced list`") instead of
  waiting on them, because the leader will not move them (P3-2).
- **What ends it:** any later write to the row, because each is made by
  someone who acted on the row in the new history: the owner's confirm
  (11.3), the admin's keep, a user's own update (Q6), a delete. PR C
  lists every op that writes a placement row (a sweep table, like the
  cut-off note's 9.6) and checks that none is written by the leader on
  its own for a frozen row, with an "every caller" test.

**The leader never moves a frozen row on its own (P2-1, PR C, never after
it).** Per row; the rest of the cell runs as normal, so it fits the "no
cell brake" decision.

- No `opReassign` of a frozen row, whatever the cause. On main its
  proposers are failover (`dead_owner.go:458`), reassign-stuck
  (`owner_watcher.go:324` and `:374`), orphan recovery
  (`orphan_recovery.go:202`), drain (`decommission.go:1071`), snapshot
  move (`snapshot_move.go:610`) and `ReassignPlacement` (`client.go:1418`,
  `agent.go:1199`).
  - Each proposer checks `restoredFrozen` before it proposes, so the
    leader does no wasted work. A frozen row is listed with reason
    `owner_gone` (dead or removed owner) or `frozen` (any other).
  - Apply refuses `opReassign` for a frozen row (`ErrRestoredRowFrozen`,
    no change) when the command carries `CheckRestoredFrozen`. Proposers
    set that field only once `raftServersSupport` says every server runs
    PR C's FSM version, so every server and every replay applies the
    same way. This is the backstop for a proposal that raced the
    generation op.
  - A user move of a frozen row gets 409 until the admin decides (Q6).
- **Orphaning.** A non-HA frozen row may be orphaned (410), as when its
  worker dies (plan item 7): it starts nothing, and orphan recovery pages
  only recreate-policy rows. A recreate-policy frozen row is **not**
  orphaned: the orphan write would end its freeze, and orphan recovery
  would then move it. It stays on its dead owner, listed `owner_gone`,
  and calls to it fail as for any sandbox whose owner is down, until the
  admin keeps it (then normal failover) or deletes it.
- **Rows the cell already had orphaned at the backup** are frozen too
  (`Version <= cut`), so orphan recovery leaves them until the admin
  decides.

**The owner watcher.**

- It never starts a frozen row. A row this node runs with the same
  incarnation is already running, and its confirm (11.3) ends the freeze.
  A frozen row it does not run is listed in the report with reason
  `not_held`. Rows written in the new history start as normal. The placement answer carries `restored_frozen: true`,
  computed by the server with the same predicate, so the watcher needs no
  cut of its own, and an unknown path cut (2.4) changes nothing here.
- **The pause is not a failure (P2-1).** The watcher skips a frozen row
  before any start, so it never counts in `recreateFailures` and never
  sends reassign-stuck. A test pins it.
- The admin starts it again or deletes it (`aerolvm unplaced keep|delete`).

*Implementation note (PR C2).*

- The predicate is `restoredFrozen` in `restored_frozen.go`. The Apply
  check is the command field `CheckRestoredFrozen`, behind gate 47 (a
  placeholder set at the PR's merge turn; no new op). The leader sets it
  in `stampProposal`, on its own proposals and forwarded ones, so a
  worker's proposal is covered too. The leader decides the field alone:
  it clears a sender's flag below the gate and on every other op, as it
  rewrites `ReservedBy`. Otherwise the newer servers would read a flag
  the older ones ignore, and the replicas would disagree on the row.
- **Before the restore's id commits** the FSM has no cut, yet every row a
  restored server holds is from the backup. While this server holds a
  restore marker, the proposer side (`restoredFrozenNow`) calls every
  row frozen. Apply is unchanged.
- **A dead node with only frozen rows is done with.** Its eviction keeps
  them on it and clears its mark. The dead-owner loop does not mark it
  again for them, and the brake does not count it unheard
  (`ownsFailoverWork`). Without that, each grace would be one more
  orphan write that changes nothing, and the node would count dead in
  the brake until an admin decides its rows: a cell brake, which the
  freeze must not be. A write that ends a freeze makes the node one to
  act on again.
- **The owned-recovery answer leaves frozen rows out** instead of
  carrying `restored_frozen: true`: an older worker ignores a field it
  does not know and would start the row. The report (C3) lists those
  rows as `not_held` from the FSM.
- **The worker sends its cell id** with the owned-recovery read. A
  server whose FSM is on another id answers not authoritative, so a
  server still behind the restore never hands out a row it froze. Each
  such answer is counted (`aerolvm_cluster_owned_recovery_fenced_total`)
  and logged, spaced out.
- **Decommission** counts frozen rows (`Frozen`) and returns at once, as
  above. `aerolvm drain` says the count in one line, and keeps asking,
  so a row moves on the pass after its confirm. `Done` stays false while
  one is left, because `Done` means "nothing is placed on the node,
  delete it".
- **Counted, not gauged here.** `aerolvm_cluster_restored_frozen_skips_total{key=owner_gone|frozen}`
  and one log line a minute per path. The gauge of frozen rows comes
  with C3's report, which already scans every row.
- **Mixed versions.** Until every server has the gate the leader marks
  nothing. Its own checks still leave frozen rows, but an unmarked
  `opOrphanOwner` orphans a frozen recreate-policy row as before, which
  ends its freeze. That closes when the rollout finalizes.
- **A user move through a follower or a worker** answers 409 too: both
  forward clients restore `ErrRestoredRowFrozen`.

### 11.7 Tests (PR C)

- A cell restored from a backup an hour old, with sandboxes made after
  the backup on two workers: every one keeps running, is held and is in
  the report. None is destroyed after several Reconcile passes, a boot
  replay and a sandboxd restart.
- **No generation change:** an unplaced sandbox older than the grace, with
  no delete record, is still destroyed as today. A young one is still
  placed. The 9.6 table without a hold is unchanged.
- Placed on this node with the same incarnation: released at once.
- Moved after the backup: held, not destroyed by
  `reconcileStaleOwnership`.
- A delete record for its incarnation: released, then destroyed.
- The holds and the id are one transaction: a crash at any point leaves
  both or neither, and neither destroys (the node confirms again).
- **A destroy in flight (P3-9):** a user delete that passed the teardown
  gate before the holds were written completes, and closes its row.
- Admin keep and delete, a user delete, a lifecycle timer, a reaped
  runtime and the runtime-removed event each end a hold, close it in the
  same transaction, and show their reason in the report. Keep with two
  holders is refused. A cell decision on a held id is skipped and does
  not end the Reconcile pass.
- The owner watcher does not start a frozen row, starts a new-history
  row, and never counts a frozen row in `recreateFailures` or sends
  reassign-stuck for it (P2-1).
- **Frozen rows on the leader (P2-1):** a restored recreate-policy row on
  a node that is dead after the restore is not recreated anywhere, not
  orphaned, and is listed `owner_gone`; a non-HA one is orphaned (410);
  an orphan from the backup is not moved by orphan recovery; drain and
  snapshot move skip a frozen row; a raced `opReassign` with
  `CheckRestoredFrozen` is refused in Apply on every server and in
  replay; the owner's confirm ends the freeze and failover works again;
  a node cannot confirm another node's rows; a confirm for a row that
  changed is skipped; admin keep of an `owner_gone` row hands it to
  failover; a user delete ends the freeze, a spec update ends the
  freeze, and a user move gets 409 while frozen (Q6).
- **Ops carry the generation (P2-1):** a confirm op proved under
  B is skipped in C's Apply, and so is a report op; replay gives the same
  result.
- **Bulk (P3-2):** a bulk keep by `--node` with one stale row:
  that row gets 409 and the others are kept; a bulk delete by
  `--reason owner_gone`. Drain lists frozen rows and does not wait on
  them.
- **Keep is a compare-and-set (P3-6):** a keep with a stale version,
  incarnation or generation gets 409, and so does a `placed_elsewhere`
  re-point.
- A rollback-pending row is not held and is still destroyed.
- A worker cannot write another node's report.
- **Where it runs (11.0):** a flat cluster's server that rejoins after
  `recover-quorum` holds its unplaced sandboxes (confirmed from its own
  FSM, with no leader answer); a remote cell's workers hold theirs;
  cluster mode off does nothing.
- **The server's window (P2-4):** a server that rejoins after
  `recover-quorum`, with a Reconcile pass and an ownership replay forced
  between catch-up and the self-confirm, destroys and places nothing; the
  self-confirm runs on the op's apply, on a snapshot install and once at
  boot.
- **Restored nodes (P2-3):** a server restored from an archive newer than
  the cell's holds its extra rows and releases the rest at once; a SEV-2
  restore with no generation change takes no hold; a node restored from
  an archive with no id, into a cell restored since its first id, holds;
  a single node turned into a cluster seed adopts the first id with no
  hold, and the shortcut still places its rows.
- **The sole-server shortcut (decided; P3-12), one test with three
  cases next to `cluster_ownership.go`:**
  - a `recover-quorum` survivor with unplaced rows made before the loss
    holds every one of them after the new id commits: none is placed by
    the shortcut and none is destroyed;
  - on the same survivor, an unplaced row from a create after the confirm
    is not held, and the shortcut places it;
  - a normal one-server cluster with no generation change still places
    its unplaced rows through the shortcut, as today.
- **Release-pass load (P3-7):** the pass waits for the spread and gets 503
  past the leader's in-flight limit.
- **Planted breaks:** the predicate ignores `restore_holds`; the predicate
  ignores `CellGenerationUnconfirmed` on a server; the holds go in a
  transaction of their own before the id; the release pass releases
  `unplaced`; the owner watcher ignores `restored_frozen`; the dead-owner
  pass skips the frozen check; Apply ignores `CheckRestoredFrozen`; the
  shortcut skips the per-row hold check.

## 12. Delete records that wait for their nodes (N1)

BYOC Phase 3 item 7 asks that a delete keep its proof until the owner
acts. Built in `internal/cluster/delete_proof_await.go` (the cell) and
`internal/service/delete_proof_confirm.go` (the node).

- **The gap.** The proof a returning node needs is the delete record
  (`AuditACL`). It lives `SB_AUDIT_DELETED_GRACE` (1 h), and at most
  `SB_AUDIT_DELETED_INDEX_MAX` (100,000) are kept. A worker cut off for
  2 h on a busy cell finds no record. A copy younger than the grace is
  then placed again: the deleted sandbox comes back.
- **The rule.** In a remote cell, the leader stamps each `opDelete` with
  `AwaitOwnerConfirm`. Apply then lists the nodes that may still hold a
  copy: the owner, the orphaned owner and the owner history
  (`opReassign` keeps the incarnation, so a node a sandbox moved away
  from can hold the same lifetime). It leaves out the proposer, which
  destroyed its own copy first, and nodes the cell denied. The record
  waits for each of them, outside the grace and the cap.
- **The confirm.** Each Reconcile pass, after the ownership replay, a
  node reads the records that wait for it (`GET
  /v1/cluster/internal/delete-proofs`, its mTLS identity names it) and
  sends `opConfirmDestroyed` (op 76) for each lifetime it holds no copy
  of. The pass never destroys anything: the replay does that, on the
  record. When the last node leaves, the record is ordinary again with
  its first expiry.
- **A node that never comes back.** `aerolvm delete node` denies it.
  `opDenyNode` takes it off its first 1,000 records; the leader releases
  the rest in its name (op 76 marked for a denied node, which the apply
  takes only while the node is denied), a page per write, at most 200
  pages per maintenance tick. A deny that records wait for is not pruned.
- **Safety cap.** `SB_AUDIT_DELETED_AWAIT_MAX`, 100,000 by default, at most
  1,000,000; measured at about 0.9 KiB of memory each, plus the copy a
  snapshot takes. Past it a delete keeps an ordinary record, and
  `SandboxdDeleteProofsAtCap` fires. A warning fires at half. The
  leader's value applies (it is stamped into each delete), while the cap
  gauge shows each server's own, so every server must have the same value.
- **Gates.** `fsmOpsVersion` 50. The leader sets the flag and takes the
  confirm only at that active version; Apply ignores both below it.
  Flat clusters keep today's rule (D11).
- **Unproven copies in a remote cell (point 1, a PR stacked on N1).** An
  unplaced copy older than the grace with no record is held, not
  destroyed: a restore hold with reason `unproven`, under the cell id the
  node answers to, made by the ownership replay after the destroy's own
  checks (the row is this lifetime, not held, and a strict read shows no
  placement). With N1 a missing record no longer means a delete the node
  missed; the cases left (a delete past the cap, a delete from before the
  gate, a create that never finished) need the admin. It shows in
  `aerolvm unplaced list`, counts in `aerolvm_cluster_restore_holds{key=unproven}`
  and `aerolvm_cluster_ownership_replay_unplaced_total{key=held_unproven}`,
  and `SandboxdUnprovenCopiesHeld` fires. Keep and delete work as for any
  hold. A later reset writes it again as pending. Flat clusters still
  destroy it (11.7). `SB_AUDIT_DELETED_GRACE=0` holds it too in a remote
  cell, at any age: a row kept with no hold is in no list, and there the
  operator must see it. A flat cluster keeps it unlisted (`kept_grace_off`).
- **Unproven holds checked again (#2242, after v0.8.0).** The replay
  skips held rows, so it never looked at an unproven hold again. Each
  Reconcile pass now does, on a remote cell's node only: an ordinary
  batched read of the held ids picks the ones the cell may place here,
  and for each, under the lifecycle lock, with the hold and the row's
  lifetime read again, a strict read must show the cell places this very
  copy on this node, live (not reserved, deleting or orphaned). Then the
  hold is released as `placed_same_incarnation`, the release pass's
  proof, so a later admin keep answers `closed`. Every other answer
  leaves the hold for the admin, a delete record for the lifetime
  included: a hold ends on proof that the cell keeps the copy or on a
  local decision, never on the cell's word that it is gone (the safe
  default; destroying it as a flat cluster does would be a product
  change). No FSM change, no gate. A failed pass counts
  `aerolvm_cluster_restore_release_failures_total{key=unproven_recheck}`.
- **Reconcile does not wait for a busy lifecycle lock (#2270, after
  v0.8.0).** The recheck above, the replay's hold and the replay's
  destroy of an unplaced row try the lock. While another step holds it (a
  create, start, stop or delete), they leave that sandbox as it is for the
  next pass and go on, so one slow step cannot hold up a whole pass. Each
  skip counts in `aerolvm_reconcile_lifecycle_lock_skips_total`, by
  `unproven_recheck`, `unproven_hold` or `unplaced_destroy`. The replay
  reports a skipped row (`errLifecycleLockBusy`), so the boot replay
  retries it. A skip never releases a hold and never destroys. The checks
  under the lock are unchanged. Paths outside Reconcile (API calls, the
  admin's keep and delete) still wait.
- **One strict read per batch in the recheck (#2271, after v0.8.0).**
  The recheck now makes one batched strict read of the ids the hint
  places here, before the lock, instead of one strict read per id under
  it. Under the lock it still reads the hold and the row again, and only
  the strict answer closes a hold. The lock never held the cell still
  (the leader and other nodes change it without this lock), so the read
  may run first; a local step that lands in between changes the hold or
  the row, and the re-read sees it.
