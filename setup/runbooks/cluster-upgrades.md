# Cluster upgrades: rollouts, finalize and rollback

This runbook covers the `sandboxd.rollouts` alerts and the rollout the
cluster runs for `aerolvm upgrade apply`
(`plans/kubectl-style-cluster-ops.md` §6). The Raft leader drives the
rollout from a record in Raft, so a laptop or CI job that started it can
exit. Every command below is safe to repeat.

Read the rollout first, every time:

```bash
aerolvm upgrade status            # GET /v1/cluster/upgrade
```

It shows the rollout state, each node's state (`pending`, `staged`,
`upgrading`, `done`, `failed`, `manual`, `skipped`), each node's error,
and the command to run on a `manual` node. The D5 dashboard has a
"Rollouts" row with the same numbers.

## Rollout failed

`SandboxdRolloutFailed`. The rollout stopped at its first failure and
starts no new node. Nodes that finished stay on the new version; the
failed node's own upgrader put its previous files back, so it runs the old
version.

1. Read the failed node's error in `aerolvm upgrade status`. Common ones:
   - `failed to stage: not enough free space ...`: free disk on that node.
     No node restarted.
   - `systemd-run not found`: the node is not a systemd host.
   - `did not come back healthy on <version> within 10m0s`: look at
     `journalctl -u sandboxd` and `journalctl -u aerolvm-upgrade-<op>` on
     the node. `--node-timeout` raises the limit.
   - `the node's upgrader failed and put the previous files back`: the new
     build did not start; the upgrader's journal names why.
   - `restarting it would leave no Raft majority`: a server is down. Bring
     it back first; with three servers and one down, no server restarts.
2. Then either:
   - fix the cause and run `aerolvm upgrade apply <same version>`: the
     rollout goes back to staging, and nodes already on the target are
     skipped; or
   - run `aerolvm upgrade rollback` to put every node back on the previous
     version (§6.8).

   A failed rollback has the same two ways out: `aerolvm upgrade rollback`
   again finishes going back, and the same `apply` goes forward to the
   target again (nodes that went back are upgraded again). Going forward
   needs cluster version 28; below it `apply` answers `409
   cluster_version` and changes nothing: finish the rollback, then apply
   again, which starts a new rollout.

On Kubernetes, `aerolvm upgrade apply` and `rollback` are refused: the
operator owns the version. The operator retries a failed rollout by
itself (see [Rollout retrying](#rollout-retrying)). To go back, set
`spec.version` (the chart's `cluster.version`) to the previous version.

## Rollout retrying

`SandboxdRolloutRetrying`. Kubernetes only. The operator retried its own
failed rollout three times or more, and the rollout still fails.

The operator retries a failed rollout when `spec.upgrade.retryFailed` is
true (the chart's `cluster.upgrade.retryFailed`, true by default). It
waits 1 minute after the failure, then 2, 4, 8 and 16, then 30 minutes
between retries, with no limit on the count. Each retry sends the rollout
on from where it failed, under the same rollout id. So
`SandboxdRolloutFailed` resolves at each retry and fires again after the
next failure. This alert keeps firing until about 10 minutes after the
rollout finishes, or after you hold it (below).

**What to look at.**

- `kubectl -n <namespace> describe aerolcluster <name>`. The
  `RolloutHeld` condition names the rollout, its error, the next retry
  and how long it waits. The `RolloutRetry` events list each retry.
  `status.rolloutRetry` holds the count, and `nextTry` says when the next
  retry is due.
- `aerolvm upgrade status` names the failed node and its error. Read
  [Rollout failed](#rollout-failed) for the common errors.
- `kubectl describe aerolnode <name>` for that node: its events name the
  image and why its step failed.

**To hold it** while you look:

- Set `spec.upgrade.retryFailed` to false. Name the chart version this
  release runs now (`helm -n <namespace> list` shows it). Without
  `--version`, Helm takes the newest chart, which could start another
  upgrade in the middle of this one:

  ```bash
  helm upgrade aerolvm oci://ghcr.io/aerol-ai/charts/aerolvm --version <the version you run now> \
    --namespace <namespace> --reuse-values \
    --set cluster.upgrade.retryFailed=false
  ```

  The rollout stays failed until a person restarts it. The `RolloutHeld`
  condition says so.
- Or run `aerolvm upgrade stop` while a retry runs. The operator never
  restarts a rollout a person stopped, whatever `retryFailed` says. Only
  while the leader still runs v0.7.14, during the move from it: a stop
  that lands just as the operator sends its apply can be restarted once.
  If the rollout runs again, run `aerolvm upgrade stop` again.

Either way, no new retry starts, and this alert ends about 10 minutes
after the running retry ends. A stop ends that retry at once. With
`retryFailed` false, a retry that already runs goes on until it fails or
finishes, and the alert stays until then. If no retry runs, the alert
ends about 10 minutes after the change. `status.rolloutRetry` keeps the
count for when retries start again.

Say you set `retryFailed` to false while a retry waits, and back to true
after its due time (`nextTry`). The operator then sends that retry at its
next pass. It does not wait again.

**To restart it** once the cause is fixed, name the rollout id (from
`status.rollout.id` or the `RolloutHeld` condition) in an annotation:

```bash
kubectl -n <namespace> annotate aerolcluster <name> aerolvm.io/restart-rollout=<rollout id>
```

The operator removes the annotation, then restarts the rollout once. It
restarts a stopped rollout or a failed one, to the version in
`spec.version`. A failed rollback is sent back again. It removes an
annotation that names another rollout, with a `RolloutRestartRefused`
event that says why. If the restart does not go through, a
`RolloutRestartFailed` event says so; set the annotation again.

**To go back** instead, set `spec.version` to the previous version. The
operator rolls back a stopped or failed rollout.

## Rollout stuck

`SandboxdRolloutStuck`: one state for over an hour.

- `paused`: the `--pause-after` canary is done. Check the canary nodes,
  then `aerolvm upgrade resume` (or `aerolvm upgrade rollback`).
- `stopped`: someone ran `aerolvm upgrade stop`. `aerolvm upgrade apply`
  with the same version continues; `rollback` undoes it. On Kubernetes,
  restart it with the `aerolvm.io/restart-rollout` annotation (see
  [Rollout retrying](#rollout-retrying)), or set `spec.version` back.
- `staging`: a node does not answer its stage call. A node that never
  answers fails after one `--node-timeout`; check that servers can reach
  it on TCP 7002.
- `running`: a node is `upgrading`. Its sandboxes are not failed over while
  it is upgrading, until its deadline. Check `systemctl status
  aerolvm-upgrade-<op>` on it.
- `finalizing`: a node has not run its one-way migrations: it is down, or
  its migration failed (its error is in status; it stays cordoned). Bring
  it back; the leader retries.
- `rolling-back`: as for `running`, in reverse order.

## Node stuck manual or skipped

`SandboxdRolloutNodeWaiting`.

- `manual`: the node runs with `SB_REMOTE_UPGRADE=false` (the default in
  enterprise mode). Run the command `aerolvm upgrade status` prints for it,
  on that node: `sudo sandboxd upgrade node <version> --sha256 ...`. The
  rollout marks it done once it reports the version.
- `skipped`: the node was down when staging started or when its turn came.
  It stays cordoned; when it comes back the leader stages and upgrades it
  first, then uncordons it (during a rollback, it rolls it back instead).
  A node that is gone for good: `aerolvm delete node <id>`.

Finalize waits for every skipped node to be upgraded or deleted. A
rollback does not wait, and a node it skipped stays cordoned while it is
down. When the node is back on the previous version, the leader takes
off the rollout's cordon and marks it done, also after the rollback has
ended. A node that comes back on the new version (its restart finished
after the leader gave up on it) stays cordoned: run `sudo sandboxd
upgrade node <previous version> --rollback` on it, and the leader lets it
in. A node that comes back on any other version stays cordoned too: the
leader lets a node in only on the previous version, and it cannot tell
whether another build is safe here (`aerolvm get nodes` shows what each
node runs). Either install the previous version on it (`sudo sandboxd
upgrade node <previous version>` with the `--sha256` values from that
release's `checksums.txt`, plus `--rollback` if the node runs a newer
version) and the leader lets it in, or keep it on its version and
`aerolvm uncordon` it yourself. Start or delete every skipped node
before the next upgrade: a new rollout keeps every cordon that is on
when it begins, so it never takes this one off.

The rollout cordons each node for its step and takes that cordon off
after. It keeps a cordon that was on when the rollout began. From
cluster version 29 it also keeps one you add while it runs (and an
uncordon you give): the FSM marks it as yours in the rollout record, and
refuses the rollout's own uncordon of a node so marked, so a new leader
keeps it too, along with the node's storage wipe job. When `aerolvm
upgrade status` lists skipped nodes, it also says which rule is on.
Below 29 the cordon mark has no owner, so a cordon added after the
rollout began is taken off too: cordon the node again if you still need
it. From 29 the rollout also never uncordons a node you deleted while it
ran, so the node keeps its storage wipe job.

## Member below the active version

`SandboxdMemberBelowActiveVersion`. A member was down while the cluster
finalized a newer version (or while every live member moved to a newer
build). It gets no new sandboxes, and if it is a server it is kept out of
Raft so it never replays an op it cannot apply. Upgrade it with
`sudo sandboxd upgrade node <version>` (or `install.sh`), or delete it.
It joins Raft and placement again by itself once it runs the active
version. A member that reports no version at all counts too: its gossip
is not seen yet (it just joined), or it does not say.

A member that was down when servers took over signing (below) and comes
back on its old build keeps the old sandbox token and SSH rules for the
sandboxes it runs, until it is upgraded. Upgrade it, or drain it
(`aerolvm drain`) and delete it.

### Server refuses to start below the active version

`sandboxd` on a server stops at start, `systemctl status sandboxd` shows
`failed` with `status=78`, and `journalctl -u sandboxd` has a line that
begins `refusing to start server <id>`. The server has a release older than
the cluster's active version: someone put an older release on it by hand,
or put back an older one after the cluster moved on. That release could not
read the newest changes to the cluster state, so its copy would drift from
the other servers'. It stops before it joins Raft and leaves its Raft files
as they are. The message names the active version, where it found it (the
snapshot or a log entry), and the release to install.

systemd does not start it again on its own (the unit has
`RestartPreventExitStatus=78`), and the `sandboxd-healthcheck` timer leaves
it stopped and logs that once. A unit written by an older install.sh does
not have that line yet: it starts sandboxd again every 5 s, and each start
refuses the same way and leaves the Raft files as they are. On Kubernetes
the server pod goes into `CrashLoopBackOff` with the same log line.
Lost-quorum recovery (`peers.json`) is refused the same way, before it
writes to Raft, and runs once a new enough release is installed (see
lost-quorum-recovery.md).

1. Install the release the message names, or a newer one:
   `sudo sandboxd upgrade node <version> --sha256 ...` (with the values from
   that release's `checksums.txt`), or install.sh.
2. Start it: `sudo systemctl start sandboxd`.

To retire the server instead, run `aerolvm delete node <id>` from another
server. Do not wipe its Raft folder to start it on the old release: the
leader keeps a server below the active version out of Raft, so it would not
rejoin until it is upgraded anyway. Worker and ingress nodes keep no Raft
state and are not checked.

**A mixed node stops its worker side too.** A node with `SB_NODE_ROLE=mixed`
(the default, and the usual choice for a small cluster) is a server, so the
refusal stops its whole sandboxd. Its sandboxes keep running on the host
with nothing serving them: no API, no exec, no lifecycle timers. The
leader then starts its `failover.policy=recreate` sandboxes on other nodes
and orphans the rest, as for any node that is down. How long it waits
depends on how the last sandboxd that ran on this node stopped (the
refusing one stops before it joins the cluster, so it changes nothing
here):

- It stopped cleanly and announced a restart: 120 s
  (`SB_CLUSTER_RESTART_WINDOW`). This is the usual case: a
  `systemctl restart` onto the older release, an upgrade that put the
  previous files back, or a host reboot.
- It crashed or was killed: 30 s (`SB_DEAD_OWNER_GRACE`).

On a systemd host nothing pauses the old
copies meanwhile: the ownership lease that pauses them is kept by sandboxd
itself, and the runtime supervisor that keeps it with sandboxd down
(`SB_OWNERSHIP_LEASE_FILE`) runs only in Kubernetes worker pods. So a
recreated sandbox runs twice until sandboxd starts again on this node and
removes the copy that moved. This is the same as any long sandboxd outage on
a systemd host. Install the new release on such a node soon.

**A majority of servers on an older release takes the cluster down.** If
more than half of the servers are put on a release below the active version
(for example a config tool pins the old release on 2 of 3 servers after a
finalize), every one of them refuses. The cluster has no quorum, and
creates, deletes and every other cluster change fail until they are
upgraded. Before this check they started, and the leader took them out of
Raft, which left a smaller cluster running while their copies drifted.
Install the release the message names on those servers and start them;
the cluster comes back as soon as a majority runs it. Do not run lost-quorum
recovery on one of them on the old release: it refuses the same way.

**An upgrade that fails on the last server can leave it stopped.** The
cluster moves its active version to the new release by itself once every
member runs it, which can happen while `sandboxd upgrade node` on the last
server still waits for it to answer. If that upgrade then fails and puts the
previous files back, the previous sandboxd refuses to start, and the
upgrade's error says `the previous sandboxd refused to start (exit status
78)`. Install the new release again with `sandboxd upgrade node`, then
start sandboxd.

## Server signing held

`SandboxdServerSigningHeld`. From cluster version 22 only servers sign
sandbox tokens and cloud-identity tokens. The leader starts it once the
active cluster version reaches 22 (a finalize, or every live member on the
new build). After an upgrade without a rollout (install.sh, `sandboxd
upgrade node`), one live member on an older build, or one that reports no
version, keeps the active version below 22; and if the active version was
first written by this release (the cluster had none before), every live
member must report 22 too. The alert fires once every server runs the new
build and the record is still missing. `aerolvm upgrade signing` shows
whether servers sign, since when, and which members hold it back. Upgrade
or delete those members, or run `aerolvm upgrade signing start` to start
it anyway (every server must run the new build): a member on an older
build then cannot check the tokens servers sign. Servers also wait until
every Raft server's certificate names the server role (a cluster moving
off certificates from before roles: adopt, then each renewal gives a
certificate its role); the reason names the server, and there is no
override for it.

Tokens signed before servers took over keep working until they expire (at
most the token max TTL, 24 hours by default, after the cutover). Once
every token you rely on is new, end the old ones at once with
`aerolvm upgrade signing end-old-tokens`. Both calls are recorded in the
audit log.

## Join failing

`SandboxdClusterJoinsFailing`. See
[secrets-and-audit.md](secrets-and-audit.md) for the join alerts. During a
rollout a new node may join only on the rollout's target or previous
version; any other build is refused with `version` as the reason. Install
the version `GET /v1/join/cluster-info` names.

## Cert renewal failing

`SandboxdClusterCertRenewalFailing`. See
[secrets-and-audit.md](secrets-and-audit.md).

## Managed cells: servers first, data plane later

A managed cell is upgraded in two halves, each its own rollout. The
rollout's `scope` says which half it moves (`aerolvm upgrade status`
shows `servers only` or `data-plane only` under Settings):

1. Aerol's operator moves the cell's servers (`scope: servers`) when the
   cell's `spec.version` moves. The customer's gateways and workers stay
   on their release. The fleet manager sets
   `spec.orchestrator.controlOnly.upgradeFromMin` in the same update: the
   new version's `upgrade_from_min`. From v0.8.0 on, a `helm upgrade` to
   the new release's published chart sets it when `cluster.version` is
   empty or names that release: the chart carries its own release's value.
   Set it by hand only when `cluster.version` names another release, or
   for a chart from a checkout, which carries no value. If you set one and
   `cluster.version` is empty or names the chart's release, the chart uses
   the later of the two.
   Remove a floor you set by hand once you no longer need it:
   `helm upgrade --reuse-values` keeps it.
   If it is empty, no upgrade starts, and the operator says why in an
   `UpgradeNotStarted` Warning event.
2. Later, in the customer's window, Aerol's fleet manager moves the data
   plane (`scope: data-plane`) through `POST /v1/cluster/upgrade`. The
   customer's operator follows it and swaps each node's image.

What the cell holds to:

- **The servers may run ahead of a pinned data plane by up to 2 releases
  that change cluster state**, the pin's limit. The cell does not count
  releases. A servers-only rollout's request carries the target's
  `upgrade_from_min`, and the leader refuses one without it
  (`bad_request`). The leader refuses it with
  `version_skew` if the data plane runs a release below that floor, or
  below the floor in the target's `release.json` when the leader holds
  it (an upload). The refusal names the data-plane node that is behind.
  Move the data plane first. Each release keeps its `upgrade_from_min` at
  or below the release two state-changing releases back, so a data plane
  within the pin is never refused. The fleet manager, which holds the
  release list, ends a pin past its limit.
- **The data plane never runs ahead of the servers.** A data-plane rollout
  past the servers' release is refused with `version_skew`.
- **The active cluster version follows the data plane.** A servers-only
  finalize leaves it where it is, so the data plane keeps getting
  sandboxes, and features that need the new version stay off. The
  data plane's own finalize moves it. On a cell that never ran a scoped
  rollout, the leader also moves it when no rollout runs, once every
  live node runs a newer build. After a scoped finalize it does not: a
  data-plane node that is down or restarting is not live, so the leader
  could move the version past it, and the version never goes down. From
  then on only a rollout's finalize moves the version, until a rollout of
  every node is finalized (the log says "waits for a rollout's
  finalize"). On a cell with a link listener, a leader that just started
  also waits for the first gateway report before it moves the version:
  until then it does not know which build the data plane runs (the log
  says "waits for the first gateway report").
- **Each rollback moves only its own half.** A data-plane rollback never
  takes the servers back below a release they finalized. Aerol's operator
  never rolls back a data-plane rollout, even when its `spec.version`
  goes back to the data plane's release.
- While the servers run ahead after a scoped rollout, a rollout with no
  scope is refused (`rollout_conflict`): its rollback would take the
  servers back below a release they finalized. Move the data plane first.
- An apply with another scope than the rollout in flight is refused with
  `rollout_conflict`. Wait until it is finalized.
- **An apply with `start_only` never restarts a rollout.** When the
  rollout to the same target was stopped, failed or rolled back, such an
  apply answers `rollout_ended` (409) and writes nothing: a person decides
  what happens next. An apply without `start_only` restarts a stopped or
  failed rollout, as before. To try a rolled-back target again with
  `start_only`, add `retry_of` with that rollout's id. Automation should
  send `start_only`, so it never restarts a rollout a person stopped. The
  leader decides this, and a leader from before `start_only` ignores the
  field. The AerolCluster's `status.rollout.scope` says which nodes a
  rollout moves: `servers`, `data-plane` or `all`.
- **A trial cell has one server** (`spec.orchestrator.controlOnly.trial`).
  No majority stays up while it restarts, so the operator applies its
  rollout with `allow_downtime`. New sandboxes get `503` for the few
  seconds the server restarts; running sandboxes keep running. A paid
  cell's rollout never has `allow_downtime`.
- New nodes keep joining. During a servers-only rollout a new gateway or
  worker joins on any build that supports the active cluster version, as
  when no rollout runs; only a new server must be on the rollout's target
  or previous release. A data-plane rollout is the same the other way
  round.

**One full wave first.** Scopes work only once the cell's active cluster
version has them (version 32 at the time of writing). A cell on an older
version takes one rollout of every node, data plane included, and only its
finalize turns scopes on. A scoped apply before then is refused with
`cluster_version`, and a leader from a release before scopes drops the
field and moves every node. So Aerol's operator reads the cell's cluster
version before it starts an upgrade, and below version 32 it starts
nothing. It never starts a rollout of every node on its own, as that
would move the customer's data plane outside its window. It sets the
`ServersOnlyUpgrade` condition on the AerolCluster to `False` (reason
`ClusterVersionTooOld`, or `ClusterVersionUnread` when the read fails)
and writes an `UpgradeNotStarted` Warning event, then waits. The way out:
in the customer's window, Aerol's fleet manager starts one rollout of
every node (an apply with no scope) to the new release. Aerol's operator
carries out its servers' part. Once that rollout is finalized, the
condition turns `True` and later upgrades move the servers only. A
leader from a release before v0.7.7 has no route for the read, so there
the condition says `ClusterVersionUnread`; the way out is the same.

## Operator too old

Alert `SandboxdRolloutOperatorTooOld`. A rollout moves only `sandboxd`.
The customer's operator, its CRDs and the pods it builds move only when
the customer upgrades the AerolVM chart (`helm upgrade`, or an update of
the EKS stack). An operator that is too old can build pods that a new
`sandboxd` no longer fits.

So the customer's operator reports its own release to the cell. The
rollout read shows it as `operator_version`, and the operator reports
again whenever that is not its own. From cluster version 33 (a number
that may still change before release), the leader refuses a new rollout
with `operator_skew` (409) when:

- the target is more than one minor release past the operator's release
  (a newer major release counts as too far), or
- the cell has an enrollment credential (a customer-run data plane), and
  the operator never reported, or reported a build that is not a
  release.

The leader checks a data-plane rollout and a rollout of every node. It
never refuses a servers-only rollout for this: Aerol can always move its
own servers. It does not check a target that is not a release tag (a dev
build). There is no flag that skips the check.

The refusal names the command. The customer runs it in their cluster:

```bash title="Customer's machine"
helm upgrade <release> oci://ghcr.io/aerol-ai/charts/aerolvm --version <target> \
  --namespace <namespace> --reuse-values
```

`<target>` is the rollout's release without the `v`, for example `0.9.0`.
`<release>` and `<namespace>` are the release name and namespace the
customer installed the chart with. They are `aerolvm` and
`aerolvm-system` unless the customer chose others. The cell does not
know them, so the refusal does not fill them in. `helm list -A` on the
customer's side shows both.
On the EKS stack, update the stack with that AerolVM version instead. The
new operator reports its release by itself. Then start the rollout again.

Below cluster version 33 the cell does not keep the release, so the
operator does not send it. It sends on its first pass after the
data-plane (or whole) rollout's finalize, which is within about 30
seconds. A send that fails goes again after 30 seconds, and the wait
doubles up to 15 minutes. So a rollout refused as `unknown` right after
that finalize can start again a minute later.

The metric `aerolvm_rollout_operator_skew_refusals_total` counts the
refusals: key `skew` for an operator that is too old, key `unknown` for
one that never reported.

## Agent version gate stuck off

Alert `SandboxdAgentVersionGateStuckOff`. A gateway or worker in a remote
cell has kept a version gate off for 15 minutes, though every node the
gate reads runs a version that has it. The alert's `key` names the gate,
and `instance` names the node. This is not a rollout: the gate reads the
wrong thing, which is a bug.

A version gate turns on a feature once every node, or every server, is
new enough for it. While a gate is off, the node keeps the old path for
that feature. Nothing breaks, but the node does not use the feature.

A gate reads one or two groups of nodes:

- Every gate reads the orchestrator nodes (the servers). A remote cell
  reads them through the cell link.
- Most gates also read every live node of the node's own cell. Seven
  gates read only the servers: `RestoredConfirmSupported`,
  `RestoreHoldReportSupported`, `moveHandoffReplicated`,
  `deleteProofReadServed`, `reservationOwnerFenceReplicated`,
  `CommandCallsStamped` and `CommandCallsTimed`.

Each gateway and worker exports these series for its gates:

- `aerolvm_agent_version_gate{key}`: 1 when the gate is on, 0 when it is
  off.
- `aerolvm_agent_version_gate_needs{key}`: the version the gate needs
  from the servers.
- `aerolvm_agent_version_gate_cell_needs{key}`: the version the gate
  needs from the nodes of its cell. It is 0 for a gate that reads only
  the servers.
- `aerolvm_agent_link_servers_fsm_ops_version`: the lowest version among
  the servers the node reads through the link, or 0 before the first
  answer. A node with no link has no such series, so neither gate alert
  fires there. On those nodes `SandboxdMemberBelowActiveVersion` shows a
  node that is behind.
- `aerolvm_agent_cell_fsm_ops_version`: the lowest version among the
  live nodes of the node's cell, or 0 while the node has not joined its
  cell.

A gate is on exactly when both of those lowest versions reach what it
needs. This alert fires when they do and the gate is still off. When a
node of the cell is behind instead, the gate is right to be off, and
`SandboxdAgentVersionGatesHeldByCell` fires
([below](#agent-version-gates-held-by-the-cell)).

**Check.**

1. Open `/debug/vars` on the node's own API port, as `admin`. Read
   `aerolvm_agent_version_gates`. `gates` shows each gate as 1 or 0.
   `cell_fsm_ops_version` is the lowest version in the cell.
   `link_servers` lists the servers with the version each one reports.
   `link_view_updated_unix` is when that list last came from an answer.
2. Save `/debug/vars` and the node's log, and open an issue with the
   gate's name and the node's build. The node stays on the old path for
   that feature until the gate is fixed.

**What this alert cannot see.** It compares a gate with the nodes the
node itself sees, so it stays quiet when that view is wrong:

- **The node never got an answer.** Its lowest server version stays 0,
  below every gate's need, so no gate is compared. A gateway with no link
  to its cell fires `SandboxdCellLinkDown`. Servers in the cell that do
  not serve the link fire `SandboxdClusterLinkServersMissing`.
- **The node's view still names an old server.** A session can stay up
  while its syncs fail, and the gateway then keeps that server's last
  answer. The old server's version holds down both the gate and the
  lowest server version, so the rule sees nothing wrong. The gateway logs
  `cluster link: sync failed` for that server. #2260 makes a gateway stop
  using an answer whose syncs have failed for 15 s.

## Agent version gates held by the cell

Alert `SandboxdAgentVersionGatesHeldByCell`. A gateway or worker in a
remote cell has kept one or more version gates off for an hour. Every
server it reads through the cell link has those gates, but a live node
of its own cell does not. The alert's value is the lowest version among
the live nodes of the cell in the last 20 minutes. `instance` names the
node that keeps the gates off, not the node that is behind. Each node of
the cell fires its own alert, one per node, not one per gate.

The alert looks at the last 20 minutes, not only this minute. So a node
that is behind still counts while it leaves the cell and comes back. If
the cell's lowest version reaches the gates' needs and stays there for
15 minutes, and a gate is still off,
[Agent version gate stuck off](#agent-version-gate-stuck-off) fires
instead. For up to 5 minutes, both alerts can fire for the same gate.

Most gates need every node of the cluster to be new enough. So one old
node holds them off on every node of its cell. The series behind this
alert are listed under
[Agent version gate stuck off](#agent-version-gate-stuck-off).

**Check.**

1. Run `aerolvm get nodes -o yaml`. Look for a gateway or worker of that
   cell whose `fsm_ops_version` is the alert's value, or is missing.
2. If the value is 0, the node in `instance` has not joined its cell.
   Look in its log for join errors.

**Usual causes.**

- **A data-plane rollout is under way.** This is expected. The alert
  clears once the rollout's last node is done.
- **A node of the cell is behind.** Upgrade it, or delete it if it is
  gone (`aerolvm delete node <id>`).
- **The node cannot join its cell.** The value is 0. A node that has just
  restarted keeps these gates off until it joins the other nodes of its
  cell.
- **A node of the cell keeps leaving and coming back.** Its version is
  the alert's value. In the log of the node in `instance`, look for
  `cluster gossip member left` and `cluster gossip member joined` lines
  that repeat for one `node_id`. Upgrade that node, or delete it. If a
  gate is still off once that node is upgraded,
  [Agent version gate stuck off](#agent-version-gate-stuck-off) fires 15
  minutes later.

A gate turns on by itself within seconds once its cause is gone, and the
alert clears. Nothing needs a restart.

## Finalize and rollback in short

- `aerolvm upgrade finalize` commits the new active cluster version
  (`finalizing`), then every node runs its one-way schema migrations, then
  the rollout is `finalized`. After that there is no rollback.
- Without `--hold` the leader finalizes by itself once every node is done.
- `aerolvm upgrade rollback` works from `done`, `failed`, `stopped` and
  `paused`: workers first, then ingress nodes, then servers, with the
  leader last. Nodes put their `*.prev` files back; the database stays as
  it is (only `n1_safe` migrations ran before finalize).
