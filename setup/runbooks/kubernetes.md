# AerolVM on Kubernetes: alerts and failures

This runbook is for AerolVM installed with the Helm chart
(`charts/aerolvm`). It has two parts:

1. [When things break](#when-things-break): what fails, what the operator
   does about it, and what a person must do.
2. One entry for each alert the chart ships. Each entry says what the alert
   means, how to check it, and how to fix it.

The alerts come with the chart when you set `monitoring.enabled=true`. The
rules are in `charts/aerolvm/monitoring/rules.yaml`
(plans/kubernetes-v2-architecture.md, P6 and P9).

**Single mode and cluster mode.** Single mode is one worker pod and no
operator. Cluster mode has server, gateway and worker pods and an operator
that manages them. Alerts marked *cluster mode* read the operator's
numbers, so they never fire in single mode.

## Before you start

Find the pods. Each AerolVM pod has the labels `app.kubernetes.io/name=aerolvm`
and `app.kubernetes.io/component` (`server`, `gateway`, `worker` or
`operator`). In cluster mode the workers run in their own namespace
(`aerolvm-workers` by default) and the rest in the release namespace
(`aerolvm-system` by default).

```bash
kubectl get pods -A -l app.kubernetes.io/name=aerolvm -L app.kubernetes.io/component
```

Useful commands:

- `kubectl -n <namespace> logs <pod> -c agent --since=30m`: the AerolVM
  server's log on a worker. Servers and gateways have one container.
- `kubectl get aerolnodes` and `kubectl describe aerolnode <name>`
  (cluster mode): each node's state, conditions and recent events. The
  operator writes the reason for most problems here.
- `aerolvm health`, `aerolvm get nodes`, `aerolvm top nodes` and
  `aerolvm upgrade status`: what AerolVM itself sees, through its API.

The Grafana dashboards **AerolVM on Kubernetes** and **AerolVM usage per
team** come with the chart (`monitoring.grafanaDashboards`). Every alert
below has a panel there.

Alert labels: `aerolvm_cluster` is the cluster's name (the Helm release in
single mode), `aerolvm_component` is the kind of pod, and `namespace` and
`pod` name one pod.

## When things break

| What breaks | What the operator does | What AerolVM does | What a person does | Alerts |
|---|---|---|---|---|
| A gateway pod | Starts a new gateway pod. | The load balancer drops the old one. Clients retry and connect through another gateway. | Nothing, unless it keeps happening. | [AerolVMPodNotReady](#aerolvmpodnotready) |
| Every gateway of a remote cell at once (`cluster.orchestrator.remote`) | Takes each old gateway out of the cluster once its pod is gone, then starts new gateways. Each new gateway is a new node. | The cell has no link until a new gateway links. The control cell keeps its last view of this cell, so nothing moves meanwhile. | Nothing. With an operator from before the fix for [#2029](https://github.com/aerol-ai/microvm/issues/2029), see [Every gateway of a remote cell is gone](#every-gateway-of-a-remote-cell-is-gone). | [AerolVMNodeLost](#aerolvmnodelost) |
| A server pod | Starts a new server pod in the same zone, with the same disk. | Raft keeps working with the other servers. | Nothing. If the disk is lost too, see the next row. | [AerolVMNodeLost](#aerolvmnodelost), [AerolVMPodNotReady](#aerolvmpodnotready) |
| Two of three servers | Starts new pods where the disks still exist. It replaces no lost server while any server is in maintenance mode. | No new sandboxes can be placed until a majority is back. Running sandboxes keep running, and their links keep working. | If two disks are lost, recover the cluster from the last server: see [Recover from lost servers](#recover-from-lost-servers). | [AerolVMNodeLost](#aerolvmnodelost) |
| A worker's `agent` container | Nothing. The node shows as Restarting for a short time. | The kubelet restarts the container. It finds its sandboxes again; they never stopped. | Nothing, unless it does not come back. | [AerolVMPodNotReady](#aerolvmpodnotready) |
| A worker's `runtime` container | Nothing. | Every sandbox on that worker ends. Failover does not apply: the worker is still alive. | Find out why. This should never happen. | [AerolVMRuntimeContainerRestarted](#aerolvmruntimecontainerrestarted) |
| A worker machine | Marks the node Suspect, then Dead. Starts a new worker if headroom needs one. | Gossip notices. After the grace period, failover rebuilds the sandboxes with `failover.policy=recreate` on other workers. That machine's other sandboxes are lost. | Nothing, unless many machines go. | [AerolVMNodeLost](#aerolvmnodelost), [AerolVMHeadroomLow](#aerolvmheadroomlow) |
| A whole zone | Starts workers in the other zones, up to the headroom target. | Gateways and servers in the other zones carry on. Failover rebuilds in the other zones. | Watch headroom. | [AerolVMNodeLost](#aerolvmnodelost), [AerolVMHeadroomLow](#aerolvmheadroomlow) |
| The Kubernetes API or etcd | Waits. It can scale, upgrade or hand out certificates only when the API is back. | Nothing changes for sandboxes. Creates through the SDKs, exec and links keep working. | Fix the Kubernetes API. AerolVM needs nothing. | [AerolVMOperatorReconcileErrors](#aerolvmoperatorreconcileerrors) |
| A person deletes or drains a worker pod | Its webhook refuses the delete, also while the pod's sandboxes are still moving, unless every sandbox has moved or the pod has `aerolvm.io/force-delete=true`. The worker PodDisruptionBudget holds evictions (`kubectl drain`, node group updates, Karpenter) until the operator deletes the pod itself. | If the delete goes through, every sandbox on that pod ends. | Decommission a worker instead of deleting it. | [AerolVMWorkerPodLost](#aerolvmworkerpodlost) |
| The bank's certificate issuer (external-CA mode only) | Retries. | Running nodes keep their certificates and keep working. New machines wait to join. | Fix the issuer. | [AerolVMNodeCertificateFailing](#aerolvmnodecertificatefailing) |
| The cloud has no machines of that type | Keeps the new pods Pending and waits. | Headroom covers new sandboxes for a while. Then creates get "no room" (503 with Retry-After). | Pick another machine type, or raise the cloud quota. | [AerolVMNodePending](#aerolvmnodepending), [AerolVMHeadroomLow](#aerolvmheadroomlow), [AerolVMCreatesRefusedNoRoom](#aerolvmcreatesrefusednoroom) |
| The edge's DNS records or certificate (`edge.enabled`) | Checks once a minute that `<domain>` and `*.<domain>` point at the gateways' load balancer, and sets the cluster's EdgeDNS condition (cluster mode). It writes no record. | Running sandboxes keep running. The API host and sandbox links fail until the record or the certificate is fixed. | Fix the record at your DNS provider, or the certificate's issuer. | [AerolVMEdgeDNSNotOnEdge](#aerolvmedgednsnotonedge), [AerolVMEdgeACMEDNSLoginNotHeld](#aerolvmedgeacmednsloginnotheld), [AerolVMEdgeCertExpiring](#aerolvmedgecertexpiring), [AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing), [AerolVMEdgeCertWrongNames](#aerolvmedgecertwrongnames), [AerolVMEdgeTLSDown](#aerolvmedgetlsdown), [AerolVMEdgeCertReadFailing](#aerolvmedgecertreadfailing) |
| Object storage | Nothing. | Snapshots and audit export wait and retry. | Fix the storage or its permissions. | Not in the chart yet: see `SandboxdAuditExportLagging` in `setup/prometheus/sandboxd-alerts.yml`. |
| A person sets `allocateLoadBalancerNodePorts` on the gateways' or the link Service by hand | Puts the field back on its next pass, to what the AerolCluster says. Unset there, that is the Kubernetes default (true), so the NodePorts come back on every machine. | Nothing. | Set it in the chart or the AerolCluster instead: `cluster.gateways.service.allocateLoadBalancerNodePorts` or `cluster.orchestrator.controlOnly.linkService.allocateLoadBalancerNodePorts`. | None |

### Recover from lost servers

Use this only when a majority of the servers and their disks are gone for
good. With the disks still there, the operator brings the servers back by
itself.

1. Put **every** server that is left into maintenance mode. `sandboxd
   recover-quorum` refuses to run while sandboxd runs on any server:

   ```bash
   kubectl annotate aerolnode <server> aerolvm.io/maintenance=true
   ```

   The operator restarts that server's pod with its disk but without
   sandboxd.
2. In one server pod, run the recovery. Pick the server with the newest
   Raft state, as
   [lost-quorum-recovery.md](lost-quorum-recovery.md#pick-the-recovery-node)
   shows; that page also says what the command does. The seed server is no
   exception: it can rejoin like any other server (step 4).

   ```bash
   kubectl -n <namespace> exec -it <server pod> -- sandboxd recover-quorum
   ```

   Do not add `--start`. In a pod, maintenance mode starts sandboxd, so
   the command refuses `--start` before it changes anything. The steps it
   prints for the other servers name this server's gossip address in
   `--peers`: its stable name and port, like
   `<cluster>-server-1.<cluster>-servers.<namespace>.svc:7001`.

3. Take only that server out of maintenance mode. sandboxd starts, applies
   `peers.json` and leads alone:

   ```bash
   kubectl annotate aerolnode <that server> aerolvm.io/maintenance-
   ```

4. Once `aerolvm cluster-info` shows it as the leader, bring back every
   other server that is left, one at a time. Never take one out of
   maintenance mode with its old Raft folder: it still counts the lost
   servers as voters.

   ```bash
   kubectl -n <namespace> exec -it <server pod> -- sandboxd recover-quorum --rejoin --peers <leader>.<cluster>-servers.<namespace>.svc:7001
   kubectl annotate aerolnode <server> aerolvm.io/maintenance-
   ```

   `--peers` names the server that leads now. `--rejoin` writes it into
   the server's `cluster.env` as `SB_BOOTSTRAP_PEERS`, so the server finds
   the cell through gossip. Give it on every server: the peers a server
   got when it joined are pod IPs, and a pod gets a new IP when it
   restarts.

   On the seed, `--rejoin` also sets `SB_CLUSTER_BOOTSTRAP=false`. The seed
   is the server whose `cluster.env` has `SB_CLUSTER_BOOTSTRAP=true`,
   usually server 0. Without `--peers`, the seed's `--rejoin` refuses and
   changes nothing. With its Raft log moved aside and that flag still on,
   it would start a second cell. Do not run `recover-quorum` without
   `--rejoin` on the seed either: that also makes a second cell.

   Before the next server, wait until, in `aerolvm describe node <server>`,
   Status shows Ready and `Voter: true`.

5. Check that a leader is back with `aerolvm cluster-info`. The operator
   then starts new servers in place of the lost ones.

### Every gateway of a remote cell is gone

This is for a remote cell (`cluster.orchestrator.remote`) whose gateways
all went at once: a gateway node pool replaced or lost, a bad rollout, or
a zone outage with every gateway in that zone.

The control cell hears about this cell only through its gateways. With no
gateway left, it hears nothing, so it keeps listing the old gateways as
alive. That is on purpose: it keeps placement and routing steady through a
cut link. The operator does not wait for those gateways to show as not
alive: a gateway owns no sandboxes, so once its pod is gone the operator
takes it out of the cluster and starts a new one.

An operator from before the fix for
[#2029](https://github.com/aerol-ai/microvm/issues/2029) waits for "not
alive", which never comes. You see:

- the old gateways' AerolNodes stay `Suspect`, with no new gateway made;
- the cell's workers show `Restarting`;
- [AerolVMNodeLost](#aerolvmnodelost) fires with `role="gateway"`.

With such an operator, take each old gateway out of the cluster yourself.
Do this only for gateways whose pods are gone:

```bash
kubectl get pods -n <namespace> -l app.kubernetes.io/component=gateway   # the old pods must not be listed
aerolvm delete node <old gateway>
```

Run `aerolvm delete node` against the control cell's API, not this
cell's: with no gateway, this cell has no API. The control cell's address
is `cluster.orchestrator.remote.apiURL`; point `SB_API_URL` or your login
at it. The delete needs `fleet.admin` there. When Aerol runs the control
cell, that means Aerol's fleet manager (as for a
[brake release](cluster-brake.md)): send Aerol the old gateway names and
ask for the delete.

The plain delete is enough, because a gateway owns no sandboxes. Do not add
`--force`: if the delete says the node still serves sandboxes, it is not a
gateway, so stop. After the delete, the operator marks the old gateway
Removed within about 30 seconds and starts a new one. The delete also
fences the old name: the cell refuses any link from it from then on.

## AerolVMMetricsDown

**What it means.** Prometheus has not been able to read one AerolVM pod's
metrics for 10 minutes. The pod's process is down, or it refuses the token
Prometheus sends. While this lasts, that pod's other alerts cannot fire.

**Check.**

- Is the pod running? `kubectl -n <namespace> get pod <pod>`.
- Look at the target on Prometheus's Targets page. "401" or "403" means the
  token is wrong. "connection refused" means the process is down.

**Fix.**

- A 401 or 403: the Secret in `monitoring.scrapeToken.existingSecret` (or
  the API token Secret) holds a token AerolVM does not accept. An expired
  read-only token is the usual cause. Make a new one with `aerolvm token
  create --name prometheus-2 --role viewer --team '*' --expires-in 90d`, put
  it in the Secret, and wait one scrape. Then revoke the old one with
  `aerolvm token revoke <token-id>`.
- A process that is down: see [AerolVMPodNotReady](#aerolvmpodnotready).

## AerolVMPodNotReady

**What it means.** An AerolVM pod has not been ready for 10 minutes. A
worker that is not ready takes no new sandboxes, and the cluster cannot
reach its sandboxes through it. A server or gateway that is not ready gets
no traffic. This alert reads pod status from kube-state-metrics.

**Check.**

- `kubectl -n <namespace> describe pod <pod>`: look at the events at the
  bottom and at each container's state.
- In cluster mode, `kubectl describe aerolnode <name>`: the condition says
  why the operator thinks it is not ready.
- The agent's log: `kubectl -n <namespace> logs <pod> -c agent --since=30m`.
  A worker reports not ready when it cannot reach the servers, or when it is
  still pulling its pool's images.

**Fix.**

- A new worker still pulling images: wait, or see
  [AerolVMNodeJoinSlow](#aerolvmnodejoinslow).
- A worker that cannot reach the servers: check the network between the
  worker and server namespaces, and the NetworkPolicies there.
- An agent that keeps crashing: the log names the reason. A bad setting in
  `worker.extraEnv` is a common one.
- If the pod cannot recover, decommission the worker. Do not delete the pod:
  that ends its sandboxes.

## AerolVMRuntimeContainerRestarted

**What it means.** A worker's `runtime` container restarted. It holds
containerd and every sandbox on that worker, so every sandbox there ended.
It has no liveness probe on purpose, so Kubernetes never restarts it by
choice. This should never happen. This alert reads pod status from
kube-state-metrics.

**Check.**

- Why did it stop?
  `kubectl -n <namespace> get pod <pod> -o jsonpath='{.status.containerStatuses[?(@.name=="runtime")].lastState}'`.
  `OOMKilled` means the container ran out of memory.
- Its log from before the restart:
  `kubectl -n <namespace> logs <pod> -c runtime --previous`.

**Fix.**

- `OOMKilled`: the sandboxes and containerd used more than
  `worker.runtime.resources`. Give the pod more memory, or keep requests
  equal to limits so the pod is never the first one evicted.
- A crash in containerd or the supervisor: keep the log and open an issue.
- Check whether other workers restarted too. Several at once point to the
  machines (a kernel or node image change), not to one pod.
- Expect the worker's `agent` container to restart once too, in both
  privilege modes. Sandboxes go under the `runtime` container's own
  cgroup, which is new after a restart, and `sandboxd` reads where they go
  only when it starts. So it stops, and the kubelet starts it again with
  the new place. Its log says `sandboxd stops to start again with it`.
  Creates on that worker fail until it is back.
- Privilege mode `split`: after the restart the supervisor starts the root
  helper that ran before again, from its own checked copy. If the `runtime`
  log says `the root helper that ran last cannot start again` and then
  `refused the staged root helper` with `reason=older`, no helper runs on
  that worker and its creates fail with `503`. Delete the pod:
  `kubectl -n <namespace> delete pod <pod>`. The new pod starts with no
  record of an older helper and runs the one its `agent` stages.

## AerolVMPodImagePullStuck

**What it means.** An AerolVM pod has waited more than 10 minutes to pull
the image of one of its containers. A new worker cannot serve until it has
all its images. This alert reads pod status from kube-state-metrics.

**Check.**

- `kubectl -n <namespace> describe pod <pod>`: the events show the image
  name and the pull error.
- Can the node reach the registry or your mirror?

**Fix.**

- A wrong tag: fix `image.tag` (or the image the operator sets) and let the
  pod start again.
- A private registry: check the pull secret and the
  `networkPolicy.extraEgressCIDRs` entry for the registry.
- A registry outage: wait, or point `image.registry` at your mirror.

## AerolVMWorkerPodLost

*Cluster mode.*

**What it means.** A worker pod went away without a decommission. Someone
forced the delete with `aerolvm.io/force-delete=true`, or the operator's
delete webhook was down. Every sandbox on that pod ended. Failover rebuilds
only the ones with `failover.policy=recreate`.

**Check.**

- The audit log names who forced the delete.
- `kubectl get events -A --field-selector reason=Killing` around the alert's
  time shows which pod went.
- Was the operator's webhook running? A webhook that is down lets deletes
  through, so it never blocks repairs.
- Is the worker PodDisruptionBudget (`<release>-workers` in the worker
  namespace) still there? Without it, a drain or a node group update can
  evict a worker while the webhook is down.

**Fix.**

- Tell the owners whose sandboxes ended.
- To remove a worker, decommission it: cordon its machine, and the operator
  moves or finishes its sandboxes first.
- Keep `aerolvm.io/force-delete` for a worker that is already broken.

## AerolVMDecommissionStuck

*Cluster mode.*

**What it means.** A worker has been decommissioning for over an hour, and
no decommission finished in that hour. That is past the deadline (the drain
window plus the time to move sandboxes). The machine cannot be returned
until it ends, and a cloud upgrade may stop waiting and take the machine
anyway.

**Check.**

- `kubectl get aerolnodes` shows which node is Decommissioning.
  `kubectl describe aerolnode <name>` shows its progress events.
- The condition `EvacuateRefused` on the node says why the leader will
  not move its sandboxes, and what the operator waits for. `NotAlive`: the
  worker is dead; it goes at its deadline. `GossipViewsDisagree` (or
  `GossipViewsDisagreePastDeadline`): the leader sees the worker dead while
  another server sees it alive. The operator never deletes a worker a server
  sees alive while it still owns sandboxes. Once a server has seen it alive,
  a server that sees it dead does not end the wait either, until 10 minutes
  past the deadline, or 10 minutes after this disagreement began if that
  is later. A `NotDrained` refusal in between does not end the wait: the
  condition `GossipViewsDisagreed` keeps when this disagreement began.
  Check the network between the leader and the worker.
  The wait ends when the leader's failover has moved its sandboxes.
  A worker removed with `aerolvm delete node` does not wait for either:
  the delete already handed its sandboxes to other workers, so it goes in
  the next pass.
  `NotDrainedPastDeadline`: the leader has no cordon for a live worker; the
  operator cordons it again on each try.
- Are moves failing? See
  [AerolVMDecommissionMovesFailing](#aerolvmdecommissionmovesfailing).
- `aerolvm describe node <name>` lists the sandboxes still on it.

**Fix.**

- Moves that fail because no other worker has room: add room, or lower the
  headroom target for a while.
- Sandboxes that cannot move stop at the deadline by design. If the deadline
  passed and they still run, check the operator's log for errors.
- On an EKS managed node group, the cloud waits 15 minutes per machine. Use
  the operator's "prepare pool" action before a node group upgrade, so
  workers drain before the upgrade starts.

## AerolVMNodePending

*Cluster mode.*

**What it means.** The operator made a pod for a new node 15 minutes ago,
and no machine took it. Karpenter, Node Auto Provisioning or the node group
cannot start a machine of that type. Headroom covers new sandboxes until it
runs out.

**Check.**

- `kubectl -n <namespace> describe pod <pod>`: the scheduler's event says
  why the pod fits nowhere.
- Karpenter: `kubectl get nodeclaims` and the Karpenter log. Look for
  "insufficient capacity" or a quota error.
- Is the pool's machine type available in that zone?

**Fix.**

- Allow more machine types or zones in the pool, or ask the cloud for a
  higher quota.
- Check that the pool's node selector and taints match the machines the
  provisioner makes.

## AerolVMNodeJoinSlow

*Cluster mode.*

**What it means.** A node has been joining for over 10 minutes. Joining
covers four steps: getting its certificate, joining gossip, pulling its
pool's images, and passing its ready check. Image pulls are the usual slow
step.

**Check.**

- `kubectl describe aerolnode <name>`: the condition names the step it waits
  on, and the image when it is a pull.
- For an image: can the worker reach the registry? Is the image large?
- For a certificate: see [AerolVMJoinTokenErrors](#aerolvmjointokenerrors)
  and [AerolVMNodeCertificateFailing](#aerolvmnodecertificatefailing).

**Fix.**

- Use a registry mirror close to the cluster, or smaller pool images.
- Fix the registry's network path or pull secret.

## AerolVMNodeLost

*Cluster mode.*

**What it means.** Gossip has not heard from these nodes. A node is
Suspect first, then Dead after the grace period.

- A lost worker: failover rebuilds its `failover.policy=recreate` sandboxes
  on other workers. Its other sandboxes are lost.
- Lost servers: Raft needs a majority of servers to place new sandboxes.
  With one of three lost, nothing changes. With two of three lost, no new
  sandboxes can be placed.

**Check.**

- `kubectl get aerolnodes` and `kubectl get nodes`: is the machine gone, or
  only the pod?
- `aerolvm get nodes` shows what AerolVM sees.
- A node that stays Dead has the condition `AwaitingFailover`: gossip sees
  it dead and it still owns sandboxes, which the failover moves. After 10
  minutes the operator removes it anyway, with a `FailoverIncomplete`
  Warning event; removing it hands over what is left.
- Gateways of a remote cell that stay `Suspect` with no new gateway: see
  [Every gateway of a remote cell is gone](#every-gateway-of-a-remote-cell-is-gone).

**Fix.**

- A machine that died: nothing. The operator replaces it if headroom needs
  it.
- Many nodes at once: look for a network split, a zone outage or a broken
  node image.
- Two of three servers lost with their disks: see
  [Recover from lost servers](#recover-from-lost-servers).

## AerolVMOperatorReconcileErrors

*Cluster mode.*

**What it means.** One of the operator's controllers has returned errors for
15 minutes. It retries with a growing wait, so nothing it manages moves
forward: scaling, upgrades and decommissions all wait.

**Check.**

- The operator's log: each error names the object and the reason.
- Can the operator reach the Kubernetes API, and the AerolVM servers' API?
  An operator pod that restarts again and again on its liveness probe, with
  nothing in its log, cannot reach the API at all.
- Did someone change its RBAC, or the AerolCluster, just before?

**Fix.**

- A Kubernetes API outage: nothing to do in AerolVM. It catches up when the
  API is back.
- On EKS with network policies on: a pod that started while an egress
  NetworkPolicy selected it can keep that policy's block after the policy
  is deleted (seen with aws-network-policy-agent v1.4.0-eksbuild.4). Delete
  the operator pods. The new ones start without the old block.
- A refused AerolVM API call: check the admin credential Secret the operator
  uses.
- An invalid AerolCluster change: undo it. `kubectl describe aerolcluster`
  shows the reason.

## AerolVMServerMaintenanceTooLong

*Cluster mode.*

**What it means.** A server has been in maintenance mode for over an hour.
A server in maintenance runs no sandboxd, and the operator replaces no lost
server while any server is in maintenance.

**Check.**

- `kubectl get aerolnodes -o custom-columns=NAME:.metadata.name,MAINTENANCE:.metadata.annotations.aerolvm\.io/maintenance`
- Is someone still running a backup, restore or `recover-quorum` there?

**Fix.**

- When the work is done, remove the annotation:
  `kubectl annotate aerolnode <server> aerolvm.io/maintenance-`.

## AerolVMCRDsBehind

*Cluster mode.*

**What it means.** One of AerolVM's two CRDs on the cluster comes from an
older release than the operator, or names no release. The Kubernetes API
server drops the fields a CRD lacks, so the status fields this operator
writes and the CRD does not know are lost. Each CRD names its release in
the annotation `aerolvm.io/release`. Releases from the one with this alert
on write it. A CRD without it counts as the oldest.

With `cluster.operator.upgradeCRDs: true` (the default), the chart's
pre-upgrade hook updates the CRDs before the new operator starts. So this
fires when someone else applies the CRDs (`upgradeCRDs: false`, Argo CD)
and missed them for this release.

**Check.**

- Which release each CRD names:
  `kubectl get crd aerolclusters.aerolvm.io aerolnodes.aerolvm.io -o custom-columns=NAME:.metadata.name,RELEASE:.metadata.annotations.aerolvm\.io/release`
- Which release the operator runs: the image tag of the operator pods.

**Fix.**

- Apply this release's CRDs, as in
  [If someone else manages your CRDs](https://microvm.aerol.ai/kubernetes/operations/#upgrade):
  `helm show crds oci://ghcr.io/aerol-ai/charts/aerolvm --version <version> | kubectl apply --server-side --force-conflicts -f -`.
  The operator reads them again within 10 minutes.

**The other way round.** The CRDs are cluster-wide, so another AerolVM
install in the same cluster may have newer ones. The chart's hook keeps a
CRD from a newer release: it writes a `CRDKept` Warning event about the
CRD and lets the upgrade go on. That is safe: an older operator never
writes the newer fields. The events are in the `default` namespace (the
only one Kubernetes takes an event about a CRD in), and last about an hour:
`kubectl get events -n default --field-selector reason=CRDKept`, or
`kubectl describe crd aerolnodes.aerolvm.io`.
The hook also marks the kept CRD, and the mark stays after the event is
gone: `aerolvm.io/kept-over` names the older chart's release (`none` when
its copy names none), and `aerolvm.io/kept-over-at` says when. Each keep
writes it again; a newer chart's hook leaves it. So it names the last keep:
`kubectl get crd aerolclusters.aerolvm.io aerolnodes.aerolvm.io -o custom-columns=NAME:.metadata.name,RELEASE:.metadata.annotations.aerolvm\.io/release,KEPT-OVER:.metadata.annotations.aerolvm\.io/kept-over,AT:.metadata.annotations.aerolvm\.io/kept-over-at`.
Once every install runs the CRDs' release, you can take the mark off:
`kubectl annotate crd aerolclusters.aerolvm.io aerolnodes.aerolvm.io aerolvm.io/kept-over- aerolvm.io/kept-over-at-`.

## AerolVMCellHasNoOperator

*Cluster mode, with one operator for all trial cells
(`--watch-all-namespaces`).*

**What it means.** The shared trial operator refuses this cell, and no
other operator was named for it. So nothing runs the cell. Its server
keeps running, but a server pod that ends is not made again, and the cell
gets no upgrade and no certificate renewal. The alert's `reason` says why:

- `NotATrial`: the cell is no longer a trial (or never was), and it does
  not carry the annotation `aerolvm.io/operator=namespaced`. Most often,
  someone took `trial` off before the hand-off in
  [Trial to paid](#trial-to-paid).
- `OtherNamespace`: the cell's `spec.gateways.gatewayRef.namespace` names
  another namespace. The shared operator runs many customers' cells, so
  it reads nothing for a cell outside the cell's own namespace.
- `NotATrialNamespace`: the cell's namespace does not carry
  `aerolvm.io/trial-cell=true`, and the cell is not handed off. The
  Kubernetes API server refuses the shared operator's writes in such a
  namespace, so it does not try them. The cell shows no `Refused`
  condition for this reason: that would be a write too.
- `NoSecretAccess`: the shared operator may not read Secrets in the
  cell's namespace. It holds Secret rights only where a RoleBinding gives
  it the trial Secrets ClusterRole, and this namespace has none. It
  writes nothing to the cell and looks again each minute.
- `NoTrialRelease`: the cell's namespace does not carry
  `aerolvm.io/trial-release`, the Helm release its cell is installed as.
  The operator takes the cell's pod templates and its servers' account
  from it, so it makes no pod. It writes nothing to the cell and looks
  again every 10 seconds.
- `NoPodTemplates`: the ConfigMap `<release>-pod-templates` is not in
  the cell's namespace, or it does not carry
  `app.kubernetes.io/instance=<release>`, for the release the namespace
  names. The operator makes no pod from templates that are not that
  release's. It writes nothing to the cell and looks again every 10
  seconds.

**Check.**

- The cell's condition:
  `kubectl get aerolcluster <name> -n <namespace> -o jsonpath='{.status.conditions[?(@.type=="Refused")]}'`.
- Whether an operator runs in the cell's namespace:
  `kubectl get deploy -n <namespace> -l app.kubernetes.io/component=operator`.

**Fix.**

- `NotATrial`: do the hand-off in [Trial to paid](#trial-to-paid), from
  step 1. If the cell's own operator already runs, step 1 is all that is
  left: the annotation. The alert clears once the annotation is on.
- `OtherNamespace`: set `gatewayRef.namespace` to the cell's own
  namespace, or leave it out.
- `NotATrialNamespace`: if the cell is a trial that the shared operator
  should run, label its namespace:
  `kubectl label namespace <namespace> aerolvm.io/trial-cell=true`. The
  operator runs the cell within seconds. If the cell is being handed off
  and the label came first, finish step 1 of
  [Trial to paid](#trial-to-paid): the annotation.
- `NoSecretAccess`: add the RoleBinding of step 2 in
  [One operator for all trial cells](#one-operator-for-all-trial-cells).
  The operator runs the cell within a minute.
- `NoTrialRelease`: label the namespace with the release its cell is
  installed as: `kubectl label namespace <namespace> aerolvm.io/trial-release=<cell release>`.
- `NoPodTemplates`: check the release the namespace names, and the
  ConfigMap: `kubectl get namespace <namespace> --show-labels`, then
  `kubectl get configmap <release>-pod-templates -n <namespace> --show-labels`.
  If the label names the wrong release, fix the label. If the ConfigMap
  is missing, install the cell as that release. If a ConfigMap of the
  name is there but is not that release's, delete it, then install the
  cell. The operator runs the cell within 10 seconds.

## AerolVMCellLimitsBehind

*A trial cell.*

**What it means.** For 10 minutes, a server has run older caps than the
operator wrote into the cell's limits file, or than another server of the
cell runs (that part fires even while the operator is down). A server
reads the file again within a minute or two of a change (see
[Change a trial's caps](#change-a-trials-caps)). So the server that is
behind did not get the file, or cannot use it. Until it does, the cell
may take more sandboxes or workers than the trial allows, or fewer.

**Check.**

- The server's log. It names the file and why it cannot use it, on each
  change: `kubectl logs <cluster>-server-0 -n <namespace> -c agent | grep "cell limits file"`.
- The file the operator wrote:
  `kubectl get configmap <cluster>-cell-limits -n <namespace> -o jsonpath='{.data.limits\.json}'`.
- The caps the server runs, and their generation, on its metrics:
  `aerolvm_cluster_cell_max_sandboxes`, `aerolvm_cluster_cell_max_workers`
  and `aerolvm_cluster_cell_limits_generation`. Generation 0: the server
  is set to read a file and finds none, so it runs the caps it started
  with.

**Fix.**

- The operator cannot write the file: the `AerolCluster`'s
  `CellLimitsInSync` condition says `FileNotWritten`, and its message
  says why. See
  [Change a trial's caps](#change-a-trials-caps).
- The file is wrong (the log says so): something other than the operator
  wrote it. At each pass the operator writes the file again when it does
  not hold the spec's caps. If it stays wrong, the operator is not
  running the cell: check its log, and
  [AerolVMCellHasNoOperator](#aerolvmcellhasnooperator).
- The server finds no file: check that the pod mounts the
  `cell-limits` volume, and that kubelet is healthy on its Kubernetes
  node. Deleting the server pod makes it again with the file; on a trial,
  new sandboxes get `503` for a few seconds, or longer if the pod moves
  to another node (its disk must detach and attach there first).

## AerolVMHeadroomLow

**What it means.** In one zone (or the whole install, when pods carry no
zone label), less than 15% of the workers' CPU or memory is free, for 10
minutes. 15% is the AerolCluster's default `headroomPercent`. New workers
are not arriving fast enough. When the room runs out, creates get 503 "no
room".

**Check.**

- `aerolvm top nodes`: free CPU and memory per worker.
- The "CPU reserved, by zone" panel on the AerolVM on Kubernetes dashboard.
- Is the operator adding workers? See
  [AerolVMNodePending](#aerolvmnodepending).

**Fix.**

- In cluster mode: raise the pool's `maxWorkers`, or let it use more machine
  types.
- In single mode: give the worker pod more CPU and memory
  (`worker.runtime.resources`), or move it to a bigger node.
- Your pools use another headroom target? Turn this alert off with
  `monitoring.prometheusRule.disabledAlerts` and copy it from
  `charts/aerolvm/monitoring/rules.yaml` with your number.

## AerolVMCreatesRefusedNoRoom

**What it means.** New sandboxes have been refused for lack of room for 10
minutes. Clients get 503 with Retry-After, and the SDKs retry.

**Check.**

- `aerolvm top nodes`: are all workers full, or only the ones a create can
  use (its zone, runtime or pool)?
- Is the operator adding workers? See
  [AerolVMNodePending](#aerolvmnodepending).

**Fix.**

- Add room, as for [AerolVMHeadroomLow](#aerolvmheadroomlow).
- Ask the teams with idle sandboxes to stop them. The "AerolVM usage per
  team" dashboard shows who reserves the most.

## AerolVMWorkerDiskHigh

**What it means.** A worker has used over 70% of the disk that holds images
and sandboxes. Below `worker.diskFloorRatio` free (20% by default), it
refuses new sandboxes with 503. Sandboxes already running keep writing past
that, up to their own disk size. If the disk is the machine's root disk (the
default `emptyDir`), kubelet evicts pods below its own line (10% free on
EKS), and the worker pod uses the most of it.

**Check.**

- `aerolvm top nodes` and the "Sandbox disk used, per worker" panel.
- Is one sandbox writing a lot? `aerolvm list` and each sandbox's disk use.

**Fix.**

- Delete sandboxes that are no longer needed.
- Put `worker.containerdVolume` on a bigger local disk.
- To cap each sandbox's disk, put the volume on XFS with project quotas
  (`prjquota`) and set `SB_CONTAINERD_DISK_QUOTA` in `worker.extraEnv`
  (see `worker.containerdVolume` in the chart's `values.yaml`).

## AerolVMDecommissionMovesFailing

*Cluster mode.*

**What it means.** While a worker is decommissioned, AerolVM moves each
`failover.policy=recreate` sandbox to another worker. Moves have failed
again and again for 15 minutes. A failed move is tried again, but if it
still fails at the deadline, the sandbox is stopped instead of moved.

**Check.**

- The servers' logs: each failed move names the sandbox and the reason.
- Do other workers have room? Can they pull the sandbox's image?

**Fix.**

- No room: add room (see [AerolVMHeadroomLow](#aerolvmheadroomlow)).
- An image that cannot be pulled: fix the registry or the image.

**Not counted by this alert.** Two kinds of confidential sandbox wait for
a worker with the right key instead of failing: a sandbox that only
workers with another KMS key could take, and a sandbox with a sealed env
that no worker's env key opens. Each pass says `not moved` for them and
looks again. They count as `not_moved`, not `failed`, so this alert stays
quiet. But at the deadline they still stop.

- During a decommission, watch
  `aerolvm_cluster_decommission_moves_total{key="not_moved"}` (the
  "Decommission moves" panel on the Kubernetes overview dashboard) and
  `aerolvm describe node <name>` for the sandboxes still on the node.
- If `not_moved` keeps growing pass after pass, give a worker the key
  those sandboxes need (the same `SB_CONFIDENTIAL_KMS_KEY_ARN`, or the env
  key their env was sealed to), or recreate them with their env sealed to
  the key the workers have.

## AerolVMCertSignerDenied

**What it means.** The servers refused a node's request to join, for a
reason that can mean someone else has a node's credentials: a join token
used twice (`token_used`), a node name already in use (`node_id_in_use`), a
key already in use or revoked (`key_in_use`, `key_revoked`), or a token for
another role (`role_mismatch`). Treat it as a security event until you know
why.

**Check.**

- The audit log names the caller's address and the token's ID for each
  refusal.
- Did the operator retry a join on its own (for example after a restart)?
  Its log shows each join it started.
- Who can read the join token Secrets in the worker namespace?

**Fix.**

- A known retry: nothing. If it happens often, open an issue.
- An unknown caller: find the pod or machine at that address, remove it, and
  tighten who can read Secrets in the worker namespace. Revoke the node's
  key if it may have leaked.

## AerolVMJoinTokenErrors

*Cluster mode.*

**What it means.** For over 10 minutes, the operator kept refusing new pods
their join tokens, or could not make them. A new pod shows the operator a
token Kubernetes made for it; the operator checks it with TokenReview, then
checks the pod is the AerolVM node it says and runs on the machine the token
names. A pod that fails a check gets no token. A token the servers could not
make (no Raft leader) counts too. New nodes wait in Joining, their `setup`
container failing.

**Check.**

- `kubectl describe aerolnode <name>`: the condition `IdentityDenied` says
  why the operator refused that node's pod.
- The operator's log: each refusal, with the caller and the reason. A
  refusal with no pod named means a token Kubernetes did not vouch for:
  something other than an AerolVM pod is asking.
- `aerolvm_operator_join_requests_total` by `result`: `issued`, `refused`
  or `retry`.

**Fix.**

- "the token names no machine": the cluster runs Kubernetes older than 1.30.
  Upgrade it.
- "wrong machine" or "another pod's": a pod is showing a token that is not
  its own. Treat it as a security event: find the pod by the caller address
  in the operator's log.
- "the servers made no join token": the servers have no leader. See
  [lost-quorum-recovery.md](lost-quorum-recovery.md).
- The pod cannot reach the operator: its `setup` log says "the operator did
  not answer". Check the operator pods and the NetworkPolicies on port 9443.

## AerolVMNodeCertificateFailing

*Cluster mode.*

**What it means.** A node's certificate has waited for the issuer for
over 10 minutes. In external-CA mode, the bank's issuer signs every node's
certificate through cert-manager, and the operator makes a node's pod only
once its certificate is ready. Running nodes keep working until their
certificates expire. New nodes cannot join.

**Check.**

- `kubectl describe aerolnode <name>`: the condition `CertificatePending`
  says what the node waits for.
- `kubectl describe certificate <name>-cert` in the node's namespace (the
  worker namespace for a worker): what does cert-manager say?
- `kubectl get certificaterequests -A`: is the request denied, or waiting?
- Is the issuer healthy? `kubectl describe clusterissuer <name>`.
- Does the issuer return its CA? The certificate's Secret needs `ca.crt`
  beside `tls.crt` and `tls.key`.

**Fix.**

- Fix the issuer or its approval policy. The operator retries by itself.

## AerolVMClusterCAExpiring

*Cluster mode.*

**What it means.** A pod trusts a CA certificate that expires within 30
days. It is the soonest-expiring certificate in the node's `ca.crt`. That
is the cluster's own CA (for a remote install, the control cell's), or
your issuer's CA in external-CA mode. Once it expires, nodes refuse each
other's certificates: links, joins and Raft fail. The CA AerolVM makes
itself lasts 10 years, so this alert is almost always about a CA someone
else issued.

**Check.**

- The alert says how long is left. A negative time has expired.
- In external-CA mode, read the bundle a node got from your issuer, and
  print each certificate's end date and name (the date comes first):

  ```bash
  kubectl -n <namespace> get secret <node>-cert -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
  openssl storeutl -noout -text -certs ca.crt | grep -E 'Not After|Subject:'
  ```

- Is it the root or an intermediate CA? Only its owner can renew it: your
  PKI team for your issuer, Aerol for a managed cell.

**Fix.**

- Replacing the cluster's CA on running nodes is not built yet. Until
  then:
  1. Tell the CA's owner now, with the date. Thirty days is the time to
     plan, not to wait.
  2. Do not edit `ca.crt` on running nodes, and do not point
     `cluster.externalCA.issuerRef` at an issuer with another CA. Each node
     reads `ca.crt` only when it starts. The first certificate in it also
     names the cluster (`cluster_id` in join answers).

## AerolVMRolloutFailed

**What it means.** An AerolVM upgrade stopped at its first failed node. It
starts no other node. The failed node runs its old version again.

**Check.**

- `aerolvm upgrade status` names the failed node and its error.
- In cluster mode, also see
  [AerolVMUpgradeStepFailing](#aerolvmupgradestepfailing).

**Fix.**

- The operator retries a failed rollout by itself: 1 minute after it
  fails, then 2, 4 and so on, up to 30 minutes between tries. This alert
  resolves at each retry. The `RolloutHeld` condition on the AerolCluster
  names the next try and its wait; `status.rolloutRetry.nextTry` says when
  it is due. If the rollout keeps failing,
  [SandboxdRolloutRetrying](#sandboxdrolloutretrying) fires.
- To hold it while you look: set `cluster.upgrade.retryFailed` to false,
  with `--version` set to the chart version you run now
  ([the helm line](cluster-upgrades.md#rollout-retrying)).
- Fix the cause. Then restart it at once with
  `kubectl -n <namespace> annotate aerolcluster <name> aerolvm.io/restart-rollout=<rollout id>`,
  or let the next retry run.
- Or put every node back: set `cluster.version` to the previous version.
  (`aerolvm upgrade apply` and `rollback` are refused here: the operator
  owns the version.)
- More detail: [cluster-upgrades.md](cluster-upgrades.md#rollout-retrying).

## SandboxdRolloutRetrying

**What it means.** The operator retried its failed rollout three times or
more, and the rollout still fails. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Rollout retrying](cluster-upgrades.md#rollout-retrying).

**Check.** `kubectl -n <namespace> describe aerolcluster <name>`: the
`RolloutHeld` condition and the `RolloutRetry` events. Then
`aerolvm upgrade status` for the failed node and its error.

**Fix.** Hold it with `cluster.upgrade.retryFailed: false`, or with
`aerolvm upgrade stop` while a retry runs. Either hold ends this alert
about 10 minutes after the running retry ends; a stop ends that retry at
once. With `retryFailed: false`, a retry that already runs goes on until
it fails or finishes. If no retry runs, the alert ends about 10 minutes
after the change. Fix the cause, then restart it with the
`aerolvm.io/restart-rollout` annotation, or set `cluster.version` back.
The runbook above has the steps, with the full `helm upgrade` line.

## AerolVMRolloutStuck

**What it means.** An upgrade has stayed in one state for over an hour. On
Kubernetes the operator changes each node's agent image in turn. A step
that never finishes, or a pause that nobody resumed, holds the upgrade
still.

**Check.**

- `aerolvm upgrade status`: the state and the node it waits for. On
  Kubernetes a node's turn shows as `upgrading` until its new pod reports
  the target version.
- `kubectl describe aerolnode <name>` for that node.

**Fix.**

- `paused`: check the first upgraded nodes, then `aerolvm upgrade resume`.
- `stopped`: someone ran `aerolvm upgrade stop`, and the operator never
  restarts it. Go on with
  `kubectl -n <namespace> annotate aerolcluster <name> aerolvm.io/restart-rollout=<rollout id>`
  (the `RolloutHeld` condition has the line), or set `cluster.version`
  back to roll back.
- A node that does not come back: see
  [AerolVMPodNotReady](#aerolvmpodnotready). Once it is back, restart the
  rollout with that annotation, or set `cluster.version` back.

## AerolVMUpgradeStepFailing

*Cluster mode.*

**What it means.** The operator could not finish an upgrade step on a node.
Usually the new agent image could not be pulled, or the node did not become
ready in time. The operator put the old image back, and the upgrade
stopped.

**Check.**

- `kubectl describe aerolnode <name>`: the events say which image and why.
- `aerolvm upgrade status`.

**Fix.**

- A pull error: see [AerolVMPodImagePullStuck](#aerolvmpodimagepullstuck).
- A node that did not get ready: read its agent log.
- The operator retries the failed rollout by itself (see
  [AerolVMRolloutFailed](#aerolvmrolloutfailed)). To go on at once,
  restart it with the `aerolvm.io/restart-rollout` annotation. To roll
  back, set `cluster.version` back.

## AerolVMFinalizePending

**What it means.** An upgrade has waited over a day to be finalized. Either
it finished and is held (`--hold`) without a finalize, or a node that missed
its turn has waited a day, and finalize waits for it. Until then, the new
version's new features stay off, and rollback stays possible.

**Check.**

- `aerolvm upgrade status`: the state, and any node marked `skipped` or
  `manual`.

**Fix.**

- Happy with the new version: `aerolvm upgrade finalize`. After that there is
  no rollback.
- A skipped node: bring it back, or delete it with `aerolvm delete node
  <name>`.

## AerolVMUsageExporterStale

**What it means.** A worker's per-team usage counters have not moved for over
10 minutes. The per-team charge misses that worker while this lasts. The
counters only leave the worker when Prometheus reads them, so nothing is
lost once they move again, except the time they were stuck.

**Check.**

- The agent's log on that worker: look for `usage metrics:`. Each skipped
  sample says why.
- Is the worker's database healthy? A sample is skipped when the sandbox
  list cannot be read.

**Fix.**

- A database error: see [AerolVMPodNotReady](#aerolvmpodnotready).
- Still stuck with a healthy database: restart only the agent container.
  Its sandboxes keep running, and it starts new counters. Use step 2 of
  the [safe restart](#the-edge-stops-serving-tls-about-an-hour-after-a-refused-certificate),
  which signals only sandboxd:
  `kubectl -n <namespace> exec <pod> -c agent -- sh -c 'set -- $(pgrep -P 0 -x -f sandboxd); pgrep -a -P 0 -x -f sandboxd; [ $# = 1 ] || { echo "stop: $# processes match, not 1. Nothing was signalled."; exit 1; }; kill -TERM $1 && echo "sent SIGTERM to $1"'`.
  Never type a process number such as `kill 1`: in a pod with one process
  list, process 1 is the pod's pause process, and a signal to it ends
  every sandbox. Never delete the worker pod for this: that ends every
  sandbox on it.
- You do not want usage per team: set `worker.usageMetrics.enabled=false`.
  The counters and this alert go away.

## AerolVMSandboxEgressToClusterRanges

**What it means.** Sandboxes tried to reach the cluster's own addresses at
more than three times the usual rate (and at least 20 times in 15
minutes). Every try was blocked. The `key` label says which kind:

- `deny_floor`: addresses no sandbox may ever reach, such as the Kubernetes
  API server (`worker.egressDenyFloor`).
- `private`: private ranges and the cluster's pod, Service and node ranges
  (`worker.egressPrivateRanges`).

One sandbox scanning the network looks like this, so find out which
sandboxes they were. The count covers sandboxes whose traffic AerolVM's
egress gateway or the V8-isolate proxy handles. Other sandboxes are blocked
by the worker's firewall, which does not count.

**Check.**

- Each refusal is in the audit log with the sandbox's ID (kind `egress`,
  unless `SB_EGRESS_ATTRIBUTION_ENABLED=false`). Search it:
  `aerolvm audit search --since 1h --kind egress --export-dir <dir>`, or in
  your log store where the audit export lands.
- Which team owns those sandboxes? `aerolvm get <sandbox>`.

**Fix.**

- A sandbox that should reach an internal service: open that one range on
  purpose, with an egress profile in AerolVM and the same range in
  `networkPolicy.extraEgressCIDRs`.
- A sandbox that should not: stop it, and tell its owner.

## AerolVMEdgeDNSNotOnEdge

*Cluster mode.*

**What it means.** The cluster has an edge domain (`edge.domain`), and the
operator found that the domain, or a name under it, does not point at the
gateways' load balancer. It checks once a minute, for both records:
`<domain>` and `*.<domain>`. The API is `https://<domain>` and each sandbox
link is a name under it, so a wrong record breaks them. AerolVM never writes
these records: you do, or your ExternalDNS does. With `edge.records: aerol`,
Aerol's fleet manager writes them once it ships; until then, add them by
hand.

The operator asks its own DNS resolver: by default the operator pod's, or
the servers in `edge.dnsCheck.nameservers`. What that resolver sees can
differ from what clients see. The servers are asked in order, the next
only when one does not answer, and "no such name" is an answer: list only
servers that see the public zone. A private zone first hides it.

**Check.** The condition says what the resolver answered and what it
expected:
`kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.conditions[?(@.type=="EdgeDNS")].message}'`.
The load balancer's address is on the Service:
`kubectl -n <namespace> get svc <cluster>-gateway`. The alert's
`aerolcluster_namespace` and `aerolcluster` name the cluster.

**Fix.**

- `NoRecord`: add the two records at your DNS provider. Use a CNAME to the
  load balancer's name when it has one; at the zone's apex, use your
  provider's alias or flattened record.
- `WrongAddress` with an old address: the load balancer was made again
  (the Service was deleted, or its type changed). Point the records at the
  new address.
- `WrongAddress` with a proxy's address (such as Cloudflare's orange
  cloud): turn the proxy off for these two names. A proxy breaks SSH and
  raw TCP ports, and sends sandbox traffic through a third party.
- `WrongAddress` with an address that is right for your network (a
  private zone, a PrivateLink endpoint, a load balancer in front that
  passes TLS through): do not change the record. List the address, its
  CIDR or its host name in `edge.dnsCheck.alsoAccept`.
- `PrivateAnswer` (the check is Unknown): the resolver answered with a
  private address while the load balancer is public. This is most often a
  split-horizon zone. Point `edge.dnsCheck.nameservers` at a resolver that
  sees what clients see, or list the private addresses in
  `edge.dnsCheck.alsoAccept`.
- `EdgeNameNotFound` (the check is Unknown): the resolver could not find
  even the load balancer's own name. A DNS firewall or a resolver that
  only knows internal zones does this. Set `edge.dnsCheck.nameservers`, or
  turn the check off with `edge.dnsCheck.enabled: false`. The operator can
  tell this case only when the load balancer has a host name (as on AWS);
  with an IP address alone, the same resolver gives `NoRecord`.
- An IPv6-only cluster with DNS64: the check reads the IPv4 address inside
  a `64:ff9b::/96` address. A network-specific prefix goes in
  `edge.dnsCheck.nat64Prefixes`.
- ExternalDNS (`edge.records: externalDNS`): read its log. It needs the
  hostname annotation on the gateways' Service, and a zone it may write.

**After a fix.** A failed check runs again every 15 seconds, so the
condition turns `True` as soon as the resolver gets the new record. A
resolver that answered "no such name" keeps that answer for the zone's
negative-cache time: the last number of the zone's SOA record, often 5 to
60 minutes, and up to 3 hours at some providers. To skip the wait, list your
zone's own name servers first in `edge.dnsCheck.nameservers`, then a
resolver that answers for any zone. The zone's own servers cache nothing,
but they refuse names in other zones, such as the load balancer's, and
the check then asks the next server. Alone, they leave the check Unknown.

## AerolVMEdgeACMEDNSLoginNotHeld

*Cluster mode, remote cell, Aerol name.*

**What it means.** The certificate for the edge comes through acme-dns.
Its challenge record, `_acme-challenge.<domain>`, is a CNAME to an acme-dns
login's `fulldomain`. For 15 minutes, as the operator's DNS resolver sees
it, that CNAME has pointed at a login the operator does not hold: neither
the one in use (the login Secret) nor a new one from Aerol
(`<cluster>-edge-acme-dns-next`). Or it points nowhere. Or it points at the new
login, but the operator could not write that login into the login Secret,
so cert-manager still has the old one.

Two things follow. The next renewal of the certificate fails, since
cert-manager answers challenges with a login the CNAME does not lead to.
And whoever holds the login the CNAME leads to can get a certificate for
the domain.

Aerol moves the CNAME to a new login only after the operator says it holds
that login (see [A new login from Aerol](https://microvm.aerol.ai/kubernetes/dns-and-certificates/#a-new-login-from-aerol)).
So this alert means one of these:

- The cell's leader changed after the operator said so, and before the
  operator switched. The new leader does not have the new login. Aerol
  offers it again within minutes, the operator reads it again, and the
  alert clears. This is the common case.
- Someone else with the cell's enrollment credential told the cell that
  the new login was stored, before the operator read it. The cell keeps
  offering the login for 7 days, so the operator still reads it.
- Someone changed the record by hand.
- The operator could not switch to the new login the CNAME points at. An
  `ACMEDNSLoginRefused` event says why.

**Check.**

- The condition says where the CNAME points:
  `kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.conditions[?(@.type=="EdgeACMEDNS")].message}'`.
- The events say what the operator did with new logins:
  `kubectl -n <namespace> get events --field-selector involvedObject.name=<cluster> | grep ACMEDNSLogin`.
  `ACMEDNSLoginRefused` says why it took none.
- The `fulldomain` of the login in use:
  `kubectl -n <namespace> get secret <loginSecret> -o jsonpath='{.data.fulldomain}' | base64 -d`.
  The new one, if the operator holds one:
  `kubectl -n <namespace> get secret <cluster>-edge-acme-dns-next -o jsonpath='{.data.fulldomain}' | base64 -d`.

**Fix.**

- `ACMEDNSLoginRefused` with "the DNS check is off": turn
  `edge.dnsCheck.enabled` back on. The operator takes a new login only
  when it can see the CNAME move.
- `ACMEDNSLoginRefused` with "not this cell's": the login Secret was made
  by hand. The operator never overwrites it. Ask Aerol to point the CNAME
  back at the `fulldomain` in that Secret.
- `ACMEDNSLoginRefused` with "the write failed (reason ...)": the cluster
  refused to write the Secret, for example an admission policy. The event
  gives only the reason code, since the refusal's text can quote the
  password. Find the full answer in the API server's audit log, fix the
  cause, and the operator tries again on its next pass.
- No event, and the CNAME points at a `fulldomain` you do not know: tell
  Aerol now, with the `fulldomain`. Aerol checks who holds that login, and
  points the CNAME back at a login the operator holds.

**After a fix.** The operator checks the CNAME once a minute, and every 15
seconds after a failed check. When it points at a login the operator
holds, the series goes to 1 and the alert clears. cert-manager retries the
challenge on its own.

## AerolVMEdgeCertExpiring

**What it means.** A pod of the cluster serves a certificate for
`<domain>` and `*.<domain>` that expires within 14 days, or has expired.
When it expires, the API host and every sandbox link fail TLS. Each server
and worker pod reads, once a minute, the certificate its own edge serves
(a TLS handshake, not the file), so this is what clients get. The alert is
one per cluster, with the soonest expiry. Installs without Kubernetes have
the same check per instance: `SandboxdEdgeCertExpiring` in
`setup/prometheus/sandboxd-alerts.yml`.

**Check.** Which certificate? `kubectl -n <namespace> get certificate`. A
cert-manager certificate renews with 30 days left, so 14 days left means
renewals have failed for two weeks. Read why:
`kubectl -n <namespace> describe certificate <release>-edge`, then its
CertificateRequest, Order and Challenge. If the Secret holds a newer
certificate than the one served, see
[AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing).

**Fix.**

- An ACME DNS-01 challenge that fails: the issuer cannot write the
  `_acme-challenge.<domain>` TXT record. Check its DNS credentials, or, with
  `edge.acmeDNS`, the AerolCluster's `EdgeACMEDNS` condition and the CNAME
  from `_acme-challenge.<domain>` to the login's `fulldomain`.
- A CA rate limit: wait for it to clear, or add a second ACME CA as the
  issuer (`edge.acmeDNS.server` and `externalAccountBinding`).
- A certificate you brought (`edge.existingTLSSecret`): nothing in AerolVM
  renews it. Put the new one in the Secret; sandboxd reloads it within a
  minute.

## AerolVMEdgeCertReloadFailing

**What it means.** The edge certificate's Secret changed, and the edge
did not take the new one on at least one pod for 10 minutes. sandboxd tries
again once a minute. Until a reload works, the edge serves the certificate
before, so a renewal that looks done in cert-manager is not what clients
get. A pod that restarts loads the new files and may then fail to start
its edge.

Before each reload, the edge checks the new files the way Caddy loads
them. When Caddy would refuse them, sandboxd does not send the reload, and
its log says "the edge would refuse these certificate files". This matters
because a refused reload is what set off the edge's hang about an hour
later ([below](#the-edge-stops-serving-tls-about-an-hour-after-a-refused-certificate)).
An edge image from before this check has no check, so Caddy refuses the
reload itself.

The check guards only sandboxd's reload. Caddy reads the files again on
any change to the edge's config: a `tls` port exposure, the layer4 setup,
and on a node without proxy routing every sandbox route. Until the Secret
is fixed, those changes fail too, and their error says "the edge refused
this config change: Caddy loads its certificate files again on every
change, and they do not load".

A reload counts as done only once the edge serves the new certificate.
sandboxd and the edge read the Secret from two volumes, and the kubelet
updates each on its own. If sandboxd's copy changes first, the reload
loads the edge's old files. sandboxd then logs "caddy reloaded its
certificates, but the edge serves another one than the file", counts a
failure, and reloads again at the next check. One such line during a
renewal is normal. If the edge still serves the other certificate, the
next reloads come later each time: 2, 4, 8, then 15 minutes after the
miss, because each reload closes WebSocket and terminal sessions through
the edge 10 minutes later. In between, sandboxd logs "the edge still
serves another one than the file; waiting before the next reload" and
counts a failure each minute, so the alert fires as before. Lines that go
on mean the edge's copy of the Secret does not change. A reload whose
handshake fails (the edge lost its `:443` listener) is not sent again:
sandboxd looks again each minute, and the edge audit puts the listener
back.

**Check.** The pod's sandboxd log has the reason:
`kubectl -n <namespace> logs <pod> -c agent | grep -e "did not reload" -e "serves another one"`.
Most often `tls.key` does not match `tls.crt`: compare their public keys,
`openssl x509 -noout -pubkey -in tls.crt` and
`openssl pkey -pubout -in tls.key`.

**Fix.** Put a matching pair in the Secret. With cert-manager, delete the
Secret and it issues a new pair. The next check, within a minute, reloads
it, and the alert clears.

Fix it within the hour. A refused certificate can stop the edge from
serving TLS at all about an hour later, until its edge restarts: see
[the edge stops serving TLS about an hour after a refused certificate](#the-edge-stops-serving-tls-about-an-hour-after-a-refused-certificate).

## AerolVMEdgeCertWrongNames

**What it means.** A pod's edge serves a certificate that does not name
`<domain>`, or does not cover a name under it (`*.<domain>`). Clients fail
TLS on the names it lacks, though no expiry is near. The alert's value is
how many of the two names are missing.

**Check.** Read the names the edge serves:
`openssl s_client -connect <domain>:443 -servername <domain> </dev/null | openssl x509 -noout -ext subjectAltName`.
Then read the Secret's certificate the same way.

**Fix.** Issue a certificate for both names. With cert-manager, the chart
asks for both; check `edge.domain`. A certificate you brought
(`edge.existingTLSSecret`) must name `<domain>` and `*.<domain>`.

## AerolVMEdgeTLSDown

**What it means.** For 10 minutes, every TLS handshake a pod's sandboxd
made with its own edge failed. sandboxd makes one a minute, for
`<domain>`, through the edge's `:443` listener, as clients connect. When
that fails, the API host and sandbox
links fail through that pod too. While it lasts, the pod's
`aerolvm_edge_cert_not_after_unix` and `aerolvm_edge_cert_names_missing`
read 0, "not known", so the other certificate alerts stay quiet.

Every pod with an edge has this check: in cluster mode each gateway and
each worker, and without gateways the one AerolVM pod. The alert names
the pod. It fires once per pod, so a fault on many pods sends many
alerts: group them by `alertname` in Alertmanager.

An edge that restarted alone has lost its `:443` listener and the sandbox
routes, which sandboxd installs. sandboxd checks for them once a minute
and puts them back (its log: `edge audit: the edge's Caddy lost what
sandboxd installed`), so that alone does not last 10 minutes. If the log
says `edge audit failed`, the reason follows it.

**Check.**

- Is it the wedge below? The edge's log has a panic and a reload that
  timed out:
  `kubectl -n <namespace> logs <pod> -c edge | grep -E 'tls.cache.maintenance.*panic|10s timeout'`.
  Most often [AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing)
  fired about an hour before.
- If not: is the edge container running and ready?
  `kubectl -n <namespace> get pod <pod>`, then
  `kubectl -n <namespace> logs <pod> -c edge` for why it stopped.
- sandboxd's error, each minute:
  `kubectl -n <namespace> logs <pod> -c agent | grep "cannot read the certificate the edge serves"`.
  "context deadline exceeded" is an edge that takes the connection and
  never answers (the wedge). "connection refused" is an edge that is not
  listening.

**Fix.** For the wedge, see below. For an edge container that does not
start, its log says why; most often its certificate pair is refused, see
[AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing).

### The edge stops serving TLS about an hour after a refused certificate

**Symptom.** Every TLS handshake to the edge hangs: the connection opens,
and the handshake never finishes. It starts up to an hour after the edge
refused a certificate (a `tls.key` that does not match `tls.crt`), on
every pod that refused it. In cluster mode the gateways and the workers
load the same Secret, so that is often all of them at once. The pods stay
Running and Ready. Putting a good certificate in the Secret does not end
it.

**Cause.** A lock wedge in upstream Caddy and certmagic. When Caddy
refuses a certificate, its certificate cache is left pointing at the
half-loaded config. certmagic's OCSP check, once an hour, then panics in
that config while it holds the cache's lock, and the lock is never
released. The next reload waits for ever, and every handshake waits behind
it. Details and the upstream code are in
[#1958](https://github.com/aerol-ai/microvm/issues/1958).

Two changes guard against it. An edge image built with
`caddymod/patches` has the bug fixed
([edge-certificate-reload.md](edge-certificate-reload.md) shows how to
check a Caddy binary). And sandboxd now asks the edge to check a changed
pair before it sends the reload, so its reload never sends a pair Caddy
would refuse ([AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing)).
Other changes to the edge's config still make Caddy read the files, and
Caddy still refuses those while the pair is bad. With the patched Caddy
that no longer hangs the edge.
An older edge image has neither, so the steps below are still for it.

**Fix.** First correct the Secret: a matching `tls.crt` and `tls.key`
(with cert-manager, delete the Secret and it issues a new pair). Restart
an edge only after the Secret is right: an edge that starts with a
refused pair does not start. Then restart each edge the alert names. How
depends on the pod.

**A gateway pod** (cluster mode) holds no sandboxes. Restart the gateways:

```
kubectl -n <namespace> delete pod -l app.kubernetes.io/component=gateway,aerolvm.io/cluster=<cluster>
```

The operator makes new gateway pods, which load the corrected Secret,
within about two minutes.

**A pod with sandboxes**: a worker in cluster mode, or the one AerolVM pod
without gateways. Do not delete it: that ends every sandbox on it. Restart
only its edge, then only its sandboxd. Each step signals one process, the
container's own Caddy or sandboxd, and nothing inside a sandbox.

```
ns=<the pod's namespace>     # workers run in the workers' namespace
pod=<the pod the alert names>
image=$(kubectl -n $ns get pod $pod -o jsonpath='{.spec.containers[?(@.name=="agent")].image}')

# 1. Make the wedged Caddy quit. Kubernetes starts the edge container again.
dbg=quit-caddy-$(date +%s)
kubectl -n $ns debug $pod --target=edge --image=$image --profile=general --container=$dbg -- sh -c 'set -- $(pgrep -P 0 -x caddy); pgrep -a -P 0 -x caddy; [ $# = 1 ] || { echo "stop: $# processes match, not 1. Nothing was signalled."; exit 1; }; kill -QUIT $1 && echo "sent SIGQUIT to $1"'
for i in $(seq 30); do kubectl -n $ns logs -f $pod -c $dbg 2>/dev/null && break; sleep 1; done

# 2. Once the edge container is ready again, restart sandboxd.
kubectl -n $ns exec $pod -c agent -- sh -c 'set -- $(pgrep -P 0 -x -f sandboxd); pgrep -a -P 0 -x -f sandboxd; [ $# = 1 ] || { echo "stop: $# processes match, not 1. Nothing was signalled."; exit 1; }; kill -TERM $1 && echo "sent SIGTERM to $1"'
```

Each command first lists the processes it matched. It sends its signal
only when exactly one process matches; otherwise it prints `stop:` and
sends nothing. Then do not go on to the next step, and do not signal a
process by hand. Step 1 finds no `caddy` while the edge container is
restarting: wait until `kubectl -n $ns get pod $pod` shows it ready, then
look again.

Why each step:

1. A wedged Caddy does not stop on SIGTERM or on its admin API's `/stop`:
   both wait for the lock the wedge holds. SIGQUIT makes it quit at once.
   The edge image has no shell, so the command runs in a debug container
   that shares the edge's processes. It uses the pod's own sandboxd image,
   which is already on the node. The last line prints the debug
   container's output once it has started. You need
   permission to patch `pods/ephemeralcontainers`, which many incident
   roles lack: then ask a cluster admin to run this step. There is no
   other way today to restart only the edge. The finished debug container
   stays listed in the pod until the pod is replaced.
2. The new Caddy starts with only its base config: no `:443` listener and
   no sandbox routes. sandboxd checks for them once a minute and puts them
   back ([#1967](https://github.com/aerol-ai/microvm/issues/1967)); its
   log then has `edge audit: the edge's Caddy lost what sandboxd
   installed`. An older sandboxd, whose metrics have no
   `aerolvm_edge_config_repairs_total`, puts them back only when it
   starts: sandbox links through this pod stay down until step 2. Step 2
   also makes sandboxd reload the corrected certificate at once. A
   sandboxd restart is the same event as an agent upgrade: sandboxes keep
   running. You need permission to create `pods/exec`.

Which process matches:

- `-x caddy` takes a process named exactly `caddy`; `-x -f sandboxd`
  takes one whose whole command line is `sandboxd`. That leaves out the
  egress container's `sandboxd egress-gateway`.
- `-P 0` takes only a process whose parent is outside the pod: the first
  process of a container. This matters when the pod's containers share one
  process list. The chart does that with WASM, V8, Firecracker or external
  storage on, in privilege mode `single`. The list then also holds every
  process in the pod's container sandboxes, and a customer's program can
  be called `caddy` or `sandboxd`. A sandbox's processes have a parent
  inside the pod, so `-P 0` leaves them out.
- Never type a process number into a signal command. In a pod with one
  process list, process 1 is the pod's pause process, and a signal to it
  restarts the whole pod and ends every sandbox.

**Check** that a sandbox link on that pod answers, and that its sandboxd
log has `caddy reloaded its certificates`.

## AerolVMEdgeCertReadFailing

**What it means.** At least 3 of a pod's once-a-minute TLS handshakes with
its own edge failed in the last 15 minutes. The edge is in the same pod
and answers every handshake when it is well, so clients get the same
failures. If every handshake fails for 10 minutes,
[AerolVMEdgeTLSDown](#aerolvmedgetlsdown) follows.

**Check.** The pod's sandboxd log has each error:
`kubectl -n <namespace> logs <pod> -c agent | grep "cannot read the certificate the edge serves"`.
"context deadline exceeded" is an edge that is slow or wedged.
"connection refused" is an edge that restarted or is not listening:
`kubectl -n <namespace> describe pod <pod>`.

**Fix.** A wedged edge: the fix in
[the edge stops serving TLS about an hour after a refused certificate](#the-edge-stops-serving-tls-about-an-hour-after-a-refused-certificate).
An edge that restarts: its log (`-c edge`) says why.

## AerolVMCellUnreachable

**What it means.** This install runs gateways and workers for a control
cell in another cluster (`cluster.orchestrator.remote`). No gateway has held a
link to that cell for over 5 minutes. The `cell` label names the cell.

While the link is down:

- Sandboxes keep running on their workers. Sandboxes with
  `failover.policy=recreate` pause until the link is back, as on any
  worker that loses the cluster's leader.
- Calls on running sandboxes without `failover.policy=recreate`, like
  exec and file calls, keep working. Each gateway sends them to the
  worker its copy of the cell's placements names, and the worker answers
  from its own records (404 for a sandbox deleted just before the cut).
- Calls that need the cell answer 503 with code `orchestrator_unreachable`
  and a `Retry-After` header: creates, deletes, other changes, calls on
  a sandbox with `failover.policy=recreate`, and calls on a sandbox the
  gateway's copy does not hold yet. Nothing ran in the cell, so a client
  can send the call again.
- Gateways stay ready. A gateway is ready once it has reached the cell
  and loaded its placements since it started; losing the cell after that
  does not take it out of the load balancer, so clients get the 503 with
  `Retry-After` instead of a closed port.
- API tokens keep working up to `SB_IDENTITY_MAX_STALE` into the cut (6
  hours by default in this mode). A token revoked during the cut stops
  working within about 30 seconds of the link coming back.
- A gateway that restarts during the cut stays not ready until the link
  is back: it has nothing to route from yet. Do not restart gateways to
  "fix" a cut.

**Check.**

- `GET /health` on a gateway: `cluster_link.state` is `down`. For how
  long and on which pods, graph `aerolvm_cluster_cell_link_up` (on
  `/v1/metrics`, which needs `metrics.read`).
- The gateway's log: look for `cluster link: session to orchestrator
  ended` and `cluster link: dial orchestrator failed`. The error on the
  dial line says whether the connection or the TLS handshake failed.
- From a gateway pod, can it reach each `host:port` in
  `cluster.orchestrator.remote.endpoints` (port 443 for a cell made with
  this chart's `controlOnly`)? A firewall, proxy or DNS change on your
  side is the usual cause.
- Is the cell itself up? Ask its operator (for a managed cell, Aerol).

**Fix.**

- Restore the outbound path to the link addresses. Gateways dial again on
  their own; the alert clears within a minute of the first session.
- The cell moved to new addresses: update `cluster.orchestrator.remote.endpoints`.
  Running gateways pick up the change without a restart.
- Want tokens to stop sooner in a long cut? Set `SB_IDENTITY_MAX_STALE`
  lower on the gateways and workers. Calls with API tokens then answer 503
  once that time has passed.

## AerolVMGatewayCellLinkDown

**What it means.** One gateway (the `pod` label) has had no link to the
control cell (the `cell` label) for over 5 minutes, while another gateway
of the same install still has one. So the cell is up and the path from
the other gateways works; the fault is on this pod or its node.

The gateway has already taken itself out of the load balancer: about 10
seconds (`SB_READY_LEADER_GRACE`, never less than 10 s for this rule)
after it lost the link while another
gateway kept its link, its `GET /ready` started to fail. Gateways learn
which of them hold the link over gossip. So new connections go to the
other gateways. A connection a client already holds to this pod (HTTP
keep-alive) stays on it until it closes, and its calls that need the cell
get 503 `orchestrator_unreachable` until then. During an upgrade the pod
can stay ready instead: when it runs an older build, or when every
gateway that still has the link runs one (an older build does not report
its link). Then every client whose connection lands on it gets that 503
on calls that need the cell, while the same calls work through the other
gateways. Either way, this alert is about a pod that stays broken.

**Check.**

- `GET /health` on that pod: `cluster_link.state` is `down`; on the
  others it is `up`.
- `GET /ready` on that pod fails with `this gateway lost its control
  cell link`.
- The pod's log: look for `cluster link: dial orchestrator failed`. The
  error says whether the connection or the TLS handshake failed.
- What is different about this pod: its node (a firewall or route on that
  node only), its network policy, or a DNS answer that pod got.

**Fix.**

- Delete the pod. Its replacement stays out of the load balancer until it
  reaches the cell and loads its placements, so clients go to the healthy
  gateways in the meantime. If the new pod lands on the same node and
  stays not ready, the fault is the node: cordon it and delete the pod
  again.
- If every gateway loses its link, this alert stops and
  [AerolVMCellUnreachable](#aerolvmcellunreachable) fires instead.

## SandboxdCellLinkDown

The per-node version of the two alerts above, in
`setup/prometheus/sandboxd-alerts.yml`, for a Prometheus that does not
use the chart's rules. It fires on each gateway or worker whose link to
its control cell (the `key` label) has been down for 5 minutes. A gateway
counts the link as up while it holds a session to the cell and knows its
leader; a worker, while the leader answered within `SB_READY_LEADER_GRACE`.
When it fires on every node of the install, follow
[AerolVMCellUnreachable](#aerolvmcellunreachable). When it fires on one
gateway only, follow
[AerolVMGatewayCellLinkDown](#aerolvmgatewaycelllinkdown). When it fires
on workers only, their gateways are the place to look: a worker reaches
the cell through them.

## SandboxdCutoffTombstoneFilterFilling

*Cut-off creates. The window opens only in a cell with a cut-off grant
(set by Aerol's fleet manager), when a gateway that holds a share is cut
off from the cell. Without a grant this alert never fires.*

**What it means.** While the cell's cut-off window is open, every
sandbox delete is written down, so a copy of that sandbox made while the
link was cut does not come back when its gateway reconnects. The first
250,000 deletes are kept exactly. The rest go into a fixed-size filter
(8 MiB). The filter never grows, so the longer the window stays open,
the more ids it matches by mistake. This alert fires when 1 in 100 ids
the cell never deleted would match. Each such match holds one cut-off
copy for an admin instead of letting it register. Nothing is lost: the
copy keeps its disk. But the admin has more copies to look at.

The value is the same on every server of the cell, so you get one alert
per cell.

**What to do.**

1. Run `aerolvm create-control`. Its `cut-off shares` line says how many
   shares are out, how many expired with their spend unknown, and how
   many cut-off creates are not settled yet. Its `cut-off window` line
   says how many deletes the window holds.
2. The window closes, and the filter empties, only when nothing is
   unsettled and no spend is unknown, and the leader has heard from the
   gateways and workers that were cut off. So bring back the link of each
   gateway and worker that was cut off (see
   [AerolVMGatewayCellLinkDown](#aerolvmgatewaycelllinkdown) and
   [SandboxdCellLinkDown](#sandboxdcelllinkdown)). Their cut-off creates
   then register, and the counts go down.
3. If every link is back and the window stays open, keep the
   `aerolvm create-control` output for the incident. Each copy the
   filter held by mistake still waits for an admin, with its disk.

## AerolVMSubCAExpiresSoon

*BYOC with an external CA (`cluster.orchestrator.remote` or
`cluster.orchestrator.controlOnly`, with `cluster.externalCA`).*

**What it means.** The customer's root signed a CA for the orchestrator
(the sub-CA). The orchestrator's CA issuer signs every server certificate
with it. It has 30 days or less left. When it runs out, every node refuses
the servers' certificates, and the gateways and workers lose the cell.

The renewal keeps the same key, so the role pins and the cluster ID do not
change. It goes like this:

1. 60 days before the end, the control-only cell's operator asks the cell
   to renew. It sends a request (a CSR) on the sub-CA's key, with the same
   name, path length and key usages.
2. The customer's operator (on the remote cell) reads it. First it checks
   that the sub-CA being renewed is one your root signed: it must chain to
   the root in the `ca.crt` of your own nodes' certificate Secrets, never
   to anything the cell sends. Then it checks that the key is on
   `rolePins.orchestrator`. With
   `cluster.orchestrator.remote.subCAIssuerRef` set, it makes one
   CertificateRequest for that issuer. Your approver, such as
   approver-policy, or a person must approve it. Otherwise a person
   signs: the request waits in the Secret `<cluster>-sub-ca-renewal`.
3. It checks the new certificate against the old one before it hands it
   in: the same key and name, still a CA that may sign, signed by your
   root, valid now, no name limits, a path length no looser, no key
   usage or extended key usage the old one lacks, and a later end date.
4. The cell's operator checks it again and puts it in its CA Issuer's
   Secret, in place of the first certificate of `tls.crt`. The key and
   the rest of the chain stay.

The alert fires on whichever side the operator sees the date. On the
cell, it reads the copy each server sends (in its certificate Secret) and
the Issuer's Secret, and shows the earlier date, so the alert fires even
when the operator cannot renew (a ClusterIssuer, for one). On the
customer's side, it shows once a renewal is open and its current
certificate chains to your root.

**Check.** The AerolCluster's events say where it stands:
`kubectl -n <namespace> get events --field-selector involvedObject.name=<cluster>`.
The alert's `aerolcluster_namespace` and `aerolcluster` name the cluster.

| Event | Where | What it means |
|---|---|---|
| `SubCARenewalRequested`, then `SubCARenewalWaits` | cell | The cell asked; the customer's side has not handed in a certificate yet. Look at the customer's side. |
| `SubCARenewalWaits` naming a CertificateRequest | customer | Your approver has not approved it yet. |
| `SubCARenewalWaits` naming `ca.crt` | customer | No node certificate Secret of this cluster holds `ca.crt` yet, so the operator cannot check the cell's certificate against your root. It signs nothing until one does. |
| `SubCARenewalNeedsSigning` | customer | A person must sign. The event says why: no `subCAIssuerRef`, the request was denied or failed, or the issuer's certificate is wider than the old one. |
| `SubCARenewalRefused` | either | A check failed. The event names it. Nothing was handed in or installed. On the customer's side, "does not chain to your root" means the cell sent, as the certificate to renew, one your root did not sign: find out why before anyone signs by hand. |
| `SubCARenewalByHand` | cell | The operator cannot renew this cell's CA: the node issuer is a ClusterIssuer (its Secret is in cert-manager's namespace), or not a CA issuer. Or the open renewal cannot be installed over the certificate now in the CA Secret (another key, name or CA, or narrower limits), and a server of the cell is on a version that cannot replace it: upgrade the servers. |
| `SubCARenewalSigned`, then `SubCARenewed` | customer, then cell | Done. The alert clears within the hour. |
| `SubCARenewalOvertaken` | cell | A newer certificate was already in the CA Secret (someone renewed it by hand), so the operator closed the renewal without installing it. Nothing to do. |
| `SubCARenewalMoved` | cell | The open renewal cannot be installed over the certificate now in the CA Secret: someone put in one on another key, under another name, from another CA, or with narrower limits. (One made by hand on the same key that ends sooner moves nothing: the renewal is installed over it.) Nothing to do: within 60 days of the new certificate's end, the operator asks again and the cell replaces the old renewal (`SubCARenewalRequested`). |

**Fix.**

- **An approval.** Approve the CertificateRequest the event names, or let
  your approver-policy approve it:
  `cmctl approve -n <namespace> <name>`.
- **A person signs.** The Secret `<cluster>-sub-ca-renewal` holds the
  request (`csr.pem`) and the certificate it replaces (`current.pem`).
  Have your root sign `csr.pem` as a CA certificate for at most a year,
  with the same name, path length, key usages and extended key usages as
  `current.pem`, and no name limits: a node certificate does not verify
  under a CA with any name limit. Check first that `current.pem` is one your
  root signed: the operator does, and a `SubCARenewalRefused` event says
  so if not. Put the
  signed PEM certificate in the same Secret, under the key `signed.pem`.
  The operator checks it and hands it in at its next pass. If a check
  fails, a `SubCARenewalRefused` event says which; put a fixed one there.
- **A path length.** cert-manager's CA issuer cannot set a path length on
  a CA it signs. A sub-CA with path length 0 renewed through it comes back
  with none, which is wider, so the operator does not use it and a person
  signs instead. If you choose to use a sub-CA with no path length, it
  can sign a CA below it, and the role pins still hold: a node checks
  every CA in a peer's chain against the lists, so a CA below the
  orchestrator's sub-CA can sign servers only, never a gateway or a
  worker. A root with a path length of 1 or less stops any CA below the
  sub-CA.
- **On the cell, `SubCARenewalByHand`.** Renew the sub-CA by hand: put the
  new certificate in the CA Secret's `tls.crt`, on the same key. To have
  the operator do it next year, use a namespaced cert-manager CA Issuer in
  the cell's namespace.

A sandbox does not notice. A server sends its certificate with the copy
of the sub-CA that signed it, and the nodes check that copy too. So once
the new certificate is in the Issuer's Secret, the operator asks
cert-manager to sign each server's certificate again, on the same key (a
`SubCANodeCertsReissued` event names them). Before the old copy runs out,
check that each server's certificate Secret holds the new one; to move one
by hand: `cmctl renew -n <namespace> <server>-cert`.

## AerolVMCellRootRenewSoon

*BYOC with an external CA (`cluster.orchestrator.remote` or
`cluster.orchestrator.controlOnly`, with `cluster.externalCA`).*

**What it means.** The customer's root, the CA both sides trust, has less
than 2 years left. On the cell, the series is the copy in its CA issuer's
`ca.crt`. On the customer's side, it is the newest copy its own Secrets
hold. When the root runs out, every node refuses its peers.

A root renewed **on the same key** keeps the cell's ID and the role pins.
Only its dates change. The copies then move on their own:

1. **The customer renews the root.** For a root `aerolvm k8s root renew`
   made, run it again (see the managed cell docs). For your own CA, renew
   the root with the same key, name and limits.
2. **The customer's operator** reads the newest copy from its own Secrets
   (never from the cell). It has cert-manager issue each node certificate
   again, the gateways' and the workers' (in the worker namespace), at
   most 20 at a time, and moves the CA copy pod-mode sandboxes trust.
3. **The cell.** Two years before its copy ends, the cell asks for one
   sub-CA renewal. The customer's operator signs it once it has a newer
   root, and hands the root in with it. The cell checks the root and
   proves it works with its servers' own certificates, then moves its
   issuer's `ca.crt`, and its servers are issued again.
4. **Each running node and sandbox** reads `ca.crt` again and takes the
   renewed copy, with no restart. It takes only a copy on the same key,
   with the same name and the same limits.
   **Except pod-mode sandboxes started before the upgrade that brought
   this renewal.** They run an older `toolboxd`, which never reads the
   root again. Restart each one (stop and start it, or make it again)
   before the old copy's end date. Nothing counts them yet (issue #2840):
   `aerolvm_kubepod_toolbox_version_mismatch_total` counts only pods a
   worker takes over, not ones that kept running. To find them, list the
   sandbox pods, oldest first, in the sandbox namespace
   (`podMode.sandboxNamespace`, by default `aerolvm-sandboxes`):
   `kubectl -n aerolvm-sandboxes get pods -l app.kubernetes.io/name=aerolvm,app.kubernetes.io/component=sandbox --sort-by=.metadata.creationTimestamp -o jsonpath='{range .items[*]}{.metadata.creationTimestamp}{"\t"}{.metadata.name}{"\t"}{.metadata.annotations.aerolvm\.io/sandbox-id}{"\n"}{end}'`.
   Each line is when the pod was made, its name, and its sandbox's ID. A
   pod made before the upgrade (`helm -n <namespace> history <release>`)
   runs the older `toolboxd`. A warm-pool pod shows no sandbox ID, even
   once a sandbox took it: that sandbox's container ID is the pod's name.

**Check.** The AerolCluster's events say where it stands:
`kubectl -n <namespace> get events --field-selector involvedObject.name=<cluster>`.

| Event | Where | What it means and what to do |
|---|---|---|
| `RootRenewSoon` | customer | The newest copy has less than 2 years left. Renew the root. |
| `SubCARenewalHeld` | customer | The cell asked for the renewed root, and there is none yet. Renew the root; the renewal is then signed. When the message names a root the cell refused, your newest copy is that one, and it is not handed in again: renew the root again (a new copy is handed in), or give it to Aerol by hand (below). |
| `SubCARenewalPaused` | cell | The cell installed a sub-CA renewal less than 30 days ago, so it opens none for the root alone yet (the brake). The message says when the next one opens. Nothing to do, unless the root ends before then: then give it by hand (below). |
| `RootNotSelfSigned` | customer | Your root is not self-signed (for one, an intermediate under your own root). Its copies are still followed and warned about, but the cell takes a renewed copy only by hand: when you renew it, give it to Aerol (below). |
| `TrustAnchorDropped` | either | The API server dropped `status.trustAnchor` or `status.anchorNotAfter` (the message names it): the AerolCluster CRD is older than the operator. The record is in the events only, and a fleet that reads the field sees no end date. Bring the CRDs up to the operator's release. |
| `RootKeyChanged` | customer | A Secret holds a root with your root's name on **another key**. That is another cell, not a renewal: nothing moves. Renew the root on its own key. |
| `RootReissueBehind` | either | Node certificates still carry the old copy an hour after cert-manager was asked to issue them again. cert-manager copies `ca.crt` from its issuer's CA Secret, so that Secret is behind: issue its CA again under the renewed root. They are asked again once a day. |
| `RootRefusedByCell` | customer | The cell did not take the root handed in. It is not sent again. Give it to Aerol by hand (below), or renew the root again. |
| `TrustAnchorRefused` | cell | The cell refused a root: it is not a copy on the same key, or the servers' chains do not verify under it (for one, narrower limits). The sub-CA renewal still goes in, with the old root. |
| `TrustAnchorUnknown` | cell | The CA issuer's Secret has no `ca.crt`, so the cell cannot see the root's end and asks for no renewal of it. Put the root in its `ca.crt`. |
| `TrustAnchorMoved` | either | A copy moved: the record is in `status.trustAnchor`. |

**Who sees which date.** The cell's end is in
`aerolvm_cell_anchor_not_after_seconds`, and in the AerolCluster's
`status.anchorNotAfter` too, for a fleet that lists the AerolClusters and
scrapes no operator:
`kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.anchorNotAfter}'`.
The operator writes that field only when the end changes. A CRD older than
the operator drops it, and the condition `TrustAnchorStored` says so: bring
the CRDs up to the operator's release. The customer's end,
`aerolvm_cell_root_not_after_seconds`, is for the customer's own
monitoring: it is in the customer's cluster, and only the customer scrapes
it.

`aerolvm_cluster_mtls_ca_reloads_total` counts the nodes' reloads of
`ca.crt`. A node that refuses a copy keeps the old one and counts a reload
failure (`aerolvm_cluster_mtls_reload_failures_total`). A copy with other
limits needs a restart of that node.

**Give the cell a root by hand** (the cell's API is down, the date was
missed, or the root is not self-signed). An Aerol operator puts the
customer's renewed root, as PEM, in key `anchor.pem` of the cell's Secret
`<cluster>-sub-ca-issue`. The cell's operator checks that it is a renewal
of the copy it has (the same key, name and key id, no wider, a later end),
proves it, and moves its issuer's `ca.crt`. The record names the Secret
and who wrote the key.

## AerolVMEnrollmentCredentialRenewalLate

*BYOC remote cells (`cluster.orchestrator.remote`).*

**What it means.** A remote cell's operator calls the control cell with
its enrollment credential. That is an API token in the Secret
`cluster.orchestrator.remote.enrollmentSecret`, or in
`<cluster>-enrollment` once an enrollment token was traded for it. The
credential ends. The operator renews it by itself once two thirds of its
life have gone:

1. It asks the control cell for the credential's successor. A retry gets
   the same successor, so a crash or a failed write costs nothing.
2. It writes the successor under the key `token`, and keeps each Secret's
   other keys. With `enrollmentSecret`, it writes it first in a Secret of
   its own, `<cluster>-credential`, then in your Secret too. With a traded
   token, it writes it in `<cluster>-enrollment`.
3. It uses the successor from its next pass. That first call makes the
   control cell revoke the old credential.

It takes the credential's times from the control cell, never from its own
clock. This alert fires when the renewal is more than an hour overdue: the
renewal is failing. An operator that restarts over and over still fires
it, because the alert reads the last 30 minutes, not only the last value.

**Check.** The AerolCluster's `EnrollmentCredential` condition says why:
`kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.conditions[?(@.type=="EnrollmentCredential")]}'`.
The alert's `aerolcluster_namespace` and `aerolcluster` name the cluster.
The condition and the events name the credential by its id (`tok_...`)
only, never the token.

| Reason | What it means | Fix |
|---|---|---|
| `RenewalRefused` | The control plane refused the renewal (`credential_renewal_refused`), or the credential is not one that may renew (`enrollment_credential_only`). The message has the code. The operator asks again at most once an hour. | Ask Aerol: the account may be closed or suspended. |
| `RenewalFailing` | The call or the Secret write failed. The message has the error and the time of the next try (it waits 1 minute after a failure, doubling up to an hour). | Fix what the error names: the control cell out of reach, or the operator not allowed to write the Secret. |
| `RenewalFailing`, "the credential Secret changed during the renewal" | Someone wrote another credential in the Secret, or in `<cluster>-credential`, while the renewal ran. The operator does not write over a credential it did not write. At its next pass it uses the new one. | Nothing, if the new credential is the one you want. |
| `RenewalFailing`, "is not the operator's" | A Secret named `<cluster>-credential` exists, and the AerolCluster does not own it. The operator keeps its copy of the credential there. | Rename or delete that Secret. The operator makes its own at the next renewal. |
| `Refused` | The control cell no longer takes the credential. | See [AerolVMEnrollmentCredentialExpiring](#aerolvmenrollmentcredentialexpiring). |
| `CannotRenew` (status Unknown) | The control cell does not say when the credential was made (it is older than this operator), so the operator cannot renew it. Only the page fires for it. | Upgrade the control cell, or ask Aerol for a new credential before this one ends. |

Events on the AerolCluster: `EnrollmentCredentialRenewed`,
`EnrollmentCredentialRenewalFailed`, `EnrollmentCredentialRenewalRefused`
and `EnrollmentCredentialRefused`, each sent once for each state. With
`enrollmentSecret` there are four more, also sent once:

- `EnrollmentCredentialSecretBehind` (Normal): your Secret holds an old
  credential, one the operator has renewed since, or one the control cell
  refuses. The operator uses the current one, from `<cluster>-credential`.
  See the GitOps note below.
- `EnrollmentCredentialAdopted` (Normal): your Secret holds a new
  credential, and the control cell takes it, so a person put it there.
  The operator copies it to `<cluster>-credential` and uses it from its
  next pass. Before that it checks the credential with one call: a
  credential the control cell refuses is never used. It checks a refused
  one again after 1 minute, then 2, 4 and so on, up to once an hour.
- `EnrollmentCredentialRejected` (Warning): your Secret holds a credential
  the control cell takes, but not as an enrollment credential that ends,
  such as an admin or read-only token. The event names its kind and role,
  never the token. The operator keeps the current credential, from
  `<cluster>-credential`. Put an enrollment credential in your Secret, and
  keep other tokens out of git.
- `EnrollmentCredentialMirrorFailed` (Warning): the renewal wrote the
  successor in `<cluster>-credential`, but not in your Secret. The event
  has the error. The operator goes on from `<cluster>-credential`. Fix the
  error if you want your Secret to hold the current credential.

**GitOps.** A tool such as Argo CD, Flux or External Secrets may manage
the Secret that `enrollmentSecret` names. After each renewal it puts back
the credential that git holds, which no longer works. That is safe: the
operator keeps the current credential in `<cluster>-credential` and uses
that one. The Secret belongs to the AerolCluster, so it goes when the
AerolCluster goes: back it up with your other Secrets, again after each
renewal. **Do not delete `<cluster>-credential`.** Without it,
the operator reads your Secret again, and the old credential there is
refused. To give the cell a new credential, put it in your Secret (or in
git): the operator takes it once the control cell does. An old credential
the tool puts back is refused there, so the operator never takes it, however
many renewals ago it was replaced.

## AerolVMEnrollmentCredentialExpiring

*BYOC remote cells (`cluster.orchestrator.remote`).*

**What it means.** The remote cell's enrollment credential ends within 7
days, or the control cell already refused it. (Then the operator shows the
time of the refusal as the credential's end.) Once the credential ends,
the operator can no longer call the control cell: no upgrades, no
certificate renewals and no new nodes, and every reconcile fails. A
credential with a life under 21 days does not page while its renewal is
still ahead. A refusal pages about 20 minutes after it starts: the alert
waits until the last 15 minutes hold only the refusal, then 5 minutes more.
The operator reads a refused credential again after 1 minute (then 2, 4, 8
and 10), so a refusal that clears does not page.

**Check.** The `EnrollmentCredential` condition, as in
[AerolVMEnrollmentCredentialRenewalLate](#aerolvmenrollmentcredentialrenewallate).

**Fix.**

- **`RenewalRefused` or `RenewalFailing`.** Fix the cause as above. The
  operator renews at its next try.
- **`Refused`, or the credential has ended.** The control cell revoked
  the credential, it ended, or another holder of a copy used its
  successor first. Ask Aerol for a new enrollment credential. Put it in
  the Secret the condition names, under the key `token`:
  `kubectl -n <namespace> create secret generic <secret> --from-literal=token=<credential> --dry-run=client -o yaml | kubectl apply -f -`.
  If the Secret has other keys (`<cluster>-enrollment` can hold
  `ca.crt`), use `kubectl edit` instead and change `token` only. The
  operator reads it at its next pass, and the condition goes back to
  `Valid`. With `enrollmentSecret`, the operator first checks it with the
  control cell, then copies it to `<cluster>-credential` (an
  `EnrollmentCredentialAdopted` event) and uses it from its next pass.

## AerolVMBackupFailing

*Cells with scheduled backups (`spec.backup`, `cluster.backup`).*

**What it means.** The newest run of the cell's backup CronJob
(`<cluster>-backup`) stored nothing, and no run has stored a backup in
the 30 minutes since. A failed run aborts its upload, so it stores no
object. If the abort fails too, or the run is killed, its parts stay in
the bucket until the lifecycle rule for unfinished uploads ends them.
They are never a backup. The older backups are still there.

**Check.**

- `kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.backup.lastFailure}'`
  gives the run's Job and why it failed. The `BackupFailed` event says the same.
- `kubectl -n <namespace> logs job/<job>` gives the run's own log, while
  the CronJob keeps the Job (its last 3 failures).

**Fix.** By the message:

- **`no EKS Pod Identity credentials`.** The ServiceAccount
  (`spec.backup.serviceAccount`, `aerolvm-backup` by default) has no Pod
  Identity association in this namespace, or the pod has static AWS keys.
  Ask the hosting side to add the association. The job takes no other
  credentials.
- **`AccessDenied` on `start the upload`.** The writer role does not
  allow this cell's prefix (`cells/<namespace>/`), or the KMS key in
  `spec.backup.kmsKeyID` is not the region's backup key. Check both with
  the hosting side.
- **`no server sent a backup`.** Server 0's answer follows. The job backs
  up server 0 only: a new cell starts from its backup alone. `409` means
  a backup was already running there. `503` means Raft asked to wait, or
  the server is not ready. `401` or `403` means neither the operator's
  token nor the admin token was taken. A connection error means server 0
  is down or in maintenance mode. The next run tries again.
- **`the archive's SHA-256 is`, or `got N of the archive's M bytes`.**
  The archive changed or was cut on its way. The upload was aborted. If
  it happens again, look at the network between the job and the servers.
- **`the object is not there to check`.** S3's answer to the end of the
  upload was lost, so the job looked for the backup, and could not read
  it. With `AccessDenied`, the writer role lacks `s3:GetObject` or
  `s3:GetObjectAttributes` on `cells/<namespace>/*`: ask the hosting
  side. Otherwise the next run tries again.
- **`the run wrote no result`.** `backup-push` writes a result on every
  exit, so the run either never reached its end or is not `backup-push`.
  The brackets say how the container ended. `OOMKilled`, or exit code
  137 with no reason, means it was killed: look for a lost node or an
  eviction in `kubectl -n <namespace> get events`. Otherwise the job's
  image is the cell's target version. An image from before online backup
  has no `backup-push`, and starts the daemon instead. The message ends
  with its log. Upgrade the cell. A run that found servers with no backup
  route is not a failure: see `BackupNotSupported` in
  [AerolVMBackupStale](#aerolvmbackupstale).

## AerolVMBackupStale

*Cells with scheduled backups (`spec.backup`, `cluster.backup`).*

**What it means.** No backup of the cell was stored in the last 2 hours.
The clock starts at the newest stored backup. Before the first one, it
starts when the schedule began or was held. A restore now would lose
every record made since the newest backup.

**Check.** The `BackupStored` condition:
`kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.status.conditions[?(@.type=="BackupStored")]}'`.

**Fix.** By the condition's reason:

- **`Failed`.** Runs fail. See
  [AerolVMBackupFailing](#aerolvmbackupfailing).
- **`BackupNotSupported`.** The servers the message names answered 404 or
  405 to the backup route. They run a release without online backup. Finish the
  upgrade of the servers. The next run then stores a backup. The
  `aerolvm_operator_backup_not_supported` metric is 1 meanwhile, and
  AerolVMBackupFailing stays quiet.
- **`Held`.** The operator makes no CronJob. A remote cell gets none:
  back up its servers in their own cell. Recipients the servers would
  refuse (`spec.backup.recipients`), or a `<cluster>-backup-recipients`
  ConfigMap that is not the cell's, hold it too; the message says which.
- **`NameTaken`.** Another CronJob named `<cluster>-backup` exists in the
  namespace. Rename or delete it.
- **`NoRunYet`, or `Stored` with an old time.** The CronJob does not
  start runs. Check `spec.backup.suspend` and
  `kubectl -n <namespace> get cronjob <cluster>-backup`. A run that cannot
  start within 5 minutes of its time is skipped.

## AerolVMBackupCustomerKeyMissing

*Cells with encrypted backups (`spec.backup.recipients`).*

**What it means.** For an hour, the cell's backups have been encrypted
only for the operator's AWS KMS key: `spec.backup.recipients` names no age
key. Backups are still encrypted, never plain, but the customer cannot open
them without the operator.

**Check.** The `BackupCustomerKey` condition, and the recipients:
`kubectl -n <namespace> get aerolcluster <cluster> -o jsonpath='{.spec.backup.recipients}'`.

**Fix.** Add the customer's post-quantum age public key (`age1pq1...`,
from `age-keygen` 1.4 or later) as a recipient, next to the KMS key. The
operator writes it to the `<cluster>-backup-recipients` ConfigMap, and the
servers use it at their next backup, within about a minute. Old backups
keep the keys they were made with.

**Also.** A Warning event `BackupRecipientsRewritten` and the counter
`aerolvm_operator_backup_recipients_rewrites_total` mean someone edited or deleted that
ConfigMap: the operator wrote it back from the spec at once. While it was
gone, every online backup failed (the scheduled Job's and `aerolvm
backup`'s): a server with the file never backs up plain online. Find
who changed it
(the API server's audit log). The backup job compares what each server used
with the spec, so a backup encrypted for the edited keys is never stored.

## SandboxdEdgeCertExpiring

The per-instance version of
[AerolVMEdgeCertExpiring](#aerolvmedgecertexpiring), in
`setup/prometheus/sandboxd-alerts.yml`, for installs without Kubernetes.
The alert's `instance` is the sandboxd whose edge serves the certificate.
Follow that entry.

## SandboxdEdgeCertReloadFailing

The per-instance version of
[AerolVMEdgeCertReloadFailing](#aerolvmedgecertreloadfailing), in
`setup/prometheus/sandboxd-alerts.yml`. Read that sandboxd's log
(`journalctl -u sandboxd | grep "did not reload"`), then follow that entry.

## SandboxdEdgeCertWrongNames

The per-instance version of
[AerolVMEdgeCertWrongNames](#aerolvmedgecertwrongnames), in
`setup/prometheus/sandboxd-alerts.yml`. Follow that entry.

## SandboxdEdgeTLSDown

The per-instance version of [AerolVMEdgeTLSDown](#aerolvmedgetlsdown),
in `setup/prometheus/sandboxd-alerts.yml`. Read Caddy's log
(`journalctl -u caddy | grep -E 'tls.cache.maintenance.*panic|10s timeout'`)
and follow that entry. To restart the edge after the certificate is
right: `systemctl restart caddy`. A wedged Caddy does not stop when asked,
so systemd kills it when the unit's stop timeout ends. Then
`systemctl restart sandboxd`: the new Caddy has only its base config.
sandboxd puts its routes back within a minute on its own, but the restart
also reloads the corrected certificate at once, and an older sandboxd
(no `aerolvm_edge_config_repairs_total` in its metrics) puts them back
only when it starts. Sandboxes keep running through both.

## SandboxdEdgeCertReadFailing

The per-instance version of
[AerolVMEdgeCertReadFailing](#aerolvmedgecertreadfailing), in
`setup/prometheus/sandboxd-alerts.yml`. Read that sandboxd's log
(`journalctl -u sandboxd | grep "cannot read the certificate the edge serves"`),
then follow that entry.

## SandboxdRootHelperRefusal

**What it means.** A worker in privilege mode `split` asked its root
helper for something, and the helper refused. This alert is the same rule
as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and
its runbook: [Root helper refusal](secrets-and-audit.md#root-helper-refusal-sandboxdroothelperrefusal).
It never fires in privilege mode `single`, which has no root helper.

**Check.** The alert's `instance` is the worker pod's address. Find the
pod from it: `kubectl get pods -A -o wide | grep <address without the port>`.
Then follow the runbook above.

## SandboxdAuditEgressRecordsLost

**What it means.** A worker pod could not read a WASM sandbox's placement
to check its egress audit records. The WASM worker that sent them has no
spill folder, so it dropped those records. A worker with a spill folder
keeps them, and sandboxd adds them to the log later. On Kubernetes, WASM
workers have a spill folder in both privilege modes. In `split`, the
`spill-root` init container makes the spill root before the pod's other
containers start, and the `runtime` container mounts it
([#2273](https://github.com/aerol-ai/microvm/issues/2273)).
This alert is the same rule as in `setup/prometheus/sandboxd-alerts.yml`,
so it keeps that name and its runbook:
[Egress records lost](secrets-and-audit.md#egress-records-lost-sandboxdauditegressrecordslost).

**Check.** The alert's `instance` is the worker pod's address. Find the
pod from it: `kubectl get pods -A -o wide | grep <address without the port>`.
Then check that pod's link to the cell, and follow the runbook above.

## SandboxdAuditWasmSpillCut

**What it means.** A worker pod removed WASM workers' audit spill files
unread, one gap marker each. The spill folders are in the pod's `state`
volume, beside the database. All of them share one cap,
`SB_AUDIT_WASM_SPILL_MAX_BYTES` (1 GiB by default), and each worker's
file has its own cap of 4 MiB
([#2336](https://github.com/aerol-ai/microvm/issues/2336)). This alert is
the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps
that name and its runbook:
[WASM spill over the total cap](secrets-and-audit.md#wasm-spill-over-the-total-cap-sandboxdauditwasmspillcut).

**Check.** The alert's `instance` is the worker pod's address. Find the
pod from it: `kubectl get pods -A -o wide | grep <address without the port>`.
Its log names each folder and sandbox it cut. To raise the cap, set
`worker.extraEnv.SB_AUDIT_WASM_SPILL_MAX_BYTES`, only if the `state`
volume has room.

## SandboxdAuditWasmWorkerQuarantined

**What it means.** A worker pod found a WASM worker's audit spill folder
that no worker keeping the rules writes, and stopped that worker. Its
sandbox fails closed until it is started again. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[WASM worker stopped for its spill folder](secrets-and-audit.md#wasm-worker-stopped-for-its-spill-folder-sandboxdauditwasmworkerquarantined).

**Check.** Find the pod as above. Its log line
`a WASM worker broke the spill rules` names the folder and the sandbox.
Keep the pod's logs before you start or destroy that sandbox.

## SandboxdAuditFsyncSlow

**What it means.** A pod's audit disk is slow: over 1% of its audit fsyncs
took more than 100 ms, for 10 minutes. The audit log is in the pod's
`state` volume, beside the database. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Slow audit disk](secrets-and-audit.md#slow-audit-disk-sandboxdauditfsyncslow).

**Check.** Find the pod from the alert's `instance`:
`kubectl get pods -A -o wide | grep <address without the port>`. Then
check the volume behind its `state` claim: its storage class, its IOPS
and throughput limits, and what else writes to it.

## SandboxdAuditMoveHandoffUnpinned

**What it means.** A worker pod moved sandboxes with their audit records,
and its witness did not pin some of the moves' handoffs. The records
moved, but once that pod is gone a verifier cannot prove they came from
it. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Handoffs not pinned](secrets-and-audit.md#handoffs-not-pinned-sandboxdauditmovehandoffunpinned).

**Check.** Find the pod as above. Its log line `a moving sandbox's audit
handoff was not pinned` names each sandbox and the reason.

## SandboxdAuditMoveImportUnwitnessed

**What it means.** A worker pod took in moved sandboxes with their audit
records, and its witness stored no head on the record right before some
of them. The moves went on. Once retention cuts the moves' oldest
records, a verifier reports them as not proven. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Imports without a witnessed head](secrets-and-audit.md#imports-without-a-witnessed-head-sandboxdauditmoveimportunwitnessed).

**Check.** Find the pod as above. Its log line `no witnessed head names
the record before them` names each sandbox and the reason.

## SandboxdDataRingRewrapNeeded

**What it means.** A gateway or worker of a remote cell starts its data
ring from the operator's Secret, and that file is wrapped under a key
version that is not the key store's current one. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook: [Data ring rewrap needed](secrets-and-audit.md#data-ring-rewrap-needed).

**Check.** Read `status.dataRing.rewrap` on the AerolCluster. Raise
`spec.orchestrator.remote.dataRing.rewrapGeneration` if no rewrap ran
since the key store's last rotate.

## SandboxdDataRingCopyRefused

**What it means.** A gateway or worker refused the data ring file in the
operator's Secret: another ring, or a wrapping its key store identity
cannot open. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Data ring copy refused](secrets-and-audit.md#data-ring-copy-refused).

**Check.** Read the `DataRing` condition on the AerolCluster, then the
pod's log for the line that names the file and the key.

## SandboxdKeyRevoked

**What it means.** Your key store says the key that wraps the data ring
is gone: disabled, scheduled for deletion or deleted. The gateway or
worker stopped its sealed work. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Key revoked](secrets-and-audit.md#key-revoked). A remote
install's gateways and workers keep the data ring wrapped by your key
store, so this is how they show a key you turned off. The control cell
does not hold that ring and keeps working.

**Check.** The alert's `instance` is the pod's address. Find the pod from
it: `kubectl get pods -A -o wide | grep <address without the port>`.
`GET /health` on it shows `"key_custody": "revoked"`. Then follow the
runbook above.

## SandboxdGatewaySignerNotReady

**What it means.** A remote cell's gateway has not signed sandbox tokens
for 10 minutes: it cannot read or write the `<cluster name>-gateway-signer`
Secret, or the cell has not said which keys it published. This alert is
the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps
that name and its runbook:
[Gateway signer not ready](secrets-and-audit.md#gateway-signer-not-ready).

**Check.** Read `gateway_signer` in the gateway's `/health`, then
`kubectl auth can-i get secret/<cluster name>-gateway-signer` as the
gateway signer's service account.

## SandboxdGatewaySignerReset

**What it means.** A gateway found the signer Secret wiped or older than
the keys the cell published, and wrote new keys; tokens signed before stop
working. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Gateway signer reset](secrets-and-audit.md#gateway-signer-reset).

**Check.** Read the API server's audit log for writes to the Secret by
anyone but the gateway signer's service account.

## SandboxdGatewaySignerResetPending

**What it means.** A gateway pod of a remote cell holds a signer Secret
that was put back from an older backup, and nobody has chosen what happens
to the API tokens made after the backup. Those tokens still work, and
API token creates get 503 `reset_pending` until the approval key is
rotated or the reset acknowledged. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook:
[Gateway signer reset pending](secrets-and-audit.md#gateway-signer-reset-pending).

**Check.** Run `sandboxd gateway-signer approval-key` in a gateway pod
(container `agent`): it prints the pending reset's generation.

## SandboxdGatewayKeysRefused

**What it means.** A gateway or worker refused signed key entries or a
revoked-token list that no gateway root it pins signed, two keys under one
key id, or dropped revocations from a full list. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Gateway keys refused](secrets-and-audit.md#gateway-keys-refused).

**Check.** Compare the node's mounted root,
`/etc/aerolvm/gateway-root/roots` in its `agent` container, with the
ConfigMap `<cluster.name>-gateway-root` in the gateways' namespace.

## SandboxdGatewayRootChanged

**What it means.** A signer gateway found a root ConfigMap
(`<cluster.name>-gateway-root`) that held something other than the root in
its signer Secret: the Secret lost its root, or someone else wrote the
ConfigMap. Either the gateway wrote it back, or it could not, and
`aerolvm_gateway_roots{key="foreign"}` stays above 0 while the ConfigMap
stands. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Gateway root changed](secrets-and-audit.md#gateway-root-changed).

**Check.** Read the gateways' log for `gateway root:`, and the API
server's audit log for writes to the ConfigMap in the gateways' and the
workers' namespaces.

## SandboxdGatewayRootPublishDenied

**What it means.** For 10 minutes the API server has refused a signer
gateway's publish of its root to a root ConfigMap
(`<cluster.name>-gateway-root`): the gateways' service account may no
longer read it, or update it when it needs a write. Nodes keep the root
they mount, but the gateways no longer check that ConfigMap. This alert is
the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps
that name and its runbook:
[Gateway root publish denied](secrets-and-audit.md#gateway-root-publish-denied).

**Check.** In the gateways' namespace and the workers', run
`kubectl -n <namespace> auth can-i get configmap/<cluster.name>-gateway-root --as system:serviceaccount:<release namespace>:<cluster.name>-gateway`,
and the same with `update`. Both must say `yes`.

## SandboxdGatewayRootMissing

**What it means.** A gateway or worker of a remote cell has had no gateway
root for 10 minutes, so it takes no gateway key and gateway-signed tokens
fail on it. A new install has no root for only a few minutes, so it does
not page. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Gateway root missing](secrets-and-audit.md#gateway-root-missing).

**Check.** `kubectl -n <namespace> get configmap <cluster.name>-gateway-root -o yaml`
in the node's namespace: it must list one `ed25519:` line.

## SandboxdIdentityIssuerBucketHeals

**What it means.** A gateway found the cloud-identity issuer's documents
in their S3 bucket (`cloudIdentity.issuerBucket`) changed or gone, and
wrote them back, more than 3 times in an hour. A key change explains at
most one. Something else may write the bucket, and whoever writes the
JWKS there can make AWS trust a key of their own. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Identity issuer bucket heals](secrets-and-audit.md#identity-issuer-bucket-heals).

**Check.** `kubectl -n <namespace> logs <pod> -c agent | grep "identity issuer"`
on the gateway the alert names: the line names the document. Then find
the writer in CloudTrail.

## SandboxdIdentityAutoPromoteHeld

**What it means.** A gateway has waited 15 minutes to make its next
cloud identity key active, because the JWKS in the S3 issuer bucket
(`cloudIdentity.issuerBucket`) does not list that key yet. The old key
still signs. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook:
[Identity auto-promote held](secrets-and-audit.md#identity-auto-promote-held).

**Check.** `kubectl -n <namespace> logs <pod> -c agent | grep "identity issuer"`
on the gateway the alert names: it says why the gateways cannot write the
bucket.

## SandboxdTokenRecordRefused

**What it means.** A gateway or worker of a remote cell refused API token
records the cell served: no gateway signed them as they stand, or they
were signed for another cell. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Token record refused](secrets-and-audit.md#token-record-refused).

**Check.** Read the pod's log for "refused an API token record": each line
names the token id and the reason.

## SandboxdTokenRecordsUnchecked

**What it means.** A gateway or worker of a remote cell has kept refusing
API token records it could not check for five minutes: it has read no
approval key, or no signed revoked-token list, from the gateways since it
started, or its mount of the gateway root ConfigMap holds no root yet. It
fails closed, so API tokens get 503 on that pod, with Retry-After. This
is an outage of the gateways' key feed, not a security incident. A new
cell's short burst before the kubelet refreshes the mount does not page.
This alert is the same rule as in `setup/prometheus/sandboxd-alerts.yml`,
so it keeps that name and its runbook:
[Token records unchecked](secrets-and-audit.md#token-records-unchecked).

**Check.** Check that a gateway pod's signer is ready
(`SandboxdGatewaySignerNotReady`) and that the pod reaches the gateway pods.

## SandboxdTokenRecordGateNotReady

**What it means.** A gateway or worker of a remote cell pins the gateways'
root, but for 10 minutes it has held no live approval key, or no signed
revoked-token list, from the gateways' key feed. API tokens get 503 on
that pod, whether or not anyone calls: this alert reads the gate's own
gauge, `aerolvm_token_record_gate`, so it does not wait for refusals to
count. This is an outage of the key feed, not a security incident. This
alert is the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it
keeps that name and its runbook:
[Token record gate not ready](secrets-and-audit.md#token-record-gate-not-ready).

**Check.** As for `SandboxdTokenRecordsUnchecked`: a gateway pod's signer
must be ready, and the pod must reach the gateways over the cluster
network.

## SandboxdSandboxTokensUnchecked

**What it means.** A gateway or worker of a remote cell has kept answering
sandbox tokens with 503 for five minutes, because it holds no live gateway
key to check them with: its mount of the gateway root ConfigMap holds no
root yet, or the gateways' key feed does not reach it. Callers retry; the
node never answers a token it could not check with 401. This is an outage
of the gateways' key feed, not a security incident. A new cell's short
burst before the kubelet refreshes the mount does not page. This alert is
the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps
that name and its runbook:
[Sandbox tokens unchecked](secrets-and-audit.md#sandbox-tokens-unchecked).

**Check.** Check that a gateway pod's signer is ready
(`SandboxdGatewaySignerNotReady`) and that the pod reaches the gateway pods.

## SandboxdIdentityApprovalRefused

**What it means.** A gateway or worker pod of a remote cell refused an
identity file a source served: the customer's gateways did not approve it
as it stands, or it would take the pod back to an older version. The pod
keeps the identity file it uses, so sign-in works as before. This alert is
the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps
that name and its runbook:
[Identity approval refused](secrets-and-audit.md#identity-approval-refused).

**Check.** Read the pod's log for "refused an identity file" and its
reason. Unless the runbook's known causes apply, tell Aerol support.

## SandboxdIdentityWaiting

**What it means.** A gateway or worker pod of a remote cell has waited 10
minutes after it started to learn which identity file the customer
approved. Until then sign-in through an identity provider gets 503 on that
pod; API tokens and the operator token still work. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Identity waiting](secrets-and-audit.md#identity-waiting).

**Check.** Read `last_error` in the pod's "waiting for the first answer"
log line. Check the cell link (`SandboxdCellLinkDown`) and that a gateway
pod's signer is ready (`SandboxdGatewaySignerNotReady`).
A worker pod that logs "used approved version before it restarted" keeps
that version in a floor file next to its database, and waits for a gateway
that holds it: see step 4 of
[Identity waiting](secrets-and-audit.md#identity-waiting).

## SandboxdIdentityApprovalUnpublished

**What it means.** A gateway pod of a remote cell holds an identity-file
approval the cell has not taken for about 20 minutes. The gateways send
it again every pass. Pods keep the file they use; a pod that restarts
meanwhile waits for the approved one. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook:
[Identity approval unpublished](secrets-and-audit.md#identity-approval-unpublished).

**Check.** Check the cell link (`SandboxdCellLinkDown`), then read the
gateway pod's "has not taken the gateways' approved identity file yet"
log line for the version and the error.

## SandboxdIdentityFloorReset

**What it means.** The operator of a gateway or worker pod of a remote
cell reset the pod's identity floor with `sandboxd identity-floor reset`.
The floor keeps a pod from taking an older identity file, and the reset
weakens it on purpose, after a restore of the signer Secret or the cell.
It pages on every reset, and on a reset whose signer Secret write did
not finish (key `failed`): that one may have landed, so run
`sandboxd identity-floor show` in the pod to see. This alert is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Identity floor reset](secrets-and-audit.md#identity-floor-reset).

**Check.** The alert's `pod` is the node. Find the change ticket of the
restore: the pod's log line "the operator reset this node's identity
floor" names it, and so does the pod's `identity_approval` audit record
(reason `floor:reset`, or `failed:floor reset`). If no one you know
planned it, treat it as a security incident: see the runbook.

## SandboxdIdentityFloorFileErrors

**What it means.** A worker pod of a remote cell failed on its identity
floor file, `identity-approved-floor.json` on its state volume (the
folder of `SB_DB_PATH`). Key `write`: it could not write the file, or
wrote it but could not sync its folder. Key `read`: it cannot read the
file. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook:
[Identity floor file errors](secrets-and-audit.md#identity-floor-file-errors).

**Check.** The alert's `pod` is the worker. Check its state volume: is
it full or read-only, or does the node log I/O errors? Once the disk
works, the pod syncs the folder again on its next pass and logs "the
file is durable". No restart is needed.

## SandboxdIdentityHelmChangeRefused

**What it means.** A gateway pod of a remote cell read a changed Helm
identity file (`identity.file.content`, or the ConfigMap named in
`identity.file.existingConfigMap`) and did not sign it: it
holds a hidden character, does not parse, or is too large (the `key`
label). The edit has not taken effect; pods keep the version they use.
This alert is the same rule as in `setup/prometheus/sandboxd-alerts.yml`,
so it keeps that name and its runbook:
[Identity Helm change refused](secrets-and-audit.md#identity-helm-change-refused).

**Check.** Read the gateway pod's "the Helm identity file changed but is
not signed" log line for the reason, then fix the file and apply it
(`helm upgrade`, or edit your own ConfigMap).

## SandboxdGatewayTokenCreateLimit

**What it means.** A gateway pod of a remote cell refused API token
creates with 503 `token_create_limit`: the gateways' lists of revoked
tokens and of live tokens they made are full. Tokens already made and
revokes still work, and creates start again as listed tokens expire. This
alert is the same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it
keeps that name and its runbook:
[Gateway token create limit](secrets-and-audit.md#gateway-token-create-limit).

**Check.** Read `aerolvm_gateway_token_creates_refused_total` on the
gateway pods (`create_limit`: the gateways' lists; `cell_limit`: the
cell's count of live tokens), and ask the customer how many tokens their
jobs make and revoke.

## SandboxdGatewayRevokedListFull

**What it means.** A gateway pod of a remote cell revoked API tokens it
could not list: the gateways' revoked list is full. The tokens' records
were removed from the cell, so they stop working, but they are not on the
list that every gateway and worker checks. Callers got 503
`revoked_list_full`. This alert is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook:
[Gateway revoked list full](secrets-and-audit.md#gateway-revoked-list-full).

**Check.** Read `aerolvm_gateway_token_revokes_refused_total{key="list_full"}`
on the gateway pods, and the `kubectl` audit log for changes to the
gateways' signer Secret.

## SandboxdClusterBrakeHeld

**What it means.** The leader is holding the failover of nodes it may not
call dead. This alert and the six below are the same rules as in
`setup/prometheus/sandboxd-alerts.yml`, so they keep those names and their
runbook: [Mass-death brake](cluster-brake.md#sandboxdclusterbrakeheld).
They only fire in a cell with remote workers, or with
`SB_CLUSTER_BRAKE=true`.

**Check.** The alert's `aerolvm_cluster` is the cell. Run `aerolvm brake`
against it, then follow the runbook above.

## SandboxdClusterNodeUnheardTooLong

A node has been unheard for more than 15 minutes. See
[the runbook](cluster-brake.md#sandboxdclusternodeunheardtoolong).

## SandboxdClusterGatewayVeto

A gateway names a worker alive whose own link has been down for 10
minutes. See [the runbook](cluster-brake.md#sandboxdclustergatewayveto).

## SandboxdClusterLivenessViewsDisagree

See [the runbook](cluster-brake.md#sandboxdclusterlivenessviewsdisagree).

## SandboxdClusterLivenessReportsRefused

See [the runbook](cluster-brake.md#sandboxdclusterlivenessreportsrefused).

## SandboxdClusterGraceBelowWorkerLease

See [the runbook](cluster-brake.md#sandboxdclustergracebelowworkerlease).

## SandboxdClusterLinkServersMissing

See [the runbook](cluster-brake.md#sandboxdclusterlinkserversmissing).

## SandboxdClockSkew

**What it means.** A pod's clock has been more than 5 seconds from the
Prometheus server's clock for 2 minutes. On a BYOC cell's server this
matters for fleet tickets: their replay fence holds while the servers'
clocks are within 10 seconds of each other. It is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Clock skew](byoc-fleet-tickets.md#clock-skew-sandboxdclockskew).

**Check.** A pod reads its node's clock, so fix the time source on the
node that runs the pod (the alert's `instance` is the pod). Also check the
clock of the node that runs Prometheus: a skew on every pod at once is
usually Prometheus's own clock.

The chart leaves out the setup file's two node_exporter clock alerts
(`SandboxdServerClockOffset` and `SandboxdServerClockNotSynced`): on a
shared cluster they would fire for every node. kube-prometheus-stack's
`NodeClockNotSynchronising` is the same check as the not-synced alert.
Its `NodeClockSkewDetected` sees only a clock that the time daemon is
still slewing (under half a second), so for skew on the nodes that run
sandboxd, the chart relies on this alert, which reads the clock of each
node that runs a sandboxd pod.

## SandboxdAgentVersionGateStuckOff

**What it means.** A gateway or worker pod of a remote cell has kept a
version gate off for 15 minutes. The alert's `key` names the gate. Every
node the gate reads runs a version that has it: the servers the pod
reads through the cell link and, for most gates, the live nodes of its
own cell. So the gate reads the wrong thing, which is a bug. It is the
same rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that
name and its runbook:
[Agent version gate stuck off](cluster-upgrades.md#agent-version-gate-stuck-off).

**Check.** The alert's `pod` is the node. Save its `/debug/vars` and its
log, and open an issue with the gate's name and the pod's image:

```bash
kubectl -n <namespace> get pod <pod> -o jsonpath='{.spec.containers[*].image}'
kubectl -n <namespace> logs <pod> > <pod>.log
```

## SandboxdAgentVersionGatesHeldByCell

**What it means.** A gateway or worker pod of a remote cell has kept one
or more version gates off for an hour. Every server it reads has them,
but a live node of its own cell does not. The alert's value is the
lowest version among the live nodes of the cell in the last 20 minutes;
0 means the pod has not joined its cell. Each pod of the cell fires its own alert. It is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[Agent version gates held by the cell](cluster-upgrades.md#agent-version-gates-held-by-the-cell).

**Check.** Run `aerolvm get nodes -o yaml` and look for a gateway or
worker of that cell whose `fsm_ops_version` is the alert's value, or
missing. That pod runs an older image. During a data-plane rollout this
is expected, and the alert clears once the rollout's last node is done.
Otherwise find why the pod is still on its old image:

```bash
kubectl -n <namespace> get pod <pod> -o jsonpath='{.spec.containers[*].image}'
kubectl -n <namespace> describe aerolcluster
```

## SandboxdNodeSelfCallRefused

**What it means.** A pod refused a call that another node of the cell
made with its own certificate and no caller's request behind it, on a
route no node calls that way. Nothing ran. It is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Node call refused](node-self-calls.md#node-call-refused-sandboxdnodeselfcallrefused).

**Check.** The alert's `instance` is the pod that refused. Its log names
the calling node:

```bash
kubectl -n <namespace> logs <pod> | grep "refused a node's call"
```

Then follow the runbook above.

## SandboxdNodeSelfCallObserved

A pod runs with `SB_NODE_SELF_CALLS=observe` and let through a node's
own call that enforce refuses. See
[the runbook](node-self-calls.md#node-call-let-through-sandboxdnodeselfcallobserved).

## SandboxdNodeSelfCallsObserveOn

A pod has run with `SB_NODE_SELF_CALLS=observe` for an hour. Remove
`worker.extraEnv.SB_NODE_SELF_CALLS` once the fix is out. See
[the runbook](node-self-calls.md#observe-mode-left-on-sandboxdnodeselfcallsobserveon).

## SandboxdNodeUnlistedCallSent

A pod sent a peer a call that peers on its release refuse. See
[the runbook](node-self-calls.md#node-sends-a-call-peers-refuse-sandboxdnodeunlistedcallsent).

## SandboxdNodeForwardRefused

**What it means.** A pod refused a call that another node of the cell
sent on and spoke for itself, as a node does for a tool on it that used
the node's own token, on a route no such tool reaches on another node.
Nothing ran. Every pod of this chart holds the admin token, so no pod's
own tools send such a call: treat it as the runbook's second case (a
certificate used by something other than sandboxd). It is the same rule as in
`setup/prometheus/sandboxd-alerts.yml`, so it keeps that name and its
runbook: [Node forward refused](node-self-calls.md#node-forward-refused-sandboxdnodeforwardrefused).

**Check.** The alert's `instance` is the pod that refused. Its log names
the sending node:

```bash
kubectl -n <namespace> logs <pod> | grep "refused a node's forward"
```

Then follow the runbook above.

## SandboxdNodeForwardObserved

A pod runs with `SB_NODE_SELF_CALLS=observe` and let through a node's
forward of its own tool's call that enforce refuses. See
[the runbook](node-self-calls.md#node-forward-let-through-sandboxdnodeforwardobserved).

## SandboxdClusterNodeDeleted

**What it means.** A pod's node was deleted from its cluster while the
pod still ran. It stopped the sandboxes it could stop without losing
their files, and starts or creates none. It keeps their disks and
records. In pod mode it stops none: see the next alert. It is the same
rule as in `setup/prometheus/sandboxd-alerts.yml`, so it keeps that name
and its runbook:
[SandboxdClusterNodeDeleted](cluster-node-deleted.md#sandboxdclusternodedeleted).

**Check.** The alert's `instance` is the pod's address. Find the pod from
it: `kubectl get pods -A -o wide | grep <address without the port>`. Find
out who deleted its node, then follow the runbook above.

## SandboxdClusterNodeDeletedKeptRunning

**What it means.** That deleted node left sandboxes running, because a
stop would lose their files. In pod mode this is every sandbox pod of
the worker: a stop deletes the pod and its files. It is the same rule as
in `setup/prometheus/sandboxd-alerts.yml`:
[SandboxdClusterNodeDeletedKeptRunning](cluster-node-deleted.md#sandboxdclusternodedeletedkeptrunning).

**Check.** Find the worker pod from `instance` as above, then its
sandbox pods: `kubectl get pods -A -l aerolvm.io/node=<its node name>`.
Follow the runbook above before you remove the worker.

## SandboxdActionLogOutboxFilling

**What it means.** On a remote cell, Aerol's action log is not reaching
the customer's audit export: the cell's outbox has held half its cap for
10 minutes. This alert and the five below are the same rules as in
`setup/prometheus/sandboxd-alerts.yml`, so they keep those names and
their runbook: [action-log.md](action-log.md#outbox-filling-sandboxdactionlogoutboxfilling).
They only fire on a remote cell.

**Check.** The alert's `aerolvm_cluster` is the cell. Look at the gateway
pods' logs for "action-log export: pass failed", then follow the runbook
above.

## SandboxdActionLogGap

The outbox dropped events before the export held them, or a gateway
found a hole and stopped. See
[the runbook](action-log.md#gap-sandboxdactionloggap).

## SandboxdActionLogFork

The cell's action log is not the history the export holds, most often
after a restore. See [the runbook](action-log.md#fork-sandboxdactionlogfork).

## SandboxdActionLogChainBreak

An action-log event breaks the hash chain, and a gateway pod holds its
confirm until a person releases it. See
[the runbook](action-log.md#chain-break-sandboxdactionlogchainbreak).

## SandboxdActionLogExportRewound

The cell's action log went back under a gateway pod, most often after a
restore. See
[the runbook](action-log.md#export-rewound-sandboxdactionlogexportrewound).

## SandboxdActionLogExportStalled

A gateway pod has not copied the action log for 20 minutes. Its
`instance` is the pod's address. See
[the runbook](action-log.md#export-stalled-sandboxdactionlogexportstalled).

## SandboxdActionLogExportCursorLost

A gateway pod on an export that cannot be read back (a webhook, a bus
or stdout) started with no cursor while the cell already exports. A
replaced pod loses its `emptyDir` state, and with it any hold. Expected
once per replaced gateway pod: nothing to do if the old pod shows no
`SandboxdActionLogChainBreak` or `SandboxdActionLogExportRewound`. See
[the runbook](action-log.md#export-cursor-lost-sandboxdactionlogexportcursorlost).

## SandboxdActionLogCommandUnlogged

A worker or gateway pod ran a command from the cell that no action-log
event shows. Its `instance` is the pod's address; the pod's log has the
details. See
[the runbook](action-log.md#command-unlogged-sandboxdactionlogcommandunlogged).

## SandboxdActionLogCommandUnverified

A worker or gateway pod ran a command from the cell that nothing could
check against the action log. A warning, not a page. See
[the runbook](action-log.md#command-unverified-sandboxdactionlogcommandunverified).

## SandboxdActionLogCommandCheckStuck

A worker or gateway pod has not checked a command from the cell for 2
hours. No gateway pod answers for it. See
[the runbook](action-log.md#command-check-stuck-sandboxdactionlogcommandcheckstuck).

## SandboxdActionLogCommandNotRecorded

A worker or gateway pod ran a command from the cell and could not write
its record, so the command is never checked. See
[the runbook](action-log.md#command-not-recorded-sandboxdactionlogcommandnotrecorded).

## SandboxdActionLogIndexRestarted

A gateway pod's index of action-log calls started again, because it
could not read missed events back from the export. A pod replacement on
`emptyDir` storage also starts the index again, but that is not counted
here. See
[the runbook](action-log.md#index-restarted-sandboxdactionlogindexrestarted).

## SandboxdActionLogCellVersionsDown

A worker or gateway pod checked a command from the cell under a
command-call gate that the cell's servers now report off. The pod had
seen the gate on for its cell, so it keeps the stricter check. See
[the runbook](action-log.md#cell-versions-down-sandboxdactionlogcellversionsdown).

## Data plane (BYOC) runbooks

This part is for an install with `cluster.orchestrator.remote`: your
gateways and workers here, and a control cell that runs somewhere else
(for a managed cell, at Aerol). The **D12 Data Plane** dashboard
(`setup/grafana/d12-data-plane.json`) shows the link to the cell, the
certificates and the edge. Its brake row shows data only when your
Prometheus also scrapes the cell's servers.

**The alerts, one line each** (plans/managed-sandbox-plane.md Phase 7
item 8):

| Alert | What it says | Runbook |
|---|---|---|
| `AerolVMCellUnreachable` | No gateway has reached the control cell for 5 minutes. | [Entry](#aerolvmcellunreachable) |
| `AerolVMGatewayCellLinkDown` | One gateway has not reached the cell for 5 minutes, while other gateways have. | [Entry](#aerolvmgatewaycelllinkdown) |
| `SandboxdCellLinkDown` | One node's link to the cell has been down for 5 minutes (setup rules). | [Entry](#sandboxdcelllinkdown) |
| `SandboxdCutoffTombstoneFilterFilling` | The cut-off window's delete filter now holds 1 in 100 cut-off copies by mistake. It fires where the cell's servers are scraped. It needs a cut-off grant. | [Entry](#sandboxdcutofftombstonefilterfilling) |
| `SandboxdClusterBrakeHeld` | The cell's leader holds the failover of nodes it cannot call dead. It fires where the cell's servers are scraped. | [Entry](#sandboxdclusterbrakeheld) |
| `AerolVMClusterCAExpiring` | The CA the nodes trust expires within 30 days. | [Entry](#aerolvmclustercaexpiring) |
| `SandboxdClusterCertExpiring` | The same, or a node's own certificate within 14 days (setup rules). | [secrets-and-audit.md](secrets-and-audit.md#alerts) |
| `AerolVMEdgeCertExpiring` | The edge certificate expires within 14 days. | [Entry](#aerolvmedgecertexpiring) |
| `AerolVMEdgeDNSNotOnEdge` | For 15 minutes, the domain has not pointed at the gateways. | [Entry](#aerolvmedgednsnotonedge) |
| `AerolVMEdgeACMEDNSLoginNotHeld` | For 15 minutes, the certificate challenge has led to an acme-dns login the operator does not hold. | [Entry](#aerolvmedgeacmednsloginnotheld) |
| `SandboxdKeyRevoked` | Your key store revoked the key that wraps the data ring. | [Entry](#sandboxdkeyrevoked) |

The other alerts the plan names wait on work still being built: see
[Alerts still to come](#alerts-still-to-come).

**What to do when:**

| When | Runbook |
|---|---|
| The link to the cell is down | [AerolVMCellUnreachable](#aerolvmcellunreachable) |
| The cell lost quorum (`recover-quorum`) | [lost-quorum-recovery.md](lost-quorum-recovery.md#a-remote-install-byoc) |
| The cell was restored from a backup | [backup-restore.md](backup-restore.md#after-a-control-cell-restore-re-apply-revocations) |
| Many trials share one operator | [One operator for all trial cells](#one-operator-for-all-trial-cells) |
| A trial becomes paid | [Trial to paid](#trial-to-paid) |
| A trial's caps change, or its restart waits | [Change a trial's caps](#change-a-trials-caps) |
| The cell's link, edge or fleet settings change, or its shared-ring switch | [Change the link, edge or fleet settings](#change-the-link-edge-or-fleet-settings) |
| A trial ends | [Trial end](#trial-end) |
| The edge certificate hits the CA's limit | [The certificate limit](#the-certificate-limit) |
| A zone is lost | [A lost zone on a remote install](#a-lost-zone-on-a-remote-install) |
| The data plane needs a new enrollment credential | [byoc-fleet-tickets.md](byoc-fleet-tickets.md#re-enroll-a-data-plane) |
| The enrollment credential leaked | [byoc-fleet-tickets.md](byoc-fleet-tickets.md#the-enrollment-credential-leaked) |
| You turned off the KMS key | [SandboxdKeyRevoked](#sandboxdkeyrevoked) |

### One operator for all trial cells

Preview. Each install runs its own operator: two pods. A trial runs one
server, so its operator would cost more than the trial itself. Instead,
put the trial cells of a region in a Kubernetes cluster of their own,
with one shared operator for all of them (plans/managed-sandbox-plane.md
Phase 6 item 6).

1. Install the shared operator once, in a namespace of its own, with
   `cluster.operator.scope: cluster`. That release has no cell. Never
   install a cell under its release name. The operator watches every
   namespace. What it can read and write:
   - Pods, Services, ConfigMaps, volume claims, AerolClusters and
     AerolNodes in every namespace, and namespaces themselves:
     Kubernetes cannot give those rights in some namespaces only. It
     keeps only AerolVM's in memory.
   - Secrets only in a namespace where a RoleBinding gives it the
     release's `<release>-operator-trial-secrets` ClusterRole (step 2).
     No ClusterRoleBinding names that role, so it cannot read
     `kube-system`'s Secrets, or any namespace's without the RoleBinding.

   The release also installs an admission policy, the fence
   (`<release>-operator-trial-cells-only`). The API server refuses the
   operator's writes to those kinds and to Events in any namespace not
   labeled `aerolvm.io/trial-cell=true`. It also refuses the operator's
   pod writes in a namespace that does not enforce Pod Security
   `restricted`, a pod of its that runs as any account but `default` or
   `<release>-node` (the release the namespace names in
   `aerolvm.io/trial-release`; with no label, every pod of its), and a
   Service of its with `spec.externalIPs`.
   This needs Kubernetes 1.30 or later. **Outside the trial namespaces
   the operator can still read, in every namespace, pods, Services,
   ConfigMaps, volume claims, AerolClusters and AerolNodes, and the
   namespaces and nodes, but no Secret.** So keep nothing secret in those
   kinds there (a pod's env, a ConfigMap), or use a Kubernetes cluster
   that holds only trial cells.
2. Install each trial cell in a new namespace. Before the install, in
   this order:
   1. Give the operator the namespace's Secrets:
      `kubectl create rolebinding <release>-operator-trial-secrets -n <namespace> --clusterrole=<release>-operator-trial-secrets --serviceaccount=<operator namespace>:<release>-operator`.
   2. Enforce Pod Security `restricted`:
      `kubectl label namespace <namespace> pod-security.kubernetes.io/enforce=restricted`.
   3. Name the Helm release you install the cell as:
      `kubectl label namespace <namespace> aerolvm.io/trial-release=<cell release>`.
      The operator reads the cell's pod templates as
      `<cell release>-pod-templates` (cut to 50 characters, less a trailing
      `-`, as the chart names its objects), and only if that ConfigMap
      carries `app.kubernetes.io/instance=<cell release>`. The fence lets
      its pods run as `default` or `<cell release>-node` only. Each cell
      may have its own release name.
   4. Last, mark it a trial's:
      `kubectl label namespace <namespace> aerolvm.io/trial-cell=true`.

   The operator runs a cell only there, the fence lets it write only
   there, and its webhook checks a new cell's names only there. Without
   the RoleBinding the operator runs no cell there: its metric and alert
   say `NoSecretAccess`, and it looks again each minute. Without the
   release label, or without that release's pod templates, it makes no
   pod: they say `NoTrialRelease` or `NoPodTemplates`, and it looks again
   every 10 seconds. Install the cell as the release the label names,
   with `cluster.operator.enabled: false`,
   `cluster.operator.sharedNamespace: <the operator's namespace>` and
   `cluster.orchestrator.controlOnly.trial` set. The release has only the
   cell: no operator, no CRD-upgrade Job, no worker namespace.

**The fence and the operator trust two labels on the namespace:**
`aerolvm.io/trial-cell` and `aerolvm.io/trial-release`. Whoever can
change them can point the operator at other pod templates, or let its
pods run as another account. So only you may set them. Give no tenant
the right to update namespaces (with `namespaces/status` and
`namespaces/finalize`), or add an admission rule of your own that
refuses any change to these two labels by anyone but you.

The operator picks up a new cell without a restart. It refuses a cell
that is not a control-only trial: the cell's `AerolCluster` shows the
`Refused` condition with reason `NotATrial`, and the operator makes
nothing for it. Its pods keep running.

**Upgrades.** Upgrade the shared operator on its own, before the trial
cells' wave. It runs cells of its own release and of the release before;
`integration-tests/k8s/trial-cells.sh` checks both. The CRD-upgrade Job
runs with the operator's release only.

**Upgrading to the release with the fence.** Before the upgrade, give
each live trial's control namespace the three things of step 2: the
RoleBinding, the Pod Security label and the trial label. The fence
refuses the shared operator's writes anywhere else, and after the
upgrade it has no Secret right but the RoleBindings'. These commands
list each namespace that holds an `AerolCluster` but lacks the trial
label, the Pod Security label or the RoleBinding:

```bash
kubectl get aerolclusters -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u > cells.txt
kubectl get namespaces -l aerolvm.io/trial-cell=true -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort > labeled.txt
kubectl get namespaces -l pod-security.kubernetes.io/enforce=restricted -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | sort > restricted.txt
kubectl get rolebindings -A --field-selector metadata.name=<release>-operator-trial-secrets -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort > bound.txt
comm -23 cells.txt labeled.txt
comm -23 cells.txt restricted.txt
comm -23 cells.txt bound.txt
```

Do the three steps of step 2 for each live trial's namespace. A
handed-off cell's namespace (its `AerolCluster` has the annotation
`aerolvm.io/operator=namespaced`) gets the label `handed-off` and no
RoleBinding, as in steps 1b and 1c of [Trial to paid](#trial-to-paid).
Label only control namespaces. A cell missed still shows after the
upgrade. At its first pass the operator logs
`not running a cell outside a trial namespace` (no trial label) or
`not running a cell whose Secrets this operator may not read` (no
RoleBinding), and `aerolvm_operator_cell_without_operator` names it with
reason `NotATrialNamespace` or `NoSecretAccess`. After 5 minutes,
[AerolVMCellHasNoOperator](#aerolvmcellhasnooperator) fires. A missed
Pod Security label shows as pod creates the API server refuses, in the
operator's log. Its pods keep running. Fix the namespace, and the
operator runs it again.

**If the shared operator is down,** the trial servers keep running: the
operator is not on the request path. But a lost server pod is not made
again until the operator is back. Two copies with a leader cover one
failure.

**Size.** `clusterConcurrency` (4) is how many cells the operator works
on at once. Each cell comes round again every `clusterResync` (30 s) plus
up to a fifth, at random. The operator caches Secrets one trial
namespace at a time (one watch each, started at its first read there),
and only those labeled
`app.kubernetes.io/name=aerolvm`. It reads any other Secret from the API
server, and counts those reads in
`aerolvm_operator_secret_reads_past_cache_total`. A steady cell reads
none. A rate that keeps growing means a cell's Secret lacks the label.

Measured with 1,000 trial cells on kind (arm64, one laptop):

- Memory: at most 213 MiB resident when steady, and 268 MiB while the
  operator listed every kind again after a broken watch. The chart's
  limit, 512Mi, is about twice that peak. The operator sets Go's soft
  memory limit to 85% of it (435 MiB), so near the limit Go collects
  garbage harder before the kernel would kill the pod.
- CPU: 0.10 cores steady, 0.12 in the busiest 10 seconds.
- API calls: `clusterAPIQPS` is one limit for the whole operator. At a
  cold start it held the operator to 46 calls a second, and all 990
  server pods were there 581 s after the start. Steady, the operator
  used the whole limit: 50.6 calls a second, about 3 a cell pass. On
  kind no server answers, so each cell came round every 1 to 5 s. The
  wait shows in `rest_client_rate_limiter_duration_seconds`. If cells
  come round much later than `clusterResync`, raise `clusterAPIQPS`.

### Trial to paid

A trial's control cell runs one server, with caps on its sandboxes and
workers: `spec.orchestrator.controlOnly.trial` on its `AerolCluster`
(`cluster.orchestrator.controlOnly.trial` in the chart). When the trial
becomes paid, Aerol grows the cell to 3 servers where it is. On the data
plane, nothing changes: no new values, no new enrollment credential.

**If one operator runs all trial cells** (`--watch-all-namespaces`), hand
the cell to an operator of its own first. The shared operator runs
trials only, and refuses a cell that is no longer one. Do it in this
order:

1. Mark the cell as handed off:
   `kubectl annotate aerolcluster <name> -n <namespace> aerolvm.io/operator=namespaced`.
   From then on the shared operator writes nothing to the cell, its
   status included, makes no pod for it and gives its pods no join
   token. Until step 2 is done, nothing runs the cell. Its server and
   its sandboxes keep running. A server pod made before the hand-off
   that asks the shared operator for its join token gets a 403; its
   setup stops, and the cell's own operator makes the pod again with its
   own join URL.

   **1b.** Relabel the namespace:
   `kubectl label namespace <namespace> aerolvm.io/trial-cell=handed-off --overwrite`.
   The shared operator's fence then lets it write nothing there. Do it
   after step 1, never before: before it, the cell raises
   [AerolVMCellHasNoOperator](#aerolvmcellhasnooperator) until step 1
   lands. Never set it back to `true` on a paid cell. Nothing else reads
   the label: the cell's own operator and its webhooks do not. Label
   only the cell's namespace. A worker namespace gets no label: the
   shared operator writes nothing there, and the label would let it.

   **1c.** Take the shared operator's Secret rights away:
   `kubectl delete rolebinding <release>-operator-trial-secrets -n <namespace>`.
   Do it after step 1b. Step 1b makes the shared operator drop the
   namespace's Secrets from memory at once; this makes the API server
   refuse them to it from then on. Keep the Pod Security label: the
   cell's servers run under it.
2. Install the cell's own operator in the cell's namespace, and wait
   until its pod is Ready. It runs the cell as any other, the
   annotation and the trial included. With the chart, upgrade the
   cell's release with `cluster.operator.enabled: true`, and keep
   `cluster.operator.sharedNamespace`:
   `helm upgrade <cell release> <chart> -n <namespace> --reuse-values --set cluster.operator.enabled=true`.
   The release then adds the operator. Each object the release puts
   outside its namespace (the operator's ClusterRole and binding, its
   Role in `default`, its webhook) is named `<name>.<namespace>`, so no
   two cells share one. The cell gets no worker
   namespace (its workers are in the customer's cell), and no
   CRD-upgrade Job: the shared operator's release keeps the CRDs, so
   upgrade that release first, as for any trial.
3. Remove `trial` and grow the cell, as below. The cell stays in the
   trials' Kubernetes cluster, with the annotation.

If `trial` comes off without step 1, the shared operator marks the cell
`Refused` (`NotATrial`) once and raises
[AerolVMCellHasNoOperator](#aerolvmcellhasnooperator).

On the cell, in one update, remove `trial`, set `servers.count` to 3,
and give the servers a paid size in `servers.resources` (a trial's small
size, from [A trial's size](#a-trials-size), is too little for a paid
cell):

1. The operator makes servers 1 and 2, with the new size. They join
   server 0.
2. Server 0 still runs with the trial's size. Its caps come off sooner.
   The operator writes caps of 0 (no cap) into the cell's limits file,
   and a server of v0.8.1 or later reads the file again within a minute
   or two. An older server keeps the trial's caps until its restart.
   Once servers 1 and 2 serve and vote, the operator hands Raft
   leadership to one of them. Then it restarts server 0 for the trial
   switch, which restarts a server of any version. Its pod is made again
   from its own disk, without the caps and with the new size.
3. While this runs, the `AerolCluster` shows the condition
   `CellLimitsInSync` as `False`: `Waiting`, then `Rolling`. When server
   0 is back, the condition goes away. A paid cell has none.

New sandboxes may fail for a moment while leadership moves, as at any
leader change. Running sandboxes keep running.

The plan moves a paid cell out of the trial cluster, to a Kubernetes
cluster with its own operator (plans/managed-sandbox-plane.md Phase 6
item 6). That move is not built yet. Until then, grow the cell in place,
as above, after the hand-off when one operator runs all trial cells. Two
parts the move will use are built:

- The cell-wide pause of new sandboxes. On a remote cell (every trial
  cell is one), only Aerol's fleet manager can set it: it writes the
  pause with a fleet ticket for `cluster.create-control`
  ([who may call what](byoc-fleet-tickets.md#who-may-call-what-on-a-remote-cell)).
  The `aerolvm create-control pause` command cannot do it there: its
  first step is a read that a ticket may not make. The customer's admin
  sees the pause with `aerolvm create-control show`. On a flat cluster,
  an admin runs `aerolvm create-control pause --reason "<why>"`, then
  `aerolvm create-control resume`. A new create gets `503` with
  `Retry-After`. Running sandboxes keep running.
- A new cell started from server 0's backup:
  [servers.restoreFrom](backup-restore.md#on-kubernetes-serversrestorefrom).

The operator refuses to make a cell with more than one server a trial
again.

### A trial's size

A trial's one server does little until the customer uses the trial. So
give it a small size, not the chart's default of 1 CPU and 2 GiB:

```yaml
cluster:
  servers:
    count: 1
    resources:
      requests: { cpu: 70m, memory: 256Mi }
      limits: { cpu: "1", memory: 256Mi }
```

Where these numbers come from: one idle trial cell (one control-only
server, caps 50 and 2, no workers), sampled for 30 minutes by
`integration-tests/byoc-lab/trial-idle.sh`, with 10 seconds between
samples. Each read takes a few seconds too, so the run took 132 samples,
about 13.6 seconds apart. The run was on 2026-12-30, with sandboxd and
the operator built from main at `5c71abdb6`. **[measured on kind,
arm64]**

| What | Measured |
|---|---|
| CPU, in cores | p50 0.023, p95 0.041, max 0.055 |
| Working set (memory) | 15.5 MiB at the start, 18.9 MiB at most |
| Go heap in use | 11.7 MiB at most |
| Data folder | 66 MiB, growing 0.02 MiB an hour |
| Restarts | none |

p50 and p95 are percentiles: half of the samples were at or under the
p50, and 95 in 100 were at or under the p95.

- **CPU:** the request is the p95 times 1.5 (62m), rounded up to 70m.
  The limit is 1 CPU, so a burst (a worker's join, a snapshot) is not
  held to the request.
- **Memory:** 256Mi, for both the request and the limit. That is the
  peak times 1.3 (25 MiB), raised to a floor of 64Mi, then four times
  that, for a trial in use. The request is equal to the limit on
  purpose. When a machine runs short of memory, the kubelet evicts first
  the pods that use more than they request. This pod never can, so it
  is not evicted first.
  That guards against the kubelet's eviction only. If the machine runs
  out of memory before the kubelet acts, the kernel's OOM killer picks a
  process to kill. The pod is Burstable (its CPU request is under its
  limit), so its rank there comes from its memory request alone, and
  256Mi is small. On a 16 GiB node its `oom_score_adj` is about 984 of
  1000, so the kernel may kill this server early. A Guaranteed pod (CPU
  request equal to its limit too) would rank last, but it would hold a
  whole CPU for each trial. This size does not do that.
- **The run measured an idle server only.** It leaves out:
  - a trial in use, with workers joined and sandboxes running. Nobody
    has measured that yet.
  - the server's start. It reads its disk and joins Raft then, and its
    memory may peak higher than when idle. The first sample came after
    the cell was Ready.
  - commands run in the server's container with `kubectl exec`. They
    count against its memory limit. The script's own `du` of the data
    folder ran that way, so it is in the numbers.
  - Go's own memory limit. The server sets no `GOMEMLIMIT`, so Go's
    garbage collector does not work harder as the server nears 256Mi.

  The numbers also come from kind on a laptop, not from a cloud node,
  and the laptop was busy with other work while it sampled. Take them as
  a floor. Watch the first trials' server memory
  (`container_memory_working_set_bytes`). If one comes near 256Mi, raise
  the request and the limit together: a server killed for its memory
  restarts, and new sandboxes get `503` until it is back.
- **Disk:** the run used 66 MiB of the server's disk. The chart's 20Gi is
  far more than an idle trial needs, but a disk cannot shrink later, and
  a trial in use was not measured, so this names no smaller size.

A new size reaches a running server only when the operator makes its
pod again: after you delete the pod, or at the restart for the trial
switch ([Trial to paid](#trial-to-paid)). Changing the size restarts
nothing by itself. An upgrade changes the server's image in place and
keeps the old size, and so does a restart of the server's container. A
change of the caps restarts nothing on a server of v0.8.1 or later
([Change a trial's caps](#change-a-trials-caps)). To give a running
trial its new size now, delete the server's pod:

```
kubectl delete pod <cluster>-server-0 -n <namespace>
```

The operator makes the pod again, from the server's own disk, with the
new size. This is a short outage: new sandboxes get `503` for a few
seconds, or longer if the pod moves to another node (its disk must
detach and attach there first). Running sandboxes keep running.

When the trial becomes paid, give the servers a paid size in the same
update that removes `trial` ([Trial to paid](#trial-to-paid)).

### Change a trial's caps

Edit `maxSandboxes` or `maxWorkers` under
`spec.orchestrator.controlOnly.trial`. Nothing restarts. The operator
writes the new caps into the cell's limits file, the ConfigMap
`<cluster>-cell-limits` (key `limits.json`). Each server mounts it and
reads it again when it changes. kubelet passes a change on within a
minute or two, so for that long the servers may still run the old caps.
A trial sells a number, not a hard safety limit, so that is fine.

At a cap, the cell refuses a new sandbox with `429 cell_sandbox_limit`,
and a new worker's join with `403 worker_limit`. Every sandbox the cell
has placed counts, stopped ones too. A lower cap refuses new sandboxes
and joins only: nothing running stops. A cap turned on where there was
none does not count creates already past the leader's check, so the cell
can end a few over.

To see what a server runs, read its metrics:
`aerolvm_cluster_cell_max_sandboxes`, `aerolvm_cluster_cell_max_workers`
and `aerolvm_cluster_cell_limits_generation` (the AerolCluster generation
the file was written at). A server still on older caps 10 minutes after
a change raises [AerolVMCellLimitsBehind](#aerolvmcelllimitsbehind). A
file it cannot use (it does not parse, or a cap is out of bounds) leaves
the caps it had: it never falls back to no cap.

A server also has the caps in its settings (`SB_CLUSTER_MAX_SANDBOXES`
and `SB_CLUSTER_MAX_WORKERS`). It runs them until it reads the file. If
the file goes away later, the server keeps the caps of the last file it
read: its settings are the caps its pod was made with, and may be older.
A pod made again starts with the settings of that moment.

A trial made a paid cell keeps the ConfigMap, with caps of 0 (no cap),
until the cell is deleted. Its servers restart for the trial switch (see
below), and their new pods do not mount the file.

**Servers from before v0.8.1** read their caps only when they start.
For them the operator restarts the trial's one server with the new caps.
**New sandboxes get `503` for a few seconds while it restarts.** Running
sandboxes keep running. The `AerolCluster` gets a `CellLimitsRestart`
Warning event that says so. An upgrade swaps a pod's image and nothing
else, so a server upgraded to v0.8.1 or later reads the file only once
its pod is made again: the next change of the caps restarts it one last
time. A change of `SB_CLUSTER_TRIAL` (trial on or off) restarts a server
of any version the same way.

That restart waits, with `CellLimitsInSync` `False` and reason `Waiting`,
while any of these is true. The condition's message says which.

- An upgrade's rollout runs, or the cell does not yet run `spec.version`.
- A server is held for maintenance.
- The operator cannot read the leader's rollout, or the cell's members.
- The pod templates the operator reads are not the ones
  `spec.podTemplatesDigest` names (#2803): a `helm upgrade` still being
  applied, or the ConfigMap edited by hand. `ServerPodsCurrent` says
  `TemplatesNotCurrent`. Apply the chart again to clear it. A Helm
  post-renderer or kustomize step that edits the templates' text holds
  it for good: install with plain helm, or set the digest to "".

A server that does not serve and runs other settings is made again
first (#2803): the others must all serve, so quorum holds. After the
operator upgrade, a restart that was waiting on such a server (one
whose pod could not start) goes on, and that server is made again.

Reason `Stuck`, with a `CellLimitsStuck` Warning event: the operator
restarted the server, and its new pod still runs the old caps. Something
else sets the pod's settings, such as a mutating admission webhook. The
operator does not restart it again. Look at the pod's `SB_CLUSTER_`
settings with `kubectl get pod <cluster>-server-0 -o yaml`. Fix what
sets them, then delete the pod. The operator makes it again with the
spec's caps.

Reason `FileNotWritten`, with a `CellLimitsFileNotWritten` Warning
event: the operator cannot write the ConfigMap `<cluster>-cell-limits`.
The servers keep the caps they have. The message gives the API's error.
Check the operator's rights on ConfigMaps in the cell's namespace, a
resource quota, and admission webhooks. If a ConfigMap of that name is
there without the cell's labels, the operator does not see it, and the
message says so: delete it, and the operator writes it again. While the
write fails, the operator's metric holds the generation it wants, so
[AerolVMCellLimitsBehind](#aerolvmcelllimitsbehind) fires after 10
minutes. A restart that is under way keeps its own reason, `Waiting` or
`Stuck`.

### Change the link, edge or fleet settings

A control cell's servers also read these settings only when they start:

- the link endpoints: `linkEndpoints`, which the servers send to each
  remote gateway in its join answer;
- the edge settings: `edgeDomain`, `edgeDeny`, `edgeHostZones` and
  `allowSharedCloudZone`;
- the fleet ticket settings: `fleet.cellID`, `fleet.ticketKey` and
  `fleet.ticketKeyNext`.

All of them are under `spec.orchestrator.controlOnly`. When one changes,
the operator restarts the servers the same way as for a trial's caps:

- one server at a time;
- the leader last, after it hands its leadership to another server;
- only when no upgrade runs and every other server serves.

It uses the same `CellLimitsInSync` condition and the same
`CellLimitsRestart` and `CellLimitsStuck` events. The events name the
settings that differ, such as `SB_FLEET_TICKET_KEY_NEXT`, and never
their values. The condition and `status.cellLimitsRoll` show a digest of
the settings (`settings=sha256:…`), not the settings.

An edit that changes nothing a server reads restarts nothing. An empty
list counts the same as no list, and an empty key the same as no key.

For a fleet key change, wait until `CellLimitsInSync` is `True`, with
its `observedGeneration` equal to the AerolCluster's
`metadata.generation`, before the fleet manager moves to the new key.
Right after the edit, the condition can still say `True` for the old
spec. See
[byoc-fleet-tickets.md](byoc-fleet-tickets.md).

A cell that already runs with `linkEndpoints` restarts nothing when the
operator is upgraded to one that compares them: its servers already
have them. `CellLimitsInSync` then shows `True` on that cell, where it
was not set before.

The chart's own server settings go through the same roll when the cell
asks for it (#2803): `cluster.servers.resources`, identity, audit, the
agent-sandbox API and the rest of the list in the docs
(kubernetes/values, "When a value reaches running pods"). On any cell
with servers, the operator compares each running server with the chart
and reports it in the `ServerPodsCurrent` condition (reason `Drift`,
with the servers and the settings, never a value). With
`cluster.chartSettingsRoll.servers: roll` it also makes each such
server again, in this roll, with the same events; a cell with its own
servers then shows `CellLimitsInSync` too. With `report`, the default,
nothing restarts.

The lab switch for one shared key ring
(`controlOnly.insecureSharedRing`, the annotation
`aerolvm.io/insecure-shared-ring`) is different. It decides which key
ring the servers hold, and servers restarted one at a time would hold
different rings. So the operator records it when the cell first starts
(`status.insecureSharedRing`) and refuses a later change: the
AerolCluster says `Refused` with reason `SharedRingChanged`, and no
server is restarted. Put the setting back as it was. A cell keeps the
ring it started with: a server pod made again, after a lost node for
example, gets the recorded ring, not the changed annotation.

To really use the other ring, make a new cell: a new AerolCluster with
the setting you want. A cell that has started never counts as not
started again: its `Bootstrapped` condition stays `True`.
A cell that started with the shared ring is also refused if the chart
turns on enterprise mode, even with the annotation taken off, since its
servers are still made with the shared ring.

A cell that started under an older operator has no
`status.insecureSharedRing` yet. After the upgrade, the operator reads
the ring from the cell's server pods, not from the annotation: an older
operator passed a change of the annotation only to server pods made
after it, so the annotation can differ from what the servers hold. It
reads the agent container's `SB_CLUSTER_INSECURE_SHARED_RING` of every
server pod that exists, an ending one or a dead server's included. This
happens once, on the first pass after the upgrade. Then:

- Every pod holds the same ring, and the annotation agrees: the ring is
  recorded, and nothing else changes.
- Every pod holds the same ring, and the annotation differs: the ring
  the pods hold is recorded, a `SharedRingFromPods` Warning event says
  so, and the AerolCluster says `Refused` with reason
  `SharedRingChanged`. Nothing is restarted. To fix it, set the
  annotation to match the servers: on, as `"true"`, if they hold the
  shared ring; taken off if they hold the control ring alone. To move to
  the other ring, make a new AerolCluster.
- The pods hold different rings, or one pod's setting cannot be read (it
  comes from a `valueFrom` reference, or it is not `true` or `false`):
  the AerolCluster says `Refused` with reason `SharedRingMixed`, and its
  message names each server and the ring it holds. No ring is recorded,
  and nothing is restarted. The cell's servers may already hold
  different key rings. The safe fix is a new AerolCluster: move the
  sandboxes and data you need to it, then delete this one. Do not delete
  a server pod to make the pods agree: the pod made again holds the
  annotation's ring, and what the old server sealed with the other ring
  may no longer open.
- No server pod exists: the annotation is recorded, as before.

A pod the operator cannot read for an API error stops the pass, and the
next pass tries again. No ring is recorded from part of the pods.

The control ring's custody (`controlOnly.keyStore`, #2660) works the
same way. The operator records it when the cell first starts
(`status.controlRing`: `file`, or `wrapped` with the provider and key)
and refuses a later change of `keyStore` with reason
`ControlRingChanged`. Nothing is restarted. Put `keyStore` back as it
was, or make a new AerolCluster. Only
`keyStore.serviceAccountAnnotations` may change on a running cell. A
started cell with no record reads it from its server pods'
`SB_CREDENTIAL_KEY_CUSTODY`, `SB_SECRET_PROVIDER` and
`SB_SECRET_AWS_KMS_KEY_ID`, with a `ControlRingFromPods` event when the
spec differs, and `ControlRingMixed` when the pods differ.

One case is not caught: the status is lost (a restore of the
AerolCluster from a backup or from Git, say) while no server pod exists
(every server is down), and `keyStore` changed in that window. With no
pod to read, the operator records the spec, and the servers come back
made with the new custody. Nothing on their volumes changes: a server's
`/etc/sandboxd` is on its claim, and once `cluster.env` is there, its
setup runs no init or join again. So every server refuses to start, and
the cell is down:

- `file` to `wrapped`: the pod asks for wrapped custody, but the volume
  holds no wrapped key, and `cluster.env` still sets the plain one
  (`SB_CREDENTIAL_ENCRYPTION_KEY`).
- `wrapped` to `file`: `cluster.env` still sets
  `SB_CREDENTIAL_KEY_CUSTODY=wrapped`, and the pod no longer names a key
  store (`SB_SECRET_PROVIDER`).

To recover, set the record back to the custody the servers hold:

1. Check one server's custody; it is the same on every server. Put the
   server into maintenance mode (`kubectl annotate aerolnode <server>
   aerolvm.io/maintenance=true`), which holds its pod with its volume,
   and look with `kubectl exec`. A plain key:
   `/var/lib/sandboxd/credential_encryption.key`. A wrapped one:
   `/var/lib/sandboxd/credential_encryption.key.wrapped`, with
   `SB_CREDENTIAL_KEY_CUSTODY=wrapped` in `/etc/sandboxd/cluster.env`.
2. Set `status.controlRing` back to it, with `kubectl edit aerolcluster
   <name> --subresource=status`: `custody: file`, or `custody: wrapped`
   with the `provider` and `awsKMSKeyID` the cell started with. The
   wrapped file names them. In the held pod, run
   `SB_CREDENTIAL_KEY_CUSTODY=file sandboxd key status`: it shows the
   file's provider and key. The setting is needed because `cluster.env`
   says wrapped and the held pod has no key store; the command reads
   only the wrapped file's header and calls no key store.
3. Put `keyStore` back to match, in the chart or the AerolCluster.
4. Take that server out of maintenance mode (`kubectl annotate
   aerolnode <server> aerolvm.io/maintenance-`), and delete the other
   server pods: a pod keeps the settings it was made with, and the
   operator makes them again with the recorded custody.

To move a running cell to the other custody, make a new AerolCluster.
To avoid the case, change `keyStore` only on a new AerolCluster.

### Trial end

The plan: when a trial ends, the cell refuses new sandboxes with a named
"trial ended" error, running ones keep running for a wait of some days,
and then a script removes the cell and everything it used.

The pause is built. A trial cell is a remote cell, so Aerol's fleet
manager writes the pause, with a fleet ticket for
`cluster.create-control` and the reason "trial ended". The
`aerolvm create-control pause` command does not work there: it reads the
record first, and a ticket may not make that read. The customer's admin
sees the pause and its reason with:

```
aerolvm create-control show
```

From then on, new creates get `503` with `Retry-After`. Running
sandboxes keep running, and their users can still reach and delete them.

Not built yet (plans/managed-sandbox-plane.md Phase 6 item 6): the named
"trial ended" error, the wait the console shows, and the clean-up
script. Until the error is built, a paused create gets the general `503`,
and the caller does not see the pause's reason. Until then, a trial ends
when its data plane is removed, on the customer's side:

1. Tell the trial's users first. Every sandbox on the data plane ends.
   To give them time, Aerol pauses new creates first, as above.
2. Revoke the data plane's enrollment credential on the cell:
   `aerolvm token revoke <tok_id>` (`aerolvm token list` shows the ID).
3. Uninstall the data plane as in the **Uninstall** section of
   [the production guide](../../docs/src/content/docs/kubernetes/production.mdx).
   Helm keeps the worker namespace, where the sandboxes run, on purpose;
   that guide says how to remove it.
4. The cell then sees every gateway and worker as gone, and its brake may
   hold them. That is expected: Aerol deletes the cell next.

### The certificate limit

Each data plane has one edge certificate, for its domain and the wildcard
under it: the cert-manager Certificate `<release>-edge` in the release
namespace. With the chart's acme-dns issuer it comes from Let's Encrypt
unless you set another ACME server. A public CA issues only so many
certificates for one domain each week. At the limit, the certificate does
not renew:

- `kubectl -n <namespace> describe certificate <release>-edge` and
  `kubectl -n <namespace> get certificaterequests`: the ACME error names
  the limit.
- [AerolVMEdgeCertExpiring](#aerolvmedgecertexpiring) fires 14 days
  before the old certificate ends.

What to do:

- Do not delete the certificate's Secret, or reinstall, to try again: each
  new certificate counts against the limit.
- Wait for the limit to clear, or add a second ACME CA as the issuer
  (`edge.acmeDNS.server` and `edge.acmeDNS.externalAccountBinding`).
- Not built yet: counting new certificates each week, holding sign-ups
  near the limit, and a domain used only for data-plane names
  (plans/managed-sandbox-plane.md ER15). Until then, use the steps above.

### A lost zone on a remote install

The "A whole zone" row in [When things break](#when-things-break) is for
an install with its own servers. A remote install has none here: the
cell's servers are elsewhere. When one zone of this install is lost:

- Gateways in the other zones carry on, and the load balancer drops the
  lost ones. The operator keeps trying to run a gateway in each zone of
  `cluster.zones`.
- The operator starts workers in the other zones: a floor in each zone
  (the pool's `minWorkers` shared over the zones), then more while a
  zone has less free room than the pool's `headroomPercent` plus
  `zoneLossReservePercent`. The free room comes from the members list,
  which the cell sends, so while the link is down as well, only the
  floor is added.
- The lost zone's AerolNodes go `Suspect`, then `Dead`. When a machine's
  Kubernetes Node object is deleted, the operator tells the cell that
  machine is gone. Sandboxes with `failover.policy=recreate` are rebuilt
  in the other zones.
- The cell's brake may hold the lost workers: their zone's gateways no
  longer report them, so the leader cannot prove they died
  ([SandboxdClusterBrakeHeld](#sandboxdclusterbrakeheld)). Run
  `aerolvm brake`. If the zone is gone for good, follow
  [cluster-brake.md](cluster-brake.md#sandboxdclusterbrakeheld): delete
  each gone node with `aerolvm delete node <id> --force`, or release the
  brake with a reason. On a remote cell, the customer's admin or an Aerol
  ticket may release it
  ([who may call what](byoc-fleet-tickets.md#who-may-call-what-on-a-remote-cell)).
- Watch [AerolVMHeadroomLow](#aerolvmheadroomlow).

## Alerts still to come

The plan lists these alerts too. They wait on a metric or on a later phase.
(The token and sign-in signature refusals, BYOC Phases 4b and 4i, are
built: [SandboxdGatewayKeysRefused](#sandboxdgatewaykeysrefused),
[SandboxdTokenRecordRefused](#sandboxdtokenrecordrefused) and
[SandboxdIdentityApprovalRefused](secrets-and-audit.md#identity-approval-refused).
So are the action-log alerts, BYOC Phase 4g:
[SandboxdActionLogOutboxFilling](#sandboxdactionlogoutboxfilling) and the
four after it.)

- **Cut-off mode on, and a cut-off budget under 20 %** (BYOC Phase 3
  item 6, cut-off creates): not built yet.
- **A version pin within 14 days of its end** (BYOC Phase 7 item 1): not
  built yet.
- **The link's round trip** (issue #2050): the metric is there
  (`aerolvm_cluster_link_rtt_seconds`, one value per server on each
  gateway, and the "Link round trip" panel on the D12 dashboard), but no
  alert yet. A good limit depends on how far the gateways are from the
  cell, so watch it for a while first. A value that climbs while the link
  stays up is a slow link; a value that goes away is a gateway with no
  session to that server.

- **Raft leader changes above normal.** sandboxd has no leader-change
  counter yet. Until then, [AerolVMNodeLost](#aerolvmnodelost) and the Raft
  panels on the dashboard show server trouble.
- **Checkpoint-move refusals by reason** (C21) and **`adopt` finding fewer
  hosts than expected after an `agent` restart** (C14): Phase 5.
- **`AerolVMAPIServiceUnavailable`**: Phase 6, with the agent-sandbox API.
