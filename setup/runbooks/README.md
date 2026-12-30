# sandboxd Operational Runbooks

These runbooks are the operator procedures for production clusters. They are
intended to be copied into the same place as the Grafana dashboard and
Prometheus alert rules by `Ansible/playbooks/configure-ops.yml`.

Use them during incidents and during scheduled drills:

| Runbook | Use when |
|---|---|
| [backup-restore.md](backup-restore.md) | You need to restore a node or prove backups are usable. |
| [lost-quorum-recovery.md](lost-quorum-recovery.md) | Raft has no leader because too many voter nodes are gone. |
| [action-log.md](action-log.md) | A `SandboxdActionLog*` alert fires on a remote cell: Aerol's action log is not reaching the customer's audit export, events went at the outbox cap, or the export holds another history. Also how to check that the export works. |
| [cell-generation.md](cell-generation.md) | A `SandboxdCellGeneration*` alert fires: after a restore or a quorum recovery the cell has not written its new generation id, a node cannot confirm it, or the cell answered with an id a node held before. |
| [image-pull-storm.md](image-pull-storm.md) | Image pulls are queued, failing, rate-limited, or suppressed by backoff. |
| [firecracker-template-health.md](firecracker-template-health.md) | Firecracker template push, pull, or rebuild metrics fire. |
| [firecracker-stuck-vms.md](firecracker-stuck-vms.md) | `SandboxdFirecrackerStuckVMs` or `SandboxdNitroParkedVMsStuck` fires: a microVM will not stop, and its address is held out of use. |
| [slo-breach.md](slo-breach.md) | Any sandboxd SLO alert fires and the first response is not obvious. |
| [containerd-engine-coexistence.md](containerd-engine-coexistence.md) | Flipping or coexisting dockerd and native containerd engines. |
| [isolate-workerd-upgrade.md](isolate-workerd-upgrade.md) | Upgrading (or rolling back) the version-pinned workerd binary for the V8-isolate runtime. |
| [secrets-and-audit.md](secrets-and-audit.md) | Secret audit drops, fan-out failures, provider canary, `GET /v1/sandboxes/{id}/audit`, a `SandboxdRootHelperRefusal` from the root helper, a remote cell's data ring copy (`SandboxdDataRingRewrapNeeded`, `SandboxdDataRingCopyRefused`), and a remote cell node's identity floor reset after a restore (`SandboxdIdentityFloorReset`). |
| [egress-gateway.md](egress-gateway.md) | A `SandboxdEgress*` alert fires, or hostname-filtered creates answer `503 egress_gateway_unavailable`. |
| [cluster-ingress-topology.md](cluster-ingress-topology.md) | `SandboxdClusterTopologyViolation`: more than 10 ingress nodes without a shard-aware router, or mixed roles above 10 nodes. |
| [identity-and-access.md](identity-and-access.md) | A `SandboxdBreakGlassPATUse`, `SandboxdPATScopeDrift` or `SandboxdIdentity*` alert fires; rotating the PAT or the scrape token; turning on `SB_PAT_SCOPE=host`; a PROXY-protocol mismatch breaks HTTPS. |
| [cluster-brake.md](cluster-brake.md) | `SandboxdClusterBrakeHeld` or `SandboxdClusterNodeUnheardTooLong` fires: the leader holds failover because many workers died at once or a remote cell cannot prove a death; or a `SandboxdClusterGatewayVeto`, `SandboxdClusterLiveness*`, `SandboxdClusterGraceBelowWorkerLease` or `SandboxdClusterLinkServersMissing` alert fires. |
| [cluster-node-deleted.md](cluster-node-deleted.md) | `SandboxdClusterNodeDeleted` fires: the cluster deleted a node (`aerolvm delete node`) while it still ran, and it stopped its sandboxes. `SandboxdClusterNodeDeletedKeptRunning` fires next to it when the node left sandboxes running because a stop would lose their files. |
| [cluster-upgrades.md](cluster-upgrades.md) | A `SandboxdRollout*`, `SandboxdMemberBelowActiveVersion`, `SandboxdAgentVersionGateStuckOff` or `SandboxdAgentVersionGatesHeldByCell` alert fires; a rollout failed, is stuck, or waits on a manual or skipped node; a node keeps a feature off after its servers moved on. |
| [edge-certificate-reload.md](edge-certificate-reload.md) | Every TLS handshake to Caddy hangs, some time after Caddy refused a certificate reload. |
| [byoc-route-wall.md](byoc-route-wall.md) | A `SandboxdOrchestratorCallRefused`, `SandboxdPeerCertificateWithoutRole`, `SandboxdRemoteForward*`, `SandboxdLinkRelayRefused` or `SandboxdSandboxRouteRefused` alert fires on a BYOC remote-mode node or an orchestrator node. |
| [node-self-calls.md](node-self-calls.md) | A `SandboxdNodeSelfCallRefused`, `SandboxdNodeSelfCallObserved`, `SandboxdNodeSelfCallsObserveOn` or `SandboxdNodeUnlistedCallSent` alert fires: a cluster node called a customer route as itself, outside the short list nodes call for themselves; turning `SB_NODE_SELF_CALLS=observe` on and off. |
| [kubernetes.md](kubernetes.md) | An `AerolVM*` alert from the Helm chart fires, or a pod, machine, zone or the operator fails on a Kubernetes install. |

## Incident Roles

- **Incident commander:** owns decisions, declares severity, and timestamps
  actions.
- **Operator:** runs commands and changes cluster state.
- **Comms:** updates users and stakeholders.
- **Observer:** records metrics before, during, and after mitigation.

For small teams, one person may hold multiple roles, but the incident log still
needs a single commander and one timestamped command trail.

## Standard First Five Minutes

1. Identify the firing alert and affected cluster.
2. Open the Grafana dashboard and the current Prometheus alert page.
3. Capture `GET /v1/cluster/leader`, `GET /v1/cluster/members`, and
   `GET /v1/metrics` from one server, one worker, and one ingress node.
4. Stop deploys and topology changes until the incident commander clears them.
5. Pick the narrow runbook below and follow its verification steps before
   changing state.

## Standard Evidence Commands

```bash
export SB_PAT_TOKEN=<redacted>
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/leader | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/members | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics | tee /tmp/sandboxd.metrics
sudo journalctl -u sandboxd --since "30 minutes ago" --no-pager \
  | grep -iE 'error|warn|raft|leader|capacity|image|pull|caddy|reconcile'
```

## Drill Cadence

Run these drills on a staging cluster at least monthly:

- Backup restore drill: restore the latest archive into a replacement node.
- Lost quorum tabletop: walk the decision tree without creating `peers.json`.
- Image pull storm drill: point one test workload at a deliberately missing
  image tag and verify backoff alerts.
- Firecracker template health drill: mark a test template `unhealthy` via the
  rebuild endpoint and confirm the rebuild path closes the gauge.
- SLO breach drill: force a create backlog with a bounded load test and verify
  alert, dashboard, and mitigation steps.

Record the result in the drill template included in each runbook.
