# Runbook: SLO Breach

Use this for any sandboxd SLO alert that does not have a more specific active
incident runbook. Start here, then branch to backup/restore, lost quorum, or
image-pull storm if the signals point there.

**On Kubernetes** the chart's PrometheusRule ships the `AerolVM*` alerts
(`setup/runbooks/kubernetes.md`), not the `Sandboxd*` alerts this runbook
covers. Load `setup/prometheus/sandboxd-alerts.yml` as a PrometheusRule of
your own, labelled for your Prometheus.
`setup/alertmanager/sandboxd-alertmanager-example.yml` works as
kube-prometheus-stack's `alertmanager.config` with your receiver URLs: the
issue #1343 drill on kind delivered each alert below to its receiver, the
critical one to the critical receiver, and each resolved notice after.

## SLO Surfaces

| Area | Primary signals |
|---|---|
| Control plane | Raft apply errors, in-flight applies, leader visibility |
| Scheduler | worker lease age/loss, no-admit workers, capacity pressure |
| Create path | queue depth, create errors, create latency buckets |
| Ingress | route lag, reconcile errors, Caddy admin errors |
| Data plane | owner-forward errors, route misses |
| Image pulls | queued pulls, pull errors, backoff rejects |
| Secrets | decrypt errors, key version mismatches |

## First Five Minutes

1. Freeze deploys and topology changes.
2. Identify alert group and affected cluster.
3. Open Grafana dashboard `sandboxd SLOs` (`setup/grafana/sandboxd-slo-dashboard.json`;
   the chart ships only its Kubernetes dashboards, so import this one).
4. Capture evidence:

   ```bash
   export SB_PAT_TOKEN=<redacted>
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/cluster/leader | jq .
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/cluster/members | jq .
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/metrics > /tmp/sandboxd.metrics
   ```

   On Kubernetes the token is in the operator's Secret
   `<cluster>-admin` (key `token`), and the servers' Service `<cluster>-api`
   carries the API port (with the edge on, the gateway Service has only
   443, 80 and 2220). `/v1/metrics` is one pod's numbers; read the
   cluster's in Prometheus instead.

   ```bash
   export SB_PAT_TOKEN="$(kubectl -n aerolvm-system get secret aerolvm-admin -o jsonpath='{.data.token}' | base64 -d)"
   kubectl -n aerolvm-system port-forward svc/aerolvm-api 21212:21212 &
   ```

5. Decide the branch:
   - no leader: [lost-quorum-recovery.md](lost-quorum-recovery.md)
   - image pull metrics high: [image-pull-storm.md](image-pull-storm.md)
   - restore needed: [backup-restore.md](backup-restore.md)
   - otherwise continue below.

## Triage Matrix

| Alert | First action | Escalate when |
|---|---|---|
| `SandboxdRaftApplyErrors` | Inspect leader logs and recent deploys. | any create/expose writes fail. |
| `SandboxdRaftApplyStuck` | Stop new deploys; inspect leader CPU/disk/network. | in-flight apply remains > 5 minutes. |
| `SandboxdWorkerLeaseStale` | Check worker health and mTLS/gossip connectivity. | stale age keeps rising or all workers stale. |
| `SandboxdNoAdmitWorkers` | Check capacity, disk, and drains. `aerolvm top nodes` or `/v1/cluster/members` shows each worker's free CPU now; on Kubernetes the AerolNode FREE CPU column lagged behind it in the drill. Servers and gateways count 0 (they never take a sandbox); before the issue #1343 fix they counted 1 and this alert could not fire. | all creates fail or no workers can uncordon. |
| `SandboxdSandboxDiskHigh` | Find what fills the node's sandbox volume ([Sandbox disk](#sandbox-disk)). | free space nears `SB_DISK_FLOOR_RATIO`, or several nodes fire at once. |
| `SandboxdCreateQueueBacklog` | Determine if backlog is image, capacity, or Raft bound. A registry that sends too slowly holds creates until `SB_CREATE_TIMEOUT_SEC` (600 s) ends them together, so the backlog, and this alert, can clear for a few minutes and come back every 10. | queue grows for > 10 minutes. |
| `SandboxdIngressRouteLag` | Check Caddy admin errors and ingress CPU. The lag counts Raft log entries between the newest placement the node has seen and the newest it installed, not placements: one create after a busy hour can make it thousands. | route lag increases while creates continue. |
| `SandboxdCaddyAdminErrors` | Check Caddy service and admin endpoint. | public URLs fail or route lag grows. |
| `SandboxdCustomDomainCertRetrying` | Find the domain and the reason in Caddy's log ([Custom domain certificates](#custom-domain-certificates)). | many domains fail at once, or every node fires. |
| `SandboxdOwnerForwardErrors` | Check owner node health and advertise URLs. | many sandboxes fail cross-node operations. |
| `SandboxdSecretDecryptErrors` | Check credential encryption key consistency. | failover/recreate workloads cannot start. |
| `SandboxdAPIListShedding` | Find who polls lists; check owner list latency. | the shed rate keeps rising, or other routes slow down too. |
| `SandboxdAPIListTenantRateLimited` | Name the tenant in `/debug/vars` `api_list_gate`; ask it to slow down. | other tenants see `503` too (then it is `SandboxdAPIListShedding`). |

## Control Plane Checks

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/leader | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_raft_apply|aerolvm_raft_snapshot|aerolvm_raft_pipeline|aerolvm_gossip'
sudo journalctl -u sandboxd --since "30 minutes ago" --no-pager \
  | grep -iE 'raft|leader|apply|snapshot|election|error'
```

Mitigation:

- If leader exists and apply errors correlate with one bad request type, stop
  that caller.
- If no leader exists, move to lost-quorum recovery.
- If snapshot errors correlate with disk full, free disk or move the node out
  of service.
- `SandboxdRaftPipelineStall` (`aerolvm_raft_pipeline_stalls_total` for one
  follower, its `key` label, rose by 2 or more in 30 minutes): the leader's
  fast send path to that follower keeps getting stuck. sandboxd resets it
  each time, and the follower catches up the normal way, but a follower that
  keeps rejecting appends needs a look. A single reset after a follower
  restart or a leader change is expected, and single resets on different
  followers (a rolling upgrade) do not fire the alert. The alert names the
  follower; check that node's health, disk and Raft log errors, and the
  leader's journal (`raft replication pipeline send stalled`, `peer=`).
- `SandboxdOwnershipLeaseFileWriteFailing` (Kubernetes worker pods): the
  agent container cannot write `SB_OWNERSHIP_LEASE_FILE`, so the runtime
  container's supervisor freezes the pod's recreate-policy sandboxes when the
  last lease written runs out, even though sandboxd still reaches the leader.
  The agent log says why (`ownership lease file: write failed`). Check that
  the shared folder (`/run/aerolvm`) is mounted in both containers and not
  full. The supervisor thaws each sandbox at the first write that follows a
  successful leader read and proves it still owned.

## Scheduler and Capacity Checks

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/members | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_worker_lease|aerolvm_host_pressure|aerolvm_scheduler'
```

Mitigation:

- Uncordon accidentally drained workers.
- Add workers if capacity pressure is real and sustained.
- Drain workers with stale leases only if they are flapping and causing
  placement retries.
- Do not manually create sandboxes on server/ingress-only nodes.

### Sandbox disk

The node's sandbox volume holds image layers and every sandbox's own files.
`aerolvm_host_pressure_sandbox_disk_free_mb` and `_total_mb` show it; the
`sandbox volume` line in the boot log names its path. When free space drops
below `SB_DISK_FLOOR_RATIO` of the volume, the node refuses new creates with
`503` and `disk floor breached` in the reason, and placement sends creates to
other nodes. Running sandboxes keep running and can still be resized; a
stopped sandbox cannot start on that node until space is freed.

- Find the largest sandboxes on the node and ask their owners to clean up,
  or delete abandoned ones.
- Remove images no sandbox uses (image GC, or the engine's prune).
- Drain the node if one sandbox keeps writing; its files go with it.
- Add disk or nodes if the fill is steady growth, not one runaway sandbox.

## Create Path Checks

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_create_|aerolvm_image_pull_|aerolvm_host_pressure'
```

Mitigation:

- If image-pull signals are high, use image-pull storm runbook.
- If capacity reject reasons dominate, scale workers or reduce requested
  resources.
- If reservation conflicts dominate, check for duplicate idempotency keys or
  client retry behavior.

## Ingress and Data Plane Checks

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_ingress|aerolvm_caddy|aerolvm_owner_forward'
sudo systemctl status caddy --no-pager || true
sudo journalctl -u caddy --since "30 minutes ago" --no-pager || true
```

On Kubernetes, Caddy is the `edge` container of each gateway pod, and the
gateway's `agent` container logs every failed reconcile:

```bash
kubectl -n aerolvm-system logs <gateway-pod> -c agent --since=30m | grep 'cluster ingress reconcile failed'
kubectl -n aerolvm-system logs <gateway-pod> -c edge --since=30m
```

A line such as `bootstrap caddy layer4: get /config/apps/layer4: ...
connection refused` or `no such file or directory` means sandboxd cannot
reach Caddy's admin API on its socket, `/run/aerolvm-caddy/admin.sock` in
the pod (`127.0.0.1:2019` on a chart from before the socket). To restart
Caddy there, delete the gateway pod; the operator starts another, and
clients carry on through the other gateways.
After a restart sandboxd puts back Caddy's `:443` listener (the layer4
app) within seconds; the Caddyfile alone does not have it.

Mitigation:

- Restart Caddy only if admin calls fail and the route table is not actively
  converging.
- Reduce create/expose churn if route lag grows faster than it drains.
- Check `SB_DATA_PLANE_ADVERTISE_HOST` and `SB_CLUSTER_INTERNAL_ADVERTISE`
  when owner-forward errors or route misses appear after topology changes.

List overload (`SandboxdAPIListShedding`, clients seeing `503` with code
`overloaded`): the node is protecting itself, not failing. Each node runs at
most `SB_API_LIST_MAX_INFLIGHT` cluster-wide lists at once
(`aerolvm_api_list_inflight`) and answers the rest `503` + `Retry-After: 1`.
Do not restart sandboxd for it: a restart drops every request in flight and
the load comes straight back. The watchdog does not restart a busy daemon
either: `journalctl -t sandboxd-healthcheck` shows a restart only after 3
failed liveness probes in a row over 90 s. Spread the clients across more
ingress nodes, slow the pollers down, or raise the limit on nodes with more
CPU.

The slots are shared fairly: a tenant (the team or account a credential acts
for; every unscoped caller is `operator`) holds at most
`SB_API_LIST_MAX_INFLIGHT_PER_TENANT` of them (a quarter by default), and
past that its lists get `429` with code `rate_limited`
(`aerolvm_api_list_rate_limited_total`, alert
`SandboxdAPIListTenantRateLimited`) while other tenants keep their share. So
a `503` means several tenants are busy at once or owners are slow, and a `429`
names one noisy tenant. To find it:

```bash
curl -s -H "Authorization: Bearer $SB_PAT_TOKEN" http://127.0.0.1:21212/debug/vars | jq .api_list_gate
```

`busiest` lists the tenants holding or waiting for a slot, most refused first
(`refused` counts since the tenant last went idle). Ask that tenant to poll
less often and honour `Retry-After`. Raise its share only for a legitimate
bursty client; `SB_API_LIST_MAX_INFLIGHT_PER_TENANT=0` turns the per-tenant
share off (one tenant may then take every slot again).

### Owed conntrack flushes

`SandboxdHostPortFlushOwed` means `aerolvm_hostport_flush_owed` has been above
0 for 30 minutes. When sandboxd removes a raw-TCP host port's forwarding
rules, it also flushes the kernel's tracked connections for that port, so
connections that were already open stop reaching the old destination. Here
the rules are gone but the flush failed. The ports wait in
`hostport_owed_flushes`, next to the state database (sandboxd writes a port
there before it deletes the rules, so a crash in between does not lose it),
and sandboxd flushes them again while it runs: every 30 seconds at first,
then less often (up to every 10 minutes) while the flush keeps failing. It
also flushes them on the next removal of the port and on every boot. A
rollback of ingress proxy routing that failed on this is tried again only
at the next boot (the rollback marker stays set until then).

```bash
sudo journalctl -u sandboxd --since "1 hour ago" --no-pager | grep -E 'conntrack flush failed|owed conntrack|will retry next boot'
```

The error says why the flush failed:

- `operation not permitted`: a flush needs `CAP_NET_ADMIN`.
- `conntrack is on but its netlink interface is not`: the kernel tracks
  connections, but the `nf_conntrack_netlink` module that lets sandboxd
  flush them is not loaded. Load it with `sudo modprobe nf_conntrack_netlink`.
  On a host that locks module loading, list `nf_conntrack_netlink` in a file
  under `/etc/modules-load.d/` and reboot.

Fix the cause. Within 10 minutes sandboxd flushes the owed ports on its own,
the file goes away, and the gauge drops to 0. If the log also shows a routing
rollback that failed with `will retry next boot`, restart sandboxd after
that, so the rollback runs again. A restart also flushes the
owed ports at once. A host where conntrack is off
(no `/proc/sys/net/netfilter/nf_conntrack_count`) has nothing to flush and
does not raise this alert. Do not delete the file by hand while the cause is
still there.

## Custom domain certificates

`SandboxdCustomDomainCertRetrying` means Caddy on that node has kept asking
sandboxd about one custom domain for over 5 minutes. Caddy asks before it
loads, orders or renews a custom domain's certificate. Once it holds one that
is not due for renewal, it stops asking. So asks that keep coming mean Caddy
keeps failing to get that certificate. A new domain has no certificate until
it works, and its visitors get TLS errors. A domain whose renewal fails keeps
serving its old certificate until that expires.

Find the domain and the reason in Caddy's log:

```bash
sudo journalctl -u caddy --since "30 minutes ago" --no-pager | grep -E 'could not get certificate from issuer|renewing certificate on-demand failed|will retry|giving up'
```

The error names the domain and what the ACME server said. Common reasons:

- The domain's DNS does not point at this cluster, so the ACME server
  cannot check it. This is the domain owner's setting. Tell them.
- A Let's Encrypt rate limit (`rateLimited`). The error says when you can
  try again.
- The node cannot reach the ACME server.

Fix the cause. Caddy tries again on the next visit to the domain, for a
first order and for a renewal alike: its maintenance check skips custom
domain certificates. For a new domain, the alert ends when the node sees
its certificate stored (the domain's status turns `ready`). For a renewal,
it ends about 15 minutes after the asks stop. One ask is never a
problem: after a restart Caddy asks once for each domain at its first
visit, and it asks once for each renewal.

## Secret Failure Checks

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_secret_decrypt|aerolvm_secret_key_version'
sudo sha256sum /var/lib/sandboxd/credential_encryption.key
```

Mitigation:

- If key hashes differ across nodes, stop failover/recreate work and restore
  the intended cluster-wide key.
- Re-run `configure-ops.yml` only after key consistency is fixed; it does not
  rotate credential keys.

## Recovery Criteria

Declare the SLO breach recovered only after all relevant conditions are true:

- all critical alerts resolved for 15 minutes
- create queue depth back to normal
- worker lease age fresh
- route lag drains to normal
- no new Raft apply errors
- one known-good create/expose/delete smoke test succeeds

Smoke test:

```bash
# Replace with your normal SDK or API smoke create.
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/health | jq .
```

## Post-Incident

Within 24 hours:

1. Attach `/tmp/sandboxd.metrics` samples and relevant journal excerpts.
2. Record the first alert, first user impact, mitigation time, and recovery
   time.
3. Tune alert thresholds if they were noisy or late.
4. Add a staging drill if the response required improvisation.

## SLO Drill

A drill must hold each condition until the receiver has the notice:
Alertmanager sends nothing for an alert that fires and resolves within the
route's `group_wait` (30 s in the example), and the issue #1343 drill lost
one notice that way. `integration-tests/k8s/drills-local.sh slo-breach`
runs this drill on a kind cluster.

| Field | Value |
|---|---|
| Date | |
| Alert tested | |
| Trigger method | |
| Alert fired within expected time | yes/no |
| Dashboard showed signal | yes/no |
| Runbook branch was clear | yes/no |
| Smoke test passed after mitigation | yes/no |
| Alert resolved automatically | yes/no |
| Follow-up fixes | |
