# Runbook: Firecracker Template Health

Use this when Firecracker template push, pull, or rebuild metrics fire. The
template pipeline has three stages and they fail in distinct ways:

1. **Build** - `ImportTemplate` produces `rootfs.ext4`, boots a one-shot VMM,
   and snapshots memory + device state. Failures here flip the row to
   `failed` (terminal) or `ready_no_snapshot` (rootfs ok, snapshot didn't).
2. **Push** - `TemplateArtifactPusher` ships the artifact bundle to AOCR for
   peer nodes to fetch. Failures move `push_state` from `pending` → `error`.
3. **Pull** - peer nodes call `EnsureTemplateLocal` on first create against
   a template they don't have on disk; the puller fetches and extracts.

Snapshot corruption observed on the boot path flips the row to `unhealthy`
and the rebuild path (`RebuildTemplateSnapshot`) re-runs stage 1's snapshot
substep in the background. The rebuild saves to new file names and then
removes the old pair; clones still running on the old snapshot keep it
(their jail holds a hard link, or Firecracker keeps it mapped). Only one VM
saves a given template's snapshot at a time.

A template whose snapshot was saved under another `SB_FIRECRACKER_NESTED_VIRT`
setting than the node's (every template saved before v0.7.8) is saved again
after daemon start, one at a time, without leaving `ready`: the log says
`audit saving template snapshots again for the nested virtualization setting`,
then `audit template snapshot saved again ...` per template. Until its turn,
its clones get the old CPU features, and the warm pool skips it. A save that
fails is logged (`template snapshot not saved again`) and tried again at the
next start; `aerolvm_template_unhealthy` does not move.

## Alerts

- `SandboxdFirecrackerTemplateUnhealthy`
- `SandboxdFirecrackerTemplateRebuildErrors`
- `SandboxdFirecrackerTemplatePushStalled`
- `SandboxdFirecrackerTemplatePushErrored`
- `SandboxdFirecrackerTemplatePullErrors`

## Severity

| Severity | Criteria |
|---|---|
| SEV-1 | Most Firecracker creates fail because templates are unhealthy or pull is broken. |
| SEV-2 | A subset of templates is stuck; healthy templates still serve creates. |
| SEV-3 | Push lag or a single rebuild failure; no create-path impact yet. |

## First Checks

Run on one worker:

```bash
export SB_PAT_TOKEN=<redacted>
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_template_'
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/templates | jq '.templates[] | {id,status,push_state,registry_ref}'
sudo journalctl -u sandboxd --since "30 minutes ago" --no-pager \
  | grep -iE 'template|rebuild|snapshot|firecracker'
```

Classify by which metric is moving:

| Signal | Stage | Likely cause |
|---|---|---|
| `aerolvm_template_unhealthy > 0` and not draining | rebuild | VMM boot fails, CID exhausted, kernel mismatch |
| `rate(aerolvm_template_rebuild_failed_total[10m]) > 0` | rebuild | snapshotter error, disk full, broken rootfs |
| `aerolvm_template_push_pending > 0` for 30m | push | reconciler wedged or AOCR unreachable |
| `aerolvm_template_push_error > 0` | push | structural failure (auth, network, oversize artifact) |
| `rate(aerolvm_template_pull_failed_total[5m]) > 0` | pull | peer fetch failing on consumer worker; sandbox creates blocking |

## Containment

Pick the smallest action that stops amplification:

1. If a single bad template is fanning out failures, pause creates that
   reference it in the caller / control plane.
2. If pull is broken on one worker only, drain that worker from new
   placement so the template-aware gate stops sending Firecracker creates
   there:

   ```bash
   curl -fsS -X POST -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/cluster/nodes/<node-id>/drain
   ```

3. If push is the only failing stage, do not touch creates - push only
   affects new nodes joining or recovering. Buy time, then mitigate.

## Mitigation by Cause

### Unhealthy Templates Not Draining

The startup scanner re-kicks rebuilds for every `unhealthy` row on daemon
start, and `MarkSnapshotCorrupt` kicks an in-process rebuild on first
observer. If the count is stuck:

1. Find which template is stuck:

   ```bash
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/templates \
     | jq '.templates[] | select(.status=="unhealthy") | {id,image,last_rebuild_error}'
   ```

2. Force a rebuild from the operator surface (idempotent, CAS-gated):

   ```bash
   curl -fsS -X POST -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/templates/<id>/rebuild
   ```

   A `412 Precondition Failed` means the row is in a state that's not
   safely rebuildable (`pending`, `building_rootfs`, `snapshotting`, or
   `failed`). For `failed`, delete the template and register it again.

   A `ready_no_snapshot` template is rebuilt from the disk it already has.
   It goes to `unhealthy`, then `snapshotting`, then `ready`. If the
   snapshot fails again, it goes back to `ready_no_snapshot` with the new
   `snapshot_error`, and its disk is unchanged. While it is `snapshotting`,
   creates from it fail on this node (issue #2537). The call answers 412
   for a `ready_no_snapshot` template only when this node takes no
   snapshots (`SB_FIRECRACKER_SNAPSHOT_ENABLED=false`). If the disk itself
   is bad, every rebuild fails the same way: delete the template and
   register it again.

3. If the rebuild keeps failing, check VMM logs and CID allocator:

   ```bash
   sudo journalctl -u sandboxd --since "30 minutes ago" --no-pager \
     | grep -iE 'firecracker|cid|snapshot.*fail'
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/metrics \
     | grep -E 'aerolvm_vmm_|aerolvm_cid_'
   ```

### Push Stalled (pending climbing, error flat)

1. Confirm the reconciler is ticking:

   ```bash
   sudo journalctl -u sandboxd --since "15 minutes ago" --no-pager \
     | grep -iE 'template_push|TemplateArtifactPusher'
   ```

2. If silent, check AOCR reachability from this worker (registry credential
   check uses the same path as the image-pull side; see
   [image-pull-storm.md](image-pull-storm.md)).

3. If reachable but slow, lower fan-out before raising it. Raising fan-out
   during a stall amplifies the problem.

### Push Errored (rows in push_state=error)

1. Identify the failing rows:

   ```bash
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/templates \
     | jq '.templates[] | select(.push_state=="error") | {id,push_error}'
   ```

2. Classify by `push_error` text:
   - `unauthorized` / `denied` → registry credentials; rotate and retry.
   - `payload too large` / artifact size → snapshot is oversized; expected
     after a memory bump, not after a code change.
   - network / timeout → transient; reconciler retries on its own.

3. Rows in `push_state=error` are picked up by the next reconciler tick - no
   manual kick needed unless the underlying cause is fixed and you want
   immediate retry.

### Pull Errors (peer-side fetch failing)

This is the only stage that blocks the boot path. A Firecracker create on a
worker without local artifacts calls `EnsureTemplateLocal` and waits.

1. Identify failing pulls:

   ```bash
   sudo journalctl -u sandboxd --since "15 minutes ago" --no-pager \
     | grep -iE 'template_pull|EnsureTemplateLocal'
   ```

2. Classify:
   - registry auth / network → same as push-side; fix the credential or
     network and the next first-create retries.
   - schema-version refused → the producer is on a newer template format;
     upgrade this worker.
   - checksum mismatch → bit-rot in AOCR or in transit; rebuild the
     template on the producer side.
   - extraction failed mid-way → the puller cleans up the `.partial`
     directory and the next call retries cleanly; disk pressure usually.

3. If a single template is broken cluster-wide, pause creates that
   reference it.

## Recovery Verification

The incident is mitigated when all are true for at least 15 minutes:

- `sum(aerolvm_template_unhealthy) == 0`
- `rate(aerolvm_template_rebuild_failed_total[10m])` is near zero
- `sum(aerolvm_template_push_pending)` returns to its baseline (usually 0)
- `sum(aerolvm_template_push_error) == 0`
- `rate(aerolvm_template_pull_failed_total[5m])` is zero
- a known-good Firecracker create succeeds end-to-end

## Rotation

Rotation saves a template's snapshot again once it is old, so a kernel or
Firecracker upgrade reaches every template without a manual rebuild. Two
settings drive it:

| Setting | New installs (v0.8.0 on) | Nodes installed before |
|---|---|---|
| `SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL` | `24h` | unset: off |
| `SB_FIRECRACKER_TEMPLATE_MAX_AGE` | `720h` (30 days) | unset: off |

"New installs" are: install.sh's first run that turns Firecracker on for a
node; a Terraform cluster made from `config/terraform.tfvars.example` or
`Terraform/examples/from-url`; and the EKS KVM values in the docs
(`hardware-isolation-on-eks.mdx`). sandboxd's own default stays `0`, and no
upgrade changes a node's setting. A node that joins a cluster with a fresh
install.sh run counts as new, so in a cluster made before v0.8.0 a new
node can have rotation on while the older ones have it off. Rotation acts
only on the node's own templates, so the nodes do not conflict. Set the
older nodes the same way with Ansible (below) if you want one setting.

How it runs. Every interval, the node lists its `ready` templates whose
snapshot was last saved more than the max age ago. It queues them on the
same queue as the re-save after a start, which saves one template at a
time. Each template stays `ready` on its old snapshot until the new one is
swapped in, so `aerolvm_template_unhealthy` does not move and creates stay
fast. The log says `audit template rotation queued` for each template, then
`audit template snapshot saved again` with `reason=rotation`. A save that
fails logs `template snapshot not saved again`. The template keeps its old
snapshot, and the next sweep tries again.

Cost. Each save boots one template VM (`SB_FIRECRACKER_TEMPLATE_MEMORY_MB`,
512 MB, and `SB_FIRECRACKER_TEMPLATE_VCPU`, 1, by default) for up to
`SB_FIRECRACKER_TEMPLATE_BUILD_TIMEOUT`. Templates built on the same day go
stale on the same day, and are saved one after another.

What it does not do. A save reuses the template's disk, so a new toolbox
(toolboxd) does not reach the template. Delete the template and create it
again for that.

Check a node's setting. The node logs `template rotation reconciler started`
with the interval and max age when it starts with rotation on. The settings
are in `/etc/sandboxd/sandboxd.env`, and in `/etc/sandboxd/cluster.env` on a
Terraform node; `cluster.env` loads last and wins:

```bash
sudo grep -h -E '^SB_FIRECRACKER_TEMPLATE_(ROTATION_INTERVAL|MAX_AGE)=' \
  /etc/sandboxd/sandboxd.env /etc/sandboxd/cluster.env 2>/dev/null
```

Turn it on or off (`0` is off):

- On running nodes, in place, with Ansible. Empty values, the defaults,
  leave each node as it is:

  ```bash
  ansible-playbook Ansible/playbooks/configure-ops.yml \
    -e sandboxd_firecracker_template_rotation_interval=24h \
    -e sandboxd_firecracker_template_max_age=720h
  ```

- One node: run install.sh again with
  `--firecracker-template-rotation-interval` and
  `--firecracker-template-max-age`. It saves them for later runs.
- Terraform: `firecracker.template_rotation_interval` and
  `firecracker.template_max_age` in `config/terraform.tfvars`. A change
  rewrites the Firecracker nodes' bootstrap, and the next apply replaces
  them. On a running cluster, set the values with Ansible, and change
  tfvars only when you mean to replace those nodes.
- Kubernetes: `worker.extraEnv` in the chart's values.

To stop rotation during an incident, run the Ansible command with both
values set to `0`; Rollback below turns it back on.

## Rollback

These changes are usually mitigations, not configuration. If you drained
workers, uncordon them one at a time once pull errors stop:

```bash
curl -fsS -X POST -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/nodes/<node-id>/uncordon
```

If you disabled the rotation reconciler during mitigation, restore it
through Ansible once the cluster is stable:

```bash
ansible-playbook Ansible/playbooks/configure-ops.yml \
  -e sandboxd_firecracker_template_rotation_interval=24h \
  -e sandboxd_firecracker_template_max_age=720h
```

## Template Health Drill

Use a staging cluster.

| Field | Value |
|---|---|
| Date | |
| Operator | |
| Test template | |
| Failure injected (snapshot corruption / push break / pull break) | |
| Alert fired | yes/no |
| Operator rebuild succeeded | yes/no |
| Unhealthy gauge returned to zero | yes/no |
| Create path recovered | yes/no |
| Follow-up fixes | |
