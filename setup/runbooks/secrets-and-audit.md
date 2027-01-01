# Runbook: Secrets and Audit

Use this when secret-audit or secret-fan-out alerts fire, or when investigating
credential open failures and `failover_ready` staying false.

## Honesty boundary (read first)

On the open-source build:

- The local JSONL audit log (`{Dir(DBPath)}/audit/secrets.jsonl`) is
  authoritative per node.
- **There is no dead-disk durability claim.** Losing a node's disk loses that
  node's audit history permanently. The local writer fsyncs at least once per
  second and again at shutdown, bounding ordinary host-crash loss without
  pretending that a local disk is an external evidence store.
- Cluster fan-out on `GET /v1/sandboxes/{id}/audit` is a **discovery**
  mechanism. It targets the Raft-retained owner history. If that bounded index
  is missing or truncated, the API returns `503` instead of amplifying one
  request into an all-worker fleet scan. It is **not** a durability mechanism
  and cannot recover records that no longer exist.
- Coverage in the API response names which members answered; `partial: true`
  means the page is incomplete — never treat a partial page as full history.

### Enterprise durability (Witness + export)

- **Witness heads ≠ event reconstruction.** An off-node witness
  (`pkg/controlplane.Witness`, wired via `SB_SECRET_AUDIT_EXTERNAL_WITNESS`)
  records chain heads / receipts so retroactive local-file tampering is
  detectable. It does **not** store full audit batches today and cannot rebuild
  the JSONL after disk loss. The open-source build gets a real witness from
  `SB_AUDIT_WITNESS_BACKEND=s3`, an S3 bucket with Object Lock; see
  [S3 audit witness](#s3-audit-witness).
- **Batch export.** Set `SB_AUDIT_EXPORT_BACKEND=webhook` with an `https://`
  `SB_SECRET_AUDIT_EXPORT_URL` and `SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN` (or
  HMAC / mTLS), or `s3` / `bus`, to enable authenticated periodic export
  of new JSONL segments (`Content-Type: application/x-ndjson`). A custom
  `controlplane.AuditExporter` is also supported. In enterprise mode the bearer
  token must contain at least 32 bytes. A configured
  `SB_AUDIT_INGEST_TOKEN` has the same minimum, and so does
  `SB_AUDIT_INGEST_TOKEN_PREVIOUS`; leave the token empty and sandboxd
  makes a 256-bit signing key and keeps it in `audit-ingest.key` beside
  the state DB. To change it, see
  [Rotate the audit ingest key](#rotate-the-audit-ingest-key).
  Receivers must honor `Idempotency-Key`; it includes the node, byte offset,
  and a payload digest so retries deduplicate without colliding after retention
  rewrites reset the local byte offset.
- Enterprise deployments **must** configure an off-node event exporter.
  Witness is an additional tamper-evidence control, not a substitute for the
  reconstructable event stream. This is enforced at boot: with
  `SB_ENTERPRISE_MODE=true` the daemon refuses to start unless the backend is
  `webhook`, `s3` or `bus`, or a programmatic `controlplane.AuditExporter` is
  wired. `noop`, `stdout` and `file` all keep the evidence on the node that
  produced it, so disk loss takes the history with it — "an exporter is
  configured" is not the bar, "the evidence leaves the node" is.
- See `controlplane.Witness` / `AuditExporter` / `HasExternalWitness` and the
  enterprise boot checks around `SB_SECRET_AUDIT_EXTERNAL_WITNESS` and
  `SB_SECRET_AUDIT_EXPORT_URL`.

If no export URL is configured, **disk loss loses events** that lived only on
that node's JSONL (already the open-source honesty boundary).

See also recipient-set repair and cluster identity requirements in
[`docs/.../cluster-secrets.mdx`](../../docs/src/content/docs/cluster-secrets.mdx).

**Peer auth honesty:** cluster mode requires `SB_CLUSTER_TLS_DIR`. Internal
secret, audit, recovery, and Raft-forward traffic uses the dedicated mTLS
listener; the server requires a certificate signed by the cluster CA and there
is no retry downgrade after a TLS failure. Every node certificate must carry a
`node:<SB_NODE_ID>` SAN; common-name/shared-SAN compatibility is not accepted.
Atomically replacing `node.crt` and `node.key` hot-reloads the pair on the next
TLS handshake, while existing connections drain naturally. The fleet PAT
remains a second operator credential, so protect and rotate it as well.
Enterprise cluster startup also refuses `ca.key` in `SB_CLUSTER_TLS_DIR`.
Keep the CA signing key with an offline signer or HSM; the daemon runtime needs
only `ca.crt`, `node.crt`, and `node.key`.

## Alerts

| Alert | Meaning | First action |
|---|---|---|
| `SandboxdSecretAuditSinkUnavailable` | The local audit writer cannot persist evidence | Restore directory/disk access; strict-boot nodes will remain down until healthy |
| `SandboxdAuditEventsDropped` | Audit buffer overflowed; gap markers were written | Check disk / audit I/O latency; inspect JSONL for `result=gap` |
| `SandboxdSecretFanoutFailures` | Async sealed-blob peer push/delete failed | Check peer health, PAT, and `failover_ready` on recent HA creates |
| `SandboxdSecretDeleteOutboxStalled` | A delete job is still unacknowledged after 15 minutes | Check recipient membership, internal API auth, and network reachability |
| `SandboxdSecretDeleteOutboxBacklogHigh` | More than 10,000 durable deletes are queued | Restore recipients and verify the bounded reconciler is draining |
| `SandboxdStorageOwedNoJob` | The owners have owed deletes to a node for 30 minutes, and no storage job is open for it | Find out where the node went: [deletes owed with no job](#deletes-owed-with-no-job-sandboxdstorageowednojob) |
| `SandboxdSecretPutOutboxBacklogHigh` | Durable create-path peer PUTs are queued (`aerolvm_secret_put_outbox_pending`) | Check peer health/mTLS; put-outbox uses the same bounded worker pool as delete reconcile |
| `SandboxdSecretPutOutboxFailures` | Put-outbox persist/reconcile failed (`aerolvm_secret_put_outbox_failures_total`) | Inspect disk/SQLite and peer reachability; creates retract when the initial journal fails |
| `SandboxdSecretAuditExportFailing` | Off-node event batches are not being accepted | Restore receiver connectivity/auth before local disk loss exceeds the recovery objective |
| `SandboxdAuditWitnessShipFailing` | Heads have not reached the witness for 15 minutes (`aerolvm_secret_audit_witness_healthy` is 0 and failures keep rising) | Fix the path to S3, the node role's witness grants or the bucket policy (the log names the error). Do not restart the node until the witness answers: boot validation needs it |
| `SandboxdAuditFsyncSlow` | Over 1% of the audit fsyncs took more than 100 ms for 10 minutes: every durable audit write, and every move's handoff pin, waits on a slow disk | Check the disk under the audit folder: [slow audit disk](#slow-audit-disk-sandboxdauditfsyncslow) |
| `SandboxdAuditMoveHandoffUnpinned` | Moves went on without their handoff pinned in the witness: once the node is gone, verify cannot prove those records came from it | Read the log line's reason: [handoffs not pinned](#handoffs-not-pinned-sandboxdauditmovehandoffunpinned) |
| `SandboxdAuditMoveImportUnwitnessed` | Moved records were written with no witnessed head on the record before them: once retention cuts the moves' oldest records, verify reports them as not proven | Read the log line's reason: [imports without a witnessed head](#imports-without-a-witnessed-head-sandboxdauditmoveimportunwitnessed) |
| `SandboxdAuditWitnessForeignHead` | This node's witness key holds a head this node did not ship (`aerolvm_secret_audit_witness_foreign_head_total` rose) | Check for a duplicate `SB_NODE_ID`, then treat it as a security incident: [foreign head](#foreign-head-sandboxdauditwitnessforeignhead) |
| `SandboxdClusterCertExpiring` | Node (<14 days) or CA (<30 days) certificate approaches expiry | Sign a fresh node pair and atomically replace `node.crt`/`node.key`; prefer ≤90-day leaf certs |
| `SandboxdClusterCAKeyOnTooFewServers` | Fewer than two servers hold the cluster CA key, so losing one machine stops every join and certificate renewal | `sudo sandboxd adopt` on each server without it: [cluster CA key on too few servers](#cluster-ca-key-on-too-few-servers) |
| `SandboxdClusterRaftLegacyCertificates` | A server took a Raft connection from a certificate that names no role | [Raft peer certificates](#raft-peer-certificates) |
| `SandboxdClusterRaftPeerRefused` | A server keeps refusing Raft connections | [Raft peer certificates](#raft-peer-certificates) |
| `SandboxdSecretProviderCanaryFailing` | Provider boot/runtime canary is down; with wrapped custody the node also cannot see a revoke | Check the key store's reachability and this node's grants; consider `SB_SECRET_PROVIDER_STRICT_BOOT` |
| `SandboxdServerKeyPlaintext` | An enterprise node keeps its server key in plaintext | [Wrap it](#server-key-in-plaintext) |
| `SandboxdKeyRevoked` | The customer's key store revoked the key; the node stopped | [Key revoked](#key-revoked) |
| `SandboxdKeyVersionRetiredInUse` | Rows are on a key version the key store no longer decrypts | [Re-enable the version](#retired-key-version-in-use) |
| `SandboxdKeyStoreThrottling` | The key store throttles over 5% of calls | [Raise its limit](#key-store-throttling) |
| `SandboxdRootHelperRefusal` | The root helper refused a call from sandboxd: drift between the two, or a compromised sandboxd asking for root | Read the helper's own log on that node, then compare versions: [root helper refusal](#root-helper-refusal-sandboxdroothelperrefusal) |
| `SandboxdWasmAuditCapabilityExpiring` | Running WASM sandboxes hold an egress audit capability that runs out within a week, or none this sandboxd handed them: the hand-over keeps failing | [WASM audit capabilities](#wasm-audit-capabilities-sandboxdwasmauditcapabilityexpiring) |
| `SandboxdAuditIngestUnknownKey` | The ingest or the spill drain refused WASM egress records signed by a key this node does not hold | Expected after a hard cut until old workers are recreated; otherwise a security incident: [unknown ingest key](#unknown-ingest-key-sandboxdauditingestunknownkey) |

## Raft peer certificates

The Raft transport (port 7000) requires a server certificate, accepted and
dialed (`internal/cluster/raft_peer.go`). A certificate that names a role
other than `server` is refused, and so is one for a removed node. When a
server dials an address that is a server in its Raft configuration, the
answer must name that server.

**`SandboxdClusterRaftLegacyCertificates`.** A certificate with no role
(signed by `cluster-sign-node.sh`) is still taken when the cluster holds no
record of the node, counted in
`aerolvm_cluster_raft_legacy_cert_handshakes_total`, and logged once a
minute per peer. To clear it:

1. Run `sudo sandboxd adopt` on the seed, then on every other server. Each
   node then renews at two thirds of its certificate's life, and the new
   certificate names its role.
2. Wait until every server has logged `cluster: node cert renewed` since
   you ran `sandboxd adopt`. The alert clearing is not the signal: it
   clears as soon as the cluster has a record of each node, long before
   the certificates renew. Then set `SB_CLUSTER_RAFT_REQUIRE_ROLE=true` on
   one server at a time: set it, restart that server, and check that it is
   back in the cluster before you go on to the next. Turned on too early,
   it stops a server from starting: a server whose own certificate does
   not name `server` refuses to start, and its log says why.

**`SandboxdClusterRaftPeerRefused`.** `aerolvm_cluster_raft_peer_refusals_total`
counts refusals by reason (`key`); the server's log names the peer:

| `key` | Meaning | First action |
|---|---|---|
| `not_server` | The certificate names worker, ingress or an unclear role | Find the machine at the peer's address. A server with that certificate needs a server certificate (rejoin it with a server join token) |
| `record_not_server` | A certificate with no role, from a node the cluster admitted as worker or ingress | Same as `not_server` |
| `no_role` | A certificate with no role, and `SB_CLUSTER_RAFT_REQUIRE_ROLE` is on | Re-sign that server (step 1 above), or turn the switch off until it renews |
| `tombstoned` | The node was removed, or its key revoked | Stop sandboxd on that machine, or rejoin it with a new join token |
| `wrong_node` | The address is server A in the Raft configuration, and the answer named server B | Check for two nodes sharing an address, or a stale Raft configuration (`aerolvm get nodes`) |
| `no_node_id` | The certificate names no `node:<id>` | Re-sign the node's certificate |

## Cluster CA key on too few servers

`SandboxdClusterCAKeyOnTooFewServers` fires when fewer than two servers of a
cluster hold the cluster CA key for 30 minutes. Each server says 1 or 0 in
`aerolvm_cluster_ca_key_held`. The key signs every join and every node
certificate renewal. It stays quiet on a one-server cluster, which has no
second server to hold a copy.

The rule counts servers per Prometheus job, so it expects one job per
cluster, as in the setup Prometheus. If you scrape several clusters under
one job (the docs' dashboard page shows a single `sandboxd` job), group by
your cluster label instead: change `by (job)` in both halves of the rule.
Otherwise the clusters count as one.

Why a server can lack it: a server that joined with a join token got the key
in the join answer. Servers that joined with the old two-pass
`cluster-join.sh`, on any version, did not: the seed signed their CSR with
`cluster-sign-node.sh` and kept the key. Such servers are in:

- a cluster built with `cluster-init.sh` and `cluster-join.sh`;
- a cluster built by the Terraform module with `one_line_join = false`. That
  is the default in `Terraform/root`, so it is every cluster built from a
  checkout with `scripts/terraform.sh` that did not set it to true, and
  every Terraform cluster without a domain.

On such a cluster the seed can be the only server with the key. If the seed's
machine is lost, no node can join and no node can renew its certificate.
Node certificates last 90 days. When they run out, Raft stops.

**Check** each server, as root:

```sh
sudo test -s /etc/sandboxd/cluster-ca/ca.key && echo held || echo missing
```

That is the default CA folder; `SB_CLUSTER_CA_DIR` moves it. Or run
`aerolvm describe node <server>`: its `CA key:` row says `held` or
`missing`.

**Fix**, while a server that holds the key is running. From v0.8.0, a
server whose CA folder has no `ca.key` fetches the key by itself: 10 seconds
after sandboxd starts, then again after a longer wait each time, at most 10
minutes, until it has it. Its log then says `cluster: this server holds the
CA key now`. To do it at once, or on an older version, run this on each
server that lacks it:

```sh
sudo sandboxd adopt
```

Both fetch the key from a server that holds it, over the cluster port
(7002), and save it in this server's CA store. Running adopt again is safe.
The alert clears once two servers say 1 (it looks back 30 minutes).

A server whose CA folder is unreadable, or holds another cluster's CA, does
not fetch: its log says why at start. Fix the folder, then run adopt.

If no running server holds the key (the seed is gone), use a saved copy: a
`sandboxd backup` archive of the seed (it holds the config folder, and with
it the default CA folder), or the
copy you moved to a vault when `cluster-sign-node.sh` advised it. This is the
cluster's CA private key: keep the copy root-only (mode 0600). Run
`sudo sandboxd adopt --ca-key <file>` on each server, then delete the copy:
adopt saves its own. With no copy anywhere, no node can join or renew. There
is no tool to replace the cluster CA in place, so plan a new cluster before
the node certificates run out.

A cluster whose certificates come from an external CA holds no key on any
node, by design. Its servers send no `aerolvm_cluster_ca_key_held`, so this
alert never fires there, and `aerolvm describe node` says
`none: an external CA signs`.

## Audit export connectors

`SB_AUDIT_EXPORT_BACKEND` selects `noop` | `stdout` | `file` | `webhook` | `s3`
| `bus` (design: `plans/audit-export-connectors.md`; defaults:
`setup/config-defaults.md`). The first three are on-node only and are rejected
under `SB_ENTERPRISE_MODE=true`. The split copies kube-apiserver: Raft holds only
live placement and a short-grace deleted-sandbox routing stub; the local JSONL
is the buffer; the backend carries history. Nothing here runs on a sandbox
request path.

What to expect and check:

1. **At-least-once.** A crash between the receiver's ack and the local cursor
   write re-sends a batch with the **same** `Idempotency-Key` /
   `X-Aerol-Audit-Batch-ID`; the S3 key is that id. Receivers dedupe on it or
   on `event_id`. Duplicates are normal after a restart, never a corruption sign.
2. **Lag, never loss.** A failing backend makes
   `aerolvm_audit_export_lag_bytes` grow and `aerolvm_audit_export_backend_healthy`
   read 0 (alerts `SandboxdAuditExportLagging` / `SandboxdAuditExportFailures`).
   Retention refuses to rotate unexported bytes, so disk grows until the
   receiver recovers. Fix the receiver; do not shrink retention to "free" disk —
   that discards evidence the backend never got.
3. **Backoff.** After a failure the tailer waits (exponential, jittered, capped
   by `SB_AUDIT_EXPORT_MAX_BACKOFF`) before retrying; the log line says
   `retry_in`. This is expected during a receiver outage.
4. **Every record carries `owner_ref` and `incarnation_id`**, so a downstream
   store can authorize and partition without asking the cluster.
5. **Post-delete reads.** For `SB_AUDIT_DELETED_GRACE` after a delete, any
   ingress can still route `GET /v1/sandboxes/{id}/audit` to the evidence
   nodes. After that (or when the stub index hit `SB_AUDIT_DELETED_INDEX_MAX`),
   the cluster answers 404/503 and the export backend is the source of record.
   The evidence node itself keeps serving from its own `sandbox_audit_acl`
   row for `SB_SECRET_AUDIT_RETENTION_DAYS`.
6. **A node that stops.** After the writer closes, the node ships what the
   tailer had not, for up to `SB_AUDIT_EXPORT_SHUTDOWN_DRAIN` (3s), ignoring
   the backoff; a witness or export pass still in flight is cancelled
   first (each stop waits at most 250 ms; the next start ships the
   witness head again). The log
   says `caught up at shutdown` or `did not catch up at shutdown` with
   `lag_bytes`. On Kubernetes the operator also waits (up to 5 minutes,
   never past the decommission deadline plus 12 minutes, and inside the EKS
   limit on `eks-managed` pools) for a decommissioned worker's export to
   reach zero lag before it deletes the pod, reading
   `GET /v1/cluster/nodes/{id}/audit-export` through a server. An
   `AuditExportBehind` warning event on the `AerolNode` (one per
   decommission) means it gave up: the bytes it names were on the pod's
   disk only. Search what did ship with
   `aerolvm audit search --export ... --node <id>`.

## Boot verification and `secrets.verified`

Every boot verifies the local chain before the writer opens. With
`SB_SECRET_AUDIT_BOOT_VERIFY=full` (default) that is one pass over the whole
file — O(retained volume) in time, O(1) in memory; the boot-time witness
check reuses that pass (it probes for the locally recorded witness tip), so a
node with an external witness does not read the file a second time.

With `checkpoint`, the writer keeps `secrets.verified` next to the log: the
offset, record, and head of the last fsync. Boot re-reads only that record
and what follows it, opens the writer, and then runs the same full pass an
operator can request with `POST /v1/audit/verify` in the background:

- `secret audit chain verified from checkpoint; full verification continues in
  background` at boot, then `secret audit chain fully verified after checkpoint
  boot` — normal.
- `secret audit chain failed full verification after checkpoint boot` (alert
  `SandboxdAuditChainBroken`, critical): the prefix boot trusted does not
  verify. Local audit reads answer `503`, the read index is off, appends
  continue (they link from the checkpoint). Capture the file; the log line
  and `POST /v1/audit/verify` name the offset.
- A stale sidecar (retention rewrote the file, the record is gone, or it
  points past EOF) is ignored: boot reads everything, then re-pins it.
  `aerolvm_secret_audit_boot_witness_provisional_total` counts boots that
  accepted a witnessed head on the local receipt because it lay in the
  trusted prefix; the background pass proves it.

Do not delete `secrets.verified` to "force" a full check — set the mode to
`full` for one boot, or call `POST /v1/audit/verify`.

### Rolling back below the audit-caller release

Records carry a hash-covered `caller` (who caused the record, and `via`, the
edge node a forwarded request came through) and, on API action records, a
hash-covered `request` (the call: method, route, status, digest). The same
release writes new record kinds: `api`, `auth_denied` and `api_flood_mode`.
A binary from before that release drops the fields when it reads a record,
computes a different hash, and so fails boot verification on any log holding
one; an older `aerolvm audit verify` or `aerolvm audit search` fails the same
way. Upgrade the CLI first. The fields and the kinds share one gate, so
everything below applies to all of them.

- **When a node starts writing it.** A single node: from its first secret
  open after the upgrade. A cluster node: only once every live gossip member
  (servers, workers and ingress) advertises the release, and never while it
  knows only itself and still has peers to join. During a rolling upgrade no
  node writes it, so rolling the first nodes back is safe.
- **Rolling back once it is written** is not supported. The older binary
  refuses to boot under `SB_SECRET_AUDIT_STRICT_BOOT=true` (always the case
  in enterprise mode). With strict boot off it starts, but its audit writer
  stays unavailable and every record is dropped and counted in
  `aerolvm_audit_events_dropped_total` until the node runs the newer release
  again. Roll back no further than this release.

An **empty** local chain is a failure, not a clean bill of health, whenever
something still remembers a chain: the external witness holds a head for this
node, or `witness_receipts.jsonl` records a head this node shipped. Deleting
the log is the cheapest tamper there is, and it used to short-circuit
verification before the witness was ever consulted. A node genuinely rebuilt
from scratch under the same node id therefore fails witness verification —
evidence loss is an event someone signs off on, not something the daemon
papers over. With an Object Lock witness the old head can never be cleared,
so the recovery is to bring the node back under a new id:
[Rebuild a node under a new SB_NODE_ID](#rebuild-a-node-under-a-new-sb_node_id).

## S3 audit witness

The witness keeps each node's audit fingerprint (the hash-chain head) off the
node, in an S3 bucket with **Object Lock**. Object Lock means nobody can change
or delete a stored version until its lock ends, not even the node that wrote
it. Design: `plans/open-audit-witness.md`. Settings and their defaults:
`setup/config-defaults.md`, "Audit witness".

**What it proves.** Someone who takes over a node *after* a head was stored
cannot rewrite or delete the history that head covers without being caught.
The node refuses to boot, and `aerolvm audit verify` reports FAIL.

**What it does not prove.**

- Records written since the last ship. Heads ship every
  `SB_SECRET_AUDIT_WITNESS_INTERVAL` (30 s), so the newest 30 seconds can be
  rewritten.
- A node that was already compromised when it wrote. It can witness a forged
  chain from the start.
- That a newer head is honest. A compromised node can store a new head that
  matches a rewritten chain, and the boot check reads only the latest head.
  The offline verifier catches this, because it checks every head ever stored.
- Who wrote a head. See [foreign head](#foreign-head-sandboxdauditwitnessforeignhead).

The witness stores fingerprints, not records. It cannot rebuild a lost log.
Pair it with an off-node export (`SB_AUDIT_EXPORT_BACKEND=s3`, `webhook` or
`bus`). Enterprise mode requires both.

### Bucket recipe

Terraform builds all of this with `audit_witness_enabled = true`
(`Terraform/audit_witness.tf`; lock mode `witness_lock_mode`, lock length
`witness_lock_days`). The installer never creates a bucket. By hand:

1. **Create the bucket with Object Lock on.** Turning on Object Lock at
   creation also turns on versioning, which it needs. Use the bucket for the
   witness alone: its default lock applies to every object in it.
2. **Add a default retention rule.**
   - **Compliance mode for production.** No one can delete a version before
     its lock ends, not even the AWS account root.
   - **Governance mode for trials.** A principal with
     `s3:BypassGovernanceRetention` can delete versions early, which is what
     lets you remove a trial bucket. The node role must never hold it.
   - **Days: at least `SB_SECRET_AUDIT_RETENTION_DAYS`** (default 30). A head
     must outlive the local records it vouches for. The lock length also
     limits how far back the verifier can see heads.
3. **Add a lifecycle rule that expires noncurrent versions** after the lock
   period. Every ship adds a version, so without it the bucket grows forever.
   Never expire current versions; the newest head of each day must stay. S3
   never expires a version that is still locked.
4. **Block public access and turn on default encryption.**
5. **Give the node role exactly this.** `<prefix>` is
   `SB_AUDIT_WITNESS_S3_PREFIX` (default `witness/`).

   | Effect | Actions | Resource |
   |---|---|---|
   | Allow | `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion` | `arn:aws:s3:::<bucket>/<prefix>*` |
   | Allow | `s3:ListBucketVersions`, `s3:GetBucketVersioning`, `s3:GetBucketObjectLockConfiguration` | `arn:aws:s3:::<bucket>` |
   | Allow | `s3:ListBucket`, with no `s3:prefix` condition | `arn:aws:s3:::<bucket>` |
   | Deny | `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutObjectRetention`, `s3:PutObjectLegalHold`, `s3:BypassGovernanceRetention` | `arn:aws:s3:::<bucket>/*` |
   | Deny | `s3:PutBucketObjectLockConfiguration`, `s3:PutBucketVersioning`, `s3:PutLifecycleConfiguration`, `s3:PutBucketPolicy` | `arn:aws:s3:::<bucket>` |

   `s3:ListBucket` is not optional. Without it, S3 answers a read of a missing
   key with 403 instead of 404. A first boot on an empty bucket then fails,
   and so does any boot after the node was down across UTC midnight. Do not
   limit it with an `s3:prefix` condition: a read carries no prefix, so S3
   would not count the grant and would still answer 403. Use a bucket that
   holds only the witness.
6. **Turn on CloudTrail S3 data events** (write events) for the bucket. An S3
   version does not record who wrote it. CloudTrail does, and it is the only
   way to attribute a foreign head.
7. **Set the settings on every node**, with an `SB_NODE_ID` that is unique
   among nodes sharing the bucket. Installer: commented out in
   `/etc/sandboxd/sandboxd.env`. Ansible: `sandboxd_audit_witness_*` and
   `sandboxd_node_id`. Terraform: automatic (the node id is
   `<cluster_name>-<node>`).

Turning the witness on for a node that never shipped to a witness is safe: the
first boot finds the bucket empty for that node and stores its current head.
Moving a node from another witness to S3 is not: its local receipts name heads
the new bucket never saw, and that is treated as lost evidence. Bring such a
node over under a new id ([rebuild](#rebuild-a-node-under-a-new-sb_node_id)).

The node role is shared by every node in a Terraform cluster, so one node can
write a version into another node's key. It cannot erase the other node's
history; the lock stops that. Limiting each node to its own key needs the
writer's AWS identity in the key, which is a future layout change
(`TODOS.md`, "Per-node witness write scoping"). Until then, CloudTrail is how
you find the writer.

### Boot refusals

sandboxd checks the bucket at every boot, within 30 seconds. If a check fails,
it refuses to start, and the error names the fix.

| The error names | What it means | Fix |
|---|---|---|
| Versioning not enabled | The bucket was not made for Object Lock | Create a new bucket with Object Lock on (simplest), or enable versioning and then Object Lock on this one |
| Object Lock not enabled | Nothing stops a delete or an overwrite | Same as above |
| No default retention rule | Heads are stored unlocked | Add a default retention rule with a mode and days |
| Retention shorter than `SB_SECRET_AUDIT_RETENTION_DAYS` | A head could expire before the records it vouches for | Raise the bucket's default days (it applies to new versions), or lower `SB_SECRET_AUDIT_RETENTION_DAYS` |
| `s3:ListBucket`, at the missing-key probe | S3 answered 403 for a key that does not exist | Grant `s3:ListBucket` on the bucket, without an `s3:prefix` condition |
| `s3:BypassGovernanceRetention`, after the canary delete | sandboxd stored a test version and deleted it, the way an attacker would. The delete worked, so the lock does not protect this node | Remove bypass from the node role and add the Deny statements. Check that no other policy grants it |
| `s3:DeleteObject`, after the canary delete marker | sandboxd then deleted the test key without a version id and got a delete marker. Object Lock does not block that, so this node could hide its newest head | Deny `s3:DeleteObject` on the node role (the Deny statements above do) |
| The canary delete failed with something other than AccessDenied | sandboxd cannot prove deletes are blocked | Fix the cause in the message (region, network, endpoint). An unknown answer is never treated as safe |
| A check and the bucket, after 30 seconds | S3 did not answer in time | Fix the path to S3 (VPC endpoint or NAT), the region or the endpoint |
| `SB_NODE_ID`, at config load | The witness is set, but the id is empty or `standalone` | Set a unique `SB_NODE_ID` |
| An empty local log while the witness holds a head | The log is gone, but the witness remembers a chain | [Rebuild a node under a new SB_NODE_ID](#rebuild-a-node-under-a-new-sb_node_id) |
| `secret audit witness mismatch: local_head=… witnessed_head=…` | The newest stored head is not in the local chain | [Witness mismatch](#witness-mismatch) |
| A delete marker on the newest head | Someone tried to hide the head. The node role cannot do this | [Witness mismatch](#witness-mismatch), step 4 |

An S3 outage blocks restarts whenever a witness is configured. That is on
purpose: a node that cannot reach its witness cannot prove its log is intact. A node that is
already running keeps working through an outage. Its ships fail,
`aerolvm_secret_audit_witness_healthy` drops to 0 and
`aerolvm_secret_audit_witness_failures_total` rises. Records keep landing in
the local log, and the next ship catches up.

Each boot stores one canary version under `<prefix>canary/`. It stays locked
for the lock period, then the lifecycle rule removes it.

### Witness mismatch

`secret audit witness mismatch` means the newest stored head is not in this
node's local chain. Either the local log changed (edited, rolled back, or
restored from an old backup), or someone else stored a newer head in this
node's key.

1. **Do not edit, delete or "repair" anything.** Copy the audit directory
   somewhere safe: `secrets.jsonl`, `witness_receipts.jsonl`,
   `witness_tip.json` and `secrets.verified`, next to the log
   (`/var/lib/sandboxd/audit/` by default).
2. **List the node's stored heads** (`witness/` is the default prefix):

   ```bash
   aws s3api list-object-versions --bucket <bucket> \
     --prefix "witness/node=<SB_NODE_ID>/"
   ```

   There is one key per UTC day, and the newest day sorts last. Within a key,
   the version marked `IsLatest` is the newest. Each version's body names its
   `node_id` and `head_hex`; read one with `aws s3api get-object --version-id`.
3. **Compare the newest `head_hex` with `witness_receipts.jsonl`.**
   - It is one this node shipped: the local log changed. That is tampering, or
     a restore from an old backup. Run the [verifier](#offline-verification-aerolvm-audit-verify)
     over a window that covers the change, and keep the node down until you
     know which.
   - It is not one this node shipped: someone else wrote it. Go to
     [foreign head](#foreign-head-sandboxdauditwitnessforeignhead).
4. **A delete marker** on the newest day's key also stops boot. The node role
   cannot create one, so someone with wider rights did. Find them in
   CloudTrail. The locked versions under the marker are intact. After the
   investigation, an administrator (never the node role) can delete the
   delete marker itself, which makes the head current again.

To bring the node back:

- **The newest head is foreign, and the local log is intact** (the verifier
  agrees): an administrator can restore the node's own head as the newest
  version. Fetch the body of the node's last own version, then store it as a
  new version of today's key
  (`witness/node=<SB_NODE_ID>/day=<UTC yyyy-mm-dd>/head.json`) with
  `aws s3api put-object --checksum-algorithm SHA256 --body <file>`. A bucket
  with a default lock refuses an upload without a checksum.
- **Anything else:** [rebuild under a new SB_NODE_ID](#rebuild-a-node-under-a-new-sb_node_id).

Either way, the foreign or stale version stays locked as evidence, and the
verifier keeps reporting FAIL for any window that contains it. Record the
incident.

### Foreign head (`SandboxdAuditWitnessForeignHead`)

Before every ship, idle or busy, a node reads its own key. If the newest head
there is neither its current head nor the last head it shipped, it counts that
in `aerolvm_secret_audit_witness_foreign_head_total`, logs a warning naming both
heads, and then ships as usual. A missing head after a successful ship counts
the same way. `SandboxdAuditWitnessForeignHead` fires on any increase.

What it means:

- Someone wrote into this node's key. That is another node using the shared
  role, a second server configured with the same `SB_NODE_ID`, or anyone
  holding the node role's credentials.
- It fires on the victim's next tick, whether the victim is idle or busy.
- A read error is not counted. An S3 blip shows in the failures counter and
  the healthy gauge instead, and pages nobody here.
- The first ship of each UTC day re-ships an unchanged head on purpose. That is
  not counted.

What it does not prove:

- **Who wrote it.** S3 versions carry no writer. Use CloudTrail S3 data events
  on the witness bucket: the caller is the node role's session, and an EC2
  instance-role session is named after the instance id. Terraform's `nodes`
  output maps instance ids to node names.
- **That every foreign write was seen.** A write that lands between the
  victim's read and its own write is buried under the victim's version. No
  alert fires. Only the verifier sees it, as a FAIL.
- **That the node will refuse to restart.** After the alert, the node's next
  ship puts its own head back on top, so it boots normally. A restart is
  refused only if the foreign head is still the newest, for example when the
  node was down as it landed.

What to do:

1. **Check for a duplicate `SB_NODE_ID`** among the servers that share the
   bucket. That is the common honest cause. Rebuild one of them under a new id.
2. **Otherwise, treat it as a security incident.** Find the writer in
   CloudTrail and isolate it. Its own node is suspect too.
3. **Run the verifier** over a window that covers the alert. Expect FAIL naming
   the foreign head, and keep the report with the incident.

### Rebuild a node under a new SB_NODE_ID

Use this when a node's disk was lost or replaced, or its audit log is gone,
and boot refuses because the witness still holds a head for its id. Object
Lock forbids clearing that head, by design. So the node comes back under a new
id, and the old id's locked history stays in the bucket as the record of the
loss. Write down the old id, the new id, the time and the reason.

**Single server:**

1. Stop sandboxd. If the disk survived, move the old local receipts aside and
   keep them: `witness_receipts.jsonl` and `witness_tip.json` in the audit
   directory. They name heads stored under the old id, and boot treats them as
   proof that a chain existed.
2. Pick a new id that is unique among servers sharing the bucket, for example
   `web-1-r2`.
3. Set `SB_NODE_ID=<new id>` in `/etc/sandboxd/sandboxd.env` by hand. Ansible's
   `sandboxd_node_id` refuses to change an existing id on purpose; it can set
   the id on a freshly installed server that has none yet.
4. Start sandboxd. The witness holds nothing for the new id, so the first boot
   stores the current head.

**Cluster node:** the node id is also its Raft member id and the `node:<id>`
name in its certificate, so the node leaves the cluster and joins again.

1. From your laptop, remove the old member:

   ```bash
   aerolvm delete node <old-id>
   ```

   It refuses a member that still owns sandboxes and is still gossiped
   alive; add `--force` only when you are sure the old node is down.
   Sandboxes the old node owned are gone unless they asked for failover, as
   with any removed member. The old id and its key are denied until a fresh
   join.
2. On the rebuilt host, stop sandboxd and move the old receipts aside, as in
   step 1 above. Then run `sudo sandboxd reset --yes`, which removes the old
   cluster files, certs and Raft data.
3. Join under the new id with a fresh token:

   ```bash
   aerolvm join-command --role <its role>
   ```

   Run the printed line on the host with `--node-id <new-id>` added at the
   end. The servers sign a cert for `node:<new-id>`; nothing is copied by
   hand.
4. On a Terraform cluster the id is `<cluster_name>-<name>`. Add the
   replacement under a new name in `nodes` and remove the old entry, instead
   of reusing the name.

### Offline verification (`aerolvm audit verify`)

The boot check reads only the newest head. The verifier checks every stored
head inside a time window against the evidence: the export and, if you give
it, each node's local log. Run it from a machine outside the cluster, with
read-only access. Terraform can create that policy
(`audit_witness_auditor_policy_enabled = true`, output
`audit_witness_auditor_policy_arn`).

```bash
aerolvm audit verify \
  --witness s3://<witness-bucket>/witness/ \
  --since 720h \
  --export s3://<export-bucket>/<SB_AUDIT_EXPORT_S3_PREFIX>
```

- **`--since` is required.** It takes an RFC 3339 time or a duration such as
  `720h`. Every head newer than it must be reached by the evidence, or the
  result is FAIL. Older heads are listed, not checked. The window comes from
  you, not the node, because a node that controls its own export could delete
  the oldest batches to shrink the check.
- **Keep exports at least as long as the window you verify.** If the oldest
  batches inside the window are gone, the result is FAIL. Keep the window no
  longer than the witness lock too: older noncurrent heads have expired. The
  integration suite's export bucket expires objects after 3 days, which suits
  tests and is too short for an audit.
- **Evidence.** `--export s3://…` reads an S3 export. For a `webhook` or `bus`
  export, save the NDJSON batches your receiver got and pass `--export-dir
  <dir>`. Add `--local <node-id>=<path to secrets.jsonl>` (repeatable) to
  include a node's local log; it covers records the export has not shipped
  yet.
- **Other flags.** `--node <id>` (repeatable) limits the check to some nodes.
  `--max-lag` (default `15m`) sets how long a head may wait for the export.
  `--retention` (default `30d`) is the servers' `SB_SECRET_AUDIT_RETENTION_DAYS`:
  it sets the cutoff that retention stubs are judged against (below), and
  the report prints it on the `retention:` line. Give the real value.
  `--region`, `--endpoint` and `--path-style` configure the S3 client.
  `--json` prints a machine-readable report.

Results:

| Result | Exit code | Meaning | Next step |
|---|---|---|---|
| PASS | 0 | Every head in the window links to the evidence | Keep the report |
| FAIL | 1 | A head is not reached: a rewritten history, a rollback, a foreign head, or missing evidence. Or the witness refutes a retention stub (the `retention stub(s) are refuted by the witness` line). Also used when the verifier cannot verify at all | Read the report; it names the head and node. Start at [witness mismatch](#witness-mismatch). For refuted stubs, see [Retention stubs](#retention-stubs) |
| INCOMPLETE | 3 | A head is newer than the end of the evidence and has waited longer than `--max-lag`. Or a node has records after its newest head (the `after the newest witnessed head:` line) and has stored no new head for longer than `--max-lag`. Or a retention stub is not proven (the `retention stub(s) are not proven` line), or the retention anchor was stored outside its day, or the node's retention checkpoint is more than a day before the cutoff | The export is stalled or behind: fix it and rerun, or pass `--local` for that node. For records after a stopped node's last head, no head vouches for them: a person decides on each. For unproven stubs, see [Retention stubs](#retention-stubs). Never read INCOMPLETE as PASS |

Exit code 2 means the command line was wrong.

An idle node still stores one head a day, so a node with no stored version for
more than a day has stopped shipping. Find out why.

The check finds a node's newest day from its `day=YYYY-MM-DD` folders. It
skips a folder that names no real date, or a day after tomorrow, and names it
in a warning. A node writes only the folder of its own today, so such a
folder means a clock far ahead or someone else writing the bucket. Find out
who. Without the skip, a folder like `day=9999-12-31` would hide a silent
node. The heads in a folder after tomorrow are still checked, like any
other. A node that looks for its own last head skips a folder that names
no date, but not a dated one after tomorrow: its clock may have run ahead
and been put right since.

#### Retention stubs

Retention cuts an old record that sits behind a newer one down to a stub
(the `Retention:` list later in this runbook says when). A stub keeps only
the record's time, ID and links. Its hash cannot be checked, so a stub could stand for a record
that was never written, or hide one that was. The verifier proves each stub
against the witness:

- **A head proves it.** A head the witness stored before the retention
  cutoff (now minus `--retention`) names the stub, or names a record after
  it with only whole records between. Of two stubs in a row, only the second
  can be proven this way.
- **The anchor proves it.** The anchor is each node's newest head key on or
  before the day that ends an hour before the cutoff. It counts only if the
  witness stored it within that day, plus one hour.
- **And a head names the record right before it.** When a whole record
  comes right before the stub, a witnessed head (of any age) must name that
  record. A head that names the stub itself does not count. A pin does
  not name a record either: it fixes a move's content, not its links. One
  case differs. A move is written in one batch, so no head names the
  records inside it, such as the handoff that the move's oldest stub
  follows. When the move's pin proves it (see the next bullet), a head
  must name the record right before the move's header instead, and the
  witness must have stored that head no later than a day after the pin.
  The new node ships that head itself as it writes the move. The pin
  fixes every record the move carries, an earlier move it carried
  included. Without such a head, the records before the stub, back to the last record a head
  vouches for, could have been written in place of the real ones, and the
  stub joins them back to the real chain. The report says
  `follow a whole record no witnessed head names`, and
  `aerolvm audit search --witness` marks those records `unchecked`.
- **A pinned move proves what its stubs stood for, but not its last stub.**
  A move's list fixes what each carried record was, not its links. So a
  stub in a move counts when a later stub of the same move follows it, and
  only if the old server's witness pinned the move's handoff with a note
  that names this server, the move's record count and the sandbox. The
  handoff must still be whole, and one pin proves one move. The move's last
  stub needs a head, like any other stub.

**The witness refutes some stubs, and that is a FAIL.** Retention cuts
only records older than the cutoff, and the witness stores heads in chain
order. So when a head the witness stored after the cutoff comes before a
stub, the stub's record was written after that head, too new to cut. The
report lists the stub under `retention stub(s) are refuted by the
witness`, with why, and the result is FAIL. The cutoff uses the clock of
the host that runs the check, and the check allows about two minutes
between that clock and the witness's: run it on a host whose clock is
synced. The report prints the cutoff it used.

The witness's time decides, never a record's own time: whoever wrote the
records chose those. A refuted stub stands for a record that was never
written, or hides one that was, so treat it as a changed log: start at
[witness mismatch](#witness-mismatch). `aerolvm reapply-revocations`
skips the node's revokes unless you pass `--include-failed-nodes`, and
`aerolvm audit search --witness` still marks the records before the stub
`unchecked`. Both rules need `--retention` to be no longer than the
servers' real retention: with a longer one, the cutoff is too early and
an honest stub fails. When the node's own retention checkpoint says it
keeps fewer days, the FAIL names the `--retention` to try.

**A stub after the anchor's record is INCOMPLETE.** This release cuts a
stub only at or before its anchor's record, but a release before v0.8.1
cut every record older than the cutoff. So such a stub is honest if an
older release cut it, or forged if not. The report lists it under
`retention stub(s) come after the retention anchor's record`. Check it
against the customer's SIEM copy, and run the check again a day later:
the anchor then comes after it.

Any other stub makes the result INCOMPLETE. The report lists it under
`retention stub(s) are not proven`, with its ID and place. Check each listed
record against the customer's audit export or SIEM copy. If the copy has a
record with that ID and time in that place, retention cut it. If the copy
has no such record, or has other records around it, the log was changed:
start at [witness mismatch](#witness-mismatch).

- **Give the real retention.** A `--retention` shorter than the servers'
  proves stubs it should not. A longer one can FAIL honest stubs.
- **The cutoff comes from `--retention`, never from the node.** The
  `retention:` line of each node says which cutoff the check used. A node
  writes a retention checkpoint record when it trims its log, with its
  own cutoff, and the line shows that too. The node wrote it, so it never
  loosens the cutoff: a forged one could say anything. It can only make
  the result stricter. When it is more than a day before the cutoff, the
  node keeps records longer than `--retention`, or stopped pruning then.
  Its stubs were judged against too late a cutoff, and the result is
  INCOMPLETE. Run again with the `--retention` the warning names.
- **`the retention anchor ... was stored ... outside its day`** means
  someone wrote that day's head key again later, or before the day began
  (a clock ran ahead). The result is INCOMPLETE.
  Find out who can write the witness bucket, and why they did.
- **After you upgrade to a release with this check.** Stubs cut by older
  releases can show INCOMPLETE for up to one retention period: stubs from
  the spill drain, from a clock that stepped back, or in a move (one not
  pinned, one pinned by a release that wrote no note, or one whose handoff
  was cut too). One an older release cut in the last day before the
  cutoff comes after the anchor, and shows INCOMPLETE until it is a day
  older: run the check again the next day.
  A stub right behind a newer record is the usual case: the spill drain
  cut it there, and no head names that newer record. Check them the same
  way, against the customer's SIEM copy. A server with an external witness now cuts a stub
  only before its anchor, so with a correct clock it cuts none. If it cuts
  one, it logs `audit retention cut stubs with an external witness`: its
  clock ran ahead. Fix the clock (check NTP).

### Retire a witness bucket

A compliance bucket cannot be emptied until every version's lock ends, and
`terraform destroy` fails on it until then. That is the point: the evidence
outlives the cluster. Either wait for the locks to end, or take the bucket out
of Terraform's state (`terraform state rm`) and delete it by hand once they
have.

A governance bucket can be emptied early by a principal that holds
`s3:BypassGovernanceRetention` and sends the bypass header, for example
`aws s3api delete-objects --bypass-governance-retention` over every version
and delete marker. Then `terraform destroy` succeeds. That is why integration
scenarios use governance buckets with a 1-day lock and
`SB_SECRET_AUDIT_RETENTION_DAYS=1` (Terraform: `witness_lock_mode =
"GOVERNANCE"`, `witness_lock_days = 1`).

## Slow audit disk (`SandboxdAuditFsyncSlow`)

sandboxd writes the audit log to the node's disk, in the `audit` folder
beside the database (`/var/lib/sandboxd/audit/` by default; on Kubernetes,
the pod's `state` volume). Some records must be on the disk before
sandboxd answers: a WASM worker's egress post, an identity or key change,
and the records of a sandbox that moves. For each one, sandboxd fsyncs the
log. It also fsyncs the log once a second, even when it is idle.

A slow disk does not make a write fail, so
`SandboxdSecretAuditSinkUnavailable` does not fire. But the log has one
writer, and each of these writes waits for the disk, one after another.

**Metrics.**

- `aerolvm_audit_fsync_seconds_bucket`: how long each fsync took. It
  counts the audit log and the small files beside it (the log's tip and
  checkpoint, the witness receipts, the export cursor, the identity
  files), each file and its folder. The `key` label names the bucket,
  from `le_1ms` to `le_5s`, then `le_inf`. Each bucket counts only its own
  range: these are not Prometheus's cumulative buckets, so do not use
  `histogram_quantile` on them.
- `aerolvm_audit_write_seconds_bucket`: how long each write that a caller
  waits for took on the writer: the log's lock, the append, its fsync,
  and the tip. Same buckets.
- `aerolvm_audit_queue_depth`: how many requests wait for the writer now.
  The queue holds `SB_AUDIT_QUEUE_MAX` (1,024 by default, 8,192 in
  enterprise mode). When it is full, a record no one waits for is spilled
  to a file (enterprise mode) or dropped with a gap marker
  (`SandboxdAuditEventsDropped`), and a caller that waits must wait for a
  free slot.

**When it fires.** Over 1% of the fsyncs in the last 5 minutes took more
than 100 ms, so the p99 is over 100 ms, and this lasted 10 minutes. Why
these numbers:

- A healthy disk syncs in 1 to 5 ms. On AWS, gp3 took 2 to 5 ms under
  load, and io2 about 1 ms (our Raft log benchmarks).
- At 100 ms, the disk sets the pace of a drain. A move's handoff takes
  about seven fsyncs (next section): 0.7 s at 100 ms each. That is more
  than its three witness calls, about 0.3 s in all.
- One stall does not fire. gp3 once stalled for about 0.5 s while it
  filled a 64 MB file. A stall stays in the 5-minute window for 5 minutes,
  and the alert waits 10.

**What a slow disk does to moves.** When a sandbox moves with its records
(see [Handoffs not pinned](#handoffs-not-pinned-sandboxdauditmovehandoffunpinned)),
the old node writes a handoff record and pins its hash in the witness.
It holds the witness's ship lock while it does both, so the moves of a
drain take turns. With the lock held, each pin does about seven fsyncs:

- three to write the handoff record (the log, the tip file, and its
  folder). These also wait on the log's one writer, behind every record
  queued ahead of them;
- four to save the witness's receipt and tip.

A move waits for the lock at most 30 s, or 10 s for a gVisor checkpoint
move. A move that sees that the moves ahead of it would take more than a
quarter longer than its wait gives up at once. A move that gives up is
not pinned. The 2.5 s budget covers only the call to the witness, not
the fsyncs. So on a slow disk, a move's wait grows with its fsyncs times
the number of moves ahead of it.

In a test where each record write took 250 ms and each witness call
10 ms, a burst of 64 KVM moves pinned only 27 of them. A gVisor move has
60 s for the whole move, so a disk slow enough to queue a minute of
writes makes it fail. The cluster then tries it again.

**What to check.**

1. The disk under the audit folder: its latency (on AWS, the volume's
   CloudWatch `VolumeQueueLength`, and `BurstBalance` for gp2), its IOPS
   and throughput limits, and the instance's EBS bandwidth.
2. What else writes to that disk: the database, the Raft log on servers
   (`SB_RAFT_WAL_DIR` can move it to its own disk), images, and the
   sandboxes' own disks.
3. `aerolvm_audit_queue_depth`. A queue that stays high means records
   wait in memory. At the cap, records no one waits for are spilled or
   dropped.
4. `aerolvm_audit_write_seconds_bucket`. If writes are slow but fsyncs are
   not, the writer waits for the log's lock. The audit export reads new
   records under it, and the witness's check of the chain reads the whole
   log under it.

### Handoffs not pinned (`SandboxdAuditMoveHandoffUnpinned`)

A sandbox moves with its audit records when it is confidential, or when
`SB_MOVE_CARRIES_AUDIT_RECORDS=true`. The old node then pins the move's
handoff in its witness, so that once the old node is gone,
`aerolvm audit verify` can still prove the records came from it. If the
pin fails, the move goes on: the records still move, and the new node's
log holds them. But verify reports them as not proven to be the old
node's.

The alert fires when `aerolvm_audit_move_handoff_unpinned_total` rose in
the last 15 minutes. Only a node with a witness counts these.

**Find the reason.** Each one logs `a moving sandbox's audit handoff was
not pinned in the witness`, with the sandbox, the target and `err`:

| `err` | Cause | What to do |
|---|---|---|
| `the last ship failed` | The witness failed. `SandboxdAuditWitnessShipFailing` fires too, after 15 minutes | [S3 audit witness](#s3-audit-witness) |
| `other ships hold the lock past the pin's wait` | Moves waited too long for each other: the witness is slow, the audit disk is slow, or too many moves ran at once | Check `SandboxdAuditFsyncSlow` and the time of the witness's calls |
| the same, with `(the pins ahead would take longer than the wait)` | The same, decided at once | As above |
| `context deadline exceeded`, or an S3 error | The witness did not answer within 2.5 s, or refused | The path to S3, the node role's grants |
| `boot validation has not passed` | The node started, and its witness check has not passed yet | [Boot refusals](#boot-refusals) if it does not pass |

A gVisor move waits for the lock at most 10 s. A pin makes three witness
calls, so at about 100 ms a call, about 30 pins fit in that wait. A drain
of more gVisor sandboxes than that can leave some unpinned even when the
disk and the witness are healthy.

**A page again after an outage.** On a node whose counter is above 0, an
outage of more than 15 minutes pages again for the same moves. Prometheus
was down, or it could not scrape the node. Before you treat it as new,
check the log for a new line.

### Imports without a witnessed head (`SandboxdAuditMoveImportUnwitnessed`)

After it writes a moved sandbox's records, the new node ships a head on
its record right before them. It does this under the same lock, and with
the same waits, as the old node's pin above. If that fails, the move goes
on, and `aerolvm_audit_move_import_unwitnessed_total` counts it. Once
retention cuts the move's oldest records, verify reports them as not
proven.

The alert fires when that count rose in the last 15 minutes. A failed
witness also fires `SandboxdAuditWitnessShipFailing`, after 15 minutes.
But moves that waited too long for each other fail the head with no
failed ship, so only this alert shows them.

**Find the reason.** Each one logs `a moved sandbox's audit records were
written, but no witnessed head names the record before them`, with the
sandbox, the old node and `err`. The `err` values and what to do are in
the table under [handoffs not pinned](#handoffs-not-pinned-sandboxdauditmovehandoffunpinned).
The same waits apply: a gVisor move waits for the lock at most 10 s, any
other move 30 s.

**A page again after an outage.** As for unpinned handoffs: an outage of
more than 15 minutes pages again for the same moves. Check the log for a
new line before you treat it as new.

## Audit read index and on-demand verification

`GET /v1/sandboxes/{id}/audit` is served from a per-sandbox index over the
local `secrets.jsonl` (`secret_audit_index` in the store; design:
`plans/audit-read-index.md`). A page costs O(page): the index names the
records, only those are read, and each is checked against its own hash. The
index is derived data — the JSONL and its chain stay the evidence — so any
disagreement between the two throws the index away and rebuilds it from the
file in the background while pages are served by a scan of the file.

What to expect and check:

1. **`aerolvm_audit_index_ready` = 0** (alert `SandboxdAuditIndexNotReady`)
   means pages are being served by the scan. Normal for the minutes after a
   first boot on an existing log, after retention rewrote lines it could not
   re-base, or after a read proved an index entry wrong; the log line
   `building secret audit index from the local log` says why and
   `aerolvm_audit_index_rebuilds_total` counts it. Persistently 0 with
   `aerolvm_audit_index_write_failures_total` rising means the store is
   refusing the index's transactions (disk full, locked DB) — fix that, the
   maintainer retries with backoff.
2. **`aerolvm_audit_index_lag_bytes`** is how much of the file the index does
   not yet cover; pages scan that tail themselves, so lag never hides an
   event, it only costs time. It is normally 0 or one batch.
3. **`aerolvm_audit_index_chain_breaks_total` > 0** (alert
   `SandboxdAuditChainBroken`, critical): while indexing, a record did not link
   to its predecessor. That is corruption or tampering, not a crash — a torn
   tail is cut at boot and never reaches the indexer. The node withholds all
   local audit reads (`503`) and the index stays off until restart, which
   re-verifies the whole file and refuses to boot on it under strict mode.
   Capture the JSONL for evidence before touching it; `POST /v1/audit/verify`
   names the offset.
4. **`POST /v1/audit/verify`** (operator PAT) re-verifies every record against
   the chain on demand: `{"ok":true,"head":…,"records":N,"writer_tip_matches":true}`.
   It is O(file) and runs one at a time per node (`429` while one is in
   flight). `aerolvm_audit_chain_verify_ok` / `_verified_unix` record the last
   result (alert `SandboxdAuditChainVerifyFailed`). Boot and every retention
   sweep also verify the whole chain; page reads do not.
5. **`aerolvm_audit_query_busy_total` rising** with `429 Retry-After: 1` on
   audit reads: the node's 8 read slots stayed busy for 50 ms. With the index
   ready a slot is held for milliseconds, so this means the node is genuinely
   saturated (or the index is off and pages are scanning). Peer fan-out reads
   have their own per-node rate bucket, so a fleet-wide storm cannot starve
   public reads here.
6. **`SB_AUDIT_INDEX_ENABLED=false`** returns to scanning every retained record
   per page. Use only to isolate a suspected index fault; nothing else depends
   on the index.

## Audit drops / gap markers

1. Confirm the counter:

   ```bash
   curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
     http://127.0.0.1:21212/v1/metrics | grep aerolvm_audit_events_dropped
   ```

2. Inspect the local log for gap markers (`"result":"gap"`,
   `"reason":"overflow"`). A gap means events were dropped under backpressure —
   the stream remains honest about incompleteness.

3. Check `aerolvm_secret_audit_sink_healthy` (1 = writable, 0 = unavailable).
   The default `SB_SECRET_AUDIT_STRICT_BOOT=true` refuses daemon startup when
   the writer cannot be opened. Setting it false is an emergency recovery mode;
   attempted events remain counted as dropped and the critical alert remains.
   What the opt-out costs: sandboxd runs, but writes no audit record until
   it starts again with a writer that opens. Its own records are lost.
   WASM workers' egress records are kept: the ingest answers them 503, in
   every mode, so each worker keeps them in its spill folder, and the next
   sandboxd with a working writer adds them to the log (#2060). Each worker
   keeps at most 4 MiB. Past that, the worker holds new records back and
   counts them as lost (`aerolvm_wasm_egress_audit_spill_full_total` on the
   worker, one per batch held back). Once a working writer has drained the
   file, the drain writes one loss record for each sandbox, with the count
   (item 6). The folders of workers that ended (`gone-<label>`) stay too,
   until a working writer drains them. While the writer is down, nothing
   caps their total: each holds up to 4 MiB, and they pile up as sandboxes
   come and go. Watch the data disk. A record from a worker with no spill
   folder is lost, and counted in `aerolvm_audit_events_dropped_total`.

4. Mitigate: free disk, reduce decrypt storms, restart only after capturing the
   current JSONL for evidence.

5. WASM worker subprocesses never write `secrets.jsonl`. When the loopback
   ingest is down they append to the same `secrets.spill.jsonl` under the same
   lock, through the same writer the daemon uses (`auditlog.SpillFile`): one
   goroutine per worker, one flock and one fsync per batch, and the daemon's
   drain folds the file into the chain. A sandbox's dial only ever does a
   non-blocking queue send; a full queue costs a counter and one short lock,
   and is reported by one marker per sandbox and reason. If the spill disk
   fails the worker backs off (1s doubling to 30s, one log line per backoff)
   and keeps the loss owed until the next marker lands. The reason is
   `overflow` for a full queue, `spill_write_failed` for records lost to
   a failed write (or queued behind one), and `worker_stopped` for records
   a stopping worker could not hand to its last write in time. Those it
   cannot tie to a sandbox, so their marker is a `gap` (see "Stop" in
   `setup/runbooks/wasm-runtime-health.md`). A worker that ends without
   its last write (a crash, a kill, a failed write) leaves no marker;
   `sandboxd` writes a `worker_stopped` record with no `dropped` count
   under each of its sandboxes instead (#2335), or a `worker_killed_writing`
   one for a worker it killed while that write was under way (#2057; see
   the stop file in `setup/runbooks/wasm-runtime-health.md`). A marker carries its sandbox's
   capability, and the drain files it as that sandbox's `egress` record with
   the reason and a `dropped` count, so only that sandbox's page shows it.
   A marker whose capability does not verify, or names another sandbox than
   the worker's folder, stays a node `gap` (with the reason), counted on
   `aerolvm_audit_spill_unauthenticated_total`. Counters (worker expvar):
   `aerolvm_wasm_egress_audit_ipc_fail_total`,
   `aerolvm_wasm_egress_audit_spill_batches_total`,
   `aerolvm_wasm_egress_audit_spill_fail_total`,
   `aerolvm_wasm_egress_audit_gap_markers_total`.

6. A worker's spill file is capped at 4 MiB. At the cap the worker stops
   writing to it. It counts the records it holds back as dropped and owes
   them like a failed write's (item 5): one `spill_write_failed` marker
   per sandbox, written once the drain has taken the file. The counter
   below, not the reason, tells a full file from a failed write. The
   drain looks for worker files about once a second. A full
   file is not a disk failure: the worker tries again every second and
   logs `spill file is full` once each time the file fills. Counter
   (worker expvar): `aerolvm_wasm_egress_audit_spill_full_total`, one per
   batch held back.

7. When the drain reads a spill file, it chains back-to-back gap lines of
   one cause and one reason as one gap marker. The causes are: a line
   that is not a record (or is too long), an egress record whose
   capability does not verify (reason `spill_unauthenticated`: an ended
   capability, or one signed by a key the node does not hold; see
   [WASM audit capabilities](#wasm-audit-capabilities-sandboxdwasmauditcapabilityexpiring)),
   and a gap marker. Node gap markers of two
   reasons (`overflow`, `spill_write_failed`) stay two gaps, and a marker
   filed under its sandbox (item 5) is an egress record, not a gap. The
   marker has the first line's time and
   event id, and `dropped` is the sum. So a worker cannot grow the log
   faster than its own records, which are under the egress budget. The
   chain does not record how many lines were merged, or the last line's
   time: a new field would change the hash of every record, which needs
   the cluster write gate. The count is on
   `aerolvm_audit_spill_gaps_merged_total` (lines merged into the gap
   before them). The cause, the count and both times are in a Debug log
   line, `chained as one gap`.

### Worker spill over the cap (`"reason":"spill_too_large"`)

A worker that keeps to the cap never writes more than 4 MiB. The drain
does not read a worker file over the cap. It writes one gap marker
(`"result":"gap","reason":"spill_too_large"`, `dropped` 1, which is a
floor), removes the file unread, and logs `spill segment is over the cap`
with the worker's folder name and the file's size.
`aerolvm_audit_spill_too_large_total` counts these files, and
`aerolvm_audit_spill_too_large_bytes_total` counts their bytes. The size
is in the counter and the log, not in the record.

Two kinds of worker write such a file:

- a worker started by a release before the cap, which spilled for a long
  time. Its file is real records, and they are lost. The gap marker shows
  where.
- a worker whose guest escaped the WASM engine. Treat it as a security
  event: find the sandbox from the folder name (`sb-<id>`), and keep its
  logs before you destroy it.

The drain checks the cap when it takes a file. A worker that keeps its
lock is never taken, so sandboxd also sizes every folder itself, at
start and every 10 seconds, stops a worker whose folder breaks the
rules, and cuts a file over the cap without the lock: see the next two
sections. When a
worker is gone, its folder is renamed `gone-<name>`, and the drain
removes it with everything in it. In privilege mode `split`, sandboxd is
not root. It cannot empty a folder inside that the worker made and shut.
It then logs `cannot be removed` once for that folder, counts it on
`aerolvm_audit_worker_spill_stuck_total`, and tries again on later
scans. Remove the folder as root.

### WASM spill over the total cap (`SandboxdAuditWasmSpillCut`)

All the WASM workers' spill folders on a node share one cap,
`SB_AUDIT_WASM_SPILL_MAX_BYTES`. The default is 1 GiB, room for 256
workers each at its own 4 MiB. sandboxd refuses to start with a value
below 4 MiB. sandboxd sizes the folders at start and every 10 seconds,
with no lock held, and then acts on two rules:

- **A folder that breaks the rules is cut, whatever the total.** A
  worker that keeps the rules writes only its spill file, up to 4 MiB,
  its empty lock, and, while it stops, one empty stop file
  (`stop.draining`, `stop.writing` or `stop.done`, read and removed when
  it exits; see [wasm-runtime-health.md](wasm-runtime-health.md)). A
  stop file with anything in it is a break. sandboxd logs `a WASM worker spill folder breaks
  the spill rules` with the folder, the sandbox and why. It stops the
  folder's worker first, if one is running (next section). Then a spill
  file over 4 MiB is removed unread, with one `spill_too_large` gap
  marker, and any other file or folder in it is removed. A pass removes
  at most 4,096 such entries, and the next pass goes on, so a folder
  that keeps filling cannot hold the pass or sandboxd's shutdown.
- **Past the total cap, the largest spill files go first.** They are
  removed unread, one at a time, until the total is under 90% of the
  cap. Each gets one gap marker, `"result":"gap","reason":"spill_total_cap"`,
  with `dropped` 1, which is a floor. These workers kept the rules, so
  none is stopped. This rule does not act on the pass at start. It waits
  until the drain has read what was there (it once finds nothing left to
  read), or 10 minutes after the start, whichever comes first: the drain
  reads one file a second when sandboxd is idle, and the files it would
  read soon are not dropped. Meanwhile each worker's own 4 MiB cap
  holds.

The gap markers are chained before any file is removed. A gap marker
names no sandbox, because every sandbox's page shows node gaps. The log
line `spill file removed unread, one gap chained` names the reason, the
folder, the sandbox, the size and the cap. Counters:
`aerolvm_audit_worker_spill_cut_total` (folders cut) and
`aerolvm_audit_worker_spill_cut_bytes_total` (their bytes). The gauge
`aerolvm_audit_worker_spill_bytes` is the total after the last pass.

**A page again after an outage.** On a node whose
`aerolvm_audit_worker_spill_cut_total` is above 0, an outage of more
than 15 minutes pages again for the same event: Prometheus was down, or
it could not scrape the node. The page comes within 15 minutes after the
scrapes come back. A shorter gap, even one failed scrape, does not page.
Before you treat it as a new cut, check the log for a new `spill file
removed unread` or `breaks the spill rules` line.

**What to do.**

1. For `spill_total_cap`: a worker spills only when it cannot post to
   sandboxd's audit ingest. Many full folders mean the ingest was out of
   reach for a long time, most often because sandboxd was down or
   restarting. Find out why, and fix it.
2. Raise the cap only when the disk has room. On a VM the folders share
   the data disk with the database. On Kubernetes they share the worker
   pod's `state` volume with it.
3. For `spill_too_large`, or other files in a folder: see the next
   section.

**Limits.**

- The pass runs only while sandboxd runs. WASM workers keep running when
  sandboxd stops (the next sandboxd takes them over), and they spill
  while it is down, because the ingest is sandboxd's. So during an
  outage only each worker's own 4 MiB cap holds. The total is cut after
  the next start, once the drain has caught up or 10 minutes have
  passed.
- The cap counts named files only. A worker that broke out of its engine
  can still fill the disk with a file it removed and keeps open, or one
  it made with no name (`O_TMPFILE`): no pass sees those. sandboxd stops
  such a worker only if its folder also breaks the rules some other way.
  Watch the disk itself, too.
- Workers kept root all spill into the top folder, `wasm-spill` itself.
  A file over the cap there is cut, but no worker is stopped: it is no
  one worker's file.
- A retired folder (`gone-<name>`) belongs to a worker that is already
  stopped. It is cut only.

### WASM worker stopped for its spill folder (`SandboxdAuditWasmWorkerQuarantined`)

A worker that keeps the rules never writes more than 4 MiB to its spill
file, and writes nothing else in its folder but its empty lock and, while
it stops, one empty stop file. A folder with either is a
worker that broke the rules. Most likely its guest escaped the WASM
engine. Before it cuts the folder, sandboxd quarantines that worker. It
stops it at once (in privilege mode `split`, through the root helper),
and does not start it again until its sandbox is stopped or destroyed.
Until then, requests to that sandbox fail: it fails closed. Stopping the
worker also ends its writes, and frees any file it removed and kept
open.

The pass at sandboxd's start runs before sandboxd has taken the running
workers over, so it may not find the folder's worker yet. sandboxd then
keeps the folder and looks for its worker again on every pass, even
after the cut has cleaned the folder. Once the workers are taken over
(seconds after the start), one more pass runs at once. If no running
worker has the folder then, or after 10 minutes, sandboxd logs `no
running WASM worker has this broken spill folder; none stopped` and
stops looking. A sandbox started later gets a new worker, which is not
stopped for the old folder.

The log line `a WASM worker broke the spill rules; it is quarantined`
names the folder, the sandbox and why. Counter:
`aerolvm_audit_worker_spill_quarantined_total`. The worker is also
counted on `aerolvm_wasm_worker_quarantined_total`, and the worker
package logs `wasm worker broke the protocol` with the same reason. A
worker stopped this way writes nothing it still held, so its sandbox
also gets one `egress` record with `reason: worker_stopped` (see
`setup/runbooks/wasm-runtime-health.md`).

**A page again after an outage.** On a node whose
`aerolvm_audit_worker_spill_quarantined_total` is above 0, an outage of
more than 15 minutes pages again for the same event: Prometheus was
down, or it could not scrape the node. The page comes within 15 minutes
after the scrapes come back. A shorter gap, even one failed scrape, does
not page. Before you treat it as a new quarantine, check the log for a
new `it is quarantined` line.

**What to do.**

1. Treat it as a security event. Find the sandbox in the log line, or
   from the folder name (`sb-<id>`).
2. Keep sandboxd's logs, and the folder if anything is left in it,
   before you act.
3. Stop or destroy the sandbox. Starting it again starts a new worker.

**After an upgrade from v0.7.x.** The 4 MiB per-worker cap is new in
v0.8.0. sandboxd takes over the running workers at start, and a worker
from an earlier release has no cap. If such a worker spilled more than
4 MiB during a long ingest outage before the upgrade, it kept its own
release's rules. But once sandboxd has taken it over, seconds after the
upgrade, sandboxd stops it, and its sandbox fails closed until it is
started again. Its records past the cap
are lost either way. To avoid the stop, let the spill drain before you
upgrade: check that the audit ingest is reachable (sandboxd is running
and serves), and that the spill folders are close to empty, for example
`sudo du -sh /var/lib/sandboxd/audit/wasm-spill` (the folder is beside
`SB_DB_PATH`). The gauge `aerolvm_audit_worker_spill_bytes` is new in
v0.8.0, so on v0.7.x check the folder itself.

### Worker spill the drain cannot open (`"reason":"spill_unreadable"`)

In privilege mode `split`, sandboxd is not root. It reads a worker's
spill folder, spill file and lock through the workers' group, which
`split` gives them (folder 0770, files 0640). It cannot open one without
that.

- **A spill file it cannot open.** The drain writes one gap marker
  (`"result":"gap","reason":"spill_unreadable"`, `dropped` 1, which is a
  floor), removes the file unread, and logs `spill segment cannot be
  opened` with the folder, the sandbox and the path. The records in it
  are lost. Before
  [#2274](https://github.com/aerol-ai/microvm/issues/2274) the drain
  stopped at such a file with nothing said, and no spill file after it
  was drained.
- **A folder it cannot search.** This is a folder `single` made: the
  worker's alone (0700). The drain leaves it and goes on to the others.
  It logs `spill folder cannot be searched` once for the folder, with the
  sandbox and the path. The records wait in the folder.
  `aerolvm-rootd agent-folders` gives such a folder the layout `split`
  uses before each sandboxd start. When it cannot, it logs `left a WASM
  audit spill folder privilege mode single made` with the reason
  (`journalctl -u sandboxd`). Fix the reason and restart sandboxd. The
  records then drain.
- **A lock it cannot open, in a folder it can search.** The drain leaves
  that folder and goes on to the others. It logs `spill lock cannot be
  opened` once for the folder, with the sandbox and the path. The records
  wait in the folder. A restart does not help here: the folder already
  has the layout `split` uses, and `aerolvm-rootd agent-folders` leaves
  such a folder alone. As root, give the lock and the spill file beside
  it read for the workers' group, with the folder from the log:
  `chmod g+r <folder>/secrets.jsonl.lock <folder>/secrets.spill.jsonl`.
  The drain takes the records at its next pass.

`aerolvm_audit_spill_unreadable_total` counts all three. It counts a
folder or a lock once for each sandboxd start.

Two kinds of worker make such a file:

- a WASM worker that `single` started and that was still running after
  the node switched to `split`. It makes its files for `single`. Since
  [#2341](https://github.com/aerol-ai/microvm/issues/2341),
  `aerolvm-rootd agent-folders` stops such workers before sandboxd
  starts, and sandboxd starts their sandboxes again in `split` (see
  [WASM runtime health](wasm-runtime-health.md)). It logs `may still
  run` for one it could not stop. End that process as root. It is in
  `/sys/fs/cgroup/aerolvm-wasm/cgroup.procs`, the group's own list. The
  groups below it are `split`'s: leave them. Then restart sandboxd. On a
  node switched before #2341, a lock such a worker made stays shut after
  the restart: fix it as the lock item above says.
- a worker whose guest escaped the WASM engine and shut its own files.
  Treat it as a security event, as for a file over the cap.

### Torn tail at boot (`"reason":"torn_tail"`)

Appends are one write per batch and fsynced at least once per second, so an
unclean shutdown (OOM kill, power loss, `kill -9`, spot reclaim) can leave a
partial final record on disk. At the next open the sink cuts that
unterminated, unparseable tail back to the last verified record, chains a gap
marker (`"result":"gap","reason":"torn_tail"`), logs
`secret audit torn tail repaired at boot`, and increments
`aerolvm_audit_torn_tail_repairs_total` / `aerolvm_audit_torn_tail_bytes_total`
(alert `SandboxdAuditTornTailRepaired`). The node boots normally under strict
mode; no operator action is needed for the audit sink itself.

What this does and does not mean:

- Every record before the marker still verifies; nothing was rewritten.
- `dropped` on the marker is a floor. Exactly one partial record was visible on
  disk; events still in the page cache at the crash left no trace at all.
- Only an *unterminated* tail that is not valid JSON is treated as a tear. A
  fully written malformed line, or a parseable record whose hash does not link,
  still refuses to open — that is corruption or tampering, not a crash, and the
  `SandboxdSecretAuditSinkUnavailable` path applies.
- `secrets.torn` in the audit directory means a repair was recorded but its
  marker has not been chained yet (the daemon went down again in between). The
  next open writes it. Do not delete the file.

Repeated firing means the node itself is crashing. Find that cause first.

Retention: `SB_SECRET_AUDIT_RETENTION_DAYS` (default 30) removes records older
than the window daily, by record time, wherever they sit in the file:

- The expired head of the file is dropped and replaced by one immutable
  `retention_checkpoint` whose `prev_hash` is the last dropped `event_hash`
  (kept event bytes / `event_hash` are never rewritten). Witness verification
  uses `checkpoint.WitnessedThrough` (when that head was actually shipped) plus
  the remaining chain; the value is carried from prune to prune while the
  witness stays parked on it.
- An expired record that sits *behind* a newer one (the spill drain and worker
  ingest land older events after newer ones) cannot be cut out of the chain,
  so it is reduced in place to a `retention_redacted` stub: `time`,
  `event_id`, `prev_hash`, `event_hash`, and nothing else. The chain verifies
  through the stub (its `event_hash` is what the next record's `prev_hash`
  names), and a later prune reclaims the stub with the prefix once the record
  in front of it expires. A downstream verifier must treat
  `kind=retention_redacted` as a link-only record: accept it when its
  `prev_hash` is the chain so far, continue from its `event_hash`, and reject
  one that carries any other field. The node never writes a stub inside the
  retention window, so `redacted` in the `POST /v1/audit/verify` report counts
  what retention did; a stub younger than the window means a hand-edited file.
- With an external witness (`SB_SECRET_AUDIT_EXTERNAL_WITNESS`), a prune cuts a
  stub only at or before the record of the witness's retention anchor, so
  `aerolvm audit verify` can prove it ([Retention stubs](#retention-stubs)).
  Every record there was written before the witness stored the anchor, which
  is before the cutoff. So with a correct clock, those records all drop with
  the prefix, and no stub is cut. When one is, the server logs a warning: a
  record there is dated after the cutoff, so the clock ran ahead. A witness
  with no anchor to give, or an anchor stored outside its day, means no stub
  this time: the expired record stays whole until a later prune.
- `aerolvm_audit_retention_dropped_total` and
  `aerolvm_audit_retention_redacted_total` count both outcomes. A prune that
  redacted anything rebuilds the read index once (offsets after a stub move
  unevenly); a pure prefix drop shifts it in place.

## Per-sandbox egress evidence budget

Egress attribution writes one record per outbound connection. Without a
budget, one busy or compromised sandbox can grow the node-global
`secrets.jsonl` without bound, fill the bounded writer queue so other tenants'
secret-open records take the overflow path, and slow every O(file) pass
(boot verification, retention, index rebuild) for everyone on the node.

Each sandbox therefore has a token bucket of egress records
(`SB_AUDIT_EGRESS_SANDBOX_RATE` per second, burst
`SB_AUDIT_EGRESS_SANDBOX_BURST`; defaults 25 / 250). It is applied on the audit
writer itself, at the one funnel every record passes through, so the worker
ingest endpoint, the worker spill file, and the in-process mediators are all
covered and none can route around it. Secret-open records and gap markers are
never budgeted.

What you see when a sandbox is over budget:

- Its refused records are not written. They are counted and, within about five
  seconds (immediately at shutdown), written as **one** `egress` record for
  that sandbox with `reason: rate_limited` and `dropped: n` — indexed under the
  sandbox, so `GET /v1/sandboxes/{id}/audit` shows the loss to whoever reads
  that sandbox's history and to nobody else. The chain stays valid.
- `aerolvm_audit_egress_rate_limited_total` counts refused records;
  `aerolvm_audit_egress_rate_limit_markers_total` counts the coalesced
  records; `aerolvm_audit_ingest_throttled_total` counts worker posts answered
  `429`. Alert `SandboxdAuditEgressBudgetExceeded` fires while refusals
  continue.
- Workers treat `429` as final (`aerolvm_wasm_egress_audit_throttled_total`)
  and do not spill the record; the spill file is a path into the log, not
  around the budget.

If a legitimate workload needs more per-connection evidence, raise the rate and
burst — the cost is file growth on that node and export volume. Do not set the
rate to `0` on a shared node: that is the unbounded state the budget replaces,
and enterprise mode refuses it.

## Egress records with no binding check (`egress_unverified`)

Before the ingest writes a WASM worker's egress record, it checks the
record's binding: does this node still own the sandbox, under the
incarnation the record names? On a cluster agent node that check reads the
sandbox's placement from the cell. When the read fails (a timeout, a 5xx,
no cell node in view, or the cell link is cut), the ingest answers `503`
and counts `aerolvm_audit_ingest_unverified_total`. A failed read is never
kept as a "not owned" answer. The node remembers the failure for 2 seconds
per sandbox, and the records in that window get the same `503` without a
read of their own. So while reads fail, each sandbox costs the cell one
read per 2 seconds, not one per record. The first record after the window
reads again. A server that restarted and has not caught up answers the
same way.

Two more cases get the same `503`:

- **A read that a lifecycle step crossed.** The sandbox was created or
  deleted while its binding read was out, so the answer is for the
  lifetime before that step. It is no answer for the records waiting on
  it: their connections may have been made before the step, under a good
  capability. The next record reads again. Before, these records were
  answered `401` and the worker dropped them.
- **A cluster node that is still starting.** The ingest starts before the
  daemon joins the cluster. Until it has, the node cannot read
  placements. Before, it took the missing placement as "not owned" and
  answered `401` for 15 seconds per sandbox.

A `401` is still the answer when the check settles that this node does not
own the sandbox, or owns a newer incarnation of it.

What happens to the record next depends on the privilege mode:

- **Single mode.** The worker writes the record to its spill folder, and
  the daemon's drain adds it to the chain. The drain checks the record's
  capability (this node's key, one sandbox and incarnation, not expired),
  but not its binding. So with each batch it writes, the drain also writes
  one `egress_unverified` record per sandbox and incarnation, with
  `reason: binding_not_checked` and `dropped: n`, where n is the number of
  egress records in that batch that skipped the binding check. **Nothing
  was dropped.** The field only carries the count.
  `aerolvm_audit_spill_egress_unverified_total` adds up those counts. The
  record is indexed under the sandbox, so
  `GET /v1/sandboxes/{id}/audit` shows it to whoever reads that sandbox's
  history, with no kind filter or with `kind=egress` (the egress view
  shows it next to the records it counts). `aerolvm audit search` prints
  its count as `count=n`.
- **Split mode.** The records are lost. See the next section.

Each spilled record is a dial that really happened on this node, under its
own incarnation, so it never mixes into a later lifetime's history. The
`egress_unverified` record tells an auditor which records skipped the
owner check. It uses only existing fields, so the chain format and older
verifiers are unchanged.

## WASM audit capabilities (`SandboxdWasmAuditCapabilityExpiring`)

Each WASM worker posts a sandbox's egress records with a capability:
the sandbox, its incarnation and an end time, signed by the node's audit
ingest key (`SB_AUDIT_INGEST_TOKEN`, or the generated `audit-ingest.key`
beside the state DB). The ingest and the spill drain refuse a record
whose capability has ended or was signed by a key they do not hold.
Such a post is answered `503`, so the worker keeps it in its spill
folder, and the drain makes it a gap with the reason
`spill_unauthenticated`. The ingest itself writes no gap for it: only
the drain does, from a worker's own spill. A bad signature looks the
same as a key the node does not hold, so it gets `503` too. A post with
no capability, or one that is not well formed, is answered `401`, and
the worker drops it.
`aerolvm_audit_ingest_ended_capability_total` counts ended capabilities
and `aerolvm_audit_ingest_unknown_key_total` unknown keys, posts and
spilled lines alike.

Since [#2059](https://github.com/aerol-ai/microvm/issues/2059):

- A capability lasts 30 days. Once a day sandboxd gives every running
  sandbox whose capability has 15 days or fewer left a new one, with
  the current key. It also does this once right after each start, so a
  key change reaches running sandboxes within seconds. The new
  capability replaces the old one in the worker. The guest keeps
  running: nothing restarts.
- A failed hand-over leaves the sandbox its old capability, logs
  `new egress audit capability not handed to a running sandbox; it keeps
  the one it has` with the sandbox and the error, and counts
  `aerolvm_wasm_audit_capability_refresh_failed_total`. The pass runs
  again 5 to 10 minutes later, and again after that, until every such
  sandbox has its new capability.
  `aerolvm_wasm_audit_capability_refreshed_total` counts the hand-overs
  that worked.
- `aerolvm_wasm_audit_capability_expiring` counts running sandboxes
  whose capability ends within 7 days. With a 30-day capability renewed
  at 15 days left, that is a week of failed passes. From the first pass
  after a start, it also counts running sandboxes that hold no
  capability this sandboxd handed them: a sandbox the last sandboxd
  started, whose hand-over keeps failing. Its capability may be of a key
  no longer accepted. The alert fires when the gauge stays above 0 for
  an hour.
- A worker from a release before #2059 cannot take a new capability.
  sandboxd logs `a worker from before this sandboxd cannot take a new
  egress audit capability` once for it and gives its sandboxes the
  365-day capability they always had.
  `aerolvm_wasm_audit_capability_legacy_workers` counts the running
  sandboxes on such workers. Recreate a sandbox to move it to a current
  worker: a stop and start can reuse the same worker process.

When the alert fires:

1. Search sandboxd's log for `not handed to a running sandbox` to find
   the sandboxes and the error. Common reasons: the worker does not
   answer (see [wasm-runtime-health.md](wasm-runtime-health.md)), or
   the key could not be read (check the state DB folder and
   `audit-ingest.key`).
2. Fix the reason. The next pass, within 10 minutes, or a sandboxd
   restart, hands the new capabilities. A restart leaves WASM workers
   running.
3. If a capability runs out before that, stop and start the sandbox to
   give it a new one. Records posted after the capability ended are
   answered `503`, and the worker spills them. The drain makes them a
   gap with the reason `spill_unauthenticated`, and
   `aerolvm_audit_ingest_ended_capability_total` counts them. A worker
   with no spill folder drops them instead, with no gap. Record that
   window as an evidence gap for the sandbox.

### Rotate the audit ingest key

A rotation changes the key every capability is signed with. Records
signed with the old key keep coming for a while: from running workers
until they get a new capability, and from spill files written while
sandboxd was down. sandboxd can accept the old key for **24 hours**,
with no knob for the length. Then it ignores the old key and logs
`previous audit ingest key no longer accepted`.
`aerolvm_audit_ingest_previous_key_accepted_total` counts records the old
key verified. The 24 hours start:

- For `audit-ingest.key.previous`, at the first start that reads it.
  sandboxd writes the end time, and a tag of the key (not the key), to
  `audit-ingest.key.previous.until` beside it (0600). A restart keeps
  that end time. A second rotation within the day puts another key in
  the file, and that key gets a full 24 hours of its own. When the end
  time passes, sandboxd takes both files away.
- For `SB_AUDIT_INGEST_TOKEN_PREVIOUS`, at each start. sandboxd writes
  nothing about it to disk, so a restart with it still set opens another
  24 hours.

Pick the recipe by the reason for the rotation:

- **Hygiene (no loss).** The old key was not exposed. Keep it accepted
  for the overlap.
  - Generated key: stop sandboxd, then
    `mv audit-ingest.key audit-ingest.key.previous` in the state DB
    folder, then start sandboxd. It makes a new key and reads the
    previous file. The file must be 0600, as the key is: sandboxd makes
    it 0600 if it is not, or logs a warning when it cannot. After 24
    hours it takes the previous file away itself.
  - `SB_AUDIT_INGEST_TOKEN`: set it to the new key and set
    `SB_AUDIT_INGEST_TOKEN_PREVIOUS` to the old one, then restart
    sandboxd. sandboxd holds the previous key in memory only and never
    writes it to disk. After the log line says it is no longer accepted,
    take `SB_AUDIT_INGEST_TOKEN_PREVIOUS` out of the environment. A
    start with it still set accepts it for another 24 hours.
- **Leak (hard cut).** The old key may be known to someone else. Do not
  accept it. Stop sandboxd. Change the key: move `audit-ingest.key` out
  of the state DB folder (not to `audit-ingest.key.previous`), or set a
  new `SB_AUDIT_INGEST_TOKEN`. Check that `SB_AUDIT_INGEST_TOKEN_PREVIOUS`
  is not set and that no `audit-ingest.key.previous` file is in the
  folder. Then start sandboxd.
  Records signed with the old key are refused: a post gets `503`, the
  worker spills it, and the drain makes it a gap with the reason
  `spill_unauthenticated` (a worker with no spill folder drops it).
  `SandboxdAuditIngestUnknownKey` fires. sandboxd logs
  `egress audit records refused: their capability is signed by a key
  this sandboxd does not hold` at most once a minute, with the count
  since start, and counts `aerolvm_audit_ingest_unknown_key_total`.
  Running sandboxes on current workers get a new capability within
  seconds of the start, so the gaps are the records in flight and the
  spill files. Sandboxes on workers from before #2059 keep the old
  capability, and all their records are gaps until they are recreated:
  recreate them.

Downgrade: a sandboxd from before #2059 never renews a capability. The
30-day ones a newer release handed out end 30 days after they were
handed. After a downgrade, restart each running WASM sandbox within 30
days, or its records become gaps.

## Unknown ingest key (`SandboxdAuditIngestUnknownKey`)

The alert fires when `aerolvm_audit_ingest_unknown_key_total` rose in
the last 10 minutes: the ingest or the spill drain refused WASM egress
records whose capability no key this node holds signed. Each such post
gets `503`, so the worker spills it, and each spilled line becomes a gap
with the reason `spill_unauthenticated`. Those records are lost as
evidence.

One case does not page. After sandboxd was down for more than 10
minutes, the spill drain refuses spilled lines at start, before the
first scrape. The count comes back already above 0 and does not rise,
so the alert stays silent. Those refusals show only as
`spill_unauthenticated` gaps in the audit log. `aerolvm access review`
counts them under lost records. After a stop of more than 10 minutes,
run `aerolvm audit search --kind gap` over the restart and look for
that reason.

- **Expected after a hard cut** ([rotate the audit ingest
  key](#rotate-the-audit-ingest-key), leak case), until old workers are
  recreated. Running sandboxes on current workers get a capability of
  the new key within minutes of the start; the alert then stops by
  itself. While it keeps firing, look for
  `aerolvm_wasm_audit_capability_legacy_workers` above 0: sandboxes on
  workers from before #2059 keep the old key's capability. Recreate
  them.
- **Otherwise, a security incident.** With no key change, something on
  the node posts or spills records with a capability this node never
  signed. Capture sandboxd's log (`egress audit records refused: their
  capability is signed by a key this sandboxd does not hold`, at most
  once a minute with the count since start) and the spill folders
  before anything else, then raise it.

## One egress record, not two

A WASM worker posts each egress record to the ingest with a 2-second
timeout, and keeps the record in its spill folder when the post gets no
answer. A post can time out at the worker and still reach the ingest: the
ingest was slow to write it (a stalled fsync, a busy writer), or the kernel
kept sending a closed socket's data. The drain then took the spilled copy
too, and the log held the record twice.

Now the worker gives the post and the spill line the same id, and sends
the time it sent the post. The node's audit writer keeps the sandbox and
id of each record that may have a copy, and does not write a copy that
comes later. A record may have a copy when its post was written 50 ms or
more after the worker sent it, or when its spill line says the post got no
answer. Other records keep no key, so the set stays small: on a healthy
ingest a post is written in a few ms.

The 50 ms is for a stopping worker. It gives the posts it has out 100 ms
to finish, then spills the ones still out, marked as maybe sent. Such a
post was sent before the stop and had no answer 100 ms later, so the
writer wrote it 50 ms or more after it was sent (the answer still has to
travel back), and kept its key. The one exception is a post whose answer
took more than 50 ms to travel back: it is written twice, never lost.
Before, the bound was a second, and every busy sandbox's delete wrote a
few records twice.

- `aerolvm_audit_egress_duplicate_total` counts the copies it skipped. A
  skipped copy leaves no record in the chain: this counter is the only
  place it shows. A copy takes none of the sandbox's budget, is not counted
  in an `egress_unverified` record, and the ingest answers it `202`.
- The sandbox in the key is the one the record's capability names, after
  the check. So a worker can only skip records of its own sandbox; sending
  another sandbox's ids, or naming another sandbox on its spill lines,
  skips nothing.
- A record is kept only once it is written. When a write fails, the ingest
  answers `503`, the worker spills the record, and that copy is written.
- A worker from before this change sends no id. Its copies are written, as
  before.

Limits. The keys live in memory, for an hour, at most 65,536 of them, and
at most 4,096 of one sandbox.

- A sandboxd restart between the two copies lets the second one through.
- So does a copy that comes more than an hour after the first. The drain
  lists the worker folders every second and takes one folder's spill per
  pass of the audit writer, which passes at least once a second. After a
  stall that made many workers spill at once, on an idle node the last
  folder waits about a second for each folder ahead of it: 600 folders take
  about 10 minutes, and an hour covers about 3,500. A worker whose spill
  write failed writes the record again within 30 seconds, or drops it and
  reports a gap.
- Past 65,536 keys the oldest goes first. Each worker that loses the
  ingest keys only the posts it had in flight (at most 8), then spills
  without posting for 5 seconds, so this covers a stall across about 8,000
  workers. An ingest that is slow but answers (50 ms or more a post) keys
  every post: at most 8 a post time per worker, so up to 160 a second
  each at 50 ms. Then the set turns over faster than its hour, and the
  share below drops each sandbox's oldest keys first. The keys a stop
  needs are the newest, so they stay; a copy whose key went is written
  twice, never lost.
- Past 4,096 keys of one sandbox, that sandbox's oldest goes first, even
  when the whole set is full. So a sandbox whose worker marks every record
  as maybe copied holds at most 4,096 keys. Once it holds them, it pushes
  out only its own keys, never another sandbox's. It takes 16 sandboxes at
  their share to fill the set.
- A full set: `aerolvm_audit_egress_seen_full_total` counts the keys that
  went early because the set, or their sandbox's share, was full. A late
  copy of such a record is written again. That is a duplicate in the
  chain, never a lost record. If it rises, look for a sandbox with many
  `egress` records sent while the ingest was slow, or a stall across many
  workers.

## Egress records lost (`SandboxdAuditEgressRecordsLost`)

A WASM worker posts each egress record to the node's audit ingest. When
the ingest answers `503`, it could not read the sandbox's placement to
check the record. A worker with a spill folder then keeps the record
there, and the drain adds it to the log with an `egress_unverified`
record. A worker with no spill folder drops it. No gap marker is written,
so the chain does not show the hole. Each worker tells the ingest whether
it has a spill folder, and the ingest counts the records it drops on
`aerolvm_audit_ingest_unverified_lost_total`. This alert reads that
counter.

Workers have a spill folder in both privilege modes: on a VM since
[#2056](https://github.com/aerol-ai/microvm/issues/2056), and on
Kubernetes since [#2273](https://github.com/aerol-ai/microvm/issues/2273).
A worker has none when:

- privilege mode `single` left its folder before a VM switched to
  `split`, and `aerolvm-rootd agent-folders` could not change it.
  That step runs as root before each sandboxd start. Since
  [#2274](https://github.com/aerol-ai/microvm/issues/2274) it gives such
  a folder the layout `split` uses: the folder belongs to the agent, in
  the workers' group, and the worker keeps its files. When it cannot, it
  logs `left a WASM audit spill folder privilege mode single made`, with
  the reason, and tries again at the next start. Fix the reason and
  restart sandboxd.
- a WASM worker that `single` started was still running after the
  switch. Its worker chose its file modes when it started, so a spill
  file it makes then is one the agent cannot read: see
  [Worker spill the drain cannot open](#worker-spill-the-drain-cannot-open-reasonspill_unreadable).
  Since [#2341](https://github.com/aerol-ai/microvm/issues/2341)
  `aerolvm-rootd agent-folders` stops those workers before sandboxd
  starts, and sandboxd starts their sandboxes again in `split`. It logs
  `may still run` for one it could not stop: end that process as that
  section says, and restart sandboxd.
- sandboxd could not make its folder, or the root helper could not open
  it. Both log a warning that says `has no audit spill folder`, with the
  reason. The root helper warns only for the first worker it could not
  open a folder for since it started, so that a node where it can open
  none does not log one line per worker.
- on Kubernetes in `split`, the spill root is a link, or does not belong
  to the agent alone. Then the worker pod does not start: its
  `spill-root` init container stops it and prints the reason
  (`kubectl logs <pod> -c spill-root`; in cluster mode the AerolNode
  shows it too). Fix the folder on the state volume as the message says.
- a root helper from before #2056 started it, in privilege mode `split`.
  It keeps having none until it starts again: when the sandbox stops and
  starts, or is recreated.

1. The loss stops when placement reads work again. Find out why they fail:
   is the link to the cell down? Is `aerolvm_audit_ingest_unverified_total`
   rising on other nodes too?
2. Record the window, from the alert's start and end, as an evidence gap
   for the WASM sandboxes on that node. The audit log cannot show it.
3. Find the workers with no spill folder: search the sandboxd and root
   helper logs for `has no audit spill folder`. The root helper's log
   names only the first one since it started. To check one worker, read
   its settings as root: `sudo cat /proc/<pid>/environ | tr '\0' '\n' | grep SB_AUDIT_SPILL_DIR`
   (`sudo cat`, not a `<` redirect: the shell opens a redirect as you,
   and a worker is not dumpable, so only root can read its `environ`).
   No line means it has no folder.
4. A sandboxd restart leaves its WASM workers running. They post to the
   old ingest port, where no one answers. A worker with a spill folder
   keeps every record there, and the new sandboxd's drain adds them to
   the log. A worker with no spill folder drops them, and this counter
   does not see that: no request reaches the ingest.

## Fan-out failures / `failover_ready` false

Peer obligations (the put and delete outboxes) retry on a schedule, not every
tick: attempt *n* is due `min(30s × 2^(n−1), 15m)` after the last attempt, a
never-attempted row is due at once, and a member rejoining gives every
obligation one immediate try regardless of its backoff. Rows whose placement
could not be read, or whose staged reseal is not yet promoted, are moved to
the back of the fair queue without counting an attempt, so they stay on the
30-second cadence. A permanently unreachable recipient therefore costs one
delivery attempt per 15 minutes per row, and the obligation stays until the
peer ACKs or retirement removes it; `aerolvm_secret_delete_outbox_pending`
and the stalled-outbox alert still show it.

1. Check `aerolvm_secret_fanout_failures_total` and recent create logs for
   `secret fanout` warnings.
2. Confirm recipients are alive (`GET /v1/cluster/members`) and share the
   credential encryption key / KMS access.
3. HA create success guarantees at least one backup ACK. Treat
   `failover_ready=false` as "the configured replica set is not complete yet";
   the remaining recipients continue asynchronously.
4. Recipient sets are recorded at seal/reserve time. When any intended backup
   target is dead, the holder-refresh path selects live worker/mixed
   replacements and **reseals** (recipients are in envelope AAD — old
   ciphertext cannot be pushed to new nodes). It atomically stages the sealed
   generation and retired-recipient journal, obtains a replacement ACK, then
   Raft-CASes `SecretRecipients` and releases cleanup. Until that completes,
   `failover_ready` may stay false.
5. Decommissioned recipient IDs remain in the delete outbox until they return
   an authenticated generation-scoped DELETE ACK. Permanently destroyed nodes
   therefore leave a visible cleanup obligation; membership disappearance is
   never accepted as evidence that their disks no longer contain ciphertext.
6. When a Kubernetes worker turns a sandbox's recreate policy off (it cannot
   freeze that sandbox alone, status reason `failover_disabled`), the same
   transaction journals a delete of the sealed copies on its backup nodes and
   drops pending pushes to them. The owner keeps its own copy. Those deletes
   go through the delete outbox above, so a backup that is down keeps a
   pending obligation until it ACKs. `aerolvm_secret_backups_retired_total`
   counts the backups journalled this way.

The reconciler exposes `aerolvm_secret_delete_outbox_pending`,
`aerolvm_secret_delete_outbox_oldest_age_seconds`,
`aerolvm_secret_put_outbox_pending`, `aerolvm_secret_put_outbox_failures_total`,
and `aerolvm_secret_tombstones`. Tombstones are pruned in bounded batches after
`SB_SECRET_TOMB_RETENTION_DAYS` (default 30), but never while a live sandbox,
sealed row, or pending delete outbox still references the sandbox ID.
After an eligible tomb is pruned, peer PUT still requires a matching live Raft
placement and exact recorded recipient set; deleted IDs cannot be resurrected
through the retention boundary.

### A deleted node ID that a new machine reuses

A drained or deleted node that still holds sealed copies, or is owed
deletes, gets a storage job: the cluster's record that its disk still
owes a wipe. `GET /v1/cluster/storage-retirements` lists the open jobs
under `obligations`. You close a job by attesting that the node's
storage was destroyed.

A new machine can join with the ID of a node you deleted. Then the job,
if there is one, is for the old machine's disk. The view marks it
`"reused_id": true`, and keeps that mark if you drain the new machine
too. `"drained": true` says the ID is cordoned now. An owner's debt to
the ID also opens the job in the first 15 minutes around the delete,
since the owners report every 30 seconds. A debt reported later opens
no job.

For a job with `"reused_id": true`:

1. Check the old machine's disk, not the new machine's. Wipe or destroy
   it.
2. Attest once, for the old disk. For a reused ID the attestation covers
   only copies sent before the delete: the cluster sets its time to the
   delete's time, whatever time you attest at. So owners drop their
   deletes for the old machine's copies and keep those for the new
   machine's, which it got after it joined. The cluster refuses an
   attestation while gossip shows the ID alive, so attest while the new
   machine is down, or before it joins.
   This time rule has two limits:
   - It holds only while the job shows `"reused_id": true`. That is
     about 90 days after the delete, until the old machine's
     certificates expire. After that, an attestation covers every copy
     sent before the time you attest, the new machine's too.
   - It holds only once every server runs a release with this rule
     (see the release notes). `aerolvm get nodes` shows what each node
     runs. A server on an older release that takes the attestation, with
     a leader on an older release, records the time you attest at.

   A server that has just restarted answers 503 until its copy of the
   cluster's records has caught up. A new leader first applies the last
   leader's records, and answers 503 if it cannot. Retry after a second.
3. An uncordon of the new machine also withdraws the job. Inside the
   15 minutes, the next report that owes the ID opens it again.

### Leaving a cluster (cluster→single-node downgrade)

A node that ran in cluster mode keeps four lifecycle tables that only cluster
traffic could ever settle: sealed rows it holds as a backup for other owners'
sandboxes, tombstones, and the two peer outboxes (PUTs it still owed, DELETEs
it still owed). With `SB_ENABLE_CLUSTER=false` the same maintenance loop runs
and, having no peers, retires what cannot be finished:

1. **Peer obligations** older than `SB_SECRET_OUTBOX_STANDALONE_GRACE`
   (default 1h since their last attempt) are dropped, counted in
   `aerolvm_secret_delete_outbox_retired_standalone_total` /
   `aerolvm_secret_put_outbox_retired_standalone_total`, and logged once per
   sweep with a sample of the peers involved (`standalone: retired peer secret
   obligations ...`). Those peers may still hold ciphertext for the named
   lifecycles until their own retirement scan sees the placement is gone.
2. **Orphaned ciphertext** — a sealed row whose `(sandbox, incarnation)` has no
   live local sandbox row — is tombed after the same grace
   (`aerolvm_secret_ciphertext_retired_total`), exactly as the cluster
   retirement scan does when a placement disappears. Rows for sandboxes that
   still run here are never touched.
3. **Tombstones** are then pruned on `SB_SECRET_TOMB_RETENTION_DAYS` as usual,
   because nothing pins them any more.

Expect `SandboxdSecretDeleteOutboxStalled` to fire for up to the grace after
the downgrade (the obligations are visibly stranded, which is the point); it
clears when they are retired. If the node is going back into the cluster,
restart it in cluster mode within the grace and it still owes and retries them.
A node that was a cluster **server or ingress** never held secrets and has
nothing to retire.

## Deletes owed with no job (`SandboxdStorageOwedNoJob`)

A node's storage job is the cluster's record that the node's disk still
owes a wipe. A drain or a delete opens it. An attestation that the
node's storage was destroyed closes it, and an uncordon withdraws it.
The owners (the nodes that own sandboxes) also report, every 30 seconds,
the deletes they still owe each node. This warning fires when the owners
have owed deletes to a node for 30 minutes, and no job is open for it.
The job list alone would not show that this disk may still hold
ciphertext.

**Where to see it.** `GET /v1/cluster/storage-retirements` lists the node
under `obligations` with `"no_job": true`. It shows the count, the owners
that owe it, and which of them are stale. The gauge
`aerolvm_storage_obligations_owed_no_job{key="<node id>"}` holds the
same count. Every server holds the same value. An entry with
`"pending_deletes": 0` and `"orphaned_copies"` lists only copies of
deleted owners: see "Orphaned copies" below. This warning does not
count those.

**Why it happens.**

| Case | What it means |
|---|---|
| The node went away without a delete | The owners cannot reach it, so their deletes wait. No drain made a job. |
| A new machine took a deleted node's ID before an owner reported | An owner's debt opens the old machine's job only in the first 15 minutes after the delete. A debt reported later shows here. |
| A deleted node's deny was pruned before an owner reported | The prune runs once every old cert has expired. After that, nothing in the cluster recalls the delete. |
| An uncordon withdrew the job | The node stays, so its owners deliver to it. That takes seconds. |
| An owner is stale | A dead owner keeps its last count. The view marks it stale. |
| A live node with a debt in flight | Its deletes arrive in seconds. That is why the alert waits 30 minutes. |

**What to do.**

1. Read the node's entry. Note the owners and whether they are stale.
2. If the node is alive, find out why the owners cannot reach it: its
   membership, the internal API's mTLS, the network. Once the owners
   deliver, the entry and the alert go away by themselves.
3. If the node is gone for good, treat its disk like any deleted node's:
   make sure it is wiped, then attest it. An attestation covers the
   reports received before it in the cluster's log, so the entry goes, a
   dead owner's too. A debt an owner reports after the attestation shows
   again. For an ID a new machine took after its delete, the attestation
   covers only the reports received before the new machine joined: a
   later report may count the new machine's copies.

   That rule needs cluster version 56. An attestation taken before every
   server ran version 56 keeps the old rule, which compares times from
   two clocks. Under the old rule, two reports from a dead owner stay
   listed after the attestation, and the alert keeps firing:
   - For an ID a new machine took after its delete, a report received
     between the delete and the attestation.
   - A report received a moment before the attestation, if the clock of
     the server you attested on is behind the leader's.

   A live owner's next report clears either one. For a dead owner:
   - The clock case: attest the node again once the cluster is on
     version 56. The new attestation uses the log rule.
   - The reused-ID case, when the new machine joined before the cluster
     reached version 56: attesting again does not help. The cluster has
     no log position for that join, so every attestation of the ID keeps
     the old rule. Silence the alert for that node only.
4. If a new machine now uses the node's ID, the debt may be the old
   machine's. Wipe the old disk, then attest the ID once, as in "A
   deleted node ID that a new machine reuses", step 2. The cluster sets
   the attestation's time to the delete's, so owners keep their deletes
   for the copies the new machine got after it joined. That holds only
   while the entry shows `"reused_id": true` (about 90 days after the
   delete), and only once every server runs a release with that rule.
   Outside that, never attest the ID while the new machine is in the
   cluster: owners would drop their deletes for copies the new machine
   holds.
5. If the only owner listed is stale and gone for good, and the node it
   owes is alive, delete that owner (`aerolvm delete node <owner>`).
   From cluster version 56, the delete takes the owner's last report out
   of this list, and its counts show as orphaned copies instead, with no
   alert (see "Orphaned copies" below). Before version 56 the entry
   stays: silence the alert for that node only. Either way, the live
   node's own retirement scan still removes copies whose sandbox is
   gone.

   An owner deleted before version 56 normally moves by itself when the
   cluster reaches 56. One whose delete record is already gone (about 90
   days after its delete, once its certificates expired) does not: the
   cluster no longer knows the node, so `aerolvm delete node <owner>`
   answers that the node is unknown. Run `aerolvm delete node <owner>
   --force`. For a node the cluster has no record of, `--force` writes
   the delete record again (the line says `denied: the cluster had no
   record of it`), and at version 56 that moves the report.

### Orphaned copies

From cluster version 56, a delete of a node that owns sandboxes takes
its last report out of the owners' reports. That node never reports
again, so its counts would never go down. The cluster keeps the report
as the record of those copies. `GET /v1/cluster/storage-retirements`
lists each node the report names, with `"orphaned_copies"` (the count)
and `"orphaned_owners"` (the deleted owners it comes from). The gauge
`aerolvm_storage_orphaned_copies{key="<node id>"}` holds the same count.
No alert fires on it, and `SandboxdStorageOwedNoJob` does not count it.

**The count is an upper bound.** It is the count recorded when the owner
was deleted, and it does not go down. A live node removes such a copy
itself once the owner's sandbox is gone or recreated: its retirement
scan runs every 10 minutes (`prepareSecretRefanoutRecord` in
`internal/service/seal_distribute.go`). A live node still keeps a copy
when:

- the sandbox's placement is unbound or from an older release (no seal
  generation, or no recipients);
- the placement's secret reference differs from the copy's;
- the sandbox is under a cell hold (the cell has not decided it yet);
- a scan could not read the placements (it tries again in 10 minutes).

**It matters for a node that is down or gone.** No owner is left to send
it the deletes. Its storage job ends it: a drain or a delete of the node
opens the job, also when orphaned copies are its only debts. Wipe the
disk, then attest it. An attestation covers the orphaned copies as it
covers the owners' reports, so the count goes.

For a live node, an attestation is still the only thing that clears the
count, and an attestation says the disk was destroyed. So either keep
the count as a record (it raises no alert), or drain the node, wipe its
disk, attest it, and join it again.

## Provider canary failure

1. Read `aerolvm_secret_provider_canary_ok` (1 = ok, 0 = failing).
2. For `SB_SECRET_PROVIDER=awskms`: verify `SB_SECRET_AWS_KMS_KEY_ID`, IAM
   `Encrypt`/`Decrypt`/`DescribeKey`, and network path to KMS. For `vault`:
   the token file is readable and its policy allows `update` on
   `transit/encrypt/<key>` and `transit/decrypt/<key>`. For `pkcs11`: the
   helper is running (`aerolvm_pkcs11_helper_restarts_total`) and the PIN file
   and labels are right.
3. Default boot is fail-open unless `SB_SECRET_PROVIDER_STRICT_BOOT=true`
   (required in enterprise mode for every external provider).
   Fail-open keeps the daemon up but new wraps/opens may fail — page on-call.
   With wrapped custody a failing canary also means the node cannot tell a
   revoke from an outage until the key store answers again.

## Key custody

The server key seals every sandbox's toolbox token, registry and mount
credentials, environment and the egress inspection CA. `sandboxd key status`
shows where each key lives on a node (add `--check` to unwrap the server-key
file once). With `SB_CREDENTIAL_KEY_CUSTODY=wrapped` the server key is on disk
only as `credential_encryption.key.wrapped`, wrapped by the customer's key
store (`SB_SECRET_PROVIDER`: `awskms`, `vault` or `pkcs11`), and the node
unwraps it into memory at boot. Design: `plans/customer-key-custody.md`.

A node that cannot reach its key store at boot refuses to start (the log
says `unwrap server key`). systemd retries every 5 s and gives up after 10
failures; `sandboxd-healthcheck.timer` then starts the failed unit again
every 30 s, so the node comes up by itself within about 30 s of the key
store answering. Nothing needs restarting by hand.

Useful gauges, all per node:

| Metric | Meaning |
|---|---|
| `aerolvm_key_custody{key=class,key2=custody,key3=enterprise}` | Where each key class lives (published at boot) |
| `aerolvm_key_revoked` | 1 while this node is stopped by a revoke |
| `aerolvm_key_recheck_total{key=result}` | Re-check results: `ok`, `revoked`, `retired`, `denied`, `throttled`, `unavailable`, `mismatch` |
| `aerolvm_key_rows_stale`, `aerolvm_key_rows_retired` | Rows not on the key store's current version; rows on a version it no longer decrypts. Stale is -1, unknown, until a sweep against the current version finishes (at boot, while the first pass against a new version runs, after a pass that stopped early, and on a node that does not sweep): not yet 0 |
| `aerolvm_key_current`, `aerolvm_key_decryptable` | The key store's current and still-decryptable versions or labels |
| `aerolvm_server_key_ring{key=id,key2=state}`, `aerolvm_server_key_rows{key=id}` | Server-key rotation: the ring this node holds, and how many sealed values each key opens; -1 for every old key until a reseal pass under the current ring finishes |
| `aerolvm_key_store_calls_total{key=backend,key2=op,key3=class}` | Key-store calls by outcome |
| `aerolvm_gateway_signer{key=phase}` | A remote cell's signer gateway: 1 for its signing phase, 0 for the others; not set on any other node |
| `aerolvm_gateway_signer_resets_total{key=reset}`, `aerolvm_gateway_keys_refused_total{key=reason}` | A signer Secret found `wiped` or `rolled-back`; signed key entries a gateway or worker refused (`unverified`, `conflict`) |

### Server key in plaintext

`SandboxdServerKeyPlaintext`: an enterprise node keeps its server key in a
file or the environment, so "the customer holds the keys" is not true on it.
With a key store configured an enterprise node no longer starts like this:
it exits naming `SB_CREDENTIAL_KEY_CUSTODY`, and `sandboxd key` still runs
on it, so the steps below work with the daemon stopped. The alert itself is
left for an enterprise node with no key store (`SB_SECRET_PROVIDER=local`):
give it one first, the two-step way (settings on every node, then the
provider), then wrap.

1. On one node, with the key store reachable: `sandboxd key wrap`. It writes
   `credential_encryption.key.wrapped` and reads it back through the key store.
2. Copy that file to every node (it is ciphertext).
3. On every node set `SB_CREDENTIAL_KEY_CUSTODY=wrapped` and remove
   `SB_CREDENTIAL_ENCRYPTION_KEY` from `/etc/sandboxd/*.env`.
4. Run `sandboxd key verify`, then delete the plaintext key file. sandboxd
   refuses to boot with wrapped custody while a plaintext key is still set.
5. Restart node by node, then work through the
   [migration cleanup](#migration-cleanup).

### Key revoked

`SandboxdKeyRevoked`: the key store said the key is gone on
`SB_SECRET_PROVIDER_REVOKE_AFTER` re-checks in a row (default 3, every 5
minutes). The node dropped the server key from memory, cleared the egress
inspection CA and the injected secrets in the gateway, closed SSH sessions and
proxied toolbox streams, reports `"key_custody": "revoked"` on `/health` and
wrote a `key_revoked` audit record. Sealed operations return
`503 key_revoked`. Running sandboxes keep running and their public routes stay
up.

- **On purpose:** check the alert fired on every node that uses the key.
- **Not on purpose:** read the key store's own log (Vault audit device,
  CloudTrail, the HSM audit log) for who deleted or disabled the key, then
  restore it: Vault/OpenBao from your Transit backup or snapshot, AWS KMS with
  `aws kms cancel-key-deletion` and `aws kms enable-key`, PKCS#11 from the
  HSM's backup under the same label.

The node resumes on its own within one re-check of the key coming back
(`key_recovered` record); no restart. A `403`, an outage or a retired version
never counts toward a revoke.

**On a remote install (BYOC).** The key is the customer's: the gateways and
workers keep the data ring wrapped by the customer's key store, and the
chart carries this alert for them. When the customer disables the AWS KMS
key or schedules its deletion, every gateway and worker that uses it stops
its sealed work as above. The control cell does not hold the data ring and
keeps working. To undo it, the customer runs `aws kms enable-key` (and
`aws kms cancel-key-deletion`) on that same key. Do not point the install
at a new key to get going again: the rows already wrapped under the old
key still need it (see [Data ring rewrap needed](#data-ring-rewrap-needed)).

### Revoke on purpose

| Backend | Revoke | Undo |
|---|---|---|
| Vault / OpenBao | `vault write transit/keys/<key>/config deletion_allowed=true`, then `vault delete transit/keys/<key>` | restore the key from a Transit backup |
| AWS KMS | `aws kms disable-key --key-id <key>` (or schedule deletion) | `aws kms enable-key` (and `cancel-key-deletion`) |
| PKCS#11 | delete the key object named by `SB_SECRET_PKCS11_KEY_LABEL` with the HSM's tool | restore the object from the HSM's backup |

Every node stops within `SB_SECRET_PROVIDER_RECHECK_INTERVAL ×
SB_SECRET_PROVIDER_REVOKE_AFTER` (15 minutes by default). sandboxd refuses a
Vault token that may create keys, because Transit would silently recreate a
deleted key on the next encrypt.

### Retired key version in use

`SandboxdKeyVersionRetiredInUse`: rows on this node are wrapped under a key
version or label the key store no longer decrypts, so those sandboxes cannot
start or fail over here.

1. Make the old version decryptable again: Vault lower
   `min_decryption_version`; PKCS#11 put the old label back in
   `SB_SECRET_PKCS11_DECRYPT_KEY_LABELS`.
2. Wait for the hourly sweep: `aerolvm_key_rows_stale` 0 on every member.
3. Retire the old version again.

### Key store throttling

`SandboxdKeyStoreThrottling`: over 5% of one backend's calls were throttled
for 15 minutes. Creates wait longer (`aerolvm_key_store_limiter_wait_seconds_bucket`
with `key="foreground"`). Raise the key store's limit (Vault rate-limit
quotas, an AWS KMS quota increase, more HSM sessions), or lower
`SB_SECRET_PROVIDER_MAX_INFLIGHT` on every node. The re-check and the sweep
use their own two slots and never take a create's.

### Data ring rewrap needed

`SandboxdDataRingRewrapNeeded`: a remote gateway or worker on Kubernetes
starts its data ring from the operator's Secret (its log says `data ring:
starting from the operator's copy`), and that file is wrapped under a key
version that is not the key store's current one. sandboxd does not rewrap
this file itself: the fix would last only until the pod is made again, and
nodes would hold different files.

1. Bump `orchestrator.remote.dataRing.rewrapGeneration` on the AerolCluster.
   The operator runs one Job under the worker service account. The Job has
   no Kubernetes API rights and reads the Secret read-only. It rewraps the
   ring, checks that the new file opens to the same keys, and hands the new
   file back in its termination message.
2. The operator checks the file is the same ring, writes it to your Secret
   (keeping the old file as `wrapped.prev`) and to the node Secrets. Each
   node takes it at its next re-check (5 minutes); nothing restarts.
3. Retire the old key version (for Vault, raise `min_decryption_version`)
   only when both hold:
   - `status.dataRing.rewrap` shows every pod on the new wrapping
     (`podsUpdated` equals `podsTotal`), and
   - `aerolvm_key_rows_stale` is 0 on every gateway and worker. Each
     cluster secret row (sandbox env, registry and mount credentials)
     wraps its own data key under the key store, not under the ring. The
     hourly sweep moves those rows, not the Job, and until it has, a
     retired version leaves them unreadable.

AWS KMS rotates a key in place: there is no old version to retire. To move
a cell to another AWS KMS key, follow
[Rotate the key-store key](#rotate-the-key-store-key): list both keys in
`SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS` first, and this Job is part of step 2.
Disable the old key only when `aerolvm_key_rows_stale` is 0 on every
gateway and worker and `podsUpdated` equals `podsTotal`. A change to the
key-store Secret (such as `SB_SECRET_AWS_KMS_KEY_ID`) reaches a running
gateway or worker only when its pod starts again.

If the Job fails, the Secret is not touched: `status.dataRing.rewrap.message`
and the Job's log say why. A ring with too many retired keys for a
termination message (about 40 retired keys) is refused: retire old keys in
the ring first.

### Data ring copy refused

`SandboxdDataRingCopyRefused`: the operator's Secret holds a data ring file
this node does not take, because it is another ring, an older state of this
ring (a key it holds is gone or back from retired), or because this node's
key store identity cannot open it. The node keeps the copy it runs on.

After a restart it tries the Secret's file, and tries again a few times
when the key store is throttled or down. It falls back to `wrapped.prev`
only when that file holds the same keys in the same states (another
wrapping of them). Otherwise it does not start: it never starts from an
older state, which would seal with a key that is not the current one. The
log names the key and version it needs.

1. Read the node's log (`data ring: the operator's copy was not taken`).
2. Another ring or an older state: put back your Secret's ring at the state
   the cluster's `status.dataRing` records (its `fingerprint` and `keys`).
   The operator raises the `DataRing` condition, False, for this too. It
   also refuses the same keys wrapped another way (`WrappingChanged`),
   unless it wrote that file itself (`rewrapGeneration`) or the file is a
   Vault rotation step: a key staged after a transit rotate, under a newer
   version of the same transit key, with every other key on the version the
   record names. That step goes through with no annotation.
3. Cannot open: give the worker identity decrypt rights on the key named,
   or put back a wrapping it can open.

A cluster restored without its status (Velero's default) rebuilds
`status.dataRing` from the operator's own node Secrets, in the cluster's
namespace or the worker namespace. If none of them is the cluster's, the
`DataRing` condition stays False (`RingUnknown`) until you name the ring
with the `aerolvm.io/accept-data-ring` annotation the condition gives.

### Gateway signer not ready

`SandboxdGatewaySignerNotReady`: in a remote cell, the gateways sign
sandbox tokens with keys they keep in one Kubernetes Secret,
`<cluster name>-gateway-signer`. The gateways' service account may
read and change it, and so may the operator's, whose Role covers every
Secret in that namespace; workers may not. This gateway has not been
ready for 10 minutes (a gateway that can read the Secret but not write it
still signs, yet is not ready). Workers ask another gateway, and tokens
made before keep working. If every gateway shows this, no new sandbox
token can be made in the cell.

The gateway's `/health` shows why in `gateway_signer`:

| Phase | Meaning | What to do |
|---|---|---|
| `starting` | No pass has finished yet | Wait a minute |
| `no-secret` | The Secret is gone | Put it back from a backup, same name and namespace: a copy at the newest generation loses nothing. With no backup, run `helm upgrade`: the chart makes it again, empty, and the gateways write new keys (see Gateway signer reset) |
| `denied` | The gateway's service account may not read or change it | Check the chart's Role and RoleBinding for the gateway signer |
| `unreachable` | The Kubernetes API did not answer | Check the API server from the gateway's node |
| `unreadable` | The Secret holds keys this gateway cannot open: sealed with a data ring key it does not hold, written by a newer sandboxd, or damaged. Or the cell holds a generation so high that no key id is left above it: the log's error ends in `has no key id` | Put the gateways back on the data ring and sandboxd version the Secret was written with, or put back the Secret from a backup. For `has no key id`, neither helps: see "If the generation jumps too high" in `docs/src/content/docs/kubernetes/remote-cell-keys.mdx` |
| `waiting-for-cell` | The Secret is empty and the cell has not said which keys it published | Bring back the link to the orchestrator; the gateways then write keys above the cell's |

A gateway keeps signing for 2 minutes after its last good read, so a short
API outage stops nothing. After a longer one it signs again at its first
good read. A gateway that never read the Secret never signs.

### Gateway signer reset

`SandboxdGatewaySignerReset`: a gateway found the signer Secret empty
(`wiped`) or holding older keys than the cell published (`rolled-back`). It
wrote new keys above the published ones. After `wiped`, every sandbox token
signed before stops working, and so does every API token: the old approval
key signed its record, so nodes refuse it (`SandboxdTokenRecordRefused`
with `unknown_key`). After `rolled-back`, a new key signs at once and no
restored key signs again. Sandbox tokens signed with a restored key that
the cell's published set still holds keep working until the end that set
gives the key. Sandbox tokens signed with a restored key the cell had
already replaced and ended stop, and so do those signed with keys made
after the backup. Clients must ask for new ones. Only the
gateways write that Secret, so find who changed it: the API server's audit
log names the user, if audit logging is on (on EKS you turn it on
yourself). A backup put back on purpose is the common cause; any change
you cannot explain is a security incident.

A `rolled-back` reset with no change to the Secret in the audit log has
three causes: the audit log was off, the cluster's etcd was restored (that
leaves no audit entry), or the cell's generation jumped, not the Secret.
Nothing in the cell can lower a generation. See "If the generation jumps
too high" on the docs page Remote cell signing keys
(`docs/src/content/docs/kubernetes/remote-cell-keys.mdx`).

For API tokens after a restore, see
[API tokens after a Secret restore](#api-tokens-after-a-secret-restore).
After a `rolled-back` reset, API token creates stop until you choose what
happens to the tokens made after the backup
([Gateway signer reset pending](#gateway-signer-reset-pending)).

### Gateway signer reset pending

`SandboxdGatewaySignerResetPending`: the gateways' signer Secret was put
back from an older backup (a `rolled-back` reset), and nobody has chosen
yet what happens to the API tokens made after the backup. The backup holds
the approval key, so those tokens still work. But the gateways no longer
count them, so they cannot keep room to revoke them all. So API token
creates get 503 `reset_pending` until you choose. Revokes still work.
Sandbox tokens are not affected.

1. Find out why the Secret was restored
   ([Gateway signer reset](#gateway-signer-reset)).
2. Choose one:
   - The tokens made after the backup must stop, or you cannot tell
     which they are, or the backup is older than the last approval key
     rotation: [rotate the approval key](#rotate-the-approval-key). Every
     API token the gateways made stops working, and the customer makes new
     ones. The rotation ends the reset.
   - Those tokens may keep working: acknowledge the reset in one gateway
     pod. Wait at least a minute after the reset first: until then, a
     gateway that ran across the restore may still put back API token
     revokes the reset left out, and after the acknowledgement none does
     ([API tokens after a Secret restore](#api-tokens-after-a-secret-restore)):
     `kubectl -n <namespace> exec <gateway pod> -c agent -- sandboxd gateway-signer ack-reset --yes`.
     It prints `acknowledging the reset of generation <G>`, then
     `reset of generation <G> acknowledged`. Creates work again. The
     tokens made after the backup stay uncounted: they work, and a revoke
     of one still lists it
     ([Gateway revoked list full](#gateway-revoked-list-full)).
3. If `ack-reset` printed no answer after `acknowledging the reset of
   generation <G>`, run `sandboxd gateway-signer approval-key` the same
   way. If it shows no reset pending, the acknowledgement landed. If it
   still shows `reset pending at generation <G>`, run
   `ack-reset --yes --generation <G>` again. It clears only the reset it
   names, so it never clears a later one. A 409 means another reset came
   after the one you read: go back to step 1 for it.

A backup taken before the last rotation of the approval key holds the old
key. A restore of it brings that key back, and with it the API tokens the
old key signed that are still in the cell's token list. Rotate the
approval key after such a restore; never acknowledge it.

A `wiped` reset sets nothing pending: the gateways made a new approval key,
so every API token made before already stopped working.

### Gateway keys refused

`SandboxdGatewayKeysRefused`: a gateway or worker refused signed key
entries, or a list of revoked API tokens. `unverified` means no gateway
root the node pins signed an entry or a list, so it did not come from the
gateways: nothing else holds the root's private key
([Gateway root](#gateway-root)). `conflict` means two keys claim one key
id. The node keeps the keys and lists it verified and checks no token with
a refused key, so tokens keep working.

1. Rule out a root change the node's mount has not caught up with. After
   [Gateway root changed](#gateway-root-changed), a node refuses the new
   root's entries until kubelet updates its mount of the root ConfigMap
   (up to about 2 minutes). It takes them at its next read after that,
   and the alert clears 15 minutes later.
2. Otherwise treat it as a security incident: someone added a key or a
   list to what the node reads. Tell Aerol support at once. If the gateways
   also log `the cell did not take the signed key entries` with the error
   `a newer generation of gateway key entries is in place`, the cell's copy
   of the key entries is at a generation above theirs, and nothing in the
   cell can lower it: see "If the generation jumps too high" in
   `docs/src/content/docs/kubernetes/remote-cell-keys.mdx`.

`revoked_overflow` means the node's list of revoked API tokens was full
(46,000), so it dropped the revocations that expire soonest. Only many
Secret wipes or restores within the tokens' lifetimes fill it. A revoke
that answered 204 also removed the token's record from the cell, so the
node takes such a token again only if the cell serves its record again.

1. Find out why the Secret was wiped or restored
   ([Gateway signer reset](#gateway-signer-reset)).
2. Ask the customer to run again every API token revoke that did not
   answer 204: it may have left the token's record.
3. Ask Aerol whether the cell's token list was put back from a backup in
   that time: that is the only way a removed record comes back.
4. If it was, [rotate the approval key](#rotate-the-approval-key): no node
   takes a record the old key signed.

### Gateway root

In a remote cell, the gateways sign every key they hand the nodes (the
sandbox-token keys, the cloud-identity keys and the API token approval
key) and the list of revoked API tokens with one root key. The root's
private half is in the signer Secret, `<cluster name>-gateway-signer`, so
only the gateways hold it. The orchestrator and the workers never do. A
worker cannot sign a key that another node takes.

The gateways write the root's public half to the ConfigMap
`<cluster name>-gateway-root`, under the key `roots`. The chart makes it in
two namespaces: the gateways' and the workers' (`cluster.workerNamespace`),
since a pod can mount only a ConfigMap of its own namespace. The chart's
Role for the gateways gives their service account get and update on that
one name in each namespace. The operator's service account may not update
it: the chart lets the operator update only its own ConfigMaps, by name
(#2463). It can still make the ConfigMap when it is missing, since
Kubernetes cannot limit that by name. A worker's account may not write
it. Every gateway and worker mounts it read-only at
`/etc/aerolvm/gateway-root` and takes only keys that a root it lists
signed. A node that finds no root takes no key. It never falls back to
anything else.

Beyond those two, the chart gives no one a right to write it. But anyone
your cluster lets update ConfigMaps in either namespace (a cluster admin,
a CI account bound to `edit`) can write it too, and so can add a root of
their own: nodes then take keys that root signed, until the gateways write
theirs back. Keep that list short.

The gateways write exactly one root, the Secret's. If the ConfigMap holds
anything else (another root added, an old root, text that does not read,
another key, or `binaryData`), the next gateway pass writes the Secret's
root over it, and that pages ([Gateway root changed](#gateway-root-changed)).
If the gateways cannot write it back (the ConfigMap was made `immutable`,
or their right to update it was taken away), the alert stays up until it
is fixed.

**A new install.** The chart makes the ConfigMap empty, so pods start, but
they hold no root yet. The first gateway pass writes it within 30 seconds
of a gateway being ready. kubelet then updates each pod's mount, which
takes up to about 2 minutes. Until then, the node cannot check the tokens
the gateways signed. A call with a sandbox token or an API token gets 503
with Retry-After there, never the 401 of a bad token, and a sandbox's
cloud-identity token is pushed late. Each such node logs
`gateway root: no gateway root yet` at info level. That is not an error,
and [Gateway root missing](#gateway-root-missing) waits 10 minutes, so a new
install does not page. A root that does not match counts as `unverified`
under [Gateway keys refused](#gateway-keys-refused), which is a different
alert.

**Not on Kubernetes.** A remote cell whose nodes run as machine installs
(systemd) has no gateway signer, so it has no root and no ConfigMap. Its
nodes set no `aerolvm_gateway_roots` gauge, and nothing here pages.

#### If the root is lost

The root is lost with the signer Secret: it was deleted, emptied, or put
back from a backup taken before the root changed.

1. If you have a backup of the Secret from after the last root change, put
   it back, same name and namespace
   ([Gateway signer not ready](#gateway-signer-not-ready), `no-secret`).
2. Otherwise let the gateways make a new root. If the Secret is gone, run
   `helm upgrade`: the chart makes it again, empty. The gateways then write
   new keys and a new root (a `wiped` reset,
   [Gateway signer reset](#gateway-signer-reset)), and write the new root
   over both ConfigMaps
   ([Gateway root changed](#gateway-root-changed) fires, as expected).
3. Nodes take the new keys once kubelet updates their mount (up to about
   2 minutes), and drop every key the old root signed at the same time.
   Until then they refuse the new keys, and
   [Gateway keys refused](#gateway-keys-refused) with `unverified` may
   fire for that window. Every token signed before stops working, as after
   any `wiped` reset. Clients ask for new ones.

If the ConfigMap is lost instead, gateways and workers that run keep the
root they mounted. A new pod does not start until the ConfigMap is back,
because it mounts it. Run `helm upgrade`: the chart makes it again, empty,
and the next gateway pass writes the root.

#### Emergency stop

Use this only when you suspect a gateway is compromised. Set
`cluster.orchestrator.remote.gatewayRootPin=false` and run `helm upgrade`.
Every gateway and worker restarts without the root mount. While it is off,
the workers take no gateway key at all, so **every token the gateways
signed stops working on the workers**: sandbox tokens, cloud-identity
tokens, and API tokens a worker checks. Nothing a gateway signs works on a
worker again until you set it back to `true`. A call with a sandbox token
or an API token gets 503 there, since the worker cannot check it, so
[Sandbox tokens unchecked](#sandbox-tokens-unchecked) and
[Token records unchecked](#token-records-unchecked) fire while callers
keep trying: expected while the pin is off. The gateways keep checking
their own keys with the root in their Secret.

1. Turn the pin off, as above.
2. Find the compromised gateway and replace it: new pod, new node if the
   node itself is in doubt.
3. Make new keys and a new root: delete the signer Secret and run
   `helm upgrade`, which makes it again, empty
   ([If the root is lost](#if-the-root-is-lost), step 2). The old root
   then signs nothing any node takes.
4. Set `gatewayRootPin` back to `true` and run `helm upgrade`. Workers
   mount the new root and take the new keys. Clients ask for new tokens,
   and API token holders make new API tokens, since the approval key
   changed too.

### Gateway root changed

`SandboxdGatewayRootChanged`: a signer gateway found a root ConfigMap that
held something other than the root its signer Secret holds: another root,
a list it cannot read, another key, `binaryData`, or the `immutable` mark.
In normal running the root never changes, so one of two things happened:

- The signer Secret lost its root: it was wiped, or put back from a backup
  taken before the root changed. [Gateway signer reset](#gateway-signer-reset)
  fires too. Follow [If the root is lost](#if-the-root-is-lost).
- Someone other than the gateways wrote the ConfigMap: they added a root,
  or put in another one. Treat this as a security incident. Until the
  ConfigMap is right again and each node's mount holds it, every node
  that mounts it takes keys that any root it lists signed. Find who wrote
  it in the API server's audit log (on EKS you turn audit logging on
  yourself), and check every Role and ClusterRole that can update
  ConfigMaps in the gateways' and the workers' namespaces.
  `aerolvm k8s verify` checks only the gateways' own rights, and that no
  other pod of the install holds a Kubernetes API token; it does not
  check people or other workloads in your cluster.

Then check whether the gateways wrote it back. On a gateway, read
`aerolvm_gateway_roots{key="foreign"}`:

- 0: the gateway wrote its root back. Once a node's mount holds the new
  list (up to about 2 minutes), the node drops every key that a root no
  longer listed signed, and takes the gateways' keys again.
  `aerolvm_gateway_keys_dropped_total` goes up by one on each node then.
- Above 0: the gateway could not write it back, so the list stands and the
  alert stays up. The gateway's log says `the root ConfigMap was not
  updated` and `holds something other than this gateway's root`. The
  ConfigMap was made `immutable` (the API server then refuses every
  update, and the mark cannot be taken off), or the gateways' right to
  update it was taken away. Delete the ConfigMap and run `helm upgrade`
  to make it again (for the `immutable` case), or put the chart's Role
  back. The next gateway pass writes the root, within 30 seconds. If you
  cannot fix it at once, consider the
  [emergency stop](#emergency-stop): it stops every node taking gateway
  keys, so no root in the list is trusted.

Read the ConfigMap with
`kubectl -n <namespace> get configmap <cluster name>-gateway-root -o yaml`
in both namespaces. Each must hold one key, `roots`, with one line:
`ed25519:` and the root.

### Gateway root publish denied

`SandboxdGatewayRootPublishDenied`: for 10 minutes, the API server has
refused (401 or 403) a signer gateway's publish of its root to a root
ConfigMap. The gateways' service account may no longer read the
ConfigMap, or may no longer update one that needs a write. The chart
gives the gateways exactly these rights, so someone with RBAC admin
rights in the cluster changed them.

The cell keeps working: every node keeps the root its mount holds. But
the gateways no longer check that ConfigMap. A root someone else writes
there is not written back, and while the read is refused,
[Gateway root changed](#gateway-root-changed) does not fire for it.

1. Read the gateways' log for `not allowed to use the root ConfigMap`.
   The error names the ConfigMap (`<namespace>/<name>`).
2. Put the chart's rights back: run `helm upgrade`, or restore the Role
   `<cluster name>-gateway-root` and its RoleBinding in the workers'
   namespace, or the gateway signer's Role in the gateways' namespace.
   `aerolvm k8s verify` checks that the gateways hold them. The alert
   clears at the next gateway pass, within 30 seconds.
3. Find who changed them in the API server's audit log (on EKS you turn
   audit logging on yourself). Then check that each root ConfigMap still
   lists only the gateways' root:
   `kubectl -n <namespace> get configmap <cluster name>-gateway-root -o yaml`
   in both namespaces. If one lists anything else, follow
   [Gateway root changed](#gateway-root-changed).

`aerolvm_gateway_roots{key="denied"}` on a gateway is how many root
ConfigMaps its last publish was refused on. An update right taken alone
does not show while the ConfigMap holds the root, since the gateway
writes only to correct it. It shows once a write is needed, and then
[Gateway root changed](#gateway-root-changed) fires too.

### Gateway root missing

`SandboxdGatewayRootMissing`: a gateway or worker of a remote cell has had
no gateway root for 10 minutes. Its mount of the root ConfigMap is empty or
does not read. It takes no gateway key, so sandbox tokens and
cloud-identity tokens fail on it: a call with a sandbox token gets 503
with Retry-After ([Sandbox tokens unchecked](#sandbox-tokens-unchecked)),
and no sandbox on it gets a new cloud-identity token. A new
install waits only a few minutes ([Gateway root](#gateway-root)), so this
is not that.

1. Check that a gateway is ready
   ([Gateway signer not ready](#gateway-signer-not-ready)): only a gateway
   that has read its signer Secret writes the root.
2. Read the gateways' log for `the root ConfigMap was not updated`. The
   error names the ConfigMap (`<namespace>/<name>`). With
   `not allowed to use the root ConfigMap`, the gateways' service account
   may not update it in that namespace: check the chart's Role
   `<cluster name>-gateway-root` and its RoleBinding in the workers'
   namespace, or the gateway signer's Role in the gateways' namespace.
   With `the root ConfigMap does not exist`, it is gone: run
   `helm upgrade`.
3. Read the node's log for `gateway root:`. `the root file is not
   readable` means the ConfigMap holds text that does not read. The next
   gateway pass writes it back, and
   [Gateway root changed](#gateway-root-changed) fires.

### Identity issuer bucket heals

`SandboxdIdentityIssuerBucketHeals`: a gateway of a remote cell found the
cloud-identity issuer's documents in their S3 bucket changed or gone, and
wrote them back, more than 3 times in an hour. The gateways keep the
discovery document and the JWKS in that bucket (the EKS stack's
**AWS roles for sandboxes, with no stored keys**). AWS STS trusts the keys
in that JWKS for every sandbox's role, so whoever writes the JWKS can make
AWS trust a key of their own.

A key change explains at most one write back on each gateway. That
happens when one gateway's 5-minute check lands in the 30 seconds after
the other gateway wrote the change. More than that means something else
writes the bucket.

The alert cannot see everything. A gateway reads the bucket back every
5 minutes. Someone who can write the bucket could put in their own JWKS,
use it with AWS STS, and put the real one back before the next read.
No heal is counted then. Only CloudTrail S3 data events show those
writes, so turn them on for the bucket before you need them. In the
CloudTrail console, open your trail (or create one). Under **Data
events**, add **S3**, choose **Write** events only, and name the issuer
bucket (`aerolvm-issuer-<stack id>`). Each write then shows as a
`PutObject` event with the principal that made it. Every `PutObject`
should come from the gateways' writer role, or once from the seed role
when the stack is made. Data events cost money for each event, but this
bucket gets only a few writes a day.

1. Read the gateways' log for
   `identity issuer: the bucket no longer held the document this gateway wrote`.
   It names the document.
2. Find the writer in CloudTrail. S3 object writes show there only with
   data events on for the bucket. If they are off, turn them on now.
3. Check the bucket policy. The stack's policy denies `s3:PutObject`
   and `s3:ReplicateObject` on the bucket's objects to every principal
   but two roles: the gateways' writer role and the seed role. It denies
   `s3:DeleteObject`, `s3:DeleteObjectVersion` and `s3:ReplicateDelete`
   to every principal but the installer's role. Replication from another
   bucket writes and deletes objects too, so each statement names it.
   So only a principal that may change the bucket policy can let another
   writer in. If either statement is gone or names another principal,
   find who changed the policy, and put back the template's
   `IssuerBucketPolicy`.
4. The account's root user can always remove a bucket policy. That is
   the break-glass, and it also removes this guard. Treat a write you
   cannot explain as a security incident: check CloudTrail for
   `AssumeRoleWithWebIdentity` calls on the sandboxes' roles while the
   bucket held another JWKS.

### Identity auto-promote held

`SandboxdIdentityAutoPromoteHeld`: a signer gateway of a remote cell has
waited 15 minutes to make its next cloud identity key active, because
the JWKS in the S3 issuer bucket does not list that key yet. The
gateways make a next key active on their own after a ring promote or a
restored Secret, once the key's lead (15 minutes by default) has passed:
the old key may be one the earlier ring key could open. AWS STS reads
the keys only in the bucket, so a key that signed before the bucket
held it would fail every token. So the gateway waits, and the old key
signs on. Sandboxes keep working, but the old key is not replaced yet.

The gateway's log says `identity: the next key's promote waits until the
issuer bucket's JWKS lists it`, with the key id, once when the wait
starts, and `no longer waits` once when it ends.

A pass that cannot read the signer Secret reports no hold for that pass,
so the log says `no longer waits`, and `waits` again at the next pass
that reads it.
The alert looks at the last 2 minutes, so one such pass, or a missed
scrape, does not start its 15 minutes again. Reads that fail for 2 to 10
minutes at a time do start it again. `SandboxdGatewaySignerNotReady`
fires only after 10 unbroken minutes of failed reads, so reads that fail
now and then for a few minutes fire neither alert. The gateway's log
shows them.

1. Find why the gateways cannot write the bucket. Their log says
   `identity issuer: could not write the issuer's documents to the bucket`
   with S3's answer. The usual causes are the writer role (its trust or
   its policy), the bucket policy, or S3 Block Public Access.
2. Fix it. The gateways write the JWKS within 30 seconds, and the next
   pass makes the key active. The alert clears within about 2 minutes.
3. If the old key must stop signing at once, and the bucket cannot be
   written soon, treat it as a key leak: see
   [Turning access off](https://microvm.aerol.ai/sandbox-cloud-identity/#turning-access-off).

### Token record refused

`SandboxdTokenRecordRefused`: a gateway or worker of a remote cell refused
API token records the cell served. The caller got 401, the same answer as
for a token that does not exist. In a remote cell the customer's gateways
sign each API token record they make, and every gateway and worker takes a
record only with that signature, made for its own cell. The node logs each
refused record once, with its token id and the reason, under "refused an
API token record". The reasons:

- `unsigned`: the record has no signature.
- `unknown_key`: a key the gateways do not hold signed it. Right after a
  `wiped` reset ([Gateway signer reset](#gateway-signer-reset)) or an
  [approval key rotation](#rotate-the-approval-key) this is every API
  token made before, not a new incident: make new tokens.
- `bad_signature` or `changed`: the record was changed after a gateway
  signed it.
- `other_cell`: a gateway signed it for another cell.
- `no_cell`: the node has no cell id of its own: its cluster CA file
  holds no certificate.

1. For `no_cell`, fix the node's cluster CA file; the node refuses every
   API token until then.
2. Otherwise treat it as a security incident: only the orchestrator, which
   Aerol runs, serves the token list, and it served a record no gateway
   made as it stands. Note the token ids from the log and tell Aerol
   support at once. Those tokens do not work on any node that checks them.

A revoked token the cell still serves (`revoked`) is the customer's own
revoke. It is counted but not paged. A record the node could not check yet
(`no_keys`, `no_revoked_list`) is an outage, not this alert: see
[Token records unchecked](#token-records-unchecked).

### Token records unchecked

`SandboxdTokenRecordsUnchecked`: a gateway or worker of a remote cell has
kept refusing API token records it could not check for five minutes,
with no gap of 2 minutes or more between refusals. Callers with API
tokens get 503 on that node, with Retry-After: the token may be good, so
the node never answers with the 401 of a bad one.
A token that is bad in a way the node can see without a key (no
signature), or that a list it holds revokes, still gets 401. The node
logs each refused record once, under "could not check yet". The reasons:

- `no_keys`: the node has read no approval key from the gateways since it
  started, or its mount of the root ConfigMap holds no root yet (see
  [Gateway root missing](#gateway-root-missing)).
- `no_revoked_list`: it has read no revoked-token list that the gateways'
  root signed. Until it has, it cannot tell "nothing revoked" from "not
  read yet", so it refuses rather than let a revoked token through.

A healthy cell never refuses for these: a lookup on a node that just
started waits for its first read (up to about 4 s). One case is the
exception, and clears by itself: a new cell's workers. Their mount of the
root ConfigMap holds the root only after the kubelet's next refresh (up
to about 2 minutes after the gateways publish it), so a call with an API
token in that window gets 503. The refusals stop once the mount catches
up, and a burst of up to about 3 minutes does not page. So when this
alert fires, the refusals kept going: the gateways' key feed does not
reach this node.

A wiped signer Secret (see [Gateway signer reset](#gateway-signer-reset))
has a short window too, which also clears by itself. Until a worker's
mount lists the new root (up to about 2 minutes), the worker keeps the old
approval key. A new API token is signed with the new key, so on that
worker it gets 401, counted as `unknown_key`, not as a record it could
not check: a record signed by a key no gateway made looks the same. Once
the mount lists the new root, the worker drops the old keys; a call gets
503 until it reads the new ones, then works. Tokens made before the wipe
stop working: make new ones.

1. Check that at least one gateway signs: `aerolvm_gateway_signer{key="ready"}`
   is 1 on a gateway. `SandboxdGatewaySignerNotReady` fires when it is not;
   see [Gateway signer reset](#gateway-signer-reset).
2. Check that the node reaches the gateways over the cluster network: it
   reads each gateway's key feed, and a link cut or a network policy can
   block that.
3. It clears on the node's next read (every minute, and on a lookup at
   most every 5 s) once a gateway answers. No restart is needed.

### Token record gate not ready

`SandboxdTokenRecordGateNotReady`: a gateway or worker of a remote cell
pins the gateways' root, but for 10 minutes it has held no live approval
key (`key="approval_keys"`) or no signed revoked-token list
(`key="revoked_list"`). It refuses every API token record with 503 now,
whether or not anyone calls. [Token records unchecked](#token-records-unchecked)
counts refusals, so it needs callers that keep coming: on a cell whose
only API token is one cron job's, the job gives up after a minute and
that alert never fires. This one reads the gate itself, through
`aerolvm_token_record_gate`:

- `approval_keys`: the live approval keys the node holds. At 0, every
  record is refused `no_keys`.
- `revoked_list`: 1 once the node has read a revoked list the gateways'
  root signed since it started (a gateway signs an empty list too), else
  0. At 0, every record is refused `no_revoked_list`.

A new cell's workers get both within about 2 minutes of the gateways
publishing the root, and a root change drops the keys until the next
read, about a minute. Neither lasts 10 minutes. A node that pins no root
does not fire this; [Gateway root missing](#gateway-root-missing) pages
for it.

Follow the steps of [Token records unchecked](#token-records-unchecked):
the same key feed brings the approval keys and the revoked list. It
clears on the node's next read once a gateway answers (every minute on a
worker, every 30 seconds on a gateway). No restart is needed.

### Sandbox tokens unchecked

`SandboxdSandboxTokensUnchecked`: a gateway or worker of a remote cell has
kept answering sandbox tokens with 503 for five minutes, with no gap of 2
minutes or more, because it holds no live gateway key to check them with
(`aerolvm_sandbox_tokens_unchecked_total{key="no_keys"}`). The token may
be good, so the node never answers with the 401 of a bad one. This covers
the API (the v1 toolbox, and the Daytona, E2B and Runloop facades, which
then refuse a sandbox token anyway) and a token-gated public URL. A token
the node can tell is bad with no key (malformed, or a key id no gateway
uses) still gets 401. Once the node holds a key, a token that key does not
check gets 401 again.

Like [Token records unchecked](#token-records-unchecked), a new cell's
workers cannot check a token until the kubelet refreshes their mount of
the root ConfigMap (up to about 2 minutes). Until they pin the root and
read an approval key, they report not ready and take no new sandbox
(#2467), and a call that still reaches one gets 503. That burst does not
page. When the
alert fires, the node pins no root
([Gateway root missing](#gateway-root-missing) pages for that after 10
minutes), or it pins the root but the gateways' key feed does not reach
it. Follow the steps of [Token records unchecked](#token-records-unchecked):
the same feed carries the sandbox token keys and the approval keys. It
clears on the node's next read once a gateway answers. No restart is
needed.

### Approve a sign-in change

No alert: this is the routine path. In a remote cell, Aerol proposes
each change to the identity file (planned: it proposes none yet), and
the customer's admin
approves it at one of the customer's gateways. No node uses a proposal
before then. The CLI steps are in the docs:
[Approve a sign-in change on a remote cell](https://microvm.aerol.ai/cli/#approve-a-sign-in-change-on-a-remote-cell).
Approvals have no SDK method.

Before you approve:

1. Run `aerolvm describe signinproposal <id>` against a gateway, and read
   every changed line. A new issuer is a provider your people can sign in
   with; a new binding gives a group a role. Approve only what your own
   team asked Aerol for.
2. Every check must PASS. A FAIL stops the approval, and nothing is
   approved.
3. The proposer is the name Aerol gives it; nothing on your side checks
   it. When in doubt, confirm the change with Aerol through your own
   channel.

After you approve, the CLI prints one of two answers:

- `version N approved, and the cell took it`: your nodes move to the new
  version.
- `version N approved, not yet taken by the cell`: the gateways hold the
  approval and send it to the cell again on every pass. If it is still
  not taken after about 20 minutes, `SandboxdIdentityApprovalUnpublished`
  fires: see [Identity approval unpublished](#identity-approval-unpublished).

A Stale proposal (made against another version) or an Expired one (more
than 72 hours old) cannot be approved: ask Aerol to propose it again.
Aerol withdraws a proposal it no longer wants, and it leaves the list.

A proposal may not add or change an issuer's `jwks_file`: only your Helm
values may. A change to your Helm identity file needs no approval; a
gateway signs it as the next version, and a refused one fires
`SandboxdIdentityHelmChangeRefused` (see
[Identity Helm change refused](#identity-helm-change-refused)).

Each approval writes an audit record on the gateway: the reason
(`approved:console`), the version, its base, and who approved
(`by_kind`, `by_name`). If the cell then refuses an approval a gateway
signed, the gateway writes another with `refused:` and why. A failed
check (409) or a "no" at the prompt writes none: nothing was approved.
The cell's
action log has Aerol's side: each proposal and withdraw, with the person
at Aerol who made it
([BYOC fleet tickets](byoc-fleet-tickets.md#who-may-call-what-on-a-remote-cell)).

### Identity approval refused

`SandboxdIdentityApprovalRefused`: a gateway or worker of a remote cell
refused an identity file a source served. In a remote cell the customer's
gateways approve each version of the cell's identity file (the issuers and
group bindings for sign-in). The cell stores the approved file and serves
it to the gateways; the gateways serve it to the workers. A node uses a
version only when a gateway's approval checks for it, for its own cell.
A refused version is not used: the node keeps the identity file it has.
It logs each refused version once, with the reason, under "refused an
identity file the customer's gateways did not approve as it stands". The
reasons:

- `unknown_key`: a key the gateways do not hold signed the approval.
- `bad_signature`, `hash` or `version`: the file or the approval was
  changed after a gateway approved it.
- `other_cell`: a gateway approved it for another cell.
- `older`: it is below the version the node uses.
- `floor_hash`: it has the version of the node's floor, with other
  content. A gateway's floor is the version the gateways' Secret names.
  A worker's floor is the version in its floor file (step 4 of
  [Identity waiting](#identity-waiting)).
- `base`: it was made from another version than the one the node holds.
- `parse`: it does not parse as an identity file on this node.
- `jwks_file`: a version proposed in the console adds or changes a
  `jwks_file`, which only the cell's own install may do.

1. Right after a `wiped` reset ([Gateway signer reset](#gateway-signer-reset)),
   `unknown_key` on the cell's current version is that reset, not a new
   incident: a lost key approved it. Nodes that use it keep it.
   - A gateway that uses that version and was up through the wipe
     approves the same file again under the new key, as the next
     version, within a minute. Its audit chain gets an
     `identity_approval` record with the reason `approved:rekey after
     wipe`, the version, and the old and new key ids. The nodes take the
     new version, and the alert ends.
   - If every gateway restarted after the wipe, none can check that
     version, so none approves anything by itself, and the nodes wait
     ([Identity waiting](#identity-waiting)). The customer's admin
     approves a file:
     [Identity file after a wiped Secret](#identity-file-after-a-wiped-secret).
     Aerol support cannot do it for them: Aerol holds none of the
     customer's keys.
2. `older` after a restore of the cell (Aerol restored the orchestrator
   from a backup, so its state went back) is the cell serving a version
   below the one the nodes use. That is the check working: the nodes
   keep their file and do not go back. Ask Aerol support to confirm the
   restore. With no restore, treat it as in step 4.
3. `parse` during an upgrade can be a node on the older build that does
   not know a field the newer one wrote. It ends when the node is
   upgraded.
4. Otherwise treat it as a security incident: only the orchestrator, which
   Aerol runs, serves the approved file to the gateways, and it served a
   file no gateway approved as it stands. Note the version and reason from
   the log and tell Aerol support at once. The node keeps its file, so
   sign-in still works as before.

A refusal the node could not check yet (`no_keys`, `no_cell`, `no_floor`)
and `below_floor` are counted but not paged. On a gateway, `below_floor`
is a cell that has not taken the gateways' newest approval yet. On a
worker, it is a gateway that served a version below the worker's floor
file. A node that waits for a file because of them shows in
[Identity waiting](#identity-waiting).

A node that uses an approved version never goes back to the Helm file
when a source answers that the cell holds no approved file. That answer
is not signed. The node keeps its version, counts the answer in
`aerolvm_identity_none_while_held_total` (not paged), and logs "it keeps
it" at most once a minute, with the version and the source. A few counts
right after a new version are a gateway that has not read the cell since.
A count that keeps rising means the cell, or a gateway, went back: treat
it as `older` in step 2.
A worker keeps this rule across a restart, through its floor file: see
step 4 of [Identity waiting](#identity-waiting).

### Identity waiting

`SandboxdIdentityWaiting`: a gateway or worker of a remote cell has waited
10 minutes after it started to learn which identity file the customer
approved. Until a source answers, it uses no identity file: sign-in
through an identity provider gets 503 on that node. API tokens and the
operator token still work. A gateway asks the cell (over the link) and
the other gateways; a worker asks the gateways. When the cell holds no
approved file, the node uses the file from its install (Helm). The
gauge `aerolvm_identity_waiting` is 1 while it waits. Each minute the
node logs "waiting for the first answer on the approved identity file"
with `source` (what it asks) and `last_error` (why the last ask failed).

1. Read `last_error` in the node's log.
   - `cell: ...` on a gateway with `gateways: no answer from a gateway
     that knows`: the gateway cannot reach the cell, and no other gateway
     has an answer. This happens when every gateway restarts during a
     link cut. Fix the link (`SandboxdCellLinkDown`, [its runbook](kubernetes.md#sandboxdcelllinkdown)). It ends
     on the first answer.
   - `gateways: no answer from a gateway that knows` on a worker: no
     gateway answers it, or none has its own answer yet. Check the
     gateways first.
2. A gateway that logs "has not read its signing Secret yet" waits for
   its signer: see `SandboxdGatewaySignerNotReady` and
   [Gateway signer reset](#gateway-signer-reset).
3. A gateway that logs "the gateways' Secret names approved version"
   learned that the cell holds no approved file, but the gateways
   approved one. The cell went back (a restore), or it has not taken the
   approval yet. The node does not use its install's file in its place,
   since that file is not what the customer approved. Tell Aerol support
   if it lasts.
4. A worker that logs "used approved version before it restarted" heard
   from a gateway that the cell holds no approved file, but it used that
   version before it restarted. A worker keeps the newest approved
   version it used in the file `identity-approved-floor.json`, in the
   folder of its database (`SB_DB_PATH`). While that file names a
   version, the worker does not take the Helm file: the answer "none" is
   not signed, so one gateway alone could send it. The worker waits for a
   gateway that holds that version or a later one.
   - A gateway that is behind ends this on its next pass.
   - If it lasts, the cell went back: check the gateways as in step 3.
     After a restore of both the cell and the signer Secret, see
     [Identity file after a Secret restore](#identity-file-after-a-secret-restore).
   - A worker that logs "cannot read its floor file" waits the same way,
     and `aerolvm_identity_floor_file_errors_total{key="read"}` counts
     it. Fix the file, or remove it: the worker reads it again on its
     next ask. A signed version from a gateway also ends the wait, and
     the worker writes the file again.
   - `aerolvm_identity_floor_file_errors_total{key="write"}` counts a
     floor file the worker could not write. The worker keeps the version
     it uses, but after a restart it starts from the file as it was.
     Check the disk that holds `SB_DB_PATH`.
   - Both keys fire `SandboxdIdentityFloorFileErrors`: see
     [Identity floor file errors](#identity-floor-file-errors).
   - A new worker has no file, and takes "none" as before. So does a
     worker pod on the chart's default `emptyDir` state volume after its
     pod was replaced; a container restart keeps the file.
   - The file guards against a gateway that is not honest. It does not
     guard against someone who can write on the worker's disk: they can
     lower or remove the file between restarts, and nothing counts it
     (the start log shows only the new value). Such a writer could change
     the worker's database too.
5. If the node logs refusals, see
   [Identity approval refused](#identity-approval-refused). After a
   wiped signer Secret, with every gateway restarted, the gateways refuse
   the cell's version with `unknown_key` and wait until the customer's
   admin approves a file:
   [Identity file after a wiped Secret](#identity-file-after-a-wiped-secret).

No restart is needed: the node asks every 5 s and stops waiting on the
first answer.

### Identity floor file errors

`SandboxdIdentityFloorFileErrors` (warning) fires when a worker of a
remote cell fails on its floor file, `identity-approved-floor.json` in
the folder of `SB_DB_PATH` (see step 4 of
[Identity waiting](#identity-waiting)). The file keeps the worker from
taking an older identity file after a restart. The `key` label says
which step failed, and `aerolvm_identity_floor_file_errors_total{key}`
counts each failure.

- `key="write"`: the worker could not write the file, or wrote it but
  could not sync its folder. Its log says "could not write this worker's
  approved identity floor file", "could not sync its folder", or "still
  cannot sync the folder". The floor in memory is right, and the worker
  keeps the version it uses. But if the node crashes before the disk
  catches up, the file may come back one version behind. Check the disk
  under `SB_DB_PATH`: is it full, read-only, or are there I/O errors in
  the kernel log? Fix the disk; no restart is needed:
  - after a folder sync that failed, the worker syncs the folder again
    on every pass (every 60 s, or every 5 s while it waits), and logs
    "the file is durable" when a sync works;
  - after a write that failed, the next version it takes writes the
    file again.
- `key="read"`: the worker cannot read or parse the file. Until it
  can, it refuses the answer that the cell holds no approved file. Follow
  step 4 of [Identity waiting](#identity-waiting): fix the file or
  remove it.

The counter rises on every pass while the disk keeps failing, so the
alert stays on. It clears 15 minutes after the last failure. Its
severity is warning: one failed write is a disk problem, and the floor
in memory stays right. The key-custody owners may raise it.

### Identity file after a Secret restore

A signer Secret put back from a backup can hold an older approved
version than the one the gateways use. On its next pass, a gateway that
uses the newer version lifts the Secret to that version. It signs
nothing new, and it logs "raised it". The Helm file of now counts as
signed. So the backup's older Helm file is never signed over a later
console change.

If the gateway cannot read the Helm ConfigMap at that time, it still
lifts the Secret. The first Helm file it reads later counts as signed,
and the gateway logs "it counts as signed and was not signed". If the
customer changed the ConfigMap in that time, they edit it again to sign
the change.

If the cell went back too, and every gateway restarted, no gateway lifts
the Secret. The gateways go on from the older version, and the next
approvals reuse version numbers with new content. Each worker keeps the
newest version it used in its floor file, so it refuses those versions
(`below_floor`, then `floor_hash` at its floor's own version, which pages
`SandboxdIdentityApprovalRefused`) and waits (`SandboxdIdentityWaiting`).
This is a step of the restore. Once Aerol support confirms the restore
of the cell, on each worker that waits, move its floor to the version
the gateways serve now with the operator's
[identity floor reset](#identity-floor-reset):

1. Read the floor, and what each gateway serves:

   ```
   ns=<the workers' namespace>
   pod=<the worker pod>
   kubectl -n $ns exec $pod -c agent -- sandboxd identity-floor show
   ```

   On a VM, run `sudo sandboxd identity-floor show` on the worker.
2. Run the reset it prints, with the restore's change ticket:

   ```
   kubectl -n $ns exec $pod -c agent -- sandboxd identity-floor reset --from <floor> --to <version> --ticket <ticket> --yes
   ```

   It needs no restart. `--to 0` is only for a cell that went back to
   before its first approval, when every gateway says it holds none.
3. The worker takes that version from a gateway at its next pass, and
   writes the file again from there.

### Identity file after a wiped Secret

The gateways' signer Secret was wiped, and every gateway restarted after
it. A key the Secret no longer holds approved the cell's identity file,
so no gateway can check it. The gateways do not go back to the Helm file
by themselves: that could undo a change approved since, such as a
removed identity provider or tighter claims. So they wait
(`SandboxdIdentityWaiting`): sign-in through an identity provider gets
503, and API tokens and the operator token still work. It ends when the
customer's admin approves a file. Each step below runs `aerolvm` against
a gateway (`aerolvm login <gateway URL>`) as the customer's admin: an
identity-provider sign-in, or an API token with admin on every team. The
cell's own operator token is refused.

1. Read the state: `aerolvm identity-file`. Its `Recovery` line shows the
   cell's version and that file's SHA-256. It is there only while the
   Secret holds no approved version, the gateway uses none, and the
   cell's version fails its check on `unknown_key` alone.
2. Choose the file to approve on that version:
   - The Helm file: `aerolvm identity-file helm` shows it, its SHA-256
     and the checks. `aerolvm identity-file approve-helm` shows the same,
     asks, and approves it on the base the helm view shows: its base
     version and that version's SHA-256. After a wiped Secret, that base
     is the cell's version from step 1.
   - Or a file the console proposes again on the cell's version: approve
     that proposal as any other (`aerolvm get signinproposals`, then
     `aerolvm approve signinproposal <id>`).
3. The gateway signs it as the cell's version + 1 and sends it to the
   cell. Its audit chain gets an `identity_approval` record with the
   reason `approved:recovery` and the admin's name. The nodes take the
   new version and stop waiting.

A 409 that says the admin approves the Helm file only after a wiped
signer Secret means the Secret holds an approved version, or the cell's
version fails for another reason: see
[Identity approval refused](#identity-approval-refused). A Secret put
back from a backup taken before the last approval key rotation holds an
older approved version and lost the newer key: the operator first runs
the [identity floor reset](#identity-floor-reset), and then the admin
runs these steps.

A file that holds a control or invisible character gets a FAIL check
and is never approved. That covers a terminal escape, a bidi control
such as U+202E, a zero-width space and a line separator. Tabs and line
ends (LF or CR LF) are fine. The Helm file, which the customer writes,
may also hold the zero-width non-joiner and joiner (U+200C, U+200D),
which Persian and Indic names need; a file the console proposes may
not. The same check stops a gateway from signing a Helm change by
itself: see [Identity Helm change refused](#identity-helm-change-refused).

### Identity floor reset

`SandboxdIdentityFloorReset` (critical) fires when the operator of a
gateway or worker reset its identity floor. The floor is the newest
approved identity-file version a node used. It keeps the node from
taking an older file, or the unsigned answer "the cell holds no approved
file", which could undo an approved change. After some restores the
floor itself keeps a node waiting, and only this break-glass step gets
it out. It weakens a guard on purpose, so:

- Only the node's own operator runs it, in the node's pod, with the
  node's token on its local listener (`sandboxd identity-floor`). The
  cell's operator token from anywhere else, a fleet ticket, an
  identity-provider sign-in and an API token are refused. Aerol's side
  can never run it.
- It names the floor it moves from and the floor it moves to, both
  exactly (version and SHA-256), and a change ticket. It moves the floor;
  it does not drop it while a source serves a version.
- Each reset, and each refused one, writes an `identity_approval` audit
  record on the node, with the reason `floor:reset` (or
  `refused:floor reset (<guard>)`), and a WARN line. The record names
  the ticket, both floors with their SHA-256, the node and the caller.
- It is allowed once an hour per node. The time is kept in
  `identity-floor-reset.json` next to the node's database (`SB_DB_PATH`),
  so a restart does not reset it. The same reset sent again (a retry)
  is allowed.
- Every reset pages, and so does a reset whose signer Secret write did
  not finish (key `failed`): it may have landed.

Use it only in one of these cases:

- **A gateway:** its signer Secret was put back from a backup taken
  before the last approval key rotation, and every gateway restarted
  since. The Secret holds the old key and an older floor; the cell
  serves a newer version that the key the restore lost approved. The
  gateways wait (`SandboxdIdentityWaiting`),
  `sandboxd gateway-signer rotate-approval-key` answers that the gateway
  has not checked the file, and `aerolvm identity-file` shows no
  `Recovery` line. The reset rotates the approval key and moves the floor
  to the cell's version, in one write. It signs nothing.
- **A worker:** after a restore of both the cell and the signer Secret
  ([Identity file after a Secret restore](#identity-file-after-a-secret-restore)).

Two people take part. The ticket names both: the operator who runs the
reset, and the person who confirmed the restore and the versions (Aerol
support, for a restore of the cell). On a gateway the reset alone puts
no file in use: the customer's admin approves the next version after it.

On a gateway:

In a cluster part way through an upgrade, finish upgrading the gateways
first. The reset, and the admin's approval after it, must both go through
gateways that run this version: an older gateway has no reset, and
refuses the approval over a reset floor.

1. In one gateway pod, read the state:

   ```
   ns=<the gateways' namespace>
   pod=<a gateway pod>
   kubectl -n $ns exec $pod -c agent -- sandboxd identity-floor show
   ```

   Check that it says `waiting: true`, that the floor is the restored
   version, and that the source `cell` serves a newer version, refused
   (`unknown_key`). The last line prints the reset allowed now.
2. Run that reset with the ticket. Every API token the gateways made
   before stops working, as with any approval key rotation: make new
   ones after.

   ```
   kubectl -n $ns exec $pod -c agent -- sandboxd identity-floor reset --from <floor> --to <cell version> --ticket <ticket> --yes --rotate-approval-key <key id>
   ```

3. The customer's admin approves the next version under the new key:
   `aerolvm identity-file` now shows the `Recovery` line, and the steps
   of [Identity file after a wiped Secret](#identity-file-after-a-wiped-secret)
   apply as they stand. The nodes take that version and stop waiting.

On a worker, follow the steps in
[Identity file after a Secret restore](#identity-file-after-a-secret-restore).

The reset answers 409 when a guard does not hold, and writes nothing.
The answer names the guard:

| Guard | What it means | What to do |
|---|---|---|
| `not stuck` | The node uses a version, or does not wait; or the version it refuses is refused for another reason than the floor | Nothing to reset. Follow the alert that fired. |
| `from` | The floor is not the one named, or it is 0 | Run `show` again and use its values. |
| `to` | The sources serve another version, or the gateways that answered do not agree | Wait a pass (30 seconds), then run `show` again. |
| `no answer` | The cell, or every gateway, did not answer | Fix the link first. A source that does not answer never allows a reset. |
| `floor` | No key the gateway's Secret holds approved its floor | A plain `sandboxd gateway-signer rotate-approval-key` drops that floor: no reset is needed. |
| `key` | The approval key named is not the current one | Run `show` again. |
| `no read` | The gateway has not read its signer Secret or its cell yet, after a start | Wait a minute, then run `show` again. |
| `secret` | The signer Secret changed while the reset ran | Run `show` again. |
| `rate limit` | A reset ran on this node less than an hour ago | Wait until the time it prints. The same reset again is allowed. |
| `rate limit file` | The node cannot read `identity-floor-reset.json` | See below. |
| `floor file` | The worker cannot read its floor file, or could not start writing it (nothing was written) | See step 4 of [Identity waiting](#identity-waiting). For a write, check that the folder of `SB_DB_PATH` is writable and not full, then send the same reset again. |
| `caller` | The call did not come from the node's operator | Run `sandboxd identity-floor` in the node's pod. |

The reset answers 503 when its write did not finish but may have
landed. On a gateway, that is the write of its signer Secret, whose
answer may have been lost. On a worker, the floor file was put in place,
but the sync of its folder to disk failed: the file holds the new floor,
and only a crash before the disk catches up could bring back the old
one. Run `show`. If the floor moved, the reset is done; on a worker,
also check the node's disk, which failed a sync. If not, send the same
reset again (the rate limit allows it). The reset counts under
`aerolvm_identity_floor_resets_total{key="failed"}`, and pages like a
reset that was done: it may have landed.

If the node cannot read `identity-floor-reset.json`, every reset is
refused, and the answer names the file. The file holds the last reset
and its ticket. Record what it holds in the ticket, then remove it by
hand. The command prints it first:

```
kubectl -n $ns exec $pod -c agent -- sh -c 'f="$(dirname "$SB_DB_PATH")/identity-floor-reset.json"; cat "$f"; rm -- "$f" && echo "removed $f"'
```

On a VM, remove it from the folder of `SB_DB_PATH` in
`/etc/sandboxd/sandboxd.env`. No restart is needed.

When the alert fires:

1. Find the ticket. The node's log line "the operator reset this node's
   identity floor" names it, and so does the `identity_approval` record
   with the reason `floor:reset`. A reset whose write did not finish
   (a gateway's signer Secret, or a worker's floor file) logs "the reset
   may have been written" and has the reason `failed:floor reset`: run
   `show` to see whether the floor moved, and handle it as a reset
   either way.
2. Match it to a planned restore. A reset with no ticket you know is a
   security incident: someone with exec into the node's pod weakened
   the guard. On a gateway, the reset alone puts no file in use: tell
   the customer's admin not to approve a recovery they did not plan. Find
   who had exec into the pod (the Kubernetes audit log), and remove that
   access.
3. The alert clears 15 minutes after the reset.

### Identity approval unpublished

`SandboxdIdentityApprovalUnpublished`: a signer gateway of a remote cell
holds an identity-file approval the cell has not taken for about 20
minutes (its gauge over 15 minutes, held for 5). The gateways write each
approval to their signer Secret first, then send it to the cell, and
every pass sends it again until the cell takes it. The gauge
`aerolvm_identity_approval_unpublished_seconds` is the time since the
approval. Nodes keep the file they use. A node that
restarts meanwhile waits for the approved one
([Identity waiting](#identity-waiting)).

1. Check the cell link (`SandboxdCellLinkDown`). Most waits are a link
   cut: the alert ends on the first send that lands. `aerolvm
   identity-file`, run against a gateway, shows the approval on its
   `Pending` line ("approved, not yet taken by the cell", with the time)
   until the cell takes it.
2. Read the gateway's log. "the cell has not taken the gateways' approved
   identity file yet" names the version and the error.
3. The cell refuses an expired or withdrawn proposal for good. The
   gateway that sent it takes the approval back, and the alert ends. If
   it logs that the gateways could not take it back, the customer's
   admin approves a new proposal.
4. "holds no copy" on every gateway: the approval was a Helm change, the
   gateway that signed it restarted, and the Helm file changed again
   since. Put the Helm file back to the approved one (its SHA-256 is in
   the `identity_approval` record), wait until the cell takes it, then
   make the change again.

### Identity Helm change refused

`SandboxdIdentityHelmChangeRefused`: a signer gateway of a remote cell
read a changed Helm identity file and did not sign it, because a check
refused it. The customer's edit has not taken effect: nodes keep the
version they use, and sign-in works as before. Each pass reads the file
again and counts the refusal in `aerolvm_identity_helm_refused_total`
by reason, so the alert holds until the Helm values are fixed. It clears
15 minutes after. The reasons (the `key` label):

- `hidden`: the file holds a control or invisible character. A tab, a
  line end (LF or CR LF), U+200C and U+200D are fine. Anything else is
  not: a terminal escape, a lone CR, a bidi control (U+061C, U+200E,
  U+200F, U+202A to U+202E, U+2066 to U+2069), U+200B, U+2060, U+FEFF
  (a byte order mark from some editors), a line separator, or bytes that
  are not UTF-8.
- `parse`: the file does not parse as an identity file.
- `size`: the file is over the size limit.

1. Read the gateway's log. "the Helm identity file changed but is not
   signed" names the reason, and for `hidden` the line and the
   character as U+XXXX. It repeats at most every 10 minutes.
2. Fix the Helm values: take out the character, or fix the YAML. To see
   what the gateway reads, run `aerolvm identity-file helm` against a
   gateway: it prints the file with each hidden character as an escape
   such as `\u{202E}`, and the same checks.
3. Apply the Helm change. The next pass (within a minute) signs the file
   as the next version, and the counter stops rising.

### Gateway token create limit

`SandboxdGatewayTokenCreateLimit`: a gateway of a remote cell refused API
token creates with 503 `token_create_limit`. The gateways keep two lists
in their signer Secret: the revoked tokens, and the live tokens they made.
Creates stop while 10,000 revoked tokens have not yet expired, or while
the two lists hold 20,000 tokens together. That keeps room to revoke every
live token, so a "revoke all" after a leak always works. Nothing is lost:
tokens already made keep working, and revokes still work.

The cell checks too: it refuses a new token while it holds 20,000 live
tokens the gateways made, and the gateway counts that as `cell_limit`
(`aerolvm_gateway_token_creates_refused_total{key="cell_limit"}`). The
gateways' own lists stop creates first, so the cell's check fires only
when the lists lost count of tokens: after a restore of the signer Secret
that was acknowledged
([Gateway signer reset pending](#gateway-signer-reset-pending)). Creates
start again as those tokens expire or are revoked.

One exception: after the signer Secret is restored from a backup, the
tokens made after the backup still work, but neither list holds them
([API tokens after a Secret restore](#api-tokens-after-a-secret-restore)).

A token leaves its list 10 minutes after it expires, so creates start
again by themselves. That can take days: a token made at a gateway lives
up to a year.

1. Find what fills the lists. Many revokes in a short time fill the
   revoked list: for example a script that makes and revokes a token per
   job. Many live tokens fill the other.
2. Ask the customer to make tokens with shorter lives (`expires_in`) and
   to reuse a token rather than make one per job.
3. A revoke frees no room: it moves a token from the live list to the
   revoked list, where it stays until it expires. A rotation of the
   approval key frees both lists 10 minutes after it
   ([Rotate the approval key](#rotate-the-approval-key)), but it ends
   every API token the gateways made.

Each API token create and revoke rewrites the whole signer Secret. Near
the limits the Secret holds about 740 KB, so a create a second writes
about 44 MB a minute into the Kubernetes API server's etcd history,
until etcd compacts it. Ask customers to make a token per service, not
per job.

### Gateway revoked list full

`SandboxdGatewayRevokedListFull`: a gateway of a remote cell revoked API
tokens it could not add to the gateways' revoked list, because the list
was full. Callers got 503 `revoked_list_full`. The gateway still removed
each token's record from the cell, so the tokens stop working. But they
are not on the list that every gateway and worker checks, so a cell that
served those records again would not be caught.

Creates stop at 20,000 listed tokens, so the list fills past that only
with tokens the gateways did not count: tokens made after the backup that
a restored Secret came from. The list takes 3,000 of those. So this alert
means the Secret was restored, more than once or long after its backup.

1. Find out why the Secret was restored
   ([Gateway signer reset](#gateway-signer-reset)).
2. [Rotate the approval key](#rotate-the-approval-key). Every API token
   the gateways made before stops working, the tokens the restore left
   out included, so they need no revoke after it.
3. Ask the customer to make new API tokens. The rotation empties the made
   list at once, and the revoked list 10 minutes after it, so creates
   work again then.

### API tokens after a Secret restore

A restore of the gateways' signer Secret from a backup keeps the approval
key, so every API token keeps working: the ones made before the backup and
the ones made after it. The gateways' two token lists go back to the
backup's, with one exception:

- **Tokens revoked after the backup** stay revoked. The gateway that
  writes the `rolled-back` reset puts them back in the revoked list, from
  the revoked lists it read before the restore. So a node that starts or
  restarts after the restore refuses them too. The reset's warning names
  how many went back (`revoked_put_back`). The gateway that wrote the
  reset may have started after the restore, so it read none of them. Then
  each gateway that ran across the restore puts back the ones it read, at
  its next pass (every 30 seconds), until the reset is acknowledged or the
  approval key rotated. Its log line "put back API tokens revoked after
  the backup that the reset left out" says how many (`revoked_put_back`).
  Two cases lose some of them:
  - Every gateway started after the restore (all restarted, or the whole
    namespace was restored). None read those revokes, so none can put
    them back.
  - The revoked list was full. A gateway puts back the tokens that expire
    last, and logs the error "the revoked list is full, so some API
    tokens revoked after the backup are not in it again", with
    `not_put_back`.

  In both cases the nodes that kept running still refuse the left-out
  tokens until they expire. A node that starts later relies on the cell
  alone: it takes such a token only if the cell's token list was also put
  back from a backup. A revoke that did not answer 204 may have failed
  before any gateway read it, so no gateway can put it back, and that
  token may work again.

  The reset, or a pass while it is pending, can also put back tokens that
  a rotation of the approval key had already taken off the list, when the
  gateway still held them. If the backup is older than that rotation, this
  keeps them refused, since the restore brought back the key that signed
  them. If not, their records no longer check, and they only take room in
  the list until they expire. If creates then stop at the list's limit (503
  `token_create_limit`), [rotate the approval key](#rotate-the-approval-key).
- **Tokens made after the backup** leave the made list, so the gateways do
  not count them, and the cell may hold that many live tokens past the
  create limit. They keep working. A revoke of one still lists it, at the
  expiry of its record, past 20,000 if it must, up to 23,000
  ([Gateway revoked list full](#gateway-revoked-list-full)). Creates stop
  until you rotate the approval key or acknowledge the reset
  ([Gateway signer reset pending](#gateway-signer-reset-pending)).

After a restore:

1. Find out why the Secret was restored
   ([Gateway signer reset](#gateway-signer-reset)).
2. Ask the customer to run again every API token revoke that did not
   answer 204 since the backup was taken.
3. Check the gateways' logs. If every gateway started after the restore,
   or any gateway logged the error with `not_put_back`, some revokes did
   not go back. Then ask Aerol whether the cell's token list was put back
   from a backup at the same time. If it was,
   [rotate the approval key](#rotate-the-approval-key). This is the only
   fix when every gateway restarted: the revokes they read are gone.
4. If the tokens made after the backup must stop,
   [rotate the approval key](#rotate-the-approval-key). If not, and step 3
   did not rotate it, acknowledge the reset so creates work again
   ([Gateway signer reset pending](#gateway-signer-reset-pending)). Wait
   at least a minute after the reset first, so each gateway that ran
   across the restore has run a pass and put back what it read.

Right after a gateway starts, it answers 503 (Retry-After) to a revoke of
a token neither list holds until it has read the cell's token list: it
cannot yet tell a token the restore left out from no token at all. A
retry a few seconds later works.

### Rotate the approval key

The gateways sign each API token record they make with the approval key,
which they keep in their signer Secret. A pass never rotates it: the
records it signed must keep working. The operator rotates it, and that
ends every API token the gateways made. Rotate it:

- after a restore of the signer Secret, when the tokens made after the
  backup must stop, or when the cell's token list was put back from a
  backup too ([API tokens after a Secret restore](#api-tokens-after-a-secret-restore));
- when `SandboxdGatewayRevokedListFull` fires
  ([Gateway revoked list full](#gateway-revoked-list-full));
- when the approval key may have leaked.

1. Tell the customer: every API token they made stops working, and they
   make new ones after. Sandbox tokens and cloud identity tokens keep
   working: other keys sign them.
2. In one gateway pod (`kubectl -n <namespace> get pods -l
   app.kubernetes.io/component=gateway`):
   `kubectl -n <namespace> exec <gateway pod> -c agent -- sandboxd gateway-signer rotate-approval-key --yes`.
   It first prints `rotating approval key <K> (generation <G>)`, then the
   new key id and the one it replaced.
3. If it printed no answer after `rotating approval key <K>`, run
   `sandboxd gateway-signer approval-key` the same way. If that shows a
   key other than K, the rotation happened. If it still shows K, run the
   rotate again with `--if-current <K>`: it rotates only while K is
   current, so it never rotates twice. Never name the key `approval-key`
   shows after the rotation: that would rotate again.
4. Within about two minutes every gateway and worker refuses the old
   tokens. `SandboxdTokenRecordRefused` fires with `unknown_key` while
   clients still send them: that is the rotation, not a new incident.

The old key also approved the cell's identity file. The rotation
approves the file this gateway uses again under the new key, as the next
version, in the same write, and sends it to the cell: the rotate prints
`approved again under the new key as version <N>`. Sign-in keeps working.
The gateway's audit chain gets an `identity_approval` record with the
reason `approved:rekey`. After a Secret restore, the Secret can hold an
older version than the gateways use. The rotation still approves the
version the gateway uses, never the Secret's older one, and the record
adds `floor_was=v<M>`.

A gateway that has not checked the Secret's version refuses the rotation
with a 409, and nothing is rotated. This is a gateway that still waits
for its first answer, or one that uses an older version than the
Secret's. The message names both versions. The gateway's audit chain
gets an `identity_approval` record with the result `failure` and the
reason `refused:rotation not checked`. Run the rotate again after 30
seconds (one pass), or in another gateway's pod. If every gateway still
waits, fix the wait first
([Identity waiting](#identity-waiting)).

A message like `it uses version N, and the Secret holds version N+1`
means an approval of version N+1 is waiting for the cell to take it.
Wait until the cell takes N+1, then run the rotate again. If the cell
does not take it, fix the link first
(`SandboxdCellLinkDown`, [its runbook](kubernetes.md#sandboxdcelllinkdown)).

The rotation empties the made list. The revoked list keeps the old key's
tokens for 10 minutes after the rotation: a node that still holds the old
key refuses a revoked token. Then a gateway pass drops them: no gateway
serves the old key any more, and a node drops the old key when it reads
the new one, in the same answer as the shorter list. Until
then, creates stay refused while that list holds 10,000 tokens or more
([Gateway token create limit](#gateway-token-create-limit)). Tokens
revoked after the rotation stay listed until they expire. The rotation
also ends a pending reset
([Gateway signer reset pending](#gateway-signer-reset-pending)). The command
works only from inside the gateway pod, with the node's own token: the
orchestrator cannot rotate the key. It answers 503 while the gateway
cannot use its Secret, or right after it starts, before its first pass
has read the Secret and the cell's generation: try again in a minute,
or in another gateway pod.

It answers 409 while the gateways hold an approved identity file, which
the old key signed. No build writes that file yet. If you see this 409,
rotate nothing and tell Aerol support: the steps that rotate the key
(after a restore, or when the revoked list is full) have no other path
yet.

### Rotate the key-store key

- **Vault / OpenBao:** `vault write -f transit/keys/<key>/rotate`. The hourly
  sweep rewraps rows and the server-key file. When `aerolvm_key_rows_stale`
  is 0 on every member, raise `min_decryption_version`.
- **AWS KMS:** AWS rotates a key in place, so a rotation needs nothing. To
  move a cell to another key (B in place of A), keys are per-node settings,
  so it takes four steps, as for PKCS#11:
  1. Give the nodes' AWS identity `kms:Encrypt` and `kms:Decrypt` on B. Put
     the key ids (or key ARNs) of A and B in
     `SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS` on every node and restart node by
     node. An alias is refused in this list: it can point at another key
     later. While the list is set, every row names the key it is under, so
     the sweep rewraps the rows sealed before this release once, under A.
  2. When `aerolvm_key_decryptable{key="awskms",key2="awskms:<B's key id>"}`
     shows on every member, make B the sealing key: set
     `SB_SECRET_AWS_KMS_KEY_ID` to B node by node, or, if it names an alias,
     point the alias at B. On Kubernetes, change the key-store Secret,
     restart the gateway and worker pods (a pod reads the Secret only when
     it starts; an alias needs no restart), and raise
     `orchestrator.remote.dataRing.rewrapGeneration`.
  3. Wait until
     `aerolvm_key_current{key="awskms",key2="awskms:<B's key id>"}` shows on
     every member. Then wait one more sweep interval (1 hour) after the
     last member moved to B, and check that `aerolvm_key_rows_stale` is 0
     on every member. Until the last member moved, the others still sealed
     with A, and their rows reach members that already swept: a member
     counts such a row in the gauge as soon as it arrives, and its next
     pass moves it. On Kubernetes, also wait until
     `status.dataRing.rewrap` shows `podsUpdated` equal to `podsTotal`.
  4. Empty `SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS` and restart node by node,
     then disable A. If `aerolvm_key_rows_retired` is above 0 before that,
     some rows are under a key no node lists (an older move): add that key
     to the list, and wait for the next sweep.

  A node that seals with B and does not list A cannot open A's rows. With
  `SB_CREDENTIAL_KEY_CUSTODY=wrapped` it does not start, and the log names
  `SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS`. In file custody it starts; when
  `SB_SECRET_AWS_KMS_KEY_ID` is a key id or key ARN, each sweep counts A's
  rows in `aerolvm_key_rows_retired` (`SandboxdKeyVersionRetiredInUse`
  alerts) and logs the key they are under. With an alias it cannot tell
  without a call to AWS, so only the opens fail.
- **PKCS#11:** labels are per-node settings, so it takes four steps:
  1. Create label B. Add B to `SB_SECRET_PKCS11_DECRYPT_KEY_LABELS` on every
     node and restart node by node.
  2. When `aerolvm_key_decryptable{key="pkcs11",key2="p11:B"}` shows on every
     member, set `SB_SECRET_PKCS11_KEY_LABEL=B` and move A into the decrypt
     labels, node by node.
  3. Wait until `aerolvm_key_current{key="pkcs11",key2="p11:B"}` shows on
     every member. Then wait one more sweep interval (1 hour) after the
     last member moved to B, and check that `aerolvm_key_rows_stale` is 0
     on every member, as for AWS KMS above.
  4. Remove A from the decrypt labels, then destroy A.

### Rotate the server key

A new server key makes copies of the old one (old backups, cred bundles, a
pre-wrap plaintext file) useless for anything in the current database. Every
node must run a release that reads a key ring first; `--stage` checks that.

1. `sandboxd key rotate --stage` on one node. Copy the file it names to every
   node, and into the cred bundle future joiners use. Wait until
   `aerolvm_server_key_ring{key="1",key2="decrypt"}` shows on every member
   (one re-check interval).
2. `sandboxd key rotate --promote`, copy the file again. Each node seals new
   data with the new key and reseals its stored values. Wait until
   `aerolvm_server_key_rows{key="0"}` is gone and
   `aerolvm_server_key_ring{key="1",key2="current"}` shows on every member.
3. `sandboxd key rotate --retire 0`, copy the file again. With
   `SB_CREDENTIAL_KEY_CUSTODY=file`, also remove the old key from the env files
   and the key file.

Each node writes `key_rotation_staged`, `key_rotation_promoted` and
`key_rotation_retired` audit records as it takes each step. After a promote a
node cannot go back to a release before rotation; restore from a backup taken
before the promote instead. A member that was down during the rotation needs
the current file (and this release) before it rejoins.

### Migration cleanup

Wrapping an existing key does not destroy the plaintext copies made before.
`sandboxd key status` says "migrated from plaintext" until you either:

- destroy every old copy (the key file on every node, the env files, cred
  bundles and their S3 object versions, backups taken before the wrap), then
  run `sandboxd key ack-migration`; or
- rotate the server key and retire key 0, which clears the notice on its own:
  the old copies then open nothing current.

## Query audit history

Server-only (no SDK). Auth with PAT (operator) or a tenant token (own
sandboxes only — others 404).

```bash
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  'http://127.0.0.1:21212/v1/sandboxes/<id>/audit?limit=100' | jq .
```

Example response shape:

```json
{
  "events": [
    {
      "time": "2026-08-08T08:00:00.123456789Z",
      "actor": "node-a",
      "sandbox_id": "sb-1",
      "ref": "env:sb-1",
      "result": "success",
      "reason": "ok",
      "correlation_id": "1723104000123456789-deadbeef",
      "node_id": "node-a"
    }
  ],
  "coverage": {
    "answered": ["node-a", "node-b"],
    "missing": ["node-c"],
    "partial": true
  },
  "next_cursor": "2026-08-08T08:00:00.123456789Z"
}
```

Notes:

- Do **not** expect owner-forward to gather history; hit a node that has the
  sandbox row (typically the owner). That node fans out to peers.
- Rate limits apply (identity + node ceiling). `429` includes `Retry-After`.
- Internal peer path (mTLS + PAT in every cluster mode):
  `GET /v1/cluster/internal/sandboxes/{id}/audit`
  returns the local slice only.
- Host-mediated runtimes (wasm, isolate) also append `kind=egress` events with
  `destination` (host or host:port). Filter with `?kind=egress`. This is
  daemon-side destination attribution only — not guest secret-use proof.
  Byte totals remain on the netstats / controlplane path; per-destination
  bytes are not claimed. Disable with `SB_EGRESS_ATTRIBUTION_ENABLED=false`.

## Root helper refusal (`SandboxdRootHelperRefusal`)

The root helper (`aerolvm-rootd`) does root's work for sandboxd. It checks
every request against fixed rules before it acts. sandboxd only sends
requests its own code built, and those pass. So a refusal means one of two
things:

- **Drift.** sandboxd and the helper disagree about the rules, for example
  after an upgrade that did not finish.
- **A compromised sandboxd** that is asking for root.

Treat it as a security incident until you rule out drift. The create that
hit the refusal failed with a `500`. Nothing reached containerd or root.

What the node records:

- **sandboxd's audit log** gets a `rootd_refusal` record with the call
  (`destination: call=Tasks.Create`), the reason and the node. It names no
  sandbox and no path.
- **`aerolvm_rootd_refusals_total{key=<call>,key2=<reason>}`** counts each
  refusal. This alert reads it.
- **The helper's own log** gets a `root helper refused` line with the call,
  the reason, what broke the rule and `refusals_since_start`. The helper
  writes it as root: in the worker pod's `runtime` container log on
  Kubernetes, and in the `aerolvm-rootd` unit's journal on a VM.

The first two belong to sandboxd, so a sandboxd someone controls can skip
them. It cannot change the helper's line. A process that is not sandboxd
and tries the helper's socket is refused with `peer_not_allowed`
(`call=connect`); that refusal shows up only in the helper's log.

What to check first:

1. **Read the helper's log on that node** for the same window:
   `kubectl logs <worker pod> -c runtime | grep 'root helper refused'`, or
   `journalctl -u aerolvm-rootd | grep 'root helper refused'`. On
   Kubernetes the alert's `instance` is the worker pod's address:
   `kubectl get pods -A -o wide | grep <address without the port>` finds
   the pod. Leave out
   `call=connect`. If the helper logged more refusals than sandboxd's metric
   and audit log show, sandboxd is hiding them: take the node out of
   service now.
2. **Compare versions.** The helper logs `root helper: agent handshake` with
   both versions. Two different releases point to drift: finish the upgrade
   on that node.
3. **Look at the reason.** With both on one release, sandboxd's own code
   never sends a refused request. A reason such as `method_not_allowed` or
   `unknown_field` there is an attack, not a bug, until shown otherwise.
4. **If it is not drift,** decommission the node and keep the helper's log,
   sandboxd's log and the audit records. A broken sandboxd reaches every
   sandbox on its node and their secrets, but not root on the machine.

## Drill template

- Date:
- Cluster:
- Alert / scenario:
- Commander:
- Evidence captured (`/v1/metrics`, members, sample audit page):
- Mitigation:
- Follow-ups:
