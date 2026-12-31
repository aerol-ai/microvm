# Runbook: Backup and Restore

Use this when you need to prove backups are usable, restore a failed node, or
recover from accidental local state loss. This runbook covers the local
sandboxd backup archive produced by `sudo sandboxd backup`. The older
`sandboxd-backup.sh` and `sandboxd-restore.sh` now only call `sandboxd backup`
and `sandboxd restore` with the same flags.

## Take a Backup

```bash
sudo sandboxd backup --output /secure/backups/sandboxd-$(hostname)-$(date +%F-%H%M%S).tar.gz
```

The database is copied with SQLite `VACUUM INTO`, so the copy is consistent
while sandboxd runs. On a server, add `--stop` to copy the Raft files at rest
(sandboxd is stopped for the copy and started again after). The command prints
how long the database copy took; on a 1 GiB `state.db` expect seconds, not
minutes.

### Online backup of a server

A server can back itself up while it runs, with no stop:

```bash
aerolvm backup --node server-0 --output /secure/backups/sandboxd-server-0-$(date +%F-%H%M%S).tar.gz
```

The server takes a Raft snapshot. The archive's `raft/` folder is a copy made
from it: the snapshot, the recovery files, and `raft-stable.bolt` with the
server's term and last vote. It has no Raft log. The snapshot stands in for
it. The database, `/etc/sandboxd` and the server key are copied as above. The
manifest says `raft_copy=snapshot`, with the snapshot's index and term.
`raft_recovery_missing` counts the recovery files the snapshot names that
the server did not have. It is 0 on a healthy server. If it is not 0, the
server also logs a warning: a cell restored from this backup cannot fail
those sandboxes over to another node. The manifest also has the snapshot's
state summary: `state.` lines with record counts, which `sandboxd
state-summary` prints again from a restored disk (see [Restore
Drill](#restore-drill)). The summary is only written when the snapshot's
`state.bin` is 16 MiB or less. To make it, the live server decodes the
snapshot, at about 45 bytes of memory for each byte of `state.bin`, on top
of the state it already holds. A backup must never put the server it copies
at risk. Above 16 MiB the manifest has no `state.` lines, and a restore drill
reads that as not checked. The backup adds disk reads and writes
on the Raft disk while it runs: raft writes a full snapshot, as it does on
its own from time to time, and the copy reads it back.
`sandboxd restore` and `sandboxd restore --bootstrap` read it like any other
backup.

- Send the call to the server itself. Another node answers 421 and names
  the node it is.
- The CLI keeps the file only when its SHA-256 matches the
  `X-Aerolvm-Backup-Sha256` header. It never writes over a file.
- One backup runs at a time on a server. A second gets 409 with
  `Retry-After: 30`. A server that has applied nothing yet, or is in the
  middle of a membership change, gets 503 with `Retry-After: 5`.
- Callers: an admin (`fleet.admin`). On a cell that takes links, only the
  admin token and the operator's own token. A fleet ticket is refused, as on
  every route that moves sandbox data. These are the callers that may make a
  server join token, which gets a server the same keys.
- Each call writes a `cluster: online backup` log line on the server, with
  the caller, the node, the outcome, the size and the SHA-256. A call that
  sends an archive writes two: `started` before the first byte, then `sent`
  or `send failed`. On a remote cell the action log has its intent and its
  outcome.
- A caller that stops reading for 2 minutes is cut off (`send failed`), and
  the next backup can run.
- The server checks its free space first. The backup needs room next to
  `state.db` for about twice the newest Raft snapshot, the recovery files
  and the database. Without it the server answers 507 and writes nothing.
- A node in privilege mode split refuses (409). Use `sudo sandboxd backup
  --stop` there.

While the archive is written, the server holds it in `online-backup/` next to
`state.db`. It is deleted before the first byte is sent. A crash can leave
it behind; sandboxd clears the folder when it starts, and so does the next
backup.

### Encrypted backups

With `SB_BACKUP_RECIPIENTS` set on a server, the server encrypts each online
backup as it writes it. The archive in `online-backup/` is encrypted from its
first byte, and so is what leaves the server. The setting lists the keys, by
name:

```bash
SB_BACKUP_RECIPIENTS=customer=age1pq1...,operator=awskms:<key ARN>
```

- Any one key opens a backup alone.
- `age1pq1...` is an age post-quantum public key (`age-keygen -o backup.key`
  with age 1.4 or later). Use this kind. `age1...` is a classic X25519 key;
  it is accepted, but a backup with one is not post-quantum. The two kinds
  cannot be mixed: the server refuses to start.
- `awskms:` is a symmetric AWS KMS key, named by its ARN. The server calls
  `kms:Encrypt` for each backup, with the encryption context
  `aerolvm-purpose`, `aerolvm-cell` (the cluster id) and `aerolvm-archive`
  (a new random id). Give servers `kms:Encrypt` only; give `kms:Decrypt`
  only to the drill and break-glass roles. The key never leaves KMS.
- A value that does not parse stops the server at start. So does a KMS key
  on a server with no AWS credentials: at start the server tries for about
  a minute (on EKS the Pod Identity agent can answer late), then stops, and
  Kubernetes starts it again. Unset, backups stay plain.
- If the KMS call fails during a backup, the backup fails: no file, nothing
  sent. It never falls back to plain or to the customer key alone. The
  `AerolVMBackupFailing` and then `AerolVMBackupStale` alerts fire.
- For a post-quantum file (a post-quantum customer key, or the KMS key
  alone), every KMS call uses TLS 1.3 with a hybrid post-quantum key
  exchange only. A proxy that cannot pass it fails the backup or the
  restore with a TLS error. CloudTrail shows the exchange in
  `tlsDetails.keyExchange` (`X25519MLKEM768`).
- Encryption keeps a backup secret; it does not prove who wrote it. A
  bootstrap checks the recorded SHA-256 and `--cluster-id` (the KMS key
  opens only a stanza for that cluster), and with `--identity` it refuses
  a plain file.

The file is an age file (`age-encryption.org/v1`) around the usual `.tar.gz`.
The SHA-256 in `X-Aerolvm-Backup-Sha256` is of the encrypted file. The answer
also has `X-Aerolvm-Backup-Format: tar.gz+age` and
`X-Aerolvm-Backup-Recipients` (each name with its key: an X25519 key, a
post-quantum key's fingerprint `age1pq-sha256:...`, or `awskms:<key ARN>`).
The manifest inside says `encrypted_for=`. The KMS stanza's layout is in the
docs (Back up and recover, "How the file is built").

To read it, give a recipient's key with `--identity`: an age key file, or
`awskms:<key ARN>` with AWS credentials allowed `kms:Decrypt` on it.

```bash
aerolvm backup verify --input server-0.tar.gz.age --identity backup.key
aerolvm backup decrypt --input server-0.tar.gz.age --output server-0.tar.gz --identity awskms:<key ARN> --sha256 <recorded SHA-256>
sudo sandboxd restore --input server-0.tar.gz.age --identity backup.key --force
```

`verify` reads every byte and writes nothing. `decrypt` keeps the plain file
only when every byte checked out, and writes its SHA-256 beside it
(`<output>.sha256`). A restore of that plain file needs `--sha256` with that
value and refuses without it. `sandboxd restore
--bootstrap` checks `--sha256` against the encrypted file, then opens it with
`--identity`; without a key that opens it, it refuses with `NoBackupKey`. A
restore pod the operator makes has no key: decrypt the backup first, with
`--sha256` set to `status.backup.lastSuccess.sha256` (the object's `sha256`
metadata): `decrypt` refuses any other file, as anyone with a recipient's
public key can make one that opens. Then give `restoreFrom` the plain file,
with the SHA-256 `decrypt` wrote to `<output>.sha256`.

#### The operator KMS key's policy

The servers only ever encrypt with the operator key; only the roles that
may open backups decrypt. A key policy, next to the account's own
administration statements:

```json
{
  "Sid": "CellServersEncryptBackupKeys",
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::<account>:role/<cell servers role>" },
  "Action": "kms:Encrypt",
  "Resource": "*",
  "Condition": { "StringEquals": { "kms:EncryptionContext:aerolvm-purpose": "backup-file-key" } }
},
{
  "Sid": "DrillAndBreakGlassDecrypt",
  "Effect": "Allow",
  "Principal": { "AWS": ["arn:aws:iam::<account>:role/<drill role>", "arn:aws:iam::<account>:role/<break-glass role>"] },
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": { "StringEquals": { "kms:EncryptionContext:aerolvm-purpose": "backup-file-key" } }
}
```

The policy cannot pin the cell. The `aerolvm-cell` context is the cell's
cluster id, the hash of its CA, made when the cell first starts, so a
policy written before then cannot name it. Two other things keep one
cell's backups apart from another's:

- **The bucket.** Each cell's backup role writes only under
  `cells/<its namespace>/`, so a cell cannot put a file among another
  cell's backups.
- **The restore.** `sandboxd restore --bootstrap --cluster-id` and
  `aerolvm backup decrypt --cluster-id` open a KMS stanza only when its
  `aerolvm-cell` is that cluster id, so a file made by another cell does
  not open. The operator's `restoreFrom.clusterID` refuses a backup whose
  manifest names another cell.

The servers' role comes from EKS Pod Identity on their ServiceAccount;
never give it `kms:Decrypt`.

### Scheduled backups to S3 (Kubernetes)

With `spec.backup` (the chart's `cluster.backup`), the operator runs the
CronJob `<cell>-backup`. Each run takes an online backup of server 0 as
above and streams it to the bucket, with no copy on any disk:

- The key is `cells/<namespace>/<UTC time>-<cell>-server-0.tar.gz`, for
  example `cells/aerolvm-system/20261229T124054Z-aerolvm-server-0.tar.gz`,
  and `.tar.gz.age` for an encrypted backup (`spec.backup.recipients`).
- Every object is encrypted with SSE-KMS under `spec.backup.kmsKeyID`.
- The object's metadata holds `sha256`, `node`, `raft-index` and
  `raft-term`, and `format` (`tar.gz` or `tar.gz+age`). An encrypted one
  adds `recipients`: each name with its key's ID (`age1pq-sha256:...` for a
  post-quantum key), for the restore drill to compare with the cell's set.
  The upload completes only when the archive's SHA-256
  matches the server's header. A run that fails aborts its upload.
- The job never deletes. The bucket's lifecycle rules end old backups and
  unfinished uploads.
- Server 0 only: a new cell starts from server 0's backup
  ([On Kubernetes: servers.restoreFrom](#on-kubernetes-serversrestorefrom)).

The AerolCluster's `status.backup.lastSuccess` names the newest backup:
its key, SHA-256, size and Raft index. To restore from one, copy it into a
claim first, then give that claim to `restoreFrom`, with the SHA-256 from
the status or the object's `sha256` metadata. `restoreFrom` checks it
again before it writes anything.

## Severity

| Severity | Criteria |
|---|---|
| SEV-1 | Multiple worker/server nodes lost data, or restore is required to regain quorum. |
| SEV-2 | One production node lost local state but quorum and ingress still work. |
| SEV-3 | Scheduled restore drill or non-production restore. |

## Safety Rules

- Do not restore over a running `sandboxd`.
- Do not restore a backup from a different cluster unless you intentionally
  want that cluster identity, PAT, TLS, Raft state, and credential key.
- Do not reuse a Raft data directory with a different `SB_NODE_ID`.
- Keep the original failed disk attached or snapshotted until verification is
  complete.

## What the Backup Contains

The helper includes:

- `/var/lib/sandboxd/state.db`
- `/var/lib/sandboxd/raft/`
- `/etc/sandboxd/`
- the server key the database is sealed with: `credential_encryption.key.wrapped`
  with wrapped custody; otherwise `credential_encryption.key` and, after a
  server-key rotation, `credential_encryption.key.ring` (both plaintext, so
  store the archive as a secret, or use wrapped custody)
- a manifest with host, source path, and creation time. On a node with a
  cluster CA it also has a `cluster_id=` line: the cell's cluster id, the
  `sha256:...` that `sandboxd init` prints and a join checks with
  `--ca-cert-hash`. A restore that starts a new cell
  (`--bootstrap`, below) checks it.
- with `--with-node-tls` only: the node's certificate and private key from
  `SB_CLUSTER_TLS_DIR`, under `node-tls/`. Use it on a node whose
  certificate lives outside `/etc/sandboxd`, as on Kubernetes with an
  external CA, where it is the node's cert Secret. **The archive then holds
  the node's private key.** Keep it encrypted, and let only the people who
  may restore the cell read the bucket. A plain restore never writes these
  files to disk.

The archive does **not** contain Docker image layers, running containers, or
external mounted storage. Recovered sandboxes must still be recreated from
pullable images and valid credentials.

In privilege mode split, `sandboxd` runs as the `sandboxd` user, which owns
`/var/lib/sandboxd` and the certificate folders. The backup still runs as
root, because it reads root's env files. It reads that user's folders without
following any symbolic link out of them. A link is stored as a link. The
backup also refuses a `state.db` that is a link, or that SQLite opens as
another file, and a file that changes between its check and its read. It
refuses a `state.db`, `-wal`, `-shm` or `-journal` that is not a regular
file, and it gives up if SQLite cannot open the database within 30 seconds,
instead of waiting forever. In split the database is read in two passes (a
page copy, then `VACUUM INTO`), so the copy takes up to about twice as long.

A Raft log on a disk of its own is taken only from `SB_RAFT_WAL_DIR` in the
env files. The record in the Raft folder that names the log's folder is
written by the `sandboxd` user, so the backup, `sandboxd recover-quorum
--rejoin` and `sandboxd reset` refuse a record that names any other folder.
Set `SB_RAFT_WAL_DIR` to the log's folder if they refuse yours.

## Pre-Restore Checklist

1. Confirm the target cluster and node identity.
2. Find the newest backup archive for the node.
3. Confirm the archive is readable:

   ```bash
   tar -tzf /secure/backups/sandboxd-node-a-YYYY-MM-DD.tar.gz | head
   tar -xOzf /secure/backups/sandboxd-node-a-YYYY-MM-DD.tar.gz ./MANIFEST.txt
   ```

   For an encrypted backup (`.tar.gz.age`, [Encrypted
   backups](#encrypted-backups)), `tar` cannot read it. Check it with a
   recipient's key instead:

   ```bash
   aerolvm backup verify --input /secure/backups/sandboxd-server-0-YYYY-MM-DD.tar.gz.age --identity backup.key
   ```

4. Confirm the replacement node is not running sandboxd:

   ```bash
   sudo systemctl is-active sandboxd || true
   sudo systemctl stop sandboxd
   ```

5. Snapshot or copy any existing data on the replacement node:

   ```bash
   sudo tar -C / -czf /root/pre-restore-sandboxd-$(date +%F-%H%M%S).tar.gz \
     etc/sandboxd var/lib/sandboxd || true
   ```

## Restore Procedure

1. Copy the backup archive to the replacement node.

2. Stop sandboxd:

   ```bash
   sudo systemctl stop sandboxd
   ```

3. Restore the archive:

   ```bash
   sudo sandboxd restore \
     --input /secure/backups/sandboxd-node-a-YYYY-MM-DD.tar.gz \
     --target-root / \
     --force
   ```

   It refuses while sandboxd runs, and it reads the whole archive before it
   changes anything: a truncated archive, or one with files outside the
   backup layout, is refused with the node untouched. If a write fails part
   way, what it moved aside is moved back. Add `--start` to start sandboxd
   afterwards and wait for `/health` (skip it with wrapped custody until
   `sandboxd key verify` passes). In a Kubernetes server pod, `--start`
   is refused before anything changes: there, take the server out of
   maintenance mode after the restore instead.

   It reads the archive once, into a private copy in `/var/lib/sandboxd`,
   and checks and restores only that copy. The copy goes when the restore
   ends. **The disk needs room for one copy of the archive**, besides what
   the restore writes; with less, the restore stops before it writes
   anything, and the error says how many bytes are free and how many it
   needs.

   The database and the Raft log go where the restored env files tell
   sandboxd to open them. The database goes to `SB_DB_PATH`. The Raft log
   goes to `SB_RAFT_DATA_DIR`, or, when that is not set, to the `raft`
   folder beside the database. A Kubernetes server pod uses
   `/var/lib/sandboxd/db/state.db` and `/var/lib/sandboxd/db/raft`. The
   restore writes each one only to a clean absolute path inside
   `/var/lib/sandboxd`, not over a server key file, and not one inside the
   other. If the backup names any other place, the restore refuses before
   it changes anything, and the error names the path and the rule it
   breaks.

   Restore a backup only onto a node with the same layout. On Kubernetes
   the pod's own `SB_DB_PATH` and `SB_RAFT_DATA_DIR` win over the env
   files. So a machine's backup (`/var/lib/sandboxd/state.db`) restored
   into a server pod (`/var/lib/sandboxd/db/state.db`) would land where
   that sandboxd never looks. When the restore runs on the node itself
   (`--target-root /`) and its own environment sets either variable, it
   compares the places. If they differ, it refuses before it changes
   anything, and the error names both paths.

   To restore a backup the command refuses, do it by hand, with sandboxd
   stopped:

   1. Unpack the archive into an empty folder:
      `mkdir /tmp/r && tar -xzf <archive> -C /tmp/r`.
   2. Move this node's database (with its `-wal` and `-shm` files) and its
      Raft folder aside.
   3. Move `/tmp/r/var/lib/sandboxd/state.db` to the path this node's
      sandboxd opens (its `SB_DB_PATH`), and
      `/tmp/r/var/lib/sandboxd/raft` to its Raft folder. In the Raft
      folder, write a file named `cell-generation.restored` (any content).
      It tells the next start to check whether the cell needs a new
      generation id, as the command does.
   4. Copy the key files from `/tmp/r/var/lib/sandboxd` and the env files
      from `/tmp/r/etc/sandboxd`, keeping this node's own `SB_DB_PATH` and
      `SB_RAFT_DATA_DIR` lines.
   5. Give the files to sandboxd's user, as the rest of
      `/var/lib/sandboxd` is.

   Run as a user other than root (a Kubernetes pod), the restore cannot
   change the mode of `/etc/sandboxd` when it is the pod volume's mount
   point. It leaves that folder's mode alone, says so, and goes on.

   A replacement node that already ran a fresh install has a database and a
   Raft log of its own. The command moves the database (with its `-wal` and
   `-shm` files) and the Raft folder aside as `*.pre-restore-<time>`, in
   the places above, before it extracts, so the restored ones are never
   mixed with them. The server key
   goes with the database: the node comes back with the archive's key files
   and none of its own. A fresh install's `credential_encryption.key`,
   `.ring` or `.wrapped` that the archive replaces, or that does not fit the
   archive's custody, is moved aside the same way. With wrapped custody the
   key store must be reachable when sandboxd starts. An archive made before
   backups carried the key file keeps the node's own key file, with a
   warning: that only works for a restore in place.

   The restore writes each file through the folder that holds it, and it
   follows no symbolic link below `/etc/sandboxd` or `/var/lib/sandboxd`.
   Those two folders may themselves be links (to another disk). If the node
   has a link where the backup has a folder, the restore stops and says so:
   remove the link and run it again.

   In privilege mode split (on this node, or on the node you backed up), the
   files that land in the `sandboxd` user's folders (`/var/lib/sandboxd`,
   `tls/` and `cluster-ca/`) stay owned by root, with no group or other
   access. The next `sandboxd` start gives them to the `sandboxd` user
   (`aerolvm-rootd agent-folders` runs before each start). Files in root's
   folders, such as the env files and `secrets/`, keep the owner and mode in
   the archive.

4. Verify expected files:

   ```bash
   sudo test -f /etc/sandboxd/sandboxd.env
   sudo test -f /var/lib/sandboxd/state.db
   sudo test -d /var/lib/sandboxd/raft
   sudo grep -E 'SB_NODE_ID|SB_NODE_ROLE|SB_ENABLE_CLUSTER' /etc/sandboxd/cluster.env
   ```

5. Start sandboxd:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl start sandboxd
   ```

## Verification

Run from the restored node:

```bash
export SB_PAT_TOKEN=<redacted>
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/health | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/leader | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/cluster/members | jq .
curl -fsS -H "Authorization: Bearer $SB_PAT_TOKEN" \
  http://127.0.0.1:21212/v1/metrics \
  | grep -E 'aerolvm_raft|aerolvm_worker|aerolvm_create' | head
```

Expected:

- `/health` is 200.
- A leader exists unless this was a lost-quorum restore.
- The restored node appears with the expected `node_id` and role.
- `aerolvm_secret_decrypt_errors_total` is not increasing.
- `aerolvm_worker_lease_max_age_nanos` returns to a fresh value on workers.

A restore of a server's Raft state, when the backup lists this server as
the only voter, gives the cell a new generation id once the server leads.
Until then the server answers `503` to workers and gateways. Then the calls
they have in flight fail with `503` once, while they learn the new id.
Then each node reloads its token list: expect API calls through a worker
to get `503` for up to about 5 minutes (the workers spread their reloads
so the servers are not read all at once); a gateway recovers in seconds.
The restore command prints which case applies. See
[cell-generation.md](cell-generation.md).

After such a restore, the clients of the agent-sandbox (Kubernetes) API
mostly need no restart: a `resourceVersion` from before the restore names
the old cell generation, so the gateway answers `410` and the client lists
again. A bare number from a build before this change gets `410` too, also
from a gateway that restarted since the restore. After a rollback to a
build before this change, restart the clients that list and then watch.
[cell-generation.md](cell-generation.md) says why.

After such a restore, failover is paused for sandboxes from before the
restore until their workers confirm them, which takes minutes. Sandboxes
the backup does not match wait for you: list them with
`aerolvm unplaced list`, and follow
[Restore holds waiting](cell-generation.md#restore-holds-waiting-sandboxdrestoreholdswaiting)
to clear them. You may pause new creates while you do
(`aerolvm create-control pause --reason "<why>"`). Config changed after the
backup (ports, domains, env) is lost: re-apply it.

## If This Restore Is Also a Lost-Quorum Recovery

Do not start every survivor. Follow
[lost-quorum-recovery.md](lost-quorum-recovery.md) after restoring the chosen
survivor or replacement node.

## Start a New Cell From Server 0's Backup

`sandboxd restore --bootstrap` starts a new cell from the backup of one
server (server 0) of a cell whose servers are all gone. It runs on server
0's new, empty disk, with sandboxd stopped:

```bash
sudo sandboxd restore --bootstrap \
  --input /secure/backups/sandboxd-server-0-YYYY-MM-DD.tar.gz \
  --sha256 <the archive's SHA-256> \
  --cluster-id sha256:<the cell's cluster ID> \
  --node-id <server 0's node ID> \
  --advertise <server 0's new address>
```

It reads the archive once, into a private copy in `/var/lib/sandboxd` on
the new disk, and checks and restores only that copy, so the SHA-256 it
checks is the SHA-256 of what it restores. The copy goes when the run ends.
**The disk needs room for one copy of the archive**, besides what the
restore writes.

`--advertise` is server 0's address in the new cell: a host name or an IP,
with no port. On a machine it is optional; without it, the address lines
keep the backup's address. In a pod the Kubernetes operator made, it is
required, and it is server 0's DNS name,
`<node-id>.<cluster>-servers.<namespace>.svc`. There the pod writes its
own env files at each start, so `peers.json` is the one place the new
address lands. The operator's restore pod passes it for you
([On Kubernetes: servers.restoreFrom](#on-kubernetes-serversrestorefrom)).

It checks the archive first, and writes nothing until every check passes:

| Refusal | Cause |
|---|---|
| `NoSpace` | The disk has no room for the copy of the archive, or then for the files the restore writes on it. The message names the disk and says how many bytes are free and how many are needed. Free space there, or use a bigger disk. |
| `CopyNotPrivate` | The folder for the copy of the archive is not only the restore's: the disk's file system keeps no POSIX owners or modes (NFS with root squash, an EFS access point, SMB, FAT). Use a disk with a POSIX file system, such as ext4 or xfs on a block volume. |
| `NoAdvertise` | No `--advertise`, in a pod the Kubernetes operator made (it sets `SB_UPGRADE_DRIVER=operator`). Give server 0's DNS name, `<node-id>.<cluster>-servers.<namespace>.svc`. |
| `ChecksumMismatch` | The file's SHA-256 is not `--sha256`: a damaged or wrong file. |
| `NoBackupKey` | The backup is encrypted ([Encrypted backups](#encrypted-backups)), and no `--identity` opens it: none was given, the key is not one of the backup's recipients, or the KMS key refused this machine's AWS credentials. The message says which. Give a recipient's key. |
| `TargetNotEmpty` | The disk already holds a `cluster.env`, a database or Raft files, at the default places or where the backup's node keeps them. |
| `ArchiveChanged` | A bootstrap that did not finish on this disk used another archive, or its marker names none. The message names both SHA-256 values: the first run's, then this one's. Run again with the first run's archive, or clear the half-done bootstrap first ([Start over with another backup](#start-over-with-another-backup)). |
| `BadArchive` | Not a backup, its config has no `SB_RAFT_ADVERTISE_ADDR`, it holds no database, its `SB_DB_PATH` or Raft folder is a place a restore does not write ([Restore Procedure](#restore-procedure), step 3), or its Raft log (`raft/raft-wal`) is not a folder of files. Take a new backup of server 0. |
| `LayoutMismatch` | Run on the node itself, this environment's `SB_DB_PATH` or `SB_RAFT_DATA_DIR` names another place than the backup's: a machine cell's backup into a server pod, or the other way round. |
| `WALDirUnusable` | This environment's `SB_RAFT_WAL_DIR` cannot take the Raft log: it is not an absolute path, it is in `/var/lib/sandboxd` or holds it, it is a link or a file, or its parent folder is missing (the log volume is not mounted where the restore runs). Fix the setting or the mount. |
| `WALDirNotEmpty` | The folder `SB_RAFT_WAL_DIR` names holds something this restore did not write: another node's log, an old one, or any other file. The message names the first one. Empty the folder. |
| `NotAServer` | The backup is of a worker: it has no Raft log. |
| `NodeIDMismatch` | The backup is of another node than `--node-id`. |
| `NoClusterID` | The backup has no `cluster_id=` line: take a new backup with this release. |
| `ClusterIDMismatch` | The backup is of another cell than `--cluster-id`. |
| `BackupTooNew` | A newer sandboxd took the backup. Restore it with that release or later. |
| `NoNodeTLS` | `--node-tls` was given, the backup holds no `node-tls/`, and the folder has no `ca.crt`, `node.crt` and `node.key` to check. |
| `NodeTLSMismatch` | The files in `--node-tls` are not the backup's `node-tls/` files. Or, for a backup with no `node-tls/`, they are not this node's certificate, signed by the CA first in `ca.crt`, on the key in `node.key`. |

A refusal exits with status 3, and its last line is
`sandboxd restore: refused (<Refusal>): <why>`. The disk is left as it was.

Then it restores the files and changes the address lines in the env files
from the old address to `--advertise`. It removes `SB_BOOTSTRAP_PEERS`,
which names the old cell's servers. It checks that the key store opens a
wrapped server key. Last, it writes a `peers.json` that makes this server
the only voter. When sandboxd starts, this server leads alone, and the cell
gets a new generation ID ([cell-generation.md](cell-generation.md)),
because what the other servers wrote after the backup is gone. Add the
other servers again as new nodes.

The database and the Raft log go where the backup's node kept them, as in
[Restore Procedure](#restore-procedure) step 3. On a Kubernetes server pod
that is `/var/lib/sandboxd/db/state.db` and `/var/lib/sandboxd/db/raft`.
The in-progress marker (`restore-in-progress`) goes in the database's
folder, where sandboxd looks for it, and `peers.json` goes in the Raft
folder.

`--node-tls <dir>` is for a node whose certificate lives outside
`/etc/sandboxd` (on Kubernetes, the node's cert Secret, mounted at
`<dir>`). If the backup has `node-tls/` (taken with `--with-node-tls`),
the folder's `ca.crt`, `node.crt` and `node.key` must be the same files.
An online backup never has `node-tls/`: the running server does not put
its private key in an archive. Then the folder is checked on its own. The
first certificate in `ca.crt` must hash to `--cluster-id`. `node.crt` must
name this node (`node:<node-id>`), be signed by that CA, and be the
certificate of the key in `node.key`. The restore never writes these files
to disk: the Secret is their only place.

If the run stops part way (the pod or the machine died), sandboxd refuses
to start on this disk, and says so. Run the same command again. It starts
over and ends the same as one clean run.

### On Kubernetes: servers.restoreFrom

On Kubernetes the operator runs the restore. Make the new AerolCluster with
the old cell's name, in the old cell's namespace, and with
`spec.servers.restoreFrom` (the chart's `cluster.servers.restoreFrom`):

```yaml
spec:
  servers:
    restoreFrom:
      id: r1                        # names this restore
      volume:                       # any pod volume that holds the file
        persistentVolumeClaim: { claimName: backups }
      file: sandboxd-server-0.tar.gz  # its path in the volume
      sha256: <the archive's SHA-256>
      clusterID: sha256:<the cell's cluster ID>
      nodeCertSecret: server-0-tls  # with spec.security.externalCA only
```

Set it only when you make the AerolCluster. The API server refuses it on
an AerolCluster that exists, and refuses any change to it.

With `spec.security.externalCA`, first make the Secret `nodeCertSecret`
names from the backup's `node-tls/` files: `ca.crt`, `node.crt` as
`tls.crt`, and `node.key` as `tls.key`. A scheduled backup (an online
backup, from `cluster.backup`) has no `node-tls/`. For one of those, copy
the old cell's `<cell>-server-0-cert` Secret, with its `ca.crt`, `tls.crt`
and `tls.key`, while you still can. The operator checks it before it
writes anything: the first certificate in `ca.crt` must hash to
`clusterID`, and `tls.crt` must be server 0's certificate, signed by that
CA, on the key in `tls.key`, an ECDSA P-256 key.

Then the operator:

1. Makes server 0's new data claim (and log claim, with
   `spec.servers.logStorage`). It refuses a claim it did not make, and
   with an external CA an existing `<cell>-server-0-cert` Secret: either
   may hold another node. The operator never deletes a disk.
2. Runs `sandboxd restore --bootstrap` in the pod `<cell>-restore-<id>`,
   with the flags above. The pod mounts the claims as server 0's pod does
   and sets `SB_RAFT_WAL_DIR` the same way, so the log lands on its own
   volume. The restore copies the backup file once onto server 0's data
   claim and reads only that copy, so **the data claim
   (`spec.servers.storage.size`) needs room for one copy of the backup
   file**, besides what the restore writes. With less, the restore is
   refused with `NoSpace`. The claim's storage class must give a POSIX
   file system (a block volume, ext4 or xfs). On NFS with root squash, an
   EFS access point or SMB, the restore is refused with `CopyNotPrivate`.
3. With an external CA, writes `<cell>-server-0-cert` from
   `nodeCertSecret`. cert-manager then signs that key again for server 0's
   Certificate. Once `<cell>-server-0-cert` exists (phase `SecretWritten`
   or later), the operator does not read `nodeCertSecret` again. Delete
   it then: it holds server 0's private key. Do not put another key in
   `<cell>-server-0-cert`: the restored cell accepts only the backup's
   key for server 0, and refuses server 0's calls with any other.
4. Starts server 0. It leads alone with the backup's records: condition
   `Bootstrapped`, reason `Restored`. The `Restored` event names the
   backup file and its SHA-256.
5. Deletes the records of the backup's other servers, then makes the
   other servers, with new disks. A record of an old server that still
   answers is not deleted: the old cell still runs. Stop it first.

Until the restore is `Done`, each server's pod is made only on a
certificate whose CA is the backup's: the first certificate in the
`ca.crt` of the server's signed Secret must hash to `clusterID`. The
issuer may sign server 0's certificate again before its first start (a
backup certificate that expired or is near renewal, or new DNS names). An
issuer that signs with another CA would start the cell under another
cluster ID, and the backup's records would no longer match it. Then the
operator holds the pod and fails the restore with `ClusterIDMismatch` and
the event `RestoreClusterIDMismatch`. Point the issuer at the backup's CA,
delete the AerolCluster and server 0's claims, then make the AerolCluster
again.

A restore changes who leads the cell, so keep a record of who ran it. The
AerolCluster's events name each step, but Kubernetes keeps events for an
hour by default. Ship them to your log store, and keep the Kubernetes API
audit log, which says who made the AerolCluster and the `nodeCertSecret`.

Follow it in `status.restore` (phase `Restoring`, `SecretWritten`,
`Restored`, `Growing`, then `Done`), in the condition `Restore`, and in
the AerolCluster's events. A refusal sets the phase to `Failed`. The
condition's reason is the refusal code above, or the operator's own:
`ClaimExists`, `NodeCertExists`, `NodeCertInvalid`, `RestorePodNotOurs`.
`NodeCertExists` also shows, without failing the restore, when a
`<cell>-server-0-cert` the operator did not write holds another key than
`nodeCertSecret`: delete that Secret, and the operator writes its own.
A code this operator does not know shows as `UnknownRefusal`, with the
code in the message. The message says what to do. Nothing was written.
Fix the input, delete the AerolCluster and server 0's claims, then make
the AerolCluster again. A restore pod that fails without a refusal
(killed, out of disk) is made again after 30 seconds. The new pod starts
the restore over, as a run again by hand does.

### Start over with another backup

The in-progress marker records the archive's SHA-256. A run again with
another archive is refused with `ArchiveChanged`, before it writes
anything. The message names the first run's SHA-256 and this one's, so you
can find the archive the first run used. Run again with that archive.

To use the other backup instead, clear the half-done bootstrap first:

1. Keep sandboxd stopped.
2. Give server 0 a new, empty disk. On Kubernetes, that is a new data
   volume, plus a new log volume if the cell sets `spec.servers.logStorage`.
   On a machine, move `/etc/sandboxd` and `/var/lib/sandboxd` aside (and the
   backup's database and Raft folders, if its node kept them elsewhere),
   and empty the folder `SB_RAFT_WAL_DIR` names, if it is set.
3. Run `sandboxd restore --bootstrap` with the other backup and its
   SHA-256.

### A Raft log on its own volume

With an AerolCluster's `spec.servers.logStorage`, the pod sets `SB_RAFT_WAL_DIR`
itself, and its setup container writes it into `sandboxd.env` again on
each start. So you cannot remove that line, as the restore's warning says
for a machine. The restored log is in `<Raft folder>/raft-wal`, and
sandboxd refuses to start while a log there would be left behind.

`sandboxd restore --bootstrap` moves the log itself when this environment
sets `SB_RAFT_WAL_DIR`. Run it in a pod that mounts both the data volume
and the log volume. Before it writes anything, it checks that folder: it
must be empty or not there yet, with its parent there (`WALDirUnusable` and
`WALDirNotEmpty` above). Then, while the in-progress marker keeps sandboxd
from starting, it copies the log there, records the folder in
`<Raft folder>/raft-wal`, and removes the old copy. The marker names the
folder. If the run stops part way, run it again: it removes from that folder
only the files it wrote, and refuses if anything else is there.

A plain `sandboxd restore` only warns. Before sandboxd's first start, in a
pod that mounts both the data volume and the log volume:

1. Check that the folder `SB_RAFT_WAL_DIR` names holds no log (no
   `wal-meta.db`, no `*.wal`). If it does, it is another node's or an old
   one: empty that volume first.
2. Move every file in `<Raft folder>/raft-wal/` into that folder, then
   remove the empty `<Raft folder>/raft-wal/` folder.
3. Write a file named `raft-wal` in the Raft folder that holds the
   `SB_RAFT_WAL_DIR` path on one line. This records where the log is.
   Give it to sandboxd's user, as the rest of the Raft folder is.

On a server pod the Raft folder is `/var/lib/sandboxd/db/raft`. sandboxd
then opens the log in its own volume.

## After a Control Cell Restore: Re-apply Revocations

**Before the restore**, read the part on sandboxes made after the backup,
at the end of this section. When the restore gives the cell a new
generation id, workers hold those sandboxes for a person to decide. When
it gives none, or on a worker that runs a build from before cell
generation ids, workers destroy the ones older than about an hour within
minutes of the restore, and the one setting that keeps them must change
first.


A backup holds the cluster's records as they were when it was taken. So a
restore brings back what was revoked after that:

| Revoked after the backup | Back after the restore? | Revoke it again |
|---|---|---|
| An API token | Yes: a revoke deletes the token's record | `aerolvm token revoke <tok_id>` |
| A deleted node, which the cell then denies | Yes | `aerolvm delete node <id> --force` |
| A join token | Yes | `aerolvm delete jointoken <id>` |
| `deny_subjects` in the identity file | No: it is a file on the nodes | Nothing to do |

`aerolvm reapply-revocations` (steps 2 and 3 below) finds every revoke
in the audit export and makes each one again, in one run.

**When the restore gives the cell a new generation id** (the restore
command says so; see [cell-generation.md](cell-generation.md)), each
gateway and worker reloads its token list by itself, within about 5
minutes:

- Tokens made after the backup are refused once it reloads.
- Tokens it saw revoked after the backup stay refused, even though the
  restored list holds them again (the carry). The carry is kept in the
  node's database, so restarting the node keeps it.
- A node that never saw a revoke (a pod started after it) does not carry
  it. So still follow steps 1 to 4 below.
- Once a node has confirmed the new id, a restart is safe, and steps 5
  and 6 are not needed for tokens. A node restarted before its confirm
  had no copy to carry from, so steps 1 to 4 still cover it. Wait until
  `aerolvm_cluster_generation_resetting{key="tokens"}` is 0 on every
  gateway and worker.
- To let a carried token work again, run `aerolvm token uncarry <tok_id>`.

**When the restore gives no new id**, the next two paragraphs say what
happens, and every step below applies. Each gateway and worker of the cell
keeps its own copy of the token list, and reads only the changes made
after the last one it read. The restored cell counts its changes again
from the backup's point. So a gateway that keeps running sees no token change the cell makes until the cell's count
passes the point the gateway had read to: it keeps the revokes it already
saw, but a new token, or a revoke you make now, may not reach it. A
gateway that restarts reads the whole list again, with the revoked tokens
in it. Workers work the same way: a worker checks the token again on
every call a gateway forwards to it (exec, files and the rest).

Tokens made between the backup and the restore are not in the restored
cell. A gateway or worker that keeps running still takes them, until it
restarts. After the restarts in steps 5 and 6 they are refused: make them
again with `aerolvm token create`, and give them to their users.

As soon as the restored cell has a leader:

1. Do not restart gateways or workers yet: a restart now loads the
   restored list, with the revoked tokens back in it.
2. List what was revoked or deleted since the backup. This reads the
   audit export and changes nothing:

   ```
   aerolvm reapply-revocations --since <backup time, RFC3339> \
     --export s3://<bucket>[/<prefix>] \
     --witness s3://<witness-bucket>/witness/ --dry-run
   ```

   `--witness` is the audit witness bucket
   ([secrets-and-audit.md](secrets-and-audit.md#offline-verification-aerolvm-audit-verify)).
   With it, only the nodes the witness knows are read, and each node's
   records are checked against its witnessed heads. Use
   `--export-dir <dir>` in place of `--export` to read a copy of the
   export in a folder. Each line is one revoke: when, what (`token`,
   `node` or `jointoken`), its ID, who made it, and the node that
   recorded it. The command uses only records that link into their
   node's chain, as `aerolvm audit search` does, and prints each node's
   verdict. sandboxd records every call that changes something, unless
   `SB_AUDIT_API_RECORDS=off`.

   On machines, a node's ID is its host name. Check each `node` line
   against `aerolvm get nodes`: if a node that joined after the restore
   uses the same ID again, step 3 deletes that live node with `--force`
   and denies it. Then do not run step 3. Revoke the other lines by hand,
   with the table's commands.
3. Run it again without `--dry-run`. A run that revokes needs
   `--witness`: without the witnessed heads, an export someone wrote
   passes the check. It shows the list, asks, then revokes each one
   again, as the table says: a node with `--force`. A token or join token
   that is already gone counts as done. A line that fails says why: fix
   it, then run the command again, which is safe.

   If a node's verdict is `FAIL`, its records may have been changed or
   added, not only lost. Its revokes are listed as `skipped (export check
   failed)` and not made, and the last line says the export failed. Run
   [`aerolvm audit verify`](secrets-and-audit.md#offline-verification-aerolvm-audit-verify)
   on the same export to see where that node's records stop checking out.
   Once you know why, run again with `--include-failed-nodes` to make
   them too, or revoke them by hand with the table's commands. Ask the
   people who could have revoked something in that window, and revoke
   what they name. `INCOMPLETE` most often means the export has not
   caught up yet: the command makes what it found, and its last line
   says some revokes may be missing. Wait a few minutes and run it again.

   What `--witness` covers: each witnessed head vouches for its record
   and every record before it in that node's chain, back to a gap in
   the export or a retention stub. The records after a
   node's newest witnessed head link to it, but no head vouches for
   them, so anyone who can write the export could have added them. The
   command never acts on those. It lists them as `skipped (after the
   node's newest witnessed head; not covered by the witness)` and exits
   3. A running node ships a new head every 30 seconds, so run the
   command again a minute later and it makes them. A node that stopped
   (it died, or it was shut down for the restore) never ships another
   head: up to its last 30 seconds of records stay listed, its verdict
   is `INCOMPLETE`, and a person decides on each one. Check each with
   the person who made it. Then revoke it by hand with the table's
   commands, or run the command at a terminal with
   `--include-unwitnessed-tail`, which makes them too. That flag never
   goes with `--yes` or `--no-witness`. A line that says `skipped
   (before a gap or a retention stub in the node's chain; not covered by
   the witness)` is in a node whose export lost records, or sits before
   a retention stub. A stub is what retention leaves of an old record,
   and its hash cannot be checked. No head links to the record, so check
   it by hand.

   A record of the window that retention cut to a stub is listed under
   `record(s) in the window were cut to retention stubs`, and the command
   exits 3. What it said is gone, so a revoke among them is not made. A
   stub keeps the links of the record it replaced, so the chain still
   checks out: this list is the only sign. Retention cuts only records
   older than its setting (`SB_SECRET_AUDIT_RETENTION_DAYS`), so a stub
   in a recent window is rare. Check each listed record against the
   customer's own copy of the audit log (their SIEM, or the export's
   history), then revoke by hand what it says.

   A stub's hash cannot be checked, so the check also proves each stub
   against the witness, wherever it is in the chain
   ([Retention stubs](secrets-and-audit.md#retention-stubs)). A stub it
   cannot prove makes the node's verdict `INCOMPLETE`, and the report
   lists it under `retention stub(s) are not proven`. It may stand for a
   record that was never written, or hide one that was. Check each listed
   record against the customer's audit export or SIEM copy in the same
   way, then decide: revoke by hand what the copy says, and treat a stub
   the copy does not match as a changed log. After you upgrade to a
   release with this check, stubs cut by older releases (by the spill
   drain, after a clock step, or in a move) can show this for up to one
   retention period. A move's pin proves its stubs but its last, and only
   when the pin's note names this server, the record count and the
   sandbox. A stub is also unproven when a whole record comes right
   before it and no witnessed head names that record (for a record
   in a pinned move, the record right before the move's header): the
   records before it may have been written in place of the real ones.
   `aerolvm audit search --witness` marks them `unchecked`.

   With no witness bucket, `--no-witness` takes the place of `--witness`.
   It runs at a terminal only: it asks, and never goes with `--yes`.
   Read each line before you answer: a node that rewrote its whole
   history, or an export of a node that never was, passes the check.

   A node the restored cell has no record of (it joined after the backup)
   is denied too: the forced delete writes its deny record. Until then
   the restored servers accept its certificate, because they have no
   record of its key. A node line that says `not_denied` means a server
   of the cell runs a build too old to deny such a node: it answered 404
   and denied nothing. The gateways and workers that saw the delete still
   refuse the node's certificate (the carry, in
   [cell-generation.md](cell-generation.md)). The servers, and a gateway
   or worker started after the delete, do not: they accept it until it
   ends, at most 90 days after it was issued. Finish the upgrade of the
   servers, then run the command again. Until then, make sure that
   machine is shut down and its disk is destroyed, so its key cannot be
   used.
4. Check that `aerolvm token list` and `aerolvm get jointokens` no longer
   show them, and that `aerolvm get deniednodes` lists each deleted node
   (all but the `not_denied` ones).
5. Now restart the gateways, one at a time, so each reads the corrected
   list. Clients call the gateways, so this is where a token is checked
   first. On Kubernetes, delete one gateway's pod and wait until its
   replacement is ready before the next
   ([AerolVMGatewayCellLinkDown](kubernetes.md#aerolvmgatewaycelllinkdown)
   says how a new gateway pod joins the load balancer).
6. Then restart the workers, one at a time. Until a worker restarts, it
   refuses (401) every token made after the restore on each call a
   gateway forwards to it, and it does not see the revokes from step 3.
   Restart only the server on the worker, never the machine or the pod.
   Its sandboxes keep running; only calls to them fail until the server
   is back.
   - On a VM: `sudo systemctl restart sandboxd`. Wait until it answers
     before the next worker.
   - On Kubernetes: restart only sandboxd in the `agent` container:

     ```
     kubectl -n <namespace> exec <pod> -c agent -- sh -c 'set -- $(pgrep -P 0 -x -f sandboxd); pgrep -a -P 0 -x -f sandboxd; [ $# = 1 ] || { echo "stop: $# processes match, not 1. Nothing was signalled."; exit 1; }; kill -TERM $1 && echo "sent SIGTERM to $1"'
     ```

     It signals only when exactly one process matches; otherwise it
     prints `stop:` and sends nothing. Never type a process number such
     as `kill 1`: in a pod with one process list, process 1 is the pod's
     pause process, and a signal to it ends every sandbox on the worker
     ([why](kubernetes.md#the-edge-stops-serving-tls-about-an-hour-after-a-refused-certificate)).
     Wait until the pod is ready again before the next worker. Never
     delete a worker pod: that ends every sandbox on it.

On a remote cell (BYOC), API tokens, join tokens and your gateways and
workers are the customer's admin's to revoke or delete
([who may call what](byoc-fleet-tickets.md#who-may-call-what-on-a-remote-cell)).
So Aerol restores the cell, and the customer's admin runs the steps above,
with the customer's own audit export. A delete of one of the cell's own
servers is Aerol's, made with a fleet ticket, and Aerol makes it again as
part of the restore. If the export holds one, the re-apply command
reports it as failed (`403`, `server_node`) and goes on with the others.

Sandboxes made after the backup are not in the restored cell.

**When the restore gives the cell a new generation id** (every
`sandboxd restore --bootstrap` and `recover-quorum` does), each worker
holds every sandbox it runs. Nothing starts, stops, moves or deletes a
held sandbox on the cell's word, and it keeps running. Most holds end by
themselves within minutes, when the worker proves that nothing changed
since the backup. The rest wait for a person: after an hour the
`SandboxdRestoreHoldsWaiting` alert fires, and you decide on each one with
`aerolvm unplaced list`, then `keep` or `delete`
([Restore holds waiting](cell-generation.md#restore-holds-waiting-sandboxdrestoreholdswaiting)).
There is nothing to change before the restore.

**When the restore gives no new id**, or on a worker that runs a build
from before cell generation ids, the old rule applies. Each worker checks
its sandboxes against the cell every `SB_RECONCILE_INTERVAL` (5 minutes by
default), restart or not. So within minutes of the restore, for each
sandbox the cell has no placement for:


- Younger than `SB_AUDIT_DELETED_GRACE` (1 hour by default) less
  1 minute: the worker places it again, and it keeps working.
- Older: the worker destroys it. Its running programs and the files
  inside it are gone, and its owner has to make it again.

On a cell with one server, that server places its own sandboxes again,
whatever their age. Workers follow the rule above.

To keep more of them, raise `SB_AUDIT_DELETED_GRACE` on every worker,
**before the restore**, to more than the backup's age (24h at most). A
worker reads it only when it starts:

- On a VM: set it in `/etc/sandboxd/sandboxd.env`, then
  `sudo systemctl restart sandboxd`, one worker at a time. Sandboxes keep
  running.
- On Kubernetes: `worker.extraEnv` reaches a worker only when its pod is
  made, and a new pod ends the sandboxes on it. So on a running install
  this buys no time. Set it ahead, in `worker.extraEnv`, if you want this
  room after a restore.

The setting also keeps the cell's record of each sandbox that worker
deletes for that long (at most `SB_AUDIT_DELETED_INDEX_MAX` records in
all, 100000 by default). Set it back once the workers have placed their
sandboxes again.

Built (plans/managed-sandbox-plane.md Phase 3 item 7), in
[cell-generation.md](cell-generation.md) and above:

- The cell generation. A restore gives the cell a new id, and every
  gateway and worker then reads the whole token list and the deleted
  nodes again.
- The carry. Each gateway and worker keeps refusing the tokens and node
  certificates it saw revoked, after the restore too.
- The put-back. A worker keeps every sandbox it still holds, and the
  ones the restored cell does not know wait for a person
  ([Restore holds waiting](cell-generation.md#restore-holds-waiting-sandboxdrestoreholdswaiting)).
- The re-apply. `aerolvm reapply-revocations` makes every revoke after
  the backup again (steps 2 and 3), and `aerolvm get deniednodes` lists
  the deleted nodes (step 4).

## Rollback

If verification fails:

1. Stop sandboxd.
2. Preserve logs and current restored data:

   ```bash
   sudo journalctl -u sandboxd --since "1 hour ago" --no-pager > /root/sandboxd-restore-failed.log
   sudo tar -C / -czf /root/failed-restore-state-$(date +%F-%H%M%S).tar.gz \
     etc/sandboxd var/lib/sandboxd || true
   ```

3. Restore the pre-restore archive made in the checklist.
4. Escalate before attempting a different backup.

## Restore Drill

Use a staging node or disposable replacement instance.

### Check a restored disk without starting it

Two commands check a disk that `sandboxd restore --bootstrap` just wrote.
Neither starts sandboxd, calls an API or uses the network, and neither
writes. They need the release that has them: an older `sandboxd` reads an
unknown command as "start the daemon".

`sandboxd state-summary` prints what one Raft snapshot holds, as sorted
`state.` lines: the snapshot's Raft index and term, the FSM version, the
action log's last sequence and head hash, and one record count per kind of
record. It prints no record and no value. An online backup writes the same
lines into its `MANIFEST.txt`. Run it on the restored Raft folder, with the
index from the manifest's `raft_snapshot_index`:

```bash
sandboxd state-summary --raft-dir /var/lib/sandboxd/db/raft --index <raft_snapshot_index>
```

The restore holds the backup's state when every `state.` line of the
manifest equals a line of the output, and no line is extra. An index that
no snapshot has is an error (exit 1). The command never reads another
snapshot instead.

Before it decodes, `state-summary` checks the size of `state.bin` against
the container's memory limit. It reads the limit from
`/sys/fs/cgroup/memory.max` (cgroup v2), else from
`/sys/fs/cgroup/memory/memory.limit_in_bytes` (cgroup v1). `max` means no
limit. If 80 MiB + 50 × the size of `state.bin` is more than 90% of the
limit, it decodes nothing. It prints the size and the limit and exits 3:

```text
memory_limit_bytes=1073741824
result=too_big
state_bin_bytes=31457280
```

Exit 3 means not checked, not failed. To check that snapshot, give the
pod more memory. A pod with 1 GiB checks a `state.bin` up to about 16.8
MiB, so it checks every snapshot an online backup summarizes.

`sandboxd sealed-check` opens every value the database keeps sealed under
the server key: each sandbox's env, mounts, registry auth and toolbox
token, and the local copies of cluster secrets. It reads the key as
sandboxd does when it starts, from the restored `/etc/sandboxd` env files.
It prints counts only:

```text
custody=file
result=ok
sealed.cluster_secrets.failed=0
sealed.cluster_secrets.not_checked=0
sealed.cluster_secrets.opened=12
sealed.env.failed=0
sealed.env.opened=840
...
```

- Exit 0: every value opened. Exit 1: at least one did not
  (`result=failed`), or the key file does not load (`key=unusable`).
- Exit 3: nothing was checked. With wrapped custody the key needs the key
  store, so it prints `custody=wrapped` and `result=not_checked`. With no
  key at all it prints `key=missing`. It never makes a key.
- `not_checked` counts cluster-secret copies a key store wraps. The server
  key cannot check those.
- An empty cluster-secret copy counts as failed. sandboxd never writes one,
  so the restore lost that value.

With custody `file`, the server key is in the backup: an online backup
takes `credential_encryption.key` and its `.ring`, and the restore puts them
back. Nothing else needs to be copied in.

All three commands (`restore`, `state-summary`, `sealed-check`) take
`--report-file <path>`. The run then also writes its report to that file,
even when it fails. For `state-summary` and `sealed-check` the report is
their output. For `restore` it is the last line: `sandboxd restore: ok`, the
refusal, or the error. A run that stops on an error writes the error's line.
The file holds at most 4096 bytes. A longer report keeps its whole lines that
fit, then the line `!truncated`, so a reader can tell it is cut. In a pod,
`--report-file /dev/termination-log` puts the report in the pod's status,
where it can be read without the right to read the pod's logs.

In a pod, as a restore drill runs them:

- All three run as any user, with no capability. `restore` changes no
  file's owner unless it runs as root.
- The two checks work on the restored disk mounted read only. The restored
  database has no `-wal` file (a backup's database is one file), so SQLite
  opens it as immutable and writes nothing beside it.
- None of them writes in `/tmp`. `restore` copies the archive onto the
  target disk, so that disk needs room for the archive and for what it
  restores.
- `state-summary` holds one decoded snapshot in memory: about 80 MB, plus
  about 45 bytes for each byte of the snapshot's `state.bin`. It checks the
  pod's memory limit first, and refuses (exit 3) a `state.bin` it could not
  decode under it: in 1 GiB, one over about 16.8 MiB. `GOMEMLIMIT=800MiB`
  in the pod lowers its peak further. sandboxd needs more memory than this
  to load the same snapshot when it starts.
- A summary's report is at most about 2.1 KB, and `sealed-check`'s is under
  1 KB.

These checks prove the restore's data and key. They do not prove that
sandboxd starts on the disk, or the Kubernetes operator's restore steps:
the operator's tests and a live run cover those.

### Drill record

| Field | Value |
|---|---|
| Date | |
| Operator | |
| Source backup | |
| Target node | |
| Restore start/end | |
| State summary matches the manifest | yes/no |
| Sealed values open (`sealed-check` exit 0) | yes/no |
| Health passed | yes/no |
| Leader visible | yes/no |
| Members correct | yes/no |
| Secret decrypt errors stable | yes/no |
| Follow-up fixes | |
