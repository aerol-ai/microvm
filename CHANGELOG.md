# Changelog

Every AerolVM release, newest first: its highlights, and anything to check before you upgrade. The full notes, the merged pull requests and the downloads are on [GitHub Releases](https://github.com/aerol-ai/microvm/releases).

Security fixes land on the newest release line only, which is **0.8** today. See [SUPPORT.md](SUPPORT.md). This project follows [Semantic Versioning](https://semver.org).

<!-- Generated from the GitHub release notes by `npm run releases:sync` in docs/. Edit the release notes on GitHub, then run it again. The docs Changelog page is built from the same notes. -->

```mermaid
timeline
    title Releases by month
    May 2026 : 14 releases : v0.1.0 to v0.4.1
    June 2026 : 4 releases : v0.5.1 to v0.5.4
    July 2026 : 1 release : v0.5.5
    September 2026 : 3 releases : v0.5.6 to v0.6.0
    October 2026 : 8 releases : v0.6.1 to v0.6.8
    November 2026 : 13 releases : v0.6.9 to v0.7.7
    December 2026 : 10 releases : v0.7.8 to v0.8.2
    January 2027 : 1 release : v0.8.3
```

| Release line | Releases | Dates | Latest |
|---|---|---|---|
| [0.8](#08-release-line) | 4 | Dec 29, 2026 to Jan 2, 2027 | [v0.8.3](#v083-managed-cells-start-install-and-uninstall-joins-through-a-proxy) |
| [0.7](#07-release-line) | 15 | Nov 10, 2026 to Dec 25, 2026 | [v0.7.14](#v0714-security-release-for-v0713-and-earlier) |
| [0.6](#06-release-line) | 14 | Sep 28, 2026 to Nov 9, 2026 | [v0.6.13](#v0613-cluster-writes-that-never-hang-creates-right-after-a-leader-change-and-a-mirror-fallback-for-terraform-nodes) |
| [0.5](#05-release-line) | 7 | Jun 1, 2026 to Sep 28, 2026 | [v0.5.7](#v057-dependency-updates) |
| [0.4](#04-release-line) | 1 | May 28, 2026 | [v0.4.1](#v041-firecracker-runtime-wiring) |
| [0.3](#03-release-line) | 1 | May 24, 2026 | [v0.3.1](#v031-custom-domains-and-image-garbage-collection) |
| [0.2](#02-release-line) | 4 | May 19, 2026 to May 24, 2026 | [v0.2.4](#v024-serverless-wake-on-http-and-snapshot-push) |
| [0.1](#01-release-line) | 8 | May 8, 2026 to May 16, 2026 | [v0.1.7](#v017-daytona-and-e2b-compatibility-snapshots-image-builds) |

## 0.8 release line

### v0.8.3: managed cells start, install and uninstall; joins through a proxy

*January 2, 2027* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.3)

v0.8.3 fixes the bugs that kept a managed cell from starting, installing and uninstalling. A new cell's root CA now has a path length of 1.

- **Managed cells start.** Before, every server of a managed cell failed its setup step, restart after restart, with `node.crt does not chain to ca.crt`. The check now also uses the sub-CA that `node.crt` carries after its own certificate. The cell's trust is still `ca.crt` alone.
- **The install no longer names the operator's own ring Secret.** `aerolvm k8s install --managed` now keeps the wrapped data ring in Secret `aerolvm-data-ring-wrapped`. Before, it used `aerolvm-data-ring`, which is the operator's own Secret in a cell named `aerolvm`, the default. So the operator refused every such cell.
- **`aerolvm k8s install --managed` uses the right accounts.** With `--key-store awskms` and a release not named `aerolvm`, wrapping the data ring no longer stops. With cert-manager in another namespace, or running as another account, the cell's certificate requests are now approved.
- **Preflight checks that the network plugin enforces NetworkPolicy.** In the default mode, the chart's NetworkPolicies are the second wall around sandboxes, and some network plugins ignore them without a word. `aerolvm k8s preflight` and the install now check this with two short-lived probe pods: one must reach a test listener, and one whose policy shuts it in must not. If the plugin does not enforce NetworkPolicy, the install stops and names the setting to turn on. `--accept-unenforced-network-policy` goes on anyway, and the install record notes it.
- **A new cell's root CA has a path length of 1.** The install now makes the root itself, on the machine that runs it, and sends it once to Secret `aerolvm-root-ca` in cert-manager's namespace. The root signs the orchestrator's sub-CA and the cell's data-plane CA. With the limit on the root, neither of those can sign a CA that a verifier which enforces path length (Go, OpenSSL) accepts. cert-manager cannot set that limit on the CAs it signs, so it sits on the root. `aerolvm k8s root renew` signs the same key again for 10 more years. With `--dry-run` it shows when the root expires.
- **Uninstall takes off the cell the install made.**
  - It reads the cluster's name and the worker namespace from the install record. Before, it used the chart's default name, and left the operator's objects, and so the worker namespace, behind.
  - It stops before it changes anything while an API group in the cluster is unavailable, and names the group. A namespace cannot finish deleting until that API is back.
  - It lists as left over only what the install made. It no longer lists other objects with "aerol" in their names, or node setup's objects when no install record exists.
  - It tells two cells of the same name in different namespaces apart.
- **A key ring setting cannot name one of the operator's own Secrets.** The cell's `orchestrator.remote.dataRing` names Secrets you bring. The operator now refuses a new cell if any of them is one of its own Secrets. Before, it checked 4 of its 15 per-cell Secret names. It now also checks the acme-dns login.
- **Reach a key store that runs in the same cluster.** The new chart value `networkPolicy.extraEgressPeers` lets the worker pods reach pods by their labels, on the ports you list. An address in `extraEgressCIDRs` does not work for a pod under Cilium. The chart refuses a rule that would open every pod, or the cell's own namespaces.
- **Joins through a TLS-passthrough proxy.** The servers' join listener can now read a PROXY protocol v2 header from proxies you trust, such as a managed cell's link routers: list them in `cluster.join.trustedProxies`. Its rate limit and its audit then use each caller's own address, and the audit gains a `proxy` field that names the proxy. A header from anywhere else is refused.
- **A second leader hand-off waits instead of failing.** This covers `POST /v1/cluster/leader/transfer`, and the rolling upgrade's and the shutdown's own hand-offs. A hand-off asked for while another one still runs (a rolling upgrade and a server's shutdown at once, or a retry) now waits for the new leader. Before, it answered `409 transfer_failed` at once, though leadership moved a moment later. A hand-off that hit Raft's own timeout already waited this way. A hand-off that ends with this server leading again now answers `409` ("leadership came back to this server"), not `503` "no new leader was elected in time". The request's `to` is a request, not a promise: the reply's `leader` is who leads now, and it can differ from `to`.
- **No more "Aerol's console".** The docs, the CLI, the chart, the operator and the EKS stack used to send you to a console that does not exist. They now say what Aerol gives you for a managed cell: the one-time enrollment token and the cell's addresses. Sign-in proposals from Aerol are marked as planned, not built.

**Before you upgrade:**

- **Upgrade from v0.8.2.** v0.8.3 has no new cluster version and no new store migration. **New AerolCluster fields: `spec.orchestrator.controlOnly.join`, and in the status `joinProxy`, `joinProxyTarget`, `joinProxyHeaderOnAt`, `joinProxyHeaderOffAt` and `joinProxyHeaderRequiredAt`.** The chart's CRD Job updates the CRDs before each `helm upgrade` (`cluster.operator.upgradeCRDs`, on by default). If you turned it off, apply `charts/aerolvm/crds/` before you upgrade. **New conditions and events on the AerolCluster:** `JoinProxyHeaderTaken` (False: `ServerTakesNoHeader` or `NamesTooLong`) and `JoinProxyTargetStored` (False: `FieldDropped`, naming the field, when a CRD older than the operator drops one); Warning events `JoinProxyHeaderNotTaken` and `JoinProxyTargetDropped`, and a Normal event `JoinProxyHeader`.
- **Cells keep their root CA.** A cell installed before v0.8.3 keeps the root cert-manager made for it, and cert-manager keeps renewing it. Running the install again does not replace it. `aerolvm k8s root renew` works only on a root the install made, and refuses one cert-manager renews. Under an older root, the operator still notes on the `Enrolled` condition that the orchestrator's sub-CA has no path length limit. It also notes it when the chain holds two copies of the root and only one has the limit. It never refuses the cell for it.
- **Who holds a new root's key.** The install makes the key on the machine that runs it, and keeps no copy. Anyone who can read Secrets in cert-manager's namespace can read it, as with the root cert-manager made before. Renewal reads it back the same way. If writing the root's Secret fails, the install and `root renew` show only the reason the API server gave, such as `Forbidden`, and never kubectl's message, since the call carried the key.
- **Renew an install-made root before it expires.** It lasts 10 years. Run `aerolvm k8s root renew --kube-context <ctx> --dry-run` to see when it expires, then run it without `--dry-run`. It renews only a root the install made: the install record must say so, and the Secret must carry the label `app.kubernetes.io/managed-by: aerolvm-install`. Copies of the old root certificate that other parts of the cell keep are not yet updated by a renewal (issue #2797).
- **The data ring's Secret.** A new cell keeps its wrapped ring in `aerolvm-data-ring-wrapped`. A cell of another name that already keeps its ring in `aerolvm-data-ring` goes on using it, so nothing it sealed is lost.
- **Reserved Secret names.** The operator refuses the new names only while a cell has no nodes yet, so an upgrade never stops a running cell. The four names it refused before are still refused at any time: `<cluster>-gossip`, `<cluster>-data-ring`, `<cluster>-node-data-ring` and `<cluster>-node-key-store`.
- **A new label: `aerolvm.io/cluster-namespace`.** The operator now puts the cell's namespace on every object it makes, next to `aerolvm.io/cluster`. It puts it on node pods only when it makes a new one, so no running pod restarts. The uninstall treats an object with no such label as the cell's, as before.
- **Uninstall flags.** `--cluster` and `--worker-namespace` now come from the install record when you leave them out. One you give that differs from the record is refused.
- **Preflight's new check needs rights.** The NetworkPolicy check makes a second probe namespace with pods, a Service and NetworkPolicies, and deletes its probe namespaces when it ends. `--no-probes` skips it, and the row then says it did not run.
- **`networkPolicy.extraEgressPeers`.** Each peer needs both a `namespaceSelector` and a `podSelector`, each listing label values: `matchLabels`, or `matchExpressions` with `In`. The `namespaceSelector` names namespaces by `kubernetes.io/metadata.name` only. Pod mode refuses the value: its worker has no egress policy.
- **Joins through a proxy.** `cluster.join.trustedProxies` (`SB_CLUSTER_JOIN_TRUSTED_PROXIES`) takes CIDRs or single addresses; the chart takes at most 16 ranges. IPv4 ranges wider than `/16` and IPv6 ranges wider than `/48` are refused, and so are `/0` and IPv4-mapped ranges. Leave it empty, the default, and nothing changes: no header is read. `cluster.join.proxyHeader` (`SB_CLUSTER_JOIN_PROXY_HEADER`) is `required`, the default, or `optional`. A server reads these settings only when it starts. `GET /v1/cluster/members` gains `join_proxy` for each server whose join listener runs with trusted ranges, on machines too: its join mode (`r:` required, `o:` optional) and a digest of its trusted ranges, such as `r:ef0c6a94f7e3c89b`. It carries no range itself, and it is absent with no trusted range.
  - On machines, and on a cell with its own servers, gateways and workers: if the proxies do not send the header yet, turn it on in three steps: set the ranges with `optional`; make the proxies send PROXY v2; then set `required`. With `required` set first, every join through the proxies is refused until they send the header. On machines, restart `sandboxd` on each server, one at a time, the leader last. On a cell with its own servers, a server takes a change when its pod is made again.
  - On a control-only cell, the operator stages it. It runs the servers `optional` until the link Service's label `aerolvm.io/join-proxy-header` has said `required` for 3 minutes (`status.joinProxyHeaderRequiredAt`), then restarts them as `required`, one at a time, the leader last. `status.joinProxyTarget` shows the step, and `CellLimitsInSync` stays `False` (`Waiting`) until every server runs it.
- **Control-only cells: the link Service's label.** The operator labels the cell's link Service, `<cluster>-link`, with `aerolvm.io/join-proxy-header` (`optional` or `required`), for the link routers: it says every live server takes the header. A new server pod waits, Pending ("waiting for the AerolCluster's join target"), until `status.joinProxyTarget` is set.
- **Take the join settings off before you roll back.** Before you roll the servers or the operator back to a release older than v0.8.3 (a `helm rollback` too), take `cluster.join` off, going back to `optional` first. An older server reads no header at all, so under `required` every join through the proxies would be refused.
  - On machines, restart each server without the settings first.
  - On a control-only cell, wait until `status.joinProxy` and `status.joinProxyTarget` are empty, then check the server pods as below, the same way. `CellLimitsInSync` turns `True` only when the servers also carry other limits or settings; otherwise the operator removes it when they are done. An older operator takes the link Service's label off, and a server it makes runs no join settings.
  - On a cell with its own servers, make each server pod again, one at a time, the leader last, until no server pod carries the setting.
  - On either kind of cell, check with `kubectl -n <namespace> get pods -l app.kubernetes.io/component=server,aerolvm.io/cluster=<cluster> -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.containers[*].env[?(@.name=="SB_CLUSTER_JOIN_TRUSTED_PROXIES")].value}{"\n"}{end}'`. Done when every server pod is listed with nothing after its name.
- **`Retry-After` on "no worker can take it".** The shared error mapper now sends `Retry-After: 30` with a `503` "cluster: no worker placement target available", as `POST /v1/sandboxes` already did.
- **cert-manager's built-in approver.** If your cert-manager approves every certificate request itself, the install warns and goes on, as before. For a stricter setup, set the cert-manager Helm value `disableAutoApproval: true`.
- **The install refuses two cert-manager controllers, and pod mode with AWS KMS.** If more than one Deployment carries cert-manager's controller labels (`app.kubernetes.io/name=cert-manager` and `app.kubernetes.io/component=controller`), `aerolvm k8s install` stops before it changes anything and names each one: keep one, or take the labels off the others. It also refuses `install.mode: pod` with `--key-store awskms`: the pod that wraps the data ring runs as the nodes' account, which the chart makes only in the default install mode. If cert-manager runs as its namespace's `default` account, the install warns that the cell's approval policies then accept requests from every pod there that runs as `default`, and goes on.
- **Known limits in this release:**
  - **A renewed root leaves old copies behind.** After `aerolvm k8s root renew`, each node's `ca.crt`, the operator's stored sub-CA chain and the orchestrator side's trust anchor keep the old root certificate until they are renewed themselves. The key is the same, but a chain that ends in an old copy fails once that copy expires, 10 years after the root was made (issue #2797).
  - **Some chart changes reach a running pod only when it is made again.** The operator reads the chart's pod templates only when it makes a pod. So a change to the server or worker template other than the cell's spec settings, such as an env var or a resource setting, reaches a running pod only when that pod is made again, for example after a drain or an eviction (issue #2803).

### v0.8.2: encrypted backups, managed cells on any Kubernetes, Runloop limits

*December 31, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.2)

> **Read the upgrade notes before you upgrade.** Upgrade from v0.7.8 or later. Backups stay plain until you name the keys to encrypt them for. Name the keys only once the servers run v0.8.2.

v0.8.2 can encrypt a server's online backups as the server writes them, for keys you choose. The archive is then encrypted from its first byte, so no plain copy of the archive is on the server's disk, on the network or in S3. Any one of the keys opens it alone. New commands open and check an encrypted backup, and `sandboxd restore` takes the key too. On Kubernetes, the cell's spec names the keys. On Amazon EKS, the scheduled backup job stores only a backup encrypted for exactly those keys. A new command, `aerolvm k8s install --managed`, puts a managed cell on any Kubernetes 1.30 or later, such as k3s or kubeadm. `aerolvm k8s uninstall --managed` takes it off again.

- **Encrypt server backups at the source.** On a machine, set `SB_BACKUP_RECIPIENTS` on every server node. It lists the keys, each with a name, such as `customer=age1pq1...,operator=awskms:<key ARN>`. Three kinds of key work: an age post-quantum key (`age1pq1...`, the one to use), an age X25519 key (`age1...`, not post-quantum) and an AWS KMS key (`awskms:<key ARN>`). One backup cannot mix a post-quantum and an X25519 age key. The server then encrypts every online backup (`aerolvm backup`). Without the setting, backups stay plain, as before.
- **Encryption fails closed.** A key that does not parse stops the server at start. With an AWS KMS key in `SB_BACKUP_RECIPIENTS`, a server with no AWS credentials does not start; it tries for a minute first. If the KMS call fails during a backup, the backup fails: it never goes on without a key you listed.
- **Open and check an encrypted backup.** `aerolvm backup verify --input <file> --identity <key>` reads the whole file and checks every byte. It writes nothing. `aerolvm backup decrypt --input <file> --output <file> --identity <key> --sha256 <hex>` keeps the plain file only when the encrypted file's SHA-256 is the one given: the one the backup job recorded, or that `aerolvm backup` printed. `--sha256` is required unless you give `--insecure-no-input-sha256`. It then prints the plain file's SHA-256, which a restore of that copy needs. `--identity` is an age key file, or `awskms:<key ARN>`. With `--cluster-id <id>`, a KMS key opens only that cell's backups. `sudo sandboxd restore` takes `--identity` too, and with it refuses a plain file.
- **Encrypted backups on Kubernetes.** With scheduled backups on (`cluster.backup.enabled`, on Amazon EKS), set `cluster.backup.recipients`: up to four keys, each with a name. The operator writes them to the ConfigMap `<cluster>-backup-recipients`. Each server pod made while the cell names keys reads that file at every backup, so a change of the keys reaches the servers within about a minute, with no restart. If someone edits or deletes the ConfigMap, the operator writes it back from the spec, with a Warning event `BackupRecipientsRewritten`. An edit that also sets a matching hash annotation is put back with no Warning. While the file is missing, unreadable or names no key, every online backup of that server fails. It never goes plain.
- **The scheduled backup job checks what each server used.** On Amazon EKS, the job takes the expected keys from the cell's spec, not from the ConfigMap. It stores a backup only when the server encrypted it for exactly those keys. A plain backup, or one for other keys, is refused before anything is uploaded. Encrypted objects end in `.tar.gz.age`. Every object's metadata now has `format`, and an encrypted one's has `recipients` too.
- **A backup the customer cannot open is flagged.** When the cell names keys and none is an age key, its backups open only with the KMS key. The condition `BackupCustomerKey` is then False, and the alert `AerolVMBackupCustomerKeyMissing` (warning) fires after an hour.
- **A control-only cell makes its servers again, once, for the keys.** A server pod gets the recipients file only when it is made. On a control-only cell, the operator makes each older server again, one at a time and the leader last, when the cell starts or stops naming keys. With an AWS KMS key among the keys, a server that runs as the namespace's default ServiceAccount moves to its own, `<cluster>-server`, so the key's rights can go to the servers alone. Bind the key's role to `<cluster>-server` before you name the key.
- **Put a managed cell on any Kubernetes.** `aerolvm k8s install --managed` installs a managed cell on Kubernetes 1.30 or later: k3s, kubeadm, AKS, GKE or EKS. It needs `kubectl` and `helm`. It uses the cluster's cert-manager (v1.15 or later) and approver-policy, or installs the pinned ones. Then it makes the cell's CAs (or uses your issuers, with `--ca existing`), writes the Secrets, runs `helm upgrade --install`, wraps the data ring with your key store (Vault, OpenBao or AWS KMS), and waits until the cell links. It reads secrets from files or stdin only, never from a flag. `--dry-run` prints every change, with each Secret by name only. It exits `0` when the cell is linked; `3` when the cell has not linked, or its edge certificate is not ready, in time; and `1` on a failure. Run it again to go on from where it stopped.
- **Take a managed cell off.** `aerolvm k8s uninstall --managed` takes off the cell: its AerolCluster and Helm release, the chart's cluster-wide objects, the CAs the install made and the approval policies. It also takes off the AerolVM CRDs, unless another AerolCluster uses them. A namespace the install made goes, unless someone else's objects are in it; then only AerolVM's objects go, and the uninstall names the others. If the API server cannot list some API group, a namespace stays and the uninstall names the group; the metrics APIs (a down metrics-server) do not count, since nothing is stored through them. cert-manager, approver-policy and zone labels go only when the install's record, the ConfigMap `kube-system/aerolvm-install.<namespace>.<release>`, says the install put them there. It refuses while sandboxes run, unless `--force-sandboxes`. It also refuses, unless `--force-cert-manager`, to remove a cert-manager or approver-policy that holds objects the install did not make. At the end, it looks on every node and in the API. It prints `nothing named aerol* left` and exits `0`, or names what is left and exits `1`.
- **A shared cluster stays its own.** The install takes no system namespace. It takes no namespace or worker node that runs someone else's pods, unless you give `--adopt-namespace` or `--allow-shared-nodes`. With no worker pools in your values, `--worker-nodes` is required. On shared nodes, a worker takes only the room the other pods' requests leave, less 20% of the node (`--worker-headroom`) and less what the cell's gateways and operator ask for. A worker under `--worker-min-cpu` (2) or `--worker-min-memory` (4Gi) is refused. Later runs keep the first run's size, so the workers do not restart, unless you give `--worker-cpu` or `--worker-memory`.
- **Nodes need a zone.** Every AerolVM gateway and worker runs on a node with a `topology.kubernetes.io/zone` label: the operator pins each to its zone. The install labels no node unless you give `--label-zone <zone>` (`--label-zone-nodes` picks the nodes). k3s and kubeadm nodes often have no zone label. `--approve-node-setup` runs a privileged DaemonSet that loads `br_netfilter`, now and at boot, on the nodes `--worker-nodes` picks (on every node when your values bring their own worker pools).
- **A Vault with a private CA.** `--vault-ca-file <pem>` gives the cell's gateways and workers the CA of your Vault or OpenBao server, through the new value `cluster.orchestrator.remote.dataRing.vaultCASecret`. The file may hold only certificates.

**Before you upgrade:**

- **Upgrade from v0.7.8 or later.** v0.8.2 has no new cluster version and no new store migration.
- **Name backup keys only once the servers run v0.8.2.** A server older than v0.8.2 ignores `SB_BACKUP_RECIPIENTS` and backs up plain. On Amazon EKS, the scheduled job runs the cell's own release, and with keys named it fails until the cell runs v0.8.2: an older server sends a plain backup, which the job refuses, and an older job refuses the new flags. Nothing plain is stored.
- **New AerolCluster field: `spec.backup.recipients`.** **Also `spec.orchestrator.remote.dataRing.vaultCASecret`.** The chart's CRD Job updates the CRDs before each `helm upgrade` (`cluster.operator.upgradeCRDs`, on by default). If you turned it off, apply `charts/aerolvm/crds/` before you upgrade.
- **Adding or removing backup keys needs each server pod made again.** A server made before the cell named keys backs up plain, and the job refuses that. A server made while it named keys fails its backups once they are removed. A control-only cell does this itself, once. On other cells, delete each server pod in turn, followers first and the leader last, and wait for each to be back.
- **`sandboxd backup` stays plain.** That is `sudo sandboxd backup` on a machine, and `kubectl exec ... sandboxd backup` in a server pod. The offline backup reads neither `SB_BACKUP_RECIPIENTS` nor the recipients file. Keep its file encrypted yourself. This is tracked in issue #2738.
- **The KMS key.** Use a symmetric KMS key, apart from `cluster.backup.kmsKeyID`, and name it by its key ARN: an alias is refused. Give the servers `kms:Encrypt` on it only, with the condition `kms:EncryptionContext:aerolvm-purpose` = `backup-file-key`. Never give them `kms:Decrypt`. Give `kms:Decrypt` only to the roles that may open backups.
- **On a control-only cell, a KMS key moves the servers to `<cluster>-server`.** This happens unless the pod template names an account, or the cell shares its operator (trial cells). Make the EKS Pod Identity association for `<cluster>-server` before you add the key. With IRSA, annotate the account once the operator makes it, then make each server's pod again, one at a time, the leader last. A server that starts with no AWS credentials fails its backups, and the operator does not make it again for you.
- **KMS calls are post-quantum only.** Unless an X25519 age key is among the keys, the servers call KMS over TLS 1.3 with ML-KEM hybrid key exchange (X25519MLKEM768) and never fall back. Opening a backup with `awskms:` (`aerolvm backup decrypt` or `verify`, `sandboxd restore`) always does. AWS KMS takes this on every endpoint. A proxy that inspects TLS between the servers and KMS must take it too, or those backups fail. The start-up check makes no KMS call, so it does not catch this.
- **A Kubernetes restore takes no key.** `cluster.servers.restoreFrom` runs the restore with no `--identity`, so an encrypted backup fails there. Decrypt it first with `aerolvm backup decrypt`. Then give `restoreFrom` the plain copy, and as `restoreFrom.sha256` the SHA-256 the decrypt printed, not the one the job recorded.
- **New alert and metrics.** In the chart: the alert `AerolVMBackupCustomerKeyMissing` (warning). The operator adds the metrics `aerolvm_operator_backup_customer_key_missing` and `aerolvm_operator_backup_recipients_rewrites_total`.
- **Runloop executions have limits.** A Runloop devbox now runs at most 64 plain executions at once (an execution without `shell_name` that has not ended). An account runs at most 1024 per node, and a node at most 4096. A new plain execution past any of these gets `503` with `Retry-After: 30`, and nothing runs. A retry with a command id that already ran, or is running, answers as before. An execution whose devbox agent failed every read for 24 hours ends: a read gets "not found" and a retry gets `409`, both with the reason. New metrics: `aerolvm_runloop_exec_watchers`, `aerolvm_runloop_exec_watch_giveups_total`, `aerolvm_runloop_exec_watch_cap_refusals_total` and `aerolvm_runloop_exec_recovery_deferred`.
- **A remote cell's gateways default to `ClusterIP`.** With `cluster.gateways.service.type` unset, a remote cell's gateway Service is now `ClusterIP`, not `LoadBalancer`: until it has an edge, its gateways serve plain HTTP. A `helm upgrade` keeps a gateway Service that is a `LoadBalancer` already. `helm template`, and tools that render with it such as Argo CD, cannot look, so they render `ClusterIP`: set the type before such an upgrade. A type you set wins. `aerolvm k8s install --managed` sets `ClusterIP` unless you give `--gateway-service` or set `cluster.gateways.service.type` in your `-f` values, so a re-run with neither makes the Service `ClusterIP`. The EKS stack's managed mode gives `--gateway-service loadbalancer` only with a Domain; without one its cells were `ClusterIP` already.
- **Versions for the new commands.** `aerolvm k8s install --managed` installs a chart of v0.8.1 or later; the chart's release counts, not the CLI's. `--vault-ca-file` needs a chart whose values have `dataRing.vaultCASecret`, which v0.8.1 does not. The EKS stack's managed mode now runs `aerolvm k8s install`, so it needs `AerolvmVersion` newer than 0.8.1, and it checks the CLI's release signature before it runs it. The default EKS stack is unchanged.

### v0.8.1: online backups, scheduled S3 backups on EKS, stricter audit verify

*December 30, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.1)

> **Read the upgrade notes before you upgrade.** Upgrade from v0.7.8 or later. `aerolvm audit verify --witness` is stricter now: it can fail a node that passed before. The new cluster rules turn on only once every node runs v0.8.1.

v0.8.1 can back up a running cluster server with no stop, and on Amazon EKS it can store those backups in S3 on a schedule. After a restore, one command revokes again what the backup brought back. The audit check now proves each retention stub against the witness, so forged records hidden behind a stub no longer pass. Deletes that owners still owe to a node with no storage job now show up, with a warning. The managed sandbox plane is still a preview. In this release, the managed plane's log of its actions reaches your own audit export, and your nodes check the managed plane's commands against that log.

- **Back up a running server.** `aerolvm backup --node <server> --output <file>` copies a cluster server's database, cluster records, settings and server key while the server runs. It keeps the file only when its SHA-256 matches the server's. The API route is `POST /v1/cluster/nodes/{id}/backup`. While a backup of that server runs, a second call gets `409` with `Retry-After: 30`. When the disk may not hold the backup, it gets `507`.
- **Scheduled backups to S3 on Amazon EKS.** Set `cluster.backup` in the chart: a cron schedule (hourly by default), a bucket, its region and a KMS key. The operator runs a CronJob, `<cluster>-backup`. Each run streams server 0's backup into the bucket under `cells/<namespace>/`, encrypted with that KMS key. The job never writes it to a disk. The job gets its AWS rights from EKS Pod Identity only: it refuses static keys, so it runs on EKS only.
- **Revoke again after a restore.** A restore brings back API tokens, nodes and join tokens that were revoked after the backup was taken. `aerolvm reapply-revocations` finds those revokes in the audit export and makes them again. `aerolvm get deniednodes` lists the node IDs the cluster refuses. `aerolvm delete node <id> --force` now also denies a node the cluster has no record of, such as one that joined after the backup.
- **The audit check proves each retention stub.** Retention cuts an old record down to a stub, whose hash cannot be checked. `aerolvm audit verify --witness` now proves each stub with a head the witness stored before the retention cutoff. A stub the witness shows to be too new for retention is a FAIL. A stub nothing proves is INCOMPLETE, never a PASS.
- **Deletes owed to a node with no storage job are listed.** `GET /v1/cluster/storage-retirements` now also lists a node that owners still owe secret deletes to while no storage job is open for it, marked `"no_job": true`. The alert `SandboxdStorageOwedNoJob` warns after 30 minutes.
- **Turn off the gateways' NodePorts on Kubernetes.** Set `cluster.gateways.service.allocateLoadBalancerNodePorts: false` when your load balancer sends traffic straight to the gateway pods. It applies only to a `LoadBalancer` Service. The Service then opens no port for HTTPS and SSH on every machine. One health-check port stays, because the Service keeps `externalTrafficPolicy: Local`. Do not use it with a load balancer that sends to NodePorts.

**Before you upgrade:**

- **Upgrade from v0.7.8 or later.**
- **Cluster versions 53 to 56.** v0.8.1 moves the cluster version from 52 to 56. The rules behind them turn on only after every node (servers, workers and ingress nodes) runs v0.8.1 and the cluster's active version moves up. It moves up at a rollout's finalize, or by itself when no rollout is running. Until then, a v0.8.1 server applies the cluster log exactly as v0.8.0 does. These are the rules:
  - A sandbox's placement that is sent again, after its answer was lost, writes one action-log event, not two.
  - A machine that joins with the ID of a deleted node is no longer left cordoned.
  - A storage attestation covers the owners' reports that came before it in the cluster's log.
  - A deleted owner's last report moves out of the "owed, no job" list, as orphaned copies.
  - Two rules of the managed sandbox plane (preview): its commands name their admin call, and its call IDs carry their start time.
- **Two new store migrations, 26 and 27.** They only add tables and an index, so a node can go back to v0.8.0.
- **`aerolvm audit verify --witness` can now fail or hold back a node that passed on v0.8.0.** The same checks run in `aerolvm audit search` and `aerolvm access review`. If a cron job or a monitor reads the exit code, expect this.
  - A retention stub the witness refutes is a FAIL, with exit code 1. A head the witness stored after the cutoff comes before the stub, so retention never cut it. The report names each such stub.
  - A stub nothing proves is INCOMPLETE, with exit code 3. On v0.8.0 these passed with exit code 0. Stubs that v0.8.0 or an older release cut can show as INCOMPLETE for up to one retention period after the upgrade. Check the records the report lists against your own copy of the audit log, such as your SIEM.
  - v0.8.0 and older also cut stubs past the point that v0.8.1 checks against (the retention anchor). Such a stub is listed under "come after the retention anchor's record" for about a day after that node's last prune on the old release.
  - The check's cutoff is the current time minus `--retention`, by the clock of the host that runs the check. The report prints it. Run the check on a host whose clock is synced. A `--retention` longer than the servers' real retention can fail honest stubs.
  - `aerolvm reapply-revocations` skips the revokes of a node that fails the check, unless you pass `--include-failed-nodes`. If any node fails the check, `aerolvm access review` fails and prints no report at all.
- **Retention on a node with an external witness.** It now cuts a record down to a stub only at or before its retention anchor: its last witnessed head of the day that ends an hour before the cutoff. A later expired record stays whole until a later prune. With a correct clock, such a node cuts no stub at all, and it logs `audit retention cut stubs with an external witness` if it does.
- **`aerolvm delete node <id> --force` on an unknown ID now denies it.** v0.8.0 answered `404` and wrote nothing. Now it writes a deny: the ID and its old certificates are refused for about 90 days, or until a node joins again with that ID. The line printed says "denied: the cluster had no record of it", so a typo shows.
- **`POST /v1/cluster/nodes/{id}/storage-retired` may answer `503` with `Retry-After: 1`.** A server that has just restarted, or a new leader, takes no storage attestation until its copy of the cluster's records has caught up. Try again after a second.
- **Managed sandbox plane (preview) only:**
  - A remote gateway or worker (`SB_CLUSTER_ORCHESTRATOR=remote`) now refuses to start without role pins. It needs `SB_CLUSTER_EXTERNAL_CA=true` and `SB_CLUSTER_CA_PINS_FILE`, or, for a lab on one machine only, `SB_CLUSTER_INSECURE_NO_ROLE_PINS=true`. Enterprise mode refuses the lab switch.
  - A node that joined with a join token has no pins and cannot get them, because the managed plane signed its certificate. Join it again by certificate from your own CA: `sandboxd join --by-certificate`, with `SB_CLUSTER_CA_PINS_FILE` in `sandboxd.env`. `sandboxd join` now refuses a token join of a remote node, before it spends the token, unless the lab switch is on.
  - On a VM, check the node's `sandboxd.env` and `cluster.env` before `sandboxd upgrade`. The upgrade does not run this check, so a node without pins stops after the upgrade. On Kubernetes, the chart and the operator already required pins: upgrade the operator before the nodes.
  - A remote gateway or worker keeps a command-call gate on once it has seen it on for its cell. If the cell's servers later report an older version, the node still checks the cell's commands as strictly as before, and `SandboxdActionLogCellVersionsDown` warns. Only the node's own operator can lower a gate, with `sandboxd action-log-gate lower --gate <name> --ticket <id> --yes`. Each lowering is audited. `sandboxd action-log-gate show` prints the gates.
- **New alerts.** In `setup/prometheus/sandboxd-alerts.yml` and in the chart: thirteen action-log alerts for remote cells (`SandboxdActionLog*`), `SandboxdAuditMoveImportUnwitnessed`, `SandboxdIdentityAutoPromoteHeld` and `SandboxdIdentityIssuerBucketHeals`. In `setup/prometheus` only: `SandboxdStorageOwedNoJob`. In the chart only: `AerolVMBackupFailing`, `AerolVMBackupStale`, `AerolVMCellHasNoOperator`, `AerolVMCellLimitsBehind` and `AerolVMEdgeACMEDNSLoginNotHeld`.

### v0.8.0: managed sandbox plane preview, signed releases, and restore from backup

*December 29, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.0)

> **Read the upgrade notes before you upgrade.** Upgrade from v0.7.8 or later. v0.8.0 changes some defaults, and it refuses some calls and settings that older releases took. Most new cluster features turn on only once every node runs v0.8.0.

This release adds a preview of a managed sandbox plane (BYOC). Aerol can run the servers that decide where sandboxes run, while your gateways, your workers and every sandbox stay in your own cloud. It is not ready for production yet. Releases are now signed, and a node on v0.8.0 checks the signature before each later upgrade. A lost cell can start again from a backup of its first server. Sandboxes on hosts that run systemd-resolved, such as Ubuntu, get the host's real DNS servers instead of 8.8.8.8. v0.8.0 also has the four fixes from v0.7.14.

- **A managed sandbox plane (BYOC), in preview.** Aerol can now run a cell's orchestrator: the servers that decide where each sandbox runs. Your gateways, your workers and all sandboxes stay in your own cloud. They reach Aerol only through connections they open, on port 443, and they can go out through an HTTP proxy. Aerol's servers cannot run commands in your sandboxes, read their files, or add a gateway or a worker to your cell. (#1936, #2543)
- **A node's own credentials do less.** In a cluster, a node that calls a customer route with its own certificate, and no caller's request behind it, now gets `403`, and nothing runs. The few routes that nodes call for themselves stay open. (#2417) On a worker or ingress node, the node's own token (`SB_PAT_TOKEN` in `/etc/sandboxd/sandboxd.env`) now works on that node only. A call that must go to another node gets `403`, with the name of the node to run it on. Use the admin token or `aerolvm login` for those calls. (#2642, closing #2406)
- **Signed releases.** Each release now signs its checksums file and its list of image digests. A node on v0.8.0 refuses a later upgrade whose files the release key did not sign. On Kubernetes, the operator runs AerolVM's images by digest, and checks each digest against the signed list, for the upgrade to v0.8.0 too. (#1934, #1950, #1953, #1956, #1957)
- **Start a lost cell again from a backup.** On a machine, `sandboxd restore --bootstrap` starts a new cell from server 0's backup. On Kubernetes, set `cluster.servers.restoreFrom` when you install the new cell. After a restore, workers hold the sandboxes the restored cell does not know, and you decide what happens to each one with `aerolvm unplaced`. (#2159, #2218, #2219, #2144, #2160, #2189, #2205)
- **Sandboxes get the host's real DNS servers.** On a host that runs systemd-resolved, containerd sandboxes, Firecracker guests and image builds now get its real DNS servers, not 8.8.8.8. Docker sandboxes on a user-defined `SB_DOCKER_NETWORK` now get DNS servers of their own, so their egress rules cover DNS too. Check your egress rules before you upgrade. (#2412, #2474)
- **Firecracker templates are rebuilt on a schedule on new installs.** A node's first `install.sh --with-firecracker` turns template rotation on. Every 24 hours, the node saves a new snapshot for each template whose snapshot is older than 30 days. A node that ran Firecracker before keeps its setting. Creates keep working while a snapshot is rebuilt. (#2578, #2584)
- **Caddy keeps serving HTTPS.** Every Caddy that AerolVM ships now carries upstream fixes that Caddy has not released yet. A refused certificate reload no longer leaves a lock held that made every TLS handshake hang. A stored certificate that expired while Caddy was stopped is now renewed 30 to 60 seconds after Caddy starts, not about 10 minutes later. (#1951, #1978, #2595)
- **A node the cell deleted stops its sandboxes.** Before, sandboxes on a force-deleted node kept running and using the network until someone stopped the host. Now the node notices the delete, stops its sandboxes and starts none. It destroys nothing. (#2426, #2521)
- **Pause creates for a whole cell.** `aerolvm create-control pause --reason "<why>"` refuses every new create with `503` and `Retry-After: 60`. Running sandboxes keep running. `aerolvm create-control resume` ends the pause. (#2090)
- **More than one server holds the cluster CA key.** A server with no CA key now fetches it by itself from a server that holds it. A new gauge, a new `CA key:` row in `aerolvm describe node` and a new alert show which servers hold it. (#2481, #2487, #2569)

**Before you upgrade:**

- **Upgrade from v0.7.8 or later.** A node on an older release must first upgrade to a release from v0.7.8 to v0.7.14. `aerolvm upgrade plan v0.8.0` lists the releases to step through. v0.8.0 has all four fixes from v0.7.14 (#2016, #2027, #2066, #2077). If you come from v0.7.13 or older, read the v0.7.14 upgrade notes too: they cover the `Connection` header, Caddy's admin socket on machines, and `SB_CLUSTER_RAFT_REQUIRE_ROLE`.
- **Upgrade every node, servers first.** The cluster version goes from 29 to 52. Most new cluster features, such as the create control and the restore holds, stay off until every node runs v0.8.0 and the rollout is finalized. Use one rollout of every node with `aerolvm upgrade apply`. It moves the servers one at a time with the leader last, then the ingress nodes, then the workers. If you upgrade nodes by hand, keep that order. (#2221)
- **Answers that changed.** Check any client that reads these status codes.
  - `403` for a node's own call on a customer route, and for a node's own token on a call that must go to another node (#2417, #2642).
  - `503`, not `401`, when a worker cannot reach a server to check an API token it does not know yet (#2040, #2043, #2404, #2427).
  - `503` with `Retry-After: 60` for every create while creates are paused (#2090), and `503` for a create or start on a node the cell deleted (#2426).
  - `503` with `Retry-After` for a pod-mode create with `failover.policy: recreate` when the worker's ownership read fails, and `503` or `504` when its client leaves while it waits (#2350, #2361).
  - Raw-TCP ports on the Helm chart: `501 tcp_expose_unavailable`, unless the edge is on with `edge.exposeTCP: true`. With it, the answer's `public_url` and `host` are empty, and `host_port` is kept: pods in the cluster connect to the worker pod's address on that port. Machine installs do not change. (#2070, #2574)
  - Custom domains in cluster mode: a server that does not run the domain's sandbox answers Caddy's certificate ask with `403`, or `503` while no owner is known. A visitor whose TLS connection ends on such a server gets a failed handshake, not a certificate and then `421`. (#2633)
  - With the new cell limits on (`SB_CLUSTER_MAX_SANDBOXES`, off by default), a create past the cap gets `429 cell_sandbox_limit` (#2130).
- **A node's own calls: `SB_NODE_SELF_CALLS`.** Leave it unset. The default, `enforce`, refuses the calls above. `observe` lets them through and logs them: use it only as a short fix if an older release's call breaks a feature you need during the upgrade, then take it out. Any other value stops `sandboxd` at start. `SandboxdNodeSelfCallRefused` and `SandboxdNodeForwardRefused` (both critical) fire when a node refuses such a call. `SandboxdNodeForwardRefused` fires only for a server that holds its own token instead of the admin token. See `setup/runbooks/node-self-calls.md`. (#2417, #2642)
- **Signed releases.** (#1934)
  - On a machine, the upgrade to v0.8.0 itself runs on the release you have now, so it does not check a signature. From v0.8.0 on, a node refuses an upgrade whose files the release key did not sign. A rollback to the node's own previous files still works.
  - Use the v0.8.0 `aerolvm` for later upgrades. If you serve releases from a mirror, copy `checksums.txt.sig` there too.
  - For your own builds, run `sudo sandboxd upgrade node --allow-unsigned` on the node, or set `SB_UPGRADE_ALLOW_UNSIGNED=true` in its env file. With the env setting, no upgrade to that node is checked, so use it only on a dev or test fleet.
- **Kubernetes: the operator runs images by digest.** `cluster.operator.pinImageDigests` and `cluster.operator.verifyImageSignatures` are on by default. If an upgrade does not start, read the `ImagesPinned` condition on the `AerolCluster`. With your own mirror, copy each version's `release-images.json` and `release-images.json.sig`, set `cluster.operator.releaseURL`, and serve the image mirror over HTTPS. If your registry lets nodes in with their cloud role and you have no pull secret, add one, or set `pinImageDigests: false`. (#1934, #1950, #1953, #1956, #1957)
- **Firecracker: the jailer's default uid and gid are now 61002.** This changes only nodes whose env file names no `SB_JAILER_UID` or `SB_JAILER_GID`. A value in the env file still wins, and `install.sh --with-firecracker` already writes one. A running VM keeps its old user until it stops. Templates and snapshots made under the old user still start. With the jailer on, `sandboxd` refuses to start with a jailer id above 4294967294. (#2589, #2571)
- **V8 isolates: the jail user is now uid and gid 61001,** in `sandboxd` and in the chart's `worker.isolate.jailUID`. A `sandboxd-isolate` user that `install.sh` made before keeps its ids. `sandboxd`, the root helper and the chart now refuse a jail user or group that a login user, an admin group (such as `sudo`, `docker`, `disk`, `libvirt` or `incus-admin`), the WASM workers or the Firecracker jailer also uses. The WASM workers may not share a uid or a gid with the Firecracker jailer either. A refusal stops `sandboxd`, the root helper, or `helm install` and `helm upgrade`, and says what to use. After the upgrade, a jailed `workerd` that still runs as the old user is stopped, and its sandboxes start a fresh isolate. (#2295, #2344, #2363, #2372)
- **WASM workers and the V8 jail need `fs.suid_dumpable` at 0 or 2.** On a Linux host where it is 1, no WASM worker that drops its privileges starts, and every WASM create on it fails with an error that names the setting. With the V8 jail on, `sandboxd` does not start. Set it with `sysctl -w fs.suid_dumpable=0`, and keep it in a file under `/etc/sysctl.d/`. (#2287, #2354)
- **Firecracker template rotation is on only for new installs.** A node that ran Firecracker before keeps its setting, so the upgrade starts no rebuilds. The Helm chart and Terraform leave rotation off. To turn it on, set `SB_FIRECRACKER_TEMPLATE_ROTATION_INTERVAL` and `SB_FIRECRACKER_TEMPLATE_MAX_AGE`. (#2578)
- **Firecracker templates made before v0.8.0 keep their old disk.** `sandboxd` logs one warning at each start for each template whose sandboxes may have no DNS, and counts them in `aerolvm_firecracker_templates_needing_recreate`. Make those templates again. (#1937)
- **Sandbox DNS: check your egress rules.** On a host that runs systemd-resolved, containerd and Firecracker sandboxes now send DNS to the host's real server, often a private address such as `10.0.0.2`. When the host has no server a sandbox can reach, a sandbox still gets 8.8.8.8. An IP rule that blocks the new server now blocks DNS too: for example a `network_allow_out` that allowed only `8.8.8.8/32` for DNS, or a `network_deny_out` that covers `10.0.0.0/8`. Allow the resolver's `/32`, or use a name-based allow list. Sandboxes made before the upgrade, existing Firecracker templates, warm VMs and parked containerd sandboxes keep the file they were made with until you recreate, rebuild or recycle them. (#2412)
- **Docker on a user-defined `SB_DOCKER_NETWORK`: put your DNS servers in `/etc/docker/daemon.json` before you upgrade.** Each new sandbox on such a network now gets the `dns` list in `/etc/docker/daemon.json`, or else the host's `/etc/resolv.conf` servers, or else 8.8.8.8. Its egress rules now apply to its DNS. The default bridge and the host network do not change. (#2474)
  - If your sandboxes need DNS servers other than the host's, such as a resolver that knows your cloud's private zones, put them in the `dns` list in `/etc/docker/daemon.json` and check the file with `dockerd --validate`. The upgrade restarts `sandboxd`, which reads the list. Do not restart dockerd for this: without `live-restore`, a dockerd restart stops every running sandbox.
  - On GCP and Azure hosts that use the cloud's resolver, these sandboxes now get 8.8.8.8: names in private zones stop resolving, and on a network with no route to 8.8.8.8 no names resolve. The `dns` list fixes this.
  - A sandbox with `network_block_all`, or whose rules block its DNS server, can no longer look names up. Allow the DNS server's `/32`, or use a name-based allow list.
  - `sandboxd` does not read dockerd's `--dns` flag, or a file given with `--config-file`. See `docs/src/content/docs/advanced-network-rules.mdx`, "Docker's sandbox network".
- **Alerts and metrics that changed.**
  - `SandboxdACMELockStuck` is gone, and so are its metrics `aerolvm_acme_lock_held_seconds` and `aerolvm_acme_lock_acquire_duration_seconds`. Use `SandboxdCustomDomainCertRetrying` from `setup/prometheus/sandboxd-alerts.yml`. (#2547)
  - `aerolvm_cluster_route_leader_reroutes_total` now has a `key` label. For the old total, use `sum without (key) (...)`. (#2514)
  - Load the new rules: see "New alerts" in the [full v0.8.0 release notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.0).
- **`SB_LOG_LEVEL` now works.** Before, `sandboxd` always logged at info. If your env file sets `SB_LOG_LEVEL=debug`, the node now writes debug lines. The default stays `info`. (#2347)
- **Check that two or more servers hold the cluster CA key.** This matters for clusters whose servers joined with the old two-pass `cluster-join.sh`, including Terraform clusters with `one_line_join = false` (the default in `Terraform/root`). On v0.8.0, such a server fetches the key by itself within about 10 minutes of starting, while a server that holds it runs. Check each server with `aerolvm describe node <server>` (the `CA key:` row), or with `sudo test -s /etc/sandboxd/cluster-ca/ca.key && echo held || echo missing`. If no server holds it, run `sudo sandboxd adopt --ca-key <file>` with a saved copy of `ca.key`. A `sandboxd backup` of the first server holds `ca.key`: keep a copy off the machine. (#2481, #2487, #2569)
- **Take a new backup of server 0 after the upgrade.** `sandboxd restore --bootstrap` and `cluster.servers.restoreFrom` start a new cell only from a backup that names its cluster. Backups taken before v0.8.0 do not, and are refused with `NoClusterID`. (#2159)
- **Restore limits.** `sandboxd restore` writes the database and the Raft log only inside `/var/lib/sandboxd`, and refuses a backup that names another place. A restore needs room for one copy of the backup file on the disk it restores to. (#2164, #2218, #2245)
- **Machines: the health watchdog changes.** A node keeps its old watchdog until `install.sh` runs on it again. (#2464)
  - The new watchdog leaves a failed `sandboxd` stopped when `sandboxd` is disabled or masked.
  - Two journal lines changed (`journalctl -t sandboxd-healthcheck`). `sandboxd.service is failed; resetting it and starting it again` is now `sandboxd.service was failed; reset it and started it again`. The line `sandboxd.service restart requested` is now `(restart requested)` at the end of the line before it.
  - For lost-quorum recovery on a machine, stop the watchdog too. A plain `systemctl stop sandboxd` is not enough: the watchdog starts it again, and an old server on its old Raft data can elect a second leader. Use the lines in `setup/runbooks/lost-quorum-recovery.md` on every node.
- **Machines: `install.sh` needs the release's Caddy.** It now stops when it cannot download it. `--allow-unpatched-caddy` takes a Caddy without the fixes, with a warning. (#1978)
- **WASM sandboxes.**
  - **Let the spill drain before you upgrade.** v0.8.0 caps each worker's spill file at 4 MiB. A v0.7.x worker that spilled more during a long audit outage is stopped once `sandboxd` takes it over, and its sandbox fails closed until it is started again. Before the upgrade, check that the spill folders are close to empty, for example with `sudo du -sh /var/lib/sandboxd/audit/wasm-spill`. (#2397)
  - **Recreate sandboxes whose workers started before the upgrade.** Workers keep running across `sandboxd` upgrades. Until you recreate the sandbox, its worker runs the old code: it loses the records it holds when it stops, keeps its 365-day audit pass, and has no spill folder in split mode. Recreate when the sandbox has no network traffic. (#2285, #2304, #2353, #2414, #2416)
  - **Workers from before v0.7.6 are stopped** at the first start after the upgrade. Their sandboxes start again over their files. (#2421)
  - **A new audit ingest key:** when you change `SB_AUDIT_INGEST_TOKEN`, put the old key in `SB_AUDIT_INGEST_TOKEN_PREVIOUS` for that start. `sandboxd` then takes records signed with the old key for 24 hours. Take it out before the next start. Workers started before v0.8.0 cannot take a new pass, so recreate their sandboxes first. (#2416, #2436)
  - **Split mode:** the root helper finds the spill folders from `SB_DB_PATH` in `/etc/sandboxd/sandboxd.env`. If you set `SB_DB_PATH` for `sandboxd` some other way, set it for `aerolvm-rootd` too. (#2285)
- **Pod-mode sandboxes stopped by a lease end before the upgrade stay stopped.** An older build recorded them as `crashed`. Start them by hand. (#2248)
- **Helm chart changes.**
  - The operator now tries a failed upgrade again. With `--reuse-values` from an older chart, `cluster.upgrade.retryFailed` is `true`. `SandboxdRolloutFailed` now resolves at each try, and the new `SandboxdRolloutRetrying` fires from the third try. While the leader still runs v0.7.14, a stop that lands just as the operator sends its upgrade request can be undone once: if the upgrade runs again, run `aerolvm upgrade stop` again. (#2470)
  - In cluster mode, the operator checks that your edge domain points at the gateways' load balancer (`edge.dnsCheck`, on by default). If clients reach the edge through other addresses, list them in `edge.dnsCheck.alsoAccept`, or `AerolVMEdgeDNSNotOnEdge` fires. (#1940)
  - Pods the v0.8.0 chart makes reach the edge's Caddy admin API through a Unix socket. With the edge on and privilege mode `split`, keep the pods' `supplementalGroupsPolicy` at its default, `Merge`. (#2089)
  - The first upgrade to v0.8.0 replaces the CRDs as before. From then on, the hook keeps a CRD from a newer release, and marks it with `aerolvm.io/kept-over`. (#2071, #2583)
  - `worker.extraEnv.SB_LOG_LEVEL` and `worker.extraEnv.SB_NODE_SELF_CALLS` now reach server and gateway pods too. (#2347, #2417)
- **Remote cells (preview).** No released version has remote cells, so these matter only for cells you build with v0.8.0.
  - The brake is on by default only on a remote cell's servers (`SB_CLUSTER_BRAKE`). A cluster in one network fails over as before. On a remote cell, `SB_DEAD_OWNER_GRACE` defaults to 120 seconds, not 30. (#1960)
  - Back up the Secret `<cluster>-credential`. The operator keeps the renewed enrollment credential there, and deleting the `AerolCluster` deletes it. (#2366)
  - After the install, check that the ConfigMap `<cluster>-gateway-root` holds one `ed25519:` line under `roots`, in the gateways' namespace and the workers'. Keep `cluster.orchestrator.remote.gatewayRootPin` at `true`, and keep the list of accounts that may update ConfigMaps there short. (#2451)
  - `kubectl apply` now refuses an `AerolCluster` with an empty `security.externalCA.rolePins.orchestrator` list, unless it sets `orchestrator.remote.enrollmentTokenSecret`. (#2550)
- **New settings.** 41 `sandboxd` settings are new since v0.7.13. Most are for remote cells or cell limits, and the chart sets them. Two change what a node does by default: `SB_NODE_SELF_CALLS` (`enforce`) and `SB_AUDIT_WASM_SPILL_MAX_BYTES` (1 GiB; a value below 4 MiB stops the start). `setup/config-defaults.md` lists each setting with its default.
- **On the EKS stack,** update the stack and set **AerolVM version** to `0.8.0`. The v0.8.0 template refuses managed mode for now: leave ApiUrl, JoinUrl, LinkEndpoints, EnrollUrl and EnrollmentToken empty. (#2152)
- **On Kubernetes with the Helm chart,** run `helm upgrade` with `--version 0.8.0`.
- **Known issues.** One upstream Raft race (#1857), and the larger design changes planned after v0.8.0. Both are listed under Known issues in the [full v0.8.0 release notes](https://github.com/aerol-ai/microvm/releases/tag/v0.8.0).

## 0.7 release line

### v0.7.14: security release for v0.7.13 and earlier

*December 25, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.14)

> **This is a security release for v0.7.13 and every earlier release. Upgrade every node.** It has four hardening fixes and no new features. Read the upgrade notes first: one kind of request is now refused, and a cluster setting is new.

**Security advisories**

This release fixes the problems in these two advisories:

- [GHSA-x955-w24h-hjw7](https://github.com/aerol-ai/microvm/security/advisories/GHSA-x955-w24h-hjw7): the sandbox catch-all route could be made to connect to loopback and internal cluster addresses (v0.6.0 to v0.7.13).
- [GHSA-99jw-gq77-qrp8](https://github.com/aerol-ai/microvm/security/advisories/GHSA-99jw-gq77-qrp8): a team user could create a sandbox with a cluster node's host powers (cluster installs, v0.7.0 to v0.7.13).

**Highlights**

- **Cluster nodes check the calls they pass to each other.** A node now checks a call that another node passed on to it before it acts on it, so the call runs only with the rights of the caller who sent it. (#2016)
- **Only servers take part in Raft.** Raft is how the servers keep the cluster's shared state. A server now takes Raft connections only from servers, both when it accepts a connection and when it opens one. A certificate that names the worker or ingress role, or that belongs to a node the cluster admitted as one, is refused. On a cluster made with `cluster-sign-node.sh`, worker and ingress certificates are refused only after you run `sandboxd adopt`. (#2027)
- **Sandbox links reach only sandboxes.** With ingress proxy routing (on by default), the Caddy route that takes a sandbox link to its sandbox now goes only to a sandbox's own address, never to a loopback or link-local address. With the Caddy that AerolVM ships, it also never goes to an address of the machine itself. Each node rewrites its routes once, the next time `sandboxd` starts. (#2066)
- **Caddy's admin API moves to a Unix socket.** On a machine you set up with `install.sh`, running `install.sh` again moves Caddy's admin API from a TCP port to a Unix socket, `/run/aerolvm-caddy/admin.sock`, that only Caddy and `sandboxd` can open. Caddy keeps all of its routes during the move, so sandbox links keep working. (#2077)

**Before you upgrade:**

- **Upgrade every node.** In a cluster you can upgrade nodes in any order: an upgraded node works with nodes that still run v0.7.13.
- **Requests whose `Connection` header names a kept header are refused.** A request whose `Connection` header names `Authorization`, `X-API-KEY`, `Cookie`, `Sec-WebSocket-Protocol`, or any header that starts with `X-Cluster-` or `X-Aerol` now gets `400`. The AerolVM SDKs and CLI never send such a header. If your own client or proxy sets `Connection`, check that it names only headers such as `keep-alive`, `close` or `Upgrade`. The metric `aerolvm_api_connection_header_refused_total` counts these refusals.
- **Caddy's admin API, on machines you set up with `install.sh`:**
  - Running `install.sh` again, with the same command and flags, moves Caddy's admin API to the Unix socket. Until you do, the node keeps the TCP port and works as before. A new install uses the socket from the start.
  - `install.sh --config-only`, `sandboxd upgrade node` and `aerolvm upgrade` keep the address Caddy has now, except for a move to an older release (below). So a node you upgrade only with `aerolvm upgrade` stays on the TCP port.
  - When `install.sh` hands the new files to `sandboxd upgrade node`, the node moves to the socket only after that upgrade succeeds. If the upgrade fails, the node stays on the TCP port.
  - A move back to a release from before the socket, such as `aerolvm upgrade rollback` or `sandboxd upgrade node --rollback`, first moves the admin API back to the TCP port, so the older `sandboxd` can reach Caddy.
  - The Helm chart keeps Caddy's admin API on a TCP port inside each pod for now.
- **A new setting for clusters, `SB_CLUSTER_RAFT_REQUIRE_ROLE`, off by default.**
  - Certificates made with `cluster-sign-node.sh` (Terraform's `one_line_join = false`) name no role. A server still takes them, so these clusters keep working after the upgrade. While the cluster has no record of such a node, each of its connections adds 1 to `aerolvm_cluster_raft_legacy_cert_handshakes_total`, a warning is logged at most once a minute, and after an hour the `SandboxdClusterRaftLegacyCertificates` alert fires.
  - To fix that, run `sudo sandboxd adopt` on the first server, then on each other server. The warnings stop once the cluster has a record of each node. From then on, each node renews its certificate when two thirds of its life is gone (60 days for a 90-day certificate), and the new certificate names its role.
  - **Turn `SB_CLUSTER_RAFT_REQUIRE_ROLE=true` on only after every server whose certificate came from `cluster-sign-node.sh` has logged `cluster: node cert renewed` since you ran `sandboxd adopt`.** The warnings stopping is not the signal: they stop as soon as the cluster has a record of each node, long before the certificates are renewed.
  - **Turning it on too early stops a server from starting.** With it on, a server refuses certificates that name no role, and a server whose own certificate does not name the server role refuses to start, with the reason in its log.
  - Turn it on one server at a time: set it, restart that server, and check that it is back in the cluster before you go on to the next one.
  - Refused Raft connections add 1 to `aerolvm_cluster_raft_peer_refusals_total`, whose `key` label gives the reason, and the `SandboxdClusterRaftPeerRefused` alert fires when the count keeps rising.
  - Certificates from join commands, and every cluster node certificate on Kubernetes, already name their role.
- **On the EKS stack,** update the stack and set **AerolVM version** to `0.7.14`.
- **On Kubernetes with the Helm chart,** run `helm upgrade` with `--version 0.7.14`.

### v0.7.13: the EKS stack bug fixes, and fixes for growing, shrinking and upgrading clusters

*December 19, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.13)

This release makes the one-click EKS bug fixes. It fixes how a cluster grows, shrinks and upgrades its workers, mostly on Kubernetes. It also fixes a delete that could answer 404 and leave its sandbox running, and a create that could fail when another sandbox on the same worker was being destroyed.

- **The "Launch Stack" button for EKS works again.** No stack from v0.7.8 to v0.7.12 could be made, even with good inputs: AWS CodeBuild refused the installer because it was too big. The installer now fits. The stack also checks its settings in about a minute, before it makes anything that costs money, and says what is wrong and how to fix it. Before, a bad setting failed 10 to 20 minutes in. A few account problems are still found later. (#1874, #1875)
- **Each EKS worker holds more sandboxes.** On Kubernetes, a worker counted its CPU in whole cores, so it rounded 2.7 CPUs down to 2. An m7i.xlarge worker now takes 24 default sandboxes, up from 18. (#1879)
- **The worker pool grows and shrinks without refusing creates.** (#1877, #1887, #1896, #1898, #1899)
  - The operator no longer stops adding workers for good after it removed a worker that never joined.
  - It no longer removes a worker it has just added because the worker is still empty. A zone that just added a worker keeps it for 10 minutes. After that, a worker is removed only if every zone keeps enough free room without it.
  - A worker is no longer removed while creates are on their way to it. Before, each such create failed with a 502.
  - Near full, the cluster no longer counts a new create twice, which refused some creates with a 503 although workers had room.
- **In a cluster, a delete no longer answers 404 for a sandbox that still runs on another worker.** Right after a sandbox was deleted and made again with the same ID on another worker, a call could reach the old worker, which answered 404. A client that reads a delete's 404 as "already gone" then leaked the running sandbox. Now the old worker answers "not here", and the call is sent on to the right worker. Each node checks with the leader at most 50 times a second about IDs it does not know. Past that, the old 404 can still come back. (#1903)
- **A create no longer fails when another sandbox on the same worker is being destroyed.** The host firewall could fail to add a new sandbox's network rules while a neighbour's rules were being removed, and the create failed with a 400. That race is gone. If the host firewall still fails, the create now answers 503 with `Retry-After`, so SDKs retry it. (#1905)

**Before you upgrade:**

- **Two answers changed for network rules, on every API: `/v1` and the Daytona, E2B and Runloop facades.**
  - On create and start, if the host firewall can't add a sandbox's network rules, the answer is now **503** with `Retry-After: 1`. Before, it was 400. This includes block-all and gateway mode. A policy update already answered 503 with `Retry-After: 5`.
  - An IPv6 network in `network_allow_out` or `network_deny_out` is refused up front with **400**, on create, on a policy update and on start. The message names the field and the network, with AerolVM's field names, on the facades too. The host firewall never took IPv6; before, the request failed later with a firewall error. WASM, isolate and gateway-mode sandboxes still take IPv6.
- **Other answers that changed in a cluster:**
  - `GET /v1/cluster/nodes/{id}` for a node that dropped out of gossip but still owns sandboxes, is a Raft server, or is cordoned now shows it as not alive instead of 404. `aerolvm` shows its role as `unknown`. A 404 with no code now means no member list, Raft server, sandbox or cordon still names the node. (#1887)
  - `DELETE /v1/cluster/nodes/{id}`: a leader that has just started answers 503, not 404, for a node it does not know yet (#1897). Without `?force=true`, deleting a live worker answers 409 while creates are on their way to it, even if it owns no sandboxes (#1898).
  - If the worker a call was forwarded to cannot look up the sandbox's owner, it now answers 503 at once. Before, the call was often tried once more first. SDKs retry a 503. (#1903)
- **New things to watch:** the `node_cordoned` label on `aerolvm_cluster_reservation_refused_total`, the `creates_in_flight` field on `GET /v1/cluster/nodes/{id}`, and an `admitting` list in `GET /v1/capacity`, which only fleet admins see (#1899).
- **A new setting, `SB_CLUSTER_ROUTE_RECHECK`,** is on by default. `false` turns off the leader re-checks that #1903 added.
  - `aerolvm_cluster_route_leader_reroutes_total` counts calls sent again after asking the leader.
  - `aerolvm_cluster_route_leader_reads_limited_total` counts deletes that did not ask, because the limit was used up. Each node asks the leader at most 50 times a second about deletes of IDs it does not know. Past that, the old 404 can come back.
- **Nodes in a cluster can be upgraded in any order.** Several fixes work fully only once every node runs v0.7.13: the delete 404 fix, the double count near full, the drain wait (which also needs the v0.7.13 `aerolvm`), and the quick retire of a deleted worker.
- **On the EKS stack,** update the stack and set **AerolVM version** to `0.7.13`. The stack runs `helm upgrade` for you. To get the new settings check, update with the v0.7.13 template too, not the current one. That check adds a Lambda function and an IAM role. The role can read EC2, Service Quotas, this stack, this EKS cluster, and IAM roles and users, and it can write its own logs. It can change nothing else.
- **On Kubernetes with the Helm chart,** run `helm upgrade` with `--version 0.7.13`.
  - In cluster mode, the operator swaps `sandboxd` in place on each worker, and sandboxes keep running.
  - In single mode, also swap the agent image in place, as the single-node page's upgrade steps show.
  - Do not delete a worker pod: that ends every sandbox on it.
  - If your values pin `image.tag` and `cluster.version`, set both to `v0.7.13`. Changing only the chart version changes nothing for a pinned install.

### v0.7.12: no more hung Docker creates, and ready-socket fixes for containerd

*December 16, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.12)

This release fixes how a new sandbox tells the server it is ready, on clusters and on nodes with a warm pool. A Docker create can no longer hang, and a healthy sandbox no longer fails to create when its ready socket turns messages away.

- **A Docker create can no longer hang.** This is for Docker nodes that use the ready socket: in a cluster, or with `SB_DOCKER_POOL_ENABLED` on. The server waits for the sandbox's agent in two ways at once, under one time limit, `SB_TOOLBOX_WAIT_TIMEOUT` (30 s by default). When that time ran out, each way could drop its result, so about 1 create in 4 never answered. A create whose caller hung up could hang the same way. A hung create kept its container and its share of the node until `sandboxd` restarted. Now the create always ends when the time is up. (#1864, #1866)
  - On `/v1` on a single node, and on the Daytona facade, the answer is HTTP 504. Before, it was 504 or 400.
  - On `/v1` on a cluster, and on the E2B facade, the answer is HTTP 400, as before.
- **A healthy sandbox no longer fails to create when its ready socket turns messages away.** When a sandbox starts, its agent (toolboxd) sends the server one "ready" message over a small socket. The socket turns a message away when it cannot read it, or when its sandbox ID, nonce or token is wrong. It gives up after 16 such messages. It can also fail on an error, such as running out of file descriptors. (#1864)
  - On Docker, the server also checks the agent's health over HTTP at the same time. Before, a socket failure ended the create, even when the agent was healthy. Now the health check can still win.
  - On containerd, the server now runs the health check after the socket fails, and the create goes on if the agent answers. Before, the create failed.
  - The server logs a warning when the health check stepped in.
- **A create whose caller hangs up now stops waiting at once.** On containerd, if the agent never sent its ready message, the wait used to go on until the create timed out: `SB_CREATE_TIMEOUT_SEC`, 600 s by default, counted from the start of the create. Now it stops when the caller is gone, and the server frees what the create held. (#1866)

**Before you upgrade:**

- **A ready-socket failure now takes longer to fail.** When the socket fails, the server now waits for the health check before it fails the create. So a broken sandbox can take up to `SB_TOOLBOX_WAIT_TIMEOUT` longer to fail than before.
- **One error message changed.** On `/v1` on a cluster, and on the E2B facade, a Docker create whose agent never became ready answers HTTP 400, as before. The message now starts `toolbox not ready within 30s:` (with your `SB_TOOLBOX_WAIT_TIMEOUT`) and names both checks. Before, it was `ready socket wait: context deadline exceeded`, `context deadline exceeded`, or `toolbox did not become healthy on …`. If a script matches the old text, update it. Where the answer is HTTP 504 (`/v1` on a single node, and the Daytona facade), the message is the fixed `sandbox create exceeded timeout`.
- **No settings changed.** Nodes in a cluster can be upgraded in any order.
- **On the EKS stack,** update the stack and set **AerolVM version** to `0.7.12`. The stack runs `helm upgrade` for you.
- **On Kubernetes with the Helm chart,** run `helm upgrade` with `--version 0.7.12`.
  - In cluster mode, the operator swaps `sandboxd` in place on each worker, and sandboxes keep running.
  - In single mode, also swap the agent image in place, as the single-node page's upgrade steps show.
  - Do not delete a worker pod: that ends every sandbox on it.
  - If your values pin `image.tag` and `cluster.version`, set both to `v0.7.12`. Changing only the chart version changes nothing for a pinned install.

### v0.7.11: Firecracker on slow servers, cluster-wide snapshot lists, and auto-import of images named by digest

*December 14, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.11)

This release lets Firecracker sandboxes run on slow servers, such as a server that is itself a VM. On a cluster, a snapshot list now shows your snapshots from every node. It also lets auto-import copy an image named only by its digest.

- **You can now set how long the server waits for a new Firecracker VM.** After the server starts a VM, it waits for the agent inside the VM to answer. Before, that wait was always 5 seconds. A server that is itself a VM (nested KVM, as on many VPS plans) can take longer than that to boot a VM, so every create failed. Set `SB_FIRECRACKER_HANDSHAKE_TIMEOUT` to a time from `1s` to `2m`, such as `30s`, in your own settings file, `/etc/sandboxd/local.env`, then restart `sandboxd`. If you have not set up that file yet, see [Keep your own settings](https://microvm.aerol.ai/getting-started/installer-options/#keep-your-own-settings). The default stays `5s`. Thanks to harrisonclewis for the report (#1499).
  - The same wait covers a create, a template build, a start after a stop, and a warm VM handed to a create.
  - A VM that answers in time starts just as fast as before.
  - Two waits keep their own limit. A stopped sandbox that wakes up because traffic reached it has 15 seconds in all. On a Nitro node, a VM the node started ahead of time gets 1 second; if it does not answer, the create boots a VM the normal way, which uses the setting.
- **When the wait runs out, the error names the setting.** The create fails with HTTP 500, and the message is: `firecracker runtime: vsock handshake: the guest agent did not answer within 5s: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)`. The server's log has the same words, with the low-level error in front of them. On the Runloop facade, a create that is still running after 25 seconds answers at once, and later shows `failure` without this message.
- **On a cluster, a snapshot list now shows your snapshots from every node.** A snapshot is stored on the node that made it. Before, a list showed only the snapshots on the node that answered, though a sandbox could start from any of them. Now the list finds which nodes hold your next snapshots, asks only those nodes, and puts the answers in name order. `limit` and `starting_after` work as before. If one of those nodes does not answer, you still get a page, marked `"partial": true`, so you know the page may be short. List it again with the same `starting_after`. `aerolvm get snapshots` says so on stderr, and the SDKs read the flag from their next release. Thanks to harrisonclewis for the report (#1498).
  - A snapshot the cluster's shared record does not know about shows only in lists that its own node answers, and the page is not marked partial. That is a snapshot saved before v0.6.8, or one whose record update failed (for example, during a leader election).

**Before you upgrade:**

- **A create that fails this way now answers HTTP 500.** Before, `/v1` and the E2B facade answered 400 and the Daytona facade answered 504 (`sandbox create exceeded timeout`), and the message named no fix. None of the five AerolVM SDKs retries a 400 or a 500. If a script checks for the old status on this error, change it to 500.
- **A bad `SB_FIRECRACKER_HANDSHAKE_TIMEOUT` stops `sandboxd`.** A value that is not a time, or is below `1s` or above `2m`, makes `sandboxd` refuse to start, and its log says why. This check runs on every node, even one that does not run Firecracker. If you do not set it, the wait stays 5 seconds.
- **On a cluster, stay well below `2m`, such as `30s`.** A cluster holds each create's place for 2 minutes, and that time also covers the image download and the disk build before the VM starts.
- **On a cluster, upgrade the servers before the agents.** An agent asks a server where your snapshots are. A server on an older version cannot answer, so until it is upgraded, a snapshot list from that agent shows only the agent's own snapshots, marked `"partial": true`.
- **On Kubernetes,** set `worker.extraEnv.SB_FIRECRACKER_HANDSHAKE_TIMEOUT: "30s"` in the Helm chart and replace the worker pods. Replacing a worker pod ends every sandbox on it.

### v0.7.10: safer cluster upgrades and rollbacks, and auto-import fixes

*December 13, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.10)

This release fixes cluster upgrades, rollbacks and auto-import.

> **Most rollout fixes help your next upgrade, not this one.** They start when the cluster's active version reaches v0.7.10. The active version is the set of cluster changes every server has agreed to use. `aerolvm upgrade status` shows it once a rollout has run, and `GET /v1/cluster/members` shows it as `active_fsm_ops_version` (29 for v0.7.10). It moves when a rollout to v0.7.10 finalizes (with `--hold`, when you run `aerolvm upgrade finalize`). If you upgrade by hand, it moves once every Raft server, down ones too, and every live node runs v0.7.10.

- **A server too old for its cluster refuses to start.** A cluster server whose build is older than the cluster's active version now stops before it votes, applies or serves. Its log names the active version and the release to install. With the v0.7.10 systemd unit, systemd and the health check timer leave it stopped. On Kubernetes, the pod goes into CrashLoopBackOff. The check is in the v0.7.10 binary, so it guards later downgrades. It cannot stop an older binary, such as v0.7.9.
- **The active version waits for every Raft server.** The leader no longer turns on new cluster changes while a server is down but still part of Raft. On a server, `sudo sandboxd upgrade node` (from v0.7.10 on) refuses a release below the active version. It asks the running `sandboxd`, so it checks only while `sandboxd` runs. Worker and ingress nodes are not checked.
- **Rollouts keep your cordons.** Once the active version is v0.7.10, a cordon or uncordon you give a node while a rollout runs stays as you set it, also across a leader change. After a rollback, the leader takes the rollout's cordon off a skipped node once that node is back on the version the cluster went back to. That needs a leader on v0.7.10 or later, so it helps rollbacks from later releases, not a rollback of this upgrade.
- **You can go forward after a failed rollback.** Once the active version is v0.7.10, running the same `aerolvm upgrade apply` again after a failed rollback moves the cluster forward. Before, it failed again on every node.
- **`aerolvm upgrade plan` shows the order and pause the leader uses.** It puts Raft servers that do not vote with the servers, and leaves out a deleted server that Raft still lists. The server order needs a server on v0.7.10. Asked through a worker or an older server, plan guesses as before and says so.

**Before you upgrade:**

- **One rollout change starts before the active version moves.** Once the servers run v0.7.10, running the same `aerolvm upgrade apply` after a failed rollback answers 409 `cluster_version` until the active version is v0.7.10. Finish with `aerolvm upgrade rollback` first.
- **The new systemd unit comes with the release's host setup.** `aerolvm upgrade apply` and the installer write it. `sudo sandboxd upgrade node` writes it only when you pass the `--sha256` for `release.json` and leave out `--skip-host-apply`. Ansible does not install `sandboxd`, so it does not change the unit.
- **From now on, a server below the active version stays stopped.** This cannot happen during this upgrade. It matters later, when a newer release is active and an older build, v0.7.10 or later, is put back on a server. That server exits with status 78. Install the release its log names, then start `sandboxd` (on Kubernetes, `helm upgrade --version`). On a mixed node (the default role), its worker and ingress parts stop too. If more than half of the voting servers refuse, the cluster has no quorum until you upgrade them. An older build such as v0.7.9 has no check and starts anyway.
- **New fields and changed output.** `GET /v1/cluster/members` has two new fields, `raft_servers` and `active_fsm_ops_version`. The rollout status has `keeps_operator_cordons`. `aerolvm upgrade rollback --wait` now lists the nodes that were down and missed the rollback. `aerolvm upgrade plan -o json` gives skipped nodes an `order` and `batch`, so later nodes' numbers shift. Check scripts that read this output.
- **Auto-import users: check two settings before you upgrade.** With auto-import on, `sandboxd` now refuses to start when:
  - the registry host is not a plain host name (it holds a `/` or a space), or is empty. The host is `SB_MIRROR_PUSH_HOST`, or `SB_IMAGE_DISTRIBUTION_AOCR_HOST` when that is empty. The second defaults to `aocr.aerol.ai`, so it is empty only if you cleared both.
  - `SB_AUTO_IMPORT_RETENTION_SUFFIX` does not match AOCR's rule: `--` followed by lowercase letters and digits, in groups split by single dashes, under 128 characters. The default (`--idle-90d`) and the `--idle-7d` example pass.

  With auto-import off, neither is checked.
- **Auto-import users: expect one retry of the whole queue.** After the upgrade, each node tries every queued sandbox again: one AOCR call each, and one Raft spec write for each import that succeeds, 4 at a time by default (`SB_AUTO_IMPORT_MAX_IN_FLIGHT`).

### v0.7.9: Firecracker v1.18 on KVM servers, and new installs run without root

*December 12, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.9)

> **Firecracker users:** every node must run v0.7.8 first. On x86_64 KVM servers this release installs Firecracker v1.18.0 and guest kernel 6.18.65, and each stopped Firecracker sandbox boots fresh once. Read [Firecracker upgrades](https://microvm.aerol.ai/firecracker-upgrades/) before you upgrade. **Terraform users with Firecracker nodes:** read the one-time steps below before you move the module's `ref`.

- **Firecracker v1.18.0 on x86_64 KVM servers,** with guest kernel 6.18.65. Firecracker no longer ships fixes for v1.15. ARM servers stay on Firecracker v1.15.1 and kernel 5.10.245. AWS Nitro servers already ran v1.18.0 and are not changed.
- **Each stopped Firecracker sandbox on an x86_64 KVM server boots fresh once.** Its files, ID, links and internal IP address stay. Its running programs, `/tmp` and open connections do not, as after a reboot. Running sandboxes keep running on the Firecracker they started with.
- **Your own Firecracker files stay.** `aerolvm upgrade`, and the installer when it hands off to it, replace only a `firecracker`, jailer or guest kernel that an AerolVM release installed. A direct install, and the Ansible playbook, keep a guest kernel of your own.
- **New installs run the server without root.** From v0.7.9, a new server from the installer (with `--with-containerd-engine`) and a new Helm chart install run privilege mode split. `sandboxd` runs as a user with no rights, and a signed root helper, `aerolvm-rootd`, does the root work after it checks each request. Where split cannot run, the install picks `single` and says why. Terraform clusters stay `single` unless you set `privilege_mode: "split"`. See [Run the server without root](https://microvm.aerol.ai/enterprise/privilege-mode/).

**Before you upgrade:**

- **Run v0.7.8 on every node first.** `aerolvm upgrade plan` and `apply` refuse to skip it. So does the installer on a node that runs v0.7.0 or later: it stops with `… cannot upgrade straight to …; upgrade to v0.7.8 or later first`. The installer on an older node, the Ansible playbook and `helm upgrade` do not check: on those, install v0.7.8 everywhere first.
- **Firecracker templates, if you come from v0.7.7 or older.** A sandbox that was created from a template before your upgrade to v0.7.8, while the template had no usable snapshot (state `ready_no_snapshot`, or `unhealthy` during a rebuild), keeps the disk setup it started with. Stop and start it, or recreate it, and then recreate that template. Also recreate every template made before v0.4.1.
- **Give the pre-step time.** It readies stopped Firecracker sandboxes before the files change. On a node with many of them, give `aerolvm upgrade apply` a larger `--node-timeout`, or run `sudo sandboxd upgrade prepare --budget 15m` on the node first, while it still runs v0.7.8.
- **Expect one slower start per stopped sandbox, and slower template creates for a short time,** while each sandbox boots fresh once and each template is saved again.
- **Rollback.** `aerolvm upgrade rollback` (before you finalize; use `--hold` to keep that choice) puts Firecracker v1.15.1 back, also where a node could not read its old files. Sandboxes stopped on v1.18.0 then boot fresh again, and templates are saved again. One case is left: a node whose `firecracker.prev` or `jailer.prev` changed after the upgrade, with a leader not on this release, keeps v1.18.0. Check `firecracker --version` on each x86_64 node. On such a node, download `install.sh` from the GitHub release page of the release the node is on (not the newest installer: each installer carries its own Firecracker pins, and `--version` does not change them), and run it with `--version <that release> --with-firecracker`. It puts back v1.15.1.
- **Terraform: one-time steps for Firecracker nodes.** You do not need Terraform to get the new Firecracker: `aerolvm upgrade` installs it in place. Moving `ref` to this release rebuilds each Firecracker machine once on the next apply. **Moving `ref` from v0.7.7 or older rebuilds every node, the seed included,** on the default join path (`one_line_join = true`): the releases after v0.7.7 also change the BuildKit part of every node's setup script.
  1. Upgrade in place first with `aerolvm upgrade`: v0.7.8, then this release.
  2. **If your `ref` is v0.7.7 or older on the default join path, or the seed runs Firecracker, stop there,** and keep your `ref` until a planned rebuild of the whole cluster. The first apply after the move rebuilds the cluster: each node is tied to the seed (`replace_triggered_by`), so `-target` cannot help. Until then, do not add x86_64 Firecracker nodes on the old `ref`: such a node stays on Firecracker v1.15.1 until the next release, and its stopped sandboxes cannot move to another node. Do not drain or replace such a node before the next release's upgrade: a drain's deadline stops the sandboxes it cannot move, and their state is lost.
  3. **Otherwise,** never run a plain `terraform apply` until you are done. Move `ref`, run `terraform init`, then one Firecracker node at a time: `aerolvm drain <node> --evacuate --timeout 30m` (again until it runs no sandboxes), `aerolvm delete node <node>`, then `terraform plan` and `terraform apply` with the same six targets: the node (`aws_instance.joiner["<node>"]`), its identity object (`aws_s3_object.joiner_identity["<node>"]`), `cloudflare_record.apex`, `cloudflare_record.wildcard`, `cloudflare_record.l4_direct` and `aws_lb_target_group_attachment.api`, each under `module.aerolvm.`. The DNS and load-balancer targets keep traffic off the old machine. Keep the node's own target in the list, or Terraform replaces every Firecracker node at once. A server or mixed node needs a new server token in `node_join_tokens` first. Wait until the node is back before the next one.
  4. **Right after the last node, run a plain `terraform plan`.** With `deploy_obs = true`, it replaces the Prometheus machine. Its Prometheus data is kept; Grafana's and the Pushgateway's data are lost, and each replaced node's metrics are missing until this step. Check that the plan changes only these, and what the new `ref` itself changes. Then apply it.

  The full steps are in [Build it on AWS](https://microvm.aerol.ai/cluster/aws/#move-firecracker-nodes-to-v118).

### v0.7.8: the server without root, Firecracker on AWS Nitro, confidential sandboxes and pod mode

*December 12, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.8)

This release can run the AerolVM server without root. It adds Firecracker VMs on ordinary AWS machines through Nitro, confidential sandboxes whose memory the machine cannot read, and pod mode for Kubernetes clusters that allow no privileged pod. Firecracker sandboxes can no longer start VMs of their own unless you allow it. The release also gets Firecracker servers ready for Firecracker v1.18, which comes in the next release.

> **Firecracker users:** this release gets your servers ready for Firecracker v1.18, which the next release brings to x86_64 servers. Install it on every node before that release. [Firecracker upgrades](https://microvm.aerol.ai/firecracker-upgrades/) has the steps.
>
> **Everyone: read the upgrade notes first.** Some checks and defaults change: external storage flags, WASM workers, the size of new Kubernetes workers, and nested virtualization in Firecracker. **Terraform users:** keep your module's `ref` as it is, or Terraform replaces every node.

- **Run the server without root.** Privilege mode `split` runs `sandboxd` as a normal user with no rights. A small signed root helper, `aerolvm-rootd`, does the root work and checks every request first. Turn it on with `install.sh --privilege-mode split`, with `privilege_mode` in `config/cluster.yml` for Terraform and Ansible, or with the chart value `privilegeMode`. It needs the containerd engine. The default stays `single`. See [Run the server without root](https://microvm.aerol.ai/enterprise/privilege-mode/).
- **Firecracker VMs on ordinary EC2 machines.** The new `firecracker-nitro` runtime runs each sandbox as a Firecracker VM that AWS Nitro keeps apart, instead of KVM. It needs no metal machine and no nested virtualization. It runs on Kubernetes worker pools (`worker.firecracker.backend: nitro`), and the one-click EKS stack can turn it on. It has no snapshots and no pause: a stop keeps the disk, and a start boots the VM again. See [Hardware isolation on EKS](https://microvm.aerol.ai/hardware-isolation-on-eks/).
- **Confidential sandboxes.** A create with `confidential` runs on a Nitro node in confidential mode. The guest checks its image against the digest you named, encrypts its own disk, and proves what it runs before it gets its secrets. Its disk key can live in your own AWS KMS key, and its env can be sealed so that only the guest can open it. The option is in all five SDKs, the CLI and MCP. See [Confidential sandboxes with KMS](https://microvm.aerol.ai/confidential-sandboxes/).
- **Pod mode on Kubernetes.** `install.mode: pod` makes each sandbox a Kubernetes pod of its own, with a RuntimeClass such as gVisor or Kata. No AerolVM pod runs privileged. It works in single and cluster mode, and your SDK code does not change. See [Pod mode](https://microvm.aerol.ai/kubernetes/pod-mode/).
- **Stopped Firecracker sandboxes survive a new Firecracker.** If a server's Firecracker cannot load a sandbox's saved memory, Start now boots the sandbox fresh from its disks. Its files, its ID, its links and its internal IP address stay. Its running programs and `/tmp` do not, as after a reboot.
- **Stops write the sandbox's data to disk first.** A VM that cannot freeze its disk, such as a sandbox made from a template, now writes what it holds in memory for its disks before Firecracker saves it. So a later fresh boot finds the latest files. If that write fails or runs out of time, the stop still goes on.
- **Upgrades get a pre-step.** From the next upgrade on, before an upgrade replaces a node's files, it starts and stops, one at a time, each stopped Firecracker sandbox whose last stop did not write everything to disk. The upgrade to this release has no pre-step yet: older releases cannot run it.

**Before you upgrade:**

- **Firecracker templates.** A sandbox that was created from a template before this upgrade, while the template had no usable snapshot (state `ready_no_snapshot`, or `unhealthy` during a rebuild), keeps the disk setup it started with. Stop and start it, or recreate it, and then recreate that template. Also recreate every template made before v0.4.1. [GHSA-vfwq-qvf5-7q66](https://github.com/aerol-ai/microvm/security/advisories/GHSA-vfwq-qvf5-7q66) has the details.
- **Install this release on every node before the Firecracker v1.18 release.** When you upgrade to that release, `aerolvm upgrade` refuses to skip this one, and so does that release's installer on a node that runs v0.7.0 or later. The installer on an older node, the Ansible playbook and `helm upgrade` do not check.
- **Stopped sandboxes need time in the next upgrade.** On a node with many stopped Firecracker sandboxes made from templates, give the next upgrade a larger `--node-timeout`, or run `sudo sandboxd upgrade prepare` on the node first.
- **Firecracker: nested virtualization is off.** Code in a new Firecracker sandbox on an x86_64 server can no longer start a VM of its own. If yours must, set `SB_FIRECRACKER_NESTED_VIRT=true` on the server and restart it. After the upgrade, each x86_64 server saves its templates again, one at a time, and the warm pool skips a template until its turn. Sandboxes made before the upgrade keep the CPU features they had until you make them again.
- **Firecracker templates made before this release** keep a read-only root and no `/dev/shm`, and keep the agent they were built with. Create a template again to get these changes.
- **Firecracker: a sandbox booted from a local image file stays on its node.** An operator's Firecracker sandbox whose image is a file on the server (`oci-archive:`) is no longer rebuilt on another node when its node fails, as with a raw mount. Starting it again on its own node works as before.
- **External storage: check your mount flags.** A create with a flag or rclone setting that is not on the list now gets a `400`. A sandbox made with one does not start again; create it again without the flag. When the server restarts, a running sandbox keeps a mount whose refused flag is harmless while it runs, and the server unmounts the rest at once. Both are logged, and written to the audit log as `mounts.refused_kept` or `mounts.refused_removed`. See [External storage](https://microvm.aerol.ai/external-storage/).
- **External storage: rclone and the server's cloud login.** rclone settings that use the server's own login (such as `env_auth`) are refused, in both privilege modes. Give each mount its own keys, or set `SB_MOUNTS_ALLOW_NODE_CREDENTIALS=true`.
- **WASM needs nftables on the node.** WASM workers now run without root, behind a host firewall table. A node that cannot install that table refuses WASM creates until it is fixed. `SB_WASM_WORKER_DROP_PRIVS=false` goes back to root workers, outside enterprise mode. WASM sandboxes with S3 or rclone mounts made before the upgrade keep a root worker until you make them again. To roll back to an older release, stop the WASM workers first.
- **Image builds on servers (containerd engine)** now run their steps on the sandbox network. A build that reached the machine's own ports or private addresses now fails. Each server moves over the next time its installer runs.
- **Terraform: keep your module's `ref`.** Moving it from v0.7.7 or older to this release replaces every node, the seed included, on the default join path (`one_line_join = true`), because the node setup script changed. Upgrade in place with `aerolvm upgrade`.
- **Kubernetes: new workers are smaller.** A worker pool that leaves `machine.allocatableMemoryMiB` empty gets new worker pods 4 to 12% smaller on 16 to 128 GiB machines. Running workers keep their size. Move a pool on 4 GiB machines to machines with 8 GiB or more first: from this release such a pool cannot add or replace a worker. To keep about the old size, set `allocatableMemoryMiB` in the values of the upgrade to this release itself. See [When you upgrade to v0.7.8](https://microvm.aerol.ai/kubernetes/node-pools/#when-you-upgrade-to-v078).
- **Kubernetes: apply the new CRDs first** if you set `cluster.operator.upgradeCRDs: false`. An older CRD drops `allocatableMemoryMiB` and the new AerolNode status field `auditExportWaitUntil`.
- **Kubernetes: the egress gateway's connection cap follows its memory.** With the chart's default 128 MiB, it takes 1,024 connections at once, and one sandbox at most 64. Each 64 MiB more in `worker.egress.resources` adds 1,024.
- **Kubernetes worker pools:** a pool's `runtimes` must list `docker`, `runc` or `gvisor`. A list with none of them is refused.
- **Clusters: upgrade servers first,** as before. A create with no runtime keeps working through the rolling upgrade.
- **Clusters: finalize to turn on the new cluster features.** Confidential sandboxes, sealed env, the next signing key and move audit summaries need every node on this release and `aerolvm upgrade finalize` (cluster version 27).
- **Cloud identity: a rotation can answer `409` for a while.** Once the next key is in use (right after the upgrade on a single node; in a cluster, once it is finalized), and after each rotation, `POST /v1/identity/keys/rotate` answers `409` until the next key has been listed for the lead time (15 minutes by default). The answer says when to try again. If you host a copy of the public keys, copy it more often than the lead time. See [Cloud identity](https://microvm.aerol.ai/sandbox-cloud-identity/#if-you-host-the-issuer-documents-yourself).
- **Failed starts show `stopped`.** Code that waits for a Firecracker or WASM sandbox's `error` state should read `last_error` on a `stopped` sandbox instead.
- **V8 isolates:** `exec` on a stopped isolate answers `409`. Start it first. An idle isolate that an older release showed as `stopped` starts on its next request or `exec`.
- **V8 isolates: a new check at start.** `sandboxd` refuses to start with `SB_ISOLATE_JAIL_PIDS_MAX` above 4194304, the most Linux takes.
- **AerolVM SDKs.** `runtimes.list()`, the `confidential` option, sealed env, `confidentialInfo()` and the new audit coverage fields are in the SDKs from 0.8.6.

### v0.7.7: one-click EKS, enterprise mode on Kubernetes, and cluster nodes with only the access their role needs

*November 19, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.7)

This release gives each cluster node only the access its role needs, and gets AerolVM on Kubernetes ready for a locked-down install: a one-click EKS stack, enterprise mode on Kubernetes, API tokens on every node, and image-pull and SLO alerts tested on EKS.

> **Read the upgrade notes before you upgrade a cluster.** Upgrade servers first. After the upgrade finalizes, servers take over token signing, and you can't roll back to an older release after that.

- **One-click EKS.** A Launch Stack button builds a new EKS cluster with AerolVM installed and checked, in about 25 minutes. Deleting the stack removes everything. See [One-click EKS](https://microvm.aerol.ai/kubernetes/eks/).
- **Cluster nodes get only what their role needs.** A worker's or gateway's node certificate now reaches only the calls nodes make to each other, plus a short list of reads. A change a node proposes to the cluster is tied to that node. After the upgrade finalizes, only servers sign sandbox tokens and cloud-identity tokens and make platform-volume records. Workers and gateways check tokens with public keys.
- **Enterprise mode starts on Kubernetes.** `enterprise.enabled` now works on every server, gateway and worker. The admin token works only on a loopback listener inside each pod, audit records go to an S3 Object Lock witness and an off-node export, and the operator uses an API token of its own. The bank preset turns it on.
- **API tokens on every Kubernetes node.** API tokens, their maximum lifetime, the SSO identity file and enterprise mode are now chart settings that reach servers, gateways and workers. Cluster monitoring scrapes with a read-only token you name.
- **Image digests are enforced.** A create that names an image digest now downloads exactly that image, and fails if the registry sends anything else. A tag pattern in the create policy no longer approves an image named by digest.
- **Short-lived registry problems answer 503.** When an image pull hits a rate limit, a timeout, a registry 5xx or a refused connection, the create now answers `503` with `Retry-After`, so clients retry. A missing tag, refused credentials or a wrong platform still answer `400`.
- **The image-pull and SLO alerts work on Kubernetes.** containerd now reports image pulls, servers and gateways no longer hide a full worker tier, and the route-lag alert clears once a gateway catches up. All 7 alerts were tested on kind and on EKS. The steps to clear them are in `setup/runbooks/image-pull-storm.md` and `setup/runbooks/slo-breach.md`.

**Before you upgrade:**

- **Upgrade servers first, then every gateway and worker.** Until every node runs v0.7.7, some calls through an older node answer `403`. Send those to a server.
- **No rollback after the signing switch.** Two minutes after the upgrade finalizes, servers sign every new token, and an older release can't check them. Fix forward. Tokens made before the switch work until they expire (at most `SB_SANDBOX_TOKEN_MAX_TTL`, 24 h by default). To end them at once, run `aerolvm upgrade signing end-old-tokens`. Clusters whose node certificates name no role (made with `cluster-sign-node.sh`) keep the old signing.
- **Helm: move `worker.extraEnv.SB_IDENTITY_ISSUER_URL` to `cloudIdentity.issuerURL`.** In cluster mode, `helm upgrade` refuses to render with the old setting.
- **Servers need the `SB_PLATFORM_VOLUMES_*` settings.** Only servers make platform-volume records now, so give servers the same `SB_PLATFORM_VOLUMES_*` settings as workers. The chart passes them on from `worker.extraEnv`.
- **Helm: cluster monitoring needs a scrape token.** A cluster install with `monitoring.enabled` and no `monitoring.scrapeToken.existingSecret` now fails `helm upgrade`, and the message gives the steps. It scraped nothing before.
- **The edge no longer exposes port 80.** Point clients and health checks at HTTPS on 443.
- **Retry a `503` from create.** A client that treated every failed create as final should retry a `503` after its `Retry-After`.
- **Sandboxes with host-only settings stay on their node.** A sandbox with a raw mount, a WASM module from a host path or a `file://` bundle, and `failover.policy = "recreate"`, now waits for its node to come back instead of being rebuilt on another node. Platform volumes still move with the sandbox.
- **Enterprise mode on Kubernetes: turn it on in an upgrade of its own,** after the version upgrade, then replace the pods (gateways one at a time). The admin token then works only on `127.0.0.1:21219` inside each pod, so sign in as admin through `kubectl port-forward`.
- **New chart settings reach only new pods.** After you change API token or enterprise settings, replace the running pods (gateways one at a time).
- **Single nodes:** nothing else to do.

### v0.7.6: a code interpreter, and a full toolbox for WASM sandboxes

*November 16, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.6)

This release adds a code interpreter: code runs in a program that stays open inside the sandbox, so a variable set in one run is still there in the next. It works from the Daytona SDK and E2B's Code Interpreter SDK, on container, Firecracker and WebAssembly (WASM) sandboxes. WASM sandboxes also get streamed commands, Daytona sessions and more than one open port.

- **A code interpreter.** Make a context, run code in it, and its variables stay for the next run. Container and Firecracker sandboxes run Python, JavaScript, TypeScript, Bash, R and Java, as long as the image has the language's program (`python3`, `node`, `bash`, `Rscript` or `java`). WASM sandboxes run Python. Runs stream their output, show errors, and stop on a timeout or when you interrupt them. V8-isolate sandboxes answer 501. See the new [Code interpreter](https://microvm.aerol.ai/code-interpreter/) page.
- **E2B's current SDKs work.** E2B SDKs from 2.51 could not create a sandbox at all (HTTP 405). They now can, E2B's Code Interpreter SDK runs code, and the `code-interpreter-v1` template starts a `python:3.12-slim` sandbox.
- **WASM sandboxes catch up.** Streamed commands (`execStream`), Daytona command sessions and entrypoint logs, Daytona's `codeRun`, and one listener for each exposed port now work on WASM sandboxes. Every run happens inside the sandbox's own engine, never as a program on the server.
- **WASM file calls stay in their folders.** A file call from WASM code can no longer follow a link out of its shared folder, and a read-only mount stays read-only.
- **Debug commands no longer open the firewall on containerd.** A command run inside a sandbox from the node (for example `ctr task exec`) made AerolVM think the sandbox had stopped, so it removed the sandbox's firewall rules while the sandbox kept running. A sandbox set to block outbound traffic could then send data out. Now only the sandbox's own process ending counts as a stop.
- **Network caps count from the first byte.** A sandbox's send and receive caps missed its traffic until the server's first reading, up to 10 seconds after each start or restart. That traffic is now counted.

**Before you upgrade:**

- **AerolVM SDKs.** The published AerolVM SDKs (0.8.3) don't have the code interpreter calls yet. Use the Daytona or E2B SDK for it for now. SDK 0.8.3 keeps working with this release.
- **Firecracker templates built before v0.7.6** keep the agent they were built with, which has no code interpreter. Rebuild a template to use it there. On other runtimes, restart a sandbox that predates the upgrade to give it the current agent.
- **Install the language in the image.** The code interpreter starts the language's own program in the sandbox. Without it, a run fails with "interpreter not found in the sandbox".
- **WASM: 4 runs per sandbox by default, was 8.** Each run can use the sandbox's whole memory limit. Raise it with `SB_WASM_MAX_STREAMS_PER_SANDBOX` (at most 32).
- **WASM: links that leave a folder are refused.** A link with an absolute target or a `..` in it now fails with a permission error inside WASM shared folders. WASM workers that keep running across the upgrade get this when they next restart.
- **E2B traffic token.** If you used the traffic token for anything other than the code interpreter, use the sandbox's access token instead.
- **Daytona sizes are whole numbers.** A sandbox with 512 MB shows 1 GB of memory, and half a CPU shows as 1, in every answer.
- **Plain VM clusters and single nodes:** nothing else to do.

### v0.7.5: v0.7.4 with a signed Helm chart

*November 14, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.5)

This release is v0.7.4 with a signed Helm chart. v0.7.4's chart was published, but the release's signing step failed, so it carries no signature. The AerolVM server, images and SDKs are the same as in v0.7.4: everything in [v0.7.4's notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.4) applies.

- **The Helm chart is signed and attested.** Install it with `helm install aerolvm oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.5`, and check it with `cosign verify` and `gh attestation verify` as `RELEASE-VERIFICATION.md` shows.
- **Everything from v0.7.4.** The Kubernetes agent-sandbox API, the chart in a registry, WASM, V8-isolate and Firecracker sandboxes on Kubernetes workers, sandboxes that move with their memory, and the fixes from the Kubernetes review.

**Before you upgrade:**

- **From v0.7.4:** `helm upgrade aerolvm oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.5`. Nothing else changes.
- **From v0.7.3 or older:** read v0.7.4's upgrade notes first. They apply to this release too.

### v0.7.4: the Helm chart in a registry, the Kubernetes agent-sandbox API, and the review fixes

*November 14, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.4)

This release makes AerolVM on Kubernetes ready to install from a registry, adds the Kubernetes agent-sandbox API, and fixes everything an independent review of the Kubernetes stack found. The Helm chart is now published with each release, so an install no longer needs a copy of this repository.

- **Install the chart from a registry.** Each release now publishes the Helm chart to `oci://ghcr.io/aerol-ai/charts/aerolvm`: `helm install aerolvm oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.4`. The chart runs its own release's images. Before, a cloned v0.7.3 chart ran v0.7.1 images.
- **`helm upgrade` updates AerolVM's CRDs.** Helm never updates a chart's CRDs on its own, so new fields were silently dropped. A short Job now updates AerolVM's two CRDs before each upgrade. It may change only those two.
- **The Kubernetes agent-sandbox API.** With `cluster.agentSandboxAPI` on (it needs cert-manager), `kubectl` and agent-sandbox clients can manage AerolVM sandboxes as `Sandbox`, `SandboxTemplate`, `SandboxWarmPool` and `SandboxClaim` objects, following agent-sandbox v1.0.11 (the docs list which fields are supported and which are refused). Every write goes through AerolVM's own API, with the same permissions, quotas and audit as an SDK call. Warm pools keep sandboxes ready, so a claim can skip the cold start.
- **More runtimes on Kubernetes workers.** WASM, V8-isolate and Firecracker sandboxes now run in worker pods (`worker.wasm.enabled`, `worker.isolate.enabled`, `worker.firecracker.enabled`; Firecracker needs machines with KVM). They keep running while the worker's `agent` container restarts or is upgraded.
- **Sandboxes move with their memory when a machine is replaced.** When a worker is drained, a running gVisor or Firecracker sandbox without the `recreate` failover policy moves to another worker and resumes there with the same ID, link and files. Its programs keep running; open network connections drop. Before, it was stopped. Turn gVisor moves off with `worker.gvisor.checkpointMoves: false`.
- **Use your own certificate authority.** With `cluster.externalCA.issuerRef`, each node gets its certificate from your cert-manager issuer, and the CA key never enters the cluster.
- **Many cells.** Several cells can share one key (`cluster.federation`). A request that reaches the wrong cell is answered with 421 and the right cell's address.
- **Fixes from the Kubernetes review.** An independent review found ways a sandbox could run in two places at once, be lost in a move, or wait far too long for a new node after a zone failed. All of them are fixed. Worker pods are now held until their sandboxes have moved, including during `kubectl drain`.

**Before you upgrade:**

- **Use v0.7.5 for a signed chart.** v0.7.4's Helm chart is published but not signed: the release's signing step failed. v0.7.5 is the same code with a signed and attested chart. The images and release files of v0.7.4 are signed as usual.
- **Install from the registry.** Use `helm upgrade aerolvm oci://ghcr.io/aerol-ai/charts/aerolvm --version 0.7.4` with your existing release name. The chart's version is the release number without the `v`.
- **New sandbox IDs look different.** They keep the same shape (`sb-` and 16 hex digits), but the first byte no longer shows the cell in plain hex. Code that treats IDs as opaque strings is not affected.
- **Draining a worker now waits.** Worker pods have a PodDisruptionBudget that allows no eviction, so `kubectl drain`, EKS managed node group updates and Karpenter wait until the operator has moved the sandboxes. To remove a pod by hand anyway, annotate it `aerolvm.io/force-delete=true`.
- **Recreate-policy WASM and V8 sandboxes on Kubernetes.** On a Kubernetes worker, creating one with `failover.policy=recreate` is refused with 400, because they cannot be frozen when their lease runs out.
- **Named pipes.** Downloading a named pipe used to stream what was written into it. It is now refused with 409, as in agent-sandbox v1.0.11.
- **Raft log disk and rollback.** A server that uses a separate Raft log disk cannot be rolled back to a release older than v0.7.4: the older release refuses to start rather than open an empty log.
- **SDKs.** SDK 0.8.3, published with this release, follows a cell's 421 answer to the right cell. An older SDK gets the 421 as an error, so update the SDKs before you add a second cell.
- **Plain VM clusters and single nodes:** nothing to do.

### v0.7.3: Kubernetes upgrades work, and every worker takes gVisor sandboxes

*November 12, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.3)

This release fixes upgrades on Kubernetes, and a bug that could make one worker refuse every gVisor sandbox. In v0.7.2, the operator could not start any upgrade: changing the version did nothing but log a refusal. Now it upgrades the cluster node by node, as v0.7.2 promised.

- **Kubernetes upgrades work.** Change `cluster.version` (or `spec.version` on the `AerolCluster`) and the operator upgrades the servers one at a time, then the gateways, then the workers in batches, swapping each node's AerolVM server in place. Sandboxes keep running. In v0.7.2 the leader refused every such upgrade with "files has no sandboxd for linux/<arch>", because it asked for release files that an image upgrade does not use.
- **A refused upgrade says so.** When an upgrade cannot start, the `AerolCluster` gets a Warning event, `UpgradeNotStarted`, with the reason. Before, `kubectl describe` showed only "upgrading" while nothing moved.
- **No more workers that refuse every gVisor sandbox.** Depending on timing when a worker started, every gVisor create on it could fail with "sandbox came up at <address>, not at its prepaid address", until the worker restarted. This hit Kubernetes worker pods. The cause was a thread of the AerolVM server left inside one sandbox's network; it now always goes back, and the address check no longer trusts the wrong source.
- **No FailedMount warnings on gateway and worker pods.** Their join token volume is optional now, as a server's already was. A pod that has joined never needs the token again, and one that kubelet sets up again, for example after a machine restart, no longer needs the deleted token to start.
- **A failover keeps the sandbox's create time.** A sandbox recreated on a new node after its node died keeps its first `created_at`.
- **Keep-alives cost the cluster far less.** E2B clients that extend a failover sandbox's timeout every few seconds used to cost one cluster write per call. Now it is about one per minute per sandbox. After a failover, the sandbox stops at most a minute before the time the last keep-alive asked for, never later.
- **A Pending node says why.** An `AerolNode` that waits for a machine shows the Kubernetes scheduler's reason, such as "Insufficient cpu".

**Before you upgrade:**

- **From v0.7.2 on Kubernetes in cluster mode,** the v0.7.2 servers still refuse the operator's upgrade, so move the three servers first:
  1. `helm upgrade` to the v0.7.3 chart as usual. The `AerolCluster` then shows the `UpgradeNotStarted` warning.
  2. Find the Raft leader with `aerolvm cluster-info`.
  3. Move each server's `AerolNode` (`<cluster>-server-0`, `-1` and `-2`), the leader last, and wait until each one shows v0.7.3 in `kubectl get aerolnodes` before the next. For a cluster named `aerolvm` in `aerolvm-system`: `kubectl -n aerolvm-system annotate aerolnode aerolvm-server-1 aerolvm.io/agent-version=v0.7.3`.
  4. Once the leader runs v0.7.3, the operator upgrades the gateways and workers by itself.

  Tested on kind from the published v0.7.2: every node reached the new version and every running sandbox kept its session.
- **System machines need 4 CPUs.** On Kubernetes, give each zone a machine with 4 or more CPUs for a server, a gateway and an operator replica. With 2 CPUs a server can stay Pending.
- **Plain VM clusters and single nodes:** nothing to do.

### v0.7.2: AerolVM clusters on Kubernetes

*November 12, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.2)

AerolVM can now run as a full cluster on Kubernetes: three servers across three zones, gateways, and worker pools that grow and shrink, all managed by the new AerolVM operator. This release also makes failover smarter on every cluster.

- **Cluster mode on Kubernetes.** `helm install` with `mode: cluster` starts the AerolVM operator. It makes the servers, gateways and workers from an `AerolCluster`, replaces a worker whose machine is gone, and upgrades the cluster node by node when you change `spec.version`, with pause and rollback. See "Kubernetes cluster mode" in the docs.
- **A planned restart is not a death.** A node that stops cleanly (a service restart, an upgrade, a pod restart) tells the cluster first. The cluster waits up to two minutes for it before moving its sandboxes, and a leading server hands the lead over before it stops. A crash still gets the usual 30 seconds.
- **Zones.** New sandboxes spread across zones by free room, failover avoids the zone that just failed, and secret backups go to other zones than the owner's.
- **Faster failover for a machine that is gone.** When the operator sees a worker's machine leave, the leader can start that worker's failover at its ownership lease limit (about 16 seconds) instead of after the grace, when it can prove the worker's sandboxes are frozen by then.
- **Decommission a worker safely.** `aerolvm drain --evacuate` moves recreate-policy sandboxes off a worker before it goes, and tells the owners of the others.
- **Per-team usage.** Each worker exports CPU and memory counters per owner (used and reserved) on `/v1/metrics`, with a dashboard for splitting the cost.
- **Sandboxes stay off the cluster network.** On Kubernetes the operator keeps sandboxes away from the API server and the cluster's pod and Service ranges, and NetworkPolicies wall in the workers, servers, gateways and operator.
- **Proof for audits.** `aerolvm k8s verify` checks every promise of a running install (privilege, Pod Security, network walls, the IMDS hop limit, egress, signatures), and the chart ships an evidence pack, alerts, runbooks and dashboards.
- **Day-2 tools in a pod.** `sandboxd backup`, `restore` and `recover-quorum` work in a Kubernetes server pod held in maintenance mode.

**Before you upgrade:**

- **Plain VM clusters:** a planned stop of a node now waits up to two minutes (`SB_CLUSTER_RESTART_WINDOW`) before its sandboxes fail over. A crash is unchanged.
- **Zone rules are on by default.** A cluster whose nodes have no zone, or all the same one, places sandboxes as before.
- **Upgrade servers first.** Operator-driven upgrade steps and the new rollout record need every Raft server on this version; until then an operator-driven node is upgraded by hand, as before.
- **Not built yet:** node certificates from your own CA through cert-manager (`security.externalCA` is refused with a reason).

### v0.7.1: AerolVM on Kubernetes

*November 11, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.1)

Run AerolVM on Kubernetes. A Helm chart installs one worker pod that holds the server and every sandbox, with signed images, HTTPS sandbox links through cert-manager, and a command that checks the install against its security rules.

> **New sandbox IDs carry a cell number.** IDs made by v0.7.1 start with the node's cell (`SB_CELL_ID`, default 1). Old IDs keep working. Read "Upgrade notes" at the end.

- **A Helm chart for Kubernetes.** `charts/aerolvm` installs AerolVM in `single` mode: one worker pod with a `runtime` container (containerd and every sandbox), an `agent` container (the server) and an `egress` container (the hostname filter). A chart upgrade never restarts the pod, and changing the agent's image restarts only the agent: sandboxes keep running. `make k8s-dev` runs it on kind from a checkout. (#1157)
- **Signed images.** The release now publishes `aerolvm`, `aerolvm-runtime` and `aerolvm-edge` to ghcr.io for amd64 and arm64, signed with cosign by the release workflow, with an SBOM and build provenance. `RELEASE-VERIFICATION.md` shows how to check them. (#1156)
- **`aerolvm k8s verify` checks an install.** It checks that the images are signed, that no pod mounts a folder from the node or holds a Kubernetes API credential or a DNS provider token, and that a runc and a gVisor sandbox cannot reach the worker pod's ports or the Kubernetes API. It exits 1 if any check fails. (#1158, #1161)
- **HTTPS sandbox links on Kubernetes.** With `edge.enabled`, an edge container serves the API and every sandbox port over HTTPS, with a certificate from cert-manager. A renewed certificate is used without a restart. (#1159, #1161)
- **Sandboxes stay inside the pod's limits.** The runtime container caps the sandboxes' memory below the pod's limit, keeps a reserve for the server, and makes each sandbox the kernel's whole choice when memory runs out: one sandbox stops, the server and other sandboxes keep running. Tested with 1,000 gVisor sandboxes on one machine. (#1146, #1154)
- **`GET /ready`.** It answers 503 while a cluster node is cut off from the control plane, so a load balancer or Kubernetes stops sending it traffic. `/health` is unchanged. (#1148)
- **Disk limits on the containerd engine.** New sandboxes are refused when the sandbox disk is nearly full (`SB_DISK_FLOOR_RATIO`), and `diskGB` can be enforced as an XFS project quota per sandbox (`SB_CONTAINERD_DISK_QUOTA`). (#1150, #1151)

**Before you upgrade:**

- **Sandbox IDs.** New IDs start with the cell number in their first two hex digits (`SB_CELL_ID`, 1 to 255, default 1). Code that parses IDs only as opaque strings is unaffected. Every node of one cluster must use the same cell.
- **Nothing changes until you turn it on.** Every new setting above is off by default except `/ready`, which is a new route.

### v0.7.0: Run clusters like Kubernetes: one-line joins, kubectl-style commands and rolling upgrades

*November 10, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.7.0)

Run an AerolVM cluster the way you run Kubernetes. Start it with one command. Add each machine with one pasted line. Manage and upgrade it from your computer with `aerolvm`.

> **Upgrading a cluster from v0.6.x?** The first upgrade into v0.7.0 uses the installer, one node at a time. Read "Upgrade notes" at the end first.

- **Start a cluster with one command, and add a machine with one line.** `sandboxd init` on the first machine starts the cluster. `aerolvm join-command` prints one line. Paste it on a new machine, and it joins as a worker, server, ingress or mixed node. Each line holds a join token that works for one machine and lasts 2 hours by default. Your Cloudflare token is never in the line. (#1059, #1064, #1100, #1104)
- **Manage the cluster with kubectl-style commands.** `aerolvm get nodes`, `describe node`, `top nodes`, `cordon`, `uncordon`, `drain` and `delete node`. `get` and `describe` work for sandboxes, snapshots and tokens too, with `-o json` or `-o yaml`, and `-l` filters by label. Saved contexts let one `aerolvm` talk to several clusters. (#1056, #1065)
- **Upgrade the whole cluster with `aerolvm upgrade`.** `plan` shows what will happen. `apply` upgrades one node at a time: server nodes first, then ingress nodes, then workers. If a node's new version does not come up healthy, the node goes back to its old version by itself. The upgrade then stops. You can pause, stop and roll back. `--hold` keeps the choice to roll back until you run `finalize`. `aerolvm release pull` makes one file for sites with no internet. (#1058, #1062, #1063)
- **WebAssembly and V8 isolate sandboxes now survive a `sandboxd` restart and an upgrade.** Containers and Firecracker VMs already did. (#1071)
- **Custom domains get HTTPS certificates again.** On Caddy 2.10 and later, a custom domain got no certificate. Caddy refused the setting with "on-demand TLS cannot be enabled without a permission module". Fixed. (#1107, #1109)
- **Fewer known vulnerabilities in what runs on your nodes.** On containerd-engine nodes, BuildKit moves from v0.17.2 to v0.34.2 and the CNI plugins from v1.5.1 to v1.9.1. govulncheck counted 92 known vulnerabilities in the old buildkitd and finds 6 in the new one, which no BuildKit release fixes yet. Re-running the installer upgrades nodes that already have them. `sandboxd`, `toolboxd`, `aerolvm` and the release Caddy now scan clean: golang.org/x/crypto moves to the first commit without the unsafe `openpgp` package (GO-2026-5932). (#632, #1125)
- **A cluster guide anyone can follow.** The docs have eleven short pages under "Cluster". They cover how a cluster works, building one (also on AWS), adding and removing nodes, upgrades, backups, security and fixing problems. A cheat sheet lists every command. (#1105)

**Before you upgrade:**

- **The first upgrade into v0.7.0 uses the installer.** Releases before v0.7.0 do not have `aerolvm upgrade`. On each node, one at a time, run `curl -fsSL https://aerolvm.aerol.ai | sudo bash`: server nodes first, then ingress nodes, then workers. Wait until `aerolvm get nodes` shows the node `Ready` before you go to the next one. The installer keeps the node's settings and admin token. After that, use `aerolvm upgrade`.
- **Old and new server nodes can run side by side.** Upgrades, join tokens and node delete turn on only when every server node runs v0.7.0. Until then, those commands answer with an error that says so.
- **WebAssembly and isolate sandboxes restart once** during this first upgrade. A WebAssembly sandbox keeps its files. An isolate starts fresh on its next request. To avoid that, drain the node first.
- **Clusters built with `cluster-init.sh`:** to use join commands, run `sudo sandboxd adopt` once on the first server node. Then run it on every other server node. Worker and ingress nodes need nothing.
- **Terraform clusters built from a checkout:** run `scripts/terraform.sh init` once (the folder moved to `Terraform/root`), then `scripts/terraform.sh plan`. The plan moves resources and replaces no node: on the old join path, every node's user data is exactly what v0.6.13 made. `root/` keeps `one_line_join = false`, because changing it replaces every node. If you move to the module by URL, set `one_line_join = false` there too. (#1125)
- **BuildKit and the CNI plugins are upgraded when you re-run the installer** on a containerd-engine node. The installer restarts `buildkit.service`, so an image build running at that moment fails and must be started again. A `buildkitd` you installed somewhere else yourself is left alone. On the old Terraform join path, a node added after this release still starts with BuildKit v0.17.2 until the installer runs on it.
- **The Ansible update playbooks are gone** (`update-sandboxd.yml`, `update-toolboxd.yml`). Use `aerolvm upgrade`.
- **The owner cache is now on.** To turn it off, set `SB_CLUSTER_OWNER_CACHE=false`.
- **Add the new alert** `SandboxdRaftPipelineStall` from `setup/prometheus/sandboxd-alerts.yml` to your Prometheus.

## 0.6 release line

### v0.6.13: Cluster writes that never hang, creates right after a leader change, and a mirror fallback for Terraform nodes

*November 9, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.13)

- **Cluster API calls no longer hang when a server stops in the middle of a write.** When a leader's sandboxd stopped, restarted or was upgraded while writes were in flight, a write it had already committed could wait for an answer forever. Now it answers "not the leader, retry" within about 2 seconds, and SDKs retry it on the new leader. (#1091)
- **Creates keep working right after a leader change.** A newly elected leader used to refuse creates with a retryable 503 ("worker has no fresh capacity heartbeat") for up to about 20 seconds, while its own view of the workers filled. Now it asks the worker for its capacity directly and decides. (#1092)
- **Terraform-built nodes can fall back to the download mirror.** Set the new Terraform variable `download_mirror` and every file the node setup downloads (the install and cluster scripts, the CNI plugins, BuildKit and Firecracker) falls back to the public mirror when GitHub fails. The CNI plugins and BuildKit are checked against pinned SHA-256 values. Off by default. (#1093)

**Before you upgrade:**

- **No Raft state machine change.** Servers can be upgraded one at a time, and old and new servers can run side by side.
- **`download_mirror` is off by default,** and leaving it unset changes nothing for an existing cluster: its node setup scripts render exactly as before. Setting it changes every node's `user_data`, so the next `terraform apply` replaces each node once. Plan it like any node replacement.
- **Contributors with a test stack kept up with `--keep`:** the harness now turns `download_mirror` on, so that stack's nodes are replaced once on its next `run.sh` apply. Set `AEROL_DOWNLOAD_MIRROR=off` to avoid it.

### v0.6.12: Safer cluster failover, sandbox lifecycle controls, and a download mirror

*November 8, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.12)

> **Upgrade every server in one window.** Some cluster fixes change how servers apply the Raft log. An old and a new server can disagree on rare edge cases while both run. See "Upgrade notes".

- **Cluster mode is safer when nodes fail or get cut off.** A worker that loses touch with the servers pauses its sandboxes before the leader moves them, so a sandbox never runs twice. A sandbox deleted while its node was away does not come back. Every public address of a paused sandbox answers at once instead of hanging. (#1032, #1050)
- **Sandboxes manage their own lifetime.** A sandbox can restart after a crash, delete itself when its program ends or at a set time, and says why it stopped. (#924)
- **More Daytona and E2B SDK calls work.** Daytona terminals, folder watching on gVisor and Firecracker, file copy as tar, ranged downloads, and commands given as a list. (#924)
- **New access controls.** Signed per-sandbox tokens you can hand to a browser, ports shared behind a token, a cloud identity for each sandbox, per-team quotas, and placement rules by zone and node label. (#924)
- **Sandbox routing without per-sandbox Caddy writes is on by default** on nodes with Caddy and a domain (`SB_INGRESS_PROXY_ROUTING`). Public sandboxes and exposed ports no longer need a Caddy route each, so they no longer wait on a Caddy reload, and a reload no longer drops the first request. (#1046)
- **Installs keep working when GitHub downloads fail.** `install.sh` tries GitHub, then a public mirror on S3, then the vendor's own site. (#1051, #1052)

**Before you upgrade:**

- **Upgrade every server in one window.** The new FSM rule for deleted sandboxes waits until every server runs it. Three other changes do not wait, so mixed servers can disagree on rare edge cases.
- **`destroy_at` in a lifecycle update** is refused until every node runs this release.
- **Routing default.** `SB_INGRESS_PROXY_ROUTING` is on by default where it applies. It is on for new installs with a domain. It is also on for nodes upgraded without re-running `install.sh` whose env file has no routing line (installs older than v0.6.0). Installs from v0.6.0 on keep the value their env file names. To stay on per-sandbox Caddy routes, set `SB_INGRESS_PROXY_ROUTING=false` or pass `install.sh --no-ingress-proxy-routing`.
- **Terraform:** `default_ingress_proxy_routing` now defaults to `null`, which follows the installer (on for a domain install). `null` leaves user data unchanged, so no node is replaced. Setting it to `true` or `false` changes user data once, which replaces each node once. `false` passes `--no-ingress-proxy-routing`, which `install.sh` first knows in v0.6.12; an older `install.sh` stops on it ("Unknown argument"). So with `false`, use an install script from v0.6.12 or later (the default `install_script_url` follows the latest release).
- **Downgrade:** going back to an older release restarts a sandbox that took a warm-pool container with env without its env.
- **Containerd warm pool:** still off by default. Its settings are now in every cluster deploy file, off.
- **SDK features** need SDK 0.8.2 or later.

### v0.6.11: Firecracker from install.sh, snapshots, and VMs that survive a restart

*November 4, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.11)

This release is about Firecracker. `install.sh --with-firecracker` sets a server up for Firecracker sandboxes, the way `--with-gvisor` does for gVisor. Firecracker sandboxes can now be snapshotted like Docker ones: you take a snapshot from a stopped or a running sandbox, it is pushed to the cluster registry, and any server can start a Firecracker VM or a container from it. Running Firecracker sandboxes keep running when sandboxd restarts or is upgraded. And Stop and Start work on every server and copy only a sandbox's data.

> **This v0.6.11 replaces the first v0.6.11 build, published on 2026-11-03 and withdrawn.** Servers that installed v0.6.11 before 2026-11-04 should run `install.sh` again: each run downloads the binaries again, and running Firecracker sandboxes keep running through it.

- **`install.sh --with-firecracker`.** The installer checks that the server has `/dev/kvm` before it installs anything, then installs Firecracker and its jailer v1.15.1 and guest kernel 5.10.245. Every download is checked against a SHA-256 written into the script. Virtual machines run as a new `sandboxd-jailer` system user.
- **Snapshots of Firecracker sandboxes.** A snapshot call on a Firecracker sandbox used to answer "not implemented". Now it saves every file in the sandbox as an image. The image is pushed to the cluster registry like a Docker snapshot, and any server can start it, as a Firecracker VM or as a container.
- **Snapshots of running sandboxes.** A running Firecracker sandbox keeps running while it is saved. Only writes to its disk wait, while the disk is copied: 89 ms for a sandbox with 64 MB of data on an AWS `m5zn.metal`. Programs, reads and the network carry on. To get an error instead of any pause, send `allow_pause: false`. The SDKs get it as the `allowPause` option in their next release.
- **Restarting or upgrading sandboxd keeps Firecracker sandboxes running.** Before, a restart stopped every running VM, and the new sandboxd then deleted their sandboxes. Now the VMs run outside sandboxd's service, and sandboxd takes them back over when it starts. With 9 VMs running, sandboxd answered 0.6 s after a restart.
- **Stop and Start work on every server and keep disks small.** Start no longer fails on servers that run the jailer. Stop and Start copy only a sandbox's data, so a stopped sandbox takes about as much disk as it holds, not its full disk size.

**Before you upgrade:**

- **Upgrade with `install.sh` or the Ansible update playbook.** They move running Firecracker VMs out of sandboxd's service before restarting it, so the VMs keep running. Replacing the binary and restarting sandboxd by hand stops VMs started by an earlier release. A VM that an earlier release took from the warm pool cannot be matched to its sandbox, so it stops with the upgrade.
- **Firecracker sandboxes created on an earlier release, including the first v0.6.11 build, cannot be snapshotted.** Start restores a VM's memory, so such a sandbox keeps its old agent, which cannot freeze the disk. The snapshot call answers 409, saying the sandbox "was created by an older release". Create a new sandbox to take snapshots.
- **Deleting a snapshot deletes its registry copy.** Once the copy is gone, other servers can no longer start that snapshot.
- **Stopping or restarting sandboxd no longer stops Firecracker VMs.** Stop their sandboxes to stop them. `uninstall.sh` stops all of them.
- **Saved copies made by earlier releases stay full-size** until the sandbox's next Stop rewrites them.
- **Pass `--with-firecracker` on every later run of the installer.** Each run rewrites `/etc/sandboxd/sandboxd.env`, so a run without it turns Firecracker off.
- **Terraform and Ansible servers are unchanged.** They install Firecracker their own way and run the jailer as uid 1000.

### v0.6.10: Key custody enforced, and safe create retries

*November 2, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.10)

This release finishes the work v0.6.9 started. Enterprise servers that use your own key store now refuse to run with a plain server key. A create retried while the first attempt is still running gets the same sandbox. The last two plain hashes over request bodies that can hold secrets are now keyed with the server key. The SDKs, published as 0.8.0 alongside this release, send a retry-safe key on every create and expose the server's error code.

> **Enterprise servers with a key store must wrap the server key before they upgrade.** With `SB_ENTERPRISE_MODE=true` and `SB_SECRET_PROVIDER` set to `vault`, `pkcs11` or `awskms`, v0.6.10 refuses to start while `SB_CREDENTIAL_KEY_CUSTODY` is still `file`. v0.6.9 warned about this at start and with the `SandboxdServerKeyPlaintext` alert. Wrap the key on v0.6.9 first (see the upgrade notes).

- **A key store means a wrapped server key.** An enterprise server with a customer key store will not start while its server key is a plain file. `sandboxd key` still runs on such a server, so `sandboxd key wrap` is always available to fix it.
- **Retrying a create is safe, even while the first attempt runs.** A v1 or Daytona create retried with the same `Idempotency-Key` and the same request now waits for the create already running and returns its sandbox. Before, the retry started a second create of the same sandbox, and when that failed it could take away the first create's capacity reservation and mounts.
- **The SDKs send a key on every create.** Each SDK generates an `Idempotency-Key` once per create call and sends the same key on its own automatic retries, so a create retried after a timeout or a dropped connection no longer makes a second sandbox. Pass your own key to make your own retries of the whole call safe too.
- **Every SDK exposes the server's error code.** TypeScript, Python, Go, Rust and Java errors carry the HTTP status, the server's `code` (such as `idempotency_key_reused` or `overloaded`) and the `Retry-After` wait.
- **No plain hashes over secret-bearing bodies are left.** The Runloop devbox ID and the exec audit record's digest are now HMACs under a key derived from the server key, like the E2B fingerprint in v0.6.9. A guessed env value can no longer be checked offline against either.

**Before you upgrade:**

- **Enterprise servers with a key store: wrap first.** On v0.6.9, run `sandboxd key wrap` on one server, copy `credential_encryption.key.wrapped` to every server, set `SB_CREDENTIAL_KEY_CUSTODY=wrapped`, remove `SB_CREDENTIAL_ENCRYPTION_KEY` from the env files, run `sandboxd key verify`, delete the old key file, and restart one server at a time. Then upgrade. A server upgraded first refuses to start, and `sandboxd key wrap` still works on it. Terraform users set `key_custody = "wrapped"`. Servers without enterprise mode, or without a key store, are unaffected.
- **New answers on create.**

  | Status | Code | `Retry-After` | When |
  |---|---|---|---|
  | 503 | `create_in_progress` | 5 | A keyed retry waited the whole create timeout for the create it repeats. Nothing was changed. |
  | 503 | none | 1 | In a cluster, a keyed retry whose create settled while the retry was being routed, or whose reservation is gone. Was a `409` in one case. |

- **Exec audit digests change format.** Anything that reads the `digest` field of exec audit records, such as a SIEM rule, must accept `hmac:<key id>:<hex>` as well as the old 64-character hex. Digests change again when the server key is rotated.
- **Runloop devbox IDs change for new creates.** Existing devboxes keep their IDs. A Runloop create retried across nodes while they disagree on the current server key (during a rotation) or run different releases (during a rolling upgrade) can still make a second devbox.
- **SDK 0.8.0 is a breaking release for Rust.** HTTP errors are `Error::Api(ApiError)` instead of `Error::Api(String)`, and the SDK's own errors moved to a new `Error::Client(String)`. `Error` is `#[non_exhaustive]`, so a `match` on it needs a `_` arm. `CreateOptions` gains `idempotency_key`, so a struct literal without `..Default::default()` must add it. The other SDKs only add to their APIs.
- **Every SDK create is now a keyed create.** On the server, each one costs one HMAC at the API edge, one extra database read and one small row (`sandbox_create_digests`), a few microseconds in all.
- **Rolling upgrades.** Old and new servers work together in a cluster. The incarnation conflict travels as `409` only between upgraded nodes; an older node still sees a `500` and answers that create's retry with a `503` the SDKs retry.

### v0.6.9: Your own key store, and sandboxes fenced off by default

*November 2, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.9)

This release has two parts. Customer key custody lets you keep the key that protects sandbox secrets in your own key store. The rest comes from a bank-readiness review: a live test campaign on AWS that tried to break sandbox isolation, use up a server's resources and overload the API, on every runtime. The fixes from that review are in this release, and the tests that found the problems are now part of the integration suite.

> **Stricter defaults. Read the upgrade notes before you upgrade.** Sandboxes can no longer reach the server they run on, other sandboxes on the same server, the cloud metadata service, or anything over IPv6. Firecracker templates built by an older release must be deleted and re-created. The Terraform module now requires `admin_allowed_cidrs`.

- **Keep the server key in your own key store.** Vault or OpenBao Transit, an HSM over PKCS#11, or AWS KMS can now hold the key that protects sandbox secrets. Each server keeps only a wrapped copy and unlocks it into memory when it starts. Revoke the key in your key store and every server that can reach it stops using your data within about 15 minutes, with no restart. Restore the key and they resume. The new `sandboxd key` command checks, wraps and rotates the server key. It is off until you turn it on.
- **Sandboxes are fenced off by default.** A sandbox cannot reach the cloud metadata service, the services on its own server, other sandboxes on the same server, or anything over IPv6. A server that cannot put one of these fences in place refuses new sandboxes with a `503` the SDKs retry, instead of running them without it.
- **The agent inside a Firecracker sandbox needs that sandbox's token.** Sandboxes started from a template or the warm pool used to run it with no token at all. Firecracker sandboxes also get the `env` they were created with now. Before, they ignored it.
- **Limits on what one sandbox can use.** Container sandboxes get a process limit (4,096 by default). A sandbox that writes past its disk size is stopped. A process killed for running out of memory no longer stops its sandbox or removes its network rules.
- **Busy servers say "retry later" instead of falling over.** In a cluster, each node runs at most 16 cluster-wide sandbox lists at once and shares them fairly between teams. The rest get `503 overloaded` or `429 rate_limited`, with `Retry-After: 1`. The health watchdog restarts only a server that has stopped answering, never a busy one. A node whose network slots are full answers `503` with `Retry-After: 30`, and the cluster places the create on another node.
- **All five SDKs wait as long as `Retry-After` asks.** A retry after a 429 or 503 waits for the server's hint, up to 30 seconds per retry by default. SDKs are published separately from the server.
- **Fewer copies of your secrets.** A Docker snapshot no longer keeps the sandbox's internal token or the `env` it was created with. The E2B create fingerprint, which was a plain hash that included `env` values, is now keyed with the server key.
- **A reused `Idempotency-Key` must come with the same create.** A v1 or Daytona create that reuses an `Idempotency-Key` with a different request now gets `422 idempotency_key_reused` instead of the first request's sandbox. A retry of the same request still returns the first sandbox.

**Before you upgrade:**

- **Key custody changes nothing until you turn it on.** The defaults are `SB_SECRET_PROVIDER=local` and `SB_CREDENTIAL_KEY_CUSTODY=file`, and a server with them contacts no key store. To wrap an existing server key: run `sandboxd key wrap` on one server, copy `credential_encryption.key.wrapped` to every server, set `SB_CREDENTIAL_KEY_CUSTODY=wrapped`, remove `SB_CREDENTIAL_ENCRYPTION_KEY` from the env files, run `sandboxd key verify`, delete the old key file, and restart one server at a time. Backups made before the wrap still hold the plain key until you destroy them or rotate the server key.
- **Server-key rotation is one-way.** Every server must run v0.6.9 before `sandboxd key rotate --stage`, which checks this. After `--stage` the wrapped key file uses a format older releases cannot read, and after `--promote` no server can go back to an older release.
- **AWS KMS users.** Key-store failures now answer `503` with a code (see the table below) instead of `400` or `500`. At most `SB_SECRET_PROVIDER_MAX_INFLIGHT` (8) key-store calls run at once per server; past that, calls back off and then fail with `503 key_store_throttled`.
- **Enterprise mode.** The new `SandboxdServerKeyPlaintext` alert (warning) fires on an enterprise server whose server key is not wrapped. This release only warns.
- **New and changed responses.** SDKs retry the `503` and `429` answers by default. They do not retry `501` or `422`.

  | Status | Code | `Retry-After` | When |
  |---|---|---|---|
  | 503 | `overloaded` | 1 | A cluster-wide list (v1, Daytona, E2B, Runloop) finds the node's list slots full. Cluster mode only. |
  | 429 | `rate_limited` | 1 | The caller's team or account already holds its share of the node's list slots. Cluster mode only. |
  | 503 | none | 30 | The node's network slots or Docker bridge are full. Was `400` or `500`. |
  | 503 | `node_guard_not_ready`, `ipv6_fence_not_ready`, `egress_floor_not_ready` | 5 | A container, gVisor or Firecracker create while the server's guard, IPv6 fence or metadata deny floor is not in place. |
  | 503 | none | 2 | A cluster write while the leader changes. Was `400`. |
  | 503 | none | 1 | A restarted cluster node has not caught up and cannot see the sandbox yet. Was `404`. |
  | 503 | `key_store_throttled` / `key_store_unavailable` | 1 / 5 | The key store is throttling or cannot be reached. |
  | 503 | `key_revoked`, `key_version_retired`, `key_store_denied` | none | The key store revoked the key, retired its version, or refused this server. |
  | 501 | `network_policy_unenforced` | none | A network policy on a server with the host firewall off. Was accepted and not enforced. |
  | 501 | `mount_tool_unavailable` | none | The node lacks the mount program. Was `400`. |
  | 501 | none | none | A Firecracker create from a template built by an older release, or a start of a Firecracker sandbox stopped before the upgrade. |
  | 409 | none | none | An exec, file call or session whose sandbox stopped while it ran. Was a `502` after minutes. The E2B facade keeps its `502`. |
  | 422 | `idempotency_key_reused` | none | A v1 or Daytona create reuses an `Idempotency-Key` with a different request. |

- **New settings.** All are optional. `setup/config-defaults.md` has the details.

  | Setting | Default |
  |---|---|
  | `SB_API_LIST_MAX_INFLIGHT` | `16` (`0` turns the gate off) |
  | `SB_API_LIST_MAX_INFLIGHT_PER_TENANT` | a quarter of the gate, at least 1 (`4`) |
  | `SB_API_LIST_QUEUE_WAIT` | `500ms` |
  | `SB_LIVENESS_SOCKET` | `/run/sandboxd/live.sock` (`off` disables it) |
  | `SB_SANDBOX_INTERCONNECT` | `false` |
  | `SB_SANDBOX_NODE_PORTS_ALLOW` | empty |
  | `SB_SANDBOX_PIDS_LIMIT` | `4096` (`0` = unlimited) |
  | `SB_DISK_LIMIT_CHECK_INTERVAL` | `15s` (`0` = off) |
  | `SB_ALLOW_UNENFORCED_NETWORK_POLICY` | `false` |
  | `SB_TOOLBOX_DEAD_PEER_TIMEOUT` | `30s` (`0` = off) |
  | `SB_DOCKER_BRIDGE_SLOTS` | `0`, sized at start (1,000 on a stock `docker0`) |
  | `SB_L4_PUBLIC_HOST` | empty |
  | `SB_ROUTE_DNS_LINK_ADDR` | empty (`install.sh --ingress-proxy-routing` sets `169.254.53.53:53053`) |
  | `SB_CREDENTIAL_KEY_CUSTODY` | `file` |
  | `SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH` | `/var/lib/sandboxd/credential_encryption.key.wrapped` |
  | `SB_CREDENTIAL_KEY_RING_PATH` | the key file path plus `.ring` |
  | `SB_SECRET_PROVIDER_MAX_INFLIGHT` | `8` |
  | `SB_SECRET_PROVIDER_RECHECK_INTERVAL` | `5m` |
  | `SB_SECRET_PROVIDER_REVOKE_AFTER` | `3` |
  | `SB_SECRET_VAULT_ADDR`, `_KEY_NAME`, `_TOKEN_FILE`, `_NAMESPACE`, `_CACERT` | empty |
  | `SB_SECRET_VAULT_TRANSIT_MOUNT` | `transit` |
  | `SB_SECRET_PKCS11_MODULE`, `_TOKEN_LABEL`, `_PIN_FILE`, `_KEY_LABEL`, `_DECRYPT_KEY_LABELS` | empty |
  | `SB_SECRET_PKCS11_GCM_IV` | `auto` |
  | `SB_SECRET_PKCS11_RUN_DIR` | `/run/sandboxd/pkcs11` |

- **Sandboxes lose access they had.** No sandbox reaches the cloud metadata service, and there is no setting to allow it. A program that used a service on its own server needs `SB_SANDBOX_NODE_PORTS_ALLOW`, unless it is the egress gateway, DNS, or ports 80 and 443 on a server that serves public URLs. Sandboxes that talked to each other on one server need `SB_SANDBOX_INTERCONNECT=true`. A program that listens only on `::1` no longer starts; one that listens on `[::]` still accepts IPv4. If you changed `SB_EGRESS_DNS_PORT` or `SB_EGRESS_PROXY_PORT` in `egress-gateway.env`, set them in `sandboxd.env` too.
- **New limits.** A container sandbox is stopped once it writes more than its disk size plus 5%. The default disk size is 10 GiB, so the default limit is 10.5 GiB. Raise `disk_gb` at create, or set `SB_DISK_LIMIT_CHECK_INTERVAL=0`. A sandbox that needs more than 4,096 processes needs a higher `SB_SANDBOX_PIDS_LIMIT`. A gVisor sandbox gets one process per MiB of memory.
- **Local installs.** On `install.sh --local` and any server with `SB_ENABLE_NETWORK_RULES=false`, a Docker or containerd create, start or update that asks for network policy gets `501`. A stopped sandbox with such a policy no longer starts there. `SB_ALLOW_UNENFORCED_NETWORK_POLICY=true` restores the old behavior for local development (not allowed in enterprise mode).
- **Firecracker templates.** Delete and re-create every Firecracker template. Rebuilding one is not enough, because a rebuild reuses the old disk. Until then, creates from it fail with `501`, and its warm-pool slots are released. A Firecracker sandbox stopped before the upgrade cannot start again: destroy it and create a new one. Upgrade `toolboxd` together with sandboxd (`SB_TOOLBOX_BINARY_PATH`). In a cluster, upgrade every Firecracker node before you re-create templates. A sandbox from a new template on an old node answers `503` to every call. A Firecracker create whose `env` has an empty key, a key with `=` or a NUL byte is now refused.
- **Docker-engine servers.** A create with network rules and no pool slot starts its own pause container. That adds about 100 ms at the median, and the server pulls `SB_DOCKER_NETNS_POOL_PAUSE_IMAGE` (`registry.k8s.io/pause:3.10`) when it starts. Point an air-gapped server at a mirror, or those creates fail. On a stock `docker0`, the bridge pool refuses the 1,001st running sandbox with `503`. `SB_DOCKER_BRIDGE_SLOTS=1023` gives back the 23 slots held in reserve on a server that never builds images.
- **Docker snapshots.** A sandbox created from a new Docker snapshot no longer inherits the source sandbox's `env`. Pass `env` at create, as containerd already requires. A snapshot saved by an older release can still hold the values: delete it and save it again.
- **E2B creates.** New E2B sandboxes get IDs from the keyed fingerprint, in the same `sb-<16 hex>` shape. Existing sandboxes keep theirs. For 4 minutes after an upgraded server starts, a retried E2B create still finds a claim made before the upgrade, so an in-flight retry still gets its sandbox.
- **`Idempotency-Key` on create is checked.** On `POST /v1/sandboxes` and the Daytona create, a retry that reuses a key with a different request (another image, `env` value or network policy, for example) gets `422 idempotency_key_reused`, with the key in the message and no `Retry-After`. Before, it got the first sandbox and the new request was dropped. The same request still replays. Sandboxes created before the upgrade, and creates on a server with no server key, replay unchecked, as before. None of the five SDKs sends this header, so only callers that set it themselves see the change.
- **Toolbox connections.** Every toolbox call opens its own connection, and a connection to a sandbox that stops answering ends after `SB_TOOLBOX_DEAD_PEER_TIMEOUT` (30 seconds). A sandbox that answers nothing for that long while it still exists, such as a VM paused that long, loses its open calls. Raise the setting, or set `0` and restart sandboxd.
- **Reconcile and audit.** A sandbox whose runtime cannot say whether it exists now stays as `error` until you destroy it, instead of being deleted. An address that keeps sending bad credentials adds up to one more `auth_denied` record per minute. In a cluster, SSH session records move to the sandbox's own server once every member runs v0.6.9.
- **SDKs 0.7.0.** The SDKs with the `Retry-After` change were published as 0.7.0 on 2026-11-02, to npm, PyPI, crates.io and GitHub Packages. The Go SDK comes with this tag. In Rust, `RetryConfig` gains a public field, `max_retry_after_ms`, so code that builds `RetryConfig` with a struct literal and no `..Default::default()` must add it.
- **Store schema.** One new table, `sandbox_create_digests`, is created automatically at start. Older releases ignore it. Nothing else in the database schema changes.
- **Re-run `install.sh`** to pick up the new watchdog. A binary-only upgrade keeps the old watchdog, which still works with the new daemon. On servers installed with `--ingress-proxy-routing`, re-run it to move the route resolver to the link address. New installs turn rpcbind off. Servers that already have it keep it as it is.
- **Terraform.** Set `admin_allowed_cidrs` (your office or VPN ranges) before the next `terraform plan`, or it fails. `0.0.0.0/0` also needs `allow_admin_from_anywhere = true`. The next apply sets the node metadata hop limit to 1.
- **Backups.** A backup made with an older `sandboxd-backup.sh` may not include the server key file, so it restores only onto the same machine. Update `sandboxd-backup.sh` and `sandboxd-restore.sh` from this release (the Ansible `configure-ops` playbook installs them), then take a new backup.
- **Rolling upgrades are safe.** Old and new servers work together in a cluster. Features that need every server, such as server-key rotation and the new SSH record placement, wait until every member runs v0.6.9.
- **Rolling back.** If you go back to v0.6.8, the firewall tables this release adds stay in place and only drop more traffic. Addresses blocked through the new `ip aerolvm_block` table stay blocked; once their sandboxes are re-created, run `nft delete table ip aerolvm_block`. The egress-gateway runbook has the steps. containerd network slots left in the new `releasing` state stay out of use until you free them by hand (#834 has the query).

### v0.6.8: SSO, roles, and the caller in every audit record

*October 19, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.8)

Named callers, company SSO, roles, and the caller in every audit record. This closes the three questions a security review asks: can each person sign in with their company account, can access be limited by role, and is every action tied to a named person. It answers Discussions #646, #647 and #649 as one feature.

> **Identity is off by default.** With `SB_IDENTITY_ENABLED` unset, a server behaves exactly as before, except audit records now name `caller: operator` or `caller: system`. The operator token (PAT) is unchanged and stays the break-glass and node-to-node credential. Single-node and local Docker installs need nothing new.

- **Company SSO, with no login server.** People and CI sign in with your identity provider over OIDC; each node verifies the provider's signed token itself, so there is no session store and no new service to run. `aerolvm login --sso`, the dashboard, GitHub Actions and Kubernetes workload tokens all use it. Verified locally against Keycloak, with setup docs for Authentik and Zitadel; Okta, Entra ID and Google follow the same OIDC path.
- **Four roles, scoped to a team or the fleet.** `viewer`, `runner`, `auditor` and `admin`. Every route declares the permission it needs, and a team token sees only its own sandboxes.
- **Scoped API tokens for services and CI.** `avm_…` tokens are hashed, expiring and revocable within about 15 seconds across a cluster. Mint them with `aerolvm token create` or `POST /v1/tokens`.
- **The caller in every audit record.** A hash-chained `caller` field, plus a chain record for every create, delete, exec, file, port, snapshot and token call (kind `api`). A forwarded request is attributed on the owner node, with the edge node recorded as `via`.
- **Enforced SSO.** `SB_PAT_SCOPE=host` confines the shared operator token to the host and cluster peers, so remote people must use SSO or a scoped token.

**Before you upgrade:**

- **Nothing changes unless you set `SB_IDENTITY_ENABLED=true`.** The PAT is unchanged; audit records simply gain `caller: operator` or `caller: system`.
- **Rollback floor: do not roll back past v0.6.8 once a node has written a `caller` record.** An older binary fails strict audit-boot verification on that log. Recovery is to stay on v0.6.8 or boot once with `SB_SECRET_AUDIT_BOOT_VERIFY=warn`. Upgrade the `aerolvm` CLI first, because an older `aerolvm audit verify` fails the same way.
- **Rolling upgrades are safe.** In a cluster the new audit fields and record kinds are written only once every member runs this release (the gossip `fv` gate); until then records are written as before.
- **Enterprise mode now requires `SB_IDENTITY_ENABLED=true` and `SB_PAT_SCOPE=host`.**
- **`SB_PAT_SCOPE=host` moves remote PAT users to SSO or a scoped token.** The dashboard, remote `/mcp`, remote SDK scripts and the Prometheus scrape then need a named credential; set an optional `metrics_token` in `config/secrets.yml` for the scrape (leaving it unset keeps the PAT).
- **Re-run `install.sh`** to pick up the PROXY-protocol wrapper on the L4 fallback. A binary-only upgrade leaves it off, so nothing breaks.

### v0.6.7: Enterprise mode with the free download

*October 16, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.7)

- **Enterprise mode works with the free download.** Set `SB_ENTERPRISE_MODE=true` and point the new `SB_AUDIT_WITNESS_*` settings at an S3 bucket with Object Lock. Each server then keeps the fingerprint of its audit log in that bucket, where the server cannot change or delete it. A server refuses to start on a bucket that would not protect what it stores, or when its local log disagrees with the bucket.
- **`aerolvm audit verify`.** An auditor checks a server's audit history from any machine, against the bucket and the exported audit records. The result is PASS, FAIL or INCOMPLETE (exit 0, 1 or 3) for a time window the auditor chooses with `--since`.
- **Terraform and Ansible set it up.** `audit_witness_enabled = true` creates the locked bucket and a node role that can write fingerprints but cannot delete them. Ansible and `install.sh` carry the settings.
- **Open shells and exec streams survive route changes.** A sandbox exposing a port no longer disconnects every open `aerolvm shell`, exec stream and session attach on that node.
- **Terraform cluster deploys on the default settings work again.** The release now ships `cluster-sign-node.sh`, which every seed node downloads.

**Before you upgrade:**

- **Nothing changes unless you set `SB_AUDIT_WITNESS_BACKEND`.** With it unset, no S3 request is made and boot is unchanged.
- **A witness needs a unique `SB_NODE_ID` on every node,** single servers included. The default `standalone` is refused. Rebuilding a node means a new id, because Object Lock keeps the old fingerprints.
- **Use a dedicated bucket with Object Lock enabled at creation,** in COMPLIANCE mode, with a default retention at least as long as `SB_SECRET_AUDIT_RETENTION_DAYS`. Enterprise mode needs an `https` endpoint.
- **Keep audit exports for at least as long as the window you verify.**
- **Re-run `install.sh` to pick up the Caddy change.** Routes written by an older sandboxd get the 10-minute delay when sandboxd next writes them.

### v0.6.6: Runloop SDK compatibility and aerolvm shell

*October 15, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.6)

- **Runloop SDK compatibility.** Code written against the official Runloop SDKs (`@runloop/api-client`, `runloop_api_client`) runs on AerolVM. Set `RUNLOOP_BASE_URL` to `https://<host>/runloop` and `RUNLOOP_API_KEY` to the same token the rest of the API uses. Devboxes, commands, files, and disk snapshots work. A retried request does its work once.
- **`aerolvm shell`.** Open an interactive shell in a sandbox, and come back to it after you disconnect. `aerolvm exec -it` works the way `docker exec -it` does.
- **A command is not run twice.** All five SDKs re-send an exec only when it never reached the server. A Rust command longer than 30 seconds is no longer cut off and sent again.
- **Docker 29, Firecracker DNS, and warm pools.** Container stop, crash, and remove events are read again, so a stopped sandbox no longer leaves its firewall rules for the next one. A Firecracker guest gets DNS, so hostname allowlists and name lookups work. Warm-pool sandboxes survive a stop and start, a snapshot, and a sandboxd restart.
- **A snapshot no longer replaces an image.** Saving a snapshot named `python` used to overwrite the `python` image on that node. Snapshots are now stored under a name the server chooses.

**Before you upgrade:**

- **Snapshots.** Snapshots saved before this release keep their old image names and keep working. A new snapshot is stored under a name the server chooses, so it cannot replace another image.
- **Account-token image builds.** They always pull base images from the registry. A Dockerfile that names a snapshot or a previously built image is refused. Builds made with the operator token are unchanged.
- **WASM files.** A path that resolves outside the sandbox work directory, including through a symlink, is refused.
- **Multi-tenant auth.** `/debug/vars` and `/v1/metrics` are operator-only. A user token with an empty account is refused. Toolbox `/admin` paths are refused. A single-operator install is unchanged in practice, because every caller there is an operator.
- **Create retries.** v1 and Daytona still create a second sandbox when a create is retried, unless the request carries an `Idempotency-Key` header.
- **SDKs.** The packages published as 0.6.4 on 2026-10-10 do not include the exec-retry and create-option fixes. Those fixes are in this tag's SDK source and reach the package registries with the next SDK publish.

### v0.6.5: Agent CLI and MCP server, egress domain filtering

*October 9, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.5)

> **Installer fix: upgrade if you install with `install.sh`.** Starting 2026-10-09, Caddy's Cloudsmith apt repo refuses downloads, so a new node comes up with no Caddy and no HTTPS. `install.sh` now installs Caddy from Caddy's GitHub release, with a checksum check. It also removes the broken apt repo from hosts that an older installer set up, so re-running the installer on them works again. (#627)

- **`aerolvm`, a CLI for agents.** Agents can drive sandboxes from their own shell tool, with no MCP setup. Its binaries for Linux, macOS and Windows (amd64 and arm64) are attached to this release.
- **MCP server, local or remote.** `aerolvm mcp` serves sandbox tools over stdio. sandboxd can also serve them at `/mcp` (opt-in, `SB_MCP_ENABLED`).
- **Egress domain filtering.** Allowlist by hostname, change a sandbox's policy while it runs, and use named profiles, learn mode, method and path rules, TLS inspection, and credential injection. Hostname allowlists work on every runtime, Firecracker included. Method and path rules, TLS inspection and credential injection are not available on Firecracker or WASM yet.
- **Sandbox names are unique per owner**, and `GET /v1/sandboxes?name=` looks a sandbox up by name.

**Before you upgrade:**

- **Sandbox names:** a name that starts with `owner:` or looks like a generated ID (`sb-` followed by 16 hex characters) is now rejected at create with a 400.
- **Raw sockets:** non-privileged sandboxes no longer have `CAP_NET_RAW`.
- **Hostname egress** (`SB_EGRESS_FQDN_ENABLED`) is on by default. It does nothing until a sandbox uses a hostname. Container runtimes need the `aerolvm-egress-gateway` unit, which `install.sh` installs; without it, hostname creates return 501.
- **Remote MCP** (`SB_MCP_ENABLED`) is off by default.
- **SDKs:** this release does not change SDK package versions. The SDK changes listed above reach the package registries with the next SDK publish.

### v0.6.4: OpenSSF baseline, required checks, release asset copies

*October 2, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.4)

- **OpenSSF baseline.** The project publishes its security policies, threat model, and security assessment, and shows a passing OpenSSF Best Practices badge plus the Baseline badge.
- **Merge requirements.** Every commit needs a DCO sign-off. Test suites, dependency review, and gosec must pass before merge. Release tags and SDK versions that are not versions are rejected.
- **Release assets are copied under the release tag**, so each published file has a tag-scoped copy alongside the release.
- **containerd build contexts reject non-local tar names.** An entry whose name is absolute, empty, or contains `..` is refused before anything is written.

### v0.6.3: Security release, host escape and path traversal

*October 2, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.3)

Security release. The issues below were found in a review of the sandbox control plane. No configuration change is required to pick up the fixes.

- **Mount sources can no longer run a command on the host.** An option-shaped external-storage mount source was parsed as a flag by the host mount tool and could run as the daemon user (GHSA-5pqm-4fh4-585q). Those sources are now rejected.
- **WASM toolhost no longer executes on the host.** `/process/exec/stream` and `/process/code-run` spawned a host shell or interpreter. Both fail closed with 501. `POST /process/execute` still runs inside the WASM engine.
- **Path checks on sandbox IDs, bundle digests, and WASM module refs.** A `..` id, digest, or relative module ref can no longer escape its directory.
- **Signed releases.** Each release publishes an SLSA provenance asset. Go fuzz targets cover the untrusted-input validators.

**Before you upgrade:**

- WASM `/process/exec/stream` and `/process/code-run` return 501.
- Sandbox ids outside `[A-Za-z0-9_-]{1,128}` are rejected at create.

### v0.6.2: macOS local install without root

*October 2, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.2)

- **`install.sh --local` works on a Mac without root.** Managed Macs that cannot grant `sudo` can run sandboxd as the user.
- **Darwin `sandboxd` binaries are published.** toolboxd stays a Linux binary, because it runs inside the container.
- **Loopback toolbox.** With `SB_DOCKER_TOOLBOX_LOOPBACK`, sandboxd reaches toolboxd on `127.0.0.1` instead of the container IP, which macOS Local Network privacy blocks for an unsigned user process.

**Before you upgrade:**

- Re-run `install.sh --local` on a Mac that failed the earlier installer. Set `SB_DOCKER_TOOLBOX_LOOPBACK` only for that rootless macOS layout.

### v0.6.1: Test coverage to 96% and dependency updates

*October 1, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.1)

- **Go line coverage is 96%.** The coverage harness cancels its context on the way out. (#520, #521)
- **Kubernetes deployment plan** is in `plans/`. It is a design doc, not a shipped installer. (#515)
- **Dependency updates:** containerd 2.3.6, Rust `quinn-proto` 0.11.18, Rust `openssl` 0.10.81, and the docs `sharp` / `wrangler` bump. (#516–#519)

### v0.6.0: Secrets hardening, enterprise mode, audited cluster security

*September 28, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.6.0)

- **HA sandboxes keep their credentials when the owner node dies.** Secrets are sealed to the owner plus backups, and the sandbox is recreated on a backup with working credentials.
- **No plaintext secrets at rest or in the Raft log.** Env and toolbox tokens are sealed; a plaintext secret column refuses to boot.
- **Every secret access is audited.** The log is hash-chained and exportable off-node. The chain shows a changed record, but someone with root on a node could rebuild that node's chain, so keep an off-node copy. Anchoring the chain to an external witness needs a witness provider, which the open-source build does not include yet.
- **Cluster-internal traffic runs over node-bound mTLS**, and tenant tokens can never write secrets.
- **`SB_ENTERPRISE_MODE`**: the node refuses to boot in any unsafe configuration. It requires an external audit witness, so the open-source build cannot start in this mode yet.
- **AWS KMS** as a secrets provider (`SB_SECRET_PROVIDER=awskms`).
- **Hardened V8-isolate jail**: chroot, cgroup v2, uid drop, seccomp, PID namespace.
- **Opt-in ingress routing** with no Caddy reloads per sandbox: 0 dropped connections under churn (`SB_INGRESS_PROXY_ROUTING`).

## 0.5 release line

### v0.5.7: Dependency updates

*September 28, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.7)

Dependency updates only. No sandbox behavior changes.

- Docs: Astro 7.3.5, Starlight 0.42.4, Prettier 3.9.9.
- containerd 1.7.35.
- TypeScript SDK `tsx` 4.23.15.
- Java SDK Jackson BOM 2.22.3.

### v0.5.6: containerd by default, V8 isolates, faster creates

*September 22, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.6)

- **containerd is the container engine for every deployment except a local install.** `install.sh` stays on Docker. Terraform, Ansible, and `config/cluster.yml` default to containerd, with CNI networking, a warm pool, BuildKit image builds, and a gVisor seam.
- **V8 isolate runtime** (`runtime: "isolate"`), backed by workerd. Off unless `SB_ENABLE_ISOLATE` is set.
- **Faster creates.** Warm-create work targets 30ms or under (from 43ms). Recovery notes travel in the Raft log, so promote no longer waits on a blob copy. Firecracker create no longer burns a 2 second post-resume timeout.
- **WASM resident host** (off by default): compile once, instantiate many, with egress isolation, migrate-on-expose, and an idle reaper.

**Before you upgrade:**

- A cluster deployed from Terraform, Ansible, or `config/cluster.yml` comes up on containerd. Set `container_engine: docker` to keep dockerd. Local `install.sh` is unchanged.
- Do not roll a cluster that still emits recovery blobs onto this release in place. The blob path is gone.
- Isolate and the WASM resident host stay off until you opt in.

### v0.5.5: Private sandboxes and a Docker warm pool

*July 11, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.5)

- **Sandboxes are private by default.** A new sandbox has no public URL. `exposePort` opts it in, or set `allowPublicTraffic: true` at create.
- **Docker warm pool.** Parked containers are adopted on create, aimed at sub-100ms creates. A pause-netns pool covers cold creates that do not match a parked image.
- **Firecracker snapshot resume** rebinds the TAP, pins the guest MAC, and loads the snapshot through the jailer. Create latency uses a verify-once cache and an async TCP probe.
- **Release assets include prebuilt custom Caddy binaries.**

**Before you upgrade:**

- Callers that assumed a public URL at create must pass `allowPublicTraffic: true` or call `exposePort`.
- toolboxd announces ready at listen, and the binary is stripped.

### v0.5.4: Firecracker on arm64, E2B egress and volumes

*June 25, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.4)

- **Firecracker on arm64**, for a homogeneous arm64 cluster.
- **E2B selective egress** (`network.allowOut` / `network.denyOut`) and Host-header rewrite (`network.maskRequestHost`).
- **E2B volume mounts** replicate across the cluster. Delete and reclaim races are closed.
- **Firecracker guests get toolboxd**, including after a snapshot resume. Cold boot, TAP, and the vsock handshake work on the jailer path.

### v0.5.3: WASM runtime and live integration tests

*June 16, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.3)

- **WASM runtime, phase 1.** A wazero engine, durable checkpoints, a module catalogue, and bring-your-own OCI modules with per-tenant auth.
- **Snapshots move through AOCR**, so a create on another node can pull the snapshot.
- **Cross-node SSH** is forwarded to the sandbox owner.
- **Live AWS integration harness** for deployment scenarios.

### v0.5.2: Registry pulls, DNS apex records, snapshot clones

*June 7, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.2)

- **Authenticated AOCR pulls** for cluster snapshots and Firecracker templates.
- **DNS apex records.** Hostname ingress emits ANAME and ALIAS candidates so the zone apex can flatten to the ingress target.
- **Snapshot clones reseed.** The guest kernel is force-reseeded, a clone-generation signal fences the resumed sandbox, and vmgenid behavior is documented.

### v0.5.1: Managed fleet control plane

*June 1, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.5.1)

- **Optional managed fleet control plane.** sandboxd can call an external control plane for token checks, usage, and quota. It stays off unless configured.

## 0.4 release line

### v0.4.1: Firecracker runtime wiring

*May 28, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.4.1)

- **Firecracker is selectable.** Configuration, binary paths, and a driver that implements the runtime interface land here. The driver methods are still stubs: a Firecracker sandbox does not boot until the later 0.5.x releases.
- **Custom-domain verification** is added, and a follow-up uses the configured port in the check.
- **AOCR and observability config** are split so registry settings and trace export are not one block. (#143)

## 0.3 release line

### v0.3.1: Custom domains and image garbage collection

*May 24, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.3.1)

- **Custom domains.** Attach a domain to a sandbox through the API, with DNS records and an ingress target the operator can publish.
- **Image garbage collection.** Images that are no longer referenced are eligible for deletion, with tests around the pending-GC path.

## 0.2 release line

### v0.2.4: Serverless wake-on-HTTP and snapshot push

*May 24, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.2.4)

- **Serverless sandboxes wake on HTTP.** A request to a sleeping sandbox starts it and waits, with a direct-route bypass once it is warm.
- **Snapshots push in the background.** A reconciler retries a snapshot upload that did not finish at create time.
- **Cluster ownership is replayed on start**, and ingress routing is shard-aware.

### v0.2.3: Daytona log streaming and registry auto-import

*May 23, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.2.3)

- **Daytona session logs stream over a WebSocket.** Short output no longer stalls waiting for an end marker, and command input is sent with a trailing newline.
- **AOCR auto-import.** sandboxd can ask AOCR to mirror an image the cluster does not have yet, and a reconciler retries imports that did not finish.
- **Serverless sandboxes** get their first create path in this release. Wake-on-HTTP follows in v0.2.4.

### v0.2.2: Cluster capacity, shared certificates, Daytona exec

*May 22, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.2.2)

- **Nodes advertise capacity and can recover** sandboxes whose owner is gone.
- **Caddy certificates live in a shared S3 bucket**, so a second ingress node does not request a new certificate for the same name.
- **Daytona code execution** runs a snippet in the sandbox, and session commands accept stdin.
- **Ingress knows about replicated owners**, with tests for the small and large ingress tiers.

### v0.2.1: Cluster mode on AWS

*May 19, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.2.1)

- **Cluster mode.** Sandbox specs replicate, and a dead owner's sandboxes can be recovered by another node.
- **AWS deploy.** Terraform builds the cluster. Ansible installs sandboxd and joins a node.
- **Leader election** is fixed.

## 0.1 release line

### v0.1.7: Daytona and E2B compatibility, snapshots, image builds

*May 16, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.7)

- **Daytona-compatible API.** Create and drive a sandbox through the Daytona routes, with Daytona metadata stored beside the sandbox.
- **E2B-compatible API.** The E2B facade maps onto the same sandboxes.
- **Snapshots, image builds, and network quotas.** Create a snapshot, build an image from a Dockerfile, and enforce a per-sandbox network quota.

### v0.1.6: Wildcard TLS, API versions, admission control

*May 11, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.6)

- **Wildcard TLS uses DNS-01 only.** Domain mode no longer falls back to HTTP-01.
- **API version pins** on all five SDKs, so a client can target the v1 surface on purpose.
- **Admission control releases capacity** when a sandbox is destroyed and reserves it at create.
- **Port expose** is consistent across the SDKs. A TCP hostname bug that pointed the route at the wrong host is fixed.

### v0.1.5: Egress block-all and safer sandbox teardown

*May 10, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.5)

- **Per-sandbox egress block-all.** A sandbox can be denied all outbound traffic, enforced per guest IP.
- **The toolbox token is not inherited.** It is removed from the process environment so a child does not receive `SB_TOOLBOX_TOKEN`.
- **Teardown follows Docker events**, so a container that exits is recorded as destroyed.
- **The SQLite file and its directory are owner-only.**

### v0.1.4: TCP and TLS port exposure

*May 10, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.4)

- **TCP and TLS-SNI ports.** Publish a native TCP service (Postgres, Redis, MySQL, gRPC) from a sandbox. Caddy layer-4 routes the connection, including TLS that is selected by SNI.
- **Destroyed sandboxes are deleted immediately.** The destroyed-row TTL is gone.

**Before you upgrade:**

- A destroyed sandbox row no longer lingers for `DestroyedRowTTL`. Clients that listed destroyed sandboxes from that window will not see them. (#17)

### v0.1.3: GPU sandboxes and multi-arch installs

*May 9, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.3)

- **GPUs.** A sandbox can request an NVIDIA, AMD, or Apple Silicon GPU. The request is stored on the sandbox and documented for all five SDKs.
- **Multi-arch release binaries.** `install.sh` and the release workflow publish amd64 and arm64.
- **The API listens on port 21212**, not 8080.

**Before you upgrade:**

- Point clients and firewall rules at port **21212**. A process still bound to 8080 is the previous release.

### v0.1.2: Capacity overprovision and WebSocket errors

*May 9, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.2)

- **CPU and memory can be overprovisioned.** `SB_CPU_OVERPROVISION_FACTOR` and `SB_MEMORY_OVERPROVISION_FACTOR` multiply the host capacity used for admission.
- **WebSocket failures are visible.** The SDKs surface why a stream closed instead of a generic disconnect.

### v0.1.1: Reconcile endpoint and process exit handling

*May 8, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.1)

- **`POST /v1/admin/reconcile`** compares the sandbox table with the containers that are actually running and repairs the drift.
- **Process exit handles `ECHILD`.** A reaped child no longer surfaces as an unexpected wait error.
- **Docs** are updated per SDK language, including accessibility and layout.

### v0.1.0: gVisor, SDKs, and streaming exec

*May 8, 2026* · [Full notes](https://github.com/aerol-ai/microvm/releases/tag/v0.1.0)

First tagged release.

- **gVisor** as a sandbox runtime next to Docker.
- **SDKs in five languages:** Go, TypeScript, Python, Rust, and Java, with docs for each.
- **Streaming exec over a WebSocket.** Command output is a stream, not a buffered response.
- Rust examples and docs use the `aerolvm_sdk` import path.
