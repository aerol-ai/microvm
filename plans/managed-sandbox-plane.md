# Managed sandbox plane (BYOC): Aerol runs the orchestrator, the customer's cloud runs the sandboxes

Status: draft plan for review (2026-12-18). The owner answered every
open decision on 2026-12-19; each is marked "decided" in Section 2 and
Section 11. Nothing here is built.
Every fact about today's code was read on `origin/main` at `c7551530c` and
cites a file and line. The citations in files changed since were rechecked
at `55196f15e`. Line numbers can drift by a few lines on newer `main`.

**Names.** The *orchestrator* is the set of `sandboxd` nodes that run in
the `server` role (`SB_NODE_ROLE=server`). They hold Raft and decide
placement. One customer's orchestrator is a *control cell* of three
orchestrator nodes. The code, settings and file names still say "server";
this plan uses that word only when it quotes them.

## 1. What we want

Aerol hosts the orchestrator. The customer's sandboxes run on machines in
the customer's own cloud account. This is the model of managed Kafka "bring
your own cloud" products and of Daytona BYOC.

What the customer gets:

- Nothing to run for the orchestrator. Aerol runs placement,
  membership, failover decisions, upgrades, login settings, quotas and
  billing.
- Their data stays in their account. Sandbox files, exec and terminal
  output, env secrets, registry passwords, preview and TCP traffic, images,
  snapshots, logs and audit events never leave it.
- Their keys stay in their account. The key that seals their secrets is
  wrapped by a KMS key they own. Aerol cannot open it.
- Running sandboxes keep running, and keep answering, when the link to Aerol
  is down.

What Aerol sees: orchestration metadata (sandbox ids, owners, sizes,
runtimes, node capacity, versions, placement rows) and usage numbers.
Section 5.3 lists it field by field.

## 2. Decisions

"Rec." is this plan's recommendation; the owner confirms or changes it. A
decided row says so. Section 11 repeats the open ones as questions.

| # | Decision | Rec. | Why |
|---|---|---|---|
| D1 | **Where the orchestrator runs.** (a) Aerol hosts the orchestrator (the "control cell"); the customer runs gateways and workers. (b) The customer runs the whole cell; Aerol only manages it from outside. | **(a), decided 2026-12-19** | It is what was asked: the orchestrator lives with Aerol. The owner's goal is wide adoption: customers run sandboxes in their own cloud with as little as possible to run themselves. Customers who want to run everything already can, with the free self-hosted version. The code already splits orchestrator nodes (Raft, placement) from agents (workers, gateways) that reach the orchestrator over RPC (`internal/cluster/cluster.go:13-19`). (b) is today's EKS stack plus a management agent; it stays available as the self-hosted BYOC it already is. |
| D2 | **One control cell per customer data plane** (per customer, per region), not one shared Raft for all customers. | yes | Nothing exists above `OwnerRef` (Section 3.4). One cluster is one trust domain: one CA, one PAT, orchestrator peers act as admin (`pkg/controlplane/principal.go:135-149`), node principals are `Fleet=true`, and placement has no fence by customer (`internal/cluster/placement.go:104-105`). A shared Raft would need all of that rebuilt in the most fragile code we have. Separate cells need none of it. |
| D3 | **For now the control cell runs on AWS, in the region nearest the data plane.** For EKS that is the same region. For AKS and GKE it is the closest AWS region, over the internet. Hosting in Azure and Google Cloud comes later. | **yes, decided 2026-12-19** | A create entered at a worker makes at least five sequential calls to the orchestrator (Section 4, G7). At 1 ms (same region, PrivateLink) that is ~5-10 ms. At 40 ms (cross-region) it is 200 ms+, which erases the 22-34 ms WASM and Firecracker create times. |
| D4 | **Every connection starts in the customer's network** ("outbound only", one TCP port, 443). Aerol never dials in. | yes | This is the rule BYOC buyers ask for. Today the orchestrator dials workers in four ways (Section 4, G1), so this needs a link with a reverse channel (Phase 1). |
| D5 | **The API edge lives in the customer's account.** SDKs, CLI, MCP and the `/daytona`, `/e2b`, `/runloop` facades talk to the customer's gateways. The control cell serves no sandbox routes. | yes | The create body carries plaintext env at the edge (`pkg/api/clustercreate/clustercreate.go:242-262`). Exec, files, sessions and SSH bytes pass through whichever node is the edge (`internal/cluster/forward.go:119-148`). If an orchestrator node were the edge, those bytes would pass through Aerol. |
| D6 | **Two key rings.** A *data ring* (customer only, wrapped by a key the customer holds: AWS KMS, or HashiCorp Vault or an HSM outside AWS) on gateways and workers. A *control ring* (Aerol only) on the orchestrator. | yes | Today one shared key ring is required on every node, orchestrator nodes included (`internal/config/config.go:3731-3740`, `:4465-4490`). It seals env, registry auth, mounts, toolbox tokens, egress CA keys and move bundles. With D1 that key would sit in Aerol's cloud. |
| D7 | **Sandbox tokens and cloud-identity tokens are signed in the data plane**, not by the orchestrator. | yes | Today only orchestrator nodes hold the signing seed (`internal/cluster/fsm_server_signing.go:12-19`). It signs `avmst_` sandbox tokens and seals the cloud-identity keys. A signer in Aerol's cloud could mint a token that opens a customer sandbox, or one the customer's AWS account trusts. |
| D8 | **A lost link is not a dead fleet.** The control cell must not orphan or move sandboxes because it cannot hear the data plane. | yes | Today the leader moves or orphans a node's sandboxes 30 s after its gossip calls the node dead (`internal/cluster/dead_owner.go:14-27`). A cut link would look like every worker dying at once. Phase 3 adds a brake and a data-plane witness. |
| D9 | **v1 scope: any Kubernetes 1.30+ cluster, installed with the Helm chart.** EKS is the tested path, with the one-click stack in a "managed" mode. AKS and GKE each get a live run next (Phase 8). Outside AWS, the customer's key sits in HashiCorp Vault or an HSM (PKCS#11), and the link is TLS on 443 over the internet. Runtimes: all of them, now (Q7): containerd, gVisor (the stack's default), WASM and Firecracker. Firecracker runs as `firecracker` (KVM, on metal or nested-virtualization nodes) or `firecracker-nitro` (ordinary EC2 machines); on AKS and GKE only where the machines offer KVM, untested until a live run. V8 isolates keep today's default (off). VM (non-Kubernetes) data planes come later. | **yes, decided 2026-12-19** | The chart already installs into a cluster the customer runs: EKS, AKS, GKE or kind (`docs/src/content/docs/kubernetes/index.mdx`), and CI runs it on kind. What it needs is generic: Kubernetes 1.30+, cert-manager, Linux nodes with cgroup v2 and `br_netfilter`, and privileged worker pods or pod mode. Only the setup stack, AWS KMS and PrivateLink are AWS-only. The wrapped key already works with `awskms`, `vault` or `pkcs11` (`internal/config/config.go:3755-3768`), and sandbox cloud identity already works with AWS, Google Cloud and Azure (`docs/src/content/docs/sandbox-cloud-identity.mdx`). The operator, chart and stack were run live on EKS (`packaging/eks/aerolvm-eks.yaml`), and Firecracker already runs on EKS both ways (`docs/src/content/docs/hardware-isolation-on-eks.mdx`). Pod mode already fences pods when the ownership lease runs out; the VM path does not yet (TODOS "Enforce the ownership lease when sandboxd is down on a VM", P1). |
| D10 | **An Aerol IAM role in the customer account is optional.** v1 works without it: the in-cluster operator pulls desired state over the link. When a role makes things easier for the customer (adding machines, setting up PrivateLink, updating the stack), Aerol asks for one: scoped to what the stack made, assumed only with an ExternalId, logged in CloudTrail, and removable by the customer at any time. AWS only in v1. | **yes, decided 2026-12-19** | Many customers want help with their infrastructure, and some (banks among them) refuse standing vendor access, so it has to be their choice. Today the stack's only vendor hook is `AdminPrincipalArn`, which grants EKS cluster admin and needs inbound API access (`packaging/eks/aerolvm-eks.yaml:144-153`, `:874-884`). The scoped role replaces it in managed mode. |
| D11 | **Everything new is opt-in and off by default.** Self-hosted single node and self-hosted clusters behave byte for byte as today. | yes | ROADMAP: the open-source daemon never needs an Aerol account. Cluster code must stay a no-op when cluster mode is off (CLAUDE.md). |
| D12 | **What goes in this repo.** Everything that runs in the customer's account, and every change to `sandboxd`, the operator, the chart and the stack, is open source in this repo: the link, the remote mode, the key split, the data-plane signer, the partition brake, the trial size, cell limits and the pause-creates switch. Services that run only in Aerol's cloud to run the business are private, in `aerol-ai/microvm-billing`: the fleet manager, console, sign-up, billing, orchestrator hosting and the link endpoint. Aerol's orchestrator runs the same open-source `sandboxd`; the private side drives it through its admin API. | yes | Go does not let another module import `internal/` packages, and this work sits in `internal/cluster`, `internal/service` and `internal/config`: a private copy would be a fork of the most fragile code. Customers can read every line that runs in their account, which speeds up their security review. Same split the `pkg/controlplane` seam already uses (`pkg/controlplane/controlplane.go:1-11`). A self-hoster can run a "split" cell with their own orchestrator in another VPC, which is useful on its own. |

## 3. What the code has today

### 3.1 Roles and the orchestrator/agent split

- Orchestrator nodes (`server` role) run Raft and hold the placement FSM. Workers and ingress nodes run
  `Agent`: they gossip, take forwards, and send every placement read and
  write to the orchestrator over authenticated RPC. They hold no FSM
  (`internal/cluster/cluster.go:13-19`).
- Once a sandbox is placed on a worker, its state and lifecycle stay there
  in local SQLite. Calls for it are reverse-proxied to the owner over mTLS
  (`internal/cluster/cluster.go:21-25`, `internal/cluster/forward.go:167`).
- Ports: Raft 7000, gossip 7001 (UDP and TCP), internal mTLS 7002, join
  7003 (`internal/cluster/join.go:71-74`).

This is the split we need. The work is to make it run across two networks
that trust each other only partly.

### 3.2 The managed seam

- `pkg/controlplane` declares `Validator` (caller tokens), `Reporter`
  (usage samples), `Admitter` (create gate), `EnforcementFor` /
  `FleetController` (stop, restore, delete by owner), `Witness` and
  `AuditExporter` (`pkg/controlplane/controlplane.go:143-291`).
- `daemon.Run(ctx, logger, makeProvider)` takes a `ProviderFactory`
  (`pkg/daemon/daemon.go:73`, `:88`). Config comes from `SB_FLEET_ENABLED`,
  `SB_FLEET_ENDPOINT`, `SB_FLEET_TOKEN`, `SB_FLEET_CONTRACT_REFRESH`
  (`internal/config/config.go:2429-2452`). `cmd/sandboxd` passes `nil`, so
  the open-source build is the no-op.
- The private build is `aerol-ai/microvm-billing` (`cmd/sandboxd-managed`,
  `internal/avmctl`). It implements validate, report, standing and
  enforcement against `/api/microvm/contract`, `/api/auth/info` and
  `/api/microvm/standing`. **It pins `github.com/aerol-ai/microvm v0.5.2`**;
  `main` is at v0.7.12. The seam has grown since (Admitter, Witness,
  AuditExporter, roles), so the private build is stale.
- That build was designed for the vendor-hosted SaaS, where Aerol runs every
  node. It ships usage through a local fluent-bit sink. Nothing in it opens
  a link or manages remote machines.

### 3.3 Install and upgrade

- **Operator** (`operator/`): CRDs `AerolCluster` and `AerolNode`. It
  makes one plain Pod per node; roles are orchestrator (sandboxd role
  `server`), gateway (sandboxd role `ingress`) or worker (`operator/internal/controller/podspec.go:183`,
  `:367-399`). Order: admin secret, Services, orchestrator pods, bootstrap on
  the first of them (`server-0`), gateways, workers, upgrade
  (`operator/internal/controller/cluster_controller.go:111-221`).
- **No remote orchestrator.** `servers.count` (the orchestrator size) must be 3 or 5
  (`cluster_controller.go:234-236`). The API URL is the in-cluster Service
  (`cluster_controller.go:286-288`). Workers advertise their pod IP. A
  joining pod proves itself to the operator with its ServiceAccount token;
  the operator checks it with a TokenReview, then mints a 10-minute join
  token through the orchestrator's API with the admin secret it made at bootstrap
  (`operator/internal/controller/identity.go:30-43`). The TokenReview still
  works in the customer's cluster; only the mint call has to reach a remote
  cell.
- **Upgrades.** Raising `spec.version` makes the operator call the leader's
  rollout API. The leader marks each node's turn and the operator swaps the
  pod's images in place, by tag (`operator/internal/controller/upgrade.go:43-111`,
  `internal/cluster/rollout_operator.go:1-16`). On VMs the leader pushes
  stage, apply and finalize to each node on 7002
  (`internal/cluster/rollout_driver.go:1371-1395`).
- **Version skew.** Orchestrator nodes may be newer than workers until finalize. After
  it, a worker below the active version gets no placements
  (`internal/cluster/active_version.go:16-45`). A newer worker may join.
- **Artifact checks.** `pkg/release` carries metadata, not signatures. Node
  downloads are checked against `checksums.txt` from the same source. The
  EKS stack ends with `aerolvm k8s verify --skip-signatures`
  (`packaging/eks/aerolvm-eks.yaml:1705`). Images are pinned by tag, not
  digest.
- **EKS stack.** Builds VPC, EKS, IAM (Pod Identity for Karpenter), and a
  CodeBuild installer that runs helm. Clean create in ~22-25 min, clean
  delete in ~17 min (live runs, 2026-11-17).

### 3.4 Tenancy

- `OwnerRef` is the only tenant key: `""` for the operator, `team:<name>`,
  or an opaque managed account key. It is enforced through `ownerScope()`
  and `enforceOwner`, which answers 404 to foreign callers
  (`internal/service/owner_scope.go:22-95`).
- **Nothing sits above it.** There is no org, account or fleet id. One
  cluster is one operator. Cluster ID is the CA cert hash
  (`internal/cluster/join.go:822`).
- Roles: viewer and runner can be bound to one team; auditor and admin need
  fleet scope (`pkg/controlplane/permission.go:54-88`). A managed
  `Validator` can grant only viewer or runner
  (`pkg/controlplane/principal.go:197-232`). Customer SSO
  (`SB_IDENTITY_ENABLED`) and a vendor `Validator` cannot run on the same
  daemon (`pkg/daemon/identity_guard.go:28-40`).
- Per-team quotas exist (`max_sandboxes`, `max_cpu`, `max_memory_mb`), are
  decided by the Raft leader in a cluster, and count `team:` owners only
  (`internal/cluster/fsm_team_quotas.go:72-80`).

### 3.5 Cells

- C16 cells mask a cell number into each sandbox id with a shared key
  (`internal/service/sandbox_id_cell.go:33-72`). A wrong cell answers 421
  with `X-Aerolvm-Cell-Endpoint` (`pkg/api/clusterroute/forward.go:282-294`).
  All five SDKs follow it once and cache it
  (`sdk/go/internal/apiclient/cells.go`).
- Good fit for "one customer, several regions": each region is a data
  plane with its own control cell, and the cells form one federation with a
  key only that customer's cells share. Not a fit for "route a create to
  the right customer": creates are not redirected, and the key would be
  shared across customers.

## 4. What blocks the split today

Each gap names the code that causes it. The phase that closes it is in
brackets.

**G1. The orchestrator opens connections to workers. [Phase 1]**

| Call | Who dials whom | Where |
|---|---|---|
| Gossip, both ways | every node to every node, UDP + TCP 7001 | `internal/cluster/gossip.go:609` |
| Capacity pull, every 5 s, 300 ms quick try then 2 s | every orchestrator node to every worker | `internal/cluster/capacity_lease.go:15-40`, `client.go:419` |
| On-demand capacity fetch during a create | leader to target worker | `internal/cluster/capacity_lease_ondemand.go:1-30` |
| Rollout steps; upgrade prepare | leader to every node | `rollout_driver.go:1371-1395`, `upgrade_prepare.go:52-66` |
| Evacuate / decommission moves | leader to source and target workers | `decommission.go:540-561` |
| Audit export status | orchestrator node to node | `audit_export_status.go:52-66` |
| Join dial-back on Raft, gossip, internal ports | orchestrator node to joiner | `join.go:854-900` |

Good news: nearly every HTTP call from the orchestrator to another node goes through one
seam, `PeerDialMember` / `ClientForPeer` (`internal/cluster/client.go:550-554`,
`peer_dial.go:29-44`). One transport that sends those requests back over a
connection the node opened fixes most of the list in one place.

**G2. Gossip is also authorization. [Phase 1]**
The internal listener refuses any peer its own gossip does not see alive
(`internal/cluster/client.go:410-414`, `internal_server.go:196-208`). Agents
also find the orchestrator through gossip (`internal/cluster/agent.go:2033-2042`).
Removing gossip between the two networks breaks every worker-to-orchestrator call,
not only the orchestrator-to-worker ones. Membership needs a second source: "this
node has a live link".

**G3. A lost link looks like a dead fleet. [Phase 3]**
- About 16 s after its last good read, a worker freezes its recreate-policy
  sandboxes (ownership lease = grace / 2;
  `internal/cluster/dead_owner.go:22-27`,
  `internal/service/ownership_lease.go:25-60`).
- 30 s after gossip calls a node dead, the leader moves its recreate-policy
  sandboxes and orphans the rest; other nodes then answer 410 for them
  (`dead_owner.go:14-20`, `:178-330`).
- On reconnect, the worker claims its orphans back and destroys copies that
  moved. It heals, but a 1-minute blip on Aerol's side would give customers
  a minute of 410s and frozen HA sandboxes.

**G4. One key ring on every node. [Phase 4]**
`SB_CREDENTIAL_ENCRYPTION_KEY` (or its wrapped file) is required on every
cluster node (`internal/config/config.go:3731-3740`, `:4465-4490`). It seals
`sandbox_env`, registry auth, mounts, toolbox tokens, the egress inspection
CA key, snapshot-move bundles, the orchestrator's signing seed and the
cloud-identity keys. KMS, Vault and PKCS#11 wrap the per-row keys of
`cluster_secrets` only; they do not replace this ring for the other rows.

**G5. The orchestrator signs for sandboxes. [Phase 4]**
Only orchestrator nodes hold the signing seed (`internal/cluster/fsm_server_signing.go:12-19`).
Owners ask an orchestrator node to sign sandbox tokens and cloud-identity tokens
(`internal/cluster/server_signing.go:16-28`).

**G6. The placement FSM holds the redacted create request. [Phase 4]**
`RedactClusterSecrets` removes env, the registry password and mount
credentials (`internal/service/cluster_secrets.go:2619-2651`). It keeps the
image, **command**, name, tags, mount sources and options, egress
hostnames, custom domains, the registry username, and (for confidential
sandboxes) the sealed-env ciphertext. The spec rides in the Raft log, capped
at 4 KiB (`internal/cluster/recovery_replication.go:25`). A command or a tag
can hold a secret.

**G7. A create makes at least five sequential calls to the orchestrator. [Phase 1 spike, Phase 3]**
Entered at a worker: select-placement (`internal/cluster/agent.go:605`),
reserve (`pkg/api/clustercreate/clustercreate.go:480`, then a Raft commit),
the target's `ReservedSecretBinding` read on the leader
(`pkg/api/clustercreate/overlap.go:187`), `PlacementOf` for the size check
(`internal/service/service.go:2926`), and promote (same `overlap.go`, then a
Raft commit). A recreate-policy create adds an ownership read
(`requireOwnershipToStart`, `internal/service/service.go:2950`).

**G8. The operator cannot point at a remote orchestrator. [Phase 2]**
See 3.3: fixed orchestrator size, in-cluster URLs, a TokenReview-based join.

**G9. Nothing checks signatures on what an upgrade installs. [Phase 0]**
See 3.3. Today the operator of a cluster upgrades it. In the managed model
Aerol pushes the version, so the customer must be able to check what runs
in their account.

**G10. Orchestrator nodes are admin, and nothing keeps them off data routes. [Phase 4]**
An orchestrator peer gets `RoleAdmin` and fleet scope
(`pkg/controlplane/principal.go:135-149`). Orchestrator nodes take operator tokens
(`pkg/api/server.go:199`) and no rule refuses sandbox routes on them. Once
the link lets the orchestrator reach a worker, an orchestrator node could call exec on a
customer sandbox unless a rule refuses it.

**G11. Usage is not billing-grade. [Phase 7]**
Samples carry no fleet or node id. The per-sandbox cursor lives in memory, so
a restart can overlap or skip a window under a different `EventID`
(`internal/service/usage.go:96-108`, `:170-180`). A failed `Report` drops
the batch (`usage.go:85-93`).

**G12. The API edge needs the orchestrator to route. [Phase 3]**
A call for an existing sandbox that lands on a node other than its owner
costs up to two orchestrator lookups unless the owner cache hits
(`pkg/api/clusterroute/forward.go:139-170`, `internal/cluster/owner_cache.go`).
Ingress already has a placement feed and keeps routing during an orchestrator
outage, but marks recreate rows "in flux" (`agent_placement_feed.go:19-40`).

## 5. Target design

### 5.1 Picture

```mermaid
flowchart LR
  subgraph AEROL["Aerol cloud, region R"]
    FM["Fleet manager<br/>orgs, billing, versions, console"]
    LE["Link endpoint<br/>TLS 443"]
    CC["Control cell for customer A<br/>orchestrator: 3 nodes, Raft"]
  end
  subgraph CUST["Customer A account, region R"]
    OP["aerolvm operator"]
    GW["Gateways<br/>API, ingress, SSH, signer"]
    WK["Workers<br/>sandboxes"]
    KMS["Customer KMS key"]
  end
  APP["Customer app, SDK, CLI"] --> GW
  GW --> WK
  CUST -- "outbound link only" --> LE
  LE --> CC
  FM --> CC
  GW --> KMS
  WK --> KMS
```

### 5.2 Parts

| Part | Where | What it is |
|---|---|---|
| Control cell (the orchestrator) | Aerol, one namespace per customer data plane | 3 orchestrator nodes (`sandboxd`, `server` role) in a new `control-only` operator shape: Raft, placement, membership, rollout leader, quotas, token records. No gateways, no workers, no sandbox routes. |
| Link endpoint | Aerol, per AWS region | A TLS listener on 443 (an NLB, and optionally a PrivateLink endpoint service). Routes each link to its control cell by SNI. Can be the orchestrator nodes' own listener. |
| Fleet manager | Aerol, private | Orgs, self-serve sign-up and trials, data planes, control-cell lifecycle (creates the `AerolCluster`), enrollment tokens, desired versions, billing ingest, standing. Grows out of `microvm-billing`. |
| Data plane | Customer account | A Kubernetes cluster: EKS from the stack in managed mode, or any cluster through Helm (D9). Operator in remote mode. Gateways (API edge, ingress, SSH gateway, token and identity signer). Workers. Data ring wrapped by the customer's KMS key. |
| Link | Customer to Aerol | Each gateway and worker keeps one outbound mTLS session to each orchestrator node of its cell. Requests flow both ways over it. The operator uses plain outbound HTTPS. |

Inside the data plane, gateways and workers gossip with each other as today
(a gossip pool of their own, with its own key). Worker-to-worker traffic
(forwards, moves, secret fan-out, audit reads) stays inside the customer's
VPC. Orchestrator nodes gossip only with each other.

### 5.3 What may cross the link

The link carries the messages below and nothing else. Phase 4 adds a test
that fails if a sandbox data route can be reached through it.

| Direction | Message | Contents |
|---|---|---|
| node to cell | hello, heartbeat | node id, role, version, internal URL, data-plane host |
| node to cell | capacity push | labels, zone, slots, CPU / memory / disk budget |
| node to cell | placement calls | reserve, place, promote, delete, ports, custom hostnames, lease reads, owner watcher, placement feed, deny mirror, token mirror, quotas |
| node to cell | usage | per-sandbox samples: CPU, memory, running time (no names) |
| node to cell | audit heads (optional) | hashes only |
| cell to node | commands | rollout steps, evacuate, drain, upgrade prepare, export status |

Never on the link: env values, registry and mount credentials, exec, file,
session, PTY, SSH and code-interpreter bytes, preview / TCP / TLS traffic,
images, templates, snapshots, WASM checkpoints, audit events, sandbox logs,
signing seeds.

Metadata that does reach Aerol in v1: sandbox ids, owner refs, names (owner
qualified), sizes, runtimes, image refs, placement rules, failover policy,
exposed ports, custom hostnames, egress hostnames, and (until Phase 4c) the
command and tags. This must be stated plainly in the customer docs.

### 5.4 Trust model

Aerol can: decide placement, refuse creates (quota, non-payment), stop the
link, choose which version runs next, see the metadata above.

Aerol cannot: open the data ring, sign a sandbox or cloud-identity token,
call a sandbox data route, read anything listed under "never" above.

Aerol still ships the binaries. That risk is reduced, not removed: signed
releases, digest-pinned images, an approval gate before a data-plane
upgrade, and a version pin the customer controls (Phase 0 and 7).

### 5.5 Failure behaviour (target)

| Event | Running sandboxes | API calls on them | Creates | Recovery |
|---|---|---|---|---|
| Link down < grace | keep running | served from the gateway's placement feed and owner cache | 503 `orchestrator_unreachable` + Retry-After | none needed |
| Link down for the whole data plane, any length | keep running; recreate-policy ones freeze at lease expiry | as above, except frozen ones (503) | 503 | brake holds: nothing orphaned or moved; thaw on reconnect |
| One worker's link down, data-plane peers see it alive | keep running | served | placed elsewhere | witness says "alive": no move |
| One worker really dead | gone | 503 then 410 for non-HA; HA ones recreated | placed elsewhere | as today |
| Control cell quorum lost | as "link down" | as "link down" | 503 | `recover-quorum` runbook |

## 6. Phases

Effort uses the TODOS scale: human / Claude Code, S < 1 week, M 1-3 weeks,
L > 3 weeks. Every cluster change follows CLAUDE.md: regression test next to
the file it changes, a PR call-out on split brain, replay safety, leader
change and single-node behaviour, and a no-op when cluster mode is off.

### Phase 0. Fix first (in parallel with Phase 1)

See Section 7 for the full list. The ones that gate later phases:

1. **Verify what an upgrade installs** (G9). Cosign-verify images in the
   operator before a swap; pin by digest in `ReleaseImage`
   (`operator/internal/controller/podspec.go:194`); verify the release
   signature, not only `checksums.txt`, in `internal/nodeupgrade`. Drop
   `--skip-signatures` from the EKS stack. File as one issue. human M / CC S.
2. **Re-pin `microvm-billing` to the current release** and adopt
   `Admitter`, `Witness` and roles. human S / CC S. This is for the
   vendor-hosted SaaS. BYOC does not need the managed `sandboxd` build:
   login is the customer's own (Q6, D12).
3. **Live EKS rerun** of the density and slot fixes #1877-#1879 and
   #1886-#1888, which are untested live. The managed stack builds on them.
4. **#1793** test images from ECR Public, so the live runs in Phase 8 do
   not fail on Docker Hub limits. human S / CC S.
5. **#1792** Firecracker sandboxes from templates built on v0.7.7 have no
   DNS. Firecracker is in v1 (Q7).

### Phase 1. The link

Goal: a node in network B serves a cell whose orchestrator sits in network A,
with only outbound TCP 443 from B to A.

0. **Spike (one week, first).** Two Docker networks on one machine,
   iptables allowing only B to A on one port, `tc netem` at 1, 10 and 40 ms.
   Measure create p50/p99 per runtime with today's code over a plain TCP
   proxy. The numbers decide whether D3 is a hard rule and whether item 6
   below is needed before GA.
1. **Link session** (new `internal/cluster/link*.go`). The node dials each
   control endpoint over TLS with its node certificate, then opens a
   multiplexed session (HTTP/2 from `golang.org/x/net`, already a
   dependency; or a stream multiplexer, chosen in the spike). The orchestrator node
   checks the `node:<id>` and role SANs (`internal/cluster/tls.go:98`),
   registers the session by node id, and pings it every second.
2. **Reverse dial.** `PeerDialMember` gets a transport whose `DialContext`
   opens a stream on that node's session when the node is "linked". The
   existing node-pinned mTLS runs inside the stream, so no handler changes.
   This fixes the capacity pull, on-demand fetch, rollout, prepare,
   evacuate and export-status calls together.
3. **Node-to-orchestrator calls ride the same session.** One egress rule, one
   port.
4. **Membership from links.** A `MembershipSource` that merges gossip
   members (orchestrator nodes) and linked members (remote nodes, metadata from the
   hello). `SetPeerAuthorizer` accepts "gossip alive OR link alive"
   (`client.go:410-414`). `Agent.controlPlaneMembers` reads linked orchestrator nodes
   instead of the gossip index (`agent.go:2033-2042`).
5. **Join without dial-back.** For remote roles, admission waits for the
   joiner's first link instead of dialing it (`join.go:854-900`). The join
   answer lists the control endpoints. The gossip key in the answer is the
   data plane's own, not the orchestrator's.
6. **Capacity push.** Nodes push their snapshot to every orchestrator node over the
   link every 5 s. This removes the 300 ms quick-probe race over a WAN
   (`capacity_lease.go:15-40`). Keep the pull for flat clusters.
7. **Fewer create round trips (if the spike says so).** Return the secret
   binding and the placement row with the reserve answer, so the target
   skips two reads (G7). This is a boot-path change: use
   `/touch-create-sandbox` and call out the latency in the PR.

Tests: session auth (wrong node id, wrong role, expired cert, revoked node
in the deny list), re-dial and backoff, an orchestrator node restart, a stream limit,
membership merge, the authorizer table, join with no dial-back. Lab test:
the spike harness becomes `integration-tests/byoc-lab/` (Docker, no AWS).

Effort: human L / CC M. Exit: lab cell with the orchestrator in A and gateways and
workers in B creates, execs, previews, drains, upgrades and fails over with
only outbound 443 from B.

### Phase 2. Remote orchestrator mode

1. **sandboxd settings.** `SB_CLUSTER_ORCHESTRATOR=remote` and
   `SB_CLUSTER_ORCHESTRATOR_ENDPOINTS=...` on gateways and workers. Refuse the
   `server` (orchestrator) role in remote mode. On orchestrator nodes, `SB_CLUSTER_LINK_LISTEN` and
   `SB_CLUSTER_SERVE_SANDBOX_ROUTES=false` (D5). Config tests for every
   refusal.
2. **Operator, customer side.** `AerolCluster.spec.orchestrator.remote
   {endpoints, caBundleSecret, enrollmentSecret}`. Skip the orchestrator pods and
   the bootstrap. Allow `servers.count: 0` only in remote mode. Keep the
   operator's TokenReview check on joining pods
   (`operator/internal/controller/identity.go:30-43`), but send
   `MintJoinToken` to the remote cell with the enrollment credential
   instead of the local admin secret. Point `apiURL` and the rollout calls
   at the remote endpoint (`cluster_controller.go:286-288`).
3. **Operator, Aerol side.** A `control-only` shape: orchestrator pods, the link
   listener Service, no gateways or worker pools. Validation allows
   `gateways: 0` and empty `workerPools` only in this shape.
4. **Chart.** `cluster.orchestrator.remote.*` values; CI renders both modes.

Tests: operator unit tests for both shapes; a two-kind-cluster lab
(Aerol cluster, customer cluster) joined through a port-forwarded link.

Effort: human M / CC M.

### Phase 3. Partition safety and static stability

1. **Mass-death brake** in `dead_owner.go`. If more than a set share of a
   cell's workers (default 50 %) go dead inside one window, hold every
   eviction and orphaning until the share drops. Count it, audit it, alert
   on it. Same idea as Kubernetes' node-lifecycle controller, which stops
   evicting in an unhealthy zone.
2. **Data-plane witness.** Gateways report, over the link, which workers
   their own gossip sees alive. The leader treats a worker as dead only when
   its link is gone and the gateways also lose it. If no gateway reports,
   the brake rule applies. This is the operator's existing
   "views disagree" idea (`operator/internal/controller/decommission.go`,
   see #1889) moved into the orchestrator.
3. **A slower clock for remote cells.** A remote-mode default for
   `SB_DEAD_OWNER_GRACE` (proposal: 120 s, lease 60 s). It trades slower
   failover for fewer false freezes over a WAN. Document the failover time.
4. **Serve what can be served.** With the cell unreachable, gateways route
   calls for existing non-recreate sandboxes from the placement feed and the
   owner cache (G12). Calls that need a Raft write answer 503
   `orchestrator_unreachable` with Retry-After. `/health` reports the link
   state without failing liveness.
5. **#1890** (a late event can act on a new sandbox with the same id):
   failover recreates with the same id happen more when links flap.

Tests: brake table tests (share, window, recovery), witness tests (link
dead + witness alive means no move), lab chaos: cut the link for 1 min,
10 min and 1 h; assert nothing is orphaned, nothing runs twice, exec and
preview keep working, creates get 503, and everything heals.

Effort: human M / CC M. Fragile area: PR call-outs required.

### Phase 4. Trust split

a. **Two key rings** (D6). Split `s.cipher` users into data-ring rows
   (env, registry, mounts, toolbox tokens, egress CA, move bundles,
   `cluster_secrets`, sandbox-token keys, the audit exec-digest HMAC) and
   control-ring rows (whatever the orchestrator must open). In remote mode,
   `checkClusterCredentialKey` asks each role only for its own ring. The
   data ring uses `custody=wrapped` with a key the customer holds. On AWS
   the stack makes a KMS key and a key policy that lets only gateway and
   worker roles decrypt. Outside AWS the chart points at the customer's
   Vault or HSM (PKCS#11), which `pkg/secrets` already supports. Native
   Google Cloud KMS and Azure Key Vault are later work. Fragile: `/add-store-column` if any row changes shape;
   migration test from a single-ring cell.

b. **Data-plane signer** (D7). Gateways hold the signing seed, sealed by
   the data ring, and serve the sign calls that the orchestrator serves today
   (`server_signing.go:16-28`). The orchestrator keeps publishing public keys only.
   Close the TODOS JWKS-staleness item here (P3: a cut-off node serves an
   old JWKS for up to 30 min), because gateways become the issuer.

c. **Sealed spec** (G6). Store a clear "placement view" (resources,
   runtime, GPU, placement rule, failover policy, image digest) plus the
   full redacted spec sealed by the data ring. Only a recreating worker
   opens it. Check the 4 KiB inline cap. Needs an FSM version gate and a
   replay test.

d. **Data-route wall** (G10). In remote mode, a request from an orchestrator
   principal is refused on every sandbox data route (toolbox, sessions,
   files, exec, SSH, preview, logs, snapshot export, WASM migrate). Pin the
   route list with a test that enumerates routes, in the style of
   `internal/service/owner_scope_callsites_test.go:92`, so a new route has
   to choose a side.

e. **Telemetry to Aerol.** An allowlist of `aerolvm_*` metrics with no
   owner or name labels (`internal/usagemetrics/meter.go:332` and
   `/debug/vars` `api_list_gate` stay local). Traces to Aerol, if any,
   drop `url.path` and hash principal ids.

f. **AOCR off** in remote mode unless the registry runs in the customer
   account (mirror, auto-import, snapshot and template push all send bytes
   or credentials to `aocr.aerol.ai` today; `internal/config/config.go:2327-2398`).

Effort: human L / CC M. Exit: an automated test proves each "Aerol
cannot" line in 5.4.

### Phase 5. Fleet manager and control-cell hosting (private)

1. Entities: org, data plane (cloud, region, account id, state), control
   cell (namespace, version, endpoints), enrollment token, desired version.
2. Create a control cell: an `AerolCluster` in the `control-only` shape on
   Aerol's EKS in the AWS region nearest the data plane (D3), Raft WAL on
   io2 (`SB_RAFT_WAL_DIR`, which met the p99 target), a link hostname, a
   backup schedule. Aerol adds an AWS region when its first customer near
   it signs up.
3. Issue a one-time enrollment token. The stack trades it for the
   operator's enrollment credential.
4. Regional link endpoint: one NLB per AWS region with TLS passthrough and
   SNI per cell, plus an optional PrivateLink endpoint service.
5. Standing and enforcement for BYOC (Section 11, Q5): non-payment stops
   new creates; it does not stop or delete sandboxes on the customer's
   machines unless the contract says so. Today's create gate, `Admitter`,
   runs on the node that makes the sandbox (`fleetAdmitter` in
   `internal/service/service.go`). In BYOC that node runs the customer's
   open-source build (D12), so the orchestrator refuses instead: a
   cell-wide "creates paused" switch in the FSM, with a reason (billing,
   maintenance), set by the fleet manager through the admin API.
   Self-hosters can use the same switch for a maintenance freeze.

Effort: human L / CC L.

### Phase 6. Customer onboarding and adoption

1. **EKS stack, managed mode.** New parameters: `EnrollmentToken`
   (NoEcho), `ControlEndpoint`, optional `PrivateLinkServiceName`,
   `Domain`. It creates the data-ring KMS key, the optional VPC endpoint,
   and installs the chart in remote mode. `AdminPrincipalArn` stays empty
   by default. A new optional parameter makes the scoped Aerol role (D10);
   it is off unless the customer turns it on.
2. **DNS and certificates.** Default: a subzone
   `<org>.<region>.<aerol domain>` delegated to a Route 53 zone the stack
   creates in the customer account; cert-manager does DNS-01 there with
   Pod Identity. The wildcard key never leaves the account. A customer can
   bring their own domain instead.
3. **Cloud identity.** The issuer URL is the gateway's hostname. The stack
   can create the IAM OIDC provider (today neither the stack nor Terraform
   does).
4. **SDKs.** No change: the customer sets the API URL to their gateway.
   Multi-region customers get a cell federation across their own data
   planes.
5. **Helm install into an existing cluster.** Not every customer wants
   a new EKS cluster from the stack, which takes about 22-25 minutes to
   build. The chart already installs into an existing cluster: the
   default install (privileged worker pods) or pod mode for clusters
   that allow no privileged pod, with fewer features
   (`charts/aerolvm/values.yaml`, `install`). Add the remote-orchestrator
   values (Phase 2 item 4) and an `enrollmentToken` value; a preflight
   check that says before install whether the cluster can run workers
   (privileged pods allowed, or a RuntimeClass for pod mode; the
   runtimes asked for; outbound 443 to the link endpoint); and the
   install steps in the docs. This is the v1 path for every cluster the
   stack does not build (D9). The preflight also checks the Kubernetes
   version, cert-manager, cgroup v2, `br_netfilter` and the key store
   (Vault or an HSM outside AWS), and on Firecracker pools KVM or Nitro
   Enclaves on the nodes. Pod mode cannot run Firecracker. This repo.
6. **Trial orchestrator (one node).** Three orchestrator pods for every
   free trial is the biggest cost of D2. Allow `servers.count: 1` in
   the `control-only` shape, marked as a trial: one Raft voter, its WAL
   on a persistent volume, no orchestrator failover. If its pod
   restarts, creates get 503 for that time and running sandboxes keep
   running (5.5). The operator already starts every cell with one
   orchestrator pod and adds the rest after bootstrap (`ensureServers` in
   `operator/internal/controller/cluster_controller.go`), so a trial
   becomes paid by raising the count to 3; test that path. Pack trial
   cells densely on Aerol's EKS. The size rule
   (`cluster_controller.go:234-236`) is in this repo; choosing trial or
   paid is the fleet manager's (private).
7. **Self-serve sign-up.** A customer signs up in Aerol's console, picks
   a cloud region, and gets a trial orchestrator and a one-time
   enrollment token in minutes, with no one at Aerol involved. The
   console offers two ways to connect: a CloudFormation quick-create
   link for the stack (item 1) with the endpoint filled in, where the
   customer pastes the token, or a `helm install` command (item 5). The
   fleet manager creates the cell (Phase 5 item 2, automated instead of
   by script) and turns a trial into a paid plan. Trial caps (most
   workers, most running sandboxes) are cell limits the orchestrator
   enforces: a new open-source setting, also useful to self-hosters.
   Console and fleet manager: private. Stack, chart and cell limits:
   this repo.

Effort: items 1-4 human M / CC S. Items 5-7 add human M / CC M.

### Phase 7. Upgrades, metering, operations

1. **Upgrade waves.** Control cells first, then data planes by ring
   (internal, canary, rest). The customer-side operator reads the desired
   version from its cell and runs the existing rollout. Customers can set a
   maintenance window, pin a version, or require approval. The skew rules
   in 3.3 already allow the orchestrator to lead.
2. **Metering** (G11, Q4). Bill each sandbox for its CPU, memory and
   running time. The worker already emits these as usage samples:
   `uptime`, `cpu_reserved` (vCPU-seconds), `mem_reserved`
   (memory-seconds), and live use (`internal/service/usage.go`). Rec.:
   bill on the reserved size (what the sandbox asked for) times running
   time. It is predictable for the customer, and the orchestrator knows
   every sandbox's size from placement. To make the samples billing-grade:
   - An open-source reporter that sends samples over the link to the
     orchestrator, which hands them to the fleet manager. Today only the
     managed build installs a reporter, and D12 keeps the customer side
     open source.
   - A data-plane id and a node id on every sample.
   - A durable per-sandbox cursor, so a restart neither counts a window
     twice nor skips one, and an `EventID` that stays the same on retry.
   - A durable outbox, so a failed send is retried, not dropped.
   - A check at the orchestrator. The customer runs the machines that
     measure, so the orchestrator flags a sample for a sandbox it never
     placed, or for more seconds than the sandbox existed. Worker
     vCPU-hours from capacity heartbeats stay as a second check.
3. **Health.** A per-data-plane summary over the link (node counts by
   version, capacity, error and refusal rates, link state) feeds Aerol's
   dashboards and pages.
4. **Support.** v1: Aerol sees control-cell state and the allowlisted
   metrics only. A customer-approved, time-boxed, audited break-glass
   channel is a later design.
5. **Runbooks:** link down, cell quorum lost (`recover-quorum`), data-plane
   re-enrollment, enrollment token leak, KMS key disabled by the customer
   (the existing key-custody full-stop path).

Effort: human M / CC M.

### Phase 8. Prove it

1. **Lab chaos matrix** in `integration-tests/byoc-lab/` (offline): link
   cuts, flaps, 40 ms latency, 2 % loss, orchestrator failover, leader change
   mid-create, worker death during a cut. This also covers issue #84's
   soak need for this topology.
2. **Live two-account run** (new scenario, costs money, operator-run): a
   control cell in an Aerol account, a data plane from the managed stack in
   a second account, linked over PrivateLink and over the internet. Then
   one run each on AKS and GKE: a data plane from the Helm install
   (Phase 6 item 5), its key in Vault, linked over the internet to a
   control cell in the nearest AWS region (D3). The EKS runs cover
   Firecracker both ways: one data plane on nested-virtualization nodes
   (`firecracker`) and one with `firecracker-nitro` (a cluster runs one
   Firecracker kind).
3. **Scale:** 100 control cells on one Aerol EKS cluster; one data plane
   with 50 workers.
4. **Docs:** a new `byoc.mdx` page (five-language tabs per CLAUDE.md),
   THREAT-MODEL.md update, the data list from 5.3 in plain words.

Exit (GA): all of the above green, and every row of 5.5 shown in the lab
and live.

### Milestones

| Milestone | Phases | What it proves |
|---|---|---|
| M1 lab split | 0 (items 1-2), 1, 2 | The split works with only outbound 443, on one laptop |
| M2 design partner | 3, 4 (a, b, d), 5 (manual cell creation by script), 6 (items 1-5) | Safe to run one customer: no false failovers, Aerol holds no customer keys |
| M3 GA | 4 (c, e, f), 5, 6 (items 6-7), 7, 8 | Self-serve onboarding, billing, upgrades in waves, proven live |

If the design partner pays during M2, metering (Phase 7 item 2) moves into
M2.

## 7. Existing issues: what to do first

The request also asked whether other work should come first. No open issue blocks
starting Phase 1. These should be done first or alongside, in this order:

| # | Item | Why it matters here | When |
|---|---|---|---|
| 1 | No signature check on upgrades; images by tag; `--skip-signatures` in the stack (no issue yet) | Aerol will push versions into customer accounts | Phase 0 |
| 2 | `microvm-billing` pinned to v0.5.2 | The private side starts from it | Phase 0 |
| 3 | EKS fixes #1877-#1879, #1886-#1888 untested live | The managed stack is built on them | Phase 0 |
| 4 | #1793 Docker Hub limits in live runs | Phase 8 live runs | Phase 0 |
| 5 | #1890 late runtime event acts on a new sandbox with the same id | Same-id recreates rise when links flap | Phase 3 |
| 6 | #1889 operator: a gossip disagreement hold can start early | Same logic family as the data-plane witness; the operator runs unattended in customer clusters | Phase 3 |
| 7 | TODOS: a cut-off node serves an old JWKS for up to 30 min (P3) | Cut-offs are normal in BYOC; gateways become the issuer | Phase 4b |
| 8 | TODOS: enforce the ownership lease when sandboxd is down on a VM (P1) | Needed before VM data planes; v1 is EKS (pod mode is covered) | Before VM data planes; keep P1 for self-hosted |
| 9 | #84 multi-node soak harness | Folded into the Phase 8 lab | Phase 8 |
| 10 | #1792 Firecracker templates built on v0.7.7 have no DNS | Firecracker is in v1 (Q7) | Phase 0 |

Not affected: #1857 (raft race, upstream, CI only), #1856 (snapshot list
follow-ups), custom domains #126-#132, #117-#123, #145, #148, #176, #83.

## 8. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| The link touches membership and authorization, the most fragile code | Regressions in self-hosted clusters | Off by default; flat clusters keep gossip-only paths; regression tests next to each file; the lab runs both modes in CI |
| Availability now depends on Aerol | An Aerol outage stops creates | Static stability (5.5); multi-AZ control cells; a published SLO |
| Latency | Creates slower than self-hosted | D3 same region; Phase 1 item 7 |
| AKS and GKE customers are farther from their orchestrator | Slower creates than on EKS in the same region | The nearest AWS region; the Phase 1 spike's 1, 10 and 40 ms runs show the cost; host in Azure and Google Cloud later if it is too slow |
| Cost: 3 orchestrator pods per customer | Thin margin on small and trial customers | A one-node trial orchestrator, packed densely (Phase 6 item 6); small pods |
| Metadata in Aerol's FSM | Some buyers will object to command and names leaving | Phase 4c sealed spec; document 5.3 |
| Aerol ships the binary | Trust is reduced, not removed | Signatures, digests, approval gate, version pin |
| Harder support | Slower debugging without data access | Health summary; later break-glass design |
| Firecracker needs KVM or Nitro machines | Metal costs more; not every machine type can nest; AKS and GKE untested | `firecracker-nitro` on ordinary EC2; the preflight says which pools can run it; containers and gVisor stay the default |
| Usage is measured on the customer's machines | A data plane could under-report | The orchestrator checks samples against its own placement records (Phase 7 item 2) |

## 9. Not in v1

- A shared multi-customer Raft (D2).
- Aerol-hosted API edge for BYOC customers (D5). The vendor-hosted SaaS
  stays a separate product on the existing managed build.
- VM (non-Kubernetes) data planes. Firecracker is in v1 (D9).
- Orchestrators hosted in Azure or Google Cloud (D3).
- Native Google Cloud KMS and Azure Key Vault, and Google's and Azure's
  private links. In v1, Vault or an HSM and the internet link cover
  those clouds (D9).
- A required vendor role. The Aerol role stays optional, and AWS only
  (D10).
- A global front door that routes a create to the right customer.

## 10. Where the code goes

Every row but the last is in this repo (D12).

| Area | Files |
|---|---|
| Link, membership, reverse dial | `internal/cluster/link*.go` (new), `peer_dial.go`, `client.go`, `agent.go`, `internal_server.go`, `join.go`, `capacity_lease.go` |
| Brake, witness, remote clocks | `internal/cluster/dead_owner.go`, `internal/service/ownership_lease.go`, `internal/config/config.go` |
| Static stability | `pkg/api/clusterroute/forward.go`, `internal/cluster/owner_cache.go`, `agent_placement_feed.go` |
| Key rings, signer, sealed spec, route wall | `internal/config/config.go`, `pkg/secrets`, `internal/service/server_signing.go`, `identity.go`, `cluster_secrets.go`, `internal/cluster/fsm*.go`, `pkg/api/server.go` |
| Operator and chart | `operator/api/v1alpha1/aerolcluster_types.go`, `operator/internal/controller/cluster_controller.go`, `podspec.go`, `upgrade.go`, `charts/aerolvm` |
| Stack | `packaging/eks/aerolvm-eks.yaml`, `integration-tests/safety/eks_stack_test.go` |
| Lab and live tests | `integration-tests/byoc-lab/` (new), `integration-tests/suite/` |
| Helm install, preflight | `charts/aerolvm`, `cmd/aerolvm/k8s.go` |
| Trial size, cell limits, pause creates | `operator/internal/controller/cluster_controller.go`, `internal/cluster/fsm*.go`, `internal/config/config.go` |
| Private | `aerol-ai/microvm-billing` (fleet manager, console, sign-up, billing, orchestrator hosting, link endpoint) |

## 11. Questions for the owner (all answered 2026-12-19)

1. **D1, decided 2026-12-19:** Aerol hosts the orchestrator (the control
   cell). The customer runs gateways and workers. Running the whole cell in
   the customer's account stays what it is today: self-hosted.
2. **Link path for v1 on AWS, decided 2026-12-19:** both. Public TLS 443
   by default, PrivateLink for customers who ask. Outside AWS, v1 uses
   public TLS 443 (D9).
3. **Metadata, decided 2026-12-19:** yes. Command and tag text may sit in
   Aerol's FSM for the design partner, said plainly in the customer docs
   (5.3). The sealed spec (4c) ships before GA.
4. **Billing unit, decided 2026-12-19:** per sandbox: its CPU, memory
   and running time (Phase 7 item 2).
5. **Non-payment, decided 2026-12-19:** block new creates only; running
   sandboxes keep running (Phase 5 item 5).
6. **Login, decided 2026-12-19:** the customer's own SSO, checked at their
   gateways, with the identity file managed from Aerol's console. No
   private code runs on the customer's side (D12).
7. **v1 runtimes, decided 2026-12-19:** all of them, now, Firecracker
   included (D9).
8. **Vendor IAM role, decided 2026-12-19:** optional. Aerol asks for a
   scoped role when it makes things easier for the customer (D10).
9. **Orchestrators for other clouds, decided 2026-12-19:** for now Aerol
   hosts every orchestrator on AWS, in the region nearest the data plane
   (D3). Azure and Google Cloud hosting comes later.
