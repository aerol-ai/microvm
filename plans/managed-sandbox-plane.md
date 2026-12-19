# Managed sandbox plane (BYOC): Aerol runs the orchestrator, the customer's cloud runs the sandboxes

Status: draft plan for review (2026-12-18). The owner answered every
open decision on 2026-12-19; each is marked "decided" in Section 2 and
Section 11. Nothing here is built.
Every fact about today's code was read on `origin/main` at `c7551530c` and
cites a file and line. The citations in files changed since were rechecked
at `55196f15e` and again at `d65261769`. Line numbers can drift by a few lines on newer `main`.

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
| D3 | **For now the control cell runs on AWS, in the region nearest the data plane.** For EKS that is the same region. For AKS and GKE it is the closest AWS region, over the internet. Hosting in Azure and Google Cloud comes later. | **yes, decided 2026-12-19** | A create entered at a worker makes at least five sequential calls to the orchestrator (Section 4, G7). At 1 ms (same region, PrivateLink) that is ~5-10 ms. At 40 ms (cross-region) it is 200 ms+, which erases the 19-34 ms WASM and Firecracker create times. |
| D4 | **Every connection starts in the customer's network** ("outbound only", one TCP port, 443). Aerol never dials in. | yes | This is the rule BYOC buyers ask for. Today the orchestrator dials workers in four ways (Section 4, G1), so this needs a link with a reverse channel (Phase 1). |
| D5 | **The API edge lives in the customer's account.** SDKs, CLI, MCP and the `/daytona`, `/e2b`, `/runloop` facades talk to the customer's gateways. The control cell serves no sandbox routes. | yes | The create body carries plaintext env at the edge (`pkg/api/clustercreate/clustercreate.go:242-262`). Exec, files, sessions and SSH bytes pass through whichever node is the edge (`internal/cluster/forward.go:119-148`). If an orchestrator node were the edge, those bytes would pass through Aerol. |
| D6 | **Two key rings.** A *data ring* (customer only, wrapped by a key the customer holds: AWS KMS, or HashiCorp Vault or an HSM outside AWS) on gateways and workers. A *control ring* (Aerol only) on the orchestrator. | yes | Today one shared key ring is required on every node, orchestrator nodes included (`internal/config/config.go:3743-3752`, `:4477-4502`). It seals env, registry auth, mounts, toolbox tokens, egress CA keys and move bundles. With D1 that key would sit in Aerol's cloud. |
| D7 | **Sandbox tokens and cloud-identity tokens are signed in the data plane**, not by the orchestrator. | yes | Today only orchestrator nodes hold the signing seed (`internal/cluster/fsm_server_signing.go:12-19`). It signs `avmst_` sandbox tokens and seals the cloud-identity keys. A signer in Aerol's cloud could mint a token that opens a customer sandbox, or one the customer's AWS account trusts. |
| D8 | **A lost link is not a dead fleet.** The control cell must not orphan or move sandboxes because it cannot hear the data plane. | yes | Today the leader moves or orphans a node's sandboxes 30 s after its gossip calls the node dead (`internal/cluster/dead_owner.go:14-27`). A cut link would look like every worker dying at once. Phase 3 adds a brake and a data-plane witness. |
| D9 | **v1 scope: any Kubernetes 1.30+ cluster, installed with the Helm chart.** EKS is the tested path, with the one-click stack in a "managed" mode. AKS and GKE each get a live run next (Phase 8). Outside AWS, the customer's key sits in HashiCorp Vault or an HSM (PKCS#11), and the link is TLS on 443 over the internet. Runtimes: all of them, now (Q7): containerd, gVisor (the stack's default), WASM and Firecracker. Firecracker runs as `firecracker` (KVM, on metal or nested-virtualization nodes) or `firecracker-nitro` (ordinary EC2 machines); on AKS and GKE only where the machines offer KVM, untested until a live run. V8 isolates keep today's default (off). VM (non-Kubernetes) data planes come later. | **yes, decided 2026-12-19** | The chart already installs into a cluster the customer runs: EKS, AKS, GKE or kind (`docs/src/content/docs/kubernetes/index.mdx`), and CI runs it on kind. What it needs is generic: Kubernetes 1.30+, cert-manager, Linux nodes with cgroup v2 and `br_netfilter`, and privileged worker pods or pod mode. Only the setup stack, AWS KMS and PrivateLink are AWS-only. The wrapped key already works with `awskms`, `vault` or `pkcs11` (`internal/config/config.go:3767-3780`), and sandbox cloud identity already works with AWS, Google Cloud and Azure (`docs/src/content/docs/sandbox-cloud-identity.mdx`). The operator, chart and stack were run live on EKS (`packaging/eks/aerolvm-eks.yaml`), and Firecracker already runs on EKS both ways (`docs/src/content/docs/hardware-isolation-on-eks.mdx`). Pod mode already fences pods when the ownership lease runs out; the VM path does not yet (TODOS "Enforce the ownership lease when sandboxd is down on a VM", P1). |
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
  (`internal/config/config.go:2440-2463`). `cmd/sandboxd` passes `nil`, so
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
  (`operator/internal/controller/cluster_controller.go:121-231`).
- **No remote orchestrator.** `servers.count` (the orchestrator size) must be 3 or 5
  (`cluster_controller.go:244-246`). The API URL is the in-cluster Service
  (`cluster_controller.go:296-298`). Workers advertise their pod IP. A
  joining pod proves itself to the operator with its ServiceAccount token;
  the operator checks it with a TokenReview, then mints a 10-minute join
  token through the orchestrator's API with the admin secret it made at bootstrap
  (`operator/internal/controller/identity.go:30-43`). The TokenReview still
  works in the customer's cluster; only the mint call has to reach a remote
  cell.
- **Upgrades.** Raising `spec.version` makes the operator call the leader's
  rollout API. The leader marks each node's turn and the operator swaps the
  pod's images in place, by tag (`operator/internal/controller/upgrade.go:46-97`, `:142-167`,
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
  digest. The release workflow does sign images with cosign, and
  `aerolvm k8s verify` checks that signer and issuer
  (`cmd/aerolvm/k8s.go:74`, `:1816-1823`); the stack turns that check off,
  and the operator does not run it before it swaps an image.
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
  with `X-Aerolvm-Cell-Endpoint` (`pkg/api/clusterroute/forward.go:543-555`).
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
also find the orchestrator through gossip (`internal/cluster/agent.go:2052-2061`).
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
cluster node (`internal/config/config.go:3743-3752`, `:4477-4502`). It seals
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
Entered at a worker: select-placement (`internal/cluster/agent.go:618`),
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
(`router.serve`, `pkg/api/clusterroute/forward.go:153-175`, `internal/cluster/owner_cache.go`).
Since #1903, a call a worker turns down ("not here") is routed once more
from the leader's copy, and a delete for an unknown id asks the leader
first (`readsFor`, `forward.go:262-292`; `internal/cluster/leader_lookup.go`).
Each of those reads crosses the link in BYOC.
Ingress already has a placement feed and keeps routing during an orchestrator
outage, but marks recreate rows "in flux" (`agent_placement_feed.go:19-40`).

## 5. Target design

### 5.1 Picture

```mermaid
flowchart LR
  subgraph AEROL["Aerol cloud, region R"]
    FM["Fleet manager<br/>orgs, billing, versions, console"]
    LE["Link endpoint<br/>NLB TCP 443, SNI router"]
    CC["Control cell for customer A<br/>orchestrator: 3 nodes, Raft"]
  end
  subgraph CUST["Customer A account, region R"]
    OP["aerolvm operator"]
    GW["Gateways<br/>API, ingress, SSH, signer"]
    WK["Workers<br/>sandboxes"]
    KMS["Customer KMS key<br/>and root CA"]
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
| Link endpoint | Aerol, per AWS region | Port 443 on an NLB with a TCP listener (and optionally a PrivateLink endpoint service), then an SNI router that sends each link to its control cell without ending TLS. An NLB cannot pick a target by SNI, so the router is its own tier; Caddy with caddy-l4, which every release already builds (`.github/workflows/release.yml:417`; SNI routing in `pkg/caddy/client.go:85-90`), can be it. |
| Fleet manager | Aerol, private | Orgs, self-serve sign-up and trials, data planes, control-cell lifecycle (creates the `AerolCluster`), enrollment tokens, desired versions, billing ingest, standing. Grows out of `microvm-billing`. |
| Data plane | Customer account | A Kubernetes cluster: EKS from the stack in managed mode, or any cluster through Helm (D9). Operator in remote mode. Gateways (API edge, ingress, SSH gateway, token and identity signer). Workers. Data ring wrapped by the customer's KMS key. |
| Link | Customer to Aerol | Each gateway and worker keeps one outbound mTLS session to each orchestrator node of its cell. Requests flow both ways over it. The operator uses plain outbound HTTPS. |

Inside the data plane, gateways and workers gossip with each other as today
(a gossip pool of their own, with its own key). Worker-to-worker traffic
(forwards, moves, secret fan-out, audit reads) stays inside the customer's
VPC. Orchestrator nodes gossip only with each other.

### 5.3 What may cross the link

The link carries the messages below and nothing else. Phase 4 adds a test
that fails if a sandbox data route can be reached through it. The link
cannot see inside its mTLS streams, so the check sits at each node: in
remote mode a node accepts an orchestrator principal only on the routes
that serve this table's cell-to-node rows (Phase 4d).

| Direction | Message | Contents |
|---|---|---|
| node to cell | hello, heartbeat | node id, role, version, internal URL, data-plane host |
| node to cell | capacity push | labels, zone, slots, CPU / memory / disk budget |
| node to cell | placement calls | reserve, place, promote, delete, ports, custom hostnames, lease reads, owner watcher, placement feed, deny mirror, token mirror, quotas |
| node to cell | usage | per-sandbox samples: CPU, memory, running time (no names) |
| node to cell | audit heads (optional) | hashes only |
| node to cell | certificate join (Phase 4h) | the node's certificate and role; no join token |
| node to cell | operator calls (Phase 2 item 2) | desired-version reads, rollout API calls, enrollment |
| node to cell | gateway public keys (Phase 4b) | the public half of the gateway signer's keys, each signed by the customer's data-ring key (O1), published as the JWKS |
| node to cell | signed token records (Phase 4i) | a token record (hash, never the secret) with the customer's signature |
| node to cell | witness reports (Phase 3 item 2) | which workers each gateway's gossip sees alive |
| node to cell | cut-off spend and registration (Phase 3 item 6) | spend per gateway share; each cut-off sandbox's placement view and incarnation id (no env) |
| node to cell | action-log confirms (Phase 4g) | the last sequence number written to the customer's audit export |
| node to cell | health summary (Phase 7 item 3) | node counts by version, capacity, error and refusal rates, link state |
| node to cell | telemetry (Phase 4e) | allowlisted `aerolvm_*` metrics with no owner or name labels |
| cell to node | commands | rollout steps, evacuate, drain, upgrade prepare, export status |
| cell to node | budget shares and pause flag (Phase 3 item 6) | each gateway's share of the cut-off budget, grant time, pause-creates flag |
| cell to node | sign-in proposals (Q6, Phase 4i) | identity-file changes from Aerol's console, applied only once a customer gateway signs them |
| cell to node | Aerol action log (Phase 4g) | one audit event per admin call on the cell: who, what, target, when, reason, sequence number |

Never on the link: env values, registry and mount credentials, exec, file,
session, PTY, SSH and code-interpreter bytes, preview / TCP / TLS traffic,
images, templates, snapshots, WASM checkpoints, the customer's own audit
events (node to cell), sandbox logs, signing seeds.

Metadata that does reach Aerol in v1: sandbox ids, owner refs, names (owner
qualified), sizes, runtimes, image refs, placement rules, failover policy,
exposed ports, custom hostnames, egress hostnames, and (until Phase 4c) the
command and tags. This must be stated plainly in the customer docs.

### 5.4 Trust model

Aerol can: decide placement, refuse creates (quota, non-payment), stop the
link, choose which version runs next, see the metadata above. Through the
cell's admin API it can also drain, cordon, evacuate and decommission
workers, delete placements (which stops those sandboxes), set the deny
list, grant the cut-off budget (Phase 3 item 6), start a take-home (Phase 7
item 6), and admit orchestrator nodes to the cell. Each of those admin
calls writes an event to the customer's audit log (Phase 4g). The cell
writes that log; customer nodes keep a second record of every call that
reaches them and alert on a mismatch. It cannot
admit a gateway or a worker: after Phase 4h those need a certificate from
the customer's own CA.

What that log does not cover: Aerol's direct access to the cell's own pods,
hosts and backups (for example `kubectl exec` into an orchestrator pod,
reading a backup, or running `recover-quorum`). Aerol's own access controls
and cloud audit trail cover those; the customer docs say so.

Aerol cannot: open the data ring, sign a sandbox or cloud-identity token,
call a sandbox data route, read anything listed under "never" above, or
admit a gateway or worker to the data plane (Phase 4h), or make an API
token or sign-in rule that gateways accept (Phase 4i).

The customer can leave at any time and keep every sandbox: Phase 7 item 6
moves the control cell into their own cluster, and says what Aerol deletes
if they simply quit.

Aerol still ships the binaries. That risk is reduced, not removed: signed
releases, digest-pinned images, an approval gate before a data-plane
upgrade, and a version pin the customer controls (Phase 0 and 7).

### 5.5 Failure behaviour (target)

| Event | Running sandboxes | API calls on them | Creates | Recovery |
|---|---|---|---|---|
| Link down < grace | keep running | served from the gateway's placement feed and owner cache; cut-off sandboxes by gossip (Phase 3 item 6) | after 10 s with no leader reachable, non-HA creates come from the gateway's share of the cut-off budget (Phase 3 item 6); others 503 `orchestrator_unreachable` + Retry-After | registered with the leader on reconnect |
| Link down for the whole data plane, any length | keep running; recreate-policy ones freeze at lease expiry | as above, except frozen ones (503) | non-HA creates from the cut-off budget until it or its grant runs out, then 503 | brake holds: nothing orphaned or moved; thaw on reconnect; cut-off sandboxes registered once |
| One worker's link down, data-plane peers see it alive | keep running | served | placed elsewhere | witness says "alive": no move |
| One worker really dead | gone | 503 then 410 for non-HA; HA ones recreated | placed elsewhere | as today |
| Control cell quorum lost, or the 1-pod trial cell restarting | as "link down" | as "link down" | as "link down": cut-off budget for non-HA creates if one is granted, else 503 | `recover-quorum` runbook; a trial pod comes back on its own |

## 6. Phases

Effort uses the TODOS scale: human / Claude Code, S < 1 week, M 1-3 weeks,
L 3-8 weeks, XL > 8 weeks. Every cluster change follows CLAUDE.md: regression test next to
the file it changes, a PR call-out on split brain, replay safety, leader
change and single-node behaviour, and a no-op when cluster mode is off.

### Phase 0. Fix first (in parallel with Phase 1)

See Section 7 for the full list. The ones that gate later phases:

1. **Verify what an upgrade installs** (G9). Cosign-verify images in the
   operator before a swap, with the signer and issuer rule that
   `aerolvm k8s verify` already uses (`cmd/aerolvm/k8s.go:1816-1823`); pin by digest in `ReleaseImage`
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
   instead of the gossip index (`agent.go:2052-2061`).
5. **Join without dial-back.** For remote roles, admission waits for the
   joiner's first link instead of dialing it (`join.go:854-900`). The join
   answer lists the control endpoints. The gossip key in the answer is the
   data plane's own, not the orchestrator's. (Phase 4h moves data-plane
   joins to certificates from the customer's CA and keeps the gossip key
   on the customer's side, before the design partner.)
6. **Capacity push.** Nodes push their snapshot to every orchestrator node over the
   link every 5 s. This removes the 300 ms quick-probe race over a WAN
   (`capacity_lease.go:15-40`). Keep the pull for flat clusters.
7. **Fewer create round trips (if the spike says so).** Return the secret
   binding and the placement row with the reserve answer, so the target
   skips two reads (G7). This is a boot-path change: use
   `/touch-create-sandbox` and call out the latency in the PR.

Tests: session auth (wrong node id, wrong role, expired cert, revoked node
in the deny list), re-dial and backoff, an orchestrator node restart, a stream limit,
membership merge, the authorizer table, join with no dial-back, capacity
push (a worker whose pushes stop gets no new placements once its capacity
lease runs out, as with today's pull). Lab test:
the spike harness becomes `integration-tests/byoc-lab/` (Docker, no AWS).

Effort: human L / CC M. Exit: lab cell with the orchestrator in A and gateways and
workers in B creates, execs, previews, drains, upgrades and fails over with
only outbound 443 from B.

### Phase 2. Remote orchestrator mode

1. **sandboxd settings.** `SB_CLUSTER_ORCHESTRATOR=remote` on gateways and
   workers, with the control endpoints and the trust bundle in a mounted
   file (proposed `SB_CLUSTER_ORCHESTRATOR_FILE`) that sandboxd reloads when
   it changes. TLS is loaded once at boot today
   (`internal/cluster/tls.go:100-104`), so the reload is new work; the
   take-home switch (Phase 7 item 6) depends on it. Refuse the
   `server` (orchestrator) role in remote mode. On orchestrator nodes, `SB_CLUSTER_LINK_LISTEN` and
   `SB_CLUSTER_SERVE_SANDBOX_ROUTES=false` (D5). Config tests for every
   refusal.
2. **Operator, customer side.** `AerolCluster.spec.orchestrator.remote
   {endpoints, caBundleSecret, enrollmentSecret}`. Skip the orchestrator pods and
   the bootstrap. Allow `servers.count: 0` only in remote mode. Keep the
   operator's TokenReview check on joining pods
   (`operator/internal/controller/identity.go:30-43`), but send
   `MintJoinToken` to the remote cell with the enrollment credential
   instead of the local admin secret (lab only: Phase 4h replaces token
   joins for gateways and workers with join by certificate). Point `apiURL` and the rollout calls
   at the remote endpoint (`cluster_controller.go:296-298`).
3. **Operator, Aerol side.** A `control-only` shape: orchestrator pods, the link
   listener Service, no gateways or worker pools. Validation allows
   `gateways: 0` and empty `workerPools` only in this shape.
4. **Chart.** `cluster.orchestrator.remote.*` values; CI renders both modes.

Tests: the control-endpoint file (a changed file is picked up without a
restart, and links re-dial to the new endpoints); operator unit tests for
both shapes; a two-kind-cluster lab
(Aerol cluster, customer cluster) joined through a port-forwarded link.

Effort: human M / CC M.

### Phase 3. Partition safety and static stability

1. **Mass-death brake** in `dead_owner.go`. If more than a set share of a
   cell's workers (default 50 %) go dead inside one window, hold every
   eviction and orphaning until the share drops. Count it, audit it, alert
   on it. Same idea as Kubernetes' node-lifecycle controller, which stops
   evicting in an unhealthy zone. On in remote mode; flat clusters keep
   today's behaviour unless an operator turns it on (D11).
2. **Data-plane witness.** Gateways report, over the link, which workers
   their own gossip sees alive. The leader treats a worker as dead only when
   its link is gone and the gateways also lose it. A death the gateways
   confirm goes ahead even above the brake's share (D8 forbids acting on
   "cannot hear", not on a confirmed death). If no gateway reports, the
   brake rule applies. This is the operator's existing
   "views disagree" idea (`operator/internal/controller/decommission.go`,
   see #1889) moved into the orchestrator. Naming: this is not
   `controlplane.Witness`, the audit witness
   (`pkg/controlplane/controlplane.go:224`); the code calls these
   liveness reports.
3. **A slower clock for remote cells.** A remote-mode default for
   `SB_DEAD_OWNER_GRACE` (proposal: 120 s, lease 60 s). It trades slower
   failover for fewer false freezes over a WAN. Document the failover time.
4. **Serve what can be served.** With the cell unreachable, gateways route
   calls for existing non-recreate sandboxes from the placement feed and the
   owner cache (G12). Calls that need a Raft write answer 503
   `orchestrator_unreachable` with Retry-After. `/health` reports the link
   state without failing liveness. Token checks must survive a cut too:
   the token mirror refuses API tokens after `SB_IDENTITY_MAX_STALE`
   without a sync, 60 s by default (`internal/config/config.go:2078-2080`,
   `:2979`). In remote mode it gets its own fixed default, long enough
   that API tokens keep working through the 5.5 cuts with no cut-off
   grant in place (value pending engineering review); when a grant exists, the
   limit is at least the grant life (Phase 3 item 6). A token revoked
   during a cut stops working on reconnect; the docs say so, and a
   customer can set a shorter limit.
5. **#1890** (a late event can act on a new sandbox with the same id):
   failover recreates with the same id happen more when links flap.
6. **Cut-off creates** (CEO review E1, added 2026-12-19; design
   corrected after the spec review, CEO-D7). Off unless the cell grants a
   budget (D11).
   - *Budget.* The fleet manager sets a cut-off budget per data plane:
     the most sandboxes, vCPU and memory it may create while cut off, and
     how long the grant lasts (e.g. 24 h). The cell splits it into a share
     per gateway and refreshes the shares over the link, with the
     pause-creates flag (Phase 5 item 5). Each gateway keeps its spend on
     disk, so a restart does not reset it. Grant life counts the larger
     of (a) the elapsed time the gateway saves to disk every minute plus
     monotonic time since it started, and (b) wall-clock time since the
     last refresh. Neither a restart nor a clock change extends it.
   - *When.* Cut-off mode starts when no leader has been reachable for
     10 s: a link cut, a cell quorum loss, or a 1-pod trial cell
     restarting. Only non-recreate (non-HA) creates use it;
     recreate-policy creates still answer 503 `orchestrator_unreachable`.
     A paused cell or an expired grant refuses cut-off creates.
   - *Which worker.* Capacity no longer travels in gossip
     (`internal/cluster/gossip.go:1000-1002`), so the gateway orders the
     workers gossip sees alive by rendezvous hashing of the sandbox id,
     which moves few ids when two gateways see slightly different
     workers. Before it creates, the gateway checks the gossip id map and
     asks every live worker, in parallel, whether it already holds the id;
     if one does, it returns that sandbox. A worker refuses with a named reason: no
     room, runtime not served, placement rule not met, or cordoned or
     draining. Only a named refusal moves the gateway to the next worker;
     a timeout or a lost answer retries the same worker. A retry through
     any gateway therefore finds the first copy, and `CreateSandboxWithID`
     catches a retry on the same worker.
   - *Worker create path.* Today it asks the leader three times
     (`PlacementOf`, `internal/service/service.go:2927`;
     `requireOwnershipToStart`, `:2950`; `ReservedSecretBinding`,
     `internal/service/seal_distribute.go:360`). A cut-off create mode
     skips those and signs sandbox tokens with the gateway signer
     (Phase 4b, so 4b comes first). The worker records each cut-off
     sandbox in a local journal table (`/add-store-column`). Boot-path
     change: use `/touch-create-sandbox`; with cut-off mode off the
     normal path adds one flag read, stated in the PR.
   - *Calls to a cut-off sandbox.* The worker sends a gossip broadcast
     (id and worker), not node metadata, which is size-capped. A gateway
     that missed it asks workers in the same id-hash order.
   - *Registration.* `ClaimOrphan` cannot do this: it needs an existing
     orphaned row (`internal/cluster/fsm.go:1697-1725`). The worker
     chooses the incarnation id at create, because it seals env and
     credentials under a ref that contains it
     (`internal/service/service.go:2938`). A new version-gated FSM op
     registers the cut-off sandbox, adopts that incarnation id and checks
     its name (`validateNameUniqueLocked`). The worker registers each
     journal row as soon as it reaches a leader, even if the gateway that
     made it is still cut off. If the leader holds a placed row for the id
     (a retry through a linked gateway), that row wins and the cut-off
     copy is stopped and reported. A reserved row that was never placed (a
     reserve that committed just before the cut) does not win: the
     register op cancels it and adopts the cut-off copy, so the client
     never ends with zero sandboxes. A name that clashes is dropped from the cut-off sandbox and
     reported. A sandbox past a quota is reported, not killed. "Reported"
     means one audit event per outcome in the customer's own audit log
     (written by the worker) and a counter by outcome.
   - Fragile area: PR call-out on split brain, replay safety and leader
     change.

Tests: brake table tests (share, window, recovery), witness tests (link
dead + witness alive means no move), a flat cluster has no brake unless
set, a death the gateways confirm goes ahead above the brake's share, lab chaos: cut the link for 1 min,
10 min and 1 h; assert nothing is orphaned, nothing runs twice, exec and
preview keep working, and everything heals. Cut-off creates (item 6):
non-HA creates work during the cuts and recreate-policy creates get 503;
a used-up share gives 503; each cut-off sandbox is registered exactly
once on reconnect, also when the leader changes mid-registration; a
paused cell and an expired grant refuse. Also: 2 gateways sharing one
budget never pass it; a gateway restart mid-cut keeps its spend; a retry
through a second gateway makes no second sandbox; a worker that times out
is retried, not skipped, and no second sandbox appears; a reserve
committed just before the cut ends with one sandbox in both apply orders
(register first: the reservation is cancelled and the late promote is
refused, so that worker's create cleanup removes its copy; promote first:
the placed row wins); exec and preview reach a cut-off
sandbox through a gateway that did not create it; an FSM replay test for
the new op; boot-path latency with cut-off mode off is unchanged. Also:
one gateway cut while the rest stay linked; two gateways with different
gossip views; a retry after a worker refused; secrets still open after
registration; a gateway restart and a clock set back do not extend the
grant; API tokens keep working through the 10 min and 1 h cuts; each
registration outcome writes one audit event.

Effort: items 1-5 human M / CC M. Item 6 adds human XL / CC L. Fragile
area: PR call-outs required.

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
   Every key in both key sets (sandbox tokens, `/v1/cluster/internal/signing-keys`,
   `server_signing.go:15-22`; cloud identity, `opPutIdentityKeys`,
   `fsm_identity.go:30`) carries a signature by the customer-held data-ring
   key that 4i uses. Workers verify only with signed keys, and the
   gateway's JWKS shows only signed keys, so the cell cannot add a key of
   its own (O1, CEO-D14). A key rotation is a gateway action. Tests: a key
   the cell adds is refused by every worker and never appears in the
   JWKS; a customer rotation still works; a token signed with an added
   key cannot call exec.
   Close the TODOS JWKS-staleness item here (P3: a cut-off node serves an
   old JWKS for up to 30 min), because gateways become the issuer.

c. **Sealed spec** (G6). Store a clear "placement view" (resources,
   runtime, GPU, placement rule, failover policy, image digest) plus the
   full redacted spec sealed by the data ring. Only a recreating worker
   opens it. Check the 4 KiB inline cap. Needs an FSM version gate and a
   replay test.

d. **Data-route wall** (G10). In remote mode, a node accepts an
   orchestrator principal only on an allow-list of routes: the ones that
   serve 5.3's cell-to-node rows (rollout steps, evacuate, drain, upgrade
   prepare, export status, budget shares, sign-in proposals, the action
   log). Every other route refuses it, including every sandbox data route
   (toolbox, sessions, files, exec, SSH, preview, logs, snapshot export,
   WASM migrate), create, audit reads and token admin. Orchestrator peers
   have admin rights over the whole fleet today (G10), so this must be an
   allow-list, not a deny-list. The rule keys on the role of the peer that
   sent the request, whatever token it carries: today a node accepts an
   operator token that a server peer forwards
   (`pkg/api/operator_token.go:46-49`), so Aerol could call exec with the
   cell's operator token and the cell would forward it. Pin it with a
   test that enumerates routes, in the style of
   `internal/service/owner_scope_callsites_test.go:92`, so a new route has
   to choose a side, and a test that an operator token sent through the
   cell cannot reach exec.

e. **Telemetry to Aerol.** An allowlist of `aerolvm_*` metrics with no
   owner or name labels (`internal/usagemetrics/meter.go:332` and
   `/debug/vars` `api_list_gate` stay local). Traces to Aerol, if any,
   drop `url.path` and hash principal ids. Test: no metric with an owner
   or name label, and no trace with `url.path`, leaves the node.

f. **AOCR off** in remote mode unless the registry runs in the customer
   account (mirror, auto-import, snapshot and template push all send bytes
   or credentials to `aocr.aerol.ai` today; `internal/config/config.go:2338-2409`).
   Config test for each of those settings in remote mode.

g. **A log of Aerol's actions the customer can read** (CEO review E3,
   added 2026-12-19). Every admin call on a remote-mode cell writes one
   audit event: who, what, the target, when and why. Calls covered:
   rollout steps, drain, cordon, evacuate, decommission, pause and resume
   creates, quota and cell-limit changes, the deny list, placement
   deletes, the cut-off budget (Phase 3 item 6), take-home (Phase 7
   item 6), join tokens and node admissions, token deletes, and sign-in
   proposals. "Who" is the credential the cell sees (the fleet manager or
   the customer's own admin). When the fleet manager acts for an Aerol
   staff member it adds their name, and the event labels that name
   "asserted by Aerol".
   - *Order and durability.* `RecordClusterUpgrade` writes only to the
     local log of the node that handled the call
     (`internal/service/cluster_upgrade_audit.go:24-45`), so a leader
     change would lose events. Instead the leader appends each event to a
     size-capped outbox in the FSM (a version-gated op), which gives one
     sequence for the cell. For actions that are Raft writes, the event
     goes in the same apply as the action. Calls that are not Raft writes
     (rollout pushes, evacuate) record an intent event before and an
     outcome event after. Reuse `UpgradeAuditEvent`
     (`internal/cluster/upgrade_node.go:204`) for the fields.
   - *Delivery.* Gateways pull the outbox from a cursor over the link.
     Today's export batch id is built from a node id and a local offset
     (`AuditEventBatch.BatchID`, `pkg/controlplane/controlplane.go:238`),
     so these events go to their own stream in the customer's audit
     export: keyed by the cell's sequence number, with one hash chain. Any
     gateway may write an event; a second write of the same sequence with the
     same content is a no-op; one with different content (a fork, for
     example after a restore from an older backup) raises an alert. The
     outbox is trimmed once the export confirms. With no exporter
     configured it is not trimmed by gateways: it keeps the newest events
     up to its cap, and gateways serve them from there. If it fills
     while the link is cut, the oldest events give way to one gap marker,
     and an alert fires.
   - Tests: a test lists every admin route on a remote-mode cell and
     fails if one writes no event (same style as 4d); one event per call;
     no gap after a link cut; with an exporter, no loss or duplicate
     across a leader change or a gateway scale-down; the fork alert; the
     gap marker on overflow.
   - *Second record on customer nodes* (O2, CEO-D15). The cell writes
     the log, so a changed cell could leave an event out. Each customer
     node also records every cell call it accepts on a 4d allow-list
     route, and gateways record the placement deletes, deny-list changes
     and token deletes they see in their feeds. A gateway matches each
     record to an action-log event; one with no match after a grace time
     raises an alert (an item 8 rule in Phase 7). The customer docs say
     which actions only the cell records: those that never reach the
     data plane. Test: in the lab, a cell build that skips one event
     fires the mismatch alert.

h. **The customer owns data-plane identity** (spec review round 2,
   CEO-D8). Today the cell CA, which Aerol holds, signs every node, and
   `fleet.admin` can mint join tokens (`internal/cluster/join.go:25-32`,
   `:54`), so Aerol could admit a worker of its own and be sent env.
   - *Root.* The customer's account holds the root CA: an AWS Private CA
     the EKS stack makes by default, or a cert-manager issuer (Vault, an
     HSM) the chart points at elsewhere. AWS Private CA charges a monthly
     fee per CA, so a trial can pick a cert-manager CA issuer instead (its
     root key sits in a Kubernetes Secret in the customer's cluster),
     which has no fee.
   - *Hand-off at enrollment.* The fleet manager sends a CSR for the
     cell's orchestrator sub-CA with the enrollment (Phase 5 item 3). The
     customer's side (the stack, or the chart's enrollment job) signs it
     with the root and returns it with the data-plane sub-CA certificate,
     so the cell can check node certificates. The preflight checks the CA
     issuer.
   - *Two branches.* The root issues one sub-CA for gateways and workers,
     kept on the customer's side, and one sub-CA to Aerol that peers
     accept for the orchestrator role only. Every node trusts the root,
     so the cluster id (the hash of the trust anchor in external-CA mode,
     `internal/cluster/join_cert.go:117-129`) stays the same for the
     cell's life. On top, each node pins which sub-CA may hold which role:
     the orchestrator role only through Aerol's sub-CA, the gateway and
     worker roles only through the data-plane sub-CA. Today peers trust
     one CA file with no role binding (`internal/cluster/tls.go:157`), so
     the pin check is new.
   - *Joins.* Gateways and workers join by certificate, using external-CA
     mode (C23, `SB_CLUSTER_EXTERNAL_CA`, `internal/config/config.go:2223-2229`):
     no server holds a CA key, and the cell refuses join tokens for
     data-plane roles. The operator's TokenReview check gates who gets a
     certificate.
   - *Keys.* The data plane's gossip key and data ring are made and kept
     on the customer's side (the chart supplies them). No cell answer
     carries either: today the join answer carries the gossip key and a
     key-ring bundle (`internal/cluster/join_cert.go:103-104`,
     `credentialBundle` at `internal/cluster/join.go:1056`).
   - *Take-home.* The customer swaps the orchestrator pin from Aerol's
     sub-CA to a new one for its own orchestrator (Phase 7 item 6).
     Aerol's sub-CA still chains to the root but can no longer hold any
     role. The cluster id and every gateway and worker certificate stay
     the same.
   - Tests: a node with an Aerol-signed certificate that claims a gateway
     or worker role is refused at join and on every peer route; a gateway
     never forwards a create to it; the cell refuses data-plane join
     tokens; no cell answer carries the gossip key or a key ring; after
     the pin is swapped, Aerol's orchestrator certificates are refused and
     the cluster id is unchanged. Fragile
     area: PR call-out on membership and single-node behaviour; flat
     clusters keep today's single-CA path.

i. **The customer signs tokens and sign-in changes** (spec review round
   3, CEO-D9). Scoped API token records live in the FSM
   (`internal/cluster/fsm_tokens.go:15-26`) and every gateway mirrors
   them (`internal/identity/mirror.go:16-20`), so without this Aerol could
   write a token and call exec through a customer gateway.
   - *Tokens.* A customer gateway signs each new token record with a key
     in the data ring; every gateway refuses a record without that
     signature. Aerol can still delete a token, which only denies access;
     each delete is an action-log event (4g).
   - *Sign-in settings.* The identity file stays managed from Aerol's
     console (Q6). A console change is a proposal: it takes effect only
     after the customer's admin approves it at their own gateway, which
     signs it. An approval names the identity-file version the proposal
     was made against; if that version has moved, the approval is
     refused, so an old proposal cannot undo a newer change. Before it
     signs, the approval shows the exact change, field by field.
   - Tests: a token record or identity change without the customer's
     signature is refused by every gateway; a token Aerol writes straight
     into the FSM cannot call exec; a console change waits for approval;
     approving an older proposal after a newer one was applied is refused.

Effort: human L / CC M; item g adds human M / CC M; item h adds human L /
CC M; item i adds human M / CC M; the signed key sets in item b (O1) add
human M / CC S; the second record in item g (O2) adds human M / CC S. Exit: an automated test proves each "Aerol cannot" line in 5.4, including that a key the cell adds is refused, and
every admin call Aerol makes on the cell shows up in the customer's audit
log.

### Phase 5. Fleet manager and control-cell hosting (private)

1. Entities: org, data plane (cloud, region, account id, state), control
   cell (namespace, version, endpoints), enrollment token, desired version.
2. Create a control cell: an `AerolCluster` in the `control-only` shape on
   Aerol's EKS in the AWS region nearest the data plane (D3), Raft WAL on
   io2 (`SB_RAFT_WAL_DIR`, which met the p99 target), a link hostname, a
   backup schedule. Aerol adds an AWS region when its first customer near
   it signs up.
3. Issue a one-time enrollment token. The stack trades it for the
   operator's enrollment credential. The enrollment also carries the CSR
   for the cell's orchestrator sub-CA, which the customer's root signs
   (Phase 4h).
4. Regional link endpoint: one NLB per AWS region (TCP 443, TLS passed
   through), an SNI router behind it that picks the cell (an NLB cannot
   route by SNI; see 5.2), plus an optional PrivateLink endpoint service.
5. Standing and enforcement for BYOC (Section 11, Q5): non-payment stops
   new creates; it does not stop or delete sandboxes on the customer's
   machines unless the contract says so. Today's create gate, `Admitter`,
   runs on the node that makes the sandbox (`fleetAdmitter` in
   `internal/service/service.go`). In BYOC that node runs the customer's
   open-source build (D12), so the orchestrator refuses instead: a
   cell-wide "creates paused" switch in the FSM, with a reason (billing,
   maintenance), set by the fleet manager through the admin API. This
   switch, the cut-off budget (Phase 3 item 6), cell limits and trial caps
   accept only the fleet manager's credential, never a data-plane node or
   a customer principal; otherwise a customer could lift a non-payment
   pause (Q5). Test: a gateway, a worker and a customer admin are each
   refused on all four.
   Self-hosters can use the same switch for a maintenance freeze.

Effort: human L / CC L.

### Phase 6. Customer onboarding and adoption

1. **EKS stack, managed mode.** New parameters: `EnrollmentToken`
   (NoEcho), `ControlEndpoint`, optional `PrivateLinkServiceName`,
   `Domain`. It creates the data-ring KMS key, the root CA (Phase 4h), the optional VPC endpoint,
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
   Test: a preflight table test, one row per check, each red result
   naming its fix.
6. **Trial orchestrator (one node).** Three orchestrator pods for every
   free trial is the biggest cost of D2. Allow `servers.count: 1` in
   the `control-only` shape, marked as a trial: one Raft voter, its WAL
   on a persistent volume, no orchestrator failover. If its pod
   restarts, creates get 503 for that time (or use the cut-off budget,
   Phase 3 item 6, if one is granted) and running sandboxes keep
   running (5.5). The operator already starts every cell with one
   orchestrator pod and adds the rest after bootstrap (`ensureServers` in
   `operator/internal/controller/cluster_controller.go`), so a trial
   becomes paid by raising the count to 3; test that path. Pack trial
   cells densely on Aerol's EKS. The size rule
   (`cluster_controller.go:244-246`) is in this repo; choosing trial or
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
   in 3.3 let the orchestrator lead only until finalize: finalize sets the
   active version to the target's (`internal/cluster/active_version.go:29-30`),
   a member below it gets no placements (`internal/cluster/placement.go:283`),
   and a held rollout blocks the next one
   (`internal/cluster/fsm_rollout.go:743-747`). So (R1, CEO-D11): an
   orchestrator-only rollout finishes without moving the active version
   past the data plane's oldest node, and features that need a new FSM
   op turn on when the data plane catches up. A pin lasts up to 90 days
   and up to 2 releases that change cluster state; after that, Aerol runs
   the upgrade in the customer's maintenance window with 14 days' notice.
   It changes how an existing op applies, so it sits behind an ops-version
   gate. Cluster change: regression test and replay test next to
   `fsm_rollout.go` and `active_version.go`, PR call-out. Test: a lab cell 2 releases ahead of
   a pinned data plane; creates keep working and the next cell upgrade
   can start.
   Waves stop themselves (R3, CEO-D13): each ring waits a soak time
   (proposal: 24 h after canary, 72 h before the rest). The fleet manager
   compares the upgraded ring's health summary (item 3) with before, on
   the item 8 metrics: error and refusal rates, link redials, failed
   rollout steps, cut-off entries. If it got worse, the wave halts and
   pages; a person resumes it or rolls back with the cell's existing
   rollback. Halt logic is in the fleet manager (private). Test: a lab
   wave with a release that fails creates on the canary ring halts before
   the next ring, and pages.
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
   - Tests: a worker restart neither counts a window twice nor skips one;
     a failed send is retried with the same `EventID`; the orchestrator
     flags a sample for a sandbox it never placed.
3. **Health.** A per-data-plane summary over the link (node counts by
   version, capacity, error and refusal rates, link state) feeds Aerol's
   dashboards and pages.
4. **Support.** v1: Aerol sees control-cell state and the allowlisted
   metrics, plus any support bundle the customer chooses to send
   (item 7). A customer-approved, time-boxed, audited break-glass
   channel is a later design.
5. **Runbooks:** link down, cell quorum lost (`recover-quorum`), data-plane
   re-enrollment, enrollment token leak, KMS key disabled by the customer
   (the existing key-custody full-stop path), take-home and offboarding
   (item 6), and one line per alert (item 8).
6. **Take the orchestrator home; offboarding** (CEO review E2, added
   2026-12-19). A tested procedure, done by Aerol and the customer
   together, moves a customer's control cell from Aerol into the
   customer's own cluster.
   - *Fence.* Aerol pauses creates and waits until every gateway confirms
     the paused grant, or until an unconfirmed gateway's grant expires,
     so no gateway falls into cut-off creates. The wait is at most one
     grant life (for example 24 h, if a gateway is cut off at the time);
     the docs state it. Only then
     does it commit an "exported" state through Raft. From then on Aerol's
     cell refuses every write and link session, so nothing changes after
     the final backup and no second leader can run. HA sandboxes freeze
     from here until the customer's orchestrator answers; the lab test
     measures that time and the docs publish it.
   - *Hand-over.* Aerol takes the final backup of the leader, re-wraps the
     control ring under a key the customer gives, and hands it over. A
     backup restores only on the node it came from and holds the admin
     token (`docs/src/content/docs/cluster/backup.mdx:37-40`, `:61`). So
     the customer's operator gets a new bootstrap-from-backup path: it
     restores the backup into one orchestrator pod under the same node
     name and keys (`sandboxd restore`), runs `sandboxd recover-quorum`
     to make it the only voter (`cmd/sandboxd/ops.go:21-22`), clears the
     "exported" state as its first write, then grows to 3
     (`ensureServers`,
     `operator/internal/controller/cluster_controller.go:465`).
   - *Switch.* Gateways and workers stay in remote mode: the customer's
     orchestrator is just a remote orchestrator at a new endpoint. The
     in-place rollout swap only changes the image (`carryOut`,
     `operator/internal/controller/upgrade.go:142`), so instead the
     operator rewrites the control endpoints and the trust bundle in a
     file that sandboxd reloads (Phase 2 item 1). No pod restarts, so
     running sandboxes are untouched. The customer's orchestrator then
     resumes creates.
   - *Credentials.* The customer swaps the orchestrator pin from Aerol's
     sub-CA to its own (Phase 4h), and rotates the admin
     token and the enrollment credential, so nothing Aerol held still
     works. No CA rotation is needed: the root and the data-plane
     certificates were the customer's all along.
   - *Offboarding without take-home:* creates pause, take-home stays on
     offer until a stated date, then Aerol deletes the cell, its backups
     and its link entry.
   - *Deletion receipt,* sent after either path: what Aerol deleted, and
     what it keeps (billing and usage records, for a stated time).
   - Tests: lab take-home with running sandboxes: none lost or restarted,
     the time creates are refused and the time HA sandboxes freeze are
     measured and published, no gateway makes a cut-off create during the
     hand-over, sandbox tokens still verify, Aerol's exported cell refuses
     writes and cannot clear the fence, the old admin token and Aerol's
     sub-CA no longer work, and the next upgrade runs on the local
     orchestrator. The receipt lists every deleted backup. Fragile area:
     PR call-out on the Raft hand-off.
7. **Support bundle** (CEO review E4, added 2026-12-19).
   `aerolvm support bundle` runs on the customer's side with their own
   kube context and admin token. It reads the cluster status API (nodes,
   versions, link state, counts of errors and refusals by code), the
   operator's `AerolCluster` status, and settings by name from an
   allowlist; every setting not on the list is left out. Free text (log
   lines, Kubernetes event messages, error strings) is left out by
   default, because it can carry env values, registry URLs with
   passwords, or commands; `--include-text` adds it after showing it.
   The command prints what is inside before it writes one file. The
   customer reads it and attaches it to a ticket. It works for
   self-hosted users too. Tests: plant secrets in env, registry
   passwords, tokens and keys, and in failure paths (a failed image pull
   with a password in the registry URL, a failed exec with a secret in
   the command); the default bundle contains none of them; the bundle
   lists the same nodes and versions `aerolvm` reports.
8. **Metrics, alerts and a dashboard** (CEO review R2, CEO-D12). Named
   metrics: `aerolvm_link_*` (state, round trip, redials),
   `aerolvm_cutoff_*` (mode, budget left, outcomes), brake held, action-log
   outbox depth, token and sign-in signature refusals, customer-CA
   certificate expiry, version-pin expiry (R1). Customer side, this repo:
   Prometheus rules in `setup/prometheus/` (link down, cut-off on, budget
   under 20 %, brake held, outbox near its cap, any signature refusal,
   certificate or pin expiry under 14 days) with their tests
   (`setup/prometheus/alerts_test.go`), one "data plane" Grafana
   dashboard in `setup/grafana/` checked by
   `setup/grafana/dashboard_metrics_test.go`, and one runbook line per
   alert (item 5). Aerol side: the health summary (item 3) uses the same
   names.

Effort: items 1-5 human M / CC M; the version floor in item 1 (R1) adds
human M / CC S; the wave halt (R3) adds human M / CC S. Item 6 adds human L / CC M. Item 7 adds human S / CC S.
Item 8 adds human M / CC S.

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
| M2 design partner | 3 (items 1-5), 4 (a, b, d, g, h, i), 5 (manual cell creation by script), 6 (items 1-5), 7 (items 7-8) | Safe to run one customer: no false failovers, Aerol holds no customer keys |
| M3 GA | 3 (item 6), 4 (c, e, f), 5, 6 (items 6-7), 7 (items 1-6), 8 | Self-serve onboarding, billing, upgrades in waves, creates that survive an Aerol outage, a tested way to leave, proven live |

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
| Availability now depends on Aerol | An Aerol outage stops creates | Static stability (5.5); cut-off creates for non-HA sandboxes (Phase 3 item 6); multi-AZ control cells; a published SLO |
| Latency | Creates slower than self-hosted | D3 same region; Phase 1 item 7 |
| AKS and GKE customers are farther from their orchestrator | Slower creates than on EKS in the same region | The nearest AWS region; the Phase 1 spike's 1, 10 and 40 ms runs show the cost; host in Azure and Google Cloud later if it is too slow |
| Cost: 3 orchestrator pods per customer | Thin margin on small and trial customers | A one-node trial orchestrator, packed densely (Phase 6 item 6); small pods |
| Metadata in Aerol's FSM | Some buyers will object to command and names leaving | Phase 4c sealed spec; document 5.3 |
| Aerol ships the binary | Trust is reduced, not removed; a bad release can reach every customer | Signatures, digests, approval gate, version pin; waves halt when a ring gets worse (R3) |
| Harder support | Slower debugging without data access | Health summary; support bundle (Phase 7 item 7); later break-glass design |
| Firecracker needs KVM or Nitro machines | Metal costs more; not every machine type can nest; AKS and GKE untested | `firecracker-nitro` on ordinary EC2; the preflight says which pools can run it; containers and gVisor stay the default |
| Usage is measured, and the pause and cut-off budget enforced, on the customer's machines | A modified data plane could under-report, ignore the pause or its budget share, or never register cut-off sandboxes | The orchestrator checks samples against its placement records and capacity heartbeats (Phase 7 item 2); the data plane is open source (D12), so the contract, not the code, covers a modified build; the fleet manager decides which plans get a cut-off budget |
| Cut-off creates go past a quota or a pause (E1) | A cut-off data plane creates more than its team quota, or creates while Aerol meant to pause it | Per-gateway shares of a hard cap, spend kept on disk; the pause flag travels with the grant; overruns are reported on reconnect, not killed |
| Cut-off creates make a sandbox twice (E1) | A retry, or a reserve that committed just before the cut, runs in two places | Worker picked by id hash, so `CreateSandboxWithID` catches retries; on reconnect the leader's record wins and the cut-off copy is stopped and reported |
| A take-home leaves Aerol with working access, or two orchestrators run (E2) | Aerol could still act on the cell, or the cell splits | The "exported" state fences Aerol's cell after every gateway confirms the pause; the customer replaces Aerol's sub-CA and rotates admin token and enrollment credential; lab test |
| A customer pins an old version (R1) | Creates stop, or Aerol cannot patch the cell | An orchestrator-only rollout finishes at the data plane's oldest version; pins last up to 90 days and 2 state-changing releases; lab test |
| A token revoked during a cut keeps working until reconnect (Phase 3 item 4) | A leaked token is usable for up to the remote-mode limit while cut off | Bounded by the remote-mode `SB_IDENTITY_MAX_STALE`; a customer can set a shorter one; documented |
| The customer's token-signing key is lost or disabled (Phase 4i) | No new tokens or sign-in changes | The key sits in the data ring (customer KMS); same full-stop path as key custody |
| The role-bound certificate check refuses good nodes (Phase 4h) | Joins fail, or a renewal locks a node out | Built on external-CA mode, which ships; flat clusters keep the single-CA path; the lab runs both; a regression test per role |
| The action log misses an Aerol action (E3) | The customer cannot see what Aerol did | A route test fails any admin route without an event; a Raft-ordered outbox; a gap marker and alert on overflow; 5.4 lists what the log does not cover |
| A support bundle carries a secret into a ticket (E4) | A customer secret leaks to Aerol's support system | Settings by allowlist; free text left out by default; tests plant secrets in failure paths |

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
| Support bundle (E4) | `cmd/aerolvm` (new `support` command), its redaction allowlist and test |
| Aerol action log (E3) | `internal/cluster` admin routes, `upgrade_node.go` and `fsm*.go` (outbox op), the link (`internal/cluster/link*.go`), gateway audit routes and export in `internal/service`, a cell stream in `pkg/controlplane` |
| Take-home and offboarding (E2) | `operator/api/v1alpha1/aerolcluster_types.go`, `operator/internal/controller/cluster_controller.go` (bootstrap from backup, endpoint and trust-bundle rewrite), `cmd/sandboxd/ops.go` (`restore`, `recover-quorum`), `internal/cluster/fsm*.go` (exported state), `internal/cluster/link*.go` and `tls.go` (reload endpoints and trust bundle), `cmd/aerolvm` |
| Customer-signed tokens and sign-in (Phase 4i) | `internal/cluster/fsm_tokens.go`, `internal/identity/` (mirror, identity file), token create in `internal/service`; console approval in `aerol-ai/microvm-billing` (private) |
| Customer-owned data-plane identity (Phase 4h) | `internal/cluster/tls.go`, `peer_role.go`, `join.go`, `join_cert.go`, `operator/internal/controller/identity.go`, `charts/aerolvm` (cert-manager issuer), `packaging/eks/aerolvm-eks.yaml` (AWS Private CA) |
| Cut-off creates (E1) | `pkg/api/clustercreate`, `internal/service` (cut-off create mode), `internal/store` (cut-off journal table), `internal/cluster/fsm*.go` (budget grant, register op), `internal/cluster/gossip.go` (broadcast), `internal/config/config.go` |
| BYOC metrics, alerts, dashboard (R2) | `internal/cluster/link*.go`, `internal/service` (cut-off counters), `setup/prometheus/`, `setup/grafana/` |
| Version floor and pin limit (R1) | `internal/cluster/fsm_rollout.go`, `active_version.go`, `operator/internal/controller/upgrade.go` |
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
   private code runs on the customer's side (D12). (CEO-D9: a console
   change takes effect once the customer approves it at their gateway,
   Phase 4i.)
7. **v1 runtimes, decided 2026-12-19:** all of them, now, Firecracker
   included (D9).
8. **Vendor IAM role, decided 2026-12-19:** optional. Aerol asks for a
   scoped role when it makes things easier for the customer (D10).
9. **Orchestrators for other clouds, decided 2026-12-19:** for now Aerol
   hosts every orchestrator on AWS, in the region nearest the data plane
   (D3). Azure and Google Cloud hosting comes later.

## 12. CEO review (2026-12-19, scope expansion)

Mode: SCOPE EXPANSION, chosen by the owner (D2 of this review). Questions
in this review are numbered D1, D2 and on here; outside this section they
are cited as CEO-D1, CEO-D2 and on, so they do not clash with Section 2's
D1-D12. The
owner's 2026-12-19 answers in Sections 2 and 11 stay fixed. Each addition
below is the owner's choice: add, defer to TODOS.md, or skip.

Factual corrections made without a question (no behaviour change): 13
line citations refreshed after 20 commits on `main` (`d65261769`), G12
now names the #1903 leader reads, D3 says 19-34 ms (WASM warm is 19-23 ms),
and 3.3 and Phase 0 note the existing cosign check in `aerolvm k8s verify`.

### 12.1 Vision

**10x check.** The plan gives customers an orchestrator they do not run.
The 10x version gives them BYOC with no lock-in that keeps working when
Aerol is down: running sandboxes *and new non-HA creates* keep going
through an Aerol outage; every admin call Aerol makes on their cell shows
up in their own audit log; a tested procedure takes the orchestrator home;
and support works from a bundle the customer reviews. On top of a plan of
nine phases (0-8), that is E1 (XL), E2 (L), E3 (M) and E4 (S), plus the
trust fixes the spec review found, S1 (L) and S2 (M): roughly four to
seven more months for a human team, or two to five with CC, for the
product buyers compare against E2B, Daytona, Northflank and Tensorlake
BYOC.

The platonic ideal below is a 12-month target, not a commitment of this
plan. What the plan commits to is in the phases, their tests and exits.

**Platonic ideal, from the customer's side.**
1. Sign up, pick a region, choose "my existing cluster", copy one
   `helm install` line with a token. A preflight prints each check green
   or red, with the fix.
2. Minutes later the console shows the data plane as linked, its nodes and
   versions, and an SDK quickstart that points at their own gateway.
3. Upgrades arrive as a notice with a window; the customer approves or pins.
4. When Aerol is down, their dashboard says "cut off, creating from budget
   (412 of 1,000 left)", and non-HA creates do not stop.
5. Their auditor reads a log of every admin call Aerol makes on their
   cell. Keys sit in their KMS. One page lists what Aerol sees, and what
   the log does not cover.
6. Leaving is a tested procedure, and Aerol sends a receipt for what it
   deleted and what it keeps.

**First principles (eureka).** Common BYOC designs treat a control-plane
outage as "no changes, data keeps flowing". For sandboxes, a create is the
hot path, not an admin change. The orchestrator should be needed for
coordination (quotas, best placement, upgrades), not for creates to work.

### 12.3 Document approval and timing check

Document approval (D10 of this review, 2026-12-19): "Approve and
continue". It accepts this plan and the CEO summary
(`~/.gstack/projects/aerol-ai-microvm/ceo-plans/2026-12-19-managed-sandbox-plane.md`)
as they stood after spec review round 3. Spec review: 3 rounds, last score
6/10; 49 issues found, 20 confirmed fixed by a later round; the 14 from
round 3 were applied and checked against the text (14 of 14), not re-read
by a reviewer (the cap is three rounds).

What an implementer meets, in order:

| When | What they need or will hit |
|---|---|
| Hour 1, foundations | The orchestrator/agent split (`internal/cluster/cluster.go:13-19`); the fragile-area rules in CLAUDE.md; external-CA mode (C23), which Phase 4h builds on; the two key rings (4a). Build order: Phase 0, then 1 and 2 (M1), then 4b, 4h and 4i before 3.6 and 4g. |
| Hours 2-3, core logic | Which link multiplexer (the Phase 1 spike decides); how a certificate names its role for the pin check (today a URI `aerolvm-role:<role>`, `internal/cluster/peer_role.go:33-35`); which key signs token records and how often a create calls KMS; the cut-off journal table; one ordering for the new FSM changes (feasibility blocker 2 lists them), each behind its own ops-version gate (`raftServersSupport`, `internal/cluster/join.go:446`). |
| Hours 4-5, integration | TLS is loaded once at boot (`internal/cluster/tls.go:100-104`), so the reloadable endpoints and trust file (Phase 2 item 1) comes before take-home and the pin swap; KMS latency on token create; cert-manager issuing a certificate before the pod can join; gossip broadcast size for cut-off placements; a new stream type in `pkg/controlplane` for the action log; the operator's bootstrap-from-backup. |
| Hour 6+, tests and polish | A BYOC lab that can cut the link for 1 min, 10 min and 1 h and run 2+ gateways; FSM replay tests per new op; the route allow-list test (4d); planted-secret tests (Phase 7 item 7); live EKS runs only with the owner's go-ahead (paid). |

Feasibility blockers (none stop the plan; each has an owner):

1. **TLS reload does not exist.** Phase 2 item 1 builds it; Phase 4h's pin
   swap and Phase 7 item 6 depend on it.
2. **At least ten FSM changes.** Register a cut-off sandbox, the budget
   grant, the action-log outbox, the exported state, signed token records,
   sign-in proposals, the pause switch, cell limits, the sealed spec (4c)
   and R1's version floor at finalize. The last changes how an existing op
   applies, so old and new followers must switch together. Each needs an
   ops-version gate and a replay test; sequence them so a mixed-version
   cell never applies an op, or applies one in a way, that a follower does
   not know.
3. **Phase 4b before Phase 3 item 6.** Cut-off creates sign sandbox tokens
   with the gateway signer.
4. **AWS Private CA cost.** It charges a monthly fee per CA; check the
   current price before Phase 6 sets the stack default.

Open for the engineering review (not decided here): the link multiplexer,
the token signature scheme, default sizes (cut-off budget, grant life,
outbox cap), and the remote-mode value of `SB_IDENTITY_MAX_STALE`.

Effort, whole plan with this review's additions (S < 1 week, M 1-3, L 3-8,
XL > 8): Phase 0 S-M; 1 L; 2 M; 3 M plus XL; 4 L plus M, L, M; 5 L; 6 M
plus M; 7 M plus L, S; 8 not estimated. Roughly 12-18 months for one human
team, or about 5-8 months with CC + gstack, with the cluster work (Phases
1, 3 and 4) as the long pole.

### 12.2 Decision ledger

| ID and owner | Contract and evidence | Current | Proposed | Status | Exact approval and scope |
|---|---|---|---|---|---|
| E1, Phase 3 owner | Creates while cut off. Approved CEO-D3 on the premise that it reuses `ClaimOrphan`. Spec review (2026-12-19) showed that premise is false: `opClaimOrphan` needs an existing orphaned row with a matching incarnation (`internal/cluster/fsm.go:1697-1725`); capacity is not in gossip (`internal/cluster/gossip.go:1000-1002`); the worker create path asks the leader three times (`internal/service/service.go:2927`, `:2950`; `ReservedSecretBinding`, `internal/service/seal_distribute.go:360`) | cut-off creates from a budget, Phase 3 item 6, by M3 (CEO-D3; human L / CC M) | corrected design: start on no leader for 10 s; per-gateway budget shares; worker chosen by id hash, accept or refuse; cut-off create mode on the worker; new version-gated FSM op to register; gossip routing of cut-off sandboxes; human XL / CC L | approved | CEO-D7 answer, 2026-12-19: "Keep in this plan with the corrected design" (reopens CEO-D3). Scope: Phase 3 item 6 as rewritten, its tests, the 5.5 rows, Phase 6 item 6 note, M3, Sections 8 and 10 Round 2 repairs: rendezvous hashing with a look-up before create; the worker picks the incarnation and the op adopts it; register as soon as a leader is reachable; restart-proof grant life. Round 3 repairs: look up every live worker before create; only a placed row beats a cut-off copy; token checks survive a cut. |
| E2, Phase 7 owner | Leaving Aerol. No offboarding or exit path was in the plan; cluster backup and restore exist (`docs/src/content/docs/cluster/backup.mdx`) | Phase 7 item 6: tested take-home of the control cell, re-wrapped under the customer's key, plus offboarding and deletion, by M3 | none | approved | CEO-D4 answer, 2026-12-19: "Add to this plan's scope". Scope: Phase 7 item 6 as written, its tests, the runbook line, 5.4 note, M3 and Section 10 Spec review repairs, same behaviour: an "exported" fence, bootstrap from backup with `recover-quorum`, in-place swap, credential rotation, receipt after both paths; effort now human L / CC M. Round 2 repairs: fence only after every gateway confirms the pause; stay in remote mode and re-point by a reloaded file; CA step replaced by swapping Aerol's sub-CA (CEO-D8). Round 3 repairs: fence waits for confirm or grant expiry; swap the orchestrator pin; endpoints file reloads (Phase 2 item 1); creates resume after. |
| E3, Phase 4 owner | Seeing what Aerol did. 5.4 lists Aerol's powers; Aerol's admin on the cell can also drain, evacuate and delete placements; `UpgradeAuditEvent` exists (`internal/cluster/upgrade_node.go:204`) | Phase 4 item g: every admin call on a remote-mode cell audited and served to the customer, by M2 | none | approved | CEO-D5 answer, 2026-12-19: "Add to this plan's scope". Scope: Phase 4 item g as written, its tests, the 5.3 link row, M2 and Section 10 Spec review repairs, same behaviour: Raft-ordered outbox, idempotent export by sequence, gap marker, staff name labelled "asserted by Aerol", claim narrowed to admin calls; effort now human M / CC M. Round 2 repairs: event in the same apply as the action; intent and outcome for non-Raft calls; its own export stream keyed by the cell sequence. Round 3 repairs: fork alert; with no exporter the outbox keeps the newest events. |
| E4, Phase 7 owner | Support without access. Break-glass is "a later design" (Phase 7 item 4); no support-bundle command exists in `cmd/aerolvm` | Phase 7 item 7: `aerolvm support bundle`, allowlist-redacted, reviewed by the customer before upload, by M2 | none | approved | CEO-D6 answer, 2026-12-19: "Add to this plan's scope". Scope: Phase 7 item 7 as written, its tests, the item 4 note, M2 and Section 10 Spec review repairs, same behaviour: data sources named, settings by allowlist, free text out by default, secrets planted in failure paths. |
| S1, Phase 4 owner | Who admits nodes to the data plane. Found by spec review round 2. Aerol holds the cell CA and `fleet.admin`, so it can mint a join token (`POST /v1/cluster/join-tokens`, `internal/cluster/join.go:25-32`, `:54`) and enroll its own worker; the join answer carries the gossip key (`internal/cluster/join_cert.go:103`); peers trust one CA file with no per-role binding (`internal/cluster/tls.go:157`). External-CA mode exists: no server holds a CA key and nodes join by certificate (`internal/config/config.go:2223-2229`). E2 also asks the customer to rotate the cell CA, which no code supports (cluster id = CA hash, `join.go:822`) | customer-owned root CA; Aerol holds a sub-CA for orchestrator certificates only; take-home replaces it; Phase 4h, M2; human L / CC M | none | approved | CEO-D8 answer, 2026-12-19: "Customer owns the root CA". Scope: Phase 4h as written, its tests, 5.4, Phase 1 item 5 and Phase 2 item 2 pointers, Phase 7 item 6 credentials, M2, Sections 8 and 10 |
| S2, Phase 4 owner | Who can make API tokens and sign-in rules. Found by spec review round 3. Scoped API token records live in the Raft FSM (`internal/cluster/fsm_tokens.go:15-26`, ops 31/32), and every gateway mirrors and honors them (`internal/identity/mirror.go:16-20`); in BYOC that FSM is Aerol's. Q6 (decided 2026-12-19) keeps the identity file in Aerol's console. So Aerol could write a token or a sign-in issuer and call exec through the customer's gateway, against CEO-D8's goal | gateways sign token records and identity-file changes with a customer-held key and refuse unsigned ones; console changes need the customer's approval; Phase 4i, M2; human M / CC M | none | approved | CEO-D9 answer, 2026-12-19: "Customer signs tokens and sign-in changes". Scope: Phase 4i as written, its tests, 5.3 and 5.4 rows, 4g list, Q6 note, M2, Sections 8 and 10 |
| R1, Phase 7 owner | Version pin and the cell's lead. Review Section 1. Finalize commits the target's FSM ops version (`internal/cluster/active_version.go:29-30`); a member below it gets no placements (`internal/cluster/placement.go:283`, `:528`); a held rollout blocks the next one (`internal/cluster/fsm_rollout.go:743-747`). Phase 7 item 1 upgrades cells first and lets a customer pin a version | version floor; pin up to 90 days and 2 state-changing releases; then an upgrade in the customer's window with 14 days' notice; human M / CC S | none | approved | CEO-D11 answer, 2026-12-19: "Pin up to 90 days" (A). Scope: Phase 7 item 1 as rewritten (version floor for an orchestrator-only rollout; pin up to 90 days and 2 state-changing releases; then an upgrade in the customer's window with 14 days' notice), its lab test and regression test, the Phase 7 effort line, Sections 8 and 10 |
| R2, Phase 7 owner | BYOC metrics, alerts and dashboards. Review Section 8. The plan names a brake alert, 4g gap and fork alerts, a health summary for Aerol (Phase 7 item 3) and runbooks (item 5), but no metric, alert or dashboard list. The repo ships alert rules and dashboards with tests (`setup/prometheus/alerts_test.go`, `setup/grafana/dashboard_metrics_test.go`) | Phase 7 item 8 by M2; human M / CC S | none | approved | CEO-D12 answer, 2026-12-19: "Metrics, alerts and dashboard" (A). Scope: Phase 7 item 8 as written (named metrics, alert rules and one dashboard in `setup/` with their tests, a runbook line per alert, same names on Aerol's side), the item 5 runbook line, the Phase 7 effort line, M2, Section 10 |
| R3, Phase 7 owner | Upgrade waves that stop themselves. Review Section 9 (expansion). Phase 7 item 1 has rings (internal, canary, rest), windows, pins and approval, but nothing stops a wave when a release hurts the ring before it; the cell's rollout already holds and rolls back (`internal/cluster/fsm_rollout.go:743-747`); the health summary (item 3) reports error and refusal rates by version; R2 names the metrics | soak time per ring; automatic halt and page; Phase 7 item 1, M3; human M / CC S | none | approved | CEO-D13 answer, 2026-12-19: "Add to this plan's scope" (A). Scope: Phase 7 item 1 wave halt as written (soak time per ring, halt and page on a worse health summary, a person resumes or rolls back; logic in the fleet manager, private), its lab test, the Phase 7 effort line, the Section 8 risk row, M3 |
| O1, Phase 4 owner | Who controls the keys that verify tokens. Outside voice (native fallback), finding 1, checked: only server nodes serve the sandbox-token key feed (`internal/cluster/server_signing.go:15-22`), and the cloud-identity key set is an FSM op (`opPutIdentityKeys`, `internal/cluster/fsm_identity.go:30`). 4b moves signing to gateways but leaves the feed on the cell, so Aerol could add a key of its own and mint `avmst_` or cloud-identity tokens. D7 and 5.4 ("Aerol cannot sign a sandbox or cloud-identity token") would not hold | 4b: gateways sign; every key in both key sets carries the customer's data-ring signature; workers and the JWKS refuse unsigned keys | none | approved | CEO-D14 answer, 2026-12-19: "Apply this change" (A). Scope: Phase 4b as written (signed sandbox-token and cloud-identity key sets, workers and JWKS refuse unsigned keys, rotation is a gateway action), its three tests, the 5.3 row, the Phase 4 effort line and exit, M2 |
| O2, Phase 4 owner | Who writes the action log. Outside voice (native fallback), finding 3: the outbox, its sequence and its content are made on Aerol's cell (Phase 4g), so a modified cell could leave an event out; the route test proves only Aerol's own code. Commands that reach the data plane arrive through the 4d allow-list routes on customer nodes | 4g: the cell writes every admin event; customer nodes keep a second record and alert on a mismatch | none | approved | CEO-D15 answer, 2026-12-19: "Apply this change" (A). Scope: the 4g "second record" bullet as written (node and gateway records, the match and its alert, the docs line, the lab test), the 5.4 sentence, the Phase 4 effort line, M2 |

Approval readiness: PASS (2026-12-19). Rows checked, each applied only to its answer's scope: E1 (CEO-D3, reopened and settled by CEO-D7), E2 (CEO-D4), E3 (CEO-D5), E4 (CEO-D6), S1 (CEO-D8), S2 (CEO-D9), R1 (CEO-D11), R2 (CEO-D12), R3 (CEO-D13), O1 (CEO-D14), O2 (CEO-D15). No declined, deferred or unanswered change is in accepted work. Corrections made without a question name the fact or the answer they follow from. TODO choices: none proposed (every addition was accepted; open items go to the engineering review, 12.5).

#### Answered decision E1 (D3, 2026-12-19: Add)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| Creates while the link is down | pending (E1) | 503 `orchestrator_unreachable` | placed by the gateway after a 10 s wait, from a budget the cell grants | 503 until built after GA | 503, kept |
| Which sandboxes | pending (E1) | none | non-recreate (non-HA) only; recreate-policy creates still 503 | none | none |
| Budget | pending (E1) | none | most sandboxes, vCPU, memory and grant life (e.g. 24 h), set by the fleet manager, cached on gateways with the pause-creates flag | none | none |
| On reconnect | pending (E1) | none | each worker registers its cut-off sandboxes through `ClaimOrphan`; overruns are reported, not killed | none | none |
| Default | D11 (approved) | off | off unless the cell grants a budget | n/a | n/a |
| Where it lands | pending (E1) | none | Phase 3 item 6, milestone M3 (GA) | TODOS.md | NOT in scope |
| Tests | pending with A | none | lab cuts of 1 min and 1 h with creates working; budget used up gives 503; each sandbox registered once; a paused cell refuses; an expired grant refuses | none | none |
| Effort and risk | estimate | none | human L / CC M, high | S (zero work now), low | S (zero work now), low |

Question: D3 — E1: Should creates keep working while a data plane is cut off from Aerol?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion.
ELI10: Today the plan says that while the link to Aerol is down, running sandboxes keep running but every new create fails with 503. For an agent platform, creating sandboxes is the main thing customers do, so an Aerol outage would stop all BYOC customers at once. The idea: Aerol gives each data plane a budget ahead of time (say, up to 1,000 sandboxes for 24 hours). When cut off, the customer's gateways place new non-HA sandboxes themselves within that budget, and the workers report them to Aerol when the link comes back, using the existing claim path.
Stakes if we pick wrong: without it, any Aerol outage is a full create outage for every BYOC customer; with it, we add a second way to place sandboxes inside the most fragile code.
Recommendation: A) Add because it turns "Aerol down means no new sandboxes" into "Aerol down means nothing stops", which no plan item covers today and buyers ask about first; it reuses `ClaimOrphan`, stays off unless the cell grants a budget (D11), and lands at GA, not before the design partner.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Add to this plan's scope (recommended)
  ✅ An Aerol outage no longer stops new sandboxes; creates become as available as self-hosted
  ✅ Answers the first question a platform buyer asks about a vendor-run orchestrator
  ❌ A second placement path in the most fragile code: human L / CC M, high risk
B) Defer to TODOS.md
  ✅ Phase 3 stays focused on never losing running sandboxes, which must come first
  ✅ The design is written down with context, ready to pick up after GA
  ❌ Until it is built, every Aerol outage stops new sandboxes for every BYOC customer
C) Skip
  ✅ Zero added work, and the simplest model to explain to customers
  ✅ No chance of a quota overrun while a data plane is cut off
  ❌ Rivals with a keep-working mode can claim better availability than AerolVM
Net: about a month of high-risk work at GA versus Aerol outages stopping every customer's creates.
Header: E1 creates
A) Add to this plan's scope (recommended)
Phase 3 gains item 6, cut-off creates for non-HA sandboxes within a cell-granted budget, by GA (M3). Effort L, risk high; reuses `ClaimOrphan`; tested by lab cuts. ✅ Aerol outages stop no creates. ✅ Answers buyers' first question. ❌ Second placement path in fragile code.
B) Defer to TODOS.md
Write it to TODOS.md with context for after GA; creates keep answering 503 while cut off. Effort S (zero work now), risk low. ✅ Phase 3 stays focused. ✅ Design kept for later. ❌ Outages still stop all creates.
C) Skip
Not wanted: creates keep needing the orchestrator. Effort S (zero work now), risk low. ✅ No added work. ✅ No quota overrun risk. ❌ Rivals can claim better availability.

#### Answered decision E2 (D4, 2026-12-19: Add)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| A customer leaves Aerol but keeps its sandboxes | pending (E2) | no path; the plan never says | one tested take-home: the customer's operator starts local orchestrator pods, restores the cell from Aerol's final backup, switches gateways and workers from remote to local | no path until built after GA | no path |
| Keys in the exported backup | pending (E2) | none | before export, the cell re-wraps its control ring under a key the customer gives; Aerol keeps no copy | none | none |
| Offboarding (customer quits without take-home) | pending (E2) | not covered | creates pause; take-home stays offered until a stated date; then Aerol deletes the cell, its backups and its link entry, and sends a deletion receipt | not covered | not covered |
| Reuse | evidence | backup and restore (`docs/src/content/docs/cluster/backup.mdx`); operator starts one orchestrator pod then grows (`ensureServers`, `operator/internal/controller/cluster_controller.go:465`) | used | none | none |
| Where it lands | pending (E2) | none | Phase 7 item 6, milestone M3 (GA) | TODOS.md | NOT in scope |
| Tests | pending with A | none | lab take-home with running sandboxes: none lost, creates paused under 60 s, sandbox tokens still verify, the next upgrade runs on the local orchestrator; deletion receipt lists every deleted backup | none | none |
| Effort and risk | estimate | none | human M / CC M, medium | S (zero work now), low | S (zero work now), low |

Question: D4 — E2: Should a customer be able to take its orchestrator home, and should the plan say how offboarding works?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion.
ELI10: Today the plan has no answer to "what if we leave Aerol?" The orchestrator holds the placement records for all of a customer's sandboxes; without it, their data plane cannot make new sandboxes. Since every line of sandboxd is open source, the customer could run the orchestrator themselves. The idea: one tested take-home step. Aerol hands over a final backup of the cell (re-sealed with the customer's own key), their operator starts local orchestrator pods from it, and the data plane switches over. The same plan says what Aerol deletes, and when, if a customer simply quits.
Stakes if we pick wrong: without it, "no lock-in" is a claim, not a promise, and security reviews have no offboarding answer; with it, we add a Raft hand-off between two networks that needs its own chaos test.
Recommendation: A) Add because "you can leave any time and keep every sandbox" is the cheapest trust lever for adoption, most of the parts exist (backup and restore, the operator's grow-from-one start, the remote/local switch), and a written offboarding path is something every security review asks for anyway.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Add to this plan's scope (recommended)
  ✅ "No lock-in" becomes a tested promise: a customer can leave and keep every sandbox
  ✅ Defines offboarding (what Aerol deletes, and when), which security reviews ask for
  ❌ A Raft hand-off across two networks: human M / CC M, and it needs its own chaos test
B) Defer to TODOS.md
  ✅ Keeps the GA list shorter; take-home can follow once the first customers are live
  ✅ The design is written down with context, ready to pick up after GA
  ❌ Until it is built, a customer that leaves Aerol loses the ability to make sandboxes
C) Skip
  ✅ Zero added work, and no export path for Aerol to secure
  ✅ Customers who want full control can still choose self-hosted from day one
  ❌ Buyers worried about vendor dependence get no answer, and offboarding stays undefined
Net: about two weeks of medium-risk work versus no exit and no offboarding story.
Header: E2 take home
A) Add to this plan's scope (recommended)
Phase 7 gains item 6: a tested take-home of the control cell, re-sealed with the customer's key, plus a written offboarding and deletion path, by GA (M3). Effort M, risk medium. ✅ No lock-in, tested. ✅ Offboarding defined. ❌ Cross-network Raft hand-off.
B) Defer to TODOS.md
Write it to TODOS.md with context for after GA; no exit or offboarding path until then. Effort S (zero work now), risk low. ✅ Shorter GA list. ✅ Design kept for later. ❌ Leaving Aerol stops new sandboxes.
C) Skip
Not wanted: customers who want control pick self-hosted from the start. Effort S (zero work now), risk low. ✅ No added work. ✅ No export path to secure. ❌ No lock-in or offboarding answer.

#### Answered decision E3 (D5, 2026-12-19: Add)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| Record of Aerol's actions on the customer's cell | pending (E3) | none the customer can read; 5.4 lists Aerol's powers only | every admin call on a remote-mode cell writes one audit event: who (fleet manager, named Aerol staff, or the customer's admin), what, target, when, reason | none until built after GA | none |
| Which calls | pending (E3) | none | rollout steps, drain, cordon, evacuate, decommission, pause and resume creates, quota and cell-limit changes, deny list, placement deletes, cut-off budget (E1), take-home (E2) | none | none |
| How the customer sees it | pending (E3) | none | the cell sends the events over the link with sequence numbers; gateways keep them and serve them on the existing audit routes, so they flow into the customer's audit export and witness | none | none |
| Link contents (5.3) | pending (E3) | cell to node: commands only | adds "cell to node: Aerol action log" | unchanged | unchanged |
| Where it lands | pending (E3) | none | Phase 4 item g, milestone M2 (design partner) | TODOS.md | NOT in scope |
| Tests | pending with A | none | a test that lists every admin route on a remote-mode cell and fails if one writes no event (like the route wall in 4d); one event per call; no gap after a link cut | none | none |
| Effort and risk | estimate | none | human M / CC S, low | S (zero work now), low | S (zero work now), low |

Question: D5 — E3: Should customers be able to read a log of every action Aerol takes on their cell?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion.
ELI10: Aerol holds admin rights on each customer's orchestrator. That means Aerol can start upgrades, drain or move workers, pause creates, change quotas, and delete placement records (which stops sandboxes). Today nothing records those actions where the customer can see them. The idea: every such action writes an audit event naming who did it and why; the orchestrator sends the events down the link, and the customer's gateways add them to the audit log the customer already has, including its tamper-proof copy.
Stakes if we pick wrong: without it, a customer's security team has to take Aerol's word for what Aerol did; with it, we add one link message and an audit hook on each admin route.
Recommendation: A) Add because it is low-risk work that turns the trust model from a promise into a record the customer holds, the audit export and witness already exist, and the first design partner's security review will ask for it, so it belongs in M2.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Add to this plan's scope (recommended)
  ✅ The customer's own audit log shows every Aerol action, with who, what and why
  ✅ Reuses the existing audit export and tamper-proof witness; low risk, human M / CC S
  ❌ Every new admin route must now emit an event, and a test enforces it from day one
B) Defer to TODOS.md
  ✅ M2 stays focused on the link, the brake and the key split
  ✅ The design is written down with context, ready to pick up later
  ❌ The first design partner's security review gets a promise, not a record
C) Skip
  ✅ Zero added work, and no new message type on the link
  ✅ Customers can still see version changes through upgrade events that exist today
  ❌ Drains, moves, pauses and deletes by Aerol stay invisible to the customer
Net: about a week of low-risk work versus asking customers to trust what they cannot see.
Header: E3 Aerol log
A) Add to this plan's scope (recommended)
Phase 4 gains item g: every admin call on a remote-mode cell is audited and sent to the customer's gateways and audit export, by the design partner (M2). Effort M, risk low. ✅ Customer sees every Aerol action. ✅ Reuses audit export. ❌ Every admin route must emit an event.
B) Defer to TODOS.md
Write it to TODOS.md with context for later; no customer-readable record of Aerol's actions until then. Effort S (zero work now), risk low. ✅ M2 stays focused. ✅ Design kept for later. ❌ Security review gets a promise.
C) Skip
Not wanted: the trust model in 5.4 stays a written promise. Effort S (zero work now), risk low. ✅ No added work. ✅ No new link message. ❌ Aerol's drains and deletes stay invisible.

#### Answered decision E4 (D6, 2026-12-19: Add)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| How Aerol support sees a customer's problem | pending (E4) | control-cell state and allowlisted metrics only; break-glass is "a later design" (Phase 7 item 4) | plus `aerolvm support bundle`: one file the customer makes, reads and uploads | unchanged until built after GA | unchanged |
| What the bundle holds | pending (E4) | none | node list and versions, link state, recent errors and refusals, operator events, config with every secret field removed | none | none |
| Redaction rule | pending (E4) | none | an allowlist of fields, not a blocklist; the command prints what is inside before writing | none | none |
| Who can use it | pending (E4) | none | BYOC and self-hosted alike | none | none |
| Where it lands | pending (E4) | none | Phase 7 item 7, milestone M2 (design partner) | TODOS.md | NOT in scope |
| Tests | pending with A | none | a bundle from a cell with env secrets, registry passwords, tokens and keys set contains none of them; the bundle lists the same nodes and versions as `aerolvm` reports | none | none |
| Effort and risk | estimate | none | human S / CC S, low | S (zero work now), low | S (zero work now), low |

Question: D6 — E4: Should the plan add a support bundle the customer makes, reads and uploads?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion.
ELI10: In BYOC, Aerol cannot log in to the customer's machines, so when something breaks, support is guessing. Teams that run BYOC say this is the hardest day-two problem. The idea: one command, `aerolvm support bundle`, gathers node versions, link state, recent errors and settings with every secret removed into one file. The customer reads it and attaches it to a ticket. It works for self-hosted users too.
Stakes if we pick wrong: without it, every self-serve trial that hits a problem becomes a slow back-and-forth; with it, a redaction mistake could leak a secret, so the test must prove none are in the file.
Recommendation: A) Add because it is small, low-risk work that makes self-serve trials supportable without any access to the customer's account, and it serves self-hosted users the same day, so it fits the design-partner milestone.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Add to this plan's scope (recommended)
  ✅ Support gets the facts in one file without logging in to the customer's account
  ✅ Small work (human S / CC S) that also helps every self-hosted user
  ❌ The redaction must be right; a missed field could put a secret in a support ticket
B) Defer to TODOS.md
  ✅ M2 stays focused on the link, the brake and the key split
  ✅ The design is written down with context, ready to pick up later
  ❌ Early customers' problems get debugged by back-and-forth messages
C) Skip
  ✅ Zero added work, and no new file that could carry a secret by mistake
  ✅ Allowlisted metrics and control-cell state still give support some view
  ❌ The hardest day-two problem of BYOC stays unsolved until break-glass is designed
Net: a few days of low-risk work versus slow support for the first BYOC customers.
Header: E4 bundle
A) Add to this plan's scope (recommended)
Phase 7 gains item 7: `aerolvm support bundle`, an allowlist-redacted file the customer reads and uploads, by the design partner (M2). Effort S, risk low. ✅ Support without access. ✅ Helps self-hosted too. ❌ Redaction must be right.
B) Defer to TODOS.md
Write it to TODOS.md with context for later; support keeps the control-cell view and metrics only. Effort S (zero work now), risk low. ✅ M2 stays focused. ✅ Design kept for later. ❌ Slow early support.
C) Skip
Not wanted: wait for the break-glass design instead. Effort S (zero work now), risk low. ✅ No added work. ✅ No secret-leak risk. ❌ Day-two support stays hard.

#### Answered decision E1, reopened (D7, 2026-12-19: Keep with the corrected design)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| Creates when no leader can be reached | D3 (approved, earlier design) | non-HA creates from a cut-off budget, Phase 3 item 6 | kept, with the corrected design below | 503 `orchestrator_unreachable` until built after GA | 503, kept |
| When cut-off mode starts | pending (E1) | "link down for 10 s" | no leader reachable for 10 s (a link cut, a cell quorum loss, or a 1-pod trial cell restart) | none | none |
| Budget accounting | pending (E1) | one budget per data plane, cached on every gateway | the cell splits the grant into a share per gateway; each gateway keeps its spend on disk; grant life is counted on a monotonic clock from the last refresh | none | none |
| Which worker | pending (E1) | "a worker its own gossip sees alive with room" | a fixed hash of the sandbox id over the workers gossip sees alive; the worker accepts or refuses, and the gateway tries the next one; a retry through any gateway reaches the same first worker, so `CreateSandboxWithID` catches it | none | none |
| Worker create path | pending (E1) | not stated | a cut-off create mode that skips the three leader calls and signs tokens with the gateway signer (Phase 4b); a boot-path change, so `/touch-create-sandbox` and a latency call-out | none | none |
| Calls to a cut-off sandbox | pending (E1) | not stated | workers announce cut-off sandboxes in data-plane gossip, so every gateway can route exec and preview to them | none | none |
| Registration on reconnect | pending (E1) | through `ClaimOrphan` (does not work) | a new version-gated FSM op that mints an incarnation and checks names (`validateNameUniqueLocked`); if the leader already holds the id, the leader's record wins and the cut-off copy is stopped and reported | none | none |
| Default | D11 (approved) | off unless the cell grants a budget | unchanged | n/a | n/a |
| Where it lands | D3 (approved) | Phase 3 item 6, M3 (GA) | Phase 3 item 6, M3 (GA); depends on Phase 4b | TODOS.md | NOT in scope |
| Tests | pending with A | lab cuts, budget, single registration, pause, expiry | those, plus 2 gateways sharing a budget, a gateway restart mid-cut, a retry through a second gateway, a reserve committed just before the cut, a leader change during registration, an FSM replay test, and boot-path latency with cut-off mode off | none | none |
| Effort and risk | estimate | human L / CC M, high | human XL / CC L, high | S (zero work now), low | S (zero work now), low |

Question: D7 — E1 (reopened): The cut-off-creates design was wrong and the right one is about twice as big. Keep it in this plan?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion, spec review round 1.
ELI10: You added "creates keep working while Aerol is down" (D3). I said it could reuse an existing claim step, `ClaimOrphan`. The spec reviewer checked the code: that step only works for a sandbox Aerol already knows about, so it cannot register a new one. Three more gaps showed up. Gateways cannot see which worker has room, because capacity no longer travels in gossip. Each gateway could spend the whole budget on its own. And the worker's create code asks the leader three times, so it needs a separate cut-off path. The fixed design gives each gateway its own share of the budget, picks the worker from the sandbox id so retries land in the same place, adds a cut-off create mode on the worker, and adds a new step in the orchestrator's state to register these sandboxes later. It does the same job, but it is about twice the work and it touches the create path and the Raft state, the two most fragile parts.
Stakes if we pick wrong: keeping it adds weeks of high-risk work before GA; dropping it means an Aerol outage stops new sandboxes for every BYOC customer.
Recommendation: A) Keep because the outcome you approved is unchanged and still nothing else in the plan covers it; the corrected design is buildable on today's code, stays off unless a budget is granted (D11), and every new piece has a named test, but plan for GA to move by about a month.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Keep in this plan with the corrected design (recommended)
  ✅ An Aerol outage, or a cell quorum loss, no longer stops new non-HA sandboxes
  ✅ Every gap the reviewer found has a fix and a named test; off unless a budget is granted
  ❌ About twice the earlier size (human XL / CC L) and it changes the create path and the Raft state
B) Defer to TODOS.md
  ✅ GA ships sooner, with the create path and Raft state left as they are
  ✅ The corrected design is written down, ready to build once the first customers are live
  ❌ Until it ships, any Aerol outage stops new sandboxes for every BYOC customer at once
C) Drop it (skip)
  ✅ No second placement path to build, test and keep correct in fragile code
  ✅ The simplest outage story: running sandboxes keep going, new creates wait for Aerol
  ❌ Rivals with a keep-working mode can claim better availability than AerolVM
Net: about a month more before GA versus new creates stopping whenever Aerol is down.
Header: E1 again
A) Keep in this plan with the corrected design (recommended)
Phase 3 item 6 uses the corrected design: per-gateway budget shares, worker picked by id hash, a cut-off create mode, a new version-gated FSM op, gossip routing. By GA (M3). Effort XL, risk high. ✅ Outages stop no non-HA creates. ✅ Every gap fixed and tested. ❌ Touches create path and Raft state.
B) Defer to TODOS.md
Move Phase 3 item 6 to TODOS.md with the corrected design; creates answer 503 when no leader is reachable. Effort S (zero work now), risk low. ✅ GA sooner. ✅ Design kept for later. ❌ Outages still stop all new sandboxes.
C) Drop it (skip)
Remove Phase 3 item 6; creates keep needing the orchestrator. Effort S (zero work now), risk low. ✅ No second placement path. ✅ Simplest outage story. ❌ Rivals can claim better availability.

#### Answered decision S1 (D8, 2026-12-19: Customer owns the root CA)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B |
|---|---|---|---|---|
| Who signs gateway and worker certificates | pending (S1) | the cell CA, held by Aerol | a CA in the customer's account (cert-manager, AWS Private CA or Vault), under the customer's root | the cell CA, held by Aerol (unchanged) |
| Who signs orchestrator certificates | pending (S1) | the cell CA | a sub-CA the customer's root issues to Aerol; peers accept the orchestrator role only through it | the cell CA (unchanged) |
| Join tokens for gateway and worker roles | pending (S1) | the cell mints them (`fleet.admin`) | refused by the cell; nodes join by certificate (external-CA mode, C23) | the cell mints them; every join is an event in the action log (4g) |
| Data-plane gossip key | pending (S1) | sent by the cell in the join answer | made and kept on the customer's side; never in a cell answer | sent by the cell (unchanged) |
| 5.4 "Aerol cannot read env or call data routes" | Phase 4 exit (approved plan) | stated as a guarantee | kept, and proved by a test | narrowed: "Aerol can add a node; Aerol does not, and you can see it in your action log and node list" |
| Take-home CA step (E2) | CEO-D4 (approved) | "rotate the cell CA" (no code supports it) | the customer revokes Aerol's sub-CA and issues a new one for its own orchestrator; no node certificate changes | Aerol deletes its CA copy and lists it in the receipt; real CA rotation written to TODOS.md |
| Customer setup | pending (S1) | none | must run or choose a CA; the EKS stack makes an AWS Private CA by default, the chart takes a cert-manager issuer elsewhere | none |
| Where it lands | pending (S1) | none | Phase 4 item h, milestone M2 (design partner) | 5.4 and Phase 7 item 6 text, M2 |
| Tests | pending with A or B | none | a node with an Aerol-signed certificate that claims a gateway or worker role is refused at join and on every peer route; a gateway never forwards a create to it; the cell refuses data-plane join tokens; no cell answer carries the gossip key; after revocation, old orchestrator certificates are refused | every data-plane join writes one action-log event |
| Effort and risk | estimate | none | human L / CC M, high (TLS identity and membership are fragile) | S, low |

Question: D8 — S1: Aerol's orchestrator can add its own worker to a customer's data plane. Should the customer own data-plane identity instead?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion, spec review round 2.
ELI10: Every gateway and worker proves who it is with a certificate. Today the orchestrator, which Aerol runs, holds the authority that signs those certificates, and it can make join tokens. So Aerol could add a worker of its own; the orchestrator could place sandboxes on it, and gateways would send it the sandboxes' env secrets. That breaks the plan's promise that Aerol cannot read env. The fix: the customer owns the root certificate authority, in their own account. It gives Aerol a smaller authority that can only sign orchestrator certificates. Gateways and workers get theirs from the customer's side, and peers accept a gateway or worker only with one of those. The data plane's gossip key also stays on the customer's side. Much of this exists already: external-CA mode (C23) joins nodes by certificate with no CA key on any server. It also fixes take-home: the plan asks the customer to replace the CA, which today's code cannot do; with this, the customer just revokes Aerol's smaller authority.
Stakes if we pick wrong: without it, a bank's security review finds that Aerol could read env secrets; with it, we add a new trust check in the most fragile code and every customer must have a certificate authority.
Recommendation: A) Customer owns the root because it makes the plan's main security promise true and testable, builds on external-CA mode that already ships, and removes the CA rotation that E2 cannot do today; the EKS stack can make the CA for the customer, so setup stays one stack.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Customer owns the root CA (recommended)
  ✅ "Aerol cannot read env or call data routes" becomes true, with a test that proves it
  ✅ Take-home just revokes Aerol's smaller authority; no CA rotation, no node certificate changes
  ❌ A new role check on certificates in the most fragile code: human L / CC M, high risk
B) Keep Aerol's CA and say so plainly
  ✅ No new trust code, and onboarding needs no certificate authority from the customer
  ✅ Every join is visible in the customer's action log and node list
  ❌ Aerol could add a node and read env; the guarantee becomes a promise backed only by logs
Net: a few weeks of high-risk trust work versus a security promise that rests on Aerol's word.
Header: Node trust
A) Customer owns the root CA (recommended)
New Phase 4 item h by M2: customer root CA, Aerol sub-CA for orchestrator certificates only, join by certificate, gossip key kept on the customer side; take-home revokes the sub-CA. Effort L, risk high. ✅ Env promise proved by test. ✅ No CA rotation needed. ❌ New role check in fragile code.
B) Keep Aerol's CA and say so plainly
5.4 says Aerol can add a node; every join is an action-log event; take-home relies on Aerol deleting its CA copy, with CA rotation in TODOS.md. Effort S, risk low. ✅ No new trust code. ✅ Joins visible to the customer. ❌ Env promise rests on Aerol's word.

#### Answered decision S2 (D9, 2026-12-19: Customer signs tokens and sign-in changes)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B |
|---|---|---|---|---|
| Who can make an API token | pending (S2) | anyone who can write the FSM, which includes Aerol | only a customer gateway: it signs the token record with a key in the customer's account; gateways refuse unsigned records | anyone who can write the FSM (unchanged) |
| Sign-in settings (identity file: issuers, bindings) | Q6 (approved): managed from Aerol's console | written by the cell, used by gateways as they are | still edited in Aerol's console; a change takes effect only after the customer's admin approves it at their own gateway, which signs it | managed from Aerol's console (unchanged) |
| Revoking a token | pending (S2) | anyone who can write the FSM | the customer, and also Aerol (a delete only denies access); every delete is an action-log event (4g) | anyone who can write the FSM |
| 5.4 "Aerol cannot call a sandbox data route" | CEO-D8 (approved goal) | false for tokens and issuers | true for tokens and issuers, proved by a test | narrowed: "Aerol can add a token or a sign-in issuer; Aerol does not, and you can see it in your action log" |
| Action log (4g) | CEO-D5 (approved) | token and identity writes not listed | token deletes and identity-change proposals listed | token writes and identity changes listed |
| Where it lands | pending (S2) | none | Phase 4 item i, milestone M2 (design partner) | 5.4 and 4g text, M2 |
| Tests | pending with A or B | none | a token record or identity change without the customer's signature is refused by every gateway; a token Aerol writes straight into the FSM cannot call exec; a console change waits for approval | every token write and identity change writes one action-log event |
| Effort and risk | estimate | none | human M / CC M, medium | S, low |

Question: D9 — S2: Aerol's orchestrator stores the API token list and the sign-in settings, so Aerol could make a token of its own. Should those need the customer's signature?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), scope expansion, spec review round 3.
ELI10: Gateways check API tokens against a list kept in the orchestrator's state. The sign-in settings (the identity file, which you chose to manage from Aerol's console) live there too. Since Aerol runs the orchestrator, Aerol could write a token or add a sign-in issuer of its own, then call exec through the customer's own gateway. That breaks the promise you chose in D8. The fix: a customer gateway signs each new token record and each sign-in change with a key in the customer's account, and every gateway refuses records without that signature. The console still edits sign-in settings, but a change takes effect only after the customer's admin approves it at their own gateway. Aerol can still delete tokens (which only blocks access), but cannot make them.
Stakes if we pick wrong: without it, the data-route promise from D8 is still false through tokens; with it, every sign-in change made in Aerol's console waits for a customer approval.
Recommendation: A) Customer signs because D8 only holds if tokens and sign-in rules hold too; it keeps your Q6 choice (the console still manages sign-in) and adds one approval step, and token creates already go through the customer's gateway, so they can sign there.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Customer signs tokens and sign-in changes (recommended)
  ✅ "Aerol cannot call a sandbox data route" holds for tokens and sign-in too, proved by a test
  ✅ The console still manages sign-in (your Q6 answer); only the last step moves to the customer
  ❌ Each sign-in change from the console waits for the customer's approval; human M / CC M
B) Keep them in Aerol's orchestrator and say so
  ✅ No new code, and console changes to sign-in apply at once
  ✅ Every token write and sign-in change shows in the customer's action log
  ❌ Aerol could make a token and call exec; the D8 promise rests on logs for tokens
Net: a few weeks of signing work and one approval step versus a data-route promise with a token-shaped hole.
Header: Token trust
A) Customer signs tokens and sign-in changes (recommended)
New Phase 4 item i by M2: gateways sign token records and identity-file changes with a customer-held key and refuse unsigned ones; console changes need the customer's approval. Effort M, risk medium. ✅ D8 promise covers tokens. ✅ Console keeps managing sign-in. ❌ Sign-in changes wait for approval.
B) Keep them in Aerol's orchestrator and say so
5.4 says Aerol can add a token or sign-in issuer; every such write is an action-log event. Effort S, risk low. ✅ No new code. ✅ Writes visible to the customer. ❌ D8 promise rests on logs for tokens.


### 12.4 Review sections (2026-12-19)

Depth: implementation-ready where the plan names code; capability level for
the private services. Each finding is marked CRITICAL GAP, WARNING or OK,
with what happened to it.

#### Section 1. Architecture

```
 CUSTOMER ACCOUNT                                        AEROL (AWS region)
 SDK/CLI/MCP -> Gateway --link mTLS :443--> NLB(TCP) -> SNI router -> Cell (3 pods / 1 trial)
                 |  signer 4b, token sign 4i                          Raft FSM: placement, tokens,
                 |  budget share 3.6, audit export 4g                  outbox 4g, pause, budget, exported
                 v                                                     ^ admin API
               Workers --link--> (same path)                     Fleet manager (private)
                 | cut-off journal 3.6, gossip broadcast
               KMS/Vault (data ring)   Root CA (4h)
 Operator (remote) --HTTPS--> cell: desired version, rollout

 Create over the link
 HAPPY : gw -> leader select+reserve -> worker (binding, PlacementOf over link) -> promote -> 200
 NIL   : no leader 10 s -> cut-off budget (non-HA) | 503 orchestrator_unreachable
 EMPTY : no worker with room -> 503 capacity; cut-off: every worker refuses -> 503
 ERROR : link drops after reserve -> 120 s reservation TTL; retry hits DeterministicSandboxID

 State: cell      normal <-> paused -> exporting -> exported   (exported -> normal refused)
        gateway   linked -> no leader < 10 s -> cut-off -> spent / expired -> registering -> linked
        journal   created -> registered | superseded | name dropped
```

1. CRITICAL GAP, R1, approved (CEO-D11: "Pin up to 90 days"), applied to
   Phase 7 item 1. The version pin and "cells first"
   (Phase 7 item 1) meet the active version: finalize moves it to the
   target's, and a worker below it gets no placements; a held rollout
   blocks the next one. The false "already allowed" line is replaced by
   the approved version floor and pin limit.
2. WARNING, corrected as a fact. An NLB cannot route by SNI when TLS passes
   through it. 5.2 and Phase 5 item 4 now name an SNI router tier (Caddy
   with caddy-l4, already in every release build).
3. WARNING, pending (fleet manager owner, private). The fleet manager holds
   admin on every cell; a break-in there could stop sandboxes for every
   customer (placement deletes). 4g makes it visible and 4h/4i keep it to
   availability. The fleet manager design must say how cell credentials
   are stored and scoped.
4. WARNING, pending (engineering review). After a regional outage every
   link redials and every cut-off journal registers at once. It must prove
   jittered redial, batched registration, and a lab run that reconnects 50
   workers and 2 gateways together.
5. OK. One transport seam (`PeerDialMember`); single points of failure are
   the regional NLB and SNI router, the customer's KMS and the customer's
   CA; nothing new is a report nobody reads (bundle, action log and receipt
   are product).

#### Answered decision R1 (D11, 2026-12-19: Pin up to 90 days)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| An orchestrator-only upgrade while the data plane is older | pending (R1); needed in every option, because without it any lag stops creates | finalize moves the active version up; older workers get no placements; a held rollout blocks the next one | finishes without moving the active version past the data plane's oldest node; features that need a new FSM op turn on when the data plane catches up | same as A | same as A |
| How long a customer may pin | Phase 7 item 1 (approved plan) | "pin a version", no limit | up to 90 days and up to 2 releases that change cluster state | no limit | no pin |
| After the limit | pending (R1) | not stated | Aerol runs the upgrade in the customer's maintenance window, with 14 days' notice | never | each upgrade runs within 14 days of release; window and approval can delay it until then |
| What Aerol must keep working | pending (R1) | not stated | new orchestrators with data planes up to 2 such releases behind | every old data-plane version, forever | data planes at most 14 days behind |
| Test | pending (R1) | none | lab: cell 2 releases ahead of a pinned data plane, creates keep working, the next cell upgrade can start | lab: same, with an older data plane | lab: cell ahead for the 14-day window, creates keep working |
| Effort and risk | estimate | none | human M / CC S, medium | human M / CC S, medium | human M / CC S, medium |

Question: D11 — R1: A customer's version pin can stop its creates. How long may a data plane stay behind its orchestrator?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), Section 1 (architecture).
ELI10: Phase 7 upgrades Aerol's orchestrator first, then the customer's machines, and lets the customer pin a version. Today's code does not allow that for long. When an upgrade finishes, the cluster's "active version" moves up, and any worker on an older version gets no new sandboxes. While an upgrade is held open, no other upgrade can start, so Aerol could not patch the orchestrator either. Every option below adds the same fix: an orchestrator-only upgrade finishes without moving the active version past the data plane's oldest node, so creates keep working, and new features turn on when the data plane catches up. The choice is how long a customer may stay behind.
Stakes if we pick wrong: with no limit, Aerol must keep every old data-plane version working with new orchestrators forever; with no pin, a customer cannot freeze versions, which some buyers require.
Recommendation: A) because it keeps the pin, bounds what Aerol must keep working to two releases, and gives every customer a written date by which upgrades happen.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Pin up to 90 days (recommended)
  ✅ Keeps the pin customers asked for, with a clear end date they can plan around
  ✅ Aerol keeps new orchestrators working with at most two older data-plane releases
  ❌ A customer still pinned after 90 days gets upgraded in its window, with notice
B) Pin with no limit
  ✅ The most control for the customer; no upgrade ever runs without them
  ✅ Same fix, so creates keep working however far behind they fall
  ❌ Aerol must keep every old data-plane version working with new orchestrators, forever
C) No pin, 14-day delay
  ✅ The smallest spread of versions to support and test
  ✅ Every customer runs a recent release within 14 days
  ❌ Buyers who must freeze versions (banks, audits) cannot
Net: a 90-day pin with a support window versus unbounded support or no pin at all.
Header: Version pin
A) Pin up to 90 days (recommended)
An orchestrator-only upgrade finishes at the data plane's oldest version, so creates keep working; a pin lasts up to 90 days and 2 state-changing releases, then the upgrade runs in the customer's window with 14 days' notice. Effort M, risk medium; lab-tested with the cell 2 releases ahead. ✅ Keeps the pin, with an end date. ✅ Bounded support. ❌ Upgrade after 90 days.
B) Pin with no limit
Same fix, so creates keep working; a customer may pin any version for as long as it likes, and features that change cluster state stay off until it upgrades. Effort M, risk medium; lab-tested with an older data plane. ✅ Most customer control. ✅ No forced upgrades. ❌ Aerol supports every old version forever.
C) No pin, 14-day delay
Same fix; customers set a window and approve each upgrade, but it runs within 14 days of release, and the "pin a version" line goes. Effort M, risk medium; lab-tested over the 14-day window. ✅ Fewest versions to support. ✅ Fleet stays current. ❌ No version freeze for strict buyers.

#### Section 2. Error and rescue map

```
 CODEPATH                        | WHAT CAN GO WRONG                      | ERROR
 link dial (link*.go)            | cert expired, wrong CA, role pin       | tls/x509, pin refused
                                 | SNI unknown at router; ping timeout    | conn reset; session closed
 link stream open                | too many streams                       | stream limit (new)
 PeerDialMember link transport   | node not linked                        | not linked (new)
 peer authorizer (client.go:410) | link flaps                             | 403 peer not alive
 certificate join (4h)           | customer CA down, CSR refused          | join refused: issuer
 brake (dead_owner.go)           | real mass death, no witness            | brake held
 cut-off create, gateway         | share used, paused, grant expired      | 503 named codes
 cut-off create, worker          | room/runtime/rule/cordon; journal fail | named refusal
 register op (FSM)               | placed row, name clash, quota          | superseded / name dropped / over quota
 action-log outbox (4g)          | cap hit while cut; same seq, new text  | gap marker; fork
 token sign / mirror (4i)        | KMS down; unsigned record              | kms unavailable; signature refused
 sign-in approval (4i)           | approve a stale proposal               | not defined  <- GAP
 TLS file reload (Phase 2.1)     | bad file                               | not defined  <- GAP
 take-home restore (7.6)         | restore fails after the fence          | no way back  <- GAP

 ERROR               | RESCUED? | ACTION                                    | USER SEES
 tls/x509, reset     | Y        | redial with backoff                       | nothing until lease ends
 stream limit        | Y        | 503 + Retry-After                         | retryable 503
 not linked          | Y        | rollout step retries; capacity is pushed  | nothing
 403 peer not alive  | N  GAP   | grace on link loss (pending)              | a failed call in a flap
 brake held          | Y        | hold, alert; ends on witness or share     | HA sandboxes frozen
 named refusal       | Y        | try the next worker                       | 503 only if all refuse
 superseded etc.     | Y        | audit event + counter (now defined)       | an audit event
 kms unavailable     | Y        | existing full-stop path                   | 503 on token create
 signature refused   | Y        | refuse and count                          | 401 for that token
 stale approval      | N  GAP   | pending (Section 4)                       | a lost sign-in change
 bad reload file     | N  GAP   | pending: keep the last good file          | every link drops
 take-home fails     | N  GAP   | pending: retry or abort                   | creates stay paused
```

1. WARNING, corrected under D11 and D8. The brake runs in remote mode only;
   a death the gateways confirm goes ahead above the brake's share.
2. WARNING, corrected under CEO-D7. "Reported" (E1 registration) now means
   an audit event in the customer's own audit log and a counter by outcome.
3. Pending (engineering review), each with what it must prove: a bad
   reload file keeps the last good one and alerts; the peer authorizer
   has a grace period on link loss, so one flap fails no forwarded call;
   a failed take-home has a tested way back (a retry from a fresh backup
   of the fenced cell, or a customer-signed abort before the switch);
   whether an admin may release a held brake by hand (an action-log
   event, 4g).

#### Section 3. Security and threat model

Checked in code: only server nodes take operator tokens, and a forwarded
request counts only from a server peer (`pkg/api/operator_token.go:40-49`);
worker and gateway certificates hold no role, only `cluster.internal`
(`pkg/controlplane/principal.go:128-146`).

| # | Threat | Likelihood | Impact | Mitigated? |
|---|---|---|---|---|
| T1 | Aerol calls exec with the cell's operator token; the cell forwards it as a server peer, and a worker accepts that today (`operator_token.go:46-49`) | Med | High | Partly: 4d said "orchestrator principal", and this principal is the token. Corrected under 4d and CEO-D8: the wall keys on the sending peer's role; test added |
| T2 | A customer admin on the cell lifts a non-payment pause or raises its cut-off budget | Med | Med | No. Corrected under Q5 and CEO-D7: the pause, budget, cell limits and trial caps accept only the fleet manager's credential; test added |
| T3 | A handshake flood on the internet-facing link endpoint starves every cell behind the shared SNI router | Med | Med | Partly (static stability). Pending (engineering review): per-source connection and handshake limits at the router, a handshake timeout, an optional source allow-list per cell; must prove one source's flood leaves other cells linked |
| T4 | A broken-into worker broadcasts "I hold X" for another worker's sandbox and draws its exec traffic during a cut | Low | High | No. Pending (engineering review): a broadcast never overrides a placement-feed or owner-cache row; must prove it with a test |
| T5 | The fleet manager is broken into: admin on every cell | Low | High | Partly (4g, 4h, 4i). Pending, Section 1 item 3 |
| T6 | A console sign-in proposal hides a new issuer | Low | High | Partly (4i approval). The approval must show the exact change (Section 11) |
| T7 | The trial CA's key sits in a Kubernetes Secret | Low | Med | The customer's own cluster; the docs say so (Phase 4h) |
| T8 | A node lies in its hello (for example its role) | Low | High | Yes: the role comes from the certificate (Phase 1 item 1) |

#### Section 4. Data flow and interaction edge cases

```
 CUT-OFF CREATE
 req -> gateway: share left? paused? grant live? -> rendezvous order -> id look-up (gossip map + ask workers)
     -> worker: room/runtime/rule/cordon? -> journal row -> create -> gossip broadcast -> 200
   nil/empty ........... same validation as today
   duplicate ........... id look-up returns the first copy
   worker timeout ...... was undefined; now retries the same worker
   stale gossip view ... ask every live worker (approved)

 REGISTRATION
 journal row -> register op [placed? reserved? name? quota?] -> FSM -> row marked -> audit event
   leader change ....... tested; resend is a no-op by id + incarnation
   deleted in the cut .. undefined (pending)

 SIGN-IN PROPOSAL (4i)
 console -> cell proposal -> gateway shows it -> customer approves -> gateway signs -> FSM -> gateways check
   two proposals ....... was a lost update; now the approval names its base version

 Reserve committed just before the cut, both orders
 Order 1: register first                     Order 2: promote first
 leader: R reserved (W2)                     leader: R reserved (W2)
 W1 register op: R not placed,               W2 promote: R placed
   cancel R, adopt W1                        W1 register op: placed row wins,
 W2 promote refused (R gone):                  W1 copy stopped + audit event
   W2 create cleanup removes its copy
 one sandbox (W1)                            one sandbox (W2)
 Mechanism: Raft orders the two applies; the register op decides inside its apply.
```

1. WARNING, corrected under CEO-D7: a worker timeout retries the same
   worker; only a named refusal moves on. Test added.
2. Test made exact under CEO-D7: the reserve-before-the-cut test runs in
   both apply orders.
3. WARNING, corrected under CEO-D9: an approval names its base version; a
   stale approval is refused. Test added.
4. Pending (engineering review), each with what it must prove: a cut-off
   sandbox deleted during the cut is never registered as running or
   recreated; unapproved proposals expire; an install that spent its
   one-time enrollment token and failed can get a new token from the
   console.

| Interaction | Edge case | Handled? |
|---|---|---|
| Approve a sign-in change | double click; stale | yes, after item 3 |
| `helm install` with the token | run twice; first run died halfway | second run refused; re-issue pending |
| Take-home | started twice | yes, the fence is already set |
| Support bundle | no cluster access | clear error (Phase 7 item 7) |

#### Section 5. Code quality

1. WARNING, wording note added (no behaviour change). "Witness" meant two
   things: the audit witness (`controlplane.Witness`,
   `pkg/controlplane/controlplane.go:224`) and Phase 3 item 2's liveness
   reports. Phase 3 item 2 now says which.
2. OK, reuse: 4g reuses `UpgradeAuditEvent`; 4d copies the
   `owner_scope_callsites_test.go` route-test style; Phase 0 reuses the
   `aerolvm k8s verify` cosign rule; 4h builds on external-CA mode; cut-off
   creates are a mode on the existing create path, not a copy.
3. WARNING, pending (engineering review). The register op has at least
   seven branches (unknown id, placed row, reserved row, name clash, over
   quota, already registered, deleted in the cut). It must be one decision
   function with a table test per branch, next to its FSM replay test.
4. OK. No abstraction for a problem that does not exist yet; each new
   piece maps to an approved decision.

#### Section 6. Tests

```
 NEW THING                    TYPE         HAPPY                     FAILURE                        EDGE                          IN PLAN?
 link session (P1.1)          unit+lab     node links, calls flow    wrong role/expired/revoked     cell restart, stream limit    yes
 reverse dial (P1.2)          lab          drain/rollout over link   not linked -> retry            40 ms netem                   yes (exit)
 membership+authorizer (P1.4) unit         link alive accepted       both dead -> 403               flap (grace pending)          yes
 capacity push (P1.6)         unit         push updates capacity     pushes stop -> no placements   -                             added
 remote settings (P2.1)       unit         remote mode boots         server role refused            file changed, no restart      added (reload)
 version floor (R1)           unit+lab     cell 2 ahead, creates ok  -                              next cell rollout starts      yes (R1)
 brake + liveness (P3.1-2)    unit         >50% dead holds           confirmed death goes ahead     flat cluster: no brake        added (2)
 cut-off creates (P3.6)       unit+lab     non-HA creates in a cut   share used/paused/expired      timeout; both apply orders    yes + added
 route wall (4d)              unit         allow-listed routes       exec via cell token refused    new route must pick a side    yes (T1)
 telemetry allowlist (4e)     unit         allowlisted metric sent   owner label never sent         trace url.path dropped        added
 AOCR off (4f)                unit         -                         settings refused               -                             added
 action log (4g)              unit+lab     one event per call        gap marker, fork alert         leader change, scale-down     yes
 customer CA (4h)             unit+lab     certificate join          Aerol cert as worker refused   pin swap                      yes
 signed tokens (4i)           unit         signed record works       unsigned refused               stale approval refused        yes + added
 vendor-only switches (T2)    unit         fleet manager sets pause  gateway/worker/admin refused   -                             yes (T2)
 preflight (P6.5)             unit         all green                 each red names its fix         -                             added
 metering (P7.2)              unit         one sample per window     failed send retried            restart: no double, no skip   added
 take-home (P7.6)             lab          cell moves, none lost     fence refuses writes           failed restore (pending)      yes
 support bundle (P7.7)        unit         same nodes as aerolvm     planted secrets absent         failure-path secrets          yes
```

Added tests are the ones CLAUDE.md requires for new code (a regression
test next to each changed cluster file), for behaviour already approved; no
new behaviour. What a green lab run does not prove: real NLB, PrivateLink,
KMS and cert-manager timing (Docker networks and local keys stand in); the
Phase 8 live runs cover those. Unit FSM tests do not prove network timing.

- The 2am Friday test: cut a data plane for 1 h during a rollout, with
  cut-off creates and a leader change at reconnect; no sandbox lost or
  doubled, no gap in the action log, tokens still valid.
- The hostile QA test: with the cell's operator token and admin, try every
  data route through the cell, an Aerol-signed worker, an unsigned token
  and a hidden issuer; all refused (4d, 4h, 4i).
- The chaos test: kill the cell leader mid-registration while 2 gateways
  are cut and 1 flaps.
- Pending (engineering review): the 1 h and 10 min cuts depend on time;
  which suites run on each PR and which nightly, with fake clocks for grant
  life and leases in unit tests. The Risks row "the lab runs both modes in
  CI" must say which.

#### Section 7. Performance

1. OK. Create over the link: at least 5 sequential cell calls and 2 Raft
   commits; about +5-10 ms at p50 in the same region, +200 ms or more at
   40 ms (AKS, GKE), p99 about twice p50. The Phase 1 spike measures it;
   Phase 1 item 7 removes 2 calls.
2. WARNING, pending (engineering review). A cut-off create asks every live
   worker for the id: 50 parallel asks at 50 workers, but 50,000 a second
   at 500 workers and 100 creates a second, and p99 follows the slowest
   worker. Bound it: the gossip id map first, then the top few workers in
   id-hash order. Must prove no duplicate when two gateways' views differ
   by that many workers.
3. Pending, Section 1 item 4: after a long cut, up to the whole budget
   registers through Raft at once; batch per worker.
4. OK. Memory: the outbox is capped; the cut-off id map and journal hold at
   most the budget; one session entry per node (default sizes open, 12.3).
   About 15k long-lived connections per region through the SNI router at
   100 cells of 50 workers; the Phase 8 scale test checks it. The journal
   table is read by "not registered"; `/add-store-column` covers its index.
   One KMS sign per token create, which is rare.

#### Section 8. Observability

Has: a brake alert; 4g gap and fork alerts; an audit event and counter per
cut-off outcome (Section 2); a health summary for Aerol (Phase 7 item 3);
runbooks (item 5); the support bundle. Traces work: today's HTTP runs inside
the link streams, so trace headers pass through. Missing: a named list of
metrics, alerts and dashboards (Prime Directive 5: they ship with the
feature): link state, round trip and redials; cut-off mode, budget left and
outcomes; brake held; outbox depth; signature refusals (an unsigned token
record is a sign of misuse); customer-CA certificate expiry; pin expiry
(R1). R2 approved (CEO-D12: "Metrics, alerts and dashboard"), applied as
Phase 7 item 8 by M2.

#### Answered decision R2 (D12, 2026-12-19: Metrics, alerts and dashboard)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| Named metrics | pending (R2) | brake count; cut-off outcome counter | `aerolvm_link_*` (state, round trip, redials), `aerolvm_cutoff_*` (mode, budget left, outcomes), brake held, outbox depth, signature refusals, certificate expiry, pin expiry | same as A | added phase by phase, unnamed |
| Customer-side alerts | pending (R2) | none named | Prometheus rules in `setup/prometheus/` with tests: link down, cut-off on, budget under 20 %, brake held, outbox near its cap, any signature refusal, certificate expiry under 14 days, pin expiry under 14 days | none | none |
| Customer-side dashboard | pending (R2) | none | one Grafana "data plane" dashboard in `setup/grafana/`, checked by `dashboard_metrics_test.go` | none | none |
| Aerol-side dashboards and pages | Phase 7 item 3 (approved) | fed by the health summary | same, using the same metric names | same | same |
| Runbooks | Phase 7 item 5 (approved) | six runbooks | plus one line per new alert | unchanged | unchanged |
| Where it lands | pending (R2) | none | Phase 7 item 8, M2 | Phase 7 item 8, M2 | none |
| Effort and risk | estimate | none | human M / CC S, low | human S / CC S, low | S (zero work now), low |

Question: D12 — R2: Should the plan name its BYOC metrics, alerts and dashboard, so both sides can see a problem before a customer reports it?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), Section 8 (observability).
ELI10: The plan adds many new ways for things to go wrong: the link drops, a data plane runs on its cut-off budget, the brake holds, Aerol's action log backs up, someone writes an unsigned token, a certificate or a version pin is about to run out. Today the plan names only three alerts and a health summary for Aerol. The repo already ships alert rules and Grafana dashboards with tests, in `setup/`. The idea: name the metrics once, add alert rules and one "data plane" dashboard there for the customer, feed Aerol's dashboards from the same names, and add one runbook line per alert.
Stakes if we pick wrong: without it, the first sign of a cut-off or a near-expired certificate is a customer's ticket; with it, a few days of work and alert rules to keep in step with the code.
Recommendation: A) because alerts and dashboards ship with the feature (Prime Directive 5), the folders and tests already exist, and a signature-refusal alert is the customer's own check that Aerol did not try to write a token.
Completeness: A=10/10, B=6/10, C=3/10.
Pros / cons:
A) Metrics, alerts and dashboard (recommended)
  ✅ Customers and Aerol see a cut-off, a held brake or a near expiry before anyone files a ticket
  ✅ A signature-refusal alert lets the customer check Aerol's behaviour on their own
  ❌ Alert rules and a dashboard to keep in step with the code; human M / CC S
B) Named metrics only
  ✅ Less to build; customers can write their own alerts from the names
  ✅ Aerol's dashboards still get consistent names from the health summary
  ❌ Each customer builds alerts by hand, and most will not
C) Leave as is
  ✅ No added work; metrics appear as each phase lands
  ✅ The three named alerts and the runbooks stay
  ❌ No list to check against; problems show up as tickets first
Net: a few days of low-risk work versus learning about cut-offs and expiries from customers.
Header: Alerts
A) Metrics, alerts and dashboard (recommended)
Phase 7 item 8 by M2: named link, cut-off, brake, outbox, signature-refusal, certificate-expiry and pin-expiry metrics; alert rules and one dashboard in `setup/` with their tests; a runbook line per alert; Aerol's side uses the same names. Effort M, risk low. ✅ Problems seen before tickets. ✅ Customer checks Aerol. ❌ More to maintain.
B) Named metrics only
Phase 7 item 8 by M2 names the metrics; no alert rules or dashboard in `setup/`. Effort S, risk low. ✅ Less to build. ✅ Consistent names. ❌ Customers write their own alerts.
C) Leave as is
No list; metrics are added as each phase lands. Effort S (zero work now), risk low. ✅ No added work. ✅ Current alerts stay. ❌ Problems surface as tickets.

#### Section 9. Deployment and rollout

1. WARNING, corrected as a fact (replay safety, CLAUDE.md). 12.3 said "four
   new FSM ops"; the plan makes at least ten FSM changes, and R1's version
   floor changes how an existing op applies. Blocker 2 now lists them, and
   R1's text adds its ops-version gate and replay test.
2. OK. The journal table is an idempotent `CREATE TABLE IF NOT EXISTS`
   through `/add-store-column`; every FSM change is behind a gate.
3. Rollback:

```
 bad release found
   |-- cell, rollout not finalized (--hold) --------> roll back (safe, active_version.go:29-30)
   |-- cell, a new op already applied --------------> no downgrade; restore from backup
   |-- data plane, operator rollout ----------------> roll back the image (StateRolledBack)
   |-- a feature, not a version:
         cut-off creates -> budget 0 (off at once)
         4h certificate pins, 4i signed tokens -> no off switch (off would reopen the hole)
```

4. OK. Mixed versions: the cell leads pinned data planes by design (R1);
   R1's lab test (cell 2 releases ahead) also proves the link hello works
   across that gap.
5. After enrolling a data plane. First 5 minutes: preflight green, every
   node linked, one create, exec and preview per runtime, the enrollment in
   the action log, no alert firing. First hour: capacity pushes steady, no
   redials, cut-off mode off.
6. Expansion: upgrade waves that stop themselves. R3 approved (CEO-D13:
   "Add to this plan's scope"), applied to Phase 7 item 1 by M3.

#### Answered decision R3 (D13, 2026-12-19: Add to this plan's scope)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C |
|---|---|---|---|---|---|
| How a wave moves to the next ring | Phase 7 item 1 (approved) | by schedule, window, pin (R1) and approval | the same, plus a soak time per ring (proposal: 24 h canary, 72 h before the rest) | unchanged | unchanged |
| What stops a wave | pending (R3) | nothing automatic | the fleet manager halts the wave and pages when the upgraded ring is worse than before on error and refusal rates, redials, failed rollout steps or cut-off entries (R2 names) | nothing until built | nothing |
| After a halt | pending (R3) | none | a person resumes, or rolls back with the cell's existing rollback | none | none |
| Where it lands | pending (R3) | none | Phase 7 item 1, M3; halt logic in the fleet manager (private), signals from the health summary (item 3) | TODOS.md | NOT in scope |
| Test | pending (R3) | none | a lab wave with a release that fails creates on the canary ring halts before the next ring, and pages | none | none |
| Effort and risk | estimate | none | human M / CC S, low | S (zero work now), low | S (zero work now), low |

Question: D13 — R3: Should upgrade waves stop themselves when a release makes the ring before them worse?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), Section 9 (deployment), expansion.
ELI10: In this model Aerol pushes new versions into many customers' accounts, ring by ring: Aerol's own, then canary customers, then everyone. Today a wave moves on by schedule or approval; nothing checks whether the last ring got worse. A bad release could reach every customer before anyone looks. The idea: each ring waits a soak time, and the fleet manager compares the upgraded ring's health (errors, refusals, link redials, failed rollout steps, cut-off entries) with before. If it got worse, the wave stops and pages a person, who resumes or rolls back. The cell already holds and rolls back rollouts; the health summary and R2's metrics give the numbers.
Stakes if we pick wrong: without it, one bad release can reach every BYOC customer; with it, some waves will stop on noise and need a person to resume them.
Recommendation: A) because Aerol, not the customer, ships the binary in this model, so the cost of a bad release grows with every customer, and the parts it needs (rollout hold and rollback, health by version, named metrics) are already in the plan.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Add to this plan's scope (recommended)
  ✅ A bad release stops at the canary ring instead of reaching every customer
  ✅ Built from parts already in the plan: rollout hold, health by version, R2 metrics
  ❌ Some waves will stop on noise and need a person to resume them
B) Defer to TODOS.md
  ✅ M3 stays shorter; rings, windows and approval still slow a bad release
  ✅ The design is written down, ready once there are enough customers to need it
  ❌ Until it is built, a bad release moves on unless someone is watching
C) Skip
  ✅ No added work; people decide each ring by hand
  ✅ No wave ever stops on noise
  ❌ The safety of every upgrade depends on someone watching the dashboards
Net: about a week of low-risk work versus every customer exposed to a bad release.
Header: Wave halt
A) Add to this plan's scope (recommended)
Phase 7 item 1 gains a soak time per ring and an automatic halt and page when the upgraded ring gets worse on named metrics; a person resumes or rolls back. By M3. Effort M, risk low; lab-tested with a bad release. ✅ Bad release stops at canary. ✅ Reuses plan parts. ❌ Some noisy halts.
B) Defer to TODOS.md
Write it to TODOS.md with context; waves keep moving by schedule and approval. Effort S (zero work now), risk low. ✅ Shorter M3. ✅ Design kept for later. ❌ A bad release moves on unwatched.
C) Skip
Not wanted: people decide each ring by hand. Effort S (zero work now), risk low. ✅ No added work. ✅ No noisy halts. ❌ Upgrades rely on someone watching.

#### Section 10. Long-term trajectory

Debt. Code: two cluster modes (flat, remote) in membership, the authorizer
and the transport; at least ten FSM changes; two operator shapes; two CA
paths. Operations: one Raft cell per customer; a two-release support window
(R1); regional SNI routers. Tests: both modes in the lab; hours-long cuts.
Docs: `byoc.mdx`, THREAT-MODEL, nine or more runbooks, the `setup/`
dashboard.

Reversibility (5 = easy): link and remote mode 4 (off by default); cut-off
creates 4 (budget 0); action log 4; R1 floor 3; new FSM ops 2 (no downgrade
after first use); customer root CA (4h) 2 and signed tokens (4i) 2 (one-way
once customers enroll). Overall 3 of 5. The one-way parts hold the "Aerol
cannot read" promise, so they should be permanent; Section 9 lists them.

Next: VM data planes (after the VM lease fence, TODOS P1); cells in Azure
and Google Cloud; an Aerol-hosted API edge option; multi-region federations
on C16 cells. Platform: split cells for self-hosters; "the customer signs
what the vendor proposes" (4i) for any vendor-changed setting; the action
log for any operator. In a year the code still says "server"; the naming
note covers it. No new issues.

#### Section 11. Design and UX (narrow: CLI and customer-facing states)

The console is private. In this repo: the preflight, the sign-in approval
(4i), `aerolvm support bundle`, take-home, and the R2 dashboard.

```
 Console sign-up (private) -> region -> trial cell + one-time token
   -> CloudFormation quick-create  OR  helm install + token
      -> preflight: each check PASS/FAIL + fix -- any FAIL --> stop, fix shown
         all PASS -> install -> nodes link -> console shows "linked"
            -> SDK quickstart pointed at the customer's own gateway
 Console proposes a sign-in change -> gateway shows the exact change -> approve (signs) | leave (expires, pending)
 aerolvm support bundle -> shows what is inside -> writes one file -> customer attaches it
```

| Feature | Loading | Empty | Error | Success | Partial |
|---|---|---|---|---|---|
| Preflight | checks running | n/a | FAIL + fix | all PASS | some FAIL: install stops |
| Sign-in approval | n/a | no proposals | stale: refused | applied | n/a |
| Support bundle | gathering | n/a | no cluster access | file written | free text left out |
| Data-plane dashboard (R2) | n/a | no data plane yet | link down | linked | cut-off |

1. WARNING, corrected under CEO-D9: the approval shows the exact change,
   field by field, before it signs (T6).
2. Pending (engineering review): where the approval happens (likely an
   `aerolvm` command; there is no gateway web UI); the preflight prints
   PASS and FAIL as words, not colour alone.
3. No UI expansion proposed. `/plan-design-review` is not installed; add it
   with `./setup --add-include plan-design-review`.

#### Outside voice

Codex (`gpt-6.3-astra`) failed: the model is not available to this Codex
account (`model_not_found`). Fix: `gstack-config set model_frontier_openai
<model-id>` or `gstack-config set plan_review_tier smart`. The native
fallback (a Plan subagent, five-minute limit) finished in time; its
findings count as native, not outside coverage.

1. Critical: the cell serves the key feed that verifies sandbox tokens.
   Confirmed in code. O1 approved (CEO-D14: "Apply this change"),
   applied to Phase 4b.
2. High: Phase 3 item 4 (M2) set its default from the cut-off grant life
   (M3, off by default). Corrected: a fixed remote-mode default (value
   pending engineering review), at least the grant life when one exists; the Risks row
   matches.
3. Medium: the action log is written by the party it audits. O2 approved
   (CEO-D15: "Apply this change"), applied to Phase 4g.
4. Medium: pause, budget and registration are enforced on the customer's
   open-source build. Corrected as a fact in Section 8 (Risks): the
   contract covers modified builds; the fleet manager decides which plans
   get a cut-off budget.
5. Medium: the take-home fence can wait a full grant life. Corrected: the
   worst case is stated in Phase 7 item 6. Pending (engineering review):
   shorten grants ahead of a planned take-home, so the wait is short.
6. Low: Aerol could point one team's sealed env at another team's sandbox.
   Not yet checked: a sealed ref names the sandbox id and incarnation
   (`internal/service/service.go:2938`), not the tenant owner. Pending
   (engineering review): prove a leader cannot move a binding to another
   sandbox, or have the worker check that the binding and placement row
   name the same sandbox id and owner as the create it serves.

#### Answered decision O1 (D14, 2026-12-19: Apply this change)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C | D |
|---|---|---|---|---|---|---|
| Who may add a key that verifies sandbox tokens | D7 and 5.4 (approved goal) | the cell's key feed (`server_signing.go:15-22`) | only keys a customer-held key signed; workers refuse others | the cell (Aerol can add one) | unchanged until checked | unchanged, row stays open |
| Cloud-identity keys and the JWKS | D7 (approved goal) | FSM op 35 on the cell | same rule; the gateway's JWKS shows only signed keys | the cell | unchanged until checked | unchanged |
| Which key signs | 4i (CEO-D9, approved) | none | the same customer-held data-ring key that signs token records | none | open | open |
| 5.4 "Aerol cannot sign a sandbox or cloud-identity token" | approved plan | stated, not true | true, proved by a test | narrowed: "Aerol can add a verification key" | stated, not true | stated, not true |
| Tests | pending (O1) | none | a key the cell adds is refused by every worker and never appears in the JWKS; key rotation by the customer still works; Phase 4 exit | none | none | none |
| Where it lands | pending (O1) | Phase 4b, M2 | Phase 4b, M2 | 5.4 text | none yet | none |
| Effort and risk | estimate | none | human M / CC S, medium | S, low | S (zero work now), low | S (zero work now), low |

Question: D14 — O1: Aerol's orchestrator serves the list of keys that verify sandbox tokens, so it could add its own key. Should the customer's key sign that list?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), outside voice (native fallback), finding 1.
ELI10: Phase 4b moves token signing from Aerol's orchestrator to the customer's gateways. But workers check sandbox tokens against a list of public keys, and today only orchestrator nodes serve that list (`internal/cluster/server_signing.go:15-22`). The cloud-identity keys are kept the same way. So Aerol would not need the customer's signer: it could add a key of its own to the list and make tokens that open the customer's sandboxes, or that the customer's AWS account trusts. This is the same hole you closed for API tokens in D9. The fix uses the same tool: the customer's key signs every key on the list, and workers and the gateway's public key page accept only signed keys.
Stakes if we pick wrong: without it, "Aerol cannot open your sandboxes" is false through added keys; with it, every key rotation needs the customer's signing key to be reachable.
Recommendation: A) because D7 and D9 only hold if the key list holds too, the signing key from 4i already exists, and the test is short: a key the cell adds must be refused.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Apply this change (recommended)
  ✅ "Aerol cannot sign a sandbox or cloud-identity token" becomes true, proved by a test
  ✅ Reuses the customer-held signing key from 4i; no new key to manage
  ❌ Every key rotation needs the customer's signing key; human M / CC S
B) Keep the current value
  ✅ No new work; key rotation stays inside the orchestrator
  ✅ Key changes still show in the action log (4g)
  ❌ Aerol could add a key and open customer sandboxes; 5.4 must say so
C) Investigate before choosing
  ✅ Confirms how workers fetch keys in remote mode before any design
  ✅ Nothing is committed until the facts are in
  ❌ The hole stays open in the plan until someone comes back to it
D) Defer this change only
  ✅ The rest of the review goes ahead unchanged
  ✅ The finding stays on record with its evidence
  ❌ The question stays open, and the plan's main promise stays false
Net: a small reuse of 4i's signing key versus a token-shaped hole in D7.
Header: Key list
A) Apply this change (recommended)
Phase 4b: a customer-held key (4i's) signs every key that verifies sandbox and cloud-identity tokens; workers and the gateway's JWKS refuse unsigned keys. Test: a key the cell adds is refused. By M2. Effort M, risk medium. ✅ D7 becomes true. ✅ Reuses 4i's key. ❌ Rotation needs the customer's key.
B) Keep the current value
Phase 4b as written; 5.4 says Aerol can add a verification key, and key changes show in the action log. Effort S, risk low. ✅ No new work. ✅ Changes visible in 4g. ❌ Aerol could open sandboxes.
C) Investigate before choosing
Check how remote workers fetch and cache keys, then come back with a design. Effort S (zero work now), risk low. ✅ Facts first. ✅ Nothing committed. ❌ Hole stays open meanwhile.
D) Defer this change only
Leave O1 unresolved in the ledger and report; nothing else changes. Effort S (zero work now), risk low. ✅ Review goes on. ✅ Finding kept. ❌ Main promise stays false.

#### Answered decision O2 (D15, 2026-12-19: Apply this change)
Commitment comparison:

| Commitment | Source/approval or pending | Current | A | B | C | D |
|---|---|---|---|---|---|---|
| Who writes the action log | 4g (approved) | the cell (outbox, sequence and content) | the cell, plus a second record on customer nodes | the cell | unchanged until checked | unchanged, row stays open |
| What customer nodes record | pending (O2) | nothing | every cell call they accept on a 4d allow-list route; gateways also record placement deletes, deny-list changes and token deletes they see in their feeds | nothing | nothing | nothing |
| Mismatch | pending (O2) | none | an alert (R2 rules) when a node record has no matching action-log event | none | none | none |
| 5.4 wording | approved plan (5.4, "Each of those admin calls writes an event to the customer's audit log") | that sentence, with no word on who writes it | adds which actions only the cell records (nothing that reaches the data plane) | adds "the cell writes this log itself" | unchanged | unchanged |
| Tests | pending (O2) | 4g route test | a modified cell that skips an event triggers the mismatch alert in the lab | none | none | none |
| Where it lands | pending (O2) | Phase 4g, M2 | Phase 4g, M2 | 5.4 and `byoc.mdx` text | none yet | none |
| Effort and risk | estimate | none | human M / CC S, low | S, low | S (zero work now), low | S (zero work now), low |

Question: D15 — O2: The action log of Aerol's actions is written by Aerol's own orchestrator. Should customer nodes keep their own record and alert on a mismatch?
Project/branch/task: CEO review of plans/managed-sandbox-plane.md (PR #1900), outside voice (native fallback), finding 3.
ELI10: Phase 4g gives the customer an action log: every admin action Aerol takes shows up in the customer's audit log. But Aerol's orchestrator writes that log. If Aerol ran a changed build, it could leave an event out, and the customer would never know. Our test only proves that Aerol's honest code writes every event. Every action that touches the customer's data plane reaches it through the allow-listed routes from 4d, or shows up in the gateways' feeds (placement deletes, deny-list changes, token deletes). So the customer's own nodes can keep a second record of what they received, and an alert fires when that record has something the action log does not.
Stakes if we pick wrong: without it, the action log proves only what Aerol chose to write; with it, a bit more code on customer nodes and one more alert rule.
Recommendation: A) because the log's whole job is to let the customer check Aerol, the customer's nodes already see every call that matters, and R2's alert rules give the mismatch alert a home.
Note: options differ in kind, not coverage — no completeness score.
Pros / cons:
A) Apply this change (recommended)
  ✅ A changed orchestrator that skips an event is caught by the customer's own nodes
  ✅ Uses calls the nodes already receive (4d routes) and R2's alert rules
  ❌ More code on customer nodes and one more alert to keep in step; human M / CC S
B) Keep the current value
  ✅ No new work; the log stays one simple stream from the cell
  ✅ The docs say plainly that the cell writes the log itself
  ❌ The log proves only what Aerol chose to write
C) Investigate before choosing
  ✅ Lists exactly which actions reach the data plane before any design
  ✅ Nothing is committed until the facts are in
  ❌ The gap stays open in the plan until someone comes back to it
D) Defer this change only
  ✅ The rest of the review goes ahead unchanged
  ✅ The finding stays on record with its evidence
  ❌ The question stays open, and 5.4 still says more than it proves
Net: a small second record on customer nodes versus a log the customer has to take on trust.
Header: Action log
A) Apply this change (recommended)
Phase 4g: customer nodes record every cell call they accept and gateways record placement deletes, deny-list changes and token deletes they see; an alert fires on any with no action-log event. By M2. Effort M, risk low. ✅ Catches a changed cell. ✅ Reuses 4d and R2. ❌ More to maintain.
B) Keep the current value
Phase 4g as written; 5.4 and the docs say the cell writes the log itself. Effort S, risk low. ✅ No new work. ✅ Honest docs. ❌ Log is on trust.
C) Investigate before choosing
List which actions reach the data plane, then come back with a design. Effort S (zero work now), risk low. ✅ Facts first. ✅ Nothing committed. ❌ Gap stays open meanwhile.
D) Defer this change only
Leave O2 unresolved in the ledger and report; nothing else changes. Effort S (zero work now), risk low. ✅ Review goes on. ✅ Finding kept. ❌ 5.4 says more than it proves.

### 12.5 Review outputs (2026-12-19)

#### Reality rows

| premise | claim | file:line receipt | verdict |
|---|---|---|---|
| P1 | Finalize commits the target's fv | internal/cluster/active_version.go:29 | verified |
| P2 | A member below the active fv gets no placements | internal/cluster/placement.go:283 | verified |
| P3 | Only finalized or rolled-back rollouts allow a new one | internal/cluster/fsm_rollout.go:745 | verified |
| P4 | Release Caddy builds caddy-l4 | .github/workflows/release.yml:417 | verified |
| P5 | caddy-l4 routes by SNI host | pkg/caddy/client.go:90 | verified |
| P6 | Operator tokens only on server nodes | pkg/api/server.go:199 | verified |
| P7 | A forwarded operator token counts only from a server peer | pkg/api/operator_token.go:47 | verified |
| P8 | Worker and gateway certificates hold no role | pkg/controlplane/principal.go:128 | verified |
| P9 | Only servers serve the sandbox-token key feed | internal/cluster/server_signing.go:15 | verified |
| P10 | Cloud-identity key set is an FSM op | internal/cluster/fsm_identity.go:30 | verified |
| P11 | Token mirror refuses API tokens after 60 s without a sync | internal/config/config.go:2080 | verified |
| P12 | Token records live in the FSM | internal/cluster/fsm_tokens.go:15 | verified |
| P13 | Capacity no longer travels in gossip | internal/cluster/gossip.go:1000 | verified |
| P14 | opClaimOrphan needs an existing row | internal/cluster/fsm.go:1697 | verified |
| P15 | A sealed ref names sandbox id and incarnation, not owner | internal/service/service.go:2938 | verified |
| P16 | join tokens route exists (fleet.admin) | internal/cluster/join.go:54 | verified |
| P17 | AWS Private CA monthly price | none | unverified |
| P18 | A leader cannot move a sealed binding to another sandbox | none | unverified |

unverified=2

REALITY: premise-table pass 16 of 18 claims re-read on origin/main 27d68e900 and match; unverified=2 (Private CA price, sealed-binding move) internal/cluster/active_version.go:29
REALITY: already-done pass one main commit since 2026-12-17 touches a named file (acbd4930c, node delete fixes); none builds plan work internal/cluster/fsm_rollout.go:745
REALITY: surface-check pass existing: aerolvm k8s verify, POST /v1/cluster/join-tokens, /v1/cluster/internal/signing-keys, SB_IDENTITY_MAX_STALE, SB_NODE_ROLE; aerolvm support bundle is new and marked new cmd/aerolvm/k8s_test.go:820
REALITY: binding-decisions pass no branch decision-log entries and no Binding decisions heading; Section 2 D1-D12 and Section 11 answers bind, and no section brings back an overruled default plans/managed-sandbox-plane.md:39
REALITY: numbers pass 60 s [measured: internal/config/config.go:2080]; 90-day pin [estimated: plans/managed-sandbox-plane.md:933]; 24 h and 72 h soak [estimated: plans/managed-sandbox-plane.md:942]; 20 % budget alert [estimated: plans/managed-sandbox-plane.md:1056]; create latency 19-34 ms [re-measure before gate: plans/managed-sandbox-plane.md:1225]; effort and months [estimated: plans/managed-sandbox-plane.md:1305]
REALITY: deferred-asks pass PR #1900 links no issue plans/managed-sandbox-plane.md:1102
REALITY: pr-count pass no .gstack/ship-policy.json, so one PR per wave; this plan is one docs PR (#1900) and the build ships by milestone wave plans/managed-sandbox-plane.md:1091
PLAN_REALITY: phase=ceo rows=7/7 missing=none unverified=2 verdict=complete

#### NOT in scope

Deferred by this review: none. Skipped by this review: none. Out of scope by
the owner's earlier decisions (Section 9), not reopened here:

| Item | Reason |
|---|---|
| A shared multi-customer Raft | D2: one control cell per data plane |
| Aerol-hosted API edge for BYOC | D5: the edge sits in the customer's account |
| VM (non-Kubernetes) data planes | D9: any Kubernetes 1.30+ in v1 |
| Cells in Azure or Google Cloud | D3: AWS, nearest region, for now |
| Native Google Cloud KMS, Azure Key Vault, their private links | D9: Vault or an HSM and the internet link in v1 |
| A required vendor role | D10: the AWS role stays optional |
| A global front door | Not needed while each customer calls its own gateway |
| Modified data-plane builds enforced in code | O4: the data plane is open source (D12); the contract covers it |

#### What already exists

| Need | Existing code | Reused? |
|---|---|---|
| Nodes join without a CA key on any server | external-CA mode (C23), `internal/config/config.go:2223-2229` | Yes, base of 4h |
| Rollout hold and rollback | `internal/cluster/fsm_rollout.go:743-747` | Yes, R1 and R3 |
| Active-version gating | `internal/cluster/active_version.go:29-30`, `placement.go:283` | Yes, R1 adds a floor |
| Audit event shape | `UpgradeAuditEvent`, `internal/cluster/upgrade_node.go:204` | Yes, 4g |
| Operator-token peer check | `pkg/api/operator_token.go:46-49` | Yes, 4d keys on it |
| Node roles from certificates | `pkg/controlplane/principal.go:128-146`, `peer_role.go:33-35` | Yes, 4d, 4h |
| SNI routing | caddy-l4 in release Caddy, `pkg/caddy/client.go:85-90` | Yes, link endpoint |
| Wrapped custody, Vault, PKCS#11 | `pkg/secrets` | Yes, 4a |
| Alert rules and dashboards with tests | `setup/prometheus/alerts_test.go`, `setup/grafana/dashboard_metrics_test.go` | Yes, R2 |
| Token mirror | `internal/identity/mirror.go:16-20` | Yes, 4i signs what it mirrors |
| Signed-release check | cosign rule in `aerolvm k8s verify` | Yes, Phase 0 |
| Cluster backup and restore | `docs/src/content/docs/cluster/backup.mdx` | Yes, take-home |
| Managed seam | `pkg/controlplane` (no-op by default) | Yes, health summary and export |

#### Dream state delta

```
 CURRENT (main 27d68e900)          THIS PLAN (M1-M3)                          12-MONTH IDEAL
 self-hosted, or vendor SaaS ----> BYOC on any Kubernetes 1.30+, outbound ----> + VM data planes, cells in Azure
 one trust domain                  443 only; customer CA, keys, tokens and       and Google Cloud, an Aerol-hosted
 orchestrator needed to create     key sets; cut-off creates; action log with    edge option, multi-region (C16),
                                   a second record; take-home; waves that        a global front door, break-glass
                                   halt; named metrics and alerts                support
```

After this plan the gap to the ideal is reach (more clouds, VMs, regions),
not trust or uptime.

#### Error and rescue registry

| Codepath | Failure | Error | Rescue | User sees | Test |
|---|---|---|---|---|---|
| link dial (new `link*.go`) | expired cert, wrong CA, role pin | tls/x509, pin refused | redial with backoff; link-down alert (R2) | nothing until the lease ends | P1.1 |
| SNI router | unknown SNI; handshake flood (T3) | conn reset | static stability; per-source limits pending | other cells may drop links | pending |
| link stream open | too many streams | stream limit | 503 + Retry-After | retryable 503 | P1.1 |
| `PeerDialMember` over the link | node not linked | not linked | retry; capacity is pushed | nothing | P1.2 |
| peer authorizer (`client.go:410`) | link flap | 403 peer not alive | grace pending | one failed call | pending |
| endpoints/trust file reload (P2.1) | bad file | parse error | keep the last good file, alert (pending) | every link drops if not | reload test; bad file pending |
| certificate join (4h) | customer CA down; CSR refused | join refused: issuer | retry; cert-expiry alert (R2) | new nodes wait | 4h |
| brake (`dead_owner.go`) | mass death, unconfirmed | brake held | hold and alert; a confirmed death goes ahead | HA sandboxes frozen | P3 |
| cut-off create, gateway | share used, paused, grant expired | 503 named codes | none needed | retryable 503 | P3.6 |
| cut-off create, worker | no room, runtime, rule, cordon; timeout | named refusal; timeout | next worker on a refusal; same worker on a timeout | 503 only if all refuse | P3.6 |
| gossip broadcast (cut-off) | forged "I hold X" (T4) | none | none yet (pending) | silent misrouting | pending |
| register op (FSM) | placed row, name clash, quota; deleted in the cut (pending) | superseded, name dropped, over quota | audit event and counter | an audit event | table tests (pending) |
| action-log outbox (4g) | cap hit; fork; skipped event (O2) | gap marker, fork, mismatch | alert | an alert | 4g, lab |
| token sign (4i) | KMS down | kms unavailable | existing full-stop path | 503 on token create | existing |
| token record or key set (4i, 4b) | unsigned, or a key the cell added (O1) | signature refused | refuse, count, alert (R2) | 401 for that token | 4i, 4b |
| sign-in approval (4i) | stale proposal | base version moved | re-propose | approval refused | 4i |
| token mirror, remote mode (P3.4) | long cut | none | fixed remote-mode limit | a revoked token works until reconnect (documented) | P3.4 |
| version pin (R1) | pin expires | none | upgrade in the window, 14 days' notice | a notice | lab |
| upgrade wave (R3) | bad release in a ring | halt | page; a person resumes or rolls back | only that ring affected | lab |
| take-home fence (P7.6) | a gateway is cut off | none | waits up to one grant life (documented) | creates paused that long | lab measures |
| take-home restore (P7.6) | restore fails after the fence | none | way back pending | creates stay paused | pending |
| sealed binding (O6) | a leader moves a binding | unknown | unknown (pending) | unknown | pending |
| modified data plane (O4) | ignores pause, budget or registration | none | contract; metering check | nothing | metering (partial) |

#### Failure modes registry

```
  CODEPATH                 | FAILURE MODE                  | RESCUED? | TEST?   | USER SEES?             | LOGGED?
  -------------------------|-------------------------------|----------|---------|------------------------|--------
  link dial                | cert/CA/pin                   | Y        | Y       | nothing, then alert    | Y
  SNI router               | handshake flood (T3)          | partial  | pending | other cells drop       | Y
  link stream open         | stream limit                  | Y        | Y       | retryable 503          | Y
  PeerDialMember           | not linked                    | Y        | Y       | nothing                | Y
  peer authorizer          | link flap                     | N        | pending | one failed call        | Y
  file reload              | bad file                      | N        | pending | every link drops       | pending
  certificate join         | customer CA down              | Y        | Y       | new nodes wait         | Y
  brake                    | mass death                    | Y        | Y       | HA frozen, alert       | Y
  cut-off gateway          | share/paused/expired          | Y        | Y       | 503 named              | Y
  cut-off worker           | refusal / timeout             | Y        | Y       | 503 if all refuse      | Y
  gossip broadcast         | forged ownership (T4)         | N        | N       | Silent                 | N      <- CRITICAL GAP
  register op              | placed/name/quota             | Y        | pending | audit event            | Y
  register op              | deleted in the cut            | N        | pending | sandbox comes back     | Y
  action-log outbox        | cap / fork / skipped event    | Y        | Y       | alert                  | Y
  token sign               | KMS down                      | Y        | Y       | 503                    | Y
  token record / key set   | unsigned / added key          | Y        | Y       | 401                    | Y
  sign-in approval         | stale                         | Y        | Y       | refused                | Y
  token mirror (remote)    | long cut                      | Y        | Y       | revoked token works    | Y
  version pin              | pin expires                   | Y        | Y       | notice                 | Y
  upgrade wave             | bad release                   | Y        | Y       | one ring affected      | Y
  take-home fence          | gateway cut off               | Y        | Y       | creates paused         | Y
  take-home restore        | restore fails                 | N        | pending | creates stay paused    | Y
  sealed binding           | leader moves binding (O6)     | unknown  | N       | unknown                | unknown
  modified data plane      | ignores pause/budget (O4)     | N        | N       | nothing (Aerol risk)   | partial
```

24 rows, 1 CRITICAL GAP (T4, pending engineering review). O6 is unknown,
not yet shown to be possible; the engineering review owns the check. O4 is
a billing risk to Aerol, accepted by contract (Section 8).

#### Scope expansion decisions

Full record: the CEO summary
(`~/.gstack/projects/aerol-ai-microvm/ceo-plans/2026-12-19-managed-sandbox-plane.md`).

- Accepted: E1 cut-off creates (CEO-D3, CEO-D7), E2 take-home (CEO-D4), E3
  action log (CEO-D5), E4 support bundle (CEO-D6), S1 customer root CA
  (CEO-D8), S2 signed tokens and sign-in changes (CEO-D9), R3 waves that
  halt (CEO-D13). Review fixes also accepted: R1 (CEO-D11), R2 (CEO-D12),
  O1 (CEO-D14), O2 (CEO-D15).
- Deferred: none.
- Skipped: none.

#### Diagrams

1. System architecture: 5.1 and 12.4 Section 1.
2. Data flow with shadow paths: 12.4 Section 1 (create over the link:
   happy, nil, empty, error) and Section 4.
3. State machines: 12.4 Section 1 (cell, gateway, journal).
4. Error flow: below.
5. Deployment sequence: below.
6. Rollback: 12.4 Section 9.

```
 ERROR FLOW: a create
 create -> gateway: link up and a leader? --no for 10 s--> cut-off budget granted? --no--> 503 orchestrator_unreachable
    | yes                                                    | yes
    v                                                        v
 leader reserve --no room--> 503 capacity           share left, not paused, grant live? --no--> 503 named code
    |                                                        | yes
    v                                                        v
 worker create --link drops--> reservation TTL 120 s;  worker: named refusal -> next worker; timeout -> same worker
    |                          retry -> same id             | all refuse -> 503
    v                                                        v
 200                                                   journal row -> 200 -> register on reconnect
                                                         -> superseded? stop copy + audit event
```

```
 DEPLOYMENT SEQUENCE: one release
 1. Build, sign (cosign), publish
 2. Aerol's internal ring: cells first; finalize waits for the data plane's oldest version (R1)
 3. Canary customers: cells, then each data plane in its window (gateways, then workers)
 4. Soak 24 h; the fleet manager compares the ring's health with before (R3)
      worse -> halt + page -> a person resumes, or rolls back (12.4 Section 9)
 5. Soak 72 h, then the rest, the same way; pins hold up to 90 days (R1)
 6. When every data plane of a cell is on the new version, finalize moves the active version
```

#### Stale diagram audit

| Diagram | Still true? | Action |
|---|---|---|
| 5.1 picture (Mermaid) | No: "TLS 443" hid the NLB and SNI router (Section 1); the customer's root CA (4h) was missing | Labels fixed; same boxes and arrows. Check the render on github.com after the push |
| 12.4 diagrams (Sections 1, 2, 4, 6, 9, 11) | Yes, written in this review | None |
| `internal/cluster/join.go:30` join-token flow comment | True for flat clusters | The 4h PR adds the certificate join beside it |
| `internal/cluster/active_version.go:29-30` steps comment | True today | The R1 PR updates step 2 (finalize in remote mode) |

## Implementation Tasks
Synthesized from this review's findings. Each task derives from a specific
finding above. Run with Claude Code or Codex; checkbox as you ship.
Estimates assume features ~30x, tests ~50x, architecture ~5x (human / CC).

- [ ] **T1 (P1, human: ~2w / CC: ~1d)** — cluster FSM — Put each new FSM change behind an ops-version gate with a replay test
  - Surfaced by: Section 9 — 12.3 blocker 2 (at least ten FSM changes, R1 changes an existing apply)
  - Files: internal/cluster/fsm.go, internal/cluster/join.go
  - Verify: `go test ./internal/cluster/... -run Replay`; a mixed-version cell test per change
- [ ] **T2 (P1, human: ~1w / CC: ~3h)** — rollout — Version floor and pin limit
  - Surfaced by: Section 1 — R1 (CEO-D11)
  - Files: internal/cluster/fsm_rollout.go, internal/cluster/active_version.go, operator/internal/controller/upgrade.go
  - Verify: regression and replay tests next to both cluster files; lab run with the cell 2 releases ahead
- [ ] **T3 (P1, human: ~1w / CC: ~3h)** — signer — Customer-signed key sets for sandbox and cloud-identity tokens
  - Surfaced by: Outside voice — O1 (CEO-D14)
  - Files: internal/cluster/server_signing.go, internal/cluster/fsm_identity.go
  - Verify: a key the cell adds is refused and absent from the JWKS; a customer rotation works; an added-key token cannot call exec
- [ ] **T4 (P1, human: ~3d / CC: ~2h)** — api — Route wall keys on the sending peer's role
  - Surfaced by: Section 3 — T1
  - Files: pkg/api/operator_token.go, pkg/api/server.go
  - Verify: an operator token sent through the cell cannot reach exec
- [ ] **T5 (P1, human: ~1w / CC: ~3h)** — action log — Second record on customer nodes and a mismatch alert
  - Surfaced by: Outside voice — O2 (CEO-D15)
  - Files: to be determined (gateway feed watcher); setup/prometheus/
  - Verify: in the lab, a cell build that skips one event fires the alert
- [ ] **T6 (P1, human: ~3d / CC: ~1h)** — identity — Approval names its base version and shows the exact change
  - Surfaced by: Sections 4 and 11 — 4i stale approval, T6
  - Files: to be determined
  - Verify: a stale approval is refused; the approval prints each changed field
- [ ] **T7 (P1, human: ~3d / CC: ~1h)** — partition safety — Brake in remote mode only; a confirmed death goes ahead
  - Surfaced by: Section 2 — finding 1 (D11, D8)
  - Files: internal/cluster/dead_owner.go
  - Verify: no brake on a flat cluster; a confirmed death goes ahead above the share
- [ ] **T8 (P1, human: ~3d / CC: ~1h)** — cut-off creates — Timeout retries the same worker; both-orders test; one audit event per outcome
  - Surfaced by: Sections 2 and 4 — CEO-D7 corrections
  - Files: to be determined (cut-off create path, register op)
  - Verify: the three Phase 3 tests
- [ ] **T9 (P1, human: ~1d / CC: ~30min)** — config — A fixed remote-mode `SB_IDENTITY_MAX_STALE` default
  - Surfaced by: Outside voice — finding 2
  - Files: internal/config/config.go
  - Verify: config test; API tokens keep working through a 1 h lab cut with no grant
- [ ] **T10 (P1, human: ~2d / CC: ~1h)** — cell admin — Pause, budget, cell limits and trial caps take only the fleet manager's credential
  - Surfaced by: Section 3 — T2
  - Files: to be determined
  - Verify: a gateway, a worker and a customer admin are each refused
- [ ] **T11 (P2, human: ~1w / CC: ~3h)** — observability — Named metrics, alert rules and a data-plane dashboard
  - Surfaced by: Section 8 — R2 (CEO-D12)
  - Files: setup/prometheus/, setup/grafana/, setup/runbooks/
  - Verify: `go test ./setup/...`
- [ ] **T12 (P2, human: ~1w / CC: ~4h)** — fleet manager (private) — Soak time per ring and a halt that pages
  - Surfaced by: Section 9 — R3 (CEO-D13)
  - Files: aerol-ai/microvm-billing (private)
  - Verify: a lab wave with a release that fails creates on canary halts before the next ring and pages
- [ ] **T13 (P2, human: ~3d / CC: ~2h)** — link endpoint — NLB on TCP 443 plus an SNI router tier
  - Surfaced by: Section 1 — finding 2
  - Files: Terraform/ (to be determined); reuses pkg/caddy L4 routes
  - Verify: two cells behind one NLB each get only their own links
- [ ] **T14 (P2, human: ~1w / CC: ~2h)** — tests — The tests Section 6 added (capacity push, reload, preflight, metering, telemetry allowlist, AOCR settings)
  - Surfaced by: Section 6
  - Files: to be determined per phase
  - Verify: `make test`; `/maintain-coverage` keeps each package at ~85%
- [ ] **T15 (P2, human: ~2d / CC: ~1h)** — docs — `byoc.mdx` states brake scope, the contract for modified builds, the fence's worst case and who writes the action log
  - Surfaced by: Outside voice — findings 3-5; Section 2
  - Files: docs/src/content/docs/byoc.mdx, docs/src/content.config.ts
  - Verify: `make docs-build`
- [ ] **T16 (P1, human: ~1d / CC: ~1h)** — plan — Settle the 18 open items in `/plan-eng-review`, starting with T4 broadcast precedence
  - Surfaced by: Sections 1-11 and the outside voice (pending items)
  - Files: plans/managed-sandbox-plane.md
  - Verify: each item has an approved design and a named test

_No new tasks from Section 5 (its pending item is T16) or Section 10._

## CEO review summary

```
  +====================================================================+
  |            MEGA PLAN REVIEW — COMPLETION SUMMARY                   |
  +====================================================================+
  | Mode selected        | SCOPE EXPANSION                             |
  | System Audit         | Code read on origin/main 27d68e900; 4 false |
  |                      | premises corrected (ClaimOrphan, NLB SNI,   |
  |                      | "skew allowed", 4 FSM ops)                  |
  | Step 0               | Expansion; E1-E4 accepted, S1-S2 from spec  |
  |                      | review accepted; doc approved (CEO-D10)     |
  | Section 1  (Arch)    | 4 issues found (1 critical, R1, fixed)      |
  | Section 2  (Errors)  | 14 error paths mapped, 4 GAPS (1 fixed)     |
  | Section 3  (Security)| 8 threats, 5 High impact (T1, T2 fixed)     |
  | Section 4  (Data/UX) | 12 edge cases mapped, 3 unhandled (pending) |
  | Section 5  (Quality) | 2 issues found                              |
  | Section 6  (Tests)   | Diagram produced, 10 gaps (9 closed)        |
  | Section 7  (Perf)    | 2 issues found (pending)                    |
  | Section 8  (Observ)  | 1 gap found (R2, approved)                  |
  | Section 9  (Deploy)  | 2 risks flagged (FSM count fixed, R3 added) |
  | Section 10 (Future)  | Reversibility: 3/5, debt items: 13          |
  | Section 11 (Design)  | 2 issues (1 fixed, 1 pending)               |
  +--------------------------------------------------------------------+
  | NOT in scope         | written (8 items)                           |
  | What already exists  | written                                     |
  | Dream state delta    | written                                     |
  | Error/rescue registry| 23 rows, 1 CRITICAL GAP (T4)                |
  | Failure modes        | 24 total, 1 CRITICAL GAP                    |
  | TODOS.md updates     | 0 items proposed                            |
  | Scope proposals      | 7 proposed, 7 accepted                      |
  | CEO plan             | written                                     |
  | Outside voice        | codex unavailable; native fallback completed|
  | Lake Score           | 1/1 recommendations chose complete option   |
  | Diagrams produced    | 6 (architecture, data flow, state, error,   |
  |                      | deployment, rollback)                       |
  | Stale diagrams found | 1 in the plan (fixed), 2 code comments later|
  | Unresolved decisions | 18 (engineering review; listed below)       |
  | Reality rows         | 7/7 rows (PLAN_REALITY complete), 2 unverified |
  +====================================================================+
```

### Unresolved decisions

No question went unanswered: the ledger has no open row. The 18 items in
the report below were left for the engineering review on purpose; each
says what it must prove (12.4).

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
|--------|---------|-----|------|--------|----------|
| CEO Review | `/plan-ceo-review` | Scope & strategy | 1 (this run) | ISSUES OPEN | 7 proposals, 7 accepted, 0 deferred; 1 critical gap (T4) |
| Outside Review | Codex via `/plan-ceo-review` outside voice | Independent 2nd opinion | 1 | unavailable (model `gpt-6.3-astra` not available to this Codex account); native fallback completed | 6 native findings; 5 resolved (O1, O2 approved; 3 corrected as facts); 1 unresolved (sealed binding, engineering review) |
| Eng Review | `/plan-eng-review` | Architecture & tests (required) | 0 | — | — |
| Design Review | `/plan-design-review` | UI/UX gaps | 0 | — (not installed: `./setup --add-include plan-design-review`) | — |
| DX Review | `/plan-devex-review` | Developer experience gaps | 0 | — | — |

- **OUTSIDE COVERAGE:** codex, plan-review: unavailable (`model_not_found` for `gpt-6.3-astra`); no completed external review. A native Plan subagent fallback completed within its five-minute limit with 6 findings; they count as native findings, not outside coverage.
- **VERDICT:** No review is CLEAR yet. CEO review: ISSUES OPEN (1 critical gap, 18 items left for engineering review). eng review required.

**UNRESOLVED DECISIONS:**
- T4 (CRITICAL GAP): a cut-off gossip broadcast must never override a placement-feed or owner-cache row; prove it with a test.
- T3: per-source connection and handshake limits at the SNI router; one source's flood leaves other cells linked.
- Fleet manager (private owner): how cell credentials are stored and scoped.
- Reconnect storm: jittered redial and batched registration; a lab run reconnects 50 workers and 2 gateways together.
- A bad endpoints/trust file keeps the last good one and alerts.
- The peer authorizer has a grace period on link loss, so one flap fails no forwarded call.
- A failed take-home has a tested way back (retry from a fresh backup, or a customer-signed abort before the switch).
- Whether an admin may release a held brake by hand (an action-log event).
- A cut-off sandbox deleted during the cut is never registered as running or recreated.
- Unapproved sign-in proposals expire.
- An install that spent its one-time enrollment token and failed can get a new one from the console.
- The register op is one decision function with a table test per branch, next to its replay test.
- Which time-based suites run on each PR and which nightly, with fake clocks for grant life and leases.
- The cut-off id look-up fan-out is bounded (gossip id map, then the top few workers) with no duplicates when views differ.
- Where the sign-in approval happens (likely an `aerolvm` command), and the preflight prints PASS and FAIL as words.
- Open values: the link multiplexer, the token signature scheme, default sizes (budget, grant life, outbox cap) and the remote-mode `SB_IDENTITY_MAX_STALE`.
- Grants are shortened ahead of a planned take-home, so the fence's wait is short.
- Prove a leader cannot move a sealed binding to another sandbox, or have the worker check the binding's sandbox id and owner.
