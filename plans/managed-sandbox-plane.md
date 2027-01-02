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

### Three customer types

The same `sandboxd`, operator and chart serve three kinds of customer.
This plan builds two of them (ER18).

| Type | Where the VMs run | Orchestrator | In this plan | Where |
|---|---|---|---|---|
| SaaS, where Aerol hosts the sandbox | Aerol's cloud | shared by many customers; one holds about 100k sandboxes | No. A separate product on the existing managed build (Section 9) | Phase 0 item 2 re-pins that build. Going past one orchestrator needs each create sent to an orchestrator with room (or to a home orchestrator per account) and account limits counted across orchestrators: `plans/kubernetes-v2-architecture.md` §12.4 and §21 Q3. Neither is built; today only calls for an existing sandbox are redirected (`pkg/api/clusterroute/forward.go:546`) |
| Enterprise: managed VMs in an isolated ecosystem | the customer's cloud | its own, 3 pods (D2) | Yes | M1 lab, M2 first customer, M3 GA |
| Managed SaaS for trial customers | the customer's cloud | its own, 1 small pod; one operator shared by all trials | Yes | Phase 6 item 6, by M2 (ER18) |

- One codebase, three setups. SaaS runs normal cluster mode with the
  private managed build (the `pkg/controlplane` seam: account keys,
  `Admitter`). Enterprise runs a `control-only` cell at Aerol and a
  remote-mode data plane in the customer's cloud. A trial is the
  enterprise shape with one small orchestrator pod, trial caps and
  cleanup, so a trial that buys becomes an enterprise customer with no
  change on its side: Aerol moves the orchestrator out of the trial
  cluster to one with its own operator (Phase 6 item 6, ER20).
- How customers are kept apart. In SaaS, by the account key (`OwnerRef`)
  inside a shared orchestrator (`internal/service/owner_scope.go:22-95`).
  In BYOC, by a separate orchestrator, CA and keys. BYOC customers do not
  share an orchestrator: they control their worker machines, and a
  worker's certificate is trusted inside its orchestrator (D2).
- This plan leaves SaaS as it is: the link and remote mode are off by
  default, and flat clusters keep today's paths (D11).
- Orchestrator cost to Aerol [estimated, rough AWS list prices]: SaaS
  about $0.80 per customer a month at 20,000 customers and 1M sandboxes;
  enterprise about $115 a month on normal disks and about $1,300 with io2
  log disks; a trial about $6-10 per active trial a month (ER18).

## 2. Decisions

"Rec." is this plan's recommendation; the owner confirms or changes it. A
decided row says so. Section 11 repeats the open ones as questions.

| # | Decision | Rec. | Why |
|---|---|---|---|
| D1 | **Where the orchestrator runs.** (a) Aerol hosts the orchestrator (the "control cell"); the customer runs gateways and workers. (b) The customer runs the whole cell; Aerol only manages it from outside. | **(a), decided 2026-12-19** | It is what was asked: the orchestrator lives with Aerol. The owner's goal is wide adoption: customers run sandboxes in their own cloud with as little as possible to run themselves. Customers who want to run everything already can, with the free self-hosted version. The code already splits orchestrator nodes (Raft, placement) from agents (workers, gateways) that reach the orchestrator over RPC (`internal/cluster/cluster.go:13-19`). (b) is today's EKS stack plus a management agent; it stays available as the self-hosted BYOC it already is. |
| D2 | **One control cell per customer data plane** (per customer, per region), not one shared Raft for all customers. | yes | Nothing exists above `OwnerRef` (Section 3.4). One cluster is one trust domain: one CA, one PAT, orchestrator peers act as admin (`pkg/controlplane/principal.go:135-149`), node principals are `Fleet=true`, and placement has no fence by customer (`internal/cluster/placement.go:104-105`). A shared Raft would need all of that rebuilt in the most fragile code we have. Separate cells need none of it. |
| D3 | **The control cell runs on AWS, in the customer's own region (a hard rule since 2026-12-23, ER21).** For EKS that is the same region. For AKS and GKE it is an AWS region in the same city, over the internet. A customer who needs a far region waits for Phase 1 item 7 or for hosting in Azure and Google Cloud, both after GA. | **yes, decided 2026-12-19; hard rule 2026-12-23 (ER21)** | A create entered at a worker makes about 7-9 trips to the orchestrator (Section 4, G7, ER16). The Phase 1 spike measured AWS round trips (ER21): 0.56 ms between zones, 12 ms one region over, 20 ms in Europe, 61 ms across the US or from Mumbai to Singapore, with 0 % loss. So the link adds about 5 ms to a create in the same region, 100-160 ms one region over and about 500 ms across a continent, which would erase the 19-34 ms WASM and Firecracker create times. AKS and GKE trip times are not measured yet. |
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

Five is the floor, not the count (ER16). Reserve, the binding read and
promote must reach the leader. The agent tries orchestrator nodes in a
random order (`internal/cluster/agent.go:2080`). A follower answers 503
to a node's write (`pkg/api/v1/cluster_handler.go:1418`) and to a leader
read (`refuseLeaderReadOnFollower`, `cluster_handler.go:1449`), and the
agent then tries the next node (`agent.go:1807-1808`). With 3
orchestrator nodes that is about one wasted trip per leader call, so
about 8 trips per create, not 5 [estimated]. In a live test about half of
deletes took a leader re-route (#1907). A new socket or stream type would
not help: connections are already kept open
(`internal/cluster/internal_transport.go:45-71`), and each call needs the
answer to the one before it.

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
  CUST -- "outbound link only, from gateways" --> LE
  LE --> CC
  FM --> CC
  GW --> KMS
  WK --> KMS
```

### 5.2 Parts

| Part | Where | What it is |
|---|---|---|
| Control cell (the orchestrator) | Aerol, one namespace per customer data plane | 3 orchestrator nodes (`sandboxd`, `server` role) in a new `control-only` operator shape: Raft, placement, membership, rollout leader, quotas, token records. No gateways, no workers, no sandbox routes. A trial's cell has one small pod, and one shared operator runs all trial cells (Phase 6 item 6, ER18). |
| Link endpoint | Aerol, per AWS region | Port 443 on an NLB with a TCP listener (and optionally a PrivateLink endpoint service), then an SNI router that sends each link to its control cell without ending TLS. An NLB cannot pick a target by SNI, so the router is its own tier; Caddy with caddy-l4, which every release already builds (`.github/workflows/release.yml:417`; SNI routing in `pkg/caddy/client.go:85-90`), can be it. |
| Fleet manager | Aerol, private | Orgs, self-serve sign-up and trials, data planes, control-cell lifecycle (creates the `AerolCluster`), enrollment tokens, desired versions, billing ingest, standing. Grows out of `microvm-billing`. |
| Data plane | Customer account | A Kubernetes cluster: EKS from the stack in managed mode, or any cluster through Helm (D9). Operator in remote mode. Gateways (API edge, ingress, SSH gateway, token and identity signer). Workers. Data ring wrapped by the customer's KMS key. |
| Link | Customer to Aerol | Each gateway keeps one outbound mTLS session to each orchestrator node of its cell; workers reach the cell through a gateway, with mTLS end to end (ER7, D27). Requests flow both ways over it. The operator uses plain outbound HTTPS. |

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
| node to cell | operator calls (Phase 2 item 2) | desired-version and rollout reads, its own version, enrollment; never Start or Rollback (Phase 7 item 1, ER20) |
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
command and tags. With an ECR artifact registry (Phase 4f), a
snapshot's image ref names the customer's AWS account id and region.
This must be stated plainly in the customer docs.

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
| Link down for the whole data plane, any length | keep running; recreate-policy ones freeze at lease expiry. In pod mode a recreate-policy sandbox cannot freeze: its toolboxd ends it when the lease runs out (`internal/service/ownership_lease_pod.go:60-62`), and it starts again fresh, with its state lost, on reconnect (ER20) | as above, except frozen ones (503) | non-HA creates from the cut-off budget until it or its grant runs out, then 503 | brake holds: nothing orphaned or moved; thaw on reconnect; cut-off sandboxes registered once |
| One worker cannot reach the cell through any gateway, data-plane peers see it alive | keep running | served | placed elsewhere | witness says "alive": no move |
| One worker really dead | gone | 503 then 410 for non-HA; HA ones recreated (one started from a snapshot only when the artifact registry is set, Phase 4f) | placed elsewhere | as today |
| Control cell quorum lost, or the 1-pod trial cell restarting | as "link down" | as "link down" | as "link down": cut-off budget for non-HA creates if one is granted, else 503. A 1-pod trial cell takes no recreate-policy creates from a pod-mode data plane, because a routine pod restart would end them (Phase 6 item 6, ER20) | `recover-quorum` runbook (it writes a new cell generation, Phase 3 item 7); a trial pod comes back on its own |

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

Items 1-2 belong to M1. Items 3-5 come by M2, before the design
partner's first live run (Phase 8 item 2, ER20).

### Phase 1. The link

Goal: a node in network B serves a cell whose orchestrator sits in network A,
with only outbound TCP 443 from B to A.

0. **Spike (one week, first).** Two Docker networks on one machine,
   iptables allowing only B to A on one port, `tc netem` at 1, 10 and 40 ms.
   Measure create p50/p99 per runtime with today's code over a plain TCP
   proxy. The numbers decide whether D3 is a hard rule and whether item 7
   below is needed before GA. It also measures (ER13, D33): the inner TLS
   handshakes when an orchestrator node restarts with workers behind 3
   gateways, and capacity-push delay under 1 % loss at 40 ms. Pass: pushes
   stay inside the capacity lease TTL (at least 15 s,
   `capacity_lease.go:15-40`) and no brake trips. Worker inner sessions
   spread their first redial over 0-10 s, inside the capacity lease
   (ER6 item 2, ER20): at 2,000 workers and 3 orchestrator nodes that is
   about 6,000 mTLS handshakes, and servers ask for 1 CPU each
   (`charts/aerolvm/values.yaml:764-766`). The spike measures handshakes
   a second per orchestrator node and missed leases. If the loss stall
   fails, use more than one TCP connection per gateway and orchestrator
   node.
   *Router reload* (ER20). Each cell added or removed changes the SNI
   router's routes. On Caddy, every admin-API change is a full reload,
   and a reload closes every upgraded HTTP connection
   (`pkg/caddy/client.go:175-177`); whether caddy-l4 keeps its proxied
   TCP connections across a reload is not known. Trial churn makes about
   110 route changes a day per region [estimated]. Test: add and remove a
   cell's route while other cells' links are open. Pass: no other link
   drops. If it fails, the router reads its routes from a map it reloads
   without a config reload, or route changes are batched to one a minute
   and the 0-3 s redial covers the drop.
   *Witness size* (ER20). Gateways report the workers they see alive
   every second (Phase 3 item 2). Full lists from 3 gateways for 2,000
   workers to 3 orchestrator nodes are about 1.8 MB/s [estimated], more
   than one flow carries at 40 ms and 1 % loss (below). So reports carry
   only changes, plus a full list every 60 s [estimated]; the spike
   measures their size.
   *Create load* (ER19). The scale bar is about 1,000 creates a second
   per cell (`plans/kubernetes-v2-architecture.md` F31), and in BYOC all
   of it rides a few link sessions (about 9 per cell after ER7). Today's
   transport keeps up to 128 idle connections per host
   (`internal/cluster/internal_transport.go:66-73`), but streams inside
   one link session share one TCP flow. One flow at 40 ms and 1 % loss
   carries about 445 KB/s [estimated, from the usual TCP loss formula],
   and 1,000 creates a second at 1 to 3 KB each is 1 to 3 MB/s per
   gateway. So the spike also measures creates a second per link session
   at 40 ms and 1 % loss. Pass: the leader gets 1,000 creates a second
   through 3 gateways with pushes still inside the lease. If not, each
   gateway opens several link sessions to each orchestrator node, sized
   from the measurement.
   *Real trip times* (ER16). The 1, 10 and 40 ms steps are guesses. First
   measure the real round trip from each target AKS and GKE region to its
   nearest AWS region, and from EKS to the cell over PrivateLink: a small
   VM at each end, TCP and TLS round trips, p50 and p99 over 24 hours.
   Azure and Google Cloud often have regions in the same cities as AWS,
   so the real number may be a few ms. Run the lab at the measured values,
   and let them decide D3 and item 7. Paid: a few small VMs for a day,
   run only with the owner's go-ahead. The lab also counts the "not
   leader" answers per leader call (item 3).
   *Result* (2026-12-23, ER21). The owner chose AWS regions only. Two
   small VMs per pair ran the link code: 0.56 ms between zones in
   us-east-1, 12 ms us-east-1 to us-east-2, 20 ms eu-west-1 to
   eu-central-1, 61 ms us-east-1 to us-west-2 and Mumbai to Singapore,
   with 0 % loss and no TCP resends under load. The lab counted 0 "not
   leader" answers at every delay, after a leader failover too. AKS and
   GKE trip times and the 24-hour p99 are not measured. D3 is now a hard
   rule, and item 7 moves after GA.
1. **Link session** (new `internal/cluster/link*.go`). Only gateways hold
   the link (ER7, D27): each gateway dials each
   control endpoint over TLS with its node certificate, then opens a
   multiplexed session (HTTP/2 from `golang.org/x/net`, already a
   dependency; or a stream multiplexer, chosen in the spike; pass rule:
   either end must open streams, yamux by default, ER6 item 10). The orchestrator node
   checks the `node:<id>` and role SANs (`internal/cluster/tls.go:98`),
   registers the session by node id, and pings it every second. Workers
   never dial Aerol and need no route to it.
2. **Reverse dial.** `PeerDialMember` gets a transport whose `DialContext`
   opens a stream on that node's session when the node is a linked
   gateway, and for a worker opens a stream on any linked gateway's
   session; that gateway dials the worker inside the data plane, as
   forwarding does today (`pkg/api/clusterroute/forward.go:49`). The
   existing node-pinned mTLS runs end to end inside the stream, so no
   handler changes and a gateway cannot pose as a worker.
   *Relay limit* (ER11, D31): the cell sends only a node id. The gateway
   looks it up in its own data-plane gossip and dials only a worker it
   sees alive, at that worker's internal address, on port 7002. It
   refuses an unknown id, a non-worker role, a dead worker, any other
   port and any raw address, and counts and alerts on each refusal (R2).
   *Control before API* (ER13): relay streams use their own listener and
   a reserved stream budget on the gateway; an overloaded gateway sheds
   API calls (503) first and never relay streams. Lab test: an API and
   preview flood on the gateways leaves capacity pushes and witness
   reports on time.
   *Bulk reload* (ER19). The placement feed keeps the last 65,536
   changes (`internal/cluster/placement_changelog.go:38`). A gateway
   further behind than that, or whose server installed a Raft snapshot
   (`internal/cluster/fsm.go:4581-4585`), walks every row again
   (`internal/cluster/agent_placement_feed.go:19-21`). A restore from a
   backup is different: the cell's index is now below the gateway's
   cursor, and a server parks such a poll as if it were a lagging
   follower (`placement_changelog.go:252-255`), so the gateway would
   route on old rows. So every feed answer carries the cell generation,
   and a gateway that sees a new one drops its cursor and reloads
   (Phase 3 item 7, ER20). A cell at 1,000
   creates a second fills the ring in about 30 s [estimated: about 2,000
   applies a second], so after a cut each gateway may reload up to 100k
   rows, about 75 MB [estimated, 751 bytes a row,
   `plans/kubernetes-v2-architecture.md:705`]. In remote mode the ring size
   is a setting with a larger default, a reload runs on its own link
   session at low priority, so capacity pushes never wait behind it, and
   gateways start their reloads at random times over a few seconds.
   Lab test: a cut longer than the ring at 1,000 creates a second; no
   worker loses its lease while the gateways reload. A restore from a
   backup: every gateway reloads at its next poll (ER20).
   The link transport plugs into the per-node client cache
   (`internal/cluster/client.go:545-555`), so each worker keeps one
   keep-alive TLS connection through its gateway, not a handshake per
   call (about 1,200 pushes a second at 2,000 workers [estimated]); a
   re-home drops that cached client, as `invalidatePeerClient` does on
   gossip leave today. The relay adds a data-plane hop to the create path
   (the on-demand capacity fetch and the worker's leader calls): call it
   out as a boot-path change (CLAUDE.md) and measure it in the spike.
   This fixes the capacity pull, on-demand fetch, rollout, prepare,
   evacuate and export-status calls together.
3. **Node-to-orchestrator calls ride the same session.** A worker dials the
   gateways' Service inside the data plane, and its gateway carries the
   stream over its own session. One egress rule, for gateway nodes only,
   one port. Each worker stream starts with one routing line before TLS,
   naming the orchestrator node id or "leader"; the gateway sends it on
   that node's session (ER12, D32). Workers learn the orchestrator list
   and the current leader from a gateway endpoint that serves them from
   the link hello; on remote workers it replaces the gossip index in
   `Agent.controlPlaneMembers` (`agent.go:2052-2061`). This sits on the
   create path: call it out in the PR (CLAUDE.md).
   *Leader first* (ER16). Reserve, the binding read and promote, from
   gateways and workers, name "leader" and go to the leader's session
   first, instead of a random orchestrator node (`agent.go:2080`). Calls
   any node can answer keep the random order. A "not leader" answer is
   counted and the call falls back to today's walk, so a leader change
   costs one retry, not a failure. Any other error after the send still
   ends the call, as today (`agent.go:1807-1810`). Flat clusters get the
   same order (#1907). Fragile area: a regression test next to
   `agent.go` and a PR call-out (leader change, single node unchanged).
4. **Membership from links.** A `MembershipSource` that merges gossip
   members (orchestrator nodes) and linked members (remote nodes, metadata from the
   hello for gateways; for a worker, from the gateways' witness reports,
   Phase 3 item 2, which carry each live worker's node id, role and
   internal address). A worker counts as linked while any linked
   gateway reports it alive (ER12, D32), so a new worker, or one whose
   lease ran out in a long cut, can make its first call. If a gateway
   restarts, its workers re-home to another gateway in seconds.
   `SetPeerAuthorizer` accepts "gossip alive OR link alive OR reported
   alive by a linked gateway" (`client.go:410-414`); the worker's
   certificate (role SAN, deny list) is still checked on every stream.
   Gateways read linked orchestrator nodes, and workers the gateway
   endpoint in item 3, instead of the gossip index (`agent.go:2052-2061`).
5. **Join without dial-back.** For remote roles, admission waits for the
   joiner's first link instead of dialing it (`join.go:854-900`); for a
   worker, which holds no link, it waits for the first gateway report of
   the worker and then its first stream with a valid certificate (ER12). The join
   answer lists the control endpoints. The gossip key in the answer is the
   data plane's own, not the orchestrator's. (Phase 4h moves data-plane
   joins to certificates from the customer's CA and keeps the gossip key
   on the customer's side, before the design partner.)
6. **Capacity push.** Nodes push their snapshot to every orchestrator node over the
   link every 5 s. This removes the 300 ms quick-probe race over a WAN
   (`capacity_lease.go:15-40`). Keep the pull for flat clusters. Both
   feeds write through `capacityLeaseCache.setReported`
   (`capacity_lease.go:348`), so the lease rules stay in that one file;
   the mode picks the feed at boot in one place, and one table test runs
   the lease rules over both feeds (ER8, D28).
7. **Fewer create round trips (after GA, only if a customer needs a far
   region; ER21).** The spike put the link at about 5 ms a create in the
   same region, where this item saves about 2 ms, so D3 keeps every
   orchestrator in its customer's region and this item waits until a
   customer needs a far one. The design below stays for then. The leader signs
   the hold in its reserve answer, and the target checks that instead of
   making two reads (G7, ER17). The signed hold names the sandbox id, the
   target worker, the lifetime id, the copy nodes and an expiry. It goes
   through the one signing helper (4b, ER9) as a new kind, `hold`, signed
   with the leader's node key, and it carries the leader's node
   certificate. The worker checks that certificate as it does for mTLS
   (chain, `server` role SAN, deny list; `internal/cluster/tls.go:98`),
   so no new key is handed out. The gateway sends the hold with the
   forward. The worker checks it locally: right signature and kind, this
   worker, not expired (with 30 s allowed for clock skew [estimated],
   ER20). Then it skips the binding read
   (`pkg/api/clustercreate/overlap.go:187`) and takes the lifetime id
   from the hold for the size check instead of reading the row
   (`internal/service/service.go:2927`).
   *Why signed.* A client can set the forward headers on the public
   listener today (`pkg/api/clustercreate/clustercreate.go:167-197`), and
   the binding read is what stops a forged forward (T11). So a worker
   never skips that read on the word of a header. A forward with no hold
   still makes the read, as today. A hold with a bad signature, kind,
   worker or signer is refused, counted and alerted (R2). An expired
   hold is not refused: the worker counts it and makes the binding read,
   as with no hold. The customer runs the worker's clock, and a clock a
   few minutes fast must not fail every create on that worker (ER20).
   *Promote refuses a missing hold.* Today a promote for a row that does
   not exist writes a fresh row (`internal/cluster/fsm.go:1226-1242`). A
   promote from a signed-hold create carries a new field, and the FSM
   then refuses it unless a Reserved row exists for this id, worker and
   lifetime id. The field is version-gated, so old log entries replay as
   before. A hold that went stale after signing (cancelled, expired or
   moved) stops at promote: the worker tears the sandbox down
   (`retractFailedPromote`, `overlap.go:394-404`) and the create fails,
   as a failed promote does today. The cost is a wasted boot in that
   rare case.
   *Mixed versions.* An older leader sends no hold, and an older worker
   ignores one: both take today's path.
   Tests: a hold with a bad signature, another kind, another worker or
   a denied signer is refused; an expired hold, and one checked on a
   worker whose clock runs 2 minutes fast, falls back to the binding
   read (ER20); a client-set forward
   header with no hold still makes the binding read; a hold cancelled
   after signing fails at promote and leaves no row and no sandbox; an
   old leader or an old worker takes today's path; old promote entries
   replay unchanged. This is a boot-path change (`/touch-create-sandbox`,
   latency call-out in the PR) and an FSM change (a regression test next
   to `fsm.go`, and a PR call-out on replay safety, leader change and
   single node unchanged).
   *Pass to the leader inside the cell* (ER16). A follow-up to item 3's
   leader-first order. Build it only if the spike's counter still shows
   "not leader" retries, for example right after a leader change. The
   lab counted none (ER21), so it waits with the rest of this item. An
   orchestrator node that is not the leader passes a node's write or
   leader read to the leader inside the cell (about 1 ms), instead of
   answering 503 across the link. Servers already pass their own writes
   on (`forwardApplyToLeader`, `internal/cluster/client.go:2020`); for
   another node's write they answer 503
   (`pkg/api/v1/cluster_handler.go:1418`). The leader checks what the
   sender's role may propose from the sender's certificate
   (`cluster_handler.go:1409-1416`). So a passed-on write carries the
   first sender's checked identity, the leader takes that only from a
   server peer, and a call is passed on at most once. Tests: a worker's
   write sent to a follower commits once, with the worker's role
   checked; a worker or gateway cannot claim to be another sender; a
   leader change during the pass-on never commits a write twice. Fragile
   area: a regression test next to the changed file and a PR call-out
   (split brain, replay, leader change, single node unchanged).

Tests: session auth (wrong node id, wrong role, expired cert, revoked node
in the deny list), re-dial and backoff, an orchestrator node restart, a stream limit,
a new worker joins and gets its first placement, a worker whose lease ran
out in a long cut comes back, a worker's write reaches the leader through
any gateway, a leader change while a worker stream is open (ER12),
leader calls go to the leader first, and a "not leader" answer is counted
and retried (ER16),
a relay request for a raw address, another port, a gateway id, an unknown
id or a dead worker is refused while one for a live worker works (ER11),
a worker with no route to Aerol links through a gateway, a gateway restart
re-homes its workers with no failed rollout step, a gateway cannot pose
as a worker (mTLS end to end) (ER7),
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
   joins for gateways and workers with join by certificate). Point `apiURL` and the rollout reads
   at the remote endpoint (`cluster_controller.go:296-298`). In remote
   mode this operator never calls Start or Rollback, and the cell refuses
   both from the enrollment credential (Phase 7 item 1, ER20).
3. **Operator, Aerol side.** A `control-only` shape: orchestrator pods, the link
   listener Service, no gateways or worker pools. Validation allows
   `gateways: 0` and empty `workerPools` only in this shape. Trial cells
   share one operator (Phase 6 item 6, ER18).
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
   *Manual release* (ER3, D23): the customer's admin or the fleet
   manager may release a held brake by hand. The call needs a reason,
   writes one action-log event (4g), and the brake re-arms after its
   window. Nodes are refused. This lets Aerol override D8 by hand: a
   person at Aerol can decide that workers it cannot hear are dead. Each
   release shows in the customer's action log with that person's name.
2. **Data-plane witness.** Gateways report, over the link, which workers
   their own gossip sees alive, with each one's node id, role and internal
   address (ER12). A report carries only changes, plus a full list every
   60 s (Phase 1 item 0, ER20). The leader treats a worker as dead only when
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
   grant in place (6 h, ER6 item 10); when a grant exists, the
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
     workers. Before it creates, the gateway checks the gossip id map.
     Then it walks the sandbox id's worker order, one worker at a time,
     asking whether it already holds the id, up to the first worker that
     would accept the create; past that point it asks the next 8 workers
     in the order, in parallel (ER5, D25). If one holds the id, it returns
     that sandbox. So a create costs the refusals + 1 + 8 calls, not one
     call per live worker (about 2,000 at 2,000 workers [estimated]). A
     worker refuses with a named reason: no
     room, runtime not served, placement rule not met, or cordoned or
     draining. Only a named refusal moves the gateway to the next worker;
     a timeout or a lost answer retries the same worker. A retry through
     any gateway therefore finds the first copy when the two gateways'
     views differ by up to 8 workers, and `CreateSandboxWithID`
     catches a retry on the same worker. With a larger difference a
     second copy can appear; registration stops it (the first registered
     copy wins) and writes one audit event.
   - *Worker create path.* Today it asks the leader three times
     (`PlacementOf`, `internal/service/service.go:2927`;
     `requireOwnershipToStart`, `:2950`; `ReservedSecretBinding`,
     `internal/service/seal_distribute.go:360`). A cut-off create mode
     skips those and signs sandbox tokens with the gateway signer
     (Phase 4b, so 4b comes first). The worker records each cut-off
     sandbox in a local journal table (`/add-store-column`). Boot-path
     change: use `/touch-create-sandbox`; with cut-off mode off the
     normal path adds one flag read, stated in the PR.
   - *Calls to a cut-off sandbox* (T4; ER1, D20). The gateway that
     makes a cut-off sandbox signs a small placement record (sandbox id,
     worker id, incarnation id, gateway id, time) with its 4b signer. The
     record rides the create to the worker. The worker sends a gossip
     broadcast that carries the record, not node metadata, which is
     size-capped. A gateway that missed it asks workers in the same
     id-hash order; a worker's "I hold it" answer carries the record too.
     Gateways check the record against the customer-signed key set (4b)
     and drop any claim without a valid one: gossip has one shared key
     and no sender (`internal/cluster/gossip.go:578`, `:149`), so any
     node could forge a bare claim. A placement-feed or owner-cache row
     always beats a record (a placed row wins, CEO-D7). One package owns
     the record type, `Sign` and `Verify`; the create, the gossip
     broadcast and the worker's answer carry its bytes unchanged, and
     the register op calls `Verify` too (ER8, D28), through the one
     signing helper (4b, ER9). A record signed just before a gateway key
     rotation still verifies when its worker registers it: the key set
     keeps the previous key until every record it signed is registered
     or its grant ends (one row in the `Verify` test).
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

7. **Never destroy a sandbox only because the cell forgot it** (ER19, by
   M2). When a worker replays ownership, it destroys a local sandbox the
   cell has no placement for, unless it can prove the sandbox was not
   deleted (`settleUnplacedRow`, `internal/service/cluster_ownership.go:166-204`).
   The proof is "younger than `SB_AUDIT_DELETED_GRACE` less 1 minute"
   (`:155-163`; 1 h by default, `internal/config/config.go:2966`) or
   "this node is the only Raft server", which a worker never is
   (`internal/cluster/deleted_lifecycle.go:85-88`). It runs at boot and
   from the periodic reconciler. So if a cell loses its state, or is
   restored from an older backup (Phase 5 item 2), the customer's own
   workers delete every sandbox older than an hour that the cell forgot.
   A cut-off sandbox (item 6) older than that can also be destroyed on
   reconnect before its journal row registers. In remote mode:
   - Destroy only with proof of a delete (a delete record for its
     incarnation), as today.
   - A delete keeps its proof until the owner has acted on it (ER20).
     Today a delete record lives `SB_AUDIT_DELETED_GRACE` (1 h), and at
     most `SB_AUDIT_DELETED_INDEX_MAX` (100,000) are kept, oldest evicted
     first (`internal/config/config.go:2966-2967`,
     `internal/cluster/fsm.go:972`); a busy cell passes the cap in
     minutes [estimated]. So a worker cut off for 2 hours, whose
     sandboxes users deleted meanwhile, would find no proof and keep them
     running for good. In remote mode, a delete whose owner has not
     confirmed the local destroy keeps its record until the owner
     confirms (a new, version-gated op the worker sends after the
     destroy) or leaves the cell. These records sit outside the grace and
     the cap; there are at most as many as the sandboxes on unreachable
     workers. A safety cap of 1,000,000 [estimated] alerts when reached.
   - Without that proof, keep the sandbox running and unplaced, count
     it, alert (R2), and report it to the cell through the gateway. The
     customer's admin lists them and keeps or deletes each one with a new
     `aerolvm unplaced list|keep|delete` command (next to
     `cmd/aerolvm/nodes.go`), on a cluster admin route that needs the
     customer's admin, never a fleet ticket. Keep registers the sandbox
     through the register op (item 6), which adopts its incarnation id;
     delete destroys it on its worker. It is admin only, like the node
     commands, so it has no SDK method. One still unplaced after 7 days
     alerts again [estimated] (ER20).
   - A cell that went back in time is seen, not guessed (ER20 replaces
     ER19's Raft-index rule). Each cell has a generation id. A new one is
     written at bootstrap, at every restore from a backup, at
     `recover-quorum` ("Entries only this server had become committed",
     `cmd/sandboxd/ops.go:71-73`), and when a trial pod that lost its
     volume bootstraps again. It goes on the link hello, every feed
     answer and every lease and ownership read; gateways and workers keep
     the last one they saw on disk. A Raft index is not used: a follower
     one entry behind answers with a lower index and is not a rollback
     (`internal/cluster/placement_changelog.go:252-255`), and workers get
     no feed answers (only gateways run the feed,
     `internal/cluster/agent_placement_feed.go:97-99`).
   - On a new generation (ER20), a put-back runs:
     - Every gateway drops its feed, token-mirror and deny-mirror cursors
       and reloads (Phase 1 item 1).
     - Each worker stops two things until the put-back ends: destroying a
       local sandbox whose row names another owner
       (`internal/service/service.go:1763-1781`), and the owner watcher
       starting a sandbox it owns but does not hold
       (`internal/cluster/owner_watcher.go:37-42`). Without this, an HA
       sandbox that failed over from worker A to worker B after the backup
       is destroyed on B ("ownership reassigned"), and A starts it fresh:
       its running state is lost.
     - Each worker reports what it holds (sandbox id, incarnation id,
       running). A copy a worker holds wins over the restored row: if
       exactly one worker holds a copy, the row is pointed at that worker
       and incarnation, with one audit event. If two workers hold
       different copies, both keep running and both are listed for the
       customer's admin (rare).
     - Nothing is orphaned or moved while the put-back runs (the brake
       holds, item 1). It ends when every linked worker has reported, or
       after 10 min [estimated]; a worker that reports later goes through
       the same rules.
     - When it ends, a row no worker holds is not started again: an HA
       row is listed for the admin (start again or delete), and a non-HA
       row becomes orphaned (410), as when its worker dies. Otherwise a
       sandbox deleted after the backup comes back.
   - A restore also brings back what was revoked after the backup:
     deleted API tokens (`internal/cluster/fsm_tokens.go:15-26`) and
     denied nodes (`internal/cluster/fsm_join.go:14-29`). A mirror ahead
     of the cell hears "unchanged" (`fsm_tokens.go:225-227`), but a
     gateway that restarts walks the restored list. So each gateway keeps
     a durable local list of the token deletes and node denials it has
     seen, keeps refusing them after a new generation, and alerts until
     the cell has them again. The restore runbook has the customer's admin
     re-apply that list with one `aerolvm` command (ER20).
   - Journal rows from a cut (item 6) are left alone until their register
     op answers.
   - Flat clusters keep today's rule (D11).
   - Fragile area: regression tests next to `cluster_ownership.go`,
     `service.go`, `owner_watcher.go` and the feed; replay tests for the
     new ops; PR call-out on replay safety and split brain. Tests: a cell
     restored from a backup an hour old (every sandbox kept and put back,
     one event each); an HA sandbox that moved from A to B after the
     backup stays on B and its row points at B; an HA sandbox deleted
     after the backup is not started again; a token deleted and a node
     denied after the backup stay refused, also on a gateway that
     restarts; a follower one entry behind raises no alarm; the
     generation changes at bootstrap, restore and `recover-quorum`; a row
     with a delete record is still destroyed; a worker cut off for 2 hours
     destroys the sandboxes deleted meanwhile, on a cell past its record
     cap; keep and delete from the unplaced list; a journal row older than
     an hour in a long cut is kept; the flat-cluster table is unchanged.

Tests: brake table tests (share, window, recovery); a manual release by
the customer's admin or by a fleet ticket moves HA sandboxes, writes
one action-log event and re-arms the brake; a gateway or worker is
refused (ER3); witness tests (link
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
registration outcome writes one audit event. T4 (ER1): a forged claim
for an id the feed knows is ignored; an unsigned claim for a cut-off id
is ignored; a worker's bare "I hold it" is ignored; a valid record
still routes exec through a second gateway; a feed row beats a valid
record. Look-up size (ER5): two gateways whose views differ by up to 8
workers make no second copy; a larger difference makes at most one,
removed at registration with one audit event; calls per create stay at
or under the refusals + 9.

*Model test* (ER10, D30). The six rules of the cut-off flow, written
once next to the register op: (1) one copy per id after registration,
and a placed row wins; (2) no gateway spends past its share, and the
shares never pass the grant; (3) while the brake holds, nothing is
orphaned or moved, except by a manual release; (4) a sandbox deleted in
a cut never registers as running and is never recreated; (5) one audit
event per registration outcome; (6) no call is routed on an unsigned
claim. A small test-only model of ids, shares, the journal and placed
rows runs beside the real code on the injected clock (ER6 item 8), with
random orders of events, and the two are compared after every step.
The orders cover: two gateways creating one id while the grant
expires; a client cancelling and retrying through another gateway while
the link returns mid-registration; steady cut-off creates while the
journal drains 100 rows per op (the journal still empties); a worker
restart mid-journal and a leader change mid-registration. A failing run
is shrunk to its shortest form and kept as a permanent table row.

Effort: items 1-5 human M / CC M. Item 6 adds human XL / CC L. Item 7
adds human M / CC M (ER19); its restore rules, kept delete records and
the unplaced command add human M / CC M (ER20). Fragile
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
   *One signing helper* (ER9, D29). Every new signed kind goes through
   one `Sign(crypto.Signer, kind, payload)` and one
   `Verify(keySet, kind, signed)` in the package ER8 makes for the
   placement record. The signed bytes start with a fixed version and the
   kind name, and `Verify` refuses any other kind. Users: key-set entries
   (here), token records and sign-in approvals (4i), the take-home abort
   (Phase 7 item 6), placement records (Phase 3 item 6), the cell's
   fleet-ticket check (Phase 5 item 6) and create holds (Phase 1 item 7,
   after GA; ER17, ER21). `crypto.Signer` covers a sealed
   in-memory key, KMS and Vault. The existing `rootswap` and sandbox
   token formats stay as they are (`internal/rootswap/rootswap.go:165`,
   `pkg/sandboxtoken/sandboxtoken.go:368`). One contract test: wrong
   kind, wrong key, a changed byte, empty and truncated input are
   refused; then one row per kind.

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
   *One route table* (ER8, D28). The wall, the action-log check (4g) and
   the fleet-ticket check (Phase 5 item 6) read one table in code, with
   one row per admin or peer route: who may call it (customer admin,
   fleet ticket, orchestrator peer on a node), whether it writes an
   action-log event, and whether it is a sandbox data route. The route
   test above walks every mux and fails on a route with no row; it is
   the only route test. The lists in 4g and Phase 5 item 6 describe the
   table; they are not separate lists to keep in step.

e. **Telemetry to Aerol.** An allowlist of `aerolvm_*` metrics with no
   owner or name labels (`internal/usagemetrics/meter.go:332` and
   `/debug/vars` `api_list_gate` stay local). Traces to Aerol, if any,
   drop `url.path` and hash principal ids. Test: no metric with an owner
   or name label, and no trace with `url.path`, leaves the node.

f. **Images, snapshots and templates stay in the customer's registry**
   (ER14, added 2026-12-19 after the engineering review, on the owner's
   instruction). AOCR is off in remote mode: its mirror, auto-import and
   pushers send bytes or credentials to `aocr.aerol.ai` today
   (`internal/config/config.go:2324-2420`). Turning it off alone breaks
   things, because those pushers are the only way an artifact made on
   one worker reaches another (line numbers at origin/main `da0429462`):

   - A sandbox snapshot, or an image built inside a sandbox, is
     `local_only`. A sandbox started from one runs only on that worker:
     failover and moves refuse it (`internal/cluster/owner_watcher.go:458`,
     `internal/cluster/decommission.go:898`). A create from it on another
     worker works only after a push
     (`internal/service/image_distribution.go:439`, `:590`).
   - Firecracker templates (`internal/service/template_push.go:89`) and
     durable WASM checkpoints (`internal/service/wasm_checkpoint_push.go:26`)
     move between nodes the same way.

   The fix points the same pushers at a registry in the customer's
   account. They already take any host and write under
   `<host>/cluster/<id>/...`. They also read the credential file fresh on
   every push and pull (`internal/service/snapshot_push.go:346`,
   `pkg/daemon/daemon.go:1755`), so a password that changes every few
   hours needs no new read path. What changes:

   1. **One artifact-registry setting group:** host, username,
      credential file, and credential source (`file` or `ecr`). Names are
      fixed in code review. Today the username is always the cluster id
      (`internal/service/snapshot_push.go:182`); ECR needs `AWS` and
      Google Artifact Registry needs `oauth2accesstoken`. The AOCR
      settings keep their meaning for self-hosters; remote mode refuses
      them at start.
   2. **ECR password refresher** (source `ecr`, the EKS path). A
      background loop in `sandboxd` calls ECR `GetAuthorizationToken`
      with the pod's AWS identity (EKS Pod Identity, Phase 6 item 1) and
      rewrites the credential file at half of the token's 12 h life. It
      uses the AWS SDK that `awskms` already brings in (`go.mod:31-32`);
      the ECR client is the one new module. A failed refresh keeps the
      old password until it expires, retries with backoff, and counts
      `aerolvm_artifact_registry_auth_failures_total` for an alert. It
      adds no call to the create path. Other clouds use source `file` in
      v1: a robot token (Harbor, GitLab, an ACR token), or a file the
      customer's own refresher keeps fresh (Artifact Registry, ACR with
      workload identity). Built-in refreshers for those wait (Section 9).
   3. **No AOCR-only tag rules.** The retention suffix (`--idle-90d`,
      `internal/service/snapshot_push.go:46`) is a rule of AOCR's reaper.
      Remote mode leaves it empty, and the registry's own lifecycle rule
      expires old copies. Deletes stay as today, by digest; ECR accepts a
      delete by digest (ORAS `manifest delete` works on ECR). Lab test.
   4. **Pull-through cache for public images (optional).** Many workers
      behind one NAT address hit Docker Hub's pull limit. The mirror
      rewrite exists (`pkg/docker/mirror_rewrite.go:92`), but it writes
      AOCR's path (`<mirror>/aocr/<short>/...`) and leaves Docker Hub out
      (`:24`). Make the path prefix a setting, allow a `docker.io` rule in
      remote mode, and send the artifact-registry password to the cache
      instead of AOCR's wrapped upstream password. ECR pull-through cache
      rules then serve `<account>.dkr.ecr.<region>.amazonaws.com/<prefix>/...`.
      An image pulled with the caller's own registry password skips the
      cache and pulls direct, as today, because a cache rule holds only
      one upstream login.
   5. **Auto-import stays off.** A failover of a private-registry image
      pulls with its sealed registry password, as a self-hosted cluster
      without AOCR does today.
   6. **No registry set.** Remote mode still starts, and snapshots stay
      on their worker as today. The preflight (Phase 6 item 5) prints
      WARN, and `byoc.mdx` says an HA sandbox needs a plain registry image
      or the artifact registry.

   What Aerol sees: the snapshot's registry ref, inside the placement
   spec (5.3 already lists image refs). With ECR it names the customer's
   AWS account id and region. Aerol never sees the password or the bytes.
   The password is one push-and-pull login per cell, like the AOCR PAT
   today. It stays on the node, never inside a sandbox. The owner
   namespace in the path and the `authorizeTenantImageRef` checks stay as
   they are.

   Boot path: no new work on a create. A create from a snapshot on
   another worker pulls from the customer's registry instead of AOCR
   (one pull, as today), and the password read is the same file read.

   Tests:
   - Config table test: remote mode refuses each AOCR setting; the
     artifact-registry settings parse; the username reaches push and pull.
   - Refresher table test on a fake clock: refresh at half life; a
     failure keeps the old password; expiry raises the alert; file mode
     never calls AWS.
   - Mirror rewrite table rows for a custom prefix and for `docker.io`.
   - Lab on EKS with ECR: a snapshot made on worker A starts on worker B;
     an HA sandbox started from a snapshot is recreated after its worker
     dies; a Firecracker template built on one node boots on another; a
     WASM checkpoint resumes on another node; deleting a snapshot removes
     the ECR copy; a Docker Hub image comes through the cache.

g. **A log of Aerol's actions the customer can read** (CEO review E3,
   added 2026-12-19). Every admin call on a remote-mode cell writes one
   audit event: who, what, the target, when and why. Calls covered:
   rollout steps, drain, cordon, evacuate, decommission, pause and resume
   creates, quota and cell-limit changes, the deny list, placement
   deletes, a manual brake release (Phase 3 item 1), the cut-off budget
   (Phase 3 item 6), take-home (Phase 7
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
   - Tests: the one route-table test (4d, ER8) fails if an admin route
     on a remote-mode cell has no row or writes no event; one event per call;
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
     the EKS stack makes by default for a paid customer, or a cert-manager
     issuer (Vault, an HSM) the chart points at elsewhere. AWS Private CA
     charges a monthly fee per CA, so for a trial the stack's default is a
     cert-manager CA issuer (its root key sits in a Kubernetes Secret in
     the customer's cluster), which has no fee (ER20).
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
CC M; item i adds human M / CC M; item f adds human M / CC M; the signed key sets in item b (O1) add
human M / CC S; the second record in item g (O2) adds human M / CC S. Exit: an automated test proves each "Aerol cannot" line in 5.4, including that a key the cell adds is refused, and
every admin call Aerol makes on the cell shows up in the customer's audit
log.

### Phase 5. Fleet manager and control-cell hosting (private)

1. Entities: org, data plane (cloud, region, account id, state), control
   cell (namespace, version, endpoints), enrollment token, desired version.
2. Create a control cell: an `AerolCluster` in the `control-only` shape on
   Aerol's EKS in the AWS region nearest the data plane (D3), a link
   hostname, a backup schedule. The Raft WAL goes on its own io2 disk
   (`SB_RAFT_WAL_DIR`, which met the p99 target) only for a paid cell that
   needs it, around 1,000 creates a second
   (`plans/kubernetes-v2-architecture.md` F29, F31). Trial cells and quiet
   paid cells keep the WAL on their normal disk: an io2 log disk at 6,000
   IOPS costs about $390 a month per pod [estimated] (ER18). A server keeps
   the disk layout it was made with (`servers.logStorage` in
   `charts/aerolvm/values.yaml`), so a cell that gets busy gains io2 through
   new servers that replace the old ones one at a time. At M2 a script
   creates cells, upgrades them in waves (5 cells first, stop on a failure)
   and deletes them (ER18); the fleet manager automates it at M3. Aerol
   adds an AWS region when its first customer near it signs up. For a data plane on the Aerol name (Phase 6 item 2), it
   also writes that name's records in Aerol's DNS, keeps them on the
   edge address the operator reports, and makes the data plane's
   acme-dns login. Aerol runs the acme-dns server. It deletes a name's
   records only when its data plane is deleted, or on an explicit report
   that removes them. A report that stops, or goes stale, never deletes
   records: it sets a report-age metric and an alert (E-14). Otherwise a
   cell or link outage would take the customer's names down, and an old
   gateway's 404 during an upgrade would idle the operator for an hour,
   longer than a 15-minute stale rule.
   *Backups* (ER19). Today a backup on Kubernetes is a person's job.
   `sandboxd backup` copies the database consistently while sandboxd
   runs (VACUUM INTO), but copies the Raft files at rest only with
   `--stop` (`cmd/sandboxd/ops.go:28-46`), and on Kubernetes the way to
   stop it swaps the server for a holding process
   (`operator/internal/controller/podspec.go:593-600`). For a 1-pod trial
   cell that is an outage. Nothing schedules or uploads backups (the chart
   has no backup job). Build an online backup: the server takes a Raft
   snapshot (the kind Raft already takes to trim its log) and the backup
   copies that snapshot with the VACUUM INTO database, so no pod stops.
   It also copies the recovery payload files under `<raft>/recovery`
   (`internal/cluster/recovery_store.go:54-63`), which the snapshot holds
   only by reference (ER20).
   Each cell gets a schedule (made by the operator for its cells) that
   uploads the backup, encrypted with a per-region key Aerol holds, to a
   bucket in the cell's region: every 15 min for a paid cell and every
   hour for a trial [estimated], kept 14 days [estimated]. Once a month a
   restore drill per region restores one random cell into a scratch
   namespace and checks it; a failed drill pages. A restore writes a new
   cell generation (Phase 3 item 7). Built by M2.
   *Restore* (ER20). The way to restore is written down and scripted,
   not left to a person: the operator's bootstrap-from-backup path
   (Phase 7 item 6) puts the database, the recovery files and the Raft
   snapshot into one orchestrator pod, runs `recover-quorum`
   (`raft.RecoverCluster`, `internal/cluster/raft_recovery.go:54`) so it
   is the only voter with a new generation, then grows the cell to its
   size. On Kubernetes today a restore means a held pod and
   `kubectl exec` (`operator/internal/controller/podspec.go:593-600`). That
   path moves from M3 to M2, so the drill, a trial move to paid
   (Phase 6 item 6) and a zone loss run by script: a lost zone can hold
   about 250 trial cells [estimated], restored a few at a time.
   *Shared CRDs* (ER19). Cells share one Kubernetes cluster, and
   AerolVM's two CRDs are cluster-wide. The chart's pre-upgrade hook sets
   them to that chart's copy with no version check
   (`operator/cmd/aerolvm-operator/crds.go:58-71`,
   `charts/aerolvm/templates/crd-upgrade.yaml`, on by default:
   `charts/aerolvm/values.yaml:850`). So during a wave, a `helm upgrade`
   of a cell still on the older chart (a moved trial growing from 1 to 3
   pods, say) puts the older CRDs back, and the API server drops the newer
   fields on the next write. Hosted cells set
   `cluster.operator.upgradeCRDs: false`; the wave script applies the
   newest CRDs once per Kubernetes cluster before each wave, and before
   it creates any cell on a newer chart (the hook runs on upgrades only,
   `charts/aerolvm/templates/crd-upgrade.yaml:21`); and `--apply-crds`
   refuses to replace a CRD with an older one. Today the CRDs carry no
   release version, only the code generator's
   (`charts/aerolvm/crds/aerolvm.io_aerolnodes.yaml:5-6`), so each CRD
   gets a new `aerolvm.io/release` annotation, and a CRD without it
   counts as the oldest (ER20). An older chart's hook runs the older
   operator, which has no guard, so on Aerol's side `upgradeCRDs: false`
   and the wave script are what protect; the guard protects from its
   first release on. The guard is open source and also protects
   self-hosters running two releases in one cluster.
3. Issue a one-time enrollment token. The customer's operator trades it
   at the enrollment service (`EnrollUrl`, Phase 6 item 1, E-7) for the
   CSR of the cell's orchestrator sub-CA, which the customer's root signs
   (Phase 4h), and then for its enrollment credential. Changed 2026-12
   (E-5): the first trade answer carries the CSR and the state, not the
   credential. The cell cannot start before the signed sub-CA is back
   (*Order*, below), and only the cell makes a token's secret
   (`internal/service/api_tokens.go`). So the credential, and the CA
   bundle for `apiURL`, are in the answer only from `CellStarting` on.
   The operator signs the CSR, posts it back, and keeps calling the trade
   until they appear.
   *Order* (ER19). A cell cannot start before the customer's root signs
   its sub-CA: the cluster id is the hash of that CA
   (`internal/cluster/join_cert.go:115-129`), and external-CA mode cannot
   be added to a running cell
   (`operator/internal/controller/externalca.go:59-70`). So sign-up
   reserves the namespace, the link name and the token, and the cell
   starts when the stack sends back the signed sub-CA, minutes after the
   customer runs it. A reserved cell whose stack never runs is deleted
   after a number of days the fleet manager sets. At M2 a small
   enrollment service (private, with the fleet manager) takes the token,
   hands out the CSR, takes back the signed certificate and starts the
   cell.
   *The enrollment service, written out* (ER20):
   - *States.* reserved → CSR handed out → signed sub-CA back → cell
     starting → linked. A failure names its state. A reservation unused
     for 7 days is deleted [estimated]. That time counts from the last
     re-issue, not from the reserve, and a re-issue on an idle
     reservation not yet swept brings it back (E-10).
     The service learns Linked from the cell itself (E-6). It reads
     `GET /v1/cluster/link-status` with a fleet ticket for
     `cluster.link-status` (item 6). The cell answers from the leader's
     live view: `linked_gateways` (distinct gateway peers linked now) and
     `linked_since`. Both reset when a link drops or the leader changes.
     So the service records Linked durably on its own side the first time
     it reads `linked_gateways > 0`, and never moves back on a later 0.
     Metrics are not a source of state: they can be stale or missing, and
     Linked revokes the token.
   - *Token.* The one-time token stays valid until the cell's first link,
     not its first use, so a stack that fails at minute 20, rolls back
     and runs again needs no one at Aerol. A re-issue still revokes the
     old one (ER6 item 7). If the old token was already traded, the
     re-issue also asks the cell side to revoke on the cell every
     enrollment credential made for a token that is no longer live. The
     new token's next trade makes a new credential, and also finishes
     that rotation if the re-issue could not (E-12, E-15). Before
     `CellStarting` no credential exists, so there is nothing to revoke.
     Refused tokens have one limit for the whole service (20 a second, 50
     at once), because a per-source limit waits for PROXY protocol
     (E-12). Every call with a known token is counted per token, reason
     and UTC hour, and only a token's first outcome is also an audit
     line, so a token that repeats calls for ever cannot grow the audit
     log without end (E-12). The stack waits up to 30 min for the first
     link [estimated], then fails with the state named.
   - *Making the credential* (E-5). Only the cell makes a token's
     secret, so the enrollment service makes the credential on the new
     cell with fleet tickets for two actions, one per route (the route
     table allows one action per route):
     `cluster.enrollment-credential` on `POST /v1/tokens`, which may make
     an enrollment-role token only, and
     `cluster.enrollment-credential-revoke` on `DELETE /v1/tokens/{id}`,
     which may revoke enrollment-role tokens only. The handler checks this
     again, as it does for `cluster.server-join-token`. The other way, the
     cell's admin Secret used once at start, is the standing token ER2
     removed. The service keeps its record of the credential in a Secret,
     `aerol-fleet-enrollment-credential`, in the cell's namespace, never
     in its own store. It writes that Secret by compare-and-set on its
     resourceVersion, and deletes it once the enrollment is Linked (E-15).
   - *Where the sub-CA key lives.* The cell's operator makes it in the
     cell's namespace, in the CA Issuer's Secret, on the same code path
     as the renewal (`operator/internal/controller/subca_renewal.go`),
     sealed at rest with Aerol's
     regional KMS key (EKS secret encryption). The operator runs
     `enrollwire.CheckCSR` on its own CSR before it publishes it. Only
     the CSR leaves. It signs only the cell's orchestrator certificates,
     through cert-manager's CA Issuer. Changed 2026-12 (E-17): the plan
     had cert-manager make the key, but cert-manager's CSR for a CA has
     no basicConstraints extension, so `CheckCSR` refuses it, and its
     `Certificate` API has no path length field. `CheckCSR` stays strict,
     because a customer's issuer may copy what the CSR asks for.
   - *Limits on the sub-CA.* The CSR asks for path length 0 and an
     extended key usage of exactly serverAuth and clientAuth, and no name
     limits. Changed 2026-12 (E-8): the plan asked for a name limit to the
     cell's names. Go's `crypto/x509` (go1.26.12, `checkChainConstraints`)
     refuses any URI SAN without a host once any CA above it has a name
     limit, a DNS-only or IP-only one included. Node certificates carry
     `node:<name>` and `aerolvm-role:<role>`, and cluster TLS uses the
     standard check, so a name-limited sub-CA fails every server
     handshake. The same holds today for an external-CA customer whose
     root or intermediate has any name limit. The real control is the
     cell's binding of each enrollment to the sub-CA's public key (SPKI),
     the role pins (Phase 4h). The contract refuses a CSR that asks for
     any name limit, and refuses a signed sub-CA, or any CA in its chain
     or the data-plane CA, that carries one. A follow-up (#2153) moves
     node identity SANs to URIs with a host, plus a customer-set SAN
     domain, verifiers first. The preflight checks that the customer's
     root, or its Vault intermediate, can sign a CA with those limits; a
     Vault issuer with its own path length can refuse, and the preflight
     names the fix before install.
   - *Lifetime and renewal.* The sub-CA lives 1 year [estimated]. At 60
     days before expiry the cell sends a new CSR over the link, and the
     customer's operator signs it with the same root issuer, with no
     person. The root is the same, so the cluster id does not change. The
     customer-CA expiry alert (Phase 7 item 8) fires at 30 days if the
     renewal has not happened.
   - *The credential renews itself* (E-16). Every API token expires
     (`TokenMaxTTL`: 365 days, 90 in enterprise mode), and the fleet
     manager makes this one for 90 days. After the first link the
     operator never trades again. Without renewal, joins, rollouts and the
     sub-CA renewal would stop when the credential ends, months before
     the sub-CA's own renewal. So the customer's operator renews its own
     credential on the control cell:
     - One route, role enrollment only. The new credential has the old
       one's scope, team, cell and data-plane binding, and a life of at
       most `TokenMaxTTL`.
     - Idempotent: while a renewal's new credential is outstanding, the
       same call returns it, so a retry never makes a second one. The old
       credential is revoked only after one call with the new one worked.
     - Every renewal writes an audit record (old id, new id, cell). It
       goes through the `controlplane` seam, so a managed plane can refuse
       it (a closed or suspended account). The open-source no-op allows
       it.
     - Alerts: the credential's end-time metric; a warning at 1/3 of its
       life left, a page at 7 days; a condition on the `AerolCluster`
       (Phase 7 item 8).
     - Break-glass: a person makes a new credential with a fleet ticket
       and puts it in the Secret.
     No person and no Aerol copy of the credential, which is best for a
     bank, and it makes the sub-CA renewal's "no person" true. The work
     is microvm#2300: after v0.8.0, and before any design partner's cell
     has been linked for 90 days.
   - *What the enrollment credential may call.* Certificate join (or the
     lab's token join), desired-version and rollout reads, its own nodes'
     rollout steps, the sub-CA renewal, its own renewal, and nothing else:
     never Start, Rollback, placement or admin routes. The route-table
     test (4d, ER8) has a row for each. Changed 2026-12 (E-16): "its own
     renewal" is new, with its own row in that test.
   - *The cell name's hold* (E-10, E-18). A reservation can end (deleted,
     or idle past its time) after its CSR was handed out, when the cell's
     namespace may already exist. Its cell name then stays held until
     nothing of the cell is left; the leftovers list names the sub-CA
     pieces. The CSR hand-out is bound to the enrollment, not only the
     name. A person lifts the hold with `cell release`. It runs the
     cleanup check with the person's own access, because the fleet
     manager's role cannot read the sub-CA key Secret, and then asks the
     fleet manager's pod to lift the hold. `cell create` refuses an
     `AerolCluster`, or a key Secret, made before the reserve. It asks the
     pod for the reserve time from the store, so the spec carries no time
     a person could copy wrong, and it takes the key Secret's age from its
     namespace. The chart has no field for annotations on the
     `AerolCluster`, so its id stamp cannot be there from birth, and the
     operator may publish its CSR before the stamp. So an `AerolCluster`
     with no stamp yet makes the fleet manager's step wait, and one with
     another id fails. The wait ends 30 minutes after the `AerolCluster`
     was made; then the step fails, with a gauge and an alert. Not built
     yet: a delete with teardown, and offboarding a linked cell.
4. Regional link endpoint: one NLB per AWS region (TCP 443, TLS passed
   through), an SNI router behind it that picks the cell (an NLB cannot
   route by SNI; see 5.2), plus an optional PrivateLink endpoint service.
   Built by M2: the design partner's gateways need it, and trial cells
   link through it (ER20). Its router must not drop other cells' links
   when a route changes (Phase 1 item 0, *Router reload*). The home
   region's endpoint has one more SNI route, `enroll.<link domain>`, for
   the enrollment trade (E-7).
   *Route sync* (E-13). A separate `aerol-link-agent` runs on each
   router, fetched from S3 with a pinned SHA-256. It lists the cells'
   link EndpointSlices in both Kubernetes clusters (the trial and the
   paid one). The link-endpoint module takes the clusters by name only
   (`eks_cluster_names`), and the agent asks EKS (DescribeCluster) for
   each one's endpoint and CA; the routers' role may describe those
   clusters only. With the CAs in the boot script, three real-size CAs
   would bring the user data to about 11 KB, near EC2's 16 KB cap. The
   EKS token sets `X-Amz-Expires` to 60 s, as `aws eks get-token` does.
   The clusters are listed in parallel, with a 15 s cap each. A move
   between the clusters keeps one side ready at a time: a cell ready in
   both stays where it was routed, and a new router routes it nowhere
   until one side stops being ready.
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
   Self-hosters can use the same switch for a maintenance freeze. The
   switch is built by M2, because a trial's end uses it (Phase 6 item 6,
   ER20); the billing rules on top come at M3.
6. **Fleet credential** (T5; ER2, D21). The fleet manager keeps no
   token for any cell. For each call it signs a ticket that lives 5
   minutes and names one cell and one action, with an asymmetric Ed25519 KMS key
   (`ECC_NIST_EDWARDS25519`, `ED25519_SHA_512` with `MessageType: RAW`,
   which is what Go's `ed25519.Verify` checks; ER9)
   for its AWS region; the key never leaves KMS. A cell gets that
   region's public key when it is made, and checks the signature, its own
   cell id, the action and the expiry. A cell takes a fleet ticket only
   on a fixed list of routes: pause and resume creates, the cut-off
   budget, cell limits, trial caps, the version pin and rollout steps,
   drain, cordon, evacuate, a manual brake release (ER3, D23), the
   take-home fence, backups, and a server join token for a new
   orchestrator server (the follow-up to the enrollment credential,
   #1965; until tickets ship, a link cell takes only the admin token, a
   server certificate or Aerol's operator token for it). Changed 2026-12
   (E-5): the list also has two enrollment-credential actions, one per
   route: `cluster.enrollment-credential` on `POST /v1/tokens` (an
   enrollment-role token only) and `cluster.enrollment-credential-revoke`
   on `DELETE /v1/tokens/{id}` (enrollment-role tokens only); the handler
   checks the role again (item 3). Changed 2026-12 (E-3, E-6): a ticket
   may also read, but only on an explicit list of GET routes:
   `GET /v1/cluster/edge-state` (Phase 6 item 2) and
   `GET /v1/cluster/link-status` (item 3). A route test checks that
   every ticket write logs its action, that a ticket GET is on the list,
   and that the list holds only GETs. Placement deletes, node deletes,
   other token admin and the deny list need the customer's admin. On a
   remote cell, the upgrade and rollout routes
   are Aerol's: a fleet ticket or the admin token, never the customer's
   admin (decided 2026-12-24 under the owner's "best for the bank"
   rule). A ticket that names a target (a node id) works only on that
   target, and a server refuses a ticket id it has already seen. A break-in at Aerol can then pause creates, but not
   delete sandboxes, and only while it can still call KMS. The fleet
   manager paces Sign calls under the region's KMS ECC quota (1,000 a
   second, shared and adjustable), retries throttled calls with backoff
   and alerts on throttling, so a region-wide action spreads over seconds
   (ER13). The pace is a setting of each signing process, so the
   account's budget is that rate times the processes that sign. An alarm
   fires at about 80 % of the quota, on the account's AWS/Usage
   CallCount metric, because only an account-level view sees the quota's
   other users (E-11). Tests: an
   expired ticket, a ticket for another cell, another action or another
   target, and a replayed ticket are refused; the one route-table test (4d, ER8) fails if an
   admin route has no row, so no route is on neither side.
   Built by M2 (ER20): without it, Aerol's M2 scripts would call each
   cell with its admin secret (`cluster_controller.go:305-321`), the
   standing token ER2 removed, which can delete placements.

Effort: human L / CC L; the restore path and the enrollment service
written out (ER20) add human M / CC M.

### Phase 6. Customer onboarding and adoption

1. **EKS stack, managed mode.** New parameters: `EnrollmentToken`
   (NoEcho), `ApiUrl`, `JoinUrl`, `LinkEndpoints`, `EnrollUrl`, optional
   `PrivateLinkServiceName`, `Domain` and an optional Route 53
   zone for a customer name (item 2). Changed 2026-12 (E-20): the plan
   had one `ControlEndpoint`. The chart needs three addresses for the
   orchestrator (`cluster.orchestrator.remote` `apiURL`, `joinURL` and
   `endpoints`, `charts/aerolvm/values.yaml:853`, `:862`, `:865`), so the
   stack takes them as they are (P6i1 Q6, option C;
   `packaging/eks/aerolvm-eks.yaml:41`, `:190-211`): `ApiUrl` is the
   orchestrator's API, `JoinUrl` its join listener, and `LinkEndpoints`
   its link addresses (host:port, comma separated). Managed mode is on
   when `ApiUrl` is set, and then the other three addresses and the token
   must be set too (`packaging/eks/aerolvm-eks.yaml:246-247`). The
   console's launch link fills in the four addresses, `EnrollUrl`
   included. The customer pastes the token, which the console shows
   once. The token never rides in the link: a URL lands in browser
   history, proxy logs and screenshots, where NoEcho does not reach.
   Changed 2026-12 (E-1): the
   console's launch link fills `Domain` with the Aerol name
   `<org>.<region>.<aerol domain>` (item 2), so the customer still does
   no DNS work for it. An empty `Domain` means no edge and no IAM OIDC
   provider (item 3): the provider's URL (`https://D`) must be known when
   the stack is made, and the installer must not get
   `iam:CreateOpenIDConnectProvider`. Changed 2026-12 (E-7): `EnrollUrl`
   is one more explicit value (`remote.enrollURL` in the chart), filled
   by the launch link like the three addresses above, and the token is traded
   there (Phase 5 item 3). Its host is `enroll.<link domain>`, one more
   SNI route on the home region's link endpoint (Phase 5 item 4). It creates the data-ring KMS key, the root CA (Phase 4h), the optional VPC endpoint,
   and installs the chart in remote mode. `AdminPrincipalArn` stays empty
   by default. A new optional parameter makes the scoped Aerol role (D10);
   it is off unless the customer turns it on.
   The stack also makes the artifact registry (Phase 4f): an ECR
   repository creation template for the `cluster/<id>/` prefix, applied
   on push (AWS added create-on-push in December 2025), with the
   data-ring KMS key and a lifecycle rule; an EKS Pod Identity role for
   `sandboxd` that can push, pull and delete only there; and
   pull-through cache rules for ECR Public, Quay and `registry.k8s.io`,
   plus Docker Hub and ghcr when the customer gives a token (ECR keeps
   it in Secrets Manager). The registry part lands with Phase 4f at M3;
   the M2 stack leaves it out (ER20).
2. **DNS and certificates: any provider (ER15).** AerolVM never calls a
   DNS provider. It needs two things and checks only those: the names `D`
   and `*.D` point at the data plane's edge load balancer, and a
   certificate for `D` and `*.D` sits in the edge Secret. The API is
   `https://D` and a sandbox port is `https://<id>-<port>.D`
   (`charts/aerolvm/values.yaml:619-621`), so one wildcard covers every
   sandbox link. One certificate per sandbox is not an option: Let's
   Encrypt caps new certificates per domain each week, and each one
   would publish a sandbox name in the public certificate logs. Each
   part plugs in:
   - *The name.* Default, on every cloud: the Aerol name
     `<org>.<region>.<aerol domain>`, which the console's launch link puts
     in the stack's `Domain` parameter (item 1, E-1). Its records live in
     Aerol's own DNS (Cloudflare today, `Terraform/dns.tf`): the fleet
     manager (Phase 5 item 2) points `D` and `*.D` at the edge address the
     operator reports (*The checks*, below), and updates them when it
     changes. It deletes them only when the data plane is deleted, or on
     an explicit report that removes them; a report that stops or goes
     stale sets a report-age metric and an alert, and never deletes
     records (E-14). The customer does no DNS work. Or the customer's own
     name, at any DNS provider.
   - *The records, for a customer name.* Manual (default): the install
     prints the two records, and the customer adds them once at any
     provider. Or ExternalDNS: the chart puts the hostname annotation on
     the edge Service, and the customer's own ExternalDNS writes the
     records (its built-in providers, or its webhook for any other). Or,
     on AWS, the stack makes a Route 53 zone for `D` and prints the NS
     records the customer adds at their provider; after that, records
     and renewals need no one.
   - *The certificate.* Aerol name: cert-manager's built-in `acmeDNS`
     solver. Aerol runs an acme-dns server, points `_acme-challenge.D` at
     it, and gives the data plane a login that can change only that one
     TXT record (acme-dns keeps two TXT values, which is what `D` plus
     `*.D` needs). The login comes in the enrollment trade answer, as one
     optional field (E-2). The operator writes it to the Secret
     `aerolvm-acme-dns-login` (keys `username`, `password`, `subdomain`,
     `fulldomain`) only when the field is present. It is kept only in
     that Secret: never logged, and never in status, events or
     conditions. `D` also comes in the trade answer, and the operator
     refuses a `D` that does not match `edge.domain`. The console sets
     `edge.acmeDNS.host` through the stack's `AcmeDnsHost` parameter.
     Until the Secret exists, the operator's `EdgeACMEDNS` condition reads
     `LoginMissing` and the certificate waits; the next pass (30 s at
     most) picks it up. Customer name: any cert-manager issuer
     the customer names (`edge.certManager.issuerRef`, which exists):
     ACME DNS-01 through a built-in solver (Route 53, Cloudflare, Azure
     DNS, Google Cloud DNS, Akamai, DigitalOcean, RFC2136, acme-dns) or
     a webhook solver for any other, or a private CA (Vault, Venafi, AWS
     Private CA). The docs recommend a one-time CNAME from
     `_acme-challenge.D` to a small zone cert-manager can write
     (`cnameStrategy: Follow`), so the cluster never holds a token for
     the company's main domain: at most providers, Cloudflare included,
     a token covers a whole zone, not one name. Or the customer brings
     the certificate, made by any tool (`edge.existingTLSSecret`, which
     exists).
   - *Certificate volume* (ER19). Let's Encrypt allows 50 new
     certificates per registered domain per week; renewals do not count
     (its published limits; check again at M1). Every Aerol name sits
     under one registered domain, and 20,000 trial sign-ups a year is
     about 385 new certificates a week. So: data-plane names move to a
     domain used only for them. The plan rests on two steps that need no
     one else's yes: ask Let's Encrypt for a higher limit through its
     form at M1, and set up a second ACME CA as a fallback issuer
     (cert-manager takes any issuer). On top, the region names
     (`<region>.<that domain>`) are put up for the Public Suffix List at
     M1, so each customer's name would count as its own registered
     domain. The request leads with the real reason, keeping one
     customer's cookies away from another's: the list's maintainers may
     turn down a request made only to get past a CA's limits (not checked
     here), and a listing takes weeks. If it is listed, the weekly limit
     stops mattering (ER20). The fleet manager counts new
     certificates per week and holds new sign-ups in a queue at 80 % of
     the limit, with an alert. At M2, 100 trials spread over a few weeks
     fit the default limit.
   - *The checks, the same for every choice.* The operator resolves `D`
     and a random name under `D` and compares the answers with the edge
     load balancer's addresses. A proxy in front (Cloudflare's orange
     cloud, for example) fails this check on purpose: it breaks the SSH
     gateway and raw TCP ports, and sandbox traffic would leave the
     customer's cloud. The operator sets a condition, publishes
     `aerolvm_edge_dns_ok`, and reports the name and its state to Aerol,
     so the console shows which record to fix. The report (E-3) holds
     `D`, the edge load balancer's addresses, the EdgeDNS state and the
     certificate's expiry. It goes to an internal route on the cell, on
     change and every 5 minutes, and the cell takes it only from its own
     data plane. The cell checks that `D` is its recorded domain (the
     chart value `cluster.orchestrator.controlOnly.edgeDomain`,
     `SB_CLUSTER_EDGE_DOMAIN` on the cell's servers, set by the fleet
     manager when it makes the cell) and that each address is public (or
     a DNS name), caps the size, and rate-limits each cell. With no
     recorded domain, every report is refused with 409
     `no_recorded_domain`. The leader keeps the last report in its
     memory, stamped with its Raft term, not in the store or the FSM.
     After a leader change, or a restart of a 1-server cell, there is none
     until the next report (5 minutes at most), and the fleet manager
     reads "no report" as unknown, never as "remove the records". Fleet
     tickets read it on `GET /v1/cluster/edge-state` (Phase 5 item 6);
     the cell's admins may read it too. `watchTLSCertificate`
     (`pkg/daemon/tls_cert_watch.go:24`), which already reloads the
     certificate, also publishes `aerolvm_edge_cert_not_after_unix`, in
     the shape of `aerolvm_cluster_mtls_cert_not_after_unix`
     (`internal/cluster/metrics.go:155`). Nothing in AerolVM renews a
     brought certificate, so the expiry alert (Phase 7 item 8) is its
     guard.
   In every mode the wildcard key is made and kept in the customer's
   cluster. Aerol owns the parent of an Aerol name, so Aerol could get a
   certificate for it. That is the same trust as owning the parent; the
   public certificate logs show every certificate issued, and a customer
   who does not accept it uses their own name (Section 8). The Aerol
   parent name is picked when the fleet manager is built; nothing in
   this repo depends on it.
   Tests: chart tests for each choice (the ExternalDNS annotation, the
   acme-dns Issuer, a brought Secret, and the existing fail message when
   none is set, `charts/aerolvm/templates/edge-config.yaml:5-6`); a DNS
   check table test (matches, old address, proxy in front, no answer);
   the expiry metric and alert rule tests; a lab run with Pebble (Let's
   Encrypt's test server), acme-dns and a test DNS server in Docker, once
   on the Aerol name and once on a customer name with manual records.
3. **Cloud identity.** The issuer URL is the gateway's hostname. The stack
   can create the IAM OIDC provider (today neither the stack nor Terraform
   does). It makes one only when `Domain` is set (item 1, E-1).
4. **SDKs.** No change: the customer sets the API URL to their gateway.
   Multi-region customers get a cell federation across their own data
   planes.
5. **Helm install into an existing cluster.** Not every customer wants
   a new EKS cluster from the stack, which takes about 22-25 minutes to
   build. The chart already installs into an existing cluster: the
   default install (privileged worker pods) or pod mode for clusters
   that allow no privileged pod, with fewer features
   (`charts/aerolvm/values.yaml`, `install`). Add the remote-orchestrator
   values (Phase 2 item 4): `cluster.orchestrator.remote.apiURL`,
   `joinURL` and `endpoints` (the three addresses, item 1),
   `enrollmentTokenSecret` (a Secret whose key `token` holds the
   one-time token) and `enrollURL`, where the token is traded
   (`charts/aerolvm/values.yaml:853`, `:862`, `:865`, `:900`, `:904`;
   item 1, E-7). Changed 2026-12 (E-20): the plan had one endpoint value
   and an `enrollmentToken` value; main has the three addresses and a
   Secret for the token. Also add a preflight
   check that says before install whether the cluster can run workers
   (privileged pods allowed, or a RuntimeClass for pod mode; the
   runtimes asked for; outbound 443 to the link endpoint from gateway
   nodes), and the
   install steps in the docs. This is the v1 path for every cluster the
   stack does not build (D9). The preflight also checks the Kubernetes
   version, cert-manager, cgroup v2, `br_netfilter` and the key store
   (Vault or an HSM outside AWS), and on Firecracker pools KVM or Nitro
   Enclaves on the nodes, and the artifact registry (Phase 4f): it
   pushes, pulls and deletes one test artifact, or prints WARN when
   no registry is set, because snapshots then stay on one worker.
   It also checks that a certificate source is set (item 2); after
   install, the operator's DNS check shows the two records to add
   until they point at the edge.
   Pod mode cannot run Firecracker. This repo.
   *Pod mode and HA* (ER20). In pod mode a recreate-policy sandbox does
   not freeze in a long cut: its toolboxd ends it when the last lease
   runs out (`internal/service/ownership_lease_pod.go:60-62`), and it
   starts again fresh on reconnect (5.5). The docs and the preflight say
   so, and a lab test cuts a pod-mode data plane for longer than the
   lease and checks that outcome. A 1-pod trial cell refuses
   recreate-policy creates from a pod-mode data plane with a named error
   (item 6).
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
   `operator/internal/controller/cluster_controller.go`), so a trial that
   becomes paid is moved out of the trial cluster and then raised to 3
   (*Trial to paid*, below; ER20); test that path. Pack trial
   cells densely on Aerol's EKS. The size rule
   (`cluster_controller.go:244-246`) is in this repo; choosing trial or
   paid is the fleet manager's (private).
   **Built by M2, for about 100 trial customers (ER18).**
   - *Size.* Measure an idle `control-only` orchestrator (CPU, memory,
     disk) in the BYOC lab at M1 and set the trial's requests from it.
     Until then, plan on 0.1 to 0.25 CPU and 256 to 512 MiB [estimated],
     against the chart's 1 CPU and 2 GiB per server
     (`charts/aerolvm/values.yaml:764-766`).
   - *Disk.* One normal disk of about 5 GiB [estimated]; no io2 log disk
     (Phase 5 item 2).
   - *One operator for all trial cells.* Today each install runs its own
     operator, two copies (`charts/aerolvm/values.yaml:843-853`), and it
     serves only its own namespace: its cache lists that namespace and the
     worker namespace (`operator/cmd/aerolvm-operator/main.go:139`), and its
     join issuer refuses a pod from any other namespace
     (`operator/internal/controller/identity.go:261`). One operator per
     trial would put two operator pods next to each one-pod orchestrator.
     Instead, trial cells run in their own Kubernetes cluster in each
     region, with one shared operator (two copies, one leader) for all of
     them:
     - A new operator setting makes it watch the whole Kubernetes cluster,
       so a new trial namespace is picked up without a restart.
     - The join issuer reads the AerolNode from the pod's own namespace
       (today it reads `h.Namespace`, `identity.go:296`) and refuses a pod
       whose namespace holds no cell. A pod in trial A's namespace never
       gets a join token for trial B (T12).
     - Its rights become cluster-wide (pods, Services, volume claims,
       Secrets, AerolClusters, AerolNodes). This is why that Kubernetes
       cluster holds only trial cells and the shared operator. Cells
       created as paid keep their own operator; a trial that becomes paid
       moves out first (*Trial to paid*, below; ER20).
     - The pod webhooks match trial namespaces by a label the creation
       script sets.
     - One slow cell must not hold up the rest. Today the cluster
       controller runs one reconcile at a time and requeues every cell
       each 30 s (`cluster_controller.go:230`): at 770 cells, about 26
       reconciles a second on one worker. It gets several workers, as
       the node controller has (`MaxConcurrentReconciles`,
       `node_controller.go:118`), and the fixed requeue becomes events
       plus a slower resync at random times (ER19).
     - More code than the join issuer reads one fixed namespace: the node
       controller (`node_controller.go:160`, `:469` for the pod-templates
       ConfigMap, `:1196`, `:1219`, `:1263`, `:1291`) and the pod guard
       (`operator/internal/webhook/podguard.go:148`). Each read takes the
       object's own namespace; task E20 lists every one (ER19).
     - The operator reads Secrets through its cache. Watching the whole
       cluster would cache every Secret in it, Helm release Secrets
       included, against a 512 MiB limit (`values.yaml:851-853`). It
       caches only Secrets with AerolVM's label and reads others
       uncached (ER19).
     - Cluster mode always installs an operator
       (`charts/aerolvm/templates/operator.yaml:1`). A new
       `cluster.operator.enabled: false` lets a hosted cell install only
       its AerolCluster and Secrets (ER19).
     - A test runs 1,000 cells on a real Kubernetes API server (kind),
       not the fake client, and sets the operator's memory limit from
       what it uses (ER19).
     - If the shared operator is down, orchestrator pods keep running (it
       is not on the request path), but a lost pod is not made again
       until it is back. Two copies with a leader cover one failure.
     - It is upgraded on its own, before the cell waves, and must run
       cells on the current and the previous release (test).
     - Cost: its two copies are shared by every trial, well under $1 per
       trial a month [estimated].
   - *Density* (ER19). Each trial pod has its own disk volume, and an
     AWS machine attaches only a fixed number of volumes, whatever its
     size (about 27 to 31 on most current types, shared with network
     interfaces [estimated]; check the chosen type at M1). So trial
     density is set by disks, not CPU: pick a machine whose CPU and
     memory fit about that many trial pods (a 4-CPU, 16 GiB machine fits
     about 25 to 30 [estimated]); 770 trials then need about 26 to 30
     machines, plus one machine's room in each zone (below). Server 0
     always takes the first zone in the cell's list
     (`cluster_controller.go:486`), so the creation script rotates the
     zone list per cell to spread trials over zones.
     *Room for a lost machine* (ER20). A disk volume attaches only in its
     own zone. If a machine dies, its 27 to 31 trial pods can restart only
     on machines in the same zone, and those are full. So each zone keeps
     free attach slots for one machine's trials: the creation script stops
     placing trials in a zone at that line and adds a machine there first.
     Test: stop one machine in the lab; its trial pods restart in the same
     zone within minutes.
   - *Trial caps by M2.* Most workers and most running sandboxes (item
     7) come from the cell's settings, which the creation script writes
     and the customer cannot reach. The leader checks the sandbox cap
     before it proposes a reserve, not inside the FSM, so there is no FSM
     change; a cap can be passed by the creates already in flight, which
     is fine for a trial. A node past the worker cap is refused at join.
     The refusal names the cap. Caps change live through a fleet ticket
     (Phase 5 item 6), which comes at M2 with the tickets (ER20).
   - *No HA in pod mode on one pod* (ER20). A 1-pod trial cell refuses
     recreate-policy creates from a pod-mode data plane, with a named
     error: a routine restart of its one pod (a wave, a lost machine)
     could outlast the lease and end them for good (item 5, 5.5).
   - *Trial end, with a wait* (ER20). When the trial ends, or after a
     number of idle days the fleet manager sets, creates are paused (the
     Phase 5 item 5 switch) with a named "trial ended" error. Running
     sandboxes keep running, and the customer can still reach and delete
     them. The console says when the cell will be deleted. A customer who
     pays during the wait keeps everything (and moves out, below). After
     7 days [estimated] comes the cleanup.
   - *Cleanup.* The script deletes the cell's namespace (pods, volumes,
     secrets), its backups, its DNS records and acme-dns login (Phase 6
     item 2), its link-router entry and its enrollment token. The last
     backup and the names stay until then. The customer's gateways are
     then refused at the router, and the console tells the customer to
     delete the stack. A test lists every piece after a delete and fails
     if one is left.
   - *Trial to paid* (ER20). The shared operator holds rights over every
     cell in the trial cluster (T12), so a paid cell does not stay there.
     The script pauses creates, takes a final backup with the cell
     stopped, restores it into a paid Kubernetes cluster under its own
     operator (the M2 restore path, Phase 5 item 2), raises it to 3 pods
     and switches the link route, keeping one side ready at a time (Phase
     5 item 4, *Route sync*, E-13). Changed 2026-12 (E-4): the move gets
     a new cell generation. It uses the one restore path (Phase 7 item 6,
     `sandboxd restore --bootstrap`), which restores one server as the
     only voter, and a single-voter restore always writes the generation
     marker (`internal/cluster/cell_generation_marker.go`). Nothing was
     lost, so the new generation costs one put-back pass (Phase 3 item 7)
     and nothing more: gateways reload their copies, the holds are
     cleared, and no sandbox stops. One path fails safe. A "keep the
     generation" switch could be set by mistake after a real step back in
     time, and then nothing would reset. Creates get 503 for those
     minutes; running sandboxes keep running (5.5), and the customer
     changes nothing.
   - *Cost* [estimated, rough AWS list prices]: about $6-10 per active
     trial a month, against about $38 for one pod at the chart's size
     and about $430 with an io2 log disk. With 20,000 sign-ups a year and
     14-day trials, about 770 trials run at once: about $5k-7.5k a
     month, plus about $300-500 a month per region for the shared parts.
   - *Tests.* The size-rule table test accepts 1 only for a trial and 3
     or 5 as today; the trial profile has no log disk; a create past the
     cap and a worker past the cap are refused with the cap named; trial
     to paid (moved out, then 1 to 3, a new generation, the put-back
     finds nothing to change, no sandbox lost; E-4);
     a pod-mode recreate create on a 1-pod cell is refused; a trial that
     ends is paused, its sandboxes stay reachable and deletable, and it is
     deleted after the wait; a lost machine's pods restart in its zone;
     the cleanup test above (ER20).
7. **Self-serve sign-up.** A customer signs up in Aerol's console, picks
   a cloud region, and gets a one-time enrollment token at once, with no
   one at Aerol involved. The trial orchestrator starts minutes after
   the customer runs the stack, when it sends back the signed sub-CA
   (Phase 5 item 3, ER19). The
   console offers two ways to connect: a CloudFormation quick-create
   link for the stack (item 1) with the four addresses filled in (E-20), where the
   customer pastes the token, or a `helm install` command (item 5). The
   fleet manager creates the cell (Phase 5 item 2, automated instead of
   by script) and turns a trial into a paid plan. Trial caps (most
   workers, most running sandboxes) are cell limits the orchestrator
   enforces: a new open-source setting, also useful to self-hosters.
   They are built by M2 with item 6 (ER18).
   Console and fleet manager: private. Stack, chart and cell limits:
   this repo.

Effort: items 1-4 human M / CC S; the DNS and certificate choices in
item 2 (ER15) add human M / CC S. Items 5-7 add human M / CC M.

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
   *One rollout driver, by M2* (ER19). In BYOC two operators touch one
   cell's rollout: Aerol's (orchestrator pods) and the customer's
   (gateways and workers), each with its own `spec.version`. Today an
   operator that sees an active upgrade whose previous version equals
   its own `spec.version` rolls it back
   (`operator/internal/controller/upgrade.go:55-61`). So the customer's
   operator, still asking for the old version, would roll back Aerol's
   first cell upgrade. Rule: only the operator on the cell's side starts,
   finishes or rolls back a rollout. In remote mode the customer's
   operator never calls Start or Rollback; it reads the target from the
   cell's rollout and moves its own nodes to it. The customer's version
   pin goes through the cell (above). This rule, the "follow the cell"
   reading and the version floor (R1) move into M2, because M2 already
   upgrades cells in waves. Test: a lab cell upgrade with the customer's
   operator on the old version does not roll back, and the data plane
   follows; a rollback Aerol starts is followed too.
   The rule is enforced at the cell, not trusted to the customer's
   operator: the cell refuses Start and Rollback from the enrollment
   credential (Phase 5 item 3, ER20). Test: a Start and a Rollback sent
   with that credential are refused.
   *The customer's operator, CRDs and chart* (ER20). Aerol's rollout
   moves only `sandboxd`: it sets the agent version on each node
   (`operator/internal/controller/upgrade.go:142-165`). The customer's
   operator, CRDs and pod templates move only with the customer's own
   `helm upgrade` or stack update (`docs/src/content/docs/kubernetes/eks.mdx:252`).
   So after a few releases an old operator would build pods a new
   `sandboxd` no longer fits (a new setting or mount). Rule: the
   customer's operator sends its version with its rollout reads, and may
   be at most one minor release behind the `sandboxd` the cell rolls out
   [estimated]. The cell will not start a rollout past that line; it
   tells the customer, with the command to run. The customer runs the
   chart upgrade, or Aerol does through the optional D10 role if the
   customer turned it on. M2: the rule and the refusal. M3: console
   prompts and the D10 path. Test: a rollout past the line is refused
   with the command named; after the chart upgrade it starts.
   *The first cell upgrade, as built* (E-19). Changed 2026-12 (E-19):
   the fleet manager's first upgrade step does one cell at a time: the
   cell's servers first, then its data plane inside a window. Version
   pins, approval, notice, rings (R3), a customer-set window and a
   pre-scope fallback are not built yet; they stay planned as above
   (R1, R3). The step:
   - records the upgrade only after the chart is pulled, its signature
     checked and the chart rendered. An unverified chart records
     nothing. The check runs in the process (sigstore-go and oras-go),
     not with the cosign binary or `helm --verify`, because releases are
     signed with cosign keyless (no .prov file, no GPG key). The tag is
     read once. The Sigstore bundle attached to it must verify for that
     manifest digest, with the identity pinned to the tag
     (`release.yml@refs/tags/v<version>`) and GitHub's issuer, an SCT, a
     transparency-log entry and a signed timestamp. Then the chart layer
     is fetched by digest, and Helm gets that file. Making a cell uses
     the same check. The build-provenance attestation is not checked.
   - treats an upgrade to a target the cell already runs as a repeat: it
     answers with the done upgrade, or refuses when none is recorded, so
     a repeat adds no second rollout.
   - sends every data-plane apply, the first and each retry, only inside
     the window, and only when the `AerolCluster`'s `status.rollout` is
     the servers' rollout finalized, or another target's finalized one.
     A live rollout of the target is adopted. A stopped, failed,
     rolling-back or rolled-back one fails the upgrade and is never
     restaged. The status can lag the leader by about 30 s; a cell-side
     guard ("a fleet apply never restages") would close that gap.
   - treats the operator skew refusal (above) and a rollout conflict as
     "refused", not failed: a gauge, an alert after 1 h, and a retry
     every 30 minutes inside the window. The fix is on the customer's
     side (their operator chart), so a failure would need a person.
     Server errors and network errors are retried after 5 minutes and
     logged; the audit log keeps the outcomes.
   - is done when the data-plane rollout is finalized. The cell's leader
     finalizes it by itself (no hold set); the fleet manager never
     finalizes.
   Not built yet either: the release writing `upgrade_from_min` into the
   chart default (microvm#2343, after v0.8.0).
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
   (item 6), and one line per alert (item 8). Those M2 needs come at M2,
   because M2 runs about 100 trials (ER20): link down, `recover-quorum`,
   restore from a backup (with the customer's admin re-applying
   revocations, Phase 3 item 7), trial to paid, trial end, the
   certificate limit, and a lost zone. The rest come at M3.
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
     `operator/internal/controller/cluster_controller.go:465`). This path
     is built at M2 for restores and the trial-to-paid move (Phase 5
     item 2, ER20); take-home reuses it.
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
   - *Way back* (ER4, D24). If the restore fails, there are two exits.
     Retry: the fenced cell takes no writes, so a fresh backup of it
     holds the same state, and the customer restores again. Abort, only
     before the switch: the customer's operator deletes its local
     orchestrator pods, then sends an abort signed with the customer's
     4i key; Aerol's cell checks the signature, clears "exported" and
     resumes. The operator refuses to send an abort once it has rewritten
     any endpoints file, so two orchestrators never run. Aerol alone
     still cannot clear the fence.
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
     orchestrator. The receipt lists every deleted backup. Way back
     (ER4): a failed restore, then a retry from a fresh backup, works with
     nothing lost; an abort before the switch resumes Aerol's cell and
     writes one action-log event; an unsigned abort is refused; the
     operator refuses an abort after the switch. Fragile area: PR
     call-out on the Raft hand-off.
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
   metrics: `aerolvm_link_*` (state, round trip, redials, "not leader"
   answers, ER16),
   `aerolvm_cutoff_*` (mode, budget left, outcomes), brake held, action-log
   outbox depth, token and sign-in signature refusals, customer-CA
   certificate expiry, edge certificate expiry and edge DNS state
   (`aerolvm_edge_cert_not_after_unix`, `aerolvm_edge_dns_ok`, ER15),
   version-pin expiry (R1), the enrollment credential's end time (Phase 5
   item 3, E-16). Customer side, this repo:
   Prometheus rules in `setup/prometheus/` (link down, cut-off on, budget
   under 20 %, brake held, outbox near its cap, any signature refusal,
   certificate or pin expiry under 14 days, edge DNS not on the edge
   for 15 minutes, the enrollment credential with 1/3 of its life left
   as a warning and 7 days left as a page) with their tests
   (`setup/prometheus/alerts_test.go`), one "data plane" Grafana
   dashboard in `setup/grafana/` checked by
   `setup/grafana/dashboard_metrics_test.go`, and one runbook line per
   alert (item 5). Aerol side: the health summary (item 3) uses the same
   names.

Effort: items 1-5 human M / CC M; the version floor in item 1 (R1) adds
human M / CC S; the wave halt (R3) adds human M / CC S. Item 6 adds human L / CC M. Item 7 adds human S / CC S.
Item 8 adds human M / CC S. The operator skew rule in item 1 (ER20)
adds human S / CC S.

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
   Firecracker kind). The EKS run uses the Aerol name; the AKS run uses
   a customer name at a provider other than Route 53, with manual
   records (ER15).
   *One run before the design partner* (ER20). The lab cannot prove the
   NLB, PrivateLink, KMS or cert-manager timing (13.6). So the first
   case above, one EKS data plane in a second account linked to a cell in
   Aerol's account, is an M2 exit; the AKS, GKE and second Firecracker
   runs stay at M3. It costs money and runs only with the owner's
   go-ahead.
3. **Scale:** 100 control cells on one Aerol EKS cluster; one data plane
   with 50 workers. And one cell with 2,000 stand-in workers behind the
   link at 40 ms and 1 % loss, the size the plan's link numbers use
   (ER20); `integration-tests/k8s/cellbench.sh` runs the same shape with
   500 in one zone today: pass on creates a second, no lost leases and
   the bulk reload after a cut (ER19).
4. **Docs:** a new `byoc.mdx` page (five-language tabs per CLAUDE.md),
   THREAT-MODEL.md update, the data list from 5.3 in plain words.

Exit (GA): all of the above green, and every row of 5.5 shown in the lab
and live.

### Engineering defaults (ER6, D26)

Approved as one list in the engineering review (D26, 2026-12-19). Each
row lands in the phase named and ships with its test.

| # | Item | Value | Test | Lands in |
|---|---|---|---|---|
| 1 | Link flood (T3) | caddy-l4 `matching_timeout` 5 s; nftables on the router hosts: new link connections per source IP 200/s, burst 2,000 [estimated: sized for 2,000 nodes x 3 endpoints over 30 s; since ER7 only gateways link, about 9 sessions a cell, and since ER19 they redial over 0-3 s, so these limits leave room for many cells behind one NAT address (ER20)]; open connections per source at most 3 x the cell's node limit, so a customer's nodes behind one NAT address fit; optional per-cell source allow-list (caddy-l4 `remote_ip`) | lab: a flood from one source leaves other cells linked | Phase 5 item 4 |
| 2 | Reconnect storm | redial with full jitter, 1 s base, 60 s cap; after a cell-wide drop the gateways' first link redial is spread over 0-3 s (ER19: 0-30 s was sized for about 6,000 sessions a cell, before ER7 cut them to about 9, and cut-off mode starts after 10 s); worker inner sessions through a gateway spread theirs over 0-10 s, inside the 15 s capacity lease (ER20: about 6,000 of them at 2,000 workers would put about 670 TLS handshakes a second on each of 3 orchestrator nodes in 3 s [estimated]); cut-off journal rows register 100 per register op | lab: 50 workers and 2 gateways reconnect at once with no error and no duplicate; a 1 s router restart puts no gateway into cut-off mode (ER19); the spike measures inner-session handshakes per orchestrator node and missed leases (ER20) | Phase 1 items 0-1, Phase 3 item 6 |
| 3 | Bad endpoints or trust file | checked before use (parses, endpoints not empty, the bundle chains to the customer root); on failure keep the last good file, count it, alert (R2) | a bad file is refused and links stay up | Phase 2 item 1 |
| 4 | Peer authorizer on link loss | an admitted peer stays authorized 30 s after its link drops; the deny list still refuses at once (`internal/cluster/internal_server.go:186`) | one flap fails no forwarded call; a deleted peer is refused inside the 30 s | Phase 1 item 4 |
| 5 | Deleted during a cut | the worker's journal keeps a tombstone; the register op records the id as deleted, never running, never recreated; one audit event | delete during a cut, reconnect: no row, no recreate, one event | Phase 3 item 6 |
| 6 | Sign-in proposals | expire after 72 h [estimated]; an expired one cannot be approved | approving an expired proposal is refused | Phase 4i |
| 7 | Enrollment token | the console issues a new one-time token; one live token per data plane; a new one revokes the old; one action-log event | the old token is refused after a re-issue | Phase 5 item 3 |
| 8 | Time-based tests | one injected clock for grant life, leases, the brake window and ticket expiry; fake-clock tests on every PR; lab cuts of 1 and 10 min nightly; the 1 h cut and a 24 h grant before each release | the suites themselves | Phase 8 |
| 9 | Where approvals happen | a new `aerolvm` command next to `cmd/aerolvm/jointokens.go` shows each sign-in proposal field by field and approves it; the preflight prints PASS and FAIL as words, not only colors | a command test per field; the preflight table test checks the words | Phase 4i, Phase 6 |
| 10 | Open values | the link spike's pass rule: either end must open streams, hashicorp/yamux by default (a new dependency), HTTP/2 only if the cell can act as the HTTP/2 client on the node's connection; Ed25519 signatures (`pkg/secrets/server_keys.go:19`; KMS tickets use `ED25519_SHA_512` with `MessageType: RAW`, ER9); cut-off budget off until granted (D11); grant life 24 h; action-log outbox cap 10,000 events [estimated about 3 MiB]; remote-mode `SB_IDENTITY_MAX_STALE` 6 h [estimated], and at least the grant life when a grant exists | config tests for each default; the spike records its pass rule | Phase 1 items 0-1, Phase 3 items 4 and 6, Phase 4b, 4g |
| 11 | Grants before a take-home | the fleet manager shortens grants to 15 min one grant life ahead, so the fence waits at most 15 min unless a gateway is cut off then | lab take-home measures the fence wait | Phase 7 item 6 |
| 12 | Sealed binding (O6) | no change: v4 envelopes bind the sandbox id and incarnation id (`pkg/secrets/envelope.go:21-23`) | a v4 envelope sealed for sandbox A does not open with sandbox B's binding, before and after the 4a ring split | Phase 4a |

Also required, with no question (proof of the approved register op,
CEO-D7): the register op is one decision function with a table test per
branch, next to its replay test.

### Milestones

| Milestone | Phases | What it proves |
|---|---|---|
| M1 lab split | 0 (items 1-2), 1 (items 0-6; item 7 after GA, ER21), 2 | The split works with only outbound 443, on one laptop; the spike also checks router reloads, inner-session redials and witness size (ER20) |
| M2 design partner | 0 (items 3-5, ER20), 3 (items 1-5, 7), 4 (a, b, d, g, h, i), 5 (items 2-4 and 6, and item 5's pause switch: cells created, backed up, restored, upgraded in waves and deleted by script; the enrollment service; the regional link endpoint; fleet tickets; ER19, ER20), 6 (items 1-6 without the registry, with trial caps from item 7; ER18, ER20), 7 (item 1's one rollout driver, version floor and operator skew rule, ER19, ER20; item 5's M2 runbooks; item 6's bootstrap-from-backup path; items 7-8), 8 (item 2's first EKS run, ER20) | Safe to run one customer: no false failovers, Aerol holds no customer keys, a restore loses no sandbox, proven once live. About 100 trial customers on 1-pod orchestrators at a few dollars each (ER18) |
| M3 GA | 3 (item 6), 4 (c, e, f), 5 (the fleet manager automates the M2 scripts; item 5's billing rules), 6 (item 1's registry with 4f; item 7), 7 (the rest of items 1, 5 and 6; items 2-4), 8 (the rest) | Self-serve onboarding, billing, upgrades in waves, creates that survive an Aerol outage, a tested way to leave, proven live |

M1 exit also re-checks ER1, ER5, ER7, ER10 and ER12 against the spike
numbers before the Phase 3 item 6 and Phase 4 builds start; a failed
pass rule reopens them (ER13, D33).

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
| Latency | Creates slower than self-hosted | D3 same region, a hard rule (about +5 ms a create, measured; ER21); Phase 1 item 3; item 7 after GA (ER16, ER21) |
| AKS and GKE customers are farther from their orchestrator | Slower creates than on EKS in the same region | An AWS region in the same city (D3). AKS and GKE trip times are still to measure, with the owner's go-ahead (ER16, ER21); a customer with no AWS region nearby waits for item 7 or hosting in their cloud, both after GA |
| Cost: 3 orchestrator pods per customer | Thin margin on small and trial customers | A one-node trial orchestrator, packed densely, by M2: small pod, no io2, deleted at trial end, about $6-10 per active trial a month [estimated] (Phase 6 item 6, ER18); one operator shared by all trial cells (ER18); io2 only for busy paid cells (Phase 5 item 2) |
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
| A data plane on the Aerol name (ER15) | Aerol owns the parent name and the acme-dns server, so Aerol could get a certificate for that name | Same trust as owning the parent; the key stays in the customer's cluster; public certificate logs show every certificate issued; a customer who does not accept this uses their own name |
| A cell loses state or is restored from an older backup (ER19, ER20) | The customer's workers would delete every sandbox the cell forgot, destroy HA sandboxes that moved after the backup, and start deleted ones again; revoked tokens and nodes would work again | Remote mode never destroys without proof of a delete; a new cell generation starts a put-back in which the copy a worker holds wins and nothing is started or destroyed on an old row; gateways keep refusing what they saw revoked (Phase 3 item 7) |
| The weekly certificate limit (ER19) | Trial sign-ups on the Aerol name stall at about 50 a week | A domain only for data-plane names; a higher limit and a fallback ACME CA, which need no one else's yes; the Public Suffix List on top; sign-ups queued at 80 % (Phase 6 item 2, ER20) |
| The customer's operator falls behind (ER20) | Aerol's rollout moves `sandboxd`, but the operator, CRDs and pod templates stay at install version, and new pods stop fitting | A supported skew; the cell refuses a rollout past it and names the command; the cell refuses Start and Rollback from the customer's side (Phase 7 item 1) |
| The link router drops links on a route change (ER20) | Every cell's links in a region redial with each trial sign-up or delete | Spike test at M1; a router that reloads routes without a config reload, or batched changes (Phase 1 item 0) |
| Pod mode in a long cut (ER20) | HA sandboxes in pod mode end when their lease runs out and start again fresh | Stated in 5.5, the docs and the preflight; a lab test; a 1-pod trial cell refuses them (Phase 6 items 5-6) |

## 9. Not in v1

- A shared multi-customer Raft (D2).
- Aerol-hosted API edge for BYOC customers (D5). The vendor-hosted SaaS
  stays a separate product on the existing managed build.
- VM (non-Kubernetes) data planes. Firecracker is in v1 (D9).
- Orchestrators hosted in Azure or Google Cloud (D3).
- Native Google Cloud KMS and Azure Key Vault, and Google's and Azure's
  private links. In v1, Vault or an HSM and the internet link cover
  those clouds (D9). Built-in registry password refreshers for
  Artifact Registry and ACR wait too; v1 reads a credential file
  there (Phase 4f).
- A required vendor role. The Aerol role stays optional, and AWS only
  (D10).
- A global front door that routes a create to the right customer.
- Switching an idle trial's orchestrator off and starting it again when
  its gateway connects. It would cut a trial's cost to about $2 a month
  [estimated], and running VMs would see it as a link cut (5.5); weigh it
  once the trial numbers are measured (ER18).
- DNS provider code inside AerolVM. cert-manager, ExternalDNS or the
  customer write records; AerolVM only checks the result (Phase 6
  item 2, ER15).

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
| Trial profile, caps, cleanup and the shared operator (ER18) | `operator/internal/controller/cluster_controller.go` (size rule; reconcile workers), `operator/cmd/aerolvm-operator/main.go` (watch the whole cluster), `operator/internal/controller/identity.go` (join issuer per namespace), `charts/aerolvm/templates/operator.yaml` (cluster-wide rights, webhook label), `charts/aerolvm/values.yaml` (trial profile), `internal/config/config.go` (caps), `internal/cluster/` (cap check before reserve; worker cap at join), `integration-tests/byoc-lab/` (idle measurement); create, wave-upgrade and delete scripts with the fleet manager in `aerol-ai/microvm-billing` (private) |
| Outside-review fixes (ER19) | `internal/service/cluster_ownership.go` and `internal/cluster/` (forgotten rows, cell generation, feed ring and reload), `cmd/sandboxd/ops.go` (online backup, restore generation), `operator/internal/controller/upgrade.go` (one rollout driver), `operator/cmd/aerolvm-operator/crds.go` (no CRD downgrade), `charts/aerolvm/` (backup schedule, `upgradeCRDs`, `operator.enabled`), `integration-tests/k8s/cellbench.sh` and `integration-tests/byoc-lab/` (link load); enrollment service and certificate counting in `aerol-ai/microvm-billing` (private) |
| Second outside-review fixes (ER20) | `internal/cluster/` (cell generation, put-back, kept delete records and the confirm op, feed and mirror cursor reset, witness changes, link redial spread), `internal/service/service.go` and `internal/cluster/owner_watcher.go` (hold stale-destroy and recreate during a put-back), `internal/identity/` (gateway's local revocation list), `cmd/aerolvm` (new `unplaced` command), `pkg/api/clustercreate/` (expired hold falls back), `cmd/sandboxd/ops.go` (recovery files in the backup), `operator/internal/controller/` (bootstrap from backup at M2, sub-CA renewal, operator version in rollout reads), `operator/cmd/aerolvm-operator/crds.go` and `charts/aerolvm/crds/` (release annotation), `internal/cluster/fsm_rollout.go` (skew refusal, Start and Rollback refused from the enrollment credential), `packaging/eks/aerolvm-eks.yaml` (trial CA default); trial end, trial move, spare zone room and the enrollment service in `aerol-ai/microvm-billing` (private) |
| Fleet tickets and route list (ER2) | `pkg/api` (ticket check next to `operator_token.go`, route test), `internal/config/config.go` (the region's public key); KMS signing in `aerol-ai/microvm-billing` (private) |
| Support bundle (E4) | `cmd/aerolvm` (new `support` command), its redaction allowlist and test |
| Aerol action log (E3) | `internal/cluster` admin routes, `upgrade_node.go` and `fsm*.go` (outbox op), the link (`internal/cluster/link*.go`), gateway audit routes and export in `internal/service`, a cell stream in `pkg/controlplane` |
| Take-home and offboarding (E2) | `operator/api/v1alpha1/aerolcluster_types.go`, `operator/internal/controller/cluster_controller.go` (bootstrap from backup, endpoint and trust-bundle rewrite), `cmd/sandboxd/ops.go` (`restore`, `recover-quorum`), `internal/cluster/fsm*.go` (exported state), `internal/cluster/link*.go` and `tls.go` (reload endpoints and trust bundle), `cmd/aerolvm` |
| Customer-signed tokens and sign-in (Phase 4i) | `internal/cluster/fsm_tokens.go`, `internal/identity/` (mirror, identity file), token create in `internal/service`; console approval in `aerol-ai/microvm-billing` (private) |
| Customer-owned data-plane identity (Phase 4h) | `internal/cluster/tls.go`, `peer_role.go`, `join.go`, `join_cert.go`, `operator/internal/controller/identity.go`, `charts/aerolvm` (cert-manager issuer), `packaging/eks/aerolvm-eks.yaml` (AWS Private CA) |
| Cut-off creates (E1) | `pkg/api/clustercreate`, `internal/service` (cut-off create mode), `internal/store` (cut-off journal table), `internal/cluster/fsm*.go` (budget grant, register op), `internal/cluster/gossip.go` (broadcast), `internal/config/config.go` |
| BYOC metrics, alerts, dashboard (R2) | `internal/cluster/link*.go`, `internal/service` (cut-off counters), `setup/prometheus/`, `setup/grafana/` |
| Version floor and pin limit (R1) | `internal/cluster/fsm_rollout.go`, `active_version.go`, `operator/internal/controller/upgrade.go` |
| DNS and certificates (ER15) | `charts/aerolvm` (records choice, ExternalDNS annotation, acme-dns Issuer), `operator/internal/controller/` (DNS check, acme-dns login Secret from enrollment), `pkg/daemon/tls_cert_watch.go` (expiry metric), `cmd/aerolvm/k8s.go` (preflight), `setup/prometheus/` (alerts), `packaging/eks/aerolvm-eks.yaml` (`Domain`, optional Route 53 zone) |
| Create round trips (ER16) | `internal/cluster/agent.go` (leader first, counter), `internal/cluster/link*.go` ("leader" routing line), `pkg/api/v1/cluster_handler.go` and `internal/cluster/client.go` (pass to the leader, if built), `integration-tests/byoc-lab/` (measured trip times) |
| Signed hold (ER17) | the ER8 signing package (new `hold` kind), `pkg/api/clustercreate/` (hold in the reserve answer and the forward; check on the worker), `internal/service/service.go` (size check from the hold), `internal/cluster/fsm.go` (version-gated promote field) |
| Private | `aerol-ai/microvm-billing` (fleet manager, console, sign-up, billing, orchestrator hosting, link endpoint, Aerol-name DNS records and the acme-dns server) |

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

Engineering review note: items marked pending in 12.4 and 12.5 were
settled by the engineering review on 2026-12-19; see the ledger in
Section 13 (ER1 to ER6) and the engineering defaults table in Section 6.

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
               Workers --via a gateway--> (same path, ER7)       Fleet manager (private)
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
3. WARNING, settled by ER2 (D21, engineering review: 5-minute KMS tickets and a route list, Phase 5 item 6). The fleet manager holds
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
 take-home restore (7.6)         | restore fails after the fence          | retry or customer-signed abort (ER4, D24)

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
   of the fenced cell, or a customer-signed abort before the switch;
   settled by ER4, D24: both);
   whether an admin may release a held brake by hand (an action-log
   event, 4g): settled by ER3 (D23): the customer's admin or the fleet
   manager, with a reason and one action-log event (Phase 3 item 1).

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
| T4 | A broken-into worker broadcasts "I hold X" for another worker's sandbox and draws its exec traffic during a cut | Low | High | Yes (ER1, D20): the creating gateway signs a placement record; gateways drop unsigned claims; a placement-feed or owner-cache row always wins; five tests (Phase 3) |
| T5 | The fleet manager is broken into: admin on every cell | Low | High | Yes (ER2, D21): no stored token; 5-minute KMS tickets for one cell and action; destructive routes need the customer's admin (Phase 5 item 6); plus 4g, 4h, 4i |
| T6 | A console sign-in proposal hides a new issuer | Low | High | Partly (4i approval). The approval must show the exact change (Section 11) |
| T7 | The trial CA's key sits in a Kubernetes Secret | Low | Med | The customer's own cluster; the docs say so (Phase 4h) |
| T8 | A node lies in its hello (for example its role) | Low | High | Yes: the role comes from the certificate (Phase 1 item 1) |
| T9 | Aerol uses the gateway relay to reach other hosts in the customer network (cloud metadata, databases, the Kubernetes API) | Low | High | Yes (ER11, D31): the cell sends only a node id; the gateway dials only a live worker from its own gossip, on port 7002 |
| T10 | A gateway is broken into: it holds the signer (4b), the placement-record key (ER1), the relay (ER7) and the API edge | Low | High | Partly (ER13, D33): this is a full data-plane compromise. The customer's admin puts its certificate on the deny list and rotates the signer; the BYOC docs page says so plainly |
| T11 | A client sets the forward headers on the public listener (`clustercreate.go:167-197`) to land a create on a worker it picks, skipping placement and quota | Low | High | Yes today: the binding read stops it (`overlap.go:187`). Phase 1 item 7 (after GA, ER21) keeps it stopped (ER17): the read is skipped only for a hold the leader signed, and promote refuses a missing hold |
| T12 | The shared trial operator (ER18) has rights over every trial cell in its Kubernetes cluster: a bug or a break-in reaches all trials, and a pod in one trial's namespace asks for another trial's join token | Low | Medium | Yes (ER18): the join issuer reads the node from the pod's own namespace; only trial cells and the shared operator run in that Kubernetes cluster; cells created as paid keep their own operator, and a trial that becomes paid moves out first (ER20) |

#### Section 4. Data flow and interaction edge cases

```
 CUT-OFF CREATE
 req -> gateway: share left? paused? grant live? -> rendezvous order -> id look-up (gossip map + ask workers)
     -> worker: room/runtime/rule/cordon? -> journal row -> create -> gossip broadcast -> 200
   nil/empty ........... same validation as today
   duplicate ........... id look-up returns the first copy
   worker timeout ...... was undefined; now retries the same worker
   stale gossip view ... walk the id's order, then 8 more (ER5, D25)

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
   commits, about 7-9 round trips (ER16). Measured (ER21): about +5 ms at
   p50 in the same region, +100-160 ms one region over (12-20 ms), about
   +500 ms across a continent (61 ms); the lab at a 40 ms round trip took
   create p50 from 180 to 453 ms. D3 keeps the orchestrator in the
   customer's region; Phase 1 item 7 (after GA) would remove 2 trips.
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

Rows that said pending were settled by the engineering review (Section
13, ER1 to ER6); the rows below that it changed say so.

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
| SNI router | unknown SNI; handshake flood (T3) | conn reset | static stability; per-source limits (ER6 item 1) | nothing | lab (ER6 item 1) |
| link stream open | too many streams | stream limit | 503 + Retry-After | retryable 503 | P1.1 |
| `PeerDialMember` over the link | node not linked | not linked | retry; capacity is pushed | nothing | P1.2 |
| gateway relay (ER7) | no linked gateway can reach the worker | not linked | the worker re-homes to another gateway; brake if none (D8) | nothing | P1 (ER7) |
| signing helper (4b, ER9) | signature made for another kind | wrong kind | refuse, count, alert (R2) | that object is refused | 4b contract test (ER9) |
| signed hold check, worker (P1.7, ER17) | bad signature, kind, worker or signer (T11) | hold refused | refuse, count, alert (R2) | the create fails | P1.7 |
| signed hold check, worker (P1.7, ER20) | expired, or the worker's clock runs fast | hold expired | count; make the binding read, as with no hold | nothing | P1.7 |
| promote from a signed hold (FSM, ER17) | the hold went stale after signing | no hold | the worker tears the sandbox down (`retractFailedPromote`) | the create fails, as a failed promote does today | P1.7 |
| trial cap (P6.6, ER18) | most running sandboxes or most workers reached | cap reached, named | refuse the create or the join | a named "trial limit" error | P6.6 |
| trial cleanup script (P5.2, ER18) | a backup, DNS record or link entry left behind | leftover listed | retry; alert on leftovers | nothing; Aerol pays for the leftover until found | P6.6 cleanup test |
| join issuer, shared operator (P6.6, ER18) | a pod in one trial's namespace names another trial's node | 403, no node in that namespace | refuse and count | that pod does not join | P6.6 |
| ownership replay, remote mode (P3.7, ER19) | the cell has no placement for an old sandbox (state lost or restored) | today: destroyed | keep it, alert; put it back after a new generation | nothing; the sandbox keeps running | P3.7 |
| stale-destroy and owner watcher, restore (P3.7, ER20) | a restored row names another owner, or names a sandbox deleted after the backup | today: destroyed on the holder; started again on the named owner | hold both during the put-back; the copy a worker holds wins; a row no one holds is listed (HA) or orphaned (non-HA) | nothing; the moved sandbox keeps running | P3.7 |
| token and deny mirrors, restore (P3.7, ER20) | a token or node revoked after the backup is back in the cell | none today | the gateway's local list keeps refusing; alert until the admin re-applies it | nothing; it stays refused | P3.7 |
| delete record (P3.7, ER20) | the owner was unreachable longer than the grace, on a cell past the record cap | today: record evicted; sandbox kept for good | record kept until the owner confirms | nothing; the sandbox is destroyed on return | P3.7 |
| unplaced list (P3.7, ER20) | a sandbox stays unplaced | none | `aerolvm unplaced` keep or delete; alert after 7 days | the admin decides | P3.7 |
| rollout start (P7.1, ER20) | the customer's operator is past the supported skew, or the enrollment credential sends Start or Rollback | refused, named | the cell names the chart upgrade to run | the upgrade waits for it | P7.1 |
| SNI router (P1.0, ER20) | a route change reloads the router | links drop (unknown until the spike) | a reload-free route map, or batched changes and the 0-3 s redial | nothing if the spike passes | spike |
| pod-mode lease (5.5, ER20) | a cut longer than the lease | the sandbox ends | 1-pod trial cells refuse recreate in pod mode; documented elsewhere | an HA sandbox starts again fresh | lab |
| enrollment (P5.3, ER20) | the stack fails, rolls back and runs again | none | the token stays valid until the first link | nothing | P5.3 |
| trial end (P6.6, ER20) | the trial ends | creates paused, named | wait 7 days, then delete | a named "trial ended" error on create; running sandboxes stay | P6.6 |
| trial machine lost (P6.6, ER20) | a machine with about 27 trial pods dies | volumes are zonal | free room for one machine in each zone | creates 503 for minutes | P6.6 |
| rollout, customer operator (P7.1, ER19) | its `spec.version` is behind Aerol's rollout | today: Rollback | follow the cell; never start or roll back | nothing; the data plane follows | P7.1 |
| certificate issue (P6.2, ER19) | the weekly new-certificate limit | rate limited by the CA | fallback issuer; sign-ups queued at 80 %; alert | a new trial waits for its certificate | P6.2 |
| backup job (P5.2, ER19) | an upload or a restore drill fails | job error | retry and alert; a failed drill pages | nothing | P5.2 |
| CRD apply (P5.2, ER19) | an older chart tries to replace newer CRDs | refused: older (by the `aerolvm.io/release` annotation; none counts as oldest, ER20) | keep the newer CRDs, alert | nothing | crds test |
| placement feed reload (P1, ER19) | a gateway falls behind the ring after a cut | resnapshot | reload on its own low-priority session, at random start times | nothing; pushes stay on time | lab |
| enrollment (P5.3, ER19) | the stack never sends back the signed sub-CA | none | the reserved cell waits; deleted after N days | the trial is not ready until the stack runs | P5.3 |
| peer authorizer (`client.go:410`) | link flap | 403 peer not alive | grace pending | one failed call | pending |
| endpoints/trust file reload (P2.1) | bad file | parse error | keep the last good file, alert (pending) | every link drops if not | reload test; bad file pending |
| certificate join (4h) | customer CA down; CSR refused | join refused: issuer | retry; cert-expiry alert (R2) | new nodes wait | 4h |
| brake (`dead_owner.go`) | mass death, unconfirmed | brake held | hold and alert; a confirmed death goes ahead | HA sandboxes frozen | P3 |
| cut-off create, gateway | share used, paused, grant expired | 503 named codes | none needed | retryable 503 | P3.6 |
| cut-off create, worker | no room, runtime, rule, cordon; timeout | named refusal; timeout | next worker on a refusal; same worker on a timeout | 503 only if all refuse | P3.6 |
| gossip broadcast (cut-off) | forged "I hold X" (T4) | signature refused | claim dropped, counted, alerted (R2) | nothing: calls reach the real owner | P3.6 (ER1, D20) |
| register op (FSM) | placed row, name clash, quota; deleted in the cut (pending) | superseded, name dropped, over quota | audit event and counter | an audit event | table tests (pending) |
| action-log outbox (4g) | cap hit; fork; skipped event (O2) | gap marker, fork, mismatch | alert | an alert | 4g, lab |
| token sign (4i) | KMS down | kms unavailable | existing full-stop path | 503 on token create | existing |
| token record or key set (4i, 4b) | unsigned, or a key the cell added (O1) | signature refused | refuse, count, alert (R2) | 401 for that token | 4i, 4b |
| sign-in approval (4i) | stale proposal | base version moved | re-propose | approval refused | 4i |
| token mirror, remote mode (P3.4) | long cut | none | fixed remote-mode limit | a revoked token works until reconnect (documented) | P3.4 |
| version pin (R1) | pin expires | none | upgrade in the window, 14 days' notice | a notice | lab |
| upgrade wave (R3) | bad release in a ring | halt | page; a person resumes or rolls back | only that ring affected | lab |
| take-home fence (P7.6) | a gateway is cut off | none | waits up to one grant life (documented) | creates paused that long | lab measures |
| take-home restore (P7.6) | restore fails after the fence | restore error | retry from a fresh backup, or a customer-signed abort before the switch (ER4, D24) | creates paused until one works | P7.6 |
| sealed binding (O6) | a leader moves a binding | unknown | unknown (pending) | unknown | pending |
| modified data plane (O4) | ignores pause, budget or registration | none | contract; metering check | nothing | metering (partial) |

#### Failure modes registry

```
  CODEPATH                 | FAILURE MODE                  | RESCUED? | TEST?   | USER SEES?             | LOGGED?
  -------------------------|-------------------------------|----------|---------|------------------------|--------
  link dial                | cert/CA/pin                   | Y        | Y       | nothing, then alert    | Y
  SNI router               | handshake flood (T3)          | Y        | Y (ER6) | nothing                | Y
  link stream open         | stream limit                  | Y        | Y       | retryable 503          | Y
  PeerDialMember           | not linked                    | Y        | Y       | nothing                | Y
  peer authorizer          | link flap                     | Y        | Y (ER6) | nothing                | Y
  file reload              | bad file                      | Y        | Y (ER6) | nothing, then alert    | Y
  certificate join         | customer CA down              | Y        | Y       | new nodes wait         | Y
  brake                    | mass death                    | Y        | Y       | HA frozen, alert       | Y
  cut-off gateway          | share/paused/expired          | Y        | Y       | 503 named              | Y
  cut-off worker           | refusal / timeout             | Y        | Y       | 503 if all refuse      | Y
  gossip broadcast         | forged ownership (T4)         | Y        | Y       | nothing (ER1, D20)     | Y
  register op              | placed/name/quota             | Y        | Y (ER6) | audit event            | Y
  register op              | deleted in the cut            | Y        | Y (ER6) | stays deleted          | Y
  action-log outbox        | cap / fork / skipped event    | Y        | Y       | alert                  | Y
  token sign               | KMS down                      | Y        | Y       | 503                    | Y
  token record / key set   | unsigned / added key          | Y        | Y       | 401                    | Y
  sign-in approval         | stale                         | Y        | Y       | refused                | Y
  token mirror (remote)    | long cut                      | Y        | Y       | revoked token works    | Y
  version pin              | pin expires                   | Y        | Y       | notice                 | Y
  upgrade wave             | bad release                   | Y        | Y       | one ring affected      | Y
  take-home fence          | gateway cut off               | Y        | Y       | creates paused         | Y
  take-home restore        | restore fails                 | Y        | Y       | creates paused, then back | Y
  sealed binding           | leader moves binding (O6)     | Y (AAD)  | ER6     | open fails             | Y
  signed hold (ER17)       | forged or stale hold (T11)    | Y        | Y       | create fails           | Y
  trial cap (ER18)         | cap reached                   | Y        | Y       | named trial limit      | Y
  trial cleanup (ER18)     | piece left behind             | Y        | Y       | nothing (alert)        | Y
  shared operator (ER18)   | down; cross-namespace join    | Y        | Y       | lost pod waits; 403    | Y
  ownership replay (ER19)  | cell forgot a sandbox         | Y        | Y       | nothing (alert)        | Y
  customer operator (ER19) | behind Aerol's rollout        | Y        | Y       | nothing                | Y
  certificate (ER19)       | weekly limit                  | Y        | Y       | trial waits            | Y
  backup (ER19)            | upload or drill fails         | Y        | Y       | nothing (page)         | Y
  CRD apply (ER19)         | older chart                   | Y        | Y       | nothing (alert)        | Y
  feed reload (ER19)       | behind the ring               | Y        | Y       | nothing                | Y
  restore put-back (ER20)  | moved or deleted after backup | Y        | Y       | nothing                | Y
  revocations (ER20)       | back after a restore          | Y        | Y       | still refused          | Y
  delete record (ER20)     | owner cut off past the grace  | Y        | Y       | nothing                | Y
  signed hold (ER20)       | expired / clock skew          | Y        | Y       | nothing                | Y
  rollout start (ER20)     | operator past the skew        | Y        | Y       | upgrade waits          | Y
  SNI router (ER20)        | reload on a route change      | Y        | spike   | nothing if it passes   | Y
  pod-mode lease (ER20)    | cut longer than the lease     | partly   | Y (lab) | HA restarts fresh      | Y
  trial end (ER20)         | trial ends                    | Y        | Y       | creates paused, named  | Y
  trial machine (ER20)     | machine lost                  | Y        | Y       | creates 503 minutes    | Y
  modified data plane      | ignores pause/budget (O4)     | N        | N       | nothing (Aerol risk)   | partial
```

43 rows (24 at the CEO review; ER17-ER20 added the rest), 0 critical
gaps: T4 was closed by ER1 (D20, engineering
review). O6 is answered by the code: v4 envelopes put the sandbox id and
incarnation id in the AEAD data (`pkg/secrets/envelope.go:21-23`,
`:417-426`), so a sealed blob does not open for another sandbox; the
missing test is in ER6. O4 is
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

## 13. Engineering review (2026-12-19)

Target: this plan, `plans/managed-sandbox-plane.md` at `b2b329c67`
(branch `plans/managed-sandbox-plane`, PR #1900). Code checked on
origin/main `27d68e900`, fetched 2026-12-19: the same commit the CEO
review read. Plan line numbers in Section 13 and the ledger below are
the ones each record was written against; later edits move them. The review starts with the 18 open items in the report
below, T4 first (the user's request).

### 13.1 Scope challenge

**What already solves each part.**

| Part | Reuse | Source |
|---|---|---|
| Handshake timeout at the SNI router | caddy-l4's `matching_timeout` (3 s by default); the release Caddy already builds caddy-l4 | `.github/workflows/release.yml:417`; caddy-l4 docs (search below) |
| Per-cell source allow-list at the router | caddy-l4's `remote_ip` matcher | caddy-l4 docs |
| Per-source connection limit at the router | none in caddy-l4; a host firewall rule (nftables) on the router machines | search below |
| Signature scheme | Ed25519, already used for sandbox-token keys | `pkg/secrets/server_keys.go:5`, `:19` |
| Link multiplexer | `golang.org/x/net` and gRPC are in go.mod; no yamux | `go.mod:137`, `:143` |
| Gossip messages for cut-off placements | user messages are unused today; one shared AES key for every member | `internal/cluster/gossip.go:147-152`, `:578-583`, `:644-657` |
| Sealed secrets locked to one sandbox | v4 envelopes put the sandbox id and incarnation id in the AEAD data | `pkg/secrets/envelope.go:21-23`, `:417-426` |
| Restore for take-home | `sandboxd restore`, `sandboxd recover-quorum` | `cmd/sandboxd/ops.go:21-24` |
| Admin commands | `aerolvm` join tokens and k8s preflight | `cmd/aerolvm/jointokens.go`, `cmd/aerolvm/k8s.go` |

**Minimum change.** M1 (Phases 0 to 2) is the smallest piece that gives a
working split. M2 and M3 add the trust split and GA. Every other phase
comes from an approved answer (D1 to D12, CEO-D3 to CEO-D15), so this
review proposes no feature cut.

**Complexity.** About 60 existing files named in Section 10, plus new
ones (`internal/cluster/link*.go`, `integration-tests/byoc-lab/`, the
cut-off journal table, the `support` command) [estimated from Section
10]. New parts: the link session, link membership, the data-plane
signer on gateways, cut-off create mode with its journal and register
op, the action-log outbox, the brake and witness, the take-home
bootstrap; private: the fleet manager and the SNI router tier. That is
past 8 files and 2 new services, so the structure question (D19) is
required.

**Search check** (WebSearch; Aside is not available on this machine).
- [Layer 1] A reverse tunnel needs the far end to open streams. yamux
  lets either side open one; in HTTP/2 only the client opens streams, so
  the cell would have to act as the HTTP/2 client on a connection the node
  opened. ([hashicorp/yamux](https://docs.ionos.com/cloud/tools-terraform/vendor/github.com/hashicorp/yamux),
  [go-http-tunnel style, h2tun](https://github.com/mmatczuk/h2tun))
- [Layer 1] caddy-l4 has `matching_timeout` (default 3 s) and a
  bandwidth throttle, but no cap on connections per source; that needs a
  firewall rule. ([caddy-l4](https://beta.pkg.go.dev/github.com/mholt/caddy-l4/layer4),
  [l4throttle](https://pkg.go.dev/github.com/jamison-phillips/caddy-l4/modules/l4throttle))
- [Layer 1] With one shared gossip key, any member that holds the key
  can speak as any other member. ([Serf encryption note](https://gist.github.com/armon/7159161),
  [memberlist](https://pkg.go.dev/github.com/hashicorp/memberlist))

**TODOS cross-reference.** The JWKS staleness item closes in Phase 4b
(row 7 of Section 7). The rejoin outbox sweep (`TODOS.md:484`) is a
different outbox (cluster secrets). No TODO blocks this plan.

**Distribution.** The SNI router is the release Caddy with caddy-l4
(`release.yml:417`); the chart, operator and stack keep their release
paths; the fleet manager ships from the private repo; the lab harness is
not released. No new download channel.

**Findings.**
1. [CRITICAL] (confidence: 9/10) `internal/cluster/gossip.go:578` and
   `:149` — T4 is real in code. Line 578: "SecretKey enables AES gossip
   encryption + authentication when non-nil"; every member holds that
   one key. Line 149: `func (d *gossipDelegate) NotifyMsg([]byte) {}`:
   a message arrives as bytes, with no sender. So a broken-into worker
   can send "worker W holds X" for any X. A "placement feed wins" rule
   guards sandboxes the feed knows; it does not guard cut-off sandboxes,
   which only the broadcast knows. Remedy: ER1.
2. [INFORMATIONAL] (confidence: 8/10) plan line 566 — "asks every live
   worker, in parallel, whether it already holds the id". At 2,000
   workers in a data plane [estimated: the owner's review bar], every
   cut-off create sends 2,000 calls. This reopens an approved step
   (CEO-D7). Remedy: ER5.
3. [INFORMATIONAL] (confidence: 9/10) `pkg/secrets/envelope.go:21` —
   "EnvelopeVersion 4 binds sandbox identity into AEAD AAD ... so
   ciphertext cannot be relabeled across sandboxes". O6 is answered by
   the code; that part is a fact, not a choice. No test that opens a
   sandbox-A envelope with sandbox B's binding was found, and Phase 4a
   changes the ring under this code. Remedy: ER6 (the test).
4. [INFORMATIONAL] (confidence: 8/10) T3 (plan line 1765) — caddy-l4
   has no per-source connection cap (search above). A customer's nodes
   often share one NAT address, so the limit must fit that customer's
   node count. Remedy: ER6.
5. [INFORMATIONAL] (confidence: 7/10) plan lines 434-435 — "HTTP/2 from
   `golang.org/x/net` ... or a stream multiplexer, chosen in the spike".
   Reverse dial (Phase 1 item 2) needs the cell to open streams on a
   connection the node opened; the spike needs that as its pass rule.
   Remedy: ER6.
6. The other CEO items (fleet manager credentials, the brake, take-home
   way back, and 9 engineering defaults): ER2, ER3, ER4 and ER6.

### 13.2 Reality rows (engineering phase)

Premise table:

| Premise | Claim | file:line receipt | Verdict |
|---|---|---|---|
| Gossip key | one shared AES key for all members | `internal/cluster/gossip.go:578-583` | TRUE |
| Gossip sender | a user message arrives with no sender | `internal/cluster/gossip.go:149` | TRUE |
| Gossip messages | user messages are unused today | `internal/cluster/gossip.go:147-152` | TRUE |
| Owner look-up | an agent asks a server for the owner | `internal/cluster/agent.go:498-507` | TRUE |
| Sealed binding | v4 AAD holds sandbox id and incarnation id | `pkg/secrets/envelope.go:21-23`, `:417-426` | TRUE |
| Reserved binding | the worker checks the sandbox id and that it is the owner | `internal/service/seal_distribute.go:378-384` | TRUE |
| Token mirror | `SB_IDENTITY_MAX_STALE` defaults to 60 s | `internal/config/config.go:2078-2080` | TRUE |
| Dead-owner grace | `SB_DEAD_OWNER_GRACE` defaults to 30 s | `internal/config/config.go:2898` | TRUE |
| Signatures | Ed25519 for sandbox-token keys | `pkg/secrets/server_keys.go:19` | TRUE |
| Dependencies | x/net and gRPC present, no yamux | `go.mod:137`, `:143` | TRUE |
| Router | caddy-l4 has `matching_timeout`, no per-source cap | caddy-l4 docs (13.1) | TRUE (external) |
| Restore | `restore` and `recover-quorum` exist | `cmd/sandboxd/ops.go:21-24` | TRUE |
| Join tokens | `POST /v1/cluster/join-tokens` | `internal/cluster/join.go:54` | TRUE |
| Issue #1890 | still open | `gh issue view 1890`: OPEN | TRUE |
| Relabel test | a test opens an A envelope with B's binding | not found in `pkg/secrets/*_test.go` | UNVERIFIED |

unverified=1

REALITY: premise-table finding 15 premises, 14 true, unverified=1 (relabel test not found) `pkg/secrets/envelope.go:21`
REALITY: already-done pass origin/main is 27d68e900 (same as the CEO review); 20 commits since 2026-12-17 in internal/cluster, pkg/api, pkg/controlplane, internal/service; none builds a plan item; #1890 still open `internal/cluster/gossip.go:149`
REALITY: surface-check pass join-tokens route, restore, recover-quorum, SB_IDENTITY_MAX_STALE and SB_DEAD_OWNER_GRACE exist; the sign-in approval command is proposed, not existing `internal/cluster/join.go:54`
REALITY: binding-decisions finding the decision log has the CEO review entry; ER5 reopens the approved "ask every live worker" step, so it is asked, not overruled `plans/managed-sandbox-plane.md:566`
REALITY: numbers pass new numbers are tagged [estimated]; existing defaults cite config lines (60 s, 30 s) `internal/config/config.go:2898`
REALITY: deferred-asks pass no linked issue for this plan; #1890 is Phase 3 item 5 `plans/managed-sandbox-plane.md:542`
REALITY: pr-count pass no `.gstack/ship-policy.json`, so one PR per wave; this review adds no PR; #1900 stays plan-only `plans/managed-sandbox-plane.md:2475`

### 13.3 Scope record

feature answers: none proposed (13.1: every phase comes from an approved
answer); structure: A, "Original arrangement" (D19 answer, 2026-12-19);
accepted scope: the plan as approved by the CEO review, Section 10
layout unchanged; pending remedies: ER1, ER2, ER3, ER4, ER5, ER6.

Scope Challenge result: scope accepted as-is (MODE: FULL_REVIEW).

### 13.4 Section 1: Architecture

Findings, most severe first:

- [INFORMATIONAL] (confidence: 8/10) plans/managed-sandbox-plane.md:714, :743, :901 — the route wall (4d) "accepts an orchestrator principal only on an allow-list of routes"; the action log (4g) has "Calls covered: rollout steps, drain, cordon, ..."; the fleet ticket (Phase 5 item 6) is taken "only on a fixed list of routes". Three lists of the same routes, three route tests (red flag 8, hand-synced list). Disposition: accepted, ER8 (D28): one route table, one test.
- [INFORMATIONAL] (confidence: 8/10) plans/managed-sandbox-plane.md:469, internal/cluster/capacity_lease.go:348 — "Keep the pull for flat clusters" next to the new push; `func (c *capacityLeaseCache) setReported(nodeID string, snap capacity.Snapshot, updated time.Time, mark uint64)` is the one write point today (red flag 6, two ways). Disposition: accepted, ER8 (D28): both feeds through `setReported`.
- [INFORMATIONAL] (confidence: 7/10) plans/managed-sandbox-plane.md:432 — "The node dials each control endpoint": every worker holds its own WAN session, about 6,000 per data plane at 2,000 workers [estimated], and needs a route to Aerol. Disposition: accepted, ER7 (D27): gateways relay.
- [INFORMATIONAL] (confidence: 7/10) plans/managed-sandbox-plane.md:611 — "signs a small placement record ... The record rides the create ... a gossip broadcast ... 'I hold it' answer carries the record too": one format handled in five places (red flag 2, information leakage). Disposition: accepted, ER8 (D28): one package with `Sign` and `Verify`.
- [INFORMATIONAL] (confidence: 5/10, medium confidence, verify) plans/managed-sandbox-plane.md:708 — "A key rotation is a gateway action": a placement record signed just before a rotation during a cut must still verify when its worker registers it. Disposition: carried as required proof of approved ER1 (D20), no question: the key set keeps the previous key until every record it signed is registered or its grant ends; one row in the ER8 `Verify` test.

**Two shapes (design-twice).** The new boundary is the link (Phase 1).
Shape 1, the plan as written: every node dials each control endpoint
and holds its own session. Shape 2: only gateways hold sessions;
`PeerDialMember` reaches a worker through any linked gateway, and the
worker's mTLS runs end to end inside the stream (sketch in ER7). Pick:
shape 2 (ER7, D27). Depth: shape 2 hides redial, backoff, SNI and flood
limits behind one module on a few gateways, and workers keep the
data-plane dial they already use for forwarding
(`pkg/api/clusterroute/forward.go:49`); shape 1 spreads that behavior
across every node.

**Eight red flags, screened on the chosen shape:**

| # | Flag | Where | Fix |
|---|---|---|---|
| 1 | Shallow module | none: the link exposes a dial transport to `PeerDialMember` and one serve loop | none |
| 2 | Information leakage | placement record format (Phase 3 item 6) | one owning package (ER8) |
| 3 | Temporal decomposition | none: modules split by what they own (link, register op, route table, signer) | none |
| 4 | Pass-through method | the gateway relay could become a pass-through of `PeerDialMember` | the relay splices bytes and holds no API of its own; the cell keeps one dial seam (ER7) |
| 5 | Split ownership | cut-off budget: the cell owns the grant, each gateway owns only its share (CEO-D7); placement: a placed FSM row always wins over a record (CEO-D7, ER1) | none beyond the approved precedence |
| 6 | Two ways to do one task | capacity push and pull | both through `setReported` (ER8) |
| 7 | Importable internals | new code sits under `internal/cluster/`; the route table is read through one accessor | none |
| 8 | Hand-synced list | three route lists | one route table (ER8) |

**One realistic production failure per new path:**

| New path | Failure | Plan handles it? |
|---|---|---|
| Link (gateways) | the regional NLB or SNI router restarts and every session drops at once | yes: jittered redial (ER6 item 2); cut-off mode after 10 s without a leader (CEO-D7) |
| Gateway relay | a gateway is killed while carrying a rollout step to a worker | yes: the worker re-homes; the test "a gateway restart re-homes its workers with no failed rollout step" (ER7) |
| Capacity push | a worker's pushes stop | yes: its lease runs out and it gets no new placements (Phase 1 tests) |
| Cut-off create | two gateways see different workers | yes: walk + 8, registration stops a second copy (ER5) |
| Placement record | a forged or stale claim during a cut | yes: signed record, feed row wins (ER1); key rotation row above |
| Fleet ticket | the region's KMS is down | yes: no tickets, so fleet actions wait; cells and data planes keep serving, since nothing on their path needs a ticket (Phase 5 item 6) |
| Action log | the outbox fills during a long cut | yes: gap marker and alert (4g) |
| Take-home | restore fails halfway | yes: retry, or customer-signed abort before the switch (ER4) |
| Customer CA | the customer's CA stops issuing | yes: certificate-expiry metric and alert (R2, Phase 7 item 8) |

**Distribution.** No new pipeline: the SNI router is the release Caddy
with caddy-l4 (`.github/workflows/release.yml:417`); the chart, operator,
stack and `aerolvm` CLI keep their release paths; the fleet manager is
Aerol's private service (D12). The BYOC lab runs in CI nightly (ER6 item 8).

### 13.5 Section 2: Code quality

Findings, most severe first:

- [INFORMATIONAL] (confidence: 7/10) plans/managed-sandbox-plane.md:705, :864, :870, :1105 — one data-ring key signs key-set entries ("carries a signature by the customer-held data-ring key that 4i uses"), token records, sign-in approvals and the abort ("an abort signed with the customer's 4i key"), and no signature names its kind. Shared-code check: two existing signers (`internal/rootswap/rootswap.go:165-215`, `pkg/sandboxtoken/sandboxtoken.go:368`, `:411`) keep their fixed formats; six proposed kinds share one helper. Disposition: accepted, ER9 (D29).
- [INFORMATIONAL] (confidence: 8/10) plans/managed-sandbox-plane.md:918 — "with an asymmetric KMS key" did not name the algorithm. AWS KMS signs Ed25519 with `ED25519_SHA_512` and `MessageType: RAW`; the `ED25519_PH_SHA_512` variant would not pass Go's `ed25519.Verify`. Disposition: correction under the approved Ed25519 value (ER6 item 10, D26) and KMS tickets (ER2, D21), applied in ER9's scope.
- [INFORMATIONAL] (confidence: 9/10) plans/managed-sandbox-plane.md:1750, :390 — the data-flow map said "Workers --link--> (same path)" and the G3 table said "One worker's link down", both stale after ER7. Disposition: corrected under ER7 (D27): "Workers --via a gateway-->" and "cannot reach the cell through any gateway".

Organization: new code lands next to what it extends (`internal/cluster/link*.go`, the FSM register op beside `fsm.go`, the route table beside the route wall, the signing helper in one package). Error paths: every new refusal has a named reason in the error registry in 12.5, with rows for ER1-ER9. No other shared-code opportunity passed the rubric: the cut-off journal and the action-log outbox both hold ordered events, but one is a local file and the other a Raft op with different durability, so a shared type would join unrelated parts.

### 13.6 Section 3: Tests

Framework: Go `testing`, run by `make test` (CLAUDE.md "Build, test,
format"); the five SDKs keep their own suites; live AWS runs stay behind
the `integration` tag. Regression rule: carried, not asked again. D11
says flat clusters and single node behave byte for byte as today, and
Section 6 requires a regression test next to each changed cluster file
plus a no-op when cluster mode is off; the lab runs both modes in CI.

Findings, most severe first:

- [INFORMATIONAL] (confidence: 7/10) plans/managed-sandbox-plane.md:685 — the cut-off flow (brake, shares, journal, register op) had per-branch tests and timed lab cuts, but nothing that checks its rules when events interleave. Disposition: accepted, ER10 (D30): model test on the injected clock.
- OK: the SDK side of a cut is already covered. All five SDKs honor Retry-After on 503 (`sdk/go/internal/apiclient/retry_after.go`, with `retry_after_test.go`; TypeScript `src/internal/client.ts`; Python `microvm/client.py`; Rust `src/lib.rs`; Java `RetryAfter.java`).

```
CODE PATHS (planned)                                   USER FLOWS (planned)
[+] link, gateways only (P1, ER7)                      [+] Onboarding
  ├── [★★★ PLANNED] session auth, deny list              ├── [★★ PLANNED] [→E2E] (headless) install, link, "linked"
  ├── [★★★ PLANNED] [→E2E] (headless) jittered redial     ├── [★★ PLANNED] second helm run refused
  ├── [★★★ PLANNED] relay, re-home, no pose (ER7)         └── [★★ PLANNED] lost token re-issued (ER6.7)
  ├── [★★★ PLANNED] membership, 30 s grace (ER6.4)      [+] Create during a cut
  └── [★★★ PLANNED] push and pull via setReported (ER8)   ├── [★★★ PLANNED] [→E2E] (headless) budget -> 200
[+] [★★ PLANNED] [→E2E] (headless) SNI limits (ER6.1)     ├── [★★★ TESTED] 503 + Retry-After -> SDK retries (sdk/*)
[+] [★★★ PLANNED] settings, file reload (P2.1, ER6.3)     └── [★★★ PLANNED] retry via another gateway (ER5)
[+] [★★★ PLANNED] brake, liveness, release (P3.1, ER3)  [+] [★★★ PLANNED] approve sign-in: stale, expired, double click
[+] cut-off create (P3.6)                              [+] [★★ PLANNED] customer reads the action log (4g)
  ├── [★★★ PLANNED] walk + 8 look-up (ER5)              [+] [★★★ PLANNED] [→E2E] (headless) take-home, abort (ER4)
  ├── [★★★ PLANNED] share, pause, expiry                [+] [★★ PLANNED] support bundle, no cluster access
  ├── [★★★ PLANNED] record Sign/Verify, rotation (ER1, ER8)
  ├── [★★★ PLANNED] register op, 7 branches + replay
  └── [★★★ PLANNED] model test, 4 orders (ER10)
[+] [★★★ PLANNED] route table, every mux (4d, ER8)
[+] [★★★ PLANNED] signing helper contract (4b, ER9)
[+] [★★★ PLANNED] action-log outbox (4g)
[+] [★★★ PLANNED] customer CA join (4h)
[+] [★★★ PLANNED] signed tokens, 72 h proposals (4i, ER6.6)
[+] [★★★ PLANNED] fleet tickets (P5.6, ER2)
[+] [★★ PLANNED] enrollment re-issue (P5.3, ER6.7)
[+] [★★ PLANNED] preflight words (P6.5, ER6.9)
[+] [★★★ PLANNED] metering (P7.2)
[+] [★★★ PLANNED] take-home + way back (P7.6, ER4)
[+] [★★★ PLANNED] support bundle (P7.7)
[+] [★★★ PLANNED] artifact registry settings, ECR refresher, mirror prefix (4f, ER14)
[+] [★★ PLANNED] [→E2E] (headless) user flow: snapshot made on one worker starts on another (4f, ER14)
[+] [★★★ PLANNED] edge checks: DNS on the edge, certificate expiry metric, chart choices (P6.2, ER15)
[+] [★★ PLANNED] [→E2E] (headless) user flow: onboard on the Aerol name, and on a customer name with manual records (P6.2, ER15)
[+] [★★★ PLANNED] leader calls go to the leader first; "not leader" counter (P1.3, ER16)
[+] [★★★ PLANNED] pass to the leader inside the cell, if built (P1.7, ER16)
[+] [★★★ PLANNED] signed hold: bad hold refused, promote refuses a missing hold, mixed versions, replay (P1.7, ER17)
[+] [★★★ PLANNED] trial profile: 1 pod only for a trial, no log disk, trial to paid moved out then 1 to 3 (P6.6, ER18, ER20)
[+] [★★★ PLANNED] trial caps refuse a create and a join with the cap named; cleanup leaves nothing behind (P6.6, ER18)
[+] [★★★ PLANNED] shared operator: a new namespace is picked up without a restart; a cross-namespace join is refused; 1,000 cells reconcile; current and previous release (P6.6, ER18)
[+] [★★★ PLANNED] forgotten sandboxes: a cell restored from an hour-old backup; every sandbox kept and put back; a deleted one still destroyed; cut journal rows kept (P3.7, ER19)
[+] [★★★ PLANNED] one rollout driver: the customer's operator on the old version follows Aerol's upgrade and rollback, never rolls back (P7.1, ER19)
[+] [★★★ PLANNED] certificate count: sign-ups queue at 80 % of the weekly limit; the fallback issuer is used (P6.2, ER19)
[+] [★★★ PLANNED] online backup: no pod stops; the schedule uploads; a restore writes a new generation (P5.2, ER19)
[+] [★★★ PLANNED] CRD apply refuses an older CRD; hosted cells skip the hook (P5.2, ER19)
[+] [★★★ PLANNED] feed reload: a cut longer than the ring; pushes stay inside the lease (P1, ER19)
[+] [★★★ PLANNED] first redial spread 0-3 s: a 1 s router restart puts no gateway into cut-off mode (ER6 item 2, ER19)
[+] [★★★ PLANNED] trial zones rotate per cell; the 1,000-cell operator test runs on kind (P6.6, ER19)
[+] [★★ PLANNED] [→E2E] (headless) link load: 2,000 stand-in workers behind the link at 40 ms and 1 % loss (P1.0, P8.3, ER19, ER20)
[+] [★★ PLANNED] [→E2E] (headless) user flow: sign up, run the stack, the cell starts after the signed sub-CA comes back; an unused reservation is deleted (P5.3, ER19)
[+] [★★★ PLANNED] restore put-back: an HA sandbox moved after the backup stays where it runs; one deleted after it is not started again; generation at bootstrap, restore and recover-quorum; no alarm from a lagging follower (P3.7, ER20)
[+] [★★★ PLANNED] revocations survive a restore: a deleted token and a denied node stay refused, also on a restarted gateway (P3.7, ER20)
[+] [★★★ PLANNED] delete records kept until the owner confirms: a worker cut off 2 h destroys what was deleted, past the cap; unplaced keep and delete (P3.7, ER20)
[+] [★★★ PLANNED] signed hold: an expired hold and a fast clock fall back to the binding read (P1.7, ER20)
[+] [★★★ PLANNED] rollout skew: a rollout past the line is refused with the command named; Start and Rollback refused from the enrollment credential (P7.1, ER20)
[+] [★★★ PLANNED] backup holds the recovery files; scripted restore with a new generation; a trial move also gets a new generation, and its put-back finds nothing to change (P5.2, P6.6, ER20, E-4)
[+] [★★★ PLANNED] CRD release annotation: an older or unmarked CRD never replaces a newer one (P5.2, ER20)
[+] [★★★ PLANNED] enrollment: the token survives a stack retry; sub-CA renewal with no person; refused routes for the enrollment credential (P5.3, ER20)
[+] [★★★ PLANNED] trial end: creates paused and named, sandboxes reachable and deletable, deleted after the wait (P6.6, ER20)
[+] [★★★ PLANNED] trial machine lost: its pods restart in the same zone; pod-mode recreate refused on a 1-pod cell (P6.6, ER20)
[+] [★★ PLANNED] [→E2E] (headless) router: adding and removing a cell's route leaves other cells' links up (P1.0, ER20)
[+] [★★ PLANNED] [→E2E] (headless) pod-mode cut longer than the lease ends as 5.5 says (P6.5, ER20)
[+] [★★ PLANNED] [→E2E] (headless) worker inner sessions redial over 0-10 s with no lost lease; witness reports send changes only (P1.0, ER20)

COVERAGE (planned): 67/67 paths have a named test  |  Code paths: 54/54  |  User flows: 13/13
QUALITY: ★★★:52 ★★:15  |  GAPS: 0 (12 [→E2E] (headless) in the lab; 1 path already tested in the SDKs)
```
Legend: ★★★ behavior + edge + error  |  ★★ happy path  |  ★ smoke check  |  PLANNED = named in the plan, not built  |  [→E2E] = lab test

What green does not prove: real NLB, PrivateLink, KMS and cert-manager
timing, real DNS providers and Let's Encrypt (Docker, local keys,
Pebble and acme-dns stand in); the first live EKS run checks them
before the design partner (M2, Phase 8 item 2, ER20), and the rest
before GA (Phase 6, Phase 8). Tests to retire: none. Test plan artifact:
`~/.gstack/projects/aerol-ai-microvm/sumansaurabh-plans-managed-sandbox-plane-eng-review-test-plan-20261219-130013.md`.

### 13.7 Section 4: Performance

Findings, most severe first:

- [INFORMATIONAL] (confidence: 7/10) internal/cluster/client.go:550-555 — `return PeerDialCached(m, c.currentInternalClient(), c.ClientForPeer(m.NodeID))`: peer clients are cached per node, and `invalidatePeerClient` drops one on gossip leave. The relay must plug into that cache, or each relayed call pays a new stream and TLS handshake: about 1,200 capacity pushes a second at 2,000 workers [estimated]. Disposition: carried under ER7 (D27), no question: Phase 1 item 2 now says the transport uses the cache and a re-home drops the cached client.
- [INFORMATIONAL] (confidence: 7/10) plans/managed-sandbox-plane.md:448 — the relay adds a data-plane hop to the create path (the on-demand capacity fetch, `capacity_lease_ondemand.go`, and the worker's leader calls). Disposition: carried under CLAUDE.md rule 2 (boot-path call-out), no question: Phase 1 item 2 says to call it out and measure it in the spike.
- [INFORMATIONAL] (confidence: 6/10, medium confidence, verify) plans/managed-sandbox-plane.md:918 — fleet tickets are signed in KMS, one Sign per cell per action. The ECC request quota is 1,000 a second per region, shared by Sign and Verify and adjustable (https://docs.aws.amazon.com/general/latest/gr/kms.html). A region-wide pause or rollout wave over 1,000 cells [estimated] would hit it. Disposition: accepted, ER13 (D33): the fleet manager paces Sign calls under the quota.
- OK (confidence: 9/10) internal/cluster/fsm.go:2723-2731 — `if owner, ok := f.nameIndex[name]; ok && owner != sandboxID`: the register op's name check is a map lookup, so 100-row register ops (ER6 item 2) add no scan of the 100k placements.
- OK: memory stays bounded. The cut-off id map and journal hold at most the grant; the action-log outbox is capped at 10,000 events (about 3 MiB, ER6 item 10); placement records are about 210 bytes each (ER1).

### 13.8 Outside voice

Codex ran first and failed: `model_not_found` (the requested model is
not in this account's catalog). The native fallback ran: a Claude Plan
subagent with a five-minute limit, which returned a complete report in
82 s. It is the same model family as this review, so it counts as a
second read, not as cross-model coverage.

| # | Outside finding | Severity | Check | Disposition |
|---|---|---|---|---|
| 1 | The relay has no limit on where a gateway dials | High | confirmed: Phase 1 item 2 named no target rule | accepted, ER11 (D31) |
| 2 | A new or long-cut worker can never make its first call | High | confirmed: `client.go:411-413`, `internal_server.go:204-207` | accepted, ER12 (D32) |
| 3 | Phase 1 item 5 still waits for a worker's own link | Medium | confirmed | accepted, ER12 (D32) |
| 4 | Inner TLS sessions and loss stalls not in the spike | Medium | confirmed; the stall risk is smaller than stated, since the lease TTL is at least 15 s | accepted, ER13 (D33) |
| 5 | API load can starve control streams on gateways | Medium | confirmed | accepted, ER13 (D33) |
| 6 | Worker streams have no routing rule; workers cannot find the leader | Medium | confirmed: `agent.go:2056-2061` | accepted, ER12 (D32) |
| 7 | M3 design is fixed before the M1 spike measures it | Medium | partly: designs are not built before M1, but no gate said so | accepted, ER13 (D33): re-check gate |
| 8 | Trial cost of 3 orchestrator nodes | Low | already covered: Phase 6 item 6 (lines 1017-1036), cost row (line 1292) | no change |
| 9 | A broken-into gateway is a full data-plane compromise | Low | confirmed: no threat row | accepted, ER13 (D33): T10 |

Cross-model tension: none left open. Each finding the parent review had
missed became its own question; agreement was not taken as approval.

### 13.9 NOT in scope (engineering review)

Nothing was deferred by an answer in this review. Considered and not taken:

- Moving `rootswap` and the sandbox token onto the ER9 signing helper: their wire formats are fixed contracts, and moving them makes nothing safer.
- A separate "link agent" deployment instead of gateways relaying (an alternative to outside finding 5): the reserved listener and stream budget on gateways (ER13) cover the risk with one less thing to run.
- Asking every live worker before a cut-off create (ER5 option B): declined for cost, about 2,000 calls per create at 2,000 workers [estimated].
- Section 9 "Not in v1" stands unchanged.

### 13.10 What already exists (engineering review)

| Need | Existing code | Reuse or rebuild |
|---|---|---|
| Dial a peer over the link | `PeerDialMember` and the per-node client cache (`internal/cluster/client.go:545-555`) | reuse: the link transport plugs into the cache (ER7, Section 4) |
| Gateway reaches a worker | owner forwarding (`pkg/api/clusterroute/forward.go:49`) | reuse: the relay dials the same way, limited by ER11 |
| Store remote capacity | `capacityLeaseCache.setReported` (`internal/cluster/capacity_lease.go:348`) | reuse: both feeds (ER8) |
| Name check in the register op | `nameIndex` map (`internal/cluster/fsm.go:2723-2731`) | reuse: no scan |
| Route test that forces a side | `internal/service/owner_scope_callsites_test.go:92` style | reuse: the one route-table test (ER8) |
| Signing | `rootswap` (`internal/rootswap/rootswap.go:165-215`), `sandboxtoken` (`pkg/sandboxtoken/sandboxtoken.go:368`, `:411`) | kept as they are; six new kinds share the ER9 helper (rubric evidence and about 250 lines saved [estimated] in ER9) |
| Live-worker list on gateways | the witness report (Phase 3 item 2) | reuse: worker membership and admission (ER12) |
| SDK back-off on 503 | Retry-After in all five SDKs (`sdk/go/internal/apiclient/retry_after.go` and peers) | reuse: the cut-off 503 path |
| SNI router | caddy-l4 in the release Caddy (`.github/workflows/release.yml:417`) | reuse (13.1) |
| Edge certificate from any issuer or a brought Secret | `charts/aerolvm/templates/certificate.yaml:1-22`, `edge.existingTLSSecret`, the fail message (`edge-config.yaml:5-6`), `watchTLSCertificate` (`pkg/daemon/tls_cert_watch.go:24`) | reuse: ER15 adds choices around them and no DNS provider code |
| Certificate expiry alert | `SandboxdClusterCertExpiring` (`setup/prometheus/sandboxd-alerts.yml:720`) | reuse: the edge alert copies its shape (ER15) |

### 13.11 Diagrams (engineering review)

The relay after ER7, ER11 and ER12:

```
 CELL (Aerol)                         GATEWAY (customer)                         WORKER W (customer)
 PeerDialMember(W) --stream{id W}-->  relay: W in my gossip, alive, role worker?
                                        no  -> refuse, count, alert (ER11)
                                        yes -> dial W internal address :7002 --TCP--> W
   <=================== mTLS end to end: cell cert <-> W cert ===================>

 W calls the cell:  W --TCP--> gateway Service --"route: leader\n"--> gateway
                    gateway --stream on the leader's session--> leader
   <=================== mTLS end to end: W cert <-> leader cert =================>
 W finds the orchestrators: GET gateway member list (from the link hello) (ER12)
```

Worker membership on the cell (ER12):

```
 unknown --a linked gateway reports W alive, and W's cert is valid--> linked
 linked  --no gateway reports W for the lease TTL--> unlinked (brake rules, D8)
 unlinked --any linked gateway reports W alive--> linked
 any state --W on the deny list--> refused at once
```

Inline diagrams belong in `internal/cluster/link*.go` (session and relay),
the register op's file (its seven branches) and the route table's file
(who may call what).

### 13.12 Failure modes (engineering review)

| New path | Realistic failure | Test | Error handling | User sees |
|---|---|---|---|---|
| Relay target (ER11) | the cell asks for a raw address | refusal test (Phase 1) | refuse, count, alert | nothing; the call fails on Aerol's side |
| Worker first call (ER12) | a new worker joins | join test (Phase 1) | gateway report admits it | nothing |
| Worker routing (ER12) | leader changes while a worker stream is open | leader-change test | stream fails, worker re-asks the gateway | nothing |
| Signing helper (ER9) | a signature for another kind | contract test | refuse, count, alert | that object is refused |
| Gateway overload (ER13) | API and preview flood | lab flood test | API sheds first | 503 on API calls, control stays up |
| KMS throttling (ER13) | a region-wide action | pacing and retry | back-off, alert | fleet action spreads over seconds |
| Inner sessions (ER13) | orchestrator restart, 1 % loss | spike pass rule | jittered redial | nothing if the pass rule holds |
| Gateway compromise (T10) | a broken-into gateway | threat row and docs | deny list, signer rotation | the customer's admin acts |
| Edge DNS (ER15) | the records point at an old load balancer, or a proxy sits in front | DNS check table test | operator condition, alert, console names the record | sandbox links fail until fixed; the cause is named |
| Edge certificate (ER15) | a brought certificate is not renewed, or ACME renewal fails | metric and alert rule tests | alert at 14 days | nothing if fixed in time |
| Leader first (ER16) | the leader changes and the gateway still names the old one | leader-change test | "not leader" counted, falls back to today's walk | one extra trip on that create |
| Pass to the leader (ER16, if built) | the leader changes while a follower passes a write on | leader-change test | passed on at most once; 503 if the target is no longer leader | nothing; the agent retries as today |
| Signed hold (ER17) | a forged hold, or a hold that went stale after signing | refusal and promote tests (Phase 1 item 7) | refuse and alert; promote refuses, the worker tears the sandbox down | the create fails; rare |
| Trial orchestrator (ER18) | its one pod restarts | trial restart test (Phase 6 item 6) | creates 503 for that time; running VMs keep running (5.5) | creates fail for that time |
| Trial cleanup (ER18) | a piece is left behind | cleanup test lists every piece | retry, alert on leftovers | nothing; a cost leak until found |
| Shared operator (ER18) | it is down, or one cell's reconcile is slow | leader-change and 1,000-cell tests | two copies, one leader; several reconcile workers | nothing for running cells; a lost orchestrator pod waits until the operator is back |
| Forgotten sandboxes (ER19) | the cell loses state, or is restored from an older backup | restore test (Phase 3 item 7) | keep and alert; put back after a new generation | nothing; sandboxes keep running |
| Rollout driver (ER19) | the customer's operator is on an older version during a wave | lab upgrade test (Phase 7 item 1) | follow the cell; never roll back | nothing |
| Certificates (ER19) | the weekly limit is reached | count and queue test | queue at 80 %, fallback issuer, alert | a new trial waits |
| Backups (ER19) | an upload or a drill fails | backup and drill tests | retry, alert, page on a failed drill | nothing |
| Shared CRDs (ER19) | an older cell's upgrade tries to put older CRDs back | crds test | refuse, alert | nothing |
| Feed reload (ER19) | a long cut on a busy cell | lab cut test | reload on its own session, at random start times | nothing |
| Router restart (ER19) | every session drops for 1 s | lab restart test | first redial within 3 s | nothing |
| Restore put-back (ER20) | an HA sandbox moved, or one was deleted, after the backup | restore tests (Phase 3 item 7) | hold stale-destroy and recreate; the copy a worker holds wins | nothing; the moved sandbox keeps running, the deleted one stays deleted |
| Revocations (ER20) | a revoked token or node is back after a restore | restore test with a restarted gateway | the gateway's local list keeps refusing; alert | nothing; it stays refused |
| Delete proof (ER20) | a worker is cut off for hours on a busy cell | 2 h cut test past the record cap | record kept until the owner confirms | nothing |
| Operator skew (ER20) | the customer has not upgraded the chart | skew test (Phase 7 item 1) | the rollout waits; the command is named | the upgrade waits for the customer |
| Router reload (ER20) | a cell is added or removed | spike test (Phase 1 item 0) | reload-free routes or batched changes | nothing if the spike passes |
| Pod mode, long cut (ER20) | a cut longer than the lease | lab test (Phase 6 item 5) | stated; refused on a 1-pod cell | an HA sandbox starts again fresh |
| Trial end and move (ER20) | the trial ends, or the customer pays | trial tests (Phase 6 item 6) | pause, wait, delete; or move with a new generation and a put-back that changes nothing (E-4) | a named error on create; 503 for minutes during a move |

Critical gaps: 0. No path lacks both a test and error handling while failing silently.

### 13.13 Worktree parallelization (engineering review)

| Step | Modules touched | Depends on |
|---|---|---|
| Link, relay, membership, leader first (ER7, ER11, ER12, ER16) | `internal/cluster/` (link, client, agent) | — |
| Signing helper and key sets (ER9, 4b) | the ER8 signing package, `internal/service/` | — |
| Route table (ER8, 4d) | `pkg/api/`, route registration | — |
| SNI router limits (ER6 item 1) | `Terraform/`, Caddy config | — |
| Cut-off create, register op, model test (ER1, ER5, ER10) | `internal/cluster/` (FSM), `internal/service/` | link; signing helper |
| Fleet tickets and pacing (ER2, ER13) | `internal/cluster/` admin routes | route table; signing helper |
| Signed hold, promote check (ER17) | `pkg/api/clustercreate/`, `internal/service/`, `internal/cluster/` (FSM) | signing helper; after GA, only if a customer needs a far region (ER21) |
| Artifact registry (ER14, 4f) | `internal/config/`, `internal/service/` (pushers), `pkg/docker/`, `pkg/daemon/`, `packaging/eks/`, `charts/aerolvm/` | — |
| DNS and certificate choices (ER15) | `charts/aerolvm/`, `operator/internal/controller/`, `pkg/daemon/tls_cert_watch.go`, `cmd/aerolvm/`, `setup/prometheus/`, `packaging/eks/` | — |
| Trial profile, caps and the shared operator (ER18) | `operator/cmd/aerolvm-operator/`, `operator/internal/controller/`, `charts/aerolvm/`, `internal/config/`, `internal/cluster/` (cap check) | idle measurement from the lab (M1) |
| Forgotten sandboxes, cell generation, online backup (ER19); restore put-back, kept delete records, revocation list, unplaced command, recovery files (ER20) | `internal/service/cluster_ownership.go`, `internal/service/service.go`, `internal/cluster/` (generation, put-back, owner watcher, delete records, snapshot), `internal/identity/`, `cmd/sandboxd/ops.go`, `cmd/aerolvm/`, `charts/aerolvm/` (backup schedule) | link (lane A); the brake (Phase 3 item 1) |
| One rollout driver, CRD guard (ER19); skew rule, Start and Rollback refused, release annotation, bootstrap from backup, sub-CA renewal (ER20) | `operator/internal/controller/` (upgrade, bootstrap from backup, renewal), `operator/cmd/aerolvm-operator/crds.go`, `charts/aerolvm/`, `internal/cluster/fsm_rollout.go` | — |
| Feed reload, redial spread, link load (ER19); router reload test, inner-session spread, witness changes (ER20) | `internal/cluster/` (placement changelog, feed, link), `integration-tests/k8s/`, `integration-tests/byoc-lab/` | link (lane A) |
| Trial end, trial move, spare zone room, pod-mode refusal, trial CA default (ER20) | `operator/internal/controller/`, `internal/cluster/` (refusal), `packaging/eks/`; scripts (private) | lane G's trial profile; for the move, lane H's restore path and lane I's bootstrap from backup |
| Docs and threat rows | `docs/`, `THREAT-MODEL.md` | all above |

Parallel lanes: Lane A: link, relay, membership. Lane B: signing helper,
then key sets. Lane C: route table. Lane D: SNI router limits. Lane E: artifact
registry. Lane F: DNS and certificate choices. Lane G: trial profile,
caps and the shared operator (ER18), then trial end, the trial move,
spare zone room and the pod-mode refusal (ER20). Lane H: forgotten
sandboxes, cell generation and online backup (ER19), then the restore
put-back, kept delete records, the revocation list and the unplaced
command (ER20). Lane I: one rollout driver and the CRD guard (ER19),
then the skew rule, the release annotation, bootstrap from backup and
sub-CA renewal (ER20). The feed reload, redial spread, link load, router
reload test, inner-session spread and witness changes go in lane A.
That is nine lanes, A to I.
Execution order: launch A + B + C + D + E + F + I; launch G once the
lab has measured an idle orchestrator. Merge B and C. Then fleet
tickets. Merge A. Then launch H, with the brake (Phase 3 item 1), and
the cut-off create. G's trial move waits for H's restore path and I's
bootstrap from backup. Docs last.
Conflict flags: lanes A and the cut-off create both touch
`internal/cluster/`; run the cut-off create only after A merges.
The signed hold (ER17) also changes the FSM; build it after the
cut-off create merges, and only when item 7 is built (after GA, ER21).
Lane E shares `internal/service/` with lane B, in different files;
merge them in either order. Lanes E and F both edit
`charts/aerolvm/values.yaml` and `packaging/eks/aerolvm-eks.yaml`;
merge E first, then rebase F. Lane G also edits
`charts/aerolvm/values.yaml` and `operator/internal/controller/`; merge it
after F. Its cap check sits in `internal/cluster/` next to lane A's work;
merge it after A. Lane H changes `internal/cluster/` and
`internal/service/` next to lanes A and B; merge it after A. Lanes G and I
both edit `operator/` and `charts/aerolvm/`; merge G first, then rebase I.
Lane H and the cut-off create both change the FSM and
`internal/service/`; merge H first, then rebase the cut-off create.
Lane I's `fsm_rollout.go` change sits next to the version floor; keep
them in one PR.

## Implementation Tasks (engineering review)
Synthesized from this review's findings. Each task derives from a specific
finding above. Run with Claude Code or Codex; checkbox as you ship.
Estimates assume features ~30x, tests ~50x, architecture ~5x (human / CC).
CEO task T16 ("settle the 18 open items") is done by this review.

- [ ] **E1 (P1, human: ~2w / CC: ~1d)** — link — Gateway-only sessions and the relay, limited to live workers on 7002, through the per-node client cache
  - Surfaced by: Section 1 — ER7 (D27); outside voice finding 1 — ER11 (D31); Section 4 client-cache finding
  - Files: internal/cluster/ (new link*.go), internal/cluster/client.go, pkg/api/clusterroute/
  - Verify: Phase 1 tests: no-route worker links, gateway restart re-homes, no pose, relay refusals; boot-path numbers in the PR
- [ ] **E2 (P1, human: ~1w / CC: ~4h)** — membership — Gateways vouch for workers; routing line; member-list endpoint; worker admission
  - Surfaced by: Outside voice findings 2, 3, 6 — ER12 (D32)
  - Files: internal/cluster/client.go, internal/cluster/internal_server.go, internal/cluster/agent.go, internal/cluster/join.go
  - Verify: new worker joins; long-cut worker returns; write reaches the leader via any gateway; leader change mid-stream
- [ ] **E3 (P1, human: ~3d / CC: ~2h)** — signing — One Sign/Verify helper with a kind tag for six kinds (a seventh, create holds, comes with E19); KMS Ed25519 RAW
  - Surfaced by: Section 2 — ER9 (D29); Section 1 — ER8 item 3
  - Files: the ER8 signing package (new), internal/service/server_signing.go
  - Verify: contract test (wrong kind, wrong key, changed byte, empty, truncated) plus one row per kind
- [ ] **E4 (P1, human: ~3d / CC: ~2h)** — api — One route table read by the wall, the action log and the ticket check
  - Surfaced by: Section 1 — ER8 item 1 (D28)
  - Files: pkg/api/, internal/cluster/ admin routes
  - Verify: the mux-walk test fails on a route with no row
- [ ] **E5 (P1, human: ~1w / CC: ~3h)** — cut-off creates — Signed placement record, feed precedence, rotation row
  - Surfaced by: Scope challenge — ER1 (D20)
  - Files: internal/cluster/ (gossip broadcast, register op), internal/service/
  - Verify: forged and unsigned claims ignored; feed row beats record; record signed before a rotation still verifies
- [ ] **E6 (P1, human: ~2d / CC: ~1h)** — cut-off creates — Walk the id's order plus 8 workers
  - Surfaced by: Scope challenge — ER5 (D25)
  - Files: internal/service/ (cut-off create path)
  - Verify: views differing by up to 8 make no second copy; calls stay at or under refusals + 9
- [ ] **E7 (P1, human: ~1w / CC: ~3h)** — fleet — KMS Ed25519 tickets on table routes, paced under the KMS quota
  - Surfaced by: Scope challenge — ER2 (D21/D22); Section 4 — ER13 item 5
  - Files: internal/cluster/ admin routes; fleet manager (private)
  - Verify: expired, wrong-cell and wrong-action tickets refused; throttled signs retried and alerted
- [ ] **E8 (P1, human: ~2w / CC: ~1d)** — defaults — The twelve ER6 values and their tests
  - Surfaced by: Scope challenge — ER6 (D26), Section 6 defaults table
  - Files: per row of the table (Terraform/, internal/cluster/, internal/config/, cmd/aerolvm/, pkg/secrets/)
  - Verify: each row's test in the table
- [ ] **E9 (P1, human: ~2d / CC: ~1h)** — spike — Measure inner handshakes and loss stalls; re-check gate at M1 exit
  - Surfaced by: Outside voice findings 4 and 7 — ER13 items 1 and 3
  - Files: integration-tests/byoc-lab/
  - Verify: the spike report states the pass rule result; ER1, ER5, ER7, ER10, ER12 re-checked
- [ ] **E10 (P2, human: ~1w / CC: ~2h)** — tests — Model test for the cut-off flow
  - Surfaced by: Section 3 — ER10 (D30)
  - Files: internal/cluster/ (register op tests)
  - Verify: random orders on the injected clock; shrunk failures kept as table rows
- [ ] **E11 (P2, human: ~3d / CC: ~2h)** — gateway — Control before API: own listener and reserved stream budget
  - Surfaced by: Outside voice finding 5 — ER13 item 2
  - Files: pkg/api/server.go, internal/cluster/ (link)
  - Verify: lab API and preview flood leaves pushes and witness reports on time
- [ ] **E12 (P2, human: ~1d / CC: ~30min)** — capacity — Both feeds through setReported
  - Surfaced by: Section 1 — ER8 item 2
  - Files: internal/cluster/capacity_lease.go
  - Verify: one table test over both feeds
- [ ] **E13 (P2, human: ~2d / CC: ~1h)** — brake — Manual release by the customer's admin or the fleet manager
  - Surfaced by: Scope challenge — ER3 (D23)
  - Files: internal/cluster/dead_owner.go
  - Verify: release with reason writes one event, re-arms, nodes refused
- [ ] **E14 (P2, human: ~3d / CC: ~2h)** — take-home — Retry, or customer-signed abort before the switch
  - Surfaced by: Scope challenge — ER4 (D24)
  - Files: operator/internal/controller/, internal/cluster/
  - Verify: the four Phase 7 item 6 tests
- [ ] **E15 (P2, human: ~1d / CC: ~30min)** — docs — Threat rows T9 and T10 in THREAT-MODEL.md and byoc.mdx
  - Surfaced by: Outside voice findings 1 and 9 — ER11, ER13 item 4
  - Files: THREAT-MODEL.md, docs/src/content/docs/byoc.mdx
  - Verify: `make docs-build`
- [ ] **E16 (P1, human: ~1w / CC: ~4h)** — images — Artifact registry in the customer's account: settings with a username, ECR password refresher, mirror prefix and Docker Hub rule, stack and preflight
  - Surfaced by: after the review — ER14 (owner instruction)
  - Files: internal/config/config.go, internal/service/snapshot_push.go, internal/service/template_push.go, internal/service/wasm_checkpoint_push.go, pkg/daemon/daemon.go, pkg/docker/mirror_rewrite.go, packaging/eks/aerolvm-eks.yaml, charts/aerolvm/
  - Verify: config, refresher and mirror table tests; lab on EKS with ECR: a snapshot made on worker A starts on worker B, and an HA sandbox started from a snapshot is recreated after its worker dies
- [ ] **E17 (P1, human: ~1w / CC: ~4h)** — DNS — DNS and certificates with any provider: the Aerol name with acme-dns, manual or ExternalDNS records, any cert-manager issuer or a brought certificate, one DNS check and one expiry metric
  - Surfaced by: after the review — ER15 (owner instruction)
  - Files: charts/aerolvm/, operator/internal/controller/, pkg/daemon/tls_cert_watch.go, cmd/aerolvm/k8s.go, setup/prometheus/, packaging/eks/aerolvm-eks.yaml, docs/src/content/docs/byoc.mdx
  - Verify: chart, DNS check, metric and alert rule tests; lab onboarding with Pebble and acme-dns on the Aerol name and on a customer name with manual records
- [ ] **E18 (P2, human: ~3d / CC: ~2h)** — create path — Real trip times in the spike; leader calls go to the leader first, with a "not leader" counter; pass to the leader inside the cell only if the counter says so
  - Surfaced by: after the review — ER16 (owner instruction)
  - Files: internal/cluster/agent.go, internal/cluster/link*.go, pkg/api/v1/cluster_handler.go, internal/cluster/client.go, integration-tests/byoc-lab/
  - Verify: leader-first and counter tests next to agent.go; leader-change test; the spike report lists the measured trip time per region pair and the "not leader" answers per leader call
- [ ] **E19 (P2, human: ~1w / CC: ~4h)** — create path — Phase 1 item 7 as a signed hold: the leader signs the hold in the reserve answer, the worker checks it locally instead of two reads, and promote refuses a missing hold (version-gated); after GA, only if a customer needs a far region (ER21)
  - Surfaced by: after the review — ER17 (owner instruction)
  - Files: the ER8 signing package, pkg/api/clustercreate/clustercreate.go, pkg/api/clustercreate/overlap.go, internal/service/service.go, internal/cluster/fsm.go
  - Verify: refusal tests (bad signature, kind, worker, denied signer); a client-set forward header still makes the binding read; a stale hold fails at promote and leaves no row or sandbox; mixed-version and FSM replay tests
  - ER20 adds: an expired hold, or one checked on a worker whose clock runs fast, falls back to the binding read instead of failing the create (30 s skew allowed)
- [ ] **E20 (P1, human: ~1w / CC: ~3h)** — trials — Trial profile by M2: one small orchestrator pod sized from an idle measurement, no io2 log disk, one operator shared by all trial cells, trial caps checked before reserve and at join, and scripts that create, upgrade in waves and delete trial cells without leftovers
  - Surfaced by: after the review — ER18 (owner instruction)
  - Files: operator/internal/controller/cluster_controller.go, operator/internal/controller/identity.go, operator/cmd/aerolvm-operator/main.go, charts/aerolvm/values.yaml, charts/aerolvm/templates/operator.yaml, internal/config/config.go, internal/cluster/, integration-tests/byoc-lab/; scripts in aerol-ai/microvm-billing (private)
  - Verify: size-rule table test (1 only for a trial; 3 or 5 as today); the trial profile has no log disk; a create and a join past the caps are refused with the cap named; trial to paid 1 to 3; the cleanup test lists every piece after a delete; the shared operator picks up a new namespace without a restart, refuses a cross-namespace join and reconciles 1,000 cells on kind; the idle measurement is in the spike report
  - ER19 adds: every fixed-namespace read (operator/internal/controller/node_controller.go:160, 469, 1196, 1219, 1263, 1291; identity.go:261, 296; operator/internal/webhook/podguard.go:148) takes the object's namespace; Secrets cached by label only; `cluster.operator.enabled: false`; cluster-controller workers and a jittered resync instead of the 30 s requeue; zone list rotated per cell; machine size chosen from the disk-attach limit
- [ ] **E21 (P1, human: ~1w / CC: ~4h)** — ownership — Never destroy a sandbox only because the cell forgot it (ER19, finding 1)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: internal/service/cluster_ownership.go, internal/cluster/ (cell generation), cmd/sandboxd/ops.go (restore writes a generation)
  - Verify: hour-old-backup restore test (kept, put back, one event each); a row with a delete record is destroyed; a long-cut journal row is kept; the flat-cluster table is unchanged; replay test
  - ER20 changes: the generation alone marks a rollback (no Raft index); the rest of the restore work is E32, E33 and E39
- [ ] **E22 (P1, human: ~1w / CC: ~4h)** — upgrades — One rollout driver and the version floor by M2 (ER19, finding 2)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: operator/internal/controller/upgrade.go, internal/cluster/fsm_rollout.go, internal/cluster/active_version.go
  - Verify: the customer's operator on the old version follows Aerol's upgrade and rollback and never calls Rollback; a flat cluster rolls back as today
- [ ] **E23 (P1, human: ~3d / CC: ~2h)** — certificates — A domain only for data-plane names on the Public Suffix List, a higher Let's Encrypt limit meanwhile, a fallback ACME CA, and sign-ups queued at 80 % of the weekly limit (ER19, finding 3)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: aerol-ai/microvm-billing (private): issuance counter and queue; docs for the fallback issuer
  - Verify: the counter queues sign-ups at 80 %; the fallback issuer issues in the lab; the PSL request and the limit request are filed at M1
  - ER20 changes: the limit request and the fallback CA are the plan; the PSL request leads with keeping customers' cookies apart, and a refusal changes nothing else
- [ ] **E24 (P1, human: ~1w / CC: ~4h)** — backups — Online backup from a Raft snapshot, a schedule per cell, upload, a monthly restore drill (ER19, finding 4)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: cmd/sandboxd/ops.go, internal/cluster/ (snapshot), operator/ (schedule), charts/aerolvm/
  - Verify: a backup while sandboxd runs restores to the same state; no pod stops; the schedule uploads; a failed drill pages
- [ ] **E25 (P1, human: ~3d / CC: ~3h)** — link — Create load per link session and a 500-worker run behind the link (ER19, finding 5)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: integration-tests/byoc-lab/, integration-tests/k8s/cellbench.sh; link session pool in internal/cluster/ if the spike calls for it
  - Verify: the spike report has creates a second per session at 40 ms and 1 % loss; the run meets 1,000 creates a second with no lost lease, or the pool size is set from it
  - ER20 changes: the run uses 2,000 stand-in workers, the size the plan's link numbers use
- [ ] **E26 (P1, human: ~2d / CC: ~2h)** — CRDs — `--apply-crds` refuses an older CRD; hosted cells set `upgradeCRDs: false`; the wave script applies CRDs once per cluster (ER19, finding 6)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: operator/cmd/aerolvm-operator/crds.go, charts/aerolvm/values.yaml; wave script (private)
  - Verify: crds test refuses an older CRD and accepts a newer one; a chart render with `upgradeCRDs: false` has no hook
  - ER20 adds: an `aerolvm.io/release` annotation on each CRD (none counts as oldest); the script applies CRDs before it creates a cell on a newer chart; files charts/aerolvm/crds/
- [ ] **E27 (P2, human: ~3d / CC: ~3h)** — link — Feed ring size setting, bulk reload on its own low-priority session, random start times (ER19, finding 8)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: internal/cluster/placement_changelog.go, internal/cluster/agent_placement_feed.go, the link session code
  - Verify: lab cut longer than the ring at 1,000 creates a second; no lost lease during the reload
- [ ] **E28 (P2, human: ~3d / CC: ~2h)** — enrollment — Sign-up reserves a cell; it starts when the signed sub-CA comes back; the M2 enrollment service (ER19, finding 9)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: aerol-ai/microvm-billing (private); operator/internal/controller/externalca.go (no change expected; test only)
  - Verify: user flow from sign-up to a started cell; an unused reservation is deleted after N days
  - ER20 adds: the service written out is E40
- [ ] **E29 (P2, human: ~1d / CC: ~1h)** — link — First redial after a cell-wide drop spread over 0-3 s (ER19, finding 11)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: the link redial code (Phase 1 item 1)
  - Verify: a 1 s router restart puts no gateway into cut-off mode; the 50-worker reconnect test still passes
- [ ] **E30 (P3, human: ~2d / CC: ~1h)** — follow-up — Per-source limits behind PrivateLink: proxy protocol v2 on the PrivateLink listener, limits keyed on the endpoint id, and limits resized for gateway-only sessions (ER19, finding 12)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: the SNI router config (private), Terraform/ or its private successor
  - Verify: two PrivateLink customers in one region are limited apart; a reconnect storm from one does not limit the other
- [ ] **E31 (P3, human: ~1w / CC: ~4h)** — follow-up — Aerol's hosting side as tasks with owners: the Kubernetes cluster per region (trial and paid), storage classes, cert-manager, acme-dns kept up in each region, monitoring (ER19, finding 13)
  - Surfaced by: outside review after ER18 (owner instruction)
  - Files: aerol-ai/microvm-billing or its infra repo (private); `Terraform/` builds EC2 node clusters today, not EKS
  - Verify: a written task list with owners before M2; acme-dns has a restart and failover runbook
- [ ] **E32 (P0, human: ~2w / CC: ~1d)** — ownership — Restore put-back: the cell generation alone marks a rollback (bootstrap, restore, recover-quorum, a trial pod's lost volume); on a new one, workers hold stale-destroy and owner-watcher recreate, report what they hold, the held copy wins, and a row no one holds is listed (HA) or orphaned (non-HA) (ER20, findings N1, N2)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: internal/cluster/ (generation in the FSM, the hello, feed answers and lease reads; put-back), internal/service/service.go (stale-destroy), internal/cluster/owner_watcher.go, internal/cluster/agent_placement_feed.go (cursor reset), cmd/sandboxd/ops.go (recover-quorum writes a generation)
  - Verify: an HA sandbox moved from A to B after the backup stays on B; one deleted after the backup is not started again; a follower one entry behind raises no alarm; the generation changes at bootstrap, restore and recover-quorum; replay tests; the flat-cluster table is unchanged
- [ ] **E33 (P1, human: ~3d / CC: ~3h)** — identity — Revocations survive a restore: gateways keep a durable list of token deletes and node denials, keep refusing them after a new generation, alert until the cell has them, and the admin re-applies them with one command (ER20, finding N3)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: internal/identity/ (mirror), internal/cluster/fsm_tokens.go, internal/cluster/fsm_join.go, cmd/aerolvm/
  - Verify: a token deleted and a node denied after the backup stay refused, also on a gateway that restarts after the restore; the alert clears once re-applied
- [ ] **E34 (P1, human: ~2d / CC: ~2h)** — pod mode — Pod-mode outages stated and tested: 5.5, the docs and the preflight say a recreate-policy sandbox ends at lease expiry and starts fresh; a 1-pod trial cell refuses pod-mode recreate creates (ER20, finding N4)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: internal/cluster/ (refusal), cmd/aerolvm/k8s.go (preflight), docs/, integration-tests/byoc-lab/
  - Verify: lab cut longer than the lease in pod mode ends as 5.5 says; the refusal names its reason
- [ ] **E35 (P1, human: ~3d / CC: ~3h)** — upgrades — Operator skew rule: the customer's operator sends its version, the cell refuses a rollout more than one minor release ahead of it and names the command, and refuses Start and Rollback from the enrollment credential (ER20, finding N5)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: operator/internal/controller/upgrade.go, internal/cluster/fsm_rollout.go, the 4d route table
  - Verify: a rollout past the line is refused with the command named and starts after the chart upgrade; Start and Rollback with the enrollment credential are refused
- [ ] **E36 (P1, human: ~2d / CC: ~2h)** — link — Router reload test in the spike, and the fix if it fails: routes in a map that reloads without a config reload, or batched changes (ER20, finding N6)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: integration-tests/byoc-lab/; the SNI router config (private)
  - Verify: adding and removing a cell's route leaves other cells' links up
- [ ] **E37 (P1, human: ~2d / CC: ~2h)** — link — Worker inner sessions redial over 0-10 s; witness reports send changes plus a full list every 60 s (ER20, findings N7, N17)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: the link redial code, internal/cluster/ (liveness reports)
  - Verify: the spike measures handshakes a second per orchestrator node and report size; no lease is lost after a router blip at 2,000 stand-in workers
- [ ] **E38 (P2, human: ~1w / CC: ~4h)** — backups — Restore by script at M2: the backup copies `<raft>/recovery`; the operator's bootstrap-from-backup path moves from M3; restore runs recover-quorum with a new generation; a lost zone restores a few cells at a time (ER20, finding N8)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: cmd/sandboxd/ops.go, internal/cluster/recovery_store.go, operator/internal/controller/cluster_controller.go
  - Verify: the monthly drill runs by script; a restored cell has every recovery payload; a trial move gets a new generation and loses no sandbox (E-4)
- [ ] **E39 (P2, human: ~1w / CC: ~4h)** — ownership — Delete records kept until the owner confirms (a version-gated confirm op, outside the grace and the cap, safety cap with alert); `aerolvm unplaced list|keep|delete` on a customer-admin route (ER20, finding N9)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: internal/cluster/fsm.go (records, confirm op), internal/service/cluster_ownership.go, cmd/aerolvm/ (new command next to nodes.go), pkg/api/ (admin route and its route-table row)
  - Verify: a worker cut off 2 hours on a cell past the record cap destroys the sandboxes deleted meanwhile; keep registers and delete destroys; a fleet ticket is refused on the route; replay test
- [ ] **E40 (P2, human: ~1w / CC: ~4h)** — enrollment — The enrollment service written out: states, a token valid until the first link, a 30 min stack wait, the sub-CA key made by the cell's operator in the cell's namespace (E-17), path length 0 and no name limits (E-8), a 1-year sub-CA renewed at 60 days with no person, the enrollment credential's allowed routes, and the credential's own renewal (E-16) (ER20, finding N11)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: aerol-ai/microvm-billing (private); operator/internal/controller/ (the first sub-CA key and CSR, and the renewal job; E-17), cmd/aerolvm/k8s.go (preflight for CA limits), packaging/eks/aerolvm-eks.yaml (wait)
  - Verify: a stack that rolls back and runs again enrolls with the same token; a renewal happens with no person and the cluster id stays; a Vault issuer that cannot sign the limits fails the preflight with the fix named; a CSR that asks for a name limit, or a sub-CA chain that carries one, is refused (E-8); a retried credential renewal returns the same new credential, and the old one is revoked only after the new one worked (E-16)
- [ ] **E41 (P2, human: ~1w / CC: ~4h)** — trials — Trial end with a 7-day wait on the pause switch; the trial-to-paid move out of the trial cluster; free room for one machine in each zone; a cert-manager CA by default for trials (ER20, findings N12, N15, N16, N20)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: scripts in aerol-ai/microvm-billing (private), packaging/eks/aerolvm-eks.yaml (trial CA default), integration-tests/byoc-lab/
  - Verify: an ended trial is paused, its sandboxes stay reachable and deletable, and it is deleted after the wait; a moved trial keeps its sandboxes and gets a new generation (E-4); a lost machine's pods restart in its zone
- [ ] **E42 (P2, human: ~3d / CC: ~2h)** — live — One two-account EKS run as an M2 exit, before the design partner; it costs money and runs only with the owner's go-ahead (ER20, finding N18)
  - Surfaced by: second outside review after ER19 (owner instruction)
  - Files: integration-tests/suite/ (new scenario)
  - Verify: a cell in one account and an EKS data plane in another link over PrivateLink and over the internet; creates, exec and an upgrade wave work

### Unresolved decisions (engineering review)

None. Every choice in this review has an answer (D19-D33), and ER14,
ER15, ER16, ER17, ER18, ER19 and ER20 follow the owner's direct instructions.

## Engineering review summary

- Step 0: Scope Challenge — scope accepted as-is (D19)
- Reality rows: 7/7 applicable rows emitted (`PLAN_REALITY: phase=eng rows=7/7 missing=none unverified=2 verdict=complete`); 13.2 lists 1 unverified premise, the relabel test, now required by ER6 item 12
- Architecture Review: 5 issues found (ER7, ER8 x3, one carried proof)
- Code Quality Review: 3 issues found (ER9, the KMS algorithm, stale text after ER7)
- Test Review: diagram produced, 1 gap identified (order of events, ER10)
- Performance Review: 3 issues found (client cache, boot-path hop, KMS quota), 2 OK
- After the review: 7 issues added on the owner's instructions (ER14, no registry for snapshots and templates in BYOC; ER15, DNS and certificates tied to Route 53; ER16, create round trips: real trip times and leader calls to the leader; ER17, item 7 trusted what the gateway forwarded; ER18, trials came only at GA with costly defaults, and the plan did not name its customer types; ER19, an outside review found 13 problems at scale and against today's code, 11 fixed and 2 follow-ups; ER20, a second outside review found 8 of those fixes only partly closed and 20 new problems, 1 of them P0)
- NOT in scope: written
- What already exists: written
- TODOS.md updates: 0 items proposed to user (nothing deferred)
- Failure modes: 0 critical gaps flagged
- Unresolved decisions: 0 in this review
- Outside voice: Codex unavailable (model_not_found); native Claude subagent completed, 9 findings (8 acted on through ER11-ER13, 1 already covered)
- Parallelization: 9 lanes (A-I), 7 launched at once, G after the idle measurement, H after A; the cut-off create after lanes A, B and H
- Lake Score: 4/5 (ER1, ER4, ER9 and ER10 picked the 10/10 option; ER5 picked 8/10)

## Decision ledger

### ER1: How a gateway trusts a cut-off placement claim (T4)
Finding: 13.1 finding 1, CRITICAL, confidence 9/10, `internal/cluster/gossip.go:578` and `:149`, reviewer: Claude (engineering review).
Plan baseline: Phase 3 item 6, "Calls to a cut-off sandbox": "The worker sends a gossip broadcast (id and worker)" and "A gateway that missed it asks workers in the same id-hash order" (plan lines 582-584), approved under CEO-D7. T4 left pending by the CEO review (plan line 1766). Carried without a question: a placement-feed or owner-cache row always beats a broadcast, because CEO-D7's register rule says a placed row wins (plan lines 593-595), so routing must follow the same row; its test is required proof.
Runtime evidence: one shared AES gossip key for every member (`gossip.go:578-583`, `:644-657`); a message arrives as bytes with no sender (`gossip.go:149`); user messages are unused today (`gossip.go:147-152`). Any member holding the key can claim any id for any worker.
Comparison grid:

| Commitment | Source or approval | Current | A | B |
|---|---|---|---|---|
| Feed or owner-cache row beats a broadcast | follows CEO-D7 (plan 593-595) | not stated | yes, with a test | yes, with a test |
| Claim for a cut-off id | pending (ER1) | bare "id and worker" broadcast (plan 582-583) | record signed by the creating gateway's 4b signer, checked against the customer-signed key set | bare broadcast accepted |
| A worker's "I hold it" answer | pending (ER1) | trusted (plan 583-584) | counts only with the signed record | trusted |
| Tests | follows the pick | none | 4: forged claim on a fed id ignored; unsigned claim on a cut-off id ignored; bare worker answer ignored; a valid record still routes exec through a second gateway | 1: forged claim on a fed id ignored |
| Order | CEO-D14: 4b before Phase 3 item 6 (plan 1296-1297) | 4b first | uses the 4b signer; no new order | no change |
| Effort and risk | none | none | human M / CC S, risk low | human S / CC S, risk low |
| ER2 to ER6 | pending | pending | pending | pending |

Question D20:
D20 — ER1: How should a gateway trust "worker W holds sandbox X" during a cut (T4)?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: When the link to Aerol is cut, gateways can still make sandboxes (cut-off creates, CEO-D7). Other gateways learn where such a sandbox lives from a gossip message: "worker W holds X". Gossip has one shared key that every node holds (`internal/cluster/gossip.go:578`), and a message arrives with no sender (`gossip.go:149`). So a broken-into worker can say "I hold X" for a sandbox on another worker. Gateways would then send that sandbox's exec calls, with their commands and output, to the attacker. A rule that "the placement feed wins" protects sandboxes the feed knows. It does not protect sandboxes made during the cut: only the gossip message knows them.

Stakes: during a cut, a broken-into worker could read and answer another team's exec calls.

Already settled, no question: a placement-feed or owner-cache row always beats a gossip message (it follows CEO-D7: a placed row wins), with a test.

Recommendation: A, because it closes the gap for every sandbox, and the gateway signer it uses already comes first (CEO-D14).

Completeness: A=10/10, B=6/10.

Pros / cons:
A) ✅ A worker cannot forge a claim: only a gateway can sign. ✅ Reuses the 4b signer and the customer-signed key set; no new key. ❌ Adds a signed record (about 210 bytes) to each gossip message and to the worker's answer.
B) ✅ Smallest change. ✅ Protects every sandbox the feed knows. ❌ Sandboxes made during a cut stay open to a broken-into worker.

Net: A.
Header: T4 claims
Options:
A) Signed record (recommended)
The gateway that makes a cut-off sandbox signs a small record (sandbox id, worker id, incarnation id, gateway id, time) with its 4b signer. The record rides the create, the gossip message and the worker's "I hold it" answer; other gateways drop any claim without a valid record. Four tests. Effort human M / CC S, risk low. ✅ Closes T4 for all sandboxes. ✅ No new key. ❌ About 210 more bytes per gossip message.
B) Precedence only
Feed and owner-cache rows win; a bare gossip claim still fills ids the feed lacks. One test. Effort human S / CC S, risk low. ✅ Smallest change. ✅ Protects every sandbox the feed knows. ❌ Sandboxes made during a cut stay open to a broken-into worker.

State: approved
Actual answer: A, "Signed record (recommended)" (D20 answer, 2026-12-19)
Accepted scope: Phase 3 item 6, "Calls to a cut-off sandbox": the creating gateway signs a placement record (sandbox id, worker id, incarnation id, gateway id, time) with its 4b signer; the record rides the create, the gossip broadcast and the worker's "I hold it" answer; gateways drop claims without a valid record; a placement-feed or owner-cache row always beats a record (carried from CEO-D7). Tests: the four in the grid plus the feed-beats-record test, in the Phase 3 test list. Rows updated: T4 threat row, error registry and failure-mode rows (12.5). No change to order: 4b stays before Phase 3 item 6.
History: none

### ER2: How the fleet manager holds and scopes its power over cells (T5)
Finding: CEO review Section 1 item 3, WARNING (plan lines 1666-1670), threat T5 (plan line 1780), confidence 8/10, reviewer: Claude (CEO review), carried to the engineering review.
Plan baseline: "The fleet manager holds admin on every cell; a break-in there could stop sandboxes for every customer (placement deletes) ... The fleet manager design must say how cell credentials are stored and scoped" (plan lines 1666-1670). Approved and unchanged: Phase 5 item 5 (pause, cut-off budget, cell limits and trial caps accept only the fleet manager's credential; Q5 and the T2 fix), and 4g (every admin call writes an event the customer can read; CEO-D5, E3).
Runtime evidence: today the operator's admin credential is a bearer token taken only on servers (`pkg/api/operator_token.go:12-21`). No fleet credential exists yet; the fleet manager is private (D12).
Comparison grid:

| Commitment | Source or approval | Current | A | B | C | D |
|---|---|---|---|---|---|---|
| Where the power is kept | pending (ER2) | not stated (plan 1669-1670) | an asymmetric KMS key per AWS region; it never leaves KMS | as A | one bearer token per cell in AWS Secrets Manager, rotated every 30 days | as C |
| Credential life | pending (ER2) | not stated | 5 min; names one cell and the action | as A | until rotated | until rotated |
| What the fleet credential may call on a cell | pending (ER2) | full admin (plan 1666-1668) | a list: pause and resume creates, cut-off budget, cell limits, trial caps, version pin and rollout steps, drain, cordon, evacuate, take-home fence, backups. Placement deletes, node deletes, token admin and the deny list need the customer's admin | full admin | the list in A | full admin |
| Fleet-only routes (T2 fix) | approved (Phase 5 item 5) | gateways, workers and customer admins refused | unchanged | unchanged | unchanged | unchanged |
| Each call in the customer's action log | approved (4g, CEO-D5) | yes | unchanged | unchanged | unchanged | unchanged |
| New tests | follows the pick | Phase 5 item 5 refusal test | expired token, token for another cell, and wrong action refused; a route test lists every admin route and fails if one is on neither side (4d style) | expired token and token for another cell refused | wrong token refused; the route test as A | wrong token refused |
| Effort and risk | none | none | human M / CC M, risk low | human M / CC S, risk medium | human S / CC S, risk medium | human S / CC S, risk high |
| ER3 to ER6 | pending | pending | pending | pending | pending | pending |

Question D22:
D22 — ER2: How should Aerol's fleet manager hold and limit its power over customer cells (T5)?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: The fleet manager is Aerol's private service that drives every customer's control cell: pause creates, upgrades, drains, cut-off budgets. Today the plan only says it "holds admin on every cell" (plan line 1666). If someone breaks into it, they could do anything an admin can do on every cell, including deleting placement rows, which stops sandboxes for every customer. Two separate choices are in one menu here, with all four mixes shown. First: does it keep a password-like token for each cell, or sign a short-lived ticket with a cloud key (AWS KMS) that never leaves AWS? Second: may it call every admin route, or only a fixed list of the routes it needs to run the service?

Stakes: a break-in at Aerol could stop sandboxes for every customer at once.

Recommendation: A, because a 5-minute signed ticket leaves no token to steal, and the route list keeps a break-in to things like a paused create, not deleted sandboxes.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ No stored token: a thief must keep calling KMS, which AWS logs and Aerol can cut off. ✅ Destructive calls need the customer's admin. ❌ Aerol support must ask the customer for a placement delete.
B) ✅ No stored token. ✅ Aerol support can fix stuck rows alone. ❌ A break-in can still delete sandboxes on every cell.
C) ✅ Simplest to build. ✅ Destructive calls need the customer's admin. ❌ A stolen token store opens every cell until rotation.
D) ✅ Simplest overall. ✅ No customer step for support. ❌ A stolen store gives full admin on every cell.

Net: A.
Header: Fleet access
Options:
A) KMS tickets + route list (recommended)
The fleet manager signs a 5-minute ticket for one cell and one action with a KMS key that never leaves AWS; the cell checks it and accepts it only on a fixed list of fleet routes. Placement deletes, node deletes, token admin and the deny list need the customer's admin. Effort human M / CC M, risk low. ✅ Nothing to steal. ✅ No mass delete. ❌ Support asks the customer for deletes.
B) KMS tickets, full admin
Same 5-minute KMS tickets, but the fleet manager may call every admin route. Effort human M / CC S, risk medium. ✅ Nothing to steal. ✅ Support works alone. ❌ A break-in can still delete sandboxes on every cell.
C) Stored tokens + route list
One token per cell in AWS Secrets Manager, rotated every 30 days, accepted only on the same route list as A. Effort human S / CC S, risk medium. ✅ Simplest to build. ✅ No mass delete. ❌ A stolen store opens every cell until rotation.
D) Stored tokens, full admin
One token per cell, rotated every 30 days, full admin. Effort human S / CC S, risk high. ✅ Simplest. ✅ Support works alone. ❌ A stolen store gives full admin on every cell.

State: approved
Actual answer: A, "KMS tickets + route list (recommended)" (D22 answer, 2026-12-19; same as D21)
Accepted scope: new Phase 5 item 6: 5-minute tickets for one cell and one action, signed by an asymmetric KMS key per AWS region that never leaves KMS; the cell checks signature, cell id, action and expiry; fleet tickets work only on the route list in the grid; placement deletes, node deletes, token admin and the deny list need the customer's admin. Tests: expired, other-cell and other-action tickets refused; a route test fails if an admin route is on neither side. Rows updated: Section 10 row, T5 threat row, CEO Section 1 item 3. Phase 5 item 5 (fleet-only routes) and 4g unchanged.
History: D21 asked the same question; answer A, "KMS tickets + route list (recommended)" (2026-12-19), applied as above. Reopened when the user wrote "Last का last question again"; same question and options, renumbered D22. D22 gave the same answer, so the plan text did not change.

### ER3: Who may release a held brake by hand
Finding: CEO review Section 2 item 3 (plan line 1780), INFORMATIONAL, confidence 8/10, reviewer: Claude (CEO review), carried to the engineering review.
Plan baseline: Phase 3 item 1: "hold every eviction and orphaning until the share drops. Count it, audit it, alert on it" (plan lines 509-514). Pending: "whether an admin may release a held brake by hand (an action-log event, 4g)" (plan line 1780). Approved and unchanged: D8 ("The control cell must not orphan or move sandboxes because it cannot hear the data plane", plan line 53); a death the gateways confirm goes ahead above the brake's share (Phase 3 item 2); ER2's fleet route list (D21), which has no brake release.
Runtime evidence: the brake does not exist yet; today the leader moves or orphans a node's sandboxes 30 s after gossip calls it dead (`internal/cluster/dead_owner.go:14-27`, cited at plan line 53).
Comparison grid:

| Commitment | Source or approval | Current | A | B | C |
|---|---|---|---|---|---|
| Manual release | pending (ER3) | not stated (plan 1780) | the customer's admin only | the customer's admin or the fleet manager | none |
| Fleet route list | approved (ER2, D21) | no brake release | unchanged | gains "release brake" | unchanged |
| What a release needs | pending (ER3) | none | a reason; one action-log event (4g); the brake re-arms after its window | as A | not used |
| Confirmed deaths go ahead | approved (Phase 3 item 2) | yes | unchanged | unchanged | unchanged |
| D8: no move on "cannot hear" | approved (D8) | yes | kept: only the side that can see its machines may override | weakened: Aerol, which cannot see the data plane, may override | kept |
| New tests | follows the pick | brake table tests (Phase 3) | a release by the customer's admin moves HA sandboxes and writes one event; a fleet ticket and a gateway are refused; the brake re-arms | a release by either moves HA sandboxes and writes one event; a gateway is refused | a release call does not exist (route test) |
| Effort and risk | none | none | human S / CC S, risk low | human S / CC S, risk medium | zero work (effort S), risk low |
| ER4 to ER6 | pending | pending | pending | pending | pending |

Question D23:
D23 — ER3: Who may release a held mass-death brake by hand?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: When more than half of a data plane's workers look dead at once, the brake stops the orchestrator from moving or dropping their sandboxes (Phase 3 item 1). Usually this means the link to Aerol broke, not the machines. But sometimes a zone really is gone, and the gateways that would confirm it are gone too. Then HA sandboxes stay frozen until the zone comes back. A manual release lets someone say "they really are dead, recreate them elsewhere". The risk: if the machines are in fact alive, a release runs those sandboxes twice. Only the customer can look at its own machines. Aerol only sees that the link is quiet, and D8 says that alone must never move sandboxes.

Stakes: a wrong release runs HA sandboxes twice; no release can leave them frozen through a real zone loss.

Recommendation: A, because the customer is the only side that can see its machines, so D8 stays true and real outages still have a way out.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ Keeps D8: Aerol can never force a move it cannot see. ✅ A real zone loss has a way out, logged with a reason. ❌ Aerol support cannot unfreeze a customer alone.
B) ✅ Either side can act fast in an outage. ✅ Logged with a reason. ❌ Aerol could run sandboxes twice on a quiet link, against D8.
C) ✅ Nothing to build or misuse. ✅ D8 fully kept. ❌ HA sandboxes stay frozen through a real zone loss until the zone returns.

Net: A.
Header: Brake release
Options:
A) Customer admin only (recommended)
The customer's admin may release a held brake, with a reason; it writes one action-log event and the brake re-arms after its window. Fleet tickets and nodes are refused. Effort human S / CC S, risk low. ✅ Keeps D8. ✅ Real outages have a way out. ❌ Aerol support cannot unfreeze alone.
B) Customer or Aerol
The customer's admin or the fleet manager may release it, with a reason and one action-log event; "release brake" joins the fleet route list. Effort human S / CC S, risk medium. ✅ Fastest in an outage. ✅ Logged. ❌ Aerol could act on a quiet link, against D8.
C) No manual release
The brake lifts only when the dead share drops or the gateways confirm deaths. Zero implementation work (effort S), risk low. ✅ Nothing to misuse. ✅ D8 fully kept. ❌ HA sandboxes stay frozen through a real zone loss.

State: approved
Actual answer: B, "Customer or Aerol" (D23 answer, 2026-12-19)
Accepted scope: Phase 3 item 1 gains a manual release: the customer's admin or the fleet manager may release a held brake, with a reason and one action-log event (4g); the brake re-arms after its window; nodes are refused. "Release brake" joins the fleet route list (Phase 5 item 6, ER2) and the 4g list of logged calls. The plan states that this lets Aerol override D8 by hand. Tests: a release by the customer's admin or by a fleet ticket moves HA sandboxes, writes one event and re-arms the brake; a gateway or worker is refused. CEO Section 2 item 3 marked settled for the brake.
History: none

### ER4: The way back from a failed take-home
Finding: CEO review Section 2 item 3 and the error map (plan lines 1765, 1789-1790), INFORMATIONAL, confidence 8/10, reviewer: Claude (CEO review), carried to the engineering review.
Plan baseline: Phase 7 item 6 (CEO-D4, E2): after the fence, Aerol's cell commits "exported", "refuses every write and link session" (plan lines 1031-1033); the customer's restored orchestrator "clears the 'exported' state as its first write" (plan lines 1043-1044); a test says "Aerol's exported cell refuses writes and cannot clear the fence" (plan line 1069). Pending: "a failed take-home has a tested way back (a retry from a fresh backup of the fenced cell, or a customer-signed abort before the switch)" (plan lines 1789-1790). Error map: "restore fails after the fence ... no way back <- GAP" (plan line 1765).
Runtime evidence: `sandboxd backup`, `restore` and `recover-quorum` exist (`cmd/sandboxd/ops.go:21-24`); the "exported" state and the customer-signed key (4i) do not exist yet.
Comparison grid:

| Commitment | Source or approval | Current | A | B | C |
|---|---|---|---|---|---|
| Retry from a fresh backup | pending (ER4) | not stated | yes: the fenced cell takes no writes, so a new backup holds the same state; the customer retries the restore | yes | no |
| Customer-signed abort | pending (ER4) | not stated | yes, before the switch only: the customer's operator deletes its local orchestrator pods, then sends an abort signed with the customer's 4i key; Aerol's cell checks it, clears "exported" and resumes; the operator refuses to send it once it rewrote any endpoints file | no | as A |
| Aerol alone cannot clear the fence | approved (CEO-D4, plan 1069) | yes | unchanged: only a customer-signed abort clears it | unchanged | unchanged |
| While it is stuck | approved (Phase 7 item 6) | creates paused, HA sandboxes frozen | until a retry works or the customer aborts | until a retry works | until the customer aborts |
| New tests | follows the pick | none | restore fails, then a retry from a fresh backup works with nothing lost; an abort before the switch resumes Aerol's cell and writes one action-log event; an unsigned abort is refused; the operator refuses an abort after the switch | the retry test | the three abort tests |
| Effort and risk | none | none | human M / CC S, risk low | human S / CC S, risk medium | human M / CC S, risk medium |
| ER5, ER6 | pending | pending | pending | pending | pending |

Question D24:
D24 — ER4: If a take-home fails halfway, how does the customer get back to a working cell?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: A take-home moves the orchestrator from Aerol into the customer's own cluster (Phase 7 item 6). First Aerol fences its copy: it stops taking writes, so nothing changes after the final backup. Then the customer restores that backup into its own pods. If that restore fails, today the plan has no way back (plan line 1765): Aerol's copy is fenced, the customer's copy is broken, creates stay paused and HA sandboxes stay frozen. Two ways back: (1) retry: Aerol takes a new backup of the fenced copy (it has not changed) and the customer tries again; (2) abort: the customer signs an "abort" with its own key, and Aerol's copy un-fences and runs as before. The abort is safe only before the customer switched its nodes to the new orchestrator, or two orchestrators would run.

Stakes: a failed take-home could leave a customer with paused creates and frozen HA sandboxes until someone fixes the restore.

Recommendation: A, because a retry fixes a bad restore and an abort fixes a bad day, and the customer's signature keeps Aerol from un-fencing on its own.

Completeness: A=10/10, B=7/10, C=7/10.

Pros / cons:
A) ✅ Two exits: try again, or go back to Aerol at once. ✅ Only the customer can un-fence. ❌ One more signed call and its guard to build and test.
B) ✅ Smallest: reuses backup and restore as they are. ✅ No new un-fence path. ❌ If the restore keeps failing, the cell stays stuck.
C) ✅ Fast way back to a working cell. ✅ Only the customer can un-fence. ❌ A second try needs a whole new take-home.

Net: A.
Header: Take-home
Options:
A) Retry and abort (recommended)
Both ways back: retry the restore from a fresh backup of the fenced cell, or, before the switch, send a customer-signed abort that un-fences Aerol's cell. The operator deletes its local pods first and refuses an abort after the switch. Four tests. Effort human M / CC S, risk low. ✅ Two exits. ✅ Only the customer un-fences. ❌ One more signed call to build.
B) Retry only
Retry the restore from a fresh backup of the fenced cell until it works; no abort. One test. Effort human S / CC S, risk medium. ✅ Smallest. ✅ No un-fence path. ❌ A restore that keeps failing leaves the cell stuck.
C) Abort only
Before the switch, a customer-signed abort un-fences Aerol's cell; no retry path. Three tests. Effort human M / CC S, risk medium. ✅ Fast way back. ✅ Only the customer un-fences. ❌ A second try needs a new take-home.

State: approved
Actual answer: A, "Retry and abort (recommended)" (D24 answer, 2026-12-19)
Accepted scope: Phase 7 item 6 gains a "Way back" bullet: retry the restore from a fresh backup of the fenced cell; before the switch, a customer-signed abort (4i key) clears "exported" on Aerol's cell after the operator deleted its local pods; the operator refuses an abort once it rewrote any endpoints file; Aerol alone still cannot clear the fence. Four tests added to Phase 7 item 6. Rows updated: the error map line, the error registry row and the failure-mode row (12.4, 12.5), CEO Section 2 item 3.
History: none

### ER5: How many workers a cut-off create asks before it creates
Finding: 13.1 finding 2, INFORMATIONAL, confidence 8/10, plan line 572, reviewer: Claude (engineering review). Reopens a CEO-D7 step for a new risk: cost at scale.
Plan baseline: Phase 3 item 6, "Which worker": "Before it creates, the gateway checks the gossip id map and asks every live worker, in parallel, whether it already holds the id" (plan lines 571-573), approved under CEO-D7; the data-flow map marks "stale gossip view ... ask every live worker (approved)". Also approved: a retry through any gateway finds the first copy; a placed row wins at registration, so a second cut-off copy of an id is stopped and reported (plan lines 608-610); ER1 (D20) signed records ride the gossip id map.
Runtime evidence: no cut-off code exists yet. Scale: 2,000 workers in one data plane [estimated: the owner's review bar]; asking every live worker sends 2,000 calls for each cut-off create; at 50 creates per second [estimated] that is 100,000 calls per second inside the data plane during a cut.
Comparison grid:

| Commitment | Source or approval | Current | A | B |
|---|---|---|---|---|
| Id look-up before a cut-off create | approved CEO-D7, reopened here | gossip id map, then every live worker in parallel (plan 571-573) | gossip id map, then walk the same rendezvous order the creating gateway walked, one worker at a time, up to the first worker that would accept; then ask the next 8 workers in that order in parallel | unchanged: every live worker |
| Calls per cut-off create | follows the pick | about 2,000 at 2,000 workers [estimated] | refusals + 1 + 8 | about 2,000 |
| Views that differ | follows the pick | every live worker in the asking gateway's view | covered when they differ by up to 8 workers before the stop point; past that, a rare second copy is stopped and reported at registration (placed row wins) | covered for every worker the asking gateway sees |
| Signed records (ER1) | approved (D20) | records ride the id map | unchanged | unchanged |
| New tests | follows the pick | the approved CEO-D7 tests | two gateways whose views differ by up to 8 workers make no second copy; a larger difference makes at most one, removed at registration with one audit event; calls per create stay at or under refusals + 9 | the approved tests only |
| Effort and risk | none | none | human S / CC S, risk low | zero new work (effort S), risk medium at scale |
| ER6 | pending | pending | pending | pending |

Question D25:
D25 — ER5: During a cut, how many workers should a gateway ask before it makes a sandbox?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: When the link is cut and a client retries a create through another gateway, that gateway must not make a second copy. The approved design (CEO-D7, plan line 572) asks every live worker "do you already have this id?" before each create. That is safe but costly: with 2,000 workers, each create sends 2,000 calls, and during a busy cut that can reach about 100,000 calls a second. The smaller way: walk the same worker order the first gateway walked (the order comes from the sandbox id), asking one at a time, then ask 8 more past the stop point in case the two gateways see slightly different workers. If they differ by more than that, a second copy can appear; it is removed when the link comes back, because the first registered copy wins.

Stakes: the approved way can flood the data plane during a cut; the smaller way can leave a rare second copy for the length of the cut.

Recommendation: A, because it keeps the same answer in the normal case at about 10 calls per create instead of 2,000, and the rare leftover copy already has a cleanup path.

Completeness: A=8/10, B=10/10 (counting only second-copy protection; B costs about 2,000 calls per create).

Pros / cons:
A) ✅ About 10 calls per create instead of 2,000. ✅ Same result when gateways see the same workers. ❌ A big view difference can leave a second copy until registration.
B) ✅ No second copy for any worker the gateway can see. ✅ Already approved; nothing new to build. ❌ About 2,000 calls per create at 2,000 workers.

Net: A.
Header: Look-up size
Options:
A) Walk the order + 8 (recommended)
Check the gossip id map, walk the sandbox id's worker order one at a time up to the first worker that would accept, then ask the next 8 in parallel. Three tests. Effort human S / CC S, risk low. ✅ About 10 calls per create. ✅ Same result in the normal case. ❌ A large view difference can leave a second copy until registration.
B) Ask every live worker
Keep the approved CEO-D7 step: ask every live worker in parallel before each create. Zero new work (effort S), risk medium at scale. ✅ No second copy for any worker it sees. ✅ Nothing new to build. ❌ About 2,000 calls per create at 2,000 workers.

State: approved
Actual answer: A, "Walk the order + 8 (recommended)" (D25 answer, 2026-12-19)
Accepted scope: Phase 3 item 6, "Which worker": gossip id map first; then walk the sandbox id's rendezvous order one worker at a time up to the first worker that would accept; then ask the next 8 in parallel. A second copy from a larger view difference is stopped at registration with one audit event. Three tests added to the Phase 3 list. The data-flow map line updated. Replaces CEO-D7's "ask every live worker" step only; the rest of CEO-D7 stands.
History: CEO-D7 approved "asks every live worker, in parallel" (plan lines 571-573). Reopened by the engineering review for cost at scale (13.1 finding 2).

### ER6: Twelve engineering defaults, asked as one list
Finding: the remaining CEO items (report bullets 2, 4-6, 9-11, 13 and 15-18; bullet 12 is carried below) plus 13.1 findings 3-5, INFORMATIONAL, confidence 7-9/10, reviewer: Claude (CEO and engineering reviews).
Why one question: the user asked for few review questions, with safe defaults picked and only approvals asked. Each item keeps its own row and value below; the answer can approve all, go one by one, or name exceptions.
Plan baseline: each item is pending in 12.4 or 12.5 with what it must prove; none has an approved value. Carried without a question (required proof of the approved register op, CEO-D7): the register op is one decision function with a table test per branch, next to its replay test.
Runtime evidence: caddy-l4 has `matching_timeout` and `remote_ip`, no per-source cap (13.1 search); `SB_DEAD_OWNER_GRACE` 30 s (`internal/config/config.go:2898`); the deny list refuses at once (`internal/cluster/internal_server.go:186`); Ed25519 in use (`pkg/secrets/server_keys.go:19`); no yamux in go.mod (`go.mod:137`, `:143`); v4 envelope binding (`pkg/secrets/envelope.go:21-23`).
Comparison grid:

| # | Item | Current | A (approve all) | B (one by one) | C (leave pending) |
|---|---|---|---|---|---|
| 1 | T3 router flood | pending | caddy-l4 `matching_timeout` 5 s; nftables on router hosts: new link connections per source IP 200/s, burst 2,000 [estimated: 2,000 nodes x 3 endpoints redialing over 30 s]; open connections per source at most 3 x the cell's node limit; optional per-cell source allow-list (`remote_ip`). Lab: one source's flood leaves other cells linked | asked alone | pending |
| 2 | Reconnect storm | pending | redial with full jitter, 1 s base, 60 s cap; after a cell-wide drop the first redial is spread over 0-30 s; journal rows register 100 per op. Lab: 50 workers + 2 gateways reconnect at once, no error, no duplicate | asked alone | pending |
| 3 | Bad endpoints or trust file | pending | check before use (parses, endpoints not empty, bundle chains to the customer root); on failure keep the last good file, count, alert (R2) | asked alone | pending |
| 4 | Peer authorizer on link loss | pending | an admitted peer stays authorized 30 s after its link drops; the deny list still refuses at once. Tests: one flap fails no forwarded call; a deleted peer is refused inside the 30 s | asked alone | pending |
| 5 | Deleted during a cut | pending | the worker's journal keeps a tombstone; the register op records the id as deleted, never running, never recreated; one audit event | asked alone | pending |
| 6 | Sign-in proposals | pending | expire after 72 h [estimated]; an expired one cannot be approved | asked alone | pending |
| 7 | Enrollment token | pending | the console issues a new one-time token; one live token per data plane; a new one revokes the old; one action-log event | asked alone | pending |
| 8 | Time-based tests | pending | one injected clock for grant life, leases, brake window and ticket expiry; fake-clock tests on every PR; lab cuts of 1 and 10 min nightly; the 1 h cut and a 24 h grant before each release | asked alone | pending |
| 9 | Where approvals happen | pending | a new `aerolvm` command next to `cmd/aerolvm/jointokens.go` shows each sign-in proposal field by field and approves it; the preflight prints PASS and FAIL as words, not only colors | asked alone | pending |
| 10 | Open values | pending | spike pass rule: either end must open streams; default hashicorp/yamux (new dependency), HTTP/2 only if the cell can act as the HTTP/2 client on the node's connection; Ed25519 signatures; cut-off budget off until granted (D11); grant life 24 h; action-log outbox cap 10,000 events [estimated about 3 MiB]; remote `SB_IDENTITY_MAX_STALE` 6 h [estimated], and at least the grant life when a grant exists | asked alone | pending |
| 11 | Grants before a take-home | pending | the fleet manager shortens grants to 15 min one grant life ahead, so the fence waits at most 15 min unless a gateway is cut off then | asked alone | pending |
| 12 | Sealed binding test (O6) | missing | a v4 envelope sealed for sandbox A does not open with sandbox B's binding; runs before and after the 4a ring split | asked alone | pending |
| - | Effort and risk | none | human L / CC M across the 12, risk low | same work, 12 more questions | zero work now (effort S); 12 open items stay |
| - | ER1 to ER5 | approved | unchanged | unchanged | unchanged |

Question D26:
D26 — ER6: Approve these 12 engineering defaults as one list?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: These are the open items left after the five real choices. Each has one safe value I would pick, and you asked for few questions. Approving the list writes each value and its test into the plan.
1. T3 flood at the link router: 5 s handshake limit; per source address, 200 new connections a second (burst 2,000) and at most 3 x the cell's node limit open at once, sized so a customer's nodes behind one NAT address still fit; optional allow-list per cell; a lab test that one flood leaves other cells linked.
2. Reconnect storm: random spread on redial (1 s to 60 s, first try within 30 s); register cut-off sandboxes 100 at a time; lab test with 50 workers and 2 gateways.
3. A bad endpoints or trust file: keep the last good one, count it, alert.
4. Link loss: a known peer stays allowed 30 s after its link drops; a deleted peer is still refused at once.
5. A sandbox deleted during a cut stays deleted: never registered as running, never recreated.
6. Unapproved sign-in proposals expire after 72 hours.
7. A lost enrollment token: the console issues a new one and revokes the old.
8. Time tests: one fake clock; fast tests on every PR; 1 and 10 minute cuts nightly; the 1 hour cut and 24 hour grant before each release.
9. Approvals happen in a new `aerolvm` command that shows the change field by field; the preflight prints PASS and FAIL as words.
10. Open values: the spike keeps the multiplexer only if either end can open streams (yamux by default, a new dependency); Ed25519 signatures; no cut-off budget until granted; 24 hour grants; action log keeps 10,000 events; in remote mode tokens keep working 6 hours into a cut (at least the grant life).
11. Before a planned take-home, grants drop to 15 minutes, so the fence waits 15 minutes at most.
12. A test that a sealed secret for sandbox A cannot open as sandbox B.

Stakes: without values, these stay open and each build PR would have to decide them alone.

Recommendation: A, because each value is the safe default with its own test, and you can still name any item under Other to change it.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ Closes 12 open items in one step, each with a test. ✅ You can still name exceptions. ❌ Twelve values approved together, without a separate look at each.
B) ✅ A separate look at each value. ✅ Same work in the end. ❌ Twelve more questions.
C) ✅ No new commitment now. ✅ Values can wait for the build PRs. ❌ Each PR decides alone, and the report keeps 12 open items.

Net: A.
Header: Defaults
Options:
A) Approve all 12 (recommended)
Write each value and its test into the plan as listed. Effort human L / CC M across the 12, risk low. ✅ Closes 12 items, each with a test. ✅ Name exceptions under Other. ❌ Approved together, not one by one.
B) One by one
Ask a separate question for each of the 12, in the order listed. Same work in the end. ✅ A separate look at each. ✅ Same result if you agree. ❌ Twelve more questions.
C) Leave pending
Change nothing; the 12 stay open items in the report for the build PRs. Zero work now (effort S), risk medium. ✅ No new commitment. ✅ Can wait. ❌ Each PR decides alone.

State: approved
Actual answer: A, "Approve all 12 (recommended)" (D26 answer, 2026-12-19)
Accepted scope: the 12 values and tests in the grid, written as the "Engineering defaults (ER6, D26)" table in Section 6 with the phase each lands in; Phase 1 item 1 names the spike's pass rule; Phase 3 item 4 names the 6 h remote default; notes at the top of 12.4 and 12.5 point here; five failure-mode rows in 12.5 updated. Carried: the register op as one decision function with table tests.
History: none

### ER7: Which nodes hold the link to the cell (design-twice)
Finding: Section 1 (Architecture) design-twice, INFORMATIONAL, confidence 7/10, plan Phase 1 items 1-4 (lines 431-460), reviewer: Claude (engineering review).
Plan baseline: Phase 1 item 1: "The node dials each control endpoint over TLS with its node certificate, then opens a multiplexed session"; item 2: `PeerDialMember` opens "a stream on that node's session"; item 3: "Node-to-orchestrator calls ride the same session"; item 4: membership from links. Approved as part of the plan (CEO-D10 document approval). D4 (every connection starts in the customer's network, one port, 443) stays in every option. ER6 items 1-2 (D26) stay as approved.
Runtime evidence: gateways already reach workers inside the data plane for every forwarded call (`pkg/api/clusterroute/forward.go:49-51`, the one owner-forward path); `PeerDialMember` is the one dial seam for peers (`internal/cluster/agent.go:480`, `client.go:550`); the existing node-pinned mTLS runs inside whatever connection carries it (plan Phase 1 item 2).
Second shape (sketch):

```go
// Gateway side: the only WAN link.
type LinkRelay interface {
    // Serve carries a worker's stream to the cell over this gateway's session.
    Serve(ctx context.Context, worker NodeID, stream net.Conn) error // not implemented
}
// Cell side: PeerDialMember for a worker opens a stream on any linked
// gateway's session; the gateway dials the worker on the LAN.
func dialViaGateway(ctx context.Context, worker Member) (net.Conn, error) // not implemented
```

Comparison grid:

| Commitment | Source or approval | Current | A | B |
|---|---|---|---|---|
| Who opens WAN link sessions | plan Phase 1 item 1 (CEO-D10) | every node, to each control endpoint | gateways only | every node (unchanged) |
| How the cell reaches a worker | Phase 1 item 2 | a stream on the worker's own session | a stream on a linked gateway's session; the gateway dials the worker in the data plane, as forwarding does today; node-pinned mTLS runs end to end inside | unchanged |
| How a worker reaches the cell | Phase 1 item 3 | its own session | through a gateway (workers dial the gateway Service in the data plane) | unchanged |
| WAN sessions per data plane | none | about 6,000 at 2,000 workers x 3 endpoints [estimated] | gateways x 3, about 9 with 3 gateways [estimated] | about 6,000 |
| Workers need a route to Aerol | D4 | yes | no: only gateways leave the network | yes |
| D4, ER6 items 1-2 | approved (D4, D26) | as approved | unchanged values; far fewer sessions to limit | unchanged |
| Gateway load | none | API traffic | plus control traffic for its workers (capacity pushes: 2,000 workers x 3 orchestrator nodes every 5 s = 1,200 a second, about 400 per gateway with 3 gateways [estimated]) | unchanged |
| A gateway restart | none | its API calls move to other gateways | also: its workers re-home to another gateway in seconds, inside the proposed 120 s remote grace (Phase 3 item 3) | unchanged |
| Membership from links (Phase 1 item 4) | approved | a worker is linked when its own session is alive | a worker is linked while its capacity pushes arrive through any linked gateway | unchanged |
| New tests | follows the pick | Phase 1 list | a worker with no route to Aerol links through a gateway; a gateway restart re-homes its workers with no failed rollout step; a gateway cannot pose as a worker (mTLS end to end) | Phase 1 list |
| Effort and risk | none | none | human L / CC M (link code on gateways only, plus the relay), risk medium | human L / CC M, risk medium |
| Other rows | ER1-ER6 approved | approved | unchanged | unchanged |

Depth: A hides the WAN (redial, backoff, SNI, flood limits) behind one module on gateways and leaves workers with a data-plane dial they already have; B puts that behavior on every node.

Question D27:
D27 — ER7: Should only gateways hold the link to Aerol, with workers reaching the cell through them?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: Today the plan has every node, workers included, dial Aerol's cell on port 443 (Phase 1 item 1). With 2,000 workers and 3 orchestrator nodes, that is about 6,000 internet connections per customer, and every worker needs a route out to Aerol. The other way: only gateways dial Aerol. When the cell needs a worker, it sends the call through a gateway, which reaches the worker inside the customer's network, as gateways already do for every forwarded call today. The worker's own certificate check still runs end to end, so a gateway cannot pretend to be a worker. Then a customer opens the internet route only for its few gateways.

Stakes: this decides how many connections cross the internet and which machines need a route to Aerol; it is easy to change before Phase 1 is built, hard after.

Recommendation: A, because it cuts internet links from thousands to about nine per customer, lets workers stay off the internet, and puts all link code in one place.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ About 9 internet links instead of about 6,000; reconnect storms and floods shrink with it. ✅ Workers need no route to Aerol, which helps the customer's security review. ❌ Gateways carry control traffic, and a gateway restart briefly re-homes its workers.
B) ✅ Already in the approved plan; no redesign. ✅ No extra hop for control calls. ❌ Every worker needs a route to Aerol, and the link endpoint must handle thousands of connections per customer.

Net: A.
Header: Link shape
Options:
A) Gateways relay (recommended)
Only gateways dial Aerol; the cell reaches a worker through any linked gateway, and workers reach the cell the same way. mTLS stays end to end. Three new tests. Effort human L / CC M, risk medium. ✅ About 9 internet links per customer. ✅ Workers stay off the internet. ❌ Gateways carry control traffic.
B) Every node dials
Keep Phase 1 as written: each node dials each control endpoint. Effort human L / CC M, risk medium. ✅ Already approved. ✅ No extra hop. ❌ Every worker needs a route to Aerol; thousands of links per customer.

State: approved
Actual answer: A, "Gateways relay (recommended)" (D27 answer, 2026-12-19)
Accepted scope: Phase 1 items 1-4: only gateways dial the cell; the cell reaches a worker through any linked gateway's session; workers reach the cell through a gateway; mTLS end to end; a worker is linked while its pushes arrive through any gateway; three new tests. 5.3 link row, the 5.1 picture's link label and the preflight's egress check say gateways only. ER6 values unchanged.
History: none

### ER8: Three red-flag fixes from the architecture screen
Finding: Section 1 (Architecture) red-flag screen, INFORMATIONAL, confidence 8/10, reviewer: Claude (engineering review).
Why one question: the same batching the user approved for ER6 (D26). The three fixes are independent; the answer can approve all, go one by one, or name exceptions.
Plan baseline:
1. Hand-synced list (flag 8). Three lists of the same admin and peer routes, each with its own route test: the node's route wall, 4d (plan line 714, "a node accepts an orchestrator principal only on an allow-list of routes"); the action-log call list, 4g (line 743, "Calls covered: rollout steps, drain, cordon, evacuate, ..."; test at line 779); the fleet-ticket route list, Phase 5 item 6 (line 901, "A cell takes a fleet ticket only on a fixed list of routes"; test at line 916). A new route added to one list and not the others passes its own test.
2. Two ways to do one task (flag 6). Phase 1 item 6 (line 467-469): remote nodes push capacity; "Keep the pull for flat clusters". Two feeds into the capacity lease.
3. Information leakage (flag 2). ER1's placement record (Phase 3 item 6, line 611) is made by the gateway, carried in the create, a gossip broadcast and a worker's answer, checked by every gateway and read by the register op: five places that could each encode or check it their own way.
Runtime evidence: remote capacity already has one write point, `capacityLeaseCache.setReported` (`internal/cluster/capacity_lease.go:348`); the lease rules live in that file (`:15-40`).
Comparison grid:

| # | Item | Current | A (approve all) | B (one by one) | C (leave as is) |
|---|---|---|---|---|---|
| 1 | Route lists | three lists, three tests | one route table in code: one row per admin or peer route, with who may call it (customer admin, fleet ticket, orchestrator peer on a node), whether it writes an action-log event, and whether it is a sandbox data route. The 4d wall, the 4g event check and the ticket check all read it. One test walks every mux and fails on a route with no row. The plan keeps one list and the three places point to it | asked alone | unchanged |
| 2 | Capacity feeds | push for remote, pull for flat | both feeds write through `setReported`; lease rules stay only in `capacity_lease.go`; the mode picks the feed at boot in one place; one table test runs the lease rules over both feeds | asked alone | unchanged |
| 3 | Placement record | carried and checked in five places | one package owns the record type, `Sign` and `Verify`; the create, gossip and worker answer carry its bytes unchanged; the register op calls `Verify` too. One test: a record that `Verify` accepts in one place is accepted in all, and a changed byte is refused in all | asked alone | unchanged |
| - | Effort and risk | none | human M / CC S, risk low (fewer moving parts) | same work, three more questions | zero work now (effort S), risk medium |
| - | ER1-ER7 | approved | unchanged | unchanged | unchanged |

Question D28:
D28 — ER8: Approve three fixes that keep one copy of each rule?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: The plan writes the same thing in more than one place three times. A future change that edits one copy and not the others would pass its own test and break the rule.
1. The list of admin routes appears three times: which routes the cell may call on a node, which routes write to the customer's action log, and which routes accept Aerol's fleet ticket. Fix: one table in code with all three facts per route, and one test that fails if any route has no row.
2. Capacity arrives two ways: pushed from remote nodes, pulled in normal clusters. Fix: both write through the one function that already stores it, so the lease rules exist once.
3. The signed placement record from ER1 is handled in five places. Fix: one package makes and checks it; everyone else passes its bytes along.

Stakes: without these, a route added in one list but not another could let Aerol's ticket reach a route it should not, or skip the customer's action log.

Recommendation: A, because each fix removes a copy rather than adding code, and each comes with one test that fails when the copies drift.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ One copy of each rule, so a new route cannot miss the log or the ticket check. ✅ Smaller code and fewer tests than three separate lists. ❌ Three fixes approved together, without a separate look at each.
B) ✅ A separate look at each fix. ✅ Same result if you agree with all three. ❌ Three more questions.
C) ✅ No change to the plan. ✅ Each list stays next to its own feature. ❌ Copies can drift, and a drift in the route lists is a security gap.

Net: A.
Header: One copy
Options:
A) Approve all 3 (recommended)
One route table with one test; both capacity feeds through setReported; one package for the placement record. Effort human M / CC S, risk low. ✅ One copy of each rule. ✅ Name exceptions under Other. ❌ Approved together.
B) One by one
Ask a separate question for each of the three, in the order listed. Same work in the end. ✅ A separate look at each. ✅ Same result if you agree. ❌ Three more questions.
C) Leave as is
Keep the three route lists, two capacity paths and five record handlers as written. Zero work now (effort S), risk medium. ✅ No plan change. ✅ Lists stay next to features. ❌ Copies can drift.

State: approved
Actual answer: A, "Approve all 3 (recommended)" (D28 answer, 2026-12-19)
Accepted scope: 4d gains the one route table and its single test; 4g and Phase 5 item 6 point their route tests to it; Phase 1 item 6 routes both capacity feeds through `setReported` with one table test; Phase 3 item 6 gives the placement record one owning package with `Sign` and `Verify`.
History: none

### ER9: One signing helper, with a kind tag in every signature
Finding: Section 2 (Code quality), shared code and an error gap, INFORMATIONAL, confidence 7/10, reviewer: Claude (engineering review).
Plan baseline: one customer data-ring key signs four kinds of object: key-set entries (4b, plan line 705, "carries a signature by the customer-held data-ring key that 4i uses"), token records (4i, line 864), sign-in approvals (4i, line 870) and the take-home abort (ER4, line 1105, "an abort signed with the customer's 4i key"). The gateway's 4b signer signs sandbox tokens and now placement records (ER1). Fleet tickets are signed in KMS and checked on the cell (ER2). The plan never says a signature names what kind of object it covers, so a valid signature on one kind could be offered as another if a parser is lenient. ER8 (D28) already gives the placement record one owning package with `Sign` and `Verify`.
Runtime evidence: two first-party signers exist with their own wire formats: `rootswap.Sign` / `VerifyFor` (`internal/rootswap/rootswap.go:165-215`, a manifest plus a base64 signature file, checked against a key list) and the sandbox token (`pkg/sandboxtoken/sandboxtoken.go:368`, `:411`, `kid.payload.sig`). AWS KMS signs Ed25519 (`ECC_NIST_EDWARDS25519`, `ED25519_SHA_512` with `MessageType: RAW`; https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html).
Shared-code accounting (A): helper `Sign(s crypto.Signer, kind string, payload []byte)` and `Verify(keys KeySet, kind string, signed []byte)` in the package ER8 already makes; the signed bytes start with a fixed version and the kind. Proposed callers (assumptions, not code yet): 4b key-set entries, 4i token records, 4i sign-in approvals, ER4 abort, ER1 placement records, ER2 ticket checks on the cell. Existing callers `rootswap` and `sandboxtoken` stay as they are: their wire formats are fixed contracts and moving them gains nothing. `crypto.Signer` covers a sealed in-memory key, KMS and Vault. Estimated: implementation lines removed 0, added about 120 instead of about 210 for six copies, saved about 90; with tests, one shared contract test (about 80) instead of six near-copies (about 240), total saved about 250 [estimated]. Blast radius: a bug in `Verify` reaches every kind, so its contract test covers wrong kind, wrong key, a changed byte, empty and truncated input.
Comparison grid:

| Commitment | Source or approval | Current | A | B | C |
|---|---|---|---|---|---|
| Kind named in every signature | pending (ER9) | not stated | yes, in the shared helper | yes, each kind adds its own | no |
| Code for six signed kinds | pending (ER9) | not stated | one helper in the ER8 package | six separate sign and verify paths | six separate paths |
| ER8 placement-record package | approved (D28) | one package for the record | the same package, now for all six kinds | unchanged | unchanged |
| `rootswap`, `sandboxtoken` | existing code | unchanged | unchanged | unchanged | unchanged |
| KMS ticket algorithm | approved Ed25519 (ER6 item 10, D26), KMS key (ER2, D21) | Ed25519 | `ED25519_SHA_512`, `MessageType: RAW` (pure Ed25519, what Go's `ed25519.Verify` checks) | same | same |
| Tests | follows the pick | per-kind tests | one shared contract test (wrong kind, wrong key, changed byte, empty, truncated) plus one row per kind | a cross-kind refusal test per kind | per-kind tests only |
| Effort and risk | none | none | human M / CC S, risk low | human M / CC M, risk low | zero new work (effort S), risk medium |

Question D29:
D29 — ER9: Should every signature name what it signs, through one shared helper?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: The customer's key signs four different things: key lists, API tokens, sign-in changes and the take-home abort. The gateway key signs sandbox tokens and the new placement records. The plan never says a signature says which kind of thing it covers. If one does not, a signature made for one thing could, with a careless check, be accepted for another. The fix is to put the kind name inside what gets signed and check it on the way in. Doing that in one small shared helper, in the package ER8 already creates, means it cannot be forgotten in one place. The two signers the code has today keep their own formats.

Stakes: a signature accepted for the wrong kind would let one approved object stand in for another, for example a token record taken as a key-list entry.

Recommendation: A, because the kind check then lives in one place with one test, and it is also less code than six separate copies.

Completeness: A=10/10, B=8/10, C=5/10.

Pros / cons:
A) ✅ The kind check cannot be left out of one signed kind. ✅ About 250 fewer lines than six copies, counting tests [estimated]. ❌ A bug in the helper reaches every signed kind, so its own test must be thorough.
B) ✅ Each kind's code stays next to its feature. ✅ Each kind still checks its name. ❌ Six copies, and a new kind can forget the check.
C) ✅ No change to the plan. ✅ No shared code to own. ❌ Nothing stops a signature for one kind from being accepted as another.

Net: A.
Header: Signing
Options:
A) One helper + kind (recommended)
One `Sign` and `Verify` in the ER8 package; every signature covers a version and the kind name; six kinds use it; rootswap and sandbox tokens unchanged. One contract test. Effort human M / CC S, risk low. ✅ Check in one place. ✅ Less code. ❌ Helper bug reaches all kinds.
B) Kind in each copy
Each signed kind adds the kind name itself and has its own cross-kind test; no shared helper. Effort human M / CC M, risk low. ✅ Code stays by its feature. ✅ Names checked. ❌ Six copies can drift.
C) As written
No kind name, no helper. Zero new work (effort S), risk medium. ✅ No plan change. ✅ Nothing shared. ❌ A signature can be taken for another kind.

State: approved
Actual answer: A, "One helper + kind (recommended)" (D29 answer, 2026-12-19)
Accepted scope: 4b gains "One signing helper": `Sign` and `Verify` with a version and kind name in the signed bytes, in the ER8 package, used by six kinds; `rootswap` and sandbox tokens unchanged; one contract test plus a row per kind. Phase 3 item 6 points to it. Correction applied in every option: KMS tickets use `ED25519_SHA_512` with `MessageType: RAW` (Phase 5 item 6, ER6 item 10).
History: none

### ER10: A reference model test for the cut-off flow
Finding: Section 3 (Tests), stateful-system check, INFORMATIONAL, confidence 7/10, reviewer: Claude (engineering review).
Plan baseline: the cut-off flow (Phase 3 items 1 and 6: brake, budget shares, cut-off creates, the journal, the register op) is tested by per-branch table tests, the register op's table test per branch (ER6, carried), "both apply orders", and lab cuts of 1 min, 10 min and 1 h (ER6 item 8, D26). Approved behavior it must keep: one copy per id and a placed row wins (CEO-D7, ER5); shares never exceed the grant (CEO-D7); nothing orphaned or moved while the brake holds except a manual release (D8, ER3); deleted in a cut stays deleted (ER6 item 5); one audit event per registration outcome; no call routed on an unsigned claim (ER1). The plan does not say how these hold when events interleave.
Runtime evidence: none yet; the injected clock is approved (ER6 item 8), so virtual-time runs need no new seam.
Comparison grid:

| Commitment | Source or approval | Current | A | B |
|---|---|---|---|---|
| Invariants written down | follows approved rows above | spread across Phase 3 | the six invariants listed once next to the register op | unchanged |
| Reference model | pending (ER10) | none | a small model of ids, shares, journal and placed rows (a few hundred lines, test-only), checked against the real code after every step | none |
| Interleavings on the injected clock | pending (ER10) | lab cuts, both apply orders | (a) two gateways create one id while the grant expires; (b) a client cancels and retries through another gateway while the link returns mid-registration; (c) steady cut-off creates while the journal drains 100 rows per op, and the journal still empties; (d) a worker restart mid-journal and a leader change mid-registration | unchanged |
| Failing traces | pending (ER10) | none | shrunk to the shortest run and kept as permanent table rows | none |
| Approved tests | approved (CEO-D7, ER1, ER5, ER6) | as approved | unchanged | unchanged |
| Effort and risk | none | none | human M / CC S, risk low | zero new work (effort S), risk medium |

Question D30:
D30 — ER10: Add a model-based test for the cut-off flow?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: During a cut, many things can happen in any order: two gateways try the same create, the grant runs out, a client gives up and retries, the link comes back halfway through registration, a worker restarts. The plan tests each piece and runs timed lab cuts, but nothing checks the rules when these happen in odd orders. The extra test keeps a tiny, simple copy of the rules (a "model") and runs thousands of random orders on the fake clock, checking after every step that the real code agrees with the model: one copy per sandbox, no budget overspend, nothing moved while the brake holds, deleted stays deleted. Any failure is shrunk to its shortest form and kept as a permanent test.

Stakes: order bugs in this flow lose or duplicate customer sandboxes and are very hard to find in a lab.

Recommendation: A, because the cut-off flow is the most order-sensitive part of the plan, and the fake clock it needs is already approved.

Completeness: A=10/10, B=7/10.

Pros / cons:
A) ✅ Finds order bugs that per-branch tests and lab cuts miss. ✅ Each bug found stays as a short permanent test. ❌ A test-only model to keep in step with the real rules.
B) ✅ No new test code to own. ✅ The approved tests still cover each branch. ❌ Bugs that need an odd order of events can reach customers.

Net: A.
Header: Model test
Options:
A) Add model test (recommended)
Write the six rules once; a small test-only model; random orders on the injected clock covering the four cases; failures kept as table rows. Effort human M / CC S, risk low. ✅ Finds order bugs. ✅ Keeps them as tests. ❌ A model to maintain.
B) Approved tests only
Keep per-branch table tests and the lab cuts as approved. Zero new work (effort S), risk medium. ✅ Nothing new to own. ✅ Each branch still tested. ❌ Order bugs can slip through.

State: approved
Actual answer: A, "Add model test (recommended)" (D30 answer, 2026-12-19)
Accepted scope: Phase 3 gains a "Model test" paragraph after its test list: the six rules written once next to the register op, a test-only model on the injected clock, random orders covering the four cases, failing runs shrunk and kept as table rows. No production seam beyond the approved injected clock.
History: none

### ER11: Limit where the gateway relay can dial
Finding: Outside voice (Claude subagent, native fallback) finding 1, High; checked by the parent reviewer: confirmed. INFORMATIONAL in this review's scale, confidence 8/10, plan Phase 1 item 2 (line 441-447).
Plan baseline: ER7 (D27) approved "the cell reaches a worker through any linked gateway's session; that gateway dials the worker inside the data plane". The plan does not say who picks the address and port. If the cell sends an address, a customer gateway would open raw TCP to any host in the customer's network (cloud metadata, databases, the Kubernetes API); the worker's mTLS protects only workers. 5.4 says Aerol cannot reach the customer's data; the threat table has no row for this.
Runtime evidence: the internal mTLS port is 7002 (plan Section 3 ports, line 70); gateways already see workers in data-plane gossip (Phase 3 item 2, the witness, line 547).
Comparison grid:

| Commitment | Source or approval | Current | A | B | C | D |
|---|---|---|---|---|---|---|
| What the cell sends to open a relay stream | pending (ER11) | not stated | a node id only | unchanged | unchanged until checked | unchanged; row stays open |
| How the gateway finds the target | pending (ER11) | not stated | from its own data-plane gossip: a worker it sees alive, its internal address, port 7002 only | not stated | not stated | not stated |
| What the gateway refuses | pending (ER11) | nothing stated | an unknown id, a non-worker role, a dead worker, any other port or any raw address; counted, alerted (R2) | nothing | nothing | nothing |
| Threat table | pending (ER11) | no row | new row T9: "Aerol uses the relay to reach other hosts in the customer network": Yes (ER11) | no row | no row | no row |
| ER7 (D27) | approved | gateways relay | unchanged | unchanged | unchanged | unchanged |
| Tests | follows the pick | none | a relay request for a raw address, another port, a gateway id, an unknown id and a dead worker is refused; a request for a live worker works | none | none | none |
| Effort and risk | none | none | human S / CC S, risk low | zero new work (effort S), risk high | zero now (effort S), risk medium; a check first | zero now (effort S), risk high |

Question D31:
D31 — ER11: Should the gateway relay only dial live workers it finds itself, on the internal port?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: With the relay you approved (D27), Aerol's cell asks a customer gateway to open a connection to a worker. The plan never says who chooses the address. If the cell could name any address, a break-in at Aerol could make the customer's gateway connect to anything in the customer's network: databases, the cloud metadata service, the Kubernetes API. The fix: the cell may send only a worker's id. The gateway looks that id up in its own list of live workers and connects only to that worker's internal port. Anything else is refused and counted.

Stakes: without it, the relay is a door from Aerol into the customer's network, which breaks the main BYOC promise.

Recommendation: A, because it closes that door with a small check on the gateway and keeps the relay you approved.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ Aerol can reach only live workers on their internal port, nothing else. ✅ Small check, one test, no change to the relay design. ❌ A worker the gateway has not seen yet in gossip cannot be reached until it has.
B) ✅ No change to the plan text. ✅ Nothing extra in the relay. ❌ The relay may reach any host in the customer's network.
C) ✅ Lets someone check the gateway code path first. ✅ No commitment yet. ❌ The gap stays open while it is checked.
D) ✅ Keeps this review short. ✅ The build PR can decide. ❌ A security gap is left to whoever builds the relay.

Net: A.
Header: Relay limit
Options:
A) Apply this change (recommended)
The cell sends only a node id; the gateway dials only a live worker from its own gossip, on port 7002; anything else is refused, counted and alerted; threat row T9; one test. Effort human S / CC S, risk low. ✅ No door into the network. ✅ Small. ❌ Unseen workers wait for gossip.
B) Keep current value
Leave Phase 1 item 2 as written, with no stated limit. Zero new work (effort S), risk high. ✅ No plan change. ✅ Simpler relay. ❌ Relay may reach any host.
C) Investigate before choosing
Check how the relay would be built before deciding. Zero work now (effort S), risk medium. ✅ Facts first. ✅ No commitment. ❌ Gap stays open meanwhile.
D) Defer this proposed change only
Leave this row open for the build PR. Zero work now (effort S), risk high. ✅ Shorter review. ✅ Build PR decides. ❌ Security gap handed on.

State: approved
Actual answer: A, "Apply this change (recommended)" (D31 answer, 2026-12-19)
Accepted scope: Phase 1 item 2 gains "Relay limit": node id only from the cell; the gateway dials only a live worker from its own gossip on port 7002; refusals counted and alerted. Phase 1 tests gain the refusal test. Threat row T9 added.
History: none

### ER12: How workers join and reach the cell through the relay
Finding: Outside voice (Claude subagent, native fallback) findings 2, 3 and 6, High and Medium; checked by the parent reviewer: confirmed. INFORMATIONAL in this review's scale, confidence 8/10, plan Phase 1 items 3-5 (lines 449-475).
Plan baseline: ER7 (D27) made workers reach the cell through gateways and counted a worker "linked while its capacity pushes arrive through any linked gateway". Three gaps follow. (1) The cell's internal listener refuses a peer it does not already see alive, so a new worker, or one whose lease ran out in a long cut, can never send the first push that would make it alive. (2) Phase 1 item 5 still says admission "waits for the joiner's first link", and workers hold no link. (3) Phase 1 item 3 does not say how a gateway knows which orchestrator node a worker's stream is for (with mTLS end to end it cannot read the request), or how a worker learns the orchestrator list and the leader.
Runtime evidence: the authorizer is `m, ok := gn.lookupMember(nodeID); return ok && m.Alive` (`internal/cluster/client.go:411-413`), and a refused peer gets `http.Error(w, PeerNotInMembershipMessage, http.StatusForbidden)` (`internal/cluster/internal_server.go:204-207`); `controlPlaneMembers` reads the gossip member index (`internal/cluster/agent.go:2056-2061`); gateways already report the workers their gossip sees alive (the witness, Phase 3 item 2, line 547).
Comparison grid:

| Commitment | Source or approval | Current | A | B | C | D |
|---|---|---|---|---|---|---|
| When the cell counts a worker as linked | ER7 (D27) | while its pushes arrive | while any linked gateway reports it alive in data-plane gossip, using the witness report (Phase 3 item 2), which then carries node id, role and internal address | unchanged | unchanged until checked | unchanged; row stays open |
| Authorizer on the cell | Phase 1 item 4 | gossip alive or link alive | gossip alive, link alive, or reported alive by a linked gateway; the worker's certificate (role SAN, deny list) is still checked on every stream | unchanged | unchanged | unchanged |
| Worker admission (Phase 1 item 5) | approved text, stale after ER7 | the first link | for workers: the first gateway report of the worker, then its first stream with a valid certificate; gateways: the first link, as written | unchanged | unchanged | unchanged |
| Routing a worker's stream | Phase 1 item 3 | not stated | the stream starts with one routing line before TLS, naming the orchestrator node id or "leader"; the gateway sends it on that node's session | not stated | not stated | not stated |
| How a worker finds the orchestrators | Phase 1 item 4 | linked orchestrator nodes (workers hold no link) | a gateway endpoint serves the cell's member list and the current leader from the link hello; it replaces the gossip index in `controlPlaneMembers` on remote workers; create-path call-out (CLAUDE.md) | not stated | not stated | not stated |
| ER7, ER11 | approved (D27, D31) | as approved | unchanged | unchanged | unchanged | unchanged |
| Tests | follows the pick | none | a new worker joins and gets its first placement; a worker whose lease ran out in a long cut comes back; a worker's write reaches the leader through any gateway; a leader change while a stream is open | none | none | none |
| Effort and risk | none | none | human M / CC M, risk medium | zero new work (effort S), risk high | zero now (effort S), risk high | zero now (effort S), risk high |

Question D32:
D32 — ER12: Should gateways vouch for workers, and route their calls, so workers can join and reach the cell?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: After D27, workers talk to Aerol's cell only through gateways. The cell today accepts a call only from a node it already sees alive, so a new worker could never make its first call: it would be refused before anyone knew it was alive. The fix uses something the plan already has: gateways report which workers they see alive. The cell treats a worker that a gateway reports as alive as allowed, and still checks the worker's own certificate on every call. Two smaller holes close with it: the join step names the gateway report as the trigger for workers, and each worker call starts with one short line saying which orchestrator node it is for, so the gateway knows where to send it. Workers ask a gateway for the list of orchestrator nodes and the current leader.

Stakes: without it, no new worker can join a BYOC data plane, and a worker cut off for a long time can never come back.

Recommendation: A, because it reuses the gateway report the plan already has and keeps every certificate check.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ New and returning workers can join; nothing new to trust, since the worker's certificate is still checked. ✅ Reuses the gateway report from Phase 3 item 2. ❌ Adds a routing line and a member-list endpoint on gateways.
B) ✅ No change to the plan. ✅ No new gateway endpoint. ❌ Workers cannot join or come back.
C) ✅ Lets the Phase 1 spike try it first. ✅ No commitment yet. ❌ Phase 1 cannot finish until this is decided.
D) ✅ Keeps this review short. ✅ The Phase 1 PR can decide. ❌ The core join path is left open.

Net: A.
Header: Worker join
Options:
A) Apply this change (recommended)
Gateways' witness reports carry each live worker; the cell allows a reported worker and still checks its certificate; worker admission waits for that report; one routing line per worker stream; a gateway endpoint serves the orchestrator list and leader. Four tests. Effort human M / CC M, risk medium. ✅ Workers can join. ✅ Reuses the witness. ❌ More on gateways.
B) Keep current value
Leave Phase 1 items 3-5 as written. Zero new work (effort S), risk high. ✅ No plan change. ✅ No new endpoint. ❌ Workers cannot join.
C) Investigate before choosing
Try it in the Phase 1 spike first, then decide. Zero work now (effort S), risk high. ✅ Facts first. ✅ No commitment. ❌ Phase 1 blocked meanwhile.
D) Defer this proposed change only
Leave this row open for the Phase 1 PR. Zero work now (effort S), risk high. ✅ Shorter review. ✅ PR decides. ❌ Join path left open.

State: approved
Actual answer: A, "Apply this change (recommended)" (D32 answer, 2026-12-19)
Accepted scope: Phase 1 item 3 gains the routing line and the gateway endpoint for the orchestrator list and leader (create-path call-out); item 4 counts a worker linked while a linked gateway reports it alive, the authorizer accepts that and still checks the certificate; item 5 names the gateway report as the worker admission trigger; four tests added to the Phase 1 list. The witness report (Phase 3 item 2) carries node id, role and internal address.
History: none

### ER13: Five smaller fixes from the outside voice and Section 4
Finding: Outside voice (Claude subagent, native fallback) findings 4, 5, 7 and 9, plus Section 4's KMS quota finding; checked by the parent reviewer: confirmed, smaller than ER11-ER12. INFORMATIONAL, confidence 6-7/10. Outside finding 8 (trial cost) is already covered: Phase 6 item 6 makes a trial paid by raising the server count from 1 to 3 (plan lines 1017-1036), and the cost row is at line 1292.
Why one question: the same batching the user approved for ER6 (D26) and ER8 (D28); the answer can apply all, go one by one, or name exceptions under Other.
Plan baseline and evidence, per item:
1. Inner sessions (finding 4). With mTLS end to end (ER7), each orchestrator node still holds one inner TLS session per worker, about 6,000 at 2,000 workers [estimated]; an orchestrator restart re-handshakes all of its workers, and one TCP connection per gateway and orchestrator node can stall many workers' pushes on one loss burst at 40 ms. The spike (Phase 1 item 0) measures create latency only. The capacity lease TTL is at least 15 s (`internal/cluster/capacity_lease.go:15-40`).
2. Control before API (finding 5). Gateways carry the API edge, preview, SSH, the signer and now the control relay (ER7); nothing reserves room for control streams, so an API flood could delay pushes and witness reports and make workers look dead together.
3. Re-check after the spike (finding 7). ER1, ER5, ER7, ER10 and ER12 rest on a relay hop and a transport the spike has not measured yet.
4. Gateway compromise (finding 9). A broken-into gateway holds the signer (4b), the placement-record key (ER1), the relay (ER7) and the API edge; the threat table has no row for it.
5. KMS quota (Section 4). One KMS Sign per cell per fleet action; the ECC quota is 1,000 a second per region, shared and adjustable (https://docs.aws.amazon.com/general/latest/gr/kms.html).
Comparison grid:

| # | Item | Current | A (apply all) | B (keep) | C (one by one) | D (defer) |
|---|---|---|---|---|---|---|
| 1 | Inner sessions | not measured | the spike also measures inner TLS handshakes when an orchestrator node restarts behind 3 gateways, and push delay under 1 % loss at 40 ms; pass if pushes stay inside the lease TTL and no brake trips; inner sessions redial with the ER6 item 2 jitter; if the stall fails, use more than one TCP connection per gateway and orchestrator node | unchanged | asked alone | open |
| 2 | Control before API | not stated | relay streams use their own listener and a reserved stream budget; gateway overload sheds API calls (503) first, never relay streams; lab test: an API and preview flood on gateways leaves pushes and witness reports on time | unchanged | asked alone | open |
| 3 | Re-check gate | not stated | M1 exit adds: re-check ER1, ER5, ER7, ER10 and ER12 against the spike numbers before Phase 3 item 6 and Phase 4 builds start; a failed pass rule reopens them | unchanged | asked alone | open |
| 4 | Gateway compromise | no threat row | threat row T10: a broken-into gateway is a full data-plane compromise; the customer's admin puts its certificate on the deny list and rotates the signer; the BYOC docs page says so | unchanged | asked alone | open |
| 5 | KMS quota | not stated | the fleet manager paces KMS Sign calls under the region's ECC quota, retries throttled calls with backoff, and alerts on throttling; a region-wide action spreads over seconds | unchanged | asked alone | open |
| - | Effort and risk | none | human M / CC S, risk low | zero new work (effort S), risk medium | same work, five more questions | zero now (effort S), risk medium |
| - | ER1-ER12 | approved | unchanged | unchanged | unchanged | unchanged |

Question D33:
D33 — ER13: Apply five smaller fixes as one list?

Project: managed sandbox plane plan (PR #1900), engineering review.

ELI10: The outside reviewer and the performance check found five smaller gaps. Each has one safe fix.
1. The first week's test (the spike) also measures what happens when an Aerol node restarts and thousands of workers reconnect through the gateways, and whether a lossy network stalls worker reports for too long.
2. Gateways keep room for the relay: if a gateway is overloaded, it drops API calls first, never the control calls that keep workers counted alive.
3. After the spike, recheck the relay and cut-off designs against its numbers before building them; a failed check reopens them.
4. A new threat row says plainly that a broken-into gateway means the whole data plane is compromised, and how the customer cuts it off.
5. Aerol's fleet manager paces its KMS signing so a big action across many customers stays under AWS's limit of 1,000 signs a second per region.

Stakes: each is small alone; together they decide whether the relay holds up under load and whether the plan is honest about gateway risk.

Recommendation: A, because each fix is small, has its own test or check, and none changes an approved decision.

Note: options differ in kind, not coverage — no completeness score.

Pros / cons:
A) ✅ Closes five gaps in one step, each with a test or check. ✅ You can still name exceptions under Other. ❌ Five fixes approved together, not one by one.
B) ✅ No plan change. ✅ Less to build. ❌ The relay's load limits and the gateway risk stay unstated.
C) ✅ A separate look at each fix. ✅ Same result if you agree. ❌ Five more questions.
D) ✅ Keeps the review short. ✅ The build PRs can decide. ❌ Five open items handed on.

Net: A.
Header: Small fixes
Options:
A) Apply all 5 (recommended)
Spike measures inner sessions and loss stalls; relay gets reserved room on gateways; re-check gate after the spike; threat row T10 for gateway compromise; fleet manager paces KMS signs. Effort human M / CC S, risk low. ✅ Five gaps closed. ✅ Name exceptions under Other. ❌ Approved together.
B) Keep current values
Change nothing for these five. Zero new work (effort S), risk medium. ✅ No plan change. ✅ Less to build. ❌ Load limits and gateway risk unstated.
C) One by one
Ask a separate question for each of the five, in order. Same work in the end (human M / CC S), risk low. ✅ A separate look at each. ✅ Same result if you agree. ❌ Five more questions.
D) Defer all 5
Leave the five open for the build PRs. Zero work now (effort S), risk medium. ✅ Shorter review. ✅ PRs decide. ❌ Five open items.

State: approved
Actual answer: A, "Apply all 5 (recommended)" (D33 answer, 2026-12-19)
Accepted scope: Phase 1 item 0 measures inner handshakes and loss stalls with a pass rule (and its stale "item 6" pointer now says item 7); Phase 1 item 2 gains "Control before API" with a lab test; an M1 re-check gate after the Milestones table; threat row T10; Phase 5 item 6 paces KMS signs. Outside finding 8 recorded as already covered.
History: none

### ER14: Snapshots, templates and checkpoints need a registry in the customer's account

Finding: Phase 4f turned AOCR off in remote mode and named no replacement.
Three pushers (snapshots, Firecracker templates, WASM checkpoints) are the
only way an artifact made on one worker reaches another. So in BYOC a
sandbox started from a snapshot could never fail over or move, and a
create from a snapshot on another worker would fail. Found after the
review, while answering the owner's question on image registries.
Plan baseline: 4f said "AOCR off in remote mode unless the registry runs
in the customer account", with no design.
Runtime evidence (origin/main `da0429462`): `internal/cluster/owner_watcher.go:458`,
`internal/cluster/decommission.go:898`, `internal/service/image_distribution.go:439`, `:590`,
`internal/service/snapshot_push.go:182` (the username is always the cluster id),
`:346` (the credential file is read on every call), `pkg/daemon/daemon.go:1755`,
`pkg/docker/mirror_rewrite.go:24`, `:92`. ECR (AWS docs): create-on-push through
repository creation templates (December 2025); pull-through cache rules for
Docker Hub and ghcr need a Secrets Manager login; ORAS delete by digest
works on ECR; ECR passwords last 12 h.
Comparison grid: none; a direct instruction.
Question: none asked; the owner's instruction settles it.
State: approved
Actual answer: direct instruction, "fix the registry gap in the plan itsef" (2026-12-19)
Accepted scope: Phase 4f rewritten as "Images, snapshots and templates stay in the customer's registry" (artifact-registry settings with a username; ECR password refresher; file mode for other clouds; no AOCR retention suffix; optional pull-through cache with a settable prefix and a Docker Hub rule; auto-import off; WARN with no registry; tests). Phase 6 item 1: the stack makes the ECR creation template, the Pod Identity role and optional cache rules. Phase 6 item 5: the preflight checks the registry. Also the 5.5 row, a 5.3 metadata note, the Section 9 line, the Phase 4 effort line, 13.6 coverage, 13.13 lane E, task E16 and test plan rows. Defaults chosen without a question: ECR first (D9's tested path); a credential file on other clouds (D9, Section 9); setting names left to code review.
History: none

### ER15: DNS and certificates must work with any provider

Finding: Phase 6 item 2 made a Route 53 zone the default and said only
"bring their own domain" otherwise. Route 53 exists only on AWS, so AKS,
GKE and plain Helm installs had no default, and a customer whose DNS is
at Cloudflare or any other provider had no written path. Found after the
review, while answering the owner's questions on subdomains.
Plan baseline: 6.2 "a subzone `<org>.<region>.<aerol domain>` delegated
to a Route 53 zone the stack creates in the customer account".
Runtime evidence (branch head `f9f284160`): the chart already takes any
cert-manager issuer or a brought Secret
(`charts/aerolvm/templates/certificate.yaml:1-22`,
`charts/aerolvm/templates/edge-config.yaml:5-6`,
`charts/aerolvm/values.yaml:619-639`); the certificate is reloaded when it
changes (`pkg/daemon/daemon.go:274-275`, `pkg/daemon/tls_cert_watch.go:24`);
no edge certificate expiry metric exists, only
`aerolvm_cluster_mtls_cert_not_after_unix` (`internal/cluster/metrics.go:155`)
and its alert (`setup/prometheus/sandboxd-alerts.yml:720`); Aerol's DNS is
Cloudflare (`Terraform/dns.tf`). Outside (provider docs): Cloudflare lets
NS records hand a subdomain to another provider on every plan; Cloudflare
API tokens cover whole zones, not single names; cert-manager has built-in
solvers, webhook solvers, `acmeDNS` and `cnameStrategy: Follow`;
ExternalDNS adds providers through webhooks.
Comparison grid: none; a direct instruction.
Question: none asked; the owner's instruction settles it.
State: approved
Actual answer: direct instruction, "customer could be in any of the domain, we can;t have restrictions. it should be built in such that way this part could be plugged with any tech" (2026-12-20)
Accepted scope: Phase 6 item 2 rewritten as "DNS and certificates: any provider" (AerolVM checks a two-part contract and calls no DNS provider; the Aerol name works on every cloud through records in Aerol's DNS and an acme-dns login for one TXT record; a customer name takes manual records, ExternalDNS, or a Route 53 zone on AWS; any cert-manager issuer or a brought certificate; one DNS check and one expiry metric for every choice; tests). Also Phase 6 items 1 and 5 and the effort line, Phase 5 item 2, Phase 7 item 8 metrics and alerts, Phase 8 item 2, a Section 8 risk row, a Section 9 line, Section 10 rows, 13.6, 13.10, 13.12, 13.13 lane F, task E17 and test plan rows. Defaults chosen without a question: the Aerol name as the default on every cloud (no customer DNS work); manual records as the default for a customer name (any provider, no token); acme-dns for the Aerol name's certificate (built into cert-manager, and its login covers one record); setting names left to code review.
History: replaces the Route 53 default in Phase 6 item 2 (written before the CEO review and carried into this one); the Route 53 zone stays as an AWS option for a customer name.

### ER16: Create round trips: measure real trip times, send leader calls to the leader

Finding: G7 counted five calls, but three of them must reach the leader,
and the agent tries orchestrator nodes in a random order, so a create
makes about 8 trips with 3 orchestrator nodes [estimated]. The 40 ms
cross-region figure behind D3 and item 7 is a guess. Found after the
review, while answering the owner's questions on create speed; a second
subagent compared the ways to cut calls, and its claims were checked in
the code.
Plan baseline: G7 "at least five sequential calls"; Phase 1 item 0 runs
the lab at 1, 10 and 40 ms; item 7 removes 2 calls if the spike says so.
Runtime evidence (branch head `d68b1e59c`): random order
(`internal/cluster/agent.go:2080`); the walk moves on at 503 or "not
leader" (`agent.go:1807-1808`); a follower answers 503 to a node's write
(`pkg/api/v1/cluster_handler.go:1418`) and to a leader read
(`cluster_handler.go:1449`); servers pass their own writes to the leader
(`internal/cluster/client.go:2020`); the leader checks the sender's role
from its certificate (`cluster_handler.go:1409-1416`); connections are
already kept open (`internal/cluster/internal_transport.go:45-71`), so a
new socket or stream type would not cut trips. #1907: about half of
deletes took a leader re-route in a live test.
Comparison grid: none; a direct instruction.
Question: none asked; the owner's instruction settles it.
State: approved
Actual answer: direct instruction, "yes add both to the plan and the artifact" (2026-12-21), answering the offer to add the "measure real cross-cloud trip times" step and the "pass the write to the leader inside Aerol" option as a follow-up to the sticky leader.
Accepted scope: Phase 1 item 0 measures real trip times (paid, owner's go-ahead) and runs the lab at them; Phase 1 item 3 sends leader calls to the leader first, with a counter; Phase 1 item 7 gains the pass-on to the leader inside the cell, built only if the counter still shows retries. Also G7 (five is the floor), the D3 note, the Phase 1 tests, the Phase 7 item 8 metric, two Section 8 risk rows, a Section 10 row, 13.6, 13.12, 13.13 lane A and task E18. Defaults chosen without a question: leader first in item 3, which the approved follow-up builds on and which item 3's "leader" routing line already allows; the metric name left to code review.
History: none. Item 7's text (the binding and placement row returned with the reserve answer) was left as it was here; ER17 replaced it the same day.

### ER17: Item 7 must not trust what the gateway forwards

Finding: Phase 1 item 7 returned the binding and the placement row with
the reserve answer, so the target would skip the binding read and the
size read. The target would then trust the forward. A client can set
the forward headers on the public listener, and the binding read is the
only check on them; and a promote for a missing row writes a fresh row.
So item 7, built as written, would let a client land a create on a
worker it picks, skipping placement and quota (T11). Found after the
review by the subagent that compared the ways to cut calls; checked in
the code.
Plan baseline: Phase 1 item 7, "Return the secret binding and the
placement row with the reserve answer, so the target skips two reads".
Runtime evidence (branch head `d68b1e59c`): the forward headers are
honoured on the handler the public listener serves
(`pkg/api/clustercreate/clustercreate.go:167-197`, comment at `:190`);
the binding read checks the hold on the leader
(`pkg/api/clustercreate/overlap.go:187`); a promote checks the lifetime
id only when the row exists (`internal/cluster/fsm.go:1226-1242`); a
failed promote tears the sandbox down (`overlap.go:394-404`); the size
check reads the row only for the lifetime id
(`internal/service/service.go:2927`); the plan already has one signing
helper with a kind tag (4b, ER9) and node certificates checked by role
and deny list (`internal/cluster/tls.go:98`).
Comparison grid: none; a direct instruction.
Question: none asked; the owner's instruction settles it.
State: approved
Actual answer: direct instruction, "yes do it" (2026-12-21), answering "Should I change item 7 to the safe version, where the leader signs the hold and promote refuses when no hold exists?" and "Should I push ER16 to #1900?"
Accepted scope: Phase 1 item 7 rewritten: the leader signs the hold (new `hold` kind in the ER9 helper, the leader's node key, its certificate checked like mTLS); the worker checks it locally and skips the binding and size reads; a forward with no hold makes the read as today; a bad hold is refused and alerted; a version-gated promote field makes the FSM refuse a missing hold; mixed versions take today's path; tests. Also the 4b users list, threat row T11, two error-registry rows, a failure-mode line, a Section 10 row, 13.6, 13.12, 13.13 (a row and a conflict note), task E19 and the E3 note. Defaults chosen without a question: the leader's node key, so no new key is handed out (the cell can already reserve, so signing holds gives it no new power); refuse a bad hold rather than fall back (a bad hold is an attack or a bug); field and kind names left to code review.
History: replaces item 7's first text (written before the CEO review). The size-read part of it stays: the lifetime id now comes from the signed hold.

### ER18: Trials by M2, and the three customer types

Finding: The owner expects about 100 trial customers at M2 ("in the
start, there will be 100 if tiny customers for POC, we can't avoid that.
basically stage-2") and, later, about 20,000 trial sign-ups who try the
product and leave. The plan put the 1-pod trial orchestrator, sign-up
and trial caps at M3, and Phase 5 item 2 gave every cell an io2 log disk.
At those defaults a trial costs Aerol about $430 a month on one pod, and
about $1,300 on three [estimated]. The plan also never said which
customer types it serves; the owner asked whether it supports SaaS,
enterprise and trial customers.
Plan baseline: Phase 5 item 2 ("Raft WAL on io2"); Phase 6 item 6 ("Trial
orchestrator (one node)") and item 7 (trial caps), both at M3; Section 9
("The vendor-hosted SaaS stays a separate product on the existing managed
build"); the milestones table.
Runtime evidence (branch head `da29dbd34`): the operator accepts only 3 or
5 servers (`operator/internal/controller/cluster_controller.go:244`); the
chart asks 1 CPU and 2 GiB per server (`charts/aerolvm/values.yaml:764-766`)
and keeps a server's log-disk layout from birth (`servers.logStorage`);
team quotas skip managed accounts (`internal/cluster/fsm_team_quotas.go:72-80`);
C16 redirects calls for an existing sandbox only
(`pkg/api/clusterroute/forward.go:546`).
Comparison grid: none; a direct instruction.
Question: none asked; the owner's instruction settles it.
State: approved
Actual answer: direct instruction, "yes add both and push to #1900" (2026-12-22), answering "Should I add both and push them to #1900?" for (1) "ER18: move the trial setup into M2 (small pod, no io2, trial caps, cleanup at trial end)" and (2) "A short 'Three customer types' section in the plan".
Accepted scope: Section 1 gains "Three customer types" (SaaS stays a separate product, pointed at Phase 0 item 2 and `plans/kubernetes-v2-architecture.md` §12.4 and §21 Q3; enterprise and trial are this plan). Phase 5 item 2: io2 only for a busy paid cell; M2 scripts that create, upgrade in waves and delete cells. Phase 6 item 6 built by M2: size from an idle measurement, one normal disk, trial caps, cleanup, cost and tests; item 7's caps move with it. Also the 5.2 parts row, the milestones, the cost risk row, Section 9 (switching idle trials off, for later), a Section 10 row, two error-registry rows, two failure-mode lines, two 13.6 test lines, two 13.12 rows, lane G in 13.13 and task E20. Defaults chosen without a question: caps checked on the leader before a reserve is proposed, not inside the FSM, so no FSM change (a cap can be passed by the creates in flight); caps come from the cell's settings at M2, with the fleet-ticket route at M3; the number of idle days is a fleet manager setting.
History: Phase 6 item 6's 1-pod design is unchanged; ER18 adds its size, its disk, its timing, caps by M2 and cleanup.
Amendment (2026-12-22): one shared operator for all trial cells. Finding: each install runs two operator copies that serve one namespace (`charts/aerolvm/values.yaml:843-853`, `operator/cmd/aerolvm-operator/main.go:139`, `operator/internal/controller/identity.go:261`), so each trial would carry two operator pods next to its one orchestrator pod. Question: "Should I add the shared operator to ER18 and push it to #1900?" Actual answer: "yes add the shared operator and push to #1900" (2026-12-22). Accepted scope: Phase 6 item 6's shared-operator bullet (trial cells in their own Kubernetes cluster per region; watch the whole cluster; join issuer per namespace; cluster-wide rights; webhook label; reconcile workers; upgrade order), a note in Phase 3 item 3, the 5.2 and Section 1 rows, threat T12, the risk row, the Section 10 row, an error-registry row, a failure-mode line, a 13.6 test line, a 13.12 row, lane G and task E20. Defaults chosen without a question: cells created as paid keep their own operator; a trial that becomes paid stays under the shared operator.

### ER19: Outside review of scale and gaps

Finding: On the owner's request ("ask lastest if the plan has any issues
as subagent in scaling and gaps based on current infra and be critical
about it"), a separate reviewer on the newest model read the plan at
`284f842a7` against the code. It found 13 problems and said M2 was not
ready as written; M1 could start. The four most serious were checked
again in the code before this record: (1) a worker destroys a sandbox the
cell forgot (`internal/service/cluster_ownership.go:166-204`); (2) the
customer's operator rolls back Aerol's upgrade
(`operator/internal/controller/upgrade.go:55-61`); (4) nothing schedules
backups, and an at-rest copy stops the server
(`cmd/sandboxd/ops.go:28-46`, `operator/internal/controller/podspec.go:593-600`);
(6) the CRD hook can put older CRDs back
(`operator/cmd/aerolvm-operator/crds.go:58-71`). The others: (3) the weekly
certificate limit; (5) the link is not tested at cell size; (7) the
shared operator needs more changes; (8) the feed reload after a cut; (9)
the cell cannot start before the sub-CA is signed; (10) trial density is
set by disk attachments, and every trial lands in the first zone; (11)
the first redial spread (30 s) is longer than the cut-off timer (10 s);
(12) per-source limits behind PrivateLink; (13) no tasks for Aerol's
hosting side.
Plan baseline: Phase 1 item 0 and the link items; Phase 3 items 1-6;
Phase 5 items 2-3; Phase 6 items 2, 6 and 7; Phase 7 item 1 (at M3);
Phase 8 item 3; ER6 items 1-2.
Runtime evidence (branch head `284f842a7`): the files above, plus
`internal/config/config.go:2966`, `internal/cluster/deleted_lifecycle.go:85-88`,
`internal/cluster/placement_changelog.go:38`,
`internal/cluster/agent_placement_feed.go:19-21`,
`internal/cluster/internal_transport.go:66-73`,
`internal/cluster/join_cert.go:115-129`,
`operator/internal/controller/externalca.go:59-70`,
`operator/internal/controller/cluster_controller.go:230` and `:486`,
`operator/internal/controller/node_controller.go:160` and others,
`operator/internal/webhook/podguard.go:148`, `charts/aerolvm/values.yaml:850-853`.
Let's Encrypt's published limit: 50 new certificates per registered
domain per week; renewals do not count.
Comparison grid: none; a direct instruction after an outside review.
Question: "Should I add fixes for findings 1–11 (the P0–P2 problems) to the plan as ER19 and push to #1900? The two P3s would go in as follow-ups."
State: approved
Actual answer: direct instruction, "yes add ER19 fixes and push to #1900" (2026-12-22).
Accepted scope: findings 1-11 fixed in the plan: Phase 3 item 7 (new, M2); Phase 5 item 2 (online backup and schedule, shared CRDs); Phase 5 item 3 (order, enrollment service at M2); Phase 6 item 2 (certificate volume); Phase 6 item 6 (more shared-operator changes, density, zones); Phase 6 item 7 (trial timing); Phase 7 item 1 (one rollout driver and the version floor, by M2); Phase 1 (create load, bulk reload); Phase 8 item 3 (link load run); ER6 item 2 (first redial 0-3 s, replacing 0-30 s); milestones; two risk rows; a Section 10 row; seven error-registry rows; six failure-mode lines; ten 13.6 test lines; seven 13.12 rows; lanes H and I in 13.13; tasks E21-E29 and more on E20. Findings 12 and 13 are follow-up tasks E30 and E31 (P3). Defaults chosen without a question: a restore writes a new cell generation, and a lower Raft index counts the same; backups every 15 min for paid cells and hourly for trials, kept 14 days [estimated]; a domain only for data-plane names on the Public Suffix List; sign-ups queued at 80 % of the weekly limit; the first redial spread over 0-3 s.
History: replaces ER6 item 2's "first redial spread over 0-30 s" (D26); moves part of Phase 7 item 1 from M3 to M2; everything else adds to earlier records.

### ER20: Second outside review, after ER19

Finding: On the owner's request ("ask the subagent to review the plan
again after ER19"), a separate reviewer on the newest model read the
plan at `15a3bb003` against the code. It said M1 could start and M2 was
not ready as written. Of ER19's 11 fixes, 2 were closed, 1 mostly closed
and 8 only partly closed, and it found 20 new problems (N1-N20). The most
serious were checked again in the code before this record:
- (N1, P0) after a restore, a worker destroys an HA sandbox that moved
  after the backup, and deleted ones start again
  (`internal/service/service.go:1763-1781`,
  `internal/cluster/owner_watcher.go:37-42`);
- (N2) the Raft-index rule fires on a lagging follower and misses a real
  restore, and workers get no feed answers
  (`internal/cluster/placement_changelog.go:252-255`,
  `internal/cluster/agent_placement_feed.go:97-99`);
- (N3) a restore brings back deleted tokens and denied nodes
  (`internal/cluster/fsm_tokens.go:225-227`);
- (N4) pod-mode HA sandboxes end at lease expiry
  (`internal/service/ownership_lease_pod.go:60-62`);
- (N5) nothing upgrades the customer's operator, CRDs or chart
  (`operator/internal/controller/upgrade.go:142-165`);
- (N6) a Caddy reload closes upgraded connections
  (`pkg/caddy/client.go:175-177`);
- (N7) 0-3 s now covers about 6,000 inner sessions on 1-CPU servers;
- (N9) delete records last 1 h and at most 100,000
  (`internal/config/config.go:2966-2967`);
- (N10) the link endpoint and fleet tickets were not in M2;
- (N14) the CRDs carry no release version.

The others:
- (N8) the restore path was not designed, and the backup missed the
  recovery files;
- (N11) the enrollment service was one sentence;
- (N12) a trial had no grace period at its end;
- (N13) the hold's expiry was checked on the customer's clock;
- (N15) no zone had room for a lost machine's trials;
- (N16) a trial that became paid stayed under the shared operator;
- (N17) the witness report size;
- (N18) no live run before the design partner;
- (N19) the Public Suffix List may refuse;
- (N20) the cost of AWS Private CA for a trial.

Plus consistency issues:
- rollout calls in Phase 2 item 2 and 5.3;
- the sizing in ER6 item 1;
- Phase 6 item 1's registry against 4f;
- Phase 0 items 3-5 were in no milestone;
- the M2 runbooks;
- the lane count and launch order;
- the outside-review finding count.

Plan baseline: Phase 0; Phase 1 items 0, 1 and 7; Phase 2 item 2;
Phase 3 items 2 and 7; Phase 4h; Phase 5 items 2-6; Phase 6 items 1, 2,
5 and 6; Phase 7 items 1, 5 and 6; Phase 8 items 2-3; ER6 items 1-2;
5.3; 5.5; milestones.
Runtime evidence (branch head `15a3bb003`): the files above, plus
`internal/cluster/recovery_store.go:54-63`, `internal/cluster/raft_recovery.go:54`,
`internal/cluster/fsm.go:972`, `internal/cluster/fsm_join.go:14-29`,
`cmd/sandboxd/ops.go:71-73`, `charts/aerolvm/crds/aerolvm.io_aerolnodes.yaml:5-6`,
`charts/aerolvm/templates/crd-upgrade.yaml:21`, `charts/aerolvm/values.yaml:764-766`,
`operator/internal/controller/cluster_controller.go:305-321`,
`docs/src/content/docs/kubernetes/eks.mdx:252`.
Comparison grid: none; a direct instruction after an outside review.
Question: "Should I add them to the plan as ER20 with these defaults and push to #1900?" (the defaults: refuse HA sandboxes in pod mode on a 1-pod trial orchestrator; a trial's end pauses creates and deletes after 7 days; a trial that becomes paid moves to its own operator; the link endpoint and Aerol's credential move into M2)
State: approved
Actual answer: direct instruction, "fix all of these" (2026-12-22).
Accepted scope: every finding and every consistency issue, fixed in the plan:
- Phase 3 item 7: the generation alone; the put-back; kept delete
  records; the unplaced command; the revocation list.
- Phase 1 item 0: router reload, inner-session spread, witness size.
- Phase 1 item 1: the feed generation and the restore reload.
- Phase 1 item 7: an expired hold falls back to the binding read.
- Phase 2 item 2 and 5.3: no Start or Rollback from the customer side.
- Phase 3 item 2: witness changes only.
- Phase 4h: the trial CA default.
- Phase 5 item 2: the recovery files, a scripted restore, the release
  annotation.
- Phase 5 item 3: the enrollment service written out.
- Phase 5 items 4-6: built by M2.
- Phase 6 item 1: the registry at M3.
- Phase 6 item 2: the certificate plan, reordered.
- Phase 6 item 5: pod mode and HA.
- Phase 6 item 6: room for a lost machine, no pod-mode HA on one pod,
  trial end with a wait, trial to paid.
- Phase 7 item 1: refusal at the cell, the operator skew rule.
- Phase 7 items 5-6: the M2 runbooks and the bootstrap-from-backup path.
- Phase 8 item 2: one M2 run. Phase 8 item 3: 2,000 stand-in workers.
- ER6 items 1-2.
- 5.5 and Section 1.
- Milestones, including Phase 0 items 3-5 at M2.
- Records: three risk rows plus two changed; a Section 10 row; T12; 12
  error-registry rows plus two changed; 9 failure-mode lines and the row
  count; 13 13.6 lines and the counts; 7 13.12 rows; lanes in 13.13;
  tasks E32-E42; notes on E19, E21, E23, E25, E26 and E28; the summary.

Defaults chosen without a question [estimated where marked in the text]:
- the put-back ends at 10 min;
- a safety cap of 1,000,000 kept delete records;
- an unplaced sandbox alerts again at 7 days;
- worker inner sessions redial over 0-10 s;
- witness reports carry a full list every 60 s;
- 30 s of clock skew for a hold;
- the customer's operator at most one minor release behind;
- the token stays valid until the first link;
- a 30 min stack wait;
- a 1-year sub-CA, renewed at 60 days;
- a reservation deleted after 7 days unused;
- a 7-day wait at trial end;
- room for one machine in each zone.

History:
- Replaces ER19's Raft-index rule with the generation alone.
- Replaces ER18's "a trial that becomes paid stays where it is".
- Narrows ER6 item 2's 0-3 s to the gateways' link sessions.
- Changes ER17's "a hold that fails any check is refused" for expiry.
- Moves into M2: Phase 5 items 4 and 6, item 5's switch, Phase 7 item
  6's bootstrap path, Phase 7 item 5's M2 runbooks, Phase 0 items 3-5,
  and one Phase 8 item 2 run.
- Moves Phase 6 item 1's registry to M3.

### ER21: The spike's numbers decide D3 and item 7

Finding: The Phase 1 spike measured real round trips between AWS
regions (the owner chose AWS regions only, 2026-12-23): 0.56 ms between
zones in us-east-1, 12.3 ms us-east-1 to us-east-2, 20.1 ms eu-west-1 to
eu-central-1, 60.9 ms us-east-1 to us-west-2 and 61.0 ms ap-south-1 to
ap-southeast-1. Each pair ran 600 pings and about 4-5 minutes of link
load, with 0 % loss and no TCP resends. A create makes 7-9 round trips
(ER16), so the link adds about 5 ms in the same region, 100-160 ms one
region over and about 500 ms across a continent. The lab at a 40 ms
round trip took create p50 from 180 to 453 ms and counted 0 "not leader"
answers, after a leader failover too. Item 7 removes 2 of the trips:
about 2 ms in the same region, 25-40 ms one region over, 120 ms across a
continent, for a new signed kind and an FSM change.
Plan baseline: D3 "the region nearest the data plane"; Phase 1 item 0
"let them decide D3 and item 7"; item 7 "if the spike says so", inside
M1.
Runtime evidence: the M1 link code (local branch `byoc/m1-link`), run on
two c7g.large VMs per pair and in the two-cluster lab.
Question: "What should the plan say for D3 and item 7?" Options: the
same-region rule (recommended); keep item 7 before GA; measure Azure and
Google Cloud first.
State: approved
Actual answer: "Same region rule (Recommended)" (2026-12-23).
Accepted scope: D3 becomes a hard rule: the orchestrator runs in the
customer's region (an AWS region in the same city for AKS and GKE); a
customer who needs a far region waits for item 7 or for hosting in
their cloud, both after GA. Phase 1 item 7, with its pass-on to the
leader, moves after GA and out of M1. Also Phase 1 item 0's result,
Section 7 item 1, two Section 8 risk rows, the 4b users list, threat row
T11, a 13.13 row and its conflict note, and task E19. Not changed: the
link keeps 4 lanes by default; with no loss on AWS paths lanes change
nothing there, and they still help on lossy internet paths.
History: replaces D3's "region nearest the data plane"; moves item 7 out
of M1.

Approval readiness: PASS (2026-12-19, engineering review; re-checked 2026-12-20 for ER15, 2026-12-21 for ER16 and ER17, 2026-12-22 for ER18, ER19 and ER20, and 2026-12-23 for ER21). Rows checked, each applied only to its answer's scope: scope D19 (original arrangement); ER1 (D20), ER2 (D21, re-asked as D22, same answer), ER3 (D23), ER4 (D24), ER5 (D25), ER6 (D26), ER7 (D27), ER8 (D28), ER9 (D29), ER10 (D30), ER11 (D31), ER12 (D32), ER13 (D33), ER14 (owner instruction after the review: "fix the registry gap in the plan itsef"), ER15 (owner instruction after the review: "it should be built in such that way this part could be plugged with any tech"), ER16 (owner instruction after the review: "yes add both to the plan and the artifact"), ER17 (owner instruction after the review: "yes do it"), ER18 (owner instruction after the review: "yes add both and push to #1900"), ER19 (owner instruction after an outside review: "yes add ER19 fixes and push to #1900"), ER20 (owner instruction after a second outside review: "fix all of these"), ER21 (owner answer to the spike question: "Same region rule (Recommended)"). Carried without a new question, each citing what it follows from: the register op as one decision function with table tests (CEO-D7 proof); the flat-cluster regression contract (D11, Section 6 header); the key-rotation row in the `Verify` test (ER1 proof); the client-cache and boot-path notes (ER7, CLAUDE.md rule 2); the KMS algorithm (ER2, ER6 item 10); stale-text corrections after ER7 (diagram line, G3 row, 5.1 label). No declined, deferred or unanswered change is in accepted work. TODO choices: none proposed (nothing was deferred).

## Corrections found while building (E-1 to E-20)

Building M2 showed 19 places where the plan said something the code
does differently, or said nothing. The owner agreed on 2026-12-29 to
fold them in for review. E-20 was found while folding them in, the same
day, and is folded the same way. Where a correction changes an approved
decision, the text says "Changed 2026-12 (E-n)" at that spot and keeps
the decision's ID.

| E-n | What changed | Why | Where in the plan |
|---|---|---|---|
| E-1 | The console's launch link fills `Domain` with the Aerol name. An empty `Domain` means no edge and no IAM OIDC provider. | The provider's URL (`https://D`) must be known when the stack is made, and the installer must not get `iam:CreateOpenIDConnectProvider`. | Phase 6 items 1, 2 (*The name*) and 3 |
| E-2 | The acme-dns login comes in the enrollment trade answer, as one optional field, and is kept only in the Secret `aerolvm-acme-dns-login`. `D` comes there too. | The plan named no channel. | Phase 6 item 2 (*The certificate*) |
| E-3 | The edge state report: what it holds, every 5 minutes and on change, the cell's checks, kept in the leader's memory, "no report" read as unknown. Fleet tickets read it on `GET /v1/cluster/edge-state`. | The plan named no path. | Phase 6 item 2 (*The checks*), Phase 5 item 6 |
| E-4 | A trial moved to a paid cluster gets a new cell generation; its put-back finds nothing to change. | It uses the one restore path, and a single-voter restore always writes the generation marker. A "keep the generation" switch could hide a real step back in time. | Phase 6 item 6 (*Trial to paid*, *Tests*), 13.6 test list, 13.12 row, tasks E38 and E41 |
| E-5 | The first trade answer carries the CSR and the state; the credential comes only from `CellStarting` on. Two new fleet-ticket actions make and revoke enrollment-role tokens only. | Only the cell makes a token's secret, and the cell cannot start before its sub-CA is signed. Using the cell's admin Secret would bring back the standing token ER2 removed. | Phase 5 item 3 (opening, *Making the credential*), Phase 5 item 6 |
| E-6 | The enrollment service learns Linked from `GET /v1/cluster/link-status` with a ticket, and records it on its own side. Tickets may read only on an explicit list of GET routes. | Metrics can be stale or missing, and Linked revokes the token. | Phase 5 item 3 (*States*), Phase 5 item 6 |
| E-7 | A new value, `EnrollUrl` in the stack and `remote.enrollURL` in the chart, says where the token is traded: `enroll.<link domain>`, one more SNI route. | The plan named no place for the trade. | Phase 6 items 1 and 5, Phase 5 items 3 and 4 |
| E-8 | The orchestrator sub-CA has no name limits: path length 0 and an EKU of exactly serverAuth and clientAuth. Any name limit in the chain is refused. | Go's `crypto/x509` refuses node certificates' host-less URI SANs under any name-limited CA, so every server handshake would fail. The role pins are the real control. Follow-up: #2153. | Phase 5 item 3 (*Limits on the sub-CA*), task E40 |
| E-9 | No plan text. The enrollment database's backup (VACUUM INTO every 15 minutes to a versioned S3 bucket, with a restore test) is its own build step after the store, and no hosted enrollment service runs before it. | Keeps each change small enough to review. Phase 5 names no PRs, so this is build order only. | none |
| E-10 | A reservation's idle time counts from the last re-issue, and a re-issue brings back an idle reservation not yet swept. A cell name stays held while its namespace may exist (E-18). Two private build notes (a cgo image build; the rotate result read from the tokens table) stay out of the plan. | Review follow-ups on the enrollment store. | Phase 5 item 3 (*States*, *The cell name's hold*) |
| E-11 | The KMS signer's rate is a setting per process, and an alarm fires at about 80 % of the KMS quota. Two private notes for E-9's backup (a last-success alert; a bucket role with no version delete, maybe S3 Object Lock) stay out of the plan. | The account's budget is the rate times the processes that sign, and only an account-level view sees the quota's other users. | Phase 5 item 6 |
| E-12 | A re-issue of a traded token also replaces its credential (finished by E-15). Refused tokens have one service-wide limit. Repeat calls are counted, not logged each time. | The per-source limit waits for PROXY protocol, and a token can repeat calls for ever. | Phase 5 item 3 (*Token*) |
| E-13 | Route sync: an `aerol-link-agent` on each router reads each EKS cluster's endpoint and CA by name. A move between clusters keeps one side ready at a time. | CAs in the boot script would bring the user data near EC2's 16 KB cap. | Phase 5 item 4 (*Route sync*), Phase 6 item 6 (*Trial to paid*) |
| E-14 | Aerol-name records are deleted only when the data plane is deleted, or on an explicit report. A report that stops sets a metric and an alert. | An outage, or an old gateway's 404 during an upgrade, must not take the customer's names down. | Phase 5 item 2, Phase 6 item 2 (*The name*) |
| E-15 | A re-issue asks the cell side to revoke the old credentials, and the new token's next trade finishes the rotation. The credential's record is a Secret in the cell's namespace, deleted once Linked. | Finishes the rotation E-12 left to the cell steps. | Phase 5 item 3 (*Token*, *Making the credential*) |
| E-16 | The enrollment credential renews itself on the control cell: one route, idempotent, audited through the `controlplane` seam, with alerts and a break-glass path. | Every token expires (90 days here). Without renewal, joins, rollouts and the sub-CA renewal would stop. Work: microvm#2300. | Phase 5 item 3 (*The credential renews itself*, allowed calls), Phase 7 item 8, task E40 |
| E-17 | The cell's operator, not cert-manager, makes the first sub-CA key and CSR, on the renewal's code path, and checks the CSR with `enrollwire.CheckCSR` before it publishes it. | cert-manager's CSR for a CA has no basicConstraints and no path length, so the strict check refuses it. Work: microvm#2305. | Phase 5 item 3 (*Where the sub-CA key lives*), task E40 |
| E-18 | The cell name's hold: `cell release` runs the cleanup check with the person's access; `cell create` refuses objects made before the reserve; an `AerolCluster` with no stamp waits at most 30 minutes. | The fleet manager's role cannot read the sub-CA key Secret, and the chart cannot set the stamp at birth. | Phase 5 item 3 (*The cell name's hold*) |
| E-19 | The first cell upgrade: the servers, then the data plane inside a window. The chart's signature is checked in process before anything is recorded. Skew and rollout conflicts are "refused" and tried again. Done means the data-plane rollout is finalized. | What the first build does. Pins, approval, notice, rings and a customer-set window are not built yet and stay planned. | Phase 7 item 1 (*The first cell upgrade, as built*) |
| E-20 | The stack takes three orchestrator addresses, `ApiUrl`, `JoinUrl` and `LinkEndpoints`, in place of one `ControlEndpoint`; the chart's values are `cluster.orchestrator.remote` `apiURL`, `joinURL`, `endpoints`, `enrollmentTokenSecret` and `enrollURL`. | The chart needs the three addresses as they are (P6i1 Q6, option C). The launch link fills in the four addresses, and the token never rides in the link. | Phase 6 items 1, 5 and 7 |

Entries that change an approved decision: E-1 (ER15, an empty
`Domain`), E-3 and E-6 (ER2, ticket reads on a list), E-4 (ER20, the
trial move), E-5 (ER2's route list and ER20's trade), E-7 (Phase 6 item
1's parameters), E-8 (ER20, name limits), E-16 (ER20, the credential's
allowed calls), E-17 (ER20, who makes the sub-CA key), E-19 (R1 and
R3, Phase 7 item 1) and E-20 (Phase 6 items 1 and 5, the stack's
parameters and the chart's values).

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
|--------|---------|-----|------|--------|----------|
| CEO Review | `/plan-ceo-review` | Scope & strategy | 1 | ISSUES OPEN (as logged 2026-12-19 04:52Z; its 18 open items were settled by the Eng Review below) | 7 proposals, 7 accepted, 0 deferred |
| Outside Review | Codex via the outside-voice step of `/plan-ceo-review` and `/plan-eng-review` | Independent 2nd opinion | 2 | unavailable both runs (`model_not_found`, `gpt-6.3-astra`); native Claude subagent fallback completed both runs | CEO run: 6 native findings, all resolved (the sealed-binding item by ER6 item 12); Eng run: 9 native findings, 8 acted on (ER11-ER13), 1 already covered |
| Eng Review | `/plan-eng-review` | Architecture & tests (required) | 1 (this run) | CLEAR | 20 issues, 0 critical gaps (ER14-ER21 added after the review on the owner's instructions) |
| Design Review | `/plan-design-review` | UI/UX gaps | 0 | — (not installed: `./setup --add-include plan-design-review`) | — |
| DX Review | `/plan-devex-review` | Developer experience gaps | 0 | — | — |

- **OUTSIDE COVERAGE:** codex, plan-review phase: unavailable in both runs (`model_not_found` for `gpt-6.3-astra`); no completed external review. A native Plan subagent fallback completed in both runs (eng run: 82 s, 9 findings); these count as native findings, not outside coverage.
- **CROSS-MODEL:** none: no completed external review to compare with.
- **VERDICT:** ENG CLEARED — ready to implement, starting with the Phase 1 spike; ER1, ER5, ER7, ER10 and ER12 are re-checked against the spike numbers at M1 exit (ER13). The CEO review's logged status stays ISSUES OPEN; every one of its 18 open items now has an approved answer (ER1-ER6, D20-D26; the register-op proof is carried from CEO-D7).

**UNRESOLVED DECISIONS:**
- + 18 unresolved from prior reviews (the CEO review's log entry; this review answered all 18 in ER1-ER6, D20-D26, and none remain open in this plan)
