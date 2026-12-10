# The M2-on-EKS run

This run proves, on real AWS machines, that AerolVM's Firecracker VMs work
in EKS worker pods on ordinary machines (plans/security-gaps-m1-m4.md §4):

- **M2 (a), `kvm`:** KVM Firecracker on machines with nested
  virtualization (m8i). Snapshots, pause, moves with memory, the warm pool.
- **M2 (b), `nitro`:** Firecracker through AWS Nitro (`firecracker-nitro`)
  on machines with Nitro Enclaves and a memory pool. No snapshots or pause.
- **M3, `confidential`:** the Nitro pool in confidential mode with the
  customer's KMS keys: a sealed profile, attestation, KMS release, a sealed
  env, and a move by disk.

**It spends real AWS money. The owner must say yes before each run.** The
kit has only been built, unit-tested and dry-run so far.

Each phase can run alone (`kvm`, `nitro`, `confidential`), or several in
one run (`all`). Every result line is `PASS`, `FAIL`, `NOT-PROVEN`, `INFO`
or `SKIP`, in `integration-tests/k8s/.state/<name>/m2.txt`, with evidence
in `.state/<name>/evidence/`.

## Node setup: what EKS can do

Read from AWS's and Karpenter's own pages on 2026-12-06 (sources below).

| | Nested virtualization (M2 a) | Nitro Enclaves (M2 b, M3) |
|---|---|---|
| EKS Auto Mode NodeClass (`eks.amazonaws.com/v1`) | **No.** No CPU options field. | **No** for our Firecracker. No enclave field, no user data, no AMI choice, so no memory pool on the kernel line. Auto Mode runs AWS's own `isolated-sandbox` and `confidential-sandbox` RuntimeClasses with no setup, but that is pod mode (M4, done), not AerolVM's Firecracker. |
| Karpenter 1.15.1 `EC2NodeClass` (`karpenter.k8s.aws/v1`) | **Yes:** `spec.cpuOptions.nestedVirtualization: enabled`. Karpenter then keeps to types whose `ProcessorInfo.SupportedFeatures` lists `nested-virtualization`. The field is in the v1.15.1 CRD; Karpenter's docs page does not describe it yet. | **Yes:** `spec.enclaveOptions.enabled: true`. Karpenter keeps to types with Nitro Enclaves support. It does not reserve the memory pool or install anything: our user data (`packaging/eks/nitro-node.sh`) does that, with one reboot. Changing the field replaces the machines (drift). Not in Local Zones, Wavelength or Outposts. |
| EKS managed node group (launch template) | Not relied on. A roadmap issue said the launch template's CPU option was ignored (March 2026); a user said it worked later; AWS's docs say nothing. | **Yes:** `EnclaveOptions.Enabled=true` in the launch template (EKS's own Nitro Sandbox guide), plus our user data. The harness has this as `cluster.sh up --nitro N` (terraform/nitro.tf). Not used by this run. |

So this run uses **self-managed Karpenter 1.15.1** (`cluster.sh up
--karpenter`), the same path the one-click stack's `NestedVirtSandboxes`
and `NitroSandboxes` options use. Two more AWS facts shape the run:

- A machine cannot have nested virtualization and Nitro Enclaves at once.
  So the KVM and Nitro pools are separate, and the run makes the Nitro pool
  only after the KVM pool's machines are gone.
- The chart's `worker.firecracker` is one setting for the whole install
  (plan §4.4). So the KVM and Nitro phases are two installs, one after the
  other, on the same cluster. One install cannot have both kinds of pool.
- In `all`, KVM runs first, then Nitro, then confidential (which shares the
  Nitro pool). Why not Nitro first: if a Nitro step stops the run, the KVM
  phase has already given its full results; with Nitro first, that stop
  would end the run before KVM ran at all. The worker sizing that stopped
  run m2e-1206a is fixed (below, "Worker size"), and `nitro-node-room`
  stops a bad pool before any Nitro install.

## Scenario matrix

`must` is needed for a go. `should` is run with `M2E_SCOPE=all` (the
default) and skipped with `M2E_SCOPE=must`. `later` is not in this kit, and
says why.

### Node setup

| Item (result line) | Scenario | Tag |
|---|---|---|
| `kvm-node-setup` | Karpenter makes an m8i machine with nested virtualization, tagged with the run; it has `/dev/kvm` and the `vmx` flag, and no Nitro device | must |
| `nitro-node-setup` | Karpenter makes an m7i machine with Nitro Enclaves; after its one reboot it has `/dev/nitro_enclaves` and `nitro_enclaves.mempool=6G@0` on its kernel line. Pass or fail, `evidence/nitro-boot.txt` holds how its boots went (kernel line, boot entries, cloud-init's scripts and errors, cloud-final and nodeadm on both boots, the setup script's `aerolvm-nitro:` lines, the EC2 console output), and a FAIL line quotes the lines that say why | must |
| `kvm-node-room`, `nitro-node-room` | the worker pod the chart will ask for (the pool's first machine's allocatable memory, or Karpenter's plan if lower, less the Nitro pool unless it is in hugepages, and 1 GiB) is at least a quarter of the machine, and with the DaemonSets fits what that machine offers; if not, the run stops at the nodes step, before any install | must |
| `kvm-node-room-stack`, `nitro-node-room-stack` | `INFO`: would the one-click stack's worker pod for that type fit on that machine? | should |
| (core step `nitro-nodes`) | the Nitro pool is made only once no KVM machine is left | must |
| - | the one-click stack's `NestedVirtSandboxes` and `NitroSandboxes` options end to end (CloudFormation) | later: needs a published release with the chart; the kit applies the same NodeClass shapes from the commit |
| - | the managed node group path for Nitro (`cluster.sh --nitro`) | later: Karpenter is the shipped path |
| - | EKS Auto Mode for M2 | not possible (table above) |

### Install

| Item | Scenario | Tag |
|---|---|---|
| (core `*-install`) | the chart in cluster mode with one Firecracker pool, 3 workers Serving in 2 zones | must |
| `verify-kvm`, `verify-nitro`, `verify-conf` | `aerolvm k8s verify` passes. `verify-kvm` and `verify-nitro` probe from gVisor and from a VM in the pool (`--probe-runtimes gvisor,<vm runtime>`). `verify-conf` checks the confidential pool's setup and the gVisor wall only (`--probe-runtimes gvisor`): a probe runs a command in its sandbox, and a sealed sandbox refuses exec (run m2e-1208a's `verify-conf` failed on it). So a `verify-conf` PASS says nothing about the sealed pool's own network wall: `conf-wall` (in `conf-proof`) tests that, from inside a sealed sandbox | must |
| `*-runtimes-line` | verify's per-pool runtimes line (T13-B) names the pool, its VM runtime and its backend: `Firecracker on kvm`, `on nitro`, `on nitro, confidential` | must |
| `*-preflight` | every worker's preflight prints `offers:` with the VM runtime, and its device checks are ok (`kvm`, `nested virt`; or `nitro enclaves`, `nitro memory pool`, `nitro kernel`) | must |
| `*-runtimes-table` | `GET /v1/runtimes` says what the runtime table says (snapshots, pause, moves, warm pool; confidential only on the confidential install) | must |

### Speed (N1)

| Item | Scenario | Tag |
|---|---|---|
| `kvm-n1-spa` | SP-A's bench from a pod (`../m2/spa-pod.sh`): cold, template, warm pool, pause/resume. Its verdicts: warm create p50 under 100 ms (end to end, as the client sees it), every pause/resume cycle intact. The line gives both verdicts and each worker's agent (sandboxd, 500m) CPU over the bench: how many of its 100 ms periods it was throttled in, and for how long. `evidence/kvm-n1/spa.txt` has every create's stages in short: each Server-Timing stage's p50 and p90 for the cold, template and warm creates (`SPA warm stage svc_persist p50=...`), and the client round trip, the worker's time and the cluster's cost the same way. `evidence/kvm-n1/cpu.txt` has each worker's agent and runtime CPU counters before and after the bench, and `cgroup.txt` its cgroup2 mount (`favordynmods`) and the VMs' cgroup | must (fewer cycles with scope must) |
| `kvm-n1-spa-split` | `INFO`: where the warm p50 went: the worker's time (its `create` stage) and the cluster's cost (`cluster_place` + `cluster_reserve` + `cluster_promote` + the hop, `cluster_forward` less `create`), each as a p50. The two overlap by `cluster_promote` (it runs on the worker, inside `create`), so they do not add up to the end-to-end p50. A warm miss of the 100 ms bar then shows whether the VM path or the cluster path grew. With no warm hit, the line says so | should |
| `kvm-n1-diag-order`, `kvm-n1-diag-wal`, `kvm-n1-diag-io` | `INFO`, only with `M2E_SPA_DIAG` or `M2E_SPA_WAL_WARM`, and never a verdict: each ungraded comparison warm phase that ran (before pause/resume; after the graded phase) beside the graded one, with its client and row-insert p50s and the insert's `store_insert_wait`, `_exec`, `_commit`; how much of each worker's WAL was in the page cache at each warm phase's first hit, counted by walcore (and, for the phase after the graded one, before and after its WAL read); with `M2E_SPA_DIAG`, each worker's samples in short, phase by phase: the node's Dirty memory and sandboxd's share of it, the node's io pressure, and sandboxd's own memory (anon) and the page cache charged to it (file) against its limit (memory.max). The cgroup's whole use is not given: page cache can fill it to the limit (992 of 1024 MiB during m2e-1210a's pause/resume). For the warm insert wait: 7.1 ms warm against 0.4 ms cold in m2e-1209b, and a graded warm p50 of 103.8 ms in m2e-1210a | should |
| `kvm-n1-diag-early`, `kvm-n1-diag-cycles`, `kvm-n1-diag-graded`, `kvm-n1-diag-after`, `kvm-n1-diag-whole` | `INFO`, only with `M2E_SPA_DIAG`, one a phase the bench marked (`SPA [TAG] MARK <name> start\|end <epoch>`): the disk reads charged to sandboxd's cgroup in that phase (io.stat), and per warm create in a warm phase; beside them, all reads of the state volume's disk by any reader and the time they took (`/proc/diskstats`, not only sandboxd's); the file pages it read back after reclaim (`workingset_refault_file`); how long it was throttled; and how much of each worker's WAL was in the page cache at the phase's first and last sample. A count is the change from the last sample before the phase's start to the first after its end, so up to two seconds more on each side; with no sample past an edge it is `?`, never a part of the phase. Each worker's number follows the sum; `?` where a worker's samples do not have it, and then the sum is "at least" the others', with no per create figure (`unknown` when no worker has it). The samples are in `evidence/kvm-n1/io-<pod>.txt`, and what walcore said when it was copied in is in `walcore.txt`. With no MARK line (a bench from before them), one line, `kvm-n1-diag-whole`, for all the samples | should |
| `kvm-n1` | cold, burst of 10 and exec round trips (`vm-bench.sh`), p50/p90/p99 by `../m4/n1-stats.py` | must |
| `nitro-n1`, `nitro-n1-cold-bar` | cold, burst, exec; cold p50 under 2 s (SP-B's bar), with no cold create failed (a p50 is of the creates that worked) | must |
| `nitro-n1-parked` | the bench's warm creates (the parked pool's image and shape, one every 5 s or so) come from the pool: at least the warm count less 2 (18 of 20), since the pool holds 2 VMs and refills one after each claim, so a refill has 10 s or more before the pool runs dry and every create should hit; none is a `FAIL`. The detail gives the hit and miss p50s apart, and, for the hits, the p50 of the claim (`fc_parked`) and of the claim-time egress install (`fc_egress`); `evidence/nitro-n1/parked-stages.txt` has each hit's two stages. Each worker's `aerolvm_nitro_pool_*` counters and parked-pool log lines go to `evidence/nitro-n1/parked-pool-<worker>.txt`, and the pool's events, counted from those lines, to `parked-pool-counts.txt`: what a create met (a hit, a miss, a skip) in the warm phase only, what the pool did (waiting for the egress floor, a failed boot, the Nitro limits) over each worker's whole log. A `FAIL` line ends with `why:` and what the lines name, such as `gated: waiting for the egress floor and node guard (<worker>)` or `skipped: egress x20`. A `shape` skip, a create of a shape the pool holds no VM of (the bench's cold, burst and exec creates), is counted but is never a reason | must |
| - | confidential cold create time | should: in `conf-proof`'s evidence (creates.log), not graded |

### Features

| Item | Scenario | Tag |
|---|---|---|
| `kvm-devshm`, `nitro-devshm` | a VM's `/proc/mounts` has one `/dev/shm`: a tmpfs with `nosuid`, `nodev`, `noexec` and `size=65536k` (the 64 MiB a container gets); a write there reads back; and `/dev/mqueue` is an `mqueue` mount (#1661). Python's multiprocessing, Chromium and PostgreSQL need it. A VM that gives no answer is `NOT-PROVEN`; `evidence/devshm.txt` has every answer | must |
| `kvm-pause-resume` | both calls answer 2xx and the sandbox is `stopped` in between (a refused or empty stop never passes); after a 20 s pause and the start, the same boot ID, and a counter that went on from where it was (it must have grown: a count that has not moved is read again 2 s later, and a counter that died in the stop fails) but missed the pause. The counter is a process writing to `/dev/shm`, or to `/tmp` on an older guest that mounts no `/dev/shm` (both memory); with none running, `NOT-PROVEN` and why | must |
| `kvm-snapshot` | a snapshot of a VM with a file; a new VM from it has the file | must |
| `nitro-stop-start-disk` | both calls 2xx, `stopped` in between; the start boots again from the kept disk: the file is there, a new boot ID | must |
| `nitro-no-snapshot`, `nitro-min-memory`, `nitro-odd-memory` | clean refusals: a snapshot, 128 MiB, 513 MiB, each with the product's own words for it (`runtime not yet implemented on this build`, `needs memory_mb to be an even number, at least`) | must |
| `nitro-cap` | past one worker's Nitro budget (5 VMs per vCPU, or the memory pool), a capacity refusal; every VM before it still answers | should |
| - | Nitro memory snapshots, pause or live moves | not possible (AWS limit); covered by the refusals |

### Cluster, across nodes

Each runs for both VM runtimes (`kvm-*` and `nitro-*`), except where a row says one.

| Item | Scenario | Tag |
|---|---|---|
| `*-zones` | a VM on a worker in each of the two zones, each answering | must |
| `kvm-failover` | a `failover.policy=recreate` VM; its worker pod deleted; made again on another worker | must |
| `nitro-recreate-refused` | a `failover.policy=recreate` create on Nitro is refused with 400 and the product's reason: its runtime supervisor could not stop a Nitro VM alone if the node lost the cluster (a Nitro VM's CPUs are in no cgroup of the node), and a recreated copy could run beside it (`Service.refuseUnfencedRecreate`, on every node that writes the lease file, as Kubernetes workers do). The API returns the first 200 bytes of a message (`pkg/api/apihttp/classify.go`), which end before the words in parentheses, so the check matches `failover.policy=recreate is not available for runtime "firecracker-nitro" on this node` and `its runtime supervisor could not stop such a sandbox alone` (run m2e-1208a failed the right answer on the cut-off words). A VM made is a `FAIL`, as is any other answer | must |
| `*-drain` | the drain can start: a Serving worker to drain (a `FAIL` when there is none). After the uncordon the kit waits (15 minutes at most) for the new worker on that machine, or, if Karpenter removes the empty machine (run m2e-1207b), on another one with the pool back to size | must |
| `kvm-move-memory` | a worker's machine cordoned (decommission): the VM moves with its memory (same boot ID, the counter went on; with no counter running, `NOT-PROVEN` and why) | must |
| `nitro-drain-no-policy` | the same drain on Nitro, with a VM that has no failover policy (Nitro refuses recreate VMs): the product does not move it (decommission tells its owner and stops it at the deadline), so its placement still names the drained worker, or, once the operator deletes the node, is orphaned from it (no owner, `orphaned`, `orphaned_owner_node_id` the drained worker). Moved elsewhere is a `FAIL`; a placement that cannot be read is `NOT-PROVEN`; its status is written down | must |
| `*-egress`, `*-egress-control`, `*-egress-imds`, `*-egress-kubeapi`, `*-egress-other-worker`, `*-isolation-vm-to-vm`, `*-egress-block-all` | a VM reaches a public site over HTTP and over TCP (the controls: without them a block proves nothing, and the TCP checks say `NOT-PROVEN`), but not the instance metadata service (by a TCP connection: the machines require IMDSv2 tokens, so an HTTP GET gets 401 even when it reaches it), the Kubernetes API, another worker's pod, another VM on its worker, and a `network_block_all` VM reaches nothing. `*-egress` is the check as a whole: no two Serving workers (`FAIL`), or a control that reached nothing (`NOT-PROVEN`) | must |
| `*-default-runtime` | a create with no runtime gets `gvisor` (the install's default), never the VM runtime (#1635) | must |
| `*-lost-worker` | a worker pod force-deleted with two VMs running leaves nothing of the old pod on its machine: no mount, pod folder, cgroup, process or Firecracker process, and on Nitro none of its parked VMs (claimed or not). The two VMs are 768 MiB, a shape no pool holds, so their processes carry their sandbox IDs; the parked VMs are found by the `nitropark-` IDs the machine ran before the delete, read twice (after the creates and just before the delete, so a refill between them counts too) and written to the evidence file. On Nitro, a read that did not run, or two reads that found none (the pool holds 2), make it `NOT-PROVEN` unless something else was left. KVM has no parked pool and reads none | should |
| `*-lease`, `*-lease-fence`, `*-lease-cleanup`, `*-lease-agent` | the worker's sandboxd daemon stopped (SIGSTOP, `pkill -fx sandboxd`: the daemon only, not the egress gateway or the daemon's own children, which run the same binary): its recreate VM is frozen by the runtime supervisor once its lease runs out, while the cluster makes it again elsewhere; once sandboxd runs again, the old copy goes. `*-lease` is the check as a whole (no worker or no sandbox: `FAIL`; skipped with scope must); `*-lease-agent` is `INFO`: the worker's containers while its sandboxd was stopped. KVM only: on Nitro, `nitro-lease` is `INFO` and nothing more, since the lease fences only recreate VMs and Nitro refuses those (`nitro-recreate-refused`) | should |
| - | a cut-off worker by network policy (M4's ClusterNetworkPolicy cut) | later: that cut is an Auto Mode feature in M4's proof; this run stops the agent instead |

### M3 confidential on the Nitro pool

Needs the run's own KMS keys (`kms-up`, `../m2/spb_kms_aws.py --keys
disk-env`: an issuer bucket, an OIDC provider, a role, a disk key and an env
key, with the policies the M3 docs give). `kms-down` schedules both keys'
deletion, and `down` does it again if a stop skipped `kms-down`.

| Item | Scenario | Tag |
|---|---|---|
| (core `conf-install`) | the chart in confidential mode, the KMS settings, and the cluster's issuer documents published where AWS STS reads them | must |
| `conf-info` | `GET /v1/confidential`: available, with the sealed profile | must |
| `conf-role-tag` | `PUT /v1/identity/roles/kms` allow-lists the role tag the run's role trusts | must |
| `conf-issuer` | the cluster's issuer documents are published again before any sandbox: once servers sign at cluster version 25 or later (`GET /v1/cluster/upgrade/signing`, saved to `evidence/issuer-signing.json`) and the JWKS reads the same twice, 35 s apart. When signing turns on, the leader replaces the first identity key: a JWKS copied before that leaves STS unable to check a guest's token, and the guest gets no disk key | must |
| `conf-wall` | the sealed pool's own walls, from inside a sealed sandbox: `aerolvm k8s verify --sealed-probe` with the run's `aerolvm-netprobe` image (by its digest, from the run's ECR), the run's ECR login for the worker's pull (`--sealed-probe-registry-auth-file`, a 0600 file that goes once verify is done), `--role-tag kms` and the run's role. The sandbox's own program tries the worker, another pod, the Kubernetes API and cloud metadata, and answers with an attestation document verify checks itself. Only verify's sealed line is read: PASS, `NOT-PROVEN` (verify's "not proven"), or FAIL. Expect `NOT-PROVEN` today, for two reasons. A server before #1704 has a toolbox port proxy that does not reach Firecracker ports. And this run's KMS guest is behind the egress gateway. verify reads the gateway's own refusals on DNS and ports 80 and 443, and counts its refusals at once of other ports (another pod's) only with the gateway's own record of each in the probe sandbox's audit; a refusal with no record (the gateway meters its records, and records a source, address and port once in five minutes) stays "not proven". `evidence/conf-wall.json` has all of verify's output, masked. The kit deletes the probe's sandbox again after verify, by the ID verify's line names or, if verify printed no line, by the ID of its stderr note. The local preflight runs the probe once on loopback first: a port that answers, one that refuses, and a silent UDP port that times out | must |
| `conf-image` | `python:3.12-alpine`'s digest read from ECR Public (a confidential create takes only an image named by digest) | must |
| `conf-create-cli` | `aerolvm create --confidential=sealed --sealed-env ... --env-key-file ... --role-tag kms --aws-role-arn ...` makes a sandbox | must |
| `conf-attest-release` | its audit log: at least one verified attestation and at least one token released after it (a refreshed token makes more) | must |
| `conf-no-exec` | an exec into the sealed sandbox is refused with the sealed profile's own message (a 409 alone could be "not running") | must |
| `conf-sealed-env`, `conf-sealed-env-release` | a sandbox made through the API with a box sealed as the SDKs seal it; its program gets the sealed value and sends its SHA-256, its boot ID and a marker it wrote on its new disk at first boot, to a presigned S3 link that is itself in the sealed env. The link is SigV4, for the run's region, and is tried from this machine first, as the program sends its PUT (with a Content-Type), and read back: run m2e-1208a's was SigV2, which S3 refuses for such a PUT | must |
| `conf-devshm` | the same `/dev/shm` and `/dev/mqueue` check in the sealed guest (#1664). No exec runs there, so the program sends what it finds with its first PUT | must |
| `conf-stop-start`, `conf-stop-start-release` | a stop and a start, both answering 2xx and stopped in between (as `*-stop-start-disk` judges them): KMS unwraps the disk key again, and the program runs again on the old disk (a new boot ID, the first boot's marker; a fresh disk fails) | must |
| `conf-move-disk`, `conf-move-release` | the sandbox's worker drained: it moves to another Nitro worker with its disk (the first boot's marker), is attested and released there, and runs again. `conf-move-release` counts the target's own records (`node_id`): a node keeps the records it writes and the audit read asks only live nodes, so the drained worker's are `coverage.missing` (saved to `evidence/conf-move-release-coverage.json`). The audit is read 1000 records a page, to its last page; a record that comes back twice counts once. A page that does not come back whole (an error, no list of records, a cursor already read), or a log still not ended after 10,000 pages or 15 minutes (`AUDIT_MAX_PAGES`, `AUDIT_MAX_SECONDS` in `proof.sh`), cuts the read short: a NOTE says why, and the item is NOT-PROVEN, never PASS | must |
| `kms-down` | the run's KMS pieces removed, both keys scheduled for deletion (`down` tries again if this fails) | must |
| - | the host-tamper legs (another box, no box, an unknown agent, the open profile, the PCR20 hand-off) | later: each needs a sandboxd restart with other settings or a host file edit; all passed on EC2 (run #3) |
| - | NitroTPM worker attestation (M3c) | later: the EKS AMI is not an attestable AMI |

### Leak check and teardown

| Item | Scenario | Tag |
|---|---|---|
| `leak-check` | after down, nothing of the run left in AWS: by its tags, by EKS's and Kubernetes' tags, and by each machine, volume and network interface ID the run recorded (`../m1/leak-check.sh --ids`) | must |
| `leak-check-kms` | the KMS pieces gone; both keys pending deletion, as expected (`../m2/leak-check.sh`) | must (confidential) |
| `cost` | the spend stayed under the stop | must |

### The run itself

| Item | Scenario | Tag |
|---|---|---|
| `up`, `build`, `base`, `*-nodes`, `*-install`, `*-verify`, `*-n1`, `*-features`, `*-cluster`, `*-off`, `kms-up`, `conf-proof`, `final`, `down` | every step ends without an error. A step that does not writes a `FAIL` line with its own name and exit code; a core step stops the run (a phase run then tears down), a check step's run goes on | must |
| `run-stopped` | the projected spend stayed under the stop; if not, the run stops, tears down, and writes this `FAIL` line | must |
| `not-proven-must` | `INFO`, at the end: the must items that are `NOT-PROVEN`, and any item with no row here | info |

### What cannot be tested on EKS, and why

- **Auto Mode for M2:** its NodeClass has no CPU option, no enclave option,
  no user data and no AMI choice.
- **KVM and Nitro pools in one install:** AWS forbids both on one machine,
  and the chart's Firecracker setting is install-wide. They are tested one
  after the other.
- **Nitro memory snapshots, pause, live moves:** AWS's limit. Only the
  refusals are tested.
- **Graviton or AMD Nitro machines:** the images are amd64 only and the
  Nitro guest kernel is x86_64 only.
- **Spot machines:** the pools are on-demand only.

## What it costs

From `cost.py` (on-demand, us-east-1, read on 2026-12-06: m8i.xlarge
$0.21168, m7i.xlarge $0.2016 an hour; EKS $0.10; public IPv4 $0.005; gp3
$0.08 per GB-month; KMS $1 a key-month, nothing while a key waits for
deletion). Two system m7i.xlarge machines run the whole time; one pool of 3
workers at a time. Planned is the run as expected; margin is every step
1.25 times as long; worst is nothing torn down by hand (AWS's timer ends the
machines at the TTL and deletes the cluster up to an hour later; the KMS keys
counted for their full 7-day wait); the stop is 1.15 times the margin,
rounded up; the ceiling is fixed.

| Run | Time | Planned | Margin | Worst (TTL) | Stop | Ceiling |
|---|---|---|---|---|---|---|
| `kvm` | 3.3 h | $3.80 | $4.63 | $6.55 (5 h) | $5.50 | $12 |
| `nitro` | 3.2 h | $3.54 | $4.30 | $6.40 (5 h) | $5.00 | $12 |
| `confidential` | 2.7 h | $3.03 | $3.65 | $5.76 (4 h) | $4.50 | $12 |
| `nitro confidential` | 4.1 h | $4.73 | $5.78 | $8.08 (6 h) | $7.00 | $12 |
| `all` | 6.0 h | $6.99 | $8.60 | $11.83 (9 h) | $10.00 | $12 |
| `all`, `M2E_SCOPE=must` | 5.0 h | $5.73 | $7.03 | $9.45 (7 h) | $8.50 | $12 |

By phase, inside `all`: core $0.50, kvm $2.24, nitro $1.99, confidential
$1.14, end $0.56, plus $0.50 for ECR, S3, Lambda and logs, and $0.05 for KMS.

The guards, as the M4 kit's:

- **A ceiling.** `up` refuses when the worst case passes `M2E_CEILING` ($12),
  and a run with `up` checks that before the local preflight builds anything.
- **A stop.** After every step the spend so far and the rest of the plan go
  to `.state/<name>/cost.log`, each step priced at the machines that ran
  during it. Past the stop, the run stops and tears itself down.
- **A cap on machines.** Each NodePool may hold at most 3 machines' CPUs.
- **A teardown on any stop.** A phase run tears itself down whatever stops
  it, from a copy of the kit made when it started, detached from the
  terminal.
- **A timer in AWS.** `cluster.sh up --teardown`: at the TTL, AWS's own
  Lambda ends Karpenter's machines and the node groups, then deletes the
  cluster. It does not touch the KMS keys: if a teardown is lost, they
  stay until a person removes them. The KMS leak check names them, and the
  worst case already counts each key for its 7-day deletion wait.
- **Tags.** Every machine (the EC2NodeClass tags), volume (the gp3 class)
  and the cluster carry `aerol:run` and `aerol:ttl`; the KMS pieces carry
  `owner=aerolvm-spike` and `aerol:run`.
- **Leak checks** after down (above). Anything left fails the run.
- **Masking.** Every line the run writes to its log, its results and its
  evidence files has each 12-digit number written as `<account>`, masked
  before any cut. What the shared helpers write (verify, creates.log,
  diagnostics) is masked in place after every step and on exit.

## How to run it

You need: AWS credentials for the test account, the artifact bucket
(`make itest-artifacts-init`), AWS CLI 2.34.35 or newer, `kubectl`, Helm 3.8
or newer (`HELM=`), `terraform`, `jq`, `go`, `git`, `python3`, `dig`, `nc`, `curl`, `perl`
and bash 4 or newer. The confidential phase's KMS helpers need boto3: they all
run on `AEROL_PYTHON` when it is set, else on `python3`, and a run that makes
KMS pieces (kms-up) or uses the presigned link (conf-proof) refuses to start,
before anything is paid for, when that python has no boto3. A dry run refuses
the same way. `down` and `teardown` always run: without boto3 they write a loud `FAIL kms-down` and
exit 6, and the KMS leak check (AWS CLI) still lists what is left. The
Nitro phases need AerolVM's guest files, checked against the commit's pins
before anything is paid for:

```bash
gh run download <Nitro guest run> -n dist-nitro-guest-kernel -n dist-nitro-guest-image -D /tmp/guest
```

Then, from a checkout of the commit under test:

```bash
cd integration-tests/k8s/m2-eks

# Free: the cost table, and every call printed without making anything.
./m2-eks.sh m2e-1 estimate all
DRY_RUN=1 ./m2-eks.sh m2e-1 all

# A run (after the owner says yes). It tears down at the end.
HELM=<helm 3.8+> ./m2-eks.sh m2e-1 kvm
M2E_GUEST_DIR=/tmp/guest HELM=<helm 3.8+> ./m2-eks.sh m2e-2 nitro confidential

# If a run was kept (M2E_KEEP=1) or a teardown did not finish:
./m2-eks.sh m2e-1 down
```

Before anything is paid for, the local preflight builds and tries every
local tool the planned steps use, and refuses the run (exit 2) if one
fails, saying which: the local commands, `cost.py` as the cost check runs
it, `../m4/n1-stats.py` (the `*-n1` steps), the aerolvm CLI (verify,
conf-proof), envbox-seal (conf-proof: a test env sealed to a throwaway
P-256 key and opened again), a SigV4 presigned link made offline (conf-proof),
kvm-n1's diagnostics (with `M2E_SPA_DIAG` or `M2E_SPA_WAL_WARM`: walcore,
built for the workers and checked to be a linux/amd64 program, and built
for this machine and run on a file just written and read back, which it
must count as cached in one of three tries; the samplers, the per-phase briefs and the bench scripts on canned
input),
and AWS credentials that outlast the run (kms-up, conf-proof: the planned
minutes x 1.25, and 30 more). Credentials the CLI renews by itself report
only their current expiry, so a short one is judged by the profile's kind
(`creds_kind.py`, which reads the AWS config and the SSO and login token
caches, prints no secret, and makes no network call): SSO lasts until its
session ends (its cached token's `expiresAt`); with a refresh token the CLI
renews it until the session ends, which the cache does not say, so it
passes with an INFO line. A profile set up by `aws login`
(`login_session`) renews the same way, with its cached refresh token, so
it passes with an INFO line too; with no refresh token in its cache it is
refused. `credential_process`, web identity and container credentials
renew. A role is judged by its
source, followed as the CLI follows it (`source_profile`, through a chain,
or `credential_source`): the CLI assumes the role again only while the
source works, so a role over SSO lasts until that SSO session ends, and a
role over long-lived keys or instance credentials renews. On an EC2
machine with no profile or environment setting that gives credentials, the
CLI uses the machine's own instance credentials, which renew; only a call
to the instance metadata service would show that, so the preflight counts
them only with `M2E_CREDS_SOURCE=imds`, and otherwise refuses and says to
set it. With `AWS_EC2_METADATA_DISABLED=true` the CLI does not use them,
so the setting does not count then. Static session
credentials (a session token in the environment or a file, a role with
MFA, or a role over them) and a kind it cannot tell (a loop, a missing
source) are refused.
`M2E_CREDS_RENEW=1` says they renew. It builds the kit's binaries once, into
the run's folder; the steps (and verify) never build mid-run. A dry run
runs it for real (only the cluster and AWS calls are stubbed, and it reads
no credentials), so `DRY_RUN=1 ... all` fails where a paid run would.
Cleanup and bookkeeping alone (`down`, `teardown`, `kms-down`, a `*-off`,
`estimate`, `final`) run none of it: cleanup always runs. Runs m2e-1207b
(no boto3) and m2e-1208a (an envbox-seal build that could not work) each
died hours in on a local tool. `M2E_PREBUILT=<dir>` takes envbox-seal,
aerolvm, aerolvm-netprobe, walcore and walcore-host from `<dir>` instead
of building them, for the kit's tests and dry
runs only (a paid run that spends refuses it; cleanup steps alone run with
it set); they are tried all the same.

Exit codes: 0 no `FAIL`; 2 refused (a bad setting, the gate, guest files
that are not the commit's, an old AWS CLI, the local preflight); 3 past the ceiling; 5 stopped by
the stop; 6 something left, the leak check could not run, or a spend past
the stop; 7 a check failed; any other code is a core step that failed (the
run is torn down); 129, 130, 143 a hangup, Ctrl-C or TERM. A `NOT-PROVEN`
line changes no exit code. But a `must` item that is not proven is not a
go, so the run ends by naming them: an `INFO not-proven-must` line in
`m2.txt`, and the same on screen. An item the matrix has no row for is
named too, as `<item>(no-row)`: nobody said it may be skipped.

Settings (each is checked before anything runs):

| Setting | Default | What |
|---|---|---|
| `M2E_SCOPE` | `all` | `must` skips the `should` scenarios and runs fewer cycles |
| `M2E_CEILING` | 12 | the worst case `up` allows, in USD |
| `M2E_COST_LIMIT` | from the plan | the projected spend that stops the run |
| `M2E_TTL_HOURS` | from the plan | when AWS's timer tears the run down |
| `M2E_WORKERS` | 3 | workers (and machines) per pool |
| `M2E_KVM_TYPE`, `M2E_NITRO_TYPE`, `M2E_SYSTEM_TYPE` | m8i.xlarge, m7i.xlarge, m7i.xlarge | machine types |
| `M2E_NITRO_POOL` | 6G@0 on an xlarge | the Nitro memory pool |
| `M2E_GUEST_DIR` | none | the Nitro guest files (needed by `nitro` and `confidential`) |
| `M2E_DB_WAL_LIMIT` | unset | the KVM workers' store WAL size limit, in bytes (`worker.database.walSizeLimit`; off, as the chart ships it). `0` cuts the WAL back after each checkpoint, so the warm creates after pause/resume read nothing back from disk. The `kvm-install` line says when it is on |
| `M2E_N1_COLD`, `M2E_N1_WARM`, `M2E_N1_BURST`, `M2E_N1_EXEC` | 20, 20, 10, 20 | N1's counts |
| `M2E_SPA_CYCLES`, `M2E_SPA_IDLE` | 40, 20 | SP-A's pause/resume cycles |
| `M2E_SPA_DIAG` | 0 | 1: `kvm-n1` also runs an ungraded warm phase right after the template creates, before pause/resume (its lines `SPA EARLY`), and samples each worker every second from its runtime container (`evidence/kvm-n1/io-<pod>.txt`): the node's Dirty memory and io pressure, the state volume's disk, and sandboxd's cgroup (memory.stat's anon, file and refaults, io.stat's reads, cpu.stat's throttling), the WAL's size and how much of it is cached (walcore, copied into each worker on `kubectl exec`'s stdin). The report cuts the samples into the bench's phases. About a minute more, inside the step's 30-minute budget (cost.py unchanged) |
| `M2E_SPA_WAL_WARM` | 0 | 1: `kvm-n1` adds an ungraded warm phase after the graded one (its lines `SPA WALWARM`), with each worker's store WAL read into memory in its agent container during that phase's 30 s settle (its counted creates come after the settle; each look at the WAL is cut at 8 s and the read at 10 s, so all three end inside the settle). The graded phase is only looked at. About a minute more |
| `M2E_KEEP` | 0 | 1 keeps the cluster when the run stops |
| `M2E_CREDS_RENEW` | 0 | 1 says the AWS credentials renew themselves: the preflight does not judge their expiry |
| `M2E_CREDS_SOURCE` | unset | `imds` says the CLI's credentials are this EC2 machine's own instance credentials, which renew; a profile or environment setting that gives credentials still comes first |

## Known risks for the first live run

- **The counter and `/dev/shm` (run m2e-1207a).** `kvm-pause-resume` and
  `kvm-move-memory` failed with the same boot ID before and after, but an
  empty counter: it wrote to `/dev/shm`, and the Firecracker guests of that
  run mounted none. Since #1661 (KVM and Nitro direct) and #1664
  (confidential), every Firecracker guest mounts `/dev/shm` and
  `/dev/mqueue` as a container has them, and `kvm-devshm`, `nitro-devshm`
  and `conf-devshm` check it. The counter goes to the first of `/dev/shm`
  and `/tmp` that is a tmpfs, so it still runs on a guest from an older
  template, which has only `/tmp`. It waits up to 10 s for its first
  count, and says why when none starts.
- **The Nitro machine's first boot (run m2e-1207a).** `nitro-node-setup`
  failed: the machine joined about 80 s after its NodePool, with no pool on
  its kernel line and no reboot. cloud-init dropped the user-data part:
  `nitro-node.sh` had a section sign (U+00A7) in a comment, and
  cloud-init 22.2.2 drops a part with a character from U+0080 to U+00FF
  (one from U+0100 up is written, but as escape text). The script is fixed
  in #1663; `evidence/nitro-boot.txt` now shows how the boots went either
  way.

- **Worker size.** Live run m2e-1206a stopped at `kvm-node-room`: its
  m8i.xlarge offered 14052 MiB to pods, and the worker pod, then sized at
  92% of the 16 GiB machine less 1 GiB, asked for 14049 MiB, which left 3
  MiB for the DaemonSets. The operator now sizes the worker pod from the
  pool's `machine.allocatableMemoryMiB` less 1 GiB, and the kit reads it
  from the pool's first machine at the nodes step: the smaller of what
  that machine offers and what Karpenter plans a new one to offer (it buys
  the other two by its plan), less the Nitro memory pool on a Nitro
  machine. The kernel still counts the pool (spike SP-B: with a 6 GiB pool
  an m7i.xlarge still counted 15705 MiB), and the kubelet offers it to
  pods unless it is hugepages, so it comes off, except when the node's
  hugepages capacity already holds it. Which of the two it is has not been
  recorded yet: the node evidence now has MemTotal, HugePages_Total and
  CmaTotal. `*-node-room` checks that the worker pod is at least a
  quarter of the machine and that it and the DaemonSets fit what the
  machine offers, before any install, and
  `*-node-room-stack` (`INFO`) says whether the one-click stack's figure
  for that type (`packaging/eks/aerolvm-eks.yaml`, `WorkerMachine`) would
  fit there too.
- The parked pool takes a create whose egress policy is only addresses,
  the private-range deny list (`worker.blockPrivateByDefault`) included:
  the claim puts the rules on the VM's address before the env (run
  m2e-1207b skipped all 20 as `egress` before that fix). A block-all or
  hostname policy still boots cold. If `nitro-n1-parked` fails, its line
  ends with `why:` and what the workers' parked-pool log lines name (a
  skip and its reason, for one), and
  `evidence/nitro-n1/parked-pool-<worker>.txt` holds each worker's
  `aerolvm_nitro_pool_*` counters and those lines.
- The sealed env carries a presigned link (about 1.5 KB). If a box that
  size is refused, `conf-sealed-env` fails with the server's message.
- The preflight and verify lines are read by pattern; a changed wording
  shows as a `FAIL` with the line quoted, not a silent pass.

## Sources

- EKS Auto Mode NodeClass: https://docs.aws.amazon.com/eks/latest/userguide/create-node-class.html
- Karpenter NodeClasses (v1.15): https://karpenter.sh/docs/concepts/nodeclasses/
- Karpenter v1.15.1 EC2NodeClass CRD: https://github.com/aws/karpenter-provider-aws/blob/v1.15.1/pkg/apis/crds/karpenter.k8s.aws_ec2nodeclasses.yaml
- EKS Nitro Sandboxes setup: https://docs.aws.amazon.com/eks/latest/userguide/sandboxing-isolated-setup.html
- EC2 nested virtualization: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nested-virtualization.html
- EC2 Nitro Sandboxes: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-nitro-sandboxes.html
- Managed node groups and nested virtualization: https://github.com/aws/containers-roadmap/issues/2784
- KMS pricing: https://aws.amazon.com/kms/pricing/
- Instance prices: https://instances.vantage.sh/aws/ec2/m8i.xlarge, https://instances.vantage.sh/aws/ec2/m7i.2xlarge
