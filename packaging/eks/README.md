# One-click EKS stack

`aerolvm-eks.yaml` is a CloudFormation template that makes a new EKS cluster
and installs AerolVM in cluster mode on it. The customer docs are
`docs/src/content/docs/kubernetes/eks.mdx` (the "One-click EKS" page).

## What it makes

| Part | Made by | Notes |
|---|---|---|
| VPC, 3 public + 3 private subnets, 1 NAT gateway | CloudFormation | One NAT keeps it cheap; its zone is a single point for outbound traffic. |
| IAM roles: cluster, node, Karpenter, EBS CSI, installer, helper | CloudFormation | Karpenter's role is its reference policy, limited to this cluster's tags; the installer's delete rights are limited the same way. |
| EKS cluster, 3 system machines (managed node group), add-ons, access entries | CloudFormation | IMDSv2 with hop limit 1 everywhere. VPC CNI with network policy on. |
| cert-manager, Karpenter, the worker NodePool, the AerolVM chart | The installer (CodeBuild) | Same steps as `docs/.../kubernetes/production.mdx`. |
| The server disk classes `aerolvm-gp3` and, with `RaftLogDisk` io2, `aerolvm-io2` | The installer | See "The servers' Raft log disk" below. |
| A first gVisor sandbox, then `aerolvm k8s verify`. In managed mode, no sandbox: `aerolvm k8s verify --no-probes`, or no verify on a CLI without that flag | The installer | The verify result is the `InstallCheck` output. It does not fail the stack. |
| With `NitroSandboxes` Enabled: Nitro worker machines and a first Firecracker VM on Nitro | The installer | See "Firecracker on AWS Nitro" below. |
| In managed mode only: two KMS keys, the enrollment token's secret and the Lambda that takes its fingerprint, the cluster's IAM OIDC provider, and the data ring's role. With a public name, the AWS Load Balancer Controller's role and its Pod Identity association. With AWS roles for sandboxes, the sandboxes' issuer bucket and its policy, its OIDC provider, the gateways' writer role, and the Lambda that seeds the bucket | CloudFormation | See "Managed mode" below. |
| In managed mode only: the chart as a remote cell, approver-policy (the guard on the cell's root CA), and with a public name the AWS Load Balancer Controller, which makes an internet-facing Network Load Balancer | The installer | See "Managed mode" below. |

## Worker size

Each worker pod asks for nearly its whole machine. The chart is told each
pool's `machine.allocatableMemoryMiB`: `AllocMiB` in the template's
`WorkerMachine` map for the m7i, `NestedAllocMiB` for the m8i of the same
size. Each is what the stack's Karpenter (`vmMemoryOverheadPercent` 0.04)
expects a new machine of that type to offer to pods: its memory less 4%,
less the kubelet's reserve on the EKS AL2023 image (11 MiB per pod plus
255 MiB, and 100 MiB for evictions), with the pods from nodeadm's
`instance-info.jsonl`. The worker pod asks for that less 1 GiB, which is
left for the DaemonSets. On Nitro machines the installer takes the memory
pool off too: the kernel still counts it, and the kubelet offers it to pods
unless it is hugepages; either way the pods can have about the 4% plan less
the pool.
`TestEKSStackWorkerAllocatable` checks every figure against that rule
and against the docs' table (`kubernetes/node-pools.mdx`).
The installer passes the field only when `helm show crds` for the chosen
release lists it (from 0.7.8): a server-side apply (Helm 4, `kubectl apply
--server-side`) refuses a field the CRD does not have. Without it (0.7.7 and
older), the operator sizes the worker pod the old way, which fits an m7i.
The Nitro and nested options need the field, so such a release stops them
before any machine is bought.

Live run m2e-1206a found the old sizing (92% of the machine less 1 GiB)
too big for an m8i.xlarge: it offered 14052 MiB, and the worker pod asked
for 14049 MiB, which left 3 MiB for the DaemonSets.

## The servers' Raft log disk (`RaftLogDisk`)

On by default as gp3. Each server gets a second disk that holds only its
Raft log: the chart's `cluster.servers.logStorage`, which sets sandboxd's
`SB_RAFT_WAL_DIR`. The owner first chose io2 (2026-12-09), then, seeing
its cost ($1,185 a month for three servers), made gp3 the default, with
io2 one setting away.

- **The bench.** A commit waits for a log write on the leader and then on a
  follower. On the cell bench (F37 in `plans/kubernetes-v2-architecture.md`,
  runs bench-p99-1 to -7, `integration-tests/k8s/cellbench.sh`, a 40 GiB
  log volume): a gp3 disk of its own at 3,000 IOPS and 125 MB/s
  (bench-p99-6, `AEROL_BENCH_SERVER_WAL_DISK=gp3:3000`) reached 98.3% of
  applies within 25 ms at 996 creates a second, no better than sharing the
  root disk (98.4% at 1,001). An io2 disk of its own (bench-p99-5,
  `io2:6000`) was the only layout that met the Raft commit target: 99.2% at
  1,354. The installer's `RAFT_LOG_GIB` (40) and `RAFT_LOG_IO2_IOPS` (6000)
  are those figures. The bench's servers also had 16,000 IOPS root disks;
  the stack's data disks are `aerolvm-gp3` at gp3's baseline (3,000 IOPS).
- **When io2.** A big cluster (around 1,000 creates a second or more), or a
  Raft commit p99 that must stay within 25 ms. gp3 keeps the log's writes
  apart from the rest for $3.20 a month a server.
- **The values.** `gp3` gives the log claim the stack's own `aerolvm-gp3`
  class (gp3, encrypted, WaitForFirstConsumer, reclaim Delete, no `iops` or
  `throughput`, so gp3's included 3,000 IOPS and 125 MB/s), the class the
  data disks use. `io2` adds the class `aerolvm-io2`: the same provisioner,
  binding, expansion, reclaim policy and encryption, with `type: io2` and
  `iops: "6000"`. The installer writes `/tmp/values-raft-log.yaml` and
  passes it after the stack's own values. `Disabled`, or no
  `RAFT_LOG_DISK` at all (an Install whose properties predate the option),
  passes nothing: helm gets what it got before the option.
- **The release.** The field is new in 0.7.8. A release whose CRD lacks
  `logStorage:` (`helm show crds`) gets neither the class nor the values,
  and InstallCheck ends with "the Raft log is on each server's data disk".
  The install does not stop.
- **Existing stacks.** The operator lays out a server's claims once, when it
  makes the server (`ensurePVC` in
  `operator/internal/controller/cluster_controller.go`): the data claim's
  `aerolvm.io/raft-log-claim` annotation names the log claim, and the pod
  mounts what it names, whatever `logStorage` says later. So a stack update,
  whether it changes `RaftLogDisk` or brings an older stack to this
  template, adds no disk, removes none, restarts no server, and moves no
  log. Only a server made later follows the new setting
  (`TestEnsurePVCLaysOutTheRaftLogOnce` and
  `TestServerPodMountsItsRaftLogClaim` in the operator). sandboxd guards
  the same thing from its side: it records where its log is and refuses to
  start on any other place (`internal/raftlogdir`). On an update the
  installer reads the servers' data claims, and InstallCheck says how many
  name no log claim ("3 of 3 servers keep the Raft log on their data
  disk"); a failed read adds nothing. A later change keeps each server's
  log disk, gp3 or io2, and its cost. To move a running cluster to io2
  logs, make a new stack with `RaftLogDisk` io2.
- **Delete.** The installer waits for every `aerolvm-gp3` and
  `aerolvm-io2` volume to be gone before the cluster goes, because only the
  cluster's EBS CSI driver deletes them. A failed list counts as "not
  gone yet", so it waits, then warns.
- **Cost** (us-east-1 list prices on 2026-12-09, from the Amazon EBS
  pricing page, https://aws.amazon.com/ebs/pricing/): `gp3`, the default,
  is 40 × $0.08 = $3.20 a month per server (3,000 IOPS included), $9.60 for
  three. io2 is $0.125 per GB-month and $0.065 per IOPS-month up to 32,000
  IOPS, so one log disk is 40 × $0.125 + 6,000 IOPS × $0.065 = $395 a
  month, and three are $1,185.
  `TestEKSStackRaftLogDiskParameter` works these out from the installer's
  figures and checks that this file, the parameter and the docs say them.
- **Tests.** `integration-tests/safety/eks_stack_raft_log_test.go` runs
  the installer with each value, an old CRD, an update and a delete, and
  `TestChartEKSStackRaftLogValues` (`pkg/daemon`) renders the chart with
  the stack's values.

## Firecracker on AWS Nitro (`NitroSandboxes`)

Off by default. When it is `Enabled`, every worker machine is launched with
AWS Nitro Enclaves on and runs Firecracker VMs (the runtime
`firecracker-nitro`) next to gVisor sandboxes (plans/security-gaps-m1-m4.md
§4.3). With it `Disabled`, the stack installs exactly what it did before:
`TestEKSStackDefaultInstallIsPinned` pins every manifest, values file and
call to `integration-tests/safety/testdata/eks_stack/default_install.golden`.

- **The machines.** Karpenter makes them from the EC2NodeClass
  `aerolvm-nitro-workers`, which sets `enclaveOptions: { enabled: true }`.
  Karpenter's EC2NodeClass has that field in 1.15.1, the version the stack
  installs (its CRD, `karpenter.k8s.aws_ec2nodeclasses.yaml`), so no launch
  template of our own is needed. (Nitro
  Enclaves can only be set when a machine launches.) The NodePool
  `aerolvm-firecracker-nitro` labels and taints them
  `aerolvm.io/pool=firecracker-nitro`, so only the Nitro worker pool lands
  there.
- **Their first boot.** The user data is `nitro-node.sh` (this folder). It
  loads `br_netfilter`, makes sure the kernel is Amazon Linux 2023
  6.18.51-120.162 or later (the EKS 1.36 image has one; an older image gets
  `kernel6.18`), puts `nitro_enclaves.mempool=<size>@0` on the kernel line
  and reboots once. The kubelet starts only after the reboot, so the
  machine joins with the pool in place. It does not touch the PCIe slots:
  `sandboxd` grows them as VMs need them. The template holds a copy of the
  script in the installer (`nitro_node_script`), and
  `TestEKSStackNitroNodeScriptIsTheShippedOne` keeps the two the same: edit
  the file, then paste it into the heredoc. Keep it ASCII
  (`TestNodeUserDataIsASCII`): cloud-init 22.2.2 drops a MIME script part
  with a character from U+0080 to U+00FF, which is how live run m2e-1207a's
  Nitro machine joined with no pool (a section sign), and writes one from
  U+0100 up as escape text (`\u2014` for an em dash). On the boot after its reboot, its per-boot check writes
  `aerolvm-nitro: boot check:` to the console: whether the kernel came up
  with the pool.
- **The pool size.** `NitroMemoryPoolGiB`, or, at 0, the `NitroPool` of the
  worker type in `Mappings`: room for the most Nitro VMs the type may run
  (5 per vCPU) at AWS's smallest size (256 MiB), with each VM's 2 MiB
  control page and the 128 MiB each 8 more PCIe slots take, rounded up to a
  GiB. That is 6, 11, 22 and 43 GiB for the m7i.xlarge to 8xlarge.
  `nitro-node.sh` refuses a pool past three quarters of the machine.
- **The chart.** A second values file, `/tmp/values-nitro.yaml`, sets
  `worker.firecracker: { enabled: true, backend: nitro }` and replaces the
  worker pools with one, `firecracker-nitro`, that runs `gvisor` and
  `firecracker-nitro` on those machines. In cluster mode the Firecracker
  settings are one for every worker, so the stack cannot keep a plain gVisor
  pool next to it.
- **The release.** Before it buys a Nitro machine, the installer checks that
  the chart of `AerolvmVersion` has `worker.firecracker.nitroMode`. An
  older release stops the install with "NitroSandboxes needs a newer
  release".
- **The check.** After the gVisor sandbox, the installer makes one
  `firecracker-nitro` sandbox (three tries). Its result joins the
  `InstallCheck` output and does not stop the stack.
- **Machine types.** AWS Nitro Sandboxes run on M5 to M9, C5 to C9 and R5 to
  R9 machines (and more), not on metal. AerolVM's Nitro Firecracker and
  guest kernel are x86_64 only for now. The stack's four m7i types all fit;
  SP-B proved the m7i.xlarge.
- **Changing it later** swaps the worker pool: the operator retires the old
  pool's workers one zone at a time (moving what it can), and Karpenter buys
  the new machines.

## How the installer runs

The installer script is the `Installer` project's `INSTALLER_SCRIPT`
environment variable, and the buildspec only writes it to a file and runs
it. CodeBuild takes a buildspec of at most 25,600 bytes, and the script is
bigger: in v0.7.8 to v0.7.12 it was the buildspec, CodeBuild refused it, and
no stack from those releases could be made. `TestEKSStackFitsCodeBuild`
keeps the buildspec small and the script under 120,000 bytes (Linux caps
one environment string at 128 KiB).

CloudFormation cannot run helm or kubectl. The `Install` custom resource calls
the `Helper` Lambda, which starts the `<stack>-installer` CodeBuild build and
returns. The build answers CloudFormation itself (`respond` in the script),
because an install takes longer than a Lambda may run. A failed step answers
`FAILED` with the step's name, and prints the cluster's state to the log.

- **Create and Update** run the install path. It is safe to run again:
  everything is `apply` or `helm upgrade --install`. An upgrade is a stack
  update with a new `AerolvmVersion`.
- **Delete** removes AerolVM, then Karpenter's NodePools, then whatever
  Karpenter left: machines, launch templates and instance profiles. None of
  them belong to CloudFormation, and a machine holds its subnet, and an
  instance profile holds the node role.
- **NetworkCleanup** is a second custom resource on the same Lambda. Its
  delete runs after the cluster is gone and before the subnets are. It
  deletes network interfaces left `available` (from the VPC CNI or CodeBuild)
  and EKS's cluster security group if EKS kept it. Either one stops the VPC
  delete. The `DependsOn` lines set that order.

The installer runs in the private subnets and reaches the cluster's private
endpoint. So narrowing `ApiAccessCidr` never locks it out.

## Firecracker with nested virtualization (`NestedVirtSandboxes`)

M2 (a) of `plans/security-gaps-m1-m4.md` (§4.4). Off by default. With it
`Disabled`, the install is what it was: the step does nothing, helm gets
the same values, and `aerolvm k8s verify` probes from gVisor only.

- **The machines.** Karpenter makes them from the EC2NodeClass
  `aerolvm-nested-workers`: the gVisor workers' EC2NodeClass plus
  `cpuOptions: { nestedVirtualization: enabled }`, with `kvm_intel` loaded
  at boot too. Karpenter 1.15.1, the version the stack installs, has that
  field (its CRD, `karpenter.k8s.aws_ec2nodeclasses.yaml`) and keeps to
  machine types that support it. The NodePool `aerolvm-firecracker-kvm`
  labels and taints them `aerolvm.io/pool=firecracker-kvm` and buys the
  `m8i` of the size picked for `WorkerInstanceType`: the same CPUs and
  memory, and the type spikes S6 and SP-A ran on. One machine family per
  pool, so a VM's memory snapshot moves between any two of its workers. A
  machine cannot have nested virtualization and Nitro Enclaves both.
- **The chart.** `nested_values` writes `/tmp/values-nested.yaml`:
  `worker.firecracker: { enabled: true, warmPool: { depth: 4 } }` and one
  worker pool, `firecracker-kvm`, that runs `gvisor` and `firecracker` on
  those machines. In cluster mode the Firecracker settings are one for
  every worker (one worker pod template), so the stack cannot keep a plain
  gVisor pool beside it. The gVisor NodePool is still applied and buys
  nothing: no worker pool asks for its machines.
- **The release.** Before it buys such a machine, the installer checks that
  the chart of `AerolvmVersion` has `worker.firecracker.warmPool`. A release
  without it also lacks the vsock redial (#1491) and the toolbox logging
  that cannot block (#1493); without those SP-A lost paused VMs on these
  machines. It stops with "NestedVirtSandboxes needs a newer release".
- **The check.** `aerolvm k8s verify` probes from a Firecracker VM as well
  as from gVisor. Its result is the `InstallCheck` output and does not stop
  the stack.
- **Tests.** `integration-tests/safety/eks_stack_nested_test.go` runs
  `nested_workers`, `nested_values` and the install step against stub helm
  and kubectl. `TestChartNestedVirtEKSStackValues` (`pkg/daemon`) renders
  the chart with the stack's values.
- **The live check (M2 (a) on EKS).** It costs money: the owner says yes
  first. About $1.45 an hour (three `m7i.xlarge` system machines, three
  `m8i.xlarge` workers, the EKS cluster, the NAT gateway and the disks);
  about 1.5 hours end to end, so about $2.20. The default gp3 Raft log
  disks add about 1 cent an hour; `RaftLogDisk` io2 would add about $1.62.
  1. Create the stack as in "Testing it live" below, with
     `ParameterKey=NestedVirtSandboxes,ParameterValue=Enabled`,
     `ParameterKey=MaxWorkers,ParameterValue=3` and an `AerolvmVersion`
     that has this option. `InstallCheck` must read `passed`.
  2. Point kubectl at it with a kubeconfig of its own
     (`aws eks update-kubeconfig --kubeconfig <file> ...`), then from a
     checkout run SP-A's bench from a pod in the cluster:
     `KUBECTL="kubectl --kubeconfig <file>" integration-tests/k8s/m2/spa-pod.sh --api http://aerolvm-gateway.aerolvm-system:21212 --token aerolvm-system/aerolvm-admin/token --leg eks-m8i`.
     Go: `SPA-POD PASS`, that is, every pause and resume cycle intact and
     warm create p50 under 100 ms.
  3. A move: start a Firecracker sandbox with a counter running in it,
     find its worker (`/v1/cluster/placements/<id>`), and cordon that
     worker's machine. After the drain window (15 minutes) the operator
     moves it. It must answer on another worker with the same boot ID and
     a counter that kept counting, as in fckind's move proof.
  4. Delete the stack, and check that nothing tagged with it is left.

## Managed mode (`ApiUrl`)

In managed mode, Aerol runs the orchestrator, and this stack's cluster runs
only the gateways and workers (`plans/managed-sandbox-plane.md`, Phase 6
item 1). It takes five inputs, and either all five are set, or none:

- Aerol gives you four addresses with the enrollment token: the
  orchestrator's three (`ApiUrl`, `JoinUrl`, `LinkEndpoints`), and the
  address where the cell trades its token for its link (`EnrollUrl`).
- You paste the fifth, the one-time `EnrollmentToken` Aerol gives you.
  It is shown once. Never put it in a URL: a URL lands in browser
  history, proxy logs and screenshots, and NoEcho does not hide it there.

One more input is yours, and is not part of the five: `IdentityFileS3Uri`,
the `s3://` address of your identity file (#2819). It lists the identity
providers your people sign in with, and which groups get which role. A
remote cell has no admin token, and Aerol's orchestrator makes no API
tokens for it: its own gateways do, only for someone who signed in at one,
or who has a token already. So without the file nobody can sign in, and
nobody can make the cell's first token. The stack still installs the cell,
and its `NoSignIn` output says so. The file comes from S3, not from a
parameter: a file may be up to 1 MiB, a parameter 4096 characters, and an
SSM parameter 4 KB (8 KB advanced). It holds no secret, so it needs no
Secrets Manager.

The input check takes a managed stack (`TestEKSStackInputCheck`, case
"managed mode with the four addresses and a token"). It refuses a new managed
stack when:

- some of the five inputs are set but not all (the template's rule
  `ManagedModeHasAllItsInputs`, and the input check's `check_managed`);
- an address is not a plain `https://` address, or `LinkEndpoints` is
  not a list of `host:port` (`check_managed`);
- the AerolVM release cannot trade the token. Its chart must have
  `enrollmentTokenSecret`, which 0.8.0 is the first to have
  (`check_release`);
- `IdentityFileS3Uri` is set without managed mode, or with a release
  whose CLI has no `k8s install --identity-file`, 0.8.3 or older
  (`check_identity_file`);
- the identity file's object is not there, or this account may not read
  it, or it is over 1 MiB (`check_identity_file`, on every create and
  update, before anything paid is made). Its role may read that one
  object (`aerolvm-input-check-identity`). Without `s3:ListBucket`, S3
  answers a missing key 403, like a refused one; the message says both.
  A 403 is tried again for about 15 seconds first, while a new role's
  policy takes hold. A policy slower than that gets a file that is there
  refused; nothing is made or paid yet, so trying again is enough;
- only one of `Domain` and `AcmeDnsHost` is set (`check_edge`);
- with AWS roles for sandboxes on, this account's S3 Block Public Access
  has `BlockPublicPolicy` or `RestrictPublicBuckets` on (`check_issuer`).

The rules for an update are below the table.

A stack without the five inputs makes exactly what it made before
(`TestEKSStackManagedModeLeavesADefaultStackAsItWas`).

With the five inputs, the installer makes the cluster a remote cell:

- It hands the token to the cluster, once. After the cell has linked,
  the token is spent, and the installer does not put it back
  (`TestEKSStackManagedInstallKeepsTheTokenOut`,
  `TestEKSStackManagedInstallCases`).
- It installs the chart with a remote cell's values: gateways and
  workers here, and Aerol's orchestrator as theirs
  (`testdata/eks_stack/managed_install.golden`, which
  `TestEKSStackManagedInstallIsPinned` compares).
- With `IdentityFileS3Uri`, it copies the file from S3 before it touches
  the cluster, and gives it to `aerolvm k8s install --identity-file`,
  which checks it and puts it in the chart values
  (`testdata/eks_stack/managed_install_identity.golden`,
  `TestEKSStackIdentityFileInstallCases`). A missing object, a CLI
  without the flag, or a file the CLI refuses fails the stack with the
  reason. Its policy `aerolvm-installer-identity` may read that one
  object, and open it with a KMS key only through S3 and only for that
  object or its bucket (`TestEKSStackIdentityFileParts`).
- It guards the cell's root CA. cert-manager's own approval is off, and
  approver-policy lets only the operator get a CA under the root
  (`TestEKSStackIssuerGuardPolicies`, `TestEKSStackIssuerGuardInstall`).
- With a public name (`Domain` and `AcmeDnsHost`, which Aerol gives you),
  it installs the AWS Load Balancer Controller. The controller puts an
  internet-facing Network Load Balancer in front of the gateways. Then
  the installer waits for the edge's certificate
  (`TestEKSStackEdgeInstallCases`). Without a public name, the gateways
  get no public load balancer: they serve the API in plain HTTP, which
  must not face the internet.
- It waits for the cell to link to Aerol. A stack that does not link in
  time fails, and says how far its enrollment got. The wait ends before
  CodeBuild's own time limit (`TestEKSStackEnrolledWaitEndsBeforeTheBuild`).
- With AWS roles for sandboxes, it then waits up to 5 minutes for the
  issuer bucket's JWKS to hold a key, which the gateways write once the
  cell has linked. Without one, the stack fails
  (`TestEKSStackIssuerInstallCases`).
- It runs `aerolvm k8s verify --no-probes`: the security checks without
  the probe sandboxes, which need an API token that only a gateway makes,
  for someone who signed in there. A CLI without `--no-probes` runs no
  verify. There is no first sandbox. A failed verify does not fail the
  stack.
- The outputs say how to sign in: `Step3Api`'s port-forward, then
  `Step2Login`'s `aerolvm login` at the gateway. Without an identity file,
  `NoSignIn` says that nobody can sign in, and how to add one.

| Part | What it is for |
|---|---|
| `SecretsKey` (KMS) | The customer's own key for the cluster's Kubernetes Secrets (EKS `EncryptionConfig`) and for the token's secret. |
| `EnrollmentTokenSecret` (Secrets Manager) | The one place the token goes. The token is spent at the first link. |
| `EnrollmentTokenFingerprintFunction` (Lambda), `EnrollmentTokenFingerprintRole` (IAM) | Takes a fingerprint of the token, so a new token re-runs the installer. It answers only the fingerprint, and its role has no right but its logs (`TestEKSStackTokenFingerprintFunction`). |
| `ClusterOidcProvider` (IAM) | The cluster's own issuer, for IRSA. The nodes cannot use EKS Pod Identity: their egress NetworkPolicy keeps them off its agent's address. |
| `DataRingRole` (IAM) | Only the accounts a remote cell runs its gateways and workers as may take it: `aerolvm-node` in `aerolvm-workers` (the workers, and the data ring's rewrap Job) and `aerolvm-gateway` in `aerolvm-system`. |
| `DataRingKey` (KMS) | Wraps the data ring. Only `DataRingRole` may use it, and only for `Encrypt`, `Decrypt` and `DescribeKey`. The account can still manage it, so it is never locked out. |
| `LoadBalancerControllerRole` (IAM), `LoadBalancerControllerIdentity` (EKS Pod Identity) | With a public name only. The AWS Load Balancer Controller's role, given to its pod in `kube-system`. It may change only load balancers, listeners, target groups and security groups tagged for this cluster, and security group rules only in this VPC (`TestEKSStackLoadBalancerControllerPolicy`). |
| `IssuerBucket` and `IssuerBucketPolicy` (S3), `SandboxIssuerProvider` (IAM) | With AWS roles for sandboxes (`SandboxCloudIdentity`, `Enabled` by default) only. The sandboxes' token issuer: an S3 bucket whose two documents anyone may read, registered with IAM. It needs S3 Block Public Access off for public bucket policies in this account (`TestEKSStackIssuerBucket`). |
| `IssuerWriterRole` (IAM) | With AWS roles for sandboxes only. The gateways write the issuer's two documents as this role. Only `aerolvm-gateway` in `aerolvm-system` may take it, through the cluster's OIDC provider: no worker may write the keys AWS STS trusts (`TestEKSStackIssuerRoles`). |
| `IssuerSeedFunction` (Lambda), `IssuerSeedRole` (IAM), `IssuerSeed` | With AWS roles for sandboxes only. IAM reads the issuer as it makes the provider, so this puts the first two documents in the bucket first: the discovery document, and a JWKS with no key yet. It may only create them, never overwrite one, and does nothing on an update or a delete (`TestEKSStackIssuerSeed`). |

- **Managed mode is chosen when the stack is made.** A cell keeps the shape
  it started in, and EKS sets a cluster's Secrets key only when it makes
  the cluster. The input check refuses turning it on or off in an update.
- **`EnrollUrl` stays as it was made.** A cell belongs to the Aerol
  service it enrolled with, so the input check refuses an update that
  changes `EnrollUrl` (a trailing slash does not count). To move a cell to
  another Aerol service, make a new stack with that service's addresses
  and token.
- **The public name stays as it was made.** The input check refuses an
  update that changes `Domain` or `AcmeDnsHost` on a running stack
  (`check_edge`): the cell's certificate and load balancer are for that
  name. For another name, make a new stack.
- **An identity file added later needs the gateways made again.** Upload
  it under a new key and update the stack with that key: the installer
  runs again and puts it in the chart values. The same key with new
  content changes no property, so the installer does not run. A cell made
  with no file then needs its gateway pods made again, one at a time,
  each after the last one's replacement says `Serving`: a gateway reads
  the Helm file only if its pod was made with it, and the operator does
  not make running pods again for a settings change (#2803). The first
  one made again signs the file; the other gateways and the workers take
  that version as they are (`TestHelmFileAddedAfterAnInstallWithNone` in
  `internal/service`).
- **AWS roles for sandboxes stay on.** The input check refuses turning
  `SandboxCloudIdentity` off on a running stack (`check_issuer`): every
  role that trusts the sandboxes' issuer would stop working.
- **The token never leaves its secret.** The `Install` resource's
  properties reach CodeBuild as plain environment variables, and a custom
  resource's Lambda gets its properties unmasked. So `Install` gets only
  the secret's ARN, and the input check gets only `set` or empty
  (`TestEKSStackEnrollmentTokenStaysInItsSecret`).
- **A replaced key is kept**, so a ring it wrapped can still be opened. A
  stack delete schedules both keys for deletion after 30 days.
- **Cost:** each KMS key is $1 a month at first, and each yearly rotation
  adds $1, up to $3. The secret is $0.40 a month (us-east-1 list prices).
  With a public name, the AWS Load Balancer Controller also makes an
  internet-facing Network Load Balancer. CloudFormation does not make
  it, so it is not in the stack's resources, but it is billed by the
  hour and by its traffic. A stack delete removes it.

## The input check

CloudFormation checks little when you submit the stack. Its Rules cannot
count a list or look anything up, and it checks a zone's name only once the
stack has started. So a wrong input used to fail 10 to 50 minutes in, or as
a template error that named `Fn::Select` (an empty zone list, 2026-12-16).

The `InputCheck` resource runs first. It has a Lambda of its own,
`InputCheckFunction`. The subnets and the NAT address wait for it, so
before it answers, the stack has made only free things: a VPC, roles, log
groups, the Lambdas. It looks at every input and fails the stack within
about a minute, with every problem it found and what to change, as
`Input check: ...`. It refuses only what is certainly wrong. When a lookup
fails, it lets the stack go on, and the step that needs the value decides.
It never stops a stack on its own trouble. One time limit covers all its
checks and leaves 25 s of the Lambda's 120 s for the answer: when it runs
out, the problems found so far are reported and the rest go unchecked.
(The AWS and GHCR timeouts are per try, so they cannot bound the checks.)
Without an answer, CloudFormation would fail `InputCheck` after 300 s, and
a rollback that ends that way is stuck.

- **On an update**, it checks an input only when it changed: a value that
  did not change was taken before, and refusing it would block every
  update. Zones are compared with the stack's subnets: they cannot change.
  Kubernetes is compared with its old value: it cannot go back. The first
  update from a template made before this check has no old values, so it
  checks the zones and the release. It leaves Kubernetes to EKS then: EKS
  upgrades a cluster whose version's support has ended, so the cluster
  may run a newer version than that template names, and CloudFormation
  does not touch the version while the parameter stays the same. A zone is
  refused only when it is `impaired` or `unavailable`; one in `information`
  or `constrained` state still runs machines. During a rollback it checks
  nothing: the old inputs passed before, and refusing them would leave the
  stack in `UPDATE_ROLLBACK_FAILED`.
- **A new parameter** must go to `InputCheck` by its own name and get an
  entry in `INPUT_CHECKS`: a check, or `None` when `AllowedValues` covers
  it whole. `TestEKSStackInputCheckCoversEveryParameter` fails otherwise.
- **Never `!Select` from a List parameter.** A short list fails the template
  at submit, before any check can run. Select from the padded copy, as the
  subnets do (`TestEKSStackNeverSelectsFromAListParameter`).
- **Only `Install` and `NetworkCleanup` use the `Helper`.** When an update
  fails, CloudFormation puts the Helper's older code back, then deletes
  what the update added. A resource the older code does not know would
  reach its installer and remove AerolVM from a running cluster. A new
  custom resource gets a Lambda of its own
  (`TestEKSStackOnlyInstallAndNetworkCleanupUseTheHelper`).
- **Anything that costs money waits for the check.**
  `TestEKSStackPaidResourcesWaitForTheInputCheck` lists the free types.
- **Tests.** `TestEKSStackInputCheck` runs the Lambda's own code against a
  fake AWS and GHCR, one case for each refusal and each "go on".
  `TestEKSStackInputCheckReadsTheChart` runs its chart reader on a real
  chart archive. `integration-tests/k8s/eks-stack-inputs/run.sh` makes one
  stack for each wrong input in real CloudFormation, checks the message,
  and deletes it. If `InputCheck` lets a wrong input through, the kit
  deletes that stack as soon as it sees it, not when the whole stack is
  made.
  It makes nothing that costs money and takes about 15 minutes. Do not edit
  it while it runs: bash reads a script as it goes.

What it cannot catch: the creator also named as `AdminPrincipalArn` (the
Lambda cannot see who made the stack; the parameter's description warns),
CodeBuild limits on a new account, a default EBS key the machines may not
use, and an update from the CLI that leaves out `UsePreviousValue` (every
input it leaves out goes back to its default).

## Changing it

- `integration-tests/safety/eks_stack_test.go` checks it offline. It runs
  `bash -n` and shellcheck on the script, and checks that every variable the
  script reads is set somewhere. It also checks that the Karpenter and
  cert-manager pins match the live harness (`integration-tests/k8s`), and
  that the values it writes name real chart settings.
- `eks_stack_render_test.go` runs the installer against stub tools and
  compares a default install with `testdata/eks_stack/default_install.golden`;
  `eks_stack_nitro_test.go` runs it with `NitroSandboxes` Enabled.
  A change to the install that is meant shows up in the golden file first:
  check it, then run the test with `AEROLVM_UPDATE_GOLDEN=1`.
  `eks_nitro_node_test.go` runs `nitro-node.sh` on a fake machine.
  `TestChartNitroEKSStackValues` (`pkg/daemon`) renders the chart with the
  stack's values.
- `eks_stack_inputs_test.go` runs the input check (above).
- `eks_stack_managed_test.go` checks managed mode's AWS parts (above) and
  runs cfn-lint on the template. `eks_stack_managed_render_test.go`
  runs the installer as a remote cell against stub tools and compares it
  with `testdata/eks_stack/managed_install.golden`;
  `eks_stack_issuer_guard_test.go` checks the guard on the root CA,
  `eks_stack_edge_test.go` the public edge,
  `eks_stack_sandbox_issuer_test.go` the sandboxes' issuer, and
  `eks_stack_identity_file_test.go` the identity file (with
  `testdata/eks_stack/managed_install_identity.golden`). `requirements-cfn-lint.txt`
  pins cfn-lint with hashes: `pip install --require-hashes -r
  packaging/eks/requirements-cfn-lint.txt`. Without cfn-lint the cfn-lint
  test skips on a laptop; CI installs it, so there it runs.
- The template is over CloudFormation's 51,200-byte limit for an inline
  body, so test it from S3 (below).

## Testing it live

It makes real AWS resources: about $1.40 an hour with the defaults in
us-east-1 (the three gp3 Raft log disks are about 1 cent of it, $9.60 a
month). With `ParameterKey=RaftLogDisk,ParameterValue=io2`, about $3 an
hour: the io2 disks are about $1.62 ($1,185 a month). A test that does not
measure Raft commits needs no io2. A create takes about 22 minutes (6 of
them the installer), and a delete about 25.

```bash
aws s3 cp packaging/eks/aerolvm-eks.yaml s3://<a bucket you own>/aerolvm-eks.yaml
aws cloudformation create-stack --stack-name aerolvm-test \
  --template-url https://<bucket>.s3.<region>.amazonaws.com/aerolvm-eks.yaml \
  --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=Zones,ParameterValue='us-east-1a\,us-east-1b\,us-east-1c' \
    ParameterKey=NitroSandboxes,ParameterValue=Disabled \
  --tags Key=aerol:purpose,Value=eks-launch-stack Key=aerol:owner,Value=itest \
    Key=aerol:ttl,Value="$(date -u -v+6H +%Y-%m-%dT%H:%M:%SZ)"
aws cloudformation wait stack-create-complete --stack-name aerolvm-test
aws cloudformation describe-stacks --stack-name aerolvm-test --query 'Stacks[0].Outputs'
aws cloudformation delete-stack --stack-name aerolvm-test
```

The installer's log is in CloudWatch, log group `/aerolvm/<stack>/installer`.
For the Nitro machines, use `ParameterValue=Enabled` with an `AerolvmVersion`
whose chart has Nitro worker pools; a Nitro machine's first-boot lines
(`aerolvm-nitro: ...`) are on its serial console.

## How it ships

`release.yml` copies the template into `dist/` with `AerolvmVersion`'s
default set to the release (the line that ends in `# release-version`). So it
ships as a release file and goes to the download mirror at
`aerolvm/<tag>/aerolvm-eks.yaml`. When the release is GitHub's latest, the
`eks-launch-stack` job then writes `aerolvm/latest/aerolvm-eks.yaml`, the S3
URL the docs' "Launch Stack" link uses. That job waits for the `chart` job,
because the stack installs the release's chart: a copy made earlier could
send every new stack to a chart that is not published yet.
`scripts/mirror-sync.sh --release` makes the same copy when it marks a
release latest. CloudFormation reads a template only from
S3, never from a GitHub URL.
