# Plan: Ubuntu 26.04 LTS on AerolVM servers

Status: **DRAFT, revision 1, awaiting the owner's answers (§11)**
Owner: install + Terraform + firecracker runtime + cluster
Date: 2026-12-19
Checked against: `main` at 27d68e900dc04e49c08e68698b9058567eb0f353. Line
numbers are from that commit. Function names are the stable anchor.
Depends on: `plans/firecracker-v1.19-kvm.md` ("the Firecracker plan"),
in the same PR. Firecracker nodes on 26.04 need Firecracker v1.19 (§2,
H2), so that plan's work comes first.
Roadmap: one "will do" item in `ROADMAP.md` points here.

---

## 1. Why

- **Ubuntu 22.04's standard support ends on 2027-05-31.** After that,
  security fixes come only through Ubuntu Pro (paid), until 2032.
- **Every server Terraform builds is 22.04.** The AMI filter in
  `Terraform/network.tf:11` (amd64) and `:29` (arm64) looks for
  `ubuntu-jammy-22.04-*`. So do our live test runs, because they use the
  same module.
- **Ubuntu 26.04 LTS** came out on 2026-04-23, and 26.04.1 is out. Its
  standard support runs to April 2031.
- **Our CI already runs on 26.04.** GitHub's `ubuntu-latest` runner
  reports `Image: ubuntu-26.04` (version 20261214.36.1, test.yml run
  50434500192). So every Go test already passes on 26.04's userland
  tools. What has never run on 26.04 is a real server: KVM and
  Firecracker, the firewall, the installer, Terraform, and upgrades.
- **A speed bonus, with a catch.** 26.04 runs Linux 7.0. With Firecracker
  v1.19, create and restore get about 20 ms faster on AMD and ARM hosts.
  Intel hosts keep one ~25 ms wait (H2).

## 2. What 26.04 changes, and what it means for us

Checked 2026-12-19: Ubuntu's 26.04 release notes, an `ubuntu:26.04`
(26.04.1) container, Canonical's AMI list, and Firecracker's docs at
v1.19.0.

| # | Change | Effect on AerolVM | Action |
|---|---|---|---|
| H1 | **Linux 7.0 kernel.** Firecracker tests host kernels 5.10, 6.1 and 6.18 only (*docs/kernel-policy.md*). Host 6.18 support starts at Firecracker v1.16.0. | 7.0 is not on Firecracker's list. Neither is the kernel we run today, but 7.0 is a much bigger step. **arm64 runs Firecracker v1.15.1, which predates 6.18 host support.** | x86_64 Firecracker nodes move with v1.19 (D2). arm64 Firecracker nodes stay on 22.04 (D3). The live run is the proof (§8). |
| H2 | **Firecracker v1.18 is 20-50 ms slower on 6.18+ hosts** (Firecracker #6388, fixed in v1.19). On Intel, v1.19 still pays one ~25 ms wait when it creates a vCPU. Only an unmerged kernel patch removes it (the #6388 description). | On a 26.04 host with today's v1.18, every create and restore gets slower. With v1.19 on Intel (`c5.metal`), creates that make a new VM are still about 25 ms slower than on 22.04. A warm-pool VM has its vCPUs already, so a warm claim should not pay it. | Firecracker v1.19 first (D2). The latency gate compares 26.04 with 22.04 on the same instance type (§8 run A). |
| H3 | **Snapshots across host kernels.** Firecracker: "Snapshots must be resumed on an software and hardware configuration which is identical to what they were generated on." A newer host kernel works only "in limited cases", with no guarantee, and **never an older one** (*docs/snapshotting/snapshot-support.md* at v1.19.0). | While a cluster has both 22.04 and 26.04 nodes, memory snapshots would cross kernels: moves and drains (`snapshotTargetFits`, `internal/cluster/snapshot_move.go:332`, checks CPU type, build and format, not the kernel), and templates pulled from the registry. A node upgraded in place has the same problem with its own stopped sandboxes. | Record the host kernel with each snapshot (D4, §4). |
| H4 | **cgroup v1 is gone** (systemd 259). | We already need cgroup v2 (gVisor, the egress binaries rule; `integration-tests/README.md:801-802`). | None. |
| H5 | **Rust coreutils (uutils 0.10) by default.** In the 26.04.1 image, `mkdir`, `stat` and `sync` are Rust. `cp`, `mv` and `rm` are still GNU. | We already met two differences: `mkdir` is not an atomic lock (fixed in #1306), and the programs are symlinks (#1883). Our Go code runs only `cat` (`internal/nodeupgrade/host.go:259`). Our shell scripts run many coreutils. | Run `install.sh`, the Terraform bootstrap and Ansible on real 26.04 hosts (§7, §8). Review shell locks for `mkdir`. |
| H6 | **sudo is sudo-rs 0.2.13.** Classic sudo (1.9.17) is still in the archive. | Host scripts use only `sudo -n` and `sudo --preserve-env` (`scripts/go-test-split.sh`), and that already runs on the 26.04 CI runner. The Terraform bootstrap runs as root. | None. |
| H7 | **Packages.** `apt-get install -s` on 26.04.1 resolves everything we install: `docker.io` 29.1.3, `skopeo` 1.21, `umoci` 0.4.7, `e2fsprogs` 1.47.2, `iproute2` 6.19, `fuse3`, `sshfs`, `nfs-common`, `rclone`, `uidmap`, `iptables` 1.8.11, `acl`. `mount-s3` 1.26.0 installs: it wants `libfuse2`, which `libfuse2t64` provides. | containerd and runc come pinned from GitHub on the containerd engine, so the archive's versions don't matter there. `docker.io` brings runc 1.4, where a pids limit of 0 is a real limit. We set a limit only when it is above 0 (`resourceSpecOpts`, `internal/runtime/containerd/lifecycle.go:1935`). | None. |
| H8 | **Docker 29 uses the containerd image store on fresh installs** (not on upgrades). | Docker-engine sandboxes set a disk quota with `StorageOpt` size (`pkg/docker/client.go:729`, `docker_pool.go:316`), which needs overlay2 on xfs with pquota. The containerd image store likely doesn't support that size option. Not verified. | Check on run A. If quotas break, `ensure_docker` writes `"features": {"containerd-snapshotter": false}` to `daemon.json` when it installs `docker.io` (Q3). |
| H9 | **iptables 1.8.11** (nft). | The nft firewall backend writes rules in the shape iptables-nft **1.8.7** writes (`protoMatchExprs`, `pkg/docker/netrules/translator_linux.go:64-69`), so `iptables -D` can remove them after a backend switch. A newer iptables may write `-p tcp --dport` another way. | Run the netrules tests as root on 26.04 (§7) and check a backend switch on run A. |
| H10 | **AppArmor still limits unprivileged user namespaces** (as since 23.10). AppArmor is 5.0.2. | `install.sh` already loads a profile for rootless BuildKit (`ensure_rootlesskit_apparmor`). Privilege mode split has been measured on 24.04 (`enterprise/privilege-mode.mdx`). | Check rootless BuildKit and split mode on run A. |
| H11 | **Python 3.14.** | ansible-core first supports 3.14 managed nodes in 2.20. `Ansible/README.md:27` asks for ≥ 2.15. | Raise the floor to 2.20 (P4). |
| H12 | **Chrony replaces systemd-timesyncd** on fresh installs, with NTS on. | Raft leases and TLS need correct clocks. | Check `chronyc sources` on run A. |
| H13 | **OpenSSH 10.2** (no DSA). **APT 3** (`apt-key` removed). | We use no DSA keys and no `apt-key`. | None. |
| H14 | **AMI names.** 26.04 images are `ubuntu/images/hvm-ssd-gp3/ubuntu-resolute-26.04-{amd64,arm64}-server-*` (newest 2026-12-18). The folder is `hvm-ssd-gp3`, not 22.04's `hvm-ssd`. | The filter needs a new pattern, not just a new number. | P3. |
| H15 | **No direct upgrade.** "you must first upgrade to either Ubuntu 24.04 LTS or 25.10 before you can proceed to 26.04 LTS." | An in-place upgrade is two hops, with two reboots. | Runbook (§6) and run B. |
| H16 | **Third-party apt repos.** Docker's repo has `resolute` (HTTP 200). ROCm's `rocm/apt/latest` has no `resolute` dist yet (404). `amdgpu-install` has a `resolute` folder. | `install_amd_gpu` falls back to writing a `rocm.list` for the host's codename (`scripts/install.sh:3999`). On 26.04 that breaks every later `apt-get update`. The observability box uses Docker's repo, which works. | P4: don't write a ROCm source for a codename the repo doesn't serve (Q6). |

## 3. What already works

- **Changing the AMI replaces no running server.** The seed, the joiners
  and the observability box all have `ignore_changes = [ami]`
  (`Terraform/nodes.tf:247-248`, `:518-519`; `Terraform/obs.tf:178-179`).
  A new default AMI affects only new or deliberately replaced nodes.
- **Moves already refuse other CPU types and builds,** and handle a
  Firecracker format they can't load (fresh boot, template boot, convert;
  v1.18 plan §4). §4 adds the host kernel to the same checks.
- **Nitro moves carry disks only** and boot fresh on the target. That is
  the shape §4 needs when no node shares the kernel.
- **The root helper's program check runs on real layouts** for 22.04,
  24.04, Debian 13 and Amazon Linux 2023 (`scripts/rootd-program-layouts.sh`).
  None of its programs are coreutils.
- **Kubernetes** nodes run the customer's OS (Amazon Linux 2023,
  Bottlerocket and others). Our images are Debian trixie or distroless.
  Nothing changes there.

## 4. Design: record the host kernel with each memory snapshot

This is the only real code in the plan. It reuses the v1.18 format work.

**What is recorded.** The host kernel's `major.minor` (`7.0`, `6.8`), read
once at daemon start from `uname`. It can't change without a reboot,
which restarts sandboxd. It goes everywhere the snapshot format goes
today:

- the VM record and the stop manifest;
- the template row and the template's manifests;
- the capacity heartbeat.

**The rule.** A memory snapshot loads only on a host with the same
`major.minor`. Patch updates inside one series (7.0.0-15 → 7.0.0-20) still
load, as today. This is stricter than Firecracker's "limited cases", on
purpose: we can't test every pair, and a failed load leaves a sandbox
that won't start.

**What happens on a mismatch.** The same paths a format mismatch takes:

| Where | Today, for a format mismatch | Same for a kernel mismatch |
|---|---|---|
| Start of a stopped sandbox | boot fresh from kept disks | yes |
| Create from a template | template boot, then one background re-save | yes (the re-save is per node, so each kernel gets its own copy) |
| Move target choice | prefer a target with the same format | prefer one with the same kernel too |
| Move import | refuse an unloadable format | refuse another kernel |
| Drain, no target can load it | convert on its own node, then move | **converting doesn't help** (it saves under the same kernel). Move the disks only and boot fresh on the target, as a Nitro move does. This changes v1.18 plan D6 ("a target never boots a moved sandbox fresh"), for this case only (Q2). |

**Old records.** A stop or template saved before this release has no
kernel. At each start of sandboxd, a backfill writes the current kernel
into each record that has none, in the style of
`BackfillFreshBootFactsAtStart` (`internal/service/fresh_boot_facts.go`).
That treats them as saved under today's kernel, which is what we assume
today when we load them. A series change that happened *before* this
release stays unseen, as it is today. Every change after it is caught.
This is why every node must run this release before it moves to 26.04
(§9).

**Single-node servers.** Nothing changes until the server's kernel series
changes (an in-place OS upgrade). Then its stopped Firecracker sandboxes
boot fresh once, and its templates are saved again.

**Metrics.** `aerolvm_firecracker_kernel_mismatch_boots_total` (Starts
that booted fresh because of the kernel), and the template counter gets a
`kernel` reason.

## 5. Decisions (proposed)

| # | Decision |
|---|---|
| D1 | New servers get **Ubuntu 26.04**. Terraform's default moves to 26.04, and the docs' tested path becomes 26.04. 22.04 and 24.04 stay supported for `install.sh` and Ansible. 22.04 is dropped after 2027-05-31 (Q4). |
| D2 | **Firecracker v1.19 ships first** (the Firecracker plan), or in the same release. No x86_64 Firecracker node runs 26.04 on v1.18 (H2). |
| D3 | **arm64 Firecracker nodes stay on 22.04** until arm64 Firecracker moves past v1.15.1 (the Firecracker plan's Q2). arm64 nodes without Firecracker can move. Terraform refuses `ubuntu_release = "26.04"` for an arm64 node with Firecracker on. |
| D4 | **Record the host kernel** with each memory snapshot (§4) (Q2). |
| D5 | **Terraform gets `ubuntu_release`** (`"22.04"`, `"24.04"`, `"26.04"`; default `"26.04"`). It picks the right AMI pattern (H14). Existing nodes are not replaced (§3). `ami_id` still overrides it. |
| D6 | **Clusters move one node at a time:** drain, replace, join. The seed is upgraded in place (Q1). |
| D7 | **No new docs page.** The upgrade runbook goes in the existing upgrade and setup pages. A new page would need five-language SDK tabs, which a runbook doesn't have (CLAUDE.md docs rule). |

## 6. How each kind of server moves

| Server | Path |
|---|---|
| New cluster (Terraform) | Gets 26.04 from the new default. Nothing to do. |
| Existing cluster: a joiner | (1) every node runs this plan's release first; (2) `aerolvm drain --evacuate <node>`; (3) `terraform apply -replace='module.aerolvm.aws_instance.joiner["<node>"]'` with `ubuntu_release = "26.04"`; (4) it rejoins. One at a time. Sandboxes move by the §4 rules. |
| Existing cluster: the seed | Replacing the seed rebuilds the whole cluster: every joiner has `replace_triggered_by = [aws_instance.seed]` (`Terraform/nodes.tf:520`), and a new seed runs `init` again. So: drain it, then upgrade it in place with `do-release-upgrade` twice (22.04 → 24.04 → 26.04), reboot, then uncordon. Terraform still says 22.04 for it, which `ignore_changes` hides. It matches again at the next planned rebuild (Q1). |
| Single node (`install.sh`) | In place, two hops, after a backup. Or a new 26.04 server plus backup and restore. Stopped Firecracker sandboxes boot fresh once (§4). |
| Ansible | The same in-place or replace choice. Needs ansible-core 2.20+ (H11). |
| Kubernetes | Nothing (§3). |

The runbook says to finish before 2027-05-31, or buy Ubuntu Pro for the
servers left.

## 7. Work: five PRs

| PR | Title | Holds | Tests |
|---|---|---|---|
| P1 | `feat(firecracker): record the host kernel with each memory snapshot` | §4 for the driver, the stop manifest, templates (row, manifests, resolver, re-save reason), the backfill, the metrics. Single-node behavior unchanged while the kernel is the same. | Table tests next to the format tests: same series loads; another series boots fresh; a patch change still loads; a template from another series takes the template boot and one re-save; the backfill fills only records with no kernel and is safe to run twice; a record with no kernel on an unchanged node loads as today; `/maintain-coverage`. |
| P2 | `feat(cluster): move Firecracker memory only between nodes on the same kernel` | The heartbeat field; `snapshotTargetFits` and target preference; the import refusal; the disk-only move with a fresh boot on the target when no node shares the kernel (Q2). Fragile area: a regression test next to each changed file, and the PR answers split brain, replay, leader change and the single-node no-op. | Next to `internal/cluster/snapshot_move.go`: same kernel fits and wins; another kernel is refused at import even with a stale heartbeat; an old heartbeat with no kernel fits only a node that also reports none; no same-kernel target gives a disk-only move, and the target boots fresh; `EnableCluster=false` is untouched. |
| P3 | `feat(terraform): ubuntu_release, default 26.04` | D5 in `Terraform/network.tf`, `variables.tf`, `root/variables.tf`, `locals.tf:90-91` and `obs.tf:140`; the validation rule for D3; `Terraform/README.md:231`. | Render tests in `integration-tests/safety`: each release picks its pattern; an existing node's plan shows no replacement; an arm64 Firecracker node on 26.04 fails `validation`; the bootstrap of every node renders byte for byte as before. |
| P4 | `chore(install): Ubuntu 26.04 hosts` | `install_amd_gpu`: no ROCm source for a codename the repo lacks (H16); `ensure_docker` and the classic image store, if run A needs it (H8); `ubuntu:26.04` in `scripts/rootd-program-layouts.sh` defaults (`:10`, `:23`) and in `internal/rootd/testdata/split_programs.txt:9`; review shell locks for `mkdir` (H5); the Ansible floor (H11); comments that call 22.04 "the default" (`pkg/docker/netrules/manager.go:16`, `translator_linux.go:65`). | The install safety tests; `scripts/rootd-program-layouts.sh` on all five images; the netrules tests as root in an `ubuntu:26.04` container (H9). |
| P5 | `docs: Ubuntu 26.04 servers` | `README.md:45`; `setup/single-node.md:51`; `setup/cluster.md:713-716` (the SSM path becomes `.../26.04/stable/current/amd64/hvm/ebs-gp3/ami-id`); `docs/src/content/docs/getting-started/single-node-setup.mdx:18`; `docs/src/content/docs/cluster/create.mdx:40`; `docs/src/content/docs/cluster/index.mdx:27`; the §6 runbook in `docs/src/content/docs/cluster/upgrade.mdx` and `docs/src/content/docs/getting-started/installer-options.mdx`; release notes. | The docs build. |

**Free checks before any paid run:**
- `install.sh` end to end in a privileged `ubuntu:26.04` container, once
  per engine (containerd, Docker). No KVM, so no Firecracker.
- `scripts/rootd-program-layouts.sh ubuntu:26.04`.
- The netrules tests as root in `ubuntu:26.04` with iptables 1.8.11.

## 8. Live runs (paid; need the owner's OK first)

On-demand prices from the 2026-12-12 check: `c5.metal` about $4.08 an
hour. Check all prices again with the pricing API before asking. Same
guards as always: local preflight, `caffeinate`, a node-side shutdown
timer, staging through S3 only, `--destroy-only` and the leak check.

| Run | What | Proves | Rough cost |
|---|---|---|---|
| A | `single-node-fc` on `c5.metal` with 26.04 and the Firecracker v1.19 build. Its baseline is the Firecracker plan's live run (§8 step 7 there): v1.19 on 22.04, same instance type, so this run doesn't pay for its own. | Install, KVM, jailer, seccomp, VMX hidden, the firewall (H9, including a backend switch), rootless BuildKit and split mode (H10), Docker quotas (H8), `mount-s3`, chrony (H12). **The latency gate:** warm-pool and snapshot-clone create p50, each under 100 ms and at most max(1.10 × the 22.04 baseline, baseline + 5 ms). Cold boot is reported, not gated. | ~$6 |
| B | One `c5.metal` on 22.04 with stopped Firecracker sandboxes and a template. Then `do-release-upgrade` to 24.04, then to 26.04. | The seed and single-node path (§6). Stopped sandboxes boot fresh by §4, templates are saved again, sandboxd comes back on its own. | ~$10 |
| C | A cluster: one server plus two Firecracker nodes, both on 22.04. Replace one node with 26.04, then drain the other. | P2: same-kernel targets win while there are any; the last drain makes disk-only moves that boot fresh on 26.04; a template pulled from the other kernel takes the template boot. | ~$25 |
| D | `single-node` (not metal) on 26.04. | containerd, Docker, gVisor, WASM and isolate on 26.04. | ~$2 |

**Total about $45; ask for a cap of $55.** With the Firecracker plan's
run (at most $15), that is at most $70 for both plans. arm64 isn't run
(D3).

## 9. Order

1. The Firecracker plan's PR 1 merges, and its PR 2 passes its live run
   (the Firecracker plan's §9).
2. The owner answers §11.
3. P1–P5 are built and reviewed. The free checks pass.
4. The owner OKs the live budget. Runs D, A, B, C, in that order (cheapest
   first, and C needs P2).
5. Merge P1–P5 together. Release. The release notes carry the §6
   runbook: every node runs this release before any node moves to 26.04.
6. Operators move their servers before 2027-05-31.

## 10. Non-negotiables (CLAUDE.md, `pr-review.md`)

| Axis | This plan |
|---|---|
| Idempotency | No API change. The backfill runs at start and is safe to run twice. |
| Boot-path latency | P1 adds no work to `CreateSandbox`: the kernel is read once at daemon start, and the compare is a string compare next to the format compare. The OS itself changes create latency (H2). Run A's gate measures it. |
| Lazy bootstrap | The kernel read joins the existing probe at daemon start. Not latched lazily, because it can't fail. |
| Failure-path consistency | A disk-only move reuses the Nitro move's steps and their rollback. |
| TCP host-port pool, L4 | Not touched. |
| Cluster mode | P2 changes move choice and the heartbeat. Regression tests next to each file, plus the PR call-out. No FSM change. A no-op when cluster mode is off. |

## 11. Open questions

- **Q1. The seed.** Upgrade it in place (proposed)? Or keep it on 22.04
  with Ubuntu Pro? Or change Terraform so a replaced seed joins instead of
  running `init`? That last one is a bigger change, and fragile.
- **Q2. Kernel record and disk-only moves** (§4, proposed)? Or only an
  operator rule ("drain old nodes only onto old nodes, and live with
  'cannot move yet'")? The rule needs no code, but the last old node's
  sandboxes would then be stopped and lost with it.
- **Q3. Docker image store.** If run A shows quotas break, keep Docker's
  classic image store on new `docker.io` installs (proposed)?
- **Q4. Support window.** Tested on 26.04; supported on 22.04 (until
  2027-05-31), 24.04 and 26.04 (proposed)?
- **Q5. Live budget.** Up to $55 for runs A–D (at most $70 with the
  Firecracker plan's run)?
- **Q6. ROCm on 26.04.** Skip the ROCm apt source when AMD's repo has no
  dist for the host (proposed)? Or point 26.04 hosts at `noble`?

## 12. Not in scope

- The default **sandbox** image `ubuntu:22.04` (the E2B `base` alias in
  `pkg/api/e2b/handlers.go`, the Daytona and Runloop defaults, SDK
  examples). That is what runs *inside* a sandbox, not the server. A
  separate follow-up.
- arm64 Firecracker (D3) and Kubernetes nodes (§3).
- Moving to 24.04 instead. It is the fallback if run A's gate fails on
  Intel: 24.04's kernel is 6.8, so H2 doesn't apply and its support runs
  to 2029.
