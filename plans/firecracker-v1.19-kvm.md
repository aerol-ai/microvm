# Plan: Firecracker v1.19.0 on the KVM backend

Status: **DRAFT, revision 1, awaiting the owner's answers (§10)**
Owner: firecracker runtime + service
Date: 2026-12-19
Checked against: `main` at 27d68e900dc04e49c08e68698b9058567eb0f353. Line
numbers are from that commit. Function names are the stable anchor.
Builds on: `plans/firecracker-v1.18-kvm.md` (called "the v1.18 plan"
below). That plan built everything a snapshot-format change needs. This
plan reuses it and changes pins, plus one small fix.
Goes with: `plans/ubuntu-26.04-hosts.md` ("the Ubuntu plan"), in the
same PR. Ubuntu 26.04 runs Linux 7.0, where v1.18 is slower (§1), so
this plan's work comes first.
Roadmap: one "will do" item in `ROADMAP.md` points here.

---

## 1. Why

Firecracker **v1.19.0** came out on 2026-12-17. Today:

| Backend | CPU | Firecracker now | Upstream support ends |
|---|---|---|---|
| KVM | x86_64 | v1.18.0 | not before 2027-05-09 |
| KVM | aarch64 | v1.15.1 | ended 2026-09-10 |
| Nitro | x86_64 | v1.18.0 | not before 2027-05-09 |

(Support dates: *docs/RELEASE_POLICY.md* at v1.19.0.)

So v1.18 is still supported. **This upgrade is not urgent.** No upstream
security advisory names v1.18 (the three open ones are fixed in v1.17.0 or
earlier). We do it to stay one step behind, so each jump stays small, and
for these fixes, which hit code paths we use every day:

- **Clock after restore.** The guest clock jumped on the first resume after
  a snapshot load with `resume_vm: false` (#6562). Every load we do uses
  `resume_vm: false`: stop/start (`sandbox_snapshot.go:1037`), template
  clones (`driver.go:1782`) and the warm pool (`warmspawn.go:308`). Also:
  vCPUs got different TSC offsets after restore, so a `tsc` clock could
  go backwards (#6200, #6598).
- **A VM paused after load was not really paused** (#6563). Devices kept
  running, so guest memory could change while Firecracker said "paused".
  Our warm pool keeps loaded VMs in that state until a claim.
- **vsock.** Host sockets that never send `CONNECT` piled up with no limit
  (#6256). A full host-side backlog could stall the VMM thread (#6208).
- **Snapshot correctness.** Pending I/O at pause (#6254), missing MSRs in
  snapshots of restored VMs (#6477), AMX state (#6302), CET state and an
  AMD MSR (#6501), lost dirty pages on a failed sync (#6321).
- **Speed on new host kernels.** Create and restore were 20-50 ms slower
  on Linux 6.18+ hosts (#6388). Terraform's default host today (Ubuntu
  22.04) runs an older kernel, so expect no change there. Ubuntu 26.04
  runs Linux 7.0, so this fix is what lets Firecracker servers move to
  26.04 without slower creates (the Ubuntu plan, H2).

**The cost to users.** v1.19 writes a new snapshot format. So, once per
upgrade:

- every **stopped** KVM sandbox boots fresh at its next start. Its files
  stay. Its running programs and its /tmp are gone, as after a reboot;
- every **template** is saved again in the background. Until that is done,
  creates from it boot the slow way.

Users last went through this with v0.7.9 (2026-12-12). See Q5.

## 2. Facts (checked 2026-12-19)

### 2.1 What changed in v1.19.0 that touches us

| # | Change in v1.19.0 | What it means for AerolVM | Action |
|---|---|---|---|
| F1 | **Snapshot format 12.0.0 → 13.0.0** (`SNAPSHOT_VERSION`, *src/vmm/src/persist.rs:145*; it was :166 at v1.18.0). The bump comes from a new aarch64 device, but the number is shared, so x86_64 moves too. The load rule is unchanged: same major, snapshot minor not newer (*src/vmm/src/snapshot/mod.rs:175-178*). | v1.19 cannot load any snapshot v1.18 wrote: stop snapshots, template snapshots, moved sandboxes. | None new. The v1.18 work handles any format pair (§3). |
| F2 | **Error text changed** (#6413). `main()` prints `Error: {err}` instead of `Error: {err:?}` (*src/firecracker/src/main.rs:111*). An open failure in `--describe-snapshot` now reads `Error: When printing Snapshot Data format: Unable to open snapshot state file: Permission denied (os error 13)`. Before, it read `...(OpenSnapshot(Os { code: 13, ... }))`. | **A bug after the bump.** `describeOpenFailed` (`internal/runtime/firecracker/snapshot_format.go:98`) looks for `(OpenSnapshot(`. With v1.19 it never matches, so "could not open the file" is read as "this binary cannot load it" (`describeRefusedError`, :514-520), and Start boots the sandbox fresh. That turns a retryable error into lost running programs. It can only happen for a stop with no recorded format whose state file the jailer user cannot read. | PR 1 (§5). |
| F3 | `--describe-snapshot` still decodes the whole state with no CRC check, now capped at 10 MB (*snapshot/mod.rs:84-98*). An older format still fails instead of printing its version. | The v1.18 plan's fact 2 still holds. The checksum check before any describe (`checkStateDigest`) still matters. | None. |
| F4 | `--version` prints `Firecracker v1.19.0`. `--snapshot-version` prints `v13.0.0` (*main.rs:291-299*). | Our parsers take both (`firecrackerVersionRE`, `driver.go:2506`; `firecracker.ParseSnapshotFormat`). | None. |
| F5 | **API: only additions** for what we use. The spec diff v1.18.0 → v1.19.0 adds hot-unplug routes, `/device-passthrough`, MMDS `disable_host_get`, and raises the vCPU limit text from 32 to 64. No field we send (`pkg/firecracker/types.go`) is removed or changed. New, unused by us: `drive_overrides` and `pmem_overrides` on `PUT /snapshot/load`, `num_queues` on drives, `mem_backend` on machine config. | Our requests stay valid. | None. |
| F6 | **Paused after load means paused** (#6563). Until `PATCH /vm` resumes it, devices stop and host-initiated vsock connections wait. | Between load and resume we only `PATCH /drives` (`sandbox_snapshot.go:1045-1058`, and the same in the clone path after `driver.go:1782`). The vsock handshake comes after `PATCH /vm Resumed` (`driver.go:1371`; warm claims: the comment at `warmspawn.go:99-107`). So nothing should wait. | Live check (§8 step 5). |
| F7 | If vCPUs fail to resume at the end of `InstanceStart`, Firecracker now **exits** instead of returning an error (#6362). | A cold boot that fails there sees the API socket close instead of an HTTP error. The cold-boot unwind tears the VMM down either way. | One unit test that a closed socket at `InstanceStart` unwinds cleanly (PR 2). |
| F8 | **Guest-visible CPU changes.** CPUID leaf 0xB (and 0x1F) subleaf 1 EAX reports 6 instead of 5; the topology is the same (#6456). Guests on **AMD hosts have no PMU**, so `perf` uses software events (#6548). | No overlap with the bits we hide for nested virtualization (leaf 0x1 ECX bit 5, leaf 0x80000001 ECX bit 2; `nested_virt.go`). AMD users who run `perf` in a sandbox will see a change. | A line in the release notes. |
| F9 | Custom CPU template JSON files are gone from the release tarball (#6223). | We build our CPU config in code and take only `firecracker` and `jailer` from the tarball (`scripts/install.sh:452-453`). | None. |
| F10 | Seccomp: a new `blk_worker` thread, only with `num_queues`. The jailer `fsize` limit matters only for memfd-backed memory (#6233). | We pass no `--seccomp-filter` and no `--resource-limit` (`jailerArgv`, `internal/runtime/firecracker/jailer.go`), and use neither feature. | None. |
| F11 | vsock: a guest connect to a port in [2^30, 2^31) is now refused (#6315). | We use port 1024, dialed by the host (`cmd/toolboxd/vsock.go:48`). | None. |
| F12 | Supported kernels are unchanged (*docs/kernel-policy.md*): host and guest 5.10, 6.1, 6.18. The newest CI folder, `20261216-389b9d58e0cc-0`, still ships `vmlinux-6.18.65`. | Our guest kernel pin (6.18.65 from `20261209-90f750c9a2cf-0`) stays valid. | Keep the kernel (D2). |

### 2.2 Hashes

Computed from the release downloads on 2026-12-19. Each tarball's hash
equals its `.sha256.txt`. Each binary's hash equals the tarball's own
`SHA256SUMS`.

| File | SHA-256 |
|---|---|
| `firecracker-v1.19.0-x86_64.tgz` | `400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a` |
| `firecracker-v1.19.0-x86_64.tgz.sha256.txt` | `717f4b78d27dcc10e4eb258c2ed26a75fcf18602902ba6dbf70800947f7e24cb` |
| `firecracker-v1.19.0-x86_64` (in the tarball) | `2f356bb4eeb6b2a2d7985825f68d88025a15d61b3018143c641c692de9da7c7a` |
| `jailer-v1.19.0-x86_64` (in the tarball) | `774afbfb220a3eceadaf33175076ae7cfcfb00ddef9d862091b0f56ab1eb51d6` |
| `firecracker-v1.19.0-aarch64.tgz` (only if Q2 = yes) | `73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d` |
| `firecracker-v1.19.0-aarch64.tgz.sha256.txt` | `606148ae7255052b1fe6c16f991f7f4e22be96d7f7e89fbf43871d2f512d042c` |
| `firecracker-v1.19.0-aarch64` (in the tarball) | `ac5ea76a9751955a0c181c0fb4574426ff948c10d332eca6fc8a2e01539aa574` |
| `jailer-v1.19.0-aarch64` (in the tarball) | `f007d50446d859ca27482328fe67ade42818a4ba18f931de6091cff844cfce50` |

## 3. What we already have

The v1.18 plan shipped all of this in v0.7.8 and v0.7.9. Each piece
compares format numbers in a general way. None of them names v12, so v13
works without new code.

| Piece | Where | Why it already covers v13 |
|---|---|---|
| Probe the binary's format once, record it per VM and per stop | `internal/runtime/firecracker/snapshot_format.go` (`ProbeFirecracker`, `checkStopSnapshot`) | The rule is `SnapshotFormat.CanLoad` (same major, older-or-equal minor). |
| Boot fresh from kept disks when the binary can't load a stop | v1.18 plan §4.2 (`bootFromKeptDisks`) | Triggered by any "cannot load". |
| Sync disks before pause, and the upgrade pre-step | v1.18 plan §4.3; `cmd/sandboxd/upgrade_prepare.go` | Runs on every upgrade. |
| Templates: format per row, template boot on a mismatch, one re-save at a time, push the new copy | v1.18 plan §4.4 | String compare with the latched format. |
| Moves and drains: same-format targets first, refuse at import, convert on its own node | `internal/cluster/snapshot_move.go`, `snapshot_convert.go` | Uses the formats nodes report in heartbeats. |
| Upgrader carries firecracker, jailer, kernel; keeps earlier pins; rollback fill and put-back | `internal/nodeupgrade/firecracker.go` | Pins are data. Earlier pins go in `previousFirecrackerPins` (:423). |
| Terraform takes the pins from `install.sh` | v1.18 plan D11 | A pin bump renders the same bootstrap, so no node is replaced. |
| `upgrade_from_min` = v0.7.8 | `cmd/releasemeta/policy.go:20` | Every node allowed to upgrade already runs all of the above. |

So **one release is enough.** No "Release A" this time.

## 4. Decisions (proposed)

| # | Decision |
|---|---|
| D1 | The KVM backend on **x86_64** moves to Firecracker **v1.19.0**, in one release. `upgrade_from_min` stays v0.7.8. |
| D2 | The guest kernel **stays 6.18.65** (same file, same pins, same CI folder). One change at a time. |
| D3 | The **Nitro backend stays on v1.18.0** for now (Q1). Its pin is kept apart (v1.18 plan D15), so this is free. Nitro VMs have no memory snapshots, so the format change gives them nothing. The two fixes that name Nitro do not reach our code: we never pause a Nitro VM (#6563), and the jailer device fix only matters on 5.10 hosts (#6490). We have no Nitro live run in the harness, and EKS customers run Nitro. It moves later with its own EKS check. |
| D4 | **arm64 stays on v1.15.1** in this plan (Q2). It is out of upstream support. GHSA-48ww-rqpp-2mgm does not reach us: it needs a balloon or virtio-mem device, and we use neither (`pkg/firecracker/types.go:4`). Moving arm64 is a bigger jump: kernel 5.10 → 6.18, plus the vmgenid-over-FDT RNG check from `plans/arm64-firecracker-hosts.md`. It gets its own plan and its own `single-node-fc-arm64` live run. |
| D5 | **No new v1.19 features** (VFIO passthrough, PCIe hotplug, `num_queues`, 64 vCPUs, `drive_overrides`, `SharedMemfd`). |

## 5. Work: three PRs

### PR 1: `fix(firecracker): read Firecracker v1.19's describe-snapshot errors`

Small. Safe on v1.18, so it can merge first, on its own.

- `snapshot_format.go:94-98, :514`: replace the single `describeOpenFailed`
  string with a small function. It returns true for either form:
  `(OpenSnapshot(` (v1.15 to v1.18) or `Unable to open snapshot state file`
  (v1.19).
- The comments that name only v1.15.1 and v1.18.0 (:8, :95, :429) name
  v1.19 too.
- Tests (offline), in the table style of `snapshot_format_test.go`:
  - an open failure in either form → `errSnapshotFormatUnchecked`, Start
    retries, nothing changes on disk;
  - a format failure in either form (`SnapshotVersion(` or `Invalid data
    format version of snapshot file`) → `describeRefusedError` → fresh
    boot.
- The tag-gated test (`snapshot_format_fcbinary_test.go`):
  - `knownFormats` (:29) gets `"v1.19.0": "v13.0.0"`;
  - the text checks at :107 and :128 accept both forms.
- Proof with the real binary, no KVM needed: run the `fcbinary` tests
  with the v1.19.0 x86_64 binary on any Linux x86_64 machine or amd64
  container, as root, so the open-failure case runs
  as the jailer user. Do the same with v1.18.0. Both must pass.

### PR 2: `chore(firecracker): x86_64 KVM backend to v1.19.0`

The pin bump. Nothing changes for arm64 or Nitro.

| File | Change |
|---|---|
| `packaging/images/versions.env:39, :41` | `FIRECRACKER_VERSION_AMD64`, `FIRECRACKER_SHA256_AMD64`; the comment above them. Kernel lines and the Nitro block stay. |
| `scripts/install.sh:379-393` | `FIRECRACKER_VERSION_X86_64`, `FIRECRACKER_SHA256_X86_64`, `FIRECRACKER_BIN_SHA256_X86_64`, `JAILER_BIN_SHA256_X86_64`; the comment. Kernel pins stay. |
| `scripts/install.sh` `download_pins` (:435, lines :452-463) | the v1.19.0 lines and the x86_64 `.sha256.txt` hash; add v1.18.0 x86_64 next to the kept v1.15.1 lines (rollbacks, skipped releases). |
| `internal/nodeupgrade/firecracker.go:395-417` | amd64 pin → v1.19.0 (kernel fields unchanged); the comment. |
| `internal/nodeupgrade/firecracker.go:423` | add the v1.18.0 amd64 entry to `previousFirecrackerPins`. Never drop v1.15.1. |
| `Ansible/inventory/group_vars/all/defaults.yml:144-145` | x86_64 `version` and `sha256`; kernel lines stay. |
| `Ansible/README.md:583, :589` | the x86_64 version. |
| `cmd/releasemeta/policy.go:13-19` | the comment only. The value stays v0.7.8. |
| `internal/runtime/firecracker/testdata/snapshot-format/v13.state` | a state file from a throwaway sandbox in the live run (§8 step 5). **Merge blocker**, as v12.state was for v1.18. |
| Tests and test data that name v1.18.0 as *the current pin* | `internal/nodeupgrade/*_test.go`, `internal/runtime/firecracker/{install_script,kept_boot,vm_facts,fresh_boot_facts,template_format,snapshot_format*}_test.go`, `pkg/firecracker/snapshot_format_test.go`, `integration-tests/safety/{bootstrap_download_mirror,mirror_sync,terraform_firecracker,install_switch_back_kernel}_test.go`, `integration-tests/k8s/m2-eks/build-job.yaml:5`. Read each one first: some use v1.18.0 on purpose, as the Nitro minimum (`nitro_test.go`, `nitro_guest_test.go`) or as "the earlier pin". Those stay. |

New tests:

- **Rollback with the kernel unchanged.** `FirecrackerRollbackFill`
  fills a missing pair only when exactly one earlier pin fits. After the
  bump, amd64 has two earlier pins (v1.15.1, v1.18.0). With the kernel the
  same in v1.18.0 and v1.19.0, a record that holds no kernel hashes fits
  both, so the leader fills nothing. The node's own
  `putBackFirecrackerPairs` must then put v1.18.0 back from `.prev`. Test
  both record shapes: with kernel hashes, the leader picks v1.18.0; without
  them, the node puts it back. Either way the node ends on v1.18.0's pair.
- **`install.sh`**, in the style of `TestInstallShInstallsFirecracker`: a
  node with v1.18.0 gets v1.19.0, and the kernel is kept with no download.
- **F7:** a cold boot whose API socket closes during `InstanceStart`
  unwinds like any other `InstanceStart` failure.
- The equality tests keep every copy of the pins in step
  (`TestFirecrackerPinsMatchInstallShAndVersionsEnv`,
  `TestInstallShFirecrackerPinsMatchTerraformAndAnsible`,
  `TestPreviousFirecrackerPinsMatchInstallSh`,
  `TestMirrorSyncDepsPlanCoversTheMirrorLayout`).
- `TestUpgradeFromMinIsReleaseAOnceFirecrackerMoves` passes unchanged.

**Mirror upload, before PR 2 merges** (as v1.18 plan D14): upload the
x86_64 tarball, its `.sha256.txt`, and the two binaries under `deps/` with
`scripts/mirror-sync.sh`. Check each SHA-256 against §2.2 before and after.
Keep every v1.18.0 and v1.15.1 file. Needs the owner's OK (Q4).

### PR 3: `docs: Firecracker v1.19 on KVM`

- `docs/src/content/docs/firecracker-upgrades.mdx`: today it walks through
  v1.15 → v1.18. Make it about *any* format change, with a short table:
  which AerolVM release moved to which Firecracker and format. The
  "Step 1: Run v0.7.8 on every server first" step stays true as written.
- `docs/src/content/docs/getting-started/installer-options.mdx:197` and
  `docs/src/content/docs/cluster/aws.mdx:183, :325`: the x86_64 version.
  `aws.mdx:344` and `Terraform/README.md:560-570` describe the one-time
  v1.15 → v1.18 Terraform steps; add one line that later pin bumps need
  no Terraform step.
- Release notes (`CHANGELOG.md` is generated from them):
  - stopped KVM sandboxes boot fresh once: files kept, running programs
    and /tmp lost;
  - templates are saved again once, in the background; creates are slower
    until then;
  - on AMD hosts, guests no longer have a PMU (`perf` uses software
    events);
  - nothing to do for Terraform or Kubernetes; Ansible users re-run the
    playbook.

Coverage: `/maintain-coverage` before each PR. PR 1 and PR 2 touch
`internal/runtime/firecracker` and `internal/nodeupgrade`; both stay at or
above 85%.

## 6. Non-negotiables (CLAUDE.md, `pr-review.md`)

| Axis | This plan |
|---|---|
| Idempotency | No API change. |
| Boot-path latency | No new work on `CreateSandbox`. After the upgrade, each template's creates take the template boot until its one re-save finishes (existing behavior, v1.18 plan §4.4). The live run measures how long that lasts. The merge gate is the same as v1.18's (§8 step 7). |
| Lazy bootstrap | The probe latch is unchanged. |
| Failure-path consistency | Unchanged. PR 1 makes one failure retryable again, as intended. |
| TCP host-port pool, L4 | Not touched. |
| Cluster mode | No FSM, placement or heartbeat change. A rolling upgrade mixes v12 and v13 nodes. The same-format preference, refusal at import and convert-on-own-node already handle that. Single-node mode is unchanged, and cluster code stays a no-op when off. |

## 7. Proven offline vs. needs the live run

| Claim | Offline | Live (§8) |
|---|---|---|
| Open failure vs. format failure, both error forms | PR 1 unit tests | — |
| The same, with the real v1.18.0 and v1.19.0 binaries | `fcbinary` tests on Linux x86_64 (no KVM) | — |
| v1.19 refuses v12, prints `v13.0.0` for v13 | `fcbinary` tests, once v13.state exists | steps 3, 5 |
| Pins agree everywhere; rollback pair handling | PR 2 tests | step 8 |
| Fresh boot of every create shape on v1.19 | none (needs KVM) | step 3 |
| `PATCH /drives` on a VM paused after load; warm claims (F6) | none | step 5 |
| Template re-save, template boot meanwhile, warm pool refill | none | step 5 |
| Jail, seccomp, VMX hidden | none | step 6 |
| Latency | none | steps 1, 7 |
| Rollback to v1.18.0 | PR 2 tests | step 8 |
| Mixed-format cluster rollout | cluster tests from the v1.18 work | none (single node only, as for v1.18) |

## 8. Live run (paid; needs the owner's OK first)

**Cost.** `make integration-single-fc` on one `c5.metal`, on-demand only
(about $4.08 an hour on 2026-12-12; check again with the pricing API
before asking). Fewer steps than the v1.18 run: about 2-2.5 hours, so
**about $10, and at most $15 with one retry**.

**Guards** (as in the v1.18 run): local preflight first (build, `make
test`, the safety tests, the `fcbinary` tests); `caffeinate`; a shutdown
timer on the node; files staged through S3 with `stage_to_node`, never
`scp`; `--destroy-only` and the leak check at the end.

1. **Baseline.** `make integration-single-fc released keep`: the latest
   release, Firecracker v1.18.0. Benchmark with the warm pool on, as in
   the v1.18 plan §9 step 1 (`make integration-benchmark-fc-single
   FLAGS=--bench-only FC_SINGLE_BENCH_SAMPLES=50`). Use
   `public.ecr.aws/docker/library/alpine:3.20` for templates
   (`AEROL_BENCH_FC_TEMPLATE_IMAGE`) to avoid Docker Hub's pull limit. Then
   create one sandbox of each create shape (v1.18 plan §4.2), warm-pool one
   included. In each: write a file, start a long-running process. Stop
   half, pause half. In a template sandbox with a writable root, write a
   file right before its stop, and one in /tmp.
2. **Upgrade.** Stage the PR 2 build and the v1.19.0 firecracker and
   jailer through S3. Run `sudo sandboxd upgrade node`. The pre-step runs
   first. Then check each file's SHA-256 and owner against §2.2, and
   `firecracker --version` (v1.19.0) and `--snapshot-version` (v13.0.0).
3. **Start everything.** Each stopped sandbox boots fresh. Check: the
   files are there (including the last write in the writable-root
   template sandbox); the /tmp file is gone; `container_command` runs
   again; env, exec, files, ports and network work;
   `aerolvm_firecracker_fresh_boot_starts_total` counts each one.
4. **PR 1, live.** Take one stopped sandbox, remove `snapshot_format` from
   its manifest (keep the checksum), and make its state file unreadable
   for the jailer user. Start: a retryable error, nothing changed on disk,
   no fresh boot. Fix the permission. Start: it boots fresh (v12 can't
   load), as expected.
5. **New work on v1.19.** Create, stop, start: memory is restored and the
   process survives. Pause and resume. Templates: the sweep saves each one
   again; note how long each takes. Creates in between take the template
   boot (`aerolvm_firecracker_template_format_boots_total`). Afterwards,
   creates load the new snapshot and the warm pool fills again. A warm
   claim works (F6: drive patch while paused, then resume and vsock).
   Keep one v13 state file from a throwaway sandbox for PR 2.
6. **Jail and hardening.** The VMM runs as the jailer's user, in its
   chroot, with `Seccomp: 2`. With nested virtualization off, the `cpuid`
   tool in the guest shows no VMX (`/proc/cpuinfo` hides it either way).
7. **Latency, the merge gate.** Step 1's benchmark again, same box. The
   v1.18 plan's rule: warm-pool create p50 and snapshot-clone create p50,
   each **under 100 ms AND at most max(1.10 × baseline, baseline + 5 ms)**.
   A miss blocks the merge; its profile goes to `temp-benchmark/`. Cold
   boot and start are reported, not gated. Keep these numbers: they are
   the 22.04 baseline for the Ubuntu plan's run A.
8. **Rollback.** `aerolvm upgrade rollback`. The node is back on the
   v1.18.0 pair (check hashes). Sandboxes stopped under v1.19 boot fresh.
   Templates take the template boot until saved again.
9. **Teardown** with `--destroy-only`, then the leak check.

## 9. Order

1. The owner answers §10.
2. PR 1: build, review, prove with both real binaries, merge.
3. PR 2 and PR 3: build, review, offline green, local preflight.
4. The owner OKs the mirror upload and the live run budget.
5. Mirror upload. Live run. Add v13.state to PR 2.
6. Merge PR 2 and PR 3 once the run passes. Release when the owner says.
7. The Ubuntu plan's work follows, in the order of its §9.

## 10. Open questions

- **Q1. Nitro.** Keep the Nitro backend on v1.18.0 for now (proposed,
  D3), or move it in this release too? Moving it needs a Nitro check on
  EKS, which this plan does not cost.
- **Q2. arm64.** Keep arm64 on v1.15.1 and plan its move apart (proposed,
  D4), or fold it in? Folding it in adds a `c7g.metal` live run, kernel
  5.10 → 6.18 on arm64, and the vmgenid RNG check.
- **Q3. Live run budget.** OK to spend up to **$15** on one `c5.metal`
  for §8?
- **Q4. Mirror upload.** OK to upload the four x86_64 files (§2.2) to the
  S3 mirror once PR 2 has been reviewed?
- **Q5. Timing.** Ship as soon as the run passes (proposed), or hold the
  release to batch it with a later Firecracker (v1.20)? Shipping now
  means users who just took v0.7.9 lose stopped sandboxes' running
  programs once more. Holding keeps v1.18, which is supported until at
  least 2027-05-09, but it also holds Firecracker servers back from
  Ubuntu 26.04 (the Ubuntu plan, D2). PR 1 should merge either way.

## 11. Not in scope

- New v1.19 features (D5).
- A new guest kernel (D2).
- The Nitro backend and arm64, unless Q1 or Q2 says otherwise.
- A two-node live run of a mixed-format rollout. The same code passed
  offline cluster tests for v1.18, and no two-node run was planned then
  either.
