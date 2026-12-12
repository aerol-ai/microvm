# Plan: Firecracker v1.18.0 on the KVM backend

Status: **DRAFT, revision 4, awaiting the owner's acceptance**
Owner: firecracker runtime + service
Dates: first draft 2026-12-09. Revision 2 on 2026-12-10, after review and
the owner's answers to Q5–Q10. Revision 3 on 2026-12-11, after the second
review and the owner's answers to P1, Q1–Q4, Q11 and Q12. Revision 4,
the same day, makes the third review's text fixes (auth, `convert`,
Terraform bytes, runbook).
Checked against: `main` at 514306e2c443c216607168e2cfeb455e0a0ebd19. Line
numbers are from that commit. Function names are the stable anchor.
Replaces: owner requirement **R18** ("the KVM backend keeps v1.15.1") and
**D16's two-binary rule** ("restore runs the binary the snapshot was made
with, until no v1.15 snapshots remain"), both in
`plans/security-gaps-m1-m4.md` (R18: lines 1260, 3180-3184 and 3390; D16:
lines 2992-3031, superseded by R18 at 3029-3031).

---

## 1. Why

The KVM backend runs Firecracker **v1.15.1**. The Nitro backend already runs
**v1.18.0**, the newest release (2026-11-09).

- **v1.15 is out of support.** Firecracker stopped patching it on
  2026-09-10, when v1.17 shipped (*docs/RELEASE_POLICY.md* in the
  Firecracker repo). The backend most users run gets no more security
  fixes.
- **Some fixes we lack touch code we depend on** (v1.16.0 to v1.17.0
  release notes):
  - vsock: host-to-guest connections hung after a plain pause and resume
    (#6100); connections broke or timed out after a snapshot restore
    (#5882, #5958). Every create and start talks to the guest over vsock.
  - The logger could deadlock the VMM and its API socket (#6086).
  - On Linux 6.18 hosts, CPU templates could hide features like eIBRS from
    the guest (#6120).
  - A race in the aarch64 jailer (#5956).
- **One supported version for both backends on x86_64** means one release
  line to track and patch.

## 2. Decisions

| # | Date | Decision |
|---|---|---|
| D1 | 12-09 | The KVM backend on **x86_64** moves to Firecracker **v1.18.0**. This reverses R18. |
| D2 | 12-09 | A KVM sandbox whose stop snapshot the node's binary can't load **boots fresh from its kept disks**. Its files survive. Its running programs do not, as after a host reboot. A node ships one Firecracker binary per backend. This drops D16's two-binary rule. |
| D3 | 12-09 | The x86_64 KVM guest kernel moves from 5.10.245 to **6.18.65**. |
| D4 (Q5) | 12-10 | **How existing nodes get it.** `aerolvm upgrade` (`sandboxd upgrade node`) also replaces firecracker, jailer and the guest kernel, each checked against a pinned SHA-256. `install.sh` and Ansible replace a kernel whose SHA-256 is the old pin, and keep an operator's own kernel. Kubernetes workers get them with the image swap (§4.6). |
| D5 (Q6) | 12-10 | **Disks that were not flushed.** Before every pause of a guest that can't freeze its disk (`guest_flush` = `root_overlay` or `unsupported`), the guest syncs it: an agent from Release A on does so itself before it answers the freeze, and an older agent gets `sync` over its exec API. Stop gets a little slower for those guests; create is untouched. An upgrade pre-step also starts and stops each stopped, unflushed sandbox once, while v1.15.1 is still installed (§4.3). On 12-11 (Q11): the pre-step runs on every upgrade, and its routes are for operators and the CLI only, with no SDK method. |
| D6 (Q7) | 12-10 | **A move whose target can't load the snapshot** is refused at import. The target never boots it fresh. Placement prefers a target with the same snapshot format (§4.5). |
| D7 (Q8) | 12-10 | **Two releases.** Release A stays on v1.15.1 and ships the format recording and checks, the fresh boot, the sync before pause, the pre-step and the upgrade-path changes. So every node knows the format before any node runs v1.18. Release B switches to v1.18.0 and kernel 6.18.65 (§7). |
| D8 (Q9) | 12-10 | **arm64 stays on v1.15.1 and kernel 5.10.245** for now, because no arm64 live run is possible. Its pins do not change. |
| D9 (Q10) | 12-10 | After a template is saved again for a new format, its **push state goes to `pending`**, so the registry serves the new copy. |
| D10 (P1) | 12-11 | **Convert on its own node.** When a drain finds no node that can load a sandbox's snapshot, it boots the sandbox fresh on its current node (disks kept, running programs lost), stops it again in the new format, and then moves it as usual. D6 holds: a target never boots a moved sandbox fresh. Each conversion goes in the sandbox's own audit log and a metric (§4.5). |
| D11 (Q12) | 12-11 | **Terraform takes the Firecracker pins from `install.sh`.** When no URL is given, the node bootstrap installs the files `install.sh` pins, instead of carrying its own copy of the pins. Later pin bumps then never replace nodes, and one of the three pin copies goes away. For this one change, a runbook replaces Firecracker nodes one at a time; never a plain `terraform apply` (§4.6). |
| D12 (Q1) | 12-11 | **Size and layout for a stop from before Release A.** The layout comes from the template row. The size is the template's for a sandbox made from a template snapshot (a snapshot clone, a warm-pool VM, a `CommandFromSnapshot` create), and the sandbox record's otherwise. A template row that is gone, or was rebuilt after the sandbox's `CreatedAt`, refuses the fresh boot with a clear error; the files stay on the node (§4.2). Because Release A's first start and Release B save templates again, each start of sandboxd writes these facts down first, on the stop's manifest as `fresh_boot`, while the row still tells them; a fresh boot reads them before the row (§4.2). |
| D13 (Q2) | 12-11 | **A stop still unflushed after the pre-step boots anyway.** The start writes a line to the sandbox's own audit log and counts it. Writes made just before that stop may be lost; ext4 replays its journal. |
| D14 (Q3) | 12-11 | **Dated CI kernel folders now, our own kernel build later.** The S3 mirror upload of the new files is a hard step before B1 merges (§4.7). |
| D15 (Q4) | 12-11 | **Keep the two Firecracker pins** (KVM and Nitro), even while both are v1.18.0 on x86_64. |

Options considered and dropped:

- **Two binaries** (D16's rule: keep v1.15.1 next to v1.18.0 and pick per
  snapshot). Exact restores, but nodes keep an unsupported binary, and
  every package and installer carries two.
- **Pin bump only.** Every KVM sandbox stopped under v1.15.1 would fail to
  start, and so would every create from a template saved under it.

## 3. Facts this plan rests on

### 3.1 Firecracker (checked 2026-12-09 and 2026-12-10)

1. **v1.18.0 can't load a v1.15.1 snapshot.** The snapshot format
   (`SNAPSHOT_VERSION`, *src/vmm/src/persist.rs*) is 9.0.0 in v1.15.1,
   10.0.0 in v1.16.0, 11.0.0 in v1.16.2, and 12.0.0 in v1.17.0 and v1.18.0.
   A load needs the same major version and a snapshot minor version no
   newer than the binary's (*src/vmm/src/snapshot/mod.rs:169-170* at
   v1.18.0). A patch release can change the format (v1.16.2 did).
2. **Firecracker reports formats.** `firecracker --snapshot-version` prints
   the format the binary writes, such as `v12.0.0`.
   `firecracker --describe-snapshot <state file>` prints a file's format,
   but it reads the whole state with the binary's own types
   (`get_format_version`), so for an older format it fails instead of
   printing it. Both flags exist in v1.15.1 and v1.18.0
   (*src/firecracker/src/main.rs*).
3. **`enable_diff_snapshots` is deprecated.** It has been marked
   "(Deprecated)" since v1.13.0 and is still accepted by v1.15.1 and
   v1.18.0. Its replacement, `track_dirty_pages`, is accepted on
   `PUT /snapshot/load` by both (each tag's `firecracker.yaml`, schema
   `SnapshotLoadParams`). We send the deprecated one today
   (`pkg/firecracker/types.go:228`).
4. **The API calls we use did not change** between v1.15.1 and v1.18.0:
   `PATCH /drives/{id}` (post-boot only), `PUT /cpu-config` with the same
   `CpuConfig` schema, and `PATCH /network-interfaces`, which still takes
   only rate limiters, so the TAP is still rebound with `network_overrides`
   on load (`internal/runtime/firecracker/driver.go:1590`). v1.18 adds
   optional load fields we don't set: `vsock_override`, `clock_realtime`,
   `huge_pages`.
5. **The clock change needs no code.** Since v1.16 the guest's kvm-clock no
   longer jumps forward on restore unless `clock_realtime` is set (#5809).
   toolboxd sets the wall clock from the host on `post_resume`
   (`cmd/toolboxd/quiesce_linux.go:117`).
6. **Kernel 6.18.** v1.17.0 added official 6.18 guest support (#6013,
   #6017, #6021). Firecracker's CI kernels moved to dated folders: there
   are no firecracker-ci/v1.16, v1.17 or v1.18 folders. The newest on
   2026-12-09 is `20261209-90f750c9a2cf-0`, with `vmlinux-6.18.65` for
   x86_64 and aarch64. Dated folders go back to 2026-01-07; Firecracker
   doesn't say how long it keeps them. The 6.18.65 config keeps every
   option 5.10.245 had that we need (VMGENID, IPV6, VSOCKETS,
   VIRTIO_VSOCKETS, VIRTIO_BLK/NET/MMIO/PCI, OVERLAY_FS, EXT4,
   DEVTMPFS(_MOUNT), IP_PNP, CGROUPS, MEMCG and the rest) and adds FUSE_FS
   and TUN. 6.18 already runs on Nitro (our own 6.18.62 build,
   `packaging/guest-kernel/nitro.env`).
7. **Hashes** (computed from the downloads; the tarball hashes equal
   Firecracker's `.sha256.txt` files and our `FIRECRACKER_NITRO_SHA256_*`
   pins at `packaging/images/versions.env:54-55`; the binary hashes equal
   the tarballs' own `SHA256SUMS`):

   | File | SHA-256 |
   |---|---|
   | `firecracker-v1.18.0-x86_64.tgz` | `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd` |
   | `firecracker-v1.18.0-aarch64.tgz` (recorded, not used: D8) | `2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2` |
   | `firecracker-v1.18.0-x86_64` (binary in the tarball) | `b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba` |
   | `jailer-v1.18.0-x86_64` (binary in the tarball) | `ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460` |
   | `firecracker-v1.18.0-x86_64.tgz.sha256.txt` | `742bd137d135e55498fb11b21d0b3cf625c5e9e6cb3a4f86f7a3bba5df6e6758` |
   | `vmlinux-6.18.65` x86_64 | `1fd20d8cca2c2e332e42eb5594e5765f2d05bb960ad55235667d74b990b33942` |
   | `vmlinux-6.18.65.config` x86_64 | `014085af24ebb9b284e54acc76ce1750c46b72c3987b67765487bb9c940acc07` |

### 3.2 This repo (main 514306e2c443c216607168e2cfeb455e0a0ebd19)

8. **KVM Stop and Pause save a memory snapshot; Start restores it with no
   fallback.** `PauseSandbox` calls `stopSandboxLocked`
   (`internal/service/lifecycle.go:32`). In the driver,
   `stopToSandboxSnapshot` (`internal/runtime/firecracker/sandbox_snapshot.go:161`)
   sends `pre_snapshot` (:203), runs `freezeForStop` (:207), pauses the VM
   (:211) and writes the stop folder (`writeSandboxSnapshot` :244 →
   `writeStopDir` :353), which also keeps copies of the root disk and the
   overlay. Start runs `restoreSandboxSnapshot` (:520) →
   `configureSandboxSnapshotRestore` (:703) → `LoadSnapshot` (:732). Its
   unwind only shuts the VMM down (:556); it has no `vm_hold.go` step.
9. **Some guests can't freeze their disk.** toolboxd refuses `freeze_fs` on
   an overlay root and returns before its `sync` (`cmd/toolboxd/vsock.go:436`
   returns before :443). The driver records `guest_flush=root_overlay`;
   an agent from before `freeze_fs` gives `unsupported`
   (`freezeForStop`, `sandbox_snapshot.go:285`). Stop goes on: the restore
   brings the memory back, and the memory holds the writes the disk lacks.
   A fresh boot has no memory to bring back. Every guest's /tmp is a tmpfs
   (`internal/runtime/firecracker/assets/toolboxd-init.sh:29`); in a
   template guest "every write outside /tmp lands on the overlay disk"
   (`cmd/toolboxd/root_overlay.go:20`). So /tmp lives only in memory.
   The agent's exec API (`POST /process/execute`, `cmd/toolboxd/main.go:631`)
   runs a command through a shell it looks for (`detectShell`, called at
   `main.go:941`).
10. **Nitro already boots fresh from kept disks.** `stopNitro`
    (`internal/runtime/firecracker/nitro.go:184`) reads the VM's shape with
    `GET /machine-config` (:235). `startNitro` (:329) copies the kept
    disks, boots, adopts the guest (:477) and hands over the env from
    `loadEnv`. After it, the driver starts the guest's port list afresh
    with `d.allowed.Fresh` (`driver.go:2020-2024`). The service passes
    `s.adoptEnvLoader(sandbox)` (`internal/service/egress_inspect.go:299`)
    to every `StartWithIdentityEnv` (`internal/service/service.go:4469`).
11. **The sandbox record's size is not always the VM's size.** Snapshot
    clones, warm-pool VMs and `SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT`
    creates run with the template's CPU and memory
    (`internal/runtime/firecracker/guest_command.go:29-30`). A template is
    saved with the node's template size (`internal/service/template.go:368-369`).
12. **A template boot already exists.** A create with a command from a
    template with a snapshot boots the template's disks as its snapshot VM
    had them: `templateBoot{sharedRoot: true, rootOverlay: …}`
    (`driver.go:1029`, type at `guest_command.go:133`). A template with no
    snapshot instead gets a private copy of the whole rootfs
    (`copyRootfsPrivate`, `driver.go:999`).
13. **Templates.** The re-save sweep runs at daemon start
    (`pkg/daemon/daemon.go:1179-1184` → `ResaveTemplateSnapshotsForNestedVirtAtStart`,
    `internal/service/template_health.go:171`). Its scan is synchronous and
    finishes before the API serves (`daemon.go:1340`); the re-saves run in
    the background, one at a time. `SwapTemplateSnapshot`
    (`internal/store/store.go:5032`) does not touch `push_state`.
    `MarkTemplatePushPending` (`store.go:5144`) moves only `active` rows.
    On the create path, `templateResolverAdapter.Resolve`
    (`daemon.go:2467`) calls `EnsureTemplateLocal` (`daemon.go:2498`),
    which pulls a template another node pushed. The warm pool lists
    templates through `ListWarmableTemplates` (`daemon.go:2594`), which
    already skips a nested-virt mismatch (:2609) and a template without an
    overlay (:2615).
14. **Moves.** A move stops the sandbox on the source (which writes its
    snapshot), carries the stop folder, and the target starts it
    (`internal/service/snapshot_move.go`, header). `snapshotTargetFits`
    (`internal/cluster/snapshot_move.go:286`) already refuses a target of
    another CPU type (:301) or another sandboxd build (:303).
    `moveManifestRefusal` (`internal/runtime/firecracker/nitro_move.go:30`)
    runs at export (`sandbox_move.go:72`) and at import as soon as the
    manifest arrives (`sandbox_move.go:259`); the manifest comes first, the
    memory file after the state file (`sandboxMoveFiles`, :42). The leader
    learns each node's `capacity.Snapshot` from the capacity heartbeat
    (`fetchCapacitySnapshot`, `internal/cluster/capacity_lease.go:956`),
    not from gossip. A drain, `aerolvm drain --evacuate` or the Kubernetes
    operator's decommission (`operator/internal/controller/decommission.go:220`),
    runs passes of `EvacuateNode` (`internal/cluster/decommission.go:508`).
    A sandbox no other node can restore "cannot move yet"
    (`snapshotRestorers`, `snapshot_move.go:317`): it is checked again each
    pass, and stopped at the deadline. Its owner is told through the
    sandbox's own audit log (`NoticeDecommission`,
    `internal/service/decommission.go:672`).
15. **Upgrades.** The running sandboxd runs the upgrade: single-node
    `Local.Start` launches `os.Executable()` (`internal/nodeupgrade/local.go:29`,
    :190); the cluster's apply step launches the installed sandboxd
    (`internal/cluster/upgrade_node.go:535`). Roles today are sandboxd,
    toolboxd, caddy and the root helper (`internal/nodeupgrade/request.go:21-30`),
    with sandboxd swapped last. The upgrader has a `BeforeStop` hook that
    runs after staging and before sandboxd stops, and only when sandboxd
    was running (`st.WasActive`, `internal/nodeupgrade/upgrade.go:57-62`,
    :238). Today the hook is one function, `serverStopGuard`
    (`cmd/sandboxd/upgrade.go:183`): it checks Raft quorum and hands off
    leadership (`cmd/sandboxd/upgrade_quorum.go:209`). It reaches the local
    sandboxd at its local admin URL (`config.LocalAdminURLFromEnv`). In a
    cluster rollout each node must be healthy again within the node timeout
    (`--node-timeout`, default 10 minutes, `DefaultNodeTimeout`,
    `pkg/upgradewire/upgradewire.go:145`), counted from when its upgrade
    starts (`internal/cluster/rollout_driver.go:738-739`, checked at
    :833-834). The single-node upgrade routes answer 409 `cluster_mode` on
    a cluster (`pkg/api/v1/routes.go:357-363`). `install.sh` hands its files to
    the installed `sandboxd upgrade node` when it has the command
    (`prepare_upgrader_handoff`, `scripts/install.sh:3278`). `release.json`'s
    `upgrade_from_min` is enforced by the upgrader (`upgrade.go:622`) and
    the cluster rollout (`checkSkew`, `internal/cluster/rollout.go:648`);
    its value lives in `cmd/releasemeta/policy.go:12`.
16. **Installers today.** `install.sh` replaces firecracker and jailer when
    their `--version` differs (`install_firecracker_release`, :3897) and
    keeps any kernel already there (`install_firecracker_kernel`, :3925).
    Ansible and Terraform check the tarball only against upstream's own
    `.sha256.txt`, which comes from the same place as the tarball
    (`Ansible/playbooks/configure-ops.yml:613-621`,
    `Terraform/templates/bootstrap.sh.tftpl:896`). Ansible downloads the
    kernel with `force: no` and no checksum (`configure-ops.yml:683-706`).
    Terraform downloads it with no check (`bootstrap.sh.tftpl:915-918`),
    and its mirror has no kernel case (`mirror_path_for`, :117-134). The
    S3 mirror holds no kernels today (`download_pins`, `install.sh:389`,
    lists none). The Terraform bootstrap already runs `install.sh`
    (`bootstrap.sh.tftpl:380`), but installs Firecracker from its own pins
    (`firecracker_version` and the kernel pins, :887-919). Any change to a
    node's rendered bootstrap replaces the node at the next
    `terraform apply` (`user_data_replace_on_change`, `Terraform/nodes.tf:62`,
    :327), and nothing in `Terraform/` sets `create_before_destroy`. A
    replaced seed runs `install.sh ... init` again (`bootstrap.sh.tftpl:383-406`),
    and every joiner is replaced with it (`replace_triggered_by`,
    `nodes.tf:520`; joiners also render the seed's private IP, :405).
    Neither a direct `install.sh` install nor Ansible checks
    `upgrade_from_min`. In privilege mode split, the root helper runs only
    a firecracker and jailer that are root's plain files no one else can
    write (`rootBinaries`, `internal/rootd/binaries.go:19-32`, checked by
    `checkRootBinaryFile`, :148), and checks the kernel at the first VM
    (`kernelIsRoots`, `internal/rootd/hosts_firecracker.go:337`).
17. **Kubernetes.** The operator swaps the agent container's image in place
    (`swapAgent`, `operator/internal/controller/node_controller.go:687`,
    called at :227 after `prePull`). That image holds the KVM firecracker
    and jailer in `/usr/local/bin` and the kernel in /opt/aerolvm/firecracker
    (`packaging/images/aerolvm.Dockerfile:193`, :196; chart
    `charts/aerolvm/templates/_workerpod.tpl:664`). Sandboxes keep running
    through the swap (`docs/src/content/docs/kubernetes/operations.mdx:83`).
    The operator talks only to the servers' API (`r.API(apiURL(&c), cred)`,
    `node_controller.go:174`; its calls are listed in
    `operator/internal/controller/aerol.go:12`). A server reaches one node
    over mTLS for a node-scoped call, as `clusterNodeAuditExport` does
    (`pkg/api/v1/cluster_nodes.go:66`).
18. **Starts and quota.** `startSandboxLocked` checks the team's quota
    (`checkTeamQuotaForStart`, `service.go:4379`) and takes a `startCause`
    (:4304); `startForRestart` already keeps `LastActiveAt`, so a restart
    is not activity.
19. **Jail and seccomp.** The jailer gets `--id`, `--exec-file`, `--uid`,
    `--gid`, `--chroot-base-dir`, then `--api-sock`
    (`jailerArgv`, `internal/runtime/firecracker/jailer.go:94`). No
    `--no-seccomp` or `--seccomp-filter` is passed anywhere, so
    Firecracker's built-in seccomp filter is on. Every boot hides nested
    virtualization with `PUT /cpu-config` (`configureGuestCPU`,
    `internal/runtime/firecracker/nested_virt.go:64-68`).
20. **User-facing snapshots are not affected.** `CreateSnapshot` exports
    the disk only, so it doesn't depend on the Firecracker version.

## 4. Design

### 4.1 Record and check the snapshot format (Release A)

**The binary's format.** The driver asks the binary once per sandboxd
process: `firecracker --version` and `firecracker --snapshot-version`. It
uses the lazy-bootstrap pattern (`atomic.Bool` latch plus a `sync.Mutex`
single-flight, as in `Service.EnsureLayer4Ready`); a failed probe is not
latched. `requireFirecrackerVersion` (`driver.go:2382`) reads the latched
version instead of running its own `--version`, so the startup health check
(`validateVMGenIDCapability`, `driver.go:2370`) and `nitroHealth` share the
one probe. The probe runs at daemon start, inside `if cfg.EnableFirecracker`
(`pkg/daemon/daemon.go`), right after the driver is built and before VM
adoption, the warm pool and the API. It sits there, and not next to the
template sweep, so the warm pool's first slots already record a format;
a node without Firecracker never runs it. The create path never runs it:
with no answer latched it behaves as today and starts a background probe.
Start does not wait behind a probe either: while nothing is latched, at
most one Start per 30 seconds probes, and the others try the load as
before.

**A VM's format.** When a VM is recorded (`register`,
`internal/runtime/firecracker/vmm_adopt.go:134`), the latched format goes
into `vmmRecord` as `snapshot_format`, next to `nested_virt` (:106). Stop
copies it into the manifest. A VM adopted after an upgrade is still the old
process, and its record still names the old format, so its stop records the
right one. A record written before Release A has no format, so its stop
records none. sandboxd never parses the state file the VMM wrote.

If the binary file on disk changes while sandboxd runs (an installer that
replaces it before the restart), a new VM would run the new binary under the
old latch. So the driver reads the latch before the VMM process starts and,
once the VMM's API socket is up, compares the binary's file identity
(inode, size, modification time, status-change time; one `stat`, no
exec) with what that latch probed. The binary is read in between (exec'd,
or copied into the jail by the jailer), so a file changed at any point in
that window reads as changed. The status-change time (ctime) is what shows
a file moved away and back, as a rollback does with `.prev`: that file
returns with its old inode, size and mtime. Starting a VM does not change
it. On a change it records the VM's format as unknown and probes again
in the background. Create, Start and the warm pool's spawn all do this.

**Shape and layout at Stop.** After the pause, Stop reads
`GET /machine-config`, as `stopNitro` does, and records `vcpu_count` and
`mem_size_mib` (existing manifest fields, `sandbox_snapshot.go:50-51`). The
disk layout comes from the VM's record, filled when the VM was made:
`root_read_only` and `root_overlay`. Stop also records `guest_sync` (§4.3).
Older releases ignore the new fields (the manifest is read without
`DisallowUnknownFields`).

**The rule** is Firecracker's: same major version, and the snapshot's minor
version not newer than the binary's. One small function, tested by table.

**A manifest with no format** (every stop before Release A) is checked once
at Start with `firecracker --describe-snapshot <state>`:

- only when the state file's SHA-256 is the one the stop recorded in the
  manifest's checksum. The describe decodes the whole state, not just its
  header (in v1.15.1 and v1.18.0, `get_format_version` in
  `src/vmm/src/snapshot/mod.rs` deserializes the full `MicrovmState`), so
  it reads only the bytes sandboxd hashed when the stop wrote them. On
  the jailer path the staged copy is what is hashed, before it is given
  to the jailer user, so the bytes checked are the bytes read. A
  different file is corrupt (`models.ErrSnapshotCorrupt`, nothing
  changed); a manifest with no checksum is not described, and the load is
  tried as before;
- with a 10-second timeout;
- as the jailer's user and group when sandboxd runs as root (in privilege
  mode split, sandboxd is already an unprivileged user and runs it as
  itself);
- it prints a format this binary can load → restore as today;
- it prints another format, or exits with an error → fresh boot (§4.2);
- it times out or can't run → Start fails with a retryable error, and
  nothing is changed.

**Also in Release A:** the three loads send `track_dirty_pages` instead of
the deprecated `enable_diff_snapshots` (`pkg/firecracker/types.go:228`;
callers `driver.go:1659`, `sandbox_snapshot.go:738`,
`internal/runtime/firecracker/warmspawn.go:302`). Same meaning, accepted by
both versions (fact 3).

### 4.2 Fresh boot from kept disks (Release A)

`restoreSandboxSnapshot` runs the §4.1 check before it spawns anything.

- **The binary can load it:** restore as today. No change.
- **It can't:** boot the VM fresh from the kept disks.

The fresh boot is `startNitro`'s steps made common, as one function,
`bootFromKeptDisks`. The Nitro-only parts stay behind `d.nitro()`: the
enclave budget (`reserveNitro`), measured boot, the out-of-resources
mapping and the `Cold` manifest. The kept disks are copied to the stage,
never booted in place.

Where each input comes from:

| Input | A restore gets it from | A fresh boot gets it from |
|---|---|---|
| vCPU, memory | the snapshot | the manifest's `vcpu_count` and `mem_size_mib` (Release A on). For an older manifest (D12): its `fresh_boot` facts if written down, else the template's size for a sandbox made from a template snapshot, else the sandbox record's `CPU` and `MemoryMB`. |
| env | the snapshot's memory | `loadEnv` only, the service's `adoptEnvLoader`, so egress secrets that are withheld stay placeholders (hardening). Nothing else is read for env. A start with no loader (`Start`, `StartWithIdentity`) refuses a fresh boot with a clear error. |
| toolbox token | adopt | the same adopt, as `startNitro` does |
| network | `post_resume` | the kernel `ip=` arg plus `post_resume`, as `startNitro` does |
| allowed ports | the manifest's list (`d.allowed.Set`, `sandbox_snapshot.go:640`), because the restored agent still holds it | `d.allowed.Fresh` after the boot, as the Nitro start does. Never the manifest's list: a freshly booted agent holds none, and the service pushes the current one. |
| `container_command` | the running process | the record's `ContainerCommand`, on the boot line plus `start_command`, as a template boot does. `start_command` carries the argv as its data too, because the kept disk's agent can be newer than its init (#1795). A stored command the boot line cannot carry is left out, with a warning once the boot has gone ahead. |
| disk layout | the snapshot | the manifest's `root_read_only` and `root_overlay`. For an older manifest, its `fresh_boot` facts if written down, else the template row (D12). |
| nested virtualization | the snapshot's CPU | `configureGuestCPU`, as on any boot: the node's current setting |

The service hands the record's fields to the driver in a new context value,
`runtime.WithStartSpec`, next to `WithAddressObserver` (`internal/runtime/address.go:40`)
and `WithCreateOwner` (`internal/runtime/owner.go:13`). It carries `CPU`,
`MemoryMB`, `TemplateID` and `ContainerCommand`. It is set once, in
`startSandboxLocked` (`service.go:4315`, next to `startCtx` at :4450), so
every start gets it: a user start (`service.go:4299`, `lifecycle.go:85`),
restart on failure (`restart_on_failure.go:301`), serverless wake
(`serverless.go:775`, :783), decommission (`decommission.go:556`) and a
moved-in start (`snapshot_move.go:782`). Only the Firecracker driver reads
it, and only on a fresh boot. No runtime interface changes.

**Disk layout.** A fresh boot attaches the disks the way the create did:

| Create shape | Root disk | Overlay disk | Fresh boot |
|---|---|---|---|
| Image cold boot | own copy, read-write | data disk, if `overlay_size_gb` | plain boot |
| Template without a snapshot | own copy, read-write | data disk, if any | plain boot |
| Template snapshot load, or warm-pool clone | template rootfs, read-only | the root's write layer, when the template has an overlay image | `templateBoot{sharedRoot, rootOverlay}` |
| Template boot with `container_command` (`CommandFromSnapshot` off) | template rootfs, read-only | the root's write layer | same, plus the command on the boot line |
| `CommandFromSnapshot` create (snapshot load, command over vsock) | template rootfs, read-only | the root's write layer | same, plus the command on the boot line; size from the manifest (the template's) |

A template sandbox keeps the user's changes on its overlay disk. Booted
without `aerolvm.root_overlay`, those changes would seem gone. The layout
fields make that explicit from Release A on.

**Old stops: written down before any save (D12).** The template row tells
an old stop's layout and size only until the template's snapshot is saved
again, and Release A's first start (nested virtualization, x86_64) and
Release B (the format) save every template again. So each start of sandboxd
runs `BackfillFreshBootFactsAtStart` (`internal/service/fresh_boot_facts.go`)
right after the driver is wired, before the warm pool, the template sweeps
and loops, and the API. For each of the node's template sandboxes it writes
what the fresh boot would read from the row today, under the template's
snapshot lock and the sandbox's lifecycle lock. A stopped sandbox gets it in
its manifest as `fresh_boot` (layout, size, made from the snapshot, where
each came from), with A5's key-keeping rewrite. A running VM taken over from
before Release A gets its layout in its facts and its record, so its next
stop records it. A fresh boot reads `fresh_boot` before the row, a restore
keeps its layout, and a move carries it in the manifest. The row is read
with the adapter's `ResolveRecord`, which never fetches the template, and a
row that is not there is "gone". A row that can no longer tell writes
nothing ("unknown"), and that fresh boot refuses as before. A failure is
logged once at WARN and retried by a later start, but on Release A's first
x86_64 start the re-save later in that start makes it final. Outcomes are
counted in `aerolvm_firecracker_fresh_boot_facts_total`.

**Failure path.** The fresh boot uses the create path's unwind
(`cleanupVMM`, `driver.go:891-921`): `stopVM`, and for a VM that won't stop,
`holdSandboxVM` (`internal/runtime/firecracker/vm_hold.go`, #1697), which
keeps the slot, the rules and an address block until the VM is gone, and
refuses a retry meanwhile (`heldIDError`). Not `startNitro`'s plain defers.
A start never writes to the kept folder, so a failed fresh boot leaves it
byte for byte as it was, and the sandbox stays stopped. Nitro starts get
the same unwind through the shared function. The Nitro tests guard that
refactor (§8).

**What users see.** Start succeeds. The sandbox's files are there and
`container_command` runs again. Programs that were running at the stop are
gone. The start logs `firecracker start: booted fresh from its kept disks`
with the reason (`snapshot format v9.0.0, binary v12.0.0`) and counts it in
`aerolvm_firecracker_fresh_boot_starts_total` (expvar, like
`aerolvm_firecracker_nested_virt_kept_starts_total` at `nested_virt.go:49`).
The next Stop writes a snapshot in the binary's format, and the old folder
is replaced by the existing rename swap. Anything the sandbox kept in /tmp
is gone too: /tmp lives in memory (fact 9). A stop that was never flushed
(D13) also writes a line to the sandbox's own audit log, through the same
audit stream as `NoticeDecommission`, and counts it in
`aerolvm_firecracker_unflushed_fresh_boots_total`.

**Why it ships in Release A.** On Release A it never fires in normal use:
the formats match. It fires after a rollback from B to A (A then meets v12
snapshots) and on a node where an operator put in another binary. That is
what makes a rollback safe.

### 4.3 Sync before pause, and the pre-step (Release A, D5)

**Sync before pause.** When `freezeForStop` returns `root_overlay` or
`unsupported`, the guest's writes must reach its disk before the pause.
The manifest records `guest_sync`: `done`, `failed` or `skipped`.

- **An agent from Release A on syncs by itself.** `OnFreezeFS`
  (`cmd/toolboxd/vsock.go:422`) runs its sync before it refuses an
  overlay-root freeze (today it refuses first, :436), and its answer says
  the sync ran. The driver records `done`, with no exec.
- **An older agent** gets `sync` through the agent's exec API
  (`POST /process/execute`, fact 9), which old template agents also have.
  That needs a shell and a `sync` program in the guest; a minimal image
  without them records `failed`. The call goes to the guest's address with
  the sandbox's token (`guestToolboxAddr`,
  `internal/runtime/firecracker/allowed_ports.go:60`), bounded by
  `guestSyncTimeout` (1 minute, `sandbox_snapshot.go:273`), and only to the
  VM's own address: when the address in the stop's context is not the
  VM's, nothing is sent.
- **The stop keeps time for its pause.** Every wait on the guest at a KVM
  stop takes its time from `guestWaitBudget`
  (`internal/runtime/firecracker/guest_sync.go`) when that wait starts:
  its own cap, or half of what the stop's context has left if that is
  less. Each wait leaves the other half of what was left when it started
  to what comes after it, so the pause and the snapshot always keep time.
  Under 1 second, the wait is not started: the exec's bound reaches the
  agent in whole seconds (`timeout_seconds`), and a flush with anything to
  write rarely ends sooner. A wait that ran to the deadline would fail the
  pause, and with it the stop, with the VM left running.

  | Wait, in order | Cap | Cut, or under the floor |
  |---|---|---|
  | `pre_snapshot` | 2 s | sessions may not have written their recordings; the stop goes on |
  | `freeze_fs` | 1 minute | `guest_flush=failed`, then the thaw below; under the floor, no freeze and no thaw |
  | `thaw_fs` after a freeze the stop cut | 10 s, one try | an error, no answer, or under the floor: `thaw_owed=true` in the manifest |
  | `sync` exec (older agents) | 1 minute | `guest_sync=failed`; under the floor, `skipped` with `no_time` |

  The thaw is on the budget because the agent holds its freeze lock while
  it flushes and freezes, and its thaw takes the same lock
  (`cmd/toolboxd/vsock.go` `OnFreezeFS`, `OnThawFS`): a thaw with time of
  its own would wait for the very flush the stop cut the freeze to escape.
  The budget counts from before each op's connect, so a slow connect takes
  from it too. A thaw that reached the agent still runs there when the
  flush ends. `thaw_owed` covers one that did not, or that the agent
  refused: if the stop then fails, its deferred thaw lifts the freeze, as
  it lifts one that landed; if the stop succeeds, Start sends one
  `thaw_fs` within its own time and the `post_resume` bound (2 s), with no
  retry (`thawOwedAtStart`), and the agent's `post_resume` lifts it too.
  Start does not wait longer: the memory it restores holds the flush the
  stop cut, so that flush runs again, and the agent's thaw waits for it. A
  Start that waited would fail on its own deadline, and a serverless wake
  (15 s) restores the same flush each time. A thaw that reached the agent
  lifts the freeze once the flush ends either way. Not on the budget: the
  thaw after the stop has failed (`thawGuest`, three tries of 10 s on a
  fresh context), because the sandbox then runs on and must be able to
  write; and a Nitro stop, which keeps its minute for the freeze because
  it cannot end without one. The rest of the stop is the host's own work
  (the pause, the snapshot, the disk copy, the VMM's shutdown).

  The price, plainly: under a deadline, a flush that would have ended
  between half and all of the time left now ends unflushed
  (`guest_flush=failed`) where it would have ended `done`. In exchange,
  the guest can no longer use up the stop's time: the pause and the
  snapshot always have time left. They can still fail on their own (host
  I/O), and then the stop fails as before. Before, a flush still running
  at the deadline failed the stop. A7's pre-step picks up `failed` stops
  before the Firecracker swap. A stop with no deadline (every user stop
  through the API) waits as long as before.
- **How the driver gets the token (older agents).** `stopSandboxLocked`
  (`internal/service/serverless.go:204`) puts the sandbox's guest address
  and token in the stop's context (a new runtime context value) before
  `rt.Stop` (:242). The token stays in memory for that call; it is never
  written to disk. Every user, lifecycle, ownership-lease, decommission and
  move stop goes through `stopSandboxLocked` (`decommission.go:491`,
  `lifecycle.go:57`, `ownership_lease_runtimes.go:381`, `service.go:4685`,
  :8383). The rollback stops right after a failed start
  (`service.go:4537-4578`, `events.go:537`) don't pass it; they record
  `skipped`.
- **What's still lost.** Writes made between the sync and the pause (a few
  milliseconds) are lost on a fresh boot. ext4 replays its journal. /tmp
  is lost whatever the sync does (fact 9).
- **A failed freeze** (`guest_flush=failed`) gets no extra step: toolboxd already ran its
  sync before it tried to freeze (`vsock.go:443`), unless it timed out.
  A template sandbox's agent whose own sync outlasts the freeze wait also
  records `failed`, and a later disk snapshot then answers "start it and
  stop it again" (`snapshot_export.go` `errSnapshotNotFlushed`), which can
  never work for a template sandbox. Once A1 records `root_overlay` from
  the VM's record, the export reads that first and gives the overlay
  answer (TODOS.md).
- **Cost.** Only for guests that cannot freeze, at Stop: a few
  milliseconds when little is dirty, up to the 1-minute bound or half the
  time left, whichever is less. A Start after a stop that owes a thaw
  sends one `thaw_fs`, which waits at most the `post_resume` bound (2 s)
  within Start's own time. Create is untouched.
- **A move's release step.** The leader gives a snapshot move's release
  30 seconds (`internal/cluster/decommission.go` `moveStepTimeout`). When
  the leader is the source, or the source is an in-process peer, the
  stop's context has that deadline, so each guest wait takes at most half
  of what is left when it starts, and the pause keeps the rest. A remote
  source gets the call over HTTP (`moveCall` sends no deadline;
  `pkg/api/v1/cluster_decommission.go`
  `clusterNodeMove` passes `r.Context()`), so its stop has none: it is
  only cancelled when the leader gives up. There the waits keep their
  caps, as the freeze wait already did. An older gap there: the read of a
  vsock op's answer (`sendVsockOpAckWithin`,
  `internal/runtime/firecracker/guest_env.go`) watches only its deadline,
  not a cancel. Sending the leader's deadline with the move action is a
  follow-up for A5 (§7, TODOS.md).

**The pre-step.** Stops made before Release A are not synced. So Release A
adds one service operation: find the stopped KVM sandboxes whose manifest
has neither `guest_flush=done` nor `guest_sync=done`, and start and stop
each one once, so the stop syncs it.

- **One at a time, re-checked under the lock.** For each one it takes the
  sandbox's lifecycle lock and checks again that the sandbox is still
  stopped and still unflushed; one the user started meanwhile is skipped.
  Then it starts and stops it through the service's own start and stop,
  keeping the stop's reason and wake setting. The events carry the reason
  `upgrade-flush`.
- **Not the tenant's work.** Its starts use a new `startCause`: no team
  quota check (`checkTeamQuotaForStart`), `LastActiveAt` kept as for
  `startForRestart`, and no usage window. Host admission still applies: a
  sandbox that doesn't fit now is left to D13.
- **One run per node.** A second call while one runs gets that run's
  progress; it never starts a second run.
- **A budget the caller gives.** The request carries the budget. An
  upgrade passes at most a quarter of its node timeout (2.5 minutes with
  the default `--node-timeout` of 10 minutes), because in a cluster
  rollout the pre-step runs inside that timeout (fact 15). What is left
  when the budget ends falls back to D13. The upgrade docs say that a node
  with many unflushed stopped sandboxes needs a larger `--node-timeout`.
- **Before anything is swapped.** On the A→B upgrade v1.15.1 is still
  installed, so the old snapshots restore normally first.
- **Never ends an upgrade.** Any failure (a sandboxd too old to have the
  route, a start that fails, the budget) is logged and named in the
  upgrade's progress, and the sandboxes left fall back to D13.
- **Side effect:** each such sandbox runs for a few seconds, and its
  programs do whatever they do in that time. The docs say so (D5).

**Its routes** (the `/add-v1-endpoint` skill; no SDK method, D5):

- **On the node:** `POST /v1/node/upgrade-prepare` starts a run and
  `GET /v1/node/upgrade-prepare` reads its progress, at the node's local
  admin URL (fact 15). They sit under `op` (`permFleet`), as the
  single-node upgrade routes do (`pkg/api/v1/routes.go:360-363`). Unlike
  those routes, they answer in cluster mode too. The `BeforeStop` hook
  and a new `sandboxd upgrade prepare` command use them.
- **Through the cluster:** `POST` and `GET /v1/cluster/nodes/{id}/upgrade-prepare`,
  under `op` (`permFleet`), start-then-poll like the node upgrade routes.
  A server forwards the call to node `{id}` over mTLS, as
  `clusterNodeAuditExport` does, through a new internal route on the
  node. It takes no sandbox IDs: the node acts only on its own sandboxes.
- **The internal route** sits under `internalOp` and takes only a
  server's certificate, as `clusterInternalAuditExport` does
  (`pkg/api/v1/cluster_nodes.go:104-108`): only a server forwards an
  operator's call, so a worker's or gateway's certificate gets 403.

Who runs it, before anything is replaced:

| Path | How |
|---|---|
| `aerolvm upgrade`, single node and cluster rollout, and a by-hand `sandboxd upgrade node` | `BeforeStop` becomes two steps: the pre-step first, through the local route, then `serverStopGuard`. The pre-step goes first because the guard hands off leadership and checks quorum right before the stop, not minutes earlier. The hook runs only when sandboxd was running (fact 15); otherwise D13 applies. The upgrader runs in its own unit, so no leader request is held open. |
| `install.sh` re-run | it hands its files to the installed `sandboxd upgrade node` (fact 15), so the same hook runs |
| Ansible | B's playbook runs the installed sandboxd's `sandboxd upgrade prepare` on each Firecracker node first, when the binary has the command |
| Kubernetes | the operator calls the cluster route for the worker after `prePull` and before `swapAgent`, and polls it; a server too old to have the route (404) means go on, and D13 applies (§4.6) |

A node upgraded another way (binaries copied by hand) skips it, and D13
applies.

### 4.4 Templates (Release A, D9)

A template snapshot the binary can't load would make every create from
that template fail at `LoadSnapshot`.

- **Record the format.** A new column, `snapshot_format`, on
  `firecracker_templates` (idempotent `ALTER`, the `/add-store-column`
  skill), and the same field in the template's own manifest
  (`templateManifest`, `internal/service/template.go:440`) and in the
  registry artifact's manifest (`TemplateArtifactManifest`,
  `internal/service/template_push.go:118`, `omitempty`, so
  `TemplateArtifactSchemaVersion` stays 1 and older nodes ignore it). It is
  written from the latched format whenever a template snapshot is saved.
- **Rows from before Release A** have none. The start sweep's synchronous
  scan runs `--describe-snapshot` once for each such ready template (10 s
  timeout) and stores the answer. Once per template, ever. A pull into a
  row with no format learns it in `EnsureTemplateLocal`'s pull
  (`internal/service/template_pull.go`): the manifest's format when the
  manifest names the row's checksum, else one describe of the checked
  files, after extraction and before the rename into place. That path
  already waits on a registry pull. A row with no checksum learns
  nothing, and an unknown format is never written.
- **On create** the resolver passes the format in `TemplateResolution`, and
  the driver compares it with the latched format: a string compare. The
  resolver reads the row on every template create, warm claims included,
  so the store ties the format (and the nested-virt record) to the
  checksum in the `SELECT` itself, and the second checksum string never
  leaves SQLite. On a
  mismatch the create uses the existing template boot,
  `templateBoot{sharedRoot: true, rootOverlay: <has overlay image>}`, with
  the template's CPU and memory, as a snapshot load would have had
  (fact 11), and skips the warm pool. Not
  `HasSnapshot=false`: that path copies the whole rootfs
  (`copyRootfsPrivate`) and boots a different disk layout than the
  template's clones have.
- **One background re-save per template, one at a time.** A per-template
  flag puts a template in the re-save queue once. One worker drains the
  queue for the start sweep and for creates alike, and runs
  `resaveTemplateSnapshotLocked` under `withTemplateSnapshotLock`. Each
  save boots a template VM (a TAP slot, a build slot, the template's
  memory), so many mismatched templates never boot many VMs at once. The
  start sweep queues them (`templateNeedsResave` gets a "format" reason),
  and so does the first create that meets a mismatch (a restored owner,
  or a probe that latched after the sweep).
- **The warm pool** skips a mismatched template in `ListWarmableTemplates`,
  next to the nested-virt filter (`daemon.go:2609`).
- **Push the new copy (D9).** The node that holds the template's row
  pushes it. Rows are written only by the template's create
  (`createTemplateRow`), so that node is the template's owner, however its
  files arrived: an owner restored from a backup, whose files came back
  from the registry (`EnsureTemplateLocal`), pushes its re-save too. On a
  node that pushes, `SwapTemplateSnapshot`'s `UPDATE` also moves
  `push_state` from `active` to `pending`, in the same statement, so a
  crash can't leave a re-saved template unpushed. The re-save then wakes the push worker
  (`kickTemplateArtifactPushReconciler`, `service.go:5401`), as the build
  path does after `markTemplateForPush` (`service.go:5382`,
  `template.go:416`). A push already running when the swap lands must
  push again: when it finishes, the pusher sets the row `active` only if
  the row's checksum is still the one it pushed, and `pending` otherwise.
  The nested-virt re-save gets the same push, which it lacks today.
- **Metric:** `aerolvm_firecracker_template_format_boots_total`, the
  creates that booted because of a format mismatch.

### 4.5 Moves and drains (Release A, D6, D10)

**The snapshots no node can load.** After Release B is on every node:

- every stop made under Release A is in format 9 (v1.15.1);
- every VM started before the swap is still a v1.15.1 process (running VMs
  keep their process, §4.6), so its next stop also writes format 9.

No Release B node can load format 9 (fact 1). With D6 alone, a drain could
never move these sandboxes, and replacing the machine would lose them. D10
converts them on their own node first. The same steps cover the rarer
cases: a node with an operator's own binary, or a binary changed outside
the upgrader. Another sandboxd build is already refused
(`snapshotTargetFits`, fact 14).

- **Transport.** `capacity.Snapshot` (`pkg/capacity/capacity.go`) gets the
  node's latched format (`omitempty`, KVM nodes only). It travels in the
  capacity heartbeat (fact 14), not in gossip. No Raft or FSM change. A
  heartbeat can be stale (the target's binary changed since); the import
  check below still refuses then.
- **Placement.** `snapshotTargetFits` refuses a target whose format can't
  load the source's. A target that reports none is refused when the
  source reports one ("unknown is refused", as for KMS fingerprints).
  `pickSnapshotTarget` (`internal/cluster/snapshot_move.go:474`) first
  tries targets with the same format, then any that can load it. The
  second pass runs only when the first finds none, as `otherKMSKeyTakes`
  does.
- **Each sandbox's own format.** A node's format is not always its
  sandboxes' format: an old VM or an old stop is older. The source knows
  each one's format (its VM record or its manifest, §4.1). The move action
  names the target's format, and the source compares the two before it
  stops anything: the release-snapshot action's `stopOne`
  (`internal/service/decommission.go`) runs `moveFormatAnswer` under the
  lifecycle lock, before the fence. When the target can't load it, the
  source answers `needs_conversion` with the sandbox's format, and nothing
  is stopped. The leader then picks once more for that format. A stopped
  sandbox with no known format answers `needs_conversion: unknown`. A
  running VM with no recorded format (started before Release A) goes on:
  its format is known only once it stops.
- **Export and import.** For a KVM memory snapshot, `moveManifestRefusal`
  refuses a manifest with no format, at export and at import. A manifest
  with no format (a stop from before Release A) gets one at export first:
  the source describes its state file once and keeps the answer. The check
  against a binary runs only at the import: `movedFormatRefusal` asks this
  node's binary as it is now (a new probe when the file changed since the
  latch) and refuses a format it can't load, before the memory file
  arrives. At export the binary is the source's own, which says nothing
  about the target: a format 9 stop on a Release B node must still move to
  a node that loads format 9. The target never boots a moved sandbox fresh
  (D6).
- **The cost after Release B.** A VM started before Release A that still
  runs has no recorded format, so the release lets it go on (above). Its
  stop writes format 9, and the move fails at the export (when the node's
  binary can't describe the old stop) or at the import. The source then
  runs it again; its binary can't load format 9, so that is a fresh boot
  (§4.2), and its running programs are lost, as with a conversion (D10).
- **After a refusal** the existing rule holds: the sandbox starts again
  where it was. On the source it restores, or boots fresh by §4.2.

**Convert on its own node (D10).** The leader sends the source a new
move action, `convert`, only when all of these hold: the source answered
`needs_conversion`; no live node's heartbeat names a format that can load
the sandbox's own format; and some live target's format can load the
source node's own format, so the converted sandbox can then move. When no
live target can load the source node's format either, converting would
not help: the sandbox "cannot move yet", as today, and the leader sends
no `convert` that would leave it stuck again on the next pass.

`convert` carries `Incarnations` like every move action (R10,
`MoveAction`, `internal/cluster/decommission.go:200-205`). Under the
sandbox's lifecycle lock, the source checks the lifetime and that the
sandbox still needs converting. It then runs the conversion detached from
the leader's request and answers `converting` at once. A repeat `convert`
for a sandbox whose conversion is still running answers `converting`
again and starts nothing. The steps:

- **a running sandbox:** stops it (its old VMM writes the old format) with
  a new stop reason, `format_conversion`, and starts it at once. The
  binary can't load the old format, so the start boots fresh by §4.2. It
  runs again, now in a VM of the node's own binary. A crash between the
  stop and the start leaves it stopped with reason `format_conversion`.
  The source answers `needs_conversion` for a sandbox stopped with that
  reason, so the leader's next pass sends `convert` again, and it
  finishes the job with a start before the sandbox moves.
  The stop may skip writing the memory file, since this binary can't load
  it; its disks are synced first (§4.3) as for any stop.
- **a stopped sandbox:** before the start, the source saves the stop's
  reason (`StatusReason`, for example `idle`) and wake setting
  (`WakeArmed`, `pkg/models/types.go:1188-1194`) in the sandbox's row: a
  new nullable column, `conversion_restore`, holding
  `{"reason": …, "wake_armed": …}`. It then starts the sandbox (a fresh
  boot), stops it again in the node's format with the saved reason and
  wake setting, and clears the column. A serverless sandbox still wakes
  on its next request. A crash between the start and the stop leaves it
  running with the column set. The source answers `needs_conversion` for
  a running sandbox with the column set, so the next pass, under any
  leader, sends `convert` again, and it finishes the job: stop with the
  saved values, clear the column, then the move.
- **The user's action wins.** A user's start or stop
  (`StartSandbox`, `StopSandbox`, `internal/service/service.go:4290`,
  :4676) clears `conversion_restore`, under the same lifecycle lock. So a
  `convert` never stops a sandbox its user started on purpose, and never
  overwrites a reason the user's own stop wrote.

Either way it ends as it began, running or stopped, with its disks kept.
Its running programs and its /tmp are lost, as on any fresh boot. The same
pass, or the next, then moves it as usual, memory and all. It lives in the
leader's `EvacuateNode` pass, so a drain (`aerolvm drain --evacuate`) and
the Kubernetes operator's machine turn both get it (fact 14).

- **Audit and metric.** Each conversion writes a record of a new kind,
  `node.snapshot_format_conversion`, to the sandbox's own audit log,
  through the same audit stream as `NoticeDecommission`. It names both
  formats and says the running programs were restarted. The count is
  `aerolvm_firecracker_format_conversions_total`.
- **Not the tenant's work.** Its start uses the pre-step's `startCause`
  (§4.3): no team quota check, no usage window.
- **Capacity on the source.** A running sandbox's conversion keeps its
  own reservation. A stopped one needs room for one VM on the source while
  it boots. The source converts one sandbox at a time; when host admission
  has no room, the sandbox waits for the next pass, after the moves have
  made room. The drain's "no new sandboxes" rule doesn't stop it: it is
  the same sandbox, not a new one.
- **The deadline.** A conversion is part of a move's try. Before the
  deadline, the first pass that sees the need converts the sandbox, and
  that pass or the next moves it. On the deadline's pass, the "one more
  try" every sandbox gets includes the conversion while the pass's own
  time lasts (`passMovesDeadline`). A sandbox still not moved then is
  stopped with the rest, as today, and is lost with the machine.
- **Only the format.** A conversion runs only when the format is the one
  thing in the way. A sandbox that also needs another CPU type, build or
  KMS key still "cannot move yet", as today.
- **Retries.** A second `convert` (a retry, or a new leader) is checked
  against `Incarnations` first, as the first one was. It then finds the
  sandbox converting (`converting`), stopped with reason
  `format_conversion` (it starts it), running with `conversion_restore`
  set (it stops it with the saved values and clears the column), or
  already in the node's format with nothing saved (it does nothing). Each
  of these steps is safe to repeat. A worker too old to know the action
  answers an error, and the sandbox stays "cannot move yet".
- **The new column.** `conversion_restore` is added the
  `/add-store-column` way: an idempotent `ALTER TABLE sandboxes ADD
  COLUMN`, as `wake_armed` was (`internal/store/store.go:1025`), the row
  scanners, and a regression test. It is local to the node, like
  `wake_armed`, and is always clear before a move, so no move carries
  it. A node rolled back to a release without the column ignores it.
- **The new stop reason.** Status reasons are part of the API
  (`pkg/models/types.go:42-45`): `format_conversion` goes in each SDK's
  list of reasons, in the lifecycle docs' reason table and in the
  `aerolvm_sandbox_stops_total` label list. The SDKs decode reasons as
  plain strings at run time, so an older SDK still reads it.

**What still waits** goes in the "cannot move yet" list in
`docs/src/content/docs/kubernetes/operations.mdx` (step 2, "Replace a
machine") and in the cluster docs: a sandbox whose snapshot no node can
load is converted on its own node first, and loses its running programs.
The operator's options for one that still can't move: bring the other
nodes to the same release and pins, let the deadline stop it, or destroy
it.

**Cluster correctness.** No FSM, Raft, recovery or owner-watcher change,
so no replay or split-brain risk. Older nodes ignore the new heartbeat
field. A leader change re-reads the heartbeats; the conversion is safe to
repeat. Single-node mode (`EnableCluster=false`) never moves. Regression
tests go next to `internal/cluster/snapshot_move.go` (in the style of
`TestSnapshotTargetFitsKMSFingerprint`), `internal/cluster/decommission.go`
and `internal/service/decommission.go`.

### 4.6 Upgrade paths (D4)

**`aerolvm upgrade` (Release A code; it runs the A→B upgrade).**

- New roles: `firecracker`, `jailer`, `kernel`, `kernel_config`. Their paths
  come from the env files, read as systemd loads them for sandboxd
  (sandboxd.env, then cluster.env, then local.env, a later file winning;
  the Terraform bootstrap and Ansible write the switch and paths to
  cluster.env only, and Firecracker set up by hand keeps them in
  local.env): `SB_FIRECRACKER_BINARY`,
  `SB_JAILER_BINARY`, `SB_FIRECRACKER_KERNEL` and that path plus `.config`
  (`ResolvePaths`, `internal/nodeupgrade/paths.go`). In privilege mode
  split the root helper runs the VMs, so the switch and paths are read as
  its unit loads them: sandboxd.env, cluster.env, rootd.env, never
  local.env.
- Where the files come from: each release ships the four files per CPU
  type as release assets, listed in `checksums.txt`. The upgrader checks
  each against its `--sha256`, as for sandboxd. The asset pattern
  (`request.go:74`) and the rollout's file list accept them, and servers
  can copy them to other nodes, so an offline rollout still works.
- The replace rule: a file is replaced when it is missing, or when its
  SHA-256 is one of AerolVM's known pins (a list embedded in sandboxd, kept
  equal to `versions.env` and `install.sh` by a test). Any other hash is the
  operator's own file: it is kept, logged, and named in the upgrade status.
  Files go in pairs, both or neither: firecracker with jailer, and the
  kernel with its config.
- Ownership: each file keeps the owner and mode of the file it replaces
  (root, 0755 for the binaries and 0644 for the kernel, as `install.sh`
  writes them; on a node where VMs run as the jailer user the kernel is
  root's with the jailer's group, 0640, and the live run saw it keep
  that). In privilege mode split the root helper runs only a
  firecracker and jailer that root owns, and checks the kernel at the
  first VM (fact 16), so a file written as sandboxd's user would stop every
  VM.
- Order: before sandboxd in `swapOrder` (`request.go:30`), so "a new
  sandboxd on disk means every other file is new" still holds for
  recovery. The `.prev` copies (`internal/nodeupgrade/files.go:205`) make
  a rollback restore them.
- Running VMs keep running: the jailer copied the binary into each VM's
  chroot, and sandboxd's restart keeps VMs (`internal/nodeupgrade/vmm.go`).
- Release B sets `upgrade_from_min` to Release A
  (`cmd/releasemeta/policy.go:12`), so `aerolvm upgrade plan`, the
  upgrader and the cluster rollout refuse a jump from an older release.
  A direct `install.sh` install and Ansible don't check it (fact 16), so
  Release B's notes say to install Release A first on those paths.

**`install.sh` (Release B's script).**

- A node whose installed sandboxd has the new roles gets the Firecracker
  files through the upgrader hand-off, like the other binaries, so the
  pre-step and the replace rule run there.
- A direct install (a first install, or an older node):
  - firecracker and jailer: replaced when their version differs, as today;
  - kernel (`install_firecracker_kernel`, :3925): installed when missing;
    replaced when its SHA-256 equals the previous pin (5.10.245's, kept in
    a list of previous pins); kept otherwise, with a message. The config
    goes first, as today.

**Ansible (Release B's playbook).** The kernel task reads the kernel's
SHA-256 (`stat` with `checksum_algorithm: sha256`). Missing or equal to the
old pin: download with `checksum: sha256:<pin>`. Anything else: keep it and
say so. Same for the config. The tarball is checked against a pinned
SHA-256 too (hardening; today only against upstream's own `.sha256.txt`,
fact 16).

**Terraform (Release B, D11).** The bootstrap stops carrying its own
Firecracker pins. When no URL is given, the install goes to the
`install.sh` the node already runs (fact 16): `install.sh` installs the
firecracker, jailer, kernel and config it pins, checked against its SHA-256s,
with its mirror fallback (`fetch_pinned`), at the paths the node is given.
`install.sh` learns to take those three paths, defaulting to today's. The
Terraform defaults `version`, `kernel_ci_version` and `kernel_version`
(`Terraform/variables.tf:511-513`, and the same in `Terraform/root/`) go
away, so a later pin bump in `install.sh` changes no node's bootstrap and
replaces no node. An operator who still sets one of the three fails
`validation` with a message to give URLs and SHA-256s instead; Terraform
never drops a set value without a word. An operator's own URLs still
work, and need their SHA-256s set too (a `validation` rule; hardening).

Where the bytes change: the hand-off adds `install.sh` arguments, and
those must be in `INSTALL_ARGS` before `install.sh` runs: the plain call
(`bootstrap.sh.tftpl:380`) or, in one-line-join mode, the `init` and
`join` calls (:405, :629). Section 2d (`%{ if with_firecracker ~}`,
:818-964) runs after them, so it can't hold them. A new block near
:283-289, outside the one-line-join and split guards there, adds them.
It is guarded by `with_firecracker`, `auto_install_artifacts` and an
empty operator URL, the same test section 2d's pinned download uses
today (:887); that pinned download goes, and 2d keeps the operator-URL
path. The template's header comment stays as it is (its variable list,
:5-46, names `firecracker_version` at :13-14): it is part of every
node's bootstrap, so editing it would replace every node, a seed without
Firecracker too. A false guard renders no bytes, so a node without
Firecracker keeps a byte-for-byte equal bootstrap and is never replaced
(a render test).

This one change still alters every Firecracker node's bootstrap once. The
runbook (in `docs/src/content/docs/cluster/aws.mdx` and the release
notes):

1. **Never a plain `terraform apply`** for this release. Nothing in
   `Terraform/` sets `create_before_destroy`, and replacing the seed
   replaces every node (fact 16). Always apply with `-target`, and check
   that the plan never lists `aws_instance.seed` (Q13).
2. **Upgrade in place first** with `aerolvm upgrade`, so every node runs
   Release B before any machine is replaced.
3. **Then one Firecracker node at a time:** `aerolvm drain <node>
   --evacuate` until it is empty (old snapshots are converted first,
   §4.5), then `aerolvm delete node <node>`. A server or mixed node needs a
   new server join token in `node_join_tokens` ("Add a node later" in
   `aws.mdx`). Then
   `scripts/terraform.sh apply -target='module.aerolvm.aws_instance.joiner["<node>"]'`,
   and wait until the node has joined again before the next one.
   `scripts/terraform.sh` runs Terraform/root, which calls this module as
   `module "aerolvm"` (`Terraform/root/main.tf:8`). An operator who uses
   the module by URL from their own root writes `module.<name>.` with
   their own module name instead.
4. **The seed last**, following the seed steps in `Terraform/README.md`.
   A replaced seed runs `init` again and every joiner is replaced with it
   (fact 16), so for a seed that runs Firecracker this is a cluster
   rebuild. See Q13.

**Kubernetes.** The worker image carries the KVM firecracker, jailer and
kernel. `swapAgent`'s in-place image swap brings v1.18.0 and 6.18.65:
new VMs use them; running VMs keep their process. Pods are not replaced.
`operations.mdx:83` says the operator "swaps the AerolVM server in place";
Release B's docs add that this swap also moves Firecracker and the guest
kernel, and what that means for stopped sandboxes. The operator rolls
first, so B's operator runs the pre-step on each worker before its swap:
it calls `/v1/cluster/nodes/{id}/upgrade-prepare` on a server (the
operator talks only to servers, fact 17) and polls it, with the same
2.5-minute default budget (§4.3). That is one new method on
the operator's API client (`operator/internal/controller/aerol.go`).
arm64 images keep v1.15.1 (the build takes per-arch pins, §4.7).

### 4.7 Pins and kernel (Release B, D8)

Today one value covers both CPU types:

| Pin | Where |
|---|---|
| `FIRECRACKER_VERSION`, `FIRECRACKER_KERNEL_CI_VERSION`, `FIRECRACKER_KERNEL_VERSION` | `packaging/images/versions.env:35-43`, `scripts/install.sh:347-359`, `packaging/images/aerolvm.Dockerfile:33-41`, fetch at :79-94 |
| `version`, `kernel_ci_version`, `kernel_version` | `Terraform/variables.tf:511-513`, `Terraform/root/variables.tf:511-513` |
| `firecracker_version`, `firecracker_kernel_ci_version`, `firecracker_kernel_version` | `Ansible/inventory/group_vars/all/defaults.yml:131-133`, `Ansible/README.md:558-560` |

Release B splits each into an x86_64 and an aarch64 value. Terraform's copy goes away instead (D11):

| | x86_64 | aarch64 (unchanged) |
|---|---|---|
| Firecracker | v1.18.0 | v1.15.1 |
| CI kernel folder | `20261209-90f750c9a2cf-0` | `v1.15` |
| Kernel | 6.18.65 | 5.10.245 |
| Hashes | §3 fact 7 | today's |

Other changes:

| File | Change |
|---|---|
| `scripts/install.sh` | the x86_64 `FIRECRACKER_SHA256_*`, `FIRECRACKER_BIN_SHA256_*`, `JAILER_BIN_SHA256_*` (:347-359); `download_pins` (:389) per arch, with the x86_64 `.sha256.txt` hash (:428) and new kernel and config lines (none today); the previous-pins list for the kernel rule |
| `packaging/images/versions.env` | the same values; the comment that cites R18 (:47) |
| `Terraform/templates/bootstrap.sh.tftpl`, `Terraform/variables.tf`, `Terraform/root/variables.tf` | with no URL, a new guarded block near :283-289 adds `install.sh` arguments to `INSTALL_ARGS` before `install.sh` runs (:380, or `init` and `join` at :405 and :629; D11, §4.6), so section 2d's own pinned download (:887-919) and the version defaults (:511-513) go, and a set `version` fails `validation`; the header comment (:5-46) is not touched; `install.sh`'s `fetch_pinned` takes the mirror, so `mirror_path_for` (:117-134) needs no kernel case; an operator's URLs (:921-942) need their SHA-256s |
| `Ansible/playbooks/configure-ops.yml` | per-arch defaults and the checksums (:531-540, :595-644, :683-706) |
| S3 dependency mirror | add the v1.18.0 x86_64 tarball, binaries and `.sha256.txt`, and the 6.18.65 kernel and config; keep v1.15.1 (arm64 and rollbacks). Uploaded with `scripts/mirror-sync.sh` as a hard step before B1 merges (D14). |
| `internal/runtime/firecracker/driver.go:1590`, `warmspawn.go:8` | comments say "v1.15"; make them "v1.15 to v1.18" |
| test data that names the old pins | `integration-tests/safety/bootstrap_download_mirror_test.go:171-173`, `mirror_sync_test.go:449-451`, `m2_spikes_test.go:396` (`5.10.245`), `internal/runtime/firecracker/install_script_test.go:179`, `guest_ipv6_kernel_test.go:12` |
| `integration-tests/k8s/m2-eks/build-job.yaml:5` | the comment naming "v1.15.1 (KVM) and v1.18.0 (Nitro)" |
| `plans/security-gaps-m1-m4.md` | mark R18 (1260, 3180-3184, 3390) and D16's two-binary rule (2992-3031) as replaced by this plan |

`FIRECRACKER_NITRO_VERSION` stays as it is (v1.18.0); both pins stay (D15).
`internal/runtime/firecracker/nitro_test.go:180` keeps "v1.15.1" on
purpose: it is the "too old for Nitro" example.

### 4.8 Jail, seccomp and nested virtualization

- **The jailer's arguments don't change** (fact 19). The VMM still runs as
  the jailer's user, in its chroot, with Firecracker's built-in seccomp
  filter on. v1.18.0 ships its own filter for its own system calls.
- **Nested-virtualization hardening holds on every new path.** A fresh
  boot and a template boot call `configureGuestCPU`, like any boot. A load
  keeps the snapshot's CPU, as today; a template saved again takes the
  current setting.
- **Checked live** (§9): the VMM's user and chroot, `Seccomp: 2` in its
  /proc/<pid>/status, and no VMX or SVM flag in the 6.18 guest's
  /proc/cpuinfo with nested virtualization off.

## 5. How the KVM fast path stays fast

| Path | Added work | When |
|---|---|---|
| Create: snapshot clone or warm claim | one string compare (the template's format against the latched one) and one `stat` of the binary at spawn | every create; no exec, no store read |
| Create from a template whose format doesn't match | a template boot, at cold-boot speed | only after a binary change, until its one background re-save ends; counted |
| Start: restore | one string compare | every start |
| Start: a stop from before Release A | one `--describe-snapshot` exec | once per such sandbox |
| Start: fresh boot | about a cold boot | once per old snapshot |
| Stop | one `GET /machine-config` over the API socket | every stop |
| Stop of a guest that can't freeze | an agent from Release A on syncs before it answers the freeze; an older agent gets one `sync` exec, bounded at 1 minute or half the caller's time | those guests only |
| Stop with a caller's deadline | each wait on the guest (`pre_snapshot`, the freeze, the thaw after a cut freeze, the sync) takes at most half the time left when it starts (one `ctx.Deadline()` read each); a flush that would have ended in the other half now ends unflushed | every KVM stop with a deadline; no new I/O |
| Upgrade | the pre-step, within a quarter of the node timeout | every upgrade; nothing to do when no stopped sandbox is unflushed |
| Drain of a sandbox no node can load | a fresh boot and a stop on its own node | once per such sandbox, during a drain |
| `LoadSnapshot` | `track_dirty_pages` in place of `enable_diff_snapshots` | same behavior |
| Daemon start | the probe (two execs); one describe per old template row | the probe every start; the describes once ever |
| v1.18.0 and kernel 6.18 | whatever they cost | measured, and gated (§9) |

The first create after a daemon start finds the latch already filled. If
the probe failed, creates behave as today (try the load) and a background
probe runs; nothing new runs on the create path.

## 6. Non-negotiables (CLAUDE.md, `pr-review.md`)

- **Boot-path latency.** §5. Each PR that touches the create path says so
  in its description, first call included.
- **Idempotency.** A retried Start after a fresh boot finds the running VM
  (`startChecks`, `sandbox_snapshot.go:471`) and returns its state. A
  retried Start after a failed fresh boot finds the kept folder untouched
  and tries again. Concurrent Starts are serialized by the lifecycle lock
  `StartSandbox` takes (`service.go:4290`). A repeated pre-step finds
  nothing left to do; a call while one runs gets that run's progress; each
  sandbox is checked again under its lock. A repeated `convert` finds the
  sandbox already converted and does nothing. A repeated template re-save
  is single-flighted and swaps only if the row is unchanged
  (`SwapTemplateSnapshot`). A repeated upgrade with the Firecracker roles
  is a no-op when the files already match.
- **Failure-path consistency.** The fresh boot writes nothing to the store
  or the kept folder; it unwinds as a failed create does (§4.2). The sync
  never fails a Stop: it records `failed` or `skipped` and goes on. Every
  wait on the guest at a KVM stop (`pre_snapshot`, the freeze, the thaw
  after a cut freeze, the sync) takes at most half of what the stop's
  caller left when that wait starts, counted from before its connect, so
  none can use up the pause's time (§4.3); the pause and the snapshot can
  still fail on their own, as before. A freeze the stop could not take
  back is lifted by the failed stop's thaw, or at Start (`thaw_owed`: one
  `thaw_fs` within Start's own time, no retry, plus the agent's
  `post_resume`), so a Start never waits out the flush the stop cut. The
  re-save swaps the row only when it is unchanged, and the swap and the
  push mark are
  one `UPDATE`, so no crash leaves a re-saved template unpushed. The
  upgrader's swap keeps its existing all-or-nothing rule with `.prev`
  copies. The pre-step never ends an upgrade (§4.3). A conversion that
  fails leaves the sandbox as a failed start does, and the next pass tries
  again.
- **Cluster.** A field in the capacity heartbeat, the move target choice
  and a new `convert` move action (§4.5), plus a node-scoped cluster route
  that a server forwards to the node (§4.3). No FSM, Raft, recovery or
  owner-watcher change. No-op with `EnableCluster=false`.
- **Lazy bootstrap.** The probe uses the `atomic.Bool` + `sync.Mutex`
  pattern; a failure is not latched.
- **Store.** Two new columns, each through `/add-store-column`:
  `snapshot_format` on `firecracker_templates` (§4.4, A4) and
  `conversion_restore` on `sandboxes` (§4.5, A8).

## 7. Two releases, eleven PRs

Order: Release A's eight PRs, then Release B's three. Nothing merges until
all eleven are green offline and the live run (§9) has passed. The mirror
upload (D14) is done before B1 merges. Then Release A merges and ships.
Release B merges and ships after it; its `upgrade_from_min` makes every
node run A first.

### Release A (Firecracker stays v1.15.1)

| PR | Title | Holds | Tests (offline) |
|---|---|---|---|
| A1 | `feat(firecracker): record the snapshot format, VM shape and disk layout` | §4.1: the probe latch shared with `requireFirecrackerVersion`, run at daemon start inside `if cfg.EnableFirecracker`, before VM adoption, the warm pool and the API; `snapshot_format` in `vmmRecord` and the manifest; the binary-identity `stat` (inode, size, mtime, ctime), after the VMM's API socket is up, against the latch read before its start (Create, Start, warm spawn); `vcpu_count`, `mem_size_mib`, `root_read_only`, `root_overlay`; the rule; the describe fallback, only on bytes whose checksum matches the manifest (on the jailer path, the staged copy it reads); Start's probe limited to one per interval, never queued; `track_dirty_pages` | the rule by table (same, older minor, newer minor, other major, unknown, a form AerolVM did not record); the latch (one exec for many callers, a failure not latched) with fake binaries, as `driver_coverage_test.go` does; the daemon probes only with Firecracker on, before it serves; Stop records each field, and the VM's own format, not the latch's; a Nitro VM records no format and no layout; a changed binary file gives unknown, also when it changes as the VMM starts, in all three places; the create path never waits on a probe; Starts never queue behind a hung probe; the describe fallback's three outcomes, its timeout, its output limit, and a child left holding its output; a state file that is not the stop's is never described; the load body has `track_dirty_pages` and no `enable_diff_snapshots`; a tag-gated test (§8) |
| A2 | `feat(firecracker): boot fresh from kept disks when the binary can't load a stop snapshot` | §4.2: `bootFromKeptDisks` shared with `startNitro`; `runtime.WithStartSpec` set in `startSandboxLocked`; `d.allowed.Fresh`; the create path's unwind; D12's size and layout for old manifests; D13's audit line; the log lines and metrics | table-driven over the five create shapes × {new manifest, old manifest}: disks, `aerolvm.root_overlay`, boot line, size (the template's for a template-snapshot sandbox with an old manifest), `start_command` only with a command, env only from the loader, `allowed.Fresh` and never the manifest's list, adopt; a template row gone or rebuilt refuses; an unflushed old stop boots and writes one audit record; a failure at each step leaves the kept folder byte for byte unchanged; a VM that won't stop is held; a retry after success returns the running state; a start with no loader refuses; the service test that every `startSandboxLocked` caller passes the spec; the Nitro tests unchanged and green. Each manifest field is checked on its own, since A1's fields arrive apart: a format with no disk layout (a VM made before A1 and stopped after it), and a missing shape, which falls back to D12. A2 decides on purpose what a damaged state file under an old manifest means (A1 refuses it as corrupt before any describe) |
| A3 | `feat(firecracker): sync a guest's disks before pausing it when it can't freeze` | §4.3, first half: toolboxd's `OnFreezeFS` syncs before it refuses an overlay root, and says so; for older agents, the stop context value from `stopSandboxLocked` and `sync` over the exec API; `guest_sync` | toolboxd: an overlay root is synced before the refusal, and the answer says so (extends the `OnFreezeFS` tests); driver: a new agent's answer records `done` with no exec; an old agent gets the exec; `done` and `failed` freezes get neither; no shell in the guest, a sync error or a timeout records `failed` and the stop goes on; no address or token records `skipped`; the token never reaches the manifest; extends `TestStopFreezesTheGuestBeforeThePause`; every guest wait at Stop on the budget from before its connect, with no deadline, short deadlines, a slow connect and under the floor; the thaw after a cut freeze within the budget, `thaw_owed` when it gets no answer or an error, lifted by a failed stop and by one thaw at Start that never waits out the flush |
| A4 | `feat(templates): record each template's snapshot format; boot and save again on a mismatch` | §4.4: the column, both manifests, the sweep's describe for old rows, the pull's describe, the resolver field, the template boot (template size) on a mismatch, the warm-pool filter, the single-flight re-save on one queue, the push mark | store test for the column (idempotent `ALTER`); the sweep describes old rows once and starts re-saves for mismatches (extends `TestResaveTemplateSnapshotsForNestedVirtAtStart`); a mismatched create takes `templateBoot{sharedRoot, rootOverlay}` with the template's CPU and memory, not the request's, and not a rootfs copy; the warm pool skips it; one re-save for many creates; `SwapTemplateSnapshot` moves an `active` row to `pending` in the same `UPDATE` on a node that pushes; a push in flight when the swap lands pushes again; a restored owner's re-save is pushed too; creates and the sweep save one template at a time; a template's format is recorded after `WaitSocket`, against the latch read before the VMM started, as A1 does for VMs |
| A5 | `feat(cluster): move a sandbox only to a node that can load its snapshot` | §4.5: the heartbeat field, `snapshotTargetFits`, the same-format pass in `pickSnapshotTarget`, the per-sandbox check and `needs_conversion` answer at the release (before the stop) and the leader's one re-pick, `moveManifestRefusal` (refuses an empty format), the format filled at export, the import's check of its binary as it is now (`movedFormatRefusal`); exported getters on the driver for the node's format (A1's latch, for the heartbeat) and each sandbox's format (its VM's facts, or its stop manifest's); the leader's deadline sent with the move action, so a remote source's stop keeps time for its pause (§4.3 "A move's release step", TODOS.md) | next to `internal/cluster/snapshot_move.go`: fits and refusals by table (same, loadable older minor, newer, unknown target, no source format); the same-format target wins; an old heartbeat (no field) still fits between same-build nodes that both report none; a stale heartbeat that names a loadable format while the target's binary changed is still refused at import; the release answers `needs_conversion` for an old VM or an old stop and stops nothing; the leader picks again at most once; driver: import refuses an unloadable or empty format before the memory file; export fills an empty format |
| A6 | `feat(upgrade): aerolvm upgrade carries firecracker, jailer and the guest kernel` | §4.6: the four roles, their paths, the replace rule with the embedded pin list, the two pairs, ownership and mode, `swapOrder`, the release assets, `release.yml` shipping them | `internal/nodeupgrade` tests: each role swapped and kept as `.prev`; an operator's own file kept and reported; firecracker and jailer both or neither, kernel and config both or neither; a swapped file keeps root ownership and its mode, and passes the root helper's file rule (`checkRootBinaryFile`: root's plain file that no one else can write) in privilege mode split; a rollback restores them (it renames each `.prev` back, and that file returns with its old inode, size and mtime; its new ctime is what lets A1's binary check (`sameBinary`) see the change, so a VM started in between records no format rather than the old one); the pin list equals `versions.env` and `install.sh`; the asset pattern takes the new names |
| A7 | `feat(upgrade): start and stop unflushed sandboxes before the Firecracker swap` | §4.3, second half: the service operation, its `startCause`, its budget in the request; the local and cluster routes and the node's internal route; `BeforeStop` as the pre-step then `serverStopGuard`; `sandboxd upgrade prepare`; the operator's call before `swapAgent` | which sandboxes are picked (by manifest); one at a time; a sandbox started by its user meanwhile is skipped under the lock; reason and wake kept; no quota check, `LastActiveAt` kept, no usage window; the budget stops it cleanly and the rest fall to D13; a concurrent call gets the running run's progress; a second run does nothing; the pre-step runs before `serverStopGuard`, and its failure never ends the upgrade; no hook when sandboxd was not running; the cluster route forwards to the named node, refuses sandbox IDs and acts only on that node's sandboxes, and needs `permFleet`; the local route needs `permFleet` and answers in cluster mode; the internal route answers a server's certificate and gives a worker's certificate 403; the operator calls it before the swap and goes on at a 404 |
| A8 | `feat(cluster): convert a snapshot no node can load on its own node during a drain` | §4.5, D10: the `convert` move action, the leader's choice to send it, the source's start and stop, the `format_conversion` stop reason (server, five SDKs, docs), a store change (the nullable `conversion_restore` column on `sandboxes`, added the `/add-store-column` way), the audit record and metric, capacity and deadline rules | next to `internal/cluster/decommission.go`: a sandbox whose only blocker is the format is converted, then moved; one blocked by CPU type, build or KMS key is not converted; no `convert` is sent when no live target can load the source node's own format; a `convert` whose incarnation is stale stops nothing; the deadline's last try includes the conversion while the pass's time lasts; a repeat `convert` while one runs answers `converting` and starts nothing; a `convert` after it finished does nothing; a worker that doesn't know the action leaves it "cannot move yet". Next to `internal/service/decommission.go`: a running sandbox is stopped with reason `format_conversion` and booted fresh, a stopped one booted fresh and stopped again with its first reason and `WakeArmed`; it ends running or stopped as it began; a crash after the stop leaves reason `format_conversion`, and the next `convert` starts it; a stopped sandbox's reason and `WakeArmed` are saved in `conversion_restore` before the start, and the column is clear when it ends; a crash after the start leaves it running with the column set, and the next `convert`, under a new leader too, stops it with the saved values, clears the column, and only then does it move; a user's start or stop in between clears the column, and a later `convert` neither stops it nor changes its reason; a repeated `convert` at each step ends in the same state; a stale incarnation touches neither the sandbox nor the column; one audit record of `node.snapshot_format_conversion`; no quota check; no room on the source waits for the next pass. Next to `internal/store/store_test.go`: the column is added idempotently (the migration run twice), reads null on an old row, and round-trips through set, read and clear |

### Release B (the switch)

| PR | Title | Holds | Tests (offline) |
|---|---|---|---|
| B1 | `chore(firecracker): x86_64 KVM backend to v1.18.0 and guest kernel 6.18.65` | §4.7 for `versions.env`, `install.sh` (pins, `download_pins`, the kernel rule, the hand-off of the Firecracker files, the three install paths), the Dockerfile, the comments and test data; `upgrade_from_min`. From A6's review, two rollback gaps: (1) a rollout's `PrevFiles` lack the firecracker/jailer pair when no node of a CPU type reported it (a node whose jailer sandboxd can't read); on a rollback the leader fills that pair from the previous pins, and the node's replace rule still keeps an operator's own files (a leader still on A does not fill it); (2) a node back on A has no v1.18 pin, so A's replace rule takes a v1.18 pair for the operator's own and keeps it, even under `--rollback` with `--sha256` (`TestNoUpgradeCommandPutsBackAPairAClusterRollbackLeft` shows the rule does this for a pair it has no pin for); B fixes it or shows a node can't get there | the existing equality tests (`TestFirecrackerPinsMatchInstallScript`, `TestInstallShFirecrackerPinsMatchTerraformAndAnsible`); `install.sh` kernel cases: none, old pin (replaced), new pin (kept, no download), custom (kept), in the style of `TestInstallShInstallsFirecracker` and `TestInstallSwitchBackReplacesTheGuestKernel`; the three paths honored; arm64 still gets v1.15.1 and 5.10.245; the mirror layout (`TestMirrorSyncDepsPlanCoversTheMirrorLayout`); a rollback whose `PrevFiles` lack the pair puts the previous pins' pair back and still keeps an operator's own pair; a B to A rollback of a node with that gap ends on A's pair |
| B2 | `chore(firecracker): Terraform installs install.sh's Firecracker pins; Ansible on per-arch pins with SHA-256s` | §4.6 and §4.7 for Terraform (D11: the hand-off to `install.sh` in a new guarded block near :283-289, the header comment untouched, the version defaults removed, the `validation` rules for a set `version` and for operator URLs, the runbook with `module.aerolvm.` targets) and Ansible (per-arch defaults, checksums, the kernel rule) | Terraform render tests: a node without Firecracker renders a byte-for-byte equal bootstrap before and after; a Firecracker node with no URL passes the new `install.sh` arguments to the :380 call (and to `init` and `join`) and names no version; the header comment renders unchanged; a set `version`, `kernel_ci_version` or `kernel_version` fails `validation`; an operator URL with no SHA-256 fails `validation`; `TestBootstrapDownloadMirrorPinsMatchInstallSh` and `TestBootstrapDownloadMirrorFallsBack` still pass; Ansible: old-pinned kernel replaced, custom kernel kept, a wrong checksum fails, run with `ansible-playbook` as `integration-tests/safety/ansible_privilege_mode_test.go` does (skips when it isn't installed) |
| B3 | `docs: Firecracker v1.18 on KVM` | §10: the docs pages, the Terraform runbook, the R18 and D16 marks in `plans/security-gaps-m1-m4.md`, the release notes draft | the docs build |

Coverage: every changed Go package stays at or above 85%
(`/maintain-coverage` before each PR).

## 8. What is proven offline, and what needs the live run

| Claim | Offline | Live (§9) |
|---|---|---|
| The format rule, the latch, the fields Stop records | unit tests (A1) | step 2 |
| v1.18.0 can't describe a v9 state file, and prints `v12.0.0` for a v12 one | a tag-gated test that runs the real v1.18.0 binary on checked-in state files (no KVM needed: describe only reads the file) | steps 4-5 |
| The fresh boot for each create shape | unit tests with a fake VMM client (A2) | step 5 |
| `startNitro` still works after the refactor | the Nitro tests: `TestNitroStopKeepsTheDiskAndStartBootsItAgain`, `TestNitroStartFailureUnwindsAndKeepsTheDisk`, `TestNitroStartReportsARunningVM`, `TestNitroStopStartBudget`, `TestNitroConfidentialKMSStopAndStart`, `TestStartRefusesTheOtherBackendsStop` | none (no Nitro run planned) |
| Sync before pause | unit tests (A3) | step 2 |
| The pre-step: picks, lock re-check, budget, order before `serverStopGuard`, never ending the upgrade, the routes | unit tests (A7) | step 4 |
| Templates: describe, template boot, one re-save, warm pool | unit tests (A4) | step 6 |
| Push after a re-save | store and service tests (A4) | none: a single node has no registry |
| Moves | cluster and driver tests (A5) | none: a single node can't move; no two-node run is planned |
| Conversion on its own node during a drain | cluster and service tests (A8) | none, for the same reason; its two halves (an old VM's stop and fresh boot, an old stop's fresh boot and stop) are the fresh boot step 5 checks |
| Upgrader roles and the replace rule | `internal/nodeupgrade` tests (A6) | step 4 |
| The by-hand fix for a firecracker/jailer pair a cluster rollback left (A6's Known limits): re-run the `install.sh` of the release the node is on | none: read from `install_firecracker_release`, not run | step 1 |
| `install.sh`, Ansible and Terraform rules | safety tests (B1, B2) | none: the run upgrades through the upgrader |
| The 6.18 kernel takes our boot line and IPv6 setting | the `kerneltest` QEMU harness (`guest_ipv6_kernel_test.go`, arm64 hosts) run with the 6.18.65 aarch64 kernel. It proves the 6.18 config, not the x86_64 build. | step 5, x86_64 |
| v1.18.0's load path: `PATCH /drives` after load, `track_dirty_pages`, `PUT /cpu-config` | none: needs KVM | steps 5-6 |
| The VMM's user, chroot and seccomp; VMX hidden in the 6.18 guest | none | step 7 |
| Latency | none | steps 1, 3 and 8, the merge gates |
| Rollback B → A | unit tests (A2, A4) | step 9 |

The tag-gated test's two state files come from throwaway sandboxes in the
live run (a v9 one in step 1, a v12 one in step 6) that hold no secrets. It
reads the binary from an environment variable and skips without it, and it
skips while the files are absent. **A1 does not merge without them:** the
files are taken in the live run and added to A1 before it merges. This is
an open merge blocker on A1 until then; merges wait for the live run
anyway.

## 9. Live run (paid; needs the owner's OK first)

**Cost.** `make integration-single-fc` runs one `c5.metal`, on-demand only
(about $4.1 an hour). The run takes 2.25-4.25 hours with provisioning and
the three benchmarks; with one retry, **about $11-21**. The step 1
benchmark adds about 15 minutes (about $1). Staging through S3 costs
cents. Nothing starts before the owner says yes to this estimate.

**Builds.** Release A and Release B from their branches, built and tested
locally first (`make test`, the safety tests, a local smoke test of the
upgrader roles), so no paid time goes on a broken build.

**The latency rule.** The baseline is step 1's number, on today's release.
For warm-pool create p50 and snapshot-clone create p50, each on its own, a
release passes when its p50 is **under 100 ms AND at most
max(1.10 × baseline, baseline + 5 ms)**. With today's p50 of about 34 ms,
that bar is 39 ms. Release A (step 3) and Release B (step 8) are each held
to the same baseline, so two small slowdowns can't add up. A miss blocks
that release's merge, and its profile goes to `temp-benchmark/`. Start and
cold-boot numbers, including 6.18's cold boot, are reported as findings,
not gates.

1. **Old release.** `make integration-single-fc released keep`: the latest
   release, v1.15.1 and kernel 5.10.245. First the benchmark, with the
   warm pool on (`SB_FIRECRACKER_VMM_POOL_ENABLED`):
   `make integration-benchmark-fc-single FLAGS=--bench-only
   FC_SINGLE_BENCH_SAMPLES=50`. On a box that is already up, `--bench-only`
   runs only the benchmark (UC-94, Firecracker only) and provisions
   nothing. This is the baseline.
   Then the by-hand fix in A6's Known limits, which comes from reading
   the code and has not been run: put the v1.18.0 firecracker and jailer
   (staged through S3, as in step 4) over the installed ones, as a cluster
   rollback that lacked the pair leaves a node, and run this release's own
   `install.sh` asset (not the newest one) again with
   `--version <this release> --with-firecracker`. Check that both report
   v1.15.1 again, and that the kernel, its config and `sudo sandboxd
   version` are unchanged. Then create one sandbox of each create
   shape (§4.2), the warm-pool one included. In each, write a file and
   start a long-running process. Stop half and pause half. In a template
   sandbox with a writable root, write a file right before its stop, and
   one in /tmp. Keep one throwaway sandbox's state file for the tag-gated
   test. (On v0.7.7 a template sandbox's root is read-only, so the live
   run did the writable-root template check on a template built under
   Release A, in step 2.)
2. **Release A.** Stage the A build through S3 with `stage_to_node`
   (`integration-tests/lib/stage.sh`), never `scp`, and upgrade with
   `sandboxd upgrade node`. Check: the sweep recorded each template's
   format; loads with `track_dirty_pages` work on v1.15.1; a new stop
   records format, shape and layout, and a new stop of a writable-root
   template sandbox records `guest_sync=done`. Leave step 1's stopped
   sandboxes as they are.
3. **Release A's latency.** Step 1's benchmark command again, same box,
   same settings. The latency rule decides whether Release A may merge.
4. **Release B.** Stage the B build, the v1.18.0 x86_64 firecracker and
   jailer, and the 6.18.65 kernel and config through S3. Swap them
   explicitly with Release A's `sandboxd upgrade node` and its new roles.
   Its pre-step must first start and stop exactly step 1's unflushed
   sandboxes, one at a time, within its budget, while v1.15.1 is still
   installed; their manifests then say `guest_sync=done`. Then check each
   file's SHA-256 and owner on the node against §3 fact 7, and
   `firecracker --version` and `--snapshot-version`.
5. **Start everything.** Each stopped sandbox boots fresh. Check: the file
   is there, including the last write in the writable-root template
   sandbox, and the /tmp file is gone, as the docs say; `container_command`
   runs again; the env is there; exec and files work with the token; the
   port list works; the network works; the log line and
   `aerolvm_firecracker_fresh_boot_starts_total` show each fresh boot;
   nothing was fresh-booted that could load.
6. **New work on v1.18.0.** Create, stop and start: the memory restore
   works and the process survives. Pause and resume. Templates: the sweep
   saves them again; creates in between take the template boot with the
   template's size (the metric counts them); then creates load the new
   snapshot and the warm pool fills again. Keep one v12 state file.
7. **Jail and hardening.** The VMM runs as the jailer's user, in its chroot,
   with `Seccomp: 2`. With nested virtualization off, the 6.18 guest's
   /proc/cpuinfo has no `vmx` flag.
8. **Release B's latency, the merge gate.** Step 1's benchmark command
   again, same box, same settings. The latency rule decides whether
   Release B may merge.
9. **Rollback.** `aerolvm upgrade rollback` to A. Sandboxes stopped under B
   boot fresh on A; templates take the template boot until saved again.
10. **Teardown** with `--destroy-only`.

arm64 is not run live (D8): its pins don't change.

## 10. Docs and release notes

- **Release notes, not `CHANGELOG.md`.** `CHANGELOG.md` is generated from
  the GitHub release notes (`npm run releases:sync` in `docs/`), so the
  text goes into each release's notes. Release B's notes say to install
  Release A first where nothing checks it (a direct `install.sh` install,
  Ansible), and carry the Terraform runbook.
- `docs/src/content/docs/firecracker-sandbox.mdx`, "Good to know":
  a new line next to "Stop saves the whole VM" (:236). After an upgrade
  that changes Firecracker's snapshot format, a sandbox stopped before the
  upgrade boots fresh at its next start: its files stay, its running
  programs don't, anything in /tmp is gone (it lives in memory), and its
  command runs again. The line at :243 ("stopped by an older release may
  not start") is updated to match.
- `docs/src/content/docs/firecracker-templates.mdx`: a template saved
  under another Firecracker boots its sandboxes the slow way until the
  server saves it again, in the background.
- `docs/src/content/docs/cluster/upgrade.mdx`: the Firecracker files in
  `aerolvm upgrade`; the pre-step, what it does to stopped sandboxes, and
  that it gets a quarter of `--node-timeout`, so a node with many stopped
  sandboxes needs a larger `--node-timeout`; Release A before B.
- `docs/src/content/docs/cluster/nodes.mdx` ("Empty a node") and
  `docs/src/content/docs/kubernetes/operations.mdx` (step 2 of "Replace a
  machine", the "cannot move yet" list): a sandbox whose snapshot no other
  node can load is first booted fresh on its own node, losing its running
  programs, and then moved (§4.5). The options for one that still waits.
- `docs/src/content/docs/kubernetes/operations.mdx` (:83): the image
  swap also moves Firecracker and the guest kernel, after the pre-step.
- `docs/src/content/docs/cluster/aws.mdx`: the one-time Terraform runbook
  (§4.6).
- `docs/src/content/docs/getting-started/installer-options.mdx`:
  `install.sh` now replaces a kernel it installed itself and keeps your
  own.

## 11. Open questions

Q1–Q12 are decided (§2). One is left.

- **Q13. A seed that runs Firecracker.** A replaced seed runs `init`
  again, so it starts a new cluster, and every joiner is replaced with it
  (fact 16). The runbook's "seed last" is then a cluster rebuild, not one
  more node. Proposal: B2 keeps the bootstrap of a node without
  Firecracker byte-for-byte equal (so a seed without Firecracker is never
  replaced; the default examples' seed is a server). For a seed that runs
  Firecracker, the runbook says to keep using `-target` applies and leave
  the seed's replacement to the next planned rebuild; `aerolvm upgrade`
  has already moved it to v1.18.0 in place. Until that rebuild, every
  `terraform plan` shows the seed for replacement. So the runbook says:
  always apply with `-target`, and check that the plan never lists
  `aws_instance.seed`.

## 12. Not in scope

- The Nitro backend and its kernel, beyond sharing `bootFromKeptDisks`.
- arm64 on v1.18.0 (D8), and an arm64 live run.
- Docker, containerd, gVisor, WASM and isolate runtimes.
- New Firecracker features: virtio-mem, PCI hotplug, `huge_pages` on load,
  `sync_snapshot_files`, virtio-blk discard.
- Giving `restoreSandboxSnapshot`'s own unwind the `vm_hold.go` step
  (fact 8). The fresh boot gets it; the restore path is a follow-up.
