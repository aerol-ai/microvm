# Plan: Firecracker v1.18.0 on the KVM backend

Status: **DRAFT — awaiting review**
Owner: firecracker runtime + service
Date: 2026-12-09
Replaces: owner requirement **R18** in `plans/security-gaps-m1-m4.md`
("the KVM backend keeps v1.15.1"; lines 1260, 3030, 3184, 3390).

---

## 1. Why

The KVM backend runs Firecracker **v1.15.1**. The Nitro backend already
runs **v1.18.0**, the newest release (2026-11-09).

- **v1.15 is out of support.** Firecracker stopped patching it on
  2026-09-10, when v1.17 shipped (`docs/RELEASE_POLICY.md` in the
  Firecracker repo). We get no more security fixes for the backend most
  users run.
- **Some fixes we lack touch code we depend on** (v1.16.0 to v1.17.0
  release notes):
  - vsock: host-to-guest connections hung forever after a plain
    pause/resume (#6100); vsock connections broke or timed out after a
    snapshot restore (#5882, #5958). Every create and start talks to the
    guest over vsock.
  - The logger could deadlock the VMM and its API socket on `SIGPIPE`
    (#6086).
  - On Linux 6.18 hosts, CPU templates could hide features like eIBRS
    from the guest (#6120).
  - A TOCTOU race in the aarch64 jailer (#5956).
- **One version for both backends** means one binary to track and patch.

## 2. Decisions (owner, 2026-12-09)

| # | Decision |
|---|---|
| D1 | The KVM backend moves to Firecracker **v1.18.0**. This reverses R18. |
| D2 | A KVM sandbox whose snapshot the new binary can't load **boots fresh from its kept disks**. Its files survive. Its running processes do not, as after a host reboot. Nodes ship one Firecracker binary. |
| D3 | The KVM guest kernel moves from 5.10.245 to **6.18.65**. |

The other options were considered and dropped:
- **Two binaries** (keep v1.15.1 next to v1.18.0 until old snapshots are
  gone): exact restores, but nodes keep an unsupported binary, and
  packaging gets more complex.
- **Pin bump only**: every KVM sandbox stopped under v1.15.1 would fail to
  start.

## 3. Facts this plan rests on

Each was checked on 2026-12-09.

1. **v1.18.0 can't load a v1.15.1 snapshot.** The snapshot format version
   (`SNAPSHOT_VERSION`, `src/vmm/src/persist.rs`) is 9.0.0 in v1.15.1,
   10.0.0 in v1.16.0, 11.0.0 in v1.16.2 and 12.0.0 in v1.17.0 and v1.18.0.
   A load fails when the major version differs, or when the snapshot's
   minor version is newer (`src/vmm/src/snapshot/mod.rs:169`).
   **A patch release can change the format too** (v1.16.2 did).
2. **Firecracker can tell us whether it can read a snapshot.**
   `firecracker --snapshot-version` prints the format it writes, for
   example `v12.0.0`. `firecracker --describe-snapshot <state file>`
   prints a snapshot's format. It reads the whole state using the
   binary's own types, so for an older snapshot it fails instead of
   printing the old version. "It failed" and "it printed an incompatible
   version" both mean "this binary can't load it."
3. **KVM Stop and Pause save a memory snapshot. Start restores it, with
   no fallback.** See `restoreSandboxSnapshot`
   (`internal/runtime/firecracker/sandbox_snapshot.go:500`) and
   `LoadSnapshot` (`:696`). The stop folder also keeps copies of the root
   disk and the overlay (`writeStopDir`, `:338`).
4. **Nitro already boots fresh from kept disks.** `startNitro`
   (`internal/runtime/firecracker/nitro.go:329`) copies the kept disks,
   cold-boots, sends `post_resume`, hands over the env and adopts the
   guest. The service always calls `StartWithIdentityEnv` with an env
   loader (`internal/service/service.go:4371`), so KVM can get the env
   the same way.
5. **Template snapshots are saved to disk and kept for days** (GC TTL
   168h, `internal/config/config.go:3045`). In cluster mode they are also
   pushed to the cluster registry and pulled by other nodes
   (`internal/service/template_push.go:66`).
6. **There is already a pattern for templates that must be saved
   again.** `ResaveTemplateSnapshotsForNestedVirtAtStart`
   (`internal/service/template_health.go:171`) saves them one at a time in
   the background at daemon start.
7. **User-facing snapshots are not affected.** `CreateSnapshot` exports
   the disk only (`sandbox_snapshot.go:38`), so it doesn't depend on the
   Firecracker version.
8. **Firecracker's CI kernels moved to dated folders.** There are no
   `firecracker-ci/v1.16`, `v1.17` or `v1.18` folders. The v1.18
   getting-started guide uses the newest `firecracker-ci/<YYYYMMDD>-<sha>-0/`
   folder. The newest on 2026-12-09 is `20261209-90f750c9a2cf-0`, with
   `vmlinux-6.18.65` for x86_64 and aarch64. Dated folders go back to
   2026-01-07; Firecracker doesn't say how long it keeps them. The URL
   shape our tools build, `firecracker-ci/<ci>/<arch>/vmlinux-<ver>`,
   works with a dated folder name unchanged.
9. **The 6.18.65 config keeps every option 5.10.245 had** on both arches:
   VMGENID, IPV6, VSOCKETS, VIRTIO_VSOCKETS, VIRTIO_BLK/NET/MMIO/PCI,
   OVERLAY_FS, EXT4, DEVTMPFS(_MOUNT), IP_PNP, CGROUPS, MEMCG and the
   rest. It adds FUSE_FS and TUN. Firecracker supports 6.18 guests until
   2028-06-01; 5.10 and 6.1 guests are past their minimum support dates.
10. **6.18 already runs on Nitro.** The Nitro guest kernel is our own
    6.18.62 build (`packaging/guest-kernel/nitro.env`), x86_64 only.
11. **Our boot args need no change for 6.18.** They are
    `console=ttyS0 reboot=k panic=1 pci=off nomodules quiet` on x86_64 and
    `console=ttyAMA0 reboot=k panic=1 nomodules quiet` on arm64
    (`internal/runtime/firecracker/driver.go:1830`).
12. **The v1.16 clock change needs no code.** Since v1.16 the guest's
    kvm-clock no longer jumps forward on restore unless `clock_realtime`
    is set (#5809). toolboxd already sets the wall clock from the host on
    `post_resume` (`cmd/toolboxd/quiesce_linux.go:112`).
13. **The PATCH API is unchanged.** `PATCH /network-interfaces` in v1.18
    still takes only rate limiters, so `network_overrides` on load stays
    (`driver.go:1500`).
14. **The release hashes are known.** The v1.18.0 tarballs' SHA-256 match
    Firecracker's published `.sha256.txt` files and our existing
    `FIRECRACKER_NITRO_SHA256_*` pins:
    - `firecracker-v1.18.0-x86_64.tgz`: `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`
    - `firecracker-v1.18.0-aarch64.tgz`: `2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2`
    - `vmlinux-6.18.65` x86_64: `1fd20d8cca2c2e332e42eb5594e5765f2d05bb960ad55235667d74b990b33942`
    - `vmlinux-6.18.65` aarch64: `3046c9a8fb739bbb56dda5321d63ab0fc293610c444a6268e28a193abc4f7541`
    - `vmlinux-6.18.65.config` x86_64: `014085af24ebb9b284e54acc76ce1750c46b72c3987b67765487bb9c940acc07`
    - `vmlinux-6.18.65.config` aarch64: `d313ba80382f7fb8a3de55473e024274c75579de27f2583396d818f05496d9b0`

## 4. Design

### 4.1 "Can this binary load this snapshot?"

One driver helper answers it, used by sandbox restores (§4.2) and
templates (§4.3).

- **The binary's format.** The driver runs `firecracker --snapshot-version`
  once and caches the answer. It uses the repo's lazy-bootstrap pattern:
  an `atomic.Bool` latch plus a `sync.Mutex` single-flight, as in
  `Service.EnsureLayer4Ready`. A failed run is not cached, so the next call
  tries again.
- **A snapshot's format.** At Stop, after the state file is written, the
  driver runs `firecracker --describe-snapshot <state>` and records the
  answer in the stop manifest as `snapshot_format`, for example
  `"v12.0.0"`. If the binary can't read the file, the field is left
  empty. That happens with a VMM adopted from before an upgrade, which is
  still the old process.
- **The rule** is Firecracker's own: the major versions are equal, and
  the snapshot's minor version is not newer than the binary's.
- **A manifest without the field** (every stop written before this
  change) is checked once at Start, with `--describe-snapshot`.

Stop pays for one extra exec. Start pays nothing when the manifest has
the field: it compares two strings.

### 4.2 KVM Start: fresh boot from kept disks

`restoreSandboxSnapshot` runs the check before `LoadSnapshot`.

- **The binary can load it**: restore as today. No change.
- **It can't**: boot the VM fresh from the kept disks.

The fresh boot reuses `startNitro`'s steps. Both become one function,
`bootFromKeptDisks`, with the Nitro-only parts behind `d.nitro()`: the
enclave budget, measured boot and the out-of-resources mapping. The kept
disks are copied, never booted in place. A failed boot leaves them as
they were, and the sandbox stays stopped.

A fresh boot needs things a restore gets from the snapshot. Here is where
each one comes from:

| Input | A restore gets it from | A fresh boot gets it from |
|---|---|---|
| vCPU, memory | the snapshot | the sandbox record (`CPU`, `MemoryMB`) |
| env | the snapshot's memory | `loadEnv`, already passed to `StartWithIdentityEnv` |
| toolbox token | adopt | the same adopt (`adoptRemedyColdStart`) |
| network | `post_resume` | kernel `ip=` arg plus `post_resume`, as `startNitro` does |
| `container_command` | the running process | the sandbox record; boot arg plus `start_command` (`guest_command.go`) |
| disk layout | the snapshot | the manifest (new fields, below); for older manifests, the template row |

The service hands the record's fields to the driver in a new context
value, `runtime.WithStartSpec`, next to the existing
`WithAddressObserver` and `WithCreateOwner`. It carries `CPU`,
`MemoryMB`, `TemplateID` and `ContainerCommand`. Only the Firecracker
driver reads it, and only on a fresh boot. The runtime interfaces don't
change.

**Disk layout.** KVM creates come in four shapes. A fresh boot must
attach the disks the way the create did:

| Create shape | Root disk | Overlay disk | Fresh boot |
|---|---|---|---|
| Image cold boot | own copy, read-write | data disk, if `overlay_size_gb` | as `startNitro` does |
| Template without a snapshot | own copy, read-write | data disk, if any | same as above |
| Template snapshot load, or warm-pool clone | template rootfs, read-only | the root's write layer, if the template has an overlay image | `templateBoot{sharedRoot, rootOverlay}` |
| Template boot with `container_command` | template rootfs, read-only | the root's write layer | same as above, plus the command |

The last two rows matter most. A template sandbox keeps the user's file
changes on its overlay disk. Booted without `aerolvm.root_overlay`, those
changes would seem to be gone. So:

- **From PR 1 on, Stop records the layout** in the manifest:
  `root_read_only` and `root_overlay`. The driver knows both when it
  creates the VM, and keeps them in the VM's record, which survives a
  sandboxd restart (`vmmRecord`, `vmm_adopt.go:90`; it already keeps
  `nested_virt` the same way).
- **Manifests from before PR 1** don't have them. The driver works out
  the layout from the sandbox's `TemplateID` and the template row: a
  template with a snapshot and an overlay image means a read-only root
  with an overlay. See open question Q1 for the cases where this guess
  can be wrong.

**Disks that were not flushed.** Stop goes ahead even when the guest
could not flush and freeze its disk: the restore brings back the
memory, which holds the missing writes (`GuestFlush`,
`sandbox_snapshot.go:41`). A fresh boot can't do that. Writes made just
before such a stop are lost, and ext4 replays its journal. The fresh boot
still goes ahead, and logs an `audit` line naming the sandbox. See Q2.

**What users see.** Start succeeds, the sandbox's files are there, and
`container_command` runs again. Processes that were running at the stop
are gone. The start logs `firecracker start: booted fresh from its kept
disks` with the reason (`snapshot format v9.0.0, binary v12.0.0`) and
counts it in a new expvar counter, `firecracker_fresh_boot_starts`.

**After the fresh boot**, the next Stop writes a v12 snapshot as usual.
The old folder is replaced by the existing rename swap.

### 4.3 Template snapshots

A template snapshot the binary can't load would make every create from
that template fail at `LoadSnapshot`.

- **At daemon start**, the existing resave sweep also runs the §4.1 check
  on each ready template's state file. `templateNeedsResave` gets one
  more reason: "this binary can't load it." The sweep already runs
  before the API serves, saves one template at a time in the background,
  and keeps the template in service.
- **Until a template is saved again**, the service's template resolver
  returns `HasSnapshot=false` for it. Creates then cold-boot from the
  template's rootfs, slower but working, as for a `ready_no_snapshot`
  template. The warm pool skips it, as it already does for a nested-virt
  mismatch. The resolver reads an in-memory set that the sweep filled, so
  the create path does no exec and no I/O.
- **A template pulled from the cluster registry** is checked once when
  it is pulled. A node can get a template saved by a different
  Firecracker version during a rolling upgrade.

### 4.4 Moves and rolling upgrades

No change to Raft, the FSM, placement or gossip. Moves carry stopped
sandboxes only (`sandbox_move.go`). The target restores at the next
Start, so §4.2's check covers moves with no extra code.

| Situation | What happens |
|---|---|
| Sandbox stopped under v1.15.1, started after the upgrade | fresh boot (§4.2) |
| A VMM still running across the upgrade | keeps running on the old process; adopted after the sandboxd restart. Its next Stop writes a v9 snapshot, so its next Start is a fresh boot. |
| Moved from an old node to an upgraded node | fresh boot on the target |
| Moved from an upgraded node to a not-yet-upgraded node | the old node runs old code, so Start fails with a `LoadSnapshot` error **until that node is upgraded**. Then it loads normally (same format). Runbook: during a rolling upgrade, drain only to upgraded nodes. |
| Template pulled across versions | checked on pull; cold boot until saved again (§4.3) |
| Operator pins v1.15.1 on purpose (Terraform `firecracker.version`, Ansible `firecracker_version`) | everything matches the binary, so restores work as today |

### 4.5 Pins and kernel

| File | Change |
|---|---|
| `packaging/images/versions.env:35-43` | `FIRECRACKER_VERSION=v1.18.0`, its two SHA-256, `FIRECRACKER_KERNEL_CI_VERSION=20261209-90f750c9a2cf-0`, `FIRECRACKER_KERNEL_VERSION=6.18.65`, kernel and config SHA-256 (§3 fact 14). Update the comment that cites R18. |
| `scripts/install.sh:347-355` | the same values (`install_script_test.go` and `k8s_images_test.go` keep them equal) |
| `Terraform/variables.tf:511-513`, `Terraform/root/variables.tf:511-513` | `version`, `kernel_ci_version`, `kernel_version` defaults |
| `Ansible/inventory/group_vars/all/defaults.yml:131-133`, `Ansible/README.md:558-560` | the same three |
| `packaging/images/aerolvm.Dockerfile:92`, `Terraform/templates/bootstrap.sh.tftpl:914`, `Ansible/playbooks/configure-ops.yml:538` | no change: the URL shape works with a dated folder |
| `integration-tests/safety/*_test.go` (mirror sync, bootstrap mirror, k8s images, guest kernel) | test data that names v1.15.1 or v1.15 |
| `internal/runtime/firecracker/install_script_test.go`, `guest_ipv6_kernel_test.go` | test data and the comment URL |
| `driver.go:1500`, `warmspawn.go:8` | comments say "v1.15"; make them "v1.15 to v1.18" |
| S3 dependency mirror | add the v1.18.0 tarballs and the 6.18.65 kernel and configs (the bootstrap mirror fallback) |
| `plans/security-gaps-m1-m4.md` | mark R18 as replaced by this plan, at lines 1260, 3030, 3184 and 3390 |
| `CHANGELOG.md` | the version bump, the fresh-boot behavior, the rolling-upgrade note |

`FIRECRACKER_NITRO_VERSION` stays as it is (v1.18.0 already). See Q4 on
merging the two pins.

## 5. Non-negotiables (CLAUDE.md, `pr-review.md`)

**Boot-path latency.**
- `CreateSandbox`: the template resolver adds one in-memory set lookup.
  No exec, no I/O. Templates cold-boot only while they wait to be saved
  again (§4.3).
- Start, restore path: no new exec when the manifest has
  `snapshot_format` (all stops after PR 1). One `--describe-snapshot`
  exec for older manifests, once per sandbox. **To measure**: its cost,
  in `temp-benchmark/`.
- Start, fresh-boot path: costs about what a cold-boot create does, and
  happens once per old snapshot.
- First call: one `--snapshot-version` exec, latched. It runs during
  daemon start (the template sweep), before the API serves.
- Stop: one more exec (`--describe-snapshot`). Stop already writes the
  whole memory file.

**Idempotency.** A retried Start after a successful fresh boot finds the
running VMM (`startChecks`) and returns its state. A retried Start after
a failed fresh boot finds the kept disks untouched and tries again.
Concurrent Starts are serialized by the service's per-sandbox lifecycle
lock, which `StartSandbox` takes first (`lifecycleLocks`,
`internal/service/service.go:4193`).

**Failure-path consistency.** The fresh boot writes nothing to the store
and nothing to the kept folder. On failure it shuts the VMM down, removes
the TAP and the staged copies (the same defers `startNitro` has), and
returns the error. The template sweep swaps the row only when it is
unchanged (`SwapTemplateSnapshot`), as today.

**Cluster.** No FSM, placement, recovery or gossip change.
Single-node mode is unaffected. §4.4 covers the mixed-version window.

**Lazy bootstrap.** The `--snapshot-version` cache uses the
`atomic.Bool` + `sync.Mutex` pattern.

## 6. PR stack

Merge nothing until the whole stack is green and the live run (§8) has
passed.

1. **`feat(firecracker): boot fresh from kept disks when the binary can't load a stop snapshot`**
   §4.1, §4.2: the check, the manifest fields (`snapshot_format`,
   `root_read_only`, `root_overlay`), `runtime.WithStartSpec`,
   `bootFromKeptDisks` shared with Nitro, the log line and counter. On
   v1.15.1 it never fires, because the formats match.
2. **`feat(firecracker): cold-boot and re-save template snapshots the binary can't load`**
   §4.3.
3. **`chore(firecracker): KVM backend to v1.18.0, guest kernel 6.18.65`**
   §4.5.

## 7. Tests (offline, `make test`)

The driver's tests already use fake shell-script binaries for
`firecracker --version` (`driver_coverage_test.go:156`). The new tests
follow the same pattern.

- §4.1: format parsing; the compatibility rule (same, older minor, newer
  minor, other major, unreadable); the latch (one exec for many callers;
  a failure is not cached).
- §4.2, table-driven over the four create shapes × {new manifest, old
  manifest}: the disks attached, `aerolvm.root_overlay`, the boot args,
  `start_command` sent only with a command, the env handed over, adopt;
  a failure at each step leaves the kept folder byte-for-byte unchanged;
  a retry after success returns the running state; an unflushed disk
  logs the audit line; a missing `WithStartSpec` is a clear error.
- Stop records `snapshot_format` and the layout. An unreadable state file
  leaves `snapshot_format` empty.
- §4.3: the sweep marks and re-saves an unloadable template; the resolver
  returns `HasSnapshot=false` for it; the warm pool skips it; a pulled
  template is checked.
- Service: `StartSandbox` passes `WithStartSpec` with the record's fields.
- Pins: the existing equality tests (`install_script_test.go`,
  `k8s_images_test.go`) cover §4.5.
- Coverage: the firecracker and service packages stay at or above 85%
  (`/maintain-coverage`).

## 8. Live verification (paid AWS run; needs owner OK and a cost estimate first)

One x86_64 KVM node through the integration harness (`make
integration-single`), with the kit's estimate run alone first.

1. Install the current release (v1.15.1, kernel 5.10.245). Create one
   sandbox of each create shape, write a file in each, start a long-running
   process, then stop half of them and pause the other half.
2. Upgrade the node to the stack's build (v1.18.0, kernel 6.18.65).
3. Start each one. Check: the file is there; `container_command` runs
   again; the env is there; exec and files work with the token; the
   network works; the audit line and counter show a fresh boot.
4. New sandboxes on v1.18.0: create, stop, start. The memory restore
   works and the process survives. Check pause and resume too.
5. Templates: the sweep re-saves them; creates load the new snapshot; the
   warm pool refills.
6. Latency: create and start p50/p99 before and after, written to
   `temp-benchmark/`. A slower 6.18 cold boot is a finding to report, not
   a blocker by itself.

arm64 stays unverified live (no metal quota; see the arm64 plan). Its
pins change in the same PR, backed by the offline tests and Firecracker's
own CI.

## 9. Open questions

- **Q1. Layout for old manifests when the template changed or was
  deleted.** If the template was rebuilt, or got its snapshot after the
  sandbox was created, the guess in §4.2 can pick the wrong layout. If it
  was deleted, there is nothing to guess from. Proposal: if the template
  row is gone or was rebuilt after the sandbox's `CreatedAt`, refuse the
  fresh boot with a clear error telling the user to destroy the sandbox
  and create it again. Files are still on the node for an operator.
- **Q2. Unflushed disks.** Proposal: boot anyway and log an audit line.
  The other choice is to refuse, which leaves the sandbox unusable,
  because no binary on the node can load it. The upgrade notes can add a
  step: before upgrading, start and stop sandboxes whose stop was not
  flushed. The release can ship a CLI check that counts them.
- **Q3. Dated CI folders.** Firecracker doesn't promise to keep them.
  The image bakes the kernel in, and the S3 mirror keeps a copy, but
  `install.sh` downloads from Firecracker's bucket. Proposal: ship as
  planned, then extend `packaging/guest-kernel/` (already a reproducible
  6.18 build for Nitro) to build the KVM kernels and attach them to our
  releases.
- **Q4. Two Firecracker pins.** KVM and Nitro will both be v1.18.0, and
  the image carries the binary twice. Proposal: keep both pins this time
  (the backends may diverge again), and merge them in a follow-up.

## 10. Not in scope

- The Nitro backend and its kernel.
- Docker, containerd, gVisor, WASM and isolate runtimes.
- New Firecracker features (virtio-mem, PCI hotplug, `huge_pages` on
  load, `sync_snapshot_files`, virtio-blk discard).
- An arm64 live run.
