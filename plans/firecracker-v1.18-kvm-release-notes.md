# Release notes draft: Firecracker v1.18 on KVM

Draft text for the two releases of `plans/firecracker-v1.18-kvm.md`, in the
format of `RELEASING.md`. Copy each part into that release's
`--notes-file` and add the release's other features. Do not edit
`CHANGELOG.md`: it is generated from the published notes.

"Release A" is expected to ship as v0.7.8 (`upgrade_from_min` in
`cmd/releasemeta/policy.go`). If it ships under another tag, change v0.7.8
below, on `docs/src/content/docs/firecracker-upgrades.mdx`, and in
`cmd/releasemeta/policy.go`. Write Release B's own tag where this draft
says vX.Y.Z.

The Terraform and Ansible text follows B2 as merged
(`Terraform/README.md`, "Moving Firecracker nodes to install.sh's pins
(one time)", and `Ansible/README.md`).

---

## Part 1: Release A (v0.7.8)

```markdown
## Features in v0.7.8

> **Firecracker users:** this release gets your servers ready for Firecracker v1.18, which the next release brings to x86_64 servers. Install it on every server before that release. [Firecracker upgrades](https://microvm.aerol.ai/firecracker-upgrades/) has the steps.

### Highlights

- **Stopped Firecracker sandboxes survive a new Firecracker.** If a server's Firecracker cannot load a sandbox's saved memory, Start now boots the sandbox fresh from its disks. Its files, its ID, its links and its internal IP address stay. Its running programs and `/tmp` do not, as after a reboot.
- **Every stop writes the sandbox's data to disk first.** Before Firecracker saves a VM, the VM writes what it holds in memory for its disks, so a later fresh boot finds the latest files.
- **Upgrades get a pre-step.** Before an upgrade replaces a node's files, it starts and stops, one at a time, each stopped Firecracker sandbox whose last stop did not write everything to disk.

---

### Firecracker

- **Each saved VM records its format.** A stop, a template and a move all record which snapshot format the VM was saved in. A server checks it before it loads one.
- **Older stopped sandboxes get ready too.** When the server starts, before it saves any template again, it records in each older stopped sandbox's saved state what a fresh boot of it needs.
- **Templates are saved again when needed.** A template saved by another Firecracker still works: a create boots the template's disks, more slowly, until the server saves the template again in the background. The warm pool skips it meanwhile.
- **Moves go only where they can load.** A Firecracker sandbox moves with its memory only to a node whose Firecracker can load it. When none can, `aerolvm drain --evacuate` and a Kubernetes machine replacement first boot the sandbox again on its own node, in the new format, then move it. Its running programs restart; its files stay. The sandbox's audit log gets a `node.snapshot_format_conversion` record.
- **`aerolvm upgrade` carries Firecracker files.** When a release ships its own `firecracker`, jailer or guest kernel, `aerolvm upgrade` installs them with the other files and keeps the old ones for a rollback. It replaces only files an AerolVM release installed. A file you built yourself stays, with its pair.
- **New metrics:** `aerolvm_firecracker_fresh_boot_starts_total`, `aerolvm_firecracker_unflushed_fresh_boots_total`, `aerolvm_firecracker_template_format_boots_total`, `aerolvm_firecracker_format_conversions_total` and `aerolvm_upgrade_flush_total`.

### The upgrade pre-step

- **It runs by itself** on `aerolvm upgrade`, `sudo sandboxd upgrade node`, an installer re-run that hands off to `sandboxd upgrade node`, and the Kubernetes operator's worker swap.
- **It has a budget.** A cluster rollout gives it a quarter of `--node-timeout` (2 minutes 30 seconds with the default 10 minutes). Other paths give it 2 minutes 30 seconds. When the budget runs out, the upgrade goes on.
- **You can run it yourself:** `sudo sandboxd upgrade prepare --budget 15m` on a node. Running it again is safe.
- **It keeps each sandbox as it was:** its stop reason, wake setting and idle timer. The start counts toward no quota or usage.

### Upgrade notes

- **Install this release on every server before the Firecracker v1.18 release.** `aerolvm upgrade` checks it. A direct `install.sh` run, the Ansible playbook and `helm upgrade` do not.
- **Stopped sandboxes need time in the next upgrade.** On a node with many stopped Firecracker sandboxes made from templates, give the next upgrade a larger `--node-timeout`, or run `sudo sandboxd upgrade prepare` on the node first.
```

---

## Part 2: Release B (vX.Y.Z, Firecracker v1.18)

```markdown
## Features in vX.Y.Z

> **Firecracker users:** every server must run v0.7.8 first. On x86_64 KVM servers this release installs Firecracker v1.18.0 and guest kernel 6.18.65, and each stopped Firecracker sandbox boots fresh once. Read [Firecracker upgrades](https://microvm.aerol.ai/firecracker-upgrades/) before you upgrade. **Terraform users with Firecracker nodes:** read the one-time steps below before you move the module's `ref`.

### Highlights

- **Firecracker v1.18.0 on x86_64 KVM servers,** with guest kernel 6.18.65. Firecracker no longer ships fixes for v1.15. ARM servers stay on Firecracker v1.15.1 and kernel 5.10.245. AWS Nitro servers already ran v1.18.0 and are not changed.
- **Your own Firecracker files stay.** `aerolvm upgrade` and the installer replace only a `firecracker`, jailer or guest kernel that an AerolVM release installed. The Ansible playbook keeps a guest kernel of your own.

---

### What your sandboxes see

- **Running sandboxes keep running** on the Firecracker they started with. Their next stop saves in the old format, so the start after that boots fresh.
- **Stopped and paused sandboxes boot fresh once,** at their next start, those made before v0.7.8 too. Kept: every file on disk, the sandbox's ID, links and internal IP address, its environment variables, and its `containerCommand`, which runs again. Lost: running programs, `/tmp` and `/dev/shm` (they live in memory), and open connections. The next stop saves in the new format.
- **Templates are saved again** in the background, one at a time. Until then, creates from a template boot its disks, more slowly.
- **Drains convert first.** `aerolvm drain --evacuate`, and a Kubernetes machine replacement, boot a sandbox with old-format memory again on its own node before they move it.

### The installer

- **The guest kernel rule.** The installer keeps the pinned kernel, replaces a kernel an earlier AerolVM release installed, and keeps any other kernel as your own, and says which.
- **New flags:** `--firecracker-binary-path`, `--firecracker-jailer-path` and `--firecracker-kernel-path` put the Firecracker files somewhere other than the default places.
- **Pins per CPU type.** x86_64 gets Firecracker v1.18.0 and kernel 6.18.65; ARM keeps v1.15.1 and 5.10.245. Every download is checked against a pinned SHA-256.

### Terraform on AWS

- **The module leaves the Firecracker files to the installer.** Each Firecracker node installs the files the installer pins for its CPU type. A later Firecracker pin in the installer replaces no machine.
- **`version`, `kernel_ci_version` and `kernel_version` are refused** in the `firecracker` block: they are no longer read.
- **Your own Firecracker addresses need their SHA-256s:** `binary_sha256`, `jailer_sha256`, `kernel_sha256` and `kernel_config_sha256`, as 64 lowercase hex digits. Each node checks every download against them. This is hardening.
- **New plan checks.** `terraform plan` now stops when:
  - a Firecracker node has no domain (`ingress.domain_name`);
  - only one of `binary_url` and `jailer_url` is set, wherever the installer puts in its own pair (always in privilege mode split; in single with `auto_install_artifacts` on and `binary_url` or `kernel_url` empty), `use_jailer = false` included;
  - `kernel_config_url` is set without `kernel_url` in those same cases.
- **`download_mirror` covers the installer's Firecracker files too.**

### Ansible

- **Pins per CPU type,** in `firecracker_pins`, the same values as the installer's, each with its SHA-256. The Firecracker download is checked against a pinned SHA-256 (hardening).
- **The installer's guest kernel rule.**
- **The old `firecracker_version`, `firecracker_kernel_ci_version` and `firecracker_kernel_version` are refused.**
- **The playbook runs no pre-step.** Upgrade the nodes with `aerolvm upgrade` first; the playbook then finds the pinned Firecracker in place. To run the playbook alone, run `sudo sandboxd upgrade prepare` on each Firecracker node before it.

### Upgrade notes

- **Run v0.7.8 on every server first.** `aerolvm upgrade plan` and `apply` refuse to skip it. A direct `install.sh` run, the Ansible playbook and `helm upgrade` do not check: on those, install v0.7.8 everywhere first.
- **Give the pre-step time.** It readies stopped Firecracker sandboxes before the files change. On a node with many of them, give `aerolvm upgrade apply` a larger `--node-timeout`, or run `sudo sandboxd upgrade prepare --budget 15m` on the node first, while it still runs v0.7.8.
- **Expect one slower start per stopped sandbox, and slower template creates for a short time,** while each sandbox boots fresh once and each template is saved again.
- **Rollback.** `aerolvm upgrade rollback` (before you finalize; use `--hold` to keep that choice) puts Firecracker v1.15.1 back, also where a node could not read its old files. Sandboxes stopped on v1.18.0 then boot fresh again, and templates are saved again. One case is left: a node whose `firecracker.prev` or `jailer.prev` changed after the upgrade, with a leader not on this release, keeps v1.18.0. Check `firecracker --version` on each x86_64 node; on such a node, run the installer of the release it is on again with `--with-firecracker`.
- **Terraform: one-time steps for Firecracker nodes.** You do not need Terraform to get the new Firecracker: `aerolvm upgrade` installs it in place. Moving `ref` to this release rebuilds each Firecracker machine once on the next apply; machines without Firecracker are not touched.
  1. Upgrade in place first with `aerolvm upgrade`: v0.7.8, then this release.
  2. **If the seed runs Firecracker, stop there,** and keep your `ref` until a planned rebuild of the whole cluster. After the move, every apply rebuilds the cluster: each node is tied to the seed (`replace_triggered_by`), so `-target` cannot help. Until then, do not add x86_64 Firecracker nodes on the old `ref`: such a node stays on Firecracker v1.15.1 until the next release, and its stopped sandboxes cannot move to another node. Do not drain such a node before the next release.
  3. **If the seed does not run Firecracker,** never run a plain `terraform apply` until you are done. Move `ref`, run `terraform init`, then one Firecracker node at a time: `aerolvm drain <node> --evacuate --timeout 30m` (again until it runs no sandboxes), `aerolvm delete node <node>`, then `terraform plan` and `terraform apply` with `-target='module.aerolvm.aws_instance.joiner["<node>"]'`. A server or mixed node needs a new server token in `node_join_tokens` first. Wait until the node is back before the next one.

  The full steps are in [Build it on AWS](https://microvm.aerol.ai/cluster/aws/#move-firecracker-nodes-to-v118).
```
