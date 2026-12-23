# AerolVM cluster - Ansible

Day-N operations against the cluster that `../Terraform` provisions. Terraform
owns infra (VPC, EC2, SG, DNS); Ansible owns host settings, ops files and
"tail logs across all nodes."

**Upgrades are not done here any more.** The `update-sandboxd.yml` and
`update-toolboxd.yml` playbooks are gone. Upgrade every node, with
`sandboxd`, `toolboxd` and `caddy` in one step, from any machine that
reaches the API:

```bash
aerolvm upgrade plan v0.7.0
aerolvm upgrade apply v0.7.0 --wait
```

It needs no repo, no SSH and no inventory. Servers go one at a time with
the leader last, then ingress nodes, then workers in batches; each node
keeps its old files and rolls back if the new ones do not come up. See
[`../setup/runbooks/cluster-upgrades.md`](../setup/runbooks/cluster-upgrades.md).
For a dev build, `aerolvm upgrade apply <version> --from ./dist
--allow-unversioned --wait` pushes the files in `./dist` (with their
`checksums.txt`) to every node. A dev build has no release signature, so
each node needs `SB_UPGRADE_ALLOW_UNSIGNED=true` in
`/etc/sandboxd/sandboxd.env` first.

## Prereqs

- Ansible ≥ 2.15 (`pipx install ansible-core` or `brew install ansible`)
- `boto3` + `botocore` reachable from **Ansible's Python** (see install note below)
- AWS credentials in the default chain (env, profile, instance role) with
  `ec2:DescribeInstances` - that's all the inventory plugin needs
- The same SSH private key Terraform installed on the nodes (default:
  `~/.ssh/id_rsa`; change in `ansible.cfg` if you use a different one)

### One-time install

```bash
cd Ansible

# Install Ansible collections this repo depends on.
ansible-galaxy collection install -r requirements.yml

# Install boto3 / botocore for the dynamic EC2 inventory. The right command
# depends on how Ansible itself was installed:
#
#   - pipx (recommended):    pipx inject ansible-core boto3 botocore
#   - brew install ansible:  brew installs them as part of the formula - skip
#   - system pip / venv:     pip install boto3 botocore  (into the SAME env
#                            that owns the `ansible` binary)
#
# If you `pip install boto3` into your base/conda env while Ansible lives in
# a pipx venv, Ansible won't see it and `ansible-inventory --graph` will fail
# with "Failed to import the required Python library (botocore and boto3)".
pipx inject ansible-core boto3 botocore

# Load your SSH key into the agent (per session, no config edit needed).
ssh-add ~/.ssh/your-aws-key.pem

# Cluster=aerolvm / region=us-east-1 are the built-in defaults - nothing to set.
export AWS_PROFILE=default            # only if you use named profiles
```

Smoke test:

```bash
ansible-inventory --graph        # should list your EC2 nodes grouped by tag
ansible-playbook playbooks/ping.yml
```

## Inventory

`inventory/aws_ec2.yml` is a dynamic inventory plugin - it queries EC2 every
time you run a playbook. It filters by the `Cluster` tag (default `aerolvm`,
matches `var.cluster_name` in Terraform) in `us-east-1`. Those defaults match a
standard deploy, so **you normally set nothing**. Only if your fleet uses a
different cluster name or region, override inline for that one command:

```bash
AEROLVM_CLUSTER=prod AEROLVM_REGION=us-west-2 ansible-inventory --graph
```

You'll get groups for free, derived from the tags Terraform sets:

```
@all:
  |--@aerolvm_role_server:        # Role=server
  |--@aerolvm_role_worker:        # Role=worker
  |--@aerolvm_role_ingress:       # Role=ingress
  |--@aerolvm_role_worker_ingress # Role=worker,ingress (comma → underscore)
  |--@aerolvm_role_mixed:         # Role=mixed
  |--@aerolvm_true:               # Seed=true (exactly one node)
  |--@aerolvm_false:              # Seed=false
```

Target any group with `--limit`:

```bash
ansible-playbook playbooks/configure-ops.yml --limit aerolvm_role_worker
```

## Common playbooks

```bash
# Reachability check (run this first to verify SSH + sudo work):
ansible-playbook playbooks/ping.yml

# Tail recent sandboxd logs from every node:
ansible-playbook playbooks/tail-logs.yml -e lines=200

# Drain a node and wait until it owns zero placements before a Terraform
# role change or instance replacement:
ansible-playbook playbooks/prepare-role-change.yml --limit aerolvm-worker-17

# Configure OTEL/image-pull hardening and deploy backup/recovery,
# node lifecycle, Grafana, Prometheus, Alertmanager, and runbook artifacts.
# OTEL endpoints, image-pull/GC tuning, mirror host, and auto-import config
# live in ../config/cluster.yml (shared with Terraform) - edit there.
ansible-playbook playbooks/configure-ops.yml \
  -e sandboxd_backup_enabled=true
```

`aerolvm drain <node>` does the same wait as `prepare-role-change.yml`
from your laptop, with no SSH: it cordons the node and waits until it runs
no sandboxes.

## Per-machine config

`ansible.cfg` is committed - your SSH key path, AWS profile, region, and
cluster name are per-machine and don't belong in it. Use:

- `ssh-add ~/.ssh/<your-key>.pem` for the key (persist on macOS with
  `ssh-add --apple-use-keychain`). Once loaded, `ansible-playbook` picks it
  up via the agent - no `--private-key` flag, no config edit.
- `AWS_PROFILE` env var if you use named profiles. (`AEROLVM_CLUSTER` /
  `AEROLVM_REGION` default to `aerolvm` / `us-east-1` - set them only to override.)
- `Ansible/ansible.local.cfg` (gitignored) + `ANSIBLE_CONFIG=$PWD/Ansible/ansible.local.cfg`
  if you genuinely need to override `ansible.cfg` settings locally.

## Layout

```
ansible.cfg            # forks, ssh args, default inventory + remote_user
requirements.yml       # collections to install
inventory/
  aws_ec2.yml          # dynamic inventory (EC2 → hosts/groups via tags)
  group_vars/
    all/
      defaults.yml     # committed defaults (ships every optional feature OFF)
      local.yml        # GITIGNORED per-operator overrides (auto-loaded
                       # after defaults.yml; later files win alphabetically)
      local.yml.example # copy-to-customize template
                       # (group_vars must live next to the inventory; Ansible
                       # auto-loads from inventory/ or playbooks/, not the
                       # repo root)
playbooks/
  ping.yml             # connectivity smoke test
  prepare-role-change.yml # drain + wait-empty guard before Terraform role changes
  configure-ops.yml    # OTEL env, image-pull knobs, ops alert/dashboard/runbook files
  stage-wasm-modules.yml # stage the WASM standard modules on every node
  tail-logs.yml        # journalctl across the fleet
  tasks/
    privilege-mode-checks.yml # what configure-ops.yml refuses for privilege_mode
```

## Privilege mode split

`privilege_mode: split` in `config/cluster.yml` runs sandboxd as a user with
no rights, and a small root helper does the root work. `install.sh
--privilege-mode split` sets a node up for it; this play never switches a
node. It checks that each node runs the mode `cluster.yml` names.

When you add a node with `install.sh`, pass `--privilege-mode` with the mode
`cluster.yml` names (`single` or `split`). If you paste a join command, put
the flag before the word `join`. Without it, from v0.7.9, a new node
installed with `--with-containerd-engine` runs split. In a `single` fleet,
`configure-ops.yml` then refuses it. The refusal names two ways out:

- Run `install.sh` on that node again with `--privilege-mode` set to the
  file's mode.
- Or, if all your nodes already run that node's mode, change
  `privilege_mode` in `cluster.yml` to match.

On a cluster built with Terraform, run `install.sh` again and leave
`cluster.yml` as it is. Terraform reads the same file. A new
`privilege_mode` there replaces every node at the next `terraform apply`,
and the sandboxes on them are lost.

Split runs Firecracker, WASM, V8 isolates and the containerd warm pool. Before
it changes anything, `configure-ops.yml` refuses what split cannot run with,
and says what to change:

- `container_engine` other than `containerd`, or
  `containerd.native_netns_pool_enabled: false`;
- with `firecracker.enabled`: `use_jailer: false`, a `jailer_chroot_base`
  other than `/srv/jailer`, a `kernel_path`, `binary_path` or `jailer_path`
  in a folder the `sandboxd` user owns (root installs and runs them), or a
  node that `install.sh` did not set up with `--with-firecracker` (its
  sandboxd unit cannot write `/srv/jailer`);
- a Firecracker or WASM path that is not clean and absolute, or a
  Firecracker or WASM folder outside `/var/lib/sandboxd` and
  `/run/sandboxd`, the only folders sandboxd may write in split.

In split, the default `firecracker.kernel_path` becomes
`/usr/local/lib/aerolvm-firecracker/vmlinux`, a folder only root writes. A
settings change restarts the root helper together with sandboxd, because the
helper reads `cluster.env` too. Running sandboxes keep running.

In split, no task acts as root inside a folder the `sandboxd` user owns:
that user could leave a link there for root to follow. Firecracker's run and
templates folders are left for sandboxd to make. `stage-wasm-modules.yml`
runs as the `sandboxd` user. `/etc/sandboxd/secrets` stays root's
(`root:sandboxd`, mode 0750), and the wrap key, the cluster PAT and the
shared SSH host key go there as files that user owns.
`SB_SSH_HOST_KEY_PATH` then names the key there.

A copy of the shared key that an older run left in `/var/lib/sandboxd`
is removed, as the `sandboxd` user, while the shared key is still set. This
happens last, after sandboxd has restarted with the new settings. If you
later take the shared key out of the config, sandboxd then makes a key of
its own instead of using the old shared one. This task, like
`stage-wasm-modules.yml`, becomes the `sandboxd` user, which needs
pipelining (`ansible.cfg` turns it on) or ACL support on the node.

The backup cron (`sandboxd_backup_enabled`) still runs `sandboxd backup` as
root, because it must read root's env files in `/etc/sandboxd`. In split it
reads the `sandboxd` user's folders without following a link out of them;
see `setup/runbooks/backup-restore.md`.

## Connect this cluster to AOCR (mirror + auto-import)

If you operate an [AOCR](https://github.com/aerolai/aocr) deployment alongside
this cluster, you can route every public-registry pull through AOCR's
authenticated mirror - and optionally auto-import each first pull into a
cluster-owned namespace so future failovers are decoupled from the original
upstream credential. The defaults in `inventory/group_vars/all/defaults.yml`
and the secret-copy + env-template tasks in `playbooks/configure-ops.yml`
are already in place. Enabling it requires zero code edits - only values in
a gitignored `local.yml` (no secret files needed if you use the inline-value
mode).

Use this path if you bootstrapped nodes with Ansible only, or if you want to
flip the AOCR wiring on existing nodes without recycling EC2 instances
(Terraform's path replaces them).

For the threat model and per-node env-var contract, read
[`../AUTHENTICATED_MIRROR.md`](../AUTHENTICATED_MIRROR.md). For AOCR-side
architecture, read
[`aocr.sh/MIRROR.md`](https://github.com/aerolai/aocr/blob/main/MIRROR.md).
For the full end-to-end deploy + stitch story, read
[`aocr.sh/aocr_aerol_stitch.md`](https://github.com/aerolai/aocr/blob/main/aocr_aerol_stitch.md).

### Step 1 - Pull values from your AOCR side

The AOCR Ansible playbook auto-generates every secret on first deploy. After
you've run it once, the values you need are in `aocr.sh/secrets/` and
`aocr.sh/ansible/inventory/group_vars/all/vars.yml`:

```bash
cd /path/to/aocr.sh

# 1. Mirror host - derived from your aocr_global_domain
#    Default is "mirror." + aocr_global_domain (e.g. mirror.aocr.aerol.ai).
grep aocr_global_domain ansible/inventory/group_vars/all/vars.yml

# 2. Upstream wrap key (base64, 32 bytes) - required for private upstream pulls
cat secrets/upstream_wrap_key

# 3. Internal API token (64-char bearer) - only for auto-import
cat secrets/internal_api_token

# 4. Hooks URL - the AOCR root, no trailing slash (e.g. https://aocr.aerol.ai)
```

> **Where does the value actually live?** Each AOCR secret is *either* a
> generated file under `aocr.sh/secrets/` (default on first deploy) *or* an
> inline override in `aocr.sh/ansible/inventory/group_vars/all/secrets.yml`
> (the deploy playbook skips file generation when the override is set). If
> `cat secrets/upstream_wrap_key` errors with "No such file or directory",
> grep `secrets.yml` for the matching `aocr_*` key instead:
>
> ```bash
> cd /path/to/aocr.sh
> # Falls back from inline override → generated file
> aocr_secret() {
>   local s="ansible/inventory/group_vars/all/secrets.yml" v
>   v=$(awk -F'"' -v k="^$1:" '$0 ~ k {print $2; exit}' "$s" 2>/dev/null)
>   if [ -n "$v" ]; then echo "$v"; else cat "secrets/$2"; fi
> }
> aocr_secret aocr_auth_upstream_wrap_key upstream_wrap_key
> aocr_secret aocr_internal_api_token     internal_api_token
> ```
>
> See `aocr.sh/aocr_aerol_stitch.md` § *Resolving AOCR secret values* for
> the full table.

You also pick a **cluster ID** yourself - any string matching
`^[A-Za-z0-9_-]{1,64}$`, e.g. `prod-aerolvm-us-east-1`. AOCR has no
pre-registered list of clusters; this is a label you choose so AOCR can
group your imported tags under `cluster/<your-id>/_imported/...`. Pick once
per cluster and never change it (changing it later orphans previously
imported tags under the old namespace).

### Step 2 - Choose how to hand the secrets to the play

Two ways to do this - pick whichever fits your setup. **Inline values** are
simplest for a single operator on a laptop; **control-node files** are how
fleets do it when Vault/SOPS/Secrets Manager renders secrets out-of-band.

**Important: never commit secrets to git.** Edit `inventory/group_vars/all.yml`
and you've edited a tracked file. The clean pattern is a gitignored override
file - convert `all.yml` into a directory: `all/defaults.yml` (committed,
ships everything OFF) plus `all/local.yml` (gitignored, per-operator).
Ansible auto-loads every `*.yml` in `group_vars/all/` **alphabetically, and
later files win**, so the file names matter: `defaults.yml` < `local.yml`,
so `local.yml` overrides `defaults.yml`. If you name the defaults file
something that sorts after `local.yml` (e.g. `main.yml`, `vars.yml`) the
override won't apply.

#### Option A - Inline values (recommended for laptop / single operator)

Set `sandboxd_*_value` directly in your gitignored override file. The play
uses `copy: content:` to write the bytes onto each managed host at `0600`,
and the secret-installing tasks are `no_log: true` so the values don't
land in stdout.

No staging on the control node - skip to Step 3.

#### Option B - Control-node files (fleet / Vault-rendered)

Set `sandboxd_*_src` to a path on the control node (the box that runs
`ansible-playbook`). The play uses `copy: src:` to push that file out:

```bash
mkdir -p ~/aerol-secrets
chmod 0700 ~/aerol-secrets

# If AOCR generated the secret files, copy them directly:
cp /path/to/aocr.sh/secrets/upstream_wrap_key  ~/aerol-secrets/upstream_wrap_key
cp /path/to/aocr.sh/secrets/internal_api_token ~/aerol-secrets/cluster_pat

# If the values are inline overrides in aocr.sh/ansible/.../secrets.yml,
# use the `aocr_secret` helper from Step 1's note to write the files:
#   aocr_secret aocr_auth_upstream_wrap_key upstream_wrap_key > ~/aerol-secrets/upstream_wrap_key
#   aocr_secret aocr_internal_api_token     internal_api_token > ~/aerol-secrets/cluster_pat

chmod 0600 ~/aerol-secrets/*
```

If your fleet renders these via Vault or another mechanism, point `_src`
at whatever path that pipeline writes to.

> If a `*_src` path is set AND the matching `aocr.*` key in
> `config/secrets.yml` is non-empty, the `config/secrets.yml` value wins.
> Leaving both empty skips the copy entirely - sandboxd boots without the
> secret and the corresponding feature is disabled.

### Step 3 - Fill in the vars

Non-secret AOCR config (mirror host, auto-import toggle / hooks_url /
cluster_id, retention/timeouts) lives in the shared `../config/cluster.yml`.
AOCR secret values live in the parallel shared `../config/secrets.yml`
(gitignored - bootstrap with `cp ../config/secrets.example.yml ../config/secrets.yml`).
Edit those two files once; both Terraform (day-0) and Ansible (day-2) read them.

```yaml
# ../config/cluster.yml
mirror:
  host: "mirror.aocr.aerol.ai"
  upstreams: "docker.io=docker,ghcr.io=ghcr,gcr.io=gcr,quay.io=quay,registry.k8s.io=k8s"

auto_import:
  enabled: true
  hooks_url: "https://aocr.aerol.ai"
  cluster_id: "prod-aerolvm-us-east-1"   # pick once, never change
  retention_suffix: "--idle-7d"
```

```yaml
# ../config/secrets.yml  (gitignored - copy from secrets.example.yml)
aocr:
  upstream_wrap_key: "<paste upstream_wrap_key>"
  cluster_pat:       "<paste internal_api_token>"
```

**Optional - control-node file paths (Vault/SOPS workflow):** if your fleet
renders the secrets to files instead, leave the matching keys in
`config/secrets.yml` empty and point at the rendered files from
`group_vars/all/local.yml`:

```yaml
sandboxd_upstream_wrap_key_src:          "/home/you/aerol-secrets/upstream_wrap_key"
sandboxd_auto_import_cluster_pat_src:    "/home/you/aerol-secrets/cluster_pat"
```

### Step 4 - Run configure-ops

```bash
ansible-playbook playbooks/configure-ops.yml
```

For each host the play:

1. Creates `/etc/sandboxd/secrets/` at `0700` (`0750` with group `sandboxd` in privilege mode split).
2. Copies `upstream_wrap_key` → `/etc/sandboxd/secrets/upstream-wrap.key` (`0400`: sandboxd refuses a wrap key file it could write).
3. Copies `cluster_pat` → `/etc/sandboxd/secrets/cluster-pat` (`0600`).
4. Re-renders `/etc/sandboxd/cluster.env` with the `SB_MIRROR_*` / `SB_AUTO_IMPORT_*` lines.
5. Restarts `sandboxd` (gated by `sandboxd_restart_after_ops_config`, default true).

The cluster PAT is **file-sourced** - never an env var, never visible in
`systemctl show sandboxd` or process listings.

### Step 5 - Verify

SSH into any node:

```bash
sudo grep -E '^SB_(MIRROR|AUTO_IMPORT)_' /etc/sandboxd/cluster.env
sudo ls -l /etc/sandboxd/secrets/        # both files 0600 root:root
systemctl is-active sandboxd
```

Then trigger a private pull (via any sandbox) and check AOCR:

```bash
# Mirror cache populated?
curl -sf -H "Authorization: Bearer $(cat aocr.sh/secrets/auth_pat_token)" \
  "https://aocr.aerol.ai/v1/images?limit=20" | jq -r '.images[].repository' | sort -u

# Auto-import landed under your cluster namespace?
curl -sf -H "Authorization: Bearer $(cat aocr.sh/secrets/auth_pat_token)" \
  "https://aocr.aerol.ai/v1/images?limit=200" | jq -r '.images[].repository' \
  | grep "cluster/prod-aerolvm-us-east-1/_imported/"
```

### What each var means

Non-secret keys live in `../config/cluster.yml` (shared SoT, committable).
Secret values live in `../config/secrets.yml` (shared SoT, gitignored). The
two `*_src` vars in `group_vars/all/local.yml` are an Ansible-only fallback
for Vault/SOPS rendering - not needed if `config/secrets.yml` holds the
values directly.

**`../config/cluster.yml` - `mirror.*` / `auto_import.*`:**

| Key | Purpose | Where the value comes from |
|---|---|---|
| `mirror.host` | Vhost sandboxd rewrites `ghcr.io` / `gcr.io` / `quay.io` / `registry.k8s.io` pulls onto. Empty disables rewrite entirely. Docker Hub is intentionally not rewritten. | AOCR side - derived from `aocr_global_domain` |
| `mirror.push_host` | Optional. Push vhost (e.g. `aocr.aerol.ai`) so already-pushed refs aren't double-rewritten. Leave empty unless sandboxes also push. | AOCR side |
| `mirror.upstreams` | Default `docker.io=docker,ghcr.io=ghcr,gcr.io=gcr,quay.io=quay,registry.k8s.io=k8s`. Override only if your AOCR exposes different upstream shortnames. | AOCR operator |
| `auto_import.enabled` | Master switch for F21. When true, every successful private pull triggers a re-mount under `cluster/<id>/_imported/...`. | You |
| `auto_import.hooks_url` | AOCR hooks service root, e.g. `https://aocr.aerol.ai`. Sandboxd appends `/v1/internal/imports`. | AOCR side - same as `aocr_global_domain` |
| `auto_import.cluster_id` | **A label you choose**, not internal AOCR config. AOCR validates only the format (`^[A-Za-z0-9_-]{1,64}$`) and uses it as a namespace prefix for imported tags. Pick a meaningful per-cluster name like `prod-us-east-1`, `staging`, `dev-suman`. | You |
| `auto_import.retention_suffix` | Suffix appended to imported tags. Drives the reaper's idle-eviction window (see [`aocr.sh/RETENTION.md`](https://github.com/aerolai/aocr/blob/main/RETENTION.md)). | Operator policy |

`request_timeout`, `reconcile_interval`, and `max_in_flight` in the same
file have sensible defaults - only tune if recovery storms or remote latency
warrant it.

**`../config/secrets.yml` - `aocr.*` (gitignored):**

| Key | Purpose | Where the value comes from |
|---|---|---|
| `aocr.upstream_wrap_key` | Base64 32-byte AES-GCM key. Written to `/etc/sandboxd/secrets/upstream-wrap.key` via `copy: content:` (no_log). Sandboxd wraps per-pull upstream creds with this; only AOCR's mirror can unwrap. Without it, private upstream pulls 401 at the mirror. | AOCR side - `aocr_auth_upstream_wrap_key` from `secrets.yml`, or `cat secrets/upstream_wrap_key` |
| `aocr.cluster_pat` | Bearer token sandboxd presents on `POST /v1/internal/imports`. Written to `/etc/sandboxd/secrets/cluster-pat` via `copy: content:` (no_log). Despite the name, this is AOCR's `internal_api_token`, not the UUID-keyed cluster PAT used by `auth/src/clusterPat.ts` (different concept; see `aocr_aerol_stitch.md`). | AOCR side - `aocr_internal_api_token` or `cat secrets/internal_api_token` |

**Ansible local override (gitignored) - Vault/SOPS fallback only:**

| Var | Purpose | Where the value comes from |
|---|---|---|
| `sandboxd_upstream_wrap_key_src` | Path on the **control node** to a file holding the wrap key. The play copies it to `/etc/sandboxd/secrets/upstream-wrap.key` via `copy: src:`. Use when Vault/SOPS/Secrets Manager renders the file. If `aocr.upstream_wrap_key` in `config/secrets.yml` is also set, secrets.yml wins. | AOCR side - `secrets/upstream_wrap_key` (auto-generated on first AOCR deploy) |
| `sandboxd_auto_import_cluster_pat_src` | Path on the **control node** to a file holding the cluster PAT. Same precedence rules as the wrap key. | AOCR side - `secrets/internal_api_token` |

### Rotating secrets

- **Wrap key.** Add the new key alongside the old one in AOCR's
  `UPSTREAM_AUTH_WRAP_KEYS` (comma-separated), then update the cluster
  side: replace `aocr.upstream_wrap_key` in `../config/secrets.yml`
  (default) or overwrite the file at `sandboxd_upstream_wrap_key_src`
  (Vault/SOPS mode). Rerun `configure-ops.yml`. After every node has
  rotated, drop the old key from AOCR.
- **Internal API token / cluster PAT.** Rotate AOCR's `INTERNAL_API_TOKEN`,
  then update `aocr.cluster_pat` in `../config/secrets.yml` (default) or
  overwrite the file at `sandboxd_auto_import_cluster_pat_src` (Vault/SOPS
  mode), and rerun `configure-ops.yml`. Auto-imports queued under the old
  token will fail and the local reconciler will retry under the new one.

### TL;DR

1. AOCR was deployed once; its secrets sit in `aocr.sh/secrets/` (or
   inline in `aocr.sh/ansible/inventory/group_vars/all/secrets.yml`).
2. Set `mirror.host` and `auto_import.*` in `../config/cluster.yml` (shared
   with Terraform - committable, no secrets).
3. Set `aocr.upstream_wrap_key` and `aocr.cluster_pat` in
   `../config/secrets.yml` (copy from `secrets.example.yml`, gitignored,
   shared with Terraform). For Vault/SOPS rendering, leave those empty and
   point `sandboxd_*_src` at staged paths in `group_vars/all/local.yml`.
4. `ansible-playbook playbooks/configure-ops.yml`.
5. Verify with `grep` / `ls` on a node and `curl /v1/images` on AOCR.

## Install Firecracker on existing nodes

`configure-ops.yml` installs the Firecracker binary, jailer, and a guest
kernel image whenever `firecracker.enabled: true` in `../config/cluster.yml`.
No per-host or per-arch configuration is required - the play detects
`uname -m`, picks the matching upstream asset, verifies its SHA256, and
installs to the paths sandboxd already reads from
(`SB_FIRECRACKER_BINARY`, `SB_JAILER_BINARY`, `SB_FIRECRACKER_KERNEL`).

### Host requirements (read this first)

Firecracker is a **KVM-only VMM**. The host must expose `/dev/kvm`:

- **AWS EC2:** only bare-metal instance types pass KVM through to the OS.
  Use `*.metal` SKUs (`c5n.metal`, `m5zn.metal`, `c7g.metal`, `i3.metal`,
  `m5.metal`, `c5.metal`, etc.). Standard `t3`/`m5`/`c5`/`c6i`/`m6i`/`r5`
  instances are themselves Nitro guests - `/dev/kvm` does not exist and
  Firecracker cannot run there.
- **GCP:** N2/N1 with `--enable-nested-virtualization` on the image.
- **Azure:** Dv3/Ev3+ with nested virtualization.
- **Bare metal / on-prem:** Intel VT-x or AMD-V enabled in BIOS, then
  `sudo modprobe kvm_intel` (or `kvm_amd`).

The play **hard-fails** with a remediation message if `/dev/kvm` is missing.
If you need to install `configure-ops.yml`'s other artifacts (OTEL,
backup, runbooks) on a host that can't run Firecracker, set
`firecracker.enabled: false` in `../config/cluster.yml` and re-run. To
install Firecracker on a *subset* of capable hosts only, target the play
with `--limit` at a group whose nodes all expose `/dev/kvm`.

```yaml
# ../config/cluster.yml
firecracker:
  enabled: true
  kernel_path: "/var/lib/sandboxd/firecracker/vmlinux"
```

```bash
ansible-playbook playbooks/configure-ops.yml
```

What the play actually does, per host:

1. Runs `uname -m` and maps `x86_64|amd64 → x86_64`, `aarch64|arm64 → aarch64`.
   Anything else fails fast - Firecracker upstream only publishes those two.
2. Stats `/dev/kvm`. Missing? Fails fast (the host is a non-nested VM or virt
   is off in BIOS - cheaper to fail here than at first `CreateSandbox`).
3. Picks this CPU type's entry in `firecracker_pins` (see below). Probes
   `firecracker --version`. If the installed binary already matches the
   pinned `version`, skips the download. Idempotent re-runs are cheap.
4. Downloads `firecracker-<ver>-<arch>.tgz` from
   `github.com/firecracker-microvm/firecracker/releases`, checks it against
   the pinned `sha256`, extracts it, and installs binary + jailer.
5. Installs the guest kernel and its `.config` from
   `s3.amazonaws.com/spec.ccfc.min` (the upstream-blessed CI bucket) at
   `firecracker.kernel_path` and `firecracker.kernel_path + ".config"`, by
   the same rule as `install.sh`. It reads the SHA-256 of the kernel already
   there:
   - none there: downloads both;
   - the pinned kernel: keeps it and downloads nothing;
   - a kernel an earlier release installed (its SHA-256 is in
     `previous_kernel_sha256`), with a config that is missing, pinned or
     earlier too: replaces both;
   - anything else, a link included: keeps it, and says so. It is your own
     kernel.

   Each download is checked against its pinned SHA-256, and nothing is put
   in place that does not match. The play fails if the config does not
   enable `CONFIG_VMGENID=y`.
6. Creates `firecracker.run_dir`, `templates_dir`, and `jailer_chroot_base`.
7. In privilege mode single, makes `sandboxd-jailer`, the system user the
   jailer runs every VM as (its own group, no login shell, no other group),
   as `install.sh --with-firecracker` does. It writes the user's ids as
   `SB_JAILER_UID` and `SB_JAILER_GID` to the env file the play manages,
   and sandboxd restarts. This replaces the uid 1000 a Terraform bootstrap
   writes: on Ubuntu and Amazon Linux that is the login user. sandboxd
   already moves the VMs to `sandboxd-jailer` at start in single (making the
   user if needed) and logs a line each start until the setting names it;
   this step makes the setting match. In split, `install.sh` makes the user
   and writes its ids.

### Pins and overrides

Defaults in `inventory/group_vars/all/defaults.yml`. One value cannot cover
both CPU types (x86_64 runs Firecracker v1.18.0, aarch64 v1.15.1), so the
pins are per CPU type, in `firecracker_pins`. They are the same values as
`scripts/install.sh`'s, and a test keeps them equal.

| Key in `firecracker_pins.<arch>` | x86_64 | aarch64 | What it controls |
|---|---|---|---|
| `version` | `v1.18.0` | `v1.15.1` | GitHub release tag; binary + jailer come from `firecracker-microvm/firecracker/releases/download/<ver>/` |
| `sha256` | pinned | pinned | SHA-256 of the release tarball |
| `kernel_ci_version` | `20261209-90f750c9a2cf-0` | `v1.15` | CI bucket folder |
| `kernel_version` | `6.18.65` | `5.10.245` | Guest kernel version |
| `kernel_sha256`, `kernel_config_sha256` | pinned | pinned | SHA-256 of the kernel and its config |
| `previous_kernel_sha256`, `previous_kernel_config_sha256` | 5.10.245's | none | Kernels an earlier release installed, which a run replaces |

| Var | Default | What it controls |
|---|---|---|
| `firecracker_kernel_base_url` | `https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci` | Where the pinned kernels are |
| `firecracker_binary_url` | `""` | Set in `local.yml` to pull binary from a private mirror; bypasses upstream + checksum |
| `firecracker_jailer_url` | `""` | Same for the jailer |
| `firecracker_kernel_url` | `""` | Same for the kernel; useful if you ship a hand-built `vmlinux`. Skips the kernel rule above |
| `firecracker_kernel_config_url` | `""` | Same for the kernel config; defaults to `firecracker_kernel_url + ".config"`. Read only with `firecracker_kernel_url`: set alone, the play fails |

The old `firecracker_version`, `firecracker_kernel_ci_version` and
`firecracker_kernel_version` are no longer read. The play fails if your
inventory still sets one: remove it. To pin other files for a CPU type,
replace that CPU type's whole entry in `firecracker_pins` in `local.yml`,
with every key and its SHA-256s.

### Limit to specific hosts

`firecracker.enabled` is a cluster-wide switch. To install on a subset of
hosts without flipping the cluster default, target the play with `--limit`:

```bash
ansible-playbook playbooks/configure-ops.yml --limit aerolvm_role_worker
```

### Why this differs from `scripts/install.sh`

`scripts/install.sh` is day-0 bootstrap and only handles binaries that ship
with sandboxd itself (sandboxd, toolboxd, runsc, the NVIDIA toolkit). The
Firecracker runtime is opt-in and large enough to want its own day-2
lifecycle, so it lives here instead.

## When to use this vs. Terraform

| You want to...                                  | Use         |
|-------------------------------------------------|-------------|
| Add / remove / resize nodes                     | Terraform   |
| Change SG rules, DNS, AMI                       | Terraform   |
| Drain a node before Terraform role changes      | `aerolvm drain` (or Ansible) |
| Upgrade `sandboxd`, `toolboxd` and `caddy`      | `aerolvm upgrade apply` |
| Change OTEL/image-pull env on running nodes     | Ansible     |
| Deploy backup/recovery helpers or backup cron   | Ansible     |
| Deploy Grafana/Prometheus/Alertmanager artifacts | Ansible     |
| Deploy operational runbooks                     | Ansible     |
| Install / upgrade Firecracker binary + kernel   | Ansible     |
| Restart a service, rotate a PAT, tail logs      | Ansible     |
| Run one-off shell commands across many nodes    | Ansible     |

Terraform's `user_data` only runs at instance launch - it can't update an
already-running node. That's what this folder exists for.
