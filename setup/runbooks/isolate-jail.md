# Runbook: Isolate jail (workerd confinement)

Isolates share one `workerd` process per tenant group, so the process
boundary is the cross-tenant boundary (plans/isolate-runtime.md §2.1). The
jail is what makes that boundary hard. With `SB_ISOLATE_USE_JAIL=true` (the
default) every group process runs:

| Property | Mechanism | How to see it |
|---|---|---|
| Not root, and no one logs in as it | shim drops to `SB_ISOLATE_JAIL_UID/GID`: `sandboxd-isolate`, which `install.sh --with-isolate` makes with uid and gid 61001 when they are free; unset, 61001. sandboxd and the root helper refuse 0, the WASM workers' uid, and a uid whose `/etc/passwd` entry has a login shell | `grep Uid /proc/<pid>/status` |
| Cannot regain privilege | `PR_SET_NO_NEW_PRIVS` | `grep NoNewPrivs /proc/<pid>/status` → `1` |
| Syscall allowlist | classic-BPF seccomp, installed before `execve` so the loader runs under it | `grep Seccomp /proc/<pid>/status` → `2` |
| Sees only its files | chroot into `SB_ISOLATE_JAIL_CHROOT_BASE/<group>`: `/workerd`, its shared libs, `/dev/{null,zero,random,urandom}`, `/tmp`, and a writable `/run` for its sockets | `readlink /proc/<pid>/root` |
| Bounded CPU and memory | cgroup v2 `SB_ISOLATE_JAIL_CGROUP_ROOT/aerolvm-isolate-<group>` with `cpu.max` / `memory.max` from the group's caps | `cat /proc/<pid>/cgroup` |
| Bounded process/thread count | same cgroup's `pids.max` from `SB_ISOLATE_JAIL_PIDS_MAX` (default 512). `clone`/`clone3` are allowlisted because `pthread_create` needs them, and every thread takes a PID, so without this cap one group can exhaust the host PID namespace for all tenants. Enterprise mode refuses `0` (unlimited) | `cat /sys/fs/cgroup/aerolvm-isolate/aerolvm-isolate-<group>/pids.max` |

The daemon builds the chroot base (`<base>/.base`: workerd + libraries +
device nodes) once at start and **fails boot** if it cannot — a jail that
cannot be realized is never discovered by a tenant's create. Each group's
root is hard-linked from that base (no copies); warm-pool blanks are jailed
identically and take the claiming tenant's caps when claimed.

## Enterprise mode

`SB_ENTERPRISE_MODE=true` with `SB_ENABLE_ISOLATE=true` requires
`SB_ISOLATE_USE_JAIL=true` and `SB_ISOLATE_SECCOMP_MODE=enforce`; the daemon
refuses to boot otherwise. Jail-off and the audit / off filter modes are for
bring-up and diagnosis only.

## Bringing up a new workerd build

The syscall allowlist (`internal/runtime/isolate/jail.go`) is what a
glibc-linked V8 host is known to need. A new workerd release may call
something new; under `enforce` that kills the group at startup and creates
fail with `workerd exited during startup`.

1. Set `SB_ISOLATE_SECCOMP_MODE=audit` in `/etc/sandboxd/sandboxd.env` and
   restart. Unlisted syscalls are now **allowed and logged**.
2. Create an isolate sandbox and drive it. Read the kernel audit log:

   ```bash
   sudo journalctl -k | grep -E 'audit.*type=1326.*comm="workerd"'
   # or: sudo ausearch -m SECCOMP -c workerd
   ```

   Each line names `syscall=<nr>`; translate with `ausyscall <nr>` or the
   arch's table in `pkg/isolate/seccomp_nr_linux_*.go`.
3. Add the names to `seccompBaseAllow` (or the JIT group if V8-only), run
   `go test ./internal/runtime/isolate/` (the never-allow list must stay
   disjoint), redeploy, set the mode back to `enforce`.
4. Confirm with `make integration-single-isolate-jail` (UC-109).

`SB_ISOLATE_SECCOMP_MODE=off` installs no filter; use it only to rule the
filter in or out when a group misbehaves, never as a steady state.

## Symptoms

| Symptom | Cause | Fix |
|---|---|---|
| Daemon fails boot: `isolate jail: prepare chroot base: ... shared library ... not found` | `ldd` of workerd names a library the host lacks | Install it, or point `SB_ISOLATE_WORKERD_PATH` at a static build |
| Daemon fails boot: `this host cannot realize a jail (Linux root required)` | non-Linux host or not root | Run as root on Linux, or `SB_ISOLATE_USE_JAIL=false` (unconfined; never in enterprise) |
| Create fails: `jail required but not realized here` | per-group realization failed after boot (cgroup root not delegated, chroot base removed) | Log line names the step; check `SB_ISOLATE_JAIL_CGROUP_ROOT` is a writable cgroup v2 directory and `<base>/.base` still exists |
| Create fails: `workerd exited during startup`, `sandboxd --isolate-jail-exec` printed `chroot ... operation not permitted` | daemon not root | Run as root |
| Create fails: `workerd exited during startup`, kernel log shows `type=1326 ... comm="workerd"` | allowlist gap | Audit mode procedure above |
| Every create fails: `workerd exited during startup`; workerd printed `expected lock.global().get(lock, "WebAssembly")`; sandboxd logged `isolate jitless mode is on (SB_ISOLATE_JITLESS), but this workerd cannot run it` at start | `SB_ISOLATE_JITLESS=true` with workerd older than v1.20261025.1 (#2358) | Upgrade workerd (isolate-workerd-upgrade.md), or set `SB_ISOLATE_JITLESS=false` |
| Every create fails in split with jitless on: `workerd exited during startup`, kernel log `type=1326 ... comm="workerd" sig=31 syscall=226` (arm64; 10 on x86-64) | `aerolvm-rootd` has `SB_ISOLATE_JITLESS=true` and sandboxd does not, so workerd JITs under the jitless filter. A sandboxd from this release refuses the group first (next row); this is a sandboxd with an older helper, which does not say its setting | Give both the same setting, and restart both: `systemctl restart aerolvm-rootd sandboxd` |
| Every create fails in split: `isolate: the root helper has SB_ISOLATE_JITLESS=… and sandboxd has …`, logged once as ERROR | The two read different settings, or only `sandboxd` was restarted after a change: the helper reads its settings once, at its start | Set both the same, then `systemctl restart aerolvm-rootd sandboxd`. On Kubernetes, `worker.extraEnv` reaches both containers |
| A Worker fails with `WebAssembly is not defined` | Jitless mode: V8 has no WebAssembly | Expected: jitless is node-wide. Run that code on a node without it |
| Log at start: `isolate adopt: group host not taken over … runs V8 with jitless=false, not this sandboxd's SB_ISOLATE_JITLESS=true` (or the other way) | Jitless mode was switched. A running workerd cannot change mode, so it is stopped and its jail removed | Nothing. Its sandboxes start a fresh isolate in the new mode on their next request; in-memory state is lost, as after an idle reap |
| Group works but `/proc/<pid>/status` shows `Seccomp: 0` | `SB_ISOLATE_SECCOMP_MODE=off` left behind | Set `enforce`; enterprise boot refuses `off` |
| `sandboxd` (or `aerolvm-rootd`) will not start: `SB_ISOLATE_JAIL_UID=1000 SB_ISOLATE_JAIL_GID=1000: uid 1000 is the user ubuntu, …` | The jail user is not a system user of its own: it is root, has a login shell, or is in a group that gives root rights (root, sudo, wheel, admin, docker, lxd), by its primary group or as a member. Whoever logs in as it, or has root through its groups, could read a jailed workerd's open files and memory, and an escaped workerd would run as them. Before this check the default was 1000, the first login user on most machine images. The Firecracker jailer user has the same rules | Remove `SB_ISOLATE_JAIL_UID` and `SB_ISOLATE_JAIL_GID` from `/etc/sandboxd/sandboxd.env` for the default 61001, or re-run `install.sh --with-isolate` and use the `sandboxd-isolate` ids it writes. The check reads `/etc/passwd` and `/etc/group` only, so a user or group only LDAP or SSSD knows is not seen; in a pod it reads the image's files, not the machine's |
| Log at start: `isolate adopt: group host not taken over … runs as 1000:1000, not the jail user 61001:61001` | The jail user changed (an upgrade from the old default 1000, or a new `SB_ISOLATE_JAIL_UID`). A running workerd cannot change its uid, so it is stopped and its jail removed | Nothing. Its sandboxes start a fresh isolate, in a jail built for the new user, on their next request; in-memory state is lost, as after an idle reap |

## What the jail does not do

- No PID or network namespace: the process sees the host's PIDs (not
  `/proc`, which is not mounted in the chroot) and reaches the network only
  through the host-side egress proxy over its unix sockets.
- Group-level caps only: one hot-looping sandbox can starve its own tenant's
  siblings (OSS workerd has no per-isolate CPU enforcement). `per-sandbox`
  granularity (`SB_ISOLATE_GROUP_GRANULARITY`) trades density for a group
  per sandbox.
- A JIT profile must allow W^X page flips. `SB_ISOLATE_JITLESS=true` removes
  them (mprotect/mmap with `PROT_EXEC` on anonymous memory are refused by
  argument rule) at a large throughput cost: plain JavaScript runs 6-9x
  slower in a hot loop, and isolates have no WebAssembly. It needs workerd
  v1.20261025.1 or newer (#2358); the server logs at start whether its
  workerd can run it. In split, set it where both the server and
  `aerolvm-rootd` read it (`/etc/sandboxd/sandboxd.env`, or
  `worker.extraEnv`): the server writes `--jitless` into each group's
  config, and the helper picks the filter. Restart both after a change
  (`systemctl restart aerolvm-rootd sandboxd`): the helper reads its
  settings once. The server asks the helper for its setting and starts no
  group while the two differ.
