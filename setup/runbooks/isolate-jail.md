# Runbook: Isolate jail (workerd confinement)

Isolates share one `workerd` process per tenant group, so the process
boundary is the cross-tenant boundary (plans/isolate-runtime.md §2.1). The
jail is what makes that boundary hard. With `SB_ISOLATE_USE_JAIL=true` (the
default) every group process runs:

| Property | Mechanism | How to see it |
|---|---|---|
| Not root, and no one logs in as it | shim drops to `SB_ISOLATE_JAIL_UID/GID`: `sandboxd-isolate`, which `install.sh --with-isolate` makes with uid and gid 61001 when they are free; unset, 61001. sandboxd refuses 0, an id past 4294967294, and a uid or gid that the WASM workers or the Firecracker jailer (when the jailer is on) also have, including the `sandboxd-jailer` user single mode picks at start. The root helper refuses the uid and gid of the jailer and of the WASM workers when it runs them, sandboxd's own uid, the socket group (`SB_ROOTD_SOCKET_GROUP`), and every other group sandboxd is in: its own group (`sandboxd` on a VM) and each group that lists it. sandboxd and the root helper both refuse a uid whose `/etc/passwd` entry has a login shell, and a uid or gid that `/etc/passwd` or `/etc/group` gives another name than `sandboxd-isolate` (another system user's, such as the egress gateway's `aerolvm-egress`). They also refuse a jail gid that is another user's primary group, or whose group lists another user. Ids with no entry pass | `grep Uid /proc/<pid>/status` |
| Cannot regain privilege | `PR_SET_NO_NEW_PRIVS` | `grep NoNewPrivs /proc/<pid>/status` → `1` |
| Not dumpable: other processes of the jail user cannot open its `/proc/<pid>/fd`, `environ` or `mem` | the jail's `/workerd` is execute-only (mode 0711, root's), so after exec the kernel sets workerd's dumpability from `fs.suid_dumpable` instead of making it dumpable by its own user. `sandboxd` refuses to start with the jail on while that is 1. Yama's `ptrace_scope` alone would not close this: it does not limit `/proc/<pid>/fd` or `environ` | `stat -c %u /proc/<pid>/environ` → `0` (the files under `/proc/<pid>` of a process that is not dumpable are root's; the folder itself keeps its uid); `stat -c %a <SB_ISOLATE_JAIL_CHROOT_BASE>/.base/workerd` → `711` |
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
4. Confirm with `make integration-single-isolate-jail` (UC-109), and with
   `make integration-single-isolate-jail-jitless`, which runs the same checks
   with `SB_ISOLATE_JITLESS=true`: jitless mode has its own allowlist.

`SB_ISOLATE_SECCOMP_MODE=off` installs no filter; use it only to rule the
filter in or out when a group misbehaves, never as a steady state.

## Symptoms

| Symptom | Cause | Fix |
|---|---|---|
| Daemon fails boot: `isolate jail: prepare chroot base: ... shared library ... not found` | `ldd` of workerd names a library the host lacks | Install it, or point `SB_ISOLATE_WORKERD_PATH` at a static build |
| Create fails: `isolate jail: no V8 group starts: fs.suid_dumpable is 1: …` (single) or `root helper: no V8 group starts: …` (split); or the log shows `isolate jail shim: no V8 group starts: …` | `fs.suid_dumpable` changed to 1 (or became unreadable) after `sandboxd` started. Each start of a V8 group reads it again, because a jailed workerd keeps the value for its whole life. Running groups keep the value they started with | `sysctl -w fs.suid_dumpable=0` (or 2), and in `/etc/sysctl.d` to keep it. New groups then start; no restart needed |
| Daemon fails boot: `isolate jail: fs.suid_dumpable is 1: …` | With 1, a jailed workerd stays dumpable by the jail user after exec, so every process of that user could open each group's `/proc/<pid>/fd` and `environ` | `sysctl -w fs.suid_dumpable=0` (or 2), and put it in `/etc/sysctl.d` to keep it. The WASM workers need the same |
| Daemon fails boot: `isolate jail: cannot read /proc/sys/fs/suid_dumpable` or `… is "…", which is not 0, 1 or 2` | `sandboxd` cannot tell that workerd will not be dumpable, so it refuses as for 1. Unreadable: `/proc/sys` is not mounted or not readable in the container | Mount `/proc/sys` readable, or fix the value |
| Every group start logs `Unable to find and open the program executable, so unable to determine if there is a compiled-in config file. Proceeding on the assumption that there is not.` | Expected and harmless. workerd tries to open its own binary to look for a config compiled into it. The jail's `/workerd` is execute-only, so that open fails, and workerd uses the config file `sandboxd` always passes. Making the binary readable would quiet the line, but a readable binary is what lets exec leave workerd dumpable by the jail user | Nothing. Do not chmod `.base/workerd`: whoever builds `.base` sets it back to 0711 when it next starts (`sandboxd` in privilege mode single, the root helper in split), and until then each new group is dumpable |
| In jitless mode, every group start logs `per-isolate bootstrap compile cache failed its compatibility check; scripts will be compiled from source` | Expected and harmless, once per group start. workerd's built-in compile cache is made for JIT mode, so in jitless mode workerd compiles its built-in scripts from source instead | Nothing |
| Group runs, but `/proc/<pid>/environ` is owned by the jail user | A workerd started before the upgrade that made `/workerd` execute-only. It stays dumpable until its group restarts. In privilege mode split, also a root helper older than that upgrade: the helper builds `.base`, so it keeps staging `/workerd` readable (`stat -c %a <SB_ISOLATE_JAIL_CHROOT_BASE>/.base/workerd` shows `755`) while `sandboxd`'s own checks pass | Nothing urgent: each new group gets the execute-only binary. To move one now, stop the group; its sandboxes start a fresh isolate on their next request. In split, upgrade and restart the root helper too: it builds `.base` again at its start |
| Daemon fails boot: `this host cannot realize a jail (Linux root required)` | non-Linux host or not root | Run as root on Linux, or `SB_ISOLATE_USE_JAIL=false` (unconfined; never in enterprise) |
| Create fails: `jail required but not realized here` | per-group realization failed after boot (cgroup root not delegated, chroot base removed) | Log line names the step; check `SB_ISOLATE_JAIL_CGROUP_ROOT` is a writable cgroup v2 directory and `<base>/.base` still exists |
| Create fails: `workerd exited during startup`, `sandboxd --isolate-jail-exec` printed `chroot ... operation not permitted` | daemon not root | Run as root |
| Create fails: `workerd exited during startup`, kernel log shows `type=1326 ... comm="workerd"` | allowlist gap | Audit mode procedure above |
| Every create fails: `workerd exited during startup`; workerd printed `expected lock.global().get(lock, "WebAssembly")`; sandboxd logged `isolate jitless mode is on (SB_ISOLATE_JITLESS), but this workerd cannot run it` at start | `SB_ISOLATE_JITLESS=true` with workerd older than v1.20261025.1 (#2358) | Upgrade workerd (isolate-workerd-upgrade.md), or set `SB_ISOLATE_JITLESS=false` |
| Every create fails in split with jitless on: `workerd exited during startup`, kernel log `type=1326 ... comm="workerd" sig=31 syscall=226` (arm64; 10 on x86-64) | `aerolvm-rootd` has `SB_ISOLATE_JITLESS=true` and sandboxd does not, so workerd JITs under the jitless filter. A sandboxd from this release refuses the group first (next row); this is a sandboxd with an older helper, which does not say its setting | Give both the same setting, and restart both: `systemctl restart aerolvm-rootd sandboxd` |
| Every create fails in split: `isolate: the root helper has SB_ISOLATE_JITLESS=… and sandboxd has …`, logged once as ERROR | The two read different settings, or only `sandboxd` was restarted after a change: the helper reads its settings once, at its start | Set both the same, then `systemctl restart aerolvm-rootd sandboxd`. On Kubernetes, `worker.extraEnv` reaches both containers |
| A Worker fails with `WebAssembly is not defined` | Jitless mode: V8 has no WebAssembly | Expected: jitless is node-wide. Run that code on a node without it |
| Log at start: `isolate adopt: group host not taken over … runs V8 with jitless=false, not this sandboxd's SB_ISOLATE_JITLESS=true` (or the other way) | Jitless mode was switched. A running workerd cannot change mode, so it is stopped and its jail removed | Nothing. Its sandboxes start a fresh isolate in the new mode on their next request; in-memory state is lost, as after an idle reap |
| After a switch to privilege mode `split`, each isolate group that was running is gone; `journalctl -u sandboxd` shows `stopped a V8 group host privilege mode single started`, one line per group | Expected once, at the first `split` start ([#2367](https://github.com/aerol-ai/microvm/issues/2367)). `single` started each group's workerd itself, and `split`'s `sandboxd` can neither take it over nor stop it. So `aerolvm-rootd agent-folders`, which runs as root before `sandboxd` starts, stops it first: the jailed ones in `/sys/fs/cgroup/aerolvm-isolate/aerolvm-isolate-<key>` (or under `SB_ISOLATE_JAIL_CGROUP_ROOT`), and any unjailed one in `aerolvm-isolate-hosts`. Their sandboxes start a fresh isolate on their next request | Nothing. If it logs `may still run`, a workerd did not end even after `SIGKILL`: find it in that cgroup's `cgroup.procs`, end it, and restart `sandboxd`. A process there that is not `single`'s workerd is left running and logged with `left a process in a V8 group's cgroup`. The helper's own groups are never stopped: they are chrooted at their own folder under `SB_ISOLATE_JAIL_CHROOT_BASE` |
| Group works but `/proc/<pid>/status` shows `Seccomp: 0` | `SB_ISOLATE_SECCOMP_MODE=off` left behind | Set `enforce`; enterprise boot refuses `off` |
| `sandboxd` (or `aerolvm-rootd`) will not start: `SB_ISOLATE_JAIL_UID=1000 SB_ISOLATE_JAIL_GID=1000: uid 1000 is the user ubuntu, …` | The jail user is not a system user of its own: it is root, has a login shell, or is in a group that gives root rights (root, sudo, wheel, admin, docker, lxd, libvirt, incus-admin, disk), by its primary group or as a member. Or the jail gid is the group of a user who can log in, as their own group or one they are in: `gid 1000 is the group of the user ubuntu, …`. Whoever logs in as it, or has root through its groups, could read a jailed workerd's open files and memory, and an escaped workerd would run as them. Before this check the default was 1000, the first login user on most machine images. The Firecracker jailer user has the same rules | Remove `SB_ISOLATE_JAIL_UID` and `SB_ISOLATE_JAIL_GID` from `/etc/sandboxd/sandboxd.env` for the default 61001, or re-run `install.sh --with-isolate` and use the `sandboxd-isolate` ids it writes. The check reads `/etc/passwd` and `/etc/group` only, so a user or group only LDAP or SSSD knows is not seen; in a pod it reads the image's files, not the machine's, so the chart refuses a `worker.isolate.jailUID` from 1000 to 60000 |
| `sandboxd` (or `aerolvm-rootd`) will not start: `SB_ISOLATE_JAIL_UID=996 SB_ISOLATE_JAIL_GID=996: uid 996 is the user aerolvm-egress; …`, `… the sandboxd-isolate group (gid 61001) lists the user aerolvm-egress`, or `SB_ISOLATE_JAIL_GID=65531 is the sandboxd group, … sandboxd's (uid 65531)` | The jail ids belong to another system user or group on this host, another user is in the jail's group, or the jail's gid is a group `sandboxd` is in. An escaped workerd would run as them: it could signal or trace that user's processes (the egress gateway's, so get past the egress rules) or read what `sandboxd` keeps readable to its groups. A user in the jail's group could open every V8 group's run folder | Remove `SB_ISOLATE_JAIL_UID` and `SB_ISOLATE_JAIL_GID` from `/etc/sandboxd/sandboxd.env` for the default 61001, or re-run `install.sh --with-isolate` and use the `sandboxd-isolate` ids it writes. When the message says the jail is at its default 61001, move the other setting it names instead. When it names a group that lists a user, take the user out of it, as the message says (`gpasswd -d <user> <group>`) |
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
