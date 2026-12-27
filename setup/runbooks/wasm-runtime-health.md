# WASM runtime health runbook

## Symptoms

- Sandboxes stuck in `passivated` or `awaiting_runtime`
- Failover recreate succeeds for Docker but WASM stays cold
- AOCR push/pull failures in logs

## Checks

1. **Feature gate:** `SB_ENABLE_WASM=true` on worker nodes.
2. **Health:** `GET /v1/health` — `wasm` field should be `ok`.
3. **Local checkpoint:** `{SB_WASM_MODULES_DIR}/<sandbox-id>/mem.snap/config.json` exists for passivated rows.
4. **AOCR:** `wasm_registry_ref` / `wasm_registry_digest` populated on durable sandboxes after push.
5. **Capacity:** `/v1/capacity` lists `local_wasm_module_ids` when modules are cached.

## Common fixes

| Issue | Action |
|---|---|
| `awaiting_runtime` after restart with WASM disabled | Re-enable `SB_ENABLE_WASM` and start sandbox |
| Missing local mem.snap on failover | Verify snapshot push enabled + PAT; check AOCR `wasm-checkpoints` path |
| `clone generation mismatch` | Stale AOCR artifact; re-passivate source sandbox to bump generation |
| Module not on placement target | Warm module on node (create once) or disable strict inventory until cached |
| Every WASM create fails with `wasm worker: drop privileges` or `fork/exec ... operation not permitted` | Workers give up root before they run a module (`SB_WASM_WORKER_DROP_PRIVS=true`, the default) and need a new PID namespace. `sandboxd` must run as root with the rights to make one. Fix the host, or set `SB_WASM_WORKER_DROP_PRIVS=false` while you do |
| WASM sandboxes reach no address after the deny-floor file changed | A worker that cannot read the changed `SB_EGRESS_DENY_FLOOR_FILE` refuses every address until it can. Make the file readable by `SB_WASM_WORKER_UID`/`SB_WASM_WORKER_GID`, or edit it in place |
| Every WASM create fails with `wasm worker not started: wasm worker fence: ...`, `aerolvm_wasm_worker_fence_ready` is 0 | Workers that drop their privileges start only while the worker fence is in: the nftables table `inet aerolvm_wasm_workers`, which keeps the worker uid off loopback (Caddy's admin API), the node's own addresses, link-local, the cloud metadata endpoints and the egress deny floor. `sandboxd` could not install it. Check that the kernel has `nf_tables` and that `sandboxd` has `CAP_NET_ADMIN` (`nft list table inet aerolvm_wasm_workers`), then retry a create: each start tries the install again. Setting `SB_WASM_WORKER_DROP_PRIVS=false` runs workers as root instead, which is worse |
| Every WASM create fails with `wasm worker not started: fs.suid_dumpable is 1` (privilege mode single) or `root helper: no WASM worker starts: fs.suid_dumpable is 1` (split) | All WASM workers share one uid. When a worker drops to it, the kernel makes it dumpable as `fs.suid_dumpable` says until the worker marks itself not dumpable. With 1, another worker could, in that moment, trace it or open the folders it holds through `/proc`. So no worker drops while it is 1. Set it to 0 (`sysctl -w fs.suid_dumpable=0`) or 2, and keep it in a file under `/etc/sysctl.d/`, then retry the create. Something on the node set it to 1, often a debugging or core-dump tool: check `/etc/sysctl.d/` and `/etc/sysctl.conf`. A worker that started before the change keeps running. Setting `SB_WASM_WORKER_DROP_PRIVS=false` runs workers as root instead, which is worse |
| Every WASM create fails with `cannot read /proc/sys/fs/suid_dumpable` or `/proc/sys/fs/suid_dumpable is "…", which is not 0, 1 or 2` (after `wasm worker not started:` in single, `root helper: no WASM worker starts:` in split) | A worker drops only when it can tell `fs.suid_dumpable` is 0 or 2, so a value it cannot read, or one it does not know, stops it as 1 does. Unreadable: `/proc/sys` is not mounted, or is hidden, where `sandboxd` (single) or `aerolvm-rootd` (split) runs; on Kubernetes check that the container sees the host's `/proc/sys/fs`. Run `cat /proc/sys/fs/suid_dumpable` as that process's user. Unknown: a newer kernel added a value; set 0 (`sysctl -w fs.suid_dumpable=0`, and in a file under `/etc/sysctl.d/` to keep it), then retry the create |
| Every WASM create fails with `root helper does not start wasm_worker hosts` (privilege mode split) | The root helper starts only the runtimes its settings turned on when it started. On a systemd host, `SB_ENABLE_WASM=true` was set after it started, often by an edit to `/etc/sandboxd/sandboxd.env` followed by a restart of `sandboxd` alone. Restart the helper too: `systemctl restart aerolvm-rootd`. Sandboxes keep running. A re-run of `install.sh` with the new flag restarts it for you. If the error still comes back, the helper is older than `sandboxd`: upgrade the node. On Kubernetes, do not restart the worker pod's `runtime` container: that ends every sandbox on the worker. Turn WASM on with `worker.wasm.enabled` and `helm upgrade`, which gives both containers the setting when it replaces the worker pods (that ends their sandboxes too). If a pod whose values already turn WASM on shows the error, the helper it runs is older than the agent |
| A WASM sandbox cannot reach a name server, or the operator's upstream proxy, on `127.0.0.x`, `169.254.x` or one of the node's own addresses | The worker fence lets the worker uid reach those only on the addresses it knows: name servers in `/etc/resolv.conf` (port 53) and an upstream proxy the operator file names by address or as `localhost`. A proxy named by a hostname that resolves to loopback is not followed: name it by address. `nft list table inet aerolvm_wasm_workers` shows the exceptions. Removing the table (`nft delete table inet aerolvm_wasm_workers`) removes the fence; `sandboxd` puts it back within a minute |
| Every exposed port of every WASM sandbox times out, while `sandboxd` is healthy | Only `sandboxd` (root) opens connections to a guest's listener; the worker uid may only answer them, and the fence's `accept reply` rules need connection tracking to see that. A `notrack` rule for loopback in another table leaves those replies untracked, so the fence drops them: remove that rule |
| A WASM sandbox cannot use a mount or a module path that is there, `wasm grant refused` in the log at WARN, `aerolvm_wasm_grant_refused_total` rising | `sandboxd` opens each path it hands a worker one name at a time and refuses any it cannot trust; the worker then opens the path itself, with its own rights, and often fails. The line's `reason` says why: `writable` (a folder on the way, or the file, is one the worker uid could change, or the file has a second name), `link` (a link on the path below the trusted folder), `acl_unread` (the file system answered the access-ACL read with an error, `errno` says which: check `getfattr -n system.posix_acl_access <folder>`), `type` (not a folder or regular file), `interrupted` (a stat, access-ACL read or open on the path was interrupted 64 times in a row: a file system, most often a FUSE server, that answers EINTR to every request; check the FUSE daemon behind that mount), `timeout`, `stuck` or `busy` (a stalled mount). `missing` (the path is not there) is counted, but logged only at debug level: set `SB_LOG_LEVEL=debug` and restart sandboxd to see those lines, then set it back to `info`. A steady `acl_unread` rate on one mount means that mount refuses every grant. Lines are limited to one per sandbox and reason a minute; `held_back` counts the rest. When 4096 sandbox and reason pairs have logged in one minute, a new pair gets no line; the next line logged has `unlogged_limiter_full`, the number of lines lost that way |
| `this kernel has no nft fib` in the log | The kernel lacks the nftables `fib` module, so the fence lists the node's own addresses itself and refreshes the list on every sync (every 10 seconds) instead of the kernel tracking them. Load `nft_fib_inet` to go back to the kernel's view |
| `wasm sandbox keeps a root worker` in the log, `aerolvm_wasm_workers_legacy_root` above 0 | The sandbox's s3 or rclone mount was started before the upgrade, for root only. Its mount is never restarted under it, so its worker stays root. Recreate the sandbox to finish the upgrade |
| `sandboxd` (or `aerolvm-rootd`) will not start: `SB_WASM_WORKER_GID=… is the Firecracker jailer's gid` or `SB_JAILER_GID=… is the WASM worker's group too` (the same for the uids) | The root helper shares each VM's files with the jailer's group (mode 0640). A WASM worker in that group could read them. Give the two their own ids: the error ends with the setting to change. In single mode the jailer may be `sandboxd-jailer`, which sandboxd picked at start; then the error says to change that user's or group's id (`usermod -u`, `groupmod -g`). On Kubernetes, set `worker.firecracker.jailerUID` to an id other than `61000` (the chart refuses `61000` at install when WASM is on, from `worker.wasm.enabled` or `SB_ENABLE_WASM` in `worker.extraEnv`). |
| Rolling `sandboxd` back to a release from before workers dropped their privileges | Stop the dropped workers first: stop their sandboxes, or end the processes listed in `/sys/fs/cgroup/aerolvm-wasm/cgroup.procs`. An older `sandboxd` sends no file handles, so a dropped worker it takes over cannot reach the sandbox's files |
| After a switch to privilege mode `split`, each WASM sandbox that was running starts again: `wasm adopt refused: the privilege mode changed` in the log at WARN, `aerolvm_wasm_adopt_mode_changed_total` rising by one for each | Expected once per sandbox, at the first `split` start ([#2341](https://github.com/aerol-ai/microvm/issues/2341)). `single` started their workers as root, and `split`'s `sandboxd` can neither take them over nor stop them. So `aerolvm-rootd agent-folders`, which runs as root before `sandboxd` starts, stops them first (`journalctl -u sandboxd`: `stopped a WASM worker privilege mode single started`, one line per worker). `sandboxd` then starts each sandbox again with a worker of `split`'s. The sandbox keeps its `/work` files and loses its memory. Its first start gives that `/work` the layout `split` uses (`gave a /work privilege mode single made split's layout`), so the new worker can write its files. If `agent-folders` logs `may still run`, a worker did not end even after `SIGKILL`. Find it in `/sys/fs/cgroup/aerolvm-wasm/cgroup.procs` (that group's own list, not the groups below it, which are `split`'s), end it, and restart `sandboxd`. A process there that is not a WASM worker is left running and logged with `left a process in the WASM workers' cgroup` |

## Logs

```text
wasm sandbox passivated
wasm grant refused: the worker gets no descriptor for the path and opens it itself
wasm checkpoint pushed to AOCR
wasm checkpoint pulled from AOCR
wasm rehydrate failed
```

## Drain

Graceful shutdown calls `DrainWasmSandboxes` — ensure `SB_WASM_DRAIN_TIMEOUT` allows checkpoint completion.

## Stop

`sandboxd` stops a WASM worker in two steps (#2315). It sends `SIGTERM`,
waits up to 250 ms, then sends `SIGKILL`. A worker that broke the protocol
(quarantined) gets `SIGKILL` at once.

On `SIGTERM` the worker:

1. Refuses every new connection from its sandboxes. Each refusal is an
   `egress` record with `result: failure` and `reason: worker_stopping`.
   So no new connection opens without a record. A connection attempt
   already under way is cut: the worker cancels it and records it as a
   refusal too. It waits up to 20 ms for those. One still not back then
   is counted in a `gap` record with `reason: worker_stopped`, and does
   not connect.
2. Stops sending records to the audit ingest. Records it had queued go to
   its spill file instead.
3. Gives the sends already out up to 100 ms to finish. A send the ingest
   answers in that time is done: the record is in the audit log, and is
   not in the spill file. A send still out after 100 ms goes to the spill
   file too, marked `posted`. The node's audit writer keeps the id of
   every send it wrote 50 ms or more after it was sent, so if that send
   lands as well, the log keeps one copy. Unless the writer's answer took
   more than 50 ms to come back: then the record is written twice, never
   lost.
4. Writes the spill file, and the loss counts it owes, in as few appends
   as its size allows (usually one, one fsync). Whatever would make a new
   record from then on, such as a connection attempt, waits for the exit
   instead: it never completes, so there is nothing to record.
5. Exits. If that write failed, it logs `wasm worker stop: the last
   egress audit write failed` and exits with status 4.

A worker can also end without that write (#2335): it crashes, it is
killed after the 250 ms, it is quarantined, or its last write fails. Then
`sandboxd` writes one `egress` record with `reason: worker_stopped` and no
`dropped` count under each sandbox the worker ran. It says records may be
missing; the count is unknown. `sandboxd` tells the ends apart by the
worker's exit status: only a worker whose last write landed exits 0, so
that end gets no mark and is never counted twice.

A worker with a spill folder of its own (every worker that drops its
privileges) also leaves a stop file there (#2057). It is an empty file:
`stop.draining` from `SIGTERM`, renamed `stop.writing` before the last
write's first append, and `stop.done` once that write landed. After the
worker exits, `sandboxd` reads which one is there and removes it:

| Stop file | Killed after 250 ms | Exited by itself |
|---|---|---|
| `stop.done` | no mark: the write had landed | no mark |
| `stop.writing` | mark with `reason: worker_killed_writing`: some records may be in the log | `worker_stopped` mark (`unwritten`) |
| `stop.draining` | `worker_stopped` mark (`killed`) | `worker_stopped` mark (`unwritten`) |
| none, or anything else | as by the exit status alone | as by the exit status alone |

So a worker that sandboxd did not start itself (started by the root
helper in privilege mode split, whose status sandboxd cannot read) gets a
mark for a failed last write too. So does a worker that a restarted
sandboxd took over: sandboxd keeps the spill folder the worker was
started with, and reads its stop file there (#2382). Its exit status
cannot be read, though. A worker with no spill folder that drops records
in its stop exits with status 4. It is marked where `sandboxd` sees that
status: privilege mode single, a worker it started itself. In privilege
mode split, or for a worker taken over after a restart, there is no
status to see and no stop file to read (no folder), so only a kill marks
that end, and the worker's log line above is the only trace of the rest.
The same holds for a taken-over worker from a release before the stop
file. A worker has no spill folder when making it failed, when its label
was refused, or when `sandboxd` gives workers none (no spill root).

After a restart, `sandboxd` also stops some workers itself instead of
taking them over (#2382): a worker the supervisor cannot take, and the
workers no running sandbox claims (log: `wasm adopt: stopping a worker no running
sandbox claims`). Each of those stops is read the same way: a kill after
3 s is a mark, the stop file says more, and the end is counted in
`aerolvm_wasm_worker_ended_undrained_total`. The mark goes under the
sandbox the worker served: the one its socket is named for, or, for a warm
slot a sandbox took, the sandbox the worker says it held, but only when
that sandbox's record names the worker's socket.

A resident host that `sandboxd` will not take back (resident hosts are
turned off, or it does not answer) is stopped and read the same way, in
the folder named for its socket. Which sandboxes it ran is not known at
that point, so its mark is one `gap` record for the node, with the same
reason and no count, shown on every sandbox's view (log: `wasm adopt: a
resident host not taken back ended without writing the egress records it
held`).

A process whose command line names a socket it is not shown to listen on
is stopped too. Its end is also one node `gap` record, read from the kill
alone (log: `wasm adopt: a process in the workers' group not shown to
listen on the socket it names was killed`). To check, `sandboxd` connects
to the socket and asks the kernel which process listens there. It
connects only to its own worker sockets under the run dir (`.sockets/`,
`resident/`, and a warm slot's folder in `pool/`), and never through a
link. So a worker from a release that kept its socket in the guest's
`/work` is stopped this way, and its sandbox starts again over its files.

A sandbox deleted from a resident host can leave records in the host's
queue: the host retries a failed write every 30 s at most. So if the host
ends within a minute after the delete, that sandbox gets a mark too.

`sandboxd` reads the stop file with care, as the worker owns it: only the
three names, only an empty regular file, never following a link, never
waiting on it. A worker could write `stop.done` and lie. That is no weaker
than before: it could already keep records back, as it holds them. The
marks are for the failures of a worker that tells the truth.

What to watch:

| Signal | Meaning | What to do |
|---|---|---|
| `aerolvm_wasm_worker_stop_killed_total` rises (sandboxd expvar) | A worker did not exit within 250 ms of `SIGTERM` and was killed. Records it still held may be missing, with no count. | Check the node's disk: the last write is one fsync. Look for `wasm worker stop` lines in the worker's log |
| Log line `wasm worker stop: the last egress audit write failed` | The spill disk refused the last write. If the line says the records are counted in loss markers, the loss is on disk with its count; otherwise it is not | Free or fix the disk under the audit folder |
| `gap` records with `reason: worker_stopped` | A stopping worker had records it could not tie to a sandbox: a send just taken off its queue was not handed on within 50 ms, or a connection attempt it cut did not come back within 20 ms. The `dropped` count is how many | Expected to be rare: the hand-on is a few instructions, and a cut attempt comes back in well under a millisecond. Many of them mean the worker's process was starved of CPU while it stopped |
| `egress` records with `reason: worker_stopped` or `worker_killed_writing` and no `dropped` | The worker ended without writing what it held (`worker_killed_writing`: it was killed while writing it, so some may be in the log). Records may be missing, count unknown. At most one a minute per sandbox, plus one when the sandbox is deleted; an end in between gets a trailing mark when the minute is up. A worker that ended before it served leaves none | Look at `aerolvm_wasm_worker_ended_undrained_total` for the cause, and at the `wasm worker ended without writing` line in sandboxd's log |
| `aerolvm_wasm_worker_gap_marks_skipped_total` rises (sandboxd expvar) | A worker ended again within a minute of its sandbox's last mark, so it got no mark of its own. The sandbox gets one trailing mark for those ends when the minute is up, counted on `aerolvm_wasm_worker_gap_marks_trailing_total`. The log line is once a minute too, with `ends_not_logged` | A worker that serves, then crashes, in a loop: read its log for the cause |
| `aerolvm_wasm_worker_ended_undrained_total` rises (sandboxd expvar, by `killed`, `killed_writing`, `quarantined`, `unwritten`, `crashed`) | Workers ended without writing the records they held, and each sandbox they ran got the mark above | `killed`, `killed_writing`: as for `aerolvm_wasm_worker_stop_killed_total` above. `unwritten`: fix the disk under the audit folder. `crashed`: read the worker's log for a panic, and the kernel log for an OOM kill. `quarantined`: find the `wasm worker broke the protocol` line in sandboxd's log. If its `why` names the audit spill folder, see [WASM worker stopped for its spill folder](secrets-and-audit.md#wasm-worker-stopped-for-its-spill-folder-sandboxdauditwasmworkerquarantined) |
