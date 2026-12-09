# Runbook: Firecracker microVMs that will not stop

sandboxd ends a microVM in two steps: it asks it to shut down, and kills it
if that does not work. When both fail, the microVM may still be running.
sandboxd then keeps everything it uses: its network slot, its address and
the firewall rules on that address. No other sandbox gets that address
while the old microVM may still send from it.

## SandboxdFirecrackerStuckVMs

**What it means:** `aerolvm_firecracker_stuck_vms` has been above 0 on the
node for 15 minutes. A sandbox's microVM did not stop when a create failed
or the sandbox was deleted, and sandboxd's later kills have not worked
either.

**What sandboxd does on its own:**

- It blocks all traffic out of the microVM's address, whatever egress rules
  the sandbox had. Nothing lifts the block meanwhile: a network policy
  change on that sandbox answers 503 and writes nothing, and a change of its
  network limits answers 200 but its lift of the block is refused (logged
  as `clear quota egress block failed`), so the block stays.
- It tries the kill again, first after 5 seconds, then waiting twice as long
  each time, up to once a minute. After 12 tries (about nine minutes) it
  waits 5 minutes between tries. There is no last try.
- Once the microVM is gone, it frees the slot, the address and the rules,
  and the count drops.
- Until then, a delete, create or start of that sandbox ID answers 503
  ("retry shortly"). Reconcile keeps the sandbox's row and, after a while,
  marks it `error`.

**First checks:**

1. Find the sandbox: the log line `a microVM did not stop` names it
   (`sandbox_id`) and its address (`guest_ip`). Later lines from the same
   sandbox say `a held VM has still not stopped`.
2. Look at its `firecracker` process (its jail or run dir holds the sandbox
   ID). State `D` means it waits on the kernel, most often on storage (a
   disk or an NFS mount that does not answer). A SIGKILL takes effect only
   once that wait ends.
3. In privilege mode split, check that the root helper runs and answers:
   sandboxd ends a microVM through it. The helper counts a stop as done once
   the microVM's processes are gone, even if it could not remove its jail
   or its group. It then logs `root helper: host stopped, but its jail was
   not removed; left for a later stop or a sweep` (or `its group`), with
   the VM's `id`: that is a leftover folder or empty group, not a stuck VM.
   Remove it by hand if it stays (see `TODOS.md`).

**Fix:** clear what the process waits on (the storage, or restart the root
helper). sandboxd's next try then ends the microVM and frees everything:
within a minute during the first nine minutes, within 5 minutes after that.
A delete of the sandbox tries at once.

**Last resort:** restart sandboxd. It stops a leftover microVM as it starts.
The slot then stays taken until that sandbox ID is deleted again, so delete
the sandbox after the restart. A sandbox whose create failed has no row to
delete: its slot stays taken until a later fix (see `TODOS.md`).

## SandboxdNitroParkedVMsStuck

**What it means:** `aerolvm_nitro_pool_stuck` has been above 0 on a Nitro
node for 15 minutes. A parked microVM would not stop, or the firewall could
not clear its address. Its slot is held out of the pool, so the pool parks
fewer microVMs.

**What sandboxd does on its own:** the pool tries each one 12 times over
about nine minutes, then waits for the next sandboxd start, whose sweep
frees what parked microVMs left.

**First checks:** the log lines start with `firecracker nitro parked pool:`.
`did not stop` points at the process (see the checks above). `could not be
cleared` points at the guest firewall: check that nftables answers on the
node.

**Fix:** fix the process or the firewall, then restart sandboxd if the pool
has given up (`giving up on a held VM` in the logs).
