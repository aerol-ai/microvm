# The M1 drill on EKS

This drill proves, on real AWS machines, that worker pods can run in
privilege mode `split` (the agent has no root rights) and keep doing
everything they did in `single`. It is the live proof the plan asks for
before the chart's default changes (`plans/security-gaps-m1-m4.md` §3.6,
eng review D10).

**It spends real AWS money. The owner must say yes before each run.**

It has two parts:

- **Part A** (`m1-eks.sh`): one small EKS cluster in us-east-1. Two system
  machines (m7i.large), three worker machines (m7i.xlarge, Amazon Linux
  2023), cluster mode, two zones. The workers start in `single` and are
  switched to `split` one at a time.
- **Part B** (`vm-n1.sh`): one EC2 machine (m7i.xlarge, Ubuntu 24.04), in
  a security group of its own that lets nothing in. It times WASM and V8
  creates in `single` and in `split` on the same machine.
  When this kit was written, the chart did not run WASM or V8 in a split
  worker pod, so Part A does not time them. The chart runs both in split
  now (`worker.wasm.enabled`, `worker.isolate.enabled`); Part A does not
  turn them on yet.
  After the last `split` install, Part B also checks rootless BuildKit
  (plan task T6, `vm-build.py`). In `split`, `install.sh` turns rootless
  BuildKit on. `M1_VM_BUILD_ONLY=1` runs only that: one `split` install,
  then the build check, with no WASM or V8 timing.

## What it proves

Every check writes one line, `PASS`, `FAIL`, `SKIP` or `INFO`, to
`integration-tests/k8s/.state/<name>/m1.txt`. Evidence goes to
`.state/<name>/evidence/`. The last column is what the second run (m1d-2,
2026-11-24) got.

| Check (result line) | What passes | m1d-2 |
|---|---|---|
| `kernel` | every worker machine runs Linux 6.12 or later | PASS (6.18) |
| `verify-single`, `verify-mixed1`, `verify-mixed2`, `verify-all-split`, `verify-final` | `aerolvm k8s verify` passes with all single, a mixed pool, all split, and at the end | PASS |
| `switch1`, `switch2`, `switch3` | each worker machine is switched: the old worker is decommissioned, a new one comes back in split | PASS (switch2 and switch3 needed the B1 workaround below; B1 is now fixed) |
| `s1-recreate`, `s2-recreate`, `s3-recreate` | a runc sandbox with `failover: recreate` moves off the old worker and answers | s2 and s3 PASS; s1 failed on a test bug, which is fixed |
| `shape-*` (7 checks) | the split agent: uid 65531, no capabilities, not privileged, no containerd, reaches the helper, no two-way mount, runs the signed helper | PASS |
| `image-user-6.12` | three images run as the same user in split as in single | PASS |
| `n1` | create time, split against single: the p50 gap and the paired median difference are both inside the budget (+3 ms cold, +1 ms warm) | Cold inside. Warm over the p50 budget (numbers below). The run graded PASS on the paired median alone; the check now tests the p50 gap too |
| `moves-split-split` | a gVisor sandbox moves from one split worker to another and keeps its memory | PASS |
| `switch1-gvisor-move`, `single-single-gvisor-move` | the same, between two single workers | not proven: test bugs (a placement label that never matches; a test sandbox from the warm pool, which moves by recreate only). Both are fixed |
| `cross-mode-refusal` | a gVisor move from single to split is refused before anything is saved, and the sandbox keeps running | PASS. The move call that showed the refusal was made by hand: the run's own call hit a test bug (H1), which is fixed |
| `s2`, `s2-helper-swap` | a version rollout swaps every agent in place, every sandbox keeps running, and the newer signed helper takes over | PASS |
| `ov-e2-reach`, `ov-e2-swap`, `ov-e2-helper-restart` | an rclone mount reaches the sandbox and keeps writing across the rollout and a helper restart | PASS |
| `helper-restart` | a killed helper is started again; its cgroup holds only the new helper and has `cgroup.kill` | PASS |
| `helper-otherkey`, `helper-older`, `helper-unsigned` | a helper signed by another key, an older one and an unsigned one are refused; the running helper stays | Other key and older: PASS. Unsigned: the agent's start refused the image before the supervisor saw it, and the running helper stayed. So the supervisor's own unsigned check did not run live (unit tests cover it). The run graded it FAIL because it read the supervisor's log; the test now reads the agent's |
| `f10` | memory pressure stops whole sandboxes only, never the worker's own processes | PASS, done by hand. The run's own fill was too small (64 MB); the test is fixed |
| `f8` | deleting a split worker pod with sandboxes running leaves nothing on the machine | PASS |

N1 in m1d-2 (time the worker reports for each create, 95% range from a
bootstrap):

The budget (plan §3.7) is on the p50: +3 ms cold, +1 ms warm.

- Cold: split p50 143.3 ms, single 152.0 ms. The p50 gap is -8.7 ms,
  inside the budget. The paired median difference is -0.15 ms (95% range
  -36.00 to +20.70).
- Warm: split p50 18.0 ms, single 16.7 ms. The p50 gap is 18.0 - 16.7 =
  +1.3 ms, **over** the +1 ms budget. The paired median difference is
  +0.80 ms (95% range +0.40 to +1.60). 50 of the 120 warm rounds were pool
  misses and were left out. A change that makes the split warm claim faster
  has since merged (#1437); a new run will show how much of the gap it
  closes.

N1 in m1d-3 (2026-11-26, N1 alone, on a commit with #1437):

- Warm: 150 of 150 rounds came from the pool on both sides. Split p50
  15.2 ms, single 18.4 ms. The p50 gap is -3.2 ms and the paired median
  difference -3.15 ms (95% range -3.60 to -2.80): inside the budget.
- Cold: split p50 164.3 ms, single 139.0 ms. The p50 gap is +25.3 ms,
  **over** the +3 ms budget; the paired median difference is +19.05 ms
  (95% range -9.60 to +37.75). The gap is in `toolbox_wait`, the time
  from the task's start until toolboxd in the sandbox reports ready.
- This run found that N1 measured the warm pool's learning too. A pool
  learns every image a create misses for and keeps warm slots for it. The
  first cold busybox create taught both pools busybox, so one side's
  "cold" creates came from the pool, and learned slots were refilled
  beside the timed creates. N1 now keeps cold creates off the pool (they
  never teach it), drops learned images within a minute (values.yaml),
  waits for steady pools before cold and warm (`.state/<name>/evidence/n1/pool.txt`),
  and reads each create's pool hit or miss from the worker's own
  Server-Timing. The cold result above came from a run with some learned
  slots still refilling; a run with this kit will tell how much of the
  cold gap that was.

What made split's cold creates look slower in m1d-3 (found on kind and in
the m1d-2 and m1d-3 logs, 2026-12-01):

- **Not the runtime container's CPU limit.** On kind, over 81 one-at-a-time
  cold creates a side at 0.1 CPU, neither runtime container ran out of CPU
  once (its `nr_throttled` did not move), while each sandbox's own group
  ran out in every 100 ms period of its boot. In m1d-3, the steps that run
  only in containerd and the root helper (`containerd_task`,
  `containerd_container`, `containerd_lease`, `containerd_split_prepare`)
  never took over 28 ms on either side. A pod short of CPU would have
  stalled those too.
- **Each sandbox's own CPU limit.** N1's cold creates asked for 0.1 CPU:
  10 ms in each 100 ms period. A gVisor boot uses about that much, so
  some boots run out and wait for the next period, about +100 ms. Only the
  steps the sandbox's own processes run (`containerd_start`,
  `toolbox_wait`) showed those waits. Creates that did not wait took the
  same time on both sides (m1d-3: p50 97.5 ms split, 98.5 ms single).
- **The machine decides how often a boot waits.** In both runs, the worker
  in us-east-1a waited on more boots, whichever mode it ran: m1d-2's single
  worker 63% (split, in 1b: 54%), m1d-3's split worker 65% (single, in 1b:
  48%). That fits m1d-2's cold gap of -8.7 ms and m1d-3's +25.3 ms.

So N1 now times cold creates at 1 CPU (`M1_N1_COLD_CPU`): 100 ms a
period, about ten times what a boot used on these machines. It picks a
single worker in the split worker's zone when there is one. And it keeps
evidence it does not grade:

- `evidence/n1/cpu.txt`: each runtime container's CPU limit counters
  before and after each phase. The `INFO n1-runtime-cpu` line says how
  many 100 ms periods each one ran out of CPU in.
- `evidence/n1/quota.txt`: after the phases, `M1_N1_QUOTA` (10) cold
  creates a side at the old 0.1 CPU, then as many at N1's cold size. Each
  line has the sandbox's own counters (read before its delete), its
  `toolbox_wait`, and the periods the runtime container ran out in
  meanwhile. The `INFO n1-quota` line sums them up per size and side.

Part B, first run (m1d-1-vm), budget +1 ms: the paired median differences
are WASM warm +0.05 ms, WASM busy mix +0.15 ms and V8 warm -0.10 ms, and
the p50 gaps +0.15, -0.50 and -0.10 ms. All three meet it.

Part B's build check (plan task T6). Its first VM run, t6-build-1-vm
(2026-12-08, Ubuntu 24.04, `m7i.xlarge`), passed all ten checks below in
5 minutes. On the VM,
`vm-build.py` prints facts, one `VMB` line per check. `vm-n1.sh` grades
them: `PASS`, `FAIL` (the VM answered, and the answer is wrong) or
`NOT-PROVEN` (no answer, or a control failed). The lines go to
`.state/<vm name>/m1.txt`. The VM's own lines and the grades go to
`.state/<vm name>/evidence/vm-build.txt`. Both have 12-digit numbers
masked, and so does every console line in `vm-report.txt`.

The steps that must fail (metadata, the node, a sandbox) first download
the public file in the same `RUN` step. A step with no network at all (no
route, no DNS, no `wget`) then says so, and the check is `NOT-PROVEN`,
never `PASS`.

| Check (result line) | What passes |
|---|---|
| `build-units` | `aerolvm-build-net.service` and `buildkit.service` are active |
| `build-user` | every `buildkitd` runs as the `aerolvm-build` user, none as root |
| `build-containerd-sock` | `aerolvm-build` cannot write or connect to `/run/containerd/containerd.sock` (a connect that fails any other way proves nothing); root can connect (the control) |
| `build-sandboxd-sock` | the main process of `sandboxd.service` (its `MainPID`) runs as the `sandboxd` user, and with the groups it runs with (read from `/proc`) it cannot write or connect to the socket either. So sandboxd cannot import a build by itself: the root helper does. Other processes of the same binary, such as the egress gateway and the WASM workers, run as their own users and are not this check's. No main process is `NOT-PROVEN` |
| `build-import` | `POST /v1/images/build` with `FROM alpine` and one `RUN` that writes a file; a sandbox from the built image reads the file back. With `build-sandboxd-sock`, this shows the import went through the root helper |
| `build-egress-metadata` | a build step that calls 169.254.169.254 fails; the VM itself reaches it (the control) |
| `build-egress-node` | a build step that calls a listener on the VM's own private address fails; the VM itself reaches it |
| `build-egress-sandbox` | a build step that calls a sandbox's toolbox port (2280) fails; the VM itself reaches it. Traffic between addresses on the sandboxes' bridge meets its own drop rule (`br_netfilter`), which the two checks above do not reach |
| `build-egress-public` | a build step downloads a public file (`dl-cdn.alpinelinux.org`) |
| `build-two-build` | #1398's probe: two builds at once. Build A listens with a secret. Build B scans its /24 for it while A listens, and reads nothing. Each step keeps its time window, and A its address, in its image, so the grade knows the two ran at the same time and that A was in the /24 B scanned |

## What it costs

| Part | Usual cost | Seen |
|---|---|---|
| A, the EKS cluster (about 3 h) | about $2 to $3.50 | $2.11 in m1d-2 by the running meter (2.20 cluster hours at $0.959 an hour); $2.61 with the kit's fixed allowance for ECR, S3 and logs |
| B, the VM (under 1.5 h) | well under $1 | about $0.07 in m1d-1-vm (0.35 h). That whole first day, with a cluster stopped early, cost $0.77 |
| B, build only (`M1_VM_BUILD_ONLY=1`, about 15 min) | $0.25 planned and worst (`cost.py --vm-only --vm-ttl-min 60`) | about $0.02 in t6-build-1-vm (about 6 min at $0.211 an hour) |

The cost guards:

- **A spend limit.** `up` prints the plan and the worst case (`cost.py`) and
  refuses when the worst case passes `M1_CEILING` ($8). After every step
  the run writes what it spent so far, and what the rest will cost, to
  `.state/<name>/cost.log`. When that passes `M1_COST_LIMIT` ($6.15), the
  run stops and tears itself down. `vm-n1.sh` does the same for the VM
  before it makes anything: its worst case (it runs until it powers itself
  off) must stay under `M1_VM_CEILING` ($2), and a machine type with no
  price in `cost.py` is refused unless `M1_PRICE_VM` gives one.
- **A local preflight.** Before `vm-n1.sh` uploads or launches anything, it
  tries every local tool the run uses: the commands, the mask (`perl`),
  `vm-build.py --dry`, the rendered user data (`bash -n`, nothing left to
  fill) and the grading on sample lines. A dry run does this for real too.
  One that fails stops the run (exit 2). Each try's output is in
  `.state/<vm name>/preflight/`.
- **A teardown on any stop.** A run started with `all` tears itself down
  whatever stops it: a step that fails, the spend limit, Ctrl-C or a kill.
  The teardown runs detached from the terminal (a session of its own), so a
  second Ctrl-C does not stop it half way. It tears down only a cluster this
  run made (or passed the account check for): a refused estimate never takes
  down an older cluster that used the same name. Before it starts, it
  refreshes the AWS credentials at the terminal (at most
  `CRED_REFRESH_SECONDS`, 120 s), so an MFA prompt comes where you can
  answer it. A prompt that still comes inside the teardown fails at once
  instead of stopping it. Its output goes to the terminal and to
  `.state/<name>/teardown.log`. It runs the copy of `m1-eks.sh` and
  `m1-lib.sh` made in `.state/<name>/` when the run started, so a branch
  switched in the checkout during the run does not change it; a closed
  terminal does not stop it either.
- **Teardown by name.** `down` removes the chart and its volumes, then runs
  `cluster.sh down <name>`, which works from the run's own Terraform state.
- **A timer in AWS.** `cluster.sh up --teardown` has AWS end the machines at
  the TTL (`M1_TTL_HOURS`, 5 h) and the cluster soon after, even if this
  computer is gone. The VM powers itself off after 170 minutes (60 with
  `M1_VM_BUILD_ONLY=1`; `M1_VM_TTL_MIN` sets it), and `vm-n1.sh` ends it on
  any exit.
- **A leak check.** `leak-check.sh` lists anything of the run still in AWS
  (cluster, machines, disks, network parts, load balancers, ECR, IAM, the
  timer). It only reads. `down` runs it at the end. It needs AWS CLI
  2.34.35 or newer, and refuses to run on an older one. It asks EC2 to
  include managed instances (EKS Auto Mode's machines), and older CLIs
  cannot. So `up` checks the CLI first, before it makes anything. `down`
  never checks it, so a teardown always runs.
- **One account, one cluster.** Every step after `up` talks only to the
  kubeconfig `cluster.sh` wrote for this run, only if it names this EKS
  cluster, and only with this account's credentials. A refused step changes
  nothing. A check that fails or is stopped part way lifts the cordons it
  placed (AerolVM's, and a switch's cordon of its machine) and leaves no
  process of its own running.

## How to run it

You need: AWS credentials for the test account, the artifact bucket
(`make itest-artifacts-init`), AWS CLI 2.34.35 or newer (for the leak
check), `kubectl`, Helm 3.8 or newer (`HELM=`),
`terraform`, `jq`, `go`, `git`, `python3` and bash 4 or newer for
`m1-eks.sh` (macOS: `brew install bash`). Run it from a checkout of the
commit under test. The images, the chart and `aerolvm k8s verify` are built
from that commit (`AEROL_BUILD_REF`, default `HEAD`), not from your working
tree. Use a new name for every run.

```bash
cd integration-tests/k8s/m1

# Free: the cost table, and every call printed without making anything.
./m1-eks.sh m1d-3 estimate
DRY_RUN=1 ./m1-eks.sh m1d-3 all
DRY_RUN=1 ./vm-n1.sh m1d-3-vm

# The run (after the owner says yes). Part B can run at the same time,
# in a second terminal.
HELM=<helm 3.8+> ./m1-eks.sh m1d-3 all      # tears down at the end
./vm-n1.sh m1d-3-vm                         # ends its VM at the end

# Part A alone: tell the cost check no VM runs.
M1_VM_HOURS=0 HELM=<helm 3.8+> ./m1-eks.sh m1d-3 all
```

Part B's build check alone (plan task T6), about 15 minutes and $0.25. It
needs only AWS credentials, the artifact bucket, `git`, `python3`, `perl`
and any bash (3.2 works):

```bash
cd integration-tests/k8s/m1
DRY_RUN=1 M1_VM_BUILD_ONLY=1 ./vm-n1.sh t6-build-1-vm   # free: estimate, preflight, every call
M1_VM_BUILD_ONLY=1 ./vm-n1.sh t6-build-1-vm             # the run (after the owner says yes)
./leak-check.sh t6-build-1                              # must find nothing left
```

It exits 0 when every build check passes, 7 when one fails, and 8 when
none fails but one is not proven.

Read the results:

```bash
cat ../.state/m1d-3/m1.txt               # one line per check
cat ../.state/m1d-3/cost.log             # spend after each step
cat ../.state/m1d-3-vm/vm-verdict.txt    # Part B: N1, then the build check
cat ../.state/m1d-3-vm/m1.txt            # Part B's build check, one line each
```

Each step can also run alone, for example `./m1-eks.sh m1d-3 s2 f8`. The
order and what each step does are at the top of `m1-eks.sh`. The cost check
counts only the steps on the command line. A run of named steps tears down
on a stop only with `M1_TEARDOWN_ON_EXIT=1`. N1 alone, as m1d-3 ran it
(use a new name each time; check it free first with `DRY_RUN=1`):

```bash
M1_VM_HOURS=0 M1_TTL_HOURS=3 M1_COST_LIMIT=3.50 M1_TEARDOWN_ON_EXIT=1 \
  M1_N1_COLD=80 M1_N1_WARM=150 M1_N1_PHASE_WAIT=2700 HELM=<helm 3.8+> \
  ./m1-eks.sh m1d-4 up setup build install kernel switch1 n1 down
```

N1's settings: `M1_N1_COLD` (cold pairs, 40), `M1_N1_WARM` (warm rounds
where both sides come from the pool, 120; at most twice that many rounds),
`M1_N1_BURST` (20), `M1_N1_POOL_DEPTH` (values.yaml's depth, 10),
`M1_N1_POOL_WAIT` (seconds to wait for steady pools, 300),
`M1_N1_COLD_CPU` (the CPUs of a timed cold create, 1), `M1_N1_QUOTA`
(probe creates a side at each size, 10; 0 skips the probe) and
`M1_N1_PHASE_WAIT` (seconds a phase may take, 1200). A phase still running
at `M1_N1_PHASE_WAIT` is stopped before the next one starts, and what it
timed by then is graded. Cold and warm each need at least half of the
pairs asked for (`M1_N1_COLD`, `M1_N1_WARM`); a phase with fewer, or with
none, is NO DATA and N1 fails.

## How to stop it and tear it down

- **Stop:** press Ctrl-C. A run started with `all` then tears itself down
  (`M1_KEEP=1` keeps it up); let that finish. A run of single steps does
  not tear down (unless `M1_TEARDOWN_ON_EXIT=1`); run `down`.
- **Tear down by name:** `./m1-eks.sh m1d-3 down`. If that fails, run
  `../cluster.sh down m1d-3` again. After the TTL, `../reap.sh` finds what
  is left by its tags (`DRY_RUN=1 ../reap.sh` first).
- **The VM:** Ctrl-C on `vm-n1.sh` ends it and then deletes its security
  group. If that machine is gone too, the VM powers itself off, and
  `make integration-reap` ends it after 3 hours; the leak check then lists
  the group.
- **Leak check:** `./leak-check.sh m1d-3 m1d-3-vm`. It must end with
  "nothing of m1d-3 or m1d-3-vm is left". The source copies in the artifact
  bucket are kept on purpose and not counted.

Keep `integration-tests/k8s/.state/<name>/` until `down` has finished: it
holds the Terraform state `down` needs.

## Known problems

Two product bugs the second run found, both now fixed on `main`. A run of
an older commit still meets them.

- **B1: a switch could stall past its deadline** (fixed by #1435). When a
  worker held a sandbox that counted as movable but could never move (a
  gVisor sandbox from the warm pool, or one in single when only split
  workers were left), its decommission did not end at the deadline.
  `switch3` meets this on purpose. On an older commit: delete the stuck
  test sandbox from that step.
- **B2: a sandbox on a removed worker could not be deleted** (fixed by
  #1436). After the workaround above, the operator could remove the node
  while the sandbox was still being deleted, and later deletes of it
  failed. It went away with the cluster.

One more the third run met, not fixed yet:

- **A worker can wait for a machine forever at install.** The operator
  puts two of the three workers in the first zone of `cluster.zones` (the
  order Terraform gives). EKS may start two worker machines in the other
  zone. Then the third worker pod stays Pending and `install` times out.
  m1d-3 got past it by hand: `helm upgrade --reuse-values --set
  'cluster.zones={<the zone with two worker machines>,<the other>}'`, then
  deleting the Pending worker's AerolNode; the operator made a new one in
  the right zone.

## Not in this drill

- Firecracker. The chart does not run it in a split pod yet.
- The bank preset (`values-bank-eks.yaml`) live. It renders in split with
  `helm template`; a live run needs the bank cell (`../eks-bank.sh`).
- A real S3 bucket for the mount. An in-cluster MinIO stands in.
- The release signing key. The drill signs with throwaway keys made and
  deleted inside the build pod.

## Files

| File | What |
|---|---|
| `m1-eks.sh` | Part A: every step, the dry run, the cost and account gates, results, teardown |
| `m1-lib.sh` | its helpers (the API through one port-forward, worker and helper reads, `aerolvm k8s verify`) |
| `values.yaml` | the chart values (cluster mode, 2 zones, gVisor moves on, containerd warm pool) |
| `build-job.yaml` | the in-cluster image build, with throwaway signing keys and the refused helper variants |
| `n1-bench.sh` | N1 inside the cluster: paired creates, timed from `Server-Timing` |
| `n1-stats.py` | the N1 verdict: p50, p90, p99, the p50 gap, and the paired median difference with its 95% range |
| `vm-n1.sh`, `vm-userdata.sh`, `vm-bench.py` | Part B on the VM |
| `vm-build.py` | Part B's build check on the VM (facts only; `vm-n1.sh` grades them) |
| `leak-check.sh` | lists what is left in AWS; read only |
| `cost.py` | the cost table and the running cost check |

It reuses `../cluster.sh` (and its Terraform), `../lib.sh` (`source_tree`),
`../minio-store.sh`, `../cell/node-setup.yaml` and `../reap.sh`.
