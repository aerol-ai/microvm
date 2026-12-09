# The M4 pod-mode run on EKS

This run proves, on real AWS machines, that AerolVM works in pod mode
(`install.mode: pod`): no privileged pod, and each sandbox its own pod on
a RuntimeClass. It runs pod mode in cluster mode on an EKS Auto Mode
cluster, with each sandbox on Auto Mode's `isolated-sandbox` RuntimeClass.
It also takes N1's numbers for pod mode. This is the live proof the plan
asks for (`plans/security-gaps-m1-m4.md` §6.5).

**It spends real AWS money. The owner must say yes before each run.**

The cluster: EKS 1.36 in us-east-1, Auto Mode, two zones, no node group.
Every machine comes from the run's own NodePool (`nodes.yaml`): m7i.xlarge,
m6i.xlarge or m5.xlarge, on-demand, at most 20 CPUs of them at once (five
machines). The chart runs three servers, two gateways and two or three
pod-mode workers (`values.yaml`).

## What it proves

Every check writes a line, `PASS`, `FAIL` or `NOT-PROVEN`, to
`integration-tests/k8s/.state/<name>/m4.txt`. Evidence goes to
`.state/<name>/evidence/`. `NOT-PROVEN` is a proof step that ran but could
not show what it is for on this cluster (below). It does not fail the
run. Nor does an `INFO` line: a note from the proof.

| Check (result line) | What passes |
|---|---|
| `verify-pod`, `verify-final` | `aerolvm k8s verify` passes after the install and at the end |
| `n1` | each phase (cold, warm pool, burst, exec) has at least half the creates or exec round trips asked for. The numbers go to `evidence/n1/stats.txt` (see below) |
| `room` | a `FAIL` only when there is no room. Before the proof, the run frees what N1 left: it deletes each sandbox the API still lists, through the API, and the bench pod. N1's parked warm-pool pods go by themselves, 3 minutes after N1's last create of their kind (`values.yaml`: `podMode.warmPool.idleTTL`). A delete that fails (any answer but 2xx or 404), a list that fails or is not a JSON list, or a bench pod that would not go is an `INFO` line, and the run goes on: the wait below reads the cluster as it is. Then it waits up to `M4_ROOM_WAIT` (600 s) for room for one of the proof's sandbox pods in every zone: a Ready machine there that takes one, or a new machine. The NodePool's CPU limit is shared, so it must hold a new machine for every zone with no machine that takes one (`room.py`; each try goes to `evidence/room.txt`). Out of time, the line starts `kit capacity, not AerolVM` and gives the NodePool's limit, each zone's machines and the pods on each. Then the proof does not run, and `proof` is a `SKIP` line |
| `proof` | no step of `podmode-cluster.sh` fails on this cluster: two or more workers Serving in two zones (waited for, up to 5 minutes), a gateway per worker, and no other worker's gateway answering a sandbox (below), failover behind the fence, a lost worker's sandboxes swept, drain, and a cut-off worker kept, with the fenced sandbox beside it ended by its lease. Each `FAIL` and each `NOT PROVEN` step gets a line of its own, and each `NOTE` (the other worker pods the cut-off worker's cut may reach) an `INFO` line, then one line with the counts of `PASS`, `FAIL`, `SKIP` and `NOT PROVEN`. A create that gives no sandbox is one `FAIL` with the HTTP status, curl's exit, the time and the answer (masked, cut); the steps that needed that sandbox are `SKIP` lines in `evidence/proof.txt`. A `SKIP` is only ever behind a `FAIL`: one with no `FAIL` before it is a `FAIL`. `evidence/proof.txt` is masked as it is written, line by line, so a stopped run keeps what it printed. A proof with no output after the mask, or with no `PASS` at all, is a `FAIL` |
| `leak-check`, `cost` | written only when they fail: `down` found something of the run still in AWS, could not check (the leak check did not run), or the spend passed `M4_COST_LIMIT`. Any one makes the run exit 6, after it is torn down |

N1 (`n1/bench.sh`, from a pod inside the cluster, with one worker open so
every create meets the same warm pool):

- `pm-cold`: creates that skip the warm pool (a create with a command),
  at 1 CPU and 512 MB (`M4_N1_COLD_CPU`, `M4_N1_MEMORY_MB`).
- `pm-warm`: creates that the warm pool should answer. A create the pool
  could not answer is counted as `pm-warm-miss`, apart from the hits.
- `pm-burst`: ten creates at once; the total time and the p50.
- `pm-exec`: exec round trips into one sandbox.
- The Kubernetes writes each create costs (pods and events in the sandbox
  namespace), per phase, split into AerolVM's own (each pod it makes, and
  each delete it asks for) and Kubernetes' (the scheduler, the kubelets and
  every event), with the events by reason.
- For each pod a phase makes, when it was made, scheduled and ready, and
  on which machine (`N1P` lines in `bench.log`), and each event off a
  pod's usual path, such as `FailedScheduling` or `Nominated` (`N1E`,
  masked: a `Failed` or `BackOff` event names the toolbox image, whose ECR
  address starts with the account ID). Each create's `N1T` line has when
  it was asked for and answered (`t0`, `t1`, Unix ms). A phase whose
  watch could not start (no resourceVersion) says its writes were not
  counted, never 0.

After `n1` and after `proof` the run keeps the NodeClaims with their
times, the nodes, and the sandbox namespace's events
(`evidence/n1/machines.txt`, `evidence/proof-machines.txt`). Auto Mode
removes an empty machine 5 minutes after its last pod, so the end of the
run no longer shows the machine a burst waited for.

`n1-stats.py` prints p50, p90 and p99 per phase. The plan's targets
(§6.4) are read against these numbers by hand; the run does not grade them.

It also prints where each phase's creates spent their time: the p50 and
the mean of every Server-Timing stage over the creates that worked
(`<phase> stages p50 ms (n=...)` and `<phase> stages mean ms`), read from
the header on each `N1T` line. The `n1` line in `m4.txt` carries the cold
creates' p50 and mean lines. In pod mode the driver's stages are `kubepod_*`, on the
worker's clock, and `kube_*`, from the pod's own timestamps: scheduling,
the pod sandbox, the init container, the sandbox container, Ready
(`internal/runtime/kubepod/create_stages.go` lists them). Kubernetes
writes those timestamps in whole seconds, so read the `kube_*` means, not
their p50s. Before anything is made, even in a dry run, the run tries
`n1-stats.py` on a sample of the bench's lines (`.state/<name>/n1-preflight.log`)
and refuses to start (exit 2) if it cannot read them.

Sandboxes on different workers must stay apart. Each worker has its own
egress gateway, and a sandbox may talk only to its own worker's gateway.
The proof checks that from the first sandbox it makes, and again from the
sandbox the failover made again on another worker. Every other worker's
gateway must not answer at all, on any of its ports: used as a proxy,
reached straight with no proxy, and DNS over TCP and over UDP. Each must
time out before a connection is made. Any answer is a `FAIL`: a refusal,
or a connection that is made and then says nothing. A check that could
not run in the sandbox (the API gave an error, or nothing at all) is
`NOT PROVEN`, never a `FAIL`. A timeout counts only
while the other worker runs a sandbox of its own, before and after the
check. The proof finds those by the labels that worker's gateway policy
selects, whatever the pods are named, and leaves out parked warm-pool
pods, which are not sandboxes. With none, the policy has nothing
to select, so the timeout proves nothing, and the line is `NOT PROVEN`,
not `PASS`. Each line also gives how many of the other worker's sandbox
pods share the checking pod's name up to its last "-". That is only
evidence of how a leak could happen on older pod names; it decides
nothing, so the check can pass once pod names are unique. At
each of these checks the proof also keeps the sandbox namespace's
PolicyEndpoints (EKS's record of which pods each network policy applies
to, and its rules), masked, in `evidence/policyendpoints.txt`. A cluster
without them keeps nothing there.

The run keeps EKS Auto Mode's network policy default, `DefaultAllow`
(`nodes.yaml`). It is what a cluster has unless someone changes it, and
AerolVM's own policies must keep sandboxes apart on it, with no
cluster-wide deny behind them. So the run tests the default on purpose.

## What it costs

From `cost.py` (on-demand prices for us-east-1, read on 2026-11-24 for
m7i.xlarge; check them before a run):

| | |
|---|---|
| Per hour | $1.367: EKS $0.10, plus 5 machines priced as m7i.xlarge ($0.2016) with Auto Mode's 12% fee and a public IPv4 address, plus 1030 GB of gp3 (200 GB per machine, 30 GB for the servers) |
| Planned (151 min) | $3.94; $4.80 if every step takes 1.25 times as long |
| Worst case | $6.65: nothing torn down by hand, so AWS's timer deletes the cluster at the 4 h TTL, plus half an hour to end, plus $0.50 for ECR, S3, Lambda and logs |
| Ceiling | $8: `up` refuses when the worst case passes it |

Both planned and worst case count five machines for the whole run, so the
real bill is lower. Run m4p-1205b, with the limit at 16 CPUs, cost $1.11.
Run m4p-1205c cost $1.31. Its proof took about 5.5 of the 25 minutes
planned for it. The proof's newer steps add at most about 12 minutes: 5
for two workers to be Serving, 6 for one more create (its 360 s limit)
and 1 for the lease check, so the plan and the costs above stand.
Run m4p-1205d cost $1.36. Its proof took 11.4 minutes, 5 of them a create
that waited for a machine. The longest proof so far took 13.8 minutes
(m4p-1205b). The wait for room before the proof adds at most 10 minutes,
so the 25 minutes planned still cover it.
Run m4p-1205e cost $1.26. Its proof took 12.4 minutes, its wait for room
included. The stronger gateway checks add about 1.5 minutes: each check
that should time out waits up to 8 s, and there are two more from the
first sandbox and four for each other worker after the failover. At
worst, a full 10-minute wait for room, the longest proof so far (13.8
minutes) and these checks come to about 25.3 minutes, just over the 25
planned. The 25 still holds: that needs every bound hit in one run
(m4p-1205e's wait for room took 4.5 minutes), the 1.25 times margin
above covers it (31 minutes), and the spend limit is checked against
the real time after each step, not the plan. So the plan and the costs
above stand.
Run m4p-1205f cost $1.35. Its proof took 7.3 minutes, its wait for room
included.

The cost guards:

- **A spend limit.** `up` prints the cost table and refuses when the worst
  case passes `M4_CEILING` ($8). A machine type with no price in `cost.py`
  is refused too, unless `M4_PRICE_<TYPE>` gives one. After every step the
  run writes what it spent so far, and what the rest will cost, to
  `.state/<name>/cost.log`. When that passes `M4_COST_LIMIT` ($5.50), the
  run stops and tears itself down.
- **A cap on machines.** The NodePool allows at most `M4_MAX_CPU` (20) CPUs
  of machines at once, whatever the pods ask for. That is five 4-CPU
  machines, and the proof alone fits in them: in run m4p-1205d, once what
  N1 left was gone, a fifth machine came in us-east-1a and every later
  step passed. What N1 leaves is freed before the proof, which waits for
  room first (`room` above), so the limit stays at 20.
- **A teardown on any stop.** A run started with `all` tears itself down
  whatever stops it: a step that fails, the spend limit, Ctrl-C or a kill.
  It works as the M1 kit's does (`../m1/README.md`): detached from the
  terminal, from a copy of the kit made when the run started, and only for
  a cluster this run made.
- **Teardown by name.** `down` removes the chart and its volumes, and the
  worker and sandbox namespaces (the chart keeps the worker namespace, and
  its pods carry `karpenter.sh/do-not-disrupt`, which would hold their
  machines). Then it runs `cluster.sh down <name>`. With `--auto-mode`,
  that first deletes the NodePool and NodeClass, so EKS ends their
  machines, then destroys the run's Terraform state. The NodePool's
  `terminationGracePeriod` (10 minutes) bounds how long a machine waits
  for its pods. If the destroy fails because an instance profile still
  holds the node role, the retry removes that profile.
- **A timer in AWS.** `cluster.sh up --teardown` has AWS delete the cluster
  at the TTL (`M4_TTL_HOURS`, 4 h), even if this computer is gone. Deleting
  an Auto Mode cluster ends its machines.
- **Tags and the reaper.** The cluster, the machines (`nodes.yaml`) and the
  volumes (the gp3 class) carry `aerol:purpose`, `aerol:run` and
  `aerol:ttl`. `../reap.sh` removes what is left after the TTL.
- **A leak check.** `../m1/leak-check.sh` lists anything of the run still
  in AWS: Auto Mode's machines, network interfaces, load balancers and
  security groups (by EKS's `eks:eks-cluster-name` tag), and instance
  profiles that hold the run's roles, included. It only reads. `down` runs
  it at the end, and anything it finds fails the run.
  Auto Mode's machines are EC2 *managed instances*. EC2 can hide them, and
  their disks and network interfaces, from a list that filters by tag. So
  the check asks EC2 to include them (`--include-managed-resources`). It
  also checks each machine, volume and network interface the run saw by
  its ID. EC2 always answers a question by ID. After every step, and twice
  in `down`, the run writes those IDs to `.state/<name>/aws-ids.txt`. They
  come from the nodes, the NodeClaims, the PersistentVolumes and each
  machine's own disks and interfaces. A machine that is not terminated
  fails the check. So does a volume or interface that EC2 still knows.
- **Owner-only files.** The state folder (`.state/<name>/`) is `0700`: it
  holds the kubeconfig, the admin token and the Terraform state.
  `build-job.yaml` is `0600`: its source link is presigned with a session
  token.
- **One account, one cluster.** Every step after `up` talks only to the
  kubeconfig `cluster.sh` wrote for this run, only if it names this EKS
  cluster, and only with this account's credentials.

## How to run it

You need: AWS credentials for the test account, the artifact bucket
(`make itest-artifacts-init`), AWS CLI 2.34.35 or newer, `kubectl`, Helm 3.8
or newer (`HELM=`), `terraform`, `jq`, `go`, `git`, `python3`, `dig`, `nc`
and bash 4 or newer (macOS: `brew install bash`). Older AWS CLIs cannot ask
EC2 for managed instances, so the leak check could not see Auto Mode's
machines. `up` refuses to start on one. Run it from a checkout of the
commit under test. The images, the chart and `aerolvm k8s verify` are built from that
commit (`AEROL_BUILD_REF`, default `HEAD`), not from your working tree.
Use a new name for every run.

```bash
cd integration-tests/k8s/m4

# Free: the cost table, and every call printed without making anything.
./m4-eks.sh m4p-1 estimate
DRY_RUN=1 ./m4-eks.sh m4p-1 all

# The run (after the owner says yes). It tears down at the end.
HELM=<helm 3.8+> ./m4-eks.sh m4p-1 all

# If a run was kept (M4_KEEP=1) or a teardown did not finish:
./m4-eks.sh m4p-1 down
```

Exit codes:

| Code | What |
|---|---|
| 0 | no `FAIL` line from this run |
| 2 | refused before anything ran: a bad setting, the gate, an AWS CLI too old for the leak check |
| 3 | the estimate passed `M4_CEILING` |
| 5 | stopped part way (the cost limit), then torn down |
| 6 | `down` found something of the run still in AWS, could not check, or the spend passed the limit |
| 7 | every step ran (for `all`, the run is down), and a check wrote a `FAIL` line |
| 129, 130, 143 | a hangup, Ctrl-C or TERM |

A run with both 6 and 7 exits 6. Only the lines this run wrote count:
`m4.txt` keeps the lines of earlier runs of the name. Exit 7 never tears
the run down by itself. `m1-eks.sh` uses the same codes.

Settings (each is checked before anything runs):

| Setting | Default | What |
|---|---|---|
| `M4_CEILING` | 8 | the worst case `up` allows, in USD |
| `M4_COST_LIMIT` | 5.5 | the projected spend that stops the run |
| `M4_TTL_HOURS` | 4 | when AWS's timer deletes the cluster |
| `M4_RUNTIME_CLASS` | `isolated-sandbox` | the RuntimeClass every sandbox runs on |
| `M4_TYPES` | `m7i.xlarge,m6i.xlarge,m5.xlarge` | the NodePool's machine types |
| `M4_MAX_CPU` | 20 | the NodePool's CPU limit |
| `M4_DISK_GIB` | 200 | each machine's disk. Every sandbox pod and every parked warm-pool pod asks for its whole disk (10 GiB by default), so at 60 GiB about 5 fit on a machine and a burst waited for a new machine with CPU to spare (run m4p-1205f). At 200 the CPU fills first. `cost.py` prices the disk given |
| `M4_N1_COLD`, `M4_N1_WARM`, `M4_N1_BURST`, `M4_N1_EXEC` | 30, 30, 10, 20 | N1's counts |
| `M4_ROOM_WAIT` | 600 | how long the run waits for room for the proof's sandboxes, in seconds |
| `M4_KEEP` | 0 | 1 keeps the cluster when the run stops |

## Not proven yet

The kit has run end to end five times, and each time the leak check
found nothing left.

- m4p-1205b, on 2026-12-05, from main `f7a102abf`, cost $1.11. It showed
  these parts work on EKS Auto Mode: the Auto Mode Terraform and the run's
  tags on its machines and volumes, machines for the `isolated-sandbox`
  RuntimeClass from the run's own NodePool (m6i.xlarge), BuildKit on an
  Auto Mode machine, 512 MB sandboxes, `aerolvm k8s verify`, N1, and in
  the proof a gateway per worker (in us-east-1a), failover behind the
  fence (the new pod only once the old one was gone), a lost worker's
  sandboxes swept, and drain.
- m4p-1205c, the same day, from main `e73788370`, cost $1.31. The proof
  gave 27 PASS, 1 FAIL, 1 SKIP and 1 NOT PROVEN. The ClusterNetworkPolicy
  cut worked: the cut-off worker was seen Joining 4 s after the cut, and
  its sandbox pod was kept 90 s on. Failover (the new pod 19 s after the
  worker went) and drain (37 s) passed again.
- m4p-1205d, on 2026-12-06, from main `4a0232327`, cost $1.36. The proof
  gave 34 PASS, 1 FAIL and 1 SKIP. Both lease checks passed: the
  failover's fenced pod ended by its lease 17 s after its worker went, and
  the cut-off worker's within 45 s of the cut. A sandbox in us-east-1b
  passed. The FAIL was the kit's capacity, not AerolVM (below).
- m4p-1205e, on 2026-12-06, from main `5da41cb93`, cost $1.26. The proof
  gave 37 PASS and 2 FAIL. The wait for room worked: both zone creates
  passed. Failover (its lease ended the old pod 17 s after the worker
  went; the new pod 25 s after), drain (37 s) and the cut-off worker's
  lease passed. The 2 FAILs were real (below).
- m4p-1205f, on 2026-12-06, from main `2efae4350`, cost $1.35. The first
  fully green run: no FAIL, 38 PASS, 0 SKIP and 8 NOT PROVEN. It had
  AerolVM's fix for the reach between workers (#1634). Every one of the
  8 gateway checks timed out, from the first sandbox and after the
  failover: the other worker's gateway did not answer at all. Failover
  (the old pod ended by its lease 16 s after the worker went; the new
  pod 24 s after), drain (35 s) and the cut-off worker's lease passed.
  The 8 NOT PROVEN lines were the kit's own bug: each read of the other
  worker's sandboxes failed (below), so the check could not count them.
  The evidence file (`evidence/policyendpoints.txt`) shows the other
  worker ran a sandbox at both checks, so the 8 timeouts did prove the
  fix; the next run should show them as PASS.

What is still open, and what the kit now does about it:

- **The read of the other worker's sandboxes (m4p-1205f).** Fixed. In
  the proof's script, the check kept its own text in a variable with
  the same name as the one that holds the kubectl context. Bash looks a
  name up through the calling functions, so each kubectl call inside the
  check saw the check's empty variable, not the context, and the
  script's safety option for unset names stopped the call. The tests had
  replaced kubectl's helper with a stand-in, so they never saw it. The
  variable has a name of its own now, a test runs the real helper
  against a stand-in kubectl from the real call sites, and another test
  stops any local variable from taking the helper's names again. An
  error kept in a result line now drops a leading file path first, so a
  cut no longer leaves only the path.
- **Sandboxes on different workers stay apart.** The 2 FAILs of
  m4p-1205e. A sandbox on one worker reached another worker's gateway:
  that gateway's proxy answered it (with a refusal, 403), and its DNS
  port took a TCP connection. Both should have timed out. It was an
  AerolVM bug in how its per-worker network policies work on EKS. Its
  fix (#1634) was in m4p-1205f, where every check timed out. The gateway still refused the
  sandbox, but the network should never have let it get there. Earlier
  runs passed this check only by luck: in m4p-1205b and m4p-1205d the
  other worker had no sandbox running when it ran, so its policy had
  nothing to select. The check is now harder to pass by luck, as
  hardening (see "What it proves" above): it says `NOT PROVEN` when the
  other worker runs no sandbox; it tries every gateway port, also
  straight with no proxy and DNS over UDP; it runs again after the
  failover; and it keeps the PolicyEndpoints as evidence. It does not run
  from a sandbox the warm pool gave: that would need the pool taught on
  two workers, with parked pods holding the machine room the wait for
  room frees on purpose, and a refill wait, so it is not cheap.
- **What else a cut reaches.** EKS's network policy agent can apply a
  policy to every worker pod whose name matches the cut worker's up to
  the last "-", on any node, not only to the pod it selects. The cut-off
  step used to look only at pods on the cut worker's node. Now it names
  every such worker pod Serving before the cut (a `NOTE` line), reads
  their states while the cut is on, and says whether the cut reached the
  one worker alone: a `PASS` when all of them stayed Serving, or
  `NOT PROVEN` when one was seen not serving. The checks on the cut
  worker stand either way, but then they did not test one cut-off worker
  next to serving ones. On EKS the workers of one pool share a name up
  to the last "-" (`aerolvm-general-...`), so the cut most likely reaches
  every worker in the pool, and this `NOT PROVEN` may show in every run.
  That is expected, not a regression. In m4p-1205f it was a `PASS`, but
  from one read only: with a fenced sandbox on the cut worker, its lease
  check waits out the 90 s, so the other workers were read once, about
  20 s after the cut, when the cut worker itself had only just looked
  cut. Now they are read during that lease check too, and once more
  after the 90 s, and a `PASS` needs a read 60 s or more after the cut
  (about twice the slowest a cut has taken to show on the cut worker
  itself); else it is `NOT PROVEN`.

- **Two workers Serving when the proof starts.** The FAIL of m4p-1205c.
  Both workers were Serving at the install. The proof read them once,
  right after N1, and only aerolvm-general-f72im, in us-east-1a, was
  Serving. The other, aerolvm-general-kert6 in us-east-1b, was Serving
  again by the cut-off step. The run kept nothing of its state at that
  read, so why it was not Serving is not known, and the check that a
  sandbox reaches no other worker's gateway was a SKIP. The proof now waits
  for two Serving workers in two zones, up to 5 minutes, reading every
  5 s, each kubectl call bounded at 10 s. Either way it prints every
  worker: its zone, state and reason, how long ago its status was
  written (the status has no time for the state itself), its true
  conditions, and its pod's phase, ready containers, restarts, waiting
  reasons and machine.
- **A cut-off worker is kept.** No longer open: proven in m4p-1205c. It
  was NOT PROVEN on EKS in m4p-1205b. After a
  deny-all NetworkPolicy the worker stayed Serving for 196 s, then 90 s
  more, for two reasons. EKS's network policy agent keeps an open flow's
  verdict until the pod's policy state changes. The chart's worker-ingress
  policy had already set the worker's NetworkPolicy state, which is one
  value for both directions, so the deny-all did not change it, and the
  worker's gossip, open before the policy, went on. And the worker-ingress
  policy still lets the servers, gateways and other workers reach a
  worker: NetworkPolicies add up. The proof now cuts the worker off with
  EKS's ClusterNetworkPolicy instead: a Deny rule each way in the Admin
  tier, on the worker's pod alone. An Admin Deny comes before any
  NetworkPolicy and cannot be overridden. It is also the pod's first
  cluster-tier rule, which changes its policy state, so the agent checks
  each open flow again at its next packet in the direction that opened
  it, and the Deny ends it. Gossip sends both ways, so that takes about
  one round trip. Nothing on EKS's machines changes, and it costs
  nothing. In m4p-1205c it worked. A worker still Serving
  after it is a FAIL, which also says what EKS's controller made of
  the policy (its ClusterPolicyEndpoints). On a cluster without
  ClusterNetworkPolicy the proof falls back to the NetworkPolicy and says
  NOT PROVEN, as before; a failed read of whether the cluster has it is a
  FAIL. The cut is lifted at the step's end and on exit, and read back. A
  policy being deleted is waited for, up to about 60 s: EKS's controller
  keeps a finalizer on a ClusterNetworkPolicy until it has taken the
  rules away. A policy still there after that, or not being deleted at
  all, is a FAIL, as the worker would read as lost to the final check.
- **The fenced pod ends by its own lease.** In m4p-1205b one failed
  `kubectl get` was read as "the pod is gone", while the pod was still
  Running. So the run did not see how the pod ended. The step now counts
  only NotFound as gone, and says whether the lease ended the pod or a
  delete came first (then NOT PROVEN, with who asked for the delete). In
  m4p-1205c it was NOT PROVEN: the failover deletes the worker's pod, and
  the operator then removed the old sandbox pod 4 s later, as it should
  for a worker gone for good, before its lease could end it. After a
  delete that will most often be so. The fence held both times: the new
  pod was made only after the old one was gone. So the proof now checks
  the lease on the cut-off worker, whose pods the operator keeps. Beside
  the unfenced sandbox there is a fenced one (failover.policy=recreate,
  a 15 s lease). Its pod must end by its lease (exit 75, with toolboxd's
  "aerolvm:" message) within the lease and 30 s of the time the worker
  is seen cut off. A cut can start to work some time after it is made,
  and it works at the latest by then; the line gives both times. Who
  asked for a delete is read each time one is seen. If a worker taking
  the sandbox over asked to delete the pod while it still ran, or
  stopped it before any lease end, that is a FAIL, even if its lease
  ended it after that: the leader hands a sandbox on only after its
  lease has run out. A lease end after anyone else's delete is a PASS
  that names who asked. A delete by anyone else, with no lease end, is
  NOT PROVEN, with who asked. If the sandbox is made again within 90 s
  of the worker being seen cut off (a deadline on the clock; each
  kubectl read bounded at 10 s), it must be on another worker, never
  beside its old pod. The failover's own lease check reads the pod's end
  with the same function, but there a takeover's delete is NOT PROVEN (or
  a PASS if the lease ended the pod), never a FAIL: once the worker's pod
  is deleted, the operator deletes the node, and the cluster moves its
  sandboxes at once, with no grace to wait out. So the operator's sweep
  and the new owner race to delete the old pod while its lease still
  runs, and nothing is broken.
- **A sandbox in each zone.** In m4p-1205d the create in us-east-1b
  passed, and the one in us-east-1a got no pod in 300 s. The NodePool was
  at its 20-CPU limit (Auto Mode: "all available instance types exceed
  limits"), and us-east-1a had no machine for `isolated-sandbox` pods.
  In us-east-1b, N1's parked warm-pool pods held two machines: they were
  kept for 15 minutes after their last use, and each carries
  `karpenter.sh/do-not-disrupt`, so Auto Mode could not remove them. Once
  they were gone, a machine came in us-east-1a, and the later steps there
  passed. So it read as AerolVM's FAIL, but it was the kit's. The kit now
  frees what N1 left before the proof, keeps parked pods 3 minutes, not
  15, and waits for room in every zone (`room` above). If there is still
  no room, the FAIL says so, and the proof does not run. The wait is for
  room for one sandbox in each zone, the proof's first create there. The
  proof keeps its sandboxes until it ends, and Auto Mode makes machines
  for the later ones; in m4p-1205d they fit under the limit once N1's
  pods were gone.
  Not tried in m4p-1205c: with one
  worker Serving, the gateway step made a sandbox in us-east-1a only. The
  wait for two Serving workers (above) gave it its second worker in
  m4p-1205d. In m4p-1205b the create in us-east-1b gave no
  answer before curl gave up at 240 s. The likely cause: no room for its
  pod. The NodePool was at its 16-CPU limit (four 4-CPU machines, one of
  them made for N1's burst and still up), and the only us-east-1b machine
  was full. A new us-east-1b machine came about 8 minutes into the proof.
  The evidence has no events or NodeClaims from that time to prove it. A
  create now waits 360 s, past the worker's 5 minute start timeout, so the
  worker's own answer (what the pod waited for) is kept. A create that
  fails also keeps the HTTP status, the pods not running, the latest
  events and the NodeClaims. The limit is now 20 CPUs. That was not
  enough while N1's parked pods held their machines (m4p-1205d, above).
- **What the burst waited for.** In m4p-1205b's burst, 6 of 10 creates
  took 39 to 46 s, all of it in the worker's wait for its pod. In
  m4p-1205d the run kept the pod and machine times. Five creates took
  about 45 s: Auto Mode made a new machine for them. One got no answer
  before the bench gave up at 300 s. Its pod waited 4 minutes 17 s to be
  scheduled: the NodePool was at its limit, while verify's parked pods
  held a machine in us-east-1a. That machine went at 02:00:51, 20 minutes
  after verify's create (15 minutes of idle time, then Auto Mode's 5
  minutes for an empty machine), and a new one came for the pod. With
  parked pods kept 3 minutes, that machine would have gone before the
  burst. The burst gets no wait for room before it, on purpose: it is
  there to time creates that wait for a new machine. A check for room for
  one pod says nothing about room for ten. And one slow create does not
  fail N1: it shows as `failed=1` in the burst's numbers.
- **The leak check finding a real leak.** It ran against AWS in m4p-1205b
  and m4p-1205c and found nothing. That it names something left is shown only against a
  fake `aws`.
- **The smallest sandbox on `isolated-sandbox`.** 512 MB worked. Smaller
  sizes were not tried.
