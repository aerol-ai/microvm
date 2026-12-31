# AerolVM on Kubernetes: security evidence pack

This pack is for a bank's security and platform teams. It says what AerolVM
runs on your cluster, what rights each part has and why, what it can and
cannot reach, and how you check all of it yourself. It ships inside the Helm
chart, so the pack you read always matches the chart you install.

Everything here describes **cluster mode** (`mode: cluster`), the layout for
a bank. Single mode (one pod, for laptops and small installs) is noted where
it differs.

Each promise below that a machine can check is checked by one command,
`aerolvm k8s verify`. It exits 1 on any miss. The list of what it checks is
in [What `aerolvm k8s verify` checks](#what-aerolvm-k8s-verify-checks), and a
test in the AerolVM repository fails if that list and the command ever
differ.

## 1. What runs where

| Namespace | Pod Security level | Pods |
|---|---|---|
| Your release namespace (for example `aerolvm-system`) | `restricted`, which you set | The operator (2), servers (3 or 5, one per zone), gateways (at least one per zone); during a `helm upgrade` only, one CRD upgrade Job |
| The worker namespace (`aerolvm-workers`, made by the chart) | `privileged`, set by the chart | One worker pod per worker machine |

- **Servers** keep the list of sandboxes and where each runs. They agree using
  Raft. Each has its own disk in its own zone.
- **Gateways** take every request (the API, sandbox links, SSH) and pass it to
  the worker that runs the sandbox.
- **Workers** run the sandboxes. One worker pod fills one machine.
- **The operator** makes and watches all of the above. It is the only
  long-running part with rights on the Kubernetes API.
- **The CRD upgrade Job** runs before each `helm upgrade` and updates
  AerolVM's two CRDs, which Helm installs only once. It is removed when it
  is done.

Worker machines should be a node pool of their own, with a taint that only
worker pods tolerate. Then the privileged pods run on machines that run
nothing else.

## 2. Each pod's rights

### Pods with no special rights

| Pod | Runs as | Rights | Kubernetes API |
|---|---|---|---|
| Server | user 65532, not root | No capabilities, no privilege escalation, read-only root disk, `RuntimeDefault` seccomp | None: no service account token for the API is mounted. Its `setup` container alone gets a 10-minute token for the operator's audience, which the API refuses (section 3) |
| Gateway | user 65532, not root | Same as a server. With the edge on, its Caddy container is also user 65532 with no capabilities; port 443 opens through the namespaced `ip_unprivileged_port_start` sysctl, which `restricted` allows | None. In a remote cell (`cluster.orchestrator.remote`), its `agent` container alone gets a token that may only get and update one Secret by name, `<cluster>-gateway-signer`, where the gateways keep the keys that sign sandbox tokens, and one ConfigMap by name, `<cluster>-gateway-root`, in its own and the workers' namespace, where they publish the root that signs those keys (`templates/gateway-signer.yaml`). Workers never get it; they mount the root read-only |
| Operator | user 65532, not root | No capabilities, no privilege escalation, read-only root disk, `RuntimeDefault` seccomp | See below |
| CRD upgrade Job (during a `helm upgrade` only) | user 65532, not root | Same as the operator | Get and update two CustomResourceDefinitions, by name: `aerolclusters.aerolvm.io` and `aerolnodes.aerolvm.io`. Nothing else, and it cannot create one. Its ClusterRole, binding and service account are Helm hooks, deleted when it succeeds (`templates/crd-upgrade.yaml`). Off with `cluster.operator.upgradeCRDs: false` |

The operator's Kubernetes rights, all named in the chart's
`templates/operator.yaml`:

- **In its own namespace:** pods, Secrets, Services and volume claims (to
  make and replace AerolVM's pods, mark which pod got a join token, and keep
  each server's disk); Events; leader election leases; its own
  `AerolCluster` and `AerolNode` objects. ConfigMaps: read and create, and
  update only its own, by name (`<cluster>-ca-pins`, `<cluster>-orchestrator`,
  `<cluster>-edge-report`, `<cluster>-cell-limits`, and in pod mode
  `<cluster>-worker-ca`).
- **In the worker namespace, only what it makes there:** worker pods (no
  update), their Secrets, the workers' Service (create and update), the data
  ring rewrap Job, and read-only access to its `AerolCluster` and
  `AerolNode` objects. ConfigMaps: read and create, and update only its
  copies, by name (`<cluster>-create-policy`, `<cluster>-egress-floor`,
  `<cluster>-ca-pins`).
- **Across the cluster:** read Nodes; list ServiceCIDRs; read Karpenter
  NodeClaims, and delete one to give back a machine it has emptied; create
  TokenReviews, to check which pod, on which machine, asks for a join token.
- **In `default`:** read the `kubernetes` Service and its EndpointSlice, by
  name, to keep sandboxes away from the API server.
- **In enterprise mode only:** open a port-forward to a pod in its own
  namespace (`pods/portforward`), to make its own admin API token on a
  server: there a server takes the admin token only from inside its pod.
- **In external-CA mode only:** cert-manager `Certificate` objects in its two
  namespaces, one per node pod (section 3); on a control-only cell or with
  a sub-CA issuer, what the sub-CA renewal needs in its own namespace.
- **Not:** `pods/exec`, any other namespace, cluster roles, or anything else
  in cert-manager.

The operator can make pods in the worker namespace, where privileged pods are
allowed. That is its job, and it is why its rights stop at those two
namespaces.

So its service account token is worth admin of both namespaces. An account
that may create pods in a namespace can run a pod there as any account of
that namespace, and in the worker namespace that pod can be privileged,
which is root on its machine. Guard the token like a cluster-admin
credential: give no one else the right to read Secrets, create pods, exec
into pods or make service account tokens in the release namespace.
`aerolvm k8s verify` lists the account's rights, binding by binding (the
row "the operator's Kubernetes rights, listed"). The chart limits what it
can by name (ConfigMap updates) and keeps the worker namespace's Role to
what the operator makes there (#2463). Neither closes the pod path above.

### The worker pod: the one exception

| Container | Runs as | Rights | Why |
|---|---|---|---|
| `preflight` (runs first) | user 65532 | None; read-only root disk | Checks the machine: cgroup v2, kernel 5.10 or later, `br_netfilter` |
| `setup` (runs second) | root | None: not privileged, all capabilities dropped, read-only root disk; mounts only the node's settings and state folders, and its token for the operator | Gets the node's one-time join token from the operator and writes the node's cluster files with it |
| `runtime` | root | **privileged** | Runs AerolVM's own containerd and gVisor, which build sandboxes |
| `agent` | root; in `split`, user 65531 | **privileged**; in `split`, none ([below](#privilege-mode-split-an-agent-with-no-rights)) | Runs `sandboxd`, which reads every API request. In `single` it also makes each sandbox's network and cgroup |
| `egress` | starts as root, drops to user 65532 | `NET_ADMIN` and `NET_BIND_SERVICE` only (it gets `SETUID`, `SETGID` and `SETPCAP` just to hand itself over); read-only root disk | The hostname-filtering egress gateway for sandboxes |
| `edge` (with the edge on) | user 65532 | None; read-only root disk | Caddy, for HTTPS sandbox links |

What the worker pod does **not** have: host network, host PID, host IPC, any
folder from the machine (`hostPath`), the machine's containerd socket, a
service account token the Kubernetes API accepts, or any Kubernetes API
right. It copies nothing onto
the machine. A bad firewall rule breaks that worker's sandboxes, not the
machine's networking.

**Why privileged.** Projects that run one Kubernetes pod per sandbox need no
privileged pod, because the kubelet and the machine's containerd (which run
as root) do the root work. AerolVM does that work itself, inside its pod, so
that a sandbox starts in milliseconds without a Kubernetes API call:

| Work done for every sandbox | Needs |
|---|---|
| Run containerd and mount each sandbox's filesystem | `CAP_SYS_ADMIN` |
| A network namespace per sandbox, its link, firewall rules and address translation | `CAP_NET_ADMIN` |
| Each sandbox's CPU and memory box inside the pod's cgroup | A writable `/sys/fs/cgroup` (normal pods get it read-only) |
| Network namespaces shared between `agent` and `runtime` | Two-way mount propagation, which Kubernetes allows only in privileged containers |
| External storage through FUSE (off by default: `worker.externalStorage.enabled`, off in `values-bank-eks.yaml`) | `/dev/fuse` and `CAP_SYS_ADMIN`, and two-way mount propagation of the pod's own `mounts` folder (an `emptyDir`), so a mount the `agent` makes reaches the `runtime` that builds the sandbox. The helpers run in the pod's cgroup, and every mount is removed when the pod ends. It also needs one process namespace for the pod (`shareProcessNamespace`), so the helpers outlive an `agent` restart; that lets every container, the internet-facing `edge` among them, read every process's command line (not its memory or environment, which stay root's), so it stays off unless turned on. Off, `sandboxd` refuses every mount (`501 mounts_unavailable`), never writing to the worker's disk instead; mount credentials go to files, and options that carry one are refused |

We measured the alternatives on Amazon Linux 2023 and Bottlerocket:

- **A named list of rights instead of `privileged: true`** works for a
  one-container worker, with 14 capabilities and seccomp and AppArmor off.
  It is still close to root. It does not work for the two-container worker,
  because of the two-way mount above.
- **A Kubernetes user namespace** (`hostUsers: false`) fails: the worker can
  no longer give each sandbox its own CPU and memory limit.

So `privileged: true` stays, limited to these two containers, in this one
namespace, on machines that run nothing else. With `privilegeMode: split`,
only `runtime` is privileged (below).

**Inside the privileged pod, every sandbox is fenced again.** Each sandbox
runs under gVisor by default (a second kernel between its code and the
machine; the bank preset allows nothing else). Every container sandbox also
gets containerd's own envelope: the default seccomp profile, a trimmed set
of capabilities, masked and read-only kernel paths, and no new privileges.
The chart never turns on `SB_CONTAINER_PRIVILEGED`, which would remove that
envelope.

### Privilege mode split: an `agent` with no rights

`privilegeMode: split` (from 0.7.9 the default for a new install, through
`auto`; an install made before keeps `single`) takes the rights away from the
container that reads every API request. The root work moves to a small root
helper, `aerolvm-rootd`, in the `runtime` container, which is privileged in
both modes. The `agent` asks it over one Unix socket. The helper lets in only
the agent's uid, and checks every request against fixed rules before it acts.
That includes containerd writes: the `agent` reaches containerd only through
the helper.

| Container | `single` | `split` |
|---|---|---|
| `agent` | root, **privileged**; mounts containerd's root and socket, `/run/netns` two-way | user 65531; no capabilities; no privilege escalation; read-only root disk; `RuntimeDefault` seccomp; no containerd root or socket; no `/run/netns` |
| `runtime` | root, privileged | root, privileged; also runs the root helper, only from a copy whose signature a release key built into the `aerolvm-runtime` image checks |
| Pod | two-way mounts; one process namespace with external storage, WASM, V8 or Firecracker | no shared process namespace; no two-way mount, except, with V8 isolates on, the jails' folder from `runtime` (below); with WASM on, the `agent` is in the WASM workers' group (61000) |
| Folders from the machine | none | `/sys/fs/cgroup`, read only, in `agent` alone: it reads its sandboxes' memory and CPU there, and cannot write a cgroup file |
| External storage | off by default | on by default: the helper runs the mount tools as their own user, in the `runtime` container |
| Folders root writes | n/a | none the `agent` can write: see below |
| `split-folders` (first) | absent | root with `CAP_CHOWN` only; sets five folders' owners (six with V8 isolates), then exits |
| `workerd` (first, V8 isolates only) | absent | root with no capability; copies `workerd` from the `aerolvm` image into a volume of its own, then exits |
| `spill-root` (first, WASM only) | absent | user 65531, the agent's, with no capability; makes the WASM workers' audit spill root the agent's alone (0700), or stops the pod if it is a link or not the agent's alone, then exits |

**Folders shared with the `agent` in split.** No root process writes in a
folder the `agent` can write. Three containers start as root: `runtime`,
`egress` (until it drops to user 65532) and `split-folders`; with V8
isolates on, a fourth, `workerd`. A test in the
AerolVM repository renders the pod and fails if any of them writes a
volume the `agent` writes, other than the two named below, or if another
container starts as root. With WASM on, `runtime` also mounts one folder
of the `state` volume, the WASM spill root, read-write: the same test
pins that mount's folder and path, and that no other container or mode
gets it.

| Volume | `agent` | Root containers | What they do there |
|---|---|---|---|
| `state` (sandboxd's data) | writes | `split-folders` writes; with WASM on, `runtime` mounts one folder of it, `audit/wasm-spill`, and writes nothing there; `egress`: not mounted | `split-folders` gives the volume's top folder to the agent, before the agent starts. With WASM on, `spill-root` makes `audit/wasm-spill` first, as the agent. The helper opens each WASM worker's folder there, following no link, only while the spill root is the agent's alone and the folder is the agent's, in the workers' group, closed to others. It hands the open folder to the worker, which writes its spill file in it. The kubelet checks the folder is inside the volume, with links resolved, when it mounts it |
| `run-aerolvm` (`/run/aerolvm`) | writes (ownership lease, its own sockets) | `runtime` and `egress`: read only | the supervisor reads the lease: no link followed, regular files only, size bound; the gateway dials sandboxd's lookup socket |
| `run-runtime` (`/run/aerolvm-runtime`) | read only | `runtime` writes | the supervisor writes the cgroup parent; temporary file by `O_EXCL`, then rename |
| `run-egress` (`/run/aerolvm-egress`) | read only | `split-folders` and `egress` write | `split-folders` gives the folder to the gateway's user (65532, 0755); the gateway makes its control socket there, and refuses a folder another user can write |
| `toolbox` | writes `toolboxd` | `runtime`: read only | the helper copies it: no link followed, a regular file the agent owns, size bound |
| `rootd-stage` | writes the helper and its signature | `runtime`: read only | the supervisor copies them into a folder of its own, then checks the copy's signature |
| `rootd-shared` (`/run/aerolvm-rootd/shared`) | writes only in its own folder, `agent/` | `split-folders` and `runtime` write | `split-folders` makes the top root's (0750, the agent's group), then makes `agent/`; the helper makes its socket, ready sockets, task output and the WASM hosts' sockets (`wasm/`) in folders of its own there, and links ready sockets from `agent/` by handle. With WASM on, the agent's compile cache is in `agent/`: the helper opens it, following no link, and hands it to each WASM host |
| `tmp`, `run-sandboxd` | writes | not mounted | none |
| `cni-state` | not mounted | `split-folders` and `runtime` write | `split-folders` closes it to other users (0755); the CNI plugins' address records |
| `run-containerd` | not mounted | `runtime` writes | containerd's socket |
| `egress-state` | not mounted | `egress` writes | the gateway's rule snapshot and each sandbox's learn-mode record |
| containerd's volume | one empty folder, read only | `split-folders` and `runtime` write | containerd's images and layers; in a folder of its own, `aerolvm-rootd-moves`, the helper's gVisor move checkpoints: `split-folders` makes it root's alone (0700) |
| `host-cgroup` (machine) | read only | not mounted | none |
| `isolate-jail` (V8 isolates, `/srv/isolate-jail`) | read only, mounts taken in (`HostToContainer`) | `split-folders` and `runtime` write | `split-folders` makes the top root's (0755); the helper links each group's jail, mounts its `run` and `tmp` folders (a `tmpfs` each) and runs `workerd` there. Each `run` folder is the agent's (it writes `workerd`'s settings there), so the folder is two-way from `runtime` alone; the supervisor unmounts the jails when the pod ends |
| `workerd` (V8 isolates) | not mounted | the `workerd` init container writes; `runtime`: read only | the helper reads `workerd`'s libraries and copies it into the jails' base |

What split does not run yet, refused by name at `helm install`:
Firecracker. On VM installs `sandboxd` runs Firecracker in split, its VM
pool included. The chart refuses it because it does not wire Firecracker
into a split pod yet, and no live run has proven it there.

WASM and V8-isolate sandboxes run in split. The helper starts their hosts
in the `runtime` container, WASM workers as their own user (61000) and
`workerd` in its jail, so they outlive an `agent` restart with no process
namespace shared. With WASM on, the deny floor (the Kubernetes API
server's addresses) reaches the `runtime` container too, where the helper
keeps the WASM workers' network fence. Split also runs the
container warm pool, the kubectl API's warm pools and gVisor moves with
memory (`worker.gvisor.checkpointMoves` stays off by default in split). A
gVisor sandbox moves only between workers of one privilege mode.

What is proven so far, and how:

- **The chart.** `single` renders byte for byte what the chart rendered
  before (a diff over 15 value sets). Tests in the AerolVM repository check
  that each refused value matches a refusal `sandboxd` itself makes at
  start, that a new refusal in `sandboxd` fails the build until the chart
  refuses it too, that a split worker renders a pod `sandboxd` starts in,
  and that the helper reads the same settings the agent does.
- **The helper and the gate.** Tests in the repository send the helper
  and the containerd gate the requests a broken agent could send, and
  check each is refused. They are listed by name in
  [Requests the helper and the gate refuse](#requests-the-helper-and-the-gate-refuse).
- **On kind** (`integration-tests/k8s/split.sh`, on Docker Desktop, kernel
  5.10, 2026-11-23): the `agent` runs as uid 65531 with no capability and
  cannot write its root disk; it has no containerd root, socket or
  `/run/netns`; the pod has no two-way mount and no shared process
  namespace; the helper runs from the supervisor's verified copy. runc and
  gVisor sandboxes run commands and take files in and out, and cannot
  reach the worker's ports or the Kubernetes API. No-network, address and
  hostname allow lists hold. An rclone mount of a MinIO bucket reaches its
  gVisor sandbox, with rclone running as the mount tools' own user in the
  `runtime` container. After an `agent` restart and then a helper restart,
  every sandbox still answers, new ones start, and the mount keeps writing.
  `aerolvm k8s verify` passes and reports the worker in split. Deleting the
  pod with sandboxes running took 7 seconds and left nothing on the
  machine. With `privilegeMode: auto`, an upgrade kept each mode, a new
  install rendered split, and a running pod kept its mode until it was made
  again. With the edge on, the smoke test passed in split (HTTPS API,
  sandbox link, certificate renewal with no restart), and a raw TCP port
  answered from another pod. Single mode's smoke test passed on the same
  images. Docker Desktop's kernel (5.10) cannot show memory pressure
  or real create latency; those were left to the EKS run (below). Again on
  2026-11-24, with the egress gateway's socket in a folder of its own:
  the `agent` saw the socket there and could not write the folder, the
  `egress` container could not write `/run/aerolvm`, hostname allow lists
  through the gateway held, and every other check above passed again.
- **WASM and V8 isolates in split, on kind** (2026-11-24, `split.sh` with
  both on): a WASM sandbox and a V8 sandbox answered. Their processes ran
  in the `runtime` container, WASM's as uid 61000 and `workerd` as the
  jail's uid 1000, and the `agent` could not see either. The `agent`
  could not write the jails' folder, only each jail's `run` folder. After
  an `agent` restart the processes that held them still ran, both
  sandboxes answered, and the new `agent` took both over. Both deleted. Every other
  split check above passed with them on, and deleting the pod took 1
  second and left none of the jails' mounts on the machine.
- **Cluster mode on kind** (2026-11-24, after the first EKS drill found a
  split worker that could not read its join token): three servers, a
  gateway and one split worker pool. The worker's `setup` (uid 65531)
  read its token, the worker joined, runc and gVisor sandboxes ran on it,
  and `aerolvm k8s verify` reported `general: split 1`. In a split worker
  the token is mode 0444 (and an external-CA certificate 0404): the pod has
  no fsGroup and its containers run as different users, so Kubernetes
  makes these files root's, and only their readers mount them.
- **On EKS** (24 November 2026, the kit in `integration-tests/k8s/m1/`):
  cluster mode on three `m7i.xlarge` workers with Amazon Linux 2023
  (Linux 6.18). Each worker switched from `single` to `split` in turn,
  by decommission, and `aerolvm k8s verify` passed at every stage: all
  single, one split, two split, all split. What passed:
  - the split pod's shape: the `agent` as uid 65531, with no
    capabilities, not privileged, with no containerd, running the signed
    helper; and the same image user in split as in single;
  - an upgrade that swapped every `agent` in place kept every sandbox
    running, and the newer signed helper took over;
  - an rclone mount reached its sandbox and kept writing across that
    upgrade and across a helper restart;
  - a restarted helper ran alone in its cgroup;
  - a helper signed by another key, and an older helper, were refused,
    and the running helper stayed. An image with an unsigned helper was
    refused by the `agent`'s start, before the supervisor saw it. So the
    supervisor's own check for that case is proven by unit tests only;
  - a gVisor sandbox moved from one split worker to another with its
    memory, and a move from a single worker to a split one was refused
    before anything was saved, with the sandbox still running;
  - deleting a split worker pod with sandboxes running left nothing on
    its machine;
  - five gVisor sandboxes, each holding 3 GB on a 16 GB machine, under
    memory pressure: the kernel stopped whole sandboxes only, never the
    worker's own processes.

  The memory test and the cross-mode move call were run by hand, because
  the drill's own scripts had bugs; those are fixed. The run also found
  two bugs in replacing a worker, both fixed since: a decommission that
  never ended at its deadline, and a sandbox on a removed node that could
  not be deleted.
- **Not yet proven:**
  - Firecracker in a split worker pod. The chart refuses it.

  From 0.7.9 the chart's default is `auto`: `split` for a new install,
  and an upgrade keeps the workers' mode. A render that cannot read the
  cluster (`helm template`, Argo CD) gets `single`, and so does a new
  install over a state volume that may hold an earlier install's
  database (`TestChartAutoKeepsSingleOverAKeptStateVolume`). A fork's release,
  built without AerolVM's signing key, publishes its chart with `single`
  as the default; AerolVM's own release stops without the key
  (release.yml, jobs `sign-rootd` and `chart`). The speed run it also waited on passed on both
  numbers on 8 December (below). The default itself has no live run yet;
  `TestChartPrivilegeModeDefault` and
  `TestChartAutoUpgradeKeepsTheWorkersMode` (`pkg/daemon`) render it.
- **Proven later:** a gVisor move between two single workers, with its
  memory (EKS, 8 December). The 24 November run could not show it: its
  test sandbox came from the warm pool, which moves only by recreate.

#### Create speed in split

The time the worker reports for each create, split against single, in
that EKS run. The budget is on the p50 (the median).

| Create | `single` p50 | `split` p50 | p50 gap | Paired median difference (95% range) | Budget |
|---|---|---|---|---|---|
| Cold, no warm pool | 152.0 ms | 143.3 ms | -8.7 ms | -0.15 ms (-36.00 to +20.70) | +3 ms |
| Warm, from the container warm pool | 16.7 ms | 18.0 ms | **+1.3 ms** | +0.80 ms (+0.40 to +1.60) | +1 ms |

- **The warm p50 gap is over its budget.** 50 of the 120 warm rounds
  were pool misses and were left out. A warm claim in split makes two
  trips through the helper: one through the gate to label the
  container with its new sandbox, and one to put the sandbox's network
  rules in place. A change since makes both at the same time.
- **20 creates at once:** split p50 976 ms, single p50 2,210 ms. The run
  set no budget for bursts and did not look into why split was faster.
- **The first create after a split helper started** took 17.7 ms.
- **WASM and V8 isolates** were timed in an earlier run, on one VM
  (`m7i.xlarge`, Ubuntu 24.04), in single and split in turn. The budget
  is +1 ms. The paired median differences were:
  - a warm WASM create: +0.05 ms (95% range -0.05 to +0.20);
  - a busy WASM mix: +0.15 ms (-2.75 to +0.40);
  - a warm V8 create: -0.10 ms (-0.15 to -0.05).

  All three meet the budget.

Later runs on EKS, with the same kit on the same machine types. The
budget is on the p50 gap; the kit passes a run only when the p50 gap and
the paired median are both inside it. After the 26 November run, the kit
kept cold creates off the warm pool and gave each test sandbox 1 CPU
instead of 0.1.

| Run | Create | p50 gap | Paired median difference (95% range) | Budget |
|---|---|---|---|---|
| 26 November | Cold | **+25.3 ms** | **+19.05 ms** (-9.60 to +37.75) | +3 ms |
| 26 November | Warm | -3.2 ms | -3.15 ms (-3.60 to -2.80) | +1 ms |
| 1 December | Cold | not kept | **+9.5 ms** | +3 ms |
| 1 December | Warm | not kept | -1.8 ms | +1 ms |
| 2 December | Cold | not kept | +2.00 ms (+0.9 to +3.0) | +3 ms |
| 2 December | Warm | not kept | -0.2 ms | +1 ms |
| 8 December | Cold | -10.00 ms | -10.45 ms (-10.90 to -9.60) | +3 ms |
| 8 December | Warm | -0.90 ms | -1.00 ms (-1.20 to -0.70) | +1 ms |

- **26 November:** warm creates were inside on both numbers, with all 150
  in each mode from the pool. Cold creates looked slower mostly because
  each test sandbox had 0.1 CPU and some boots waited about 100 ms for
  more; creates that did not wait took 97.5 ms in split and 98.5 ms in
  single.
- **1 December:** at 1 CPU, cold creates were still slower. Each call
  from `sandboxd` to containerd goes through the helper, and a cold
  create made 25 of them. A change since makes 11.
- **2 December,** after that change: both paired medians were inside
  their budgets; the cold range reached +3.0 ms. The run's p50 gaps were
  not kept, and the code changed after it.
- **8 December,** with all the fixes above: both numbers were inside
  both budgets, so the run passed. Cold p50: split 73.5 ms, single 83.5 ms
  (80 creates a side). Warm p50: split 15.5 ms, single 16.4 ms (150 a
  side, none a pool miss). 20 creates at once, with no budget: split p50
  749 ms, single 2,641 ms. One caveat: the two modes ran on different
  machines, and the split worker had just been made by the switch, with
  an empty containerd volume. The single worker had run since the
  install. So this shows split is not slower; it does not show split is
  faster.

#### Requests the helper and the gate refuse

The `agent` only sends requests its own code built. The tests below act
as a broken agent. They send the helper and the containerd gate requests
the agent's code never builds. Each must be refused before anything
changes.

| The request | Refused by | Test |
|---|---|---|
| A container with an extra capability, no seccomp profile, or `NoNewPrivileges` off | The gate | `TestBrokenAgentWrites` in `internal/rootd/gate/gate_test.go` |
| A bind mount of `/`, `/proc` or another folder outside AerolVM's own | The gate | `TestBrokenAgentWrites` |
| An OCI hook, or a device | The gate | `TestBrokenAgentWrites` |
| A runtime binary such as `BinaryName=/bin/sh`, a shim binary, or a runsc config file that is not the helper's own | The gate | `TestBrokenAgentWrites` |
| The gVisor annotation `dev.gvisor.flag.network=host` | The gate | `TestBrokenAgentWrites` |
| A network namespace path with `../`, or a namespace name that is not a sandbox's | The gate; the helper | `TestBrokenAgentWrites`; `TestNetworkCallsRefuse` in `internal/rootd/network_test.go` |
| A cgroup outside the sandboxes' parent | The gate; the helper | `TestBrokenAgentWrites`; `TestCgroupPartBrokenAgent` in `internal/rootd/cgroup_test.go` |
| A root filesystem, or a layer unpack (`Diff.Apply`), that writes into a host folder | The gate | `TestBrokenAgentWrites` |
| A containerd call off the gate's list of 41, such as `Tasks.Exec` or `Tasks.Checkpoint`, or another containerd namespace | The gate | `TestUnlistedMethodsRefused`, `TestNamespaceIsPinned` in `internal/rootd/gate/gate_test.go`; `TestBrokenAgentSubscribeSeesOnlyItsNamespace` in `internal/rootd/gate/events_test.go` |
| A request field the gate was not written for | The gate at run time; the build, after a containerd upgrade | `TestBrokenAgentWrites`; `TestFieldPins` in `internal/rootd/gate/fields_test.go` |
| A mount option or tool argument off the allow list, a credential in an argument, rclone's `local` backend, or a mount target outside the sandbox's own | The helper | `TestMountExternalBrokenAgent` in `internal/rootd/mounts_test.go` |
| A host process of a kind the helper does not know, an ID that is a path or an option, or limits above the node's | The helper | `TestHostsRefuseHostileRequests` in `internal/rootd/hosts_test.go` |
| A Firecracker disk staged for a VM that is a name the agent may not stage, a link, a file with a second name, a folder, or a file the agent does not own | The helper | `TestFirecrackerPrepareRefusals` in `internal/rootd/hosts_firecracker_test.go` |
| An image user or disk quota for a snapshot that is not the container's own | The helper | `TestImageUserBrokenAgent`, `TestDiskQuotaBrokenAgent` in `internal/rootd/imageuser_test.go` |
| A move bundle the helper must not stage, or a move call for an ID that is a path | The helper | `TestMoveBrokenAgentImports`, `TestMoveBrokenAgentCalls` in `internal/rootd/moves_test.go` |
| A host port outside the node's range, or for an address that is not a sandbox's | The helper | `TestHostPortRefusals` in `internal/rootd/hostports_test.go` |
| A caller that is not the agent's user, or, on a VM, not in its service's cgroup | The helper's socket | `TestPeerCheckUID`, `TestPeerCheckCgroup` in `internal/rootd/peer_linux_test.go`; `TestPeerRefusedNeverReachesAHandler` in `internal/rootd/server_test.go` |
| A staged helper that is unsigned, signed by another key, cut short, changed after the check, or older than the one running | The supervisor; the installer | `TestInstallRefuses`, `TestReplacedAfterTheCheckChangesNothing` in `internal/rootswap/install_test.go`; `TestVerifyRefuses`, `TestCheckNewer` in `internal/rootswap/rootswap_test.go` |

The other side is tested too. Every container shape the agent builds
passes the gate (`TestBuilderOutputPassesRootPolicy` in
`internal/runtime/containerd/rootpolicy_conformance_test.go`), and the
shared rules are fuzzed (`internal/rootpolicy/fuzz_test.go`). The
`TestE2EBrokenAgent` tests in `internal/rootd` send the same kinds of
requests to a live helper with real containerd, on a Linux test machine
(`AEROL_E2E_HELPER_SOCKET`).

**Every refusal is recorded.** The call fails with `500`
(`TestRefusalsAre500AndRecordedOnce` in
`internal/rootclient/refusal_api_test.go`). The agent writes a
`rootd_refusal` audit record (`TestRecordRootRefusal` in
`internal/service/rootd_refusal_audit_test.go`). It counts the refusal
in `aerolvm_rootd_refusals_total`, and the `SandboxdRootHelperRefusal`
alert fires within 5 minutes (`TestRootHelperRefusalAlertRule` and
`TestRootHelperRefusalAlertFires`, in `setup/prometheus/alerts_test.go`;
CI's go-tests job runs the second with `promtool`). The chart's own rules
(`monitoring/rules.yaml`) carry the same alert, copied from
`setup/prometheus/sandboxd-alerts.yml`, so `monitoring.enabled=true`
installs it. `TestChartCarriesSetupAlertsAsIs` fails if the copy differs
from the setup rule, and `TestRootHelperRefusalAlertFires` runs promtool's
tests on both.
The helper also logs each refusal itself, as root, in the `runtime`
container's log, where the agent cannot change it. The runbook is
`setup/runbooks/secrets-and-audit.md`, "Root helper refusal".

#### What split does not cover

- The helper, containerd, runc, gVisor's `runsc` and the Firecracker
  jailer still run as root, and `runtime` stays privileged. A bug in them
  is a root bug, in both modes.
- The `agent` still holds, for its machine, each sandbox's toolbox token,
  the key that opens their environment variables, and the node's cluster
  certificate. So a bug in the `agent` still matters for the sandboxes on
  that machine and their secrets. Split keeps it inside the `agent`
  container: no root, no folder from the machine but the read-only cgroup
  tree, and no Kubernetes API credential.
- Escapes from a sandbox are the runtime's job (gVisor, Firecracker), not
  split's.
- The Docker engine has no gate in front of its socket, so a Docker node
  (local mode) runs in `single` only.

## 3. Identity

- **A new pod proves who it is before it gets a join token.** Kubernetes
  gives the pod's `setup` container a token that names the pod and its
  machine, for the operator's audience alone (the Kubernetes API refuses
  it), good for 10 minutes. The pod shows it to the operator, which checks
  it with TokenReview: the pod exists with that UID, belongs to an AerolVM
  node, runs on the machine the token names, and has not joined. Only then
  does the operator ask the servers for a join token for it. That token
  works once, lasts 10 minutes, and is never stored in a Secret. The
  operator marks the pod, so it gets one token, or a fresh one only after
  the first ran out unused. A refused pod's AerolNode says why
  (`IdentityDenied`).
- **Nodes talk to each other with mutual TLS.** Each node has its own
  certificate, signed by the cluster's certificate authority, which renews
  itself. The CA key lives on the servers.
- **Gossip** (who is alive) is encrypted with the cluster's gossip key.
- **Workers hold no admin token.** They know only its fingerprint, to check
  callers. Only servers hold it, from a Secret the operator makes in the
  release namespace.
- **In enterprise mode the admin token never works from outside a pod.**
  Every node takes it only from inside its own pod and from the cluster's
  own nodes; the edge reaches AerolVM on a socket where it is refused. A
  person uses it through `kubectl port-forward` to a server. The operator
  makes an admin API token for itself that way, keeps it in a Secret in the
  release namespace, and replaces it before a third of its life (30 days at
  most) is left.
- **Callers** use AerolVM's own API tokens, SSO and roles, as on any install.
  `identity.enabled` turns tokens on for servers, gateways and workers
  alike; it gives no node the admin token.
- **Prometheus reads metrics with a token you make.** In cluster mode the
  chart has no default scrape token: you name its Secret
  (`monitoring.scrapeToken`). The bank preset uses a viewer token for every
  team. On every node it may read metrics, sandbox details (never their
  env) and audit logs. It cannot create, change, stop or run anything,
  read secrets, or make tokens, and it expires.

**Or, with your own CA** (`cluster.externalCA.issuerRef`, external-CA mode):

- **No CA key is in the cluster.** Your issuer signs every node's
  certificate through cert-manager. The operator asks for one certificate
  per node and makes the node's pod only once it is ready.
- **The certificate is the credential.** It names the node and its one role.
  The node joins with it over mutual TLS: no join token is made. The cluster
  keeps the node's key and refuses any other key for that node.
- **cert-manager renews it,** with the same key, and the node reads the new
  certificate on its next connection.
- **The mode is set at install** and cannot be turned on or off after the
  cluster starts.

## 4. Network walls

| From | To | Allowed | Enforced by |
|---|---|---|---|
| Clients | Gateways | The client ports only (the API, SSH, and 443 with the edge; no port 80), through the gateways' load balancer or your own Gateway API Gateway | Your load balancer; NetworkPolicy `<release>-gateway-ingress` |
| Anything but AerolVM's pods | Gateways' cluster ports, servers | Nothing (Prometheus may read the servers' metrics) | NetworkPolicies `<release>-gateway-ingress`, `<release>-server-ingress` |
| The API server | The operator | Its webhook port only | NetworkPolicy `<release>-operator-ingress` |
| Gateways | Workers | Forwarded requests, over mutual TLS | NetworkPolicy `<release>-worker-ingress`; mTLS |
| Servers, other workers | Workers | Raft, gossip and the internal port | Same |
| Prometheus | Workers | The metrics port only, from the namespace you name | Same |
| Anything else | Workers | Nothing | Same |
| Workers | AerolVM pods, cluster DNS, the internet | Only these, never a private range | NetworkPolicy `<release>-worker-egress` |
| Sandboxes | Your network, other pods, the Kubernetes API, the worker's own ports | Nothing, unless a create opens one internal range on purpose. The API server can never be opened: the operator puts its addresses on every new worker's deny floor, and the cluster's pod and Service ranges in its closed-by-default list | AerolVM's own firewall in each worker, then the egress NetworkPolicy around the whole pod |
| Sandboxes | The cloud metadata service | Never | AerolVM's firewall, the egress NetworkPolicy, and the machine's IMDS hop limit of 1 |

NetworkPolicies need a network plugin that enforces them (on EKS: the VPC CNI
with network policy turned on, or Calico or Cilium).

**Known gaps, said plainly:**

- Without the edge, clients reach the gateways' API over plain HTTP inside
  the cluster. Turn the edge on for HTTPS (the bank preset does).
- The operator reaches the servers' API over plain HTTP inside the cluster,
  with the admin token. Only AerolVM's own pods can reach that port.
- A NetworkPolicy sees a sandbox's traffic as its worker pod's, and worker
  pods may reach the servers and each other. So a sandbox whose create
  opens the cluster's pod range (`network_allow_out`) can reach those ports.
  It still cannot use them: Raft and the internal port take only the
  cluster's node certificates (mutual TLS), gossip only the cluster's
  gossip key, and the API a token. Leave the pod range closed (it is by
  default; no sandbox needs it). The create policy cannot refuse it yet.
- `networkPolicy.extraIngressFrom` adds callers to the workers' wall only.
  The servers, the gateways' cluster ports and the operator take no extra
  callers: nothing outside AerolVM needs them.

## 5. Data flows

- **Create.** A client calls a gateway. The gateway checks the token and the
  create policy, asks the servers which worker should run it, and forwards
  the request to that worker over mTLS. The worker checks the create policy
  again and starts the sandbox. The servers record where it runs (Raft).
- **Secrets.** Environment secrets and mount credentials are sealed with the
  cluster's AEAD key before they are stored or copied to another node.
- **Commands, files, sandbox links, SSH.** Client to gateway, gateway to the
  owning worker over mTLS, worker to the sandbox inside the pod.
- **A machine goes away on purpose** (cordon, Karpenter drift, scale-down,
  age). The operator drains the worker, then moves each sandbox that asked
  for it (`failover.policy: recreate`) to a worker in another zone: the new
  worker pulls the image, the old copy stops, and the new one starts with the
  same ID. Owners of other sandboxes get a notice in the sandbox's audit log.
- **A machine dies.** Sandboxes that asked for it start again on a worker in
  another zone, from their stored create request. Nothing from the dead
  machine's disk is copied.
- **Audit.** Every create, delete, command, file access, port change,
  snapshot and token call, every refused call, and every secret opened is
  written to a hash-chained audit log, which can be shipped to your SIEM and
  witnessed in an S3 bucket with Object Lock (docs: Audit evidence). In
  enterprise mode both are required, and every node writes to them
  (`audit.witness`, `audit.export`), signing in to S3 through IRSA: the IAM
  role of a service account the chart makes, with no Kubernetes rights
  (a gateway serving the agent-sandbox API keeps its own account, which
  has that API's two rights), reaching each pod's agent container only.

## 6. Threat model

| Threat | What stops it |
|---|---|
| Code in a sandbox escapes the sandbox | gVisor by default (a second kernel); containerd's seccomp, capability and path envelope; the create policy can allow only gVisor |
| Something escapes to the privileged worker container | Worker machines run nothing else (taint); no host folders, network or PID; no Kubernetes API right; the machine's cloud identity is unreachable (IMDS hop limit 1) |
| A bug in the code that reads API requests (`sandboxd`, in the `agent` container) | With `privilegeMode: split`, the `agent` has no rights. Root work goes through the signed root helper, which checks each request. containerd is reached only through its gate. Every refusal is recorded ([above](#requests-the-helper-and-the-gate-refuse)). With `single`, the `agent` is privileged |
| A sandbox reaches your network or the cluster | AerolVM's firewall refuses private ranges, the cluster's ranges, the API server and the worker's own ports; the egress NetworkPolicy refuses the same around the whole pod; `aerolvm k8s verify` probes it from a real sandbox |
| Another pod in the cluster reaches a worker | The worker ingress NetworkPolicy; mTLS on every node port |
| A rogue pod joins the cluster | A join token only for a pod that TokenReview proves is that AerolVM node, on its machine; single use, 10 minutes, never stored in a Secret; mTLS certificates per node |
| A tampered or unsigned image | Signed images with SBOMs and provenance; the example admission policy refuses any AerolVM pod whose image the release workflow did not sign |
| Someone deletes or drains a worker pod by mistake | The operator's delete guard refuses it, also mid-move, unless every sandbox has moved or the pod is marked `aerolvm.io/force-delete=true`; the guard fails open, so a down operator never blocks repairs. A PodDisruptionBudget holds drains and node group updates until the operator has moved the sandboxes |
| The Kubernetes API is down | Sandboxes keep running and the API keeps answering: AerolVM's control plane is its own. Only changes to the layout wait |
| Too many sandboxes for a machine | Every sandbox is capped inside the worker pod's own CPU and memory limit; one out-of-memory event ends one sandbox, never the worker |

### What each option protects against

Four settings decide how sandboxes are walled off, and they guard different
things. The runtime is the wall around each sandbox; a create picks it, and
the create policy can limit the choice. On Nitro workers,
`worker.firecracker.nitroMode: confidential` also hides each VM's memory
from the machine. The privilege mode is the wall around AerolVM's own code
on the worker; the chart value `privilegeMode` picks it. Pod mode
(`install.mode: pod`) replaces the privileged worker: each sandbox is a pod
of its own, with a RuntimeClass (section 12).

"Cost" is what an option takes away compared with the default install.
"Where it runs" is the machine and the chart values it needs; the docs page
"Node pools for each option" has the full list. The docs page "Choose a
runtime" compares speed and features. A test keeps its feature table the
same as the server's.

| Option | Set per | The wall | What it does not cover | Cost | Where it runs |
|---|---|---|---|---|---|
| Container (`docker`, runc) | Each sandbox | Linux namespaces, cgroups, containerd's default seccomp profile and a trimmed list of capabilities | A bug in the machine's kernel: the sandbox shares it | None | Any worker; on by default |
| gVisor (`gvisor`) | Each sandbox | A container, plus gVisor's own kernel in user space, so few system calls reach the machine's kernel | A bug in gVisor, or in the few calls it passes on | Slower starts than a container (about 284 ms against 189 ms in our tests). A few Linux features are missing. No snapshots | Any worker; on by default |
| Firecracker (`firecracker`) | Each sandbox | A virtual machine with its own kernel, kept apart by the CPU (KVM); Firecracker runs under the jailer as an ordinary user. Not in a split worker pod yet | A bug in KVM or Firecracker; a breakout lands in the jailed Firecracker process | Each VM holds its full memory. Needs machines with `/dev/kvm` | Metal, or an m7i, c7i, r7i, m8i, c8i or r8i machine with nested virtualization on; `worker.firecracker.enabled` |
| Nitro Firecracker (`firecracker-nitro`) | Each sandbox | The same virtual machine, kept apart by AWS Nitro instead of KVM; Firecracker runs under the jailer. Not in a split worker pod yet | A bug in Nitro or Firecracker. In the default `direct` mode (not confidential), the machine can still read the VM's memory | No snapshots, pause or moves. A memory pool is set aside at boot; at most 5 VM vCPUs per machine vCPU, at least 256 MiB each | x86 M5 to M9, C5 to C9 or R5 to R9 machines, `xlarge` or bigger, with Nitro Enclaves on; `worker.firecracker.backend: nitro` |
| Confidential (`firecracker-nitro`, `nitroMode: confidential`) | Each Nitro node (on Kubernetes, `worker.firecracker.nitroMode` sets every Nitro worker). A create can require it with `confidential` | A Nitro VM whose memory the machine cannot read. It boots the small guest system AerolVM ships. Each release publishes its PCR values. With KMS, a server checks the guest's attestation before it sends the sandbox's token. Your KMS key protects the disk key | A bug in Nitro or in that guest system. With the `open` profile, the machine can still run commands in the sandbox. `open` is the default on a node without a KMS key; `sealed` is the default with one | As Nitro, plus: the image is named by its digest, no plain `env` (a sealed env instead), no parked pool, slower creates. Stop and start need KMS. With KMS it can move, but only its disk | Nitro machines, as above |
| WebAssembly (`wasm`) | Each sandbox | The WebAssembly runtime: the module makes no system calls of its own; its worker runs as its own user (61000) with a system call filter | A bug in the runtime; there is no virtual machine or container around the worker | Runs one WASI module, not a container image | Any worker; `worker.wasm.enabled` |
| V8 isolate (`isolate`) | Each sandbox | A V8 isolate in a jailed `workerd` process, one process per tenant | A bug in V8 or `workerd`; the jail is what is left around them | Runs one JavaScript or TypeScript `fetch` handler, not a container image | Any worker; `worker.isolate.enabled` |
| Pod mode (`install.mode: pod`) | The whole install | Each sandbox is a pod with the RuntimeClass the operator maps (gVisor, Kata, or `isolated-sandbox` on EKS). No AerolVM pod is privileged; the worker has no rights on its machine | A bug in the RuntimeClass's runtime, or in the machine's own container runtime, which starts the pod | Slower creates (about 2 s cold on kind). No snapshots, moves, sandbox links, SSH, attached storage, Firecracker, WASM or V8 isolates. Each sandbox is one pod create on the Kubernetes API server, and one pod delete when it ends (a create from the warm pool writes nothing itself) | Any Kubernetes 1.30 or later cluster with the RuntimeClass; `podMode.runtimeClasses` |
| `privilegeMode: single` | Each worker | None: the `agent` is privileged | A bug in `sandboxd` has the `agent`'s rights | None | Every worker made before 0.7.9; `privilegeMode: single`, or `auto` with Firecracker on, in a render that cannot read the cluster, or over a kept state volume |
| `privilegeMode: split` | Each worker | The `agent` has no rights; the root helper checks each request; containerd only through the gate | A bug in the helper, containerd, runc, `runsc` or the jailer; the `agent`'s own reach ([above](#what-split-does-not-cover)) | No Firecracker in the chart yet. In the latest EKS run (8 December), creates were inside the speed budget ([above](#create-speed-in-split)) | Every worker; `privilegeMode: split`, or the default (`auto`) on a new install |

## 7. Verify the images yourself

Every image (`aerolvm`, `aerolvm-runtime`, `aerolvm-edge`, `aerolvm-operator`)
is signed by AerolVM's release workflow, keyless, with an SBOM and build
provenance. `RELEASE-VERIFICATION.md` in the repository shows the `cosign
verify` and `gh attestation verify` commands and the exact identity to
expect. Run images by digest, not tag.

## 8. Admission policy, and its one named exception

**Pod Security.** Label the release namespace `restricted`. The chart labels
the worker namespace `privileged`. That is the one exception, and it is
narrow: only the worker pods' `runtime` and `agent` containers are privileged,
and with `privilegeMode: split` only `runtime`. `aerolvm k8s verify` checks
both labels and fails on any other privileged container.

If you also run your own pod-security policies (Kyverno, Gatekeeper), exempt
pods labelled `app.kubernetes.io/name=aerolvm`,
`app.kubernetes.io/component=worker`, in the worker namespace, and only these
containers: `runtime` and `agent` for `privileged`; `egress` for running as
root and adding `NET_ADMIN`, `SETUID`, `SETGID` and `SETPCAP` (it starts as
root only to drop to user 65532 with `NET_ADMIN` and `NET_BIND_SERVICE`);
the `setup` init container for running as root (all capabilities dropped);
and, with `privilegeMode: split`, the `split-folders` init container for
running as root and adding `CHOWN`, and with V8 isolates on, the `workerd`
init container for running as root (all capabilities dropped). A split
`agent` needs no exception.

**Signed images.** `examples/kyverno-signed-images.yaml` in this chart is a
Kyverno policy that refuses any pod in the two AerolVM namespaces whose image
the release workflow did not sign, and runs each image by the digest it
checked. It was tested with Kyverno 1.15: a release image was admitted and
pinned to its digest; an image missing from the registry and a signed image
checked against another signer were refused.

## 9. What a sandbox may be: the create policy

Write the policy in the chart's values (`cluster.createPolicy`). The chart
puts it in a ConfigMap, and the operator puts it on every node. The node a
create reaches checks it, and the worker that runs the sandbox checks it
again. A create that breaks a rule is refused with 403 and the rule's name.
If the policy is named but missing, every create is refused until it is
there. Every pod mounts the policy, so turning it on, changing it or
turning it off reaches every running node within about a minute. It can limit images and registries, runtimes, size, root images and
GPUs. The bank preset allows only gVisor and your own registry.

## 10. Cloud credentials without stored keys

A sandbox that needs a cloud API gets a short-lived credential through
AerolVM's workload identity (docs: Sandbox cloud identity): the server signs
a token for that one sandbox, and the cloud trades it for temporary
credentials. No long-lived key is stored in the sandbox, its image, or
AerolVM. The machine's own cloud identity stays unreachable from sandboxes.

## 11. Start from the bank preset

`values-bank-eks.yaml` in this chart turns all of this on: cluster mode over
three zones, gVisor only, NetworkPolicies, HTTPS, the create policy,
monitoring, machine replacement every 30 days, and enterprise mode with the
audit witness and an S3 export. Its header lists what you set outside the
chart: the namespace label, the worker NodePool, the EC2NodeClass's
metadata settings, `br_netfilter` on worker machines, cert-manager,
Prometheus, and the two audit buckets with the nodes' IAM role.

## 12. Pod mode: no privileged pod

Sections 1 to 11 describe the default install. With `install.mode: pod`,
no AerolVM pod is privileged. Each sandbox is a Kubernetes pod of its own,
with a RuntimeClass (gVisor, Kata, or `isolated-sandbox` on EKS). The
kubelet and the machine's own container runtime do the root work, as for
any other pod. The docs page "Pod mode" says when to choose it and what it
does not run.

| Namespace | Pod Security level | Pods |
|---|---|---|
| Your release namespace | `restricted`, which you set | The operator, servers and gateways, as in section 1 |
| The worker namespace (`aerolvm-workers`) | `restricted`, set by the chart | One worker pod per worker |
| The sandbox namespace (`podMode.sandboxNamespace`, `aerolvm-sandboxes`) | `baseline`, set by the chart | One pod per sandbox, and nothing else |

| Pod or container | Runs as | Rights | Kubernetes API |
|---|---|---|---|
| Worker `setup` (cluster mode) | user 65531 | None: all capabilities dropped, read-only root disk | Its token for the operator only, as in section 2 |
| Worker `agent` (`sandboxd`) | user 65531 | None: all capabilities dropped, read-only root disk, `RuntimeDefault` seccomp, no host path | Create, delete, get, list and watch pods in the sandbox namespace, and read the cluster's service account signing keys (`system:service-account-issuer-discovery`, which Kubernetes gives every account by default) to check each sandbox pod's identity token. Nothing else: no Secret, no ConfigMap, no other namespace |
| Worker `egress` (the egress gateway) | user 65532 | None. To serve DNS on port 53 the pod sets `net.ipv4.ip_unprivileged_port_start=53`, a namespaced sysctl that `restricted` allows | None |
| Sandbox pod | The image's own user (root is allowed) | `baseline`: not privileged, no host path, no host network or PID. A `ValidatingAdmissionPolicy` refuses any pod there without one of the allowed RuntimeClasses; plain runc only with `podMode.allowRunc` | None: no service account token for the API. The kubelet gives the pod a 10-minute token for one audience (`aerolvm-adopt`), which proves to its worker which pod it is; the API refuses it |
| Operator, added in pod mode | as in section 2 | as in section 2 | In the sandbox namespace: get, list and delete pods (to remove a lost worker's sandbox pods); create ConfigMaps, and get and update the one that holds the cell's CA; with `networkPolicy.enabled`, NetworkPolicies (one gateway policy per worker) |

**Network wall.** The sandbox namespace's NetworkPolicy lets only workers
in, and lets each sandbox pod reach only its own worker's egress gateway:
the web proxy and DNS at that worker pod's address (cluster mode), or the
gateway Service (single mode). The gateway checks every connection and DNS
lookup against the sandbox's egress rules and refuses every private
address and the cloud metadata address, even ones a sandbox's rules list.
A program that ignores the proxy reaches nothing. This wall holds only if
the network plugin enforces NetworkPolicy, and Kubernetes cannot tell. So
until you say it does (`podMode.networkPolicyEnforced`), `sandboxd`
answers `501 network_policy_unenforced` to every request for egress rules.
The chart only refuses the install when a setting needs the wall:
`worker.blockPrivateByDefault`, `worker.egressDenyFloor` or
`worker.egressPrivateRanges` without `podMode.networkPolicyEnforced`, or
any of them without `networkPolicy.enabled`.

**No secret in a pod spec.** A pod spec is stored in etcd in the clear, so
the worker never puts the toolbox token or the sandbox's env in it. The
sandbox pod's agent starts parked, trusts only the cell's worker CA and the
one worker its pod spec names, and takes the token and env over that
worker's mutual TLS link.

**Two copies never run at once.** A `failover.policy: recreate` sandbox's
pod holds a lease that its worker renews. If the worker is lost, the pod
ends itself when the lease runs out (15 seconds), and the new worker makes
the new pod only after the old one is gone from Kubernetes. If the old
pod's machine never confirms it stopped, the new worker removes it by
force only once twice its lease has passed.

**On kind** (2026-12-03, `integration-tests/k8s/podmode-cluster.sh`, kind
v0.33.0, three zones with one machine each; 42 checks passed, none
failed). **This is kind, not EKS.** Kind has no gVisor, so the sandbox
pods ran on a `runc` RuntimeClass, allowed on purpose for the test
(`podMode.allowRunc`).

- Three pod-mode workers were Serving, one per zone. Each worker pod ran
  `sandboxd` and its egress gateway, with no `runtime` container. The
  worker namespace enforced `restricted`.
- Each worker reported its pool's quota as its capacity
  (2 CPUs and 4,096 MB in that run), not its machine's.
- The operator fetched the cell's CA through the join service, checked it
  against the join token, and published it in the sandbox namespace.
- The operator made one gateway policy per worker. Each sandbox pod ran in
  its worker's zone, used its own worker's gateway as proxy and DNS server,
  reached an allowed host (200) and was refused another (403). It could not
  reach another worker's proxy or DNS port: the packets were dropped.
- A worker pod was deleted. The fenced sandbox's old pod ended itself 15 s
  later (exit 75, "the worker's lease ran out"). The sandbox was made again
  on the replacement worker 17 s after the loss, never beside its old pod,
  and its egress rules held there. The lost worker's unfenced sandbox pod
  was deleted once that worker left the cluster.
- A worker was drained. Its fenced sandbox moved in 32 s, never beside its
  old pod, with its rules intact.
- A worker cut off by a deny-all NetworkPolicy was marked not serving
  (Restarting) 33 s later. It was not removed, and its sandbox pod kept the
  same UID. With the policy gone, it was Serving again, with no container
  restarts.
- After the run, gateway policies existed for exactly the three live
  workers.

Earlier kind runs (single mode, M4 PR 9) measured a cold create at
2,131 ms p50 and a warm-pool create at 77 ms p50, through the API.

**Not yet proven:**

- Any of this on EKS, and with an isolating RuntimeClass: gVisor, Kata, or
  `isolated-sandbox` (AWS Nitro Sandboxes). Kind runs on Docker Desktop, so
  its create times are not a real cluster's.
- The create-speed numbers on a real cluster (the N1 benchmark).
- Spot interruptions. A sandbox pod carries `karpenter.sh/do-not-disrupt`,
  so Karpenter does not move it to save money or to replace an old
  machine. Nothing stops AWS from taking back a spot machine, and a
  drain with `--force` still removes the pod: its sandbox then ends
  (`failover.policy: recreate` makes it again on another worker).

## What `aerolvm k8s verify` checks

Run `aerolvm k8s verify --namespace <release namespace> --worker-namespace
aerolvm-workers --release <Helm release> --cluster <AerolCluster name>`. It
exits 1 on any failed rule. Rules about the cluster layout (the release
namespace's label, the worker and server ingress policies) run in cluster
mode only; the
Gateway rules run when the chart made Gateway API routes
(`cluster.gateways.gatewayRef`); the probe runs once per runtime.

The probe skips a runtime, and never passes it, in two cases: the create
policy does not allow it, or every worker that offers it runs it only as
confidential sandboxes, sealed or open. Such a node takes only creates
with `confidential` set, and the probe is a plain create. verify finds
such a pool in the workers' settings, by sandboxd's own rule (the Nitro
backend in confidential mode), and then makes no probe sandbox. It skips
there only when every worker that offers the runtime is confidential. A
setting the pod spec does not show (set from a Secret or a ConfigMap,
through `valueFrom` or `envFrom`) is not guessed: verify makes the probe
sandbox, and the API's answer decides instead. That is the create's 409
`placement_unsatisfiable` with the fixed phrase that a confidential node
takes only creates with confidential set, or, from a server on an older
build, `confidential_refused` with the fixed phrase a node gives for a
missing AWS role, while every confidential node runs the sealed profile
(`GET /v1/confidential`). Any other refusal fails the rule. So does such
an answer while the workers' settings show a pool in direct mode, or a
probe that an older server puts on a sealed node while they show one:
that pool's walls went untested. When some pools' settings are hidden,
the skip names those pools, as one may be a plain pool left untested.
The other runtimes are still probed. If no runtime was probed, the rule
fails.

With `--sealed-probe`, verify also tests a sealed pool from inside one,
reported under the same rule as `a sealed firecracker-nitro sandbox`. The
probe is the sandbox's own program: the release's `aerolvm-netprobe`
image, named by the digest its cosign signature names, with a command the
guest measures into PCR16. It tries the same addresses, the guest's own
gateway (never the egress gateway's ports, which every sandbox may reach
on its node by design) and the cloud metadata addresses, and answers
through the toolbox port proxy with an attestation document from the
guest's Nitro Security Module, whose nonce binds verify's fresh nonce to
the exact results. verify checks the document itself: AWS's root, the
nonce, the release's PCR0, PCR1, PCR2 and PCR6, the probe's image,
program and agent (PCR16), the sealed profile (PCR17), the sandbox
(PCR18), the KMS key, role and issuer (PCR19, when the workers' settings
show them), the hand-off (PCR20), and no public key or user data in it:
the guest's agent signs any nonce for a holder of the toolbox token, the
worker included, and puts its own key in every such document. A
connection or a DNS reply fails the rule; each kind of target passes
only when every try at it timed out, and only while the control target
(STS in the KMS key's region by default) answered. Behind the egress
gateway, which answers DNS and TCP 80 and 443 for every address, the
probe also tries 192.0.2.1 (an address no host uses) on those ports.
Where that answers, it takes one more step at each target on the port (a
DNS query, an HTTP request, a TLS ClientHello): the gateway's own
refusal, byte for byte as the gateway writes it, counts as closed; an
HTTP or TLS answer the gateway never gives itself fails the rule;
anything else is "not proven", a connection the gateway let through and
could not complete included (its proxy then sends an internal_error
alert, not access_denied). The gateway's TLS refusal is a 7-byte
access_denied alert that names no address, so a TLS server that answers
the probe's ClientHello with that same alert and closes also counts as
closed; few servers do. A refusal at once counts as closed only when the
probe sandbox's own audit log (read in full, every page) holds the egress
gateway's firewall_reject record of it for that address and port, in the
probe's window: from 3 seconds after the probe sandbox's newest verified
guest_attestation record (one gateway read of 2 seconds and a margin, on
the same worker's clock) to the read. The worker writes that record
before the create returns, and verify asks for the probe's run only 3
seconds after the create returned, so the probe's own tries come after
the window's start. If the log lost records at or after that
attestation record, no record counts. A record names no
protocol, so it counts only for a TCP try at an address and port tried
once. This needs egress attribution (SB_EGRESS_ATTRIBUTION_ENABLED, on by
default) and trusts the worker's record, as the worker is the wall
already. A known gap, until a fix to the gateway lands: the gateway
files a refusal under the sandbox that holds the source address when it
reads its list of refusals, not when the refusal happened, and it
forgets what it has filed when it restarts. So a refusal that the
address's last holder met can be filed under the probe sandbox, inside
the window, when the address changed hands just before a read, or when
the gateway restarted while the probe ran. The window's late start keeps
out the first case when the gateway reads on time and sandboxd writes
the record at once; nothing here keeps out the second. A refusal at once
with no such record, a guest that gives no document, or a guest of
another release than the CLI's is "not proven" (a skip). A pass proves
that the wall held for that guest at
that time, seen from inside; the worker enforces the wall, so it does
not prove the worker honest. On a pool without the customer's KMS key no
server checks the guest's agent, and the detail says so, unless the CLI
is a release build: it pins its release's toolboxd (linux/amd64) and
checks the agent PCR16 names against it, and another agent is "not
proven".

With the edge on (`edge.enabled`), two more rules check what clients of
the API host and sandbox links need. The domain and a random name under
it must resolve, from the machine verify runs on (or the DNS servers in
`--dns-server`), to the edge Service's load balancer (the gateways'
Service in cluster mode). A proxy in front fails on purpose: it breaks
SSH and raw TCP ports. In cluster mode the rule also takes the
AerolCluster's `edge.dnsCheck.alsoAccept` and `nat64Prefixes`, so a
private zone you listed passes. The certificate in the Secret the edge
mounts must name the domain and its wildcard and have 14 days or more
left. When `<domain>:443` answers from that machine, the certificate it
serves must be the Secret's: Caddy keeps serving the one before when it
refuses a reload. Verify asks kubectl for the Secret's `tls.crt` only
(jsonpath). kubectl itself receives the whole Secret from the API server,
`tls.key` included, and prints only `tls.crt`, so the key never reaches
the CLI but does reach kubectl on that machine. AerolVM writes no DNS
record and calls no DNS provider. Behind your own Gateway, or when verify
may not read the Service or the Secret, these rules skip.

When the certificate comes through acme-dns (`edge.acmeDNS`, cluster
mode), a third rule checks that `_acme-challenge.<domain>` is a CNAME to
the acme-dns account's `fulldomain`. Without it the first certificate and
every renewal fail. Verify asks kubectl for the login Secret's
`fulldomain` only; as above, kubectl receives the whole Secret, password
included, and the CLI never sees the password. The operator checks the
same record once a minute and reports it in the AerolCluster's
`EdgeACMEDNS` condition.

Two rules only report and never fail: each worker pool's privilege mode,
and each pool's runtimes with its Firecracker backend. The runtimes are the
ones the workers will offer, worked out from their own settings by the same
rule sandboxd uses. Workers of one pool that differ are listed apart.

One rule warns and never fails: the edge certificate's chain. A Secret
whose chain does not lead to a root that the machine running verify
trusts (a missing intermediate, a staging CA, a self-signed certificate)
is served like any other, and clients that do not trust its issuer fail.
A private CA that your clients trust gives the same warning, which is why
it is not a failure.

In pod mode (section 12), found from the worker pods' own settings, no pod
may be privileged at all. The rules that start "in pod mode" run in place
of the privileged worker namespace and the worker egress policy, and the
gateway rule runs in cluster mode only. The RuntimeClass rule dry-runs a
pod with no RuntimeClass in the sandbox namespace (`kubectl create
--dry-run=server`), and passes only if a ValidatingAdmissionPolicy that
covers that namespace refuses it, named in the refusal, and a control pod
that names one of the install's classes is admitted. The dry run makes
nothing, so `--no-probes` still runs it. If the dry run cannot answer, the
rule is "not proven", a skip. The probe then uses the runtimes
the install offers (`podMode.runtimeClasses`), and leaves out the egress
gateway's ports, which sandbox pods reach by design. Whether the network
plugin enforces NetworkPolicy at all is what the probe proves: with a
plugin that ignores it, the probe reaches the Kubernetes API and fails.

In cluster mode, one more probe sandbox checks the gateway walls on the
network, not only in the policy objects. Its own worker's gateway must
answer it, and no other worker's gateway may answer it on any of its
ports (the proxy, and DNS over UDP and TCP). The rule fails when the probe
makes a connection or gets a DNS reply. A port counts as closed only when
the try times out. A try refused at once proves neither: the refusal may
come from the other worker's pod, or from a network plugin that rejects
blocked packets instead of dropping them, so it reports "not proven". The
check proves something only for a worker that runs a sandbox pod, which
its gateway policy selects, before and after the probe. When no other
worker runs one, verify makes a second probe sandbox on another worker
(in another zone, when the workers span zones), holds it through the
probe, and deletes both after. After Ctrl-C it deletes them before it
exits; a second Ctrl-C stops it at once, and it names each probe sandbox
that may be left. Each probe sandbox also carries a 30-minute idle-destroy
timer, so the server deletes one verify could not (a second Ctrl-C, a
killed process). When that
sandbox cannot be made (no room, a quota, or it keeps landing on the
probe's own worker), or when the probe could not run, it reports "not
proven" as a skip, with the reason, never a pass. It tries at most nine
workers, the second probe sandbox's worker and those whose AerolNodes
report the most sandboxes first, and reads only those workers' sandbox
pods.

On a remote cell, the link rule reads each gateway's `/health` through
the API server's pod proxy (`pods/proxy`), on the agent container's port,
and its `cluster_link` state. For a gateway whose link is down, it reads
the last 500 lines of that gateway's agent log (`pods/log`) for its last
failed dial. On a cell made from Aerol's console, it reads the
`AerolCluster`'s `Enrolled` condition, which must be `True` with reason
`Linked`. A `/health` it cannot read is "not proven", never a pass.

<!-- verify-rules:start -->
- AerolVM pods found
- images signed by the AerolVM release workflow
- no folders mounted from the machine, except a split agent's read-only cgroup tree
- no Kubernetes API credential in the pods
- the operator's Kubernetes rights, listed: its token is worth admin of the namespaces it may make pods in
- a remote cell's gateways may only read and update their signing Secret and root ConfigMap
- a remote cell's gateways hold the link to the control cell
- no DNS provider token in the pods
- privileged containers only in the worker pods' runtime and agent
- each worker pool's privilege mode
- each worker pool's runtimes and Firecracker backend
- the worker namespace's Pod Security label is privileged
- in pod mode, the worker namespace enforces restricted Pod Security
- the release namespace enforces restricted Pod Security
- a NetworkPolicy limits the worker pods' egress
- in pod mode, the sandbox namespace enforces baseline or restricted Pod Security
- in pod mode, the worker's Kubernetes rights stop at pods in the sandbox namespace
- in pod mode, a NetworkPolicy limits what each sandbox pod reaches and who reaches it
- in pod mode, each worker's sandbox pods may reach only that worker's egress gateway
- in pod mode, a sandbox reaches its own worker's egress gateway and no other worker's
- in pod mode, the sandbox RuntimeClasses exist and an admission policy requires one
- a NetworkPolicy limits who reaches the worker pods
- a NetworkPolicy limits who reaches the servers
- worker machines allow IMDSv2 only, with a hop limit of 1
- the Gateway accepted every AerolVM route
- the sandbox-link listener passes TLS through
- the edge domain and its wildcard point at the edge's load balancer
- the edge certificate covers the domain and its wildcard, with 14 days or more left
- the edge certificate's chain leads to a root this machine trusts
- the _acme-challenge record points at the edge's acme-dns account
- a &lt;runtime&gt; sandbox cannot reach the worker, another pod or the Kubernetes API
<!-- verify-rules:end -->
