# BYOC lab: the split on one machine

This lab proves milestone M1 of `plans/managed-sandbox-plane.md`: "the
split works with only outbound 443, on one laptop". It runs two kind
clusters on Docker. It costs nothing and touches no cloud.

- **Cell A** is Aerol's side. It runs only the orchestrator: three
  servers, installed with `cluster.orchestrator.controlOnly.enabled`.
- **Cell B** is the customer's side. It runs the gateways and workers,
  installed with `cluster.orchestrator.remote`.
- **Three forwarders** (`edge.py`) stand in for Aerol's edge. Each listens
  on port 443 and passes bytes, untouched, to one of A's ports: the link,
  the join and the API.
- **A firewall on B's nodes** (iptables chain `BYOC-LAB`) stands in for
  the customer's firewall. Out of B go only replies, DNS and TCP 443.
  Nothing goes to A's nodes at all. So the only way from B to A is 443
  through the forwarders. DNS is let out by the port it was sent to:
  kind sends a node's lookups on to Docker's own DNS on a high port
  before the firewall sees them. Right after the firewall goes on, `up`
  checks that every node still looks up names, and stops with an
  `ENV:` message if one cannot. To let B out only through a proxy
  instead of 443, see "Only a proxy out" below.
- **Dex in cell B** stands in for the customer's own identity provider.
  B's identity file names it as the issuer and makes its group
  `byoc-lab-admins` an admin. The lab signs in as Dex's one user and
  makes B's first API token at a B gateway, as a customer does: a remote
  cell's servers make no client tokens.

```
kind cluster A                     kind Docker network          kind cluster B
servers x3, :7443 link  <- NodePort <- byoc-edge-link :443 <- gateways (link)
            :7003 join  <- NodePort <- byoc-edge-join :443 <- setup (remote join)
            :21212 API  <- NodePort <- byoc-edge-api  :443 <- B's operator
                                                              workers -> a gateway
```

## Run it

You need Docker, kind, kubectl, curl, python3, htpasswd and Helm 3.8 or
later, and perl. Give Docker about 4 CPUs, 8 GiB of memory, and about 36
GiB of free disk in Docker. The lab needs about 26 GiB of Docker's disk at
its peak, in the `upgrade` step, and a gate runner may stop a run that goes
under 8 GiB free. On macOS, Docker's disk is a file of fixed size, and the
host's `df` does not show it filling up, so the lab reads the free disk
inside Docker (`df` in a small container). `up` stops before it builds
anything when Docker has less than 36 GiB free (`BYOC_LAB_DISK_GB`), and
`upgrade` fails its first row before its second build when Docker has less
than 22 GiB free (`BYOC_LAB_UPGRADE_DISK_GB`): a lab that has been up for a
while may have less than it had at `up`. Set either to a smaller number on
a machine where less is enough, or to 0 to skip the check. The images
come from ECR Public, but for Dex's, kind's node image and the Dockerfiles'
frontend, which the lab pulls from mirror.gcr.io by digest. The build's
debian base must already be in Docker, by the digest packaging/images
pins: the lab pulls it from mirror.gcr.io when it can use that copy, and
stops before the build when it cannot, so the build never pulls it from
Docker Hub. The build runs on a buildx builder with the docker driver,
which reads Docker's own images: the current builder, else `default`. The
lab stops when neither is one.

The Dockerfiles keep their `# syntax` line. The lab gives the build its
mirror copy of that frontend (`AEROL_BUILDKIT_SYNTAX`, which
scripts/k8s-dev.sh passes on to scripts/build-images.sh). build-images.sh
refuses it with `--push`, so release images are built as before.

```
HELM=/path/to/helm integration-tests/byoc-lab/lab.sh /tmp/byoc-lab up check logs
integration-tests/byoc-lab/lab.sh /tmp/byoc-lab upgrade
integration-tests/byoc-lab/lab.sh /tmp/byoc-lab down
```

The first argument is a state folder. It holds each cluster's own
kubeconfig (never `~/.kube/config`), the Go build cache, Dex's config
with its random password and client secret, and `lab.txt`, which lists
each step as PASS or FAIL. The script exits non-zero when any step fails.

The state folder also keeps `owner-id`, a random id. The clusters it
makes carry that id on their control-plane node (label
`byoc-lab-owner`). `up` uses a cluster that already exists only when it
has this folder's id. `down` deletes only this folder's clusters, and a
cluster with no id (made by an older lab). So a second state folder
never works on the first one's clusters. When the lab cannot read a
cluster's id (its API does not answer, for example just after Docker
restarts), `up` stops and asks you to try again, and `down` keeps the
cluster and exits non-zero. `up` also stops before it builds anything
when another process listens on one of the lab's ports
(`BYOC_LAB_PORT_A`, `_B`, `_EDGE`, `_VARS`, `_DEX`, `_DEX2`, `_POD`), and
names the port. The port-forwards a run starts end with it, so the next
`up` finds these ports free.

The tokens and previews steps also run once at each B gateway pod alone,
so `lab.txt` names the pod behind each answer. Tokens go through a
port-forward to that pod. Previews go both ways: through a port-forward
(which arrives on the pod's loopback) and from a pod in B at the gateway
pod's own address. For each gateway, previews also note what its route
responder answers for the preview's name, its TLS listener's routes, its
route-lookup counters around each fetch, and which counters moved on each
B pod. Then the sandbox's own worker is asked alone, from a pod in B.
When a pod answers wrongly, `evidence/` in the state folder keeps
every B pod's and A server's log since the step began, and `lab.txt`
notes each pod's WARN and ERROR lines. Tokens (API, sandbox, fleet
ticket, Bearer values, JWTs) are blanked out of everything kept.

A create in any step that gets 503 with Retry-After is sent again after
the wait it asks for (30 s at most), up to 3 times, as the SDKs do. Each
create sends one `Idempotency-Key`, the same on each of its retries, as
the SDKs do too. Each retry is a NOTE in `lab.txt`.

## What each step checks

| Step | Passes when |
|---|---|
| `up` | Every node of both cells looks up names through its DNS once B's firewall is on (else `up` stops with an `ENV:` message). Both cells say Ready. B's operator reached A only through the API forwarder, with an enrollment token made on A. B's nodes run with B's identity file, which names Dex. B's admin makes B's first API token at a B gateway. Then every B node pins the gateways' root and has its first answer on the approved identity file (it needs an approval key for that) within `BYOC_LAB_ROOT_WAIT` (240 s, a whole number of seconds). Each poll asks every B node again, so a pod that restarts counts again, and it passes only when it lists a gateway, a worker, and as many B nodes as any poll before it. The PASS line gives the seconds that took: on a new remote cell, until then a call with an API token can get 503 with Retry-After. A node that never gets there fails, by name. |
| `only443` | A pod in B reaches A's link, join and API through the forwarders on 443, and reaches none of A's own ports. The link forwarder logged the gateways' connections. With B behind a proxy (below), it runs `onlyproxy` instead. |
| `members` | A lists every B gateway and worker as alive. |
| `create-exec` | A sandbox made through a B gateway runs a command. |
| `cli-signin` | The managed-cell guide's token path, with the `aerolvm` CLI built from this checkout (needs `go`). The guide's browser or device sign-in cannot be automated, so the step checks that a B gateway offers it: the gateway's discovery document lists an issuer with a CLI client. Then B's admin signs in with Dex, B's identity provider: Dex's password grant gives the same ID token that sign-in would. `aerolvm login --token-stdin` at a B gateway takes it, `aerolvm token create` makes an API token there, and that token alone makes a sandbox through a B gateway that runs a command. The CLI runs with `PATH` and `HOME` only, and keeps its login in a folder of its own under the state folder. |
| `failover` | A create works after A's Raft leader pod is deleted, and again after a B gateway pod is deleted. |
| `drain` | A worker holding a sandbox is decommissioned through the link. It leaves, B has its minimum of Serving workers again besides the drained one (B's phase counts only gateways and servers), and a create works. |
| `previews` | B's gateways run the chart's edge (`edge.enabled`, domain `byoc.test`, a self-signed issuer). A server in a sandbox on port 8080 gets a URL, and the URL answers through the edge. A pod in B fetches it from the gateway Service, so the connection reaches a gateway pod's own address, as one from a load balancer does. A port-forward would bring it in on the pod's loopback, and the gateway answers every loopback arrival itself (its TLS listener's first route), so it never reaches the sandbox's worker: the report notes that answer but does not check it. |
| `abandoned` | The worker holding a sandbox is deleted on A with force while its pod still runs, so the sandbox is left on a deleted node. A DELETE through a B gateway answers 204: the gateway runs it and sends it to A as its own proposal, and its log has the audit line naming the caller. Then a GET and a second DELETE answer 404, the sandbox's preview URL (a port exposed before the delete) first answers 503 (the orphaned placement is in flux), then ends in 404 (no route). Each answer must carry a known body: the gateway's own router's ("sandbox is moving; retry", "not found") with ingress proxy routing, or the edge's ("Sandbox placement in flux", "Sandbox not found") without it. Then the worker's AerolNode and pod go, and a new worker serves: B has its minimum of Serving workers besides the deleted one. The report notes how long the sandbox's container still ran after the 204: sandboxd does not act on its own node's deletion, so it runs until the operator retires the pod. |
| `upgrade` | A second build, in two rollouts, as a managed cell takes it: A's servers first, then B's data plane in the customer's window. A's `spec.version` is raised alone first: A's operator starts nothing (A's leader shows no rollout to the new build), and an `UpgradeNotStarted` event on A's `AerolCluster`, from after the change, names `spec.orchestrator.controlOnly.upgradeFromMin`. Then `upgradeFromMin` is set to the release B runs: A's servers move by a servers-only rollout, A's `ServersOnlyUpgrade` condition is `True`, and B's nodes stay. Then the lab makes the fleet manager's calls on A's leader: it finalizes the servers-only rollout and starts a data-plane rollout to the same build. B's nodes follow it. B's own `spec.version` is never raised, and B rolls nothing back. |
| `logs` | Not a check. Every B pod's and A server's log since `up` began (`up` keeps its start in the state folder's `run-start`, so `logs` run on its own keeps them all) goes to `evidence/logs` in the state folder, tokens blanked out, and `lab.txt` notes each B pod's token and routing counters. Run it before `down`, which takes the logs with the clusters. |

`check` runs every step but `upgrade`, which builds a second set of
images and takes longer. With B in pod mode (below), `previews` and
`abandoned` print SKIP: pod mode has no edge.

## Delay and loss between the cells

Two more steps measure the link under a slow or lossy network (plan
Phase 1 item 0). Run them on cells that are up:

```
BYOC_LAB_NETEM="delay 20ms loss 1%" integration-tests/byoc-lab/lab.sh /tmp/byoc-lab netem latency
BYOC_LAB_NETEM= integration-tests/byoc-lab/lab.sh /tmp/byoc-lab netem
```

| Step | What it does |
|---|---|
| `netem` | Puts `BYOC_LAB_NETEM` (`tc netem` arguments) on each forwarder. A packet crosses a forwarder once each way, so `delay 20ms` adds 40 ms to a round trip. Empty takes it off. |
| `latency` | `BYOC_LAB_SAMPLES` (20) creates through a B gateway, each with one command. It prints create and command p50 and p99, the capacity pushes A's leader took, refused pushes, failovers and B's "not leader" answers. It passes when every call worked, A took at least 80 % of one push per worker per 5 s, refused none, and nothing failed over. |

## Pod mode in a long cut

A customer whose cluster allows no privileged pod runs B in pod mode
(plan Phase 6 item 5). Each sandbox is then a pod of its own. A sandbox
with `failover.policy: recreate` holds a lease that its worker renews only
when A's leader answers. On a remote cell the lease is 60 s, half the
120 s dead-owner grace. When the link is down past the lease, toolboxd
ends the sandbox so it never runs in two places. The sandbox comes back
under its ID, fresh from its image, once the link is back. A sandbox with
no policy has no lease and keeps running.

Set up B in pod mode, then cut the link for each length below:

```
BYOC_LAB_INSTALL=pod HELM=/path/to/helm integration-tests/byoc-lab/lab.sh /tmp/byoc-lab up
BYOC_LAB_CUT=20 integration-tests/byoc-lab/lab.sh /tmp/byoc-lab podcut
BYOC_LAB_CUT=90 integration-tests/byoc-lab/lab.sh /tmp/byoc-lab podcut
BYOC_LAB_CUT=180 integration-tests/byoc-lab/lab.sh /tmp/byoc-lab podcut
BYOC_LAB_CUT=90 BYOC_LAB_CUT_MODE=drop integration-tests/byoc-lab/lab.sh /tmp/byoc-lab podcut
```

To take a worker's own agent down past the lease instead of the link:

```
integration-tests/byoc-lab/lab.sh /tmp/byoc-lab agentcut
```

The pod-mode B uses kind's `runc` RuntimeClass, because kind has no
gVisor. Pod mode has no edge, so `previews` and `abandoned` print SKIP.
Each sandbox pod is pulled by B's own nodes, which pull nothing in the
lab, so `up` loads the sandbox image (`BYOC_LAB_IMAGE`) into B first.

| Step | What it checks |
|---|---|
| `podcut` | S1 (`failover.policy: recreate`) and S2 (no policy) are made, each with a file in it. S1's pod holds the 60 s lease and S2's pod none. The cut goes first in B's firewall chain, so open link sessions break too. `reject` sends a reset; `drop` makes a black hole. While the cut is on, a pod in B no longer reaches A's link. What passes depends on the cut's length. **A third of the lease or less (20 s):** S1 lives on, keeps its file and stays in the same pod. **The lease plus 5 s or more (90 s, 180 s):** S1's pod ends by its lease with exit 75 and toolboxd's `aerolvm:` message, 45-68 s into the cut. After the cut, S1 answers under its ID again within `BYOC_LAB_HEAL` (240 s), fresh with no file, from a new pod. **In between:** a NOTE, no PASS or FAIL. **Every length:** S2 runs through the cut in the same pod and keeps its file, and S1 never has two live pods at once. One exec on S2 through a B gateway, 10 s into the cut, goes in the report as a NOTE. |
| `uncut` | Takes podcut's firewall rules off B's nodes, if a killed run left them on. The run that put them on takes them off itself when it ends, also on Ctrl-C. A second lab.sh on the same state folder (`logs` in another terminal) leaves them alone. |
| `agentcut` | #2249: a worker's own sandboxd is down longer than the pod lease, as on an upgrade whose pull step was skipped or a new version that crash-loops. S1 (`failover.policy: recreate`) and S2 (no policy, on S1's worker if one of three creates puts it there) are made, each with a file in it. The step stops B's operator and sets the agent container of S1's worker pod to an image that cannot be pulled, so the kubelet stops the agent and cannot start it again. After `BYOC_LAB_AGENT_DOWN` seconds (70–90, default 90: past the 60 s lease, with 30 s left for the agent's own start before the 120 s dead-owner grace) it puts the image and the operator back. S1's pod ends by its lease with exit 75 while the agent is down. Once the agent is back and ready, S1 answers under its ID again within `BYOC_LAB_HEAL` (240 s), fresh with no file, from a new pod, and the API shows it `started` with reason `failover`. S2 runs through it in the same pod and keeps its file. S1 never has two live pods at once. The new agent counts one pod lease end and one `started` lease restart. |
| `agentback` | Puts back the agent image and B's operator, if a killed agentcut left them out. The run that took them out puts them back itself when it ends, also on Ctrl-C. A second lab.sh on the same state folder leaves them alone. |

`podcut` deletes S1 and S2 when it ends, also when the run is stopped
part way. With `BYOC_LAB_KEEP=1` it keeps them and prints their IDs in a
NOTE (the state folder's `podcut-sandboxes` names them too), so you can
look at a failed S1. `down` removes them with the cluster.

The 180 s cut runs past the 120 s grace: A sees every B worker die at
once, and its brake holds the moves. The 90 s cut stays inside it.

## Only a proxy out

Many banks let traffic out only through an HTTP CONNECT proxy (#2128).
Set `BYOC_LAB_EGRESS=proxy` at `up` to run B that way. It works with
either install mode.

```
BYOC_LAB_EGRESS=proxy HELM=/path/to/helm integration-tests/byoc-lab/lab.sh /tmp/byoc-lab up check logs
```

- **The proxy** (`proxy.py`, container `byoc-proxy` on the kind network,
  port 3128) stands in for the customer's proxy. It opens a tunnel only
  to port 443, and logs each tunnel's target. It logs no header, so a
  proxy password never lands in its log.
- **B's firewall** lets B's nodes out only to the proxy's port: not to
  443 anywhere, and not to the forwarders. Replies, DNS and B's own nodes,
  pods and Services still pass.
- **B's install** sets `cluster.orchestrator.remote.proxy.url`. So the
  gateways' links, the joins and B's operator all go through the proxy.
  Each runs its own TLS inside the tunnel, so the proxy sees only the
  host and port.
- **The API's forwarder serves TLS** in this mode, as Aerol's real API
  does. `HTTPS_PROXY` covers only `https://` URLs, so an `http://` API
  would need a straight path, which this firewall shuts. The certificate
  is self-signed for the name `byoc-edge-api` and made again at each
  `up` (this needs `openssl`). B's operator trusts it by `caBundleSecret`,
  not `insecureAPI`. B never looks the name up: the proxy does.
- **The workers' egress policy** opens the proxy's address
  (`networkPolicy.extraEgressCIDRs`), not the join forwarder's.
- **A sandbox's image** comes through the proxy too, if the worker's
  pull takes `HTTPS_PROXY`. The proxy's tunnels then name the registry.
- `podcut` cuts the proxy as well as the forwarders, as the proxy is B's
  only way out. `logs` keeps the proxy's log in `evidence/logs/proxy.log`.

| Step | Passes when |
|---|---|
| `onlyproxy` | A pod in B reaches the proxy, and reaches neither the forwarders nor A's own ports straight. The proxy opened tunnels to the link, the join and the API. Every connection each forwarder took came from the proxy's address, none straight from a B node. A NOTE lists every tunnel's target and count, and the proxy's refusals. |

The other steps run as before. `members` and `create-exec` passing in
this mode show that the link and the joins work through the proxy.

## An idle trial's size: trial-idle.sh

`trial-idle.sh` measures what an idle trial cell's one server uses, to
size a trial (the runbook's "A trial's size",
setup/runbooks/kubernetes.md). It sources `lab.sh` for its functions
but makes a kind cluster of its own, `aerolvm-trial-idle`, so it never
touches the lab's cells. It makes cell A a trial: one control-only
server, caps 50 and 2, no workers.

```
HELM=/path/to/helm integration-tests/byoc-lab/trial-idle.sh /tmp/trial-idle up
integration-tests/byoc-lab/trial-idle.sh /tmp/trial-idle sample 30
integration-tests/byoc-lab/trial-idle.sh /tmp/trial-idle report
integration-tests/byoc-lab/trial-idle.sh /tmp/trial-idle down
```

- `up` builds the images, makes the cluster and cert-manager, installs
  the trial with the chart's default server size, and waits until it is
  Ready. It needs about 20 GiB free in Docker (`TRIAL_IDLE_DISK_GB`) and
  port 31541 (`TRIAL_IDLE_PORT`).
- `sample [minutes]` reads, with 10 seconds between samples, the server
  pod's CPU time and memory from its cgroup on the kind node, sandboxd's
  Go heap from `/debug/vars`, the size of its data folder and its
  restarts, into `samples.csv`. It records the node's arch. A read that
  fails leaves its fields empty, and sampling goes on.
  `TRIAL_IDLE_EVERY` sets the seconds between samples (10), and
  `TRIAL_IDLE_SAMPLES` stops it after that many samples, if sooner.
- `report` prints CPU (p50, p95, max), the working set (memory.current
  less inactive files), the heap and the data folder, and the sizes they
  give. CPU: request p95 x 1.5 (10m at least), limit 1. Memory: the peak
  x 1.3 (64Mi at least), times four for a trial in use, as both the
  request and the limit. A request under the limit would make the
  trial's only server the first pod evicted when its machine runs short.
- `down` deletes the cluster only when its owner id is this state
  folder's. Unlike `lab.sh down`, it keeps a cluster with no owner id.

It measures the server alone, idle, on kind. A trial in use, with
workers and sandboxes, uses more.

## What it does not prove

- **Real network paths.** The forwarders and the firewall are local
  stand-ins. The paid spike (plan Phase 1 item 0) measures a real
  cross-cloud link.
- **The enrollment service.** B's operator uses an API token made on A
  with role `enrollment`, which calls only what a remote cell's operator
  needs. The lab makes it by hand; Phase 5's enrollment service will make
  and renew it.
- **The approved identity file (Phase 4i).** B's identity file comes from
  B's own Helm values (`identity.file.existingConfigMap`). In the design,
  Aerol proposes it on A and B's admin approves it at a B
  gateway. That path is not built yet (#2168); the lab moves to it when it
  lands.
- **Fetching the issuer's keys.** The identity file gives Dex's keys in a
  `jwks_file`, read from Dex once when B is installed. So no B node
  fetches them from Dex's `https` URL, and the lab needs no certificate
  for Dex. A real issuer is fetched over HTTPS.
- **TLS on the API.** The lab's API forwarder passes plain HTTP, so B's
  install sets `insecureAPI: true`. Aerol's real API entry serves HTTPS.
  With `BYOC_LAB_EGRESS=proxy` the forwarder serves TLS, but with a
  self-signed certificate, not one from a public CA.
- **A real proxy.** `proxy.py` asks for no login and does not inspect
  TLS. A proxy that inspects TLS breaks the link by design: the
  customer must exempt Aerol's hosts.
- **A wrapped data ring.** B holds its own key ring, apart from A's, but
  the lab has no key store, so B's install sets `insecureDataRing: true`
  and the operator makes a plain ring. A real install sets
  `dataRing.wrappedKeySecret` and `dataRing.keyStoreSecret`. A's servers
  are not a stand-in: they hold the control ring alone, as a real cell's
  do, and the lab leaves `controlOnly.insecureSharedRing` off.
- **Role pins.** The lab has one CA, A's own, which signs every role, so
  B's install sets `insecureNoRolePins: true` and its nodes join with
  tokens. A real install sets `cluster.externalCA` with `rolePins`: the
  customer's root signs one CA for the orchestrator and one for the
  gateways and workers, and every node checks which may sign which role.
  Only a lab runs a remote cell without pins.
