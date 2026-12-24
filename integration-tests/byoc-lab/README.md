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
  through the forwarders.

```
kind cluster A                     kind Docker network          kind cluster B
servers x3, :7443 link  <- NodePort <- byoc-edge-link :443 <- gateways (link)
            :7003 join  <- NodePort <- byoc-edge-join :443 <- setup (remote join)
            :21212 API  <- NodePort <- byoc-edge-api  :443 <- B's operator
                                                              workers -> a gateway
```

## Run it

You need Docker, kind, kubectl, curl, python3 and Helm 3.8 or later.
Give Docker about 4 CPUs and 8 GiB of memory.

```
HELM=/path/to/helm integration-tests/byoc-lab/lab.sh /tmp/byoc-lab up check
integration-tests/byoc-lab/lab.sh /tmp/byoc-lab upgrade
integration-tests/byoc-lab/lab.sh /tmp/byoc-lab down
```

The first argument is a state folder. It holds each cluster's own
kubeconfig (never `~/.kube/config`), the Go build cache and `lab.txt`,
which lists each step as PASS or FAIL. The script exits non-zero when any
step fails.

## What each step checks

| Step | Passes when |
|---|---|
| `up` | Both cells say Ready. B's operator reached A only through the API forwarder, with a token made on A. |
| `only443` | A pod in B reaches A's link, join and API through the forwarders on 443, and reaches none of A's own ports. The link forwarder logged the gateways' connections. |
| `members` | A lists every B gateway and worker as alive. |
| `create-exec` | A sandbox made through a B gateway runs a command. |
| `failover` | A create works after A's Raft leader pod is deleted, and again after a B gateway pod is deleted. |
| `drain` | A worker holding a sandbox is decommissioned through the link. It leaves, B has its minimum of Serving workers again besides the drained one (B's phase counts only gateways and servers), and a create works. |
| `previews` | B's gateways run the chart's edge (`edge.enabled`, domain `byoc.test`, a self-signed issuer). A server in a sandbox on port 8080 gets a URL, and the URL answers through the edge. |
| `abandoned` | The worker holding a sandbox is deleted on A with force while its pod still runs, so the sandbox is left on a deleted node. A DELETE through a B gateway answers 204: the gateway runs it and sends it to A as its own proposal, and its log has the audit line naming the caller. Then a GET and a second DELETE answer 404, the sandbox's preview URL (a port exposed before the delete) first answers the 503 "in flux" route the orphaned placement gets, then ends in the edge's own 404 "Sandbox not found", the worker's AerolNode and pod go, and a new worker serves: B has its minimum of Serving workers besides the deleted one. The report notes how long the sandbox's container still ran after the 204: sandboxd does not act on its own node's deletion, so it runs until the operator retires the pod. |
| `upgrade` | A second build. Only A's `spec.version` is raised. A's servers and B's nodes both move to it. B, still asking for the old version, rolls nothing back. |

`check` runs every step but `upgrade`, which builds a second set of
images and takes longer.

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

## What it does not prove

- **Real network paths.** The forwarders and the firewall are local
  stand-ins. The paid spike (plan Phase 1 item 0) measures a real
  cross-cloud link.
- **The enrollment service.** B's operator uses an API token made on A
  with role `enrollment`, which calls only what a remote cell's operator
  needs. The lab makes it by hand; Phase 5's enrollment service will make
  and renew it.
- **TLS on the API.** The lab's API forwarder passes plain HTTP, so B's
  install sets `insecureAPI: true`. Aerol's real API entry serves HTTPS.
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
