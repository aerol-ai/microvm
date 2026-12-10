# Runbook: Egress gateway (hostname egress filtering)

Use this when a `SandboxdEgress*` alert fires, when hostname-filtered creates
answer `503 egress_gateway_unavailable`, or when a sandbox reports
`egress_status: held` or `unavailable`.

Sandboxes whose `network_allow_out` names a hostname (`pypi.org`,
`*.github.com`, `api.example.com:8443`) run in gateway mode. Their DNS and
their port 80/443 traffic go through the `aerolvm-egress-gateway` systemd
unit, which owns the `inet aerolvm_egress` nft table, a filtering DNS
resolver and an SNI/Host proxy. sandboxd drives it over a root-only UDS
(`/run/aerolvm/egress-gateway.sock`). Design:
`plans/egress-domain-filtering.md`.

**Everything here fails closed.** When the gateway is away, gateway-mode
sandboxes are held with no egress at all; they never fall back to
unfiltered egress. CIDR-only policies, block-all and sandboxes without lists
do not use the gateway and are unaffected by every alert below.

## Alerts

| Alert | Meaning |
|---|---|
| `SandboxdEgressGatewayDown` | No live gateway for 1 minute on a node with gateway-mode sandboxes. |
| `SandboxdEgressTableLost` | The gateway found its nft table missing and rebuilt it. |
| `SandboxdEgressAttachFailures` | sandboxd failed to attach more than 2 sandboxes in 10 minutes. |
| `SandboxdEgressSandboxesHeld` | Sandboxes have been held without egress for 10 minutes. |
| `SandboxdEgressAuditDropped` | The gateway's audit ring overflowed; audit records are missing. |
| `SandboxdEgressOperatorConfigDrift` | Nodes run different operator files. |
| `SandboxdEgressOperatorConfigReloadFailed` | An operator file edit did not validate. |
| `SandboxdEgressProfileApplyFailing` | A changed egress profile, org profile or built-in version could not be applied to some sandboxes; they are held. |
| `SandboxdEgressSelfTestFailing` | Probe traffic sent through the redirect never reached the gateway; the node refuses hostname-filtered creates. |

## Severity

| Severity | Criteria |
|---|---|
| SEV-2 | Gateway down on several nodes, or a cluster with no ready gateway (every hostname-filtered create is refused). |
| SEV-3 | One node's gateway is down or flapping; other nodes take new creates. |
| SEV-4 | Audit drops only; enforcement is unaffected. |

## Metrics

Read them from `GET /v1/metrics` on the node (see the README's standard
evidence commands) or the "Egress gateway" row of the D7 Ingress &
Networking dashboard (`setup/grafana/d7-ingress-networking.json`).

| Metric | Meaning |
|---|---|
| `aerolvm_egress_gateway_up` | 1 while sandboxd has a live, synced gateway connection. |
| `aerolvm_egress_gateway_heartbeat_age_seconds` | Time since the last gateway heartbeat (every 5s when healthy). |
| `aerolvm_egress_gateway_sync_age_seconds` | Time since sandboxd last replaced the gateway's whole state; `-1` = never. |
| `aerolvm_egress_fqdn_sandboxes` | Gateway-mode sandboxes the gateway is filtering. |
| `aerolvm_egress_held_sandboxes` | Gateway-mode sandboxes held without egress. |
| `aerolvm_egress_denied_total{key=<reason>}` | Denials by reason. Exact even when audit events drop. The label is the reason only, never a sandbox, address or host. See [RefusedCallers](#refusedcallers) for `unknown_source` and `binary_unknown`, and [UnattributedRejects](#unattributedrejects) for `firewall_reject_unattributed`. |
| `aerolvm_egress_attach_failed_total` | Failed attaches (each one a 503 create or a held sandbox). |
| `aerolvm_egress_layout_lost_total` | Table rebuilds after the nft table vanished. |
| `aerolvm_egress_profile_apply_failed_total` | Sandboxes a changed egress profile could not be applied to (each one held until the next pass succeeds). |
| `aerolvm_egress_audit_dropped_total` | Audit events lost to ring overflow. |
| `aerolvm_egress_dns_queries_total` | Queries reaching the filtering resolver; `rate()` is the DNS QPS. |
| `aerolvm_egress_proxy_connections` | Connections the proxy holds open now. |
| `aerolvm_egress_selftest_ok` | 0 while some sandbox bridge fails its self-test. |
| `aerolvm_egress_selftest_failures_total` | Failed self-test runs. |
| `aerolvm_egress_proxy_connections_cap` | The node-wide proxy connection cap: `SB_EGRESS_PROXY_MAX_CONNS`, or, when that is unset, as many connections as the gateway's memory limit holds (16384 with no limit). |

The capacity heartbeat (`GET /v1/capacity`) also carries
`egress_gateway_ready`. In a cluster, placement sends hostname-filtered
creates only to nodes where it is true.

## GatewayDown

1. Is the unit running?

   ```bash
   sudo systemctl status aerolvm-egress-gateway.service aerolvm-egress-gateway.socket
   sudo journalctl -u aerolvm-egress-gateway --since "30 minutes ago" --no-pager
   ```

2. Common causes in the gateway log:
   - `operator file` errors: `SB_EGRESS_OPERATOR_FILE` failed validation at
     startup. Fix the file (the error names the field) and restart the unit.
   - `bind` / `address already in use`: something else holds the DNS or
     proxy port (`SB_EGRESS_DNS_PORT`, default 53054;
     `SB_EGRESS_PROXY_PORT`, default 15080).
   - `nft` permission errors: the unit lost `CAP_NET_ADMIN`. Compare the
     unit file with `packaging/aerolvm-egress-gateway.service`.
3. Is sandboxd allowed on the socket? The gateway accepts only root peers in
   the `sandboxd.service` cgroup. sandboxd logs
   `egress gateway not ready` with the reason; a `peer` error there means
   sandboxd runs under a different unit name (set `SB_EGRESS_PEER_CGROUP`).
4. Restart the gateway. Its restart is a short fail-closed pause for
   gateway-mode sandboxes; sandboxd re-syncs within 5 seconds of it coming
   back and releases the holds:

   ```bash
   sudo systemctl restart aerolvm-egress-gateway.service
   ```

5. Verify: `aerolvm_egress_gateway_up` is 1, `aerolvm_egress_held_sandboxes`
   returns to 0, and sandboxd logs `egress gateway ready`.

## TableLost

The gateway checks its table every heartbeat. When it is gone, the gateway
rebuilds it in one batch and re-applies its state, and sandboxd holds every
gateway-mode sandbox until a full re-sync confirms them. The exposure is one
heartbeat interval, and it is a fail-closed exposure: without the table the
sandbox's traffic hits the host firewall's hold rule, not the internet.

Find what flushed nftables:

```bash
sudo journalctl --since "1 hour ago" --no-pager | grep -iE 'nft|firewalld|ufw|iptables'
sudo nft list tables
```

Firewall managers (firewalld, ufw, a config-management run that does
`nft flush ruleset`) are the usual cause. Exclude the `inet aerolvm_egress`
table from them.

## AttachFailures

sandboxd logs each failure with the sandbox id. Group them:

```bash
sudo journalctl -u sandboxd --since "30 minutes ago" --no-pager | grep -E 'egress'
```

- `egress gateway unavailable` or `version mismatch`: see GatewayDown. A
  version mismatch means sandboxd and the gateway are two protocol versions
  apart; upgrade the gateway unit to the sandboxd build.
- `learned_cap`: a sandbox reached its learned-destination cap. Check the
  policy for very broad wildcards.
- Anything else from `nft`: capture `sudo nft list table inet aerolvm_egress`
  and the gateway log, then restart the gateway.
- `pause container for the sandbox's network rules` (Docker engine, no
  pause pool slot): a create with rules starts a pause container of its own
  and fails closed when it can't. `pull pause image` means the node can't
  reach `SB_DOCKER_NETNS_POOL_PAUSE_IMAGE`; point it at a mirror. A leftover
  `aerolvm-netns-sb-<id>` whose sandbox is gone is removed at the next
  sandboxd start; `sudo docker rm -f` it sooner if it holds an address you
  need.

## SandboxesHeld

A held sandbox has no egress. `GET /v1/sandboxes/{id}` shows
`egress_status: held` (attach failed, or the policy is invalid) or
`unavailable` (the gateway was down or its table was lost). Holds lift on
the next successful attach: when the gateway recovers, on sandbox start, or
on the reconcile pass. A hold that does not lift while
`aerolvm_egress_gateway_up` is 1 points at that sandbox's policy; the
sandboxd log names the reason.

## ProfileApplyFailing

When an egress profile changes, every node re-applies it to its own
sandboxes that reference it, at most `SB_EGRESS_PROFILE_APPLY_QPS` (default
50) per second, every 10 seconds and at once on the node that took the
change. A sandbox the new profile can't be applied to is shut: its
`egress_status` reads `held`, and the pass retries it every 10 seconds.

1. The sandboxd log line `egress: profile change not applied` names the
   sandbox and the error.
2. `profile_unavailable` holds mean a referenced profile couldn't be read.
   In a cluster, check that this node reaches the server tier. A profile
   that is gone keeps the sandbox held until its owner changes the
   sandbox's `egress_profiles` with `PUT /v1/sandboxes/{id}/network/policy`.
   A sandbox pinned to a built-in profile version newer than this node's
   build (`builtin:<name>@<date>`, after a failover in the middle of a
   rolling upgrade) is held the same way, running block-all with
   `egress_status: unavailable`; finish the upgrade and it lifts within 10
   seconds.
3. `org_profile_invalid` holds follow an operator file edit: an `org:`
   profile that sandboxes on this node reference was removed, or grew so
   that some sandbox's allow list and profiles together pass 1024 hostname
   entries. Put the profile back or shrink it, ship the file to every node,
   and the next pass lifts the hold. Nothing checks an edit against the
   sandboxes using it before it lands, so review `org_profiles` changes
   against what references them.
4. Other errors are the same as attach failures; see
   [AttachFailures](#attachfailures).

## AuditDropped

The gateway buffers audit events in a ring (`SB_EGRESS_AUDIT_BUFFER`) and
drops the oldest when sandboxd does not drain it in time, typically while
sandboxd restarts or during a denial storm from one sandbox. Enforcement is
unaffected and `aerolvm_egress_denied_total` stays exact. Raise
`SB_EGRESS_AUDIT_BUFFER` if drops recur outside sandboxd restarts, and look
at `aerolvm_egress_denied_total` by reason for a sandbox retrying a denied
host in a tight loop.

## RefusedCallers

Two reasons on `aerolvm_egress_denied_total` mean the gateway turned a
caller away because it could not tell who the caller was:

- **`unknown_source`:** the connection or DNS query came from an address
  that is not a sandbox this gateway serves. The gateway answers `403` on
  the proxy and `REFUSED` on DNS. Both count here (DNS queries counted from
  this release on). The audit stream has no record of them: there is no
  sandbox to file them under.
- **`binary_unknown`:** the caller is a sandbox, but a per-binary rule
  covers the destination and the gateway could not tell which program
  opened the connection (see [PerBinaryRules](#perbinaryrules)). A pod-mode
  gateway counts every connection a per-binary rule covers here: it cannot
  trace programs at all.

There is no alert on these: no baseline from live runs says how many are
normal yet. A short burst of `unknown_source` right after a gateway
restart is normal: until sandboxd syncs it again, the gateway does not
know every sandbox it serves. A steady `unknown_source` rate is worth a
look:

1. **Pod mode (Kubernetes).** Each worker's gateway serves only the sandbox
   pods its own worker made. A steady `unknown_source` on one worker means
   pods it did not make can reach its gateway, so the per-worker network
   policy is not keeping workers' sandboxes apart. On EKS, check that sandbox
   pod names are unique before their last hyphen (the docs' pod-mode page,
   "On EKS"), and run `aerolvm k8s verify`.
2. **VM mode.** The firewall drops traffic to the gateway's ports from any
   address that is not a gateway-mode sandbox before it reaches the
   gateway, so a steady rate there points at a firewall that is out of step
   with the gateway. Check [TableLost](#tablelost) and the gateway log.

The gateway does not cap or slow callers it cannot place; each is answered
and closed, and the proxy's drain of a refused connection has its own small
bound.

## UnattributedRejects

`aerolvm_egress_denied_total{key="firewall_reject_unattributed"}` counts
connections the firewall refused (another port or protocol) that the gateway
did not put in any sandbox's audit log. The refusal still happened; only
the audit record is missing. Each refusal is counted once, under
`firewall_reject` or here, whichever the gateway decided first.

The firewall notes each refused flow with its source address, and the
gateway reads those notes every 2 seconds. Addresses are reused as
sandboxes come and go, so the gateway files a note under the sandbox that
held the address when the packet was sent, never under whoever holds it at
the read. It keeps that history only in memory. A sandbox that has left
keeps its notes only when sandboxd detached it while it still had its
address: a destroy on every runtime except a Docker container with no
pause netns (below), and a running sandbox moved off a hostname policy. A
note is counted here instead when it can't be placed for sure:

- the address changed hands within about 50 ms of the packet, or a slow
  read of the notes (on a node with very many of them) left the time too
  unsure;
- sandboxd detached the sandbox only after its address was freed, so the
  note could be the next sandbox's. That is a Docker container with no
  pause netns (every gVisor sandbox on Docker) at a destroy, stop, die or
  OOM, and any detach that failed and was retried (every 5 s);
- the address passed to a new sandbox before the old one was detached, or
  a sandboxd Sync dropped the sandbox or moved it to another address;
- the gateway restarted, and the packet was sent before sandboxd synced it
  again;
- the address was reused by more than 64 sandboxes within 2 minutes (the
  gateway keeps only the newest 64).

A known gap: when an address is freed before its sandbox's detach lands,
the gateway still takes the old sandbox as the holder until then. A note
the next sandbox at that address makes in that time, read before the
detach lands, goes to the old sandbox's audit log, not here. The time is
the rest of the teardown after a destroy, the handling of Docker's die
event after a stop, crash or OOM, and 5 s or more after a failed detach.
TODOS.md tracks the fix.

A short burst after a gateway restart is normal, and so is a small rate on
a node that runs Docker containers without a pause netns. A steady rate
otherwise points at sandboxes that reach a recycled address before the old
sandbox's detach lands: check the attach and detach errors in the sandboxd
log ([AttachFailures](#attachfailures)).

## SelfTestFailing

At gateway startup, after every gateway restart, and when a bridge first
appears, sandboxd checks each sandbox bridge. It builds a throwaway netns
(`aerolvm-egprobe<N>`) joined to the bridge by a veth, with the reserved
address `169.254.250.<N+1>`, sends one DNS query and one TCP connect to port
443 through the redirect, and asks the gateway whether both arrived. The
sandboxd log line `egress gateway self-test failed` names the bridge and the
cause:

- `redirected traffic did not reach the gateway`: the host's input path
  drops it. ufw, firewalld or a hardened AMI with an INPUT policy of DROP
  are the usual causes. Allow TCP and UDP to `SB_EGRESS_DNS_PORT` (default
  53054) and TCP to `SB_EGRESS_PROXY_PORT` (default 15080) arriving on the
  sandbox bridges (`docker0`, `aerolvm0`) and, on a Firecracker node, the
  TAP devices (`fctap*`).
- `bridge-nf-call-iptables is not 1`: load `br_netfilter` and set the
  sysctl; sandboxd sets it at startup, so something reset it.
- `carries IPv6`: the gateway redirects IPv4 only, so a bridge with a global
  IPv6 address cannot be filtered. Disable IPv6 on the sandbox bridge.

A bridge that does not exist yet (containerd's `aerolvm0` before the first
sandbox) is not a failure; it is tested once it appears. Failed bridges are
retried with backoff up to every 5 minutes, and immediately on the next
sandboxd or gateway restart.

## Firecracker

Firecracker guests reach the gateway through their TAP devices
(plans/egress-domain-filtering.md Phase 4). Each guest sits on its own /30
behind `fctapN`, and the redirect lands on that TAP's host address, so
sandboxd hands the gateway the whole TAP pool (`SB_FIRECRACKER_TAP_BASE_CIDR`)
as one bridge named `fctap` and the gateway binds its listeners on
`0.0.0.0` instead of one address per bridge. The input guard in the
`aerolvm_egress` table keeps those ports closed to every source that isn't a
gateway-mode sandbox; the DNS filter and proxy also refuse any source they
don't know. The pool's CIDR also scopes the node-wide floor and control-port
guard to the guests.

- **Prerequisite:** the guest firewall (`AEROLVM-FC`, see TODOS.md "Audit
  Firecracker outbound NAT path"). Without it the driver can't hold a guest
  shut while it attaches, so every egress option on Firecracker is 501.
- **Identity:** strict `rp_filter` on each TAP drops a guest that sends from
  another guest's address, so the source IP the gateway keys on can't be
  forged.
- **Stopped guests** keep their slot and IP, so a gateway-mode guest is shut
  (block-all on its IP, in the block sets: see BlockSets) when it stops, and Start re-attaches
  it before lifting that. A gateway restart while it is stopped can't leave a
  resumed guest unfiltered.
- **No self-test for the TAPs:** there is no bridge to join a probe to. Guest
  traffic meets the same redirect and the same wildcard listeners the
  container bridges' probes exercise; the routed path itself is covered by
  `TestKernelTapPool` (internal/egress/gatewayd).
- **Checks:** `ss -lntu | grep -E ':(53054|15080)'` shows `0.0.0.0`;
  `nft list set inet aerolvm_egress fqdn_src` lists the guest IPs in gateway
  mode; `sysctl net.ipv4.conf.fctapN.rp_filter` is `1`.
- **Rules** (`network_egress_rules`) stay 501 on Firecracker.

## OperatorFile

Private-cloud deployments set `SB_EGRESS_OPERATOR_FILE` (normally
`/etc/sandboxd/egress-policy.yaml`) for the default policy, the ceiling, the
deny floor, the internal zone and the upstream proxy. sandboxd reads it for
the default policy, the ceiling, the host-firewall floor, the control-port
guard and the isolate guard; WASM workers read it at start; the gateway
reads it for the internal zone, its copy of the floor and the proxy.

- **Edits.** sandboxd picks up a change within 10 seconds, or at once on
  `systemctl kill -s HUP sandboxd`. An edit that does not validate is
  ignored: the last good file stays live, sandboxd logs
  `egress operator file invalid` with the field, and
  `SandboxdEgressOperatorConfigReloadFailed` fires. The gateway reads the
  file at start; restart `aerolvm-egress-gateway` after changing the
  internal zone, floor or proxy.
- **Invalid at boot.** A sandboxd that starts with a file present but invalid
  refuses every create with `503 egress_operator_config_invalid`, because
  the default policy is unknown. Fix the file; the next poll picks it up and
  creates resume.
- **Drift.** Every node exports `aerolvm_egress_operator_config_info` with
  the file's hash as its label. `SandboxdEgressOperatorConfigDrift` fires
  when nodes disagree for 10 minutes; ship the same file everywhere
  (`config/cluster.yml` drives install, Terraform and Ansible).
- **Running sandboxes.** The default policy is written into each sandbox's
  spec at create, so editing the file never changes a running sandbox, and a
  failover recreate keeps what the sandbox was created with. The exception
  is `org_profiles`: a sandbox references an org profile (directly, or
  through the default) rather than copying it, so an edit reaches every
  sandbox using it within 10 seconds, paced by
  `SB_EGRESS_PROFILE_APPLY_QPS`. A removed or oversized one holds them
  ([ProfileApplyFailing](#profileapplyfailing)).
- **Built-in profiles (`builtin_profiles`, on by default).** `false` refuses
  new `builtin:` references with 400; sandboxes already using one keep it.
- **Deny floor (`deny_cidrs`).** Dropped for every sandbox in every mode, in
  three places: the host firewall, one chain per sandbox subnet named
  `AEROLVM-FLOOR-<8 hex>` (jumped from the top of `DOCKER-USER`,
  `AEROLVM-USER` or `AEROLVM-FC`, rewritten by sandboxd when the file
  changes), the gateway's `deny_floor` set, and the WASM and isolate dial
  guards. Check the host copies with `sudo iptables -S | grep AEROLVM-FLOOR-`:
  a node running containers and Firecracker guests has one chain for each.
  Each subnet has two floor chains, `AEROLVM-FLOOR-<8 hex>` and
  `AEROLVM-FLOOR-<8 hex>-B`: a change fills the one not in use and then
  moves the jump to it, so there is never a moment without a floor. The
  one the user chain jumps to is the live floor; the other is empty.
  A plain `AEROLVM-FLOOR` chain is an older daemon's, emptied at boot.
  The cloud metadata endpoints are on the floor with or without a file.
  The `aerolvm_egress_floor_ready` expvar is 1 per runtime that has the
  current floor. sandboxd re-asserts it every 30 s and puts back a chain,
  jump or rule something removed. A runtime where it cannot be installed
  (or where a changed file's floor failed to go in) refuses creates with
  503 `egress_floor_not_ready`, logs why, and is retried every 5 s. With
  network rules off (local mode) there is no floor; creates are allowed
  outside enterprise mode and the boot log says so.
- **Control-port guard (`node_control_port_guard`, on by default when a file
  is present).** Sandboxes cannot open TCP connections to any cluster
  member's API, SSH gateway, Raft, gossip or cluster mTLS port, including
  this node's. Ingress 80/443 stays reachable. sandboxd sends the endpoint
  list to the gateway (`node_control` set) and refreshes it as membership
  changes. A tool inside a sandbox that called a node's `:21212` directly
  now times out; point it at the ingress URL, or set the guard to `false`.
  Setting it to `false` never opens the sandbox's own node: the node guard
  below holds that.
  - The Firecracker TAP subnet is guarded whole: one `node_control` entry
    per control port whose destination is the whole TAP subnet, so every
    guest's TAP address (the host side of its `/30`) is covered from boot
    and guests starting and stopping never rewrite the set. Each rewrite
    replaced the whole set and held the node's nftables commit mutex for
    about 25 ms on a 48-vCPU host, so creates waited behind it.
  - A gateway older than sandboxd answers the pools push with
    `unknown op "node_control_pools"`; sandboxd then lists every TAP
    address one by one, as before, until the gateway restarts on the new
    binary.
- **Node guard (always on, no file needed).** Sandboxes are default-denied
  from the node they run on: every new connection from a sandbox subnet to
  any node address is dropped by `AEROLVM-NODE` (the first rule of `INPUT`,
  one `AEROLVM-NODE-<8 hex>-A|B` chain per sandbox subnet), except the
  gateway's DNS and proxy ports, DNS on a node address the sandboxes'
  resolver names, 80/443 on an ingress node, and `SB_SANDBOX_NODE_PORTS_ALLOW`.
  WASM and isolate get the same rule in their dial guard. Check it with
  `sudo iptables -S AEROLVM-NODE` and the chain it jumps to; the
  `aerolvm_node_guard_ready` expvar is 1 per runtime that has it. sandboxd
  re-asserts it every 30 s; a runtime where it cannot be installed refuses
  creates with 503 `node_guard_not_ready` and logs why.

## BlockSets

A sandbox's block-all is its address in the sets of the nftables table
`ip aerolvm_block`. This covers a block-all policy, a quota block, the
block a hostname-filtered create starts behind, and a parked warm slot.
The table drops forwarded and host-bound packets whose source is in
`blocked` and not in `released`. Established and related replies to the
host still pass.

```bash
sudo nft list table ip aerolvm_block
```

- **What the sets mean:**
  - An address only in `blocked` is shut.
  - An address in both sets is open. Its gateway attach lifted the block,
    and the gateway filters it.
  - An address in neither set has no block.
  - An address should never be in `released` alone. ReassertBlockSets
    deletes a release that sandboxd didn't make.
- **A create killed mid-way** (a sandboxd crash between the block and the
  lift) leaves its address only in `blocked`. It stays shut through the
  restart until reconcile removes the orphan, and then the address leaves
  both sets.
- **A flush** of the table (`nft flush ruleset`, an operator) opens every
  blocked sandbox until sandboxd puts it back. That happens on the next
  block operation, or within 30 s on the re-assert tick, with every
  element sandboxd knows of. The log line is `block sets repaired`.
- **The re-assert only reads** while the table is as sandboxd made it: it
  writes only what is missing or changed. sandboxd keeps one netlink
  socket open for the sets. Closing a netfilter socket makes the kernel
  take the commit mutex and wait an RCU grace period for anything an
  earlier commit left to free (5 to 10 ms on a 48-vCPU host), and every
  create's lift waits behind that.
- **Per-address rules** are the old form of the block: a `-s IP -j DROP`
  in `DOCKER-USER`/`AEROLVM-USER`/`AEROLVM-FC` and an `sbx-input-block`
  drop in `AEROLVM-INPUT`. sandboxd converts them into set elements at
  start. The exec backend (`SB_NETRULES_BACKEND=exec`) and IPv6 addresses
  keep using them.
- **Downgrading** to a sandboxd without the block sets leaves every
  address in `blocked` shut, because the older daemon never removes set
  elements. After the downgrade, once its sandboxes are recreated, run
  `sudo nft delete table ip aerolvm_block`.

## Inspection

A sandbox created with `inspect: true` rules has its TLS to those hosts
terminated by the gateway, which checks every request against the rules
and opens its own TLS to the real host, verified against the gateway
host's trust store (plans/egress-domain-filtering.md §5.9).

- **The node CA.** sandboxd creates it on the first inspect create, in
  the `egress-ca/` directory next to its database: `node-ca.pem` (the
  certificate inspect sandboxes mount) and `ca.json` (the certificate and
  the key sealed with the node cipher). The gateway gets the key over its
  socket and keeps it in memory only. After a gateway restart sandboxd
  sends it again before re-attaching anything, and until then an inspected
  connection is refused (`inspect_unavailable`), never passed through.
- **Trust in the sandbox.** Only sandboxes created with inspect rules
  trust it. toolboxd writes `/run/aerolvm/ca-bundle.pem` at start: the
  image's own trust store plus the CA. `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
  `PIP_CERT` and `CURL_CA_BUNDLE` point at it and `NODE_EXTRA_CA_CERTS` at
  the CA, unless the create set them itself. Java's trust store is not
  covered. A failover recreate mounts the new node's CA.
- **Upstream certificate errors** show as `502` with reason `dial_failed`:
  the real host's certificate didn't verify against the gateway host's
  roots. On a private network, install the bank's CA on the node.
- **Rotating the CA** is deliberate: stop creating inspect sandboxes,
  remove `egress-ca/`, restart sandboxd, and recreate every sandbox that
  trusted the old one. The CA is valid for ten years.
- **Denials** carry reasons `rule_denied`, `path_not_canonical`,
  `host_mismatch` (a `Host` other than the TLS name, answered `421`) and
  `body_too_large` (over `SB_EGRESS_INSPECT_MAX_BODY_BYTES`, `413`).

## PerBinaryRules

A rule with `binaries` admits only connections opened by those executables
(plans/egress-domain-filtering.md §5.9 P3-3), on runc sandboxes. The gateway
traces each covered connection from the host: the socket in the sandbox's
network namespace (`/proc/<init pid>/net/tcp`), the processes in its cgroup
holding it, and each one's executable (or, for an interpreter, its script),
compared by device and inode with the listed path resolved inside the
sandbox. Ports other than 80 and 443 reach the proxy through the
`bin_learned` set, which the DNS filter fills for host:port entries a
per-binary rule covers.

- **sandboxd does the tracing.** The gateway runs as the unprivileged
  `aerolvm-egress` user and can't read another user's `/proc/<pid>/fd`, so it
  asks sandboxd (root) over `SB_EGRESS_PROCID_SOCKET` (default
  `/run/aerolvm/egress-procid.sock`, group `aerolvm-egress`, mode 0660, and
  only that uid is answered). A request names a sandbox; sandboxd uses its own
  record of the sandbox's init process and only the paths that sandbox's
  rules list. If sandboxd can't find the gateway user
  (`SB_EGRESS_GATEWAY_USER`) or bind the socket, it logs `egress: executable
  lookups unavailable` and covered connections are refused.
- **Needs cgroup v2.** On a cgroup v1 host, or when the sandbox's process is
  unknown, covered connections are refused with `binary_unknown`, never let
  through.
- **TCP only.** UDP to a covered host:port is refused.
- **Denials:** `binary_not_allowed` (the executable isn't listed) and
  `binary_unknown` (the connection couldn't be traced, or a redirected flow
  arrived before its name was learned again after a gateway restart; the
  next DNS answer fixes that).
- **Least privilege, not a boundary.** Root in the sandbox can replace a
  listed binary, and code that controls an interpreter's environment can
  run under its script's name. gVisor, Firecracker, WASM and isolate refuse
  `binaries` with 501.

## UpstreamProxy

With `upstream_proxy.url` set, allowed names that are neither in the
internal zone nor in `no_proxy` leave through the operator's HTTP proxy:
CONNECT for port 443 (and for WASM sockets), the absolute form for port 80.
Their DNS answers are synthetic addresses from `synthetic_dns_cidr`
(default `198.18.0.0/15`, never routed, 30 s TTL): the gateway routes by SNI
or Host, so the address only has to bring the connection to the redirect.

- **Denials with `upstream_proxy_unavailable`.** The proxy is down,
  unreachable, or refused the tunnel (a 407 means the credentials are
  wrong). The sandbox sees a TLS `access_denied` alert on 443 or a 502 on
  80. Check the proxy from the node, then the gateway log at debug level.
- **Credentials.** `auth_file` holds `user:password` and must be mode 0600
  (a looser mode stops the gateway at start). It is read by the gateway and
  sandboxd only, and never logged, snapshotted or audited.
- **Ports.** A `host:port` rule on a port other than 80 or 443 for a proxied
  name is refused at create (400): a transparent tunnel on arbitrary ports
  is out of scope. Put such hosts in the internal zone or `no_proxy`.
- **Changes.** Restart `aerolvm-egress-gateway` after editing the proxy
  settings; WASM workers pick them up as they restart; isolate follows the
  sandboxd reload.

## Without systemd

In a container (a Kubernetes pod) there is no systemd to create the control
socket, the state folder or the gateway's user. Run `sandboxd egress-gateway`
as its own process, in the same network namespace as the sandboxes' bridge:

- Give it `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` and a non-root user.
- Put `SB_EGRESS_GATEWAY_SOCKET` (`/run/aerolvm/egress-gateway.sock`) and
  `SB_EGRESS_PROCID_SOCKET` on a folder both it and sandboxd mount, and no
  sandbox does. With no socket handed to it, the gateway creates its own,
  mode 0600.
- Point `SB_EGRESS_STATE_DIR` at a folder it can write.
- Set `SB_EGRESS_PEER_CGROUP=none` for the gateway: sandboxd runs in another
  container, so there is no `sandboxd.service` cgroup to check and its
  process cannot be read. The gateway still accepts only root peers.
- Set `SB_EGRESS_GATEWAY_USER` for sandboxd to the gateway's numbers,
  `uid` or `uid:gid`, since sandboxd's `/etc/passwd` does not name that user.

Check it the same way: `aerolvm_egress_gateway_up` is 1, and sandboxd logs
`egress gateway ready`.

## Tracing and logs

With `SB_OTEL_TRACES_ENABLED` (or an OTLP traces endpoint) set in the
gateway's env file, `/etc/sandboxd/egress-gateway.env`, gateway spans
(`egress.gateway.<op>`) join sandboxd's `egress.attach` and `egress.sync`
traces. Every allow and deny decision is logged at debug level with
`sandbox_id`, `reason`, `rule` and `mode`.

## Turning it off

Set `SB_EGRESS_FQDN_ENABLED=false` for sandboxd and restart it. Hostname
policies are then refused with 501 at create; CIDR policies keep working on
the host firewall. Sandboxes already in gateway mode stay held until
deleted, because there is no unfiltered fallback by design.
