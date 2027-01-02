# Runbook: BYOC fleet tickets

Aerol's fleet manager keeps no standing token for any cell. Each call it
makes to a cell's servers carries a fleet ticket (`pkg/fleetticket`):

- signed with the AWS region's Ed25519 KMS key, which never leaves KMS;
- for one cell (`SB_FLEET_CELL_ID`), one action, and the exact request:
  method, path with query, and the SHA-256 of the body;
- living five minutes at most, with up to a minute of clock skew;
- taken once, by the cell's leader, which serves every ticket call.

A remote (managed) cell is exactly a cluster whose servers set
`SB_CLUSTER_LINK_LISTEN`: the link that the customer's gateways dial
(`config.RemoteCell`). Flat clusters, single nodes and self-hosted
clusters without the link keep today's rules. A server of a remote cell
checks tickets in `pkg/api/fleet_ticket.go`. The routes a ticket opens,
and the action each needs, are the rows with `FleetTicket` in
`internal/routetable/routetable.go`.

## Settings

| Setting | What it is |
|---|---|
| `SB_FLEET_CELL_ID` | The cell's name in the fleet: `a-z`, `0-9` and `-`, up to 63. Not `SB_CELL_ID`, which only numbers one customer's cells. |
| `SB_FLEET_TICKET_KEY` | The region's public key: base64 of the DER, as AWS KMS `GetPublicKey` returns it for an `ECC_NIST_EDWARDS25519` key. |
| `SB_FLEET_TICKET_KEY_NEXT` | The next key, during a key change. |

Set them on the cell's servers only. A node without `SB_CLUSTER_LINK_LISTEN`
refuses to start with any of them set. A cell id without a key, or a key
without a cell id, also stops the start. With none of them set, the cell
takes no ticket, and a flat cluster or a single node runs as before.

On Kubernetes, set them on the AerolCluster of the control-only cell:
`spec.orchestrator.controlOnly.fleet` with `cellID`, `ticketKey` and
`ticketKeyNext` (chart: `cluster.orchestrator.controlOnly.fleet`). The
operator checks them as the servers do, so a bad value marks the
AerolCluster `Refused` instead of stopping a server. The chart refuses
`fleet` on a cell that is not control-only. A server reads the values
only when it starts. So when they change, the operator restarts the
servers one at a time, the leader last, as it does for a trial's caps.
The AerolCluster's `CellLimitsInSync` condition is `False` while the
restart runs, and `True` once every server runs the new values. The
events name the settings that differ, never their values. During a key
change:

1. Add `ticketKeyNext`.
2. Wait until `CellLimitsInSync` is `True` for your edit: its
   `observedGeneration` must equal the AerolCluster's
   `metadata.generation`. Right after the edit, the condition can still
   say `True` for the old spec, until the operator reads the edit. This
   prints the three values. The first two must match, and the last must
   be `True`:

   ```bash
   kubectl -n <namespace> get aerolcluster <name> -o jsonpath='{.metadata.generation} {.status.conditions[?(@.type=="CellLimitsInSync")].observedGeneration} {.status.conditions[?(@.type=="CellLimitsInSync")].status}{"\n"}'
   ```
3. Move the fleet manager to the new key.
4. Make it `ticketKey`, and clear `ticketKeyNext`. That restarts the
   servers once more.

A ticket signed with the new key before step 2 ends is refused by any
server that has not restarted yet.

If `CellLimitsInSync` stays `False` with reason `Waiting`, read its
message. One cause is a `helm upgrade` that is not fully applied, or a
pod-templates ConfigMap edited by hand: the operator restarts no server
while the ConfigMap it reads is not the one the chart's
`spec.podTemplatesDigest` names, and the `ServerPodsCurrent` condition
says `TemplatesNotCurrent`. Finish the `helm upgrade` (or apply the
chart again) before the rotation goes on.

For a lab, `go run ./cmd/aerolvm-fleet-ticket -genkey <file>` makes a key
and prints its `SB_FLEET_TICKET_KEY` value, and the same tool signs a
ticket for one call. A lab key is a file: never use one on a customer's
cell.

### Edge state settings

A control cell serves exactly one remote cell (#2208, #2268). These
settings, and the one report the cell keeps, are for that remote cell.
Never enroll a second customer's data plane with the same control cell.

The customer's gateways send the cell the edge state report (see
[The edge state report](#the-edge-state-report) below). The cell checks
each report against these settings (`internal/config/edge_state.go`):

| Setting | What it is |
|---|---|
| `SB_CLUSTER_EDGE_DOMAIN` | The domain Aerol recorded for this cell. Without it, the cell takes no report (`409`, `no_recorded_domain`). It needs role pins (`SB_CLUSTER_CA_PINS_FILE`): a server with the domain and no pins does not start, and the operator refuses `controlOnly.edgeDomain` without `security.externalCA.rolePins`. |
| `SB_CLUSTER_EDGE_DENY` | Aerol's own address ranges, DNS zones and load balancer host names, comma separated. No report may name one. A host name here matches that exact name. |
| `SB_CLUSTER_EDGE_HOST_ZONES` | The DNS zones a host name in a report must be under, comma separated. Empty, the default: the cell takes IP addresses only. |
| `SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE` | `true` lets the zones hold one that a cloud runs for all its customers. Off by default. |

A host name in a report is taken only under a listed zone, because Aerol
points the domain at it and a name's DNS can change after the check. In
a load balancer zone the cloud runs the DNS, not the customer.

**The default: list no zones.** On AWS, use a Network Load Balancer. An
AWS load balancer has a host name and no fixed address, so the
customer's operator looks up a Network Load Balancer's name and reports
its addresses instead: a cell serving AWS needs no zone. A Network Load
Balancer keeps one fixed IP address per availability zone for as long
as it exists. The cell checks each address against
`SB_CLUSTER_EDGE_DENY` on every report, as it does any address, so
nothing can move them to Aerol's machines later.

A Classic or Application Load Balancer changes its addresses while it
runs, so for one of those the operator writes no address, and records
an `EdgeStateRefused` Warning on the customer's cluster that says to use
a Network Load Balancer.

The cell refuses a zone that holds unrelated owners' names, at start
and on the AerolCluster:

- a public suffix, such as `com`, `co.uk` or
  `us-east-1.elb.amazonaws.com` (the zone of Application and Classic
  Load Balancers in a region);
- a zone whose every child is a public suffix, such as
  `elb.amazonaws.com` or `compute-1.amazonaws.com`;
- a known cloud or CDN provider's whole domain:
  - AWS: `amazonaws.com`, `amazonaws.com.cn`, `amazonaws.eu`,
    `c2s.ic.gov`, `sc2s.sgov.gov`, `cloud.adc-e.uk`, `csp.hci.ic.gov`,
    `on.aws`, `api.aws`, `aws.dev`, `amazonlightsail.com`,
    `amazoncognito.com`;
  - Azure: `azure.com`, `windows.net`, `usgovcloudapi.net`,
    `chinacloudapi.cn`, `chinacloudapp.cn`, `azure.cn`, and Azure
    Storage in each cloud: `core.windows.net`, `core.usgovcloudapi.net`,
    `core.chinacloudapi.cn`;
  - Google Cloud `googleusercontent.com`, Oracle Cloud `oraclecloud.com`
    and Fastly `fastly.net`;
- a zone under a top-level domain the Public Suffix List does not know,
  such as `corp`.

No setting turns these on. So a host name of an Application or Classic
Load Balancer is never taken: use a Network Load Balancer and its
addresses.

A zone under one of those domains, such as
`cloudapp.usgovcloudapi.net`, is a shared cloud zone (below). A zone in
the Public Suffix List's private section is one too. The list above
holds only the providers we know. **Any other zone counts as the
customer's own**, even if a cloud runs it.

**A customer's own zone** (for example `lb.bank.example.com`) is taken.
The cell shows the `EdgeHostZoneRisk` condition (reason `OwnZone`), and
each server warns at start. The customer runs that DNS, so they can
point a name somewhere else after the check, and the deny list sees
only the name. So with an own zone listed, nothing stops a report's
host name from pointing at Aerol's machines later. "Never at Aerol's
machines" holds only for addresses, and for host names under a shared
cloud zone with Aerol's names in the deny list.

**A shared cloud zone** (for example `elb.us-east-1.amazonaws.com`,
where Network Load Balancers have their names) is taken only with
`SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true`
(`controlOnly.allowSharedCloudZone`). Every load balancer in the region
has a name under it: other customers' and Aerol's own, such as the
control cell's link load balancer. So:

- Put the exact host name of each Aerol load balancer in that zone into
  `SB_CLUSTER_EDGE_DENY`. The cell refuses the setting until the deny
  list names at least one host name under a shared zone it lists. The
  deny check runs first, so an exact name there wins over the zone.
- When Aerol replaces one of those load balancers, its name changes.
  Update the list then.
- The deny list guards only against Aerol's own load balancers. A report
  can still name another customer's load balancer in the same zone.
- The cell shows `EdgeHostZoneRisk` (reason `SharedCloudZone`), and each
  server warns at start.

Each change of these settings restarts the cell's servers one at a time,
the leader last ([kubernetes.md](kubernetes.md#change-the-link-edge-or-fleet-settings)).
So adding an Aerol load balancer to the deny list, or turning the
opt-in on or off, costs one such restart.

Like the ticket settings, these are for the cell's servers only: a node
without `SB_CLUSTER_LINK_LISTEN` refuses to start with any of them set.

### The edge state report

Aerol writes public DNS records from the report, so the cell takes it
only from the data plane's own gateways (#2268):

1. The customer's operator writes the report to the ConfigMap
   `<cluster>-edge-report` (key `report.json`) in the cell's namespace.
   Only the operator may write ConfigMaps there.
2. Each gateway reads that file every 5 seconds
   (`SB_CLUSTER_EDGE_REPORT_FILE`). It sends the report over its link to
   the cell's leader, as itself: when the report changes, when the cell
   has a new leader or its leader a new term (a 1-server cell that
   restarted), and every 5 minutes. After a failure it tries again
   in 30 seconds (after `stale_report`, in 5 minutes). A cell with no
   domain (`no_recorded_domain`), or one too old to take the report
   (`no_route`), gets it again in 1 hour.
3. The leader takes it only over the link, only from a gateway's
   certificate, and only with role pins. The pins prove the certificate
   comes from the data plane's CA.

The leader keeps one report, in memory, for its own term. All gateways
send the same report, so a repeat costs nothing. The rate limit (6 at
once, then one every 10 seconds) does not count a repeat.

The operator numbers each report it writes (`generation`). For 3
minutes after the leader takes a report, or gets the same report with a
higher number, it answers an older one with `409 stale_report`. The
gateway then sends that old file again only after 5 minutes, and the
new one as soon as it has it. Kubernetes copies a changed ConfigMap
into each gateway at its own time, a minute or two apart. Without this,
a gateway that still has the old file would send the kept report back
to it, and then forward again. After 3 minutes the leader takes an older report
again. So a ConfigMap made again from nothing is not shut out, and a
second data plane still shows as flips.

`POST /v1/cluster/edge-state` takes no report any more. It answers
`403` (`not_operator`), or `409` (`no_recorded_domain`) on a cell with
no domain. An operator from before #2268 records one `EdgeStateRefused`
Warning for each report that says to upgrade it, and posts again every 5
minutes until it is upgraded.

What the cell made of the report shows on each gateway's `/health`, in
`edge_report`. It holds a state, a code and a digest of the report
file. It never holds the cell's reason.

| State | Meaning |
|---|---|
| `waiting` | No report yet: the operator has not written one. |
| `taken` | The leader took it. |
| `refused` | The cell refused it. The gateway sends it again when it changes, and every 5 minutes (every hour for `no_recorded_domain`). |
| `failed` | It did not reach the leader, or the leader could not take it now. The gateway tries again in 30 seconds. After `stale_report` it waits 5 minutes, or sends at once when its file changes. For `no_route` it waits 1 hour; for `no_leader`, only until its next read of the file (5 seconds). |
| `bad_file` | The file is not a report. The gateway sends nothing until it is. |

The codes the cell can answer:

| Code | Meaning |
|---|---|
| `not_gateway` (`403`) | Not a gateway's certificate, or not over the link. |
| `no_role_pins` (`403`) | The cell has no role pins. |
| `no_recorded_domain` (`409`) | The cell has no domain. The gateway asks again in 1 hour. |
| `invalid_report` (`400`) | The report fails the checks above. |
| `rate_limited` (`429`) | Too many changes. |
| `not_leader` (`503`) | The leader changed. |
| `stale_report` (`409`) | The leader took a newer report less than 3 minutes ago: this gateway's file is behind. |
| `internal` (`500`) | The leader could not keep the report. |

A gateway sets these codes itself: `too_large` and `not_a_report` (with
`bad_file`), `no_leader`, `unreachable` and `no_route` (a cell from
before #2268; the gateway asks again in 1 hour).

A cell newer than its gateways may answer with a code this table does
not list. The cell marks its answers, so the gateway still shows the
code. If the status is `429` or `5xx`, the state is `failed` and the
gateway tries again in 30 seconds. Otherwise the state is `refused` and
the gateway sends it again every 5 minutes. Look the code up in the
runbook for the cell's version. A gateway from before #2321 shows such a
code as `http_<status>`.

An answer with no code, or with a code the gateway does not know and no
mark, shows as `http_<status>`: it came from something between the
gateway and the leader, and the gateway's log has its words.

The operator reads `edge_report` from the gateways once a minute. It
records a Warning on the AerolCluster:

- `EdgeStateRefused`, once for each report and code, when the cell
  refuses the report or a gateway cannot read the file. The gateway's
  log has the cell's reason. The event says when each code's report
  goes again.
- `EdgeStateNotSent`, once for each report, when no gateway shows
  `edge_report`. The gateways run a sandboxd from before #2268: upgrade
  them.

On the cell's servers:

| Metric | What it counts |
|---|---|
| `aerolvm_cluster_edge_report_changes_total` | Reports the leader took that changed what it holds. |
| `aerolvm_cluster_edge_report_flips_total` | Changes back to the report before the last one, unless the operator wrote the change later (a higher `generation`). If this keeps rising, two data planes under one data-plane CA are sending reports. |
| `aerolvm_cluster_edge_report_refused_total` | Reports the cell refused, of every kind. Only `not_leader` and `stale_report` are not logged at Warn: they are the normal path after a leader change and in a ConfigMap swap. |

On a gateway, `aerolvm_cluster_agent_edge_report_failures_total` counts
sends that got no answer.

## Who may call what on a remote cell

| Routes | Taken from |
|---|---|
| Node care: drain, cordon, uncordon, evacuate, upgrade-prepare | A ticket, or the customer's admin |
| The brake release (`POST /v1/cluster/brake/release`, `cluster-brake.md`) | A ticket for `cluster.brake-release`, or the customer's admin. A ticket names one person at Aerol, who goes in the audit record. The body may name the held nodes the person saw (`"expect": ["w-1", "w-2"]`); the ticket binds it with the rest of the body, and the leader answers `409` with nothing released when the brake holds other nodes by then. Without it, the release frees what is held when it lands. |
| The create control (`PUT /v1/cluster/create-control`: pause or resume new creates, set the cut-off grant) | A ticket for `cluster.create-control`, or the cell's PAT (break-glass). The cut-off grant is Aerol's to give, so the customer's people and tokens get `403` (`aerol_only`); they can read it (`GET`). A change needs a named person, so a server of the cell and the Kubernetes operator token, which pass the route's row, still get `403`. In practice, a ticket. |
| The edge state and the link status (`GET /v1/cluster/edge-state`, `GET /v1/cluster/link-status`) | A ticket for `cluster.edge-state` or `cluster.link-status`, the customer's admin, or the cell's PAT. With the two sign-in reads below and the enrollment token read, these are the only routes a ticket reads. A read writes the api record like any ticket call. A read writes no action-log event; a ticket the cell refuses writes a `refused` event, as on every route. `POST /v1/cluster/edge-state` takes no report since #2268 (`403`, `not_operator`): the gateways send it over the link. The route still takes the enrollment credential so an older operator hears why, and each post writes one action-log `outcome` event. |
| Aerol's sign-in proposals (`POST /v1/cluster/signin/proposals`, `DELETE /v1/cluster/signin/proposals/{id}`, `GET /v1/cluster/signin/proposals`, `GET /v1/cluster/signin/file`) | A ticket for `signin.propose`, `signin.withdraw`, `signin.proposals` or `signin.file`, the cell's PAT (break-glass), a server of the cell, or the cell's Kubernetes operator token. The customer's people and tokens get `403` (`aerol_only`), on the reads too: the customer reads and approves each proposal at their own gateways. A flat cluster and a single node answer `404`. A ticket covers at most 1 MiB of body, so a proposal over that gets `413` (`body_too_large`); identity files are a few KiB. A file that does not parse, holds a control or invisible character, or adds or changes a `jwks_file` gets `400`. A proposal names its proposer as the person the ticket names (`Ana Lima <ana@aerol.ai> (fleet ticket)`), or the credential (`operator` for the PAT). A ticket whose person is only white space gets `403`: its id is new on every ticket, so it cannot name the proposer. The same id again with the same base, file and proposer answers the stored proposal, so a retry with a new ticket for the same person is safe; with another base, file or person it gets `409`. A withdraw of an id that is not there is `204`. A proposal or withdraw that changes the cell writes one action-log `in_apply` event; a retry that changes nothing writes none. The file read has the version, its hash and where it came from, never the file. |
| Rollouts (`POST /v1/cluster/upgrade` and its stop, resume, finalize, rollback), release file uploads, leader transfer | A ticket, the cell's PAT (break-glass), a server of the cell, or the cell's Kubernetes operator token. The customer's people and tokens get `403` (`aerol_only`). |
| Join tokens (`POST /v1/cluster/join-tokens`) | A server join token: a ticket for `cluster.server-join-token`, the cell's PAT, a server of the cell, or the cell's Kubernetes operator token; everyone else gets `403` (`byoc-route-wall.md`). A worker or ingress join token: the customer's admin or the enrollment credential. A ticket that asks for one gets `403` ("a fleet ticket makes a server join token only"). |
| Taking a node out of the cell: delete (`DELETE /v1/cluster/nodes/{id}`, which also denies it), Raft removal (`DELETE /v1/cluster/members/{id}`), and marking it gone (`POST /v1/cluster/nodes/{id}/gone`) | For one of the cell's servers: a ticket for `server.delete`, `server.remove` or `server.gone` that names that server, the cell's PAT, a server of the cell, or the cell's Kubernetes operator token. The customer's people and tokens get `403` (`server_node`). For a gateway, a worker, or a node the cell does not know: the customer's admin (and the enrollment credential for delete and gone), as before. A ticket for one gets `403` (`not_server`). |
| API tokens (`POST /v1/tokens`, `DELETE /v1/tokens/{id}`) | The customer's admin, as before. Aerol makes the customer's operator its enrollment credential with a ticket: a ticket for `cluster.enrollment-credential` makes an enrollment token, and a ticket for `cluster.enrollment-credential-revoke` revokes one. A ticket that asks for any other role, or names any other token, gets `403` ("a fleet ticket makes and revokes enrollment tokens only"). A make ticket on the revoke route, or the other way round, gets `403` (`wrong_action`). A revoke also ends the token's whole chain of unused successors (see the renewal row). |
| One token (`GET /v1/tokens/{id}`) | The customer's admin reads any token. A ticket for `cluster.enrollment-credential-status` reads an enrollment token and no other (`403`, `enrollment_credential_only`). The answer has the token's times, `first_used_at` (its first call, set once) and `renewed_from` (the token it renews); never the secret or its hash. A revoked, ended or unknown token is `404` (`not_found`); the audit log says which. A successor whose `first_used_at` is set has worked, and the credential it renews is already revoked. |
| The enrollment credential's renewal (`POST /v1/tokens/renew`) | The enrollment credential only, renewing itself; everyone else gets `403` (`enrollment_credential_only`), a ticket and the customer's admin included. The successor has the same role and team and a life of at most the old one's and `SB_TOKEN_MAX_TTL`. A retry gets the same successor. The old credential works until the successor's first call, which revokes it. A managed plane can refuse a renewal (`403`, `credential_renewal_refused`). Each renewal writes an `api_token.renew` record, and the successor's first call an `api_token.renew_proven` record. Anyone holding the old credential can renew it, as anyone holding it can already use it: if the operator gets `401` right after a renewal it did not make, someone else used the successor first. Make a new credential with a ticket. A revoke of the old credential also ends the whole chain of unused successors: its successor, a successor that one made before its own first call, and so on. It does this even when the old credential has expired and is gone. The revoke answers as before, and writes one `api_token.renew_ended` record per ended successor, naming it and the token it renews. One revoke ends at most 32; if the sandboxd log says a revoke ended the most it ends, revoke the last ended id (`last` in that log line) to end the rest. The expiry sweep does not end a successor: it is meant to outlive the credential it renews. The chain stops at a successor that is already used (`first_used_at` is set): it stays, because its first call already revoked the token before it. If that first call was not the operator's, the holder may be the thief: revoke the successor by its own id. Its id is in the `api_token.renew` record (`successor=`). The customer's admin also sees it in the token list (`GET /v1/tokens`): it is the token whose `renewed_from` is the revoked id, and its name ends in `.r-` and its id without `tok_`. The customer's operator renews its enrollment credential by itself once two thirds of its life have gone; its `EnrollmentCredential` condition and the alerts `AerolVMEnrollmentCredentialRenewalLate` and `AerolVMEnrollmentCredentialExpiring` (setup/runbooks/kubernetes.md) say how that goes. |
| Every other admin route: placement deletes, `storage-retired`, join token revokes, signing start and end, single-node upgrades | The customer's admin only. A ticket gets `403` (`wrong_route`). |

The Kubernetes operator token is a per-cell credential in Aerol's own
cluster: only the PAT or the operator can make one, it works only on
servers, and it lives next to the servers. It is not a fleet manager
token. Refusing it would stop `driver=operator` rollouts.

Which node is a server is the leader's call, from the cell's own records:
the Raft configuration and each node's admitted role, read after a Raft
barrier (`cluster.ServerNodeAtLeader`). Gossip, and anything the caller
sends, does not count. A server that is not the leader sends the
customer's call to the leader with the caller's own credential, and the
leader decides, counts and records it once. A ticket on these routes is
checked at the leader the same way.

## Change the region key (no outage)

1. Make the new KMS key in the region. Read its public key with
   `GetPublicKey`.
2. On every server of every cell in the region, set
   `SB_FLEET_TICKET_KEY_NEXT` to it, and restart the servers one at a time.
   Both keys work now.
3. Move the fleet manager to sign with the new key. The log line
   `fleet ticket taken` has `key_id`: check that every cell shows the new
   one.
4. Set `SB_FLEET_TICKET_KEY` to the new key, remove
   `SB_FLEET_TICKET_KEY_NEXT`, and restart the servers one at a time. The
   old key stops working.
5. Schedule the old KMS key for deletion.

## Re-enroll a data plane

The customer's operator calls the cell with an enrollment credential: an
API token with the `enrollment` role, kept in the customer's cluster in
the Secret that `cluster.orchestrator.remote.enrollmentSecret` names,
under the key `token`. What it may do is in
[the enrollment credential](../../docs/src/content/docs/cluster/security.mdx).
Only the operator uses it. Gateways and workers that have joined use
their own node certificates, so a credential that ends or is revoked
stops none of them. But until there is a working one, the operator makes
no join token, so new gateway and worker pods cannot join, and it cannot
cordon, evacuate or delete the data plane's nodes.

The operator renews the credential by itself once two thirds of its life
have gone
([AerolVMEnrollmentCredentialRenewalLate](kubernetes.md#aerolvmenrollmentcredentialrenewallate)
says what to do when it does not). Re-enroll when the credential is
refused or lost, or when the data plane is installed again. With the
customer's admin token, signed in to the cell:

1. Make a new credential:

   ```bash
   aerolvm token create --name <data plane>-enrollment --role enrollment --team '*' --expires-in 30d
   ```

2. Put it in the Secret, under the key `token`. Read it from a file, so
   it is not in your shell history. A cell that Aerol manages (below)
   keeps its credential in the Secret `<cluster>-enrollment`. Any
   other cell keeps it in the Secret that
   `cluster.orchestrator.remote.enrollmentSecret` names:

   ```bash
   kubectl -n <namespace> create secret generic <secret> --from-file=token=<file> --dry-run=client -o yaml | kubectl apply -f -
   ```

3. The operator reads the Secret on its next pass. Check that the
   AerolCluster's `OrchestratorReachable` condition is `True`, with
   reason `Answered` (`kubectl -n <namespace> describe aerolcluster <name>`).
   Reason `NoEnrollmentCredential` means the Secret or its `token` key is
   missing. Reason `Unreachable` means the cell did not answer, or
   refused the credential: its message says which.
4. Revoke the old credential: `aerolvm token list` shows its ID, then
   `aerolvm token revoke <tok_id>`.

A cell that Aerol manages starts with no credential from the customer's
admin. Aerol gives a one-time enrollment token, and the
operator trades it for the credential at Aerol's enrollment service
(`cluster.orchestrator.remote.enrollmentTokenSecret`; see
[Enroll a cell with Aerol's enrollment token](../../docs/src/content/docs/kubernetes/security.mdx#enroll-a-cell-with-aerols-enrollment-token)).
The token works until the first link. After that the operator trades no
token, so to re-enroll such a cell, use the steps above.

## The enrollment credential leaked

A leaked enrollment credential lets its holder take the customer's
gateways and workers out of service (cordon, evacuate, mark as gone,
delete) and make worker and ingress join tokens. It cannot read a
sandbox or a secret, make an API token, or reach another customer's
cell.

1. Revoke it now, before anything else: `aerolvm token revoke <tok_id>`
   (`aerolvm token list` shows the ID). Until step 2 is done, new pods
   cannot join; running nodes keep working.
2. Re-enroll with a new credential, as in
   [Re-enroll a data plane](#re-enroll-a-data-plane), steps 1 to 3.
3. Find what it did. `aerolvm audit search --since <when it may have
   leaked> --export-dir <dir> --caller <tok_id> --limit 0` (or
   `--export s3://<bucket>[/<prefix>]` in place of `--export-dir`) lists
   each call the token made: when, the route, and the ID it acted on
   (`target=`). Then check:
   - `aerolvm get jointokens`: revoke each join token it made with
     `aerolvm delete jointoken <id>`;
   - `aerolvm get nodes`: delete each node that is not one of yours with
     `aerolvm delete node <id> --force`, which also denies it;
   - nodes it cordoned: `aerolvm uncordon <id>`.
4. Find how it leaked (who could read the Secret, and where it was
   copied) and close that path.

## Refused tickets

Every refusal counts in `aerolvm_auth_failures_total{key="fleet_ticket"}`,
with the reason as `key2`.

| Reason | Status | What it means | What to do |
|---|---|---|---|
| `not_direct` | 401 | The ticket came from another node: over the link, from a gateway or a worker, or a server's own call. Only a direct call, or a server's forward of one, is taken. | The fleet manager calls the cell's API directly. A rise from a customer's node is a security incident: raise it. |
| `malformed` | 401 | Not a ticket this version makes, or a signed object of another kind. | Check the fleet manager's version. |
| `unknown_key` | 401 | Signed by a key the cell does not hold. | Mid key change: check `SB_FLEET_TICKET_KEY_NEXT` on every server. Otherwise someone holds a key that is not the region's. Raise it. |
| `bad_signature` | 401 | The signature does not match. | A changed ticket. Raise it. |
| `expired`, `not_yet_valid` | 401 | Outside its time. | Check the clocks (NTP) of the fleet manager and the cell. |
| `too_long` | 401 | Made to live more than five minutes. | A fleet manager bug. |
| `wrong_cell` | 401 | For another cell. | Check `SB_FLEET_CELL_ID`. A ticket sent to the wrong cell is a fleet manager bug. |
| `replay` | 401 | The leader already took this ticket. | One ticket per call. A rise with no matching fleet manager retry means a ticket was copied: raise it. |
| `wrong_route` | 403 | The route takes no ticket. | Expected for routes only the customer's admin may call. |
| `wrong_action`, `wrong_request`, `wrong_body` | 403 | The ticket is for another call. | A fleet manager bug, or a copied ticket used on another call. |
| `body_too_large` | 413 | A body over 1 MiB on a route that hashes its body. | A fleet manager bug. |
| `replay_cache_full` | 503 | The leader holds 100,000 live tickets. | Only Aerol's key makes tickets: find the flood at the fleet manager. It clears as tickets expire. |
| `no_leader` | 503 | The cell has no leader right now. | Wait for the election (`Retry-After: 1`). The ticket was not spent: send it again. |
| `not_leader` | 503 | A server forwarded the call, and the leader moved on the way. | Send the same ticket again. A steady rise means leadership is flapping: check the servers. |
| `new_leader` | 503 | The leader is new (an election or a restart), and the ticket was signed before its term fence. | Wait `Retry-After`, sign a new ticket, send it. The old ticket never becomes good. A rise outside elections means the fleet manager's clock is behind: check NTP. |
| `not_server` | 403 | A `server.delete`, `server.remove` or `server.gone` ticket for a node that is not one of the cell's servers. | Gateways and workers are the customer's: ask them. A rise means the fleet manager has a wrong node list. |
| `role_unavailable` | 503 | The leader could not read whether the node is a server (its Raft barrier did not finish). | Send the same ticket again after `Retry-After`; it was not spent. A steady rise means the leader is overloaded or stuck: check the servers. |

A follower that cannot reach the leader answers `503` with "the cell's
leader cannot be reached from this server"; the ticket was not spent. A
`502` from a follower means the forward left and its answer was lost: the
leader may have run the call. Read the cell's state before a new ticket
for the same step.

The customer's tokens refused on Aerol's routes count as
`{key="token", key2="aerol_only"}` (or the kind of the credential). On
the routes that take a node out of the cell, a customer's call that names
a server counts as `key2="server_node"`; when the leader cannot decide it
is `503` with `Retry-After: 1` and counts as `no_leader`, `not_leader` or
`role_unavailable`. Nothing ran: send it again.

## Replays and the leader

Only the leader takes a ticket. A server that is not the leader checks the
ticket in full, takes nothing, and forwards the call to the leader over
the cluster's mTLS. The leader checks it again, takes it, runs the call
and writes the one audit record. So the same ticket sent to two servers,
or twice to one, meets the one record on the leader, and the second copy
is refused (`replay`).

The leader keeps that record in memory, so a new leader, or the same
server after a restart, does not know what was taken before. The term
fence covers this. A leader takes only tickets signed at least 72 seconds
after it began to lead: 60 seconds, because the old leader took tickets
signed up to a minute past its own clock, plus 12 seconds of slack. A
ticket the old leader took was signed before that, so it cannot run
again. A leader that lost its place stops leading within half a second
(Raft's leader lease), so it cannot take a new ticket either.

This holds while the cell's servers' clocks are within 10 seconds of
each other: an old leader whose clock runs more than that ahead of the
new leader's could have taken a ticket the new leader would take too.
The fleet manager's clock does not matter here. With NTP on, servers
are far under a second apart; 10 seconds also covers a server that
lost its time source for a while, or that boots with its clock a few
seconds off. Keep NTP on, and after a server's clock has been far off
(more than 10 seconds), treat tickets taken around an election as
possibly run twice: read the cell's state. The `SandboxdClockSkew` alert
tells you when a server's clock is more than 5 seconds off; see
[Clock skew](#clock-skew-sandboxdclockskew). `SandboxdServerClockOffset`
is the same check on node_exporter's clock; see
[Server clock far off](#server-clock-far-off-sandboxdserverclockoffset).
A server that stopped syncing drifts slowly, so
`SandboxdServerClockNotSynced` tells you sooner; see
[Server clock not synced](#server-clock-not-synced-sandboxdserverclocknotsynced).

Why a second run matters: running a ticket call twice is not harmless.
The routes come in pairs that undo each other. An old uncordon copy, run
after a later cordon, undoes the cordon, and an old resume undoes a later
stop. Without the fence, one leader-transfer copy could move the leader
from server to server, because each new leader's record starts empty.

The cost: for about 72 seconds after each election (up to 77 seconds
after a restart), every ticket gets `503` (`new_leader`) with
`Retry-After`. The fleet manager waits, signs a new ticket, and sends
it. `Retry-After` is enough: a ticket signed after waiting that long is
past the fence. A ticket signed before the fence never becomes good.
The ticket's time check needs the fleet manager's clock within a minute
of the cell's. Keep NTP on.

Why not record ticket ids in Raft: every ticket call would wait for a Raft
write before it runs; the state machine and its snapshots would carry a
table of short-lived ids with its own expiry sweep; and a new Raft command
is a change that every server's log replay must understand forever. The
fence needs no new state, and elections are rare.

## Clock skew (SandboxdClockSkew)

The alert compares a host's clock with the Prometheus server's.
sandboxd reports its host's time when Prometheus scrapes it
(`aerolvm_time_seconds`), and the alert takes off the time of the
scrape. It fires when the two have been more than 5 seconds apart for
2 minutes. 5 seconds leaves time to fix the clock before the 10 second
limit above. Every install that scrapes sandboxd has this alert; no
node_exporter is needed. The Prometheus host must keep good time too:
if every host fires at once, the Prometheus host's clock is the one
that is off.

1. Fix the time source on that host. Check that NTP (chrony or
   systemd-timesyncd) runs and reaches its servers: `chronyc tracking`
   shows how far off the clock is ("System time"). Wait until the skew
   is back under a second.
2. If the skew passed 10 seconds while that host was a server, read
   the cell's state for every ticket call taken around a leader election
   in that time (see [Replays and the leader](#replays-and-the-leader)).
   One of them may have run twice.

## Server clock far off (SandboxdServerClockOffset)

The same check as [Clock skew](#clock-skew-sandboxdclockskew), on
node_exporter's clock (`node_time_seconds`), for hosts that run
node_exporter. On such a host both alerts fire together; follow the
steps there. It does not read `node_timex_offset_seconds`: the Linux
kernel keeps that within half a second, and chrony leaves it at 0, so it
never shows a clock that is 7 seconds off.

## Server clock not synced (SandboxdServerClockNotSynced)

A host that stops syncing drifts slowly, so the skew alerts above fire
only once it is 5 seconds off. This alert says sooner that the sync
stopped. It fires when the kernel's error bound
(`node_timex_maxerror_seconds`) has reached its 16 second cap and the
kernel has said "not synced" at least once in the last 5 minutes, for 10
minutes in a row. The bound grows by half a millisecond each second
while the host is not synced, so it reaches the cap about 9 hours after
the last sync: the sync stopped long before the alert. The 5 minutes
keep a host that syncs and drops again from restarting the 10, and keep
the alert up for 5 minutes after the host syncs again. That is the
node-mixin's `NodeClockNotSynchronising` check.

1. Fix the time source on that host, as for
   [Clock skew](#clock-skew-sandboxdclockskew). Check that NTP (chrony
   or systemd-timesyncd) runs, reaches its servers, and is allowed to
   set the kernel clock.
2. Find how far the clock drifted while it was not synced: `chronyc
   tracking` on the host, the time daemon's log (the step it made when
   it synced again), or the host's skew in Prometheus
   (`aerolvm_time_seconds - timestamp(aerolvm_time_seconds)`). If it
   passed 10 seconds while that host was a server, read the cell's state
   for every ticket call taken around a leader election in that time
   (see [Replays and the leader](#replays-and-the-leader)).

## Audit

Each ticket call writes one api record through the cell's audit log: the
caller is `fleet_ticket:<ticket id>` with the person's name, the request
names the route and target, and the reason is
`fleet_ticket action=<action>: <why>`. A ticket refused for its call is a
denied record that names the ticket. Both are written even with
`SB_AUDIT_API_RECORDS=off`: that setting is the customer's switch for
their own calls, and these records are the customer's account of what
Aerol did. The customer's own calls, and a ticket that is no good (an
`auth_denied` record), follow the setting as before.

A refused ticket writes one denied record per server for each reason,
however often it is sent: the first refusal says what every later copy
would, and `aerolvm_auth_failures_total` still counts each one. So one
ticket, even a spent one, cannot fill the audit log in its five minutes.
Each server holds this list until the ticket expires, up to 100,000
tickets; past that it records no new refusal and logs "fleet ticket
refusals not recorded". Only Aerol's key makes tickets, so that log line
means a flood from Aerol's side: raise it.

One case writes no record for anyone: the cluster's audit gate is closed
while a live member runs a build too old to read caller records. The
`fleet ticket taken` log line is still written.

Aerol's own action log (managed plane Phase 4g) is built:

- The cell writes it. Each call on an admin route of a remote
  cell that logs, from a ticket or from anyone else, writes events to an
  outbox in the cell's Raft state: the change itself (`in_apply`), or the
  call's `intent` and `outcome`. A refused call writes a `refused` event,
  unless one of the customer's own people made it: those refusals are in
  the customer's own audit log already. Each event has the next
  sequence number and a hash that chains it to the one before, so a
  reader sees a missing or changed event. A flat cluster writes none.
- Your gateways bring it to you. Each gateway pulls the events, checks
  the hash chain against the last event it exported, and writes each
  event to your audit export as its own object under
  `<prefix>/action-log/cell=<cell id>/`. Then it confirms the last event
  it wrote, with that event's hash. The cell drops the events up to there
  only when that hash is its own. A gateway that finds a missing number,
  a broken chain or an event it cannot take confirms nothing more, and
  pages, until one of your people checks it and releases it. With no
  audit export set, nothing is confirmed: the outbox keeps the newest
  10,000 events (4 MiB at most), and older ones roll off. To check that
  it works, and for its alerts (`SandboxdActionLog*`), see
  [action-log.md](action-log.md#check-that-it-works).

Each sandbox delete and API token delete now says who proposed it: one
of your nodes, or one of the cell's servers. A token you revoke at your
gateway names that gateway. The log will use this to
tell your own deletes from the cell's. Two counters on your nodes count
the deletes that name no one:
`aerolvm_cluster_placement_feed_unknown_deletes_total` (sandboxes) and
`aerolvm_identity_mirror_unknown_deletes_total` (API tokens). They count
up on every delete until the cell's servers all run this build and its
active version moves past the gate. After that they should stay still.
They raise no alert. A known limit: the name comes from the cell's
leader, so a cell could name one of your nodes for a delete it made
itself.
