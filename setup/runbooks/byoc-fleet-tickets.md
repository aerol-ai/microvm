# Runbook: BYOC fleet tickets

Aerol's fleet manager keeps no standing token for any cell. Each call it
makes to a cell's servers carries a fleet ticket (`pkg/fleetticket`):

- signed with the AWS region's Ed25519 KMS key, which never leaves KMS;
- for one cell (`SB_FLEET_CELL_ID`), one action, and the exact request:
  method, path with query, and the SHA-256 of the body;
- living five minutes at most, with up to a minute of clock skew;
- taken once, by the cell's leader, which serves every ticket call.

A server of a remote cell (a server with `SB_CLUSTER_LINK_LISTEN`) checks
it in `pkg/api/fleet_ticket.go`. The routes a ticket opens, and the action
each needs, are the rows with `FleetTicket` in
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

For a lab, `go run ./cmd/aerolvm-fleet-ticket -genkey <file>` makes a key
and prints its `SB_FLEET_TICKET_KEY` value, and the same tool signs a
ticket for one call. A lab key is a file: never use one on a customer's
cell.

## Who may call what on a remote cell

| Routes | Taken from |
|---|---|
| Node care: drain, cordon, uncordon, evacuate, upgrade-prepare | A ticket, or the customer's admin |
| Rollouts (`POST /v1/cluster/upgrade` and its stop, resume, finalize, rollback), release file uploads, leader transfer | A ticket, the cell's PAT (break-glass), a server of the cell, or the cell's Kubernetes operator token. The customer's people and tokens get `403` (`aerol_only`). |
| Every other admin route: node and placement deletes, join tokens, API tokens, the deny list, signing start and end, single-node upgrades | The customer's admin only. A ticket gets `403` (`wrong_route`). |

The Kubernetes operator token is a per-cell credential in Aerol's own
cluster: only the PAT or the operator can make one, it works only on
servers, and it lives next to the servers. It is not a fleet manager
token. Refusing it would stop `driver=operator` rollouts.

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

A follower that cannot reach the leader answers `503` with "the cell's
leader cannot be reached from this server"; the ticket was not spent. A
`502` from a follower means the forward left and its answer was lost: the
leader may have run the call. Read the cell's state before a new ticket
for the same step.

The customer's tokens refused on Aerol's routes count as
`{key="token", key2="aerol_only"}` (or the kind of the credential).

## Replays and the leader

Only the leader takes a ticket. A server that is not the leader checks the
ticket in full, takes nothing, and forwards the call to the leader over
the cluster's mTLS. The leader checks it again, takes it, runs the call
and writes the one audit record. So the same ticket sent to two servers,
or twice to one, meets the one record on the leader, and the second copy
is refused (`replay`).

What is left: the leader keeps its record in memory. After a leader
change or a leader restart, a copy of a ticket the old leader took can be
taken once more, until the ticket expires (five minutes at most). It can
only repeat the exact call the ticket names, and every call a ticket opens
sets a state (stopped, cordoned, finalized), so a call run twice leaves the
cell as once.

## Audit

Each ticket call writes one api record through the cell's audit log, with
the default `SB_AUDIT_API_RECORDS` (mutations): the caller is
`fleet_ticket:<ticket id>` with the person's name, the request names the
route and target, and the reason is `fleet_ticket action=<action>: <why>`.
With `SB_AUDIT_API_RECORDS=off` no record is written; the `fleet ticket
taken` log line still is. A ticket refused for its call is a denied record
that names the ticket; a ticket that is no good is an `auth_denied` record.

Aerol's own action log (managed plane Phase 4 g) is not built yet. It
plugs in through `api.WithFleetTicketActionLog`, which gets each ticket
call once, after the handler, with its status.
