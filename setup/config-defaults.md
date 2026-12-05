# Config defaults reference

Operator reference for every boolean feature flag in `internal/config/config.go`:
its default, and **why** it defaults the way it does. Use this when deciding
whether a flag is safe to flip on for a deployment, or when reviewing a proposal
to change a shipped default.

Snapshot as of 2026-08-11. When you change a default in `config.go`, update the
matching row here.

## The rule for flipping a default on

A `false` default becomes `true` only when it has **soaked** — proven in an
integration/bench run — and its blocker is gone. The canonical example is
`SB_NETRULES_BACKEND`, which stayed `exec` behind an explicit "default remains
exec until the netlink path soaks" note until it did, then flipped to `netlink`
(now the default). Nothing should be flipped blindly: the `false` flags below
are off for security, a hard external-config/hardware dependency, or because the
feature is still mid-rollout.

## Already on — no action
| Env var | Notes |
|---|---|
| `SB_AUTO_RECONCILE` | true |
| `SB_ENABLE_CADDY` | true |
| `SB_INGRESS_PROXY_ROUTING` | true where it applies: a node with Caddy and a domain (`SB_ENABLE_CADDY` + `SB_DOMAIN`). Elsewhere (local mode, IP mode, Caddy off) the config clears it, so the node neither probes nor logs about it (one Debug line). Routing without per-sandbox Caddy writes (`plans/ingress-proxy-routing.md`): each per-sandbox write reloaded Caddy's whole config and dropped ~2.6% of new connections under churn. With the flag on, Caddy holds static routes and asks a loopback sandboxd DNS responder where each host goes, and raw TCP host ports move to kernel DNAT, so sessions survive sandboxd restarts. On a domain node it needs iptables and `SB_AUTO_RECONCILE` on workers (both defaults), and on a cluster ingress node the `~rt.internal` resolver routing domain install.sh sets up. A domain node without them refuses loudly (an ERROR line, after up to 60 s of resolver probes on an ingress node) and keeps per-sandbox Caddy routes. Default on since the routing gate (`plans/cluster-phase-2.md` §4.2): UC-171 and UC-357 with 0 failed connections, and the latency A/B, run from a server node of `cluster-hetero-lite-routing`. install.sh has written the flag explicitly since v0.6.0 (now on with `--domain`, off with `--no-ingress-proxy-routing`), so an existing install keeps its value until install.sh runs again; a node installed before v0.6.0 has no line and turns it on at its next start. Turning it off is detected on the next boot through the `ingress_proxy_routing_last_enabled` marker and rolled back in one Caddy load. Per-node, no flag-day. Terraform's `default_ingress_proxy_routing` is null by default (no installer flag, so on), `true` or `false` to force it; null renders the same user data as the old default false, so no running node is replaced (`Terraform/README.md`). `protocol=tls` port routes still write Caddy (TODOS.md). |
| `SB_REMOTE_UPGRADE` | true, except in enterprise mode, where it is false unless set (`plans/kubectl-style-cluster-ops.md` §6.3, eng D4). Whether the node accepts an upgrade command over the API; off, it refuses with `remote_upgrade_disabled` and is upgraded by hand with `sudo sandboxd upgrade node`, which this setting never blocks. A value that is not true or false fails boot. |
| `SB_UPGRADE_DRIVER` | empty. `operator` on a Kubernetes pod the AerolVM operator upgrades (C13). The node answers a rollout's stage and apply steps with `operator_driven`, so the leader marks its turn in order and waits for the operator to swap the pod's image, instead of calling it. On a server it also makes `aerolvm upgrade apply` and `rollback` refuse with `kubernetes_managed` unless the operator sends them: on Kubernetes, change `AerolCluster.spec.version`. Any other value fails boot. |
| `SB_CLUSTER_RESTART_WINDOW` | 120s (C8). How long the leader waits for a node that stopped cleanly (it announces "restarting" on SIGTERM) before it moves that node's sandboxes. `0` turns it off. |
| `SB_CLUSTER_ORPHAN_RETRY_RATE` | 200. How many failover sandboxes (`failover.policy=recreate`) the leader may move to a node with room each second, when they were orphaned because no node had room as their owner died. It retries every second, oldest first, and spends at most half of each second on it, so recovery never takes the leader from creates. At 200, the 33,000 sandboxes of a lost zone in a 100,000-sandbox cell wait under 3 minutes once room is back. Watch `aerolvm_cluster_failover_recovery_backlog` and `aerolvm_cluster_failover_recovery_oldest_seconds`. |
| `SB_RELEASE_URL` | `https://github.com/aerol-ai/microvm/releases/download`. Where `sandboxd upgrade node` downloads a release's files from when it is not given `--from`: `<url>/<version>/<file>`. Air-gapped sites point it at a mirror with the same layout. Read from the process environment, then from `/etc/sandboxd/sandboxd.env`. Every file is checked against the SHA-256 the command was given, so a mirror cannot change what is installed. |
| `SB_ENABLE_NETWORK_RULES` | true. Off (and on any non-Linux host) the docker, containerd and Firecracker runtimes have no firewall, so creates, starts and updates that ask for network policy are refused with `501 network_policy_unenforced`; WASM and isolate filter egress themselves and are unaffected. |
| `SB_NETRULES_BACKEND` | `netlink` (in-process nftables; `exec` = go-iptables fallback) |
| `SB_ENABLE_EVENT_MONITOR` | true. Also what ends a toolbox request (an exec, a file transfer, a session) the moment its container sandbox dies: the die/destroy event answers it 409 instead of leaving it to the connection timeout below. |
| `SB_TOOLBOX_DEAD_PEER_TIMEOUT` | `30s` — how long a toolbox connection (exec, file transfer, session, SSH-gateway shell) lives on once its sandbox stops answering without closing it, as a killed gVisor sandbox or Firecracker VM does. Keepalive probes start after 15s idle, every 5s, and the third unanswered one ends it; `TCP_USER_TIMEOUT` (Linux) 30s also bounds data the sandbox never acknowledges. A live sandbox's kernel answers the probes, so a command that runs for hours with no output is never cut. What it does cut is a sandbox that answers nothing for the whole bound while still existing: raise it if your sandboxes are paused (a gVisor or Firecracker snapshot) for longer. `0` = off (Go's default keepalive, about 2.5 minutes; about 15 minutes for unacknowledged data); otherwise at least `6s`, or the boot is refused. |
| `SB_ENABLE_SSH_GATEWAY` | true |
| `SB_LIVENESS_SOCKET` | `/run/sandboxd/live.sock` — the Unix socket (root `0600`) the install.sh watchdog (`sandboxd-healthcheck`) probes: `GET /livez` answers `200` with the phase (`booting`, `serving`, `stopping`) from its own listener, with no I/O and no lock, from the first moment of the boot. It is liveness only; `/health` stays the readiness check (store, engines, Caddy). The watchdog restarts sandboxd only after 3 failed liveness probes in a row of one daemon run over at least 90 s, never in the daemon's first 120 s and never while a start, stop or restart is under way. `off` closes the socket, and the watchdog then probes `/health` with the same rule. Must be absolute. |
| `SB_ENABLE_SERVERLESS` | true — wake path on out of the box |
| `SB_DOCKER_READY_SOCKET_ENABLED` | true. The setting is on, but the socket itself runs only where it is needed: on a cluster node, or with a warm pool on (`SB_DOCKER_POOL_ENABLED`, or `SB_CONTAINERD_POOL_ENABLED` on the containerd engine). The containerd pool turns it on for containerd sandboxes only; the docker engine's socket follows the first two. `false` turns the socket off everywhere and with it both warm pools. |
| `SB_DOCKER_BRIDGE_SLOTS` | `0`: the docker engine's bridge slot pool is sized at boot from the sandbox network (min(1,023 bridge ports, usable addresses) − 23 headroom − the pause-netns pool depth; 1,000 on a stock `docker0`), so a full bridge is a 503 capacity refusal and placement skips the node instead of dockerd failing the start. A set value replaces the derivation and is clamped to what the network holds. See "Per-node slot limits" below. |
| `SB_IMAGE_BUILD_GC_ENABLED` | true — both image janitors |
| `SB_WASM_MODULE_GC_ENABLED` | true |
| `SB_WASM_POOL_ENABLED` | true — warm-worker pool |
| `SB_FIRECRACKER_USE_JAILER` | true |
| `SB_FIRECRACKER_TEMPLATE_GC_ENABLED` | true |
| `SB_FIRECRACKER_SNAPSHOT_ENABLED` | true |
| `SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD` | true |
| `SB_FIRECRACKER_OVERLAY_ENABLED` | true |
| `SB_SECRET_FANOUT_MIN_ACK_WAIT` | `2s` — sync wait on HA create for ≥1 peer ACK before return. Cluster mode requires a positive value; remaining peers stay async. |
| `SB_EGRESS_ATTRIBUTION_ENABLED` | true — host-mediated egress destinations (wasm + isolate) into audit JSONL; dial-path only, never create. Set false to disable. |
| `SB_EGRESS_FQDN_ENABLED` | true — hostname entries in `network_allow_out` (plans/egress-domain-filtering.md, CEO D25). Inert until a sandbox uses one: no per-sandbox state otherwise. Needs the `aerolvm-egress-gateway` unit for container runtimes; without it (or on a privileged node) hostname creates get 501. `false` refuses them everywhere. |
| `SB_EGRESS_PROCID_SOCKET` / `SB_EGRESS_GATEWAY_USER` | `/run/aerolvm/egress-procid.sock` / `aerolvm-egress` — sandboxd answers the gateway's executable lookups for per-binary rules on this socket, group-owned by and answering only the gateway's user (the gateway can't read sandbox `/proc` itself). The gateway reads the same `SB_EGRESS_PROCID_SOCKET`. Empty turns lookups off: covered flows are refused. Where the gateway runs as a user this machine's `/etc/passwd` does not name (its own container, without systemd), set the user as `uid` or `uid:gid`. |
| `SB_EGRESS_GATEWAY_SOCKET` | `/run/aerolvm/egress-gateway.sock` — sandboxd ↔ egress-gateway UDS, created root-owned 0600 by `aerolvm-egress-gateway.socket`. A split Kubernetes worker pod sets `/run/aerolvm-egress/egress-gateway.sock`, in a folder only the `egress` container writes. |
| `SB_EGRESS_DNS_PORT` / `SB_EGRESS_PROXY_PORT` (sandboxd) | 53054 / 15080 — the gateway's listener ports as sandboxd's node guard opens them to sandboxes. Set them in `sandboxd.env` too when `egress-gateway.env` changes them; until then the guard follows the ports the gateway reports it listens on (and logs the mismatch). 1-65535 and different, or the boot is refused. |
| `SB_TLS_ACME_CA` / `SB_TLS_ACME_CA_ROOT` | unset — ACME directory (https) and its root PEM for custom-domain certificates on a network with no route to Let's Encrypt (plans/egress-domain-filtering.md §5.10 PC-5). install.sh `--acme-ca` / `--acme-ca-root` set these and the Caddyfile's `acme_ca` / `acme_ca_root` for the wildcard certs. Re-read at every start; unset goes back to public ACME. |
| `SB_TLS_ISSUER` | `acme` — `internal` makes Caddy's own CA issue custom-domain certificates (labs); install.sh `--tls-issuer internal` also switches the wildcard sites to `tls internal`, with no DNS provider. |
| `SB_TLS_CERT_WATCH_FILE` | Empty — a certificate Caddy loads from a file (its Caddyfile names it with `tls <cert> <key>`). sandboxd checks it every minute and, when it changes, makes Caddy load its certificates again. For Kubernetes, where cert-manager renews the wildcard into a mounted Secret and no node holds a DNS token. |
| `SB_EGRESS_OPERATOR_FILE` | unset — the private-cloud operator file (default policy, ceiling, deny floor, internal zone, upstream proxy, control-port guard, org profiles, built-in profile switch); see `setup/runbooks/egress-gateway.md`. Unset keeps every default. An invalid file at boot refuses creates (503) until fixed. |
| `SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT` | false — `true` gives a container, gVisor or Firecracker create that sets no egress policy (and gets no operator `default_policy`) a deny list of 10/8, 172.16/12, 192.168/16 and 169.254/16, with the node's private DNS resolvers (read at boot) left open as /32 allows; stored on the sandbox. A create with its own policy keeps it. The WASM workers read it too and keep a no-policy WASM sandbox off private ranges. Needs `SB_ENABLE_NETWORK_RULES=true` (boot refuses otherwise). Plan T4; whether it becomes the default is a later release's call. |
| `SB_EGRESS_DENY_FLOOR_CIDRS` | empty — comma list of addresses and CIDRs (IPv4 or IPv6) added to the deny floor next to the cloud metadata endpoints: no policy, profile, internal zone or CIDR allow opens them. On Kubernetes, the API server's Service and endpoint addresses (C24). Enforced by the host-firewall floor, the egress gateway, and the WASM and isolate dial guards. Bad entries, host bits set, `/0`, an overlap with `SB_CONTAINERD_BRIDGE_SUBNET` (or the Firecracker TAP range when Firecracker is on), or `SB_ENABLE_NETWORK_RULES=false` refuse the boot. Set the same value in `egress-gateway.env`. |
| `SB_EGRESS_DENY_FLOOR_FILE` | empty — a file of more deny-floor addresses (one per line, or commas) that may change while sandboxd runs. Read at boot (a file that cannot be read, or a bad entry, refuses the boot, as for `SB_EGRESS_DENY_FLOOR_CIDRS`), then every 10 s by sandboxd, its WASM workers and the egress gateway; a change reaches the host-firewall floor and the dial guards without a restart, and a file that cannot be read later keeps the addresses in force. On Kubernetes the operator keeps the API server's current addresses here, from a ConfigMap each worker pod mounts (C24). Needs `SB_ENABLE_NETWORK_RULES=true`. |
| `SB_EGRESS_PRIVATE_DEFAULT_CIDRS` | empty — comma list of extra ranges treated like RFC 1918: added (IPv4) to the `SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT` deny list, and refused by the WASM, isolate and gateway guards unless a policy CIDR allows them. On Kubernetes, the cluster's pod, Service and node ranges (C24); a bank opens one with an egress profile. Needs `SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT=true`; the same boot checks as the floor. Set the same value in `egress-gateway.env`. |
| `SB_CREATE_POLICY_FILE` | unset — the operator create policy (allowed images, registries and runtimes; max cpu, memory and disk; `require_non_root`; `allow_gpu`), checked at every create and resize; see `docs/src/content/docs/enterprise/create-policy.mdx`. Unset keeps every default. Reloaded within 10 s of an edit or on SIGHUP (a bad edit keeps the last good file); missing or invalid at boot refuses creates and resizes (503 `create_policy_invalid`) until fixed. |
| `SB_EGRESS_PROFILE_APPLY_QPS` | 50 — sandboxes per second a node re-applies after an egress profile changes, so one profile edit can't flood the gateway and firewall (D21). |
| Egress gateway (`/etc/sandboxd/egress-gateway.env`) | `SB_EGRESS_DNS_PORT` 53054, `SB_EGRESS_PROXY_PORT` 15080, `SB_EGRESS_DNS_UPSTREAMS` (host resolver), `SB_EGRESS_DNS_QPS` 50 per sandbox, `SB_EGRESS_PROXY_MAX_CONNS` per node: when unset, as many as the gateway's memory limit holds (1024 in the chart's 128 MiB egress container; each 64 MiB more adds 1024), and 16384 with no memory limit, `SB_EGRESS_PROXY_MAX_CONNS_PER_SANDBOX`: when unset, a 16th of that fitted node cap, from 32 up to 512 (64 in the chart's egress container), and 512 when `SB_EGRESS_PROXY_MAX_CONNS` is set (a per-sandbox cap set above the node cap is kept, with a warning in the gateway's log), `SB_EGRESS_LEARNED_MAX` 512 per sandbox, `SB_EGRESS_AUDIT_BUFFER` 10000 events, `SB_EGRESS_INSPECT_MAX_BODY_BYTES` 268435456 (256 MiB, the largest request body to a host with an inspect rule; larger gets 413), `SB_EGRESS_STATE_DIR` `/var/lib/aerolvm-egress`, `SB_EGRESS_PEER_CGROUP` `sandboxd.service` (`none` for a gateway in its own container: see the egress-gateway runbook, "Without systemd"). Sized for the 100k-sandbox fleet budget (plans/egress-domain-filtering.md §8.2). |

## 🔴 Must stay off — security / safety
| Env var | Why off is correct |
|---|---|
| `SB_ENTERPRISE_MODE` | Opt-in fail-fast profile; local development keeps its lightweight defaults. Production deployments should enable it. Requires an `SB_PAT_TOKEN` of at least 32 bytes, and named credentials for people (`plans/identity-and-access.md` §5.12): `SB_IDENTITY_ENABLED=true` (tokens-only is enough; an identity file is optional, so air-gapped installs work), `SB_PAT_SCOPE=host`, an `SB_TOKEN_MAX_TTL` of at most 90 days, `SB_AUDIT_API_RECORDS` not `off`, and `SB_AUDIT_API_DURABLE` not `false`. With an external `SB_SECRET_PROVIDER` it also requires `SB_SECRET_PROVIDER_STRICT_BOOT=true` and a hardware PKCS#11 slot, and `SB_CREDENTIAL_KEY_CUSTODY=wrapped` (plans/customer-key-custody.md §7, F2; the release before only warned). |
| `SB_CONTAINER_PRIVILEGED` | Privileged containers = sandbox escape. |
| `SB_FIRECRACKER_NESTED_VIRT` | `true` lets Firecracker guests see the CPU's virtualization extensions (Intel VMX, AMD SVM) and run VMs of their own. Off, every VM the node boots gets a CPU config hiding them, which keeps KVM's nested-virtualization code (a recurring source of host kernel CVEs, such as the nested-SVM INIT bug CVE-2026-99312) out of a guest's reach; KVM lets a guest enable VMX or SVM only when its CPUID has the flag. x86_64 only (arm64 guests get no EL2 from Firecracker). A snapshot keeps the CPU it booted with, so templates saved under the other setting are saved again after start, one at a time and without leaving service (their clones get the old CPU until then), stopped sandboxes keep theirs (logged, `aerolvm_firecracker_nested_virt_kept_starts_total`), and a move of a sandbox saved with it on to a node with it off is refused. The host-level switch is `kvm_intel`/`kvm_amd` `nested=0`. |
| `SB_CLUSTER_INSECURE_GOSSIP` | Disables gossip encryption. |
| `SB_CLUSTER_INSECURE_CREDENTIALS` | Disables credential protection. |
| `SB_RESOURCE_LIMITS_DISABLED` | *Disables* cgroup limits; `false` already = limits ON. |
| `SB_SANDBOX_PIDS_LIMIT` | Processes and threads per container sandbox; default `4096`, `0` = unlimited (refused in enterprise mode). A gVisor sandbox gets the cap inside gVisor, lowered to one per MiB of its memory (1024 for the default 1 GB), and a host cgroup limit of twice that plus 1024 for gVisor's own threads. |
| `SB_SANDBOX_INTERCONNECT` | `true` lets sandboxes on one server reach each other; default `false` (isolated, refused in enterprise mode). |
| `SB_SANDBOX_NODE_PORTS_ALLOW` | Extra ports of the server itself every sandbox on it may reach, such as `8080,5353/udp` (tcp when bare). Default empty: sandboxes are default-denied from their own server (the node guard, `AEROLVM-NODE` in INPUT), except the egress gateway's DNS and proxy ports (when the gateway runs), DNS on a server address the sandboxes' resolver names, and 80/443 on a server that serves ingress (unless `SB_SANDBOX_NODE_INGRESS=false`). No ranges. A control or host-service port (API, SSH gateway, Raft, gossip, cluster mTLS, host-port redirect, 22, 111) or the gateway's own port refuses the boot; any entry refuses it in enterprise mode. Logged at every boot. |
| `SB_SANDBOX_NODE_INGRESS` | `true`: on a server that serves ingress (Caddy on, ingress role), sandboxes may reach its 80 and 443, which the internet reaches on that address anyway. `false` keeps them closed to sandboxes, as the Kubernetes chart sets: there the internet reaches them through a Service, a sandbox's traffic to the public name leaves the pod and still works, and a direct path to the pod would skip the private-range block when that Service is internal. |
| `SB_DISK_LIMIT_CHECK_INTERVAL` | How often a container sandbox's writable layer is checked against its disk size; one past it is stopped. Default `15s`, `0` = off. |
| `SB_ENABLE_PPROF` | Serves Go's profiler at `/debug/pprof/` to `admin` callers only (`fleet.admin`, like `/debug/vars`); `401` without a token, `403` for any other role, `404` while off. Off because a profile exposes the daemon's goroutines, heap and command line and costs CPU to take. Not forwarded by Caddy, so it is per node on the API port. Turn on to debug, then off. |
| `SB_ALLOW_UNENFORCED_NETWORK_POLICY` | With the host firewall off, accepts network policy (block-all, address lists, hostname rules, byte caps) that nothing enforces: the sandbox runs unfiltered while GET shows the policy (with `egress_status: "unenforced"`). Local development only; boot logs a warning and every accepted sandbox logs one. Refused when `SB_ENTERPRISE_MODE=true`. `install.sh --local` does not set it. |

## Lifecycle defaults

| Env var | Default | Notes |
|---|---|---|
| `SB_IDLE_TIMEOUT_MIN` | `0` (off) | Stops a running sandbox idle this many minutes, if it has no lifecycle timers of its own. Applied by the lifecycle sweep, so it reaches every such sandbox, old ones included. |
| `SB_DEFAULT_DESTROY_IF_IDLE_FOR` | `0` (off) | Go duration (`2h`), at most `720h`. Written as `destroy_if_idle_for` into a new sandbox created with no lifecycle timers of its own, so a crashed client cannot leak sandboxes. Off by default because turning on a delete timer is the operator's choice; it never reaches sandboxes created before it was set. |
| `SB_MAX_AGE` | `0` (off) | Go duration (`168h`), at most `720h`. Written as `destroy_at_age` the same way. When either is set and `SB_IDLE_TIMEOUT_MIN` comes before the idle delete, that idle stop is written in too. |

## Secret provider (SB_SECRET_PROVIDER)

| Env var | Default | Notes |
|---|---|---|
| `SB_SECRET_PROVIDER` | `local` | `local` \| `awskms` \| `vault` \| `pkcs11`. Off-state is `local` — never contacts a key store unless explicitly set. See `docs/.../cluster-secrets.mdx` and `docs/.../enterprise/key-custody.mdx`. |
| `SB_SECRET_AWS_KMS_KEY_ID` | (empty) | Required when `SB_SECRET_PROVIDER=awskms`. Set with another provider, the node still opens AWS KMS rows (step 1 of a provider switch). |
| `SB_SECRET_VAULT_ADDR` | (empty) | Vault or OpenBao URL. Required when `SB_SECRET_PROVIDER=vault`. `https`, or `http` only to loopback (a local `vault proxy`). Set with another provider, the node already opens vault rows. |
| `SB_SECRET_VAULT_KEY_NAME` | (empty) | Transit key name. Required with `SB_SECRET_VAULT_ADDR`. |
| `SB_SECRET_VAULT_TRANSIT_MOUNT` | `transit` | Transit mount path. |
| `SB_SECRET_VAULT_TOKEN_FILE` | (empty) | Token file written by Vault Agent auto-auth; re-read when it changes and once more after a 403. Empty means `SB_SECRET_VAULT_ADDR` is a local `vault proxy` that adds the token, so sandboxd holds none. `VAULT_TOKEN` is never read. The token may hold only `update` on the encrypt and decrypt paths: a token with `create`, `sudo` or `root` there stops the boot, because Transit would recreate a deleted key and undo a revoke. The hourly rewrap sweep also needs `read` on `<mount>/keys/<key>` to learn the latest version. |
| `SB_SECRET_VAULT_NAMESPACE` | (empty) | Vault Enterprise namespace (`X-Vault-Namespace`). |
| `SB_SECRET_VAULT_CACERT` | (empty) | PEM CA bundle for a private PKI. |
| `SB_SECRET_PKCS11_MODULE` | (empty) | Path to the HSM vendor's PKCS#11 `.so`. Required when `SB_SECRET_PROVIDER=pkcs11`. It loads only in the `sandboxd --pkcs11-helper` child process, never in sandboxd. Set with another provider, the node already opens p11 rows. |
| `SB_SECRET_PKCS11_TOKEN_LABEL` | (empty) | Token (partition) label; must match exactly one slot. |
| `SB_SECRET_PKCS11_PIN_FILE` | (empty) | User PIN file; refused if it has group or other permission bits (0400 or 0600 pass). |
| `SB_SECRET_PKCS11_KEY_LABEL` | (empty) | Label of the AES-256 key used for new wraps. |
| `SB_SECRET_PKCS11_DECRYPT_KEY_LABELS` | (empty) | Comma-separated older labels still allowed for unwrap during a rotation. |
| `SB_SECRET_PKCS11_GCM_IV` | `auto` | Who picks the AES-GCM IV: `auto` probes at helper start on a throwaway session key, `hsm` (the token writes it, e.g. AWS CloudHSM) or `caller` (sandboxd picks a random IV, e.g. SoftHSM2). An all-zero IV is always refused. |
| `SB_SECRET_PKCS11_RUN_DIR` | `/run/sandboxd/pkcs11` | Directory (made 0700) for the helper's 0600 Unix socket. |
| `SB_SECRET_PROVIDER_STRICT_BOOT` | `false` | Fail daemon start when the boot canary of any external provider fails. Default fail-open with a warning. Required for every external provider in enterprise mode. |
| `SB_SECRET_PROVIDER_MAX_INFLIGHT` | `8` | Foreground key-store calls in flight per node (1–256). One slot is kept for creates; background work has 2 more slots of its own. Lower it to fit an HSM partition's session limit or one Vault active node's capacity. Throttled calls back off inside the caller's deadline, then fail 503 `key_store_throttled`. |
| `SB_CREDENTIAL_KEY_CUSTODY` | `file` | `file` \| `wrapped`. `file` keeps the server key in the env or `SB_CREDENTIAL_ENCRYPTION_KEY_PATH` (today's behavior). `wrapped` keeps only a copy wrapped by the external provider at `SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH`, unwrapped at boot (one try, 10 s; systemd restarts on failure). Boot refuses if a plaintext key is set or its file exists; a fresh single node generates the key, cluster nodes never do (a join hands them the cluster's wrapped file). Manage it with `sandboxd key` (status, verify, wrap, rewrap, unwrap, ack-migration, rotate); `install.sh` and `sandboxd init` take `--key-custody wrapped`. Default stays `file`: wrapped custody needs a customer key store. |
| `SB_SECRET_PROVIDER_RECHECK_INTERVAL` | `5m` | With wrapped custody, how often each node unwraps its server-key file again (±10% jitter) to notice a revoke. Minimum 10s. One key-store call per node per interval, on the background budget. The same tick re-reads the server-key ring with either custody, so a `sandboxd key rotate` step reaches a node without a restart, and while a rotation is in progress it reseals rows onto the current key (local AES work, no key-store call). |
| `SB_SECRET_PROVIDER_REVOKE_AFTER` | `3` | Consecutive "key revoked" re-check results that stop the node: the server key leaves memory (every sealed read fails 503 `key_revoked`), the egress CA and injection secrets leave the gateway, SSH sessions and proxied toolbox streams end, health reports `key_custody: revoked`. A 403, an outage or a retired key version never count. The first good re-check brings the node back. 5m × 3 ≈ 15 minutes. |
| `SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH` | `/var/lib/sandboxd/credential_encryption.key.wrapped` | The wrapped server key used with `SB_CREDENTIAL_KEY_CUSTODY=wrapped`. In cluster mode it is what the shared-key check looks for instead of the plaintext key. After `sandboxd key rotate --stage` it holds the server-key ring (format 2), which older builds refuse to read. |
| `SB_CREDENTIAL_KEY_RING_PATH` | `SB_CREDENTIAL_ENCRYPTION_KEY_PATH` + `.ring` | With `SB_CREDENTIAL_KEY_CUSTODY=file`, the server-key ring that `sandboxd key rotate` writes (plaintext, 0600). Once it exists it holds every live server key; a key in `SB_CREDENTIAL_ENCRYPTION_KEY` or the key file must match its key 0 until key 0 is retired, after which it should be removed. In cluster mode it satisfies the shared-key check. Unused until the first rotation. |
| `SB_SECRET_RECIPIENT_BACKUP_COUNT` | `2` | Non-owner seal recipients for HA creates. |
| `SB_SECRET_FANOUT_MIN_ACK_WAIT` | `2s` | Bounded sync wait for ≥1 backup ACK on HA create. Cluster mode requires `>0`; zero ACKs retract the secret and fail the create. |
| `SB_SECRET_AUDIT_RETENTION_DAYS` | `30` | Local `{Dir(DBPath)}/audit/secrets.jsonl` and `sandbox_audit_acl` retention. Appends are fsynced at least once per second and at shutdown; pruned daily (and on sink start). **`0` means retain nothing beyond the crash buffer** — post-delete ACL rows go at the next sweep and the JSONL keeps one day for the export tailer. It never means forever. Removal is by record time anywhere in the file: the expired prefix is dropped; an expired record that landed behind a newer one (spill drain, worker ingest) becomes a hash-only `retention_redacted` stub so the chain still verifies (runbook: secrets-and-audit). |
| `SB_SECRET_AUDIT_STRICT_BOOT` | `true` | Refuse daemon startup when the local secret-audit writer cannot be opened or its hash chain fails verification. A torn final record from an unclean shutdown is not a failure: it is cut at open and recorded as a `reason=torn_tail` gap marker. |
| `SB_SECRET_AUDIT_BOOT_VERIFY` | `full` | How much of `secrets.jsonl` boot re-reads before the writer opens. `full`: every record, in **one** pass with O(1) memory (the witness check rides on the same pass, probing for the witnessed head instead of holding every hash in memory) — boot is O(retained volume). `checkpoint`: verify from the writer's last fsynced checkpoint (`secrets.verified`, written every sync) — O(bytes since the last sync) — then re-verify the whole chain in the background right after boot. A background failure withholds local audit reads (`503`), disables the read index, and fires `SandboxdAuditChainBroken`, instead of refusing to start. Trade-off: for the minutes the background pass takes, an in-place edit of the already-verified prefix is not yet detected; the tail, the checkpoint record, and everything appended after boot are verified synchronously. Recommended for large logs (multi-GB) where a full read at every restart is minutes of downtime; the default keeps the strict contract exactly as before. |
| `SB_SECRET_TOMB_RETENTION_DAYS` | `30` | Retain delete fences after all peer ACKs; `0` disables tombstone GC. Live/pending rows are never pruned. |
| `SB_SECRET_OUTBOX_STANDALONE_GRACE` | `1h` | Only matters with cluster mode **off** on a node that was a cluster member. Peer obligations it can never send (pending peer PUTs/DELETEs) and sealed rows for sandboxes it no longer has are retired once older than this; the grace keeps them across a brief cluster-off restart so a node that rejoins still owes them. `0` retires on the first sweep. Without this, a cluster→single-node downgrade leaked those rows forever. |
| `SB_EGRESS_ATTRIBUTION_ENABLED` | `true` | Wasm/isolate egress destination records in the same audit JSONL (`kind=egress`). Observational; off create path. |

### Audit rate limits (security parameters)

These bound amplification on `GET /v1/sandboxes/{id}/audit` (one client call → N peer reads). They are **security parameters**, not throughput knobs. On reject the API returns `429` with `Retry-After` — never silent truncation.

| Env var | Default | Notes |
|---|---|---|
| `SB_AUDIT_RATE_LIMIT_IDENTITY` | `10` | Per-`OwnerRef` token rate (req/s). Burst 20. |
| `SB_AUDIT_RATE_LIMIT_OPERATOR` | `50` | Operator PAT bucket (req/s). Burst 100 — generous for incident response. |
| `SB_AUDIT_RATE_LIMIT_NODE` | `50` | Global per-node ceiling (req/s). Burst 100. The only effective bound on OSS (single operator identity). |

The cluster-internal per-sandbox audit endpoint that ingress fan-out hits has its own per-node bucket at the same rate (`SB_AUDIT_RATE_LIMIT_NODE`), so a fleet-wide storm of peer reads cannot starve a node's own public audit traffic or the other way round. A node whose 8 local read slots stay busy for 50 ms answers `429` + `Retry-After: 1` (`aerolvm_audit_query_busy_total`) instead of queueing the request until its deadline turns into a 504.

### Audit read index

| Env var | Default | Notes |
|---|---|---|
| `SB_AUDIT_INDEX_ENABLED` | `true` | Keep a per-sandbox posting-list index (`secret_audit_index` in the SQLite store) over the local `secrets.jsonl` so a page of one sandbox's history is O(page) — the index names the records the page needs and only those are read and hash-checked. Derived data: rebuilt in the background from the file whenever they disagree, and reads scan the file meanwhile (`aerolvm_audit_index_ready`, `aerolvm_audit_query_scan_fallback_total`). Off means every page scans every retained record on the node, the pre-index behaviour; only useful to isolate a suspected index fault. Design: `plans/audit-read-index.md`. |

Whole-chain verification no longer runs on every page read. It runs at boot, before every retention sweep, incrementally as records are indexed (a break disables the index and withholds reads with `503` until an operator repairs the log), and on demand via `POST /v1/audit/verify` (operator PAT; O(file); one at a time per node; `aerolvm_audit_chain_verify_ok`).

`vault` is accepted as a known name but **fails boot** with a not-implemented error (no silent fallback to local).

## API overload protection (SB_API_LIST_*)

A cluster-wide sandbox list (`GET /v1/sandboxes`, and the Daytona, E2B and
Runloop lists) fans out: a placement-page read from the control plane and one
request per owner node. Each node runs only so many at once; past that a list
waits briefly for a slot and is otherwise answered `503` + `Retry-After: 1`
with code `overloaded`, instead of queueing until it takes 30 s and the node
falls over (bank flagship ramp, 2026-11-01: 1024 concurrent list clients gave
a 37 s p99 and 5,081 `502`s from a node the watchdog restarted). A single node
(cluster off) and a peer's forwarded list hop are never gated. Concurrent
identical placement-page reads on a node share one control-plane request, and
each still comes from a read that began after its caller asked.

The slots are shared fairly between tenants. A tenant is the owner a
credential acts for (a team for `avm_` team tokens and OIDC identities, the
account for a managed identity), never the token, so minting more tokens buys
no more share; every unscoped caller (the PAT, fleet-wide tokens) is the one
`operator` tenant. A tenant may hold at most its share of a node's slots.
When lists must wait, freed slots go to waiting tenants in turn (round-robin),
not first come first served, so a quiet tenant waits at most one turn of each
other waiting tenant, not behind a noisy tenant's hundreds of lists. A list refused
because its own tenant holds its share gets `429` + `Retry-After: 1` with
code `rate_limited`; a list refused because the node is full while its tenant
is within its share keeps `503` `overloaded`. Either refusal comes only after
the queue wait, so a client that ignores `Retry-After` still makes at most two
requests a second per connection.

| Env var | Default | Notes |
|---|---|---|
| `SB_API_LIST_MAX_INFLIGHT` | `16` | Cluster-wide lists this node runs at once. Matches the cluster transport's 16 pooled connections per peer, so list fan-out reuses mTLS connections rather than opening new ones. A healthy list holds its slot for milliseconds, so 16 slots serve thousands of lists a second and fill only when owners or the control plane slow down. Raise it on nodes with more CPU. `0` = no limit (the behaviour before this setting). Anything but a whole number refuses the boot. |
| `SB_API_LIST_MAX_INFLIGHT_PER_TENANT` | a quarter of `SB_API_LIST_MAX_INFLIGHT`, at least 1 (`4` by default) | How many of a node's list slots one tenant may hold. With the default, one tenant's burst runs 4 lists at once and three quarters of the node stay free for everyone else. Raise it for few tenants with bursty but legitimate list traffic; the node limit still applies. `0` = no per-tenant share (one tenant may take every slot; turns stay round-robin). More than `SB_API_LIST_MAX_INFLIGHT`, or anything but a whole number, refuses the boot; ignored when `SB_API_LIST_MAX_INFLIGHT=0`. |
| `SB_API_LIST_QUEUE_WAIT` | `500ms` | How long a list waits for a free slot before it is refused (`503`, or `429` when its tenant holds its share). Short on purpose: inside every SDK's own retry backoff (they retry `503` up to 3 times, about 1-1.75 s in all). `0` = refuse at once. |

Metrics (none labelled by tenant): `aerolvm_api_list_inflight`,
`aerolvm_api_list_queued`, `aerolvm_api_list_tenants` (tenants with a list in
flight or queued), `aerolvm_api_list_admitted_total`,
`aerolvm_api_list_shed_total` (`503`, alert `SandboxdAPIListShedding`),
`aerolvm_api_list_rate_limited_total` (`429`, alert
`SandboxdAPIListTenantRateLimited`), and the configured
`aerolvm_api_list_max_inflight` and `aerolvm_api_list_max_inflight_per_tenant`.
Which tenants: `GET /debug/vars` (fleet admin only) has `api_list_gate`, the
gate's totals and its 10 busiest tenants by name, most refused first.

## Exec output limits (SB_EXEC_OUTPUT_*)

Buffered exec (`POST /v1/sandboxes/{id}/toolbox/process/execute`, Daytona
`process.executeCommand`) returns a command's whole output in one JSON reply.
A caller can cap each stream (`max_stdout_bytes`, `max_stderr_bytes`); these
two settings let the operator fill in a cap and bound it. sandboxd writes them
into the exec request before forwarding it to the sandbox's agent, so they
hold on every runtime and on agents already running, with no extra round trip
(plan `agent-sandbox-feature-parity.md`, E1/ER5). Exec streams, sessions and
E2B commands are not buffered and are not covered. Whatever is set, the agent
keeps at most 64 MiB of each stream.

| Env var | Default | Notes |
|---|---|---|
| `SB_EXEC_OUTPUT_DEFAULT_BYTES` | `0` (off) | The per-stream cap for an exec that sets none. |
| `SB_EXEC_OUTPUT_MAX_BYTES` | `0` (off) | The largest cap an exec may ask for; a larger one, or none, is lowered to it. With it set, an exec body over 8 MiB is refused `413` (sandboxd reads the body to apply the cap and will not buffer more); with only a default, such a body passes through untouched. |

A default above the maximum, a negative value, or anything but a whole number
refuses the boot (unlike most numeric settings, which keep their default on a
typo, because the default here is "no limit"). Off, the exec path is
byte-for-byte unchanged. An agent older than the caps ignores them. In a
cluster each node applies its own values, so set them the same everywhere.

## Audit export connectors (SB_AUDIT_EXPORT_BACKEND)

Modeled on kube-apiserver's audit backends (`plans/audit-export-connectors.md`):
the local hash-chained JSONL is the buffer, one cursor-tailer ships batches,
and the backend is pluggable. Raft never carries audit history. Delivery is
at-least-once — receivers dedupe on `Idempotency-Key` / `X-Aerol-Audit-Batch-ID`
(the S3 object key *is* the batch id, so a re-send overwrites, not duplicates).
A failing backend never drops evidence: the cursor lags, retention refuses to
rotate unexported bytes, and `aerolvm_audit_export_lag_bytes` grows visibly.

| Env var | Default | Notes |
|---|---|---|
| `SB_AUDIT_EXPORT_BACKEND` | `noop` (`webhook` when `SB_SECRET_AUDIT_EXPORT_URL` is set) | `noop` \| `stdout` \| `file` \| `webhook` \| `s3` \| `bus`. `noop` keeps evidence on local disk only and claims nothing more. Enterprise mode requires a non-noop backend or an injected `controlplane.AuditExporter`. |
| `SB_AUDIT_EXPORT_BATCH_MAX` | `4096` | Events per shipped batch (≤ 65536). |
| `SB_AUDIT_EXPORT_FLUSH_INTERVAL` | `1s` | Tailer tick (≥ 100ms). |
| `SB_AUDIT_EXPORT_MAX_BACKOFF` | `5m` | Retry cap after a failed export; exponential with full jitter from the flush interval. |
| `SB_AUDIT_QUEUE_MAX` | `1024` (`8192` enterprise) | Bounded in-memory emit queue in front of the JSONL. Emit never blocks a request. |
| `SB_AUDIT_OVERFLOW_POLICY` | `gap` (`spill` enterprise) | Full queue: `gap` drops and writes a counted `gap` marker; `spill` durable-appends to `secrets.spill.jsonl` (gap only if that fails). |
| `SB_AUDIT_EGRESS_SANDBOX_RATE` | `25` | Per-sandbox egress evidence budget, records per second, applied at the audit writer on every path (worker ingest, worker spill, in-process mediators) so a busy or compromised sandbox cannot grow the node-global evidence file or push other tenants' secret-open records into the overflow path. Records over budget are not written; they are counted and reported as one `egress` record per sandbox with `reason=rate_limited` and `dropped=n`, indexed under that sandbox only. `0` disables the budget (refused in enterprise mode). Workers get `429` for a refused record and do not spill it. |
| `SB_AUDIT_EGRESS_SANDBOX_BURST` | `250` | Burst for the budget above: a sandbox keeps full per-connection evidence for bursts up to this size, then `SB_AUDIT_EGRESS_SANDBOX_RATE` per second. |
| `SB_AUDIT_EXPORT_FILE_PATH` | (empty) | `file` backend target; `-` = stdout. A log backend for shippers, not durable storage. |
| `SB_AUDIT_EXPORT_WEBHOOK_URL` / `SB_AUDIT_EXPORT_WEBHOOK_BEARER_TOKEN` | (empty) | Aliases of `SB_SECRET_AUDIT_EXPORT_URL` / `..._BEARER_TOKEN`. Batched NDJSON POST; redirects are refused. |
| `SB_AUDIT_EXPORT_WEBHOOK_HMAC_KEY` | (empty) | Signs each body: `X-Aerol-Signature: sha256=<hex hmac>`. |
| `SB_AUDIT_EXPORT_WEBHOOK_CA_FILE` / `_CERT_FILE` / `_KEY_FILE` | (empty) | Receiver pinning and client-certificate (mTLS) auth. Enterprise webhooks must be `https` with at least one of bearer, HMAC, or client cert. |
| `SB_AUDIT_EXPORT_S3_BUCKET` / `_PREFIX` / `_ENDPOINT` / `_REGION` / `_PATH_STYLE` | (empty) | Any S3-compatible store; one object per batch at `<prefix>/node=<id>/<yyyy>/<mm>/<dd>/<batch>.jsonl`. Credentials come from the default AWS chain. Enterprise requires an `https` endpoint. |
| `SB_AUDIT_EXPORT_BUS_BROKERS` / `_TOPIC` | (empty) | Consumed by a registered `auditexport.BusPublisher` (Kafka/NATS client linked into the build). Without one, boot fails with `not implemented`. |
| `SB_AUDIT_DELETED_GRACE` | `1h` | How long the Raft FSM keeps a **routing stub** (owner_ref + evidence nodes) for a deleted sandbox so any ingress can still route a post-delete audit read. A grace window, never history: hard cap 24h; `0` disables it (pure Kubernetes mode — post-delete history is the backend's). |
| `SB_AUDIT_DELETED_INDEX_MAX` | `100000` | Hard cap on that stub index, oldest log index evicted first. Bounds FSM memory and snapshot size regardless of delete rate. Carried in each delete command so every replica evicts identically. |

Sandbox environment values are always encrypted in `sandbox_env`, and toolbox
bearer tokens are always encrypted in `sandboxes.toolbox_token_sealed`. There
are no plaintext storage columns or compatibility flags for either path. A
database containing the removed plaintext columns is rejected at boot; deploy
this schema as a coordinated, one-way change.

## API action records (SB_AUDIT_API_RECORDS)

Create, delete, exec, file, port, snapshot and token calls each write one
hash-chained `api` record naming the caller (`plans/identity-and-access.md`
§5.9): `ref` is the route pattern, `request` holds the method, status, the
exec body's keyed digest (`SB_AUDIT_EXEC_COMMAND`), and the object a
non-sandbox route acts on. Only the node
that runs the handler records; a forwarded call is recorded by its owner with
the edge as `caller.via`. Refused calls are records too: a 403 is an `api`
record with `result: denied`; a refused credential (401) is an `auth_denied`
record, at most one per source address per minute: the first 401 is written at
once, and the 401s folded after it are written as one record when the minute
closes (within about 70 s of the first, even if the address goes quiet), its
`dropped` counting them. A graceful shutdown writes the counts still owed; a
crash loses the folded 401s of each address's open minute. SSH session opens and the daemon's own destructive work
(lifecycle auto-stop and auto-delete, the reconcile reap, the orphan delete)
write `api` records with `caller: sandbox_key` and `caller: system:<subsystem>`.
Records are buffered (no fsync on the request path) and, like every new
record field, written only once every cluster member runs the release. At
10k calls/s fleet-wide that is ~5 records/s per node, ~170 MB per node per day
before flood control, inside the existing retention and export.

| Env var | Default | Notes |
|---|---|---|
| `SB_AUDIT_API_RECORDS` | `mutations` | `mutations` records every non-GET call, every toolbox call (file reads too: files can hold secrets), token listing and every refused call. `all` adds plain GETs. `off` records none and costs nothing per request (refused in enterprise mode). `cluster.internal` traffic, `/health` and the outer `/mcp` request are never recorded; each MCP tool's inner call records itself with `request.surface: mcp`. |
| `SB_AUDIT_API_FLOOD_CONTROL` | `budget` | `budget`: a token bucket per (sandbox, caller); calls over it are counted into one `rate_limited` record naming the caller, the count (`dropped`) and the routes. `coalesce`: identical calls (same caller, route, sandbox, status, digest) within one second become one record with `request.count`; different commands never merge, and nothing is capped. `both`: coalesce, then budget. A node hosting sandboxes of more than one owner always budgets: `coalesce` runs as `both` there, and every change of the effective mode writes an `api_flood_mode` record. Gauge: `aerolvm_audit_api_flood_mode{key=<configured>,key2=<effective>}`. Records with no sandbox (token and cluster admin calls), durable records, secret opens and gap markers are never budgeted. |
| `SB_AUDIT_API_RATE` / `SB_AUDIT_API_BURST` | `20` / `100` | The budget above, per (sandbox, caller): a caller keeps one record per call for bursts up to the burst size, then this rate. `aerolvm_audit_api_rate_limited_total` counts the calls folded into `rate_limited` records. |
| `SB_AUDIT_EXEC_COMMAND` | `digest` | `digest` records a keyed digest of an exec request body, `hmac:<key id>:<hex>`: an HMAC-SHA256, under a key derived from the current server key, of the body's SHA-256, hashed as it streams (never buffered). It proves which command ran without recording it, because commands carry secrets, and a reader of the log or its exports cannot test a guessed secret against it. Identical bodies get the same digest on every node until the server key is rotated. With the server key revoked the record carries no digest. Records from older releases keep their plain SHA-256. `full` also records the argv (never the environment), read from the first 64 KiB of the body. |
| `SB_AUDIT_API_DURABLE` | `false` (`true` in enterprise mode, which refuses `false`) | Token create, token revoke and sandbox delete wait for their record to reach disk. Off by default to keep fsync off the request path. Without it, an unclean crash can lose the records of the last sync interval (1 s), the same window secret-open records have. |

## Audit witness (SB_AUDIT_WITNESS_BACKEND)

The witness keeps each node's audit hash-chain heads off the node, in an S3
bucket with Object Lock, so a node that is taken over later cannot rewrite the
history those heads vouch for (`plans/open-audit-witness.md`). A witness that a
provider supplies (the managed build) always wins over these settings. With a
witness in place the node ships its head every
`SB_SECRET_AUDIT_WITNESS_INTERVAL` (30s) and checks it at every boot;
`SB_SECRET_AUDIT_EXTERNAL_WITNESS=true`, which enterprise mode forces, also
refuses to boot without one. Bucket recipe, boot errors and recovery: runbook
secrets-and-audit, "S3 audit witness".

| Env var | Default | Notes |
|---|---|---|
| `SB_AUDIT_WITNESS_BACKEND` | (empty) | `s3`, or empty for none. Empty is off: zero S3 calls and the placeholder witness, exactly as before the setting existed. Off by default because it needs a bucket only the operator can create: Object Lock must be on from creation, and the lock mode (compliance or governance) and length decide whether anyone can ever delete what the bucket holds. That is not a choice a default should make. With `s3`, boot checks the bucket (versioning, Object Lock, a default retention of at least `SB_SECRET_AUDIT_RETENTION_DAYS`, a missing-key probe that needs `s3:ListBucket`, and a canary delete that must be refused) under a 30s deadline and refuses to start on any failure. Any other value is a config error. |
| `SB_AUDIT_WITNESS_S3_BUCKET` | (empty) | The Object Lock bucket. Required with `s3`. Use a bucket for the witness alone: the lock default applies to every object in it. |
| `SB_AUDIT_WITNESS_S3_PREFIX` | `witness/` | Key prefix; heads go to `<prefix>node=<id>/day=<UTC date>/head.json`. A fixed, non-empty default so the node-role IAM (`arn:aws:s3:::<bucket>/witness/*`) can be written before the first boot and never has to cover the whole bucket. A prefix without a trailing slash still works. Change it only together with the IAM. |
| `SB_AUDIT_WITNESS_S3_REGION` | (empty: AWS config) | Empty leaves the region to the standard AWS chain, the same as the S3 export. Terraform pins it, because a missing region shows up as an opaque timeout instead of a clear error. |
| `SB_AUDIT_WITNESS_S3_ENDPOINT` | (empty: AWS) | For S3-compatible stores. Only AWS is tested and documented in v1; a store without Object Lock fails the boot checks, so a wrong endpoint cannot pass silently. |
| `SB_AUDIT_WITNESS_S3_PATH_STYLE` | `false` | Path-style addressing, for S3-compatible stores that need it. AWS uses virtual-hosted addressing. |
| `SB_NODE_ID` (with a witness) | (empty: `standalone` on a single server) | **Required** once `SB_AUDIT_WITNESS_BACKEND` is set, and must not be `standalone`; config load fails and names `SB_NODE_ID` otherwise. Heads are filed under the node id, and every single server without one is `standalone`, so two servers sharing a bucket would overwrite each other's heads and refuse to restart. Must be unique among servers sharing the bucket. Cluster nodes already have one from `sandboxd init` / `sandboxd join`. Changing it later is a rebuild, not a config change (runbook: "Rebuild a node under a new SB_NODE_ID"). |

Credentials come from the standard AWS chain (instance role, environment,
profile), the same as the S3 export. The installer only documents these
settings (commented out in `sandboxd.env`) and never creates a bucket;
Terraform creates one with `audit_witness_enabled = true` (lock mode
`witness_lock_mode`, default `COMPLIANCE`; length `witness_lock_days`, default
30); Ansible passes the settings through from `sandboxd_audit_witness_*` and
`sandboxd_node_id`.

## 🟡 Opt-in — needs external config/hardware, would break or no-op if forced on
| Env var | Blocker |
|---|---|
| `SB_SECRET_PROVIDER=awskms` \| `vault` \| `pkcs11` | Needs a customer key store: an AWS KMS key + IAM, a Vault/OpenBao Transit key + Vault Agent or Proxy, or an HSM + its PKCS#11 library. Default remains `local`. |
| `SB_CREDENTIAL_KEY_CUSTODY=wrapped` | Needs an external `SB_SECRET_PROVIDER` to wrap the server key; cluster nodes need the seed's wrapped file. Default remains `file`. |
| `SB_ENABLE_FIRECRACKER` | Needs KVM/metal host; rejects create otherwise. |
| `SB_ENABLE_WASM` | Needs a provisioned wasm modules dir. |
| `SB_CONTAINER_ENGINE` | Code fallback is `docker` (empty/unknown → docker, so a bare host or the local `install.sh` stays dockerd). **Server deployments now default to `containerd`**: the shipped `config/cluster.yml`, Terraform, and Ansible all set `containerd` — set `container_engine: docker` there to keep a legacy dockerd host. This is the docker→containerd migration target; per-sandbox rows record their owning engine so a flip never strands existing sandboxes. containerd is live-validated on the t3 cluster topology (`cluster-3-mixed-containerd`); metal/arm64 provisioning is not yet live-proven (`plans/containerd-engine.md`). |
| `SB_PRIVILEGE_MODE` | `single` (also when unset): sandboxd runs as root and does its root work itself, as before. `split`: sandboxd runs with no rights and the root helper (`aerolvm-rootd`) does the root work over `SB_ROOTD_SOCKET`. Split needs `SB_CONTAINER_ENGINE=containerd` and `SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED=true`. The helper runs every V8 isolate group in its jail and every Firecracker VM through the jailer, so split refuses to start with `SB_ISOLATE_USE_JAIL=false` or `SB_FIRECRACKER_USE_JAILER=false`. The Firecracker warm VM pool (`SB_FIRECRACKER_VMM_POOL_ENABLED=true`) and saving a Firecracker disk as a container image run through the helper too. WASM workers run as the WASM worker user (`SB_WASM_WORKER_DROP_PRIVS` stays on, wazero only). The helper reads sandboxd's own settings under the same names, so one env file names the jailer, the kernel and the jails for both; the helper refuses a Firecracker kernel, a jailer chroot base or a V8 jail base inside a folder sandboxd writes (`install.sh --privilege-mode split` puts the kernel in `/usr/local/lib/aerolvm-firecracker`). Anything else the helper does not do is refused by name, never done as root instead (plans/security-gaps-m1-m4.md, M1). |
| `SB_ROOTD_SOCKET` | The root helper's socket, for sandboxd in privilege mode split and for the helper itself; default `/run/aerolvm-rootd/sock/root.sock`. |
| `SB_DOCKER_TOOLBOX_LOOPBACK` | For hosts where sandboxd cannot dial container IPs — set by the macOS `install.sh --local` (Local Network privacy blocks a user process from the OrbStack / Docker Desktop VM's addresses). Each Docker sandbox publishes only its toolbox port, on `127.0.0.1` with a Docker-assigned host port, and sandboxd reads that port from the live container per toolbox request (it changes on every start). Startup rejects it with `SB_ENABLE_CLUSTER`, `SB_DOCKER_POOL_ENABLED`, `SB_DOCKER_NETNS_POOL_ENABLED` or `SB_DOCKER_NETWORK=host`. Sandboxes created before it was enabled must be recreated. |
| `SB_CONTAINERD_SOCKET` | containerd gRPC socket; default `/run/containerd/containerd.sock`. Used only when `SB_CONTAINER_ENGINE=containerd`. |
| `SB_CONTAINERD_NAMESPACE` | containerd namespace for aerolvm-managed workloads; default `aerolvm` (dockerd uses `moby`, so both engines coexist on one system containerd during migration). |
| `SB_CONTAINERD_RUN_DIR` | Host workdir for per-sandbox generated files (resolv.conf, hosts, hostname) and task logs; default `/var/lib/sandboxd/containerd`. |
| `SB_CONTAINERD_LOG_DIR` | Overrides per-task log file placement; defaults to `${SB_CONTAINERD_RUN_DIR}/logs`. Each task log is size-capped (containerd does not rotate task IO). |
| `SB_CONTAINERD_CNI_PLUGIN_DIR` | CNI plugin binaries dir; default `/opt/cni/bin`. Only consumed when the native netns pool is enabled. |
| `SB_CONTAINERD_CNI_CONF_PATH` | Bridge conflist path; default `/etc/cni/net.d/aerolvm.conflist`. Auto-generated at boot (bridge + host-local + `ipMasq`) if absent; an operator-provided file is never clobbered. |
| `SB_CONTAINERD_BRIDGE_SUBNET` | The IPv4 range containerd sandboxes take addresses from, between /8 and /24; unset means `10.88.0.0/16`. Set it when that range is already a network the sandboxes must reach. The conflist written at boot uses it, and so do the firewall rules and the egress gateway. With a conflist already present and the setting unset, its range is used; set to a different range, the node refuses to start, because the conflist is never rewritten (sandboxes may hold its addresses): with no sandboxes on the node, remove the file and restart. |
| `SB_CONTAINERD_BUILDKIT_ADDR` | buildkitd control socket for image builds on the containerd engine; default `unix:///run/buildkit/buildkitd.sock`, or `unix:///run/aerolvm-buildkit/buildkitd.sock` when `SB_CONTAINERD_BUILDKIT_ROOTLESS` is on. The bootstrap installs buildkitd with a containerd worker pinned to the aerolvm namespace, so built images land where the driver can run them. Only used when `SB_CONTAINER_ENGINE=containerd`. |
| `SB_CONTAINERD_BUILDKIT_ROOTLESS` | Image builds go to a rootless buildkitd (BuildKit's rootless mode, OCI worker), which cannot reach containerd. Each build comes back as an OCI archive on `buildctl`'s output, and sandboxd imports it itself, with the same containerd calls a pull makes (through the root helper's gate in privilege mode split), so sandboxd holds no root-level socket for builds. Unset follows `SB_PRIVILEGE_MODE`: on in `split`, off in `single`, which keeps today's root buildkitd. `split` with it set `false` fails boot. Anything but a boolean fails boot. A rootless BuildKit cannot see the images containerd holds, so every `FROM` image comes from its registry: an operator's Dockerfile that starts from an image only this node has (a snapshot, an earlier build) builds only with the root BuildKit. Tenant builds are refused such images either way. |
| `SB_CONTAINERD_BUILD_MAX_IMAGE_BYTES` | The most bytes of OCI archive one rootless build may hand sandboxd; default `17179869184` (16 GiB). Past it sandboxd stops reading and the build fails. A positive number of bytes; anything else fails boot. |
| `SB_CONTAINERD_BUILD_CONTEXT_ID_BASE` | First of the 64 uids (and gids, same numbers) that unpack image-build context tars on the containerd engine; default `2000000000`, in the range systemd leaves unused, far from login users, nobody, `/etc/subuid` ranges and Kubernetes user-namespace pods. A root sandboxd re-runs itself as one of these ids per unpack (more than 64 at once wait), with no rights, no-new-privs, an empty environment and its own PID namespace, into a 0700 folder that id owns, then takes the tree back for root before reading it. So a bug in the unpacking cannot write to the host as root, and no other process shares the unpacker's uid to reach it through `/proc`. Nothing else on the host may run as these ids; they need no account. Must be 65536 to 4294967231; anything else fails boot, and there is no switch back to unpacking as root. Needs CAP_SYS_ADMIN and a sandboxd binary every user can run (install.sh's default `/usr/local/bin`); the daemon logs a warning at start if either is missing. A sandboxd that is not root unpacks in process, as its own user. Only checked when `SB_CONTAINER_ENGINE=containerd`. |
| `SB_CONTAINERD_NETNS_POOL_DEPTH` | Number of netns slots the refiller keeps pre-realized (warm) for fast-hit creates; default `4`. This is the WARM target, NOT the concurrency ceiling — see `SB_CONTAINERD_NETNS_POOL_SIZE`. Only relevant when `SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED=true`. |
| `SB_CONTAINERD_NETNS_POOL_SIZE` | TOTAL netns slots seeded at boot = the ceiling on concurrent containerd sandboxes per node; default `256` (decoupled from the warm depth, exactly like `SB_FIRECRACKER_TAP_POOL_SIZE` is decoupled from the warm VMM depth). Cold creates reserve+realize any free slot up to this size; the refiller only pre-realizes `_DEPTH` of them. Floored to `_DEPTH` if set lower. Historically this was conflated with `_DEPTH`, which capped every node at 4 concurrent sandboxes. runc and gVisor share it; keep it at or below 1,023 (one bridge's port limit). Sizing per host: "Per-node slot limits" below. Only relevant when `SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED=true`. |
| `SB_CONTAINERD_NETNS_POOL_REFILL_INTERVAL` | netns pool refill backstop ticker; default `2s`. A create that takes a warm netns (or finds none) wakes the refiller at once; the ticker covers what no create signals: a slot freed by a delete, a refill that failed, and the retry of slots whose teardown failed (every 15 ticks). Watch it with `aerolvm_containerd_netns_pool_hits_total` / `_misses_total` (every claim, by a create or a warm-pool park) and `_refills_total` / `_refill_failures_total`; misses rising with hits flat mean the refiller is not keeping up. |
| `SB_CONTAINERD_POOL_DEPTH` | Warm containers per image key; default `2`. Only relevant when `SB_CONTAINERD_POOL_ENABLED=true`. Cluster deploys: `containerd.pool.depth` in `config/cluster.yml`. |
| `SB_CONTAINERD_POOL_IMAGES` | Comma-separated image allowlist to pre-warm; default empty, which pins `alpine:3.20`. Cluster deploys: `containerd.pool.images` (a list) in `config/cluster.yml`. |
| `SB_CONTAINERD_POOL_MAX_IMAGES` | Cap on distinct warm image keys; default `8`. Cluster deploys: `containerd.pool.max_images`. |
| `SB_CONTAINERD_POOL_IDLE_TTL` | Idle eviction TTL for warm slots; default `15m`. Cluster deploys: `containerd.pool.idle_ttl`. |
| `SB_CONTAINERD_POOL_REFILL_INTERVAL` | containerd warm-pool refill ticker; default `5s`. Cluster deploys: `containerd.pool.refill_interval`. |
| `SB_ENABLE_CLUSTER` | Opt-in; cluster code must be a no-op when false. |
| `SB_CLUSTER_BOOTSTRAP` | Single-seed cluster bring-up only. |
| `SB_CLUSTER_SHARD_AWARE_INGRESS` | Declares that the router in front of the ingress tier resolves each sandbox's owners through `GET /v1/cluster/ingress-route/{id}`. Above 10 live ingress-capable nodes each ingress node holds only its share of the public route table (primary plus one replica per shard), so DNS round-robin, a cloud TCP LB, or a BGP VIP would black-hole most sandbox traffic. Without this flag the daemon fails closed at that size: enterprise boots refuse, open-source never marks ingress ready, `/health` reports `degraded`, `aerolvm_cluster_topology_ok` is 0. Flipping it with a plain LB in front silences the check and breaks traffic silently — the daemon cannot see what fronts it. Runbook: `setup/runbooks/cluster-ingress-topology.md`. |
| `SB_OTEL_METRICS_ENABLED` | Needs a collector; auto-enables when `SB_OTEL_METRICS_ENDPOINT` is set. |
| `SB_OTEL_TRACES_ENABLED` | Needs a collector; auto-enables when `SB_OTEL_TRACES_ENDPOINT` is set. |
| `SB_PLATFORM_VOLUMES_ENABLED` | Needs an S3/NFS backend config. |
| `SB_ENABLE_CUSTOM_DOMAINS` | Requires `SB_DOMAIN`; validator rejects in IP mode. |
| `SB_SNAPSHOT_PUSH_ENABLED` | Requires cluster ID + PAT path (validated at startup). |
| `SB_AUTO_IMPORT_ENABLED` | Needs registry/cluster import config. |
| `SB_FLEET_ENABLED` | Managed control-plane only; open-source build stays no-op. |
| `SB_IMAGE_BUILD_CONTEXT_ENABLED` | Context resolver not wired — returns 501 even when true. |

## 🟢 Complete & shipped — default-off is a deliberate operator opt-in
These work today and have soaked. Default-off is a host-resource/latency
tradeoff the operator makes (warm slots hold containers resident and enabling
the pool widens the ready-socket gate), **not** incompleteness. Clusters opt in
via Terraform/Ansible — do not flip the code default on.
| Env var | Status |
|---|---|
| `SB_DOCKER_POOL_ENABLED` | SHIPPED & VERIFIED v0.5.33 (2026-07-11): warm-hit p50 **43ms**, beats the ≤100ms gate. Holds pre-started containers resident; enabling also widens `DockerReadySocketEffective`. See `plans/docker-warm-pool.md` §12. Admins can set a depth per image at runtime with warm-pool entries (SDK `putWarmPool`, docs page `warm-pools`); `SB_DOCKER_POOL_DEPTH` / `SB_DOCKER_POOL_IMAGES` stay the default for images with no entry, and the same holds for the `SB_CONTAINERD_POOL_*` settings. An entry does nothing on a node whose pool is off. |
| `SB_DOCKER_NETNS_POOL_ENABLED` | Companion pause-netns pool shipped/deployed (PR #300, v0.5.30–32). Terraform plumbs it per-node. A create takes a slot only when no other create is running on the node: a slot is a second container per sandbox, and when creates overlap that extra dockerd work (container config fsyncs, containerd metadata commits, overlay unmounts on the root disk) costs more than the ~20 ms it saves, so those creates take Docker's own path (`docker_netns;desc=busy`, `aerolvm_docker_netns_pool_busy_skips_total`). Creates with network rules still take a slot, and the pool refills only between creates. With it off (or empty), a Docker create with network rules starts a pause container of its own so its rules are on before its workload runs (`docker_pause` stage); `SB_DOCKER_NETNS_POOL_PAUSE_IMAGE` (default `registry.k8s.io/pause:3.10`) is that container's image too, pulled in the background at boot, so an air-gapped node must point it at a mirror. |

## 🟠 Mid-rollout / not soaked — flip only with soak data
| Env var | Status |
|---|---|
| `SB_FIRECRACKER_VMM_POOL_ENABLED` | Fully wired: daemon runs the refill goroutine + `Driver.SetWarmPool`, and `Driver.Create.tryAcquireWarm` consumes warm VMMs. Still default-off in sandboxd. Spike SP-A measured it (plans/security-gaps-m1-m4.md §4.2): every create a hit, warm create p50 31 ms on a c5.metal and 75 ms on an m8i.xlarge with nested virtualization, against 54 ms and 88 ms from the template's snapshot. On Kubernetes the chart's `worker.firecracker.warmPool.depth` turns it on (with `SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT`), and the one-click EKS stack's `NestedVirtSandboxes` option sets it to 4. |
| `SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED` | Being canaried (`plans/warm-direct-route-bypass.md`). |
| `SB_L4_WAKE_DIRECT_BYPASS_ENABLED` | Ships only after HTTP has been default-on for two cycles. |
| `SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED` | Turns on Phase-2 CNI container networking for the containerd engine (netns pool + CNI ADD/DEL + `AEROLVM-USER` chain). Code-flag default is off (docker hosts), but **containerd deployments enable it** (`config/cluster.yml`, Terraform, Ansible all set it `true`) — and since server deployments now default to containerd, it is on by default there. The §8 exit gates (neighbor isolation, orphan=0, live bench) passed on the t3 containerd topology (`cluster-3-mixed-containerd`); still un-proven on metal/arm64, so validate those before relying on them. Requires `SB_CONTAINER_ENGINE=containerd` + CNI plugin binaries. |
| `SB_CLUSTER_OWNER_CACHE` | Owner cache on worker and ingress nodes (plan PR #1000, item E3a; `internal/cluster/owner_cache.go`). To route a call for a sandbox, the node the client called asks the server tier who owns it, and the owner asks again: 2 control-plane lookups per call for an operator token, 4 for a tenant token. With the flag on, a worker or ingress node remembers the owner its last lookup found and forwards straight there: 1.05 and 2.1 lookups per call over 20 calls, offline (`TestOwnerCacheLookupsPerRoutedRequest`). Bounds: 16,384 sandboxes, 30 s per entry, about 3.8 MiB per node at any fleet size. The owner still checks every call, and a stale entry gets a 421 "not here" (with a private header) that makes the edge route the call once more from a fresh lookup, so the cache changes where a call goes, never its answer. The same flag lets the owner check a call without its own lookup (plan cluster-phase-2, E3b): every forward carries the placement's owner epoch, and when the owner's ownership-lease reading (all its sandboxes, read from the leader every 5 s) holds the same epoch, it serves; a cache-routed forward needs a reading under 2 s old. With both halves on, a routed call in steady state makes no control-plane lookup (`aerolvm_cluster_owner_lease_serves_total`). **Default on.** It was off while a cluster could still hold an owner older than v0.6.12, which does not say "not here" and would serve or 404 a stale forward; no supported build is that old. Cost of the second half: each worker's lease read (one leader read every 5 s) covers all its sandboxes, not only the recreate-policy ones, in place of 2 to 4 lookups per routed call. `false` turns both halves off. Ignored on server-role nodes, which read their own placement copy. Watch `aerolvm_cluster_owner_cache_retries_total` (stale entries) and the ratio `aerolvm_cluster_route_lookups_total` / `aerolvm_cluster_route_requests_total`. |
| `SB_OWNERSHIP_LEASE_FILE` | Empty: off. A path on a folder `sandboxd` and the runtime supervisor share (`/run/aerolvm/ownership-lease` in a Kubernetes worker pod). A cluster worker writes its ownership lease there after each answer from the leader: when the last answer was sent, the lease length, its recreate-policy sandboxes, and the ones that answer proved still its own. The supervisor, given the same path, pauses those sandboxes when the lease runs out, even with `sandboxd` down, and resumes one only after a later answer proves it (plan C7, T3; `internal/ownerlease`). Ignored outside cluster mode. A write that fails is logged and counted in `aerolvm_ownership_lease_file_write_errors_total`; while writes fail, the supervisor pauses those sandboxes when the last written lease runs out. |
| `SB_ROUTE_DNS_ADDR` | `127.0.0.1:53053`: the route responder's loopback address. The static owner route and the boot probes ask it directly; change both together. |
| `SB_ROUTE_DNS_LINK_ADDR` | Empty: a second responder listener, on the `aerolvm-rt` link's own address, which is where systemd-resolved sends `*.rt.internal`. install.sh sets `169.254.53.53:53053` whenever routing is on (by default with `--domain`) and points the link's DNS server at the same address. Not loopback, because resolved pins its socket for a link's DNS server to that link: a UDP query to `127.0.0.1` leaves through the dummy link and is dropped, and resolved then stalls lookups for about 20 s each time it re-probes UDP, failing new connections through the ingress with EOF (cluster-bank-flagship UC-171, 2026-11-01). The listener answers only this node (loopback, or its own address). An ingress engaging the flag without it logs a warning. |
| `SB_HOSTPORT_REDIRECT_PORT` | `21215`: the listener that REDIRECTed raw-TCP host ports reach, for targets the kernel can't DNAT to (a stopped serverless sandbox to wake, WASM/isolate loopback mediators). It must sit outside `SB_L4_PORT_RANGE_*`; config load refuses it otherwise. |
| `SB_MCP_ENABLED` | Mounts the remote MCP endpoint `/mcp` (`plans/mcp-server-and-agent-cli.md` §5.7): MCP clients reach a pinned sandbox over Streamable HTTP with an API token, no local install. **Default off** because it is a new public surface on the API listener; turn it on per deployment once the "Remote MCP" dashboard row and `SandboxdRemoteMCPErrorRate` alert are wired. Companion settings: `SB_MCP_ALLOWED_ORIGINS` (browser origins allowed; default none, so any request carrying an `Origin` is refused), `SB_MCP_ALLOWED_HOSTS` (optional `Host` allowlist), `SB_MCP_RATE_LIMIT` (per-token req/s, default 20, burst 2x; 0 disables). OAuth for claude.ai/ChatGPT connectors is a later phase; this is bearer-only. Runbook: `setup/runbooks/remote-mcp.md`. |
| `SB_IDENTITY_ENABLED` | Turns on sandboxd's own named credentials (`plans/identity-and-access.md`): scoped API tokens (`avm_…`, minted with `POST /v1/tokens` or `aerolvm token create`) and SSO through an identity provider when `SB_IDENTITY_FILE` names one. **Default off**: off is byte for byte the PAT-only server, which every existing install relies on; tokens can still be minted, listed and revoked, but no node accepts them, and no node loads or mirrors them. It cannot run next to a control-plane provider that validates tokens itself (boot refuses). The test-only `SB_ITEST_IDENTITY_FILE` is gone: the variable is ignored. Enterprise mode requires it (boot refuses `SB_ENTERPRISE_MODE=true` without it); tokens-only mode, with no `SB_IDENTITY_FILE`, satisfies that. Docs: `docs/src/content/docs/enterprise/sso.mdx`. |
| `SB_IDENTITY_SYNC_INTERVAL` | `5s`: how often a cluster node without Raft state (worker, ingress) polls the server tier for token changes. A poll that finds nothing new is a 304 from an in-memory compare, so 2,000 nodes cost the server tier ~400 req/s of next to nothing; a revoke reaches every node within one interval (target ≤ 15 s). |
| `SB_IDENTITY_MAX_STALE` | `60s`: a token mirror that has not synced for this long refuses API tokens with 503 (the PAT is unaffected), except on routes that need only `metrics.read`, so worker metrics keep flowing through a server-tier outage (CEO review D16). A server tier down for 60 s already blocks creates, so this adds no new outage class. Must be at least `SB_IDENTITY_SYNC_INTERVAL`. |
| `SB_TOKEN_MAX_TTL` | `8760h` (365 days); `2160h` (90 days) in enterprise mode, which refuses anything longer. Every API token must expire, and `expires_in` above this cap is a 400. Accepts days (`90d`) as well as Go durations; an unparsable value fails the boot rather than silently falling back. |
| `SB_SANDBOX_TOKEN_MAX_TTL` | `24h`. The longest lifetime a sandbox token (`POST /v1/sandboxes/{id}/tokens`) may have; `expires_in` above it is a 400, and a token whose lifetime is above it is refused when it is checked. It is how long a leaked token can work until someone revokes its sandbox's tokens (`POST /v1/sandboxes/{id}/tokens/revoke`, which stops every token of that sandbox), and how long a server-key rotation must wait between `--promote` and `--retire` (retiring a key ends the tokens it signed). At most `720h` (30 days). Accepts days (`1d`) as well as Go durations; an unparsable value fails the boot. |
| `SB_IDENTITY_FILE` | The identity file (`plans/identity-and-access.md` §5.5): the OIDC issuers people and CI sign in with, the group / app-role / claim to role bindings, and the emergency `deny_subjects` list. **Default empty**: empty with `SB_IDENTITY_ENABLED=true` is tokens-only mode (no SSO), and config load refuses the file without `SB_IDENTITY_ENABLED=true`, so a deploy never believes SSO or the deny list is on when it is not. Strict YAML (an unknown key fails the load), 1 MiB cap, and an empty file is invalid. Polled every 10 s and reloaded on SIGHUP; an invalid reload keeps the last good file (`aerolvm_identity_file_load_errors_total`), and an invalid file at boot leaves OIDC sign-in at 503 while the PAT and API tokens keep working. Each node writes one `identity_config` audit record per effective change. Ship the same file to every node (Terraform, Ansible); distinct `aerolvm_identity_file_info` hashes across nodes show drift. |
| `SB_PAT_SCOPE` | `any`: where the operator token (PAT) works. `any` is today's behavior, everywhere the API answers. `host` accepts it only from a loopback TCP peer on the API listener (setup scripts, runbooks, the SSH gateway) and from mTLS cluster peers, so remote people must use SSO or a named `avm_` token; a refused PAT gets 401 "the operator token works only on this host; sign in with `aerolvm login --sso` or use a named token". **Default `any`** because every existing remote PAT user (dashboard, remote MCP, SDK scripts, the Prometheus scrape) would break; enterprise mode requires `host`. Under `host` Caddy must proxy to `SB_PUBLIC_API_SOCKET` (`install.sh --pat-scope host` writes both halves), because Caddy's own traffic also comes from loopback. A forwarded PAT carries `X-Cluster-PAT-Origin`, and an owner under `host` refuses a missing marker, so turn it on only after every node runs the release. Nodes gossip their scope; `aerolvm_pat_scope_drift` counts members that differ. `SB_API_HOST` is unchanged (`0.0.0.0` on domain installs): host scope works by the peer address, not by the bind, so remote SSO and `avm_` callers and a token-based scrape of `private_ip:21212` keep working. Runbook: `setup/runbooks/identity-and-access.md` (TurnOnHostScope). |
| `SB_PUBLIC_API_SOCKET` | `/run/sandboxd-public/api.sock`: the Unix socket Caddy proxies to under `SB_PAT_SCOPE=host`; every request on it is public, so the PAT is refused there. Unused under `any`. sandboxd creates the directory `root:caddy 0750` and the socket `root:caddy 0660` on every boot (`/run/sandboxd` is `0700`, which Caddy cannot enter). Must be absolute. Any other reverse proxy on the host must use this socket too. |
| `SB_PAT_TOKEN_PREVIOUS` | Empty: a second PAT accepted (in constant time) during a rotation, while nodes send only the current one. Empty outside a rotation, so an old PAT never lingers. At least 32 bytes in enterprise mode. With platform volumes on, boot refuses it unless `SB_OPERATOR_VOLUME_SCOPE` is pinned, because a new PAT would otherwise move every operator volume. Runbook: RotatePAT. |
| `SB_PAT_TOKEN_SHA256` | Empty: the node holds the PAT. On a worker or ingress node that `sandboxd join` joined without the PAT (once every member accepts a peer's cert alone, fv 15), `cluster.env` holds the PAT's hex SHA-256 here, and during a rotation also the old one (comma separated, current first). The node accepts the PAT by this hash, calls its peers with its node cert alone, takes its operator volume scope from the first hash when none is pinned, and its own `SB_PAT_TOKEN` then works only from a loopback caller with no proxy headers. Runbook: RotatePAT. |
| `SB_OPERATOR_VOLUME_SCOPE` | Empty (the legacy `op-<hash of the PAT>`): the operator's platform-volume namespace. Pin it to the value boot logs (`operator volume scope scope=op-… pinned=false`) before rotating the PAT, so volumes stay where they are. Empty keeps every existing install's volumes in place. Format: `op-` and up to 61 of `a-z 0-9 . _ -`. |
| `SB_L4_FALLBACK_PROXY_PROTOCOL` | `false`: the caddy-l4 TLS fallback sends a PROXY v2 header to the 8443 HTTPS site, so Caddy sees the real client and passes it to sandboxd as `X-AerolVM-Client-IP` (for `auth_denied` records, their per-address limit, and the `origin` label of the break-glass PAT alert). **Default off** because it needs the 8443 `proxy_protocol` listener wrapper: on without it, every public HTTPS handshake fails. Only `install.sh --l4-proxy-protocol` (domain mode) turns it on, writing the wrapper and the flag together. sandboxd trusts the header only from the public socket or a loopback peer; anything else is dropped and counted in `aerolvm_auth_client_ip_dropped_total`. To undo: set it `false` and restart **before** removing the wrapper. |
| `SB_CONTAINERD_POOL_ENABLED` | Turns on the Phase-3 containerd warm-container pool (rename-free park/adopt). Default off. The cluster deploy files now carry it, off by default: `containerd.pool` in `config/cluster.yml`. With `enabled: true`, Terraform (`containerd_pool_cfg`) and Ansible (`configure-ops.yml`) write the six `SB_CONTAINERD_POOL_*` lines into `/etc/sandboxd/cluster.env`, which loads after `sandboxd.env` and so wins over it (Terraform `extra_sandboxd_env` still wins over them). With it off they write nothing, so a node's rendered bootstrap is unchanged and a value set by hand in `sandboxd.env` still applies. Turning it on changes every node's Terraform-rendered bootstrap (`user_data_replace_on_change`), so on a running cluster the next `apply` replaces every node; `configure-ops.yml` applies it to running nodes in place, but a later `apply` still replaces them, so turn it on before the first `apply` where you can. Because off writes nothing, turning it back off on a node changed by `configure-ops.yml` does not remove the lines: delete them from `cluster.env` and restart sandboxd (Terraform replaces the node instead). Measured cost: about 13 MB per waiting container (~2.4 MB in the container plus ~10.8 MB for its containerd shim), and a create that takes one finishes in 11–19 ms server time against ~300 ms cold (t3.medium, 2026-11-08). Also turns on the ready socket for containerd sandboxes (`ContainerdReadySocketEffective`), on a single node too, because parking and adopting a warm container both use it; cold containerd creates on that host then wait on the socket instead of polling the toolbox. Until plan item L2 (PR #1000) a single node with only this setting got the pool but never parked a slot, because the socket stayed off. The docker engine's socket does not change. Turning it off again is safe: a sandbox created while it was on gets its socket back when it restarts. Requires `SB_CONTAINER_ENGINE=containerd` + `SB_DOCKER_READY_SOCKET_ENABLED=true`. Gated on the §8 warm-hit bench. Its counters are the `aerolvm_containerd_pool_*` family (`hits_total`, `misses_total`, `refills_total`, `spawn_fails_total`, `orphans_total`, `parked`), the same shape as the docker pool's. |

## Per-node slot limits (capacity planning)

Besides CPU, memory and disk, every sandbox holds one network slot on its node
until it is destroyed (stopped sandboxes keep theirs, so their address
survives a restart; the docker engine's bridge is the exception, below). The
pools are fixed at boot, so on a big host a pool, not
the CPU or memory budget, is often what fills first. The 2026-11-01 bank
flagship density ramp stopped every m5zn.metal worker (48 vCPU, 192 GiB) at
256 containerd + gVisor sandboxes and 256 Firecracker VMs, while the CPU
budget at the default ratios (48 × 0.9 × 10 = 432 vCPU) still had room for
1,728 sandboxes of 0.25 vCPU. The 2026-11-02 single-node-fc run (one
m5zn.metal, docker engine) started exactly 1,023 docker sandboxes, then
dockerd failed every start with "failed to set up container networking": the
`docker0` bridge was full, and nothing counted it.

A full pool is a capacity refusal: the create answers 503 with `Retry-After`
(the pool's error wraps `capacity.ErrCapacityExceeded`), each worker reports
its pools and free slots as `slot_pools` on `/v1/capacity`, and cluster
placement skips a node whose pool for the request's runtime is full. When
every node that could run the request is full, the cluster answers 503 "at
capacity" (`docs/src/content/docs/engineering-placement-failover.mdx`, section
"Network slots").

| Pool | Setting | Default | Who draws on it | Hard ceiling and why | Cost per slot | Recommendation |
|---|---|---|---|---|---|---|
| containerd netns | `SB_CONTAINERD_NETNS_POOL_SIZE` | `256` | runc (`docker`) **and** gVisor creates on the containerd engine — one shared pool; also warm-parked containers (`SB_CONTAINERD_POOL_*`) and slots parked `releasing` after a failed teardown | **1,023**: every slot is a veth on the one `aerolvm0` bridge, and a Linux bridge numbers ports with 10 bits (`BR_MAX_PORTS` 1024, port 0 unused). Past it CNI ADD fails with "exchange full"; boot logs a warning when the size is set higher. Address space is not the limit (`10.88.0.0/16`, 65,534 addresses); the seed refuses more than 10,000. | a netns, a veth pair, a host-local lease, and the bridge plugin's `ipMasq` chain (3 nat rules, so `POSTROUTING` grows by one jump per slot). conntrack entries follow connections, not slots. | Keep `256` as the code default: on most hosts the CPU budget fills first (an m6i.xlarge's 36-vCPU budget holds 144 sandboxes of 0.25 vCPU). On a large host set it to the number of the smallest sandbox the CPU and memory budgets admit, capped at **1,000** (headroom under 1,023 for warm and prewarmed slots). For the m5zn.metal flagship workers: `1000`. |
| Firecracker TAP | `SB_FIRECRACKER_TAP_POOL_SIZE` (with `SB_FIRECRACKER_TAP_BASE_CIDR`) | `256` (in `172.16.0.0/20`) | Firecracker creates; warm VMMs (`SB_FIRECRACKER_VMM_POOL_*`) hold theirs | the base CIDR: one `/30` per slot, so the default `/20` holds **1,024**; boot refuses a size the CIDR cannot hold. TAPs are routed, not bridged, so there is no bridge-port wall. Each slot also takes a vsock CID and a `fctapN` name; the seed refuses more than 10,000. | a TAP device and a `/30` route; the isolation rules are per subnet, not per TAP. The VM's guest memory is the real cost, and the memory budget, live-memory floor and `SB_FIRECRACKER_RSS_WATERMARK_RATIO` already bound it. | Keep `256` as the code default. On a metal Firecracker host set it to what the memory budget admits for your smallest VM, up to `1024` within the default `/20`; beyond that widen `SB_FIRECRACKER_TAP_BASE_CIDR` (a `/19` holds 2,048) **before** the first boot, because a re-seed keeps the old layout. For the m5zn.metal flagship workers: `1024`. |
| isolate egress | `SB_ISOLATE_EGRESS_POOL_SIZE` | `64` | isolate sandboxes that may reach the network (block-all ones take no slot), **per tenant group per node**, not per node | none in practice: a slot is a Unix socket path, bound only while a sandbox holds it, and one declared service in that group's workerd config | one listener goroutine while held; the generated group config grows by one service per slot | Raise it when one tenant runs more than 64 egress-using isolates on one node. Because the pool is per group, it is not in `slot_pools`: a create that needs a slot in a full group is refused with the 503 capacity error (before, it started with egress silently denied), and the retry may land on another node. |
| WASM instances | `SB_WASM_MAX_INSTANCES` | `0` (no cap) | WASM creates | only what the operator sets; WASM networking is host-mediated, so there is no per-sandbox address | the module instance itself | Leave uncapped unless you need a hard per-host count; when set, it is advertised in `slot_pools` and placement honours it. |
| docker bridge (`docker_bridge`) | `SB_DOCKER_BRIDGE_SLOTS` | `0` = derived at boot: **1,000** on a stock `docker0` | runc (`docker`) and gVisor creates on the docker engine, one shared pool; also parked warm containers (`SB_DOCKER_POOL_*`). Unlike the pools above, a **stopped** sandbox holds no slot: dockerd removes its veth on stop, and a start takes one again through admission. | **1,023**: the sandbox network (`SB_DOCKER_NETWORK`, default `bridge` → `docker0`) is one Linux bridge, and the 1,024th veth fails the container start with "exchange full". The subnet is the smaller limit only when it is small: `docker0`'s `/16` has 65,533 usable addresses, a `/24` has 253, and dockerd's `fixed-cidr` (the network's IP range) narrows it further. Derived as min(1,023 if bridged, usable addresses) − 23 headroom − `SB_DOCKER_NETNS_POOL_DEPTH` when the pause-netns pool is on. | a veth on the bridge and an address; nothing to seed, the admitter counts its own reservations, so a restart recounts from the store. | Keep the derived default. The 23 ports of headroom are for what attaches without a reservation: the `RUN` steps of image builds (dockerd's builder joins them to the default bridge), a container started by hand, a teardown in flight. Set `SB_DOCKER_BRIDGE_SLOTS` lower to hold a host under its CPU budget, or up to the limit (it is clamped there) on a host that never builds images. Past ~1,000 sandboxes on one host, use the containerd engine with Firecracker or more hosts; sharding the docker engine across bridges is not built. |

## Client settings (the five SDKs and the aerolvm CLI)

Not sandboxd settings: every SDK and the CLI read these from the caller's
environment (`plans/identity-and-access.md` §10, T7 and T9). Both default to
empty so existing scripts keep the exact requests they send today.

| Env var | Default | Why this default |
|---|---|---|
| `SB_API_TOKEN` | empty | An alias of `SB_PAT_TOKEN` for any bearer: an `avm_` API token, an OIDC ID token (for example from `aerolvm auth token`), or the PAT. The old name stays the one that wins when both are set, so a shell that already exports `SB_PAT_TOKEN` keeps sending the same credential. |
| `SB_TEAM` | empty | The team a multi-team credential acts for, sent as `X-AerolVM-Team` (CEO review D13). Empty sends no header and the server uses the credential's first matching binding, so a single-team credential and the PAT see no change. The header only selects among bindings the credential already holds; it never grants. The CLI's `aerolvm login --team` saves the same choice per login, and `SB_TEAM` overrides it. The TypeScript SDK cannot send it on WebSocket streams. |

## ⚪ Boot-path tuning — intentionally off
| Env var | Why |
|---|---|
| `SB_FIRECRACKER_OVERLAY_MKFS` | Guest mkfs's its own overlay; enabling adds ~50ms/create (pr-review §2). |
