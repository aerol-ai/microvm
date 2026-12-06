# AerolVM — Claude Code Instructions

Self-hosted or managed multi-tenant Docker-backed sandbox platform. Go daemon + 5 SDKs + Astro docs site.
For non-trivial changes, invoke the matching project skill before coding (they live in
[`.claude/skills/`](./.claude/skills/) — see the "Project skills" table below).
Read [`pr-review.md`](./pr-review.md) before opening any PR that touches the server.
Every PR description follows [`.github/pull_request_template.md`](./.github/pull_request_template.md)
and the §A–§D description standard in `pr-review.md`. `gh pr create --body` bypasses
GitHub's auto-fill, so write the body from the template into a file, run the §B
citation check on it, and pass it with `--body-file`.

## Hard rules

### Documentation

- **No raw HTTP / `curl` examples in any `.md` / `.mdx` file.** Code examples must
  use one of the five SDK languages (TypeScript, Python, Go, Rust, Java) inside
  `<Tabs syncKey="lang">` blocks. The only allowed curl is the install one-liner
  in `getting-started.md`.
- **New top-level feature → new `.mdx` file**, not a subsection on an existing
  page. Register it in the sidebar at `docs/src/content.config.ts` (note: file
  is `content.config.ts`, not `content/config.ts`).
- Every new docs page must cover all five SDK languages with matching
  `syncKey="lang"` tab order. The one exception is `cli.mdx` and `mcp.mdx`:
  their examples are shell commands and MCP client config, in tabs keyed
  `syncKey="mcp-client"`, and each still ends with a "Same thing from the
  SDK" section in the five `syncKey="lang"` tabs.

### API & server changes

Before touching `internal/service`, `internal/store`, `internal/cluster`,
`pkg/caddy`, `pkg/api`, or the SDKs, read [`pr-review.md`](./pr-review.md).
Non-negotiables (silence in the PR description is **not** acceptable on
these axes):

1. **Idempotency.** Every sandbox API must be safe under retry + concurrent
   duplicate calls. `expose_port` returns the existing URL; never walks the
   TCP host-port pool on PK conflict.
2. **Boot-path latency.** Any new work on `CreateSandbox` / its callees must be
   explicitly called out in the PR description, including the first-call case.
3. **Lazy bootstrap pattern.** Best-effort daemon-start work uses the
   `atomic.Bool` latch + `sync.Mutex` single-flight pattern. Canonical example:
   `Service.EnsureLayer4Ready` (`internal/service/service.go` →
   `layer4_bootstrap_test.go`).
4. **Failure-path consistency.** Multi-step writes touching both caddy and the
   store must have a documented rollback rule. Don't lean on reconcile as
   routine cleanup.
5. **TCP host-port pool & L4 bootstrap are fragile.** Any change to
   `TryReserveHostPort`, the `host_port` partial unique index, `allocateHostPort`,
   `EnsureLayer4`, `EnsureLayer4Ready`, or the `l4Ready` latch needs a
   regression test (see `store_test.go` / `layer4_bootstrap_test.go`) AND a PR
   call-out.
6. **Cluster mode is fragile.** `internal/cluster/` runs Raft (FSM placement
   state), SWIM gossip (membership + capacity heartbeats), and cross-node
   forwarding. Any change to the FSM, placement selection, recovery
   replication, owner watcher, or capacity-lease/heartbeat path needs a
   regression test next to the file it changes (cluster_test.go, fsm_*_test.go,
   placement_test.go, etc.) AND a PR call-out describing the cluster-correctness
   impact (split brain risk, replay safety, leader-change behavior, single-node
   regression). Cluster-mode code must remain a no-op when `cfg.EnableCluster`
   is false — `Noop` exists for that.

### Testing & coverage

The Go tree (`./cmd/... ./internal/... ./pkg/...`) sits at **~85% line
coverage** and CI uploads the profile to Codecov on every push
(`.github/workflows/test.yml`). There is no hard CI gate, so the bar is a
team convention you must uphold — **new code ships with tests that keep its
package at or above 85%.** Don't let a feature land with a bare handful of
tests.

1. **Every new package / file gets a `_test.go` next to it.** A new driver,
   pool, resolver, or handler is not done until its package is back at ~85%.
   Run `/maintain-coverage` (or the recipe in that skill) to find the gap
   before opening the PR.
2. **The fragile areas above already mandate regression tests** (host-port
   pool, L4 latch, cluster FSM, `network/tap` allocator). Those are the
   floor, not the ceiling.
3. **`make test` is offline and never touches AWS.** Live behavior that mocks
   can't prove goes in `integration-tests/` behind the `integration` build
   tag, or in a tag-gated test like `test-acme-e2e` / the `wasm-integration`
   CI job. Never put network/AWS calls in a plain `_test.go`.
4. **Match the existing table-driven style** of the package you're testing;
   don't invent a new harness when `store_test.go` / `layer4_bootstrap_test.go`
   already show the pattern.
5. **Benchmarks run only in `temp-benchmark/`** (gitignored), never in a
   package folder, a scratchpad or `/tmp`. See "Benchmarks" under
   "Build, test, format".

## Repository map

```
cmd/
  sandboxd/      Daemon entrypoint (main.go wires config → store → docker →
                 caddy → service → api server).
  toolboxd/      In-container agent (file/exec/sessions proxy target).
internal/
  cluster/       Cluster mode (Phase 1): SWIM gossip + Raft FSM placement +
                 owner-sharded execution. cluster.go is the package overview.
                 fsm.go owns the placement state machine; placement.go does
                 power-of-two-choices selection; recovery_replication.go and
                 recovery_store.go handle failover replicas; forward.go is
                 the cross-node HTTP reverse proxy. High-risk area — touching
                 anything in here needs the same care as the TCP pool.
  config/        Env-driven config loader.
  network/       Host networking primitives for VM runtimes. network/tap/ is
                 the TAP+IPv4 slot allocator (pool.go = allocation bookkeeping,
                 host.go = realization via `ip`). Idempotent Ensure/Remove.
                 FRAGILE like the TCP host-port pool — changes need a
                 regression test next to the file.
  observability/ OTEL traces + expvar metrics exporter for sandboxd.
  pool/          Warm pools for fast boot. pool/vmm/ holds pre-booted
                 Firecracker snapshots (snapshot-load fast-boot); pool/wasm/
                 holds pre-spawned WASM workers; pool/isolate/ holds blank
                 workerd hosts. Publish expvar hit/miss/orphan metrics and
                 refill on a ticker.
  runtime/       Runtime.Runtime interface + drivers. runtime.go defines
                 Runtime (Create/Start/Stop/Destroy/Snapshot/Inspect/…) and
                 ContainerRuntime (adds the network-rule methods); use
                 AsContainerRuntime to test for the latter. Drivers:
                 docker (pkg/docker/client.go, both interfaces),
                 firecracker/ (both interfaces, Jailer + TAP + vsock),
                 wasm/ (Runtime only — host-mediated networking, no per-IP
                 iptables; wasm/toolhost/ is the host-side file/exec/sessions
                 HTTP handler, wasm/statekv/ is the durable per-sandbox KV
                 store backed by the wasm_state_kv table),
                 isolate/ (Runtime only — V8/workerd Workers model, off by
                 default behind SB_ENABLE_ISOLATE; per-tenant group + host-
                 mediated egress). See "Runtime drivers" below.
  scaleobs/      Scale-out observability metrics (admission / placement).
  service/       Business logic. Version-agnostic. Owns Service struct,
                 CreateSandbox / CreateSandboxWithID / RecreateSandbox entry
                 points, lifecycle, snapshots, l4 latch, mounts, cluster
                 secrets, image distribution. Daytona/E2B helpers live here
                 as named files (daytona.go, e2b.go), NOT version-aware
                 branching.
  store/         SQLite store. One writer (MaxOpenConns=1) + a read-only
                 pool for plain reads, WAL, synchronous=NORMAL.
                 store.go has all schema + CRUD; store_test.go is the
                 regression-test target for host-port pool changes.
  version/       Build version string.
pkg/
  api/           HTTP server entrypoint (server.go) + middleware + auth.
    apihttp/     Shared helpers (WriteJSON, WriteError, WriteStoreAwareError).
    v1/          v1 routes. routes.go is the single grep target for
                 "what does v1 expose?". handlers.go is thin: decode →
                 service call → encode.
    v2/          Reserved for future breaking changes; not in active use.
    daytona/     Daytona-SDK compatibility facade (/daytona/...).
  caddy/         Caddy admin API client (L7 routes + L4 routes for TCP).
  capacity/      Host capacity detection + admission control (Admitter).
  clonegen/      Clone-generation token (detects a sandbox resumed from a
                 snapshot); shared by in-guest toolboxd + WASM checkpoint
                 fencing.
  controlplane/  Neutral seam for a managed control plane (token validation,
                 usage reporting, fleet enforcement). Open-source build wires
                 a no-op Provider — keep it a no-op by default.
  daemon/        Boot sequence (Run). Wires config → store → docker → caddy →
                 runtimes → pools → service → api server. Shared between the
                 open-source and managed builds; cmd/sandboxd is a thin shim
                 over this.
  firecracker/   Thin HTTP-over-Unix-socket REST client for the Firecracker
                 VMM API (mirrors pkg/caddy/client.go). client.go.
  docker/        Docker client, /events stream, image GC, netrules (egress fw).
  models/        Wire types + validation (CreateSandboxRequest, Sandbox,
                 ExposedPort, Lifecycle, Mount, Runtime constants, E2B/Daytona
                 metadata DTOs). Lives outside internal/ because SDKs and
                 facades depend on it.
  mounts/        External-storage mount manager (S3, NFS, SSHFS, rclone).
                 Mount inputs run on the host — see pr-review.md §5.
  oci/           OCI image → ext4 rootfs builder (skopeo + umoci +
                 mkfs.ext4 pipeline). Used by the Firecracker cold-boot path
                 when a prebuilt template isn't available.
  secrets/       Credential AEAD cipher (env_json + sealed mount blobs).
  sshgateway/    SSH gateway for per-sandbox Ed25519 keys.
  wasm/          WASM engine abstraction. wazero is the default backend;
                 wasmtime is optional behind `//go:build wasmtime`. Owns the
                 network hook, snapshot codec, and fuel metering.
                 NewEngineFor(ctx, name) selects the backend.
  wasmmod/       WASM module resolver + OCI registry (ORAS push/pull/delete).
                 Resolves a ref (path, file://, bare name) → local .wasm and
                 validates the artifact.
  isolate/       workerd engine host (pkg/isolate) — group supervisor, jail
                 spec, per-slot egress pool. Driven by internal/runtime/isolate.
caddymod/        AerolVM's Caddy plugins. Its own Go module (so Caddy's build
                 takes only Caddy's deps), built into every release Caddy by
                 xcaddy (release.yml). aerolvm_route is the owner static
                 route's upstream lookup; sandboxd asks Caddy for it
                 (pkg/caddy HasRouteUpstream) and falls back to Caddy's stock
                 "a" source without it. Not covered by `make test`.
sdk/
  typescript/    @aerol-ai/aerolvm-sdk. src/MicroVM.ts + Sandbox.ts; transport
                 in src/internal/api/v1/.
  python/        microvm package. client.py + types.py; transport in
                 microvm/_internal/api/v1/.
  go/            pkg/microvm + pkg/types; transport in internal/apiclient/v1/.
  rust/          src/lib.rs + types.rs.
  java/          Maven; src/main/java/...
docs/
  src/content/docs/   Astro/Starlight .md / .mdx pages.
  src/content.config.ts   Sidebar nav config (register new pages here).
integration-tests/   Live AWS integration suite (provisions REAL AWS via the
  suite/             prod TF module against isolated state — costs money).
  suite/harness/     Behind the `integration` build tag, so `make test` never
  reports/           touches it. harness/ holds the scenario loader + use-case
                     registry; reports/ gets per-scenario .md/.json matrices.
                     Run with the `make integration-*` targets. See its README.
plans/
  sdk-compatibility/  Daytona + E2B compat planning & support matrices.
  *.md                Active design docs.
.github/
  pull_request_template.md   Auto-fills PR descriptions; sections are required.
  workflows/                 test.yml (path-filtered), release.yml, publish-sdks.yml.
Ansible/         Cluster deployment + role-change playbooks (sandboxd install,
                 inventory, drain/remove-member, recovery runbooks).
Terraform/       AWS provisioning for AerolVM clusters (network, nodes, IAM,
                 DNS via Cloudflare, S3 backend for state).
agentic_docs/    Reference docs for AI agents working in this repo
                 (E2B SDK method map, request flow, idempotency timeline).
packaging/       Systemd unit + Caddyfile template for sandboxd deployment.
scripts/         Operational scripts (install/uninstall, cluster init/join,
                 backup/restore, lost-quorum recovery, node-lifecycle, load).
setup/           Operator-facing setup assets (Prometheus alerts, Alertmanager
                 config, Grafana dashboards, deployment topology docs,
                 runbooks).
pr-review.md     The canonical PR review rules. Read before reviewing.
.claude/skills/  Project-local Claude Code skills — invocable via /<name>.
                 See "Project skills" below.
Makefile         fmt, test, build, build-sandboxd, build-toolboxd, docs-*.
temp-benchmark/  Gitignored. Throwaway benchmarks and their results; see
                 "Benchmarks" below.
```

## Build, test, format

```
make fmt                          # go fmt ./...
make test                         # go test ./...   (server + SDK Go; offline)
go test ./internal/service/...    # narrow run
go test -run TestEnsureLayer4 ./internal/service/...
make build                        # sandboxd + toolboxd into bin/
make docs-dev                     # local Astro dev server
make docs-build                   # static docs build

# Coverage (mirrors the CI step in .github/workflows/test.yml) — keep ~85%:
go test -count=1 -coverprofile=coverage.out ./cmd/... ./internal/... ./pkg/...
go tool cover -func=coverage.out | tail -n 1          # total %
go tool cover -func=coverage.out | grep <pkg>         # per-function gaps
go tool cover -html=coverage.out                      # visual gaps

# Tag-gated tests (not run by `make test`):
make test-acme-e2e                # ACME end-to-end, needs local Docker
go test -tags=integration ./...   # wasm-integration etc., needs creds
```

Per-SDK tests:

```
(cd sdk/typescript && npm ci && npm run build && npm test)
(cd sdk/python && python -m unittest discover -s tests -v)
(cd sdk/go && go test ./...)
(cd sdk/java && mvn -B -ntp test)
(cd sdk/rust && cargo test)
(cd caddymod && go test -race ./...)   # the Caddy plugin (own Go module)
```

CI is path-filtered (`.github/workflows/test.yml`): touching `docs/**`
short-circuits the Go and SDK jobs, and each SDK only runs when its own folder
changes.

Live integration runs (`make integration-single`, `integration-cluster-*`,
`integration-all`) provision **real AWS** via the prod Terraform module and
cost money — they are operator-run, not part of `make test`. `make
integration-reap` terminates leaked instances. See `integration-tests/README.md`.
To put a file on a test node (a hot-patched `sandboxd`, a test binary), use
`integration-tests/scripts/stage-to-node.sh` or `stage_to_node` from
`integration-tests/lib/stage.sh`: it goes through S3. Never `scp` a build from
this machine to a node; one scp stream over a laptop uplink takes 20+ minutes
per node, and `safety/stage_test.go` fails on it.

### Benchmarks

Any benchmark you write or run to answer a question ("is X faster than Y?",
"what does Z cost?") lives in `temp-benchmark/` in the main clone, not in a
worktree. The folder is gitignored, so nothing in it gets committed. Keep
all of it there: the benchmark code, the worktree it runs in, the tools it
installs, test binaries, profiles and results.

```
# The main clone's temp-benchmark/, from the main clone or any worktree:
TB="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/temp-benchmark"
# First time only: the go.mod makes the folder its own Go module, so
# `make test`, `go vet ./...` and `make fmt` skip the .go files in it.
mkdir -p "$TB" && [ -f "$TB/go.mod" ] || echo 'module github.com/aerol-ai/microvm/temp-benchmark' > "$TB/go.mod"
```

- One folder per question: `$TB/<name>/` holds a `README.md` (what it
  measures and why), a `run.sh`, and `results/` with one file per run,
  named by date and commit.
- A benchmark that needs a package's unexported code keeps its files in
  `$TB/<name>/overlay/`, laid out like the repo. `run.sh` adds a detached
  worktree of `origin/main` at `$TB/.worktrees/<name>`, copies the overlay
  in, runs `go test -bench`, and removes the worktree when it ends.
- Committed benchmarks stay where they are: `func Benchmark…` next to the
  code it guards, `cmd/aerolvm-bench`, and the bench scripts in
  `integration-tests/k8s/`. When you run one, write its output and profiles
  to `$TB`.

## Project skills

These live in `.claude/skills/<name>/SKILL.md` and are invocable as `/<name>`.
Each one enforces the rules above for one common change shape and lists the
exact files to touch. Prefer invoking the skill over working from memory.

| Skill | Use when |
|---|---|
| `/add-v1-endpoint` | Adding a new route under `/v1/...` |
| `/add-sdk-method` | Adding a method across all 5 SDKs in lockstep |
| `/add-docs-page` | Adding a new `.mdx` page with five-tab examples |
| `/add-store-column` | Adding a column or table to `internal/store/store.go` |
| `/touch-create-sandbox` | Changing `CreateSandbox` or any boot-path callee |
| `/touch-tcp-pool` | Touching the TCP host-port pool or L4 bootstrap |
| `/add-daytona-route` | Adding to the Daytona compatibility facade |
| `/add-e2b-route` | Adding to the (planned) E2B compatibility facade |
| `/add-mount-adapter` | Adding an external-storage mount adapter |
| `/maintain-coverage` | Before opening any PR — find under-tested new/changed Go code and bring its package back to the ~85% bar |

For changes that don't match a skill, the file-level "where to look" map is:

| Task | Start here |
|---|---|
| Add server business logic | `internal/service/service.go` (or new file in same package) |
| Firecracker VM runtime / Jailer / snapshots | `internal/runtime/firecracker/driver.go`, REST client `pkg/firecracker/client.go`, warm pool `internal/pool/vmm/`, rootfs `pkg/oci/`, TAP `internal/network/tap/` |
| WASM runtime / engine / modules | `internal/runtime/wasm/driver.go`, host handler `internal/runtime/wasm/toolhost/`, KV `internal/runtime/wasm/statekv/`, engine `pkg/wasm/`, modules `pkg/wasmmod/`, warm pool `internal/pool/wasm/` |
| V8-isolate runtime (workerd) | `internal/runtime/isolate/`, `pkg/isolate/`, warm pool `internal/pool/isolate/`, docs `docs/.../isolate-sandbox.mdx`, plan `plans/isolate-runtime.md` |
| Add/run a runtime driver (the interface itself) | `internal/runtime/runtime.go` (Runtime + ContainerRuntime) |
| Daemon boot wiring (new subsystem into Run) | `pkg/daemon/` |
| Managed control-plane seam | `pkg/controlplane/` (keep open-source build a no-op) |
| Live AWS integration scenarios | `integration-tests/suite/` + `harness/`; run via `make integration-*` |
| Cluster placement / Raft FSM / gossip / failover | `internal/cluster/` — see `cluster.go` for the package overview, `fsm.go` + `placement.go` for owner assignment, `recovery_*.go` for failover replicas |
| OTEL traces / expvar metrics exporter | `internal/observability/` |
| Caddy route / TLS / L4 wiring | `pkg/caddy/client.go`; owner route lookup plugin `caddymod/` |
| Capacity / admission rules | `pkg/capacity/` |
| Docker events / image GC | `pkg/docker/events.go`, `pkg/docker/image_gc_test.go` |
| SSH gateway behavior | `pkg/sshgateway/gateway.go` |
| In-sandbox toolbox agent | `cmd/toolboxd/` |
| Cluster ops playbooks / inventory | `Ansible/playbooks/`, `Ansible/inventory/` |
| Cluster infra (AWS) | `Terraform/` |
| Operator alerts / dashboards / runbooks | `setup/prometheus/`, `setup/alertmanager/`, `setup/grafana/`, `setup/runbooks/` |
| Operational scripts (backup, restore, cluster lifecycle) | `scripts/` |

## Conventions

- **Comments explain WHY, not WHAT.** This codebase has dense rationale comments
  on non-obvious decisions (latches, allocator caps, partial unique indexes,
  schema reasoning). Match that style. Don't narrate trivia.
- **Service layer is version-agnostic.** v1/v2/daytona/e2b handlers translate
  wire DTOs ↔ `pkg/models` and call `service.*`. No version checks in
  `internal/`.
- **Errors that the API surfaces use `apihttp.WriteStoreAwareError`** so
  `models.ErrNotFound`, capacity errors, etc. get the right HTTP status.
- **SQLite has one writer in this process** (`Store.db`, `MaxOpenConns=1`).
  Every write and every transaction goes through it; don't open another
  writable `*sql.DB`. Plain reads outside a transaction use the read-only
  pool (`Store.rdb`, `query_only`), so they never wait behind a write. A
  statement that writes — including `UPDATE … RETURNING` through
  `QueryRowContext` — must use `s.db`; the pool rejects it. Claim paths
  also stay on `s.db`: a claim is one `UPDATE` that picks its own target
  (see `claimContainerNetnsSlot`), never a read followed by a claim
  (see the `Store` comment and `TestClaimPathsReadOnWriter`).
- **`pkg/models` is shared between server, facades, and SDK-internal Go
  transport.** Adding a field there ripples; keep DTOs lean and stable.

## Skill routing

When the user's request matches an available skill, invoke it via the Skill tool. Route only to skills in the session's available-skills list; answer directly for quick questions or small scoped edits.

Key routing rules:
- Product ideas/brainstorming → invoke /office-hours
- Strategy/scope → invoke /plan-ceo-review
- Architecture → invoke /autoplan
- Design system/plan review → invoke /design-consultation or /plan-design-review
- Full review pipeline → invoke /autoplan
- Bugs/errors → fix them directly: one read-only check of the cause, or a focused failing test first when the cause is unclear; then fix it and run that test
- QA/testing site behavior → invoke /qa or /qa-only
- Code review/diff check → invoke /review
- Visual polish → invoke /design-review
- Building UI → once it renders, invoke /design-review --build <preview url> (opt-in)
- Ship/deploy/PR → invoke /ship (merge + deploy: the user types /land-and-deploy)
- Save progress → invoke /context-save
- Resume context → invoke /context-restore
- Author a backlog-ready spec/issue → invoke /spec
