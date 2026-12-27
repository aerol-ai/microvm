// Package harness holds the scenario/capability model, the use-case registry,
// and the thin SDK client wrapper shared by every integration test.
//
// The registry is the single source of truth the report generator joins against
// to decide, per scenario, whether a use case PASSED, FAILED, was SKIPPED
// (scenario capabilities don't satisfy it) or is PENDING (no test implemented
// yet). Keeping IDs + required capabilities here — not scattered across test
// files — is what lets report/gen.go produce the coverage matrix without
// re-deriving intent from test names.
package harness

// Capability is a property a deployment scenario either has or doesn't. A use
// case lists the capabilities it needs; a scenario that lacks one causes the
// use case to SKIP there (reported as not-applicable, not failed).
type Capability string

const (
	CapDocker      Capability = "docker"      // docker runtime available
	CapFirecracker Capability = "firecracker" // a firecracker-capable worker
	CapGvisor      Capability = "gvisor"      // a gvisor-capable worker
	CapWasm        Capability = "wasm"        // wasm runtime + staged module
	// CapIsolate gates the V8-isolate (workerd) use cases (UC-103..105). Like
	// CapGvisor it is advertisement-only: the runtime is enabled purely by
	// provisioning (default_with_isolate=true → install.sh --with-isolate writes
	// SB_ENABLE_ISOLATE=true + installs workerd), not by any run.sh config-overlay
	// flip. A scenario advertises it when its node was provisioned --with-isolate;
	// where the runtime is off, the isolate UCs skip (not-applicable) rather than
	// hard-fail. Unlike CapWasm it needs no node-side module staging — the UCs
	// upload JS bundles over POST /v1/js-bundles at runtime.
	CapIsolate Capability = "isolate" // V8-isolate (workerd) runtime available
	// CapEgressFQDN gates the hostname egress use cases (UC-180..182, UC-185,
	// UC-190..205, UC-208..213, UC-215..216; plans/egress-domain-filtering.md
	// P1-10, Phases 2-3). Advertisement-only: install.sh
	// installs and starts the aerolvm-egress-gateway units on every node and
	// SB_EGRESS_FQDN_ENABLED defaults on, so a scenario advertises it when its
	// container nodes are not privileged (a privileged node refuses hostname
	// policies with 501 by design).
	CapEgressFQDN Capability = "egress-fqdn"
	// CapPrivateCloud gates UC-186..189 (§5.10): the node carries an egress
	// operator file plus node-local stand-ins for a bank network (a dnsmasq
	// resolver with internal names, an internal HTTP service, a squid upstream
	// proxy). Only single-node-private-cloud advertises it.
	CapPrivateCloud Capability = "private-cloud"
	// CapIsolateJail gates UC-109: the node runs isolate with
	// SB_ISOLATE_USE_JAIL=true (the default) and the suite may SSH in to
	// inspect the workerd process. single-node-isolate-jail advertises it, and
	// single-node-isolate-jail-jitless for the same box with
	// SB_ISOLATE_JITLESS=true; single-node-isolate still runs jail-off, so its
	// UC-103..105 coverage is unaffected by a jail regression and vice versa.
	CapIsolateJail Capability = "isolate-jail"
	// CapIsolateJitless says the scenario sets SB_ISOLATE_JITLESS=true on its
	// node (single-node-isolate-jail-jitless). It gates no use case. UC-109
	// takes the V8 mode it wants from this capability, not from the node:
	// a check that asked the node passed a dropped or misspelt setting as a
	// second JIT row. See CheckIsolateJitMode.
	CapIsolateJitless Capability = "isolate-jitless"
	// CapIngressProxyRouting: every node runs SB_INGRESS_PROXY_ROUTING
	// (plans/ingress-proxy-routing.md). Caddy has static routes only,
	// sandboxd answers "where" over loopback DNS, and raw TCP host ports are
	// kernel-DNATed. Gates the routing gate UC-171..173.
	CapIngressProxyRouting Capability = "ingress-proxy-routing"
	CapGPU                 Capability = "gpu"     // a GPU worker
	CapDomain              Capability = "domain"  // public domain + TLS (not local-mode)
	CapCluster             Capability = "cluster" // multi-node cluster (raft/forwarding)
	// CapMixedArchNegative gates UC-79: inject a foreign-arch snapshot ref and
	// assert the arm64 cluster refuses to resume it.
	CapMixedArchNegative Capability = "mixed-arch-negative"
	// CapCustomDomains gates the custom-domain attach path (UC-35/36). It's
	// distinct from CapDomain: a deployment can have a public domain + TLS yet
	// run with SB_ENABLE_CUSTOM_DOMAINS=false, in which case the API rejects
	// AddCustomDomain. Only scenarios that opt the feature on (and provision the
	// env) advertise this, so the custom-domain UCs skip instead of hard-failing
	// where the feature is off.
	CapCustomDomains Capability = "custom-domains"
	// CapExternalDNSZone gates the custom-domain verification path (UC-35/36).
	// A real custom domain must, by design, live OUTSIDE the deployment base
	// domain (the API rejects hosts under the wildcard zone) AND prove ownership
	// via a `_aerol-verify.<host>` TXT record before attach succeeds. Satisfying
	// that requires the harness to control a second DNS zone it can provision
	// verification (and CNAME) records in — the leased base zone is not enough.
	// Scenarios advertise this only when they wire up such a zone; otherwise the
	// custom-domain reachability UCs skip instead of failing against a gate they
	// structurally cannot pass.
	CapExternalDNSZone Capability = "external-dns-zone"
	// CapPlatformVolumes gates the platform-volume UCs (UC-81..UC-84). A
	// deployment advertises it only when the operator has enabled platform
	// volumes AND configured a shared backend (SB_PLATFORM_VOLUMES_ENABLED=true
	// + an S3 bucket or NFS export). The tests are backend-agnostic — they
	// attach by name, write, and read back — so the same UCs run whether the
	// scenario configured S3 or NFS. Where the feature is off, the UCs skip
	// (not-applicable) rather than fail against a 412.
	CapPlatformVolumes Capability = "platform-volumes"
	// CapNoHostFirewall marks a deployment with no host firewall (local
	// mode: SB_ENABLE_NETWORK_RULES=false). A container sandbox there is
	// refused network policy (501 network_policy_unenforced) rather than
	// given policy it cannot enforce, so the egress cases assert that refusal.
	CapNoHostFirewall Capability = "no-host-firewall"
	// CapBenchmark gates the create-benchmark UCs (UC-94/UC-95). It is
	// deliberately separate from the runtime capabilities: the benchmark is
	// slow and provisions many sandboxes (the density probe runs until the
	// fleet rejects on capacity), so it must be opt-in even on a scenario that
	// otherwise has every runtime. Only scenarios that explicitly advertise it
	// — currently cluster-hetero — run the benchmark; everywhere else the UCs
	// skip (not-applicable) instead of inflating cost on a normal pass.
	CapBenchmark Capability = "benchmark"
	// CapDockerPool is consumed by run.sh's config overlay, not by any UC's
	// Requires: it flips docker.pool.enabled in the scenario's cluster.yml so
	// UC-94 measures the warm-hit create path. It is deliberately separate
	// from CapDocker because each parked slot holds a default-shaped capacity
	// reservation, lowering the UC-95 density ceiling — scenarios opt in
	// (plans/docker-warm-pool.md §9 documents the adjusted gates).
	CapDockerPool Capability = "docker-pool"
	// CapDockerNetnsPool is likewise consumed by run.sh's config overlay: it
	// flips docker.netns_pool.enabled so cold docker creates adopt prepaid
	// pause-container network namespaces. Separate from CapDockerPool because
	// the two pools are independent (netns slots hold no capacity
	// reservations, so this one leaves the UC-95 density gate untouched).
	CapDockerNetnsPool Capability = "docker-netns-pool"
	// CapDockerEngine is consumed by run.sh's engine selection, and by the one
	// UC that reads dockerd's own image store (UC-364). It is an OPT-OUT: containerd is the DEFAULT engine for every
	// scenario (run.sh writes SB_CONTAINER_ENGINE=containerd), and only a
	// scenario advertising this cap runs dockerd instead. Exactly two do — the
	// local dev install (local-mode) and the docker A/B benchmark baseline
	// (cluster-3-mixed-docker, kept on docker so it stays a valid comparison
	// against cluster-3-mixed-containerd). This encodes the target end-state of
	// the docker->containerd migration: "local install uses docker, every real
	// deployment uses containerd."
	CapDockerEngine Capability = "docker-engine"
	// CapContainerdEngine does NOT select the engine — that is now the default
	// (see CapDockerEngine). It gates the containerd-SPECIFIC coverage: the
	// Phase 5 soak/coexistence UCs (UC-99..102, plans/containerd-engine.md
	// §6/§8) and the distinctly-labeled `containerd` benchmark row + density.
	// Advertised only on the dedicated containerd validation scenarios
	// (single-node-containerd, cluster-3-mixed-containerd) so UC-102's
	// dockerd-coexistence restart stays off the runtime/metal scenarios where a
	// pure-containerd host makes it not-applicable.
	CapContainerdEngine Capability = "containerd-engine"
	// CapContainerdPool is consumed by run.sh's config overlay, like
	// CapDockerPool: it flips containerd.pool.enabled in the scenario's
	// cluster.yml, which Terraform renders into SB_CONTAINERD_POOL_ENABLED.
	// Separate from CapContainerdEngine because each waiting container holds a
	// default-shaped capacity reservation and a netns slot, lowering the UC-95
	// density ceiling, and because the engine scenarios exist to measure the
	// cold path. No scenario advertises it yet: the pool ships off by default.
	CapContainerdPool Capability = "containerd-pool"
	// CapObservability gates UC-106/107 ("Grafana up", "Prometheus sees all
	// sandboxd nodes") and tells run.sh to pass -var deploy_obs=true so
	// Terraform/obs.tf provisions the dedicated obs EC2. Advertisement +
	// provisioning only — same shape as CapGvisor/CapIsolate.
	CapObservability Capability = "observability"
	// Security-hardening capabilities (plans/integration-test-security.md §6.3).
	// Advertisement-only, same shape as CapGvisor/CapIsolate: provisioning turns
	// the feature on, the capability tells the matrix the case is applicable.
	//
	// CapSecrets marks a scenario where the secret/audit cases are meaningful
	// at all. It is deliberately separate from CapCluster: the single-node
	// profile exercises the provider seam and the audit chain with the cluster
	// fan-out reduced to a no-op.
	CapSecrets Capability = "secrets"
	// CapSecretsKMS means SB_SECRET_PROVIDER=awskms against a REAL key. The KMS
	// provider does not enforce the recipient set (its Open ignores nodeID and
	// leans on IAM), so recipient-binding cases must EXCLUDE it rather than
	// re-run against it.
	CapSecretsKMS Capability = "secrets-kms"
	// CapEnterprise means SB_ENTERPRISE_MODE=true. Mostly used in Excludes:
	// cases that push config into a state the enterprise validator refuses
	// (backup count below 2, zero retention) must not run here.
	CapEnterprise Capability = "enterprise"
	// CapClusterMTLS means every node holds a CA-signed cert with a node:<id>
	// SAN and no insecure escape hatch is set.
	CapClusterMTLS Capability = "cluster-mtls"
	// CapAuditExport means an off-node exporter is configured AND its sink is
	// readable by the suite (an S3 prefix, or the audit-receiver's probe
	// endpoint). Both halves matter: enterprise boot requires an off-node
	// backend, but a case can only assert delivery if it can read the sink.
	CapAuditExport Capability = "audit-export"
	// CapAuditWitness means the scenario has an external witness: an S3
	// Object Lock bucket (Terraform audit_witness_enabled) that every node
	// writes its chain heads to, and that the suite reads with the
	// operator's credentials (AEROL_AUDIT_WITNESS_*, exported by run.sh) to
	// check heads, plant a disagreeing one and count canary versions. The
	// shipped daemon, not a test build, is what writes to it.
	CapAuditWitness Capability = "audit-witness"
	// CapSimulations gates the suite/sims workload catalogue and UC-108
	// (per-sim pass/fail). Opt-in like CapBenchmark: slow, provisions long-
	// lived services, and needs AEROL_SIMS=1. UC-108 must never roll up to a
	// single "all green" — each sim records independently.
	CapSimulations Capability = "simulations"
	// CapRemoteMCP means every node runs SB_MCP_ENABLED=true, so sandboxd
	// serves the remote MCP endpoint at /mcp (plans/mcp-server-and-agent-cli.md
	// §5.7). Advertisement + provisioning only, like CapGvisor: the scenario's
	// tfvars turn it on. Gates UC-178.
	CapRemoteMCP Capability = "remote-mcp"

	// Identity and access (plans/identity-and-access.md, task T12; the use
	// cases are UC-268..UC-296, §8 of the plan).
	//
	// CapIdentity means every node runs SB_IDENTITY_ENABLED=true: scoped
	// avm_ API tokens work, minted at setup with the operator credential
	// (D4; SB_ITEST_IDENTITY_FILE is gone). Set through extra_sandboxd_env.
	CapIdentity Capability = "identity"
	// CapIdentityOIDC means SB_IDENTITY_FILE names harness.IdentityFilePath
	// on every node, and the suite installs the in-harness test issuer there
	// (static JWKS, since the nodes cannot reach the operator's machine)
	// before the first OIDC case. Needs CapIdentity.
	CapIdentityOIDC Capability = "identity-oidc"
	// CapCloudIdentity means every node runs SB_IDENTITY_ISSUER_URL set to
	// the deployment's https://<domain> (Terraform identity_issuer_enabled),
	// so sandboxes can get cloud identity tokens
	// (plans/sandbox-cloud-identity.md, UC-431..437).
	CapCloudIdentity Capability = "cloud-identity"
	// CapTokenMirror means the cluster has worker nodes without Raft state,
	// which check avm_ tokens against the token mirror (role-separated
	// topologies). UC-291's partition and the token spray need one: on a
	// 3x mixed cluster every node is a voter and there is no mirror.
	CapTokenMirror Capability = "token-mirror"
	// CapAuditExportS3 means the nodes export audit records to the scenario's
	// S3 bucket (audit_export_backend = "s3") and run.sh exports its name
	// (AEROL_AUDIT_EXPORT_BUCKET/PREFIX), so `aerolvm audit search` and
	// `aerolvm access review` can read it with the operator's credentials.
	// Distinct from CapAuditExport, whose cases read the receiver fixture.
	CapAuditExportS3 Capability = "audit-export-s3"
	// CapRollingUpgrade marks the scenario UC-281's mixed-version gate runs
	// on. The case itself also needs AEROL_UPGRADE_SANDBOXD_URL (the new
	// build) and a fleet provisioned from an older release (--version), and
	// skips with that reason otherwise.
	CapRollingUpgrade Capability = "rolling-upgrade"
	// CapPATScopeHost: nodes run SB_PAT_SCOPE=host, installed with
	// --pat-scope host (Terraform pat_scope = "host"), so Caddy reaches
	// sandboxd on the public socket and the PAT works only from a loopback
	// peer and mTLS peers. A deployment property, not a feature switch:
	// run.sh mints an admin avm_ token on the seed and the suite uses it
	// remotely (Scenario.PAT); Scenario.OperatorPAT is the PAT. Enterprise
	// mode requires it.
	CapPATScopeHost Capability = "pat-scope-host"
	// CapL4ProxyProtocol: installed with --l4-proxy-protocol (Terraform
	// l4_proxy_protocol = true): caddy-l4 sends PROXY v2 to the HTTPS site
	// and Caddy forwards the client address to sandboxd (UC-288).
	CapL4ProxyProtocol Capability = "l4-proxy-protocol"
	// CapPATRotation opts a scenario into UC-277, which rotates the PAT
	// (SB_PAT_TOKEN_PREVIOUS, SB_OPERATOR_VOLUME_SCOPE) on every node and
	// restarts each one twice. Opt-in for its cost, like CapBenchmark: on an
	// 8-node hetero cluster that is two rolling restarts of the fleet.
	CapPATRotation Capability = "pat-rotation"
	// Customer key custody (plans/customer-key-custody.md Phase 6). Each
	// scenario boots on the default local provider; the suite installs the
	// key store over SSH, switches to it the two-step way and wraps the
	// server key, so the migration a customer runs is what is tested.
	//
	// CapKeyCustodyVault: an OpenBao dev server (TLS) on the seed and an
	// OpenBao Proxy on every node; sandboxd holds no Vault token.
	CapKeyCustodyVault Capability = "key-custody-vault"
	// CapKeyCustodyPKCS11: SoftHSM2 on every node with the SAME imported
	// keys. It proves the PKCS#11 code path, not a network HSM.
	CapKeyCustodyPKCS11 Capability = "key-custody-pkcs11"
	// CapKeyCustodyKMSWrapped: a fresh cluster built with Terraform
	// key_custody = "wrapped" on a real AWS KMS key, so no plaintext server
	// key is ever written.
	CapKeyCustodyKMSWrapped Capability = "key-custody-kms-wrapped"
	// CapKeyCustodyKMSSwitch: a fresh cluster installed on a real AWS KMS
	// key with custody file, so a case can step it back to local sealing and
	// run the two-step switch to AWS KMS (eng D22).
	CapKeyCustodyKMSSwitch Capability = "key-custody-kms-switch"
	// CapKeyCustodySingleWrapped: one node installed with
	// install.sh --key-custody wrapped on a real AWS KMS key.
	CapKeyCustodySingleWrapped Capability = "key-custody-single-wrapped"
	// CapAPILoadBalancer: the domain fronts a health-checked AWS Network Load
	// Balancer (Terraform api_load_balancer = "nlb"; run.sh derives that
	// variable from this capability, the way deploy_obs follows
	// observability). Every ingress node runs install.sh --lb-health-port and
	// every node SB_L4_PUBLIC_HOST=tcp.<domain>. Gates UC-356; the other
	// cases run unchanged and so cover the balancer's path (and raw TCP on
	// tcp.<domain>) too.
	CapAPILoadBalancer Capability = "api-load-balancer"
	// CapAPIListFairness: every node runs a list gate small enough that one
	// tenant's list storm fills its per-tenant share (the scenario's
	// extra_sandboxd_env sets SB_API_LIST_MAX_INFLIGHT and
	// SB_API_LIST_MAX_INFLIGHT_PER_TENANT). A healthy list holds its slot for
	// milliseconds, so the default 16 slots with 4 per tenant may never fill
	// under the suite's client; gates UC-362, which asserts the noisy tenant
	// is told 429.
	CapAPIListFairness Capability = "api-list-fairness"
	// CapClusterChaos gates the cluster-correctness fault cases UC-470..479
	// (plans/cluster-correctness-and-create-latency.md §3.2) and the
	// release-gate tools UC-480..482 (plans/cluster-phase-2.md §5). The scenario is
	// role-separated (three dedicated servers, at least two workers, one
	// ingress) and on-demand, the suite can SSH to every node, and the
	// operator accepts partitions, packet loss, runtime kills and Raft leader
	// kills on it. Separate from CapCluster because a 3x mixed node is a
	// voter, worker and ingress at once, so "partition the owner from the
	// servers" cannot be expressed there; separate from the hetero scenarios
	// because these cases cost an hour and are a release gate of their own.
	CapClusterChaos Capability = "cluster-chaos"
	// CapOneLineJoin: every node joined with the one-line installer and a
	// join token per role (Terraform one_line_join; plans/kubectl-style-
	// cluster-ops.md §7), not the S3 bundle hand-off and CSR loop. Gates
	// UC-620..625 (UC-623 also needs CapShortNodeCerts).
	CapOneLineJoin Capability = "one-line-join"
	// CapShortNodeCerts: the servers sign node certs with
	// SB_CLUSTER_NODE_CERT_TTL=10m (the scenario's extra_sandboxd_env), so a
	// cert renews within a run. Apart from CapOneLineJoin because a rollout
	// scenario joins by token too but keeps 90-day certs, and UC-623 failed
	// there on a cert it was never meant to see renew.
	CapShortNodeCerts Capability = "short-node-certs"
	// CapSpareServer: nodes has spare-server, a blank machine (plain Ubuntu,
	// nothing installed) with role server, so UC-694 can add a server late
	// through the module's own joiner bootstrap and a fresh join token.
	CapSpareServer Capability = "spare-server"
	// CapModuleURL: the scenario provisions through a root of its own whose
	// module block fetches Terraform/ by git URL (run.sh
	// prepare_module_root), not through Terraform/root, and leaves the join
	// to the module's default: one line per node. Gates UC-683..687.
	CapModuleURL Capability = "module-url"
)

// UseCase is one row of the coverage matrix.
type UseCase struct {
	ID    string
	Title string
	// Requires lists capabilities a scenario must have for this UC to run.
	Requires []Capability
	// Excludes lists capabilities that make this UC INAPPLICABLE. A scenario
	// holding any of them skips the case exactly as a missing Requires does.
	//
	// This exists because some cases must mutate daemon config into a state a
	// hardened profile refuses to boot with: UC-116 sets
	// SB_SECRET_RECIPIENT_BACKUP_COUNT=1 and UC-123 sets zero retention, both
	// of which internal/config rejects under SB_ENTERPRISE_MODE. Without
	// Excludes those cases run on an enterprise scenario and take the node
	// down instead of asserting anything. Expressing it as a positive
	// "non-enterprise" capability was rejected: every scenario would have to
	// remember to advertise it, so a forgotten entry fails OPEN — the node
	// still dies. Excludes fails closed by default.
	Excludes []Capability
	// Implemented marks whether a test function exists yet. False => the
	// report shows PENDING (a real gap) rather than a green/skip. The full
	// suite is implemented, so this is true for every current entry; it stays
	// in the model so a newly-added UC without a test surfaces as PENDING.
	Implemented bool
}

// KnownCapabilities is every capability the model defines.
//
// It exists because the registry well-formedness test used to carry its own
// hand-written list of valid capabilities, which went stale the moment T7-T10
// added the six secrets capabilities: a UC requiring one of them failed as a
// "typo" even though the constant was right there. One list, asserted against
// the constants, so adding a capability cannot silently break the guard that
// is supposed to catch typos.
var KnownCapabilities = map[Capability]bool{
	CapDocker: true, CapFirecracker: true, CapGvisor: true, CapWasm: true,
	CapIsolate: true, CapIsolateJail: true, CapIsolateJitless: true, CapGPU: true, CapDomain: true, CapIngressProxyRouting: true,
	CapCluster: true, CapCustomDomains: true, CapExternalDNSZone: true,
	CapMixedArchNegative: true, CapPlatformVolumes: true, CapBenchmark: true, CapNoHostFirewall: true,
	CapDockerPool: true, CapDockerNetnsPool: true, CapDockerEngine: true,
	CapContainerdEngine: true, CapContainerdPool: true, CapObservability: true, CapSimulations: true,
	CapSecrets: true, CapSecretsKMS: true, CapEnterprise: true,
	CapClusterMTLS: true, CapAuditExport: true, CapAuditWitness: true,
	CapRemoteMCP: true, CapEgressFQDN: true, CapPrivateCloud: true,
	CapIdentity: true, CapIdentityOIDC: true, CapTokenMirror: true, CapCloudIdentity: true,
	CapAuditExportS3: true, CapRollingUpgrade: true, CapPATScopeHost: true,
	CapL4ProxyProtocol: true, CapPATRotation: true,
	CapKeyCustodyVault: true, CapKeyCustodyPKCS11: true, CapKeyCustodyKMSWrapped: true,
	CapKeyCustodyKMSSwitch: true, CapKeyCustodySingleWrapped: true,
	CapAPILoadBalancer: true, CapAPIListFairness: true, CapClusterChaos: true, CapOneLineJoin: true,
	CapModuleURL: true, CapShortNodeCerts: true, CapSpareServer: true,
}

// Registry is the full use-case catalogue. Order is the matrix row order.
//
// Every use case now has a test (Phases 1-2 fanned out the full suite), so all
// are Implemented=true. A use case a given scenario can't satisfy SKIPs
// (reported not-applicable, not PENDING) via harness.Require; one that needs an
// out-of-band fixture (a staged wasm module, fault injection, registry creds)
// t.Skips with a reason. PENDING now only appears if a brand-new UC is added to
// this registry without a test — which is exactly the gap signal we want.
var Registry = []UseCase{
	// A. Provisioning & control plane
	{ID: "UC-01", Title: "Local install healthy on :21212", Requires: nil, Implemented: true},
	{ID: "UC-02", Title: "Single-node bootstrap; sandboxd active", Requires: nil, Implemented: true},
	{ID: "UC-03", Title: "3x mixed cluster forms; members=3", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-04", Title: "Heterogeneous cluster roles match tfvars", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-05", Title: "Raft leader elected", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-06", Title: "Member count == expected", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-07", Title: "Wildcard DNS resolves to ingress", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-08", Title: "Control-plane API reachable over HTTPS", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-09", Title: "Valid TLS chain (apex + wildcard)", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-10", Title: "Auth enforced: no PAT -> 401", Requires: nil, Implemented: true},

	// B. Sandbox lifecycle
	{ID: "UC-11", Title: "Create docker sandbox -> running", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-12", Title: "Get sandbox by id", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-13", Title: "List sandboxes includes it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-14", Title: "Stop sandbox -> stopped", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-15", Title: "Start stopped sandbox -> running", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-16", Title: "Delete sandbox -> 404", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-17", Title: "Create-with-id idempotent", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-18", Title: "Resize CPU/mem/disk", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-19", Title: "Update lifecycle (idle auto-stop)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-20", Title: "Snapshot create", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-21", Title: "Register snapshot + create from it", Requires: []Capability{CapDocker}, Implemented: true},

	// C. Runtimes
	{ID: "UC-23", Title: "Docker-runtime sandbox runs", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-24", Title: "Firecracker-runtime sandbox runs", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-25", Title: "gVisor-runtime sandbox runs", Requires: []Capability{CapGvisor}, Implemented: true},
	{ID: "UC-26", Title: "WASM-runtime sandbox runs", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-27", Title: "Kata -> not yet implemented (negative)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-28", Title: "GPU + gVisor rejected (negative)", Requires: []Capability{CapGvisor}, Implemented: true},

	// D. Networking & ingress
	{ID: "UC-29", Title: "Expose port returns preview URL", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-30", Title: "Preview URL reachable over HTTPS after expose_port", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-31", Title: "Expose port idempotent (same URL)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-32", Title: "Default <id>.<domain> unreachable until expose_port opts in", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-33", Title: "Unexpose port -> route gone", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-34", Title: "L4 raw TCP host-port reachable", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-35", Title: "Add custom domain -> DNS instructions", Requires: []Capability{CapDocker, CapDomain, CapCustomDomains, CapExternalDNSZone}, Implemented: true},
	{ID: "UC-36", Title: "Custom domain reachable after CNAME", Requires: []Capability{CapDocker, CapDomain, CapCustomDomains, CapExternalDNSZone}, Implemented: true},
	{ID: "UC-37", Title: "Network usage counters returned", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-38", Title: "Network limits patch enforced", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-97", Title: "Private-by-default create: no public URL until expose_port opts the sandbox in; exec works while private", Requires: []Capability{CapDocker}, Implemented: true},
	// UC-98 is the live enforcement probe for the netrules egress firewall:
	// a deny rule must actually DROP packets from inside the sandbox, under
	// whichever SB_NETRULES_BACKEND the nodes run (exec or netlink). Unit
	// tests prove rule translation; only this proves traffic stops.
	{ID: "UC-98", Title: "Egress deny rule drops real traffic (netrules enforcement probe)", Requires: []Capability{CapDocker}, Implemented: true},

	// E. Exec, files, sessions, SSH
	{ID: "UC-39", Title: "Toolbox exec returns output", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-40", Title: "Upload file into sandbox", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-41", Title: "Download file; bytes round-trip", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-42", Title: "Create session + run command", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-43", Title: "SSH with per-sandbox key", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-44", Title: "Exec on every available runtime", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-45", Title: "Sessions proxy streams", Requires: []Capability{CapDocker}, Implemented: true},

	// F. Templates, images, wasm modules
	{ID: "UC-46", Title: "Build image from Dockerfile", Requires: []Capability{CapDocker}, Implemented: true},
	// Templates build root filesystems for the Firecracker runtime; on a
	// docker-only build the server rejects create with "requires
	// SB_ENABLE_FIRECRACKER". Gate on firecracker so docker-only scenarios
	// (local-mode, single-node) skip rather than hard-fail.
	{ID: "UC-47", Title: "Create template", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-48", Title: "List + get template", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-49", Title: "Rebuild template", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-50", Title: "Delete template", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-51", Title: "Register wasm module + list/get", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-52", Title: "Push wasm module to registry", Requires: []Capability{CapWasm}, Implemented: true},

	// G. Cluster correctness
	{ID: "UC-53", Title: "New sandbox gets a placement", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-54", Title: "Non-owner request forwards to owner", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-55", Title: "Sandbox index consistent across nodes", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-56", Title: "Drain node -> sandboxes evacuate", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-57", Title: "Uncordon restores schedulability", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-58", Title: "Owner failover -> replica serves", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-58b", Title: "Recreate-via-failover preserves identity", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-58c", Title: "Kill owner mid secret fan-out (GAP-1 chaos)", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-58d", Title: "Snapshot-backed sandbox survives owner failover (per-owner identity)", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-59", Title: "WASM live-migrate across nodes", Requires: []Capability{CapCluster, CapWasm}, Implemented: true},
	{ID: "UC-60", Title: "Orphan reclaim-local + delete-orphan", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-67", Title: "Cross-node SSH rejects a forged key", Requires: []Capability{CapCluster, CapDomain}, Implemented: true},

	// H. Capacity, admission, ops, idempotency
	{ID: "UC-61", Title: "/v1/capacity reports host capacity", Requires: nil, Implemented: true},
	{ID: "UC-62", Title: "Admission rejects over capacity (serial)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-63", Title: "admin/reconcile runs clean", Requires: nil, Implemented: true},
	{ID: "UC-64", Title: "/v1/metrics scrape returns output", Requires: nil, Implemented: true},
	{ID: "UC-65", Title: "Concurrent duplicate create (serial)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-66", Title: "mounts list", Requires: []Capability{CapDocker}, Implemented: true},

	// I. SDK API surface — gap-fill. These exercise SDK methods that the suite
	// above leaves untested even though the daemon supports them: the streaming
	// exec transport, the full session lifecycle (beyond create+log), tag-filtered
	// list, the build-then-create / register-snapshot ergonomic wrappers, the
	// clone-generation token, the rich Dockerfile builder, and the DNS ingress
	// target. The suite doubles as the Go-SDK integration test (see client.go), so
	// an SDK method with no UC here is an untested public method.
	{ID: "UC-68", Title: "Interactive exec stream (stdin -> stdout, exit code)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-69", Title: "Exec with workdir + env", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-70", Title: "Session lifecycle (list/get/signal/resize)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-71", Title: "Session recording downloadable", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-72", Title: "Clone-generation token returned", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-73", Title: "List filtered by tags", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-74", Title: "Create with built image graph (CreateWithImage)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-75", Title: "Register snapshot + create from it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-76", Title: "Rich Dockerfile builder (env/workdir/entrypoint/cmd/user/expose)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-77", Title: "DNS ingress target published", Requires: []Capability{CapDomain}, Implemented: true},

	// J. Architecture homogeneity (arm64 Firecracker hosts)
	{ID: "UC-78", Title: "Foreign-arch snapshot ref rejected (offline guard)", Requires: nil, Implemented: true},
	{ID: "UC-79", Title: "Foreign-arch snapshot rejected on arm64 cluster (live)", Requires: []Capability{CapCluster, CapFirecracker, CapMixedArchNegative}, Implemented: true},
	{ID: "UC-80", Title: "Firecracker template clones have distinct kernel entropy", Requires: []Capability{CapFirecracker}, Implemented: true},

	// K. Platform volumes (named, operator-backed persistent storage).
	// Backend-agnostic (S3 or NFS, whatever the scenario configured). Exercised
	// through the native SDK's platformVolumes field; Daytona volume CRUD +
	// reference-aware delete are covered offline (service/facade unit tests).
	{ID: "UC-81", Title: "Attach platform volume; write + read-back inside sandbox", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-82", Title: "Volume persists across destroy; re-attach by name sees data", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-83", Title: "Two sandboxes share one volume (both read same data)", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-84", Title: "Read-only volume mount rejects writes", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-85", Title: "Platform volumes rejected on WASM runtime", Requires: []Capability{CapWasm, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-86", Title: "Platform volumes rejected on Firecracker runtime", Requires: []Capability{CapFirecracker, CapPlatformVolumes}, Implemented: true},
	// Regression guards for the cluster-hetero fix pass (plans/cluster-hetero-failures-fix.md).
	// UC-87 guards B1: a node that runs a specialized runtime must ADVERTISE it
	// in gossip capacity, or placement rejects every create for that runtime
	// ("no worker placement target available"). The bug was a --with-gvisor node
	// advertising only [docker wasm].
	{ID: "UC-87", Title: "Specialized runtimes are advertised in gossip capacity", Requires: []Capability{CapCluster}, Implemented: true},
	// UC-88 guards B2: the firecracker cold-boot OCI path must build a rootfs
	// into the per-sandbox jailer chroot. The bug was mkfs writing into a chroot
	// dir that didn't exist yet ("No such file or directory ... filesystem size").
	{ID: "UC-88", Title: "Firecracker cold-boots a sandbox from a plain OCI image", Requires: []Capability{CapFirecracker}, Implemented: true},
	// UC-89 guards B4: the SSH gateway must listen on the ingress public host.
	// The bug gated it on IsWorker() only, so the public :2220 (which DNS points
	// at the ingress) refused every connection.
	{ID: "UC-89", Title: "SSH gateway listens on the ingress public host", Requires: []Capability{CapCluster, CapDomain}, Implemented: true},

	// UC-90..93 guard the cluster-hetero ROUTING fix pass: a request that lands
	// on a node which can't serve it locally (templates, locally-built images,
	// a specialized runtime) must be routed to a capable worker rather than run
	// in place and fail. The cheap offline guard is the SelectPlacement hetero
	// matrix in internal/cluster/placement_test.go; these are the live
	// end-to-end confirmations on the 8-node cluster-hetero scenario.
	//
	// UC-90: a runtime create must be PLACED on a worker that advertises that
	// runtime in gossip (not merely "a create happened to succeed").
	{ID: "UC-90", Title: "Runtime create places on a capability-matching worker", Requires: []Capability{CapCluster}, Implemented: true},
	// UC-91: a create that omits runtime must run under the placement worker's
	// own configured default (e.g. gvisor), never be silently forced to docker
	// by the router. Guards the gvisor-by-default isolation contract.
	{ID: "UC-91", Title: "Unspecified-runtime create is honored, not forced to docker", Requires: []Capability{CapCluster}, Implemented: true},
	// UC-92: CreateWithImage through a non-worker ingress. The local
	// aerolvm-build/* image must reach the worker the create is placed on.
	{ID: "UC-92", Title: "CreateWithImage through a non-worker ingress reaches a docker worker", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	// UC-93: the firecracker template lifecycle must work when the API entry
	// node is not the firecracker worker (templates are per-worker artifacts).
	{ID: "UC-93", Title: "Firecracker template lifecycle works through a non-FC entry node", Requires: []Capability{CapCluster, CapFirecracker}, Implemented: true},
	// F. Performance / capacity benchmarks (opt-in via CapBenchmark).
	// UC-94 measures per-runtime sandbox create latency (API-return + time to
	// running) over a sample, reporting p50/p90/p99. UC-95 probes effective
	// fleet density by creating sandboxes until the API rejects on capacity,
	// then tears them all down. Both reuse the hetero cluster substrate.
	// UC-94 needs only CapBenchmark, not CapCluster: create latency is meaningful
	// single-node too (the single-node-fc c5.metal box is the cheap way to profile
	// the firecracker driver in isolation — no Raft/placement/forward in the
	// number). The bench body already handles the no-cluster case: waitBenchmarkReady
	// early-returns when CapCluster is absent, so it skips the members/leader wait.
	{ID: "UC-94", Title: "Benchmark: per-runtime sandbox create latency", Requires: []Capability{CapBenchmark}, Implemented: true},
	{ID: "UC-95", Title: "Benchmark: fleet density to capacity rejection", Requires: []Capability{CapCluster, CapBenchmark}, Implemented: true},
	{ID: "UC-96", Title: "Docker create readiness delivered via unix-socket push", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-96b", Title: "Docker socket push works for non-root container images", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-96c", Title: "Docker socket push works under gVisor runtime", Requires: []Capability{CapCluster, CapDocker, CapGvisor}, Implemented: true},
	{ID: "UC-96d", Title: "Socket-ready signal implies a genuinely serving agent (exec succeeds)", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},

	// Containerd-engine soak gates (plans/containerd-engine.md Phase 5 / §8).
	// CapContainerdEngine keeps them off docker-default scenarios until an
	// operator opts a topology into SB_CONTAINER_ENGINE=containerd.
	{ID: "UC-99", Title: "Neighbor isolation: egress-blocked sandbox cannot reach peer on same bridge", Requires: []Capability{CapContainerdEngine}, Implemented: true},
	{ID: "UC-100", Title: "sandboxd restart reconcile: live sandboxes + parked + netns slots survive", Requires: []Capability{CapContainerdEngine}, Implemented: true},
	{ID: "UC-101", Title: "containerd restart: shims survive and events resubscribe", Requires: []Capability{CapContainerdEngine}, Implemented: true},
	{ID: "UC-102", Title: "dockerd coexistence: AEROLVM-USER jump survives dockerd restart", Requires: []Capability{CapContainerdEngine}, Implemented: true},

	// L. V8-isolate runtime (workerd) — plans/isolate-runtime.md. Gated on
	// CapIsolate, which a scenario advertises only when its node was provisioned
	// --with-isolate (SB_ENABLE_ISOLATE=true + a workerd binary). These are the
	// repeatable live coverage for the isolate runtime — before them the only
	// isolate validation on real infra was an ad-hoc manual recipe.
	//
	// UC-103 is the end-to-end "isolate runs": upload a JS bundle over
	// POST /v1/js-bundles, create a runtime=isolate sandbox referencing it, and
	// drive its fetch handler via toolbox exec (the isolate driver maps an exec
	// command to a fetch on that URL path). Proves workerd installed, the group
	// spawned, the bundle loaded, and the fetch handler served.
	{ID: "UC-103", Title: "Isolate-runtime sandbox runs (upload bundle + create + exec-fetch)", Requires: []Capability{CapIsolate}, Implemented: true},
	// UC-104 is the per-sandbox egress-attribution proof (the §4 redesign shipped
	// in PR #340, July 2026). Two isolate sandboxes in the SAME tenant group get
	// DIFFERENT egress policies enforced: an allow-listed sandbox reaches its
	// allowed host but is refused a non-allowed one, while a block-all sandbox in
	// the same group is refused everything. Attribution is the egress slot socket,
	// not a forgeable header — so this is what turns "egress works" from an
	// offline claim into a live, multi-tenant guarantee.
	{ID: "UC-104", Title: "Isolate per-sandbox egress allowlist enforced (block-all + allow differ in one tenant)", Requires: []Capability{CapIsolate}, Implemented: true},
	// UC-105 exercises the js-bundle catalogue CRUD the isolate runtime uploads
	// through (POST/GET/DELETE /v1/js-bundles): upload returns a digest, list/get
	// surface it, delete removes it. The owner-scoping + in-use-refusal edges are
	// covered offline; this is the live round-trip.
	{ID: "UC-105", Title: "Isolate js-bundle catalogue CRUD (upload/list/get/delete)", Requires: []Capability{CapIsolate}, Implemented: true},
	// UC-109 is the real-host proof of the workerd jail (plans/isolate-runtime.md
	// §2.1): with SB_ISOLATE_USE_JAIL=true an isolate sandbox still serves, and
	// the workerd process behind it runs as the jail uid (not root), with
	// NoNewPrivs and an enforcing seccomp filter (/proc/<pid>/status Seccomp: 2),
	// inside a chroot whose root is the group directory under
	// SB_ISOLATE_JAIL_CHROOT_BASE, in its own cgroup under
	// SB_ISOLATE_JAIL_CGROUP_ROOT. Offline tests prove each piece; only a Linux
	// root can prove them together, which is why this is the gate for trusting
	// the jail with untrusted tenant code (and for enterprise mode).
	{ID: "UC-109", Title: "Isolate jail realized on a real host (non-root uid, chroot, seccomp, cgroup) while serving", Requires: []Capability{CapIsolate, CapIsolateJail}, Implemented: true},

	// Investor-benchmark observability (plans/investor-benchmark-observability.md).
	// UC-106/107 prove the obs stack is actually up; UC-108 asserts each
	// simulation's recorded success signal independently (never a single rollup).
	{ID: "UC-106", Title: "Observability: Grafana reachable + Prometheus datasource healthy", Requires: []Capability{CapObservability}, Implemented: true},
	{ID: "UC-107", Title: "Observability: all expected sandboxd nodes are up in Prometheus", Requires: []Capability{CapObservability, CapCluster}, Implemented: true},
	{ID: "UC-108", Title: "Simulations: each recorded sim success signal is green (per-sim)", Requires: []Capability{CapSimulations}, Implemented: true},

	// ---------------------------------------------------------------------
	// Secrets, audit and the enterprise posture (plans/integration-test-security.md
	// §7). UC-110 onward. Groups A-D land here; E-M follow in T13-T16b.
	// ---------------------------------------------------------------------

	// A. Sealing and fan-out (F1, F2).
	//
	// NOTE ON THE PLAN (verified against the tree): §7 group A describes a
	// "secret.seal" audit event. No such event exists. internal/service emits
	// on OPEN, not on seal: the stored kinds are secret_open, egress, gap,
	// retention_checkpoint and retention_redacted (secret_audit.go:51-58), and
	// the only emitter is beginSecretAuditFor, called from the env, mounts,
	// registry and cluster-placement DECRYPT paths. Asserting on a seal event
	// would have been a test of something the product never writes. UC-110
	// therefore asserts the observable equivalent: material sealed at create is
	// unreadable by default, and reading it back emits exactly one secret_open
	// naming the actor and carrying no plaintext.
	{ID: "UC-110", Title: "Sealed credentials: create succeeds, one secret_open on read, no plaintext in the record", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-111", Title: "HA create reaches failover_ready with a holder set larger than the owner alone", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-112", Title: "Sealed row present on every recipient and absent on non-recipients (peer HEAD)", Requires: []Capability{CapSecrets, CapCluster, CapClusterMTLS}, Implemented: true},
	{ID: "UC-113", Title: "Peer secret push is idempotent: replay yields one row at the same generation", Requires: []Capability{CapSecrets, CapCluster, CapClusterMTLS}, Implemented: true},
	{ID: "UC-114", Title: "Peer secret push from a foreign identity is refused", Requires: []Capability{CapSecrets, CapCluster, CapClusterMTLS}, Implemented: true},
	{ID: "UC-115", Title: "Zero-ACK HA create is retracted, leaving no orphan sandbox or row", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	// Excludes enterprise: config.go refuses SB_SECRET_RECIPIENT_BACKUP_COUNT<2
	// under SB_ENTERPRISE_MODE, so running this there takes the node down
	// instead of asserting anything.
	{ID: "UC-116", Title: "Recipient-set size tracks SB_SECRET_RECIPIENT_BACKUP_COUNT, capped at cluster size", Requires: []Capability{CapSecrets, CapCluster}, Excludes: []Capability{CapEnterprise}, Implemented: true},

	// B. Cross-node failover open — the critical path (F3). All disruptive.
	//
	// UC-117 is this program's milestone: it is the case §0's probe stood in
	// for, and §6.2b requires it to PASS (not merely not-FAIL) on S2, and to be
	// neither a stub nor hetero-only.
	{ID: "UC-117", Title: "Owner death: HA sandbox recreates on a recipient AND its credentials still work", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-118", Title: "Recreated sandbox's sealed env survives owner death intact", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-119", Title: "A non-recipient owner fails legibly rather than booting with an empty env", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-120", Title: "Owner killed mid-fan-out: recreates, or fails loudly — never half-sealed", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},

	// C. Reseal on membership change (F4).
	{ID: "UC-121", Title: "Adding a node reseals existing HA sandboxes; generation advances exactly once", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-122", Title: "Draining a recipient reseals to a replacement and tombstones the old copy", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	// Excludes enterprise: config.go refuses zero retention under
	// SB_ENTERPRISE_MODE (same failure shape as UC-116).
	{ID: "UC-123", Title: "A retired recipient can no longer open, and its tomb is swept", Requires: []Capability{CapSecrets, CapCluster}, Excludes: []Capability{CapEnterprise}, Implemented: true},
	{ID: "UC-124", Title: "Concurrent reseal triggers converge on one generation and one recipient set", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	// UC-125 must run on an ENTERPRISE scenario: daemon.go makes a boot
	// re-fanout error fatal under enterprise while a plain cluster only logs a
	// warning, so S2 would pass while the enterprise posture deadlocks.
	{ID: "UC-125", Title: "Whole-cluster restart restores holder counts; failover_ready is not stuck false", Requires: []Capability{CapSecrets, CapCluster, CapEnterprise}, Implemented: true},

	// D. Env sealing and the API contract (F5).
	{ID: "UC-126", Title: "Get and List omit env by default", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-127", Title: "include_env=true returns env and emits exactly one audit event naming the actor", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-128", Title: "Env is absent from the Raft placement spec", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-129", Title: "On disk: no plaintext env column; the sealed row round-trips across an update", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-130", Title: "A corrupted sealed env fails the sandbox loud, not empty", Requires: []Capability{CapSecrets}, Implemented: true},

	// E. Audit chain, read API, fan-out (F6, F7).
	{ID: "UC-131", Title: "POST /v1/audit/verify passes on a live node after a workload", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-132", Title: "Tamper detection: a corrupted JSONL line fails verification and names the break", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-133", Title: "Audit reads fan out: a non-owner node returns history the owner never had", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-134", Title: "Coverage is honest: an unreachable node is reported missing, not dropped", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-135", Title: "Evidence survives owner death: the history is still complete after a failover", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-136", Title: "Post-delete history is readable within the grace window and scoped to its incarnation", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-137", Title: "Index-off returns the same events as index-on; an incomplete index 503s", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-138", Title: "Pagination walks a multi-page history with no duplicates and no gaps", Requires: []Capability{CapSecrets}, Implemented: true},

	// F. Export connectors and witness (F9, F10, F11).
	{ID: "UC-139", Title: "file backend: records land in SB_AUDIT_EXPORT_FILE_PATH, one chained object per line", Requires: []Capability{CapSecrets, CapAuditExport}, Implemented: true},
	{ID: "UC-140", Title: "s3 backend: objects land under the prefix and reconstruct the chain", Requires: []Capability{CapSecrets, CapAuditExport}, Implemented: true},
	{ID: "UC-141", Title: "webhook backend: the receiver sees records with a valid HMAC and bearer token", Requires: []Capability{CapSecrets, CapAuditExport}, Implemented: true},
	{ID: "UC-142", Title: "Backoff / at-least-once: a failing sink is retried until every record lands", Requires: []Capability{CapSecrets, CapAuditExport}, Implemented: true},
	{ID: "UC-143", Title: "Witness: chain heads reach the S3 Object Lock bucket, receipts persist, the health gauge is 1", Requires: []Capability{CapSecrets, CapAuditWitness, CapEnterprise}, Implemented: true},
	{ID: "UC-144", Title: "Witness fail-closed at boot: a receipt disagreeing with the local chain refuses the node", Requires: []Capability{CapSecrets, CapAuditWitness, CapEnterprise}, Implemented: true},
	{ID: "UC-145", Title: "Ingest endpoint: a tokened event is accepted, an untokened one refused, listener loopback-only", Requires: []Capability{CapSecrets, CapCluster, CapEnterprise}, Implemented: true},
	{ID: "UC-145b", Title: "Retention prune holds while export lags, then verifies across the checkpoint boundary", Requires: []Capability{CapSecrets, CapAuditWitness, CapEnterprise}, Implemented: true},
	// Numbered after the facade block because it arrived after it; it belongs
	// with the witness cases. Needs only the witness: the canary runs on every
	// boot with SB_AUDIT_WITNESS_BACKEND set, enterprise or not.
	{ID: "UC-263", Title: "Witness canary: every node's boot left a locked canary version and no delete marker, so the node role can neither delete nor hide a head", Requires: []Capability{CapAuditWitness}, Implemented: true},
	// The local half of the tamper cases: the evidence on the node is edited
	// or deleted, and the boot must refuse. Disruptive, like UC-144, and run
	// after it against the same victim.
	{ID: "UC-264", Title: "Witness tamper: editing an already-witnessed record in the local audit log refuses the boot; the untouched log boots again", Requires: []Capability{CapAuditWitness, CapEnterprise}, Implemented: true},
	{ID: "UC-265", Title: "Witness tamper: deleting the local audit log refuses the boot and names the new-SB_NODE_ID recovery; the log put back boots again", Requires: []Capability{CapAuditWitness, CapEnterprise}, Implemented: true},

	// G. Quota, rate limits, overflow (F8).
	{ID: "UC-146", Title: "Per-identity audit rate limit returns 429 with Retry-After; a second identity is unaffected", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-147", Title: "Per-node audit ceiling is separate from the operator limit", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-148", Title: "Overflow gap: a flood past the queue max leaves a gap marker and the chain still verifies", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-149", Title: "Overflow spill: the same flood drains from disk and the chain is complete", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-150", Title: "Egress attribution names the right sandbox and the per-sandbox cap bounds its share", Requires: []Capability{CapSecrets, CapEnterprise, CapIsolate}, Implemented: true},

	// H. Cluster mTLS and authz (F12, F13).
	{ID: "UC-151", Title: "Every node presents DNS:node:<id>; ca.key exists only on the seed", Requires: []Capability{CapClusterMTLS, CapCluster}, Implemented: true},
	{ID: "UC-152", Title: "A plaintext call to the cluster-internal port is refused", Requires: []Capability{CapClusterMTLS, CapCluster}, Implemented: true},
	{ID: "UC-153", Title: "A self-signed cert carrying a valid node SAN is rejected by the peer listener", Requires: []Capability{CapClusterMTLS, CapCluster}, Implemented: true},
	// Re-scoped (§7 prerequisite box): the plan's positive half was false —
	// internalOp routes can never accept a PAT, and refusing it is correct.
	{ID: "UC-154", Title: "Operator-only routes accept the fleet PAT; internal mTLS routes refuse it", Requires: []Capability{CapSecrets}, Implemented: true},
	{ID: "UC-155", Title: "A removed peer's certificate is revoked", Requires: []Capability{CapClusterMTLS, CapCluster}, Implemented: true},

	// I. Enterprise profile (F14). UC-158 and UC-159 are folded into the
	// matrix test rather than standing alone: the off-node-exporter refusal is
	// one more forbidden row, and "the matrix must not leave the fleet
	// degraded" is a property of EVERY row, which asserting once at the end
	// would not attribute to the row that broke it.
	{ID: "UC-156", Title: "Enterprise boot-gate matrix: each forbidden combination refuses with its documented message", Requires: []Capability{CapEnterprise}, Implemented: true},
	{ID: "UC-157", Title: "A CA signing key in the daemon TLS directory refuses an enterprise boot", Requires: []Capability{CapEnterprise, CapCluster}, Implemented: true},
	{ID: "UC-158", Title: "An on-node-only audit exporter refuses an enterprise boot", Requires: []Capability{CapEnterprise}, Implemented: true},
	{ID: "UC-159", Title: "After every boot-gate row the node rejoins cleanly; the matrix leaves no degraded fleet", Requires: []Capability{CapEnterprise}, Implemented: true},

	// J. Storage retirement and fleet-scale reads (F15, F18, F19).
	{ID: "UC-160", Title: "Draining a worker raises a storage-retirement obligation; attesting it records the discharge", Requires: []Capability{CapSecrets, CapCluster}, Implemented: true},
	{ID: "UC-161", Title: "Fleet-scale reads stay paged: limit is honoured and the cursor advances", Requires: []Capability{CapCluster}, Implemented: true},
	// Scope corrected twice — see the T15 findings box in the plan. Neither a
	// live 11-node ingress tier nor a `terraform plan` is available, so this
	// asserts the drift that actually bites: the Terraform literal against
	// the daemon constant.
	{ID: "UC-162", Title: "The Terraform ingress gate matches MaxReplicatedIngressRouteNodes and keeps its escape hatch", Requires: []Capability{CapEnterprise}, Implemented: true},

	// K. Isolate jail under enterprise (F16, F17).
	{ID: "UC-163", Title: "Enterprise + isolate: workerd is jailed (non-root, chroot, seccomp, pid cap) while serving", Requires: []Capability{CapEnterprise, CapIsolate, CapIsolateJail}, Implemented: true},
	{ID: "UC-164", Title: "Per-sandbox egress attribution holds under the jail, and the audit names the right sandbox", Requires: []Capability{CapEnterprise, CapIsolate, CapIsolateJail}, Implemented: true},

	// L. Non-regression on the boot path.
	{ID: "UC-165", Title: "Default create latency unmoved: main-built vs branch-built, p50 +10% / p99 +20%", Requires: []Capability{CapSecrets, CapBenchmark}, Implemented: true},
	{ID: "UC-166", Title: "HA create latency reported separately, first call visible, with a KMS row", Requires: []Capability{CapSecrets, CapCluster, CapBenchmark}, Implemented: true},

	// M. Surfaces the first F-table missed (eng review 2026-09-19).
	{ID: "UC-167", Title: "Reconcile reclaims a leaked workerd group (same daemon lifetime)", Requires: []Capability{CapIsolate}, Implemented: true},
	{ID: "UC-168", Title: "js-bundle list aggregates across nodes and declares an unreachable peer", Requires: []Capability{CapIsolate, CapCluster}, Implemented: true},
	{ID: "UC-169", Title: "Plaintext leak sweep: the canary appears nowhere on any node, in any encoding", Requires: []Capability{CapSecrets}, Implemented: true},

	// N. Control-plane resilience (TODOS.md "Losing the seed").
	{ID: "UC-170", Title: "Stopping the seed: the survivors keep a leader, and the restarted seed rejoins Raft with no configured peers", Requires: []Capability{CapCluster}, Implemented: true},

	// O. Ingress proxy routing (plans/ingress-proxy-routing.md T10). The
	// churn gate is the live form of scripts/dev/caddy-reload-repro.py:
	// 0 failed connections while sandboxes churn.
	{ID: "UC-171", Title: "Churn gate: fresh HTTP and raw-TCP connections to a stable sandbox never fail while other sandboxes are created, exposed and destroyed", Requires: []Capability{CapIngressProxyRouting, CapCluster, CapDomain}, Implemented: true},
	{ID: "UC-172", Title: "Established raw-TCP and HTTP keep-alive sessions survive a sandboxd restart on the owner and the ingress", Requires: []Capability{CapIngressProxyRouting, CapCluster, CapDomain}, Implemented: true},
	{ID: "UC-173", Title: "A live public sandbox has no per-sandbox Caddy route on any node: routing is static routes plus the responder", Requires: []Capability{CapIngressProxyRouting, CapCluster, CapDomain}, Implemented: true},
	{ID: "UC-174", Title: "Option-shaped mount sources (leading '-') are refused at create; no sandbox is made", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-175", Title: "WASM create validates mounts: option-shaped sources are refused", Requires: []Capability{CapWasm}, Implemented: true},

	// The aerolvm agent CLI and MCP server (plans/mcp-server-and-agent-cli.md §8).
	{ID: "UC-176", Title: "aerolvm CLI: create, exec, cp, expose and destroy; on a cluster a non-owner node resolves the name", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-177", Title: "aerolvm mcp (stdio): the same flow through an MCP client; a pinned server creates lazily with the idle lifecycle", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-178", Title: "Remote /mcp: a pinned call creates through the API domain, then a node that doesn't own the sandbox serves it", Requires: []Capability{CapRemoteMCP, CapCluster, CapDomain}, Implemented: true},

	// Egress domain filtering (plans/egress-domain-filtering.md P1-10, P1-20).
	{ID: "UC-179", Title: "Allow-out CIDR: the listed range is reachable, everything else is dropped", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-180", Title: "Hostname allowlist: an allowed name is reachable over HTTPS; another name gets NXDOMAIN and a fast refusal; GET shows egress_status active", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-181", Title: "Explainable denials: a denied HTTP host gets a 403 naming host and rule, and the denial is in the sandbox's audit log", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-182", Title: "host:port and *. entries: the listed port opens, the web ports of a port-only entry stay shut, subdomains match a wildcard", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-183", Title: "Every container sandbox runs without CAP_NET_RAW, so it can't spoof a neighbour's source address", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-184", Title: "A block-all sandbox can't open connections to host services on its bridge gateway", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-185", Title: "Latency gate: gateway-mode creates report svc_egress_* stages and stay inside the join and attach budgets", Requires: []Capability{CapEgressFQDN, CapBenchmark}, Implemented: true},
	{ID: "UC-186", Title: "Private cloud upstream proxy: an allowed outside name gets a synthetic answer and is fetched through the operator's proxy", Requires: []Capability{CapPrivateCloud}, Implemented: true},
	{ID: "UC-187", Title: "Private cloud internal zone: an internal name reaches its internal port; a name outside the zone resolving into it is refused", Requires: []Capability{CapPrivateCloud}, Implemented: true},
	{ID: "UC-188", Title: "Private cloud deny floor: an operator deny CIDR is dropped for a sandbox with no policy", Requires: []Capability{CapPrivateCloud}, Implemented: true},
	{ID: "UC-189", Title: "Private cloud control-port guard: a sandbox can't reach the node's API port, while ingress 443 stays reachable", Requires: []Capability{CapPrivateCloud}, Implemented: true},
	{ID: "UC-190", Title: "Live egress policy update: a running sandbox's newly allowed name opens and a dropped one is refused, without a restart", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-191", Title: "Named egress profile: its hosts are reachable, a change converges in egress_profiles_applied, and deleting it while referenced is 409", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-192", Title: "Learn then lock (EF-48): a learn-mode pip install records pypi's hosts, and the suggested list alone runs the same install", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-193", Title: "Built-in profile builtin:pypi alone runs pip install (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-194", Title: "Built-in profile builtin:npm alone runs npm install (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-195", Title: "Built-in profile builtin:github alone runs git clone over HTTPS (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-196", Title: "Built-in profile builtin:huggingface alone downloads a model file (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-197", Title: "Built-in profile builtin:golang-proxy alone runs go mod download (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-198", Title: "Built-in profile builtin:crates alone runs cargo fetch (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-199", Title: "Built-in profile builtin:apt-ubuntu alone runs apt-get update and a package download (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-200", Title: "Built-in profile builtin:docker-hub alone runs crane pull (EF-49)", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-201", Title: "Inspect rule on 443 (EF-52, EF-53): the ruled GET passes through TLS inspection trusting the node CA via SSL_CERT_FILE; a POST or an unruled path gets the gateway's 403", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-202", Title: "Credential injection (EF-54): the sandbox's env holds only aerolvm-placeholder:TEST_TOKEN, and postman-echo receives the real token the gateway put in the Authorization header", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-203", Title: "Per-binary rules (EF-55): binaries-only rules on 443 let /usr/local/bin/pip install requests from pypi.org and files.pythonhosted.org without inspection, while busybox wget to pypi.org is refused", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-204", Title: "Firecracker hostname allowlist (Phase 4): a guest reaches the egress gateway over its TAP, fetches the listed name, is refused another fast, and a live block-all shuts it", Requires: []Capability{CapFirecracker, CapEgressFQDN}, Implemented: true},
	// Egress lifecycle (PR #622 reviews 3-6): enforcement across stop and
	// start, live mode changes, destroy, a gateway restart or outage and a
	// sandboxd restart, checked in the sandbox and, over SSH, on its node.
	{ID: "UC-205", Title: "A hostname allowlist is enforced again after a stop and start, and egress_status is active", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-206", Title: "A CIDR allowlist across stop and start: the stop removes the sandbox's rules from the address it leaves, the start enforces the list at its new address and leaves nothing at the old one", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-207", Title: "A policy changed while the sandbox is stopped is what its start enforces; the replaced list's rules are gone", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-208", Title: "Live mode transitions CIDR -> hostname -> CIDR: each step enforces its list and removes the previous step's", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-209", Title: "Block-all shuts a hostname sandbox completely, DNS included; lifting it restores the list", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-210", Title: "A destroy leaves nothing on the node: no CIDR or hold rules at a CIDR sandbox's address, and a hostname sandbox out of the gateway's sets", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-211", Title: "Restarting the node's egress gateway rebuilds its sets: the sandbox reaches its listed name again and is still refused another", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-212", Title: "Restarting sandboxd on the sandbox's node leaves its filtering in place, and the restarted daemon applies a policy change", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-213", Title: "With the node's egress gateway down a hostname sandbox is shut, not open, and a policy change can't report active; once it's back the newest policy is enforced", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-214", Title: "The policy check endpoint answers allowed, matched rule and default verdict for hosts, ports, wildcards, CIDRs, deny lists and block-all", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-215", Title: "Two sandboxes on one node with different allowlists share its gateway and are filtered apart", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-216", Title: "Sandboxes on two different workers are each filtered by their node's gateway, and a policy change through the API reaches whichever node owns the sandbox", Requires: []Capability{CapEgressFQDN, CapCluster}, Implemented: true},

	// The aerolvm CLI as a person uses it: a real terminal, a saved login, and
	// every remaining verb (PRs #633/#634).
	{ID: "UC-217", Title: "aerolvm shell in a real terminal: the remote gets a TERM it knows and the local size, a window resize reaches it, and its exit code passes through", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-218", Title: "aerolvm shell: Ctrl-] detaches and the shell keeps running; reopening lands in the same shell with its output replayed; after exit the next one is new", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-219", Title: "aerolvm shell: the client dying mid-shell leaves the shell running, and the next aerolvm shell is back in it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-220", Title: "aerolvm shell --new starts a separate shell that --session reopens; the default shell can't see into it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-221", Title: "aerolvm shell with no sandbox named offers a list and opens the one picked; without a terminal it refuses and opens no session", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-222", Title: "aerolvm shell and an SSH login to the sandbox land in the same default shell", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-223", Title: "aerolvm exec -it works like docker exec -it: TERM and size reach the command, a resize follows, Ctrl-C goes to it; -it after -- is the command's", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-224", Title: "aerolvm login --token-stdin verifies the token and saves it 0600; every command then runs with no SB_* variables; a wrong token is never saved", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-225", Title: "Interactive aerolvm login in a real terminal never shows the token; logout forgets it and a second logout is a no-op", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-226", Title: "The saved login's token is never sent to another server; aerolvm health rejects a wrong token though /health needs none; version and the help overview", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-227", Title: "aerolvm stop keeps files and start resumes; a command on a stopped sandbox starts it; get and list --tag / --limit follow", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-228", Title: "aerolvm snapshot, then create --image with the snapshot's name starts a sandbox with the files", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-229", Title: "aerolvm exec --background, logs and logs --follow to the exit code, ls --json, and expose of a background server", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-230", Title: "After aerolvm login, mcp config carries no credentials and the stdio MCP server runs on the login alone", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-231", Title: "aerolvm shell and exec -it get a real terminal (devpts, local size, resize, exit code) on every runtime the scenario runs: docker, gVisor, Firecracker", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-232", Title: "aerolvm shell says why it can't: the sandbox was stopped under it, the image has no shell (exec too, as a non-retryable invalid_argument), or the saved token was revoked", Requires: []Capability{CapDocker}, Implemented: true},

	// Facade-convergence coverage (UC-233..UC-262): the new v1 snapshot
	// catalogue surface, create idempotency across facades, the cross-facade
	// shared snapshot data model, snapshot home-node routing (B6), the Runloop
	// durable exec ledger (D14), and first live coverage of the Daytona / E2B /
	// Runloop facades.
	{ID: "UC-233", Title: "v1 register a snapshot then read it back by name (GET /v1/snapshots/{name})", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-234", Title: "v1 list snapshots returns the registered snapshot (GET /v1/snapshots)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-235", Title: "v1 snapshot list paginates by name with limit + starting_after", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-236", Title: "v1 delete a snapshot then a get by name is 404", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-237", Title: "v1 delete a missing snapshot is a not-found error", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-238", Title: "v1 snapshot a running sandbox then read it in get + list", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-239", Title: "v1 create with Idempotency-Key replays the same sandbox on retry", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-240", Title: "v1 create without an Idempotency-Key makes two distinct sandboxes", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-241", Title: "Daytona create with Idempotency-Key replays the same sandbox on retry", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-242", Title: "v1 cluster create with Idempotency-Key places the sandbox exactly once", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-243", Title: "A v1-registered snapshot is visible through the Daytona snapshot list (shared catalogue)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-244", Title: "A v1-registered snapshot is visible through the E2B snapshot list (shared catalogue)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-245", Title: "Daytona snapshot list paginates (page + limit) over the owner's snapshots", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-246", Title: "E2B snapshot list returns the snapshot catalogue", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-247", Title: "v1 snapshot get-by-name is routed to the node holding the image from a non-owner node (B6)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-248", Title: "v1 snapshot delete is routed to the holder from a non-owner node and removes it cluster-wide (B6)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-249", Title: "Daytona snapshot get-by-id is routed to the holder from a non-owner node (B6)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-250", Title: "E2B template(snapshot) delete-by-id is routed to the holder from a non-owner node (B6)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-251", Title: "A snapshot committed on one node is routable for get from every other node (B6 fan-in)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-252", Title: "Daytona create a sandbox runs end to end (first live Daytona create coverage)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-253", Title: "E2B create a sandbox runs end to end (first live E2B create coverage)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-254", Title: "Daytona create in a cluster is placed on a real runtime node and is reachable", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-255", Title: "A get for a missing sandbox is a 404 on v1 and on the Daytona facade (one error table)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-256", Title: "Runloop exec with a repeated command_id replays the same execution (durable exec ledger, D14)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-257", Title: "Runloop create a devbox and exec returns command output", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-258", Title: "An exec on a stopped sandbox is refused (S12 running-state gate)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-259", Title: "A toolbox exec is routed to the owner node and runs in a cluster", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},
	{ID: "UC-260", Title: "A v1-registered snapshot creates a working sandbox (catalogue round-trip with exec)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-261", Title: "Snapshot home-node routing works across heterogeneous runtime nodes (B6 on hetero)", Requires: []Capability{CapDocker, CapCluster, CapFirecracker}, Implemented: true},
	{ID: "UC-262", Title: "Create-from-snapshot works across nodes: snapshot on one node, new sandbox placed and running (B6 + distribution)", Requires: []Capability{CapDocker, CapCluster}, Implemented: true},

	// Streams across a Caddy reload (#712): a route change on the node serving
	// the API reloads Caddy, which used to close every proxied WebSocket with
	// close code 1001. Domain mode only: without a domain the SDK talks to
	// sandboxd directly and no Caddy sits on the stream's path.
	{ID: "UC-266", Title: "An exec stream opened before another sandbox's route changes still carries stdin/stdout and its exit code afterwards (Caddy reload, stream_close_delay)", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-267", Title: "An aerolvm shell attached before another sandbox's route changes still answers afterwards (Caddy reload, stream_close_delay)", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},

	// Identity and access (plans/identity-and-access.md §8, task T12). The
	// titles carry the plan's "pass when". UC-272b is the D21 token spray,
	// which the plan lists with the chaos cases but gives no row of its own.
	{ID: "UC-268", Title: "A runner token for team payments creates, execs and deletes; the sandbox is owned by team:payments and three api records name the token", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-269", Title: "The payments token reading a team-checkout sandbox gets 404, not 403", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-270", Title: "A viewer token's exec is a 403 naming sandbox.exec, and a denied api record names the token", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-271", Title: "A token revoked through node A is refused on another node within 15 s", Requires: []Capability{CapIdentity, CapCluster}, Implemented: true},
	{ID: "UC-272", Title: "An expired token is a 401 expired; a token with a bad checksum is a 401 malformed, refused without a lookup", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-272b", Title: "Token spray (D21): malformed and unknown avm_ tokens at volume on a worker are refused there with 401, never 5xx, with no lookup on any other node and no mirror resnapshot", Requires: []Capability{CapIdentity, CapCluster, CapTokenMirror}, Implemented: true},
	{ID: "UC-273", Title: "An exec through edge E for a sandbox owned by O: O's api record names the token with via=E; E writes none", Requires: []Capability{CapDocker, CapIdentity, CapCluster}, Implemented: true},
	{ID: "UC-274", Title: "An include_env list by a team token: every owner's secret_open names the token, all with one correlation id", Requires: []Capability{CapDocker, CapIdentity, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-275", Title: "A test-issuer JWT in group payments-eng is runner on payments in whoami; a wrong audience is a 401; an unknown kid triggers exactly one key fetch", Requires: []Capability{CapIdentityOIDC}, Implemented: true},
	{ID: "UC-276", Title: "A sub added to deny_subjects is refused on every node after a SIGHUP, or within one poll without one", Requires: []Capability{CapIdentityOIDC}, Implemented: true},
	{ID: "UC-277", Title: "PAT rotation with SB_PAT_TOKEN_PREVIOUS: old and new both work on every node, peers keep calling, and operator volumes still mount", Requires: []Capability{CapPATRotation, CapCluster}, Implemented: true},
	{ID: "UC-278", Title: "auditor reads audit and lists sandboxes but exec, env and create are 403; viewer on * scrapes /v1/metrics, viewer on a team gets 403; /debug/vars is 403 for all three", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-279", Title: "aerolvm audit search over the S3 export finds a runner token's actions and verifies the chain; aerolvm access review lists the token's last action, flags an expired token and lists every admin", Requires: []Capability{CapDocker, CapIdentity, CapAuditExportS3}, Implemented: true},
	{ID: "UC-280", Title: "The E2B, Daytona and Runloop facades with a team token make sandboxes owned by the team, and their records name the token", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-281", Title: "Rolling upgrade with mixed fv: no caller or request field and no api, auth_denied or identity_config record until every member is upgraded; no verify failure; writes start after the last", Requires: []Capability{CapIdentity, CapCluster, CapRollingUpgrade}, Implemented: true},
	{ID: "UC-282", Title: "aerolvm login --sso --device against the test issuer: the saved login works, and refreshes after the ID token expires", Requires: []Capability{CapIdentityOIDC}, Implemented: true},
	{ID: "UC-283", Title: "Enterprise mode refuses to boot with identity off, and with SB_PAT_SCOPE=any, each with a clear error; with identity on, host scope and no identity file it boots and avm_ tokens work", Requires: []Capability{CapEnterprise, CapIdentity, CapPATScopeHost}, Implemented: true},
	{ID: "UC-284", Title: "A projected Kubernetes service-account token from the test k8s issuer is runner on the bound team, with no call to any Kubernetes API", Requires: []Capability{CapIdentityOIDC}, Implemented: true},
	{ID: "UC-285", Title: "SB_PAT_SCOPE=host: the PAT is a 401 through Caddy and from a remote peer on 21212, works from loopback across nodes; SSO and avm_ tokens work everywhere; a viewer on * scrapes 21212", Requires: []Capability{CapIdentity, CapPATScopeHost, CapDomain}, Implemented: true},
	{ID: "UC-286", Title: "Remote MCP OAuth: the 401 names resource_metadata, a client discovers the issuer, gets a /mcp-audience token and lists tools as runner; wrong-audience and opaque tokens are refused; the MCP token is refused on /v1", Requires: []Capability{CapIdentityOIDC, CapRemoteMCP, CapDomain}, Implemented: true},
	{ID: "UC-287", Title: "An SSH session writes one api record with ref ssh and caller kind sandbox_key; the sandbox's create record names its creator", Requires: []Capability{CapDocker, CapIdentity, CapDomain}, Implemented: true},
	{ID: "UC-288", Title: "A bad token from a remote host through Caddy with PROXY protocol on: the auth_denied record and origin=public carry the remote IP, not 127.0.0.1; a preview site still serves", Requires: []Capability{CapDocker, CapIdentity, CapL4ProxyProtocol, CapDomain}, Implemented: true},
	{ID: "UC-289", Title: "Flood control coalesce: a lone team's identical execs merge uncapped; once a second team shares the node the mode is both, the flood is capped with a rate_limited record, and the second team's records are never lost", Requires: []Capability{CapDocker, CapIdentity}, Implemented: true},
	{ID: "UC-290", Title: "The dashboard over HTTPS with the test issuer: discovery names /ui and the issuer, a dashboard ID token's whoami shows the bound role, and /ui carries its CSP", Requires: []Capability{CapIdentityOIDC, CapDomain}, Implemented: true},
	{ID: "UC-291", Title: "Chaos: a worker partitioned from the server tier for 90 s refuses avm_ with 503 stale after 60 s while metrics.read, OIDC and the PAT keep working; after heal the mirror resyncs within one poll", Requires: []Capability{CapIdentity, CapIdentityOIDC, CapCluster, CapTokenMirror}, Implemented: true},
	{ID: "UC-292", Title: "Chaos: the Raft leader killed during 50 token creates: no two live tokens share a name, every 201 names a token that exists and works, no 503 ever returned a secret", Requires: []Capability{CapIdentity, CapCluster}, Implemented: true},
	{ID: "UC-293", Title: "Chaos: the test issuer's key rotated under load: at most one key refetch per minute per node, no 5xx, new-key tokens accepted within one refetch", Requires: []Capability{CapIdentityOIDC, CapCluster}, Implemented: true},
	{ID: "UC-294", Title: "Two teams register the same WASM bytes with no id: each gets its own row, neither sees or deletes the other's, no conflict; a boot by id resolves the caller's row", Requires: []Capability{CapWasm, CapIdentity}, Implemented: true},
	{ID: "UC-295", Title: "A team token cannot register a WASM module from a raw host path (absolute or file://): refused with the same not-found whether the path exists or not (no host-file oracle); the reserved keyword still resolves (#537)", Requires: []Capability{CapWasm, CapIdentity}, Implemented: true},
	{ID: "UC-296", Title: "A team token's WASM module delete never removes a shared standard module: after a runner registers and deletes the reserved keyword row, the operator can still register it (the staged file survived) (#537)", Requires: []Capability{CapWasm, CapIdentity}, Implemented: true},

	// Customer key custody (plans/customer-key-custody.md Phase 6).
	{ID: "UC-297", Title: "Key custody: a running local cluster switches to Vault the two-step way (settings everywhere, then the sealing provider); a sandbox sealed before the switch fails over and opens before and after the sweep converts it, and the stale-rows gauge reaches 0 on every node", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-298", Title: "Key custody: the server key is wrapped on every node (migration): `sandboxd key status --check` passes, no plaintext key in the key file or env files, the custody gauge says wrapped, the canary is ok, and an HA sandbox fails over and opens", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-299", Title: "Key custody: a Vault 403 alone never revokes: with the decrypt grant removed for several re-checks every node counts denied, none stops, and restoring the grant changes nothing else", Requires: []Capability{CapKeyCustodyVault, CapCluster}, Implemented: true},
	{ID: "UC-300", Title: "Key custody: deleting the Transit key stops every node within the re-check bound (key_revoked gauge, health, 503 key_revoked on a create, key_revoked audit record); restoring it from a backup brings every node back without a restart (key_recovered)", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-301", Title: "Key custody: with wrapped custody and the key store unreachable, a restarted node refuses to start; it starts on its own once the key store is back", Requires: []Capability{CapKeyCustodyVault, CapCluster}, Implemented: true},
	{ID: "UC-302", Title: "Key custody: a node set to wrapped custody without the wrapped server-key file refuses to start (a joiner never mints its own key)", Requires: []Capability{CapKeyCustodyVault, CapCluster}, Implemented: true},
	{ID: "UC-303", Title: "Key custody: after a Transit rotation the sweep moves every row and the server-key file to the new version (stale 0 on every node); with the old version retired a sandbox sealed before the rotation fails over and opens; `sandboxd key rewrap` follows a second rotation", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-304", Title: "Key custody: server-key rotation (stage, promote, retire) across the cluster with a failover between every step; afterwards no row is on the old key and sandboxes still open", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-305", Title: "Key custody: a node restarted while it owns many secret-bearing sandboxes opens all of them through the key store without a throttled or failed open", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-306", Title: "Key custody: a backup of a wrapped node holds the wrapped file and no plaintext key line or key file; the restored wrapped file verifies through the key store", Requires: []Capability{CapKeyCustodyVault, CapCluster}, Implemented: true},
	{ID: "UC-307", Title: "Key custody, PKCS#11: switch to SoftHSM2 the two-step way and wrap the server key; the canary is ok, the vendor library is mapped only in the helper process, and an HA sandbox fails over and opens", Requires: []Capability{CapKeyCustodyPKCS11, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-308", Title: "Key custody, PKCS#11: the four-step label rotation (decrypt label everywhere, switch the key label, sweep to 0, retire the old label) with a failover between every step", Requires: []Capability{CapKeyCustodyPKCS11, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-309", Title: "Key custody, PKCS#11: destroying the key on one node's token stops that node (key_revoked) and only that node; re-importing the same key brings it back", Requires: []Capability{CapKeyCustodyPKCS11, CapCluster}, Implemented: true},
	{ID: "UC-310", Title: "Key custody, AWS KMS: a cluster built with key_custody = wrapped never writes a plaintext server key (key file, env files, the seed's cred bundle, the S3 bundle object), and an HA sandbox fails over and opens", Requires: []Capability{CapKeyCustodyKMSWrapped, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-311", Title: "Key custody, AWS KMS: the customer disables the key; every node stops within the bound (key_revoked gauge, health, key_revoked audit record, an exec stream open across it closes, 503 key_revoked on a create); enabling it brings every node back (key_recovered) and a sandbox sealed before fails over and opens", Requires: []Capability{CapKeyCustodyKMSWrapped, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-312", Title: "Key custody, AWS KMS: the two-step switch from local (eng D22) with a failover in the middle of step 2: a sandbox sealed by a switched node fails over to a node that still seals locally and opens; after the switch nothing is stale and sandboxes from before and during it fail over and open", Requires: []Capability{CapKeyCustodyKMSSwitch, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-313", Title: "Key custody: env, registry and mount secrets all come back after a failover: the new owner pulls a private image with the opened registry credentials and remounts an SSHFS share with the opened key", Requires: []Capability{CapKeyCustodyVault, CapCluster, CapSecrets}, Implemented: true},
	{ID: "UC-314", Title: "Key custody: a backup of a wrapped node restored onto the wiped node boots through the key store and rejoins; the restored node's next backup holds no plaintext key", Requires: []Capability{CapKeyCustodyVault, CapCluster}, Implemented: true},
	{ID: "UC-315", Title: "Key custody, AWS KMS: a single node installed with install.sh --key-custody wrapped holds no plaintext server key, and after a restart reopens its sealed values through the key store", Requires: []Capability{CapKeyCustodySingleWrapped, CapSecrets}, Implemented: true},
	{ID: "UC-316", Title: "Key custody, AWS KMS: restore onto a fresh machine: the node's root disk is replaced from its launch image (a fresh install with a key of its own), a backup taken before is restored, and the node boots through the key store with the backup's key and opens values sealed before the swap", Requires: []Capability{CapKeyCustodySingleWrapped, CapSecrets}, Implemented: true},
	// Bank-readiness security boundary (bank_security_test.go): each case
	// runs on every shell runtime the scenario has (runc, gVisor, Firecracker).
	{ID: "UC-317", Title: "Security: cloud instance metadata (169.254.169.254, ECS/EKS credential endpoints) is unreachable from every sandbox, even when its own allowlist names it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-318", Title: "Security: one sandbox cannot connect to another sandbox's listener on the same node (no lateral movement on open egress)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-319", Title: "Security: a sandbox is default-denied from its own node: every TCP port the node listens on, and DNS over UDP, is unreachable on the gateway and private addresses except the node guard's documented allowlist (ingress 80/443, the egress gateway's DNS/proxy for gateway-mode sandboxes)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-320", Title: "Security: a fork bomb stops at the sandbox's process limit; the sandbox, a neighbour and the node stay responsive", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-321", Title: "Security: a memory bomb is killed inside the sandbox at its requested limit; the sandbox and a neighbour stay responsive", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-322", Title: "Security: a disk fill stops at the sandbox's disk size; the node keeps its free space", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-323", Title: "Security: a CPU hog is held to its CPU limit; a neighbour's exec latency stays within bounds", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-324", Title: "Security: container privilege boundary: no dangerous capability, seccomp on, no mounts, sysctls, sysrq, /sys writes, kernel memory, kernel log, modules or host devices", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-325", Title: "Security: kernel boundary per runtime: gVisor and Firecracker sandboxes run on a kernel other than the node's (runc shares it; reported)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-326", Title: "Security: filesystem isolation: no node config, state, engine socket or another sandbox's files are visible in a sandbox", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-327", Title: "Security: process isolation: a sandbox sees neither the node's daemons nor another sandbox's processes", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-328", Title: "Security: public attack surface: a full TCP scan of every node finds only web, the SSH gateway, the L4 pool and admin-scoped ports; the security group opens no admin port to the internet", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-329", Title: "Security: TLS posture: TLS 1.0/1.1 and non-forward-secret or CBC suites refused, TLS 1.3 offered, plain HTTP redirected", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-330", Title: "Security: unauthenticated surface: every /v1 route, the facades and debug paths refuse without (or with a wrong) token, with no 5xx and no stack trace or source path in any body", Implemented: true},
	{ID: "UC-331", Title: "Security: a sandbox's secret appears in no journal, process command line or /var/log on any node", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-332", Title: "Security: a block-all sandbox has no way out: TCP, UDP DNS to public resolvers, ICMP, HTTP by name and DNS through its own resolver all fail", Requires: []Capability{CapDocker}, Implemented: true},
	// Bank-readiness scale and stability (bank_scale_test.go): sizes come
	// from AEROL_BANK_* so they run small everywhere and large on the
	// flagship; numbers land in <reports>/<scenario>-bank.json.
	{ID: "UC-333", Title: "Scale: a burst of concurrent creates per runtime: each starts or is refused for capacity, none fails otherwise, all are destroyed", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-334", Title: "Scale: API read throughput: concurrent clients list sandboxes and read health with no 5xx and no transport error", Implemented: true},
	{ID: "UC-335", Title: "Scale: exec latency (sequential) and concurrent execs into one sandbox per runtime all succeed", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-336", Title: "Stability: churn soak (create, exec, destroy on every runtime) under 0.5% failures; daemon memory and descriptors level off; no leaked veth, TAP, firewall rule or sandbox", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-337", Title: "Stability: the daemon on a worker restarted under load serves again within two minutes; nothing leaks", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-338", Title: "Scale: density per runtime: small sandboxes created 8 at a time until a clean capacity refusal or the cap; every created sandbox runs and the API still answers", Requires: []Capability{CapBenchmark, CapDocker}, Implemented: true},
	// Bank-readiness security, continued (bank_security_test.go).
	{ID: "UC-339", Title: "Security: no sandbox reaches another sandbox's toolbox agent (port 2280) on any pair of runtimes; a Firecracker guest's agent, cold-booted or cloned from a template, refuses exec, files and sessions without its sandbox's token even from the node", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-340", Title: "Compatibility: IPv6 off inside sandboxes breaks no listener: on every runtime an AF_INET6 socket binds [::], and a listener on [::] accepts an IPv4 connection", Requires: []Capability{CapDocker}, Implemented: true},
	// Early gateway attach (perf/egress-attach-early): the attach overlaps the
	// runtime create, and must never open a sandbox or leave state behind.
	{ID: "UC-341", Title: "Egress: a hostname-allowlisted sandbox has no unfiltered egress from its workload's first instruction (probes started at workload start never reach an outside address directly, during or after the create), and after the create only its allowlist is reachable", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-342", Title: "Egress: a hostname-filtered create that fails after the runtime built the sandbox leaves no gateway set element and no firewall rule per address on any node, and the next sandboxes get only their own policy", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-343", Title: "Egress: churn of hostname-rule sandboxes (create, fetch the allowed name, destroy; AEROL_EGRESS_CHURN times) leaves the gateway's sets and the host firewall's per-address rules flat on every node", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	// Bank-readiness stability, continued (bank_scale_test.go).
	{ID: "UC-344", Title: "Stability: an exec in flight when its sandbox's runtime process is killed (runc init, gVisor sentry, Firecracker VMM) fails within 45 s, with 409 where the runtime reports the exit (502 allowed for Firecracker, which has no exit event); a healthy exec silent for 75 s first completes", Requires: []Capability{CapDocker}, Implemented: true},
	// Bank-readiness security, continued (bank_security_test.go).
	{ID: "UC-345", Title: "Security: a process OOM-killed inside a block-all sandbox (256 MiB, the UC-321 doubling bomb) neither stops the sandbox nor opens its egress, on every shell runtime: it still runs and answers exec, TCP to 1.1.1.1:443 still fails, and every host rule for its address is still on the node", Requires: []Capability{CapDocker}, Implemented: true},
	// Restricted Docker creates start their own pause (fix/egress-docker-pause-on-demand).
	{ID: "UC-346", Title: "Egress (Docker engine): a create with network rules (block-all, CIDR allow, CIDR deny, hostname allowlist) runs in a pause container named for it with or without the pause pool, probes from its workload's first instruction never reach an outside address directly, and its destroy leaves no pause, firewall rule or gateway entry", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-347", Title: "Egress (Docker engine): a create without network rules keeps Docker's own path: no docker_pause stage, and no pause container without the pause pool", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-358", Title: "Egress: a sandboxd killed (SIGKILL) between a hostname-filtered create's block and its lift leaves the address blocked (in @blocked, never in @released) through the restart until the orphan's removal lets it go", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	{ID: "UC-359", Title: "Egress: destroying a hostname-filtered sandbox removes its address from both block sets (no release left behind), and a block-all sandbox that gets the address next is shut from its first instruction", Requires: []Capability{CapEgressFQDN}, Implemented: true},
	// Ingress high availability behind the load balancer (api_lb_test.go).
	{ID: "UC-356", Title: "Ingress HA: with sandboxd stopped on one ingress node behind the health-checked load balancer, the node leaves rotation within the health-check window, API calls through the domain on fresh connections then see no 502 and no failure, and the node returns to rotation once its daemon is back", Requires: []Capability{CapAPILoadBalancer, CapDomain, CapCluster}, Implemented: true},
	// Ingress proxy routing, continued (ingress_routing_test.go): the
	// exec-stream churn gate for the cluster-bank-flagship UC-230/UC-266
	// "unexpected EOF" dials.
	{ID: "UC-357", Title: "Churn gate for new connections: through every ingress node, fresh TLS to the API and to a sandbox, and new exec streams, never reset or EOF while sandboxes are created and destroyed across the cluster", Requires: []Capability{CapIngressProxyRouting, CapCluster, CapDomain}, Implemented: true},
	// Bank-readiness stability, continued (bank_scale_test.go): containerd
	// task output kept draining after create (the UC-171 flagship stall).
	{ID: "UC-360", Title: "Stability: a sandbox whose main process writes 3 MiB to stdout and 3 MiB to stderr after create keeps running and finishes, on every container runtime (output is drained past the pipe buffers and the task-log cap)", Requires: []Capability{CapDocker}, Implemented: true},
	// Overload is shed, never turned into an outage (overload_shed_test.go):
	// the bank-flagship ramp's 1024-client list collapse and watchdog restart.
	{ID: "UC-361", Title: "Overload: N concurrent clients (default 1024) listing sandboxes through the domain for 60 s get 200 or a refusal with Retry-After (503/429), never 502, another 5xx, a refused or reset connection or a request hung past 30 s; no sandboxd on any node restarts (InvocationID, NRestarts and the journal unchanged); and the list is back to its baseline latency within 60 s of the load stopping", Requires: []Capability{CapCluster, CapDomain}, Implemented: true},
	// Per-tenant fairness for the list gate (list_fairness_test.go): one
	// tenant's list storm must not degrade another tenant's lists.
	{ID: "UC-362", Title: "Fairness: two teams list sandboxes through every ingress node at once for 60 s, a noisy one with N clients (default 1024) and a quiet one with 4: the quiet team's lists succeed at least 99% of the time with a p99 within the stated bound (default 2 s), the noisy team is told 429 rate_limited with Retry-After and never sees a 502, another 5xx, a transport error or a request hung past 30 s, and no sandboxd restarts", Requires: []Capability{CapCluster, CapDomain, CapIdentity, CapDocker, CapAPIListFairness}, Implemented: true},
	// Bank-readiness security, continued (bank_security_test.go): the egress
	// deny floor fails closed and heals (disruptive; skipped in local mode).
	{ID: "UC-363", Title: "Security: the egress deny floor fails closed and heals: with a runtime's AEROLVM-FLOOR chain removed over SSH, the node puts it back (jumped first, dropping 169.254.169.254) within 45 s, aerolvm_egress_floor_ready reads 1 for that runtime and the journal names the repair; every create on that runtime meanwhile succeeds or gets 503 egress_floor_not_ready, and the metadata endpoints stay unreachable from the running sandbox and a new one on the node", Requires: []Capability{CapDocker}, Implemented: true},
	// A Docker snapshot keeps no secrets (secrets_env_test.go): the commit
	// used to copy the sandbox's toolbox token and env into the image config.
	{ID: "UC-364", Title: "Secrets: a Docker snapshot of a sandbox created with an env secret keeps neither the secret nor its toolbox token, in the image config dockerd reports or in any env list `docker save` holds (what a registry push sends), and a sandbox created from the snapshot runs on its own token and sees the variable empty", Requires: []Capability{CapDocker, CapDockerEngine}, Implemented: true},
	// An Idempotency-Key reused with a different request is refused
	// (bank_security_test.go): v1 and Daytona used to hand back the old
	// sandbox and drop the new request.
	{ID: "UC-365", Title: "Security: an Idempotency-Key reused with a different create request is refused, on v1 and Daytona: the same request replays the same sandbox, a changed env gets 422 idempotency_key_reused naming the key and carrying no sandbox data or secret, and the first sandbox is untouched", Requires: []Capability{CapDocker}, Implemented: true},
	// Keyed digests agree across nodes (keyed_digest_test.go): the Runloop
	// devbox id and the exec record's body digest are HMACs under the
	// server key, not plain SHA-256 a reader could test guesses against.
	{ID: "UC-366", Title: "Security: values derived from secret-bearing request bodies are keyed with the server key and agree across nodes: a Runloop create retried with the same x-request-id through a second node gets the same devbox, another env value under that x-request-id gets another devbox, and one exec body run on sandboxes of two different owners is recorded on both as the same hmac:<key id>:<64 hex> digest, never the body's plain SHA-256 or the secret", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	// Concurrent retries of one Idempotency-Key create (idempotency_concurrent_test.go):
	// each retry used to run a second create of the id on the owner, fail on
	// the container name, and release the first create's capacity reservation
	// and mounts on its way out.
	{ID: "UC-367", Title: "Idempotency: N concurrent v1 creates (default 8) with one Idempotency-Key and one body, sent at once through every ingress node, all answer 201 naming one sandbox; exactly one sandbox carries the request's tag; and the owner node's GET /v1/capacity holds exactly that sandbox's reservation (deleting it gives back one sandbox at its cpu and memory, not zero)", Requires: []Capability{CapDocker}, Implemented: true},
	// Firecracker snapshots across nodes (fc_snapshot_cross_node_test.go):
	// CreateSnapshot answered 501 for Firecracker until PR #911.
	{ID: "UC-368", Title: "Firecracker snapshot on another node: a snapshot of a running Firecracker sandbox is refused with 409; once stopped, its snapshot is pushed to the cluster registry, outlives the source, and boots, in each direction across two Firecracker nodes, as a Firecracker sandbox and as a container on the node that did not take it, with the same data, hard link, symlink and nested file, and without the source's toolbox token file", Requires: []Capability{CapCluster, CapFirecracker}, Implemented: true},
	// Agent-sandbox parity (parity_test.go; plans/agent-sandbox-feature-parity.md).
	{ID: "UC-369", Title: "Daytona SDK file calls that used to 404 work live: createFolder with a mode, replaceInFiles as plain text with a per-file result, setFilePermissions, and deleteFile (a folder only with recursive=true); language servers answer a clear 501", Implemented: true},
	{ID: "UC-370", Title: "exec returns when the command ends: a background job keeps running and does not hold up the reply; a timeout stops the whole process group and reports timed_out; Daytona executeCommand behaves the same", Implemented: true},
	{ID: "UC-371", Title: "exec on gVisor returns when the command ends, keeps background jobs running and stops the whole group on a timeout", Requires: []Capability{CapGvisor}, Implemented: true},
	{ID: "UC-372", Title: "sandboxd counts toolbox calls by API, feature and result: a Daytona language-server call shows as daytona/lsp/501 and a v1 exec as v1/exec/2xx in aerolvm_toolbox_calls_total", Implemented: true},
	{ID: "UC-380", Title: "exec output caps: each stream keeps its first N bytes and reports stdout_truncated / stderr_truncated, the command still exits 0 without being held up by the output it drops, and the agent lists exec.max_output_bytes on /version", Implemented: true},
	{ID: "UC-381", Title: "exec output caps are clamped on the way: a cap above the agent's 64 MiB ceiling (or the operator's maximum) is lowered, a caller's smaller cap is kept", Implemented: true},
	{ID: "UC-382", Title: "exec with argv: arguments with spaces, quotes, $, ; and backticks reach the program unparsed on exec and the exec stream, and argv finds a program the login profile puts on PATH, as a command does", Implemented: true},
	{ID: "UC-383", Title: "exec with argv naming a missing program answers like a shell: exit 127 and a not found line on stderr, on exec and the exec stream", Implemented: true},
	{ID: "UC-384", Title: "exec reports the signal that ended the command: SIGSEGV for a crashed argv program, SIGKILL with timed_out for a timeout (exit_code -1), and no signal with exit 137 when a shell outlives its killed child", Implemented: true},
	{ID: "UC-385", Title: "exec on gVisor reports the signal that ended the command, as UC-384", Requires: []Capability{CapGvisor}, Implemented: true},
	// Daytona SDK terminals (parity_pty_test.go; plan E8), driven by the
	// Daytona Go SDK through the live /daytona facade.
	{ID: "UC-386", Title: "Daytona SDK terminals: the Daytona Go SDK creates a terminal with a size and env, connects over WebSocket through the /daytona facade, runs a command and reads its output (TERM defaults to xterm-256color), and get and list describe it", Implemented: true},
	{ID: "UC-387", Title: "Daytona SDK terminals: resize changes the real terminal size (stty), and kill ends the shell and a background job it started, closes the connected client with the end, and makes the terminal not found", Implemented: true},
	{ID: "UC-388", Title: "Daytona SDK terminals: a sandbox holds 32 terminals; the 33rd create gets HTTP 429 naming the limit, and killing one makes room for it", Implemented: true},
	{ID: "UC-389", Title: "Daytona SDK terminals: a terminal keeps running when its client disconnects; output written while away is replayed on reconnect, and the reconnected client drives the same shell (same pid and shell variables)", Implemented: true},
	// File watching (parity_watch_test.go; plan F5, B3, CEO review R8).
	{ID: "UC-390", Title: "File watch on gVisor: the Go SDK's WatchFiles sees create, write, chmod, rename (old name, then a create for the new one) and remove for changes made by exec, and Stop ends the watch cleanly", Requires: []Capability{CapGvisor}, Implemented: true},
	{ID: "UC-391", Title: "Recursive file watch on gVisor sees a file in a subfolder that existed before, and a file in a nested folder made in the same command as the file; removing the watched folder ends the watch with the agent's reason", Requires: []Capability{CapGvisor}, Implemented: true},
	{ID: "UC-392", Title: "File watch on Firecracker (the guest's own kernel) sees create, write, chmod, rename and remove, and Stop ends the watch cleanly", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-393", Title: "File watch on a Docker sandbox answers a clear 501 naming gVisor and Firecracker (the node's inotify budget is shared), as an API error and not as an agent that is too old", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-394", Title: "E2B WatchDir through the live E2B facade on gVisor streams start and an EVENT_TYPE_CREATE named relative to the folder; CreateWatcher, GetWatcherEvents and RemoveWatcher work too", Requires: []Capability{CapGvisor}, Implemented: true},
	// Agent-sandbox parity, files (parity_files_test.go; plan section 5.1).
	{ID: "UC-373", Title: "File verbs through the SDK: list with a depth and an entry cap (truncated past it), info and exists, mkdir with and without parents (409 on an existing folder), move with overwrite=false refused with 409 and both files untouched, a move from /dev/shm across filesystems, recursive copy keeping modes and symlinks, recursive delete, search and find", Implemented: true},
	{ID: "UC-374", Title: "The shared file core still answers Daytona's SDK in Daytona's shape: listFiles and getFileDetails carry exactly Daytona's fields (its Go client rejects others), moveFiles replaces the destination, createFolder accepts an existing folder", Implemented: true},
	{ID: "UC-375", Title: "Upload write options: append adds to the file, create_only on an existing file is a 412 file_exists and leaves it untouched, a mode is applied, an atomic replace keeps the mode and leaves a hard link to the old file with the old content, append with atomic is a 400 naming both, and two create_only uploads at once (plain and atomic) give exactly one success and one 412", Implemented: true},
	{ID: "UC-376", Title: "Folders as tar archives: UploadDir lands a local folder with its modes and symlink; a hostile archive (a \"../..\" entry) sent with extract=true is a 400 naming the entry and the count written, keeps the entry before it and writes nothing outside the folder; tar streamed out over exec unpacks locally through internal/safetar (the aerolvm cp -r download path)", Implemented: true},
	{ID: "UC-377", Title: "Downloads answer Range (206; 416 past the end) and HEAD (no body) through the v1 toolbox pass-through, the SDK's MaxBytes refuses a larger file, and a /proc file (size 0, content unknown in advance) streams with the cap holding as it arrives", Implemented: true},
	{ID: "UC-378", Title: "A write that hits ENOSPC (an upload to /dev/full) answers 507 \"sandbox disk is full\", not a bare 500", Implemented: true},
	{ID: "UC-379", Title: "A WASM sandbox takes an upload and serves it back through the /v1 toolbox pass-through with the caller's PAT, answers the file verbs (info, move, copy, folder, delete, search, find, list with depth) with a clear 501, and the SDK refuses ListFiles and a guarded MoveFile with ErrUnsupportedFeature before sending them", Requires: []Capability{CapWasm}, Implemented: true},
	// Agent-sandbox parity, lifecycle and observability (parity_lifecycle_test.go).
	{ID: "UC-395", Title: "status_reason: a stop call records user_stop with no exit code and a start clears it; a one-minute stopIfIdleFor records idle", Implemented: true},
	{ID: "UC-396", Title: "restartOnFailure restarts a crashed Docker sandbox after 5 s, then 10 s, with status_reason restarted and the crash's exit code; a stop afterwards stays stopped", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-397", Title: "restartOnFailure is refused at create on Firecracker with a 400 that names the option", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-398", Title: "destroyAfterExitFor: the main program ends with code 3; the sandbox stays up and usable with status_reason program_exited and exit_code 3, then is deleted once the one-minute delay has passed", Implemented: true},
	{ID: "UC-399", Title: "destroyAt: a time in the past is refused with a 400 naming destroy_at; a time two minutes ahead is stored as destroy_at_age and deletes the sandbox soon after it passes", Implemented: true},
	{ID: "UC-400", Title: "lifecycle event feed: a sandbox stopped by a one-minute idle timer has a SYSTEM lifecycle.auto_stop record with reason idle on its audit page, read with caller=system:*, which returns only system records", Implemented: true},
	{ID: "UC-401", Title: "lifecycle counters: a stop and a start move aerolvm_sandbox_stops_total{key=user_stop} and aerolvm_sandbox_starts_total{key=requested}, summed over every node", Implemented: true},
	{ID: "UC-402", Title: "pprof is off by default and never served without admin: on every node's own API port, /debug/pprof/ without a token is refused and with the operator token is a 404", Implemented: true},
	// Agent-sandbox parity, policy and storage lane (parity_policy_test.go).
	// T3 and T4 are server settings: their cases set them on every node for
	// the length of the case and restore them, so they need SSH (not local
	// mode) and skip without it.
	{ID: "UC-410", Title: "Create policy: with SB_CREATE_POLICY_FILE on every node, a create over its CPU limit or asking for a GPU is refused with 403 create_policy_denied naming the rule, one inside the limits runs, and an edit to the file (only Firecracker allowed) refuses a container create within 45 s with no restart", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-411", Title: "Block private networks by default: with SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT on every node, a no-policy sandbox has the private-range deny list on its record, cannot reach a private address that answers with the flag off, still resolves names and reaches the internet; a sandbox with its own policy still reaches it; and its destroy leaves no egress rule for its address", Requires: []Capability{CapDocker}, Excludes: []Capability{CapNoHostFirewall}, Implemented: true},
	{ID: "UC-412", Title: "Volume lifetime: a platform volume created with delete_with_sandbox holds what its sandbox writes, and its record is gone within 30 s of that sandbox being destroyed", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	{ID: "UC-413", Title: "Volume lifetime: destroying a sandbox with a normal and a delete_with_sandbox volume removes only the latter; the normal volume keeps its record and file for the next sandbox, and naming it with delete_with_sandbox is refused with 409", Requires: []Capability{CapDocker, CapPlatformVolumes}, Implemented: true},
	// Agent-sandbox parity, scoped access (parity_access_test.go; plan §5.9 A1–A3).
	{ID: "UC-423", Title: "Sandbox token: a token issued through POST /v1/sandboxes/{id}/tokens for /files and GET downloads a file from its sandbox's toolbox, as a raw bearer and a /sessions token works as the Go SDK credential (ListSessions)", Implemented: true},
	{ID: "UC-424", Title: "Sandbox token refusals: the same token gets 403 on another sandbox, on a path or method it does not cover, on a sandbox read, a delete and a token mint (naming the part, never echoing the token), and 401 expired once its lifetime plus the 30 s skew has passed", Implemented: true},
	{ID: "UC-425", Title: "Sandbox token across nodes: a token issued through any node works through every other node, with no database call (every node derives the signing key from the shared server key)", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-426", Title: "Token-gated port: a port exposed with visibility token answers 401 without a token (never the app), ?token= sets the host-only __Host-aerolvm-token cookie (Secure, HttpOnly, SameSite=Lax, no Domain) and 302s to the URL without the token, the cookie reaches the app, another sandbox's port token and a toolbox token get 403, a plain re-expose keeps the gate, and /proxy/<port>/ does not serve it", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-427", Title: "Trace context into toolboxd: an exec sent with a W3C traceparent is logged by the sandbox's toolboxd with that trace id (read from the container's output over SSH on the owner node)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-468", Title: "Sandbox token revoke: a /files token downloads a file (200); the Go SDK's RevokeTokens (POST /v1/sandboxes/{id}/tokens/revoke) answers the sandbox and a not-before; the same token is then a 401 naming revoked (never echoing it); a token issued right after the revoke works (200); in a cluster both hold through every node (the revoke lives in the owner's row); a second revoke a second later refuses the newer token too", Implemented: true},
	// Warm pools as an API object (parity_pools_test.go; plan W1-W3).
	{ID: "UC-417", Title: "Warm pools: an admin PUTs an entry for an image; the same PUT again keeps its generation, and every server with a warm pool parks that many sandboxes until the entry's status shows ready == target in total and per server", Requires: []Capability{CapDockerPool}, Implemented: true},
	{ID: "UC-418", Title: "Warm pools: a create from an image with an entry is a warm hit (Server-Timing has docker_pool and no docker_create)", Requires: []Capability{CapDockerPool}, Implemented: true},
	{ID: "UC-419", Title: "Warm pools: in a cluster an entry written through any node reaches every node that runs sandboxes, each reporting it at its depth", Requires: []Capability{CapCluster, CapDockerPool}, Implemented: true},
	{ID: "UC-420", Title: "Warm pools: deleting an entry drains it (no server reports it, its parked slots are given back), a GET is a 404 and a second DELETE succeeds", Requires: []Capability{CapDockerPool}, Implemented: true},
	{ID: "UC-421", Title: "Warm pools are admin only: a runner and a viewer token get a 403 naming fleet.admin on list, get, put and delete; an admin token bound to every team lists them", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-422", Title: "Warm pools follow demand: an entry with min_depth 0 and max_depth 2 starts at target 0 on every server; three creates from the image raise a serving server's target and ready above 0 (at most 2)", Requires: []Capability{CapDockerPool}, Implemented: true},
	// Cloud identity per sandbox (plans/sandbox-cloud-identity.md, plan D1).
	{ID: "UC-431", Title: "The OIDC discovery document and the JWKS are public: served without a credential, read-only, naming the issuer, and holding RSA public keys only", Requires: []Capability{CapCloudIdentity, CapDomain}, Implemented: true},
	{ID: "UC-432", Title: "A sandbox created with an identity gets the token file soon after the create returns, with the AWS env, and a token that verifies with the public JWKS and carries the subject, audience, sandbox and one-hour lifetime; the gap is logged", Requires: []Capability{CapCloudIdentity, CapDomain}, Implemented: true},
	{ID: "UC-433", Title: "A stopped and started sandbox gets a fresh identity token at once (a new jti and a later expiry)", Requires: []Capability{CapCloudIdentity, CapDomain}, Implemented: true},
	{ID: "UC-434", Title: "A role tag not on the team's allow list is refused with 403, and a runner asking for an admin-only tag is refused with 403", Requires: []Capability{CapCloudIdentity, CapIdentity}, Implemented: true},
	{ID: "UC-435", Title: "The token push route cannot be reached through the toolbox proxy, and identity env in a create that conflicts with the identity is refused with 400", Requires: []Capability{CapCloudIdentity}, Implemented: true},
	{ID: "UC-436", Title: "In a cluster a token signed on the sandbox's owner verifies with the JWKS every node serves", Requires: []Capability{CapCloudIdentity, CapCluster}, Implemented: true},
	{ID: "UC-437", Title: "Taking a role tag off the allow list stops new tokens: a restarted sandbox that used it gets none and says why", Requires: []Capability{CapCloudIdentity, CapDomain}, Implemented: true},
	// Agent-sandbox parity, ops lane (parity_ops_test.go; plan I1, O3). The
	// I1 cases make the owner node refuse sandboxd's connects to one
	// sandbox's toolboxd with an OUTPUT rule (TCP reset), so they need SSH.
	{ID: "UC-453", Title: "Toolbox dial retry: while the owner node refuses sandboxd's connects to a sandbox's toolboxd, an exec waits, reaches toolboxd once the refusal ends and answers 200, the command runs exactly once, and aerolvm_toolbox_dial_retries_total{key=connected} grows on the owner", Requires: []Capability{CapDocker}, Excludes: []Capability{CapNoHostFirewall}, Implemented: true},
	{ID: "UC-454", Title: "Toolbox dial retry gives up: a toolboxd refused for longer than the retry window fails the exec with 502 after the 1.4 s of retries (not at once, not minutes later), 4 connects were refused, and the command never ran", Requires: []Capability{CapDocker}, Excludes: []Capability{CapNoHostFirewall}, Implemented: true},
	{ID: "UC-455", Title: "Create throughput benchmark: aerolvm-bench (built from this tree) runs 5 s at concurrency 2 against the live API, exits 0, reports creates per second and create times with 0 < p50 <= p90 <= p99 <= max and a sample per create, no failed create, and leaves none of its sandboxes (by its run tag, through the SDK)", Requires: []Capability{CapBenchmark}, Implemented: true},
	{ID: "UC-456", Title: "Create throughput benchmark interrupted: one SIGINT to a long aerolvm-bench run holding its sandboxes waits for the creates in flight, deletes every sandbox the run made, reports interrupted with left_behind 0 and exits 0; the API lists none of the run's sandboxes", Requires: []Capability{CapBenchmark}, Implemented: true},
	// Placement rules and team quotas (parity_placement_test.go; plan P1, P2).
	{ID: "UC-438", Title: "Placement rules: GET /v1/cluster/members shows each node's zone and labels from its capacity heartbeat, and the zone is the node's zone label", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-439", Title: "Placement rules: creates with a zone land only on nodes in that zone, every time, and a create with one node's zone and labels lands on that node", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-440", Title: "Placement rules: a rule no node satisfies is refused with 409 placement_unsatisfiable naming the rule and no Retry-After, a malformed rule is a 400, and nothing is created", Implemented: true},
	{ID: "UC-441", Title: "Team quotas: the admin API is idempotent and admin-only: the same PUT twice keeps generation 1, GET shows usage, DELETE twice converges to 404, and a team runner cannot set its own quota", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-442", Title: "Team quotas: a team at its quota is refused with 429 team_quota_exceeded naming the team and no Retry-After, and deleting a sandbox makes room", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-443", Title: "Team quotas: N creates at once for a team with K free slots grant exactly K and refuse the rest with 429, and usage reads K", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-444", Title: "Team quotas: a resize that grows a sandbox past the team's CPU quota is refused with 429 and changes nothing; shrinking works and usage follows", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-445", Title: "Team quotas: lowering a quota removes nothing, a stopped sandbox of a team over it cannot start (429), and it starts again once the quota is lifted", Requires: []Capability{CapIdentity}, Implemented: true},
	// Agent-sandbox parity, images and recipes (parity_recipes_test.go; plan G8, G10, G12).
	{ID: "UC-463", Title: "E2B mcp option through the live E2B facade: E2B's mcp-gateway template is refused with a 501 naming the missing gateway; with the base template the create succeeds, port 50005 is exposed public, and a server started on 50005 (as the E2B SDK starts mcp-gateway) answers on that URL", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-464", Title: "Computer-use image: images/computer-use/Dockerfile builds on the server through the SDK image builder; in a sandbox from it Chrome's DevTools answers on 127.0.0.1:9222, noVNC serves on 6080, commands run as the image's non-root user, and Playwright drives the browser over CDP and writes a PNG screenshot", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-465", Title: "code-server image: images/code-server/Dockerfile builds on the server through the SDK image builder; the editor answers on 8080 inside as uid 1000 with no sudo; exposed with visibility token its URL is a 401 without a token and serves the health check with the token cookie", Requires: []Capability{CapDocker, CapDomain}, Implemented: true},
	{ID: "UC-466", Title: "Host an MCP server recipe: the filesystem MCP server behind supergateway, started as a session, answers a JSON-RPC initialize through its exposed port with its key and 401s without it; exposed with visibility token it also needs the sandbox token cookie", Requires: []Capability{CapDomain}, Implemented: true},
	{ID: "UC-467", Title: "Coding-agent recipes: OpenCode, Aider, Gemini CLI and Codex CLI each install at the pinned version in the documented image next to a cloned repository and, started as a session with the documented command and a dummy key, run headless to the model API (the log shows the provider refusing the key, not a usage, trust or missing-key error)", Requires: []Capability{CapDocker}, Implemented: true},
	// Agent-sandbox parity, SDK experience (parity_sdk_test.go; plan §5.3 S1-S7).
	{ID: "UC-446", Title: "Typed errors: a missing sandbox matches the Go SDK's ErrNotFound, a create with a name already in use ErrConflict, and a wrong token ErrAuth (401), each still an *APIError", Implemented: true},
	{ID: "UC-447", Title: "Get or create by name: eight GetOrCreate calls for one new name sent at once all return the same sandbox and exactly one reports created; GetByName finds it and a later GetOrCreate returns it without creating", Implemented: true},
	{ID: "UC-448", Title: "Delete many by tag: DestroyAll with a tag unique to the run deletes the three sandboxes carrying it and returns their IDs, leaves a sandbox with another tag value, and a second call deletes nothing", Implemented: true},
	{ID: "UC-449", Title: "Auto-cleanup: Close without DestroyOnClose leaves the sandbox running and usable; with DestroyOnClose it deletes the sandbox even with an already cancelled ctx, and a second Close is a no-op", Implemented: true},
	{ID: "UC-450", Title: "Per-call timeouts: a create whose caller gives up after 50 ms, sent again with the same Idempotency-Key, ends with exactly one sandbox of that name and the retry returns it", Implemented: true},
	// Agent-framework integrations (plans/agent-sandbox-feature-parity.md
	// §5.11). The packages are Python; these cases drive the server calls
	// they rely on (parity_integrations_test.go).
	{ID: "UC-457", Title: "OpenAI Agents provider (G1): a workspace made with make_dir(parents), written by upload and by an argv exec in it, saved as an AerolVM snapshot, comes back byte for byte in a new sandbox booted with the snapshot's name as its image, and list_files shows it", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-458", Title: "DeepAgents backend (G2): a shell command runs in the root with its exit code, stderr apart, a capped and flagged stdout and a timeout; upload makes missing folders; the server answers a missing file 404, a folder download \"is a directory\" and an upload onto a folder 409 \"is a directory\" (the per-file error codes the backend maps); list and recursive delete work and a second delete is 404", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-459", Title: "Gymnasium environment (G4): a start snapshot built from a task folder (upload_dir) and a setup command boots two episodes that each see the task and setup files, where a check command's exit code tracks the agent's work, and the second episode does not see what the first one wrote", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-460", Title: "NeMo Gym through the Daytona facade (G5): a create with NeMo Gym's name, labels, env and auto-stop and auto-delete intervals reaches started; process/execute runs with the create env, the call's envs and cwd and returns the exit code; create answers 200 with kvm; bulk-download names file and error parts by the full requested path; delete makes the sandbox answer 404", Requires: []Capability{CapDocker}, Implemented: true},

	// Cluster correctness under faults (plans/cluster-correctness-and-create-latency.md
	// §3.2, z_cluster_chaos_test.go). Each case asserts invariants I1..I8 from
	// §1 and records a verdict per invariant in the report; the plan item it
	// guards is in the test's doc comment, so a red row maps to a fix.
	{ID: "UC-470", Title: "Chaos (I1, I7; C4): an owner worker and the ingress are partitioned from the servers for 120 s; at no sample do two workers run the recreate-policy sandbox, and after the reassign the cut-off ingress answers 421 or 503, never the old copy; after the heal exactly one copy runs, on the owner", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-471", Title: "Chaos (I3, I6; C2): a worker is partitioned, its sandbox is reassigned and then deleted, the worker heals and restarts; the sandbox stays absent from placements, the API and every node's runtime for two reconcile intervals", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-472", Title: "Chaos (I3; C3): the owner is killed (sandboxd and the container runtime), the sandbox is deleted right after the reassign; it is never recreated, before or after the old owner returns", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-473", Title: "Chaos (I4, I6, I8; C1, C5): the Raft leader is killed during N concurrent creates (default 200); every create ends fully created (placed and running on its owner) or fully absent, no name has two sandboxes, no reservation outlives its TTL, and no worker runs more than its budget", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-474", Title: "Chaos (I8; C5): the Raft leader and a second server are stopped while creates are between reserve and promote; every create that failed leaves no sandbox, no placement and no container once the servers are back", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-475", Title: "Chaos (I3; C2, C3): concurrent create, destroy, stop and start on the same names; no stop, start or get of a destroyed sandbox succeeds, a destroyed id is never handed back by a create or a name lookup and never runs again, and no name holds two live placements", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-476", Title: "Chaos (I1, I4; C4, C6, C7): 5% packet loss and 200 ms delay between every pair of nodes during a create workload; no sandbox runs on two workers at any sample, no worker runs more than its budget, failed creates leave nothing", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-477", Title: "Chaos (I6; C1): every server is restarted one at a time; after each restart a leader is back, every committed placement keeps its owner and incarnation, every sandbox still runs once on its owner, and the cluster takes a new create", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-478", Title: "Chaos (I4, I6; C7): a worker holding many recreate-policy sandboxes is killed while the survivors have less room than it held; no worker ever runs more than its budget, and every sandbox placed on a survivor runs there within the failover bound", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-479", Title: "Chaos (I1, I6; C2, C4): after a real owner kill (sandboxd and the container runtime) and failover, the old node returns and never runs a copy of the sandbox; exactly one copy runs, on the new owner", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},

	// Release-gate tools (plans/cluster-phase-2.md §5): a crash at an exact
	// point (internal/failpoint), control-plane recovery time, and a soak.
	// Same scenario and verdict markers as the chaos cases above.
	{ID: "UC-480", Title: "Chaos (I8, I6): a worker's sandboxd is SIGKILLed while a create is parked by a failpoint between the runtime start and the store write; within the convergence bound the sandbox runs on no worker, has no placement, answers 404, and holds no netns slot or container (skips on a binary built without -tags itest_failpoints)", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-481", Title: "Chaos (I6, I8): sandboxd is SIGKILLed on all three servers at once (or only the leader); the leader answer, a placement read and a new create all come back within AEROL_CHAOS_RTO_BUDGET_SECONDS (the recovery time is in the detail), every placement keeps its owner and incarnation, and creates sent during the outage end fully created or fully absent", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	{ID: "UC-482", Title: "Soak (I6): closed-loop workers create, probe and delete for AEROL_SOAK_MINUTES while every node is sampled; after the drain and one reconcile interval every count (tasks, snapshots, netns slots, host ports, rows, routes, placements) is back at baseline, and goroutines, RSS, fds, WAL and Raft size level off; no sandboxd restarts", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},

	// Warm pool with env (plans/cluster-phase-2.md §2, L3).
	{ID: "UC-483", Title: "Warm pool (L3): on the containerd engine a create that carries env is a warm hit (Server-Timing has containerd_pool and no containerd_create), its processes read the env, the env is still there after a stop and start, and a create that sets an SB_ key still starts cold", Requires: []Capability{CapContainerdPool}, Implemented: true},

	// A paused sandbox on every public address (#1050).
	{ID: "UC-484", Title: "Chaos (I7; C4): a worker cut off from the servers pauses its recreate-policy sandbox, and every public address of it answers within seconds: the toolbox URL and the HTTP port with 503, the raw TCP port by closing the connection; after the heal they answer as before (#1050)", Requires: []Capability{CapCluster, CapClusterChaos}, Implemented: true},
	// kubectl-style node verbs, Phase 1 (plans/kubectl-style-cluster-ops.md
	// §9; node_verbs_test.go, zz_node_delete_test.go). The delete pair is
	// disruptive and permanent for the run, so it lives in the file that
	// sorts last.
	{ID: "UC-610", Title: "aerolvm get nodes: every member is listed with its role and gossiped build version, exactly one is Ready,Leader and a voter, no worker is a voter, -o json matches /v1/cluster/members, and version --server and cluster-info reach the server", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-611", Title: "aerolvm cordon: a cordoned worker reads SchedulingDisabled and gets none of 2x-workers new sandboxes; uncordon clears the mark", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-612", Title: "GET /v1/cluster/nodes/{id} and describe node: a worker's owned count grows by the sandboxes placed on it and ?sandboxes= lists their IDs, without paging the sandbox index", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-613", Title: "aerolvm drain --delete-sandboxes: a worker with live sandboxes ends cordoned and owning none, and its sandboxes answer 404", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-614", Title: "aerolvm delete node (DELETE /v1/cluster/nodes/{id}) removes a worker: it leaves the member list, GET node answers 404, a repeated delete exits 0, and DELETE /v1/cluster/members/{worker} still answers 404 before and after", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-615", Title: "A deleted worker cannot rejoin: its own certificate is refused on a server's internal listener with 403 \"was deleted\" (accepted before the delete), and after a sandboxd restart it stays out of the member list", Requires: []Capability{CapCluster}, Implemented: true},
	// One-line joins, Phase 2b (plans/kubectl-style-cluster-ops.md §4, §7).
	{ID: "UC-620", Title: "Every node joined with a token through the one-line installer: its bootstrap ran install.sh init or join, cluster.env is sandboxd's, the cert names the token's role, nothing of the two-pass join ran, servers are the only voters, and each of Terraform's per-role tokens lists the nodes of its role", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-621", Title: "Wrong, reused and revoked join tokens are refused: an unknown token id's cluster-info is 403, a made-up token's join is 403 token_invalid, a used single-use token is 403 token_used for another key, a revoked token's cluster-info is 403; join-command refuses --ttl 0 for servers and warns for a never-expiring worker token", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-622", Title: "A deleted worker can't come back with its old key (403 key_revoked, sandboxd reset named as the fix); after sandboxd reset --yes a fresh join (new key and token) brings the same node ID back as a member", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-623", Title: "Node certs renew themselves: with 10-minute certs a server's and a worker's cert are replaced for the same node and role within 15 minutes, with no sandboxd restart, and sandboxes still place afterwards", Requires: []Capability{CapOneLineJoin, CapCluster, CapShortNodeCerts}, Implemented: true},
	{ID: "UC-624", Title: "aerolvm join-command prints `curl -fsSL <installer> | sudo bash -s -- [--domain <d> --dns-provider cloudflare --dns-api-token \"$CLOUDFLARE_API_TOKEN\"] join <url> --token <t> --ca-cert-hash sha256:<h>`, and those words run as typed (with CLOUDFLARE_API_TOKEN set) on a reset machine make it a worker member under its host name", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-625", Title: "Running a successful join again is a replay: it exits 0, says nothing changed and sandboxd keeps its PID", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	// Upgrades without restarting sandboxes, Phase 3a live gate for mounts
	// (plans/kubectl-style-cluster-ops.md §6.3 step 4, §6.4;
	// z_mount_restart_test.go).
	// The node's day-2 tools in Go, Phase 5 (plans/kubectl-style-cluster-ops.md
	// §3.1; z_ops_tools_test.go). UC-680 and UC-681 restore and copy a
	// single node's database, so they never run on a cluster.
	{ID: "UC-680", Title: "sandboxd backup then sandboxd restore on a single node: the archive is 0600 and its manifest says VACUUM INTO; restore refuses while sandboxd runs; after stop, restore --start, sandboxd is healthy, a sandbox and a snapshot from before the backup are back and work (exec, create from the snapshot), and a sandbox and a snapshot made after the backup are gone", Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-681", Title: "sandboxd backup of a state.db near 1 GiB built from the node's own schema on the node's disk: the VACUUM INTO time (what an upgrade adds to a node's downtime, eng review T15) is measured and under 5 minutes", Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-682", Title: "Lost quorum: with two of three servers stopped there is no leader and a create fails; sandboxd recover-quorum --start on the surviving seed (refused while sandboxd runs; --rejoin refused on the seed) backs up, makes it the only voter and it leads and serves creates, a sandbox from before still answers exec; recover-quorum --rejoin --start on each lost server brings it back as a voter, ending with 3 voters and 1 leader", Requires: []Capability{CapCluster}, Implemented: true},
	// Terraform used by URL, the Phase 5 gate (plans/kubectl-style-cluster-
	// ops.md §7, §9; zz_module_url_test.go). The cluster-module-url scenario
	// fetches the module by git URL from a root with no checkout behind it.
	{ID: "UC-683", Title: "The cluster came from the Terraform module fetched by URL: the scenario's root holds only Terraform files, its module source is a git:: URL that Terraform's module manifest says it fetched, and every member joined with one line (install.sh init on the seed, install.sh join on the rest) with none of the old two-pass join's files", Requires: []Capability{CapModuleURL, CapCluster}, Implemented: true},
	{ID: "UC-684", Title: "aerolvm get nodes lists every member of the module-url cluster, and every one is Ready", Requires: []Capability{CapModuleURL, CapCluster}, Implemented: true},
	{ID: "UC-685", Title: "A sandbox runs on the module-url cluster and answers exec", Requires: []Capability{CapModuleURL, CapCluster}, Implemented: true},
	{ID: "UC-686", Title: "The module made one join token per role and the seed registered them: reusable worker and ingress tokens that never expire and a reusable server token that ends within 24 hours", Requires: []Capability{CapModuleURL, CapCluster}, Implemented: true},
	{ID: "UC-687", Title: "The line aerolvm join-command prints, run on a blank machine, makes it one more worker under its host name, and aerolvm get nodes lists it Ready", Requires: []Capability{CapModuleURL, CapCluster}, Implemented: true},
	// Worker and ingress nodes without the operator PAT
	// (plans/kubectl-style-cluster-ops.md §8; pat_free_join_test.go). A
	// one-line join gives them the PAT's hash, and they call their peers
	// with their node certs alone.
	{ID: "UC-690", Title: "A one-line worker and ingress node hold no operator PAT: their SB_PAT_TOKEN is a token of their own, cluster.env holds the PAT's SHA-256, and the PAT is in none of their /etc/sandboxd files, user data or bootstrap logs; every server holds the PAT and no hash", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-691", Title: "The join answer for a worker and an ingress token carries no pat_token and no CA key, only the PAT's SHA-256 and the operator volume scope", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-692", Title: "The old worker-token-to-CA-key path is refused end to end: a worker's cert alone is a live peer on a server's internal listener but is refused a server join token, the CA key and adopt; the worker's own token is refused by the server, by the load balancer and on the worker's own public API, and works only on the worker's loopback", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-693", Title: "A worker's own API still serves sandbox calls: with the operator PAT (checked by its hash) it creates a sandbox that answers exec, and reads and runs exec in one another node owns; the worker's own token on loopback reads a sandbox another node owns (the forward goes as the worker)", Requires: []Capability{CapOneLineJoin, CapCluster}, Implemented: true},
	{ID: "UC-694", Title: "A server added after the module's join token stopped working joins with a fresh one, kubeadm's way: a joined server's own bootstrap, given a token the join port refuses, stops after the grace and names sandboxd join-command and node_join_tokens; the same bootstrap with a fresh token from sudo sandboxd join-command --role server --json on a server (what node_join_tokens puts in that node's user data) makes the blank spare-server a live server member", Requires: []Capability{CapOneLineJoin, CapCluster, CapSpareServer}, Implemented: true},
	// Cluster rollouts, Phase 3b live gate and the Phase 3a cluster-side
	// items (plans/kubectl-style-cluster-ops.md §6, §9; zz_rollout_test.go).
	// Build B is this tree with another version stamp; the cases run in
	// order and each restarts nodes.
	{ID: "UC-641", Title: "POST /v1/cluster/leader/transfer hands Raft leadership to another voter: the answer names the new leader and term, and the member list shows it", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-642", Title: "The active cluster version moves at finalize: after a rollout to build B finalizes, the rollout shows active_version B", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-643", Title: "The mixed-version window works: with build A and build B members side by side (a paused rollout), a new sandbox starts and sandboxes made before answer exec", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-644", Title: "A forced failure on a node during apply rolls that node back: its upgrader puts the new toolboxd back to A, the old sandboxd starts again, the node stays a live member on A, and the rollout ends failed naming it", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-645", Title: "The active cluster version is written once every server runs a build with rollouts: a new rollout shows active_version A and an FSM op version of at least 13", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-646", Title: "sandboxd upgrade node run by hand on a server keeps quorum: with one of three servers stopped, a hand-run rollback on another server is refused (it would leave 1 of 3 voters) and leaves sandboxd running; on the leader it hands leadership to another server first, then rolls back", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-650", Title: "A node that can't stage fails the rollout before any node restarts: the rollout ends failed naming the node, every member still runs build A, and applying the same version again sends the rollout back to staging", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-651", Title: "--pause-after 1: after the servers (the leader last, after a hand-off) and the ingress node, exactly one worker upgrades and the rollout pauses until resume", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-652", Title: "The rollout runs in the cluster: with no client attached it finishes, every member runs build B, and the leader that started it was upgraded after handing leadership off", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-653", Title: "Zero container restarts and no failover during a rollout: sandboxes made before the first restart keep their owner node, their PID 1 and their files through every node restart", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-654", Title: "aerolvm upgrade rollback (POST /v1/cluster/upgrade/rollback) puts every node back on build A and the rollout ends rolled-back; a repeat succeeds", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-655", Title: "source release: servers fetch build B from SB_RELEASE_URL, workers and ingress copy it from servers only; without hold the rollout finalizes by itself and every node runs its one-way migrations; rollback after finalize is refused", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-656", Title: "Upload routes on the leader: PUT /v1/cluster/upgrade/files/{sha256} stores a file (201, then 200), HEAD answers 200 or 404, a body that does not hash to its path is refused 400 hash_mismatch, and a bad path is a 400", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-657", Title: "Rollout commands answer per the §6.6 table: a repeated resume succeeds, another target is refused 409 rollout_conflict while a held rollout is done, stop and resume refuse a done rollout, and the same target answers the existing rollout", Requires: []Capability{CapCluster}, Implemented: true},
	// Issue #1795: the skipped-node path after a rollback (#1813) and
	// applying again after a failed rollback (#1809), on build D.
	{ID: "UC-658", Title: "After a rollback, a node the rollout skipped is let back in only once it runs the old build: a worker down when its upgrade turn came and one down when its rollback turn came both stay skipped while down; the first, started again on the old build, is uncordoned and marked done; the second, started again on the new build, stays skipped and cordoned, and aerolvm upgrade status names the hand rollback; after sandboxd upgrade node <old> --rollback on it, it is uncordoned and done too", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-659", Title: "Applying again after a failed rollback goes forward: the rollback of a held, done rollout fails on its last worker (its sandboxd made immutable) after the workers before it went back; the same apply answers the same rollout with direction upgrade, upgrades those workers again and ends done with every node on the new build and none cordoned; finalize then makes the new build the active version", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-640", Title: "External-storage mounts survive a sandboxd restart: on the node running a sandbox with a platform volume, a file written through the mount reads back after `systemctl restart sandboxd` and a new write lands through the same mount of the same sandbox (never re-created); the mount helper is the same process before and after (adopted, not mounted again) and, on cgroup v2, runs in the aerolvm-mounts cgroup; a second sandbox on the volume reads the new file", Requires: []Capability{CapPlatformVolumes}, Implemented: true},
	// aerolvm upgrade on a single node and the offline bundle, Phase 3b
	// (plans/kubectl-style-cluster-ops.md §6.1, §7.1;
	// z_upgrade_cli_test.go). They restart sandboxd and run in order.
	{ID: "UC-660", Title: "aerolvm upgrade plan <B> --from <dir> on a single node (the scenario's one-server cluster is first taken out of cluster mode, as install.sh alone leaves a node; UC-666 puts it back): build B (this tree as itest-<id>-b, build.sh variant) is read and checked against its checksums.txt, and the plan (text and -o json) names the one node, its version A and the action upgrade", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-661", Title: "aerolvm upgrade apply <B> --from <dir> --wait on a single node: the files are uploaded (PUT /v1/node/upgrade/files), POST /v1/node/upgrade starts sandboxd upgrade node, --wait follows it across the restart, /health reports B, and a sandbox from before keeps running with the same ID, its files, and answers exec", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-662", Title: "The same aerolvm upgrade apply again is a no-op: every file is already on the node (HEAD), nothing is uploaded, the node answers that it runs B, and no new operation starts", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-663", Title: "aerolvm upgrade status shows the single node's last operation (text and -o json: done, B from A), and upgrade stop says a single node has no rollout", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-664", Title: "aerolvm upgrade rollback --wait puts A back on the single node (the *.prev files), the sandbox from before still runs and answers exec, and a second rollback is a no-op", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-665", Title: "aerolvm release pull v0.6.11 --arch amd64 builds a checked bundle from the real GitHub release (manifest.json first, checksums.txt, binaries, SLSA provenance); a copy with one changed byte and a bundle of an unknown format are both refused by apply --from before any call reaches sandboxd", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-666", Title: "The single-node upload route checks each file against its name: a PUT whose body does not hash to the path answers 400 hash_mismatch, a bad name 400, a HEAD of an unknown file 404, and a POST with a bad version 400", Requires: []Capability{CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	// The upgrade CLI on a real cluster (zz_upgrade_cluster_cli_test.go).
	{ID: "UC-667", Title: "aerolvm upgrade plan and apply <C> --from <dir> --hold --wait on a cluster: plan says cluster mode and lists every node, apply uploads the files and every member ends on C, status shows the rollout done and held, and a sandbox from before keeps its files and answers exec", Requires: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-668", Title: "aerolvm upgrade rollback --wait on a cluster puts every member back on the previous build (a node already rolled back by hand is skipped), status shows rolled-back, and the kept sandbox still answers exec", Requires: []Capability{CapCluster}, Implemented: true},
	// kubectl grammar for sandboxes, snapshots and tokens, Phase 4
	// (plans/kubectl-style-cluster-ops.md §3.3, §9; kubectl_polish_test.go).
	// Stable forms also run through a kubectl-aerolvm copy of the binary,
	// which must answer the same.
	{ID: "UC-670", Title: "aerolvm get sandboxes: the table, -o wide, -o name (every page), -o json and -o yaml show the sandboxes the API has, and get sb <name> --json is the same sandbox as the old get <name> --json; kubectl-aerolvm answers the same", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-671", Title: "aerolvm get sb -l: k=v and k==v (filtered by sandboxd), k!=v, k and !k (filtered by the CLI) select exactly the right tagged sandboxes, and a set-based selector is refused with exit 2", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-672", Title: "aerolvm describe sb shows the sandbox's ID, status, tags and network; describe <name> with no kind and the old get <name> still reach the sandbox; a missing sandbox exits 1", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-673", Title: "aerolvm delete sb destroys the sandbox (the API answers not found after), a repeat delete exits 0 as already gone, --json matches destroy's results, and delete with a word that is not a kind exits 2 and destroys nothing", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-674", Title: "aerolvm get/describe/delete snapshots on a snapshot the old snapshot verb made: listed by name, -o json names its source sandbox, describe shows it, delete removes it (get then exits 1) and a repeat delete exits 0 (on a cluster the list checks are skipped: GET /v1/snapshots is node-local there)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-675", Title: "aerolvm get/describe/delete tokens on a token aerolvm token create made: listed by ID, described by name, -o json shows role and team, delete by name is refused, delete by ID revokes it so it leaves the list, and a repeat delete exits 0", Requires: []Capability{CapIdentity}, Implemented: true},
	{ID: "UC-676", Title: "aerolvm api-resources lists nodes, sandboxes, snapshots and tokens with their short names and verbs, with no login; top nodes shows each node's reserved CPU and memory against its budget from /v1/capacity, and - for a node with no budget (a cluster's ingress or server)", Requires: []Capability{CapDocker}, Implemented: true},
	// T14 (plans/kubectl-style-cluster-ops.md §6.4) found that WASM and
	// isolate sandboxes did not survive a sandboxd restart; these now assert
	// that they do. They restart sandboxd, so they live in files that sort
	// late (z_runtime_restart_test.go, z_upgrade_runtimes_test.go).
	{ID: "UC-677", Title: "WASM across systemctl restart sandboxd: an ephemeral (default) and a passivatable WASM sandbox on the resident host keep running, answer exec within seconds of /health with their /work counter moved on by exactly one and their marker file intact, sandboxd logs taking each over, and every WASM worker process from before is still running", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-678", Title: "V8 isolate across systemctl restart sandboxd: an isolate whose fetch handler counts calls in memory keeps running and answers 4 after 3 (the same isolate, so the same memory), with the jail on (the default; it can be created at all) and with SB_ISOLATE_USE_JAIL=false", Requires: []Capability{CapIsolate}, Implemented: true},
	{ID: "UC-700", Title: "A WASM sandbox with public traffic on runs on its own per-sandbox worker, and Python there runs a script file from /work and -c (an exec no longer opens a guest listener whose fd broke Python's embedded files)", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-701", Title: "A WASM sandbox with public traffic on (its own per-sandbox worker) keeps running across systemctl restart sandboxd with its /work counter moved on by one (asserted in the UC-677 test)", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-702", Title: "A WASM sandbox whose worker was killed while sandboxd was stopped is restored at boot over its kept /work: started, exec answers at once, its counter file carries on, and sandboxd logs the restore", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-703", Title: "aerolvm upgrade plan <B> --from says WASM and isolate sandboxes keep running, and aerolvm upgrade apply <B> --from --wait on a single node keeps an ephemeral and a passivatable WASM sandbox and a jailed isolate running with their state (counter 3 then 4); then rollback puts A back", Requires: []Capability{CapWasm, CapIsolate, CapDocker}, Excludes: []Capability{CapCluster}, Implemented: true},
	{ID: "UC-704", Title: "An E2B setTimeout keep-alive costs no Raft entry on a default sandbox and about one a minute on a failover=recreate sandbox (100 calls each on the owner's loopback, entries summed over every server, latency reported)", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-705", Title: "A failover recreate keeps the sandbox's E2B deadline and created_at (owner daemon killed; endAt and created_at read back on the new owner within 3 s)", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-706", Title: "Two changes to one sandbox's spec made back to back both stick: 20 resize-then-lifecycle pairs on a failover=recreate team sandbox, run on the owner's loopback, each leave the team charged for the new size (the lifecycle write no longer reads a follower's copy from before the resize and writes the old size back)", Requires: []Capability{CapCluster, CapDocker, CapIdentity}, Implemented: true},
	// The stateful code interpreter (plans/code-interpreter.md):
	// code_interpreter_test.go drives the Go SDK, the pinned Daytona Go SDK
	// and E2B's NDJSON wire; sdkcompat_interp_test.go runs the official
	// Daytona, E2B and AerolVM SDKs; wasm_interp_test.go covers WASM. The
	// language cases (UC-713..717) and the WASM cases marked "later in the
	// stack" need the language drivers and W4..W6; until those land on the
	// deployment they fail with a message that says so.
	{ID: "UC-707", Title: "Code interpreter, Go SDK, default container runtime (python:3.12-slim): RunCode keeps variables between runs, the last expression is the main result, an exception is Execution.Error (assignments before it stick), stdout streams through OnStdout while the run is still going, per-run envs are gone on the next run, a 300 KB print arrives whole, a 2 s timeout is ErrCodeRunTimeout and the variables survive it, a cancelled ctx interrupts and keeps them, code that ignores the interrupt is killed and its context starts fresh, and contexts create/list/get/restart/delete behave", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-708", Title: "Code interpreter, Go SDK, gVisor (python:3.12-slim): the UC-707 checks on a gvisor sandbox", Requires: []Capability{CapGvisor}, Implemented: true},
	{ID: "UC-709", Title: "Code interpreter, Go SDK, Firecracker created from the python:3.12-slim image (not a template, so the guest runs the node's current toolboxd): the UC-707 checks on a VM", Requires: []Capability{CapFirecracker}, Implemented: true},
	{ID: "UC-710", Title: "Code interpreter through the /daytona facade with the pinned Daytona Go SDK v0.177: RunCode on the default context keeps state, streams stdout, reports an exception and per-run envs; CreateContext/ListContexts (default hidden)/DeleteContext (404 after, default refused); a 2 s timeout ends with the SDK's ConnectionError naming close 4008 (v0.177 only maps 4001 to TimeoutError) and the default context keeps its variables", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-711", Title: "E2B Code Interpreter wire on a code-interpreter-v1 sandbox (POST /e2b/v2/sandboxes, then /v2 connect): POST {E2B_SANDBOX_URL}/execute with E2b-Sandbox-Port 49999 streams NDJSON with number_of_executions first, end_of_execution last and no blank line, stdout lines with timestamps arrive live, main results quote-stripped, errors, per-run env_vars; /contexts work with only the traffic token and list the python and javascript defaults; create (cwd), restart (state wiped), delete (404 after), both context_id and language is 400, /health is \"OK\", no token is 401", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-712", Title: "Code interpreter from a node that does not own the sandbox: the Go SDK's RunCode WebSocket (live stdout, main result, interrupt) and E2B's NDJSON /execute stream (live lines, end_of_execution last) both reach the owner through cluster forwarding, with output arriving while the run is still going", Requires: []Capability{CapCluster, CapDocker}, Implemented: true},
	{ID: "UC-713", Title: "Code interpreter language javascript (node:22-slim) through RunCodeOptions.Language: a let binding survives to the next run, the last expression is the result, console.log streams (needs the language drivers)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-714", Title: "Code interpreter language typescript (node:22-slim; Node >= 22.13 strips types): a typed binding survives to the next run and the last expression is the result (needs the language drivers)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-715", Title: "Code interpreter language bash (python:3.12-slim): a shell variable survives to the next run and echo streams (needs the language drivers)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-716", Title: "Code interpreter language r (r-base:latest): an R binding survives to the next run and its value prints (needs the language drivers)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-717", Title: "Code interpreter language java (eclipse-temurin:21-jdk, jshell): a declared int survives to the next run and the last expression is the result (needs the language drivers)", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-718", Title: "Official Daytona TypeScript SDK (@daytona/sdk 0.231.1) codeInterpreter against the deployment: default context state, streamed stdout, error, createContext/listContexts/deleteContext, per-run envs, subprocess output, timeout then state kept", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-719", Title: "Official Daytona Python SDK (daytona 0.231.1) code_interpreter against the deployment: state, streamed stdout, error, contexts, timeout raises and state survives", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-720", Title: "Official E2B Code Interpreter JS SDK (@e2b/code-interpreter 2.9.1 on e2b 2.64.0) against /e2b with E2B_SANDBOX_URL: runCode state and main result, onStdout, error, code contexts with cwd, restart wipes state", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-721", Title: "Official E2B Code Interpreter Python SDK (e2b-code-interpreter 2.11.10 on e2b 2.64.0) against /e2b: run_code state, main result, execution_count, quote stripping, rich html, display(), errors, contexts (cwd, /home/user default, list with defaults, restart, remove), envs, client timeout keeps state", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-722", Title: "AerolVM TypeScript SDK built from sdk/typescript: runCode state and main result, onStdout, error, code contexts create/list/restart/delete, an AbortSignal interrupts and the state survives", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-723", Title: "AerolVM Python SDK installed from sdk/python (sync and async clients): run_code state, main result, execution_count, error, rich html, contexts create/list/get/restart/delete, timeout raises", Requires: []Capability{CapDocker}, Implemented: true},
	{ID: "UC-724", Title: "Streaming exec on a WASM python sandbox through the Go SDK's ExecStream (command form): stdout and stderr arrive as separate streams while the run goes on, the exit code comes back, and stdin written then closed reaches python", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-725", Title: "Daytona process.codeRun on a WASM python sandbox created through the /daytona facade (labels runtime=wasm, module_ref=python), with the Daytona Go SDK: the result, a non-zero exit code and per-run envs", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-726", Title: "Daytona sessions on a WASM python sandbox with the Daytona Go SDK: commands in one session share /work, a sync command returns its exit code and stdout, an async command's logs carry its output (#178, plan step W4)", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-727", Title: "Code interpreter on a WASM python sandbox with the Go SDK: state between runs, main result, exception, contexts create/list/delete, a timeout is ErrCodeRunTimeout and the context answers after it (#178, plan step W5)", Requires: []Capability{CapWasm}, Implemented: true},
	{ID: "UC-728", Title: "Two exposed ports on one WASM guest answer with distinct bodies: a wasip1 guest built from the suite's testdata and pushed through the module API serves each pre-opened listener (AEROL_WASM_LISTEN_FDS) and each preview URL reaches its own (#177, plan step W6)", Requires: []Capability{CapWasm, CapDomain}, Implemented: true},
	{ID: "UC-729", Title: "/dev/shm works on every runtime the scenario runs (docker, gVisor, Firecracker): a file written there reads back and Python's multiprocessing.Queue works; a Firecracker VM's is a 64 MiB nosuid,nodev,noexec tmpfs as in a container, on a cold boot and on a template clone, and one clone never sees another clone's files", Requires: []Capability{CapDocker}, Implemented: true},
}

// byID is a lookup built once for the report generator.
var byID = func() map[string]UseCase {
	m := make(map[string]UseCase, len(Registry))
	for _, uc := range Registry {
		m[uc.ID] = uc
	}
	return m
}()

// Lookup returns the use case for an ID and whether it exists.
func Lookup(id string) (UseCase, bool) {
	uc, ok := byID[id]
	return uc, ok
}
