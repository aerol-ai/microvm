package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
	sqlite3 "github.com/mattn/go-sqlite3"
)

type Store struct {
	// db is the one writer: every write and every transaction goes through
	// its single connection (see open). rdb serves plain reads outside a
	// transaction from a small read-only pool, so a read never waits behind
	// a write, and a long read (List over every sandbox) never makes a
	// create wait. WAL gives each read the latest committed state, so a read
	// that starts after a write has returned always sees that write. For an
	// in-memory database rdb is db: a second connection would open a
	// different, empty database.
	//
	// Claim paths stay on db. The slot claims (netns, TAP, VMM) are single
	// UPDATE statements that pick their own target (claimContainerNetnsSlot).
	// AddCustomDomain, EnsureWasmCheckpointCleanupRef and getPort (under
	// TryReserveHostPort) write and then read the row that decided the
	// outcome; they read on db so they behave exactly as with one
	// connection. TestClaimPathsReadOnWriter keeps all of them off rdb: a
	// read-then-claim loop on the pool let racing callers pick the same
	// candidate and run out of retries (32 concurrent reservations: 19%
	// failed, before claims became one statement).
	db           *sql.DB
	rdb          *sql.DB
	secretCipher *secrets.Cipher

	// migrations is the numbered schema history this build knows (legacy
	// and newer); RunOneWayMigrations applies its pending one-way entries,
	// one caller at a time under schemaMu.
	migrations []schemaMigration
	schemaMu   sync.Mutex

	// holds is the in-memory copy of every id the cell has not decided
	// yet (cell_holds.go): what cellHeld reads, and what makes the store
	// guard free while no id is held.
	holds cellHolds
	// restoreHoldsTable is set at open when migration 24 has run. Only a
	// test that opens with its own migration list lacks the table.
	restoreHoldsTable bool
}

// SetSecretCipher configures at-rest toolbox-token sealing. Production wiring
// always supplies it; a missing cipher fails any token-bearing write or sealed
// token read rather than falling back to plaintext.
func (s *Store) SetSecretCipher(cipher *secrets.Cipher) {
	if s == nil {
		return
	}
	s.secretCipher = cipher
}

const sqliteBusyTimeoutMS = 5000

// sqliteReadConns caps the read-only pool beside the writer. SQLite in WAL
// mode runs any number of readers alongside the one writer; four covers the
// concurrent API reads and background sweeps of one node without holding
// many idle file handles. BenchmarkStoreGetUnderWrites and
// BenchmarkStoreCreateDuringListSweep measure what it buys.
const sqliteReadConns = 4

func Open(path string) (*Store, error) {
	return open(path, nil)
}

// OpenWithSecretCipher opens the store with the cipher needed to migrate
// plaintext secret columns created by releases before secrets hardening. New
// databases can still use Open and configure the cipher later with
// SetSecretCipher, but production startup must use this entry point so warm
// upgrades can seal legacy values before the plaintext columns are removed.
// opts are the daemon's store settings (WithWALSizeLimit).
func OpenWithSecretCipher(path string, secretCipher *secrets.Cipher, opts ...Option) (*Store, error) {
	return open(path, secretCipher, opts...)
}

func open(path string, secretCipher *secrets.Cipher, opts ...Option) (*Store, error) {
	return openWith(path, secretCipher, newerSchemaMigrations, opts...)
}

// openWith opens the store with newer as the migrations after the legacy
// baseline. Production passes newerSchemaMigrations; tests pass their own.
func openWith(path string, secretCipher *secrets.Cipher, newer []schemaMigration, opts ...Option) (*Store, error) {
	var o openOptions
	for _, opt := range opts {
		opt(&o)
	}
	// The DB stores encrypted secrets and sandbox metadata.
	// Lock the directory and file to owner-only so a custom DBPath, a dev
	// run on a shared host, or any setup that doesn't go through the
	// installer can't leak them via the default 0o755 / umask-derived modes.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}
	// MkdirAll leaves a pre-existing directory's mode untouched, so chmod
	// explicitly to tighten dirs created by older builds at 0o755.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod db directory: %w", err)
	}

	db, err := openWriterDB(sqliteDSN(path), o)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite has one-writer semantics. Keep one connection in this process so
	// API handlers, event handling, and background sweeps queue in database/sql
	// instead of racing separate SQLite connections into "database is locked".
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	stmts := []string{
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA foreign_keys = ON;`,
		// sandboxes is the canonical per-sandbox row. name and tags_json are
		// native first-class fields used by every facade — they are NOT
		// Daytona- or E2B-specific. Lifecycle is stored as four INTEGER
		// nanosecond fields (matches Go's time.Duration shape), gpus_json
		// is a JSON blob to absorb future GPU options without schema churn.
		`CREATE TABLE IF NOT EXISTS sandboxes (
			id TEXT PRIMARY KEY,
			image TEXT NOT NULL,
			status TEXT NOT NULL,
			public_url TEXT NOT NULL,
			container_id TEXT NOT NULL,
			container_ip TEXT NOT NULL,
			cpu REAL NOT NULL,
			memory_mb INTEGER NOT NULL,
			disk_gb INTEGER NOT NULL,
			os_user TEXT NOT NULL,
			network_block_all INTEGER NOT NULL DEFAULT 0,
			network_allow_out_json TEXT NOT NULL DEFAULT '[]',
			network_deny_out_json TEXT NOT NULL DEFAULT '[]',
			allow_public_traffic INTEGER NOT NULL DEFAULT 1,
			mask_request_host TEXT NOT NULL DEFAULT '',
			toolbox_enabled INTEGER NOT NULL DEFAULT 1,
			toolbox_token_sealed BLOB NOT NULL DEFAULT X'',
			ssh_public_key TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			container_command_json TEXT NOT NULL DEFAULT '[]',
			name TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '{}',
			stop_if_idle_for_ns INTEGER NOT NULL DEFAULT 0,
			destroy_if_idle_for_ns INTEGER NOT NULL DEFAULT 0,
			stop_at_age_ns INTEGER NOT NULL DEFAULT 0,
			destroy_at_age_ns INTEGER NOT NULL DEFAULT 0,
			failover_policy TEXT NOT NULL DEFAULT '',
			runtime TEXT NOT NULL DEFAULT '',
			gpus_json TEXT NOT NULL DEFAULT '',
			net_bytes_in INTEGER NOT NULL DEFAULT 0,
			net_bytes_out INTEGER NOT NULL DEFAULT 0,
			net_bytes_in_limit INTEGER NOT NULL DEFAULT 0,
			net_bytes_out_limit INTEGER NOT NULL DEFAULT 0,
			net_quota_exceeded INTEGER NOT NULL DEFAULT 0,
			net_quota_exceeded_at DATETIME,
			auto_import_pending INTEGER NOT NULL DEFAULT 0,
			serverless INTEGER NOT NULL DEFAULT 0,
			wake_armed INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			last_active_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS exposed_ports (
			sandbox_id TEXT NOT NULL,
			port INTEGER NOT NULL,
			protocol TEXT NOT NULL DEFAULT 'http',
			host_port INTEGER NOT NULL DEFAULT 0,
			public_url TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, port),
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS sandbox_mounts (
			sandbox_id TEXT PRIMARY KEY,
			sealed_blob BLOB NOT NULL,
			created_at DATETIME NOT NULL,
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		// sandbox_env mirrors sandbox_mounts: sealed env lives off the hot
		// row so List/netstats scanners never AES-GCM-open every sandbox
		// (plans/secrets-hardening D8). FK CASCADE on destroy.
		// toolbox_token_sealed stays on the row but scanSandbox does not
		// decrypt it; only Get calls openToolboxToken.
		`CREATE TABLE IF NOT EXISTS sandbox_env (
			sandbox_id TEXT PRIMARY KEY,
			sealed_blob BLOB NOT NULL,
			created_at DATETIME NOT NULL,
			binding_version INTEGER NOT NULL DEFAULT 1 CHECK (binding_version = 1),
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		// sandbox_create_digests holds the keyed digest of the request an
		// Idempotency-Key create was made with, so a retry with the same key
		// and a different request is refused instead of handed the sandbox.
		// A retry replays for as long as the sandbox exists, so the row lives
		// exactly as long as its sandbox. A side table rather than a sandboxes
		// column: only keyed creates write it and only their retries read it,
		// so the list and scan paths never carry it.
		`CREATE TABLE IF NOT EXISTS sandbox_create_digests (
			sandbox_id TEXT PRIMARY KEY,
			digest TEXT NOT NULL,
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		// sandbox_custom_domains attaches operator-provided public hostnames
		// to a sandbox. hostname is the PRIMARY KEY: a hostname maps to
		// exactly one sandbox at a time, and the PK rejects concurrent
		// inserts the same way the host_port partial unique index does for
		// the L4 TCP pool. status is the per-domain lifecycle state
		// (pending_dns → issuing → ready / failed) surfaced through the API;
		// last_error carries the surfaced reason on failed. FK CASCADE so
		// destroying the sandbox releases every hostname in the same write.
		// target_port is the in-container TCP port the ingress route dials
		// for this hostname. 0 (the default) means "fall back to the
		// daemon-wide toolbox port" — the legacy behavior from before
		// per-domain target ports existed. Non-zero pins the route to a
		// specific app port (e.g. 3333). Changing the value for an
		// already-attached hostname is forbidden at the service layer
		// (detach + re-add required) so live traffic cannot silently
		// redirect.
		`CREATE TABLE IF NOT EXISTS sandbox_custom_domains (
			hostname TEXT PRIMARY KEY,
			sandbox_id TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending_dns',
			last_error TEXT NOT NULL DEFAULT '',
			target_port INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		// cluster_secrets is the local secret-reference backend used by
		// cluster placement state. Placement rows store only ref/version; this
		// table stores the opaque encrypted payload and recipient metadata.
		// There is intentionally no FK to sandboxes: cluster reservations may
		// be written before a local sandbox row exists, and cleanup is explicit
		// by sandbox_id on rollback/destroy.
		`CREATE TABLE IF NOT EXISTS cluster_secrets (
			ref TEXT PRIMARY KEY,
			sandbox_id TEXT NOT NULL,
			version INTEGER NOT NULL,
			recipients_json TEXT NOT NULL DEFAULT '[]',
			sealed_payload BLOB NOT NULL,
			seal_generation INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		);`,
		// cluster_secret_tombs blocks stale peer PUTs after local delete so an
		// in-flight fan-out retry cannot resurrect a destroyed sandbox's row.
		// generation bumps on each originator delete; durable peer cleanup is
		// tracked in cluster_secret_delete_outbox (boot reconciler).
		`CREATE TABLE IF NOT EXISTS cluster_secret_tombs (
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL,
			deleted_at DATETIME NOT NULL,
			generation INTEGER NOT NULL DEFAULT 1,
			PRIMARY KEY (sandbox_id, incarnation_id)
		);`,
		// Durable delete outbox: survives daemon crash; boot reconciler retries
		// peer DELETE until ACK'd, then drops the row (tomb remains until reseal).
		`CREATE TABLE IF NOT EXISTS cluster_secret_delete_outbox (
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL,
			recipients_json TEXT NOT NULL DEFAULT '[]',
			generation INTEGER NOT NULL DEFAULT 1,
			awaiting_promotion INTEGER NOT NULL DEFAULT 0,
			attempts INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			-- Per-recipient provenance: node id -> RFC3339 time at which THAT
			-- recipient's ciphertext copy was distributed. The row-wide
			-- created_at cannot stand in for it: an upsert merges recipients
			-- into an existing row and deliberately preserves the original
			-- creation time, so a recipient added later would inherit the
			-- older row's age. Storage-retirement attestations are fenced
			-- against this map, one recipient at a time.
			recipient_provenance_json TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (sandbox_id, incarnation_id)
		);`,
		// Terminal storage retirement (D5). A deletion obligation to a peer is
		// discharged ONLY by an authenticated ACK or by an explicit operator
		// attestation recorded here that the node's storage was destroyed.
		// Membership disappearance and TTLs are deliberately not accepted:
		// a removed node may still hold a disk full of ciphertext.
		//
		// attested_at fences the attestation to the obligations that already
		// existed when it was made. Node IDs are operator-chosen and can be
		// reused, so an obligation created after the attestation belongs to a
		// different physical node and must still be ACK'd.
		`CREATE TABLE IF NOT EXISTS node_storage_retirements (
			node_id TEXT PRIMARY KEY,
			attested_at DATETIME NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		);`,
		// Durable create fan-out outbox: when the in-memory create-path queue is
		// saturated, remaining peer PUTs are persisted and retried by the same
		// reconciler ticker as delete outbox. Identity is (sandbox, incarnation,
		// seal_generation) so a completed older fan-out cannot delete a newer job.
		`CREATE TABLE IF NOT EXISTS cluster_secret_put_outbox (
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL DEFAULT '',
			seal_generation INTEGER NOT NULL DEFAULT 0,
			recipients_json TEXT NOT NULL DEFAULT '[]',
			attempts INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, incarnation_id, seal_generation)
		);`,
		`CREATE TABLE IF NOT EXISTS sandbox_audit_acl (
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT '',
			established_seq INTEGER NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, incarnation_id)
		);`,
		// Per-sandbox posting lists over the local secret-audit JSONL so one
		// sandbox's page is O(page), not a scan of every retained fleet event.
		// Derived from the file (secret_audit_index_meta.generation pins which
		// file); a disagreement rebuilds it. Chunked so a hot sandbox costs one
		// row rewrite per append batch, not one row per event. WITHOUT ROWID:
		// the composite key is the only access path and the payload is small.
		`CREATE TABLE IF NOT EXISTS secret_audit_index (
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL DEFAULT '',
			chunk_seq INTEGER NOT NULL,
			first_offset INTEGER NOT NULL,
			last_offset INTEGER NOT NULL,
			min_time INTEGER NOT NULL,
			max_time INTEGER NOT NULL,
			last_time INTEGER NOT NULL,
			n INTEGER NOT NULL,
			entries BLOB NOT NULL,
			PRIMARY KEY (sandbox_id, incarnation_id, chunk_seq)
		) WITHOUT ROWID;`,
		`CREATE TABLE IF NOT EXISTS secret_audit_index_meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			generation TEXT NOT NULL,
			indexed_through INTEGER NOT NULL DEFAULT 0,
			last_line_offset INTEGER NOT NULL DEFAULT 0,
			last_event_hash TEXT NOT NULL DEFAULT '',
			allow_break INTEGER NOT NULL DEFAULT 0,
			updated_at DATETIME NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS sandbox_snapshots (
			name TEXT NOT NULL,
			image TEXT NOT NULL,
			image_id TEXT NOT NULL DEFAULT '',
			source_sandbox_id TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			entrypoint_json TEXT NOT NULL DEFAULT '[]',
			region_id TEXT NOT NULL DEFAULT '',
			cpu REAL NOT NULL DEFAULT 0,
			memory_mb INTEGER NOT NULL DEFAULT 0,
			disk_gb INTEGER NOT NULL DEFAULT 0,
			gpu REAL NOT NULL DEFAULT 0,
			image_distribution_mode TEXT NOT NULL DEFAULT '',
			image_digest TEXT NOT NULL DEFAULT '',
			image_registry_ref TEXT NOT NULL DEFAULT '',
			image_verified_at DATETIME,
			push_state TEXT NOT NULL DEFAULT 'active',
			push_error TEXT NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT '',
			-- A snapshot NAME is unique per owner, not globally: two tenants may
			-- each hold a "prod-base". The owner leads the key so an owner's
			-- rows are contiguous for scoped range scans (list/paginate), and so
			-- one tenant can neither learn nor pre-claim another's names.
			PRIMARY KEY (owner_ref, name)
		);`,
		// sandbox_compat_state holds opaque facade-private state that has
		// no native meaning. One row per (sandbox, facade). state_json is
		// owned by the facade — the store does not interpret it. FK cascade
		// guarantees facade state is removed when the sandbox is destroyed.
		`CREATE TABLE IF NOT EXISTS sandbox_compat_state (
			sandbox_id TEXT NOT NULL,
			facade TEXT NOT NULL,
			state_json TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, facade),
			FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
		);`,
		// snapshot_aliases lets a native sandbox_snapshots row be addressed
		// by facade-shaped alternate identifiers (e.g. E2B's base64 token).
		// FK cascade fixes the orphan-row bug where /v1/snapshots delete
		// would leave a facade alias dangling.
		`CREATE TABLE IF NOT EXISTS snapshot_aliases (
			alias TEXT PRIMARY KEY,
			snapshot_name TEXT NOT NULL,
			facade TEXT NOT NULL,
			extra_names_json TEXT NOT NULL DEFAULT '[]',
			state_json TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			-- Owner of the snapshot this alias points at. Snapshot names are
			-- unique per owner now, so the alias must carry the owner to name a
			-- single snapshot and to cascade-delete with the right one.
			owner_ref TEXT NOT NULL DEFAULT '',
			FOREIGN KEY (owner_ref, snapshot_name) REFERENCES sandbox_snapshots(owner_ref, name) ON DELETE CASCADE
		);`,
		// request_idempotency is the generic claim/replay primitive for
		// caller-retry dedupe. scope is a caller-defined namespace string
		// ("e2b.create" today; "daytona.create" or "v1.create" later) so
		// the same fingerprint hash can be reused across facades without
		// colliding. The state machine is: pending → ready, with
		// locked_until bounding the in-flight wait and replay_until
		// bounding the replay window after success.
		`CREATE TABLE IF NOT EXISTS request_idempotency (
			scope TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			target_id TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'pending',
			locked_until DATETIME NOT NULL,
			replay_until DATETIME,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (scope, fingerprint)
		);`,
		// deleted_sandbox_view is the durable replacement for a facade keeping
		// the terminal view of a just-deleted sandbox in memory (Runloop's
		// shutdown tombstone): a destroyed sandbox leaves no row, so a retried
		// shutdown or a GET of it would 404 once the in-process cache was lost
		// to a restart. It deliberately has NO foreign key to sandboxes — the
		// row must outlive the sandbox it describes. owner_ref scopes reads;
		// view_json is the facade's rendered body; the service sweeps rows past
		// the replay window by created_at (idx below makes that a range scan).
		`CREATE TABLE IF NOT EXISTS deleted_sandbox_view (
			sandbox_id TEXT NOT NULL,
			facade TEXT NOT NULL,
			owner_ref TEXT NOT NULL DEFAULT '',
			view_json TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, facade)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_deleted_sandbox_view_created ON deleted_sandbox_view(created_at);`,
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_status ON sandboxes(status);`,
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_last_active_at ON sandboxes(last_active_at);`,
		// idx_sandboxes_runtime backs ListByRuntime so the per-runtime background
		// sweeps (wasm periodic checkpoint, wasm durable-push retry) scan only
		// their own rows instead of the full mixed-runtime fleet on every tick.
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_runtime ON sandboxes(runtime);`,
		// idx_sandboxes_image powers HasActiveImageRef so image GC stays
		// constant-cost as the destroyed-row history grows beyond the live
		// sandbox count. Plain (image) is sufficient: SQLite filters on
		// status using the index's row pointers, and the cardinality of
		// status values is small enough that a composite buys nothing.
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_image ON sandboxes(image);`,
		// idx_sandboxes_container_ip backs SandboxIDsClaimingContainerIP, the
		// owner check every stop/destroy event runs before clearing per-IP
		// firewall rules (egress plan P0-6), so it stays an index probe as the
		// destroyed-row history grows.
		`CREATE INDEX IF NOT EXISTS idx_sandboxes_container_ip ON sandboxes(container_ip);`,
		// sandbox_egress holds egress-gateway state that outlives a process:
		// the fail-closed hold (plans/egress-domain-filtering.md CEO D16), and
		// in Phase 2 the learn mode and pinned profiles. A side table keeps the
		// hot sandboxes row and its many SELECT lists untouched; rows go with
		// their sandbox.
		`CREATE TABLE IF NOT EXISTS sandbox_egress (
			sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id) ON DELETE CASCADE,
			hold_reason TEXT NOT NULL DEFAULT '',
			hold_since DATETIME,
			egress_mode TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_egress_hold ON sandbox_egress(hold_reason) WHERE hold_reason != '';`,
		// team_quotas caps what each team may hold (plan item P2); the
		// single-node store, a cluster keeps quotas in the Raft FSM.
		teamQuotasDDL,
		// egress_profiles are named allowlists sandboxes reference
		// (plans/egress-domain-filtering.md D21). Owner-scoped like sandbox
		// names; this table is the single-node store, a cluster keeps them in
		// the Raft FSM.
		`CREATE TABLE IF NOT EXISTS egress_profiles (
			owner_ref TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL,
			allow_out_json TEXT NOT NULL DEFAULT '[]',
			description TEXT NOT NULL DEFAULT '',
			generation INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (owner_ref, name)
		);`,
		// sandbox_egress_profiles is each sandbox's profile references, in
		// order, with the generation of each that is live. It is an index,
		// not a JSON column on sandbox_egress, so a profile update finds its
		// referencing sandboxes with an index probe, and delete-in-use is one
		// query, at any fleet size. It is the only record of references.
		`CREATE TABLE IF NOT EXISTS sandbox_egress_profiles (
			sandbox_id TEXT NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
			owner_ref TEXT NOT NULL DEFAULT '',
			profile TEXT NOT NULL,
			position INTEGER NOT NULL,
			applied_generation INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (sandbox_id, profile)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_egress_profiles_ref ON sandbox_egress_profiles(owner_ref, profile);`,
		// warm_pools are the API warm-pool entries (plans/agent-sandbox-
		// feature-parity.md W1): one row per image, fleet-wide operator
		// config with no owner. This table is the single-node store; a
		// cluster keeps them in the Raft FSM (fsm_warm_pools.go).
		`CREATE TABLE IF NOT EXISTS warm_pools (
			image TEXT PRIMARY KEY,
			depth INTEGER NOT NULL DEFAULT 0,
			min_depth INTEGER NOT NULL DEFAULT 0,
			max_depth INTEGER NOT NULL DEFAULT 0,
			on_image_change TEXT NOT NULL DEFAULT '',
			generation INTEGER NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		);`,
		// api_tokens are scoped API tokens (plans/identity-and-access.md
		// §5.4): this table is the single-node store, a cluster keeps them
		// in the Raft FSM. Only SHA-256 of the secret is stored, never the
		// secret. owner_ref is team:<name>, or '' for a token bound to every
		// team; names are unique per team, which UNIQUE(owner_ref, name)
		// enforces, so two concurrent creates of one name can't both land.
		// Times are unix nanoseconds, compared in Go, never by SQLite.
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			role TEXT NOT NULL,
			owner_ref TEXT NOT NULL DEFAULT '',
			created_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			secret_hash BLOB NOT NULL,
			UNIQUE (owner_ref, name)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_cluster_secrets_sandbox_id ON cluster_secrets(sandbox_id);`,
		// Reconcile and retention are ordered bounded scans. These composite
		// indexes avoid temp B-trees/full scans when the fleet has millions of
		// completed or pending secret lifecycle rows.
		`CREATE INDEX IF NOT EXISTS idx_cluster_secret_delete_outbox_retry
			ON cluster_secret_delete_outbox(updated_at, created_at, sandbox_id);`,
		`CREATE INDEX IF NOT EXISTS idx_cluster_secret_put_outbox_retry
			ON cluster_secret_put_outbox(updated_at, created_at, sandbox_id);`,
		`CREATE INDEX IF NOT EXISTS idx_cluster_secret_tombs_deleted
			ON cluster_secret_tombs(deleted_at, sandbox_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_audit_acl_updated
			ON sandbox_audit_acl(updated_at, sandbox_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_audit_acl_latest
			ON sandbox_audit_acl(sandbox_id, established_seq DESC);`,
		// The table primary key already indexes (sandbox_id, incarnation_id),
		// so remove the redundant duplicate index from earlier hardening drafts.
		`DROP INDEX IF EXISTS idx_sandbox_audit_acl_incarnation;`,
		// Retention shifts the audit index by byte offset: whole chunks below
		// the pruned prefix are deleted and the straddling ones trimmed.
		`CREATE INDEX IF NOT EXISTS idx_secret_audit_index_last_offset
			ON secret_audit_index(last_offset);`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_aliases_snapshot_name ON snapshot_aliases(snapshot_name);`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_aliases_facade ON snapshot_aliases(facade);`,
		`CREATE INDEX IF NOT EXISTS idx_request_idempotency_replay_until ON request_idempotency(replay_until);`,
		// Serves ListIdempotentRequests: a restart walks one scope's pending
		// rows by fingerprint without reading the (far more numerous) ready
		// rows that only wait out their replay window.
		`CREATE INDEX IF NOT EXISTS idx_request_idempotency_state ON request_idempotency(scope, state, fingerprint);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_source_sandbox_id ON sandbox_snapshots(source_sandbox_id);`,
		// Serves GetSnapshotsByImage (authorizing a snapshot's own image
		// when it is named directly) and HasActiveImageRef (the image
		// janitors must not remove an image a snapshot still holds).
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_image ON sandbox_snapshots(image);`,
		// Lookups by sandbox_id for ListCustomDomains and for the
		// attachCustomDomainsBulk join. The PK on hostname already covers
		// the ResolveCustomDomain hot path.
		`CREATE INDEX IF NOT EXISTS idx_sandbox_custom_domains_sandbox_id ON sandbox_custom_domains(sandbox_id);`,
		// pending_image_gc is the ledger the image janitor sweeps. Destroy
		// paths upsert ((engine, image), now); runPendingImageGC removes rows
		// whose scheduled_at is older than ImageBuildGCTTL once
		// HasActiveImageRef confirms nothing references the image. The key is
		// the PK so repeat destroys of sandboxes sharing an image collapse to
		// one row and the TTL clock resets to the most recent destroy.
		// engine is part of that identity: the same image reference can be
		// cached by more than one container engine on a node (a host mid
		// docker→containerd migration), the janitor has to remove it through
		// the engine that actually holds it, and removing it from the wrong
		// engine both fails to reclaim the disk and evicts a cache entry
		// someone else is using. Rows written before the column existed carry
		// '' and resolve to the host's configured engine.
		`CREATE TABLE IF NOT EXISTS pending_image_gc (
			engine TEXT NOT NULL DEFAULT '',
			image TEXT NOT NULL,
			scheduled_at DATETIME NOT NULL,
			PRIMARY KEY (engine, image)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_pending_image_gc_scheduled_at ON pending_image_gc(scheduled_at);`,
		// snapshot_registry_retirements is the obligation to remove the
		// registry copy of a deleted snapshot. The push reconciler writes a
		// plain `latest` tag the registry keeps forever, and another node
		// resolves a bare snapshot name to that tag, so without this a
		// deleted snapshot stayed bootable cluster-wide. Keyed by the
		// manifest (ref + digest): the copy is removed by digest, so a
		// re-created snapshot that pushed a new digest under the same tag is
		// untouched. Written in the same transaction as the row delete
		// (DeleteSnapshotRetiringRegistryCopy), or by a push that lands after
		// its row is gone. scheduled_at is when the next attempt is due.
		`CREATE TABLE IF NOT EXISTS snapshot_registry_retirements (
			registry_ref TEXT NOT NULL,
			digest TEXT NOT NULL,
			owner_ref TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			scheduled_at DATETIME NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (registry_ref, digest)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_registry_retirements_scheduled_at ON snapshot_registry_retirements(scheduled_at);`,
		// firecracker_tap_pool is the pre-populated network-slot pool for
		// the native Firecracker runtime. Each row is one "slot" — a
		// (TAP-device, host-IP, guest-IP, /30 CIDR, vsock-CID) tuple. The
		// daemon seeds the table at boot from SB_FIRECRACKER_TAP_BASE_CIDR
		// / SB_FIRECRACKER_TAP_POOL_SIZE; sandbox creates claim one slot,
		// destroys release it. The seed is idempotent (INSERT OR IGNORE
		// on tap_name PK) so warm restarts do not re-shuffle assignments.
		//
		// sandbox_id is NULL when the slot is free, set to the owning
		// sandbox when claimed. The partial unique index below enforces
		// exactly one allocated slot per sandbox — the load-bearing
		// idempotency primitive for the Firecracker boot path (mirrors
		// the host_port partial unique index in shape and purpose; see
		// pr-review.md §5 + plans/snapshot-clone-fast-boot.md).
		`CREATE TABLE IF NOT EXISTS firecracker_tap_pool (
			tap_name TEXT PRIMARY KEY,
			cidr TEXT NOT NULL,
			host_ip TEXT NOT NULL,
			guest_ip TEXT NOT NULL,
			vsock_cid INTEGER NOT NULL,
			sandbox_id TEXT,
			created_at DATETIME NOT NULL,
			allocated_at DATETIME
		);`,
		// Partial unique index — exactly one row per sandbox at a time.
		// Two concurrent Allocate calls race to UPDATE a free slot, and
		// the index rejects a second claim under the same sandbox_id.
		// SQLite's single writer serializes the contest; the index
		// guarantees correctness if a future change ever moves us off it.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_firecracker_tap_pool_sandbox
			ON firecracker_tap_pool(sandbox_id) WHERE sandbox_id IS NOT NULL;`,
		// vsock CIDs are globally unique per host (the AF_VSOCK guest_cid
		// space is host-flat). Unique-not-partial because every row carries
		// a non-null CID — the pool is pre-allocated with monotonic CIDs
		// starting at 3 (CIDs 0/1/2 are reserved by the virtio-vsock spec).
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_firecracker_tap_pool_vsock_cid
			ON firecracker_tap_pool(vsock_cid);`,
		// firecracker_vmm_pool is the Phase 4 warm-VMM pool: one row per
		// pre-spawned, snapshot-loaded, paused Firecracker process kept
		// ready to be PATCH'd onto a per-sandbox TAP + overlay and Resumed.
		// The row IS the slot's source of truth — status transitions live
		// here, not in goroutine state, so a daemon restart can rediscover
		// what's spawning vs. loaded vs. allocated without trawling /proc.
		//
		// Lifecycle (see plans/snapshot-clone-fast-boot.md §"Piece 4 — The
		// VMM pool" and the PR-A foundation plan):
		//
		//   INSERT 'spawning' → 'loaded'    (refill goroutine, PR 4-B)
		//                     → 'released'  (spawner failed)
		//   'loaded'          → 'allocated' (sandbox create claims it)
		//   'allocated'       → 'released'  (sandbox destroyed)
		//   'released'        → row deleted (GC sweep after TTL)
		//
		// sandbox_id is NULL except in 'allocated'. The partial unique
		// index below enforces exactly one allocated slot per sandbox —
		// the load-bearing idempotency primitive for the snapshot-clone
		// boot path, mirroring firecracker_tap_pool's idx_..._sandbox in
		// shape and purpose (pr-review.md §5).
		//
		// template_id is the snapshot lineage, not a foreign key
		// constraint — a soft reference so the template-GC sweep can
		// proceed while loaded slots remain in flight; the pool GC drops
		// stragglers separately.
		`CREATE TABLE IF NOT EXISTS firecracker_vmm_pool (
			id TEXT PRIMARY KEY,
			template_id TEXT NOT NULL,
			status TEXT NOT NULL,
			sandbox_id TEXT,
			api_socket TEXT NOT NULL DEFAULT '',
			run_dir TEXT NOT NULL DEFAULT '',
			vsock_cid INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			loaded_at DATETIME,
			allocated_at DATETIME,
			released_at DATETIME,
			last_error TEXT NOT NULL DEFAULT ''
		);`,
		// Partial unique on sandbox_id — exactly one 'allocated' row per
		// sandbox at a time. Two concurrent Allocate calls race to UPDATE
		// a free 'loaded' row, and the index rejects a second claim under
		// the same sandbox_id. SQLite's single writer serializes the
		// contest; the index keeps correctness if a future change moves
		// us off it. Mirrors idx_firecracker_tap_pool_sandbox exactly.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_firecracker_vmm_pool_sandbox
			ON firecracker_vmm_pool(sandbox_id) WHERE sandbox_id IS NOT NULL;`,
		// Compound index on (template_id, status) drives the two hot
		// reads: "give me one loaded row for this template" (Allocate)
		// and "how many non-released rows does this template have?"
		// (refill goroutine in PR 4-B). Without this, both become full
		// scans once the pool grows past a handful of slots.
		`CREATE INDEX IF NOT EXISTS idx_firecracker_vmm_pool_template_status
			ON firecracker_vmm_pool(template_id, status);`,
		// container_netns_slots is the pre-populated network-namespace pool for
		// the containerd engine (Phase 2). Each row is one slot that moves
		// free → reserved → realized → adopted under the FSM in
		// plans/containerd-engine.md §4. CNI ADD/DEL and netns creation live
		// in internal/network/netns/host.go; this table is the bookkeeping
		// substrate (mirrors firecracker_tap_pool's role for Firecracker).
		`CREATE TABLE IF NOT EXISTS container_netns_slots (
			slot_id TEXT PRIMARY KEY,
			netns_path TEXT NOT NULL DEFAULT '',
			container_ip TEXT NOT NULL DEFAULT '',
			sandbox_id TEXT,
			state TEXT NOT NULL DEFAULT 'free',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_container_netns_slots_sandbox
			ON container_netns_slots(sandbox_id) WHERE sandbox_id IS NOT NULL;`,
		// Partial index on released_at keeps the GC sweep cheap even when
		// the steady-state count of released rows is zero. Predicate is
		// the GC selector verbatim so SQLite can use the index without a
		// post-filter.
		`CREATE INDEX IF NOT EXISTS idx_firecracker_vmm_pool_released_at
			ON firecracker_vmm_pool(released_at) WHERE status = 'released';`,
		// firecracker_templates is the Phase 2 catalogue: one row per
		// pre-built rootfs.ext4 the operator has registered via
		// POST /v1/templates. The build is async — the row lands in
		// status='pending' first and the background goroutine transitions
		// it to 'ready' (with rootfs_size_bytes populated and ready_at
		// stamped) or 'failed' (with last_error). The GC sweep drops rows
		// that are no longer referenced by any sandbox and have been idle
		// past FirecrackerTemplateGCTTL — see ListGCEligibleTemplates.
		`CREATE TABLE IF NOT EXISTS firecracker_templates (
			id TEXT PRIMARY KEY,
			image TEXT NOT NULL,
			status TEXT NOT NULL,
			rootfs_path TEXT NOT NULL DEFAULT '',
			rootfs_size_bytes INTEGER NOT NULL DEFAULT 0,
			min_size_mib INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			ready_at DATETIME,
			snapshot_memory_path TEXT NOT NULL DEFAULT '',
			snapshot_state_path TEXT NOT NULL DEFAULT '',
			snapshot_size_bytes INTEGER NOT NULL DEFAULT 0,
			snapshot_checksum TEXT NOT NULL DEFAULT '',
			snapshot_vsock_cid INTEGER NOT NULL DEFAULT 0,
			snapshot_error TEXT NOT NULL DEFAULT '',
			has_snapshot INTEGER NOT NULL DEFAULT 0,
			has_overlay INTEGER NOT NULL DEFAULT 0
		);`,
		// Drives the GC sweep's "find rows older than X" query without a
		// full scan once the catalogue grows beyond a handful of entries.
		`CREATE INDEX IF NOT EXISTS idx_firecracker_templates_updated_at
			ON firecracker_templates(updated_at);`,
		// wasm_modules mirrors firecracker_templates for WASM module catalogue
		// (plans/wasm-runtime.md Phase 6). One row per (owner, catalogue id).
		`CREATE TABLE IF NOT EXISTS wasm_modules (
			id TEXT NOT NULL,
			module_ref TEXT NOT NULL,
			status TEXT NOT NULL,
			module_path TEXT NOT NULL DEFAULT '',
			module_size_bytes INTEGER NOT NULL DEFAULT 0,
			digest TEXT NOT NULL DEFAULT '',
			entrypoint TEXT NOT NULL DEFAULT '_start',
			has_warm INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			-- Tenant that owns the catalogue row. "" is an operator-published
			-- module: readable by every tenant, writable only by the operator.
			-- A validated user token stamps its OwnerRef here, and list/get/
			-- delete fence on it so one tenant cannot see, use or remove
			-- another's module (and its registry ref / host path).
			owner_ref TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			ready_at DATETIME,
			-- A catalogue id is unique per owner, not per host: the id defaults
			-- to the module's content digest, so two tenants registering the
			-- same bytes must each get their own row rather than a conflict
			-- that also confirms the other holds them. The owner leads the key
			-- so the own-then-operator lookup is two probes of one index.
			PRIMARY KEY (owner_ref, id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_updated_at
			ON wasm_modules(updated_at);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_status_ref
			ON wasm_modules(status, module_ref);`,
		// Cache GC probes catalogued digests by content digest every sweep; without
		// this index that degrades to a full wasm_modules scan per cache file at
		// large cache/catalogue sizes (codex P1).
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_digest
			ON wasm_modules(digest) WHERE digest <> '';`,
		// wasm_state_kv backs the durable host-KV capability (§4.6).
		`CREATE TABLE IF NOT EXISTS wasm_state_kv (
			sandbox_id TEXT NOT NULL,
			key TEXT NOT NULL,
			value BLOB NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (sandbox_id, key)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_state_kv_sandbox
			ON wasm_state_kv(sandbox_id);`,
		// wasm_checkpoint_pushes tracks AOCR push history for keep-last-N (§4.8).
		//
		// Deliberate deviation from plan §4.8's "reuse sandbox_snapshots" note:
		// sandbox_snapshots models user-invoked, named snapshots (one row per
		// snapshot name, surfaced over the snapshot API). This table instead
		// records the *rolling, automatic* boundary-checkpoint pushes a durable
		// WASM sandbox emits on drain/periodic cadence — unnamed, content-addressed
		// by digest, and pruned to keep-last-N. Folding both into sandbox_snapshots
		// would mean a type discriminator column plus snapshot-API rows the user
		// never asked for. Kept separate on purpose; revisit if the two histories
		// ever need to share retention/GC machinery.
		`CREATE TABLE IF NOT EXISTS wasm_checkpoint_pushes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			sandbox_id TEXT NOT NULL,
			incarnation_id TEXT NOT NULL DEFAULT '',
			registry_ref TEXT NOT NULL,
			digest TEXT NOT NULL,
			pushed_at DATETIME NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_checkpoint_pushes_sandbox
			ON wasm_checkpoint_pushes(sandbox_id, pushed_at DESC);`,
		// account_mappings records the identities resolved by the optional
		// fleet control plane (managed builds only). owner_ref is the stable
		// account key stamped onto sandboxes; external_id is informational.
		// Empty on the open-source build — nothing writes here unless a
		// validator is wired. first_seen/last_seen bound an account's activity
		// window for the managed side without the open-source code needing to
		// know what they mean.
		`CREATE TABLE IF NOT EXISTS account_mappings (
			owner_ref TEXT PRIMARY KEY,
			external_id TEXT NOT NULL DEFAULT '',
			first_seen DATETIME NOT NULL,
			last_seen DATETIME NOT NULL
		);`,
		// volumes holds first-class platform-volume objects. The backing
		// storage (S3 prefix / NFS dir) is derived deterministically from
		// (tenant, name), so this table is metadata only. The unique index on
		// (tenant, name) is the isolation + idempotency boundary: two tenants
		// may share a name, one tenant may not duplicate it.
		`CREATE TABLE IF NOT EXISTS volumes (
				id TEXT PRIMARY KEY,
				tenant TEXT NOT NULL,
				name TEXT NOT NULL,
				backend TEXT NOT NULL,
				source TEXT NOT NULL DEFAULT '',
				created_at DATETIME NOT NULL
			);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_volumes_tenant_name ON volumes(tenant, name);`,
		`CREATE INDEX IF NOT EXISTS idx_volumes_tenant ON volumes(tenant);`,
		// volume_attachments is the indexed live-reference table for platform
		// volumes. It avoids decrypting every sandbox_mounts row when Daytona
		// delete asks whether a volume is still attached. FK cascade removes
		// attachments when a sandbox is destroyed; volumes cannot be deleted
		// while this table still has rows for the volume.
		`CREATE TABLE IF NOT EXISTS volume_attachments (
				tenant TEXT NOT NULL,
				volume_id TEXT NOT NULL,
				sandbox_id TEXT NOT NULL,
				incarnation_id TEXT NOT NULL,
				target TEXT NOT NULL,
				source TEXT NOT NULL,
				created_at DATETIME NOT NULL,
				PRIMARY KEY (tenant, volume_id, sandbox_id, target),
				FOREIGN KEY (volume_id) REFERENCES volumes(id) ON DELETE CASCADE,
				FOREIGN KEY (sandbox_id) REFERENCES sandboxes(id) ON DELETE CASCADE
			);`,
		`CREATE INDEX IF NOT EXISTS idx_volume_attachments_volume ON volume_attachments(tenant, volume_id);`,
		`CREATE INDEX IF NOT EXISTS idx_volume_attachments_sandbox ON volume_attachments(sandbox_id);`,
		// pending_volume_deletions is the durable cleanup ledger. The request
		// path writes this before deleting the user-visible volume row so a
		// backend cleanup/reconcile loop always has the exact coordinates.
		`CREATE TABLE IF NOT EXISTS pending_volume_deletions (
				volume_id TEXT PRIMARY KEY,
				tenant TEXT NOT NULL,
				name TEXT NOT NULL,
				backend TEXT NOT NULL,
				source TEXT NOT NULL,
				created_at DATETIME NOT NULL
			);`,
		`CREATE INDEX IF NOT EXISTS idx_pending_volume_deletions_created_at ON pending_volume_deletions(created_at);`,
		// pending_egress_rule_clears is the durable cleanup ledger for the
		// host egress rules (CIDR rule sets, the hold DROP) a container
		// sandbox leaves at an IP: written before the sandbox lets go of the
		// address (stop, destroy, a runtime found gone or moved) and deleted
		// once the rules are confirmed gone. It is keyed by where the rules
		// live (the engine's rule scope and the IP), not by sandbox, and has
		// no foreign key: the rules outlive the row and the process, and the
		// IP's next owner has to find them, since rules of the same IP share
		// specs (the allowlist catch-all, the hold) and an old ACCEPT left
		// above the new owner's DROP would let it out.
		`CREATE TABLE IF NOT EXISTS pending_egress_rule_clears (
				scope TEXT NOT NULL,
				ip TEXT NOT NULL,
				sandbox_id TEXT NOT NULL,
				rules_json TEXT NOT NULL DEFAULT '',
				hold INTEGER NOT NULL DEFAULT 0,
				created_at DATETIME NOT NULL,
				updated_at DATETIME NOT NULL,
				PRIMARY KEY (scope, ip)
			);`,
	}
	stmts = append(stmts, identitySchema...)

	// Additive migrations for sandboxes columns introduced after the original
	// schema landed. Each ALTER TABLE is run unconditionally; SQLite returns
	// "duplicate column name" when the column already exists, which we
	// swallow so cold installs (where CREATE TABLE above already includes
	// the column) and warm upgrades (where the column is new) both succeed.
	migrations := []string{
		`ALTER TABLE sandboxes ADD COLUMN ssh_public_key TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN stop_if_idle_for_ns INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN destroy_if_idle_for_ns INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN stop_at_age_ns INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN destroy_at_age_ns INTEGER NOT NULL DEFAULT 0;`,
		// Per-sandbox owner-death policy. Empty/none means orphan on owner
		// death; "recreate" opts into best-effort cluster recreation.
		`ALTER TABLE sandboxes ADD COLUMN failover_policy TEXT NOT NULL DEFAULT '';`,
		// Per-sandbox OCI runtime selector (runc / runsc). Pre-migration rows
		// get '' and resolve to the host default at start time; new sandboxes
		// always store the resolved value so the choice cannot drift across
		// host restarts.
		`ALTER TABLE sandboxes ADD COLUMN runtime TEXT NOT NULL DEFAULT '';`,
		// GPU configuration as a JSON blob. Empty string means no GPU was
		// requested. Stored as JSON to avoid schema churn as GPU options grow.
		`ALTER TABLE sandboxes ADD COLUMN gpus_json TEXT NOT NULL DEFAULT '';`,
		// AES-GCM-sealed RegistryAuth (server, username, password) from the
		// create request. Empty blob means no credentials were supplied (public
		// registry). Sealed bytes only; the encryption key never touches this
		// table. Required for cluster failover to re-pull private images on a
		// new owner — the runtime layer drops creds after the initial pull.
		`ALTER TABLE sandboxes ADD COLUMN registry_auth_sealed BLOB NOT NULL DEFAULT X'';`,
		// AES-GCM-sealed toolbox token. This migration is required for warm
		// upgrades because CREATE TABLE IF NOT EXISTS does not add the column to
		// a pre-hardening sandboxes table.
		`ALTER TABLE sandboxes ADD COLUMN toolbox_token_sealed BLOB NOT NULL DEFAULT X'';`,
		// Pre-hardening databases already have cluster_secrets, so its new fence
		// must also be additive rather than relying on CREATE TABLE IF NOT EXISTS.
		`ALTER TABLE cluster_secrets ADD COLUMN seal_generation INTEGER NOT NULL DEFAULT 0;`,
		// Per-recipient copy provenance for the delete outbox (see the DDL).
		// Rows written before this column fall back to the row-wide
		// created_at, which is what the fence used to compare against.
		`ALTER TABLE cluster_secret_delete_outbox ADD COLUMN recipient_provenance_json TEXT NOT NULL DEFAULT '';`,
		// Protocol of an exposed port: "http" (Caddy HTTP reverse proxy,
		// historical behavior), "tcp" (caddy-l4 listener at host_port), or
		// "tls" (caddy-l4 SNI route on the shared TLS listener).
		`ALTER TABLE exposed_ports ADD COLUMN protocol TEXT NOT NULL DEFAULT 'http';`,
		// Parent-host TCP port reserved for protocol="tcp" exposures from the
		// configured pool. Zero for http/tls. The partial unique index below
		// rejects two reservations on the same host_port without preventing
		// many rows at the default 0.
		`ALTER TABLE exposed_ports ADD COLUMN host_port INTEGER NOT NULL DEFAULT 0;`,
		// Visibility of an exposed port (A2): "public" (anyone with the URL,
		// every row from before this column) or "token" (the URL needs a
		// sandbox token). Read on the ingress path from the sandbox row the
		// warm cache already loads, so it adds no query.
		`ALTER TABLE exposed_ports ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public';`,
		// Backend coordinate frozen at volume-creation time. Pre-migration rows
		// get '' and fall back to recomputing the source from current operator
		// config; new volumes store the resolved location so delete/reclaim
		// targets exactly what was created even if config later changes.
		`ALTER TABLE volumes ADD COLUMN source TEXT NOT NULL DEFAULT '';`,
		// delete_with_sandbox (plans/agent-sandbox-feature-parity.md V1): the
		// volume goes, row and bytes, once its last attachment does. 0 on every
		// pre-migration row, which keeps those volumes as they always were.
		`ALTER TABLE volumes ADD COLUMN delete_with_sandbox INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_bytes_in INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_bytes_out INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_bytes_in_limit INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_bytes_out_limit INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_quota_exceeded INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN net_quota_exceeded_at DATETIME;`,
		// Snapshot-from-image columns. Pre-existing rows (committed from a
		// running sandbox) get zero values, which scanSnapshot decodes as
		// "no extra metadata" — preserving the legacy shape.
		`ALTER TABLE sandbox_snapshots ADD COLUMN entrypoint_json TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN region_id TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN cpu REAL NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN memory_mb INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN disk_gb INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN gpu REAL NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN image_distribution_mode TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN image_digest TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN image_registry_ref TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN image_verified_at DATETIME;`,
		// Background-push lifecycle for the SB_SNAPSHOT_PUSH_ENABLED feature.
		// Default 'active' so warm-upgrade rows (created before this feature
		// existed) are treated as terminal — the reconciler ignores them.
		// New rows that need push start at 'pending' and transition through
		// 'pushing' to 'active' or 'error'.
		`ALTER TABLE sandbox_snapshots ADD COLUMN push_state TEXT NOT NULL DEFAULT 'active';`,
		`ALTER TABLE sandbox_snapshots ADD COLUMN push_error TEXT NOT NULL DEFAULT '';`,
		// Tenant that owns the snapshot. A snapshot outlives its source
		// sandbox, so owner scoping cannot be derived from the source row
		// after that row is destroyed; the owner has to live on the snapshot
		// itself. Pre-migration rows are backfilled from a still-existing
		// source sandbox after this loop (backfillSnapshotOwners).
		`ALTER TABLE sandbox_snapshots ADD COLUMN owner_ref TEXT NOT NULL DEFAULT '';`,
		// Demand-following warm-pool depth (W2): max_depth 0 is a fixed
		// depth, so an entry stored before the columns keeps its meaning.
		`ALTER TABLE warm_pools ADD COLUMN min_depth INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE warm_pools ADD COLUMN max_depth INTEGER NOT NULL DEFAULT 0;`,
		// What a pool does when its image changes (W3); '' reads as
		// replace_now, the behaviour before the column.
		`ALTER TABLE warm_pools ADD COLUMN on_image_change TEXT NOT NULL DEFAULT '';`,
		// auto_import_pending is set when the post-pull AOCR auto-import
		// (F21) failed and a background reconciler should retry. It is
		// local-node bookkeeping only — never replicated, never user-visible.
		// The partial index below makes the reconciler scan cheap even when
		// the steady-state count of pending rows is zero.
		`ALTER TABLE sandboxes ADD COLUMN auto_import_pending INTEGER NOT NULL DEFAULT 0;`,
		// serverless opts the sandbox into HTTP-wake behavior (see
		// models.Lifecycle.Serverless). wake_armed is internal-only
		// bookkeeping: it tracks whether the sandbox is currently stopped
		// in a state where the next inbound HTTP request should
		// transparently start it back up. Manual StopSandbox clears the
		// flag; lifecycle-driven and involuntary stops set it when
		// serverless is true. Defaults are 0 so warm-upgrade rows behave
		// exactly as before.
		`ALTER TABLE sandboxes ADD COLUMN serverless INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN wake_armed INTEGER NOT NULL DEFAULT 0;`,
		// Phase 2 — Firecracker template lineage. Default '' so warm-upgrade
		// rows (including every Docker sandbox) read as "no template
		// reference" without further migration. The partial index below is
		// what the template GC uses to answer "is anyone still using this
		// template?" without scanning the whole sandboxes table.
		`ALTER TABLE sandboxes ADD COLUMN template_id TEXT NOT NULL DEFAULT '';`,
		// Phase 3 — snapshot-clone fast-boot columns. All default to the
		// "no snapshot" zero values so a warm-upgraded Phase 2 row reads as
		// HasSnapshot=false and the runtime falls back to cold-boot. The
		// snapshot phase writes them via UpdateTemplateSnapshotReady once
		// snapshot.memory + snapshot.state are on disk.
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_memory_path TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_state_path TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_size_bytes INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_checksum TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_vsock_cid INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE firecracker_templates ADD COLUMN snapshot_error TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN has_snapshot INTEGER NOT NULL DEFAULT 0;`,
		// Phase 3 PR-B — per-sandbox overlay drive plumbing. has_overlay on
		// templates lets the runtime reject snapshot-load+overlay requests
		// against PR-A templates (which lack the placeholder drive in their
		// snapshot state) with a clear "rebuild template" error rather than
		// failing mid-PATCH. overlay_size_gb on sandboxes is mirrored from
		// the create request so the runtime cleanup path knows whether
		// overlay.ext4 was allocated in the per-sandbox runDir.
		`ALTER TABLE firecracker_templates ADD COLUMN has_overlay INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN overlay_size_gb INTEGER NOT NULL DEFAULT 0;`,
		// Phase 6 PR 6-B.1 — background push of Firecracker template
		// artifacts to AOCR. Mirrors the sandbox_snapshots push_state
		// migration above (ALTER ... ADD push_state at line ~444). Default
		// 'active' so warm-upgrade rows (built before this feature existed)
		// are treated as terminal — the reconciler ignores them. New rows
		// that need push start at 'pending' and transition through
		// 'pushing' to 'active' or 'error'. registry_ref + push_digest are
		// populated on success and read by PR 6-B.2's consumer-side pull.
		`ALTER TABLE firecracker_templates ADD COLUMN push_state TEXT NOT NULL DEFAULT 'active';`,
		`ALTER TABLE firecracker_templates ADD COLUMN push_error TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN registry_ref TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE firecracker_templates ADD COLUMN push_digest TEXT NOT NULL DEFAULT '';`,
		// Per-custom-domain target port — 0 keeps the legacy toolbox-port
		// behavior for rows attached before this column existed, so the
		// upgrade is silent.
		`ALTER TABLE sandbox_custom_domains ADD COLUMN target_port INTEGER NOT NULL DEFAULT 0;`,
		// Fleet control plane (managed builds). owner_ref is the account key a
		// sandbox is attributed to; empty means operator/PAT-created (the only
		// possibility on the open-source build, where no validator resolves
		// user tokens). fleet_suspended marks a sandbox stopped by a standing
		// directive so recovery can restart exactly those — distinguishing a
		// fleet-suspend from an operator/user stop. Both default to the
		// open-source baseline so warm upgrades are silent.
		`ALTER TABLE sandboxes ADD COLUMN owner_ref TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN fleet_suspended INTEGER NOT NULL DEFAULT 0;`,
		// Durability class (plans/wasm-runtime.md D7). Pre-migration rows default
		// to passivatable — container/VM runtimes survive restarts natively.
		// durability is a shared concept (every runtime declares one) so it lives
		// on the sandboxes row.
		`ALTER TABLE sandboxes ADD COLUMN durability TEXT NOT NULL DEFAULT 'passivatable';`,
		// The columns below are WASM-only: they are empty for docker/firecracker
		// rows. They live on the shared sandboxes row (rather than a 1:1
		// wasm_sandbox_state side-table) for phase 1 because reconcile, the
		// failover/clone-generation fencing path, and rehydrate all read them on
		// the hot list/scan path, and a per-row LEFT JOIN there is not worth it at
		// this column count. Empty TEXT columns are ~free in SQLite. If the
		// WASM-specific column set keeps growing, migrate these into a side-table
		// keyed by sandbox_id (same shape as wasm_state_kv). Note module_ref
		// overlaps the image column (the start path falls back to image when
		// module_ref is empty) and clone_generation mirrors the toolboxd clonegen
		// token.
		`ALTER TABLE sandboxes ADD COLUMN module_ref TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN module_digest TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN checkpoint_path TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN clone_generation TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN wasm_registry_ref TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN wasm_registry_digest TEXT NOT NULL DEFAULT '';`,
		// Exact live-lifecycle pointer. Retained audit ACLs intentionally allow
		// many incarnations per sandbox ID, so timestamp ordering is not a safe
		// substitute for this association (wall clocks can move backwards).
		`ALTER TABLE sandboxes ADD COLUMN audit_incarnation_id TEXT NOT NULL DEFAULT '';`,
		// Selective-egress CIDR policy (E2B network.allowOut / denyOut). JSON
		// arrays so the start/reconcile paths can reinstall the host-firewall
		// rules after a restart, the same way network_block_all is reapplied.
		// Empty '[]' for every pre-migration row and the no-policy common path.
		`ALTER TABLE sandboxes ADD COLUMN network_allow_out_json TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE sandboxes ADD COLUMN network_deny_out_json TEXT NOT NULL DEFAULT '[]';`,
		// allow_public_traffic gates public exposure (E2B network.allowPublicTraffic).
		// Defaults to 1 (public allowed) so every pre-migration row keeps its
		// current behaviour; 0 makes ExposePort refuse to install a public route.
		`ALTER TABLE sandboxes ADD COLUMN allow_public_traffic INTEGER NOT NULL DEFAULT 1;`,
		// mask_request_host rewrites the upstream Host header on exposed HTTP
		// ports (E2B network.maskRequestHost). Empty '' for every pre-migration
		// row and the common no-mask path = pass through whatever the route
		// would otherwise send.
		`ALTER TABLE sandboxes ADD COLUMN mask_request_host TEXT NOT NULL DEFAULT '';`,
		// engine records which host container daemon owns lifecycle for this
		// row (dockerd vs native containerd). Defaults to docker so every
		// pre-migration row keeps routing through the dockerd driver after
		// SB_CONTAINER_ENGINE=containerd lands on the node.
		`ALTER TABLE sandboxes ADD COLUMN engine TEXT NOT NULL DEFAULT 'docker';`,
		// tenant_id is the isolate-group key (plans/isolate-runtime.md §2.1):
		// runtime=isolate sandboxes with the same tenant share one workerd
		// process, so restart reconcile and failover must rebuild the same
		// grouping. Empty is the null tenant — every pre-migration row and
		// every sandbox whose group key fell back to the authenticated
		// identity (NOT NULL DEFAULT '' rather than NULL, matching owner_ref:
		// empty-string sentinels keep scanSandbox free of NullString
		// plumbing). Unused by other runtimes today.
		`ALTER TABLE sandboxes ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';`,
		// Why the sandbox is in its current status (models.StatusReason*) and
		// the exit code behind it (plans/agent-sandbox-feature-parity.md L2).
		// '' and NULL for every pre-migration row: "nothing recorded", which
		// is the truth for a stop that happened before the column existed.
		// exit_code is nullable because 0 is a real exit code.
		`ALTER TABLE sandboxes ADD COLUMN status_reason TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandboxes ADD COLUMN exit_code INTEGER;`,
		// Restart on failure (L1): the lifecycle flag, then the backoff
		// state. The state is stored rather than held in memory so a daemon
		// restart keeps a crash-looping sandbox's backoff instead of
		// restarting it at full speed after every daemon restart. restart_at
		// is NULL when no restart is pending.
		`ALTER TABLE sandboxes ADD COLUMN restart_on_failure INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN restart_failures INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN restart_at DATETIME;`,
		`ALTER TABLE sandboxes ADD COLUMN last_restarted_at DATETIME;`,
		// Destroy after the main program exits (L5): the lifecycle timer, and
		// when the sweep saw the program end. The exit is stored, not kept in
		// memory, so the timer survives a daemon restart; NULL while the
		// program runs.
		`ALTER TABLE sandboxes ADD COLUMN destroy_after_exit_for_ns INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE sandboxes ADD COLUMN program_exited_at DATETIME;`,
		// Sandbox token revoke (pkg/sandboxtoken): the unix second before
		// which every token issued for this sandbox is refused. 0 for every
		// pre-migration row: nothing was ever revoked. It only moves forward
		// (Upsert and RevokeSandboxTokens keep the larger value), so a
		// whole-row write from a read taken before a revoke cannot undo it.
		`ALTER TABLE sandboxes ADD COLUMN tokens_not_before INTEGER NOT NULL DEFAULT 0;`,
		// Which run of the sandbox the row describes: one more each time a
		// write moves it to started (Upsert). An exit read from toolboxd is
		// stored only for the run it was asked of (RecordProgramExit), so a
		// reply that comes back after a stop and a start cannot mark the new
		// run exited (review 2 finding 10). 0 on every pre-migration row; the
		// next start makes it 1.
		`ALTER TABLE sandboxes ADD COLUMN run_generation INTEGER NOT NULL DEFAULT 0;`,
		// A failed cluster create whose rollback could not finish (its
		// destroy needs the Raft leader, and there was none) leaves a local
		// row the client was told is gone. 1 keeps the ownership replay from
		// publishing it and tells reconcile to destroy it (plan item C5). Only MarkSandboxRollbackPending writes
		// it, and Create and Upsert never do: a whole-row write from a read
		// taken before the mark must not clear it. 0 on every existing row.
		`ALTER TABLE sandboxes ADD COLUMN rollback_pending INTEGER NOT NULL DEFAULT 0;`,
		// Checkpoint pushes are async and outlive their sandbox: without the
		// lifecycle they were started for, a push that lands after the id is
		// reused writes the old incarnation's artifact into the new one.
		`ALTER TABLE wasm_checkpoint_pushes ADD COLUMN incarnation_id TEXT NOT NULL DEFAULT '';`,
		// The image janitor used to remove every scheduled image through the
		// docker driver regardless of which engine built or pulled it.
		`ALTER TABLE pending_image_gc ADD COLUMN engine TEXT NOT NULL DEFAULT '';`,
		// push_claimed_at turns the 'pushing' state into an expiring lease.
		// The reconcilers exclude 'pushing' rows so two ticks cannot push the
		// same artifact; without a claim timestamp a crash (or a cancelled
		// context) between the claim and its terminal state left the row
		// permanently invisible to the reconciler and the artifact
		// permanently undistributed.
		`ALTER TABLE sandbox_snapshots ADD COLUMN push_claimed_at DATETIME;`,
		`ALTER TABLE firecracker_templates ADD COLUMN push_claimed_at DATETIME;`,
		// A sandbox that references egress profiles stores its effective
		// allow list (inline plus every profile's) in
		// sandboxes.network_allow_out_json, which every enforcement path
		// already reads, and its inline list here for GET and policy
		// replays. Empty means no profiles: the row's list is the inline one.
		`ALTER TABLE sandbox_egress ADD COLUMN inline_allow_json TEXT NOT NULL DEFAULT '';`,
		// Phase 3 method and path rules (plans/egress-domain-filtering.md
		// §5.9). inspect_ca records that the sandbox was created trusting the
		// node's CA, the one thing a later policy change can't add: a live
		// PUT may add an inspect rule only when it is set. It only ever turns
		// on, since the bundle stays mounted for the container's life.
		`ALTER TABLE sandbox_egress ADD COLUMN rules_json TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE sandbox_egress ADD COLUMN inspect_ca INTEGER NOT NULL DEFAULT 0;`,
		// The env keys a create withheld from the sandbox for credential
		// injection (P3-2): the sandbox holds placeholders for them, so a
		// later inject rule may use them, while any other key is already in
		// the sandbox's hands. Set once at create.
		`ALTER TABLE sandbox_egress ADD COLUMN withheld_env_json TEXT NOT NULL DEFAULT '';`,
		// The host enforcement that may be in place for the sandbox (a
		// gateway attachment, CIDR rule sets), as opposed to the stored
		// (desired) policy on the sandbox row: a superset while a transition
		// is unfinished, so the next one tears down everything a partial
		// apply left behind (PR #622 review 3 findings 3 and 4). Empty: what
		// the stored policy installs.
		`ALTER TABLE sandbox_egress ADD COLUMN installed_egress_json TEXT NOT NULL DEFAULT '';`,
		// Facade-private attributes of a snapshot, opaque to the store the
		// same way sandbox_compat_state.state_json is: the Runloop facade
		// keeps a snapshot's name, metadata and commit message here, which
		// have no native column. It lives on the alias row rather than the
		// source sandbox's compat state because a snapshot outlives the
		// sandbox it was taken from.
		`ALTER TABLE snapshot_aliases ADD COLUMN state_json TEXT NOT NULL DEFAULT '';`,
		// Backfill an empty env row for every sandbox that predates the
		// "always write a row" rule above. Without it a warm upgrade cannot
		// tell an env-less sandbox from one whose sealed env was lost, and
		// the fail-loud read in loadEnv would refuse to start healthy
		// sandboxes. INSERT OR IGNORE keeps it idempotent across restarts.
		`INSERT OR IGNORE INTO sandbox_env (sandbox_id, sealed_blob, created_at)
			SELECT id, X'', CURRENT_TIMESTAMP FROM sandboxes;`,
		// Tenant owner for WASM catalogue rows (cross-tenant hardening). Warm
		// upgrade rows predate owner scoping; they backfill to "" (operator-
		// published, readable by all) which preserves the pre-migration
		// behaviour for existing modules while new rows carry their creator's
		// owner_ref.
		`ALTER TABLE wasm_modules ADD COLUMN owner_ref TEXT NOT NULL DEFAULT '';`,
		// Owner of the snapshot a snapshot_aliases row points at. Added here so
		// the column exists on every upgrade path before any alias read; the
		// full rebuild (with the composite FK) happens in migrateSnapshotOwnerPK.
		`ALTER TABLE snapshot_aliases ADD COLUMN owner_ref TEXT NOT NULL DEFAULT '';`,
	}
	// Both lists above are the legacy steps 1 and 2 of the numbered schema
	// history (schema_migrations.go), which also refuses a database a newer
	// build has made one-way changes to before running anything. Do not
	// grow them: a schema change is a new entry in newerSchemaMigrations.
	schema := append(legacySchemaMigrations(stmts, migrations, secretCipher), newer...)
	if err := migrateSchema(db, schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := validateCurrentSecretSchema(db); err != nil {
		db.Close()
		return nil, err
	}

	// SQLite materialized the DB file (and the WAL/SHM sidecars on the first
	// write) using the process umask — typically 0o644. Tighten to owner-only.
	// Sidecars may not exist on a fresh DB if no transaction has run yet;
	// ignore not-found and let the next writer create them with the now
	// owner-only directory mode protecting them in transit.
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			db.Close()
			return nil, fmt.Errorf("chmod db file %s: %w", p, err)
		}
	}

	rdb := db
	if !isMemorySQLitePath(path) {
		// Opened only after every migration above, so no reader can see a
		// half-migrated schema.
		rdb, err = sql.Open("sqlite3", sqliteReadDSN(path))
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("open sqlite read pool: %w", err)
		}
		rdb.SetMaxOpenConns(sqliteReadConns)
		rdb.SetMaxIdleConns(sqliteReadConns)
	}

	st := &Store{db: db, rdb: rdb, secretCipher: secretCipher, migrations: schema}
	if err := st.loadCellHolds(context.Background()); err != nil {
		if rdb != db {
			rdb.Close()
		}
		db.Close()
		return nil, err
	}
	return st, nil
}

const legacySecretMigrationBatchSize = 256

type legacySecretColumns struct {
	envJSON      bool
	toolboxToken bool
}

// migrateLegacyPlaintextSecrets upgrades the two secret columns that existed
// before secrets hardening. All sealing, side-row writes, plaintext scrubbing,
// and column drops share one transaction: a malformed row, encryption error,
// or DDL failure leaves the original schema and every plaintext value intact
// for a corrected retry. Rows are paged by the sandbox primary key so a large
// node does not hold every sandbox's secrets in memory during startup.
func migrateLegacyPlaintextSecrets(db *sql.DB, secretCipher *secrets.Cipher) (retErr error) {
	columns, err := inspectLegacySecretColumns(db)
	if err != nil {
		return err
	}
	if !columns.envJSON && !columns.toolboxToken {
		return nil
	}
	if secretCipher == nil {
		return errors.New("migrate legacy plaintext secrets: secret cipher is required")
	}

	// Scrub deleted/shortened record content before the transaction is
	// checkpointed into the main database. Reset this connection afterward so
	// the one-time upgrade does not add secure-delete overhead to normal GC.
	if _, err := db.Exec(`PRAGMA secure_delete = ON`); err != nil {
		return fmt.Errorf("enable secure delete for legacy secret migration: %w", err)
	}
	defer func() {
		if _, err := db.Exec(`PRAGMA secure_delete = OFF`); retErr == nil && err != nil {
			retErr = fmt.Errorf("disable secure delete after legacy secret migration: %w", err)
		}
	}()

	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy secret migration: %w", err)
	}
	defer tx.Rollback()

	migratedAt := time.Now().UTC()
	if columns.envJSON {
		if err := migrateLegacyEnvRows(ctx, tx, secretCipher, migratedAt); err != nil {
			return err
		}
	}
	if columns.toolboxToken {
		if err := migrateLegacyToolboxTokenRows(ctx, tx, secretCipher); err != nil {
			return err
		}
	}

	// Overwrite before DROP COLUMN so secure_delete clears both live cells and
	// discarded record content. The outer transaction still makes this atomic
	// with every sealed write.
	if columns.envJSON {
		if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET env_json = '{}'`); err != nil {
			return fmt.Errorf("scrub legacy sandbox env: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE sandboxes DROP COLUMN env_json`); err != nil {
			return fmt.Errorf("drop legacy sandbox env column: %w", err)
		}
	}
	if columns.toolboxToken {
		if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET toolbox_token = ''`); err != nil {
			return fmt.Errorf("scrub legacy toolbox tokens: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE sandboxes DROP COLUMN toolbox_token`); err != nil {
			return fmt.Errorf("drop legacy toolbox token column: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy secret migration: %w", err)
	}

	// WAL mode may leave the pre-migration database pages in the main file
	// until a checkpoint. Startup owns the only connection here, so force and
	// truncate the checkpoint before accepting requests.
	var busy, logFrames, checkpointedFrames int
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointedFrames); err != nil {
		return fmt.Errorf("checkpoint legacy secret migration: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("checkpoint legacy secret migration: database remained busy (%d WAL frames, %d checkpointed)", logFrames, checkpointedFrames)
	}
	return nil
}

func inspectLegacySecretColumns(db *sql.DB) (legacySecretColumns, error) {
	rows, err := db.Query(`PRAGMA table_info(sandboxes)`)
	if err != nil {
		return legacySecretColumns{}, fmt.Errorf("inspect legacy sandbox secret schema: %w", err)
	}
	defer rows.Close()

	var columns legacySecretColumns
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return legacySecretColumns{}, fmt.Errorf("scan legacy sandbox secret schema: %w", err)
		}
		switch name {
		case "env_json":
			columns.envJSON = true
		case "toolbox_token":
			columns.toolboxToken = true
		}
	}
	if err := rows.Err(); err != nil {
		return legacySecretColumns{}, fmt.Errorf("iterate legacy sandbox secret schema: %w", err)
	}
	return columns, nil
}

func migrateLegacyEnvRows(ctx context.Context, tx *sql.Tx, secretCipher *secrets.Cipher, migratedAt time.Time) error {
	afterID := ""
	for {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, env_json
			FROM sandboxes
			WHERE id > ?
			ORDER BY id
			LIMIT ?
		`, afterID, legacySecretMigrationBatchSize)
		if err != nil {
			return fmt.Errorf("read legacy sandbox env batch: %w", err)
		}
		type legacyEnvRow struct {
			id  string
			raw string
		}
		batch := make([]legacyEnvRow, 0, legacySecretMigrationBatchSize)
		for rows.Next() {
			var row legacyEnvRow
			if err := rows.Scan(&row.id, &row.raw); err != nil {
				rows.Close()
				return fmt.Errorf("scan legacy sandbox env: %w", err)
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate legacy sandbox env: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy sandbox env rows: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}

		for _, row := range batch {
			var env map[string]string
			if err := json.Unmarshal([]byte(row.raw), &env); err != nil {
				return fmt.Errorf("decode legacy sandbox env for %q: %w", row.id, err)
			}
			if len(env) == 0 {
				continue
			}
			incarnationID, err := envIncarnationForMigration(ctx, tx, row.id)
			if err != nil {
				return err
			}
			sealed, err := secretCipher.EncryptWithAAD([]byte(row.raw), secrets.EnvAAD(row.id, incarnationID))
			if err != nil {
				return fmt.Errorf("seal legacy sandbox env for %q: %w", row.id, err)
			}
			// Upsert, not insert: the schema backfill has already placed an
			// empty-seal row for every sandbox (so a missing row can mean
			// "lost"), and this migration fills in the real ciphertext.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO sandbox_env (sandbox_id, sealed_blob, created_at)
				VALUES (?, ?, ?)
				ON CONFLICT(sandbox_id) DO UPDATE SET
					sealed_blob = excluded.sealed_blob,
					created_at = excluded.created_at
			`, row.id, sealed, migratedAt); err != nil {
				return fmt.Errorf("store migrated sandbox env for %q: %w", row.id, err)
			}
		}
		afterID = batch[len(batch)-1].id
	}
}

// migratePendingImageGCKey widens pending_image_gc's primary key from (image)
// to (engine, image). It is a no-op once engine is part of the key, so warm
// restarts pay one PRAGMA. Existing rows keep engine=” — "whichever engine
// this host is configured with" — which is what they always implicitly meant.
func migratePendingImageGCKey(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(pending_image_gc)`)
	if err != nil {
		return fmt.Errorf("inspect pending_image_gc: %w", err)
	}
	engineInKey := false
	for rows.Next() {
		var (
			cid, notNull, pk int
			name, colType    string
			dflt             sql.NullString
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("scan pending_image_gc column: %w", err)
		}
		if name == "engine" && pk > 0 {
			engineInKey = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate pending_image_gc columns: %w", err)
	}
	rows.Close()
	if engineInKey {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin pending_image_gc key migration: %w", err)
	}
	defer tx.Rollback()
	stmts := []string{
		`CREATE TABLE pending_image_gc_rekeyed (
			engine TEXT NOT NULL DEFAULT '',
			image TEXT NOT NULL,
			scheduled_at DATETIME NOT NULL,
			PRIMARY KEY (engine, image)
		);`,
		`INSERT OR IGNORE INTO pending_image_gc_rekeyed (engine, image, scheduled_at)
			SELECT COALESCE(engine, ''), image, scheduled_at FROM pending_image_gc;`,
		`DROP TABLE pending_image_gc;`,
		`ALTER TABLE pending_image_gc_rekeyed RENAME TO pending_image_gc;`,
		`CREATE INDEX IF NOT EXISTS idx_pending_image_gc_scheduled_at ON pending_image_gc(scheduled_at);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("migrate pending_image_gc key %q: %w", stmt, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit pending_image_gc key migration: %w", err)
	}
	return nil
}

// sandboxNameIndexDDL makes sandbox names unique per owner. The empty name
// is allowed many times (sandboxes created without a name). An empty
// owner_ref is the operator namespace, so operator names stay unique among
// themselves.
// Daytona, the v1 ?name= lookup and the aerolvm CLI resolve names through it.
const sandboxNameIndexDDL = `CREATE UNIQUE INDEX IF NOT EXISTS idx_sandboxes_name ON sandboxes(owner_ref, name) WHERE name <> '';`

// sandboxNameLookupIndexDDL serves the create-time check that a new id is not
// another sandbox's name (sandboxIDTakenAsNameSQL). idx_sandboxes_name leads
// with owner_ref and cannot answer a name-only lookup, so without this index
// every create scanned the whole table: create p50 grew by about 0.1 ms per
// 1,000 rows (3.4 ms at 30,000; BenchmarkStoreCreate). Not unique: owners
// may share a name. Building it on an existing database is a one-time cost
// at the first start after upgrade.
const sandboxNameLookupIndexDDL = `CREATE INDEX IF NOT EXISTS idx_sandboxes_name_lookup ON sandboxes(name) WHERE name <> '';`

// sandboxIDTakenAsNameSQL finds another sandbox whose name equals a new id.
// It repeats the partial index's condition (the name is not empty) so SQLite
// may use the index: a bound parameter alone does not prove it. The caller
// only runs it for a non-empty id, so the extra condition never changes the
// answer.
const sandboxIDTakenAsNameSQL = `
	SELECT id FROM sandboxes
	WHERE name = ? AND name <> '' AND id <> ?
	LIMIT 1
`

// backfillSnapshotOwners stamps pre-migration snapshot rows with the owner of
// their source sandbox while that sandbox still exists. A row whose source is
// already gone keeps an empty owner_ref (the operator namespace): nothing
// durable records who took it. It runs on every open because it is cheap (only
// unattributed rows with a tenant-owned source qualify) and idempotent, and the
// owner index it pairs with can only be built once the ALTER has run.
// migrateSnapshotOwnerPK rebuilds sandbox_snapshots with PRIMARY KEY
// (owner_ref, name) and snapshot_aliases with an owner_ref column and the
// matching composite foreign key. Idempotent: it checks whether owner_ref is
// already part of the sandbox_snapshots primary key and returns early if so.
//
// SQLite cannot alter a primary key or a foreign key in place, so both tables
// are rebuilt. The alias FK references sandbox_snapshots, so FK enforcement is
// disabled for the rebuild and the two tables are swapped inside one
// transaction. Alias rows backfill owner_ref from the snapshot they point at
// (names are globally unique pre-migration, so each maps to exactly one owner).
func migrateSnapshotOwnerPK(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(sandbox_snapshots)`)
	if err != nil {
		return fmt.Errorf("inspect sandbox_snapshots: %w", err)
	}
	ownerInKey := false
	for rows.Next() {
		var (
			cid, notNull, pk int
			name, colType    string
			dflt             sql.NullString
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return fmt.Errorf("scan sandbox_snapshots column: %w", err)
		}
		if name == "owner_ref" && pk > 0 {
			ownerInKey = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate sandbox_snapshots columns: %w", err)
	}
	rows.Close()
	if ownerInKey {
		return nil
	}

	// FK enforcement must be off while the referenced table is swapped out.
	// PRAGMA foreign_keys cannot change inside a transaction, so toggle it
	// around the transaction.
	if _, err := db.Exec(`PRAGMA foreign_keys = OFF;`); err != nil {
		return fmt.Errorf("disable foreign keys: %w", err)
	}
	defer db.Exec(`PRAGMA foreign_keys = ON;`)

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin snapshot PK migration: %w", err)
	}
	defer tx.Rollback()

	stmts := []string{
		`CREATE TABLE sandbox_snapshots_rekeyed (
			name TEXT NOT NULL,
			image TEXT NOT NULL,
			image_id TEXT NOT NULL DEFAULT '',
			source_sandbox_id TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			entrypoint_json TEXT NOT NULL DEFAULT '[]',
			region_id TEXT NOT NULL DEFAULT '',
			cpu REAL NOT NULL DEFAULT 0,
			memory_mb INTEGER NOT NULL DEFAULT 0,
			disk_gb INTEGER NOT NULL DEFAULT 0,
			gpu REAL NOT NULL DEFAULT 0,
			image_distribution_mode TEXT NOT NULL DEFAULT '',
			image_digest TEXT NOT NULL DEFAULT '',
			image_registry_ref TEXT NOT NULL DEFAULT '',
			image_verified_at DATETIME,
			push_state TEXT NOT NULL DEFAULT 'active',
			push_error TEXT NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (owner_ref, name)
		);`,
		`INSERT INTO sandbox_snapshots_rekeyed
			SELECT name, image, image_id, source_sandbox_id, created_at,
				entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
				image_distribution_mode, image_digest, image_registry_ref,
				image_verified_at, push_state, push_error, owner_ref
			FROM sandbox_snapshots;`,
		`DROP TABLE sandbox_snapshots;`,
		`ALTER TABLE sandbox_snapshots_rekeyed RENAME TO sandbox_snapshots;`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_owner_name ON sandbox_snapshots(owner_ref, name);`,

		`CREATE TABLE snapshot_aliases_rekeyed (
			alias TEXT PRIMARY KEY,
			snapshot_name TEXT NOT NULL,
			facade TEXT NOT NULL,
			extra_names_json TEXT NOT NULL DEFAULT '[]',
			state_json TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			owner_ref TEXT NOT NULL DEFAULT '',
			FOREIGN KEY (owner_ref, snapshot_name) REFERENCES sandbox_snapshots(owner_ref, name) ON DELETE CASCADE
		);`,
		// Backfill the alias owner from its snapshot. Pre-migration names are
		// globally unique, so the subquery returns one owner. An alias whose
		// snapshot is already gone backfills to '' and is dropped by the FK
		// insert below only if no matching snapshot exists — so filter those.
		`INSERT INTO snapshot_aliases_rekeyed
			SELECT a.alias, a.snapshot_name, a.facade, a.extra_names_json, a.state_json,
				a.created_at, a.updated_at,
				COALESCE((SELECT s.owner_ref FROM sandbox_snapshots s WHERE s.name = a.snapshot_name), '')
			FROM snapshot_aliases a
			WHERE EXISTS (SELECT 1 FROM sandbox_snapshots s WHERE s.name = a.snapshot_name);`,
		`DROP TABLE snapshot_aliases;`,
		`ALTER TABLE snapshot_aliases_rekeyed RENAME TO snapshot_aliases;`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_aliases_snapshot_name ON snapshot_aliases(snapshot_name);`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_aliases_facade ON snapshot_aliases(facade);`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			head := strings.TrimSpace(stmt)
			if i := strings.IndexByte(head, '\n'); i > 0 {
				head = head[:i]
			}
			return fmt.Errorf("snapshot PK migration %q: %w", head, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit snapshot PK migration: %w", err)
	}
	return nil
}

// ensureSnapshotPushQueueShape puts back what migrateSnapshotOwnerPK's
// rebuild drops: it copies sandbox_snapshots from a fixed column list, so the
// push_claimed_at column and the table's indexes, all added before it runs,
// were gone until the next open — and the push queue failed on the missing
// column for the whole of the first boot after the upgrade. Idempotent, and
// also where the push-queue index is built, since it needs push_claimed_at's
// table in its final shape.
func ensureSnapshotPushQueueShape(db *sql.DB) error {
	if _, err := db.Exec(`ALTER TABLE sandbox_snapshots ADD COLUMN push_claimed_at DATETIME;`); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("restore sandbox_snapshots.push_claimed_at: %w", err)
	}
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_source_sandbox_id ON sandbox_snapshots(source_sandbox_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_image ON sandbox_snapshots(image);`,
		// The push queue, in the order the reconciler pages it. Partial, so
		// it holds only rows with push work outstanding — steady state is
		// empty — and a page is a range scan however large the catalogue.
		// The WHERE must stay word for word the first term of
		// snapshotPushQueued, or SQLite cannot use the index for it.
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_push_queue ON sandbox_snapshots(created_at, owner_ref, name) WHERE push_state IN ('pending', 'error', 'pushing');`,
		// SnapshotRegistryCopyInUse asks whether any row still names a
		// registry copy before it is retired. Partial: only pushed rows.
		`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_registry_ref ON sandbox_snapshots(image_registry_ref) WHERE image_registry_ref <> '';`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("snapshot push queue index: %w", err)
		}
	}
	return nil
}

// migrateWasmModuleOwnerPK rebuilds wasm_modules with PRIMARY KEY
// (owner_ref, id). Idempotent: it returns early once owner_ref is part of the
// primary key, so every open after the first costs one PRAGMA read.
//
// SQLite cannot widen a primary key in place, so the rows are copied into a
// rekeyed twin and the tables swapped inside one transaction; a crash part way
// rolls back to the old table and the next open retries. Every row keeps its
// owner_ref: rows #724 backfilled stay "" (operator-published) and tenant rows
// keep their tenant. Pre-migration ids were unique per host, so the copy
// cannot collide. No table references wasm_modules, so foreign keys need no
// toggling. The index list must match the wasm_modules indexes in open.
func migrateWasmModuleOwnerPK(db *sql.DB) error {
	ownerInKey, err := columnInPrimaryKey(db, "wasm_modules", "owner_ref")
	if err != nil {
		return err
	}
	if ownerInKey {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin wasm module PK migration: %w", err)
	}
	defer tx.Rollback()

	stmts := []string{
		`CREATE TABLE wasm_modules_rekeyed (
			id TEXT NOT NULL,
			module_ref TEXT NOT NULL,
			status TEXT NOT NULL,
			module_path TEXT NOT NULL DEFAULT '',
			module_size_bytes INTEGER NOT NULL DEFAULT 0,
			digest TEXT NOT NULL DEFAULT '',
			entrypoint TEXT NOT NULL DEFAULT '_start',
			has_warm INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			ready_at DATETIME,
			PRIMARY KEY (owner_ref, id)
		);`,
		`INSERT INTO wasm_modules_rekeyed (
			id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		)
		SELECT id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		FROM wasm_modules;`,
		`DROP TABLE wasm_modules;`,
		`ALTER TABLE wasm_modules_rekeyed RENAME TO wasm_modules;`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_updated_at ON wasm_modules(updated_at);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_status_ref ON wasm_modules(status, module_ref);`,
		`CREATE INDEX IF NOT EXISTS idx_wasm_modules_digest ON wasm_modules(digest) WHERE digest <> '';`,
	}
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			head := strings.TrimSpace(stmt)
			if i := strings.IndexByte(head, '\n'); i > 0 {
				head = head[:i]
			}
			return fmt.Errorf("wasm module PK migration %q: %w", head, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit wasm module PK migration: %w", err)
	}
	return nil
}

// columnInPrimaryKey reports whether column is part of table's primary key.
func columnInPrimaryKey(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(`SELECT name, pk FROM pragma_table_info(?)`, table)
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", table, err)
	}
	defer rows.Close()
	inKey := false
	for rows.Next() {
		var (
			name string
			pk   int
		)
		if err := rows.Scan(&name, &pk); err != nil {
			return false, fmt.Errorf("scan %s column: %w", table, err)
		}
		if name == column && pk > 0 {
			inKey = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate %s columns: %w", table, err)
	}
	return inKey, nil
}

func backfillSnapshotOwners(db *sql.DB) error {
	if _, err := db.Exec(`
		UPDATE sandbox_snapshots
		SET owner_ref = (SELECT owner_ref FROM sandboxes WHERE sandboxes.id = sandbox_snapshots.source_sandbox_id)
		WHERE owner_ref = ''
			AND EXISTS (
				SELECT 1 FROM sandboxes
				WHERE sandboxes.id = sandbox_snapshots.source_sandbox_id AND sandboxes.owner_ref <> ''
			)
	`); err != nil {
		return fmt.Errorf("backfill snapshot owners: %w", err)
	}
	// Serves the owner-scoped catalogue page (ListSnapshotPage): one tenant's
	// snapshots, walked by name.
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_sandbox_snapshots_owner_name ON sandbox_snapshots(owner_ref, name);`); err != nil {
		return fmt.Errorf("create sandbox_snapshots owner index: %w", err)
	}
	return nil
}

// migrateSandboxNameIndex moves idx_sandboxes_name from the old global
// (name) form to (owner_ref, name), keeping the index NAME (CEO review CF7).
// The name is what makes rollback safe: SQLite's CREATE ... IF NOT EXISTS
// checks only the index name, so a rolled-back binary's global statement is
// a no-op against the per-owner index and the old daemon still boots. The
// rebuild only relaxes a constraint, so existing rows cannot violate it, and
// drop + create share one transaction so no window runs without either
// index. A warm restart pays one PRAGMA.
func migrateSandboxNameIndex(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA index_info(idx_sandboxes_name)`)
	if err != nil {
		return fmt.Errorf("inspect idx_sandboxes_name: %w", err)
	}
	exists, perOwner := false, false
	for rows.Next() {
		var (
			seqno, cid int
			column     sql.NullString
		)
		if err := rows.Scan(&seqno, &cid, &column); err != nil {
			rows.Close()
			return fmt.Errorf("scan idx_sandboxes_name column: %w", err)
		}
		exists = true
		if column.String == "owner_ref" {
			perOwner = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate idx_sandboxes_name columns: %w", err)
	}
	rows.Close()
	if perOwner {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin sandbox name index migration: %w", err)
	}
	defer tx.Rollback()
	if exists {
		if _, err := tx.Exec(`DROP INDEX idx_sandboxes_name;`); err != nil {
			return fmt.Errorf("drop global sandbox name index: %w", err)
		}
	}
	if _, err := tx.Exec(sandboxNameIndexDDL); err != nil {
		return fmt.Errorf("create per-owner sandbox name index: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox name index migration: %w", err)
	}
	return nil
}

func migrateLegacyToolboxTokenRows(ctx context.Context, tx *sql.Tx, secretCipher *secrets.Cipher) error {
	afterID := ""
	for {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, toolbox_token, toolbox_token_sealed
			FROM sandboxes
			WHERE id > ?
			ORDER BY id
			LIMIT ?
		`, afterID, legacySecretMigrationBatchSize)
		if err != nil {
			return fmt.Errorf("read legacy toolbox token batch: %w", err)
		}
		type legacyToolboxRow struct {
			id     string
			token  string
			sealed []byte
		}
		batch := make([]legacyToolboxRow, 0, legacySecretMigrationBatchSize)
		for rows.Next() {
			var row legacyToolboxRow
			if err := rows.Scan(&row.id, &row.token, &row.sealed); err != nil {
				rows.Close()
				return fmt.Errorf("scan legacy toolbox token: %w", err)
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("iterate legacy toolbox tokens: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy toolbox token rows: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}

		for _, row := range batch {
			if row.token == "" {
				continue
			}
			if len(row.sealed) != 0 {
				return fmt.Errorf("migrate legacy toolbox token for %q: sealed value already exists", row.id)
			}
			sealed, err := secretCipher.EncryptWithAAD([]byte(row.token), toolboxTokenAAD(row.id))
			if err != nil {
				return fmt.Errorf("seal legacy toolbox token for %q: %w", row.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET toolbox_token_sealed = ? WHERE id = ?`, sealed, row.id); err != nil {
				return fmt.Errorf("store migrated toolbox token for %q: %w", row.id, err)
			}
		}
		afterID = batch[len(batch)-1].id
	}
}

// validateCurrentSecretSchema checks the post-migration storage contract at
// boot so a malformed database fails before the first create/read.
func validateCurrentSecretSchema(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(sandboxes)`)
	if err != nil {
		return fmt.Errorf("inspect sandboxes secret schema: %w", err)
	}
	defer rows.Close()
	hasSealedToolbox := false
	hasAuditIncarnation := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return fmt.Errorf("scan sandboxes secret schema: %w", err)
		}
		switch name {
		case "env_json", "toolbox_token":
			return fmt.Errorf("unsupported plaintext secret schema: sandboxes.%s is present", name)
		case "toolbox_token_sealed":
			hasSealedToolbox = true
		case "audit_incarnation_id":
			hasAuditIncarnation = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate sandboxes secret schema: %w", err)
	}
	if !hasSealedToolbox {
		return errors.New("unsupported secret schema: sandboxes.toolbox_token_sealed is required")
	}
	if !hasAuditIncarnation {
		return errors.New("unsupported secret schema: sandboxes.audit_incarnation_id is required")
	}
	// The hardening release is intentionally one-way. CREATE TABLE IF NOT
	// EXISTS cannot repair older table shapes, so reject them here instead of
	// booting successfully and discovering a missing generation fence or an
	// unfenced primary key during the first secret/audit operation.
	for table, required := range map[string]map[string]int{
		"cluster_secrets": {
			"ref":             1,
			"seal_generation": 0,
		},
		"cluster_secret_tombs": {
			"sandbox_id":     1,
			"incarnation_id": 2,
			"generation":     0,
		},
		"cluster_secret_delete_outbox": {
			"sandbox_id":         1,
			"incarnation_id":     2,
			"generation":         0,
			"awaiting_promotion": 0,
		},
		"cluster_secret_put_outbox": {
			"sandbox_id":      1,
			"incarnation_id":  2,
			"seal_generation": 3,
			"recipients_json": 0,
		},
		"sandbox_audit_acl": {
			"sandbox_id":      1,
			"incarnation_id":  2,
			"owner_ref":       0,
			"established_seq": 0,
		},
		"node_storage_retirements": {
			"node_id":     1,
			"attested_at": 0,
			"actor":       0,
		},
	} {
		if err := validateRequiredTableShape(db, table, required); err != nil {
			return err
		}
	}
	return nil
}

func validateRequiredTableShape(db *sql.DB, table string, required map[string]int) error {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%q)`, table))
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	defer rows.Close()
	found := make(map[string]int, len(required))
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return fmt.Errorf("scan %s schema: %w", table, err)
		}
		if _, ok := required[name]; ok {
			found[name] = primaryKey
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate %s schema: %w", table, err)
	}
	for column, wantPK := range required {
		gotPK, ok := found[column]
		if !ok {
			return fmt.Errorf("unsupported secret schema: %s.%s is required", table, column)
		}
		if gotPK != wantPK {
			return fmt.Errorf("unsupported secret schema: %s.%s primary-key position is %d, want %d", table, column, gotPK, wantPK)
		}
	}
	return nil
}

func sqliteDSN(path string) string {
	options := url.Values{}
	options.Set("_busy_timeout", fmt.Sprintf("%d", sqliteBusyTimeoutMS))
	options.Set("_foreign_keys", "on")
	options.Set("_journal_mode", "WAL")
	// NORMAL is also go-sqlite3's own default; it is set here so the choice
	// is visible and a driver upgrade cannot change it. In WAL mode a commit
	// does not wait for a disk sync: the WAL is synced at each checkpoint.
	// The database can never be corrupted by a crash. A sandboxd crash loses
	// nothing (the OS still holds the writes); a power cut or kernel crash
	// can roll back the commits since the last checkpoint. FULL would sync
	// on every commit, which costs one disk round trip per write (about 1 ms
	// on EBS gp3) on the single writer. Cluster placement does not depend on
	// this file: Raft syncs its own log on every append.
	options.Set("_synchronous", "NORMAL")
	return withSQLiteOptions(path, options)
}

// sqliteReadDSN is the DSN of the read-only pool. query_only makes a write
// that is routed to the pool by mistake fail loudly instead of becoming a
// second writer. Journal mode is not set: WAL is a property of the database
// file, and the writer has already set it.
func sqliteReadDSN(path string) string {
	options := url.Values{}
	options.Set("_busy_timeout", fmt.Sprintf("%d", sqliteBusyTimeoutMS))
	options.Set("_query_only", "true")
	return withSQLiteOptions(path, options)
}

func withSQLiteOptions(path string, options url.Values) string {
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	return path + separator + options.Encode()
}

// isMemorySQLitePath reports whether path names an in-memory database, where
// every new connection would open its own empty database.
func isMemorySQLitePath(path string) bool {
	return strings.Contains(path, ":memory:") || strings.Contains(path, "mode=memory")
}

// storeCloseDrain bounds how long Close waits for queries that other
// goroutines were already running when it was called.
const storeCloseDrain = 5 * time.Second

// Close closes both pools and then waits, up to storeCloseDrain, for every
// connection to be closed. database/sql's own Close does not wait for a
// connection that is checked out: it closes it whenever that query ends.
// Background work (the secret-delete fanout, the netstats poller) can be
// mid-read at shutdown, and its late close checkpoints and removes the WAL
// files after Close has returned, under whoever owns the directory next.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	err := s.db.Close()
	if s.rdb != nil && s.rdb != s.db {
		err = errors.Join(err, s.rdb.Close())
	}
	waitConnsClosed(storeCloseDrain, s.db, s.rdb)
	return err
}

// waitConnsClosed polls until every pool reports no open connection or the
// timeout passes. A closed pool's OpenConnections drops only after the
// driver connection itself has been closed.
func waitConnsClosed(timeout time.Duration, pools ...*sql.DB) bool {
	deadline := time.Now().Add(timeout)
	for _, pool := range pools {
		if pool == nil {
			continue
		}
		for pool.Stats().OpenConnections > 0 {
			if !time.Now().Before(deadline) {
				return false
			}
			time.Sleep(time.Millisecond)
		}
	}
	return true
}

type dbExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Stages a timed create's row write is split into, inside the service's
// svc_persist_insert (createtiming). A warm KVM create's insert took 7.1 ms
// against 0.4 ms cold in live run m2e-1209b, and its claim's own writes
// (fc_warm_acquire, fc_warm_transfer) were 8-10x their template-phase time
// too, so it was not known whether the time is the wait for the one writer
// connection (MaxOpenConns=1: another writer holds it), the statements
// (CPU), or the commit (the WAL frames written, and an inline checkpoint
// once the WAL is past wal_autocheckpoint). Each is its own stage now.
// Boot path (pr-review §2): one time read and one RecordStage per mark on
// a timed create; nothing on an untimed one (a nil Clock).
const (
	insertStageWait   = "store_insert_wait"
	insertStageExec   = "store_insert_exec"
	insertStageCommit = "store_insert_commit"
)

func (s *Store) Create(ctx context.Context, sandbox *models.Sandbox) error {
	clock := createtiming.StartClock(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sandbox create: %w", err)
	}
	clock.Mark(insertStageWait)
	defer tx.Rollback()
	if err := ensureSandboxLookupNameAvailable(ctx, tx, sandbox.ID, sandbox.Name); err != nil {
		return err
	}
	if err := s.insertSandbox(ctx, tx, sandbox); err != nil {
		return err
	}
	if err := putCreateDigestExec(ctx, tx, sandbox); err != nil {
		return err
	}
	// An empty env is recorded as an empty row, never as an absent one. That
	// is what lets a later read tell "this sandbox has no environment" from
	// "this sandbox's sealed environment is gone" and fail loud on the second
	// (plans/secrets-hardening: a start must never silently boot without the
	// credentials it was created with).
	if err := putEnvExec(ctx, tx, sandbox.ID, []byte{}); err != nil {
		return err
	}
	if strings.TrimSpace(sandbox.AuditIncarnationID) != "" {
		if err := upsertSandboxAuditACLExec(ctx, tx, sandbox.ID, sandbox.OwnerRef, sandbox.AuditIncarnationID, time.Now().UTC()); err != nil {
			return err
		}
	}
	clock.Mark(insertStageExec)
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox create: %w", err)
	}
	clock.Mark(insertStageCommit)
	return nil
}

// CreateWithSealedEnv inserts the sandbox row and optional sealed env blob in
// one transaction so a crash cannot leave a healthy sandbox with empty env
// (plans/secrets-hardening outside-voice #3). Empty sealedEnv skips the env
// write (same as Create).
//
// Environment plaintext is never written to the sandbox row; sandbox_env is
// the only at-rest representation.
func (s *Store) CreateWithSealedEnv(ctx context.Context, sandbox *models.Sandbox, sealedEnv []byte) error {
	if len(sealedEnv) == 0 {
		return s.Create(ctx, sandbox)
	}
	clock := createtiming.StartClock(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create+env tx: %w", err)
	}
	clock.Mark(insertStageWait)
	defer tx.Rollback()
	if err := ensureSandboxLookupNameAvailable(ctx, tx, sandbox.ID, sandbox.Name); err != nil {
		return err
	}
	// Persist without plaintext env_json; sealed row is the source of truth.
	cleared := *sandbox
	cleared.Env = nil
	if err := s.insertSandbox(ctx, tx, &cleared); err != nil {
		return err
	}
	if err := putCreateDigestExec(ctx, tx, sandbox); err != nil {
		return err
	}
	if err := putEnvExec(ctx, tx, sandbox.ID, sealedEnv); err != nil {
		return err
	}
	if strings.TrimSpace(sandbox.AuditIncarnationID) != "" {
		if err := upsertSandboxAuditACLExec(ctx, tx, sandbox.ID, sandbox.OwnerRef, sandbox.AuditIncarnationID, time.Now().UTC()); err != nil {
			return err
		}
	}
	clock.Mark(insertStageExec)
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create+env tx: %w", err)
	}
	clock.Mark(insertStageCommit)
	return nil
}

// putCreateDigestExec records a keyed create's request digest with its row.
// A create without one (no Idempotency-Key, or no server key) writes nothing.
func putCreateDigestExec(ctx context.Context, exec dbExecer, sandbox *models.Sandbox) error {
	digest := strings.TrimSpace(sandbox.CreateRequestDigest)
	if digest == "" {
		return nil
	}
	if _, err := exec.ExecContext(ctx, `INSERT INTO sandbox_create_digests (sandbox_id, digest) VALUES (?, ?)`, sandbox.ID, digest); err != nil {
		return fmt.Errorf("insert create digest: %w", err)
	}
	return nil
}

// GetCreateRequestDigest returns the request digest a sandbox's keyed create
// stored, or "" when it has none (a create without a key, a server without a
// key, or a row made before digests were kept).
func (s *Store) GetCreateRequestDigest(ctx context.Context, sandboxID string) (string, error) {
	var digest string
	err := s.rdb.QueryRowContext(ctx, `SELECT digest FROM sandbox_create_digests WHERE sandbox_id = ?`, strings.TrimSpace(sandboxID)).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get create digest: %w", err)
	}
	return digest, nil
}

func (s *Store) insertSandbox(ctx context.Context, exec dbExecer, sandbox *models.Sandbox) error {
	commandJSON, err := marshalJSON(sandbox.ContainerCommand, "[]")
	if err != nil {
		return err
	}
	gpusJSON, err := marshalGPUs(sandbox.GPUs)
	if err != nil {
		return err
	}
	tagsJSON, err := marshalJSON(sandbox.Tags, "{}")
	if err != nil {
		return err
	}
	toolboxTokenSealed, err := s.toolboxTokenStorage(sandbox)
	if err != nil {
		return err
	}
	confidentialJSON, err := marshalSandboxConfidential(sandbox.Confidential)
	if err != nil {
		return err
	}

	_, err = exec.ExecContext(ctx, `
		INSERT INTO sandboxes (
			id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before,
			net_seen_pid,
			warm,
			confidential_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		sandbox.ID,
		sandbox.Image,
		string(sandbox.Status),
		sandbox.PublicURL,
		sandbox.ContainerID,
		sandbox.ContainerIP,
		sandbox.CPU,
		sandbox.MemoryMB,
		sandbox.DiskGB,
		sandbox.OSUser,
		boolToInt(sandbox.NetworkBlockAll),
		mustMarshalStringSlice(sandbox.NetworkAllowOut),
		mustMarshalStringSlice(sandbox.NetworkDenyOut),
		allowPublicTrafficToInt(sandbox.AllowPublicTraffic),
		strings.TrimSpace(sandbox.MaskRequestHost),
		boolToInt(sandbox.ToolboxEnabled),
		toolboxTokenSealed,
		sandbox.SSHPublicKey,
		sandbox.LastError,
		commandJSON,
		strings.TrimSpace(sandbox.Name),
		tagsJSON,
		sandbox.CreatedAt.UTC(),
		sandbox.UpdatedAt.UTC(),
		sandbox.LastActiveAt.UTC(),
		int64(sandbox.Lifecycle.StopIfIdleFor),
		int64(sandbox.Lifecycle.DestroyIfIdleFor),
		int64(sandbox.Lifecycle.StopAtAge),
		int64(sandbox.Lifecycle.DestroyAtAge),
		sandboxFailoverPolicy(sandbox),
		sandbox.Runtime,
		models.SandboxEngine(sandbox),
		gpusJSON,
		sandbox.NetworkBytesIn,
		sandbox.NetworkBytesOut,
		sandbox.NetworkBytesInLimit,
		sandbox.NetworkBytesOutLimit,
		boolToInt(sandbox.NetworkQuotaExceeded),
		nullableTime(sandbox.NetworkQuotaExceededAt),
		nullableBlob(sandbox.RegistryAuthSealed),
		boolToInt(sandbox.AutoImportPending),
		boolToInt(sandbox.Lifecycle.Serverless),
		boolToInt(sandbox.WakeArmed),
		strings.TrimSpace(sandbox.TemplateID),
		sandbox.OverlaySizeGB,
		sandboxDurability(sandbox),
		strings.TrimSpace(sandbox.ModuleRef),
		strings.TrimSpace(sandbox.ModuleDigest),
		strings.TrimSpace(sandbox.CheckpointPath),
		strings.TrimSpace(sandbox.CloneGeneration),
		strings.TrimSpace(sandbox.WasmRegistryRef),
		strings.TrimSpace(sandbox.WasmRegistryDigest),
		strings.TrimSpace(sandbox.OwnerRef),
		boolToInt(sandbox.FleetSuspended),
		strings.TrimSpace(sandbox.TenantID),
		strings.TrimSpace(sandbox.AuditIncarnationID),
		strings.TrimSpace(sandbox.StatusReason),
		nullableInt(sandbox.ExitCode),
		boolToInt(sandbox.Lifecycle.RestartOnFailure),
		sandbox.RestartFailures,
		nullableTime(sandbox.RestartAt),
		nullableTime(sandbox.LastRestartedAt),
		int64(sandbox.Lifecycle.DestroyAfterExitFor),
		nullableTime(sandbox.ProgramExitedAt),
		sandbox.TokensNotBefore,
		// A new row has had nothing credited, so the poller's first reading
		// of it is all of its traffic. Upsert never writes the column: a
		// row it creates is "unknown" and baselined, and a row it updates
		// keeps its reading.
		NetSeenNew,
		// How this create started (models.Sandbox.Warm), written with the
		// row the create already writes. Upsert never writes it: it
		// describes the create, so no later whole-row write may change it.
		strings.TrimSpace(sandbox.Warm),
		// What a confidential sandbox's create got: the same rule as warm.
		confidentialJSON,
	)
	if err != nil {
		if isSandboxNameConflict(err, sandbox.Name) {
			return ErrSandboxNameConflict
		}
		if isSandboxIDConflict(err, sandbox.ID) {
			return models.ErrSandboxExists
		}
		return fmt.Errorf("insert sandbox: %w", err)
	}
	return nil
}

// allowPublicTrafficToInt maps the tri-state create flag to the stored
// integer: nil (unset) and *true persist as 1 (public exposure allowed); only
// an explicit *false persists as 0 (ExposePort will refuse).
func allowPublicTrafficToInt(v *bool) int {
	if v != nil && !*v {
		return 0
	}
	return 1
}

// mustMarshalStringSlice JSON-encodes a string slice for a TEXT column,
// returning "[]" for nil/empty (and on the practically impossible marshal
// error) so a sandbox write never fails on a network-policy column.
func mustMarshalStringSlice(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// nullableBlob normalizes a nil byte slice to an empty one so SQLite stores
// X” rather than NULL for the registry_auth_sealed column.
func nullableBlob(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func toolboxTokenAAD(sandboxID string) []byte {
	return []byte("aerolvm/toolbox-token/" + strings.TrimSpace(sandboxID))
}

// openToolboxToken AES-GCM-opens toolbox_token_sealed onto ToolboxToken.
// Get is the only caller: List/ListByOwner/ListByRuntime leave the blob
// sealed so a fleet scan never decrypts every row (the same reason env
// lives in sandbox_env) and so one undecryptable token cannot fail the
// whole List and stall every reconcile loop on the node.
func (s *Store) openToolboxToken(sandbox *models.Sandbox) error {
	if sandbox == nil || len(sandbox.ToolboxTokenSealed) == 0 {
		return nil
	}
	if sandbox.ToolboxToken != "" {
		return nil
	}
	if s.secretCipher == nil {
		return errors.New("sealed toolbox token cannot be opened: store cipher is not configured")
	}
	plain, err := s.secretCipher.DecryptWithAAD(sandbox.ToolboxTokenSealed, toolboxTokenAAD(sandbox.ID))
	if err != nil {
		return fmt.Errorf("open toolbox token for sandbox %q: %w", sandbox.ID, err)
	}
	sandbox.ToolboxToken = string(plain)
	return nil
}

func (s *Store) toolboxTokenStorage(sandbox *models.Sandbox) ([]byte, error) {
	if sandbox == nil {
		return []byte{}, nil
	}
	if sandbox.ToolboxToken == "" {
		return nullableBlob(sandbox.ToolboxTokenSealed), nil
	}
	if s.secretCipher == nil {
		return nil, errors.New("seal toolbox token: store cipher is not configured")
	}
	sealed, err := s.secretCipher.EncryptWithAAD([]byte(sandbox.ToolboxToken), toolboxTokenAAD(sandbox.ID))
	if err != nil {
		return nil, fmt.Errorf("seal toolbox token: %w", err)
	}
	return sealed, nil
}

func sandboxDurability(sandbox *models.Sandbox) string {
	if sandbox == nil || strings.TrimSpace(sandbox.Durability) == "" {
		return models.DurabilityPassivatable
	}
	return strings.TrimSpace(sandbox.Durability)
}

func sandboxFailoverPolicy(sandbox *models.Sandbox) string {
	if sandbox == nil || sandbox.Failover == nil {
		return ""
	}
	policy, err := models.NormalizeFailoverPolicy(sandbox.Failover.Policy)
	if err != nil || policy == models.FailoverPolicyNone {
		return ""
	}
	return policy
}

func (s *Store) Upsert(ctx context.Context, sandbox *models.Sandbox) error {
	commandJSON, err := marshalJSON(sandbox.ContainerCommand, "[]")
	if err != nil {
		return err
	}
	gpusJSON, err := marshalGPUs(sandbox.GPUs)
	if err != nil {
		return err
	}
	tagsJSON, err := marshalJSON(sandbox.Tags, "{}")
	if err != nil {
		return err
	}
	toolboxTokenSealed, err := s.toolboxTokenStorage(sandbox)
	if err != nil {
		return err
	}
	incarnationID := strings.TrimSpace(sandbox.AuditIncarnationID)
	var exec dbExecer = s.db
	var lookup queryRower = s.db
	var tx *sql.Tx
	if incarnationID != "" {
		tx, err = s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin sandbox upsert: %w", err)
		}
		defer tx.Rollback()
		exec = tx
		lookup = tx
	}
	if err := ensureSandboxLookupNameAvailable(ctx, lookup, sandbox.ID, sandbox.Name); err != nil {
		return err
	}
	if tx != nil {
		// Upsert may insert a row, but it must not silently replace the durable
		// lifecycle identity of an existing sandbox.
		var currentIncarnationID string
		lookupErr := tx.QueryRowContext(ctx, `
			SELECT audit_incarnation_id
			FROM sandboxes
			WHERE id = ?
		`, sandbox.ID).Scan(&currentIncarnationID)
		if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
			return fmt.Errorf("resolve live sandbox audit incarnation: %w", lookupErr)
		}
		if lookupErr == nil && strings.TrimSpace(currentIncarnationID) != "" && strings.TrimSpace(currentIncarnationID) != incarnationID {
			return errors.New("upsert sandbox: sandbox incarnation conflict")
		}
	}

	// A whole-row write is a snapshot read earlier, so the update keeps a
	// sealed column the row already has: one read before a rotation's reseal
	// pass and written after the old key was retired would otherwise put
	// back bytes nothing opens. Only Create, the reseal pass and a write
	// with a new plaintext toolbox token (the last argument) change one.
	//
	// The same staleness rule covers status_reason and exit_code: the writer
	// that changes the status says why, and a write that keeps the status
	// keeps the reason. WriteRunState, which every lifecycle step uses now,
	// keeps the same rule: without it a duplicate event, or a reconcile pass
	// that read the row a moment before a stop, would replace "user_stop"
	// with its own guess. A reason that changes with no status change goes
	// through SetStatusReason.
	//
	// No lifecycle step writes the whole row any more: each records only
	// its run state (WriteRunState) or its own columns, so a change another
	// writer made after the step's read is kept.
	//
	// The restart-on-failure backoff state (restart_failures, restart_at,
	// last_restarted_at) is not updated here at all: only ScheduleRestart,
	// MarkRestarted and CancelRestart write it, so a whole-row write from a
	// read taken before a crash cannot drop the restart that crash scheduled.
	//
	// program_exited_at is written only by RecordProgramExit, and cleared
	// here only on a write that starts the sandbox: a start runs the main
	// program again, while a stop keeps the exit and its destroy timer.
	//
	// tokens_not_before keeps the larger of the two values: a whole-row
	// write from a read taken before a token revoke would otherwise lower
	// it and bring every revoked token back.
	// run_generation is never taken from the caller's (older) read: the same
	// start transition adds one to the stored value, so every start path
	// (the API start, a restart on failure, a wake, the start event) counts
	// each run once, whichever of them writes it first.
	_, err = exec.ExecContext(ctx, `
		INSERT INTO sandboxes (
			id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			image = excluded.image,
			status = excluded.status,
			public_url = excluded.public_url,
			container_id = excluded.container_id,
			container_ip = excluded.container_ip,
			cpu = excluded.cpu,
			memory_mb = excluded.memory_mb,
			disk_gb = excluded.disk_gb,
			os_user = excluded.os_user,
			network_block_all = excluded.network_block_all,
			network_allow_out_json = excluded.network_allow_out_json,
			network_deny_out_json = excluded.network_deny_out_json,
			allow_public_traffic = excluded.allow_public_traffic,
			mask_request_host = excluded.mask_request_host,
			toolbox_enabled = excluded.toolbox_enabled,
			toolbox_token_sealed = CASE
				WHEN ? = 1 OR COALESCE(length(sandboxes.toolbox_token_sealed), 0) = 0 THEN excluded.toolbox_token_sealed
				ELSE sandboxes.toolbox_token_sealed
			END,
			ssh_public_key = excluded.ssh_public_key,
			last_error = excluded.last_error,
			container_command_json = excluded.container_command_json,
			name = excluded.name,
			tags_json = excluded.tags_json,
			updated_at = excluded.updated_at,
			last_active_at = excluded.last_active_at,
			stop_if_idle_for_ns = excluded.stop_if_idle_for_ns,
			destroy_if_idle_for_ns = excluded.destroy_if_idle_for_ns,
			stop_at_age_ns = excluded.stop_at_age_ns,
			destroy_at_age_ns = excluded.destroy_at_age_ns,
			failover_policy = excluded.failover_policy,
			runtime = excluded.runtime,
			engine = excluded.engine,
			gpus_json = excluded.gpus_json,
			net_bytes_in_limit = excluded.net_bytes_in_limit,
			net_bytes_out_limit = excluded.net_bytes_out_limit,
			registry_auth_sealed = CASE
				WHEN COALESCE(length(sandboxes.registry_auth_sealed), 0) = 0 THEN excluded.registry_auth_sealed
				ELSE sandboxes.registry_auth_sealed
			END,
			auto_import_pending = excluded.auto_import_pending,
			serverless = excluded.serverless,
			wake_armed = excluded.wake_armed,
			template_id = excluded.template_id,
			overlay_size_gb = excluded.overlay_size_gb,
			durability = excluded.durability,
			module_ref = excluded.module_ref,
			module_digest = excluded.module_digest,
			checkpoint_path = excluded.checkpoint_path,
			clone_generation = excluded.clone_generation,
			wasm_registry_ref = excluded.wasm_registry_ref,
			wasm_registry_digest = excluded.wasm_registry_digest,
			owner_ref = excluded.owner_ref,
			fleet_suspended = excluded.fleet_suspended,
			tenant_id = excluded.tenant_id,
			audit_incarnation_id = CASE
				WHEN excluded.audit_incarnation_id <> '' THEN excluded.audit_incarnation_id
				ELSE sandboxes.audit_incarnation_id
			END,
			status_reason = CASE
				WHEN excluded.status <> sandboxes.status THEN excluded.status_reason
				ELSE sandboxes.status_reason
			END,
			exit_code = CASE
				WHEN excluded.status <> sandboxes.status THEN excluded.exit_code
				ELSE sandboxes.exit_code
			END,
			restart_on_failure = excluded.restart_on_failure,
			destroy_after_exit_for_ns = excluded.destroy_after_exit_for_ns,
			program_exited_at = CASE
				WHEN excluded.status = 'started' AND sandboxes.status <> 'started' THEN NULL
				ELSE sandboxes.program_exited_at
			END,
			tokens_not_before = MAX(sandboxes.tokens_not_before, excluded.tokens_not_before),
			run_generation = CASE
				WHEN excluded.status = 'started' AND sandboxes.status <> 'started' THEN sandboxes.run_generation + 1
				ELSE sandboxes.run_generation
			END
	`,
		sandbox.ID,
		sandbox.Image,
		string(sandbox.Status),
		sandbox.PublicURL,
		sandbox.ContainerID,
		sandbox.ContainerIP,
		sandbox.CPU,
		sandbox.MemoryMB,
		sandbox.DiskGB,
		sandbox.OSUser,
		boolToInt(sandbox.NetworkBlockAll),
		mustMarshalStringSlice(sandbox.NetworkAllowOut),
		mustMarshalStringSlice(sandbox.NetworkDenyOut),
		allowPublicTrafficToInt(sandbox.AllowPublicTraffic),
		strings.TrimSpace(sandbox.MaskRequestHost),
		boolToInt(sandbox.ToolboxEnabled),
		toolboxTokenSealed,
		sandbox.SSHPublicKey,
		sandbox.LastError,
		commandJSON,
		strings.TrimSpace(sandbox.Name),
		tagsJSON,
		sandbox.CreatedAt.UTC(),
		sandbox.UpdatedAt.UTC(),
		sandbox.LastActiveAt.UTC(),
		int64(sandbox.Lifecycle.StopIfIdleFor),
		int64(sandbox.Lifecycle.DestroyIfIdleFor),
		int64(sandbox.Lifecycle.StopAtAge),
		int64(sandbox.Lifecycle.DestroyAtAge),
		sandboxFailoverPolicy(sandbox),
		sandbox.Runtime,
		models.SandboxEngine(sandbox),
		gpusJSON,
		sandbox.NetworkBytesIn,
		sandbox.NetworkBytesOut,
		sandbox.NetworkBytesInLimit,
		sandbox.NetworkBytesOutLimit,
		boolToInt(sandbox.NetworkQuotaExceeded),
		nullableTime(sandbox.NetworkQuotaExceededAt),
		nullableBlob(sandbox.RegistryAuthSealed),
		boolToInt(sandbox.AutoImportPending),
		boolToInt(sandbox.Lifecycle.Serverless),
		boolToInt(sandbox.WakeArmed),
		strings.TrimSpace(sandbox.TemplateID),
		sandbox.OverlaySizeGB,
		sandboxDurability(sandbox),
		strings.TrimSpace(sandbox.ModuleRef),
		strings.TrimSpace(sandbox.ModuleDigest),
		strings.TrimSpace(sandbox.CheckpointPath),
		strings.TrimSpace(sandbox.CloneGeneration),
		strings.TrimSpace(sandbox.WasmRegistryRef),
		strings.TrimSpace(sandbox.WasmRegistryDigest),
		strings.TrimSpace(sandbox.OwnerRef),
		boolToInt(sandbox.FleetSuspended),
		strings.TrimSpace(sandbox.TenantID),
		incarnationID,
		strings.TrimSpace(sandbox.StatusReason),
		nullableInt(sandbox.ExitCode),
		boolToInt(sandbox.Lifecycle.RestartOnFailure),
		sandbox.RestartFailures,
		nullableTime(sandbox.RestartAt),
		nullableTime(sandbox.LastRestartedAt),
		int64(sandbox.Lifecycle.DestroyAfterExitFor),
		nullableTime(sandbox.ProgramExitedAt),
		sandbox.TokensNotBefore,
		boolToInt(sandbox.ToolboxToken != ""),
	)
	if err != nil {
		if isSandboxNameConflict(err, sandbox.Name) {
			return ErrSandboxNameConflict
		}
		return fmt.Errorf("upsert sandbox: %w", err)
	}
	// Upsert can insert a row (a sandbox that never went through Create), and
	// the "a missing env row means the seal was lost" rule only holds if every
	// path that can create a sandbox also creates its env row. OR IGNORE so an
	// existing sealed environment is never clobbered by an ordinary update.
	// Selected from sandboxes rather than inserted blind: the row can be gone
	// again by now (a concurrent destroy), and an env row for a sandbox that
	// no longer exists is an FK violation, not an error worth failing on.
	if _, err := exec.ExecContext(ctx, `
		INSERT OR IGNORE INTO sandbox_env (sandbox_id, sealed_blob, created_at)
		SELECT id, X'', ? FROM sandboxes WHERE id = ?
	`, time.Now().UTC(), sandbox.ID); err != nil {
		return fmt.Errorf("ensure sandbox env row: %w", err)
	}
	if tx != nil {
		if err := upsertSandboxAuditACLExec(ctx, tx, sandbox.ID, sandbox.OwnerRef, incarnationID, time.Now().UTC()); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit sandbox upsert: %w", err)
		}
	}
	return nil
}

func (s *Store) Get(ctx context.Context, id string) (*models.Sandbox, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before,
			run_generation,
			rollback_pending,
			warm,
			confidential_json, conversion_restore
		FROM sandboxes
		WHERE id = ?
	`, id)

	sandbox, err := s.scanSandbox(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := s.openToolboxToken(sandbox); err != nil {
		return nil, err
	}

	ports, err := s.loadPorts(ctx, id)
	if err != nil {
		return nil, err
	}
	sandbox.ExposedPorts = ports

	customDomains, err := s.loadCustomDomains(ctx, id)
	if err != nil {
		return nil, err
	}
	sandbox.CustomDomains = customDomains

	if err := s.attachSandboxSideState(ctx, map[string]*models.Sandbox{id: sandbox}); err != nil {
		return nil, err
	}
	return sandbox, nil
}

// CountDistinctSandboxOwners counts the distinct owner_ref values among this
// node's sandboxes ("" — operator-owned — counts as one), stopping at max:
// the api-record flood control only needs to know whether a node is shared
// (plans/identity-and-access.md §5.9, D14), so it asks for 2 and the
// query never reads past the second owner.
func (s *Store) CountDistinctSandboxOwners(ctx context.Context, max int) (int, error) {
	if max < 1 {
		max = 1
	}
	var n int
	err := s.rdb.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM (SELECT DISTINCT owner_ref FROM sandboxes LIMIT ?)`, max).Scan(&n)
	return n, err
}

// CountLive counts this node's sandboxes that are not destroyed, from the
// status index alone. /health reports the number, and a load balancer asks
// every 5 s: List decodes every row and its side tables to get it.
func (s *Store) CountLive(ctx context.Context) (int, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sandboxes WHERE status != ?`, string(models.SandboxStatusDestroyed)).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count live sandboxes: %w", err)
	}
	return n, nil
}

func (s *Store) List(ctx context.Context) ([]*models.Sandbox, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before,
			run_generation,
			rollback_pending,
			warm,
			confidential_json, conversion_restore
		FROM sandboxes
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list sandboxes: %w", err)
	}
	defer rows.Close()

	var sandboxes []*models.Sandbox
	byID := map[string]*models.Sandbox{}
	for rows.Next() {
		sandbox, err := s.scanSandbox(rows)
		if err != nil {
			return nil, err
		}
		sandboxes = append(sandboxes, sandbox)
		byID[sandbox.ID] = sandbox
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sandboxes: %w", err)
	}

	// Single query for all exposed ports across all sandboxes in the result
	// set, then attach by sandbox_id. Avoids the N+1 pattern that would do
	// 10k individual SELECTs at large table sizes. Empty sandboxes table is
	// a fast no-op because we skip the query entirely.
	if len(sandboxes) > 0 {
		if err := s.attachPortsBulk(ctx, byID); err != nil {
			return nil, err
		}
		if err := s.attachCustomDomainsBulk(ctx, byID); err != nil {
			return nil, err
		}
		if err := s.attachSandboxSideState(ctx, byID); err != nil {
			return nil, err
		}
	}

	return sandboxes, nil
}

// ListByOwner returns the sandboxes attributed to ownerRef, newest first. It is
// the owner-scoped counterpart of List: the API edge uses it to fence a user
// token to its own sandboxes, and the fleet enforcement loop uses it to fan a
// standing directive (stop/restore/delete) across one account. An empty
// ownerRef matches operator/PAT-created rows; callers that want the whole fleet
// use List instead. Ports and custom domains are intentionally not attached
// here — the current callers (scoping filter, enforcement) only need identity
// and lifecycle fields, so we skip the bulk joins.
func (s *Store) ListByOwner(ctx context.Context, ownerRef string) ([]*models.Sandbox, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before,
			run_generation,
			rollback_pending,
			warm,
			confidential_json, conversion_restore
		FROM sandboxes
		WHERE owner_ref = ?
		ORDER BY created_at DESC
	`, strings.TrimSpace(ownerRef))
	if err != nil {
		return nil, fmt.Errorf("list sandboxes by owner: %w", err)
	}
	defer rows.Close()

	var sandboxes []*models.Sandbox
	byID := map[string]*models.Sandbox{}
	for rows.Next() {
		sandbox, err := s.scanSandbox(rows)
		if err != nil {
			return nil, err
		}
		sandboxes = append(sandboxes, sandbox)
		byID[sandbox.ID] = sandbox
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sandboxes by owner: %w", err)
	}
	if err := s.attachSandboxSideState(ctx, byID); err != nil {
		return nil, err
	}
	return sandboxes, nil
}

// ListByRuntime returns the sandboxes for one runtime ("wasm", "firecracker",
// "docker"), newest first. It is the runtime-scoped counterpart of List: the
// per-runtime background sweeps (wasm periodic checkpoint, wasm durable-push
// retry) use it instead of List so they scan only their own rows rather than
// the whole fleet on every tick — at a node packing thousands of mixed-runtime
// sandboxes, List would load every docker/firecracker row just to filter them
// back out. Like ListByOwner, ports and custom domains are not attached: the
// sweep callers only need identity + lifecycle fields. Toolbox tokens stay
// sealed; those sweeps never need the bearer.
func (s *Store) ListByRuntime(ctx context.Context, runtime string) ([]*models.Sandbox, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, image, status, public_url, container_id, container_ip, cpu, memory_mb, disk_gb,
			os_user, network_block_all, network_allow_out_json, network_deny_out_json, allow_public_traffic, mask_request_host, toolbox_enabled, toolbox_token_sealed, ssh_public_key,
			last_error, container_command_json, name, tags_json, created_at, updated_at, last_active_at,
			stop_if_idle_for_ns, destroy_if_idle_for_ns, stop_at_age_ns, destroy_at_age_ns,
			failover_policy,
			runtime, engine, gpus_json,
			net_bytes_in, net_bytes_out, net_bytes_in_limit, net_bytes_out_limit,
			net_quota_exceeded, net_quota_exceeded_at,
			registry_auth_sealed,
			auto_import_pending,
			serverless, wake_armed,
			template_id,
			overlay_size_gb,
			durability,
			module_ref, module_digest,
			checkpoint_path, clone_generation,
			wasm_registry_ref, wasm_registry_digest,
			owner_ref, fleet_suspended,
			tenant_id, audit_incarnation_id,
			status_reason, exit_code,
			restart_on_failure, restart_failures, restart_at, last_restarted_at,
			destroy_after_exit_for_ns, program_exited_at,
			tokens_not_before,
			run_generation,
			rollback_pending,
			warm,
			confidential_json, conversion_restore
		FROM sandboxes
		WHERE runtime = ?
		ORDER BY created_at DESC
	`, strings.TrimSpace(runtime))
	if err != nil {
		return nil, fmt.Errorf("list sandboxes by runtime: %w", err)
	}
	defer rows.Close()

	var sandboxes []*models.Sandbox
	byID := map[string]*models.Sandbox{}
	for rows.Next() {
		sandbox, err := s.scanSandbox(rows)
		if err != nil {
			return nil, err
		}
		sandboxes = append(sandboxes, sandbox)
		byID[sandbox.ID] = sandbox
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sandboxes by runtime: %w", err)
	}
	if err := s.attachSandboxSideState(ctx, byID); err != nil {
		return nil, err
	}
	return sandboxes, nil
}

// SetFleetSuspended flips the fleet-suspend marker on a sandbox. The
// enforcement loop sets it true when a standing=suspend directive stops a
// running sandbox, and clears it on recovery so only fleet-suspended sandboxes
// are auto-restarted (a user/operator stop is left alone). Idempotent: writing
// the same value twice is a harmless no-op UPDATE. Returns ErrNotFound if the
// row is gone (already deleted), which callers treat as success — there is
// nothing left to converge.
func (s *Store) SetFleetSuspended(ctx context.Context, id string, suspended bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sandboxes SET fleet_suspended = ?, updated_at = ? WHERE id = ?`,
		boolToInt(suspended), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set fleet_suspended: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set fleet_suspended rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertAccountMapping records (or refreshes) an identity resolved by the fleet
// control plane. first_seen is preserved across calls; last_seen advances to
// now. Idempotent by owner_ref PK. Open-source builds never call this (no
// validator resolves user tokens); managed builds call it at create time, not
// per request, to keep the auth hot path write-free.
func (s *Store) UpsertAccountMapping(ctx context.Context, ownerRef, externalID string) error {
	ownerRef = strings.TrimSpace(ownerRef)
	if ownerRef == "" {
		return fmt.Errorf("upsert account mapping: empty owner_ref")
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO account_mappings (owner_ref, external_id, first_seen, last_seen)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(owner_ref) DO UPDATE SET
			external_id = excluded.external_id,
			last_seen = excluded.last_seen
	`, ownerRef, strings.TrimSpace(externalID), now, now)
	if err != nil {
		return fmt.Errorf("upsert account mapping: %w", err)
	}
	return nil
}

// attachPortsBulk reads every exposed_ports row for any sandbox in byID with
// one query and writes it onto the matching sandbox. Sandboxes with no ports
// keep their nil slice — callers must not assume non-nil. The query scans
// the whole exposed_ports table, which is fine because that table only has
// rows for sandboxes that have ever exposed a port (a small fraction in
// practice). If exposed_ports ever grows large enough that this scan
// dominates, switch to a chunked WHERE sandbox_id IN (...) with parameter
// batches; the in-memory join below stays the same shape.
func (s *Store) attachPortsBulk(ctx context.Context, byID map[string]*models.Sandbox) error {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, port, protocol, host_port, public_url, created_at, visibility
		FROM exposed_ports
		ORDER BY sandbox_id, port ASC
	`)
	if err != nil {
		return fmt.Errorf("load exposed ports: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var exposure models.ExposedPort
		if err := scanExposedPort(rows.Scan, &exposure); err != nil {
			return fmt.Errorf("scan exposed port: %w", err)
		}
		if sb, ok := byID[exposure.SandboxID]; ok {
			sb.ExposedPorts = append(sb.ExposedPorts, exposure)
		}
	}

	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate exposed ports: %w", err)
	}
	return nil
}

const hasActiveImageRefSQL = `
	SELECT 1 FROM sandboxes
	WHERE image = ? AND status != ?
	UNION ALL
	SELECT 1 FROM sandbox_snapshots
	WHERE image = ?
	LIMIT 1`

// HasActiveImageRef reports whether any sandbox row references image with a
// status other than destroyed, or any snapshot holds it. Used by image GC:
// when this returns false the caller may safely remove the image from
// Docker. A snapshot's image has no sandbox using it most of the time — a
// sandbox started from it and since destroyed is what schedules it for GC —
// yet removing it would leave the snapshot pointing at nothing. Two indexed
// lookups — constant cost regardless of how many destroyed rows have
// accumulated, so 10k destroyed historical rows do not slow the destroy hot
// path. Returns true on empty image as a conservative default (caller
// treats it as "still in use, do not delete").
func (s *Store) HasActiveImageRef(ctx context.Context, image string) (bool, error) {
	if image == "" {
		return true, nil
	}
	var present int
	err := s.rdb.QueryRowContext(ctx, hasActiveImageRefSQL, image, string(models.SandboxStatusDestroyed), image).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check image references: %w", err)
	}
	return true, nil
}

// SchedulePendingImageGC records (or refreshes) a pending image-deletion
// row for one engine's copy of an image. UPSERT on the (engine, image) PK
// means concurrent or repeated destroys collapse to one row and the TTL clock
// restarts from the most recent destroy — so a busy churn pattern on the same
// image keeps deferring removal instead of racing the janitor. Empty image is
// a no-op; empty engine means "this host's configured engine".
func (s *Store) SchedulePendingImageGC(ctx context.Context, engine, image string, at time.Time) error {
	if image == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pending_image_gc(engine, image, scheduled_at)
		VALUES (?, ?, ?)
		ON CONFLICT(engine, image) DO UPDATE SET scheduled_at = excluded.scheduled_at
	`, strings.TrimSpace(engine), image, at.UTC())
	if err != nil {
		return fmt.Errorf("schedule pending image gc: %w", err)
	}
	return nil
}

// PendingImageGCEntry is one row from the pending_image_gc ledger.
// scheduled_at travels with the image so the janitor can pin its
// remove/delete decision to the exact row it observed — see
// DeletePendingImageGCIfScheduledAt for the refresh-race rationale.
type PendingImageGCEntry struct {
	// Engine is the container engine holding this copy of the image. Empty
	// on rows written before the ledger became engine-aware; the janitor
	// resolves that to the host's configured engine.
	Engine      string
	Image       string
	ScheduledAt time.Time
}

// ListPendingImageGCDue returns rows whose scheduled_at is at or before
// cutoff (the janitor passes now - ImageBuildGCTTL). Ordered by
// scheduled_at so the oldest entries get GC'd first within a sweep.
// `limit` caps the batch so a backlog (janitor disabled for a while
// then re-enabled, or just thousands of destroyed sandboxes sharing a
// few images) doesn't fan out into one huge serial Docker spike per
// tick — pass 0 for unbounded. scheduled_at is returned so the caller
// can guard the conditional delete in DeletePendingImageGCIfScheduledAt.
func (s *Store) ListPendingImageGCDue(ctx context.Context, cutoff time.Time, limit int) ([]PendingImageGCEntry, error) {
	query := `
		SELECT engine, image, scheduled_at FROM pending_image_gc
		WHERE scheduled_at <= ?
		ORDER BY scheduled_at
	`
	args := []any{cutoff.UTC()}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list pending image gc due: %w", err)
	}
	defer rows.Close()
	var out []PendingImageGCEntry
	for rows.Next() {
		var entry PendingImageGCEntry
		if err := rows.Scan(&entry.Engine, &entry.Image, &entry.ScheduledAt); err != nil {
			return nil, fmt.Errorf("scan pending image gc row: %w", err)
		}
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending image gc rows: %w", err)
	}
	return out, nil
}

// DeletePendingImageGC removes the ledger row for an image
// unconditionally. Used when the janitor decides the image is back in
// use (HasActiveImageRef = true) and the row should be dropped
// regardless of timestamp — the destroy path will re-schedule with a
// fresh timestamp if the image goes idle again. Missing rows are not
// an error.
func (s *Store) DeletePendingImageGC(ctx context.Context, engine, image string) error {
	if image == "" {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM pending_image_gc WHERE engine = ? AND image = ?`,
		strings.TrimSpace(engine), image); err != nil {
		return fmt.Errorf("delete pending image gc: %w", err)
	}
	return nil
}

// RefreshPendingImageGCIfExists pushes the row's scheduled_at forward
// when (and only when) a row for image is already present. The Create
// path calls this after store.Create succeeds, so a freshly-used image
// that previously had a pending GC gets its deadline reset from "now"
// instead of inheriting the original destroy's old timestamp.
//
// UPDATE-only (not UPSERT) on purpose: a row should only ever exist
// when a destroy has scheduled an image for cleanup. We do NOT want
// the create path inserting one — that would turn pending_image_gc
// into a one-row-per-image-ever-used table. The row-count stays
// bounded by "images destroyed in the last TTL window". Returns
// whether a row was touched, so callers can distinguish "deadline
// pushed forward" from "no pending GC, nothing to push".
// Refreshes every engine's row for the image: a create that uses the image
// keeps it alive wherever it is cached, and the janitor is the only thing that
// removes rows.
func (s *Store) RefreshPendingImageGCIfExists(ctx context.Context, image string, at time.Time) (bool, error) {
	if image == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE pending_image_gc
		SET scheduled_at = ?
		WHERE image = ?
	`, at.UTC(), image)
	if err != nil {
		return false, fmt.Errorf("refresh pending image gc: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n > 0, nil
}

// DeletePendingImageGCIfScheduledAt removes the row only if its
// scheduled_at still matches `at` — i.e. nobody has refreshed the row
// since the janitor observed it. Returns whether the delete actually
// happened so the caller can detect the refresh race.
//
// Why this exists: the sweep does (list, [check active, remove image,
// delete row]). If a destroy of another sandbox sharing the image
// upserts the row with a fresh timestamp between the list and the
// delete, an unconditional delete would silently throw away the
// extended TTL that destroy was supposed to buy. The janitor uses this
// to keep the "TTL clock restarts from the most recent destroy"
// contract under churn.
func (s *Store) DeletePendingImageGCIfScheduledAt(ctx context.Context, engine, image string, at time.Time) (bool, error) {
	if image == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM pending_image_gc
		WHERE engine = ? AND image = ? AND scheduled_at = ?
	`, strings.TrimSpace(engine), image, at.UTC())
	if err != nil {
		return false, fmt.Errorf("conditional delete pending image gc: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n > 0, nil
}

// UpdateTags replaces sandboxes.tags_json on the row matching id and bumps
// updated_at. Used by facades that want to mutate the native tags field
// without round-tripping the entire sandbox struct through Upsert. Returns
// ErrNotFound if no row matches.
func (s *Store) UpdateTags(ctx context.Context, id string, tags map[string]string) error {
	tagsJSON, err := marshalJSON(tags, "{}")
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET tags_json = ?, updated_at = ?
		WHERE id = ?
	`, tagsJSON, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("update sandbox tags: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateLifecycle replaces the lifecycle fields on a sandbox row (the four
// timers plus the serverless opt-in) and bumps updated_at. Other fields are
// untouched. Returns ErrNotFound if no row matches id. The caller must
// validate the Lifecycle first; the store does not re-validate (it would
// couple two layers for no gain). wake_armed is intentionally NOT touched
// here — it transitions on stop/wake events, not on lifecycle edits.
func (s *Store) UpdateLifecycle(ctx context.Context, id string, l models.Lifecycle) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET stop_if_idle_for_ns = ?,
		    destroy_if_idle_for_ns = ?,
		    stop_at_age_ns = ?,
		    destroy_at_age_ns = ?,
		    serverless = ?,
		    restart_on_failure = ?,
		    destroy_after_exit_for_ns = ?,
		    updated_at = ?
		WHERE id = ?
	`,
		int64(l.StopIfIdleFor),
		int64(l.DestroyIfIdleFor),
		int64(l.StopAtAge),
		int64(l.DestroyAtAge),
		boolToInt(l.Serverless),
		boolToInt(l.RestartOnFailure),
		int64(l.DestroyAfterExitFor),
		time.Now().UTC(),
		id,
	)
	if err != nil {
		return fmt.Errorf("update sandbox lifecycle: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// NetCounterDelta is one sandbox's byte counts since the previous netstats
// poll. Both are non-negative.
type NetCounterDelta struct {
	SandboxID string
	BytesIn   int64
	BytesOut  int64
	// Seen, when set, is the kernel counter reading these bytes were
	// measured up to. It is written by the same UPDATE as the bytes, so the
	// store never holds a credit without the reading it came from, nor the
	// other way round: a crash or a failed batch leaves both as they were,
	// and the next poll measures from the old reading again. Nil keeps the
	// stored reading.
	Seen *NetSeen
}

// NetSeen is the netstats reading a sandbox's cumulative counters were last
// credited up to (issue #69). The poller measures the next reading against
// it, so traffic is neither dropped at a sandbox's start nor counted twice
// after a sandboxd restart.
//
// PID tells three states apart: NetSeenUnknown (the column default, so every
// row written before the column existed, or by a build that does not write
// it), NetSeenNew (a row Create made, nothing credited yet), or the PID of
// the process the counters were read through.
//
// The row keeps BytesIn/BytesOut as offsets from its cumulative counters
// (net_seen_in_offset = reading - net_bytes_in, written with the bytes), and
// ListNetstatsTargets adds the counters back. Bytes credited with no reading
// therefore raise the reading by the same amount: a build that does not
// write readings (the previous release, after a rollback) credits traffic,
// and the next reading here counts only what that build did not.
type NetSeen struct {
	PID      int
	BytesIn  int64
	BytesOut int64
}

const (
	// NetSeenUnknown: what the row has been credited is not known, so the
	// next reading is only a baseline (the behaviour before #69).
	NetSeenUnknown = 0
	// NetSeenNew: nothing has been credited, so the next reading is all of
	// the sandbox's traffic since its network came up.
	NetSeenNew = -1
)

// NetstatsTarget is one started sandbox for the netstats poller, with the
// reading its counters were last credited up to.
type NetstatsTarget struct {
	ID          string
	ContainerID string
	Seen        NetSeen
}

// ListNetstatsTargets returns every started sandbox's id, container id and
// last credited netstats reading. The poller runs this every tick (issue
// #70): it reads five columns of the started rows and nothing else, where a
// full List decoded every row of every status and attached its ports.
func (s *Store) ListNetstatsTargets(ctx context.Context) ([]NetstatsTarget, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, container_id, net_seen_pid,
			CASE WHEN net_seen_pid > 0 THEN net_bytes_in + net_seen_in_offset ELSE 0 END,
			CASE WHEN net_seen_pid > 0 THEN net_bytes_out + net_seen_out_offset ELSE 0 END
		FROM sandboxes
		WHERE status = ?
	`, string(models.SandboxStatusStarted))
	if err != nil {
		return nil, fmt.Errorf("list netstats targets: %w", err)
	}
	defer rows.Close()
	var out []NetstatsTarget
	for rows.Next() {
		var t NetstatsTarget
		if err := rows.Scan(&t.ID, &t.ContainerID, &t.Seen.PID, &t.Seen.BytesIn, &t.Seen.BytesOut); err != nil {
			return nil, fmt.Errorf("scan netstats target: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list netstats targets: %w", err)
	}
	return out, nil
}

// NetCounterTotals is a sandbox's cumulative counters, caps and quota flag
// as they stand right after a delta, read by the same statement that
// applied it. Index is that delta's position in the ApplyNetCounterDeltas
// input, so a caller can pair totals with its own per-delta data even when
// one sandbox appears twice.
type NetCounterTotals struct {
	Index         int
	SandboxID     string
	OwnerRef      string
	BytesIn       int64
	BytesOut      int64
	BytesInLimit  int64
	BytesOutLimit int64
	QuotaExceeded bool
}

// netCounterBatchRows bounds one ApplyNetCounterDeltas transaction. The
// writer is held for a whole transaction, so a poll over thousands of
// sandboxes is cut into short ones and a create waits behind at most one
// of them, not behind the whole poll. Measured with BenchmarkStoreNetstatsTick
// over 2,000 sandboxes: 64 rows keeps a create that lands mid-poll near 1 ms
// (256 rows: 1-3 ms) for a poll of ~32 ms instead of ~28 ms.
const netCounterBatchRows = 64

// ApplyNetCounterDeltas adds each delta to its sandbox's cumulative counters
// and returns the totals right after, for every sandbox that still exists.
// A sandbox deleted since the poll, or a zero delta with no Seen, is skipped
// without an error. A zero delta with a Seen still records the reading (a
// restarted container whose counters began again). Any negative delta, or a
// Seen that is not a real reading, rejects the whole call before anything is
// written: a Seen with a PID of NetSeenNew would make the next poll credit a
// container's whole counter again.
//
// Deltas are applied netCounterBatchRows at a time, one transaction each.
// The netstats poller used to pay one commit plus a four-query re-read per
// sandbox per poll, all on the single writer (BenchmarkStoreNetstatsTick);
// the totals now come back from the UPDATE itself. Each UPDATE is atomic,
// so a sample is applied whole or not at all. On an error the returned
// totals cover exactly the batches that committed before it.
func (s *Store) ApplyNetCounterDeltas(ctx context.Context, deltas []NetCounterDelta) ([]NetCounterTotals, error) {
	for _, d := range deltas {
		if d.BytesIn < 0 || d.BytesOut < 0 {
			return nil, fmt.Errorf("net counter deltas must be non-negative (sandbox=%s in=%d out=%d)", d.SandboxID, d.BytesIn, d.BytesOut)
		}
		if d.Seen != nil && (d.Seen.PID <= 0 || d.Seen.BytesIn < 0 || d.Seen.BytesOut < 0) {
			return nil, fmt.Errorf("net seen reading must have a pid and non-negative counters (sandbox=%s pid=%d in=%d out=%d)", d.SandboxID, d.Seen.PID, d.Seen.BytesIn, d.Seen.BytesOut)
		}
	}
	totals := make([]NetCounterTotals, 0, len(deltas))
	for start := 0; start < len(deltas); start += netCounterBatchRows {
		end := min(start+netCounterBatchRows, len(deltas))
		committed := len(totals)
		var err error
		if totals, err = s.applyNetCounterBatch(ctx, deltas[start:end], start, totals); err != nil {
			return totals[:committed], err
		}
	}
	return totals, nil
}

func (s *Store) applyNetCounterBatch(ctx context.Context, deltas []NetCounterDelta, offset int, totals []NetCounterTotals) ([]NetCounterTotals, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return totals, fmt.Errorf("begin net counter batch: %w", err)
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `
		UPDATE sandboxes
		SET net_bytes_in = net_bytes_in + ?1,
		    net_bytes_out = net_bytes_out + ?2,
		    -- SET reads the row as it was, so net_bytes_in + ?1 is the new
		    -- total. A NULL reading leaves the offsets as they were.
		    net_seen_pid = COALESCE(?3, net_seen_pid),
		    net_seen_in_offset = COALESCE(?4 - (net_bytes_in + ?1), net_seen_in_offset),
		    net_seen_out_offset = COALESCE(?5 - (net_bytes_out + ?2), net_seen_out_offset),
		    updated_at = ?6
		WHERE id = ?7
		RETURNING owner_ref, net_bytes_in, net_bytes_out,
			net_bytes_in_limit, net_bytes_out_limit, net_quota_exceeded
	`)
	if err != nil {
		return totals, fmt.Errorf("prepare net counter batch: %w", err)
	}
	defer stmt.Close()
	now := time.Now().UTC()
	for i, d := range deltas {
		if d.BytesIn == 0 && d.BytesOut == 0 && d.Seen == nil {
			continue
		}
		var seenPID, seenIn, seenOut any
		if d.Seen != nil {
			seenPID, seenIn, seenOut = d.Seen.PID, d.Seen.BytesIn, d.Seen.BytesOut
		}
		t := NetCounterTotals{Index: offset + i, SandboxID: d.SandboxID}
		err := stmt.QueryRowContext(ctx, d.BytesIn, d.BytesOut, seenPID, seenIn, seenOut, now, d.SandboxID).Scan(
			&t.OwnerRef, &t.BytesIn, &t.BytesOut, &t.BytesInLimit, &t.BytesOutLimit, &t.QuotaExceeded)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return totals, fmt.Errorf("update sandbox net counters: %w", err)
		}
		totals = append(totals, t)
	}
	if err := tx.Commit(); err != nil {
		return totals, fmt.Errorf("commit net counter batch: %w", err)
	}
	return totals, nil
}

// SetNetworkLimits replaces the per-sandbox network byte caps. Zero means
// unlimited; negative values are rejected. The handler validates first so
// the store does not re-validate. Returns ErrNotFound if no row matches id.
func (s *Store) SetNetworkLimits(ctx context.Context, id string, bytesInLimit, bytesOutLimit int64) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET net_bytes_in_limit = ?,
		    net_bytes_out_limit = ?,
		    updated_at = ?
		WHERE id = ?
	`, bytesInLimit, bytesOutLimit, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set sandbox net limits: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkNetworkQuotaExceeded flips the flag on. detectedAt records when the
// crossover was first observed so the API can surface it to the SDK. Calls
// when already-exceeded preserve the original detectedAt — the trigger time
// is the interesting one, not the most recent re-observation.
func (s *Store) MarkNetworkQuotaExceeded(ctx context.Context, id string, detectedAt time.Time) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET net_quota_exceeded = 1,
		    net_quota_exceeded_at = COALESCE(net_quota_exceeded_at, ?),
		    updated_at = ?
		WHERE id = ?
	`, detectedAt.UTC(), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("mark sandbox network quota exceeded: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearNetworkQuotaExceeded resets the flag and the detection timestamp.
// Used when an operator raises the limit (or sets it to unlimited) and the
// counter is no longer over the new ceiling.
func (s *Store) ClearNetworkQuotaExceeded(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET net_quota_exceeded = 0,
		    net_quota_exceeded_at = NULL,
		    updated_at = ?
		WHERE id = ?
	`, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("clear sandbox network quota exceeded: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetWakeArmed toggles the wake_armed flag and bumps updated_at. The flag
// is set when the sandbox stops in a way that should auto-resume on the
// next inbound HTTP request (lifecycle idle / involuntary exit, both
// while Lifecycle.Serverless is true). It is cleared on a manual stop and
// after a successful wake. Returns ErrNotFound if no row matches id.
//
// This is a dedicated setter rather than going through Upsert so the
// stop-event path and wake completion don't race the rest of the runtime
// state on the row (status, container_id, container_ip, etc.).
func (s *Store) SetWakeArmed(ctx context.Context, id string, armed bool) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET wake_armed = ?,
		    updated_at = ?
		WHERE id = ?
	`, boolToInt(armed), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set wake_armed: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetConversionRestore writes the conversion_restore column: r as JSON, or
// NULL for nil (models.Sandbox.ConversionRestore). A snapshot format
// conversion saves a stopped sandbox's reason and wake setting before it
// starts it; a user's start or stop clears them. The caller holds the
// sandbox's lifecycle boundary: only writes under it touch the column.
// Returns ErrNotFound if no row matches id.
func (s *Store) SetConversionRestore(ctx context.Context, id string, r *models.ConversionRestore) error {
	var value any
	if r != nil {
		raw, err := json.Marshal(r)
		if err != nil {
			return fmt.Errorf("encode conversion restore: %w", err)
		}
		value = string(raw)
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET conversion_restore = ?,
		    updated_at = ?
		WHERE id = ?
	`, value, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set conversion_restore: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// FinishConversionRestore is a conversion's last write: a stopped row with
// conversion_restore set gets back r's reason and exit code, and the
// column is cleared, in one statement, so no crash leaves the reason put
// back with the column still set, or the other way round. The wake setting
// is not written here: the stop already armed it or not, with its routes
// (stopSandboxLocked's wake rule). set reports whether the row was written
// (false for a row that is not stopped, has nothing saved, or is gone).
func (s *Store) FinishConversionRestore(ctx context.Context, id string, r models.ConversionRestore) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET status_reason = ?, exit_code = ?, conversion_restore = NULL, updated_at = ?
		WHERE id = ? AND status = ? AND conversion_restore IS NOT NULL
	`, r.Reason, nullableInt(r.ExitCode), time.Now().UTC(), id, string(models.SandboxStatusStopped))
	if err != nil {
		return false, fmt.Errorf("finish conversion restore: %w", err)
	}
	affected, err := result.RowsAffected()
	return err == nil && affected == 1, nil
}

// RevokeSandboxTokens moves the sandbox's tokens_not_before forward to
// notBefore and returns the value the row now holds. It never moves it
// back: a second revoke with an older clock reading, or a retry, keeps the
// later value, so a repeated call can only refuse more tokens, never bring
// one back. updated_at is left alone, as nothing a caller reads about the
// sandbox changed. Returns ErrNotFound if no row matches id.
func (s *Store) RevokeSandboxTokens(ctx context.Context, id string, notBefore int64) (int64, error) {
	var stored int64
	err := s.db.QueryRowContext(ctx, `
		UPDATE sandboxes
		SET tokens_not_before = MAX(tokens_not_before, ?)
		WHERE id = ?
		RETURNING tokens_not_before
	`, notBefore, id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("revoke sandbox tokens: %w", err)
	}
	return stored, nil
}

// SetAllowPublicTraffic flips the public-exposure flag together with the
// derived public_url in one statement. The expose_port opt-in path (the only
// way a private sandbox becomes public after create) is the caller; the two
// columns must move atomically because every Get materializes both — a
// public row with an empty public_url (or the reverse) would misreport
// reachability. A dedicated setter rather than Upsert so the flip doesn't
// race the runtime-state machine on the rest of the row.
func (s *Store) SetAllowPublicTraffic(ctx context.Context, id string, allow bool, publicURL string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET allow_public_traffic = ?,
		    public_url = ?,
		    updated_at = ?
		WHERE id = ?
	`, boolToInt(allow), publicURL, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set allow_public_traffic: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAutoImportPending toggles the AOCR auto-import retry flag. The post-pull
// auto-import path sets it to true on failure; the reconciler clears it after
// a successful import. The reconciler must call this rather than Upsert to
// avoid racing the runtime-state machine on the rest of the sandbox row.
func (s *Store) SetAutoImportPending(ctx context.Context, id string, pending bool) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET auto_import_pending = ?,
		    updated_at = ?
		WHERE id = ?
	`, boolToInt(pending), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set auto_import_pending: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAutoImportPendingIDs returns the IDs of sandboxes whose post-pull
// auto-import has not yet succeeded. Returns IDs only (not full Sandbox
// rows) so the reconciler can fetch+retry one at a time and skip rows that
// have meanwhile been deleted without holding a large in-memory snapshot.
// Hits the partial index on (auto_import_pending = 1).
func (s *Store) ListAutoImportPendingIDs(ctx context.Context) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id FROM sandboxes
		WHERE auto_import_pending = 1
		ORDER BY updated_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list auto_import_pending sandboxes: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan auto_import_pending id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// MarkSandboxRollbackPending records that the create of id failed and its
// rollback has not finished (models.Sandbox.RollbackPending). It only ever
// sets the flag: the row's delete is what ends it. ErrNotFound when there is
// no row, which for a rollback means there is nothing left to roll back.
//
// A restore hold on the row closes in the same transaction (close reason
// create_undo). A create the client was told failed is this node's own to
// undo, so a reset does not hold a row marked before it
// (ConfirmCellGenerationReset), and the mark ends a hold the reset wrote
// while the create was still in flight. Left open, that hold would stop
// the undo for good: the rollback-pending sweep skips a held row, and a
// destroy without the act token is refused.
func (s *Store) MarkSandboxRollbackPending(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mark rollback_pending: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx,
		`UPDATE sandboxes SET rollback_pending = 1, updated_at = ? WHERE id = ?`,
		now, id)
	if err != nil {
		return fmt.Errorf("mark rollback_pending: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark rollback_pending rows affected: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	closed, err := s.closeRestoreHoldTx(ctx, tx, id, RestoreHoldClosedCreateUndo, now)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mark rollback_pending: %w", err)
	}
	s.holds.release(id, cellHoldRestore, closed)
	return nil
}

// ListRollbackPendingIDs returns the ids of rows marked rollback-pending,
// least recently written first. It hits the partial index on
// (rollback_pending = 1), so it is an empty probe in the steady state.
func (s *Store) ListRollbackPendingIDs(ctx context.Context) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id FROM sandboxes
		WHERE rollback_pending = 1
		ORDER BY updated_at ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list rollback_pending sandboxes: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan rollback_pending id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Delete removes a sandbox row. The FK cascade takes its volume attachments
// with it, which can be the last link from any sandbox to a
// delete_with_sandbox volume; so the same transaction writes the reclaim
// ledger row (pending_volume_deletions) of every such volume this sandbox
// was the only holder of. Whatever the caller did or failed to do before,
// the volume can no longer lose its cleanup record: the reclaim sweep
// deletes its row and then its bytes. A volume another sandbox still holds
// is left to that sandbox's delete.
func (s *Store) Delete(ctx context.Context, id string) error {
	removed, err := s.deleteSandboxRow(ctx, id, "", false)
	if err == nil && !removed {
		return ErrNotFound
	}
	return err
}

// DeleteLifetime is Delete for one lifetime of id: it removes the row only
// while it is still the lifetime the caller read (its audit_incarnation_id),
// and reports whether it removed it. A sandbox id is used again after a
// delete (an Idempotency-Key retry, a failover recreate), and two paths can
// tear down the same lifetime (an API destroy and a reconcile reap). The
// one that comes second finds no row, or a later lifetime's row under the
// same id: it removes nothing and gets false, so it leaves that lifetime's
// row, and its attachments and ports with it, alone (#1954).
//
// A row written before lifetimes were recorded (empty
// audit_incarnation_id) names none, and any caller removes it, as before. A
// caller that read such a row (empty incarnationID) removes only such a
// row: never one that names a lifetime, which is a later create's.
func (s *Store) DeleteLifetime(ctx context.Context, id, incarnationID string) (bool, error) {
	return s.deleteSandboxRow(ctx, id, strings.TrimSpace(incarnationID), true)
}

func (s *Store) deleteSandboxRow(ctx context.Context, id, incarnationID string, scoped bool) (bool, error) {
	// The lifetime test, as SQL: the whole delete (and the volume ledger
	// below) applies only to a row it matches.
	match, args := `id = ?`, []any{id}
	if scoped {
		match, args = `id = ? AND (audit_incarnation_id = ? OR audit_incarnation_id = '')`, []any{id, incarnationID}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin delete sandbox: %w", err)
	}
	defer tx.Rollback()
	// The cell guard first: a held id goes only with the act token, and
	// then its open journal rows close in this same transaction.
	closedHolds, err := s.cellGuardTx(ctx, tx, id)
	if err != nil {
		return false, err
	}
	// WHERE is required before the upsert clause of an INSERT ... SELECT.
	// The EXISTS keeps a delete that will not match from writing ledger
	// rows for another lifetime's attachments.
	ledgerArgs := append([]any{time.Now().UTC(), id, id}, args...)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO pending_volume_deletions (volume_id, tenant, name, backend, source, created_at)
		SELECT DISTINCT v.id, v.tenant, v.name, v.backend, v.source, ?
		FROM volume_attachments a
		JOIN volumes v ON v.id = a.volume_id AND v.tenant = a.tenant
		WHERE a.sandbox_id = ? AND v.delete_with_sandbox = 1 AND v.source <> ''
			AND NOT EXISTS (
				SELECT 1 FROM volume_attachments o
				WHERE o.tenant = v.tenant AND o.volume_id = v.id AND o.sandbox_id <> ?
			)
			AND EXISTS (SELECT 1 FROM sandboxes WHERE `+match+`)
		ON CONFLICT(volume_id) DO UPDATE SET
			tenant = excluded.tenant,
			name = excluded.name,
			backend = excluded.backend,
			source = excluded.source,
			created_at = excluded.created_at
	`, ledgerArgs...); err != nil {
		return false, fmt.Errorf("record delete_with_sandbox volumes: %w", err)
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM sandboxes WHERE `+match, args...)
	if err != nil {
		return false, fmt.Errorf("delete sandbox: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit delete sandbox: %w", err)
	}
	s.releaseCellHolds(id, closedHolds)
	return true, nil
}

// RollbackSandboxCreate removes a sandbox that never completed its create
// transaction together with only its explicit audit-incarnation row inserted
// by Create. Older incarnation rows may belong to a previously deleted sandbox
// that reused the same deterministic ID; deleting them would create a retained
// evidence authorization vacuum. A normal Delete intentionally retains the
// current row.
func (s *Store) RollbackSandboxCreate(ctx context.Context, id, incarnationID string) error {
	id = strings.TrimSpace(id)
	incarnationID = strings.TrimSpace(incarnationID)
	if id == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sandbox create rollback: %w", err)
	}
	defer tx.Rollback()
	// Only the row this create wrote (#1954): the id's create lease keeps
	// other creates out, but not a destroy, and after one a later lifetime
	// of the id is not this rollback's. An empty incarnationID matches only
	// a row that names no lifetime either.
	if _, err := tx.ExecContext(ctx, `DELETE FROM sandboxes WHERE id = ? AND (audit_incarnation_id = ? OR audit_incarnation_id = '')`, id, incarnationID); err != nil {
		return fmt.Errorf("delete sandbox during create rollback: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sandbox_audit_acl WHERE sandbox_id = ? AND incarnation_id = ?`, id, incarnationID); err != nil {
		return fmt.Errorf("delete sandbox audit acl during create rollback: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox create rollback: %w", err)
	}
	return nil
}

// ensureSandboxLookupNameAvailable keeps the user-facing sandbox lookup
// namespace unambiguous. Handlers resolve by id first and name second, so a
// name that equals another sandbox's id would otherwise be permanently
// shadowed. The inverse is also rejected for caller-supplied ids.
//
// Callers pass the write transaction that inserts the row, so the check and
// the insert are one atomic step under the single writer. The id-against-
// names query cannot use idx_sandboxes_name (owner_ref leads it) and scans
// the table; on the writer's connection those pages are already cached.
func ensureSandboxLookupNameAvailable(ctx context.Context, q queryRower, id, name string) error {
	id = strings.TrimSpace(id)
	name = strings.TrimSpace(name)
	if name != "" {
		var existingID string
		err := q.QueryRowContext(ctx, `
			SELECT id FROM sandboxes
			WHERE id = ? AND id <> ?
			LIMIT 1
		`, name, id).Scan(&existingID)
		if err == nil {
			return ErrSandboxNameConflict
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check sandbox name against ids: %w", err)
		}
	}
	if id != "" {
		var existingID string
		err := q.QueryRowContext(ctx, sandboxIDTakenAsNameSQL, id, id).Scan(&existingID)
		if err == nil {
			return ErrSandboxNameConflict
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check sandbox id against names: %w", err)
		}
	}
	return nil
}

// UpsertCompatState writes the facade-private state blob for (sandboxID,
// facade). stateJSON is opaque to the store — each facade defines its own
// schema inside it. created_at is preserved on update so list ordering
// stays stable.
func (s *Store) UpsertCompatState(ctx context.Context, sandboxID, facade, stateJSON string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return fmt.Errorf("upsert compat state: sandbox_id is required")
	}
	if strings.TrimSpace(facade) == "" {
		return fmt.Errorf("upsert compat state: facade is required")
	}
	body := strings.TrimSpace(stateJSON)
	if body == "" {
		body = "{}"
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sandbox_compat_state (sandbox_id, facade, state_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(sandbox_id, facade) DO UPDATE SET
			state_json = excluded.state_json,
			updated_at = excluded.updated_at
	`, strings.TrimSpace(sandboxID), strings.TrimSpace(facade), body, now, now)
	if err != nil {
		return fmt.Errorf("upsert compat state: %w", err)
	}
	return nil
}

// GetCompatState returns the state blob for (sandboxID, facade), or
// ErrNotFound when no row exists. Callers unmarshal state_json themselves.
func (s *Store) GetCompatState(ctx context.Context, sandboxID, facade string) (*models.SandboxCompatState, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT sandbox_id, facade, state_json, created_at, updated_at
		FROM sandbox_compat_state
		WHERE sandbox_id = ? AND facade = ?
	`, strings.TrimSpace(sandboxID), strings.TrimSpace(facade))
	state, err := scanCompatState(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get compat state: %w", err)
	}
	return state, nil
}

// ListCompatState returns every row for the given facade keyed by
// sandbox_id. Empty result is map of length zero, not nil — callers can
// always index into it.
func (s *Store) ListCompatState(ctx context.Context, facade string) (map[string]models.SandboxCompatState, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, facade, state_json, created_at, updated_at
		FROM sandbox_compat_state
		WHERE facade = ?
		ORDER BY sandbox_id ASC
	`, strings.TrimSpace(facade))
	if err != nil {
		return nil, fmt.Errorf("list compat state: %w", err)
	}
	defer rows.Close()

	items := map[string]models.SandboxCompatState{}
	for rows.Next() {
		state, err := scanCompatState(rows)
		if err != nil {
			return nil, fmt.Errorf("scan compat state: %w", err)
		}
		items[state.SandboxID] = *state
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate compat state: %w", err)
	}
	return items, nil
}

// ListCompatStateByOwner is ListCompatState narrowed to one owner's sandboxes,
// joining sandbox_compat_state to sandboxes on the id. A scoped caller (a user
// token) only ever needs its own rows, so the service uses this instead of
// scanning every tenant's compat rows on each list — the fleet-wide scan is a
// real cost at 100k sandboxes, and returning only the owner's rows keeps the
// owner check inside the shared helper rather than relying on the caller.
func (s *Store) ListCompatStateByOwner(ctx context.Context, facade, ownerRef string) (map[string]models.SandboxCompatState, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT cs.sandbox_id, cs.facade, cs.state_json, cs.created_at, cs.updated_at
		FROM sandbox_compat_state cs
		JOIN sandboxes s ON s.id = cs.sandbox_id
		WHERE cs.facade = ? AND s.owner_ref = ?
		ORDER BY cs.sandbox_id ASC
	`, strings.TrimSpace(facade), strings.TrimSpace(ownerRef))
	if err != nil {
		return nil, fmt.Errorf("list compat state by owner: %w", err)
	}
	defer rows.Close()

	items := map[string]models.SandboxCompatState{}
	for rows.Next() {
		state, err := scanCompatState(rows)
		if err != nil {
			return nil, fmt.Errorf("scan compat state: %w", err)
		}
		items[state.SandboxID] = *state
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate compat state: %w", err)
	}
	return items, nil
}

// ResolveSandboxIDByName returns the ID of ownerRef's sandbox called name, or
// ErrNotFound if no row matches. Names are unique per owner
// (idx_sandboxes_name), and ownerRef "" is the operator namespace, so at most
// one row matches. Empty input is rejected so an accidental "" lookup does
// not match a no-name sandbox via the partial unique index's escape hatch.
func (s *Store) ResolveSandboxIDByName(ctx context.Context, ownerRef, name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", ErrNotFound
	}
	row := s.rdb.QueryRowContext(ctx, `SELECT id FROM sandboxes WHERE owner_ref = ? AND name = ?`, strings.TrimSpace(ownerRef), trimmed)
	var sandboxID string
	if err := row.Scan(&sandboxID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("resolve sandbox id by name: %w", err)
	}
	return sandboxID, nil
}

// UpsertSnapshotAlias maps a facade-shaped alternate identifier onto a
// native sandbox_snapshots row. created_at is preserved on update.
func (s *Store) UpsertSnapshotAlias(ctx context.Context, alias models.SnapshotAlias) error {
	if strings.TrimSpace(alias.Alias) == "" {
		return fmt.Errorf("upsert snapshot alias: alias is required")
	}
	if strings.TrimSpace(alias.SnapshotName) == "" {
		return fmt.Errorf("upsert snapshot alias: snapshot_name is required")
	}
	extraNamesJSON, err := marshalJSON(alias.ExtraNames, "[]")
	if err != nil {
		return fmt.Errorf("marshal snapshot alias names: %w", err)
	}
	now := time.Now().UTC()
	createdAt := alias.CreatedAt.UTC()
	if alias.CreatedAt.IsZero() {
		createdAt = now
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO snapshot_aliases (alias, snapshot_name, facade, extra_names_json, state_json, created_at, updated_at, owner_ref)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(alias) DO UPDATE SET
			snapshot_name = excluded.snapshot_name,
			facade = excluded.facade,
			extra_names_json = excluded.extra_names_json,
			state_json = excluded.state_json,
			updated_at = excluded.updated_at,
			owner_ref = excluded.owner_ref
	`,
		strings.TrimSpace(alias.Alias),
		strings.TrimSpace(alias.SnapshotName),
		strings.TrimSpace(alias.Facade),
		extraNamesJSON,
		alias.StateJSON,
		createdAt,
		now,
		strings.TrimSpace(alias.OwnerRef),
	)
	if err != nil {
		return fmt.Errorf("upsert snapshot alias: %w", err)
	}
	return nil
}

// GetSnapshotAlias returns the alias row, or ErrNotFound if the alias
// does not exist.
func (s *Store) GetSnapshotAlias(ctx context.Context, alias string) (*models.SnapshotAlias, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT alias, snapshot_name, facade, extra_names_json, state_json, created_at, updated_at, owner_ref
		FROM snapshot_aliases
		WHERE alias = ?
	`, strings.TrimSpace(alias))
	got, err := scanSnapshotAlias(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get snapshot alias: %w", err)
	}
	return got, nil
}

// ListSnapshotAliases returns all alias rows for the given facade keyed
// by alias. Pass empty facade to fetch every alias regardless of facade.
func (s *Store) ListSnapshotAliases(ctx context.Context, facade string) (map[string]models.SnapshotAlias, error) {
	var rows *sql.Rows
	var err error
	trimmed := strings.TrimSpace(facade)
	if trimmed == "" {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT alias, snapshot_name, facade, extra_names_json, state_json, created_at, updated_at, owner_ref
			FROM snapshot_aliases
			ORDER BY created_at DESC, alias ASC
		`)
	} else {
		rows, err = s.rdb.QueryContext(ctx, `
			SELECT alias, snapshot_name, facade, extra_names_json, state_json, created_at, updated_at, owner_ref
			FROM snapshot_aliases
			WHERE facade = ?
			ORDER BY created_at DESC, alias ASC
		`, trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("list snapshot aliases: %w", err)
	}
	defer rows.Close()

	items := map[string]models.SnapshotAlias{}
	for rows.Next() {
		alias, err := scanSnapshotAlias(rows)
		if err != nil {
			return nil, fmt.Errorf("scan snapshot alias: %w", err)
		}
		items[alias.Alias] = *alias
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshot aliases: %w", err)
	}
	return items, nil
}

// ListSnapshotAliasesForOwner is ListSnapshotAliases narrowed to aliases whose
// snapshot belongs to ownerRef. Owner-scoped callers use it so another
// tenant's alias rows (and the facade state on them) never leave the store.
func (s *Store) ListSnapshotAliasesForOwner(ctx context.Context, facade, ownerRef string) (map[string]models.SnapshotAlias, error) {
	trimmed := strings.TrimSpace(facade)
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT a.alias, a.snapshot_name, a.facade, a.extra_names_json, a.state_json, a.created_at, a.updated_at, a.owner_ref
		FROM snapshot_aliases a
		WHERE a.owner_ref = ? AND (? = '' OR a.facade = ?)
		ORDER BY a.created_at DESC, a.alias ASC
	`, strings.TrimSpace(ownerRef), trimmed, trimmed)
	if err != nil {
		return nil, fmt.Errorf("list snapshot aliases for owner: %w", err)
	}
	defer rows.Close()

	items := map[string]models.SnapshotAlias{}
	for rows.Next() {
		alias, err := scanSnapshotAlias(rows)
		if err != nil {
			return nil, fmt.Errorf("scan snapshot alias: %w", err)
		}
		items[alias.Alias] = *alias
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshot aliases: %w", err)
	}
	return items, nil
}

// DeleteSnapshotAlias removes the alias row. FK cascade also drops the
// row when its underlying sandbox_snapshots row is deleted, so explicit
// deletes are only needed when the facade wants to forget an alias
// without removing the native snapshot.
func (s *Store) DeleteSnapshotAlias(ctx context.Context, alias string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM snapshot_aliases WHERE alias = ?`, strings.TrimSpace(alias))
	if err != nil {
		return fmt.Errorf("delete snapshot alias: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// ClaimIdempotentRequest is the generic claim/replay primitive for
// caller-retry dedupe. scope is a facade-defined namespace string
// ("e2b.create" today; "daytona.create" or "v1.create" later) so the
// same fingerprint can be reused across facades without colliding.
//
// Three outcomes per call:
//  1. INSERTed a fresh pending row → acquired=true, caller owns the work.
//  2. Found a Ready row whose ReplayUntil has not expired → acquired=false,
//     caller replays the TargetID instead of running the work again.
//  3. Found a Pending row whose LockedUntil has not expired → acquired=false,
//     caller waits.
//
// Stale Pending or Ready rows past their TTLs are reclaimed as a fresh
// Pending row (acquired=true), so a crashed claimer cannot block future
// retries indefinitely.
func (s *Store) ClaimIdempotentRequest(ctx context.Context, scope, fingerprint string, now time.Time, pendingTTL time.Duration) (*models.IdempotentRequestRecord, bool, error) {
	scope = strings.TrimSpace(scope)
	fingerprint = strings.TrimSpace(fingerprint)
	if scope == "" {
		return nil, false, fmt.Errorf("claim idempotent request: scope is required")
	}
	if fingerprint == "" {
		return nil, false, fmt.Errorf("claim idempotent request: fingerprint is required")
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("claim idempotent request: begin tx: %w", err)
	}
	defer tx.Rollback()

	record := &models.IdempotentRequestRecord{
		Scope:       scope,
		Fingerprint: fingerprint,
		State:       models.RequestStatePending,
		LockedUntil: now.Add(pendingTTL),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO request_idempotency (scope, fingerprint, target_id, state, locked_until, replay_until, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scope, fingerprint) DO NOTHING
	`, record.Scope, record.Fingerprint, "", record.State, record.LockedUntil, nil, record.CreatedAt, record.UpdatedAt)
	if err != nil {
		return nil, false, fmt.Errorf("claim idempotent request: insert: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("claim idempotent request: inspect insert: %w", err)
	}
	if inserted > 0 {
		if err := tx.Commit(); err != nil {
			return nil, false, fmt.Errorf("claim idempotent request: commit insert: %w", err)
		}
		return record, true, nil
	}

	record, err = scanIdempotentRequestRecord(tx.QueryRowContext(ctx, `
		SELECT scope, fingerprint, target_id, state, locked_until, replay_until, created_at, updated_at
		FROM request_idempotency
		WHERE scope = ? AND fingerprint = ?
	`, scope, fingerprint))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, fmt.Errorf("claim idempotent request: missing row after insert conflict")
		}
		return nil, false, fmt.Errorf("claim idempotent request: query: %w", err)
	}

	if record.State == models.RequestStateReady && !record.ReplayUntil.IsZero() && record.ReplayUntil.After(now) && strings.TrimSpace(record.TargetID) != "" {
		if err := tx.Commit(); err != nil {
			return nil, false, fmt.Errorf("claim idempotent request: commit ready: %w", err)
		}
		return record, false, nil
	}
	if record.State == models.RequestStatePending && record.LockedUntil.After(now) {
		if err := tx.Commit(); err != nil {
			return nil, false, fmt.Errorf("claim idempotent request: commit pending: %w", err)
		}
		return record, false, nil
	}

	record.TargetID = ""
	record.State = models.RequestStatePending
	record.LockedUntil = now.Add(pendingTTL)
	record.ReplayUntil = time.Time{}
	record.UpdatedAt = now
	if _, err := tx.ExecContext(ctx, `
		UPDATE request_idempotency
		SET target_id = '', state = ?, locked_until = ?, replay_until = NULL, updated_at = ?
		WHERE scope = ? AND fingerprint = ?
	`, record.State, record.LockedUntil, record.UpdatedAt, record.Scope, record.Fingerprint); err != nil {
		return nil, false, fmt.Errorf("claim idempotent request: refresh: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("claim idempotent request: commit refresh: %w", err)
	}
	return record, true, nil
}

// GetIdempotentRequest returns the row for (scope, fingerprint), or
// ErrNotFound when no row exists.
func (s *Store) GetIdempotentRequest(ctx context.Context, scope, fingerprint string) (*models.IdempotentRequestRecord, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT scope, fingerprint, target_id, state, locked_until, replay_until, created_at, updated_at
		FROM request_idempotency
		WHERE scope = ? AND fingerprint = ?
	`, strings.TrimSpace(scope), strings.TrimSpace(fingerprint))
	record, err := scanIdempotentRequestRecord(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get idempotent request: %w", err)
	}
	return record, nil
}

// CompleteIdempotentRequest moves a Pending row to Ready, recording the
// target ID the work produced and extending the lock-and-replay window
// out to replayTTL from now. Returns ErrNotFound if no row matched —
// indicating either a programming error or a too-aggressive cleanup that
// removed the row mid-flight.
func (s *Store) CompleteIdempotentRequest(ctx context.Context, scope, fingerprint, targetID string, now time.Time, replayTTL time.Duration) error {
	now = now.UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE request_idempotency
		SET target_id = ?, state = ?, locked_until = ?, replay_until = ?, updated_at = ?
		WHERE scope = ? AND fingerprint = ?
	`, strings.TrimSpace(targetID), models.RequestStateReady, now, now.Add(replayTTL), now, strings.TrimSpace(scope), strings.TrimSpace(fingerprint))
	if err != nil {
		return fmt.Errorf("complete idempotent request: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteIdempotentRequest drops the row outright. Used by failure paths
// where the in-flight write rolled back and the next retry should run
// the work again from scratch instead of waiting for LockedUntil.
func (s *Store) DeleteIdempotentRequest(ctx context.Context, scope, fingerprint string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM request_idempotency WHERE scope = ? AND fingerprint = ?`, strings.TrimSpace(scope), strings.TrimSpace(fingerprint))
	if err != nil {
		return fmt.Errorf("delete idempotent request: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateSnapshot(ctx context.Context, snapshot *models.SandboxSnapshot) error {
	entrypointJSON, err := marshalJSON(snapshot.Entrypoint, "[]")
	if err != nil {
		return err
	}
	var imageVerifiedAt any
	if snapshot.ImageVerifiedAt != nil {
		imageVerifiedAt = snapshot.ImageVerifiedAt.UTC()
	}
	pushState := strings.TrimSpace(snapshot.PushState)
	if pushState == "" {
		pushState = models.SnapshotPushStateActive
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sandbox_snapshots (name, image, image_id, source_sandbox_id, created_at,
			entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
			image_distribution_mode, image_digest, image_registry_ref, image_verified_at,
			push_state, push_error, owner_ref)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		strings.TrimSpace(snapshot.Name),
		strings.TrimSpace(snapshot.Image),
		strings.TrimSpace(snapshot.ImageID),
		strings.TrimSpace(snapshot.SourceSandboxID),
		snapshot.CreatedAt.UTC(),
		entrypointJSON,
		strings.TrimSpace(snapshot.RegionID),
		snapshot.CPU,
		snapshot.MemoryMB,
		snapshot.DiskGB,
		snapshot.GPU,
		strings.TrimSpace(snapshot.ImageDistributionMode),
		strings.TrimSpace(snapshot.ImageDigest),
		strings.TrimSpace(snapshot.ImageRegistryRef),
		imageVerifiedAt,
		pushState,
		strings.TrimSpace(snapshot.PushError),
		strings.TrimSpace(snapshot.OwnerRef),
	)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return ErrSnapshotNameConflict
		}
		return fmt.Errorf("create snapshot: %w", err)
	}
	return nil
}

func (s *Store) GetSnapshot(ctx context.Context, ownerRef, name string) (*models.SandboxSnapshot, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT name, image, image_id, source_sandbox_id, created_at,
			entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
			image_distribution_mode, image_digest, image_registry_ref, image_verified_at,
			push_state, push_error, owner_ref
		FROM sandbox_snapshots
		WHERE owner_ref = ? AND name = ?
	`, strings.TrimSpace(ownerRef), strings.TrimSpace(name))
	snapshot, err := scanSnapshot(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get snapshot: %w", err)
	}
	return snapshot, nil
}

// GetSnapshotByNames returns the snapshot whose name is the earliest of names
// that one exists for, in one primary-key lookup per name and one statement.
// The create path resolves an image through it with every spelling the
// engine treats as that image, so "snap:latest" cannot reach snapshot
// "snap" without its owner check.
func (s *Store) GetSnapshotByNames(ctx context.Context, ownerRef string, names []string) (*models.SandboxSnapshot, error) {
	if len(names) == 0 {
		return nil, ErrNotFound
	}
	args := make([]any, 0, len(names)+1)
	args = append(args, strings.TrimSpace(ownerRef))
	for _, name := range names {
		args = append(args, strings.TrimSpace(name))
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT name, image, image_id, source_sandbox_id, created_at,
			entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
			image_distribution_mode, image_digest, image_registry_ref, image_verified_at,
			push_state, push_error, owner_ref
		FROM sandbox_snapshots
		WHERE owner_ref = ? AND name IN (?`+strings.Repeat(", ?", len(names)-1)+`)
	`, args...)
	if err != nil {
		return nil, fmt.Errorf("get snapshot by names: %w", err)
	}
	defer rows.Close()
	found := map[string]*models.SandboxSnapshot{}
	for rows.Next() {
		snapshot, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("get snapshot by names: %w", err)
		}
		found[snapshot.Name] = snapshot
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("get snapshot by names: %w", err)
	}
	for _, name := range args {
		if snapshot, ok := found[name.(string)]; ok {
			return snapshot, nil
		}
	}
	return nil, ErrNotFound
}

// maxSnapshotsByImage bounds GetSnapshotsByImage. One image backs one
// committed snapshot plus whatever names were registered for it; a caller
// only needs to find one it may see.
const maxSnapshotsByImage = 64

func snapshotsByImageSQL(images int) string {
	return `
		SELECT name, image, image_id, source_sandbox_id, created_at,
			entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
			image_distribution_mode, image_digest, image_registry_ref, image_verified_at,
			push_state, push_error, owner_ref
		FROM sandbox_snapshots
		WHERE image IN (?` + strings.Repeat(", ?", images-1) + `)
		ORDER BY name
		LIMIT ?`
}

// GetSnapshotsByImage returns the snapshots whose image is any of images,
// ordered by name: the snapshot an image was committed for, and any
// registered under that image.
func (s *Store) GetSnapshotsByImage(ctx context.Context, images []string) ([]*models.SandboxSnapshot, error) {
	if len(images) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(images)+1)
	for _, image := range images {
		args = append(args, strings.TrimSpace(image))
	}
	args = append(args, maxSnapshotsByImage)
	rows, err := s.rdb.QueryContext(ctx, snapshotsByImageSQL(len(images)), args...)
	if err != nil {
		return nil, fmt.Errorf("get snapshots by image: %w", err)
	}
	defer rows.Close()
	var out []*models.SandboxSnapshot
	for rows.Next() {
		snapshot, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("get snapshots by image: %w", err)
		}
		out = append(out, snapshot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("get snapshots by image: %w", err)
	}
	return out, nil
}

func (s *Store) ListSnapshots(ctx context.Context) ([]*models.SandboxSnapshot, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT name, image, image_id, source_sandbox_id, created_at,
			entrypoint_json, region_id, cpu, memory_mb, disk_gb, gpu,
			image_distribution_mode, image_digest, image_registry_ref, image_verified_at,
			push_state, push_error, owner_ref
		FROM sandbox_snapshots
		ORDER BY created_at DESC, name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	defer rows.Close()

	var items []*models.SandboxSnapshot
	for rows.Next() {
		snapshot, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("scan snapshot: %w", err)
		}
		items = append(items, snapshot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshots: %w", err)
	}
	return items, nil
}

// DeleteSnapshot removes a snapshot row and records no registry
// retirement; see DeleteSnapshotRetiringRegistryCopy.
func (s *Store) DeleteSnapshot(ctx context.Context, ownerRef, name string) error {
	return s.DeleteSnapshotRetiringRegistryCopy(ctx, ownerRef, name, "")
}

// maxSnapshotPageRows bounds one ListSnapshotPage read. Callers page with
// AfterName; nothing a caller sends can make one read allocate more.
const maxSnapshotPageRows = 1000

// SnapshotPageQuery selects one page of the snapshot catalogue, ordered by
// name. Name is the primary key, so the cursor is stable across inserts and
// deletes and each page is an index range scan rather than a sort of the
// whole catalogue.
type SnapshotPageQuery struct {
	// OwnerRef / Scoped apply owner scoping: Scoped=false returns every
	// owner's rows (operator and internal callers).
	OwnerRef string
	Scoped   bool
	// SourceSandboxID, when set, keeps only snapshots taken from it.
	SourceSandboxID string
	// AliasFacade, when set, joins that facade's alias row onto each
	// snapshot.
	AliasFacade string
	// AfterName is the exclusive cursor: rows with a greater name.
	AfterName string
	// Limit is the number of rows to return; callers ask for one more than
	// they show to learn whether another page exists.
	Limit int
}

// SnapshotPageRow is one snapshot with its alias for the queried facade.
type SnapshotPageRow struct {
	Snapshot *models.SandboxSnapshot
	// Alias is nil when the snapshot has no alias for AliasFacade.
	Alias *models.SnapshotAlias
}

// ListSnapshotPage returns one page of the catalogue. A snapshot with
// several aliases for the same facade still yields exactly one row (its
// smallest alias), so a page never holds duplicates.
func (s *Store) ListSnapshotPage(ctx context.Context, q SnapshotPageQuery) ([]SnapshotPageRow, error) {
	if q.Limit <= 0 {
		return nil, fmt.Errorf("list snapshot page: limit must be positive")
	}
	query, args := snapshotPageSQL(q, min(q.Limit, maxSnapshotPageRows))
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list snapshot page: %w", err)
	}
	defer rows.Close()

	var items []SnapshotPageRow
	for rows.Next() {
		row, err := scanSnapshotPageRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan snapshot page row: %w", err)
		}
		items = append(items, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshot page: %w", err)
	}
	return items, nil
}

// snapshotPageFilter renders the owner and source filters as plain equality
// predicates, present only when they apply. A catch-all form such as
// `(? = 0 OR owner_ref = ?)` reads the same but hides the column from the
// planner, which then walks the whole catalogue by name and filters row by
// row: a tenant with few snapshots would make every page examine everyone
// else's. As equalities, a scoped walk seeks idx_sandbox_snapshots_owner_name
// and a source walk idx_sandbox_snapshots_source_sandbox_id.
func snapshotPageFilter(ownerRef string, scoped bool, sourceSandboxID string) (string, []any) {
	var where []string
	var args []any
	if scoped {
		where = append(where, "s.owner_ref = ?")
		args = append(args, strings.TrimSpace(ownerRef))
	}
	if source := strings.TrimSpace(sourceSandboxID); source != "" {
		where = append(where, "s.source_sandbox_id = ?")
		args = append(args, source)
	}
	return strings.Join(where, " AND "), args
}

// snapshotPageSQL is ListSnapshotPage's statement, separate so a test can
// check the plan SQLite picks for each filter combination.
func snapshotPageSQL(q SnapshotPageQuery, limit int) (string, []any) {
	filter, filterArgs := snapshotPageFilter(q.OwnerRef, q.Scoped, q.SourceSandboxID)
	where := "s.name > ?"
	if filter != "" {
		where += " AND " + filter
	}
	// The alias subquery runs only for the rows the page returns, through
	// idx_snapshot_aliases_snapshot_name.
	query := `
		SELECT s.name, s.image, s.image_id, s.source_sandbox_id, s.created_at,
			s.entrypoint_json, s.region_id, s.cpu, s.memory_mb, s.disk_gb, s.gpu,
			s.image_distribution_mode, s.image_digest, s.image_registry_ref, s.image_verified_at,
			s.push_state, s.push_error, s.owner_ref,
			a.alias, a.snapshot_name, a.facade, a.extra_names_json, a.state_json, a.created_at, a.updated_at
		FROM sandbox_snapshots s
		LEFT JOIN snapshot_aliases a ON a.alias = (
			SELECT MIN(alias) FROM snapshot_aliases
			WHERE snapshot_name = s.name AND owner_ref = s.owner_ref AND facade = ? AND ? <> ''
		)
		WHERE ` + where + `
		ORDER BY s.name ASC
		LIMIT ?`
	facade := strings.TrimSpace(q.AliasFacade)
	args := append([]any{facade, facade, strings.TrimSpace(q.AfterName)}, filterArgs...)
	return query, append(args, limit)
}

func countSnapshotsSQL(ownerRef string, scoped bool, sourceSandboxID string) (string, []any) {
	query := `SELECT COUNT(*) FROM sandbox_snapshots s`
	filter, args := snapshotPageFilter(ownerRef, scoped, sourceSandboxID)
	if filter != "" {
		query += ` WHERE ` + filter
	}
	return query, args
}

// CountSnapshots counts the snapshots a ListSnapshotPage walk with the same
// owner and source filters would visit. Like the page, it counts through the
// owner or source index rather than across the catalogue.
func (s *Store) CountSnapshots(ctx context.Context, ownerRef string, scoped bool, sourceSandboxID string) (int, error) {
	query, args := countSnapshotsSQL(ownerRef, scoped, sourceSandboxID)
	var count int
	err := s.rdb.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count snapshots: %w", err)
	}
	return count, nil
}

func scanSnapshotPageRow(scanner interface {
	Scan(dest ...any) error
}) (SnapshotPageRow, error) {
	var snapshot models.SandboxSnapshot
	var entrypointJSON string
	var imageVerifiedAt sql.NullTime
	var aliasName, aliasSnapshot, aliasFacade, aliasExtraNames, aliasState sql.NullString
	var aliasCreated, aliasUpdated sql.NullTime
	err := scanner.Scan(
		&snapshot.Name,
		&snapshot.Image,
		&snapshot.ImageID,
		&snapshot.SourceSandboxID,
		&snapshot.CreatedAt,
		&entrypointJSON,
		&snapshot.RegionID,
		&snapshot.CPU,
		&snapshot.MemoryMB,
		&snapshot.DiskGB,
		&snapshot.GPU,
		&snapshot.ImageDistributionMode,
		&snapshot.ImageDigest,
		&snapshot.ImageRegistryRef,
		&imageVerifiedAt,
		&snapshot.PushState,
		&snapshot.PushError,
		&snapshot.OwnerRef,
		&aliasName,
		&aliasSnapshot,
		&aliasFacade,
		&aliasExtraNames,
		&aliasState,
		&aliasCreated,
		&aliasUpdated,
	)
	if err != nil {
		return SnapshotPageRow{}, err
	}
	if imageVerifiedAt.Valid {
		verifiedAt := imageVerifiedAt.Time.UTC()
		snapshot.ImageVerifiedAt = &verifiedAt
	}
	if entrypointJSON != "" && entrypointJSON != "[]" {
		if err := json.Unmarshal([]byte(entrypointJSON), &snapshot.Entrypoint); err != nil {
			return SnapshotPageRow{}, fmt.Errorf("decode snapshot entrypoint: %w", err)
		}
	}
	row := SnapshotPageRow{Snapshot: &snapshot}
	if !aliasName.Valid {
		return row, nil
	}
	alias := &models.SnapshotAlias{
		Alias:        aliasName.String,
		SnapshotName: aliasSnapshot.String,
		Facade:       aliasFacade.String,
		StateJSON:    aliasState.String,
		CreatedAt:    aliasCreated.Time.UTC(),
		UpdatedAt:    aliasUpdated.Time.UTC(),
		ExtraNames:   []string{},
	}
	if aliasExtraNames.String != "" {
		if err := json.Unmarshal([]byte(aliasExtraNames.String), &alias.ExtraNames); err != nil {
			return SnapshotPageRow{}, fmt.Errorf("decode snapshot alias extra names: %w", err)
		}
		if alias.ExtraNames == nil {
			alias.ExtraNames = []string{}
		}
	}
	row.Alias = alias
	return row, nil
}

// CreateTemplate inserts a freshly-allocated template row. Callers set
// status=pending and an empty rootfs_path; the build goroutine flips both
// via UpdateTemplateStatus once mkfs returns. A PK collision becomes
// ErrTemplateIDConflict so an operator pipeline that retries POST with an
// explicit ID gets a 409 instead of a 500.
func (s *Store) CreateTemplate(ctx context.Context, template *models.Template) error {
	if template == nil {
		return errors.New("create template: nil template")
	}
	id := strings.TrimSpace(template.ID)
	if id == "" {
		return errors.New("create template: id is required")
	}
	if !models.ValidTemplateID(id) {
		return errors.New("create template: invalid id")
	}
	image := strings.TrimSpace(template.Image)
	if image == "" {
		return errors.New("create template: image is required")
	}
	status := string(template.Status)
	if status == "" {
		status = string(models.TemplateStatusPending)
	}
	var readyAt, savedAt any
	if template.ReadyAt != nil {
		readyAt = template.ReadyAt.UTC()
	}
	if template.SnapshotSavedAt != nil {
		savedAt = template.SnapshotSavedAt.UTC()
	}
	// push_state defaults to "active" when the caller leaves it blank so
	// CreateTemplate stays backward-compatible with code paths that don't
	// know about the Phase 6 PR 6-B.1 push pipeline. The build success
	// hook in template.go flips it to "pending" after the row is in
	// status=ready, so the reconciler never sees a half-built row.
	pushState := strings.TrimSpace(template.PushState)
	if pushState == "" {
		pushState = models.TemplatePushStateActive
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO firecracker_templates (
			id, image, status, rootfs_path, rootfs_size_bytes, min_size_mib,
			last_error, created_at, updated_at, ready_at,
			snapshot_memory_path, snapshot_state_path, snapshot_size_bytes,
			snapshot_checksum, snapshot_vsock_cid, snapshot_error, has_snapshot,
			has_overlay, push_state, push_error, registry_ref, push_digest,
			snapshot_nested_virt, snapshot_nested_virt_checksum,
			snapshot_format, snapshot_format_checksum,
			snapshot_saved_at, snapshot_saved_checksum
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		id,
		image,
		status,
		strings.TrimSpace(template.RootfsPath),
		template.RootfsSizeBytes,
		template.MinSizeMiB,
		template.LastError,
		template.CreatedAt.UTC(),
		template.UpdatedAt.UTC(),
		readyAt,
		strings.TrimSpace(template.SnapshotMemoryPath),
		strings.TrimSpace(template.SnapshotStatePath),
		template.SnapshotSizeBytes,
		strings.TrimSpace(template.SnapshotChecksum),
		template.SnapshotVsockCID,
		template.SnapshotError,
		boolToInt(template.HasSnapshot),
		boolToInt(template.HasOverlay),
		pushState,
		template.PushError,
		strings.TrimSpace(template.RegistryRef),
		strings.TrimSpace(template.PushDigest),
		strings.TrimSpace(template.SnapshotNestedVirt),
		strings.TrimSpace(template.SnapshotChecksum),
		strings.TrimSpace(template.SnapshotFormat),
		strings.TrimSpace(template.SnapshotChecksum),
		savedAt,
		strings.TrimSpace(template.SnapshotChecksum),
	)
	if err != nil {
		if isSQLiteUniqueConstraint(err) {
			return ErrTemplateIDConflict
		}
		return fmt.Errorf("create template: %w", err)
	}
	return nil
}

func (s *Store) GetTemplate(ctx context.Context, id string) (*models.Template, error) {
	row := s.rdb.QueryRowContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		WHERE id = ?
	`, strings.TrimSpace(id))
	template, err := scanTemplate(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get template: %w", err)
	}
	return template, nil
}

func (s *Store) ListTemplates(ctx context.Context) ([]*models.Template, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		ORDER BY created_at DESC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	defer rows.Close()

	var items []*models.Template
	for rows.Next() {
		template, err := scanTemplate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan template: %w", err)
		}
		items = append(items, template)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate templates: %w", err)
	}
	return items, nil
}

// UpdateTemplateStatus is the rootfs-phase seam the build goroutine uses
// to transition between pending / building_rootfs / ready / ready_no_snapshot
// / failed. rootfsPath, sizeBytes, and lastError are overwritten
// unconditionally (including to empty on the success path) so a retried
// build that succeeds doesn't have to remember to clear stale error text.
// ready_at is stamped on the ready and ready_no_snapshot transitions
// (both are terminal-and-usable states); the GC sweep treats "no ready_at"
// as "never finished building" and leaves the row alone for the build
// goroutine to finish or fail.
//
// The snapshot phase uses UpdateTemplateSnapshotReady / Failed instead so
// the snapshot columns and the ready transition land in one row update —
// readers never observe "status=ready but has_snapshot=0".
func (s *Store) UpdateTemplateStatus(ctx context.Context, id string, status models.TemplateStatus, rootfsPath, lastError string, sizeBytes int64) error {
	now := time.Now().UTC()
	var readyAt any
	if status == models.TemplateStatusReady || status == models.TemplateStatusReadyNoSnapshot {
		readyAt = now
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET status = ?, rootfs_path = ?, rootfs_size_bytes = ?, last_error = ?,
			updated_at = ?, ready_at = COALESCE(?, ready_at)
		WHERE id = ?
	`,
		string(status),
		strings.TrimSpace(rootfsPath),
		sizeBytes,
		lastError,
		now,
		readyAt,
		strings.TrimSpace(id),
	)
	if err != nil {
		return fmt.Errorf("update template status: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateTemplateSnapshotReady is the terminal-success seam for the
// snapshot phase. Writes the snapshot artifact metadata and flips
// status=ready / has_snapshot=1 / has_overlay=hasOverlay in one UPDATE
// so a concurrent reader (CreateSandbox racing the build goroutine)
// never observes "status=ready but the snapshot fields are still zero".
// snapshot_error is unconditionally cleared so a retried build that
// finally succeeds doesn't carry a stale message. hasOverlay is true
// for every PR-B-built template (the snapshot capture path always
// includes the overlay placeholder); kept as a parameter so a future
// "snapshot without overlay" build profile (e.g. a tiny boot-only
// template) does not require a schema change. nestedVirt is the
// SB_FIRECRACKER_NESTED_VIRT setting the snapshot's VM booted under
// (pkg/firecracker.NestedVirt): a load restores the CPU it saved, so a node
// loads the snapshot only where it matches. snapshotFormat is the
// Firecracker snapshot format the snapshot is in ("" unknown); a node whose
// binary cannot load it boots the template's disks instead and saves it
// again. Both records are tied to checksum. The save's time is recorded
// with them (snapshot_saved_at), as SwapTemplateSnapshot records its own.
func (s *Store) UpdateTemplateSnapshotReady(ctx context.Context, id, memPath, statePath string, sizeBytes int64, checksum string, vsockCID uint32, hasOverlay bool, nestedVirt, snapshotFormat string) error {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET status = ?, snapshot_memory_path = ?, snapshot_state_path = ?,
			snapshot_size_bytes = ?, snapshot_checksum = ?, snapshot_vsock_cid = ?,
			snapshot_error = '', has_snapshot = 1, has_overlay = ?,
			snapshot_nested_virt = ?, snapshot_nested_virt_checksum = ?,
			snapshot_format = ?, snapshot_format_checksum = ?,
			snapshot_saved_at = ?, snapshot_saved_checksum = ?,
			updated_at = ?, ready_at = COALESCE(?, ready_at)
		WHERE id = ?
	`,
		string(models.TemplateStatusReady),
		strings.TrimSpace(memPath),
		strings.TrimSpace(statePath),
		sizeBytes,
		strings.TrimSpace(checksum),
		vsockCID,
		boolToInt(hasOverlay),
		strings.TrimSpace(nestedVirt),
		strings.TrimSpace(checksum),
		strings.TrimSpace(snapshotFormat),
		strings.TrimSpace(checksum),
		now,
		strings.TrimSpace(checksum),
		now,
		now,
		strings.TrimSpace(id),
	)
	if err != nil {
		return fmt.Errorf("update template snapshot ready: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SwapTemplateSnapshot points a ready template at a new snapshot (new
// files, its checksum, its nested-virtualization record and its snapshot
// format) in one UPDATE, only while the row still holds the snapshot the
// new one replaces: status ready, has_snapshot=1 and snapshot_checksum
// oldChecksum. The new snapshot is saved under new file names first, so a
// running clone keeps the files it loaded, and a create that already read
// the row loads the old snapshot whole. Every snapshot capture includes the
// overlay placeholder, so has_overlay becomes 1, as
// UpdateTemplateSnapshotReady's callers set it. Returns false, with no
// error, when the row moved on (a rebuild, a delete, another swap); the
// caller then drops the new files.
//
// markPush (the node pushes templates) also moves push_state from 'active'
// to 'pending', in the same statement: the registry then serves the new
// copy, and no crash between the swap and a separate mark can leave it
// unpushed (plans/firecracker-v1.18-kvm.md D9). The node that holds a
// template's row is the template's owner, however its files arrived: rows
// are written only by the template's create, so a node that pulled a
// template's files back from the registry (EnsureTemplateLocal) is that
// owner, restored. A row already pending or in error is pushed from its new
// files anyway; one being pushed is sent again when that push ends
// (CompleteTemplatePush).
//
// ready_at stays: the template did not become ready again (template
// retirement reads it, ListTemplatesReadyBefore). The save's time goes in
// snapshot_saved_at instead: the new snapshot may attach its clones' disks
// otherwise than the old one did (its writable root follows today's
// setting), and a fresh boot of an older clone's stop must know.
func (s *Store) SwapTemplateSnapshot(ctx context.Context, id, oldChecksum, memPath, statePath string, sizeBytes int64, checksum string, vsockCID uint32, nestedVirt, snapshotFormat string, markPush bool) (bool, error) {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET snapshot_memory_path = ?, snapshot_state_path = ?, snapshot_size_bytes = ?,
			snapshot_checksum = ?, snapshot_vsock_cid = ?, has_overlay = 1,
			snapshot_nested_virt = ?, snapshot_nested_virt_checksum = ?,
			snapshot_format = ?, snapshot_format_checksum = ?,
			snapshot_saved_at = ?, snapshot_saved_checksum = ?,
			push_state = CASE WHEN ? = 1 AND push_state = ? THEN ? ELSE push_state END,
			updated_at = ?
		WHERE id = ? AND status = ? AND has_snapshot = 1 AND snapshot_checksum = ?
	`,
		strings.TrimSpace(memPath),
		strings.TrimSpace(statePath),
		sizeBytes,
		strings.TrimSpace(checksum),
		vsockCID,
		strings.TrimSpace(nestedVirt),
		strings.TrimSpace(checksum),
		strings.TrimSpace(snapshotFormat),
		strings.TrimSpace(checksum),
		now,
		strings.TrimSpace(checksum),
		boolToInt(markPush),
		models.TemplatePushStateActive,
		models.TemplatePushStatePending,
		now,
		strings.TrimSpace(id),
		string(models.TemplateStatusReady),
		strings.TrimSpace(oldChecksum),
	)
	if err != nil {
		return false, fmt.Errorf("swap template snapshot: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("swap template snapshot rows affected: %w", err)
	}
	return affected == 1, nil
}

// RecordTemplateSnapshotFormat records the format of a template snapshot
// saved before formats were recorded, as the node's binary described it at
// start (plans/firecracker-v1.18-kvm.md §4.4). Only while the row still
// holds that snapshot (has_snapshot=1, snapshot_checksum checksum), and tied
// to it: a later save replaces both. updated_at is kept: nothing about the
// template changed, so the GC's clock does not move. Returns false, with no
// error, when the row moved on.
func (s *Store) RecordTemplateSnapshotFormat(ctx context.Context, id, checksum, snapshotFormat string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET snapshot_format = ?, snapshot_format_checksum = ?
		WHERE id = ? AND has_snapshot = 1 AND snapshot_checksum = ?
	`,
		strings.TrimSpace(snapshotFormat),
		strings.TrimSpace(checksum),
		strings.TrimSpace(id),
		strings.TrimSpace(checksum),
	)
	if err != nil {
		return false, fmt.Errorf("record template snapshot format: %w", err)
	}
	return rowsChanged(result, "record template snapshot format")
}

// UpdateTemplateSnapshotFailed records the snapshot-phase error and flips
// status to ready_no_snapshot. The rootfs columns are untouched — the
// caller has already populated them via UpdateTemplateStatus during the
// rootfs phase, and the cold-boot fallback still needs the rootfs path
// intact. has_snapshot stays 0 (column default) so readers correctly skip
// the snapshot-load path.
func (s *Store) UpdateTemplateSnapshotFailed(ctx context.Context, id, snapshotError string) error {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET status = ?, snapshot_error = ?, has_snapshot = 0,
			updated_at = ?, ready_at = COALESCE(?, ready_at)
		WHERE id = ?
	`,
		string(models.TemplateStatusReadyNoSnapshot),
		snapshotError,
		now,
		now,
		strings.TrimSpace(id),
	)
	if err != nil {
		return fmt.Errorf("update template snapshot failed: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkTemplateUnhealthy is the Phase 6 PR-A transition for "snapshot
// was ready, now corrupt at load time". The WHERE status='ready' guard
// is the idempotency primitive: many concurrent Creates can hit the
// same corrupt snapshot in a burst, and only the first call's UPDATE
// affects a row — subsequent calls return (false, nil). Callers gate
// the async rebuild kick on changed=true so exactly one rebuild fires
// per corruption event.
//
// has_snapshot is cleared in the same row update so the resolver and
// the warm-pool lister both see HasSnapshot=false on the next read —
// the cold-boot fallback fires until the rebuild succeeds. The
// snapshot artifact paths are kept on the row for forensic inspection;
// the rebuild overwrites them in place.
//
// snapshot_error captures the corruption reason for operator-facing
// surfaces (the GET /v1/templates/{id} payload, future runbooks). The
// status itself is the alertable signal; the message is the
// human-readable detail.
func (s *Store) MarkTemplateUnhealthy(ctx context.Context, id, reason string) (bool, error) {
	return s.markTemplateUnhealthyFrom(ctx, id, reason, models.TemplateStatusReady, false)
}

// MarkNoSnapshotTemplateUnhealthy moves a ready_no_snapshot template with a
// rootfs to unhealthy, so the snapshot rebuild can take a new snapshot from
// that rootfs (#145). The same CAS as MarkTemplateUnhealthy: of many
// concurrent rebuild requests one moves the row, and only it starts the
// rebuild. The rootfs columns stay as they are: creates keep cold-booting
// from that disk while the rebuild runs, and a rebuild that fails puts the
// row back to ready_no_snapshot with them.
func (s *Store) MarkNoSnapshotTemplateUnhealthy(ctx context.Context, id, reason string) (bool, error) {
	return s.markTemplateUnhealthyFrom(ctx, id, reason, models.TemplateStatusReadyNoSnapshot, true)
}

// markTemplateUnhealthyFrom is the CAS of both: from is the status the row
// must have, and needRootfs also asks for a rootfs path to rebuild from.
func (s *Store) markTemplateUnhealthyFrom(ctx context.Context, id, reason string, from models.TemplateStatus, needRootfs bool) (bool, error) {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET status = ?, snapshot_error = ?, has_snapshot = 0, updated_at = ?
		WHERE id = ? AND status = ? AND (? = 0 OR rootfs_path != '')
	`,
		string(models.TemplateStatusUnhealthy),
		reason,
		now,
		strings.TrimSpace(id),
		string(from),
		boolToInt(needRootfs),
	)
	if err != nil {
		return false, fmt.Errorf("mark template unhealthy: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mark template unhealthy rows affected: %w", err)
	}
	return affected == 1, nil
}

// MarkTemplatePushPending is the kickTemplateBuild success-path seam
// for Phase 6 PR 6-B.1. Idempotent and state-guarded: the WHERE clause
// only flips rows whose push_state is currently "active", so a row
// that the reconciler is already working on (pending|pushing) is left
// alone. push_error is cleared because a freshly-built artifact is a
// fresh attempt — any prior failure no longer applies.
//
// Returns (true, nil) when the row moved, (false, nil) when the row
// did not exist OR was already pending/pushing/error. Callers can
// gate their reconciler-kick on changed=true so a no-op transition
// doesn't fire an extra reconciler tick.
func (s *Store) MarkTemplatePushPending(ctx context.Context, id string) (bool, error) {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_templates
		SET push_state = ?, push_error = '', updated_at = ?
		WHERE id = ? AND push_state = ?
	`,
		models.TemplatePushStatePending,
		now,
		strings.TrimSpace(id),
		models.TemplatePushStateActive,
	)
	if err != nil {
		return false, fmt.Errorf("mark template push pending: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mark template push pending rows affected: %w", err)
	}
	return affected == 1, nil
}

// ListTemplatesPendingPush returns the templates the reconciler should
// retry: push_state IN ('pending', 'error'). 'pushing' is intentionally
// excluded so a row currently being processed by another reconciler
// tick is not re-claimed before its terminal state lands; a stale claim
// (older than PushClaimLease) is listed again. Claiming goes through
// ClaimTemplatePush, which is what actually keeps two workers apart.
//
// The status precondition (must be ready) keeps half-built templates
// from sneaking into the push queue if someone manually flipped
// push_state. The reconciler enforces the same guard defensively, but
// filtering at the source means we never even materialize the row.
func (s *Store) ListTemplatesPendingPush(ctx context.Context) ([]*models.Template, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		WHERE (push_state IN ('pending', 'error')
			OR (push_state = 'pushing' AND (push_claimed_at IS NULL OR push_claimed_at <= ?)))
			AND status = ?
		ORDER BY created_at ASC, id ASC
	`, time.Now().UTC().Add(-PushClaimLease), string(models.TemplateStatusReady))
	if err != nil {
		return nil, fmt.Errorf("list templates pending push: %w", err)
	}
	defer rows.Close()

	var items []*models.Template
	for rows.Next() {
		template, err := scanTemplate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan template: %w", err)
		}
		items = append(items, template)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate templates: %w", err)
	}
	return items, nil
}

// ListUnhealthyTemplates returns every template row sitting in
// status='unhealthy'. The daemon-start scanner in
// service.RekickUnhealthyTemplatesAtStart sweeps this list once at boot
// and kicks RebuildTemplateSnapshot for each row, closing the
// crash-mid-rebuild gap: if sandboxd died after MarkTemplateUnhealthy
// flipped the row but before the in-process kicker finished, the row
// would otherwise be stuck unhealthy forever — every create against
// that template would fail with a confusing "template unhealthy"
// error and only operator intervention would resolve it.
//
// Mirrors ListTemplatesPendingPush in shape (same SELECT projection,
// different WHERE) so the scan path is uniform with the existing push
// reconciler. No status precondition beyond status='unhealthy' itself
// — the rebuild path inside RebuildTemplateSnapshot re-checks the row
// under its own read, so a row that another caller already recovered
// between this list and the rebuild kick is handled cleanly.
func (s *Store) ListUnhealthyTemplates(ctx context.Context) ([]*models.Template, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		WHERE status = ?
		ORDER BY created_at ASC, id ASC
	`, string(models.TemplateStatusUnhealthy))
	if err != nil {
		return nil, fmt.Errorf("list unhealthy templates: %w", err)
	}
	defer rows.Close()

	var items []*models.Template
	for rows.Next() {
		template, err := scanTemplate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan template: %w", err)
		}
		items = append(items, template)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate templates: %w", err)
	}
	return items, nil
}

// ListTemplatesReadyBefore returns the `ready` templates whose
// `ready_at` is older than the cutoff. Used by the Phase 6 PR-E
// rotation reconciler to find rebuild candidates. Only `ready` (not
// `ready_no_snapshot`) qualifies — rotating a ready_no_snapshot row
// would just re-burn build budget without delivering the rotation's
// goal (refreshing the snapshot's kernel + toolbox bytes).
//
// Returns rows sorted oldest-first so a reconcile sweep that hits its
// per-tick fanout cap rotates the most-overdue templates first.
func (s *Store) ListTemplatesReadyBefore(ctx context.Context, cutoff time.Time) ([]*models.Template, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		WHERE status = ?
		  AND ready_at IS NOT NULL
		  AND ready_at < ?
		ORDER BY ready_at ASC, id ASC
	`, string(models.TemplateStatusReady), cutoff.UTC())
	if err != nil {
		return nil, fmt.Errorf("list rotation candidates: %w", err)
	}
	defer rows.Close()

	var items []*models.Template
	for rows.Next() {
		template, err := scanTemplate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan template: %w", err)
		}
		items = append(items, template)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate templates: %w", err)
	}
	return items, nil
}

// TemplateBootable reports whether a sandbox can boot from t's rootfs now,
// and whether t is being rebuilt. ready and ready_no_snapshot can. So can a
// template whose snapshot is being rebuilt (#2537): unhealthy (the rebuild
// waits or runs) and snapshotting with ready_at set (the rebuild's VM is
// saving). The rebuild never writes the rootfs, and has_snapshot is 0 for
// the whole rebuild, so these creates boot the kernel. A first build's
// snapshotting has no ready_at yet and stays refused: the build still owns
// the row. The create path's resolver, the placement inventory
// (ListTemplateInventoryIDs) and the recreate count all use this one rule,
// so a node never offers a template its creates refuse.
func TemplateBootable(t *models.Template) (bootable, rebuilding bool) {
	if t == nil {
		return false, false
	}
	return templateBootable(t.Status, t.ReadyAt != nil)
}

func templateBootable(status models.TemplateStatus, hasReadyAt bool) (bootable, rebuilding bool) {
	switch status {
	case models.TemplateStatusReady, models.TemplateStatusReadyNoSnapshot:
		return true, false
	case models.TemplateStatusUnhealthy:
		return true, true
	case models.TemplateStatusSnapshotting:
		return hasReadyAt, hasReadyAt
	}
	return false, false
}

// ListTemplateInventoryIDs returns both the bootable placement inventory
// (TemplateBootable) and the all-lifecycle administrative catalogue in one
// lightweight query. Keeping these sets distinct prevents a pending or
// failed template from looking absent to item routing without making it
// eligible for sandbox placement. A template being rebuilt stays in the
// placement inventory, as its node's creates cold-boot from its rootfs
// (#2537). Placement also admits every node whose published artifact
// catalogue holds the template, in any status (withCatalogueTemplateHolders),
// so this list decides alone only before a node's first publication; it
// keeps the gossiped list on the create path's rule all the same.
func (s *Store) ListTemplateInventoryIDs(ctx context.Context) (readyIDs, catalogIDs []string, err error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, status, ready_at IS NOT NULL
		FROM firecracker_templates
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("list template inventory ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, status string
			hasReadyAt bool
		)
		if err := rows.Scan(&id, &status, &hasReadyAt); err != nil {
			return nil, nil, fmt.Errorf("scan template inventory id: %w", err)
		}
		catalogIDs = append(catalogIDs, id)
		if bootable, _ := templateBootable(models.TemplateStatus(status), hasReadyAt); bootable {
			readyIDs = append(readyIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate template inventory ids: %w", err)
	}
	return readyIDs, catalogIDs, nil

}

// ListReadyTemplateIDs returns the IDs whose artifacts are usable on this
// host. The administrative catalogue is intentionally discarded here.
func (s *Store) ListReadyTemplateIDs(ctx context.Context) ([]string, error) {
	ready, _, err := s.ListTemplateInventoryIDs(ctx)
	return ready, err
}

func (s *Store) DeleteTemplate(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM firecracker_templates WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("delete template: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// IsTemplateReferenced reports whether any sandbox row still names this
// template_id. Used by DeleteTemplate (so an operator gets a 409 instead
// of yanking the rootfs out from under a live sandbox) and by the GC
// sweep (so it skips rows that are still in use). Backed by the partial
// index idx_sandboxes_template_id — constant cost regardless of the
// destroyed-row history.
func (s *Store) IsTemplateReferenced(ctx context.Context, id string) (bool, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false, nil
	}
	var present int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT 1 FROM sandboxes
		WHERE template_id = ?
		LIMIT 1
	`, trimmed).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check template references: %w", err)
	}
	return true, nil
}

// IsTemplateReferencedByVMM reports whether any warm-VMM pool row still
// names this template. This intentionally includes released rows: even a
// released row is still persistent state that references the template, and
// template GC should not leave dangling pool rows behind. Once the VMM-pool
// GC deletes the row, template GC can remove the template on a later pass.
func (s *Store) IsTemplateReferencedByVMM(ctx context.Context, id string) (bool, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return false, nil
	}
	var present int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT 1 FROM firecracker_vmm_pool
		WHERE template_id = ?
		LIMIT 1
	`, trimmed).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check template vmm references: %w", err)
	}
	return true, nil
}

// ListGCEligibleTemplates returns ready/failed templates not referenced by
// any sandbox and last touched before olderThan. Pending rows are skipped
// — they have an in-flight build goroutine that owns the row's terminal
// transition. The anti-join against sandboxes uses the
// idx_sandboxes_template_id partial index so the subquery is cheap.
func (s *Store) ListGCEligibleTemplates(ctx context.Context, olderThan time.Time) ([]*models.Template, error) {
	// Phase 3: in-flight statuses now include building_rootfs and
	// snapshotting on top of the original pending. All three mean
	// "build goroutine still owns this row, do not GC" — same reason
	// as pending. We explicitly enumerate so a stray status string
	// (older build, manual SQL) doesn't get silently swept.
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT `+templateColumns+`
		FROM firecracker_templates
		WHERE status NOT IN (?, ?, ?) AND updated_at < ? AND id NOT IN (
			SELECT template_id FROM sandboxes WHERE template_id <> ''
		) AND id NOT IN (
			SELECT template_id FROM firecracker_vmm_pool WHERE template_id <> ''
		)
		ORDER BY updated_at ASC
	`,
		string(models.TemplateStatusPending),
		string(models.TemplateStatusBuildingRootfs),
		string(models.TemplateStatusSnapshotting),
		olderThan.UTC(),
	)
	if err != nil {
		return nil, fmt.Errorf("list gc-eligible templates: %w", err)
	}
	defer rows.Close()

	var items []*models.Template
	for rows.Next() {
		template, err := scanTemplate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan template: %w", err)
		}
		items = append(items, template)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate templates: %w", err)
	}
	return items, nil
}

func (s *Store) UpdateStatus(ctx context.Context, id string, status models.SandboxStatus, lastError string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET status = ?, last_error = ?, updated_at = ?
		WHERE id = ?
	`, string(status), lastError, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("update sandbox status: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateStatusWithReason is UpdateStatus for a path that also knows why the
// status changed (models.StatusReason*): one statement, so the row is never
// seen in its new status with the old reason.
func (s *Store) UpdateStatusWithReason(ctx context.Context, id string, status models.SandboxStatus, lastError, reason string, exitCode *int) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET status = ?, last_error = ?, status_reason = ?, exit_code = ?, updated_at = ?
		WHERE id = ?
	`, string(status), lastError, reason, nullableInt(exitCode), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("update sandbox status: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetStatusReason records why a sandbox is in its status when the status
// itself does not change: a failover recreate, a restart on failure, or a
// main program that ended while the sandbox stays up. Upsert keeps the
// reason on a write that keeps the status, so these need their own write.
func (s *Store) SetStatusReason(ctx context.Context, id, reason string, exitCode *int) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET status_reason = ?, exit_code = ?, updated_at = ?
		WHERE id = ?
	`, reason, nullableInt(exitCode), time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("set sandbox status reason: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetStatusReasonIfStatus is SetStatusReason for a row that is still in
// status. A reason that explains a status must not land on a row another
// writer has moved since: a restart's "restarted" on a sandbox whose die
// event already wrote "crashed" would hide the crash its restart on failure
// answers. set reports whether the row was written (false for a row that
// moved, or is gone).
func (s *Store) SetStatusReasonIfStatus(ctx context.Context, id string, status models.SandboxStatus, reason string, exitCode *int) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET status_reason = ?, exit_code = ?, updated_at = ?
		WHERE id = ? AND status = ?
	`, reason, nullableInt(exitCode), time.Now().UTC(), id, string(status))
	if err != nil {
		return false, fmt.Errorf("set sandbox status reason: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("set sandbox status reason: %w", err)
	}
	return affected == 1, nil
}

// ClearRecreateFailover turns a sandbox's failover.policy=recreate off: the
// row's policy becomes none (stored as ""). One conditional UPDATE of that
// column alone, so a row whose policy already changed is left as it is.
// The caller holds the sandbox's lifecycle boundary, so no whole-row write
// built from an older read is in flight. changed reports whether this call turned it off (false for a row with
// another policy, or gone). A node that cannot freeze such a sandbox alone
// uses it (service review V4).
func (s *Store) ClearRecreateFailover(ctx context.Context, id string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET failover_policy = '', updated_at = ?
		WHERE id = ? AND failover_policy = ?
	`, time.Now().UTC(), id, models.FailoverPolicyRecreate)
	if err != nil {
		return false, fmt.Errorf("clear sandbox recreate policy: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("clear sandbox recreate policy: %w", err)
	}
	return affected == 1, nil
}

// ClearRecreateFailoverRetiringBackups is ClearRecreateFailover that, in the
// same transaction, also retires what only a recreate on another node
// needed: the sealed copies of the sandbox's secrets on its backup nodes.
// For the lifecycle incarnationID it journals a peer delete for every
// recipient but selfID, at the copy's current seal generation (the durable
// cluster_secret_delete_outbox job a destroy and a reseal also use), and
// drops any push to them still pending. The owner's own copy stays, since
// the sandbox keeps running here. One transaction, so a crash leaves either
// the recreate policy and its backups, or neither: no window where the
// policy is off and nothing will ever remove the copies.
//
// It changes nothing when the policy is not recreate (changed false), and
// leaves the secrets alone when incarnationID or selfID is empty: without
// them it cannot tell the backups from the owner's copy. retired is how many
// peers the delete job names.
func (s *Store) ClearRecreateFailoverRetiringBackups(ctx context.Context, id, incarnationID, selfID string) (changed bool, retired int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, fmt.Errorf("begin clear sandbox recreate policy: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `
		UPDATE sandboxes
		SET failover_policy = '', updated_at = ?
		WHERE id = ? AND failover_policy = ?
	`, time.Now().UTC(), id, models.FailoverPolicyRecreate)
	if err != nil {
		return false, 0, fmt.Errorf("clear sandbox recreate policy: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("clear sandbox recreate policy: %w", err)
	}
	if affected != 1 {
		return false, 0, nil
	}
	incarnationID, selfID = strings.TrimSpace(incarnationID), strings.TrimSpace(selfID)
	if incarnationID != "" && selfID != "" {
		var recipientsJSON string
		var generation int64
		scanErr := tx.QueryRowContext(ctx, `
			SELECT recipients_json, seal_generation FROM cluster_secrets
			WHERE sandbox_id = ? AND ref = ?
		`, id, secrets.FormatRef(id, incarnationID, secrets.RefVersion)).Scan(&recipientsJSON, &generation)
		if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
			return false, 0, fmt.Errorf("read cluster secret before retiring its backups: %w", scanErr)
		}
		if scanErr == nil && generation > 0 {
			var recipients []string
			if recipientsJSON != "" {
				if err := json.Unmarshal([]byte(recipientsJSON), &recipients); err != nil {
					return false, 0, fmt.Errorf("decode cluster secret recipients: %w", err)
				}
			}
			var peers []string
			for _, r := range secrets.NormalizeRecipients(recipients) {
				if r != selfID {
					peers = append(peers, r)
				}
			}
			if len(peers) > 0 {
				if err := upsertSecretDeleteOutboxTx(ctx, tx, id, incarnationID, peers, nil, generation, false, time.Time{}); err != nil {
					return false, 0, err
				}
				retired = len(peers)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM cluster_secret_put_outbox WHERE sandbox_id = ? AND incarnation_id = ?
		`, id, incarnationID); err != nil {
			return false, 0, fmt.Errorf("drop pending secret pushes: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, 0, fmt.Errorf("commit clear sandbox recreate policy: %w", err)
	}
	return true, retired, nil
}

// ScheduleRestart records a pending restart on failure: the consecutive
// failure count the backoff was computed from and when the restart is due.
func (s *Store) ScheduleRestart(ctx context.Context, id string, failures int, at time.Time) error {
	return s.execOneSandbox(ctx, "schedule sandbox restart", `
		UPDATE sandboxes SET restart_failures = ?, restart_at = ? WHERE id = ?
	`, failures, at.UTC(), id)
}

// MarkRestarted records that a pending restart ran at at: nothing is pending
// any more, and at is what the next failure measures "ran fine for 10
// minutes" from.
func (s *Store) MarkRestarted(ctx context.Context, id string, at time.Time) error {
	return s.execOneSandbox(ctx, "mark sandbox restarted", `
		UPDATE sandboxes SET restart_at = NULL, last_restarted_at = ? WHERE id = ?
	`, at.UTC(), id)
}

// CancelRestart drops a pending restart (a stop, a start, or a timer that
// wins over it). The failure count stays, so a sandbox that crashes again
// soon keeps backing off. A non-empty reason replaces the crash's reason on
// a row that was stopped waiting for the restart: a stop of a sandbox that
// is already down changes no status, so Upsert would keep "crashed".
func (s *Store) CancelRestart(ctx context.Context, id, reason string) error {
	return s.execOneSandbox(ctx, "cancel sandbox restart", `
		UPDATE sandboxes SET
			status_reason = CASE WHEN ? <> '' AND restart_at IS NOT NULL AND status = 'stopped' THEN ? ELSE status_reason END,
			exit_code = CASE WHEN ? <> '' AND restart_at IS NOT NULL AND status = 'stopped' THEN NULL ELSE exit_code END,
			restart_at = NULL
		WHERE id = ?
	`, reason, reason, reason, id)
}

// RecordProgramExit stores the end of a started sandbox's main program: when
// it ended, status_reason program_exited and its exit code. Only the first
// report counts (program_exited_at must still be NULL), only while the row is
// started, and only for the run the report was read from (runGeneration, the
// row's run_generation when the caller asked toolboxd). A sandbox that
// stopped meanwhile is left alone, and so is one that stopped and started
// again: its new run has a new generation, so the old run's exit cannot land
// on it. recorded reports whether this call stored it.
func (s *Store) RecordProgramExit(ctx context.Context, id string, runGeneration int64, at time.Time, exitCode int) (bool, error) {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET program_exited_at = ?, status_reason = ?, exit_code = ?, updated_at = ?
		WHERE id = ? AND status = ? AND program_exited_at IS NULL AND run_generation = ?
	`, at.UTC(), models.StatusReasonProgramExited, exitCode, time.Now().UTC(), id, string(models.SandboxStatusStarted), runGeneration)
	if err != nil {
		return false, fmt.Errorf("record program exit: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("record program exit: %w", err)
	}
	return affected == 1, nil
}

// execOneSandbox runs a single-row sandboxes UPDATE and maps "no row" to
// ErrNotFound.
func (s *Store) execOneSandbox(ctx context.Context, what, query string, args ...any) error {
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateRuntime(ctx context.Context, id, containerID, containerIP, publicURL string) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET container_id = ?, container_ip = ?, public_url = ?, updated_at = ?
		WHERE id = ?
	`, containerID, containerIP, publicURL, time.Now().UTC(), id)
	if err != nil {
		return fmt.Errorf("update sandbox runtime: %w", err)
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) Touch(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET last_active_at = ?, updated_at = ?
		WHERE id = ?
	`, at.UTC(), at.UTC(), id)
	if err != nil {
		return fmt.Errorf("touch sandbox: %w", err)
	}
	return nil
}

// scanExposedPort reads one exposed_ports row in the column order every
// SELECT above uses. Visibility is "" for a public port (the stored
// default), so a public exposure's JSON is what it was before A2.
func scanExposedPort(scan func(dest ...any) error, exposure *models.ExposedPort) error {
	var visibility string
	if err := scan(&exposure.SandboxID, &exposure.Port, &exposure.Protocol, &exposure.HostPort, &exposure.PublicURL, &exposure.CreatedAt, &visibility); err != nil {
		return err
	}
	exposure.Visibility = ""
	if visibility == models.ExposedPortVisibilityToken {
		exposure.Visibility = models.ExposedPortVisibilityToken
	}
	return nil
}

func (s *Store) UpsertPort(ctx context.Context, exposure models.ExposedPort) error {
	if exposure.Protocol == "" {
		exposure.Protocol = models.ExposedPortProtocolHTTP
	}
	visibility := models.ExposedPortVisibilityPublic
	if exposure.TokenGated() {
		visibility = models.ExposedPortVisibilityToken
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO exposed_ports (sandbox_id, port, protocol, host_port, public_url, created_at, visibility)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sandbox_id, port) DO UPDATE SET
			protocol = excluded.protocol,
			host_port = excluded.host_port,
			public_url = excluded.public_url,
			created_at = excluded.created_at,
			visibility = excluded.visibility
	`, exposure.SandboxID, exposure.Port, exposure.Protocol, exposure.HostPort, exposure.PublicURL, exposure.CreatedAt.UTC(), visibility)
	if err != nil {
		return fmt.Errorf("upsert exposed port: %w", err)
	}
	return nil
}

// ReserveHostPortResult is the three-state outcome of TryReserveHostPort.
// Exactly one of Reserved/Existing/(neither) is set:
//   - Reserved: the row was inserted; the candidate host port is now ours.
//   - Existing != nil: a row for (sandbox_id, port) already exists. The
//     allocator MUST stop walking the pool — no other host_port will satisfy
//     the (sandbox_id, port) primary key. Caller decides whether to reuse
//     the existing exposure or surface an error.
//   - both zero: the partial unique index on host_port rejected this
//     candidate (some other sandbox owns it). Caller may retry.
type ReserveHostPortResult struct {
	Reserved bool
	Existing *models.ExposedPort
}

// TryReserveHostPort attempts to claim hostPort for (sandboxID, containerPort)
// in a single INSERT OR IGNORE. The OR IGNORE swallows two distinct UNIQUE
// failures — the (sandbox_id, port) primary key AND the partial index on
// host_port — so on a no-op insert we follow up with a SELECT to disambiguate.
// Without that disambiguation, retrying expose for an already-exposed port
// looks identical to a host_port collision and walks the whole allocator pool
// before failing with "exhausted".
func (s *Store) TryReserveHostPort(ctx context.Context, sandboxID string, containerPort, hostPort int, protocol, publicURL string, now time.Time) (ReserveHostPortResult, error) {
	if hostPort <= 0 {
		return ReserveHostPortResult{}, errors.New("host port must be positive")
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO exposed_ports (sandbox_id, port, protocol, host_port, public_url, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, sandboxID, containerPort, protocol, hostPort, publicURL, now.UTC())
	if err != nil {
		return ReserveHostPortResult{}, fmt.Errorf("reserve host port: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return ReserveHostPortResult{}, fmt.Errorf("reserve host port (affected): %w", err)
	}
	if affected == 1 {
		return ReserveHostPortResult{Reserved: true}, nil
	}
	existing, err := s.getPort(ctx, sandboxID, containerPort)
	if err != nil {
		return ReserveHostPortResult{}, fmt.Errorf("reserve host port (lookup existing): %w", err)
	}
	if existing != nil {
		return ReserveHostPortResult{Existing: existing}, nil
	}
	return ReserveHostPortResult{}, nil
}

// GetPortByHostPort returns the raw-TCP exposure bound to hostPort, or nil if
// no exposure owns it. The L4 wake listener uses this to map Caddy's PROXY
// protocol destination port back to a sandbox/container port.
func (s *Store) GetPortByHostPort(ctx context.Context, hostPort int) (*models.ExposedPort, error) {
	var exposure models.ExposedPort
	err := scanExposedPort(s.rdb.QueryRowContext(ctx, `
		SELECT sandbox_id, port, protocol, host_port, public_url, created_at, visibility
		FROM exposed_ports
		WHERE host_port = ?
	`, hostPort).Scan, &exposure)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get exposed port by host port: %w", err)
	}
	return &exposure, nil
}

// GetPort returns the exposure row for (sandboxID, port), or nil if absent.
// One primary-key lookup: the service's route writers read a port's gate
// here right before they write its route, rather than trusting the copy in
// a sandbox row they read earlier.
func (s *Store) GetPort(ctx context.Context, sandboxID string, port int) (*models.ExposedPort, error) {
	return s.getPort(ctx, sandboxID, port)
}

// ListPorts returns every exposure row of one sandbox, ordered by port.
// The narrow read (no sandbox row, no token decrypt) the toolboxd
// allowlist push makes under its lock.
func (s *Store) ListPorts(ctx context.Context, sandboxID string) ([]models.ExposedPort, error) {
	return s.loadPorts(ctx, sandboxID)
}

// getPort returns the exposure row for (sandboxID, port), or nil if absent.
// getPort is TryReserveHostPort's conflict lookup, so it reads on the writer
// like the other claim paths: the host-port pool behaves exactly as it did
// with a single connection.
func (s *Store) getPort(ctx context.Context, sandboxID string, port int) (*models.ExposedPort, error) {
	var exposure models.ExposedPort
	err := scanExposedPort(s.db.QueryRowContext(ctx, `
		SELECT sandbox_id, port, protocol, host_port, public_url, created_at, visibility
		FROM exposed_ports
		WHERE sandbox_id = ? AND port = ?
	`, sandboxID, port).Scan, &exposure)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &exposure, nil
}

// ListAllExposedPorts returns every row in exposed_ports across every
// sandbox. Used by reconcile to GC zombie caddy routes / layer4 servers
// without N+1 per-sandbox lookups.
func (s *Store) ListAllExposedPorts(ctx context.Context) ([]models.ExposedPort, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, port, protocol, host_port, public_url, created_at, visibility
		FROM exposed_ports
		ORDER BY sandbox_id, port ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list all exposed ports: %w", err)
	}
	defer rows.Close()

	var ports []models.ExposedPort
	for rows.Next() {
		var exposure models.ExposedPort
		if err := scanExposedPort(rows.Scan, &exposure); err != nil {
			return nil, fmt.Errorf("scan exposed port: %w", err)
		}
		ports = append(ports, exposure)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exposed ports: %w", err)
	}
	return ports, nil
}

func (s *Store) DeletePort(ctx context.Context, sandboxID string, port int) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM exposed_ports WHERE sandbox_id = ? AND port = ?`, sandboxID, port)
	if err != nil {
		return fmt.Errorf("delete exposed port: %w", err)
	}
	return nil
}

// ErrCustomDomainConflict is returned by AddCustomDomain when the hostname
// is already owned by a different sandbox. Surfaced through the API as 409.
// Same hostname for the same sandbox is idempotent (not a conflict) — that
// lets retries and reconcile re-converge without surfacing spurious errors.
var ErrCustomDomainConflict = errors.New("custom domain hostname already taken")

// CustomDomainRow is the per-row representation read out of
// sandbox_custom_domains. ListAllCustomDomains returns these so the
// reconcile loop and the cluster FSM hydration can walk the full set.
type CustomDomainRow struct {
	Hostname   string
	SandboxID  string
	Status     models.CustomDomainStatus
	LastError  string
	TargetPort int
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ErrCustomDomainPortMismatch surfaces an idempotent re-add of an
// already-attached hostname that carries a different target_port than the
// stored row. We never silently change the dial target — that would redirect
// live traffic without the caller knowing. The service layer translates this
// to HTTP 409 so the caller can detach + re-add deliberately.
var ErrCustomDomainPortMismatch = errors.New("custom domain target_port mismatch on re-add")

// AddCustomDomain inserts a hostname → sandbox mapping. Returns
// ErrCustomDomainConflict when the hostname is already owned by a different
// sandbox; returns ErrCustomDomainPortMismatch when the row exists for the
// same sandbox but with a different targetPort; returns nil when the same
// (hostname, sandbox, targetPort) tuple already exists (idempotent — the
// caller may retry safely). targetPort=0 is the toolbox-default sentinel.
// New rows start in CustomDomainPendingDNS.
func (s *Store) AddCustomDomain(ctx context.Context, sandboxID, hostname string, targetPort int) error {
	if sandboxID == "" {
		return errors.New("sandbox id is required")
	}
	if hostname == "" {
		return errors.New("hostname is required")
	}
	now := time.Now().UTC()
	// INSERT OR IGNORE collapses the "same pair already exists" case into a
	// silent no-op so we can disambiguate cross-sandbox conflict from
	// idempotent re-add with one follow-up SELECT. Same shape as the host_port
	// reservation path — see TryReserveHostPort for the canonical rationale.
	res, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO sandbox_custom_domains (
			hostname, sandbox_id, status, last_error, target_port, created_at, updated_at
		) VALUES (?, ?, ?, '', ?, ?, ?)
	`, hostname, sandboxID, string(models.CustomDomainPendingDNS), targetPort, now, now)
	if err != nil {
		return fmt.Errorf("insert sandbox_custom_domains: %w", err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 1 {
		return nil
	}
	// IGNORE swallowed a PK conflict. The existing row may belong to the same
	// sandbox (idempotent re-add) or a different one (true conflict).
	var owner string
	var existingPort int
	if err := s.db.QueryRowContext(ctx, `
		SELECT sandbox_id, target_port FROM sandbox_custom_domains WHERE hostname = ?
	`, hostname).Scan(&owner, &existingPort); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Row vanished between INSERT IGNORE and SELECT (cascade delete).
			// Treat as conflict so the caller does not assume success.
			return ErrCustomDomainConflict
		}
		return fmt.Errorf("disambiguate custom domain insert: %w", err)
	}
	if owner != sandboxID {
		return ErrCustomDomainConflict
	}
	if existingPort != targetPort {
		return ErrCustomDomainPortMismatch
	}
	return nil
}

// RemoveCustomDomain deletes the (sandbox, hostname) row. Cross-sandbox
// removal is rejected — the API gets ErrNotFound rather than silently
// stealing a hostname from another sandbox.
func (s *Store) RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error {
	if sandboxID == "" || hostname == "" {
		return ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM sandbox_custom_domains WHERE hostname = ? AND sandbox_id = ?
	`, hostname, sandboxID)
	if err != nil {
		return fmt.Errorf("delete sandbox_custom_domains: %w", err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ListCustomDomains returns the canonical-ordered rows for one sandbox.
// Empty slice (nil) when the sandbox has no custom domains.
func (s *Store) ListCustomDomains(ctx context.Context, sandboxID string) ([]models.CustomDomain, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT hostname, status, last_error, target_port, created_at, updated_at
		FROM sandbox_custom_domains
		WHERE sandbox_id = ?
		ORDER BY hostname ASC
	`, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("list custom domains: %w", err)
	}
	defer rows.Close()

	var out []models.CustomDomain
	for rows.Next() {
		var cd models.CustomDomain
		var status string
		if err := rows.Scan(&cd.Hostname, &status, &cd.LastError, &cd.TargetPort, &cd.CreatedAt, &cd.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan custom domain: %w", err)
		}
		cd.Status = models.CustomDomainStatus(status)
		out = append(out, cd)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate custom domains: %w", err)
	}
	return out, nil
}

// ListAllCustomDomains returns every row in the table. Used by the reconcile
// loop's matcher-GC pass and by the cluster FSM hydration on cold start.
// Ordered by hostname so reconcile diffs are stable across calls.
func (s *Store) ListAllCustomDomains(ctx context.Context) ([]CustomDomainRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT hostname, sandbox_id, status, last_error, target_port, created_at, updated_at
		FROM sandbox_custom_domains
		ORDER BY hostname ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list all custom domains: %w", err)
	}
	defer rows.Close()

	var out []CustomDomainRow
	for rows.Next() {
		var r CustomDomainRow
		var status string
		if err := rows.Scan(&r.Hostname, &r.SandboxID, &status, &r.LastError, &r.TargetPort, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan custom domain row: %w", err)
		}
		r.Status = models.CustomDomainStatus(status)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate all custom domains: %w", err)
	}
	return out, nil
}

// ResolveCustomDomain is the hot path for the TLSAsk handler — single PK
// lookup, no scan. Returns ErrNotFound for unknown hostnames so the handler
// can fold it into a 403 without an error log on the success path. We do not
// surface target_port here because the routing dial target is already baked
// into the per-domain Caddy route at install time (see
// IngressCustomDomainHTTPRouteID); TLSAsk only needs the ownership signal.
func (s *Store) ResolveCustomDomain(ctx context.Context, hostname string) (string, error) {
	if hostname == "" {
		return "", ErrNotFound
	}
	var sandboxID string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT sandbox_id FROM sandbox_custom_domains WHERE hostname = ?
	`, hostname).Scan(&sandboxID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("resolve custom domain: %w", err)
	}
	return sandboxID, nil
}

// SetCustomDomainStatus updates the per-domain state machine. Idempotent —
// repeated calls with the same (status, lastError) are still write-once on
// updated_at, which the caller may use as a heartbeat for "we saw an ask for
// this host". Returns ErrNotFound when the hostname is unknown so a caller
// observing an issuance failure for a since-removed host gets a clean signal.
func (s *Store) SetCustomDomainStatus(ctx context.Context, hostname string, status models.CustomDomainStatus, lastError string) error {
	if hostname == "" {
		return ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE sandbox_custom_domains
		SET status = ?, last_error = ?, updated_at = ?
		WHERE hostname = ?
	`, string(status), lastError, time.Now().UTC(), hostname)
	if err != nil {
		return fmt.Errorf("update custom domain status: %w", err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// AdvanceCustomDomainStatus moves hostname to status, stamped at, only
// when it is in one of from, and reports whether it moved. The issuance
// sweep (#132) moves a domain this way, so it never undoes a newer move: a
// detach, a re-attach (back to pending_dns), or the sweep's own earlier
// step. One UPDATE that checks its own condition, on the writer.
func (s *Store) AdvanceCustomDomainStatus(ctx context.Context, hostname string, from []models.CustomDomainStatus, status models.CustomDomainStatus, lastError string, at time.Time) (bool, error) {
	if hostname == "" || len(from) == 0 {
		return false, nil
	}
	args := []any{string(status), lastError, at.UTC(), hostname}
	marks := make([]string, len(from))
	for i, f := range from {
		marks[i] = "?"
		args = append(args, string(f))
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE sandbox_custom_domains
		SET status = ?, last_error = ?, updated_at = ?
		WHERE hostname = ? AND status IN (`+strings.Join(marks, ",")+`)
	`, args...)
	if err != nil {
		return false, fmt.Errorf("advance custom domain status: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListCustomDomainsInStatus returns this node's rows in status, oldest
// change first, at most limit. The issuance sweep reads the issuing rows
// each pass: a plain read, on the read-only pool.
func (s *Store) ListCustomDomainsInStatus(ctx context.Context, status models.CustomDomainStatus, limit int) ([]CustomDomainRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT hostname, sandbox_id, status, last_error, target_port, created_at, updated_at
		FROM sandbox_custom_domains
		WHERE status = ?
		ORDER BY updated_at ASC, hostname ASC
		LIMIT ?
	`, string(status), limit)
	if err != nil {
		return nil, fmt.Errorf("list custom domains in status: %w", err)
	}
	defer rows.Close()
	var out []CustomDomainRow
	for rows.Next() {
		var r CustomDomainRow
		var st string
		if err := rows.Scan(&r.Hostname, &r.SandboxID, &st, &r.LastError, &r.TargetPort, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan custom domain row: %w", err)
		}
		r.Status = models.CustomDomainStatus(st)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate custom domains in status: %w", err)
	}
	return out, nil
}

// loadCustomDomains is the single-sandbox sibling of attachCustomDomainsBulk,
// called from Get. Mirrors loadPorts's shape so callers can read the two
// collections side-by-side without thinking about transaction nesting.
func (s *Store) loadCustomDomains(ctx context.Context, sandboxID string) ([]models.CustomDomain, error) {
	return s.ListCustomDomains(ctx, sandboxID)
}

// attachCustomDomainsBulk reads every sandbox_custom_domains row for any
// sandbox in byID with one query and writes it onto the matching sandbox.
// Same shape as attachPortsBulk: the table only carries rows for sandboxes
// that have ever attached a custom domain, so the full-table scan is cheap
// in practice. Switch to a chunked WHERE sandbox_id IN (...) if the table
// ever crosses ~100k rows.
func (s *Store) attachCustomDomainsBulk(ctx context.Context, byID map[string]*models.Sandbox) error {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, hostname, status, last_error, target_port, created_at, updated_at
		FROM sandbox_custom_domains
		ORDER BY sandbox_id, hostname ASC
	`)
	if err != nil {
		return fmt.Errorf("load custom domains: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sandboxID string
		var cd models.CustomDomain
		var status string
		if err := rows.Scan(&sandboxID, &cd.Hostname, &status, &cd.LastError, &cd.TargetPort, &cd.CreatedAt, &cd.UpdatedAt); err != nil {
			return fmt.Errorf("scan custom domain: %w", err)
		}
		cd.Status = models.CustomDomainStatus(status)
		if sb, ok := byID[sandboxID]; ok {
			sb.CustomDomains = append(sb.CustomDomains, cd)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate custom domains: %w", err)
	}
	return nil
}

func (s *Store) loadPorts(ctx context.Context, sandboxID string) ([]models.ExposedPort, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, port, protocol, host_port, public_url, created_at, visibility
		FROM exposed_ports
		WHERE sandbox_id = ?
		ORDER BY port ASC
	`, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("load exposed ports: %w", err)
	}
	defer rows.Close()

	var ports []models.ExposedPort
	for rows.Next() {
		var exposure models.ExposedPort
		if err := scanExposedPort(rows.Scan, &exposure); err != nil {
			return nil, fmt.Errorf("scan exposed port: %w", err)
		}
		ports = append(ports, exposure)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate exposed ports: %w", err)
	}

	return ports, nil
}

func (s *Store) scanSandbox(scanner interface {
	Scan(dest ...any) error
}) (*models.Sandbox, error) {
	var sandbox models.Sandbox
	var networkBlocked int
	var toolboxEnabled int
	var toolboxTokenSealed []byte
	var commandJSON string
	var tagsJSON string
	var gpusJSON string
	var failoverPolicy string
	var stopIfIdleNs, destroyIfIdleNs, stopAtAgeNs, destroyAtAgeNs int64
	var netQuotaExceeded int
	var netQuotaExceededAt sql.NullTime
	var registryAuthSealed []byte
	var autoImportPending int
	var serverless int
	var wakeArmed int
	var fleetSuspended int
	var allowOutJSON, denyOutJSON string
	var allowPublicTraffic int
	var exitCode sql.NullInt64
	var restartOnFailure int
	var restartAt, lastRestartedAt sql.NullTime
	var destroyAfterExitNs int64
	var programExitedAt sql.NullTime
	var rollbackPending int
	var confidentialJSON string
	var conversionRestore sql.NullString

	err := scanner.Scan(
		&sandbox.ID,
		&sandbox.Image,
		&sandbox.Status,
		&sandbox.PublicURL,
		&sandbox.ContainerID,
		&sandbox.ContainerIP,
		&sandbox.CPU,
		&sandbox.MemoryMB,
		&sandbox.DiskGB,
		&sandbox.OSUser,
		&networkBlocked,
		&allowOutJSON,
		&denyOutJSON,
		&allowPublicTraffic,
		&sandbox.MaskRequestHost,
		&toolboxEnabled,
		&toolboxTokenSealed,
		&sandbox.SSHPublicKey,
		&sandbox.LastError,
		&commandJSON,
		&sandbox.Name,
		&tagsJSON,
		&sandbox.CreatedAt,
		&sandbox.UpdatedAt,
		&sandbox.LastActiveAt,
		&stopIfIdleNs,
		&destroyIfIdleNs,
		&stopAtAgeNs,
		&destroyAtAgeNs,
		&failoverPolicy,
		&sandbox.Runtime,
		&sandbox.Engine,
		&gpusJSON,
		&sandbox.NetworkBytesIn,
		&sandbox.NetworkBytesOut,
		&sandbox.NetworkBytesInLimit,
		&sandbox.NetworkBytesOutLimit,
		&netQuotaExceeded,
		&netQuotaExceededAt,
		&registryAuthSealed,
		&autoImportPending,
		&serverless,
		&wakeArmed,
		&sandbox.TemplateID,
		&sandbox.OverlaySizeGB,
		&sandbox.Durability,
		&sandbox.ModuleRef,
		&sandbox.ModuleDigest,
		&sandbox.CheckpointPath,
		&sandbox.CloneGeneration,
		&sandbox.WasmRegistryRef,
		&sandbox.WasmRegistryDigest,
		&sandbox.OwnerRef,
		&fleetSuspended,
		&sandbox.TenantID,
		&sandbox.AuditIncarnationID,
		&sandbox.StatusReason,
		&exitCode,
		&restartOnFailure,
		&sandbox.RestartFailures,
		&restartAt,
		&lastRestartedAt,
		&destroyAfterExitNs,
		&programExitedAt,
		&sandbox.TokensNotBefore,
		&sandbox.RunGeneration,
		&rollbackPending,
		&sandbox.Warm,
		&confidentialJSON,
		&conversionRestore,
	)
	if err != nil {
		return nil, err
	}
	if confidentialJSON != "" {
		var c models.SandboxConfidential
		if err := json.Unmarshal([]byte(confidentialJSON), &c); err != nil {
			return nil, fmt.Errorf("decode sandbox confidential: %w", err)
		}
		sandbox.Confidential = &c
	}
	if conversionRestore.Valid && conversionRestore.String != "" {
		var r models.ConversionRestore
		if err := json.Unmarshal([]byte(conversionRestore.String), &r); err != nil {
			return nil, fmt.Errorf("decode sandbox conversion restore: %w", err)
		}
		sandbox.ConversionRestore = &r
	}
	// Backend has no column: it follows from the runtime (the feature
	// table), so every row reads it, an older one included.
	sandbox.Backend = models.RuntimeBackend(sandbox.Runtime)
	sandbox.ExitCode = intFromNull(exitCode)
	sandbox.RestartAt = timeFromNull(restartAt)
	sandbox.LastRestartedAt = timeFromNull(lastRestartedAt)
	sandbox.ProgramExitedAt = timeFromNull(programExitedAt)
	sandbox.FleetSuspended = fleetSuspended == 1
	sandbox.RollbackPending = rollbackPending == 1
	sandbox.NetworkQuotaExceeded = netQuotaExceeded == 1
	if netQuotaExceededAt.Valid {
		t := netQuotaExceededAt.Time.UTC()
		sandbox.NetworkQuotaExceededAt = &t
	}
	sandbox.RegistryAuthSealed = nullableBlob(registryAuthSealed)
	sandbox.ToolboxTokenSealed = nullableBlob(toolboxTokenSealed)
	sandbox.AutoImportPending = autoImportPending == 1
	sandbox.WakeArmed = wakeArmed == 1

	// Environment data is intentionally absent from the hot sandbox row.
	// Explicit service reads decrypt the sandbox_env side row on demand.
	if commandJSON != "" {
		if err := json.Unmarshal([]byte(commandJSON), &sandbox.ContainerCommand); err != nil {
			return nil, fmt.Errorf("decode container command: %w", err)
		}
	}
	if tagsJSON != "" {
		if err := json.Unmarshal([]byte(tagsJSON), &sandbox.Tags); err != nil {
			return nil, fmt.Errorf("decode sandbox tags: %w", err)
		}
	}
	if gpusJSON != "" {
		var gpu models.GPURequest
		if err := json.Unmarshal([]byte(gpusJSON), &gpu); err != nil {
			return nil, fmt.Errorf("decode sandbox gpus: %w", err)
		}
		sandbox.GPUs = &gpu
	}

	sandbox.NetworkBlockAll = networkBlocked == 1
	if allowOutJSON != "" {
		if err := json.Unmarshal([]byte(allowOutJSON), &sandbox.NetworkAllowOut); err != nil {
			return nil, fmt.Errorf("decode network allow out: %w", err)
		}
	}
	if denyOutJSON != "" {
		if err := json.Unmarshal([]byte(denyOutJSON), &sandbox.NetworkDenyOut); err != nil {
			return nil, fmt.Errorf("decode network deny out: %w", err)
		}
	}
	allowPublic := allowPublicTraffic == 1
	sandbox.AllowPublicTraffic = &allowPublic
	sandbox.ToolboxEnabled = toolboxEnabled == 1
	sandbox.Lifecycle = models.Lifecycle{
		StopIfIdleFor:       time.Duration(stopIfIdleNs),
		DestroyIfIdleFor:    time.Duration(destroyIfIdleNs),
		StopAtAge:           time.Duration(stopAtAgeNs),
		DestroyAtAge:        time.Duration(destroyAtAgeNs),
		Serverless:          serverless == 1,
		RestartOnFailure:    restartOnFailure == 1,
		DestroyAfterExitFor: time.Duration(destroyAfterExitNs),
	}
	if policy, err := models.NormalizeFailoverPolicy(failoverPolicy); err == nil && policy == models.FailoverPolicyRecreate {
		sandbox.Failover = &models.Failover{Policy: policy}
	}

	return &sandbox, nil
}

func scanCompatState(scanner interface {
	Scan(dest ...any) error
}) (*models.SandboxCompatState, error) {
	var state models.SandboxCompatState
	err := scanner.Scan(
		&state.SandboxID,
		&state.Facade,
		&state.StateJSON,
		&state.CreatedAt,
		&state.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	state.CreatedAt = state.CreatedAt.UTC()
	state.UpdatedAt = state.UpdatedAt.UTC()
	return &state, nil
}

func scanSnapshotAlias(scanner interface {
	Scan(dest ...any) error
}) (*models.SnapshotAlias, error) {
	var alias models.SnapshotAlias
	var extraNamesJSON string
	err := scanner.Scan(
		&alias.Alias,
		&alias.SnapshotName,
		&alias.Facade,
		&extraNamesJSON,
		&alias.StateJSON,
		&alias.CreatedAt,
		&alias.UpdatedAt,
		&alias.OwnerRef,
	)
	if err != nil {
		return nil, err
	}
	if extraNamesJSON != "" {
		if err := json.Unmarshal([]byte(extraNamesJSON), &alias.ExtraNames); err != nil {
			return nil, fmt.Errorf("decode snapshot alias extra names: %w", err)
		}
	}
	if alias.ExtraNames == nil {
		alias.ExtraNames = []string{}
	}
	alias.CreatedAt = alias.CreatedAt.UTC()
	alias.UpdatedAt = alias.UpdatedAt.UTC()
	return &alias, nil
}

func scanIdempotentRequestRecord(scanner interface {
	Scan(dest ...any) error
}) (*models.IdempotentRequestRecord, error) {
	var record models.IdempotentRequestRecord
	var replayUntil sql.NullTime
	err := scanner.Scan(
		&record.Scope,
		&record.Fingerprint,
		&record.TargetID,
		&record.State,
		&record.LockedUntil,
		&replayUntil,
		&record.CreatedAt,
		&record.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if replayUntil.Valid {
		record.ReplayUntil = replayUntil.Time.UTC()
	}
	record.LockedUntil = record.LockedUntil.UTC()
	record.CreatedAt = record.CreatedAt.UTC()
	record.UpdatedAt = record.UpdatedAt.UTC()
	return &record, nil
}

func scanSnapshot(scanner interface {
	Scan(dest ...any) error
}) (*models.SandboxSnapshot, error) {
	var snapshot models.SandboxSnapshot
	var entrypointJSON string
	var imageVerifiedAt sql.NullTime
	err := scanner.Scan(
		&snapshot.Name,
		&snapshot.Image,
		&snapshot.ImageID,
		&snapshot.SourceSandboxID,
		&snapshot.CreatedAt,
		&entrypointJSON,
		&snapshot.RegionID,
		&snapshot.CPU,
		&snapshot.MemoryMB,
		&snapshot.DiskGB,
		&snapshot.GPU,
		&snapshot.ImageDistributionMode,
		&snapshot.ImageDigest,
		&snapshot.ImageRegistryRef,
		&imageVerifiedAt,
		&snapshot.PushState,
		&snapshot.PushError,
		&snapshot.OwnerRef,
	)
	if err != nil {
		return nil, err
	}
	if imageVerifiedAt.Valid {
		verifiedAt := imageVerifiedAt.Time.UTC()
		snapshot.ImageVerifiedAt = &verifiedAt
	}
	if entrypointJSON != "" && entrypointJSON != "[]" {
		if err := json.Unmarshal([]byte(entrypointJSON), &snapshot.Entrypoint); err != nil {
			return nil, fmt.Errorf("decode snapshot entrypoint: %w", err)
		}
	}
	return &snapshot, nil
}

// templateColumns is the projection scanTemplate reads, for every template
// SELECT and RETURNING.
//
// A record about a template snapshot holds only for the snapshot it was
// written with, so each is returned only while its checksum column still
// names the row's snapshot, and as unknown (empty) otherwise. A release before
// the column saves a snapshot again without touching it (a rollback, then a
// rebuild): that snapshot booted however that release booted VMs, and is in
// whatever format that release's binary wrote. The binding is done here, not
// in Go, so the second checksum string never leaves SQLite: the resolver
// reads this row on every template create, warm claims included
// (plans/firecracker-v1.18-kvm.md §4.4). The save time is the one record
// bound in Go, with its checksum read as a column: see scanTemplate.
const templateColumns = `id, image, status, rootfs_path, rootfs_size_bytes, min_size_mib,
	last_error, created_at, updated_at, ready_at,
	snapshot_memory_path, snapshot_state_path, snapshot_size_bytes,
	snapshot_checksum, snapshot_vsock_cid, snapshot_error, has_snapshot,
	has_overlay, push_state, push_error, registry_ref, push_digest,
	CASE WHEN snapshot_nested_virt_checksum = snapshot_checksum THEN snapshot_nested_virt ELSE '' END,
	CASE WHEN snapshot_format_checksum = snapshot_checksum THEN snapshot_format ELSE '' END,
	snapshot_saved_at, snapshot_saved_checksum`

func scanTemplate(scanner interface {
	Scan(dest ...any) error
}) (*models.Template, error) {
	var template models.Template
	var readyAt sql.NullTime
	var hasSnapshot int
	var hasOverlay int
	var savedChecksum string
	var savedAt sql.NullTime
	err := scanner.Scan(
		&template.ID,
		&template.Image,
		&template.Status,
		&template.RootfsPath,
		&template.RootfsSizeBytes,
		&template.MinSizeMiB,
		&template.LastError,
		&template.CreatedAt,
		&template.UpdatedAt,
		&readyAt,
		&template.SnapshotMemoryPath,
		&template.SnapshotStatePath,
		&template.SnapshotSizeBytes,
		&template.SnapshotChecksum,
		&template.SnapshotVsockCID,
		&template.SnapshotError,
		&hasSnapshot,
		&hasOverlay,
		&template.PushState,
		&template.PushError,
		&template.RegistryRef,
		&template.PushDigest,
		&template.SnapshotNestedVirt,
		&template.SnapshotFormat,
		&savedAt,
		&savedChecksum,
	)
	if err != nil {
		return nil, err
	}
	// The save time holds only for the snapshot it was written with: a save
	// by a release before the column is not recorded. It is compared here,
	// not bound in templateColumns as the format is: through a CASE the
	// column loses its DATETIME type, and the driver would hand back text.
	if savedAt.Valid && savedChecksum == template.SnapshotChecksum {
		t := savedAt.Time.UTC()
		template.SnapshotSavedAt = &t
	}
	template.CreatedAt = template.CreatedAt.UTC()
	template.UpdatedAt = template.UpdatedAt.UTC()
	if readyAt.Valid {
		t := readyAt.Time.UTC()
		template.ReadyAt = &t
	}
	template.HasSnapshot = hasSnapshot != 0
	template.HasOverlay = hasOverlay != 0
	return &template, nil
}

func marshalJSON(value any, fallback string) (string, error) {
	if value == nil {
		return fallback, nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("marshal json: %w", err)
	}
	return string(encoded), nil
}

// marshalGPUs serializes a GPURequest pointer. Nil (no GPU) returns an empty
// string, which the column default also holds for pre-GPU rows.
func marshalGPUs(g *models.GPURequest) (string, error) {
	if g == nil {
		return "", nil
	}
	encoded, err := json.Marshal(g)
	if err != nil {
		return "", fmt.Errorf("marshal gpus: %w", err)
	}
	return string(encoded), nil
}

// marshalSandboxConfidential is the confidential_json column: "" for a
// sandbox that is not confidential.
func marshalSandboxConfidential(c *models.SandboxConfidential) (string, error) {
	if c == nil {
		return "", nil
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("marshal confidential: %w", err)
	}
	return string(encoded), nil
}

// nullableTime maps a *time.Time to a sql.NullTime so a nil pointer becomes
// NULL on disk. Used by columns where "absent" is a meaningful state distinct
// from the zero time (e.g. net_quota_exceeded_at — sandboxes under quota
// have NULL, not 0001-01-01).
func nullableTime(t *time.Time) sql.NullTime {
	if t == nil || t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

// nullableInt maps a *int to a sql.NullInt64: exit_code is NULL when there
// is no exit, since 0 is a real exit code.
func nullableInt(v *int) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

// timeFromNull is nullableTime's inverse for the read path.
func timeFromNull(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

// intFromNull is nullableInt's inverse for the read path.
func intFromNull(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func isSQLiteUniqueConstraint(err error) bool {
	var sqliteErr sqlite3.Error
	if !errors.As(err, &sqliteErr) {
		return false
	}
	return sqliteErr.Code == sqlite3.ErrConstraint && (sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique || sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey)
}

func isSandboxNameConflict(err error, name string) bool {
	if strings.Contains(err.Error(), ErrSandboxNameConflict.Error()) {
		return true
	}
	return strings.TrimSpace(name) != "" && isSQLiteUniqueConstraint(err)
}

func isSandboxIDConflict(err error, id string) bool {
	if strings.TrimSpace(id) == "" {
		return false
	}
	if strings.Contains(err.Error(), models.ErrSandboxExists.Error()) {
		return true
	}
	return isSQLiteUniqueConstraint(err)
}

var ErrNotFound = errors.New("sandbox not found")

// ErrClusterSecretTombBlocksPut is returned when a peer/originator PUT carries
// seal_generation <= an active delete tomb generation.
var ErrClusterSecretTombBlocksPut = errors.New("cluster secret tomb blocks put")

// ErrClusterSecretPayloadConflict is returned when a PUT repeats an existing
// seal_generation with a different ciphertext (forked seal).
var ErrClusterSecretPayloadConflict = errors.New("cluster secret payload conflict")

// ErrClusterSecretStaleGeneration is returned when a peer/originator PUT carries
// a seal_generation strictly older than a row already stored for the same ref
// or sandbox. Peers must map this to a non-2xx response so Push does not ACK.
var ErrClusterSecretStaleGeneration = errors.New("cluster secret stale generation")

// ErrClusterSecretDeleteGenerationTooNew rejects a peer DELETE that attempts
// to jump beyond the local lifecycle high-water mark by more than one. This
// prevents a wire-supplied generation from permanently fencing legitimate
// reseals (and avoids poisoning the next-generation counter).
var ErrClusterSecretDeleteGenerationTooNew = errors.New("cluster secret delete generation exceeds local high-water mark")

// ErrClusterSecretGenerationExhausted is returned instead of overflowing the
// signed generation counter after an imported/corrupt max-int high-water mark.
var ErrClusterSecretGenerationExhausted = errors.New("cluster secret generation exhausted")

// afterTransferTapReads is set only by tests to inject a concurrent ownership
// move between TransferFirecrackerTapSlot's reads and its UPDATE.
var afterTransferTapReads func()

// afterTransferSourceNil is set only by tests to plant toID ownership after
// both initial reads miss, covering the idempotent re-read branch.
var afterTransferSourceNil func()

// ErrSandboxNameConflict is returned by Create/Upsert when the sandbox's
// name collides with another row of the same owner, or with an existing id.
// Names are unique per owner_ref (idx_sandboxes_name); empty names skip the
// name uniqueness check but ids still cannot collide with existing non-empty
// names.
var ErrSandboxNameConflict = errors.New("sandbox name already in use")

var ErrSnapshotNameConflict = errors.New("snapshot name already in use")

// ErrTemplateIDConflict is returned by CreateTemplate when a row with the
// caller-supplied ID already exists. Operators that retry POST /v1/templates
// with an explicit id get a 409 instead of a 500 — the standard idempotency
// shape the v1 API uses everywhere else.
var ErrTemplateIDConflict = errors.New("template id already in use")

// ErrTemplateInUse is the service-layer sentinel for "cannot delete: an
// active sandbox still names this template_id". DeleteTemplate returns it
// after IsTemplateReferenced returns true; the API translates it to 409.
// Held in the store package only because the SQL probe lives here.
var ErrTemplateInUse = errors.New("template is referenced by an active sandbox")

// ClusterSecretRecord is an opaque cluster-secret payload addressed by ref.
// The store never decrypts SealedPayload; service owns the envelope format.
type ClusterSecretRecord struct {
	Ref            string
	SandboxID      string
	Version        int
	Recipients     []string
	SealedPayload  []byte
	SealGeneration int64
	CreatedAt      time.Time
	UpdatedAt      time.Time
	// PutOutboxIncarnationID + PutOutboxRecipients journal remaining peer PUTs
	// in the same transaction as the sealed row when PutOutboxRecipients != nil.
	PutOutboxIncarnationID string
	PutOutboxRecipients    *[]string
	// RetireRecipients stages peer deletion atomically with a resealed row.
	// Reconciliation waits for Raft to publish SealGeneration first.
	RetireRecipients *[]string
}

// PutClusterSecret upserts a sealed row and returns the seal_generation that
// landed. The caller must allocate the generation before sealing because it is
// authenticated inside the envelope; synthesizing one here would make the row
// identity disagree with its ciphertext binding.
func (s *Store) PutClusterSecret(ctx context.Context, rec ClusterSecretRecord) (int64, error) {
	rec.Ref = strings.TrimSpace(rec.Ref)
	rec.SandboxID = strings.TrimSpace(rec.SandboxID)
	if rec.Ref == "" {
		return 0, errors.New("cluster secret ref is required")
	}
	if rec.SandboxID == "" {
		return 0, errors.New("cluster secret sandbox_id is required")
	}
	if rec.Version <= 0 {
		return 0, errors.New("cluster secret version must be positive")
	}
	if rec.SealGeneration <= 0 {
		return 0, errors.New("cluster secret seal generation must be positive")
	}
	if len(rec.SealedPayload) == 0 {
		return 0, errors.New("cluster secret sealed payload is required")
	}
	parsedRef, err := secrets.ParseRef(rec.Ref)
	if err != nil || parsedRef.SandboxID != rec.SandboxID || parsedRef.Version != rec.Version || strings.TrimSpace(parsedRef.IncarnationID) == "" {
		return 0, errors.New("cluster secret ref must match sandbox_id, version, and a non-empty incarnation_id")
	}
	recipientsJSON, err := json.Marshal(rec.Recipients)
	if err != nil {
		return 0, fmt.Errorf("marshal cluster secret recipients: %w", err)
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin put cluster secret: %w", err)
	}
	defer tx.Rollback()

	// Reject out-of-order peer fan-out that would downgrade a newer seal.
	// Returning nil here used to look like an ACK to PushSecretBlobToPeers;
	// peers must see a typed error → non-2xx so the originator keeps outbox.
	var existingGen sql.NullInt64
	var existingSandboxID string
	var existingPayload []byte
	// The PREVIOUS generation's write time, captured before this put
	// overwrites it. Recipients retired by this reseal hold the previous
	// generation's ciphertext, so that is when their copies were distributed;
	// reading updated_at after the row has been rewritten would stamp every
	// retired copy with the NEW generation's time and make a retirement
	// attested between the two generations unable to discharge the copy it
	// actually covers.
	var existingUpdatedAt sql.NullTime
	scanErr := tx.QueryRowContext(ctx, `
		SELECT seal_generation, sandbox_id, sealed_payload, updated_at FROM cluster_secrets WHERE ref = ?
	`, rec.Ref).Scan(&existingGen, &existingSandboxID, &existingPayload, &existingUpdatedAt)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return 0, fmt.Errorf("read existing cluster secret generation: %w", scanErr)
	}
	if existingGen.Valid && existingSandboxID != rec.SandboxID {
		return 0, fmt.Errorf("%w: ref %q already belongs to sandbox %q", ErrClusterSecretPayloadConflict, rec.Ref, existingSandboxID)
	}
	if existingGen.Valid && existingGen.Int64 > rec.SealGeneration {
		return 0, fmt.Errorf("%w: existing seal_generation %d > %d for ref %q", ErrClusterSecretStaleGeneration, existingGen.Int64, rec.SealGeneration, rec.Ref)
	}
	if existingGen.Valid && existingGen.Int64 == rec.SealGeneration {
		if sameSealedSecret(existingPayload, rec.SealedPayload) {
			// Same generation + same content: idempotent noop (still apply
			// tomb and outbox transitions below so an originator retry recovers).
		} else {
			return 0, fmt.Errorf("%w: seal_generation %d payload conflict for ref %q", ErrClusterSecretPayloadConflict, rec.SealGeneration, rec.Ref)
		}
	}
	// Recheck tomb inside the write TX so a peer DELETE that committed after
	// pre-validation cannot be erased by a stale/equal-generation PUT.
	var tombGen sql.NullInt64
	var tombIncarnationID string
	tombErr := tx.QueryRowContext(ctx, `
		SELECT incarnation_id, generation FROM cluster_secret_tombs
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, rec.SandboxID, parsedRef.IncarnationID).Scan(&tombIncarnationID, &tombGen)
	if tombErr != nil && !errors.Is(tombErr, sql.ErrNoRows) {
		return 0, fmt.Errorf("read cluster secret tomb before put: %w", tombErr)
	}
	if tombGen.Valid && tombIncarnationID == parsedRef.IncarnationID && tombGen.Int64 > 0 && rec.SealGeneration <= tombGen.Int64 {
		return 0, fmt.Errorf("%w: sandbox %q secret was deleted (tombstone gen=%d)", ErrClusterSecretTombBlocksPut, rec.SandboxID, tombGen.Int64)
	}

	if existingGen.Valid && existingGen.Int64 == rec.SealGeneration && sameSealedSecret(existingPayload, rec.SealedPayload) {
		// Equal-generation identical content: skip the row rewrite (the bytes
		// on disk stay, so a late peer copy never undoes this node's own
		// rewrap, eng D20) but still apply the generation's tomb and outbox
		// transitions.
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM cluster_secret_tombs WHERE sandbox_id = ? AND incarnation_id = ?
		`, rec.SandboxID, parsedRef.IncarnationID); err != nil {
			return 0, fmt.Errorf("clear cluster secret tomb on put: %w", err)
		}
		if err := applySecretRetirementInTx(ctx, tx, rec, existingUpdatedAt); err != nil {
			return 0, err
		}
		if err := applyPutOutboxInTx(ctx, tx, rec); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, fmt.Errorf("commit put cluster secret: %w", err)
		}
		return rec.SealGeneration, nil
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cluster_secrets (
			ref, sandbox_id, version, recipients_json, sealed_payload, seal_generation, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ref) DO UPDATE SET
			sandbox_id = excluded.sandbox_id,
			version = excluded.version,
			recipients_json = excluded.recipients_json,
			sealed_payload = excluded.sealed_payload,
			seal_generation = excluded.seal_generation,
			updated_at = excluded.updated_at
		WHERE excluded.seal_generation > cluster_secrets.seal_generation
	`, rec.Ref, rec.SandboxID, rec.Version, string(recipientsJSON), rec.SealedPayload, rec.SealGeneration, rec.CreatedAt.UTC(), rec.UpdatedAt.UTC()); err != nil {
		return 0, fmt.Errorf("put cluster secret: %w", err)
	}
	// Only a strictly newer seal may clear tomb/outbox (atomic with the row write).
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cluster_secret_tombs WHERE sandbox_id = ? AND incarnation_id = ?
	`, rec.SandboxID, parsedRef.IncarnationID); err != nil {
		return 0, fmt.Errorf("clear cluster secret tomb on put: %w", err)
	}
	if err := applySecretRetirementInTx(ctx, tx, rec, existingUpdatedAt); err != nil {
		return 0, err
	}
	if err := applyPutOutboxInTx(ctx, tx, rec); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit put cluster secret: %w", err)
	}
	return rec.SealGeneration, nil
}

// applySecretRetirementInTx stages recipients removed by a reseal in the same
// transaction as the new encrypted generation. Ordinary puts preserve an older
// delete job: generation fencing makes it harmless to a newer replica, while
// clearing it could strand ciphertext on a peer excluded from the new set.
// applySecretRetirementInTx stages the recipients this put retires.
// previousUpdatedAt is the sealed row's write time as it was BEFORE this put
// — the caller captures it, because by the time this runs the row already
// carries the new generation's timestamp and re-reading it would date the
// retired copies to the reseal that removed them.
func applySecretRetirementInTx(ctx context.Context, tx *sql.Tx, rec ClusterSecretRecord, previousUpdatedAt sql.NullTime) error {
	if rec.RetireRecipients == nil {
		return nil
	}
	parsed, err := secrets.ParseRef(rec.Ref)
	if err != nil || parsed.IncarnationID == "" {
		return errors.New("stage secret retirement: current incarnation_id is required")
	}
	var copiedAt time.Time
	if previousUpdatedAt.Valid {
		copiedAt = previousUpdatedAt.Time.UTC()
	}
	return upsertSecretDeleteOutboxTx(ctx, tx, rec.SandboxID, parsed.IncarnationID, *rec.RetireRecipients, rec.Recipients, rec.SealGeneration, true, copiedAt)
}

// clusterSecretCopiedAtTx returns when the sandbox's sealed row was last
// written — the best durable evidence of when its recipients received their
// copies. A missing row (already deleted) yields the zero time, which the
// outbox reads as "as of now".
func clusterSecretCopiedAtTx(ctx context.Context, tx *sql.Tx, sandboxID, incarnationID string) (time.Time, error) {
	var updatedAt time.Time
	err := tx.QueryRowContext(ctx, `
		SELECT updated_at FROM cluster_secrets WHERE sandbox_id = ? AND ref = ?
	`, sandboxID, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)).Scan(&updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read cluster secret copy provenance: %w", err)
	}
	return updatedAt, nil
}

// applyPutOutboxInTx journals or clears put-outbox inside an open Put TX.
// When PutOutboxRecipients is nil, clear any prior job (peer PUT / local-only).
// When non-nil, replace with the supplied peer list (may be empty → delete).
func applyPutOutboxInTx(ctx context.Context, tx *sql.Tx, rec ClusterSecretRecord) error {
	parsed, err := secrets.ParseRef(rec.Ref)
	if err != nil || parsed.IncarnationID == "" {
		return errors.New("secret put outbox requires a current-format sealed ref")
	}
	incarnationID := parsed.IncarnationID
	if rec.PutOutboxRecipients == nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secret_put_outbox WHERE sandbox_id = ? AND incarnation_id = ?`, rec.SandboxID, incarnationID); err != nil {
			return fmt.Errorf("clear secret put outbox on put: %w", err)
		}
		return nil
	}
	peers := secrets.NormalizeRecipients(*rec.PutOutboxRecipients)
	requestedIncarnationID := strings.TrimSpace(rec.PutOutboxIncarnationID)
	if len(peers) == 0 {
		if requestedIncarnationID != "" && requestedIncarnationID != incarnationID {
			return errors.New("secret put outbox incarnation_id must match the sealed ref")
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secret_put_outbox WHERE sandbox_id = ? AND incarnation_id = ?`, rec.SandboxID, incarnationID); err != nil {
			return fmt.Errorf("clear secret put outbox on put: %w", err)
		}
		return nil
	}
	if requestedIncarnationID == "" {
		return errors.New("secret put outbox incarnation_id is required")
	}
	if requestedIncarnationID != incarnationID {
		return errors.New("secret put outbox incarnation_id must match the sealed ref")
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation != ?
	`, rec.SandboxID, incarnationID, rec.SealGeneration); err != nil {
		return fmt.Errorf("clear stale secret put outbox: %w", err)
	}
	raw, err := json.Marshal(peers)
	if err != nil {
		return fmt.Errorf("marshal put outbox recipients: %w", err)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cluster_secret_put_outbox (
			sandbox_id, incarnation_id, seal_generation, recipients_json, attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(sandbox_id, incarnation_id, seal_generation) DO UPDATE SET
			recipients_json = excluded.recipients_json,
			attempts = 0,
			updated_at = excluded.updated_at
	`, rec.SandboxID, incarnationID, rec.SealGeneration, string(raw), now, now); err != nil {
		return fmt.Errorf("upsert secret put outbox on put: %w", err)
	}
	return nil
}

func (s *Store) GetClusterSecret(ctx context.Context, ref string) (*ClusterSecretRecord, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, ErrNotFound
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT ref, sandbox_id, version, recipients_json, sealed_payload, seal_generation, created_at, updated_at
		FROM cluster_secrets
		WHERE ref = ?
	`, ref)
	var rec ClusterSecretRecord
	var recipientsJSON string
	if err := row.Scan(&rec.Ref, &rec.SandboxID, &rec.Version, &recipientsJSON, &rec.SealedPayload, &rec.SealGeneration, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get cluster secret: %w", err)
	}
	if recipientsJSON != "" {
		if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
			return nil, fmt.Errorf("unmarshal cluster secret recipients: %w", err)
		}
	}
	rec.SealedPayload = nullableBlob(rec.SealedPayload)
	return &rec, nil
}

// GetClusterSecretForSandboxIncarnation returns only the current-format row
// for an exact sandbox lifecycle. Sandbox IDs can be reused, so reconciliation
// and readiness code must not select a higher-generation row from an older
// incarnation.
func (s *Store) GetClusterSecretForSandboxIncarnation(ctx context.Context, sandboxID, incarnationID string) (*ClusterSecretRecord, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return nil, ErrNotFound
	}
	return s.GetClusterSecret(ctx, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion))
}

// DeleteClusterSecretRowsForIncarnation removes only one sandbox lifecycle.
// This prevents a delayed teardown from erasing a replacement that reused the
// same sandbox ID.
func (s *Store) DeleteClusterSecretRowsForIncarnation(ctx context.Context, sandboxID, incarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return nil
	}
	if incarnationID == "" {
		return errors.New("delete cluster secret rows: incarnation_id is required")
	}
	ref := secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)
	// A transaction only so the cell guard and the delete see one state.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete cluster secret lifecycle rows: %w", err)
	}
	defer tx.Rollback()
	if err := s.cellRefuseTx(ctx, tx, sandboxID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secrets WHERE sandbox_id = ? AND ref = ?`, sandboxID, ref); err != nil {
		return fmt.Errorf("delete cluster secret lifecycle rows: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete cluster secret lifecycle rows: %w", err)
	}
	return nil
}

// ClearClusterSecretTombForIncarnation removes one lifecycle's delete fence.
func (s *Store) ClearClusterSecretTombForIncarnation(ctx context.Context, sandboxID, incarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM cluster_secret_tombs WHERE sandbox_id = ? AND incarnation_id = ?`, sandboxID, incarnationID); err != nil {
		return fmt.Errorf("clear cluster secret tomb: %w", err)
	}
	return nil
}

// UpsertSandboxAuditACL records the tenant OwnerRef for audit authorization
// after the sandbox row (and placement) are gone. Rows are incarnation-scoped.
func (s *Store) UpsertSandboxAuditACL(ctx context.Context, sandboxID, ownerRef, incarnationID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	ownerRef = strings.TrimSpace(ownerRef)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return errors.New("upsert sandbox audit acl: sandbox id and incarnation id are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sandbox audit acl upsert: %w", err)
	}
	defer tx.Rollback()

	var currentIncarnationID string
	err = tx.QueryRowContext(ctx, `
		SELECT audit_incarnation_id
		FROM sandboxes
		WHERE id = ?
	`, sandboxID).Scan(&currentIncarnationID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("resolve live sandbox audit incarnation: %w", err)
	}
	if err == nil && strings.TrimSpace(currentIncarnationID) != "" && strings.TrimSpace(currentIncarnationID) != incarnationID {
		return fmt.Errorf("upsert sandbox audit acl: sandbox incarnation conflict")
	}
	if err == nil && strings.TrimSpace(currentIncarnationID) == "" {
		result, updateErr := tx.ExecContext(ctx, `
			UPDATE sandboxes
			SET audit_incarnation_id = ?
			WHERE id = ? AND audit_incarnation_id = ''
		`, incarnationID, sandboxID)
		if updateErr != nil {
			return fmt.Errorf("bind live sandbox audit incarnation: %w", updateErr)
		}
		if affected, rowsErr := result.RowsAffected(); rowsErr != nil || affected != 1 {
			if rowsErr != nil {
				return fmt.Errorf("bind live sandbox audit incarnation rows affected: %w", rowsErr)
			}
			return errors.New("bind live sandbox audit incarnation: concurrent lifecycle change")
		}
	}
	if err := upsertSandboxAuditACLExec(ctx, tx, sandboxID, ownerRef, incarnationID, time.Now().UTC()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox audit acl upsert: %w", err)
	}
	return nil
}

func upsertSandboxAuditACLExec(ctx context.Context, exec dbExecer, sandboxID, ownerRef, incarnationID string, now time.Time) error {
	sandboxID = strings.TrimSpace(sandboxID)
	ownerRef = strings.TrimSpace(ownerRef)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return errors.New("upsert sandbox audit acl: sandbox id and incarnation id are required")
	}
	_, err := exec.ExecContext(ctx, `
		INSERT INTO sandbox_audit_acl (sandbox_id, incarnation_id, owner_ref, established_seq, updated_at)
		VALUES (?, ?, ?, COALESCE((
			SELECT MAX(established_seq) + 1
			FROM sandbox_audit_acl
			WHERE sandbox_id = ?
		), 1), ?)
		ON CONFLICT(sandbox_id, incarnation_id) DO UPDATE SET owner_ref = excluded.owner_ref, updated_at = excluded.updated_at
	`, sandboxID, incarnationID, ownerRef, sandboxID, now)
	if err != nil {
		return fmt.Errorf("upsert sandbox audit acl: %w", err)
	}
	return nil
}

// PruneSandboxAuditACL removes post-delete authorization metadata after its
// audit retention window. For a reused live sandbox ID, only its newest ACL is
// protected; older incarnations remain retention-bounded instead of surviving
// forever merely because a different lifecycle currently owns the same ID.
func (s *Store) PruneSandboxAuditACL(ctx context.Context, cutoff time.Time) (int64, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM sandbox_audit_acl
		WHERE updated_at < ?
		  AND incarnation_id <> COALESCE((
			SELECT sandbox.audit_incarnation_id
			FROM sandboxes AS sandbox
			WHERE sandbox.id = sandbox_audit_acl.sandbox_id
		  ), '')
	`, cutoff.UTC())
	if err != nil {
		return 0, fmt.Errorf("prune sandbox audit acl: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned sandbox audit acl: %w", err)
	}
	return n, nil
}

// GetSandboxAuditACLOwnerRef returns the retained audit OwnerRef for the
// exact (sandbox, incarnation) pair. Empty lifecycle identifiers are rejected
// rather than treated as wildcards or legacy rows.
func (s *Store) GetSandboxAuditACLOwnerRef(ctx context.Context, sandboxID, incarnationID string) (string, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return "", nil
	}
	var ref string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT owner_ref FROM sandbox_audit_acl
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&ref)
	if err == nil {
		return strings.TrimSpace(ref), nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return "", fmt.Errorf("get sandbox audit acl: %w", err)
}

// HasSandboxAuditACL reports whether the exact retained sandbox incarnation
// exists, including operator-owned rows whose owner_ref is intentionally empty.
func (s *Store) HasSandboxAuditACL(ctx context.Context, sandboxID, incarnationID string) (bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return false, nil
	}
	var one int
	err := s.rdb.QueryRowContext(ctx, `
		SELECT 1 FROM sandbox_audit_acl
		WHERE sandbox_id = ? AND incarnation_id = ?
		LIMIT 1
	`, sandboxID, incarnationID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check sandbox audit acl: %w", err)
	}
	return true, nil
}

// SandboxAuditIncarnations returns the live lifecycle of every listed sandbox
// that has a row, in a handful of round trips. A standalone node has no Raft
// placement to say which sealed rows are still someone's; this is its
// authority: a sealed row whose (sandbox, incarnation) is not here is orphaned.
func (s *Store) SandboxAuditIncarnations(ctx context.Context, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	seen := make(map[string]struct{}, len(ids))
	pending := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		pending = append(pending, id)
	}
	for len(pending) > 0 {
		chunk := pending
		if len(chunk) > clusterSecretSummaryChunk {
			chunk = pending[:clusterSecretSummaryChunk]
		}
		pending = pending[len(chunk):]
		args := make([]any, len(chunk))
		marks := make([]string, len(chunk))
		for i, id := range chunk {
			args[i] = id
			marks[i] = "?"
		}
		rows, err := s.rdb.QueryContext(ctx, `
			SELECT id, audit_incarnation_id FROM sandboxes WHERE id IN (`+strings.Join(marks, ",")+`)
		`, args...)
		if err != nil {
			return nil, fmt.Errorf("read sandbox audit incarnations: %w", err)
		}
		for rows.Next() {
			var id, inc string
			if err := rows.Scan(&id, &inc); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan sandbox audit incarnation: %w", err)
			}
			out[id] = strings.TrimSpace(inc)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate sandbox audit incarnations: %w", err)
		}
		rows.Close()
	}
	return out, nil
}

// CurrentSandboxAuditIncarnation returns the exact lifecycle linked by the
// live sandbox row. Retained ACLs are historical authorization records, not a
// clock-ordered source of truth for the current lifecycle.
func (s *Store) CurrentSandboxAuditIncarnation(ctx context.Context, sandboxID string) (string, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return "", nil
	}
	var incarnationID string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT audit_incarnation_id FROM sandboxes WHERE id = ?
	`, sandboxID).Scan(&incarnationID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get current sandbox audit incarnation: %w", err)
	}
	return strings.TrimSpace(incarnationID), nil
}

// LatestRetainedSandboxAuditIncarnation resolves the most recently refreshed
// retained ACL when no live sandbox row exists. It exists only for the audit
// API's implicit-incarnation query; lifecycle mutation code must use
// CurrentSandboxAuditIncarnation and therefore cannot bind to historical data.
func (s *Store) LatestRetainedSandboxAuditIncarnation(ctx context.Context, sandboxID string) (string, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return "", nil
	}
	var incarnationID string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT incarnation_id FROM sandbox_audit_acl
		WHERE sandbox_id = ? AND incarnation_id <> ''
		ORDER BY established_seq DESC
		LIMIT 1
	`, sandboxID).Scan(&incarnationID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get latest retained sandbox audit incarnation: %w", err)
	}
	return strings.TrimSpace(incarnationID), nil
}

// SecretDeleteOutboxRecord is one durable peer-delete job.
type SecretDeleteOutboxRecord struct {
	SandboxID     string
	IncarnationID string
	Recipients    []string
	// RecipientCopiedAt is when each recipient's ciphertext copy was
	// distributed. Recipients merged into an existing row keep their own
	// timestamp, which is the whole point: the row-wide CreatedAt is
	// preserved across merges and therefore describes the oldest obligation,
	// not this one. Empty for rows written before the column existed;
	// callers fall back to CreatedAt there.
	RecipientCopiedAt map[string]time.Time
	Generation        int64
	// AwaitingPromotion prevents a staged reseal retirement from deleting the
	// only usable old replica before Raft publishes the new generation.
	AwaitingPromotion bool
	Attempts          int
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// UpsertSecretDeleteOutbox journals deletion from recipients retired by a
// reseal without deleting or tombstoning the active local generation.
func (s *Store) UpsertSecretDeleteOutbox(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64) error {
	return s.UpsertSecretDeleteOutboxCopiedAt(ctx, sandboxID, incarnationID, recipients, generation, time.Time{})
}

// UpsertSecretDeleteOutboxCopiedAt is UpsertSecretDeleteOutbox with the
// provenance of the copies being deleted. copiedAt is when THESE recipients
// received the ciphertext this job deletes — not when the job was written.
// The distinction is what lets a storage-retirement attestation discharge an
// obligation for a copy that existed before the disk was destroyed, while
// still refusing one for a copy handed to a reused node id afterwards. A zero
// copiedAt means "as of now".
func (s *Store) UpsertSecretDeleteOutboxCopiedAt(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64, copiedAt time.Time) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	recipients = secrets.NormalizeRecipients(recipients)
	if sandboxID == "" || len(recipients) == 0 {
		return nil
	}
	if incarnationID == "" {
		return errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("secret delete outbox generation must be positive")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin secret delete outbox: %w", err)
	}
	defer tx.Rollback()
	if err := upsertSecretDeleteOutboxTx(ctx, tx, sandboxID, incarnationID, recipients, nil, generation, false, copiedAt); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit secret delete outbox: %w", err)
	}
	return nil
}

func upsertSecretDeleteOutboxTx(ctx context.Context, tx *sql.Tx, sandboxID, incarnationID string, recipients, protectedRecipients []string, generation int64, awaitingPromotion bool, copiedAt time.Time) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	recipients = secrets.NormalizeRecipients(recipients)
	if sandboxID == "" || len(recipients) == 0 {
		return nil
	}
	if incarnationID == "" {
		return errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("secret delete outbox generation must be positive")
	}
	var (
		existingRaw        string
		existingProvenance string
		existingGen        int64
		existingAwait      int
		createdAt          time.Time
		// A stale merge may add a still-valid cleanup obligation, but it must
		// never use its older view of the active recipient set to remove a peer
		// from the newer generation's durable job.
		applyProtectedRecipients = true
	)
	err := tx.QueryRowContext(ctx, `
		SELECT recipients_json, recipient_provenance_json, generation, awaiting_promotion, created_at
		FROM cluster_secret_delete_outbox WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&existingRaw, &existingProvenance, &existingGen, &existingAwait, &createdAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read secret delete outbox for merge: %w", err)
	}
	if err == nil {
		var existing []string
		if unmarshalErr := json.Unmarshal([]byte(existingRaw), &existing); unmarshalErr != nil {
			return fmt.Errorf("decode secret delete outbox for merge: %w", unmarshalErr)
		}
		recipients = secrets.NormalizeRecipients(append(existing, recipients...))
		switch {
		case generation < existingGen:
			generation = existingGen
			awaitingPromotion = existingAwait != 0
			applyProtectedRecipients = false
		case generation == existingGen:
			// A confirmed promotion wins over another staged write.
			awaitingPromotion = awaitingPromotion && existingAwait != 0
		}
	}
	if applyProtectedRecipients && len(protectedRecipients) > 0 {
		protected := make(map[string]struct{}, len(protectedRecipients))
		for _, id := range secrets.NormalizeRecipients(protectedRecipients) {
			protected[id] = struct{}{}
		}
		kept := recipients[:0]
		for _, id := range recipients {
			if _, current := protected[id]; !current {
				kept = append(kept, id)
			}
		}
		recipients = kept
	}
	if len(recipients) == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secret_delete_outbox WHERE sandbox_id = ? AND incarnation_id = ?`, sandboxID, incarnationID); err != nil {
			return fmt.Errorf("clear obsolete secret delete outbox: %w", err)
		}
		return nil
	}
	raw, err := json.Marshal(recipients)
	if err != nil {
		return fmt.Errorf("marshal secret delete outbox recipients: %w", err)
	}
	now := time.Now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	if copiedAt.IsZero() {
		// No provenance supplied. If the sealed row is still here, its last
		// write is when these recipients received their copies — a far better
		// answer than "now", which would date every old copy to the moment
		// its deletion happened to be scheduled. Once the row is gone (the
		// usual case for a delete job) the caller's own copiedAt is the only
		// source, and now is the conservative fallback.
		fromRow, err := clusterSecretCopiedAtTx(ctx, tx, sandboxID, incarnationID)
		if err != nil {
			return err
		}
		copiedAt = fromRow
		if copiedAt.IsZero() {
			copiedAt = now
		}
	}
	provenance, err := mergeSecretDeleteProvenance(existingProvenance, recipients, copiedAt.UTC())
	if err != nil {
		return err
	}
	awaiting := 0
	if awaitingPromotion {
		awaiting = 1
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO cluster_secret_delete_outbox
			(sandbox_id, incarnation_id, recipients_json, recipient_provenance_json, generation, awaiting_promotion, attempts, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(sandbox_id, incarnation_id) DO UPDATE SET
			recipients_json = excluded.recipients_json,
			recipient_provenance_json = excluded.recipient_provenance_json,
			generation = excluded.generation,
			awaiting_promotion = excluded.awaiting_promotion,
			attempts = 0,
			updated_at = excluded.updated_at
	`, sandboxID, incarnationID, string(raw), provenance, generation, awaiting, createdAt, now)
	if err != nil {
		return fmt.Errorf("upsert secret delete outbox: %w", err)
	}
	return nil
}

// mergeSecretDeleteProvenance keeps each recipient's own copy timestamp and
// stamps newly added recipients with copiedAt. Recipients that are no longer
// owed anything drop out, so the map cannot outgrow the recipient list.
func mergeSecretDeleteProvenance(existingRaw string, recipients []string, copiedAt time.Time) (string, error) {
	existing := map[string]time.Time{}
	if strings.TrimSpace(existingRaw) != "" {
		if err := json.Unmarshal([]byte(existingRaw), &existing); err != nil {
			return "", fmt.Errorf("decode secret delete outbox provenance: %w", err)
		}
	}
	merged := make(map[string]time.Time, len(recipients))
	for _, id := range recipients {
		if at, ok := existing[id]; ok && !at.IsZero() {
			merged[id] = at
			continue
		}
		merged[id] = copiedAt
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return "", fmt.Errorf("marshal secret delete outbox provenance: %w", err)
	}
	return string(out), nil
}

// decodeSecretDeleteProvenance reads the per-recipient copy times. A row
// written before the column existed has none; the caller falls back to the
// row-wide created_at, which is what the fence compared against before.
func decodeSecretDeleteProvenance(raw string) (map[string]time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := map[string]time.Time{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("decode secret delete outbox provenance: %w", err)
	}
	return out, nil
}

// MarkSecretDeleteOutboxPromoted makes a staged retirement eligible after the
// matching Raft generation is visible. The exact-generation fence prevents an
// old completion from releasing a newer staged transition. promoted=false
// means a concurrent writer replaced the row and the caller must reload it.
func (s *Store) MarkSecretDeleteOutboxPromoted(ctx context.Context, sandboxID, incarnationID string, generation int64) (promoted bool, err error) {
	if strings.TrimSpace(sandboxID) == "" {
		return false, nil
	}
	if strings.TrimSpace(incarnationID) == "" {
		return false, errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return false, errors.New("secret delete outbox generation must be positive")
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE cluster_secret_delete_outbox
		SET awaiting_promotion = 0, updated_at = ?
		WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ? AND awaiting_promotion = 1
	`, time.Now().UTC(), strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID), generation)
	if err != nil {
		return false, fmt.Errorf("mark secret delete outbox promoted: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mark secret delete outbox promoted rows affected: %w", err)
	}
	return rows == 1, nil
}

// DeleteClusterSecretsOriginatorWithOutbox tombs, deletes local rows, and
// enqueues the peer-delete outbox in one transaction so a crash cannot leave
// peer credentials without a cleanup job.
func (s *Store) DeleteClusterSecretsOriginatorWithOutbox(ctx context.Context, sandboxID, incarnationID string, recipients []string) (generation int64, err error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return 0, nil
	}
	if incarnationID == "" {
		return 0, errors.New("delete cluster secrets originator: incarnation_id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin delete cluster secrets originator: %w", err)
	}
	defer tx.Rollback()
	if err := s.cellRefuseTx(ctx, tx, sandboxID); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	generation, err = nextClusterSecretDeleteGenerationTx(ctx, tx, sandboxID, incarnationID)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cluster_secret_tombs (sandbox_id, incarnation_id, deleted_at, generation) VALUES (?, ?, ?, ?)
		ON CONFLICT(sandbox_id, incarnation_id) DO UPDATE SET deleted_at = excluded.deleted_at, generation = excluded.generation
	`, sandboxID, incarnationID, now, generation); err != nil {
		return 0, fmt.Errorf("tombstone cluster secret: %w", err)
	}
	// Read the copy provenance BEFORE the row goes away: these recipients
	// received their ciphertext when this row was last written, not when the
	// deletion was journalled.
	copiedAt, err := clusterSecretCopiedAtTx(ctx, tx, sandboxID, incarnationID)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secrets WHERE sandbox_id = ? AND ref = ?`, sandboxID, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)); err != nil {
		return 0, fmt.Errorf("delete cluster secrets: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID); err != nil {
		return 0, fmt.Errorf("delete cluster secret put outbox: %w", err)
	}
	if err := upsertSecretDeleteOutboxTx(ctx, tx, sandboxID, incarnationID, recipients, nil, generation, false, copiedAt); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit delete cluster secrets originator: %w", err)
	}
	return generation, nil
}

// nextClusterSecretDeleteGenerationTx returns a monotonic delete generation that
// survives reseal (which clears the tomb but leaves a higher seal_generation).
func nextClusterSecretDeleteGenerationTx(ctx context.Context, tx *sql.Tx, sandboxID, incarnationID string) (int64, error) {
	var hwm int64
	var prev sql.NullInt64
	if err := tx.QueryRowContext(ctx, `
		SELECT generation FROM cluster_secret_tombs
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read cluster secret tomb generation: %w", err)
	}
	if prev.Valid && prev.Int64 > hwm {
		hwm = prev.Int64
	}
	var maxSeal sql.NullInt64
	if err := tx.QueryRowContext(ctx, `
		SELECT seal_generation FROM cluster_secrets
		WHERE sandbox_id = ? AND ref = ?
	`, sandboxID, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)).Scan(&maxSeal); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read max seal generation: %w", err)
	}
	if maxSeal.Valid && maxSeal.Int64 > hwm {
		hwm = maxSeal.Int64
	}
	if hwm == math.MaxInt64 {
		return 0, ErrClusterSecretGenerationExhausted
	}
	return hwm + 1, nil
}

// GetSecretDeleteOutbox returns one outbox row when present.
// GetSecretDeleteOutboxForIncarnation returns the pending cleanup obligation
// for one exact lifecycle.
func (s *Store) GetSecretDeleteOutboxForIncarnation(ctx context.Context, sandboxID, incarnationID string) (*SecretDeleteOutboxRecord, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return nil, nil
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT sandbox_id, incarnation_id, recipients_json, recipient_provenance_json, generation, awaiting_promotion, attempts, created_at, updated_at
		FROM cluster_secret_delete_outbox
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID)
	var rec SecretDeleteOutboxRecord
	var recipientsJSON, provenanceJSON string
	if err := row.Scan(&rec.SandboxID, &rec.IncarnationID, &recipientsJSON, &provenanceJSON, &rec.Generation, &rec.AwaitingPromotion, &rec.Attempts, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if recipientsJSON != "" {
		if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
			return nil, fmt.Errorf("decode secret delete outbox recipients: %w", err)
		}
	}
	provenance, err := decodeSecretDeleteProvenance(provenanceJSON)
	if err != nil {
		return nil, err
	}
	rec.RecipientCopiedAt = provenance
	return &rec, nil
}

// UpdateSecretDeleteOutboxRecipients replaces the pending recipient list (ACK shrink).
// Empty recipients deletes the outbox row. generation fences the update so a
// concurrent reseal/delete cannot shrink a newer outbox job.
func (s *Store) UpdateSecretDeleteOutboxRecipients(ctx context.Context, sandboxID, incarnationID string, recipients []string, generation int64) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return nil
	}
	if incarnationID == "" {
		return errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("secret delete outbox generation must be positive")
	}
	if len(recipients) == 0 {
		_, err := s.db.ExecContext(ctx, `
			DELETE FROM cluster_secret_delete_outbox WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ?
		`, sandboxID, incarnationID, generation)
		if err != nil {
			return fmt.Errorf("delete secret delete outbox: %w", err)
		}
		return nil
	}
	raw, err := json.Marshal(recipients)
	if err != nil {
		return fmt.Errorf("marshal delete outbox recipients: %w", err)
	}
	now := time.Now().UTC()
	// Shrinking the recipient list must shrink its provenance with it, in the
	// same statement. A discharged or ACKed recipient whose timestamp is left
	// behind hands its stale value to the NEXT obligation for that node: a
	// later generation's copy would then inherit an earlier disk's date and
	// be dischargeable by an attestation that never covered it.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin update secret delete outbox recipients: %w", err)
	}
	defer tx.Rollback()
	var provenanceRaw string
	err = tx.QueryRowContext(ctx, `
		SELECT recipient_provenance_json FROM cluster_secret_delete_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ?
	`, sandboxID, incarnationID, generation).Scan(&provenanceRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read secret delete outbox provenance: %w", err)
	}
	provenance, err := retainSecretDeleteProvenance(provenanceRaw, recipients)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE cluster_secret_delete_outbox
		SET recipients_json = ?, recipient_provenance_json = ?, updated_at = ?
		WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ?
	`, string(raw), provenance, now, sandboxID, incarnationID, generation); err != nil {
		return fmt.Errorf("update secret delete outbox recipients: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit update secret delete outbox recipients: %w", err)
	}
	return nil
}

// retainSecretDeleteProvenance keeps only the recipients still owed something.
func retainSecretDeleteProvenance(existingRaw string, recipients []string) (string, error) {
	existing, err := decodeSecretDeleteProvenance(existingRaw)
	if err != nil {
		return "", err
	}
	kept := make(map[string]time.Time, len(recipients))
	for _, id := range recipients {
		id = strings.TrimSpace(id)
		if at, ok := existing[id]; ok && !at.IsZero() {
			kept[id] = at
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return "", fmt.Errorf("marshal secret delete outbox provenance: %w", err)
	}
	return string(out), nil
}

// ApplyPeerSecretDelete tombs + deletes local sealed rows for a peer DELETE.
// generation gates stale deletes after reseal: if any local row has
// seal_generation > generation, ACK without deleting (resealed newer data).
func (s *Store) ApplyPeerSecretDelete(ctx context.Context, sandboxID, incarnationID string, generation int64) error {
	return s.applySecretDelete(ctx, sandboxID, incarnationID, generation, false)
}

// RetireClusterSecretGeneration removes only the generation observed by an
// authoritative GC scan. It creates no peer-delete obligation: supersession
// of this replica is not authority to delete the promoted recovery copies.
func (s *Store) RetireClusterSecretGeneration(ctx context.Context, sandboxID, incarnationID string, generation int64) error {
	return s.applySecretDelete(ctx, sandboxID, incarnationID, generation, true)
}

func (s *Store) applySecretDelete(ctx context.Context, sandboxID, incarnationID string, generation int64, onlyIfCurrent bool) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return nil
	}
	if incarnationID == "" {
		return errors.New("peer secret delete incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("peer secret delete generation must be positive")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin peer secret delete: %w", err)
	}
	defer tx.Rollback()
	currentRef := secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)
	var maxSeal sql.NullInt64
	scanErr := tx.QueryRowContext(ctx, `
		SELECT seal_generation FROM cluster_secrets
		WHERE sandbox_id = ? AND ref = ?
		LIMIT 1
	`, sandboxID, currentRef).Scan(&maxSeal)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return fmt.Errorf("read current cluster secret before peer delete: %w", scanErr)
	}
	if onlyIfCurrent && (!maxSeal.Valid || maxSeal.Int64 != generation) {
		return tx.Commit()
	}
	var prev sql.NullInt64
	var prevIncarnationID string
	prevErr := tx.QueryRowContext(ctx, `
		SELECT incarnation_id, generation FROM cluster_secret_tombs
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&prevIncarnationID, &prev)
	if prevErr != nil && !errors.Is(prevErr, sql.ErrNoRows) {
		return fmt.Errorf("read cluster secret tomb before peer delete: %w", prevErr)
	}
	highWater := int64(0)
	if maxSeal.Valid && maxSeal.Int64 > highWater {
		highWater = maxSeal.Int64
	}
	if prev.Valid && prev.Int64 > highWater {
		highWater = prev.Int64
	}
	if highWater < math.MaxInt64 && generation > highWater+1 {
		return fmt.Errorf("%w: got %d, local high-water mark %d", ErrClusterSecretDeleteGenerationTooNew, generation, highWater)
	}
	if maxSeal.Valid && maxSeal.Int64 > generation {
		// Strictly newer reseal after originator delete — stale DELETE must not
		// wipe new bytes. Equal generation is the row being deleted.
		return tx.Commit()
	}
	now := time.Now().UTC()
	tombGen := generation
	if prev.Valid && prevIncarnationID == incarnationID && prev.Int64 > tombGen {
		tombGen = prev.Int64
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cluster_secret_tombs (sandbox_id, incarnation_id, deleted_at, generation) VALUES (?, ?, ?, ?)
		ON CONFLICT(sandbox_id, incarnation_id) DO UPDATE SET
			deleted_at = excluded.deleted_at,
			generation = excluded.generation
	`, sandboxID, incarnationID, now, tombGen); err != nil {
		return fmt.Errorf("peer tombstone cluster secret: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secrets WHERE sandbox_id = ? AND ref = ?`, sandboxID, currentRef); err != nil {
		return fmt.Errorf("peer delete cluster secrets: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation <= ?`, sandboxID, incarnationID, generation); err != nil {
		return fmt.Errorf("retire secret put outbox: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit peer secret delete: %w", err)
	}
	return nil
}

// NextClusterSecretSealGenerationForIncarnation allocates within one sandbox
// lifecycle. Generations are authenticated together with incarnation_id, so a
// stale row or tomb from a reused sandbox ID must not force or block the new
// lifecycle's sequence.
func (s *Store) NextClusterSecretSealGenerationForIncarnation(ctx context.Context, sandboxID, incarnationID string) (int64, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return 0, errors.New("next cluster secret generation: sandbox id and incarnation id are required")
	}
	var tombGeneration sql.NullInt64
	err := s.rdb.QueryRowContext(ctx, `
		SELECT generation FROM cluster_secret_tombs
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&tombGeneration)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read cluster secret lifecycle tomb generation: %w", err)
	}
	var sealGeneration sql.NullInt64
	err = s.rdb.QueryRowContext(ctx, `
		SELECT seal_generation FROM cluster_secrets
		WHERE sandbox_id = ? AND ref = ?
	`, sandboxID, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)).Scan(&sealGeneration)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read cluster secret lifecycle seal generation: %w", err)
	}
	hwm := int64(0)
	if tombGeneration.Valid && tombGeneration.Int64 > hwm {
		hwm = tombGeneration.Int64
	}
	if sealGeneration.Valid && sealGeneration.Int64 > hwm {
		hwm = sealGeneration.Int64
	}
	if hwm == math.MaxInt64 {
		return 0, ErrClusterSecretGenerationExhausted
	}
	return hwm + 1, nil
}

// ClusterSecretSealGeneration returns the highest locally stored generation
// for the exact sandbox lifecycle without loading the encrypted payload.
func (s *Store) ClusterSecretSealGeneration(ctx context.Context, sandboxID, incarnationID string) (int64, bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return 0, false, nil
	}
	var generation int64
	err := s.rdb.QueryRowContext(ctx, `
		SELECT seal_generation FROM cluster_secrets WHERE sandbox_id = ? AND ref = ?
	`, sandboxID, secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion)).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("get cluster secret generation: %w", err)
	}
	return generation, true, nil
}

// ClusterSecretSealSummary is what failover readiness needs from a sealed
// row: which generation this node holds and who the recipients are. The
// encrypted payload is never loaded for it.
type ClusterSecretSealSummary struct {
	SealGeneration int64
	Recipients     []string
}

// clusterSecretSummaryChunk bounds one IN (...) list well under SQLite's
// bound-parameter limit.
const clusterSecretSummaryChunk = 500

// ClusterSecretSealSummaries reads the summaries for many sealed refs in a
// handful of round trips instead of one per row. A ref this node does not
// hold is simply absent from the result. This is the List page's only
// store work for failover_ready: one query per 500 rows on the single
// SQLite connection rather than one per row competing with creates.
func (s *Store) ClusterSecretSealSummaries(ctx context.Context, refs []string) (map[string]ClusterSecretSealSummary, error) {
	out := make(map[string]ClusterSecretSealSummary, len(refs))
	seen := make(map[string]struct{}, len(refs))
	pending := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		pending = append(pending, ref)
	}
	for len(pending) > 0 {
		chunk := pending
		if len(chunk) > clusterSecretSummaryChunk {
			chunk = pending[:clusterSecretSummaryChunk]
		}
		pending = pending[len(chunk):]
		args := make([]any, len(chunk))
		marks := make([]string, len(chunk))
		for i, ref := range chunk {
			args[i] = ref
			marks[i] = "?"
		}
		rows, err := s.rdb.QueryContext(ctx, `
			SELECT ref, seal_generation, recipients_json
			FROM cluster_secrets
			WHERE ref IN (`+strings.Join(marks, ",")+`)
		`, args...)
		if err != nil {
			return nil, fmt.Errorf("read cluster secret seal summaries: %w", err)
		}
		for rows.Next() {
			var (
				ref            string
				summary        ClusterSecretSealSummary
				recipientsJSON string
			)
			if err := rows.Scan(&ref, &summary.SealGeneration, &recipientsJSON); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan cluster secret seal summary: %w", err)
			}
			if recipientsJSON != "" {
				if err := json.Unmarshal([]byte(recipientsJSON), &summary.Recipients); err != nil {
					rows.Close()
					return nil, fmt.Errorf("unmarshal cluster secret recipients for %s: %w", ref, err)
				}
			}
			out[ref] = summary
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate cluster secret seal summaries: %w", err)
		}
		rows.Close()
	}
	return out, nil
}

// ListSecretDeleteOutboxBatch returns at most limit pending jobs in fair retry
// order. Requiring an explicit positive bound prevents diagnostics or future
// callers from accidentally loading a 100k-sandbox backlog into memory.
func (s *Store) ListSecretDeleteOutboxBatch(ctx context.Context, limit int) ([]SecretDeleteOutboxRecord, error) {
	return s.listSecretDeleteOutbox(ctx, "", nil, limit)
}

// ListSecretDeleteOutboxDue is ListSecretDeleteOutboxBatch restricted to rows
// whose retry backoff has elapsed at now (see SecretOutboxRetryDelay).
func (s *Store) ListSecretDeleteOutboxDue(ctx context.Context, now time.Time, limit int) ([]SecretDeleteOutboxRecord, error) {
	where, args := secretOutboxDueClause(now)
	return s.listSecretDeleteOutbox(ctx, "WHERE "+where, args, limit)
}

// SecretDeleteOwedByRecipient counts, per peer node, the outbox rows that
// still owe that peer a delete. It is the owner's current snapshot for the
// UC-160 storage-obligation report: the leader REPLACES the previous report
// with it, so this must describe the whole outbox, not a delta.
//
// Recipients are counted in Go rather than with SQLite's json_each so the
// store takes no dependency on the JSON1 build of the driver. The outbox only
// holds pending deletes, so it stays small.
func (s *Store) SecretDeleteOwedByRecipient(ctx context.Context) (map[string]int, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT recipients_json FROM cluster_secret_delete_outbox`)
	if err != nil {
		return nil, fmt.Errorf("count secret delete obligations: %w", err)
	}
	defer rows.Close()
	owed := make(map[string]int)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("count secret delete obligations: %w", err)
		}
		var recipients []string
		if err := json.Unmarshal([]byte(raw), &recipients); err != nil {
			return nil, fmt.Errorf("count secret delete obligations: decode recipients: %w", err)
		}
		seen := make(map[string]struct{}, len(recipients))
		for _, r := range recipients {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if _, dup := seen[r]; dup {
				continue
			}
			seen[r] = struct{}{}
			owed[r]++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count secret delete obligations: %w", err)
	}
	return owed, nil
}

func (s *Store) listSecretDeleteOutbox(ctx context.Context, where string, args []any, limit int) ([]SecretDeleteOutboxRecord, error) {
	if limit <= 0 {
		return nil, errors.New("secret delete outbox batch limit must be positive")
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, incarnation_id, recipients_json, recipient_provenance_json, generation, awaiting_promotion, attempts, created_at, updated_at
		FROM cluster_secret_delete_outbox
		`+where+`
		ORDER BY updated_at ASC, created_at ASC, sandbox_id ASC
		LIMIT ?
	`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("list secret delete outbox: %w", err)
	}
	defer rows.Close()
	var out []SecretDeleteOutboxRecord
	for rows.Next() {
		var rec SecretDeleteOutboxRecord
		var recipientsJSON, provenanceJSON string
		if err := rows.Scan(&rec.SandboxID, &rec.IncarnationID, &recipientsJSON, &provenanceJSON, &rec.Generation, &rec.AwaitingPromotion, &rec.Attempts, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		if recipientsJSON != "" {
			if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
				return nil, fmt.Errorf("decode secret delete outbox recipients for %q: %w", rec.SandboxID, err)
			}
		}
		provenance, err := decodeSecretDeleteProvenance(provenanceJSON)
		if err != nil {
			return nil, fmt.Errorf("secret delete outbox %q: %w", rec.SandboxID, err)
		}
		rec.RecipientCopiedAt = provenance
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Retry schedule for durable peer obligations (both outboxes). Attempt n is
// due min(SecretOutboxBackoffBase·2^(n-1), SecretOutboxBackoffCap) after the
// last attempt (updated_at); a row never attempted is due at once. Before
// this, attempts was counted and never read: a permanently unreachable
// recipient was retried every tick forever. The schedule lives in the query,
// not in a Go-side skip, because a backlog of backed-off rows — every
// obligation to a decommissioned node — would otherwise occupy the whole
// oldest-first batch and starve fresh work until its backoff expired.
const (
	SecretOutboxBackoffBase = 30 * time.Second
	SecretOutboxBackoffCap  = 15 * time.Minute
)

// SecretOutboxRetryDelay is how long a row with the given attempt count waits
// after its last attempt before it is due again.
func SecretOutboxRetryDelay(attempts int) time.Duration {
	if attempts <= 0 {
		return 0
	}
	d := SecretOutboxBackoffBase
	for i := 1; i < attempts && d < SecretOutboxBackoffCap; i++ {
		d *= 2
	}
	return min(d, SecretOutboxBackoffCap)
}

// secretOutboxDueClause renders the schedule as a WHERE fragment over
// (attempts, updated_at): one bound cutoff per distinct delay, the last one
// covering every attempt count at the cap.
func secretOutboxDueClause(now time.Time) (string, []any) {
	now = now.UTC()
	parts := []string{"attempts <= 0"}
	var args []any
	for n := 1; ; n++ {
		d := SecretOutboxRetryDelay(n)
		if d >= SecretOutboxBackoffCap {
			parts = append(parts, "(attempts >= ? AND updated_at <= ?)")
			args = append(args, n, now.Add(-d))
			break
		}
		parts = append(parts, "(attempts = ? AND updated_at <= ?)")
		args = append(args, n, now.Add(-d))
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}

// BumpSecretDeleteOutboxAttempt records a delivery attempt (or a local failure
// worth backing off): attempts grows and the row moves to the back of the
// fair queue, due again after SecretOutboxRetryDelay.
func (s *Store) BumpSecretDeleteOutboxAttempt(ctx context.Context, sandboxID, incarnationID string, generation int64) error {
	return s.retrySecretDeleteOutbox(ctx, sandboxID, incarnationID, generation, true)
}

// TouchSecretDeleteOutbox moves a row to the back of the fair queue without
// counting an attempt: nothing was tried because the world was not ready (the
// placement could not be read, or a staged reseal is not yet promoted). The
// row stays due on the next tick.
func (s *Store) TouchSecretDeleteOutbox(ctx context.Context, sandboxID, incarnationID string, generation int64) error {
	return s.retrySecretDeleteOutbox(ctx, sandboxID, incarnationID, generation, false)
}

func (s *Store) retrySecretDeleteOutbox(ctx context.Context, sandboxID, incarnationID string, generation int64, countAttempt bool) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return nil
	}
	if incarnationID == "" {
		return errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("secret delete outbox generation must be positive")
	}
	set := "updated_at = ?"
	if countAttempt {
		set = "attempts = attempts + 1, " + set
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE cluster_secret_delete_outbox
		SET `+set+`
		WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ?
	`, time.Now().UTC(), sandboxID, incarnationID, generation)
	return err
}

// DeleteSecretDeleteOutbox drops a completed delete fan-out job.
func (s *Store) DeleteSecretDeleteOutbox(ctx context.Context, sandboxID, incarnationID string, generation int64) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return nil
	}
	if incarnationID == "" {
		return errors.New("secret delete outbox incarnation_id is required")
	}
	if generation <= 0 {
		return errors.New("secret delete outbox generation must be positive")
	}
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM cluster_secret_delete_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND generation = ?
	`, sandboxID, incarnationID, generation)
	return err
}

// SecretPutOutboxRecord is one durable create-path peer fan-out job.
type SecretPutOutboxRecord struct {
	SandboxID      string
	IncarnationID  string
	SealGeneration int64
	Recipients     []string
	Attempts       int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// UpsertSecretPutOutbox persists remaining peer PUT targets when the in-memory
// create fan-out queue is saturated. Blob bytes are reloaded from
// cluster_secrets at reconcile time by sandbox_id + seal_generation.
//
// Identity is (sandbox_id, incarnation_id, seal_generation). A lower
// seal_generation never overwrites a newer job; same gen+incarnation merges
// recipients. Other incarnations are independent cleanup obligations.
func (s *Store) UpsertSecretPutOutbox(ctx context.Context, sandboxID, incarnationID string, sealGeneration int64, recipients []string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return errors.New("secret put outbox sandbox_id is required")
	}
	if incarnationID == "" {
		return errors.New("secret put outbox incarnation_id is required")
	}
	if sealGeneration <= 0 {
		return errors.New("secret put outbox seal generation must be positive")
	}
	recipients = secrets.NormalizeRecipients(recipients)
	if len(recipients) == 0 {
		return s.DeleteSecretPutOutbox(ctx, sandboxID, incarnationID, sealGeneration)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upsert secret put outbox: %w", err)
	}
	defer tx.Rollback()

	var existingGen sql.NullInt64
	var existingRecipientsJSON string
	scanErr := tx.QueryRowContext(ctx, `
		SELECT seal_generation, recipients_json
		FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ?
		ORDER BY seal_generation DESC, updated_at DESC
		LIMIT 1
	`, sandboxID, incarnationID).Scan(&existingGen, &existingRecipientsJSON)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return fmt.Errorf("read secret put outbox: %w", scanErr)
	}
	if existingGen.Valid && existingGen.Int64 > sealGeneration {
		// Newer job already pending — do not clobber with a stale fan-out.
		return nil
	}
	if existingGen.Valid && existingGen.Int64 == sealGeneration {
		var prior []string
		if existingRecipientsJSON != "" {
			if err := json.Unmarshal([]byte(existingRecipientsJSON), &prior); err != nil {
				return fmt.Errorf("decode secret put outbox recipients for merge: %w", err)
			}
		}
		recipients = secrets.NormalizeRecipients(append(prior, recipients...))
	}

	// Keep one active fan-out generation per exact lifecycle.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation != ?
	`, sandboxID, incarnationID, sealGeneration); err != nil {
		return fmt.Errorf("clear stale secret put outbox: %w", err)
	}

	raw, err := json.Marshal(recipients)
	if err != nil {
		return fmt.Errorf("marshal put outbox recipients: %w", err)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cluster_secret_put_outbox (
			sandbox_id, incarnation_id, seal_generation, recipients_json, attempts, created_at, updated_at
		) VALUES (?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(sandbox_id, incarnation_id, seal_generation) DO UPDATE SET
			recipients_json = excluded.recipients_json,
			attempts = 0,
			updated_at = excluded.updated_at
	`, sandboxID, incarnationID, sealGeneration, string(raw), now, now); err != nil {
		return fmt.Errorf("upsert secret put outbox: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit upsert secret put outbox: %w", err)
	}
	return nil
}

// GetSecretPutOutboxForIncarnation returns the active fan-out obligation for
// one exact lifecycle.
func (s *Store) GetSecretPutOutboxForIncarnation(ctx context.Context, sandboxID, incarnationID string) (*SecretPutOutboxRecord, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return nil, nil
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT sandbox_id, incarnation_id, seal_generation, recipients_json, attempts, created_at, updated_at
		FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ?
		ORDER BY seal_generation DESC, updated_at DESC
		LIMIT 1
	`, sandboxID, incarnationID)
	var rec SecretPutOutboxRecord
	var recipientsJSON string
	if err := row.Scan(&rec.SandboxID, &rec.IncarnationID, &rec.SealGeneration, &recipientsJSON, &rec.Attempts, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if recipientsJSON != "" {
		if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
			return nil, fmt.Errorf("decode secret put outbox recipients: %w", err)
		}
	}
	return &rec, nil
}

// ListSecretPutOutboxBatch returns at most limit pending put fan-out jobs.
func (s *Store) ListSecretPutOutboxBatch(ctx context.Context, limit int) ([]SecretPutOutboxRecord, error) {
	return s.listSecretPutOutbox(ctx, "", nil, limit)
}

// ListSecretPutOutboxDue is ListSecretPutOutboxBatch restricted to rows whose
// retry backoff has elapsed at now (see SecretOutboxRetryDelay).
func (s *Store) ListSecretPutOutboxDue(ctx context.Context, now time.Time, limit int) ([]SecretPutOutboxRecord, error) {
	where, args := secretOutboxDueClause(now)
	return s.listSecretPutOutbox(ctx, "WHERE "+where, args, limit)
}

func (s *Store) listSecretPutOutbox(ctx context.Context, where string, args []any, limit int) ([]SecretPutOutboxRecord, error) {
	if limit <= 0 {
		return nil, errors.New("secret put outbox batch limit must be positive")
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT sandbox_id, incarnation_id, seal_generation, recipients_json, attempts, created_at, updated_at
		FROM cluster_secret_put_outbox
		`+where+`
		ORDER BY updated_at ASC, created_at ASC, sandbox_id ASC, seal_generation ASC
		LIMIT ?
	`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("list secret put outbox: %w", err)
	}
	defer rows.Close()
	var out []SecretPutOutboxRecord
	for rows.Next() {
		var rec SecretPutOutboxRecord
		var recipientsJSON string
		if err := rows.Scan(&rec.SandboxID, &rec.IncarnationID, &rec.SealGeneration, &recipientsJSON, &rec.Attempts, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		if recipientsJSON != "" {
			if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
				return nil, fmt.Errorf("decode secret put outbox recipients for %q: %w", rec.SandboxID, err)
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateSecretPutOutboxRecipients shrinks the pending recipient list after a
// partial ACK. Empty recipients deletes the row (identity-fenced).
func (s *Store) UpdateSecretPutOutboxRecipients(ctx context.Context, sandboxID, incarnationID string, recipients []string, sealGeneration int64) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return errors.New("secret put outbox sandbox_id is required")
	}
	if incarnationID == "" {
		return errors.New("secret put outbox incarnation_id is required")
	}
	if sealGeneration <= 0 {
		return errors.New("secret put outbox seal generation must be positive")
	}
	if len(recipients) == 0 {
		return s.DeleteSecretPutOutbox(ctx, sandboxID, incarnationID, sealGeneration)
	}
	raw, err := json.Marshal(recipients)
	if err != nil {
		return fmt.Errorf("marshal put outbox recipients: %w", err)
	}
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, `
		UPDATE cluster_secret_put_outbox
		SET recipients_json = ?, updated_at = ?
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation = ?
	`, string(raw), now, sandboxID, incarnationID, sealGeneration)
	if err != nil {
		return fmt.Errorf("update secret put outbox recipients: %w", err)
	}
	matched, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count updated secret put outbox recipients: %w", err)
	}
	if matched == 0 {
		return ErrNotFound
	}
	return nil
}

// BumpSecretPutOutboxAttempt records a delivery attempt (or a local failure
// worth backing off); see BumpSecretDeleteOutboxAttempt.
func (s *Store) BumpSecretPutOutboxAttempt(ctx context.Context, sandboxID, incarnationID string, sealGeneration int64) error {
	return s.retrySecretPutOutbox(ctx, sandboxID, incarnationID, sealGeneration, true)
}

// TouchSecretPutOutbox moves a row to the back of the fair queue without
// counting an attempt; see TouchSecretDeleteOutbox.
func (s *Store) TouchSecretPutOutbox(ctx context.Context, sandboxID, incarnationID string, sealGeneration int64) error {
	return s.retrySecretPutOutbox(ctx, sandboxID, incarnationID, sealGeneration, false)
}

func (s *Store) retrySecretPutOutbox(ctx context.Context, sandboxID, incarnationID string, sealGeneration int64, countAttempt bool) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return errors.New("secret put outbox sandbox_id is required")
	}
	if incarnationID == "" {
		return errors.New("secret put outbox incarnation_id is required")
	}
	if sealGeneration <= 0 {
		return errors.New("secret put outbox seal generation must be positive")
	}
	set := "updated_at = ?"
	if countAttempt {
		set = "attempts = attempts + 1, " + set
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE cluster_secret_put_outbox
		SET `+set+`
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation = ?
	`, time.Now().UTC(), sandboxID, incarnationID, sealGeneration)
	return err
}

// DeleteSecretPutOutbox drops a completed put fan-out job only when the
// (sandbox_id, incarnation_id, seal_generation) identity still matches — so a
// late ACK of an older fan-out cannot clear a newer reseal's outbox.
func (s *Store) DeleteSecretPutOutbox(ctx context.Context, sandboxID, incarnationID string, sealGeneration int64) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return errors.New("secret put outbox sandbox_id is required")
	}
	if incarnationID == "" {
		return errors.New("secret put outbox incarnation_id is required")
	}
	if sealGeneration <= 0 {
		return errors.New("secret put outbox seal generation must be positive")
	}
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM cluster_secret_put_outbox
		WHERE sandbox_id = ? AND incarnation_id = ? AND seal_generation = ?
	`, sandboxID, incarnationID, sealGeneration)
	return err
}

// SecretLifecycleStats is the bounded-cardinality operator view of durable
// secret cleanup state. OldestOutbox/OldestPutOutbox are zero when their
// corresponding queues have no work pending.
type SecretLifecycleStats struct {
	OutboxPending    int64
	OldestOutbox     time.Time
	PutOutboxPending int64
	OldestPutOutbox  time.Time
	Tombstones       int64
}

func (s *Store) SecretLifecycleStats(ctx context.Context) (SecretLifecycleStats, error) {
	var stats SecretLifecycleStats
	// SQLite aggregate expressions lose the DATETIME column affinity, so MIN
	// is returned as text rather than time.Time by go-sqlite3.
	var oldest sql.NullString
	if err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*), MIN(created_at) FROM cluster_secret_delete_outbox
	`).Scan(&stats.OutboxPending, &oldest); err != nil {
		return stats, fmt.Errorf("secret delete outbox stats: %w", err)
	}
	if oldest.Valid {
		for _, layout := range sqlite3.SQLiteTimestampFormats {
			parsed, parseErr := time.Parse(layout, oldest.String)
			if parseErr == nil {
				stats.OldestOutbox = parsed.UTC()
				break
			}
		}
		if stats.OldestOutbox.IsZero() {
			return stats, fmt.Errorf("secret delete outbox stats: invalid oldest timestamp %q", oldest.String)
		}
	}
	oldest = sql.NullString{}
	if err := s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(*), MIN(created_at) FROM cluster_secret_put_outbox
	`).Scan(&stats.PutOutboxPending, &oldest); err != nil {
		return stats, fmt.Errorf("secret put outbox stats: %w", err)
	}
	if oldest.Valid {
		for _, layout := range sqlite3.SQLiteTimestampFormats {
			parsed, parseErr := time.Parse(layout, oldest.String)
			if parseErr == nil {
				stats.OldestPutOutbox = parsed.UTC()
				break
			}
		}
		if stats.OldestPutOutbox.IsZero() {
			return stats, fmt.Errorf("secret put outbox stats: invalid oldest timestamp %q", oldest.String)
		}
	}
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_secret_tombs`).Scan(&stats.Tombstones); err != nil {
		return stats, fmt.Errorf("secret tomb stats: %w", err)
	}
	return stats, nil
}

// PruneClusterSecretTombs removes a bounded batch of expired delete fences.
// A tomb is eligible only after the durable peer-delete outbox is fully ACKed
// and no local sandbox or sealed row can still use the ID. The retention window
// is deliberately much longer than every fan-out request deadline, preventing
// an indefinitely delayed stale PUT from resurrecting deleted credentials
// while keeping cardinality bounded for UUID sandbox IDs. Peer PUT ingress
// additionally requires a matching live Raft placement, which remains the
// anti-resurrection fence after an eligible tomb is pruned.
func (s *Store) PruneClusterSecretTombs(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if cutoff.IsZero() || limit <= 0 {
		return 0, nil
	}
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM cluster_secret_tombs
		WHERE rowid IN (
			SELECT tomb.rowid
			FROM cluster_secret_tombs AS tomb
			WHERE tomb.deleted_at < ?
			  AND NOT EXISTS (
				SELECT 1 FROM cluster_secret_delete_outbox AS outbox
				WHERE outbox.sandbox_id = tomb.sandbox_id
				  AND outbox.incarnation_id = tomb.incarnation_id
			  )
			  AND NOT EXISTS (
				SELECT 1 FROM cluster_secrets AS secret
				WHERE secret.sandbox_id = tomb.sandbox_id
				  AND secret.ref = 'cluster-secret://sandbox/' || tomb.sandbox_id || '/i/' || tomb.incarnation_id || '/v1'
			  )
			  AND NOT EXISTS (
				SELECT 1
				FROM sandboxes AS sandbox
				WHERE sandbox.id = tomb.sandbox_id
				  AND sandbox.audit_incarnation_id = tomb.incarnation_id
			  )
			ORDER BY tomb.deleted_at ASC, tomb.sandbox_id ASC, tomb.incarnation_id ASC
			LIMIT ?
		)
	`, cutoff.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("prune cluster secret tombs: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned cluster secret tombs: %w", err)
	}
	return n, nil
}

// ClusterSecretTombGenerationForIncarnation returns the deletion fence for an
// exact lifecycle. A tomb from an older use of the same sandbox ID is not a
// fence for the replacement incarnation.
func (s *Store) ClusterSecretTombGenerationForIncarnation(ctx context.Context, sandboxID, incarnationID string) (int64, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return 0, nil
	}
	var gen int64
	err := s.rdb.QueryRowContext(ctx, `
		SELECT generation FROM cluster_secret_tombs
		WHERE sandbox_id = ? AND incarnation_id = ?
	`, sandboxID, incarnationID).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("get cluster secret lifecycle tomb generation: %w", err)
	}
	return gen, nil
}

// sameSealedSecret reports whether two sealed rows of one generation hold
// the same secret. After a key-store rewrap only the envelope's WrappedKey
// differs between holders (plans/customer-key-custody.md §11, eng D3), and
// that is the same secret.
func sameSealedSecret(a, b []byte) bool {
	return bytes.Equal(nullableBlob(a), nullableBlob(b)) || secrets.SameEnvelopeContent(a, b)
}

// RewrapClusterSecret replaces a row's sealed bytes with a rewrap of them,
// only if the row still has the generation and the bytes the caller read
// (compare-and-swap): a reseal, a delete or a newer peer copy that landed in
// between wins, and the caller skips the row. A rewrap must keep the
// content; anything else is refused.
func (s *Store) RewrapClusterSecret(ctx context.Context, ref string, generation int64, old, rewrapped []byte) (bool, error) {
	if !secrets.SameEnvelopeContent(old, rewrapped) {
		return false, fmt.Errorf("%w: rewrap of %q changes more than the wrapped key", ErrClusterSecretPayloadConflict, ref)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE cluster_secrets SET sealed_payload = ?, updated_at = ?
		WHERE ref = ? AND seal_generation = ? AND sealed_payload = ?
	`, rewrapped, time.Now().UTC(), ref, generation, old)
	if err != nil {
		return false, fmt.Errorf("rewrap cluster secret %q: %w", ref, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rewrap cluster secret %q: %w", ref, err)
	}
	return n == 1, nil
}

// ListClusterSecretsBatch returns the next ref-ordered page after afterRef.
// Boot reconciliation must remain memory-bounded at the 100k-sandbox target,
// so there is deliberately no all-rows convenience API.
func (s *Store) ListClusterSecretsBatch(ctx context.Context, afterRef string, limit int) ([]ClusterSecretRecord, error) {
	if limit <= 0 {
		return nil, errors.New("cluster secret batch limit must be positive")
	}
	afterRef = strings.TrimSpace(afterRef)
	query := `
		SELECT ref, sandbox_id, version, recipients_json, sealed_payload, seal_generation, created_at, updated_at
		FROM cluster_secrets
		ORDER BY ref
		LIMIT ?
	`
	args := []any{limit}
	if afterRef != "" {
		query = `
			SELECT ref, sandbox_id, version, recipients_json, sealed_payload, seal_generation, created_at, updated_at
			FROM cluster_secrets
			WHERE ref > ?
			ORDER BY ref
			LIMIT ?
		`
		args = []any{afterRef, limit}
	}
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list cluster secret batch: %w", err)
	}
	defer rows.Close()
	var out []ClusterSecretRecord
	for rows.Next() {
		var rec ClusterSecretRecord
		var recipientsJSON string
		if err := rows.Scan(&rec.Ref, &rec.SandboxID, &rec.Version, &recipientsJSON, &rec.SealedPayload, &rec.SealGeneration, &rec.CreatedAt, &rec.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan cluster secret batch: %w", err)
		}
		if recipientsJSON != "" {
			if err := json.Unmarshal([]byte(recipientsJSON), &rec.Recipients); err != nil {
				return nil, fmt.Errorf("unmarshal cluster secret recipients: %w", err)
			}
		}
		rec.SealedPayload = nullableBlob(rec.SealedPayload)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list cluster secret batch: %w", err)
	}
	return out, nil
}

// PutMounts stores an encrypted mount blob for a sandbox. The blob is opaque
// to the store layer; encryption / decryption happens in the service layer.
func (s *Store) PutMounts(ctx context.Context, sandboxID string, sealed []byte) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sandbox_mounts (sandbox_id, sealed_blob, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT(sandbox_id) DO UPDATE SET
			sealed_blob = excluded.sealed_blob,
			created_at = excluded.created_at
	`, sandboxID, sealed, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("upsert sandbox mounts: %w", err)
	}
	return nil
}

// PutEnv stores an encrypted env blob for a sandbox (opaque to the store).
func (s *Store) PutEnv(ctx context.Context, sandboxID string, sealed []byte) error {
	return putEnvExec(ctx, s.db, sandboxID, sealed)
}

func putEnvExec(ctx context.Context, exec dbExecer, sandboxID string, sealed []byte) error {
	_, err := exec.ExecContext(ctx, `
		INSERT INTO sandbox_env (sandbox_id, sealed_blob, created_at)
		VALUES (?, ?, ?)
		ON CONFLICT(sandbox_id) DO UPDATE SET
			sealed_blob = excluded.sealed_blob,
			created_at = excluded.created_at
	`, sandboxID, sealed, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("upsert sandbox env: %w", err)
	}
	return nil
}

// GetEnv returns the encrypted env blob, or ErrNotFound if no row exists.
func (s *Store) GetEnv(ctx context.Context, sandboxID string) ([]byte, error) {
	row := s.rdb.QueryRowContext(ctx, `SELECT sealed_blob FROM sandbox_env WHERE sandbox_id = ?`, sandboxID)
	var blob []byte
	if err := row.Scan(&blob); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get sandbox env: %w", err)
	}
	return blob, nil
}

// GetEnvWithIdentity reads ciphertext and its local lifecycle in one snapshot.
// A cached Raft incarnation or two separate queries could bind an env read to
// a replacement sandbox while the local row is being destroyed/recreated.
//
// present distinguishes an env row holding an empty seal (the sandbox has no
// environment — the normal case, written at create) from no env row at all
// (the row was lost). Both scan to a zero-length blob, so callers that must
// fail loud on loss cannot use the blob length alone. ErrNotFound still means
// the SANDBOX row is missing, not the env row.
func (s *Store) GetEnvWithIdentity(ctx context.Context, sandboxID string) (blob []byte, present bool, incarnationID, ownerRef string, err error) {
	err = s.rdb.QueryRowContext(ctx, `SELECT env.sealed_blob, env.sandbox_id IS NOT NULL, sandbox.audit_incarnation_id, sandbox.owner_ref
		FROM sandboxes AS sandbox LEFT JOIN sandbox_env AS env ON env.sandbox_id = sandbox.id
		WHERE sandbox.id = ?`, sandboxID).Scan(&blob, &present, &incarnationID, &ownerRef)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, "", "", ErrNotFound
	}
	return
}

// DeleteEnv removes sealed env for a sandbox. Cascade on sandboxes covers
// destroy; explicit deletes are for replace paths.
func (s *Store) DeleteEnv(ctx context.Context, sandboxID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sandbox_env WHERE sandbox_id = ?`, sandboxID)
	if err != nil {
		return fmt.Errorf("delete sandbox env: %w", err)
	}
	return nil
}

// GetMounts returns the encrypted mount blob, or ErrNotFound if no row exists.
func (s *Store) GetMounts(ctx context.Context, sandboxID string) ([]byte, error) {
	row := s.rdb.QueryRowContext(ctx, `SELECT sealed_blob FROM sandbox_mounts WHERE sandbox_id = ?`, sandboxID)
	var blob []byte
	if err := row.Scan(&blob); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get sandbox mounts: %w", err)
	}
	return blob, nil
}

// DeleteMounts removes mount config for a sandbox. The cascade on the
// sandboxes table handles this when a sandbox is destroyed; explicit deletes
// are useful for replacing mounts.
func (s *Store) DeleteMounts(ctx context.Context, sandboxID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sandbox_mounts WHERE sandbox_id = ?`, sandboxID)
	if err != nil {
		return fmt.Errorf("delete sandbox mounts: %w", err)
	}
	return nil
}

// FirecrackerTapSlot is one pre-seeded row of the firecracker_tap_pool.
// Mirrors the table shape. SandboxID is empty when the slot is free,
// set to the owning sandbox when allocated; AllocatedAt is the zero
// time when free.
type FirecrackerTapSlot struct {
	TapName     string
	CIDR        string
	HostIP      string
	GuestIP     string
	VsockCID    uint32
	SandboxID   string
	CreatedAt   time.Time
	AllocatedAt time.Time
}

// SeedFirecrackerTapSlot inserts one slot row into the pool. Idempotent:
// the tap_name PRIMARY KEY makes re-seeding with the same name a no-op,
// so the daemon's boot path can call this for every configured slot
// without coordinating across restarts. Two distinct slots with the
// same vsock_cid would trip the unique index — callers must precompute
// non-colliding CIDs (the wrapper in internal/network/tap does this).
func (s *Store) SeedFirecrackerTapSlot(ctx context.Context, slot FirecrackerTapSlot, now time.Time) error {
	if slot.TapName == "" || slot.CIDR == "" || slot.HostIP == "" || slot.GuestIP == "" {
		return errors.New("seed firecracker tap slot: tap_name/cidr/host_ip/guest_ip are required")
	}
	if slot.VsockCID < 3 {
		// CIDs 0/1/2 are reserved by the virtio-vsock spec (hypervisor,
		// host, any). Catch this at the store layer because allocations
		// flow through here and a buggy seed would only fail on the
		// first sandbox create otherwise.
		return fmt.Errorf("seed firecracker tap slot: vsock_cid must be >= 3 (got %d)", slot.VsockCID)
	}
	// ON CONFLICT(tap_name) DO NOTHING is narrower than INSERT OR IGNORE:
	// it only swallows tap_name PK conflicts (the idempotent re-seed
	// case). A duplicate vsock_cid on a different tap_name surfaces as
	// a UNIQUE constraint error, which is the desired loud failure —
	// the seed config is wrong and the operator should fix it before
	// the first sandbox create discovers the clash.
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO firecracker_tap_pool
			(tap_name, cidr, host_ip, guest_ip, vsock_cid, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(tap_name) DO NOTHING
	`, slot.TapName, slot.CIDR, slot.HostIP, slot.GuestIP, slot.VsockCID, now.UTC())
	if err != nil {
		return fmt.Errorf("seed firecracker tap slot: %w", err)
	}
	return nil
}

// AllocateFirecrackerTapSlot claims a free slot for sandboxID and
// returns it. Idempotent: if sandboxID already owns a slot, that slot
// is returned without changes (the partial unique index guarantees at
// most one). If no slot is free, returns ErrNoFreeFirecrackerTapSlot.
//
// The claim is one UPDATE that picks its own target and refuses when the
// sandbox already owns a slot, so concurrent creates never collide and a
// duplicate call gets the same slot. It used to SELECT a candidate and then
// UPDATE it if still free, retrying up to 8 times; with more than 8
// concurrent callers some ran out of tries while slots were free (see
// claimContainerNetnsSlot).
func (s *Store) AllocateFirecrackerTapSlot(ctx context.Context, sandboxID string, now time.Time) (*FirecrackerTapSlot, error) {
	if sandboxID == "" {
		return nil, errors.New("allocate firecracker tap slot: sandbox_id is required")
	}
	var slot FirecrackerTapSlot
	err := s.db.QueryRowContext(ctx, `
		UPDATE firecracker_tap_pool
		SET sandbox_id = ?, allocated_at = ?
		WHERE tap_name = (
			SELECT tap_name FROM firecracker_tap_pool
			WHERE sandbox_id IS NULL
			ORDER BY tap_name ASC
			LIMIT 1
		)
		AND NOT EXISTS (SELECT 1 FROM firecracker_tap_pool WHERE sandbox_id = ?)
		RETURNING tap_name, cidr, host_ip, guest_ip, vsock_cid, created_at
	`, sandboxID, now.UTC(), sandboxID).Scan(&slot.TapName, &slot.CIDR, &slot.HostIP, &slot.GuestIP, &slot.VsockCID, &slot.CreatedAt)
	if err == nil {
		slot.SandboxID = sandboxID
		slot.AllocatedAt = now.UTC()
		return &slot, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("allocate firecracker tap slot: %w", err)
	}
	// Nothing was claimed: the sandbox already owns a slot, or none is free.
	existing, err := s.GetFirecrackerTapSlotBySandbox(ctx, sandboxID)
	if err != nil || existing != nil {
		return existing, err
	}
	return nil, ErrNoFreeFirecrackerTapSlot
}

// ReleaseFirecrackerTapSlot returns a sandbox's slot to the pool by
// clearing sandbox_id + allocated_at. Idempotent: releasing a sandbox
// that owns no slot is a no-op.
func (s *Store) ReleaseFirecrackerTapSlot(ctx context.Context, sandboxID string) error {
	if sandboxID == "" {
		return errors.New("release firecracker tap slot: sandbox_id is required")
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_tap_pool
		SET sandbox_id = NULL, allocated_at = NULL
		WHERE sandbox_id = ?
	`, sandboxID)
	if err != nil {
		return fmt.Errorf("release firecracker tap slot: %w", err)
	}
	return nil
}

// ReleaseFirecrackerTapSlotIfOwned returns one slot to the pool only while
// sandboxID still owns it under tapName, in one UPDATE on the writer, and
// reports whether it freed it. The Nitro parked pool's boot sweep frees
// what it listed this way: a slot that moved to another owner, or an owner
// that holds another TAP by now, is left alone, and the sweep does not
// count a free that changed no row.
func (s *Store) ReleaseFirecrackerTapSlotIfOwned(ctx context.Context, sandboxID, tapName string) (bool, error) {
	if sandboxID == "" || tapName == "" {
		return false, errors.New("release firecracker tap slot if owned: sandbox_id and tap_name are required")
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_tap_pool
		SET sandbox_id = NULL, allocated_at = NULL
		WHERE sandbox_id = ? AND tap_name = ?
	`, sandboxID, tapName)
	if err != nil {
		return false, fmt.Errorf("release firecracker tap slot if owned: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("release firecracker tap slot if owned: %w", err)
	}
	return n > 0, nil
}

// ListFirecrackerTapSlotsByOwnerPrefix reports every slot whose owner starts
// with prefix, owner (SandboxID) included, and changes none. The Nitro
// parked pool keys its slots "nitro-parked:<vm>" and, at boot, decides slot
// by slot which to free: one whose VM still runs, or whose address the
// firewall could not clear, stays. The prefix must hold a ':', which no
// sandbox ID can (models.ValidateSandboxID), so a sandbox's slot can never
// match. A plain read, on the read-only pool, and no claim path: the list
// may be older than a change made after it, so the sweep acts on no entry
// as listed. Before each step it reads the slot again by owner
// (GetFirecrackerTapSlotBySandbox) and skips a slot whose owner or TAP
// changed, and it frees with ReleaseFirecrackerTapSlotIfOwned, one UPDATE
// on the writer that checks both.
func (s *Store) ListFirecrackerTapSlotsByOwnerPrefix(ctx context.Context, prefix string) ([]FirecrackerTapSlot, error) {
	if !strings.Contains(prefix, ":") {
		return nil, fmt.Errorf("list firecracker tap slots by owner prefix: %q could match a sandbox ID; the prefix must hold a ':'", prefix)
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT tap_name, cidr, host_ip, guest_ip, vsock_cid, sandbox_id, created_at
		FROM firecracker_tap_pool
		WHERE substr(sandbox_id, 1, ?) = ?
		ORDER BY tap_name
	`, len(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("list firecracker tap slots by owner prefix: %w", err)
	}
	defer rows.Close()
	var out []FirecrackerTapSlot
	for rows.Next() {
		var slot FirecrackerTapSlot
		if err := rows.Scan(&slot.TapName, &slot.CIDR, &slot.HostIP, &slot.GuestIP, &slot.VsockCID, &slot.SandboxID, &slot.CreatedAt); err != nil {
			return nil, fmt.Errorf("list firecracker tap slots by owner prefix: %w", err)
		}
		out = append(out, slot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list firecracker tap slots by owner prefix: %w", err)
	}
	return out, nil
}

// TransferFirecrackerTapSlot re-keys an allocated TAP slot from one owner id
// to another without changing the TAP name, IPs, or vsock CID. The warm-VMM
// pool uses this when a parked slot id becomes a real sandbox id. Retrying the
// same transfer is idempotent once toID owns the slot; trying to overwrite a
// different target slot fails before the UPDATE hits the partial unique index.
func (s *Store) TransferFirecrackerTapSlot(ctx context.Context, fromID, toID string, now time.Time) (*FirecrackerTapSlot, error) {
	if fromID == "" || toID == "" {
		return nil, errors.New("transfer firecracker tap slot: from_id/to_id are required")
	}
	if fromID == toID {
		return s.GetFirecrackerTapSlotBySandbox(ctx, toID)
	}
	target, err := s.GetFirecrackerTapSlotBySandbox(ctx, toID)
	if err != nil {
		return nil, err
	}
	source, err := s.GetFirecrackerTapSlotBySandbox(ctx, fromID)
	if err != nil {
		return nil, err
	}
	if target != nil {
		if source == nil || target.TapName == source.TapName {
			return target, nil
		}
		return nil, fmt.Errorf("transfer firecracker tap slot: target %q already owns %s", toID, target.TapName)
	}
	if source == nil {
		// The two reads above are not atomic: a concurrent duplicate of
		// this same transfer may have committed between them, leaving a
		// stale target=nil alongside source=nil. Re-read the target so
		// the losing duplicate returns the moved slot (idempotent)
		// instead of a spurious not-found.
		if afterTransferSourceNil != nil {
			afterTransferSourceNil()
		}
		target, err = s.GetFirecrackerTapSlotBySandbox(ctx, toID)
		if err != nil {
			return nil, err
		}
		if target != nil {
			return target, nil
		}
		return nil, ErrNotFound
	}
	// Test-only yield so coverage can move ownership before the UPDATE and
	// exercise the RowsAffected=0 idempotent re-read path.
	if afterTransferTapReads != nil {
		afterTransferTapReads()
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_tap_pool
		SET sandbox_id = ?, allocated_at = ?
		WHERE sandbox_id = ?
	`, toID, now.UTC(), fromID)
	if err != nil {
		return nil, fmt.Errorf("transfer firecracker tap slot: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("transfer firecracker tap slot (affected): %w", err)
	}
	if n == 0 {
		if target, err := s.GetFirecrackerTapSlotBySandbox(ctx, toID); err != nil {
			return nil, err
		} else if target != nil {
			return target, nil
		}
		return nil, ErrNotFound
	}
	source.SandboxID = toID
	source.AllocatedAt = now.UTC()
	return source, nil
}

// GetFirecrackerTapSlotBySandbox returns the slot currently owned by
// sandboxID, or nil if it owns none. Used by both the idempotent
// allocate path and the runtime driver's Inspect/Destroy paths.
func (s *Store) GetFirecrackerTapSlotBySandbox(ctx context.Context, sandboxID string) (*FirecrackerTapSlot, error) {
	if sandboxID == "" {
		return nil, errors.New("get firecracker tap slot: sandbox_id is required")
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT tap_name, cidr, host_ip, guest_ip, vsock_cid, created_at, allocated_at
		FROM firecracker_tap_pool
		WHERE sandbox_id = ?
	`, sandboxID)
	var slot FirecrackerTapSlot
	var allocated sql.NullTime
	if err := row.Scan(&slot.TapName, &slot.CIDR, &slot.HostIP, &slot.GuestIP, &slot.VsockCID, &slot.CreatedAt, &allocated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get firecracker tap slot: %w", err)
	}
	if allocated.Valid {
		slot.AllocatedAt = allocated.Time
	}
	slot.SandboxID = sandboxID
	return &slot, nil
}

// FirecrackerTapPoolStats reports the current pool occupancy. Used by
// /healthz and the admission controller — a near-empty pool blocks new
// Firecracker creates upstream of the failing Allocate call, which is
// a better operator experience than discovering the exhaustion on the
// next user request.
type FirecrackerTapPoolStats struct {
	Total     int
	Allocated int
	Free      int
}

func (s *Store) GetFirecrackerTapPoolStats(ctx context.Context) (FirecrackerTapPoolStats, error) {
	var stats FirecrackerTapPoolStats
	row := s.rdb.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COUNT(CASE WHEN sandbox_id IS NOT NULL THEN 1 END)
		FROM firecracker_tap_pool
	`)
	if err := row.Scan(&stats.Total, &stats.Allocated); err != nil {
		return stats, fmt.Errorf("firecracker tap pool stats: %w", err)
	}
	stats.Free = stats.Total - stats.Allocated
	return stats, nil
}

// ErrNoFreeFirecrackerTapSlot is returned by AllocateFirecrackerTapSlot
// when every slot is claimed. It is a capacity refusal (errors.Is matches
// capacity.ErrCapacityExceeded), so a full pool answers 503 + Retry-After
// like any other admission refusal rather than a catch-all 400.
var ErrNoFreeFirecrackerTapSlot error = capacity.NewSlotPoolExhausted("firecracker tap pool")

// Firecracker warm-VMM pool status constants. Kept as bare strings
// rather than a typed enum because SQLite stores them as TEXT and the
// store-layer queries WHERE status='...' literals — a typed wrapper
// would just force every call site to string()-coerce. The state
// machine is documented inline in the CREATE TABLE statement above.
const (
	FirecrackerVMMSlotStatusSpawning  = "spawning"
	FirecrackerVMMSlotStatusLoaded    = "loaded"
	FirecrackerVMMSlotStatusAllocated = "allocated"
	FirecrackerVMMSlotStatusReleased  = "released"
)

// FirecrackerVMMSlot is one row of firecracker_vmm_pool. Mirrors the
// table shape; nullable DATETIME columns map to zero-valued time.Time
// when absent so the policy wrapper (internal/pool/vmm) doesn't have
// to plumb sql.NullTime through its API.
type FirecrackerVMMSlot struct {
	ID          string
	TemplateID  string
	Status      string
	SandboxID   string
	APISocket   string
	RunDir      string
	VsockCID    uint32
	CreatedAt   time.Time
	LoadedAt    time.Time
	AllocatedAt time.Time
	ReleasedAt  time.Time
	LastError   string
}

// FirecrackerVMMPoolStats is the per-template breakdown by status used
// by /healthz and PR 4-B's refill goroutine to decide how many new
// slots to spawn. Total is the count of all non-deleted rows for the
// template; the sum of the per-status counters equals Total.
type FirecrackerVMMPoolStats struct {
	Total     int
	Spawning  int
	Loaded    int
	Allocated int
	Released  int
}

// ErrNoFreeFirecrackerVMMSlot is returned by AllocateFirecrackerVMMSlot
// when no 'loaded' slot exists for the requested template. PR 4-B's
// caller treats this as the cold-spawn fallback signal, not an error
// state — the pool being momentarily empty is the expected behavior
// under load between spawn-and-load passes.
var ErrNoFreeFirecrackerVMMSlot = errors.New("firecracker vmm pool: no loaded slot")

// InsertFirecrackerVMMSlot reserves a new row in status='spawning'.
// PR 4-B's refill goroutine calls this BEFORE launching firecracker so
// a crash mid-spawn leaves a 'spawning' row the GC sweep can clean up
// rather than a silently-leaked process with no row to find it by.
//
// Validation is strict because a malformed insert is always a bug in
// the caller — the refill goroutine should hand us a freshly-generated
// id and an actual template id, not the zero value.
func (s *Store) InsertFirecrackerVMMSlot(ctx context.Context, slot FirecrackerVMMSlot, now time.Time) error {
	if strings.TrimSpace(slot.ID) == "" {
		return errors.New("insert firecracker vmm slot: id is required")
	}
	if strings.TrimSpace(slot.TemplateID) == "" {
		return errors.New("insert firecracker vmm slot: template_id is required")
	}
	// The pool's external API never inserts a row in any other state —
	// the spawner is the only thing that knows when the snapshot is
	// loaded, and it transitions the row via MarkFirecrackerVMMSlotLoaded.
	// Reject anything else loudly so a future caller can't sneak a
	// pre-loaded row past the spawner.
	if slot.Status != "" && slot.Status != FirecrackerVMMSlotStatusSpawning {
		return fmt.Errorf("insert firecracker vmm slot: status must be %q (got %q)",
			FirecrackerVMMSlotStatusSpawning, slot.Status)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO firecracker_vmm_pool
			(id, template_id, status, created_at)
		VALUES (?, ?, ?, ?)
	`, slot.ID, slot.TemplateID, FirecrackerVMMSlotStatusSpawning, now.UTC())
	if err != nil {
		return fmt.Errorf("insert firecracker vmm slot: %w", err)
	}
	return nil
}

// MarkFirecrackerVMMSlotLoaded flips 'spawning' → 'loaded' and stamps
// the per-slot artifact paths the allocator will hand to the sandbox
// create path. The WHERE clause asserts the current state so a retried
// call (or a racing GC) can't accidentally walk a slot backwards from
// 'allocated' to 'loaded'. apiSocket and runDir live in the row so
// PR 4-B's runtime adapter can adopt a pre-spawned firecracker process
// across daemon restarts without re-deriving them.
func (s *Store) MarkFirecrackerVMMSlotLoaded(ctx context.Context, slotID, apiSocket, runDir string, vsockCID uint32, now time.Time) error {
	if strings.TrimSpace(slotID) == "" {
		return errors.New("mark firecracker vmm slot loaded: slot id is required")
	}
	if strings.TrimSpace(apiSocket) == "" || strings.TrimSpace(runDir) == "" {
		return errors.New("mark firecracker vmm slot loaded: api_socket and run_dir are required")
	}
	if vsockCID < 3 {
		// Same guard as the TAP pool's seed: 0/1/2 are reserved and a
		// snapshot keyed on one of those CIDs is corrupt by definition.
		return fmt.Errorf("mark firecracker vmm slot loaded: vsock_cid must be >= 3 (got %d)", vsockCID)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, api_socket = ?, run_dir = ?, vsock_cid = ?, loaded_at = ?
		WHERE id = ? AND status = ?
	`, FirecrackerVMMSlotStatusLoaded, apiSocket, runDir, vsockCID, now.UTC(),
		slotID, FirecrackerVMMSlotStatusSpawning)
	if err != nil {
		return fmt.Errorf("mark firecracker vmm slot loaded: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark firecracker vmm slot loaded (affected): %w", err)
	}
	if n == 0 {
		// Zero rows means either the slot id doesn't exist or it's no
		// longer in 'spawning'. Both are caller-side bugs the spawner
		// should surface rather than retry silently.
		return ErrNotFound
	}
	return nil
}

// MarkFirecrackerVMMSlotFailed records that the spawner could not
// produce a paused-and-loaded VMM for this slot and moves the row
// directly to 'released' so the GC sweep cleans it up after the TTL.
// Skipping the 'loaded' intermediate is intentional: a failed slot was
// never claimable, and a transient 'loaded' state on a row whose VMM
// is actually missing would let the next Allocate hand out a dead
// process. last_error is preserved on the row for operator triage.
func (s *Store) MarkFirecrackerVMMSlotFailed(ctx context.Context, slotID, errMsg string, now time.Time) error {
	if strings.TrimSpace(slotID) == "" {
		return errors.New("mark firecracker vmm slot failed: slot id is required")
	}
	// last_error gets truncated to keep an unbounded spawner stderr
	// from blowing up the row size. 1 KiB is enough to capture a
	// firecracker boot panic line + the call site.
	const errCap = 1024
	if len(errMsg) > errCap {
		errMsg = errMsg[:errCap]
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, last_error = ?, released_at = ?
		WHERE id = ? AND status = ?
	`, FirecrackerVMMSlotStatusReleased, errMsg, now.UTC(),
		slotID, FirecrackerVMMSlotStatusSpawning)
	if err != nil {
		return fmt.Errorf("mark firecracker vmm slot failed: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mark firecracker vmm slot failed (affected): %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// AllocateFirecrackerVMMSlot claims one 'loaded' slot for templateID +
// sandboxID. Idempotent: if sandboxID already owns a slot, that slot
// is returned without re-allocation. If no 'loaded' slot for templateID
// exists, returns ErrNoFreeFirecrackerVMMSlot — PR 4-B's caller falls back
// to cold spawn rather than failing the create.
//
// Same shape as AllocateFirecrackerTapSlot: one UPDATE picks the oldest
// loaded slot and refuses when the sandbox already owns one, so concurrent
// creates cannot collide on a slot.
func (s *Store) AllocateFirecrackerVMMSlot(ctx context.Context, templateID, sandboxID string, now time.Time) (*FirecrackerVMMSlot, error) {
	slot, _, err := s.ClaimFirecrackerVMMSlot(ctx, templateID, sandboxID, now)
	return slot, err
}

// ClaimFirecrackerVMMSlot is AllocateFirecrackerVMMSlot that also says
// whether this call claimed the slot it returns (claimed), or returned the
// one sandboxID already owned. A caller that gives the slot back on a
// failure gives back only one it claimed: the sandbox's earlier slot may
// be a VM still in use, or one held because it did not stop.
func (s *Store) ClaimFirecrackerVMMSlot(ctx context.Context, templateID, sandboxID string, now time.Time) (*FirecrackerVMMSlot, bool, error) {
	if strings.TrimSpace(templateID) == "" {
		return nil, false, errors.New("allocate firecracker vmm slot: template_id is required")
	}
	if strings.TrimSpace(sandboxID) == "" {
		return nil, false, errors.New("allocate firecracker vmm slot: sandbox_id is required")
	}
	var slot FirecrackerVMMSlot
	var loadedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, sandbox_id = ?, allocated_at = ?
		WHERE id = (
			SELECT id FROM firecracker_vmm_pool
			WHERE template_id = ? AND status = ? AND sandbox_id IS NULL
			ORDER BY loaded_at ASC
			LIMIT 1
		)
		AND NOT EXISTS (SELECT 1 FROM firecracker_vmm_pool WHERE sandbox_id = ?)
		RETURNING id, template_id, status, api_socket, run_dir, vsock_cid, created_at, loaded_at
	`, FirecrackerVMMSlotStatusAllocated, sandboxID, now.UTC(), templateID, FirecrackerVMMSlotStatusLoaded, sandboxID).Scan(
		&slot.ID, &slot.TemplateID, &slot.Status, &slot.APISocket, &slot.RunDir, &slot.VsockCID,
		&slot.CreatedAt, &loadedAt)
	if err == nil {
		if loadedAt.Valid {
			slot.LoadedAt = loadedAt.Time
		}
		slot.SandboxID = sandboxID
		slot.AllocatedAt = now.UTC()
		return &slot, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("allocate firecracker vmm slot: %w", err)
	}
	// Nothing was claimed: the sandbox already owns a slot, or none is loaded.
	existing, err := s.GetFirecrackerVMMSlotBySandbox(ctx, sandboxID)
	if err != nil || existing != nil {
		return existing, false, err
	}
	return nil, false, ErrNoFreeFirecrackerVMMSlot
}

// ReleaseFirecrackerVMMSlot moves a sandbox's slot from 'allocated' to
// 'released'. Idempotent in two senses: releasing a sandbox that never
// owned a slot is a no-op (RowsAffected=0 returns nil), and releasing a
// slot already in 'released' is a no-op for the same reason. The
// WHERE-on-status keeps a malformed retry from resurrecting a slot
// that the spawner failed and already marked released.
func (s *Store) ReleaseFirecrackerVMMSlot(ctx context.Context, sandboxID string, now time.Time) error {
	if strings.TrimSpace(sandboxID) == "" {
		return errors.New("release firecracker vmm slot: sandbox_id is required")
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, sandbox_id = NULL, released_at = ?
		WHERE sandbox_id = ? AND status = ?
	`, FirecrackerVMMSlotStatusReleased, now.UTC(), sandboxID, FirecrackerVMMSlotStatusAllocated)
	if err != nil {
		return fmt.Errorf("release firecracker vmm slot: %w", err)
	}
	return nil
}

// ReleaseFirecrackerVMMSlotByID is ReleaseFirecrackerVMMSlot for one row:
// slotID's, and only while sandboxID holds it. A failed claim's rollback
// releases the row of the VM it rolls back, never another row under the
// same sandbox ID (a VM an earlier claim held because it did not stop).
// Idempotent and status-gated as ReleaseFirecrackerVMMSlot is.
func (s *Store) ReleaseFirecrackerVMMSlotByID(ctx context.Context, slotID, sandboxID string, now time.Time) error {
	if strings.TrimSpace(slotID) == "" || strings.TrimSpace(sandboxID) == "" {
		return errors.New("release firecracker vmm slot: slot id and sandbox_id are required")
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, sandbox_id = NULL, released_at = ?
		WHERE id = ? AND sandbox_id = ? AND status = ?
	`, FirecrackerVMMSlotStatusReleased, now.UTC(), slotID, sandboxID, FirecrackerVMMSlotStatusAllocated)
	if err != nil {
		return fmt.Errorf("release firecracker vmm slot %s: %w", slotID, err)
	}
	return nil
}

// ReleaseOrphanedFirecrackerVMMSlots marks any warm-pool slot left in
// 'spawning' or 'loaded' with no sandbox claim as 'released'. The
// daemon calls this once at startup before refilling so rows stranded
// by the previous process do not stay invisible to GC forever.
func (s *Store) ReleaseOrphanedFirecrackerVMMSlots(ctx context.Context, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE firecracker_vmm_pool
		SET status = ?, released_at = ?
		WHERE sandbox_id IS NULL AND status IN (?, ?)
	`, FirecrackerVMMSlotStatusReleased, now.UTC(),
		FirecrackerVMMSlotStatusSpawning, FirecrackerVMMSlotStatusLoaded)
	if err != nil {
		return 0, fmt.Errorf("release orphaned firecracker vmm slots: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("release orphaned firecracker vmm slots (affected): %w", err)
	}
	return int(n), nil
}

// GetFirecrackerVMMSlotBySandbox returns the slot currently claimed by
// sandboxID, or nil if it owns none. Used by the idempotent Allocate
// pre-check and by PR 4-B's destroy path to find the slot whose VMM
// process needs to be torn down.
func (s *Store) GetFirecrackerVMMSlotBySandbox(ctx context.Context, sandboxID string) (*FirecrackerVMMSlot, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return nil, errors.New("get firecracker vmm slot: sandbox_id is required")
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT id, template_id, status, api_socket, run_dir, vsock_cid,
			created_at, loaded_at, allocated_at, released_at, last_error
		FROM firecracker_vmm_pool
		WHERE sandbox_id = ?
	`, sandboxID)
	slot, err := scanFirecrackerVMMSlot(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get firecracker vmm slot: %w", err)
	}
	slot.SandboxID = sandboxID
	return slot, nil
}

// GetFirecrackerVMMSlotByID returns the slot row whose id matches, or
// nil if not found. Lets PR 4-B's refill goroutine re-read its own
// freshly-inserted row to inspect the row's authoritative status
// (the daemon may have raced a GC between InsertFirecrackerVMMSlot and
// the spawner attempt). Unlike GetFirecrackerVMMSlotBySandbox, the
// row's sandbox_id is unknown to the caller — we project the column
// explicitly so an 'allocated' slot reads back with its claimant.
func (s *Store) GetFirecrackerVMMSlotByID(ctx context.Context, slotID string) (*FirecrackerVMMSlot, error) {
	if strings.TrimSpace(slotID) == "" {
		return nil, errors.New("get firecracker vmm slot by id: slot id is required")
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT id, template_id, status, sandbox_id, api_socket, run_dir, vsock_cid,
			created_at, loaded_at, allocated_at, released_at, last_error
		FROM firecracker_vmm_pool
		WHERE id = ?
	`, slotID)
	var (
		slot                              FirecrackerVMMSlot
		sandboxID                         sql.NullString
		loadedAt, allocatedAt, releasedAt sql.NullTime
	)
	if err := row.Scan(&slot.ID, &slot.TemplateID, &slot.Status, &sandboxID,
		&slot.APISocket, &slot.RunDir, &slot.VsockCID,
		&slot.CreatedAt, &loadedAt, &allocatedAt, &releasedAt, &slot.LastError); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get firecracker vmm slot by id: %w", err)
	}
	if sandboxID.Valid {
		slot.SandboxID = sandboxID.String
	}
	if loadedAt.Valid {
		slot.LoadedAt = loadedAt.Time
	}
	if allocatedAt.Valid {
		slot.AllocatedAt = allocatedAt.Time
	}
	if releasedAt.Valid {
		slot.ReleasedAt = releasedAt.Time
	}
	return &slot, nil
}

// ListFirecrackerVMMSlotsForRefill returns every non-released slot
// owned by templateID. PR 4-B's refill goroutine calls this once per
// tick to compute "desired_depth - len(non_released)" — the spawn
// budget for the next pass. Released rows are excluded so a slow GC
// doesn't inflate the count and starve refills.
func (s *Store) ListFirecrackerVMMSlotsForRefill(ctx context.Context, templateID string) ([]FirecrackerVMMSlot, error) {
	if strings.TrimSpace(templateID) == "" {
		return nil, errors.New("list firecracker vmm slots: template_id is required")
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, template_id, status, sandbox_id, api_socket, run_dir, vsock_cid,
			created_at, loaded_at, allocated_at, released_at, last_error
		FROM firecracker_vmm_pool
		WHERE template_id = ? AND status <> ?
		ORDER BY created_at ASC
	`, templateID, FirecrackerVMMSlotStatusReleased)
	if err != nil {
		return nil, fmt.Errorf("list firecracker vmm slots: %w", err)
	}
	defer rows.Close()
	return collectFirecrackerVMMSlots(rows)
}

// ListReleasedFirecrackerVMMSlots is the GC sweep selector: every row
// in status='released' whose released_at is older than olderThan. The
// partial index on released_at WHERE status='released' covers this
// query exactly so the sweep is cheap even when the steady-state
// count is zero.
func (s *Store) ListReleasedFirecrackerVMMSlots(ctx context.Context, olderThan time.Time) ([]FirecrackerVMMSlot, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, template_id, status, sandbox_id, api_socket, run_dir, vsock_cid,
			created_at, loaded_at, allocated_at, released_at, last_error
		FROM firecracker_vmm_pool
		WHERE status = ? AND released_at IS NOT NULL AND released_at <= ?
		ORDER BY released_at ASC
	`, FirecrackerVMMSlotStatusReleased, olderThan.UTC())
	if err != nil {
		return nil, fmt.Errorf("list released firecracker vmm slots: %w", err)
	}
	defer rows.Close()
	return collectFirecrackerVMMSlots(rows)
}

// DeleteFirecrackerVMMSlot drops the row. PR 4-B's GC sweep calls this
// after the VMM process for the slot is confirmed gone, so there is
// no on-disk runDir or live socket the row was the last reference to.
// Returns ErrNotFound when the row was already deleted — idempotent on
// double-call.
func (s *Store) DeleteFirecrackerVMMSlot(ctx context.Context, slotID string) error {
	if strings.TrimSpace(slotID) == "" {
		return errors.New("delete firecracker vmm slot: slot id is required")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM firecracker_vmm_pool WHERE id = ?`, slotID)
	if err != nil {
		return fmt.Errorf("delete firecracker vmm slot: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete firecracker vmm slot (affected): %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetFirecrackerVMMPoolStats returns per-template occupancy by status.
// Single GROUP BY scan covered by idx_firecracker_vmm_pool_template_status.
// /healthz and PR 4-C's metrics exporter both call this; PR 4-B's
// refill goroutine prefers ListFirecrackerVMMSlotsForRefill which
// gives it the row ids it may want to act on.
func (s *Store) GetFirecrackerVMMPoolStats(ctx context.Context, templateID string) (FirecrackerVMMPoolStats, error) {
	var stats FirecrackerVMMPoolStats
	if strings.TrimSpace(templateID) == "" {
		return stats, errors.New("firecracker vmm pool stats: template_id is required")
	}
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT status, COUNT(*)
		FROM firecracker_vmm_pool
		WHERE template_id = ?
		GROUP BY status
	`, templateID)
	if err != nil {
		return stats, fmt.Errorf("firecracker vmm pool stats: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return stats, fmt.Errorf("firecracker vmm pool stats (scan): %w", err)
		}
		switch status {
		case FirecrackerVMMSlotStatusSpawning:
			stats.Spawning = count
		case FirecrackerVMMSlotStatusLoaded:
			stats.Loaded = count
		case FirecrackerVMMSlotStatusAllocated:
			stats.Allocated = count
		case FirecrackerVMMSlotStatusReleased:
			stats.Released = count
		}
		stats.Total += count
	}
	if err := rows.Err(); err != nil {
		return stats, fmt.Errorf("firecracker vmm pool stats (rows): %w", err)
	}
	return stats, nil
}

// scanFirecrackerVMMSlot decodes a single row from any SELECT that
// returns the canonical 11-column projection. Centralized so the
// nullable-DATETIME and nullable-sandbox-id handling is in one place;
// every caller projects the same columns in the same order.
func scanFirecrackerVMMSlot(row interface {
	Scan(...any) error
}) (*FirecrackerVMMSlot, error) {
	var (
		slot                              FirecrackerVMMSlot
		sandboxID                         sql.NullString
		loadedAt, allocatedAt, releasedAt sql.NullTime
	)
	if err := row.Scan(&slot.ID, &slot.TemplateID, &slot.Status,
		&slot.APISocket, &slot.RunDir, &slot.VsockCID,
		&slot.CreatedAt, &loadedAt, &allocatedAt, &releasedAt, &slot.LastError); err != nil {
		return nil, err
	}
	if sandboxID.Valid {
		slot.SandboxID = sandboxID.String
	}
	if loadedAt.Valid {
		slot.LoadedAt = loadedAt.Time
	}
	if allocatedAt.Valid {
		slot.AllocatedAt = allocatedAt.Time
	}
	if releasedAt.Valid {
		slot.ReleasedAt = releasedAt.Time
	}
	return &slot, nil
}

// collectFirecrackerVMMSlots walks a *sql.Rows from the list queries.
// These project the full 12-column shape — including sandbox_id —
// because list callers can't recover the value from a WHERE clause
// the way GetFirecrackerVMMSlotBySandbox does. Centralized so the
// nullable-column handling stays in one place.
func collectFirecrackerVMMSlots(rows *sql.Rows) ([]FirecrackerVMMSlot, error) {
	var out []FirecrackerVMMSlot
	for rows.Next() {
		var (
			slot                              FirecrackerVMMSlot
			sandboxID                         sql.NullString
			loadedAt, allocatedAt, releasedAt sql.NullTime
		)
		if err := rows.Scan(&slot.ID, &slot.TemplateID, &slot.Status, &sandboxID,
			&slot.APISocket, &slot.RunDir, &slot.VsockCID,
			&slot.CreatedAt, &loadedAt, &allocatedAt, &releasedAt, &slot.LastError); err != nil {
			return nil, fmt.Errorf("scan firecracker vmm slot row: %w", err)
		}
		if sandboxID.Valid {
			slot.SandboxID = sandboxID.String
		}
		if loadedAt.Valid {
			slot.LoadedAt = loadedAt.Time
		}
		if allocatedAt.Valid {
			slot.AllocatedAt = allocatedAt.Time
		}
		if releasedAt.Valid {
			slot.ReleasedAt = releasedAt.Time
		}
		out = append(out, slot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iter firecracker vmm slot rows: %w", err)
	}
	return out, nil
}

// WasmModuleRecord is one row in wasm_modules.
type WasmModuleRecord struct {
	ID              string
	ModuleRef       string
	Status          string
	ModulePath      string
	ModuleSizeBytes int64
	Digest          string
	Entrypoint      string
	HasWarm         bool
	LastError       string
	// OwnerRef is the tenant that owns this catalogue row. "" means an
	// operator-published module (readable by all tenants, writable only by the
	// operator). See the wasm_modules.owner_ref column comment.
	OwnerRef  string
	CreatedAt time.Time
	UpdatedAt time.Time
	ReadyAt   *time.Time
}

// UpsertWasmModule inserts or updates a wasm_modules catalogue row. The row is
// keyed by (rec.OwnerRef, rec.ID), so an upsert only ever rewrites a row in
// the record's own namespace and never another owner's row with the same id.
func (s *Store) UpsertWasmModule(ctx context.Context, rec WasmModuleRecord) error {
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO wasm_modules (
			id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner_ref, id) DO UPDATE SET
			module_ref = excluded.module_ref,
			status = excluded.status,
			module_path = excluded.module_path,
			module_size_bytes = excluded.module_size_bytes,
			digest = excluded.digest,
			entrypoint = excluded.entrypoint,
			has_warm = excluded.has_warm,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at,
			ready_at = excluded.ready_at
	`,
		strings.TrimSpace(rec.ID),
		strings.TrimSpace(rec.ModuleRef),
		rec.Status,
		rec.ModulePath,
		rec.ModuleSizeBytes,
		rec.Digest,
		rec.Entrypoint,
		boolToInt(rec.HasWarm),
		rec.LastError,
		strings.TrimSpace(rec.OwnerRef),
		rec.CreatedAt.UTC(),
		rec.UpdatedAt.UTC(),
		nullableTime(rec.ReadyAt),
	)
	if err != nil {
		return fmt.Errorf("upsert wasm module: %w", err)
	}
	return nil
}

// UpdateWasmCheckpoint persists passivation metadata on a sandbox row, fenced
// to the incarnation the checkpoint was taken for. An empty incarnation means
// the caller has no lifecycle to fence against (pre-incarnation rows) and the
// write applies by id alone.
func (s *Store) UpdateWasmCheckpoint(ctx context.Context, sandboxID, incarnationID, status, checkpointPath, cloneGen, lastError string) error {
	now := time.Now().UTC()
	query := `
		UPDATE sandboxes
		SET status = ?, checkpoint_path = ?, clone_generation = ?, last_error = ?, updated_at = ?
		WHERE id = ?`
	args := []any{status, strings.TrimSpace(checkpointPath), strings.TrimSpace(cloneGen), lastError, now, sandboxID}
	if incarnationID = strings.TrimSpace(incarnationID); incarnationID != "" {
		query += ` AND audit_incarnation_id = ?`
		args = append(args, incarnationID)
	}
	_, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update wasm checkpoint: %w", err)
	}
	return nil
}

// PutWasmStateKV upserts one durable host-KV row (§4.6).
func (s *Store) PutWasmStateKV(ctx context.Context, sandboxID, key string, value []byte) error {
	sandboxID = strings.TrimSpace(sandboxID)
	key = strings.TrimSpace(key)
	if sandboxID == "" || key == "" {
		return fmt.Errorf("wasm state kv: sandbox id and key required")
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO wasm_state_kv (sandbox_id, key, value, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(sandbox_id, key) DO UPDATE SET
			value = excluded.value,
			updated_at = excluded.updated_at
	`, sandboxID, key, value, now)
	if err != nil {
		return fmt.Errorf("put wasm state kv: %w", err)
	}
	return nil
}

// GetWasmStateKV returns one durable host-KV value.
func (s *Store) GetWasmStateKV(ctx context.Context, sandboxID, key string) ([]byte, bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	key = strings.TrimSpace(key)
	row := s.rdb.QueryRowContext(ctx, `
		SELECT value FROM wasm_state_kv WHERE sandbox_id = ? AND key = ?`,
		sandboxID, key)
	var value []byte
	err := row.Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get wasm state kv: %w", err)
	}
	return value, true, nil
}

// DeleteWasmStateKV removes one durable host-KV row.
func (s *Store) DeleteWasmStateKV(ctx context.Context, sandboxID, key string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	key = strings.TrimSpace(key)
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM wasm_state_kv WHERE sandbox_id = ? AND key = ?`,
		sandboxID, key)
	if err != nil {
		return fmt.Errorf("delete wasm state kv: %w", err)
	}
	return nil
}

// DeleteAllWasmStateKV removes every durable host-KV row for sandboxID.
func (s *Store) DeleteAllWasmStateKV(ctx context.Context, sandboxID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM wasm_state_kv WHERE sandbox_id = ?`,
		sandboxID)
	if err != nil {
		return fmt.Errorf("delete all wasm state kv: %w", err)
	}
	return nil
}

// DeleteOrphanedWasmStateKV removes host-KV rows whose sandbox no longer
// exists. There is no FK from wasm_state_kv to sandboxes, so destroy must
// delete children first; this sweep closes any crash or historical vacuum.
func (s *Store) DeleteOrphanedWasmStateKV(ctx context.Context, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1024
	}
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM wasm_state_kv
		WHERE rowid IN (
			SELECT kv.rowid
			FROM wasm_state_kv kv
			LEFT JOIN sandboxes s ON s.id = kv.sandbox_id
			WHERE s.id IS NULL
			LIMIT ?
		)`, limit)
	if err != nil {
		return 0, fmt.Errorf("delete orphaned wasm state kv: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ListWasmStateKVKeys lists keys for a sandbox.
func (s *Store) ListWasmStateKVKeys(ctx context.Context, sandboxID string) ([]string, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT key FROM wasm_state_kv WHERE sandbox_id = ? ORDER BY key`,
		sandboxID)
	if err != nil {
		return nil, fmt.Errorf("list wasm state kv keys: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

// WasmCheckpointPushRecord is one AOCR push history row.
type WasmCheckpointPushRecord struct {
	ID        int64
	SandboxID string
	// IncarnationID is the sandbox lifetime the push belonged to. Empty on
	// cleanup-only rows a destroy recorded for refs it had no push row for.
	IncarnationID string
	RegistryRef   string
	Digest        string
	PushedAt      time.Time
}

// wasmCheckpointCleanupOnlyDigest marks a row a destroy path wrote to track a
// ref it had no push row for; it names no real manifest digest.
const wasmCheckpointCleanupOnlyDigest = "cleanup-only"

// InsertWasmCheckpointPush records a successful AOCR push for keep-last-N retention.
func (s *Store) InsertWasmCheckpointPush(ctx context.Context, sandboxID, incarnationID, registryRef, digest string) (int64, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO wasm_checkpoint_pushes (sandbox_id, incarnation_id, registry_ref, digest, pushed_at)
		VALUES (?, ?, ?, ?, ?)`,
		strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID), strings.TrimSpace(registryRef), strings.TrimSpace(digest), now)
	if err != nil {
		return 0, fmt.Errorf("insert wasm checkpoint push: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, nil
}

// EnsureWasmCheckpointCleanupRef durably records an external ref before a
// destroy path attempts to delete it. It is idempotent for a sandbox/ref pair,
// allowing the orphan sweep to finish cleanup after the sandbox row is gone.
func (s *Store) EnsureWasmCheckpointCleanupRef(ctx context.Context, sandboxID, registryRef string) (int64, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	registryRef = strings.TrimSpace(registryRef)
	if sandboxID == "" || registryRef == "" {
		return 0, errors.New("wasm cleanup ref requires sandbox id and registry ref")
	}
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO wasm_checkpoint_pushes (sandbox_id, registry_ref, digest, pushed_at)
		SELECT ?, ?, '`+wasmCheckpointCleanupOnlyDigest+`', ?
		WHERE NOT EXISTS (
			SELECT 1 FROM wasm_checkpoint_pushes
			WHERE sandbox_id = ? AND registry_ref = ?
		)`, sandboxID, registryRef, now, sandboxID, registryRef)
	if err != nil {
		return 0, fmt.Errorf("ensure wasm cleanup ref: %w", err)
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("ensure wasm cleanup ref rows affected: %w", err)
	}
	if inserted == 1 {
		id, err := res.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("ensure wasm cleanup ref id: %w", err)
		}
		return id, nil
	}
	var id int64
	err = s.db.QueryRowContext(ctx, `
		SELECT id FROM wasm_checkpoint_pushes
		WHERE sandbox_id = ? AND registry_ref = ?
		ORDER BY id DESC LIMIT 1`, sandboxID, registryRef).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("find ensured wasm cleanup ref: %w", err)
	}
	return id, nil
}

// ListWasmCheckpointPushes returns every push history row for a sandbox id,
// across ALL of its incarnations, newest-first. It is for the terminal destroy
// path, where the id itself is going away; retention must use
// ListWasmCheckpointPushesForIncarnation instead.
func (s *Store) ListWasmCheckpointPushes(ctx context.Context, sandboxID string) ([]WasmCheckpointPushRecord, error) {
	return s.queryWasmCheckpointPushes(ctx, `
		SELECT id, sandbox_id, incarnation_id, registry_ref, digest, pushed_at
		FROM wasm_checkpoint_pushes
		WHERE sandbox_id = ?
		ORDER BY pushed_at DESC, id DESC`, strings.TrimSpace(sandboxID))
}

// ListWasmCheckpointPushesForIncarnation returns ONE lifetime's pushes,
// newest-first — the set keep-last-N retention is allowed to count and prune.
//
// Retention used to count every push for the sandbox id. Pushes are detached
// with a multi-minute budget, so a destroyed incarnation's pushes can finish
// after the id was re-created; ordered by completion time they then displaced
// the replacement's checkpoint from its own retention window, and retention
// deleted the manifest the live row still pointed at.
func (s *Store) ListWasmCheckpointPushesForIncarnation(ctx context.Context, sandboxID, incarnationID string) ([]WasmCheckpointPushRecord, error) {
	return s.queryWasmCheckpointPushes(ctx, `
		SELECT id, sandbox_id, incarnation_id, registry_ref, digest, pushed_at
		FROM wasm_checkpoint_pushes
		WHERE sandbox_id = ? AND incarnation_id = ?
		ORDER BY pushed_at DESC, id DESC`, strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID))
}

func (s *Store) queryWasmCheckpointPushes(ctx context.Context, query string, args ...any) ([]WasmCheckpointPushRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list wasm checkpoint pushes: %w", err)
	}
	defer rows.Close()
	var out []WasmCheckpointPushRecord
	for rows.Next() {
		var rec WasmCheckpointPushRecord
		if err := rows.Scan(&rec.ID, &rec.SandboxID, &rec.IncarnationID, &rec.RegistryRef, &rec.Digest, &rec.PushedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListOrphanedWasmCheckpointPushes returns push-history rows whose sandbox no
// longer exists, capped at limit (<=0 means a default cap). These are the rows
// a destroy/reconcile retained because its registry DeleteRef had not yet
// succeeded; the orphan-ref sweep retries each ref and drops the row once the
// manifest is confirmed gone, so the tracking table can never leak unbounded
// rows for sandboxes that are already gone.
//
// A row is orphaned when no LIVE sandbox lifetime owns it. For a row that
// names its incarnation that means no sandbox row carries that id AND that
// incarnation — the sandbox id alone is not enough, because a destroyed
// sandbox's id can be re-created, and a push the fenced metadata write
// rejected as belonging to the dead lifetime was otherwise never reclaimed:
// the id existed, so the row never looked orphaned. Cleanup-only rows carry no
// incarnation and fall back to the id rule.
func (s *Store) ListOrphanedWasmCheckpointPushes(ctx context.Context, limit int) ([]WasmCheckpointPushRecord, error) {
	if limit <= 0 {
		limit = 256
	}
	return s.queryWasmCheckpointPushes(ctx, `
		SELECT p.id, p.sandbox_id, p.incarnation_id, p.registry_ref, p.digest, p.pushed_at
		FROM wasm_checkpoint_pushes p
		WHERE NOT EXISTS (
			SELECT 1 FROM sandboxes s
			WHERE s.id = p.sandbox_id
			  AND (p.incarnation_id = '' OR s.audit_incarnation_id = p.incarnation_id)
		)
		ORDER BY p.pushed_at ASC, p.id ASC
		LIMIT ?`, limit)
}

// checkpointRefTag is the tag part of a registry ref ("" for a digest pin).
func checkpointRefTag(ref string) string {
	rest := ref
	if i := strings.LastIndex(rest, "/"); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.Contains(rest, "@") {
		return ""
	}
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		return rest[i+1:]
	}
	return ""
}

// WasmCheckpointRefInUse reports whether deleting ref would take away a
// manifest the LIVE sandbox with this id still depends on. excludePushID is
// the row being cleaned up, so it does not protect itself.
//
// Deleting a checkpoint ref resolves its tag and deletes the MANIFEST, which
// removes every tag pointing at that digest. So a ref is in use not only when
// the live row names it, but when anything the live lifetime keeps resolves to
// the same manifest:
//
//   - the rolling :latest tag is shared by every incarnation of a sandbox id
//     and resolves at delete time to whatever was pushed last — deleting it
//     through a dead lifetime's row deletes the live one's checkpoint;
//   - a digest tag is content-addressed, so two lifetimes that checkpointed
//     identical memory share it;
//   - the live lifetime's own retained history rows are its recovery points.
//
// A dead lifetime's rows protect nothing: that is what lets two of them that
// share a manifest still be reclaimed.
//
// rowIncarnation is the lifetime that recorded the row. A rolling pointer
// (<lifetime>-latest) is only ever written by its own lifetime, so it is in
// use exactly when that lifetime is the live one — and a dead lifetime's
// pointer is safe to delete however the live lifetime is doing, because
// nothing the live lifetime publishes can ever move it.
func (s *Store) WasmCheckpointRefInUse(ctx context.Context, sandboxID string, excludePushID int64, rowIncarnation, registryRef, digest string) (bool, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	registryRef = strings.TrimSpace(registryRef)
	digest = strings.TrimSpace(digest)
	if digest == wasmCheckpointCleanupOnlyDigest {
		digest = ""
	}
	var liveRef, liveDigest, liveIncarnation string
	err := s.rdb.QueryRowContext(ctx, `
		SELECT COALESCE(wasm_registry_ref, ''), COALESCE(wasm_registry_digest, ''), COALESCE(audit_incarnation_id, '')
		FROM sandboxes WHERE id = ?`, sandboxID).Scan(&liveRef, &liveDigest, &liveIncarnation)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("wasm checkpoint ref in use: %w", err)
	}
	switch tag := checkpointRefTag(registryRef); {
	case tag == "latest":
		// The id-wide pointer that predates lifetime-scoped tags: every
		// lifetime of this id shared it, so it may resolve to the live
		// checkpoint and stays while the id is live.
		return true, nil
	case strings.HasSuffix(tag, "-latest"):
		return strings.TrimSpace(rowIncarnation) != "" && strings.TrimSpace(rowIncarnation) == strings.TrimSpace(liveIncarnation), nil
	}
	if registryRef != "" && registryRef == strings.TrimSpace(liveRef) {
		return true, nil
	}
	if digest != "" && digest == strings.TrimSpace(liveDigest) {
		return true, nil
	}
	var held int
	err = s.rdb.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM wasm_checkpoint_pushes
		WHERE sandbox_id = ? AND incarnation_id = ? AND id != ?
		  AND ((? != '' AND registry_ref = ?) OR (? != '' AND digest = ?))`,
		sandboxID, liveIncarnation, excludePushID, registryRef, registryRef, digest, digest).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("wasm checkpoint ref in use: %w", err)
	}
	return held > 0, nil
}

// DeleteWasmCheckpointPush removes one push history row by id.
func (s *Store) DeleteWasmCheckpointPush(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM wasm_checkpoint_pushes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete wasm checkpoint push: %w", err)
	}
	return nil
}

// DeleteAllWasmCheckpointPushes removes all retained AOCR push-history rows for sandboxID.
func (s *Store) DeleteAllWasmCheckpointPushes(ctx context.Context, sandboxID string) error {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM wasm_checkpoint_pushes WHERE sandbox_id = ?`, sandboxID)
	if err != nil {
		return fmt.Errorf("delete all wasm checkpoint pushes: %w", err)
	}
	return nil
}

// UpdateWasmRegistryPush records the AOCR ref/digest after a durable checkpoint
// push. incarnationID fences the write to the lifecycle the push was started
// for: these pushes run detached with a multi-minute timeout, so one can land
// after its sandbox is destroyed and the id re-created. applied=false means
// the row moved on and the result belongs to a dead lifecycle.
func (s *Store) UpdateWasmRegistryPush(ctx context.Context, sandboxID, incarnationID, registryRef, digest string) (applied bool, err error) {
	incarnationID = strings.TrimSpace(incarnationID)
	if incarnationID == "" {
		return false, errors.New("update wasm registry push: incarnation id is required")
	}
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `
		UPDATE sandboxes
		SET wasm_registry_ref = ?, wasm_registry_digest = ?, updated_at = ?
		WHERE id = ? AND audit_incarnation_id = ?
	`, strings.TrimSpace(registryRef), strings.TrimSpace(digest), now, sandboxID, incarnationID)
	if err != nil {
		return false, fmt.Errorf("update wasm registry push: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("update wasm registry push rows affected: %w", err)
	}
	return affected > 0, nil
}

// ListReadyWasmModuleRefs returns the distinct module_ref values of ready
// catalogue rows. It is a per-host placement inventory ("which module bytes
// can this node boot"), so it spans every owner's namespace; DISTINCT keeps two
// owners' rows for the same ref from doubling the gossiped list.
func (s *Store) ListReadyWasmModuleRefs(ctx context.Context) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT DISTINCT module_ref FROM wasm_modules
		WHERE status = 'ready' AND module_ref != ''
		ORDER BY module_ref`)
	if err != nil {
		return nil, fmt.Errorf("list ready wasm module refs: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// ListWasmModulesOlderThan returns catalogue rows not updated since cutoff.
func (s *Store) ListWasmModulesOlderThan(ctx context.Context, cutoff time.Time) ([]WasmModuleRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		FROM wasm_modules
		WHERE updated_at < ?
		ORDER BY updated_at ASC`, cutoff.UTC())
	if err != nil {
		return nil, fmt.Errorf("list wasm modules older than: %w", err)
	}
	defer rows.Close()
	var out []WasmModuleRecord
	for rows.Next() {
		rec, err := scanWasmModule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// IsWasmModuleReferenced reports whether any sandbox still names moduleRef or digest id.
// IsWasmModuleReferenced reports whether any sandbox row still depends on this
// module. The check spans ref, id, AND the resolved content digest: two
// aliases/tags can share the same bytes, so deleting/evicting purely by ref
// would yank a digest still in use by another sandbox (codex C5). A blank
// moduleDigest simply contributes no extra match.
func (s *Store) IsWasmModuleReferenced(ctx context.Context, moduleID, moduleRef, moduleDigest string) (bool, error) {
	return s.wasmModuleReferenced(ctx, false, "", moduleID, moduleRef, moduleDigest)
}

// IsWasmModuleReferencedByOwner is IsWasmModuleReferenced narrowed to the
// sandboxes ownerRef owns. A tenant's catalogue row can only be resolved by
// that tenant's own creates, so only its sandboxes can depend on the row; a
// delete gated on this check never tells the tenant that another owner runs
// the same bytes.
func (s *Store) IsWasmModuleReferencedByOwner(ctx context.Context, ownerRef, moduleID, moduleRef, moduleDigest string) (bool, error) {
	return s.wasmModuleReferenced(ctx, true, ownerRef, moduleID, moduleRef, moduleDigest)
}

func (s *Store) wasmModuleReferenced(ctx context.Context, byOwner bool, ownerRef, moduleID, moduleRef, moduleDigest string) (bool, error) {
	moduleID = strings.TrimSpace(moduleID)
	moduleRef = strings.TrimSpace(moduleRef)
	moduleDigest = strings.TrimSpace(moduleDigest)
	row := s.rdb.QueryRowContext(ctx, `
		SELECT 1 FROM sandboxes
		WHERE (? = 0 OR owner_ref = ?) AND
		      (module_ref = ? OR module_ref = ? OR module_digest = ? OR
		       (? <> '' AND module_digest = ?))
		LIMIT 1`, boolToInt(byOwner), strings.TrimSpace(ownerRef),
		moduleRef, moduleID, moduleID, moduleDigest, moduleDigest)
	var one int
	err := row.Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// IsWasmDigestCatalogued reports whether any wasm_modules row pins this content
// digest. The cache evictor consults it (alongside IsWasmModuleReferenced) so a
// digest that backs a catalogue id — resolvable later by a fresh create — is
// never reclaimed out from under the catalogue, even with no live sandbox.
func (s *Store) IsWasmDigestCatalogued(ctx context.Context, digest string) (bool, error) {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return false, nil
	}
	row := s.rdb.QueryRowContext(ctx, `SELECT 1 FROM wasm_modules WHERE digest = ? LIMIT 1`, digest)
	var one int
	err := row.Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// wasmDigestCataloguedElsewhereSQL probes the digest index. The redundant
// non-empty-digest term is what lets the planner use the partial
// idx_wasm_modules_digest instead of scanning the catalogue.
const wasmDigestCataloguedElsewhereSQL = `
	SELECT 1 FROM wasm_modules
	WHERE digest = ? AND digest <> '' AND NOT (owner_ref = ? AND id = ?)
	LIMIT 1`

// IsWasmDigestCataloguedElsewhere reports whether any catalogue row other than
// (ownerRef, id) pins digest. Catalogue ids are per owner but the bytes behind
// them are content-addressed and shared on the host (one cache file, one warm
// pool target per digest), so removing one owner's row must leave the bytes
// and the warm target in place while another row still points at them.
func (s *Store) IsWasmDigestCataloguedElsewhere(ctx context.Context, ownerRef, id, digest string) (bool, error) {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		return false, nil
	}
	row := s.rdb.QueryRowContext(ctx, wasmDigestCataloguedElsewhereSQL, digest, strings.TrimSpace(ownerRef), strings.TrimSpace(id))
	var one int
	err := row.Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("wasm digest catalogued elsewhere: %w", err)
	}
	return true, nil
}

// WasmDigestsInUse returns the subset of digests that are still referenced by a
// live sandbox OR pinned by a catalogue row. The cache evictor calls this ONCE
// per sweep with every candidate digest instead of two probes per file, so a
// large cache no longer issues O(files) serialized queries against the
// single-writer DB (codex P1). Digests are chunked to stay under SQLite's bound
// parameter limit.
func (s *Store) WasmDigestsInUse(ctx context.Context, digests []string) (map[string]struct{}, error) {
	inUse := make(map[string]struct{})
	const chunk = 400 // half the 999 bound-param limit (used twice per row)
	for start := 0; start < len(digests); start += chunk {
		end := start + chunk
		if end > len(digests) {
			end = len(digests)
		}
		batch := digests[start:end]
		ph := make([]string, len(batch))
		// One arg list reused for both the sandboxes and wasm_modules predicate.
		args := make([]any, 0, len(batch)*2)
		for i, d := range batch {
			ph[i] = "?"
			args = append(args, d)
		}
		for _, d := range batch {
			args = append(args, d)
		}
		in := strings.Join(ph, ",")
		q := `SELECT module_digest FROM sandboxes WHERE module_digest IN (` + in + `)
		      UNION
		      SELECT digest FROM wasm_modules WHERE digest IN (` + in + `)`
		rows, err := s.rdb.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("wasm digests in use: %w", err)
		}
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				rows.Close()
				return nil, err
			}
			inUse[d] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return inUse, nil
}

// ErrWasmModuleIDConflict is returned when POST /v1/wasm-modules reuses an id
// bound to a different module_ref.
var ErrWasmModuleIDConflict = errors.New("wasm module id already in use")

// ErrWasmModuleInUse blocks DELETE while a sandbox still references the module.
var ErrWasmModuleInUse = errors.New("wasm module is referenced by an active sandbox")

// ErrJSBundleInUse blocks DELETE /v1/js-bundles/{digest} while an isolate
// sandbox still pins that bundle digest (plans/isolate-runtime.md §8).
var ErrJSBundleInUse = errors.New("js bundle is referenced by an active sandbox")

func scanWasmModule(row interface {
	Scan(dest ...any) error
}) (WasmModuleRecord, error) {
	var rec WasmModuleRecord
	var hasWarm int
	var readyAt sql.NullTime
	if err := row.Scan(
		&rec.ID, &rec.ModuleRef, &rec.Status, &rec.ModulePath, &rec.ModuleSizeBytes,
		&rec.Digest, &rec.Entrypoint, &hasWarm, &rec.LastError, &rec.OwnerRef,
		&rec.CreatedAt, &rec.UpdatedAt, &readyAt,
	); err != nil {
		return WasmModuleRecord{}, err
	}
	rec.HasWarm = hasWarm != 0
	if readyAt.Valid {
		t := readyAt.Time
		rec.ReadyAt = &t
	}
	return rec, nil
}

// GetWasmModule returns the catalogue row id in exactly ownerRef's namespace
// ("" is the operator namespace). It never falls back to another namespace:
// create's id-conflict check and delete must only ever see the caller's rows.
func (s *Store) GetWasmModule(ctx context.Context, ownerRef, id string) (WasmModuleRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return WasmModuleRecord{}, errors.New("get wasm module: id required")
	}
	row := s.rdb.QueryRowContext(ctx, `
		SELECT id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		FROM wasm_modules WHERE owner_ref = ? AND id = ?`, strings.TrimSpace(ownerRef), id)
	rec, err := scanWasmModule(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return WasmModuleRecord{}, ErrNotFound
		}
		return WasmModuleRecord{}, fmt.Errorf("get wasm module: %w", err)
	}
	return rec, nil
}

// wasmModuleResolveSQL reads the owner's row and the operator's row for one id
// through the (owner_ref, id) primary key; the ORDER BY sorts the operator row
// last, so the owner's row wins when both exist.
const wasmModuleResolveSQL = `
	SELECT id, module_ref, status, module_path, module_size_bytes, digest,
		entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
	FROM wasm_modules
	WHERE owner_ref IN (?, '') AND id = ?
	ORDER BY owner_ref = '' ASC
	LIMIT 1`

// ResolveWasmModule returns ownerRef's own row for id, else the
// operator-published ("") row for id: the order reads and create-time boots
// resolve a catalogue id in. An own row wins even when it is not ready, so a
// failed registration never silently boots the operator's different bytes.
// One statement (two probes of the (owner_ref, id) key) so the create-time
// lookup costs the same single query it did before ids were per owner.
func (s *Store) ResolveWasmModule(ctx context.Context, ownerRef, id string) (WasmModuleRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return WasmModuleRecord{}, errors.New("resolve wasm module: id required")
	}
	row := s.rdb.QueryRowContext(ctx, wasmModuleResolveSQL, strings.TrimSpace(ownerRef), id)
	rec, err := scanWasmModule(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return WasmModuleRecord{}, ErrNotFound
		}
		return WasmModuleRecord{}, fmt.Errorf("resolve wasm module: %w", err)
	}
	return rec, nil
}

// ListWasmModules returns all catalogue rows, every namespace, newest-first.
// Callers filter by owner; the same id may appear once per namespace.
func (s *Store) ListWasmModules(ctx context.Context) ([]WasmModuleRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT id, module_ref, status, module_path, module_size_bytes, digest,
			entrypoint, has_warm, last_error, owner_ref, created_at, updated_at, ready_at
		FROM wasm_modules
		ORDER BY created_at DESC, id ASC, owner_ref ASC`)
	if err != nil {
		return nil, fmt.Errorf("list wasm modules: %w", err)
	}
	defer rows.Close()
	var out []WasmModuleRecord
	for rows.Next() {
		rec, err := scanWasmModule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteWasmModule removes the catalogue row id in ownerRef's namespace only;
// another owner's row with the same id is never touched.
func (s *Store) DeleteWasmModule(ctx context.Context, ownerRef, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("delete wasm module: id required")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM wasm_modules WHERE owner_ref = ? AND id = ?`, strings.TrimSpace(ownerRef), id)
	if err != nil {
		return fmt.Errorf("delete wasm module: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CompareCloneGeneration rejects stale snapshot writes when wantGen is older
// than the row's current clone_generation (§4.8 fencing).
func (s *Store) CompareCloneGeneration(ctx context.Context, sandboxID, snapshotGen string) error {
	row := s.rdb.QueryRowContext(ctx, `SELECT clone_generation FROM sandboxes WHERE id = ?`, sandboxID)
	var current string
	if err := row.Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	current = strings.TrimSpace(current)
	snapshotGen = strings.TrimSpace(snapshotGen)
	if current == "" || snapshotGen == "" || current == snapshotGen {
		return nil
	}
	return fmt.Errorf("clone generation mismatch (row=%s snapshot=%s): %w", current, snapshotGen, models.ErrSnapshotFenced)
}

// CurrentSandboxAuditIdentity returns the live lifecycle id and tenant owner
// in one read. The audit emit path resolves both on every sandbox start, so
// they must not cost two round-trips on the single-writer connection.
func (s *Store) CurrentSandboxAuditIdentity(ctx context.Context, sandboxID string) (incarnationID, ownerRef string, err error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return "", "", nil
	}
	err = s.rdb.QueryRowContext(ctx, `
		SELECT audit_incarnation_id, owner_ref FROM sandboxes WHERE id = ?
	`, sandboxID).Scan(&incarnationID, &ownerRef)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("get current sandbox audit identity: %w", err)
	}
	return strings.TrimSpace(incarnationID), strings.TrimSpace(ownerRef), nil
}

// NodeStorageRetirement is an operator's attestation that a node's storage was
// destroyed. It is the only thing besides an authenticated ACK that may
// discharge a deletion obligation owed to that node.
type NodeStorageRetirement struct {
	NodeID     string
	AttestedAt time.Time
	Actor      string
	Reason     string
	CreatedAt  time.Time
}

// PutNodeStorageRetirement records (or re-records) an attestation. Idempotent
// by node id: re-attesting moves attested_at forward, which widens the set of
// covered obligations to those that existed at the new attestation time and
// never narrows it.
func (s *Store) PutNodeStorageRetirement(ctx context.Context, nodeID, actor, reason string, attestedAt time.Time) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return errors.New("put node storage retirement: node id required")
	}
	if attestedAt.IsZero() {
		attestedAt = time.Now().UTC()
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO node_storage_retirements (node_id, attested_at, actor, reason, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			attested_at = MAX(node_storage_retirements.attested_at, excluded.attested_at),
			actor = excluded.actor,
			reason = excluded.reason
	`, nodeID, attestedAt.UTC(), strings.TrimSpace(actor), strings.TrimSpace(reason), now)
	if err != nil {
		return fmt.Errorf("put node storage retirement: %w", err)
	}
	return nil
}

// DeleteNodeStorageRetirement revokes an attestation. Called by an operator
// who attested in error, and automatically when a node with that id is alive
// again — a live node can ACK, so its obligations are real.
func (s *Store) DeleteNodeStorageRetirement(ctx context.Context, nodeID string) (bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM node_storage_retirements WHERE node_id = ?`, nodeID)
	if err != nil {
		return false, fmt.Errorf("delete node storage retirement: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, nil
	}
	return n > 0, nil
}

// ListNodeStorageRetirements returns every recorded attestation. The set is
// bounded by the number of nodes an operator has ever decommissioned, so it is
// read whole and cached by the caller for a maintenance tick.
func (s *Store) ListNodeStorageRetirements(ctx context.Context) ([]NodeStorageRetirement, error) {
	rows, err := s.rdb.QueryContext(ctx, `
		SELECT node_id, attested_at, actor, reason, created_at
		FROM node_storage_retirements ORDER BY node_id
	`)
	if err != nil {
		return nil, fmt.Errorf("list node storage retirements: %w", err)
	}
	defer rows.Close()
	out := make([]NodeStorageRetirement, 0, 8)
	for rows.Next() {
		var rec NodeStorageRetirement
		if err := rows.Scan(&rec.NodeID, &rec.AttestedAt, &rec.Actor, &rec.Reason, &rec.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan node storage retirement: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
