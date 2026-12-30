package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Schema versioning (plans/kubectl-style-cluster-ops.md §6.5, CEO D16).
//
// Every schema change is a numbered migration with an n1Safe flag. n1Safe
// means the migration only adds tables or columns the previous release
// ignores; a migration that rebuilds a table or rewrites, backfills or drops
// data is one-way. schema_migrations records each applied number with its
// flag, and that record is what makes an upgrade reversible:
//
//   - Open applies every n1Safe migration this build knows.
//   - A one-way migration numbered above legacyMigrationBaseline waits for
//     RunOneWayMigrations. The cluster calls it once the new version is
//     finalized; a single node with cluster mode off calls it right after
//     Open. Until then the previous release can still open the database, so
//     rolling a node back always works. Code that ships a one-way migration
//     must keep working on the old schema until it has run
//     (PendingOneWayMigrations says when).
//   - A build that finds an applied number it does not know refuses to open,
//     unless every such number is recorded as n1Safe: a newer build's
//     additive change that this one can ignore. One unknown one-way number
//     means the data has a shape this build has never seen.
//
// Migrations 1..legacyMigrationBaseline are the steps Open ran before this
// table existed. Each detects for itself whether it still has work to do
// (duplicate-column ALTERs, PRAGMA checks before a rebuild), and they still
// run at every open, exactly as before: the release that can be rolled back
// to knows nothing of schema_migrations and may write rows in the old way
// (backfillSnapshotOwners exists for that), and tests downgrade a table and
// reopen to prove a rebuild. They are recorded for the history only, and
// their n1Safe flag is informational: every build that reads this table
// knows them. They predate finalize gating, so their one-way steps keep
// running at open.
//
// To change the schema, append to newerSchemaMigrations with the next
// number. Never renumber, reorder or remove an entry: the number is what a
// database records.

// legacyMigrationBaseline is the last migration that predates
// schema_migrations. See legacySchemaMigrations.
const legacyMigrationBaseline = 12

// schemaMigration is one numbered schema change. Exactly one of applyTx and
// applyDB is set.
type schemaMigration struct {
	number int
	name   string
	n1Safe bool
	// applyTx runs inside the transaction that also records the number, so
	// the migration and its record commit together or not at all. Newer
	// migrations should use it.
	applyTx func(ctx context.Context, tx *sql.Tx) error
	// applyDB manages its own transactions (the legacy steps do, and some
	// need PRAGMAs a transaction cannot change). The record is written after
	// it returns, so a crash in between runs it again: it must detect that
	// its work is already done.
	applyDB func(db *sql.DB) error
}

// newerSchemaMigrations lists the migrations added after schema versioning,
// numbered from legacyMigrationBaseline+1.
var newerSchemaMigrations = []schemaMigration{
	// 13: moved_in_rows (moved_in_rows.go). A new table the previous release
	// never reads: safe at open.
	{number: 13, name: "moved_in_rows", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, createMovedInRowsTable)
		return err
	}},
	// 14: the netstats reading each sandbox's counters were last credited up
	// to (issue #69, see NetSeen). Added columns only, and their defaults are
	// what the previous release's rows mean: net_seen_pid 0 is "unknown", so
	// a row it writes is baselined exactly as it would baseline it. Safe at
	// open, and needs no backfill. The reading is kept as offsets from the
	// cumulative counters, so bytes the previous release credits after a
	// rollback move it too and are not counted again after the roll forward.
	// A database that has the columns without the record (its
	// schema_migrations table was lost) keeps them as they are.
	{number: 14, name: "sandbox_net_seen", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`ALTER TABLE sandboxes ADD COLUMN net_seen_pid INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE sandboxes ADD COLUMN net_seen_in_offset INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE sandboxes ADD COLUMN net_seen_out_offset INTEGER NOT NULL DEFAULT 0;`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
				return err
			}
		}
		return nil
	}},
	// 15: the SB_FIRECRACKER_NESTED_VIRT setting each template's snapshot
	// VM booted under ("off", "on"; see pkg/firecracker.NestedVirt), and the
	// snapshot checksum it was recorded with. A snapshot load restores the
	// CPU flags the VM saved, so a node loads a template's snapshot only
	// where the setting matches. Added columns only: the previous release
	// ignores them, and their default "" is what every older row means
	// (saved before the setting existed). Safe at open, no backfill. The
	// checksum covers a rollback: the previous release re-saves a snapshot
	// without touching either column, the checksums then differ, and
	// scanTemplate reads the record as unknown.
	{number: 15, name: "template_snapshot_nested_virt", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_nested_virt TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_nested_virt_checksum TEXT NOT NULL DEFAULT '';`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
				return err
			}
		}
		return nil
	}},
	// 16: how each sandbox's create started (models.Sandbox.Warm:
	// "snapshot", "parked", "none"; plans/security-gaps-m1-m4.md §11). An
	// added column only: the previous release never reads it, and its
	// default "" is what an older row means (not recorded). Safe at open,
	// no backfill. A database that has the column without the record keeps
	// it as it is.
	{number: 16, name: "sandbox_warm_start", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `ALTER TABLE sandboxes ADD COLUMN warm TEXT NOT NULL DEFAULT '';`)
		if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return err
		}
		return nil
	}},
	// 17: what a confidential sandbox's create got (models.Sandbox.
	// Confidential, as JSON: its guest's profile). Stored because a node's
	// settings can change after the create. An added column only: the
	// previous release never reads it, and its default "" is what an older
	// row means (not recorded). Safe at open, no backfill.
	{number: 17, name: "sandbox_confidential", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `ALTER TABLE sandboxes ADD COLUMN confidential_json TEXT NOT NULL DEFAULT '';`)
		if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return err
		}
		return nil
	}},
	// 18: each template snapshot's Firecracker snapshot format ("v9.0.0";
	// pkg/firecracker.SnapshotFormat) and the snapshot checksum it was
	// recorded for (plans/firecracker-v1.18-kvm.md §4.4). Added columns
	// only: the previous release ignores them, and their defaults are what
	// every older row means: format unknown (the start sweep asks the
	// binary once). Safe at open, no backfill. The checksum covers a
	// rollback, as for migration 15: the previous release saves a snapshot
	// again without touching the format, the checksums then differ, and
	// templateColumns reads the format as unknown.
	{number: 18, name: "template_snapshot_format", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_format TEXT NOT NULL DEFAULT '';`,
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_format_checksum TEXT NOT NULL DEFAULT '';`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
				return err
			}
		}
		return nil
	}},
	// 19: when each template's snapshot was last saved (its build, a
	// rebuild, or a save again, which leaves ready_at alone), and the
	// snapshot checksum the time was recorded for. A fresh boot of a stop
	// that recorded no disk layout trusts the template's row only when no
	// save came after the sandbox was made (internal/runtime/firecracker
	// kept_boot.go). Added columns only: the previous release ignores
	// them, and NULL is what every older row means (not recorded;
	// service.TemplateSnapshotSavedAt reads such a row from its file
	// names). Safe at open, no backfill. The checksum covers a rollback,
	// as for migration 15 and 18 (18, just above, is the template
	// snapshot format: plans/firecracker-v1.18-kvm.md §4.4).
	{number: 19, name: "template_snapshot_saved_at", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_saved_at DATETIME;`,
			`ALTER TABLE firecracker_templates ADD COLUMN snapshot_saved_checksum TEXT NOT NULL DEFAULT '';`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
				return err
			}
		}
		return nil
	}},
	// 20: what a stopped sandbox's snapshot format conversion puts back
	// when it stops the sandbox again (models.ConversionRestore, as JSON;
	// plans/firecracker-v1.18-kvm.md D10). NULL, the default, is what every
	// row means outside a conversion. An added nullable column only: the
	// previous release never reads it, and a node rolled back to it ignores
	// it. Safe at open, no backfill. Numbered 20, not 18: 18 is left to the
	// template-format change, built at the same time. Numbers need only
	// grow (validateSchemaMigrations); a database records each one it
	// applied, so the gap is harmless.
	{number: 20, name: "sandbox_conversion_restore", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `ALTER TABLE sandboxes ADD COLUMN conversion_restore TEXT;`)
		if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
			return err
		}
		return nil
	}},
	// 21: cutoff_journal (cell_holds.go), one row per sandbox a worker
	// made while its cell link was cut and the cell has not decided yet.
	// A new table the previous release never reads: safe at open. Empty
	// unless cut-off creates run, so the partial index on open rows is
	// empty too and the held-set load at open is one empty index probe.
	{number: 21, name: "cutoff_journal", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`CREATE TABLE IF NOT EXISTS cutoff_journal (
				sandbox_id TEXT NOT NULL,
				incarnation_id TEXT NOT NULL,
				record BLOB NOT NULL DEFAULT x'',
				generation TEXT NOT NULL DEFAULT '',
				state TEXT NOT NULL,
				outcome TEXT NOT NULL DEFAULT '',
				reason TEXT NOT NULL DEFAULT '',
				created_at DATETIME NOT NULL,
				updated_at DATETIME NOT NULL,
				PRIMARY KEY (sandbox_id, incarnation_id)
			);`,
			`CREATE INDEX IF NOT EXISTS idx_cutoff_journal_open ON cutoff_journal(sandbox_id) WHERE state IN ('pending', 'held', 'lost');`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		return nil
	}},
	{number: 22, name: "cell_generation", n1Safe: true, applyTx: createCellGenerationTable},
	{number: 23, name: "cell_generation_carry", n1Safe: true, applyTx: createCellGenerationCarryTables},
	// 24: restore_holds (restore_holds.go), the sandboxes a node held when
	// it confirmed a reset of the cell generation. Empty until a restore.
	{number: 24, name: "restore_holds", n1Safe: true, applyTx: createRestoreHoldsTable},
	// 25: an API token's first use and the token it renews (#2309, #2300;
	// api_tokens.go). Added columns only, and their defaults are what the
	// previous release's rows mean: never used, renews nothing. A previous
	// release ignores both, so after a rollback a successor is not marked
	// and its old token is not revoked until the roll forward, when its
	// next use marks it.
	{number: 25, name: "api_token_first_use", n1Safe: true, applyTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, stmt := range []string{
			`ALTER TABLE api_tokens ADD COLUMN first_used_at INTEGER NOT NULL DEFAULT 0;`,
			`ALTER TABLE api_tokens ADD COLUMN renewed_from TEXT NOT NULL DEFAULT '';`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
				return err
			}
		}
		return nil
	}},
	// 26: the action log's second record (action_log_commands.go): the
	// commands a remote cell sent this node, and a gateway's index of the
	// call ids its exporter wrote. New tables only; empty outside a remote
	// cell, and a previous release ignores them.
	{number: 26, name: "action_log_command_records", n1Safe: true, applyTx: createActionLogCommandTables},
	// 27: the command-call gates a remote cell's node has seen on, per cell
	// (action_log_command_gates.go, #2691). A new table only; empty outside
	// a remote cell, and a previous release ignores it.
	{number: 27, name: "cell_command_gate_latches", n1Safe: true, applyTx: createCellCommandGateLatchTable},
}

// ErrSchemaFromNewerRelease is Open's error for a database on which a newer
// sandboxd applied a one-way migration this build does not know.
var ErrSchemaFromNewerRelease = errors.New("store: database has one-way schema migrations from a newer sandboxd")

const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	number INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	n1_safe INTEGER NOT NULL,
	applied_at DATETIME NOT NULL
);`

// legacySchemaMigrations wraps the steps Open ran before schema versioning,
// in their original order and with their original errors. baseSchema is the
// CREATE ... IF NOT EXISTS list and columnMigrations the duplicate-tolerant
// ALTER list (which also holds the sandbox_env backfill); both stay inline in
// open so their history reads as it always has.
func legacySchemaMigrations(baseSchema, columnMigrations []string, secretCipher *secrets.Cipher) []schemaMigration {
	return []schemaMigration{
		{number: 1, name: "base_schema", n1Safe: true, applyDB: func(db *sql.DB) error {
			for _, stmt := range baseSchema {
				if _, err := db.Exec(stmt); err != nil {
					return fmt.Errorf("run schema statement: %w", err)
				}
			}
			return nil
		}},
		// One-way only because of the sandbox_env backfill among the ALTERs.
		{number: 2, name: "added_columns_and_env_backfill", applyDB: func(db *sql.DB) error {
			for _, stmt := range columnMigrations {
				if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column name") {
					return fmt.Errorf("apply schema migration %q: %w", stmt, err)
				}
			}
			return nil
		}},
		// The image-GC ledger predates engine awareness with `image` as its
		// sole primary key, and SQLite cannot widen a primary key in place.
		// Rebuild it once so a node that holds the same image under two
		// engines can carry a cleanup row for each.
		{number: 3, name: "pending_image_gc_engine_key", applyDB: migratePendingImageGCKey},
		// owner_ref is a compatibility column, so the per-owner name index
		// can only be built after the ALTERs in 2.
		{number: 4, name: "sandbox_name_index_per_owner", applyDB: migrateSandboxNameIndex},
		{number: 5, name: "snapshot_owner_backfill", applyDB: backfillSnapshotOwners},
		// Widen the snapshot primary key from (name) to (owner_ref, name) so
		// two tenants can hold a same-named snapshot and one cannot learn or
		// pre-claim another's names. Runs AFTER the owner backfill so
		// owner_ref is populated before it leads the key. SQLite cannot widen
		// a PK in place, so this rebuilds sandbox_snapshots and
		// snapshot_aliases (whose FK depends on it). A no-op once the
		// composite key is in place.
		{number: 6, name: "snapshot_owner_pk", applyDB: migrateSnapshotOwnerPK},
		{number: 7, name: "snapshot_push_queue_shape", n1Safe: true, applyDB: ensureSnapshotPushQueueShape},
		// Widen the WASM catalogue key from (id) to (owner_ref, id) so a
		// second tenant registering the same module bytes gets its own
		// digest-id row. Runs after 2, which adds owner_ref to pre-#724
		// tables.
		{number: 8, name: "wasm_module_owner_pk", applyDB: migrateWasmModuleOwnerPK},
		// Partial unique index on host_port (only enforced when host_port >
		// 0). This is the load-bearing primitive of the random-first
		// allocator: two concurrent ExposePort calls race to INSERT a
		// host_port row, and only one wins per port. SQLite's single writer
		// keeps the contest serialized. One-way: a constraint, not something
		// an older build can ignore.
		{number: 9, name: "exposed_ports_host_port_unique_index", applyDB: func(db *sql.DB) error {
			if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_exposed_ports_host_port ON exposed_ports(host_port) WHERE host_port > 0;`); err != nil {
				return fmt.Errorf("create exposed_ports host_port index: %w", err)
			}
			return nil
		}},
		{number: 10, name: "sandbox_lookup_indexes", n1Safe: true, applyDB: createSandboxLookupIndexes},
		{number: 11, name: "legacy_plaintext_secrets", applyDB: func(db *sql.DB) error {
			return migrateLegacyPlaintextSecrets(db, secretCipher)
		}},
		{number: 12, name: "env_binding", applyDB: func(db *sql.DB) error {
			return migrateEnvBinding(db, secretCipher)
		}},
	}
}

// createSandboxLookupIndexes builds the partial indexes over columns the
// ALTERs in migration 2 add.
func createSandboxLookupIndexes(db *sql.DB) error {
	for _, ix := range []struct{ ddl, what string }{
		// Keeps the auto-import reconciler scan O(pending), not
		// O(sandboxes). Steady-state count is zero so the index footprint is
		// negligible; spikes happen when AOCR is briefly unreachable.
		{`CREATE INDEX IF NOT EXISTS idx_sandboxes_auto_import_pending ON sandboxes(id) WHERE auto_import_pending = 1;`, "auto_import_pending"},
		// Same shape for the rollback-pending reconcile scan: zero rows in the
		// steady state, so every reconcile pass is one empty index probe.
		{`CREATE INDEX IF NOT EXISTS idx_sandboxes_rollback_pending ON sandboxes(id) WHERE rollback_pending = 1;`, "rollback_pending"},
		// The template GC and DELETE-template both call IsTemplateReferenced
		// (a SELECT 1 ... WHERE template_id = ? LIMIT 1), which becomes an
		// index probe instead of a table scan. The predicate keeps the index
		// empty for Docker sandboxes and for Firecracker sandboxes built from
		// ad-hoc images.
		{`CREATE INDEX IF NOT EXISTS idx_sandboxes_template_id ON sandboxes(template_id) WHERE template_id <> '';`, "template_id"},
		// WASM module GC checks whether any sandbox still references a
		// catalogue row by module_ref or module_digest.
		{`CREATE INDEX IF NOT EXISTS idx_sandboxes_module_ref ON sandboxes(module_ref) WHERE module_ref <> '';`, "module_ref"},
		{`CREATE INDEX IF NOT EXISTS idx_sandboxes_module_digest ON sandboxes(module_digest) WHERE module_digest <> '';`, "module_digest"},
		// The create-time check that a new id is not another sandbox's name
		// (see sandboxNameLookupIndexDDL). Open ran it right here before
		// schema versioning, so it stays in this legacy step rather than
		// becoming a newer migration.
		{sandboxNameLookupIndexDDL, "name lookup"},
	} {
		if _, err := db.Exec(ix.ddl); err != nil {
			return fmt.Errorf("create sandboxes %s index: %w", ix.what, err)
		}
	}
	return nil
}

// validateSchemaMigrations rejects a malformed migration list: a programming
// error, caught at the first open of a build that has it.
func validateSchemaMigrations(migrations []schemaMigration) error {
	prev := 0
	for _, m := range migrations {
		switch {
		case m.number <= prev:
			return fmt.Errorf("store: schema migration %d (%s) is not numbered after %d", m.number, m.name, prev)
		case m.name == "":
			return fmt.Errorf("store: schema migration %d has no name", m.number)
		case (m.applyTx == nil) == (m.applyDB == nil):
			return fmt.Errorf("store: schema migration %d (%s) must set exactly one of applyTx and applyDB", m.number, m.name)
		}
		prev = m.number
	}
	return nil
}

// migrateSchema brings db to this build's schema at open: it refuses a
// database a newer build made one-way changes to, then runs the legacy
// steps and every newer n1Safe migration not yet applied. Newer one-way
// migrations are left for RunOneWayMigrations.
func migrateSchema(db *sql.DB, migrations []schemaMigration) error {
	if err := validateSchemaMigrations(migrations); err != nil {
		return err
	}
	ctx := context.Background()
	// Read before writing anything, so a refused database is left exactly
	// as the newer build left it.
	applied, err := appliedSchemaMigrations(ctx, db)
	if err != nil {
		return err
	}
	if err := checkUnknownSchemaMigrations(applied, migrations); err != nil {
		return err
	}
	if _, err := db.Exec(schemaMigrationsDDL); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	for _, m := range migrations {
		if m.number <= legacyMigrationBaseline {
			if err := m.applyDB(db); err != nil {
				return err
			}
			if err := recordSchemaMigration(ctx, db, m); err != nil {
				return err
			}
			continue
		}
		if _, done := applied[m.number]; done || m.waitsForFinalize() {
			continue
		}
		if err := applySchemaMigration(ctx, db, m); err != nil {
			return err
		}
	}
	return nil
}

// RunOneWayMigrations applies this build's one-way migrations that have not
// run yet, in number order, each recorded as it commits. The cluster calls it
// after the leader commits the new active version (finalize), so a rollback
// before then finds the database the previous release can read; with cluster
// mode off, the daemon calls it right after Open. Safe to call again and
// from concurrent callers: applied migrations are skipped. On an error the
// migrations before the failed one stay applied and the next call resumes at
// the failed one.
func (s *Store) RunOneWayMigrations(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("store: not open")
	}
	s.schemaMu.Lock()
	defer s.schemaMu.Unlock()
	applied, err := appliedSchemaMigrations(ctx, s.db)
	if err != nil {
		return err
	}
	for _, m := range s.migrations {
		if _, done := applied[m.number]; done || !m.waitsForFinalize() {
			continue
		}
		if err := applySchemaMigration(ctx, s.db, m); err != nil {
			return err
		}
	}
	return nil
}

// PendingOneWayMigrations lists the one-way migrations this build knows that
// have not run on this database. Empty once RunOneWayMigrations has
// finished; a feature that needs one of them stays off until then.
func (s *Store) PendingOneWayMigrations(ctx context.Context) ([]int, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("store: not open")
	}
	applied, err := appliedSchemaMigrations(ctx, s.db)
	if err != nil {
		return nil, err
	}
	var pending []int
	for _, number := range oneWayNumbers(s.migrations) {
		if _, done := applied[number]; !done {
			pending = append(pending, number)
		}
	}
	return pending, nil
}

// AppliedOneWayMigrations lists the finalize-gated one-way migrations
// recorded on db, sorted: numbers above the legacy steps whose record says
// not n1Safe. It reads the record, not this build's list, so it also
// answers for a database a newer build migrated. The node upgrader
// compares a database with its backup through it: a number the backup
// lacks is a one-way change made since, which an older build that does
// not know it refuses (ErrSchemaFromNewerRelease).
func AppliedOneWayMigrations(ctx context.Context, db *sql.DB) ([]int, error) {
	applied, err := appliedSchemaMigrations(ctx, db)
	if err != nil {
		return nil, err
	}
	out := []int{}
	for number, n1Safe := range applied {
		if number > legacyMigrationBaseline && !n1Safe {
			out = append(out, number)
		}
	}
	slices.Sort(out)
	return out, nil
}

// OneWayMigrations lists the numbers of this build's one-way migrations
// that wait for finalize (newer than legacyMigrationBaseline and not
// n1Safe). release.json carries it as one_way_migrations.
func OneWayMigrations() []int {
	return oneWayNumbers(newerSchemaMigrations)
}

// oneWayNumbers lists the numbers in migrations that wait for finalize,
// never nil.
func oneWayNumbers(migrations []schemaMigration) []int {
	nums := []int{}
	for _, m := range migrations {
		if m.waitsForFinalize() {
			nums = append(nums, m.number)
		}
	}
	return nums
}

// waitsForFinalize reports whether m runs only through RunOneWayMigrations:
// one-way and newer than the legacy steps, whose one-way work still runs at
// open.
func (m schemaMigration) waitsForFinalize() bool {
	return m.number > legacyMigrationBaseline && !m.n1Safe
}

// appliedSchemaMigrations reads schema_migrations as number -> n1_safe. A
// database from before schema versioning has no table and reads as empty.
func appliedSchemaMigrations(ctx context.Context, db *sql.DB) (map[int]bool, error) {
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')`).Scan(&exists); err != nil {
		return nil, fmt.Errorf("inspect schema_migrations: %w", err)
	}
	applied := map[int]bool{}
	if !exists {
		return applied, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT number, n1_safe FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var number int
		var n1Safe bool
		if err := rows.Scan(&number, &n1Safe); err != nil {
			return nil, fmt.Errorf("scan schema_migrations: %w", err)
		}
		applied[number] = n1Safe
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schema_migrations: %w", err)
	}
	return applied, nil
}

// checkUnknownSchemaMigrations refuses applied numbers this build does not
// know, unless every one of them is n1Safe.
func checkUnknownSchemaMigrations(applied map[int]bool, migrations []schemaMigration) error {
	known := make(map[int]struct{}, len(migrations))
	highest := 0
	for _, m := range migrations {
		known[m.number] = struct{}{}
		highest = max(highest, m.number)
	}
	var oneWay []int
	for number, n1Safe := range applied {
		if _, ok := known[number]; !ok && !n1Safe {
			oneWay = append(oneWay, number)
		}
	}
	if len(oneWay) == 0 {
		return nil
	}
	slices.Sort(oneWay)
	return fmt.Errorf("%w: migration(s) %v are applied and this build knows migrations up to %d only; run that newer sandboxd (or a later one), or restore the database backup taken before the upgrade",
		ErrSchemaFromNewerRelease, oneWay, highest)
}

// applySchemaMigration runs one newer migration and records it.
func applySchemaMigration(ctx context.Context, db *sql.DB, m schemaMigration) error {
	if m.applyDB != nil {
		if err := m.applyDB(db); err != nil {
			return fmt.Errorf("schema migration %d (%s): %w", m.number, m.name, err)
		}
		return recordSchemaMigration(ctx, db, m)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("schema migration %d (%s): begin: %w", m.number, m.name, err)
	}
	defer tx.Rollback()
	if err := m.applyTx(ctx, tx); err != nil {
		return fmt.Errorf("schema migration %d (%s): %w", m.number, m.name, err)
	}
	if err := recordSchemaMigration(ctx, tx, m); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("schema migration %d (%s): commit: %w", m.number, m.name, err)
	}
	return nil
}

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// recordSchemaMigration records m as applied. INSERT OR IGNORE keeps the
// first applied_at of a legacy step that runs at every open.
func recordSchemaMigration(ctx context.Context, exec sqlExecer, m schemaMigration) error {
	if _, err := exec.ExecContext(ctx,
		`INSERT OR IGNORE INTO schema_migrations (number, name, n1_safe, applied_at) VALUES (?, ?, ?, ?)`,
		m.number, m.name, m.n1Safe, time.Now().UTC()); err != nil {
		return fmt.Errorf("record schema migration %d (%s): %w", m.number, m.name, err)
	}
	return nil
}
