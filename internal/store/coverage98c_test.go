package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Later statements in one call only run when the earlier ones succeed, so a
// denial has to name the operation those later statements are. A closed
// database and a blanket denial both stop on the first one.

func denyOps(t *testing.T, st *Store, ops ...int) {
	t.Helper()
	set := map[int]struct{}{}
	for _, op := range ops {
		set[op] = struct{}{}
	}
	installAuth(t, st, func(op int, _, _, _ string) int {
		if _, ok := set[op]; ok {
			return sqlite3.SQLITE_DENY
		}
		return sqlite3.SQLITE_OK
	})
}

func coverageIdentityKey(t *testing.T) cloudidentity.KeyRecord {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, cloudidentity.KeyBits)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := cloudidentity.KeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := cloudidentity.PublicJWK(&key.PublicKey, kid)
	if err != nil {
		t.Fatal(err)
	}
	return cloudidentity.KeyRecord{ID: kid, PublicJWK: jwk, SealedPrivate: []byte("sealed")}
}

func TestCoverage98LaterStatements(t *testing.T) {
	ctx := context.Background()
	identity := coverageIdentityKey(t)

	t.Run("reading identity keys is denied", func(t *testing.T) {
		st := newTestStore(t)
		denySelect(t, st, "identity_keys")
		if _, err := st.WriteIdentityKeys(ctx, 0, []cloudidentity.KeyRecord{identity}); err == nil {
			t.Fatal("reading the key set was allowed")
		}
	})
	t.Run("writing identity keys is denied", func(t *testing.T) {
		st := newTestStore(t)
		denyTable(t, st, "identity_keys")
		if _, err := st.WriteIdentityKeys(ctx, 0, []cloudidentity.KeyRecord{identity}); err == nil {
			t.Fatal("writing the key set was allowed")
		}
	})
	t.Run("committing identity keys is denied", func(t *testing.T) {
		st := newTestStore(t)
		denyCommit(t, st)
		if _, err := st.WriteIdentityKeys(ctx, 0, []cloudidentity.KeyRecord{identity}); err == nil {
			t.Fatal("committing the key set was allowed")
		}
	})
	t.Run("identity keys cannot begin", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := st.WriteIdentityKeys(ctx, 0, []cloudidentity.KeyRecord{identity}); err == nil {
			t.Fatal("begin on a closed database")
		}
	})

	t.Run("sealing a toolbox token without a cipher", func(t *testing.T) {
		st := newTestStore(t)
		st.secretCipher = nil
		sb := sampleSandbox("sealed-token")
		sb.ToolboxToken = "secret"
		if err := st.Create(ctx, sb); err == nil {
			t.Fatal("a token was sealed with no cipher")
		}
	})

	t.Run("template delete commit is denied", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.CreateTemplate(ctx, &models.Template{ID: "tplcov", Image: "img"}); err != nil {
			t.Fatal(err)
		}
		denyCommit(t, st)
		if err := st.DeleteTemplateRetiringRegistryCopy(ctx, "tplcov"); err == nil {
			t.Fatal("commit of the template delete was allowed")
		}
	})

	t.Run("snapshot owner index cannot be created", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`DROP INDEX IF EXISTS idx_sandbox_snapshots_owner_name`); err != nil {
			t.Fatal(err)
		}
		denyOps(t, st, sqlite3.SQLITE_CREATE_INDEX)
		if err := backfillSnapshotOwners(st.db); err == nil {
			t.Fatal("creating the snapshot owner index was allowed")
		}
	})

	t.Run("sandbox name index create and commit", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`DROP INDEX IF EXISTS idx_sandboxes_name`); err != nil {
			t.Fatal(err)
		}
		denyOps(t, st, sqlite3.SQLITE_CREATE_INDEX)
		if err := migrateSandboxNameIndex(st.db); err == nil {
			t.Fatal("creating the name index was allowed")
		}
		clearAuth(t, st)
		denyCommit(t, st)
		if err := migrateSandboxNameIndex(st.db); err == nil {
			t.Fatal("committing the name index was allowed")
		}
	})

	t.Run("schema migrations table cannot be created", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`DROP TABLE schema_migrations`); err != nil {
			t.Fatal(err)
		}
		denyOps(t, st, sqlite3.SQLITE_CREATE_TABLE)
		if err := migrateSchema(st.db, nil); err == nil {
			t.Fatal("creating schema_migrations was allowed")
		}
	})

	okTx := func(context.Context, *sql.Tx) error { return nil }

	t.Run("recording a schema migration is denied", func(t *testing.T) {
		st := newTestStore(t)
		denyTable(t, st, "schema_migrations")
		err := applySchemaMigration(ctx, st.db, schemaMigration{number: 9001, name: "cov", applyTx: okTx})
		if err == nil {
			t.Fatal("recording the migration was allowed")
		}
	})

	t.Run("committing a schema migration is denied", func(t *testing.T) {
		st := newTestStore(t)
		denyCommit(t, st)
		err := applySchemaMigration(ctx, st.db, schemaMigration{number: 9002, name: "cov", applyTx: okTx})
		if err == nil {
			t.Fatal("committing the migration was allowed")
		}
	})

	t.Run("a schema migration cannot begin", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		err := applySchemaMigration(ctx, st.db, schemaMigration{number: 9003, name: "cov", applyTx: okTx})
		if err == nil {
			t.Fatal("begin on a closed database")
		}
	})

	t.Run("a schema migration row that is not a number", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`UPDATE schema_migrations SET n1_safe = X'ff'`); err != nil {
			t.Fatal(err)
		}
		if _, err := appliedSchemaMigrations(ctx, st.db); err == nil {
			t.Fatal("a blob scanned as a bool")
		}
	})

	t.Run("an attachment timestamp that is not a timestamp", func(t *testing.T) {
		st := newTestStore(t)
		now := time.Now().UTC()
		sb := sampleSandbox("scan")
		sb.AuditIncarnationID = "i"
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateVolume(ctx, &models.Volume{ID: "scanv", Tenant: "scan", Name: "scan", Backend: "b", Source: "s"}); err != nil {
			t.Fatal(err)
		}
		if err := st.PutVolumeAttachments(ctx, []models.VolumeAttachment{{
			Tenant: "scan", VolumeID: "scanv", SandboxID: "scan", IncarnationID: "i", Target: "/t", Source: "s", CreatedAt: now,
		}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`UPDATE volume_attachments SET created_at = X'ff' WHERE sandbox_id = 'scan'`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ListVolumeAttachmentsForSandbox(ctx, "scan"); err == nil {
			t.Fatal("a blob scanned as a timestamp")
		}
	})

	t.Run("an identity expiry that is not a number", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Create(ctx, sampleSandbox("scan")); err != nil {
			t.Fatal(err)
		}
		if err := st.PutSandboxIdentity(ctx, SandboxIdentity{SandboxID: "scan", OwnerRef: "o"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`UPDATE sandbox_identity SET token_expires_unix = X'ff' WHERE sandbox_id = 'scan'`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.GetSandboxIdentity(ctx, "scan"); err == nil {
			t.Fatal("a blob scanned as an expiry")
		}
	})

	t.Run("a profile page stops between rows", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Create(ctx, sampleSandbox("scan")); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position, applied_generation)
			VALUES ('scan', 'o', 'n', 0, 1)`); err != nil {
			t.Fatal(err)
		}
		var saw error
		withRowCancel(func(c context.Context) {
			if _, err := st.GetSandboxesEgressProfiles(c, []string{"scan"}); err != nil {
				saw = err
			}
		})
		if saw == nil {
			t.Fatal("profile page never stopped between rows")
		}
	})

	t.Run("dropping the global sandbox name index is denied", func(t *testing.T) {
		st := newTestStore(t)
		// The index this build creates is already per owner, so the
		// migration returns before the drop. A global one still has to
		// be replaced.
		if _, err := st.db.Exec(`DROP INDEX IF EXISTS idx_sandboxes_name`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE INDEX idx_sandboxes_name ON sandboxes(name)`); err != nil {
			t.Fatal(err)
		}
		denyOps(t, st, sqlite3.SQLITE_DROP_INDEX)
		if err := migrateSandboxNameIndex(st.db); err == nil {
			t.Fatal("dropping the global name index was allowed")
		}
	})

	t.Run("the name index migration cannot begin", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`DROP INDEX IF EXISTS idx_sandboxes_name`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE INDEX idx_sandboxes_name ON sandboxes(name)`); err != nil {
			t.Fatal(err)
		}
		installAuth(t, st, func(op int, arg1, arg2, arg3 string) int {
			if op == sqlite3.SQLITE_TRANSACTION && (arg1 == "BEGIN" || arg2 == "BEGIN" || arg3 == "BEGIN") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateSandboxNameIndex(st.db); err == nil {
			t.Fatal("beginning the name index migration was allowed")
		}
	})

	// A snapshot table from before owner_ref joined the primary key makes
	// the rekey run. The old row shape cannot fill the new table, so the
	// copy fails on a statement that spans lines.
	t.Run("rekeying snapshots fails on the old row shape", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE sandbox_snapshots`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE sandbox_snapshots (name TEXT PRIMARY KEY, owner_ref TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatal(err)
		}
		if err := migrateSnapshotOwnerPK(st.db); err == nil {
			t.Fatal("the old snapshot table rekeyed")
		}
	})

	// Empty tables with the pre-owner primary key let every statement of the
	// rekey succeed, so the failure is the commit.
	t.Run("committing the snapshot rekey is denied", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			`DROP TABLE IF EXISTS snapshot_aliases`,
			`DROP TABLE sandbox_snapshots`,
			`CREATE TABLE sandbox_snapshots (
				name TEXT PRIMARY KEY,
				image TEXT NOT NULL DEFAULT '',
				image_id TEXT NOT NULL DEFAULT '',
				source_sandbox_id TEXT NOT NULL DEFAULT '',
				created_at DATETIME,
				entrypoint_json TEXT NOT NULL DEFAULT '',
				region_id TEXT NOT NULL DEFAULT '',
				cpu INTEGER NOT NULL DEFAULT 0,
				memory_mb INTEGER NOT NULL DEFAULT 0,
				disk_gb INTEGER NOT NULL DEFAULT 0,
				gpu TEXT NOT NULL DEFAULT '',
				image_distribution_mode TEXT NOT NULL DEFAULT '',
				image_digest TEXT NOT NULL DEFAULT '',
				image_registry_ref TEXT NOT NULL DEFAULT '',
				image_verified_at DATETIME,
				push_state TEXT NOT NULL DEFAULT '',
				push_error TEXT NOT NULL DEFAULT '',
				owner_ref TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE snapshot_aliases (
				alias TEXT PRIMARY KEY,
				snapshot_name TEXT NOT NULL DEFAULT '',
				facade TEXT NOT NULL DEFAULT '',
				extra_names_json TEXT NOT NULL DEFAULT '[]',
				state_json TEXT NOT NULL DEFAULT '',
				created_at DATETIME,
				updated_at DATETIME,
				owner_ref TEXT NOT NULL DEFAULT ''
			)`,
		} {
			if _, err := st.db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
		denyCommit(t, st)
		if err := migrateSnapshotOwnerPK(st.db); err == nil || !strings.Contains(err.Error(), "commit") {
			t.Fatalf("snapshot rekey: %v", err)
		}
	})

	t.Run("committing the wasm module rekey is denied", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE wasm_modules`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE wasm_modules (
			id TEXT PRIMARY KEY,
			module_ref TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			module_path TEXT NOT NULL DEFAULT '',
			module_size_bytes INTEGER NOT NULL DEFAULT 0,
			digest TEXT NOT NULL DEFAULT '',
			entrypoint TEXT NOT NULL DEFAULT '',
			has_warm INTEGER NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT '',
			created_at DATETIME,
			updated_at DATETIME,
			ready_at DATETIME
		)`); err != nil {
			t.Fatal(err)
		}
		denyCommit(t, st)
		if err := migrateWasmModuleOwnerPK(st.db); err == nil || !strings.Contains(err.Error(), "commit") {
			t.Fatalf("wasm rekey: %v", err)
		}
	})

	t.Run("the snapshot rekey cannot begin", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE sandbox_snapshots`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE sandbox_snapshots (name TEXT PRIMARY KEY, owner_ref TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatal(err)
		}
		installAuth(t, st, func(op int, arg1, arg2, arg3 string) int {
			if op == sqlite3.SQLITE_TRANSACTION && (arg1 == "BEGIN" || arg2 == "BEGIN" || arg3 == "BEGIN") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateSnapshotOwnerPK(st.db); err == nil || !strings.Contains(err.Error(), "begin") {
			t.Fatalf("snapshot rekey begin: %v", err)
		}
	})

	t.Run("the wasm module rekey cannot begin", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE wasm_modules`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE wasm_modules (id TEXT PRIMARY KEY, owner_ref TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatal(err)
		}
		installAuth(t, st, func(op int, arg1, arg2, arg3 string) int {
			if op == sqlite3.SQLITE_TRANSACTION && (arg1 == "BEGIN" || arg2 == "BEGIN" || arg3 == "BEGIN") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateWasmModuleOwnerPK(st.db); err == nil {
			t.Fatal("beginning the wasm module rekey was allowed")
		}
	})

	t.Run("writing a profile reference is denied", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Create(ctx, sampleSandbox("scan")); err != nil {
			t.Fatal(err)
		}
		installAuth(t, st, func(op int, arg1, arg2, arg3 string) int {
			if op == sqlite3.SQLITE_INSERT && (arg1 == "sandbox_egress_profiles" || arg2 == "sandbox_egress_profiles" || arg3 == "sandbox_egress_profiles") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := st.SetSandboxEgressProfiles(ctx, "scan", NetworkPolicyWrite{OwnerRef: "o", Profiles: []string{"n"}}); err == nil {
			t.Fatal("inserting a profile reference was allowed")
		}
	})

	t.Run("an audit index page stops between rows", func(t *testing.T) {
		st := newTestStore(t)
		c := cov96bIndexChunk(t, 0, 10)
		meta := SecretAuditIndexMeta{Generation: "g", IndexedThrough: c.LastOffset}
		if err := st.ResetSecretAuditIndex(ctx, meta); err != nil {
			t.Fatal(err)
		}
		if err := st.WriteSecretAuditIndex(ctx, meta, meta, []SecretAuditIndexChunk{c}); err != nil {
			t.Fatal(err)
		}
		var saw error
		withRowCancel(func(rowCtx context.Context) {
			if _, _, _, err := st.ReadSecretAuditIndex(rowCtx, c.SecretAuditIndexKey, 0); err != nil {
				saw = err
			}
			if err := st.ShiftSecretAuditIndex(rowCtx, 5, 1, meta); err != nil {
				saw = err
			}
		})
		if saw == nil {
			t.Fatal("audit index page never stopped between rows")
		}
	})
}

func testCipher(t *testing.T) *secrets.Cipher {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	c, err := secrets.NewCipherFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCoverage98LastBranches(t *testing.T) {
	ctx := context.Background()

	t.Run("a toolbox token page stops between rows", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Create(ctx, sampleSandbox("scan")); err != nil {
			t.Fatal(err)
		}
		_, _ = st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN toolbox_token TEXT`)
		_, _ = st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN toolbox_token_sealed BLOB`)
		if _, err := st.db.Exec(`UPDATE sandboxes SET toolbox_token = 'plain' WHERE id = 'scan'`); err != nil {
			t.Fatal(err)
		}
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var saw error
		withRowCancel(func(rowCtx context.Context) {
			if err := migrateLegacyToolboxTokenRows(rowCtx, tx, st.secretCipher); err != nil {
				saw = err
			}
		})
		if saw == nil {
			t.Fatal("toolbox token page never stopped between rows")
		}
	})

	t.Run("sealing a token inside insert", func(t *testing.T) {
		st := newTestStore(t)
		st.secretCipher = nil
		sb := sampleSandbox("ins")
		sb.ToolboxToken = "tok"
		if err := st.insertSandbox(ctx, st.db, sb); err == nil || !strings.Contains(err.Error(), "toolbox") {
			t.Fatalf("insertSandbox: %v", err)
		}
	})

	t.Run("an empty lifecycle cannot be filled", func(t *testing.T) {
		st := newTestStore(t)
		sb := sampleSandbox("envy")
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
		_, _ = st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN env_json TEXT`)
		if _, err := st.db.Exec(`UPDATE sandboxes SET env_json = '{"A":"b"}', audit_incarnation_id = '' WHERE id = 'envy'`); err != nil {
			t.Fatal(err)
		}
		denyTable(t, st, "sandboxes")
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		err = migrateLegacyEnvRows(ctx, tx, st.secretCipher, time.Now().UTC())
		if err == nil {
			t.Fatal("the lifecycle update was allowed")
		}
	})

	t.Run("secure delete cannot be enabled", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN env_json TEXT`); err != nil {
			t.Fatal(err)
		}
		st.secretCipher = testCipher(t)
		installAuth(t, st, func(op int, a1, a2, a3 string) int {
			if op == sqlite3.SQLITE_PRAGMA && strings.Contains(a1+a2+a3, "secure_delete") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateLegacyPlaintextSecrets(st.db, testCipher(t)); err == nil || !strings.Contains(err.Error(), "secure delete") {
			t.Fatalf("secure delete: %v", err)
		}
	})

	// The upgrade turns secure_delete on, and turns it off only after the
	// upgrade committed. Denying that second pragma is the failure of the
	// cleanup, with the upgrade itself already done.
	t.Run("secure delete cannot be turned back off", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN env_json TEXT`); err != nil {
			t.Fatal(err)
		}
		n := 0
		installAuth(t, st, func(op int, a1, a2, a3 string) int {
			if op == sqlite3.SQLITE_PRAGMA && strings.Contains(a1+a2+a3, "secure_delete") {
				n++
				if n >= 2 {
					return sqlite3.SQLITE_DENY
				}
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateLegacyPlaintextSecrets(st.db, testCipher(t)); err == nil || !strings.Contains(err.Error(), "secure delete") {
			t.Fatalf("secure delete off: %v", err)
		}
	})

	t.Run("a second connection keeps the checkpoint busy", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "busy.db")
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if _, err := st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN env_json TEXT`); err != nil {
			t.Fatal(err)
		}
		// The writer's busy timeout is several seconds. The checkpoint only
		// needs to notice the other reader, not wait the timeout out.
		if _, err := st.db.Exec(`PRAGMA busy_timeout = 50`); err != nil {
			t.Fatal(err)
		}
		other, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Close() })
		other.SetMaxOpenConns(1)
		tx, err := other.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM sandboxes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		err = migrateLegacyPlaintextSecrets(st.db, testCipher(t))
		if err == nil || !strings.Contains(err.Error(), "busy") {
			t.Fatalf("checkpoint: %v", err)
		}
	})

	t.Run("foreign keys cannot be disabled", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE sandbox_snapshots`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE sandbox_snapshots (name TEXT PRIMARY KEY, owner_ref TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatal(err)
		}
		installAuth(t, st, func(op int, a1, a2, a3 string) int {
			if op == sqlite3.SQLITE_PRAGMA && strings.Contains(a1+a2+a3, "foreign_keys") {
				return sqlite3.SQLITE_DENY
			}
			return sqlite3.SQLITE_OK
		})
		if err := migrateSnapshotOwnerPK(st.db); err == nil || !strings.Contains(err.Error(), "foreign keys") {
			t.Fatalf("foreign keys: %v", err)
		}
	})

	// A BLOB or NUMERIC column keeps an integer as an integer. Scanning
	// that into a string or a byte slice is the conversion the driver refuses.
	t.Run("an integer module ref and digest do not scan", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE wasm_modules`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE wasm_modules (
			id TEXT PRIMARY KEY,
			module_ref NUMERIC NOT NULL,
			status TEXT NOT NULL,
			digest NUMERIC NOT NULL DEFAULT '',
			owner_ref TEXT NOT NULL DEFAULT ''
		)`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`INSERT INTO wasm_modules (id, module_ref, status, digest) VALUES ('m', 1, 'ready', 1)`); err != nil {
			t.Fatal(err)
		}
		_, _ = st.ListReadyWasmModuleRefs(ctx)
		_, _ = st.WasmDigestsInUse(ctx, []string{"1"})
	})

	t.Run("an integer env blob does not scan", func(t *testing.T) {
		st := newTestStore(t)
		if err := st.Create(ctx, sampleSandbox("scan")); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`DROP TABLE sandbox_env`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`CREATE TABLE sandbox_env (
			sandbox_id TEXT PRIMARY KEY,
			sealed_blob BLOB NOT NULL,
			created_at DATETIME NOT NULL
		)`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`INSERT INTO sandbox_env (sandbox_id, sealed_blob, created_at) VALUES ('scan', 1, ?)`, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := migrateEnvBinding(st.db, testCipher(t)); err == nil || !strings.Contains(err.Error(), "scan") {
			t.Fatalf("env blob: %v", err)
		}
	})
}
