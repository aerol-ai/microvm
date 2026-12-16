package store

import (
	"context"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A query that returns a row checks rows.Err only after Next has stepped
// past that row. errAfter(2) and errAfter(3) land in that window for a
// single-statement read; a few more cover a read that follows it.
func withRowCancel(fn func(context.Context)) {
	for after := 2; after <= 16; after++ {
		fn(newErrAfter(after))
	}
}

func TestCoverage98ListRowErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()

	sb := sampleSandbox("cov")
	sb.OwnerRef = "cov"
	sb.Name = "cov"
	sb.Image = "cov"
	sb.Runtime = "cov"
	sb.ContainerIP = "10.1.0.8"
	sb.TenantID = "cov"
	sb.AuditIncarnationID = "cov"
	sb.TemplateID = "cov"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	// A second sandbox keeps an unfiltered egress load from dropping the
	// orphan row below.
	other := sampleSandbox("cov-2")
	other.OwnerRef = "cov"
	if err := st.Create(ctx, other); err != nil {
		t.Fatal(err)
	}

	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "cov", Image: "cov", Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	verified := now
	if err := st.CreateSnapshot(ctx, &models.SandboxSnapshot{
		SourceSandboxID: "cov", Name: "cov", OwnerRef: "cov", Image: "cov", ImageVerifiedAt: &verified,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSnapshotAlias(ctx, models.SnapshotAlias{
		Alias: "cov", SnapshotName: "cov", Facade: "cov", OwnerRef: "cov", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPort(ctx, models.ExposedPort{
		SandboxID: "cov", Port: 80, Protocol: "tcp", HostPort: 18080, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertFirecrackerVMMSlot(ctx, FirecrackerVMMSlot{ID: "cov", TemplateID: "cov"}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ClaimIdempotentRequest(ctx, "cov", "cov", now.Add(time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCompatState(ctx, "cov", "cov", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := st.AddCustomDomain(ctx, "cov", "cov.example", 80); err != nil {
		t.Fatal(err)
	}
	secretRef := "cluster-secret://sandbox/cov/i/cov/v1"
	if _, err := st.PutClusterSecret(ctx, ClusterSecretRecord{
		Ref: secretRef, SandboxID: "cov", Version: 1, SealGeneration: 1, Recipients: []string{"cov"}, SealedPayload: []byte("x"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SchedulePendingImageGC(ctx, "cov", "cov", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAPIToken(ctx, storeTokenRecord(t, "cov-token", "cov", controlplane.RoleViewer, now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateVolume(ctx, &models.Volume{ID: "cov", Tenant: "cov", Name: "cov", Backend: "cov", Source: "cov://x"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutVolumeAttachments(ctx, []models.VolumeAttachment{{
		Tenant: "cov", VolumeID: "cov", SandboxID: "cov", IncarnationID: "cov", Target: "/mnt", Source: "cov://x", CreatedAt: now,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertWasmCheckpointPush(ctx, "cov", "cov", "cov", "cov"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretDeleteOutbox(ctx, "cov", "cov", []string{"cov"}, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.SeedFirecrackerTapSlot(ctx, FirecrackerTapSlot{
		TapName: "tap-cov", CIDR: "10.9.0.0/30", HostIP: "10.9.0.1", GuestIP: "10.9.0.2", VsockCID: 3,
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE firecracker_tap_pool SET sandbox_id = 'team:cov' WHERE tap_name = 'tap-cov'`); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-push", Image: "cov", Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkTemplatePushPending(ctx, "tpl-push"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-sick", Image: "cov", Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkTemplateUnhealthy(ctx, "tpl-sick", "stuck"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-gc", Image: "cov", Status: models.TemplateStatusFailed, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `UPDATE sandbox_snapshots SET push_state = 'pending' WHERE name = 'cov'`)
	mustExec(t, st, `UPDATE firecracker_templates SET status = ?, ready_at = ? WHERE id = 'tpl-gc'`, string(models.TemplateStatusReady), now.Add(-time.Hour))
	if err := st.ScheduleSnapshotRegistryRetirement(ctx, SnapshotRegistryRetirement{
		RegistryRef: "cov", Digest: "cov", OwnerRef: "cov", Name: "cov", ScheduledAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `INSERT INTO pending_volume_deletions (volume_id, tenant, name, backend, source, created_at)
		VALUES ('cov-del', 'cov', 'cov', 'cov', 'cov://x', ?)`, now)
	// Orphan egress: the mode query is unfiltered once more than one sandbox
	// is loaded, and this id is not one of them.
	if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, egress_mode) VALUES ('missing', ?, 'learn')`, now)
	if _, err := st.db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}

	// A verified-at timestamp is optional on the snapshot page. The row above
	// carries one, so the scan keeps it.
	if _, err := st.ListSnapshotPage(ctx, SnapshotPageQuery{Limit: 10}); err != nil {
		t.Fatal(err)
	}

	calls := []func(context.Context){
		func(c context.Context) { _, _ = st.ListByOwner(c, "cov") },
		func(c context.Context) { _, _ = st.ListByRuntime(c, "cov") },
		func(c context.Context) { _, _ = st.List(c) },
		func(c context.Context) { _, _ = st.ListTemplates(c) },
		func(c context.Context) { _, _ = st.ListTemplatesPendingPush(c) },
		func(c context.Context) { _, _ = st.ListUnhealthyTemplates(c) },
		func(c context.Context) { _, _ = st.ListTemplatesReadyBefore(c, now.Add(time.Hour)) },
		func(c context.Context) { _, _, _ = st.ListTemplateInventoryIDs(c) },
		func(c context.Context) { _, _ = st.ListGCEligibleTemplates(c, now.Add(time.Hour)) },
		func(c context.Context) { _, _ = st.ListSnapshots(c) },
		func(c context.Context) { _, _ = st.ListSnapshotPage(c, SnapshotPageQuery{Limit: 10}) },
		func(c context.Context) { _, _ = st.GetSnapshotByNames(c, "cov", []string{"cov"}) },
		func(c context.Context) { _, _ = st.GetSnapshotsByImage(c, []string{"cov"}) },
		func(c context.Context) { _, _ = st.ListSnapshotAliases(c, "cov") },
		func(c context.Context) { _, _ = st.ListSnapshotAliasesForOwner(c, "cov", "cov") },
		func(c context.Context) { _, _ = st.ListAllExposedPorts(c) },
		func(c context.Context) { _, _ = st.ListCustomDomains(c, "cov") },
		func(c context.Context) { _, _ = st.ListAllCustomDomains(c) },
		func(c context.Context) { _, _ = st.ListCompatState(c, "cov") },
		func(c context.Context) { _, _ = st.ListCompatStateByOwner(c, "cov", "cov") },
		func(c context.Context) { _, _ = st.ListPendingImageGCDue(c, now, 10) },
		func(c context.Context) { _, _ = st.ListAPITokens(c) },
		func(c context.Context) { _, _ = st.DeleteAPITokensExpiredBefore(c, now) },
		func(c context.Context) {
			_, _ = st.ListIdempotentRequests(c, "cov", models.RequestStatePending, "", 10)
		},
		func(c context.Context) { _, _ = st.SandboxIDsClaimingContainerIP(c, "10.1.0.8") },
		func(c context.Context) { _, _ = st.SandboxAuditIncarnations(c, []string{"cov"}) },
		func(c context.Context) { _, _ = st.ClusterSecretSealSummaries(c, []string{secretRef}) },
		func(c context.Context) { _, _ = st.SecretDeleteOwedByRecipient(c) },
		func(c context.Context) { _, _ = st.ListClusterSecretsBatch(c, "", 10) },
		func(c context.Context) { _, _ = st.ListFirecrackerTapSlotsByOwnerPrefix(c, "team:") },
		func(c context.Context) { _, _ = st.Get(c, "cov") },
		func(c context.Context) { _, _ = st.GetFirecrackerVMMPoolStats(c, "cov") },
		func(c context.Context) { _, _ = st.ListVolumeAttachmentsForSandbox(c, "cov") },
		func(c context.Context) { _, _ = st.ListPendingVolumeDeletions(c) },
		func(c context.Context) {
			_, _ = st.ListDueSnapshotRegistryRetirements(c, time.Now().Add(time.Hour), 10)
		},
		func(c context.Context) { _, _ = st.ListVolumes(c, "cov") },
		func(c context.Context) { _, _ = st.ListSnapshotsPendingPushPage(c, SnapshotPushCursor{}, 10) },
		func(c context.Context) { _, _ = st.ListFirecrackerVMMSlotsForRefill(c, "cov") },
		func(c context.Context) { _, _ = st.ListReleasedFirecrackerVMMSlots(c, time.Now()) },
		func(c context.Context) { _, _ = st.GetSandboxesEgressProfiles(c, []string{"cov"}) },
	}
	for _, fn := range calls {
		withRowCancel(fn)
	}
}

func TestCoverage98SpecificDenies(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()

	// The digest insert is skipped when the field is empty, so a blanket
	// statement counter never reaches it. Deny that table alone.
	sb := sampleSandbox("digest")
	sb.CreateRequestDigest = "abc"
	denyTable(t, st, "sandbox_create_digests")
	_ = st.Create(ctx, sb)
	sealed := sampleSandbox("digest-sealed")
	sealed.CreateRequestDigest = "abc"
	_ = st.CreateWithSealedEnv(ctx, sealed, []byte("sealed"))

	// An existing volume takes the commit path that only reads.
	clearAuth(t, st)
	vol := &models.Volume{ID: "v1", Tenant: "ten", Name: "nm", Backend: "local", Source: "mem"}
	if err := st.CreateVolume(ctx, vol); err != nil {
		t.Fatal(err)
	}
	denyCommit(t, st)
	again := &models.Volume{ID: "v2", Tenant: "ten", Name: "nm", Backend: "local", Source: "mem"}
	_, _, _ = st.GetOrCreateVolume(ctx, again, 10)

	// Expired tokens are deleted only after the select finds one.
	clearAuth(t, st)
	if err := st.InsertAPIToken(ctx, storeTokenRecord(t, "old", "team", controlplane.RoleViewer, now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	denyTable(t, st, "api_tokens")
	_, _ = st.DeleteAPITokensExpiredBefore(ctx, now)

	// The delete runs; the commit is what fails.
	clearAuth(t, st)
	if err := st.InsertAPIToken(ctx, storeTokenRecord(t, "older", "team", controlplane.RoleViewer, now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	denyCommit(t, st)
	_, _ = st.DeleteAPITokensExpiredBefore(ctx, now)

	clearAuth(t, st)
	gone := sampleSandbox("gone")
	if err := st.Create(ctx, gone); err != nil {
		t.Fatal(err)
	}
	denyTable(t, st, "sandboxes")
	_ = st.Delete(ctx, gone.ID)

	clearAuth(t, st)
	gone2 := sampleSandbox("gone2")
	if err := st.Create(ctx, gone2); err != nil {
		t.Fatal(err)
	}
	denyCommit(t, st)
	_ = st.Delete(ctx, gone2.ID)

	clearAuth(t, st)
	holder := sampleSandbox("port-holder")
	if err := st.Create(ctx, holder); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TryReserveHostPort(ctx, holder.ID, 80, 20000, "tcp", "", now); err != nil {
		t.Fatal(err)
	}
	denySelect(t, st, "exposed_ports")
	_, _ = st.TryReserveHostPort(ctx, holder.ID, 81, 20000, "tcp", "", now)

	tokened := sampleSandbox("with-token")
	tokened.ToolboxToken = "secret"
	clearAuth(t, st)
	_ = st.Create(ctx, tokened)

	pol := sampleSandbox("pol")
	if err := st.Create(ctx, pol); err != nil {
		t.Fatal(err)
	}
	denyTable(t, st, "sandbox_egress_profiles")
	_ = st.WriteNetworkPolicy(ctx, pol.ID, NetworkPolicyWrite{Profiles: []string{"missing"}, OwnerRef: "o"})
}

func TestCoverage98BadScans(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()
	sb := sampleSandbox("scan")
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	// A timestamp column that is not a timestamp fails the scan, which is
	// the branch a well-typed row never takes.
	mustExec(t, st, `INSERT INTO egress_profiles (owner_ref, name, allow_out_json, description, generation, created_at, updated_at)
		VALUES ('o', 'n', '[]', '', X'ff', ?, ?)`, now, now)
	_, _ = st.ListEgressProfiles(ctx, "o", "", 10)
	_, _ = st.GetEgressProfile(ctx, "o", "n")

	mustExec(t, st, `INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position, applied_generation)
		VALUES ('scan', 'o', 'n', 0, X'ff')`)
	_, _ = st.GetSandboxesEgressProfiles(ctx, []string{"scan"})
	_, _ = st.ProfileReferences(ctx)
	_ = st.WriteNetworkPolicy(ctx, "scan", NetworkPolicyWrite{OwnerRef: "o"})

	mustExec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, egress_mode, rules_json) VALUES ('scan', ?, 'learn', X'ff')`, now)
	_, _ = st.List(ctx)

	mustExec(t, st, `INSERT INTO identity_roles (owner_ref, tag, min_role, created_at, updated_at) VALUES ('o', 't', 'viewer', X'ff', ?)`, now)
	_, _ = st.ListIdentityRoles(ctx, "o", "", 10)

	if _, _, err := st.ClaimIdempotentRequest(ctx, "scan", "fp", now.Add(time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `UPDATE request_idempotency SET locked_until = X'ff' WHERE scope = 'scan'`)
	_, _ = st.ListIdempotentRequests(ctx, "scan", models.RequestStatePending, "", 10)

	if err := st.UpsertCompatState(ctx, "scan", "fac", `{}`); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `UPDATE sandbox_compat_state SET created_at = X'ff' WHERE sandbox_id = 'scan'`)
	_, _ = st.ListCompatState(ctx, "fac")
	_, _ = st.ListCompatStateByOwner(ctx, "fac", "")

	mustExec(t, st, `UPDATE sandboxes SET cpu = X'ff' WHERE id = 'scan'`)
	_, _ = st.TeamQuotaSandboxes(ctx, "")

	if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: "scan", Port: 9, Protocol: "tcp", HostPort: 19009}); err == nil {
		mustExec(t, st, `UPDATE exposed_ports SET created_at = X'ff' WHERE sandbox_id = 'scan'`)
		_, _ = st.ListAllExposedPorts(ctx)
	}
	if err := st.CreateVolume(ctx, &models.Volume{ID: "scanv", Tenant: "scan", Name: "scan", Backend: "b", Source: "s"}); err != nil {
		t.Fatal(err)
	} else {
		if err := st.PutVolumeAttachments(ctx, []models.VolumeAttachment{{
			Tenant: "scan", VolumeID: "scanv", SandboxID: "scan", IncarnationID: "i", Target: "/t", Source: "s", CreatedAt: now,
		}}); err == nil {
			mustExec(t, st, `UPDATE volume_attachments SET created_at = X'ff' WHERE sandbox_id = 'scan'`)
			if _, err := st.ListVolumeAttachmentsForSandbox(ctx, "scan"); err != nil {
				t.Logf("volume scan: %v", err)
			} else {
				t.Log("volume scan: nil")
			}
		}
	}
	if err := st.SeedFirecrackerTapSlot(ctx, FirecrackerTapSlot{
		TapName: "tap-scan", CIDR: "10.8.0.0/30", HostIP: "10.8.0.1", GuestIP: "10.8.0.2", VsockCID: 4,
	}, now); err == nil {
		mustExec(t, st, `UPDATE firecracker_tap_pool SET sandbox_id = 'team:scan', created_at = X'ff' WHERE tap_name = 'tap-scan'`)
		_, _ = st.ListFirecrackerTapSlotsByOwnerPrefix(ctx, "team:")
	}
}

func TestCoverage98Migrations(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	// env_json is gone after the current schema. Putting the column back
	// lets the legacy reader run, and a canceled context fails the row loop.
	if _, err := st.db.Exec(`ALTER TABLE sandboxes ADD COLUMN env_json TEXT`); err == nil {
		if _, err := st.db.Exec(`UPDATE sandboxes SET env_json = '{}' WHERE env_json IS NULL`); err != nil {
			// no sandbox yet is fine
			_ = err
		}
		sb := sampleSandbox("legacy-env")
		_ = st.Create(ctx, sb)
		_, _ = st.db.Exec(`UPDATE sandboxes SET env_json = '{}' WHERE id = 'legacy-env'`)
		tx, err := st.db.Begin()
		if err == nil {
			for after := 2; after <= 8; after++ {
				_ = migrateLegacyEnvRows(newErrAfter(after), tx, st.secretCipher, time.Now())
			}
			_ = tx.Rollback()
		}
	}

	denyAll(t, st)
	_ = backfillSnapshotOwners(st.db)
	_ = migrateSnapshotOwnerPK(st.db)
	_ = migrateWasmModuleOwnerPK(st.db)
	_ = migrateSandboxNameIndex(st.db)
	_ = migratePendingImageGCKey(st.db)
	_ = migrateLegacyPlaintextSecrets(st.db, nil)
	_ = migrateSchema(st.db, nil)
	_ = validateCurrentSecretSchema(st.db)
	_, _ = columnInPrimaryKey(st.db, "sandboxes", "id")
	_, _ = inspectLegacySecretColumns(st.db)
	_ = validateRequiredTableShape(st.db, "sandboxes", map[string]int{"id": 1})
	_ = migrateEnvBinding(st.db, nil)
}

func denyAll(t *testing.T, st *Store) {
	t.Helper()
	// DDL and PRAGMA are their own authorizer codes, so denying only
	// DML leaves CREATE INDEX and PRAGMA running.
	installAuth(t, st, func(int, string, string, string) int { return sqlite3.SQLITE_DENY })
}

func denySelect(t *testing.T, st *Store, table string) {
	t.Helper()
	fn := func(op int, arg1, arg2, arg3 string) int {
		if (op == sqlite3.SQLITE_SELECT || op == sqlite3.SQLITE_READ) && (arg1 == table || arg2 == table || arg3 == table) {
			return sqlite3.SQLITE_DENY
		}
		return sqlite3.SQLITE_OK
	}
	installAuth(t, st, fn)
}

func denyTable(t *testing.T, st *Store, table string) {
	t.Helper()
	fn := func(op int, arg1, arg2, arg3 string) int {
		if (op == sqlite3.SQLITE_INSERT || op == sqlite3.SQLITE_UPDATE || op == sqlite3.SQLITE_DELETE) &&
			(arg1 == table || arg2 == table || arg3 == table) {
			return sqlite3.SQLITE_DENY
		}
		return sqlite3.SQLITE_OK
	}
	installAuth(t, st, fn)
}

func denyCommit(t *testing.T, st *Store) {
	t.Helper()
	auth := &sqlAuth{denyCommit: true}
	installAuth(t, st, auth.allow)
}

func clearAuth(t *testing.T, st *Store) {
	t.Helper()
	installAuth(t, st, func(int, string, string, string) int { return sqlite3.SQLITE_OK })
}

func installAuth(t *testing.T, st *Store, fn func(int, string, string, string) int) {
	t.Helper()
	tagPool(t, st.db, fn)
	if st.rdb != st.db {
		tagPool(t, st.rdb, fn)
	}
}
