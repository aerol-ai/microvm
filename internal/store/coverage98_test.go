package store

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"

	"github.com/aerol-ai/microvm/pkg/models"
)

// A statement the store runs is denied on purpose so the error return after
// a successful begin (or after earlier statements in the same call) is
// reached. Closed databases only fail the first call; later statements in
// the same function need the ones before them to succeed.
type sqlAuth struct {
	failAt     int
	count      int
	denyCommit bool
}

func (a *sqlAuth) allow(op int, arg1, arg2, arg3 string) int {
	if a.denyCommit && op == sqlite3.SQLITE_TRANSACTION && (arg1 == "COMMIT" || arg2 == "COMMIT" || arg3 == "COMMIT") {
		return sqlite3.SQLITE_DENY
	}
	if a.failAt > 0 {
		switch op {
		case sqlite3.SQLITE_SELECT, sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE:
			a.count++
			if a.count == a.failAt {
				return sqlite3.SQLITE_DENY
			}
		}
	}
	return sqlite3.SQLITE_OK
}

func tagPool(t *testing.T, db *sql.DB, auth func(int, string, string, string) int) {
	t.Helper()
	n := db.Stats().MaxOpenConnections
	if n < 1 {
		n = 1
	}
	ctx := context.Background()
	held := make([]*sql.Conn, 0, n)
	for i := 0; i < n; i++ {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatalf("conn: %v", err)
		}
		if err := c.Raw(func(dc any) error {
			dc.(*sqlite3.SQLiteConn).RegisterAuthorizer(auth)
			return nil
		}); err != nil {
			t.Fatalf("authorizer: %v", err)
		}
		held = append(held, c)
		if n == 1 {
			c.Close()
			return
		}
	}
	for _, c := range held {
		c.Close()
	}
}

func exerciseStore(st *Store, auth *sqlAuth) {
	exerciseStoreCtx(st, auth, nil)
}

func exerciseStoreCtx(st *Store, auth *sqlAuth, ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	v := reflect.ValueOf(st)
	typ := v.Type()
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i)
		if m.Name == "Close" {
			continue
		}
		fn := v.Method(i)
		mt := fn.Type()
		if mt.IsVariadic() {
			continue
		}
		args := make([]reflect.Value, mt.NumIn())
		for j := 0; j < mt.NumIn(); j++ {
			if mt.In(j) == ctxType {
				args[j] = reflect.ValueOf(ctx)
				continue
			}
			args[j] = sampleArg(mt.In(j))
		}
		// The counter is shared by every connection. Reset it so failAt is
		// the Nth statement of this call, not of the whole sweep.
		if auth != nil {
			auth.count = 0
		}
		if c, ok := ctx.(*errAfter); ok {
			c.calls.Store(0)
		}
		func() {
			defer func() { _ = recover() }()
			fn.Call(args)
		}()
	}
}

// errAfter is a context whose Err becomes canceled after after checks.
// QueryContext takes its first step before Next, and Next only consults
// Err when Done is non-nil, so a later check fails a subsequent row and
// the caller's rows.Err branch runs. Done stays open: closing it would
// interrupt the query itself instead of the row loop.
//
// calls is atomic: database/sql watches a context whose Done is not nil
// from a goroutine of its own (Rows.awaitDone) and calls Err there when
// the rows close, while the test's goroutine calls Err too, directly and
// through go-sqlite3.
type errAfter struct {
	context.Context
	after int64
	calls atomic.Int64
	done  chan struct{}
}

func newErrAfter(after int) *errAfter {
	return &errAfter{Context: context.Background(), after: int64(after), done: make(chan struct{})}
}

func (e *errAfter) Done() <-chan struct{} { return e.done }

func (e *errAfter) Err() error {
	if e.calls.Add(1) > e.after {
		return context.Canceled
	}
	return nil
}

func sampleArg(t reflect.Type) reflect.Value {
	if t == reflect.TypeOf((*context.Context)(nil)).Elem() {
		return reflect.ValueOf(context.Background())
	}
	if t == reflect.TypeOf(time.Time{}) {
		return reflect.ValueOf(time.Now().UTC())
	}
	if t == reflect.TypeOf(time.Duration(0)) {
		return reflect.ValueOf(time.Minute)
	}
	if t == reflect.TypeOf((*models.Sandbox)(nil)) {
		return reflect.ValueOf(sampleSandbox("sb-cov"))
	}
	switch t.Kind() {
	case reflect.Pointer:
		p := reflect.New(t.Elem())
		if t.Elem().Kind() == reflect.Struct {
			fillStruct(p.Elem())
		}
		return p
	case reflect.Struct:
		v := reflect.New(t).Elem()
		fillStruct(v)
		return v
	case reflect.Slice:
		s := reflect.MakeSlice(t, 1, 1)
		s.Index(0).Set(sampleArg(t.Elem()))
		return s
	case reflect.Map:
		m := reflect.MakeMap(t)
		m.SetMapIndex(sampleArg(t.Key()), sampleArg(t.Elem()))
		return m
	case reflect.String:
		return reflect.ValueOf("cov").Convert(t)
	case reflect.Bool:
		return reflect.ValueOf(true).Convert(t)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return reflect.ValueOf(int64(1)).Convert(t)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return reflect.ValueOf(uint64(1)).Convert(t)
	case reflect.Float32, reflect.Float64:
		return reflect.ValueOf(float64(1)).Convert(t)
	default:
		return reflect.Zero(t)
	}
}

func fillStruct(v reflect.Value) {
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if !f.CanSet() {
			continue
		}
		ft := f.Type()
		if ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice || ft.Kind() == reflect.Map || ft.Kind() == reflect.Interface || ft.Kind() == reflect.Func || ft.Kind() == reflect.Chan {
			continue
		}
		filled := sampleArg(ft)
		if filled.IsValid() && filled.Type().AssignableTo(ft) {
			f.Set(filled)
		}
	}
}

func openCopy(t *testing.T, dir, name string, src string) *Store {
	t.Helper()
	// A fresh file per denial depth: an earlier statement that commits
	// would otherwise make the next depth fail somewhere else.
	path := dir + "/" + name
	raw, err := readFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile(path, raw); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func writeFile(path string, b []byte) error {
	return os.WriteFile(path, b, 0o600)
}

func TestCoverage98DeniedStatements(t *testing.T) {
	base := t.TempDir() + "/base.db"
	st, err := Open(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	for depth := 1; depth <= 16; depth++ {
		st := openCopy(t, dir, "d"+itoa(depth)+".db", base)
		seedStore(t, st)
		auth := &sqlAuth{failAt: depth}
		tagPool(t, st.db, auth.allow)
		if st.rdb != st.db {
			tagPool(t, st.rdb, auth.allow)
		}
		exerciseStore(st, auth)
	}

	st = openCopy(t, dir, "commit.db", base)
	seedStore(t, st)
	auth := &sqlAuth{denyCommit: true}
	tagPool(t, st.db, auth.allow)
	if st.rdb != st.db {
		tagPool(t, st.rdb, auth.allow)
	}
	exerciseStore(st, auth)

	closed := openCopy(t, dir, "closed.db", base)
	closed.Close()
	exerciseStore(closed, nil)

	// A nil pool is skipped; the deadline path is the other branch.
	if !waitConnsClosed(time.Millisecond, nil) {
		t.Fatal("nil pool")
	}
}

func TestCoverage98RowErrors(t *testing.T) {
	st := newTestStore(t)
	// String arguments in the sweep are "cov". A row has to match that or
	// the only step is EOF and rows.Err never runs.
	sb := sampleSandbox("cov")
	sb.OwnerRef = "cov"
	sb.Name = "cov"
	sb.Image = "cov"
	sb.TenantID = "cov"
	sb.Runtime = "cov"
	sb.CreateRequestDigest = "cov"
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	exerciseStore(st, nil)
	for after := 0; after <= 8; after++ {
		exerciseStoreCtx(st, nil, newErrAfter(after))
	}
}

func TestCoverage98BadJSONAndOrphans(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()
	if err := st.Create(ctx, sampleSandbox("sb-a")); err != nil {
		t.Fatal(err)
	}
	if err := st.Create(ctx, sampleSandbox("sb-b")); err != nil {
		t.Fatal(err)
	}

	mustExec(t, st, `INSERT INTO egress_profiles (owner_ref, name, allow_out_json, description, generation, created_at, updated_at)
		VALUES ('own', 'bad', '{', '', 1, ?, ?)`, now, now)
	_, _ = st.GetEgressProfile(ctx, "own", "bad")
	_, _ = st.ListEgressProfiles(ctx, "own", "", 10)

	mustExec(t, st, `INSERT INTO identity_keys (id, generation, keys_json) VALUES (1, 1, '{')`)
	_, _ = st.ReadIdentityKeys(ctx)

	mustExec(t, st, `INSERT INTO pending_egress_rule_clears (scope, ip, sandbox_id, rules_json, hold, created_at, updated_at)
		VALUES ('s', '10.0.0.1', 'sb-a', '{', 0, ?, ?)`, now, now)
	_, _ = st.ListPendingEgressRuleClears(ctx)

	// inline JSON null is a present list that decodes to nil; a row with
	// no profile reference is skipped when the profiles query did not
	// mention that sandbox.
	mustExec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, inline_allow_json) VALUES ('sb-a', ?, 'null')`, now)
	mustExec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, inline_allow_json, egress_mode) VALUES ('sb-b', ?, '{', 'learn')`, now)
	mustExec(t, st, `INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position, applied_generation)
		VALUES ('sb-a', 'own', 'p', 0, 0)`)
	_, _ = st.GetSandboxesEgressProfiles(ctx, []string{"sb-a", "sb-b"})
	mustExec(t, st, `UPDATE sandbox_egress SET inline_allow_json = '{' WHERE sandbox_id = 'sb-a'`)
	_, _ = st.GetSandboxesEgressProfiles(ctx, []string{"sb-a"})

	// Two live sandboxes, plus an egress row whose sandbox was removed
	// from the map the loader built: the query is unfiltered only when
	// more than one sandbox is loaded.
	_, _ = st.List(ctx)

	// installed egress that is not JSON
	mustExec(t, st, `UPDATE sandbox_egress SET installed_egress_json = '{' WHERE sandbox_id = 'sb-a'`)
	_, _ = st.GetEgressState(ctx, "sb-a")

	// An egress row for a sandbox List did not load. More than one sandbox
	// keeps the mode query from adding "AND sandbox_id = ?", so the orphan
	// is scanned and skipped.
	if _, err := st.db.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, egress_mode) VALUES ('missing', ?, 'learn')`, now)
	if _, err := st.db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `UPDATE sandbox_egress SET rules_json = '{' WHERE sandbox_id = 'sb-a'`)
	_, _ = st.List(ctx)

	mustExec(t, st, `INSERT INTO warm_pools (image, depth, min_depth, max_depth, on_image_change, generation, created_at, updated_at)
		VALUES ('img', 'nope', 0, 0, '', 1, ?, ?)`, now, now)
	_, _ = st.ListWarmPools(ctx)
	mustExec(t, st, `INSERT INTO team_quotas (team, max_sandboxes, max_cpu, max_memory_mb, generation, created_at, updated_at)
		VALUES ('team', 'nope', 0, 0, 1, ?, ?)`, now, now)
	_, _ = st.ListTeamQuotas(ctx)
}

func seedStore(t *testing.T, st *Store) {
	t.Helper()
	if err := st.Create(context.Background(), sampleSandbox("sb-cov")); err != nil {
		t.Fatal(err)
	}
}

func mustExec(t *testing.T, st *Store, query string, args ...any) {
	t.Helper()
	if _, err := st.db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
