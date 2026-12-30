package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/secrets"
)

// sealedStore is a database with two sandboxes, each with every sealed
// column, and one cluster secret.
func sealedStore(t *testing.T) (*Store, string, *secrets.Cipher) {
	t.Helper()
	ctx := context.Background()
	k0, err := secrets.NewServerKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: k0, Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := OpenWithSecretCipher(path, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, id := range []string{"sb-a", "sb-b"} {
		sb := testSandbox(id, nil)
		sb.AuditIncarnationID = "inc-" + id
		sb.ToolboxEnabled = true
		sb.ToolboxToken = "tok-" + id
		sb.RegistryAuthSealed, _ = c.Encrypt([]byte(`{"server":"r"}`))
		if err := st.Create(ctx, sb); err != nil {
			t.Fatal(err)
		}
		env, _ := c.EncryptWithAAD([]byte(`{"K":"v"}`), secrets.EnvAAD(id, sb.AuditIncarnationID))
		if err := st.PutEnv(ctx, id, env); err != nil {
			t.Fatal(err)
		}
		mounts, _ := c.Encrypt([]byte(`{"mounts":[]}`))
		if err := st.PutMounts(ctx, id, mounts); err != nil {
			t.Fatal(err)
		}
	}
	b := secrets.SealBinding{SandboxID: "sb-a", IncarnationID: "inc-sb-a", Ref: secrets.FormatRef("sb-a", "inc-sb-a", 1), Version: 1, Generation: 1}
	sealed, err := secrets.SealRawEnvelopeBound(c, []byte(`{"env":{"K":"v"}}`), []string{"n1"}, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutClusterSecret(ctx, ClusterSecretRecord{Ref: b.Ref, SandboxID: "sb-a", Version: 1, Recipients: []string{"n1"}, SealedPayload: sealed, SealGeneration: 1}); err != nil {
		t.Fatal(err)
	}
	return st, path, c
}

// TestSealedReader: a restored database (closed, no -wal) is read without
// a byte of the folder changing; a running server's (open, with a -wal)
// is read with its latest commits.
func TestSealedReader(t *testing.T) {
	ctx := context.Background()
	st, path, c := sealedStore(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("a closed store left its -wal: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dirBefore, _ := os.ReadDir(filepath.Dir(path))

	r, err := OpenSealedReader(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, col := range SealedColumns {
		rows, err := r.ListSealedRows(ctx, col, "", 10)
		if err != nil || len(rows) != 2 {
			t.Fatalf("%s: %d rows, %v", col, len(rows), err)
		}
		for _, row := range rows {
			if _, _, err := c.OpenWithKeyID(row.Sealed, row.AAD); err != nil {
				t.Fatalf("%s %s: %v", col, row.SandboxID, err)
			}
		}
	}
	secretsRows, err := r.ListClusterSecretsBatch(ctx, "", 10)
	if err != nil || len(secretsRows) != 1 {
		t.Fatalf("cluster secrets: %d, %v", len(secretsRows), err)
	}
	if err := secrets.CheckLocalEnvelope(secretsRows[0].SealedPayload, c); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	dirAfter, _ := os.ReadDir(filepath.Dir(path))
	if !bytes.Equal(before, after) || len(dirAfter) != len(dirBefore) {
		t.Fatalf("the read changed the folder: %v, was %v", dirAfter, dirBefore)
	}

	// Read only, it works from a folder nobody may write.
	if os.Geteuid() != 0 {
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		ro, err := OpenSealedReader(path)
		if err != nil {
			t.Fatalf("a read-only folder: %v", err)
		}
		if rows, err := ro.ListSealedRows(ctx, SealedEnv, "", 10); err != nil || len(rows) != 2 {
			t.Fatalf("a read-only folder: %d rows, %v", len(rows), err)
		}
		ro.Close()
		_ = os.Chmod(dir, 0o700)
	}

	// A running server's database: its -wal holds the newest commit.
	live, err := OpenWithSecretCipher(path, c)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	sb := testSandbox("sb-c", nil)
	sb.RegistryAuthSealed, _ = c.Encrypt([]byte(`{"server":"r"}`))
	if err := live.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatalf("the open store has no -wal: %v", err)
	}
	r2, err := OpenSealedReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if rows, err := r2.ListSealedRows(ctx, SealedRegistryAuth, "", 10); err != nil || len(rows) != 3 {
		t.Fatalf("a live database: %d rows, %v", len(rows), err)
	}
}

func TestOpenSealedReaderRefusals(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenSealedReader(filepath.Join(dir, "none.db")); err == nil {
		t.Fatal("opened a missing database")
	}
	if _, err := os.Stat(filepath.Join(dir, "none.db")); !os.IsNotExist(err) {
		t.Fatal("the open made the database")
	}
	junk := filepath.Join(dir, "junk.db")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("not sqlite "), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := OpenSealedReader(junk); err == nil {
		_, lerr := r.ListSealedRows(context.Background(), SealedEnv, "", 1)
		r.Close()
		if lerr == nil {
			t.Fatal("read a file that is not a database")
		}
	}
	// A path that needs escaping in a file: URI still names the file.
	odd := filepath.Join(dir, "a b#d%.db")
	st, err := Open(odd)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	r, err := OpenSealedReader(odd)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.ListClusterSecretsBatch(context.Background(), "", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a b")); !os.IsNotExist(err) {
		t.Fatal("the open made another file")
	}
}

// A database whose latest commits are still in its -wal file, on a folder
// it may not write and with no -shm file: SQLite reads a -wal only through
// a -shm it would have to make. The open fails there and says so: reading
// the main file alone would miss the commits. A restored disk has no -wal
// (a backup's database is one file), so a drill's read-only volume never
// meets this. On a folder it may write, the same two files read in full.
func TestOpenSealedReaderWithAWALOnAReadOnlyFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes in any folder")
	}
	ctx := context.Background()
	st, path, _ := sealedStore(t)
	dir := filepath.Join(t.TempDir(), "copy")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"", "-wal"} {
		raw, err := os.ReadFile(path + f)
		if err != nil || (f == "-wal" && len(raw) == 0) {
			t.Fatalf("%s: %d bytes, %v", f, len(raw), err)
		}
		if err := os.WriteFile(filepath.Join(dir, "state.db"+f), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	copied := filepath.Join(dir, "state.db")

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	r, err := OpenSealedReader(copied)
	if err == nil {
		r.Close()
		t.Fatal("opened a -wal with no -shm in a read-only folder")
	}
	if !strings.Contains(err.Error(), "state.db-wal") || !strings.Contains(err.Error(), "-shm") {
		t.Fatalf("err = %v, want it to name the -wal and the -shm", err)
	}

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err = OpenSealedReader(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if rows, err := r.ListSealedRows(ctx, SealedColumns[0], "", 10); err != nil || len(rows) != 2 {
		t.Fatalf("%d rows, %v: the -wal's commits were not read", len(rows), err)
	}
}
