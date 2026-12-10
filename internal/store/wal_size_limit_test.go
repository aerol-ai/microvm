package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/pkg/secrets"
	sqlite3 "github.com/mattn/go-sqlite3"
)

// SB_DB_WAL_SIZE_LIMIT (WithWALSizeLimit): PRAGMA journal_size_limit on the
// writer, so the WAL is cut back after a checkpoint and later commits go to
// the end of the file instead of over old pages that may no longer be in
// the page cache. Off unless set: without it the store opens as before.

// walLimitStore opens a store in its own folder with opts, with a cipher
// (sampleSandbox has env), and returns it with its WAL's path.
func walLimitStore(t *testing.T, opts ...Option) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	st, err := OpenWithSecretCipher(path, nil, opts...)
	if err != nil {
		t.Fatalf("OpenWithSecretCipher: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cipher, err := secrets.NewCipher("", filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	st.SetSecretCipher(cipher)
	return st, path + "-wal"
}

func journalSizeLimit(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(`PRAGMA journal_size_limit`).Scan(&n); err != nil {
		t.Fatalf("PRAGMA journal_size_limit: %v", err)
	}
	return n
}

func walBytes(t *testing.T, wal string) int64 {
	t.Helper()
	fi, err := os.Stat(wal)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// fillWAL makes sandbox rows until the WAL file is at least size bytes. A
// count of rows would not do: with a limit set, an automatic checkpoint
// (every 1,000 frames, Open's migrations included) cuts the file back
// somewhere in the middle.
func fillWAL(t *testing.T, st *Store, wal string, size int64) {
	t.Helper()
	for i := 0; walBytes(t, wal) < size; i++ {
		if i == 5000 {
			t.Fatalf("the WAL is still %d bytes after %d rows, want %d", walBytes(t, wal), i, size)
		}
		if err := st.Create(context.Background(), sampleSandbox(fmt.Sprintf("sb-fill-%05d", i))); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
}

// checkpointWAL copies every WAL frame into the database, so the writer's
// next commit starts the WAL again from its first frame: the commit that
// cuts the file back when a limit is set.
func checkpointWAL(t *testing.T, st *Store) {
	t.Helper()
	var busy, logFrames, done int
	if err := st.db.QueryRow(`PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logFrames, &done); err != nil {
		t.Fatalf("wal_checkpoint: %v", err)
	}
	if busy != 0 || logFrames != done {
		t.Fatalf("wal_checkpoint: busy %d, %d of %d frames copied; want every frame", busy, done, logFrames)
	}
}

// The writer has the limit on every connection its pool opens, not just the
// first, and the read pool keeps SQLite's default: it never commits, so it
// never cuts the WAL.
func TestWALSizeLimitOnEveryWriterConnection(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []Option
		want int64
	}{
		{name: "unset keeps SQLite's default", want: -1},
		{name: "0", opts: []Option{WithWALSizeLimit(0)}, want: 0},
		{name: "1 MiB", opts: []Option{WithWALSizeLimit(1 << 20)}, want: 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := walLimitStore(t, tc.opts...)
			if got := journalSizeLimit(t, st.db); got != tc.want {
				t.Fatalf("writer journal_size_limit = %d, want %d", got, tc.want)
			}
			// Close the idle writer connection, so the next query opens a
			// new one, as database/sql does after a broken connection.
			st.db.SetMaxIdleConns(0)
			st.db.SetMaxIdleConns(1)
			if closed := st.db.Stats().MaxIdleClosed; closed != 1 {
				t.Fatalf("closed %d idle writer connections, want 1", closed)
			}
			if got := journalSizeLimit(t, st.db); got != tc.want {
				t.Fatalf("a new writer connection has journal_size_limit = %d, want %d", got, tc.want)
			}
			if got := journalSizeLimit(t, st.rdb); got != -1 {
				t.Fatalf("read pool journal_size_limit = %d, want SQLite's default -1", got)
			}
			// The writer is still go-sqlite3's driver to database/sql.
			if _, ok := st.db.Driver().(*sqlite3.SQLiteDriver); !ok {
				t.Fatalf("writer driver is %T, want *sqlite3.SQLiteDriver", st.db.Driver())
			}
			// The store still writes and reads.
			if err := st.Create(context.Background(), sampleSandbox("sb-limit-rw")); err != nil {
				t.Fatal(err)
			}
			if _, err := st.Get(context.Background(), "sb-limit-rw"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// After a checkpoint, the next commit cuts the WAL back to the limit (never
// below that commit's own frames). Without a limit the file keeps its
// largest size and the commit goes over its start.
func TestWALSizeLimitCutsTheWALBack(t *testing.T) {
	const walHeader, frame = 32, 24 + 4096
	for _, tc := range []struct {
		name string
		opts []Option
		// check judges the WAL's size after the commit, given its size
		// before the checkpoint.
		check func(size, before int64) bool
		want  string
	}{
		{name: "unset", check: func(size, before int64) bool { return size == before }, want: "the size it had before"},
		{name: "0", opts: []Option{WithWALSizeLimit(0)},
			check: func(size, _ int64) bool { return size > walHeader && size < 64<<10 && (size-walHeader)%frame == 0 },
			want:  "the one commit's frames"},
		{name: "64 KiB", opts: []Option{WithWALSizeLimit(64 << 10)}, check: func(size, _ int64) bool { return size == 64<<10 }, want: "64 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, wal := walLimitStore(t, tc.opts...)
			fillWAL(t, st, wal, 256<<10)
			before := walBytes(t, wal)
			checkpointWAL(t, st)
			if err := st.Create(context.Background(), sampleSandbox("sb-after")); err != nil {
				t.Fatal(err)
			}
			if size := walBytes(t, wal); !tc.check(size, before) {
				t.Fatalf("the WAL is %d bytes after the checkpoint and one commit (%d before); want %s", size, before, tc.want)
			}
			if _, err := st.Get(context.Background(), "sb-after"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
