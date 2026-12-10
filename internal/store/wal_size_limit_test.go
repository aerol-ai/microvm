package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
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

// registeredSQLiteDriver is the driver sql.Open("sqlite3", ...) uses: the
// one go-sqlite3 registers, with no ConnectHook.
func registeredSQLiteDriver(t *testing.T) driver.Driver {
	t.Helper()
	db, err := sql.Open("sqlite3", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	return db.Driver()
}

// The writer has the limit on every connection its pool opens, not just the
// first, and the read pool keeps SQLite's default: it never commits, so it
// never cuts the WAL. Unset, the writer is the registered driver itself, so
// the store opens exactly as before the setting: no connector, no hook.
func TestWALSizeLimitOnEveryWriterConnection(t *testing.T) {
	registered := registeredSQLiteDriver(t)
	for _, tc := range []struct {
		name string
		opts []Option
		want int64
		hook bool // the writer opens through this store's own hooked driver
	}{
		{name: "unset keeps SQLite's default", want: -1},
		{name: "0", opts: []Option{WithWALSizeLimit(0)}, want: 0, hook: true},
		{name: "1 MiB", opts: []Option{WithWALSizeLimit(1 << 20)}, want: 1 << 20, hook: true},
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
			// The writer is still go-sqlite3's driver to database/sql; unset,
			// the very one sql.Open uses.
			d, ok := st.db.Driver().(*sqlite3.SQLiteDriver)
			if !ok {
				t.Fatalf("writer driver is %T, want *sqlite3.SQLiteDriver", st.db.Driver())
			}
			if own := st.db.Driver() != registered; own != tc.hook || (d.ConnectHook != nil) != tc.hook {
				t.Fatalf("writer opens through its own driver: %v, with a ConnectHook: %v; want both %v", own, d.ConnectHook != nil, tc.hook)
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

// The path a worker takes: no checkpoint by hand. SQLite's automatic
// checkpoint (every 1,000 frames, in the commit that crosses it) is what
// restarts the WAL, so with the limit at 0 the file is cut back after each
// one and never grows past about one checkpoint's worth of frames. A hook
// that also turned the automatic checkpoint off would let the WAL grow
// without end; the tests above checkpoint by hand and would not see it.
func TestWALSizeLimitHoldsThroughAutoCheckpoints(t *testing.T) {
	const walHeader, frame = 32, 24 + 4096
	// 1,000 frames, plus room for the frames of the commit that crosses it.
	const most = walHeader + (1000+100)*frame
	st, wal := walLimitStore(t, WithWALSizeLimit(0))
	var autoCheckpoint int
	if err := st.db.QueryRow(`PRAGMA wal_autocheckpoint`).Scan(&autoCheckpoint); err != nil {
		t.Fatal(err)
	}
	if autoCheckpoint != 1000 {
		t.Fatalf("writer wal_autocheckpoint = %d, want SQLite's default 1000", autoCheckpoint)
	}
	var prev, peak int64
	cuts := 0
	for i := 0; cuts < 2; i++ {
		if i == 20000 {
			t.Fatalf("%d rows and the WAL was cut back %d times (now %d bytes, at most %d); want 2", i, cuts, prev, peak)
		}
		if err := st.Create(context.Background(), sampleSandbox(fmt.Sprintf("sb-auto-%05d", i))); err != nil {
			t.Fatalf("Create: %v", err)
		}
		size := walBytes(t, wal)
		if size > most {
			t.Fatalf("the WAL is %d bytes after %d rows; with automatic checkpoints and the limit at 0 it stays at or under %d", size, i+1, most)
		}
		if size < prev {
			cuts++
		}
		peak = max(peak, size)
		prev = size
	}
	if peak < 1000*frame {
		t.Fatalf("the WAL was cut back at %d bytes at most, before 1,000 frames: not by an automatic checkpoint", peak)
	}
}
