package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// Option changes how Open sets the database up. With none, the store opens
// exactly as it always has.
type Option func(*openOptions)

type openOptions struct {
	// walSizeLimit is PRAGMA journal_size_limit for the writer, in bytes.
	// nil leaves SQLite's default (-1: the WAL is never cut back).
	walSizeLimit *int64
}

// WithWALSizeLimit sets PRAGMA journal_size_limit to n bytes on the writer
// (SB_DB_WAL_SIZE_LIMIT). In WAL mode SQLite cuts the WAL back to n bytes
// at the first commit after a checkpoint has copied every frame into the
// database and the writer starts the log again from its start (never below
// that commit's own frames). 0 cuts it to that commit.
//
// Why: without a limit the WAL keeps its largest size (about 4 MiB here)
// and each new frame overwrites an old one. A frame is a 24-byte header
// and a 4096-byte page, so frames never line up with the 4 KiB pages of
// the page cache: a frame written over a page that is no longer cached
// reads it from disk first. On a KVM worker, pause and resume copy and
// hash snapshot files inside sandboxd's memory cgroup, which pushes the
// WAL out of the page cache. The next 20 or so warm creates then read
// about 47 pages each from disk (0.5 ms each on gp3), and the warm create
// p50 went from 95.9 to 103.8 ms in live run m2e-1210a. With 0 each frame
// after that first commit goes past the end of the file, where there is
// nothing to read (a store bench that drops the WAL from the page cache
// went from about 42 reads per warm create to 0). The cost lands on two
// commits per WAL cycle (about every 1,000 frames, one warm create in 20
// or so): one ftruncate in the commit that restarts the WAL, plus one
// extra journal commit at the next checkpoint, whose fsync of the WAL now
// also saves the new blocks the file grew onto. No commit gains an fsync.
// On a loop-mounted XFS image (a laptop VM, fsyncs of 5-20 ms) the restart
// commit took 1.7 ms more on average (p95 +4.4 ms) and the checkpoint
// commit 1.1 ms more; spread over every warm create, +0.06 ms. ext4 showed
// no difference above the noise.
//
// Only the writer needs it: SQLite cuts the WAL in a commit (and on close
// in persistent-WAL mode, which this store does not use), and the read
// pool never commits.
func WithWALSizeLimit(n int64) Option {
	return func(o *openOptions) { o.walSizeLimit = &n }
}

// openWriterDB opens the writer's pool. With a WAL size limit, every
// connection the pool opens runs the pragma before it is handed out, so a
// connection database/sql replaces (after a broken one, say) has it too; a
// pragma run once after Open would set it on the first connection only.
// Without one it is the plain registered driver, as before the option.
func openWriterDB(dsn string, o openOptions) (*sql.DB, error) {
	if o.walSizeLimit == nil {
		return sql.Open("sqlite3", dsn)
	}
	pragma := fmt.Sprintf("PRAGMA journal_size_limit = %d;", *o.walSizeLimit)
	return sql.OpenDB(sqliteConnector{dsn: dsn, driver: &sqlite3.SQLiteDriver{
		ConnectHook: func(conn *sqlite3.SQLiteConn) error {
			_, err := conn.Exec(pragma, nil)
			return err
		},
	}}), nil
}

// sqliteConnector opens connections to dsn through its own driver value, so
// the hook above is this store's alone: sql.Register would add a global
// driver name for each limit.
type sqliteConnector struct {
	dsn    string
	driver *sqlite3.SQLiteDriver
}

func (c sqliteConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open(c.dsn)
}

func (c sqliteConnector) Driver() driver.Driver { return c.driver }
