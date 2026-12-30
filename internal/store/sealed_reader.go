package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
)

// SealedReader reads the sealed values of a database it opened read only:
// `sandboxd sealed-check`, on a restored disk or a running server's. It runs
// no migration and takes no write lock, so the file stays as it was. It is
// not a Store: it has no writer, and only the reads below.
type SealedReader struct{ s *Store }

// OpenSealedReader opens path read only. A database with no -wal file (a
// restored backup: its copy is VACUUM INTO's, all in the main file) is
// opened immutable, so it reads from a read-only volume, where SQLite could
// not make its lock files. A -wal file means a writer has it open, or left
// commits there: then SQLite's own locking reads them, which needs the
// folder writable, as a running server's is.
func OpenSealedReader(path string) (*SealedReader, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("open the database read only: %w", err)
	}
	q := url.Values{}
	q.Set("mode", "ro")
	if _, err := os.Stat(path + "-wal"); errors.Is(err, fs.ErrNotExist) {
		q.Set("immutable", "1")
	}
	q.Set("_query_only", "true")
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("open the database read only: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open the database read only: %w", err)
	}
	return &SealedReader{s: &Store{rdb: db}}, nil
}

// ListSealedRows is Store.ListSealedRows on the read-only database.
func (r *SealedReader) ListSealedRows(ctx context.Context, col SealedColumn, afterID string, limit int) ([]SealedRow, error) {
	return r.s.ListSealedRows(ctx, col, afterID, limit)
}

// ListClusterSecretsBatch is Store.ListClusterSecretsBatch on the read-only
// database.
func (r *SealedReader) ListClusterSecretsBatch(ctx context.Context, afterRef string, limit int) ([]ClusterSecretRecord, error) {
	return r.s.ListClusterSecretsBatch(ctx, afterRef, limit)
}

// Close closes the database.
func (r *SealedReader) Close() error { return r.s.rdb.Close() }
