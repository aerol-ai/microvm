package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// Scoped API tokens on a single node (plans/identity-and-access.md §5.4).
// The service keeps every row in memory (identity.TokenSet) and reads this
// table only at boot and for a list; the request path never touches it.

var (
	// ErrAPITokenNameTaken is a create whose name another token in the same
	// team already holds (409).
	ErrAPITokenNameTaken = errors.New("API token name already used in this team")
	// ErrAPITokenIDTaken is a create whose random id collides with an
	// existing token's: the caller mints a new id and retries.
	ErrAPITokenIDTaken = errors.New("API token id already exists")
)

// InsertAPIToken stores a new token. It never replaces one: a duplicate id
// is ErrAPITokenIDTaken and a duplicate (team, name) ErrAPITokenNameTaken.
// A new token has no first use, and a renewal's successor goes through
// PutRenewedAPIToken, which checks the token it renews.
func (s *Store) InsertAPIToken(ctx context.Context, rec identity.TokenRecord) error {
	if err := rec.Validate(); err != nil {
		return err
	}
	if !rec.FirstUsedAt.IsZero() || rec.RenewedFrom != "" {
		return fmt.Errorf("%w: a new token has no first use and renews nothing", identity.ErrInvalidTokenRecord)
	}
	return insertAPIToken(ctx, s.db, rec)
}

// apiTokenExec is the writer or one of its transactions.
type apiTokenExec interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertAPIToken(ctx context.Context, db apiTokenExec, rec identity.TokenRecord) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO api_tokens (id, name, role, owner_ref, created_by, created_at, expires_at, secret_hash, renewed_from)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, rec.Name, string(rec.Role), rec.OwnerRef, rec.CreatedBy, rec.CreatedAt.UnixNano(), rec.ExpiresAt.UnixNano(), rec.SecretHash, rec.RenewedFrom)
	if err == nil {
		return nil
	}
	if isSQLiteUniqueConstraint(err) {
		// The message names the column that collided; the id is the
		// primary key, the name the (owner_ref, name) index.
		if strings.Contains(err.Error(), "api_tokens.id") {
			return fmt.Errorf("%w: %s", ErrAPITokenIDTaken, rec.ID)
		}
		return fmt.Errorf("%w: %q", ErrAPITokenNameTaken, rec.Name)
	}
	return fmt.Errorf("insert API token: %w", err)
}

// apiTokenColumns is every column a record is read from, in scanAPIToken's
// order.
const apiTokenColumns = `id, name, role, owner_ref, created_by, created_at, expires_at, secret_hash, first_used_at, renewed_from`

// apiTokenScanner is a row or rows.
type apiTokenScanner interface{ Scan(dest ...any) error }

func scanAPIToken(row apiTokenScanner) (identity.TokenRecord, error) {
	var (
		rec                     identity.TokenRecord
		role                    string
		created, expires, first int64
	)
	if err := row.Scan(&rec.ID, &rec.Name, &role, &rec.OwnerRef, &rec.CreatedBy, &created, &expires, &rec.SecretHash, &first, &rec.RenewedFrom); err != nil {
		return identity.TokenRecord{}, err
	}
	rec.Role = controlplane.Role(role)
	rec.CreatedAt = time.Unix(0, created).UTC()
	rec.ExpiresAt = time.Unix(0, expires).UTC()
	if first != 0 {
		rec.FirstUsedAt = time.Unix(0, first).UTC()
	}
	return rec, nil
}

// ListAPITokens returns every stored token, sorted by team and name.
func (s *Store) ListAPITokens(ctx context.Context) ([]identity.TokenRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT `+apiTokenColumns+` FROM api_tokens ORDER BY owner_ref, name, id`)
	if err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	defer rows.Close()
	var out []identity.TokenRecord
	for rows.Next() {
		rec, err := scanAPIToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan API token: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list API tokens: %w", err)
	}
	return out, nil
}

// apiTokenInTx reads one token inside tx; found is false for none.
func apiTokenInTx(ctx context.Context, tx *sql.Tx, id string) (identity.TokenRecord, bool, error) {
	rec, err := scanAPIToken(tx.QueryRowContext(ctx, `SELECT `+apiTokenColumns+` FROM api_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return identity.TokenRecord{}, false, nil
	}
	if err != nil {
		return identity.TokenRecord{}, false, fmt.Errorf("read API token: %w", err)
	}
	return rec, true, nil
}

// MarkAPITokenFirstUse writes a token's first use, at, once: only while it
// has none, so a second mark (two calls at once, a retry) leaves the first
// time, and only while it holds secretHash, the hash of the secret the call
// presented: a call made with a secret a key-ring-gap replace took away is
// not the new secret's first use. A renewal's successor revokes the token
// it renews in the same transaction (#2300): the old credential stops
// working only once the new one has worked, and never before. It returns
// the record as stored after the call and the id it revoked, if any;
// changed is false when it wrote nothing (no such token, one already
// marked, or one holding another secret).
func (s *Store) MarkAPITokenFirstUse(ctx context.Context, id string, secretHash []byte, at time.Time) (rec identity.TokenRecord, revoked string, changed bool, err error) {
	if at.UnixNano() <= 0 || len(secretHash) == 0 {
		return identity.TokenRecord{}, "", false, fmt.Errorf("mark API token first use: no time or secret hash")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return identity.TokenRecord{}, "", false, fmt.Errorf("mark API token first use: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE api_tokens SET first_used_at = ? WHERE id = ? AND first_used_at = 0 AND secret_hash = ?`, at.UnixNano(), id, secretHash)
	if err != nil {
		return identity.TokenRecord{}, "", false, fmt.Errorf("mark API token first use: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return identity.TokenRecord{}, "", false, err
	}
	rec, _, err = apiTokenInTx(ctx, tx, id)
	if err != nil {
		return identity.TokenRecord{}, "", false, err
	}
	if rec.RenewedFrom != "" {
		res, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, rec.RenewedFrom)
		if err != nil {
			return identity.TokenRecord{}, "", false, fmt.Errorf("revoke the renewed API token: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			revoked = rec.RenewedFrom
		}
	}
	if err := tx.Commit(); err != nil {
		return identity.TokenRecord{}, "", false, fmt.Errorf("mark API token first use: %w", err)
	}
	return rec, revoked, true, nil
}

// PutRenewedAPIToken stores a renewal's successor (rec.RenewedFrom set) in
// one transaction, as the Raft FSM does (internal/cluster fsm_tokens.go):
//   - the token it renews must still be stored, else ErrRenewedTokenGone,
//     and rec must be its successor (identity.CheckRenewal);
//   - with no successor stored, rec is inserted;
//   - with one stored, it is returned as it is: a retry, or a renewal that
//     ran at the same time, gets the one successor. The caller works out
//     its secret again from the stored time;
//   - unless replaceHash is the stored one's secret hash and it has no first
//     use: the caller could not work its secret out (the key that made it
//     was rotated out of the ring), nobody has used it, and rec replaces it.
//
// It returns the successor as stored after the call.
func (s *Store) PutRenewedAPIToken(ctx context.Context, rec identity.TokenRecord, replaceHash []byte) (identity.TokenRecord, error) {
	if err := rec.Validate(); err != nil {
		return identity.TokenRecord{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return identity.TokenRecord{}, fmt.Errorf("renew API token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	old, found, err := apiTokenInTx(ctx, tx, rec.RenewedFrom)
	if err != nil {
		return identity.TokenRecord{}, err
	}
	if !found {
		return identity.TokenRecord{}, fmt.Errorf("%w: %s", identity.ErrRenewedTokenGone, rec.RenewedFrom)
	}
	if err := identity.CheckRenewal(old, rec); err != nil {
		return identity.TokenRecord{}, err
	}
	stored, found, err := apiTokenInTx(ctx, tx, rec.ID)
	if err != nil {
		return identity.TokenRecord{}, err
	}
	switch {
	case !found:
		if err := insertAPIToken(ctx, tx, rec); err != nil {
			return identity.TokenRecord{}, err
		}
		stored = rec
	case stored.RenewedFrom != rec.RenewedFrom:
		// Not this token's successor under the id: never touched.
		return identity.TokenRecord{}, fmt.Errorf("%w: %s", ErrAPITokenIDTaken, rec.ID)
	case len(replaceHash) > 0 && stored.FirstUsedAt.IsZero() && bytes.Equal(stored.SecretHash, replaceHash):
		if _, err := tx.ExecContext(ctx, `
			UPDATE api_tokens SET name = ?, created_by = ?, created_at = ?, expires_at = ?, secret_hash = ?
			WHERE id = ? AND first_used_at = 0
		`, rec.Name, rec.CreatedBy, rec.CreatedAt.UnixNano(), rec.ExpiresAt.UnixNano(), rec.SecretHash, rec.ID); err != nil {
			if isSQLiteUniqueConstraint(err) {
				return identity.TokenRecord{}, fmt.Errorf("%w: %q", ErrAPITokenNameTaken, rec.Name)
			}
			return identity.TokenRecord{}, fmt.Errorf("renew API token: %w", err)
		}
		stored = rec
	default:
		return stored, nil
	}
	if err := tx.Commit(); err != nil {
		return identity.TokenRecord{}, fmt.Errorf("renew API token: %w", err)
	}
	return stored, nil
}

// DeleteAPIToken revokes a token, and in the same transaction ends its
// renewal chain still pending: the unused successor that names it, the
// unused successor that names that one, and so on, as the Raft FSM's
// revoke does (internal/cluster fsm_tokens.go). A successor can renew
// before its own first use lands, so ending only the first link would
// leave the next one working. It ends the chain even when the token is
// already gone (swept once it expired), so a revoke of a stolen credential
// never leaves the thief's successors working. The chain stops at a used
// link (its first use already revoked the link before it) and after
// identitywire.RenewalChainMax links. The expiry sweep
// (DeleteAPITokensExpiredBefore) leaves a pending renewal, which is meant
// to outlive the token it renews. A missing id is not an error (revoke is
// idempotent); removed reports whether the token's row went, and ended
// names the successors it ended, in chain order.
func (s *Store) DeleteAPIToken(ctx context.Context, id string) (removed bool, ended []string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, nil, fmt.Errorf("delete API token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return false, nil, fmt.Errorf("delete API token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, nil, fmt.Errorf("delete API token: %w", err)
	}
	for from := id; len(ended) < identitywire.RenewalChainMax; {
		next, ok := identitywire.RenewalTokenID(from)
		if !ok {
			break
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ? AND renewed_from = ? AND first_used_at = 0`, next, from)
		if err != nil {
			return false, nil, fmt.Errorf("end the pending renewal of API token: %w", err)
		}
		if m, _ := res.RowsAffected(); m == 0 {
			break
		}
		ended = append(ended, next)
		from = next
	}
	if err := tx.Commit(); err != nil {
		return false, nil, fmt.Errorf("delete API token: %w", err)
	}
	return n > 0, ended, nil
}

// DeleteAPITokensExpiredBefore removes every token that expired before
// cutoff and returns their ids, for the expiry sweep.
func (s *Store) DeleteAPITokensExpiredBefore(ctx context.Context, cutoff time.Time) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sweep API tokens: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM api_tokens WHERE expires_at < ? ORDER BY id`, cutoff.UnixNano())
	if err != nil {
		return nil, fmt.Errorf("sweep API tokens: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sweep API tokens: %w", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sweep API tokens: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM api_tokens WHERE expires_at < ?`, cutoff.UnixNano()); err != nil {
		return nil, fmt.Errorf("sweep API tokens: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sweep API tokens: %w", err)
	}
	return ids, nil
}
