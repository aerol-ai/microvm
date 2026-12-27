package service

import (
	"context"
	"errors"
	"expvar"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// A rotation of the ingest key (#2059). Every running WASM worker holds a
// capability the old key signed, and so does every record a worker spilled
// while sandboxd was down. A new key alone refuses all of them. The
// previous key is accepted for a while after sandboxd starts, so those
// records verify while the driver hands each running worker a capability
// of the new key (internal/runtime/wasm audit_refresh.go).
//
// The previous key comes from SB_AUDIT_INGEST_TOKEN_PREVIOUS, which is
// held in memory only: an operator who feeds the key from a secrets
// manager chose not to have it on disk. A generated key's previous one is
// a file beside it, audit-ingest.key.previous (0600, as the key is): the
// operator moves the key there before a restart. Neither set is a hard
// cut: what the old key signed is refused (the leak case).

const (
	// auditIngestKeyPreviousFile holds a generated key's previous one,
	// beside auditIngestKeyFile.
	auditIngestKeyPreviousFile = auditIngestKeyFile + ".previous"
	// auditIngestPreviousKeyWindow is how long the previous key is
	// accepted after sandboxd starts. Fixed: the boot pass moves running
	// workers to the new key within seconds, and a day covers what they
	// spilled. Records the previous key signed after it are refused.
	auditIngestPreviousKeyWindow = 24 * time.Hour
	// auditIngestUnknownKeyLogEvery spaces the log line for capabilities
	// no held key signed: a hard cut refuses every running worker's
	// records until it has the new key.
	auditIngestUnknownKeyLogEvery = time.Minute
)

var (
	// auditIngestPreviousKeyAcceptedTotal counts capabilities verified by
	// the previous key: posts and spilled lines.
	auditIngestPreviousKeyAcceptedTotal = expvar.NewInt("aerolvm_audit_ingest_previous_key_accepted_total")
	// auditIngestUnknownKeyTotal counts capability checks no held key
	// passed: posts (answered 503) and spilled lines (made gaps). A post
	// the worker then spills is counted again when it is drained.
	auditIngestUnknownKeyTotal = expvar.NewInt("aerolvm_audit_ingest_unknown_key_total")
)

// auditIngestPrevious is the previous ingest key and its window.
type auditIngestPrevious struct {
	loaded bool
	ended  bool
	keys   []string
	until  time.Time
	// file is the previous key file, taken away when the window ends so
	// that no later start accepts it again.
	file string
}

// verifyEgressCapability checks a worker capability under the current key,
// then under the previous key while its window lasts. A capability no held
// key signed returns auditlog.ErrCapabilityMismatch, and is counted and
// logged: after a hard cut, that is every record the old key signed.
func (s *Service) verifyEgressCapability(current, capability string, now time.Time) (sandboxID, incarnationID string, err error) {
	sandboxID, incarnationID, err = auditlog.ParseAndVerifyEgressCapability(current, capability, now)
	if !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		return sandboxID, incarnationID, err
	}
	for _, previous := range s.auditIngestPreviousKeys(current, now) {
		sb, inc, perr := auditlog.ParseAndVerifyEgressCapability(previous, capability, now)
		if perr == nil {
			auditIngestPreviousKeyAcceptedTotal.Add(1)
			return sb, inc, nil
		}
		if !errors.Is(perr, auditlog.ErrCapabilityMismatch) {
			// The previous key's, and expired.
			return "", "", perr
		}
	}
	s.noteUnknownAuditIngestKey(now)
	return "", "", err
}

// auditIngestPreviousKeys returns the previous keys accepted at now. The
// first call loads them and starts the window; the first call after it
// ends it.
func (s *Service) auditIngestPreviousKeys(current string, now time.Time) []string {
	if s == nil {
		return nil
	}
	s.auditIngestMu.Lock()
	p := &s.auditIngestPrev
	if !p.loaded {
		s.loadPreviousAuditIngestKeysLocked(current, now)
	}
	if p.ended {
		s.auditIngestMu.Unlock()
		return nil
	}
	if !now.Before(p.until) {
		file := p.file
		p.ended, p.keys, p.file = true, nil, ""
		s.auditIngestMu.Unlock()
		s.endPreviousAuditIngestKeys(file)
		return nil
	}
	keys := p.keys
	s.auditIngestMu.Unlock()
	return keys
}

// loadPreviousAuditIngestKeysLocked reads the previous keys: the env one,
// then the file. Neither is the current key. Called with auditIngestMu held.
func (s *Service) loadPreviousAuditIngestKeysLocked(current string, now time.Time) {
	p := &s.auditIngestPrev
	p.loaded = true
	current = strings.TrimSpace(current)
	var sources []string
	add := func(key, source string) {
		key = strings.TrimSpace(key)
		if key == "" || key == current {
			return
		}
		for _, k := range p.keys {
			if k == key {
				return
			}
		}
		p.keys = append(p.keys, key)
		sources = append(sources, source)
	}
	add(s.cfg.AuditIngestTokenPrevious, "SB_AUDIT_INGEST_TOKEN_PREVIOUS")
	if dataDir := secretAuditDataDir(s.cfg.DBPath); dataDir != "" {
		path := filepath.Join(dataDir, auditIngestKeyPreviousFile)
		raw, err := os.ReadFile(path)
		switch {
		case err == nil:
			// Taken away at the end even when it holds nothing usable.
			p.file = path
			add(string(raw), path)
		case !errors.Is(err, os.ErrNotExist):
			if s.logger != nil {
				s.logger.Warn("previous audit ingest key file unreadable: it is not accepted, and what it signed is refused", "file", path, "error", err)
			}
		}
	}
	if len(p.keys) == 0 && p.file == "" {
		p.ended = true
		return
	}
	p.until = now.Add(auditIngestPreviousKeyWindow)
	if s.logger != nil && len(p.keys) > 0 {
		s.logger.Info("previous audit ingest key accepted for 24 hours: what it signed still verifies while running WASM workers move to the current key",
			"sources", sources, "until", p.until.UTC().Format(time.RFC3339))
	}
}

// endPreviousAuditIngestKeys logs the window's end and takes the previous
// key file away. The env key cannot be taken away: the line asks the
// operator to, since a start with it set accepts it for another day.
func (s *Service) endPreviousAuditIngestKeys(file string) {
	if file != "" {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) && s.logger != nil {
			s.logger.Warn("previous audit ingest key file not taken away: the next sandboxd start accepts it for another 24 hours", "file", file, "error", err)
		}
	}
	if s.logger == nil {
		return
	}
	if s.cfg.AuditIngestTokenPrevious != "" {
		s.logger.Info("previous audit ingest key no longer accepted (24 hours after sandboxd start); remove SB_AUDIT_INGEST_TOKEN_PREVIOUS before the next start, which would accept it for another 24 hours",
			"file_taken_away", file)
		return
	}
	s.logger.Info("previous audit ingest key no longer accepted (24 hours after sandboxd start)", "file_taken_away", file)
}

// watchPreviousAuditIngestKeys ends the window on time even when no
// record comes to end it, so the previous key file does not outlive it.
func (s *Service) watchPreviousAuditIngestKeys(ctx context.Context, current string) {
	s.auditIngestPreviousKeys(current, time.Now().UTC())
	s.auditIngestMu.Lock()
	until, active := s.auditIngestPrev.until, !s.auditIngestPrev.ended
	s.auditIngestMu.Unlock()
	if !active {
		return
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	// The timer runs on the monotonic clock; a wall clock set back must
	// not leave the window open.
	s.auditIngestPreviousKeys(current, laterOf(time.Now().UTC(), until))
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// noteUnknownAuditIngestKey counts a capability no held key signed, and
// logs the reason and the count since start at most once a minute.
func (s *Service) noteUnknownAuditIngestKey(now time.Time) {
	auditIngestUnknownKeyTotal.Add(1)
	if s == nil {
		return
	}
	n := s.auditIngestUnknownKeys.Add(1)
	last := s.auditIngestUnknownLogAt.Load()
	if last != 0 && now.UnixNano()-last < int64(auditIngestUnknownKeyLogEvery) {
		return
	}
	if !s.auditIngestUnknownLogAt.CompareAndSwap(last, now.UnixNano()) || s.logger == nil {
		return
	}
	s.logger.Warn("egress audit records refused: their capability is signed by a key this sandboxd does not hold. "+
		"The audit ingest key changed with no previous key accepted (a hard cut), or a capability is forged. "+
		"A posted record is answered 503, so the worker spills it, and a spilled record becomes a gap. "+
		"A rotation without loss sets SB_AUDIT_INGEST_TOKEN_PREVIOUS, or keeps the old key file as "+auditIngestKeyPreviousFile,
		"count_since_start", n, "metric", "aerolvm_audit_ingest_unknown_key_total")
}
