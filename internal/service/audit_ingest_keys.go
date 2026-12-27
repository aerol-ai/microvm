package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"expvar"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// A rotation of the ingest key (#2059). Every running WASM worker holds a
// capability the old key signed, and so does every record a worker spilled
// while sandboxd was down. A new key alone refuses all of them. The
// previous key is accepted for a while, so those records verify while the
// driver hands each running worker a capability of the new key
// (internal/runtime/wasm audit_refresh.go).
//
// The previous key comes from SB_AUDIT_INGEST_TOKEN_PREVIOUS, which is
// held in memory only: an operator who feeds the key from a secrets
// manager chose not to have it on disk. Its window is 24 hours from this
// sandboxd's start; a start with it still set opens another (the runbook
// says to take it out). A generated key's previous one is a file beside
// it, audit-ingest.key.previous (0600, as the key is): the operator moves
// the key there before a restart. Its window is 24 hours from the first
// start that read it, kept with a tag of that key in
// audit-ingest.key.previous.until, so a restart does not open another but
// the next rotation's key gets a day of its own; when it ends both files
// are taken away.
// Neither set is a hard cut: what the old key signed is refused (the leak
// case).

const (
	// auditIngestKeyPreviousFile holds a generated key's previous one,
	// beside auditIngestKeyFile.
	auditIngestKeyPreviousFile = auditIngestKeyFile + ".previous"
	// auditIngestKeyPreviousUntilFile holds when the previous key file's
	// window ends (Unix seconds) and the tag of the key it is for
	// (auditIngestKeyTag), written by the first start that reads that key.
	auditIngestKeyPreviousUntilFile = auditIngestKeyPreviousFile + ".until"
	// auditIngestPreviousKeyWindow is how long a previous key is accepted.
	// Fixed: the boot pass moves running workers to the new key within
	// seconds, and a day covers what they spilled and the pass's retries.
	// Records the previous key signed after it are refused.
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
	// SandboxdAuditIngestUnknownKey reads it.
	auditIngestUnknownKeyTotal = expvar.NewInt("aerolvm_audit_ingest_unknown_key_total")
	// auditIngestEndedCapabilityTotal counts capability checks a held key
	// signed but whose time is up: posts (answered 503, so the worker
	// spills them) and spilled lines (made gaps). With 30-day capabilities
	// renewed daily from 15 days left, one ends only after 15 days of
	// failed refreshes, or on a worker from before the refresh after 365.
	auditIngestEndedCapabilityTotal = expvar.NewInt("aerolvm_audit_ingest_ended_capability_total")
)

// auditIngestPrevious is the previous ingest keys and their windows.
type auditIngestPrevious struct {
	loaded bool
	keys   []previousAuditIngestKey
	// file and untilFile are the previous key file and its deadline,
	// taken away when fileUntil passes, so no later start accepts the key
	// again. Set when the file exists, even if it holds no usable key.
	file, untilFile string
	fileUntil       time.Time
}

// previousAuditIngestKey is one previous key and the end of its window.
type previousAuditIngestKey struct {
	key      string
	until    time.Time
	fromFile bool
}

// verifyEgressCapability checks a worker capability under the current key,
// then under the previous key while its window lasts. A capability no held
// key signed returns auditlog.ErrCapabilityMismatch, and is counted and
// logged: after a hard cut, that is every record the old key signed. One a
// held key signed that has ended returns auditlog.ErrCapabilityExpired, and
// is counted on its own: the mac is checked first, so only a capability
// this node minted can end.
func (s *Service) verifyEgressCapability(current, capability string, now time.Time) (sandboxID, incarnationID string, err error) {
	sandboxID, incarnationID, err = auditlog.ParseAndVerifyEgressCapability(current, capability, now)
	if errors.Is(err, auditlog.ErrCapabilityMismatch) {
		sandboxID, incarnationID, err = s.verifyWithPreviousAuditIngestKeys(current, capability, now)
	}
	if errors.Is(err, auditlog.ErrCapabilityExpired) {
		auditIngestEndedCapabilityTotal.Add(1)
	}
	return sandboxID, incarnationID, err
}

// verifyWithPreviousAuditIngestKeys is verifyEgressCapability for a
// capability the current key did not sign.
func (s *Service) verifyWithPreviousAuditIngestKeys(current, capability string, now time.Time) (sandboxID, incarnationID string, err error) {
	for _, previous := range s.auditIngestPreviousKeys(current, now) {
		sb, inc, perr := auditlog.ParseAndVerifyEgressCapability(previous, capability, now)
		if perr == nil {
			auditIngestPreviousKeyAcceptedTotal.Add(1)
			return sb, inc, nil
		}
		if !errors.Is(perr, auditlog.ErrCapabilityMismatch) {
			// The previous key's, and ended.
			return "", "", perr
		}
	}
	s.noteUnknownAuditIngestKey(now)
	return "", "", auditlog.ErrCapabilityMismatch
}

// auditIngestPreviousKeys returns the previous keys accepted at now. The
// first call loads them; each call ends the windows that have passed.
func (s *Service) auditIngestPreviousKeys(current string, now time.Time) []string {
	if s == nil {
		return nil
	}
	s.auditIngestMu.Lock()
	p := &s.auditIngestPrev
	if !p.loaded {
		s.loadPreviousAuditIngestKeysLocked(current, now)
	}
	var live []string
	envEnded := false
	kept := p.keys[:0]
	for _, k := range p.keys {
		if now.Before(k.until) {
			kept = append(kept, k)
			live = append(live, k.key)
			continue
		}
		if !k.fromFile {
			envEnded = true
		}
	}
	p.keys = kept
	var file, untilFile string
	if p.file != "" && !now.Before(p.fileUntil) {
		// Its key, if usable, ended with it above: same deadline.
		file, untilFile = p.file, p.untilFile
		p.file, p.untilFile = "", ""
	}
	s.auditIngestMu.Unlock()
	if envEnded || file != "" {
		s.endPreviousAuditIngestKeys(envEnded, file, untilFile)
	}
	return live
}

// nextPreviousAuditIngestKeyEnd is when the next previous-key window ends,
// and false when none is open.
func (s *Service) nextPreviousAuditIngestKeyEnd() (time.Time, bool) {
	s.auditIngestMu.Lock()
	defer s.auditIngestMu.Unlock()
	p := &s.auditIngestPrev
	var next time.Time
	for _, k := range p.keys {
		if next.IsZero() || k.until.Before(next) {
			next = k.until
		}
	}
	if p.file != "" && (next.IsZero() || p.fileUntil.Before(next)) {
		next = p.fileUntil
	}
	return next, !next.IsZero()
}

// loadPreviousAuditIngestKeysLocked reads the previous keys: the env one,
// then the file. Neither is the current key. Called with auditIngestMu held.
func (s *Service) loadPreviousAuditIngestKeysLocked(current string, now time.Time) {
	p := &s.auditIngestPrev
	p.loaded = true
	current = strings.TrimSpace(current)
	var sources []string
	add := func(key, source string, until time.Time, fromFile bool) {
		key = strings.TrimSpace(key)
		// A window already over (a file past the deadline a start before
		// this one wrote) is not opened: the file is taken away below.
		if key == "" || key == current || !now.Before(until) {
			return
		}
		for _, k := range p.keys {
			if k.key == key {
				return
			}
		}
		p.keys = append(p.keys, previousAuditIngestKey{key: key, until: until, fromFile: fromFile})
		sources = append(sources, source+" until "+until.UTC().Format(time.RFC3339))
	}
	add(s.cfg.AuditIngestTokenPrevious, "SB_AUDIT_INGEST_TOKEN_PREVIOUS", now.Add(auditIngestPreviousKeyWindow), false)
	if dataDir := secretAuditDataDir(s.cfg.DBPath); dataDir != "" {
		path := filepath.Join(dataDir, auditIngestKeyPreviousFile)
		untilPath := filepath.Join(dataDir, auditIngestKeyPreviousUntilFile)
		raw, err := os.ReadFile(path)
		switch {
		case err == nil:
			// Taken away at the end even when it holds nothing usable.
			p.file, p.untilFile = path, untilPath
			p.fileUntil = s.previousAuditIngestKeyFileUntil(path, untilPath, string(raw), now)
			add(string(raw), path, p.fileUntil, true)
		case errors.Is(err, os.ErrNotExist):
			// A deadline left with no key: the window ended, or the file
			// was taken away by hand.
			if rerr := os.Remove(untilPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && s.logger != nil {
				s.logger.Warn("previous audit ingest key deadline file not taken away", "file", untilPath, "error", rerr)
			}
		default:
			if s.logger != nil {
				s.logger.Warn("previous audit ingest key file unreadable: it is not accepted, and what it signed is refused", "file", path, "error", err)
			}
		}
	}
	if s.logger != nil && len(p.keys) > 0 {
		s.logger.Info("previous audit ingest key accepted until the time each source shows (24 hours at most): what it signed still verifies while running WASM workers move to the current key",
			"sources", sources)
	}
}

// previousAuditIngestKeyFileUntil is when the previous key file's window
// ends: the deadline a start before this one wrote for this same key, or
// 24 hours from now, written now. The deadline file holds the end time and
// a tag of the key (auditIngestKeyTag): a second rotation within the day
// puts another key in the file, which gets a day of its own, not what is
// left of the first one's. The key file is made 0600, as the key is.
// Called with auditIngestMu held.
func (s *Service) previousAuditIngestKeyFileUntil(path, untilPath, key string, now time.Time) time.Time {
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			if s.logger != nil {
				s.logger.Warn("previous audit ingest key file is readable by others and could not be made 0600", "file", path, "mode", st.Mode().Perm().String(), "error", err)
			}
		} else if s.logger != nil {
			s.logger.Info("previous audit ingest key file made 0600", "file", path, "was", st.Mode().Perm().String())
		}
	}
	limit := now.Add(auditIngestPreviousKeyWindow)
	tag := auditIngestKeyTag(key)
	if raw, err := os.ReadFile(untilPath); err == nil {
		fields := strings.Fields(string(raw))
		unix, perr := int64(0), errors.New("not two fields")
		if len(fields) == 2 {
			unix, perr = strconv.ParseInt(fields[0], 10, 64)
		}
		switch {
		case perr == nil && fields[1] == tag:
			until := time.Unix(unix, 0).UTC()
			// Never longer than a day from now, whatever the file says.
			if until.After(limit) {
				until = limit
			}
			return until
		case perr == nil:
			if s.logger != nil {
				s.logger.Info("previous audit ingest key file holds another key than its deadline was written for (a second rotation); a new 24-hour window starts now", "file", untilPath)
			}
		default:
			if s.logger != nil {
				s.logger.Warn("previous audit ingest key deadline file unreadable; a new 24-hour window starts now", "file", untilPath)
			}
		}
	}
	if err := writeFileAtomicDurable(untilPath, []byte(strconv.FormatInt(limit.Unix(), 10)+" "+tag+"\n"), 0o600); err != nil && s.logger != nil {
		s.logger.Warn("previous audit ingest key deadline not kept: a restart within 24 hours starts another window", "file", untilPath, "error", err)
	}
	return limit
}

// auditIngestKeyTag names a key in the deadline file without the key: the
// first 16 hex digits of its SHA-256, enough to tell one rotation's key
// from the next.
func auditIngestKeyTag(key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:8])
}

// endPreviousAuditIngestKeys logs the end of a window and takes the
// previous key file and its deadline away. The env key cannot be taken
// away: the line asks the operator to, since a start with it set accepts it
// for another day.
func (s *Service) endPreviousAuditIngestKeys(envEnded bool, file, untilFile string) {
	for _, f := range []string{file, untilFile} {
		if f == "" {
			continue
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) && s.logger != nil {
			s.logger.Warn("previous audit ingest key file not taken away: the next sandboxd start reads it again", "file", f, "error", err)
		}
	}
	if s.logger == nil {
		return
	}
	if envEnded {
		s.logger.Info("previous audit ingest key no longer accepted (24 hours after sandboxd start); remove SB_AUDIT_INGEST_TOKEN_PREVIOUS before the next start, which would accept it for another 24 hours")
	}
	if file != "" {
		s.logger.Info("previous audit ingest key file no longer accepted (24 hours after the first start that read it); taken away", "file_taken_away", file)
	}
}

// watchPreviousAuditIngestKeys ends each window on time even when no
// record comes to end it, so the previous key file does not outlive it.
func (s *Service) watchPreviousAuditIngestKeys(ctx context.Context, current string) {
	s.auditIngestPreviousKeys(current, time.Now().UTC())
	for {
		next, open := s.nextPreviousAuditIngestKeyEnd()
		if !open {
			return
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		// The timer runs on the monotonic clock; a wall clock set back must
		// not leave the window open.
		s.auditIngestPreviousKeys(current, laterOf(time.Now().UTC(), next))
	}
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
