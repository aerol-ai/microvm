package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/auditlog"
)

const (
	auditIngestPath      = "/internal/audit/egress"
	auditIngestMaxBody   = 64 << 10
	auditIngestHeaderCap = "X-Aerol-Audit-Capability"
	// auditIngestHeaderSpill is the worker saying whether it keeps a record
	// this ingest answers 5xx in its spill folder ("1") or drops it ("0")
	// (pkg/wasm/worker workerEgressSpillHdr). Workers from before it say
	// nothing.
	auditIngestHeaderSpill = "X-Aerol-Audit-Spill"
	// auditIngestHeaderEventID is the worker's id for the record (pkg/wasm/
	// worker workerEgressEventIDHdr), the same id its spill line carries if
	// the post fails. It is only a key against that copy (#2290): the
	// record keeps an event id this daemon makes. Workers from before it
	// send none, and their copies are written as before.
	auditIngestHeaderEventID = "X-Aerol-Audit-Event-Id"
	// auditIngestHeaderSent is when the worker sent the post, in Unix
	// microseconds (workerEgressSentHdr): a post written soon after it was
	// answered in time, so it has no spilled copy and its id is not kept.
	auditIngestHeaderSent = "X-Aerol-Audit-Sent"
)

// auditIngestSentAt parses auditIngestHeaderSent; zero when it is missing
// or not a number, which keeps the record's id as if the post were late.
func auditIngestSentAt(v string) time.Time {
	us, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || us <= 0 {
		return time.Time{}
	}
	return time.UnixMicro(us)
}

// egressOnceSink is a durable sink that skips a copy of a worker egress
// record it wrote lately (fileAuditSink.EmitDurableOnce).
type egressOnceSink interface {
	EmitDurableOnce(ev SecretAuditEvent, id string, sent time.Time) error
}

// refusedRecordSink is a durable sink that owes a gap for a record it
// refused once shut (fileAuditSink.oweRefusedRecord).
type refusedRecordSink interface {
	oweRefusedRecord()
}

var (
	auditIngestAcceptedTotal = expvar.NewInt("aerolvm_audit_ingest_accepted_total")
	auditIngestRejectedTotal = expvar.NewInt("aerolvm_audit_ingest_rejected_total")
	// auditIngestThrottledTotal counts events the sandbox's egress evidence
	// budget refused (429). Not a rejection: the loss is recorded in the
	// sandbox's own coalesced rate_limited record.
	auditIngestThrottledTotal = expvar.NewInt("aerolvm_audit_ingest_throttled_total")
	// auditIngestUnverifiedTotal counts events answered 503 because the
	// binding check could not reach an answer (a failed placement or row
	// read, a read that crossed a lifecycle boundary, or a cluster node
	// still starting). In single privilege mode that is not a loss: the worker spills
	// them and the drain keeps them, with an egress_unverified record. A
	// steady rise means the node cannot read its placements.
	auditIngestUnverifiedTotal = expvar.NewInt("aerolvm_audit_ingest_unverified_total")
	// auditIngestUnverifiedLostTotal is the part of auditIngestUnverifiedTotal
	// that is lost: the worker has no spill folder, so it drops a record it
	// cannot post, and nothing reaches the chain. The worker says so on
	// auditIngestHeaderSpill (unverifiedRecordLost). This counter (alert
	// SandboxdAuditEgressRecordsLost) is the only trace of that loss.
	auditIngestUnverifiedLostTotal = expvar.NewInt("aerolvm_audit_ingest_unverified_lost_total")
)

var errAuditIngestBindingStale = errors.New("audit ingest capability no longer belongs to an active local sandbox")

// errAuditIngestBindingRaced: a lifecycle boundary of the sandbox (a create
// or a delete of its row) came while its binding was being read, so the
// read's answer is the lifetime's before the boundary. That is no answer
// for this record, either way. It is not errAuditIngestBindingStale: the
// ingest answers it 503, so the worker spills the record and the drain keeps
// it under its capability, as for a failed read (#2054). A 401 made the
// worker drop a record of a dial made while its capability was good
// (#2058).
var errAuditIngestBindingRaced = errors.New("audit ingest binding read crossed a lifecycle boundary of the sandbox")

// errAuditIngestClusterPending: cluster mode is on, but the daemon has not
// attached its cluster client yet (it still has the Noop from New). The
// ingest starts before the cluster does, and a Noop finds no placement: as
// an answer that leased "not owned" for auditOwnershipLeaseTTL, and every
// record of the sandbox in that time was answered 401 and dropped. As an
// error it is a 503: the worker spills the record.
var errAuditIngestClusterPending = errors.New("egress audit binding: the cluster client is not attached yet")

// auditIngestServer is a loopback-only HTTP listener that accepts egress audit
// events from wasm worker subprocesses. Workers must never write secrets.jsonl
// tip themselves — they POST here (or spill for parent drain).
type auditIngestServer struct {
	svc      *Service
	token    string
	port     string
	spillDir string
	server   *http.Server
	ln       net.Listener
}

type auditIngestRequest struct {
	Network     string `json:"network,omitempty"`
	Destination string `json:"destination"`
	// Result and Reason report a policy denial (H5): result "failure" with
	// a reason from workerDenialReasons. Omitted for a connection made.
	Result string `json:"result,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// workerDenialReasons is the closed set of denial reasons a worker may
// report (the WASM mediator's vocabulary). Outcome stays otherwise
// server-controlled. Letting a capability holder mark its own sandbox's
// record as a denial grants nothing new: it already chooses which of its
// sandbox's connections to report at all.
var workerDenialReasons = map[string]bool{
	"host_not_allowed": true,
	"ip_not_allowed":   true,
	"blocked_ip":       true,
	"sni_mismatch":     true,
	// worker_stopping: the worker was stopping and refused every new
	// connection, so none went out unrecorded (#2315).
	"worker_stopping": true,
}

// workerEgressOutcome validates a worker-reported outcome: ("", "") is a
// connection made; ("failure", known reason) is a denial. ok is false for
// anything else.
func workerEgressOutcome(result, reason string) (outResult, outReason string, ok bool) {
	result, reason = strings.TrimSpace(result), strings.TrimSpace(reason)
	switch {
	case result == "" && reason == "", result == secretAuditResultSuccess && (reason == "" || reason == secretAuditReasonOK):
		return secretAuditResultSuccess, secretAuditReasonOK, true
	case result == secretAuditResultFailure && workerDenialReasons[reason]:
		return secretAuditResultFailure, reason, true
	}
	return "", "", false
}

// StartAuditIngestServer binds 127.0.0.1:SB_AUDIT_INGEST_PORT (0 = ephemeral)
// and publishes only SB_AUDIT_INGEST_PORT. The master signing token remains in
// the daemon; workers receive sandbox-scoped capabilities over IPC.
func (s *Service) StartAuditIngestServer(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if !s.cfg.EgressAttributionEnabled {
		return nil
	}
	port := s.cfg.AuditIngestPort
	if port < 0 {
		port = 0
	}
	token, err := s.auditIngestSigningKey()
	if err != nil {
		return fmt.Errorf("audit ingest token: %w", err)
	}
	if token == "" {
		return errors.New("audit ingest token unavailable")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("audit ingest listen %s: %w", addr, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	spillDir := ""
	if dataDir := secretAuditDataDir(s.cfg.DBPath); dataDir != "" {
		spillDir = filepath.Join(dataDir, "audit", auditlog.WorkerSpillDirName)
		if err := s.prepareWorkerSpillDir(spillDir); err != nil {
			if s.logger != nil {
				s.logger.Warn("wasm worker audit spill folder not ready; a worker's spilled egress records are dropped (counted)", "dir", spillDir, "error", err)
			}
		}
	}
	_ = os.Setenv("SB_AUDIT_INGEST_PORT", strconv.Itoa(actualPort))
	if spillDir != "" {
		_ = os.Setenv("SB_AUDIT_SPILL_DIR", spillDir)
	}

	mux := http.NewServeMux()
	ing := &auditIngestServer{svc: s, token: token, port: strconv.Itoa(actualPort), spillDir: spillDir}
	mux.HandleFunc("POST "+auditIngestPath, ing.handleEgress)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	ing.server = srv
	ing.ln = ln
	s.auditIngestMu.Lock()
	s.auditIngest = ing
	s.auditIngestMu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if s.logger != nil {
				s.logger.Error("audit ingest server stopped", "error", err)
			}
		}
	}()
	if ctx != nil {
		go func() {
			<-ctx.Done()
			s.StopAuditIngestServer()
		}()
		// A previous key after a rotation is accepted for a day only
		// (audit_ingest_keys.go): end it on time on an idle node too.
		go s.watchPreviousAuditIngestKeys(ctx, token)
	}
	if s.logger != nil {
		s.logger.Info("audit ingest listening", "addr", ln.Addr().String())
	}
	return nil
}

// unverifiedRecordLost reports whether a record answered 503 is lost: the
// worker said it has no spill folder ("0"). A worker that says nothing is
// one from before the header: in privilege mode split the root helper
// started it with no spill folder (before #2056), in single mode sandboxd
// gave it one. A worker that says "1" keeps the record, and the drain adds
// it to the log with an egress_unverified record.
func unverifiedRecordLost(spill string, mode privmode.Mode) bool {
	switch strings.TrimSpace(spill) {
	case "1":
		return false
	case "0":
		return true
	}
	return mode == privmode.Split
}

// auditSinkWrites reports whether sink writes the events it is given. It is
// false for no sink, and for the sink a non-strict boot keeps when the audit
// file cannot be used (unavailableSecretAuditSink): that one only counts
// each event as dropped.
func auditSinkWrites(sink SecretAuditSink) bool {
	if sink == nil {
		return false
	}
	_, down := sink.(unavailableSecretAuditSink)
	return !down
}

// StopAuditIngestServer shuts down the loopback ingest listener.
func (s *Service) StopAuditIngestServer() {
	if s == nil {
		return
	}
	s.auditIngestMu.Lock()
	ing := s.auditIngest
	s.auditIngest = nil
	s.auditIngestMu.Unlock()
	if ing == nil || ing.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = ing.server.Shutdown(ctx)
	if os.Getenv("SB_AUDIT_INGEST_PORT") == ing.port {
		_ = os.Unsetenv("SB_AUDIT_INGEST_PORT")
	}
	if os.Getenv("SB_AUDIT_SPILL_DIR") == ing.spillDir {
		_ = os.Unsetenv("SB_AUDIT_SPILL_DIR")
	}
}

// IssueEgressAuditCapability mints a per-sandbox HMAC capability for wasm
// workers. Scoped so a capability for sandbox A cannot forge events for B.
func (s *Service) IssueEgressAuditCapability(sandboxID, incarnationID string, ttl time.Duration) (string, error) {
	if s == nil {
		return "", errors.New("nil service")
	}
	key := s.auditIngestToken()
	if key == "" {
		return "", errors.New("audit ingest token unavailable")
	}
	if ttl <= 0 {
		ttl = auditlog.DefaultCapabilityTTL
	}
	return auditlog.MintEgressCapability(key, sandboxID, incarnationID, time.Now().UTC().Add(ttl))
}

// IssueEgressAuditCapabilityForSandbox resolves the current placement
// incarnation and returns only the scoped capability needed by a worker.
func (s *Service) IssueEgressAuditCapabilityForSandbox(sandboxID string, ttl time.Duration) (string, string, error) {
	incarnationID := s.secretIncarnationForSeal(sandboxID)
	capability, err := s.IssueEgressAuditCapability(sandboxID, incarnationID, ttl)
	return capability, incarnationID, err
}

func (s *Service) auditIngestToken() string {
	key, err := s.auditIngestSigningKey()
	if err != nil {
		return ""
	}
	return key
}

// auditIngestKeyFile is the persisted capability signing key, beside the
// state DB (same directory, same 0700 posture as the DB holding sealed
// secrets and toolbox tokens). It is never exported to worker subprocesses.
const auditIngestKeyFile = "audit-ingest.key"

// auditIngestSigningKey returns the daemon-only key that scopes worker
// egress-audit capabilities: SB_AUDIT_INGEST_TOKEN when set, otherwise a key
// minted once and persisted beside the state DB. Persistence is what lets the
// spill path survive a restart: workers spill while the daemon is down, each
// line carrying a capability the previous process minted, and the drain that
// runs at the next boot must be able to verify them — a per-boot random key
// would turn every record spilled across a restart into a gap. Without a
// data directory the key is process-local, as before. Returns "" (no error)
// when egress attribution is disabled and no token is configured: nothing
// mints or verifies capabilities in that mode.
func (s *Service) auditIngestSigningKey() (string, error) {
	if s == nil {
		return "", nil
	}
	if token := strings.TrimSpace(s.cfg.AuditIngestToken); token != "" {
		return token, nil
	}
	s.auditIngestMu.Lock()
	defer s.auditIngestMu.Unlock()
	if ing := s.auditIngest; ing != nil && ing.token != "" {
		return ing.token, nil
	}
	if s.auditIngestKey != "" {
		return s.auditIngestKey, nil
	}
	if !s.cfg.EgressAttributionEnabled {
		return "", nil
	}
	dataDir := secretAuditDataDir(s.cfg.DBPath)
	if dataDir == "" {
		key, err := newAuditIngestToken()
		if err != nil {
			return "", fmt.Errorf("audit ingest token entropy: %w", err)
		}
		s.auditIngestKey = key
		return key, nil
	}
	path := filepath.Join(dataDir, auditIngestKeyFile)
	if raw, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(raw)); key != "" {
			s.auditIngestKey = key
			return key, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read audit ingest key: %w", err)
	}
	key, err := newAuditIngestToken()
	if err != nil {
		return "", fmt.Errorf("audit ingest token entropy: %w", err)
	}
	// Write-then-rename so a crash mid-write cannot leave a truncated key
	// that silently fails every capability minted before the crash.
	tmp, err := os.CreateTemp(dataDir, auditIngestKeyFile+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	if _, err := tmp.WriteString(key + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("persist audit ingest key: %w", err)
	}
	s.auditIngestKey = key
	return key, nil
}

func (ing *auditIngestServer) handleEgress(w http.ResponseWriter, r *http.Request) {
	if ing == nil || ing.svc == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	// Loopback-only, failing closed: the listener is bound to 127.0.0.1, so a
	// peer address that does not parse is not a connection this server
	// accepted, and it is refused rather than waved past the check.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, auditIngestMaxBody+1))
	if err != nil || len(body) > auditIngestMaxBody {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req auditIngestRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "single json object required", http.StatusBadRequest)
		return
	}
	capability := strings.TrimSpace(r.Header.Get(auditIngestHeaderCap))
	if capability == "" {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "sandbox capability required", http.StatusUnauthorized)
		return
	}
	sandboxID, incarnationID, err := ing.svc.verifyEgressCapability(ing.token, capability, time.Now().UTC())
	if err != nil {
		auditIngestRejectedTotal.Add(1)
		if errors.Is(err, auditlog.ErrCapabilityMismatch) {
			// No key this sandboxd holds signed it: the ingest key changed
			// with no previous key accepted (#2059), or it is forged. A 5xx,
			// so the worker spills the record and the drain makes it a gap:
			// the loss shows in the log, not only in a worker's counter.
			// A worker with no spill folder is not counted as a loss here:
			// that count pages, and anyone on the host can post a forged
			// capability (auditIngestUnknownKeyTotal counts it).
			http.Error(w, "capability signed by an unknown key", http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, auditlog.ErrCapabilityExpired) {
			// Signed by a held key, and ended (#2059): the refresh did not
			// reach this worker in time. A 5xx for the same reason: a 401
			// makes the worker drop the record with no gap in the log.
			// Counted on auditIngestEndedCapabilityTotal.
			http.Error(w, "capability ended", http.StatusServiceUnavailable)
			return
		}
		// Malformed or missing: 401, and the worker drops it.
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Cheap, purely local shape checks run BEFORE the binding check. The
	// binding check is the one that can reach the control plane, so anything
	// that can refuse a record without leaving this process belongs ahead of
	// it.
	destination := strings.TrimSpace(req.Destination)
	if sandboxID == "" || destination == "" {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "sandbox_id and destination required", http.StatusBadRequest)
		return
	}
	result, reason, ok := workerEgressOutcome(req.Result, req.Reason)
	if !ok {
		auditIngestRejectedTotal.Add(1)
		http.Error(w, "unknown egress outcome", http.StatusBadRequest)
		return
	}
	if err := ing.svc.validateEgressAuditBinding(r.Context(), sandboxID, incarnationID); err != nil {
		auditIngestRejectedTotal.Add(1)
		if errors.Is(err, errAuditIngestBindingStale) {
			http.Error(w, "stale sandbox capability", http.StatusUnauthorized)
		} else {
			// A 5xx, never a 4xx: a worker spills a 5xx and drops a 4xx.
			// That covers a read that crossed a lifecycle boundary
			// (errAuditIngestBindingRaced) and a cluster node still
			// starting (errAuditIngestClusterPending): neither is an answer.
			auditIngestUnverifiedTotal.Add(1)
			if unverifiedRecordLost(r.Header.Get(auditIngestHeaderSpill), ing.svc.cfg.PrivilegeMode) {
				auditIngestUnverifiedLostTotal.Add(1)
			}
			http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	// Receipt time is authoritative. A worker capability authenticates the
	// sandbox identity, but it must not let a compromised worker backdate or
	// future-date records to influence retention ordering.
	eventTime := time.Now().UTC()
	actor := ing.svc.auditActor()
	// Actor, result, reason, sandbox, and incarnation are server-controlled.
	sink := ing.svc.secretAuditSink()
	event := SecretAuditEvent{
		Time:          eventTime.UTC(),
		Actor:         actor,
		SandboxID:     sandboxID,
		Result:        result,
		Reason:        reason,
		NodeID:        actor,
		Kind:          secretAuditKindEgress,
		Destination:   destination,
		Network:       strings.TrimSpace(req.Network),
		IncarnationID: incarnationID,
	}
	_, event.OwnerRef = ing.svc.auditIdentityFor(sandboxID)
	if durable, ok := sink.(DurableSecretAuditSink); ok {
		emit := durable.EmitDurable
		if once, ok := sink.(egressOnceSink); ok {
			id := r.Header.Get(auditIngestHeaderEventID)
			sent := auditIngestSentAt(r.Header.Get(auditIngestHeaderSent))
			emit = func(ev SecretAuditEvent) error { return once.EmitDurableOnce(ev, id, sent) }
		}
		if err := emit(event); err != nil {
			if errors.Is(err, errAuditRateLimited) {
				// Over the per-sandbox budget. Terminal for the worker: the
				// daemon has already counted this record toward the
				// sandbox's coalesced rate_limited entry, so spilling or
				// retrying it would re-submit the very load the budget
				// refused.
				auditIngestThrottledTotal.Add(1)
				w.Header().Set("Retry-After", "1")
				http.Error(w, "sandbox egress audit budget exhausted", http.StatusTooManyRequests)
				return
			}
			auditIngestRejectedTotal.Add(1)
			if (errors.Is(err, errSecretAuditSinkClosed) || errors.Is(err, errSecretAuditSinkUnavailable)) &&
				unverifiedRecordLost(r.Header.Get(auditIngestHeaderSpill), ing.svc.cfg.PrivilegeMode) {
				// Refused before the writer (a shut sink at shutdown, or
				// none): writeEventBatch, which counts a failed write as
				// dropped, never saw it. A worker with no spill folder
				// loses it here, as on the non-durable branch below. A
				// shut sink also owes a gap for it, so the audit log
				// itself shows the loss once the next sink opens.
				auditEventsDroppedTotal.Add(1)
				if owed, ok := sink.(refusedRecordSink); ok && errors.Is(err, errSecretAuditSinkClosed) {
					owed.oweRefusedRecord()
				}
			}
			http.Error(w, "audit persistence unavailable", http.StatusServiceUnavailable)
			return
		}
	} else if ing.svc.cfg.EnterpriseMode || !auditSinkWrites(sink) {
		// No durable write. Enterprise mode accepts nothing less. In any
		// mode, a sink that writes nothing (a non-strict boot whose audit
		// file could not be opened, #2060) must not answer 202: the worker
		// takes a 2xx as kept and does not spill. A 5xx makes a worker with
		// a spill folder keep the record until a sandboxd with a working
		// sink drains it.
		auditIngestRejectedTotal.Add(1)
		if unverifiedRecordLost(r.Header.Get(auditIngestHeaderSpill), ing.svc.cfg.PrivilegeMode) {
			// The worker has no spill folder: the record is lost here.
			auditEventsDroppedTotal.Add(1)
		}
		http.Error(w, "durable audit sink unavailable", http.StatusServiceUnavailable)
		return
	} else {
		sink.Emit(event)
	}
	auditIngestAcceptedTotal.Add(1)
	if result == secretAuditResultFailure {
		egressDeniedTotal.Add(reason, 1)
	}
	w.WriteHeader(http.StatusAccepted)
}

func newAuditIngestToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// prepareWorkerSpillDir makes the folder WASM workers spill egress records
// into when the ingest is down (auditlog.WorkerSpillDirName): inside the
// audit directory, so the drain moves a segment out of a worker's reach in
// one rename, but never the audit directory itself. It stays root's (0700):
// each worker that drops its privileges gets a folder of its own inside it
// (pkg/wasm/worker privateSpill), so no worker reads, changes or removes
// another's records; a worker kept root spills into it directly.
func (s *Service) prepareWorkerSpillDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(dir, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
