package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Regression tests for a token's first use (#2309) and the enrollment
// credential's renewal (#2300) in the service: who may renew, one
// successor per credential however many renewals run, the old credential
// working until the successor's first use and not after, the key-ring gap,
// the control plane's seam, and the audit records.

// renewSink keeps every record the service writes.
type renewSink struct {
	mu  sync.Mutex
	evs []SecretAuditEvent
}

func (s *renewSink) Emit(ev SecretAuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, ev)
}

func (s *renewSink) kind(kind string) []SecretAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SecretAuditEvent
	for _, ev := range s.evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// newRenewalService is a single node with identity on, a key ring and a
// record sink. StartAPITokens is not run: a create puts its token in the
// set, and no sweep or gauge goroutine reads the config a test changes.
func newRenewalService(t *testing.T) (*Service, *renewSink) {
	t.Helper()
	svc := newTokenService(t, true)
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc.cipher = cipher
	svc.cfg.FleetCellID = "cell-1"
	sink := &renewSink{}
	svc.secretAudit = sink
	return svc, sink
}

// callerCtx is the context of a call plaintext authenticated, as the API
// edge builds it.
func callerCtx(t *testing.T, svc *Service, plaintext string) context.Context {
	t.Helper()
	access, matched, err := identity.NewTokenAuthenticator(svc.APITokenLookup(), nil).
		Authenticate(httptest.NewRequest("POST", identitywire.RenewPath, nil), plaintext)
	if err != nil || !matched {
		t.Fatalf("authenticate: matched %v, %v", matched, err)
	}
	return controlplane.ContextWithAccess(context.Background(), access)
}

// authenticates reports whether plaintext still works.
func authenticates(svc *Service, plaintext string) bool {
	_, matched, err := identity.NewTokenAuthenticator(svc.APITokenLookup(), nil).
		Authenticate(httptest.NewRequest("GET", "/v1/whoami", nil), plaintext)
	return matched && err == nil
}

func newEnrollmentCredential(t *testing.T, svc *Service, ttl string) models.CreatedAPIToken {
	t.Helper()
	created, err := svc.CreateAPIToken(adminCtx(), createReq("cell-1-enrollment", "enrollment", "*", ttl))
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func mustParseToken(t *testing.T, plaintext string) identitywire.APIToken {
	t.Helper()
	tok, err := identitywire.ParseAPIToken(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// waitFirstUses waits for the marks svc started.
func waitFirstUses(svc *Service) { svc.apiTokenFirstUses.wg.Wait() }

func firstUseCount(result string) int64 {
	if v, ok := apiTokenFirstUseResults.Get(result).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// The whole renewal on a single node: the successor has the old one's
// scope and no longer a life; retries and renewals at once get the one
// successor; the old credential works until the successor's first use and
// not after; every renewal and the proof are recorded.
func TestRenewAPITokenSingleNode(t *testing.T) {
	svc, sink := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	waitFirstUses(svc)

	got, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	wantID, _ := identitywire.RenewalTokenID(old.ID)
	if got.ID != wantID || got.RenewedFrom != old.ID || got.Role != old.Role || got.Team != old.Team ||
		got.Name != identitywire.RenewalTokenName(old.Name, wantID) || got.FirstUsedAt != nil {
		t.Fatalf("successor = %+v", got.APIToken)
	}
	if life, oldLife := got.ExpiresAt.Sub(got.CreatedAt), old.ExpiresAt.Sub(old.CreatedAt); life > oldLife {
		t.Fatalf("the successor lives %s, the old one %s", life, oldLife)
	}
	if !authenticates(svc, got.Token) || !authenticates(svc, old.Token) {
		t.Fatal("both work until the successor is used")
	}

	// A retry, and eight renewals at once, a minute on (so each works out
	// a secret of its own first): the one successor, and its secret.
	advanceTokenClock(t, svc, time.Minute)
	var wg sync.WaitGroup
	plains := make([]string, 8)
	errs := make([]error, 8)
	for i := range plains {
		wg.Go(func() {
			c, err := svc.RenewAPIToken(oldCtx, old.Token)
			plains[i], errs[i] = c.Token, err
		})
	}
	wg.Wait()
	for i := range plains {
		if errs[i] != nil || plains[i] != got.Token {
			t.Fatalf("renewal %d = %q, %v; want the first successor", i, plains[i], errs[i])
		}
	}
	if list, _ := svc.ListAPITokens(adminCtx()); len(list.Tokens) != 2 {
		t.Fatalf("tokens after the renewals: %+v", list.Tokens)
	}
	if recs := sink.kind(KindAPITokenRenew); len(recs) != 9 || recs[0].Request.Target != wantID ||
		!strings.Contains(recs[0].Reason, "renewed_from="+old.ID) || !strings.Contains(recs[0].Reason, "cell=cell-1") ||
		recs[0].Caller == nil || recs[0].Caller.ID != old.ID {
		t.Fatalf("renewal records = %+v", recs)
	}

	// The successor's first call: the mark revokes the old credential.
	marked := firstUseCount("marked")
	newCtx := callerCtx(t, svc, got.Token)
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token)
	waitFirstUses(svc)
	if firstUseCount("marked") != marked+1 {
		t.Fatal("the successor's first use was not written")
	}
	if authenticates(svc, old.Token) || !authenticates(svc, got.Token) {
		t.Fatal("after the successor's first use only the successor works")
	}
	if proven := sink.kind(KindAPITokenRenewProven); len(proven) != 1 || proven[0].Request.Target != old.ID || proven[0].Caller == nil || proven[0].Caller.ID != got.ID {
		t.Fatalf("proof records = %+v", proven)
	}
	view, err := svc.GetAPIToken(adminCtx(), got.ID)
	if err != nil || view.FirstUsedAt == nil {
		t.Fatalf("the successor's view = %+v, %v", view, err)
	}
	// The old credential's call that was already past the edge renews
	// nothing now.
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("a renewal by the revoked credential: %v", err)
	}
	// A restart reads the first use and the successor back.
	restarted := &Service{cfg: svc.cfg, store: svc.store}
	if err := restarted.StartAPITokens(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec, found, _ := restarted.APITokenLookup().LookupToken(got.ID); !found || rec.FirstUsedAt.IsZero() || rec.RenewedFrom != old.ID {
		t.Fatalf("after a restart = %+v %v", rec, found)
	}

	// The successor renews in turn: one suffix on its name, never two.
	next, err := svc.RenewAPIToken(newCtx, got.Token)
	if err != nil || next.RenewedFrom != got.ID || strings.Count(next.Name, ".r-") != 1 {
		t.Fatalf("the successor's renewal = %+v, %v", next.APIToken, err)
	}
}

// A successor never used leaves the old credential working to its own end.
func TestRenewedTokenNeverUsed(t *testing.T) {
	svc, _ := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	got, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
	if err != nil {
		t.Fatal(err)
	}
	waitFirstUses(svc)
	if !authenticates(svc, old.Token) {
		t.Fatal("the old credential stopped before its successor was used")
	}
	if rec, _, _ := svc.APITokenLookup().LookupToken(got.ID); !rec.FirstUsedAt.IsZero() {
		t.Fatal("a renewal is not its successor's use")
	}
}

// A stolen credential used first: whoever holds the old plaintext renews
// and gets the one successor, the same as anyone holding it (the trust
// step: no more than the stolen credential already gave). Whoever uses the
// successor first ends the old credential, so the operator still holding
// only the old one is refused from then on: at the edge, and on a call
// already past it. That refusal, and the renewal and proof records, are
// how the theft shows.
func TestRenewAPITokenStolenCredentialUsedFirst(t *testing.T) {
	svc, sink := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	operatorCtx := callerCtx(t, svc, old.Token)
	thief, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
	if err != nil {
		t.Fatal(err)
	}
	svc.NoteAPITokenUse(callerCtx(t, svc, thief.Token), thief.ID, thief.Token)
	waitFirstUses(svc)
	if authenticates(svc, old.Token) {
		t.Fatal("the old credential still works after the successor's first use")
	}
	if _, err := svc.RenewAPIToken(operatorCtx, old.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("the operator's renewal after the theft: %v", err)
	}
	if len(sink.kind(KindAPITokenRenew)) != 1 || len(sink.kind(KindAPITokenRenewProven)) != 1 {
		t.Fatalf("records: %d renewals, %d proofs", len(sink.kind(KindAPITokenRenew)), len(sink.kind(KindAPITokenRenewProven)))
	}
}

// A renewal that cannot finish stores nothing and names why: a server key
// dropped since the call began, a store that fails, a cluster node with no
// token store. A record with no service to write it is skipped.
func TestRenewAPITokenFailures(t *testing.T) {
	t.Run("the server key dropped", func(t *testing.T) {
		svc, _ := newRenewalService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		ctx := callerCtx(t, svc, old.Token)
		svc.cipher.Revoke()
		if _, err := svc.RenewAPIToken(ctx, old.Token); !errors.Is(err, ErrAPITokenRenewalUnavailable) {
			t.Fatalf("%v, want ErrAPITokenRenewalUnavailable", err)
		}
		rec, _, _ := svc.APITokenLookup().LookupToken(old.ID)
		if _, ok := renewedSecretFor(svc.cipher, "secret", rec); ok {
			t.Fatal("a dropped key made a secret again")
		}
	})
	t.Run("the store fails", func(t *testing.T) {
		svc, _ := newRenewalService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		ctx := callerCtx(t, svc, old.Token)
		_ = svc.store.Close()
		if _, err := svc.RenewAPIToken(ctx, old.Token); !errors.Is(err, ErrAPITokensUnavailable) {
			t.Fatalf("%v, want ErrAPITokensUnavailable", err)
		}
		wantID, _ := identitywire.RenewalTokenID(old.ID)
		if _, found, _ := svc.APITokenLookup().LookupToken(wantID); found {
			t.Fatal("a failed renewal put its successor in the set")
		}
	})
	t.Run("a cluster node with no token store", func(t *testing.T) {
		svc, _ := newRenewalService(t)
		svc.cfg.EnableCluster, svc.cfg.NodeRole = true, config.NodeRoleServer
		svc.cluster = cluster.NewNoop("srv-1", "http://srv-1", "")
		if _, err := svc.putRenewedAPIToken(context.Background(), identity.TokenRecord{ID: "tok_abcdefghijkl"}, nil); !errors.Is(err, ErrAPITokensUnavailable) {
			t.Fatalf("%v, want ErrAPITokensUnavailable", err)
		}
	})
	t.Run("no service", func(t *testing.T) {
		var s *Service
		s.recordAPITokenRenewal(context.Background(), identity.TokenRecord{}, "tok_abcdefghijkl", http.StatusOK, "")
		s.recordAPITokenRenewProven(identity.TokenRecord{}, nil)
		s.recordAPITokenRenewEnded(context.Background(), "tok_aaaaaaaaaaaa", []string{"tok_bbbbbbbbbbbb"})
	})
}

// A successor lives no longer than SB_TOKEN_MAX_TTL says now, even when
// the old credential was made under a longer one.
func TestRenewAPITokenLifeCap(t *testing.T) {
	svc, _ := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	svc.cfg.TokenMaxTTL = 24 * time.Hour
	got, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
	if err != nil {
		t.Fatal(err)
	}
	if life := got.ExpiresAt.Sub(got.CreatedAt); life > 24*time.Hour || life <= 0 {
		t.Fatalf("the successor lives %s under a 24h cap", life)
	}
}

// Who may renew: an enrollment credential presenting itself, on a node
// that writes tokens and holds the server ring.
func TestRenewAPITokenRefusals(t *testing.T) {
	svc, sink := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	runner, err := svc.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "30d"))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.CreateAPIToken(adminCtx(), createReq("root", "admin", "*", "30d"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.CreateAPIToken(adminCtx(), createReq("cell-2-enrollment", "enrollment", "*", "30d"))
	if err != nil {
		t.Fatal(err)
	}
	ticket := controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Principal: controlplane.Principal{Kind: controlplane.PrincipalFleetTicket, ID: "fleet_ticket:1"}, Role: controlplane.RoleEnrollment, Fleet: true})
	for name, tc := range map[string]struct {
		ctx       context.Context
		presented string
	}{
		"no caller":                   {context.Background(), old.Token},
		"the admin token":             {adminCtx(), old.Token},
		"an admin API token":          {callerCtx(t, svc, admin.Token), admin.Token},
		"a runner token":              {callerCtx(t, svc, runner.Token), runner.Token},
		"a fleet ticket":              {ticket, old.Token},
		"another credential's bearer": {callerCtx(t, svc, old.Token), other.Token},
		"a bearer that is no token":   {callerCtx(t, svc, old.Token), "not-a-token"},
		"no bearer":                   {callerCtx(t, svc, old.Token), ""},
	} {
		if _, err := svc.RenewAPIToken(tc.ctx, tc.presented); !errors.Is(err, ErrAPITokenRenewEnrollmentOnly) {
			t.Errorf("%s: %v, want ErrAPITokenRenewEnrollmentOnly", name, err)
		}
	}
	oldCtx := callerCtx(t, svc, old.Token)
	// A token whose stored role is not enrollment, under an enrollment
	// access (an edge that built it wrong): refused on the record.
	odd := controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: runner.ID}, Role: controlplane.RoleEnrollment, Fleet: true})
	if _, err := svc.RenewAPIToken(odd, runner.Token); !errors.Is(err, ErrAPITokenRenewEnrollmentOnly) {
		t.Fatalf("a runner record under an enrollment access: %v", err)
	}

	// The control plane refuses: the named error, a record, no successor.
	svc.SetCredentialRenewal(refuseRenewal{reason: "account suspended\nsecond line"})
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokenRenewalRefused) || !strings.Contains(err.Error(), "account suspended") {
		t.Fatalf("a refused renewal: %v", err)
	}
	recs := sink.kind(KindAPITokenRenew)
	if len(recs) != 1 || recs[0].Result != auditlog.APIResultDenied || !strings.Contains(recs[0].Reason, "refused: account suspendedsecond line") {
		t.Fatalf("the refusal's record = %+v", recs)
	}
	wantID, _ := identitywire.RenewalTokenID(old.ID)
	if _, found, _ := svc.APITokenLookup().LookupToken(wantID); found {
		t.Fatal("a refused renewal stored a successor")
	}
	// What the seam is asked.
	ask := &askRenewal{}
	svc.SetCredentialRenewal(ask)
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); err != nil {
		t.Fatal(err)
	}
	if ask.got != (controlplane.CredentialRenewalRequest{TokenID: old.ID, SuccessorID: wantID, OwnerRef: identity.OwnerRefForTeam("*"), CellID: "cell-1"}) {
		t.Fatalf("the seam was asked %+v", ask.got)
	}
	// The open-source no-op allows it.
	svc.SetCredentialRenewal(controlplane.Noop().CredentialRenewal)
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); err != nil {
		t.Fatalf("the no-op seam: %v", err)
	}

	// No server ring here: a data node, or none configured. The caller is
	// checked first: anyone but the enrollment credential gets 403
	// whatever the node can do.
	for name, edit := range map[string]func(*Service){
		"no key ring": func(s *Service) { s.cipher = nil },
		"a data node": func(s *Service) {
			s.cfg.EnableCluster, s.cfg.ClusterOrchestratorRemote, s.cfg.NodeRole = true, true, config.NodeRoleServer
			s.cluster = fakeTokenServer{newFakeTokenCluster()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newRenewalService(t)
			c := newEnrollmentCredential(t, s, "30d")
			ctx := callerCtx(t, s, c.Token)
			r, err := s.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "30d"))
			if err != nil {
				t.Fatal(err)
			}
			rctx := callerCtx(t, s, r.Token)
			edit(s)
			if _, err := s.RenewAPIToken(ctx, c.Token); !errors.Is(err, ErrAPITokenRenewalUnavailable) {
				t.Fatalf("%v, want ErrAPITokenRenewalUnavailable", err)
			}
			if _, err := s.RenewAPIToken(rctx, r.Token); !errors.Is(err, ErrAPITokenRenewEnrollmentOnly) {
				t.Fatalf("a runner token: %v, want ErrAPITokenRenewEnrollmentOnly", err)
			}
		})
	}
	// A worker sends the renewal on to a server; one reaching the service
	// here is refused, not tried.
	worker, _ := newRenewalService(t)
	wc := newEnrollmentCredential(t, worker, "30d")
	wctx := callerCtx(t, worker, wc.Token)
	worker.cfg.EnableCluster, worker.cfg.NodeRole = true, config.NodeRoleWorker
	if _, err := worker.RenewAPIToken(wctx, wc.Token); !errors.Is(err, ErrAPITokenInvalid) {
		t.Fatalf("on a worker: %v", err)
	}
}

type refuseRenewal struct{ reason string }

func (r refuseRenewal) AllowCredentialRenewal(context.Context, controlplane.CredentialRenewalRequest) error {
	return errors.New(r.reason)
}

type askRenewal struct {
	got controlplane.CredentialRenewalRequest
}

func (a *askRenewal) AllowCredentialRenewal(_ context.Context, req controlplane.CredentialRenewalRequest) error {
	a.got = req
	return nil
}

// The key-ring gap: a successor made under a key the ring no longer holds,
// and never used, is replaced under the same id with a secret made under
// the current key. While the ring still holds the key, a retry gets the
// first secret back. A used successor is never replaced.
func TestRenewAPITokenKeyRingGap(t *testing.T) {
	svc, _ := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	first, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	firstKey := svc.cipher.CurrentKeyID()
	next := make([]byte, 32)
	next[0] = 7
	// A rotation that keeps the old key: the same successor comes back.
	if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey}, {ID: firstKey + 1, Key: next, Current: true}}); err != nil {
		t.Fatal(err)
	}
	again, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil || again.Token != first.Token {
		t.Fatalf("after a rotation that kept the key: %q, %v; want the first successor", again.Token, err)
	}
	// The old key retired: the successor cannot be made again, nobody used
	// it, so it is replaced.
	if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey + 1, Current: true}}); err != nil {
		t.Fatal(err)
	}
	// A call the first secret authenticated just before the replace.
	staleCtx := callerCtx(t, svc, first.Token)
	replaced, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil || replaced.Token == first.Token || replaced.ID != first.ID {
		t.Fatalf("after the key left the ring: %+v, %v", replaced.APIToken, err)
	}
	if authenticates(svc, first.Token) || !authenticates(svc, replaced.Token) || !authenticates(svc, old.Token) {
		t.Fatal("the replaced secret must stop, the new one and the old credential work")
	}
	// That call, already past the edge, renews nothing with the stale secret.
	if _, err := svc.RenewAPIToken(staleCtx, first.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("a renewal with the replaced secret: %v", err)
	}
	if list, _ := svc.ListAPITokens(adminCtx()); len(list.Tokens) != 2 {
		t.Fatalf("one successor after the replace: %+v", list.Tokens)
	}
	// And a retry now gets the replacement.
	if again, err := svc.RenewAPIToken(oldCtx, old.Token); err != nil || again.Token != replaced.Token {
		t.Fatalf("a retry after the replace: %v", err)
	}
	// That call is no first use of the replacement: not at the edge (the
	// record holds another secret now), and not where the mark is written
	// (a mark that left before the replace landed after it).
	marked, unchanged := firstUseCount("marked"), firstUseCount("unchanged")
	svc.NoteAPITokenUse(staleCtx, first.ID, first.Token)
	waitFirstUses(svc)
	if firstUseCount("unchanged") != unchanged {
		t.Fatal("the edge sent a mark for a secret the record no longer holds")
	}
	staleHash := identitywire.HashAPITokenSecret(mustParseToken(t, first.Token).Secret)
	if _, wrote, err := svc.markAPITokenFirstUseLocal(context.Background(), first.ID, staleHash[:], tokenSvcNow); err != nil || wrote {
		t.Fatalf("a mark from the replaced secret: wrote %v, %v", wrote, err)
	}
	if rec, _, _ := svc.APITokenLookup().LookupToken(replaced.ID); !rec.FirstUsedAt.IsZero() || firstUseCount("marked") != marked || !authenticates(svc, old.Token) {
		t.Fatal("a call made with the replaced secret counted as the replacement's first use")
	}
	// Used: the old credential is gone, so nothing is replaced.
	svc.NoteAPITokenUse(callerCtx(t, svc, replaced.Token), replaced.ID, replaced.Token)
	waitFirstUses(svc)
	if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey + 2, Key: bytes.Repeat([]byte{9}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("a renewal after the successor's use: %v", err)
	}
	if !authenticates(svc, replaced.Token) {
		t.Fatal("a used successor was replaced")
	}
}

// markingTokenWorker is a worker whose cluster value could also write a
// first use, so only the mirror keeps the worker from marking.
type markingTokenWorker struct{ fakeTokenWorker }

func (markingTokenWorker) MarkAPITokenFirstUse(context.Context, string, []byte, time.Time) (identity.TokenRecord, bool, error) {
	return identity.TokenRecord{}, true, nil
}

// renewalCluster is a Raft server's token store as the service sees it,
// with the FSM's renewal and first-use rules (the FSM's own tests prove
// those): one successor per token, a replace only while unused, a first
// use once that deletes the token a successor renews.
type renewalCluster struct {
	*fakeTokenCluster
	marks    int
	markErr  []error
	unstable bool // answer a successor that changes on every write
}

func (c *renewalCluster) AuditCallerWritesAllowed() bool { return true }

func (c *renewalCluster) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.rows[id]
	return r, ok, true
}

func (c *renewalCluster) WriteAPIToken(ctx context.Context, req cluster.APITokenWriteRequest) (cluster.APITokenWriteResponse, error) {
	if req.Delete {
		// A revoke ends the chain of unused successors after it.
		resp, err := c.fakeTokenCluster.WriteAPIToken(ctx, req)
		if err != nil {
			return resp, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		for from := req.ID; len(resp.EndedRenewals) < identitywire.RenewalChainMax; {
			nextID, _ := identitywire.RenewalTokenID(from)
			next, pending := c.rows[nextID]
			if !pending || next.RenewedFrom != from || !next.FirstUsedAt.IsZero() {
				break
			}
			delete(c.rows, nextID)
			resp.EndedRenewals = append(resp.EndedRenewals, nextID)
			from = nextID
		}
		return resp, nil
	}
	if req.Token.RenewedFrom == "" {
		return c.fakeTokenCluster.WriteAPIToken(ctx, req)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, req)
	if len(c.writeErr) > 0 {
		err := c.writeErr[0]
		c.writeErr = c.writeErr[1:]
		if err != nil {
			return cluster.APITokenWriteResponse{}, err
		}
	}
	old, ok := c.rows[req.Token.RenewedFrom]
	if !ok {
		return cluster.APITokenWriteResponse{}, identity.ErrRenewedTokenGone
	}
	if err := identity.CheckRenewal(old, req.Token); err != nil {
		return cluster.APITokenWriteResponse{}, err
	}
	cur, ok := c.rows[req.Token.ID]
	if c.unstable && ok {
		// The real hash with one more byte, a count of the writes: it
		// changes on every write and, one byte too long, can never be a
		// hash the renewal makes again. Changing a byte in place could
		// land on the real value (1 time in 256 for one byte), and the
		// renewal would then settle (#2445).
		cur.SecretHash = append(cur.SecretHash[:sha256.Size:sha256.Size], byte(len(c.writes)))
		c.rows[cur.ID] = cur
		return cluster.APITokenWriteResponse{Token: cur}, nil
	}
	if ok && !(len(req.ReplaceHash) > 0 && cur.FirstUsedAt.IsZero() && bytes.Equal(cur.SecretHash, req.ReplaceHash)) {
		return cluster.APITokenWriteResponse{Token: cur}, nil
	}
	c.rows[req.Token.ID] = req.Token
	return cluster.APITokenWriteResponse{Token: req.Token}, nil
}

func (c *renewalCluster) MarkAPITokenFirstUse(_ context.Context, id string, secretHash []byte, at time.Time) (identity.TokenRecord, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.marks++
	if len(c.markErr) > 0 {
		err := c.markErr[0]
		c.markErr = c.markErr[1:]
		if err != nil {
			return identity.TokenRecord{}, false, err
		}
	}
	rec, ok := c.rows[id]
	if !ok || !rec.FirstUsedAt.IsZero() || !bytes.Equal(rec.SecretHash, secretHash) {
		return identity.TokenRecord{}, false, nil
	}
	rec.FirstUsedAt = at.UTC()
	c.rows[id] = rec
	delete(c.rows, rec.RenewedFrom)
	return rec, true, nil
}

func newRenewalClusterService(t *testing.T) (*Service, *renewalCluster, *renewSink) {
	t.Helper()
	svc, sink := newRenewalService(t)
	rc := &renewalCluster{fakeTokenCluster: newFakeTokenCluster()}
	svc.cfg.EnableCluster, svc.cfg.NodeRole = true, config.NodeRoleServer
	svc.cluster = rc
	return svc, rc, sink
}

// On a Raft server the renewal and the mark go through the cluster: its
// verdicts map to the service's, and a mark that cannot be written yet
// (an upgrade not finished) or fails waits before it is tried again.
func TestRenewAPITokenOnAServer(t *testing.T) {
	svc, rc, sink := newRenewalClusterService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	waitFirstUses(svc)
	got, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := svc.RenewAPIToken(oldCtx, old.Token); err != nil || again.Token != got.Token {
		t.Fatalf("a retry on a server: %v", err)
	}
	last := rc.writes[len(rc.writes)-1]
	if last.Token.RenewedFrom != old.ID || len(last.ReplaceHash) != 0 {
		t.Fatalf("the write = %+v", last)
	}
	if n := len(sink.kind(KindAPITokenRenew)); n != 2 {
		t.Fatalf("%d renewal records, want 2", n)
	}

	// The cluster's refusals.
	for _, tc := range []struct {
		err  error
		want error
	}{
		{identity.ErrRenewedTokenGone, ErrAPITokenRenewedGone},
		{cluster.ErrAPITokenIDTaken, ErrAPITokenRenewalConflict},
		{cluster.ErrAPITokenNameTaken, ErrAPITokenRenewalConflict},
		{identity.ErrTokenRenewal, ErrAPITokenInvalid},
		{cluster.ErrClusterVersion, ErrAPITokenClusterVersion},
		{errors.New("no leader"), ErrAPITokensUnavailable},
	} {
		rc.writeErr = []error{fmt.Errorf("wrapped: %w", tc.err)}
		if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, tc.want) {
			t.Errorf("%v: %v, want %v", tc.err, err, tc.want)
		}
	}

	// A successor that keeps changing under the renewal: it gives up.
	rc.mu.Lock()
	settled := rc.rows[got.ID]
	rc.unstable = true
	rc.mu.Unlock()
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokensUnavailable) {
		t.Fatalf("a successor that never settles: %v", err)
	}
	rc.mu.Lock()
	rc.unstable = false
	rc.rows[got.ID] = settled
	rc.mu.Unlock()

	// The mark: held back while the servers upgrade, retried after a
	// failure's pause, never twice at once.
	newCtx := callerCtx(t, svc, got.Token)
	rc.markErr = []error{cluster.ErrClusterVersion}
	held := firstUseCount("held_back")
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token)
	waitFirstUses(svc)
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token) // inside the pause
	waitFirstUses(svc)
	if rc.marks != 1 || firstUseCount("held_back") != held+1 {
		t.Fatalf("marks %d while held back", rc.marks)
	}
	advanceTokenClock(t, svc, apiTokenFirstUseHeldBack+time.Second)
	rc.markErr = []error{errors.New("leader lost")}
	failed := firstUseCount("failed")
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token)
	waitFirstUses(svc)
	if rc.marks != 2 || firstUseCount("failed") != failed+1 {
		t.Fatalf("marks %d after the pause", rc.marks)
	}
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token) // inside the failure's pause
	waitFirstUses(svc)
	advanceTokenClock(t, svc, apiTokenFirstUseHeldBack+apiTokenFirstUseRetry+2*time.Second)
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token)
	waitFirstUses(svc)
	if rc.marks != 3 {
		t.Fatalf("marks %d, want 3", rc.marks)
	}
	if _, found, _ := rc.LookupToken(old.ID); found {
		t.Fatal("the mark did not revoke the old credential")
	}
	if n := len(sink.kind(KindAPITokenRenewProven)); n != 1 {
		t.Fatalf("%d proof records, want 1", n)
	}
	// Used now: no more marks, and the old credential renews nothing.
	svc.NoteAPITokenUse(newCtx, got.ID, got.Token)
	waitFirstUses(svc)
	if rc.marks != 3 {
		t.Fatal("a used token was marked again")
	}
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("the old credential after the proof: %v", err)
	}
}

// Another server wrote the mark first: this one counts no change and
// writes no proof record.
func TestNoteAPITokenUseAnotherServerFirst(t *testing.T) {
	svc, rc, sink := newRenewalClusterService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	got, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
	if err != nil {
		t.Fatal(err)
	}
	waitFirstUses(svc)
	ctx := callerCtx(t, svc, got.Token)
	// The server's copy has no first use yet; the leader's has.
	rc.markErr = nil
	rc.mu.Lock()
	rec := rc.rows[got.ID]
	rc.mu.Unlock()
	unchanged := firstUseCount("unchanged")
	view := &laggingView{renewalCluster: rc, rec: rec}
	svc.cluster = view
	rc.mu.Lock()
	r := rc.rows[got.ID]
	r.FirstUsedAt = time.Now()
	rc.rows[got.ID] = r
	rc.mu.Unlock()
	svc.NoteAPITokenUse(ctx, got.ID, got.Token)
	waitFirstUses(svc)
	if firstUseCount("unchanged") != unchanged+1 || len(sink.kind(KindAPITokenRenewProven)) != 0 {
		t.Fatal("a mark another server wrote first must count as no change and write no proof")
	}
}

// laggingView is a server whose own copy is behind the leader's.
type laggingView struct {
	*renewalCluster
	rec identity.TokenRecord
}

func (v *laggingView) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	if id == v.rec.ID {
		return v.rec, true, true
	}
	return v.renewalCluster.LookupToken(id)
}

// A stored successor that expired unused (another server's clock) is
// replaced, as one no key makes again.
func TestRenewAPITokenReplacesAnExpiredSuccessor(t *testing.T) {
	svc, rc, _ := newRenewalClusterService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	first, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	r := rc.rows[first.ID]
	r.ExpiresAt = tokenSvcNow.Add(-time.Minute)
	rc.rows[first.ID] = r
	rc.mu.Unlock()
	advanceTokenClock(t, svc, time.Second) // a renewal later, so its own secret is another
	got, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil || got.Token == first.Token || !got.ExpiresAt.After(tokenSvcNow) {
		t.Fatalf("an expired successor = %+v, %v; want a new one", got.APIToken, err)
	}
	if w := rc.writes[len(rc.writes)-1]; !bytes.Equal(w.ReplaceHash, r.SecretHash) {
		t.Fatal("the replace must name the expired successor's hash")
	}
}

// A used successor answered for a renewal (the store raced the proof) is
// refused, never handed out.
func TestRenewAPITokenUsedSuccessor(t *testing.T) {
	svc, rc, _ := newRenewalClusterService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	first, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	r := rc.rows[first.ID]
	r.FirstUsedAt = tokenSvcNow
	r.SecretHash = bytes.Repeat([]byte{3}, 32) // no key makes it
	rc.rows[first.ID] = r
	rc.mu.Unlock()
	if _, err := svc.RenewAPIToken(oldCtx, old.Token); !errors.Is(err, ErrAPITokenRenewedGone) {
		t.Fatalf("a used successor: %v", err)
	}
}

// NoteAPITokenUse marks only where the token store is written, only a
// token not yet used, and once however many calls arrive at once.
func TestNoteAPITokenUse(t *testing.T) {
	t.Run("identity off", func(t *testing.T) {
		svc := newTokenService(t, false)
		svc.NoteAPITokenUse(context.Background(), "tok_abcdefghijkl", "")
		svc.NoteAPITokenUse(context.Background(), "tok_abcdefghijkl", "")
		var nilSvc *Service
		nilSvc.NoteAPITokenUse(context.Background(), "tok_abcdefghijkl", "")
	})
	t.Run("a worker", func(t *testing.T) {
		// Its cluster could write a first use; the token mirror is what
		// says this node does not.
		svc := newTokenService(t, true)
		svc.cfg.EnableCluster, svc.cfg.NodeRole = true, config.NodeRoleWorker
		svc.cluster = markingTokenWorker{fakeTokenWorker{newFakeTokenCluster()}}
		if err := svc.StartAPITokens(t.Context()); err != nil {
			t.Fatal(err)
		}
		if svc.apiTokenMirror == nil || svc.apiTokenFirstUseMarker() != nil {
			t.Fatal("a worker writes no first use")
		}
		svc.NoteAPITokenUse(context.Background(), "tok_abcdefghijkl", "")
	})
	t.Run("a cluster node with no token store", func(t *testing.T) {
		svc := newTokenService(t, true)
		svc.cfg.EnableCluster = true
		svc.cluster = cluster.NewNoop("node-a", "http://node-a", "")
		if svc.apiTokenFirstUseMarker() != nil {
			t.Fatal("no store, no marker")
		}
	})
	t.Run("once on a single node", func(t *testing.T) {
		svc, _ := newRenewalService(t)
		created, err := svc.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "30d"))
		if err != nil {
			t.Fatal(err)
		}
		ctx := callerCtx(t, svc, created.Token)
		marked := firstUseCount("marked")
		// Only the bearer the call presented, of this token, marks it.
		other, err := svc.CreateAPIToken(adminCtx(), createReq("ci-2", "runner", "payments", "30d"))
		if err != nil {
			t.Fatal(err)
		}
		for _, bearer := range []string{"", "not-a-token", other.Token} {
			svc.NoteAPITokenUse(ctx, created.ID, bearer)
		}
		waitFirstUses(svc)
		if firstUseCount("marked") != marked {
			t.Fatal("a call marked a token with a bearer that is not its own")
		}
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { svc.NoteAPITokenUse(ctx, created.ID, created.Token) })
		}
		wg.Wait()
		waitFirstUses(svc)
		if firstUseCount("marked") != marked+1 {
			t.Fatalf("marked %d times", firstUseCount("marked")-marked)
		}
		rec, _, _ := svc.APITokenLookup().LookupToken(created.ID)
		if !rec.FirstUsedAt.Equal(tokenSvcNow) {
			t.Fatalf("first use = %v, want %v", rec.FirstUsedAt, tokenSvcNow)
		}
		// A later call writes nothing.
		advanceTokenClock(t, svc, time.Hour)
		svc.NoteAPITokenUse(ctx, created.ID, created.Token)
		waitFirstUses(svc)
		if again, _, _ := svc.APITokenLookup().LookupToken(created.ID); !again.FirstUsedAt.Equal(tokenSvcNow) || firstUseCount("marked") != marked+1 {
			t.Fatal("a later call changed the first use")
		}
		// Unknown tokens are not marked.
		svc.NoteAPITokenUse(ctx, "tok_abcdefghijkl", created.Token)
	})
	t.Run("a used token takes no claim and sends no mark", func(t *testing.T) {
		// A server, so the cluster's marker counts every mark it is sent.
		svc, rc, _ := newRenewalClusterService(t)
		created, err := svc.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "30d"))
		if err != nil {
			t.Fatal(err)
		}
		ctx := callerCtx(t, svc, created.Token)
		svc.NoteAPITokenUse(ctx, created.ID, created.Token)
		waitFirstUses(svc)
		held := func() (time.Time, bool) {
			svc.apiTokenFirstUses.mu.Lock()
			defer svc.apiTokenFirstUses.mu.Unlock()
			until, ok := svc.apiTokenFirstUses.until[created.ID]
			return until, ok
		}
		first, ok := held()
		if rc.marks != 1 || !ok {
			t.Fatalf("the first call: %d marks, held %v", rc.marks, ok)
		}
		// Past every pause: only the record's first use keeps the call
		// from claiming the token and sending a mark again.
		advanceTokenClock(t, svc, time.Hour)
		svc.NoteAPITokenUse(ctx, created.ID, created.Token)
		waitFirstUses(svc)
		if again, _ := held(); rc.marks != 1 || !again.Equal(first) {
			t.Fatalf("a call by a used token: %d marks, held until %v (was %v)", rc.marks, again, first)
		}
	})
	t.Run("a store that fails", func(t *testing.T) {
		svc, _ := newRenewalService(t)
		created, err := svc.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "30d"))
		if err != nil {
			t.Fatal(err)
		}
		ctx := callerCtx(t, svc, created.Token)
		_ = svc.store.Close()
		failed := firstUseCount("failed")
		svc.NoteAPITokenUse(ctx, created.ID, created.Token)
		waitFirstUses(svc)
		if firstUseCount("failed") != failed+1 {
			t.Fatal("a failed mark must be counted")
		}
		if rec, _, _ := svc.APITokenLookup().LookupToken(created.ID); !rec.FirstUsedAt.IsZero() {
			t.Fatal("a failed mark changed the set")
		}
	})
}

// The held tokens are bounded: past the bound a token's call marks
// nothing, and a held token whose pause is over makes room.
func TestAPITokenFirstUsesBound(t *testing.T) {
	var m apiTokenFirstUses
	now := tokenSvcNow
	for i := range apiTokenFirstUseMaxHeld {
		if !m.claim(fmt.Sprintf("tok_%012d", i), now) {
			t.Fatalf("claim %d refused", i)
		}
	}
	skipped := firstUseCount("skipped")
	if m.claim("tok_overflowxxxx", now) || firstUseCount("skipped") != skipped+1 {
		t.Fatal("a claim past the bound must be skipped")
	}
	m.release("tok_000000000000", now.Add(time.Second))
	if m.claim("tok_overflowxxxx", now) {
		t.Fatal("a pause not over yet makes no room")
	}
	if !m.claim("tok_overflowxxxx", now.Add(2*time.Second)) {
		t.Fatal("a pause that is over makes room")
	}
	if m.claim("tok_000000000001", now.Add(time.Hour)) {
		t.Fatal("a mark that runs is never claimed twice")
	}
}

// GetAPIToken: one token, never a hash; gone or expired is not found.
func TestGetAPIToken(t *testing.T) {
	svc, _ := newRenewalService(t)
	created, err := svc.CreateAPIToken(adminCtx(), createReq("ci", "runner", "payments", "1d"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetAPIToken(adminCtx(), "nope"); !errors.Is(err, ErrAPITokenInvalid) {
		t.Fatalf("a bad id: %v", err)
	}
	if _, err := svc.GetAPIToken(adminCtx(), "tok_abcdefghijkl"); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("an unknown id: %v", err)
	}
	view, err := svc.GetAPIToken(adminCtx(), " "+created.ID+" ")
	if err != nil || view.ID != created.ID || view.FirstUsedAt != nil || view.RenewedFrom != "" {
		t.Fatalf("view = %+v, %v", view, err)
	}
	advanceTokenClock(t, svc, 2*24*time.Hour)
	if _, err := svc.GetAPIToken(adminCtx(), created.ID); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("an expired token: %v", err)
	}
	if err := svc.RevokeAPIToken(adminCtx(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetAPIToken(adminCtx(), created.ID); !errors.Is(err, ErrAPITokenNotFound) {
		t.Fatalf("a revoked token: %v", err)
	}
	stale, _ := newRenewalService(t)
	stale.cfg.EnableCluster, stale.cfg.NodeRole = true, config.NodeRoleServer
	stale.cluster = cluster.NewNoop("node-a", "http://node-a", "")
	if _, err := stale.GetAPIToken(adminCtx(), created.ID); !errors.Is(err, ErrAPITokensUnavailable) {
		t.Fatalf("a node that cannot read the list: %v", err)
	}
	if _, err := stale.RenewAPIToken(tokenCtxFor(created.ID, controlplane.RoleEnrollment), created.Token); !errors.Is(err, ErrAPITokensUnavailable) {
		t.Fatalf("a renewal on a node that cannot read the list: %v", err)
	}
}

// tokenCtxFor is a token caller's context with no authenticator.
func tokenCtxFor(id string, role controlplane.Role) context.Context {
	return controlplane.ContextWithAccess(context.Background(), controlplane.Access{
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: id}, Role: role, Fleet: true})
}

// The noise filter on the seam's reason.
func TestNoControlText(t *testing.T) {
	if got := noControlText("a\x1b[2Jb\x7f\nc"); got != "a[2Jbc" {
		t.Fatalf("got %q", got)
	}
	if got := noControlText(strings.Repeat("x", 600)); len(got) != 512 {
		t.Fatalf("len %d", len(got))
	}
}

// A revoke ends the renewal still pending (the #2318 review's P2): the
// unused successor stops working with the old credential, and a record
// names both. A used successor stays (its first use already revoked the
// old one); the expiry sweep leaves an unused one; a revoke of the old id
// once it is gone still ends one. The revoke's answer never changes.
func TestRevokeAPITokenEndsPendingRenewal(t *testing.T) {
	ended := func(t *testing.T, sink *renewSink, old, next string) {
		t.Helper()
		recs := sink.kind(KindAPITokenRenewEnded)
		if len(recs) != 1 || recs[0].Request.Target != next || !strings.Contains(recs[0].Reason, "renewed_from="+old) ||
			!strings.Contains(recs[0].Reason, "successor="+next) || !strings.Contains(recs[0].Reason, "revoke") ||
			recs[0].Caller == nil || recs[0].Caller.Kind != string(controlplane.PrincipalOperator) {
			t.Fatalf("records of an ended renewal = %+v", recs)
		}
	}
	t.Run("a single node", func(t *testing.T) {
		svc, sink := newRenewalService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		next, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
			t.Fatal(err)
		}
		if authenticates(svc, old.Token) || authenticates(svc, next.Token) {
			t.Fatal("a revoke left the old credential or its unused successor working")
		}
		if list, _ := svc.ListAPITokens(adminCtx()); len(list.Tokens) != 0 {
			t.Fatalf("after the revoke: %+v", list.Tokens)
		}
		ended(t, sink, old.ID, next.ID)
		// Again: the same answer, nothing more ended.
		if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil || len(sink.kind(KindAPITokenRenewEnded)) != 1 {
			t.Fatalf("a second revoke: %v", err)
		}
	})
	t.Run("a used successor stays", func(t *testing.T) {
		svc, sink := newRenewalService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		next, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
		if err != nil {
			t.Fatal(err)
		}
		svc.NoteAPITokenUse(callerCtx(t, svc, next.Token), next.ID, next.Token)
		waitFirstUses(svc)
		if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
			t.Fatal(err)
		}
		if !authenticates(svc, next.Token) || len(sink.kind(KindAPITokenRenewEnded)) != 0 {
			t.Fatal("a revoke of the old id ended a used successor")
		}
	})
	t.Run("after the sweep", func(t *testing.T) {
		svc, sink := newRenewalService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		// Renewed 20 days in, so the successor outlives the old one.
		advanceTokenClock(t, svc, 20*24*time.Hour)
		next, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
		if err != nil {
			t.Fatal(err)
		}
		advanceTokenClock(t, svc, 30*24*time.Hour+apiTokenRetentionAfterExpiry+time.Hour)
		if n := svc.SweepExpiredAPITokens(context.Background()); n != 1 {
			t.Fatalf("the sweep took %d tokens, want the old one only", n)
		}
		if _, found, _ := svc.APITokenLookup().LookupToken(next.ID); !found {
			t.Fatal("the sweep ended the successor")
		}
		if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
			t.Fatal(err)
		}
		if _, found, _ := svc.APITokenLookup().LookupToken(next.ID); found {
			t.Fatal("a revoke of the swept token left its unused successor")
		}
		ended(t, sink, old.ID, next.ID)
	})
	t.Run("a server", func(t *testing.T) {
		svc, rc, sink := newRenewalClusterService(t)
		old := newEnrollmentCredential(t, svc, "30d")
		next, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
			t.Fatal(err)
		}
		if _, found, _ := rc.LookupToken(next.ID); found {
			t.Fatal("a revoke left the unused successor")
		}
		ended(t, sink, old.ID, next.ID)
	})
}

// From the #2318 review's probe: an admin revokes the enrollment credential
// (say it leaked) after someone renewed it and before anyone used the
// successor. Nothing that works is left.
func TestRevokeAPITokenLeavesNoSuccessor(t *testing.T) {
	svc, _ := newRenewalService(t)
	old := newEnrollmentCredential(t, svc, "30d")
	// Whoever holds the leaked plaintext renews it and keeps the successor.
	succ, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
	if err != nil {
		t.Fatal(err)
	}
	waitFirstUses(svc)
	if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
		t.Fatal(err)
	}
	if authenticates(svc, old.Token) {
		t.Fatal("the revoked credential still works")
	}
	if authenticates(svc, succ.Token) {
		t.Fatalf("the revoked credential's unused successor %s still works", succ.ID)
	}
	if list, _ := svc.ListAPITokens(adminCtx()); len(list.Tokens) != 0 {
		t.Fatalf("tokens left after the revoke: %+v", list.Tokens)
	}
}

// From the #2318 review's probe (P2-2), on both backends: the thief
// renews the old credential, then renews the successor with the
// successor, before that successor's first use lands. An admin revokes
// the old credential in that window. The revoke ends the whole chain, and
// writes one record per link, each naming the token it renewed.
func TestRevokeAPITokenEndsTheRenewalChain(t *testing.T) {
	for name, build := range map[string]func(t *testing.T) (*Service, *renewSink){
		"a single node": newRenewalService,
		"a server": func(t *testing.T) (*Service, *renewSink) {
			svc, _, sink := newRenewalClusterService(t)
			return svc, sink
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, sink := build(t)
			old := newEnrollmentCredential(t, svc, "30d")
			s1, err := svc.RenewAPIToken(callerCtx(t, svc, old.Token), old.Token)
			if err != nil {
				t.Fatal(err)
			}
			s2, err := svc.RenewAPIToken(callerCtx(t, svc, s1.Token), s1.Token)
			if err != nil {
				t.Fatalf("renew the unused successor: %v", err)
			}
			if err := svc.RevokeAPIToken(adminCtx(), old.ID); err != nil {
				t.Fatal(err)
			}
			for _, tok := range []string{old.Token, s1.Token, s2.Token} {
				if authenticates(svc, tok) {
					t.Fatal("a token of the chain still works after the revoke")
				}
			}
			if list, _ := svc.ListAPITokens(adminCtx()); len(list.Tokens) != 0 {
				t.Fatalf("tokens left after the revoke: %+v", list.Tokens)
			}
			recs := sink.kind(KindAPITokenRenewEnded)
			if len(recs) != 2 {
				t.Fatalf("%d records of an ended renewal, want one per link: %+v", len(recs), recs)
			}
			for i, want := range []struct{ from, next string }{{old.ID, s1.ID}, {s1.ID, s2.ID}} {
				r := recs[i]
				if r.Request.Target != want.next || !strings.Contains(r.Reason, "renewed_from="+want.from+" ") ||
					!strings.Contains(r.Reason, "successor="+want.next+" ") || !strings.Contains(r.Reason, "the revoke of "+old.ID+" ") {
					t.Fatalf("record %d = %+v, want %s renewing %s", i, r, want.next, want.from)
				}
			}
		})
	}
}

// A revoke that ended RenewalChainMax links says so in the log, with the
// last one, whose revoke ends the rest; one that ended fewer does not.
func TestRecordAPITokenRenewEndedAtTheBound(t *testing.T) {
	svc, sink := newRenewalService(t)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	ids := make([]string, identitywire.RenewalChainMax)
	for i := range ids {
		ids[i], _ = identitywire.RenewalTokenID(fmt.Sprintf("tok_%012d", i))
	}
	svc.recordAPITokenRenewEnded(adminCtx(), "tok_abcdefghijkl", ids[:len(ids)-1])
	if logs.Len() != 0 || len(sink.kind(KindAPITokenRenewEnded)) != len(ids)-1 {
		t.Fatalf("below the bound: log %q, %d records", logs.String(), len(sink.kind(KindAPITokenRenewEnded)))
	}
	svc.recordAPITokenRenewEnded(adminCtx(), "tok_abcdefghijkl", ids)
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "last="+ids[len(ids)-1]) {
		t.Fatalf("at the bound: log %q", logs.String())
	}
}

// From the #2318 review's probe, on both backends: a key-ring-gap replace
// races the first call of the replaced secret. The call passed the edge
// before the replace; its note, and a mark that left before the replace,
// land after it. Neither proves the replacement (a secret that caller
// never had), and the old credential keeps working.
func TestRenewAPITokenReplaceThenStaleMark(t *testing.T) {
	for name, build := range map[string]func(t *testing.T) *Service{
		"a single node": func(t *testing.T) *Service { svc, _ := newRenewalService(t); return svc },
		"a server":      func(t *testing.T) *Service { svc, _, _ := newRenewalClusterService(t); return svc },
	} {
		t.Run(name, func(t *testing.T) {
			svc := build(t)
			old := newEnrollmentCredential(t, svc, "30d")
			oldCtx := callerCtx(t, svc, old.Token)
			waitFirstUses(svc)
			first, err := svc.RenewAPIToken(oldCtx, old.Token)
			if err != nil {
				t.Fatal(err)
			}
			firstKey := svc.cipher.CurrentKeyID()
			if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey + 1, Key: []byte("0123456789abcdef0123456789abcdef"), Current: true}}); err != nil {
				t.Fatal(err)
			}
			staleCtx := callerCtx(t, svc, first.Token) // passed the edge with the first secret
			replaced, err := svc.RenewAPIToken(oldCtx, old.Token)
			if err != nil || replaced.Token == first.Token {
				t.Fatalf("the replace = %+v, %v", replaced.APIToken, err)
			}
			// The edge's note for the stale call runs now, after the replace,
			// and a mark from that secret reaches the store after it too.
			svc.NoteAPITokenUse(staleCtx, first.ID, first.Token)
			waitFirstUses(svc)
			staleHash := identitywire.HashAPITokenSecret(mustParseToken(t, first.Token).Secret)
			if _, wrote, err := svc.apiTokenFirstUseMarker()(context.Background(), first.ID, staleHash[:], tokenSvcNow); err != nil || wrote {
				t.Fatalf("a mark from the replaced secret: wrote %v, %v", wrote, err)
			}
			if !authenticates(svc, old.Token) || authenticates(svc, first.Token) || !authenticates(svc, replaced.Token) {
				t.Fatal("after the stale mark: the old credential and the replacement must work, the replaced secret not")
			}
			if rec, _, _ := svc.APITokenLookup().LookupToken(replaced.ID); !rec.FirstUsedAt.IsZero() {
				t.Fatal("a call made with the replaced secret counted as the replacement's first use")
			}
		})
	}
}

// From the #2318 review (plant S07): the successor's secret is made under
// the ring's current key. A ring that also holds an older key, which then
// leaves, still makes the retry's secret again: the same successor comes
// back, and nothing is replaced.
func TestRenewAPITokenUnderTheCurrentKey(t *testing.T) {
	svc, rc, _ := newRenewalClusterService(t)
	firstKey := svc.cipher.CurrentKeyID()
	if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey}, {ID: firstKey + 1, Key: bytes.Repeat([]byte{5}, 32), Current: true}}); err != nil {
		t.Fatal(err)
	}
	old := newEnrollmentCredential(t, svc, "30d")
	oldCtx := callerCtx(t, svc, old.Token)
	got, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	// The older key leaves the ring; the retry comes a minute later.
	if err := svc.cipher.SetRing([]secrets.RingKey{{ID: firstKey + 1, Current: true}}); err != nil {
		t.Fatal(err)
	}
	advanceTokenClock(t, svc, time.Minute)
	again, err := svc.RenewAPIToken(oldCtx, old.Token)
	if err != nil || again.Token != got.Token {
		t.Fatalf("the retry after the older key left = %q, %v; want the first successor", again.Token, err)
	}
	for _, w := range rc.writes {
		if len(w.ReplaceHash) > 0 {
			t.Fatalf("the retry replaced the successor: %+v", w)
		}
	}
}
