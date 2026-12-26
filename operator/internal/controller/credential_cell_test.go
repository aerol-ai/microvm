package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeCell is the control cell's side of the enrollment credential, kept
// by the rules the server keeps (#2318): a call is authenticated by the
// token's plaintext; a token's first call is its first use, and a
// successor's first use revokes the token it renews; a renewal's
// successor has the id derived from the old one's, and a secret derived
// from the old secret, the new id and its time under the cell's key, so a
// retry before the successor's first use gets the same successor, and one
// after it is refused (credential_replaced).
type fakeCell struct {
	mu   sync.Mutex
	key  []byte
	now  func() time.Time
	life time.Duration
	// tokens are the tokens the cell takes, by plaintext.
	tokens map[string]*cellToken
	// calls are the calls, in order: "<route> <token id>".
	calls []string
	// renewErr refuses every renewal; noCreated answers whoami without
	// created_at, as a cell from before it; hidden answers 401 for these
	// token ids, as a server that has not caught up.
	renewErr  error
	noCreated bool
	hidden    map[string]bool
	// made counts the successors the cell made.
	made int
}

type cellToken struct {
	tok              identitywire.APIToken
	role             string
	created, expires time.Time
	firstUsed        time.Time
	// renewedFrom is the plaintext of the token this one renews.
	renewedFrom string
}

func newFakeCell(now func() time.Time, life time.Duration) *fakeCell {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &fakeCell{key: key, now: now, life: life, tokens: map[string]*cellToken{}, hidden: map[string]bool{}}
}

// add makes a token of role, made at created, and answers its plaintext.
func (f *fakeCell) add(role string, created time.Time) string {
	tok, err := identitywire.NewAPIToken(rand.Reader)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[tok.Plaintext()] = &cellToken{tok: tok, role: role, created: created, expires: created.Add(f.life)}
	return tok.Plaintext()
}

// successor is the plaintext and record of the token that renews the one
// with id old, if the cell holds it.
func (f *fakeCell) successor(old string) (string, *cellToken) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, _ := identitywire.RenewalTokenID(old)
	for plain, t := range f.tokens {
		if t.tok.ID == id {
			return plain, t
		}
	}
	return "", nil
}

// takes reports whether the cell takes plain, without using it.
func (f *fakeCell) takes(plain string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.tokens[plain]
	return t != nil && f.now().Before(t.expires)
}

// callsNaming are the calls made with the token of id id.
func (f *fakeCell) callsNaming(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if len(c) > len(id) && c[len(c)-len(id):] == id {
			out = append(out, c)
		}
	}
	return out
}

func idOf(plain string) string {
	if tok, err := identitywire.ParseAPIToken(plain); err == nil {
		return tok.ID
	}
	return "(not a token)"
}

var errUnauthorized = &aerolapi.Error{Status: http.StatusUnauthorized, Reason: "unauthorized"}

// useLocked authenticates plain as the edge does: nil for a token the cell
// does not take.
func (f *fakeCell) useLocked(plain string) *cellToken {
	t := f.tokens[plain]
	if t == nil || !f.now().Before(t.expires) || f.hidden[t.tok.ID] {
		return nil
	}
	if t.firstUsed.IsZero() {
		t.firstUsed = f.now()
		if t.renewedFrom != "" {
			delete(f.tokens, t.renewedFrom)
		}
	}
	return t
}

func (f *fakeCell) self(plain string) (models.WhoAmI, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "whoami "+idOf(plain))
	t := f.useLocked(plain)
	if t == nil {
		return models.WhoAmI{}, errUnauthorized
	}
	created, expires := t.created, t.expires
	w := models.WhoAmI{Principal: models.WhoAmIPrincipal{Kind: "token", ID: t.tok.ID}, Role: t.role, Team: "*", ExpiresAt: &expires}
	if !f.noCreated {
		w.CreatedAt = &created
	}
	return w, nil
}

func (f *fakeCell) renew(plain string) (aerolapi.CreatedAPIToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "renew "+idOf(plain))
	t := f.useLocked(plain)
	switch {
	case t == nil:
		return aerolapi.CreatedAPIToken{}, errUnauthorized
	case f.renewErr != nil:
		return aerolapi.CreatedAPIToken{}, f.renewErr
	case t.role != "enrollment":
		return aerolapi.CreatedAPIToken{}, &aerolapi.Error{Status: http.StatusForbidden, Code: models.ErrorCodeEnrollmentCredentialOnly, Reason: "only the enrollment credential renews itself"}
	}
	id, _ := identitywire.RenewalTokenID(t.tok.ID)
	for p, s := range f.tokens {
		if s.tok.ID != id {
			continue
		}
		if !s.firstUsed.IsZero() {
			return aerolapi.CreatedAPIToken{}, &aerolapi.Error{Status: http.StatusConflict, Code: models.ErrorCodeCredentialReplaced, Reason: "replaced"}
		}
		return answerFor(p, s), nil
	}
	now := f.now()
	mac := hmac.New(sha256.New, f.key)
	mac.Write(identitywire.RenewalMessage(t.tok.Secret, id, now))
	next, err := identitywire.RenewedAPIToken(id, mac.Sum(nil))
	if err != nil {
		return aerolapi.CreatedAPIToken{}, err
	}
	s := &cellToken{tok: next, role: t.role, created: now, expires: now.Add(f.life), renewedFrom: plain}
	f.tokens[next.Plaintext()] = s
	f.made++
	return answerFor(next.Plaintext(), s), nil
}

func answerFor(plain string, s *cellToken) aerolapi.CreatedAPIToken {
	return aerolapi.CreatedAPIToken{
		APIToken: aerolapi.APIToken{ID: s.tok.ID, Name: "cell-1-enrollment", Role: s.role, Team: "*", CreatedAt: s.created, ExpiresAt: s.expires},
		Token:    plain,
	}
}

// The credential's own routes on the fake API: the client's credential
// goes to the cell; with no cell, a cell from before them answers 404.

func (b *fakeBound) Self(context.Context) (models.WhoAmI, error) {
	if b.cell == nil {
		return models.WhoAmI{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "not found"}
	}
	return b.cell.self(b.cred.Token)
}

func (b *fakeBound) RenewToken(context.Context) (aerolapi.CreatedAPIToken, error) {
	if b.cell == nil {
		return aerolapi.CreatedAPIToken{}, &aerolapi.Error{Status: http.StatusNotFound, Reason: "not found"}
	}
	return b.cell.renew(b.cred.Token)
}

func (f *fakeAPI) Self(ctx context.Context) (models.WhoAmI, error) {
	return (&fakeBound{fakeAPI: f}).Self(ctx)
}

func (f *fakeAPI) RenewToken(ctx context.Context) (aerolapi.CreatedAPIToken, error) {
	return (&fakeBound{fakeAPI: f}).RenewToken(ctx)
}
