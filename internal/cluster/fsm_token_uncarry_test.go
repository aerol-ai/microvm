package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// TestUncarryShape: an uncarry is the admin's write alone. One that also
// names a create or a revoke is refused before anything is read or sent,
// so no checks a create or a revoke passes can carry an uncarry through.
func TestUncarryShape(t *testing.T) {
	lift := &TokenUncarryRequest{All: true}
	for name, tc := range map[string]struct {
		req  APITokenWriteRequest
		want error
	}{
		"the admin's uncarry (service.UncarryAPITokens)": {APITokenWriteRequest{Uncarry: &TokenUncarryRequest{IDs: []string{"tok_1"}}}, nil},
		"with a revoke":      {APITokenWriteRequest{Uncarry: lift, Delete: true, ID: "tok_1"}, identity.ErrTokenUncarryInvalid},
		"with a bare delete": {APITokenWriteRequest{Uncarry: lift, Delete: true}, identity.ErrTokenUncarryInvalid},
		"with signed-only":   {APITokenWriteRequest{Uncarry: lift, SignedOnly: true}, identity.ErrTokenUncarryInvalid},
		"with an id":         {APITokenWriteRequest{Uncarry: lift, ID: "tok_1"}, identity.ErrTokenUncarryInvalid},
		"with a token":       {APITokenWriteRequest{Uncarry: lift, Token: identity.TokenRecord{ID: "tok_1"}}, identity.ErrTokenUncarryInvalid},
		"with a signature":   {APITokenWriteRequest{Uncarry: lift, Token: identity.TokenRecord{Signed: []byte("sig")}}, identity.ErrTokenUncarryInvalid},
	} {
		if err := uncarryShape(tc.req); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func uncarryCmd(gen string, all bool, ids ...string) command {
	return command{Op: opUncarryAPITokens, TokenUncarry: &identity.TokenUncarry{GenerationID: gen, All: all, IDs: ids}}
}

// TestUncarryAPITokensApply (plans/cell-generation-id.md, section 2.4):
// the record is pinned to the current cell generation; a second uncarry of
// that generation adds its ids and keeps all; one of a new generation
// replaces it; a malformed one or one past the bound is refused; it rides
// the change answers past its index and every first page, and the FSM
// snapshot.
func TestUncarryAPITokensApply(t *testing.T) {
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	if err := asError(applyDenyLogAt(t, f, 1, uncarryCmd(a, false, "tok_1"))); !errors.Is(err, ErrTokenUncarryGeneration) {
		t.Fatalf("no cell id yet: %v", err)
	}
	applyDenyLogAt(t, f, 2, genChangeCmd(genBoot(a)))
	for _, tc := range []struct {
		name string
		cmd  command
		want error
	}{
		{"no record", command{Op: opUncarryAPITokens}, nil},
		{"another generation", uncarryCmd(b, false, "tok_1"), ErrTokenUncarryGeneration},
		{"no ids, not all", uncarryCmd(a, false, " "), identity.ErrTokenUncarryInvalid},
		{"no generation", uncarryCmd("", true), identity.ErrTokenUncarryInvalid},
	} {
		err := asError(applyDenyLogAt(t, f, 3, tc.cmd))
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	s := f.apiTokens()
	if s.uncarry != nil {
		t.Fatal("a refused uncarry stored a record")
	}

	if err := asError(applyDenyLogAt(t, f, 10, uncarryCmd(a, false, "tok_2", "tok_1", "tok_2"))); err != nil {
		t.Fatal(err)
	}
	if u := s.uncarrySnapshot(); u.Index != 10 || !slices.Equal(u.IDs, []string{"tok_1", "tok_2"}) || u.All || s.last != 10 {
		t.Fatalf("record %+v, last %d", u, s.last)
	}
	applyDenyLogAt(t, f, 11, uncarryCmd(a, true, "tok_3"))
	if u := s.uncarrySnapshot(); u.Index != 11 || !u.All || !slices.Equal(u.IDs, []string{"tok_1", "tok_2", "tok_3"}) {
		t.Fatalf("a second uncarry of the generation: %+v", u)
	}
	applyDenyLogAt(t, f, 12, uncarryCmd(a, false, "tok_4"))
	if u := s.uncarrySnapshot(); !u.All || len(u.IDs) != 4 {
		t.Fatalf("all is kept: %+v", u)
	}

	// The bound counts the union.
	many := make([]string, identity.MaxTokenUncarryIDs-3)
	for i := range many {
		many[i] = fmt.Sprintf("tok_m%04d", i)
	}
	if err := asError(applyDenyLogAt(t, f, 13, uncarryCmd(a, false, many...))); !errors.Is(err, identity.ErrTokenUncarryInvalid) {
		t.Fatalf("a union past the bound: %v", err)
	}
	if u := s.uncarrySnapshot(); u.Index != 12 {
		t.Fatalf("a refused union changed the record: %+v", u)
	}

	// The feed: a change answer past the index, every first page.
	if ch, changed := s.changesSince(5); !changed || ch.Uncarry == nil || ch.Uncarry.Index != 12 {
		t.Fatalf("changes since 5: %+v %v", ch.Uncarry, changed)
	}
	if ch, changed := s.changesSince(12); changed || ch.Uncarry != nil {
		t.Fatalf("a current cursor: %+v", ch)
	}
	// A token written after the uncarry: a cursor at the uncarry gets the
	// token, not the record again.
	rec := newTokenRecord(t, "after", "payments", controlplane.RoleRunner)
	applyDenyLogAt(t, f, 14, command{Op: opPutAPIToken, APIToken: &rec})
	if ch, changed := s.changesSince(12); !changed || ch.Uncarry != nil || len(ch.Changes) != 1 {
		t.Fatalf("a cursor at the uncarry: %+v", ch)
	}
	if p := s.page("", 0); p.Uncarry == nil || !p.Uncarry.All {
		t.Fatalf("first page: %+v", p.Uncarry)
	}
	if p := s.page("tok_0", 0); p.Uncarry != nil {
		t.Fatal("a later page carries the record")
	}

	// The snapshot keeps it; an older snapshot has none.
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := snap.Persist(&bufferSink{buf: &buf}); err != nil {
		t.Fatal(err)
	}
	g := newPlacementFSM()
	if err := g.Restore(nopCloser{&buf}); err != nil {
		t.Fatal(err)
	}
	if u := g.apiTokens().uncarrySnapshot(); u == nil || u.Index != 12 || !u.All {
		t.Fatalf("restored record %+v", u)
	}
	g.apiTokens().restoreUncarry(nil)
	if g.apiTokens().uncarrySnapshot() != nil {
		t.Fatal("restore of an older snapshot kept a record")
	}

	// A new generation replaces the record.
	applyDenyLogAt(t, f, 20, genChangeCmd(genRestore(b, a, 9)))
	if err := asError(applyDenyLogAt(t, f, 21, uncarryCmd(b, false, "tok_9"))); err != nil {
		t.Fatal(err)
	}
	if u := s.uncarrySnapshot(); u.GenerationID != b || u.All || !slices.Equal(u.IDs, []string{"tok_9"}) {
		t.Fatalf("a new generation: %+v", u)
	}
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// TestTokenUncarryWrite: the leader pins the uncarry to the current id,
// refuses one before the cell has an id and a malformed one without a
// proposal, gates it on every server's build, and refuses it on the raw
// forward route.
func TestTokenUncarryWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	// The leader of a cell with no id has nothing carried to lift.
	bare := &Cluster{fsm: newPlacementFSM()}
	if _, err := bare.writeTokenUncarry(context.Background(), TokenUncarryRequest{All: true}); !errors.Is(err, ErrTokenUncarryGeneration) {
		t.Fatalf("no cell id: %v", err)
	}
	c, cleanup := newTestCluster(t, "tok-uncarry-a", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	req := APITokenWriteRequest{Uncarry: &TokenUncarryRequest{IDs: []string{"tok_1"}}}
	if _, ok := c.fsm.cellGenerationCurrent(); !ok {
		if _, err := c.WriteAPIToken(ctx, req); !errors.Is(err, ErrTokenUncarryGeneration) {
			t.Fatalf("no cell id yet: %v", err)
		}
		payload, err := encodeCommand(genChangeCmd(genBoot(genID('a'))))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.applyEncodedLocal(ctx, payload); err != nil {
			t.Fatal(err)
		}
	}
	cur, _ := c.fsm.cellGenerationCurrent()
	resp, err := c.WriteAPIToken(ctx, req)
	if err != nil || resp.Uncarry == nil || resp.Uncarry.GenerationID != cur.ID || !slices.Equal(resp.Uncarry.IDs, []string{"tok_1"}) {
		t.Fatalf("uncarry = %+v, %v", resp.Uncarry, err)
	}
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Uncarry: &TokenUncarryRequest{}}); !errors.Is(err, identity.ErrTokenUncarryInvalid) {
		t.Fatalf("an empty uncarry: %v", err)
	}
	// An uncarry that also names a revoke is refused whole: the record
	// keeps its ids, and the revoke does not run either.
	if _, err := c.WriteAPIToken(ctx, APITokenWriteRequest{Uncarry: &TokenUncarryRequest{All: true}, Delete: true, ID: "tok_1"}); !errors.Is(err, identity.ErrTokenUncarryInvalid) {
		t.Fatalf("an uncarry with a revoke: %v", err)
	}
	if ch, _ := c.APITokenChanges(0); ch.Uncarry == nil || ch.Uncarry.Index != resp.Uncarry.Index {
		t.Fatalf("the feed: %+v", ch.Uncarry)
	}

	payload, err := encodeCommand(uncarryCmd(cur.ID, true))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ctx, payload); !errors.Is(err, errTokenUncarryOpNotForwardable) {
		t.Fatalf("raw forward = %v", err)
	}

	if err := c.raft.raft.AddNonvoter("tok-uncarry-b", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "tok-uncarry-b", Alive: false, FSMOpsVersion: tokenUncarryFSMOpsVersion - 1})
	if _, err := c.WriteAPIToken(ctx, req); !errors.Is(err, ErrClusterVersion) || !strings.Contains(err.Error(), "the token uncarry") {
		t.Fatalf("a server on the previous build: %v", err)
	}
	if c.raft.raft.State() != raft.Leader {
		t.Fatal("lost leadership")
	}
	// A server whose Raft has stopped answers the error, not a record.
	if err := c.raft.raft.Shutdown().Error(); err != nil {
		t.Fatal(err)
	}
	if resp, err := c.writeTokenUncarry(ctx, TokenUncarryRequest{All: true}); err == nil || resp.Uncarry != nil {
		t.Fatalf("an uncarry with Raft stopped = %+v, %v", resp.Uncarry, err)
	}
}

// TestAPITokenWriteOutcomeUncarryCodes: the uncarry refusals survive the
// forwarding hops as their sentinels.
func TestAPITokenWriteOutcomeUncarryCodes(t *testing.T) {
	for _, sentinel := range []error{ErrTokenUncarryGeneration, identity.ErrTokenUncarryInvalid} {
		out := APITokenWriteOutcome(fmt.Errorf("%w: detail", sentinel))
		if out.Code == "" || !errors.Is(out.err(), sentinel) {
			t.Errorf("%v: outcome %+v, back %v", sentinel, out, out.err())
		}
	}
}
