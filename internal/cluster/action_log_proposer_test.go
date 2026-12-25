package cluster

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// activeAt is an FSM whose active version is fv (none when fv is 0).
func activeAt(t *testing.T, fv int) *placementFSM {
	t.Helper()
	f := newPlacementFSM()
	if fv > 0 {
		applyDenyLogAt(t, f, 1, activeCmd(fv, 0, "v1", 1))
	}
	return f
}

// The leader's rule: a delete the feeds serve names its proposer from the
// sender's role, from the gate's active version on; anything else names
// none.
func TestProposerFor(t *testing.T) {
	gate := actionLogOriginFSMOpsVersion
	for _, tc := range []struct {
		name   string
		active int
		op     opCode
		sender string
		server bool
		want   string
	}{
		{name: "a worker's delete", active: gate, op: opDelete, sender: "w1", want: "node:w1"},
		{name: "a gateway's begin-delete", active: gate, op: opBeginDelete, sender: "gw1", want: "node:gw1"},
		{name: "a server's delete", active: gate, op: opDelete, sender: "s1", server: true, want: "server:s1"},
		{name: "a server's begin-delete", active: gate, op: opBeginDelete, sender: "s2", server: true, want: "server:s2"},
		{name: "a token delete", active: gate, op: opDeleteAPIToken, sender: "s1", server: true, want: "server:s1"},
		{name: "an op the feeds do not name", active: gate, op: opCancelReserve, sender: "w1"},
		{name: "a token write", active: gate, op: opPutAPIToken, sender: "s1", server: true},
		{name: "below the gate", active: gate - 1, op: opDelete, sender: "w1"},
		{name: "no active version", op: opDelete, sender: "s1", server: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{nodeID: "s1", fsm: activeAt(t, tc.active)}
			if got := c.proposerFor(command{Op: tc.op}, tc.sender, tc.server); got != tc.want {
				t.Fatalf("proposerFor = %q, want %q", got, tc.want)
			}
		})
	}
	if got := (&Cluster{}).proposerFor(command{Op: opDelete}, "w1", false); got != "" {
		t.Fatalf("a node with no FSM named %q", got)
	}
}

// A token delete names who the write says proposed it, in either form,
// and the leader otherwise; below the gate, nobody (#2171 review P2-1).
func TestTokenDeleteProposer(t *testing.T) {
	gate := actionLogOriginFSMOpsVersion
	for _, tc := range []struct {
		name   string
		active int
		op     opCode
		by     string
		want   string
	}{
		{"a server's own revoke on the leader", gate, opDeleteAPIToken, "", "server:lead"},
		{"a gateway's revoke", gate, opDeleteAPIToken, "node:gw1", "node:gw1"},
		{"a follower's own revoke", gate, opDeleteAPIToken, "server:s2", "server:s2"},
		{"a node with no id", gate, opDeleteAPIToken, "node:", "server:lead"},
		{"a server with no id", gate, opDeleteAPIToken, "server:", "server:lead"},
		{"neither form", gate, opDeleteAPIToken, "gw1", "server:lead"},
		{"a node id the grammar refuses", gate, opDeleteAPIToken, "node:gw 1", "server:lead"},
		{"a node id with a JSON escape", gate, opDeleteAPIToken, "node:gw\"1", "server:lead"},
		{"the longest node id", gate, opDeleteAPIToken, "node:" + strings.Repeat("g", 128), "node:" + strings.Repeat("g", 128)},
		{"a node id one byte too long", gate, opDeleteAPIToken, "node:" + strings.Repeat("g", 129), "server:lead"},
		{"a token write", gate, opPutAPIToken, "node:gw1", ""},
		{"below the gate, a gateway's revoke", gate - 1, opDeleteAPIToken, "node:gw1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{nodeID: "lead", fsm: activeAt(t, tc.active)}
			if got := c.tokenDeleteProposer(command{Op: tc.op}, tc.by); got != tc.want {
				t.Fatalf("tokenDeleteProposer = %q, want %q", got, tc.want)
			}
		})
	}
}

// The rings keep only what the entry says, and only on a delete they serve.
func TestChangeOriginOf(t *testing.T) {
	stamp := &ActionLogEvent{Action: "sandbox.delete", Actor: "ops", CallID: "call_1"}
	gate := actionLogOriginFSMOpsVersion
	for _, tc := range []struct {
		name   string
		cmd    command
		active int
		want   *changeOrigin
	}{
		{name: "a stamped delete", cmd: command{Op: opDelete, Proposer: "server:s1", ActionLogStamp: stamp}, active: gate, want: &changeOrigin{proposer: "server:s1", callID: "call_1"}},
		{name: "a begin-delete", cmd: command{Op: opBeginDelete, Proposer: "node:w1"}, active: gate, want: &changeOrigin{proposer: "node:w1"}},
		{name: "a token delete", cmd: command{Op: opDeleteAPIToken, Proposer: "server:s1", ActionLogStamp: stamp}, active: gate + 1, want: &changeOrigin{proposer: "server:s1", callID: "call_1"}},
		{name: "a delete with no proposer", cmd: command{Op: opDelete, ActionLogStamp: stamp}, active: gate},
		{name: "a proposer on another op", cmd: command{Op: opPlace, Proposer: "server:s1"}, active: gate},
		// An older leader commits a sender's value as it came (#2171 review).
		{name: "below the gate", cmd: command{Op: opDelete, Proposer: "server:s1", ActionLogStamp: stamp}, active: gate - 1},
		{name: "no active version", cmd: command{Op: opDeleteAPIToken, Proposer: "node:w1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := changeOriginOf(tc.cmd, tc.active); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("changeOriginOf = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// stampProposal writes the leader's word over whatever the sender sent:
// a forged proposer is replaced, and one below the gate or on another op
// is cleared.
func TestStampProposalSetsProposer(t *testing.T) {
	gate := actionLogOriginFSMOpsVersion
	for _, tc := range []struct {
		name   string
		active int
		cmd    command
		sender string
		server bool
		want   string
		reenc  bool
	}{
		{name: "a worker forges a server", active: gate, cmd: command{Op: opDelete, SandboxID: "sb", Proposer: "server:s9"}, sender: "w1", want: "node:w1", reenc: true},
		{name: "a worker sends none", active: gate, cmd: command{Op: opBeginDelete, SandboxID: "sb"}, sender: "w1", want: "node:w1", reenc: true},
		{name: "a server's delete", active: gate, cmd: command{Op: opDelete, SandboxID: "sb"}, sender: "s2", server: true, want: "server:s2", reenc: true},
		{name: "already the leader's word", active: gate, cmd: command{Op: opDelete, SandboxID: "sb", Proposer: "node:w1"}, sender: "w1", want: "node:w1"},
		{name: "below the gate a sent one is cleared", active: gate - 1, cmd: command{Op: opDelete, SandboxID: "sb", Proposer: "server:s9"}, sender: "w1", reenc: true},
		{name: "another op's is cleared", active: gate, cmd: command{Op: opCancelReserve, SandboxID: "sb", Proposer: "server:s9"}, sender: "w1", reenc: true},
		{name: "nothing to do", active: gate, cmd: command{Op: opCancelReserve, SandboxID: "sb"}, sender: "w1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{nodeID: "s1", fsm: activeAt(t, tc.active)}
			payload := mustEncode(t, tc.cmd)
			out, cmd, err := c.stampProposal(payload, tc.cmd, tc.sender, tc.server)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeCommand(out)
			if err != nil {
				t.Fatal(err)
			}
			if cmd.Proposer != tc.want || got.Proposer != tc.want {
				t.Fatalf("proposer = %q, entry carries %q, want %q", cmd.Proposer, got.Proposer, tc.want)
			}
			if reenc := &out[0] != &payload[0]; reenc != tc.reenc {
				t.Fatalf("re-encoded = %v, want %v", reenc, tc.reenc)
			}
		})
	}
}

// The FSM keeps each delete's proposer and call id in its change ring and
// serves them on the change, only on a change of the same kind; a replay
// of the same entries serves the same feeds. Below the gate it serves no
// proposer, even one the entry carries: a leader on an older build commits
// a forwarded delete as the sender wrote it (#2171 review).
func TestChangeFeedsServeTheProposer(t *testing.T) {
	stamp := func(id string) *ActionLogEvent {
		return &ActionLogEvent{Action: "sandbox.delete", Actor: "ops", ActorKind: "token", CallID: id}
	}
	tok1 := newTokenRecord(t, "ci-1", "payments", controlplane.RoleRunner)
	tok2 := newTokenRecord(t, "ci-2", "payments", controlplane.RoleRunner)
	tok3 := newTokenRecord(t, "ci-3", "payments", controlplane.RoleRunner)
	put := func(rec identity.TokenRecord) command {
		return command{Op: opPutAPIToken, APIToken: &rec, StampUnixNano: 1}
	}
	gate := actionLogOriginFSMOpsVersion
	for _, at := range []struct {
		name   string
		active int // 0: never written
	}{
		{"at the gate", gate},
		{"below the gate", gate - 1},
		{"no active version", 0},
	} {
		t.Run(at.name, func(t *testing.T) {
			first := place("sb0", "w1")
			if at.active > 0 {
				first = activeCmd(at.active, 0, "v1", 1)
			}
			entries := []command{
				first,
				place("sb1", "w1"), place("sb2", "w1"), place("sb3", "w1"),
				{Op: opBeginDelete, SandboxID: "sb1", ExpectedOwnerNodeID: "w1", ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: "inc-sb1",
					ExpiresUnix: time.Now().Add(time.Hour).Unix(), Proposer: "server:s1", ActionLogStamp: stamp("call_1")},
				{Op: opDelete, SandboxID: "sb2", ExpectedIncarnationID: "inc-sb2", Proposer: "node:w1"},
				{Op: opDelete, SandboxID: "sb3", ExpectedIncarnationID: "inc-sb3"},
				put(tok1), put(tok2), put(tok3),
				{Op: opDeleteAPIToken, APITokenID: tok1.ID, StampUnixNano: 2, Proposer: "server:s1", ActionLogStamp: stamp("call_t")},
				{Op: opDeleteAPIToken, APITokenID: tok2.ID, StampUnixNano: 2},
			}
			// Both runs apply at one time, as every server applies an entry
			// at the leader's AppendedAt.
			appended := time.Now()
			run := func() *placementFSM {
				f := newPlacementFSM()
				for i, cmd := range entries {
					if err, ok := applyLogAppendedAt(t, f, uint64(i+1), cmd, appended).(error); ok && err != nil {
						t.Fatalf("entry %d (op %d): %v", i+1, cmd.Op, err)
					}
				}
				return f
			}
			f := run()
			if got := f.activeFVValue(); got != at.active {
				t.Fatalf("active version %d, want %d", got, at.active)
			}
			// named is what the feeds serve for an entry that carries
			// proposer and call: both at the gate, nothing below it.
			named := func(proposer, callID string) (string, string) {
				if at.active < gate {
					return "", ""
				}
				return proposer, callID
			}

			byID := map[string]PlacementChange{}
			for _, ch := range f.placementChanges(0).Changes {
				byID[ch.SandboxID] = ch
			}
			p1, c1 := named("server:s1", "call_1")
			p2, _ := named("node:w1", "")
			for _, tc := range []struct {
				id               string
				deleted          bool
				proposer, callID string
			}{
				{id: "sb1", proposer: p1, callID: c1}, // begin-delete: the row stays, deleting
				{id: "sb2", deleted: true, proposer: p2},
				{id: "sb3", deleted: true}, // no proposer: unknown
			} {
				ch := byID[tc.id]
				if ch.Deleted != tc.deleted || ch.Proposer != tc.proposer || ch.CallID != tc.callID {
					t.Fatalf("%s = %+v, want deleted=%v proposer=%q call=%q", tc.id, ch, tc.deleted, tc.proposer, tc.callID)
				}
			}
			if p := byID["sb1"].Placement; p == nil || !p.IsDeleting() {
				t.Fatalf("sb1 should be served deleting: %+v", byID["sb1"])
			}

			tokens, _ := f.apiTokens().changesSince(0)
			toks := map[string]identity.TokenChange{}
			for _, ch := range tokens.Changes {
				toks[ch.ID] = ch
			}
			pt, ct := named("server:s1", "call_t")
			for _, tc := range []struct {
				id               string
				deleted          bool
				proposer, callID string
			}{
				{id: tok1.ID, deleted: true, proposer: pt, callID: ct},
				{id: tok2.ID, deleted: true},
				{id: tok3.ID}, // a write names no proposer
			} {
				ch := toks[tc.id]
				if ch.Deleted != tc.deleted || ch.Proposer != tc.proposer || ch.CallID != tc.callID {
					t.Fatalf("token %s = %+v, want deleted=%v proposer=%q call=%q", tc.id, ch, tc.deleted, tc.proposer, tc.callID)
				}
			}

			// Replay: the origin is read from the entry and the active
			// version at its index alone, so every server and every replay
			// serves the same.
			g := run()
			if a, b := f.placementChanges(0), g.placementChanges(0); !reflect.DeepEqual(a, b) {
				t.Fatalf("a replay serves other placement changes:\n%+v\n%+v", a, b)
			}
			ta, _ := f.apiTokens().changesSince(0)
			tb, _ := g.apiTokens().changesSince(0)
			if !reflect.DeepEqual(ta, tb) {
				t.Fatalf("a replay serves other token changes:\n%+v\n%+v", ta, tb)
			}
		})
	}
}

// A ring entry's proposer belongs to the change at its index. Served from
// the current rows, a delete whose row was made again, or a begin-delete
// whose row is gone, names no proposer.
func TestPlacementChangeProposerOnlyOnItsOwnKind(t *testing.T) {
	origin := &changeOrigin{proposer: "node:w1", callID: "call_x"}
	for _, tc := range []struct {
		name     string
		present  bool
		deleted  bool
		proposer string
	}{
		{name: "a delete, row gone", deleted: true, proposer: "node:w1"},
		{name: "a delete, row made again", present: true, deleted: true},
		{name: "a begin-delete, row there", present: true, proposer: "node:w1"},
		{name: "a begin-delete, row gone", deleted: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPlacementFSM()
			applyAt(t, f, 1, place("sb", "w1"))
			if !tc.present {
				applyAt(t, f, 2, command{Op: opDelete, SandboxID: "sb", ExpectedIncarnationID: "inc-sb"})
			}
			f.changes.reset(f.version - 1)
			f.changes.record(f.version, "sb", tc.deleted, origin)
			resp := f.placementChanges(f.version - 1)
			if len(resp.Changes) != 1 {
				t.Fatalf("changes = %+v", resp.Changes)
			}
			if ch := resp.Changes[0]; ch.Proposer != tc.proposer || (tc.proposer != "" && ch.CallID != "call_x") {
				t.Fatalf("served %+v, want proposer %q", ch, tc.proposer)
			}
		})
	}
}

// A gateway counts a delete that removed a row and names no proposer, so
// the unknown case stays visible; a reservation's cancel is not counted.
// The applied change keeps the proposer for its consumers.
func TestAgentFeedCountsUnknownDeletes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  PlacementChange
		applied bool
		count   int64
	}{
		{name: "a named delete", change: PlacementChange{Index: 9, SandboxID: "sb", Deleted: true, Proposer: "server:s1", CallID: "call_1"}, applied: true},
		{name: "an unknown delete", change: PlacementChange{Index: 9, SandboxID: "sb", Deleted: true}, applied: true, count: 1},
		{name: "a reservation's cancel", change: PlacementChange{Index: 9, SandboxID: "sb-r", Deleted: true}, applied: true},
		{name: "a delete of no row", change: PlacementChange{Index: 9, SandboxID: "sb-none", Deleted: true}},
		{name: "a delete older than the row", change: PlacementChange{Index: 3, SandboxID: "sb", Deleted: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &agentPlacementFeed{rows: map[string]Placement{
				"sb":   {SandboxID: "sb", Version: 5, State: PlacementStatePlaced},
				"sb-r": {SandboxID: "sb-r", Version: 5, State: PlacementStateReserved},
			}}
			before := placementFeedUnknownDeletes.Value()
			got := (&Agent{}).applyPlacementChanges(f, PlacementChangesResponse{Next: 10, Changes: []PlacementChange{tc.change}})
			if n := placementFeedUnknownDeletes.Value() - before; n != tc.count {
				t.Fatalf("counted %d unknown deletes, want %d", n, tc.count)
			}
			if (len(got) == 1) != tc.applied {
				t.Fatalf("applied = %+v, want applied=%v", got, tc.applied)
			}
			if tc.applied && (got[0].Proposer != tc.change.Proposer || got[0].CallID != tc.change.CallID) {
				t.Fatalf("applied %+v dropped the proposer of %+v", got[0], tc.change)
			}
		})
	}
}

// A server's change with no call gets a call of the system's own; a change
// inside a call stays that call's, and a node that writes no events gets
// none.
func TestSystemActionLogCall(t *testing.T) {
	admin := &ActionLogCall{ID: "call_admin", Action: "node.delete", Actor: "ops", ActorKind: "token", InApply: true}
	for _, tc := range []struct {
		name string
		link bool
		ctx  context.Context
		want func(*ActionLogCall) bool
	}{
		{name: "no call", link: true, ctx: context.Background(), want: func(c *ActionLogCall) bool {
			return c != nil && c.ID != "" && c.Action == ActionLogTokenExpired && c.Target == "tok_1" && c.Reason == "why" &&
				c.Actor == ActionLogActorSystem && c.ActorKind == ActionLogActorSystem && c.InApply
		}},
		{name: "inside an admin call", link: true, ctx: ContextWithActionLogCall(context.Background(), admin), want: func(c *ActionLogCall) bool { return c == admin }},
		{name: "a node with no link", ctx: context.Background(), want: func(c *ActionLogCall) bool { return c == nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Cluster{}
			if tc.link {
				c.link = &orchestratorLink{}
			}
			if got := ActionLogCallFrom(c.systemActionLogCall(tc.ctx, ActionLogTokenExpired, " tok_1 ", "why")); !tc.want(got) {
				t.Fatalf("call = %+v", got)
			}
		})
	}
}

// On a remote cell's leader, from the gate on: the leader's expiry of a
// delete fence, its finish of a deleted node's delete and the token sweep
// each write one in-apply event (a system one when no call made it), and
// the feeds name the leader as the proposer under that event's call.
// Below the gate the same delete names none.
func TestServerDeletesNameTheirProposerOnALeader(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "orch-pr", true, nil, joinClusterOpts{
		caDir: writeSharedCAStore(t),
		mutate: func(c *config.Config) {
			c.ClusterLinkListenAddr = "127.0.0.1:0"
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	if leader.rolloutStop != nil {
		leader.rolloutStop()
	}
	if leader.deadOwnerLoopStop != nil {
		leader.deadOwnerLoopStop()
	}
	// The action log is on (#2182) and the proposer is not yet: the
	// active version is one below the origin gate.
	applyOnLeader(t, leader, activeCmd(actionLogOriginFSMOpsVersion-1, 0, "v0", 1))
	if err := leader.actionLogOn(); err != nil {
		t.Fatalf("a remote cell's leader writes no action log: %v", err)
	}
	bg := context.Background()
	events := func(after uint64) []ActionLogEvent {
		var out []ActionLogEvent
		for _, e := range leader.ActionLogSince(after, 0).Events {
			if e.Action != ActionLogStarted {
				out = append(out, e)
			}
		}
		return out
	}
	placementChange := func(id string) PlacementChange {
		t.Helper()
		for _, ch := range leader.fsm.placementChanges(0).Changes {
			if ch.SandboxID == id {
				return ch
			}
		}
		t.Fatalf("no change for %s", id)
		return PlacementChange{}
	}
	placeAndDelete := func(ctx context.Context, id string) {
		t.Helper()
		if err := leader.RecordPlacement(bg, id, &models.CreateSandboxRequest{Image: "alpine"}, PlacementSecrets{IncarnationID: "inc-" + id}); err != nil {
			t.Fatalf("place %s: %v", id, err)
		}
		if err := leader.DeletePlacementExact(ctx, id, leader.nodeID, "inc-"+id); err != nil {
			t.Fatalf("delete %s: %v", id, err)
		}
	}
	server := "server:" + leader.nodeID

	// Below the gate: the delete names no proposer.
	placeAndDelete(bg, "sb-before")
	if ch := placementChange("sb-before"); !ch.Deleted || ch.Proposer != "" {
		t.Fatalf("a delete before the gate = %+v", ch)
	}

	applyOnLeader(t, leader, activeCmd(actionLogOriginFSMOpsVersion, actionLogOriginFSMOpsVersion-1, "v1", 2))

	// A delete fence of an owner that is gone: deleting, and expired when
	// fenced is true.
	fence := func(id string, expired bool) Placement {
		t.Helper()
		expires := time.Now().Add(time.Hour).Unix()
		if expired {
			expires = time.Now().Add(-time.Minute).Unix()
		}
		applyOnLeader(t, leader, place(id, "w-gone"), command{Op: opBeginDelete, SandboxID: id, ExpectedOwnerNodeID: "w-gone",
			ExpectedOwnerNodeIDSet: true, ExpectedIncarnationID: "inc-" + id, ExpiresUnix: expires})
		p, ok := leader.fsm.get(id)
		if !ok || !p.IsDeleting() {
			t.Fatalf("%s is not fenced: %+v", id, p)
		}
		return p
	}
	// oneEvent is the one in-apply event a step wrote, which the feed's
	// change for id names the leader under.
	oneEvent := func(step string, last uint64, id, target string) ActionLogEvent {
		t.Helper()
		got := events(last)
		if len(got) != 1 {
			t.Fatalf("%s wrote %d events, want 1: %+v", step, len(got), got)
		}
		e := got[0]
		if e.Phase != ActionLogPhaseInApply || e.Target != target || e.CallID == "" {
			t.Fatalf("%s's event = %+v", step, e)
		}
		if ch := placementChange(id); !ch.Deleted || ch.Proposer != server || ch.CallID != e.CallID {
			t.Fatalf("%s's change = %+v, want %s under %s", step, ch, server, e.CallID)
		}
		return e
	}

	// The leader's expiry of an abandoned delete fence (its own loop, no
	// call): one system event.
	fence("sb-fence", true)
	last := leader.ActionLogSince(0, 0).Last
	leader.reconcileReservations(bg)
	if e := oneEvent("the fence expiry", last, "sb-fence", "sb-fence"); e.Action != ActionLogPlacementDeleteExpired ||
		e.Actor != ActionLogActorSystem || !strings.Contains(e.Reason, "w-gone") {
		t.Fatalf("the fence expiry's event = %+v", e)
	}

	// A deleted node's delete the leader finishes: from the dead-owner
	// loop, a system event; inside the node delete's call, that call's.
	admin := &ActionLogCall{ID: "call_node_delete", Route: "DELETE /v1/cluster/nodes/{id}", Action: "node.delete", Target: "w-gone",
		Actor: "ops-lead (tok_x)", ActorKind: "token", InApply: true}
	for _, tc := range []struct {
		id     string
		ctx    context.Context
		target string
		action string
		actor  string
		callID string
	}{
		{id: "sb-finish", ctx: bg, target: "sb-finish", action: ActionLogPlacementDeleteFinished, actor: ActionLogActorSystem},
		{id: "sb-finish-call", ctx: ContextWithActionLogCall(bg, admin), target: admin.Target, action: admin.Action, actor: admin.Actor, callID: admin.ID},
	} {
		p := fence(tc.id, false)
		last := leader.ActionLogSince(0, 0).Last
		if err := leader.finishDeletedNodeDelete(tc.ctx, "w-gone", p); err != nil {
			t.Fatalf("finish %s: %v", tc.id, err)
		}
		e := oneEvent("finishing "+tc.id, last, tc.id, tc.target)
		if e.Action != tc.action || e.Actor != tc.actor || (tc.callID != "" && e.CallID != tc.callID) {
			t.Fatalf("finishing %s wrote %+v, want %s by %s", tc.id, e, tc.action, tc.actor)
		}
	}

	// The token sweep: one token.expired event, and the token feed names
	// the leader under its call.
	rec := newTokenRecord(t, "ci-sweep", "payments", controlplane.RoleRunner)
	if _, err := leader.WriteAPIToken(bg, APITokenWriteRequest{Token: rec}); err != nil {
		t.Fatalf("put: %v", err)
	}
	last = leader.ActionLogSince(0, 0).Last
	if n, err := leader.SweepExpiredAPITokens(bg, rec.ExpiresAt.Add(time.Second)); err != nil || n != 1 {
		t.Fatalf("sweep = %d %v", n, err)
	}
	got := events(last)
	if len(got) != 1 {
		t.Fatalf("the sweep wrote %d events, want 1: %+v", len(got), got)
	}
	e := got[0]
	if e.Action != ActionLogTokenExpired || e.Actor != ActionLogActorSystem || e.Target != rec.ID || e.Reason != "the token expired" || e.CallID == "" {
		t.Fatalf("the sweep's event = %+v", e)
	}
	changes, _ := leader.APITokenChanges(0)
	var del identity.TokenChange
	for _, ch := range changes.Changes {
		if ch.ID == rec.ID {
			del = ch
		}
	}
	if !del.Deleted || del.Proposer != server || del.CallID != e.CallID {
		t.Fatalf("the sweep's token change = %+v, want %s under %s", del, server, e.CallID)
	}

	// A revoke names who the write says proposed it (#2171 review P2-1):
	// a customer's revoke at their gateway is the gateway's, with no call
	// id; a server's own is the server's; a value of neither form is the
	// leader's.
	for i, tc := range []struct{ name, by, want string }{
		{"a server's own revoke on the leader", "", server},
		{"a gateway's revoke", NodeProposer("gw-1"), "node:gw-1"},
		{"a revoke a follower forwards", ServerProposer("srv-2"), "server:srv-2"},
		{"a node with no id", NodeProposer(""), server},
		{"neither form", "gw-1", server},
	} {
		rec := newTokenRecord(t, "ci-revoke-"+strconv.Itoa(i), "payments", controlplane.RoleRunner)
		if _, err := leader.WriteAPIToken(bg, APITokenWriteRequest{Token: rec}); err != nil {
			t.Fatalf("%s: put: %v", tc.name, err)
		}
		if _, err := leader.WriteAPIToken(bg, APITokenWriteRequest{Delete: true, ID: rec.ID, ProposedBy: tc.by}); err != nil {
			t.Fatalf("%s: revoke: %v", tc.name, err)
		}
		changes, _ := leader.APITokenChanges(0)
		var del identity.TokenChange
		for _, ch := range changes.Changes {
			if ch.ID == rec.ID {
				del = ch
			}
		}
		if !del.Deleted || del.Proposer != tc.want || del.CallID != "" {
			t.Fatalf("%s: the token change = %+v, want %s with no call id", tc.name, del, tc.want)
		}
	}
}
