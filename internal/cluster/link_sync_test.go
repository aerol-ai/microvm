package cluster

import (
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// staleAnswer is one node's last answer in a gateway's book and how old it
// is when the view is read.
type staleAnswer struct {
	info LinkInfo
	age  time.Duration
}

// orchAnswer is node id's answer naming servers (each at this build's
// version) and leader.
func orchAnswer(id, leader string, servers ...string) LinkInfo {
	info := LinkInfo{NodeID: id, LeaderID: leader}
	for _, s := range servers {
		info.Servers = append(info.Servers, LinkMember{NodeID: s, Role: config.NodeRoleServer, FSMOpsVersion: fsmOpsVersion})
	}
	return info
}

func viewIDs(v LinkInfo) []string {
	var out []string
	for _, s := range v.Servers {
		out = append(out, s.NodeID)
	}
	return out
}

// A session can stay up while its syncs fail, and its node's last answer
// stays in the book until the session ends (#2233). Past linkInfoMaxAge
// that answer leaves the view while any answer is current, so it keeps no
// server that left and names no old leader. With no answer current the
// view keeps them all, as through a link outage, for this gateway's own
// routing; the current view, which the entry hands workers, is empty.
func TestLinkInfoBookAgesOutAnAnswerWhoseSyncsFail(t *testing.T) {
	now := time.Unix(1_798_000_000, 0)
	hiccup := linkSyncEvery + 2*linkSyncTimeout
	if hiccup >= linkInfoMaxAge {
		t.Fatalf("one failed sync leaves an answer %s old, at or past linkInfoMaxAge %s", hiccup, linkInfoMaxAge)
	}
	for _, tc := range []struct {
		name    string
		answers []staleAnswer
		// view and leader are the view; current and currentLeader the
		// current view.
		view, current         []string
		leader, currentLeader string
	}{
		{
			name:    "one failed sync keeps a one-node view",
			answers: []staleAnswer{{orchAnswer("orch-1", "orch-1", "orch-1"), hiccup}},
			view:    []string{"orch-1"}, leader: "orch-1",
			current: []string{"orch-1"}, currentLeader: "orch-1",
		},
		{
			name:    "an answer just at the age still counts",
			answers: []staleAnswer{{orchAnswer("orch-1", "orch-1", "orch-1"), linkInfoMaxAge}},
			view:    []string{"orch-1"}, leader: "orch-1",
			current: []string{"orch-1"}, currentLeader: "orch-1",
		},
		{
			name:    "past the age a one-node view stays for routing, and workers get none",
			answers: []staleAnswer{{orchAnswer("orch-1", "orch-1", "orch-1"), linkInfoMaxAge + time.Second}},
			view:    []string{"orch-1"}, leader: "orch-1",
		},
		{
			name: "a stale answer leaves the view next to a current one",
			answers: []staleAnswer{
				{orchAnswer("orch-1", "", "orch-1", "orch-2"), time.Second},
				{orchAnswer("orch-3", "orch-3", "orch-1", "orch-2", "orch-3"), 20 * time.Second},
			},
			// orch-3 left; an election is under way, so no current
			// answer names a leader, and orch-3's old one does not count.
			view: []string{"orch-1", "orch-2"}, current: []string{"orch-1", "orch-2"},
		},
		{
			name: "two current answers still merge, the fresher naming the leader",
			answers: []staleAnswer{
				{orchAnswer("orch-1", "orch-1", "orch-1", "orch-2"), time.Second},
				{orchAnswer("orch-2", "orch-2", "orch-2", "orch-3"), hiccup},
			},
			view: []string{"orch-1", "orch-2", "orch-3"}, leader: "orch-1",
			current: []string{"orch-1", "orch-2", "orch-3"}, currentLeader: "orch-1",
		},
		{
			name: "every answer stale: all kept, as through an outage",
			answers: []staleAnswer{
				{orchAnswer("orch-1", "orch-1", "orch-1", "orch-2"), 20 * time.Second},
				{orchAnswer("orch-2", "orch-2", "orch-2", "orch-3"), 40 * time.Second},
			},
			view: []string{"orch-1", "orch-2", "orch-3"}, leader: "orch-1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newLinkInfoBook()
			for _, a := range tc.answers {
				b.put(a.info, now.Add(-a.age))
			}
			if v := b.viewAt(now); !slices.Equal(viewIDs(v), tc.view) || v.LeaderID != tc.leader {
				t.Errorf("view = %v led by %q, want %v led by %q", viewIDs(v), v.LeaderID, tc.view, tc.leader)
			}
			if v := b.currentViewAt(now); !slices.Equal(viewIDs(v), tc.current) || v.LeaderID != tc.currentLeader {
				t.Errorf("current view = %v led by %q, want %v led by %q", viewIDs(v), v.LeaderID, tc.current, tc.currentLeader)
			}
		})
	}
}

// The gateway's gates read known, which each answer sets from the view as
// of that answer. A node whose syncs failed for a while no longer holds a
// gate off with a server only its old answer names, here orch-2, which was
// on the previous build and has left. Within one failed sync it still
// does: a short hiccup changes nothing.
func TestLinkInfoBookKnownTakesOnlyCurrentAnswers(t *testing.T) {
	fv := fsmOpsVersion
	for _, tc := range []struct {
		name string
		gap  time.Duration
		on   bool
	}{
		{"orch-2's answer within one failed sync", linkSyncEvery + 2*linkSyncTimeout, false},
		{"orch-2's answer past the age", linkInfoMaxAge + time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newLinkInfoBook()
			at := time.Unix(1_798_000_000, 0)
			old := orchAnswer("orch-2", "orch-1", "orch-1", "orch-2")
			old.Servers[1].FSMOpsVersion = fv - 1
			b.put(old, at)
			b.put(orchAnswer("orch-1", "orch-1", "orch-1"), at.Add(tc.gap))
			if got := linkServersAtLeast(b.knownServers(), fv); got != tc.on {
				t.Fatalf("known %v: gate on = %v, want %v", b.knownServers(), got, tc.on)
			}
		})
	}
}

// The gateway's own callers read Info (the view); the entry reads
// currentInfo, which is empty once no answer is current.
func TestLinkClientCurrentInfo(t *testing.T) {
	c := &LinkClient{infos: newLinkInfoBook()}
	c.infos.put(orchAnswer("orch-1", "orch-1", "orch-1"), time.Now().Add(-linkInfoMaxAge-10*time.Second))
	if got := viewIDs(c.Info()); !slices.Equal(got, []string{"orch-1"}) {
		t.Fatalf("Info with only a stale answer = %v, want it kept", got)
	}
	if got := c.currentInfo(); len(got.Servers) != 0 || got.LeaderID != "" {
		t.Fatalf("currentInfo with only a stale answer = %+v, want none", got)
	}
	c.infos.put(orchAnswer("orch-2", "orch-2", "orch-2"), time.Now())
	if got := viewIDs(c.currentInfo()); !slices.Equal(got, []string{"orch-2"}) {
		t.Fatalf("currentInfo with a current answer = %v, want [orch-2]", got)
	}
	if got := viewIDs(c.Info()); !slices.Equal(got, []string{"orch-2"}) {
		t.Fatalf("Info next to a current answer = %v, want the stale one left out", got)
	}
}
