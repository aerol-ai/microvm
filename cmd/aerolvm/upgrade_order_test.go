package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rolloutWalkCase is one case of internal/cluster/testdata/
// rollout_walk_cases.json, which internal/cluster checks the leader
// against (TestRolloutWalkMatchesTheSharedCases); see that file and its
// test for the fields.
type rolloutWalkCase struct {
	Name, Leader, Batch      string
	PauseAfter               int    `json:"pause_after"`
	RollbackAt               string `json:"rollback_at"`
	Nodes                    []string
	Order, Upgrade, Rollback string
}

func readRolloutWalkCases(t *testing.T) []rolloutWalkCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "cluster", "testdata", "rollout_walk_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []rolloutWalkCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("cases: %v (%d)", err, len(file.Cases))
	}
	return file.Cases
}

// fleet is the case's fleet as GET /v1/cluster/members sends it: the
// members, and the Raft servers and voters (raft_servers, raft_voters), in
// line order. A line is "id role version", then any of the words
// internal/cluster's walkNode explains: voter (a voter whose role is not
// "server"), raft (a Raft server that does not vote), down (a member that
// is down) and gone (a Raft server gossip has dropped, so no member). A
// "server" node is a voter unless it has raft.
func (c rolloutWalkCase) fleet(t *testing.T) (members []map[string]any, servers, voters []string) {
	t.Helper()
	servers, voters = []string{}, []string{}
	for _, line := range c.Nodes {
		f := strings.Fields(line)
		if len(f) < 3 {
			t.Fatalf("node %q: want id role version, then voter, raft, down or gone", line)
		}
		w := map[string]bool{}
		for _, word := range f[3:] {
			switch word {
			case "voter", "raft", "down", "gone":
				w[word] = true
			default:
				t.Fatalf("node %q: %q is not voter, raft, down or gone", line, word)
			}
		}
		voter := w["voter"] || f[1] == "server" && !w["raft"]
		if voter {
			voters = append(voters, f[0])
		}
		if voter || w["raft"] {
			servers = append(servers, f[0])
		}
		if w["gone"] {
			continue
		}
		members = append(members, map[string]any{"node_id": f[0], "role": f[1], "version": f[2], "alive": !w["down"],
			"voter": voter, "leader": f[0] == c.Leader})
	}
	return members, servers, voters
}

// memberList is the case's fleet as listMembers reads it.
func (c rolloutWalkCase) memberList(t *testing.T) memberList {
	t.Helper()
	members, servers, voters := c.fleet(t)
	l := memberList{raftServers: servers, raftVoters: voters}
	for _, m := range members {
		raw, _ := json.Marshal(m)
		var rec nodeRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		l.nodes = append(l.nodes, nodeRaw{raw: raw, rec: rec})
	}
	return l
}

// pauseWarnings are plan's lines about the pause.
func pauseWarnings(p upgradePlan) []string {
	var out []string
	for _, w := range p.Warnings {
		if strings.HasPrefix(w, "the rollout pauses ") || strings.HasPrefix(w, "the rollout should not pause") {
			out = append(out, w)
		}
	}
	return out
}

// pausedAfter is where the case's upgrade pauses: 0 before any restart,
// the worker batch whose restart the pause follows, or -1 for no pause.
func (c rolloutWalkCase) pausedAfter(t *testing.T) int {
	t.Helper()
	batchOf := map[string]int{}
	for _, s := range strings.Fields(c.Order) {
		id, rest, _ := strings.Cut(strings.TrimSuffix(s, "=done"), "/")
		var b int
		if rest != "" {
			if _, err := fmt.Sscan(rest, &b); err != nil {
				t.Fatalf("order %q: %v", s, err)
			}
		}
		batchOf[id] = b
	}
	last := "" // the first node of the last restart
	for _, step := range strings.Split(c.Upgrade, "; ") {
		if ids, ok := strings.CutPrefix(step, "restart "); ok {
			last = strings.Fields(ids)[0]
		}
		if step != "paused" {
			continue
		}
		if last == "" {
			return 0
		}
		if batchOf[last] == 0 {
			t.Fatalf("%q: the pause follows the restart of %s, which has no batch", c.Upgrade, last)
		}
		return batchOf[last]
	}
	return -1
}

// TestPlanOrderMatchesTheLeader runs `aerolvm upgrade plan`'s cluster plan
// over the leader's cases: the order and batch it gives each node, and
// where it says the rollout pauses, are what the leader does.
func TestPlanOrderMatchesTheLeader(t *testing.T) {
	for _, c := range readRolloutWalkCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			p := upgradePlan{Target: "v2"}
			p.planCluster(c.memberList(t), c.Batch, c.PauseAfter)
			var order []string
			for _, n := range p.Nodes {
				s := n.NodeID
				if n.Batch > 0 {
					s += fmt.Sprintf("/%d", n.Batch)
				}
				if n.Action == actionOnTarget {
					s += "=done"
				}
				order = append(order, s)
			}
			if got := strings.Join(order, " "); got != c.Order {
				t.Errorf("order:\n got  %s\n want %s", got, c.Order)
			}
			// Exactly the one line for where the leader pauses: none with
			// no --pause-after.
			want := ""
			switch at := c.pausedAfter(t); {
			case at == 0:
				want = "the rollout pauses before it restarts any node:"
			case at > 0:
				// The leader leaves a manual worker to the operator, and it
				// is not done until then (remainingIn), so the line says so.
				want = fmt.Sprintf("the rollout pauses once %d worker(s) run v2, after worker batch %d; a worker with remote upgrade off (SB_REMOTE_UPGRADE=false) waits for you to upgrade it, which delays the pause;", c.PauseAfter, at)
			case c.PauseAfter > 0:
				want = "the rollout should not pause:"
			}
			pauses := pauseWarnings(p)
			if want == "" && len(pauses) > 0 || want != "" && (len(pauses) != 1 || !strings.HasPrefix(pauses[0], want)) {
				t.Errorf("pause: got %q, want one starting %q", pauses, want)
			}
			if strings.Contains(strings.Join(p.Warnings, "\n"), "does not say which nodes are Raft servers") {
				t.Errorf("plan guessed with the Raft servers listed: %q", p.Warnings)
			}
		})
	}
}

// nodeList is a memberList of recs with no Raft lists, as a server on a
// build older than raft_voters sends it.
func nodeList(recs ...nodeRecord) memberList {
	var l memberList
	for _, r := range recs {
		l.nodes = append(l.nodes, nodeRaw{rec: r})
	}
	return l
}

// A --pause-after above the workers that can ever get done: the leader
// should not pause, and plan says so rather than promise a pause.
func TestPlanSaysWhenThereIsNoPause(t *testing.T) {
	l := nodeList(
		nodeRecord{NodeID: "srv-a", Role: "server", Version: "v1", Alive: true, Voter: true, Leader: true},
		nodeRecord{NodeID: "wkr-1", Role: "worker", Version: "v1", Alive: true},
		nodeRecord{NodeID: "wkr-2", Role: "worker", Version: "v1"}, // down: skipped, never done
	)
	p := upgradePlan{Target: "v2"}
	p.planCluster(l, "1", 2)
	want := "the rollout should not pause: fewer than 2 worker(s) can run v2 now (a worker that comes back or joins can still bring the pause)"
	if got := pauseWarnings(p); len(got) != 1 || got[0] != want {
		t.Fatalf("pause lines = %q, want only %q", got, want)
	}
}

// With no raft_servers in the answer (an older server, or a worker
// answered), plan cannot tell a mixed node in Raft from one outside it. It
// keeps its old rule, a node that can serve the control plane goes with the
// servers, and says the leader's order may differ. With the list, a mixed
// node goes where the leader puts it, and plan says nothing.
func TestPlanGuessesTheServersOnlyWithoutTheList(t *testing.T) {
	recs := []nodeRecord{
		{NodeID: "srv-a", Role: "server", Version: "v1", Alive: true, Voter: true, Leader: true},
		{NodeID: "srv-b", Role: "server", Version: "v1", Alive: true, Voter: true},
		{NodeID: "srv-c", Role: "server", Version: "v1", Alive: true, Voter: true},
		{NodeID: "mix-n", Role: "mixed", Version: "v1", Alive: true},
		{NodeID: "old-1", Version: "v1", Alive: true}, // no role: an older build, mixed
		{NodeID: "ing-1", Role: "ingress", Version: "v1", Alive: true},
		{NodeID: "wkr-1", Role: "worker", Version: "v1", Alive: true},
	}
	tiers := func(p upgradePlan) string {
		var out []string
		for _, n := range p.Nodes {
			out = append(out, n.NodeID+"="+n.Tier)
		}
		return strings.Join(out, " ")
	}
	note := "this sandboxd does not say which nodes are Raft servers, so plan puts mix-n, old-1 with the servers; the leader puts a node there only if it is one, so its order may differ"
	for _, tc := range []struct {
		name       string
		servers    []string
		tiers      string
		guessNoted bool
	}{
		{"no list: the old rule, and the note", nil,
			"mix-n=servers old-1=servers srv-b=servers srv-c=servers srv-a=servers ing-1=ingress wkr-1=workers", true},
		{"mix-n is a Raft server", []string{"mix-n", "srv-a", "srv-b", "srv-c"},
			"mix-n=servers srv-b=servers srv-c=servers srv-a=servers ing-1=ingress old-1=workers wkr-1=workers", false},
		{"neither is in Raft", []string{"srv-a", "srv-b", "srv-c"},
			"srv-b=servers srv-c=servers srv-a=servers ing-1=ingress mix-n=workers old-1=workers wkr-1=workers", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := nodeList(recs...)
			l.raftServers = tc.servers
			p := upgradePlan{Target: "v2"}
			p.planCluster(l, "10%", 0)
			if got := tiers(p); got != tc.tiers {
				t.Errorf("tiers:\n got  %s\n want %s", got, tc.tiers)
			}
			if got := slices.Contains(p.Warnings, note); got != tc.guessNoted {
				t.Errorf("note shown = %v, want %v: %q", got, tc.guessNoted, p.Warnings)
			}
		})
	}
}

// A Raft server gossip has dropped (down a while) is no member, but the
// leader still orders it and counts it for the majority: plan lists it,
// down, and warns from the Raft voters, not from the members.
func TestPlanCountsTheRaftServersGossipDropped(t *testing.T) {
	l := nodeList(
		nodeRecord{NodeID: "srv-a", Role: "server", Version: "v1", Alive: true, Voter: true, Leader: true},
		nodeRecord{NodeID: "srv-b", Role: "server", Version: "v1", Alive: true, Voter: true},
		nodeRecord{NodeID: "wkr-1", Role: "worker", Version: "v1", Alive: true},
	)
	l.raftVoters = []string{"srv-a", "srv-b", "srv-c", "srv-d", "srv-e"}
	for _, servers := range [][]string{nil, {"srv-a", "srv-b", "srv-c", "srv-d", "srv-e", "srv-f"}} {
		l.raftServers = servers
		p := upgradePlan{Target: "v2"}
		p.planCluster(l, "10%", 0)
		var order []string
		for _, n := range p.Nodes {
			order = append(order, fmt.Sprintf("%s:%d:%s", n.NodeID, n.Order, n.Action))
		}
		want := "srv-b:1:upgrade srv-c:2:" + actionDown + " srv-d:3:" + actionDown + " srv-e:4:" + actionDown
		if servers != nil {
			// srv-f is a Raft server that does not vote: only raft_servers names it.
			want += " srv-f:5:" + actionDown + " srv-a:6:upgrade wkr-1:7:upgrade"
		} else {
			want += " srv-a:5:upgrade wkr-1:6:upgrade"
		}
		if got := strings.Join(order, " "); got != want {
			t.Errorf("servers %v: order\n got  %s\n want %s", servers, got, want)
		}
		all := strings.Join(p.Warnings, "\n")
		if !strings.Contains(all, "3 of 5 Raft voters are down: restarting another would lose the majority") || strings.Contains(all, "two Raft voters") {
			t.Errorf("servers %v: warnings %q, want the 3 of 5 one", servers, p.Warnings)
		}
	}
}

// A deleted server whose Raft remove failed is still a Raft voter until
// the delete is retried. raft_servers and the members list leave it out,
// and the leader skips it, so plan must not list it; but the leader still
// counts it, down (gossip refuses a deleted node), for the majority and
// for the one-voter order.
func TestPlanSkipsADeletedServerStillInRaft(t *testing.T) {
	l := nodeList(
		nodeRecord{NodeID: "srv-1", Role: "server", Version: "v1", Alive: true, Voter: true, Leader: true},
		nodeRecord{NodeID: "wkr-1", Role: "worker", Version: "v1", Alive: true},
	)
	l.raftVoters = []string{"srv-1", "srv-deleted"}
	l.raftServers = []string{"srv-1"}
	p := upgradePlan{Target: "v2"}
	p.planCluster(l, "10%", 0)
	var order []string
	for _, n := range p.Nodes {
		order = append(order, fmt.Sprintf("%s:%d:%s", n.NodeID, n.Order, n.Action))
	}
	// Two voters, so the servers go first; with one, srv-1 would go last.
	if got, want := strings.Join(order, " "), "srv-1:1:upgrade wkr-1:2:upgrade"; got != want {
		t.Errorf("order\n got  %s\n want %s", got, want)
	}
	all := strings.Join(p.Warnings, "\n")
	if !strings.Contains(all, "1 of 2 Raft voters are down") || strings.Contains(all, "one Raft voter") || strings.Contains(all, "srv-deleted") {
		t.Errorf("warnings %q, want the 1 of 2 one and no srv-deleted", p.Warnings)
	}
}

func TestRolloutTier(t *testing.T) {
	for _, tc := range []struct {
		role       string
		raftServer bool
		want       string
	}{
		{"server", true, rolloutTierServer},
		{"mixed", true, rolloutTierServer},
		{"", true, rolloutTierServer},
		{"worker", true, rolloutTierServer}, // a Raft server is a server, whatever its role
		{"server", false, rolloutTierServer},
		{"server,ingress", false, rolloutTierServer},
		{"ingress", false, rolloutTierIngress},
		{"mixed", false, rolloutTierWorker},
		{"", false, rolloutTierWorker}, // an older build: mixed
		{"worker", false, rolloutTierWorker},
		{" Ingress , Worker ", false, rolloutTierWorker},
		{"server,worker", false, rolloutTierWorker},
	} {
		if got := rolloutTier(tc.role, tc.raftServer); got != tc.want {
			t.Errorf("rolloutTier(%q, %v) = %s, want %s", tc.role, tc.raftServer, got, tc.want)
		}
	}
}

// rolloutPausePoint: a down worker is not done, a batch with nothing to
// restart moves nothing, and a --pause-after above what can get done
// never pauses.
func TestRolloutPausePoint(t *testing.T) {
	w := func(id string, batch int, done bool) rolloutPlace {
		return rolloutPlace{rolloutMember: rolloutMember{ID: id}, Tier: rolloutTierWorker, Batch: batch, Done: done}
	}
	srv := rolloutPlace{rolloutMember: rolloutMember{ID: "s"}, Tier: rolloutTierServer}
	places := []rolloutPlace{srv, w("w1", 1, false), w("w2", 2, false), w("w3", 2, true), w("w4", 3, false), w("w5", 4, false)}
	down := map[string]bool{"w2": true, "w4": true}
	for _, tc := range []struct {
		pauseAfter, want int
	}{
		{0, -1}, {1, 0}, {2, 1}, {3, 4}, {4, -1},
	} {
		if got := rolloutPausePoint(places, down, tc.pauseAfter); got != tc.want {
			t.Errorf("pause after %d = %d, want %d", tc.pauseAfter, got, tc.want)
		}
	}
}
