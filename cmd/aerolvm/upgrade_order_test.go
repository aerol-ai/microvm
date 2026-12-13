package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

// members is the case's fleet as the members list gives it: "id role
// version", then "voter" for a Raft voter whose role is not "server". The
// servers are voters too.
func (c rolloutWalkCase) members(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range c.Nodes {
		f := strings.Fields(line)
		if len(f) != 3 && (len(f) != 4 || f[3] != "voter") {
			t.Fatalf("node %q: want id role version, then voter or nothing", line)
		}
		out = append(out, map[string]any{"node_id": f[0], "role": f[1], "version": f[2], "alive": true,
			"voter": f[1] == "server" || len(f) == 4, "leader": f[0] == c.Leader})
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
			var nodes []nodeRaw
			for _, m := range c.members(t) {
				raw, _ := json.Marshal(m)
				var rec nodeRecord
				if err := json.Unmarshal(raw, &rec); err != nil {
					t.Fatal(err)
				}
				nodes = append(nodes, nodeRaw{raw: raw, rec: rec})
			}
			p := upgradePlan{Target: "v2"}
			p.planCluster(nodes, c.Batch, c.PauseAfter)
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
			want := ""
			switch at := c.pausedAfter(t); {
			case at == 0:
				want = "the rollout pauses before it restarts any node"
			case at > 0:
				want = fmt.Sprintf("after worker batch %d;", at)
			}
			var pauses []string
			for _, w := range p.Warnings {
				if strings.Contains(w, "pauses") {
					pauses = append(pauses, w)
				}
			}
			if want == "" && len(pauses) > 0 || want != "" && (len(pauses) != 1 || !strings.Contains(pauses[0], want)) {
				t.Errorf("pause: got %q, want one with %q", pauses, want)
			}
		})
	}
}

// A --pause-after above the workers that can ever get done: the leader
// never pauses, and plan says so rather than promise a pause.
func TestPlanSaysWhenThereIsNoPause(t *testing.T) {
	var nodes []nodeRaw
	for _, r := range []nodeRecord{
		{NodeID: "srv-a", Role: "server", Version: "v1", Alive: true, Voter: true, Leader: true},
		{NodeID: "wkr-1", Role: "worker", Version: "v1", Alive: true},
		{NodeID: "wkr-2", Role: "worker", Version: "v1"}, // down: skipped, never done
	} {
		nodes = append(nodes, nodeRaw{rec: r})
	}
	p := upgradePlan{Target: "v2"}
	p.planCluster(nodes, "1", 2)
	found := false
	for _, w := range p.Warnings {
		if strings.Contains(w, "the rollout pauses") {
			t.Fatalf("warning %q promises a pause", w)
		}
		found = found || strings.Contains(w, "the rollout never pauses: fewer than 2 worker(s) will run v2")
	}
	if !found {
		t.Fatalf("warnings = %q, want the no-pause one", p.Warnings)
	}
}

func TestRolloutTier(t *testing.T) {
	for _, tc := range []struct {
		role  string
		voter bool
		want  string
	}{
		{"server", true, rolloutTierServer},
		{"mixed", true, rolloutTierServer},
		{"", true, rolloutTierServer},
		{"worker", true, rolloutTierServer}, // a Raft voter is a server, whatever its role
		{"server", false, rolloutTierServer},
		{"server,ingress", false, rolloutTierServer},
		{"ingress", false, rolloutTierIngress},
		{"mixed", false, rolloutTierWorker},
		{"", false, rolloutTierWorker}, // an older build: mixed
		{"worker", false, rolloutTierWorker},
		{" Ingress , Worker ", false, rolloutTierWorker},
		{"server,worker", false, rolloutTierWorker},
	} {
		if got := rolloutTier(tc.role, tc.voter); got != tc.want {
			t.Errorf("rolloutTier(%q, %v) = %s, want %s", tc.role, tc.voter, got, tc.want)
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
