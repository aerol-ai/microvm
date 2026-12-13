package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// rolloutWalkCase is one case of testdata/rollout_walk_cases.json: a fleet
// on v1 that upgrades to v2 and rolls back, with the order the leader
// gives its nodes and the steps it takes. cmd/aerolvm's fake cluster, which
// the CLI tests talk to in place of a leader, runs the same cases
// (TestFakeRolloutWalkMatchesTheLeader). The CLI may not import this
// package, so the fake keeps its own copy of the order and the walk; with
// both tests reading one file, neither copy can change alone.
type rolloutWalkCase struct {
	Name       string `json:"name"`
	Leader     string `json:"leader"`
	Batch      string `json:"batch"`
	PauseAfter int    `json:"pause_after"`
	// Nodes are "id role version", then words that say how Raft and
	// gossip see the node (walkNode). The Raft voters are in this order.
	Nodes []string `json:"nodes"`
	// RollbackAt is when the rollback starts: "paused" (at the pause),
	// "done" (resume at a pause, then roll back once every node is done)
	// or "restart <id>" (stop and roll back while id restarts; its restart
	// then ends on v2).
	RollbackAt string `json:"rollback_at"`
	// Order is the nodes in rollout order: id, /batch for a worker, and
	// "=done" for a node already on the target.
	Order string `json:"order"`
	// Upgrade and Rollback are the walk's steps, "; " between them:
	// "restart <ids>" (one group restarted), "settle <ids>" (done with no
	// restart, as they already run the version) and "paused".
	Upgrade  string `json:"upgrade"`
	Rollback string `json:"rollback"`
}

func readRolloutWalkCases(t *testing.T) []rolloutWalkCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/rollout_walk_cases.json")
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

// walkNode is one line of a case's nodes: "id role version", then any of
// these words:
//
//	voter  a Raft voter whose role is not "server";
//	raft   a Raft server that does not vote (a "server" node too);
//	down   gossip lists it, as down;
//	gone   a Raft server gossip no longer lists (down a while): the leader
//	       knows it from Raft alone, as a server with no version
//	       (buildRollout), so its role must be "server" and its version "-".
//
// A "server" node is a Raft voter unless it has raft. cmd/aerolvm reads
// the lines the same way (rolloutWalkCase.fleet).
type walkNode struct {
	ID, Role, Version             string
	Voter, RaftServer, Down, Gone bool
}

func parseWalkNode(t *testing.T, line string) walkNode {
	t.Helper()
	f := strings.Fields(line)
	if len(f) < 3 {
		t.Fatalf("node %q: want id role version, then voter, raft, down or gone", line)
	}
	n := walkNode{ID: f[0], Role: f[1], Version: f[2]}
	raft, voter := false, false
	for _, w := range f[3:] {
		switch w {
		case "voter":
			voter = true
		case "raft":
			raft = true
		case "down":
			n.Down = true
		case "gone":
			n.Gone = true
		default:
			t.Fatalf("node %q: %q is not voter, raft, down or gone", line, w)
		}
	}
	if voter && raft || n.Gone && (n.Role != "server" || n.Version != "-" || n.Down) {
		t.Fatalf("node %q: voter and raft together, or a gone node that is not \"server -\"", line)
	}
	n.Voter = voter || n.Role == "server" && !raft
	n.RaftServer = n.Voter || raft
	return n
}

// walkOrder renders the order as the cases write it.
func walkOrder(r *RolloutRecord) string {
	var parts []string
	for _, n := range r.sortedNodes() {
		s := n.NodeID
		if n.Batch > 0 {
			s += fmt.Sprintf("/%d", n.Batch)
		}
		if n.State == upgradewire.NodeDone {
			s += "=done"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// walkSteps names what changed between two looks at the record: the nodes
// that started a restart, and the nodes done without one.
func walkSteps(before map[string]string, r *RolloutRecord) []string {
	var restarted, settled []string
	for _, n := range r.sortedNodes() {
		was := before[n.NodeID]
		switch {
		case n.State == upgradewire.NodeUpgrading && was != upgradewire.NodeUpgrading:
			restarted = append(restarted, n.NodeID)
		case n.State == upgradewire.NodeDone && (was == upgradewire.NodePending || was == upgradewire.NodeStaged):
			settled = append(settled, n.NodeID)
		}
	}
	var out []string
	if len(settled) > 0 {
		out = append(out, "settle "+strings.Join(settled, " "))
	}
	if len(restarted) > 0 {
		out = append(out, "restart "+strings.Join(restarted, " "))
	}
	return out
}

func walkStates(r *RolloutRecord) map[string]string {
	out := map[string]string{}
	for _, n := range r.sortedNodes() {
		out[n.NodeID] = n.State
	}
	return out
}

// TestRolloutWalkMatchesTheSharedCases runs orderRolloutNodes and the
// leader's driver over the shared cases.
func TestRolloutWalkMatchesTheSharedCases(t *testing.T) {
	for _, c := range readRolloutWalkCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			fsm := newPlacementFSM()
			host := newFakeRolloutHost(fsm, c.Leader)
			nodes := &fakeNodes{host: host, nodes: map[string]*fakeNode{}}
			for _, line := range c.Nodes {
				n := parseWalkNode(t, line)
				if n.RaftServer {
					host.servers[n.ID] = true
				}
				if n.Voter {
					host.voterL = append(host.voterL, n.ID)
				}
				if n.Gone {
					continue // rolloutRig.start adds it as buildRollout does
				}
				host.memberM[n.ID] = Member{NodeID: n.ID, Role: n.Role, Alive: !n.Down, Version: n.Version, Arch: "amd64", InternalURL: "https://" + n.ID}
				nodes.nodes[n.ID] = &fakeNode{version: n.Version}
			}
			// A hand-off makes the voter it picks the leader; this driver
			// then acts as that node, as the next leader's would.
			nodes.onTransfer = func(to string) { host.self = to }
			// The node a "restart <id>" case rolls back during keeps
			// restarting until the test ends its restart.
			during, mid := strings.CutPrefix(c.RollbackAt, "restart ")
			if mid {
				nodes.nodes[during].neverHealth = true
			}
			d := newRolloutDriver(host, nodes, nil)
			d.inline = true
			d.applyResendAfter = time.Hour
			g := &rolloutRig{t: t, fsm: fsm, host: host, nodes: nodes, driver: d}
			r := g.start(func(r *RolloutRecord) {
				r.Batch, r.PauseAfter, r.Hold, r.AllowDowntime = c.Batch, c.PauseAfter, true, len(host.voterL) < 3
			})
			if got := walkOrder(r); got != c.Order {
				t.Errorf("order:\n got  %s\n want %s", got, c.Order)
			}
			ctx := context.Background()
			walk := func(stop func(*RolloutRecord) bool) string {
				var steps []string
				before, state := walkStates(g.host.rollout()), g.host.rollout().State
				for i := 0; i < 300; i++ {
					g.driver.tick(ctx)
					r := g.host.rollout()
					steps = append(steps, walkSteps(before, r)...)
					if r.State == upgradewire.StatePaused && state != upgradewire.StatePaused {
						steps = append(steps, "paused")
						if c.RollbackAt != "paused" {
							if res, err := g.host.event(ctx, RolloutCommand{Event: evResume, RolloutID: r.ID}); err != nil || res.Rollout.State != upgradewire.StateRunning {
								t.Fatalf("resume = %+v %v", res.Verdict, err)
							}
							r = g.host.rollout()
						}
					}
					before, state = walkStates(r), r.State
					if stop(r) {
						return strings.Join(steps, "; ")
					}
				}
				t.Fatalf("never stopped: %s %s", g.host.rollout().State, describeNodes(g.host.rollout()))
				return ""
			}
			inState := func(s string) func(*RolloutRecord) bool { return func(r *RolloutRecord) bool { return r.State == s } }
			stop := inState(upgradewire.StateDone)
			switch {
			case c.RollbackAt == "paused":
				stop = inState(upgradewire.StatePaused)
			case mid:
				stop = func(r *RolloutRecord) bool { return r.Nodes[during].State == upgradewire.NodeUpgrading }
			}
			if got := walk(stop); got != c.Upgrade {
				t.Errorf("upgrade:\n got  %s\n want %s", got, c.Upgrade)
			}
			if mid {
				g.host.event(ctx, RolloutCommand{Event: evStop, RolloutID: "r1"})
			}
			if res, err := g.host.event(ctx, RolloutCommand{Event: evRollback, RolloutID: "r1"}); err != nil || res.Rollout.State != upgradewire.StateRollingBack {
				t.Fatalf("rollback = %+v %v", res.Verdict, err)
			}
			if mid {
				g.finishUpgrade(during, true)
			}
			if got := walk(inState(upgradewire.StateRolledBack)); got != c.Rollback {
				t.Errorf("rollback:\n got  %s\n want %s", got, c.Rollback)
			}
		})
	}
}
