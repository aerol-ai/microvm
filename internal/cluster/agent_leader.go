package cluster

// Leader first (ER16, plans/managed-sandbox-plane.md Phase 1 item 3).
//
// An agent's Raft writes (reserve, promote, every apply) and its leader
// reads (the binding read) only succeed on the leader: a follower answers
// "not leader" and the agent walks on to the next orchestrator node. The
// walk went in random order, so with three orchestrator nodes a write met
// a follower first two times in three, a full round trip each; over the
// BYOC link that trip may cross regions (D3). A leader call now goes first
// to the node the agent believes leads: the one that last answered a
// leader call, then, in remote mode, the leader the link names. A "not
// leader" answer is counted and the walk goes on as before, so a leader
// change costs one retry, never a failure. Calls any node can answer keep
// the random order. Flat clusters get the same order.

import (
	"slices"
	"strings"
)

// isLeaderCall reports whether internalPath only succeeds on the leader:
// a Raft apply, or a read that asks for the leader's copy.
func isLeaderCall(internalPath string) bool {
	if internalPath == InternalAPIPath {
		return true
	}
	_, query, ok := strings.Cut(internalPath, "?")
	return ok && slices.Contains(strings.Split(query, "&"), LeaderReadQuery)
}

// leaderFirst moves the believed leader to the front of members: the node
// that last answered a leader call, then the leader the link names. The
// rest keep their order.
func (a *Agent) leaderFirst(members []Member) []Member {
	want := make([]string, 0, 2)
	if id, _ := a.leaderHint.Load().(string); id != "" {
		want = append(want, id)
	}
	if a.link != nil {
		if id := a.link.view().LeaderID; id != "" {
			want = append(want, id)
		}
	}
	front := 0
	for _, id := range want {
		i := slices.IndexFunc(members[front:], func(m Member) bool { return m.NodeID == id })
		if i < 0 {
			continue
		}
		m := members[front+i]
		copy(members[front+1:front+i+1], members[front:front+i])
		members[front] = m
		front++
	}
	return members
}
