package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"net/http"
	"strings"
)

// The server side of the cell generation id on the wire (design note 2.1,
// 2.2). Every answer on the internal listener carries the id this server
// read when the request arrived. A node that sends the id it confirmed (or
// "none") gets an answer only when it matches; on a mismatch no handler
// runs and the answer is a 503 stamped with the current id. The node then
// asks the generation probe, the one route that answers a mismatch: the
// leader says adopt (only a first id lies between them) or reset (a
// restore does, with its cut).
//
// A request without the Seen header (an older build, or a server calling a
// server) is answered as before: the rules are for nodes of this build.

const (
	// HeaderCellGeneration is the id the answering server read when the
	// request arrived. Absent while the cell has no id.
	HeaderCellGeneration = "X-Aerolvm-Cell-Generation"
	// HeaderCellGenerationSeen is the id the calling node confirmed, or
	// CellGenerationSeenNone.
	HeaderCellGenerationSeen = "X-Aerolvm-Cell-Generation-Seen"
	// HeaderCellGenerationAdopt is the probe's adopt verdict: "1".
	HeaderCellGenerationAdopt = "X-Aerolvm-Cell-Generation-Adopt"
	// HeaderCellGenerationCut is the probe's reset verdict: the cut, a Raft
	// index or "unknown".
	HeaderCellGenerationCut = "X-Aerolvm-Cell-Generation-Cut"
	// HeaderCellGenerationRootCut is the current id's root cut, on every
	// probe answer: a Raft index, "none" or "unknown".
	HeaderCellGenerationRootCut = "X-Aerolvm-Cell-Generation-Root-Cut"
	// HeaderCellGenerationRefused is the key of a rules 503 (the
	// aerolvm_cluster_generation_mismatch_total key), so a probing node can tell
	// the leader's answer from a follower's and end its round.
	HeaderCellGenerationRefused = "X-Aerolvm-Cell-Generation-Refused"
	// CellGenerationSeenNone is the Seen value of a node with no id.
	CellGenerationSeenNone = "none"

	// InternalCellGenerationPath is the generation probe, a leader call on
	// the internal listener. It carries no data, only the verdict.
	InternalCellGenerationPath = "/internal/cell-generation"
)

// cellGenerationMismatch counts the server's rule outcomes by key:
// not_ready (rule 0), no_server_id (2), follower_503 (4), leader_503,
// leader_caught_up and barrier_failed (5), leader_adopt and leader_reset
// (the probe), straddle (the id moved under a handler that ran).
var cellGenerationMismatch = expvar.NewMap("aerolvm_cluster_generation_mismatch_total")

// cellGenerationGate is what the wrapper reads; *Cluster implements it.
type cellGenerationGate interface {
	// CellGenerationServing is the current id, whether there is one, and
	// whether this server may answer agents at all (no marker pending and
	// caught up after its restart).
	CellGenerationServing() (cur CellGeneration, hasID, ready bool)
	// cellGenerationLeaderHistory is the history once this server has
	// passed its term's barrier as leader; ErrNotLeader on a follower.
	cellGenerationLeaderHistory(ctx context.Context) ([]CellGeneration, error)
}

// CellGenerationServing is the id this server serves nodes under: the
// current id, whether there is one, and whether it may answer nodes at all.
func (c *Cluster) CellGenerationServing() (CellGeneration, bool, bool) {
	cur, ok := c.fsm.cellGenerationCurrent()
	return cur, ok, !c.cellGenerationMarkerPending() && c.PlacementViewCaughtUp()
}

func (c *Cluster) cellGenerationLeaderHistory(ctx context.Context) ([]CellGeneration, error) {
	if !c.IsLeader() {
		return nil, ErrNotLeader
	}
	if err := c.LeaderReadReady(ctx); err != nil {
		return nil, err
	}
	return c.fsm.cellGenerationHistory(), nil
}

// parseCellGenerationSeen reads a Seen value: an id, or none.
func parseCellGenerationSeen(v string) (id string, none, ok bool) {
	v = strings.TrimSpace(v)
	if v == CellGenerationSeenNone {
		return "", true, true
	}
	return v, false, validCellGenerationID(v)
}

// refuseCellGeneration answers the rules' 503: retried by the caller, never
// an empty answer or a 401.
func refuseCellGeneration(w http.ResponseWriter, key, msg string) {
	cellGenerationMismatch.Add(key, 1)
	w.Header().Set(HeaderCellGenerationRefused, key)
	w.Header().Set("Retry-After", "1")
	http.Error(w, "cluster: "+msg, http.StatusServiceUnavailable)
}

// stampCellGeneration sets the answer's id, or clears it for no id.
func stampCellGeneration(w http.ResponseWriter, id string) {
	if id == "" {
		w.Header().Del(HeaderCellGeneration)
		return
	}
	w.Header().Set(HeaderCellGeneration, id)
}

// admitCellGeneration applies rules 0 to 5 to one request. It returns the
// id the answer is stamped with and true when the handler may run; false
// when it has answered. The probe route is answered here, never by a
// handler.
func admitCellGeneration(gate cellGenerationGate, w http.ResponseWriter, r *http.Request, probe bool) (string, bool) {
	cur, hasID, ready := gate.CellGenerationServing()
	stampCellGeneration(w, cur.ID)
	raw := r.Header.Get(HeaderCellGenerationSeen)
	if raw == "" {
		if probe {
			http.Error(w, "cluster: the generation probe needs "+HeaderCellGenerationSeen, http.StatusBadRequest)
			return "", false
		}
		// Rule 1: an older build, or a server. As before.
		return cur.ID, true
	}
	seen, none, ok := parseCellGenerationSeen(raw)
	if !ok {
		http.Error(w, "cluster: malformed "+HeaderCellGenerationSeen, http.StatusBadRequest)
		return "", false
	}
	// Rule 0: a marker pending or not caught up after a restart. This
	// server's copy may be the history being put back, or behind.
	if !ready {
		// Unstamped: that id is no verdict, and a node must not read it as
		// a mismatch and arm its hold; it asks the next server.
		stampCellGeneration(w, "")
		refuseCellGeneration(w, "not_ready", "this server is not ready to answer nodes yet")
		return "", false
	}
	if probe {
		answerCellGenerationProbe(gate, w, r, seen, none)
		return "", false
	}
	// Rule 2: the cell has no id. A node with none is as before; a node
	// that holds an id holds one this cell no longer has.
	if !hasID {
		if none {
			return "", true
		}
		refuseCellGeneration(w, "no_server_id", "this server holds no cell generation id")
		return "", false
	}
	// Rule 3.
	if !none && seen == cur.ID {
		return cur.ID, true
	}
	// Rule 4: only the leader may judge a mismatch; it may simply be ahead
	// of this follower.
	hist, err := gate.cellGenerationLeaderHistory(r.Context())
	if errors.Is(err, ErrNotLeader) && !errors.Is(err, ErrLeaderReadNotReady) {
		refuseCellGeneration(w, "follower_503", "cell generation mismatch; ask the leader")
		return "", false
	}
	if err != nil {
		refuseCellGeneration(w, "barrier_failed", "the leader is not ready to judge the cell generation")
		return "", false
	}
	// Rule 5: after the barrier this leader holds the cell's latest id.
	if n := len(hist); n > 0 && !none && seen == hist[n-1].ID {
		cellGenerationMismatch.Add("leader_caught_up", 1)
		stampCellGeneration(w, seen)
		return seen, true
	}
	// No handler runs: nothing changes in the cell for a node that has not
	// confirmed its id, and the node asks the probe.
	if n := len(hist); n > 0 {
		stampCellGeneration(w, hist[n-1].ID)
	}
	refuseCellGeneration(w, "leader_503", "cell generation mismatch; ask "+InternalCellGenerationPath)
	return "", false
}

// cellGenerationProbeAnswer is the probe's body, for logs and tools; the
// headers are the contract.
type cellGenerationProbeAnswer struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Cut     string `json:"cut,omitempty"`
	RootCut string `json:"root_cut"`
	// SpreadSeconds is a reset's token walk window (HeaderCellGenerationSpread).
	SpreadSeconds int64 `json:"spread_seconds,omitempty"`
}

// answerCellGenerationProbe is the probe: on the leader, after its barrier,
// the verdict for the node's seen id.
func answerCellGenerationProbe(gate cellGenerationGate, w http.ResponseWriter, r *http.Request, seen string, none bool) {
	hist, err := gate.cellGenerationLeaderHistory(r.Context())
	if errors.Is(err, ErrNotLeader) && !errors.Is(err, ErrLeaderReadNotReady) {
		refuseCellGeneration(w, "follower_503", "the generation probe is a leader call")
		return
	}
	if err != nil {
		refuseCellGeneration(w, "barrier_failed", "the leader is not ready to judge the cell generation")
		return
	}
	if len(hist) == 0 {
		stampCellGeneration(w, "")
		refuseCellGeneration(w, "no_server_id", "the cell has no generation id yet")
		return
	}
	v := cellGenerationVerdict(hist, seen, none)
	stampCellGeneration(w, v.Current.ID)
	ans := cellGenerationProbeAnswer{ID: v.Current.ID, RootCut: v.RootCut.headerValue()}
	w.Header().Set(HeaderCellGenerationRootCut, ans.RootCut)
	switch v.Kind {
	case verdictMatch:
		ans.Verdict = "match"
	case verdictAdopt:
		ans.Verdict = "adopt"
		w.Header().Set(HeaderCellGenerationAdopt, "1")
		cellGenerationMismatch.Add("leader_adopt", 1)
	default:
		ans.Verdict = "reset"
		ans.Cut = v.Cut.headerValue()
		w.Header().Set(HeaderCellGenerationCut, ans.Cut)
		if sp, ok := gate.(cellGenerationSpreader); ok {
			ans.SpreadSeconds = setCellGenerationSpread(w, sp.cellGenerationTokenWalkSpread())
		}
		cellGenerationMismatch.Add("leader_reset", 1)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ans)
}

type cellGenerationStartKey struct{}

// ContextWithCellGenerationStart carries the id a node's request was
// admitted under to the handler.
func ContextWithCellGenerationStart(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, cellGenerationStartKey{}, id)
}

// CellGenerationMoved reports whether c's cell generation id has moved
// away from the one the request in ctx was admitted under. A long-poll
// read asks it after its wait: what it read may be another history's, and
// a read answered 503 is simply read again (design note 2.2 rule 6). A
// move from no id to a first id is the same history and does not count. A
// request from no node of this build, or a client with no id, never moved.
func CellGenerationMoved(ctx context.Context, c Client) bool {
	start, ok := ctx.Value(cellGenerationStartKey{}).(string)
	if !ok || start == "" {
		return false
	}
	gate, ok := c.(interface {
		CellGenerationServing() (CellGeneration, bool, bool)
	})
	if !ok {
		return false
	}
	cur, _, _ := gate.CellGenerationServing()
	return cur.ID != start
}

// RefuseCellGenerationMoved answers the 503 for a read whose id moved.
func RefuseCellGenerationMoved(w http.ResponseWriter) {
	refuseCellGeneration(w, "moved_under_read", "the cell generation changed during this read; read again")
}

// checkCellGenerationStraddle is rule 6's guard, run once the handler has
// answered: an answer whose handler ran is never turned into a 503 (the
// node would try the next server and run a write twice), so a change of id
// under it is only counted and logged. The one change a serving server can
// see mid-request is the first id; anything else means a membership or
// marker rule was bypassed.
func checkCellGenerationStraddle(gate cellGenerationGate, startID string, logf func(msg string, args ...any)) {
	cur, _, _ := gate.CellGenerationServing()
	if cur.ID == startID || startID == "" {
		return
	}
	cellGenerationMismatch.Add("straddle", 1)
	if logf != nil {
		logf("cell generation: the id changed under an answer that had already run; the answer keeps its start id",
			"start_id", startID, "id", cur.ID)
	}
}
