package cluster

import (
	"context"
	"expvar"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The cluster's half of the token carry and of the token walk's spread
// (plans/cell-generation-id.md, sections 2.4 and 10). The token mirror
// itself is internal/identity's, run by the service; it keeps refusing the
// tokens it saw revoked after the backup, which the restored list holds
// again. What it needs from here:
//   - the base: the mirror's old copy (its token ids and cursor H) and the
//     carry cut, written in the confirm transaction (2.4, P3-4), because
//     the copy is in memory and the walk that needs it ends later;
//   - the spread: how long the walks of every node may take, which only
//     the leader can judge (section 10 item 3).

// HeaderCellGenerationSpread is the leader's reset answer's spread, in
// whole seconds: the window over which every node's token walk is spread.
// A leader from before it sends none, and the node uses the floor.
const HeaderCellGenerationSpread = "X-Aerolvm-Cell-Generation-Spread"

// The token walk's spread (section 10 item 3): every node that walks
// (workers and gateways) reads the whole token list, so the leader spreads
// the walks so that their bytes stay under tokenWalkBytesPerSecond for the
// cell, with a floor and a cap. The cost of the cap: a worker's token checks
// fail closed (503) for up to that long after a restore, which is better
// than accepting a revoked token.
const (
	tokenWalkBytesPerSecond = 200e6
	TokenWalkSpreadFloor    = 30 * time.Second
	TokenWalkSpreadCap      = 5 * time.Minute
)

// tokenWalkSpread is the spread for walkers nodes each reading tokenBytes.
func tokenWalkSpread(walkers int, tokenBytes int64) time.Duration {
	if walkers <= 0 || tokenBytes <= 0 {
		return TokenWalkSpreadFloor
	}
	secs := float64(walkers) * float64(tokenBytes) / tokenWalkBytesPerSecond
	if secs >= TokenWalkSpreadCap.Seconds() {
		return TokenWalkSpreadCap
	}
	return max(time.Duration(secs*float64(time.Second)), TokenWalkSpreadFloor)
}

// cellGenerationTokenWalkSpread is the leader's spread for a reset answer.
// It counts every live member that is not a server role as a walker: a
// worker or a gateway holds a token mirror, and a member of the legacy mixed
// role may (counting it can only make the spread longer, the safe side).
// One pass over the local gossip view and one read of the token bytes,
// which apiTokenState keeps as it goes.
func (c *Cluster) cellGenerationTokenWalkSpread() time.Duration {
	var bytes int64
	if c != nil && c.fsm != nil {
		bytes = c.fsm.apiTokens().encodedBytes()
	}
	return tokenWalkSpread(tokenWalkers(c.LocalMembers()), bytes)
}

// tokenWalkers counts the members that walk the token list after a reset:
// every live one that is not a server.
func tokenWalkers(members []Member) int {
	walkers := 0
	for _, m := range members {
		if m.Alive && m.Role != config.NodeRoleServer {
			walkers++
		}
	}
	return walkers
}

// cellGenerationSpreader is a gate whose leader can judge the spread
// (*Cluster); a test gate without it sends no spread header.
type cellGenerationSpreader interface {
	cellGenerationTokenWalkSpread() time.Duration
}

// setCellGenerationSpread writes the spread header, whole seconds rounded
// up, and returns the value for the answer's body.
func setCellGenerationSpread(w http.ResponseWriter, d time.Duration) int64 {
	secs := int64((d + time.Second - 1) / time.Second)
	w.Header().Set(HeaderCellGenerationSpread, strconv.FormatInt(secs, 10))
	return secs
}

// parseCellGenerationSpread reads the spread header: 0 when absent or not
// a whole number of seconds (the node then uses the floor), and never past
// the cap, whatever a server sends.
func parseCellGenerationSpread(h http.Header) time.Duration {
	secs, err := strconv.ParseInt(strings.TrimSpace(h.Get(HeaderCellGenerationSpread)), 10, 64)
	if err != nil || secs <= 0 {
		return 0
	}
	return min(time.Duration(secs)*time.Second, TokenWalkSpreadCap)
}

// CellGenerationTokenCopy is the token copy a node holds when it confirms
// a reset: its ids and its cursor H. The service's token mirror hands it
// over (SetCellGenerationTokenCopy).
type CellGenerationTokenCopy struct {
	Cursor   uint64
	TokenIDs []string
	// Generation is the cell generation id of the walk that made the copy.
	// The store replaces a base of that id instead of keeping its older
	// copy: that base's walk landed (store.CellGenerationCarryBase).
	Generation string
}

// CellGenerationCarryBase is the carry base the confirm transaction stores:
// the copy, and the carry cut (a Raft index, or "unknown").
type CellGenerationCarryBase struct {
	CellGenerationTokenCopy
	Cut string
	// CutOnly: the node held no copy. The store moves a base already
	// stored to the new id with the smaller cut, and writes none when none
	// is stored (store.CellGenerationCarryBase).
	CutOnly bool
}

// CellGenerationCarryBaseStore is a CellGenerationStore that also keeps the
// carry base, in the confirm's own transaction (internal/store migration
// 23). A store without it keeps no base, and the node carries nothing.
type CellGenerationCarryBaseStore interface {
	ConfirmCellGenerationWithCarryBase(ctx context.Context, id, rootCut string, now time.Time, base CellGenerationCarryBase) (CellGenerationRecord, error)
}

// CarryCutUnknown is the carry cut when none can be computed.
const CarryCutUnknown = "unknown"

// carryCut is the cut the carry uses for a reset (section 2.4): the
// answer's cut when it is an index. When it is unknown (the seen id has
// left the cell's history, P3-1), the smaller of the node's stored root cut
// and the new id's: each covers its side of the path, so their minimum is
// never above the true cut and can only carry less. "none" bounds nothing;
// with no index on either side, the cut is unknown and nothing is carried.
func carryCut(cut, prevRootCut, rootCut string) string {
	if _, err := strconv.ParseUint(cut, 10, 64); err == nil {
		return cut
	}
	best, found := uint64(0), false
	for _, rc := range []string{prevRootCut, rootCut} {
		if rc == "none" {
			continue
		}
		v, err := strconv.ParseUint(rc, 10, 64)
		if err != nil {
			return CarryCutUnknown
		}
		if !found || v < best {
			best, found = v, true
		}
	}
	if !found {
		return CarryCutUnknown
	}
	return strconv.FormatUint(best, 10)
}

// SetCellGenerationTokenCopy gives the node the source of its token copy
// for the carry base: ok false when it holds no copy (a node that never
// synced carries nothing). The service sets it when it starts the token
// mirror, before the start probe can confirm a reset. The source is called
// under the node's confirm lock, so it must not call back into the agent.
func (a *Agent) SetCellGenerationTokenCopy(src func() (CellGenerationTokenCopy, bool)) {
	if a == nil || a.cellGen == nil {
		return
	}
	if src == nil {
		a.cellGen.tokenCopy.Store(nil)
		return
	}
	a.cellGen.tokenCopy.Store(&src)
}

var (
	cellGenerationResettingTokens = new(expvar.Int)
)

func init() {
	cellGenerationResetting.Set("tokens", cellGenerationResettingTokens)
}

// NoteCellGenerationTokenReset counts one token mirror reset in
// aerolvm_cluster_generation_resets_total{key=tokens}: the mirror lives in
// internal/identity, the series with the other followers here.
func NoteCellGenerationTokenReset() { cellGenerationResets.Add("tokens", 1) }

// SetCellGenerationTokensResetting is
// aerolvm_cluster_generation_resetting{key=tokens}: 1 from the reset until
// the token walk lands.
func SetCellGenerationTokensResetting(on bool) {
	if on {
		cellGenerationResettingTokens.Set(1)
	} else {
		cellGenerationResettingTokens.Set(0)
	}
}
