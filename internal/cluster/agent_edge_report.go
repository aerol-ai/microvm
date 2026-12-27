package cluster

// A remote data plane's gateway side of the edge state report (#2268;
// pkg/edgedns gateway_report.go has the whole path, edge_state_link.go the
// cell's). The operator writes the report to a ConfigMap every gateway
// mounts (SB_CLUSTER_EDGE_REPORT_FILE). Each gateway reads it every few
// seconds and sends it to the cell's leader, as itself over its link
// session: when it changes, when the link names a new leader or a new term
// (a leader keeps the report in memory, for its term only), and every 5
// minutes. Its /health says what the cell made of the last one
// (models.EdgeReportStatus), which is how the operator hears of a refusal.
//
// Every gateway sends the same report. The leader takes a report that
// changes nothing without spending its limit, so the number of gateways
// costs the cell only calls, a few a minute each.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The gateway's timing. The operator wrote the report every 5 minutes and
// on each change, tried again 30 seconds after a failure, and waited an
// hour on a cell that took no report; the gateway keeps those promises
// (the runbook names them).
var (
	// edgeReportPoll is how often the gateway reads the file and its view
	// of the leader: how soon a change reaches the cell.
	edgeReportPoll = 5 * time.Second
	// edgeReportEvery is how often an unchanged report goes again to the
	// same leader, taken, refused or stale.
	edgeReportEvery = 5 * time.Minute
	// edgeReportRetry is the wait after a call that failed, or that the
	// leader could not take now.
	edgeReportRetry = 30 * time.Second
	// edgeReportIdle is the wait after a cell that takes no report: one
	// with no recorded domain, or from before #2268.
	edgeReportIdle = time.Hour
)

// edgeReportTimeout bounds one send: it crosses the link and the WAN.
const edgeReportTimeout = 10 * time.Second

// edgeReporter is a gateway's report loop.
type edgeReporter struct {
	path string
	// leader is the link view's leader and the term it leads in (0: a
	// cell from before the term was in the view).
	leader  func() (id string, term uint64)
	servers func() []Member
	send    func(ctx context.Context, server Member, body []byte) error
	logger  *slog.Logger
	failLog loglimit.Limiter

	// status is what /health shows; nil before the first read.
	status atomic.Pointer[models.EdgeReportStatus]

	// Only the loop touches these. raw is the file the last outcome is
	// for, to is the leader it went to and toTerm its term, and next is
	// when it goes again, unchanged, to that leader.
	raw    []byte
	to     string
	toTerm uint64
	next   time.Time
}

// run reads the file at once and then every poll.
func (r *edgeReporter) run(ctx context.Context, poll time.Duration) {
	if poll <= 0 {
		poll = edgeReportPoll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		r.step(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step reads the file once and sends it when it is due.
func (r *edgeReporter) step(ctx context.Context, now time.Time) {
	rep, raw, ok, code, err := edgedns.ReadReportFile(r.path)
	switch {
	case err != nil:
		if !bytes.Equal(raw, r.raw) || r.state() != edgedns.GatewayReportBadFile {
			r.logf(slog.LevelWarn, "cluster agent: the edge state report file is not a report; sending none until it is", "file", r.path, "error", err)
		}
		r.raw, r.to, r.next = raw, "", time.Time{}
		r.set(edgedns.GatewayReportBadFile, code, raw)
		return
	case !ok:
		r.raw, r.to, r.next = nil, "", time.Time{}
		r.set(edgedns.GatewayReportWaiting, "", nil)
		return
	}
	leader, term := r.leader()
	changed := !bytes.Equal(raw, r.raw)
	// The same server leading in a new term holds no report: a leader keeps
	// it for its own term (edge_state.go). A 1-server cell that restarted,
	// or a server that won the lead back, has the same id (#2311). Term 0
	// is never a new term: a cell from before, or an answer without it.
	newTerm := term != 0 && term != r.toTerm
	if !changed && (leader == "" || (leader == r.to && !newTerm)) && now.Before(r.next) {
		return
	}
	r.raw = raw
	server, found := r.leaderMember(leader)
	if !found {
		// No leader in view, or one the view does not list: try again at
		// the next poll. The last outcome stays for a report unchanged.
		r.to, r.next = "", time.Time{}
		if changed || r.state() != edgedns.GatewayReportTaken {
			r.set(edgedns.GatewayReportFailed, edgedns.GatewayCodeNoLeader, raw)
		}
		return
	}
	body, err := json.Marshal(rep)
	if err != nil {
		r.set(edgedns.GatewayReportBadFile, edgedns.GatewayCodeNotAReport, raw)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, edgeReportTimeout)
	err = r.send(sctx, server, body)
	cancel()
	if ctx.Err() != nil {
		return
	}
	state, code, wait := edgeReportOutcome(err)
	r.to, r.next = leader, now.Add(wait)
	if term != 0 {
		r.toTerm = term
	}
	prev := r.status.Load()
	r.set(state, code, raw)
	if state == edgedns.GatewayReportFailed && code == edgedns.GatewayCodeUnreachable {
		agentEdgeReportFailures.Add(1)
		r.failLog.Warn(r.logger, leader, "cluster agent: the edge state report did not reach the cell's leader", "server", leader, "error", err)
		return
	}
	if prev == nil || prev.State != state || prev.Code != code || prev.Report != edgedns.ReportDigest(raw) {
		lvl := slog.LevelInfo
		if state == edgedns.GatewayReportRefused {
			lvl = slog.LevelWarn
		}
		r.logf(lvl, "cluster agent: sent the edge state report to the cell's leader", "server", leader, "state", state, "code", code, "error", err)
	}
}

// edgeReportOutcome reads the cell's answer: the state and code /health
// shows, and how long until the same report goes again to the same leader.
func edgeReportOutcome(err error) (state, code string, wait time.Duration) {
	if err == nil {
		return edgedns.GatewayReportTaken, "", edgeReportEvery
	}
	if errors.Is(err, ErrNotLeader) {
		return edgedns.GatewayReportFailed, edgedns.ErrCodeNotLeader, edgeReportRetry
	}
	var se statusError
	if !errors.As(err, &se) {
		return edgedns.GatewayReportFailed, edgedns.GatewayCodeUnreachable, edgeReportRetry
	}
	var body edgeRefusal
	_ = json.Unmarshal([]byte(se.message), &body)
	// A code this gateway does not know, from the route's own answer, is
	// a newer cell's: the branches below read it by its status, as a
	// refusal unless it is 429 or 5xx (#2321).
	code = edgeShownCode(body)
	switch {
	case se.status == http.StatusNotFound:
		return edgedns.GatewayReportFailed, edgedns.GatewayCodeNoRoute, edgeReportIdle
	case code == edgedns.ErrCodeNoRecordedDomain:
		return edgedns.GatewayReportRefused, code, edgeReportIdle
	case code == "":
		// Not the route's own answer: the internal server's peer check,
		// or a hop between, with no JSON, or an "error" this gateway does
		// not know and no route mark. (Or a marked "error" not shaped as
		// a code.) Its words stay in the log, not on /health.
		return edgedns.GatewayReportFailed, fmt.Sprintf("http_%d", se.status), edgeReportRetry
	case code == edgedns.ErrCodeStaleReport:
		// The kubelet has not swapped this gateway's file yet: the new
		// one, when it comes, goes at once as a change. The same file
		// sooner than edgeReportEvery can only be refused again, or be
		// taken once the grace ends though it is behind (#2317 review).
		return edgedns.GatewayReportFailed, code, edgeReportEvery
	case se.status == http.StatusTooManyRequests || se.status >= 500:
		return edgedns.GatewayReportFailed, code, edgeReportRetry
	default:
		return edgedns.GatewayReportRefused, code, edgeReportEvery
	}
}

func (r *edgeReporter) leaderMember(leader string) (Member, bool) {
	if leader == "" {
		return Member{}, false
	}
	for _, s := range r.servers() {
		if s.NodeID == leader {
			return s, true
		}
	}
	return Member{}, false
}

func (r *edgeReporter) state() string {
	if st := r.status.Load(); st != nil {
		return st.State
	}
	return ""
}

func (r *edgeReporter) set(state, code string, raw []byte) {
	st := &models.EdgeReportStatus{State: state, Code: code}
	if len(raw) > 0 {
		st.Report = edgedns.ReportDigest(raw)
	}
	r.status.Store(st)
}

func (r *edgeReporter) logf(lvl slog.Level, msg string, args ...any) {
	if r.logger != nil {
		r.logger.Log(context.Background(), lvl, msg, args...)
	}
}

// EdgeReportReporter is the Agent side of /health's edge_report.
type EdgeReportReporter interface {
	// EdgeReport is the gateway's last outcome; ok is false on a node that
	// sends no report.
	EdgeReport() (st models.EdgeReportStatus, ok bool)
}

// EdgeReport implements EdgeReportReporter. It reads what the loop keeps,
// so /health may call it as often as a load balancer likes.
func (a *Agent) EdgeReport() (models.EdgeReportStatus, bool) {
	if a == nil || a.link == nil || a.link.edge == nil {
		return models.EdgeReportStatus{}, false
	}
	if st := a.link.edge.status.Load(); st != nil {
		return *st, true
	}
	return models.EdgeReportStatus{State: edgedns.GatewayReportWaiting}, true
}

// sendEdgeReport sends the report to the leader over the link. The client
// wants the server role in the peer's certificate, as every call to the
// cell does.
func (a *Agent) sendEdgeReport(ctx context.Context, server Member, body []byte) error {
	client := a.serverClients.getWith(a.internalClient, server.NodeID, ServerClientForPeer)
	return a.doHTTPRequest(ctx, client, strings.TrimRight(server.InternalURL, "/")+InternalEdgeStatePath, http.MethodPost, body, nil)
}
