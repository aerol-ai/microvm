package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/models"
)

const gwReport = `{"domain":"sandboxes.bank.example.com","addresses":["34.120.7.10"],"dns":{"status":"True"},"extra":"dropped"}`

// edgeAnswer is a statusError as doPeerHTTP returns it for a JSON refusal.
func edgeAnswer(status int, code string) error {
	b, _ := json.Marshal(edgedns.ErrorBody{Error: code, Reason: "why"})
	return statusError{status: status, message: string(b)}
}

// markedAnswer is an answer with route as the route's mark: the route
// writes InternalEdgeStatePath.
func markedAnswer(status int, code, route string) error {
	b, _ := json.Marshal(edgeRefusal{ErrorBody: edgedns.ErrorBody{Error: code, Reason: "why"}, Route: route})
	return statusError{status: status, message: string(b)}
}

// The gateway's loop: it sends when the file changes, when the view names
// a new leader, and when its wait is over; it sends to the leader only,
// the report alone; and /health shows each outcome for the file it read.
func TestEdgeReporterStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	var (
		leader = ""
		term   uint64
		answer error
		sent   []string
		logs   bytes.Buffer
	)
	r := &edgeReporter{
		path:   path,
		leader: func() (string, uint64) { return leader, term },
		servers: func() []Member {
			return []Member{{NodeID: "orch-1", InternalURL: linkInternalURL("orch-1")}, {NodeID: "orch-2", InternalURL: linkInternalURL("orch-2")}}
		},
		send: func(_ context.Context, s Member, body []byte) error {
			sent = append(sent, s.NodeID+" "+string(body))
			return answer
		},
		logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := strings.Replace(gwReport, "34.120.7.10", "34.120.7.11", 1)
	now := time.Unix(1_800_000_000, 0)
	for _, step := range []struct {
		name    string
		advance time.Duration
		edit    func()
		answer  error
		// to is the server sent to; "" sends nothing.
		to     string
		state  string
		code   string
		report string // the file the status is for; "" none
	}{
		{name: "no file yet", state: edgedns.GatewayReportWaiting},
		{name: "an empty file", edit: func() { write("  \n") }, state: edgedns.GatewayReportWaiting},
		{name: "a report, no leader in view", edit: func() { write(gwReport) }, state: edgedns.GatewayReportFailed, code: edgedns.GatewayCodeNoLeader, report: gwReport},
		{name: "a leader the view does not list", advance: time.Second, edit: func() { leader = "orch-9" }, state: edgedns.GatewayReportFailed, code: edgedns.GatewayCodeNoLeader, report: gwReport},
		{name: "the leader in view", advance: time.Second, edit: func() { leader = "orch-1" }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "unchanged, a poll later", advance: 5 * time.Second, state: edgedns.GatewayReportTaken, report: gwReport},
		// The same server leading in a new term holds no report (#2311).
		{name: "the same leader, a new term", advance: time.Second, edit: func() { term = 7 }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "the same term, a poll later", advance: 5 * time.Second, state: edgedns.GatewayReportTaken, report: gwReport},
		// An answer without the term (a server from before) is no new term,
		// and neither is the term seen before it.
		{name: "an answer without the term", advance: 5 * time.Second, edit: func() { term = 0 }, state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "the term again", advance: 5 * time.Second, edit: func() { term = 7 }, state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "the next term", advance: time.Second, edit: func() { term = 8 }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		// A cell restored from a backup can come back in a lower term: any
		// other term holds no report either.
		{name: "a lower term, after a restore", advance: time.Second, edit: func() { term = 3 }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		// The leader blinks out of view: the outcome stays, nothing goes.
		{name: "no leader for a moment", advance: time.Second, edit: func() { leader = "" }, state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "unchanged, edgeReportEvery later", advance: edgeReportEvery, edit: func() { leader = "orch-1" }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "a new file", advance: time.Second, edit: func() { write(other) }, to: "orch-1", state: edgedns.GatewayReportTaken, report: other},
		{name: "a new leader", advance: time.Second, edit: func() { leader = "orch-2" }, to: "orch-2", state: edgedns.GatewayReportTaken, report: other},
		{name: "a follower after all", advance: time.Second, edit: func() { write(gwReport) }, answer: ErrNotLeader, to: "orch-2", state: edgedns.GatewayReportFailed, code: edgedns.ErrCodeNotLeader, report: gwReport},
		{name: "before edgeReportRetry", advance: 10 * time.Second, state: edgedns.GatewayReportFailed, code: edgedns.ErrCodeNotLeader, report: gwReport},
		{name: "the view names the new leader", advance: time.Second, edit: func() { leader = "orch-1" }, to: "orch-1", state: edgedns.GatewayReportTaken, report: gwReport},
		{name: "refused", advance: time.Second, edit: func() { write(other) }, answer: edgeAnswer(http.StatusBadRequest, edgedns.ErrCodeInvalidReport), to: "orch-1",
			state: edgedns.GatewayReportRefused, code: edgedns.ErrCodeInvalidReport, report: other},
		{name: "refused: not again before edgeReportEvery", advance: edgeReportRetry, state: edgedns.GatewayReportRefused, code: edgedns.ErrCodeInvalidReport, report: other},
		{name: "refused: again after it", advance: edgeReportEvery, answer: edgeAnswer(http.StatusForbidden, edgedns.ErrCodeNoRolePins), to: "orch-1",
			state: edgedns.GatewayReportRefused, code: edgedns.ErrCodeNoRolePins, report: other},
		{name: "unreachable", advance: edgeReportEvery, answer: errors.New("dial: no route"), to: "orch-1", state: edgedns.GatewayReportFailed, code: edgedns.GatewayCodeUnreachable, report: other},
		{name: "retried after edgeReportRetry", advance: edgeReportRetry, answer: edgeAnswer(http.StatusTooManyRequests, edgedns.ErrCodeRateLimited), to: "orch-1",
			state: edgedns.GatewayReportFailed, code: edgedns.ErrCodeRateLimited, report: other},
		{name: "a cell from before the route", advance: edgeReportRetry, answer: statusError{status: http.StatusNotFound, message: "404 page not found"}, to: "orch-1",
			state: edgedns.GatewayReportFailed, code: edgedns.GatewayCodeNoRoute, report: other},
		{name: "no route: not again before edgeReportIdle", advance: edgeReportEvery, state: edgedns.GatewayReportFailed, code: edgedns.GatewayCodeNoRoute, report: other},
		{name: "no route: again after it", advance: edgeReportIdle, to: "orch-1", state: edgedns.GatewayReportTaken, report: other},
		// A file from before the operator's last change (#2311): the same
		// file waits edgeReportEvery, and the new one goes at once.
		{name: "stale", advance: time.Second, edit: func() { write(gwReport) }, answer: edgeAnswer(http.StatusConflict, edgedns.ErrCodeStaleReport), to: "orch-1",
			state: edgedns.GatewayReportFailed, code: edgedns.ErrCodeStaleReport, report: gwReport},
		{name: "stale: not again after edgeReportRetry", advance: edgeReportRetry, state: edgedns.GatewayReportFailed, code: edgedns.ErrCodeStaleReport, report: gwReport},
		{name: "stale: the new file at once", advance: time.Second, edit: func() { write(other) }, to: "orch-1", state: edgedns.GatewayReportTaken, report: other},
		{name: "a file that is not a report", advance: time.Second, edit: func() { write("{") }, state: edgedns.GatewayReportBadFile, code: edgedns.GatewayCodeNotAReport, report: "{"},
		{name: "a file over the cap", advance: time.Second, edit: func() { write(strings.Repeat(" ", edgedns.MaxReportFileBytes+1)) },
			state: edgedns.GatewayReportBadFile, code: edgedns.GatewayCodeTooLarge, report: strings.Repeat(" ", edgedns.MaxReportFileBytes+1)},
		// Fixed: the same report as before the bad file goes again.
		{name: "fixed", advance: time.Second, edit: func() { write(other) }, to: "orch-1", state: edgedns.GatewayReportTaken, report: other},
		{name: "the file removed", advance: time.Second, edit: func() { _ = os.Remove(path) }, state: edgedns.GatewayReportWaiting},
		{name: "back", advance: time.Second, edit: func() { write(other) }, to: "orch-1", state: edgedns.GatewayReportTaken, report: other},
	} {
		now = now.Add(step.advance)
		if step.edit != nil {
			step.edit()
		}
		answer, sent = step.answer, nil
		r.step(context.Background(), now)
		switch {
		case step.to == "" && len(sent) != 0:
			t.Fatalf("%s: sent %q, want nothing", step.name, sent)
		case step.to != "" && len(sent) != 1:
			t.Fatalf("%s: sent %q, want one call to %s", step.name, sent, step.to)
		case step.to != "" && !strings.HasPrefix(sent[0], step.to+" "):
			t.Fatalf("%s: sent to %q, want %s", step.name, sent[0], step.to)
		}
		if step.to != "" {
			// The report alone, as the cell reads it: unknown fields dropped.
			var got edgedns.Report
			body := strings.TrimPrefix(sent[0], step.to+" ")
			if err := json.Unmarshal([]byte(body), &got); err != nil || strings.Contains(body, "extra") || got.Domain != "sandboxes.bank.example.com" {
				t.Fatalf("%s: body %s", step.name, body)
			}
		}
		want := models.EdgeReportStatus{State: step.state, Code: step.code}
		if step.report != "" {
			want.Report = edgedns.ReportDigest([]byte(step.report))
		}
		if got := *r.status.Load(); got != want {
			t.Fatalf("%s: status %+v, want %+v", step.name, got, want)
		}
	}
	// Each bad file is logged once, and a refusal at Warn.
	if n := strings.Count(logs.String(), "is not a report"); n != 2 {
		t.Fatalf("bad files logged %d times, want 2: %s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "level=WARN msg=\"cluster agent: sent the edge state report") {
		t.Fatalf("a refusal is not logged at Warn: %s", logs.String())
	}
}

// A bad file read again unchanged is not logged again; a send cut short
// by the loop's end leaves the outcome as it was.
func TestEdgeReporterQuietPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	r := &edgeReporter{path: path, leader: func() (string, uint64) { return "orch-1", 0 },
		servers: func() []Member { return []Member{{NodeID: "orch-1"}} },
		send: func(context.Context, Member, []byte) error {
			cancel()
			return context.Canceled
		},
		logger: slog.New(slog.NewTextHandler(&logs, nil))}
	now := time.Unix(1_800_000_000, 0)
	r.step(context.Background(), now)
	r.step(context.Background(), now.Add(time.Second))
	if n := strings.Count(logs.String(), "is not a report"); n != 1 {
		t.Fatalf("one bad file logged %d times", n)
	}
	if err := os.WriteFile(path, []byte(gwReport), 0o600); err != nil {
		t.Fatal(err)
	}
	r.step(ctx, now.Add(2*time.Second))
	if st := r.status.Load(); st.State != edgedns.GatewayReportBadFile {
		t.Fatalf("a cut-short send set %+v", st)
	}
	// A directory where the file should be cannot be read: a bad file.
	dir := filepath.Join(t.TempDir(), "report.json")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r = &edgeReporter{path: dir}
	r.step(context.Background(), now)
	if st := r.status.Load(); st.State != edgedns.GatewayReportBadFile || st.Code != edgedns.GatewayCodeNotAReport || st.Report != "" {
		t.Fatalf("an unreadable file: %+v", st)
	}
}

// What the cell's answers read as on /health, and how long until the same
// report goes again.
func TestEdgeReportOutcome(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		state, code string
		wait        time.Duration
	}{
		{"taken", nil, edgedns.GatewayReportTaken, "", edgeReportEvery},
		{"a follower", ErrNotLeader, edgedns.GatewayReportFailed, edgedns.ErrCodeNotLeader, edgeReportRetry},
		{"no answer", errors.New("timeout"), edgedns.GatewayReportFailed, edgedns.GatewayCodeUnreachable, edgeReportRetry},
		{"no route", statusError{status: http.StatusNotFound}, edgedns.GatewayReportFailed, edgedns.GatewayCodeNoRoute, edgeReportIdle},
		{"no recorded domain", edgeAnswer(http.StatusConflict, edgedns.ErrCodeNoRecordedDomain), edgedns.GatewayReportRefused, edgedns.ErrCodeNoRecordedDomain, edgeReportIdle},
		{"not a gateway", edgeAnswer(http.StatusForbidden, edgedns.ErrCodeNotGateway), edgedns.GatewayReportRefused, edgedns.ErrCodeNotGateway, edgeReportEvery},
		{"invalid", edgeAnswer(http.StatusBadRequest, edgedns.ErrCodeInvalidReport), edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, edgeReportEvery},
		{"rate limited", edgeAnswer(http.StatusTooManyRequests, edgedns.ErrCodeRateLimited), edgedns.GatewayReportFailed, edgedns.ErrCodeRateLimited, edgeReportRetry},
		{"the cell's own failure", edgeAnswer(http.StatusInternalServerError, "internal"), edgedns.GatewayReportFailed, "internal", edgeReportRetry},
		// The leader holds a newer report: this gateway's file is behind.
		{"stale", edgeAnswer(http.StatusConflict, edgedns.ErrCodeStaleReport), edgedns.GatewayReportFailed, edgedns.ErrCodeStaleReport, edgeReportEvery},
		// A hop's JSON "error" in words, not one of the route's codes: only
		// the status shows (#2311).
		{"a hop's words, 4xx", edgeAnswer(http.StatusForbidden, "the gateway is not allowed here"), edgedns.GatewayReportFailed, "http_403", edgeReportRetry},
		{"a hop's words, 5xx", edgeAnswer(http.StatusBadGateway, "upstream connect error"), edgedns.GatewayReportFailed, "http_502", edgeReportRetry},
		// The peer check's words, not the route's: only the status shows.
		{"the peer check", statusError{status: http.StatusForbidden, message: "cluster peer not in membership"}, edgedns.GatewayReportFailed, "http_403", edgeReportRetry},
		{"wrapped", fmt.Errorf("hop: %w", edgeAnswer(http.StatusBadRequest, edgedns.ErrCodeInvalidReport)), edgedns.GatewayReportRefused, edgedns.ErrCodeInvalidReport, edgeReportEvery},
		// A code this gateway does not know, from the route's own answer:
		// a newer cell's. It shows, and its status says how soon it goes
		// again (#2321).
		{"a newer cell's refusal", markedAnswer(http.StatusConflict, "a_newer_refusal", InternalEdgeStatePath), edgedns.GatewayReportRefused, "a_newer_refusal", edgeReportEvery},
		{"a newer cell's 4xx", markedAnswer(http.StatusForbidden, "not_this_cell", InternalEdgeStatePath), edgedns.GatewayReportRefused, "not_this_cell", edgeReportEvery},
		{"a newer cell's 429", markedAnswer(http.StatusTooManyRequests, "busy", InternalEdgeStatePath), edgedns.GatewayReportFailed, "busy", edgeReportRetry},
		{"a newer cell's 503", markedAnswer(http.StatusServiceUnavailable, "draining", InternalEdgeStatePath), edgedns.GatewayReportFailed, "draining", edgeReportRetry},
		{"marked, the longest", markedAnswer(http.StatusConflict, strings.Repeat("a_z", edgeCodeMax/3)+"az", InternalEdgeStatePath), edgedns.GatewayReportRefused, strings.Repeat("a_z", edgeCodeMax/3) + "az", edgeReportEvery},
		{"marked, one letter", markedAnswer(http.StatusConflict, "z", InternalEdgeStatePath), edgedns.GatewayReportRefused, "z", edgeReportEvery},
		{"a known code, marked", markedAnswer(http.StatusConflict, edgedns.ErrCodeNoRecordedDomain, InternalEdgeStatePath), edgedns.GatewayReportRefused, edgedns.ErrCodeNoRecordedDomain, edgeReportIdle},
		// The mark shows a code, never words.
		{"marked, too long", markedAnswer(http.StatusConflict, strings.Repeat("a", edgeCodeMax+1), InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, words", markedAnswer(http.StatusConflict, "the gateway is not allowed", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, upper case", markedAnswer(http.StatusConflict, "Not_Allowed", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, a dash", markedAnswer(http.StatusConflict, "not-allowed", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, a digit", markedAnswer(http.StatusConflict, "code1", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, the byte before a", markedAnswer(http.StatusConflict, "a`b", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, the byte after z", markedAnswer(http.StatusConflict, "a{b", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"marked, no code", markedAnswer(http.StatusConflict, "", InternalEdgeStatePath), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		// Another route's mark, or none, is not the route's answer.
		{"another route's mark", markedAnswer(http.StatusConflict, "a_newer_refusal", "/internal/other"), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
		{"no mark", edgeAnswer(http.StatusConflict, "a_newer_refusal"), edgedns.GatewayReportFailed, "http_409", edgeReportRetry},
	} {
		state, code, wait := edgeReportOutcome(tc.err)
		if state != tc.state || code != tc.code || wait != tc.wait {
			t.Fatalf("%s: %s %s %v, want %s %s %v", tc.name, state, code, wait, tc.state, tc.code, tc.wait)
		}
	}
}

// The waits the runbook and the operator's docs promise. Written out, so
// a change to one fails here.
func TestEdgeReportTiming(t *testing.T) {
	if edgeReportPoll != 5*time.Second || edgeReportEvery != 5*time.Minute || edgeReportRetry != 30*time.Second || edgeReportIdle != time.Hour {
		t.Fatalf("timing %v %v %v %v", edgeReportPoll, edgeReportEvery, edgeReportRetry, edgeReportIdle)
	}
}

// /health's edge_report: none on a node that sends no report; waiting
// before the loop's first read; then the loop's status.
func TestAgentEdgeReport(t *testing.T) {
	var none *Agent
	if _, ok := none.EdgeReport(); ok {
		t.Fatal("a nil agent reports")
	}
	a := &Agent{}
	if _, ok := a.EdgeReport(); ok {
		t.Fatal("an agent with no link reports")
	}
	a.link = &agentLink{}
	if _, ok := a.EdgeReport(); ok {
		t.Fatal("a link with no report file reports")
	}
	a.link.edge = &edgeReporter{}
	if st, ok := a.EdgeReport(); !ok || st != (models.EdgeReportStatus{State: edgedns.GatewayReportWaiting}) {
		t.Fatalf("before the first read: %+v %v", st, ok)
	}
	a.link.edge.set(edgedns.GatewayReportRefused, edgedns.ErrCodeNotGateway, []byte("x"))
	if st, ok := a.EdgeReport(); !ok || st.State != edgedns.GatewayReportRefused || st.Report != edgedns.ReportDigest([]byte("x")) {
		t.Fatalf("after a refusal: %+v %v", st, ok)
	}
	var _ EdgeReportReporter = a
}

// The loop reads at once and then every poll, and ends with its context.
func TestEdgeReporterRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(gwReport), 0o600); err != nil {
		t.Fatal(err)
	}
	sends := make(chan struct{}, 16)
	r := &edgeReporter{path: path, leader: func() (string, uint64) { return "orch-1", 0 },
		servers: func() []Member { return []Member{{NodeID: "orch-1"}} },
		send: func(context.Context, Member, []byte) error {
			sends <- struct{}{}
			return ErrNotLeader
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.run(ctx, 0)
	}()
	select {
	case <-sends:
	case <-time.After(5 * time.Second):
		t.Fatal("no send at the first read")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end")
	}
}
