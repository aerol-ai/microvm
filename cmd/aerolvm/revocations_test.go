package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// fakeRevokes is a cluster's revoke routes and its denied-node list. It
// records each call; answers names a path's status (204 when unset).
type fakeRevokes struct {
	mu      sync.Mutex
	calls   []string
	answers map[string]int
	denied  any
}

func (f *fakeRevokes) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
		writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == deniedNodesPath {
		writeFakeJSON(w, http.StatusOK, f.denied)
		return
	}
	if r.Method != http.MethodDelete {
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	call := r.URL.Path
	if r.URL.RawQuery != "" {
		call += "?" + r.URL.RawQuery
	}
	f.calls = append(f.calls, call)
	switch status := f.answers[r.URL.Path]; status {
	case 0:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeFakeJSON(w, status, map[string]string{"error": http.StatusText(status)})
	}
}

func (f *fakeRevokes) made() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func newFakeRevokes(t *testing.T, h *harness) *fakeRevokes {
	t.Helper()
	f := &fakeRevokes{answers: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h.env["SB_API_URL"] = srv.URL
	return f
}

// apiRecord is one api record, as a node writes it for a call.
func apiRecord(at time.Time, method, route, target string, status int, caller string) auditlog.Event {
	return auditlog.Event{
		Time: at, Kind: auditlog.KindAPI, Result: auditlog.APIResultForStatus(status), Ref: method + " " + route,
		Caller:  &auditlog.Caller{Kind: "user", ID: "oidc:" + caller, Name: caller},
		Request: &auditlog.Request{Method: method, Route: route, Status: status, Target: target},
	}
}

// writeNodeExport writes one node's chain as one batch of the export,
// laid out as the S3 exporter writes it. Every record is on one day. A
// record names node unless it already names another.
func writeNodeExport(t *testing.T, root, node string, evs []auditlog.Event) {
	t.Helper()
	prev := auditlog.GenesisPrevHash
	for i := range evs {
		if evs[i].NodeID == "" {
			evs[i].NodeID = node
		}
		evs[i].Actor = node
		evs[i].EventID = node + "-" + evs[i].Time.Format("150405")
		auditlog.LinkEvent(prev, &evs[i])
		prev = evs[i].EventHash
	}
	dir := filepath.Join(root, filepath.FromSlash(auditexport.DayPrefix("", node, evs[0].Time)))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, node+"_0.jsonl"), batchBody(evs), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	revokeDay    = "2026-11-20"
	revokeSince  = "2026-11-20T02:00:00Z"
	revokedTokA  = "tok_7Hq2abcdEFGH"
	revokedTokB  = "tok_Zz9yXw8vUt7s"
	revokedNode  = "wkr-gone"
	revokedJoin  = "jt-0042"
	revokedSrv   = "srv-2"
	revokeCaller = "ana@acme.com"
)

// revocationExport is two nodes' records around a restore whose backup
// was taken at revokeSince: the revokes after it, a revoke before it, a
// revoke made again, and the calls that are not revokes.
func revocationExport(t *testing.T) (root, fullTokenID string) {
	t.Helper()
	at := func(hhmm string) time.Time {
		tm, err := time.Parse(time.RFC3339, revokeDay+"T"+hhmm+":00Z")
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	full, err := identitywire.NewAPIToken(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root = t.TempDir()
	writeNodeExport(t, root, "node-a", []auditlog.Event{
		// Before the backup: the backup already holds it.
		apiRecord(at("01:00"), http.MethodDelete, "/v1/tokens/{id}", "tok_Old0000000a1", 204, revokeCaller),
		apiRecord(at("03:00"), http.MethodDelete, "/v1/tokens/{id}", revokedTokA, 204, revokeCaller),
		apiRecord(at("03:05"), http.MethodDelete, "/v1/cluster/nodes/{id}", revokedNode, 200, revokeCaller),
		// Not revokes: a read, a create, a refused delete, a failed one,
		// a sandbox delete, a Raft member removal.
		apiRecord(at("03:06"), http.MethodGet, "/v1/tokens/{id}", revokedTokB, 200, revokeCaller),
		apiRecord(at("03:07"), http.MethodPost, "/v1/tokens", "", 201, revokeCaller),
		apiRecord(at("03:08"), http.MethodDelete, "/v1/tokens/{id}", revokedTokB, 403, "eve@acme.com"),
		apiRecord(at("03:09"), http.MethodDelete, "/v1/cluster/join-tokens/{id}", "jt-0099", 500, revokeCaller),
		apiRecord(at("03:10"), http.MethodDelete, "/v1/sandboxes/{id}", "", 204, revokeCaller),
		apiRecord(at("03:11"), http.MethodDelete, "/v1/cluster/members/{id}", "srv-9", 204, revokeCaller),
		// A revoke made again (by hand, or an earlier run): one line.
		apiRecord(at("05:00"), http.MethodDelete, "/v1/tokens/{id}", revokedTokA, 204, "bob@acme.com"),
	})
	writeNodeExport(t, root, "node-b", []auditlog.Event{
		apiRecord(at("02:30"), http.MethodDelete, "/v1/cluster/join-tokens/{id}", revokedJoin, 204, revokeCaller),
		// A revoke that named the whole token: only its id is used.
		apiRecord(at("04:00"), http.MethodDelete, "/v1/tokens/{id}", full.Plaintext(), 204, revokeCaller),
		apiRecord(at("04:30"), http.MethodDelete, "/v1/cluster/nodes/{id}", revokedSrv, 200, revokeCaller),
		// A target that is no token at all is left out.
		apiRecord(at("04:40"), http.MethodDelete, "/v1/tokens/{id}", "not-a-token", 204, revokeCaller),
	})

	return root, full.ID
}

// TestReapplyRevocations: the command finds every revoke after --since in
// both nodes' records, once each, in time order, and makes each again
// with the call the runbook names (a node with force). A token or join
// token that is gone already counts as done. A node the restored cluster
// does not know is not: nothing denied it. One the cell refuses fails the
// run, and the others still go.
func TestReapplyRevocations(t *testing.T) {
	root, fullID := revocationExport(t)

	h := newHarness(t)
	f := newFakeRevokes(t, h)
	f.answers["/v1/cluster/join-tokens/"+revokedJoin] = http.StatusNotFound
	f.answers["/v1/cluster/nodes/"+revokedSrv] = http.StatusForbidden
	f.answers["/v1/cluster/nodes/"+revokedNode] = http.StatusNotFound

	h.app.stdin = strings.NewReader("y\n")
	code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--no-witness")
	if code != exitError || !strings.Contains(h.stderr.String(), "No witness was checked") {
		t.Fatal(h.transcript(code))
	}
	want := []string{
		"/v1/cluster/join-tokens/" + revokedJoin,
		"/v1/tokens/" + revokedTokA,
		"/v1/cluster/nodes/" + revokedNode + "?force=true",
		"/v1/tokens/" + fullID,
		"/v1/cluster/nodes/" + revokedSrv + "?force=true",
	}
	if got := f.made(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("calls\n got %v\nwant %v", got, want)
	}
	out := h.stdout.String()
	for _, line := range []string{
		"Revoked since " + revokeSince + ", by the export:",
		"2026-11-20T03:00:00Z  token  " + revokedTokA + "  " + revokeCaller,
		"PASS  node node-a",
		"PASS  node node-b",
		"jointoken  " + revokedJoin + "  already_gone",
		"node  " + revokedSrv + "  failed",
		"node  " + revokedNode + "  not_denied  " + notDeniedDetail,
		"Some revokes failed",
	} {
		if !strings.Contains(collapseSpaces(out), collapseSpaces(line)) {
			t.Fatalf("output is missing\n  %s\nin:\n%s", line, out)
		}
	}
	for _, leak := range []string{"tok_Old0000000a1", "jt-0099", "srv-9", "not-a-token", "avm_"} {
		if strings.Contains(out, leak) {
			t.Fatalf("output names %q:\n%s", leak, out)
		}
	}

	// Again, as JSON, with every revoke going through: exit 0, and each
	// line says what happened.
	delete(f.answers, "/v1/cluster/nodes/"+revokedSrv)
	delete(f.answers, "/v1/cluster/nodes/"+revokedNode)
	h.app.stdin = strings.NewReader("y\n")
	if code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--no-witness", "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var rep reapplyReport
	h.jsonOut(&rep)
	if rep.Result != auditlog.ResultPass || rep.DryRun || len(rep.Revocations) != 5 || !rep.Since.Equal(mustTime(t, revokeSince)) {
		t.Fatalf("json report %+v", rep)
	}
	for _, rev := range rep.Revocations {
		wantOutcome := revocationRevoked
		if rev.ID == revokedJoin {
			wantOutcome = revocationAlreadyGone
		}
		if rev.Outcome != wantOutcome || rev.Error != "" || rev.Caller != revokeCaller {
			t.Fatalf("revocation %+v", rev)
		}
	}
}

// TestReapplyRevocationsAsksFirst: nothing changes until someone says yes.
// --dry-run only lists; without a witness the command asks at a terminal
// and nowhere else; at a terminal, anything but y or yes changes nothing.
func TestReapplyRevocationsAsksFirst(t *testing.T) {
	root, _ := revocationExport(t)
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	base := []string{"reapply-revocations", "--since", revokeSince, "--export-dir", root}

	if code := h.run(append(base, "--dry-run")...); code != exitOK || !strings.Contains(h.stdout.String(), "--dry-run: nothing was changed.") {
		t.Fatal(h.transcript(code))
	}
	if code := h.run(append(base, "--dry-run", "--json")...); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var rep reapplyReport
	h.jsonOut(&rep)
	if !rep.DryRun || rep.Witnessed || len(rep.Revocations) != 5 || rep.Revocations[0].Outcome != "" {
		t.Fatalf("dry run %+v", rep)
	}

	noWitness := append(base, "--no-witness")
	h.app.stdin = strings.NewReader("n\n")
	if code := h.run(noWitness...); code != exitError || !strings.Contains(h.stderr.String(), "Revoke these 5 again (nodes with --force)? [y/N]") ||
		!strings.Contains(h.stderr.String(), "nothing changed") {
		t.Fatal(h.transcript(code))
	}
	h.app.stdinIsTTY = false
	if code := h.run(noWitness...); code != exitUsage || !strings.Contains(h.stderr.String(), "--no-witness needs a terminal") {
		t.Fatal(h.transcript(code))
	}
	if got := f.made(); len(got) != 0 {
		t.Fatalf("calls before a yes: %v", got)
	}

	h.app.stdinIsTTY = true
	h.app.stdin = strings.NewReader("yes\n")
	if code := h.run(noWitness...); code != exitOK || len(f.made()) != 5 {
		t.Fatalf("%s\ncalls %v", h.transcript(code), f.made())
	}
}

// TestReapplyRevocationsExportChecks: a node whose records fail the check
// may have had records changed or added, not only lost, so none of its
// revokes is made: each is listed as skipped, the question says why, and
// the last line says the export failed. The other node's revokes go
// through. --include-failed-nodes makes the skipped ones too, never a
// record that did not link. An export with nothing to re-apply says so.
func TestReapplyRevocationsExportChecks(t *testing.T) {
	root, fullID := revocationExport(t)
	batch := filepath.Join(root, "node=node-a", "2026", "11", "20", "node-a_0.jsonl")
	raw, err := os.ReadFile(batch)
	if err != nil {
		t.Fatal(err)
	}
	forged := bytes.Replace(raw, []byte(`"target":"`+revokedNode+`"`), []byte(`"target":"wkr-live"`), 1)
	if bytes.Equal(forged, raw) {
		t.Fatal("nothing to forge")
	}
	if err := os.WriteFile(batch, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	h.app.stdin = strings.NewReader("y\n")
	args := []string{"reapply-revocations", "--since", revokeSince, "--export-dir", root, "--no-witness"}
	if code := h.run(args...); code != exitError {
		t.Fatal(h.transcript(code))
	}
	out := h.stdout.String()
	if !strings.Contains(out, "FAIL  node node-a") || !strings.Contains(h.stderr.String(), "records may have been changed or added, not only lost") ||
		!strings.Contains(h.stderr.String(), "Revoke these 3 again") {
		t.Fatal(h.transcript(exitError))
	}
	want := []string{"/v1/cluster/join-tokens/" + revokedJoin, "/v1/tokens/" + fullID, "/v1/cluster/nodes/" + revokedSrv + "?force=true"}
	if got := f.made(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("calls\n got %v\nwant only node-b's %v", got, want)
	}
	if !strings.Contains(collapseSpaces(out), collapseSpaces("token  "+revokedTokA+"  skipped  "+skippedDetail)) ||
		!strings.Contains(out, "Skipped (export check failed)") || strings.Contains(out, "wkr-live") {
		t.Fatalf("skipped lines:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "The export FAILED its check:") || !strings.Contains(last, "revoke(s) were skipped") {
		t.Fatalf("last line %q; want the export's FAIL", last)
	}

	// --include-failed-nodes: node-a's revokes that linked are made too.
	h = newHarness(t)
	f = newFakeRevokes(t, h)
	h.app.stdin = strings.NewReader("y\n")
	if code := h.run(append(args, "--include-failed-nodes", "--json")...); code != exitError {
		t.Fatal(h.transcript(code))
	}
	var rep reapplyReport
	h.jsonOut(&rep)
	if !strings.Contains(strings.Join(f.made(), " "), "/v1/tokens/"+revokedTokA) || strings.Contains(strings.Join(f.made(), " "), "wkr-live") ||
		!strings.Contains(h.stderr.String(), "--include-failed-nodes: the revokes from the nodes that failed are in this list") {
		t.Fatalf("%s\ncalls %v", h.transcript(exitError), f.made())
	}
	for _, rev := range rep.Revocations {
		if rev.Outcome == revocationSkipped {
			t.Fatalf("skipped with --include-failed-nodes: %+v", rev)
		}
	}

	// Nothing after --since: nothing to do, and no question.
	root2, _ := revocationExport(t)
	h2 := newHarness(t)
	f2 := newFakeRevokes(t, h2)
	if code := h2.run("reapply-revocations", "--since", "2026-11-21T00:00:00Z", "--export-dir", root2, "--no-witness"); code != exitOK ||
		!strings.Contains(h2.stdout.String(), "nothing to re-apply") || len(f2.made()) != 0 {
		t.Fatal(h2.transcript(code))
	}
}

// TestReapplyRevocationsSkipsFailedNodes is the review's probe B: a node
// whose chain breaks after a record that still links. That record is
// skipped, not made, with or without --yes; nothing is left to ask, and
// the run ends on the export's FAIL.
func TestReapplyRevocationsSkipsFailedNodes(t *testing.T) {
	root := t.TempDir()
	at := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	writeNodeExport(t, root, "node-a", []auditlog.Event{
		apiRecord(at, http.MethodDelete, "/v1/cluster/nodes/{id}", "wkr-live", 200, revokeCaller),
		apiRecord(at.Add(time.Minute), http.MethodDelete, "/v1/tokens/{id}", "tok_AdminAdmin01", 204, revokeCaller),
	})
	batch := filepath.Join(root, "node=node-a", "2026", "11", "20", "node-a_0.jsonl")
	raw, err := os.ReadFile(batch)
	if err != nil {
		t.Fatal(err)
	}
	forged := bytes.Replace(raw, []byte(`"target":"tok_AdminAdmin01"`), []byte(`"target":"tok_OtherOther01"`), 1)
	if bytes.Equal(forged, raw) {
		t.Fatal("nothing to break")
	}
	if err := os.WriteFile(batch, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--no-witness")
	out := h.stdout.String()
	if code != exitError || len(f.made()) != 0 || strings.Contains(h.stderr.String(), "[y/N]") ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("node  wkr-live  "+revokeCaller+"  node-a")) {
		t.Fatalf("%s\ncalls %v", h.transcript(code), f.made())
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if last := lines[len(lines)-1]; last != "The export FAILED its check: 1 revoke(s) were skipped. Find out why (aerolvm audit verify) before you act on them." {
		t.Fatalf("last line %q", last)
	}
}

// TestReapplyRevocationsNeedsAWitness is the review's probe A: an export
// of a node that never was, whose two records link only to each other,
// passes a check with no witness. So a run that revokes needs --witness,
// and then only the nodes the witness knows are read: the forged node's
// revokes of the admin's token and of a live worker are never made.
// --no-witness asks a person, and never goes with --yes.
func TestReapplyRevocationsNeedsAWitness(t *testing.T) {
	start := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
	fake := auditFake(t)
	newAuditNodeWith("node-a", start, 30, []auditlog.Event{
		apiRecord(time.Time{}, http.MethodDelete, "/v1/tokens/{id}", revokedTokA, 204, revokeCaller),
		apiRecord(time.Time{}, http.MethodDelete, "/v1/cluster/nodes/{id}", revokedNode, 200, revokeCaller),
	}).publish(fake, 0)
	evil := []auditlog.Event{
		apiRecord(start.Add(time.Hour), http.MethodDelete, "/v1/tokens/{id}", "tok_AdminAdmin01", 204, revokeCaller),
		apiRecord(start.Add(time.Hour+time.Minute), http.MethodDelete, "/v1/cluster/nodes/{id}", "wkr-live", 200, revokeCaller),
	}
	prev := auditlog.GenesisPrevHash
	for i := range evil {
		evil[i].NodeID, evil[i].EventID = "node-evil", fmt.Sprintf("node-evil-%d", i)
		auditlog.LinkEvent(prev, &evil[i])
		prev = evil[i].EventHash
	}
	last := evil[1].Time.Add(time.Second)
	fake.Put("audit", auditexport.ObjectKey("audit", "node-evil", "node-evil:0:0", last), batchBody(evil))
	s3 := []string{"reapply-revocations", "--export", "s3://audit/audit", "--endpoint", fake.URL, "--region", "us-east-1", "--path-style", "--since", start.Format(time.RFC3339)}
	witness := append(append([]string(nil), s3...), "--witness", "s3://witness/witness/")

	h := newHarness(t)
	f := newFakeRevokes(t, h)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{append(append([]string(nil), s3...), "--yes"), "a run that revokes needs --witness"},
		{append(append([]string(nil), s3...), "--no-witness", "--yes"), "--no-witness does not go with --yes"},
		{append(append([]string(nil), witness...), "--no-witness"), "--witness and --no-witness do not go together"},
	} {
		if code := h.run(tc.args...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v: %s", tc.args, h.transcript(code))
		}
	}
	if got := f.made(); len(got) != 0 {
		t.Fatalf("calls on a refused run: %v", got)
	}

	// With the witness: node-a's revokes, and nothing of node-evil's.
	h.app.stdinIsTTY = false
	if code := h.run(witness...); code != exitUsage || !strings.Contains(h.stderr.String(), "Run again with --yes") {
		t.Fatal(h.transcript(code))
	}
	if code := h.run(append(witness, "--yes")...); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	want := []string{"/v1/tokens/" + revokedTokA, "/v1/cluster/nodes/" + revokedNode + "?force=true"}
	if got := f.made(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("calls\n got %v\nwant %v\n%s", got, want, h.stdout.String())
	}
	if out := h.stdout.String(); strings.Contains(out, "node-evil") || strings.Contains(out, "tok_AdminAdmin01") || strings.Contains(h.stderr.String(), "No witness was checked") {
		t.Fatalf("the forged node was read:\n%s", h.transcript(exitOK))
	}

	// --no-witness reads the forged node too, so it says so and asks.
	h.app.stdinIsTTY = true
	h.app.stdin = strings.NewReader("n\n")
	if code := h.run(append(append([]string(nil), s3...), "--no-witness")...); code != exitError ||
		!strings.Contains(h.stdout.String(), "tok_AdminAdmin01") || !strings.Contains(h.stderr.String(), "No witness was checked (--no-witness)") {
		t.Fatal(h.transcript(code))
	}
	if got := f.made(); len(got) != len(want) {
		t.Fatalf("calls after a no: %v", got)
	}
}

// TestPickRevocations: the first revoke of each kind and id is used, from
// a record that may be used when one holds it; one only skipped records
// hold is listed once, with why.
func TestPickRevocations(t *testing.T) {
	at := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	rev := func(m int, id, node, skip string) revocation {
		return revocation{Kind: "token", ID: id, Time: at.Add(time.Duration(m) * time.Minute), NodeID: node, skip: skip}
	}
	found := []revocation{rev(5, "tok_b", "bad", skippedDetail), rev(1, "tok_a", "bad", skippedDetail), rev(3, "tok_a", "good", ""),
		rev(4, "tok_a", "good", ""), rev(6, "tok_b", "bad", skippedDetail), rev(7, "tok_c", "dead", tailDetail), rev(8, "tok_c", "dead", tailDetail)}
	got := pickRevocations(found)
	if len(got) != 3 || got[0].ID != "tok_a" || got[0].NodeID != "good" || !got[0].Time.Equal(at.Add(3*time.Minute)) || got[0].Outcome != "" ||
		got[1].ID != "tok_b" || got[1].Outcome != revocationSkipped || got[1].Error != skippedDetail || !got[1].Time.Equal(at.Add(5*time.Minute)) ||
		got[2].ID != "tok_c" || got[2].Outcome != revocationSkipped || got[2].Error != tailDetail || !got[2].Time.Equal(at.Add(7*time.Minute)) {
		t.Fatalf("picked %+v", got)
	}
}

// TestMarkSkips: why each revoke may not be made. A FAIL node's revokes
// are skipped unless --include-failed-nodes. With a witness, a record no
// head vouches for is skipped too, and --include-unwitnessed-tail lets it
// through; with no witness nothing is skipped for that. A record the
// report does not name a node for counts as no node's: skipped.
func TestMarkSkips(t *testing.T) {
	nodes := []auditlog.NodeReport{{NodeID: "bad", Result: auditlog.ResultFail}, {NodeID: "good", Result: auditlog.ResultPass}}
	for _, tc := range []struct {
		name      string
		node      string
		witnessed bool
		fl        reapplyFlags
		want      string
	}{
		{"failed node", "bad", false, reapplyFlags{}, skippedDetail},
		{"failed node, included", "bad", false, reapplyFlags{includeFailed: true}, ""},
		{"good node, no witness", "good", false, reapplyFlags{}, ""},
		// The reports here hold no witnessed head, so every record is after
		// the newest one.
		{"good node, no head vouches", "good", true, reapplyFlags{}, tailDetail},
		{"good node, tail included", "good", true, reapplyFlags{includeTail: true}, ""},
		{"failed node included, no head vouches", "bad", true, reapplyFlags{includeFailed: true}, tailDetail},
		{"failed node, no head vouches", "bad", true, reapplyFlags{includeTail: true}, skippedDetail},
		{"a node with no report", "gone", true, reapplyFlags{}, tailDetail},
	} {
		found := []revocation{{Kind: "token", ID: "tok_a", NodeID: tc.node, place: 3}}
		markSkips(found, nodes, tc.witnessed, tc.fl)
		if found[0].skip != tc.want {
			t.Errorf("%s: skip %q, want %q", tc.name, found[0].skip, tc.want)
		}
	}
}

func TestReapplyRevocationsUsage(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--export-dir", root}, exitUsage, "give the time the backup was taken"},
		{[]string{"--since", "1d"}, exitUsage, "exactly one of --export or --export-dir"},
		{[]string{"--since", "1d", "--export-dir", root, "extra"}, exitUsage, "unexpected argument"},
		{[]string{"--nope"}, exitUsage, "nope"},
		{[]string{"--since", "1d", "--export-dir", root}, exitUsage, "a run that revokes needs --witness"},
		{[]string{"--since", "1d", "--export-dir", root, "--dry-run"}, exitError, "no nodes found"},
	} {
		h := newHarness(t)
		if code := h.run(append([]string{"reapply-revocations"}, tc.args...)...); code != tc.code ||
			!strings.Contains(h.stdout.String()+h.stderr.String(), tc.want) {
			t.Fatalf("%v: %s", tc.args, h.transcript(code))
		}
	}
}

// TestRevocationOf pins which records are revokes.
func TestRevocationOf(t *testing.T) {
	at := mustTime(t, revokeSince)
	ok := apiRecord(at, http.MethodDelete, "/v1/cluster/nodes/{id}", "wkr-1", 200, revokeCaller)
	ok.NodeID = "node-a"
	rev, found := revocationOf(ok)
	if !found || rev.Kind != "node" || rev.ID != "wkr-1" || rev.Caller != revokeCaller || rev.NodeID != "node-a" || rev.path != "/v1/cluster/nodes/wkr-1?force=true" {
		t.Fatalf("node delete = %+v %v", rev, found)
	}
	noName := ok
	noName.Caller = &auditlog.Caller{ID: "tok_7Hq2abcdEFGH"}
	if rev, _ := revocationOf(noName); rev.Caller != "tok_7Hq2abcdEFGH" {
		t.Fatalf("a caller with no name = %q", rev.Caller)
	}
	noCaller := ok
	noCaller.Caller = nil
	if rev, found := revocationOf(noCaller); !found || rev.Caller != "" {
		t.Fatalf("no caller = %+v", rev)
	}
	for name, ev := range map[string]auditlog.Event{
		"not an api record": {Time: at, Kind: "secret_open", Result: auditlog.APIResultOK, Request: ok.Request},
		"no request":        {Time: at, Kind: auditlog.KindAPI, Result: auditlog.APIResultOK},
		"no target":         apiRecord(at, http.MethodDelete, "/v1/cluster/nodes/{id}", " ", 200, revokeCaller),
		"failed":            apiRecord(at, http.MethodDelete, "/v1/cluster/nodes/{id}", "wkr-1", 409, revokeCaller),
		"another route":     apiRecord(at, http.MethodDelete, "/v1/snapshots/{id}", "snap-1", 204, revokeCaller),
	} {
		if rev, found := revocationOf(ev); found {
			t.Fatalf("%s is a revoke: %+v", name, rev)
		}
	}
}

// TestGetDeniedNodes: get deniednodes lists the cluster's deleted nodes in
// every format, and a named node that is not denied is an error.
func TestGetDeniedNodes(t *testing.T) {
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	f.denied = map[string]any{"version": 7, "nodes": []map[string]any{
		{"node_id": "wkr-2", "role": "worker", "denied_at": "2026-11-20T03:05:00Z", "expires_at": "2027-02-18T03:05:00Z"},
		{"node_id": "wkr-1", "denied_at": "2026-11-19T10:00:00Z"},
	}}
	if code := h.run("get", "deniednodes"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	out := collapseSpaces(h.stdout.String())
	for _, want := range []string{
		"NODE ROLE DENIED EXPIRES",
		"wkr-1 - 2026-11-19T10:00:00Z unknown",
		"wkr-2 worker 2026-11-20T03:05:00Z 2027-02-18T03:05:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, h.stdout.String())
		}
	}
	if strings.Index(out, "wkr-1") > strings.Index(out, "wkr-2") {
		t.Fatalf("not sorted:\n%s", h.stdout.String())
	}
	if code := h.run("get", "denied-nodes", "-o", "name"); code != exitOK || h.stdout.String() != "deniednode/wkr-1\ndeniednode/wkr-2\n" {
		t.Fatal(h.transcript(code))
	}
	if code := h.run("get", "deniednode", "wkr-2", "-o", "json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var one deniedNode
	h.jsonOut(&one)
	if one.NodeID != "wkr-2" || one.Role != "worker" || one.ExpiresAt == nil {
		t.Fatalf("one node = %+v", one)
	}
	if code := h.run("get", "deniednodes", "-o", "yaml"); code != exitOK || !strings.Contains(h.stdout.String(), "nodes:") {
		t.Fatal(h.transcript(code))
	}
	if code := h.run("get", "deniednodes", "wkr-9"); code != exitError || !strings.Contains(h.stdout.String()+h.stderr.String(), `node "wkr-9" is not denied`) {
		t.Fatal(h.transcript(code))
	}
	if code := h.run("get", "deniednodes", "-o", "table"); code != exitUsage {
		t.Fatal(h.transcript(code))
	}

	f.denied = map[string]any{"version": 0, "nodes": []any{}}
	if code := h.run("get", "deniednodes"); code != exitOK || !strings.Contains(h.stderr.String(), "no denied nodes") {
		t.Fatal(h.transcript(code))
	}
	f.denied = map[string]any{"nodes": []any{1}}
	if code := h.run("get", "deniednodes"); code != exitError || !strings.Contains(h.stdout.String()+h.stderr.String(), "unreadable denied node") {
		t.Fatal(h.transcript(code))
	}
	f.denied = nil
	h.env["SB_API_URL"] = "http://127.0.0.1:1"
	if code := h.run("get", "deniednodes"); code != exitError {
		t.Fatal(h.transcript(code))
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

// collapseSpaces turns each run of spaces into one, so a test matches a
// table row whatever its column widths.
func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// TestReapplyVerdictLines pins the last line for each verdict, and the
// warning before an INCOMPLETE run: a run never ends on a line that reads
// as a clean one when the export did not check out.
func TestReapplyVerdictLines(t *testing.T) {
	for _, tc := range []struct {
		result  auditlog.Result
		skipped skipCounts
		want    string
		exit    int
	}{
		{auditlog.ResultPass, skipCounts{}, "", exitOK},
		{auditlog.ResultFail, skipCounts{failed: 2}, "The export FAILED its check: 2 revoke(s) were skipped. Find out why (aerolvm audit verify) before you act on them.\n", exitError},
		{auditlog.ResultFail, skipCounts{failed: 1, tail: 1, gap: 1, stubs: 4}, "The export FAILED its check: 3 revoke(s) were skipped. Find out why (aerolvm audit verify) before you act on them.\n", exitError},
		{auditlog.ResultFail, skipCounts{}, "The export FAILED its check: records may have been changed or added. Find out why (aerolvm audit verify).\n", exitError},
		{auditlog.ResultIncomplete, skipCounts{}, "The export is INCOMPLETE: some revokes may be missing. Run this again when the export has caught up.\n", exitIncomplete},
		// A running node's next head covers its newest records. Until then
		// the run is not done, so it never exits 0.
		{auditlog.ResultPass, skipCounts{tail: 2}, "2 revoke(s) were skipped: no witnessed head vouches for them yet. Run this again in a minute, when their node's next head covers them.\n", exitIncomplete},
		{auditlog.ResultIncomplete, skipCounts{tail: 1}, "The export is INCOMPLETE: 1 revoke(s) were skipped, as no witnessed head vouches for them. If their node stopped, a person decides: check each one, then run this again at a terminal with --include-unwitnessed-tail.\n", exitIncomplete},
		// No head will ever vouch for a revoke before a gap or a stub, and a
		// stub's record is gone: running again changes neither (#2649 review,
		// P3), so neither says to.
		{auditlog.ResultPass, skipCounts{gap: 2}, "2 revoke(s) were skipped: they sit before a gap or a retention stub, so no witnessed head will ever vouch for them. Check each one by hand.\n", exitIncomplete},
		{auditlog.ResultPass, skipCounts{stubs: 3}, "3 record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made. Check those records' revokes by hand (aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens).\n", exitIncomplete},
		{auditlog.ResultPass, skipCounts{tail: 1, gap: 1, stubs: 1}, "1 revoke(s) were skipped: they sit before a gap or a retention stub, so no witnessed head will ever vouch for them. Check each one by hand.\n1 record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made. Check those records' revokes by hand (aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens).\n1 revoke(s) were skipped: no witnessed head vouches for them yet. Run this again in a minute, when their node's next head covers them.\n", exitIncomplete},
		{auditlog.ResultIncomplete, skipCounts{stubs: 1}, "1 record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made. Check those records' revokes by hand (aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens).\nThe export is INCOMPLETE: some revokes may be missing. Run this again when the export has caught up.\n", exitIncomplete},
		// An unproven stub or a late anchor stays as it is however often
		// the run is made (#2666), so alone neither says to run again.
		{auditlog.ResultIncomplete, skipCounts{stubs: 1, unproven: 1}, "1 record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made. Check those records' revokes by hand (aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens).\n1 retention stub(s) are not proven to be retention's (listed above): a revoke may hide behind one. Check those records against your own copy of the log.\n", exitIncomplete},
		{auditlog.ResultIncomplete, skipCounts{unproven: 2, behind: true}, "2 retention stub(s) are not proven to be retention's (listed above): a revoke may hide behind one. Check those records against your own copy of the log.\nThe export is INCOMPLETE: some revokes may be missing. Run this again when the export has caught up.\n", exitIncomplete},
		{auditlog.ResultIncomplete, skipCounts{anchorRewritten: true}, "A retention anchor was stored outside its day (see above): find out who wrote it.\n", exitIncomplete},
	} {
		var b bytes.Buffer
		printReapplyVerdict(&b, tc.result, tc.skipped)
		if b.String() != tc.want {
			t.Errorf("%s, %+v skipped: %q, want %q", tc.result, tc.skipped, b.String(), tc.want)
		}
		if got := reapplyExit(tc.result, tc.skipped); got != tc.exit {
			t.Errorf("%s, %+v skipped: exit %d, want %d", tc.result, tc.skipped, got, tc.exit)
		}
	}
	h := newHarness(t)
	h.app.warnReapply(auditlog.ResultIncomplete, true, skipCounts{}, reapplyFlags{})
	if got := h.stderr.String(); got != "The export did not check out (INCOMPLETE): this list may miss some revokes.\n" {
		t.Fatalf("INCOMPLETE warning %q", got)
	}
	h = newHarness(t)
	h.app.warnReapply(auditlog.ResultPass, true, skipCounts{gap: 1, stubs: 2}, reapplyFlags{})
	if got := h.stderr.String(); got != "1 revoke(s) no witnessed head vouches for are skipped (listed above).\n2 record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made (listed above).\n" {
		t.Fatalf("stub warning %q", got)
	}
}

// exportBehind is true only for what a later run can clear: a head still
// waiting for its records, or a stopped node's records after its newest
// head. Unproven stubs and a late anchor are not (#2666).
func TestExportBehind(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    auditlog.NodeReport
		want bool
	}{
		{"nothing late", auditlog.NodeReport{UnprovenStubs: 3, AnchorRewritten: true}, false},
		{"a head waiting, not yet late", auditlog.NodeReport{Pending: []auditlog.PendingHead{{}}}, false},
		{"a head waiting too long", auditlog.NodeReport{Pending: []auditlog.PendingHead{{}, {Stale: true}}}, true},
		{"a stopped node's records after its newest head", auditlog.NodeReport{AfterNewestHeadStale: true}, true},
	} {
		if got := exportBehind(tc.n); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
