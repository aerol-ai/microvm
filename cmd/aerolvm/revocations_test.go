package main

import (
	"bytes"
	"crypto/rand"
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
// laid out as the S3 exporter writes it. Every record is on one day.
func writeNodeExport(t *testing.T, root, node string, evs []auditlog.Event) {
	t.Helper()
	prev := auditlog.GenesisPrevHash
	for i := range evs {
		evs[i].NodeID, evs[i].Actor = node, node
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

	code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--yes")
	if code != exitError {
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
	if code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--yes", "--json"); code != exitOK {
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
// --dry-run only lists; without a terminal the command needs --yes; at a
// terminal, anything but y or yes changes nothing.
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
	if !rep.DryRun || len(rep.Revocations) != 5 || rep.Revocations[0].Outcome != "" {
		t.Fatalf("dry run %+v", rep)
	}

	h.app.stdin = strings.NewReader("n\n")
	if code := h.run(base...); code != exitError || !strings.Contains(h.stderr.String(), "Revoke these 5 again (nodes with --force)? [y/N]") ||
		!strings.Contains(h.stderr.String(), "nothing changed") {
		t.Fatal(h.transcript(code))
	}
	h.app.stdinIsTTY = false
	if code := h.run(base...); code != exitUsage || !strings.Contains(h.stderr.String(), "Run again with --yes") {
		t.Fatal(h.transcript(code))
	}
	if got := f.made(); len(got) != 0 {
		t.Fatalf("calls before a yes: %v", got)
	}

	h.app.stdinIsTTY = true
	h.app.stdin = strings.NewReader("yes\n")
	if code := h.run(base...); code != exitOK || len(f.made()) != 5 {
		t.Fatalf("%s\ncalls %v", h.transcript(code), f.made())
	}
}

// TestReapplyRevocationsExportChecks: a record that no longer links into
// its node's chain is not used, and the run says the export failed its
// check. What did check out is still re-applied: a revoke is the safe way
// to be wrong. An export with nothing to re-apply says so.
func TestReapplyRevocationsExportChecks(t *testing.T) {
	root, _ := revocationExport(t)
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
	if code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root); code != exitError {
		t.Fatal(h.transcript(code))
	}
	if !strings.Contains(h.stdout.String(), "FAIL  node node-a") || !strings.Contains(h.stderr.String(), "The export did not check out (FAIL)") {
		t.Fatal(h.transcript(exitError))
	}
	for _, call := range f.made() {
		if strings.Contains(call, "wkr-live") {
			t.Fatalf("acted on a forged record: %v", f.made())
		}
	}
	if len(f.made()) == 0 {
		t.Fatal("the records that checked out were not re-applied")
	}

	// Nothing after --since: nothing to do, and no question.
	root2, _ := revocationExport(t)
	h2 := newHarness(t)
	f2 := newFakeRevokes(t, h2)
	if code := h2.run("reapply-revocations", "--since", "2026-11-21T00:00:00Z", "--export-dir", root2); code != exitOK ||
		!strings.Contains(h2.stdout.String(), "nothing to re-apply") || len(f2.made()) != 0 {
		t.Fatal(h2.transcript(code))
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
		{[]string{"--since", "1d", "--export-dir", root}, exitError, "no nodes found"},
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
