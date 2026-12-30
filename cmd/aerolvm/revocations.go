package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// After a restore of the cluster's servers, the restored records hold
// again what was revoked after the backup: API tokens, deleted nodes and
// join tokens (plans/managed-sandbox-plane.md Phase 3 item 7;
// setup/runbooks/backup-restore.md, "Re-apply Revocations").
// `aerolvm reapply-revocations` finds each revoke in the audit export and
// makes it again; `aerolvm get deniednodes` lists the deleted nodes the
// cluster refuses, so the admin can see the result.
//
// The revokes come from the audit export, not from each node's carry (the
// tokens a gateway or worker keeps refusing after a restore,
// setup/runbooks/cell-generation.md). The export holds every revoke a node
// recorded, join tokens included, and its records are checked to link
// into each node's chain before one is used. A node carries only what it
// saw itself, so a node started after a revoke carries nothing. The carry
// keeps the tokens it holds refused until this runs.

const deniedNodesPath = "/v1/cluster/denied-nodes"

const kindDeniedNode = "deniednode"

// deniedNode is one deleted node in GET /v1/cluster/denied-nodes. The CLI
// keeps no server types (deps_test.go).
type deniedNode struct {
	NodeID    string     `json:"node_id"`
	Role      string     `json:"role,omitempty"`
	DeniedAt  time.Time  `json:"denied_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// getDeniedNodes is `aerolvm get deniednodes [<node>...]`.
func getDeniedNodes(ctx context.Context, a *app, c *commonFlags, call kindCall) int {
	format, code := a.getFormat(c, call.output)
	if code >= 0 {
		return code
	}
	var resp struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := a.clusterCall(ctx, c, http.MethodGet, deniedNodesPath, nil, &resp); err != nil {
		return a.fail(c, err, exitError)
	}
	type nodeRaw struct {
		raw  json.RawMessage
		node deniedNode
	}
	nodes := make([]nodeRaw, 0, len(resp.Nodes))
	for _, raw := range resp.Nodes {
		var n deniedNode
		if err := json.Unmarshal(raw, &n); err != nil {
			return a.fail(c, fmt.Errorf("sandboxd sent an unreadable denied node: %w", err), exitError)
		}
		nodes = append(nodes, nodeRaw{raw: raw, node: n})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].node.NodeID < nodes[j].node.NodeID })
	if len(call.names) > 0 {
		byID := map[string]nodeRaw{}
		for _, n := range nodes {
			byID[n.node.NodeID] = n
		}
		picked := nodes[:0:0]
		for _, name := range call.names {
			n, ok := byID[name]
			if !ok {
				return a.fail(c, &agenttools.Error{Code: agenttools.CodeNotFound, HTTPStatus: http.StatusNotFound,
					Message: fmt.Sprintf("node %q is not denied", name), Hint: "run `aerolvm get deniednodes` to list them"}, exitError)
			}
			picked = append(picked, n)
		}
		nodes = picked
	}
	switch format {
	case "json", "yaml":
		raws := make([]json.RawMessage, len(nodes))
		for i, n := range nodes {
			raws[i] = n.raw
		}
		a.printObjects(format, "nodes", rawItems(raws), len(call.names) == 1)
		return exitOK
	case "name":
		ids := make([]string, len(nodes))
		for i, n := range nodes {
			ids[i] = n.node.NodeID
		}
		a.printNames(kindDeniedNode, ids)
		return exitOK
	}
	if len(nodes) == 0 {
		a.note("aerolvm: no denied nodes")
		return exitOK
	}
	rows := make([][]string, 0, len(nodes))
	for _, n := range nodes {
		role, expires := orDash(n.node.Role), "unknown"
		if n.node.ExpiresAt != nil {
			expires = n.node.ExpiresAt.UTC().Format(time.RFC3339)
		}
		rows = append(rows, []string{n.node.NodeID, role, n.node.DeniedAt.UTC().Format(time.RFC3339), expires})
	}
	table(a.stdout, "NODE\tROLE\tDENIED\tEXPIRES", rows)
	return exitOK
}

const reapplyRevocationsHelp = `Revoke again what a restore of the cluster's servers brought back.

Usage: aerolvm reapply-revocations --since <backup time>
         (--export s3://<bucket>[/<prefix>] | --export-dir <dir>)
         (--witness s3://<bucket>[/<prefix>] | --no-witness | --dry-run) [--yes]

A backup holds the cluster's records as they were when it was taken. So a
restore brings back the API tokens, nodes and join tokens deleted after it.
This reads the audit export from --since on, and finds every API token
revoke, node delete and join token delete that succeeded. It lists them,
asks, then makes each one again, as token revoke, delete node --force and
delete jointoken would. A node delete goes with --force: the restored
records may still place sandboxes on the node.

Give the time the backup was taken, or a little before it, as --since. The
export is checked as audit verify checks it, and only records that link
into their node's chain are used. A run that revokes needs --witness:
without the witnessed heads, an export someone wrote passes the check.
Without a witness bucket, --no-witness runs at a terminal only: it asks,
and never goes with --yes.

A node whose records FAIL the check may have had records changed or
added, not only lost. Its revokes are listed as skipped (export check
failed) and not made; --include-failed-nodes makes them too. An
INCOMPLETE export may miss some revokes: what it found is made, and the
last line says so.

What --witness covers: a witnessed head vouches for its record and every
record before it, back to a gap in the export or a retention stub (what
retention leaves of an old record; its writer chose its hash). Records
before a gap or a stub are listed as skipped and never made. The records
after a node's newest witnessed head link to it, but no head vouches
for them: anyone who can write the export could have added them. Their
revokes are listed as skipped (after the node's newest witnessed head;
not covered by the witness) and not made.
A running node ships a head every 30 s, so a run a minute later makes
them. A node that stopped never does: its last up to 30 s of records
stay listed, and a person decides. --include-unwitnessed-tail makes them
too, at a terminal only, and never with --yes.

A record of the window that retention cut to a stub may have been a
revoke: what it said is gone. The stubs in the window are listed, and the
run exits 3. Check those revokes by hand.

Running it twice is safe. A token or join token that is gone already
counts as revoked (already_gone). A node the restored cluster has no
record of (it joined after the backup) is denied too, by the forced
delete. Only a server that runs an older build answers 404 there and
denies nothing: that line says not_denied and the command exits 1. The
backup and restore runbook says what to do. Each call writes its own
audit record. It needs an admin. On a remote cell, a delete of one of the
cell's own servers needs Aerol (a fleet ticket): it fails here, and the
others go on.

Flags:
  --since T                the backup's time (RFC3339), or a time back from now (36h, 2d)
  --export URL             the audit export in S3
  --export-dir DIR         the audit export in a folder
  --witness URL            check each node's records against its witnessed heads
                           (needed to revoke)
  --no-witness             revoke without a witness: at a terminal only, never with --yes
  --include-failed-nodes   also make the revokes of nodes that failed the check
  --include-unwitnessed-tail
                           also make the revokes after a node's newest witnessed head:
                           at a terminal only, never with --yes
  --node ID                read only this node's records (repeat)
  --dry-run                list what would be revoked, and change nothing
  --yes                    do not ask first (needed when stdin is not a terminal)
  --json                   print {"result","since","witnessed","dry_run","revocations":[...]}
  --region, --endpoint, --path-style, --retention, --max-lag,
  --fetch-concurrency, --local: as in audit search

Exit status: 0 when every revoke went through and the export checked out;
1 when a revoke failed or the export failed its check; 2 for a usage
error; 3 when the export is incomplete, or a revoke was skipped because no
witnessed head vouches for it.

Examples:
  aerolvm reapply-revocations --since 2026-12-28T02:00:00Z --export s3://acme-audit/aerolvm --witness s3://acme-witness/witness/ --dry-run
  aerolvm reapply-revocations --since 2026-12-28T02:00:00Z --export s3://acme-audit/aerolvm --witness s3://acme-witness/witness/
`

// revocationKind is a route whose successful DELETE is a revoke, and the
// call that makes it again.
type revocationKind struct {
	name string
	path func(id string) string
}

// revocationKinds is keyed by the route an api record names.
var revocationKinds = map[string]revocationKind{
	"/v1/tokens/{id}": {name: "token", path: func(id string) string { return "/v1/tokens/" + url.PathEscape(id) }},
	// With force: a restored row may still place a sandbox on the node, and
	// a live node that owns one refuses a delete without it. A row from
	// before the restore stays where it is (restored_frozen.go).
	"/v1/cluster/nodes/{id}":       {name: "node", path: func(id string) string { return "/v1/cluster/nodes/" + url.PathEscape(id) + "?force=true" }},
	"/v1/cluster/join-tokens/{id}": {name: "jointoken", path: func(id string) string { return "/v1/cluster/join-tokens/" + url.PathEscape(id) }},
}

// revocation is one revoke found in the export, and what re-applying it
// did.
type revocation struct {
	Kind    string    `json:"kind"`
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	NodeID  string    `json:"node_id"`
	Caller  string    `json:"caller,omitempty"`
	Outcome string    `json:"outcome,omitempty"`
	Error   string    `json:"error,omitempty"`
	// path is the call that makes the revoke again.
	path string
	// place is the record's place in its node's walk, for the report's
	// Witnessed. skip is why it may not be made (one of the details
	// below), or "".
	place int64
	skip  string
}

// The outcomes of re-applying one revoke.
const (
	revocationRevoked     = "revoked"
	revocationAlreadyGone = "already_gone"
	revocationNotDenied   = "not_denied"
	revocationFailed      = "failed"
	// revocationSkipped is a revoke no record the check vouches for holds:
	// not made. Its error says why.
	revocationSkipped = "skipped"
)

// Why a revoke was skipped.
const (
	// skippedDetail: only nodes that failed the check recorded it (made
	// with --include-failed-nodes).
	skippedDetail = "export check failed"
	// tailDetail: its record comes after its node's newest witnessed head.
	// It links to that head, but no head vouches for it, so anyone who can
	// write the export could have added it after the node stopped. A
	// running node's next head covers it within a witness interval; a
	// stopped node's never does, and a person decides (made with
	// --include-unwitnessed-tail, at a terminal).
	tailDetail = "after the node's newest witnessed head; not covered by the witness"
	// gapDetail: its record sits before a gap in its node's export, or
	// before a retention stub, whose hash its writer chose, so no head after
	// the gap or the stub links to it. Never made: check it by hand.
	gapDetail = "before a gap or a retention stub in the node's chain; not covered by the witness"
)

// notDeniedDetail is why a forced node delete that answers 404 is not done.
// A token or join token the restored records do not hold is refused
// anyway. A node they do not know (it joined after the backup) is not:
// with no admitted record for it, the servers accept its certificate until
// the certificate ends. A forced delete denies such a node (#2650), except
// when a server runs a build too old for the deny, which answers 404 and
// denies nothing.
const notDeniedDetail = "the cluster has no record of this node and denied nothing (a server runs an older build): see the backup and restore runbook"

// revocationOf reads a revoke from an api record: a DELETE on one of the
// revocationKinds routes that succeeded, naming what it removed.
func revocationOf(ev auditlog.Event) (revocation, bool) {
	r := ev.Request
	if ev.Kind != auditlog.KindAPI || ev.Result != auditlog.APIResultOK || r == nil || r.Method != http.MethodDelete {
		return revocation{}, false
	}
	kind, ok := revocationKinds[r.Route]
	id := strings.TrimSpace(r.Target)
	if !ok || id == "" {
		return revocation{}, false
	}
	if kind.name == "token" {
		// A revoke may name the token itself; only its id is kept.
		if id, ok = identitywire.APITokenIDFrom(id); !ok {
			return revocation{}, false
		}
	}
	rev := revocation{Kind: kind.name, ID: id, Time: ev.Time.UTC(), NodeID: ev.NodeID, path: kind.path(id)}
	if c := ev.Caller; c != nil {
		rev.Caller = c.ID
		if c.Name != "" {
			rev.Caller = c.Name
		}
	}
	return rev, true
}

// reapplyReport is the --json output.
type reapplyReport struct {
	Result      auditlog.Result `json:"result"`
	Since       time.Time       `json:"since"`
	Witnessed   bool            `json:"witnessed"`
	DryRun      bool            `json:"dry_run"`
	Revocations []revocation    `json:"revocations"`
	// StubsInWindow counts the records of the window that retention cut to
	// stubs, on every node; Stubs lists the first few of each node's. What
	// those records said is gone, so a revoke among them is not made, and
	// the run is never done (#2649 review, probe E3).
	StubsInWindow int64         `json:"retention_stubs_in_window,omitempty"`
	Stubs         []reapplyStub `json:"retention_stubs,omitempty"`
	// UnprovenStubs counts the retention stubs, on every node, that the
	// witness does not prove retention cut (#2666): a revoke may hide
	// behind one. The node report lists them.
	UnprovenStubs int64 `json:"retention_stubs_unproven,omitempty"`
}

// reapplyStub is one retention stub in the window, on the node whose chain
// holds it.
type reapplyStub struct {
	NodeID string `json:"node_id"`
	auditlog.RetentionStub
}

// reapplyFlags are the flags that decide whether the command may act.
type reapplyFlags struct {
	dryRun, yes bool
	// noWitness lets a run act on an export checked without a witness. A
	// chain anyone writes links to itself, so without a witnessed head an
	// export of forged records passes the check: a person must read the
	// list and answer, so it never goes with --yes.
	noWitness bool
	// includeFailed acts on the revokes of nodes whose records failed the
	// check too. A FAIL may mean records were changed or added, not only
	// lost, so by default they are only listed.
	includeFailed bool
	// includeTail acts on the revokes after a node's newest witnessed head
	// too. They link to that head, but no head vouches for them: the
	// witness cannot tell a dead node's last records from ones added after
	// it died. So a person must read the list and answer, as with
	// --no-witness, and it never goes with --yes. Record times are no
	// help: whoever wrote the records chose them.
	includeTail bool
}

// check refuses the flags that would let records nobody can vouch for
// revoke a token or deny a node. Its error is a usage error.
func (f reapplyFlags) check(witnessed bool) error {
	switch {
	case f.noWitness && witnessed:
		return errors.New("--witness and --no-witness do not go together")
	case f.includeTail && f.noWitness:
		return errors.New("--include-unwitnessed-tail does not go with --no-witness: the tail is the records after a node's newest witnessed head, and --no-witness checks no head")
	case f.includeTail && !witnessed:
		return errors.New("--include-unwitnessed-tail needs --witness: the tail is the records after a node's newest witnessed head")
	case f.dryRun:
		return nil
	case f.noWitness && f.yes:
		return errors.New("--no-witness does not go with --yes: without a witness, a forged export passes the check, so a person must read the list and answer")
	case f.includeTail && f.yes:
		return errors.New("--include-unwitnessed-tail does not go with --yes: no witnessed head vouches for those records, so an export someone wrote could have added them. A person must read the list and answer")
	case !witnessed && !f.noWitness:
		return errors.New("a run that revokes needs --witness: without it, an export someone wrote passes the check. Use --dry-run to only list, or --no-witness at a terminal to be asked")
	}
	return nil
}

func runReapplyRevocations(ctx context.Context, a *app, args []string) int {
	const verbName = "reapply-revocations"
	fs, c := a.newFlagSet(verbName)
	src := bindAuditSource(fs)
	var fl reapplyFlags
	fs.BoolVar(&fl.dryRun, "dry-run", false, "")
	fs.BoolVar(&fl.yes, "yes", false, "")
	fs.BoolVar(&fl.noWitness, "no-witness", false, "")
	fs.BoolVar(&fl.includeFailed, "include-failed-nodes", false, "")
	fs.BoolVar(&fl.includeTail, "include-unwitnessed-tail", false, "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, verbName, err)
	}
	if len(pos) > 0 {
		return a.usageError(c, verbName, "unexpected argument %q", pos[0])
	}
	now := time.Now().UTC()
	opts, err := src.options(now, "--since is required: give the time the backup was taken")
	if err != nil {
		return a.usageError(c, verbName, "%v", err)
	}
	if err := fl.check(opts.hasWitness); err != nil {
		return a.usageError(c, verbName, "%v", err)
	}
	opts.filter = auditlog.SearchFilter{Kind: auditlog.KindAPI, Result: auditlog.APIResultOK, Since: opts.since}
	var found []revocation
	opts.keep = func(nodeID string, ev auditlog.Event, place int64) bool {
		if rev, ok := revocationOf(ev); ok {
			// The node whose chain it linked into: its verdict and its
			// witnessed heads are the record's, whatever node the record
			// names.
			rev.NodeID, rev.place = nodeID, place
			found = append(found, rev)
		}
		return false // kept here, not in the report
	}
	walkCtx, received, stop := a.notifySignals(ctx)
	report, err := searchAudit(walkCtx, opts, now, io.Discard)
	stop()
	if err != nil {
		return a.fail(c, err, auditErrorExit(received))
	}
	markSkips(found, report.Nodes, report.Witnessed, fl)
	revs := pickRevocations(found)
	out := reapplyReport{Result: report.Result, Since: opts.since.UTC(), Witnessed: report.Witnessed, DryRun: fl.dryRun, Revocations: revs}
	if out.Revocations == nil {
		out.Revocations = []revocation{}
	}
	for _, n := range report.Nodes {
		out.StubsInWindow += n.StubsInWindow
		out.UnprovenStubs += n.UnprovenStubs
		for _, st := range n.Stubs {
			out.Stubs = append(out.Stubs, reapplyStub{NodeID: n.NodeID, RetentionStub: st})
		}
	}
	toDo := 0
	skips := skipCounts{stubs: out.StubsInWindow, unproven: out.UnprovenStubs}
	for _, n := range report.Nodes {
		skips.anchorRewritten = skips.anchorRewritten || n.AnchorRewritten
		skips.behind = skips.behind || exportBehind(n)
	}
	for _, rev := range revs {
		switch {
		case rev.Outcome != revocationSkipped:
			toDo++
		case rev.Error == skippedDetail:
			skips.failed++
		case rev.Error == tailDetail:
			skips.tail++
		default:
			skips.gap++
		}
	}
	if !c.json {
		printRevocations(a.stdout, out)
		printAuditReport(a.stdout, auditReport{Result: report.Result, WindowStart: report.WindowStart, CheckedAt: report.CheckedAt, Nodes: report.Nodes})
	}
	if toDo == 0 || fl.dryRun {
		if c.json {
			a.printJSON(out)
		} else {
			printReapplyVerdict(a.stdout, report.Result, skips)
		}
		return reapplyExit(report.Result, skips)
	}
	a.warnReapply(report.Result, report.Witnessed, skips, fl)
	if code, ok := a.confirmReapply(c, toDo, fl); !ok {
		return code
	}
	failed := false
	for i := range revs {
		rev := &revs[i]
		if rev.Outcome == revocationSkipped {
			continue
		}
		err := a.clusterCall(ctx, c, http.MethodDelete, rev.path, nil, nil)
		switch {
		case err == nil:
			rev.Outcome = revocationRevoked
		case agenttools.IsCode(err, agenttools.CodeNotFound) && rev.Kind == "node":
			rev.Outcome, rev.Error, failed = revocationNotDenied, notDeniedDetail, true
		case agenttools.IsCode(err, agenttools.CodeNotFound):
			// A token or join token that is gone is refused: that counts
			// as revoked, so a retry never fails on its own success.
			rev.Outcome = revocationAlreadyGone
		default:
			rev.Outcome, rev.Error, failed = revocationFailed, err.Error(), true
		}
	}
	if c.json {
		a.printJSON(out)
	} else {
		printReapplied(a.stdout, revs, failed)
		printReapplyVerdict(a.stdout, report.Result, skips)
	}
	if failed {
		return exitError
	}
	return reapplyExit(report.Result, skips)
}

// skipCounts is what the run could not act on: revokes only nodes that
// failed the check recorded, revokes after their node's newest witnessed
// head (tail), revokes before a gap or a retention stub (gap), and the
// records of the window retention cut to stubs, which may have held a
// revoke.
type skipCounts struct {
	failed, tail, gap int
	stubs             int64
	// unproven are the stubs the witness does not prove; anchorRewritten is
	// a node whose retention anchor was stored outside its day (#2666).
	// Neither goes away when the run is made again.
	unproven        int64
	anchorRewritten bool
	// behind is a node whose export or heads are late (exportBehind): a
	// later run may find more.
	behind bool
}

// exportBehind reports whether n is INCOMPLETE for a reason that a later
// run can clear: a head still waits for its records, or records come after
// the newest head of a node that stopped storing heads.
func exportBehind(n auditlog.NodeReport) bool {
	if n.AfterNewestHeadStale {
		return true
	}
	for _, p := range n.Pending {
		if p.Stale {
			return true
		}
	}
	return false
}

// reapplyExit is the export's exit status, and 3 (incomplete) when a
// revoke was skipped for want of a witnessed head, or a record of the
// window was cut to a stub, on an export that checked out: a script must
// not read the run as done.
func reapplyExit(result auditlog.Result, skips skipCounts) int {
	if result == auditlog.ResultPass && (skips.tail+skips.gap > 0 || skips.stubs > 0) {
		return exitIncomplete
	}
	return auditResultExit(result)
}

// markSkips sets why each revoke found may not be made. Its node failed
// the check (made with --include-failed-nodes): SearchNode's FAIL says its
// matches are not evidence. Or, with a witness, no witnessed head vouches
// for its record: one after its node's newest head (made with
// --include-unwitnessed-tail), or one before a gap in the export or a
// retention stub (never made). The node is the one whose chain the record linked into.
func markSkips(found []revocation, nodes []auditlog.NodeReport, witnessed bool, fl reapplyFlags) {
	reports := make(map[string]auditlog.NodeReport, len(nodes))
	for _, n := range nodes {
		reports[n.NodeID] = n
	}
	for i := range found {
		rev := &found[i]
		n := reports[rev.NodeID]
		switch {
		case n.Result == auditlog.ResultFail && !fl.includeFailed:
			rev.skip = skippedDetail
		case !witnessed || n.Witnessed(rev.place):
		case !n.AfterNewestHead(rev.place):
			rev.skip = gapDetail
		case !fl.includeTail:
			rev.skip = tailDetail
		}
	}
}

// pickRevocations orders the revokes found by time and keeps the first of
// each kind and id: a later one is a revoke made again (by an earlier run,
// or by hand). One markSkips skipped is listed as skipped, once, and only
// when no record that may be used holds the same revoke: one another
// record vouches for is used from there.
func pickRevocations(found []revocation) []revocation {
	sort.SliceStable(found, func(i, j int) bool { return found[i].Time.Before(found[j].Time) })
	use := map[string]bool{}
	var revs []revocation
	for _, rev := range found {
		if key := rev.Kind + "/" + rev.ID; !use[key] && rev.skip == "" {
			use[key] = true
			revs = append(revs, rev)
		}
	}
	skip := map[string]bool{}
	for _, rev := range found {
		if key := rev.Kind + "/" + rev.ID; !use[key] && !skip[key] {
			skip[key] = true
			rev.Outcome, rev.Error = revocationSkipped, rev.skip
			revs = append(revs, rev)
		}
	}
	sort.SliceStable(revs, func(i, j int) bool { return revs[i].Time.Before(revs[j].Time) })
	return revs
}

// warnReapply says, before any revoke and whether or not it asks, what the
// check could not vouch for.
func (a *app) warnReapply(result auditlog.Result, witnessed bool, skips skipCounts, fl reapplyFlags) {
	if !witnessed {
		fmt.Fprintln(a.stderr, "No witness was checked (--no-witness): an export someone wrote passes the check. Read the list above before you answer.")
	}
	switch {
	case result == auditlog.ResultFail && fl.includeFailed:
		fmt.Fprintln(a.stderr, "The export FAILED its check: records may have been changed or added, not only lost. --include-failed-nodes: the revokes from the nodes that failed are in this list.")
	case result == auditlog.ResultFail:
		fmt.Fprintf(a.stderr, "The export FAILED its check: records may have been changed or added, not only lost. The %d revoke(s) from the nodes that failed are skipped.\n", skips.failed)
	case result != auditlog.ResultPass:
		fmt.Fprintf(a.stderr, "The export did not check out (%s): this list may miss some revokes.\n", result)
	}
	switch {
	case fl.includeTail:
		fmt.Fprintln(a.stderr, "--include-unwitnessed-tail: the revokes after a node's newest witnessed head are in this list. No witnessed head vouches for them: an export someone wrote could have added them. Read them before you answer.")
	case skips.tail+skips.gap > 0:
		fmt.Fprintf(a.stderr, "%d revoke(s) no witnessed head vouches for are skipped (listed above).\n", skips.tail+skips.gap)
	}
	if skips.stubs > 0 {
		fmt.Fprintf(a.stderr, "%s (listed above).\n", stubsLine(skips.stubs))
	}
}

// stubsLine says what the records of the window cut to retention stubs
// cost the run.
func stubsLine(n int64) string {
	return fmt.Sprintf("%d record(s) in the window were cut to retention stubs: what they said is gone, and a revoke among them is not made", n)
}

// confirmReapply asks before the revokes: at a terminal it waits for a
// yes; anywhere else it needs --yes (the CLI never waits on a pipe), which
// --no-witness and --include-unwitnessed-tail never take.
func (a *app) confirmReapply(c *commonFlags, n int, fl reapplyFlags) (int, bool) {
	if fl.yes {
		return exitOK, true
	}
	const verbName = "reapply-revocations"
	if !a.stdinIsTTY && fl.noWitness {
		return a.usageError(c, verbName, "nothing changed: --no-witness needs a terminal, where a person reads the list and answers. To run from a script, give --witness and --yes"), false
	}
	if !a.stdinIsTTY && fl.includeTail {
		return a.usageError(c, verbName, "nothing changed: --include-unwitnessed-tail needs a terminal, where a person reads the list and answers"), false
	}
	if !a.stdinIsTTY {
		return a.usageError(c, verbName, "nothing changed: stdin is not a terminal, so there is no one to ask. Run again with --yes"), false
	}
	fmt.Fprintf(a.stderr, "Revoke these %d again (nodes with --force)? [y/N] ", n)
	switch strings.ToLower(strings.TrimSpace(readLine(a.stdin))) {
	case "y", "yes":
		return exitOK, true
	}
	a.note("aerolvm: nothing changed")
	return exitError, false
}

// printRevocations lists what the export says was revoked, then what it
// skipped.
func printRevocations(w io.Writer, r reapplyReport) {
	since := r.Since.Format(time.RFC3339)
	if len(r.Revocations) == 0 {
		fmt.Fprintf(w, "No API token, node or join token was revoked since %s, by the export: nothing to re-apply.\n", since)
		printStubs(w, r)
		return
	}
	var use [][]string
	skipped := map[string][][]string{}
	for _, rev := range r.Revocations {
		row := []string{rev.Time.Format(time.RFC3339), rev.Kind, rev.ID, orDash(rev.Caller), rev.NodeID}
		if rev.Outcome == revocationSkipped {
			skipped[rev.Error] = append(skipped[rev.Error], row)
		} else {
			use = append(use, row)
		}
	}
	const head = "WHEN\tKIND\tID\tBY\tRECORDED ON"
	if len(use) > 0 {
		fmt.Fprintf(w, "Revoked since %s, by the export:\n", since)
		table(w, head, use)
	}
	for _, g := range []struct{ detail, why string }{
		{skippedDetail, "their node's records failed the check, so they may have been changed or added. --include-failed-nodes acts on them too"},
		{tailDetail, "they link to their node's newest witnessed head, but no head vouches for them. A running node's next head covers them in a minute: run this again then. If the node stopped, a person decides: --include-unwitnessed-tail acts on them too, at a terminal"},
		{gapDetail, "no witnessed head links to them. Check each one by hand"},
	} {
		if rows := skipped[g.detail]; len(rows) > 0 {
			fmt.Fprintf(w, "Skipped (%s): %s:\n", g.detail, g.why)
			table(w, head, rows)
		}
	}
	printStubs(w, r)
	if r.DryRun {
		fmt.Fprintln(w, "--dry-run: nothing was changed.")
	}
	fmt.Fprintln(w)
}

// printStubs lists the records of the window that retention cut to stubs:
// a stub that stands where a real revoke stood keeps its links, so only
// this list shows the revoke is gone (#2649 review, probe E3).
func printStubs(w io.Writer, r reapplyReport) {
	if r.StubsInWindow == 0 {
		return
	}
	fmt.Fprintf(w, "%s:\n", stubsLine(r.StubsInWindow))
	rows := make([][]string, 0, len(r.Stubs))
	for _, st := range r.Stubs {
		rows = append(rows, []string{st.Time.Format(time.RFC3339), st.EventID, strconv.FormatInt(st.Place, 10), st.NodeID})
	}
	table(w, "WHEN\tRECORD\tPLACE\tRECORDED ON", rows)
	if more := r.StubsInWindow - int64(len(r.Stubs)); more > 0 {
		fmt.Fprintf(w, "... and %d more, not listed.\n", more)
	}
}

// printReapplied prints each revoke's outcome and what to check next.
func printReapplied(w io.Writer, revs []revocation, failed bool) {
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tID\tOUTCOME\tDETAIL")
	for _, rev := range revs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", rev.Kind, rev.ID, rev.Outcome, orDash(rev.Error))
	}
	_ = tw.Flush()
	if failed {
		fmt.Fprintln(w, "Some revokes failed. Fix the cause, then run this again: it is safe to repeat.")
		return
	}
	fmt.Fprintln(w, "Check: aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens.")
}

// printReapplyVerdict ends the output with the export's verdict when it is
// not PASS, or with the revokes no witnessed head vouches for, so the last
// line never reads as a clean run.
func printReapplyVerdict(w io.Writer, result auditlog.Result, skips skipCounts) {
	if result == auditlog.ResultFail {
		if n := skips.failed + skips.tail + skips.gap; n > 0 {
			fmt.Fprintf(w, "The export FAILED its check: %d revoke(s) were skipped. Find out why (aerolvm audit verify) before you act on them.\n", n)
			return
		}
		fmt.Fprintln(w, "The export FAILED its check: records may have been changed or added. Find out why (aerolvm audit verify).")
		return
	}
	// No head will ever vouch for a revoke before a gap or a stub, and a
	// stub's record is gone for good: running again changes neither.
	if skips.gap > 0 {
		fmt.Fprintf(w, "%d revoke(s) were skipped: they sit before a gap or a retention stub, so no witnessed head will ever vouch for them. Check each one by hand.\n", skips.gap)
	}
	if skips.stubs > 0 {
		fmt.Fprintf(w, "%s. Check those records' revokes by hand (aerolvm token list, aerolvm get deniednodes and aerolvm get jointokens).\n", stubsLine(skips.stubs))
	}
	if skips.unproven > 0 {
		fmt.Fprintf(w, "%d retention stub(s) are not proven to be retention's (listed above): a revoke may hide behind one. Check those records against your own copy of the log.\n", skips.unproven)
	}
	if skips.anchorRewritten {
		fmt.Fprintln(w, "A retention anchor was stored outside its day (see above): find out who wrote it.")
	}
	switch {
	case skips.tail > 0 && result == auditlog.ResultPass:
		fmt.Fprintf(w, "%d revoke(s) were skipped: no witnessed head vouches for them yet. Run this again in a minute, when their node's next head covers them.\n", skips.tail)
	case skips.tail > 0:
		fmt.Fprintf(w, "The export is %s: %d revoke(s) were skipped, as no witnessed head vouches for them. If their node stopped, a person decides: check each one, then run this again at a terminal with --include-unwitnessed-tail.\n", result, skips.tail)
	case result != auditlog.ResultPass && (skips.behind || skips.unproven == 0 && !skips.anchorRewritten):
		// Unproven stubs and a late anchor alone stay as they are: they
		// have their own lines.
		fmt.Fprintf(w, "The export is %s: some revokes may be missing. Run this again when the export has caught up.\n", result)
	}
}
