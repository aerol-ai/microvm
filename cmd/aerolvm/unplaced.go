package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// The admin's list of the sandboxes a restore left (plans/cell-generation-id.md,
// 11.4), and the keep and delete of its rows (11.5); the routes are in
// pkg/api/v1/cluster_unplaced.go. A runbook needs no raw HTTP.

const unplacedPath = "/v1/cluster/unplaced"

// unplacedDecideChunk is the most rows one keep or delete call sends
// (cluster.MaxUnplacedDecideRows).
const unplacedDecideChunk = 100

// unplacedPage is the fields of GET /v1/cluster/unplaced the CLI reads.
// The CLI may not import internal/cluster (deps_test.go).
type unplacedPage struct {
	Generation string            `json:"generation"`
	Restored   bool              `json:"restored"`
	Rows       []json.RawMessage `json:"rows"`
	Unlisted   map[string]int    `json:"unlisted"`
	Next       string            `json:"next"`
}

type unplacedRow struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
	NodeID        string `json:"node_id"`
	Reason        string `json:"reason"`
	Source        string `json:"source"`
	Team          string `json:"team"`
	PlacedOn      string `json:"placed_on"`
	HeldUnix      int64  `json:"held_unix"`
	Running       bool   `json:"running"`
}

// unplacedPageSize is the page the CLI asks for; it reads every page.
const unplacedPageSize = 1000

func runUnplaced(ctx context.Context, a *app, args []string) int {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list":
		return runUnplacedList(ctx, a, args)
	case "keep", "delete":
		return runUnplacedDecide(ctx, a, sub, args)
	}
	return a.usageError(nil, "unplaced", "unknown subcommand %q: expected list, keep or delete", sub)
}

func runUnplacedList(ctx context.Context, a *app, args []string) int {
	fs, c := a.newFlagSet("unplaced")
	var node, reason string
	fs.StringVar(&node, "node", "", "")
	fs.StringVar(&reason, "reason", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "unplaced", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "unplaced", "unexpected argument %q", pos[0])
	}
	first, all, unlisted, err := a.readUnplaced(ctx, c, node, reason)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		out := map[string]any{"generation": first.Generation, "restored": first.Restored, "rows": all}
		if len(unlisted) > 0 {
			out["unlisted"] = unlisted
		}
		a.printJSON(out)
		return exitOK
	}
	return a.printUnplaced(c, first, all, unlisted)
}

// readUnplaced reads every page of the list.
func (a *app) readUnplaced(ctx context.Context, c *commonFlags, node, reason string) (unplacedPage, []json.RawMessage, map[string]int, error) {
	var all []json.RawMessage
	unlisted := map[string]int{}
	var first unplacedPage
	after := ""
	for page := 0; ; page++ {
		q := url.Values{"limit": {strconv.Itoa(unplacedPageSize)}}
		if node != "" {
			q.Set("node", node)
		}
		if reason != "" {
			q.Set("reason", reason)
		}
		if after != "" {
			q.Set("after", after)
		}
		var got unplacedPage
		if err := a.clusterCall(ctx, c, http.MethodGet, unplacedPath+"?"+q.Encode(), nil, &got); err != nil {
			return unplacedPage{}, nil, nil, err
		}
		if page == 0 {
			first = got
		}
		all = append(all, got.Rows...)
		for n, extra := range got.Unlisted {
			unlisted[n] = extra
		}
		if got.Next == "" || got.Next == after {
			break
		}
		after = got.Next
	}
	return first, all, unlisted, nil
}

// unplacedDecided is one row's answer to a keep or delete.
type unplacedDecided struct {
	SandboxID string `json:"sandbox_id"`
	NodeID    string `json:"node_id"`
	Outcome   string `json:"outcome"`
	Error     string `json:"error,omitempty"`
}

// unplacedDone is the answers that leave nothing to do for the row: the
// decision ran, now or on an earlier try.
var unplacedDone = map[string]bool{
	"kept": true, "released": true, "deleted": true, "destroyed": true, "already_gone": true, "not_frozen": true,
}

// runUnplacedDecide keeps or deletes rows of the list: the named
// sandboxes, or every row --node and --reason match. It sends each row as
// the list showed it, under the list's cell id, so a row that changed
// since is refused, not acted on.
func runUnplacedDecide(ctx context.Context, a *app, action string, args []string) int {
	verb := "unplaced " + action
	fs, c := a.newFlagSet("unplaced")
	var node, reason string
	var yes bool
	fs.StringVar(&node, "node", "", "")
	fs.StringVar(&reason, "reason", "", "")
	fs.BoolVar(&yes, "yes", false, "")
	ids, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, verb, err)
	}
	if len(ids) == 0 && node == "" && reason == "" {
		return a.usageError(c, verb, "name the sandboxes, or use --node or --reason to act on every row they match")
	}
	first, raws, _, err := a.readUnplaced(ctx, c, node, reason)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var picked []json.RawMessage
	found := map[string]bool{}
	for _, raw := range raws {
		var r unplacedRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return a.fail(c, fmt.Errorf("could not read the list: %w", err), exitError)
		}
		if len(want) > 0 && !want[r.SandboxID] {
			continue
		}
		found[r.SandboxID] = true
		picked = append(picked, raw)
	}
	for _, id := range ids {
		if !found[id] {
			return a.fail(c, fmt.Errorf("%s is not in the list (aerolvm unplaced shows it); nothing was changed", id), exitError)
		}
	}
	if len(picked) == 0 {
		fmt.Fprintln(a.stdout, "No row matches: nothing to "+action+".")
		return exitOK
	}
	if code, ok := a.confirmUnplaced(c, action, len(picked), yes); !ok {
		return code
	}
	var out []unplacedDecided
	for start := 0; start < len(picked); start += unplacedDecideChunk {
		chunk := picked[start:min(start+unplacedDecideChunk, len(picked))]
		var got struct {
			Rows []unplacedDecided `json:"rows"`
		}
		body := map[string]any{"generation": first.Generation, "rows": chunk}
		if err := a.clusterCall(ctx, c, http.MethodPost, unplacedPath+"/"+action, body, &got); err != nil {
			a.printUnplacedDecided(c, first.Generation, out)
			return a.fail(c, err, exitError)
		}
		out = append(out, got.Rows...)
	}
	return a.printUnplacedDecided(c, first.Generation, out)
}

// confirmUnplaced asks before a keep or delete: at a terminal it waits for
// a yes; anywhere else it needs --yes (the CLI never waits on a pipe).
func (a *app) confirmUnplaced(c *commonFlags, action string, n int, yes bool) (int, bool) {
	if yes {
		return exitOK, true
	}
	verb := "unplaced " + action
	if !a.stdinIsTTY {
		return a.usageError(c, verb, "nothing changed: stdin is not a terminal, so there is no one to ask. Run again with --yes"), false
	}
	what := "Keep these %d rows (the cell places each copy where it runs)? [y/N] "
	if action == "delete" {
		what = "Delete these %d rows (each copy is destroyed, and its cell record removed)? [y/N] "
	}
	fmt.Fprintf(a.stderr, what, n)
	switch strings.ToLower(strings.TrimSpace(readLine(a.stdin))) {
	case "y", "yes":
		return exitOK, true
	}
	a.note("aerolvm: nothing changed")
	return exitError, false
}

// printUnplacedDecided prints each row's answer. Exit 1 while any row is
// not done, so a script sees it.
func (a *app) printUnplacedDecided(c *commonFlags, generation string, rows []unplacedDecided) int {
	code := exitOK
	for _, r := range rows {
		if !unplacedDone[r.Outcome] {
			code = exitError
		}
	}
	if c.json {
		a.printJSON(map[string]any{"generation": generation, "rows": rows})
		return code
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SANDBOX\tNODE\tOUTCOME\tDETAIL")
	for _, r := range rows {
		detail := r.Error
		if detail == "" {
			detail = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.SandboxID, r.NodeID, r.Outcome, detail)
	}
	_ = tw.Flush()
	if code != exitOK {
		fmt.Fprintln(a.stdout, "Some rows are not done. List again (aerolvm unplaced), then decide those again.")
	}
	return code
}

func (a *app) printUnplaced(c *commonFlags, first unplacedPage, raws []json.RawMessage, unlisted map[string]int) int {
	rows := make([]unplacedRow, 0, len(raws))
	for _, raw := range raws {
		var r unplacedRow
		if err := json.Unmarshal(raw, &r); err != nil {
			return a.fail(c, fmt.Errorf("could not read the list: %w", err), exitError)
		}
		rows = append(rows, r)
	}
	w := a.stdout
	if len(rows) == 0 && len(unlisted) == 0 {
		if first.Restored {
			fmt.Fprintln(w, "No sandbox waits for a decision after the restore.")
		} else {
			fmt.Fprintln(w, "No sandbox waits for a decision: this cell was not restored.")
		}
		return exitOK
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SANDBOX\tNODE\tREASON\tFROM\tPLACED ON\tTEAM\tRUNNING\tHELD")
	now := time.Now()
	for _, r := range rows {
		placed, team, running := r.PlacedOn, r.Team, "-"
		if placed == "" {
			placed = "-"
		}
		if team == "" {
			team = "-"
		}
		held := "-"
		if r.HeldUnix > 0 {
			held = age(now, time.Unix(r.HeldUnix, 0))
		}
		if r.Source == "node" {
			running = "no"
			if r.Running {
				running = "yes"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.SandboxID, r.NodeID, r.Reason, r.Source, placed, team, running, held)
	}
	_ = tw.Flush()
	nodes := make([]string, 0, len(unlisted))
	for n := range unlisted {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		fmt.Fprintf(w, "%s holds %d more; they show once you act on the ones above.\n", n, unlisted[n])
	}
	return exitOK
}
