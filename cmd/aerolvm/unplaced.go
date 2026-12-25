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
// 11.4; the route in pkg/api/v1/cluster_unplaced.go), so a runbook needs
// no raw HTTP. keep and delete come with the cut-off register's keep.

const unplacedPath = "/v1/cluster/unplaced"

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
	if sub != "list" {
		return a.usageError(nil, "unplaced", "unknown subcommand %q: expected list", sub)
	}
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
			return a.fail(c, err, exitError)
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
