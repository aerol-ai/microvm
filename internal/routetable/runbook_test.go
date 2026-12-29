package routetable

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// runbookRoute is a runbook table row that starts with a route pattern,
// with its method or without one (a route that takes every method).
var runbookRoute = regexp.MustCompile("^\\s*\\| `((?:[A-Z]+ )?/[^`]+)` \\|")

// TestNodeSelfCallsRunbookListsTheRows holds the node self-call runbook to
// these rows, so an operator reading it during a refusal sees what the code
// does. Its first table is the customer routes a node calls as itself (the
// selfCall rows: Peer next to Customer, #2015). Its second is the commands
// a server sends to one node (the command rows: the API rows that name
// Orchestrator), which the rule skips with the rest of the cluster's
// internal routes. Its third is the SSH gateway's calls that a node sends
// on for a tool on it (the localTool rows, #2406). The SB_NODE_SELF_CALLS row of setup/config-defaults.md
// names the commands outside /v1/cluster/internal/, where a reader would
// not look for an internal route. Any other row a node reaches as itself
// sits under /v1/cluster/internal/: one outside it would be a third kind
// the runbook does not name.
func TestNodeSelfCallsRunbookListsTheRows(t *testing.T) {
	var selfCalls, commands, localTools []string
	for _, p := range Patterns(API) {
		row, _ := Lookup(API, p)
		if row.Allows(LocalTool) {
			localTools = append(localTools, p)
		}
		switch {
		case row.Allows(Peer) && row.Allows(Customer):
			selfCalls = append(selfCalls, p)
		case row.Allows(Orchestrator):
			if row.Callers != Peer|Orchestrator {
				t.Errorf("%s names Orchestrator but is not a command row: %+v", p, row)
			}
			commands = append(commands, p)
		case row.Allows(Peer) && !strings.HasPrefix(routePath(p), "/v1/cluster/internal/"):
			t.Errorf("%s lets a node in as itself outside /v1/cluster/internal/, but it is neither a self-call row (with Customer) nor a command row (with Orchestrator): node-self-calls.md does not cover it", p)
		}
	}
	if len(selfCalls) == 0 || len(commands) == 0 || len(localTools) == 0 {
		t.Fatalf("self-call rows %v, command rows %v, local-tool rows %v: the filter is broken", selfCalls, commands, localTools)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "setup", "runbooks", "node-self-calls.md"))
	if err != nil {
		t.Fatal(err)
	}
	intro, _, _ := strings.Cut(string(raw), "\n## ")
	var tables [][]string
	in := false
	for _, line := range strings.Split(intro, "\n") {
		m := runbookRoute.FindStringSubmatch(line)
		if m == nil {
			in = false
			continue
		}
		if !in {
			tables = append(tables, nil)
			in = true
		}
		tables[len(tables)-1] = append(tables[len(tables)-1], m[1])
	}
	if len(tables) != 3 {
		t.Fatalf("node-self-calls.md has %d route tables before its first section, want 3 (the self-calls, the commands, then the local tools' calls): %v", len(tables), tables)
	}
	for _, c := range []struct {
		name      string
		doc, rows []string
	}{
		{"self-call (selfCall rows)", tables[0], selfCalls},
		{"command (command rows)", tables[1], commands},
		{"local-tool (localTool rows)", tables[2], localTools},
	} {
		slices.Sort(c.doc)
		slices.Sort(c.rows)
		if !slices.Equal(c.doc, c.rows) {
			t.Errorf("node-self-calls.md's %s table = %v, want %v", c.name, c.doc, c.rows)
		}
	}

	raw, err = os.ReadFile(filepath.Join("..", "..", "setup", "config-defaults.md"))
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "| `SB_NODE_SELF_CALLS` |") {
			row = line
		}
	}
	if row == "" {
		t.Fatal("config-defaults.md has no SB_NODE_SELF_CALLS row")
	}
	for _, p := range commands {
		if !strings.HasPrefix(routePath(p), "/v1/cluster/internal/") && !strings.Contains(row, "`"+p+"`") {
			t.Errorf("config-defaults.md's SB_NODE_SELF_CALLS row does not name `%s`, a command the rule skips outside /v1/cluster/internal/", p)
		}
	}
}

// routePath is a pattern's path, without its method.
func routePath(p string) string {
	if _, path, ok := strings.Cut(p, " "); ok {
		return path
	}
	return p
}
