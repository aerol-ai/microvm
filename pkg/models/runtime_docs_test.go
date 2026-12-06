package models

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// The "What each one can do" table on docs/src/content/docs/choose-isolation.mdx
// is the runtime table, written out for readers. It is kept by hand, so this
// test reads it back and fails when any row, cell or column differs from
// RuntimeTable (plans/security-gaps-m1-m4.md §11: the API, the errors and
// the docs come from one table). Change a row in runtime_features.go and
// the docs page in the same commit; the failure prints the row to paste.

const (
	chooseIsolationPage = "choose-isolation.mdx"
	runtimeTableStart   = "{/* runtime-table:start */}"
	runtimeTableEnd     = "{/* runtime-table:end */}"
)

// runtimeDocsColumns is the table's header, in RuntimeInfo's field order.
var runtimeDocsColumns = []string{"`runtime`", "Isolation", "Backend", "Snapshots", "Pause", "Moves", "Warm pool", "Confidential", "Limits"}

// runtimeDocsRow is how the docs write one row of the table.
func runtimeDocsRow(entry RuntimeListEntry, reserved bool) []string {
	name := "`" + entry.Name + "`"
	if reserved {
		name += " (reserved)"
	}
	confidential := "no"
	if entry.Features.Confidential {
		confidential = "yes, on confidential nodes"
	}
	return []string{
		name,
		"`" + entry.Isolation + "`",
		docsCode(entry.Backend),
		docsYesNo(entry.Features.Snapshots),
		docsYesNo(entry.Features.Pause),
		"`" + entry.Features.Moves + "`",
		"`" + entry.Features.WarmPool + "`",
		confidential,
		docsLimits(entry.Limits),
	}
}

func docsCode(s string) string {
	if s == "" {
		return "-"
	}
	return "`" + s + "`"
}

func docsYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// docsLimits names each limit by its API field, so a reader can match the
// cell to what runtimes.list() returns.
// It walks the struct by reflection, so a limit added to RuntimeLimits and
// set on a row shows up here, and the docs must list it, with no edit to
// this test.
func docsLimits(l *RuntimeLimits) string {
	if l == nil {
		return "-"
	}
	var parts []string
	v := reflect.ValueOf(*l)
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		if !v.Field(i).IsZero() {
			parts = append(parts, fmt.Sprintf("`%s`: %v", name, v.Field(i).Interface()))
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

// runtimeDocsFields is how many fields RuntimeInfo and RuntimeFeatures have
// now; each one is a column above (Reserved is the name cell's mark). A new
// field fails TestChooseIsolationTableMatchesRuntimeTable until it gets a
// column here and on the page.
var runtimeDocsFields = map[reflect.Type]int{
	reflect.TypeFor[RuntimeInfo]():     6,
	reflect.TypeFor[RuntimeFeatures](): 5,
}

// wantRuntimeDocsRows is the table the docs must show: every row, in the
// table's order. Confidential is what GET /v1/runtimes says once a node runs
// confidential guests (MarkConfidential), since no row sets it itself.
func wantRuntimeDocsRows() [][]string {
	list := ListRuntimes(nil, false)
	list.MarkConfidential(true)
	rows := RuntimeTable()
	out := make([][]string, len(rows))
	for i, row := range rows {
		out[i] = runtimeDocsRow(list.Runtimes[i], row.Reserved)
	}
	return out
}

// readRuntimeDocsTable returns the header and rows of the marked table in
// page: every "| … |" line between the markers but the separator.
func readRuntimeDocsTable(page string) (header []string, rows [][]string, ok bool) {
	start := strings.Index(page, runtimeTableStart)
	end := strings.Index(page, runtimeTableEnd)
	if start < 0 || end < start {
		return nil, nil, false
	}
	var lines [][]string
	for _, line := range strings.Split(page[start+len(runtimeTableStart):end], "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if strings.Trim(strings.Join(cells, ""), "-: ") == "" {
			continue // the |---|---| separator
		}
		lines = append(lines, cells)
	}
	if len(lines) == 0 {
		return nil, nil, true
	}
	return lines[0], lines[1:], true
}

func docsRowLine(cells []string) string {
	return "| " + strings.Join(cells, " | ") + " |"
}

func TestChooseIsolationTableMatchesRuntimeTable(t *testing.T) {
	for typ, want := range runtimeDocsFields {
		if got := typ.NumField(); got != want {
			t.Fatalf("%s has %d fields, the docs table covers %d: add a column for the new one (runtimeDocsRow, runtimeDocsColumns and %s)", typ.Name(), got, want, chooseIsolationPage)
		}
	}
	path := filepath.Join("..", "..", "docs", "src", "content", "docs", chooseIsolationPage)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	header, rows, ok := readRuntimeDocsTable(string(raw))
	if !ok {
		t.Fatalf("%s has no %s ... %s block around its runtime table", chooseIsolationPage, runtimeTableStart, runtimeTableEnd)
	}
	if docsRowLine(header) != docsRowLine(runtimeDocsColumns) {
		t.Fatalf("%s: the runtime table's header is\n  %s\nwant\n  %s", chooseIsolationPage, docsRowLine(header), docsRowLine(runtimeDocsColumns))
	}
	want := wantRuntimeDocsRows()
	if len(rows) != len(want) {
		var lines []string
		for _, w := range want {
			lines = append(lines, docsRowLine(w))
		}
		t.Fatalf("%s: the runtime table has %d rows, the code has %d. Want, in this order:\n%s", chooseIsolationPage, len(rows), len(want), strings.Join(lines, "\n"))
	}
	for i := range want {
		if got := docsRowLine(rows[i]); got != docsRowLine(want[i]) {
			t.Errorf("%s: runtime table row %d is\n  %s\nthe code (pkg/models runtimeTable) says\n  %s", chooseIsolationPage, i+1, got, docsRowLine(want[i]))
		}
	}
}

// CI runs the Go tests only when a go_main path changes. The page must be
// one, or a docs-only edit to its table would merge without this check.
func TestChooseIsolationPageTriggersGoTests(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "test.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "\n            go_main:\n")
	if start < 0 {
		t.Fatal("test.yml has no go_main filter")
	}
	block := text[start+1:]
	if next := regexp.MustCompile(`\n            [a-z_]+:\n`).FindStringIndex(block[1:]); next != nil {
		block = block[:next[0]+1]
	}
	// A whole line, so a commented-out entry does not count.
	line := regexp.MustCompile(`(?m)^\s+- 'docs/src/content/docs/` + regexp.QuoteMeta(chooseIsolationPage) + `'\s*$`)
	if !line.MatchString(block) {
		t.Fatalf("test.yml's go_main filter lacks - 'docs/src/content/docs/%s': an edit to the page's runtime table would skip this check", chooseIsolationPage)
	}
}

// The reader: what counts as a row, a missing block, and an empty one.
func TestReadRuntimeDocsTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		page   string
		ok     bool
		header string
		rows   int
	}{
		{name: "no markers", page: "| a | b |\n|---|---|\n| 1 | 2 |\n"},
		{name: "end before start", page: runtimeTableEnd + "\n" + runtimeTableStart + "\n"},
		{name: "empty block", page: runtimeTableStart + "\ntext\n" + runtimeTableEnd, ok: true},
		{name: "table", ok: true, header: "| a | b |", rows: 2,
			page: "| out | side |\n" + runtimeTableStart + "\n\n| a | b |\n|:---|---:|\n| 1 | 2 |\n| 3 | 4 |\n\n" + runtimeTableEnd + "\n| x | y |\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header, rows, ok := readRuntimeDocsTable(tc.page)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if tc.header != "" && docsRowLine(header) != tc.header {
				t.Fatalf("header = %q, want %q", docsRowLine(header), tc.header)
			}
			if len(rows) != tc.rows {
				t.Fatalf("rows = %v, want %d", rows, tc.rows)
			}
		})
	}
}

// How a row is written: the reserved mark, an empty backend, both limits.
func TestRuntimeDocsRow(t *testing.T) {
	got := runtimeDocsRow(RuntimeListEntry{Name: "x", Isolation: IsolationWasm,
		Features: RuntimeFeatures{Snapshots: true, Moves: MovesDisk, WarmPool: WarmPoolKindNone, Confidential: true},
		Limits:   &RuntimeLimits{MinMemoryMB: 2, MaxCheckpointMemoryMB: 4}}, true)
	want := "| `x` (reserved) | `wasm` | - | yes | no | `disk` | `none` | yes, on confidential nodes | `min_memory_mb`: 2, `max_checkpoint_memory_mb`: 4 |"
	if docsRowLine(got) != want {
		t.Fatalf("row = %s\nwant  %s", docsRowLine(got), want)
	}
	if docsLimits(&RuntimeLimits{}) != "-" || docsLimits(nil) != "-" {
		t.Fatal("a runtime with no limits should show -")
	}
}
