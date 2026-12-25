package restorewire

import (
	"strings"
	"testing"
)

func TestParseRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, out, code, msg string
		ok                   bool
	}{
		{name: "the line alone", out: Line(ClusterID, "the backup is of cluster x, not y"), code: ClusterID, msg: "the backup is of cluster x, not y", ok: true},
		{name: "after other output", out: "restoring\nWARNING: x\n" + Line(BadArchive, "not a backup") + "\n", code: BadArchive, msg: "not a backup", ok: true},
		{name: "the last of two", out: Line(Checksum, "one") + "\n" + Line(NodeID, "two"), code: NodeID, msg: "two", ok: true},
		{name: "a code this build does not know", out: Line("SomethingNew", "why"), code: "SomethingNew", msg: "why", ok: true},
		{name: "a message with brackets", out: Line(Layout, "x (y): z"), code: Layout, msg: "x (y): z", ok: true},
		{name: "CRLF", out: Line(WALDirNotEmpty, "holds README") + "\r\n", code: WALDirNotEmpty, msg: "holds README", ok: true},
		{name: "an empty message", out: Line(NoNodeTLS, ""), code: NoNodeTLS, ok: true},
		{name: "no line", out: "sandboxd restore: open x: no such file\n"},
		{name: "nothing", out: ""},
		{name: "no code", out: "sandboxd restore: refused (): why"},
		{name: "not a code", out: "sandboxd restore: refused (a b): why"},
		{name: "no message part", out: "sandboxd restore: refused (BadArchive)"},
		{name: "a code too long", out: Line(strings.Repeat("A", 65), "why")},
		{name: "mid-line", out: "x " + Line(BadArchive, "why")},
	} {
		code, msg, ok := ParseRefusal(tc.out)
		if code != tc.code || msg != tc.msg || ok != tc.ok {
			t.Errorf("%s: (%q, %q, %v), want (%q, %q, %v)", tc.name, code, msg, ok, tc.code, tc.msg, tc.ok)
		}
	}
}

// Each code reads back as itself: the operator matches them by name.
func TestCodesReadBack(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Codes {
		if seen[c] {
			t.Errorf("%s is listed twice", c)
		}
		seen[c] = true
		if got, _, ok := ParseRefusal(Line(c, "why")); !ok || got != c {
			t.Errorf("%s reads back as %q (%v)", c, got, ok)
		}
	}
	if len(Codes) != 14 {
		t.Errorf("%d codes; a new one needs the operator's text and a runbook row (then change this count)", len(Codes))
	}
}
