package harness

import (
	"errors"
	"strings"
	"testing"
)

// UC-109's V8 mode check runs only on a paid node, so a bug in it would
// otherwise show up as a wrong verdict on AWS, or never: an empty answer
// counted as a pass changes nothing on a healthy node. These pin every
// verdict offline.
func TestCheckIsolateJitMode(t *testing.T) {
	boom := errors.New("exec-fetch: boom")
	cases := []struct {
		name        string
		wantJitless bool
		nodeValue   string
		answer      string
		fetchErr    error
		wantErr     string // "" = the row passes
	}{
		{"JIT row, no line on the node", false, "", "object", nil, ""},
		{"JIT row, an explicit false", false, "false", "object", nil, ""},
		{"jitless row", true, "true", "undefined", nil, ""},
		{"jitless row, value read like sandboxd (spaces, 1)", true, " 1 ", "undefined", nil, ""},

		// The setting never landed (line dropped, or the key misspelt so
		// UC-109's grep finds none): the node runs the JIT and answers
		// "object". Asking the node what to want made this a pass.
		{"jitless row, line missing on the node", true, "", "object", nil, "did not land"},
		{"jitless row, node set to false", true, "false", "object", nil, "did not land"},
		{"JIT row, node set to jitless", false, "true", "undefined", nil, "did not land"},
		{"jitless row, a value sandboxd cannot read", true, "yes", "object", nil, "not a value sandboxd can read"},
		{"JIT row, a value sandboxd cannot read", false, "yes", "object", nil, "not a value sandboxd can read"},

		// The setting landed but V8 did not get it (#2358), or the other way.
		{"jitless row, group still on the JIT", true, "true", "object", nil, `want "undefined"`},
		{"JIT row, group answers jitless", false, "", "undefined", nil, `want "object"`},
		{"JIT row, an answer that is no typeof", false, "", "jailed-ok", nil, `want "object"`},

		{"JIT row, empty answer", false, "", "", nil, "empty answer"},
		{"jitless row, empty answer", true, "true", "", nil, "empty answer"},
		{"JIT row, exec error", false, "", "", boom, "boom"},
		{"jitless row, exec error", true, "true", "", boom, "boom"},
		{"jitless row, exec error with an answer", true, "true", "undefined", boom, "boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckIsolateJitMode(tc.wantJitless, tc.nodeValue, tc.answer, tc.fetchErr)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("want a pass, got %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want a fail (%s), got a pass", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("fail reason = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
