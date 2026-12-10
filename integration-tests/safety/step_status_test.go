package safety

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The kind proofs report each check with a step helper that reads the
// check's $?. Bash expands a command's words left to right, and a $(...)
// sets $? when it runs. So in
//
//	grep -q 'rc=28' <<<"$out"; step "... $(date) ..." $? "$out"
//
// $? was date's exit, 0, and the step passed whatever grep said. Three
// steps in podmode.sh and podmode-warm.sh did this, and three in
// podmode-cluster.sh (fixed by #1612). An echo, a local or a plain
// assignment run between a check and its $? hides the check the same way.
//
// The three kind proofs now take the exit code first,
// "<check>; step $? <name> [why]", so $? is read before anything in the
// name runs. The check starts the step's line, so a reader sees which
// command the step reports. The tests below hold every shell script in the
// repo to the rule, and run the three steps with a failing check.

// shCmd is one command between two separators (";", a newline, "&&",
// "||", "|" or "&"), as the scanner sees it.
type shCmd struct {
	text    string // its source, comments left out
	line    int    // the line it starts on
	endLine int    // the line it ends on
	sep     string // the separator before it; "" when it starts a list
	prev    *shCmd // the command before it in the same list, or nil
	reads   []shRead
}

// shRead is one $? the command reads itself (not inside a $(...) it holds).
type shRead struct {
	line     int
	afterSub bool // a command substitution ran earlier in the same command
}

type shLexer struct {
	src      string
	i, line  int
	heredocs []shHeredoc // started on this line; their bodies follow it
	cmds     []*shCmd
}

type shHeredoc struct {
	tag       string
	stripTabs bool
}

// shSeg is the command being read.
type shSeg struct {
	start, end, line int
	sub              bool
	reads            []shRead
}

// lexShell splits a script into commands and finds the $? (and ${?}) each
// one reads. It knows quotes, escapes, comments, $(...), backquotes, ${...},
// $((...)), process substitution and here-documents (it skips their
// bodies). It does not know a case pattern's ")" inside a $(...); no
// script here has one outside quotes. Text in single quotes or in a
// here-document is not read: it is run by another program, if at all.
func lexShell(src string) []*shCmd {
	lx := &shLexer{src: src, line: 1}
	lx.list(0, false)
	return lx.cmds
}

func (lx *shLexer) adv() {
	if lx.i < len(lx.src) {
		if lx.src[lx.i] == '\n' {
			lx.line++
		}
		lx.i++
	}
}

func (lx *shLexer) at(prefix string) bool { return strings.HasPrefix(lx.src[lx.i:], prefix) }

// list reads commands up to end: 0 for the end of the script, ')' for a
// $(...) or process substitution, '`' for a backquoted command. When
// subBefore is set, a substitution ran earlier in the command holding this
// one, so a $? in the first command here reads it too.
func (lx *shLexer) list(end byte, subBefore bool) {
	s := lx.src
	var prev *shCmd
	sep := ""
	seg := &shSeg{start: lx.i, end: -1, line: lx.line, sub: subBefore}
	parens := 0
	cut := func(next string) {
		stop := lx.i
		if seg.end >= 0 {
			stop = seg.end
		}
		if text := strings.TrimSpace(s[seg.start:stop]); text != "" {
			c := &shCmd{text: text, line: seg.line, endLine: lx.line, sep: sep, prev: prev, reads: seg.reads}
			lx.cmds = append(lx.cmds, c)
			prev = c
			sep = next
		} else if next != "\n" || (sep != "&&" && sep != "||" && sep != "|") {
			// A newline after && or || continues the command.
			sep = next
		}
	}
	begin := func() { seg = &shSeg{start: lx.i, end: -1, line: lx.line} }
	for lx.i < len(s) {
		c := s[lx.i]
		switch {
		case c == '\\':
			lx.adv()
			lx.adv()
		case c == '\'':
			lx.adv()
			for lx.i < len(s) && s[lx.i] != '\'' {
				lx.adv()
			}
			lx.adv()
		case c == '"':
			lx.adv()
			lx.dquote(seg)
		case c == '`':
			if end == '`' {
				cut("")
				lx.adv()
				return
			}
			lx.adv()
			lx.list('`', seg.sub)
			seg.sub = true
		case c == '$':
			lx.dollar(seg, false)
		case c == '#' && (lx.i == 0 || strings.IndexByte(" \t\n;&|()<>", s[lx.i-1]) >= 0):
			if strings.TrimSpace(s[seg.start:lx.i]) == "" {
				for lx.i < len(s) && s[lx.i] != '\n' {
					lx.i++
				}
				seg.start = lx.i
			} else {
				seg.end = lx.i
				for lx.i < len(s) && s[lx.i] != '\n' {
					lx.i++
				}
			}
		case c == '\n':
			cut("\n")
			lx.adv()
			lx.bodies()
			begin()
		case c == ';':
			cut(";")
			lx.adv()
			begin()
		case lx.at("&&"), lx.at("||"):
			cut(s[lx.i : lx.i+2])
			lx.i += 2
			begin()
		case c == '&' && lx.i > 0 && (s[lx.i-1] == '>' || s[lx.i-1] == '<'), lx.at("&>"):
			lx.adv() // a redirection: 2>&1, >&2, &>file
		case c == '&', c == '|':
			cut(string(c))
			lx.adv()
			if lx.at("&") {
				lx.adv() // |&
			}
			begin()
		case c == '(':
			parens++
			lx.adv()
		case c == ')':
			if end == ')' && parens == 0 {
				cut("")
				lx.adv()
				return
			}
			if parens > 0 {
				parens--
			}
			lx.adv()
		case lx.at("<<<"):
			lx.i += 3
		case lx.at("<<"):
			lx.i += 2
			lx.heredocTag()
		case lx.at("<("), lx.at(">("):
			// Process substitution runs beside the command and leaves
			// $? alone.
			lx.i += 2
			lx.list(')', seg.sub)
		default:
			lx.adv()
		}
	}
	cut("")
}

func (lx *shLexer) dquote(seg *shSeg) {
	s := lx.src
	for lx.i < len(s) {
		switch s[lx.i] {
		case '\\':
			lx.adv()
			lx.adv()
		case '"':
			lx.adv()
			return
		case '$':
			lx.dollar(seg, true)
		case '`':
			lx.adv()
			lx.list('`', seg.sub)
			seg.sub = true
		default:
			lx.adv()
		}
	}
}

func (lx *shLexer) dollar(seg *shSeg, inQuotes bool) {
	s := lx.src
	switch {
	case lx.at("$?"):
		seg.reads = append(seg.reads, shRead{line: lx.line, afterSub: seg.sub})
		lx.i += 2
	case lx.at("$(("):
		lx.i += 3
		lx.arith(seg)
	case lx.at("$("):
		lx.i += 2
		lx.list(')', seg.sub)
		seg.sub = true
	case lx.at("${?"):
		// ${?} is $? too; param reads the rest of it.
		seg.reads = append(seg.reads, shRead{line: lx.line, afterSub: seg.sub})
		lx.i += 2
		lx.param(seg, inQuotes)
	case lx.at("${"):
		lx.i += 2
		lx.param(seg, inQuotes)
	case lx.at("$'") && !inQuotes:
		lx.i += 2
		for lx.i < len(s) && s[lx.i] != '\'' {
			if s[lx.i] == '\\' {
				lx.adv()
			}
			lx.adv()
		}
		lx.adv()
	default:
		lx.adv()
	}
}

// param reads a ${...} up to its closing brace.
func (lx *shLexer) param(seg *shSeg, inQuotes bool) {
	s := lx.src
	depth := 0
	for lx.i < len(s) {
		switch c := s[lx.i]; {
		case c == '\\':
			lx.adv()
			lx.adv()
		case c == '\'' && !inQuotes:
			lx.adv()
			for lx.i < len(s) && s[lx.i] != '\'' {
				lx.adv()
			}
			lx.adv()
		case c == '"':
			lx.adv()
			lx.dquote(seg)
		case c == '$':
			lx.dollar(seg, inQuotes)
		case c == '`':
			lx.adv()
			lx.list('`', seg.sub)
			seg.sub = true
		case c == '{':
			depth++
			lx.adv()
		case c == '}':
			lx.adv()
			if depth == 0 {
				return
			}
			depth--
		default:
			lx.adv()
		}
	}
}

// arith reads a $((...)) up to its closing "))". A $(...) inside it is
// still a command substitution.
func (lx *shLexer) arith(seg *shSeg) {
	s := lx.src
	depth := 0
	for lx.i < len(s) {
		switch c := s[lx.i]; {
		case c == '$':
			lx.dollar(seg, true)
		case c == '`':
			lx.adv()
			lx.list('`', seg.sub)
			seg.sub = true
		case c == '"':
			lx.adv()
			lx.dquote(seg)
		case c == '(':
			depth++
			lx.adv()
		case c == ')':
			lx.adv()
			if depth == 0 {
				lx.adv() // the second ")"
				return
			}
			depth--
		default:
			lx.adv()
		}
	}
}

// heredocTag reads the word after "<<" or "<<-" and queues the body that
// starts on the next line.
func (lx *shLexer) heredocTag() {
	s := lx.src
	h := shHeredoc{}
	if lx.at("-") {
		h.stripTabs = true
		lx.i++
	}
	for lx.i < len(s) && (s[lx.i] == ' ' || s[lx.i] == '\t') {
		lx.i++
	}
	start := lx.i
	for lx.i < len(s) && strings.IndexByte(" \t\n;&|<>()", s[lx.i]) < 0 {
		lx.i++
	}
	h.tag = strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(s[start:lx.i])
	if h.tag != "" {
		lx.heredocs = append(lx.heredocs, h)
	}
}

// bodies skips the bodies of the here-documents started on the line just
// ended.
func (lx *shLexer) bodies() {
	for _, h := range lx.heredocs {
		for lx.i < len(lx.src) {
			nl := strings.IndexByte(lx.src[lx.i:], '\n')
			line := lx.src[lx.i:]
			if nl >= 0 {
				line = lx.src[lx.i : lx.i+nl]
			}
			if h.stripTabs {
				line = strings.TrimLeft(line, "\t")
			}
			if nl < 0 {
				lx.i = len(lx.src)
			} else {
				lx.i += nl + 1
				lx.line++
			}
			if line == h.tag {
				break
			}
		}
	}
	lx.heredocs = nil
}

// shWords splits a command into words, keeping quoted text in one word.
// Good enough for the first words of a command; it does not expand
// anything.
func shWords(text string) []string {
	var words []string
	var cur strings.Builder
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(text) {
				i++
				cur.WriteByte(text[i])
			}
		case c == '\'' || c == '"':
			quote = c
			cur.WriteByte(c)
		case c == '\\' && i+1 < len(text):
			cur.WriteByte(c)
			i++
			cur.WriteByte(text[i])
		case c == ' ' || c == '\t' || c == '\n':
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}

// cmdWords drops the keywords and braces that open a block body, so the
// first word left is the command that runs.
func cmdWords(text string) []string {
	w := shWords(text)
	for len(w) > 0 {
		switch w[0] {
		case "then", "do", "else", "{", "(", "!", "if", "while", "until":
			w = w[1:]
			continue
		}
		break
	}
	return w
}

var shAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=`)

// setsItsOwnStatus reports whether a command's exit says nothing about the
// check before it: a builtin that exits 0, or plain assignments with no
// command substitution (an assignment from $(...) exits with it, so that
// one is a check).
func setsItsOwnStatus(text string) (string, bool) {
	w := cmdWords(text)
	if len(w) == 0 {
		return "", false
	}
	switch w[0] {
	case "echo", "printf", "say", "log", "info", "warn", "note", "local", "declare", "typeset",
		"readonly", "export", "sleep", "true", ":", "cd", "set", "shift", "unset":
		return w[0], true
	}
	if strings.Contains(text, "$(") || strings.Contains(text, "`") {
		return "", false
	}
	for _, word := range w {
		if !shAssignment.MatchString(word) {
			return "", false
		}
	}
	return "an assignment", true
}

// rcFirstStep finds a step helper that takes the exit code first.
var rcFirstStep = regexp.MustCompile(`(?m)^step\(\) \{ if \[\[ "\$1" == 0 \]\]`)

// stepFirstArg is what else may come first in a call to that helper: a
// fixed 0 or 1, or a variable that holds an exit code.
var stepFirstArg = regexp.MustCompile(`^(0|1|"?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"?)$`)

// statusWord reports whether a word is a read of $?: $? or ${?}, quoted or
// not.
func statusWord(w string) bool {
	switch strings.Trim(w, `"`) {
	case "$?", "${?}":
		return true
	}
	return false
}

func firstWord(text string) string {
	if w := shWords(text); len(w) > 0 {
		return w[0]
	}
	return ""
}

// compoundEnd names the compound command a command closes (fi, done, esac,
// "}", or a subshell's ")"), or "".
func compoundEnd(text string) string {
	switch w := firstWord(text); w {
	case "fi", "done", "esac", "}":
		return w
	}
	if strings.HasSuffix(text, ")") && !strings.Contains(text, "(") {
		return ")"
	}
	return ""
}

// stepCheckProblem says why a "step $?" may not report its check, or ""
// when it does. The check is the command just before the step, after ";"
// on the same line, with any commands joined to it by &&, || or |. It must
// be the first thing on its line (a then, do, else, "{" or "(" in front of
// it is fine), so no other command runs between it and the step. It must
// not close a compound command: that exits with whatever ran last inside
// it, or 0. And the step must not open a then, do or else branch, where $?
// is the condition's.
func stepCheckProblem(c *shCmd) string {
	switch w := firstWord(c.text); w {
	case "then", "do", "else":
		return "step $? opens a " + w + " branch: there $? is the condition's, so the step does not report a check"
	}
	p := c.prev
	if c.sep != ";" || p == nil || p.endLine != c.line {
		return `write the check and "step $?" on one line, joined by ";"`
	}
	if end := compoundEnd(p.text); end != "" {
		return "step $? right after " + end + ": a compound command exits with what ran last inside it, which need not be the check; put the check itself before the step"
	}
	head := p
	for head.prev != nil && (head.sep == "&&" || head.sep == "||" || head.sep == "|") {
		head = head.prev
	}
	w := firstWord(head.text)
	opensBody := w == "then" || w == "do" || w == "else" || w == "{" || strings.HasPrefix(w, "(")
	if head.prev != nil && head.prev.endLine >= head.line && !opensBody {
		return `more than one command comes before "step $?" on its line, and step $? reads only the last; leave the check alone there (also on the line: ` + head.prev.text + `)`
	}
	return ""
}

type stepViolation struct {
	line int
	cmd  string
	why  string
}

// stepStatusViolations returns every place in a script that reads $? from
// something other than the check before it. A command that breaks the
// first two rules is not also held to the step rule: one reason is enough.
func stepStatusViolations(src string) []stepViolation {
	var out []stepViolation
	rcFirst := rcFirstStep.MatchString(src)
	for _, c := range lexShell(src) {
		before := len(out)
		for _, r := range c.reads {
			if r.afterSub {
				out = append(out, stepViolation{r.line, c.text, "reads $? after a $(...) earlier in the same command, so it gets that exit, not the check's"})
			}
		}
		if len(c.reads) > 0 && (c.sep == ";" || c.sep == "\n") && c.prev != nil {
			w := shWords(c.text)
			// The else and elif branches read the if's condition, not the
			// then branch written just before them. A function body's
			// first $? reads its caller's status.
			opensBlock := len(w) > 0 && (w[0] == "else" || w[0] == "elif" || w[0] == "function" ||
				strings.Contains(c.text, "() {"))
			if what, ok := setsItsOwnStatus(c.prev.text); ok && !opensBlock {
				out = append(out, stepViolation{c.line, c.text, "reads $? right after " + what + ", which sets $? itself"})
			}
		}
		if !rcFirst || len(out) > before {
			continue
		}
		w := cmdWords(c.text)
		if len(w) == 0 || w[0] != "step" {
			continue
		}
		if len(w) < 2 || !(statusWord(w[1]) || stepFirstArg.MatchString(w[1])) {
			out = append(out, stepViolation{c.line, c.text, "step takes the exit code first: <check>; step $? <name> [why]"})
			continue
		}
		if statusWord(w[1]) {
			if why := stepCheckProblem(c); why != "" {
				out = append(out, stepViolation{c.line, c.text, why})
			}
		}
	}
	return out
}

// repoShellScripts returns every .sh file in the repo, relative to its
// root. It skips dependency folders, build output and the .claude folder
// (other worktrees live there).
func repoShellScripts(t *testing.T, root string) []string {
	t.Helper()
	var scripts []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() && p != root {
			if name == "node_modules" || name == "target" || name == "vendor" || name == "reports" ||
				(strings.HasPrefix(name, ".") && name != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(name, ".sh") {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			scripts = append(scripts, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return scripts
}

func TestStepReadsItsChecksStatus(t *testing.T) {
	root := filepath.Join("..", "..")
	scripts := repoShellScripts(t, root)
	if len(scripts) < 50 {
		t.Fatalf("found %d shell scripts; this guard would pass having checked almost nothing", len(scripts))
	}
	rcFirst := map[string]bool{}
	for _, rel := range scripts {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		rcFirst[rel] = rcFirstStep.Match(raw)
		for _, v := range stepStatusViolations(string(raw)) {
			t.Errorf("%s:%d: %s\n\t%s", rel, v.line, v.why, v.cmd)
		}
	}
	// The step order is what the rule holds the kind proofs to; if a
	// helper moved or changed shape, the step checks above silently
	// stopped for that script.
	for _, rel := range []string{"integration-tests/k8s/podmode.sh", "integration-tests/k8s/podmode-warm.sh", "integration-tests/k8s/podmode-cluster.sh"} {
		if !rcFirst[rel] {
			t.Errorf("%s: no step() that takes the exit code first; the step checks did not run on it", rel)
		}
	}
}

func TestStepStatusScanner(t *testing.T) {
	const rcFirstHelper = `step() { if [[ "$1" == 0 ]]; then echo "PASS $2"; else echo "FAIL $2: ${3:-}"; failed=1; fi; }` + "\n"
	cases := []struct {
		name string
		src  string
		want []int // the lines that break the rule
	}{
		{"sub in the name, then $?", `false; f "x $(true)" $?`, []int{1}},
		{"$? first", `false; f $? "x $(true)"`, nil},
		{"sub inside arithmetic", `false; f "$(( $(date +%s) - t0 ))" $?`, []int{1}},
		{"arithmetic alone", `false; f "$((1 + 2)) ms" $?`, nil},
		{"backquotes", "false; f \"`date`\" $?", []int{1}},
		{"sub in ${...}", `false; f "${x:-$(true)}" $?`, []int{1}},
		{"; inside ${...}", `false; f "${x//;/,}" $?`, nil},
		{"single quotes", `false; f '$(true) $?'`, nil},
		{"escaped", `false; f "\$(true)" $?; g "\$?"`, nil},
		{"comment", "false; f $? # $(true) $?\n# f \"$(x)\" $?", nil},
		{"${?} after a sub", `false; f "x $(true)" ${?}`, []int{1}},
		{"${?} in quotes after a sub", `false; f "x $(true) ${?}"`, []int{1}},
		{"${?} first", `false; f ${?} "x $(true)"`, nil},
		{"sub in an earlier command", "x=$(false); f $?", nil},
		{"assignment from a sub, then $?", "x=$(false)\nrc=$?", nil},
		{"nested", `f "$(g "$(h)" $?)"`, []int{1}},
		{"second sub reads the first", `f "$(true)" "$(echo $?)"`, []int{1}},
		{"redirections are not separators", "false 2>&1; f \"$(true)\" $? >&2", []int{1}},
		{"process substitution leaves $? alone", "diff <(a) <(b) $?", nil},
		{"here-doc body skipped", "cat <<'EOF'\nit's \"odd $(x) $?\nEOF\nfalse; f \"$(true)\" $?", []int{4}},
		{"here-doc with tabs", "cat <<-EOF\n\t$(x) $?\n\tEOF\nok", nil},
		{"here-string", `grep -q x <<<"$out"; f $? "$(y)"`, nil},
		{"echo between", "false\necho hi\nrc=$?", []int{3}},
		{"local between", "false; local x; rc=$?", []int{1}},
		{"local from a sub masks it", "local x=$(false)\nrc=$?", []int{2}},
		{"plain assignment between", "false; t=5; rc=$?", []int{1}},
		{"env prefix is a command", "false; FOO=1 cmd; rc=$?", nil},
		{"&& then ||", `false && echo ok || echo "no $?"`, nil},
		{"else reads the condition", "if false; then echo a; else echo \"rc $?\"; fi", nil},
		{"echo inside then", "if a; then\n  b\n  echo x\n  rc=$?\nfi", []int{4}},
		{"function body", "echo hi\nf() { local rc=$?; }", nil},
		{"$? in a trap string", `trap 'rc=$?; echo "$(date) $rc"' EXIT`, nil},
		{"remote command", `run "$id" "curl x; echo rc=\$?"`, nil},
		{"old step order in an old script", "false\nstep \"x\" $? \"y\"", nil},
		{"old step order", rcFirstHelper + `false; step "x" $?`, []int{2}},
		{"step on its own line", rcFirstHelper + "false\nstep $? x", []int{3}},
		{"step after &&", rcFirstHelper + "false && step $? x", []int{2}},
		{"step after echo", rcFirstHelper + "false; echo x; step $? y", []int{2}},
		{"step after a multi-line check", rcFirstHelper + "python3 -c '\nimport sys\nsys.exit(1)' x; step $? y", nil},
		{"step forms", rcFirstHelper + "false; step $? \"a $(b)\" \"$c\"\nstep 0 x\nstep 1 x y\nstep \"$rc\" x\nstep $rc x\n{ step 1 x; exit 1; }", nil},
		{"step ${?}", rcFirstHelper + "false; step ${?} x\nfalse; step \"$?\" y", nil},
		{"old step order with ${?}", rcFirstHelper + `false; step "x $(y)" ${?}`, []int{2}},
		// The check must start the step's line and be the command the step
		// reads.
		{"a command between the check and step", rcFirstHelper + "grep -q x f; rm -f f; step $? y", []int{2}},
		{"a command between, across a line continuation", rcFirstHelper + "grep -q x f; rm \\\n  -f f; step $? y", []int{3}},
		{"check in a { } with an echo last", rcFirstHelper + "{ grep -q x f; echo hi; }; step $? y", []int{2}},
		{"if ! check; then echo; fi; step", rcFirstHelper + "if ! grep -q x f; then echo no; fi; step $? y", []int{2}},
		{"a loop's done, then step", rcFirstHelper + "until grep -q x f; do\n  sleep 1\ndone; step $? y", []int{4}},
		{"case ... esac, then step", rcFirstHelper + "case \"$out\" in *x*) : ;; *) echo no ;; esac; step $? y", []int{2}},
		{"check ends a subshell", rcFirstHelper + "( cd d; grep -q x f ); step $? y", []int{2}},
		{"step opens a then branch", rcFirstHelper + "if grep -q x f; then step $? y; fi", []int{2}},
		{"step opens an else branch", rcFirstHelper + "if grep -q x f; then :; else step $? y; fi", []int{2}},
		{"step opens a do branch", rcFirstHelper + "while grep -q x f; do step $? y; done", []int{2}},
		{"check is a chain", rcFirstHelper + "grep -q a f && ! grep -q b f || false; step $? y", nil},
		{"check is a pipeline", rcFirstHelper + "k get x | grep -q y; step $? z", nil},
		{"check starts a then branch", rcFirstHelper + "if a; then grep -q x f; step $? y; fi", nil},
		{"check starts a { }", rcFirstHelper + "a || { grep -q x f; step $? y; }", nil},
		{"a loop, then the check on its own line", rcFirstHelper + "until grep -q x f; do sleep 1; done\ngrep -q x f; step $? y", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []int
			for _, v := range stepStatusViolations(tc.src) {
				got = append(got, v.line)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("violations on lines %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}

// stepBlock returns a script's step() line and the lines from the nearest
// line at or above the step that holds check, through the step itself.
func stepBlock(t *testing.T, script, check, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "k8s", script))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	def, at := "", -1
	for i, l := range lines {
		if strings.HasPrefix(l, "step() {") {
			def = l
		}
		if at < 0 && strings.Contains(l, name) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			at = i
		}
	}
	if def == "" || at < 0 {
		t.Fatalf("%s: no step() or no step %q", script, name)
	}
	from := at
	for from >= 0 && !strings.Contains(lines[from], check) {
		from--
	}
	if from < 0 || at-from > 3 {
		t.Fatalf("%s: check %q is not just above step %q", script, check, name)
	}
	return def + "\n" + strings.Join(lines[from:at+1], "\n")
}

// The three steps that read the wrong $?, run with a failing check and a
// passing one. With the bug, the failing check printed PASS.
func TestStepsFailWhenTheirCheckFails(t *testing.T) {
	cases := []struct {
		name, script, check, step, stubs, want string
	}{
		{"direct egress is not dropped", "podmode.sh", "grep -q 'rc=28'", "direct egress past the proxy",
			`now_ms() { echo 9000; }; t0=1000; out='curl: (7) Failed to connect rc=7'`,
			"FAIL direct egress past the proxy, even to an allowed host, is dropped by the NetworkPolicy (8000 ms, timed out)"},
		{"direct egress times out", "podmode.sh", "grep -q 'rc=28'", "direct egress past the proxy",
			`now_ms() { echo 9000; }; t0=1000; out='curl: (28) timed out rc=28'`,
			"PASS direct egress past the proxy"},
		{"create misses the pool", "podmode-warm.sh", "desc=hit", "is served from parked pod",
			`wid=sb-1; wpod=aerolvm-park-0; warm_ms=12; out='{}'; timing='server-timing: kubepod_pool;dur=3;desc=miss'`,
			"FAIL create sb-1 is served from parked pod aerolvm-park-0 (12 ms; kubepod_pool;dur=3;desc=miss)"},
		{"create lands on a new pod", "podmode-warm.sh", "desc=hit", "is served from parked pod",
			`wid=sb-1; wpod=aerolvm-sb-1; warm_ms=12; out='{}'; timing='server-timing: kubepod_pool;dur=3;desc=hit'`,
			"FAIL create sb-1 is served from parked pod aerolvm-sb-1"},
		{"create is served from the pool", "podmode-warm.sh", "desc=hit", "is served from parked pod",
			`wid=sb-1; wpod=aerolvm-park-0; warm_ms=12; out='{}'; timing='server-timing: kubepod_pool;dur=3;desc=hit'`,
			"PASS create sb-1 is served from parked pod aerolvm-park-0"},
		{"rules lost after a gateway restart", "podmode-warm.sh", `grep -q 'code=200' <<<"$out"`, "after a gateway restart",
			`gw_before=0; gw_restarts() { echo 1; }; out='code=403'`,
			"FAIL after a gateway restart (restarts 0 -> 1) the warm sandbox's rules hold again: code=403"},
		{"rules hold after a gateway restart", "podmode-warm.sh", `grep -q 'code=200' <<<"$out"`, "after a gateway restart",
			`gw_before=0; gw_restarts() { echo 1; }; out='code=200'`,
			"PASS after a gateway restart (restarts 0 -> 1)"},
		// The latency loop's wait for parked pods ended in "|| true", so a
		// wait that timed out was never reported (CI run 48459318616).
		{"the pool fell behind a warm create", "podmode-warm.sh", `[[ -z "$short" ]]`, "ready parked pods before each warm create",
			`depth=1; short=' 3'`,
			"FAIL the pool held 1 ready parked pods before each warm create: not before create(s) 3"},
		{"the pool kept up with every warm create", "podmode-warm.sh", `[[ -z "$short" ]]`, "ready parked pods before each warm create",
			`depth=1; short=''`,
			"PASS the pool held 1 ready parked pods before each warm create"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prog := "failed=0\n" + tc.stubs + "\n" + stepBlock(t, tc.script, tc.check, tc.step) + "\necho \"failed=$failed\"\n"
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "bash", "-c", prog).CombinedOutput()
			if err != nil {
				t.Fatalf("bash: %v\n%s", err, out)
			}
			wantFailed := "failed=0"
			if strings.HasPrefix(tc.want, "FAIL") {
				wantFailed = "failed=1"
			}
			if !strings.Contains(string(out), tc.want) || !strings.Contains(string(out), wantFailed) {
				t.Errorf("got\n%s\nwant a line starting %q and %s\nran:\n%s", out, tc.want, wantFailed, prog)
			}
		})
	}
}
