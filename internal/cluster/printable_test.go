package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"unicode"
)

// Regression tests for the text rules in printable.go. The apply's rule
// (fixedPrintable) is a fixed deny list: a change to it is a change to
// the apply, which needs a new FSM gate (P3-29, P3-30).

// realNames are names a bank's users have. The apply and the routes take
// every one: an allow list of scripts would refuse some.
var realNames = map[string]string{
	"Vietnamese":            "Nguyễn Văn An",
	"Vietnamese, combining": "Nguye\u0302\u0303n", // e, then two combining marks (Mn)
	"Arabic":                "محمد عبد الله",
	"Hebrew":                "דָּוִד כֹּהֵן",
	"Devanagari":            "अर्जुन शर्मा",
	"Thai":                  "สมชาย ใจดี",
	"Chinese":               "王小明",
	"Japanese":              "山田 太郎",
	"Korean":                "김민준",
	"Greek":                 "Νίκος",
	"Cyrillic":              "Иван Петров",
	"Latin":                 "Zoë O'Brien-Müller",
	"principal id":          "oidc:corp:alice@example.com",
	"emoji":                 "alice \U0001F600",
}

func TestFixedPrintableTakesRealNames(t *testing.T) {
	for script, name := range realNames {
		if !fixedPrintable(name) {
			t.Errorf("%s: fixedPrintable(%q) = false", script, name)
		}
		if !SafeToPrint(name) {
			t.Errorf("%s: SafeToPrint(%q) = false", script, name)
		}
		if err := CheckSignedCreatedBy(name); err != nil {
			t.Errorf("%s: CheckSignedCreatedBy(%q) = %v", script, name, err)
		}
	}
}

// pinnedDenyRanges is fixedDenyRanges written out again. The two must
// match: an edit to the apply's list fails here, and needs a new FSM
// gate before this copy moves with it.
var pinnedDenyRanges = [...]struct{ lo, hi rune }{
	{0x0000, 0x001F}, {0x007F, 0x009F}, {0x00AD, 0x00AD}, {0x034F, 0x034F},
	{0x0600, 0x0605}, {0x061C, 0x061C}, {0x06DD, 0x06DD}, {0x070F, 0x070F},
	{0x0890, 0x0891}, {0x08E2, 0x08E2}, {0x115F, 0x1160}, {0x17B4, 0x17B5},
	{0x180B, 0x180F}, {0x200B, 0x200F}, {0x2028, 0x202E}, {0x2060, 0x206F},
	{0x3164, 0x3164}, {0xE000, 0xF8FF}, {0xFDD0, 0xFDEF}, {0xFE00, 0xFE0F},
	{0xFEFF, 0xFEFF}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFFB}, {0x110BD, 0x110BD},
	{0x110CD, 0x110CD}, {0x13430, 0x1343F}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
	{0xE0000, 0xE0FFF}, {0xF0000, 0x10FFFF},
}

// Each range's ends are refused, and the code points just outside are
// taken, unless they are a noncharacter, a surrogate or past U+10FFFF.
func TestFixedDenyRangesPinned(t *testing.T) {
	if fixedDenyRanges != pinnedDenyRanges {
		t.Fatal("fixedDenyRanges changed: the apply's text rule needs a new FSM gate (printable.go)")
	}
	outside := func(r rune) bool {
		return r >= 0 && r <= unicode.MaxRune && (r < 0xD800 || r > 0xDFFF) && r&0xFFFE != 0xFFFE
	}
	for _, rg := range fixedDenyRanges {
		for _, r := range []rune{rg.lo, rg.hi} {
			if !fixedDenied(r) || fixedPrintable(string(r)) {
				t.Errorf("U+%04X ends a denied range, but it is taken", r)
			}
		}
		for _, r := range []rune{rg.lo - 1, rg.hi + 1} {
			if outside(r) && (fixedDenied(r) || !fixedPrintable(string(r))) {
				t.Errorf("U+%04X is just outside a denied range, but it is refused", r)
			}
		}
	}
	// The noncharacters at the end of every plane, which fixedDenied
	// checks by arithmetic, and the code points just before them.
	for plane := rune(0); plane <= 0x10; plane++ {
		base := plane << 16
		if !fixedDenied(base|0xFFFE) || !fixedDenied(base|0xFFFF) {
			t.Errorf("U+%04X and U+%04X are noncharacters, but one is taken", base|0xFFFE, base|0xFFFF)
		}
		if plane < 0xF && fixedDenied(base|0xFFFD) {
			t.Errorf("U+%04X is refused", base|0xFFFD)
		}
	}
}

// Every code point this build's tables put in a denied class (Cc, Cf,
// Zl, Zp, Bidi_Control, the default-ignorables, variation selectors,
// noncharacters, private use) is in the fixed list, and the list holds
// nothing else. A Go bump whose Unicode adds such a code point fails
// here rather than leaving the apply silently taking what the route
// refuses. SafeToPrint refuses it before the log meanwhile; the apply's
// list takes it only behind a new FSM gate.
func TestFixedDenyCoversTheTables(t *testing.T) {
	missing, extra := 0, 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // surrogates: never in valid UTF-8
		}
		inTables, denied := unicode.In(r, printTables...), fixedDenied(r)
		switch {
		case inTables && !denied:
			if missing++; missing <= 10 {
				t.Errorf("U+%04X is in a denied class by this build's tables (Unicode %s), but the apply takes it", r, unicode.Version)
			}
		case denied && !inTables:
			if extra++; extra <= 10 {
				t.Errorf("U+%04X is refused by the apply, but in no denied class by this build's tables", r)
			}
		}
	}
	if missing+extra > 0 {
		t.Fatalf("%d code points the apply takes and the tables deny, %d the other way", missing, extra)
	}
}

// Single code points and byte strings, refused by the apply's rule and
// the routes' alike; and what the apply takes.
func TestFixedPrintable(t *testing.T) {
	for in, ok := range map[string]bool{
		"":                 true,
		"alice":            true,
		"alice\uFFFD":      true, // printable; JSON turns bad bytes into it before the apply
		"\u00A0\u3000":     true, // spaces other than U+0020 (Zs)
		"alice\xff":        false,
		"a\x9b":            false, // a lone CSI byte
		"\xc0\x80":         false, // overlong NUL
		"\xed\xa0\x80":     false, // a surrogate
		"\xf4\x90\x80\x80": false, // past U+10FFFF
		"alice\x1b[2J":     false,
		"a\u009bb":         false, // CSI as a C1 code point
		"a\u0085b":         false,
		"a\u00adb":         false,
		"a\u034fb":         false,
		"a\u061cb":         false,
		"a\u115fb":         false,
		"a\u17b4b":         false,
		"a\u180eb":         false,
		"a\u200bb":         false,
		"a\u200cb":         false,
		"a\u200db":         false,
		"a\u202eb":         false,
		"a\u2028b":         false,
		"a\u2029b":         false,
		"a\u2065b":         false, // reserved, default-ignorable
		"a\u2066b":         false,
		"a\u3164b":         false,
		"a\ue000b":         false,
		"a\ufdd0b":         false,
		"a\ufe0fb":         false,
		"a\ufeffb":         false,
		"a\uffa0b":         false,
		"a\ufff0b":         false,
		"a\ufff9b":         false,
		"a\ufffeb":         false,
		"a\U0001BCA0b":     false,
		"a\U0001D173b":     false,
		"a\U0001FFFFb":     false,
		"a\U000E0001b":     false,
		"a\U000E0041b":     false, // tag letter A
		"a\U000E0100b":     false, // variation selector 17
		"a\U000E0FFFb":     false,
		"a\U000F0000b":     false,
		"a\U0010FFFDb":     false,
	} {
		if got := fixedPrintable(in); got != ok {
			t.Errorf("fixedPrintable(%q) = %v, want %v", in, got, ok)
		}
		if got := SafeToPrint(in); got != ok {
			t.Errorf("SafeToPrint(%q) = %v, want %v", in, got, ok)
		}
	}
}

// The apply's rule for a signed record's created_by: its length, then
// fixedPrintable.
func TestCheckSignedCreatedBy(t *testing.T) {
	long := make([]byte, MaxSignedCreatedByLen+1)
	for i := range long {
		long[i] = 'a'
	}
	for in, ok := range map[string]bool{
		"oidc:corp:alice@example.com":        true,
		"عربي":                               true,
		string(long[:MaxSignedCreatedByLen]): true,
		string(long):                         false,
		"":                                   false,
		"alice\xff":                          false,
		"alice\u0085":                        false,
		"\ufeffalice":                        false,
		"alice\u2029":                        false,
		"alice\ufe0f":                        false,
	} {
		if err := CheckSignedCreatedBy(in); (err == nil) != ok {
			t.Errorf("CheckSignedCreatedBy(%q) = %v, want ok %v", in, err, ok)
		}
	}
}

// applyTextRoots are the applies that judge text a client sent, the
// sign-in restore, which runs the sign-in apply's check again, and the
// rule they share.
var applyTextRoots = []string{
	"applyPutAPITokenLocked", "CheckSignedCreatedBy",
	"applySignInProposalLocked", "applyApproveSignInLocked", "restoreSignInLocked",
}

// None of applyTextRoots, nor any function of this package they call,
// reads a Unicode table or calls SafeToPrint: Go's tables move with its
// release, and two builds in one cluster would then decide one entry two
// ways. It follows plain function calls from the roots through this
// package's source; a method or a func value is not followed.
func TestApplyTextRuleReadsNoTables(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				key := fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) == 1 {
					key = "." + key // a method: a root only, never followed by name
				}
				funcs[key] = fd
			}
		}
	}
	seen := map[string]bool{}
	var queue []string
	for _, root := range applyTextRoots {
		if funcs[root] == nil && funcs["."+root] == nil {
			t.Fatalf("no function or method %s in this package", root)
		}
		queue = append(queue, root, "."+root)
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		fd := funcs[name]
		if fd == nil || seen[name] {
			continue
		}
		seen[name] = true
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "unicode" {
					t.Errorf("%s: %s reads unicode.%s, and an apply reaches it", fset.Position(n.Pos()), fd.Name.Name, n.Sel.Name)
				}
			case *ast.Ident:
				if n.Name == "SafeToPrint" {
					t.Errorf("%s: %s uses SafeToPrint, and an apply reaches it", fset.Position(n.Pos()), fd.Name.Name)
				}
				queue = append(queue, n.Name)
			}
			return true
		})
	}
	for _, must := range []string{"fixedPrintable", "fixedDenied", "checkSignInProposal"} {
		if !seen[must] {
			t.Errorf("the walk never reached %s: it no longer follows the apply's text rule", must)
		}
	}
}
