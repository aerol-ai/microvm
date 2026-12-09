package cluster

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestFSMOpsVersionGatesAreUnique: every feature gate claims a cluster
// version of its own. Two features on one number both turn on when the
// active version reaches it, and a member on a build with only one of them
// would apply the other's entries the old way. The gates are read from this
// package's source, so a new one is checked without being listed here.
func TestFSMOpsVersionGatesAreUnique(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	gates, problems := checkFSMOpsVersionGates(fset, files, fsmOpsVersion)
	if gates == 0 {
		t.Fatal("found no feature gates: the check no longer reads them")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// The check refuses each way a second feature could take a version
// unseen: another gate's name, a sum, brackets, a conversion, iota, a var,
// and a constant with another kind of name used where gates are used.
func TestFSMOpsVersionGateCheckRefusesHiddenVersions(t *testing.T) {
	const base = `package cluster
const fsmOpsVersion = 3
const (
	aFSMOpsVersion = 1
	bFSMOpsVersion = 2
	cFSMOpsVersion = 3
	CFSMOpsVersion = cFSMOpsVersion
)
func (c *Cluster) gated(min int) error { return c.raftServersSupport(min, "x") }
func (c *Cluster) uses() { c.raftServersSupport(cFSMOpsVersion, "c"); _ = c.fsm.activeFVValue() >= bFSMOpsVersion }
`
	for _, tc := range []struct {
		name, extra, want string
	}{
		{"a clean set", "", ""},
		{"an alias of another gate", "const fooFSMOpsVersion = cFSMOpsVersion", "shares cFSMOpsVersion's version"},
		{"a sum", "const fooFSMOpsVersion = 2 + 1", "plain number"},
		{"brackets", "const fooFSMOpsVersion = (3)", "plain number"},
		{"a conversion", "const fooFSMOpsVersion = int(3)", "plain number"},
		{"iota", "const (\n\tzFSMOpsVersion = iota\n\tfooFSMOpsVersion\n)", "plain number"},
		{"a var", "var fooFSMOpsVersion = 3", "a var"},
		{"a second gate on one number", "const fooFSMOpsVersion = 3", "claimed by cFSMOpsVersion, fooFSMOpsVersion"},
		{"a version above the build's", "const fooFSMOpsVersion = 4", "outside 1..3"},
		{"a name of another kind in a gate call", "const moveAudit = 3\nfunc (c *Cluster) m() error { return c.raftServersSupport(moveAudit, \"m\") }", "moveAudit is used as a feature gate"},
		{"a name of another kind against the active version", "const moveAudit = 3\nfunc (f *placementFSM) m() bool { return f.activeFVValue() >= moveAudit }", "moveAudit is used as a feature gate"},
		{"a local copy of the active version", "const moveAudit = 3\nfunc (f *placementFSM) m() bool { active := f.activeFVValue(); return active < moveAudit }", "moveAudit is used as a feature gate"},
		{"a number in a gate call", "func (c *Cluster) m() bool { return c.gossip.liveMembersAtLeast(3) }", "a number where a feature gate belongs"},
		{"a number against the active version", "func (f *placementFSM) m() bool { return f.activeFVValue() >= 3 }", "a number where a feature gate belongs"},
		{"a gate declared in a function", "func m() { const fooFSMOpsVersion = 3; _ = fooFSMOpsVersion }", "at package level"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "gates.go", base+tc.extra+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			_, problems := checkFSMOpsVersionGates(fset, []*ast.File{f}, 3)
			got := strings.Join(problems, "\n")
			if tc.want == "" {
				if got != "" {
					t.Fatalf("a clean set got problems:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("problems = %q, want one with %q", got, tc.want)
			}
		})
	}
}

// fsmOpsVersionGateAliases are the gates allowed to name another gate,
// other than an exported copy: they are the same feature under a second
// name. destroyAtFSMOpsVersion is the token-port record (destroy_at_gate.go).
var fsmOpsVersionGateAliases = map[string]bool{"destroyAtFSMOpsVersion": true}

// fsmOpsVersionGateChecks take a gate's version as their first argument.
var fsmOpsVersionGateChecks = map[string]bool{
	"raftServersSupport": true, "raftServersRunAtLeast": true, "liveMembersAtLeast": true, "membersBelow": true,
}

// checkFSMOpsVersionGates reads the feature gates out of files: constants
// whose name ends in FSMOpsVersion. It returns how many there are and what
// is wrong with them:
//
//   - each gate is a plain decimal number, or names another gate when it is
//     that gate's exported copy (only the first letter's case differs) or on
//     fsmOpsVersionGateAliases. Any other form (a sum, brackets, a
//     conversion, iota, a var) can hide a second claim on a version.
//   - every version from 1 to build has exactly one gate, and none is above
//     build.
//   - where a version is checked (the first argument of a gate check, or a
//     comparison with the active version), the version is a gate, a
//     parameter or variable, or 0: a constant with another kind of name, or
//     a number, would be a gate this check does not see.
func checkFSMOpsVersionGates(fset *token.FileSet, files []*ast.File, build int) (int, []string) {
	var problems []string
	add := func(pos token.Pos, format string, args ...any) {
		problems = append(problems, fset.Position(pos).String()+": "+fmt.Sprintf(format, args...))
	}
	isGateName := func(name string) bool {
		return name != "fsmOpsVersion" && strings.HasSuffix(name, "FSMOpsVersion")
	}
	type gate struct {
		value ast.Expr
		pos   token.Pos
	}
	gates := map[string]gate{}
	consts := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, id := range vs.Names {
					if gd.Tok == token.CONST {
						consts[id.Name] = true
					}
					if !isGateName(id.Name) {
						continue
					}
					if gd.Tok == token.VAR {
						add(id.Pos(), "%s is a var: a feature gate must be a constant", id.Name)
						continue
					}
					var v ast.Expr
					if i < len(vs.Values) {
						v = vs.Values[i]
					}
					gates[id.Name] = gate{value: v, pos: id.Pos()}
				}
			}
		}
		// A gate in a function body is out of this check's sight.
		ast.Inspect(f, func(n ast.Node) bool {
			fd, ok := n.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				return true
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if gd, ok := n.(*ast.GenDecl); ok && gd.Tok == token.CONST {
					for _, spec := range gd.Specs {
						for _, id := range spec.(*ast.ValueSpec).Names {
							consts[id.Name] = true
							if isGateName(id.Name) {
								add(id.Pos(), "%s: declare feature gates at package level", id.Name)
							}
						}
					}
				}
				return true
			})
			return false
		})
	}

	owners := map[int][]string{}
	for name, g := range gates {
		switch v := g.value.(type) {
		case *ast.BasicLit:
			n, err := strconv.Atoi(v.Value)
			if v.Kind != token.INT || err != nil {
				add(g.pos, "%s = %s: write the version as a plain number", name, v.Value)
				continue
			}
			owners[n] = append(owners[n], name)
		case *ast.Ident:
			target, ok := gates[v.Name]
			switch {
			case !ok:
				add(g.pos, "%s = %s: write the version as a plain number, or name the gate it is a copy of", name, v.Name)
			case !exportedCopy(name, v.Name) && !fsmOpsVersionGateAliases[name]:
				add(g.pos, "%s = %s shares %s's version: give it a number of its own", name, v.Name, v.Name)
			default:
				if _, isNumber := target.value.(*ast.BasicLit); !isNumber {
					add(g.pos, "%s = %s: name a gate that is a number", name, v.Name)
				}
			}
		case nil:
			add(g.pos, "%s has no value of its own (iota or a repeated line): write the version as a plain number", name)
		default:
			add(g.pos, "%s = %s: write the version as a plain number", name, types.ExprString(v))
		}
	}
	for v, names := range owners {
		sort.Strings(names)
		if len(names) > 1 {
			add(gates[names[0]].pos, "cluster version %d is claimed by %s: give each feature its own version", v, strings.Join(names, ", "))
		}
		if v < 1 || v > build {
			add(gates[names[0]].pos, "%s = %d is outside 1..%d, the build's version", strings.Join(names, ", "), v, build)
		}
	}
	for v := 1; v <= build && len(gates) > 0; v++ {
		if len(owners[v]) == 0 {
			problems = append(problems, fmt.Sprintf("cluster version %d has no feature gate: fsmOpsVersion moved without one", v))
		}
	}

	// Where versions are checked.
	checkArg := func(e ast.Expr, zeroOK bool) {
		switch v := e.(type) {
		case *ast.Ident:
			if consts[v.Name] && !isGateName(v.Name) && v.Name != "fsmOpsVersion" {
				add(v.Pos(), "%s is used as a feature gate: name it ...FSMOpsVersion so this check sees it", v.Name)
			}
		case *ast.BasicLit:
			if !(zeroOK && v.Value == "0") {
				add(v.Pos(), "%s: a number where a feature gate belongs", v.Value)
			}
		case *ast.SelectorExpr, *ast.CallExpr:
			// A field, or another reading of a version: checked where it is set.
		default:
			add(e.Pos(), "%s: use a feature gate", types.ExprString(e))
		}
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			active := map[string]bool{}
			isActive := func(e ast.Expr) bool {
				switch v := e.(type) {
				case *ast.CallExpr:
					if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
						return sel.Sel.Name == "activeFVValue" || sel.Sel.Name == "ActiveFSMOpsVersion"
					}
				case *ast.SelectorExpr:
					return v.Sel.Name == "FSMOpsVersion" || v.Sel.Name == "ActiveFV"
				case *ast.Ident:
					return active[v.Name]
				}
				return false
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range v.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(v.Rhs) && isActive(v.Rhs[i]) {
							active[id.Name] = true
						}
					}
				case *ast.CallExpr:
					name := ""
					switch fn := v.Fun.(type) {
					case *ast.Ident:
						name = fn.Name
					case *ast.SelectorExpr:
						name = fn.Sel.Name
					}
					if fsmOpsVersionGateChecks[name] && len(v.Args) > 0 {
						checkArg(v.Args[0], false)
					}
				case *ast.BinaryExpr:
					switch v.Op {
					case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
					default:
						return true
					}
					switch {
					case isActive(v.X) && !isActive(v.Y):
						checkArg(v.Y, true)
					case isActive(v.Y) && !isActive(v.X):
						checkArg(v.X, true)
					}
				}
				return true
			})
		}
	}
	sort.Strings(problems)
	return len(gates), problems
}

// exportedCopy reports whether a and b are one name, but for the case of
// the first letter.
func exportedCopy(a, b string) bool {
	return a != b && len(a) == len(b) && len(a) > 0 && strings.EqualFold(a[:1], b[:1]) && a[1:] == b[1:]
}
