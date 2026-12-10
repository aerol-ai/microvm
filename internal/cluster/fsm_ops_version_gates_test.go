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

// The check refuses each form below that could let a second feature take
// a version unseen. It does not see every form: checkFSMOpsVersionGates
// lists the ones it misses.
func TestFSMOpsVersionGateCheckRefusesHiddenVersions(t *testing.T) {
	const base = `package cluster
const fsmOpsVersion = 3
const (
	aFSMOpsVersion = 1
	tokenPortFSMOpsVersion = 2
	cFSMOpsVersion = 3
	CFSMOpsVersion = cFSMOpsVersion
)
func (c *Cluster) gated(min int) error { return c.raftServersSupport(min, "x") }
func (c *Cluster) uses() { c.raftServersSupport(cFSMOpsVersion, "c"); _ = c.fsm.activeFVValue() >= tokenPortFSMOpsVersion }
func record(active int) bool { if active < aFSMOpsVersion { return false }; return active == 0 || active >= int(cFSMOpsVersion) }
func (p placementFilter) old(v int) bool { return p.activeFV > 0 && v < p.activeFV }
`
	for _, tc := range []struct {
		name, extra, want string
	}{
		{"a clean set", "", ""},
		{"an alias of another gate", "const fooFSMOpsVersion = cFSMOpsVersion", "shares cFSMOpsVersion's version"},
		{"the listed alias, on its own gate", "const destroyAtFSMOpsVersion = tokenPortFSMOpsVersion", ""},
		{"the listed alias, on another gate", "const destroyAtFSMOpsVersion = cFSMOpsVersion", "shares cFSMOpsVersion's version"},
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
		{"a var copy of the active version", "func (f *placementFSM) m() bool { var active = f.activeFVValue(); return active >= 3 }", "a number where a feature gate belongs"},
		{"a number in a gate call", "func (c *Cluster) m() bool { return c.gossip.liveMembersAtLeast(3) }", "a number where a feature gate belongs"},
		{"a number in the control-plane gate call", "func (c *Cluster) m() bool { return c.gossip.controlPlaneAtLeast(3) }", "a number where a feature gate belongs"},
		{"a number against the active version", "func (f *placementFSM) m() bool { return f.activeFVValue() >= 3 }", "a number where a feature gate belongs"},
		{"a gate declared in a function", "func m() { const fooFSMOpsVersion = 3; _ = fooFSMOpsVersion }", "at package level"},
		// A name compared with a gate carries a version in that function.
		{"a parameter compared with a gate, then with a number", "func check(active int) bool { if active < aFSMOpsVersion { return false }; return active >= 3 }", "a number where a feature gate belongs"},
		{"a parameter compared with a gate, then with a name of another kind", "const moveAudit = 3\nfunc check(active int) bool { return active >= aFSMOpsVersion && active < moveAudit }", "moveAudit is used as a feature gate"},
		{"a variable compared with a gate, then with a number", "func (c *Cluster) m() bool { target := c.lowest(); if target < aFSMOpsVersion { return false }; return target <= 3 }", "a number where a feature gate belongs"},
		{"a field compared with a gate, then with a number", "func m(g gate) bool { return g.Version >= aFSMOpsVersion || g.Version == 3 }", "a number where a feature gate belongs"},
		// A local compared with a version holds one too, whatever the order:
		// reconcileActiveVersion's target, whose one gate comparison is
		// the line a second feature would change.
		{"the only gate comparison replaced by a number", "func (c *Cluster) m() { cur := c.fsm.activeFVValue(); target := c.lowest(); if target <= cur { return }; if target < 14 { return } }", "14: a number where a feature gate belongs"},
		{"the only gate comparison replaced, before the version comparison", "const moveAudit = 3\nfunc (c *Cluster) m() { target := c.lowest(); if target < moveAudit { return }; cur := c.fsm.activeFVValue(); if target <= cur { return } }", "moveAudit is used as a feature gate"},
		{"a local compared with a local that holds a version", "var moveAudit = 3\nfunc (c *Cluster) m(min int) bool { v := c.fsm.activeFVValue(); return min <= v && min >= moveAudit }", "moveAudit is a package var used as a feature gate"},
		{"a chain of locals that holds a version only at its end", "func (f *placementFSM) m(a, b int) bool { if a < 14 { return false }; if a <= b { return false }; return b <= f.activeFVValue() }", "14: a number where a feature gate belongs"},
		// The mark is on one variable: another of the same name holds nothing,
		// and a closure that uses the variable itself still marks it.
		{"a range variable of one name in two loops", "func (f *placementFSM) m(xs, ys []int) bool { for _, v := range xs { if v < f.activeFVValue() { return false } }; for _, v := range ys { if v > 10 { return true } }; return false }", ""},
		{"a parameter of one name in two closures", "func (f *placementFSM) m() { a := func(n int) bool { return n >= f.activeFVValue() }; b := func(n int) bool { return n > 10 }; _, _ = a, b }", ""},
		{"a variable hidden in a block by one that holds a version", "func (f *placementFSM) m(n int) bool { if n > 10 { return true }; { n := f.activeFVValue(); _ = n < aFSMOpsVersion }; return false }", ""},
		{"a parameter compared with a gate in a closure, then with a number", "func check(active int) bool { ok := func() bool { return active >= aFSMOpsVersion }(); return ok && active >= 3 }", "a number where a feature gate belongs"},
		{"a converted number in a gate call", "func (c *Cluster) m() error { return c.raftServersSupport(int(3), \"m\") }", "a number where a feature gate belongs"},
		{"a converted number against the active version", "func (f *placementFSM) m() bool { return f.activeFVValue() >= int64((3)) }", "a number where a feature gate belongs"},
		{"a converted active version", "func (f *placementFSM) m() bool { return int64(f.activeFVValue()) >= 3 }", "a number where a feature gate belongs"},
		{"a converted name of another kind", "const moveAudit = 3\nfunc (f *placementFSM) m() bool { return f.activeFVValue() >= uint32(moveAudit) }", "moveAudit is used as a feature gate"},
		{"an activeFV field in lower case", "func (p placementFilter) m() bool { return p.activeFV >= 3 }", "a number where a feature gate belongs"},
		{"a package var in a gate call", "var moveAudit = 3\nfunc (c *Cluster) m() error { return c.raftServersSupport(moveAudit, \"m\") }", "moveAudit is a package var used as a feature gate"},
		{"a package var against the active version", "var moveAudit = 3\nfunc (f *placementFSM) m() bool { return f.activeFVValue() >= moveAudit }", "moveAudit is a package var used as a feature gate"},
		{"a parameter named like a package var", "var moveAudit = 3\nfunc (c *Cluster) m(moveAudit int) error { return c.raftServersSupport(moveAudit, \"m\") }", ""},
		{"a local named like a package var", "var moveAudit = 3\nfunc (f *placementFSM) m() bool { moveAudit := f.min(); return f.activeFVValue() >= moveAudit }", ""},
		// A local hides a package-level name only in its own scope.
		{"a local of that name in another block", "var moveAudit = 3\nfunc (c *Cluster) m(ok bool) error { if ok { moveAudit := 1; _ = moveAudit }; return c.raftServersSupport(moveAudit, \"m\") }", "moveAudit is a package var used as a feature gate"},
		{"a local of that name after the use", "var moveAudit = 3\nfunc (c *Cluster) m() error { err := c.raftServersSupport(moveAudit, \"m\"); moveAudit := 1; _ = moveAudit; return err }", "moveAudit is a package var used as a feature gate"},
		{"a closure parameter of that name", "var moveAudit = 3\nfunc (c *Cluster) m() error { f := func(moveAudit int) int { return moveAudit }; _ = f; return c.raftServersSupport(moveAudit, \"m\") }", "moveAudit is a package var used as a feature gate"},
		{"a range variable of that name", "var moveAudit = 3\nfunc (c *Cluster) m(xs []int) error { for _, moveAudit := range xs { _ = moveAudit }; return c.raftServersSupport(moveAudit, \"m\") }", "moveAudit is a package var used as a feature gate"},
		{"a constant of another kind, a local of that name in another block", "const moveAudit = 3\nfunc (f *placementFSM) m(ok bool) bool { if ok { var moveAudit = 1; _ = moveAudit }; return f.activeFVValue() >= moveAudit }", "moveAudit is used as a feature gate"},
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
// other than an exported copy, each with the one gate it may name: the same
// feature under a second name. destroyAtFSMOpsVersion is the token-port
// record (destroy_at_gate.go).
var fsmOpsVersionGateAliases = map[string]string{"destroyAtFSMOpsVersion": "tokenPortFSMOpsVersion"}

// fsmOpsVersionGateChecks take a gate's version as their first argument.
var fsmOpsVersionGateChecks = map[string]bool{
	"raftServersSupport": true, "raftServersRunAtLeast": true, "liveMembersAtLeast": true, "membersBelow": true, "controlPlaneAtLeast": true,
}

// fsmOpsVersionConversions are the types a one-argument conversion of a
// version may name; the check reads through them.
var fsmOpsVersionConversions = map[string]bool{
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
}

// checkFSMOpsVersionGates reads the feature gates out of files: constants
// whose name ends in FSMOpsVersion. It returns how many there are and what
// is wrong with them:
//
//   - each gate is a plain decimal number, or names another gate when it is
//     that gate's exported copy (only the first letter's case differs) or
//     the one gate fsmOpsVersionGateAliases lists for it. Any other form (a
//     sum, brackets, a conversion, iota, a var) can hide a second claim on a
//     version.
//   - every version from 1 to build has exactly one gate, and none is above
//     build.
//   - where a version is checked, the version is a gate, a parameter or
//     local variable (in the scope where it is used), a field, a call, or
//     0. A constant with another kind of name, a package-level var, or a
//     number would be a gate this check does not see. A version is checked
//     in the first argument of a gate check (fsmOpsVersionGateChecks), and
//     in a comparison with a version: activeFVValue() or
//     ActiveFSMOpsVersion(), a field named FSMOpsVersion or activeFV (any
//     case), or a name that holds a version in that function. A name holds
//     one when the function compares it with a gate (a parameter such as
//     checkConfidentialRecord's active, a variable, or a field), sets it
//     from a version, or, for a local, compares it with a version (as
//     reconcileActiveVersion's target with cur). The mark is on one
//     variable, not on its name: another variable of the same name, in
//     another loop, closure or block, holds no version through it. Both
//     sides are read through brackets and one-argument integer conversions
//     (int(27)).
//
// Known limits: forms this check does not see, so a review must.
//
//   - a switch on a version (switch f.activeFVValue() { case 27: }).
//   - a constant from another package (f.activeFVValue() >= pkg.V): a
//     selector reads as a field.
//   - a helper that wraps a gate check, called with a number (gated(27)
//     where gated passes its parameter to raftServersSupport), and a new
//     gate check missing from fsmOpsVersionGateChecks (a function that
//     compares members' versions with its argument belongs there).
//   - a version passed to a function that compares it with nothing that
//     holds a version: a parameter holds one only through its own
//     function's comparisons and assignments.
//   - sums on a version (f.activeFVValue()-1 >= 26), a local set to a
//     number and then checked (v := 27; c.raftServersSupport(v, ...)), and
//     a gate check taken as a method value (check := c.raftServersSupport).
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
	vars := map[string]bool{}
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
					} else {
						vars[id.Name] = true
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
			case !exportedCopy(name, v.Name) && fsmOpsVersionGateAliases[name] != v.Name:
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
	unconvert := func(e ast.Expr) ast.Expr {
		for {
			switch v := e.(type) {
			case *ast.ParenExpr:
				e = v.X
			case *ast.CallExpr:
				fn, ok := v.Fun.(*ast.Ident)
				if !ok || !fsmOpsVersionConversions[fn.Name] || len(v.Args) != 1 {
					return e
				}
				e = v.Args[0]
			default:
				return e
			}
		}
	}
	// nameOf keys a name for the version carriers: a variable by its name and
	// where the parser found it declared, so two variables of one name (two
	// loops' v, two closures' n, a variable and one that hides it in a block)
	// are two carriers; a field by "." and its name (whatever it is a field
	// of); any other name by its name.
	nameOf := func(e ast.Expr) string {
		switch v := unconvert(e).(type) {
		case *ast.Ident:
			if v.Obj != nil && v.Obj.Kind == ast.Var {
				return v.Name + "@" + strconv.Itoa(int(v.Obj.Pos()))
			}
			return v.Name
		case *ast.SelectorExpr:
			return "." + v.Sel.Name
		}
		return ""
	}
	isGate := func(e ast.Expr) bool {
		id, ok := unconvert(e).(*ast.Ident)
		return ok && isGateName(id.Name)
	}
	isComparison := func(op token.Token) bool {
		switch op {
		case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
			return true
		}
		return false
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			// isLocal reports whether id is a variable of this function where
			// it is used: the parser resolves each name to the declaration in
			// its scope, so a package-level name is the package's everywhere
			// a local of the same name does not hide it.
			isLocal := func(id *ast.Ident) bool {
				return id.Obj != nil && id.Obj.Kind == ast.Var && fd.Pos() <= id.Obj.Pos() && id.Obj.Pos() < fd.End()
			}
			// carriers are the names that hold a version here, keyed by
			// nameOf: a name compared with a gate, a name set from a
			// version, and a local compared with a version. They are found
			// to a fixed point before anything is checked, so the order of
			// the source does not matter, and a name whose one gate
			// comparison was replaced still holds a version through its
			// other comparisons.
			carriers := map[string]bool{}
			changed := true
			mark := func(name string) {
				// A name like a gate's is never a carrier, whatever
				// declaration nameOf put after its "@".
				bare, _, _ := strings.Cut(strings.TrimPrefix(name, "."), "@")
				if name != "" && !isGateName(bare) && !carriers[name] {
					carriers[name] = true
					changed = true
				}
			}
			isVersion := func(e ast.Expr) bool {
				switch v := unconvert(e).(type) {
				case *ast.CallExpr:
					if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
						return sel.Sel.Name == "activeFVValue" || sel.Sel.Name == "ActiveFSMOpsVersion"
					}
				case *ast.SelectorExpr:
					return v.Sel.Name == "FSMOpsVersion" || strings.EqualFold(v.Sel.Name, "activeFV") || carriers["."+v.Sel.Name]
				case *ast.Ident:
					return carriers[nameOf(v)]
				}
				return false
			}
			for changed {
				changed = false
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch v := n.(type) {
					case *ast.AssignStmt:
						if len(v.Lhs) == len(v.Rhs) {
							for i, lhs := range v.Lhs {
								if isVersion(v.Rhs[i]) {
									mark(nameOf(lhs))
								}
							}
						}
					case *ast.ValueSpec:
						if len(v.Names) == len(v.Values) {
							for i, id := range v.Names {
								if isVersion(v.Values[i]) {
									mark(nameOf(id))
								}
							}
						}
					case *ast.BinaryExpr:
						if !isComparison(v.Op) {
							break
						}
						for _, side := range [][2]ast.Expr{{v.X, v.Y}, {v.Y, v.X}} {
							switch {
							case isGate(side[1]):
								mark(nameOf(side[0]))
							case isVersion(side[1]):
								if id, ok := unconvert(side[0]).(*ast.Ident); ok && isLocal(id) {
									mark(nameOf(id))
								}
							}
						}
					}
					return true
				})
			}
			checkArg := func(e ast.Expr, zeroOK bool) {
				switch v := unconvert(e).(type) {
				case *ast.Ident:
					switch {
					case isLocal(v) || isGateName(v.Name) || v.Name == "fsmOpsVersion":
					case consts[v.Name]:
						add(v.Pos(), "%s is used as a feature gate: name it ...FSMOpsVersion so this check sees it", v.Name)
					case vars[v.Name]:
						add(v.Pos(), "%s is a package var used as a feature gate: make it a ...FSMOpsVersion constant", v.Name)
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
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch v := n.(type) {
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
					if !isComparison(v.Op) {
						return true
					}
					switch {
					case isVersion(v.X) && !isVersion(v.Y):
						checkArg(v.Y, true)
					case isVersion(v.Y) && !isVersion(v.X):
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
