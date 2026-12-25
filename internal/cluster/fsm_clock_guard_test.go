package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// skipRealRaftUnderSkew skips a test that starts a real Raft node in a
// -tags fsmskew build. Real entries always carry the leader's AppendedAt,
// so the skew (fsm_clock_skew.go) cannot change such a test; skipping it
// keeps the CI step to the FSM-level tests, which build entries by hand.
// Every test function or helper that calls New or setupRaft calls this
// first (TestRealRaftTestsSkipUnderSkew); a package cluster_test file
// calls SkipRealRaftUnderSkewForTest (export_test.go).
func skipRealRaftUnderSkew(t testing.TB) {
	t.Helper()
	if fsmClockSkewBuild() {
		t.Skip("fsmskew: real Raft entries carry AppendedAt, so the skew cannot change this test")
	}
}

// TestFSMClockSkewOnlyInTheTaggedBuild: a normal build moves no FSM's
// clock. A -tags fsmskew build gives two FSMs built one after the other
// different skews, each from 0 to 4 s.
func TestFSMClockSkewOnlyInTheTaggedBuild(t *testing.T) {
	a, b := newPlacementFSM(), newPlacementFSM()
	if !fsmClockSkewBuild() {
		if a.localClockSkew != 0 || b.localClockSkew != 0 {
			t.Fatalf("a normal build moved an FSM's clock: %d, %d", a.localClockSkew, b.localClockSkew)
		}
		return
	}
	for _, f := range []*placementFSM{a, b} {
		if f.localClockSkew < 0 || f.localClockSkew > 4 {
			t.Fatalf("skew %d, want 0 to 4 s", f.localClockSkew)
		}
	}
	if a.localClockSkew == b.localClockSkew {
		t.Fatalf("two FSMs built one after the other share skew %d", a.localClockSkew)
	}
}

// firstCall is where body first calls one of the functions in names, as a
// plain identifier (New) or from package cluster_test (cluster.New), or
// token.NoPos. A selector on anything else, such as errors.New, is not one.
func firstCall(body ast.Node, names ...string) token.Pos {
	first := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch f := c.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			if pkg, ok := f.X.(*ast.Ident); ok && pkg.Name == "cluster" {
				name = f.Sel.Name
			}
		}
		if slices.Contains(names, name) && (first == token.NoPos || c.Pos() < first) {
			first = c.Pos()
		}
		return true
	})
	return first
}

func parsePackageFiles(t *testing.T, keep func(name string) bool) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, name := range names {
		if !keep(name) {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
	}
	if len(files) == 0 {
		t.Fatal("no files parsed")
	}
	return fset, files
}

// realRaftWithoutSkip names every function, and every function literal in
// a package-level var, that starts a real cluster (New, or cluster.New
// from package cluster_test) or Raft node (setupRaft) before it calls
// skipRealRaftUnderSkew (or SkipRealRaftUnderSkewForTest).
func realRaftWithoutSkip(fset *token.FileSet, files []*ast.File) []string {
	var missing []string
	check := func(name string, at token.Pos, body ast.Node) {
		start := firstCall(body, "New", "setupRaft")
		if start == token.NoPos {
			return
		}
		if skip := firstCall(body, "skipRealRaftUnderSkew", "SkipRealRaftUnderSkewForTest"); skip == token.NoPos || skip > start {
			missing = append(missing, fset.Position(at).String()+" "+name)
		}
	}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					check(d.Name.Name, d.Pos(), d.Body)
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, v := range vs.Values {
						name := "var"
						if i < len(vs.Names) {
							name = "var " + vs.Names[i].Name
						}
						ast.Inspect(v, func(n ast.Node) bool {
							if lit, ok := n.(*ast.FuncLit); ok {
								check(name, lit.Pos(), lit.Body)
								return false
							}
							return true
						})
					}
				}
			}
		}
	}
	sort.Strings(missing)
	return missing
}

func TestRealRaftWithoutSkipFindsEachForm(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"New with no skip", "func TestX(t *testing.T) { New(cfg, nil, nil) }", true},
		{"setupRaft with no skip", "func h(t *testing.T) { setupRaft(c, f, l) }", true},
		{"the skip after New", "func TestX(t *testing.T) { New(cfg, nil, nil); skipRealRaftUnderSkew(t) }", true},
		{"the skip first", "func TestX(t *testing.T) { skipRealRaftUnderSkew(t); New(cfg, nil, nil) }", false},
		{"cluster.New from package cluster_test", "func TestX(t *testing.T) { cluster.New(cfg, nil, nil) }", true},
		{"cluster.New after the exported skip", "func TestX(t *testing.T) { cluster.SkipRealRaftUnderSkewForTest(t); cluster.New(cfg, nil, nil) }", false},
		{"a closure in a package-level var", "var start = func(t *testing.T) { New(cfg, nil, nil) }", true},
		{"a closure in a package-level var, skip first", "var start = func(t *testing.T) { skipRealRaftUnderSkew(t); New(cfg, nil, nil) }", false},
		{"another package's New", "func TestX(t *testing.T) { errors.New(\"x\") }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x_test.go", "package cluster\n"+tc.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(realRaftWithoutSkip(fset, []*ast.File{f})) > 0; got != tc.want {
				t.Fatalf("flagged = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRealRaftTestsSkipUnderSkew (#2217): every test function, helper or
// package-level closure that starts a real cluster (New, cluster.New) or
// Raft node (setupRaft) skips under -tags fsmskew, and skips before it
// starts one. A new one that does not would add its run time to the
// fsmskew CI step for nothing.
func TestRealRaftTestsSkipUnderSkew(t *testing.T) {
	fset, files := parsePackageFiles(t, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
	var all []*ast.File
	for _, f := range files {
		all = append(all, f)
	}
	if missing := realRaftWithoutSkip(fset, all); len(missing) > 0 {
		t.Fatalf("these start a real Raft node without calling skipRealRaftUnderSkew(t) first:\n%s", strings.Join(missing, "\n"))
	}
}

// fsmClockReadAllowed lists the functions apply can reach that may read
// the clock, and how many reads each holds. None of these reads decides
// state.
var fsmClockReadAllowed = map[string]int{
	// The one sanctioned read: the fallback for an entry with no
	// AppendedAt (only a hand-built entry in a test).
	"applyNow": 1,
	// Starts the apply-latency metric (recordFSMApply); never reaches state.
	"placementFSM.Apply": 1,
	// Ends the apply-latency metric.
	"recordFSMApply": 1,
	// The restore-duration metric (recordSnapshotRestore).
	"placementFSM.Restore": 2,
	// The persist-duration metric (recordSnapshotPersist).
	"fsmSnapshot.Persist": 2,
}

// clockRead names time.Now, time.Since or time.Until in e.
func clockRead(e ast.Expr) (string, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "time" || (sel.Sel.Name != "Now" && sel.Sel.Name != "Since" && sel.Sel.Name != "Until") {
		return "", false
	}
	return "time." + sel.Sel.Name, true
}

// TestFSMApplyReadsNoClock (#2217): apply decides from the entry's time
// (applyNow), never from the applying server's clock, or servers and
// replays disagree. The fsmskew step moves only applyNow's fallback, so it
// cannot see a direct read; this test is the guard for that path.
//
// It starts from every method of placementFSM and fsmSnapshot and every
// function in an fsm*.go file except the methods of Cluster and Agent.
// Those run before an entry is proposed (on the leader, or on a node
// that asks the leader), and may stamp the entry with the clock.
// From there it follows each call it can name without type checking: a
// package function, a function literal in a package-level var, a method
// on the receiver, and a method on one of the receiver's fields
// (f.changes.record). So a helper in another file that apply calls, such
// as decideRollout in rollout_state.go, is covered too. In each function
// it reaches, a clock read is a call (time.Now()) or the function used as
// a value (clk := time.Now). A package-level var set to one of them fails
// wherever it is used.
//
// What it cannot see, since it reads names, not types: a call through an
// interface (f.recoveryStore.Put reaches no implementation), a method
// promoted from an embedded field, a call on a map or slice element, a
// method value passed as an argument, another package's code, and a time
// package imported under another name. None of these reads the clock
// today (the #2225 review matched every clock-reading method against the
// calls the walk cannot follow).
func TestFSMApplyReadsNoClock(t *testing.T) {
	fset, files := parsePackageFiles(t, func(name string) bool { return !strings.HasSuffix(name, "_test.go") })
	decls := map[string]*ast.FuncDecl{}
	lits := map[string]*ast.FuncLit{}        // package-level var -> its function literal
	fields := map[string]map[string]string{} // struct -> field -> its named type
	var roots, bad []string
	for name, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				m := map[string]string{}
				for _, fl := range st.Fields.List {
					if id, ok := derefIdent(fl.Type); ok {
						for _, fn := range fl.Names {
							m[fn.Name] = id
						}
					}
				}
				fields[ts.Name.Name] = m
			}
			return true
		})
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
				for _, spec := range g.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, v := range vs.Values {
						if i >= len(vs.Names) {
							continue
						}
						if lit, ok := v.(*ast.FuncLit); ok {
							lits[vs.Names[i].Name] = lit
						}
						if what, ok := clockRead(ast.Unparen(v)); ok {
							bad = append(bad, "var "+vs.Names[i].Name+" = "+what+" at "+fset.Position(v.Pos()).String())
						}
					}
				}
			}
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key, recv := fn.Name.Name, ""
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				if id, ok := derefIdent(fn.Recv.List[0].Type); ok {
					recv = id
					key = recv + "." + key
				}
			}
			decls[key] = fn
			if recv == "placementFSM" || recv == "fsmSnapshot" || (strings.HasPrefix(name, "fsm") && recv != "Cluster" && recv != "Agent") {
				roots = append(roots, key)
			}
		}
	}
	bodyOf := func(key string) *ast.BlockStmt {
		if fn, ok := decls[key]; ok {
			return fn.Body
		}
		if lit, ok := lits[key]; ok {
			return lit.Body
		}
		return nil
	}
	reach := map[string]bool{}
	var walk func(key string)
	walk = func(key string) {
		body := bodyOf(key)
		if body == nil || reach[key] {
			return
		}
		reach[key] = true
		recvVar, recvType := "", ""
		if fn, ok := decls[key]; ok && fn.Recv != nil && len(fn.Recv.List[0].Names) == 1 {
			recvVar, recvType = fn.Recv.List[0].Names[0].Name, strings.SplitN(key, ".", 2)[0]
		}
		ast.Inspect(body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch x := c.Fun.(type) {
			case *ast.Ident: // helper(...), or a package-level var's literal
				walk(x.Name)
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && recvVar != "" && id.Name == recvVar { // f.method(...)
					walk(recvType + "." + x.Sel.Name)
				}
				if in, ok := x.X.(*ast.SelectorExpr); ok && recvVar != "" { // f.field.method(...)
					if id, ok := in.X.(*ast.Ident); ok && id.Name == recvVar && fields[recvType][in.Sel.Name] != "" {
						walk(fields[recvType][in.Sel.Name] + "." + x.Sel.Name)
					}
				}
			}
			return true
		})
	}
	for _, r := range roots {
		walk(r)
	}
	if !reach["placementFSM.apply"] || !reach["decideRollout"] {
		t.Fatalf("the walk lost apply's own calls (reached %d functions)", len(reach))
	}
	reads := map[string][]string{}
	for key := range reach {
		called := map[ast.Expr]bool{}
		ast.Inspect(bodyOf(key), func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				called[c.Fun] = true
			}
			return true
		})
		ast.Inspect(bodyOf(key), func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			if what, ok := clockRead(e); ok {
				if !called[e] {
					what += " (as a value)"
				}
				reads[key] = append(reads[key], fset.Position(e.Pos()).String()+" "+what)
			}
			return true
		})
	}
	for key, at := range reads {
		if len(at) > fsmClockReadAllowed[key] {
			bad = append(bad, key+" reads the clock "+strings.Join(at, ", "))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("FSM code reads the clock outside applyNow; decide from applyNow's time instead:\n%s", strings.Join(bad, "\n"))
	}
	// Every allowed entry still holds its reads, so the list cannot hide a
	// stale name.
	for key, n := range fsmClockReadAllowed {
		if len(reads[key]) != n {
			t.Errorf("%s holds %d clock reads apply can reach, the allowlist says %d: update fsmClockReadAllowed", key, len(reads[key]), n)
		}
	}
}

// derefIdent names the type in T or *T.
func derefIdent(e ast.Expr) (string, bool) {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return "", false
	}
	return id.Name, true
}
