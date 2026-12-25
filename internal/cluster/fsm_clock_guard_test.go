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
// first (TestRealRaftTestsSkipUnderSkew).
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

// firstCall is where body first calls one of the package-level functions
// in names (a plain identifier, not a selector such as errors.New), or
// token.NoPos.
func firstCall(body *ast.BlockStmt, names ...string) token.Pos {
	first := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && slices.Contains(names, id.Name) && (first == token.NoPos || c.Pos() < first) {
				first = c.Pos()
			}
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

// TestRealRaftTestsSkipUnderSkew (#2217): every test function or helper
// that starts a real cluster (New) or Raft node (setupRaft) skips under
// -tags fsmskew, and skips before it starts one. A new one that does not
// would add its run time to the fsmskew CI step for nothing.
func TestRealRaftTestsSkipUnderSkew(t *testing.T) {
	fset, files := parsePackageFiles(t, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
	var missing []string
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			start := firstCall(fn.Body, "New", "setupRaft")
			if start == token.NoPos {
				continue
			}
			if skip := firstCall(fn.Body, "skipRealRaftUnderSkew"); skip == token.NoPos || skip > start {
				missing = append(missing, fset.Position(fn.Pos()).String()+" "+fn.Name.Name)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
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
// package function, a method on the receiver, and a method on one of the
// receiver's fields (f.changes.record). So a helper in another file that
// apply calls, such as decideRollout in rollout_state.go, is covered too.
func TestFSMApplyReadsNoClock(t *testing.T) {
	fset, files := parsePackageFiles(t, func(name string) bool { return !strings.HasSuffix(name, "_test.go") })
	decls := map[string]*ast.FuncDecl{}
	fields := map[string]map[string]string{} // struct -> field -> its named type
	var roots []string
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
	reach := map[string]bool{}
	var walk func(key string)
	walk = func(key string) {
		fn, ok := decls[key]
		if !ok || reach[key] {
			return
		}
		reach[key] = true
		recvVar, recvType := "", ""
		if fn.Recv != nil && len(fn.Recv.List[0].Names) == 1 {
			recvVar, recvType = fn.Recv.List[0].Names[0].Name, strings.SplitN(key, ".", 2)[0]
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch x := c.Fun.(type) {
			case *ast.Ident: // helper(...)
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
		ast.Inspect(decls[key].Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "time" &&
					(sel.Sel.Name == "Now" || sel.Sel.Name == "Since" || sel.Sel.Name == "Until") {
					reads[key] = append(reads[key], fset.Position(c.Pos()).String()+" time."+sel.Sel.Name)
				}
			}
			return true
		})
	}
	var bad []string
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
