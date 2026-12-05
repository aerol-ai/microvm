package cluster

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// guardClusterConfig fails the test if cfg, the config of a cluster or agent
// the test just started, has changed by the time the test ends. A started
// node's loops read its config with no lock (the leader's dead-owner loop
// copies all of it every 5 s), so a test that writes a setting there races
// them. The race detector sees that only when a loop happens to read during
// the test. This check compares the whole config at the end, inside maps
// and slices too, so it sees any write that leaves a different value, with
// no timing. A write of the value already there leaves nothing to compare,
// though it is the same race. Set the value before New instead
// (newTestClusterWithCfg, newTestClusterWithRoleCfg).
func guardClusterConfig(t testing.TB, cfg *config.Config) {
	t.Helper()
	want := configSnapshot(t, cfg)
	t.Cleanup(func() {
		got := configSnapshot(t, cfg)
		var changed []string
		for i, name := range configFieldNames() {
			if got[i] != want[i] {
				changed = append(changed, name)
			}
		}
		if len(changed) > 0 {
			t.Errorf("the config of a started node changed during the test (%s): its loops read it with no lock; set it before New",
				strings.Join(changed, ", "))
		}
	})
}

// configSnapshot is each field of cfg as JSON. A copy of the struct would
// share cfg's maps and slices, so a write inside one of them would change
// the copy too and go unseen.
func configSnapshot(t testing.TB, cfg *config.Config) []string {
	t.Helper()
	v := reflect.ValueOf(cfg).Elem()
	out := make([]string, v.NumField())
	for i := range out {
		if !v.Type().Field(i).IsExported() {
			continue // a test in this package cannot write it
		}
		b, err := json.Marshal(v.Field(i).Interface())
		if err != nil {
			t.Fatalf("config field %s: %v", v.Type().Field(i).Name, err)
		}
		out[i] = string(b)
	}
	return out
}

func configFieldNames() []string {
	ty := reflect.TypeFor[config.Config]()
	names := make([]string, ty.NumField())
	for i := range names {
		names[i] = ty.Field(i).Name
	}
	return names
}

// guardRecorder stands in for testing.TB in the guard's own test: it keeps
// the cleanup, to run by hand, and the failures. Any other TB method panics.
type guardRecorder struct {
	testing.TB
	cleanups []func()
	failures []string
}

func (r *guardRecorder) Helper()          {}
func (r *guardRecorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }
func (r *guardRecorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}
func (r *guardRecorder) Fatalf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

// TestGuardClusterConfigSeesWrites: the guard fails a test that wrote a
// started node's config, at the top level or inside a map or slice, and
// names the field. A guard that does nothing, or one that copies the
// struct, fails this test.
func TestGuardClusterConfigSeesWrites(t *testing.T) {
	cases := []struct {
		name  string
		write func(*config.Config)
		want  string // the field the failure names; "" for no failure
	}{
		{name: "no write", write: func(*config.Config) {}},
		{name: "a field", write: func(c *config.Config) { c.ClusterReserveApplyLimit = 9 }, want: "ClusterReserveApplyLimit"},
		{name: "inside a map", write: func(c *config.Config) { c.NodeLabels["zone"] = "b" }, want: "NodeLabels"},
		{name: "inside a slice", write: func(c *config.Config) { c.BootstrapPeers[0] = "10.0.0.9:7946" }, want: "BootstrapPeers"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{
				ClusterReserveApplyLimit: 4,
				NodeLabels:               map[string]string{"zone": "a"},
				BootstrapPeers:           []string{"10.0.0.1:7946"},
			}
			r := &guardRecorder{}
			guardClusterConfig(r, &cfg)
			tc.write(&cfg)
			for _, f := range r.cleanups {
				f()
			}
			switch {
			case tc.want == "" && len(r.failures) != 0:
				t.Fatalf("guard failed with no write: %v", r.failures)
			case tc.want != "" && (len(r.failures) != 1 || !strings.Contains(r.failures[0], "("+tc.want+")")):
				t.Fatalf("guard failures = %v, want one naming (%s)", r.failures, tc.want)
			}
		})
	}
}

// TestStartedTestNodesGuardTheirConfig: every cluster or agent a test
// function starts with New or NewAgent is guarded by guardClusterConfig in
// that function, so a new harness cannot leave the guard out.
func TestStartedTestNodesGuardTheirConfig(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("test files: %v %v", files, err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range unguardedStarts(fset, f) {
			t.Error(msg)
		}
	}
}

// unguardedStarts lists the New and NewAgent calls in f's functions that
// start a node with no guard. A node kept in a variable or field (:=, =,
// var) needs guardClusterConfig(t, &X.cfg) on that same X in the function,
// one guard per start. A start whose node goes anywhere else (returned,
// passed on) is listed, since no guard can be matched to it. A start that
// keeps only the error (a refusal test) starts nothing and needs no guard.
func unguardedStarts(fset *token.FileSet, f *ast.File) []string {
	var out []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		var starts []*ast.CallExpr
		kept := map[*ast.CallExpr]string{} // a start → where its node is kept ("" for nowhere: _)
		guards := map[string]int{}         // X → guardClusterConfig(t, &X.cfg) calls
		keep := func(lhs, rhs ast.Expr) {
			call := rhs.(*ast.CallExpr)
			kept[call] = types.ExprString(lhs)
			if id, ok := lhs.(*ast.Ident); ok && id.Name == "_" {
				kept[call] = ""
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				if len(n.Rhs) == 1 && startsNode(n.Rhs[0]) {
					keep(n.Lhs[0], n.Rhs[0])
				}
			case *ast.ValueSpec:
				if len(n.Values) == 1 && startsNode(n.Values[0]) {
					keep(n.Names[0], n.Values[0])
				}
			case *ast.CallExpr:
				if startsNode(n) {
					starts = append(starts, n)
				}
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "guardClusterConfig" && len(n.Args) == 2 {
					guards[guardedNode(n.Args[1])]++
				}
			}
			return true
		})
		used := map[string]int{}
		for _, call := range starts {
			where, ok := kept[call]
			switch {
			case !ok:
				out = append(out, fmt.Sprintf("%s: %s starts a node it does not keep in a variable, so it cannot guard it",
					fset.Position(call.Pos()), fn.Name.Name))
			case where == "":
			case used[where] >= guards[where]:
				out = append(out, fmt.Sprintf("%s: %s keeps a started node in %s without guardClusterConfig(t, &%s.cfg)",
					fset.Position(call.Pos()), fn.Name.Name, where, where))
			default:
				used[where]++
			}
		}
	}
	sort.Strings(out)
	return out
}

func startsNode(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && (id.Name == "New" || id.Name == "NewAgent")
}

// guardedNode is X for a guardClusterConfig argument &X.cfg.
func guardedNode(arg ast.Expr) string {
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
		if sel, ok := u.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "cfg" {
			return types.ExprString(sel.X)
		}
	}
	return types.ExprString(arg)
}

// TestUnguardedStartsFindsEveryShape: the source check follows each way a
// test can keep a started node, and lists a start it cannot follow.
func TestUnguardedStartsFindsEveryShape(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int // starts listed
	}{
		{name: "guarded", want: 0, body: `
			c, err := New(cfg, nil, nil)
			guardClusterConfig(t, &c.cfg)`},
		{name: "refusal keeps only the error", want: 0, body: `
			if _, err := New(cfg, nil, nil); err == nil {}`},
		{name: "kept in a field, guarded", want: 0, body: `
			h.c, err = NewAgent(cfg, nil, nil)
			guardClusterConfig(t, &h.c.cfg)`},
		{name: "var declaration, guarded", want: 0, body: `
			var c, err = New(cfg, nil, nil)
			guardClusterConfig(t, &c.cfg)`},
		{name: "no guard", want: 1, body: `
			c, err := New(cfg, nil, nil)`},
		{name: "var declaration, no guard", want: 1, body: `
			var c, err = New(cfg, nil, nil)`},
		{name: "returned", want: 1, body: `
			return New(cfg, nil, nil)`},
		{name: "passed on", want: 1, body: `
			use(NewAgent(cfg, nil, nil))`},
		{name: "two nodes, one guard", want: 1, body: `
			c1, _ := New(a, nil, nil)
			c2, _ := New(b, nil, nil)
			guardClusterConfig(t, &c1.cfg)`},
		{name: "one variable started twice, one guard", want: 1, body: `
			c, _ := New(a, nil, nil)
			guardClusterConfig(t, &c.cfg)
			c, _ = New(b, nil, nil)`},
		{name: "the guard names another node", want: 1, body: `
			c, _ := New(a, nil, nil)
			guardClusterConfig(t, &other.cfg)`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "case_test.go", "package cluster\nfunc f() {"+tc.body+"\n}\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := unguardedStarts(fset, f); len(got) != tc.want {
				t.Fatalf("listed %d starts, want %d: %v", len(got), tc.want, got)
			}
		})
	}
}
