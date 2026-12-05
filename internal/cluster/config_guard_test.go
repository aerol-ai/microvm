package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// guardClusterConfig fails the test if cfg, the config of a cluster or agent
// the test just started, has changed by the time the test ends. A started
// node's loops read its config with no lock (the leader's dead-owner loop
// copies all of it every 5 s), so a test that writes a setting there races
// them. The race detector sees that only when a loop happens to read during
// the test; this check sees every write. Set the value before New instead
// (newTestClusterWithCfg, newTestClusterWithRoleCfg).
func guardClusterConfig(t testing.TB, cfg *config.Config) {
	t.Helper()
	want := *cfg
	t.Cleanup(func() {
		got := *cfg
		if reflect.DeepEqual(want, got) {
			return
		}
		var changed []string
		wv, gv := reflect.ValueOf(want), reflect.ValueOf(got)
		for i := 0; i < wv.NumField(); i++ {
			if !reflect.DeepEqual(wv.Field(i).Interface(), gv.Field(i).Interface()) {
				changed = append(changed, wv.Type().Field(i).Name)
			}
		}
		t.Errorf("the config of a started node changed during the test (%s): its loops read it with no lock; set it before New",
			strings.Join(changed, ", "))
	})
}

// TestStartedTestNodesGuardTheirConfig: a test function that keeps the
// cluster or agent New or NewAgent returns also calls guardClusterConfig,
// so a new harness cannot leave the guard out. A call that keeps only the
// error (a refusal test) starts nothing and needs no guard.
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
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var kept []token.Pos
			guarded := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					if len(n.Rhs) == 1 && startsNode(n.Rhs[0]) {
						if id, ok := n.Lhs[0].(*ast.Ident); !ok || id.Name != "_" {
							kept = append(kept, n.Pos())
						}
					}
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "guardClusterConfig" {
						guarded = true
					}
				}
				return true
			})
			if !guarded {
				for _, pos := range kept {
					t.Errorf("%s: %s keeps a started node without guardClusterConfig", fset.Position(pos), fn.Name.Name)
				}
			}
		}
	}
}

func startsNode(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && (id.Name == "New" || id.Name == "NewAgent")
}
