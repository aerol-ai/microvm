package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestStoreGetsTheDataRing pins the one place the daemon hands its key
// ring to the store (Phase 4a review P3-2): the store seals toolbox tokens,
// which are data, so it gets service.DataRingFor's ring, never the raw
// cipher. On a control node that is nil: the store seals no data there.
// internal/service's TestKeyRingCallSites covers the service; this covers
// the boot wiring around it.
func TestStoreGetsTheDataRing(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			arg := -1
			switch sel.Sel.Name {
			case "OpenWithSecretCipher":
				arg = 1
			case "SetSecretCipher":
				arg = 0
			}
			if arg < 0 {
				return true
			}
			found++
			if len(call.Args) <= arg || !isDataRingFor(call.Args[arg]) {
				t.Errorf("%s: %s gets %s, not service.DataRingFor(cfg, cipher)", fset.Position(call.Pos()), sel.Sel.Name, exprString(call.Args, arg))
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("no store cipher handoff found: the guard reads nothing")
	}
}

func isDataRingFor(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "service" && sel.Sel.Name == "DataRingFor"
}

func exprString(args []ast.Expr, i int) string {
	if i >= len(args) {
		return "nothing"
	}
	switch e := args[i].(type) {
	case *ast.Ident:
		return e.Name
	case *ast.CallExpr:
		return "a call"
	}
	return "an expression"
}
