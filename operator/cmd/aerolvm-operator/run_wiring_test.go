package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// run wires a shared operator's per-namespace Secret caches: after wire,
// before the manager starts, and a failure stops it (#2670 review r3,
// O11). run builds its manager against a live API server and the call
// makes no request before the manager starts, so this reads run's
// source; TestWireShared tests followTrialSecrets itself.
func TestRunFollowsTrialSecrets(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "run" {
			run = fd
		}
	}
	if run == nil {
		t.Fatal("no func run in main.go")
	}
	// at: each `if err := name(mgr, ...); err != nil { return err }` in
	// run's body, and its `return mgr.Start(...)`, by statement.
	at := map[string]int{}
	for i, st := range run.Body.List {
		switch st := st.(type) {
		case *ast.IfStmt:
			as, ok := st.Init.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 || len(st.Body.List) != 1 {
				continue
			}
			call, ok := as.Rhs[0].(*ast.CallExpr)
			ret, isRet := st.Body.List[0].(*ast.ReturnStmt)
			if !ok || !isRet || len(ret.Results) != 1 || len(call.Args) == 0 {
				continue
			}
			fn, ok1 := call.Fun.(*ast.Ident)
			arg, ok2 := call.Args[0].(*ast.Ident)
			res, ok3 := ret.Results[0].(*ast.Ident)
			if ok1 && ok2 && ok3 && arg.Name == "mgr" && res.Name == "err" {
				at[fn.Name] = i
			}
		case *ast.ReturnStmt:
			if len(st.Results) == 1 {
				if call, ok := st.Results[0].(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Start" {
						at["Start"] = i
					}
				}
			}
		}
	}
	w, okW := at["wire"]
	ft, okF := at["followTrialSecrets"]
	s, okS := at["Start"]
	if !okW || !okF || !okS || !(w < ft && ft < s) {
		t.Fatalf("run's steps by statement: %v; want wire, then followTrialSecrets(mgr) with its error returned, then mgr.Start", at)
	}
}
