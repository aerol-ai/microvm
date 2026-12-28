package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// No code here, test or not, reads memberlist's live nodes: the nodes
// ml.LocalNode() and ml.Members() return are the ones memberlist rewrites
// in place under its own lock (gossip_node_table.go). Since a leader
// announces its CA key state at start (publishCAKeyHeld, #2473), such a
// read in a test raced every announce, and main's race job failed on it.
// A node's own address is gossip.selfGossipAddr; every node is in
// gossip.nodes.
func TestNoLiveMemberlistNodeReads(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "LocalNode" && sel.Sel.Name != "Members") {
				return true
			}
			if isMemberlistField(sel.X) {
				t.Errorf("%s: %s reads memberlist's live node table, which memberlist rewrites under its own lock; read gossip.selfGossipAddr or gossip.nodes", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// isMemberlistField reports whether e names gossipNode's ml field: ml, or
// x.ml.
func isMemberlistField(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name == "ml"
	case *ast.SelectorExpr:
		return e.Sel.Name == "ml"
	}
	return false
}
