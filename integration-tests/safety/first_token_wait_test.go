package safety

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

// goValueExpr is the source text of the value a Go file gives name, in a
// const or var declaration.
func goValueExpr(t *testing.T, path, name string) string {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				if n.Name == name && i < len(vs.Values) {
					v := vs.Values[i]
					return string(src[fset.Position(v.Pos()).Offset:fset.Position(v.End()).Offset])
				}
			}
		}
	}
	t.Fatalf("%s declares no %s", path, name)
	return ""
}

// A confidential guest's agent holds the program for its first token for
// as long as sandboxd keeps pushing that token (cmd/toolboxd
// first_token.go). Past sandboxd's first-push window the refresher owns
// delivery, every five minutes: an agent that waited longer would hold the
// program for minutes, and one that waited less would start it while the
// push is still coming. The two are written the same way, so a change to
// one must change the other.
func TestFirstTokenWaitIsTheFirstPushWindow(t *testing.T) {
	root := repoRoot(t)
	agent := goValueExpr(t, filepath.Join(root, "cmd", "toolboxd", "first_token.go"), "firstTokenWait")
	host := goValueExpr(t, filepath.Join(root, "internal", "service", "identity_push.go"), "identityPushWindow")
	if agent != host {
		t.Fatalf("toolboxd waits %s for the first token, sandboxd pushes it for %s", agent, host)
	}
}
