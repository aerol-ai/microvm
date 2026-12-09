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
// as long as sandboxd keeps pushing that token, plus a small margin
// (cmd/toolboxd first_token.go), and a wake waits the same sum for the
// port (internal/service identity_push.go programHoldAfterStart). Past
// sandboxd's first-push window the refresher owns delivery, every five
// minutes: an agent that waited much longer would hold the program for
// minutes, one that waited less would start it while the push is still
// coming, and a wake that waited less would give up on a port the agent
// still holds. Each pair is written the same way, so a change to one side
// must change the other.
func TestFirstTokenWaitIsTheFirstPushWindow(t *testing.T) {
	root := repoRoot(t)
	agentFile := filepath.Join(root, "cmd", "toolboxd", "first_token.go")
	hostFile := filepath.Join(root, "internal", "service", "identity_push.go")
	for agentName, hostName := range map[string]string{
		"firstTokenPushWindow": "identityPushWindow",
		"firstTokenMargin":     "firstTokenMargin",
	} {
		agent, host := goValueExpr(t, agentFile, agentName), goValueExpr(t, hostFile, hostName)
		if agent != host {
			t.Errorf("toolboxd's %s is %s, sandboxd's %s is %s", agentName, agent, hostName, host)
		}
	}
	if got := goValueExpr(t, agentFile, "firstTokenWait"); got != "firstTokenPushWindow + firstTokenMargin" {
		t.Errorf("toolboxd waits %s, want firstTokenPushWindow + firstTokenMargin", got)
	}
}
