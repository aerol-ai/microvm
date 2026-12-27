package service

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Why classes for reviewedDestroySandboxCallers.
const (
	whyUserDelete = "a user's delete, through one API surface"
	whyCreateUndo = "a create undoing its own sandbox on this node"
)

// reviewedDestroySandboxCallers lists every function in cmd, internal and
// pkg that names Service.DestroySandbox, keyed by file and function, with
// the number of uses. DestroySandbox sets the local-decision act token
// itself (withCellLocalDecision), so every caller acts on a sandbox the
// cell has not decided yet. That is right only while every caller is a
// local decision. A new caller fails this test until a reviewer has said
// which it is: a cell-side caller must use destroySandboxLocked, which
// takes no token, or the cell could destroy a sandbox it never placed.
var reviewedDestroySandboxCallers = map[string]scopeUse{
	"internal/service/fleet_control.go Service.DeleteByOwner":             {1, "an account-wide delete order (fleet_delete, its own reason)"},
	"internal/service/egress_profiles.go Service.recordCreateEgressState": {1, whyCreateUndo + " (create_undo)"},
	"internal/service/identity.go Service.recordCreateIdentity":           {1, whyCreateUndo + " (create_undo)"},
	"pkg/api/v1/cluster_handler.go handlers.clusterDestroyWrap":           {1, whyUserDelete + ": v1 DELETE, on the owner"},
	"pkg/api/daytona/handlers.go handlers.destroySandbox":                 {1, whyUserDelete + ": Daytona"},
	"pkg/api/e2b/handlers.go handlers.deleteSandbox":                      {1, whyUserDelete + ": E2B kill"},
	"pkg/api/runloop/devboxes.go handlers.shutdownDevbox":                 {1, whyUserDelete + ": Runloop shutdown"},
	"pkg/api/clustercreate/clustercreate.go RollbackLocalCreate":          {1, whyCreateUndo + ": the cluster create's rollback"},
	"pkg/api/clustercreate/overlap.go retractReservedCreate":              {1, whyCreateUndo + ": an overlap create's retract"},
	"pkg/api/clustercreate/overlap.go retractFailedPromote":               {1, whyCreateUndo + ": an overlap create's retract after a failed promote"},
	"pkg/api/clustercreate/reservation_renew.go retractLostReservation":   {1, whyCreateUndo + ": an overlap create's retract after the leader refused its renew"},
}

// TestDestroySandboxCallersAreLocalDecisions is the round-4 review's
// every-caller test for the act token inside DestroySandbox.
func TestDestroySandboxCallersAreLocalDecisions(t *testing.T) {
	diffUses(t, "Service.DestroySandbox", scanDestroySandboxUses(t), reviewedDestroySandboxCallers,
		"a local decision (a user's or a fleet delete, a create undoing itself) goes in reviewedDestroySandboxCallers with its reason; "+
			"a cell-side path calls destroySandboxLocked without the act token, so a held sandbox stays")
}

// scanDestroySandboxUses counts .DestroySandbox selectors (calls and method
// values alike) per enclosing declaration across the non-test Go files of
// cmd, internal and pkg.
func scanDestroySandboxUses(t *testing.T) map[string]int {
	t.Helper()
	root := filepath.Join("..", "..")
	uses := map[string]int{}
	fset := token.NewFileSet()
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if !bytes.Contains(src, []byte("DestroySandbox")) {
				return nil
			}
			file, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			for _, decl := range file.Decls {
				key := rel + " (package level)"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					key = rel + " " + fn.Name.Name
					if fn.Recv != nil && len(fn.Recv.List) == 1 {
						key = rel + " " + receiverName(fn.Recv.List[0].Type) + "." + fn.Name.Name
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "DestroySandbox" {
						uses[key]++
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", top, err)
		}
	}
	return uses
}
