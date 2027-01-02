package v1alpha1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// durationPattern is the CRD pattern every metav1.Duration field carries
// (#2825): Go duration units only, so a value such as 3d is refused at
// apply time instead of stored, where it would fail the operator's whole
// AerolCluster list decode.
const durationPattern = "+kubebuilder:validation:Pattern=`^([0-9]+(\\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`"

// Every metav1.Duration field in the API types, pointer or not, carries
// the pattern: a new one without it fails here.
func TestDurationFieldsCarryThePattern(t *testing.T) {
	files, err := filepath.Glob("*_types.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no API types: %v", err)
	}
	found := 0
	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok || !isDuration(field.Type) {
				return true
			}
			found++
			name := "(embedded)"
			if len(field.Names) > 0 {
				name = field.Names[0].Name
			}
			if field.Doc == nil || !strings.Contains(field.Doc.Text(), durationPattern) {
				t.Errorf("%s: %s is a metav1.Duration without %s", path, name, durationPattern)
			}
			return true
		})
	}
	if found < 3 {
		t.Fatalf("found %d duration fields, want at least maxMachineAge, drainWindow and deadline", found)
	}
}

func isDuration(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "metav1" && sel.Sel.Name == "Duration"
}
