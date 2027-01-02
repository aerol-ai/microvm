package v1alpha1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Every int32 field in the API types is bounded in the CRD: an enum, or a
// Minimum and a Maximum inside int32. API servers before the int32 range
// check in kube-openapi (1.30 to about 1.34) store a larger number, and
// the operator's int32 decode then fails its read of every AerolCluster
// in its scope (#2833). A new int32 field without bounds fails here.
func TestInt32FieldsAreBounded(t *testing.T) {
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
			if !ok || !isInt32(field.Type) || len(field.Names) == 0 {
				return true
			}
			found++
			doc := ""
			if field.Doc != nil {
				doc = field.Doc.Text()
			}
			if strings.Contains(doc, "+kubebuilder:validation:Enum=") {
				return true
			}
			for _, m := range []string{"+kubebuilder:validation:Minimum=", "+kubebuilder:validation:Maximum="} {
				if !strings.Contains(doc, m) {
					t.Errorf("%s: %s is an int32 with no %s", path, field.Names[0].Name, m)
				}
			}
			return true
		})
	}
	if found < 20 {
		t.Fatalf("found %d int32 fields; the types have at least 20", found)
	}
}

func isInt32(e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "int32"
}
