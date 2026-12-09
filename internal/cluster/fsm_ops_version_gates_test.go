package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestFSMOpsVersionGatesAreUnique: every feature gate claims a cluster
// version of its own. Two features on one number both turn on when the
// active version reaches it, and a member on a build with only one of them
// would apply the other's entries the old way. The gates are read from this
// package's source, so a new one is checked without being listed here: a
// constant whose name ends in FSMOpsVersion and whose value is a number.
// One whose value names another gate (destroyAtFSMOpsVersion =
// tokenPortFSMOpsVersion, the exported copies) shares that gate's feature,
// not only its number, and is skipped. Every version up to the build's own
// has a gate, and none is above it.
func TestFSMOpsVersionGatesAreUnique(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	owners := map[int][]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, id := range vs.Names {
					if id.Name == "fsmOpsVersion" || !strings.HasSuffix(id.Name, "FSMOpsVersion") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.INT {
						continue
					}
					v, err := strconv.Atoi(lit.Value)
					if err != nil {
						t.Fatalf("%s = %s: %v", id.Name, lit.Value, err)
					}
					owners[v] = append(owners[v], id.Name)
				}
			}
		}
	}
	if len(owners) == 0 {
		t.Fatal("found no feature gates: the test no longer reads them")
	}
	for v, names := range owners {
		if len(names) > 1 {
			sort.Strings(names)
			t.Errorf("cluster version %d is claimed by %s: give each feature its own version", v, strings.Join(names, ", "))
		}
		if v < 1 || v > fsmOpsVersion {
			t.Errorf("%s = %d is outside 1..fsmOpsVersion (%d)", strings.Join(names, ", "), v, fsmOpsVersion)
		}
	}
	for v := 1; v <= fsmOpsVersion; v++ {
		if len(owners[v]) == 0 {
			t.Errorf("cluster version %d has no feature gate: fsmOpsVersion moved without one", v)
		}
	}
}
