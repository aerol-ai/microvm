package controller

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// secretNameFuncs lists the exported func XxxSecret(cluster string) string
// declarations in the non-test Go files of dir, each as prefix+name. A
// node's Secrets take the node's name (JoinSecret(node string)), and are
// not a cluster's.
func secretNameFuncs(t *testing.T, dir, prefix string) []string {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s: %v", dir, err)
	}
	var out []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !fn.Name.IsExported() || !strings.HasSuffix(fn.Name.Name, "Secret") {
				continue
			}
			p, r := fn.Type.Params.List, fn.Type.Results
			if len(p) != 1 || len(p[0].Names) != 1 || p[0].Names[0].Name != "cluster" || r == nil || len(r.List) != 1 {
				continue
			}
			if isIdent(p[0].Type, "string") && isIdent(r.List[0].Type, "string") {
				out = append(out, prefix+fn.Name.Name)
			}
		}
	}
	return out
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// calledIn lists the functions called in the body of func name in path,
// as "Name" or "pkg.Name".
func calledIn(t *testing.T, path, name string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch f := call.Fun.(type) {
			case *ast.Ident:
				out = append(out, f.Name)
			case *ast.SelectorExpr:
				if x, ok := f.X.(*ast.Ident); ok {
					out = append(out, x.Name+"."+f.Sel.Name)
				}
			}
			return true
		})
	}
	return out
}

// Every exported XxxSecret(cluster) name function, in this package and
// in enrollwire, is on OperatorSecrets: a Secret the operator makes for a
// cluster cannot be added without a spec field that names one being
// refused (#2788).
func TestOperatorSecretsNamesEveryOne(t *testing.T) {
	enrollwire := filepath.Join("..", "..", "..", "pkg", "enrollwire")
	if _, err := os.Stat(enrollwire); err != nil {
		t.Fatalf("enrollwire's folder: %v", err)
	}
	funcs := append(secretNameFuncs(t, ".", ""), secretNameFuncs(t, enrollwire, "enrollwire.")...)
	// The four the check knew, the nine #2788 found, and two more.
	if len(funcs) < 15 {
		t.Fatalf("found only %d name functions: %v", len(funcs), funcs)
	}
	listed := calledIn(t, "secret_names.go", "OperatorSecrets")
	for _, fn := range funcs {
		if !slices.Contains(listed, fn) {
			t.Errorf("%s names a Secret the operator makes, and OperatorSecrets does not call it: add it there", fn)
		}
	}
	// Each name is its own: two functions with one suffix would hide a
	// clash between the Secrets.
	names := OperatorSecrets("prod")
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("OperatorSecrets names %s twice", n)
		}
		seen[n] = true
		if !strings.HasPrefix(n, "prod-") {
			t.Errorf("%s is not a name of cluster prod's", n)
		}
	}
}

// A dataRing that names any Secret the operator makes for the cluster is
// refused, in each of its four fields: not only the four names the check
// used to know (#2788). Another cluster's names, and the install's, pass.
func TestCheckDataRingRefusesEveryOperatorSecret(t *testing.T) {
	fields := []struct {
		name string
		set  func(d *v1.DataRingSpec, name string)
	}{
		{"wrappedKeySecret", func(d *v1.DataRingSpec, n string) { d.WrappedKeySecret.Name = n }},
		{"keyStoreSecret", func(d *v1.DataRingSpec, n string) { d.KeyStoreSecret.Name = n }},
		{"vaultTokenSecret", func(d *v1.DataRingSpec, n string) {
			d.Provider = "vault"
			d.VaultTokenSecret = &corev1.LocalObjectReference{Name: n}
		}},
		{"vaultCASecret", func(d *v1.DataRingSpec, n string) {
			d.Provider = "vault"
			d.VaultCASecret = &corev1.LocalObjectReference{Name: n}
		}},
	}
	for _, f := range fields {
		for _, name := range OperatorSecrets("prod") {
			c := remoteCluster()
			f.set(c.Spec.Orchestrator.Remote.DataRing, name)
			if got := checkDataRing(c, c.Spec.Orchestrator.Remote.DataRing); !strings.Contains(got, "orchestrator.remote.dataRing names "+name+", a Secret the operator makes") {
				t.Errorf("%s = %s: %q", f.name, name, got)
			}
		}
		for _, name := range []string{"other-credential", "other-sub-ca", "aerolvm-data-ring-wrapped", "aerolvm-key-store", "aerolvm-vault-token", "aerolvm-vault-ca", "prod-keys"} {
			c := remoteCluster()
			f.set(c.Spec.Orchestrator.Remote.DataRing, name)
			if got := checkDataRing(c, c.Spec.Orchestrator.Remote.DataRing); got != "" {
				t.Errorf("%s = %s: refused: %q", f.name, name, got)
			}
		}
	}
}
