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
	"k8s.io/apimachinery/pkg/api/meta"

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
	// A Secret the operator writes under a fixed name, an exported const
	// XxxSecret (the acme-dns login's default), is reserved too.
	consts := append(secretNameConsts(t, "."), secretNameConsts(t, enrollwire)...)
	if len(consts) == 0 {
		t.Fatal("found no const Secret names: DefaultACMEDNSLoginSecret is one")
	}
	reserved := reservedSecrets(testCluster())
	for _, v := range consts {
		if !slices.Contains(reserved, v) {
			t.Errorf("Secret %q is a const name the operator writes, and reservedSecrets does not hold it: add it there", v)
		}
	}
}

// secretNameConsts lists the values of the exported string consts named
// XxxSecret in the non-test Go files of dir.
func secretNameConsts(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if !n.IsExported() || !strings.HasSuffix(n.Name, "Secret") || i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						out = append(out, strings.Trim(lit.Value, "\"`"))
					}
				}
			}
		}
	}
	return out
}

// ringFields are the four dataRing fields that name a Secret.
var ringFields = []struct {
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

// A dataRing that names any Secret the operator writes for the cluster,
// in any of its four fields, is refused by refuseReservedRing: every
// per-cluster Secret and the acme-dns login (its default and the
// annotation's name). checkDataRing, which runs on every pass, refuses
// only the four it always has: the rest may already be in a running cell
// (#2788 review). Another cluster's names, and the install's, pass both.
func TestCheckDataRingRefusesEveryOperatorSecret(t *testing.T) {
	always := []string{GossipSecret("prod"), DataRingSecret("prod"), NodeDataRingSecret("prod"), NodeKeyStoreSecret("prod")}
	withLogin := func() *v1.AerolCluster {
		c := remoteCluster()
		c.Annotations[AnnotationEdgeACMEDNSLogin] = "cell-acme-login"
		return c
	}
	for _, f := range ringFields {
		for _, name := range append(reservedSecrets(testCluster()), "cell-acme-login") {
			c := withLogin()
			f.set(c.Spec.Orchestrator.Remote.DataRing, name)
			want := "orchestrator.remote.dataRing names " + name + ", a Secret the operator makes"
			if got := refuseReservedRing(c); !strings.Contains(got, want) {
				t.Errorf("refuseReservedRing, %s = %s: %q", f.name, name, got)
			}
			got := checkDataRing(c, c.Spec.Orchestrator.Remote.DataRing)
			if slices.Contains(always, name) != strings.Contains(got, want) {
				t.Errorf("checkDataRing, %s = %s: %q (refused always: %v)", f.name, name, got, slices.Contains(always, name))
			}
		}
		for _, name := range []string{"other-credential", "other-sub-ca", "aerolvm-data-ring-wrapped", "aerolvm-key-store", "aerolvm-vault-token", "aerolvm-vault-ca", "prod-keys"} {
			c := withLogin()
			f.set(c.Spec.Orchestrator.Remote.DataRing, name)
			if got := checkDataRing(c, c.Spec.Orchestrator.Remote.DataRing) + refuseReservedRing(c); got != "" {
				t.Errorf("%s = %s: refused: %q", f.name, name, got)
			}
		}
	}
	// The acme-dns login's name is reserved only as the annotation names it.
	c := remoteCluster()
	c.Spec.Orchestrator.Remote.DataRing.WrappedKeySecret.Name = "cell-acme-login"
	if got := refuseReservedRing(c); got != "" {
		t.Errorf("with no annotation, cell-acme-login is refused: %q", got)
	}
	// A cell that is not remote has no dataRing to judge.
	if got := refuseReservedRing(testCluster()); got != "" {
		t.Errorf("a cell with its own servers: %q", got)
	}
}

// The reconciler refuses the reserved names only while the cell has no
// nodes: a new cell is Refused before anything starts, and one already
// running (an upgrade of the operator) goes on (#2788 review).
func TestReservedRingRefusedOnlyBeforeTheFirstNode(t *testing.T) {
	named := func() *v1.AerolCluster {
		c := remoteCluster()
		c.Spec.Orchestrator.Remote.DataRing.WrappedKeySecret.Name = CredentialCopySecret("prod")
		return c
	}
	r, _, _ := clusterRig(t, named())
	r.WorkerNamespace = testWorkerNS
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if got.Status.Phase != "Refused" || cond == nil || !strings.Contains(cond.Message, "names prod-credential, a Secret the operator makes") {
		t.Fatalf("a new cell: %+v", got.Status)
	}

	gw := node(GatewayName("prod", "abcde"), v1.RoleGateway, "", "z-a")
	gw.Labels = map[string]string{LabelCluster: "prod"}
	r, _, _ = clusterRig(t, named(), gw)
	r.WorkerNamespace = testWorkerNS
	got = reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond != nil || got.Status.Phase == "Refused" {
		t.Fatalf("a running cell was refused for its ring's name: %+v", got.Status)
	}
}
