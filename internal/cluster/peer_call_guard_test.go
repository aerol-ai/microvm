package cluster

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// directHTTPCallers are the functions that may send an HTTP request
// without DoPeer, by types.Func.FullName, each with the reason. Any other
// is a call to another node that skips DoPeer, until a reviewer adds it
// here. An entry that no longer names a function fails the guard, so a
// rename comes back for review.
var directHTTPCallers = map[string]string{
	"github.com/aerol-ai/microvm/internal/cluster.DoPeer": "the one place every peer call goes through",
	"(*github.com/aerol-ai/microvm/pkg/api.KubeBackend).call": "an in-process call to this server's own handler " +
		"(remotemcp.NewInProcessTransport): it never leaves the process",
}

// Every HTTP call a node makes to another node goes through DoPeer, so
// none returns net/http's raw error, with the peer's URL and address, and
// every reply's body fails the same way (peerReplyBody). The guard reads
// this package and all of pkg/api, and fails on a request sent outside
// DoPeer. It reads types, not names: what a call reaches, whatever its
// receiver, field or import is called (sendsHTTPRequest).
func TestPeerCallsGoThroughDoPeer(t *testing.T) {
	pkgs := typeCheckForGuard(t, ".", "../../pkg/api/...")
	// The scope is checked apart from the patterns above: every folder of
	// Go code here and under pkg/api must have been read, so a narrower
	// pattern fails here rather than skipping a package unseen.
	read := map[string]bool{}
	for _, pkg := range pkgs {
		read[pkg.dir] = true
	}
	for _, root := range []string{".", "../../pkg/api"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			if path != root && (strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			if root == "." && path != root {
				return filepath.SkipDir // this package only
			}
			code, _ := filepath.Glob(filepath.Join(path, "*.go"))
			for _, file := range code {
				if !strings.HasSuffix(file, "_test.go") {
					abs, err := filepath.Abs(path)
					if err != nil {
						return err
					}
					if !read[abs] {
						t.Errorf("the guard did not read %s; it must read this package and all of pkg/api", path)
					}
					break
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	bad, seen := httpCallsOutsideDoPeer(pkgs, directHTTPCallers)
	for _, pos := range bad {
		t.Errorf("%s: an HTTP request sent outside DoPeer; send peer calls through cluster.DoPeer", pos)
	}
	for name := range directHTTPCallers {
		if !seen[name] {
			t.Errorf("directHTTPCallers names %s, which no longer exists: remove it, or name the function that took its place", name)
		}
	}
}

// guardPackage is one package's non-test files, type-checked.
type guardPackage struct {
	dir   string
	fset  *token.FileSet
	files []*ast.File
	info  *types.Info
}

// typeCheckForGuard type-checks the non-test files of the packages that
// patterns name (from this package's folder), against the export data
// `go list -export` hands out, built with -race when this test is, so it
// reuses the race build. A file a build constraint leaves out here is not
// type-checked: it must not name a method that could send a request at
// all (the run on its own platform checks it; CI runs Linux).
func typeCheckForGuard(t *testing.T, patterns ...string) []guardPackage {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is needed to read export data: %v", err)
	}
	var flags []string
	if raceEnabled {
		flags = append(flags, "-race")
	}
	list := func(args ...string) []string {
		cmd := exec.Command(gobin, append(append([]string{"list"}, flags...), args...)...)
		out, err := cmd.Output()
		if err != nil {
			var stderr string
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = string(ee.Stderr)
			}
			t.Fatalf("go list %v: %v\n%s", args, err, stderr)
		}
		return strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	}
	exports := map[string]string{}
	for _, line := range list(append([]string{"-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, patterns...)...) {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	var pkgs []guardPackage
	for _, line := range list(append([]string{"-f", "{{.ImportPath}}\t{{.Dir}}\t{{join .GoFiles \",\"}}\t{{join .IgnoredGoFiles \",\"}}\t{{join .CgoFiles \",\"}}"}, patterns...)...) {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			t.Fatalf("go list line %q", line)
		}
		path, pkgDir := fields[0], fields[1]
		if fields[4] != "" {
			t.Fatalf("%s has cgo files (%s); the guard cannot type-check them", path, fields[4])
		}
		fset := token.NewFileSet()
		for _, name := range splitNonEmpty(fields[3]) {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(pkgDir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && mayNameASend(sel.Sel.Name) {
					t.Errorf("%s: %s is left out on this platform, so the guard cannot read its types here; keep HTTP calls out of it",
						fset.Position(sel.Sel.Pos()), name)
				}
				return true
			})
		}
		var files []*ast.File
		for _, name := range splitNonEmpty(fields[2]) {
			f, err := parser.ParseFile(fset, filepath.Join(pkgDir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		pkgs = append(pkgs, guardPackage{dir: pkgDir, fset: fset, files: files, info: typeCheckGuardFiles(t, fset, path, files, exports)})
	}
	return pkgs
}

// typeCheckGuardFiles type-checks files as package path, importing from
// the export data files that exports names.
func typeCheckGuardFiles(t *testing.T, fset *token.FileSet, path string, files []*ast.File, exports map[string]string) *types.Info {
	t.Helper()
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	// Types holds each expression's constant value, which the self-call
	// guard reads (node_self_calls_test.go).
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}, Types: map[ast.Expr]types.TypeAndValue{}}
	if _, err := conf.Check(path, fset, files, info); err != nil {
		t.Fatalf("type-check %s: %v", path, err)
	}
	return info
}

func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// mayNameASend is the names a request can be sent by, for a file whose
// types the guard cannot read.
func mayNameASend(name string) bool {
	switch name {
	case "Do", "RoundTrip", "Get", "Head", "Post", "PostForm":
		return true
	}
	return false
}

// httpCallsOutsideDoPeer lists the positions, in pkgs, of each reference to
// something that sends an HTTP request (sendsHTTPRequest) outside the
// functions allowed names, and reports which allowed functions it met.
func httpCallsOutsideDoPeer(pkgs []guardPackage, allowed map[string]string) (bad []string, seen map[string]bool) {
	seen = map[string]bool{}
	for _, pkg := range pkgs {
		for _, file := range pkg.files {
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok {
					if obj, ok := pkg.info.Defs[fn.Name].(*types.Func); ok {
						if _, ok := allowed[obj.FullName()]; ok {
							seen[obj.FullName()] = true
							continue
						}
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && sendsHTTPRequest(pkg.info.Uses[id]) {
						bad = append(bad, pkg.fset.Position(id.Pos()).String())
					}
					return true
				})
			}
		}
	}
	sort.Strings(bad)
	return bad, seen
}

// sendsHTTPRequest reports whether obj, which an identifier refers to,
// sends an HTTP request: a function or method of the shape
// func(*http.Request) (*http.Response, error), named anything (Client.Do,
// RoundTrip on any transport, an interface or a field of that shape), and
// net/http's Get, Head, Post and PostForm on a Client or on the package.
// It is called, taken as a value or as a method expression; a promoted
// method of an embedded client counts too.
func sendsHTTPRequest(obj types.Object) bool {
	switch o := obj.(type) {
	case *types.Func:
		sig := o.Type().(*types.Signature)
		if isSendSignature(sig) {
			return true
		}
		if o.Pkg() == nil || o.Pkg().Path() != "net/http" {
			return false
		}
		switch o.Name() {
		case "Get", "Head", "Post", "PostForm":
			return sig.Recv() == nil || isNetHTTP(sig.Recv().Type(), "Client")
		}
	case *types.Var:
		return o.IsField() && isSendSignature(o.Type())
	}
	return false
}

// isSendSignature reports whether t is func(*http.Request) (*http.Response,
// error), with or without a receiver.
func isSendSignature(t types.Type) bool {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok || sig.Params().Len() != 1 || sig.Results().Len() != 2 {
		return false
	}
	return isNetHTTP(sig.Params().At(0).Type(), "Request") && isNetHTTP(sig.Results().At(0).Type(), "Response") &&
		types.Identical(sig.Results().At(1).Type(), types.Universe.Lookup("error").Type())
}

// isNetHTTP reports whether t is net/http's type name, or a pointer to it.
func isNetHTTP(t types.Type, name string) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == name
}

// The guard itself: it catches each way of sending a request, whatever the
// receiver, field or import is called, and leaves the look-alikes alone.
func TestHTTPCallsOutsideDoPeerGuard(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"calls.go": `package x

import (
	"net/http"
	"sync"
)

type group struct{}

func (group) Do(string, func() (any, error)) {}

type peer struct{ *http.Client }

type doer interface {
	Do(*http.Request) (*http.Response, error)
}

type seam struct {
	send func(*http.Request) (*http.Response, error)
}

func calls(node *http.Client, rt http.RoundTripper, req *http.Request, once *sync.Once, h, clientHeaders http.Header, g group, p peer, d doer, s seam) {
	node.Do(req)
	do := node.Do
	_ = do
	rt.RoundTrip(req)
	node.Get("u")
	node.Head("u")
	node.Post("u", "t", nil)
	node.PostForm("u", nil)
	http.Get("u")
	get := node.Get
	_ = get
	p.Get("u")
	d.Do(req)
	s.send(req)
	expr := (*http.Client).Do
	_ = expr
	http.DefaultClient.Do(req)
	once.Do(func() {})
	h.Get("k")
	clientHeaders.Get("k")
	g.Do("k", func() (any, error) { return nil, nil })
}

func DoPeer(client *http.Client, req *http.Request) { client.Do(req) }
`,
		"renamed.go": `package x

import stdhttp "net/http"

func renamed(u string) {
	stdhttp.Get(u)
	stdhttp.Post(u, "t", nil)
}
`,
		"dot.go": `package x

import . "net/http"

func dotted(u string) { Head(u) }
`,
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	for name, src := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is needed to read export data: %v", err)
	}
	out, err := exec.Command(gobin, "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", "net/http", "sync").Output()
	if err != nil {
		t.Fatalf("go list -export: %v", err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	pkg := guardPackage{fset: fset, files: parsed, info: typeCheckGuardFiles(t, fset, "example.com/x", parsed, exports)}
	bad, seen := httpCallsOutsideDoPeer([]guardPackage{pkg}, map[string]string{"example.com/x.DoPeer": "the fixture's own"})
	var got []string
	for _, pos := range bad {
		parts := strings.Split(pos, ":")
		got = append(got, filepath.Base(parts[len(parts)-3])+":"+parts[len(parts)-2])
	}
	// calls.go: Do, a Do method value, RoundTrip, Get, Head, Post,
	// PostForm, http.Get, a Get method value, Get promoted from an
	// embedded client, Do on an interface of the same shape, a field of
	// that shape, a method expression, Do on http.DefaultClient; not
	// once.Do, h.Get, clientHeaders.Get, group's Do or DoPeer itself.
	// renamed.go: Get and Post through a renamed import. dot.go: Head
	// through a dot import.
	want := []string{
		"calls.go:23", "calls.go:24", "calls.go:26", "calls.go:27", "calls.go:28", "calls.go:29", "calls.go:30",
		"calls.go:31", "calls.go:32", "calls.go:34", "calls.go:35", "calls.go:36", "calls.go:37", "calls.go:39",
		"dot.go:5", "renamed.go:6", "renamed.go:7",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("flagged %v, want %v", got, want)
	}
	if !seen["example.com/x.DoPeer"] {
		t.Fatal("the allowed DoPeer was not seen")
	}
}
